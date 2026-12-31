package h323

import (
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
	"unicode/utf16"

	"protosim/core"
)

// ITU-T X.691 Aligned PER bit writer & reader (MSB-first).
// All H.225.0 and H.245 messages in H.323 use Basic Aligned PER.

// Canonical ascending ASCII order of FROM("0123456789#*,"):
// '#' (35)=0, '*' (42)=1, ',' (44)=2, '0' (48)=3 .. '9' (57)=12.
var dialedDigitsSorted = []byte{'#', '*', ',', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'}

type perWriter struct {
	buf    []byte
	bitPos int // total bits written so far (0..len(buf)*8)
}

func newPERWriter() *perWriter {
	return &perWriter{buf: make([]byte, 0, 64)}
}

func (w *perWriter) writeBit(b bool) {
	byteIdx := w.bitPos >> 3
	bitOff := uint(7 - (w.bitPos & 7))
	if byteIdx >= len(w.buf) {
		w.buf = append(w.buf, 0)
	}
	if b {
		w.buf[byteIdx] |= 1 << bitOff
	}
	w.bitPos++
}

func (w *perWriter) writeBits(val uint64, n int) {
	for i := n - 1; i >= 0; i-- {
		w.writeBit(((val >> uint(i)) & 1) != 0)
	}
}

func (w *perWriter) align() {
	rem := w.bitPos & 7
	if rem != 0 {
		w.bitPos += 8 - rem
		needBytes := w.bitPos >> 3
		for len(w.buf) < needBytes {
			w.buf = append(w.buf, 0)
		}
	}
}

func (w *perWriter) writeByteAligned(v byte) {
	w.align()
	w.buf = append(w.buf, v)
	w.bitPos += 8
}

func (w *perWriter) writeBytesAligned(b []byte) {
	w.align()
	w.buf = append(w.buf, b...)
	w.bitPos += len(b) * 8
}

func (w *perWriter) bytes() []byte {
	w.align()
	out := make([]byte, len(w.buf))
	copy(out, w.buf)
	return out
}

func bitsNeededForRange(rng uint64) int {
	if rng <= 1 {
		return 0
	}
	return bits.Len64(rng - 1)
}

func minOctets(v uint64) int {
	switch {
	case v <= 0xFF:
		return 1
	case v <= 0xFFFF:
		return 2
	case v <= 0xFFFFFF:
		return 3
	case v <= 0xFFFFFFFF:
		return 4
	default:
		n := 5
		for shift := uint(40); shift < 64 && (v>>shift) != 0; shift += 8 {
			n++
		}
		return n
	}
}

// writeConstrainedInt encodes INTEGER(lb..ub) per X.691 §10.5.7 (Aligned PER).
func (w *perWriter) writeConstrainedInt(val, lb, ub uint64) error {
	if ub < lb {
		return fmt.Errorf(core.Tr("PER 整数范围非法: [%d..%d]", "Invalid PER integer range: [%d..%d]"), lb, ub)
	}
	if val < lb || val > ub {
		return fmt.Errorf(core.Tr("PER 整数 %d 超出约束 [%d..%d]", "PER integer %d out of range [%d..%d]"), val, lb, ub)
	}
	span := ub - lb
	if span == 0 {
		return nil
	}
	v := val - lb
	switch {
	case span < 255: // range 2..255 -> unaligned minimal bits
		n := bitsNeededForRange(span + 1)
		w.writeBits(v, n)
	case span == 255: // range == 256 -> octet-aligned 1 byte
		w.writeByteAligned(byte(v))
	case span <= 65535: // range 257..65536 -> octet-aligned 2 bytes
		w.writeBytesAligned([]byte{byte(v >> 8), byte(v)})
	default: // indefinite length determinant constrained to 1..maxOctets
		maxOct := minOctets(span)
		lenBits := bitsNeededForRange(uint64(maxOct))
		k := minOctets(v)
		w.writeBits(uint64(k-1), lenBits)
		w.align()
		for i := k - 1; i >= 0; i-- {
			w.buf = append(w.buf, byte(v>>uint(i*8)))
			w.bitPos += 8
		}
	}
	return nil
}

// writeLength writes an unconstrained length determinant per X.691 §10.9.3.
func (w *perWriter) writeLength(n int) error {
	if n < 0 {
		return fmt.Errorf(core.Tr("PER 长度不能为负: %d", "PER length cannot be negative: %d"), n)
	}
	w.align()
	switch {
	case n <= 127:
		w.writeByteAligned(byte(n))
	case n <= 16383:
		w.writeBytesAligned([]byte{byte(0x80 | (n >> 8)), byte(n)})
	default:
		return fmt.Errorf(core.Tr("PER 长度超过单帧上限: %d", "PER length exceeds single-fragment limit: %d"), n)
	}
	return nil
}

// writeNormallySmall encodes a normally small non-negative whole number per X.691 §10.6.
func (w *perWriter) writeNormallySmall(v uint64) error {
	if v <= 63 {
		w.writeBit(false)
		w.writeBits(v, 6)
		return nil
	}
	w.writeBit(true)
	k := minOctets(v)
	if err := w.writeLength(k); err != nil {
		return err
	}
	for i := k - 1; i >= 0; i-- {
		w.buf = append(w.buf, byte(v>>uint(i*8)))
		w.bitPos += 8
	}
	return nil
}

// writeOpenType encodes an open type field (X.691 §10.2). Empty encodings become 1 byte 0x00.
func (w *perWriter) writeOpenType(sub []byte) error {
	if len(sub) == 0 {
		sub = []byte{0x00}
	}
	if err := w.writeLength(len(sub)); err != nil {
		return err
	}
	w.writeBytesAligned(sub)
	return nil
}

// writeExtAdditions encodes an extensible SEQUENCE's extension bitmap + present open types.
func (w *perWriter) writeExtAdditions(extPayloads [][]byte) error {
	// Trim trailing nil entries so bitmap stops at the last present extension.
	last := -1
	for i, p := range extPayloads {
		if p != nil {
			last = i
		}
	}
	if last < 0 {
		return nil
	}
	count := last + 1
	if err := w.writeNormallySmall(uint64(count - 1)); err != nil {
		return err
	}
	for i := 0; i < count; i++ {
		w.writeBit(extPayloads[i] != nil)
	}
	for i := 0; i < count; i++ {
		if extPayloads[i] != nil {
			if err := w.writeOpenType(extPayloads[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *perWriter) writeFixedOctetString(b []byte, size int) error {
	if len(b) != size {
		return fmt.Errorf(core.Tr("PER 固定八位位组长度不匹配: 期望 %d 实际 %d", "PER fixed octet string length mismatch: want %d got %d"), size, len(b))
	}
	if size <= 2 {
		for _, v := range b {
			w.writeBits(uint64(v), 8)
		}
		return nil
	}
	w.writeBytesAligned(b)
	return nil
}

func (w *perWriter) writeConstrainedOctetString(b []byte, lb, ub uint64) error {
	if uint64(len(b)) < lb || uint64(len(b)) > ub {
		return fmt.Errorf(core.Tr("PER OCTET STRING 长度 %d 超出 [%d..%d]", "PER OCTET STRING length %d out of [%d..%d]"), len(b), lb, ub)
	}
	if err := w.writeConstrainedInt(uint64(len(b)), lb, ub); err != nil {
		return err
	}
	w.writeBytesAligned(b)
	return nil
}

func (w *perWriter) writeOID(oid string) error {
	parts := strings.Split(strings.TrimSpace(oid), ".")
	if len(parts) < 2 {
		return fmt.Errorf(core.Tr("非法 OID: %s", "Invalid OID: %s"), oid)
	}
	arcs := make([]uint64, len(parts))
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return fmt.Errorf(core.Tr("非法 OID 分量 %q: %v", "Invalid OID arc %q: %v"), p, err)
		}
		arcs[i] = v
	}
	if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
		return fmt.Errorf(core.Tr("OID 首两弧超出 BER 范围: %s", "OID first two arcs out of BER range: %s"), oid)
	}
	content := make([]byte, 0, len(arcs)+2)
	content = append(content, byte(40*arcs[0]+arcs[1]))
	for _, a := range arcs[2:] {
		if a == 0 {
			content = append(content, 0)
			continue
		}
		var tmp [10]byte
		n := 0
		for a > 0 {
			tmp[n] = byte(a & 0x7F)
			a >>= 7
			n++
		}
		for i := n - 1; i >= 0; i-- {
			b := tmp[i]
			if i > 0 {
				b |= 0x80
			}
			content = append(content, b)
		}
	}
	if err := w.writeLength(len(content)); err != nil {
		return err
	}
	w.writeBytesAligned(content)
	return nil
}

func dialedDigitIndex(c byte) (uint64, bool) {
	for i, ch := range dialedDigitsSorted {
		if ch == c {
			return uint64(i), true
		}
	}
	return 0, false
}

// writeDialledDigits encodes IA5String(SIZE(1..128))(FROM("0123456789#*,")) per X.691 §26.
func (w *perWriter) writeDialledDigits(s string) error {
	if len(s) < 1 || len(s) > 128 {
		return fmt.Errorf(core.Tr("dialledDigits 长度 %d 须在 1..128 之间", "dialledDigits length %d must be 1..128"), len(s))
	}
	if err := w.writeConstrainedInt(uint64(len(s)), 1, 128); err != nil {
		return err
	}
	// ub*b = 128*4 = 512 >= 16 -> octet-align before writing 4-bit characters.
	w.align()
	for i := 0; i < len(s); i++ {
		idx, ok := dialedDigitIndex(s[i])
		if !ok {
			return fmt.Errorf(core.Tr("dialledDigits 含非法字符 %q", "dialledDigits contains invalid char %q"), s[i])
		}
		w.writeBits(idx, 4)
	}
	return nil
}

// writeBMPString encodes BMPString(SIZE(lb..ub)) using 16-bit big-endian UCS-2/UTF-16 code units.
func (w *perWriter) writeBMPString(s string, lb, ub uint64) error {
	u16 := utf16.Encode([]rune(s))
	if uint64(len(u16)) < lb || uint64(len(u16)) > ub {
		return fmt.Errorf(core.Tr("BMPString 长度 %d 超出 [%d..%d]", "BMPString length %d out of [%d..%d]"), len(u16), lb, ub)
	}
	if err := w.writeConstrainedInt(uint64(len(u16)), lb, ub); err != nil {
		return err
	}
	w.align()
	for _, ch := range u16 {
		w.buf = append(w.buf, byte(ch>>8), byte(ch))
		w.bitPos += 16
	}
	return nil
}

// writeIA5String encodes IA5String(SIZE(lb..ub)) (8 bits per char in Aligned PER).
func (w *perWriter) writeIA5String(s string, lb, ub uint64) error {
	if uint64(len(s)) < lb || uint64(len(s)) > ub {
		return fmt.Errorf(core.Tr("IA5String 长度 %d 超出 [%d..%d]", "IA5String length %d out of [%d..%d]"), len(s), lb, ub)
	}
	if err := w.writeConstrainedInt(uint64(len(s)), lb, ub); err != nil {
		return err
	}
	w.writeBytesAligned([]byte(s))
	return nil
}

// ---- Reader ----

type perReader struct {
	buf    []byte
	bitPos int
}

func newPERReader(b []byte) *perReader {
	return &perReader{buf: b}
}

func (r *perReader) remainingBits() int {
	return len(r.buf)*8 - r.bitPos
}

func (r *perReader) readBit() (bool, error) {
	if r.bitPos >= len(r.buf)*8 {
		return false, errors.New(core.Tr("PER 解码越界（位不足）", "PER decode truncated (out of bits)"))
	}
	byteIdx := r.bitPos >> 3
	bitOff := uint(7 - (r.bitPos & 7))
	v := ((r.buf[byteIdx] >> bitOff) & 1) != 0
	r.bitPos++
	return v, nil
}

func (r *perReader) readBits(n int) (uint64, error) {
	if n < 0 || n > 64 {
		return 0, fmt.Errorf(core.Tr("PER 读取位数非法: %d", "Invalid PER bit count: %d"), n)
	}
	if r.remainingBits() < n {
		return 0, fmt.Errorf(core.Tr("PER 解码越界: 需要 %d bit 剩余 %d bit", "PER decode truncated: need %d bits, have %d"), n, r.remainingBits())
	}
	var out uint64
	for i := 0; i < n; i++ {
		b, err := r.readBit()
		if err != nil {
			return 0, err
		}
		out <<= 1
		if b {
			out |= 1
		}
	}
	return out, nil
}

func (r *perReader) align() {
	rem := r.bitPos & 7
	if rem != 0 {
		r.bitPos += 8 - rem
	}
}

func (r *perReader) readByteAligned() (byte, error) {
	r.align()
	idx := r.bitPos >> 3
	if idx >= len(r.buf) {
		return 0, errors.New(core.Tr("PER 解码越界（字节不足）", "PER decode truncated (out of bytes)"))
	}
	r.bitPos += 8
	return r.buf[idx], nil
}

func (r *perReader) readBytesAligned(n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf(core.Tr("PER 字节数非法: %d", "Invalid PER byte count: %d"), n)
	}
	r.align()
	idx := r.bitPos >> 3
	if idx+n > len(r.buf) {
		return nil, fmt.Errorf(core.Tr("PER 解码越界: 需要 %d B 剩余 %d B", "PER decode truncated: need %d B, have %d B"), n, len(r.buf)-idx)
	}
	out := make([]byte, n)
	copy(out, r.buf[idx:idx+n])
	r.bitPos += n * 8
	return out, nil
}

func (r *perReader) readConstrainedInt(lb, ub uint64) (uint64, error) {
	if ub < lb {
		return 0, fmt.Errorf(core.Tr("PER 整数范围非法: [%d..%d]", "Invalid PER integer range: [%d..%d]"), lb, ub)
	}
	span := ub - lb
	if span == 0 {
		return lb, nil
	}
	var v uint64
	switch {
	case span < 255:
		n := bitsNeededForRange(span + 1)
		var err error
		v, err = r.readBits(n)
		if err != nil {
			return 0, err
		}
	case span == 255:
		b, err := r.readByteAligned()
		if err != nil {
			return 0, err
		}
		v = uint64(b)
	case span <= 65535:
		bs, err := r.readBytesAligned(2)
		if err != nil {
			return 0, err
		}
		v = uint64(bs[0])<<8 | uint64(bs[1])
	default:
		maxOct := minOctets(span)
		lenBits := bitsNeededForRange(uint64(maxOct))
		kMinus1, err := r.readBits(lenBits)
		if err != nil {
			return 0, err
		}
		k := int(kMinus1) + 1
		if k > maxOct {
			return 0, fmt.Errorf(core.Tr("PER 整数字节数超限: %d > %d", "PER integer octet count out of range: %d > %d"), k, maxOct)
		}
		bs, err := r.readBytesAligned(k)
		if err != nil {
			return 0, err
		}
		for _, b := range bs {
			v = (v << 8) | uint64(b)
		}
	}
	if v > span {
		return 0, fmt.Errorf(core.Tr("PER 解码整数越界: %d > span %d", "Decoded PER integer out of range: %d > span %d"), v, span)
	}
	return lb + v, nil
}

func (r *perReader) readLength() (int, error) {
	b0, err := r.readByteAligned()
	if err != nil {
		return 0, err
	}
	if b0&0x80 == 0 {
		return int(b0), nil
	}
	if b0&0xC0 == 0x80 {
		b1, err := r.readByteAligned()
		if err != nil {
			return 0, err
		}
		return int(b0&0x3F)<<8 | int(b1), nil
	}
	return 0, fmt.Errorf(core.Tr("不支持的 PER 分片长度头: 0x%02X", "Unsupported PER fragmented length header: 0x%02X"), b0)
}

func (r *perReader) readNormallySmall() (uint64, error) {
	big, err := r.readBit()
	if err != nil {
		return 0, err
	}
	if !big {
		return r.readBits(6)
	}
	k, err := r.readLength()
	if err != nil {
		return 0, err
	}
	if k < 1 || k > 8 {
		return 0, fmt.Errorf(core.Tr("PER normally-small 长度非法: %d", "Invalid PER normally-small length: %d"), k)
	}
	bs, err := r.readBytesAligned(k)
	if err != nil {
		return 0, err
	}
	var v uint64
	for _, b := range bs {
		v = (v << 8) | uint64(b)
	}
	return v, nil
}

func (r *perReader) readOpenType() ([]byte, error) {
	n, err := r.readLength()
	if err != nil {
		return nil, err
	}
	return r.readBytesAligned(n)
}

func (r *perReader) readExtBitmap() ([]bool, error) {
	nMinus1, err := r.readNormallySmall()
	if err != nil {
		return nil, err
	}
	if nMinus1 > 255 {
		return nil, fmt.Errorf(core.Tr("PER 扩展位图过大: %d", "PER extension bitmap too large: %d"), nMinus1+1)
	}
	count := int(nMinus1) + 1
	bm := make([]bool, count)
	for i := 0; i < count; i++ {
		bm[i], err = r.readBit()
		if err != nil {
			return nil, err
		}
	}
	return bm, nil
}

func (r *perReader) readExtAdditions() ([][]byte, error) {
	bm, err := r.readExtBitmap()
	if err != nil {
		return nil, err
	}
	out := make([][]byte, len(bm))
	for i, present := range bm {
		if !present {
			continue
		}
		ot, err := r.readOpenType()
		if err != nil {
			return nil, err
		}
		out[i] = ot
	}
	return out, nil
}

func (r *perReader) readFixedOctetString(size int) ([]byte, error) {
	if size <= 2 {
		out := make([]byte, size)
		for i := 0; i < size; i++ {
			v, err := r.readBits(8)
			if err != nil {
				return nil, err
			}
			out[i] = byte(v)
		}
		return out, nil
	}
	return r.readBytesAligned(size)
}

func (r *perReader) readConstrainedOctetString(lb, ub uint64) ([]byte, error) {
	n, err := r.readConstrainedInt(lb, ub)
	if err != nil {
		return nil, err
	}
	return r.readBytesAligned(int(n))
}

func (r *perReader) readOID() (string, error) {
	n, err := r.readLength()
	if err != nil {
		return "", err
	}
	if n < 1 {
		return "", errors.New(core.Tr("PER OID 内容为空", "PER OID content is empty"))
	}
	bs, err := r.readBytesAligned(n)
	if err != nil {
		return "", err
	}
	var arcs []string
	first := bs[0]
	var a0, a1 uint64
	if first < 40 {
		a0, a1 = 0, uint64(first)
	} else if first < 80 {
		a0, a1 = 1, uint64(first-40)
	} else {
		a0, a1 = 2, uint64(first-80)
	}
	arcs = append(arcs, strconv.FormatUint(a0, 10), strconv.FormatUint(a1, 10))
	i := 1
	for i < len(bs) {
		var val uint64
		terminated := false
		for i < len(bs) {
			b := bs[i]
			i++
			val = (val << 7) | uint64(b&0x7F)
			if b&0x80 == 0 {
				terminated = true
				break
			}
		}
		if !terminated {
			return "", errors.New(core.Tr("PER OID VLQ 截断", "PER OID VLQ truncated"))
		}
		arcs = append(arcs, strconv.FormatUint(val, 10))
	}
	return strings.Join(arcs, "."), nil
}

func (r *perReader) readDialledDigits() (string, error) {
	n, err := r.readConstrainedInt(1, 128)
	if err != nil {
		return "", err
	}
	r.align()
	out := make([]byte, n)
	for i := uint64(0); i < n; i++ {
		idx, err := r.readBits(4)
		if err != nil {
			return "", err
		}
		if int(idx) >= len(dialedDigitsSorted) {
			return "", fmt.Errorf(core.Tr("dialledDigits 索引越界: %d", "dialledDigits index out of range: %d"), idx)
		}
		out[i] = dialedDigitsSorted[idx]
	}
	return string(out), nil
}

func (r *perReader) readBMPString(lb, ub uint64) (string, error) {
	n, err := r.readConstrainedInt(lb, ub)
	if err != nil {
		return "", err
	}
	bs, err := r.readBytesAligned(int(n) * 2)
	if err != nil {
		return "", err
	}
	u16 := make([]uint16, n)
	for i := uint64(0); i < n; i++ {
		u16[i] = uint16(bs[i*2])<<8 | uint16(bs[i*2+1])
	}
	return string(utf16.Decode(u16)), nil
}

func (r *perReader) readIA5String(lb, ub uint64) (string, error) {
	n, err := r.readConstrainedInt(lb, ub)
	if err != nil {
		return "", err
	}
	bs, err := r.readBytesAligned(int(n))
	if err != nil {
		return "", err
	}
	return string(bs), nil
}

func (r *perReader) readBitmap(n int) ([]bool, error) {
	bm := make([]bool, n)
	for i := 0; i < n; i++ {
		b, err := r.readBit()
		if err != nil {
			return nil, err
		}
		bm[i] = b
	}
	return bm, nil
}
