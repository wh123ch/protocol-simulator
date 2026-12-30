package mms

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

// ASN.1 BER tag classes.
const (
	ClassUniversal   byte = 0x00
	ClassApplication byte = 0x40
	ClassContext     byte = 0x80
	ClassPrivate     byte = 0xC0
)

// Universal ASN.1 tag numbers.
const (
	TagBoolean       uint32 = 1
	TagInteger       uint32 = 2
	TagBitString     uint32 = 3
	TagOctetString   uint32 = 4
	TagNull          uint32 = 5
	TagOID           uint32 = 6
	TagExternal      uint32 = 8
	TagUTF8String    uint32 = 12
	TagSequence        uint32 = 16
	TagSet             uint32 = 17
	TagGeneralizedTime uint32 = 24
	TagGraphicString   uint32 = 25
	TagVisibleString   uint32 = 26
)

const maxBERDepth = 32

// TLV represents one decoded BER Tag-Length-Value node.
type TLV struct {
	Class       byte
	Constructed bool
	Number      uint32
	TagBytes    []byte
	Value       []byte
	Raw         []byte
}

// Match reports whether the TLV matches the given class and tag number.
func (t TLV) Match(class byte, num uint32) bool {
	return t.Class == class && t.Number == num
}

// EncodeTag encodes an ASN.1 BER tag (single-byte for number < 31, multi-byte otherwise).
func EncodeTag(class byte, constructed bool, num uint32) []byte {
	b0 := class & 0xC0
	if constructed {
		b0 |= 0x20
	}
	if num < 31 {
		return []byte{b0 | byte(num)}
	}
	out := []byte{b0 | 0x1F}
	var rev []byte
	for num > 0 {
		rev = append(rev, byte(num&0x7F))
		num >>= 7
	}
	for i := len(rev) - 1; i >= 0; i-- {
		b := rev[i]
		if i > 0 {
			b |= 0x80
		}
		out = append(out, b)
	}
	return out
}

// EncodeLength encodes a definite BER length.
func EncodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var rev [4]byte
	i := 0
	v := uint32(n)
	for v > 0 {
		rev[i] = byte(v & 0xFF)
		v >>= 8
		i++
	}
	out := make([]byte, 1+i)
	out[0] = 0x80 | byte(i)
	for j := 0; j < i; j++ {
		out[1+j] = rev[i-1-j]
	}
	return out
}

// EncodeTLV wraps value with the given BER tag bytes and definite length.
func EncodeTLV(tagBytes, value []byte) []byte {
	lenBytes := EncodeLength(len(value))
	out := make([]byte, 0, len(tagBytes)+len(lenBytes)+len(value))
	out = append(out, tagBytes...)
	out = append(out, lenBytes...)
	out = append(out, value...)
	return out
}

// EncodeContext wraps value with a context-specific BER tag.
func EncodeContext(num uint32, constructed bool, value []byte) []byte {
	return EncodeTLV(EncodeTag(ClassContext, constructed, num), value)
}

// EncodeUniversal wraps value with a universal BER tag.
func EncodeUniversal(num uint32, constructed bool, value []byte) []byte {
	return EncodeTLV(EncodeTag(ClassUniversal, constructed, num), value)
}

// EncodeApplication wraps value with an application-specific BER tag.
func EncodeApplication(num uint32, constructed bool, value []byte) []byte {
	return EncodeTLV(EncodeTag(ClassApplication, constructed, num), value)
}

// EncodeConcat concatenates multiple byte slices.
func EncodeConcat(parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// EncodeSeq encodes a UNIVERSAL SEQUENCE (0x30).
func EncodeSeq(parts ...[]byte) []byte {
	return EncodeUniversal(TagSequence, true, EncodeConcat(parts...))
}

// EncodeSet encodes a UNIVERSAL SET (0x31).
func EncodeSet(parts ...[]byte) []byte {
	return EncodeUniversal(TagSet, true, EncodeConcat(parts...))
}

// DecodeTLV decodes one BER TLV from the start of data, returning the TLV and bytes consumed.
func DecodeTLV(data []byte) (TLV, int, error) {
	if len(data) == 0 {
		return TLV{}, 0, errors.New(core.Tr("BER 数据为空", "BER data is empty"))
	}
	pos := 0
	b0 := data[pos]
	pos++
	class := b0 & 0xC0
	constructed := (b0 & 0x20) != 0
	num := uint32(b0 & 0x1F)
	if num == 0x1F {
		num = 0
		for {
			if pos >= len(data) {
				return TLV{}, 0, errors.New(core.Tr("BER 长标签越界", "BER long tag out of bounds"))
			}
			b := data[pos]
			pos++
			if num > (math.MaxUint32 >> 7) {
				return TLV{}, 0, errors.New(core.Tr("BER 标签号溢出", "BER tag number overflow"))
			}
			num = (num << 7) | uint32(b&0x7F)
			if b&0x80 == 0 {
				break
			}
		}
	}
	tagBytes := data[:pos]

	if pos >= len(data) {
		return TLV{}, 0, errors.New(core.Tr("BER 缺少长度字节", "BER missing length byte"))
	}
	lb := data[pos]
	pos++

	if lb == 0x80 {
		// Indefinite length (allowed in BER constructed encodings).
		if !constructed {
			return TLV{}, 0, errors.New(core.Tr("BER 原始类型不支持不定长编码", "BER primitive type does not support indefinite length"))
		}
		valStart := pos
		cur := pos
		for {
			if cur+2 > len(data) {
				return TLV{}, 0, errors.New(core.Tr("BER 不定长缺少结束符 00 00", "BER indefinite length missing EOC 00 00"))
			}
			if data[cur] == 0x00 && data[cur+1] == 0x00 {
				return TLV{
					Class:       class,
					Constructed: constructed,
					Number:      num,
					TagBytes:    tagBytes,
					Value:       data[valStart:cur],
					Raw:         data[:cur+2],
				}, cur + 2, nil
			}
			_, consumed, err := DecodeTLV(data[cur:])
			if err != nil {
				return TLV{}, 0, err
			}
			cur += consumed
		}
	}

	var length int
	if lb < 0x80 {
		length = int(lb)
	} else {
		nBytes := int(lb & 0x7F)
		if nBytes == 0 || nBytes > 4 {
			return TLV{}, 0, fmt.Errorf(core.Tr("BER 长度字节数非法: %d", "Invalid BER length byte count: %d"), nBytes)
		}
		if pos+nBytes > len(data) {
			return TLV{}, 0, errors.New(core.Tr("BER 长度字段越界", "BER length field out of bounds"))
		}
		var u uint32
		for i := 0; i < nBytes; i++ {
			u = (u << 8) | uint32(data[pos+i])
		}
		pos += nBytes
		if u > uint32(len(data)-pos) {
			return TLV{}, 0, fmt.Errorf(core.Tr("BER 值长度越界: need=%d avail=%d", "BER value length out of bounds: need=%d avail=%d"), u, len(data)-pos)
		}
		length = int(u)
	}

	if pos+length > len(data) {
		return TLV{}, 0, fmt.Errorf(core.Tr("BER 值越界: need=%d avail=%d", "BER value out of bounds: need=%d avail=%d"), length, len(data)-pos)
	}
	end := pos + length
	return TLV{
		Class:       class,
		Constructed: constructed,
		Number:      num,
		TagBytes:    tagBytes,
		Value:       data[pos:end],
		Raw:         data[:end],
	}, end, nil
}

// DecodeAllTLVs parses all consecutive TLVs within data.
func DecodeAllTLVs(data []byte) ([]TLV, error) {
	var out []TLV
	pos := 0
	for pos < len(data) {
		tlv, n, err := DecodeTLV(data[pos:])
		if err != nil {
			return nil, err
		}
		out = append(out, tlv)
		pos += n
	}
	return out, nil
}

// --- Primitive BER Value Encoders / Decoders ---

func EncodeBool(v bool) []byte {
	if v {
		return []byte{0x01}
	}
	return []byte{0x00}
}

func DecodeBool(b []byte) bool {
	return len(b) > 0 && b[0] != 0
}

// EncodeInt encodes a signed integer in minimal two's-complement BER content bytes.
func EncodeInt(v int64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	i := 0
	for i < 7 {
		if (buf[i] == 0x00 && buf[i+1]&0x80 == 0) || (buf[i] == 0xFF && buf[i+1]&0x80 != 0) {
			i++
		} else {
			break
		}
	}
	return buf[i:]
}

func DecodeInt(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	var v int64
	if b[0]&0x80 != 0 {
		v = -1
	}
	for _, x := range b {
		v = (v << 8) | int64(x)
	}
	return v
}

// EncodeUint encodes a non-negative integer using minimal BER unsigned content bytes (leading 0x00 if MSB set).
func EncodeUint(v uint64) []byte {
	var buf [9]byte
	binary.BigEndian.PutUint64(buf[1:], v)
	i := 1
	for i < 8 && buf[i] == 0x00 {
		i++
	}
	if buf[i]&0x80 != 0 {
		i--
	}
	return buf[i:]
}

func DecodeUint(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v
}

// EncodeBitString encodes a bit string given as a '0'/'1' string into BER content ([padding][bytes...]).
func EncodeBitString(bits string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", "_", "", "\t", "").Replace(bits)
	if len(cleaned) == 0 {
		return []byte{0x00}, nil
	}
	padding := (8 - (len(cleaned) % 8)) % 8
	nBytes := (len(cleaned) + 7) / 8
	out := make([]byte, 1+nBytes)
	out[0] = byte(padding)
	for i, ch := range cleaned {
		switch ch {
		case '1':
			out[1+i/8] |= 1 << uint(7-(i%8))
		case '0':
		default:
			return nil, fmt.Errorf(core.Tr("位串包含非法字符: %q", "Bit string contains invalid char: %q"), ch)
		}
	}
	return out, nil
}

// EncodeBitStringBytes encodes raw packed bit-string bytes with explicit unused-bit count.
func EncodeBitStringBytes(unusedBits uint8, payload []byte) []byte {
	out := make([]byte, 1+len(payload))
	out[0] = unusedBits
	copy(out[1:], payload)
	return out
}

// DecodeBitString decodes BER bit-string content into a '0'/'1' string and unused bit count.
func DecodeBitString(b []byte) (string, uint8, error) {
	if len(b) == 0 {
		return "", 0, errors.New(core.Tr("BIT STRING 内容为空", "BIT STRING content is empty"))
	}
	pad := b[0]
	if pad > 7 {
		return "", 0, fmt.Errorf(core.Tr("BIT STRING padding 非法: %d", "Invalid BIT STRING padding: %d"), pad)
	}
	if len(b) == 1 {
		return "", 0, nil
	}
	totalBits := (len(b)-1)*8 - int(pad)
	var sb strings.Builder
	sb.Grow(totalBits)
	for i := 0; i < totalBits; i++ {
		if b[1+i/8]&(1<<uint(7-(i%8))) != 0 {
			sb.WriteByte('1')
		} else {
			sb.WriteByte('0')
		}
	}
	return sb.String(), pad, nil
}

// EncodeMMSFloat32 encodes IEEE 754 float32 in ISO 9506 FloatingPoint format (0x08 + 4 BE bytes).
func EncodeMMSFloat32(v float32) []byte {
	var buf [5]byte
	buf[0] = 0x08
	binary.BigEndian.PutUint32(buf[1:], math.Float32bits(v))
	return buf[:]
}

// EncodeMMSFloat64 encodes IEEE 754 float64 in ISO 9506 FloatingPoint format (0x0B + 8 BE bytes).
func EncodeMMSFloat64(v float64) []byte {
	var buf [9]byte
	buf[0] = 0x0B
	binary.BigEndian.PutUint64(buf[1:], math.Float64bits(v))
	return buf[:]
}

// DecodeMMSFloat decodes ISO 9506 FloatingPoint content (returns value and bitWidth 32 or 64).
func DecodeMMSFloat(b []byte) (float64, int, error) {
	if len(b) == 5 && b[0] == 0x08 {
		return float64(math.Float32frombits(binary.BigEndian.Uint32(b[1:5]))), 32, nil
	}
	if len(b) == 9 && b[0] == 0x0B {
		return math.Float64frombits(binary.BigEndian.Uint64(b[1:9])), 64, nil
	}
	return 0, 0, fmt.Errorf(core.Tr("不支持的 MMS FloatingPoint 编码 (len=%d)", "Unsupported MMS FloatingPoint encoding (len=%d)"), len(b))
}

// EncodeOID encodes dotted OID string (e.g. "1.0.9506.2.1") into BER content bytes.
func EncodeOID(oid string) ([]byte, error) {
	parts := strings.Split(strings.TrimSpace(oid), ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf(core.Tr("OID 至少需要 2 段: %q", "OID requires at least 2 arcs: %q"), oid)
	}
	nums := make([]uint64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(strings.TrimSpace(p), 10, 64)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("OID 段非法 %q: %w", "Invalid OID arc %q: %w"), p, err)
		}
		nums[i] = n
	}
	if nums[0] > 2 || (nums[0] < 2 && nums[1] >= 40) {
		return nil, fmt.Errorf(core.Tr("OID 前两段非法: %q", "Invalid first two OID arcs: %q"), oid)
	}
	var buf bytes.Buffer
	writeBase128(&buf, nums[0]*40+nums[1])
	for i := 2; i < len(nums); i++ {
		writeBase128(&buf, nums[i])
	}
	return buf.Bytes(), nil
}

func writeBase128(buf *bytes.Buffer, v uint64) {
	if v == 0 {
		buf.WriteByte(0)
		return
	}
	var tmp [10]byte
	i := 0
	for v > 0 {
		tmp[i] = byte(v & 0x7F)
		v >>= 7
		i++
	}
	for j := i - 1; j >= 0; j-- {
		b := tmp[j]
		if j > 0 {
			b |= 0x80
		}
		buf.WriteByte(b)
	}
}

// DecodeOID decodes BER OID content bytes into a dotted string.
func DecodeOID(b []byte) (string, error) {
	if len(b) == 0 {
		return "", errors.New(core.Tr("OID 内容为空", "OID content is empty"))
	}
	var arcs []uint64
	var cur uint64
	first := true
	for _, x := range b {
		cur = (cur << 7) | uint64(x&0x7F)
		if x&0x80 == 0 {
			if first {
				if cur < 40 {
					arcs = append(arcs, 0, cur)
				} else if cur < 80 {
					arcs = append(arcs, 1, cur-40)
				} else {
					arcs = append(arcs, 2, cur-80)
				}
				first = false
			} else {
				arcs = append(arcs, cur)
			}
			cur = 0
		}
	}
	parts := make([]string, len(arcs))
	for i, a := range arcs {
		parts[i] = strconv.FormatUint(a, 10)
	}
	return strings.Join(parts, "."), nil
}

// EncodeUtcTime encodes a Go time.Time into 8-byte IEC 61850 UtcTime.
func EncodeUtcTime(t time.Time) []byte {
	utc := t.UTC()
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[0:4], uint32(utc.Unix()))
	frac := uint32((float64(utc.Nanosecond()) / 1e9) * float64(1<<24))
	buf[4] = byte(frac >> 16)
	buf[5] = byte(frac >> 8)
	buf[6] = byte(frac)
	buf[7] = 0x0A // time accuracy class 10 (typical clock sync)
	return buf[:]
}

// DecodeUtcTime decodes 8-byte IEC 61850 UtcTime into RFC3339Milli string.
func DecodeUtcTime(b []byte) (string, error) {
	if len(b) != 8 {
		return "", fmt.Errorf(core.Tr("UtcTime 长度应为 8 字节，实际 %d", "UtcTime must be 8 bytes, got %d"), len(b))
	}
	sec := int64(binary.BigEndian.Uint32(b[0:4]))
	frac := (uint32(b[4]) << 16) | (uint32(b[5]) << 8) | uint32(b[6])
	nsec := int64((float64(frac) / float64(1<<24)) * 1e9)
	t := time.Unix(sec, nsec).UTC()
	return t.Format("2006-01-02T15:04:05.000Z"), nil
}

// FormatHex returns uppercase space-separated hex.
func FormatHex(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	s := strings.ToUpper(hex.EncodeToString(data))
	var b strings.Builder
	b.Grow(len(data)*3 - 1)
	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s[i : i+2])
	}
	return b.String()
}

// ParseHexString parses a hex string ignoring whitespace, dashes, colons, commas, and 0x prefixes.
func ParseHexString(input string) ([]byte, error) {
	replacer := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", "-", "", ":", "", ",", "", "0x", "", "0X", "")
	cleaned := replacer.Replace(strings.TrimSpace(input))
	if len(cleaned) == 0 {
		return nil, errors.New(core.Tr("十六进制报文不能为空", "Hex payload cannot be empty"))
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("十六进制字符串长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}
