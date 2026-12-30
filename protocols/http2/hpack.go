package http2

import (
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

// RFC 7541 Appendix A: Static Table (61 entries, 1-indexed).
var hpackStaticTable = [61]HeaderField{
	{Name: ":authority", Value: ""},
	{Name: ":method", Value: "GET"},
	{Name: ":method", Value: "POST"},
	{Name: ":path", Value: "/"},
	{Name: ":path", Value: "/index.html"},
	{Name: ":scheme", Value: "http"},
	{Name: ":scheme", Value: "https"},
	{Name: ":status", Value: "200"},
	{Name: ":status", Value: "204"},
	{Name: ":status", Value: "206"},
	{Name: ":status", Value: "304"},
	{Name: ":status", Value: "400"},
	{Name: ":status", Value: "404"},
	{Name: ":status", Value: "500"},
	{Name: "accept-charset", Value: ""},
	{Name: "accept-encoding", Value: "gzip, deflate"},
	{Name: "accept-language", Value: ""},
	{Name: "accept-ranges", Value: ""},
	{Name: "accept", Value: ""},
	{Name: "access-control-allow-origin", Value: ""},
	{Name: "age", Value: ""},
	{Name: "allow", Value: ""},
	{Name: "authorization", Value: ""},
	{Name: "cache-control", Value: ""},
	{Name: "content-disposition", Value: ""},
	{Name: "content-encoding", Value: ""},
	{Name: "content-language", Value: ""},
	{Name: "content-length", Value: ""},
	{Name: "content-location", Value: ""},
	{Name: "content-range", Value: ""},
	{Name: "content-type", Value: ""},
	{Name: "cookie", Value: ""},
	{Name: "date", Value: ""},
	{Name: "etag", Value: ""},
	{Name: "expect", Value: ""},
	{Name: "expires", Value: ""},
	{Name: "from", Value: ""},
	{Name: "host", Value: ""},
	{Name: "if-match", Value: ""},
	{Name: "if-modified-since", Value: ""},
	{Name: "if-none-match", Value: ""},
	{Name: "if-range", Value: ""},
	{Name: "if-unmodified-since", Value: ""},
	{Name: "last-modified", Value: ""},
	{Name: "link", Value: ""},
	{Name: "location", Value: ""},
	{Name: "max-forwards", Value: ""},
	{Name: "proxy-authenticate", Value: ""},
	{Name: "proxy-authorization", Value: ""},
	{Name: "range", Value: ""},
	{Name: "referer", Value: ""},
	{Name: "refresh", Value: ""},
	{Name: "retry-after", Value: ""},
	{Name: "server", Value: ""},
	{Name: "set-cookie", Value: ""},
	{Name: "strict-transport-security", Value: ""},
	{Name: "transfer-encoding", Value: ""},
	{Name: "user-agent", Value: ""},
	{Name: "vary", Value: ""},
	{Name: "via", Value: ""},
	{Name: "www-authenticate", Value: ""},
}

// RFC 7541 Appendix B: Huffman Code Table (0..255 + EOS 256).
var huffmanCodes = [257]uint32{
	0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
	0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
	0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
	0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
	0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa,
	0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
	0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
	0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc,
	0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
	0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
	0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
	0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22,
	0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
	0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
	0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
	0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc,
	0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
	0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf,
	0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
	0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
	0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde,
	0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec,
	0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef,
	0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
	0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
	0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
	0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
	0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
	0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
	0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4,
	0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea,
	0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
	0x3fffffff, // EOS (256)
}

var huffmanCodeLen = [257]uint8{
	13, 23, 28, 28, 28, 28, 28, 28,
	28, 24, 30, 28, 28, 30, 28, 28,
	28, 28, 28, 28, 28, 28, 30, 28,
	28, 28, 28, 28, 28, 28, 28, 28,
	6, 10, 10, 12, 13, 6, 8, 11,
	10, 10, 8, 11, 8, 6, 6, 6,
	5, 5, 5, 6, 6, 6, 6, 6,
	6, 6, 7, 8, 15, 6, 12, 10,
	13, 6, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7,
	8, 7, 8, 13, 19, 13, 14, 6,
	15, 5, 6, 5, 6, 5, 6, 6,
	6, 5, 7, 7, 6, 6, 6, 5,
	6, 7, 6, 5, 5, 6, 7, 7,
	7, 7, 7, 15, 11, 14, 13, 28,
	20, 22, 20, 20, 22, 22, 22, 23,
	22, 23, 23, 23, 23, 23, 24, 23,
	24, 24, 22, 23, 24, 23, 23, 23,
	23, 21, 22, 23, 22, 23, 23, 24,
	22, 21, 20, 22, 22, 23, 23, 21,
	23, 22, 22, 24, 21, 22, 23, 23,
	21, 21, 22, 21, 23, 22, 23, 23,
	20, 22, 22, 22, 23, 22, 22, 23,
	26, 26, 20, 19, 22, 23, 22, 25,
	26, 26, 26, 27, 27, 26, 24, 25,
	19, 21, 26, 27, 27, 26, 27, 24,
	21, 21, 26, 26, 28, 27, 27, 27,
	20, 24, 20, 21, 22, 21, 21, 23,
	22, 22, 25, 25, 24, 24, 26, 23,
	26, 27, 26, 26, 27, 27, 27, 27,
	27, 28, 27, 27, 27, 27, 27, 26,
	30, // EOS (256)
}

type huffNode struct {
	children [2]*huffNode
	sym      int // -1 for internal node, 0..256 for leaf
}

var huffRoot *huffNode

func init() {
	root := &huffNode{sym: -1}
	for sym := 0; sym <= 256; sym++ {
		code := huffmanCodes[sym]
		bits := int(huffmanCodeLen[sym])
		cur := root
		for i := bits - 1; i >= 0; i-- {
			b := (code >> uint(i)) & 1
			if cur.children[b] == nil {
				cur.children[b] = &huffNode{sym: -1}
			}
			cur = cur.children[b]
		}
		cur.sym = sym
	}
	huffRoot = root
}

// HuffmanEncode encodes raw bytes using the RFC 7541 Appendix B static Huffman code.
func HuffmanEncode(src []byte) []byte {
	var out []byte
	var buf uint64
	var nbits uint8
	for _, b := range src {
		code := uint64(huffmanCodes[b])
		clen := huffmanCodeLen[b]
		buf = (buf << clen) | code
		nbits += clen
		for nbits >= 8 {
			nbits -= 8
			out = append(out, byte(buf>>nbits))
		}
	}
	if nbits > 0 {
		pad := 8 - nbits
		buf = (buf << pad) | ((1 << pad) - 1) // MSB of EOS (all 1s)
		out = append(out, byte(buf))
	}
	return out
}

// HuffmanDecode decodes RFC 7541 Appendix B static Huffman encoded bytes with strict padding checks.
func HuffmanDecode(src []byte) ([]byte, error) {
	out := make([]byte, 0, len(src)*2)
	cur := huffRoot
	var padBits int
	var padAllOnes = true
	for _, b := range src {
		for i := 7; i >= 0; i-- {
			bit := (b >> uint(i)) & 1
			if cur.children[bit] == nil {
				return nil, errors.New(core.Tr("COMPRESSION_ERROR: 非法 Huffman 码字", "COMPRESSION_ERROR: invalid Huffman codeword"))
			}
			cur = cur.children[bit]
			if cur.sym >= 0 {
				if cur.sym == 256 {
					return nil, errors.New(core.Tr("COMPRESSION_ERROR: Huffman 字符串包含 EOS 符号", "COMPRESSION_ERROR: Huffman string contains EOS symbol"))
				}
				out = append(out, byte(cur.sym))
				cur = huffRoot
				padBits = 0
				padAllOnes = true
			} else {
				padBits++
				if bit == 0 {
					padAllOnes = false
				}
			}
		}
	}
	if cur != huffRoot {
		if padBits > 7 {
			return nil, errors.New(core.Tr("COMPRESSION_ERROR: Huffman 填充超过 7 位", "COMPRESSION_ERROR: Huffman padding exceeds 7 bits"))
		}
		if !padAllOnes {
			return nil, errors.New(core.Tr("COMPRESSION_ERROR: Huffman 填充不是 EOS 高位全 1", "COMPRESSION_ERROR: Huffman padding is not all-1 EOS MSB"))
		}
	}
	return out, nil
}

// EncodeHPACKInt appends an RFC 7541 §5.1 integer using prefixBits (1..8) and top-bit pattern prefix.
func EncodeHPACKInt(dst []byte, prefix uint8, prefixBits uint8, val uint64) []byte {
	maxPrefix := uint64((1 << prefixBits) - 1)
	if val < maxPrefix {
		return append(dst, prefix|uint8(val))
	}
	dst = append(dst, prefix|uint8(maxPrefix))
	val -= maxPrefix
	for val >= 128 {
		dst = append(dst, uint8(val%128+128))
		val /= 128
	}
	return append(dst, uint8(val))
}

// DecodeHPACKInt decodes an RFC 7541 §5.1 integer starting at src[0] using prefixBits (1..8).
func DecodeHPACKInt(src []byte, prefixBits uint8) (uint64, int, error) {
	if len(src) == 0 {
		return 0, 0, errors.New(core.Tr("COMPRESSION_ERROR: HPACK 整数数据截断", "COMPRESSION_ERROR: HPACK integer truncated"))
	}
	maxPrefix := uint64((1 << prefixBits) - 1)
	val := uint64(src[0]) & maxPrefix
	if val < maxPrefix {
		return val, 1, nil
	}
	var m uint64
	for i := 1; i < len(src); i++ {
		if i > 10 {
			return 0, i, errors.New(core.Tr("COMPRESSION_ERROR: HPACK 整数编码过长", "COMPRESSION_ERROR: HPACK integer encoding too long"))
		}
		b := src[i]
		add := uint64(b & 0x7F)
		if m >= 64 || (add > ((^uint64(0) - val) >> m)) {
			return 0, i + 1, errors.New(core.Tr("COMPRESSION_ERROR: HPACK 整数溢出", "COMPRESSION_ERROR: HPACK integer overflow"))
		}
		val += add << m
		m += 7
		if b&0x80 == 0 {
			return val, i + 1, nil
		}
	}
	return 0, len(src), errors.New(core.Tr("COMPRESSION_ERROR: HPACK 整数未结束", "COMPRESSION_ERROR: HPACK integer unterminated"))
}

// EncodeHPACKString appends an RFC 7541 §5.2 string literal.
func EncodeHPACKString(dst []byte, s string, useHuffman bool) []byte {
	raw := []byte(s)
	if useHuffman {
		enc := HuffmanEncode(raw)
		if len(enc) < len(raw) {
			dst = EncodeHPACKInt(dst, 0x80, 7, uint64(len(enc)))
			return append(dst, enc...)
		}
	}
	dst = EncodeHPACKInt(dst, 0x00, 7, uint64(len(raw)))
	return append(dst, raw...)
}

// EncodeHPACKStringForceHuffman always encodes with H=1 (used for RFC 7541 Appendix C verification).
func EncodeHPACKStringForceHuffman(dst []byte, s string) []byte {
	enc := HuffmanEncode([]byte(s))
	dst = EncodeHPACKInt(dst, 0x80, 7, uint64(len(enc)))
	return append(dst, enc...)
}

// DecodeHPACKString decodes an RFC 7541 §5.2 string literal.
func DecodeHPACKString(src []byte) (string, int, error) {
	if len(src) == 0 {
		return "", 0, errors.New(core.Tr("COMPRESSION_ERROR: HPACK 字符串长度缺失", "COMPRESSION_ERROR: HPACK string length missing"))
	}
	isHuff := src[0]&0x80 != 0
	n, used, err := DecodeHPACKInt(src, 7)
	if err != nil {
		return "", used, err
	}
	if n > uint64(len(src)-used) {
		return "", len(src), errors.New(core.Tr("COMPRESSION_ERROR: HPACK 字符串越界截断", "COMPRESSION_ERROR: HPACK string truncated out of bounds"))
	}
	data := src[used : used+int(n)]
	if isHuff {
		dec, herr := HuffmanDecode(data)
		if herr != nil {
			return "", used + int(n), herr
		}
		return string(dec), used + int(n), nil
	}
	return string(data), used + int(n), nil
}

// dynamicTable implements RFC 7541 §4 FIFO header table (newest at index 0 -> HPACK index 62).
type dynamicTable struct {
	entries []HeaderField
	size    int
	maxSize int
}

func newDynamicTable(maxSize int) dynamicTable {
	if maxSize < 0 {
		maxSize = 0
	}
	return dynamicTable{maxSize: maxSize}
}

func entrySize(f HeaderField) int {
	return len(f.Name) + len(f.Value) + 32
}

func (dt *dynamicTable) setMaxSize(maxSize int) {
	if maxSize < 0 {
		maxSize = 0
	}
	dt.maxSize = maxSize
	dt.evict()
}

func (dt *dynamicTable) evict() {
	for dt.size > dt.maxSize && len(dt.entries) > 0 {
		last := dt.entries[len(dt.entries)-1]
		dt.size -= entrySize(last)
		dt.entries = dt.entries[:len(dt.entries)-1]
	}
}

func (dt *dynamicTable) add(f HeaderField) {
	es := entrySize(f)
	// RFC 7541 §4.4: copy strings before eviction in case name references an evicted entry.
	copied := HeaderField{Name: strings.Clone(f.Name), Value: strings.Clone(f.Value)}
	for dt.size+es > dt.maxSize && len(dt.entries) > 0 {
		last := dt.entries[len(dt.entries)-1]
		dt.size -= entrySize(last)
		dt.entries = dt.entries[:len(dt.entries)-1]
	}
	if es > dt.maxSize {
		dt.entries = nil
		dt.size = 0
		return
	}
	dt.entries = append([]HeaderField{copied}, dt.entries...)
	dt.size += es
}

func (dt *dynamicTable) lookup(idx int) (HeaderField, bool) {
	if idx >= 1 && idx <= len(hpackStaticTable) {
		return hpackStaticTable[idx-1], true
	}
	di := idx - len(hpackStaticTable) - 1
	if di >= 0 && di < len(dt.entries) {
		return dt.entries[di], true
	}
	return HeaderField{}, false
}

func (dt *dynamicTable) search(name, value string) (idx int, exact bool) {
	for i, f := range hpackStaticTable {
		if f.Name == name {
			if f.Value == value {
				return i + 1, true
			}
			if idx == 0 {
				idx = i + 1
			}
		}
	}
	for i, f := range dt.entries {
		pos := len(hpackStaticTable) + i + 1
		if f.Name == name {
			if f.Value == value {
				return pos, true
			}
			if idx == 0 {
				idx = pos
			}
		}
	}
	return idx, false
}

// HPACKEncoder maintains dynamic table state across header blocks on one direction.
type HPACKEncoder struct {
	dt            dynamicTable
	protocolLimit int
	pendingUpdate bool
	minPending    int
	UseHuffman    bool
}

func NewHPACKEncoder(maxTableSize int, useHuffman bool) *HPACKEncoder {
	return &HPACKEncoder{
		dt:            newDynamicTable(maxTableSize),
		protocolLimit: maxTableSize,
		UseHuffman:    useHuffman,
	}
}

// SetMaxDynamicTableSize updates the encoder's table limit (from peer SETTINGS_HEADER_TABLE_SIZE).
func (e *HPACKEncoder) SetMaxDynamicTableSize(maxSize int) {
	if maxSize < 0 {
		maxSize = 0
	}
	e.protocolLimit = maxSize
	if !e.pendingUpdate || maxSize < e.minPending {
		e.minPending = maxSize
	}
	e.pendingUpdate = true
	e.dt.setMaxSize(maxSize)
}

func (e *HPACKEncoder) DynamicTableSize() int { return e.dt.size }

// Encode encodes a list of header fields into an HPACK header block.
func (e *HPACKEncoder) Encode(fields []HeaderField) []byte {
	var out []byte
	if e.pendingUpdate {
		if e.minPending < e.protocolLimit {
			out = EncodeHPACKInt(out, 0x20, 5, uint64(e.minPending))
		}
		out = EncodeHPACKInt(out, 0x20, 5, uint64(e.protocolLimit))
		e.pendingUpdate = false
	}
	for _, f := range fields {
		name := strings.ToLower(f.Name)
		val := f.Value
		sensitive := f.Sensitive || IsSensitiveHeader(name)
		if sensitive {
			nameIdx, _ := e.dt.search(name, val)
			out = EncodeHPACKInt(out, 0x10, 4, uint64(nameIdx))
			if nameIdx == 0 {
				out = EncodeHPACKString(out, name, e.UseHuffman)
			}
			out = EncodeHPACKString(out, val, e.UseHuffman)
			continue
		}
		idx, exact := e.dt.search(name, val)
		if exact {
			out = EncodeHPACKInt(out, 0x80, 7, uint64(idx))
			continue
		}
		// Use incremental indexing (01xxxxxx) so dynamic table warms up across requests.
		out = EncodeHPACKInt(out, 0x40, 6, uint64(idx))
		if idx == 0 {
			out = EncodeHPACKString(out, name, e.UseHuffman)
		}
		out = EncodeHPACKString(out, val, e.UseHuffman)
		e.dt.add(HeaderField{Name: name, Value: val})
	}
	return out
}

// HPACKDecoder maintains dynamic table state when decoding header blocks.
type HPACKDecoder struct {
	dt            dynamicTable
	allowedMax    int
	maxHeaderList int
}

func NewHPACKDecoder(maxTableSize, maxHeaderListSize int) *HPACKDecoder {
	if maxHeaderListSize <= 0 {
		maxHeaderListSize = 65536
	}
	return &HPACKDecoder{
		dt:            newDynamicTable(maxTableSize),
		allowedMax:    maxTableSize,
		maxHeaderList: maxHeaderListSize,
	}
}

func (d *HPACKDecoder) SetMaxDynamicTableSize(maxSize int) {
	if maxSize < 0 {
		maxSize = 0
	}
	d.allowedMax = maxSize
	d.dt.setMaxSize(maxSize)
}

func (d *HPACKDecoder) DynamicTableSize() int { return d.dt.size }

func (d *HPACKDecoder) DynamicTableEntries() []HeaderField {
	out := make([]HeaderField, len(d.dt.entries))
	copy(out, d.dt.entries)
	return out
}

// Decode decodes an HPACK header block into ordered header fields.
func (d *HPACKDecoder) Decode(block []byte) ([]HeaderField, error) {
	var out []HeaderField
	pos := 0
	totalSize := 0
	allowSizeUpdate := true

	for pos < len(block) {
		b := block[pos]
		switch {
		case b&0x80 != 0: // Indexed Header Field (1xxxxxxx)
			allowSizeUpdate = false
			idx, used, err := DecodeHPACKInt(block[pos:], 7)
			if err != nil {
				return nil, err
			}
			pos += used
			if idx == 0 {
				return nil, errors.New(core.Tr("COMPRESSION_ERROR: Indexed 首部索引不能为 0", "COMPRESSION_ERROR: indexed header index cannot be 0"))
			}
			f, ok := d.dt.lookup(int(idx))
			if !ok {
				return nil, fmt.Errorf(core.Tr("COMPRESSION_ERROR: HPACK 索引越界 %d", "COMPRESSION_ERROR: HPACK index out of range %d"), idx)
			}
			totalSize += entrySize(f)
			if d.maxHeaderList > 0 && totalSize > d.maxHeaderList {
				return nil, fmt.Errorf(core.Tr("ENHANCE_YOUR_CALM: 首部总大小超过上限 %d", "ENHANCE_YOUR_CALM: total header list size exceeds limit %d"), d.maxHeaderList)
			}
			out = append(out, HeaderField{Name: f.Name, Value: f.Value})

		case b&0xC0 == 0x40: // Literal with Incremental Indexing (01xxxxxx)
			allowSizeUpdate = false
			f, used, err := d.decodeLiteral(block[pos:], 6, false)
			if err != nil {
				return nil, err
			}
			pos += used
			totalSize += entrySize(f)
			if d.maxHeaderList > 0 && totalSize > d.maxHeaderList {
				return nil, fmt.Errorf(core.Tr("ENHANCE_YOUR_CALM: 首部总大小超过上限 %d", "ENHANCE_YOUR_CALM: total header list size exceeds limit %d"), d.maxHeaderList)
			}
			d.dt.add(f)
			out = append(out, f)

		case b&0xE0 == 0x20: // Dynamic Table Size Update (001xxxxx)
			if !allowSizeUpdate {
				return nil, errors.New(core.Tr("COMPRESSION_ERROR: 动态表大小更新必须位于首部块开头", "COMPRESSION_ERROR: dynamic table size update must appear at start of header block"))
			}
			newMax, used, err := DecodeHPACKInt(block[pos:], 5)
			if err != nil {
				return nil, err
			}
			pos += used
			if int(newMax) > d.allowedMax {
				return nil, fmt.Errorf(core.Tr("COMPRESSION_ERROR: 动态表大小更新 %d 超过上限 %d", "COMPRESSION_ERROR: dynamic table size update %d exceeds limit %d"), newMax, d.allowedMax)
			}
			d.dt.setMaxSize(int(newMax))

		case b&0xF0 == 0x10: // Literal Never Indexed (0001xxxx)
			allowSizeUpdate = false
			f, used, err := d.decodeLiteral(block[pos:], 4, true)
			if err != nil {
				return nil, err
			}
			pos += used
			totalSize += entrySize(f)
			if d.maxHeaderList > 0 && totalSize > d.maxHeaderList {
				return nil, fmt.Errorf(core.Tr("ENHANCE_YOUR_CALM: 首部总大小超过上限 %d", "ENHANCE_YOUR_CALM: total header list size exceeds limit %d"), d.maxHeaderList)
			}
			out = append(out, f)

		default: // Literal without Indexing (0000xxxx)
			allowSizeUpdate = false
			f, used, err := d.decodeLiteral(block[pos:], 4, false)
			if err != nil {
				return nil, err
			}
			pos += used
			totalSize += entrySize(f)
			if d.maxHeaderList > 0 && totalSize > d.maxHeaderList {
				return nil, fmt.Errorf(core.Tr("ENHANCE_YOUR_CALM: 首部总大小超过上限 %d", "ENHANCE_YOUR_CALM: total header list size exceeds limit %d"), d.maxHeaderList)
			}
			out = append(out, f)
		}
	}
	return out, nil
}

func (d *HPACKDecoder) decodeLiteral(src []byte, prefixBits uint8, sensitive bool) (HeaderField, int, error) {
	idx, used, err := DecodeHPACKInt(src, prefixBits)
	if err != nil {
		return HeaderField{}, used, err
	}
	pos := used
	var name string
	if idx == 0 {
		name, used, err = DecodeHPACKString(src[pos:])
		if err != nil {
			return HeaderField{}, pos + used, err
		}
		pos += used
	} else {
		f, ok := d.dt.lookup(int(idx))
		if !ok {
			return HeaderField{}, pos, fmt.Errorf(core.Tr("COMPRESSION_ERROR: HPACK 名称索引越界 %d", "COMPRESSION_ERROR: HPACK name index out of range %d"), idx)
		}
		name = f.Name
	}
	val, used, err := DecodeHPACKString(src[pos:])
	if err != nil {
		return HeaderField{}, pos + used, err
	}
	pos += used
	return HeaderField{Name: name, Value: val, Sensitive: sensitive}, pos, nil
}
