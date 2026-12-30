package ldap

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"protosim/core"
)

// ASN.1 BER tag classes.
const (
	ClassUniversal   = 0
	ClassApplication = 1
	ClassContext     = 2
	ClassPrivate     = 3
)

// ASN.1 Universal tag numbers used by LDAPv3.
const (
	TagBoolean     = 1
	TagInteger     = 2
	TagOctetString = 4
	TagNull        = 5
	TagEnumerated  = 10
	TagSequence    = 16
	TagSet         = 17
)

// BERNode represents a single BER TLV element (RFC 4511 §5.1 definite-length subset).
type BERNode struct {
	Class       int
	Constructed bool
	Tag         int
	Bytes       []byte    // Raw value bytes (for primitive nodes, or full slice reference on decode)
	Children    []BERNode // Populated when Constructed is true
	ValOffset   int       // Byte offset of the value octets in the original buffer (when decoded)
	ValLen      int       // Length of value octets in the original buffer (when decoded)
}

func berBool(v bool) BERNode {
	b := byte(0x00)
	if v {
		b = 0xFF // RFC 4511 §5.1: TRUE MUST be encoded as 0xFF
	}
	return BERNode{Class: ClassUniversal, Tag: TagBoolean, Bytes: []byte{b}}
}

func berInt(v int64) BERNode {
	return BERNode{Class: ClassUniversal, Tag: TagInteger, Bytes: encodeBERInt(v)}
}

func berEnum(v int64) BERNode {
	return BERNode{Class: ClassUniversal, Tag: TagEnumerated, Bytes: encodeBERInt(v)}
}

func berOctetString(b []byte) BERNode {
	cp := make([]byte, len(b))
	copy(cp, b)
	return BERNode{Class: ClassUniversal, Tag: TagOctetString, Bytes: cp}
}

func berString(s string) BERNode {
	return berOctetString([]byte(s))
}

func berNull() BERNode {
	return BERNode{Class: ClassUniversal, Tag: TagNull}
}

func berSeq(children ...BERNode) BERNode {
	return BERNode{Class: ClassUniversal, Constructed: true, Tag: TagSequence, Children: children}
}

func berSet(children ...BERNode) BERNode {
	return BERNode{Class: ClassUniversal, Constructed: true, Tag: TagSet, Children: children}
}

func berApp(tag int, constructed bool, children ...BERNode) BERNode {
	return BERNode{Class: ClassApplication, Constructed: constructed, Tag: tag, Children: children}
}

func berAppPrim(tag int, b []byte) BERNode {
	cp := make([]byte, len(b))
	copy(cp, b)
	return BERNode{Class: ClassApplication, Constructed: false, Tag: tag, Bytes: cp}
}

func berCtx(tag int, constructed bool, children ...BERNode) BERNode {
	return BERNode{Class: ClassContext, Constructed: constructed, Tag: tag, Children: children}
}

func berCtxPrim(tag int, b []byte) BERNode {
	cp := make([]byte, len(b))
	copy(cp, b)
	return BERNode{Class: ClassContext, Constructed: false, Tag: tag, Bytes: cp}
}

// encodeBERInt encodes a signed integer using minimal two's-complement big-endian octets.
func encodeBERInt(v int64) []byte {
	if v == 0 {
		return []byte{0}
	}
	var buf [8]byte
	for i := 7; i >= 0; i-- {
		buf[i] = byte(v)
		v >>= 8
	}
	start := 0
	for start < 7 {
		if buf[start] == 0x00 && (buf[start+1]&0x80) == 0 {
			start++
			continue
		}
		if buf[start] == 0xFF && (buf[start+1]&0x80) != 0 {
			start++
			continue
		}
		break
	}
	out := make([]byte, 8-start)
	copy(out, buf[start:])
	return out
}

func decodeBERInt(b []byte) (int64, error) {
	if len(b) == 0 {
		return 0, errors.New(core.Tr("BER INTEGER 长度为 0", "BER INTEGER length is 0"))
	}
	if len(b) > 8 {
		return 0, fmt.Errorf(core.Tr("BER INTEGER 长度 %d 超出 64 位范围", "BER INTEGER length %d exceeds 64-bit range"), len(b))
	}
	var v int64
	if b[0]&0x80 != 0 {
		v = -1
	}
	for _, x := range b {
		v = (v << 8) | int64(x)
	}
	return v, nil
}

func decodeBERBool(b []byte) (bool, error) {
	if len(b) != 1 {
		return false, fmt.Errorf(core.Tr("BER BOOLEAN 长度必须为 1，实际为 %d", "BER BOOLEAN length must be 1, got %d"), len(b))
	}
	return b[0] != 0, nil
}

// EncodeBER serializes n using definite-length BER rules.
func EncodeBER(n BERNode) []byte {
	var body []byte
	if n.Constructed {
		var buf bytes.Buffer
		for _, ch := range n.Children {
			buf.Write(EncodeBER(ch))
		}
		body = buf.Bytes()
	} else {
		body = n.Bytes
	}

	var out bytes.Buffer
	writeBERTag(&out, n.Class, n.Constructed, n.Tag)
	writeBERLength(&out, len(body))
	out.Write(body)
	return out.Bytes()
}

func writeBERTag(w *bytes.Buffer, class int, constructed bool, tag int) {
	first := byte((class & 0x03) << 6)
	if constructed {
		first |= 0x20
	}
	if tag < 31 {
		w.WriteByte(first | byte(tag))
		return
	}
	w.WriteByte(first | 0x1F)
	var tmp [10]byte
	i := len(tmp) - 1
	tmp[i] = byte(tag & 0x7F)
	tag >>= 7
	for tag > 0 {
		i--
		tmp[i] = byte((tag & 0x7F) | 0x80)
		tag >>= 7
	}
	w.Write(tmp[i:])
}

func writeBERLength(w *bytes.Buffer, n int) {
	if n < 0x80 {
		w.WriteByte(byte(n))
		return
	}
	var tmp [8]byte
	i := len(tmp)
	for n > 0 {
		i--
		tmp[i] = byte(n & 0xFF)
		n >>= 8
	}
	count := len(tmp) - i
	w.WriteByte(byte(0x80 | count))
	w.Write(tmp[i:])
}

// DecodeBER decodes a single definite-length BER element from data.
// Returns the node and the number of bytes consumed.
func DecodeBER(data []byte) (BERNode, int, error) {
	return decodeBERAt(data, 0, len(data), 0)
}

const maxBERDepth = 64

func decodeBERAt(full []byte, start, end, depth int) (BERNode, int, error) {
	if depth > maxBERDepth {
		return BERNode{}, 0, errors.New(core.Tr("BER 嵌套深度超过限制", "BER nesting depth exceeds limit"))
	}
	if start >= end {
		return BERNode{}, 0, io.ErrUnexpectedEOF
	}
	pos := start
	id := full[pos]
	pos++
	class := int((id >> 6) & 0x03)
	constructed := (id & 0x20) != 0
	tag := int(id & 0x1F)
	if tag == 0x1F {
		tag = 0
		for {
			if pos >= end {
				return BERNode{}, 0, errors.New(core.Tr("BER 高标签号被截断", "BER high tag number truncated"))
			}
			b := full[pos]
			pos++
			if tag > (1<<24)-1 {
				return BERNode{}, 0, errors.New(core.Tr("BER 标签号溢出", "BER tag number overflow"))
			}
			tag = (tag << 7) | int(b&0x7F)
			if b&0x80 == 0 {
				break
			}
		}
	}

	if pos >= end {
		return BERNode{}, 0, errors.New(core.Tr("BER 长度字段缺失", "BER length field missing"))
	}
	lb := full[pos]
	pos++
	var length int
	if lb&0x80 == 0 {
		length = int(lb)
	} else {
		nBytes := int(lb & 0x7F)
		if nBytes == 0 {
			return BERNode{}, 0, errors.New(core.Tr("RFC 4511 §5.1 禁止 BER 不定长编码 (0x80)", "RFC 4511 §5.1 forbids BER indefinite-length encoding (0x80)"))
		}
		if nBytes > 4 {
			return BERNode{}, 0, fmt.Errorf(core.Tr("BER 长形式长度字节数 %d 非法", "Invalid BER long-form length octet count %d"), nBytes)
		}
		if pos+nBytes > end {
			return BERNode{}, 0, errors.New(core.Tr("BER 长度字段被截断", "BER length field truncated"))
		}
		for i := 0; i < nBytes; i++ {
			length = (length << 8) | int(full[pos+i])
		}
		pos += nBytes
	}
	if length < 0 || length > MaxFrameSize {
		return BERNode{}, 0, fmt.Errorf(core.Tr("BER 内容长度 %d 超出限制", "BER content length %d exceeds limit"), length)
	}
	if pos+length > end {
		return BERNode{}, 0, fmt.Errorf(core.Tr("BER 内容截断: 需要 %d 字节，仅剩 %d 字节", "BER content truncated: need %d bytes, only %d left"), length, end-pos)
	}

	valStart := pos
	valEnd := pos + length
	node := BERNode{
		Class:       class,
		Constructed: constructed,
		Tag:         tag,
		ValOffset:   valStart,
		ValLen:      length,
	}
	if constructed {
		cur := valStart
		for cur < valEnd {
			ch, used, err := decodeBERAt(full, cur, valEnd, depth+1)
			if err != nil {
				return BERNode{}, 0, err
			}
			node.Children = append(node.Children, ch)
			cur += used
		}
	} else {
		node.Bytes = make([]byte, length)
		copy(node.Bytes, full[valStart:valEnd])
	}
	return node, valEnd - start, nil
}

// ReadLDAPMessage reads exactly one BER-encoded LDAPMessage TLV from a streaming io.Reader.
// It returns the raw encoded bytes without losing framing across coalesced or split TCP reads.
func ReadLDAPMessage(r io.Reader) ([]byte, error) {
	var raw bytes.Buffer
	var b [1]byte

	// 1. Identifier octet(s)
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return nil, err
	}
	raw.WriteByte(b[0])
	if b[0]&0x1F == 0x1F {
		for i := 0; i < 6; i++ {
			if _, err := io.ReadFull(r, b[:]); err != nil {
				return nil, err
			}
			raw.WriteByte(b[0])
			if b[0]&0x80 == 0 {
				break
			}
			if i == 5 {
				return nil, errors.New(core.Tr("BER 高标签号过长", "BER high tag number too long"))
			}
		}
	}

	// 2. Definite length octet(s)
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return nil, err
	}
	raw.WriteByte(b[0])
	var contentLen int
	if b[0]&0x80 == 0 {
		contentLen = int(b[0])
	} else {
		nBytes := int(b[0] & 0x7F)
		if nBytes == 0 {
			return nil, errors.New(core.Tr("RFC 4511 §5.1 禁止 BER 不定长编码 (0x80)", "RFC 4511 §5.1 forbids BER indefinite-length encoding (0x80)"))
		}
		if nBytes > 4 {
			return nil, fmt.Errorf(core.Tr("BER 长度字节数 %d 超出限制", "BER length octet count %d exceeds limit"), nBytes)
		}
		lenBuf := make([]byte, nBytes)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return nil, err
		}
		raw.Write(lenBuf)
		for _, x := range lenBuf {
			contentLen = (contentLen << 8) | int(x)
		}
	}
	if contentLen < 0 || contentLen > MaxFrameSize {
		return nil, fmt.Errorf(core.Tr("LDAPMessage 长度 %d 超出安全上限 (%d)", "LDAPMessage length %d exceeds safety limit (%d)"), contentLen, MaxFrameSize)
	}

	// 3. Content octets
	if contentLen > 0 {
		content := make([]byte, contentLen)
		if _, err := io.ReadFull(r, content); err != nil {
			return nil, err
		}
		raw.Write(content)
	}
	return raw.Bytes(), nil
}
