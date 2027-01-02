package kafka

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrFrameTooLarge indicates a Kafka length prefix exceeds the configured bound.
var ErrFrameTooLarge = errors.New("kafka frame size exceeds limit")

// Writer encodes Kafka big-endian wire primitives and KIP-482 compact fields.
type Writer struct {
	buf []byte
}

func NewWriter(capHint int) *Writer {
	return &Writer{buf: make([]byte, 0, capHint)}
}

func (w *Writer) Bytes() []byte { return w.buf }
func (w *Writer) Len() int      { return len(w.buf) }

func (w *Writer) WriteInt8(v int8) { w.buf = append(w.buf, byte(v)) }
func (w *Writer) WriteBool(v bool) {
	if v {
		w.buf = append(w.buf, 1)
	} else {
		w.buf = append(w.buf, 0)
	}
}
func (w *Writer) WriteInt16(v int16)   { w.buf = binary.BigEndian.AppendUint16(w.buf, uint16(v)) }
func (w *Writer) WriteInt32(v int32)   { w.buf = binary.BigEndian.AppendUint32(w.buf, uint32(v)) }
func (w *Writer) WriteUint32(v uint32) { w.buf = binary.BigEndian.AppendUint32(w.buf, v) }
func (w *Writer) WriteInt64(v int64)   { w.buf = binary.BigEndian.AppendUint64(w.buf, uint64(v)) }
func (w *Writer) WriteRaw(b []byte)    { w.buf = append(w.buf, b...) }

func (w *Writer) WriteUVarint(v uint64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	w.buf = append(w.buf, tmp[:n]...)
}

func (w *Writer) WriteVarint(v int64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutVarint(tmp[:], v)
	w.buf = append(w.buf, tmp[:n]...)
}

func (w *Writer) WriteString(s string) {
	w.WriteInt16(int16(len(s)))
	w.buf = append(w.buf, s...)
}

func (w *Writer) WriteNullableString(s *string) {
	if s == nil {
		w.WriteInt16(-1)
		return
	}
	w.WriteString(*s)
}

func (w *Writer) WriteCompactString(s string) {
	w.WriteUVarint(uint64(len(s) + 1))
	w.buf = append(w.buf, s...)
}

func (w *Writer) WriteCompactNullableString(s *string) {
	if s == nil {
		w.WriteUVarint(0)
		return
	}
	w.WriteCompactString(*s)
}

func (w *Writer) WriteBytes(b []byte) {
	if b == nil {
		w.WriteInt32(-1)
		return
	}
	w.WriteInt32(int32(len(b)))
	w.buf = append(w.buf, b...)
}

func (w *Writer) WriteNullableBytes(b []byte) {
	w.WriteBytes(b)
}

func (w *Writer) WriteCompactArrayLen(n int) {
	if n < 0 {
		w.WriteUVarint(0)
		return
	}
	w.WriteUVarint(uint64(n + 1))
}

func (w *Writer) WriteEmptyTaggedFields() {
	w.WriteUVarint(0)
}

// WrapFrame prepends the 4-byte big-endian length prefix required by Kafka TCP framing.
func WrapFrame(payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(payload)))
	copy(out[4:], payload)
	return out
}

// Reader decodes Kafka big-endian primitives with strict bounds checks.
type Reader struct {
	b   []byte
	pos int
}

func NewReader(b []byte) *Reader { return &Reader{b: b} }
func (r *Reader) Remaining() int { return len(r.b) - r.pos }
func (r *Reader) Offset() int    { return r.pos }

func (r *Reader) ReadInt8() (int8, error) {
	if r.Remaining() < 1 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int8(r.b[r.pos])
	r.pos++
	return v, nil
}

func (r *Reader) ReadBool() (bool, error) {
	v, err := r.ReadInt8()
	if err != nil {
		return false, err
	}
	return v != 0, nil
}

func (r *Reader) ReadInt16() (int16, error) {
	if r.Remaining() < 2 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int16(binary.BigEndian.Uint16(r.b[r.pos : r.pos+2]))
	r.pos += 2
	return v, nil
}

func (r *Reader) ReadInt32() (int32, error) {
	if r.Remaining() < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int32(binary.BigEndian.Uint32(r.b[r.pos : r.pos+4]))
	r.pos += 4
	return v, nil
}

func (r *Reader) ReadUint32() (uint32, error) {
	if r.Remaining() < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint32(r.b[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (r *Reader) ReadInt64() (int64, error) {
	if r.Remaining() < 8 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int64(binary.BigEndian.Uint64(r.b[r.pos : r.pos+8]))
	r.pos += 8
	return v, nil
}

func (r *Reader) ReadUVarint() (uint64, error) {
	v, n := binary.Uvarint(r.b[r.pos:])
	if n == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if n < 0 {
		return 0, errors.New("kafka unsigned varint overflow")
	}
	r.pos += n
	return v, nil
}

func (r *Reader) ReadVarint() (int64, error) {
	v, n := binary.Varint(r.b[r.pos:])
	if n == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if n < 0 {
		return 0, errors.New("kafka zigzag varint overflow")
	}
	r.pos += n
	return v, nil
}

func (r *Reader) ReadRaw(n int) ([]byte, error) {
	if n < 0 || r.Remaining() < n {
		return nil, io.ErrUnexpectedEOF
	}
	out := r.b[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *Reader) ReadString() (string, error) {
	n, err := r.ReadInt16()
	if err != nil {
		return "", err
	}
	if n < 0 {
		return "", errors.New("unexpected null string")
	}
	raw, err := r.ReadRaw(int(n))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (r *Reader) ReadNullableString() (*string, error) {
	n, err := r.ReadInt16()
	if err != nil {
		return nil, err
	}
	if n < 0 {
		return nil, nil
	}
	raw, err := r.ReadRaw(int(n))
	if err != nil {
		return nil, err
	}
	s := string(raw)
	return &s, nil
}

func (r *Reader) ReadCompactString() (string, error) {
	n, err := r.ReadUVarint()
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", errors.New("unexpected null compact string")
	}
	ln := int(n - 1)
	raw, err := r.ReadRaw(ln)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (r *Reader) ReadCompactNullableString() (*string, error) {
	n, err := r.ReadUVarint()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	ln := int(n - 1)
	raw, err := r.ReadRaw(ln)
	if err != nil {
		return nil, err
	}
	s := string(raw)
	return &s, nil
}

func (r *Reader) ReadNullableBytes() ([]byte, error) {
	n, err := r.ReadInt32()
	if err != nil {
		return nil, err
	}
	if n < 0 {
		return nil, nil
	}
	raw, err := r.ReadRaw(int(n))
	if err != nil {
		return nil, err
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return cp, nil
}

func (r *Reader) ReadCompactArrayLen() (int, error) {
	n, err := r.ReadUVarint()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return -1, nil
	}
	return int(n - 1), nil
}

// SkipTaggedFields consumes a KIP-482 TAG_BUFFER section.
func (r *Reader) SkipTaggedFields() (int, error) {
	count, err := r.ReadUVarint()
	if err != nil {
		return 0, err
	}
	for i := uint64(0); i < count; i++ {
		if _, err := r.ReadUVarint(); err != nil { // tag
			return 0, err
		}
		sz, err := r.ReadUVarint() // length
		if err != nil {
			return 0, err
		}
		if _, err := r.ReadRaw(int(sz)); err != nil {
			return 0, err
		}
	}
	return int(count), nil
}

// ReadFrame reads a complete Kafka TCP frame (4-byte BE size + payload) using io.ReadFull.
// Returns the full wire frame including the 4-byte length prefix so callers can log exact RawHex.
func ReadFrame(r io.Reader, maxSize int) ([]byte, error) {
	if maxSize <= 0 {
		maxSize = DefaultMaxFrameBytes
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint32(lenBuf[:]))
	if size < 0 || size > maxSize {
		return lenBuf[:], fmt.Errorf("%w: %d (limit=%d)", ErrFrameTooLarge, size, maxSize)
	}
	frame := make([]byte, 4+size)
	copy(frame[0:4], lenBuf[:])
	if size > 0 {
		if _, err := io.ReadFull(r, frame[4:]); err != nil {
			return frame, err
		}
	}
	return frame, nil
}

// RequestHeader models Request Header v1 and v2.
// Per Apache Kafka RequestHeader.json, ClientId uses legacy 2-byte NULLABLE_STRING
// even in Request Header v2 ("flexibleVersions": "none").
type RequestHeader struct {
	APIKey        int16
	APIVersion    int16
	CorrelationID int32
	ClientID      *string
	Flexible      bool
	TagCount      int
}

// DecodeRequestHeader parses Request Header v1 (or v2 when flexible is true) from payload (without 4B size).
func DecodeRequestHeader(payload []byte) (RequestHeader, *Reader, error) {
	r := NewReader(payload)
	apiKey, err := r.ReadInt16()
	if err != nil {
		return RequestHeader{}, nil, err
	}
	apiVer, err := r.ReadInt16()
	if err != nil {
		return RequestHeader{}, nil, err
	}
	corrID, err := r.ReadInt32()
	if err != nil {
		return RequestHeader{}, nil, err
	}
	clientID, err := r.ReadNullableString()
	if err != nil {
		return RequestHeader{}, nil, err
	}
	hdr := RequestHeader{
		APIKey:        apiKey,
		APIVersion:    apiVer,
		CorrelationID: corrID,
		ClientID:      clientID,
		Flexible:      IsRequestFlexible(apiKey, apiVer),
	}
	if hdr.Flexible {
		tc, err := r.SkipTaggedFields()
		if err != nil {
			return RequestHeader{}, nil, err
		}
		hdr.TagCount = tc
	}
	return hdr, r, nil
}

// EncodeRequestHeader serializes Request Header v1 or v2.
func EncodeRequestHeader(w *Writer, h RequestHeader) {
	w.WriteInt16(h.APIKey)
	w.WriteInt16(h.APIVersion)
	w.WriteInt32(h.CorrelationID)
	w.WriteNullableString(h.ClientID)
	if h.Flexible {
		w.WriteEmptyTaggedFields()
	}
}

// EncodeResponseHeader serializes Response Header v0 (or v1 when flexible is true).
// Note: Per KIP-511, ApiVersionsResponse ALWAYS uses v0 even for flexible v3+.
func EncodeResponseHeader(w *Writer, corrID int32, flexible bool) {
	w.WriteInt32(corrID)
	if flexible {
		w.WriteEmptyTaggedFields()
	}
}

// DecodeResponseHeader decodes Response Header v0 (or v1 when flexible is true).
func DecodeResponseHeader(payload []byte, flexible bool) (int32, *Reader, error) {
	r := NewReader(payload)
	corrID, err := r.ReadInt32()
	if err != nil {
		return 0, nil, err
	}
	if flexible {
		if _, err := r.SkipTaggedFields(); err != nil {
			return 0, nil, err
		}
	}
	return corrID, r, nil
}

func strPtr(s string) *string { return &s }

func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// BytesToHex formats bytes as uppercase space-separated hex pairs (capped safely for UI logs).
func BytesToHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	const maxBytes = 1024
	truncated := false
	src := b
	if len(src) > maxBytes {
		src = src[:maxBytes]
		truncated = true
	}
	hx := strings.ToUpper(hex.EncodeToString(src))
	var sb strings.Builder
	sb.Grow(len(hx) + len(src) + 16)
	for i := 0; i < len(hx); i += 2 {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(hx[i : i+2])
	}
	if truncated {
		sb.WriteString(fmt.Sprintf(" ...(+%dB)", len(b)-maxBytes))
	}
	return sb.String()
}

// ParseHexString parses space/newline-separated hex text into bytes.
func ParseHexString(s string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n', ':', '-':
			return -1
		default:
			return r
		}
	}, s)
	if len(cleaned) == 0 {
		return nil, errors.New("empty hex input")
	}
	return hex.DecodeString(cleaned)
}
