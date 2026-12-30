package nfs

import (
	"encoding/binary"
	"errors"
	"fmt"

	"protosim/core"
)

const (
	xdrMaxOpaque = 16 * 1024 * 1024
	xdrMaxString = 64 * 1024
)

func xdrPad(n int) int {
	return (4 - (n % 4)) % 4
}

// XDREncoder writes RFC 4506 big-endian 4-byte-aligned XDR values.
type XDREncoder struct {
	buf []byte
}

func NewXDREncoder() *XDREncoder {
	return &XDREncoder{buf: make([]byte, 0, 128)}
}

func (e *XDREncoder) Bytes() []byte { return e.buf }
func (e *XDREncoder) Len() int      { return len(e.buf) }

func (e *XDREncoder) WriteUint32(v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	e.buf = append(e.buf, b[:]...)
}

func (e *XDREncoder) WriteInt32(v int32) { e.WriteUint32(uint32(v)) }

func (e *XDREncoder) WriteBool(v bool) {
	if v {
		e.WriteUint32(1)
	} else {
		e.WriteUint32(0)
	}
}

func (e *XDREncoder) WriteUint64(v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	e.buf = append(e.buf, b[:]...)
}

func (e *XDREncoder) WriteInt64(v int64) { e.WriteUint64(uint64(v)) }

func (e *XDREncoder) WriteFixedOpaque(data []byte) {
	e.buf = append(e.buf, data...)
	if p := xdrPad(len(data)); p > 0 {
		e.buf = append(e.buf, make([]byte, p)...)
	}
}

func (e *XDREncoder) WriteOpaque(data []byte) {
	e.WriteUint32(uint32(len(data)))
	e.WriteFixedOpaque(data)
}

func (e *XDREncoder) WriteString(s string) {
	e.WriteOpaque([]byte(s))
}

func (e *XDREncoder) WriteRaw(data []byte) {
	e.buf = append(e.buf, data...)
}

// XDRDecoder reads RFC 4506 big-endian 4-byte-aligned XDR values safely.
type XDRDecoder struct {
	data []byte
	pos  int
}

func NewXDRDecoder(data []byte) *XDRDecoder {
	return &XDRDecoder{data: data}
}

func (d *XDRDecoder) Remaining() int { return len(d.data) - d.pos }
func (d *XDRDecoder) Pos() int       { return d.pos }
func (d *XDRDecoder) Rest() []byte   { return d.data[d.pos:] }

func (d *XDRDecoder) ReadUint32() (uint32, error) {
	if d.Remaining() < 4 {
		return 0, errors.New(core.Tr("XDR 截断: 缺少 4B uint32", "XDR truncated: missing 4B uint32"))
	}
	v := binary.BigEndian.Uint32(d.data[d.pos : d.pos+4])
	d.pos += 4
	return v, nil
}

func (d *XDRDecoder) ReadInt32() (int32, error) {
	v, err := d.ReadUint32()
	return int32(v), err
}

func (d *XDRDecoder) ReadBool() (bool, error) {
	v, err := d.ReadUint32()
	if err != nil {
		return false, err
	}
	switch v {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, fmt.Errorf(core.Tr("XDR 非法 bool 值: %d", "XDR invalid bool value: %d"), v)
	}
}

func (d *XDRDecoder) ReadUint64() (uint64, error) {
	if d.Remaining() < 8 {
		return 0, errors.New(core.Tr("XDR 截断: 缺少 8B uint64", "XDR truncated: missing 8B uint64"))
	}
	v := binary.BigEndian.Uint64(d.data[d.pos : d.pos+8])
	d.pos += 8
	return v, nil
}

func (d *XDRDecoder) ReadInt64() (int64, error) {
	v, err := d.ReadUint64()
	return int64(v), err
}

func (d *XDRDecoder) ReadFixedOpaque(n int) ([]byte, error) {
	if n < 0 || n > xdrMaxOpaque {
		return nil, fmt.Errorf(core.Tr("XDR 固定 opaque 长度非法: %d", "XDR invalid fixed opaque length: %d"), n)
	}
	pad := xdrPad(n)
	need := n + pad
	if need < n || d.Remaining() < need {
		return nil, fmt.Errorf(core.Tr("XDR 截断: 缺少 %dB (含 %dB 对齐填充)", "XDR truncated: missing %dB (incl. %dB alignment padding)"), need, pad)
	}
	out := make([]byte, n)
	copy(out, d.data[d.pos:d.pos+n])
	d.pos += need
	return out, nil
}

func (d *XDRDecoder) ReadOpaque(maxLen int) ([]byte, error) {
	ln, err := d.ReadUint32()
	if err != nil {
		return nil, err
	}
	limit := xdrMaxOpaque
	if maxLen > 0 && maxLen < limit {
		limit = maxLen
	}
	if uint64(ln) > uint64(limit) {
		return nil, fmt.Errorf(core.Tr("XDR opaque 长度 %d 超过上限 %d", "XDR opaque length %d exceeds limit %d"), ln, limit)
	}
	return d.ReadFixedOpaque(int(ln))
}

func (d *XDRDecoder) ReadString(maxLen int) (string, error) {
	limit := xdrMaxString
	if maxLen > 0 && maxLen < limit {
		limit = maxLen
	}
	b, err := d.ReadOpaque(limit)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
