package hartip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"protosim/core"
)

const (
	DefaultPort = 5094
	Version1    = 0x01
	HeaderLen   = 8
)

// Message Types (packet-hartip.c).
const (
	MsgTypeRequest  byte = 0x00
	MsgTypeResponse byte = 0x01
	MsgTypePublish  byte = 0x02
	MsgTypeError    byte = 0x03
	MsgTypeNAK      byte = 0x0F
)

// Message IDs.
const (
	MsgIDSessionInitiate byte = 0x00
	MsgIDSessionClose    byte = 0x01
	MsgIDKeepAlive       byte = 0x02
	MsgIDPassThrough     byte = 0x03
	MsgIDDirectPDU       byte = 0x04
)

// HART-IP header status codes.
const (
	StatusOK                  byte = 0x00
	StatusInvalidVersion      byte = 0x01
	StatusSessionNotEstab     byte = 0x02
	StatusSessionTableFull    byte = 0x03
	StatusUnsupportedMsgID    byte = 0x04
)

// Frame is an 8-byte HART-IP frame (ByteCount includes the 8-byte header).
type Frame struct {
	Version byte
	MsgType byte
	MsgID   byte
	Status  byte
	SeqNum  uint16
	Payload []byte
}

func EncodeFrame(f Frame) []byte {
	total := HeaderLen + len(f.Payload)
	out := make([]byte, total)
	v := f.Version
	if v == 0 {
		v = Version1
	}
	out[0] = v
	out[1] = f.MsgType
	out[2] = f.MsgID
	out[3] = f.Status
	binary.BigEndian.PutUint16(out[4:6], f.SeqNum)
	binary.BigEndian.PutUint16(out[6:8], uint16(total))
	copy(out[8:], f.Payload)
	return out
}

func DecodeFrameBytes(raw []byte) (Frame, error) {
	if len(raw) < HeaderLen {
		return Frame{}, errors.New(core.Tr("HART-IP 报文过短", "HART-IP packet too short"))
	}
	total := int(binary.BigEndian.Uint16(raw[6:8]))
	if total < HeaderLen || total > len(raw) {
		return Frame{}, fmt.Errorf(core.Tr("HART-IP 长度异常: %d (实际 %d)", "Invalid HART-IP length: %d (actual %d)"), total, len(raw))
	}
	return Frame{
		Version: raw[0],
		MsgType: raw[1],
		MsgID:   raw[2],
		Status:  raw[3],
		SeqNum:  binary.BigEndian.Uint16(raw[4:6]),
		Payload: append([]byte(nil), raw[8:total]...),
	}, nil
}

func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [HeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	total := int(binary.BigEndian.Uint16(hdr[6:8]))
	if total < HeaderLen || total > 65535 {
		return Frame{}, fmt.Errorf(core.Tr("HART-IP 长度异常: %d", "Invalid HART-IP length: %d"), total)
	}
	payload := make([]byte, total-HeaderLen)
	if len(payload) > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{
		Version: hdr[0],
		MsgType: hdr[1],
		MsgID:   hdr[2],
		Status:  hdr[3],
		SeqNum:  binary.BigEndian.Uint16(hdr[4:6]),
		Payload: payload,
	}, nil
}

func MsgIDName(id byte) string {
	switch id {
	case MsgIDSessionInitiate:
		return "SESSION_INIT"
	case MsgIDSessionClose:
		return "SESSION_CLOSE"
	case MsgIDKeepAlive:
		return "KEEP_ALIVE"
	case MsgIDPassThrough:
		return "PASS_THROUGH"
	case MsgIDDirectPDU:
		return "DIRECT_PDU"
	default:
		return fmt.Sprintf("MSG_0x%02X", id)
	}
}

// HART token-passing PDU helpers.
type HARTPDU struct {
	Delimiter byte
	Addr      []byte // 1B short or 5B long
	Command   byte
	Data      []byte
}

func calcLRC(b []byte) byte {
	var x byte
	for _, v := range b {
		x ^= v
	}
	return x
}

func EncodeHARTPDU(p HARTPDU) []byte {
	out := make([]byte, 0, 4+len(p.Addr)+len(p.Data))
	out = append(out, p.Delimiter)
	out = append(out, p.Addr...)
	out = append(out, p.Command, byte(len(p.Data)))
	out = append(out, p.Data...)
	out = append(out, calcLRC(out))
	return out
}

func DecodeHARTPDU(raw []byte) (HARTPDU, error) {
	if len(raw) < 4 {
		return HARTPDU{}, errors.New(core.Tr("HART PDU 过短", "HART PDU too short"))
	}
	delim := raw[0]
	addrLen := 1
	if delim&0x80 != 0 {
		addrLen = 5
	}
	if len(raw) < 1+addrLen+3 {
		return HARTPDU{}, errors.New(core.Tr("HART PDU 头部截断", "HART PDU header truncated"))
	}
	cmd := raw[1+addrLen]
	bc := int(raw[2+addrLen])
	total := 3 + addrLen + bc + 1
	if len(raw) < total {
		return HARTPDU{}, fmt.Errorf(core.Tr("HART PDU 长度不足: 需要 %d 实际 %d", "HART PDU too short: need %d got %d"), total, len(raw))
	}
	if calcLRC(raw[:total-1]) != raw[total-1] {
		return HARTPDU{}, errors.New(core.Tr("HART PDU LRC 校验失败", "HART PDU LRC checksum failed"))
	}
	return HARTPDU{
		Delimiter: delim,
		Addr:      append([]byte(nil), raw[1:1+addrLen]...),
		Command:   cmd,
		Data:      append([]byte(nil), raw[3+addrLen:3+addrLen+bc]...),
	}, nil
}

// PackASCII packs ASCII text into 6-bit HART packed ASCII (4 chars -> 3 bytes).
func PackASCII(s string, targetBytes int) []byte {
	s = strings.ToUpper(s)
	nChars := targetBytes * 4 / 3
	if len(s) < nChars {
		s += strings.Repeat(" ", nChars-len(s))
	} else {
		s = s[:nChars]
	}
	out := make([]byte, targetBytes)
	j := 0
	for i := 0; i+3 < len(s) && j+2 < len(out); i += 4 {
		c0, c1, c2, c3 := s[i]&0x3F, s[i+1]&0x3F, s[i+2]&0x3F, s[i+3]&0x3F
		out[j] = (c0 << 2) | (c1 >> 4)
		out[j+1] = (c1 << 4) | (c2 >> 2)
		out[j+2] = (c2 << 6) | c3
		j += 3
	}
	return out
}

// UnpackASCII decodes 6-bit HART packed ASCII bytes back to text.
func UnpackASCII(b []byte) string {
	var sb strings.Builder
	for i := 0; i+2 < len(b); i += 3 {
		vals := [4]byte{
			(b[i] >> 2) & 0x3F,
			((b[i] & 0x03) << 4) | (b[i+1] >> 4),
			((b[i+1] & 0x0F) << 2) | (b[i+2] >> 6),
			b[i+2] & 0x3F,
		}
		for _, v := range vals {
			if v < 0x20 {
				v += 0x40
			}
			sb.WriteByte(v)
		}
	}
	return strings.TrimSpace(sb.String())
}

func putFloat32(dst []byte, v float32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], math.Float32bits(v))
	return append(dst, b[:]...)
}

func getFloat32(b []byte) float32 {
	if len(b) < 4 {
		return 0
	}
	return math.Float32frombits(binary.BigEndian.Uint32(b[:4]))
}

func DescribeFrame(f Frame) (fc, summary string) {
	fc = MsgIDName(f.MsgID)
	if f.MsgID == MsgIDPassThrough && len(f.Payload) > 0 {
		if hp, err := DecodeHARTPDU(f.Payload); err == nil {
			return fmt.Sprintf("CMD %d", hp.Command), fmt.Sprintf("PassThrough seq=%d type=%d CMD=%d status=0x%02X", f.SeqNum, f.MsgType, hp.Command, f.Status)
		}
	}
	return fc, fmt.Sprintf("%s seq=%d type=%d status=0x%02X len=%d", fc, f.SeqNum, f.MsgType, f.Status, len(f.Payload))
}
