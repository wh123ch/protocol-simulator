package mbus

import (
	"fmt"

	"protosim/core"
)

// FrameKind distinguishes the four EN 13757-2 FT 1.2 frame formats.
type FrameKind uint8

const (
	FrameACK FrameKind = iota + 1
	FrameShort
	FrameControl
	FrameLong
)

// String returns a short canonical frame kind label.
func (k FrameKind) String() string {
	switch k {
	case FrameACK:
		return "ACK"
	case FrameShort:
		return "SHORT"
	case FrameControl:
		return "CONTROL"
	case FrameLong:
		return "LONG"
	default:
		return "UNKNOWN"
	}
}

// Frame represents a decoded wired M-Bus FT 1.2 frame.
type Frame struct {
	Kind     FrameKind
	Control  byte
	Address  uint8
	CI       byte
	Data     []byte
	Checksum byte
	Raw      []byte
}

// IsMaster returns true when the direction bit (bit 6) indicates Master -> Slave.
func (f Frame) IsMaster() bool { return f.Control&CtrlDIR != 0 }

// FCB returns the Frame Count Bit (meaningful when IsMaster).
func (f Frame) FCB() bool { return f.Control&CtrlFCB != 0 }

// FCV returns the Frame Count Valid bit (meaningful when IsMaster).
func (f Frame) FCV() bool { return f.Control&CtrlFCV != 0 }

// ACD returns the Access Demand bit (meaningful when !IsMaster).
func (f Frame) ACD() bool { return f.Control&CtrlACD != 0 }

// DFC returns the Data Flow Control bit (meaningful when !IsMaster).
func (f Frame) DFC() bool { return f.Control&CtrlDFC != 0 }

// MakePrimaryCtrl builds a Master->Slave C-field with optional FCB/FCV bits.
func MakePrimaryCtrl(base byte, fcb bool, fcv bool) byte {
	c := (base & 0x4F) | CtrlDIR
	if fcb {
		c |= CtrlFCB
	}
	if fcv {
		c |= CtrlFCV
	}
	return c
}

// MakeSecondaryCtrl builds a Slave->Master RSP_UD C-field with optional ACD/DFC bits.
func MakeSecondaryCtrl(acd, dfc bool) byte {
	c := CtrlRSPUD
	if acd {
		c |= CtrlACD
	}
	if dfc {
		c |= CtrlDFC
	}
	return c
}

// EncodeACK returns the 1-byte single-character confirmation 0xE5.
func EncodeACK() []byte {
	return []byte{StartACK}
}

// EncodeShortFrame encodes a 5-byte FT 1.2 short frame: 0x10 C A CS 0x16.
func EncodeShortFrame(ctrl, addr byte) []byte {
	cs := ctrl + addr
	return []byte{StartShort, ctrl, addr, cs, StopByte}
}

// EncodeControlFrame encodes a 9-byte FT 1.2 control frame: 0x68 0x03 0x03 0x68 C A CI CS 0x16.
func EncodeControlFrame(ctrl, addr, ci byte) []byte {
	cs := ctrl + addr + ci
	return []byte{StartLong, 0x03, 0x03, StartLong, ctrl, addr, ci, cs, StopByte}
}

// EncodeLongFrame encodes an FT 1.2 long (or control, when data is empty) frame:
// 0x68 L L 0x68 C A CI Data... CS 0x16 where L = 3 + len(data) <= 255.
func EncodeLongFrame(ctrl, addr, ci byte, data []byte) ([]byte, error) {
	if len(data) > MaxPayloadLen {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLong, len(data), MaxPayloadLen)
	}
	l := byte(3 + len(data))
	out := make([]byte, 0, int(l)+6)
	out = append(out, StartLong, l, l, StartLong, ctrl, addr, ci)
	out = append(out, data...)
	cs := core.Sum8(out[4:])
	out = append(out, cs, StopByte)
	return out, nil
}

// DecodeFrame validates and decodes one complete FT 1.2 M-Bus frame.
func DecodeFrame(raw []byte) (Frame, error) {
	if len(raw) == 0 {
		return Frame{}, fmt.Errorf("%w: %s", ErrFrameEmpty, core.Tr("空 M-Bus 帧", "Empty M-Bus frame"))
	}
	switch raw[0] {
	case StartACK:
		if len(raw) != 1 {
			return Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: %s", ErrFrameHeader, core.Tr("ACK 帧长度必须为 1 字节", "ACK frame must be 1 byte"))
		}
		return Frame{Kind: FrameACK, Raw: []byte{StartACK}}, nil

	case StartShort:
		if len(raw) != 5 {
			return Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: %s (%d)", ErrFrameHeader, core.Tr("短帧长度必须为 5 字节", "Short frame must be 5 bytes"), len(raw))
		}
		if raw[4] != StopByte {
			return Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: 0x%02X", ErrFrameStop, raw[4])
		}
		csWant := raw[1] + raw[2]
		if raw[3] != csWant {
			return Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: got 0x%02X, want 0x%02X", ErrFrameChecksum, raw[3], csWant)
		}
		return Frame{
			Kind:     FrameShort,
			Control:  raw[1],
			Address:  raw[2],
			Checksum: raw[3],
			Raw:      append([]byte(nil), raw...),
		}, nil

	case StartLong:
		if len(raw) < 9 {
			return Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: %s (%d)", ErrFrameHeader, core.Tr("控制/长帧长度过短", "Control/long frame too short"), len(raw))
		}
		if raw[1] != raw[2] || raw[3] != StartLong {
			return Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: L1=%d L2=%d S2=0x%02X", ErrFrameHeader, raw[1], raw[2], raw[3])
		}
		l := int(raw[1])
		if l < 3 || len(raw) != l+6 {
			return Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: L=%d len=%d", ErrFrameHeader, l, len(raw))
		}
		if raw[len(raw)-1] != StopByte {
			return Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: 0x%02X", ErrFrameStop, raw[len(raw)-1])
		}
		csWant := core.Sum8(raw[4 : 4+l])
		csGot := raw[len(raw)-2]
		if csGot != csWant {
			return Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: got 0x%02X, want 0x%02X", ErrFrameChecksum, csGot, csWant)
		}
		kind := FrameControl
		var data []byte
		if l > 3 {
			kind = FrameLong
			data = make([]byte, l-3)
			copy(data, raw[7:4+l])
		}
		return Frame{
			Kind:     kind,
			Control:  raw[4],
			Address:  raw[5],
			CI:       raw[6],
			Data:     data,
			Checksum: csGot,
			Raw:      append([]byte(nil), raw...),
		}, nil

	default:
		return Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: 0x%02X", ErrFrameHeader, raw[0])
	}
}

// ExtractFrame extracts the next complete FT 1.2 frame from a stream buffer.
// Coalesced trailing bytes are preserved via consumed; fragmented inputs return
// needMore=true; noise bytes consume 1 byte for clean resynchronization; checksum
// errors consume the full bad frame and return ErrFrameChecksum so callers can log
// and count them without dropping subsequent frames.
func ExtractFrame(buf []byte) (frame []byte, consumed int, err error, needMore bool) {
	if len(buf) == 0 {
		return nil, 0, nil, true
	}
	switch buf[0] {
	case StartACK:
		return []byte{StartACK}, 1, nil, false

	case StartShort:
		if len(buf) < 5 {
			return nil, 0, nil, true
		}
		if buf[4] != StopByte {
			return append([]byte(nil), buf[:5]...), 1, fmt.Errorf("%w: 0x%02X", ErrFrameStop, buf[4]), false
		}
		csWant := buf[1] + buf[2]
		if buf[3] != csWant {
			return append([]byte(nil), buf[:5]...), 5, fmt.Errorf("%w: got 0x%02X, want 0x%02X", ErrFrameChecksum, buf[3], csWant), false
		}
		return append([]byte(nil), buf[:5]...), 5, nil, false

	case StartLong:
		if len(buf) < 4 {
			return nil, 0, nil, true
		}
		if buf[1] != buf[2] || buf[3] != StartLong || buf[1] < 3 {
			return append([]byte(nil), buf[:4]...), 1, fmt.Errorf("%w: L1=%d L2=%d S2=0x%02X", ErrFrameHeader, buf[1], buf[2], buf[3]), false
		}
		total := int(buf[1]) + 6
		if len(buf) < total {
			return nil, 0, nil, true
		}
		if buf[total-1] != StopByte {
			return append([]byte(nil), buf[:total]...), 1, fmt.Errorf("%w: 0x%02X", ErrFrameStop, buf[total-1]), false
		}
		csWant := core.Sum8(buf[4 : total-2])
		csGot := buf[total-2]
		if csGot != csWant {
			return append([]byte(nil), buf[:total]...), total, fmt.Errorf("%w: got 0x%02X, want 0x%02X", ErrFrameChecksum, csGot, csWant), false
		}
		return append([]byte(nil), buf[:total]...), total, nil, false

	default:
		// Resync past a single garbage byte without dropping trailing frames.
		return []byte{buf[0]}, 1, fmt.Errorf("%w: 0x%02X", ErrFrameHeader, buf[0]), false
	}
}
