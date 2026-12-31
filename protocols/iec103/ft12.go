// Package iec103 implements the IEC 60870-5-103 (DL/T 667-1999) informative
// interface of protection equipment.
//
// The original IEC 60870-5-103:1997 standard specifies unbalanced FT 1.2 framing
// over serial lines (RS-485/fiber, typically 9600 8E1). This package also
// supports the common engineering extension "FT 1.2 over TCP" (default port
// 2404), which transparently carries standard FT 1.2 frames over TCP and is NOT
// IEC 60870-5-104 APCI sliding-window transport.
package iec103

import (
	"errors"
	"fmt"

	"protosim/core"
)

const (
	ProtocolID           = "iec103"
	DefaultPort          = 2404
	ServerConfigFileName = "iec103-server.json"

	TransportTCP    = "tcp"
	TransportSerial = "serial"

	// FT 1.2 delimiters and single-character acknowledgement (IEC 60870-5-1 §6.2.4.2).
	FT12SingleCharACK byte = 0xE5
	FT12FixedStart    byte = 0x10
	FT12VarStart      byte = 0x68
	FT12End           byte = 0x16

	// MaxFT12Length is the maximum value of L (C + A + ASDU); since A is 1 byte,
	// MaxASDUSize is 253 bytes (IEC 60870-5-103 §6.1 note 2).
	MaxFT12Length = 255
	MaxASDUSize   = 253

	// BroadcastLinkAddr is the 1-byte global broadcast link address.
	BroadcastLinkAddr uint8 = 0xFF

	// Link control field bits (IEC 60870-5-2). RES (bit 7) is unused (0) in 103.
	CtrlRES    byte = 0x80
	CtrlPRM    byte = 0x40 // 1 = Primary->Secondary, 0 = Secondary->Primary
	CtrlFCB    byte = 0x20 // PRM=1: Frame Count Bit
	CtrlACD    byte = 0x20 // PRM=0: Access Demand (Class 1 data waiting)
	CtrlFCV    byte = 0x10 // PRM=1: Frame Count Valid
	CtrlDFC    byte = 0x10 // PRM=0: Data Flow Control (busy)
	CtrlFCMask byte = 0x0F

	// Primary -> Secondary function codes (PRM = 1).
	FCResetRemoteLink   byte = 0  // Reset remote link / communication unit (CU)
	FCUserDataConfirmed byte = 3  // Send/Confirm user data
	FCUserDataNoReply   byte = 4  // Send/No Reply user data (broadcast)
	FCResetFCB          byte = 7  // Reset FCB (IEC 60870-5-103 §6.3)
	FCRequestLinkStatus byte = 9  // Request status of link
	FCRequestClass1     byte = 10 // Request user data class 1
	FCRequestClass2     byte = 11 // Request user data class 2

	// Secondary -> Primary function codes (PRM = 0).
	FCACK            byte = 0  // Positive acknowledgement
	FCNACK           byte = 1  // Negative acknowledgement (busy / DFC)
	FCRespUserData   byte = 8  // Respond user data
	FCRespNoData     byte = 9  // Requested data not available
	FCStatusOfLink   byte = 11 // Status of link or access demand
	FCNotFunctioning byte = 14 // Link service not functioning
	FCNotImplemented byte = 15 // Link service not implemented
)

// Sentinel framing errors used for counter/error classification without text matching.
var (
	ErrFT12Empty    = errors.New("ft12: empty frame")
	ErrFT12Header   = errors.New("ft12: invalid header")
	ErrFT12Stop     = errors.New("ft12: invalid stop byte")
	ErrFT12Checksum = errors.New("ft12: checksum mismatch")
	ErrFT12TooLong  = errors.New("ft12: frame too long")
)

// FT12Kind classifies an FT 1.2 frame.
type FT12Kind uint8

const (
	FT12KindSingleChar FT12Kind = iota + 1
	FT12KindFixed
	FT12KindVariable
)

// FT12Frame represents one IEC 60870-5-103 FT 1.2 frame (always 1-byte link address).
type FT12Frame struct {
	Kind     FT12Kind
	Control  byte
	PRM      bool
	FCBOrACD bool
	FCVOrDFC bool
	FC       byte
	LinkAddr uint8
	ASDU     []byte
	Checksum byte
	Raw      []byte
}

// MakeCtrlPrimary builds a primary (PRM=1) control byte with RES=0.
func MakeCtrlPrimary(fcb, fcv bool, fc byte) byte {
	c := (fc & CtrlFCMask) | CtrlPRM
	if fcb {
		c |= CtrlFCB
	}
	if fcv {
		c |= CtrlFCV
	}
	return c
}

// MakeCtrlSecondary builds a secondary (PRM=0) control byte with RES=0.
func MakeCtrlSecondary(acd, dfc bool, fc byte) byte {
	c := fc & CtrlFCMask
	if acd {
		c |= CtrlACD
	}
	if dfc {
		c |= CtrlDFC
	}
	return c
}

// PrimaryFCVRequired reports whether a primary function code uses FCB/FCV.
func PrimaryFCVRequired(fc byte) bool {
	return fc == FCUserDataConfirmed || fc == FCRequestClass1 || fc == FCRequestClass2
}

// LinkFCName returns a localized human-readable name for a link control function code.
func LinkFCName(prm bool, fc byte) string {
	if prm {
		switch fc {
		case FCResetRemoteLink:
			return core.Tr("复位通信单元 (FC=0)", "Reset CU (FC=0)")
		case FCUserDataConfirmed:
			return core.Tr("发送/确认用户数据 (FC=3)", "Send/confirm user data (FC=3)")
		case FCUserDataNoReply:
			return core.Tr("发送/无回答广播 (FC=4)", "Send/no-reply broadcast (FC=4)")
		case FCResetFCB:
			return core.Tr("复位帧计数位 FCB (FC=7)", "Reset FCB (FC=7)")
		case FCRequestLinkStatus:
			return core.Tr("召唤链路状态 (FC=9)", "Request link status (FC=9)")
		case FCRequestClass1:
			return core.Tr("召唤1级用户数据 (FC=10)", "Request Class 1 data (FC=10)")
		case FCRequestClass2:
			return core.Tr("召唤2级用户数据 (FC=11)", "Request Class 2 data (FC=11)")
		default:
			return fmt.Sprintf(core.Tr("主站 FC=%d", "Master FC=%d"), fc)
		}
	}
	switch fc {
	case FCACK:
		return core.Tr("肯定确认 ACK (FC=0)", "Positive ACK (FC=0)")
	case FCNACK:
		return core.Tr("否定确认/忙 NACK (FC=1)", "NACK/busy (FC=1)")
	case FCRespUserData:
		return core.Tr("响应用户数据 (FC=8)", "Respond user data (FC=8)")
	case FCRespNoData:
		return core.Tr("无所召唤数据 (FC=9)", "No requested data (FC=9)")
	case FCStatusOfLink:
		return core.Tr("响应链路状态 (FC=11)", "Link status (FC=11)")
	case FCNotFunctioning:
		return core.Tr("链路服务未工作 (FC=14)", "Link service not functioning (FC=14)")
	case FCNotImplemented:
		return core.Tr("链路服务未实现 (FC=15)", "Link service not implemented (FC=15)")
	default:
		return fmt.Sprintf(core.Tr("子站 FC=%d", "Slave FC=%d"), fc)
	}
}

// EncodeSingleCharACK returns the single-character confirmation 0xE5.
func EncodeSingleCharACK() []byte {
	return []byte{FT12SingleCharACK}
}

// EncodeFixedFrame encodes a 5-byte fixed-length FT 1.2 frame (0x10 C A CS 0x16).
func EncodeFixedFrame(ctrl, addr byte) []byte {
	cs := ctrl + addr
	return []byte{FT12FixedStart, ctrl, addr, cs, FT12End}
}

// EncodeVarFrame encodes a variable-length FT 1.2 frame (0x68 L L 0x68 C A ASDU CS 0x16).
func EncodeVarFrame(ctrl, addr byte, asdu []byte) ([]byte, error) {
	if len(asdu) > MaxASDUSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrFT12TooLong, len(asdu), MaxASDUSize)
	}
	l := byte(2 + len(asdu))
	out := make([]byte, 0, int(l)+6)
	out = append(out, FT12VarStart, l, l, FT12VarStart, ctrl, addr)
	out = append(out, asdu...)
	cs := core.Sum8(out[4:])
	out = append(out, cs, FT12End)
	return out, nil
}

// DecodeFT12Frame decodes a single complete FT 1.2 frame with 1-byte link address.
func DecodeFT12Frame(raw []byte) (FT12Frame, error) {
	if len(raw) == 0 {
		return FT12Frame{}, fmt.Errorf("%w: %s", ErrFT12Empty, core.Tr("空 FT1.2 帧", "Empty FT1.2 frame"))
	}
	switch raw[0] {
	case FT12SingleCharACK:
		if len(raw) != 1 {
			return FT12Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: %s", ErrFT12Header, core.Tr("单字符确认帧长度必须为 1", "Single-char ACK must be 1 byte"))
		}
		return FT12Frame{
			Kind: FT12KindSingleChar,
			PRM:  false,
			FC:   FCACK,
			Raw:  []byte{FT12SingleCharACK},
		}, nil

	case FT12FixedStart:
		if len(raw) != 5 {
			return FT12Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: %s (%d)", ErrFT12Header, core.Tr("固定长帧长度应为 5 字节", "Fixed frame must be 5 bytes"), len(raw))
		}
		if raw[4] != FT12End {
			return FT12Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: 0x%02X", ErrFT12Stop, raw[4])
		}
		csWant := raw[1] + raw[2]
		if raw[3] != csWant {
			return FT12Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: got 0x%02X, want 0x%02X", ErrFT12Checksum, raw[3], csWant)
		}
		c := raw[1]
		return FT12Frame{
			Kind:     FT12KindFixed,
			Control:  c,
			PRM:      c&CtrlPRM != 0,
			FCBOrACD: c&CtrlFCB != 0,
			FCVOrDFC: c&CtrlFCV != 0,
			FC:       c & CtrlFCMask,
			LinkAddr: raw[2],
			Checksum: raw[3],
			Raw:      append([]byte(nil), raw...),
		}, nil

	case FT12VarStart:
		if len(raw) < 8 {
			return FT12Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: %s (%d)", ErrFT12Header, core.Tr("可变长帧过短", "Variable frame too short"), len(raw))
		}
		if raw[1] != raw[2] || raw[3] != FT12VarStart {
			return FT12Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: L1=%d L2=%d S2=0x%02X", ErrFT12Header, raw[1], raw[2], raw[3])
		}
		l := int(raw[1])
		if l < 2 || len(raw) != l+6 {
			return FT12Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: L=%d len=%d", ErrFT12Header, l, len(raw))
		}
		if raw[len(raw)-1] != FT12End {
			return FT12Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: 0x%02X", ErrFT12Stop, raw[len(raw)-1])
		}
		csWant := core.Sum8(raw[4 : 4+l])
		csGot := raw[len(raw)-2]
		if csGot != csWant {
			return FT12Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: got 0x%02X, want 0x%02X", ErrFT12Checksum, csGot, csWant)
		}
		c := raw[4]
		asdu := make([]byte, l-2)
		copy(asdu, raw[6:4+l])
		return FT12Frame{
			Kind:     FT12KindVariable,
			Control:  c,
			PRM:      c&CtrlPRM != 0,
			FCBOrACD: c&CtrlFCB != 0,
			FCVOrDFC: c&CtrlFCV != 0,
			FC:       c & CtrlFCMask,
			LinkAddr: raw[5],
			ASDU:     asdu,
			Checksum: csGot,
			Raw:      append([]byte(nil), raw...),
		}, nil

	default:
		return FT12Frame{Raw: append([]byte(nil), raw...)}, fmt.Errorf("%w: 0x%02X", ErrFT12Header, raw[0])
	}
}

// ExtractFT12Frame extracts the next complete FT 1.2 frame from a stream buffer.
// On malformed header/stop/checksum, it consumes 1 byte (or the bad frame slice)
// and returns a sentinel-wrapped error so callers can resync and count errors.
func ExtractFT12Frame(buf []byte) (frame []byte, consumed int, err error, needMore bool) {
	if len(buf) == 0 {
		return nil, 0, nil, true
	}
	switch buf[0] {
	case FT12SingleCharACK:
		return []byte{FT12SingleCharACK}, 1, nil, false

	case FT12FixedStart:
		if len(buf) < 5 {
			return nil, 0, nil, true
		}
		if buf[4] != FT12End {
			return append([]byte(nil), buf[:5]...), 1, fmt.Errorf("%w: 0x%02X", ErrFT12Stop, buf[4]), false
		}
		csWant := buf[1] + buf[2]
		if buf[3] != csWant {
			return append([]byte(nil), buf[:5]...), 5, fmt.Errorf("%w: got 0x%02X, want 0x%02X", ErrFT12Checksum, buf[3], csWant), false
		}
		return append([]byte(nil), buf[:5]...), 5, nil, false

	case FT12VarStart:
		if len(buf) < 4 {
			return nil, 0, nil, true
		}
		if buf[1] != buf[2] || buf[3] != FT12VarStart || buf[1] < 2 {
			return append([]byte(nil), buf[:4]...), 1, fmt.Errorf("%w: L1=%d L2=%d S2=0x%02X", ErrFT12Header, buf[1], buf[2], buf[3]), false
		}
		total := int(buf[1]) + 6
		if len(buf) < total {
			return nil, 0, nil, true
		}
		if buf[total-1] != FT12End {
			return append([]byte(nil), buf[:total]...), 1, fmt.Errorf("%w: 0x%02X", ErrFT12Stop, buf[total-1]), false
		}
		csWant := core.Sum8(buf[4 : total-2])
		csGot := buf[total-2]
		if csGot != csWant {
			return append([]byte(nil), buf[:total]...), total, fmt.Errorf("%w: got 0x%02X, want 0x%02X", ErrFT12Checksum, csGot, csWant), false
		}
		return append([]byte(nil), buf[:total]...), total, nil, false

	default:
		// Skip single leading noise byte to resynchronize on the next valid start byte.
		return []byte{buf[0]}, 1, fmt.Errorf("%w: 0x%02X", ErrFT12Header, buf[0]), false
	}
}
