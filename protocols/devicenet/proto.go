// Package devicenet implements verified ODVA CIP Vol. 3 / DeviceNet message groups,
// Explicit 8/8, 8/16, 16/8, 16/16 & Packed EPATH encoding, Fragmentation headers,
// Duplicate MAC ID Check, Group 3 UCMM (0x4B/0x4C), Group 4, and core CIP objects
// (Identity 0x01, Message Router 0x02, plus documented basic 0x03/0x04 boundaries)
// over the shared SLCAN Classic CAN serial layer (protocols/can).
package devicenet

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

// Explicit Message Body Formats (packet-devicenet.c:211-230, 273-392).
const (
	BodyFmt8_8   byte = 0x00
	BodyFmt8_16  byte = 0x01
	BodyFmt16_16 byte = 0x02
	BodyFmt16_8  byte = 0x03
	BodyFmtEPATH byte = 0x04

	// Fragmentation types (byte 1 bits 7..6 when byte 0 bit 7 Frag=1).
	FragFirst  byte = 0
	FragMiddle byte = 1
	FragLast   byte = 2
	FragAck    byte = 3

	// Group 3 UCMM services (packet-devicenet.c:151-164, 603-633).
	SvcOpenExplicit  byte = 0x4B
	SvcCloseExplicit byte = 0x4C
	SvcDevHeartbeat  byte = 0x4D
	SvcDevShutdown   byte = 0x4E

	// CIP Common Services (packet-cip.h:27-49).
	SvcGetAttrsAll   byte = 0x01
	SvcSetAttrsAll   byte = 0x02
	SvcReset         byte = 0x05
	SvcGetAttrSingle byte = 0x0E
	SvcSetAttrSingle byte = 0x10

	// CIP General Status Codes (packet-cip.h:105-151).
	CIPStatusOK             byte = 0x00
	CIPStatusSvcUnsup       byte = 0x08
	CIPStatusAttrNotSet     byte = 0x0E
	CIPStatusAttrUnsup      byte = 0x14
	CIPStatusTooMuchData    byte = 0x15
	CIPStatusObjNotExist    byte = 0x16
	CIPStatusInvalidParam   byte = 0x20
	CIPStatusGroup2Fail     byte = 0x2A
	CIPStatusAttrNotGet     byte = 0x2C
	CIPStatusStillProcess   byte = 0xFF
)

// ParsedID describes the decoded DeviceNet 11-bit CAN ID group/msg/mac.
type ParsedID struct {
	Group int
	MsgID uint16
	MAC   byte
	Name  string
}

func MakeGroup1ID(msgPrefix uint16, mac byte) uint32 {
	return uint32((msgPrefix & 0x03C0) | uint16(mac&0x3F))
}

func MakeGroup2ID(mac byte, msgID byte) uint32 {
	return uint32(0x400 | (uint16(mac&0x3F) << 3) | uint16(msgID&0x07))
}

func MakeGroup3ID(msgBits uint16, mac byte) uint32 {
	return uint32(0x600 | (msgBits & 0x01C0) | uint16(mac&0x3F))
}

// ParseCANID strictly decodes 11-bit DeviceNet CAN IDs per packet-devicenet.c:36-52, 413-765.
func ParseCANID(id uint32) (ParsedID, error) {
	if id >= 0x7F0 {
		return ParsedID{}, fmt.Errorf(core.Tr("非法/保留 DeviceNet CAN ID: 0x%03X (0x7F0..0x7FF 保留)", "Invalid/reserved DeviceNet CAN ID: 0x%03X (0x7F0..0x7FF reserved)"), id)
	}
	switch {
	case id <= 0x3FF:
		msg := uint16(id & 0x03C0)
		mac := byte(id & 0x003F)
		name := map[uint16]string{
			0x300: "G1 Multicast Poll Resp (S→M)",
			0x340: "G1 COS / Cyclic (S→M)",
			0x380: "G1 Bit-Strobe Resp (S→M)",
			0x3C0: "G1 Poll Resp / COS Ack (S→M)",
		}[msg]
		if name == "" {
			name = fmt.Sprintf(core.Tr("G1 IO Msg(0x%03X) [边界未细化]", "G1 IO Msg(0x%03X) [boundary unspecified]"), msg)
		}
		return ParsedID{Group: 1, MsgID: msg, MAC: mac, Name: name}, nil
	case id <= 0x5FF:
		msg := uint16(id & 0x0007)
		mac := byte((id & 0x01F8) >> 3)
		name := map[uint16]string{
			0: "G2 Bit-Strobe Cmd (M→S)",
			1: "G2 Multicast Poll Group (M→S)",
			2: "G2 COS/Cyclic Ack (M→S)",
			3: "G2 Slave Explicit/Unconn Resp (S→M)",
			4: "G2 Master Explicit Req (M→S)",
			5: "G2 Master Poll/COS/Cyclic Cmd (M→S)",
			6: "G2 Only Unconn Explicit Req (M→S)",
			7: "G2 Duplicate MAC ID Check",
		}[msg]
		return ParsedID{Group: 2, MsgID: msg, MAC: mac, Name: name}, nil
	case id <= 0x7BF:
		msg := uint16(id & 0x01C0)
		mac := byte(id & 0x003F)
		name := map[uint16]string{
			0x140: "G3 Unconn Explicit Resp (S→M)",
			0x180: "G3 Unconn Explicit Req (M→S)",
		}[msg]
		if name == "" {
			name = fmt.Sprintf("G3 Explicit Msg(0x%03X)", msg)
		}
		return ParsedID{Group: 3, MsgID: msg, MAC: mac, Name: name}, nil
	default:
		name := map[uint32]string{
			0x7EC: "G4 Comm Faulted Resp",
			0x7ED: "G4 Comm Faulted Req",
			0x7EE: "G4 Offline Ownership Resp",
			0x7EF: "G4 Offline Ownership Req",
		}[id]
		if name == "" {
			name = fmt.Sprintf("G4 Reserved (0x%03X)", id)
		}
		return ParsedID{Group: 4, MsgID: uint16(id & 0x3F), Name: name}, nil
	}
}

// ExplicitReq holds a decoded non-fragmented DeviceNet Explicit Message request
// (fixing all 5 Wireshark packet-devicenet.c parser bugs noted in our analysis doc).
type ExplicitReq struct {
	SrcOrDstMAC byte
	XID         bool
	IsResp      bool
	Service     byte
	Class       uint16
	Instance    uint16
	HasAttr     bool
	Attr        uint16
	Data        []byte
}

func EncodeFragHeader(fragType, fragCount byte) byte {
	return ((fragType & 0x03) << 6) | (fragCount & 0x3F)
}

func DecodeFragHeader(b byte) (fragType, fragCount byte) {
	return (b >> 6) & 0x03, b & 0x3F
}

func EncodeDupMAC(isResp bool, port byte, vendorID uint16, serial uint32) []byte {
	b := make([]byte, 7)
	b[0] = port & 0x7F
	if isResp {
		b[0] |= 0x80
	}
	binary.LittleEndian.PutUint16(b[1:3], vendorID)
	binary.LittleEndian.PutUint32(b[3:7], serial)
	return b
}

func EncodeExplicitReq(mac byte, fmtCode byte, svc byte, class, instance uint16, hasAttr bool, attr uint16, data []byte) []byte {
	b := []byte{mac & 0x3F, svc & 0x7F}
	switch fmtCode {
	case BodyFmt8_16:
		b = append(b, byte(class), byte(instance), byte(instance>>8))
		if hasAttr {
			b = append(b, byte(attr))
		}
	case BodyFmt16_16:
		b = append(b, byte(class), byte(class>>8), byte(instance), byte(instance>>8))
		if hasAttr {
			b = append(b, byte(attr))
		}
	case BodyFmt16_8:
		b = append(b, byte(class), byte(class>>8), byte(instance))
		if hasAttr {
			b = append(b, byte(attr))
		}
	case BodyFmtEPATH:
		if class <= 0xFF {
			b = append(b, 0x20, byte(class))
		} else {
			b = append(b, 0x21, 0x00, byte(class), byte(class>>8))
		}
		if instance <= 0xFF {
			b = append(b, 0x24, byte(instance))
		} else {
			b = append(b, 0x25, 0x00, byte(instance), byte(instance>>8))
		}
		if hasAttr {
			if attr <= 0xFF {
				b = append(b, 0x30, byte(attr))
			} else {
				b = append(b, 0x31, 0x00, byte(attr), byte(attr>>8))
			}
		}
	default: // BodyFmt8_8
		b = append(b, byte(class), byte(instance))
		if hasAttr {
			b = append(b, byte(attr))
		}
	}
	return append(b, data...)
}

func DecodeExplicitReq(raw []byte, fmtCode byte) (ExplicitReq, error) {
	if len(raw) < 2 {
		return ExplicitReq{}, errors.New(core.Tr("显式报文长度不足 2B", "Explicit message shorter than 2B"))
	}
	r := ExplicitReq{
		SrcOrDstMAC: raw[0] & 0x3F,
		XID:         raw[0]&0x40 != 0,
		IsResp:      raw[1]&0x80 != 0, // fix Wireshark bug #4 (check 0x80, not 0x7F!)
		Service:     raw[1] & 0x7F,
	}
	if r.IsResp {
		r.Data = append([]byte(nil), raw[2:]...)
		return r, nil
	}
	off := 2
	needAttr := r.Service == SvcGetAttrSingle || r.Service == SvcSetAttrSingle
	switch fmtCode {
	case BodyFmt8_8:
		if len(raw) < off+2 {
			return r, errors.New(core.Tr("8/8 显式报文体过短", "8/8 explicit message body too short"))
		}
		r.Class = uint16(raw[off])
		r.Instance = uint16(raw[off+1])
		off += 2
		if needAttr && off < len(raw) {
			r.HasAttr = true
			r.Attr = uint16(raw[off])
			off++
		}
	case BodyFmt8_16:
		if len(raw) < off+3 {
			return r, errors.New(core.Tr("8/16 显式报文体过短", "8/16 explicit message body too short"))
		}
		r.Class = uint16(raw[off])
		r.Instance = binary.LittleEndian.Uint16(raw[off+1 : off+3])
		off += 3 // fix Wireshark bug #2 (must advance by 2 for instance16!)
		if needAttr && off < len(raw) {
			r.HasAttr = true
			r.Attr = uint16(raw[off])
			off++
		}
	case BodyFmt16_16:
		if len(raw) < off+4 {
			return r, errors.New(core.Tr("16/16 显式报文体过短", "16/16 explicit message body too short"))
		}
		r.Class = binary.LittleEndian.Uint16(raw[off : off+2])
		r.Instance = binary.LittleEndian.Uint16(raw[off+2 : off+4])
		off += 4
		if needAttr && off < len(raw) {
			r.HasAttr = true
			r.Attr = uint16(raw[off]) // fix Wireshark bug #3 (1B attr!)
			off++
		}
	case BodyFmt16_8:
		if len(raw) < off+3 {
			return r, errors.New(core.Tr("16/8 显式报文体过短", "16/8 explicit message body too short"))
		}
		r.Class = binary.LittleEndian.Uint16(raw[off : off+2])
		r.Instance = uint16(raw[off+2])
		off += 3
		if needAttr && off < len(raw) {
			r.HasAttr = true
			r.Attr = uint16(raw[off])
			off++
		}
	case BodyFmtEPATH:
		for off < len(raw) {
			seg := raw[off]
			switch seg {
			case 0x20:
				if off+2 > len(raw) {
					return r, errors.New(core.Tr("EPATH Class 8b 越界", "EPATH Class 8b out of bounds"))
				}
				r.Class = uint16(raw[off+1])
				off += 2
			case 0x21:
				if off+4 > len(raw) {
					return r, errors.New(core.Tr("EPATH Class 16b 越界", "EPATH Class 16b out of bounds"))
				}
				r.Class = binary.LittleEndian.Uint16(raw[off+2 : off+4])
				off += 4
			case 0x24:
				if off+2 > len(raw) {
					return r, errors.New(core.Tr("EPATH Inst 8b 越界", "EPATH Inst 8b out of bounds"))
				}
				r.Instance = uint16(raw[off+1])
				off += 2
			case 0x25:
				if off+4 > len(raw) {
					return r, errors.New(core.Tr("EPATH Inst 16b 越界", "EPATH Inst 16b out of bounds"))
				}
				r.Instance = binary.LittleEndian.Uint16(raw[off+2 : off+4])
				off += 4
			case 0x30:
				if off+2 > len(raw) {
					return r, errors.New(core.Tr("EPATH Attr 8b 越界", "EPATH Attr 8b out of bounds"))
				}
				r.HasAttr = true
				r.Attr = uint16(raw[off+1])
				off += 2
			case 0x31:
				if off+4 > len(raw) {
					return r, errors.New(core.Tr("EPATH Attr 16b 越界", "EPATH Attr 16b out of bounds"))
				}
				r.HasAttr = true
				r.Attr = binary.LittleEndian.Uint16(raw[off+2 : off+4])
				off += 4
			default:
				goto doneEPATH
			}
		}
	doneEPATH:
	}
	if off < len(raw) {
		r.Data = append([]byte(nil), raw[off:]...) // fix Wireshark bug #1
	}
	return r, nil
}

func EncodeCIPResp(mac byte, svc byte, status byte, payload []byte) []byte {
	out := make([]byte, 0, 4+len(payload))
	out = append(out, mac&0x3F, svc|0x80, status)
	out = append(out, payload...)
	return out
}

func formatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var sb strings.Builder
	const h = "0123456789ABCDEF"
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteByte(h[v>>4])
		sb.WriteByte(h[v&0x0F])
	}
	return sb.String()
}

func parseHex(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", ":", "", "-", "", "\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, nil
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("十六进制长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}
