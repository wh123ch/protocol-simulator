package enip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"protosim/core"
)

// ENIP Encapsulation Commands (verified in packet-enip.c).
const (
	CmdNOP               uint16 = 0x0000
	CmdListServices      uint16 = 0x0004
	CmdListIdentity      uint16 = 0x0063
	CmdListInterfaces    uint16 = 0x0064
	CmdRegisterSession   uint16 = 0x0065
	CmdUnRegisterSession uint16 = 0x0066
	CmdSendRRData        uint16 = 0x006F
	CmdSendUnitData      uint16 = 0x0070

	// ENIP Status codes.
	EncapOK             uint32 = 0x0000
	EncapErrInvalidCmd  uint32 = 0x0001
	EncapErrMemory      uint32 = 0x0002
	EncapErrInvalidData uint32 = 0x0003
	EncapErrBadSession  uint32 = 0x0064
	EncapErrBadLen      uint32 = 0x0065
	EncapErrBadProto    uint32 = 0x0069

	// CPF Item Type IDs (verified in packet-enip.c).
	CPFNull             uint16 = 0x0000
	CPFCIPIdentity      uint16 = 0x000C
	CPFConnAddress      uint16 = 0x00A1
	CPFConnData         uint16 = 0x00B1
	CPFUnconnData       uint16 = 0x00B2
	CPFListServicesResp uint16 = 0x0100
	CPFSeqAddress       uint16 = 0x8002

	// CIP Common & Logix Services.
	SvcGetAttrAll      byte = 0x01
	SvcReset           byte = 0x05
	SvcMultiService    byte = 0x0A
	SvcGetAttrSingle   byte = 0x0E
	SvcSetAttrSingle   byte = 0x10
	SvcReadTag         byte = 0x4C
	SvcWriteTag        byte = 0x4D
	SvcForwardClose    byte = 0x4E
	SvcUnconnSend      byte = 0x52
	SvcReadTagFrag     byte = 0x52 // same code as UnconnSend, distinguished by EPATH (Symbolic vs Class 0x06)
	SvcWriteTagFrag    byte = 0x53
	SvcForwardOpen     byte = 0x54
	SvcGetInstAttrList byte = 0x55
	SvcLargeFwdOpen    byte = 0x5B

	// CIP Classes.
	ClassIdentity uint16 = 0x01
	ClassRouter   uint16 = 0x02
	ClassAssembly uint16 = 0x04
	ClassConnMgr  uint16 = 0x06
	ClassSymbol   uint16 = 0x6B
	ClassTemplate uint16 = 0x6C
	ClassTCPIP    uint16 = 0xF5
	ClassEthLink  uint16 = 0xF6

	// CIP Data Types.
	CIPBool   uint16 = 0x00C1
	CIPSint   uint16 = 0x00C2
	CIPInt    uint16 = 0x00C3
	CIPDint   uint16 = 0x00C4
	CIPReal   uint16 = 0x00CA
	CIPString uint16 = 0x02A0 // Logix abbreviated struct string

	// CIP General Status Codes.
	CIPOK               byte = 0x00
	CIPPathSegErr       byte = 0x04
	CIPPathUnknown      byte = 0x05
	CIPPartialTransfer  byte = 0x06
	CIPServiceNotSup    byte = 0x08
	CIPInvalidAttrVal    byte = 0x09
	CIPAttrNotSettable   byte = 0x0E
	CIPAttrNotSupported  byte = 0x14
)

func FormatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > 256 {
		b = b[:256]
	}
	var sb strings.Builder
	sb.Grow(len(b)*3 - 1)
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

func CmdName(cmd uint16) string {
	switch cmd {
	case CmdListServices:
		return "ListServices"
	case CmdListIdentity:
		return "ListIdentity"
	case CmdListInterfaces:
		return "ListInterfaces"
	case CmdRegisterSession:
		return "RegisterSession"
	case CmdUnRegisterSession:
		return "UnRegisterSession"
	case CmdSendRRData:
		return "SendRRData"
	case CmdSendUnitData:
		return "SendUnitData"
	default:
		return fmt.Sprintf("0x%04X", cmd)
	}
}

func CIPStatusName(st byte) string {
	switch st {
	case CIPOK:
		return "Success (0x00)"
	case CIPPathSegErr:
		return "Path Segment Error (0x04)"
	case CIPPathUnknown:
		return "Path Destination Unknown (0x05)"
	case CIPServiceNotSup:
		return "Service Not Supported (0x08)"
	case CIPInvalidAttrVal:
		return "Invalid Attribute Value (0x09)"
	case CIPAttrNotSettable:
		return "Attribute Not Settable (0x0E)"
	case CIPAttrNotSupported:
		return "Attribute Not Supported (0x14)"
	default:
		return fmt.Sprintf("0x%02X", st)
	}
}

func CIPTypeCode(name string) uint16 {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "BOOL":
		return CIPBool
	case "SINT":
		return CIPSint
	case "INT":
		return CIPInt
	case "DINT":
		return CIPDint
	case "REAL":
		return CIPReal
	case "STRING":
		return CIPString
	default:
		return CIPDint
	}
}

func CIPTypeName(code uint16) string {
	switch code {
	case CIPBool:
		return "BOOL"
	case CIPSint:
		return "SINT"
	case CIPInt:
		return "INT"
	case CIPDint:
		return "DINT"
	case CIPReal:
		return "REAL"
	case CIPString:
		return "STRING"
	default:
		return fmt.Sprintf("0x%04X", code)
	}
}

func EncodeCIPValue(typeName, valStr string) ([]byte, uint16, error) {
	code := CIPTypeCode(typeName)
	s := strings.TrimSpace(valStr)
	switch code {
	case CIPBool:
		l := strings.ToLower(s)
		if l == "1" || l == "true" || l == "on" {
			return []byte{1}, CIPBool, nil
		}
		if l == "0" || l == "false" || l == "off" {
			return []byte{0}, CIPBool, nil
		}
		return nil, CIPBool, fmt.Errorf(core.Tr("无效 BOOL: %s", "Invalid BOOL: %s"), valStr)
	case CIPSint:
		v, err := strconv.ParseInt(s, 0, 8)
		return []byte{byte(int8(v))}, CIPSint, err
	case CIPInt:
		v, err := strconv.ParseInt(s, 0, 16)
		b := make([]byte, 2)
		binary.LittleEndian.PutUint16(b, uint16(int16(v)))
		return b, CIPInt, err
	case CIPDint:
		v, err := strconv.ParseInt(s, 0, 32)
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, uint32(int32(v)))
		return b, CIPDint, err
	case CIPReal:
		v, err := strconv.ParseFloat(s, 32)
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, math.Float32bits(float32(v)))
		return b, CIPReal, err
	case CIPString:
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint16(len(s)))
		buf.WriteString(s)
		return buf.Bytes(), CIPString, nil
	default:
		return nil, code, fmt.Errorf(core.Tr("不支持类型: %s", "Unsupported type: %s"), typeName)
	}
}

func DecodeCIPValue(code uint16, data []byte) string {
	switch code {
	case CIPBool:
		if len(data) >= 1 && data[0] != 0 {
			return "true"
		}
		return "false"
	case CIPSint:
		if len(data) >= 1 {
			return fmt.Sprintf("%d", int8(data[0]))
		}
	case CIPInt:
		if len(data) >= 2 {
			return fmt.Sprintf("%d", int16(binary.LittleEndian.Uint16(data[:2])))
		}
	case CIPDint:
		if len(data) >= 4 {
			return fmt.Sprintf("%d", int32(binary.LittleEndian.Uint32(data[:4])))
		}
	case CIPReal:
		if len(data) >= 4 {
			return fmt.Sprintf("%.4f", math.Float32frombits(binary.LittleEndian.Uint32(data[:4])))
		}
	case CIPString:
		if len(data) >= 2 {
			n := int(binary.LittleEndian.Uint16(data[:2]))
			if 2+n <= len(data) {
				return string(data[2 : 2+n])
			}
		}
	}
	return FormatHex(data)
}

// EncapPacket is the 24-byte EtherNet/IP Encapsulation packet.
type EncapPacket struct {
	Command uint16
	Session uint32
	Status  uint32
	Context [8]byte
	Options uint32
	Data    []byte
	Raw     []byte
}

func BuildEncap(cmd uint16, session uint32, status uint32, ctx [8]byte, data []byte) []byte {
	out := make([]byte, 24+len(data))
	binary.LittleEndian.PutUint16(out[0:2], cmd)
	binary.LittleEndian.PutUint16(out[2:4], uint16(len(data)))
	binary.LittleEndian.PutUint32(out[4:8], session)
	binary.LittleEndian.PutUint32(out[8:12], status)
	copy(out[12:20], ctx[:])
	binary.LittleEndian.PutUint32(out[20:24], 0)
	copy(out[24:], data)
	return out
}

func ReadEncap(r io.Reader) (EncapPacket, error) {
	var hdr [24]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return EncapPacket{}, err
	}
	dlen := int(binary.LittleEndian.Uint16(hdr[2:4]))
	if dlen > 65535 {
		return EncapPacket{Raw: hdr[:]}, fmt.Errorf(core.Tr("ENIP 数据长度非法: %d", "Invalid ENIP data length: %d"), dlen)
	}
	raw := make([]byte, 24+dlen)
	copy(raw[:24], hdr[:])
	if dlen > 0 {
		if _, err := io.ReadFull(r, raw[24:]); err != nil {
			return EncapPacket{Raw: hdr[:]}, err
		}
	}
	var p EncapPacket
	p.Command = binary.LittleEndian.Uint16(hdr[0:2])
	p.Session = binary.LittleEndian.Uint32(hdr[4:8])
	p.Status = binary.LittleEndian.Uint32(hdr[8:12])
	copy(p.Context[:], hdr[12:20])
	p.Options = binary.LittleEndian.Uint32(hdr[20:24])
	p.Data = raw[24:]
	p.Raw = raw
	return p, nil
}

type CPFItem struct {
	TypeID uint16
	Data   []byte
}

func EncodeCPF(items []CPFItem) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(items)))
	for _, it := range items {
		_ = binary.Write(&buf, binary.LittleEndian, it.TypeID)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(len(it.Data)))
		buf.Write(it.Data)
	}
	return buf.Bytes()
}

func DecodeCPF(b []byte) ([]CPFItem, error) {
	if len(b) < 2 {
		return nil, errors.New(core.Tr("CPF 过短", "CPF too short"))
	}
	n := int(binary.LittleEndian.Uint16(b[0:2]))
	off := 2
	items := make([]CPFItem, 0, n)
	for i := 0; i < n; i++ {
		if off+4 > len(b) {
			return nil, errors.New(core.Tr("CPF 项越界", "CPF item out of bounds"))
		}
		tid := binary.LittleEndian.Uint16(b[off : off+2])
		l := int(binary.LittleEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if off+l > len(b) {
			return nil, errors.New(core.Tr("CPF 项数据截断", "CPF item data truncated"))
		}
		items = append(items, CPFItem{TypeID: tid, Data: append([]byte(nil), b[off:off+l]...)})
		off += l
	}
	return items, nil
}

func EncodeSendRRData(timeout uint16, cipPayload []byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // InterfaceHandle=CIP
	_ = binary.Write(&buf, binary.LittleEndian, timeout)
	buf.Write(EncodeCPF([]CPFItem{
		{TypeID: CPFNull},
		{TypeID: CPFUnconnData, Data: cipPayload},
	}))
	return buf.Bytes()
}

func EncodeSendUnitData(connID uint32, seq uint16, cipPayload []byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	addr := make([]byte, 4)
	binary.LittleEndian.PutUint32(addr, connID)
	cd := make([]byte, 2+len(cipPayload))
	binary.LittleEndian.PutUint16(cd[0:2], seq)
	copy(cd[2:], cipPayload)
	buf.Write(EncodeCPF([]CPFItem{
		{TypeID: CPFConnAddress, Data: addr},
		{TypeID: CPFConnData, Data: cd},
	}))
	return buf.Bytes()
}

// EncodeLogicalPath encodes Class / Instance / optional Attribute EPATH.
func EncodeLogicalPath(classID, instID uint16, attrID uint16, hasAttr bool) []byte {
	out := []byte{0x20, byte(classID), 0x24, byte(instID)}
	if hasAttr {
		out = append(out, 0x30, byte(attrID))
	}
	return out
}

// EncodeSymbolicPath encodes a Logix ANSI Extended Symbolic Segment (0x91).
func EncodeSymbolicPath(tag string) []byte {
	tb := []byte(tag)
	out := make([]byte, 0, 2+len(tb)+1)
	out = append(out, 0x91, byte(len(tb)))
	out = append(out, tb...)
	if len(tb)%2 == 1 {
		out = append(out, 0x00)
	}
	return out
}

type ParsedPath struct {
	TagName string
	ClassID uint16
	InstID  uint16
	AttrID  uint16
	HasAttr bool
}

func ParseEPATH(path []byte) ParsedPath {
	var p ParsedPath
	off := 0
	for off < len(path) {
		seg := path[off]
		off++
		switch seg {
		case 0x91:
			if off >= len(path) {
				return p
			}
			l := int(path[off])
			off++
			if off+l > len(path) {
				return p
			}
			p.TagName = string(path[off : off+l])
			off += l
			if l%2 == 1 && off < len(path) {
				off++
			}
		case 0x20:
			if off < len(path) {
				p.ClassID = uint16(path[off])
				off++
			}
		case 0x21:
			if off+2 < len(path) {
				p.ClassID = binary.LittleEndian.Uint16(path[off+1 : off+3])
				off += 3
			}
		case 0x24:
			if off < len(path) {
				p.InstID = uint16(path[off])
				off++
			}
		case 0x25:
			if off+2 < len(path) {
				p.InstID = binary.LittleEndian.Uint16(path[off+1 : off+3])
				off += 3
			}
		case 0x30:
			if off < len(path) {
				p.AttrID = uint16(path[off])
				p.HasAttr = true
				off++
			}
		default:
			return p
		}
	}
	return p
}

func BuildCIPReply(reqSvc, status byte, data []byte) []byte {
	out := make([]byte, 4+len(data))
	out[0] = reqSvc | 0x80
	out[1] = 0x00
	out[2] = status
	out[3] = 0x00 // additional status words
	copy(out[4:], data)
	return out
}

func ParseCIPReply(b []byte) (svc byte, status byte, data []byte, err error) {
	if len(b) < 4 {
		return 0, 0, nil, errors.New(core.Tr("CIP 应答过短", "CIP reply too short"))
	}
	addWords := int(b[3])
	hdrEnd := 4 + addWords*2
	if hdrEnd > len(b) {
		return 0, 0, nil, errors.New(core.Tr("CIP 附加状态越界", "CIP additional status out of bounds"))
	}
	return b[0], b[2], b[hdrEnd:], nil
}
