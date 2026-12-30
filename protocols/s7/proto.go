package s7

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

// TPKT (RFC 1006) constants.
const (
	TPKTVersion  byte = 0x03
	TPKTReserved byte = 0x00
	TPKTMinLen        = 7
	TPKTMaxLen        = 65535
)

// COTP (ISO 8073 Class 0) PDU types and parameter codes.
const (
	COTPCR byte = 0xE0 // Connection Request
	COTPCC byte = 0xD0 // Connection Confirm
	COTPDR byte = 0x80 // Disconnect Request
	COTPDC byte = 0xC0 // Disconnect Confirm
	COTPER byte = 0x70 // TPDU Error
	COTPDT byte = 0xF0 // Data

	COTPParamTPDUSize byte = 0xC0
	COTPParamSrcTSAP  byte = 0xC1
	COTPParamDstTSAP  byte = 0xC2

	COTPDiscNormal      byte = 0x00
	COTPDiscCongestion  byte = 0x01
	COTPDiscInvalidTSAP byte = 0x03 // Address unknown
	COTPDiscRejected    byte = 0x04
)

// S7comm constants verified against Wireshark epan/dissectors/packet-s7comm.c.
const (
	S7ProtocolID byte = 0x32

	ROSCTRJob      byte = 0x01
	ROSCTRAck      byte = 0x02
	ROSCTRAckData  byte = 0x03
	ROSCTRUserdata byte = 0x07

	FuncSetupComm byte = 0xF0
	FuncReadVar   byte = 0x04
	FuncWriteVar  byte = 0x05
	FuncPIService byte = 0x28
	FuncPLCStop   byte = 0x29

	VarSpecType byte = 0x12
	SyntaxS7Any byte = 0x10

	// Memory Area Codes (verified in packet-s7comm.c).
	AreaI  byte = 0x81 // Process Inputs (I / PE)
	AreaQ  byte = 0x82 // Process Outputs (Q / PA)
	AreaM  byte = 0x83 // Flags / Merkers (M)
	AreaDB byte = 0x84 // Data Blocks (DB)
	AreaDI byte = 0x85 // Instance Data Blocks (DI)
	AreaC  byte = 0x1C // S7 Counters (28)
	AreaT  byte = 0x1D // S7 Timers (29)

	// Address Item Transport Sizes (parameter block).
	TSizeBit     byte = 0x01
	TSizeByte    byte = 0x02
	TSizeChar    byte = 0x03
	TSizeWord    byte = 0x04
	TSizeInt     byte = 0x05
	TSizeDWord   byte = 0x06
	TSizeDInt    byte = 0x07
	TSizeReal    byte = 0x08
	TSizeCounter byte = 0x1C
	TSizeTimer   byte = 0x1D

	// Data Item Transport Sizes (data block).
	// Length is in BITS for 0x03/0x04/0x05, in BYTES for 0x06/0x07/0x09!
	DataTSizeNull  byte = 0x00
	DataTSizeBit   byte = 0x03
	DataTSizeByte  byte = 0x04
	DataTSizeInt   byte = 0x05
	DataTSizeDInt  byte = 0x06
	DataTSizeReal  byte = 0x07
	DataTSizeOctet byte = 0x09

	// Item-level return codes.
	RetReserved         byte = 0x00
	RetHWFault          byte = 0x01
	RetAccessNotAllowed byte = 0x03
	RetOutOfRange       byte = 0x05
	RetNotSupported     byte = 0x06
	RetSizeMismatch     byte = 0x07
	RetObjectNotExist   byte = 0x0A
	RetOK               byte = 0xFF

	// Header Error Codes (Ack_Data / Userdata).
	ErrCodeOK            uint16 = 0x0000
	ErrCodeNotSupported  uint16 = 0x8104
	ErrCodeInvalidState  uint16 = 0x8404
	ErrCodePDUSize       uint16 = 0x8500
	ErrCodeInvalidSZLID  uint16 = 0xD401
	ErrCodeInvalidParam  uint16 = 0x0112

	// Userdata groups & subfunctions.
	UDTypeRequest  byte = 0x04 // 4 = request
	UDTypeResponse byte = 0x08 // 8 = response
	UDGroupCPU     byte = 0x04
	UDGroupTime    byte = 0x07

	UDSubReadSZL   byte = 0x01
	UDSubReadClock byte = 0x01
	UDSubSetClock  byte = 0x02

	// Well-known SZL IDs.
	SZLModuleID    uint16 = 0x0011
	SZLComponentID uint16 = 0x001C
	SZLCPUStatus   uint16 = 0x0424

	// SZL 0x0424 BZU_ID values.
	CPUStateStopInternal byte = 0x03
	CPUStateRun          byte = 0x08
)

// FormatHex formats raw bytes as uppercase space-separated hex.
func FormatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(b)*3 - 1)
	const hexd = "0123456789ABCDEF"
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteByte(hexd[v>>4])
		sb.WriteByte(hexd[v&0x0F])
	}
	return sb.String()
}

// ParseHex parses a flexible hex string (ignores spaces, commas, 0x prefixes).
func ParseHex(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return []byte{}, nil
	}
	s = strings.ReplaceAll(s, "0x", "")
	s = strings.ReplaceAll(s, "0X", "")
	replacer := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", ",", "", "-", "", ":", "")
	s = replacer.Replace(s)
	if len(s)%2 != 0 {
		return nil, fmt.Errorf(core.Tr("十六进制字节长度必须为偶数: %d", "Hex string length must be even: %d"), len(s))
	}
	return hex.DecodeString(s)
}

// BuildTPKT wraps a COTP TPDU in an RFC 1006 TPKT header.
func BuildTPKT(payload []byte) []byte {
	total := 4 + len(payload)
	out := make([]byte, total)
	out[0] = TPKTVersion
	out[1] = TPKTReserved
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	copy(out[4:], payload)
	return out
}

// ReadTPKT reads a single complete RFC 1006 TPKT packet from r.
// Returns the full frame (including 4-byte header) and the COTP payload slice.
func ReadTPKT(r io.Reader) ([]byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, nil, err
	}
	if hdr[0] != TPKTVersion || hdr[1] != TPKTReserved {
		return hdr[:], nil, fmt.Errorf(core.Tr("非法 TPKT 报头: version=0x%02X reserved=0x%02X", "Invalid TPKT header: version=0x%02X reserved=0x%02X"), hdr[0], hdr[1])
	}
	total := int(binary.BigEndian.Uint16(hdr[2:4]))
	if total < TPKTMinLen || total > TPKTMaxLen {
		return hdr[:], nil, fmt.Errorf(core.Tr("非法 TPKT 长度: %d", "Invalid TPKT length: %d"), total)
	}
	frame := make([]byte, total)
	copy(frame[0:4], hdr[:])
	if _, err := io.ReadFull(r, frame[4:]); err != nil {
		return nil, nil, err
	}
	return frame, frame[4:], nil
}

// COTPPacket represents a decoded ISO 8073 COTP TPDU.
type COTPPacket struct {
	Type     byte
	DstRef   uint16
	SrcRef   uint16
	ClassOpt byte
	TPDUSize byte
	SrcTSAP  []byte
	DstTSAP  []byte
	Reason   byte
	TPDUNr   byte
	EOT      bool
	Data     []byte
}

func ParseCOTP(b []byte) (COTPPacket, error) {
	if len(b) < 3 {
		return COTPPacket{}, fmt.Errorf(core.Tr("COTP 长度不足: %d", "COTP length too short: %d"), len(b))
	}
	li := int(b[0])
	if li+1 > len(b) {
		return COTPPacket{}, fmt.Errorf(core.Tr("COTP LI(%d) 越界 (总长 %d)", "COTP LI(%d) out of bounds (total %d)"), li, len(b))
	}
	pduType := b[1]
	p := COTPPacket{Type: pduType}

	// For DT, high nibble 0xF0; lower nibble is reserved/credit.
	if pduType == COTPDT {
		if li < 2 {
			return COTPPacket{}, fmt.Errorf(core.Tr("COTP DT LI 过短: %d", "COTP DT LI too short: %d"), li)
		}
		nr := b[2]
		p.EOT = (nr & 0x80) != 0
		p.TPDUNr = nr & 0x7F
		p.Data = append([]byte(nil), b[li+1:]...)
		return p, nil
	}

	if pduType == COTPCR || pduType == COTPCC {
		if li < 6 {
			return COTPPacket{}, fmt.Errorf(core.Tr("COTP CR/CC LI 过短: %d", "COTP CR/CC LI too short: %d"), li)
		}
		p.DstRef = binary.BigEndian.Uint16(b[2:4])
		p.SrcRef = binary.BigEndian.Uint16(b[4:6])
		p.ClassOpt = b[6]
		off := 7
		end := li + 1
		for off+2 <= end {
			code := b[off]
			plen := int(b[off+1])
			off += 2
			if off+plen > end {
				return COTPPacket{}, fmt.Errorf(core.Tr("COTP 参数 0x%02X 长度(%d)越界", "COTP param 0x%02X length(%d) out of bounds"), code, plen)
			}
			val := b[off : off+plen]
			off += plen
			switch code {
			case COTPParamTPDUSize:
				if plen == 1 {
					p.TPDUSize = val[0]
				}
			case COTPParamSrcTSAP:
				p.SrcTSAP = append([]byte(nil), val...)
			case COTPParamDstTSAP:
				p.DstTSAP = append([]byte(nil), val...)
			}
		}
		return p, nil
	}

	if pduType == COTPDR || pduType == COTPDC {
		if li < 6 {
			return COTPPacket{}, fmt.Errorf(core.Tr("COTP DR/DC LI 过短: %d", "COTP DR/DC LI too short: %d"), li)
		}
		p.DstRef = binary.BigEndian.Uint16(b[2:4])
		p.SrcRef = binary.BigEndian.Uint16(b[4:6])
		p.Reason = b[6]
		return p, nil
	}

	if pduType == COTPER {
		if li >= 4 {
			p.DstRef = binary.BigEndian.Uint16(b[2:4])
			p.Reason = b[4]
		}
		return p, nil
	}

	return p, fmt.Errorf(core.Tr("未知 COTP PDU 类型: 0x%02X", "Unknown COTP PDU type: 0x%02X"), pduType)
}

func EncodeCOTPCR(dstRef, srcRef uint16, srcTSAP, dstTSAP []byte, tpduSizeExp byte) []byte {
	if tpduSizeExp == 0 {
		tpduSizeExp = 0x0A // 1024 bytes
	}
	params := make([]byte, 0, 12+len(srcTSAP)+len(dstTSAP))
	params = append(params, COTPParamTPDUSize, 1, tpduSizeExp)
	if len(srcTSAP) > 0 {
		params = append(params, COTPParamSrcTSAP, byte(len(srcTSAP)))
		params = append(params, srcTSAP...)
	}
	if len(dstTSAP) > 0 {
		params = append(params, COTPParamDstTSAP, byte(len(dstTSAP)))
		params = append(params, dstTSAP...)
	}
	li := 6 + len(params)
	out := make([]byte, 1+li)
	out[0] = byte(li)
	out[1] = COTPCR
	binary.BigEndian.PutUint16(out[2:4], dstRef)
	binary.BigEndian.PutUint16(out[4:6], srcRef)
	out[6] = 0x00 // Class 0
	copy(out[7:], params)
	return out
}

func EncodeCOTPCC(dstRef, srcRef uint16, srcTSAP, dstTSAP []byte, tpduSizeExp byte) []byte {
	if tpduSizeExp == 0 {
		tpduSizeExp = 0x0A
	}
	params := make([]byte, 0, 12+len(srcTSAP)+len(dstTSAP))
	params = append(params, COTPParamTPDUSize, 1, tpduSizeExp)
	if len(srcTSAP) > 0 {
		params = append(params, COTPParamSrcTSAP, byte(len(srcTSAP)))
		params = append(params, srcTSAP...)
	}
	if len(dstTSAP) > 0 {
		params = append(params, COTPParamDstTSAP, byte(len(dstTSAP)))
		params = append(params, dstTSAP...)
	}
	li := 6 + len(params)
	out := make([]byte, 1+li)
	out[0] = byte(li)
	out[1] = COTPCC
	binary.BigEndian.PutUint16(out[2:4], dstRef)
	binary.BigEndian.PutUint16(out[4:6], srcRef)
	out[6] = 0x00
	copy(out[7:], params)
	return out
}

func EncodeCOTPDT(s7Payload []byte, eot bool) []byte {
	out := make([]byte, 3+len(s7Payload))
	out[0] = 0x02
	out[1] = COTPDT
	if eot {
		out[2] = 0x80
	} else {
		out[2] = 0x00
	}
	copy(out[3:], s7Payload)
	return out
}

func EncodeCOTPDR(dstRef, srcRef uint16, reason byte) []byte {
	out := make([]byte, 7)
	out[0] = 0x06
	out[1] = COTPDR
	binary.BigEndian.PutUint16(out[2:4], dstRef)
	binary.BigEndian.PutUint16(out[4:6], srcRef)
	out[6] = reason
	return out
}

func EncodeCOTPDC(dstRef, srcRef uint16) []byte {
	out := make([]byte, 7)
	out[0] = 0x06
	out[1] = COTPDC
	binary.BigEndian.PutUint16(out[2:4], dstRef)
	binary.BigEndian.PutUint16(out[4:6], srcRef)
	out[6] = 0x00
	return out
}

// MakeTSAP constructs a 2-byte Siemens rack/slot TSAP.
func MakeTSAP(connType byte, rack, slot int) []byte {
	return []byte{connType, byte(((rack & 0x07) << 5) | (slot & 0x1F))}
}

// S7Header represents the 10-byte (Job/Userdata) or 12-byte (Ack/Ack_Data) header.
type S7Header struct {
	ProtocolID byte
	ROSCTR     byte
	PDURef     uint16
	ParamLen   uint16
	DataLen    uint16
	ErrClass   byte
	ErrCode    byte
}

// S7PDU represents a parsed S7comm PDU.
type S7PDU struct {
	Header S7Header
	Params []byte
	Data   []byte
}

func ParseS7PDU(b []byte) (S7PDU, error) {
	if len(b) < 10 {
		return S7PDU{}, fmt.Errorf(core.Tr("S7 PDU 过短: %d", "S7 PDU too short: %d"), len(b))
	}
	if b[0] != S7ProtocolID {
		return S7PDU{}, fmt.Errorf(core.Tr("非法 S7 ProtocolID: 0x%02X (期望 0x32)", "Invalid S7 ProtocolID: 0x%02X (expected 0x32)"), b[0])
	}
	h := S7Header{
		ProtocolID: b[0],
		ROSCTR:     b[1],
		PDURef:     binary.BigEndian.Uint16(b[4:6]),
		ParamLen:   binary.BigEndian.Uint16(b[6:8]),
		DataLen:    binary.BigEndian.Uint16(b[8:10]),
	}
	off := 10
	if h.ROSCTR == ROSCTRAck || h.ROSCTR == ROSCTRAckData {
		if len(b) < 12 {
			return S7PDU{}, fmt.Errorf(core.Tr("S7 Ack_Data 头部过短: %d", "S7 Ack_Data header too short: %d"), len(b))
		}
		h.ErrClass = b[10]
		h.ErrCode = b[11]
		off = 12
	}
	need := off + int(h.ParamLen) + int(h.DataLen)
	if len(b) < need {
		return S7PDU{}, fmt.Errorf(core.Tr("S7 PDU 截断: 实际 %d < 声明 %d (param=%d, data=%d)", "S7 PDU truncated: actual %d < declared %d (param=%d, data=%d)"), len(b), need, h.ParamLen, h.DataLen)
	}
	params := append([]byte(nil), b[off:off+int(h.ParamLen)]...)
	data := append([]byte(nil), b[off+int(h.ParamLen):need]...)
	return S7PDU{Header: h, Params: params, Data: data}, nil
}

func EncodeS7PDU(rosctr byte, pduRef uint16, errClass, errCode byte, params, data []byte) []byte {
	hdrLen := 10
	if rosctr == ROSCTRAck || rosctr == ROSCTRAckData {
		hdrLen = 12
	}
	out := make([]byte, hdrLen+len(params)+len(data))
	out[0] = S7ProtocolID
	out[1] = rosctr
	out[2] = 0x00
	out[3] = 0x00
	binary.BigEndian.PutUint16(out[4:6], pduRef)
	binary.BigEndian.PutUint16(out[6:8], uint16(len(params)))
	binary.BigEndian.PutUint16(out[8:10], uint16(len(data)))
	if hdrLen == 12 {
		out[10] = errClass
		out[11] = errCode
	}
	copy(out[hdrLen:], params)
	copy(out[hdrLen+len(params):], data)
	return out
}

func EncodeS7ErrorAck(pduRef uint16, errCode uint16, fnCode byte) []byte {
	params := []byte{}
	if fnCode != 0 {
		params = []byte{fnCode}
	}
	return EncodeS7PDU(ROSCTRAckData, pduRef, byte(errCode>>8), byte(errCode&0xFF), params, nil)
}

// SetupCommParams encodes/decodes S7 Setup Communication (0xF0) parameters.
type SetupCommParams struct {
	MaxAmQCaller uint16
	MaxAmQCallee uint16
	PDULength    uint16
}

func EncodeSetupComm(p SetupCommParams) []byte {
	out := make([]byte, 8)
	out[0] = FuncSetupComm
	out[1] = 0x00
	binary.BigEndian.PutUint16(out[2:4], p.MaxAmQCaller)
	binary.BigEndian.PutUint16(out[4:6], p.MaxAmQCallee)
	binary.BigEndian.PutUint16(out[6:8], p.PDULength)
	return out
}

func ParseSetupComm(params []byte) (SetupCommParams, error) {
	if len(params) < 8 || params[0] != FuncSetupComm {
		return SetupCommParams{}, fmt.Errorf(core.Tr("非法 Setup Communication 参数 (len=%d)", "Invalid Setup Communication params (len=%d)"), len(params))
	}
	return SetupCommParams{
		MaxAmQCaller: binary.BigEndian.Uint16(params[2:4]),
		MaxAmQCallee: binary.BigEndian.Uint16(params[4:6]),
		PDULength:    binary.BigEndian.Uint16(params[6:8]),
	}, nil
}

// S7AddressItem represents an S7ANY (0x10) variable address item.
type S7AddressItem struct {
	Area      byte
	DBNumber  uint16
	ByteAddr  int
	BitAddr   int
	TSize     byte // address transport size (0x01=BIT, 0x02=BYTE, 0x04=WORD, ...)
	Count     uint16
}

func (it S7AddressItem) ElementSizeBytes() int {
	switch it.TSize {
	case TSizeBit:
		return 1
	case TSizeByte, TSizeChar:
		return 1
	case TSizeWord, TSizeInt, TSizeCounter, TSizeTimer:
		return 2
	case TSizeDWord, TSizeDInt, TSizeReal:
		return 4
	default:
		return 1
	}
}

func (it S7AddressItem) TotalByteLen() int {
	if it.TSize == TSizeBit {
		return (int(it.Count) + 7) / 8
	}
	return int(it.Count) * it.ElementSizeBytes()
}

func (it S7AddressItem) DataTSize() byte {
	switch it.TSize {
	case TSizeBit:
		return DataTSizeBit
	case TSizeInt, TSizeDInt:
		return DataTSizeByte // Snap7 & Siemens PLCs commonly use 0x04 (bits) for byte/word/dword/int; 0x05 is also valid for int
	case TSizeReal:
		return DataTSizeReal // length in bytes
	default:
		return DataTSizeByte // length in bits
	}
}

func (it S7AddressItem) String() string {
	area := AreaShortName(it.Area)
	switch it.Area {
	case AreaDB, AreaDI:
		switch it.TSize {
		case TSizeBit:
			return fmt.Sprintf("%s%d.%sX%d.%d[%d]", area, it.DBNumber, area, it.ByteAddr, it.BitAddr, it.Count)
		case TSizeByte, TSizeChar:
			return fmt.Sprintf("%s%d.%sB%d[%d]", area, it.DBNumber, area, it.ByteAddr, it.Count)
		case TSizeWord, TSizeInt:
			return fmt.Sprintf("%s%d.%sW%d[%d]", area, it.DBNumber, area, it.ByteAddr, it.Count)
		case TSizeDWord, TSizeDInt:
			return fmt.Sprintf("%s%d.%sD%d[%d]", area, it.DBNumber, area, it.ByteAddr, it.Count)
		case TSizeReal:
			return fmt.Sprintf("%s%d.REAL%d[%d]", area, it.DBNumber, it.ByteAddr, it.Count)
		}
	case AreaC, AreaT:
		return fmt.Sprintf("%s%d[%d]", area, it.ByteAddr, it.Count)
	default:
		switch it.TSize {
		case TSizeBit:
			return fmt.Sprintf("%s%d.%d[%d]", area, it.ByteAddr, it.BitAddr, it.Count)
		case TSizeByte, TSizeChar:
			return fmt.Sprintf("%sB%d[%d]", area, it.ByteAddr, it.Count)
		case TSizeWord, TSizeInt:
			return fmt.Sprintf("%sW%d[%d]", area, it.ByteAddr, it.Count)
		case TSizeDWord, TSizeDInt:
			return fmt.Sprintf("%sD%d[%d]", area, it.ByteAddr, it.Count)
		case TSizeReal:
			return fmt.Sprintf("%s.REAL%d[%d]", area, it.ByteAddr, it.Count)
		}
	}
	return fmt.Sprintf("AREA(0x%02X):%d[%d]", it.Area, it.ByteAddr, it.Count)
}

func EncodeS7AnyItem(it S7AddressItem) []byte {
	out := make([]byte, 12)
	out[0] = VarSpecType
	out[1] = 0x0A
	out[2] = SyntaxS7Any
	out[3] = it.TSize
	binary.BigEndian.PutUint16(out[4:6], it.Count)
	binary.BigEndian.PutUint16(out[6:8], it.DBNumber)
	out[8] = it.Area
	var bitAddr uint32
	if it.Area == AreaC || it.Area == AreaT {
		bitAddr = uint32(it.ByteAddr)
	} else {
		bitAddr = uint32(it.ByteAddr*8 + (it.BitAddr & 0x07))
	}
	out[9] = byte(bitAddr >> 16)
	out[10] = byte(bitAddr >> 8)
	out[11] = byte(bitAddr)
	return out
}

func ParseS7AnyItems(params []byte) ([]S7AddressItem, error) {
	if len(params) < 2 {
		return nil, errors.New(core.Tr("Read/Write 参数长度不足", "Read/Write params too short"))
	}
	count := int(params[1])
	if count == 0 {
		return []S7AddressItem{}, nil
	}
	items := make([]S7AddressItem, 0, count)
	off := 2
	for i := 0; i < count; i++ {
		if off+2 > len(params) {
			return nil, fmt.Errorf(core.Tr("参数项 %d 头部越界", "Param item %d header out of bounds"), i+1)
		}
		varSpec := params[off]
		specLen := int(params[off+1])
		itemTotal := 2 + specLen
		if off+itemTotal > len(params) {
			return nil, fmt.Errorf(core.Tr("参数项 %d 长度(%d)越界", "Param item %d length(%d) out of bounds"), i+1, itemTotal)
		}
		if varSpec != VarSpecType || specLen != 10 || params[off+2] != SyntaxS7Any {
			return nil, fmt.Errorf(core.Tr("参数项 %d 不支持的地址语法 (spec=0x%02X len=%d syntax=0x%02X)", "Param item %d unsupported address syntax (spec=0x%02X len=%d syntax=0x%02X)"), i+1, varSpec, specLen, params[off+2])
		}
		b := params[off : off+12]
		rawAddr := int(uint32(b[9])<<16 | uint32(b[10])<<8 | uint32(b[11]))
		area := b[8]
		byteAddr := rawAddr / 8
		bitAddr := rawAddr % 8
		if area == AreaC || area == AreaT {
			byteAddr = rawAddr
			bitAddr = 0
		}
		items = append(items, S7AddressItem{
			Area:     area,
			DBNumber: binary.BigEndian.Uint16(b[6:8]),
			ByteAddr: byteAddr,
			BitAddr:  bitAddr,
			TSize:    b[3],
			Count:    binary.BigEndian.Uint16(b[4:6]),
		})
		off += itemTotal
		// Odd-length parameter item padding for non-last items (RFC/packet-s7comm.c).
		if itemTotal%2 == 1 && i < count-1 {
			off++
		}
	}
	return items, nil
}

// DataItem represents a single S7 Read Ack_Data or Write Request data item.
type DataItem struct {
	RetCode byte
	TSize   byte
	RawLen  uint16 // raw wire length (bits or bytes depending on TSize)
	Data    []byte
}

// DataItemByteLen converts wire length into bytes per Wireshark packet-s7comm.c rules.
func DataItemByteLen(tsize byte, rawLen uint16) int {
	n := int(rawLen)
	if tsize == DataTSizeBit || tsize == DataTSizeByte || tsize == DataTSizeInt {
		if n%8 != 0 {
			return n/8 + 1
		}
		return n / 8
	}
	return n
}

func EncodeDataItem(retCode, tsize byte, payload []byte, isBitSingle bool) []byte {
	var rawLen uint16
	switch tsize {
	case DataTSizeBit:
		if isBitSingle {
			rawLen = 1
		} else {
			rawLen = uint16(len(payload) * 8)
		}
	case DataTSizeByte, DataTSizeInt:
		rawLen = uint16(len(payload) * 8)
	default: // DINT(6), REAL(7), OCTET(9) -> bytes
		rawLen = uint16(len(payload))
	}
	out := make([]byte, 4+len(payload))
	out[0] = retCode
	out[1] = tsize
	binary.BigEndian.PutUint16(out[2:4], rawLen)
	copy(out[4:], payload)
	return out
}

func EncodeDataItemsWithPadding(items []DataItem, isBit []bool) []byte {
	out := make([]byte, 0, len(items)*8)
	for i, it := range items {
		if it.RetCode != RetOK && it.RetCode != RetReserved {
			out = append(out, it.RetCode, 0x00, 0x00, 0x00)
			continue
		}
		singleBit := i < len(isBit) && isBit[i] && it.TSize == DataTSizeBit
		chunk := EncodeDataItem(it.RetCode, it.TSize, it.Data, singleBit)
		out = append(out, chunk...)
		// Odd data byte length gets 1 fill byte (0x00) on all but the last item.
		if len(it.Data)%2 == 1 && i < len(items)-1 {
			out = append(out, 0x00)
		}
	}
	return out
}

func ParseDataItems(data []byte, count int) ([]DataItem, error) {
	items := make([]DataItem, 0, count)
	off := 0
	for i := 0; i < count; i++ {
		if off+1 > len(data) {
			return nil, fmt.Errorf(core.Tr("数据项 %d 越界", "Data item %d out of bounds"), i+1)
		}
		retCode := data[off]
		if retCode != RetOK && retCode != RetReserved {
			items = append(items, DataItem{RetCode: retCode})
			off += 4
			if off > len(data) {
				off = len(data)
			}
			continue
		}
		if off+4 > len(data) {
			return nil, fmt.Errorf(core.Tr("数据项 %d 头部截断", "Data item %d header truncated"), i+1)
		}
		tsize := data[off+1]
		rawLen := binary.BigEndian.Uint16(data[off+2 : off+4])
		byteLen := DataItemByteLen(tsize, rawLen)
		off += 4
		if off+byteLen > len(data) {
			return nil, fmt.Errorf(core.Tr("数据项 %d 内容截断: 需要 %d 字节, 剩余 %d", "Data item %d payload truncated: need %d bytes, %d left"), i+1, byteLen, len(data)-off)
		}
		payload := append([]byte(nil), data[off:off+byteLen]...)
		off += byteLen
		if byteLen%2 == 1 && i < count-1 && off < len(data) {
			off++ // fill byte
		}
		items = append(items, DataItem{
			RetCode: retCode,
			TSize:   tsize,
			RawLen:  rawLen,
			Data:    payload,
		})
	}
	return items, nil
}

// ParseAddress parses human-readable S7 addresses such as:
// DB1.DBX0.2, DB1.DBB4, DB1.DBW6, DB1.DBD8, DB1.REAL12, DB1.INT2, DB1.DINT8,
// I0.0, IB0, IW0, ID0, Q0.1, QB0, M0.0, MB0, MW2, MD4, C0, T0.
func ParseAddress(addr string, count uint16) (S7AddressItem, string, error) {
	if count == 0 {
		count = 1
	}
	orig := strings.TrimSpace(addr)
	s := strings.ToUpper(orig)
	if s == "" {
		return S7AddressItem{}, "", errors.New(core.Tr("地址不能为空", "Address cannot be empty"))
	}

	// DB / DI format: DB1.DBX0.2 or DB1.DBW4 or DB1.REAL8 or DB1.INT4
	if strings.HasPrefix(s, "DB") || strings.HasPrefix(s, "DI") {
		area := AreaDB
		prefix := "DB"
		if strings.HasPrefix(s, "DI") {
			area = AreaDI
			prefix = "DI"
		}
		dot := strings.IndexByte(s, '.')
		if dot <= 2 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效的数据块地址: %s", "Invalid data block address: %s"), orig)
		}
		dbNum, err := strconv.Atoi(s[2:dot])
		if err != nil || dbNum < 1 || dbNum > 65535 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效的 DB 编号: %s", "Invalid DB number: %s"), orig)
		}
		rest := s[dot+1:]
		return parseDBSubAddress(area, uint16(dbNum), prefix, rest, count, orig)
	}

	// Counters & Timers: C0, T0
	if strings.HasPrefix(s, "C") {
		idx, err := strconv.Atoi(strings.TrimPrefix(s, "C"))
		if err != nil || idx < 0 || idx > 65535 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效计数器地址: %s", "Invalid counter address: %s"), orig)
		}
		return S7AddressItem{Area: AreaC, ByteAddr: idx, TSize: TSizeCounter, Count: count}, "WORD", nil
	}
	if strings.HasPrefix(s, "T") {
		idx, err := strconv.Atoi(strings.TrimPrefix(s, "T"))
		if err != nil || idx < 0 || idx > 65535 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效定时器地址: %s", "Invalid timer address: %s"), orig)
		}
		return S7AddressItem{Area: AreaT, ByteAddr: idx, TSize: TSizeTimer, Count: count}, "WORD", nil
	}

	// I / Q / M areas
	var area byte
	switch s[0] {
	case 'I', 'E':
		area = AreaI
	case 'Q', 'A':
		area = AreaQ
	case 'M':
		area = AreaM
	default:
		return S7AddressItem{}, "", fmt.Errorf(core.Tr("不支持的存储区地址: %s (示例: DB1.DBW0 / DB1.REAL4 / M0.0 / IW0 / Q0.1 / C0 / T0)", "Unsupported memory area address: %s (e.g. DB1.DBW0 / DB1.REAL4 / M0.0 / IW0 / Q0.1 / C0 / T0)"), orig)
	}
	rest := s[1:]
	if len(rest) == 0 {
		return S7AddressItem{}, "", fmt.Errorf(core.Tr("地址缺少偏移量: %s", "Address missing offset: %s"), orig)
	}
	if strings.HasPrefix(rest, "X") {
		byteOff, bitOff, err := parseByteBit(rest[1:])
		if err != nil {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效位地址 %s: %w", "Invalid bit address %s: %w"), orig, err)
		}
		return S7AddressItem{Area: area, ByteAddr: byteOff, BitAddr: bitOff, TSize: TSizeBit, Count: count}, "BOOL", nil
	}
	if strings.Contains(rest, ".") && !strings.HasPrefix(rest, "B") && !strings.HasPrefix(rest, "W") && !strings.HasPrefix(rest, "D") && !strings.HasPrefix(rest, "REAL") {
		byteOff, bitOff, err := parseByteBit(rest)
		if err != nil {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效位地址 %s: %w", "Invalid bit address %s: %w"), orig, err)
		}
		return S7AddressItem{Area: area, ByteAddr: byteOff, BitAddr: bitOff, TSize: TSizeBit, Count: count}, "BOOL", nil
	}
	switch {
	case strings.HasPrefix(rest, "B"):
		off, err := strconv.Atoi(rest[1:])
		if err != nil || off < 0 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效字节偏移: %s", "Invalid byte offset: %s"), orig)
		}
		return S7AddressItem{Area: area, ByteAddr: off, TSize: TSizeByte, Count: count}, "BYTE", nil
	case strings.HasPrefix(rest, "W"):
		off, err := strconv.Atoi(rest[1:])
		if err != nil || off < 0 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效字偏移: %s", "Invalid word offset: %s"), orig)
		}
		return S7AddressItem{Area: area, ByteAddr: off, TSize: TSizeWord, Count: count}, "WORD", nil
	case strings.HasPrefix(rest, "D"):
		off, err := strconv.Atoi(rest[1:])
		if err != nil || off < 0 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效双字偏移: %s", "Invalid double-word offset: %s"), orig)
		}
		return S7AddressItem{Area: area, ByteAddr: off, TSize: TSizeDWord, Count: count}, "DWORD", nil
	default:
		return S7AddressItem{}, "", fmt.Errorf(core.Tr("无法识别的地址格式: %s", "Unrecognized address format: %s"), orig)
	}
}

func parseDBSubAddress(area byte, dbNum uint16, prefix, rest string, count uint16, orig string) (S7AddressItem, string, error) {
	// Strip optional DB/DI prefix on sub-part (e.g. DBX0.0 -> X0.0, DBW2 -> W2).
	sub := strings.TrimPrefix(rest, prefix)
	switch {
	case strings.HasPrefix(sub, "X"):
		byteOff, bitOff, err := parseByteBit(sub[1:])
		if err != nil {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效位地址 %s: %w", "Invalid bit address %s: %w"), orig, err)
		}
		return S7AddressItem{Area: area, DBNumber: dbNum, ByteAddr: byteOff, BitAddr: bitOff, TSize: TSizeBit, Count: count}, "BOOL", nil
	case strings.HasPrefix(sub, "B"):
		off, err := strconv.Atoi(sub[1:])
		if err != nil || off < 0 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效字节地址: %s", "Invalid byte address: %s"), orig)
		}
		return S7AddressItem{Area: area, DBNumber: dbNum, ByteAddr: off, TSize: TSizeByte, Count: count}, "BYTE", nil
	case strings.HasPrefix(sub, "W"):
		off, err := strconv.Atoi(sub[1:])
		if err != nil || off < 0 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效字地址: %s", "Invalid word address: %s"), orig)
		}
		return S7AddressItem{Area: area, DBNumber: dbNum, ByteAddr: off, TSize: TSizeWord, Count: count}, "WORD", nil
	case strings.HasPrefix(sub, "D"):
		off, err := strconv.Atoi(sub[1:])
		if err != nil || off < 0 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效双字地址: %s", "Invalid double-word address: %s"), orig)
		}
		return S7AddressItem{Area: area, DBNumber: dbNum, ByteAddr: off, TSize: TSizeDWord, Count: count}, "DWORD", nil
	case strings.HasPrefix(sub, "REAL"):
		off, err := strconv.Atoi(sub[4:])
		if err != nil || off < 0 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效 REAL 地址: %s", "Invalid REAL address: %s"), orig)
		}
		return S7AddressItem{Area: area, DBNumber: dbNum, ByteAddr: off, TSize: TSizeReal, Count: count}, "REAL", nil
	case strings.HasPrefix(sub, "INT"):
		off, err := strconv.Atoi(sub[3:])
		if err != nil || off < 0 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效 INT 地址: %s", "Invalid INT address: %s"), orig)
		}
		return S7AddressItem{Area: area, DBNumber: dbNum, ByteAddr: off, TSize: TSizeInt, Count: count}, "INT", nil
	case strings.HasPrefix(sub, "DINT"):
		off, err := strconv.Atoi(sub[4:])
		if err != nil || off < 0 {
			return S7AddressItem{}, "", fmt.Errorf(core.Tr("无效 DINT 地址: %s", "Invalid DINT address: %s"), orig)
		}
		return S7AddressItem{Area: area, DBNumber: dbNum, ByteAddr: off, TSize: TSizeDInt, Count: count}, "DINT", nil
	default:
		return S7AddressItem{}, "", fmt.Errorf(core.Tr("无法识别的 DB 子地址: %s", "Unrecognized DB sub-address: %s"), orig)
	}
}

func parseByteBit(s string) (int, int, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 2 {
		return 0, 0, errors.New(core.Tr("格式应为 byte.bit", "Format must be byte.bit"))
	}
	b, err := strconv.Atoi(parts[0])
	if err != nil || b < 0 || b > 65535 {
		return 0, 0, errors.New(core.Tr("byte 偏移无效", "Invalid byte offset"))
	}
	bit, err := strconv.Atoi(parts[1])
	if err != nil || bit < 0 || bit > 7 {
		return 0, 0, errors.New(core.Tr("bit 范围必须为 0..7", "Bit index must be in 0..7"))
	}
	return b, bit, nil
}

// EncodeTypedValue encodes a human-entered string into raw big-endian S7 bytes.
func EncodeTypedValue(dataType string, valStr string, item S7AddressItem) ([]byte, error) {
	dt := strings.ToUpper(strings.TrimSpace(dataType))
	vs := strings.TrimSpace(valStr)
	if dt == "" {
		switch item.TSize {
		case TSizeBit:
			dt = "BOOL"
		case TSizeByte, TSizeChar:
			dt = "BYTE"
		case TSizeWord, TSizeCounter, TSizeTimer:
			dt = "WORD"
		case TSizeInt:
			dt = "INT"
		case TSizeDWord:
			dt = "DWORD"
		case TSizeDInt:
			dt = "DINT"
		case TSizeReal:
			dt = "REAL"
		default:
			dt = "HEX"
		}
	}
	switch dt {
	case "BOOL", "BIT":
		low := strings.ToLower(vs)
		if low == "1" || low == "true" || low == "on" {
			return []byte{1}, nil
		}
		if low == "0" || low == "false" || low == "off" {
			return []byte{0}, nil
		}
		return nil, fmt.Errorf(core.Tr("无效布尔值: %s (支持 0/1/true/false)", "Invalid boolean value: %s (supports 0/1/true/false)"), valStr)
	case "BYTE":
		u, err := strconv.ParseUint(vs, 0, 8)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效 BYTE 值: %w", "Invalid BYTE value: %w"), err)
		}
		return []byte{byte(u)}, nil
	case "WORD":
		u, err := strconv.ParseUint(vs, 0, 16)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效 WORD 值: %w", "Invalid WORD value: %w"), err)
		}
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, uint16(u))
		return b, nil
	case "INT":
		v, err := strconv.ParseInt(vs, 0, 16)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效 INT 值: %w", "Invalid INT value: %w"), err)
		}
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, uint16(int16(v)))
		return b, nil
	case "DWORD":
		u, err := strconv.ParseUint(vs, 0, 32)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效 DWORD 值: %w", "Invalid DWORD value: %w"), err)
		}
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(u))
		return b, nil
	case "DINT":
		v, err := strconv.ParseInt(vs, 0, 32)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效 DINT 值: %w", "Invalid DINT value: %w"), err)
		}
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(int32(v)))
		return b, nil
	case "REAL", "FLOAT":
		f, err := strconv.ParseFloat(vs, 32)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效 REAL 值: %w", "Invalid REAL value: %w"), err)
		}
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, math.Float32bits(float32(f)))
		return b, nil
	case "HEX":
		return ParseHex(vs)
	default:
		return nil, fmt.Errorf(core.Tr("不支持的数据类型: %s", "Unsupported data type: %s"), dataType)
	}
}

// DecodeTypedValue formats raw big-endian S7 bytes for UI display.
func DecodeTypedValue(dataType string, raw []byte) string {
	dt := strings.ToUpper(strings.TrimSpace(dataType))
	if len(raw) == 0 {
		return ""
	}
	switch dt {
	case "BOOL", "BIT":
		if raw[0] != 0 {
			return "TRUE (1)"
		}
		return "FALSE (0)"
	case "BYTE":
		return fmt.Sprintf("%d (0x%02X)", raw[0], raw[0])
	case "WORD":
		if len(raw) >= 2 {
			v := binary.BigEndian.Uint16(raw[:2])
			return fmt.Sprintf("%d (0x%04X)", v, v)
		}
	case "INT":
		if len(raw) >= 2 {
			v := int16(binary.BigEndian.Uint16(raw[:2]))
			return fmt.Sprintf("%d", v)
		}
	case "DWORD":
		if len(raw) >= 4 {
			v := binary.BigEndian.Uint32(raw[:4])
			return fmt.Sprintf("%d (0x%08X)", v, v)
		}
	case "DINT":
		if len(raw) >= 4 {
			v := int32(binary.BigEndian.Uint32(raw[:4]))
			return fmt.Sprintf("%d", v)
		}
	case "REAL", "FLOAT":
		if len(raw) >= 4 {
			f := math.Float32frombits(binary.BigEndian.Uint32(raw[:4]))
			return fmt.Sprintf("%.4f", f)
		}
	}
	return FormatHex(raw)
}

// UserdataHeader models the S7 Userdata (0x07) parameter header.
type UserdataHeader struct {
	Type         byte // 0x04 req, 0x08 res
	Group        byte // 0x04 CPU, 0x07 Time
	Subfunc      byte
	SeqNum       byte
	DataUnitRef  byte
	LastDataUnit byte
	ErrorCode    uint16
}

func EncodeUserdataParamReq(group, subfunc, seq byte) []byte {
	return []byte{
		0x00, 0x01, 0x12, 0x04, 0x11,
		(UDTypeRequest << 4) | (group & 0x0F),
		subfunc,
		seq,
	}
}

func EncodeUserdataParamRes(group, subfunc, seq byte, errCode uint16) []byte {
	out := make([]byte, 12)
	out[0] = 0x00
	out[1] = 0x01
	out[2] = 0x12
	out[3] = 0x08
	out[4] = 0x12
	out[5] = (UDTypeResponse << 4) | (group & 0x0F)
	out[6] = subfunc
	out[7] = seq
	out[8] = 0x00 // DataUnitRef
	out[9] = 0x00 // LastDataUnit (0 = no more data)
	binary.BigEndian.PutUint16(out[10:12], errCode)
	return out
}

func ParseUserdataParam(params []byte) (UserdataHeader, error) {
	if len(params) < 8 || params[0] != 0x00 || params[2] != 0x12 {
		return UserdataHeader{}, fmt.Errorf(core.Tr("非法 Userdata 参数头 (len=%d)", "Invalid Userdata param header (len=%d)"), len(params))
	}
	h := UserdataHeader{
		Type:    params[5] >> 4,
		Group:   params[5] & 0x0F,
		Subfunc: params[6],
		SeqNum:  params[7],
	}
	if params[3] >= 8 && len(params) >= 12 {
		h.DataUnitRef = params[8]
		h.LastDataUnit = params[9]
		h.ErrorCode = binary.BigEndian.Uint16(params[10:12])
	}
	return h, nil
}

// EncodeBCDTime10 encodes a time.Time into S7 10-byte BCD clock format
// (verified against packet-s7comm.c s7comm_add_timestamp_to_tree).
func EncodeBCDTime10(t time.Time) []byte {
	toBCD := func(v int) byte {
		return byte(((v / 10) << 4) | (v % 10))
	}
	year := t.Year()
	yy := year % 100
	century := year / 100
	ms := t.Nanosecond() / 1e6
	weekday := int(t.Weekday()) + 1 // S7: Sunday=1..Saturday=7
	return []byte{
		0x00,                  // reserved
		toBCD(century),        // century (19/20)
		toBCD(yy),             // year (00..99)
		toBCD(int(t.Month())), // month
		toBCD(t.Day()),        // day
		toBCD(t.Hour()),       // hour
		toBCD(t.Minute()),     // minute
		toBCD(t.Second()),     // second
		toBCD(ms / 10),        // ms tens+hundreds
		byte(((ms % 10) << 4) | (weekday & 0x0F)),
	}
}

// DecodeBCDTime10 decodes S7 10-byte BCD clock format into time.Time.
func DecodeBCDTime10(b []byte) (time.Time, error) {
	if len(b) < 10 {
		return time.Time{}, fmt.Errorf(core.Tr("BCD 时间戳长度不足: %d", "BCD timestamp too short: %d"), len(b))
	}
	fromBCD := func(v byte) (int, error) {
		hi := int(v >> 4)
		lo := int(v & 0x0F)
		if hi > 9 || lo > 9 {
			return 0, fmt.Errorf(core.Tr("非法 BCD 字节: 0x%02X", "Invalid BCD byte: 0x%02X"), v)
		}
		return hi*10 + lo, nil
	}
	yy, err := fromBCD(b[2])
	if err != nil {
		return time.Time{}, err
	}
	year := 2000 + yy
	if yy >= 90 {
		year = 1900 + yy
	}
	mon, err := fromBCD(b[3])
	if err != nil {
		return time.Time{}, err
	}
	day, err := fromBCD(b[4])
	if err != nil {
		return time.Time{}, err
	}
	hr, err := fromBCD(b[5])
	if err != nil {
		return time.Time{}, err
	}
	min, err := fromBCD(b[6])
	if err != nil {
		return time.Time{}, err
	}
	sec, err := fromBCD(b[7])
	if err != nil {
		return time.Time{}, err
	}
	msHi, err := fromBCD(b[8])
	if err != nil {
		return time.Time{}, err
	}
	msLo := int(b[9] >> 4)
	ms := msHi*10 + msLo
	return time.Date(year, time.Month(mon), day, hr, min, sec, ms*1e6, time.Local), nil
}

// EncodeBCDTime8 encodes S7 8-byte timestamp (used in SZL 0x0424).
func EncodeBCDTime8(t time.Time) []byte {
	b10 := EncodeBCDTime10(t)
	return append([]byte(nil), b10[2:10]...)
}

// EncodePLCStopParams builds Function 0x29 (PLC Stop) parameters.
func EncodePLCStopParams() []byte {
	svc := "P_PROGRAM"
	out := make([]byte, 0, 7+len(svc))
	out = append(out, FuncPLCStop, 0x00, 0x00, 0x00, 0x00, 0x00, byte(len(svc)))
	out = append(out, []byte(svc)...)
	return out
}

// EncodePIStartParams builds Function 0x28 (PI-Service P_PROGRAM warm restart) parameters.
// Layout verified against Wireshark packet-s7comm.c s7comm_decode_pi_service:
// [0x28] [7B unknown: 00 00 00 00 00 00 FD] [2B paramlen: 00 00] [1B nameLen: 09] ["P_PROGRAM"].
func EncodePIStartParams() []byte {
	svc := "P_PROGRAM"
	out := make([]byte, 0, 11+len(svc))
	out = append(out, FuncPIService, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFD, 0x00, 0x00, byte(len(svc)))
	out = append(out, []byte(svc)...)
	return out
}

func fixedASCII(s string, width int) []byte {
	out := make([]byte, width)
	for i := range out {
		out[i] = ' '
	}
	copy(out, []byte(s))
	return out
}

func trimASCII(b []byte) string {
	return strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
}

// Name helpers for frame logs.
func AreaShortName(area byte) string {
	switch area {
	case AreaI:
		return "I"
	case AreaQ:
		return "Q"
	case AreaM:
		return "M"
	case AreaDB:
		return "DB"
	case AreaDI:
		return "DI"
	case AreaC:
		return "C"
	case AreaT:
		return "T"
	default:
		return fmt.Sprintf("0x%02X", area)
	}
}

func RetCodeName(rc byte) string {
	switch rc {
	case RetOK:
		return "Success (0xFF)"
	case RetReserved:
		return "Reserved (0x00)"
	case RetHWFault:
		return "Hardware Error (0x01)"
	case RetAccessNotAllowed:
		return "Access Not Allowed (0x03)"
	case RetOutOfRange:
		return "Address Out Of Range (0x05)"
	case RetNotSupported:
		return "Data Type Not Supported (0x06)"
	case RetSizeMismatch:
		return "Data Type Inconsistent (0x07)"
	case RetObjectNotExist:
		return "Object Does Not Exist (0x0A)"
	default:
		return fmt.Sprintf("0x%02X", rc)
	}
}

func ErrCodeName(code uint16) string {
	switch code {
	case ErrCodeOK:
		return "OK"
	case ErrCodeNotSupported:
		return core.Tr("服务不支持或帧错误 (0x8104)", "Service not supported or frame error (0x8104)")
	case ErrCodeInvalidState:
		return core.Tr("当前状态不允许执行 (0x8404)", "Not allowed in current state (0x8404)")
	case ErrCodePDUSize:
		return core.Tr("PDU 尺寸错误 (0x8500)", "PDU size error (0x8500)")
	case ErrCodeInvalidSZLID:
		return core.Tr("无效 SZL ID (0xD401)", "Invalid SZL ID (0xD401)")
	case ErrCodeInvalidParam:
		return core.Tr("无效参数 (0x0112)", "Invalid parameter (0x0112)")
	default:
		return fmt.Sprintf("0x%04X", code)
	}
}
