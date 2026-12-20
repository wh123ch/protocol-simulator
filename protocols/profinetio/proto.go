package profinetio

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// DCE/RPC v4 connectionless constants & PROFINET-IO UUIDs/OpNums (packet-dcerpc-pn-io.c).
const (
	DCERPCVersion      byte   = 4
	PTypeRequest       byte   = 0
	PTypeResponse      byte   = 2
	PTypeFault         byte   = 3
	DCERPCHeaderLen           = 80
	OpConnect          uint16 = 0
	OpRelease          uint16 = 1
	OpRead             uint16 = 2
	OpWrite            uint16 = 3
	OpControl          uint16 = 4
	OpReadImplicit     uint16 = 5

	// Block types (packet-dcerpc-pn-io.c).
	BlkIODWriteReqHeader uint16 = 0x0008
	BlkIODReadReqHeader  uint16 = 0x0009
	BlkIM0               uint16 = 0x0020
	BlkIM1               uint16 = 0x0021
	BlkIM2               uint16 = 0x0022
	BlkIM3               uint16 = 0x0023
	BlkIM4               uint16 = 0x0024
	BlkARBlockReq        uint16 = 0x0101
	BlkControlPrmEndReq  uint16 = 0x0110
	BlkControlAppRdyReq  uint16 = 0x0112
	BlkReleaseReq        uint16 = 0x0114
	BlkIODWriteResHeader uint16 = 0x8008
	BlkIODReadResHeader  uint16 = 0x8009
	BlkARBlockRes        uint16 = 0x8101
	BlkControlPrmEndRes  uint16 = 0x8110
	BlkControlAppRdyRes  uint16 = 0x8112
	BlkReleaseRes        uint16 = 0x8114

	// Well-known Record Indices.
	IdxIM0           uint16 = 0xAFF0
	IdxIM1           uint16 = 0xAFF1
	IdxIM2           uint16 = 0xAFF2
	IdxIM3           uint16 = 0xAFF3
	IdxIM4           uint16 = 0xAFF4
	IdxIM0FilterData uint16 = 0xF840

	// PNIOStatus (ErrorCode | ErrorDecode | ErrorCode1 | ErrorCode2).
	StatusOK              uint32 = 0x00000000
	StatusInvalidIndex    uint32 = 0xDE80B000
	StatusWriteLengthErr  uint32 = 0xDE80B100
	StatusInvalidSlot     uint32 = 0xDE80B200
	StatusAccessDenied    uint32 = 0xDE80B600
	StatusInvalidARUUID   uint32 = 0xDE810A00

	// Simulated UDP RT magic/frameId.
	RTFrameID uint16 = 0xC000
)

// uuid_pn_io_device = DEA00001-6C97-11D1-8271-00A02442DF7D (big-endian bytes).
var UUIDPNIODevice = [16]byte{
	0xDE, 0xA0, 0x00, 0x01, 0x6C, 0x97, 0x11, 0xD1,
	0x82, 0x71, 0x00, 0xA0, 0x24, 0x42, 0xDF, 0x7D,
}

func newUUID() [16]byte {
	var u [16]byte
	_, _ = rand.Read(u[:])
	u[6] = (u[6] & 0x0F) | 0x40
	u[8] = (u[8] & 0x3F) | 0x80
	return u
}

func formatUUID(u [16]byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		binary.BigEndian.Uint32(u[0:4]),
		binary.BigEndian.Uint16(u[4:6]),
		binary.BigEndian.Uint16(u[6:8]),
		binary.BigEndian.Uint16(u[8:10]),
		u[10:16],
	)
}

func parseUUID(s string) ([16]byte, error) {
	var u [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if clean == "" {
		return u, nil
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return u, errors.New("UUID 必须为 16 字节十六进制")
	}
	copy(u[:], b)
	return u, nil
}

// DCERPCPacket represents a connectionless DCE/RPC v4 PDU.
type DCERPCPacket struct {
	PType      byte
	Flags1     byte
	Flags2     byte
	LittleEnd  bool
	ObjectUUID [16]byte
	IfaceUUID  [16]byte
	ActivityID [16]byte
	ServerBoot uint32
	IfVers     uint32
	SeqNum     uint32
	OpNum      uint16
	Stub       []byte
}

func opName(op uint16) string {
	switch op {
	case OpConnect:
		return "Connect"
	case OpRelease:
		return "Release"
	case OpRead:
		return "Read"
	case OpWrite:
		return "Write"
	case OpControl:
		return "Control"
	case OpReadImplicit:
		return "ReadImplicit"
	default:
		return fmt.Sprintf("Op%d", op)
	}
}

func statusText(st uint32) string {
	switch st {
	case StatusOK:
		return "OK (0x00000000)"
	case StatusInvalidIndex:
		return "Invalid Index (0xDE80B000)"
	case StatusWriteLengthErr:
		return "Write Length Error (0xDE80B100)"
	case StatusInvalidSlot:
		return "Invalid Slot/Subslot (0xDE80B200)"
	case StatusAccessDenied:
		return "Access Denied / Read-Only (0xDE80B600)"
	case StatusInvalidARUUID:
		return "Invalid ARUUID (0xDE810A00)"
	default:
		return fmt.Sprintf("0x%08X", st)
	}
}

func encodeDCERPC(p DCERPCPacket) ([]byte, error) {
	if len(p.Stub) > 0xFFFF {
		return nil, errors.New("DCE/RPC stub 过长")
	}
	var bo binary.ByteOrder = binary.BigEndian
	drep0 := byte(0x00)
	if p.LittleEnd {
		bo = binary.LittleEndian
		drep0 = 0x10
	}
	buf := make([]byte, DCERPCHeaderLen+len(p.Stub))
	buf[0] = DCERPCVersion
	buf[1] = p.PType
	buf[2] = p.Flags1
	buf[3] = p.Flags2
	buf[4] = drep0
	copy(buf[8:24], p.ObjectUUID[:])
	copy(buf[24:40], p.IfaceUUID[:])
	copy(buf[40:56], p.ActivityID[:])
	bo.PutUint32(buf[56:60], p.ServerBoot)
	if p.IfVers == 0 {
		p.IfVers = 1
	}
	bo.PutUint32(buf[60:64], p.IfVers)
	bo.PutUint32(buf[64:68], p.SeqNum)
	bo.PutUint16(buf[68:70], p.OpNum)
	bo.PutUint16(buf[70:72], 0xFFFF)
	bo.PutUint16(buf[72:74], 0xFFFF)
	bo.PutUint16(buf[74:76], uint16(len(p.Stub)))
	bo.PutUint16(buf[76:78], 0)
	copy(buf[DCERPCHeaderLen:], p.Stub)
	return buf, nil
}

func decodeDCERPC(raw []byte) (DCERPCPacket, error) {
	if len(raw) < DCERPCHeaderLen {
		return DCERPCPacket{}, errors.New("DCE/RPC 报文不足 80 字节")
	}
	if raw[0] != DCERPCVersion {
		return DCERPCPacket{}, fmt.Errorf("不支持的 DCE/RPC 版本: %d", raw[0])
	}
	le := (raw[4] & 0x10) != 0
	var bo binary.ByteOrder = binary.BigEndian
	if le {
		bo = binary.LittleEndian
	}
	stubLen := int(bo.Uint16(raw[74:76]))
	if DCERPCHeaderLen+stubLen > len(raw) {
		return DCERPCPacket{}, errors.New("DCE/RPC stub 长度越界")
	}
	var p DCERPCPacket
	p.PType = raw[1]
	p.Flags1 = raw[2]
	p.Flags2 = raw[3]
	p.LittleEnd = le
	copy(p.ObjectUUID[:], raw[8:24])
	copy(p.IfaceUUID[:], raw[24:40])
	copy(p.ActivityID[:], raw[40:56])
	p.ServerBoot = bo.Uint32(raw[56:60])
	p.IfVers = bo.Uint32(raw[60:64])
	p.SeqNum = bo.Uint32(raw[64:68])
	p.OpNum = bo.Uint16(raw[68:70])
	p.Stub = append([]byte(nil), raw[DCERPCHeaderLen:DCERPCHeaderLen+stubLen]...)
	return p, nil
}

func encodeReqStub(argsMax uint32, pnioData []byte) []byte {
	out := make([]byte, 20+len(pnioData))
	binary.BigEndian.PutUint32(out[0:4], argsMax)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(pnioData)))
	binary.BigEndian.PutUint32(out[8:12], argsMax)
	binary.BigEndian.PutUint32(out[12:16], 0)
	binary.BigEndian.PutUint32(out[16:20], uint32(len(pnioData)))
	copy(out[20:], pnioData)
	return out
}

func decodeReqStub(stub []byte) ([]byte, error) {
	if len(stub) < 20 {
		return nil, errors.New("PNIO 请求 Stub 不足 20 字节")
	}
	actual := int(binary.BigEndian.Uint32(stub[16:20]))
	if 20+actual > len(stub) {
		return nil, errors.New("PNIO 请求 NDR 数据越界")
	}
	return stub[20 : 20+actual], nil
}

func encodeResStub(status uint32, maxCount uint32, pnioData []byte) []byte {
	if maxCount < uint32(len(pnioData)) {
		maxCount = uint32(len(pnioData))
	}
	out := make([]byte, 20+len(pnioData))
	binary.BigEndian.PutUint32(out[0:4], status)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(pnioData)))
	binary.BigEndian.PutUint32(out[8:12], maxCount)
	binary.BigEndian.PutUint32(out[12:16], 0)
	binary.BigEndian.PutUint32(out[16:20], uint32(len(pnioData)))
	copy(out[20:], pnioData)
	return out
}

func decodeResStub(stub []byte) (uint32, []byte, error) {
	if len(stub) < 20 {
		return 0, nil, errors.New("PNIO 应答 Stub 不足 20 字节")
	}
	st := binary.BigEndian.Uint32(stub[0:4])
	actual := int(binary.BigEndian.Uint32(stub[16:20]))
	if 20+actual > len(stub) {
		return st, nil, errors.New("PNIO 应答 NDR 数据越界")
	}
	return st, stub[20 : 20+actual], nil
}

func wrapBlock(blkType uint16, body []byte) []byte {
	out := make([]byte, 6+len(body))
	binary.BigEndian.PutUint16(out[0:2], blkType)
	binary.BigEndian.PutUint16(out[2:4], uint16(2+len(body)))
	out[4] = 1
	out[5] = 0
	copy(out[6:], body)
	return out
}

func parseBlock(b []byte) (blkType uint16, body []byte, next int, err error) {
	if len(b) < 6 {
		return 0, nil, 0, errors.New("PNIO Block 不足 6 字节")
	}
	blkType = binary.BigEndian.Uint16(b[0:2])
	blen := int(binary.BigEndian.Uint16(b[2:4]))
	if blen < 2 || 4+blen > len(b) {
		return 0, nil, 0, fmt.Errorf("PNIO Block 0x%04X 长度非法: %d", blkType, blen)
	}
	return blkType, b[6 : 4+blen], 4 + blen, nil
}

func fixedASCII(s string, n int) []byte {
	out := bytes.Repeat([]byte{' '}, n)
	copy(out, []byte(s))
	return out
}

func encodeARBlockReq(arUUID [16]byte, sessionKey uint16, stationName string) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0001)) // IOCARSingle
	body.Write(arUUID[:])
	_ = binary.Write(&body, binary.BigEndian, sessionKey)
	body.Write([]byte{0x00, 0x1B, 0x1B, 0x00, 0x00, 0x01}) // Controller MAC
	body.Write(UUIDPNIODevice[:])
	_ = binary.Write(&body, binary.BigEndian, uint32(0x00000131)) // ARProperties
	_ = binary.Write(&body, binary.BigEndian, uint16(600))        // TimeoutFactor
	_ = binary.Write(&body, binary.BigEndian, uint16(DefaultRTPort))
	_ = binary.Write(&body, binary.BigEndian, uint16(len(stationName)))
	body.WriteString(stationName)
	return wrapBlock(BlkARBlockReq, body.Bytes())
}

func decodeARBlockReq(body []byte) (arUUID [16]byte, sessionKey uint16, stationName string, err error) {
	if len(body) < 2+16+2+6+16+4+2+2+2 {
		return arUUID, 0, "", errors.New("ARBlockReq 长度不足")
	}
	copy(arUUID[:], body[2:18])
	sessionKey = binary.BigEndian.Uint16(body[18:20])
	nameLen := int(binary.BigEndian.Uint16(body[50:52]))
	if 52+nameLen > len(body) {
		return arUUID, 0, "", errors.New("ARBlockReq StationName 越界")
	}
	stationName = string(body[52 : 52+nameLen])
	return arUUID, sessionKey, stationName, nil
}

func encodeARBlockRes(arUUID [16]byte, sessionKey uint16, rtPort uint16) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0001))
	body.Write(arUUID[:])
	_ = binary.Write(&body, binary.BigEndian, sessionKey)
	body.Write([]byte{0x02, 0x00, 0x50, 0x53, 0x00, 0x01}) // Responder MAC
	_ = binary.Write(&body, binary.BigEndian, rtPort)
	return wrapBlock(BlkARBlockRes, body.Bytes())
}

func encodeControlBlock(blkType uint16, arUUID [16]byte, sessionKey uint16, cmd uint16) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x00, 0x00}) // Reserved
	body.Write(arUUID[:])
	_ = binary.Write(&body, binary.BigEndian, sessionKey)
	_ = binary.Write(&body, binary.BigEndian, uint16(0)) // AlarmSequenceNumber / reserved
	_ = binary.Write(&body, binary.BigEndian, cmd)       // ControlCommand
	_ = binary.Write(&body, binary.BigEndian, uint16(0)) // ControlBlockProperties
	return wrapBlock(blkType, body.Bytes())
}

func decodeControlBlock(body []byte) (arUUID [16]byte, sessionKey uint16, cmd uint16, err error) {
	if len(body) < 26 {
		return arUUID, 0, 0, errors.New("ControlBlock 长度不足")
	}
	copy(arUUID[:], body[2:18])
	sessionKey = binary.BigEndian.Uint16(body[18:20])
	cmd = binary.BigEndian.Uint16(body[22:24])
	return arUUID, sessionKey, cmd, nil
}

type rwHeader struct {
	SeqNum  uint16
	ARUUID  [16]byte
	API     uint32
	Slot    uint16
	Subslot uint16
	Index   uint16
	DataLen uint32
}

// encodeRWHeader encodes IODReadReqHeader (0x0009), IODReadResHeader (0x8009), IODWriteReqHeader (0x0008), or IODWriteResHeader (0x8008)
// verified against Wireshark dissect_ReadWrite_header / dissect_IODReadReqHeader_block / dissect_IODWriteReqHeader_block.
func encodeRWHeader(blkType uint16, h rwHeader) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, h.SeqNum)
	body.Write(h.ARUUID[:])
	_ = binary.Write(&body, binary.BigEndian, h.API)
	_ = binary.Write(&body, binary.BigEndian, h.Slot)
	_ = binary.Write(&body, binary.BigEndian, h.Subslot)
	body.Write([]byte{0x00, 0x00}) // Padding(2B)
	_ = binary.Write(&body, binary.BigEndian, h.Index)
	_ = binary.Write(&body, binary.BigEndian, h.DataLen)
	body.Write(make([]byte, 24)) // RWPadding (24B)
	return wrapBlock(blkType, body.Bytes())
}

func decodeRWHeader(body []byte) (rwHeader, error) {
	if len(body) < 58 {
		return rwHeader{}, errors.New("IODRead/WriteHeader 长度不足 58 字节")
	}
	var h rwHeader
	h.SeqNum = binary.BigEndian.Uint16(body[0:2])
	copy(h.ARUUID[:], body[2:18])
	h.API = binary.BigEndian.Uint32(body[18:22])
	h.Slot = binary.BigEndian.Uint16(body[22:24])
	h.Subslot = binary.BigEndian.Uint16(body[24:26])
	h.Index = binary.BigEndian.Uint16(body[28:30])
	h.DataLen = binary.BigEndian.Uint32(body[30:34])
	return h, nil
}

func parseSWRev(s string) (uint8, uint8, uint8) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	var out [3]uint8
	for i := 0; i < 3 && i < len(parts); i++ {
		if v, err := strconv.Atoi(parts[i]); err == nil && v >= 0 && v <= 255 {
			out[i] = uint8(v)
		}
	}
	return out[0], out[1], out[2]
}

func encodeIM0(cfg ServerConfig) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, cfg.VendorID)
	body.Write(fixedASCII(cfg.OrderID, 20))
	body.Write(fixedASCII(cfg.SerialNumber, 16))
	_ = binary.Write(&body, binary.BigEndian, cfg.HWRevision)
	prefix := byte('V')
	if len(cfg.SWRevisionPrefix) > 0 {
		prefix = cfg.SWRevisionPrefix[0]
	}
	body.WriteByte(prefix)
	a, b, c := parseSWRev(cfg.SWRevision)
	body.Write([]byte{a, b, c})
	_ = binary.Write(&body, binary.BigEndian, uint16(1))      // RevisionCounter
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0000)) // ProfileID
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0000)) // ProfileSpecificType
	body.Write([]byte{0x01, 0x01})                            // IMVersion 1.1
	_ = binary.Write(&body, binary.BigEndian, uint16(0x001E)) // IMSupported: I&M1..I&M4
	return wrapBlock(BlkIM0, body.Bytes())
}

func decodeIM0(data []byte) (map[string]any, error) {
	blkType, body, _, err := parseBlock(data)
	if err != nil {
		return nil, err
	}
	if blkType != BlkIM0 || len(body) < 54 {
		return nil, fmt.Errorf("非有效 I&M0 块 (type=0x%04X len=%d)", blkType, len(body))
	}
	return map[string]any{
		"vendorId":     fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(body[0:2])),
		"orderId":      strings.TrimSpace(string(body[2:22])),
		"serialNumber": strings.TrimSpace(string(body[22:38])),
		"hwRevision":   binary.BigEndian.Uint16(body[38:40]),
		"swRevision":   fmt.Sprintf("%c%d.%d.%d", body[40], body[41], body[42], body[43]),
		"imVersion":    fmt.Sprintf("%d.%d", body[50], body[51]),
		"imSupported":  fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(body[52:54])),
	}, nil
}

func encodeIM1(tagFn, tagLoc string) []byte {
	var body bytes.Buffer
	body.Write(fixedASCII(tagFn, 32))
	body.Write(fixedASCII(tagLoc, 22))
	return wrapBlock(BlkIM1, body.Bytes())
}

func encodeIM2(date string) []byte { return wrapBlock(BlkIM2, fixedASCII(date, 16)) }
func encodeIM3(desc string) []byte { return wrapBlock(BlkIM3, fixedASCII(desc, 54)) }
func encodeIM4(sig string) []byte  { return wrapBlock(BlkIM4, fixedASCII(sig, 54)) }

func formatHex(b []byte) string {
	if len(b) > 256 {
		b = b[:256]
	}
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

func parseHexBytes(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", ":", "", "-", "", "\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, nil
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New("十六进制长度必须为偶数")
	}
	return hex.DecodeString(cleaned)
}

// UDP RT simulation frame: FrameID(2B) | API(4B) | Slot(2B) | Subslot(2B) | Op(1B: 0=Read/Exchange, 1=WriteOut) | CycleCounter(2B) | DataStatus(1B) | TransferStatus(1B) | IOPS(1B) | IOCS(1B) | DataLen(2B) | Data.
type RTFrame struct {
	FrameID        uint16
	API            uint32
	Slot           uint16
	Subslot        uint16
	Op             byte
	CycleCounter   uint16
	DataStatus     byte
	TransferStatus byte
	IOPS           byte
	IOCS           byte
	Data           []byte
}

func encodeRTFrame(f RTFrame) []byte {
	out := make([]byte, 19+len(f.Data))
	binary.BigEndian.PutUint16(out[0:2], f.FrameID)
	binary.BigEndian.PutUint32(out[2:6], f.API)
	binary.BigEndian.PutUint16(out[6:8], f.Slot)
	binary.BigEndian.PutUint16(out[8:10], f.Subslot)
	out[10] = f.Op
	binary.BigEndian.PutUint16(out[11:13], f.CycleCounter)
	out[13] = f.DataStatus
	out[14] = f.TransferStatus
	out[15] = f.IOPS
	out[16] = f.IOCS
	binary.BigEndian.PutUint16(out[17:19], uint16(len(f.Data)))
	copy(out[19:], f.Data)
	return out
}

func decodeRTFrame(raw []byte) (RTFrame, error) {
	if len(raw) < 19 {
		return RTFrame{}, errors.New("RT 仿真帧不足 19 字节")
	}
	var f RTFrame
	f.FrameID = binary.BigEndian.Uint16(raw[0:2])
	f.API = binary.BigEndian.Uint32(raw[2:6])
	f.Slot = binary.BigEndian.Uint16(raw[6:8])
	f.Subslot = binary.BigEndian.Uint16(raw[8:10])
	f.Op = raw[10]
	f.CycleCounter = binary.BigEndian.Uint16(raw[11:13])
	f.DataStatus = raw[13]
	f.TransferStatus = raw[14]
	f.IOPS = raw[15]
	f.IOCS = raw[16]
	n := int(binary.BigEndian.Uint16(raw[17:19]))
	if 19+n > len(raw) {
		return RTFrame{}, errors.New("RT 仿真帧数据长度越界")
	}
	f.Data = append([]byte(nil), raw[19:19+n]...)
	return f, nil
}
