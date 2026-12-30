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

	"protosim/core"
)

// DCE/RPC v4 connectionless constants & PROFINET-IO UUIDs/OpNums (packet-dcerpc-pn-io.c:1341-1359, 20984-20991).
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

	// Block types (packet-dcerpc-pn-io.c:1385-1623).
	BlkAlarmNotifHigh    uint16 = 0x0001
	BlkAlarmNotifLow     uint16 = 0x0002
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
	BlkAlarmAckHigh      uint16 = 0x8001
	BlkAlarmAckLow       uint16 = 0x8002
	BlkIODWriteResHeader uint16 = 0x8008
	BlkIODReadResHeader  uint16 = 0x8009
	BlkARBlockRes        uint16 = 0x8101
	BlkARServerBlockRes  uint16 = 0x8106
	BlkControlPrmEndRes  uint16 = 0x8110
	BlkControlAppRdyRes  uint16 = 0x8112
	BlkReleaseRes        uint16 = 0x8114

	// Well-known Record Indices (packet-dcerpc-pn-io.c:2385-2401).
	IdxIM0           uint16 = 0xAFF0
	IdxIM1           uint16 = 0xAFF1
	IdxIM2           uint16 = 0xAFF2
	IdxIM3           uint16 = 0xAFF3
	IdxIM4           uint16 = 0xAFF4
	IdxIM5           uint16 = 0xAFF5
	IdxIM0FilterData uint16 = 0xF840

	// PNIOStatus ErrorCode (byte 0, packet-pn.c:120-135).
	ErrCodeOK       byte = 0x00
	ErrCodePNIO     byte = 0x81
	ErrCodeRTA      byte = 0xCF
	ErrCodeAlarmAck byte = 0xDA
	ErrCodeConnect  byte = 0xDB
	ErrCodeControl  byte = 0xDD
	ErrCodeRead     byte = 0xDE
	ErrCodeWrite    byte = 0xDF

	// PNIOStatus ErrorDecode (byte 1, packet-pn.c:137-144).
	ErrDecodeOK     byte = 0x00
	ErrDecodePNIORW byte = 0x80
	ErrDecodePNIO   byte = 0x81

	// StatusOK and standard read-error aliases (for tests & fault dropdowns).
	StatusOK             uint32 = 0x00000000
	StatusInvalidIndex   uint32 = 0xDE80B000
	StatusWriteLengthErr uint32 = 0xDF80B100
	StatusInvalidSlot    uint32 = 0xDE80B200
	StatusAccessDenied   uint32 = 0xDF80B600
	StatusInvalidARUUID  uint32 = 0xDE814005 // CMRPC: AR UUID unknown (packet-pn.c:893)

	// Standard RT_CLASS_UDP & RTA_CLASS_UDP FrameIDs (packet-pn-rt.c:874-950).
	RTFrameIDOutput uint16 = 0xC000 // Controller -> Device (unicast RT_CLASS_UDP)
	RTFrameIDInput  uint16 = 0xC001 // Device -> Controller (unicast RT_CLASS_UDP)
	RTFrameID       uint16 = RTFrameIDOutput
	RTAFrameIDHigh  uint16 = 0xFC01 // Alarm High
	RTAFrameIDLow   uint16 = 0xFE01 // Alarm Low

	// DataStatus bits (packet-pn-rt.c:1221-1292).
	DataStatusPrimary    byte = 0x01
	DataStatusRedundancy byte = 0x02
	DataStatusValid      byte = 0x04
	DataStatusRun        byte = 0x10
	DataStatusStationOK  byte = 0x20
	DataStatusIgnore     byte = 0x80
	DataStatusGood       byte = DataStatusPrimary | DataStatusValid | DataStatusRun | DataStatusStationOK // 0x35

	// RTA PDUType values (packet-dcerpc-pn-io.c:21902-21911).
	RTAPDUData byte = 0x11 // Version=1, Type=1 (Data-RTA-PDU)
	RTAPDUNack byte = 0x12 // Version=1, Type=2 (NACK-RTA-PDU)
	RTAPDUAck  byte = 0x13 // Version=1, Type=3 (ACK-RTA-PDU)
	RTAPDUErr  byte = 0x14 // Version=1, Type=4 (ERR-RTA-PDU)
)

// uuid_pn_io_device = DEA00001-6C97-11D1-8271-00A02442DF7D (big-endian bytes).
var UUIDPNIODevice = [16]byte{
	0xDE, 0xA0, 0x00, 0x01, 0x6C, 0x97, 0x11, 0xD1,
	0x82, 0x71, 0x00, 0xA0, 0x24, 0x42, 0xDF, 0x7D,
}

func pnioStatus(errCode, errDecode, code1, code2 byte) uint32 {
	return uint32(errCode)<<24 | uint32(errDecode)<<16 | uint32(code1)<<8 | uint32(code2)
}

func pnioOpErrCode(op uint16) byte {
	switch op {
	case OpConnect:
		return ErrCodeConnect
	case OpControl, OpRelease:
		return ErrCodeControl
	case OpWrite:
		return ErrCodeWrite
	default:
		return ErrCodeRead
	}
}

func statusInvalidARUUID(op uint16) uint32 {
	return pnioStatus(pnioOpErrCode(op), ErrDecodePNIO, 0x40, 0x05)
}

func statusInvalidIndex(op uint16) uint32 {
	return pnioStatus(pnioOpErrCode(op), ErrDecodePNIORW, 0xB0, 0x00)
}

func statusWriteLengthErr(op uint16) uint32 {
	return pnioStatus(pnioOpErrCode(op), ErrDecodePNIORW, 0xB1, 0x00)
}

func statusInvalidSlot(op uint16) uint32 {
	return pnioStatus(pnioOpErrCode(op), ErrDecodePNIORW, 0xB2, 0x00)
}

func statusAccessDenied(op uint16) uint32 {
	return pnioStatus(pnioOpErrCode(op), ErrDecodePNIORW, 0xB6, 0x00)
}

func statusFaultyBlock(op uint16, code1 byte) uint32 {
	return pnioStatus(pnioOpErrCode(op), ErrDecodePNIO, code1, 0x00)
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
		return u, errors.New(core.Tr("UUID 必须为 16 字节十六进制", "UUID must be 16 hex bytes"))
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

// statusText decodes 4-byte PNIOStatus per packet-pn.c:120-260, 880-910.
func statusText(st uint32) string {
	if st == 0 {
		return "OK (0x00000000)"
	}
	ec := byte(st >> 24)
	ed := byte(st >> 16)
	c1 := byte(st >> 8)
	c2 := byte(st)

	ecName := map[byte]string{
		ErrCodePNIO:     "PNIO",
		ErrCodeRTA:      "RTA",
		ErrCodeAlarmAck: "AlarmAck",
		ErrCodeConnect:  "IODConnectRsp",
		ErrCodeControl:  "IODControlRsp",
		ErrCodeRead:     "IODReadRsp",
		ErrCodeWrite:    "IODWriteRsp",
	}[ec]
	if ecName == "" {
		ecName = fmt.Sprintf("0x%02X", ec)
	}

	var detail string
	switch ed {
	case ErrDecodePNIORW:
		rwMap := map[byte]string{
			0xA0: core.Tr("读取错误 (read error)", "read error"),
			0xA1: core.Tr("写入错误 (write error)", "write error"),
			0xA2: core.Tr("模块故障 (module failure)", "module failure"),
			0xA7: core.Tr("设备忙 (busy)", "busy"),
			0xA9: core.Tr("不支持特性 (feature not supported)", "feature not supported"),
			0xB0: core.Tr("无效索引 (invalid index)", "invalid index"),
			0xB1: core.Tr("写长度错误 (write length error)", "write length error"),
			0xB2: core.Tr("无效槽位/子槽位 (invalid slot/subslot)", "invalid slot/subslot"),
			0xB3: core.Tr("类型冲突 (type conflict)", "type conflict"),
			0xB5: core.Tr("状态冲突 (state conflict)", "state conflict"),
			0xB6: core.Tr("拒绝访问/只读 (access denied)", "access denied"),
			0xB7: core.Tr("范围非法 (invalid range)", "invalid range"),
			0xB8: core.Tr("参数非法 (invalid parameter)", "invalid parameter"),
			0xC2: core.Tr("资源忙 (resource busy)", "resource busy"),
			0xC3: core.Tr("资源不可用 (resource unavailable)", "resource unavailable"),
		}
		if d, ok := rwMap[c1]; ok {
			detail = "PNIORW " + d
		} else {
			detail = fmt.Sprintf("PNIORW Code1=0x%02X Code2=0x%02X", c1, c2)
		}
	case ErrDecodePNIO:
		switch {
		case c1 == 0x01:
			detail = "PNIO Faulty ARBlockReq"
		case c1 == 0x02:
			detail = "PNIO Faulty IOCRBlockReq"
		case c1 == 0x03:
			detail = "PNIO Faulty ExpectedSubmoduleBlockReq"
		case c1 == 0x04:
			detail = "PNIO Faulty AlarmCRBlockReq"
		case c1 == 0x08:
			detail = "PNIO Faulty Record"
		case c1 == 0x14:
			detail = "PNIO Faulty ControlBlockConnect"
		case c1 == 0x28:
			detail = "PNIO Faulty ReleaseBlock"
		case c1 == 0x40 && c2 == 0x00:
			detail = core.Tr("CMRPC ArgsLength 无效", "CMRPC invalid ArgsLength")
		case c1 == 0x40 && c2 == 0x01:
			detail = core.Tr("CMRPC 未知 Block", "CMRPC unknown Block")
		case c1 == 0x40 && c2 == 0x02:
			detail = core.Tr("CMRPC 缺少 IOCRBlockReq", "CMRPC missing IOCRBlockReq")
		case c1 == 0x40 && c2 == 0x04:
			detail = core.Tr("CMRPC AR 资源耗尽", "CMRPC out of AR resources")
		case c1 == 0x40 && c2 == 0x05:
			detail = core.Tr("CMRPC 未知 ARUUID (AR UUID unknown)", "CMRPC AR UUID unknown")
		case c1 == 0x40 && c2 == 0x06:
			detail = core.Tr("CMRPC 状态冲突", "CMRPC state conflict")
		case c1 == 0xFD && c2 == 0x01:
			detail = core.Tr("RTA 序号错误 (RTA_ERR_CODE_SEQ)", "RTA sequence error (RTA_ERR_CODE_SEQ)")
		default:
			detail = fmt.Sprintf("PNIO Code1=0x%02X Code2=0x%02X", c1, c2)
		}
	default:
		detail = fmt.Sprintf("Decode=0x%02X C1=0x%02X C2=0x%02X", ed, c1, c2)
	}
	return fmt.Sprintf("%s: %s (0x%08X)", ecName, detail, st)
}

func encodeDCERPC(p DCERPCPacket) ([]byte, error) {
	if len(p.Stub) > 0xFFFF {
		return nil, errors.New(core.Tr("DCE/RPC stub 过长", "DCE/RPC stub too long"))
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
		return DCERPCPacket{}, errors.New(core.Tr("DCE/RPC 报文不足 80 字节", "DCE/RPC packet shorter than 80 bytes"))
	}
	if raw[0] != DCERPCVersion {
		return DCERPCPacket{}, fmt.Errorf(core.Tr("不支持的 DCE/RPC 版本: %d", "Unsupported DCE/RPC version: %d"), raw[0])
	}
	le := (raw[4] & 0x10) != 0
	var bo binary.ByteOrder = binary.BigEndian
	if le {
		bo = binary.LittleEndian
	}
	stubLen := int(bo.Uint16(raw[74:76]))
	if DCERPCHeaderLen+stubLen > len(raw) {
		return DCERPCPacket{}, errors.New(core.Tr("DCE/RPC stub 长度越界", "DCE/RPC stub length out of bounds"))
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

func stubOrder(le bool) binary.ByteOrder {
	if le {
		return binary.LittleEndian
	}
	return binary.BigEndian
}

func encodeReqStub(argsMax uint32, pnioData []byte) []byte {
	return encodeReqStubOrder(argsMax, pnioData, false)
}

func encodeReqStubOrder(argsMax uint32, pnioData []byte, le bool) []byte {
	bo := stubOrder(le)
	out := make([]byte, 20+len(pnioData))
	bo.PutUint32(out[0:4], argsMax)
	bo.PutUint32(out[4:8], uint32(len(pnioData)))
	bo.PutUint32(out[8:12], argsMax)
	bo.PutUint32(out[12:16], 0)
	bo.PutUint32(out[16:20], uint32(len(pnioData)))
	copy(out[20:], pnioData)
	return out
}

func decodeReqStub(stub []byte) ([]byte, error) {
	return decodeReqStubOrder(stub, false)
}

func decodeReqStubOrder(stub []byte, le bool) ([]byte, error) {
	if len(stub) < 20 {
		return nil, errors.New(core.Tr("PNIO 请求 Stub 不足 20 字节", "PNIO request stub shorter than 20 bytes"))
	}
	bo := stubOrder(le)
	actual := int(bo.Uint32(stub[16:20]))
	if actual < 0 || 20+actual > len(stub) {
		return nil, errors.New(core.Tr("PNIO 请求 NDR 数据越界", "PNIO request NDR data out of bounds"))
	}
	return stub[20 : 20+actual], nil
}

func encodeResStub(status uint32, maxCount uint32, pnioData []byte) []byte {
	return encodeResStubOrder(status, maxCount, pnioData, false)
}

func encodeResStubOrder(status uint32, maxCount uint32, pnioData []byte, le bool) []byte {
	bo := stubOrder(le)
	if maxCount < uint32(len(pnioData)) {
		maxCount = uint32(len(pnioData))
	}
	out := make([]byte, 20+len(pnioData))
	// PNIO_status bytes follow drep byte order as uint32 (packet-pn.c:1508).
	bo.PutUint32(out[0:4], status)
	bo.PutUint32(out[4:8], uint32(len(pnioData)))
	bo.PutUint32(out[8:12], maxCount)
	bo.PutUint32(out[12:16], 0)
	bo.PutUint32(out[16:20], uint32(len(pnioData)))
	copy(out[20:], pnioData)
	return out
}

func decodeResStub(stub []byte) (uint32, []byte, error) {
	return decodeResStubOrder(stub, false)
}

func decodeResStubOrder(stub []byte, le bool) (uint32, []byte, error) {
	if len(stub) < 20 {
		return 0, nil, errors.New(core.Tr("PNIO 应答 Stub 不足 20 字节", "PNIO response stub shorter than 20 bytes"))
	}
	bo := stubOrder(le)
	st := bo.Uint32(stub[0:4])
	actual := int(bo.Uint32(stub[16:20]))
	if actual < 0 || 20+actual > len(stub) {
		return st, nil, errors.New(core.Tr("PNIO 应答 NDR 数据越界", "PNIO response NDR data out of bounds"))
	}
	return st, stub[20 : 20+actual], nil
}

// wrapBlock encodes the mandatory 6-byte big-endian PNIO BlockHeader (packet-dcerpc-pn-io.c:18390).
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
		return 0, nil, 0, errors.New(core.Tr("PNIO Block 不足 6 字节", "PNIO Block shorter than 6 bytes"))
	}
	blkType = binary.BigEndian.Uint16(b[0:2])
	blen := int(binary.BigEndian.Uint16(b[2:4]))
	if blen < 2 || 4+blen > len(b) {
		return 0, nil, 0, fmt.Errorf(core.Tr("PNIO Block 0x%04X 长度非法: %d", "Invalid PNIO Block 0x%04X length: %d"), blkType, blen)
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
		return arUUID, 0, "", errors.New(core.Tr("ARBlockReq 长度不足", "ARBlockReq too short"))
	}
	copy(arUUID[:], body[2:18])
	sessionKey = binary.BigEndian.Uint16(body[18:20])
	nameLen := int(binary.BigEndian.Uint16(body[50:52]))
	if 52+nameLen > len(body) {
		return arUUID, 0, "", errors.New(core.Tr("ARBlockReq StationName 越界", "ARBlockReq StationName out of bounds"))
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
		return arUUID, 0, 0, errors.New(core.Tr("ControlBlock 长度不足", "ControlBlock too short"))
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
	AddVal1 uint16
	AddVal2 uint16
	Status  uint32 // Only encoded in IODWriteResHeader (0x8008)
}

// encodeRWHeader encodes IODRead/Write headers per packet-dcerpc-pn-io.c:8625-8920 (total 64B).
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
	switch blkType {
	case BlkIODWriteResHeader:
		// AdditionalValue1(2) + AdditionalValue2(2) + PNIO_status(4 BE) + Padding(16)
		_ = binary.Write(&body, binary.BigEndian, h.AddVal1)
		_ = binary.Write(&body, binary.BigEndian, h.AddVal2)
		_ = binary.Write(&body, binary.BigEndian, h.Status)
		body.Write(make([]byte, 16))
	case BlkIODReadResHeader:
		// AdditionalValue1(2) + AdditionalValue2(2) + Padding(20)
		_ = binary.Write(&body, binary.BigEndian, h.AddVal1)
		_ = binary.Write(&body, binary.BigEndian, h.AddVal2)
		body.Write(make([]byte, 20))
	default:
		// IODReadReqHeader / IODWriteReqHeader: TargetARUUID/RWPadding(24)
		body.Write(make([]byte, 24))
	}
	return wrapBlock(blkType, body.Bytes())
}

func decodeRWHeader(body []byte) (rwHeader, error) {
	if len(body) < 58 {
		return rwHeader{}, errors.New(core.Tr("IODRead/WriteHeader 长度不足 58 字节", "IODRead/WriteHeader shorter than 58 bytes"))
	}
	var h rwHeader
	h.SeqNum = binary.BigEndian.Uint16(body[0:2])
	copy(h.ARUUID[:], body[2:18])
	h.API = binary.BigEndian.Uint32(body[18:22])
	h.Slot = binary.BigEndian.Uint16(body[22:24])
	h.Subslot = binary.BigEndian.Uint16(body[24:26])
	h.Index = binary.BigEndian.Uint16(body[28:30])
	h.DataLen = binary.BigEndian.Uint32(body[30:34])
	h.AddVal1 = binary.BigEndian.Uint16(body[34:36])
	h.AddVal2 = binary.BigEndian.Uint16(body[36:38])
	h.Status = binary.BigEndian.Uint32(body[38:42])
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
		return nil, fmt.Errorf(core.Tr("非有效 I&M0 块 (type=0x%04X len=%d)", "Invalid I&M0 block (type=0x%04X len=%d)"), blkType, len(body))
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
		return nil, errors.New(core.Tr("十六进制长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}

// RTUDPFrame represents a standard PROFINET RT_CLASS_UDP cyclic frame (packet-pn-rt.c:1080-1164):
// FrameID(2B BE) | C_SDU(IO Data + IOPS/IOCS) | CycleCounter(2B BE) | DataStatus(1B) | TransferStatus(1B).
type RTUDPFrame struct {
	FrameID        uint16
	CSDU           []byte
	CycleCounter   uint16
	DataStatus     byte
	TransferStatus byte
}

func encodeRTUDPFrame(f RTUDPFrame) []byte {
	out := make([]byte, 2+len(f.CSDU)+4)
	binary.BigEndian.PutUint16(out[0:2], f.FrameID)
	copy(out[2:], f.CSDU)
	off := 2 + len(f.CSDU)
	binary.BigEndian.PutUint16(out[off:off+2], f.CycleCounter)
	out[off+2] = f.DataStatus
	out[off+3] = f.TransferStatus
	return out
}

func decodeRTUDPFrame(raw []byte) (RTUDPFrame, error) {
	if len(raw) < 6 {
		return RTUDPFrame{}, errors.New(core.Tr("RT_CLASS_UDP 帧不足 6 字节", "RT_CLASS_UDP frame shorter than 6 bytes"))
	}
	var f RTUDPFrame
	f.FrameID = binary.BigEndian.Uint16(raw[0:2])
	n := len(raw)
	f.CSDU = append([]byte(nil), raw[2:n-4]...)
	f.CycleCounter = binary.BigEndian.Uint16(raw[n-4 : n-2])
	f.DataStatus = raw[n-2]
	f.TransferStatus = raw[n-1]
	return f, nil
}

// RTAPDU represents a standard PROFINET RTA-PDU acyclic alarm frame (packet-dcerpc-pn-io.c:20400-20499).
type RTAPDU struct {
	FrameID          uint16 // 0xFC01 High / 0xFE01 Low
	AlarmDstEndpoint uint16
	AlarmSrcEndpoint uint16
	PDUType          byte // 0x11=Data, 0x12=NACK, 0x13=ACK, 0x14=ERR
	AddFlags         byte // WindowSize=1 | TACK=0x10
	SendSeqNum       uint16
	AckSeqNum        uint16
	Block            []byte
	PNIOStatus       uint32 // Only for ERR-RTA-PDU
}

func encodeRTAPDU(p RTAPDU) []byte {
	var body []byte
	if p.PDUType == RTAPDUErr {
		body = make([]byte, 4)
		binary.BigEndian.PutUint32(body, p.PNIOStatus)
	} else if p.PDUType == RTAPDUData {
		body = p.Block
	}
	out := make([]byte, 2+12+len(body))
	binary.BigEndian.PutUint16(out[0:2], p.FrameID)
	binary.BigEndian.PutUint16(out[2:4], p.AlarmDstEndpoint)
	binary.BigEndian.PutUint16(out[4:6], p.AlarmSrcEndpoint)
	out[6] = p.PDUType
	out[7] = p.AddFlags
	binary.BigEndian.PutUint16(out[8:10], p.SendSeqNum)
	binary.BigEndian.PutUint16(out[10:12], p.AckSeqNum)
	binary.BigEndian.PutUint16(out[12:14], uint16(len(body)))
	copy(out[14:], body)
	return out
}

func decodeRTAPDU(raw []byte) (RTAPDU, error) {
	if len(raw) < 14 {
		return RTAPDU{}, errors.New(core.Tr("RTA-PDU 帧不足 14 字节", "RTA-PDU frame shorter than 14 bytes"))
	}
	var p RTAPDU
	p.FrameID = binary.BigEndian.Uint16(raw[0:2])
	p.AlarmDstEndpoint = binary.BigEndian.Uint16(raw[2:4])
	p.AlarmSrcEndpoint = binary.BigEndian.Uint16(raw[4:6])
	p.PDUType = raw[6]
	p.AddFlags = raw[7]
	p.SendSeqNum = binary.BigEndian.Uint16(raw[8:10])
	p.AckSeqNum = binary.BigEndian.Uint16(raw[10:12])
	vlen := int(binary.BigEndian.Uint16(raw[12:14]))
	if 14+vlen > len(raw) {
		return RTAPDU{}, errors.New(core.Tr("RTA-PDU VarPartLen 越界", "RTA-PDU VarPartLen out of bounds"))
	}
	if p.PDUType == RTAPDUErr && vlen >= 4 {
		p.PNIOStatus = binary.BigEndian.Uint32(raw[14:18])
	} else if vlen > 0 {
		p.Block = append([]byte(nil), raw[14:14+vlen]...)
	}
	return p, nil
}

func isRTAFrameID(id uint16) bool {
	return id == RTAFrameIDHigh || id == RTAFrameIDLow
}

func isCyclicRTFrameID(id uint16) bool {
	return (id >= 0x8000 && id <= 0xFBFF) || (id >= 0x0100 && id <= 0x3FFF)
}

func dataStatusText(ds byte) string {
	var parts []string
	if ds&DataStatusPrimary != 0 {
		parts = append(parts, "Primary")
	} else {
		parts = append(parts, "Backup")
	}
	if ds&DataStatusValid != 0 {
		parts = append(parts, "Valid")
	} else {
		parts = append(parts, "Invalid")
	}
	if ds&DataStatusRun != 0 {
		parts = append(parts, "Run")
	} else {
		parts = append(parts, "Stop")
	}
	if ds&DataStatusStationOK != 0 {
		parts = append(parts, "OK")
	} else {
		parts = append(parts, "Problem")
	}
	if ds&DataStatusIgnore != 0 {
		parts = append(parts, "Ignore")
	}
	return strings.Join(parts, "|")
}

// buildSlotCSDU packs slot input/output data and 1B IOxS status per slot in deterministic order.
// Format within C_SDU: concatenated per slot [dataLen_implicit_by_config][IOPS(1B)] (fixed-layout IOCR).
func packSlotCSDU(slotData []byte, ioxs byte) []byte {
	out := make([]byte, len(slotData)+1)
	copy(out, slotData)
	out[len(slotData)] = ioxs
	return out
}
