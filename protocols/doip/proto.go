package doip

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "doip"
	DefaultPort          = 13400
	DefaultTLSPort       = 3496
	DoIPHeaderLen        = 8
	MaxDoIPPayloadLen    = 65536
	ServerConfigFileName = "doip-server.json"
	DefaultCertsDirName  = "doip-certs"

	// ISO 13400-2 Protocol versions
	ProtoVerReserved = 0x00
	ProtoVer2010     = 0x01
	ProtoVer2012     = 0x02
	ProtoVer2019     = 0x03
	ProtoVer2019Amd1 = 0x04
	ProtoVerDefault  = 0xFF // Valid for UDP Vehicle Identification Requests 0x0001..0x0003

	// ISO 13400-2 Payload types
	PayloadGenericNACK        uint16 = 0x0000
	PayloadVehicleIDReq       uint16 = 0x0001
	PayloadVehicleIDReqEID    uint16 = 0x0002
	PayloadVehicleIDReqVIN    uint16 = 0x0003
	PayloadVehicleAnnounceRes uint16 = 0x0004
	PayloadRoutingActReq      uint16 = 0x0005
	PayloadRoutingActRes      uint16 = 0x0006
	PayloadAliveCheckReq      uint16 = 0x0007
	PayloadAliveCheckRes      uint16 = 0x0008
	PayloadEntityStatusReq    uint16 = 0x4001
	PayloadEntityStatusRes    uint16 = 0x4002
	PayloadPowerModeReq       uint16 = 0x4003
	PayloadPowerModeRes       uint16 = 0x4004
	PayloadDiagMsg            uint16 = 0x8001
	PayloadDiagMsgPosACK      uint16 = 0x8002
	PayloadDiagMsgNegACK      uint16 = 0x8003

	// Generic Header NACK codes (0x0000)
	HeaderNACKIncorrectPattern uint8 = 0x00
	HeaderNACKUnknownPayload   uint8 = 0x01
	HeaderNACKMsgTooLarge      uint8 = 0x02
	HeaderNACKOutOfMemory      uint8 = 0x03
	HeaderNACKInvalidLength    uint8 = 0x04

	// Routing Activation types (0x0005)
	RoutingActDefault uint8 = 0x00
	RoutingActWWHOBD  uint8 = 0x01
	RoutingActCentral uint8 = 0xE0

	// Routing Activation response codes (0x0006)
	RoutingResUnknownSA      uint8 = 0x00
	RoutingResNoFreeSocket   uint8 = 0x01
	RoutingResDifferentSA    uint8 = 0x02
	RoutingResSAAlreadyReg   uint8 = 0x03
	RoutingResMissingAuth    uint8 = 0x04
	RoutingResRejectedConf   uint8 = 0x05
	RoutingResUnsupportedTyp uint8 = 0x06
	RoutingResTLSRequired    uint8 = 0x07
	RoutingResActivated      uint8 = 0x10
	RoutingResConfirmReq     uint8 = 0x11

	// Diagnostic Message ACK/NACK codes (0x8002 / 0x8003)
	DiagACKConfirm       uint8 = 0x00
	DiagNACKInvalidSA    uint8 = 0x02
	DiagNACKUnknownTA    uint8 = 0x03
	DiagNACKTooLarge     uint8 = 0x04
	DiagNACKOutOfMemory  uint8 = 0x05
	DiagNACKUnreachable  uint8 = 0x06
	DiagNACKUnknownNet   uint8 = 0x07
	DiagNACKTransportErr uint8 = 0x08

	// ISO 14229-1 UDS Service IDs
	SIDSessionControl  uint8 = 0x10
	SIDECUReset        uint8 = 0x11
	SIDClearDTC        uint8 = 0x14
	SIDReadDTC         uint8 = 0x19
	SIDReadDID         uint8 = 0x22
	SIDSecurityAccess  uint8 = 0x27
	SIDWriteDID        uint8 = 0x2E
	SIDRoutineControl  uint8 = 0x31
	SIDRequestDownload uint8 = 0x34
	SIDTransferData    uint8 = 0x36
	SIDTransferExit    uint8 = 0x37
	SIDTesterPresent   uint8 = 0x3E
	SIDControlDTC      uint8 = 0x85
	SIDNegResponse     uint8 = 0x7F

	UDSSuppressPosRspMask uint8 = 0x80
	UDSSubFuncMask        uint8 = 0x7F
	UDSPositiveOffset     uint8 = 0x40

	// Diagnostic Sessions
	SessionDefault     uint8 = 0x01
	SessionProgramming uint8 = 0x02
	SessionExtended    uint8 = 0x03

	// ECU Reset types
	ResetHard     uint8 = 0x01
	ResetKeyOffOn uint8 = 0x02
	ResetSoft     uint8 = 0x03

	// ReadDTCInformation subfunctions
	DTCSubCountByMask    uint8 = 0x01
	DTCSubListByMask     uint8 = 0x02
	DTCSubSnapshotByDTC  uint8 = 0x04
	DTCSubSupportedDTC   uint8 = 0x0A

	// RoutineControl subfunctions
	RoutineStart   uint8 = 0x01
	RoutineStop    uint8 = 0x02
	RoutineResults uint8 = 0x03

	// ControlDTCSetting subfunctions
	DTCSettingOn  uint8 = 0x01
	DTCSettingOff uint8 = 0x02

	// ISO 14229-1 Negative Response Codes (NRCs)
	NRCGeneralReject       uint8 = 0x10
	NRCServiceNotSupported uint8 = 0x11
	NRCSubFuncNotSupported uint8 = 0x12
	NRCInvalidLengthFormat uint8 = 0x13
	NRCResponseTooLong     uint8 = 0x14
	NRCBusyRepeatRequest   uint8 = 0x21
	NRCConditionsNotCorr   uint8 = 0x22
	NRCRequestSeqError     uint8 = 0x24
	NRCRequestOutOfRange   uint8 = 0x31
	NRCSecurityDenied      uint8 = 0x33
	NRCInvalidKey          uint8 = 0x35
	NRCExceededAttempts    uint8 = 0x36
	NRCWrongBlockSeq       uint8 = 0x73
	NRCResponsePending     uint8 = 0x78
	NRCSubFuncNotInSession uint8 = 0x7E
	NRCServiceNotInSession uint8 = 0x7F
)

// DoIPFrame represents one decoded ISO 13400-2 DoIP message.
type DoIPFrame struct {
	ProtoVer    uint8
	InvVer      uint8
	PayloadType uint16
	PayloadLen  uint32
	Payload     []byte
	Raw         []byte
}

// HeaderErr wraps a DoIP generic header error along with the ISO NACK code and raw header bytes.
type HeaderErr struct {
	Code uint8
	Raw  []byte
	Msg  string
}

func (e *HeaderErr) Error() string { return e.Msg }

// EncodeDoIPFrame serializes a DoIP header + payload.
func EncodeDoIPFrame(protoVer uint8, payloadType uint16, payload []byte) []byte {
	out := make([]byte, DoIPHeaderLen+len(payload))
	out[0] = protoVer
	out[1] = ^protoVer
	binary.BigEndian.PutUint16(out[2:4], payloadType)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(payload)))
	copy(out[DoIPHeaderLen:], payload)
	return out
}

// IsValidHeaderVersion checks ISO 13400-2 version & inverse-version rules.
func IsValidHeaderVersion(ver, inv uint8, payloadType uint16, isUDP bool) bool {
	if inv != ^ver {
		return false
	}
	switch ver {
	case ProtoVer2010, ProtoVer2012, ProtoVer2019, ProtoVer2019Amd1:
		return true
	case ProtoVerDefault:
		return isUDP && payloadType >= PayloadVehicleIDReq && payloadType <= PayloadVehicleIDReqVIN
	default:
		return false
	}
}

// ReadDoIPFrame strictly reads one DoIP frame using io.ReadFull for the 8-byte header
// and the exact payloadLen, safely handling coalescing and byte-by-byte fragmentation.
func ReadDoIPFrame(r io.Reader, maxPayload uint32, isUDP bool) (DoIPFrame, error) {
	if maxPayload == 0 {
		maxPayload = MaxDoIPPayloadLen
	}
	var hdr [DoIPHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return DoIPFrame{}, err
	}
	ver := hdr[0]
	inv := hdr[1]
	ptype := binary.BigEndian.Uint16(hdr[2:4])
	plen := binary.BigEndian.Uint32(hdr[4:8])

	if inv != ^ver {
		return DoIPFrame{}, &HeaderErr{
			Code: HeaderNACKIncorrectPattern,
			Raw:  append([]byte(nil), hdr[:]...),
			Msg:  fmt.Sprintf(core.Tr("DoIP 头部版本校验失败: ver=0x%02X inv=0x%02X", "DoIP header inverse version mismatch: ver=0x%02X inv=0x%02X"), ver, inv),
		}
	}
	if !IsValidHeaderVersion(ver, inv, ptype, isUDP) {
		return DoIPFrame{}, &HeaderErr{
			Code: HeaderNACKIncorrectPattern,
			Raw:  append([]byte(nil), hdr[:]...),
			Msg:  fmt.Sprintf(core.Tr("不支持的 DoIP 协议版本: 0x%02X", "Unsupported DoIP protocol version: 0x%02X"), ver),
		}
	}
	if plen > maxPayload {
		return DoIPFrame{}, &HeaderErr{
			Code: HeaderNACKMsgTooLarge,
			Raw:  append([]byte(nil), hdr[:]...),
			Msg:  fmt.Sprintf(core.Tr("DoIP 载荷长度 %d 超过上限 %d", "DoIP payload length %d exceeds max %d"), plen, maxPayload),
		}
	}

	raw := make([]byte, DoIPHeaderLen+int(plen))
	copy(raw[:DoIPHeaderLen], hdr[:])
	if plen > 0 {
		if _, err := io.ReadFull(r, raw[DoIPHeaderLen:]); err != nil {
			return DoIPFrame{}, err
		}
	}
	return DoIPFrame{
		ProtoVer:    ver,
		InvVer:      inv,
		PayloadType: ptype,
		PayloadLen:  plen,
		Payload:     raw[DoIPHeaderLen:],
		Raw:         raw,
	}, nil
}

// DecodeDoIPDatagram parses a complete DoIP UDP datagram (validates exact length).
func DecodeDoIPDatagram(b []byte, maxPayload uint32) (DoIPFrame, error) {
	if maxPayload == 0 {
		maxPayload = MaxDoIPPayloadLen
	}
	if len(b) < DoIPHeaderLen {
		return DoIPFrame{}, &HeaderErr{
			Code: HeaderNACKInvalidLength,
			Raw:  append([]byte(nil), b...),
			Msg:  fmt.Sprintf(core.Tr("UDP DoIP 报文过短 (%d B < 8 B)", "UDP DoIP datagram too short (%d B < 8 B)"), len(b)),
		}
	}
	ver := b[0]
	inv := b[1]
	ptype := binary.BigEndian.Uint16(b[2:4])
	plen := binary.BigEndian.Uint32(b[4:8])
	if !IsValidHeaderVersion(ver, inv, ptype, true) {
		return DoIPFrame{}, &HeaderErr{
			Code: HeaderNACKIncorrectPattern,
			Raw:  append([]byte(nil), b[:DoIPHeaderLen]...),
			Msg:  fmt.Sprintf(core.Tr("DoIP 头部版本校验失败: ver=0x%02X inv=0x%02X", "DoIP header version mismatch: ver=0x%02X inv=0x%02X"), ver, inv),
		}
	}
	if plen > maxPayload {
		return DoIPFrame{}, &HeaderErr{
			Code: HeaderNACKMsgTooLarge,
			Raw:  append([]byte(nil), b[:DoIPHeaderLen]...),
			Msg:  fmt.Sprintf(core.Tr("DoIP 载荷长度 %d 超过上限 %d", "DoIP payload length %d exceeds max %d"), plen, maxPayload),
		}
	}
	if uint32(len(b)-DoIPHeaderLen) != plen {
		return DoIPFrame{}, &HeaderErr{
			Code: HeaderNACKInvalidLength,
			Raw:  append([]byte(nil), b...),
			Msg:  fmt.Sprintf(core.Tr("DoIP 长度字段 %d 与实际载荷 %d 不匹配", "DoIP length field %d does not match payload %d"), plen, len(b)-DoIPHeaderLen),
		}
	}
	raw := append([]byte(nil), b...)
	return DoIPFrame{
		ProtoVer:    ver,
		InvVer:      inv,
		PayloadType: ptype,
		PayloadLen:  plen,
		Payload:     raw[DoIPHeaderLen:],
		Raw:         raw,
	}, nil
}

// Payload helpers

func BuildGenericNACK(protoVer, code uint8) []byte {
	return EncodeDoIPFrame(protoVer, PayloadGenericNACK, []byte{code})
}

func BuildVehicleIDReq(protoVer uint8) []byte {
	return EncodeDoIPFrame(protoVer, PayloadVehicleIDReq, nil)
}

func BuildVehicleIDReqEID(protoVer uint8, eid [6]byte) []byte {
	return EncodeDoIPFrame(protoVer, PayloadVehicleIDReqEID, eid[:])
}

func BuildVehicleIDReqVIN(protoVer uint8, vin string) []byte {
	var v [17]byte
	for i := range v {
		v[i] = ' '
	}
	copy(v[:], []byte(strings.ToUpper(strings.TrimSpace(vin))))
	return EncodeDoIPFrame(protoVer, PayloadVehicleIDReqVIN, v[:])
}

func BuildVehicleAnnounce(protoVer uint8, vin string, logicalAddr uint16, eid, gid [6]byte, furtherAction, syncStatus uint8) []byte {
	p := make([]byte, 33)
	for i := 0; i < 17; i++ {
		p[i] = '0'
	}
	copy(p[0:17], []byte(strings.TrimSpace(vin)))
	binary.BigEndian.PutUint16(p[17:19], logicalAddr)
	copy(p[19:25], eid[:])
	copy(p[25:31], gid[:])
	p[31] = furtherAction
	p[32] = syncStatus
	return EncodeDoIPFrame(protoVer, PayloadVehicleAnnounceRes, p)
}

func BuildRoutingActReq(protoVer uint8, srcAddr uint16, actType uint8) []byte {
	p := make([]byte, 7) // SA(2) + ActType(1) + ISO Reserved(4)
	binary.BigEndian.PutUint16(p[0:2], srcAddr)
	p[2] = actType
	return EncodeDoIPFrame(protoVer, PayloadRoutingActReq, p)
}

func BuildRoutingActRes(protoVer uint8, testerAddr, entityAddr uint16, code uint8) []byte {
	p := make([]byte, 9) // TesterSA(2) + EntityLA(2) + Code(1) + ISO Reserved(4)
	binary.BigEndian.PutUint16(p[0:2], testerAddr)
	binary.BigEndian.PutUint16(p[2:4], entityAddr)
	p[4] = code
	return EncodeDoIPFrame(protoVer, PayloadRoutingActRes, p)
}

func BuildAliveCheckReq(protoVer uint8) []byte {
	return EncodeDoIPFrame(protoVer, PayloadAliveCheckReq, nil)
}

func BuildAliveCheckRes(protoVer uint8, testerAddr uint16) []byte {
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], testerAddr)
	return EncodeDoIPFrame(protoVer, PayloadAliveCheckRes, p[:])
}

func BuildEntityStatusRes(protoVer, nodeType, maxSockets, curSockets uint8, maxDataSize uint32) []byte {
	p := make([]byte, 7)
	p[0] = nodeType
	p[1] = maxSockets
	p[2] = curSockets
	binary.BigEndian.PutUint32(p[3:7], maxDataSize)
	return EncodeDoIPFrame(protoVer, PayloadEntityStatusRes, p)
}

func BuildPowerModeRes(protoVer, powerMode uint8) []byte {
	return EncodeDoIPFrame(protoVer, PayloadPowerModeRes, []byte{powerMode})
}

func BuildDiagMsg(protoVer uint8, src, dst uint16, uds []byte) []byte {
	p := make([]byte, 4+len(uds))
	binary.BigEndian.PutUint16(p[0:2], src)
	binary.BigEndian.PutUint16(p[2:4], dst)
	copy(p[4:], uds)
	return EncodeDoIPFrame(protoVer, PayloadDiagMsg, p)
}

func BuildDiagACK(protoVer uint8, src, dst uint16, ackCode uint8) []byte {
	p := make([]byte, 5)
	binary.BigEndian.PutUint16(p[0:2], src)
	binary.BigEndian.PutUint16(p[2:4], dst)
	p[4] = ackCode
	return EncodeDoIPFrame(protoVer, PayloadDiagMsgPosACK, p)
}

func BuildDiagNACK(protoVer uint8, src, dst uint16, nackCode uint8) []byte {
	p := make([]byte, 5)
	binary.BigEndian.PutUint16(p[0:2], src)
	binary.BigEndian.PutUint16(p[2:4], dst)
	p[4] = nackCode
	return EncodeDoIPFrame(protoVer, PayloadDiagMsgNegACK, p)
}

func BuildUDSNegResp(reqSID, nrc uint8) []byte {
	return []byte{SIDNegResponse, reqSID, nrc}
}

// ComputeSecurityKey computes a deterministic demo XOR/rotate key for UDS SecurityAccess (0x27).
// Level 1 uses constant 0xA55A5AA5, Level 2 uses 0x5A3CC3A5.
func ComputeSecurityKey(level uint8, seed []byte) []byte {
	key := make([]byte, len(seed))
	var mask uint32 = 0xA55A5AA5
	if level >= 2 {
		mask = 0x5A3CC3A5
	}
	if len(seed) == 4 {
		s := binary.BigEndian.Uint32(seed)
		k := ((s ^ mask) + 0x13579BDF) ^ ((s << 3) | (s >> 29))
		binary.BigEndian.PutUint32(key, k)
		return key
	}
	mb := [4]byte{byte(mask >> 24), byte(mask >> 16), byte(mask >> 8), byte(mask)}
	for i, b := range seed {
		key[i] = (b ^ mb[i%4]) + byte(i*0x11+0x33)
	}
	return key
}

// Human-readable bilingual names

func PayloadTypeName(pt uint16) string {
	switch pt {
	case PayloadGenericNACK:
		return core.Tr("通用头否定应答 (Generic NACK)", "Generic Header NACK")
	case PayloadVehicleIDReq:
		return core.Tr("车辆识别请求", "Vehicle ID Request")
	case PayloadVehicleIDReqEID:
		return core.Tr("车辆识别请求 (按 EID)", "Vehicle ID Request (EID)")
	case PayloadVehicleIDReqVIN:
		return core.Tr("车辆识别请求 (按 VIN)", "Vehicle ID Request (VIN)")
	case PayloadVehicleAnnounceRes:
		return core.Tr("车辆宣告/识别应答", "Vehicle Announcement / ID Response")
	case PayloadRoutingActReq:
		return core.Tr("路由激活请求", "Routing Activation Request")
	case PayloadRoutingActRes:
		return core.Tr("路由激活应答", "Routing Activation Response")
	case PayloadAliveCheckReq:
		return core.Tr("存活检查请求", "Alive Check Request")
	case PayloadAliveCheckRes:
		return core.Tr("存活检查应答", "Alive Check Response")
	case PayloadEntityStatusReq:
		return core.Tr("实体状态请求", "Entity Status Request")
	case PayloadEntityStatusRes:
		return core.Tr("实体状态应答", "Entity Status Response")
	case PayloadPowerModeReq:
		return core.Tr("电源模式信息请求", "Power Mode Info Request")
	case PayloadPowerModeRes:
		return core.Tr("电源模式信息应答", "Power Mode Info Response")
	case PayloadDiagMsg:
		return core.Tr("诊断消息 (UDS)", "Diagnostic Message (UDS)")
	case PayloadDiagMsgPosACK:
		return core.Tr("诊断消息肯定 ACK", "Diagnostic Message Pos ACK")
	case PayloadDiagMsgNegACK:
		return core.Tr("诊断消息否定 NACK", "Diagnostic Message Neg ACK")
	default:
		return fmt.Sprintf(core.Tr("未知载荷类型 0x%04X", "Unknown Payload Type 0x%04X"), pt)
	}
}

func PayloadTypeShort(pt uint16) string {
	switch pt {
	case PayloadGenericNACK:
		return "GEN_NACK"
	case PayloadVehicleIDReq:
		return "VID_REQ"
	case PayloadVehicleIDReqEID:
		return "VID_EID"
	case PayloadVehicleIDReqVIN:
		return "VID_VIN"
	case PayloadVehicleAnnounceRes:
		return "VID_RES"
	case PayloadRoutingActReq:
		return "RA_REQ"
	case PayloadRoutingActRes:
		return "RA_RES"
	case PayloadAliveCheckReq:
		return "ALIVE_REQ"
	case PayloadAliveCheckRes:
		return "ALIVE_RES"
	case PayloadEntityStatusReq:
		return "STAT_REQ"
	case PayloadEntityStatusRes:
		return "STAT_RES"
	case PayloadPowerModeReq:
		return "PWR_REQ"
	case PayloadPowerModeRes:
		return "PWR_RES"
	case PayloadDiagMsg:
		return "DIAG"
	case PayloadDiagMsgPosACK:
		return "DIAG_ACK"
	case PayloadDiagMsgNegACK:
		return "DIAG_NACK"
	default:
		return fmt.Sprintf("0x%04X", pt)
	}
}

func HeaderNACKDesc(code uint8) string {
	switch code {
	case HeaderNACKIncorrectPattern:
		return core.Tr("头部格式/版本校验错误", "Incorrect pattern format")
	case HeaderNACKUnknownPayload:
		return core.Tr("未知载荷类型", "Unknown payload type")
	case HeaderNACKMsgTooLarge:
		return core.Tr("报文过大", "Message too large")
	case HeaderNACKOutOfMemory:
		return core.Tr("内存不足", "Out of memory")
	case HeaderNACKInvalidLength:
		return core.Tr("载荷长度非法", "Invalid payload length")
	default:
		return fmt.Sprintf(core.Tr("保留码 0x%02X", "Reserved 0x%02X"), code)
	}
}

func RoutingResDesc(code uint8) string {
	switch code {
	case RoutingResUnknownSA:
		return core.Tr("未知源地址 (SA)", "Unknown source address")
	case RoutingResNoFreeSocket:
		return core.Tr("并发 TCP_DATA 连接已满", "No free TCP_DATA socket")
	case RoutingResDifferentSA:
		return core.Tr("已激活连接收到不同 SA", "Different SA on activated socket")
	case RoutingResSAAlreadyReg:
		return core.Tr("SA 已在其他连接激活", "SA already registered on another socket")
	case RoutingResMissingAuth:
		return core.Tr("缺少认证", "Missing authentication")
	case RoutingResRejectedConf:
		return core.Tr("确认被拒绝", "Rejected confirmation")
	case RoutingResUnsupportedTyp:
		return core.Tr("不支持的路由激活类型", "Unsupported routing activation type")
	case RoutingResTLSRequired:
		return core.Tr("要求使用 TLS 加密连接", "TLS encrypted connection required")
	case RoutingResActivated:
		return core.Tr("路由激活成功", "Routing successfully activated")
	case RoutingResConfirmReq:
		return core.Tr("待确认激活", "Confirmation required")
	default:
		return fmt.Sprintf(core.Tr("未知应答码 0x%02X", "Unknown code 0x%02X"), code)
	}
}

func DiagNACKDesc(code uint8) string {
	switch code {
	case DiagNACKInvalidSA:
		return core.Tr("无效源地址 (SA)", "Invalid source address")
	case DiagNACKUnknownTA:
		return core.Tr("未知目标地址 (TA)", "Unknown target address")
	case DiagNACKTooLarge:
		return core.Tr("诊断消息过大", "Diagnostic message too large")
	case DiagNACKOutOfMemory:
		return core.Tr("内存不足", "Out of memory")
	case DiagNACKUnreachable:
		return core.Tr("目标不可达", "Target unreachable")
	case DiagNACKUnknownNet:
		return core.Tr("未知网络", "Unknown network")
	case DiagNACKTransportErr:
		return core.Tr("传输协议错误", "Transport protocol error")
	default:
		return fmt.Sprintf(core.Tr("保留码 0x%02X", "Reserved 0x%02X"), code)
	}
}

func UDSSIDName(sid uint8) string {
	base := sid
	isPos := false
	if sid != SIDNegResponse && (sid&0x40) != 0 {
		base = sid & 0xBF
		isPos = true
	}
	var name string
	switch base {
	case SIDSessionControl:
		name = "DiagnosticSessionControl"
	case SIDECUReset:
		name = "ECUReset"
	case SIDClearDTC:
		name = "ClearDTC"
	case SIDReadDTC:
		name = "ReadDTCInformation"
	case SIDReadDID:
		name = "ReadDataByIdentifier"
	case SIDSecurityAccess:
		name = "SecurityAccess"
	case SIDWriteDID:
		name = "WriteDataByIdentifier"
	case SIDRoutineControl:
		name = "RoutineControl"
	case SIDRequestDownload:
		name = "RequestDownload"
	case SIDTransferData:
		name = "TransferData"
	case SIDTransferExit:
		name = "RequestTransferExit"
	case SIDTesterPresent:
		name = "TesterPresent"
	case SIDControlDTC:
		name = "ControlDTCSetting"
	case SIDNegResponse:
		return core.Tr("否定响应 (NegativeResponse)", "NegativeResponse")
	default:
		return fmt.Sprintf(core.Tr("未知服务 0x%02X", "Unknown Service 0x%02X"), sid)
	}
	if isPos {
		return name + " (+)"
	}
	return name
}

func UDSNRCDesc(nrc uint8) string {
	switch nrc {
	case NRCGeneralReject:
		return core.Tr("通用拒绝 (GR)", "General reject")
	case NRCServiceNotSupported:
		return core.Tr("服务不支持 (SNS)", "Service not supported")
	case NRCSubFuncNotSupported:
		return core.Tr("子功能不支持 (SFNS)", "SubFunction not supported")
	case NRCInvalidLengthFormat:
		return core.Tr("报文长度或格式错误 (IMLOIF)", "Incorrect message length or invalid format")
	case NRCResponseTooLong:
		return core.Tr("响应过长 (RTL)", "Response too long")
	case NRCBusyRepeatRequest:
		return core.Tr("忙，请重试 (BRR)", "Busy repeat request")
	case NRCConditionsNotCorr:
		return core.Tr("条件不满足 (CNC)", "Conditions not correct")
	case NRCRequestSeqError:
		return core.Tr("请求顺序错误 (RSE)", "Request sequence error")
	case NRCRequestOutOfRange:
		return core.Tr("请求超出范围 (ROOR)", "Request out of range")
	case NRCSecurityDenied:
		return core.Tr("安全访问被拒绝 (SAD)", "Security access denied")
	case NRCInvalidKey:
		return core.Tr("无效密钥 (IK)", "Invalid key")
	case NRCExceededAttempts:
		return core.Tr("超出尝试次数 (ENOA)", "Exceeded number of attempts")
	case NRCWrongBlockSeq:
		return core.Tr("块序号错误 (WBSC)", "Wrong block sequence counter")
	case NRCResponsePending:
		return core.Tr("请求已收到，响应挂起 (RCRRP)", "Request correctly received, response pending")
	case NRCSubFuncNotInSession:
		return core.Tr("当前会话不支持该子功能 (SFNSIAS)", "SubFunction not supported in active session")
	case NRCServiceNotInSession:
		return core.Tr("当前会话不支持该服务 (SNSIAS)", "Service not supported in active session")
	default:
		return fmt.Sprintf(core.Tr("NRC 0x%02X", "NRC 0x%02X"), nrc)
	}
}

func SessionName(s uint8) string {
	switch s {
	case SessionDefault:
		return core.Tr("默认会话 (0x01)", "Default Session (0x01)")
	case SessionProgramming:
		return core.Tr("编程会话 (0x02)", "Programming Session (0x02)")
	case SessionExtended:
		return core.Tr("扩展会话 (0x03)", "Extended Session (0x03)")
	default:
		return fmt.Sprintf("0x%02X", s)
	}
}

// ParseHexExact parses hex into exact byte count.
func ParseHexExact(s string, n int) ([]byte, error) {
	b, err := core.ParseHexString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != n {
		return nil, fmt.Errorf(core.Tr("期望 %d 字节 HEX，实际 %d 字节", "Expected %d bytes hex, got %d"), n, len(b))
	}
	return b, nil
}

// FormatDTC formats a 3-byte DTC code as hex string like "P0101 (010100)" or "0x010100".
func FormatDTC3(b []byte) string {
	if len(b) < 3 {
		return core.FormatHexBytes(b)
	}
	return fmt.Sprintf("%02X%02X%02X", b[0], b[1], b[2])
}

// EnsureTLSCert loads or auto-generates a self-signed ECDSA TLS certificate under certDir.
func EnsureTLSCert(certDir string) (tls.Certificate, string, error) {
	if strings.TrimSpace(certDir) == "" {
		return tls.Certificate{}, "", errors.New(core.Tr("TLS 证书目录为空", "TLS cert directory is empty"))
	}
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		return tls.Certificate{}, "", err
	}
	certFile := filepath.Join(certDir, "doip-server.crt")
	keyFile := filepath.Join(certDir, "doip-server.key")

	if cert, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		if len(cert.Certificate) > 0 {
			if leaf, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil && time.Now().Add(24*time.Hour).Before(leaf.NotAfter) {
				return cert, certFile, nil
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ProtoSim-DoIP-Gateway",
			Organization: []string{"ProtoSim"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "doip.local"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	return cert, certFile, err
}

func formatASCIIOrHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	printable := true
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			printable = false
			break
		}
	}
	if printable {
		return fmt.Sprintf("%s (%q)", core.FormatHexBytes(b), string(b))
	}
	return core.FormatHexBytes(b)
}
