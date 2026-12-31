package s7plus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"protosim/core"
)

// Protocol constants strictly aligned with Thomas Wiens' packet-s7comm_plus.c
// and verified against real S7-1200 / S7-1511 packet captures.
const (
	ProtocolByte byte = 0x72

	// Header byte 1: PDU-Type / Protocol Version
	PDUTypeConnect   byte = 0x01 // V1 plaintext (CreateObject session setup)
	PDUTypeData      byte = 0x02 // V2 plaintext (or S7-1500 FW V1.0-1.2 w/ trailing integrity)
	PDUTypeDataFW1_5 byte = 0x03 // V3 / S7-1500 FW >= V1.5 (integrity digest moved after header; Legitimation/crypto boundary)
	PDUTypeKeepAlive byte = 0xFF // 4-byte KeepAlive (no data, no trailer)

	// Opcodes (byte 0 of data section)
	OpcodeRequest      byte = 0x31
	OpcodeResponse     byte = 0x32
	OpcodeNotification byte = 0x33
	OpcodeResponse2    byte = 0x02

	// Function codes (verified against packet-s7comm_plus.c & real pcaps; note 0x0542=SetMulti, 0x054C=GetMulti)
	FuncExplore           uint16 = 0x04BB
	FuncCreateObject      uint16 = 0x04CA
	FuncDeleteObject      uint16 = 0x04D4
	FuncSetVariable       uint16 = 0x04F2
	FuncGetLink           uint16 = 0x0524
	FuncSetMultiVariables uint16 = 0x0542
	FuncGetMultiVariables uint16 = 0x054C
	FuncBeginSequence     uint16 = 0x0556
	FuncEndSequence       uint16 = 0x0560
	FuncInvoke            uint16 = 0x056B
	FuncGetVarSubStreamed uint16 = 0x0586

	// OMS+ Datatypes
	TypeNull      byte = 0x00
	TypeBool      byte = 0x01
	TypeUSInt     byte = 0x02
	TypeUInt      byte = 0x03
	TypeUDInt     byte = 0x04
	TypeULInt     byte = 0x05
	TypeSInt      byte = 0x06
	TypeInt       byte = 0x07
	TypeDInt      byte = 0x08
	TypeLInt      byte = 0x09
	TypeByte      byte = 0x0A
	TypeWord      byte = 0x0B
	TypeDWord     byte = 0x0C
	TypeLWord     byte = 0x0D
	TypeReal      byte = 0x0E
	TypeLReal     byte = 0x0F
	TypeTimestamp byte = 0x10
	TypeTimespan  byte = 0x11
	TypeRID       byte = 0x12
	TypeAID       byte = 0x13
	TypeBlob      byte = 0x14
	TypeWString   byte = 0x15
	TypeVariant   byte = 0x16
	TypeStruct    byte = 0x17
	TypeS7String  byte = 0x19

	// Datatype flags
	FlagArray        byte = 0x10
	FlagAddressArray byte = 0x20
	FlagSparseArray  byte = 0x40
	FlagUnknown80    byte = 0x80

	// OMS+ Element IDs
	ElemStartObject  byte = 0xA1
	ElemTermObject   byte = 0xA2
	ElemAttribute    byte = 0xA3
	ElemRelation     byte = 0xA4
	ElemStartTagDesc byte = 0xA7
	ElemTermTagDesc  byte = 0xA8
	ElemBlockAB      byte = 0xAB
	ElemBlockAC      byte = 0xAC

	// ItemAddress areas
	Area1DB    uint16 = 0x8A0E
	Area1IQMCT uint16 = 0x0000

	Area2I uint16 = 0x0050
	Area2Q uint16 = 0x0051
	Area2M uint16 = 0x0052
	Area2C uint16 = 0x0053
	Area2T uint16 = 0x0054

	BaseAreaDB    uint32 = 0x09F6
	BaseAreaIQMCT uint32 = 0x0E98

	// Explore classes
	ExploreClassIQMCT byte   = 0x90
	ExploreClassUDT   byte   = 0x91
	ExploreClassDB    byte   = 0x92
	ExploreClassFB    byte   = 0x93
	ExploreClassFC    byte   = 0x94
	ExploreClassOB    byte   = 0x95
	ExploreClassFBT   byte   = 0x96
	ExploreClassLib   byte   = 0x02
	ExploreRootObj    uint32 = 0x00000003

	// Notification per-item return codes
	NotifRetOK          byte = 0x92
	NotifRetOK1500      byte = 0x9B
	NotifRetWatchTable  byte = 0x9C
	NotifRetAccessError byte = 0x13

	// Common OMS+ Attribute / Class / Relation IDs (from packet-s7comm_plus.c & real pcaps)
	AIDSubscriptionName   uint32 = 233   // 0x81 0x69
	AIDSubAddrSet         uint32 = 1048  // 0x88 0x18
	AIDSubUpdateRateMs    uint32 = 1049  // 0x88 0x19
	AIDSubUnsubscribe     uint32 = 1051  // 0x88 0x1B
	AIDSubCreditLimit     uint32 = 1053  // 0x88 0x1D
	AIDObjectQualifier    uint32 = 1256  // 0x04E8
	AIDParentRID          uint32 = 1257  // 0x89 0x69
	AIDCompositionAID     uint32 = 1258  // 0x89 0x6A
	AIDKeyQualifier       uint32 = 1259  // 0x89 0x6B
	AIDSetCPUClock        uint32 = 2421
	AIDBlockNumber        uint32 = 2521
	AIDSubSessionClass    uint32 = 288   // 0x0120 ServerSession
	AIDSubContainerClass  uint32 = 255   // 0x00FF SubscriptionContainer
	AIDSubscriptionClass  uint32 = 1001  // 0x03E9 Subscription
	AIDServerSessionName  uint32 = 285   // 0x011D (CreateObject request root ID)
	RIDSubscriptionParent uint32 = 0x7FFFC001
	RIDZero               uint32 = 0x00000000

	// ReturnValue error codes (int16 in low 16 bits)
	ErrOK                    int16 = 0
	ErrSessionPreLegitimated int16 = 17
	ErrPartialError          int16 = 19
	ErrSessionDelegitimated  int16 = 22
	ErrObjectNotFound        int16 = -12
	ErrInvalidCRC            int16 = -17
	ErrMultiESNotSupported   int16 = -134
	ErrInvalidLID            int16 = -255

	// Tag description offset info types
	OffsetInfoLibElement  byte = 0x00
	OffsetInfoPlainStatic byte = 0x04
	OffsetInfoBool        byte = 0x05

	// Tag description attribute flags (subset)
	TagAttrHMIVisible    uint32 = 0x00800000
	TagAttrHMIReadOnly   uint32 = 0x00400000
	TagAttrHMIAccessible uint32 = 0x00100000
	TagAttrNormalAccess  uint32 = 0x00008000
	TagAttrAppWritable   uint32 = 0x00000002
	TagAttrAppReadable   uint32 = 0x00000001
)

// PDUTypeName returns a readable name for the S7commPlus version/PDU-type byte.
func PDUTypeName(t byte) string {
	switch t {
	case PDUTypeConnect:
		return "V1 Connect (0x01)"
	case PDUTypeData:
		return "V2 Data (0x02)"
	case PDUTypeDataFW1_5:
		return "V3 DataFW1_5 (0x03)"
	case PDUTypeKeepAlive:
		return "KeepAlive (0xFF)"
	default:
		return fmt.Sprintf("Unknown(0x%02X)", t)
	}
}

// OpcodeName returns a readable name for an S7commPlus opcode.
func OpcodeName(op byte) string {
	switch op {
	case OpcodeRequest:
		return "Request"
	case OpcodeResponse:
		return "Response"
	case OpcodeNotification:
		return "Notification"
	case OpcodeResponse2:
		return "Response2"
	default:
		return fmt.Sprintf("Opcode(0x%02X)", op)
	}
}

// FuncName returns the exact S7commPlus function name from packet-s7comm_plus.c.
func FuncName(fn uint16) string {
	switch fn {
	case FuncExplore:
		return "Explore"
	case FuncCreateObject:
		return "CreateObject"
	case FuncDeleteObject:
		return "DeleteObject"
	case FuncSetVariable:
		return "SetVariable"
	case FuncGetLink:
		return "GetLink"
	case FuncSetMultiVariables:
		return "SetMultiVariables"
	case FuncGetMultiVariables:
		return "GetMultiVariables"
	case FuncBeginSequence:
		return "BeginSequence"
	case FuncEndSequence:
		return "EndSequence"
	case FuncInvoke:
		return "Invoke"
	case FuncGetVarSubStreamed:
		return "GetVarSubStreamed"
	default:
		return fmt.Sprintf("Func(0x%04X)", fn)
	}
}

// FuncFromName maps a short op name (for fault injection rules / UI) to function code.
func FuncFromName(s string) string {
	return strings.ToUpper(strings.TrimSpace(s))
}

// DataTypeName returns the OMS+ datatype name.
func DataTypeName(dt byte) string {
	switch dt {
	case TypeNull:
		return "Null"
	case TypeBool:
		return "Bool"
	case TypeUSInt:
		return "USInt"
	case TypeUInt:
		return "UInt"
	case TypeUDInt:
		return "UDInt"
	case TypeULInt:
		return "ULInt"
	case TypeSInt:
		return "SInt"
	case TypeInt:
		return "Int"
	case TypeDInt:
		return "DInt"
	case TypeLInt:
		return "LInt"
	case TypeByte:
		return "Byte"
	case TypeWord:
		return "Word"
	case TypeDWord:
		return "DWord"
	case TypeLWord:
		return "LWord"
	case TypeReal:
		return "Real"
	case TypeLReal:
		return "LReal"
	case TypeTimestamp:
		return "Timestamp"
	case TypeTimespan:
		return "Timespan"
	case TypeRID:
		return "RID"
	case TypeAID:
		return "AID"
	case TypeBlob:
		return "Blob"
	case TypeWString:
		return "WString"
	case TypeVariant:
		return "Variant"
	case TypeStruct:
		return "Struct"
	case TypeS7String:
		return "S7String"
	default:
		return fmt.Sprintf("0x%02X", dt)
	}
}

// ErrorCodeName returns the human-readable error code text from packet-s7comm_plus.c.
func ErrorCodeName(code int16) string {
	switch code {
	case ErrOK:
		return "OK"
	case ErrSessionPreLegitimated:
		return "Message Session Pre-Legitimated"
	case ErrPartialError:
		return "Warning Service Executed With Partial Error"
	case ErrSessionDelegitimated:
		return "Service Session Delegitimated"
	case ErrObjectNotFound:
		return "Object not found"
	case ErrInvalidCRC:
		return "Invalid CRC"
	case ErrMultiESNotSupported:
		return "Service Multi-ES Not Supported"
	case ErrInvalidLID:
		return "Invalid LID"
	default:
		return fmt.Sprintf("Error(%d)", code)
	}
}

// SymbolCRC32 computes a deterministic non-zero CRC-32 for symbolic variable names using
// the polynomial documented in packet-s7comm_plus.c (0xF4ACF313, MSB-first).
func SymbolCRC32(name string) uint32 {
	const poly uint32 = 0xF4ACF313
	var crc uint32 = 0xFFFFFFFF
	for i := 0; i < len(name); i++ {
		crc ^= uint32(name[i]) << 24
		for b := 0; b < 8; b++ {
			if (crc & 0x80000000) != 0 {
				crc = (crc << 1) ^ poly
			} else {
				crc <<= 1
			}
		}
	}
	crc ^= 0xFFFFFFFF
	if crc == 0 {
		return 1 // CRC=0 is reserved for RID/AID object addressing
	}
	return crc
}

// Frame represents a decoded S7commPlus (0x72) telegram.
type Frame struct {
	PDUType        byte   // 0x01, 0x02, 0x03, 0xFF
	DataLen        uint16 // Data length from 4B header
	KeepAliveSeq   byte
	KeepAliveRes   byte
	HasTrailer     bool
	TrailerPDUType byte
	IsV3Protected  bool // true when PDUType == 0x03 (DataFW1_5)
	IntegrityID    uint32
	HasIntegrityID bool
	DigestLen      byte
	Digest         []byte

	// Decoded data header (for non-KeepAlive, non-V3 frames)
	Opcode    byte
	Reserved1 uint16
	Function  uint16
	Reserved2 uint16
	SeqNum    uint16
	SessionID uint32 // Request only
	Unknown1  byte
	Body      []byte // Function-specific payload after data header (excluding trailing integrity block)
	RawData   []byte // Raw data section between header and trailer
	Raw       []byte // Entire S7commPlus frame bytes
}

// ParseFrame decodes an S7commPlus (0x72) frame starting at byte 0.
func ParseFrame(raw []byte) (Frame, error) {
	if len(raw) < 4 {
		return Frame{}, fmt.Errorf(core.Tr("S7commPlus 帧过短 (%dB, 至少需要 4B)", "S7commPlus frame too short (%dB, minimum 4B)"), len(raw))
	}
	if raw[0] != ProtocolByte {
		return Frame{}, fmt.Errorf(core.Tr("非法 S7commPlus 协议标识: 0x%02X (期望 0x72)", "Invalid S7commPlus protocol ID: 0x%02X (expected 0x72)"), raw[0])
	}
	f := Frame{
		PDUType: raw[1],
		Raw:     append([]byte(nil), raw...),
	}
	if f.PDUType == PDUTypeKeepAlive {
		f.KeepAliveSeq = raw[2]
		f.KeepAliveRes = raw[3]
		return f, nil
	}

	f.DataLen = binary.BigEndian.Uint16(raw[2:4])
	off := 4
	if f.PDUType == PDUTypeDataFW1_5 {
		f.IsV3Protected = true
		if len(raw) >= 5 {
			f.DigestLen = raw[4]
			endDig := 5 + int(f.DigestLen)
			if f.DigestLen > 0 && endDig <= len(raw) {
				f.Digest = append([]byte(nil), raw[5:endDig]...)
				off = endDig
			}
		}
		if len(raw) >= 4+int(f.DataLen)+4 && raw[4+int(f.DataLen)] == ProtocolByte {
			f.HasTrailer = true
			f.TrailerPDUType = raw[4+int(f.DataLen)+1]
		}
		if off < len(raw) {
			end := len(raw)
			if f.HasTrailer {
				end = 4 + int(f.DataLen)
			}
			if end > off && end <= len(raw) {
				f.RawData = append([]byte(nil), raw[off:end]...)
				f.Opcode = f.RawData[0]
				if f.Opcode != OpcodeNotification && len(f.RawData) >= 10 {
					f.Reserved1 = binary.BigEndian.Uint16(f.RawData[1:3])
					f.Function = binary.BigEndian.Uint16(f.RawData[3:5])
					f.Reserved2 = binary.BigEndian.Uint16(f.RawData[5:7])
					f.SeqNum = binary.BigEndian.Uint16(f.RawData[7:9])
					if f.Opcode == OpcodeRequest && len(f.RawData) >= 14 {
						f.SessionID = binary.BigEndian.Uint32(f.RawData[9:13])
						f.Unknown1 = f.RawData[13]
					} else {
						f.Unknown1 = f.RawData[9]
					}
				}
			}
		}
		return f, nil
	}

	if len(raw) < 4+int(f.DataLen) {
		return Frame{}, fmt.Errorf(core.Tr("S7commPlus 数据段不完整: 声明 %dB, 实际剩余 %dB", "Incomplete S7commPlus data section: declared %dB, available %dB"), f.DataLen, len(raw)-4)
	}
	dataEnd := 4 + int(f.DataLen)
	if len(raw) >= dataEnd+4 && raw[dataEnd] == ProtocolByte {
		f.HasTrailer = true
		f.TrailerPDUType = raw[dataEnd+1]
	}
	data := raw[4:dataEnd]
	f.RawData = append([]byte(nil), data...)
	if len(data) < 1 {
		return Frame{}, errors.New(core.Tr("S7commPlus 数据段为空", "S7commPlus data section is empty"))
	}
	f.Opcode = data[0]
	if f.Opcode == OpcodeNotification {
		f.Body = append([]byte(nil), data[1:]...)
		// Check trailing 4 zero bytes on V2 plaintext notification.
		if len(f.Body) >= 4 && bytes.Equal(f.Body[len(f.Body)-4:], []byte{0, 0, 0, 0}) {
			// Keep full body for decoder; decoder ignores trailing padding cleanly.
		}
		return f, nil
	}
	if len(data) < 10 {
		return Frame{}, fmt.Errorf(core.Tr("S7commPlus 公共头过短 (%dB)", "S7commPlus common header too short (%dB)"), len(data))
	}
	f.Reserved1 = binary.BigEndian.Uint16(data[1:3])
	f.Function = binary.BigEndian.Uint16(data[3:5])
	f.Reserved2 = binary.BigEndian.Uint16(data[5:7])
	f.SeqNum = binary.BigEndian.Uint16(data[7:9])
	hdrEnd := 9
	if f.Opcode == OpcodeRequest {
		if len(data) < 14 {
			return Frame{}, fmt.Errorf(core.Tr("S7commPlus 请求头过短 (%dB, 至少需要 14B)", "S7commPlus request header too short (%dB, minimum 14B)"), len(data))
		}
		f.SessionID = binary.BigEndian.Uint32(data[9:13])
		f.Unknown1 = data[13]
		hdrEnd = 14
	} else {
		f.Unknown1 = data[9]
		hdrEnd = 10
	}
	body := data[hdrEnd:]
	// Detect optional trailing 32-byte integrity digest (seen in S7-1500 FW V1.0-1.2 V2 captures).
	if len(body) >= 34 && body[len(body)-33] == 0x20 {
		// Walk back up to 5 bytes for integrity_id VLQ only if bytes look valid; preserve copy in Digest.
		digStart := len(body) - 32
		f.DigestLen = 0x20
		f.Digest = append([]byte(nil), body[digStart:]...)
		// Locate VLQ start heuristically: preceding byte(s) ending right before 0x20.
		idEnd := digStart - 1
		idStart := idEnd - 1
		if idStart >= 0 {
			for idStart > 0 && idEnd-idStart < 5 && (body[idStart-1]&0x80) != 0 {
				idStart--
			}
			if v, n, err := ReadVarUint32(body, idStart); err == nil && idStart+n == idEnd {
				f.IntegrityID = v
				f.HasIntegrityID = true
				body = body[:idStart]
			}
		}
	}
	f.Body = append([]byte(nil), body...)
	return f, nil
}

// BuildFrame serializes an S7commPlus V1/V2 frame with 4B header and 4B trailer.
func BuildFrame(pduType byte, data []byte) []byte {
	if pduType != PDUTypeConnect && pduType != PDUTypeData && pduType != PDUTypeDataFW1_5 {
		pduType = PDUTypeData
	}
	out := make([]byte, 4+len(data)+4)
	out[0] = ProtocolByte
	out[1] = pduType
	binary.BigEndian.PutUint16(out[2:4], uint16(len(data)))
	copy(out[4:], data)
	tr := 4 + len(data)
	out[tr] = ProtocolByte
	out[tr+1] = pduType
	out[tr+2] = 0x00
	out[tr+3] = 0x00
	return out
}

// BuildKeepAlive builds a 4-byte KeepAlive frame (72 FF <seq> 00).
func BuildKeepAlive(seq byte) []byte {
	return []byte{ProtocolByte, PDUTypeKeepAlive, seq, 0x00}
}

// BuildRequestFrame constructs an S7commPlus request frame (Opcode 0x31).
func BuildRequestFrame(pduType byte, fn uint16, seq uint16, sessionID uint32, unk1 byte, body []byte) []byte {
	data := make([]byte, 14+len(body))
	data[0] = OpcodeRequest
	binary.BigEndian.PutUint16(data[1:3], 0x0000)
	binary.BigEndian.PutUint16(data[3:5], fn)
	binary.BigEndian.PutUint16(data[5:7], 0x0000)
	binary.BigEndian.PutUint16(data[7:9], seq)
	binary.BigEndian.PutUint32(data[9:13], sessionID)
	data[13] = unk1
	copy(data[14:], body)
	return BuildFrame(pduType, data)
}

// BuildResponseFrame constructs an S7commPlus response frame (Opcode 0x32).
func BuildResponseFrame(pduType byte, fn uint16, seq uint16, unk1 byte, body []byte) []byte {
	data := make([]byte, 10+len(body))
	data[0] = OpcodeResponse
	binary.BigEndian.PutUint16(data[1:3], 0x0000)
	binary.BigEndian.PutUint16(data[3:5], fn)
	binary.BigEndian.PutUint16(data[5:7], 0x0000)
	binary.BigEndian.PutUint16(data[7:9], seq)
	data[9] = unk1
	copy(data[10:], body)
	return BuildFrame(pduType, data)
}

// BuildV3RejectionNoticeFrame builds a minimal V2 error response or is used when replying honestly to V3.
// Note: we never fabricate a V3 integrity digest or encryption key.
func AppendObjectQualifier(dst []byte, parentRID uint32, compAID uint32, keyQual uint32) []byte {
	dst = append(dst, 0x00, 0x00, 0x04, 0xE8)
	// 1257 (Parent RID) as TypeRID (0x12, 4B BE)
	dst = AppendVarUint32(dst, AIDParentRID)
	dst = append(dst, 0x00, TypeRID)
	dst = binary.BigEndian.AppendUint32(dst, parentRID)
	// 1258 (Composition AID) as TypeAID (0x13, VLQ)
	dst = AppendVarUint32(dst, AIDCompositionAID)
	dst = append(dst, 0x00, TypeAID)
	dst = AppendVarUint32(dst, compAID)
	// 1259 (Key Qualifier) as TypeUDInt (0x04, VLQ)
	dst = AppendVarUint32(dst, AIDKeyQualifier)
	dst = append(dst, 0x00, TypeUDInt)
	dst = AppendVarUint32(dst, keyQual)
	// Terminator + 4-byte V2 plaintext integrity zeros
	dst = append(dst, 0x00, 0x00, 0x00, 0x00, 0x00)
	return dst
}

// Value represents a typed OMS+ value (scalar or string/blob/null).
type Value struct {
	Flags    byte
	DataType byte
	ArrSize  uint32
	BoolVal  bool
	UintVal  uint64
	IntVal   int64
	FloatVal float64
	StrVal   string
	BytesVal []byte
	RawItems []string // for decoded arrays (human-readable preview)
}

// EncodeValue appends flags + datatype + value bytes to dst.
func (v Value) Encode(dst []byte) []byte {
	dst = append(dst, v.Flags, v.DataType)
	switch v.DataType {
	case TypeNull:
		return dst
	case TypeBool:
		if v.BoolVal || v.UintVal != 0 || v.IntVal != 0 {
			return append(dst, 0x01)
		}
		return append(dst, 0x00)
	case TypeUSInt, TypeByte:
		return append(dst, byte(v.UintVal))
	case TypeSInt:
		return append(dst, byte(int8(v.IntVal)))
	case TypeUInt, TypeWord:
		return binary.BigEndian.AppendUint16(dst, uint16(v.UintVal))
	case TypeInt:
		return binary.BigEndian.AppendUint16(dst, uint16(int16(v.IntVal)))
	case TypeUDInt, TypeAID, TypeVariant:
		return AppendVarUint32(dst, uint32(v.UintVal))
	case TypeDInt:
		return AppendVarInt32(dst, int32(v.IntVal))
	case TypeULInt, TypeTimespan:
		return AppendVarUint64(dst, v.UintVal)
	case TypeLInt:
		return AppendVarInt64(dst, v.IntVal)
	case TypeDWord, TypeRID:
		return binary.BigEndian.AppendUint32(dst, uint32(v.UintVal))
	case TypeLWord, TypeTimestamp:
		return binary.BigEndian.AppendUint64(dst, v.UintVal)
	case TypeReal:
		return binary.BigEndian.AppendUint32(dst, math.Float32bits(float32(v.FloatVal)))
	case TypeLReal:
		return binary.BigEndian.AppendUint64(dst, math.Float64bits(v.FloatVal))
	case TypeWString:
		b := []byte(v.StrVal)
		dst = AppendVarUint32(dst, uint32(len(b)))
		return append(dst, b...)
	case TypeBlob:
		dst = append(dst, 0x00) // reserved
		dst = AppendVarUint32(dst, uint32(len(v.BytesVal)))
		return append(dst, v.BytesVal...)
	case TypeStruct:
		return binary.BigEndian.AppendUint32(dst, uint32(v.UintVal))
	default:
		return dst
	}
}

// DecodeValue decodes one OMS+ value (supports scalars, WString, Blob, Arrays, and reports struct entry).
func DecodeValue(buf []byte, off int) (v Value, next int, enteredStruct bool, err error) {
	if off+2 > len(buf) {
		return v, off, false, errors.New(core.Tr("OMS+ 值头部不完整", "Truncated OMS+ value header"))
	}
	v.Flags = buf[off]
	v.DataType = buf[off+1]
	off += 2

	isArr := (v.Flags & FlagArray) != 0
	isAddrArr := (v.Flags & FlagAddressArray) != 0
	isSparse := (v.Flags & FlagSparseArray) != 0
	count := uint32(1)
	if isArr || isAddrArr {
		c, n, derr := ReadVarUint32(buf, off)
		if derr != nil {
			return v, off, false, derr
		}
		if c > 4096 {
			return v, off, false, fmt.Errorf(core.Tr("OMS+ 数组长度过大: %d", "OMS+ array size too large: %d"), c)
		}
		count = c
		v.ArrSize = c
		off += n
	} else if isSparse {
		count = 4096
	}

	var previews []string
	var strBytes []byte
	for i := uint32(0); i < count; i++ {
		if isSparse {
			key, n, derr := ReadVarUint32(buf, off)
			if derr != nil {
				return v, off, false, derr
			}
			off += n
			if key == 0 {
				break
			}
		}
		var elem Value
		elem.DataType = v.DataType
		switch v.DataType {
		case TypeNull:
			previews = append(previews, "<NULL>")
		case TypeBool:
			if off+1 > len(buf) {
				return v, off, false, errors.New(core.Tr("Bool 值不完整", "Truncated Bool value"))
			}
			elem.BoolVal = buf[off] != 0
			if buf[off] != 0 {
				elem.UintVal = 1
				previews = append(previews, "true")
			} else {
				previews = append(previews, "false")
			}
			off++
		case TypeUSInt, TypeByte:
			if off+1 > len(buf) {
				return v, off, false, errors.New(core.Tr("Byte/USInt 值不完整", "Truncated Byte/USInt value"))
			}
			elem.UintVal = uint64(buf[off])
			strBytes = append(strBytes, buf[off])
			if v.DataType == TypeByte {
				previews = append(previews, fmt.Sprintf("0x%02X", buf[off]))
			} else {
				previews = append(previews, fmt.Sprintf("%d", buf[off]))
			}
			off++
		case TypeSInt:
			if off+1 > len(buf) {
				return v, off, false, errors.New(core.Tr("SInt 值不完整", "Truncated SInt value"))
			}
			elem.IntVal = int64(int8(buf[off]))
			previews = append(previews, fmt.Sprintf("%d", elem.IntVal))
			off++
		case TypeUInt, TypeWord:
			if off+2 > len(buf) {
				return v, off, false, errors.New(core.Tr("UInt/Word 值不完整", "Truncated UInt/Word value"))
			}
			u := binary.BigEndian.Uint16(buf[off : off+2])
			elem.UintVal = uint64(u)
			if v.DataType == TypeWord {
				previews = append(previews, fmt.Sprintf("0x%04X", u))
			} else {
				previews = append(previews, fmt.Sprintf("%d", u))
			}
			off += 2
		case TypeInt:
			if off+2 > len(buf) {
				return v, off, false, errors.New(core.Tr("Int 值不完整", "Truncated Int value"))
			}
			iv := int16(binary.BigEndian.Uint16(buf[off : off+2]))
			elem.IntVal = int64(iv)
			previews = append(previews, fmt.Sprintf("%d", iv))
			off += 2
		case TypeUDInt, TypeAID, TypeVariant:
			u, n, derr := ReadVarUint32(buf, off)
			if derr != nil {
				return v, off, false, derr
			}
			elem.UintVal = uint64(u)
			previews = append(previews, fmt.Sprintf("%d", u))
			off += n
		case TypeDInt:
			iv, n, derr := ReadVarInt32(buf, off)
			if derr != nil {
				return v, off, false, derr
			}
			elem.IntVal = int64(iv)
			previews = append(previews, fmt.Sprintf("%d", iv))
			off += n
		case TypeULInt, TypeTimespan:
			u, n, derr := ReadVarUint64(buf, off)
			if derr != nil {
				return v, off, false, derr
			}
			elem.UintVal = u
			previews = append(previews, fmt.Sprintf("%d", u))
			off += n
		case TypeLInt:
			iv, n, derr := ReadVarInt64(buf, off)
			if derr != nil {
				return v, off, false, derr
			}
			elem.IntVal = iv
			previews = append(previews, fmt.Sprintf("%d", iv))
			off += n
		case TypeDWord, TypeRID:
			if off+4 > len(buf) {
				return v, off, false, errors.New(core.Tr("DWord/RID 值不完整", "Truncated DWord/RID value"))
			}
			u := binary.BigEndian.Uint32(buf[off : off+4])
			elem.UintVal = uint64(u)
			previews = append(previews, fmt.Sprintf("0x%08X", u))
			off += 4
		case TypeLWord, TypeTimestamp:
			if off+8 > len(buf) {
				return v, off, false, errors.New(core.Tr("LWord/Timestamp 值不完整", "Truncated LWord/Timestamp value"))
			}
			u := binary.BigEndian.Uint64(buf[off : off+8])
			elem.UintVal = u
			if v.DataType == TypeTimestamp {
				t := time.Unix(0, int64(u)).UTC()
				previews = append(previews, t.Format(time.RFC3339Nano))
			} else {
				previews = append(previews, fmt.Sprintf("0x%016X", u))
			}
			off += 8
		case TypeReal:
			if off+4 > len(buf) {
				return v, off, false, errors.New(core.Tr("Real 值不完整", "Truncated Real value"))
			}
			fv := math.Float32frombits(binary.BigEndian.Uint32(buf[off : off+4]))
			elem.FloatVal = float64(fv)
			previews = append(previews, fmt.Sprintf("%g", fv))
			off += 4
		case TypeLReal:
			if off+8 > len(buf) {
				return v, off, false, errors.New(core.Tr("LReal 值不完整", "Truncated LReal value"))
			}
			fv := math.Float64frombits(binary.BigEndian.Uint64(buf[off : off+8]))
			elem.FloatVal = fv
			previews = append(previews, fmt.Sprintf("%g", fv))
			off += 8
		case TypeWString:
			slen, n, derr := ReadVarUint32(buf, off)
			if derr != nil {
				return v, off, false, derr
			}
			off += n
			if off+int(slen) > len(buf) {
				return v, off, false, errors.New(core.Tr("WString 字符串越界", "WString length out of bounds"))
			}
			elem.StrVal = string(buf[off : off+int(slen)])
			previews = append(previews, elem.StrVal)
			off += int(slen)
		case TypeBlob:
			if off+1 > len(buf) {
				return v, off, false, errors.New(core.Tr("Blob 保留字节缺失", "Missing Blob reserved byte"))
			}
			off++
			blen, n, derr := ReadVarUint32(buf, off)
			if derr != nil {
				return v, off, false, derr
			}
			off += n
			if off+int(blen) > len(buf) {
				return v, off, false, errors.New(core.Tr("Blob 长度越界", "Blob length out of bounds"))
			}
			elem.BytesVal = append([]byte(nil), buf[off:off+int(blen)]...)
			previews = append(previews, core.FormatHexBytes(elem.BytesVal))
			off += int(blen)
		case TypeStruct:
			if off+4 > len(buf) {
				return v, off, false, errors.New(core.Tr("Struct ID 不完整", "Truncated Struct ID"))
			}
			elem.UintVal = uint64(binary.BigEndian.Uint32(buf[off : off+4]))
			previews = append(previews, fmt.Sprintf("Struct(0x%08X)", elem.UintVal))
			off += 4
			enteredStruct = true
		default:
			return v, off, false, fmt.Errorf(core.Tr("不支持的 OMS+ 数据类型: 0x%02X", "Unsupported OMS+ datatype: 0x%02X"), v.DataType)
		}
		if i == 0 && !isArr && !isAddrArr && !isSparse {
			v.BoolVal = elem.BoolVal
			v.UintVal = elem.UintVal
			v.IntVal = elem.IntVal
			v.FloatVal = elem.FloatVal
			v.StrVal = elem.StrVal
			v.BytesVal = elem.BytesVal
		}
		if enteredStruct {
			break
		}
	}
	v.RawItems = previews
	if isArr && v.DataType == TypeUSInt && len(strBytes) >= 2 && strBytes[0] == 0xFE {
		// S7-1200/1500 S7String represented on wire as Array of USInt [maxLen, curLen, chars...]
		curLen := int(strBytes[1])
		if 2+curLen <= len(strBytes) {
			v.StrVal = string(strBytes[2 : 2+curLen])
		}
	}
	if isArr || isAddrArr || isSparse {
		v.BytesVal = strBytes
	}
	return v, off, enteredStruct, nil
}

// String renders a human-readable value string for UI/logs.
func (v Value) String() string {
	if (v.Flags & FlagArray) != 0 {
		if v.DataType == TypeUSInt && len(v.BytesVal) >= 2 && v.BytesVal[0] == 0xFE {
			return fmt.Sprintf("%q", v.StrVal)
		}
		if len(v.RawItems) > 8 {
			return "[" + strings.Join(v.RawItems[:8], ", ") + fmt.Sprintf(", ... (%d)]", v.ArrSize)
		}
		return "[" + strings.Join(v.RawItems, ", ") + "]"
	}
	if (v.Flags & FlagAddressArray) != 0 {
		return fmt.Sprintf("AddressArray[%d]", v.ArrSize)
	}
	switch v.DataType {
	case TypeNull:
		return "<NULL>"
	case TypeBool:
		if v.BoolVal || v.UintVal != 0 {
			return "true"
		}
		return "false"
	case TypeUSInt, TypeUInt, TypeUDInt, TypeULInt, TypeAID, TypeVariant:
		return fmt.Sprintf("%d", v.UintVal)
	case TypeSInt, TypeInt, TypeDInt, TypeLInt:
		return fmt.Sprintf("%d", v.IntVal)
	case TypeByte:
		return fmt.Sprintf("0x%02X", byte(v.UintVal))
	case TypeWord:
		return fmt.Sprintf("0x%04X", uint16(v.UintVal))
	case TypeDWord, TypeRID:
		return fmt.Sprintf("0x%08X", uint32(v.UintVal))
	case TypeLWord:
		return fmt.Sprintf("0x%016X", v.UintVal)
	case TypeReal, TypeLReal:
		return fmt.Sprintf("%g", v.FloatVal)
	case TypeTimespan:
		return fmt.Sprintf("%d ns", v.UintVal)
	case TypeTimestamp:
		return time.Unix(0, int64(v.UintVal)).UTC().Format(time.RFC3339)
	case TypeWString:
		return v.StrVal
	case TypeBlob:
		return core.FormatHexBytes(v.BytesVal)
	case TypeStruct:
		return fmt.Sprintf("Struct(0x%08X)", uint32(v.UintVal))
	default:
		return fmt.Sprintf("%v", v.RawItems)
	}
}

// ItemAddress represents either a symbolic CRC+Area+LID address (CRC!=0)
// or an OMS+ object RID/AID address (CRC==0).
type ItemAddress struct {
	IsObjectID bool
	// Symbolic mode (CRC != 0)
	CRC      uint32
	AreaRaw  uint32 // 0x8A0E0000|DB or 0x50..0x54
	Area1    uint16
	Area2    uint16 // DB number or 0x50..0x54
	BaseArea uint32 // 0x09F6 (DB) or 0x0E98 (IQMCT)
	LIDs     []uint32
	// Object ID mode (CRC == 0)
	RID  uint32
	AIDs []uint32
}

// FieldCount returns the VLQ field count contributed to GetMultiVariables/SetMultiVariables no_of_fields.
func (a ItemAddress) FieldCount() uint32 {
	if a.IsObjectID || a.CRC == 0 {
		return uint32(3 + len(a.AIDs))
	}
	return uint32(4 + len(a.LIDs))
}

// Encode serializes ItemAddress to OMS+ VLQ fields.
func (a ItemAddress) Encode(dst []byte) []byte {
	if a.IsObjectID || a.CRC == 0 {
		dst = AppendVarUint32(dst, 0)
		dst = AppendVarUint32(dst, a.RID)
		dst = AppendVarUint32(dst, uint32(len(a.AIDs)))
		for _, id := range a.AIDs {
			dst = AppendVarUint32(dst, id)
		}
		return dst
	}
	dst = AppendVarUint32(dst, a.CRC)
	dst = AppendVarUint32(dst, a.AreaRaw)
	dst = AppendVarUint32(dst, uint32(1+len(a.LIDs)))
	dst = AppendVarUint32(dst, a.BaseArea)
	for _, lid := range a.LIDs {
		dst = AppendVarUint32(dst, lid)
	}
	return dst
}

// DecodeItemAddress decodes one ItemAddress starting at off.
func DecodeItemAddress(buf []byte, off int) (ItemAddress, int, error) {
	var a ItemAddress
	crc, n, err := ReadVarUint32(buf, off)
	if err != nil {
		return a, off, err
	}
	off += n
	a.CRC = crc
	a.IsObjectID = (crc == 0)

	second, n, err := ReadVarUint32(buf, off)
	if err != nil {
		return a, off, err
	}
	off += n

	depth, n, err := ReadVarUint32(buf, off)
	if err != nil {
		return a, off, err
	}
	off += n
	if depth > 32 {
		return a, off, fmt.Errorf(core.Tr("LID/AID 嵌套深度异常: %d", "Invalid LID/AID nesting depth: %d"), depth)
	}

	if a.IsObjectID {
		a.RID = second
		a.AIDs = make([]uint32, 0, depth)
		for i := uint32(0); i < depth; i++ {
			id, nn, derr := ReadVarUint32(buf, off)
			if derr != nil {
				return a, off, derr
			}
			off += nn
			a.AIDs = append(a.AIDs, id)
		}
		return a, off, nil
	}

	a.AreaRaw = second
	a.Area1 = uint16(second >> 16)
	a.Area2 = uint16(second & 0xFFFF)
	base, n, err := ReadVarUint32(buf, off)
	if err != nil {
		return a, off, err
	}
	off += n
	a.BaseArea = base
	for i := uint32(2); i <= depth; i++ {
		lid, nn, derr := ReadVarUint32(buf, off)
		if derr != nil {
			return a, off, derr
		}
		off += nn
		a.LIDs = append(a.LIDs, lid)
	}
	return a, off, nil
}

// Describe formats ItemAddress concisely for logs and UI.
func (a ItemAddress) Describe() string {
	if a.IsObjectID {
		return fmt.Sprintf("RID=%d AIDs=%v", a.RID, a.AIDs)
	}
	area := AreaFromWire(a.Area1, a.Area2)
	if a.Area1 == Area1DB {
		return fmt.Sprintf("DB%d.%v (CRC=0x%08X)", a.Area2, a.LIDs, a.CRC)
	}
	return fmt.Sprintf("%s.%v (CRC=0x%08X)", area, a.LIDs, a.CRC)
}

// MakeSymbolicAddress constructs a wire ItemAddress for a DB/I/Q/M/C/T tag.
func MakeSymbolicAddress(name, area string, dbNum int, lid uint32) ItemAddress {
	a := strings.ToUpper(strings.TrimSpace(area))
	addr := ItemAddress{
		CRC:  SymbolCRC32(name),
		LIDs: []uint32{lid},
	}
	if a == "DB" {
		if dbNum <= 0 {
			dbNum = 1
		}
		addr.Area1 = Area1DB
		addr.Area2 = uint16(dbNum)
		addr.AreaRaw = (uint32(Area1DB) << 16) | uint32(dbNum)
		addr.BaseArea = BaseAreaDB
	} else {
		addr.Area1 = Area1IQMCT
		addr.Area2 = AreaCodeIQMCT(a)
		addr.AreaRaw = uint32(addr.Area2)
		addr.BaseArea = BaseAreaIQMCT
	}
	return addr
}

// AreaCodeIQMCT maps I/Q/M/C/T to the wire area2 code.
func AreaCodeIQMCT(area string) uint16 {
	switch strings.ToUpper(strings.TrimSpace(area)) {
	case "I":
		return Area2I
	case "Q":
		return Area2Q
	case "M":
		return Area2M
	case "C":
		return Area2C
	case "T":
		return Area2T
	default:
		return Area2M
	}
}

// AreaFromWire maps wire (area1, area2) back to short area name.
func AreaFromWire(area1, area2 uint16) string {
	if area1 == Area1DB {
		return "DB"
	}
	switch area2 {
	case Area2I:
		return "I"
	case Area2Q:
		return "Q"
	case Area2M:
		return "M"
	case Area2C:
		return "C"
	case Area2T:
		return "T"
	default:
		return fmt.Sprintf("0x%04X", area2)
	}
}

// EncodeReturnValue appends a 64-bit VLQ ReturnValue containing int16 errorCode in low bits.
func EncodeReturnValue(dst []byte, errCode int16) []byte {
	return AppendVarUint64(dst, uint64(uint16(errCode)))
}

// DecodeReturnValue reads a 64-bit VLQ ReturnValue and extracts the int16 errorCode.
func DecodeReturnValue(buf []byte, off int) (int16, uint64, int, error) {
	u, n, err := ReadVarUint64(buf, off)
	if err != nil {
		return 0, 0, off, err
	}
	return int16(uint16(u & 0xFFFF)), u, off + n, nil
}

// NumberedValue is an (itemNumber, Value) pair used in GetMultiVariables/SetMultiVariables.
type NumberedValue struct {
	ItemNumber uint32
	Value      Value
}

// ItemError is an (itemNumber, errorCode) pair in ErrorValueList.
type ItemError struct {
	ItemNumber uint32
	ErrorCode  int16
}

// EncodeCreateObjectSessionReq builds a V1 CreateObject request (0x04CA) matching real HMI captures.
func EncodeCreateObjectSessionReq(seq uint16, clientName string) []byte {
	if clientName == "" {
		clientName = "ProtoSim_S7Plus_Client"
	}
	var b bytes.Buffer
	// Root ID 0x00000120 + Struct(0x0000011D) + 4 zero bytes
	_ = binary.Write(&b, binary.BigEndian, AIDSubSessionClass)
	b.Write([]byte{0x00, TypeStruct})
	_ = binary.Write(&b, binary.BigEndian, AIDServerSessionName)
	_ = binary.Write(&b, binary.BigEndian, uint32(0))

	// StartObject: ServerSession
	b.WriteByte(ElemStartObject)
	_ = binary.Write(&b, binary.BigEndian, uint32(0))
	out := AppendVarUint32(b.Bytes(), 0xD3) // Class placeholder matching capture style
	out = AppendVarUint32(out, 0x00)
	out = AppendVarUint32(out, 0x00)

	// Attribute: Subscription/Session name (AID 233)
	out = append(out, ElemAttribute)
	out = AppendVarUint32(out, AIDSubscriptionName)
	out = Value{DataType: TypeWString, StrVal: "ServerSession_" + clientName}.Encode(out)

	// Attribute: Client info (AID 289)
	out = append(out, ElemAttribute)
	out = AppendVarUint32(out, 289)
	out = Value{DataType: TypeWString, StrVal: "1:::6.32::"}.Encode(out)

	// Attribute: User (AID 296)
	out = append(out, ElemAttribute)
	out = AppendVarUint32(out, 296)
	out = Value{DataType: TypeWString, StrVal: "ProtoSim User"}.Encode(out)

	// Attribute: Mode (AID 299)
	out = append(out, ElemAttribute)
	out = AppendVarUint32(out, 299)
	out = Value{DataType: TypeUDInt, UintVal: 2}.Encode(out)

	// Child SubscriptionContainer object
	out = append(out, ElemStartObject)
	out = binary.BigEndian.AppendUint32(out, 0)
	out = AppendVarUint32(out, AIDSubContainerClass)
	out = AppendVarUint32(out, 0)
	out = AppendVarUint32(out, 0)
	out = append(out, ElemAttribute)
	out = AppendVarUint32(out, AIDSubscriptionName)
	out = Value{DataType: TypeWString, StrVal: "SubscriptionContainer"}.Encode(out)
	out = append(out, ElemTermObject, ElemTermObject)
	out = append(out, 0x00, 0x00, 0x00, 0x00)

	return BuildRequestFrame(PDUTypeConnect, FuncCreateObject, seq, 0x00000120, 0x36, out)
}

// EncodeCreateObjectSessionRes builds a V1 CreateObject response returning sessionID and subContainerID.
func EncodeCreateObjectSessionRes(seq uint16, sessionID, subContainerID uint32, cpuModel, orderCode, firmware string) []byte {
	var body []byte
	body = EncodeReturnValue(body, ErrOK)
	body = append(body, 0x02) // 2 Object IDs
	body = AppendVarUint32(body, sessionID)
	body = AppendVarUint32(body, subContainerID)

	// Session response object with server info
	body = append(body, ElemStartObject)
	body = binary.BigEndian.AppendUint32(body, AIDSubSessionClass)
	body = AppendVarUint32(body, 287) // 0x82 0x1F
	body = AppendVarUint32(body, 0x00)
	body = AppendVarUint32(body, 0x00)
	body = append(body, ElemAttribute)
	out := AppendVarUint32(body, AIDSubscriptionName)
	out = Value{DataType: TypeWString, StrVal: ""}.Encode(out)
	out = append(out, ElemAttribute)
	out = AppendVarUint32(out, 319) // server ident string (like "1;6ES7 511-1AK00-0AB0;V1.2")
	out = Value{DataType: TypeWString, StrVal: fmt.Sprintf("1;%s;%s", orderCode, firmware)}.Encode(out)
	out = append(out, ElemAttribute)
	out = AppendVarUint32(out, 320) // CPU model
	out = Value{DataType: TypeWString, StrVal: cpuModel}.Encode(out)
	out = append(out, ElemTermObject)
	out = append(out, 0x00, 0x00, 0x00, 0x00)
	return BuildResponseFrame(PDUTypeConnect, FuncCreateObject, seq, 0x36, out)
}

// DecodeCreateObjectRes parses Object IDs from a CreateObject response.
func DecodeCreateObjectRes(body []byte) (errCode int16, objectIDs []uint32, err error) {
	if len(body) < 2 {
		return 0, nil, errors.New(core.Tr("CreateObject 响应过短", "CreateObject response too short"))
	}
	errCode, _, off, err := DecodeReturnValue(body, 0)
	if err != nil {
		return 0, nil, err
	}
	if off >= len(body) {
		return errCode, nil, nil
	}
	count := int(body[off])
	off++
	if count > 32 {
		count = 32
	}
	for i := 0; i < count && off < len(body); i++ {
		id, n, derr := ReadVarUint32(body, off)
		if derr != nil {
			break
		}
		objectIDs = append(objectIDs, id)
		off += n
	}
	return errCode, objectIDs, nil
}

// EncodeCreateSubscriptionReq creates a subscription object (0x04CA, matching V13_1200_...pcapng #32 layout).
func EncodeCreateSubscriptionReq(pduType byte, seq uint16, sessionID uint32, subName string, rateMs uint32, addrs []ItemAddress) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint32(body, sessionID)
	body = append(body, 0x00, TypeStruct)
	body = binary.BigEndian.AppendUint32(body, 0x03AF)
	body = binary.BigEndian.AppendUint32(body, 0)
	body = append(body, ElemStartObject)
	body = binary.BigEndian.AppendUint32(body, RIDSubscriptionParent)
	body = AppendVarUint32(body, AIDSubscriptionClass)
	body = AppendVarUint32(body, 0)
	body = AppendVarUint32(body, 0)

	// Subscription name
	body = append(body, ElemAttribute)
	body = AppendVarUint32(body, AIDSubscriptionName)
	body = Value{DataType: TypeWString, StrVal: subName}.Encode(body)

	// Update rate (AID 1049)
	body = append(body, ElemAttribute)
	body = AppendVarUint32(body, AIDSubUpdateRateMs)
	body = Value{DataType: TypeUDInt, UintVal: uint64(rateMs)}.Encode(body)

	// Credit limit = -1 (unlimited) (AID 1053)
	body = append(body, ElemAttribute)
	body = AppendVarUint32(body, AIDSubCreditLimit)
	body = Value{DataType: TypeInt, IntVal: -1}.Encode(body)

	// Encoded address list blob (AID 1048) for reliable round-trip with server & readable fields.
	var addrBuf []byte
	addrBuf = AppendVarUint32(addrBuf, uint32(len(addrs)))
	for _, a := range addrs {
		addrBuf = a.Encode(addrBuf)
	}
	body = append(body, ElemAttribute)
	body = AppendVarUint32(body, AIDSubAddrSet)
	body = Value{DataType: TypeBlob, BytesVal: addrBuf}.Encode(body)

	body = append(body, ElemTermObject, 0x00, 0x00, 0x00, 0x00)
	return BuildRequestFrame(pduType, FuncCreateObject, seq, sessionID, 0x34, body)
}

// ParseCreateObjectReq inspects a CreateObject request to differentiate Session vs Subscription
// and extract optional subscription name, rate, and addresses.
type CreateObjectReqInfo struct {
	IsSubscription bool
	Name           string
	UpdateRateMs   uint32
	Addrs          []ItemAddress
	ObjectCount    int
}

func ParseCreateObjectReq(body []byte) CreateObjectReqInfo {
	var info CreateObjectReqInfo
	info.UpdateRateMs = 1000
	// Skip fixed CreateObject preamble: 4B root ID + 2B value hdr (flags, TypeStruct) + 4B struct ID + 4B reserved zeros.
	pos := 0
	if len(body) >= 14 {
		pos = 14
	}
	for pos < len(body) && body[pos] != ElemStartObject {
		pos++
	}
	for pos < len(body) {
		tag := body[pos]
		pos++
		switch tag {
		case ElemStartObject:
			info.ObjectCount++
			if pos+4 > len(body) {
				return info
			}
			relID := binary.BigEndian.Uint32(body[pos : pos+4])
			pos += 4
			classID, n, err := ReadVarUint32(body, pos)
			if err != nil {
				return info
			}
			pos += n
			if relID == RIDSubscriptionParent || classID == AIDSubscriptionClass {
				info.IsSubscription = true
			}
			// class flags
			if _, n, err = ReadVarUint32(body, pos); err != nil {
				return info
			}
			pos += n
			// attr ID
			aid, n, err := ReadVarUint32(body, pos)
			if err != nil {
				return info
			}
			pos += n
			if aid != 0 {
				if _, n, err = ReadVarUint32(body, pos); err != nil {
					return info
				}
				pos += n
			}
		case ElemAttribute:
			aid, n, err := ReadVarUint32(body, pos)
			if err != nil {
				return info
			}
			pos += n
			val, next, _, derr := DecodeValue(body, pos)
			if derr != nil {
				return info
			}
			pos = next
			switch aid {
			case AIDSubscriptionName:
				if info.Name == "" {
					info.Name = val.StrVal
				}
				if strings.HasPrefix(strings.ToLower(val.StrVal), "subscription_") {
					info.IsSubscription = true
				}
			case AIDSubUpdateRateMs:
				if val.UintVal > 0 {
					info.UpdateRateMs = uint32(val.UintVal)
				}
			case AIDSubAddrSet:
				if val.DataType == TypeBlob && len(val.BytesVal) > 0 {
					info.IsSubscription = true
					cnt, nn, err := ReadVarUint32(val.BytesVal, 0)
					if err == nil && cnt <= 256 {
						ap := nn
						for i := uint32(0); i < cnt && ap < len(val.BytesVal); i++ {
							addr, nextAP, aerr := DecodeItemAddress(val.BytesVal, ap)
							if aerr != nil {
								break
							}
							info.Addrs = append(info.Addrs, addr)
							ap = nextAP
						}
					}
				}
			}
		case ElemTermObject:
			// continue scanning siblings/trailer
		default:
			return info
		}
	}
	return info
}

// EncodeDeleteObjectReq builds a DeleteObject (0x04D4) request.
func EncodeDeleteObjectReq(pduType byte, seq uint16, sessionID, objID uint32) []byte {
	body := binary.BigEndian.AppendUint32(nil, objID)
	body = AppendObjectQualifier(body, RIDZero, 0, 0)
	return BuildRequestFrame(pduType, FuncDeleteObject, seq, sessionID, 0x34, body)
}

// EncodeDeleteObjectRes builds a DeleteObject (0x04D4) response.
func EncodeDeleteObjectRes(pduType byte, seq uint16, errCode int16, objID uint32) []byte {
	var body []byte
	body = EncodeReturnValue(body, errCode)
	body = binary.BigEndian.AppendUint32(body, objID)
	body = append(body, 0x00, 0x00, 0x00, 0x00)
	return BuildResponseFrame(pduType, FuncDeleteObject, seq, 0x34, body)
}

// EncodeGetMultiVarReq builds a GetMultiVariables (0x054C) request matching real pcaps.
func EncodeGetMultiVarReq(pduType byte, seq uint16, sessionID uint32, addrs []ItemAddress) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint32(body, 0x00000000) // 0 = symbolic / standard variable read
	body = AppendVarUint32(body, uint32(len(addrs)))
	var totalFields uint32
	for _, a := range addrs {
		totalFields += a.FieldCount()
	}
	body = AppendVarUint32(body, totalFields)
	for _, a := range addrs {
		body = a.Encode(body)
	}
	body = AppendObjectQualifier(body, RIDZero, 0, 0)
	return BuildRequestFrame(pduType, FuncGetMultiVariables, seq, sessionID, 0x34, body)
}

// DecodeGetMultiVarReq decodes a GetMultiVariables (0x054C) request.
func DecodeGetMultiVarReq(body []byte) (linkID uint32, addrs []ItemAddress, objAIDs []uint32, err error) {
	if len(body) < 6 {
		return 0, nil, nil, errors.New(core.Tr("GetMultiVariables 请求过短", "GetMultiVariables request too short"))
	}
	linkID = binary.BigEndian.Uint32(body[0:4])
	off := 4
	itemCount, n, err := ReadVarUint32(body, off)
	if err != nil {
		return 0, nil, nil, err
	}
	off += n
	fieldOrAddrCount, n, err := ReadVarUint32(body, off)
	if err != nil {
		return 0, nil, nil, err
	}
	off += n
	if itemCount > 512 {
		return 0, nil, nil, fmt.Errorf(core.Tr("请求变量数量过大: %d", "Too many requested items: %d"), itemCount)
	}
	if linkID == 0 {
		_ = fieldOrAddrCount
		for i := uint32(0); i < itemCount; i++ {
			a, next, derr := DecodeItemAddress(body, off)
			if derr != nil {
				return 0, nil, nil, derr
			}
			addrs = append(addrs, a)
			off = next
		}
	} else {
		for i := uint32(0); i < fieldOrAddrCount && off < len(body); i++ {
			id, nn, derr := ReadVarUint32(body, off)
			if derr != nil {
				return 0, nil, nil, derr
			}
			objAIDs = append(objAIDs, id)
			off += nn
		}
	}
	return linkID, addrs, objAIDs, nil
}

// EncodeGetMultiVarRes builds a GetMultiVariables (0x054C) response matching s7-1200-hmi.pcap #22.
func EncodeGetMultiVarRes(pduType byte, seq uint16, errCode int16, values []NumberedValue, itemErrs []ItemError) []byte {
	var body []byte
	body = EncodeReturnValue(body, errCode)
	for _, nv := range values {
		body = AppendVarUint32(body, nv.ItemNumber)
		body = nv.Value.Encode(body)
	}
	body = append(body, 0x00) // ValueList terminator
	for _, ie := range itemErrs {
		body = AppendVarUint32(body, ie.ItemNumber)
		body = EncodeReturnValue(body, ie.ErrorCode)
	}
	body = append(body, 0x00) // ErrorValueList terminator
	body = append(body, 0x00, 0x00, 0x00, 0x00)
	return BuildResponseFrame(pduType, FuncGetMultiVariables, seq, 0x34, body)
}

// DecodeGetMultiVarRes parses ReturnValue, ValueList, and ErrorValueList from a GetMultiVariables response.
func DecodeGetMultiVarRes(body []byte) (errCode int16, values []NumberedValue, itemErrs []ItemError, err error) {
	if len(body) < 1 {
		return 0, nil, nil, errors.New(core.Tr("GetMultiVariables 响应为空", "GetMultiVariables response is empty"))
	}
	errCode, _, off, err := DecodeReturnValue(body, 0)
	if err != nil {
		return 0, nil, nil, err
	}
	// ValueList
	for off < len(body) {
		num, n, derr := ReadVarUint32(body, off)
		if derr != nil {
			return errCode, values, itemErrs, derr
		}
		off += n
		if num == 0 {
			break
		}
		val, next, _, verr := DecodeValue(body, off)
		if verr != nil {
			return errCode, values, itemErrs, verr
		}
		values = append(values, NumberedValue{ItemNumber: num, Value: val})
		off = next
	}
	// ErrorValueList
	for off < len(body) {
		num, n, derr := ReadVarUint32(body, off)
		if derr != nil {
			break
		}
		off += n
		if num == 0 {
			break
		}
		ec, _, next, eerr := DecodeReturnValue(body, off)
		if eerr != nil {
			break
		}
		itemErrs = append(itemErrs, ItemError{ItemNumber: num, ErrorCode: ec})
		off = next
	}
	return errCode, values, itemErrs, nil
}

// EncodeSetMultiVarReq builds a SetMultiVariables (0x0542) request writing symbolic variables.
func EncodeSetMultiVarReq(pduType byte, seq uint16, sessionID uint32, addrs []ItemAddress, vals []Value) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint32(body, 0x00000000)
	body = AppendVarUint32(body, uint32(len(addrs)))
	var totalFields uint32
	for _, a := range addrs {
		totalFields += a.FieldCount()
	}
	body = AppendVarUint32(body, totalFields)
	for _, a := range addrs {
		body = a.Encode(body)
	}
	for i, v := range vals {
		body = AppendVarUint32(body, uint32(i+1))
		body = v.Encode(body)
	}
	body = AppendObjectQualifier(body, RIDZero, 0, 0)
	return BuildRequestFrame(pduType, FuncSetMultiVariables, seq, sessionID, 0x34, body)
}

// DecodeSetMultiVarReq decodes a SetMultiVariables (0x0542) request (both symbolic and object mode).
func DecodeSetMultiVarReq(body []byte) (objID uint32, addrs []ItemAddress, vals []NumberedValue, err error) {
	if len(body) < 6 {
		return 0, nil, nil, errors.New(core.Tr("SetMultiVariables 请求过短", "SetMultiVariables request too short"))
	}
	objID = binary.BigEndian.Uint32(body[0:4])
	off := 4
	itemCount, n, err := ReadVarUint32(body, off)
	if err != nil {
		return 0, nil, nil, err
	}
	off += n
	fieldOrAddrCount, n, err := ReadVarUint32(body, off)
	if err != nil {
		return 0, nil, nil, err
	}
	off += n
	if itemCount > 512 {
		return 0, nil, nil, fmt.Errorf(core.Tr("写入变量数量过大: %d", "Too many write items: %d"), itemCount)
	}
	if objID == 0 {
		_ = fieldOrAddrCount
		for i := uint32(0); i < itemCount; i++ {
			a, next, derr := DecodeItemAddress(body, off)
			if derr != nil {
				return 0, nil, nil, derr
			}
			addrs = append(addrs, a)
			off = next
		}
		for i := uint32(0); i < itemCount && off < len(body); i++ {
			num, nn, derr := ReadVarUint32(body, off)
			if derr != nil {
				return objID, addrs, vals, derr
			}
			off += nn
			if num == 0 {
				break
			}
			v, next, _, verr := DecodeValue(body, off)
			if verr != nil {
				return objID, addrs, vals, verr
			}
			vals = append(vals, NumberedValue{ItemNumber: num, Value: v})
			off = next
		}
	} else {
		for i := uint32(0); i < fieldOrAddrCount && off < len(body); i++ {
			aid, nn, derr := ReadVarUint32(body, off)
			if derr != nil {
				break
			}
			off += nn
			addrs = append(addrs, ItemAddress{IsObjectID: true, RID: objID, AIDs: []uint32{aid}})
		}
		for i := uint32(0); i < itemCount && off < len(body); i++ {
			num, nn, derr := ReadVarUint32(body, off)
			if derr != nil {
				break
			}
			off += nn
			if num == 0 {
				break
			}
			v, next, _, verr := DecodeValue(body, off)
			if verr != nil {
				break
			}
			vals = append(vals, NumberedValue{ItemNumber: num, Value: v})
			off = next
		}
	}
	return objID, addrs, vals, nil
}

// EncodeSetMultiVarRes builds a SetMultiVariables (0x0542) response.
func EncodeSetMultiVarRes(pduType byte, seq uint16, errCode int16, itemErrs []ItemError) []byte {
	var body []byte
	body = EncodeReturnValue(body, errCode)
	for _, ie := range itemErrs {
		body = AppendVarUint32(body, ie.ItemNumber)
		body = EncodeReturnValue(body, ie.ErrorCode)
	}
	body = append(body, 0x00, 0x00, 0x00, 0x00, 0x00)
	return BuildResponseFrame(pduType, FuncSetMultiVariables, seq, 0x34, body)
}

// DecodeSetMultiVarRes decodes a SetMultiVariables (0x0542) response.
func DecodeSetMultiVarRes(body []byte) (errCode int16, itemErrs []ItemError, err error) {
	if len(body) < 1 {
		return 0, nil, errors.New(core.Tr("SetMultiVariables 响应为空", "SetMultiVariables response is empty"))
	}
	errCode, _, off, err := DecodeReturnValue(body, 0)
	if err != nil {
		return 0, nil, err
	}
	for off < len(body) {
		num, n, derr := ReadVarUint32(body, off)
		if derr != nil {
			break
		}
		off += n
		if num == 0 {
			break
		}
		ec, _, next, eerr := DecodeReturnValue(body, off)
		if eerr != nil {
			break
		}
		itemErrs = append(itemErrs, ItemError{ItemNumber: num, ErrorCode: ec})
		off = next
	}
	return errCode, itemErrs, nil
}

// EncodeSetVariableReq builds a SetVariable (0x04F2) request targeting an Object ID.
func EncodeSetVariableReq(pduType byte, seq uint16, sessionID, objID, aid uint32, val Value) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint32(body, objID)
	body = AppendVarUint32(body, 1) // 1 item
	body = AppendVarUint32(body, aid)
	body = val.Encode(body)
	body = AppendObjectQualifier(body, RIDZero, 0, 0)
	body = append(body, 0x00) // SetVariable trailing 1 byte per packet-s7comm_plus.c
	return BuildRequestFrame(pduType, FuncSetVariable, seq, sessionID, 0x74, body)
}

// DecodeSetVariableReq decodes a SetVariable (0x04F2) request.
func DecodeSetVariableReq(body []byte) (objID uint32, items []NumberedValue, err error) {
	if len(body) < 5 {
		return 0, nil, errors.New(core.Tr("SetVariable 请求过短", "SetVariable request too short"))
	}
	objID = binary.BigEndian.Uint32(body[0:4])
	off := 4
	cnt, n, err := ReadVarUint32(body, off)
	if err != nil {
		return 0, nil, err
	}
	off += n
	if cnt > 64 {
		cnt = 64
	}
	for i := uint32(0); i < cnt && off < len(body); i++ {
		aid, nn, derr := ReadVarUint32(body, off)
		if derr != nil {
			break
		}
		off += nn
		if aid == 0 {
			break
		}
		v, next, _, verr := DecodeValue(body, off)
		if verr != nil {
			return objID, items, verr
		}
		items = append(items, NumberedValue{ItemNumber: aid, Value: v})
		off = next
	}
	return objID, items, nil
}

// EncodeSetVariableRes builds a SetVariable (0x04F2) response.
func EncodeSetVariableRes(pduType byte, seq uint16, errCode int16) []byte {
	var body []byte
	body = EncodeReturnValue(body, errCode)
	body = append(body, 0x00, 0x00, 0x00, 0x00)
	return BuildResponseFrame(pduType, FuncSetVariable, seq, 0x34, body)
}

// EncodeGetLinkReq builds a GetLink (0x0524) request.
func EncodeGetLinkReq(pduType byte, seq uint16, sessionID, rid uint32) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint32(body, 0x00000031)
	body = AppendVarUint32(body, rid)
	body = append(body, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	return BuildRequestFrame(pduType, FuncGetLink, seq, sessionID, 0x34, body)
}

// DecodeGetLinkReq parses a GetLink (0x0524) request.
func DecodeGetLinkReq(body []byte) (unk1, itemID uint32, err error) {
	if len(body) < 5 {
		return 0, 0, errors.New(core.Tr("GetLink 请求过短", "GetLink request too short"))
	}
	unk1 = binary.BigEndian.Uint32(body[0:4])
	id, _, err := ReadVarUint32(body, 4)
	if err != nil {
		return unk1, 0, err
	}
	return unk1, id, nil
}

// EncodeGetLinkRes builds a GetLink (0x0524) response with link IDs.
func EncodeGetLinkRes(pduType byte, seq uint16, errCode int16, linkIDs []uint32) []byte {
	var body []byte
	body = EncodeReturnValue(body, errCode)
	body = append(body, byte(len(linkIDs)))
	for _, id := range linkIDs {
		body = binary.BigEndian.AppendUint32(body, id)
	}
	body = append(body, 0x00, 0x00, 0x00, 0x00)
	return BuildResponseFrame(pduType, FuncGetLink, seq, 0x34, body)
}

// DecodeGetLinkRes parses a GetLink (0x0524) response.
func DecodeGetLinkRes(body []byte) (errCode int16, linkIDs []uint32, err error) {
	if len(body) < 2 {
		return 0, nil, errors.New(core.Tr("GetLink 响应过短", "GetLink response too short"))
	}
	errCode, _, off, err := DecodeReturnValue(body, 0)
	if err != nil {
		return 0, nil, err
	}
	if off >= len(body) {
		return errCode, nil, nil
	}
	cnt := int(body[off])
	off++
	for i := 0; i < cnt && off+4 <= len(body); i++ {
		linkIDs = append(linkIDs, binary.BigEndian.Uint32(body[off:off+4]))
		off += 4
	}
	return errCode, linkIDs, nil
}

// EncodeBeginSequenceReq builds a BeginSequence (0x0556) request.
func EncodeBeginSequenceReq(pduType byte, seq uint16, sessionID uint32) []byte {
	var body []byte
	body = append(body, 0x02, 0x00, 0x01, 0x00, 0x00)
	body = append(body, 0x00, 0x00, 0x00, 0x00)
	return BuildRequestFrame(pduType, FuncBeginSequence, seq, sessionID, 0x36, body)
}

// EncodeBeginSequenceRes builds a BeginSequence (0x0556) response returning sequence handle.
func EncodeBeginSequenceRes(pduType byte, seq uint16, errCode int16, seqHandle uint32) []byte {
	var body []byte
	body = EncodeReturnValue(body, errCode)
	body = binary.BigEndian.AppendUint16(body, 0x0012)
	body = binary.BigEndian.AppendUint32(body, seqHandle)
	body = append(body, 0x00, 0x00, 0x00, 0x00)
	return BuildResponseFrame(pduType, FuncBeginSequence, seq, 0x34, body)
}

// EncodeEndSequenceReq builds an EndSequence (0x0560) request.
func EncodeEndSequenceReq(pduType byte, seq uint16, sessionID uint32) []byte {
	body := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	return BuildRequestFrame(pduType, FuncEndSequence, seq, sessionID, 0x36, body)
}

// EncodeEndSequenceRes builds an EndSequence (0x0560) response.
func EncodeEndSequenceRes(pduType byte, seq uint16, errCode int16) []byte {
	var body []byte
	body = EncodeReturnValue(body, errCode)
	body = append(body, 0x00, 0x00, 0x00, 0x00)
	return BuildResponseFrame(pduType, FuncEndSequence, seq, 0x34, body)
}

// ExploredTag represents a decoded symbolic tag description from Explore (0x04BB).
type ExploredTag struct {
	Name         string `json:"name"`
	Area         string `json:"area"`
	DBNumber     int    `json:"dbNumber"`
	LID          uint32 `json:"lid"`
	CRC          uint32 `json:"crc"`
	DataType     string `json:"dataType"`
	DataTypeCode byte   `json:"dataTypeCode"`
	ReadOnly     bool   `json:"readOnly"`
	BlockName    string `json:"blockName,omitempty"`
}

// EncodeExploreReq builds an Explore (0x04BB) request for areaCode (e.g. 0x00000003 root, 0x92000001 DB1, 0x90030000 M).
func EncodeExploreReq(pduType byte, seq uint16, sessionID, areaCode uint32) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint32(body, areaCode)
	body = AppendVarUint32(body, 0x03) // unknown1
	body = append(body, 0x00, 0x01, 0x00, 0x00, 0x00)
	body = append(body, 0x00, 0x00, 0x00, 0x00)
	return BuildRequestFrame(pduType, FuncExplore, seq, sessionID, 0x36, body)
}

// DescribeExploreArea formats the 4-byte explore area code cleanly.
func DescribeExploreArea(area uint32) string {
	cls := byte(area >> 24)
	sub := byte((area >> 16) & 0xFF)
	sec := uint16(area & 0xFFFF)
	if cls == 0 {
		return "ASRoot (Objects)"
	}
	switch cls {
	case ExploreClassDB:
		return fmt.Sprintf("DB%d.%d", sec, sub)
	case ExploreClassIQMCT:
		switch sub {
		case 1:
			return "IArea (Inputs)"
		case 2:
			return "QArea (Outputs)"
		case 3:
			return "MArea (Merkers)"
		case 5:
			return "TArea (Timers)"
		case 6:
			return "CArea (Counters)"
		default:
			return fmt.Sprintf("IQMCT(0x%02X)", sub)
		}
	default:
		return fmt.Sprintf("Class(0x%02X) %d.%d", cls, sec, sub)
	}
}

// EncodeExploreRes encodes an OMS+ object tree containing areas & TagDescription nodes (0xA7/0xA8).
func EncodeExploreRes(pduType byte, seq uint16, errCode int16, areaCode uint32, tags []TagConfig) []byte {
	var body []byte
	body = EncodeReturnValue(body, errCode)
	body = binary.BigEndian.AppendUint32(body, 0x00000001)
	if errCode != ErrOK {
		body = append(body, 0x00, 0x00, 0x00, 0x00)
		return BuildResponseFrame(pduType, FuncExplore, seq, 0x34, body)
	}

	// Root object: ASRoot or specific DB/Area node.
	rootName := DescribeExploreArea(areaCode)
	body = append(body, ElemStartObject)
	body = binary.BigEndian.AppendUint32(body, 1)
	body = AppendVarUint32(body, areaCode)
	body = AppendVarUint32(body, 0)
	body = AppendVarUint32(body, 0)
	body = append(body, ElemAttribute)
	body = AppendVarUint32(body, AIDSubscriptionName)
	body = Value{DataType: TypeWString, StrVal: rootName}.Encode(body)

	// Group matching tags by block (DB1, DB2, I, Q, M, C, T)
	type grp struct {
		key      string
		area     string
		dbNum    int
		areaCode uint32
		items    []TagConfig
	}
	var groups []*grp
	gmap := map[string]*grp{}
	reqCls := byte(areaCode >> 24)
	reqSub := byte((areaCode >> 16) & 0xFF)
	reqSec := int(areaCode & 0xFFFF)

	for _, t := range tags {
		if reqCls == ExploreClassDB && (t.Area != "DB" || t.DBNumber != reqSec) {
			continue
		}
		if reqCls == ExploreClassIQMCT {
			wantArea := "M"
			switch reqSub {
			case 1:
				wantArea = "I"
			case 2:
				wantArea = "Q"
			case 3:
				wantArea = "M"
			case 5:
				wantArea = "T"
			case 6:
				wantArea = "C"
			}
			if t.Area != wantArea {
				continue
			}
		}
		key := t.Area
		gCode := uint32(ExploreClassIQMCT)<<24 | uint32(subForArea(t.Area))<<16
		if t.Area == "DB" {
			key = fmt.Sprintf("DB%d", t.DBNumber)
			gCode = (uint32(ExploreClassDB) << 24) | uint32(t.DBNumber)
		}
		g, ok := gmap[key]
		if !ok {
			g = &grp{key: key, area: t.Area, dbNum: t.DBNumber, areaCode: gCode}
			gmap[key] = g
			groups = append(groups, g)
		}
		g.items = append(g.items, t)
	}

	for gi, g := range groups {
		body = append(body, ElemStartObject)
		body = binary.BigEndian.AppendUint32(body, uint32(10+gi))
		body = AppendVarUint32(body, g.areaCode)
		body = AppendVarUint32(body, 0)
		body = AppendVarUint32(body, 0)
		body = append(body, ElemAttribute)
		body = AppendVarUint32(body, AIDSubscriptionName)
		body = Value{DataType: TypeWString, StrVal: g.key}.Encode(body)

		for _, tc := range g.items {
			dtCode := DataTypeCodeByName(tc.DataType)
			offType := OffsetInfoPlainStatic
			if dtCode == TypeBool {
				offType = OffsetInfoBool
			}
			attrFlags := TagAttrHMIVisible | TagAttrHMIAccessible | TagAttrNormalAccess | TagAttrAppReadable
			if tc.ReadOnly {
				attrFlags |= TagAttrHMIReadOnly
			} else {
				attrFlags |= TagAttrAppWritable
			}
			body = append(body, ElemStartTagDesc)
			body = append(body, offType)
			body = AppendVarUint32(body, uint32(len(tc.Name)))
			body = append(body, tc.Name...)
			body = append(body, 0x00)   // unknown2
			body = append(body, dtCode) // wire datatype
			body = AppendVarUint32(body, uint32(softDataTypeForWire(dtCode)))
			body = binary.BigEndian.AppendUint32(body, attrFlags)
			body = AppendVarUint32(body, tc.LID)
			body = AppendVarUint32(body, 0) // rel/strlen
			// OffsetInfo per packet-s7comm_plus.c:
			body = AppendVarUint32(body, 0) // accessability Public
			body = AppendVarUint32(body, 4) // section Static
			body = AppendVarUint32(body, 0) // OffsetType1
			body = AppendVarUint32(body, 0) // OffsetType2
			if offType == OffsetInfoBool {
				body = AppendVarUint32(body, 0) // BitOffsetType1
				body = AppendVarUint32(body, 0) // BitOffsetType2
			}
			body = append(body, ElemTermTagDesc)
		}
		body = append(body, ElemTermObject)
	}
	body = append(body, ElemTermObject, 0x00, 0x00, 0x00, 0x00)
	return BuildResponseFrame(pduType, FuncExplore, seq, 0x34, body)
}

func subForArea(area string) byte {
	switch strings.ToUpper(area) {
	case "I":
		return 1
	case "Q":
		return 2
	case "M":
		return 3
	case "T":
		return 5
	case "C":
		return 6
	default:
		return 3
	}
}

func softDataTypeForWire(dt byte) uint32 {
	switch dt {
	case TypeBool:
		return 1
	case TypeByte:
		return 2
	case TypeWord:
		return 4
	case TypeInt:
		return 5
	case TypeDWord:
		return 6
	case TypeDInt:
		return 7
	case TypeReal:
		return 8
	case TypeLReal:
		return 48
	case TypeULInt:
		return 49
	case TypeLInt:
		return 50
	case TypeLWord:
		return 51
	case TypeUSInt:
		return 52
	case TypeUInt:
		return 53
	case TypeUDInt:
		return 54
	case TypeSInt:
		return 55
	case TypeWString:
		return 62
	default:
		return 2
	}
}

// DecodeExploreRes parses the OMS+ object tree returned by Explore (0x04BB) into ExploredTag slices.
func DecodeExploreRes(body []byte) (errCode int16, tags []ExploredTag, objNames []string, err error) {
	if len(body) < 5 {
		return 0, nil, nil, errors.New(core.Tr("Explore 响应过短", "Explore response too short"))
	}
	errCode, _, off, err := DecodeReturnValue(body, 0)
	if err != nil {
		return 0, nil, nil, err
	}
	if off+4 > len(body) {
		return errCode, nil, nil, nil
	}
	off += 4 // root id_number
	if errCode != ErrOK {
		return errCode, nil, nil, nil
	}
	if off < len(body) && body[off] != ElemStartObject {
		// Optional S7-1500 VLQ ID before 0xA1
		_, n, derr := ReadVarUint32(body, off)
		if derr == nil {
			off += n
		}
	}
	var stack []uint32
	var curBlock string
	for off < len(body) {
		tag := body[off]
		off++
		switch tag {
		case ElemStartObject:
			if off+4 > len(body) {
				return errCode, tags, objNames, nil
			}
			off += 4 // relID
			classID, n, derr := ReadVarUint32(body, off)
			if derr != nil {
				return errCode, tags, objNames, nil
			}
			off += n
			stack = append(stack, classID)
			if _, n, derr = ReadVarUint32(body, off); derr != nil {
				return errCode, tags, objNames, nil
			}
			off += n
			aid, n, derr := ReadVarUint32(body, off)
			if derr != nil {
				return errCode, tags, objNames, nil
			}
			off += n
			if aid != 0 {
				if _, n, derr = ReadVarUint32(body, off); derr != nil {
					return errCode, tags, objNames, nil
				}
				off += n
			}
		case ElemTermObject:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case ElemAttribute:
			aid, n, derr := ReadVarUint32(body, off)
			if derr != nil {
				return errCode, tags, objNames, nil
			}
			off += n
			val, next, _, verr := DecodeValue(body, off)
			if verr != nil {
				return errCode, tags, objNames, nil
			}
			off = next
			if aid == AIDSubscriptionName && val.StrVal != "" {
				objNames = append(objNames, val.StrVal)
				curBlock = val.StrVal
			}
		case ElemStartTagDesc:
			et, next, derr := decodeTagDesc(body, off, stack, curBlock)
			if derr != nil {
				return errCode, tags, objNames, nil
			}
			tags = append(tags, et)
			off = next
		case ElemTermTagDesc:
			// consumed
		default:
			return errCode, tags, objNames, nil
		}
	}
	return errCode, tags, objNames, nil
}

func decodeTagDesc(buf []byte, off int, stack []uint32, curBlock string) (ExploredTag, int, error) {
	var et ExploredTag
	if off+2 > len(buf) {
		return et, off, errors.New("short tagdesc")
	}
	offType := buf[off]
	off++
	nameLen, n, err := ReadVarUint32(buf, off)
	if err != nil {
		return et, off, err
	}
	off += n
	if off+int(nameLen)+2 > len(buf) {
		return et, off, errors.New("short tag name")
	}
	et.Name = string(buf[off : off+int(nameLen)])
	et.CRC = SymbolCRC32(et.Name)
	et.BlockName = curBlock
	off += int(nameLen)
	off++ // unk2
	et.DataTypeCode = buf[off]
	et.DataType = DataTypeName(et.DataTypeCode)
	off++
	// softDataType
	_, n, err = ReadVarUint32(buf, off)
	if err != nil {
		return et, off, err
	}
	off += n
	if off+4 > len(buf) {
		return et, off, errors.New("short attr flags")
	}
	attrFlags := binary.BigEndian.Uint32(buf[off : off+4])
	et.ReadOnly = (attrFlags & TagAttrHMIReadOnly) != 0
	off += 4
	lid, n, err := ReadVarUint32(buf, off)
	if err != nil {
		return et, off, err
	}
	et.LID = lid
	off += n
	// relOrStrLen
	_, n, err = ReadVarUint32(buf, off)
	if err != nil {
		return et, off, err
	}
	off += n
	// Skip OffsetInfo until ElemTermTagDesc (0xA8) based on offType
	skipCount := 4
	switch offType {
	case OffsetInfoLibElement:
		skipCount = 2
	case OffsetInfoBool:
		skipCount = 6
	case OffsetInfoPlainStatic:
		skipCount = 4
	default:
		for off < len(buf) && buf[off] != ElemTermTagDesc {
			_, nn, derr := ReadVarUint32(buf, off)
			if derr != nil {
				return et, off, derr
			}
			off += nn
		}
		skipCount = 0
	}
	for i := 0; i < skipCount && off < len(buf); i++ {
		_, nn, derr := ReadVarUint32(buf, off)
		if derr != nil {
			return et, off, derr
		}
		off += nn
	}
	if off < len(buf) && buf[off] == ElemTermTagDesc {
		off++
	}
	// Resolve area & dbNumber from enclosing object classID
	if len(stack) > 0 {
		cls := stack[len(stack)-1]
		top := byte(cls >> 24)
		sub := byte((cls >> 16) & 0xFF)
		sec := int(cls & 0xFFFF)
		if top == ExploreClassDB {
			et.Area = "DB"
			et.DBNumber = sec
		} else if top == ExploreClassIQMCT {
			switch sub {
			case 1:
				et.Area = "I"
			case 2:
				et.Area = "Q"
			case 3:
				et.Area = "M"
			case 5:
				et.Area = "T"
			case 6:
				et.Area = "C"
			default:
				et.Area = "M"
			}
		}
	}
	if et.Area == "" {
		// Fallback from tag name prefix (e.g. "DB1.Temp")
		if strings.HasPrefix(strings.ToUpper(et.Name), "DB") {
			et.Area = "DB"
			et.DBNumber = 1
		} else {
			et.Area = "M"
		}
	}
	return et, off, nil
}

// NotificationItem is one entry inside an Opcode 0x33 Notification frame.
type NotificationItem struct {
	ReturnCode byte   `json:"returnCode"`
	ItemRef    uint32 `json:"itemRef"`
	Value      Value  `json:"-"`
	ValueStr   string `json:"value"`
	DataType   string `json:"dataType"`
	IsError    bool   `json:"isError"`
}

// NotificationMsg is a decoded Opcode 0x33 Notification frame.
type NotificationMsg struct {
	SubscrObjID uint32             `json:"subscrObjId"`
	CreditTick  byte               `json:"creditTick"`
	SeqNum      uint32             `json:"seqNum"`
	Items       []NotificationItem `json:"items"`
}

// EncodeNotificationFrame builds a real S7commPlus V2 Notification frame (Opcode 0x33)
// matching V13_1200_...pcapng #35 byte-for-byte.
func EncodeNotificationFrame(pduType byte, subscrObjID uint32, creditTick byte, nSeq uint32, items []NotificationItem) []byte {
	var data []byte
	data = append(data, OpcodeNotification)
	data = binary.BigEndian.AppendUint32(data, subscrObjID)
	data = append(data, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00) // unk2=0x0400, unk3=0, unk4=0
	data = append(data, creditTick)
	if subscrObjID > 0x70000000 {
		data = AppendVarUint32(data, nSeq)
	} else {
		data = append(data, byte(nSeq))
	}
	for _, it := range items {
		rc := it.ReturnCode
		if rc == 0 {
			if it.IsError {
				rc = NotifRetAccessError
			} else {
				rc = NotifRetOK
			}
		}
		data = append(data, rc)
		data = binary.BigEndian.AppendUint32(data, it.ItemRef)
		if rc == NotifRetOK {
			data = it.Value.Encode(data)
		}
	}
	data = append(data, 0x00) // ValueList terminator
	if subscrObjID > 0x70000000 {
		data = append(data, 0x00, 0x00, 0x00)
	}
	data = append(data, 0x00, 0x00, 0x00, 0x00) // V2 plaintext trailer zeros
	return BuildFrame(pduType, data)
}

// DecodeNotificationBody decodes the body of an Opcode 0x33 frame (bytes after Opcode 0x33).
func DecodeNotificationBody(body []byte) (NotificationMsg, error) {
	var msg NotificationMsg
	if len(body) < 8 {
		return msg, errors.New(core.Tr("Notification 载荷过短", "Notification payload too short"))
	}
	msg.SubscrObjID = binary.BigEndian.Uint32(body[0:4])
	unk2 := binary.BigEndian.Uint16(body[4:6])
	off := 8
	if unk2 != 0x0400 {
		return msg, nil
	}
	if off+4 > len(body) {
		return msg, errors.New(core.Tr("Notification 序列头不完整", "Truncated Notification sequence header"))
	}
	off += 2 // unk4
	msg.CreditTick = body[off]
	off++
	if msg.SubscrObjID > 0x70000000 {
		v, n, err := ReadVarUint32(body, off)
		if err != nil {
			return msg, err
		}
		msg.SeqNum = v
		off += n
	} else {
		msg.SeqNum = uint32(body[off])
		off++
	}
	if off < len(body) && body[off] != 0x00 && body[off] < 0x10 {
		off++ // optional unknown5 per packet-s7comm_plus.c
	}
	for off < len(body) {
		ret := body[off]
		off++
		if ret == 0x00 {
			break
		}
		var item NotificationItem
		item.ReturnCode = ret
		switch ret {
		case NotifRetOK:
			if off+4 > len(body) {
				return msg, errors.New(core.Tr("Notification itemRef 越界", "Notification itemRef out of bounds"))
			}
			item.ItemRef = binary.BigEndian.Uint32(body[off : off+4])
			off += 4
			val, next, _, verr := DecodeValue(body, off)
			if verr != nil {
				return msg, verr
			}
			item.Value = val
			item.ValueStr = val.String()
			item.DataType = DataTypeName(val.DataType)
			off = next
		case NotifRetOK1500:
			id, n, derr := ReadVarUint32(body, off)
			if derr != nil {
				return msg, derr
			}
			item.ItemRef = id
			off += n
			val, next, _, verr := DecodeValue(body, off)
			if verr != nil {
				return msg, verr
			}
			item.Value = val
			item.ValueStr = val.String()
			item.DataType = DataTypeName(val.DataType)
			off = next
		case NotifRetWatchTable:
			if off+4 > len(body) {
				return msg, nil
			}
			item.ItemRef = binary.BigEndian.Uint32(body[off : off+4])
			item.ValueStr = fmt.Sprintf("0x%08X", item.ItemRef)
			off += 4
		case NotifRetAccessError:
			if off+4 > len(body) {
				return msg, nil
			}
			item.ItemRef = binary.BigEndian.Uint32(body[off : off+4])
			item.IsError = true
			item.ValueStr = "ACCESS_ERROR (0x13)"
			off += 4
		default:
			return msg, nil
		}
		msg.Items = append(msg.Items, item)
	}
	return msg, nil
}
