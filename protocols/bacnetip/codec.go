package bacnetip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"protosim/core"
)

const (
	DefaultPort = 47808 // 0xBAC0
	BVLCTypeIP  = 0x81
	NPDUVersion = 0x01
)

// BVLC function codes (ASHRAE 135 Annex J).
const (
	BVLCResult                      byte = 0x00
	BVLCWriteBroadcastDistTable     byte = 0x01
	BVLCReadBroadcastDistTable      byte = 0x02
	BVLCReadBroadcastDistTableAck   byte = 0x03
	BVLCForwardedNPDU               byte = 0x04
	BVLCRegisterForeignDevice       byte = 0x05
	BVLCReadForeignDeviceTable      byte = 0x06
	BVLCReadForeignDeviceTableAck   byte = 0x07
	BVLCDeleteForeignDeviceTableEnt byte = 0x08
	BVLCDistributeBroadcastToNet    byte = 0x09
	BVLCOriginalUnicastNPDU         byte = 0x0A
	BVLCOriginalBroadcastNPDU       byte = 0x0B
)

// BVLC result codes.
const (
	BVLCResultSuccess                 uint16 = 0x0000
	BVLCResultWriteBDTNAK             uint16 = 0x0010
	BVLCResultReadBDTNAK              uint16 = 0x0020
	BVLCResultRegisterForeignDevNAK   uint16 = 0x0030
	BVLCResultReadFDTNAK              uint16 = 0x0040
	BVLCResultDeleteFDTNAK            uint16 = 0x0050
	BVLCResultDistributeBroadcastNAK  uint16 = 0x0060
)

// APDU PDU types (high nibble).
const (
	PDUConfirmedRequest   byte = 0x00
	PDUUnconfirmedRequest byte = 0x10
	PDUSimpleACK          byte = 0x20
	PDUComplexACK         byte = 0x30
	PDUSegmentACK         byte = 0x40
	PDUError              byte = 0x50
	PDUReject             byte = 0x60
	PDUAbort              byte = 0x70
)

// Confirmed Service Choices.
const (
	SvcConfirmedCOVNotification  byte = 1
	SvcSubscribeCOV              byte = 5
	SvcAtomicReadFile            byte = 6
	SvcAtomicWriteFile           byte = 7
	SvcCreateObject              byte = 10
	SvcDeleteObject              byte = 11
	SvcReadProperty              byte = 12
	SvcReadPropertyMultiple      byte = 14
	SvcWriteProperty             byte = 15
	SvcWritePropertyMultiple     byte = 16
	SvcDeviceCommControl         byte = 17
	SvcReinitializeDevice        byte = 20
)

// Unconfirmed Service Choices.
const (
	USvcIAm                         byte = 0
	USvcIHave                       byte = 1
	USvcUnconfirmedCOVNotification  byte = 2
	USvcTimeSynchronization         byte = 6
	USvcWhoHas                      byte = 7
	USvcWhoIs                       byte = 8
	USvcUTCTimeSynchronization      byte = 9
)

// Application Tags (ASHRAE 135 Clause 20.2.1.4).
const (
	TagNull            byte = 0
	TagBoolean         byte = 1
	TagUnsigned        byte = 2
	TagSigned          byte = 3
	TagReal            byte = 4
	TagDouble          byte = 5
	TagOctetString     byte = 6
	TagCharacterString byte = 7
	TagBitString       byte = 8
	TagEnumerated      byte = 9
	TagDate            byte = 10
	TagTime            byte = 11
	TagObjectID        byte = 12
)

// Common Object Types.
const (
	ObjAnalogInput     uint16 = 0
	ObjAnalogOutput    uint16 = 1
	ObjAnalogValue     uint16 = 2
	ObjBinaryInput     uint16 = 3
	ObjBinaryOutput    uint16 = 4
	ObjBinaryValue     uint16 = 5
	ObjDevice          uint16 = 8
	ObjFile            uint16 = 10
	ObjMultiStateInput uint16 = 13
	ObjMultiStateOut   uint16 = 14
	ObjMultiStateValue uint16 = 19
)

// Common Property IDs.
const (
	PropAppSoftwareVersion uint32 = 12
	PropCOVIncrement       uint32 = 22
	PropDescription        uint32 = 28
	PropFileAccessMethod   uint32 = 41
	PropFileSize           uint32 = 42
	PropFileType           uint32 = 43
	PropFirmwareRevision   uint32 = 44
	PropMaxAPDULength      uint32 = 62
	PropModelName          uint32 = 70
	PropObjectIdentifier   uint32 = 75
	PropObjectList         uint32 = 76
	PropObjectName         uint32 = 77
	PropObjectType         uint32 = 79
	PropOutOfService       uint32 = 81
	PropPresentValue       uint32 = 85
	PropPriorityArray      uint32 = 87
	PropProtocolRevision   uint32 = 139
	PropProtocolVersion    uint32 = 98
	PropRelinquishDefault  uint32 = 104
	PropSegmentation       uint32 = 107
	PropStatusFlags        uint32 = 111
	PropSystemStatus       uint32 = 112
	PropUnits              uint32 = 117
	PropVendorIdentifier   uint32 = 120
	PropVendorName         uint32 = 121
	PropNumberOfStates     uint32 = 74
	PropDatabaseRevision   uint32 = 155
)

// Error classes & codes.
const (
	ErrClassDevice   uint32 = 0
	ErrClassObject   uint32 = 1
	ErrClassProperty uint32 = 2
	ErrClassResource uint32 = 3
	ErrClassSecurity uint32 = 4
	ErrClassServices uint32 = 5

	ErrCodeOther              uint32 = 0
	ErrCodeUnknownObject      uint32 = 31
	ErrCodeUnknownProperty    uint32 = 32
	ErrCodeUnsupportedObject  uint32 = 36
	ErrCodeValueOutOfRange    uint32 = 37
	ErrCodeWriteAccessDenied  uint32 = 40
	ErrCodeInvalidDataType    uint32 = 9
	ErrCodeInvalidArrayIndex  uint32 = 42
	ErrCodeObjectExists       uint32 = 24
	ErrCodePasswordFailure    uint32 = 26
	ErrCodeReadAccessDenied   uint32 = 27
	ErrCodeServiceDenied      uint32 = 29
	ErrCodeInvalidFileAccess  uint32 = 41
	ErrCodeInvalidFileStart   uint32 = 11
	ErrCodeOptionalFuncNotSup uint32 = 45
	ErrCodeCOVSubFailed       uint32 = 43
	ErrCodeMissingReqParam    uint32 = 16
	ErrCodeCommDisabled       uint32 = 83
)

// ObjectID packs 10-bit type and 22-bit instance.
type ObjectID struct {
	Type     uint16 `json:"type"`
	Instance uint32 `json:"instance"`
}

func (o ObjectID) Uint32() uint32 {
	return (uint32(o.Type&0x3FF) << 22) | (o.Instance & 0x3FFFFF)
}

func DecodeObjectID(v uint32) ObjectID {
	return ObjectID{Type: uint16((v >> 22) & 0x3FF), Instance: v & 0x3FFFFF}
}

func (o ObjectID) String() string {
	return fmt.Sprintf("%s:%d", ObjectTypeName(o.Type), o.Instance)
}

func ObjectTypeName(t uint16) string {
	switch t {
	case ObjAnalogInput:
		return "analog-input"
	case ObjAnalogOutput:
		return "analog-output"
	case ObjAnalogValue:
		return "analog-value"
	case ObjBinaryInput:
		return "binary-input"
	case ObjBinaryOutput:
		return "binary-output"
	case ObjBinaryValue:
		return "binary-value"
	case ObjDevice:
		return "device"
	case ObjFile:
		return "file"
	case ObjMultiStateInput:
		return "multi-state-input"
	case ObjMultiStateOut:
		return "multi-state-output"
	case ObjMultiStateValue:
		return "multi-state-value"
	default:
		return fmt.Sprintf("type-%d", t)
	}
}

func ParseObjectType(s string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ai", "analog-input", "analog_input", "0":
		return ObjAnalogInput, nil
	case "ao", "analog-output", "analog_output", "1":
		return ObjAnalogOutput, nil
	case "av", "analog-value", "analog_value", "2":
		return ObjAnalogValue, nil
	case "bi", "binary-input", "binary_input", "3":
		return ObjBinaryInput, nil
	case "bo", "binary-output", "binary_output", "4":
		return ObjBinaryOutput, nil
	case "bv", "binary-value", "binary_value", "5":
		return ObjBinaryValue, nil
	case "device", "dev", "8":
		return ObjDevice, nil
	case "file", "10":
		return ObjFile, nil
	case "msi", "multi-state-input", "13":
		return ObjMultiStateInput, nil
	case "mso", "multi-state-output", "14":
		return ObjMultiStateOut, nil
	case "msv", "multi-state-value", "multi_state_value", "19":
		return ObjMultiStateValue, nil
	default:
		return 0, fmt.Errorf(core.Tr("未知对象类型: %s", "Unknown object type: %s"), s)
	}
}

func PropertyName(id uint32) string {
	switch id {
	case PropAppSoftwareVersion:
		return "application-software-version"
	case PropCOVIncrement:
		return "cov-increment"
	case PropDescription:
		return "description"
	case PropFileAccessMethod:
		return "file-access-method"
	case PropFileSize:
		return "file-size"
	case PropFileType:
		return "file-type"
	case PropFirmwareRevision:
		return "firmware-revision"
	case PropMaxAPDULength:
		return "max-apdu-length-accepted"
	case PropModelName:
		return "model-name"
	case PropObjectIdentifier:
		return "object-identifier"
	case PropObjectList:
		return "object-list"
	case PropObjectName:
		return "object-name"
	case PropObjectType:
		return "object-type"
	case PropOutOfService:
		return "out-of-service"
	case PropPresentValue:
		return "present-value"
	case PropPriorityArray:
		return "priority-array"
	case PropProtocolRevision:
		return "protocol-revision"
	case PropProtocolVersion:
		return "protocol-version"
	case PropRelinquishDefault:
		return "relinquish-default"
	case PropSegmentation:
		return "segmentation-supported"
	case PropStatusFlags:
		return "status-flags"
	case PropSystemStatus:
		return "system-status"
	case PropUnits:
		return "units"
	case PropVendorIdentifier:
		return "vendor-identifier"
	case PropVendorName:
		return "vendor-name"
	case PropNumberOfStates:
		return "number-of-states"
	case PropDatabaseRevision:
		return "database-revision"
	default:
		return fmt.Sprintf("prop-%d", id)
	}
}

func ServiceName(confirmed bool, choice byte) string {
	if confirmed {
		switch choice {
		case SvcConfirmedCOVNotification:
			return "ConfirmedCOVNotification"
		case SvcSubscribeCOV:
			return "SubscribeCOV"
		case SvcAtomicReadFile:
			return "AtomicReadFile"
		case SvcAtomicWriteFile:
			return "AtomicWriteFile"
		case SvcCreateObject:
			return "CreateObject"
		case SvcDeleteObject:
			return "DeleteObject"
		case SvcReadProperty:
			return "ReadProperty"
		case SvcReadPropertyMultiple:
			return "ReadPropertyMultiple"
		case SvcWriteProperty:
			return "WriteProperty"
		case SvcWritePropertyMultiple:
			return "WritePropertyMultiple"
		case SvcDeviceCommControl:
			return "DeviceCommunicationControl"
		case SvcReinitializeDevice:
			return "ReinitializeDevice"
		default:
			return fmt.Sprintf("Confirmed-%d", choice)
		}
	}
	switch choice {
	case USvcIAm:
		return "I-Am"
	case USvcIHave:
		return "I-Have"
	case USvcUnconfirmedCOVNotification:
		return "UnconfirmedCOVNotification"
	case USvcTimeSynchronization:
		return "TimeSynchronization"
	case USvcWhoHas:
		return "Who-Has"
	case USvcWhoIs:
		return "Who-Is"
	case USvcUTCTimeSynchronization:
		return "UTCTimeSynchronization"
	default:
		return fmt.Sprintf("Unconfirmed-%d", choice)
	}
}

func BVLCFuncName(fn byte) string {
	switch fn {
	case BVLCResult:
		return "BVLC-Result"
	case BVLCWriteBroadcastDistTable:
		return "Write-BDT"
	case BVLCReadBroadcastDistTable:
		return "Read-BDT"
	case BVLCReadBroadcastDistTableAck:
		return "Read-BDT-Ack"
	case BVLCForwardedNPDU:
		return "Forwarded-NPDU"
	case BVLCRegisterForeignDevice:
		return "Register-Foreign-Device"
	case BVLCReadForeignDeviceTable:
		return "Read-FDT"
	case BVLCReadForeignDeviceTableAck:
		return "Read-FDT-Ack"
	case BVLCDeleteForeignDeviceTableEnt:
		return "Delete-FDT-Entry"
	case BVLCDistributeBroadcastToNet:
		return "Distribute-Broadcast-To-Network"
	case BVLCOriginalUnicastNPDU:
		return "Original-Unicast-NPDU"
	case BVLCOriginalBroadcastNPDU:
		return "Original-Broadcast-NPDU"
	default:
		return fmt.Sprintf("BVLC-0x%02X", fn)
	}
}

// BVLCFrame represents a decoded Annex J frame.
type BVLCFrame struct {
	Function byte
	OrigIP   net.IP
	OrigPort uint16
	Payload  []byte // NPDU for NPDU-carrying frames, else BVLC payload
}

func EncodeBVLC(fn byte, payload []byte) []byte {
	total := 4 + len(payload)
	out := make([]byte, total)
	out[0] = BVLCTypeIP
	out[1] = fn
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	copy(out[4:], payload)
	return out
}

func EncodeForwardedNPDU(ip net.IP, port uint16, npdu []byte) []byte {
	p := make([]byte, 6+len(npdu))
	ip4 := ip.To4()
	if ip4 == nil {
		ip4 = net.IPv4zero.To4()
	}
	copy(p[0:4], ip4)
	binary.BigEndian.PutUint16(p[4:6], port)
	copy(p[6:], npdu)
	return EncodeBVLC(BVLCForwardedNPDU, p)
}

func DecodeBVLC(raw []byte) (BVLCFrame, error) {
	if len(raw) < 4 {
		return BVLCFrame{}, errors.New(core.Tr("BVLC 报文过短", "BVLC packet too short"))
	}
	if raw[0] != BVLCTypeIP {
		return BVLCFrame{}, fmt.Errorf(core.Tr("无效 BVLC Type: 0x%02X", "Invalid BVLC Type: 0x%02X"), raw[0])
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < 4 || length > len(raw) {
		return BVLCFrame{}, fmt.Errorf(core.Tr("BVLC 长度异常: %d (实际 %d)", "Invalid BVLC length: %d (actual %d)"), length, len(raw))
	}
	f := BVLCFrame{Function: raw[1]}
	body := raw[4:length]
	if f.Function == BVLCForwardedNPDU {
		if len(body) < 6 {
			return BVLCFrame{}, errors.New(core.Tr("Forwarded-NPDU 缺少源地址", "Forwarded-NPDU missing source address"))
		}
		f.OrigIP = net.IPv4(body[0], body[1], body[2], body[3])
		f.OrigPort = binary.BigEndian.Uint16(body[4:6])
		f.Payload = append([]byte(nil), body[6:]...)
	} else {
		f.Payload = append([]byte(nil), body...)
	}
	return f, nil
}

// NPDU header representation.
type NPDU struct {
	ExpectingReply bool
	Priority       byte
	HasDest        bool
	DNET           uint16
	DADR           []byte
	HopCount       byte
	HasSrc         bool
	SNET           uint16
	SADR           []byte
	IsNetworkMsg   bool
	NetMsgType     byte
	VendorID       uint16
	APDU           []byte
}

func EncodeNPDU(expectingReply bool, apdu []byte) []byte {
	ctrl := byte(0)
	if expectingReply {
		ctrl |= 0x04
	}
	out := make([]byte, 2+len(apdu))
	out[0] = NPDUVersion
	out[1] = ctrl
	copy(out[2:], apdu)
	return out
}

func EncodeNPDUFull(n NPDU) []byte {
	ctrl := n.Priority & 0x03
	if n.ExpectingReply {
		ctrl |= 0x04
	}
	if n.HasSrc {
		ctrl |= 0x08
	}
	if n.HasDest {
		ctrl |= 0x20
	}
	if n.IsNetworkMsg {
		ctrl |= 0x80
	}
	out := []byte{NPDUVersion, ctrl}
	if n.HasDest {
		var tmp [2]byte
		binary.BigEndian.PutUint16(tmp[:], n.DNET)
		out = append(out, tmp[:]...)
		out = append(out, byte(len(n.DADR)))
		out = append(out, n.DADR...)
	}
	if n.HasSrc {
		var tmp [2]byte
		binary.BigEndian.PutUint16(tmp[:], n.SNET)
		out = append(out, tmp[:]...)
		out = append(out, byte(len(n.SADR)))
		out = append(out, n.SADR...)
	}
	if n.HasDest {
		hop := n.HopCount
		if hop == 0 {
			hop = 0xFF
		}
		out = append(out, hop)
	}
	if n.IsNetworkMsg {
		out = append(out, n.NetMsgType)
		if n.NetMsgType >= 0x80 {
			var tmp [2]byte
			binary.BigEndian.PutUint16(tmp[:], n.VendorID)
			out = append(out, tmp[:]...)
		}
	}
	out = append(out, n.APDU...)
	return out
}

func DecodeNPDU(raw []byte) (NPDU, error) {
	if len(raw) < 2 {
		return NPDU{}, errors.New(core.Tr("NPDU 过短", "NPDU too short"))
	}
	if raw[0] != NPDUVersion {
		return NPDU{}, fmt.Errorf(core.Tr("不支持的 NPDU 版本: 0x%02X", "Unsupported NPDU version: 0x%02X"), raw[0])
	}
	ctrl := raw[1]
	n := NPDU{
		IsNetworkMsg:   ctrl&0x80 != 0,
		HasDest:        ctrl&0x20 != 0,
		HasSrc:         ctrl&0x08 != 0,
		ExpectingReply: ctrl&0x04 != 0,
		Priority:       ctrl & 0x03,
	}
	pos := 2
	if n.HasDest {
		if pos+3 > len(raw) {
			return NPDU{}, errors.New(core.Tr("NPDU DNET 截断", "NPDU DNET truncated"))
		}
		n.DNET = binary.BigEndian.Uint16(raw[pos : pos+2])
		dlen := int(raw[pos+2])
		pos += 3
		if pos+dlen > len(raw) {
			return NPDU{}, errors.New(core.Tr("NPDU DADR 截断", "NPDU DADR truncated"))
		}
		n.DADR = append([]byte(nil), raw[pos:pos+dlen]...)
		pos += dlen
	}
	if n.HasSrc {
		if pos+3 > len(raw) {
			return NPDU{}, errors.New(core.Tr("NPDU SNET 截断", "NPDU SNET truncated"))
		}
		n.SNET = binary.BigEndian.Uint16(raw[pos : pos+2])
		slen := int(raw[pos+2])
		pos += 3
		if pos+slen > len(raw) {
			return NPDU{}, errors.New(core.Tr("NPDU SADR 截断", "NPDU SADR truncated"))
		}
		n.SADR = append([]byte(nil), raw[pos:pos+slen]...)
		pos += slen
	}
	if n.HasDest {
		if pos+1 > len(raw) {
			return NPDU{}, errors.New(core.Tr("NPDU HopCount 截断", "NPDU HopCount truncated"))
		}
		n.HopCount = raw[pos]
		pos++
	}
	if n.IsNetworkMsg {
		if pos+1 > len(raw) {
			return NPDU{}, errors.New(core.Tr("NPDU NetMsgType 截断", "NPDU NetMsgType truncated"))
		}
		n.NetMsgType = raw[pos]
		pos++
		if n.NetMsgType >= 0x80 {
			if pos+2 > len(raw) {
				return NPDU{}, errors.New(core.Tr("NPDU VendorID 截断", "NPDU VendorID truncated"))
			}
			n.VendorID = binary.BigEndian.Uint16(raw[pos : pos+2])
			pos += 2
		}
	}
	n.APDU = append([]byte(nil), raw[pos:]...)
	return n, nil
}

// --- Clause 20.2.1 Tag Encoding / Decoding ---

// Tag represents one decoded BACnet tag header.
type Tag struct {
	Number    byte
	Context   bool
	Opening   bool
	Closing   bool
	Length    uint32 // value length (for Bool app tag, 0/1 is value)
	BoolVal   bool
	HeaderLen int
}

func appendTagHeader(dst []byte, num byte, context bool, lvt uint32) []byte {
	var first byte
	if num >= 15 {
		first |= 0xF0
	} else {
		first |= num << 4
	}
	if context {
		first |= 0x08
	}
	switch {
	case lvt < 5:
		first |= byte(lvt)
		dst = append(dst, first)
		if num >= 15 {
			dst = append(dst, num)
		}
	case lvt < 254:
		first |= 0x05
		dst = append(dst, first)
		if num >= 15 {
			dst = append(dst, num)
		}
		dst = append(dst, byte(lvt))
	case lvt < 65536:
		first |= 0x05
		dst = append(dst, first)
		if num >= 15 {
			dst = append(dst, num)
		}
		dst = append(dst, 254, byte(lvt>>8), byte(lvt))
	default:
		first |= 0x05
		dst = append(dst, first)
		if num >= 15 {
			dst = append(dst, num)
		}
		dst = append(dst, 255, byte(lvt>>24), byte(lvt>>16), byte(lvt>>8), byte(lvt))
	}
	return dst
}

func AppendOpeningTag(dst []byte, ctxNum byte) []byte {
	if ctxNum >= 15 {
		return append(dst, 0xFE, ctxNum)
	}
	return append(dst, (ctxNum<<4)|0x0E)
}

func AppendClosingTag(dst []byte, ctxNum byte) []byte {
	if ctxNum >= 15 {
		return append(dst, 0xFF, ctxNum)
	}
	return append(dst, (ctxNum<<4)|0x0F)
}

func DecodeTag(b []byte) (Tag, error) {
	if len(b) < 1 {
		return Tag{}, errors.New(core.Tr("标签越界", "Tag out of bounds"))
	}
	first := b[0]
	pos := 1
	num := first >> 4
	ctx := first&0x08 != 0
	lvt := first & 0x07
	if num == 0x0F {
		if pos >= len(b) {
			return Tag{}, errors.New(core.Tr("扩展标签号截断", "Extended tag number truncated"))
		}
		num = b[pos]
		pos++
	}
	t := Tag{Number: num, Context: ctx}
	if ctx && lvt == 6 {
		t.Opening = true
		t.HeaderLen = pos
		return t, nil
	}
	if ctx && lvt == 7 {
		t.Closing = true
		t.HeaderLen = pos
		return t, nil
	}
	if !ctx && num == TagBoolean {
		t.BoolVal = lvt != 0
		t.HeaderLen = pos
		return t, nil
	}
	switch lvt {
	case 0, 1, 2, 3, 4:
		t.Length = uint32(lvt)
	case 5:
		if pos >= len(b) {
			return Tag{}, errors.New(core.Tr("扩展长度截断", "Extended length truncated"))
		}
		lv := b[pos]
		pos++
		switch lv {
		case 254:
			if pos+2 > len(b) {
				return Tag{}, errors.New(core.Tr("16位扩展长度截断", "16-bit extended length truncated"))
			}
			t.Length = uint32(binary.BigEndian.Uint16(b[pos : pos+2]))
			pos += 2
		case 255:
			if pos+4 > len(b) {
				return Tag{}, errors.New(core.Tr("32位扩展长度截断", "32-bit extended length truncated"))
			}
			t.Length = binary.BigEndian.Uint32(b[pos : pos+4])
			pos += 4
		default:
			t.Length = uint32(lv)
		}
	default:
		return Tag{}, fmt.Errorf(core.Tr("无效 LVT: %d", "Invalid LVT: %d"), lvt)
	}
	t.HeaderLen = pos
	return t, nil
}

func encodeMinimalUnsigned(v uint64) []byte {
	switch {
	case v <= 0xFF:
		return []byte{byte(v)}
	case v <= 0xFFFF:
		return []byte{byte(v >> 8), byte(v)}
	case v <= 0xFFFFFF:
		return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	case v <= 0xFFFFFFFF:
		return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	default:
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], v)
		i := 0
		for i < 7 && buf[i] == 0 {
			i++
		}
		return buf[i:]
	}
}

func decodeUnsigned(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v
}

func encodeMinimalSigned(v int32) []byte {
	switch {
	case v >= -128 && v <= 127:
		return []byte{byte(v)}
	case v >= -32768 && v <= 32767:
		return []byte{byte(v >> 8), byte(v)}
	case v >= -8388608 && v <= 8388607:
		return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	default:
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], uint32(v))
		return buf[:]
	}
}

func decodeSigned(b []byte) int32 {
	if len(b) == 0 {
		return 0
	}
	var v int32
	if b[0]&0x80 != 0 {
		v = -1
	}
	for _, x := range b {
		v = (v << 8) | int32(x)
	}
	return v
}

func AppendNull(dst []byte) []byte { return appendTagHeader(dst, TagNull, false, 0) }
func AppendAppBool(dst []byte, v bool) []byte {
	var l uint32
	if v {
		l = 1
	}
	return appendTagHeader(dst, TagBoolean, false, l)
}
func AppendCtxBool(dst []byte, ctx byte, v bool) []byte {
	var b byte
	if v {
		b = 1
	}
	dst = appendTagHeader(dst, ctx, true, 1)
	return append(dst, b)
}
func AppendAppUnsigned(dst []byte, v uint64) []byte {
	raw := encodeMinimalUnsigned(v)
	dst = appendTagHeader(dst, TagUnsigned, false, uint32(len(raw)))
	return append(dst, raw...)
}
func AppendCtxUnsigned(dst []byte, ctx byte, v uint64) []byte {
	raw := encodeMinimalUnsigned(v)
	dst = appendTagHeader(dst, ctx, true, uint32(len(raw)))
	return append(dst, raw...)
}
func AppendAppSigned(dst []byte, v int32) []byte {
	raw := encodeMinimalSigned(v)
	dst = appendTagHeader(dst, TagSigned, false, uint32(len(raw)))
	return append(dst, raw...)
}
func AppendAppReal(dst []byte, v float32) []byte {
	dst = appendTagHeader(dst, TagReal, false, 4)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], math.Float32bits(v))
	return append(dst, b[:]...)
}
func AppendAppDouble(dst []byte, v float64) []byte {
	dst = appendTagHeader(dst, TagDouble, false, 8)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], math.Float64bits(v))
	return append(dst, b[:]...)
}
func AppendAppOctetString(dst []byte, data []byte) []byte {
	dst = appendTagHeader(dst, TagOctetString, false, uint32(len(data)))
	return append(dst, data...)
}
func AppendCtxOctetString(dst []byte, ctx byte, data []byte) []byte {
	dst = appendTagHeader(dst, ctx, true, uint32(len(data)))
	return append(dst, data...)
}
func AppendAppString(dst []byte, s string) []byte {
	raw := append([]byte{0x00}, []byte(s)...) // UTF-8 charset 0x00
	dst = appendTagHeader(dst, TagCharacterString, false, uint32(len(raw)))
	return append(dst, raw...)
}
func AppendCtxString(dst []byte, ctx byte, s string) []byte {
	raw := append([]byte{0x00}, []byte(s)...)
	dst = appendTagHeader(dst, ctx, true, uint32(len(raw)))
	return append(dst, raw...)
}
func AppendAppBitString(dst []byte, unusedBits byte, data []byte) []byte {
	dst = appendTagHeader(dst, TagBitString, false, uint32(1+len(data)))
	dst = append(dst, unusedBits)
	return append(dst, data...)
}
func AppendAppEnumerated(dst []byte, v uint32) []byte {
	raw := encodeMinimalUnsigned(uint64(v))
	dst = appendTagHeader(dst, TagEnumerated, false, uint32(len(raw)))
	return append(dst, raw...)
}
func AppendCtxEnumerated(dst []byte, ctx byte, v uint32) []byte {
	raw := encodeMinimalUnsigned(uint64(v))
	dst = appendTagHeader(dst, ctx, true, uint32(len(raw)))
	return append(dst, raw...)
}
func AppendAppObjectID(dst []byte, oid ObjectID) []byte {
	dst = appendTagHeader(dst, TagObjectID, false, 4)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], oid.Uint32())
	return append(dst, b[:]...)
}
func AppendCtxObjectID(dst []byte, ctx byte, oid ObjectID) []byte {
	dst = appendTagHeader(dst, ctx, true, 4)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], oid.Uint32())
	return append(dst, b[:]...)
}
func AppendAppDate(dst []byte, t time.Time) []byte {
	dst = appendTagHeader(dst, TagDate, false, 4)
	dow := byte(t.Weekday())
	if dow == 0 {
		dow = 7
	}
	return append(dst, byte(t.Year()-1900), byte(t.Month()), byte(t.Day()), dow)
}
func AppendAppTime(dst []byte, t time.Time) []byte {
	dst = appendTagHeader(dst, TagTime, false, 4)
	return append(dst, byte(t.Hour()), byte(t.Minute()), byte(t.Second()), byte(t.Nanosecond()/10_000_000))
}

// Value represents a typed BACnet primitive or null value for API/JSON.
type Value struct {
	Kind   string   `json:"kind"` // null, bool, unsigned, signed, real, double, string, enum, objectId, octetString, bitString
	Bool   bool     `json:"bool,omitempty"`
	Uint   uint64   `json:"uint,omitempty"`
	Int    int32    `json:"int,omitempty"`
	Float  float64  `json:"float,omitempty"`
	Str    string   `json:"str,omitempty"`
	ObjID  ObjectID `json:"objId,omitempty"`
	Hex    string   `json:"hex,omitempty"`
	Bits   string   `json:"bits,omitempty"`
}

func (v Value) Display() string {
	switch v.Kind {
	case "null":
		return "Null"
	case "bool":
		if v.Bool {
			return "TRUE"
		}
		return "FALSE"
	case "unsigned":
		return fmt.Sprintf("%d", v.Uint)
	case "signed":
		return fmt.Sprintf("%d", v.Int)
	case "real", "double":
		return fmt.Sprintf("%.4g", v.Float)
	case "string":
		return v.Str
	case "enum":
		return fmt.Sprintf("enum(%d)", v.Uint)
	case "objectId":
		return v.ObjID.String()
	case "octetString":
		return v.Hex
	case "bitString":
		return v.Bits
	default:
		return v.Str
	}
}

func EncodeValue(dst []byte, v Value) []byte {
	switch v.Kind {
	case "null":
		return AppendNull(dst)
	case "bool":
		return AppendAppBool(dst, v.Bool)
	case "unsigned":
		return AppendAppUnsigned(dst, v.Uint)
	case "signed":
		return AppendAppSigned(dst, v.Int)
	case "real":
		return AppendAppReal(dst, float32(v.Float))
	case "double":
		return AppendAppDouble(dst, v.Float)
	case "string":
		return AppendAppString(dst, v.Str)
	case "enum":
		return AppendAppEnumerated(dst, uint32(v.Uint))
	case "objectId":
		return AppendAppObjectID(dst, v.ObjID)
	case "bitString":
		var b byte
		for i := 0; i < len(v.Bits) && i < 8; i++ {
			if v.Bits[i] == '1' {
				b |= 1 << (7 - i)
			}
		}
		unused := byte(0)
		if len(v.Bits) < 8 {
			unused = byte(8 - len(v.Bits))
		}
		return AppendAppBitString(dst, unused, []byte{b})
	case "octetString":
		return AppendAppOctetString(dst, parseHexSilent(v.Hex))
	default:
		return AppendAppString(dst, v.Str)
	}
}

func DecodeValue(b []byte) (Value, int, error) {
	t, err := DecodeTag(b)
	if err != nil {
		return Value{}, 0, err
	}
	if t.Context || t.Opening || t.Closing {
		return Value{}, 0, fmt.Errorf(core.Tr("期望应用标签，收到 context=%v open=%v close=%v", "Expected application tag, got context=%v open=%v close=%v"), t.Context, t.Opening, t.Closing)
	}
	end := t.HeaderLen + int(t.Length)
	if t.Number != TagBoolean && end > len(b) {
		return Value{}, 0, errors.New(core.Tr("属性值数据截断", "Property value data truncated"))
	}
	data := b[t.HeaderLen:end]
	switch t.Number {
	case TagNull:
		return Value{Kind: "null"}, end, nil
	case TagBoolean:
		return Value{Kind: "bool", Bool: t.BoolVal}, t.HeaderLen, nil
	case TagUnsigned:
		return Value{Kind: "unsigned", Uint: decodeUnsigned(data)}, end, nil
	case TagSigned:
		return Value{Kind: "signed", Int: decodeSigned(data)}, end, nil
	case TagReal:
		if len(data) != 4 {
			return Value{}, 0, errors.New(core.Tr("Real 长度必须为 4", "Real length must be 4"))
		}
		return Value{Kind: "real", Float: float64(math.Float32frombits(binary.BigEndian.Uint32(data)))}, end, nil
	case TagDouble:
		if len(data) != 8 {
			return Value{}, 0, errors.New(core.Tr("Double 长度必须为 8", "Double length must be 8"))
		}
		return Value{Kind: "double", Float: math.Float64frombits(binary.BigEndian.Uint64(data))}, end, nil
	case TagOctetString:
		return Value{Kind: "octetString", Hex: fmt.Sprintf("% X", data)}, end, nil
	case TagCharacterString:
		if len(data) == 0 {
			return Value{Kind: "string", Str: ""}, end, nil
		}
		return Value{Kind: "string", Str: string(data[1:])}, end, nil
	case TagBitString:
		if len(data) == 0 {
			return Value{Kind: "bitString", Bits: ""}, end, nil
		}
		unused := int(data[0])
		bits := ""
		total := len(data[1:])*8 - unused
		for i := 0; i < total; i++ {
			if data[1+i/8]&(1<<(7-(i%8))) != 0 {
				bits += "1"
			} else {
				bits += "0"
			}
		}
		return Value{Kind: "bitString", Bits: bits}, end, nil
	case TagEnumerated:
		return Value{Kind: "enum", Uint: decodeUnsigned(data)}, end, nil
	case TagObjectID:
		if len(data) != 4 {
			return Value{}, 0, errors.New(core.Tr("ObjectID 长度必须为 4", "ObjectID length must be 4"))
		}
		return Value{Kind: "objectId", ObjID: DecodeObjectID(binary.BigEndian.Uint32(data))}, end, nil
	case TagDate:
		if len(data) != 4 {
			return Value{}, 0, errors.New(core.Tr("Date 长度必须为 4", "Date length must be 4"))
		}
		return Value{Kind: "string", Str: fmt.Sprintf("%04d-%02d-%02d", int(data[0])+1900, data[1], data[2])}, end, nil
	case TagTime:
		if len(data) != 4 {
			return Value{}, 0, errors.New(core.Tr("Time 长度必须为 4", "Time length must be 4"))
		}
		return Value{Kind: "string", Str: fmt.Sprintf("%02d:%02d:%02d.%02d", data[0], data[1], data[2], data[3])}, end, nil
	default:
		return Value{Kind: "octetString", Hex: fmt.Sprintf("% X", data)}, end, nil
	}
}

func DecodeValueList(b []byte, closeTag byte) ([]Value, int, error) {
	pos := 0
	var out []Value
	for pos < len(b) {
		t, err := DecodeTag(b[pos:])
		if err != nil {
			return nil, 0, err
		}
		if t.Context && t.Closing && t.Number == closeTag {
			return out, pos + t.HeaderLen, nil
		}
		v, n, err := DecodeValue(b[pos:])
		if err != nil {
			return nil, 0, err
		}
		out = append(out, v)
		pos += n
	}
	return nil, 0, fmt.Errorf(core.Tr("未找到闭合标签 %d", "Closing tag %d not found"), closeTag)
}

func EncodeErrorAPDU(invokeID, serviceChoice byte, errClass, errCode uint32) []byte {
	out := []byte{PDUError, invokeID, serviceChoice}
	out = AppendAppEnumerated(out, errClass)
	out = AppendAppEnumerated(out, errCode)
	return out
}

func EncodeSimpleACK(invokeID, serviceChoice byte) []byte {
	return []byte{PDUSimpleACK, invokeID, serviceChoice}
}

func EncodeComplexACK(invokeID, serviceChoice byte, payload []byte) []byte {
	out := make([]byte, 3+len(payload))
	out[0] = PDUComplexACK
	out[1] = invokeID
	out[2] = serviceChoice
	copy(out[3:], payload)
	return out
}

func EncodeConfirmedRequest(invokeID, serviceChoice byte, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	out[0] = PDUConfirmedRequest
	out[1] = 0x05 // max-segments=0, max-APDU=1476
	out[2] = invokeID
	out[3] = serviceChoice
	copy(out[4:], payload)
	return out
}

func EncodeUnconfirmedRequest(serviceChoice byte, payload []byte) []byte {
	out := make([]byte, 2+len(payload))
	out[0] = PDUUnconfirmedRequest
	out[1] = serviceChoice
	copy(out[2:], payload)
	return out
}

func parseHexSilent(s string) []byte {
	s = strings.NewReplacer(" ", "", "-", "", ":", "", "\n", "", "\r", "", "\t", "", "0x", "", "0X", "").Replace(s)
	if len(s)%2 != 0 {
		s = "0" + s
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		var v byte
		fmt.Sscanf(s[i*2:i*2+2], "%02x", &v)
		out[i] = v
	}
	return out
}

// DescribeAPDU summarizes a BACnet/IP frame for the frame log panel.
func DescribeAPDU(raw []byte) (fc, summary string) {
	bf, err := DecodeBVLC(raw)
	if err != nil {
		return "BAD", err.Error()
	}
	fc = BVLCFuncName(bf.Function)
	if bf.Function != BVLCOriginalUnicastNPDU && bf.Function != BVLCOriginalBroadcastNPDU &&
		bf.Function != BVLCForwardedNPDU && bf.Function != BVLCDistributeBroadcastToNet {
		if bf.Function == BVLCResult && len(bf.Payload) >= 2 {
			return fc, fmt.Sprintf("%s result=0x%04X", fc, binary.BigEndian.Uint16(bf.Payload[:2]))
		}
		if bf.Function == BVLCRegisterForeignDevice && len(bf.Payload) >= 2 {
			return fc, fmt.Sprintf("%s TTL=%ds", fc, binary.BigEndian.Uint16(bf.Payload[:2]))
		}
		return fc, fmt.Sprintf("%s len=%d", fc, len(bf.Payload))
	}
	npdu, err := DecodeNPDU(bf.Payload)
	if err != nil || len(npdu.APDU) == 0 {
		return fc, fc
	}
	apdu := npdu.APDU
	ptype := apdu[0] & 0xF0
	switch ptype {
	case PDUConfirmedRequest:
		off := 2
		if apdu[0]&0x08 != 0 {
			off += 2
		}
		if len(apdu) > off+1 {
			inv := apdu[off]
			svc := apdu[off+1]
			sn := ServiceName(true, svc)
			return sn, fmt.Sprintf("ConfirmedReq #%d %s", inv, sn)
		}
	case PDUUnconfirmedRequest:
		if len(apdu) >= 2 {
			sn := ServiceName(false, apdu[1])
			return sn, fmt.Sprintf("Unconfirmed %s", sn)
		}
	case PDUSimpleACK:
		if len(apdu) >= 3 {
			sn := ServiceName(true, apdu[2])
			return sn, fmt.Sprintf("SimpleACK #%d %s", apdu[1], sn)
		}
	case PDUComplexACK:
		off := 1
		if apdu[0]&0x08 != 0 {
			off += 2
		}
		if len(apdu) > off+1 {
			sn := ServiceName(true, apdu[off+1])
			return sn, fmt.Sprintf("ComplexACK #%d %s", apdu[off], sn)
		}
	case PDUError:
		if len(apdu) >= 3 {
			sn := ServiceName(true, apdu[2])
			return "ERROR", fmt.Sprintf("Error #%d %s", apdu[1], sn)
		}
	case PDUReject:
		if len(apdu) >= 3 {
			return "REJECT", fmt.Sprintf("Reject #%d reason=%d", apdu[1], apdu[2])
		}
	case PDUAbort:
		if len(apdu) >= 3 {
			return "ABORT", fmt.Sprintf("Abort #%d reason=%d", apdu[1], apdu[2])
		}
	}
	return fc, fmt.Sprintf("%s APDU=0x%02X", fc, apdu[0])
}
