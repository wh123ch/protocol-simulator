package goose

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"protosim/core"
)

// Protocol metadata & IEC 61850-8-1 GOOSE constants.
// Note: EtherTypeGOOSE is defined locally (do not modify core/l2_types.go).
const (
	ProtocolID           = "goose"
	ServerConfigFileName = "goose-server.json"
	EtherTypeGOOSE       = uint16(0x88B8)
	DefaultUDPSimPort    = 10288
	DefaultAPPID         = uint16(0x0001)
	DefaultDstMAC        = "01:0C:CD:01:00:01"
	DefaultVLANPrio      = uint8(4)
	DefaultVLANID        = uint16(0)
	MaxGOOSESize         = 1518
	GOOSEHeaderLen       = 8
	BPFFilterGOOSE       = "(ether proto 0x88b8) or (vlan and ether proto 0x88b8)"

	TransportL2     = "l2"
	TransportUDPSim = "udp-sim"
)

// ASN.1 BER tags per wireshark_goose.asn & libiec61850 goose_publisher.c.
const (
	TagGSEMngtPDU byte = 0x60 // [APPLICATION 0] IMPLICIT GSEMngtPdu
	TagGOOSEPDU   byte = 0x61 // [APPLICATION 1] IMPLICIT IECGoosePdu

	TagGocbRef          byte = 0x80 // [0] VisibleString
	TagTimeAllowedLive  byte = 0x81 // [1] INTEGER (uint)
	TagDatSet           byte = 0x82 // [2] VisibleString
	TagGoID             byte = 0x83 // [3] VisibleString (optional)
	TagTimestamp        byte = 0x84 // [4] UtcTime (8B)
	TagStNum            byte = 0x85 // [5] INTEGER (uint)
	TagSqNum            byte = 0x86 // [6] INTEGER (uint)
	TagSimulation       byte = 0x87 // [7] BOOLEAN
	TagConfRev          byte = 0x88 // [8] INTEGER (uint)
	TagNdsCom           byte = 0x89 // [9] BOOLEAN
	TagNumDatSetEntries byte = 0x8A // [10] INTEGER (uint)
	TagAllData          byte = 0xAB // [11] Constructed SEQUENCE OF Data
	TagSecurityPrim     byte = 0x8C // [12] optional security (primitive)
	TagSecurityCons     byte = 0xAC // [12] optional security (constructed)

	// MMS Data tags inside allData (0xAB).
	DataTagArray         byte = 0xA1 // [1] Constructed
	DataTagStruct        byte = 0xA2 // [2] Constructed
	DataTagBoolean       byte = 0x83 // [3] BOOLEAN
	DataTagBitString     byte = 0x84 // [4] BIT STRING
	DataTagInteger       byte = 0x85 // [5] INTEGER (signed)
	DataTagUnsigned      byte = 0x86 // [6] INTEGER (unsigned)
	DataTagFloatingPoint byte = 0x87 // [7] FloatingPoint (5B or 9B)
	DataTagOctetString   byte = 0x89 // [9] OCTET STRING
	DataTagVisibleString byte = 0x8A // [10] VisibleString
	DataTagBinaryTime    byte = 0x8C // [12] TimeOfDay (4B or 6B)
	DataTagMMSString     byte = 0x90 // [16] UTF8String
	DataTagUTCTime       byte = 0x91 // [17] UtcTime (8B)
)

// DataValue type names used in JSON configs, UI, and Go APIs (zero raw []byte).
const (
	TypeBoolean       = "boolean"
	TypeBitString     = "bitstring"
	TypeInt           = "int"
	TypeUint          = "uint"
	TypeFloat         = "float"
	TypeFloat64       = "float64"
	TypeOctetString   = "octetstring"
	TypeVisibleString = "visiblestring"
	TypeMMSString     = "mmsstring"
	TypeBinaryTime    = "binarytime"
	TypeUTCTime       = "utctime"
	TypeStruct        = "struct"
	TypeArray         = "array"
)

// DataValue is a JSON-safe typed representation of an IEC 61850 GOOSE allData item.
type DataValue struct {
	Name     string      `json:"name,omitempty"`
	Type     string      `json:"type"`
	Value    string      `json:"value,omitempty"`
	Quality  string      `json:"quality,omitempty"` // Hex byte e.g. "0x0A" for utctime
	Children []DataValue `json:"children,omitempty"`
}

// Display returns a concise human-readable string for tables and logs.
func (dv DataValue) Display() string {
	switch strings.ToLower(dv.Type) {
	case TypeStruct:
		parts := make([]string, len(dv.Children))
		for i, c := range dv.Children {
			parts[i] = c.Display()
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case TypeArray:
		parts := make([]string, len(dv.Children))
		for i, c := range dv.Children {
			parts[i] = c.Display()
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case TypeBitString:
		return "b'" + dv.Value + "'"
	case TypeUTCTime:
		if dv.Quality != "" {
			return dv.Value + " (q=" + dv.Quality + ")"
		}
		return dv.Value
	default:
		return dv.Value
	}
}

// Clone returns a deep copy of dv.
func (dv DataValue) Clone() DataValue {
	cp := dv
	if len(dv.Children) > 0 {
		cp.Children = make([]DataValue, len(dv.Children))
		for i, c := range dv.Children {
			cp.Children[i] = c.Clone()
		}
	}
	return cp
}

func cloneDataSlice(in []DataValue) []DataValue {
	if len(in) == 0 {
		return nil
	}
	out := make([]DataValue, len(in))
	for i, v := range in {
		out[i] = v.Clone()
	}
	return out
}

// GOOSEHeader is the 8-byte header immediately following EtherType 0x88B8.
type GOOSEHeader struct {
	APPID     uint16 `json:"appId"`
	Length    uint16 `json:"length"`
	Reserved1 uint16 `json:"reserved1"`
	Reserved2 uint16 `json:"reserved2"`
}

// GOOSEPDU represents a decoded/encodable IEC 61850-8-1 goosePdu (0x61).
type GOOSEPDU struct {
	GocbRef           string      `json:"gocbRef"`
	TimeAllowedToLive uint32      `json:"timeAllowedToLive"`
	DatSet            string      `json:"datSet"`
	GoID              string      `json:"goID"`
	TimestampMs       uint64      `json:"timestampMs"`
	TimeQuality       uint8       `json:"timeQuality"`
	StNum             uint32      `json:"stNum"`
	SqNum             uint32      `json:"sqNum"`
	Simulation        bool        `json:"simulation"`
	ConfRev           uint32      `json:"confRev"`
	NdsCom            bool        `json:"ndsCom"`
	NumDatSetEntries  uint32      `json:"numDatSetEntries"`
	AllData           []DataValue `json:"allData"`
	HasSecurity       bool        `json:"hasSecurity,omitempty"`
}

// DecodedFrame is a fully parsed Ethernet II (+ optional 802.1Q VLAN) GOOSE frame.
type DecodedFrame struct {
	DstMAC          string      `json:"dstMac"`
	SrcMAC          string      `json:"srcMac"`
	HasVLAN         bool        `json:"hasVlan"`
	VLANPrio        uint8       `json:"vlanPrio"`
	VLANID          uint16      `json:"vlanId"`
	EtherType       uint16      `json:"etherType"`
	Header          GOOSEHeader `json:"header"`
	PDU             GOOSEPDU    `json:"pdu"`
	PaddingStripped int         `json:"paddingStripped"`
	FrameBytes      int         `json:"frameBytes"`
}

// IsValidGOOSEMulticastMAC checks IEC 61850-8-1 Annex C GOOSE range 01:0C:CD:01:00:00..01:01:FF.
func IsValidGOOSEMulticastMAC(mac [6]byte) bool {
	return mac[0] == 0x01 && mac[1] == 0x0C && mac[2] == 0xCD && mac[3] == 0x01 && mac[4] <= 0x01
}

// EncodeDataValue encodes a single typed DataValue as an MMS BER Data TLV.
func EncodeDataValue(dv DataValue) ([]byte, error) {
	t := strings.ToLower(strings.TrimSpace(dv.Type))
	switch t {
	case TypeBoolean, "bool":
		b, err := parseBoolString(dv.Value)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("Boolean 值 %q 无效: %w", "Invalid Boolean value %q: %w"), dv.Value, err)
		}
		return appendBERTLV(nil, DataTagBoolean, encodeBERBool(b)), nil
	case TypeBitString:
		payload, err := encodeBERBitString(dv.Value)
		if err != nil {
			return nil, err
		}
		return appendBERTLV(nil, DataTagBitString, payload), nil
	case TypeInt, "integer":
		v, err := strconv.ParseInt(strings.TrimSpace(dv.Value), 10, 64)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("Integer 值 %q 无效: %w", "Invalid Integer value %q: %w"), dv.Value, err)
		}
		return appendBERTLV(nil, DataTagInteger, encodeBERInt(v)), nil
	case TypeUint, "unsigned":
		v, err := strconv.ParseUint(strings.TrimSpace(dv.Value), 10, 64)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("Unsigned 值 %q 无效: %w", "Invalid Unsigned value %q: %w"), dv.Value, err)
		}
		return appendBERTLV(nil, DataTagUnsigned, encodeBERUint(v)), nil
	case TypeFloat, "float32":
		f, err := strconv.ParseFloat(strings.TrimSpace(dv.Value), 32)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("Float32 值 %q 无效: %w", "Invalid Float32 value %q: %w"), dv.Value, err)
		}
		return appendBERTLV(nil, DataTagFloatingPoint, encodeBERFloat32(float32(f))), nil
	case TypeFloat64, "double":
		f, err := strconv.ParseFloat(strings.TrimSpace(dv.Value), 64)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("Float64 值 %q 无效: %w", "Invalid Float64 value %q: %w"), dv.Value, err)
		}
		return appendBERTLV(nil, DataTagFloatingPoint, encodeBERFloat64(f)), nil
	case TypeOctetString:
		b, err := core.ParseHexString(dv.Value)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("OctetString HEX %q 无效: %w", "Invalid OctetString HEX %q: %w"), dv.Value, err)
		}
		return appendBERTLV(nil, DataTagOctetString, b), nil
	case TypeVisibleString:
		return appendBERTLV(nil, DataTagVisibleString, []byte(dv.Value)), nil
	case TypeMMSString:
		return appendBERTLV(nil, DataTagMMSString, []byte(dv.Value)), nil
	case TypeBinaryTime:
		b, err := core.ParseHexString(dv.Value)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("BinaryTime HEX %q 无效: %w", "Invalid BinaryTime HEX %q: %w"), dv.Value, err)
		}
		if len(b) != 4 && len(b) != 6 {
			return nil, fmt.Errorf(core.Tr("BinaryTime 长度必须为 4 或 6 字节，收到 %d", "BinaryTime must be 4 or 6 bytes, got %d"), len(b))
		}
		return appendBERTLV(nil, DataTagBinaryTime, b), nil
	case TypeUTCTime:
		ms, err := parseUTCTimeString(strings.TrimSpace(dv.Value))
		if err != nil {
			return nil, err
		}
		qual := parseQualityByte(dv.Quality)
		ut := encodeUTCTime8(ms, qual)
		return appendBERTLV(nil, DataTagUTCTime, ut[:]), nil
	case TypeStruct:
		var inner []byte
		for _, c := range dv.Children {
			cb, err := EncodeDataValue(c)
			if err != nil {
				return nil, err
			}
			inner = append(inner, cb...)
		}
		return appendBERTLV(nil, DataTagStruct, inner), nil
	case TypeArray:
		var inner []byte
		for _, c := range dv.Children {
			cb, err := EncodeDataValue(c)
			if err != nil {
				return nil, err
			}
			inner = append(inner, cb...)
		}
		return appendBERTLV(nil, DataTagArray, inner), nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的 GOOSE Data 类型: %q", "Unsupported GOOSE Data type: %q"), dv.Type)
	}
}

func decodeDataList(buf []byte) ([]DataValue, error) {
	var out []DataValue
	off := 0
	for off < len(buf) {
		tag := buf[off]
		off++
		length, next, err := decodeBERLength(buf, off)
		if err != nil {
			return nil, err
		}
		val := buf[next : next+length]
		off = next + length

		dv, err := decodeSingleData(tag, val)
		if err != nil {
			return nil, err
		}
		out = append(out, dv)
	}
	return out, nil
}

func decodeSingleData(tag byte, val []byte) (DataValue, error) {
	switch tag {
	case DataTagArray:
		children, err := decodeDataList(val)
		if err != nil {
			return DataValue{}, err
		}
		return DataValue{Type: TypeArray, Children: children}, nil
	case DataTagStruct:
		children, err := decodeDataList(val)
		if err != nil {
			return DataValue{}, err
		}
		return DataValue{Type: TypeStruct, Children: children}, nil
	case DataTagBoolean:
		if len(val) == 0 {
			return DataValue{}, errors.New(core.Tr("Boolean 数据为空", "Boolean value is empty"))
		}
		if decodeBERBool(val) {
			return DataValue{Type: TypeBoolean, Value: "true"}, nil
		}
		return DataValue{Type: TypeBoolean, Value: "false"}, nil
	case DataTagBitString:
		bs, err := decodeBERBitString(val)
		if err != nil {
			return DataValue{}, err
		}
		return DataValue{Type: TypeBitString, Value: bs}, nil
	case DataTagInteger:
		iv, err := decodeBERInt(val)
		if err != nil {
			return DataValue{}, err
		}
		return DataValue{Type: TypeInt, Value: strconv.FormatInt(iv, 10)}, nil
	case DataTagUnsigned:
		uv, err := decodeBERUint(val)
		if err != nil {
			return DataValue{}, err
		}
		return DataValue{Type: TypeUint, Value: strconv.FormatUint(uv, 10)}, nil
	case DataTagFloatingPoint:
		fv, isDouble, err := decodeBERFloat(val)
		if err != nil {
			return DataValue{}, err
		}
		if isDouble {
			return DataValue{Type: TypeFloat64, Value: strconv.FormatFloat(fv, 'g', 12, 64)}, nil
		}
		return DataValue{Type: TypeFloat, Value: strconv.FormatFloat(float64(float32(fv)), 'g', 7, 32)}, nil
	case DataTagOctetString:
		return DataValue{Type: TypeOctetString, Value: core.FormatHexBytes(val)}, nil
	case DataTagVisibleString:
		return DataValue{Type: TypeVisibleString, Value: string(val)}, nil
	case DataTagBinaryTime:
		if len(val) != 4 && len(val) != 6 {
			return DataValue{}, fmt.Errorf(core.Tr("BinaryTime 长度非法: %d", "Invalid BinaryTime length: %d"), len(val))
		}
		return DataValue{Type: TypeBinaryTime, Value: core.FormatHexBytes(val)}, nil
	case DataTagMMSString:
		return DataValue{Type: TypeMMSString, Value: string(val)}, nil
	case DataTagUTCTime:
		ms, q, err := decodeUTCTime8(val)
		if err != nil {
			return DataValue{}, err
		}
		return DataValue{Type: TypeUTCTime, Value: formatUTCTimeISO(ms), Quality: fmt.Sprintf("0x%02X", q)}, nil
	default:
		return DataValue{}, fmt.Errorf(core.Tr("未知 GOOSE Data 标签 0x%02X", "Unknown GOOSE Data tag 0x%02X"), tag)
	}
}

// EncodeGOOSEPDU encodes an IEC 61850-8-1 goosePdu (tag 0x61).
func EncodeGOOSEPDU(pdu GOOSEPDU) ([]byte, error) {
	if pdu.GocbRef == "" {
		return nil, errors.New(core.Tr("gocbRef 不能为空", "gocbRef cannot be empty"))
	}
	goID := pdu.GoID
	if goID == "" {
		goID = pdu.GocbRef
	}
	var allDataBytes []byte
	for i, dv := range pdu.AllData {
		b, err := EncodeDataValue(dv)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("allData[%d] 编码失败: %w", "Failed to encode allData[%d]: %w"), i, err)
		}
		allDataBytes = append(allDataBytes, b...)
	}
	numEntries := pdu.NumDatSetEntries
	if numEntries == 0 && len(pdu.AllData) > 0 {
		numEntries = uint32(len(pdu.AllData))
	}
	// Caller may explicitly set NumDatSetEntries != len(AllData) for fault testing only if >0.
	if numEntries == 0 && len(pdu.AllData) == 0 {
		numEntries = 0
	}

	var body []byte
	body = appendBERTLV(body, TagGocbRef, []byte(pdu.GocbRef))
	body = appendBERTLV(body, TagTimeAllowedLive, encodeBERUint(uint64(pdu.TimeAllowedToLive)))
	body = appendBERTLV(body, TagDatSet, []byte(pdu.DatSet))
	body = appendBERTLV(body, TagGoID, []byte(goID))
	ts := encodeUTCTime8(pdu.TimestampMs, pdu.TimeQuality)
	body = appendBERTLV(body, TagTimestamp, ts[:])
	body = appendBERTLV(body, TagStNum, encodeBERUint(uint64(pdu.StNum)))
	body = appendBERTLV(body, TagSqNum, encodeBERUint(uint64(pdu.SqNum)))
	body = appendBERTLV(body, TagSimulation, encodeBERBool(pdu.Simulation))
	body = appendBERTLV(body, TagConfRev, encodeBERUint(uint64(pdu.ConfRev)))
	body = appendBERTLV(body, TagNdsCom, encodeBERBool(pdu.NdsCom))
	body = appendBERTLV(body, TagNumDatSetEntries, encodeBERUint(uint64(numEntries)))
	body = appendBERTLV(body, TagAllData, allDataBytes)

	return appendBERTLV(nil, TagGOOSEPDU, body), nil
}

// DecodeGOOSEPDU decodes an APDU starting with TagGOOSEPDU (0x61).
func DecodeGOOSEPDU(apdu []byte) (GOOSEPDU, error) {
	if len(apdu) < 2 {
		return GOOSEPDU{}, errors.New(core.Tr("GOOSE APDU 长度不足", "GOOSE APDU too short"))
	}
	if apdu[0] == TagGSEMngtPDU {
		return GOOSEPDU{}, errors.New(core.Tr("收到 gseMngtPdu (0x60)，当前仅解析 goosePdu (0x61)", "Received gseMngtPdu (0x60); only goosePdu (0x61) is supported"))
	}
	if apdu[0] != TagGOOSEPDU {
		return GOOSEPDU{}, fmt.Errorf(core.Tr("非法 GOOSE APDU 标签: 0x%02X (期望 0x61)", "Invalid GOOSE APDU tag: 0x%02X (expected 0x61)"), apdu[0])
	}
	pduLen, off, err := decodeBERLength(apdu, 1)
	if err != nil {
		return GOOSEPDU{}, err
	}
	end := off + pduLen
	var pdu GOOSEPDU
	for off < end {
		tag := apdu[off]
		off++
		elen, next, err := decodeBERLength(apdu, off)
		if err != nil {
			return GOOSEPDU{}, err
		}
		if next+elen > end {
			return GOOSEPDU{}, fmt.Errorf(core.Tr("字段 0x%02X 长度 %d 超出 goosePdu 边界", "Field 0x%02X length %d exceeds goosePdu boundary"), tag, elen)
		}
		val := apdu[next : next+elen]
		off = next + elen

		switch tag {
		case TagGocbRef:
			pdu.GocbRef = string(val)
		case TagTimeAllowedLive:
			u, uerr := decodeBERUint(val)
			if uerr != nil {
				return GOOSEPDU{}, fmt.Errorf("timeAllowedToLive: %w", uerr)
			}
			pdu.TimeAllowedToLive = uint32(u)
		case TagDatSet:
			pdu.DatSet = string(val)
		case TagGoID:
			pdu.GoID = string(val)
		case TagTimestamp:
			ms, q, terr := decodeUTCTime8(val)
			if terr != nil {
				return GOOSEPDU{}, fmt.Errorf("t: %w", terr)
			}
			pdu.TimestampMs = ms
			pdu.TimeQuality = q
		case TagStNum:
			u, uerr := decodeBERUint(val)
			if uerr != nil {
				return GOOSEPDU{}, fmt.Errorf("stNum: %w", uerr)
			}
			pdu.StNum = uint32(u)
		case TagSqNum:
			u, uerr := decodeBERUint(val)
			if uerr != nil {
				return GOOSEPDU{}, fmt.Errorf("sqNum: %w", uerr)
			}
			pdu.SqNum = uint32(u)
		case TagSimulation:
			pdu.Simulation = decodeBERBool(val)
		case TagConfRev:
			u, uerr := decodeBERUint(val)
			if uerr != nil {
				return GOOSEPDU{}, fmt.Errorf("confRev: %w", uerr)
			}
			pdu.ConfRev = uint32(u)
		case TagNdsCom:
			pdu.NdsCom = decodeBERBool(val)
		case TagNumDatSetEntries:
			u, uerr := decodeBERUint(val)
			if uerr != nil {
				return GOOSEPDU{}, fmt.Errorf("numDatSetEntries: %w", uerr)
			}
			pdu.NumDatSetEntries = uint32(u)
		case TagAllData:
			list, lerr := decodeDataList(val)
			if lerr != nil {
				return GOOSEPDU{}, fmt.Errorf("allData: %w", lerr)
			}
			pdu.AllData = list
		case TagSecurityPrim, TagSecurityCons:
			pdu.HasSecurity = true
		default:
			// Forward-compatible: skip unrecognized context/extension tags.
		}
	}
	return pdu, nil
}

// EncodeGOOSEEthFrame builds an Ethernet II (optionally 802.1Q VLAN-tagged) GOOSE frame
// with the 8-byte APPID/Length/Reserved1/Reserved2 header, padded to at least 60 bytes.
func EncodeGOOSEEthFrame(dst, src [6]byte, useVLAN bool, prio uint8, vlanID uint16, hdr GOOSEHeader, pduBytes []byte) []byte {
	length := uint16(GOOSEHeaderLen + len(pduBytes))
	if hdr.Length != 0 {
		// Allow explicit override for fault injection testing.
		length = hdr.Length
	}
	payload := make([]byte, GOOSEHeaderLen+len(pduBytes))
	binary.BigEndian.PutUint16(payload[0:2], hdr.APPID)
	binary.BigEndian.PutUint16(payload[2:4], length)
	binary.BigEndian.PutUint16(payload[4:6], hdr.Reserved1)
	binary.BigEndian.PutUint16(payload[6:8], hdr.Reserved2)
	copy(payload[8:], pduBytes)
	if useVLAN {
		return core.EncodeEthVLANFrame(dst, src, prio, vlanID, EtherTypeGOOSE, payload)
	}
	return core.EncodeEthFrame(dst, src, EtherTypeGOOSE, payload)
}

// DecodeGOOSEEthFrame decodes Ethernet II + optional 802.1Q + 8B GOOSE header + goosePdu,
// strictly stripping Ethernet minimum-60B trailing padding via the GOOSE Length field.
func DecodeGOOSEEthFrame(raw []byte) (DecodedFrame, error) {
	eth, err := core.DecodeEthFrame(raw)
	if err != nil {
		return DecodedFrame{}, err
	}
	out := DecodedFrame{
		DstMAC:     core.FormatMAC(eth.Dst),
		SrcMAC:     core.FormatMAC(eth.Src),
		HasVLAN:    eth.HasVLAN,
		VLANPrio:   eth.VLANPrio,
		VLANID:     eth.VLANID,
		EtherType:  eth.EtherType,
		FrameBytes: len(raw),
	}
	if eth.EtherType != EtherTypeGOOSE {
		return out, fmt.Errorf(core.Tr("非 GOOSE 以太网类型: 0x%04X (期望 0x88B8)", "Non-GOOSE EtherType: 0x%04X (expected 0x88B8)"), eth.EtherType)
	}
	if len(eth.Payload) < GOOSEHeaderLen {
		return out, fmt.Errorf(core.Tr("GOOSE 帧头不足 8 字节 (实际 %d)", "GOOSE header shorter than 8 bytes (got %d)"), len(eth.Payload))
	}
	hdr := GOOSEHeader{
		APPID:     binary.BigEndian.Uint16(eth.Payload[0:2]),
		Length:    binary.BigEndian.Uint16(eth.Payload[2:4]),
		Reserved1: binary.BigEndian.Uint16(eth.Payload[4:6]),
		Reserved2: binary.BigEndian.Uint16(eth.Payload[6:8]),
	}
	out.Header = hdr
	if hdr.Length < GOOSEHeaderLen {
		return out, fmt.Errorf(core.Tr("GOOSE Length 字段非法: %d (< 8)", "Invalid GOOSE Length field: %d (< 8)"), hdr.Length)
	}
	if int(hdr.Length) > len(eth.Payload) {
		return out, fmt.Errorf(core.Tr("GOOSE Length %d 超出可用载荷 %d 字节", "GOOSE Length %d exceeds available payload %d bytes"), hdr.Length, len(eth.Payload))
	}
	out.PaddingStripped = len(eth.Payload) - int(hdr.Length)
	apdu := eth.Payload[GOOSEHeaderLen:int(hdr.Length)]
	pdu, err := DecodeGOOSEPDU(apdu)
	if err != nil {
		return out, err
	}
	out.PDU = pdu
	return out, nil
}

func parseBoolString(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "on", "yes":
		return true, nil
	case "false", "0", "off", "no", "":
		return false, nil
	default:
		return false, errors.New(s)
	}
}

func parseQualityByte(s string) uint8 {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
	if s == "" {
		return 0x0A // Default IEC 61850 time quality (accuracy 10 bits, synchronized)
	}
	v, err := strconv.ParseUint(s, 16, 8)
	if err != nil {
		return 0x00
	}
	return uint8(v)
}

// parseAppID parses decimal or "0xXXXX" hex APPID string.
func parseAppID(s string) (uint16, bool, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false, nil
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		v, err := strconv.ParseUint(s[2:], 16, 16)
		return uint16(v), true, err
	}
	// If contains A-F treat as hex.
	isHex := false
	for _, ch := range s {
		if (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') {
			isHex = true
			break
		}
	}
	base := 10
	if isHex {
		base = 16
	}
	v, err := strconv.ParseUint(s, base, 16)
	return uint16(v), true, err
}

// nextSeqNum increments a GOOSE 32-bit stNum/sqNum counter, wrapping 0 -> 1 per libiec61850.
func nextSeqNum(n uint32) uint32 {
	n++
	if n == 0 {
		return 1
	}
	return n
}

// isStNumAfter returns true if b follows a in modular 32-bit GOOSE stNum space (excluding 0).
func isStNumAfter(b, a uint32) bool {
	if a == b {
		return false
	}
	diff := b - a
	return diff > 0 && diff < math.MaxUint32/2
}

func formatAppIDHex(id uint16) string {
	return fmt.Sprintf("0x%04X", id)
}
