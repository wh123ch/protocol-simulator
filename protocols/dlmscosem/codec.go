package dlmscosem

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"protosim/core"
)

const (
	DefaultPort    = 4059
	WrapperVersion = 0x0001
)

// ACSE & xDLMS APDU Tags (IEC 62056-53).
const (
	TagAARQ              byte = 0x60
	TagAARE              byte = 0x61
	TagRLRQ              byte = 0x62
	TagRLRE              byte = 0x63
	TagInitiateRequest   byte = 0x01
	TagInitiateResponse  byte = 0x08
	TagGetRequest        byte = 0xC0
	TagSetRequest        byte = 0xC1
	TagEventNotification byte = 0xC2
	TagActionRequest     byte = 0xC3
	TagGetResponse       byte = 0xC4
	TagSetResponse       byte = 0xC5
	TagActionResponse    byte = 0xC7
	TagExceptionResponse byte = 0xD8
)

// COSEM Data type tags (IEC 62056-62 Blue Book).
const (
	DTypeNull          byte = 0x00
	DTypeArray         byte = 0x01
	DTypeStructure     byte = 0x02
	DTypeBool          byte = 0x03
	DTypeBitString     byte = 0x04
	DTypeInt32         byte = 0x05
	DTypeUint32        byte = 0x06
	DTypeOctetString   byte = 0x09
	DTypeVisibleString byte = 0x0A
	DTypeUTF8String    byte = 0x0C
	DTypeInt8          byte = 0x0F
	DTypeInt16         byte = 0x10
	DTypeUint8         byte = 0x11
	DTypeUint16        byte = 0x12
	DTypeInt64         byte = 0x14
	DTypeUint64        byte = 0x15
	DTypeEnum          byte = 0x16
	DTypeFloat32       byte = 0x17
	DTypeFloat64       byte = 0x18
	DTypeDateTime      byte = 0x19
)

// Data-Access-Result / Action-Result codes.
const (
	ResSuccess          byte = 0
	ResHardwareFault    byte = 1
	ResTempFailure      byte = 2
	ResReadWriteDenied  byte = 3
	ResObjectUndefined  byte = 4
	ResObjectIncompat   byte = 9
	ResObjectUnavail    byte = 11
	ResTypeUnmatched    byte = 12
	ResScopeOfAccess    byte = 13
)

// WrapperFrame (IEC 62056-47: 8-byte TCP/UDP header).
type WrapperFrame struct {
	SrcWPort uint16
	DstWPort uint16
	Payload  []byte
}

func EncodeWrapper(srcWPort, dstWPort uint16, payload []byte) []byte {
	out := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(out[0:2], WrapperVersion)
	binary.BigEndian.PutUint16(out[2:4], srcWPort)
	binary.BigEndian.PutUint16(out[4:6], dstWPort)
	binary.BigEndian.PutUint16(out[6:8], uint16(len(payload)))
	copy(out[8:], payload)
	return out
}

func ReadWrapper(r io.Reader) (WrapperFrame, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return WrapperFrame{}, err
	}
	ver := binary.BigEndian.Uint16(hdr[0:2])
	if ver != WrapperVersion {
		return WrapperFrame{}, fmt.Errorf(core.Tr("无效 DLMS Wrapper 版本: 0x%04X", "Invalid DLMS Wrapper version: 0x%04X"), ver)
	}
	ln := int(binary.BigEndian.Uint16(hdr[6:8]))
	if ln < 0 || ln > 65535 {
		return WrapperFrame{}, fmt.Errorf(core.Tr("无效 DLMS 载荷长度: %d", "Invalid DLMS payload length: %d"), ln)
	}
	body := make([]byte, ln)
	if ln > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return WrapperFrame{}, err
		}
	}
	return WrapperFrame{
		SrcWPort: binary.BigEndian.Uint16(hdr[2:4]),
		DstWPort: binary.BigEndian.Uint16(hdr[4:6]),
		Payload:  body,
	}, nil
}

// ParseOBIS parses "A.B.C.D.E.F" into 6 bytes.
func ParseOBIS(s string) ([6]byte, error) {
	var out [6]byte
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 6 {
		return out, fmt.Errorf(core.Tr("OBIS 格式应为 A.B.C.D.E.F: %s", "OBIS format must be A.B.C.D.E.F: %s"), s)
	}
	for i := 0; i < 6; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 || n > 255 {
			return out, fmt.Errorf(core.Tr("无效 OBIS 分量: %s", "Invalid OBIS component: %s"), s)
		}
		out[i] = byte(n)
	}
	return out, nil
}

func FormatOBIS(b [6]byte) string {
	return fmt.Sprintf("%d.%d.%d.%d.%d.%d", b[0], b[1], b[2], b[3], b[4], b[5])
}

// COSEMValue represents a typed DLMS/COSEM value.
type COSEMValue struct {
	Type string `json:"type"` // null, bool, int8, uint8, int16, uint16, int32, uint32, int64, uint64, float32, float64, string, octet, enum
	Val  string `json:"val"`
}

func EncodeCOSEMData(v COSEMValue) ([]byte, error) {
	switch strings.ToLower(v.Type) {
	case "null":
		return []byte{DTypeNull}, nil
	case "bool":
		if strings.EqualFold(v.Val, "true") || v.Val == "1" {
			return []byte{DTypeBool, 1}, nil
		}
		return []byte{DTypeBool, 0}, nil
	case "uint8":
		n, err := strconv.ParseUint(v.Val, 10, 8)
		return []byte{DTypeUint8, byte(n)}, err
	case "int8":
		n, err := strconv.ParseInt(v.Val, 10, 8)
		return []byte{DTypeInt8, byte(n)}, err
	case "enum":
		n, err := strconv.ParseUint(v.Val, 10, 8)
		return []byte{DTypeEnum, byte(n)}, err
	case "uint16":
		n, err := strconv.ParseUint(v.Val, 10, 16)
		b := []byte{DTypeUint16, 0, 0}
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b, err
	case "int16":
		n, err := strconv.ParseInt(v.Val, 10, 16)
		b := []byte{DTypeInt16, 0, 0}
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b, err
	case "uint32":
		n, err := strconv.ParseUint(v.Val, 10, 32)
		b := []byte{DTypeUint32, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b, err
	case "int32":
		n, err := strconv.ParseInt(v.Val, 10, 32)
		b := []byte{DTypeInt32, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b, err
	case "uint64":
		n, err := strconv.ParseUint(v.Val, 10, 64)
		b := make([]byte, 9)
		b[0] = DTypeUint64
		binary.BigEndian.PutUint64(b[1:], n)
		return b, err
	case "int64":
		n, err := strconv.ParseInt(v.Val, 10, 64)
		b := make([]byte, 9)
		b[0] = DTypeInt64
		binary.BigEndian.PutUint64(b[1:], uint64(n))
		return b, err
	case "float32":
		f, err := strconv.ParseFloat(v.Val, 32)
		b := make([]byte, 5)
		b[0] = DTypeFloat32
		binary.BigEndian.PutUint32(b[1:], math.Float32bits(float32(f)))
		return b, err
	case "float64":
		f, err := strconv.ParseFloat(v.Val, 64)
		b := make([]byte, 9)
		b[0] = DTypeFloat64
		binary.BigEndian.PutUint64(b[1:], math.Float64bits(f))
		return b, err
	case "string":
		raw := []byte(v.Val)
		return append([]byte{DTypeVisibleString, byte(len(raw))}, raw...), nil
	case "utf8":
		raw := []byte(v.Val)
		return append([]byte{DTypeUTF8String, byte(len(raw))}, raw...), nil
	case "octet":
		raw := []byte(v.Val)
		return append([]byte{DTypeOctetString, byte(len(raw))}, raw...), nil
	default:
		raw := []byte(v.Val)
		return append([]byte{DTypeVisibleString, byte(len(raw))}, raw...), nil
	}
}

func DecodeCOSEMData(b []byte) (COSEMValue, int, error) {
	if len(b) < 1 {
		return COSEMValue{}, 0, errors.New(core.Tr("COSEM 数据越界", "COSEM data out of bounds"))
	}
	tag := b[0]
	switch tag {
	case DTypeNull:
		return COSEMValue{Type: "null", Val: "null"}, 1, nil
	case DTypeBool:
		if len(b) < 2 {
			return COSEMValue{}, 0, errors.New(core.Tr("bool 截断", "bool truncated"))
		}
		if b[1] != 0 {
			return COSEMValue{Type: "bool", Val: "true"}, 2, nil
		}
		return COSEMValue{Type: "bool", Val: "false"}, 2, nil
	case DTypeUint8:
		return COSEMValue{Type: "uint8", Val: strconv.Itoa(int(b[1]))}, 2, nil
	case DTypeInt8:
		return COSEMValue{Type: "int8", Val: strconv.Itoa(int(int8(b[1])))}, 2, nil
	case DTypeEnum:
		return COSEMValue{Type: "enum", Val: strconv.Itoa(int(b[1]))}, 2, nil
	case DTypeUint16:
		return COSEMValue{Type: "uint16", Val: strconv.Itoa(int(binary.BigEndian.Uint16(b[1:3])))}, 3, nil
	case DTypeInt16:
		return COSEMValue{Type: "int16", Val: strconv.Itoa(int(int16(binary.BigEndian.Uint16(b[1:3]))))}, 3, nil
	case DTypeUint32:
		return COSEMValue{Type: "uint32", Val: strconv.FormatUint(uint64(binary.BigEndian.Uint32(b[1:5])), 10)}, 5, nil
	case DTypeInt32:
		return COSEMValue{Type: "int32", Val: strconv.FormatInt(int64(int32(binary.BigEndian.Uint32(b[1:5]))), 10)}, 5, nil
	case DTypeUint64:
		return COSEMValue{Type: "uint64", Val: strconv.FormatUint(binary.BigEndian.Uint64(b[1:9]), 10)}, 9, nil
	case DTypeInt64:
		return COSEMValue{Type: "int64", Val: strconv.FormatInt(int64(binary.BigEndian.Uint64(b[1:9])), 10)}, 9, nil
	case DTypeFloat32:
		return COSEMValue{Type: "float32", Val: fmt.Sprintf("%.3f", math.Float32frombits(binary.BigEndian.Uint32(b[1:5])))}, 5, nil
	case DTypeFloat64:
		return COSEMValue{Type: "float64", Val: fmt.Sprintf("%.4f", math.Float64frombits(binary.BigEndian.Uint64(b[1:9])))}, 9, nil
	case DTypeVisibleString, DTypeUTF8String, DTypeOctetString:
		if len(b) < 2 {
			return COSEMValue{}, 0, errors.New(core.Tr("string 长度截断", "string length truncated"))
		}
		ln := int(b[1])
		if 2+ln > len(b) {
			return COSEMValue{}, 0, errors.New(core.Tr("string 内容截断", "string content truncated"))
		}
		if tag == DTypeOctetString {
			return COSEMValue{Type: "octet", Val: string(b[2 : 2+ln])}, 2 + ln, nil
		}
		return COSEMValue{Type: "string", Val: string(b[2 : 2+ln])}, 2 + ln, nil
	case DTypeStructure, DTypeArray:
		if len(b) < 2 {
			return COSEMValue{}, 0, errors.New(core.Tr("结构长度截断", "Structure length truncated"))
		}
		cnt := int(b[1])
		pos := 2
		var items []string
		for i := 0; i < cnt; i++ {
			v, n, err := DecodeCOSEMData(b[pos:])
			if err != nil {
				return COSEMValue{}, 0, err
			}
			items = append(items, v.Val)
			pos += n
		}
		return COSEMValue{Type: "structure", Val: "{" + strings.Join(items, ", ") + "}"}, pos, nil
	default:
		return COSEMValue{Type: fmt.Sprintf("0x%02X", tag), Val: fmt.Sprintf("% X", b[1:])}, len(b), nil
	}
}

func berTLV(tag byte, val []byte) []byte {
	out := []byte{tag}
	if len(val) < 128 {
		out = append(out, byte(len(val)))
	} else {
		out = append(out, 0x81, byte(len(val)))
	}
	return append(out, val...)
}

// BuildAARQ encodes an ACSE AARQ with optional LLS password and InitiateRequest.
func BuildAARQ(password string, maxPDU uint16) []byte {
	// Application-context-name: LN_Referencing_No_Ciphering (2.16.756.5.8.1.1)
	acn := berTLV(0xA1, berTLV(0x06, []byte{0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01}))
	var body []byte
	body = append(body, acn...)
	if password != "" {
		// sender-acse-requirements [10]: authentication functional unit
		body = append(body, berTLV(0x8A, []byte{0x02, 0x07, 0x80})...)
		// mechanism-name [11]: LLS (2.16.756.5.8.2.1)
		body = append(body, berTLV(0x8B, []byte{0x60, 0x85, 0x74, 0x05, 0x08, 0x02, 0x01})...)
		// calling-authentication-value [12]: charstring [0]
		body = append(body, berTLV(0xAC, berTLV(0x80, []byte(password)))...)
	}
	// user-information [30] containing InitiateRequest (0x01)
	initReq := []byte{
		TagInitiateRequest,
		0x00, // dedicated-key absent
		0x00, // response-allowed false/default
		0x00, // proposed-quality-of-service absent
		0x06, // proposed-dlms-version-number = 6
		0x5F, 0x1F, 0x04, 0x00, 0x00, 0x7E, 0x1F, // conformance block (GET/SET/ACTION/Select)
		byte(maxPDU >> 8), byte(maxPDU),
	}
	body = append(body, berTLV(0xBE, berTLV(0x04, initReq))...)
	return berTLV(TagAARQ, body)
}

func ParseAARQPassword(raw []byte) string {
	if len(raw) < 2 || raw[0] != TagAARQ {
		return ""
	}
	pos := 2
	if raw[1]&0x80 != 0 {
		pos = 2 + int(raw[1]&0x7F)
	}
	for pos+2 <= len(raw) {
		tag := raw[pos]
		ln := int(raw[pos+1])
		hdr := 2
		if raw[pos+1] == 0x81 && pos+3 <= len(raw) {
			ln = int(raw[pos+2])
			hdr = 3
		}
		if pos+hdr+ln > len(raw) {
			break
		}
		val := raw[pos+hdr : pos+hdr+ln]
		if tag == 0xAC && len(val) >= 2 && val[0] == 0x80 {
			pLen := int(val[1])
			if 2+pLen <= len(val) {
				return string(val[2 : 2+pLen])
			}
		}
		pos += hdr + ln
	}
	return ""
}

// BuildAARE encodes an ACSE AARE (accepted=true => result 0, else 1).
func BuildAARE(accepted bool, maxPDU uint16) []byte {
	acn := berTLV(0xA1, berTLV(0x06, []byte{0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01}))
	resVal := byte(0) // accepted
	diag := byte(0)   // null
	if !accepted {
		resVal = 1 // rejected-permanent
		diag = 13  // authentication-failure
	}
	result := berTLV(0xA2, berTLV(0x02, []byte{resVal}))
	srcDiag := berTLV(0xA3, berTLV(0xA1, berTLV(0x02, []byte{diag})))
	initResp := []byte{
		TagInitiateResponse,
		0x00, // negotiated-qos absent
		0x06, // negotiated-dlms-version = 6
		0x5F, 0x1F, 0x04, 0x00, 0x00, 0x7E, 0x1F,
		byte(maxPDU >> 8), byte(maxPDU),
		0x00, 0x07, // vaa-name
	}
	userInfo := berTLV(0xBE, berTLV(0x04, initResp))
	var body []byte
	body = append(body, acn...)
	body = append(body, result...)
	body = append(body, srcDiag...)
	body = append(body, userInfo...)
	return berTLV(TagAARE, body)
}

func ParseAAREAccepted(raw []byte) bool {
	if len(raw) < 2 || raw[0] != TagAARE {
		return false
	}
	pos := 2
	if raw[1]&0x80 != 0 {
		pos = 2 + int(raw[1]&0x7F)
	}
	for pos+2 <= len(raw) {
		tag := raw[pos]
		ln := int(raw[pos+1])
		hdr := 2
		if raw[pos+1] == 0x81 && pos+3 <= len(raw) {
			ln = int(raw[pos+2])
			hdr = 3
		}
		if pos+hdr+ln > len(raw) {
			break
		}
		if tag == 0xA2 && ln >= 3 {
			return raw[pos+hdr+2] == 0
		}
		pos += hdr + ln
	}
	return false
}

func DescribeAPDU(apdu []byte) (fc, summary string) {
	if len(apdu) == 0 {
		return "EMPTY", ""
	}
	switch apdu[0] {
	case TagAARQ:
		return "AARQ", core.Tr("应用关联请求 (ACSE AARQ)", "Application Association Request (ACSE AARQ)")
	case TagAARE:
		return "AARE", fmt.Sprintf(core.Tr("应用关联应答 accepted=%v", "Application Association Response accepted=%v"), ParseAAREAccepted(apdu))
	case TagRLRQ:
		return "RLRQ", core.Tr("释放关联请求 (ACSE RLRQ)", "Release Request (ACSE RLRQ)")
	case TagRLRE:
		return "RLRE", core.Tr("释放关联应答 (ACSE RLRE)", "Release Response (ACSE RLRE)")
	case TagGetRequest:
		if len(apdu) >= 12 {
			var ob [6]byte
			copy(ob[:], apdu[5:11])
			return "GET-REQ", fmt.Sprintf("cls=%d obis=%s attr=%d", binary.BigEndian.Uint16(apdu[3:5]), FormatOBIS(ob), apdu[11])
		}
		return "GET-REQ", core.Tr("GET 请求", "GET request")
	case TagGetResponse:
		return "GET-RES", fmt.Sprintf(core.Tr("GET 应答 len=%d", "GET response len=%d"), len(apdu))
	case TagSetRequest:
		if len(apdu) >= 12 {
			var ob [6]byte
			copy(ob[:], apdu[5:11])
			return "SET-REQ", fmt.Sprintf("cls=%d obis=%s attr=%d", binary.BigEndian.Uint16(apdu[3:5]), FormatOBIS(ob), apdu[11])
		}
		return "SET-REQ", core.Tr("SET 请求", "SET request")
	case TagSetResponse:
		return "SET-RES", core.Tr("SET 应答", "SET response")
	case TagActionRequest:
		if len(apdu) >= 12 {
			var ob [6]byte
			copy(ob[:], apdu[5:11])
			return "ACT-REQ", fmt.Sprintf("cls=%d obis=%s method=%d", binary.BigEndian.Uint16(apdu[3:5]), FormatOBIS(ob), apdu[11])
		}
		return "ACT-REQ", core.Tr("ACTION 请求", "ACTION request")
	case TagActionResponse:
		return "ACT-RES", core.Tr("ACTION 应答", "ACTION response")
	case TagExceptionResponse:
		return "EXC", core.Tr("异常应答", "Exception response")
	default:
		return fmt.Sprintf("0x%02X", apdu[0]), fmt.Sprintf("len=%d", len(apdu))
	}
}
