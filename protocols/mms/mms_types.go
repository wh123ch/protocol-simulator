package mms

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

// Top-level MMSpdu context tags (mms.asn lines 45-61).
const (
	PDUConfirmedRequest  uint32 = 0
	PDUConfirmedResponse uint32 = 1
	PDUConfirmedError    uint32 = 2
	PDUUnconfirmed       uint32 = 3
	PDUReject            uint32 = 4
	PDUCancelRequest     uint32 = 5
	PDUCancelResponse    uint32 = 6
	PDUCancelError       uint32 = 7
	PDUInitiateRequest   uint32 = 8
	PDUInitiateResponse  uint32 = 9
	PDUInitiateError     uint32 = 10
	PDUConcludeRequest   uint32 = 11
	PDUConcludeResponse  uint32 = 12
	PDUConcludeError     uint32 = 13
)

// Confirmed service context tags (mms.asn lines 113-195).
const (
	SvcStatus                         uint32 = 0
	SvcGetNameList                    uint32 = 1
	SvcIdentify                       uint32 = 2
	SvcRead                           uint32 = 4
	SvcWrite                          uint32 = 5
	SvcGetVariableAccessAttributes    uint32 = 6
	SvcDefineNamedVariableList        uint32 = 11
	SvcGetNamedVariableListAttributes uint32 = 12
	SvcDeleteNamedVariableList        uint32 = 13
	SvcObtainFile                     uint32 = 46
	SvcFileOpen                       uint32 = 72
	SvcFileRead                       uint32 = 73
	SvcFileClose                      uint32 = 74
	SvcFileRename                     uint32 = 75
	SvcFileDelete                     uint32 = 76
	SvcFileDirectory                  uint32 = 77
)

// Unconfirmed service context tags (mms.asn lines 96-103).
const (
	UnconfInformationReport uint32 = 0
	UnconfUnsolicitedStatus uint32 = 1
)

// MMS ObjectClass values (mms.asn lines 802-816).
const (
	ObjClassNamedVariable     int64 = 0
	ObjClassNamedVariableList int64 = 2
	ObjClassDomain            int64 = 9
)

// DataAccessError values (mms.asn lines 1466-1480).
const (
	DAEObjectInvalidated       int64 = 0
	DAEHardwareFault           int64 = 1
	DAETemporarilyUnavailable  int64 = 2
	DAEObjectAccessDenied      int64 = 3
	DAEObjectUndefined         int64 = 4
	DAEInvalidAddress          int64 = 5
	DAETypeUnsupported         int64 = 6
	DAETypeInconsistent        int64 = 7
	DAEObjectAttrInconsistent  int64 = 8
	DAEObjectAccessUnsupported int64 = 9
	DAEObjectNonExistent       int64 = 10
	DAEObjectValueInvalid      int64 = 11
)

// ServiceError class tags (mms.asn lines 501-603).
const (
	ErrClassVMDState    uint32 = 0
	ErrClassAppRef      uint32 = 1
	ErrClassDefinition  uint32 = 2
	ErrClassResource    uint32 = 3
	ErrClassService     uint32 = 4
	ErrClassAccess      uint32 = 7
	ErrClassInitiate    uint32 = 8
	ErrClassConclude    uint32 = 9
	ErrClassFile        uint32 = 11
)

// File ServiceError codes (mms.asn lines 589-601).
const (
	FileErrOther               int64 = 0
	FileErrFilenameAmbiguous   int64 = 1
	FileErrFileBusy            int64 = 2
	FileErrFilenameSyntaxError int64 = 3
	FileErrContentTypeInvalid  int64 = 4
	FileErrPositionInvalid     int64 = 5
	FileErrFileAccessDenied    int64 = 6
	FileErrFileNonExistent     int64 = 7
	FileErrDuplicateFilename   int64 = 8
	FileErrInsufficientSpace   int64 = 9
)

func FileErrorName(code int64) string {
	switch code {
	case FileErrOther:
		return "other (0)"
	case FileErrFilenameAmbiguous:
		return "filename-ambiguous (1)"
	case FileErrFileBusy:
		return "file-busy (2)"
	case FileErrFilenameSyntaxError:
		return "filename-syntax-error (3)"
	case FileErrContentTypeInvalid:
		return "content-type-invalid (4)"
	case FileErrPositionInvalid:
		return "position-invalid (5)"
	case FileErrFileAccessDenied:
		return "file-access-denied (6)"
	case FileErrFileNonExistent:
		return "file-non-existent (7)"
	case FileErrDuplicateFilename:
		return "duplicate-filename (8)"
	case FileErrInsufficientSpace:
		return "insufficient-space-in-filestore (9)"
	default:
		return fmt.Sprintf("file-error (%d)", code)
	}
}

func ErrorClassName(cls uint32) string {
	switch cls {
	case ErrClassVMDState:
		return "vmd-state (0)"
	case ErrClassAppRef:
		return "application-reference (1)"
	case ErrClassDefinition:
		return "definition (2)"
	case ErrClassResource:
		return "resource (3)"
	case ErrClassService:
		return "service (4)"
	case ErrClassAccess:
		return "access (7)"
	case ErrClassInitiate:
		return "initiate (8)"
	case ErrClassConclude:
		return "conclude (9)"
	case ErrClassFile:
		return "file (11)"
	default:
		return fmt.Sprintf("class(%d)", cls)
	}
}

func DataAccessErrorName(code int64) string {
	switch code {
	case DAEObjectInvalidated:
		return "object-invalidated (0)"
	case DAEHardwareFault:
		return "hardware-fault (1)"
	case DAETemporarilyUnavailable:
		return "temporarily-unavailable (2)"
	case DAEObjectAccessDenied:
		return "object-access-denied (3)"
	case DAEObjectUndefined:
		return "object-undefined (4)"
	case DAEInvalidAddress:
		return "invalid-address (5)"
	case DAETypeUnsupported:
		return "type-unsupported (6)"
	case DAETypeInconsistent:
		return "type-inconsistent (7)"
	case DAEObjectAttrInconsistent:
		return "object-attribute-inconsistent (8)"
	case DAEObjectAccessUnsupported:
		return "object-access-unsupported (9)"
	case DAEObjectNonExistent:
		return "object-non-existent (10)"
	case DAEObjectValueInvalid:
		return "object-value-invalid (11)"
	default:
		return fmt.Sprintf("unknown-dae (%d)", code)
	}
}

func ServiceName(tag uint32) string {
	switch tag {
	case SvcStatus:
		return "Status"
	case SvcGetNameList:
		return "GetNameList"
	case SvcIdentify:
		return "Identify"
	case SvcRead:
		return "Read"
	case SvcWrite:
		return "Write"
	case SvcGetVariableAccessAttributes:
		return "GetVariableAccessAttributes"
	case SvcDefineNamedVariableList:
		return "DefineNamedVariableList"
	case SvcGetNamedVariableListAttributes:
		return "GetNamedVariableListAttributes"
	case SvcDeleteNamedVariableList:
		return "DeleteNamedVariableList"
	case SvcObtainFile:
		return "ObtainFile"
	case SvcFileOpen:
		return "FileOpen"
	case SvcFileRead:
		return "FileRead"
	case SvcFileClose:
		return "FileClose"
	case SvcFileRename:
		return "FileRename"
	case SvcFileDelete:
		return "FileDelete"
	case SvcFileDirectory:
		return "FileDirectory"
	default:
		return fmt.Sprintf("Service[%d]", tag)
	}
}

// FileAttributes represents MMS FileAttributes (sizeOfFile, optional lastModified GeneralizedTime).
type FileAttributes struct {
	SizeOfFile   uint64 `json:"sizeOfFile"`
	LastModified string `json:"lastModified,omitempty"`
}

// FileDirectoryEntry represents one entry returned by FileDirectory.
type FileDirectoryEntry struct {
	FileName     string `json:"fileName"`
	SizeOfFile   uint64 `json:"sizeOfFile"`
	LastModified string `json:"lastModified,omitempty"`
}

func ObjectClassName(cls int64) string {
	switch cls {
	case ObjClassNamedVariable:
		return "namedVariable (0)"
	case ObjClassNamedVariableList:
		return "namedVariableList (2)"
	case ObjClassDomain:
		return "domain (9)"
	default:
		return fmt.Sprintf("class(%d)", cls)
	}
}

// ObjectName represents an MMS ObjectName (vmd-specific, domain-specific, or aa-specific).
type ObjectName struct {
	Scope    string `json:"scope"` // "vmd" | "domain" | "aa"
	DomainID string `json:"domainId,omitempty"`
	ItemID   string `json:"itemId"`
}

func (o ObjectName) String() string {
	if o.Scope == "domain" && o.DomainID != "" {
		return o.DomainID + "/" + o.ItemID
	}
	if o.Scope == "aa" {
		return "AA:" + o.ItemID
	}
	return o.ItemID
}

func (o ObjectName) Equal(other ObjectName) bool {
	s1 := o.Scope
	if s1 == "" {
		if o.DomainID != "" {
			s1 = "domain"
		} else {
			s1 = "vmd"
		}
	}
	s2 := other.Scope
	if s2 == "" {
		if other.DomainID != "" {
			s2 = "domain"
		} else {
			s2 = "vmd"
		}
	}
	return s1 == s2 && o.DomainID == other.DomainID && o.ItemID == other.ItemID
}

func EncodeObjectName(o ObjectName) []byte {
	scope := o.Scope
	if scope == "" {
		if o.DomainID != "" {
			scope = "domain"
		} else {
			scope = "vmd"
		}
	}
	switch scope {
	case "domain":
		return EncodeContext(1, true, EncodeConcat(
			EncodeUniversal(TagVisibleString, false, []byte(o.DomainID)),
			EncodeUniversal(TagVisibleString, false, []byte(o.ItemID)),
		))
	case "aa":
		return EncodeContext(2, false, []byte(o.ItemID))
	default:
		return EncodeContext(0, false, []byte(o.ItemID))
	}
}

func DecodeObjectName(tlv TLV) (ObjectName, error) {
	if tlv.Class != ClassContext {
		return ObjectName{}, fmt.Errorf(core.Tr("ObjectName 标签类别错误: 0x%X", "Invalid ObjectName tag class: 0x%X"), tlv.TagBytes)
	}
	switch tlv.Number {
	case 0:
		return ObjectName{Scope: "vmd", ItemID: string(tlv.Value)}, nil
	case 1:
		fields, err := DecodeAllTLVs(tlv.Value)
		if err != nil || len(fields) < 2 {
			return ObjectName{}, errors.New(core.Tr("domain-specific ObjectName 格式错误", "Invalid domain-specific ObjectName format"))
		}
		return ObjectName{
			Scope:    "domain",
			DomainID: string(fields[0].Value),
			ItemID:   string(fields[1].Value),
		}, nil
	case 2:
		return ObjectName{Scope: "aa", ItemID: string(tlv.Value)}, nil
	default:
		return ObjectName{}, fmt.Errorf(core.Tr("未知 ObjectName scope tag: %d", "Unknown ObjectName scope tag: %d"), tlv.Number)
	}
}

// DataValue is a JSON-serializable representation of an MMS Data CHOICE value (mms.asn lines 1484-1504).
type DataValue struct {
	Type     string      `json:"type"`
	BoolVal  bool        `json:"boolVal,omitempty"`
	IntVal   int64       `json:"intVal,omitempty"`
	UintVal  uint64      `json:"uintVal,omitempty"`
	FloatVal float64     `json:"floatVal,omitempty"`
	StrVal   string      `json:"strVal,omitempty"`
	Children []DataValue `json:"children,omitempty"`
}

func EncodeData(v DataValue) ([]byte, error) {
	return encodeDataDepth(v, 0)
}

func encodeDataDepth(v DataValue, depth int) ([]byte, error) {
	if depth > maxBERDepth {
		return nil, errors.New(core.Tr("MMS Data 嵌套层数超出限制", "MMS Data nesting depth exceeds limit"))
	}
	switch v.Type {
	case "array":
		var parts [][]byte
		for _, ch := range v.Children {
			b, err := encodeDataDepth(ch, depth+1)
			if err != nil {
				return nil, err
			}
			parts = append(parts, b)
		}
		return EncodeContext(1, true, EncodeConcat(parts...)), nil
	case "structure":
		var parts [][]byte
		for _, ch := range v.Children {
			b, err := encodeDataDepth(ch, depth+1)
			if err != nil {
				return nil, err
			}
			parts = append(parts, b)
		}
		return EncodeContext(2, true, EncodeConcat(parts...)), nil
	case "boolean":
		return EncodeContext(3, false, EncodeBool(v.BoolVal)), nil
	case "bit-string":
		bs, err := EncodeBitString(v.StrVal)
		if err != nil {
			return nil, err
		}
		return EncodeContext(4, false, bs), nil
	case "integer":
		return EncodeContext(5, false, EncodeInt(v.IntVal)), nil
	case "unsigned":
		return EncodeContext(6, false, EncodeUint(v.UintVal)), nil
	case "float32":
		return EncodeContext(7, false, EncodeMMSFloat32(float32(v.FloatVal))), nil
	case "float64":
		return EncodeContext(7, false, EncodeMMSFloat64(v.FloatVal)), nil
	case "octet-string":
		raw, err := ParseHexString(v.StrVal)
		if err != nil {
			raw = []byte{}
		}
		return EncodeContext(9, false, raw), nil
	case "visible-string":
		return EncodeContext(10, false, []byte(v.StrVal)), nil
	case "binary-time":
		return EncodeContext(12, false, encodeBinaryTime(v.StrVal)), nil
	case "bcd":
		return EncodeContext(13, false, EncodeInt(v.IntVal)), nil
	case "obj-id":
		oid, err := EncodeOID(v.StrVal)
		if err != nil {
			return nil, err
		}
		return EncodeContext(15, false, oid), nil
	case "mms-string":
		return EncodeContext(16, false, []byte(v.StrVal)), nil
	case "utc-time":
		t := time.Now().UTC()
		if v.StrVal != "" {
			if parsed, err := time.Parse(time.RFC3339Nano, v.StrVal); err == nil {
				t = parsed
			} else if parsed, err := time.Parse("2006-01-02 15:04:05", v.StrVal); err == nil {
				t = parsed.UTC()
			}
		}
		return EncodeContext(17, false, EncodeUtcTime(t)), nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的 MMS Data 类型: %q", "Unsupported MMS Data type: %q"), v.Type)
	}
}

func encodeBinaryTime(str string) []byte {
	t := time.Now().UTC()
	if str != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, str); err == nil {
			t = parsed.UTC()
		}
	}
	epoch1984 := time.Date(1984, 1, 1, 0, 0, 0, 0, time.UTC)
	days := uint16(t.Sub(epoch1984).Hours() / 24)
	ms := uint32((t.Hour()*3600+t.Minute()*60+t.Second())*1000 + t.Nanosecond()/1e6)
	var buf [6]byte
	binary.BigEndian.PutUint32(buf[0:4], ms)
	binary.BigEndian.PutUint16(buf[4:6], days)
	return buf[:]
}

func decodeBinaryTime(b []byte) string {
	if len(b) == 4 {
		ms := binary.BigEndian.Uint32(b[0:4])
		return fmt.Sprintf("%dms", ms)
	}
	if len(b) == 6 {
		ms := binary.BigEndian.Uint32(b[0:4])
		days := binary.BigEndian.Uint16(b[4:6])
		t := time.Date(1984, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(days)*24*time.Hour + time.Duration(ms)*time.Millisecond)
		return t.Format("2006-01-02T15:04:05.000Z")
	}
	return FormatHex(b)
}

func DecodeData(tlv TLV) (DataValue, error) {
	return decodeDataDepth(tlv, 0)
}

func decodeDataDepth(tlv TLV, depth int) (DataValue, error) {
	if depth > maxBERDepth {
		return DataValue{}, errors.New(core.Tr("MMS Data 嵌套层数超出限制", "MMS Data nesting depth exceeds limit"))
	}
	if tlv.Class != ClassContext {
		return DataValue{}, fmt.Errorf(core.Tr("MMS Data 标签类别错误: 0x%X", "Invalid MMS Data tag class: 0x%X"), tlv.TagBytes)
	}
	switch tlv.Number {
	case 1, 2:
		items, err := DecodeAllTLVs(tlv.Value)
		if err != nil {
			return DataValue{}, err
		}
		children := make([]DataValue, 0, len(items))
		for _, it := range items {
			dv, err := decodeDataDepth(it, depth+1)
			if err != nil {
				return DataValue{}, err
			}
			children = append(children, dv)
		}
		tp := "array"
		if tlv.Number == 2 {
			tp = "structure"
		}
		return DataValue{Type: tp, Children: children}, nil
	case 3:
		return DataValue{Type: "boolean", BoolVal: DecodeBool(tlv.Value)}, nil
	case 4:
		bits, _, err := DecodeBitString(tlv.Value)
		if err != nil {
			return DataValue{}, err
		}
		return DataValue{Type: "bit-string", StrVal: bits}, nil
	case 5:
		return DataValue{Type: "integer", IntVal: DecodeInt(tlv.Value)}, nil
	case 6:
		return DataValue{Type: "unsigned", UintVal: DecodeUint(tlv.Value)}, nil
	case 7:
		f, bits, err := DecodeMMSFloat(tlv.Value)
		if err != nil {
			return DataValue{}, err
		}
		tp := "float32"
		if bits == 64 {
			tp = "float64"
		}
		return DataValue{Type: tp, FloatVal: f}, nil
	case 9:
		return DataValue{Type: "octet-string", StrVal: FormatHex(tlv.Value)}, nil
	case 10:
		return DataValue{Type: "visible-string", StrVal: string(tlv.Value)}, nil
	case 12:
		return DataValue{Type: "binary-time", StrVal: decodeBinaryTime(tlv.Value)}, nil
	case 13:
		return DataValue{Type: "bcd", IntVal: DecodeInt(tlv.Value)}, nil
	case 15:
		oid, err := DecodeOID(tlv.Value)
		if err != nil {
			return DataValue{}, err
		}
		return DataValue{Type: "obj-id", StrVal: oid}, nil
	case 16:
		return DataValue{Type: "mms-string", StrVal: string(tlv.Value)}, nil
	case 17:
		s, err := DecodeUtcTime(tlv.Value)
		if err != nil {
			return DataValue{Type: "utc-time", StrVal: FormatHex(tlv.Value)}, nil
		}
		return DataValue{Type: "utc-time", StrVal: s}, nil
	default:
		return DataValue{}, fmt.Errorf(core.Tr("未知 MMS Data tag: [%d]", "Unknown MMS Data tag: [%d]"), tlv.Number)
	}
}

// EncodeTypeSpec builds an ASN.1 TypeSpecification matching v (for GetVariableAccessAttributes).
func EncodeTypeSpec(v DataValue) []byte {
	switch v.Type {
	case "array":
		var elem []byte
		if len(v.Children) > 0 {
			elem = EncodeTypeSpec(v.Children[0])
		} else {
			elem = EncodeContext(3, false, nil)
		}
		return EncodeContext(1, true, EncodeConcat(
			EncodeContext(0, false, EncodeBool(false)),
			EncodeContext(1, false, EncodeUint(uint64(len(v.Children)))),
			EncodeContext(2, true, elem),
		))
	case "structure":
		var comps [][]byte
		for i, ch := range v.Children {
			comp := EncodeSeq(
				EncodeContext(0, false, []byte(fmt.Sprintf("c%d", i))),
				EncodeContext(1, true, EncodeTypeSpec(ch)),
			)
			comps = append(comps, comp)
		}
		return EncodeContext(2, true, EncodeConcat(
			EncodeContext(0, false, EncodeBool(false)),
			EncodeContext(1, true, EncodeConcat(comps...)),
		))
	case "boolean":
		return EncodeContext(3, false, nil)
	case "bit-string":
		return EncodeContext(4, false, EncodeInt(int64(len(v.StrVal))))
	case "integer":
		return EncodeContext(5, false, EncodeUint(32))
	case "unsigned":
		return EncodeContext(6, false, EncodeUint(32))
	case "float32":
		return EncodeContext(7, true, EncodeConcat(
			EncodeContext(0, false, EncodeUint(24)),
			EncodeContext(1, false, EncodeUint(8)),
		))
	case "float64":
		return EncodeContext(7, true, EncodeConcat(
			EncodeContext(0, false, EncodeUint(53)),
			EncodeContext(1, false, EncodeUint(11)),
		))
	case "octet-string":
		return EncodeContext(9, false, EncodeInt(64))
	case "visible-string":
		return EncodeContext(10, false, EncodeInt(64))
	case "binary-time":
		return EncodeContext(12, false, EncodeBool(true))
	case "bcd":
		return EncodeContext(13, false, EncodeUint(8))
	case "obj-id":
		return EncodeContext(15, false, nil)
	case "mms-string":
		return EncodeContext(16, false, EncodeInt(64))
	case "utc-time":
		return EncodeContext(17, false, nil)
	default:
		return EncodeContext(3, false, nil)
	}
}

// DecodeTypeSpec summarizes a TypeSpecification TLV into a readable string.
func DecodeTypeSpec(tlv TLV) string {
	switch tlv.Number {
	case 1:
		return "array"
	case 2:
		return "structure"
	case 3:
		return "boolean"
	case 4:
		return fmt.Sprintf("bit-string(%d)", DecodeInt(tlv.Value))
	case 5:
		return fmt.Sprintf("integer(%d)", DecodeUint(tlv.Value))
	case 6:
		return fmt.Sprintf("unsigned(%d)", DecodeUint(tlv.Value))
	case 7:
		return "floating-point"
	case 9:
		return fmt.Sprintf("octet-string(%d)", DecodeInt(tlv.Value))
	case 10:
		return fmt.Sprintf("visible-string(%d)", DecodeInt(tlv.Value))
	case 12:
		return "binary-time"
	case 13:
		return "bcd"
	case 15:
		return "obj-id"
	case 16:
		return fmt.Sprintf("mms-string(%d)", DecodeInt(tlv.Value))
	case 17:
		return "utc-time"
	default:
		return fmt.Sprintf("type[%d]", tlv.Number)
	}
}

// FormatDataValue renders a concise human-readable summary of a DataValue.
func FormatDataValue(v DataValue) string {
	switch v.Type {
	case "boolean":
		return strconv.FormatBool(v.BoolVal)
	case "bit-string":
		return "b'" + v.StrVal + "'"
	case "integer", "bcd":
		return strconv.FormatInt(v.IntVal, 10)
	case "unsigned":
		return strconv.FormatUint(v.UintVal, 10)
	case "float32", "float64":
		return strconv.FormatFloat(v.FloatVal, 'f', -1, 64)
	case "visible-string", "mms-string", "utc-time", "binary-time", "obj-id":
		return v.StrVal
	case "octet-string":
		return v.StrVal
	case "array", "structure":
		parts := make([]string, len(v.Children))
		for i, ch := range v.Children {
			parts[i] = FormatDataValue(ch)
		}
		if v.Type == "array" {
			return "[" + strings.Join(parts, ", ") + "]"
		}
		return "{" + strings.Join(parts, ", ") + "}"
	default:
		return v.Type
	}
}

// AccessResult represents one item of Read-Response or InformationReport.
type AccessResult struct {
	OK        bool       `json:"ok"`
	ErrorCode int64      `json:"errorCode,omitempty"`
	ErrorName string     `json:"errorName,omitempty"`
	Value     *DataValue `json:"value,omitempty"`
}

// WriteResult represents one item of Write-Response.
type WriteResult struct {
	OK        bool   `json:"ok"`
	ErrorCode int64  `json:"errorCode,omitempty"`
	ErrorName string `json:"errorName,omitempty"`
}
