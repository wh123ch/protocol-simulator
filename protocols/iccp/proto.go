package iccp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"protosim/core"
	"protosim/protocols/mms"
)

const (
	ProtocolID           = "iccp"
	DisplayName          = "ICCP (TASE.2)"
	ProtocolVersion      = "IEC 60870-6 (TASE.2)"
	DefaultPort          = 102
	DefaultTLSPort       = 3782
	ServerConfigFileName = "iccp-server.json"
	DefaultCertsDirName  = "iccp-certs"
	DefaultSBOTimeoutSec = 30
	MaxInfoBuffCapacity  = 16 * 1024 * 1024 // 16 MiB per IEC 60870-6-503
)

// Client / Server connection state strings.
const (
	StateStopped      = "stopped"
	StateConnected    = "connected"
	StateReconnecting = "reconnecting"
	StateDisconnected = "disconnected"
)

// TLS modes for IEC 62351-4 transport security.
const (
	TLSModeOff  = "off"
	TLSModeTLS  = "tls"
	TLSModeMTLS = "mtls"
)

// Well-known TASE.2 variable names.
const (
	VarTASE2Version        = "TASE.2_Version"
	VarLegacyTASE2Version  = "TASE2_Version"
	VarSupportedFeatures   = "Supported_Features"
	VarBilateralTableID    = "Bilateral_Table_ID"
	VarNextDSTransferSet   = "Next_DSTransfer_Set"
	VarTransferSetName     = "Transfer_Set_Name"
	VarTransferSetTime     = "Transfer_Set_Time_Stamp"
	VarDSConditionsDetect  = "DSConditions_Detected"
	VarEventCodeDetected   = "Event_Code_Detected"
	VarTransferReportACK   = "Transfer_Report_ACK"
	VarTransferReportNACK  = "Transfer_Report_NACK"
	VarIMTransferSet       = "IM_Transfer_Set"
	VarInfoMessHeader      = "Info_Mess_Header"
	InfoBuffPrefix         = "Info_Buff_"
)

// IEC 2014 TASE.2 version value {2000, 8}.
const (
	TASE2VersionMajor int64 = 2000
	TASE2VersionMinor int64 = 8
)

// IEC 60870-6-802:2014 DataFlags MSB-first masks (BIT STRING SIZE(8)).
// Verification vector from icsnpp-iccp-main: 0xAA => state=2, validity=suspect(2), source=entered(2), normal=true, tsq=false.
// Normal default value: 0x03 => state=0, validity=valid(0), source=telemetered(0), normal=true, tsq=true.
const (
	FlagStateMask    byte = 0xC0 // bits 0..1
	FlagStateShift        = 6
	FlagValidityMask byte = 0x30 // bits 2..3
	FlagValidityShft      = 4
	FlagSourceMask   byte = 0x0C // bits 4..5
	FlagSourceShift       = 2
	FlagNormalValue  byte = 0x02 // bit 6
	FlagTSQuality    byte = 0x01 // bit 7
	FlagNormalByte   byte = FlagNormalValue | FlagTSQuality // 0x03
)

// Validity codes (bits 2..3 of DataFlags).
const (
	ValidityValid   uint8 = 0
	ValidityHeld    uint8 = 1
	ValiditySuspect uint8 = 2
	ValidityInvalid uint8 = 3
)

// CurrentSource codes (bits 4..5 of DataFlags).
const (
	SourceTelemetered uint8 = 0
	SourceCalculated  uint8 = 1
	SourceEntered     uint8 = 2
	SourceEstimated   uint8 = 3
)

// State codes (bits 0..1 of DataFlags for Data_State*).
const (
	StateBetween uint8 = 0
	StateClosed  uint8 = 1
	StateOpen    uint8 = 2
	StateInvalid uint8 = 3
)

// StateSupplemental MSB-first masks (BIT STRING SIZE(8)).
// Verification vector from icsnpp-iccp-main: 0x6C => state=1, tag=2, expected=3, reserved=0.
const (
	SuppStateMask    byte = 0xC0
	SuppStateShift        = 6
	SuppTagMask      byte = 0x30
	SuppTagShift          = 4
	SuppExpectedMask byte = 0x0C
	SuppExpectedShft      = 2
	SuppReservedMask byte = 0x03
)

// DSConditions BIT STRING SIZE(5) MSB-first masks (unused=3, low 3 bits MUST be 0).
const (
	DSCondIntervalTimeout    byte = 0x80 // bit 0
	DSCondIntegrityTimeout   byte = 0x40 // bit 1
	DSCondObjectChange       byte = 0x20 // bit 2
	DSCondOperatorRequest    byte = 0x10 // bit 3
	DSCondOtherExternalEvent byte = 0x08 // bit 4
	DSCondValidMask          byte = 0xF8
)

// Tag values for Block 5 <dev>_TAG (BIT STRING SIZE(3), unused=5).
const (
	TagNone                uint8 = 0
	TagOpenAndCloseInhibit uint8 = 1
	TagCloseOnlyInhibit    uint8 = 2
	TagArmedBit            byte  = 0x20 // bit 2
)

// Supported_Features BIT STRING(12) MSB-first bits (2 bytes, unused=4).
const (
	FeatureBlock1  = 0  // 0x80 byte 0
	FeatureBlock2  = 1  // 0x40 byte 0
	FeatureBlock3  = 2  // 0x20 byte 0
	FeatureBlock4  = 3  // 0x10 byte 0
	FeatureBlock5  = 4  // 0x08 byte 0
	FeatureBlock11 = 10 // 0x20 byte 1
	FeatureBlock12 = 11 // 0x10 byte 1
)

// PointType enumerates all 20 standard IEC 60870-6-802 Data_* indication types.
const (
	TypeReal                          = "Data_Real"
	TypeDiscrete                      = "Data_Discrete"
	TypeState                         = "Data_State"
	TypeStateSupplemental             = "Data_StateSupplemental"
	TypeRealQ                         = "Data_RealQ"
	TypeDiscreteQ                     = "Data_DiscreteQ"
	TypeStateQ                        = "Data_StateQ"
	TypeStateSupplementalQ            = "Data_StateSupplementalQ"
	TypeRealQTimeTag                  = "Data_RealQTimeTag"
	TypeDiscreteQTimeTag              = "Data_DiscreteQTimeTag"
	TypeStateQTimeTag                 = "Data_StateQTimeTag"
	TypeStateSupplementalQTimeTag     = "Data_StateSupplementalQTimeTag"
	TypeRealExtended                  = "Data_RealExtended"
	TypeDiscreteExtended              = "Data_DiscreteExtended"
	TypeStateExtended                 = "Data_StateExtended"
	TypeStateSupplementalExtended     = "Data_StateSupplementalExtended"
	TypeRealQTimeTagExtended          = "Data_RealQTimeTagExtended"
	TypeDiscreteQTimeTagExtended      = "Data_DiscreteQTimeTagExtended"
	TypeStateQTimeTagExtended         = "Data_StateQTimeTagExtended"
	TypeStateSuppQTimeTagExtended     = "Data_StateSupplementalQTimeTagExtended"
)

// All20PointTypes lists every standardized IEC 60870-6-802 Data_* type in canonical order.
var All20PointTypes = []string{
	TypeReal,
	TypeDiscrete,
	TypeState,
	TypeStateSupplemental,
	TypeRealQ,
	TypeDiscreteQ,
	TypeStateQ,
	TypeStateSupplementalQ,
	TypeRealQTimeTag,
	TypeDiscreteQTimeTag,
	TypeStateQTimeTag,
	TypeStateSupplementalQTimeTag,
	TypeRealExtended,
	TypeDiscreteExtended,
	TypeStateExtended,
	TypeStateSupplementalExtended,
	TypeRealQTimeTagExtended,
	TypeDiscreteQTimeTagExtended,
	TypeStateQTimeTagExtended,
	TypeStateSuppQTimeTagExtended,
}

// Device control types (Block 5).
const (
	DevTypeCommand          = "Control_Command"
	DevTypeSetpointDiscrete = "Control_Setpoint_Discrete"
	DevTypeSetpointReal     = "Control_Setpoint_Real"
)

var infoBuffRegexp = regexp.MustCompile(`^Info_Buff_([1-9][0-9]{0,7})$`)

// ParseInfoBuffCapacity validates Info_Buff_XX naming and returns XX (1..16MiB).
func ParseInfoBuffCapacity(name string) (int, bool) {
	m := infoBuffRegexp.FindStringSubmatch(name)
	if len(m) != 2 {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 || n > MaxInfoBuffCapacity {
		return 0, false
	}
	return n, true
}

// CompatOptions configures wire-format compatibility switches.
type CompatOptions struct {
	LegacyVersionVar      bool `json:"compatLegacyVersionVar"`
	TwoFieldDataSetName   bool `json:"compatTwoFieldDataSetName"`
	AllowSingleByteStateQ bool `json:"allowSingleByteStateQ"`
}

// --- DataFlags & StateSupplemental ---

// DataFlags represents decoded IEC 2014 MSB-first TASE.2 DataFlags byte.
type DataFlags struct {
	State       uint8 `json:"state"`
	Validity    uint8 `json:"validity"`
	Source      uint8 `json:"source"`
	NormalValue bool  `json:"normalValue"`
	TSQuality   bool  `json:"tsQuality"`
}

func DecodeDataFlagsByte(b byte) DataFlags {
	return DataFlags{
		State:       (b & FlagStateMask) >> FlagStateShift,
		Validity:    (b & FlagValidityMask) >> FlagValidityShft,
		Source:      (b & FlagSourceMask) >> FlagSourceShift,
		NormalValue: (b & FlagNormalValue) != 0,
		TSQuality:   (b & FlagTSQuality) != 0,
	}
}

func (f DataFlags) Byte() byte {
	b := ((f.State & 0x03) << FlagStateShift) |
		((f.Validity & 0x03) << FlagValidityShft) |
		((f.Source & 0x03) << FlagSourceShift)
	if f.NormalValue {
		b |= FlagNormalValue
	}
	if f.TSQuality {
		b |= FlagTSQuality
	}
	return b
}

func (f DataFlags) Summary() string {
	return fmt.Sprintf("state=%s(%d) validity=%s(%d) src=%s(%d) normal=%v tsq=%v",
		StateName(f.State), f.State,
		ValidityName(f.Validity), f.Validity,
		SourceName(f.Source), f.Source,
		f.NormalValue, f.TSQuality,
	)
}

func StateName(v uint8) string {
	switch v & 0x03 {
	case StateBetween:
		return "BETWEEN"
	case StateClosed:
		return "CLOSED"
	case StateOpen:
		return "OPEN"
	default:
		return "INVALID"
	}
}

func ValidityName(v uint8) string {
	switch v & 0x03 {
	case ValidityValid:
		return "VALID"
	case ValidityHeld:
		return "HELD"
	case ValiditySuspect:
		return "SUSPECT"
	default:
		return "INVALID"
	}
}

func SourceName(v uint8) string {
	switch v & 0x03 {
	case SourceTelemetered:
		return "TELEMETERED"
	case SourceCalculated:
		return "CALCULATED"
	case SourceEntered:
		return "ENTERED"
	default:
		return "ESTIMATED"
	}
}

// StateSupplemental represents IEC 2014 MSB-first StateSupplemental byte.
type StateSupplemental struct {
	StateValue         uint8 `json:"stateValue"`
	TagValue           uint8 `json:"tagValue"`
	ExpectedStateValue uint8 `json:"expectedStateValue"`
	Reserved           uint8 `json:"reserved"`
}

func DecodeStateSupplementalByte(b byte) StateSupplemental {
	return StateSupplemental{
		StateValue:         (b & SuppStateMask) >> SuppStateShift,
		TagValue:           (b & SuppTagMask) >> SuppTagShift,
		ExpectedStateValue: (b & SuppExpectedMask) >> SuppExpectedShft,
		Reserved:           b & SuppReservedMask,
	}
}

func (s StateSupplemental) Byte() byte {
	return ((s.StateValue & 0x03) << SuppStateShift) |
		((s.TagValue & 0x03) << SuppTagShift) |
		((s.ExpectedStateValue & 0x03) << SuppExpectedShft) |
		(s.Reserved & 0x03)
}

func (s StateSupplemental) Summary() string {
	return fmt.Sprintf("state=%d tag=%d expected=%d reserved=%d",
		s.StateValue, s.TagValue, s.ExpectedStateValue, s.Reserved)
}

// ByteToBitString converts a single byte to an 8-char MSB-first '0'/'1' string.
func ByteToBitString(b byte) string {
	var out [8]byte
	for i := 0; i < 8; i++ {
		if b&(1<<uint(7-i)) != 0 {
			out[i] = '1'
		} else {
			out[i] = '0'
		}
	}
	return string(out[:])
}

// BitStringToByte decodes a '0'/'1' bitstring (up to 8 bits) into an MSB-first byte and bit count.
func BitStringToByte(bits string) (byte, int, error) {
	cleaned := strings.NewReplacer(" ", "", "_", "", "\t", "").Replace(bits)
	if len(cleaned) == 0 || len(cleaned) > 8 {
		return 0, 0, fmt.Errorf(core.Tr("位串长度非法: %d", "Invalid bit string length: %d"), len(cleaned))
	}
	var b byte
	for i, ch := range cleaned {
		switch ch {
		case '1':
			b |= 1 << uint(7-i)
		case '0':
		default:
			return 0, 0, fmt.Errorf(core.Tr("位串非法字符: %q", "Invalid bit string character: %q"), ch)
		}
	}
	return b, len(cleaned), nil
}

// DSConditionsToByte returns MSB-first byte for 5-bit DSConditions (low 3 bits = 0).
func EncodeDSConditionsDV(mask byte) mms.DataValue {
	clean := mask & DSCondValidMask
	return mms.DataValue{
		Type:   "bit-string",
		StrVal: ByteToBitString(clean)[:5],
	}
}

func DecodeDSConditionsDV(dv mms.DataValue) (byte, error) {
	if dv.Type != "bit-string" {
		return 0, errors.New(core.Tr("DSConditions 必须是 BIT STRING", "DSConditions must be a BIT STRING"))
	}
	cleaned := strings.NewReplacer(" ", "", "_", "").Replace(dv.StrVal)
	if len(cleaned) != 5 {
		return 0, fmt.Errorf(core.Tr("DSConditions 位宽应为 5，实际 %d", "DSConditions width must be 5, got %d"), len(cleaned))
	}
	b, _, err := BitStringToByte(cleaned)
	if err != nil {
		return 0, err
	}
	return b & DSCondValidMask, nil
}

func DSConditionsLabels(mask byte) []string {
	var labels []string
	if mask&DSCondIntervalTimeout != 0 {
		labels = append(labels, "interval-timeout")
	}
	if mask&DSCondIntegrityTimeout != 0 {
		labels = append(labels, "integrity-timeout")
	}
	if mask&DSCondObjectChange != 0 {
		labels = append(labels, "object-change")
	}
	if mask&DSCondOperatorRequest != 0 {
		labels = append(labels, "operator-request")
	}
	if mask&DSCondOtherExternalEvent != 0 {
		labels = append(labels, "other-external-event")
	}
	return labels
}

func TagName(v uint8) string {
	switch v {
	case TagNone:
		return "NO_TAG"
	case TagOpenAndCloseInhibit:
		return "OPEN_AND_CLOSE_INHIBIT"
	case TagCloseOnlyInhibit:
		return "CLOSE_ONLY_INHIBIT"
	default:
		return fmt.Sprintf("RESERVED(%d)", v)
	}
}

// EncodeSupportedFeatures builds the 2-byte BIT STRING(12) for Supported_Features.
func EncodeSupportedFeatures(blocks []int) mms.DataValue {
	var raw [2]byte
	hasB1 := false
	for _, b := range blocks {
		switch b {
		case 1:
			raw[0] |= 0x80
			hasB1 = true
		case 2:
			raw[0] |= 0x40
		case 3:
			raw[0] |= 0x20
		case 4:
			raw[0] |= 0x10
		case 5:
			raw[0] |= 0x08
		case 11:
			raw[1] |= 0x20
		case 12:
			raw[1] |= 0x10
		}
	}
	if !hasB1 {
		raw[0] |= 0x80 // Block 1 is mandatory
	}
	bs := ByteToBitString(raw[0]) + ByteToBitString(raw[1])[:4]
	return mms.DataValue{Type: "bit-string", StrVal: bs}
}

func DecodeSupportedFeatures(dv mms.DataValue) ([]int, string, error) {
	if dv.Type != "bit-string" {
		return nil, "", errors.New(core.Tr("Supported_Features 必须是 BIT STRING", "Supported_Features must be BIT STRING"))
	}
	cleaned := strings.NewReplacer(" ", "", "_", "").Replace(dv.StrVal)
	var blocks []int
	check := func(idx int, num int) {
		if idx < len(cleaned) && cleaned[idx] == '1' {
			blocks = append(blocks, num)
		}
	}
	check(FeatureBlock1, 1)
	check(FeatureBlock2, 2)
	check(FeatureBlock3, 3)
	check(FeatureBlock4, 4)
	check(FeatureBlock5, 5)
	check(FeatureBlock11, 11)
	check(FeatureBlock12, 12)
	parts := make([]string, 0, len(blocks))
	for _, b := range blocks {
		parts = append(parts, fmt.Sprintf("B%d", b))
	}
	return blocks, strings.Join(parts, ","), nil
}

// --- PointValue (covers all 20 Data_* types) ---

// PointValue stores a typed TASE.2 indication value plus metadata.
type PointValue struct {
	RealVal   float32 `json:"realVal,omitempty"`
	DiscVal   int32   `json:"discVal,omitempty"`
	StateVal  uint8   `json:"stateVal,omitempty"`  // 0..3
	SuppByte  byte    `json:"suppByte,omitempty"`  // StateSupplemental byte
	Flags     byte    `json:"flags"`               // IEC 2014 MSB-first DataFlags
	Timestamp int32   `json:"timestamp,omitempty"` // GMTBasedS UTC seconds
	TimeMs    int16   `json:"timeMs,omitempty"`    // 0..999 for QTimeTagExtended
	COV       uint16  `json:"cov,omitempty"`       // Change-of-value counter for *Extended
}

func IsValidPointType(tp string) bool {
	for _, t := range All20PointTypes {
		if t == tp {
			return true
		}
	}
	return false
}

func BaseFamilyOf(tp string) string {
	switch {
	case strings.HasPrefix(tp, "Data_Real"):
		return "real"
	case strings.HasPrefix(tp, "Data_Discrete"):
		return "discrete"
	case strings.HasPrefix(tp, "Data_StateSupplemental"):
		return "supp"
	case strings.HasPrefix(tp, "Data_State"):
		return "state"
	default:
		return "real"
	}
}

func makeFlagsWithState(state uint8, baseFlags byte) byte {
	return (baseFlags &^ FlagStateMask) | ((state & 0x03) << FlagStateShift)
}

func makeBits8DV(b byte) mms.DataValue {
	return mms.DataValue{Type: "bit-string", StrVal: ByteToBitString(b)}
}

func makeTSExtDV(sec int32, ms int16) mms.DataValue {
	if sec < 0 {
		sec = 0
	}
	if ms < 0 {
		ms = 0
	}
	if ms > 999 {
		ms = 999
	}
	return mms.DataValue{
		Type: "structure",
		Children: []mms.DataValue{
			{Type: "integer", IntVal: int64(sec)},
			{Type: "integer", IntVal: int64(ms)},
		},
	}
}

// EncodePointToMMS converts a typed TASE.2 PointValue to its strict IEC 2014 mms.DataValue.
func EncodePointToMMS(pointType string, v PointValue, forceBadQuality bool) mms.DataValue {
	flags := v.Flags
	if forceBadQuality {
		flags = (flags &^ FlagValidityMask) | (ValiditySuspect << FlagValidityShft)
	}
	ts := v.Timestamp
	if ts <= 0 {
		ts = int32(time.Now().UTC().Unix())
	}
	realDV := mms.DataValue{Type: "float32", FloatVal: float64(v.RealVal)}
	discDV := mms.DataValue{Type: "integer", IntVal: int64(v.DiscVal)}
	stateOnly := (v.StateVal & 0x03) << FlagStateShift
	stateAndFlags := makeFlagsWithState(v.StateVal, flags)
	suppDV := makeBits8DV(v.SuppByte)
	flagsDV := makeBits8DV(flags)
	tsDV := mms.DataValue{Type: "integer", IntVal: int64(ts)}
	tsExtDV := makeTSExtDV(ts, v.TimeMs)
	covDV := mms.DataValue{Type: "unsigned", UintVal: uint64(v.COV)}

	switch pointType {
	case TypeReal:
		return realDV
	case TypeDiscrete:
		return discDV
	case TypeState:
		return makeBits8DV(stateAndFlags)
	case TypeStateSupplemental:
		return suppDV

	case TypeRealQ:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{realDV, flagsDV}}
	case TypeDiscreteQ:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{discDV, flagsDV}}
	case TypeStateQ:
		// Strict IEC 2014: Structure { Bits8(state), Bits8(flags) }
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{makeBits8DV(stateOnly), flagsDV}}
	case TypeStateSupplementalQ:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{suppDV, flagsDV}}

	case TypeRealQTimeTag:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{realDV, tsDV, flagsDV}}
	case TypeDiscreteQTimeTag:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{discDV, tsDV, flagsDV}}
	case TypeStateQTimeTag:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{tsDV, makeBits8DV(stateAndFlags)}}
	case TypeStateSupplementalQTimeTag:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{suppDV, tsDV, flagsDV}}

	case TypeRealExtended:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{realDV, tsDV, flagsDV, covDV}}
	case TypeDiscreteExtended:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{discDV, tsDV, flagsDV, covDV}}
	case TypeStateExtended:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{tsDV, makeBits8DV(stateAndFlags), covDV}}
	case TypeStateSupplementalExtended:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{suppDV, tsDV, flagsDV, covDV}}

	case TypeRealQTimeTagExtended:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{realDV, tsExtDV, flagsDV}}
	case TypeDiscreteQTimeTagExtended:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{discDV, tsExtDV, flagsDV}}
	case TypeStateQTimeTagExtended:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{tsExtDV, makeBits8DV(stateAndFlags)}}
	case TypeStateSuppQTimeTagExtended:
		return mms.DataValue{Type: "structure", Children: []mms.DataValue{suppDV, tsExtDV, flagsDV}}
	default:
		return realDV
	}
}

// DecodeMMSPoint decodes an mms.DataValue into a typed PointValue according to pointType.
func DecodeMMSPoint(pointType string, dv mms.DataValue, compat CompatOptions) (PointValue, error) {
	pv := PointValue{Flags: FlagNormalByte}
	parseFlags := func(d mms.DataValue) (byte, error) {
		if d.Type != "bit-string" {
			return 0, errors.New(core.Tr("DataFlags 必须是 BIT STRING(8)", "DataFlags must be BIT STRING(8)"))
		}
		b, n, err := BitStringToByte(d.StrVal)
		if err != nil || n != 8 {
			return 0, fmt.Errorf(core.Tr("DataFlags 位宽应为 8，实际 %d", "DataFlags width must be 8, got %d"), n)
		}
		return b, nil
	}
	parseTSExt := func(d mms.DataValue) (int32, int16, error) {
		if d.Type != "structure" || len(d.Children) != 2 {
			return 0, 0, errors.New(core.Tr("TimeStampExtended 必须是 2 字段结构体", "TimeStampExtended must be a 2-field structure"))
		}
		sec := int32(d.Children[0].IntVal)
		ms := int16(d.Children[1].IntVal)
		if sec < 0 || ms < 0 || ms > 999 {
			return 0, 0, errors.New(core.Tr("TimeStampExtended 范围非法", "TimeStampExtended out of range"))
		}
		return sec, ms, nil
	}
	parseReal := func(d mms.DataValue) (float32, error) {
		if d.Type != "float32" && d.Type != "float64" {
			return 0, errors.New(core.Tr("期望 float32 类型", "Expected float32 value"))
		}
		return float32(d.FloatVal), nil
	}
	parseDisc := func(d mms.DataValue) (int32, error) {
		if d.Type != "integer" {
			return 0, errors.New(core.Tr("期望 integer 类型", "Expected integer value"))
		}
		return int32(d.IntVal), nil
	}

	switch pointType {
	case TypeReal:
		r, err := parseReal(dv)
		pv.RealVal = r
		return pv, err
	case TypeDiscrete:
		i, err := parseDisc(dv)
		pv.DiscVal = i
		return pv, err
	case TypeState:
		b, err := parseFlags(dv)
		pv.Flags = b
		pv.StateVal = (b & FlagStateMask) >> FlagStateShift
		return pv, err
	case TypeStateSupplemental:
		b, err := parseFlags(dv)
		pv.SuppByte = b
		pv.StateVal = (b & SuppStateMask) >> SuppStateShift
		return pv, err

	case TypeRealQ:
		if dv.Type != "structure" || len(dv.Children) != 2 {
			return pv, errors.New(core.Tr("Data_RealQ 需要 2 个字段", "Data_RealQ requires 2 fields"))
		}
		r, err := parseReal(dv.Children[0])
		if err != nil {
			return pv, err
		}
		f, err := parseFlags(dv.Children[1])
		pv.RealVal, pv.Flags = r, f
		return pv, err

	case TypeDiscreteQ:
		if dv.Type != "structure" || len(dv.Children) != 2 {
			return pv, errors.New(core.Tr("Data_DiscreteQ 需要 2 个字段", "Data_DiscreteQ requires 2 fields"))
		}
		i, err := parseDisc(dv.Children[0])
		if err != nil {
			return pv, err
		}
		f, err := parseFlags(dv.Children[1])
		pv.DiscVal, pv.Flags = i, f
		return pv, err

	case TypeStateQ:
		if dv.Type == "bit-string" && compat.AllowSingleByteStateQ {
			b, err := parseFlags(dv)
			pv.Flags = b
			pv.StateVal = (b & FlagStateMask) >> FlagStateShift
			return pv, err
		}
		if dv.Type != "structure" || len(dv.Children) != 2 {
			return pv, errors.New(core.Tr("Data_StateQ 需要 2 个 Bits8 字段", "Data_StateQ requires 2 Bits8 fields"))
		}
		sb, err := parseFlags(dv.Children[0])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[1])
		if err != nil {
			return pv, err
		}
		pv.StateVal = (sb & FlagStateMask) >> FlagStateShift
		pv.Flags = makeFlagsWithState(pv.StateVal, fb)
		return pv, nil

	case TypeStateSupplementalQ:
		if dv.Type != "structure" || len(dv.Children) != 2 {
			return pv, errors.New(core.Tr("Data_StateSupplementalQ 需要 2 个字段", "Data_StateSupplementalQ requires 2 fields"))
		}
		sb, err := parseFlags(dv.Children[0])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[1])
		pv.SuppByte, pv.StateVal, pv.Flags = sb, (sb&SuppStateMask)>>SuppStateShift, fb
		return pv, err

	case TypeRealQTimeTag:
		if dv.Type != "structure" || len(dv.Children) != 3 {
			return pv, errors.New(core.Tr("Data_RealQTimeTag 需要 3 个字段", "Data_RealQTimeTag requires 3 fields"))
		}
		r, err := parseReal(dv.Children[0])
		if err != nil {
			return pv, err
		}
		ts, err := parseDisc(dv.Children[1])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[2])
		pv.RealVal, pv.Timestamp, pv.Flags = r, ts, fb
		return pv, err

	case TypeDiscreteQTimeTag:
		if dv.Type != "structure" || len(dv.Children) != 3 {
			return pv, errors.New(core.Tr("Data_DiscreteQTimeTag 需要 3 个字段", "Data_DiscreteQTimeTag requires 3 fields"))
		}
		i, err := parseDisc(dv.Children[0])
		if err != nil {
			return pv, err
		}
		ts, err := parseDisc(dv.Children[1])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[2])
		pv.DiscVal, pv.Timestamp, pv.Flags = i, ts, fb
		return pv, err

	case TypeStateQTimeTag:
		if dv.Type != "structure" || len(dv.Children) != 2 {
			return pv, errors.New(core.Tr("Data_StateQTimeTag 需要 2 个字段", "Data_StateQTimeTag requires 2 fields"))
		}
		ts, err := parseDisc(dv.Children[0])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[1])
		pv.Timestamp, pv.Flags, pv.StateVal = ts, fb, (fb&FlagStateMask)>>FlagStateShift
		return pv, err

	case TypeStateSupplementalQTimeTag:
		if dv.Type != "structure" || len(dv.Children) != 3 {
			return pv, errors.New(core.Tr("Data_StateSupplementalQTimeTag 需要 3 个字段", "Data_StateSupplementalQTimeTag requires 3 fields"))
		}
		sb, err := parseFlags(dv.Children[0])
		if err != nil {
			return pv, err
		}
		ts, err := parseDisc(dv.Children[1])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[2])
		pv.SuppByte, pv.StateVal, pv.Timestamp, pv.Flags = sb, (sb&SuppStateMask)>>SuppStateShift, ts, fb
		return pv, err

	case TypeRealExtended:
		if dv.Type != "structure" || len(dv.Children) != 4 {
			return pv, errors.New(core.Tr("Data_RealExtended 需要 4 个字段", "Data_RealExtended requires 4 fields"))
		}
		r, err := parseReal(dv.Children[0])
		if err != nil {
			return pv, err
		}
		ts, err := parseDisc(dv.Children[1])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[2])
		if err != nil {
			return pv, err
		}
		if dv.Children[3].Type != "unsigned" {
			return pv, errors.New(core.Tr("COV 必须是 unsigned16", "COV must be unsigned16"))
		}
		pv.RealVal, pv.Timestamp, pv.Flags, pv.COV = r, ts, fb, uint16(dv.Children[3].UintVal)
		return pv, nil

	case TypeDiscreteExtended:
		if dv.Type != "structure" || len(dv.Children) != 4 {
			return pv, errors.New(core.Tr("Data_DiscreteExtended 需要 4 个字段", "Data_DiscreteExtended requires 4 fields"))
		}
		i, err := parseDisc(dv.Children[0])
		if err != nil {
			return pv, err
		}
		ts, err := parseDisc(dv.Children[1])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[2])
		if err != nil {
			return pv, err
		}
		if dv.Children[3].Type != "unsigned" {
			return pv, errors.New(core.Tr("COV 必须是 unsigned16", "COV must be unsigned16"))
		}
		pv.DiscVal, pv.Timestamp, pv.Flags, pv.COV = i, ts, fb, uint16(dv.Children[3].UintVal)
		return pv, nil

	case TypeStateExtended:
		if dv.Type != "structure" || len(dv.Children) != 3 {
			return pv, errors.New(core.Tr("Data_StateExtended 需要 3 个字段", "Data_StateExtended requires 3 fields"))
		}
		ts, err := parseDisc(dv.Children[0])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[1])
		if err != nil {
			return pv, err
		}
		if dv.Children[2].Type != "unsigned" {
			return pv, errors.New(core.Tr("COV 必须是 unsigned16", "COV must be unsigned16"))
		}
		pv.Timestamp, pv.Flags, pv.StateVal, pv.COV = ts, fb, (fb&FlagStateMask)>>FlagStateShift, uint16(dv.Children[2].UintVal)
		return pv, nil

	case TypeStateSupplementalExtended:
		if dv.Type != "structure" || len(dv.Children) != 4 {
			return pv, errors.New(core.Tr("Data_StateSupplementalExtended 需要 4 个字段", "Data_StateSupplementalExtended requires 4 fields"))
		}
		sb, err := parseFlags(dv.Children[0])
		if err != nil {
			return pv, err
		}
		ts, err := parseDisc(dv.Children[1])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[2])
		if err != nil {
			return pv, err
		}
		if dv.Children[3].Type != "unsigned" {
			return pv, errors.New(core.Tr("COV 必须是 unsigned16", "COV must be unsigned16"))
		}
		pv.SuppByte, pv.StateVal, pv.Timestamp, pv.Flags, pv.COV = sb, (sb&SuppStateMask)>>SuppStateShift, ts, fb, uint16(dv.Children[3].UintVal)
		return pv, nil

	case TypeRealQTimeTagExtended:
		if dv.Type != "structure" || len(dv.Children) != 3 {
			return pv, errors.New(core.Tr("Data_RealQTimeTagExtended 需要 3 个字段", "Data_RealQTimeTagExtended requires 3 fields"))
		}
		r, err := parseReal(dv.Children[0])
		if err != nil {
			return pv, err
		}
		sec, ms, err := parseTSExt(dv.Children[1])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[2])
		pv.RealVal, pv.Timestamp, pv.TimeMs, pv.Flags = r, sec, ms, fb
		return pv, err

	case TypeDiscreteQTimeTagExtended:
		if dv.Type != "structure" || len(dv.Children) != 3 {
			return pv, errors.New(core.Tr("Data_DiscreteQTimeTagExtended 需要 3 个字段", "Data_DiscreteQTimeTagExtended requires 3 fields"))
		}
		i, err := parseDisc(dv.Children[0])
		if err != nil {
			return pv, err
		}
		sec, ms, err := parseTSExt(dv.Children[1])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[2])
		pv.DiscVal, pv.Timestamp, pv.TimeMs, pv.Flags = i, sec, ms, fb
		return pv, err

	case TypeStateQTimeTagExtended:
		if dv.Type != "structure" || len(dv.Children) != 2 {
			return pv, errors.New(core.Tr("Data_StateQTimeTagExtended 需要 2 个字段", "Data_StateQTimeTagExtended requires 2 fields"))
		}
		sec, ms, err := parseTSExt(dv.Children[0])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[1])
		pv.Timestamp, pv.TimeMs, pv.Flags, pv.StateVal = sec, ms, fb, (fb&FlagStateMask)>>FlagStateShift
		return pv, err

	case TypeStateSuppQTimeTagExtended:
		if dv.Type != "structure" || len(dv.Children) != 3 {
			return pv, errors.New(core.Tr("Data_StateSupplementalQTimeTagExtended 需要 3 个字段", "Data_StateSupplementalQTimeTagExtended requires 3 fields"))
		}
		sb, err := parseFlags(dv.Children[0])
		if err != nil {
			return pv, err
		}
		sec, ms, err := parseTSExt(dv.Children[1])
		if err != nil {
			return pv, err
		}
		fb, err := parseFlags(dv.Children[2])
		pv.SuppByte, pv.StateVal, pv.Timestamp, pv.TimeMs, pv.Flags = sb, (sb&SuppStateMask)>>SuppStateShift, sec, ms, fb
		return pv, err
	}
	return pv, fmt.Errorf(core.Tr("不支持的 TASE.2 点类型: %s", "Unsupported TASE.2 point type: %s"), pointType)
}

// FormatPointSummary renders a concise value+quality summary for UI tables and logs.
func FormatPointSummary(pointType string, v PointValue) string {
	fam := BaseFamilyOf(pointType)
	var base string
	switch fam {
	case "real":
		base = strconv.FormatFloat(float64(v.RealVal), 'f', 2, 32)
	case "discrete":
		base = strconv.Itoa(int(v.DiscVal))
	case "state":
		base = fmt.Sprintf("%s(%d)", StateName(v.StateVal), v.StateVal)
	case "supp":
		ss := DecodeStateSupplementalByte(v.SuppByte)
		base = fmt.Sprintf("S=%d/T=%d/E=%d", ss.StateValue, ss.TagValue, ss.ExpectedStateValue)
	}
	if strings.Contains(pointType, "Q") || strings.Contains(pointType, "Extended") || pointType == TypeState {
		fl := DecodeDataFlagsByte(v.Flags)
		base += fmt.Sprintf(" [%s/%s]", ValidityName(fl.Validity), SourceName(fl.Source))
	}
	if strings.HasSuffix(pointType, "Extended") && !strings.Contains(pointType, "QTimeTagExtended") {
		base += fmt.Sprintf(" COV=%d", v.COV)
	}
	return base
}

// --- ObjectName 3-field / 2-field encoding for DSTS & Next_DSTransfer_Set ---

// EncodeTASE2ObjectName encodes {scope(uint8), domain, name} (strict 3-field) or {domain, name} (compat 2-field).
func EncodeTASE2ObjectName(on mms.ObjectName, twoField bool) mms.DataValue {
	if twoField {
		return mms.DataValue{
			Type: "structure",
			Children: []mms.DataValue{
				{Type: "visible-string", StrVal: on.DomainID},
				{Type: "visible-string", StrVal: on.ItemID},
			},
		}
	}
	var scope uint64 = 1
	if on.Scope == "vmd" || (on.Scope == "" && on.DomainID == "") {
		scope = 0
	}
	return mms.DataValue{
		Type: "structure",
		Children: []mms.DataValue{
			{Type: "unsigned", UintVal: scope},
			{Type: "visible-string", StrVal: on.DomainID},
			{Type: "visible-string", StrVal: on.ItemID},
		},
	}
}

func DecodeTASE2ObjectName(dv mms.DataValue, allowTwoField bool) (mms.ObjectName, bool, error) {
	if dv.Type != "structure" {
		return mms.ObjectName{}, false, errors.New(core.Tr("ObjectName 必须是 Structure", "ObjectName must be a Structure"))
	}
	if len(dv.Children) == 3 {
		if dv.Children[0].Type != "unsigned" || dv.Children[1].Type != "visible-string" || dv.Children[2].Type != "visible-string" {
			return mms.ObjectName{}, false, errors.New(core.Tr("3 字段 DataSetName 签名错误", "3-field DataSetName signature mismatch"))
		}
		sc := dv.Children[0].UintVal
		if sc > 1 {
			return mms.ObjectName{}, false, errors.New(core.Tr("DataSetName scope 非法 (仅允许 0/1)", "Invalid DataSetName scope (only 0/1 allowed)"))
		}
		scope := "domain"
		if sc == 0 {
			scope = "vmd"
		}
		return mms.ObjectName{
			Scope:    scope,
			DomainID: dv.Children[1].StrVal,
			ItemID:   dv.Children[2].StrVal,
		}, false, nil
	}
	if len(dv.Children) == 2 && allowTwoField {
		if dv.Children[0].Type != "visible-string" || dv.Children[1].Type != "visible-string" {
			return mms.ObjectName{}, true, errors.New(core.Tr("2 字段 DataSetName 签名错误", "2-field DataSetName signature mismatch"))
		}
		scope := "domain"
		if dv.Children[0].StrVal == "" {
			scope = "vmd"
		}
		return mms.ObjectName{
			Scope:    scope,
			DomainID: dv.Children[0].StrVal,
			ItemID:   dv.Children[1].StrVal,
		}, true, nil
	}
	return mms.ObjectName{}, false, fmt.Errorf(core.Tr("DataSetName 字段数非法: %d", "Invalid DataSetName field count: %d"), len(dv.Children))
}

// --- DSTransferSet 13-field codec (Block 2) ---

type DSTransferSetParams struct {
	DataSetName           mms.ObjectName `json:"dataSetName"`
	StartTime             int32          `json:"startTime"`
	Interval              int32          `json:"interval"`
	TLE                   int32          `json:"tle"`
	BufferTime            int32          `json:"bufferTime"`
	IntegrityCheck        int32          `json:"integrityCheck"`
	DSConditionsRequested byte           `json:"dsConditionsRequested"`
	BlockData             bool           `json:"blockData"`
	Critical              bool           `json:"critical"`
	RBE                   bool           `json:"rbe"`
	AllChangesReported    bool           `json:"allChangesReported"`
	Status                bool           `json:"status"`
	EventCodeRequested    int16          `json:"eventCodeRequested"`
}

func EncodeDSTransferSetDV(p DSTransferSetParams, twoField bool) mms.DataValue {
	return mms.DataValue{
		Type: "structure",
		Children: []mms.DataValue{
			EncodeTASE2ObjectName(p.DataSetName, twoField),
			{Type: "integer", IntVal: int64(p.StartTime)},
			{Type: "integer", IntVal: int64(p.Interval)},
			{Type: "integer", IntVal: int64(p.TLE)},
			{Type: "integer", IntVal: int64(p.BufferTime)},
			{Type: "integer", IntVal: int64(p.IntegrityCheck)},
			EncodeDSConditionsDV(p.DSConditionsRequested),
			{Type: "boolean", BoolVal: p.BlockData},
			{Type: "boolean", BoolVal: p.Critical},
			{Type: "boolean", BoolVal: p.RBE},
			{Type: "boolean", BoolVal: p.AllChangesReported},
			{Type: "boolean", BoolVal: p.Status},
			{Type: "integer", IntVal: int64(p.EventCodeRequested)},
		},
	}
}

func DecodeDSTransferSetDV(dv mms.DataValue, allowTwoField bool) (DSTransferSetParams, bool, error) {
	var p DSTransferSetParams
	if dv.Type != "structure" || len(dv.Children) != 13 {
		return p, false, fmt.Errorf(core.Tr("DSTransferSet 必须是 13 字段结构体，实际 %d", "DSTransferSet must be a 13-field structure, got %d"), len(dv.Children))
	}
	dsName, usedTwoField, err := DecodeTASE2ObjectName(dv.Children[0], allowTwoField)
	if err != nil {
		return p, usedTwoField, err
	}
	p.DataSetName = dsName
	for i := 1; i <= 5; i++ {
		if dv.Children[i].Type != "integer" || dv.Children[i].IntVal < 0 || dv.Children[i].IntVal > math.MaxInt32 {
			return p, usedTwoField, fmt.Errorf(core.Tr("DSTransferSet 定时字段[%d] 非法", "Invalid DSTransferSet timing field[%d]"), i)
		}
	}
	p.StartTime = int32(dv.Children[1].IntVal)
	p.Interval = int32(dv.Children[2].IntVal)
	p.TLE = int32(dv.Children[3].IntVal)
	p.BufferTime = int32(dv.Children[4].IntVal)
	p.IntegrityCheck = int32(dv.Children[5].IntVal)
	cond, err := DecodeDSConditionsDV(dv.Children[6])
	if err != nil {
		return p, usedTwoField, err
	}
	p.DSConditionsRequested = cond
	for i := 7; i <= 11; i++ {
		if dv.Children[i].Type != "boolean" {
			return p, usedTwoField, fmt.Errorf(core.Tr("DSTransferSet 布尔字段[%d] 类型错误", "DSTransferSet boolean field[%d] has wrong type"), i)
		}
	}
	p.BlockData = dv.Children[7].BoolVal
	p.Critical = dv.Children[8].BoolVal
	p.RBE = dv.Children[9].BoolVal
	p.AllChangesReported = dv.Children[10].BoolVal
	p.Status = dv.Children[11].BoolVal
	if dv.Children[12].Type != "integer" || dv.Children[12].IntVal < math.MinInt16 || dv.Children[12].IntVal > math.MaxInt16 {
		return p, usedTwoField, errors.New(core.Tr("DSTransferSet EventCodeRequested 必须是 int16", "DSTransferSet EventCodeRequested must be int16"))
	}
	p.EventCodeRequested = int16(dv.Children[12].IntVal)
	return p, usedTwoField, nil
}

// --- Block 5 Tag_Value (<dev>_TAG) ---

type TagState struct {
	Tag    uint8  `json:"tag"`   // 0..2
	Armed  bool   `json:"armed"` // bit 2 (0x20)
	Reason string `json:"reason"`
}

func EncodeTagValueDV(t TagState) (mms.DataValue, error) {
	if t.Tag > TagCloseOnlyInhibit {
		return mms.DataValue{}, fmt.Errorf(core.Tr("非法 Tag 值: %d (仅允许 0..2)", "Invalid Tag value: %d (only 0..2 allowed)"), t.Tag)
	}
	var b byte = (t.Tag & 0x03) << 6
	if t.Armed {
		b |= TagArmedBit
	}
	return mms.DataValue{
		Type: "structure",
		Children: []mms.DataValue{
			{Type: "bit-string", StrVal: ByteToBitString(b)[:3]},
			{Type: "visible-string", StrVal: t.Reason},
		},
	}, nil
}

func DecodeTagValueDV(dv mms.DataValue) (TagState, error) {
	var t TagState
	if dv.Type != "structure" || len(dv.Children) != 2 {
		return t, errors.New(core.Tr("Tag_Value 必须是 2 字段结构体 {BitString(3), VisibleString}", "Tag_Value must be {BitString(3), VisibleString}"))
	}
	if dv.Children[0].Type != "bit-string" || dv.Children[1].Type != "visible-string" {
		return t, errors.New(core.Tr("Tag_Value 字段类型错误", "Invalid Tag_Value field types"))
	}
	b, n, err := BitStringToByte(dv.Children[0].StrVal)
	if err != nil || n != 3 {
		return t, fmt.Errorf(core.Tr("Tag_Value Flags 位宽应为 3，实际 %d", "Tag_Value Flags width must be 3, got %d"), n)
	}
	tag := (b & 0xC0) >> 6
	if tag > TagCloseOnlyInhibit {
		return t, fmt.Errorf(core.Tr("Tag_Value 值保留/非法: %d", "Tag_Value reserved/invalid: %d"), tag)
	}
	t.Tag = tag
	t.Armed = (b & TagArmedBit) != 0
	t.Reason = dv.Children[1].StrVal
	if len(t.Reason) > 255 {
		t.Reason = t.Reason[:255]
	}
	return t, nil
}

// --- Block 4 Information Message Header & Buffer ---

type InfoMessHeader struct {
	InfoRef  int32 `json:"infoRef"`
	LocalRef int32 `json:"localRef"`
	MsgID    int32 `json:"msgId"`
	MsgSize  int32 `json:"msgSize"`
}

func EncodeInfoMessHeaderDV(h InfoMessHeader) mms.DataValue {
	return mms.DataValue{
		Type: "structure",
		Children: []mms.DataValue{
			{Type: "integer", IntVal: int64(h.InfoRef)},
			{Type: "integer", IntVal: int64(h.LocalRef)},
			{Type: "integer", IntVal: int64(h.MsgID)},
			{Type: "integer", IntVal: int64(h.MsgSize)},
		},
	}
}

func DecodeInfoMessHeaderDV(dv mms.DataValue) (InfoMessHeader, error) {
	var h InfoMessHeader
	if dv.Type != "structure" || len(dv.Children) != 4 {
		return h, errors.New(core.Tr("Info_Mess_Header 必须是 4 字段结构体", "Info_Mess_Header must be a 4-field structure"))
	}
	for i := 0; i < 4; i++ {
		if dv.Children[i].Type != "integer" || dv.Children[i].IntVal < math.MinInt32 || dv.Children[i].IntVal > math.MaxInt32 {
			return h, fmt.Errorf(core.Tr("Info_Mess_Header 字段[%d] 必须是 int32", "Info_Mess_Header field[%d] must be int32"), i)
		}
	}
	h.InfoRef = int32(dv.Children[0].IntVal)
	h.LocalRef = int32(dv.Children[1].IntVal)
	h.MsgID = int32(dv.Children[2].IntVal)
	h.MsgSize = int32(dv.Children[3].IntVal)
	return h, nil
}

// EncodeTASE2VersionDV returns {2000, 8}.
func EncodeTASE2VersionDV() mms.DataValue {
	return mms.DataValue{
		Type: "structure",
		Children: []mms.DataValue{
			{Type: "integer", IntVal: TASE2VersionMajor},
			{Type: "integer", IntVal: TASE2VersionMinor},
		},
	}
}

// DecodeTASE2VersionDV parses {major, minor}.
func DecodeTASE2VersionDV(dv mms.DataValue) (int64, int64, error) {
	if dv.Type != "structure" || len(dv.Children) != 2 {
		return 0, 0, errors.New(core.Tr("TASE.2_Version 必须是 2 字段结构体", "TASE.2_Version must be a 2-field structure"))
	}
	return dv.Children[0].IntVal, dv.Children[1].IntVal, nil
}

// IsSpecialReportMember checks the 4 Block 2 report special members.
func IsSpecialReportMember(name string) bool {
	switch name {
	case VarTransferSetName, VarTransferSetTime, VarDSConditionsDetect, VarEventCodeDetected:
		return true
	}
	return false
}

// IsProtocolInternalVar checks protocol control/discovery variables allowed by BLT whitelist.
func IsProtocolInternalVar(name string) bool {
	switch name {
	case VarTASE2Version, VarLegacyTASE2Version, VarSupportedFeatures, VarBilateralTableID,
		VarNextDSTransferSet, VarTransferSetName, VarTransferSetTime, VarDSConditionsDetect,
		VarEventCodeDetected, VarTransferReportACK, VarTransferReportNACK, VarIMTransferSet:
		return true
	}
	return strings.HasPrefix(name, "DSTransferSet")
}

// EncodeTimeOfDay6 encodes current UTC time into 6-byte MMS BinaryTime (TimeOfDay).
func EncodeTimeOfDay6(t time.Time) []byte {
	utc := t.UTC()
	epoch1984 := time.Date(1984, 1, 1, 0, 0, 0, 0, time.UTC)
	days := uint16(utc.Sub(epoch1984).Hours() / 24)
	ms := uint32((utc.Hour()*3600+utc.Minute()*60+utc.Second())*1000 + utc.Nanosecond()/1e6)
	var buf [6]byte
	binary.BigEndian.PutUint32(buf[0:4], ms)
	binary.BigEndian.PutUint16(buf[4:6], days)
	return buf[:]
}

// DecodeTimeOfDay decodes 4-byte or 6-byte MMS TimeOfDay.
func DecodeTimeOfDay(b []byte) string {
	if len(b) == 4 {
		return fmt.Sprintf("%dms", binary.BigEndian.Uint32(b[0:4]))
	}
	if len(b) == 6 {
		ms := binary.BigEndian.Uint32(b[0:4])
		days := binary.BigEndian.Uint16(b[4:6])
		t := time.Date(1984, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(days)*24*time.Hour + time.Duration(ms)*time.Millisecond)
		return t.Format("2006-01-02T15:04:05.000Z")
	}
	return mms.FormatHex(b)
}

func TruncStr(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max]
}
