package iec103

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"protosim/core"
)

// ASDU codec errors.
var (
	ErrASDUShort    = errors.New("iec103: ASDU truncated")
	ErrASDUTrailing = errors.New("iec103: trailing octets in ASDU")
	ErrASDUInvalid  = errors.New("iec103: invalid ASDU field")
	ErrASDUTooLong  = errors.New("iec103: ASDU exceeds 253 bytes")
)

const (
	ASDUHeaderSize = 6 // TypeID(1) + VSQ(1) + COT(1) + CA(1) + FUN(1) + INF(1)
	VSQSingle      = byte(0x81)
	CAGlobal       = uint8(255)

	MaxMeasurands1    = 4
	MaxMeasurands2    = 9
	MaxMeasurandsWire = 127
	MaxDisturbances   = 8
	MaxTagsPerASDU    = 25
	MaxValuesPerASDU  = 25
	MaxCounted        = 63
)

// Type identifications of the compatible range (IEC 60870-5-103 tables 3 & 4).
const (
	TypeTimeTagged        uint8 = 1  // Time-tagged message (monitor)
	TypeRelTimeTagged     uint8 = 2  // Time-tagged message with relative time (monitor)
	TypeMeasurands1       uint8 = 3  // Measurands I (monitor)
	TypeRelTimeMeasurand  uint8 = 4  // Time-tagged measurand with relative time (monitor)
	TypeIdentification    uint8 = 5  // Identification (monitor)
	TypeTimeSync          uint8 = 6  // Time synchronization (both)
	TypeGIInit            uint8 = 7  // General interrogation (control)
	TypeGITermination     uint8 = 8  // General interrogation termination (monitor)
	TypeMeasurands2       uint8 = 9  // Measurands II (monitor)
	TypeGenericData       uint8 = 10 // Generic data (both)
	TypeGenericIdent      uint8 = 11 // Generic identification (monitor)
	TypeGeneralCommand    uint8 = 20 // General command (control)
	TypeGenericCommand    uint8 = 21 // Generic command (control)
	TypeDisturbanceList   uint8 = 23 // List of recorded disturbances (monitor)
	TypeDisturbanceOrder  uint8 = 24 // Order for disturbance data transmission (control)
	TypeDisturbanceAck    uint8 = 25 // Acknowledgement for disturbance data transmission (control)
	TypeDisturbanceReady  uint8 = 26 // Ready for transmission of disturbance data (monitor)
	TypeChannelReady      uint8 = 27 // Ready for transmission of a channel (monitor)
	TypeTagsReady         uint8 = 28 // Ready for transmission of tags (monitor)
	TypeTags              uint8 = 29 // Transmission of tags (monitor)
	TypeDisturbanceValues uint8 = 30 // Transmission of disturbance values (monitor)
	TypeEndOfTransmission uint8 = 31 // End of transmission (monitor)
)

// Causes of transmission (tables 5 & 6).
const (
	CauseSpontaneous        uint8 = 1
	CauseCyclic             uint8 = 2
	CauseResetFCB           uint8 = 3
	CauseResetCU            uint8 = 4
	CauseStartRestart       uint8 = 5
	CausePowerOn            uint8 = 6
	CauseTestMode           uint8 = 7
	CauseTimeSync           uint8 = 8
	CauseGI                 uint8 = 9
	CauseGITermination      uint8 = 10
	CauseLocalOperation     uint8 = 11
	CauseRemoteOperation    uint8 = 12
	CauseCommandAck         uint8 = 20 // Control: general command; Monitor: positive ACK
	CauseCommandNack        uint8 = 21 // Monitor: negative ACK
	CauseDisturbanceData    uint8 = 31
	CauseGenericWriteAck    uint8 = 40 // Control: generic write; Monitor: positive ACK
	CauseGenericWriteNack   uint8 = 41
	CauseGenericReadValid   uint8 = 42 // Control: generic read; Monitor: valid response
	CauseGenericReadInvalid uint8 = 43
	CauseGenericWriteConf   uint8 = 44
)

// Function types (table 7).
const (
	FunDistance        uint8 = 128
	FunOvercurrent     uint8 = 160
	FunTransformerDiff uint8 = 176
	FunLineDiff        uint8 = 192
	FunGeneric         uint8 = 254
	FunGlobal          uint8 = 255
)

// Standard information numbers (tables 8..18).
const (
	InfGIEnd             uint8 = 0
	InfTimeSync          uint8 = 0
	InfResetFCB          uint8 = 2
	InfResetCU           uint8 = 3
	InfStartRestart      uint8 = 4
	InfPowerOn           uint8 = 5
	InfAutoRecloser      uint8 = 16
	InfTeleprotection    uint8 = 17
	InfProtectionActive  uint8 = 18
	InfLEDReset          uint8 = 19
	InfMonitorBlocked    uint8 = 20
	InfTestMode          uint8 = 21
	InfLocalParamSet     uint8 = 22
	InfChar1             uint8 = 23
	InfChar2             uint8 = 24
	InfChar3             uint8 = 25
	InfChar4             uint8 = 26
	InfTripCircuitSup    uint8 = 36
	InfGroupWarning      uint8 = 46
	InfGroupAlarm        uint8 = 47
	InfStartL1           uint8 = 64
	InfStartL2           uint8 = 65
	InfStartL3           uint8 = 66
	InfStartN            uint8 = 67
	InfGeneralTrip       uint8 = 68
	InfTripL1            uint8 = 69
	InfTripL2            uint8 = 70
	InfTripL3            uint8 = 71
	InfFaultLocation     uint8 = 73
	InfZone1             uint8 = 78
	InfGeneralStart      uint8 = 84
	InfTripOvercurrent1  uint8 = 90
	InfTripOvercurrent2  uint8 = 91
	InfMeasurandsI       uint8 = 144
	InfMeasurandsIV      uint8 = 145
	InfMeasurandsIVPQ    uint8 = 146
	InfMeasurandsINVEN   uint8 = 147
	InfMeasurandsIVPQf   uint8 = 148
	InfReadHeadings      uint8 = 240
	InfReadGroup         uint8 = 241
	InfReadDirectory     uint8 = 243
	InfReadEntry         uint8 = 244
	InfGenericGI         uint8 = 245
	InfWriteEntry        uint8 = 248
	InfWriteConfirm      uint8 = 249
	InfWriteExecute      uint8 = 250
	InfWriteAbort        uint8 = 251
)

// Double-point information / double command (clause 7.2.6.4/5).
const (
	DPIOff uint8 = 1
	DPIOn  uint8 = 2
)

// Compatibility levels (COL).
const (
	COLWithoutGeneric uint8 = 2
	COLWithGeneric    uint8 = 3
)

// Kind of description (KOD, clause 7.2.6.34).
const (
	KODNone           uint8 = 0
	KODActualValue    uint8 = 1
	KODDefaultValue   uint8 = 2
	KODRange          uint8 = 3
	KODPrecision      uint8 = 5
	KODFactor         uint8 = 6
	KODReference      uint8 = 7
	KODEnumeration    uint8 = 8
	KODDimension      uint8 = 9
	KODDescription    uint8 = 10
	KODPassword       uint8 = 12
	KODReadOnly       uint8 = 13
	KODWriteOnly      uint8 = 14
	KODFunInf         uint8 = 19
	KODEvent          uint8 = 20
	KODTextArray      uint8 = 21
	KODValueArray     uint8 = 22
	KODRelatedEntries uint8 = 23
)

// Generic data types (DATATYPE, clause 7.2.6.32).
const (
	DataNone        uint8 = 0
	DataASCII       uint8 = 1
	DataBitString   uint8 = 2
	DataUint        uint8 = 3
	DataInt         uint8 = 4
	DataUFixed      uint8 = 5
	DataFixed       uint8 = 6
	DataFloat32     uint8 = 7
	DataFloat64     uint8 = 8
	DataDPI         uint8 = 9
	DataSPI         uint8 = 10
	DataDPITransErr uint8 = 11
	DataMEA         uint8 = 12
	DataTime        uint8 = 14
	DataGIN         uint8 = 15
	DataRelTime     uint8 = 16
	DataFunInf      uint8 = 17
	DataTimeTagged  uint8 = 18
	DataRelTagged   uint8 = 19
	DataRelMeasure  uint8 = 20
	DataTextNumber  uint8 = 21
	DataGRC         uint8 = 22
	DataStructure   uint8 = 23
	DataIndex       uint8 = 24
)

// Generic reply codes (GRC, clause 7.2.6.36).
const (
	GRCAck             uint8 = 0
	GRCInvalidGIN      uint8 = 1
	GRCNotExist        uint8 = 2
	GRCNotAvailable    uint8 = 3
	GRCVerifyError     uint8 = 4
	GRCOutOfRange      uint8 = 5
	GRCEntryTooLarge   uint8 = 6
	GRCTooManyCommands uint8 = 7
	GRCReadOnly        uint8 = 8
	GRCPasswordProtect uint8 = 9
	GRCLocalSetting    uint8 = 10
)

// Disturbance SOF flags (clause 7.2.6.24).
const (
	SOFTrip uint8 = 0x01 // TP
	SOFTM   uint8 = 0x02 // TM
	SOFTest uint8 = 0x04 // TEST
	SOFOTEV uint8 = 0x08 // OTEV
)

// Disturbance order/end/ack types (TOO, clause 7.2.6.26).
const (
	TOOSelectFault        uint8 = 1
	TOORequestData        uint8 = 2
	TOOAbortData          uint8 = 3
	TOORequestChannel     uint8 = 8
	TOOAbortChannel       uint8 = 9
	TOORequestTags        uint8 = 16
	TOOAbortTags          uint8 = 17
	TOORequestList        uint8 = 24
	TOOEndData            uint8 = 32
	TOOEndDataAbortCtrl   uint8 = 33
	TOOEndDataAbortProt   uint8 = 34
	TOOEndChannel         uint8 = 35
	TOOEndChannelAbortCtl uint8 = 36
	TOOEndChannelAbortPrt uint8 = 37
	TOOEndTags            uint8 = 38
	TOOEndTagsAbortCtrl   uint8 = 39
	TOOEndTagsAbortProt   uint8 = 40
	TOODataOK             uint8 = 64
	TOODataFailed         uint8 = 65
	TOOChannelOK          uint8 = 66
	TOOChannelFailed      uint8 = 67
	TOOTagsOK             uint8 = 68
	TOOTagsFailed         uint8 = 69
)

// Disturbance TOV and ACC constants (clauses 7.2.6.1, 7.2.6.27).
const (
	TOVInstantaneous uint8 = 1
	ACCGlobal        uint8 = 0
	ACCIL1           uint8 = 1
	ACCIL2           uint8 = 2
	ACCIL3           uint8 = 3
	ACCIN            uint8 = 4
	ACCVL1E          uint8 = 5
	ACCVL2E          uint8 = 6
	ACCVL3E          uint8 = 7
	ACCVEN           uint8 = 8
)

// Timestamp represents CP32Time2a (4B) or CP56Time2a (7B).
// In IEC 60870-5-103 bit 6 of the minute byte is RES1 (always 0 on encode, ignored on decode).
type Timestamp struct {
	Time       time.Time
	Invalid    bool
	SummerTime bool
	NoWeekday  bool
}

func NowTimestamp() Timestamp {
	return Timestamp{Time: time.Now()}
}

func AppendCP32Time(b []byte, ts Timestamp, loc *time.Location) []byte {
	if loc == nil {
		loc = time.Local
	}
	tt := ts.Time
	if tt.IsZero() {
		ts.Invalid = true
		tt = time.Date(2000, 1, 1, 0, 0, 0, 0, loc)
	}
	tt = tt.In(loc)
	ms := tt.Second()*1000 + tt.Nanosecond()/int(time.Millisecond)
	minB := byte(tt.Minute() & 0x3F)
	if ts.Invalid {
		minB |= 0x80 // IV; RES1 (bit 6) stays 0 per IEC 103 §7.2.6.28
	}
	hrB := byte(tt.Hour() & 0x1F)
	if ts.SummerTime {
		hrB |= 0x80
	}
	return append(b, byte(ms&0xFF), byte((ms>>8)&0xFF), minB, hrB)
}

func ParseCP32Time(b []byte, loc *time.Location) (Timestamp, error) {
	if len(b) < 4 {
		return Timestamp{}, ErrASDUShort
	}
	if loc == nil {
		loc = time.Local
	}
	ms := int(b[0]) | int(b[1])<<8
	minV := int(b[2] & 0x3F)
	hrV := int(b[3] & 0x1F)
	inv := b[2]&0x80 != 0 || ms > 59999 || minV > 59 || hrV > 23
	su := b[3]&0x80 != 0
	return Timestamp{
		Time:       time.Date(1, 1, 1, hrV, minV, ms/1000, (ms%1000)*int(time.Millisecond), loc),
		Invalid:    inv,
		SummerTime: su,
	}, nil
}

func AppendCP56Time(b []byte, ts Timestamp, loc *time.Location) []byte {
	if loc == nil {
		loc = time.Local
	}
	tt := ts.Time
	if tt.IsZero() {
		ts.Invalid = true
		tt = time.Date(2000, 1, 1, 0, 0, 0, 0, loc)
	}
	tt = tt.In(loc)
	yr := tt.Year()
	if yr < 1970 || yr > 2069 {
		ts.Invalid = true
	}
	b = AppendCP32Time(b, Timestamp{Time: tt, Invalid: ts.Invalid, SummerTime: ts.SummerTime}, loc)
	dow := byte(tt.Weekday() & 0x07)
	switch {
	case ts.NoWeekday:
		dow = 0
	case dow == 0:
		dow = 7
	}
	dayB := byte(tt.Day()&0x1F) | (dow << 5)
	monB := byte(tt.Month() & 0x0F)
	yrB := byte(((yr % 100) + 100) % 100 & 0x7F)
	return append(b, dayB, monB, yrB)
}

func ParseCP56Time(b []byte, loc *time.Location) (Timestamp, error) {
	if len(b) < 7 {
		return Timestamp{}, ErrASDUShort
	}
	if loc == nil {
		loc = time.Local
	}
	ms := int(b[0]) | int(b[1])<<8
	minV := int(b[2] & 0x3F)
	hrV := int(b[3] & 0x1F)
	dayV := int(b[4] & 0x1F)
	monV := int(b[5] & 0x0F)
	yrV := int(b[6] & 0x7F)
	validYr := yrV <= 99
	fullYr := 2000 + yrV
	if yrV >= 70 {
		fullYr = 1900 + yrV
	}
	t := time.Date(fullYr, time.Month(monV), dayV, hrV, minV, ms/1000, (ms%1000)*int(time.Millisecond), loc)
	inv := b[2]&0x80 != 0 || !validYr || ms > 59999 || minV > 59 || hrV > 23 || t.Day() != dayV || int(t.Month()) != monV
	if inv && (!validYr || ms > 59999 || minV > 59 || hrV > 23 || t.Day() != dayV || int(t.Month()) != monV) {
		t = time.Time{}
	}
	return Timestamp{
		Time:       t,
		Invalid:    inv,
		SummerTime: b[3]&0x80 != 0,
		NoWeekday:  b[4]&0xE0 == 0,
	}, nil
}

func FormatCP32(ts Timestamp) string {
	if ts.Time.IsZero() {
		return "invalid"
	}
	s := fmt.Sprintf("%02d:%02d:%02d.%03d", ts.Time.Hour(), ts.Time.Minute(), ts.Time.Second(), ts.Time.Nanosecond()/1e6)
	if ts.Invalid {
		s += " [IV]"
	}
	if ts.SummerTime {
		s += " [SU]"
	}
	return s
}

func FormatCP56(ts Timestamp) string {
	if ts.Time.IsZero() {
		return "invalid"
	}
	s := ts.Time.Format("2006-01-02 15:04:05.000")
	if ts.Invalid {
		s += " [IV]"
	}
	if ts.SummerTime {
		s += " [SU]"
	}
	return s
}

// MEA encodes a 13-bit signed two's complement measurand (-4096..4095) with OV/ER flags.
type MEA struct {
	Raw      int16 `json:"raw"`
	Overflow bool  `json:"overflow"`
	Error    bool  `json:"error"`
}

func MEAFromFloat(v float64) MEA {
	if math.IsNaN(v) {
		return MEA{Error: true}
	}
	r := math.Round(v * 4096.0)
	if r > 4095 {
		return MEA{Raw: 4095, Overflow: true}
	}
	if r < -4096 {
		return MEA{Raw: -4096, Overflow: true}
	}
	return MEA{Raw: int16(r)}
}

func (m MEA) Float() float64 {
	return float64(m.Raw) / 4096.0
}

func (m MEA) Word() uint16 {
	w := uint16(int32(m.Raw) << 3 & 0xFFFF)
	if m.Overflow {
		w |= 0x01
	}
	if m.Error {
		w |= 0x02
	}
	return w
}

func MEADecodeWord(w uint16) MEA {
	v := w >> 3
	raw := int16(v&0x0FFF) - int16(v&0x1000)
	return MEA{
		Raw:      raw,
		Overflow: w&0x01 != 0,
		Error:    w&0x02 != 0,
	}
}

// GIN is a generic identification number (group, entry).
type GIN struct {
	Group uint8 `json:"group"`
	Entry uint8 `json:"entry"`
}

func (g GIN) String() string { return fmt.Sprintf("%02X%02XH", g.Group, g.Entry) }

// Counted represents the COUNT/CONT bits of NGD or NDE.
type Counted struct {
	Count bool `json:"count"`
	Cont  bool `json:"cont"`
}

func (c Counted) octet(n int) byte {
	b := byte(n & 0x3F)
	if c.Count {
		b |= 0x40
	}
	if c.Cont {
		b |= 0x80
	}
	return b
}

func parseCounted(b byte) (Counted, int) {
	return Counted{Count: b&0x40 != 0, Cont: b&0x80 != 0}, int(b & 0x3F)
}

// GDD is the 3-byte generic data description.
type GDD struct {
	Type   uint8 `json:"type"`
	Size   uint8 `json:"size"`
	Number uint8 `json:"number"`
	Cont   bool  `json:"cont"`
}

func (g GDD) DataLen() int {
	n := int(g.Size) * int(g.Number)
	if g.Type == DataBitString {
		return (n + 7) / 8
	}
	return n
}

func (g GDD) check() error {
	if g.Size == 0 || g.Number == 0 || g.Number > 127 {
		return fmt.Errorf("%w: GDD size=%d number=%d", ErrASDUInvalid, g.Size, g.Number)
	}
	return nil
}

func (g GDD) append(b []byte) []byte {
	n := g.Number & 0x7F
	if g.Cont {
		n |= 0x80
	}
	return append(b, g.Type, g.Size, n)
}

// GenericValue pairs a GDD descriptor with its GID bytes.
type GenericValue struct {
	GDD  GDD    `json:"gdd"`
	Data []byte `json:"-"`
}

func GenericASCII(s string) GenericValue {
	if len(s) > 200 {
		s = s[:200]
	}
	if len(s) == 0 {
		s = " "
	}
	return GenericValue{
		GDD:  GDD{Type: DataASCII, Size: uint8(len(s)), Number: 1},
		Data: []byte(s),
	}
}

func GenericUint(size int, v uint64) GenericValue {
	if size < 1 {
		size = 1
	} else if size > 8 {
		size = 8
	}
	d := make([]byte, size)
	for i := 0; i < size; i++ {
		d[i] = byte((v >> (8 * i)) & 0xFF)
	}
	return GenericValue{GDD: GDD{Type: DataUint, Size: uint8(size), Number: 1}, Data: d}
}

func GenericInt(size int, v int64) GenericValue {
	if size < 1 {
		size = 1
	} else if size > 8 {
		size = 8
	}
	u := uint64(v)
	d := make([]byte, size)
	for i := 0; i < size; i++ {
		d[i] = byte((u >> (8 * i)) & 0xFF)
	}
	return GenericValue{GDD: GDD{Type: DataInt, Size: uint8(size), Number: 1}, Data: d}
}

func GenericFloat32(v float32) GenericValue {
	d := make([]byte, 4)
	binary.LittleEndian.PutUint32(d, math.Float32bits(v))
	return GenericValue{GDD: GDD{Type: DataFloat32, Size: 4, Number: 1}, Data: d}
}

func GenericFloat64(v float64) GenericValue {
	d := make([]byte, 8)
	binary.LittleEndian.PutUint64(d, math.Float64bits(v))
	return GenericValue{GDD: GDD{Type: DataFloat64, Size: 8, Number: 1}, Data: d}
}

func GenericReply(grc uint8) GenericValue {
	return GenericValue{GDD: GDD{Type: DataGRC, Size: 1, Number: 1}, Data: []byte{grc}}
}

func GenericDPI(dpi uint8) GenericValue {
	return GenericValue{GDD: GDD{Type: DataDPI, Size: 1, Number: 1}, Data: []byte{dpi & 0x03}}
}

// FormatGenericValue formats a GenericValue into a readable string for logs and UI.
func FormatGenericValue(v GenericValue) string {
	switch v.GDD.Type {
	case DataASCII:
		return string(v.Data)
	case DataUint, DataIndex, DataTextNumber:
		if len(v.Data) == 0 || len(v.Data) > 8 {
			return core.FormatHexBytes(v.Data)
		}
		var x uint64
		for i := len(v.Data) - 1; i >= 0; i-- {
			x = (x << 8) | uint64(v.Data[i])
		}
		return fmt.Sprintf("%d", x)
	case DataInt:
		if len(v.Data) == 0 || len(v.Data) > 8 {
			return core.FormatHexBytes(v.Data)
		}
		var x uint64
		for i := len(v.Data) - 1; i >= 0; i-- {
			x = (x << 8) | uint64(v.Data[i])
		}
		bits := uint(len(v.Data) * 8)
		if bits < 64 && x&(1<<(bits-1)) != 0 {
			x |= ^uint64(0) << bits
		}
		return fmt.Sprintf("%d", int64(x))
	case DataFloat32:
		if len(v.Data) == 4 && v.GDD.Number == 1 {
			return fmt.Sprintf("%.3f", math.Float32frombits(binary.LittleEndian.Uint32(v.Data)))
		}
		if len(v.Data)%4 == 0 && v.GDD.Number >= 1 {
			out := ""
			for i := 0; i < len(v.Data); i += 4 {
				if i > 0 {
					out += ", "
				}
				out += fmt.Sprintf("%.3f", math.Float32frombits(binary.LittleEndian.Uint32(v.Data[i:i+4])))
			}
			return out
		}
	case DataFloat64:
		if len(v.Data) == 8 && v.GDD.Number == 1 {
			return fmt.Sprintf("%.4f", math.Float64frombits(binary.LittleEndian.Uint64(v.Data)))
		}
	case DataDPI:
		if len(v.Data) >= 1 {
			return DPIName(v.Data[0] & 0x03)
		}
	case DataGRC:
		if len(v.Data) >= 1 {
			return GRCName(v.Data[0])
		}
	case DataTime:
		if len(v.Data) >= 7 {
			if ts, err := ParseCP56Time(v.Data[:7], nil); err == nil {
				return FormatCP56(ts)
			}
		}
	case DataGIN:
		if len(v.Data) >= 2 {
			return GIN{Group: v.Data[0], Entry: v.Data[1]}.String()
		}
	}
	return core.FormatHexBytes(v.Data)
}

func appendGenericValue(b []byte, v GenericValue) ([]byte, error) {
	if err := v.GDD.check(); err != nil {
		return nil, err
	}
	if len(v.Data) != v.GDD.DataLen() {
		return nil, fmt.Errorf("%w: GID len=%d != GDD len=%d", ErrASDUInvalid, len(v.Data), v.GDD.DataLen())
	}
	b = v.GDD.append(b)
	return append(b, v.Data...), nil
}

type GenericDataSet struct {
	GIN   GIN
	KOD   uint8
	Value GenericValue
}

type GenericDescElem struct {
	KOD   uint8
	Value GenericValue
}

type GenericItem struct {
	GIN GIN
	KOD uint8
}

// ASDU holds a decoded or outgoing IEC 60870-5-103 application service data unit.
type ASDU struct {
	TypeID uint8
	VSQ    uint8
	COT    uint8
	CA     uint8
	FUN    uint8
	INF    uint8
	Body   ASDUBody
}

type ASDUBody interface {
	asduType() uint8
	asduVSQ() uint8
	encodeBody(b []byte, loc *time.Location) ([]byte, error)
}

func NewASDU(cot, ca, fun, inf uint8, body ASDUBody) *ASDU {
	return &ASDU{
		TypeID: body.asduType(),
		VSQ:    body.asduVSQ(),
		COT:    cot,
		CA:     ca,
		FUN:    fun,
		INF:    inf,
		Body:   body,
	}
}

func (a *ASDU) Encode(loc *time.Location) ([]byte, error) {
	if a.Body == nil {
		return nil, fmt.Errorf("%w: nil body", ErrASDUInvalid)
	}
	t, vsq := a.TypeID, a.VSQ
	if _, raw := a.Body.(RawBody); !raw {
		t, vsq = a.Body.asduType(), a.Body.asduVSQ()
	}
	out := make([]byte, 0, 32)
	out = append(out, t, vsq, a.COT, a.CA, a.FUN, a.INF)
	var err error
	out, err = a.Body.encodeBody(out, loc)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxASDUSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrASDUTooLong, len(out))
	}
	return out, nil
}

type RawBody struct{ Data []byte }

func (RawBody) asduType() uint8 { return 0 }
func (RawBody) asduVSQ() uint8  { return 0 }
func (r RawBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	return append(b, r.Data...), nil
}

// ASDU 1: Time-tagged message.
type TimeTaggedBody struct {
	DPI  uint8
	Time Timestamp
	SIN  uint8
}

func (TimeTaggedBody) asduType() uint8 { return TypeTimeTagged }
func (TimeTaggedBody) asduVSQ() uint8  { return VSQSingle }
func (m TimeTaggedBody) encodeBody(b []byte, loc *time.Location) ([]byte, error) {
	b = append(b, m.DPI&0x03)
	b = AppendCP32Time(b, m.Time, loc)
	return append(b, m.SIN), nil
}

// ASDU 2: Time-tagged message with relative time.
type RelTimeTaggedBody struct {
	DPI  uint8
	RET  uint16
	FAN  uint16
	Time Timestamp
	SIN  uint8
}

func (RelTimeTaggedBody) asduType() uint8 { return TypeRelTimeTagged }
func (RelTimeTaggedBody) asduVSQ() uint8  { return VSQSingle }
func (m RelTimeTaggedBody) encodeBody(b []byte, loc *time.Location) ([]byte, error) {
	b = append(b, m.DPI&0x03)
	b = binary.LittleEndian.AppendUint16(b, m.RET)
	b = binary.LittleEndian.AppendUint16(b, m.FAN)
	b = AppendCP32Time(b, m.Time, loc)
	return append(b, m.SIN), nil
}

// ASDU 3 (Set2=false) & ASDU 9 (Set2=true): Measurands I / II.
type MeasurandsBody struct {
	Set2   bool
	Values []MEA
}

func (m MeasurandsBody) asduType() uint8 {
	if m.Set2 {
		return TypeMeasurands2
	}
	return TypeMeasurands1
}
func (m MeasurandsBody) asduVSQ() uint8 { return uint8(len(m.Values) & 0x7F) }
func (m MeasurandsBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	if len(m.Values) == 0 || len(m.Values) > MaxMeasurandsWire {
		return nil, fmt.Errorf("%w: measurands count %d", ErrASDUInvalid, len(m.Values))
	}
	for _, v := range m.Values {
		if v.Raw < -4096 || v.Raw > 4095 {
			return nil, fmt.Errorf("%w: MEA raw %d out of -4096..4095", ErrASDUInvalid, v.Raw)
		}
		b = binary.LittleEndian.AppendUint16(b, v.Word())
	}
	return b, nil
}

// ASDU 4: Time-tagged measurand with relative time.
type RelTimeMeasurandBody struct {
	SCL  float32
	RET  uint16
	FAN  uint16
	Time Timestamp
}

func (RelTimeMeasurandBody) asduType() uint8 { return TypeRelTimeMeasurand }
func (RelTimeMeasurandBody) asduVSQ() uint8  { return VSQSingle }
func (m RelTimeMeasurandBody) encodeBody(b []byte, loc *time.Location) ([]byte, error) {
	b = binary.LittleEndian.AppendUint32(b, math.Float32bits(m.SCL))
	b = binary.LittleEndian.AppendUint16(b, m.RET)
	b = binary.LittleEndian.AppendUint16(b, m.FAN)
	return AppendCP32Time(b, m.Time, loc), nil
}

// ASDU 5: Identification.
type IdentificationBody struct {
	COL      uint8
	ASCII    [8]byte
	Software [4]byte
}

func NewIdentificationBody(col uint8, vendor string, sw [4]byte) IdentificationBody {
	id := IdentificationBody{COL: col, Software: sw}
	for i := range id.ASCII {
		id.ASCII[i] = ' '
		if i < len(vendor) {
			id.ASCII[i] = vendor[i]
		}
	}
	return id
}

func (m IdentificationBody) Vendor() string { return string(m.ASCII[:]) }
func (IdentificationBody) asduType() uint8  { return TypeIdentification }
func (IdentificationBody) asduVSQ() uint8   { return VSQSingle }
func (m IdentificationBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	b = append(b, m.COL)
	b = append(b, m.ASCII[:]...)
	return append(b, m.Software[:]...), nil
}

// ASDU 6: Time synchronization.
type TimeSyncBody struct{ Time Timestamp }

func (TimeSyncBody) asduType() uint8 { return TypeTimeSync }
func (TimeSyncBody) asduVSQ() uint8  { return VSQSingle }
func (m TimeSyncBody) encodeBody(b []byte, loc *time.Location) ([]byte, error) {
	return AppendCP56Time(b, m.Time, loc), nil
}

// ASDU 7: General interrogation initiation.
type GIInitBody struct{ SCN uint8 }

func (GIInitBody) asduType() uint8 { return TypeGIInit }
func (GIInitBody) asduVSQ() uint8  { return VSQSingle }
func (m GIInitBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	return append(b, m.SCN), nil
}

// ASDU 8: General interrogation termination.
type GITerminationBody struct{ SCN uint8 }

func (GITerminationBody) asduType() uint8 { return TypeGITermination }
func (GITerminationBody) asduVSQ() uint8  { return VSQSingle }
func (m GITerminationBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	return append(b, m.SCN), nil
}

// ASDU 10: Generic data (monitor & control).
type GenericDataBody struct {
	RII  uint8
	NGD  Counted
	Sets []GenericDataSet
}

func (GenericDataBody) asduType() uint8 { return TypeGenericData }
func (GenericDataBody) asduVSQ() uint8  { return VSQSingle }
func (m GenericDataBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	if len(m.Sets) > MaxCounted {
		return nil, fmt.Errorf("%w: NGD %d > %d", ErrASDUInvalid, len(m.Sets), MaxCounted)
	}
	b = append(b, m.RII, m.NGD.octet(len(m.Sets)))
	var err error
	for _, s := range m.Sets {
		b = append(b, s.GIN.Group, s.GIN.Entry, s.KOD)
		if b, err = appendGenericValue(b, s.Value); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// ASDU 11: Generic identification.
type GenericIdentBody struct {
	RII      uint8
	GIN      GIN
	NDE      Counted
	Elements []GenericDescElem
}

func (GenericIdentBody) asduType() uint8 { return TypeGenericIdent }
func (GenericIdentBody) asduVSQ() uint8  { return VSQSingle }
func (m GenericIdentBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	if len(m.Elements) == 0 || len(m.Elements) > MaxCounted {
		return nil, fmt.Errorf("%w: NDE %d", ErrASDUInvalid, len(m.Elements))
	}
	b = append(b, m.RII, m.GIN.Group, m.GIN.Entry, m.NDE.octet(len(m.Elements)))
	var err error
	for _, e := range m.Elements {
		b = append(b, e.KOD)
		if b, err = appendGenericValue(b, e.Value); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// ASDU 20: General command.
type GeneralCommandBody struct {
	DCO uint8
	RII uint8
}

func (GeneralCommandBody) asduType() uint8 { return TypeGeneralCommand }
func (GeneralCommandBody) asduVSQ() uint8  { return VSQSingle }
func (m GeneralCommandBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	return append(b, m.DCO&0x03, m.RII), nil
}

// ASDU 21: Generic command.
type GenericCommandBody struct {
	RII   uint8
	Items []GenericItem
}

func (GenericCommandBody) asduType() uint8 { return TypeGenericCommand }
func (GenericCommandBody) asduVSQ() uint8  { return VSQSingle }
func (m GenericCommandBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	if len(m.Items) > 255 {
		return nil, fmt.Errorf("%w: NOG %d > 255", ErrASDUInvalid, len(m.Items))
	}
	b = append(b, m.RII, uint8(len(m.Items)))
	for _, it := range m.Items {
		b = append(b, it.GIN.Group, it.GIN.Entry, it.KOD)
	}
	return b, nil
}

// ASDU 23: List of recorded disturbances.
type RecordedFault struct {
	FAN  uint16
	SOF  uint8
	Time Timestamp
}

type DisturbanceListBody struct{ Faults []RecordedFault }

func (DisturbanceListBody) asduType() uint8 { return TypeDisturbanceList }
func (m DisturbanceListBody) asduVSQ() uint8 {
	return uint8(len(m.Faults) & 0x7F) // SQ=0
}
func (m DisturbanceListBody) encodeBody(b []byte, loc *time.Location) ([]byte, error) {
	if len(m.Faults) > MaxDisturbances {
		return nil, fmt.Errorf("%w: disturbance list %d > %d", ErrASDUInvalid, len(m.Faults), MaxDisturbances)
	}
	for _, f := range m.Faults {
		b = binary.LittleEndian.AppendUint16(b, f.FAN)
		b = append(b, f.SOF)
		b = AppendCP56Time(b, f.Time, loc)
	}
	return b, nil
}

// ASDU 24 (Ack=false) & ASDU 25 (Ack=true): Disturbance order / acknowledgement.
type DisturbanceOrderBody struct {
	Ack bool
	TOO uint8
	TOV uint8
	FAN uint16
	ACC uint8
}

func (m DisturbanceOrderBody) asduType() uint8 {
	if m.Ack {
		return TypeDisturbanceAck
	}
	return TypeDisturbanceOrder
}
func (DisturbanceOrderBody) asduVSQ() uint8 { return VSQSingle }
func (m DisturbanceOrderBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	b = append(b, m.TOO, m.TOV)
	b = binary.LittleEndian.AppendUint16(b, m.FAN)
	return append(b, m.ACC), nil
}

// ASDU 26: Ready for transmission of disturbance data.
type DisturbanceReadyBody struct {
	TOV  uint8
	FAN  uint16
	NOF  uint16
	NOC  uint8
	NOE  uint16
	INT  uint16
	Time Timestamp
}

func (DisturbanceReadyBody) asduType() uint8 { return TypeDisturbanceReady }
func (DisturbanceReadyBody) asduVSQ() uint8  { return VSQSingle }
func (m DisturbanceReadyBody) encodeBody(b []byte, loc *time.Location) ([]byte, error) {
	b = append(b, 0, m.TOV)
	b = binary.LittleEndian.AppendUint16(b, m.FAN)
	b = binary.LittleEndian.AppendUint16(b, m.NOF)
	b = append(b, m.NOC)
	b = binary.LittleEndian.AppendUint16(b, m.NOE)
	b = binary.LittleEndian.AppendUint16(b, m.INT)
	return AppendCP32Time(b, m.Time, loc), nil
}

// ASDU 27: Ready for transmission of a channel.
type ChannelReadyBody struct {
	TOV uint8
	FAN uint16
	ACC uint8
	RPV float32
	RSV float32
	RFA float32
}

func (ChannelReadyBody) asduType() uint8 { return TypeChannelReady }
func (ChannelReadyBody) asduVSQ() uint8  { return VSQSingle }
func (m ChannelReadyBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	b = append(b, 0, m.TOV)
	b = binary.LittleEndian.AppendUint16(b, m.FAN)
	b = append(b, m.ACC)
	b = binary.LittleEndian.AppendUint32(b, math.Float32bits(m.RPV))
	b = binary.LittleEndian.AppendUint32(b, math.Float32bits(m.RSV))
	return binary.LittleEndian.AppendUint32(b, math.Float32bits(m.RFA)), nil
}

// ASDU 28: Ready for transmission of tags.
type TagsReadyBody struct{ FAN uint16 }

func (TagsReadyBody) asduType() uint8 { return TypeTagsReady }
func (TagsReadyBody) asduVSQ() uint8  { return VSQSingle }
func (m TagsReadyBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	b = append(b, 0, 0)
	return binary.LittleEndian.AppendUint16(b, m.FAN), nil
}

// ASDU 29: Transmission of tags.
type DistTag struct {
	FUN uint8 `json:"fun"`
	INF uint8 `json:"inf"`
	DPI uint8 `json:"dpi"`
}

type TagsBody struct {
	FAN  uint16
	TAP  uint16
	Tags []DistTag
}

func (TagsBody) asduType() uint8 { return TypeTags }
func (TagsBody) asduVSQ() uint8  { return VSQSingle }
func (m TagsBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	if len(m.Tags) > MaxTagsPerASDU {
		return nil, fmt.Errorf("%w: NOT %d > %d", ErrASDUInvalid, len(m.Tags), MaxTagsPerASDU)
	}
	b = binary.LittleEndian.AppendUint16(b, m.FAN)
	b = append(b, uint8(len(m.Tags)))
	b = binary.LittleEndian.AppendUint16(b, m.TAP)
	for _, t := range m.Tags {
		b = append(b, t.FUN, t.INF, t.DPI&0x03)
	}
	return b, nil
}

// ASDU 30: Transmission of disturbance values (F16 signed int16 / 32768).
type DisturbanceValuesBody struct {
	TOV    uint8
	FAN    uint16
	ACC    uint8
	NFE    uint16
	Values []int16
}

func (DisturbanceValuesBody) asduType() uint8 { return TypeDisturbanceValues }
func (DisturbanceValuesBody) asduVSQ() uint8  { return VSQSingle }
func (m DisturbanceValuesBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	if len(m.Values) > MaxValuesPerASDU {
		return nil, fmt.Errorf("%w: NDV %d > %d", ErrASDUInvalid, len(m.Values), MaxValuesPerASDU)
	}
	b = append(b, 0, m.TOV)
	b = binary.LittleEndian.AppendUint16(b, m.FAN)
	b = append(b, m.ACC, uint8(len(m.Values)))
	b = binary.LittleEndian.AppendUint16(b, m.NFE)
	for _, v := range m.Values {
		b = binary.LittleEndian.AppendUint16(b, uint16(v))
	}
	return b, nil
}

// ASDU 31: End of transmission.
type EndOfTransmissionBody struct {
	TOO uint8
	TOV uint8
	FAN uint16
	ACC uint8
}

func (EndOfTransmissionBody) asduType() uint8 { return TypeEndOfTransmission }
func (EndOfTransmissionBody) asduVSQ() uint8  { return VSQSingle }
func (m EndOfTransmissionBody) encodeBody(b []byte, _ *time.Location) ([]byte, error) {
	b = append(b, m.TOO, m.TOV)
	b = binary.LittleEndian.AppendUint16(b, m.FAN)
	return append(b, m.ACC), nil
}

type asduReader struct {
	b   []byte
	err error
	loc *time.Location
}

func (r *asduReader) rem() int { return len(r.b) }
func (r *asduReader) take(n int) []byte {
	if r.err != nil {
		return make([]byte, n)
	}
	if len(r.b) < n {
		r.err = fmt.Errorf("%w: need %d, have %d", ErrASDUShort, n, len(r.b))
		r.b = nil
		return make([]byte, n)
	}
	out := r.b[:n:n]
	r.b = r.b[n:]
	return out
}
func (r *asduReader) u8() uint8    { return r.take(1)[0] }
func (r *asduReader) u16() uint16  { return binary.LittleEndian.Uint16(r.take(2)) }
func (r *asduReader) i16() int16   { return int16(r.u16()) }
func (r *asduReader) f32() float32 { return math.Float32frombits(binary.LittleEndian.Uint32(r.take(4))) }
func (r *asduReader) gin() GIN     { v := r.take(2); return GIN{Group: v[0], Entry: v[1]} }
func (r *asduReader) cp32() Timestamp {
	ts, err := ParseCP32Time(r.take(4), r.loc)
	if err != nil && r.err == nil {
		r.err = err
	}
	return ts
}
func (r *asduReader) cp56() Timestamp {
	ts, err := ParseCP56Time(r.take(7), r.loc)
	if err != nil && r.err == nil {
		r.err = err
	}
	return ts
}
func (r *asduReader) gval() (GenericValue, error) {
	hdr := r.take(3)
	if r.err != nil {
		return GenericValue{}, r.err
	}
	g := GDD{Type: hdr[0], Size: hdr[1], Number: hdr[2] & 0x7F, Cont: hdr[2]&0x80 != 0}
	if err := g.check(); err != nil {
		return GenericValue{}, err
	}
	n := g.DataLen()
	if n > r.rem() {
		return GenericValue{}, fmt.Errorf("%w: GID need %d, have %d", ErrASDUShort, n, r.rem())
	}
	d := append([]byte(nil), r.take(n)...)
	return GenericValue{GDD: g, Data: d}, nil
}

func isKnownType(t uint8) bool {
	switch t {
	case TypeTimeTagged, TypeRelTimeTagged, TypeMeasurands1, TypeRelTimeMeasurand,
		TypeIdentification, TypeTimeSync, TypeGIInit, TypeGITermination,
		TypeMeasurands2, TypeGenericData, TypeGenericIdent, TypeGeneralCommand,
		TypeGenericCommand, TypeDisturbanceList, TypeDisturbanceOrder, TypeDisturbanceAck,
		TypeDisturbanceReady, TypeChannelReady, TypeTagsReady, TypeTags,
		TypeDisturbanceValues, TypeEndOfTransmission:
		return true
	}
	return false
}

// DecodeASDU parses a raw IEC 60870-5-103 ASDU. Unknown/private types or private
// causes (>63) are preserved in RawBody.
func DecodeASDU(b []byte, loc *time.Location) (*ASDU, error) {
	if len(b) < ASDUHeaderSize {
		return nil, fmt.Errorf("%w: %d < %d", ErrASDUShort, len(b), ASDUHeaderSize)
	}
	if len(b) > MaxASDUSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrASDUTooLong, len(b))
	}
	a := &ASDU{
		TypeID: b[0],
		VSQ:    b[1],
		COT:    b[2],
		CA:     b[3],
		FUN:    b[4],
		INF:    b[5],
	}
	r := &asduReader{b: b[ASDUHeaderSize:], loc: loc}
	if !isKnownType(a.TypeID) || a.COT == 0 || a.COT > 63 {
		a.Body = RawBody{Data: append([]byte(nil), r.b...)}
		return a, nil
	}
	switch a.TypeID {
	case TypeMeasurands1, TypeMeasurands2, TypeDisturbanceList:
		if a.VSQ&0x80 != 0 {
			return nil, fmt.Errorf("%w: ASDU %d requires SQ=0 (VSQ=0x%02X)", ErrASDUInvalid, a.TypeID, a.VSQ)
		}
	default:
		// Standard specifies 0x81; accept 0x01 for robustness with legacy stacks.
		if a.VSQ&0x7F != 1 {
			return nil, fmt.Errorf("%w: ASDU %d requires VSQ=0x81 (got 0x%02X)", ErrASDUInvalid, a.TypeID, a.VSQ)
		}
	}

	var body ASDUBody
	switch a.TypeID {
	case TypeTimeTagged:
		body = TimeTaggedBody{DPI: r.u8() & 0x03, Time: r.cp32(), SIN: r.u8()}
	case TypeRelTimeTagged:
		body = RelTimeTaggedBody{DPI: r.u8() & 0x03, RET: r.u16(), FAN: r.u16(), Time: r.cp32(), SIN: r.u8()}
	case TypeMeasurands1, TypeMeasurands2:
		n := int(a.VSQ & 0x7F)
		if n == 0 {
			return nil, fmt.Errorf("%w: ASDU %d has 0 measurands", ErrASDUInvalid, a.TypeID)
		}
		vals := make([]MEA, n)
		for i := 0; i < n; i++ {
			vals[i] = MEADecodeWord(r.u16())
		}
		body = MeasurandsBody{Set2: a.TypeID == TypeMeasurands2, Values: vals}
	case TypeRelTimeMeasurand:
		body = RelTimeMeasurandBody{SCL: r.f32(), RET: r.u16(), FAN: r.u16(), Time: r.cp32()}
	case TypeIdentification:
		var m IdentificationBody
		m.COL = r.u8()
		copy(m.ASCII[:], r.take(8))
		copy(m.Software[:], r.take(4))
		body = m
	case TypeTimeSync:
		body = TimeSyncBody{Time: r.cp56()}
	case TypeGIInit:
		body = GIInitBody{SCN: r.u8()}
	case TypeGITermination:
		body = GITerminationBody{SCN: r.u8()}
	case TypeGenericData:
		m := GenericDataBody{RII: r.u8()}
		ngd, n := parseCounted(r.u8())
		m.NGD = ngd
		for i := 0; i < n; i++ {
			g := r.gin()
			kod := r.u8()
			v, err := r.gval()
			if err != nil {
				return nil, err
			}
			m.Sets = append(m.Sets, GenericDataSet{GIN: g, KOD: kod, Value: v})
		}
		body = m
	case TypeGenericIdent:
		m := GenericIdentBody{RII: r.u8(), GIN: r.gin()}
		nde, n := parseCounted(r.u8())
		m.NDE = nde
		if r.err == nil && n == 0 {
			return nil, fmt.Errorf("%w: NDE must be 1..%d", ErrASDUInvalid, MaxCounted)
		}
		for i := 0; i < n; i++ {
			kod := r.u8()
			v, err := r.gval()
			if err != nil {
				return nil, err
			}
			m.Elements = append(m.Elements, GenericDescElem{KOD: kod, Value: v})
		}
		body = m
	case TypeGeneralCommand:
		body = GeneralCommandBody{DCO: r.u8() & 0x03, RII: r.u8()}
	case TypeGenericCommand:
		m := GenericCommandBody{RII: r.u8()}
		n := int(r.u8())
		if r.err == nil && n*3 > r.rem() {
			return nil, fmt.Errorf("%w: NOG=%d exceeds remaining %d bytes", ErrASDUShort, n, r.rem())
		}
		for i := 0; i < n; i++ {
			m.Items = append(m.Items, GenericItem{GIN: r.gin(), KOD: r.u8()})
		}
		body = m
	case TypeDisturbanceList:
		n := int(a.VSQ & 0x7F)
		if n > MaxDisturbances {
			return nil, fmt.Errorf("%w: ASDU 23 has %d faults > %d", ErrASDUInvalid, n, MaxDisturbances)
		}
		faults := make([]RecordedFault, n)
		for i := 0; i < n; i++ {
			faults[i] = RecordedFault{FAN: r.u16(), SOF: r.u8(), Time: r.cp56()}
		}
		body = DisturbanceListBody{Faults: faults}
	case TypeDisturbanceOrder, TypeDisturbanceAck:
		body = DisturbanceOrderBody{Ack: a.TypeID == TypeDisturbanceAck, TOO: r.u8(), TOV: r.u8(), FAN: r.u16(), ACC: r.u8()}
	case TypeDisturbanceReady:
		r.take(1)
		body = DisturbanceReadyBody{TOV: r.u8(), FAN: r.u16(), NOF: r.u16(), NOC: r.u8(), NOE: r.u16(), INT: r.u16(), Time: r.cp32()}
	case TypeChannelReady:
		r.take(1)
		body = ChannelReadyBody{TOV: r.u8(), FAN: r.u16(), ACC: r.u8(), RPV: r.f32(), RSV: r.f32(), RFA: r.f32()}
	case TypeTagsReady:
		r.take(2)
		body = TagsReadyBody{FAN: r.u16()}
	case TypeTags:
		m := TagsBody{FAN: r.u16()}
		n := int(r.u8())
		m.TAP = r.u16()
		if n > MaxTagsPerASDU {
			return nil, fmt.Errorf("%w: NOT=%d > %d", ErrASDUInvalid, n, MaxTagsPerASDU)
		}
		for i := 0; i < n; i++ {
			m.Tags = append(m.Tags, DistTag{FUN: r.u8(), INF: r.u8(), DPI: r.u8() & 0x03})
		}
		body = m
	case TypeDisturbanceValues:
		r.take(1)
		m := DisturbanceValuesBody{TOV: r.u8(), FAN: r.u16(), ACC: r.u8()}
		n := int(r.u8())
		m.NFE = r.u16()
		if n > MaxValuesPerASDU {
			return nil, fmt.Errorf("%w: NDV=%d > %d", ErrASDUInvalid, n, MaxValuesPerASDU)
		}
		for i := 0; i < n; i++ {
			m.Values = append(m.Values, r.i16())
		}
		body = m
	case TypeEndOfTransmission:
		body = EndOfTransmissionBody{TOO: r.u8(), TOV: r.u8(), FAN: r.u16(), ACC: r.u8()}
	}
	if r.err != nil {
		return nil, r.err
	}
	if r.rem() > 0 {
		return nil, fmt.Errorf("%w: ASDU %d has %d trailing byte(s)", ErrASDUTrailing, a.TypeID, r.rem())
	}
	a.Body = body
	return a, nil
}

// FunctionTypeCompatible reports whether fun is in a compatible IEC 103 range.
func FunctionTypeCompatible(fun uint8) bool {
	if fun >= 254 {
		return true
	}
	return fun >= 128 && fun%16 <= 1
}

// CommandAllowed validates ASDU 20 against IEC 103 §7.2.6.4 and table 17.
func CommandAllowed(fun, inf, dco uint8) bool {
	if dco != DPIOff && dco != DPIOn {
		return false
	}
	if !FunctionTypeCompatible(fun) {
		return true
	}
	switch inf {
	case InfAutoRecloser, InfTeleprotection, InfProtectionActive:
		return true
	case InfLEDReset, InfChar1, InfChar2, InfChar3, InfChar4:
		return dco == DPIOn
	default:
		return false
	}
}

// PackGenericData splits generic data sets across one or more ASDU 10 frames within MaxASDUSize.
func PackGenericData(cot, ca, fun, inf, rii uint8, sets []GenericDataSet) ([]*ASDU, error) {
	if len(sets) == 0 {
		return []*ASDU{NewASDU(cot, ca, fun, inf, GenericDataBody{RII: rii})}, nil
	}
	var out []*ASDU
	var cur []GenericDataSet
	curLen := ASDUHeaderSize + 2
	for _, s := range sets {
		sl := 3 + 3 + s.Value.GDD.DataLen()
		if ASDUHeaderSize+2+sl > MaxASDUSize {
			return nil, fmt.Errorf("%w: generic dataset %s size %d", ErrASDUTooLong, s.GIN, sl)
		}
		if len(cur) > 0 && (curLen+sl > MaxASDUSize || len(cur) >= MaxCounted) {
			out = append(out, NewASDU(cot, ca, fun, inf, GenericDataBody{RII: rii, Sets: cur}))
			cur = nil
			curLen = ASDUHeaderSize + 2
		}
		cur = append(cur, s)
		curLen += sl
	}
	if len(cur) > 0 {
		out = append(out, NewASDU(cot, ca, fun, inf, GenericDataBody{RII: rii, Sets: cur}))
	}
	toggle := false
	for i, a := range out {
		b := a.Body.(GenericDataBody)
		b.NGD = Counted{Count: toggle, Cont: i < len(out)-1}
		a.Body = b
		toggle = !toggle
	}
	return out, nil
}

// PackGenericIdent splits ASDU 11 description elements across frames if needed.
func PackGenericIdent(cot, ca, fun, inf, rii uint8, gin GIN, elems []GenericDescElem) ([]*ASDU, error) {
	if len(elems) == 0 {
		return nil, fmt.Errorf("%w: empty ASDU 11 elements", ErrASDUInvalid)
	}
	var out []*ASDU
	var cur []GenericDescElem
	curLen := ASDUHeaderSize + 4
	for _, e := range elems {
		el := 1 + 3 + e.Value.GDD.DataLen()
		if ASDUHeaderSize+4+el > MaxASDUSize {
			return nil, fmt.Errorf("%w: generic ident element size %d", ErrASDUTooLong, el)
		}
		if len(cur) > 0 && (curLen+el > MaxASDUSize || len(cur) >= MaxCounted) {
			out = append(out, NewASDU(cot, ca, fun, inf, GenericIdentBody{RII: rii, GIN: gin, Elements: cur}))
			cur = nil
			curLen = ASDUHeaderSize + 4
		}
		cur = append(cur, e)
		curLen += el
	}
	if len(cur) > 0 {
		out = append(out, NewASDU(cot, ca, fun, inf, GenericIdentBody{RII: rii, GIN: gin, Elements: cur}))
	}
	toggle := false
	for i, a := range out {
		b := a.Body.(GenericIdentBody)
		b.NDE = Counted{Count: toggle, Cont: i < len(out)-1}
		a.Body = b
		toggle = !toggle
	}
	return out, nil
}

// Localized label helpers used by fields.go and client/server summaries.

func TypeName(t uint8) string {
	switch t {
	case TypeTimeTagged:
		return core.Tr("带时标报文", "Time-tagged msg")
	case TypeRelTimeTagged:
		return core.Tr("带相对时间报文", "Rel-time msg")
	case TypeMeasurands1:
		return core.Tr("被测值 I", "Measurands I")
	case TypeRelTimeMeasurand:
		return core.Tr("带相对时间被测值", "Rel-time measurand")
	case TypeIdentification:
		return core.Tr("标识报文", "Identification")
	case TypeTimeSync:
		return core.Tr("时间同步", "Time sync")
	case TypeGIInit:
		return core.Tr("总查询", "General interrogation")
	case TypeGITermination:
		return core.Tr("总查询终止", "GI termination")
	case TypeMeasurands2:
		return core.Tr("被测值 II", "Measurands II")
	case TypeGenericData:
		return core.Tr("通用分类数据", "Generic data")
	case TypeGenericIdent:
		return core.Tr("通用分类标识", "Generic ident")
	case TypeGeneralCommand:
		return core.Tr("一般命令", "General command")
	case TypeGenericCommand:
		return core.Tr("通用分类命令", "Generic command")
	case TypeDisturbanceList:
		return core.Tr("扰动表", "Disturbance list")
	case TypeDisturbanceOrder:
		return core.Tr("扰动数据传输命令", "Disturbance order")
	case TypeDisturbanceAck:
		return core.Tr("扰动数据传输认可", "Disturbance ack")
	case TypeDisturbanceReady:
		return core.Tr("扰动数据准备就绪", "Disturbance ready")
	case TypeChannelReady:
		return core.Tr("通道传输准备就绪", "Channel ready")
	case TypeTagsReady:
		return core.Tr("标志传输准备就绪", "Tags ready")
	case TypeTags:
		return core.Tr("传送带标志状态变位", "Transmission of tags")
	case TypeDisturbanceValues:
		return core.Tr("传送扰动值", "Disturbance values")
	case TypeEndOfTransmission:
		return core.Tr("传送结束", "End of transmission")
	default:
		if t >= 32 {
			return fmt.Sprintf(core.Tr("私有类型 %d", "Private type %d"), t)
		}
		return fmt.Sprintf(core.Tr("保留类型 %d", "Reserved type %d"), t)
	}
}

func COTName(c uint8) string {
	switch c {
	case CauseSpontaneous:
		return core.Tr("突发", "Spontaneous")
	case CauseCyclic:
		return core.Tr("循环", "Cyclic")
	case CauseResetFCB:
		return core.Tr("复位FCB", "Reset FCB")
	case CauseResetCU:
		return core.Tr("复位CU", "Reset CU")
	case CauseStartRestart:
		return core.Tr("启动/重启", "Start/restart")
	case CausePowerOn:
		return core.Tr("上电", "Power on")
	case CauseTestMode:
		return core.Tr("测试模式", "Test mode")
	case CauseTimeSync:
		return core.Tr("时钟同步", "Time sync")
	case CauseGI:
		return core.Tr("总查询", "General interrogation")
	case CauseGITermination:
		return core.Tr("总查询终止", "GI termination")
	case CauseLocalOperation:
		return core.Tr("当地操作", "Local op")
	case CauseRemoteOperation:
		return core.Tr("远方操作", "Remote op")
	case CauseCommandAck:
		return core.Tr("命令肯定确认", "Command ACK")
	case CauseCommandNack:
		return core.Tr("命令否定确认", "Command NACK")
	case CauseDisturbanceData:
		return core.Tr("扰动数据", "Disturbance data")
	case CauseGenericWriteAck:
		return core.Tr("通用写肯定确认", "Generic write ACK")
	case CauseGenericWriteNack:
		return core.Tr("通用写否定确认", "Generic write NACK")
	case CauseGenericReadValid:
		return core.Tr("通用读有效响应", "Generic read valid")
	case CauseGenericReadInvalid:
		return core.Tr("通用读无效响应", "Generic read invalid")
	case CauseGenericWriteConf:
		return core.Tr("通用写确认", "Generic write confirm")
	default:
		return fmt.Sprintf("COT=%d", c)
	}
}

func FunName(fun uint8) string {
	switch fun {
	case FunDistance:
		return core.Tr("距离保护 t(z)", "Distance t(z)")
	case FunOvercurrent:
		return core.Tr("过流保护 I>>", "Overcurrent I>>")
	case FunTransformerDiff:
		return core.Tr("变压器差动", "Transformer diff")
	case FunLineDiff:
		return core.Tr("线路差动", "Line diff")
	case FunGeneric:
		return core.Tr("通用分类 GEN", "Generic GEN")
	case FunGlobal:
		return core.Tr("全局 GLB", "Global GLB")
	default:
		return fmt.Sprintf("FUN=%d", fun)
	}
}

func InfName(fun, inf uint8) string {
	switch {
	case fun == FunGlobal && inf == 0:
		return core.Tr("总查询/对时", "GI / TimeSync")
	case fun == FunGeneric:
		switch inf {
		case InfReadHeadings:
			return core.Tr("读全部组标题", "Read group headings")
		case InfReadGroup:
			return core.Tr("读组内全部条目", "Read group entries")
		case InfReadDirectory:
			return core.Tr("读条目目录", "Read entry directory")
		case InfReadEntry:
			return core.Tr("读单个条目", "Read entry")
		case InfGenericGI:
			return core.Tr("通用分类总查询", "Generic GI")
		case InfWriteEntry:
			return core.Tr("写条目", "Write entry")
		case InfWriteConfirm:
			return core.Tr("带确认写条目", "Write w/ confirm")
		case InfWriteExecute:
			return core.Tr("带执行写条目", "Write w/ execute")
		case InfWriteAbort:
			return core.Tr("中止写条目", "Write abort")
		}
	}
	switch inf {
	case InfResetFCB:
		return core.Tr("复位FCB", "Reset FCB")
	case InfResetCU:
		return core.Tr("复位CU", "Reset CU")
	case InfStartRestart:
		return core.Tr("启动/重启", "Start/restart")
	case InfPowerOn:
		return core.Tr("上电", "Power on")
	case InfAutoRecloser:
		return core.Tr("自动重合闸投入/退出", "Auto-recloser")
	case InfTeleprotection:
		return core.Tr("高频/纵联保护", "Teleprotection")
	case InfProtectionActive:
		return core.Tr("保护投入/退出", "Protection active")
	case InfLEDReset:
		return core.Tr("信号复归", "LED reset")
	case InfMonitorBlocked:
		return core.Tr("监视方向闭锁", "Monitor blocked")
	case InfTestMode:
		return core.Tr("测试模式", "Test mode")
	case InfLocalParamSet:
		return core.Tr("当地定值修改", "Local setting")
	case InfChar1, InfChar2, InfChar3, InfChar4:
		return fmt.Sprintf(core.Tr("定值区 %d", "Char %d"), inf-InfChar1+1)
	case InfTripCircuitSup:
		return core.Tr("跳闸回路监视", "Trip circuit sup")
	case InfGroupWarning:
		return core.Tr("总告警", "Group warning")
	case InfGroupAlarm:
		return core.Tr("总故障", "Group alarm")
	case InfStartL1, InfStartL2, InfStartL3, InfStartN:
		return fmt.Sprintf(core.Tr("启动 %d", "Start/pick-up %d"), inf)
	case InfGeneralTrip:
		return core.Tr("总跳闸", "General trip")
	case InfTripL1:
		return core.Tr("A相跳闸", "Trip L1")
	case InfTripL2:
		return core.Tr("B相跳闸", "Trip L2")
	case InfTripL3:
		return core.Tr("C相跳闸", "Trip L3")
	case InfFaultLocation:
		return core.Tr("故障测距 X(Ω)", "Fault location X(Ω)")
	case InfZone1:
		return core.Tr("距离I段", "Zone 1")
	case InfGeneralStart:
		return core.Tr("总启动", "General start")
	case InfTripOvercurrent1:
		return core.Tr("过流I段跳闸", "Trip I>")
	case InfTripOvercurrent2:
		return core.Tr("过流II段跳闸", "Trip I>>")
	case InfMeasurandsI:
		return core.Tr("被测值 I", "Measurand I")
	case InfMeasurandsIV:
		return core.Tr("被测值 I,V", "Measurands I,V")
	case InfMeasurandsIVPQ:
		return core.Tr("被测值 I,V,P,Q", "Measurands I,V,P,Q")
	case InfMeasurandsINVEN:
		return core.Tr("被测值 IN,VEN", "Measurands IN,VEN")
	case InfMeasurandsIVPQf:
		return core.Tr("被测值 II(IL1..3,VL1..3,P,Q,f)", "Measurands II")
	}
	return fmt.Sprintf("INF=%d", inf)
}

func DPIName(d uint8) string {
	switch d & 0x03 {
	case 0:
		return core.Tr("0(中间)", "0(Inter)")
	case 1:
		return core.Tr("1(分/OFF)", "1(OFF)")
	case 2:
		return core.Tr("2(合/ON)", "2(ON)")
	default:
		return core.Tr("3(无效)", "3(Invalid)")
	}
}

func KODName(k uint8) string {
	switch k {
	case KODNone:
		return core.Tr("未指定", "None")
	case KODActualValue:
		return core.Tr("实际值", "Actual value")
	case KODDefaultValue:
		return core.Tr("默认值", "Default value")
	case KODRange:
		return core.Tr("量程", "Range")
	case KODPrecision:
		return core.Tr("精度", "Precision")
	case KODFactor:
		return core.Tr("系数", "Factor")
	case KODReference:
		return core.Tr("参比值%", "Ref %")
	case KODEnumeration:
		return core.Tr("枚举", "Enum")
	case KODDimension:
		return core.Tr("量纲", "Dimension")
	case KODDescription:
		return core.Tr("描述", "Description")
	case KODReadOnly:
		return core.Tr("只读", "Read-only")
	case KODWriteOnly:
		return core.Tr("只写", "Write-only")
	default:
		return fmt.Sprintf("KOD=%d", k)
	}
}

func GRCName(c uint8) string {
	switch c {
	case GRCAck:
		return core.Tr("认可", "ACK")
	case GRCInvalidGIN:
		return core.Tr("无效GIN", "Invalid GIN")
	case GRCNotExist:
		return core.Tr("不存在", "Not exist")
	case GRCNotAvailable:
		return core.Tr("暂不可用", "Not available")
	case GRCVerifyError:
		return core.Tr("校验错误", "Verify error")
	case GRCOutOfRange:
		return core.Tr("越限", "Out of range")
	case GRCReadOnly:
		return core.Tr("只读", "Read-only")
	default:
		return fmt.Sprintf("GRC=%d", c)
	}
}

func TOOName(too uint8) string {
	switch too {
	case TOOSelectFault:
		return core.Tr("选择故障", "Select fault")
	case TOORequestData:
		return core.Tr("请求扰动数据", "Req disturbance data")
	case TOOAbortData:
		return core.Tr("中止扰动数据", "Abort disturbance data")
	case TOORequestChannel:
		return core.Tr("请求通道", "Req channel")
	case TOOAbortChannel:
		return core.Tr("中止通道", "Abort channel")
	case TOORequestTags:
		return core.Tr("请求标志", "Req tags")
	case TOOAbortTags:
		return core.Tr("中止标志", "Abort tags")
	case TOORequestList:
		return core.Tr("请求扰动表", "Req disturbance list")
	case TOOEndData:
		return core.Tr("扰动数据结束", "End data")
	case TOOEndDataAbortCtrl:
		return core.Tr("主站中止扰动", "End data (ctrl abort)")
	case TOOEndDataAbortProt:
		return core.Tr("保护中止扰动", "End data (prot abort)")
	case TOOEndChannel:
		return core.Tr("通道传输结束", "End channel")
	case TOOEndChannelAbortCtl:
		return core.Tr("主站中止通道", "End channel (ctrl abort)")
	case TOOEndChannelAbortPrt:
		return core.Tr("保护中止通道", "End channel (prot abort)")
	case TOOEndTags:
		return core.Tr("标志传输结束", "End tags")
	case TOOEndTagsAbortCtrl:
		return core.Tr("主站中止标志", "End tags (ctrl abort)")
	case TOOEndTagsAbortProt:
		return core.Tr("保护中止标志", "End tags (prot abort)")
	case TOODataOK:
		return core.Tr("扰动数据肯定认可", "Data OK")
	case TOODataFailed:
		return core.Tr("扰动数据否定认可", "Data failed")
	case TOOChannelOK:
		return core.Tr("通道肯定认可", "Channel OK")
	case TOOChannelFailed:
		return core.Tr("通道否定认可", "Channel failed")
	case TOOTagsOK:
		return core.Tr("标志肯定认可", "Tags OK")
	case TOOTagsFailed:
		return core.Tr("标志否定认可", "Tags failed")
	default:
		return fmt.Sprintf("TOO=%d", too)
	}
}

func ACCName(acc uint8) string {
	switch acc {
	case ACCGlobal:
		return core.Tr("全局", "Global")
	case ACCIL1:
		return "IL1"
	case ACCIL2:
		return "IL2"
	case ACCIL3:
		return "IL3"
	case ACCIN:
		return "IN"
	case ACCVL1E:
		return "VL1E"
	case ACCVL2E:
		return "VL2E"
	case ACCVL3E:
		return "VL3E"
	case ACCVEN:
		return "VEN"
	default:
		return fmt.Sprintf("ACC=%d", acc)
	}
}
