package iec102

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

// ASDU codec errors.
var (
	ErrASDUShort    = errors.New("iec102: ASDU truncated")
	ErrASDUTrailing = errors.New("iec102: trailing bytes in ASDU")
	ErrASDUInvalid  = errors.New("iec102: invalid ASDU field")
	ErrASDUTooLong  = errors.New("iec102: ASDU exceeds 252 bytes")
)

const (
	// ASDUHeaderSize = TypeID(1) + VSQ(1) + COT(1) + CommonAddr(2B LE) + RAD(1).
	ASDUHeaderSize = 6
)

// Standard IEC 60870-5-102:1996 TypeIDs plus DL/T 719-2000 time-sync extension (128).
const (
	TypeSinglePoints    uint8 = 1  // M_SP_TA_2: single-point info w/ CP56Time2b
	TypeAccTotals4      uint8 = 2  // M_IT_TA_2: accounting integrated totals, 4B
	TypeAccTotals3      uint8 = 3  // M_IT_TB_2: accounting integrated totals, 3B
	TypeAccTotals2      uint8 = 4  // M_IT_TC_2: accounting integrated totals, 2B
	TypeResetAccTotals4 uint8 = 5  // M_IT_TD_2: periodical reset accounting totals, 4B
	TypeResetAccTotals3 uint8 = 6  // M_IT_TE_2: periodical reset accounting totals, 3B
	TypeResetAccTotals2 uint8 = 7  // M_IT_TF_2: periodical reset accounting totals, 2B
	TypeOpTotals4       uint8 = 8  // M_IT_TG_2: operational integrated totals, 4B
	TypeOpTotals3       uint8 = 9  // M_IT_TH_2: operational integrated totals, 3B
	TypeOpTotals2       uint8 = 10 // M_IT_TI_2: operational integrated totals, 2B
	TypeResetOpTotals4  uint8 = 11 // M_IT_TK_2: periodical reset operational totals, 4B
	TypeResetOpTotals3  uint8 = 12 // M_IT_TL_2: periodical reset operational totals, 3B
	TypeResetOpTotals2  uint8 = 13 // M_IT_TM_2: periodical reset operational totals, 2B

	TypeEndOfInit   uint8 = 70 // M_EI_NA_2: end of initialization (DL/T 719: IOA=0 + COI)
	TypeProductSpec uint8 = 71 // P_MP_NA_2: manufacturer & product spec (6B)
	TypeSystemTime  uint8 = 72 // M_TI_TA_2: current system time (CP56Time2b)

	TypeReadProduct       uint8 = 100 // C_RD_NA_2: read manufacturer/product spec
	TypeReadSinglePoints  uint8 = 101 // C_SP_NA_2: read all single-point events
	TypeReadSingleRange   uint8 = 102 // C_SP_NB_2: read single-point events by time range
	TypeReadTime          uint8 = 103 // C_TI_NA_2: read current system time
	TypeReadAccOldest     uint8 = 104 // C_CI_NA_2: accounting oldest period
	TypeReadAccOldRange   uint8 = 105 // C_CI_NB_2: accounting oldest + addr range
	TypeReadAccPeriod     uint8 = 106 // C_CI_NC_2: accounting specific period
	TypeReadAccPerRange   uint8 = 107 // C_CI_ND_2: accounting specific period + addr range
	TypeReadRAccOldest    uint8 = 108 // C_CI_NE_2: reset accounting oldest
	TypeReadRAccOldRange  uint8 = 109 // C_CI_NF_2: reset accounting oldest + addr range
	TypeReadRAccPeriod    uint8 = 110 // C_CI_NG_2: reset accounting specific period
	TypeReadRAccPerRange  uint8 = 111 // C_CI_NH_2: reset accounting specific period + addr range
	TypeReadOpOldest      uint8 = 112 // C_CI_NI_2: operational oldest
	TypeReadOpOldRange    uint8 = 113 // C_CI_NK_2: operational oldest + addr range
	TypeReadOpPeriod      uint8 = 114 // C_CI_NL_2: operational specific period
	TypeReadOpPerRange    uint8 = 115 // C_CI_NM_2: operational specific period + addr range
	TypeReadROpOldest     uint8 = 116 // C_CI_NN_2: reset operational oldest
	TypeReadROpOldRange   uint8 = 117 // C_CI_NO_2: reset operational oldest + addr range
	TypeReadROpPeriod     uint8 = 118 // C_CI_NP_2: reset operational specific period
	TypeReadROpPerRange   uint8 = 119 // C_CI_NQ_2: reset operational specific period + addr range
	TypeReadAccTimeRange  uint8 = 120 // C_CI_NR_2: accounting time range + addr range
	TypeReadRAccTimeRange uint8 = 121 // C_CI_NS_2: reset accounting time range + addr range
	TypeReadOpTimeRange   uint8 = 122 // C_CI_NT_2: operational time range + addr range
	TypeReadROpTimeRange  uint8 = 123 // C_CI_NU_2: reset operational time range + addr range

	// TypeTimeSync is the DL/T 719-2000 / domestic utility extension (C_SYN_TA_2 / C_TI_NB_2).
	TypeTimeSync uint8 = 128
)

// Causes of transmission (bits 0..5); bit 6 = P/N (negative), bit 7 = T (test).
const (
	CauseSpontaneous       uint8 = 3
	CauseInitialized       uint8 = 4
	CauseRequest           uint8 = 5
	CauseActivation        uint8 = 6
	CauseActivationCon     uint8 = 7
	CauseDeactivation      uint8 = 8
	CauseDeactivationCon   uint8 = 9
	CauseActivationTerm    uint8 = 10
	CauseNoRecord          uint8 = 13
	CauseUnknownType       uint8 = 14
	CauseUnknownRecordNum  uint8 = 15
	CauseUnknownRecordAddr uint8 = 16
	CauseNoObject          uint8 = 17
	CauseNoPeriod          uint8 = 18
	CauseTimeSyncExt       uint8 = 48 // DL/T 719 domestic extension for time sync

	CauseNegativeBit uint8 = 0x40
	CauseTestBit     uint8 = 0x80
)

// Record addresses (RAD, Beckhoff TS650x §9.1.8 & DL/T 719-2000).
const (
	RecordDefault          uint8 = 0
	RecordAccountingPeriod uint8 = 1
	RecordPeriod1          uint8 = 11
	RecordPeriod2          uint8 = 12
	RecordPeriod3          uint8 = 13
	RecordDaily1           uint8 = 21
	RecordMonthly1         uint8 = 31
	RecordYearly1          uint8 = 41
	RecordOldestSingle     uint8 = 50
	RecordAllSingle        uint8 = 51
	RecordSinglePart1      uint8 = 52
)

// Quality descriptor bits following each counter value.
const (
	QualityInvalid  uint8 = 0x80 // IV: counter reading invalid
	QualityAdjusted uint8 = 0x40 // CA: counter adjusted
	QualityCarry    uint8 = 0x20 // CY: counter carry/overflow
	QualitySeqMask  uint8 = 0x1F // SEQ: sequence number 0..31
)

// Cause of initialization (COI) for M_EI_NA_2 (70).
const (
	COILocalPowerOn  uint8 = 0
	COILocalReset    uint8 = 1
	COIRemoteReset   uint8 = 2
	COIParamChanged  uint8 = 0x80
)

// ReadSelection classifies what a C_CI_* read command selects.
type ReadSelection uint8

const (
	SelectNone ReadSelection = iota
	SelectOldest
	SelectOldestRange
	SelectPeriod
	SelectPeriodRange
	SelectTimeRange
)

// TotalsFamily classifies the 4 integrated totals families.
type TotalsFamily uint8

const (
	FamilyNone TotalsFamily = iota
	FamilyAccounting
	FamilyResetAccounting
	FamilyOperational
	FamilyResetOperational
)

func CounterWidthOfType(typeID uint8) (int, bool) {
	if typeID < TypeAccTotals4 || typeID > TypeResetOpTotals2 {
		return 0, false
	}
	return 4 - int(typeID-TypeAccTotals4)%3, true
}

func FamilyOfType(typeID uint8) TotalsFamily {
	switch {
	case typeID >= TypeAccTotals4 && typeID <= TypeResetOpTotals2:
		return TotalsFamily(1 + (typeID-TypeAccTotals4)/3)
	case typeID >= TypeReadAccOldest && typeID <= TypeReadROpPerRange:
		return TotalsFamily(1 + (typeID-TypeReadAccOldest)/4)
	case typeID >= TypeReadAccTimeRange && typeID <= TypeReadROpTimeRange:
		return TotalsFamily(1 + typeID - TypeReadAccTimeRange)
	}
	return FamilyNone
}

func TotalsTypeForFamily(fam TotalsFamily, width int) uint8 {
	if width < 2 || width > 4 {
		width = 4
	}
	base := uint8(TypeAccTotals4)
	switch fam {
	case FamilyAccounting:
		base = TypeAccTotals4
	case FamilyResetAccounting:
		base = TypeResetAccTotals4
	case FamilyOperational:
		base = TypeOpTotals4
	case FamilyResetOperational:
		base = TypeResetOpTotals4
	default:
		base = TypeOpTotals4
	}
	return base + uint8(4-width)
}

func ReadSelectionOfType(typeID uint8) ReadSelection {
	switch {
	case typeID >= TypeReadAccOldest && typeID <= TypeReadROpPerRange:
		return ReadSelection(1 + (typeID-TypeReadAccOldest)%4)
	case typeID >= TypeReadAccTimeRange && typeID <= TypeReadROpTimeRange:
		return SelectTimeRange
	}
	return SelectNone
}

func IsReadCommand(typeID uint8) bool {
	return typeID >= TypeReadProduct && typeID <= TypeReadROpTimeRange
}

func TypeName(typeID uint8) string {
	names := map[uint8]string{
		1:   "M_SP_TA_2 " + core.Tr("带时标单点信息", "Single-point w/ TimeB"),
		2:   "M_IT_TA_2 " + core.Tr("记账累计量(4B)", "Accounting Totals (4B)"),
		3:   "M_IT_TB_2 " + core.Tr("记账累计量(3B)", "Accounting Totals (3B)"),
		4:   "M_IT_TC_2 " + core.Tr("记账累计量(2B)", "Accounting Totals (2B)"),
		5:   "M_IT_TD_2 " + core.Tr("周期复位记账累计量(4B)", "Reset Acc. Totals (4B)"),
		6:   "M_IT_TE_2 " + core.Tr("周期复位记账累计量(3B)", "Reset Acc. Totals (3B)"),
		7:   "M_IT_TF_2 " + core.Tr("周期复位记账累计量(2B)", "Reset Acc. Totals (2B)"),
		8:   "M_IT_TG_2 " + core.Tr("运行累计量(4B)", "Operational Totals (4B)"),
		9:   "M_IT_TH_2 " + core.Tr("运行累计量(3B)", "Operational Totals (3B)"),
		10:  "M_IT_TI_2 " + core.Tr("运行累计量(2B)", "Operational Totals (2B)"),
		11:  "M_IT_TK_2 " + core.Tr("周期复位运行累计量(4B)", "Reset Op. Totals (4B)"),
		12:  "M_IT_TL_2 " + core.Tr("周期复位运行累计量(3B)", "Reset Op. Totals (3B)"),
		13:  "M_IT_TM_2 " + core.Tr("周期复位运行累计量(2B)", "Reset Op. Totals (2B)"),
		70:  "M_EI_NA_2 " + core.Tr("初始化结束", "End of Init"),
		71:  "P_MP_NA_2 " + core.Tr("制造厂与产品规范", "Product Spec"),
		72:  "M_TI_TA_2 " + core.Tr("当前系统时间", "Current System Time"),
		100: "C_RD_NA_2 " + core.Tr("读制造厂与产品规范", "Read Product Spec"),
		101: "C_SP_NA_2 " + core.Tr("读单点信息记录", "Read Single Points"),
		102: "C_SP_NB_2 " + core.Tr("按时间读单点记录", "Read Single Points Range"),
		103: "C_TI_NA_2 " + core.Tr("读当前系统时间", "Read System Time"),
		104: "C_CI_NA_2 " + core.Tr("读最早记账累计量", "Read Oldest Acc."),
		105: "C_CI_NB_2 " + core.Tr("读最早记账(地址范围)", "Read Oldest Acc. Range"),
		106: "C_CI_NC_2 " + core.Tr("读指定时段记账", "Read Period Acc."),
		107: "C_CI_ND_2 " + core.Tr("读指定时段记账(范围)", "Read Period Acc. Range"),
		108: "C_CI_NE_2 " + core.Tr("读最早复位记账", "Read Oldest Reset Acc."),
		109: "C_CI_NF_2 " + core.Tr("读最早复位记账(范围)", "Read Oldest Reset Acc. Range"),
		110: "C_CI_NG_2 " + core.Tr("读指定时段复位记账", "Read Period Reset Acc."),
		111: "C_CI_NH_2 " + core.Tr("读指定时段复位记账(范围)", "Read Period Reset Acc. Range"),
		112: "C_CI_NI_2 " + core.Tr("读最早运行累计量", "Read Oldest Op."),
		113: "C_CI_NK_2 " + core.Tr("读最早运行(范围)", "Read Oldest Op. Range"),
		114: "C_CI_NL_2 " + core.Tr("读指定时段运行", "Read Period Op."),
		115: "C_CI_NM_2 " + core.Tr("读指定时段运行(范围)", "Read Period Op. Range"),
		116: "C_CI_NN_2 " + core.Tr("读最早复位运行", "Read Oldest Reset Op."),
		117: "C_CI_NO_2 " + core.Tr("读最早复位运行(范围)", "Read Oldest Reset Op. Range"),
		118: "C_CI_NP_2 " + core.Tr("读指定时段复位运行", "Read Period Reset Op."),
		119: "C_CI_NQ_2 " + core.Tr("读指定时段复位运行(范围)", "Read Period Reset Op. Range"),
		120: "C_CI_NR_2 " + core.Tr("按时间读记账累计量", "Read Acc. Time Range"),
		121: "C_CI_NS_2 " + core.Tr("按时间读复位记账", "Read Reset Acc. Range"),
		122: "C_CI_NT_2 " + core.Tr("按时间读运行累计量", "Read Op. Time Range"),
		123: "C_CI_NU_2 " + core.Tr("按时间读复位运行", "Read Reset Op. Range"),
		128: "C_SYN_TA_2 " + core.Tr("时间同步(DL/T 719扩展)", "Time Sync (DL/T 719)"),
	}
	if s, ok := names[typeID]; ok {
		return s
	}
	return fmt.Sprintf("TypeID(%d)", typeID)
}

func COTName(cot uint8) string {
	code := cot & 0x3F
	var base string
	switch code {
	case CauseSpontaneous:
		base = core.Tr("自发/突发", "Spontaneous")
	case CauseInitialized:
		base = core.Tr("初始化", "Initialized")
	case CauseRequest:
		base = core.Tr("请求/被请求", "Request")
	case CauseActivation:
		base = core.Tr("激活", "Activation")
	case CauseActivationCon:
		base = core.Tr("激活确认", "ActCon")
	case CauseDeactivation:
		base = core.Tr("停止激活", "Deact")
	case CauseDeactivationCon:
		base = core.Tr("停止激活确认", "DeactCon")
	case CauseActivationTerm:
		base = core.Tr("激活终止", "ActTerm")
	case CauseNoRecord:
		base = core.Tr("无所请求记录", "No record")
	case CauseUnknownType:
		base = core.Tr("未知 ASDU 类型", "Unknown type")
	case CauseUnknownRecordNum:
		base = core.Tr("未知记录序号", "Unknown record #")
	case CauseUnknownRecordAddr:
		base = core.Tr("未知记录/公共地址", "Unknown record/CA")
	case CauseNoObject:
		base = core.Tr("无所请求信息体", "Object unavailable")
	case CauseNoPeriod:
		base = core.Tr("无所请求累计时段", "Period unavailable")
	case CauseTimeSyncExt:
		base = core.Tr("时间同步(扩展)", "Time sync (ext)")
	default:
		base = fmt.Sprintf("COT=%d", code)
	}
	if cot&CauseNegativeBit != 0 {
		base += core.Tr(" [否定 P/N=1]", " [NEG]")
	}
	if cot&CauseTestBit != 0 {
		base += " [T=1]"
	}
	return base
}

func RADName(rad uint8) string {
	switch rad {
	case RecordDefault:
		return core.Tr("默认(0)", "Default(0)")
	case RecordAccountingPeriod:
		return core.Tr("记账时段(1)", "Accounting(1)")
	case RecordPeriod1:
		return core.Tr("累计时段1(11)", "Period 1(11)")
	case RecordPeriod2:
		return core.Tr("累计时段2(12)", "Period 2(12)")
	case RecordPeriod3:
		return core.Tr("累计时段3(13)", "Period 3(13)")
	case RecordDaily1:
		return core.Tr("日统计1(21)", "Daily 1(21)")
	case RecordMonthly1:
		return core.Tr("月统计1(31)", "Monthly 1(31)")
	case RecordYearly1:
		return core.Tr("年统计1(41)", "Yearly 1(41)")
	case RecordOldestSingle:
		return core.Tr("最早单点(50)", "Oldest SP(50)")
	case RecordAllSingle:
		return core.Tr("全部单点(51)", "All SP(51)")
	case RecordSinglePart1:
		return core.Tr("单点区段1(52)", "SP Part 1(52)")
	default:
		return fmt.Sprintf("RAD=%d", rad)
	}
}

func FormatQualityFlags(q uint8) string {
	var parts []string
	if q&QualityInvalid != 0 {
		parts = append(parts, "IV=1")
	} else {
		parts = append(parts, "IV=0")
	}
	if q&QualityAdjusted != 0 {
		parts = append(parts, "CA=1")
	} else {
		parts = append(parts, "CA=0")
	}
	if q&QualityCarry != 0 {
		parts = append(parts, "CY=1")
	} else {
		parts = append(parts, "CY=0")
	}
	parts = append(parts, fmt.Sprintf("SEQ=%d", q&QualitySeqMask))
	return strings.Join(parts, " ")
}

func IsCOTRefusal(cot uint8) bool {
	code := cot & 0x3F
	return cot&CauseNegativeBit != 0 || (code >= CauseNoRecord && code <= CauseNoPeriod)
}

// --- ASDU and concrete bodies ---

type ASDUBody interface {
	BodyType() uint8
	BodyObjects() int
	EncodeBody() ([]byte, error)
}

// ASDU models one IEC 60870-5-102 application service data unit.
type ASDU struct {
	TypeID     uint8
	VSQ        uint8
	COT        uint8
	CommonAddr uint16 // 2B LE
	RAD        uint8  // 1B Record Address
	Body       ASDUBody
}

func NewASDU(cot uint8, ca uint16, rad uint8, body ASDUBody) *ASDU {
	return &ASDU{
		TypeID:     body.BodyType(),
		VSQ:        uint8(body.BodyObjects() & 0x7F),
		COT:        cot,
		CommonAddr: ca,
		RAD:        rad,
		Body:       body,
	}
}

func (a *ASDU) Mirrors(req *ASDU) bool {
	return a != nil && req != nil && a.TypeID == req.TypeID && a.CommonAddr == req.CommonAddr && a.RAD == req.RAD
}

func (a *ASDU) Encode() ([]byte, error) {
	if a.Body == nil {
		return nil, fmt.Errorf("%w: nil body", ErrASDUInvalid)
	}
	t := a.TypeID
	if _, isRaw := a.Body.(RawBody); !isRaw {
		t = a.Body.BodyType()
	}
	vsq := a.VSQ
	switch a.Body.(type) {
	case IntegratedTotalsBody, SinglePointsBody:
		n := a.Body.BodyObjects()
		if n < 0 || n > 0x7F {
			return nil, fmt.Errorf("%w: VSQ count %d out of range", ErrASDUInvalid, n)
		}
		vsq = (vsq & 0x80) | uint8(n)
	}
	payload, err := a.Body.EncodeBody()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, ASDUHeaderSize+len(payload))
	out = append(out, t, vsq, a.COT, byte(a.CommonAddr&0xFF), byte(a.CommonAddr>>8), a.RAD)
	out = append(out, payload...)
	if len(out) > MaxASDUSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrASDUTooLong, len(out), MaxASDUSize)
	}
	return out, nil
}

// SinglePointItem represents one element inside M_SP_TA_2 (1).
type SinglePointItem struct {
	Addr      uint8
	On        bool
	Qualifier uint8 // 0..127 (bits 1..7)
	Time      CP56Time2b
}

type SinglePointsBody struct {
	Points []SinglePointItem
}

func (SinglePointsBody) BodyType() uint8     { return TypeSinglePoints }
func (b SinglePointsBody) BodyObjects() int  { return len(b.Points) }
func (b SinglePointsBody) EncodeBody() ([]byte, error) {
	out := make([]byte, 0, len(b.Points)*9)
	for _, p := range b.Points {
		if p.Qualifier > 127 {
			return nil, fmt.Errorf("%w: SPQ %d > 127", ErrASDUInvalid, p.Qualifier)
		}
		v := p.Qualifier << 1
		if p.On {
			v |= 1
		}
		out = append(out, p.Addr, v)
		out = append(out, p.Time.Encode()...)
	}
	return out, nil
}

// IntegratedTotalItem represents one counter reading inside M_IT_* (2..13).
type IntegratedTotalItem struct {
	Addr      uint8
	Value     uint32 // 4B/3B/2B unsigned LE
	Quality   uint8  // IV(7) CA(6) CY(5) SEQ(0..4)
	Signature uint8  // optional
}

type IntegratedTotalsBody struct {
	TypeID uint8
	Totals []IntegratedTotalItem
	Signed bool
	Time   CP40Time2a
}

func (b IntegratedTotalsBody) BodyType() uint8    { return b.TypeID }
func (b IntegratedTotalsBody) BodyObjects() int   { return len(b.Totals) }
func (b IntegratedTotalsBody) EncodeBody() ([]byte, error) {
	w, ok := CounterWidthOfType(b.TypeID)
	if !ok {
		return nil, fmt.Errorf("%w: type %d is not integrated totals", ErrASDUInvalid, b.TypeID)
	}
	itemSize := w + 2
	if b.Signed {
		itemSize++
	}
	out := make([]byte, 0, len(b.Totals)*itemSize+SizeCP40)
	for _, it := range b.Totals {
		if w < 4 && it.Value >= (1<<uint(8*w)) {
			return nil, fmt.Errorf("%w: value %d exceeds %d-byte counter", ErrASDUInvalid, it.Value, w)
		}
		out = append(out, it.Addr)
		for i := 0; i < w; i++ {
			out = append(out, byte(it.Value>>(8*i)))
		}
		out = append(out, it.Quality)
		if b.Signed {
			out = append(out, it.Signature)
		}
	}
	out = append(out, b.Time.Encode()...)
	return out, nil
}

// EndOfInitBody models M_EI_NA_2 (70) per DL/T 719 / sd102: IOA(1B)=0 + COI(1B).
type EndOfInitBody struct {
	IOA uint8
	COI uint8
}

func (EndOfInitBody) BodyType() uint8   { return TypeEndOfInit }
func (EndOfInitBody) BodyObjects() int  { return 1 }
func (b EndOfInitBody) EncodeBody() ([]byte, error) {
	return []byte{b.IOA, b.COI}, nil
}

// ProductSpecBody models P_MP_NA_2 (71): Standard(1B) + Manufacturer(1B) + Product(4B LE).
type ProductSpecBody struct {
	Standard     uint8
	Manufacturer uint8
	Product      uint32
}

func (ProductSpecBody) BodyType() uint8  { return TypeProductSpec }
func (ProductSpecBody) BodyObjects() int { return 1 }
func (b ProductSpecBody) EncodeBody() ([]byte, error) {
	out := make([]byte, 6)
	out[0] = b.Standard
	out[1] = b.Manufacturer
	binary.LittleEndian.PutUint32(out[2:6], b.Product)
	return out, nil
}

// SystemTimeBody models M_TI_TA_2 (72): CP56Time2b (7B).
type SystemTimeBody struct {
	Time CP56Time2b
}

func (SystemTimeBody) BodyType() uint8  { return TypeSystemTime }
func (SystemTimeBody) BodyObjects() int { return 1 }
func (b SystemTimeBody) EncodeBody() ([]byte, error) {
	return b.Time.Encode(), nil
}

// TimeSyncBody models DL/T 719 extension C_SYN_TA_2 / C_TI_NB_2 (128): CP56Time2b (7B).
type TimeSyncBody struct {
	Time CP56Time2b
}

func (TimeSyncBody) BodyType() uint8  { return TypeTimeSync }
func (TimeSyncBody) BodyObjects() int { return 1 }
func (b TimeSyncBody) EncodeBody() ([]byte, error) {
	return b.Time.Encode(), nil
}

// ReadBody models standard read commands C_RD_NA_2 .. C_CI_NU_2 (100..123).
type ReadBody struct {
	TypeID uint8
	First  uint8
	Last   uint8
	From   CP40Time2a
	To     CP40Time2a
}

func readBodyLen(typeID uint8) int {
	switch typeID {
	case TypeReadProduct, TypeReadSinglePoints, TypeReadTime:
		return 0
	case TypeReadSingleRange:
		return 2 * SizeCP40
	}
	switch ReadSelectionOfType(typeID) {
	case SelectOldest:
		return 0
	case SelectOldestRange:
		return 2
	case SelectPeriod:
		return SizeCP40
	case SelectPeriodRange:
		return 2 + SizeCP40
	case SelectTimeRange:
		return 2 + 2*SizeCP40
	default:
		return -1
	}
}

func (b ReadBody) BodyType() uint8 { return b.TypeID }
func (b ReadBody) BodyObjects() int {
	if readBodyLen(b.TypeID) == 0 {
		return 0
	}
	return 1
}

func (b ReadBody) EncodeBody() ([]byte, error) {
	if readBodyLen(b.TypeID) < 0 {
		return nil, fmt.Errorf("%w: type %d is not a read command", ErrASDUInvalid, b.TypeID)
	}
	if b.TypeID == TypeReadSingleRange {
		out := make([]byte, 0, 2*SizeCP40)
		out = append(out, b.From.Encode()...)
		out = append(out, b.To.Encode()...)
		return out, nil
	}
	var out []byte
	sel := ReadSelectionOfType(b.TypeID)
	if sel == SelectOldestRange || sel == SelectPeriodRange || sel == SelectTimeRange {
		out = append(out, b.First, b.Last)
	}
	if sel == SelectPeriod || sel == SelectPeriodRange || sel == SelectTimeRange {
		out = append(out, b.From.Encode()...)
	}
	if sel == SelectTimeRange {
		out = append(out, b.To.Encode()...)
	}
	return out, nil
}

// RawBody preserves uninterpreted/private payloads verbatim.
type RawBody struct {
	Data []byte
}

func (RawBody) BodyType() uint8              { return 0 }
func (RawBody) BodyObjects() int             { return 0 }
func (b RawBody) EncodeBody() ([]byte, error) { return append([]byte(nil), b.Data...), nil }

// DecodeASDU decodes a complete IEC 60870-5-102 ASDU.
func DecodeASDU(raw []byte) (*ASDU, error) {
	if len(raw) < ASDUHeaderSize {
		return nil, fmt.Errorf("%w: %d < %d", ErrASDUShort, len(raw), ASDUHeaderSize)
	}
	if len(raw) > MaxASDUSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrASDUTooLong, len(raw), MaxASDUSize)
	}
	a := &ASDU{
		TypeID:     raw[0],
		VSQ:        raw[1],
		COT:        raw[2],
		CommonAddr: binary.LittleEndian.Uint16(raw[3:5]),
		RAD:        raw[5],
	}
	data := raw[ASDUHeaderSize:]
	n := int(a.VSQ & 0x7F)
	sq := (a.VSQ & 0x80) != 0

	var (
		body ASDUBody
		err  error
	)
	switch {
	case a.TypeID == TypeSinglePoints && !sq:
		body, err = decodeSinglePointsBody(n, data)
	case a.TypeID >= TypeAccTotals4 && a.TypeID <= TypeResetOpTotals2 && !sq:
		body, err = decodeIntegratedTotalsBody(a.TypeID, n, data)
	case a.TypeID == TypeEndOfInit:
		if len(data) == 2 {
			body = EndOfInitBody{IOA: data[0], COI: data[1]}
		} else if len(data) == 1 {
			body = EndOfInitBody{COI: data[0]}
		} else {
			body = RawBody{Data: append([]byte(nil), data...)}
		}
	case a.TypeID == TypeProductSpec:
		if len(data) != 6 {
			err = fmt.Errorf("%w: P_MP_NA_2 needs 6 bytes, got %d", ErrASDUInvalid, len(data))
		} else {
			body = ProductSpecBody{
				Standard:     data[0],
				Manufacturer: data[1],
				Product:      binary.LittleEndian.Uint32(data[2:6]),
			}
		}
	case a.TypeID == TypeSystemTime:
		var t CP56Time2b
		t, err = DecodeCP56(data)
		if err == nil && len(data) != SizeCP56 {
			err = fmt.Errorf("%w: %d trailing", ErrASDUTrailing, len(data)-SizeCP56)
		}
		if err == nil {
			body = SystemTimeBody{Time: t}
		}
	case a.TypeID == TypeTimeSync:
		var t CP56Time2b
		t, err = DecodeCP56(data)
		if err == nil && len(data) != SizeCP56 {
			err = fmt.Errorf("%w: %d trailing", ErrASDUTrailing, len(data)-SizeCP56)
		}
		if err == nil {
			body = TimeSyncBody{Time: t}
		}
	case IsReadCommand(a.TypeID):
		body, err = decodeReadBody(a.TypeID, data)
	default:
		body = RawBody{Data: append([]byte(nil), data...)}
	}

	if err != nil {
		if IsCOTRefusal(a.COT) {
			// Stations are allowed to return refusal ASDUs with truncated/empty object echoes.
			a.Body = RawBody{Data: append([]byte(nil), data...)}
			return a, nil
		}
		return nil, fmt.Errorf("TypeID %d: %w", a.TypeID, err)
	}
	a.Body = body
	return a, nil
}

func decodeSinglePointsBody(n int, data []byte) (SinglePointsBody, error) {
	want := n * (2 + SizeCP56)
	if len(data) < want {
		return SinglePointsBody{}, fmt.Errorf("%w: M_SP_TA_2 need %d, got %d", ErrASDUShort, want, len(data))
	}
	if len(data) > want {
		return SinglePointsBody{}, fmt.Errorf("%w: M_SP_TA_2 extra %d bytes", ErrASDUTrailing, len(data)-want)
	}
	pts := make([]SinglePointItem, n)
	off := 0
	for i := 0; i < n; i++ {
		addr := data[off]
		v := data[off+1]
		tm, err := DecodeCP56(data[off+2 : off+9])
		if err != nil {
			return SinglePointsBody{}, err
		}
		pts[i] = SinglePointItem{Addr: addr, On: v&1 != 0, Qualifier: v >> 1, Time: tm}
		off += 9
	}
	return SinglePointsBody{Points: pts}, nil
}

func decodeIntegratedTotalsBody(typeID uint8, n int, data []byte) (IntegratedTotalsBody, error) {
	w, ok := CounterWidthOfType(typeID)
	if !ok {
		return IntegratedTotalsBody{}, fmt.Errorf("%w: not totals type %d", ErrASDUInvalid, typeID)
	}
	plain := n*(w+2) + SizeCP40
	signed := n*(w+3) + SizeCP40
	isSigned := false
	switch len(data) {
	case plain:
	case signed:
		if n == 0 {
			return IntegratedTotalsBody{}, fmt.Errorf("%w: empty totals body", ErrASDUInvalid)
		}
		isSigned = true
	default:
		return IntegratedTotalsBody{}, fmt.Errorf("%w: %d bytes for %d totals (want %d or %d)", ErrASDUInvalid, len(data), n, plain, signed)
	}
	items := make([]IntegratedTotalItem, n)
	off := 0
	for i := 0; i < n; i++ {
		addr := data[off]
		off++
		var val uint32
		for k := 0; k < w; k++ {
			val |= uint32(data[off+k]) << uint(8*k)
		}
		off += w
		q := data[off]
		off++
		var sig uint8
		if isSigned {
			sig = data[off]
			off++
		}
		items[i] = IntegratedTotalItem{Addr: addr, Value: val, Quality: q, Signature: sig}
	}
	tm, err := DecodeCP40(data[off : off+SizeCP40])
	if err != nil {
		return IntegratedTotalsBody{}, err
	}
	return IntegratedTotalsBody{
		TypeID: typeID,
		Totals: items,
		Signed: isSigned,
		Time:   tm,
	}, nil
}

func decodeReadBody(typeID uint8, data []byte) (ReadBody, error) {
	want := readBodyLen(typeID)
	if want < 0 {
		return ReadBody{}, fmt.Errorf("%w: invalid read type %d", ErrASDUInvalid, typeID)
	}
	if len(data) < want {
		return ReadBody{}, fmt.Errorf("%w: read type %d need %d, got %d", ErrASDUShort, typeID, want, len(data))
	}
	if len(data) > want {
		return ReadBody{}, fmt.Errorf("%w: read type %d extra %d bytes", ErrASDUTrailing, typeID, len(data)-want)
	}
	b := ReadBody{TypeID: typeID}
	off := 0
	if typeID == TypeReadSingleRange {
		t1, err := DecodeCP40(data[0:SizeCP40])
		if err != nil {
			return ReadBody{}, err
		}
		t2, err := DecodeCP40(data[SizeCP40 : 2*SizeCP40])
		if err != nil {
			return ReadBody{}, err
		}
		b.From, b.To = t1, t2
		return b, nil
	}
	sel := ReadSelectionOfType(typeID)
	if sel == SelectOldestRange || sel == SelectPeriodRange || sel == SelectTimeRange {
		b.First = data[off]
		b.Last = data[off+1]
		off += 2
	}
	if sel == SelectPeriod || sel == SelectPeriodRange || sel == SelectTimeRange {
		t1, err := DecodeCP40(data[off : off+SizeCP40])
		if err != nil {
			return ReadBody{}, err
		}
		b.From = t1
		off += SizeCP40
	}
	if sel == SelectTimeRange {
		t2, err := DecodeCP40(data[off : off+SizeCP40])
		if err != nil {
			return ReadBody{}, err
		}
		b.To = t2
	}
	return b, nil
}
