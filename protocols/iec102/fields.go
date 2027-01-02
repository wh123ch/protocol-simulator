package iec102

import (
	"fmt"
	"strings"

	"protosim/core"
)

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func formatControlValue(c byte) string {
	prm := (c & CtrlPRM) != 0
	b5 := (c & CtrlFCB) != 0
	b4 := (c & CtrlFCV) != 0
	fc := c & CtrlFCMask
	if prm {
		return fmt.Sprintf(core.Tr("PRM=1(主站) FCB=%d FCV=%d %s", "PRM=1(PRI) FCB=%d FCV=%d %s"), boolInt(b5), boolInt(b4), LinkFCName(true, fc))
	}
	return fmt.Sprintf(core.Tr("PRM=0(终端) ACD=%d DFC=%d %s", "PRM=0(SEC) ACD=%d DFC=%d %s"), boolInt(b5), boolInt(b4), LinkFCName(false, fc))
}

func formatCOI(coi uint8) string {
	cause := coi & 0x7F
	pc := (coi & COIParamChanged) != 0
	var s string
	switch cause {
	case COILocalPowerOn:
		s = core.Tr("0(当地电源合上)", "0(Local power-on)")
	case COILocalReset:
		s = core.Tr("1(当地手动复位)", "1(Local manual reset)")
	case COIRemoteReset:
		s = core.Tr("2(远方复位)", "2(Remote reset)")
	default:
		s = fmt.Sprintf("%d", cause)
	}
	if pc {
		s += core.Tr(" [参数已改变]", " [Params changed]")
	}
	return s
}

// DescribeFT12Frame decodes any raw IEC 60870-5-102 FT 1.2 frame (0xE5, 6B fixed,
// variable with ASDU, or malformed bytes) into localized summary, FC badge, and
// non-empty FieldDetail items.
func DescribeFT12Frame(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) == 0 {
		return core.Tr("空帧 (0B)", "Empty frame (0B)"), "ERR", []core.FieldDetail{
			{Name: "FT1.2.Error", Raw: "", Value: core.Tr("收到 0 字节空帧", "Received 0-byte empty frame")},
		}, true
	}
	if raw[0] == FT12SingleCharACK && len(raw) == 1 {
		return core.Tr("单字节确认 E5 (ACK/无数据)", "Single-char E5 (ACK / no data)"), "E5", []core.FieldDetail{
			{Name: "FT1.2.Frame", Raw: "E5", Value: core.Tr("单字符肯定确认 (0xE5, 1B)", "Single-char positive ACK (0xE5, 1B)")},
			{Name: "FT1.2.Meaning", Raw: "ACK", Value: core.Tr("链路肯定确认或无所召唤1/2级数据", "Positive ACK or no Class 1/2 data")},
		}, false
	}

	f, err := DecodeFT12Frame(raw)
	if err != nil {
		return core.Tr("FT1.2 异常帧: ", "FT1.2 invalid frame: ") + err.Error(), "ERR", []core.FieldDetail{
			{Name: "FT1.2.Raw", Raw: core.FormatHexBytes(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d byte(s)"), len(raw))},
			{Name: "FT1.2.Error", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: err.Error()},
		}, true
	}

	ctrlVal := formatControlValue(f.Control)
	addrLabel := fmt.Sprintf(core.Tr("链路地址 %d (2B LE)", "Link addr %d (2B LE)"), f.LinkAddr)
	if f.LinkAddr == BroadcastLinkAddr {
		addrLabel += core.Tr(" (广播)", " (Broadcast)")
	}

	if f.Kind == FT12KindFixed {
		fc = fmt.Sprintf("FC%d", f.FC)
		fields = []core.FieldDetail{
			{Name: "FT1.2.Start", Raw: "10", Value: core.Tr("固定长帧起始 (0x10)", "Fixed frame start (0x10)")},
			{Name: "FT1.2.Control", Raw: fmt.Sprintf("0x%02X", f.Control), Value: ctrlVal},
			{Name: "FT1.2.Addr", Raw: fmt.Sprintf("%02X %02X", byte(f.LinkAddr), byte(f.LinkAddr>>8)), Value: addrLabel},
			{Name: "FT1.2.CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
			{Name: "FT1.2.End", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
		}
		sum := fmt.Sprintf("%s A=%d", LinkFCName(f.PRM, f.FC), f.LinkAddr)
		if !f.PRM && f.FCBOrACD {
			sum += " [ACD=1]"
		}
		if !f.PRM && f.FCVOrDFC {
			sum += " [DFC=1]"
		}
		isErr = !f.PRM && (f.FC == FCNACK || f.FC == FCNotFunctioning || f.FC == FCNotImplemented)
		return sum, fc, fields, isErr
	}

	l := raw[1]
	fields = []core.FieldDetail{
		{Name: "FT1.2.Start1", Raw: "68", Value: core.Tr("可变长帧起始1 (0x68)", "Variable frame start 1 (0x68)")},
		{Name: "FT1.2.Length", Raw: fmt.Sprintf("0x%02X (%d)", l, l), Value: fmt.Sprintf("L1=L2=%d (C+A(2B)+ASDU)", l)},
		{Name: "FT1.2.Start2", Raw: "68", Value: core.Tr("可变长帧起始2 (0x68)", "Variable frame start 2 (0x68)")},
		{Name: "FT1.2.Control", Raw: fmt.Sprintf("0x%02X", f.Control), Value: ctrlVal},
		{Name: "FT1.2.Addr", Raw: fmt.Sprintf("%02X %02X", byte(f.LinkAddr), byte(f.LinkAddr>>8)), Value: addrLabel},
	}

	if len(f.ASDU) == 0 {
		fields = append(fields,
			core.FieldDetail{Name: "ASDU", Raw: "", Value: core.Tr("空 ASDU", "Empty ASDU")},
			core.FieldDetail{Name: "FT1.2.CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
			core.FieldDetail{Name: "FT1.2.End", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
		)
		return LinkFCName(f.PRM, f.FC) + core.Tr(" (空 ASDU)", " (empty ASDU)"), fmt.Sprintf("FC%d", f.FC), fields, true
	}

	a, aerr := DecodeASDU(f.ASDU)
	if aerr != nil {
		fields = append(fields,
			core.FieldDetail{Name: "ASDU.Error", Raw: core.FormatHexBytes(f.ASDU), Value: aerr.Error()},
			core.FieldDetail{Name: "FT1.2.CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
			core.FieldDetail{Name: "FT1.2.End", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
		)
		return core.Tr("ASDU 解析失败: ", "ASDU decode failed: ") + aerr.Error(), "ERR", fields, true
	}

	fc = fmt.Sprintf("ASDU%d", a.TypeID)
	sqText := "SQ=0"
	if a.VSQ&0x80 != 0 {
		sqText = "SQ=1"
	}
	fields = append(fields,
		core.FieldDetail{Name: "ASDU.TypeID", Raw: fmt.Sprintf("%d (0x%02X)", a.TypeID, a.TypeID), Value: TypeName(a.TypeID)},
		core.FieldDetail{Name: "ASDU.VSQ", Raw: fmt.Sprintf("0x%02X", a.VSQ), Value: fmt.Sprintf("%s, N=%d", sqText, a.VSQ&0x7F)},
		core.FieldDetail{Name: "ASDU.COT", Raw: fmt.Sprintf("%d (0x%02X)", a.COT, a.COT), Value: COTName(a.COT)},
		core.FieldDetail{Name: "ASDU.CA", Raw: fmt.Sprintf("%02X %02X", byte(a.CommonAddr), byte(a.CommonAddr>>8)), Value: fmt.Sprintf(core.Tr("公共地址 %d (2B LE)", "Common addr %d (2B LE)"), a.CommonAddr)},
		core.FieldDetail{Name: "ASDU.RAD", Raw: fmt.Sprintf("%d (0x%02X)", a.RAD, a.RAD), Value: RADName(a.RAD)},
	)

	detail := appendASDUBodyFields(&fields, a)
	isErr = IsCOTRefusal(a.COT)

	fields = append(fields,
		core.FieldDetail{Name: "FT1.2.CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
		core.FieldDetail{Name: "FT1.2.End", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
	)

	acdTag := ""
	if !f.PRM && f.FCBOrACD {
		acdTag = " [ACD=1]"
	}
	if !f.PRM && f.FCVOrDFC {
		acdTag += " [DFC=1]"
	}
	sum := fmt.Sprintf("FC=%d ASDU%d %s CA=%d RAD=%d COT=%d(%s)%s", f.FC, a.TypeID, TypeName(a.TypeID), a.CommonAddr, a.RAD, a.COT&0x3F, COTName(a.COT), acdTag)
	if detail != "" {
		sum += " | " + detail
	}
	return sum, fc, fields, isErr
}

func appendASDUBodyFields(fields *[]core.FieldDetail, a *ASDU) string {
	switch b := a.Body.(type) {
	case IntegratedTotalsBody:
		w, _ := CounterWidthOfType(b.TypeID)
		maxShow := len(b.Totals)
		if maxShow > 12 {
			maxShow = 12
		}
		var parts []string
		for i := 0; i < maxShow; i++ {
			it := b.Totals[i]
			val := fmt.Sprintf("IOA=%d val=%d (%s)", it.Addr, it.Value, FormatQualityFlags(it.Quality))
			if b.Signed {
				val += fmt.Sprintf(" sig=0x%02X", it.Signature)
			}
			*fields = append(*fields, core.FieldDetail{
				Name:  fmt.Sprintf("IT[%d]", i),
				Raw:   fmt.Sprintf("IOA=%d %dB Q=0x%02X", it.Addr, w, it.Quality),
				Value: val,
			})
			if i < 4 {
				parts = append(parts, fmt.Sprintf("#%d=%d", it.Addr, it.Value))
			}
		}
		if len(b.Totals) > maxShow {
			*fields = append(*fields, core.FieldDetail{
				Name:  "IT.More",
				Raw:   fmt.Sprintf("+%d", len(b.Totals)-maxShow),
				Value: core.Tr("其余累计量条目已省略", "Remaining totals omitted"),
			})
		}
		if len(b.Totals) > 4 {
			parts = append(parts, fmt.Sprintf("...(%d)", len(b.Totals)))
		}
		tRaw := core.FormatHexBytes(b.Time.Encode())
		*fields = append(*fields, core.FieldDetail{
			Name:  "CP40Time2a",
			Raw:   tRaw,
			Value: b.Time.String(),
		})
		return fmt.Sprintf("N=%d [%s] @%s", len(b.Totals), strings.Join(parts, ","), b.Time.String())

	case SinglePointsBody:
		maxShow := len(b.Points)
		if maxShow > 12 {
			maxShow = 12
		}
		for i := 0; i < maxShow; i++ {
			p := b.Points[i]
			state := core.Tr("0(分/OFF)", "0(OFF)")
			if p.On {
				state = core.Tr("1(合/ON)", "1(ON)")
			}
			*fields = append(*fields, core.FieldDetail{
				Name:  fmt.Sprintf("SP[%d]", i),
				Raw:   fmt.Sprintf("SPA=%d SPI=%d SPQ=%d", p.Addr, boolInt(p.On), p.Qualifier),
				Value: fmt.Sprintf("%s @%s", state, p.Time.String()),
			})
		}
		if len(b.Points) > maxShow {
			*fields = append(*fields, core.FieldDetail{
				Name:  "SP.More",
				Raw:   fmt.Sprintf("+%d", len(b.Points)-maxShow),
				Value: core.Tr("其余单点条目已省略", "Remaining single points omitted"),
			})
		}
		return fmt.Sprintf("SP=%d", len(b.Points))

	case EndOfInitBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "IOA", Raw: fmt.Sprintf("%d", b.IOA), Value: fmt.Sprintf("IOA=%d", b.IOA)},
			core.FieldDetail{Name: "COI", Raw: fmt.Sprintf("0x%02X", b.COI), Value: formatCOI(b.COI)},
		)
		return "COI=" + formatCOI(b.COI)

	case ProductSpecBody:
		yr := 2000 + int(b.Standard>>4)
		mo := int(b.Standard & 0x0F)
		*fields = append(*fields,
			core.FieldDetail{Name: "Standard", Raw: fmt.Sprintf("0x%02X", b.Standard), Value: fmt.Sprintf(core.Tr("规约版本 %04d-%02d", "Standard %04d-%02d"), yr, mo)},
			core.FieldDetail{Name: "Manufacturer", Raw: fmt.Sprintf("%d (0x%02X)", b.Manufacturer, b.Manufacturer), Value: fmt.Sprintf(core.Tr("制造厂代码 %d", "Manufacturer ID %d"), b.Manufacturer)},
			core.FieldDetail{Name: "Product", Raw: fmt.Sprintf("0x%08X", b.Product), Value: fmt.Sprintf(core.Tr("产品代码 %d", "Product ID %d"), b.Product)},
		)
		return fmt.Sprintf("Std=%04d-%02d Mfg=%d Prod=%d", yr, mo, b.Manufacturer, b.Product)

	case SystemTimeBody:
		*fields = append(*fields, core.FieldDetail{
			Name:  "CP56Time2b",
			Raw:   core.FormatHexBytes(b.Time.Encode()),
			Value: b.Time.String(),
		})
		return "T=" + b.Time.String()

	case TimeSyncBody:
		*fields = append(*fields, core.FieldDetail{
			Name:  "CP56Time2b",
			Raw:   core.FormatHexBytes(b.Time.Encode()),
			Value: b.Time.String(),
		})
		return "Sync=" + b.Time.String()

	case ReadBody:
		if b.TypeID == TypeReadSingleRange {
			*fields = append(*fields,
				core.FieldDetail{Name: "From(CP40Time2a)", Raw: core.FormatHexBytes(b.From.Encode()), Value: b.From.String()},
				core.FieldDetail{Name: "To(CP40Time2a)", Raw: core.FormatHexBytes(b.To.Encode()), Value: b.To.String()},
			)
			return fmt.Sprintf("From=%s To=%s", b.From.String(), b.To.String())
		}
		sel := ReadSelectionOfType(b.TypeID)
		var parts []string
		if sel == SelectOldestRange || sel == SelectPeriodRange || sel == SelectTimeRange {
			*fields = append(*fields,
				core.FieldDetail{Name: "FirstIOA", Raw: fmt.Sprintf("%d", b.First), Value: fmt.Sprintf(core.Tr("起始地址 %d", "Start IOA %d"), b.First)},
				core.FieldDetail{Name: "LastIOA", Raw: fmt.Sprintf("%d", b.Last), Value: fmt.Sprintf(core.Tr("终止地址 %d", "End IOA %d"), b.Last)},
			)
			parts = append(parts, fmt.Sprintf("IOA=%d..%d", b.First, b.Last))
		}
		if sel == SelectPeriod || sel == SelectPeriodRange || sel == SelectTimeRange {
			*fields = append(*fields, core.FieldDetail{
				Name:  "From(CP40Time2a)",
				Raw:   core.FormatHexBytes(b.From.Encode()),
				Value: b.From.String(),
			})
			parts = append(parts, "From="+b.From.String())
		}
		if sel == SelectTimeRange {
			*fields = append(*fields, core.FieldDetail{
				Name:  "To(CP40Time2a)",
				Raw:   core.FormatHexBytes(b.To.Encode()),
				Value: b.To.String(),
			})
			parts = append(parts, "To="+b.To.String())
		}
		if len(parts) == 0 {
			*fields = append(*fields, core.FieldDetail{
				Name:  "Read.Object",
				Raw:   "-",
				Value: core.Tr("无信息体(按记录地址 RAD 选择)", "No object (selected by RAD)"),
			})
		}
		return strings.Join(parts, " ")

	case RawBody:
		*fields = append(*fields, core.FieldDetail{
			Name:  "Raw.Body",
			Raw:   core.FormatHexBytes(b.Data),
			Value: fmt.Sprintf(core.Tr("%d 字节", "%d byte(s)"), len(b.Data)),
		})
		return fmt.Sprintf("raw=%dB", len(b.Data))
	}
	return ""
}
