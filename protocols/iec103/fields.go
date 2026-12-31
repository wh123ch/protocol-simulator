package iec103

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
	return fmt.Sprintf(core.Tr("PRM=0(子站) ACD=%d DFC=%d %s", "PRM=0(SEC) ACD=%d DFC=%d %s"), boolInt(b5), boolInt(b4), LinkFCName(false, fc))
}

func formatSOF(sof uint8) string {
	var flags []string
	if sof&SOFTrip != 0 {
		flags = append(flags, "TP(Trip)")
	}
	if sof&SOFTM != 0 {
		flags = append(flags, "TM(Tx)")
	}
	if sof&SOFTest != 0 {
		flags = append(flags, "TEST")
	}
	if sof&SOFOTEV != 0 {
		flags = append(flags, "OTEV")
	}
	if len(flags) == 0 {
		return "0x00"
	}
	return strings.Join(flags, "|")
}

// DescribeFT12Frame decodes any raw IEC 60870-5-103 FT 1.2 frame (0xE5, fixed,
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
	addrLabel := fmt.Sprintf(core.Tr("链路地址 %d", "Link addr %d"), f.LinkAddr)
	if f.LinkAddr == BroadcastLinkAddr {
		addrLabel += core.Tr(" (广播)", " (Broadcast)")
	}

	if f.Kind == FT12KindFixed {
		fc = fmt.Sprintf("FC%d", f.FC)
		fields = []core.FieldDetail{
			{Name: "FT1.2.Start", Raw: "10", Value: core.Tr("固定长帧起始 (0x10)", "Fixed frame start (0x10)")},
			{Name: "FT1.2.Control", Raw: fmt.Sprintf("0x%02X", f.Control), Value: ctrlVal},
			{Name: "FT1.2.Addr", Raw: fmt.Sprintf("0x%02X", f.LinkAddr), Value: addrLabel},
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
		{Name: "FT1.2.Length", Raw: fmt.Sprintf("0x%02X (%d)", l, l), Value: fmt.Sprintf("L1=L2=%d (C+A+ASDU)", l)},
		{Name: "FT1.2.Start2", Raw: "68", Value: core.Tr("可变长帧起始2 (0x68)", "Variable frame start 2 (0x68)")},
		{Name: "FT1.2.Control", Raw: fmt.Sprintf("0x%02X", f.Control), Value: ctrlVal},
		{Name: "FT1.2.Addr", Raw: fmt.Sprintf("0x%02X", f.LinkAddr), Value: addrLabel},
	}

	if len(f.ASDU) == 0 {
		fields = append(fields,
			core.FieldDetail{Name: "ASDU", Raw: "", Value: core.Tr("空 ASDU", "Empty ASDU")},
			core.FieldDetail{Name: "FT1.2.CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
			core.FieldDetail{Name: "FT1.2.End", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
		)
		return LinkFCName(f.PRM, f.FC) + core.Tr(" (空 ASDU)", " (empty ASDU)"), fmt.Sprintf("FC%d", f.FC), fields, true
	}

	a, aerr := DecodeASDU(f.ASDU, nil)
	if aerr != nil {
		fields = append(fields,
			core.FieldDetail{Name: "ASDU.Error", Raw: core.FormatHexBytes(f.ASDU), Value: aerr.Error()},
			core.FieldDetail{Name: "FT1.2.CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
			core.FieldDetail{Name: "FT1.2.End", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
		)
		return core.Tr("ASDU 解析失败: ", "ASDU decode failed: ") + aerr.Error(), "ERR", fields, true
	}

	fc = fmt.Sprintf("ASDU%d", a.TypeID)
	sqText := core.Tr("SQ=0", "SQ=0")
	if a.VSQ&0x80 != 0 {
		sqText = core.Tr("SQ=1", "SQ=1")
	}
	fields = append(fields,
		core.FieldDetail{Name: "ASDU.TypeID", Raw: fmt.Sprintf("%d (0x%02X)", a.TypeID, a.TypeID), Value: TypeName(a.TypeID)},
		core.FieldDetail{Name: "ASDU.VSQ", Raw: fmt.Sprintf("0x%02X", a.VSQ), Value: fmt.Sprintf("%s, N=%d", sqText, a.VSQ&0x7F)},
		core.FieldDetail{Name: "ASDU.COT", Raw: fmt.Sprintf("%d (0x%02X)", a.COT, a.COT), Value: COTName(a.COT)},
		core.FieldDetail{Name: "ASDU.CA", Raw: fmt.Sprintf("%d", a.CA), Value: fmt.Sprintf(core.Tr("公共地址 %d", "Common addr %d"), a.CA)},
		core.FieldDetail{Name: "ASDU.FUN", Raw: fmt.Sprintf("%d (0x%02X)", a.FUN, a.FUN), Value: FunName(a.FUN)},
		core.FieldDetail{Name: "ASDU.INF", Raw: fmt.Sprintf("%d (0x%02X)", a.INF, a.INF), Value: InfName(a.FUN, a.INF)},
	)

	detail := appendASDUBodyFields(&fields, a)
	isErr = a.COT == CauseCommandNack || a.COT == CauseGenericWriteNack || a.COT == CauseGenericReadInvalid
	if eo, ok := a.Body.(EndOfTransmissionBody); ok {
		if eo.TOO == TOOEndDataAbortProt || eo.TOO == TOOEndChannelAbortPrt || eo.TOO == TOOEndTagsAbortProt {
			isErr = true
		}
	}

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
	sum := fmt.Sprintf("FC=%d ASDU%d %s CA=%d COT=%d(%s) FUN=%d INF=%d%s", f.FC, a.TypeID, TypeName(a.TypeID), a.CA, a.COT, COTName(a.COT), a.FUN, a.INF, acdTag)
	if detail != "" {
		sum += " | " + detail
	}
	return sum, fc, fields, isErr
}

func appendASDUBodyFields(fields *[]core.FieldDetail, a *ASDU) string {
	switch b := a.Body.(type) {
	case TimeTaggedBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "DPI", Raw: fmt.Sprintf("%d", b.DPI), Value: DPIName(b.DPI)},
			core.FieldDetail{Name: "CP32Time2a", Raw: FormatCP32(b.Time), Value: FormatCP32(b.Time)},
			core.FieldDetail{Name: "SIN", Raw: fmt.Sprintf("%d (0x%02X)", b.SIN, b.SIN), Value: core.Tr("附加信息(SCN/RII)", "Supplementary info (SCN/RII)")},
		)
		return fmt.Sprintf("DPI=%s @%s SIN=%d", DPIName(b.DPI), FormatCP32(b.Time), b.SIN)

	case RelTimeTaggedBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "DPI", Raw: fmt.Sprintf("%d", b.DPI), Value: DPIName(b.DPI)},
			core.FieldDetail{Name: "RET", Raw: fmt.Sprintf("%d", b.RET), Value: fmt.Sprintf("%d ms", b.RET)},
			core.FieldDetail{Name: "FAN", Raw: fmt.Sprintf("%d", b.FAN), Value: fmt.Sprintf(core.Tr("故障序号 %d", "Fault #%d"), b.FAN)},
			core.FieldDetail{Name: "CP32Time2a", Raw: FormatCP32(b.Time), Value: FormatCP32(b.Time)},
			core.FieldDetail{Name: "SIN", Raw: fmt.Sprintf("%d", b.SIN), Value: fmt.Sprintf("SIN=%d", b.SIN)},
		)
		return fmt.Sprintf("DPI=%s RET=%dms FAN=%d", DPIName(b.DPI), b.RET, b.FAN)

	case MeasurandsBody:
		var parts []string
		for i, v := range b.Values {
			flag := ""
			if v.Overflow {
				flag += " OV"
			}
			if v.Error {
				flag += " ER"
			}
			txt := fmt.Sprintf("raw=%d (%.4f)%s", v.Raw, v.Float(), flag)
			*fields = append(*fields, core.FieldDetail{
				Name:  fmt.Sprintf("MEA[%d]", i),
				Raw:   fmt.Sprintf("0x%04X", v.Word()),
				Value: txt,
			})
			if i < 4 {
				parts = append(parts, fmt.Sprintf("%.3f", v.Float()))
			}
		}
		if len(b.Values) > 4 {
			parts = append(parts, fmt.Sprintf("...(%d)", len(b.Values)))
		}
		return "MEA=[" + strings.Join(parts, ",") + "]"

	case RelTimeMeasurandBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "SCL", Raw: fmt.Sprintf("%.3f", b.SCL), Value: fmt.Sprintf("%.3f Ω", b.SCL)},
			core.FieldDetail{Name: "RET", Raw: fmt.Sprintf("%d", b.RET), Value: fmt.Sprintf("%d ms", b.RET)},
			core.FieldDetail{Name: "FAN", Raw: fmt.Sprintf("%d", b.FAN), Value: fmt.Sprintf(core.Tr("故障序号 %d", "Fault #%d"), b.FAN)},
			core.FieldDetail{Name: "CP32Time2a", Raw: FormatCP32(b.Time), Value: FormatCP32(b.Time)},
		)
		return fmt.Sprintf("SCL=%.3fΩ RET=%dms FAN=%d", b.SCL, b.RET, b.FAN)

	case IdentificationBody:
		vendor := strings.TrimSpace(string(b.ASCII[:]))
		sw := strings.TrimSpace(string(b.Software[:]))
		*fields = append(*fields,
			core.FieldDetail{Name: "COL", Raw: fmt.Sprintf("%d", b.COL), Value: map[uint8]string{2: core.Tr("2(无通用分类)", "2(No generic)"), 3: core.Tr("3(支持通用分类)", "3(With generic)")}[b.COL]},
			core.FieldDetail{Name: "Vendor", Raw: core.FormatHexBytes(b.ASCII[:]), Value: vendor},
			core.FieldDetail{Name: "Software", Raw: core.FormatHexBytes(b.Software[:]), Value: sw},
		)
		return fmt.Sprintf("COL=%d %s/%s", b.COL, vendor, sw)

	case TimeSyncBody:
		tstr := FormatCP56(b.Time)
		*fields = append(*fields, core.FieldDetail{Name: "CP56Time2a", Raw: tstr, Value: tstr})
		return "T=" + tstr

	case GIInitBody:
		*fields = append(*fields, core.FieldDetail{Name: "SCN", Raw: fmt.Sprintf("%d", b.SCN), Value: fmt.Sprintf(core.Tr("扫描序号 %d", "Scan #%d"), b.SCN)})
		return fmt.Sprintf("SCN=%d", b.SCN)

	case GITerminationBody:
		*fields = append(*fields, core.FieldDetail{Name: "SCN", Raw: fmt.Sprintf("%d", b.SCN), Value: fmt.Sprintf(core.Tr("扫描序号 %d", "Scan #%d"), b.SCN)})
		return fmt.Sprintf("SCN=%d", b.SCN)

	case GenericDataBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "RII", Raw: fmt.Sprintf("%d", b.RII), Value: fmt.Sprintf("RII=%d", b.RII)},
			core.FieldDetail{Name: "NGD", Raw: fmt.Sprintf("0x%02X", b.NGD.octet(len(b.Sets))), Value: fmt.Sprintf("NO=%d COUNT=%d CONT=%d", len(b.Sets), boolInt(b.NGD.Count), boolInt(b.NGD.Cont))},
		)
		for i, s := range b.Sets {
			if i >= 12 {
				*fields = append(*fields, core.FieldDetail{Name: "Sets.More", Raw: fmt.Sprintf("+%d", len(b.Sets)-i), Value: core.Tr("其余条目已省略", "Remaining entries omitted")})
				break
			}
			*fields = append(*fields, core.FieldDetail{
				Name:  fmt.Sprintf("Set[%d]", i),
				Raw:   fmt.Sprintf("GIN=%s KOD=%d T=%d", s.GIN, s.KOD, s.Value.GDD.Type),
				Value: fmt.Sprintf("%s (%s) = %s", s.GIN, KODName(s.KOD), FormatGenericValue(s.Value)),
			})
		}
		return fmt.Sprintf("RII=%d NGD=%d", b.RII, len(b.Sets))

	case GenericIdentBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "RII", Raw: fmt.Sprintf("%d", b.RII), Value: fmt.Sprintf("RII=%d", b.RII)},
			core.FieldDetail{Name: "GIN", Raw: b.GIN.String(), Value: b.GIN.String()},
			core.FieldDetail{Name: "NDE", Raw: fmt.Sprintf("0x%02X", b.NDE.octet(len(b.Elements))), Value: fmt.Sprintf("NO=%d COUNT=%d CONT=%d", len(b.Elements), boolInt(b.NDE.Count), boolInt(b.NDE.Cont))},
		)
		for i, e := range b.Elements {
			*fields = append(*fields, core.FieldDetail{
				Name:  fmt.Sprintf("Desc[%d]", i),
				Raw:   fmt.Sprintf("KOD=%d T=%d", e.KOD, e.Value.GDD.Type),
				Value: fmt.Sprintf("%s = %s", KODName(e.KOD), FormatGenericValue(e.Value)),
			})
		}
		return fmt.Sprintf("RII=%d GIN=%s NDE=%d", b.RII, b.GIN, len(b.Elements))

	case GeneralCommandBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "DCO", Raw: fmt.Sprintf("%d", b.DCO), Value: DPIName(b.DCO)},
			core.FieldDetail{Name: "RII", Raw: fmt.Sprintf("%d", b.RII), Value: fmt.Sprintf("RII=%d", b.RII)},
		)
		return fmt.Sprintf("DCO=%s RII=%d", DPIName(b.DCO), b.RII)

	case GenericCommandBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "RII", Raw: fmt.Sprintf("%d", b.RII), Value: fmt.Sprintf("RII=%d", b.RII)},
			core.FieldDetail{Name: "NOG", Raw: fmt.Sprintf("%d", len(b.Items)), Value: fmt.Sprintf(core.Tr("%d 项", "%d item(s)"), len(b.Items))},
		)
		for i, it := range b.Items {
			*fields = append(*fields, core.FieldDetail{
				Name:  fmt.Sprintf("Item[%d]", i),
				Raw:   fmt.Sprintf("%s KOD=%d", it.GIN, it.KOD),
				Value: fmt.Sprintf("GIN=%s (%s)", it.GIN, KODName(it.KOD)),
			})
		}
		return fmt.Sprintf("RII=%d NOG=%d", b.RII, len(b.Items))

	case DisturbanceListBody:
		for i, f := range b.Faults {
			*fields = append(*fields, core.FieldDetail{
				Name:  fmt.Sprintf("Fault[%d]", i),
				Raw:   fmt.Sprintf("FAN=%d SOF=0x%02X", f.FAN, f.SOF),
				Value: fmt.Sprintf("FAN=%d %s @%s", f.FAN, formatSOF(f.SOF), FormatCP56(f.Time)),
			})
		}
		return fmt.Sprintf("Faults=%d", len(b.Faults))

	case DisturbanceOrderBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "TOO", Raw: fmt.Sprintf("%d", b.TOO), Value: TOOName(b.TOO)},
			core.FieldDetail{Name: "TOV", Raw: fmt.Sprintf("%d", b.TOV), Value: core.Tr("1(瞬时值)", "1(Instantaneous)")},
			core.FieldDetail{Name: "FAN", Raw: fmt.Sprintf("%d", b.FAN), Value: fmt.Sprintf("FAN=%d", b.FAN)},
			core.FieldDetail{Name: "ACC", Raw: fmt.Sprintf("%d", b.ACC), Value: ACCName(b.ACC)},
		)
		return fmt.Sprintf("TOO=%d(%s) FAN=%d ACC=%s", b.TOO, TOOName(b.TOO), b.FAN, ACCName(b.ACC))

	case DisturbanceReadyBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "TOV", Raw: fmt.Sprintf("%d", b.TOV), Value: fmt.Sprintf("TOV=%d", b.TOV)},
			core.FieldDetail{Name: "FAN", Raw: fmt.Sprintf("%d", b.FAN), Value: fmt.Sprintf("FAN=%d", b.FAN)},
			core.FieldDetail{Name: "NOF", Raw: fmt.Sprintf("%d", b.NOF), Value: fmt.Sprintf("NOF=%d", b.NOF)},
			core.FieldDetail{Name: "NOC", Raw: fmt.Sprintf("%d", b.NOC), Value: fmt.Sprintf(core.Tr("%d 通道", "%d ch"), b.NOC)},
			core.FieldDetail{Name: "NOE", Raw: fmt.Sprintf("%d", b.NOE), Value: fmt.Sprintf(core.Tr("%d 采样点", "%d pts"), b.NOE)},
			core.FieldDetail{Name: "INT", Raw: fmt.Sprintf("%d", b.INT), Value: fmt.Sprintf("%d µs", b.INT)},
			core.FieldDetail{Name: "CP32Time2a", Raw: FormatCP32(b.Time), Value: FormatCP32(b.Time)},
		)
		return fmt.Sprintf("FAN=%d NOC=%d NOE=%d INT=%dµs", b.FAN, b.NOC, b.NOE, b.INT)

	case ChannelReadyBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "TOV", Raw: fmt.Sprintf("%d", b.TOV), Value: fmt.Sprintf("TOV=%d", b.TOV)},
			core.FieldDetail{Name: "FAN", Raw: fmt.Sprintf("%d", b.FAN), Value: fmt.Sprintf("FAN=%d", b.FAN)},
			core.FieldDetail{Name: "ACC", Raw: fmt.Sprintf("%d", b.ACC), Value: ACCName(b.ACC)},
			core.FieldDetail{Name: "RPV", Raw: fmt.Sprintf("%.3f", b.RPV), Value: core.Tr("一次额定值", "Rated primary")},
			core.FieldDetail{Name: "RSV", Raw: fmt.Sprintf("%.3f", b.RSV), Value: core.Tr("二次额定值", "Rated secondary")},
			core.FieldDetail{Name: "RFA", Raw: fmt.Sprintf("%.4f", b.RFA), Value: core.Tr("参比系数", "Reference factor")},
		)
		return fmt.Sprintf("FAN=%d ACC=%s RPV=%.1f RSV=%.2f", b.FAN, ACCName(b.ACC), b.RPV, b.RSV)

	case TagsReadyBody:
		*fields = append(*fields, core.FieldDetail{Name: "FAN", Raw: fmt.Sprintf("%d", b.FAN), Value: fmt.Sprintf("FAN=%d", b.FAN)})
		return fmt.Sprintf("FAN=%d", b.FAN)

	case TagsBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "FAN", Raw: fmt.Sprintf("%d", b.FAN), Value: fmt.Sprintf("FAN=%d", b.FAN)},
			core.FieldDetail{Name: "NOT", Raw: fmt.Sprintf("%d", len(b.Tags)), Value: fmt.Sprintf("%d", len(b.Tags))},
			core.FieldDetail{Name: "TAP", Raw: fmt.Sprintf("%d", b.TAP), Value: fmt.Sprintf(core.Tr("位置 %d", "Pos %d"), b.TAP)},
		)
		for i, t := range b.Tags {
			*fields = append(*fields, core.FieldDetail{
				Name:  fmt.Sprintf("Tag[%d]", i),
				Raw:   fmt.Sprintf("FUN=%d INF=%d DPI=%d", t.FUN, t.INF, t.DPI),
				Value: fmt.Sprintf("(%d,%d)=%s", t.FUN, t.INF, DPIName(t.DPI)),
			})
		}
		return fmt.Sprintf("FAN=%d TAP=%d NOT=%d", b.FAN, b.TAP, len(b.Tags))

	case DisturbanceValuesBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "FAN", Raw: fmt.Sprintf("%d", b.FAN), Value: fmt.Sprintf("FAN=%d", b.FAN)},
			core.FieldDetail{Name: "ACC", Raw: fmt.Sprintf("%d", b.ACC), Value: ACCName(b.ACC)},
			core.FieldDetail{Name: "NDV", Raw: fmt.Sprintf("%d", len(b.Values)), Value: fmt.Sprintf("%d", len(b.Values))},
			core.FieldDetail{Name: "NFE", Raw: fmt.Sprintf("%d", b.NFE), Value: fmt.Sprintf(core.Tr("首点索引 %d", "First idx %d"), b.NFE)},
		)
		if len(b.Values) > 0 {
			end := len(b.Values)
			if end > 4 {
				end = 4
			}
			var smp []string
			for i := 0; i < end; i++ {
				smp = append(smp, fmt.Sprintf("%d", b.Values[i]))
			}
			*fields = append(*fields, core.FieldDetail{
				Name:  "SDV",
				Raw:   strings.Join(smp, ","),
				Value: fmt.Sprintf(core.Tr("共 %d 点 (F16/32768)", "%d sample(s) (F16/32768)"), len(b.Values)),
			})
		}
		return fmt.Sprintf("FAN=%d ACC=%s NFE=%d NDV=%d", b.FAN, ACCName(b.ACC), b.NFE, len(b.Values))

	case EndOfTransmissionBody:
		*fields = append(*fields,
			core.FieldDetail{Name: "TOO", Raw: fmt.Sprintf("%d", b.TOO), Value: TOOName(b.TOO)},
			core.FieldDetail{Name: "TOV", Raw: fmt.Sprintf("%d", b.TOV), Value: fmt.Sprintf("TOV=%d", b.TOV)},
			core.FieldDetail{Name: "FAN", Raw: fmt.Sprintf("%d", b.FAN), Value: fmt.Sprintf("FAN=%d", b.FAN)},
			core.FieldDetail{Name: "ACC", Raw: fmt.Sprintf("%d", b.ACC), Value: ACCName(b.ACC)},
		)
		return fmt.Sprintf("TOO=%d(%s) FAN=%d ACC=%s", b.TOO, TOOName(b.TOO), b.FAN, ACCName(b.ACC))

	case RawBody:
		*fields = append(*fields, core.FieldDetail{Name: "Raw.Body", Raw: core.FormatHexBytes(b.Data), Value: fmt.Sprintf(core.Tr("%d 字节", "%d byte(s)"), len(b.Data))})
		return fmt.Sprintf("raw=%dB", len(b.Data))
	}
	return ""
}
