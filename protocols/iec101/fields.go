package iec101

import (
	"fmt"
	"strings"

	"protosim/core"
	"protosim/protocols/iec104"
)

func formatControlDetail(c byte) (raw, val string) {
	dir := (c & CtrlDIR) != 0
	prm := (c & CtrlPRM) != 0
	b5 := (c & CtrlFCB) != 0
	b4 := (c & CtrlFCV) != 0
	fc := c & CtrlFCMask
	if prm {
		return fmt.Sprintf("0x%02X", c), fmt.Sprintf(core.Tr("DIR=%d PRM=1(启动) FCB=%d FCV=%d %s", "DIR=%d PRM=1(PRI) FCB=%d FCV=%d %s"), boolInt(dir), boolInt(b5), boolInt(b4), LinkFCName(true, fc))
	}
	return fmt.Sprintf("0x%02X", c), fmt.Sprintf(core.Tr("DIR=%d PRM=0(从动) ACD=%d DFC=%d %s", "DIR=%d PRM=0(SEC) ACD=%d DFC=%d %s"), boolInt(dir), boolInt(b5), boolInt(b4), LinkFCName(false, fc))
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// DescribeFT12Frame decodes any raw FT 1.2 frame (including single-char 0xE5,
// fixed frames, variable frames with ASDU, and malformed/noise frames) into
// non-empty FieldDetail entries for the UI inspector.
func DescribeFT12Frame(raw []byte, addrLen int, appParams iec104.AppParams) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) == 0 {
		return core.Tr("空帧 (0B)", "Empty frame (0B)"), "ERR", []core.FieldDetail{
			{Name: "FT1.2.Error", Raw: "", Value: core.Tr("收到 0 字节空帧", "Received 0-byte empty frame")},
		}, true
	}
	if raw[0] == FT12SingleCharACK && len(raw) == 1 {
		return core.Tr("单字符确认 E5 (ACK / 无数据)", "Single-char ACK E5 (ACK / no data)"), "E5", []core.FieldDetail{
			{Name: "FT1.2.Frame", Raw: "E5", Value: core.Tr("单字符肯定确认 (0xE5, 1B)", "Single-char positive ACK (0xE5, 1B)")},
			{Name: "FT1.2.Meaning", Raw: "ACK", Value: core.Tr("链路层肯定认可或无1/2级数据", "Link positive ACK or no Class 1/2 data")},
		}, false
	}

	f, err := DecodeFT12Frame(raw, addrLen)
	if err != nil {
		return core.Tr("FT1.2 异常帧: ", "FT1.2 invalid frame: ") + err.Error(), "ERR", []core.FieldDetail{
			{Name: "FT1.2.Raw", Raw: iec104.FormatHex(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "FT1.2.Error", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: err.Error()},
		}, true
	}

	ctrlRaw, ctrlVal := formatControlDetail(f.Control)
	if f.Kind == FT12KindFixed {
		fc = fmt.Sprintf("FC%d", f.FC)
		fields = []core.FieldDetail{
			{Name: "FT1.2.Start", Raw: "10", Value: core.Tr("固定长度帧起始 (0x10)", "Fixed-length frame start (0x10)")},
			{Name: "FT1.2.Control", Raw: ctrlRaw, Value: ctrlVal},
		}
		if addrLen > 0 {
			label := fmt.Sprintf(core.Tr("链路地址 %d", "Link addr %d"), f.LinkAddr)
			if IsBroadcastLinkAddr(f.LinkAddr, addrLen) {
				label += core.Tr(" (广播)", " (Broadcast)")
			}
			fields = append(fields, core.FieldDetail{
				Name:  "FT1.2.LinkAddr",
				Raw:   iec104.FormatHex(raw[2 : 2+addrLen]),
				Value: label,
			})
		}
		fields = append(fields,
			core.FieldDetail{Name: "FT1.2.CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
			core.FieldDetail{Name: "FT1.2.End", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
		)
		sum := LinkFCName(f.PRM, f.FC)
		if addrLen > 0 {
			sum = fmt.Sprintf("%s Addr=%d", sum, f.LinkAddr)
		}
		if !f.PRM && f.FCBOrACD {
			sum += " [ACD=1]"
		}
		if !f.PRM && f.FCVOrDFC {
			sum += " [DFC=1]"
		}
		return sum, fc, fields, f.FC == FCNACK || f.FC == FCNotFunctioning || f.FC == FCNotImplemented
	}

	// Variable-length frame
	l := raw[1]
	fields = []core.FieldDetail{
		{Name: "FT1.2.Start1", Raw: "68", Value: core.Tr("可变长度帧起始1 (0x68)", "Variable-length frame start 1 (0x68)")},
		{Name: "FT1.2.Length", Raw: fmt.Sprintf("0x%02X (%d)", l, l), Value: fmt.Sprintf("L1=L2=%d (C+Addr+ASDU)", l)},
		{Name: "FT1.2.Start2", Raw: "68", Value: core.Tr("可变长度帧起始2 (0x68)", "Variable-length frame start 2 (0x68)")},
		{Name: "FT1.2.Control", Raw: ctrlRaw, Value: ctrlVal},
	}
	if addrLen > 0 {
		label := fmt.Sprintf(core.Tr("链路地址 %d", "Link addr %d"), f.LinkAddr)
		if IsBroadcastLinkAddr(f.LinkAddr, addrLen) {
			label += core.Tr(" (广播)", " (Broadcast)")
		}
		fields = append(fields, core.FieldDetail{
			Name:  "FT1.2.LinkAddr",
			Raw:   iec104.FormatHex(raw[5 : 5+addrLen]),
			Value: label,
		})
	}
	if len(f.ASDU) == 0 {
		fields = append(fields,
			core.FieldDetail{Name: "ASDU", Raw: "", Value: core.Tr("空 ASDU", "Empty ASDU")},
			core.FieldDetail{Name: "FT1.2.CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
			core.FieldDetail{Name: "FT1.2.End", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
		)
		return LinkFCName(f.PRM, f.FC) + core.Tr(" (空 ASDU)", " (empty ASDU)"), fmt.Sprintf("FC%d", f.FC), fields, true
	}

	asdu, aerr := iec104.DecodeASDU(f.ASDU, appParams)
	if aerr != nil {
		fields = append(fields,
			core.FieldDetail{Name: "ASDU.Error", Raw: iec104.FormatHex(f.ASDU), Value: aerr.Error()},
			core.FieldDetail{Name: "FT1.2.CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
			core.FieldDetail{Name: "FT1.2.End", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
		)
		return core.Tr("ASDU 解析失败: ", "ASDU decode failed: ") + aerr.Error(), "ERR", fields, true
	}
	fc = fmt.Sprintf("T%d", asdu.TypeID)
	isErr = asdu.Negative || asdu.COT >= 44
	sqText := core.Tr("离散(SQ=0)", "Single(SQ=0)")
	if asdu.IsSequence {
		sqText = core.Tr("连续(SQ=1)", "Sequence(SQ=1)")
	}
	cotFlag := core.Tr("肯定(P/N=0)", "POS(P/N=0)")
	if asdu.Negative {
		cotFlag = core.Tr("否定(P/N=1)", "NEG(P/N=1)")
	}
	if asdu.Test {
		cotFlag += core.Tr(", 测试(T=1)", ", TEST(T=1)")
	}
	fields = append(fields,
		core.FieldDetail{Name: "ASDU.TypeID", Raw: fmt.Sprintf("%d (0x%02X)", asdu.TypeID, asdu.TypeID), Value: asdu.TypeName},
		core.FieldDetail{Name: "ASDU.VSQ", Raw: fmt.Sprintf("0x%02X", f.ASDU[1]), Value: fmt.Sprintf(core.Tr("%s, %d 个对象", "%s, %d objects"), sqText, len(asdu.Objects))},
		core.FieldDetail{Name: "ASDU.COT", Raw: fmt.Sprintf("0x%02X", f.ASDU[2]), Value: fmt.Sprintf("%s, %s, OA=%d", asdu.COTName, cotFlag, asdu.OA)},
		core.FieldDetail{Name: "ASDU.CA", Raw: fmt.Sprintf("%d", asdu.CA), Value: fmt.Sprintf(core.Tr("公共地址 %d (len=%d)", "Common addr %d (len=%d)"), asdu.CA, appParams.SizeCA)},
	)
	limit := len(asdu.Objects)
	if limit > 4 {
		limit = 4
	}
	var briefs []string
	for i := 0; i < limit; i++ {
		o := asdu.Objects[i]
		txt := fmt.Sprintf("IOA=%d %s", o.IOA, briefObjectVal(asdu.TypeID, o))
		if o.HasTime && o.TimeText != "" {
			txt += " @" + o.TimeText
		}
		fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("IO[%d]", i), Raw: o.RawHex, Value: txt})
		briefs = append(briefs, txt)
	}
	if len(asdu.Objects) > limit {
		briefs = append(briefs, fmt.Sprintf(core.Tr("...共 %d 项", "...%d total"), len(asdu.Objects)))
	}
	fields = append(fields,
		core.FieldDetail{Name: "FT1.2.CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
		core.FieldDetail{Name: "FT1.2.End", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
	)
	pn := ""
	if asdu.Negative {
		pn = core.Tr(" [否定]", " [NEG]")
	}
	acd := ""
	if !f.PRM && f.FCBOrACD {
		acd = " [ACD=1]"
	}
	sum := fmt.Sprintf("FC=%d T%d %s%s CA=%d COT=%d%s", f.FC, asdu.TypeID, strings.Split(asdu.TypeName, " ")[0], pn, asdu.CA, asdu.COT, acd)
	if len(briefs) > 0 {
		sum += " | " + strings.Join(briefs, "; ")
	}
	return sum, fc, fields, isErr
}

func briefObjectVal(typeID uint8, o iec104.InfoObject) string {
	switch typeID {
	case iec104.M_SP_NA_1, iec104.M_SP_TA_1, iec104.M_SP_TB_1:
		return fmt.Sprintf("val=%v q=0x%02X", o.BoolVal, o.Quality)
	case iec104.M_DP_NA_1, iec104.M_DP_TA_1, iec104.M_DP_TB_1:
		return fmt.Sprintf("dpi=%d q=0x%02X", o.DPI, o.Quality)
	case iec104.M_ST_NA_1, iec104.M_ST_TA_1, iec104.M_ST_TB_1:
		return fmt.Sprintf("step=%d q=0x%02X", o.StepVal, o.Quality)
	case iec104.M_BO_NA_1, iec104.M_BO_TA_1, iec104.M_BO_TB_1:
		return fmt.Sprintf("bits=0x%08X", o.UintVal)
	case iec104.M_ME_NA_1, iec104.M_ME_TA_1, iec104.M_ME_TD_1, iec104.M_ME_ND_1:
		return fmt.Sprintf("nva=%.4f", o.FloatVal)
	case iec104.M_ME_NB_1, iec104.M_ME_TB_1, iec104.M_ME_TE_1:
		return fmt.Sprintf("sva=%d", o.IntVal)
	case iec104.M_ME_NC_1, iec104.M_ME_TC_1, iec104.M_ME_TF_1:
		return fmt.Sprintf("val=%.3f", o.FloatVal)
	case iec104.M_IT_NA_1, iec104.M_IT_TA_1, iec104.M_IT_TB_1:
		return fmt.Sprintf("cnt=%d", o.IntVal)
	case iec104.C_SC_NA_1:
		if o.SelectExec {
			return fmt.Sprintf(core.Tr("on=%v (选择)", "on=%v (Select)"), o.BoolVal)
		}
		return fmt.Sprintf(core.Tr("on=%v (执行)", "on=%v (Execute)"), o.BoolVal)
	case iec104.C_DC_NA_1, iec104.C_RC_NA_1:
		if o.SelectExec {
			return fmt.Sprintf(core.Tr("dpi=%d (选择)", "dpi=%d (Select)"), o.DPI)
		}
		return fmt.Sprintf(core.Tr("dpi=%d (执行)", "dpi=%d (Execute)"), o.DPI)
	case iec104.C_SE_NA_1, iec104.C_SE_NC_1, iec104.P_ME_NA_1, iec104.P_ME_NC_1:
		return fmt.Sprintf("val=%.3f", o.FloatVal)
	case iec104.C_SE_NB_1, iec104.P_ME_NB_1:
		return fmt.Sprintf("val=%d", o.IntVal)
	case iec104.C_BO_NA_1:
		return fmt.Sprintf("bits=0x%08X", o.UintVal)
	case iec104.C_IC_NA_1:
		return fmt.Sprintf("QOI=%d", o.Qualifier)
	case iec104.C_CI_NA_1:
		return fmt.Sprintf("QCC=0x%02X", o.Qualifier)
	case iec104.C_CS_NA_1:
		return "time=" + o.TimeText
	case iec104.C_TS_NA_1:
		return fmt.Sprintf("TSC=0x%04X", o.UintVal)
	case iec104.C_CD_NA_1:
		return fmt.Sprintf("delay=%dms", o.ElapsedMs)
	case iec104.C_RP_NA_1:
		return fmt.Sprintf("QRP=%d", o.Qualifier)
	case iec104.M_EI_NA_1:
		return fmt.Sprintf("COI=%d", o.Qualifier)
	case iec104.P_AC_NA_1:
		return fmt.Sprintf("QPA=%d", o.Qualifier)
	case iec104.F_FR_NA_1, iec104.F_DR_TA_1:
		return fmt.Sprintf("NOF=%d LOF=%dB", o.NOF, o.FileLen)
	case iec104.F_SR_NA_1:
		return fmt.Sprintf("NOF=%d NOS=%d LOFS=%dB", o.NOF, o.NOS, o.FileLen)
	case iec104.F_SC_NA_1, iec104.F_AF_NA_1:
		return fmt.Sprintf("NOF=%d NOS=%d Q=%d", o.NOF, o.NOS, o.Qualifier)
	case iec104.F_LS_NA_1:
		return fmt.Sprintf("NOF=%d NOS=%d LSQ=%d CHS=0x%02X", o.NOF, o.NOS, o.Qualifier, o.Checksum)
	case iec104.F_SG_NA_1:
		return fmt.Sprintf("NOF=%d NOS=%d LOS=%dB", o.NOF, o.NOS, len(o.SegData))
	default:
		return fmt.Sprintf("q=0x%02X", o.Qualifier)
	}
}
