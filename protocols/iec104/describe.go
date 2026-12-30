package iec104

import (
	"fmt"
	"strings"
	"time"

	"protosim/core"
)

func formatObjectBrief(typeID uint8, o InfoObject) string {
	switch typeID {
	case M_SP_NA_1, M_SP_TA_1, M_SP_TB_1:
		return fmt.Sprintf("IOA=%d val=%v q=0x%02X", o.IOA, o.BoolVal, o.Quality)
	case M_DP_NA_1, M_DP_TA_1, M_DP_TB_1:
		return fmt.Sprintf("IOA=%d dpi=%d q=0x%02X", o.IOA, o.DPI, o.Quality)
	case M_ST_NA_1, M_ST_TA_1, M_ST_TB_1:
		return fmt.Sprintf("IOA=%d step=%d t=%v q=0x%02X", o.IOA, o.StepVal, o.BoolVal, o.Quality)
	case M_BO_NA_1, M_BO_TA_1, M_BO_TB_1:
		return fmt.Sprintf("IOA=%d bits=0x%08X q=0x%02X", o.IOA, o.UintVal, o.Quality)
	case M_ME_NA_1, M_ME_TA_1, M_ME_TD_1, M_ME_ND_1:
		return fmt.Sprintf("IOA=%d nva=%.4f", o.IOA, o.FloatVal)
	case P_ME_NA_1:
		return fmt.Sprintf("IOA=%d nva=%.4f QPM=0x%02X(KPA=%d LPC=%d POP=%d)", o.IOA, o.FloatVal, o.Qualifier, o.Qualifier&0x3F, (o.Qualifier>>6)&1, (o.Qualifier>>7)&1)
	case M_ME_NB_1, M_ME_TB_1, M_ME_TE_1:
		return fmt.Sprintf("IOA=%d sva=%d", o.IOA, o.IntVal)
	case P_ME_NB_1:
		return fmt.Sprintf("IOA=%d sva=%d QPM=0x%02X(KPA=%d LPC=%d POP=%d)", o.IOA, o.IntVal, o.Qualifier, o.Qualifier&0x3F, (o.Qualifier>>6)&1, (o.Qualifier>>7)&1)
	case M_ME_NC_1, M_ME_TC_1, M_ME_TF_1:
		return fmt.Sprintf("IOA=%d val=%.3f", o.IOA, o.FloatVal)
	case P_ME_NC_1:
		return fmt.Sprintf("IOA=%d val=%.3f QPM=0x%02X(KPA=%d LPC=%d POP=%d)", o.IOA, o.FloatVal, o.Qualifier, o.Qualifier&0x3F, (o.Qualifier>>6)&1, (o.Qualifier>>7)&1)
	case M_IT_NA_1, M_IT_TA_1, M_IT_TB_1:
		return fmt.Sprintf("IOA=%d cnt=%d flg=0x%02X", o.IOA, o.IntVal, o.Qualifier)
	case M_EP_TA_1, M_EP_TB_1, M_EP_TC_1, M_EP_TD_1, M_EP_TE_1, M_EP_TF_1:
		return fmt.Sprintf("IOA=%d ev=0x%02X elapsed=%dms", o.IOA, o.Qualifier, o.ElapsedMs)
	case M_PS_NA_1:
		return fmt.Sprintf("IOA=%d st=0x%04X cd=0x%04X q=0x%02X", o.IOA, o.UintVal, o.CDn, o.Quality)
	case C_SC_NA_1, C_SC_TA_1:
		mode := core.Tr("执行", "Execute")
		if o.SelectExec {
			mode = core.Tr("选择", "Select")
		}
		return fmt.Sprintf("IOA=%d on=%v (%s)", o.IOA, o.BoolVal, mode)
	case C_DC_NA_1, C_DC_TA_1, C_RC_NA_1, C_RC_TA_1:
		mode := core.Tr("执行", "Execute")
		if o.SelectExec {
			mode = core.Tr("选择", "Select")
		}
		return fmt.Sprintf("IOA=%d dpi=%d (%s)", o.IOA, o.DPI, mode)
	case C_SE_NA_1, C_SE_TA_1, C_SE_NC_1, C_SE_TC_1:
		mode := core.Tr("执行", "Execute")
		if o.SelectExec {
			mode = core.Tr("选择", "Select")
		}
		return fmt.Sprintf("IOA=%d val=%.3f (%s)", o.IOA, o.FloatVal, mode)
	case C_SE_NB_1, C_SE_TB_1:
		mode := core.Tr("执行", "Execute")
		if o.SelectExec {
			mode = core.Tr("选择", "Select")
		}
		return fmt.Sprintf("IOA=%d val=%d (%s)", o.IOA, o.IntVal, mode)
	case C_BO_NA_1, C_BO_TA_1:
		return fmt.Sprintf("IOA=%d bits=0x%08X", o.IOA, o.UintVal)
	case C_CD_NA_1:
		return fmt.Sprintf("IOA=%d delay=%dms", o.IOA, o.ElapsedMs)
	case P_AC_NA_1:
		return fmt.Sprintf("IOA=%d QPA=%d", o.IOA, o.Qualifier)
	case F_SC_NB_1:
		if o.StopTimeMs > 0 {
			return fmt.Sprintf("IOA=%d NOF=%d QueryLog ~%s", o.IOA, o.NOF, time.UnixMilli(o.StopTimeMs).Format("2006-01-02 15:04:05"))
		}
		return fmt.Sprintf("IOA=%d NOF=%d QueryLog", o.IOA, o.NOF)
	case C_IC_NA_1:
		return fmt.Sprintf("IOA=%d QOI=%d", o.IOA, o.Qualifier)
	case C_CI_NA_1:
		return fmt.Sprintf("IOA=%d QCC=0x%02X(RQT=%d FRZ=%d)", o.IOA, o.Qualifier, o.Qualifier&0x3F, (o.Qualifier>>6)&0x03)
	case C_CS_NA_1:
		return fmt.Sprintf("IOA=%d time=%s", o.IOA, o.TimeText)
	case M_EI_NA_1:
		return fmt.Sprintf("IOA=%d COI=%d", o.IOA, o.Qualifier)
	case C_RP_NA_1:
		return fmt.Sprintf("IOA=%d QRP=%d", o.IOA, o.Qualifier)
	case C_TS_NA_1, C_TS_TA_1:
		return fmt.Sprintf("IOA=%d TSC=0x%04X", o.IOA, o.UintVal)
	case F_FR_NA_1:
		return fmt.Sprintf("NOF=%d LOF=%dB FRQ=0x%02X", o.NOF, o.FileLen, o.Qualifier)
	case F_SR_NA_1:
		return fmt.Sprintf("NOF=%d NOS=%d LOFS=%dB SRQ=0x%02X", o.NOF, o.NOS, o.FileLen, o.Qualifier)
	case F_SC_NA_1:
		return fmt.Sprintf("NOF=%d NOS=%d SCQ=%d", o.NOF, o.NOS, o.Qualifier)
	case F_LS_NA_1:
		return fmt.Sprintf("NOF=%d NOS=%d LSQ=%d CHS=0x%02X", o.NOF, o.NOS, o.Qualifier, o.Checksum)
	case F_AF_NA_1:
		return fmt.Sprintf("NOF=%d NOS=%d AFQ=%d", o.NOF, o.NOS, o.Qualifier)
	case F_SG_NA_1:
		return fmt.Sprintf("NOF=%d NOS=%d LOS=%dB", o.NOF, o.NOS, len(o.SegData))
	case F_DR_TA_1:
		lfd := (o.Qualifier & SOFLFD) != 0
		return fmt.Sprintf("NOF=%d LOF=%dB SOF=0x%02X LFD=%v", o.NOF, o.FileLen, o.Qualifier, lfd)
	default:
		return fmt.Sprintf("IOA=%d", o.IOA)
	}
}

// DescribeAPDU builds a structured log record for an IEC 104 APDU.
func DescribeAPDU(apdu APDU, p AppParams) (summary string, txID *uint16, fc string, fields []core.FieldDetail, isErr bool) {
	fields = []core.FieldDetail{
		{Name: "APCI.Start", Raw: fmt.Sprintf("%02X", apdu.Raw[0]), Value: "0x68"},
		{Name: "APCI.Length", Raw: fmt.Sprintf("%02X", apdu.Raw[1]), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), apdu.Raw[1])},
	}
	switch apdu.Format {
	case FrameU:
		name := UFuncName(apdu.UFunc)
		fc = "U"
		fields = append(fields, core.FieldDetail{
			Name:  "APCI.Control",
			Raw:   FormatHex(apdu.Raw[2:6]),
			Value: core.Tr("U 帧 — ", "U-Frame — ") + name,
		})
		return core.Tr("U 帧 ", "U-Frame ") + name, nil, fc, fields, false

	case FrameS:
		fc = "S"
		nr := uint16(apdu.RecvNo)
		fields = append(fields,
			core.FieldDetail{Name: "APCI.Control", Raw: FormatHex(apdu.Raw[2:6]), Value: core.Tr("S 帧 (监视确认)", "S-Frame (Supervisory ACK)")},
			core.FieldDetail{Name: "APCI.N(R)", Raw: fmt.Sprintf("%d", apdu.RecvNo), Value: fmt.Sprintf(core.Tr("确认至序号 %d", "ACK up to seq %d"), apdu.RecvNo)},
		)
		return fmt.Sprintf(core.Tr("S 帧 确认 N(R)=%d", "S-Frame ACK N(R)=%d"), apdu.RecvNo), &nr, fc, fields, false

	default:
		ns := uint16(apdu.SendNo)
		txID = &ns
		fields = append(fields,
			core.FieldDetail{Name: "APCI.Format", Raw: FormatHex(apdu.Raw[2:6]), Value: fmt.Sprintf(core.Tr("I 帧 N(S)=%d, N(R)=%d", "I-Frame N(S)=%d, N(R)=%d"), apdu.SendNo, apdu.RecvNo)},
		)
		if len(apdu.ASDU) == 0 {
			return fmt.Sprintf(core.Tr("I 帧 N(S)=%d N(R)=%d (空 ASDU)", "I-Frame N(S)=%d N(R)=%d (empty ASDU)"), apdu.SendNo, apdu.RecvNo), txID, "I", fields, true
		}
		asdu, err := DecodeASDU(apdu.ASDU, p)
		if err != nil {
			fields = append(fields, core.FieldDetail{Name: "ASDU.Error", Raw: FormatHex(apdu.ASDU), Value: err.Error()})
			return core.Tr("ASDU 解析失败: ", "ASDU decode failed: ") + err.Error(), txID, "ERR", fields, true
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
			core.FieldDetail{Name: "ASDU.VSQ", Raw: fmt.Sprintf("0x%02X", asdu.RawPayload[1]), Value: fmt.Sprintf(core.Tr("%s, %d 个对象", "%s, %d objects"), sqText, len(asdu.Objects))},
			core.FieldDetail{Name: "ASDU.COT", Raw: fmt.Sprintf("0x%02X", asdu.RawPayload[2]), Value: fmt.Sprintf("%s, %s, OA=%d", asdu.COTName, cotFlag, asdu.OA)},
			core.FieldDetail{Name: "ASDU.CA", Raw: fmt.Sprintf("%d", asdu.CA), Value: fmt.Sprintf(core.Tr("公共地址 %d", "Common addr %d"), asdu.CA)},
		)
		var brief []string
		limit := len(asdu.Objects)
		if limit > 3 {
			limit = 3
		}
		for i := 0; i < limit; i++ {
			txt := formatObjectBrief(asdu.TypeID, asdu.Objects[i])
			if asdu.Objects[i].HasTime && asdu.Objects[i].TimeText != "" {
				txt += " @" + asdu.Objects[i].TimeText
			}
			fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("IO[%d]", i), Raw: asdu.Objects[i].RawHex, Value: txt})
			brief = append(brief, txt)
		}
		if len(asdu.Objects) > limit {
			brief = append(brief, fmt.Sprintf(core.Tr("...共 %d 项", "...%d total"), len(asdu.Objects)))
		}
		pn := ""
		if asdu.Negative {
			pn = core.Tr(" [否定]", " [NEG]")
		}
		sum := fmt.Sprintf("T%d %s%s CA=%d COT=%d", asdu.TypeID, strings.Split(asdu.TypeName, " ")[0], pn, asdu.CA, asdu.COT)
		if len(brief) > 0 {
			sum += " | " + strings.Join(brief, "; ")
		}
		return sum, txID, fc, fields, isErr
	}
}
