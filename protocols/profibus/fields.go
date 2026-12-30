package profibus

import (
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeFDLFields produces structured per-field inspection rows for any FDL frame.
func DescribeFDLFields(raw []byte) []core.FieldDetail {
	f, _, needMore, err := ExtractFDLFrame(raw)
	if err != nil {
		return []core.FieldDetail{{Name: core.Tr("FDL 错误", "FDL Error"), Raw: formatHex(raw), Value: err.Error()}}
	}
	if needMore {
		return []core.FieldDetail{{Name: core.Tr("FDL 分片", "FDL Fragment"), Raw: formatHex(raw), Value: core.Tr("报文未收齐", "Incomplete frame")}}
	}
	switch f.SD {
	case SC:
		return []core.FieldDetail{
			{Name: "SD / SC", Raw: "0xE5", Value: core.Tr("短确认帧 (Short Acknowledge, 无 FCS/ED)", "Short Acknowledge (no FCS/ED)")},
		}
	case SD4:
		return []core.FieldDetail{
			{Name: "SD4", Raw: "0xDC", Value: core.Tr("令牌传递帧 (Token Frame, 无 FCS/ED)", "Token Frame (no FCS/ED)")},
			{Name: "DA", Raw: fmt.Sprintf("0x%02X", f.DA), Value: fmt.Sprintf(core.Tr("目的主站 %d", "Dest Master %d"), f.DA)},
			{Name: "SA", Raw: fmt.Sprintf("0x%02X", f.SA), Value: fmt.Sprintf(core.Tr("源主站 %d", "Source Master %d"), f.SA)},
		}
	}
	sdLabel := map[byte]string{SD1: core.Tr("SD1 (6B 定长无 DU)", "SD1 (6B fixed, no DU)"), SD2: core.Tr("SD2 (变长 DU)", "SD2 (variable DU)"), SD3: core.Tr("SD3 (14B 固定 8B DU)", "SD3 (14B fixed, 8B DU)")}[f.SD]
	fields := []core.FieldDetail{
		{Name: core.Tr("起始定界符 SD", "Start Delimiter SD"), Raw: fmt.Sprintf("0x%02X", f.SD), Value: sdLabel},
		{Name: core.Tr("目的地址 DA", "Dest Address DA"), Raw: fmt.Sprintf("0x%02X", f.DA), Value: fmt.Sprintf("%d%s", f.DA, map[bool]string{true: core.Tr(" (广播)", " (Broadcast)")}[f.DA == AddrMCast])},
		{Name: core.Tr("源地址 SA", "Source Address SA"), Raw: fmt.Sprintf("0x%02X", f.SA), Value: fmt.Sprintf("%d", f.SA)},
		{Name: core.Tr("帧控制 FC", "Frame Control FC"), Raw: fmt.Sprintf("0x%02X", f.FC), Value: fmt.Sprintf("%s (REQ=%v FCB=%v FCV=%v)", fcSummary(f.FC), f.FC&FCReq != 0, f.FC&FCFCB != 0, f.FC&FCFCV != 0)},
	}
	if len(f.DAE) > 0 {
		fields = append(fields, core.FieldDetail{Name: "DAE / DSAP", Raw: formatHex(f.DAE), Value: sapName(f.DSAP())})
	}
	if len(f.SAE) > 0 {
		fields = append(fields, core.FieldDetail{Name: "SAE / SSAP", Raw: formatHex(f.SAE), Value: sapName(f.SSAP())})
	}
	if len(f.DU) > 0 {
		fields = append(fields, core.FieldDetail{Name: core.Tr("数据单元 DU", "Data Unit DU"), Raw: formatHex(f.DU), Value: fmt.Sprintf("%d B", len(f.DU))})
		fields = append(fields, decodeDPFields(f)...)
	} else if f.SD == SD1 && f.FC&FCReq != 0 && f.FC&FCReqMask == FCFDLStat {
		fields = append(fields, core.FieldDetail{Name: core.Tr("DP 服务", "DP Service"), Value: core.Tr("FDL_Stat 请求", "FDL_Stat Request")})
	} else if f.SD == SD1 && f.FC&FCReq == 0 {
		fields = append(fields, core.FieldDetail{Name: core.Tr("DP 服务", "DP Service"), Value: core.Tr("FDL_Stat / 状态应答", "FDL_Stat / Status Response")})
	}
	if len(raw) >= 2 {
		fields = append(fields, core.FieldDetail{Name: "FCS / ED", Raw: fmt.Sprintf("0x%02X / 0x%02X", raw[len(raw)-2], raw[len(raw)-1]), Value: core.Tr("sum%256 校验 / 结束符 0x16", "sum%256 checksum / ED 0x16")})
	}
	return fields
}

func decodeDPFields(f FDLFrame) []core.FieldDetail {
	isReq := f.FC&FCReq != 0
	var out []core.FieldDetail
	if !f.HasDSAP() && !f.HasSSAP() {
		out = append(out, core.FieldDetail{Name: core.Tr("DP 服务", "DP Service"), Value: map[bool]string{true: core.Tr("Data_Exchange Req (主站 Output)", "Data_Exchange Req (Master Output)"), false: core.Tr("Data_Exchange Res (从站 Input)", "Data_Exchange Res (Slave Input)")}[isReq]})
		return out
	}
	dsap, ssap := f.DSAP(), f.SSAP()
	switch {
	case !isReq && ssap == DSAP_SLAVE_DIAG:
		if d, err := DecodeSlaveDiag(f.DU); err == nil {
			var flags []string
			if d.B0&DiagB0CfgFault != 0 {
				flags = append(flags, "Cfg_Fault")
			}
			if d.B0&DiagB0PrmFault != 0 {
				flags = append(flags, "Prm_Fault")
			}
			if d.B0&DiagB0ExtDiag != 0 {
				flags = append(flags, "Ext_Diag")
			}
			if d.B0&DiagB0MasterLock != 0 {
				flags = append(flags, "Master_Lock")
			}
			if d.B1&DiagB1PrmReq != 0 {
				flags = append(flags, "Prm_Req")
			}
			if d.B1&DiagB1Always1 != 0 {
				flags = append(flags, "Always1")
			}
			out = append(out,
				core.FieldDetail{Name: "DP Slave_Diag", Value: fmt.Sprintf("Ident=0x%04X Master=%d ReadyDX=%v", d.IdentNumber, d.MasterAdd, d.IsReadyDataEx())},
				core.FieldDetail{Name: "Station_Status 1/2/3", Raw: fmt.Sprintf("%02X %02X %02X", d.B0, d.B1, d.B2), Value: strings.Join(flags, ", ")},
			)
		}
	case isReq && dsap == DSAP_SET_PRM:
		if p, err := DecodeSetPrm(f.DU); err == nil {
			out = append(out,
				core.FieldDetail{Name: "DP Set_Prm", Value: fmt.Sprintf("Ident=0x%04X WD=%d×%d MinTSDR=%d Group=0x%02X", p.IdentNumber, p.WDFact1, p.WDFact2, p.MinTSDR, p.GroupIdent)},
				core.FieldDetail{Name: "Station_Status", Raw: fmt.Sprintf("0x%02X", p.StationStatus), Value: "Lock/Unlock/WD/Sync/Freeze"},
			)
		}
	case isReq && dsap == DSAP_CHK_CFG:
		inB, outB, err := CalcChkCfgSizes(f.DU)
		if err == nil {
			out = append(out, core.FieldDetail{Name: "DP Chk_Cfg", Value: fmt.Sprintf(core.Tr("解析 Input=%dB Output=%dB", "Parsed Input=%dB Output=%dB"), inB, outB)})
		} else {
			out = append(out, core.FieldDetail{Name: "DP Chk_Cfg", Value: core.Tr("解析错误: ", "Parse error: ") + err.Error()})
		}
	case isReq && dsap == DSAP_GLOBAL_CONTROL && len(f.DU) >= 2:
		var cmds []string
		c := f.DU[0]
		if c&GCClearData != 0 {
			cmds = append(cmds, "Clear_Data")
		}
		if c&GCFreeze != 0 {
			cmds = append(cmds, "Freeze")
		}
		if c&GCUnfreeze != 0 {
			cmds = append(cmds, "Unfreeze")
		}
		if c&GCSync != 0 {
			cmds = append(cmds, "Sync")
		}
		if c&GCUnsync != 0 {
			cmds = append(cmds, "Unsync")
		}
		out = append(out, core.FieldDetail{Name: "DP Global_Control", Raw: fmt.Sprintf("Cmd=0x%02X Grp=0x%02X", c, f.DU[1]), Value: strings.Join(cmds, ", ")})
	}
	return out
}
