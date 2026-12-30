package s7

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

func cotpTypeName(t byte) string {
	switch t {
	case COTPCR:
		return core.Tr("CR (连接请求)", "CR (Connect Request)")
	case COTPCC:
		return core.Tr("CC (连接确认)", "CC (Connect Confirm)")
	case COTPDR:
		return core.Tr("DR (断开请求)", "DR (Disconnect Request)")
	case COTPDC:
		return core.Tr("DC (断开确认)", "DC (Disconnect Confirm)")
	case COTPER:
		return core.Tr("ER (TPDU 错误)", "ER (TPDU Error)")
	case COTPDT:
		return core.Tr("DT (数据传输)", "DT (Data Transfer)")
	default:
		return fmt.Sprintf("0x%02X", t)
	}
}

func rosctrName(r byte) string {
	switch r {
	case ROSCTRJob:
		return core.Tr("Job (请求)", "Job (Request)")
	case ROSCTRAck:
		return core.Tr("Ack (无数据确认)", "Ack (No-Data Confirm)")
	case ROSCTRAckData:
		return core.Tr("Ack_Data (应答)", "Ack_Data (Response)")
	case ROSCTRUserdata:
		return core.Tr("Userdata (用户数据)", "Userdata")
	default:
		return fmt.Sprintf("0x%02X", r)
	}
}

func s7FuncName(fn byte) string {
	switch fn {
	case FuncSetupComm:
		return "Setup Communication (0xF0)"
	case FuncReadVar:
		return "Read Var (0x04)"
	case FuncWriteVar:
		return "Write Var (0x05)"
	case FuncPIService:
		return "PI-Service (0x28)"
	case FuncPLCStop:
		return "PLC Stop (0x29)"
	default:
		return fmt.Sprintf("0x%02X", fn)
	}
}

// DescribeTPKTFields parses a real RFC 1006 TPKT / COTP / S7comm frame into field details.
func DescribeTPKTFields(frame []byte) []core.FieldDetail {
	if len(frame) == 0 {
		return []core.FieldDetail{{Name: "Raw", Raw: "", Value: core.Tr("空报文", "Empty payload")}}
	}
	if len(frame) < 4 {
		return []core.FieldDetail{
			{Name: "Raw", Raw: FormatHex(frame), Value: fmt.Sprintf(core.Tr("TPKT 报文过短 (%d B)", "TPKT frame too short (%d B)"), len(frame))},
		}
	}
	tpktLen := binary.BigEndian.Uint16(frame[2:4])
	fields := []core.FieldDetail{
		{Name: "TPKT.Version", Raw: fmt.Sprintf("0x%02X", frame[0]), Value: fmt.Sprintf("%d", frame[0])},
		{Name: "TPKT.Length", Raw: FormatHex(frame[2:4]), Value: fmt.Sprintf("%d B", tpktLen)},
	}
	if len(frame) == 4 {
		return fields
	}
	cotpRaw := frame[4:]
	cotp, err := ParseCOTP(cotpRaw)
	if err != nil {
		fields = append(fields, core.FieldDetail{
			Name:  "COTP",
			Raw:   FormatHex(cotpRaw[:min(len(cotpRaw), 8)]),
			Value: fmt.Sprintf(core.Tr("解析失败: %v", "Parse failed: %v"), err),
		})
		return fields
	}
	fields = append(fields,
		core.FieldDetail{Name: "COTP.LI", Raw: fmt.Sprintf("0x%02X", cotpRaw[0]), Value: fmt.Sprintf("%d", cotpRaw[0])},
		core.FieldDetail{Name: "COTP.PDUType", Raw: fmt.Sprintf("0x%02X", cotp.Type), Value: cotpTypeName(cotp.Type)},
	)
	switch cotp.Type {
	case COTPCR, COTPCC:
		fields = append(fields,
			core.FieldDetail{Name: "COTP.DstRef", Raw: fmt.Sprintf("0x%04X", cotp.DstRef), Value: fmt.Sprintf("%d", cotp.DstRef)},
			core.FieldDetail{Name: "COTP.SrcRef", Raw: fmt.Sprintf("0x%04X", cotp.SrcRef), Value: fmt.Sprintf("%d", cotp.SrcRef)},
			core.FieldDetail{Name: "COTP.ClassOpt", Raw: fmt.Sprintf("0x%02X", cotp.ClassOpt), Value: fmt.Sprintf("Class %d", cotp.ClassOpt>>4)},
		)
		if len(cotp.SrcTSAP) > 0 {
			fields = append(fields, core.FieldDetail{Name: "COTP.SrcTSAP", Raw: FormatHex(cotp.SrcTSAP), Value: FormatHex(cotp.SrcTSAP)})
		}
		if len(cotp.DstTSAP) > 0 {
			fields = append(fields, core.FieldDetail{Name: "COTP.DstTSAP", Raw: FormatHex(cotp.DstTSAP), Value: FormatHex(cotp.DstTSAP)})
		}
		if cotp.TPDUSize != 0 {
			fields = append(fields, core.FieldDetail{Name: "COTP.TPDUSize", Raw: fmt.Sprintf("0x%02X", cotp.TPDUSize), Value: fmt.Sprintf("%d B", 1<<cotp.TPDUSize)})
		}
		return fields
	case COTPDR:
		fields = append(fields,
			core.FieldDetail{Name: "COTP.DstRef", Raw: fmt.Sprintf("0x%04X", cotp.DstRef), Value: fmt.Sprintf("%d", cotp.DstRef)},
			core.FieldDetail{Name: "COTP.SrcRef", Raw: fmt.Sprintf("0x%04X", cotp.SrcRef), Value: fmt.Sprintf("%d", cotp.SrcRef)},
			core.FieldDetail{Name: "COTP.Reason", Raw: fmt.Sprintf("0x%02X", cotp.Reason), Value: fmt.Sprintf("%d", cotp.Reason)},
		)
		return fields
	case COTPDC:
		fields = append(fields,
			core.FieldDetail{Name: "COTP.DstRef", Raw: fmt.Sprintf("0x%04X", cotp.DstRef), Value: fmt.Sprintf("%d", cotp.DstRef)},
			core.FieldDetail{Name: "COTP.SrcRef", Raw: fmt.Sprintf("0x%04X", cotp.SrcRef), Value: fmt.Sprintf("%d", cotp.SrcRef)},
		)
		return fields
	case COTPDT:
		fields = append(fields,
			core.FieldDetail{Name: "COTP.EOT", Raw: fmt.Sprintf("%v", cotp.EOT), Value: fmt.Sprintf("NR=%d", cotp.TPDUNr)},
		)
	default:
		return fields
	}
	if len(cotp.Data) == 0 {
		return fields
	}
	pdu, err := ParseS7PDU(cotp.Data)
	if err != nil {
		fields = append(fields, core.FieldDetail{
			Name:  "S7.Payload",
			Raw:   FormatHex(cotp.Data[:min(len(cotp.Data), 12)]),
			Value: fmt.Sprintf(core.Tr("非完整/非法 S7 PDU: %v", "Incomplete/invalid S7 PDU: %v"), err),
		})
		return fields
	}
	return append(fields, DescribeS7PDUFields(pdu)...)
}

// DescribeS7PDUFields converts a parsed S7comm PDU into structured FieldDetail rows.
func DescribeS7PDUFields(pdu S7PDU) []core.FieldDetail {
	h := pdu.Header
	fields := []core.FieldDetail{
		{Name: "S7.ProtocolID", Raw: fmt.Sprintf("0x%02X", h.ProtocolID), Value: "S7comm"},
		{Name: "S7.ROSCTR", Raw: fmt.Sprintf("0x%02X", h.ROSCTR), Value: rosctrName(h.ROSCTR)},
		{Name: "S7.PDURef", Raw: fmt.Sprintf("0x%04X", h.PDURef), Value: fmt.Sprintf("%d", h.PDURef)},
		{Name: "S7.ParamLen", Raw: fmt.Sprintf("0x%04X", h.ParamLen), Value: fmt.Sprintf("%d B", h.ParamLen)},
		{Name: "S7.DataLen", Raw: fmt.Sprintf("0x%04X", h.DataLen), Value: fmt.Sprintf("%d B", h.DataLen)},
	}
	if h.ROSCTR == ROSCTRAck || h.ROSCTR == ROSCTRAckData {
		code := uint16(h.ErrClass)<<8 | uint16(h.ErrCode)
		fields = append(fields, core.FieldDetail{
			Name:  "S7.Error",
			Raw:   fmt.Sprintf("0x%02X 0x%02X", h.ErrClass, h.ErrCode),
			Value: ErrCodeName(code),
		})
	}
	switch h.ROSCTR {
	case ROSCTRJob, ROSCTRAckData:
		if len(pdu.Params) == 0 {
			return fields
		}
		fn := pdu.Params[0]
		fields = append(fields, core.FieldDetail{
			Name:  "S7.Function",
			Raw:   fmt.Sprintf("0x%02X", fn),
			Value: s7FuncName(fn),
		})
		switch fn {
		case FuncSetupComm:
			if sc, err := ParseSetupComm(pdu.Params); err == nil {
				fields = append(fields,
					core.FieldDetail{Name: "MaxAmQCaller", Raw: fmt.Sprintf("0x%04X", sc.MaxAmQCaller), Value: fmt.Sprintf("%d", sc.MaxAmQCaller)},
					core.FieldDetail{Name: "MaxAmQCallee", Raw: fmt.Sprintf("0x%04X", sc.MaxAmQCallee), Value: fmt.Sprintf("%d", sc.MaxAmQCallee)},
					core.FieldDetail{Name: "PDULength", Raw: fmt.Sprintf("0x%04X", sc.PDULength), Value: fmt.Sprintf("%d B", sc.PDULength)},
				)
			}
		case FuncReadVar, FuncWriteVar:
			if len(pdu.Params) >= 2 {
				cnt := int(pdu.Params[1])
				fields = append(fields, core.FieldDetail{Name: "ItemCount", Raw: fmt.Sprintf("0x%02X", pdu.Params[1]), Value: fmt.Sprintf("%d", cnt)})
				if items, err := ParseS7AnyItems(pdu.Params); err == nil && len(items) > 0 {
					parts := make([]string, 0, len(items))
					for _, it := range items {
						parts = append(parts, it.String())
					}
					fields = append(fields, core.FieldDetail{Name: "Addresses", Raw: FormatHex(pdu.Params[2:min(len(pdu.Params), 14)]), Value: strings.Join(parts, ", ")})
				}
			}
			if h.ROSCTR == ROSCTRAckData && len(pdu.Data) > 0 {
				fields = append(fields, core.FieldDetail{Name: "ReturnCode", Raw: fmt.Sprintf("0x%02X", pdu.Data[0]), Value: RetCodeName(pdu.Data[0])})
			}
		case FuncPIService:
			if strings.Contains(string(pdu.Params), "P_PROGRAM") {
				fields = append(fields, core.FieldDetail{Name: "Service", Raw: "P_PROGRAM", Value: core.Tr("PLC 启动/运行控制", "PLC start/run control")})
			}
		}
	case ROSCTRUserdata:
		if uh, err := ParseUserdataParam(pdu.Params); err == nil {
			udType := fmt.Sprintf("0x%02X", uh.Type)
			switch uh.Type {
			case UDTypeRequest:
				udType = "Request (0x04)"
			case UDTypeResponse:
				udType = "Response (0x08)"
			}
			fields = append(fields,
				core.FieldDetail{Name: "UD.Type", Raw: fmt.Sprintf("0x%02X", uh.Type), Value: udType},
				core.FieldDetail{Name: "UD.Group", Raw: fmt.Sprintf("0x%02X", uh.Group), Value: fmt.Sprintf("%d", uh.Group)},
				core.FieldDetail{Name: "UD.Subfunc", Raw: fmt.Sprintf("0x%02X", uh.Subfunc), Value: fmt.Sprintf("%d", uh.Subfunc)},
				core.FieldDetail{Name: "UD.SeqNum", Raw: fmt.Sprintf("0x%02X", uh.SeqNum), Value: fmt.Sprintf("%d", uh.SeqNum)},
			)
			if uh.ErrorCode != 0 {
				fields = append(fields, core.FieldDetail{Name: "UD.ErrorCode", Raw: fmt.Sprintf("0x%04X", uh.ErrorCode), Value: ErrCodeName(uh.ErrorCode)})
			}
			if len(pdu.Data) >= 1 {
				fields = append(fields, core.FieldDetail{Name: "UD.RetCode", Raw: fmt.Sprintf("0x%02X", pdu.Data[0]), Value: RetCodeName(pdu.Data[0])})
			}
			if uh.Group == UDGroupCPU && uh.Subfunc == UDSubReadSZL && len(pdu.Data) >= 8 {
				szlID := binary.BigEndian.Uint16(pdu.Data[4:6])
				szlIdx := binary.BigEndian.Uint16(pdu.Data[6:8])
				fields = append(fields,
					core.FieldDetail{Name: "SZL.ID", Raw: fmt.Sprintf("0x%04X", szlID), Value: fmt.Sprintf("0x%04X", szlID)},
					core.FieldDetail{Name: "SZL.Index", Raw: fmt.Sprintf("0x%04X", szlIdx), Value: fmt.Sprintf("0x%04X", szlIdx)},
				)
				if len(pdu.Data) >= 12 {
					fields = append(fields,
						core.FieldDetail{Name: "SZL.LENTHDR", Raw: FormatHex(pdu.Data[8:10]), Value: fmt.Sprintf("%d", binary.BigEndian.Uint16(pdu.Data[8:10]))},
						core.FieldDetail{Name: "SZL.N_DR", Raw: FormatHex(pdu.Data[10:12]), Value: fmt.Sprintf("%d", binary.BigEndian.Uint16(pdu.Data[10:12]))},
					)
				}
			}
			if uh.Group == UDGroupTime && len(pdu.Data) >= 14 {
				if t, err := DecodeBCDTime10(pdu.Data[4:14]); err == nil {
					fields = append(fields, core.FieldDetail{Name: "Clock.BCD", Raw: FormatHex(pdu.Data[4:14]), Value: t.Format("2006-01-02 15:04:05.000")})
				}
			}
		}
	}
	return fields
}
