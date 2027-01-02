package mbus

import (
	"bytes"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeFrame parses any raw wired M-Bus FT 1.2 frame (0xE5 ACK, short,
// control, long, collision sequence, or malformed bytes) into localized summary,
// FC badge, and guaranteed non-empty FieldDetail items.
func DescribeFrame(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) == 0 {
		return core.Tr("空帧 (0B)", "Empty frame (0B)"), "ERR", []core.FieldDetail{
			{Name: "MBUS.Error", Raw: "", Value: core.Tr("收到 0 字节空帧", "Received 0-byte empty frame")},
		}, true
	}

	if bytes.Equal(raw, SimulatedCollisionBytes) {
		return core.Tr("总线冲突响应 (多表匹配通配掩码)", "Bus collision response (multiple slaves matched)"), "COLLISION", []core.FieldDetail{
			{Name: "MBUS.Collision", Raw: core.FormatHexBytes(raw), Value: core.Tr("模拟总线冲突序列，请缩小二级地址通配范围", "Simulated collision bytes; narrow secondary mask")},
		}, true
	}

	if len(raw) == 1 && raw[0] == StartACK {
		return core.Tr("单字节肯定确认 E5 (ACK)", "Single-char positive ACK (0xE5)"), "E5", []core.FieldDetail{
			{Name: "FT1.2.Frame", Raw: "E5", Value: core.Tr("单字符确认 (0xE5, 1B)", "Single-char ACK (0xE5, 1B)")},
			{Name: "FT1.2.Meaning", Raw: "ACK", Value: core.Tr("链路初始化/数据发送/二级地址选中成功", "ACK for SND_NKE / SND_UD / Select Secondary")},
		}, false
	}

	f, err := DecodeFrame(raw)
	if err != nil {
		return core.Tr("M-Bus 异常帧: ", "M-Bus invalid frame: ") + err.Error(), "ERR", []core.FieldDetail{
			{Name: "MBUS.Raw", Raw: core.FormatHexBytes(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d byte(s)"), len(raw))},
			{Name: "MBUS.Error", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: err.Error()},
		}, true
	}

	op := CFieldOp(f.Control)
	ctrlVal := formatControlField(f.Control)
	addrVal := AddrLabel(f.Address)

	switch f.Kind {
	case FrameShort:
		fields = []core.FieldDetail{
			{Name: "FT1.2.Start", Raw: "10", Value: core.Tr("短帧起始符 (0x10)", "Short frame start (0x10)")},
			{Name: "C", Raw: fmt.Sprintf("0x%02X", f.Control), Value: ctrlVal},
			{Name: "A", Raw: fmt.Sprintf("0x%02X", f.Address), Value: addrVal},
			{Name: "CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
			{Name: "Stop", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
		}
		return fmt.Sprintf("%s A=%d", op, f.Address), op, fields, false

	case FrameControl, FrameLong:
		l := raw[1]
		fields = []core.FieldDetail{
			{Name: "FT1.2.Start1", Raw: "68", Value: core.Tr("长/控制帧起始1 (0x68)", "Long/Control start1 (0x68)")},
			{Name: "L", Raw: fmt.Sprintf("%d (0x%02X)", l, l), Value: fmt.Sprintf("L1=L2=%d (C+A+CI+%dB)", l, len(f.Data))},
			{Name: "FT1.2.Start2", Raw: "68", Value: core.Tr("长/控制帧起始2 (0x68)", "Long/Control start2 (0x68)")},
			{Name: "C", Raw: fmt.Sprintf("0x%02X", f.Control), Value: ctrlVal},
			{Name: "A", Raw: fmt.Sprintf("0x%02X", f.Address), Value: addrVal},
			{Name: "CI", Raw: fmt.Sprintf("0x%02X", f.CI), Value: CIName(f.CI)},
		}

		detail, errFlag := appendPayloadFields(&fields, f)
		isErr = errFlag
		fields = append(fields,
			core.FieldDetail{Name: "CS", Raw: fmt.Sprintf("0x%02X", f.Checksum), Value: core.Tr("校验和正确", "Checksum OK")},
			core.FieldDetail{Name: "Stop", Raw: "16", Value: core.Tr("结束符 (0x16)", "End delimiter (0x16)")},
		)

		fc = fmt.Sprintf("%s/%02X", op, f.CI)
		flags := ""
		if !f.IsMaster() {
			if f.ACD() {
				flags += " [ACD]"
			}
			if f.DFC() {
				flags += " [DFC]"
			}
		}
		sum := fmt.Sprintf("%s A=%d CI=0x%02X(%s)%s", op, f.Address, f.CI, CIName(f.CI), flags)
		if detail != "" {
			sum += " | " + detail
		}
		return sum, fc, fields, isErr
	}

	return core.Tr("未知 M-Bus 帧", "Unknown M-Bus frame"), "ERR", []core.FieldDetail{
		{Name: "MBUS.Raw", Raw: core.FormatHexBytes(raw), Value: fmt.Sprintf("%dB", len(raw))},
	}, true
}

func formatControlField(c byte) string {
	name := CFuncName(c)
	if c&CtrlDIR != 0 {
		return fmt.Sprintf("%s [DIR=1 FCB=%d FCV=%d]", name, boolBit(c&CtrlFCB != 0), boolBit(c&CtrlFCV != 0))
	}
	return fmt.Sprintf("%s [DIR=0 ACD=%d DFC=%d]", name, boolBit(c&CtrlACD != 0), boolBit(c&CtrlDFC != 0))
}

func appendPayloadFields(fields *[]core.FieldDetail, f Frame) (detail string, isErr bool) {
	if f.Kind == FrameControl || len(f.Data) == 0 {
		if baud, ok := BaudFromCI(f.CI); ok {
			return fmt.Sprintf("%d bps", baud), false
		}
		return "", false
	}

	switch f.CI {
	case CIErrorGeneral:
		code := f.Data[0]
		desc := ErrorCodeName(code)
		*fields = append(*fields, core.FieldDetail{
			Name:  "Error.Code",
			Raw:   fmt.Sprintf("0x%02X", code),
			Value: desc,
		})
		return desc, true

	case CIStatusAlarm:
		st := f.Data[0]
		*fields = append(*fields, core.FieldDetail{
			Name:  "Alarm.Status",
			Raw:   fmt.Sprintf("0x%02X", st),
			Value: formatStatusByte(st),
		})
		return fmt.Sprintf("Status=0x%02X", st), st != 0

	case CIAppReset:
		sub := f.Data[0]
		*fields = append(*fields, core.FieldDetail{
			Name:  "Reset.Subcode",
			Raw:   fmt.Sprintf("0x%02X", sub),
			Value: fmt.Sprintf(core.Tr("应用复位子码 0x%02X", "Application reset subcode 0x%02X"), sub),
		})
		return fmt.Sprintf("Sub=0x%02X", sub), false

	case CISelectSlave, CISelectMSB:
		mask := FormatSecondaryMask(f.Data)
		*fields = append(*fields, core.FieldDetail{
			Name:  "Secondary.Mask",
			Raw:   core.FormatHexBytes(f.Data),
			Value: mask + core.Tr(" (F=通配)", " (F=wildcard)"),
		})
		return "Mask=" + mask, false

	case CIDataSend, CIDataSendMSB:
		if newAddr, ok := ParseSetPrimaryPayload(f.Data); ok {
			*fields = append(*fields,
				core.FieldDetail{Name: "Record.DIF", Raw: "01", Value: core.Tr("8-bit 整数", "8-bit integer")},
				core.FieldDetail{Name: "Record.VIF", Raw: "7A", Value: core.Tr("总线主地址", "Bus primary address")},
				core.FieldDetail{Name: "NewPrimaryAddr", Raw: fmt.Sprintf("0x%02X", newAddr), Value: fmt.Sprintf(core.Tr("新主地址 %d", "New primary addr %d"), newAddr)},
			)
			return fmt.Sprintf("SetPrimary=%d", newAddr), false
		}
		recs, _, rerr := DecodeDataRecords(f.Data)
		if rerr == nil && len(recs) > 0 {
			appendRecordFields(fields, recs)
			return fmt.Sprintf("%d rec(s)", len(recs)), false
		}
		*fields = append(*fields, core.FieldDetail{
			Name:  "Data",
			Raw:   core.FormatHexBytes(f.Data),
			Value: fmt.Sprintf("%dB", len(f.Data)),
		})
		return fmt.Sprintf("%dB", len(f.Data)), false

	case CIRespVariable, CIRespVarMSB:
		hdr, err := DecodeVariableHeader(f.Data)
		if err != nil {
			*fields = append(*fields, core.FieldDetail{Name: "Data.Error", Raw: core.FormatHexBytes(f.Data), Value: err.Error()})
			return err.Error(), true
		}
		mfg := hdr.ManufacturerCode()
		*fields = append(*fields,
			core.FieldDetail{Name: "Hdr.ID", Raw: core.FormatHexBytes(hdr.IDBCD[:]), Value: hdr.IDString()},
			core.FieldDetail{Name: "Hdr.Mfg", Raw: core.FormatHexBytes(hdr.Manufacturer[:]), Value: mfg},
			core.FieldDetail{Name: "Hdr.Version", Raw: fmt.Sprintf("0x%02X", hdr.Version), Value: fmt.Sprintf("%d", hdr.Version)},
			core.FieldDetail{Name: "Hdr.Medium", Raw: fmt.Sprintf("0x%02X", hdr.Medium), Value: MediumName(hdr.Medium)},
			core.FieldDetail{Name: "Hdr.AccessNo", Raw: fmt.Sprintf("0x%02X", hdr.AccessNo), Value: fmt.Sprintf("%d", hdr.AccessNo)},
			core.FieldDetail{Name: "Hdr.Status", Raw: fmt.Sprintf("0x%02X", hdr.Status), Value: formatStatusByte(hdr.Status)},
			core.FieldDetail{Name: "Hdr.Signature", Raw: core.FormatHexBytes(hdr.Signature[:]), Value: fmt.Sprintf("0x%02X%02X", hdr.Signature[1], hdr.Signature[0])},
		)
		recs, more, rerr := DecodeDataRecords(f.Data[VarHeaderLen:])
		if len(recs) > 0 {
			appendRecordFields(fields, recs)
		}
		if rerr != nil {
			*fields = append(*fields, core.FieldDetail{Name: "Record.Error", Raw: "", Value: rerr.Error()})
			return fmt.Sprintf("ID=%s %s (%s)", hdr.IDString(), mfg, rerr.Error()), true
		}
		moreTag := ""
		if more {
			moreTag = " +"
		}
		return fmt.Sprintf("ID=%s %s %s Acc=%d %d rec%s", hdr.IDString(), mfg, MediumName(hdr.Medium), hdr.AccessNo, len(recs), moreTag), false

	case CIRespVarNoHdr:
		recs, _, rerr := DecodeDataRecords(f.Data)
		appendRecordFields(fields, recs)
		if rerr != nil {
			*fields = append(*fields, core.FieldDetail{Name: "Record.Error", Raw: "", Value: rerr.Error()})
			return rerr.Error(), true
		}
		return fmt.Sprintf("%d rec(s)", len(recs)), false

	case CIRespFixed, CIRespFixedMSB:
		fd, err := DecodeFixedData(f.Data)
		if err != nil {
			*fields = append(*fields, core.FieldDetail{Name: "Fixed.Error", Raw: core.FormatHexBytes(f.Data), Value: err.Error()})
			return err.Error(), true
		}
		c1, c2 := fd.CounterValues()
		idStr := core.DecodeBCDDigits(fd.IDBCD[:], true)
		*fields = append(*fields,
			core.FieldDetail{Name: "Fixed.ID", Raw: core.FormatHexBytes(fd.IDBCD[:]), Value: idStr},
			core.FieldDetail{Name: "Fixed.TxCnt", Raw: fmt.Sprintf("0x%02X", fd.TxCnt), Value: fmt.Sprintf("%d", fd.TxCnt)},
			core.FieldDetail{Name: "Fixed.Status", Raw: fmt.Sprintf("0x%02X", fd.Status), Value: formatStatusByte(fd.Status)},
			core.FieldDetail{Name: "Fixed.Cnt1", Raw: core.FormatHexBytes(fd.Cnt1Val[:]), Value: fmt.Sprintf("%d (type=0x%02X)", c1, fd.Cnt1Type)},
			core.FieldDetail{Name: "Fixed.Cnt2", Raw: core.FormatHexBytes(fd.Cnt2Val[:]), Value: fmt.Sprintf("%d (type=0x%02X)", c2, fd.Cnt2Type)},
		)
		return fmt.Sprintf("ID=%s C1=%d C2=%d", idStr, c1, c2), false

	default:
		*fields = append(*fields, core.FieldDetail{
			Name:  "Data",
			Raw:   core.FormatHexBytes(f.Data),
			Value: fmt.Sprintf(core.Tr("%d 字节载荷", "%d byte payload"), len(f.Data)),
		})
		return fmt.Sprintf("%dB", len(f.Data)), false
	}
}

func appendRecordFields(fields *[]core.FieldDetail, recs []DataRecord) {
	for i, r := range recs {
		if i >= 16 {
			*fields = append(*fields, core.FieldDetail{
				Name:  "Records.More",
				Raw:   fmt.Sprintf("+%d", len(recs)-i),
				Value: core.Tr("其余记录已省略", "Remaining records omitted"),
			})
			break
		}
		valText := r.Value
		if r.Unit != "" && r.Unit != "date" && r.Unit != "datetime" {
			valText = valText + " " + r.Unit
		}
		meta := r.Quantity
		if r.Storage > 0 {
			meta += fmt.Sprintf(" S%d", r.Storage)
		}
		if r.Tariff > 0 {
			meta += fmt.Sprintf(" T%d", r.Tariff)
		}
		*fields = append(*fields, core.FieldDetail{
			Name:  fmt.Sprintf("Rec[%d] %s", i, meta),
			Raw:   fmt.Sprintf("DIF=%02X VIF=%02X %s", r.DIF, r.VIF, r.RawHex),
			Value: fmt.Sprintf("%s (%s)", valText, r.DataType),
		})
	}
}

func formatStatusByte(st byte) string {
	if st == 0 {
		return core.Tr("0x00 正常", "0x00 OK")
	}
	var flags []string
	if st&0x03 != 0 {
		flags = append(flags, fmt.Sprintf("AppErr=%d", st&0x03))
	}
	if st&0x04 != 0 {
		flags = append(flags, core.Tr("低电量", "PowerLow"))
	}
	if st&0x08 != 0 {
		flags = append(flags, core.Tr("永久故障", "PermErr"))
	}
	if st&0x10 != 0 {
		flags = append(flags, core.Tr("临时故障", "TempErr"))
	}
	if st&0xE0 != 0 {
		flags = append(flags, fmt.Sprintf("Mfg=0x%X", st>>5))
	}
	return fmt.Sprintf("0x%02X (%s)", st, strings.Join(flags, "|"))
}
