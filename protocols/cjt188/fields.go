package cjt188

import (
	"fmt"
	"strings"

	"protosim/core"
)

// CtrlName returns the Chinese description for a CJ/T 188 control code.
func CtrlName(c byte) string {
	switch c {
	case CtrlReadData:
		return "读数据"
	case 0x81:
		return "读数据正常应答"
	case 0xC1:
		return "读数据异常应答"
	case CtrlReadAddr:
		return "读地址"
	case 0x83:
		return "读地址正常应答"
	case 0xC3:
		return "读地址异常应答"
	case CtrlWriteData:
		return "写数据"
	case 0x84:
		return "写数据正常应答"
	case 0xC4:
		return "写数据异常应答"
	case CtrlWriteAddr:
		return "写地址"
	case 0x95:
		return "写地址正常应答"
	case 0xD5:
		return "写地址异常应答"
	case CtrlWriteOffset:
		return "写机电同步数"
	case 0x96:
		return "写机电同步数正常应答"
	case 0xD6:
		return "写机电同步数异常应答"
	default:
		dir := "主站请求"
		if c&0x80 != 0 {
			dir = "从站应答"
		}
		exc := ""
		if c&0x40 != 0 {
			exc = "[异常]"
		}
		return fmt.Sprintf("控制码 0x%02X (%s%s fn=0x%02X)", c, dir, exc, c&0x3F)
	}
}

// DIName returns the Chinese meaning of a CJ/T 188 2-byte data identifier (DI0 DI1).
func DIName(d0, d1 byte) string {
	di := uint16(d0)<<8 | uint16(d1)
	switch di {
	case DIReadData:
		return "901F 读计量数据"
	case DIReadAddr:
		return "810A 读地址"
	case DIWriteValve:
		return "A017 写阀门控制"
	case DIWriteAddr:
		return "A018 写地址"
	case DIWriteOffset:
		return "A016 写机电同步数"
	case 0xA015:
		return "A015 写时间"
	case 0xD120:
		return "D120 历史结算日数据"
	default:
		return fmt.Sprintf("%02X%02X", d0, d1)
	}
}

// STDesc returns a readable hex+Chinese description for the 2-byte CJ/T 188 status word ST.
func STDesc(st0, st1 byte) string {
	var parts []string
	switch st0 & 0x03 {
	case 0x00:
		parts = append(parts, "阀门开")
	case 0x01:
		parts = append(parts, "阀门关")
	case 0x03:
		parts = append(parts, "阀门异常")
	default:
		parts = append(parts, "阀门状态保留")
	}
	if st0&0x04 != 0 {
		parts = append(parts, "电池欠压")
	} else {
		parts = append(parts, "电池正常")
	}
	if st1 != 0 {
		parts = append(parts, fmt.Sprintf("扩展/错误标志=0x%02X", st1))
	}
	return fmt.Sprintf("0x%02X%02X (%s)", st0, st1, strings.Join(parts, ", "))
}

// DecodeErrFC classifies a CJ/T 188 decode failure into FrameLog.FC.
func DecodeErrFC(raw []byte) string {
	start := 0
	for start < len(raw) && raw[start] == 0xFE {
		start++
	}
	b := raw[start:]
	if len(b) < 13 {
		return "SHORT"
	}
	if b[0] != 0x68 || b[len(b)-1] != 0x16 || len(b) != 13+int(b[10]) {
		return "BAD_FRAME"
	}
	want := core.Sum8(b[:11+int(b[10])])
	if b[11+int(b[10])] != want {
		return "CSERR"
	}
	return "BAD_FRAME"
}

// DescribeFrame parses a CJ/T 188 frame (including optional 0xFE preamble) into summary, fields, and error flag.
// Always returns non-empty Fields.
func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	if len(raw) == 0 {
		return "CJ/T 188 空帧", []core.FieldDetail{{Name: "Raw", Raw: "", Value: "空报文"}}, true
	}
	feCount := 0
	for feCount < len(raw) && raw[feCount] == 0xFE {
		feCount++
	}
	b := raw[feCount:]
	f, err := DecodeFrame(raw)
	if len(b) < 13 || f.Addr == "" {
		m := "CJ/T 188 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		fields := make([]core.FieldDetail, 0, 2)
		if feCount > 0 {
			fields = append(fields, core.FieldDetail{
				Name:  "前导符(FE)",
				Raw:   core.FormatHexBytes(raw[:feCount]),
				Value: fmt.Sprintf("%d 字节唤醒前导符", feCount),
			})
		}
		fields = append(fields, core.FieldDetail{Name: "Raw", Raw: core.FormatHexBytes(b), Value: m})
		return m, fields, true
	}

	dlen := len(f.Data)
	isExc := (f.Ctrl & 0x40) != 0
	addrDesc := f.Addr
	if f.Addr == "AAAAAAAAAAAAAA" {
		addrDesc += " (通配地址)"
	}
	sum := fmt.Sprintf("T=0x%02X(%s) C=0x%02X(%s) 表号=%s", f.MeterType, MeterTypeName(f.MeterType), f.Ctrl, CtrlName(f.Ctrl), f.Addr)
	fields := make([]core.FieldDetail, 0, 12)
	if feCount > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "前导符(FE)",
			Raw:   core.FormatHexBytes(raw[:feCount]),
			Value: fmt.Sprintf("%d 字节唤醒前导符", feCount),
		})
	}
	fields = append(fields,
		core.FieldDetail{Name: "帧起始符", Raw: "68", Value: "CJ/T 188"},
		core.FieldDetail{Name: "仪表类型 T", Raw: fmt.Sprintf("%02X", f.MeterType), Value: MeterTypeName(f.MeterType)},
		core.FieldDetail{Name: "表地址(7B BCD LE)", Raw: core.FormatHexBytes(b[2:9]), Value: addrDesc},
		core.FieldDetail{Name: "控制码 C", Raw: fmt.Sprintf("%02X", f.Ctrl), Value: CtrlName(f.Ctrl)},
		core.FieldDetail{Name: "数据长度 L", Raw: fmt.Sprintf("%02X", dlen), Value: fmt.Sprintf("%d 字节", dlen)},
	)

	if isExc {
		if dlen >= 3 {
			fields = append(fields,
				core.FieldDetail{Name: "序列号 SER", Raw: fmt.Sprintf("%02X", f.Data[0]), Value: fmt.Sprintf("%d", f.Data[0])},
				core.FieldDetail{Name: "状态字 ST(异常)", Raw: core.FormatHexBytes(f.Data[1:3]), Value: STDesc(f.Data[1], f.Data[2])},
			)
			sum += " ST=" + STDesc(f.Data[1], f.Data[2])
		} else if dlen >= 1 {
			fields = append(fields, core.FieldDetail{Name: "异常数据", Raw: core.FormatHexBytes(f.Data), Value: fmt.Sprintf("SER=%02X", f.Data[0])})
		}
	} else if dlen >= 3 {
		fields = append(fields,
			core.FieldDetail{Name: "数据标识 DI", Raw: core.FormatHexBytes(f.Data[:2]), Value: DIName(f.Data[0], f.Data[1])},
			core.FieldDetail{Name: "序列号 SER", Raw: fmt.Sprintf("%02X", f.Data[2]), Value: fmt.Sprintf("%d", f.Data[2])},
		)
		di := uint16(f.Data[0])<<8 | uint16(f.Data[1])
		payload := f.Data[3:]
		switch {
		case f.Ctrl == 0x81 && di == DIReadData && len(payload) >= 19:
			flow := core.DecodeBCDDigits(payload[0:4], true)
			settle := core.DecodeBCDDigits(payload[5:9], true)
			tStr := core.DecodeBCDDigits(payload[10:17], false)
			fields = append(fields,
				core.FieldDetail{Name: "当前累积流量", Raw: core.FormatHexBytes(payload[0:4]), Value: flow + fmt.Sprintf(" (单位=0x%02X)", payload[4])},
				core.FieldDetail{Name: "结算日累积流量", Raw: core.FormatHexBytes(payload[5:9]), Value: settle + fmt.Sprintf(" (单位=0x%02X)", payload[9])},
				core.FieldDetail{Name: "实时时间(YYYYMMDDhhmmss)", Raw: core.FormatHexBytes(payload[10:17]), Value: tStr},
				core.FieldDetail{Name: "状态字 ST", Raw: core.FormatHexBytes(payload[17:19]), Value: STDesc(payload[17], payload[18])},
			)
		case f.Ctrl == CtrlWriteData && di == DIWriteValve && len(payload) >= 1:
			vdesc := fmt.Sprintf("0x%02X (未知/非法)", payload[0])
			if payload[0] == 0x55 {
				vdesc = "0x55 开阀"
			} else if payload[0] == 0x99 {
				vdesc = "0x99 关阀"
			}
			fields = append(fields, core.FieldDetail{Name: "阀门控制", Raw: fmt.Sprintf("%02X", payload[0]), Value: vdesc})
		case f.Ctrl == 0x84 && len(payload) >= 2:
			fields = append(fields, core.FieldDetail{Name: "状态字 ST", Raw: core.FormatHexBytes(payload[:2]), Value: STDesc(payload[0], payload[1])})
		case f.Ctrl == CtrlWriteAddr && len(payload) == 7:
			fields = append(fields, core.FieldDetail{Name: "新表地址(7B BCD LE)", Raw: core.FormatHexBytes(payload), Value: core.DecodeBCDDigits(payload, true)})
		case f.Ctrl == CtrlWriteOffset && len(payload) == 4:
			fields = append(fields, core.FieldDetail{Name: "机电同步底数", Raw: core.FormatHexBytes(payload), Value: core.DecodeBCDDigits(payload, true)})
		case len(payload) > 0:
			fields = append(fields, core.FieldDetail{Name: "数据载荷", Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf("%dB", len(payload))})
		}
	} else if dlen > 0 {
		fields = append(fields, core.FieldDetail{Name: "数据载荷", Raw: core.FormatHexBytes(f.Data), Value: fmt.Sprintf("%dB", dlen)})
	}

	if len(b) >= 13+dlen {
		csByte := b[11+dlen]
		want := core.Sum8(b[:11+dlen])
		csVal := fmt.Sprintf("通过 (0x%02X)", csByte)
		if !f.CSValid {
			csVal = fmt.Sprintf("失败 (收到=0x%02X 期望=0x%02X)", csByte, want)
		}
		fields = append(fields,
			core.FieldDetail{Name: "校验和 CS", Raw: fmt.Sprintf("%02X", csByte), Value: csVal},
			core.FieldDetail{Name: "结束符", Raw: fmt.Sprintf("%02X", b[len(b)-1]), Value: "帧结束(0x16)"},
		)
	}
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil || isExc
}
