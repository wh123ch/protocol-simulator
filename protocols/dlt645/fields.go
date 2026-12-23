package dlt645

import (
	"fmt"
	"strings"

	"protosim/core"
)

// CtrlName returns the Chinese description for a DL/T 645-2007 control byte.
func CtrlName(c byte) string {
	switch c {
	case CtrlBroadcastTime:
		return "广播校时"
	case 0x88:
		return "广播校时应答(规范不应答)"
	case CtrlReadData:
		return "读数据"
	case 0x91:
		return "读数据应答"
	case 0xB1:
		return "读数据应答(有后续帧)"
	case 0xD1:
		return "读数据异常"
	case CtrlReadNext:
		return "读后续数据"
	case 0x92:
		return "读后续数据应答"
	case 0xB2:
		return "读后续数据应答(有后续帧)"
	case 0xD2:
		return "读后续数据异常"
	case CtrlReadAddr:
		return "读通信地址"
	case 0x93:
		return "读通信地址应答"
	case 0xD3:
		return "读通信地址异常"
	case CtrlWriteData:
		return "写数据"
	case 0x94:
		return "写数据应答"
	case 0xD4:
		return "写数据异常"
	case CtrlWriteAddr:
		return "写通信地址"
	case 0x95:
		return "写通信地址应答"
	case 0xD5:
		return "写通信地址异常"
	case CtrlFreeze:
		return "冻结命令"
	case 0x96:
		return "冻结命令应答"
	case 0xD6:
		return "冻结命令异常"
	case CtrlSetBaud:
		return "更改通信速率"
	case 0x97:
		return "更改通信速率应答"
	case 0xD7:
		return "更改通信速率异常"
	case CtrlChangePwd:
		return "修改密码"
	case 0x98:
		return "修改密码应答"
	case 0xD8:
		return "修改密码异常"
	case CtrlClearDemand:
		return "最大需量清零"
	case 0x99:
		return "最大需量清零应答"
	case 0xD9:
		return "最大需量清零异常"
	case CtrlClearMeter:
		return "电表清零"
	case 0x9A:
		return "电表清零应答"
	case 0xDA:
		return "电表清零异常"
	case CtrlClearEvent:
		return "事件清零"
	case 0x9B:
		return "事件清零应答"
	case 0xDB:
		return "事件清零异常"
	case CtrlSwitchCtrl:
		return "拉合闸控制(扩展)"
	case 0x9C:
		return "拉合闸控制应答(扩展)"
	case 0xDC:
		return "拉合闸控制异常(扩展)"
	default:
		base := c & 0x1F
		dir := "主站请求"
		if c&0x80 != 0 {
			dir = "从站应答"
		}
		exc := ""
		if c&0x40 != 0 {
			exc = "[异常]"
		}
		return fmt.Sprintf("控制码 0x%02X (%s fn=0x%02X%s)", c, dir, base, exc)
	}
}

// ErrCodeDesc explains DL/T 645-2007 Appendix C ERR bitmask with hex and Chinese text.
func ErrCodeDesc(errByte byte) string {
	if errByte == 0 {
		return "0x00 无错误"
	}
	var parts []string
	if errByte&0x01 != 0 {
		parts = append(parts, "Bit0:其他错误")
	}
	if errByte&0x02 != 0 {
		parts = append(parts, "Bit1:无请求数据")
	}
	if errByte&0x04 != 0 {
		parts = append(parts, "Bit2:密码错/未授权")
	}
	if errByte&0x08 != 0 {
		parts = append(parts, "Bit3:通信速率不能更改")
	}
	if errByte&0x10 != 0 {
		parts = append(parts, "Bit4:年时区数超")
	}
	if errByte&0x20 != 0 {
		parts = append(parts, "Bit5:日时段数超")
	}
	if errByte&0x40 != 0 {
		parts = append(parts, "Bit6:费率数超")
	}
	if errByte&0x80 != 0 {
		parts = append(parts, "Bit7:保留")
	}
	return fmt.Sprintf("0x%02X (%s)", errByte, strings.Join(parts, ", "))
}

// DecodeErrFC classifies a DL/T 645 decode error for FrameLog.FC.
func DecodeErrFC(raw []byte) string {
	start := 0
	for start < len(raw) && raw[start] == 0xFE {
		start++
	}
	b := raw[start:]
	if len(b) < 12 {
		return "SHORT"
	}
	if b[0] != 0x68 || b[7] != 0x68 || b[len(b)-1] != 0x16 || len(b) != 12+int(b[9]) {
		return "BAD_FRAME"
	}
	wantCS := core.Sum8(b[:10+int(b[9])])
	if b[10+int(b[9])] != wantCS {
		return "CSERR"
	}
	return "BAD_FRAME"
}

// DescribeFrame parses a raw DL/T 645-2007 frame (including optional 0xFE preamble)
// into a summary string, structured field breakdown, and error flag.
// Always returns non-empty Fields.
func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	if len(raw) == 0 {
		return "DL/T 645 空帧", []core.FieldDetail{{Name: "Raw", Raw: "", Value: "空报文"}}, true
	}
	feCount := 0
	for feCount < len(raw) && raw[feCount] == 0xFE {
		feCount++
	}
	b := raw[feCount:]
	f, err := DecodeFrame(raw)
	if len(b) < 12 || f.Addr == "" {
		m := "DL/T 645 短/异常帧"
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
	sum := fmt.Sprintf("C=0x%02X %s 表地址=%s", f.Ctrl, CtrlName(f.Ctrl), f.Addr)
	fields := make([]core.FieldDetail, 0, 12)
	if feCount > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "前导符(FE)",
			Raw:   core.FormatHexBytes(raw[:feCount]),
			Value: fmt.Sprintf("%d 字节唤醒前导符", feCount),
		})
	}
	addrDesc := f.Addr
	switch {
	case f.Addr == "999999999999":
		addrDesc += " (广播地址)"
	case f.Addr == "AAAAAAAAAAAA":
		addrDesc += " (通配地址)"
	case strings.Contains(f.Addr, "A"):
		addrDesc += " (缩位通配)"
	}
	dir := "主站请求"
	if f.Ctrl&0x80 != 0 {
		dir = "从站应答"
	}
	if f.Ctrl&0x40 != 0 {
		dir += "/异常"
	}
	if f.Ctrl&0x20 != 0 {
		dir += "/有后续帧"
	}
	fields = append(fields,
		core.FieldDetail{Name: "帧起始符", Raw: "68", Value: "DL/T 645-2007 起始"},
		core.FieldDetail{Name: "表地址(BCD LE)", Raw: core.FormatHexBytes(b[1:7]), Value: addrDesc},
		core.FieldDetail{Name: "第二起始符", Raw: "68", Value: "地址域结束"},
		core.FieldDetail{Name: "控制码 C", Raw: fmt.Sprintf("%02X", f.Ctrl), Value: fmt.Sprintf("%s (%s)", CtrlName(f.Ctrl), dir)},
		core.FieldDetail{Name: "数据长度 L", Raw: fmt.Sprintf("%02X", dlen), Value: fmt.Sprintf("%d 字节", dlen)},
	)

	isExc := (f.Ctrl & 0x40) != 0
	if isExc && dlen >= 1 {
		desc := ErrCodeDesc(f.Data[0])
		fields = append(fields, core.FieldDetail{Name: "错误信息字 ERR", Raw: fmt.Sprintf("%02X", f.Data[0]), Value: desc})
		sum += " ERR=" + desc
	} else if dlen > 0 {
		switch f.Ctrl {
		case CtrlReadData, CtrlReadNext, 0x91, 0xB1, 0x92, 0xB2:
			if dlen >= 4 {
				di := core.DecodeBCDDigits(f.Data[:4], true)
				fields = append(fields, core.FieldDetail{Name: "数据标识(DI)", Raw: core.FormatHexBytes(f.Data[:4]), Value: di})
				if dlen > 4 {
					valRaw := f.Data[4:]
					fields = append(fields, core.FieldDetail{Name: "数据内容(-33H)", Raw: core.FormatHexBytes(valRaw), Value: core.DecodeBCDDigits(valRaw, true)})
				}
			} else {
				fields = append(fields, core.FieldDetail{Name: "数据域(-33H)", Raw: core.FormatHexBytes(f.Data), Value: fmt.Sprintf("%dB", dlen)})
			}
		case CtrlWriteData:
			if dlen >= 4 {
				di := core.DecodeBCDDigits(f.Data[:4], true)
				fields = append(fields, core.FieldDetail{Name: "数据标识(DI)", Raw: core.FormatHexBytes(f.Data[:4]), Value: di})
			}
			if dlen >= 8 {
				fields = append(fields, core.FieldDetail{Name: "密码权限/密码", Raw: fmt.Sprintf("%02X ** ** **", f.Data[4]), Value: fmt.Sprintf("权限级=0x%02X (密码已脱敏)", f.Data[4])})
			}
			if dlen >= 12 {
				fields = append(fields, core.FieldDetail{Name: "操作者代码", Raw: core.FormatHexBytes(f.Data[8:12]), Value: core.DecodeBCDDigits(f.Data[8:12], true)})
			}
			if dlen > 12 {
				fields = append(fields, core.FieldDetail{Name: "写入数据(-33H)", Raw: core.FormatHexBytes(f.Data[12:]), Value: core.DecodeBCDDigits(f.Data[12:], true)})
			}
		case CtrlWriteAddr, 0x93:
			if dlen == 6 {
				fields = append(fields, core.FieldDetail{Name: "通信地址(BCD LE)", Raw: core.FormatHexBytes(f.Data), Value: core.DecodeBCDDigits(f.Data, true)})
			} else {
				fields = append(fields, core.FieldDetail{Name: "数据域(-33H)", Raw: core.FormatHexBytes(f.Data), Value: fmt.Sprintf("%dB", dlen)})
			}
		case CtrlBroadcastTime:
			if dlen == 6 {
				fields = append(fields, core.FieldDetail{Name: "校时时间", Raw: core.FormatHexBytes(f.Data), Value: fmt.Sprintf("20%02X-%02X-%02X %02X:%02X:%02X", f.Data[5], f.Data[4], f.Data[3], f.Data[2], f.Data[1], f.Data[0])})
			} else {
				fields = append(fields, core.FieldDetail{Name: "数据域(-33H)", Raw: core.FormatHexBytes(f.Data), Value: fmt.Sprintf("%dB", dlen)})
			}
		case CtrlFreeze:
			if dlen == 4 {
				fields = append(fields, core.FieldDetail{Name: "冻结时间", Raw: core.FormatHexBytes(f.Data), Value: fmt.Sprintf("月=%02X 日=%02X 时=%02X 分=%02X", f.Data[3], f.Data[2], f.Data[1], f.Data[0])})
			} else {
				fields = append(fields, core.FieldDetail{Name: "数据域(-33H)", Raw: core.FormatHexBytes(f.Data), Value: fmt.Sprintf("%dB", dlen)})
			}
		case CtrlSwitchCtrl:
			if dlen >= 4 {
				fields = append(fields, core.FieldDetail{Name: "密码权限/密码", Raw: fmt.Sprintf("%02X ** ** **", f.Data[0]), Value: fmt.Sprintf("权限级=0x%02X (密码已脱敏)", f.Data[0])})
			}
			if dlen >= 8 {
				fields = append(fields, core.FieldDetail{Name: "操作者代码", Raw: core.FormatHexBytes(f.Data[4:8]), Value: core.DecodeBCDDigits(f.Data[4:8], true)})
			}
			if dlen > 8 {
				fields = append(fields, core.FieldDetail{Name: "控制命令数据", Raw: core.FormatHexBytes(f.Data[8:]), Value: fmt.Sprintf("%dB", dlen-8)})
			}
		default:
			fields = append(fields, core.FieldDetail{Name: "数据域(-33H)", Raw: core.FormatHexBytes(f.Data), Value: fmt.Sprintf("%dB", dlen)})
		}
	}

	if len(b) >= 12+dlen {
		csByte := b[10+dlen]
		wantCS := core.Sum8(b[:10+dlen])
		csVal := fmt.Sprintf("通过 (0x%02X)", csByte)
		if !f.CSValid {
			csVal = fmt.Sprintf("失败 (收到=0x%02X 期望=0x%02X)", csByte, wantCS)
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
