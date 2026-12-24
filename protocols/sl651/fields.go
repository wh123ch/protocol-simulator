package sl651

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"protosim/core"
)

// redactRawHex formats raw bytes as uppercase hex while replacing the 2-byte password at indices 8..9 with "** **".
func redactRawHex(raw []byte) string {
	s := core.FormatHexBytes(raw)
	if len(raw) <= 8 {
		return s
	}
	parts := strings.Split(s, " ")
	if len(parts) > 8 {
		parts[8] = "**"
	}
	if len(parts) > 9 {
		parts[9] = "**"
	}
	return strings.Join(parts, " ")
}

func startCtrlName(b byte) string {
	switch b {
	case CtrlSTX:
		return "STX(正文开始)"
	case CtrlSYN:
		return "SYN(多包正文开始)"
	default:
		return fmt.Sprintf("0x%02X(未知起始)", b)
	}
}

func endCtrlName(b byte) string {
	switch b {
	case CtrlETX:
		return "ETX(报文结束)"
	case CtrlETB:
		return "ETB(分包结束)"
	case CtrlENQ:
		return "ENQ(询问)"
	case CtrlACK:
		return "ACK(肯定确认)"
	case CtrlEOT:
		return "EOT(传输结束)"
	case CtrlESC:
		return "ESC(结束并维持链路)"
	default:
		return fmt.Sprintf("0x%02X(未知结束)", b)
	}
}

func encodeSL651Element(tag byte, val float64, baseBytes, decimals int) []byte {
	neg := val < 0
	scaled := uint64(math.Round(math.Abs(val) * math.Pow10(decimals)))
	maxVal := uint64(math.Pow10(baseBytes*2)) - 1
	if scaled > maxVal {
		scaled = maxVal
	}
	bcd := core.EncodeBCDDigits(fmt.Sprintf("%0*d", baseBytes*2, scaled), baseBytes, false)
	dataBytes := baseBytes
	if neg {
		// SL 651-2014 §6.6.3.3 a): prepend 0xFF byte for negative BCD values
		dataBytes = baseBytes + 1
		bcd = append([]byte{0xFF}, bcd...)
	}
	def := byte(((dataBytes & 0x1F) << 3) | (decimals & 0x07))
	out := make([]byte, 0, 2+len(bcd))
	out = append(out, tag, def)
	out = append(out, bcd...)
	return out
}

func decodeSL651BCD(b []byte, decimals int) (float64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	neg := false
	src := b
	if src[0] == 0xFF {
		neg = true
		src = src[1:]
	}
	var v float64
	for _, x := range src {
		hi, lo := x>>4, x&0x0F
		if hi > 9 || lo > 9 {
			return 0, false
		}
		v = v*100 + float64(hi)*10 + float64(lo)
	}
	if decimals > 0 {
		v /= math.Pow10(decimals)
	}
	if neg {
		v = -v
	}
	return v, true
}

func describeBody(body []byte, startCtrl byte) []core.FieldDetail {
	if len(body) == 0 {
		return []core.FieldDetail{{Name: "报文正文", Raw: "", Value: "空"}}
	}
	var fields []core.FieldDetail
	pos := 0
	if startCtrl == CtrlSYN && len(body) >= 3 {
		v := (uint32(body[0]) << 16) | (uint32(body[1]) << 8) | uint32(body[2])
		fields = append(fields, core.FieldDetail{
			Name:  "包总数/序列号",
			Raw:   core.FormatHexBytes(body[0:3]),
			Value: fmt.Sprintf("总=%d 序号=%d", (v>>12)&0x0FFF, v&0x0FFF),
		})
		pos = 3
	}
	if pos+8 <= len(body) {
		seq := binary.BigEndian.Uint16(body[pos : pos+2])
		tm := body[pos+2 : pos+8]
		fields = append(fields,
			core.FieldDetail{Name: "流水号", Raw: core.FormatHexBytes(body[pos : pos+2]), Value: fmt.Sprintf("%d", seq)},
			core.FieldDetail{Name: "发报时间", Raw: core.FormatHexBytes(tm), Value: fmt.Sprintf("20%02X-%02X-%02X %02X:%02X:%02X", tm[0], tm[1], tm[2], tm[3], tm[4], tm[5])},
		)
		pos += 8
	}
	for pos < len(body) {
		if pos+1 >= len(body) {
			fields = append(fields, core.FieldDetail{Name: "剩余字节", Raw: core.FormatHexBytes(body[pos:]), Value: fmt.Sprintf("%dB", len(body)-pos)})
			break
		}
		tag, def := body[pos], body[pos+1]
		switch {
		case tag == 0xF1 && def == 0xF1 && pos+7 <= len(body):
			stRaw := body[pos+2 : pos+7]
			fields = append(fields, core.FieldDetail{Name: "遥测站地址(F1F1)", Raw: core.FormatHexBytes(body[pos : pos+7]), Value: core.DecodeBCDDigits(stRaw, false)})
			pos += 7
		case tag == 0xF0 && def == 0xF0 && pos+7 <= len(body):
			ot := body[pos+2 : pos+7]
			fields = append(fields, core.FieldDetail{Name: "观测时间(F0F0)", Raw: core.FormatHexBytes(body[pos : pos+7]), Value: fmt.Sprintf("20%02X-%02X-%02X %02X:%02X", ot[0], ot[1], ot[2], ot[3], ot[4])})
			pos += 7
		case tag == 0x20 || tag == 0x26 || tag == 0x39 || tag == 0x38:
			nBytes := int(def >> 3)
			dec := int(def & 0x07)
			if nBytes == 0 || pos+2+nBytes > len(body) {
				fields = append(fields, core.FieldDetail{Name: "异常要素", Raw: core.FormatHexBytes(body[pos:]), Value: fmt.Sprintf("tag=0x%02X len=%dB越界", tag, nBytes)})
				return fields
			}
			valRaw := body[pos+2 : pos+2+nBytes]
			val, ok := decodeSL651BCD(valRaw, dec)
			label, unit := "要素", ""
			switch tag {
			case 0x20:
				label, unit = "当前降水量(PJ 0x20)", "mm"
			case 0x26:
				label, unit = "累计降水量(PT 0x26)", "mm"
			case 0x39:
				label, unit = "瞬时河道水位(Z 0x39)", "m"
			case 0x38:
				label, unit = "电源电压(VT 0x38)", "V"
			}
			vtxt := core.FormatHexBytes(valRaw)
			if ok {
				vtxt = fmt.Sprintf("%.*f %s", dec, val, unit)
			}
			fields = append(fields, core.FieldDetail{Name: label, Raw: core.FormatHexBytes(body[pos : pos+2+nBytes]), Value: vtxt})
			pos += 2 + nBytes
		default:
			nBytes := int(def >> 3)
			if nBytes > 0 && pos+2+nBytes <= len(body) {
				fields = append(fields, core.FieldDetail{
					Name:  fmt.Sprintf("要素 0x%02X", tag),
					Raw:   core.FormatHexBytes(body[pos : pos+2+nBytes]),
					Value: fmt.Sprintf("%dB (小数=%d)", nBytes, def&0x07),
				})
				pos += 2 + nBytes
			} else {
				fields = append(fields, core.FieldDetail{Name: "未识别正文", Raw: core.FormatHexBytes(body[pos:]), Value: fmt.Sprintf("%dB", len(body)-pos)})
				return fields
			}
		}
	}
	return fields
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	redacted := redactRawHex(raw)
	if len(raw) < 17 || raw[0] != 0x7E || raw[1] != 0x7E {
		msg := "SL 651 短/异常帧"
		if err != nil {
			msg = err.Error()
		}
		return msg, []core.FieldDetail{{Name: "异常帧", Raw: redacted, Value: msg}}, true
	}
	dl := binary.BigEndian.Uint16(raw[11:13])
	dirNib := byte((dl >> 12) & 0x0F)
	blen := int(dl & 0x0FFF)
	if len(raw) != 17+blen {
		msg := "SL 651 帧长度不匹配"
		if err != nil {
			msg = err.Error()
		}
		return msg, []core.FieldDetail{
			{Name: "起始符", Raw: "7E 7E", Value: "SL 651-2014"},
			{Name: "密码", Raw: "** **", Value: "**** (已脱敏)"},
			{Name: "异常帧", Raw: redacted, Value: msg},
		}, true
	}
	dir := "上行(遥测站→中心站)"
	if f.Downlink {
		dir = "下行(中心站→遥测站)"
	}
	sum := fmt.Sprintf("FC=0x%02X %s [%s] 站号=%s", f.FC, FCName(f.FC), map[bool]string{true: "下行", false: "上行"}[f.Downlink], f.Station)
	fields := []core.FieldDetail{
		{Name: "起始符", Raw: "7E 7E", Value: "SL 651-2014"},
		{Name: "中心站", Raw: fmt.Sprintf("%02X", f.Center), Value: fmt.Sprintf("%d", f.Center)},
		{Name: "遥测站地址", Raw: core.FormatHexBytes(raw[3:8]), Value: f.Station},
		{Name: "密码", Raw: "** **", Value: "**** (已脱敏)"},
		{Name: "功能码", Raw: fmt.Sprintf("%02X", f.FC), Value: FCName(f.FC)},
		{Name: "方向/长度", Raw: core.FormatHexBytes(raw[11:13]), Value: fmt.Sprintf("Dir=0x%X(%s) 长度=%dB", dirNib, dir, blen)},
		{Name: "报文起始符", Raw: fmt.Sprintf("%02X", raw[13]), Value: startCtrlName(raw[13])},
	}
	fields = append(fields, describeBody(raw[14:14+blen], raw[13])...)
	crcVal := "通过"
	if !f.CRCValid {
		want := core.CRC16Modbus(raw[:15+blen])
		crcVal = fmt.Sprintf("失败(期望 %04X)", want)
	}
	fields = append(fields,
		core.FieldDetail{Name: "报文结束符", Raw: fmt.Sprintf("%02X", raw[14+blen]), Value: endCtrlName(raw[14+blen])},
		core.FieldDetail{Name: "CRC16(Modbus BE)", Raw: core.FormatHexBytes(raw[15+blen:]), Value: crcVal},
	)
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil
}
