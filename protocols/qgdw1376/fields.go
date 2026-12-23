package qgdw1376

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"time"

	"protosim/core"
)

func protocolFlagDesc(flag byte) string {
	switch flag & 0x03 {
	case 0x00:
		return "00B(禁用)"
	case 0x01:
		return "01B(Q/GDW 130-2005)"
	case 0x02:
		return "10B(Q/GDW 1376.1)"
	default:
		return "11B(保留)"
	}
}

func linkFCName(prm bool, fc byte) string {
	if prm {
		switch fc & 0x0F {
		case 1:
			return "复位命令(发送/确认)"
		case 4:
			return "用户数据(发送/无回答)"
		case 9:
			return "链路测试(请求/响应)"
		case 10:
			return "请求1级数据(请求/响应)"
		case 11:
			return "请求2级数据(请求/响应)"
		default:
			return fmt.Sprintf("备用(%d)", fc&0x0F)
		}
	}
	switch fc & 0x0F {
	case 0:
		return "认可(确认)"
	case 8:
		return "用户数据(响应)"
	case 9:
		return "否认:无所召唤数据"
	case 11:
		return "链路状态(响应)"
	default:
		return fmt.Sprintf("备用(%d)", fc&0x0F)
	}
}

func seqFrameKind(fir, fin bool) string {
	switch {
	case fir && fin:
		return "单帧"
	case fir && !fin:
		return "多帧-首帧"
	case !fir && !fin:
		return "多帧-中间帧"
	default:
		return "多帧-结束帧"
	}
}

// decodeDA decodes 2-byte DA into human-readable Pn description and numeric Pn (0 for p0, -1 for all valid).
func decodeDA(da []byte) (string, int) {
	if len(da) < 2 {
		return "无效", -2
	}
	da1, da2 := da[0], da[1]
	if da1 == 0 && da2 == 0 {
		return "p0(终端)", 0
	}
	if da1 == 0xFF && da2 == 0 {
		return "全部有效测量点", -1
	}
	if da2 == 0 {
		return fmt.Sprintf("DA=0x%02X%02X(无效)", da1, da2), -2
	}
	var pns []string
	first := -2
	for b := 0; b < 8; b++ {
		if da1&(1<<b) != 0 {
			pn := int(da2-1)*8 + b + 1
			if first == -2 {
				first = pn
			}
			pns = append(pns, fmt.Sprintf("p%d", pn))
		}
	}
	if len(pns) == 0 {
		return fmt.Sprintf("DA=0x%02X%02X(空)", da1, da2), -2
	}
	return strings.Join(pns, ","), first
}

// decodeDT decodes 2-byte DT into human-readable Fn description and first Fn.
func decodeDT(dt []byte) (string, int) {
	if len(dt) < 2 {
		return "无效", -1
	}
	dt1, dt2 := dt[0], dt[1]
	var fns []string
	first := -1
	for b := 0; b < 8; b++ {
		if dt1&(1<<b) != 0 {
			fn := int(dt2)*8 + b + 1
			if first == -1 {
				first = fn
			}
			fns = append(fns, fmt.Sprintf("F%d", fn))
		}
	}
	if len(fns) == 0 {
		return fmt.Sprintf("DT=0x%02X%02X(空)", dt1, dt2), -1
	}
	return strings.Join(fns, ","), first
}

func encodeSignedBCD(val float64, scale float64, nBytes int, maxTopNibble int) []byte {
	neg := val < 0
	absV := math.Abs(val) * scale
	scaled := uint64(math.Round(absV))
	maxDigits := nBytes*2 - 1 // reserve 1 bit (top MSB bit) for sign; limit top nibble
	maxVal := uint64(maxTopNibble+1)*uint64(math.Pow10(maxDigits)) - 1
	if scaled > maxVal {
		scaled = maxVal
	}
	digits := fmt.Sprintf("%0*d", nBytes*2, scaled)
	out := core.EncodeBCDDigits(digits, nBytes, true)
	if neg {
		out[nBytes-1] |= 0x80
	} else {
		out[nBytes-1] &= 0x7F
	}
	return out
}

func decodeSignedBCD(b []byte, scale float64) float64 {
	if len(b) == 0 {
		return 0
	}
	cp := append([]byte(nil), b...)
	neg := (cp[len(cp)-1] & 0x80) != 0
	cp[len(cp)-1] &= 0x7F
	s := core.DecodeBCDDigits(cp, true)
	var v float64
	for _, ch := range s {
		if ch >= '0' && ch <= '9' {
			v = v*10 + float64(ch-'0')
		}
	}
	v /= scale
	if neg {
		v = -v
	}
	return v
}

// Appendix A data format encoders/decoders (Q/GDW 376.1-2012).

// A.9: ±XX.XXXX (3B BCD LE, sign bit S at BYTE3 D7)
func encodeA9(v float64) []byte  { return encodeSignedBCD(v, 10000, 3, 7) }
func decodeA9(b []byte) float64  { return decodeSignedBCD(b, 10000) }

// A.5: ±XXX.X % (2B BCD LE, sign bit S at BYTE2 D7)
func encodeA5(v float64) []byte  { return encodeSignedBCD(v, 10, 2, 7) }
func decodeA5(b []byte) float64  { return decodeSignedBCD(b, 10) }

// A.7: XXX.X V (2B BCD LE, unsigned)
func encodeA7(v float64) []byte {
	if v < 0 {
		v = 0
	}
	scaled := uint64(math.Round(v * 10))
	if scaled > 9999 {
		scaled = 9999
	}
	return core.EncodeBCDDigits(fmt.Sprintf("%04d", scaled), 2, true)
}
func decodeA7(b []byte) float64 {
	s := core.DecodeBCDDigits(b, true)
	var v float64
	for _, ch := range s {
		if ch >= '0' && ch <= '9' {
			v = v*10 + float64(ch-'0')
		}
	}
	return v / 10
}

// A.25: ±XXX.XXX A (3B BCD LE, sign bit S at BYTE3 D7)
func encodeA25(v float64) []byte { return encodeSignedBCD(v, 1000, 3, 7) }
func decodeA25(b []byte) float64 { return decodeSignedBCD(b, 1000) }

// A.15: 分时日月年 (5B BCD)
func encodeA15(t time.Time) []byte {
	return core.EncodeBCDDigits(fmt.Sprintf("%02d%02d%02d%02d%02d",
		t.Year()%100, int(t.Month()), t.Day(), t.Hour(), t.Minute()), 5, true)
}
func decodeA15(b []byte) string {
	if len(b) < 5 {
		return core.FormatHexBytes(b)
	}
	return fmt.Sprintf("20%02X-%02X-%02X %02X:%02X", b[4], b[3], b[2], b[1], b[0])
}

// A.1: 秒分时日星期月年 (6B BCD, D5..D7 of month byte is weekday 1=Mon..7=Sun)
func encodeA1(t time.Time) []byte {
	wd := int(t.Weekday())
	if wd == 0 {
		wd = 7
	}
	toBCD := func(v int) byte { return byte(((v / 10) << 4) | (v % 10)) }
	mon := toBCD(int(t.Month())) | byte((wd&0x07)<<5)
	return []byte{
		toBCD(t.Second()),
		toBCD(t.Minute()),
		toBCD(t.Hour()),
		toBCD(t.Day()),
		mon,
		toBCD(t.Year() % 100),
	}
}
func decodeA1(b []byte) string {
	if len(b) < 6 {
		return core.FormatHexBytes(b)
	}
	wd := (b[4] >> 5) & 0x07
	mon := b[4] & 0x1F
	return fmt.Sprintf("20%02X-%02X-%02X %02X:%02X:%02X (周%d)", b[5], mon, b[3], b[2], b[1], b[0], wd)
}

func describeDataUnit(afn byte, dir bool, payload []byte) []core.FieldDetail {
	if len(payload) == 0 {
		return []core.FieldDetail{{Name: "数据单元", Raw: "", Value: "空"}}
	}
	if len(payload) < 4 {
		return []core.FieldDetail{{Name: "数据单元", Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf("长度不足(%dB)", len(payload))}}
	}
	daStr, _ := decodeDA(payload[0:2])
	dtStr, fn := decodeDT(payload[2:4])
	fields := []core.FieldDetail{
		{Name: "数据单元标识 DA/DT", Raw: core.FormatHexBytes(payload[0:4]), Value: fmt.Sprintf("%s / %s", daStr, dtStr)},
	}
	data := payload[4:]
	switch afn {
	case AFNConfirm:
		if fn == 1 {
			fields = append(fields, core.FieldDetail{Name: "确认结果", Raw: core.FormatHexBytes(data), Value: "F1 全部确认"})
		} else if fn == 2 {
			fields = append(fields, core.FieldDetail{Name: "确认结果", Raw: core.FormatHexBytes(data), Value: "F2 全部否认"})
		} else if len(data) > 0 {
			fields = append(fields, core.FieldDetail{Name: "数据内容", Raw: core.FormatHexBytes(data), Value: fmt.Sprintf("%dB", len(data))})
		}
	case AFNSetParam, AFNGetParam:
		if fn == 1 && len(data) >= 6 {
			toSec := uint16(data[2]) | (uint16(data[3]&0x0F) << 8)
			retries := (data[3] >> 4) & 0x03
			fields = append(fields, core.FieldDetail{
				Name: "F1 通信参数",
				Raw:  core.FormatHexBytes(data[:6]),
				Value: fmt.Sprintf("RTS=%d×20ms 延时=%dmin 超时=%ds 重发=%d CON=0x%02X 心跳=%dmin",
					data[0], data[1], toSec, retries, data[4], data[5]),
			})
			if len(data) > 6 {
				fields = append(fields, core.FieldDetail{Name: "附加字节", Raw: core.FormatHexBytes(data[6:]), Value: fmt.Sprintf("%dB", len(data)-6)})
			}
		} else if len(data) > 0 {
			fields = append(fields, core.FieldDetail{Name: "参数数据", Raw: core.FormatHexBytes(data), Value: fmt.Sprintf("%dB", len(data))})
		}
	case AFNClass1:
		if dir && fn == 2 && len(data) >= 6 {
			fields = append(fields, core.FieldDetail{Name: "F2 终端日历时钟", Raw: core.FormatHexBytes(data[:6]), Value: decodeA1(data[:6])})
		} else if dir && fn == 25 && len(data) >= f25DataLen {
			fields = append(fields, describeF25(data)...)
		} else if len(data) > 0 {
			fields = append(fields, core.FieldDetail{Name: "数据内容", Raw: core.FormatHexBytes(data), Value: fmt.Sprintf("%dB", len(data))})
		}
	case AFNClass2:
		if dir && len(data) >= 4 {
			fields = append(fields, core.FieldDetail{Name: "2类电能数据", Raw: core.FormatHexBytes(data), Value: fmt.Sprintf("%s kWh (%dB)", core.DecodeBCDDigits(data[:4], true), len(data))})
		} else if len(data) > 0 {
			fields = append(fields, core.FieldDetail{Name: "数据内容", Raw: core.FormatHexBytes(data), Value: fmt.Sprintf("%dB", len(data))})
		}
	case AFNTransFwd:
		if len(data) > 0 {
			fields = append(fields, core.FieldDetail{Name: "透明转发数据", Raw: core.FormatHexBytes(data), Value: fmt.Sprintf("%dB", len(data))})
		}
	default:
		if len(data) > 0 {
			fields = append(fields, core.FieldDetail{Name: "数据内容", Raw: core.FormatHexBytes(data), Value: fmt.Sprintf("%dB", len(data))})
		}
	}
	return fields
}

// Table 147 F25 exact byte count: 5 + 12 + 12 + 8 + 6 + 12 + 12 = 67 bytes.
const f25DataLen = 67

func describeF25(d []byte) []core.FieldDetail {
	return []core.FieldDetail{
		{Name: "抄表时间(A.15)", Raw: core.FormatHexBytes(d[0:5]), Value: decodeA15(d[0:5])},
		{Name: "有功功率 总/A/B/C(A.9)", Raw: core.FormatHexBytes(d[5:17]), Value: fmt.Sprintf("%.4f / %.4f / %.4f / %.4f kW",
			decodeA9(d[5:8]), decodeA9(d[8:11]), decodeA9(d[11:14]), decodeA9(d[14:17]))},
		{Name: "无功功率 总/A/B/C(A.9)", Raw: core.FormatHexBytes(d[17:29]), Value: fmt.Sprintf("%.4f / %.4f / %.4f / %.4f kvar",
			decodeA9(d[17:20]), decodeA9(d[20:23]), decodeA9(d[23:26]), decodeA9(d[26:29]))},
		{Name: "功率因数 总/A/B/C(A.5)", Raw: core.FormatHexBytes(d[29:37]), Value: fmt.Sprintf("%.1f / %.1f / %.1f / %.1f %%",
			decodeA5(d[29:31]), decodeA5(d[31:33]), decodeA5(d[33:35]), decodeA5(d[35:37]))},
		{Name: "电压 A/B/C(A.7)", Raw: core.FormatHexBytes(d[37:43]), Value: fmt.Sprintf("%.1f / %.1f / %.1f V",
			decodeA7(d[37:39]), decodeA7(d[39:41]), decodeA7(d[41:43]))},
		{Name: "电流 A/B/C/零序(A.25)", Raw: core.FormatHexBytes(d[43:55]), Value: fmt.Sprintf("%.3f / %.3f / %.3f / %.3f A",
			decodeA25(d[43:46]), decodeA25(d[46:49]), decodeA25(d[49:52]), decodeA25(d[52:55]))},
		{Name: "视在功率 总/A/B/C(A.9)", Raw: core.FormatHexBytes(d[55:67]), Value: fmt.Sprintf("%.4f / %.4f / %.4f / %.4f kVA",
			decodeA9(d[55:58]), decodeA9(d[58:61]), decodeA9(d[61:64]), decodeA9(d[64:67]))},
	}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if len(raw) < 16 || raw[0] != 0x68 || raw[5] != 0x68 || raw[1] != raw[3] || raw[2] != raw[4] || raw[len(raw)-1] != 0x16 {
		msg := "Q/GDW 1376.1 异常帧"
		if err != nil {
			msg = err.Error()
		}
		return msg, []core.FieldDetail{
			{Name: "异常帧", Raw: core.FormatHexBytes(raw), Value: msg},
		}, true
	}
	rawL := binary.LittleEndian.Uint16(raw[1:3])
	userLen := int(rawL >> 2)
	if len(raw) != 8+userLen || (rawL&0x03) != 0x02 {
		msg := "Q/GDW 1376.1 长度或协议标识错误"
		if err != nil {
			msg = err.Error()
		}
		return msg, []core.FieldDetail{
			{Name: "双帧头/双L", Raw: core.FormatHexBytes(raw[:6]), Value: fmt.Sprintf("L=%dB 标识=%s", userLen, protocolFlagDesc(byte(rawL&0x03)))},
			{Name: "校验错误", Raw: core.FormatHexBytes(raw), Value: msg},
		}, true
	}
	dirTxt := "下行(主站→终端)"
	if f.Dir {
		dirTxt = "上行(终端→主站)"
	}
	prmTxt := "从动"
	if f.PRM {
		prmTxt = "启动"
	}
	ctrlDetail := fmt.Sprintf("DIR=%d(%s) PRM=%d(%s) ", boolBit(f.Dir), dirTxt, boolBit(f.PRM), prmTxt)
	if f.Dir {
		ctrlDetail += fmt.Sprintf("ACD=%d ", boolBit(f.FCBOrACD))
	} else {
		ctrlDetail += fmt.Sprintf("FCB=%d FCV=%d ", boolBit(f.FCBOrACD), boolBit(f.FCV))
	}
	ctrlDetail += fmt.Sprintf("FC=%d(%s)", f.LinkFC, linkFCName(f.PRM, f.LinkFC))

	grpTxt := "单地址"
	if f.GroupFlag {
		if f.TermID == 0xFFFF {
			grpTxt = "广播地址"
		} else {
			grpTxt = "组地址"
		}
	}
	seqRole := "PSEQ"
	if f.Dir {
		seqRole = "RSEQ"
	}
	seqDetail := fmt.Sprintf("TpV=%d FIR=%d FIN=%d CON=%d %s=%d (%s)",
		boolBit(f.TpV), boolBit(f.FIR), boolBit(f.FIN), boolBit(f.CON), seqRole, f.SEQNum, seqFrameKind(f.FIR, f.FIN))

	payloadForDesc := f.Payload
	var tpField *core.FieldDetail
	if f.TpV && len(payloadForDesc) >= 6 {
		tpRaw := payloadForDesc[len(payloadForDesc)-6:]
		payloadForDesc = payloadForDesc[:len(payloadForDesc)-6]
		tf := core.FieldDetail{
			Name:  "时间标签 Tp",
			Raw:   core.FormatHexBytes(tpRaw),
			Value: fmt.Sprintf("PFC=%d %02X日%02X:%02X:%02X 延时=%dmin", tpRaw[0], tpRaw[4], tpRaw[3], tpRaw[2], tpRaw[1], tpRaw[5]),
		}
		tpField = &tf
	}

	sum := fmt.Sprintf("AFN=0x%02X(%s) 行政区=%s 终端=%d %s=%d", f.AFN, AFNName(f.AFN), f.Region, f.TermID, seqRole, f.SEQNum)
	fields := []core.FieldDetail{
		{Name: "双帧头/双L", Raw: core.FormatHexBytes(raw[:6]), Value: fmt.Sprintf("用户区=%dB 标识=%s", userLen, protocolFlagDesc(f.LFlag))},
		{Name: "控制域 C", Raw: fmt.Sprintf("%02X", f.Ctrl), Value: ctrlDetail},
		{Name: "地址域 A1(行政区)", Raw: core.FormatHexBytes(raw[7:9]), Value: f.Region},
		{Name: "地址域 A2(终端)", Raw: core.FormatHexBytes(raw[9:11]), Value: fmt.Sprintf("%d (0x%04X)", f.TermID, f.TermID)},
		{Name: "地址域 A3(MSA/组)", Raw: fmt.Sprintf("%02X", f.A3), Value: fmt.Sprintf("MSA=%d %s", f.MSA, grpTxt)},
		{Name: "AFN", Raw: fmt.Sprintf("%02X", f.AFN), Value: AFNName(f.AFN)},
		{Name: "SEQ", Raw: fmt.Sprintf("%02X", f.SEQ), Value: seqDetail},
	}
	fields = append(fields, describeDataUnit(f.AFN, f.Dir, payloadForDesc)...)
	if tpField != nil {
		fields = append(fields, *tpField)
	}
	csVal := "通过"
	if !f.CSValid {
		csVal = fmt.Sprintf("失败(期望 0x%02X)", core.Sum8(raw[6:6+userLen]))
	}
	fields = append(fields,
		core.FieldDetail{Name: "CS校验", Raw: fmt.Sprintf("%02X", raw[len(raw)-2]), Value: csVal},
		core.FieldDetail{Name: "结束符", Raw: fmt.Sprintf("%02X", raw[len(raw)-1]), Value: "16H"},
	)
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil
}

func boolBit(b bool) int {
	if b {
		return 1
	}
	return 0
}
