package szy206

import (
	"fmt"
	"math"
	"strings"
	"time"

	"protosim/core"
)

func boolBit(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isSettingAFN(afn byte) bool {
	return afn == AFNSetAddr || afn == AFNSetClock || afn == AFNSetMode
}

// redactRawHex formats raw bytes and masks the 2-byte PW field (before 7B Tp) on setting frames (AFN 0x10..0x12).
func redactRawHex(raw []byte) string {
	s := core.FormatHexBytes(raw)
	f, err := DecodeFrame(raw)
	if err != nil && len(raw) < 12 {
		return s
	}
	if !isSettingAFN(f.AFN) || len(f.Data) < 9 {
		return s
	}
	hdrOff := 3 + 1 + 5 + 1 // 68 L 68 + C + A(5) + AFN
	if f.HasDIV {
		hdrOff++
	}
	pwIdx := hdrOff + len(f.Data) - 9 // dataEnd - Tp(7) - PW(2)
	parts := strings.Split(s, " ")
	if pwIdx >= 0 && pwIdx+1 < len(parts) {
		parts[pwIdx] = "**"
		parts[pwIdx+1] = "**"
	}
	return strings.Join(parts, " ")
}

func linkFCDesc(dir bool, fc byte) string {
	if !dir {
		switch fc & 0x0F {
		case 0:
			return "发送/确认(命令)"
		case 1:
			return "雨量参数"
		case 2:
			return "水位参数"
		case 3:
			return "流量(水量)参数"
		case 13:
			return "报警状态参数"
		case 14:
			return "综合参数"
		case 15:
			return "水压参数"
		default:
			return fmt.Sprintf("类型码%d", fc&0x0F)
		}
	}
	switch fc & 0x0F {
	case 0:
		return "确认(认可)"
	case 1:
		return "自报-雨量"
	case 2:
		return "自报-水位"
	case 3:
		return "自报-流量(水量)"
	case 13:
		return "自报-报警状态"
	case 14:
		return "自报-统计用量"
	case 15:
		return "自报-水压"
	default:
		return fmt.Sprintf("自报类型码%d", fc&0x0F)
	}
}

func workModeName(m byte) string {
	switch m {
	case 0:
		return "00H(兼容工作状态)"
	case 1:
		return "01H(自报工作状态)"
	case 2:
		return "02H(查询/应答工作状态)"
	case 3:
		return "03H(调试/维修状态)"
	default:
		return fmt.Sprintf("0x%02X(未知)", m)
	}
}

func bcdByte(v int) byte { return byte(((v / 10) << 4) | (v % 10)) }

// encodeTp7 encodes SL/T 427-2021 Table 10 7-byte time tag: ss mm hh DD MM YY + delay(min).
func encodeTp7(t time.Time, delayMin byte) []byte {
	return []byte{
		bcdByte(t.Second()), bcdByte(t.Minute()), bcdByte(t.Hour()),
		bcdByte(t.Day()), bcdByte(int(t.Month())), bcdByte(t.Year() % 100),
		delayMin,
	}
}

func decodeTp7(b []byte) string {
	if len(b) < 7 {
		return core.FormatHexBytes(b)
	}
	return fmt.Sprintf("20%02X-%02X-%02X %02X:%02X:%02X 延时=%dmin", b[5], b[4], b[3], b[2], b[1], b[0], b[6])
}

// encodeFlowBCD encodes SL/T 427-2021 Table 35 (5B BCD LE, m3/h, 3 decimals, BYTE5 D7-D6 sign, D1-D0 unit).
func encodeFlowBCD(v float64) []byte {
	neg := v < 0
	scaled := uint64(math.Round(math.Abs(v) * 1000))
	if scaled > 99999999 {
		scaled = 99999999
	}
	out := make([]byte, 5)
	copy(out[0:4], core.EncodeBCDDigits(fmt.Sprintf("%08d", scaled), 4, true))
	signUnit := byte(0x03) // positive, m3/h (D1-D0=11B)
	if neg {
		signUnit = 0xC3 // negative (D7-D6=11B), m3/h (D1-D0=11B)
	}
	out[4] = signUnit
	return out
}

func decodeFlowBCD(b []byte) (float64, string) {
	if len(b) < 5 {
		return 0, "?"
	}
	neg := (b[4] & 0xC0) == 0xC0
	unit := "m³/s"
	if (b[4] & 0x03) == 0x03 {
		unit = "m³/h"
	}
	s := core.DecodeBCDDigits(b[0:4], true)
	var v float64
	for _, ch := range s {
		if ch >= '0' && ch <= '9' {
			v = v*10 + float64(ch-'0')
		}
	}
	v /= 1000
	if neg {
		v = -v
	}
	return v, unit
}

// encodeTotalWaterBCD encodes Table 36 (5B BCD LE, integer m3, unsigned).
func encodeTotalWaterBCD(v float64) []byte {
	if v < 0 {
		v = 0
	}
	scaled := uint64(math.Round(v))
	if scaled > 799999999 {
		scaled = 799999999
	}
	return core.EncodeBCDDigits(fmt.Sprintf("%010d", scaled), 5, true)
}

func decodeTotalWaterBCD(b []byte) float64 {
	s := core.DecodeBCDDigits(b[0:5], true)
	var v float64
	for _, ch := range s {
		if ch >= '0' && ch <= '9' {
			v = v*10 + float64(ch-'0')
		}
	}
	return v
}

// encodeLevelBCD encodes Table 34 (4B BCD LE, 3 decimals m, BYTE4 high nibble 0H=pos / FH=neg).
func encodeLevelBCD(v float64) []byte {
	neg := v < 0
	scaled := uint64(math.Round(math.Abs(v) * 1000))
	if scaled > 9999999 {
		scaled = 9999999
	}
	out := core.EncodeBCDDigits(fmt.Sprintf("%08d", scaled), 4, true)
	if neg {
		out[3] |= 0xF0
	} else {
		out[3] &= 0x0F
	}
	return out
}

func decodeLevelBCD(b []byte) float64 {
	if len(b) < 4 {
		return 0
	}
	cp := append([]byte(nil), b[0:4]...)
	neg := (cp[3] & 0xF0) == 0xF0
	cp[3] &= 0x0F
	s := core.DecodeBCDDigits(cp, true)
	var v float64
	for _, ch := range s {
		if ch >= '0' && ch <= '9' {
			v = v*10 + float64(ch-'0')
		}
	}
	v /= 1000
	if neg {
		v = -v
	}
	return v
}

// encodeVoltageBCD encodes Table 46 (2B BCD LE, 2 decimals V).
func encodeVoltageBCD(v float64) []byte {
	if v < 0 {
		v = 0
	}
	scaled := uint64(math.Round(v * 100))
	if scaled > 9999 {
		scaled = 9999
	}
	return core.EncodeBCDDigits(fmt.Sprintf("%04d", scaled), 2, true)
}

func decodeVoltageBCD(b []byte) float64 {
	s := core.DecodeBCDDigits(b[0:2], true)
	var v float64
	for _, ch := range s {
		if ch >= '0' && ch <= '9' {
			v = v*10 + float64(ch-'0')
		}
	}
	return v / 100
}

func describeData(afn byte, dir bool, data []byte) []core.FieldDetail {
	if len(data) == 0 {
		return []core.FieldDetail{{Name: "数据域", Raw: "", Value: "空"}}
	}
	// Downlink setting frames (0x10..0x12) may carry PW(2B) + Tp(7B).
	if isSettingAFN(afn) && !dir && len(data) >= 9 {
		coreData := data[:len(data)-9]
		tp := data[len(data)-7:]
		fields := []core.FieldDetail{}
		if len(coreData) > 0 {
			val := fmt.Sprintf("%dB", len(coreData))
			if afn == AFNSetMode {
				val = workModeName(coreData[0])
			}
			fields = append(fields, core.FieldDetail{Name: "设置参数", Raw: core.FormatHexBytes(coreData), Value: val})
		}
		fields = append(fields,
			core.FieldDetail{Name: "密码 PW", Raw: "** **", Value: "**** (已脱敏)"},
			core.FieldDetail{Name: "时间标签 Tp", Raw: core.FormatHexBytes(tp), Value: decodeTp7(tp)},
		)
		return fields
	}
	if afn == AFNAutoRep && !dir && len(data) >= 1 {
		// Table 52 / B.101 confirm: 1B work mode + optional 7B/5B Tp
		fields := []core.FieldDetail{{Name: "工作模式确认", Raw: fmt.Sprintf("%02X", data[0]), Value: workModeName(data[0])}}
		if len(data) >= 8 {
			fields = append(fields, core.FieldDetail{Name: "时间标签 Tp", Raw: core.FormatHexBytes(data[1:8]), Value: decodeTp7(data[1:8])})
		} else if len(data) > 1 {
			fields = append(fields, core.FieldDetail{Name: "附加时标", Raw: core.FormatHexBytes(data[1:]), Value: fmt.Sprintf("%dB", len(data)-1)})
		}
		return fields
	}
	if (afn == AFNReadRT || afn == AFNReadHist || afn == AFNAutoRep) && dir && len(data) >= 20 {
		flow, unit := decodeFlowBCD(data[0:5])
		tot := decodeTotalWaterBCD(data[5:10])
		lvl := decodeLevelBCD(data[10:14])
		volt := decodeVoltageBCD(data[14:16])
		fields := []core.FieldDetail{
			{Name: "瞬时流量(表35)", Raw: core.FormatHexBytes(data[0:5]), Value: fmt.Sprintf("%.3f %s", flow, unit)},
			{Name: "累计水量(表36)", Raw: core.FormatHexBytes(data[5:10]), Value: fmt.Sprintf("%.0f m³", tot)},
			{Name: "水位(表34)", Raw: core.FormatHexBytes(data[10:14]), Value: fmt.Sprintf("%.3f m", lvl)},
			{Name: "电源电压(表46)", Raw: core.FormatHexBytes(data[14:16]), Value: fmt.Sprintf("%.2f V", volt)},
			{Name: "报警/终端状态", Raw: core.FormatHexBytes(data[16:20]), Value: fmt.Sprintf("工作模式=%s", workModeName(data[18]&0x03))},
		}
		if len(data) >= 27 {
			fields = append(fields, core.FieldDetail{Name: "时间标签 Tp", Raw: core.FormatHexBytes(data[20:27]), Value: decodeTp7(data[20:27])})
		}
		return fields
	}
	return []core.FieldDetail{{Name: "数据域", Raw: core.FormatHexBytes(data), Value: fmt.Sprintf("%dB", len(data))}}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	redacted := redactRawHex(raw)
	if len(raw) < 12 || raw[0] != 0x68 || raw[2] != 0x68 || raw[len(raw)-1] != 0x16 {
		msg := "SZY 206 短/异常帧"
		if err != nil {
			msg = err.Error()
		}
		return msg, []core.FieldDetail{{Name: "异常帧", Raw: redacted, Value: msg}}, true
	}
	L := int(raw[1])
	if len(raw) != 5+L {
		msg := "SZY 206 长度不匹配"
		if err != nil {
			msg = err.Error()
		}
		return msg, []core.FieldDetail{
			{Name: "帧头", Raw: core.FormatHexBytes(raw[:3]), Value: fmt.Sprintf("L=%dB 实际=%dB", L, len(raw)-5)},
			{Name: "异常帧", Raw: redacted, Value: msg},
		}, true
	}
	dirTxt := "下行(中心站→终端)"
	if f.Dir {
		dirTxt = "上行(终端→中心站)"
	}
	cDesc := fmt.Sprintf("DIR=%d(%s) DIV=%d FCB=%d FC=%d(%s)",
		boolBit(f.Dir), dirTxt, boolBit(f.HasDIV), f.FCB, f.LinkFC, linkFCDesc(f.Dir, f.LinkFC))
	addrNote := ""
	if f.Station == 0xFFFF {
		addrNote = "(广播)"
	} else if f.Station == 0 {
		addrNote = "(无效)"
	}
	sum := fmt.Sprintf("AFN=0x%02X(%s) 行政区=%s 测站=%d%s", f.AFN, AFNName(f.AFN), f.Region, f.Station, addrNote)
	fields := []core.FieldDetail{
		{Name: "帧头", Raw: core.FormatHexBytes(raw[:3]), Value: fmt.Sprintf("L=%dB", L)},
		{Name: "控制域 C", Raw: fmt.Sprintf("%02X", f.Ctrl), Value: cDesc},
	}
	if f.HasDIV {
		fields = append(fields, core.FieldDetail{Name: "拆分计数 DIVS", Raw: fmt.Sprintf("%02X", f.DIVS), Value: fmt.Sprintf("%d", f.DIVS)})
	}
	aOff := 4
	if f.HasDIV {
		aOff = 5
	}
	fields = append(fields,
		core.FieldDetail{Name: "地址域 A1(行政区)", Raw: core.FormatHexBytes(raw[aOff : aOff+3]), Value: f.Region},
		core.FieldDetail{Name: "地址域 A2(测站)", Raw: core.FormatHexBytes(raw[aOff+3 : aOff+5]), Value: fmt.Sprintf("%d (0x%04X)%s", f.Station, f.Station, addrNote)},
		core.FieldDetail{Name: "AFN", Raw: fmt.Sprintf("%02X", f.AFN), Value: AFNName(f.AFN)},
	)
	fields = append(fields, describeData(f.AFN, f.Dir, f.Data)...)
	crcVal := "通过"
	if !f.CRCValid {
		crcVal = fmt.Sprintf("失败(期望 0x%02X)", core.CRC8E5(raw[3:3+L]))
	}
	fields = append(fields,
		core.FieldDetail{Name: "CRC8(0xE5)", Raw: fmt.Sprintf("%02X", raw[len(raw)-2]), Value: crcVal},
		core.FieldDetail{Name: "结束符", Raw: fmt.Sprintf("%02X", raw[len(raw)-1]), Value: "16H"},
	)
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil
}
