package ykc

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

func TypeName(t byte) string {
	switch t {
	case TypeLoginReq:
		return "登录认证请求"
	case TypeLoginAck:
		return "登录认证应答"
	case TypeHeartbeatReq:
		return "心跳包"
	case TypeHeartbeatAck:
		return "心跳应答"
	case TypeBillingChkReq:
		return "计费模型验证"
	case TypeBillingChkAck:
		return "计费模型验证应答"
	case TypeBillingReq:
		return "计费模型请求"
	case TypeBillingAck:
		return "计费模型下发"
	case TypeReadRealtime:
		return "读取实时监测"
	case TypeRealtimeData:
		return "实时监测数据"
	case TypeStartCmd:
		return "远程启动充电"
	case TypeStartReply:
		return "启动充电回复"
	case TypeStopCmd:
		return "远程停机"
	case TypeStopReply:
		return "停机回复"
	case TypeTradeRecord:
		return "交易记录上报"
	case TypeTradeAck:
		return "交易记录确认"
	case TypeTimeSyncCmd:
		return "对时设置"
	case TypeTimeSyncAck:
		return "对时应答"
	default:
		return fmt.Sprintf("帧类型 0x%02X", t)
	}
}

func encryptName(e byte) string {
	switch e {
	case 0x00:
		return "不加密"
	case 0x01:
		return "3DES"
	default:
		return fmt.Sprintf("未知(0x%02X)", e)
	}
}

func gunStatusName(s byte) string {
	switch s {
	case 0:
		return "离线"
	case 1:
		return "故障"
	case 2:
		return "空闲"
	case 3:
		return "充电中"
	default:
		return fmt.Sprintf("未知(0x%02X)", s)
	}
}

func StartFailReasonText(r byte) string {
	switch r {
	case 0x00:
		return "无"
	case 0x01:
		return "设备编号不匹配"
	case 0x02:
		return "枪已在充电"
	case 0x03:
		return "设备故障"
	case 0x04:
		return "设备离线"
	case 0x05:
		return "未插枪"
	default:
		return fmt.Sprintf("未知(0x%02X)", r)
	}
}

func StopFailReasonText(r byte) string {
	switch r {
	case 0x00:
		return "无"
	case 0x01:
		return "设备编号不匹配"
	case 0x02:
		return "枪未处于充电状态"
	case 0x03:
		return "其他"
	default:
		return fmt.Sprintf("未知(0x%02X)", r)
	}
}

// ResultError returns a Chinese+hex error if a response frame reports failure.
func ResultError(f Frame) string {
	if f.Encrypt != 0x00 {
		return fmt.Sprintf("不支持加密标志 0x%02X (%s)", f.Encrypt, encryptName(f.Encrypt))
	}
	switch f.Type {
	case TypeLoginAck:
		if len(f.Body) >= 8 && f.Body[7] != 0x00 {
			return fmt.Sprintf("登录认证失败: 结果=0x%02X", f.Body[7])
		}
	case TypeBillingChkAck:
		if len(f.Body) >= 10 && f.Body[9] != 0x00 {
			if f.Body[9] == 0x01 {
				return "计费模型不一致: 结果=0x01 (需请求 0x09 更新)"
			}
			return fmt.Sprintf("计费模型验证异常: 结果=0x%02X", f.Body[9])
		}
	case TypeTradeAck:
		if len(f.Body) >= 17 && f.Body[16] != 0x00 {
			if f.Body[16] == 0x01 {
				return "交易记录确认失败: 结果=0x01 (非法账单)"
			}
			return fmt.Sprintf("交易记录确认异常: 结果=0x%02X", f.Body[16])
		}
	case TypeStartReply:
		if len(f.Body) >= 26 && f.Body[24] != 0x01 {
			return fmt.Sprintf("远程启动失败: 结果=0x%02X 原因=0x%02X(%s)", f.Body[24], f.Body[25], StartFailReasonText(f.Body[25]))
		}
	case TypeStopReply:
		if len(f.Body) >= 10 && f.Body[8] != 0x01 {
			return fmt.Sprintf("远程停机失败: 结果=0x%02X 原因=0x%02X(%s)", f.Body[8], f.Body[9], StopFailReasonText(f.Body[9]))
		}
	}
	return ""
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if !f.HasHeader || len(raw) < 8 {
		m := "YKC 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		fields := []core.FieldDetail{
			{Name: "原始帧", Raw: core.FormatHexBytes(raw), Value: fmt.Sprintf("%d 字节", len(raw))},
		}
		if len(raw) >= 1 {
			st := "非 0x68 异常起始"
			if raw[0] == 0x68 {
				st = "YKC V1.5/V1.6"
			}
			fields = append(fields, core.FieldDetail{Name: "起始标志", Raw: fmt.Sprintf("%02X", raw[0]), Value: st})
		}
		if len(raw) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "数据长度", Raw: fmt.Sprintf("%02X", raw[1]), Value: fmt.Sprintf("%dB (合法范围 %d..%d)", raw[1], MinPayloadLen, MaxPayloadLen)})
		}
		fields = append(fields, core.FieldDetail{Name: "错误", Raw: "-", Value: m})
		return m, fields, true
	}
	dir := "平台→桩(偶)"
	if f.Type%2 == 1 {
		dir = "桩→平台(奇)"
	}
	sum := fmt.Sprintf("0x%02X %s [%s] Seq=%d", f.Type, TypeName(f.Type), dir, f.Seq)
	crcVal := "通过"
	if !f.CRCValid {
		crcVal = fmt.Sprintf("失败 (期望 %02X %02X)", byte(f.CRCExpected&0xFF), byte(f.CRCExpected>>8))
	}
	fields := []core.FieldDetail{
		{Name: "起始标志", Raw: "68", Value: "YKC V1.5/V1.6"},
		{Name: "数据长度", Raw: fmt.Sprintf("%02X", raw[1]), Value: fmt.Sprintf("%dB (体长 %dB)", raw[1], len(f.Body))},
		{Name: "序列号", Raw: core.FormatHexBytes(raw[2:4]), Value: fmt.Sprintf("%d (LE)", f.Seq)},
		{Name: "加密标志", Raw: fmt.Sprintf("%02X", f.Encrypt), Value: encryptName(f.Encrypt)},
		{Name: "帧类型", Raw: fmt.Sprintf("%02X", f.Type), Value: TypeName(f.Type) + " (" + dir + ")"},
	}
	fields = append(fields, describeBodyFields(f)...)
	fields = append(fields, core.FieldDetail{
		Name:  "CRC16(Modbus LE)",
		Raw:   fmt.Sprintf("%02X %02X", byte(f.CRCGot&0xFF), byte(f.CRCGot>>8)),
		Value: crcVal,
	})
	if err != nil {
		sum += " (" + err.Error() + ")"
		if f.CRCValid {
			fields = append(fields, core.FieldDetail{Name: "解析错误", Raw: "-", Value: err.Error()})
		}
	}
	return sum, fields, err != nil
}

func hexRaw(b []byte) string {
	return core.FormatHexBytes(b)
}

func physCardText(b []byte) string {
	return strings.ToUpper(hex.EncodeToString(b))
}

func describeBodyFields(f Frame) []core.FieldDetail {
	b := f.Body
	if f.Encrypt != 0x00 {
		return []core.FieldDetail{
			{Name: "加密消息体", Raw: hexRaw(b), Value: fmt.Sprintf("加密数据 %d 字节 (%s)", len(b), encryptName(f.Encrypt))},
		}
	}
	switch f.Type {
	case TypeLoginReq:
		if len(b) < 30 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("登录体不足 30B (%dB)", len(b))}}
		}
		ptype := map[byte]string{0: "直流桩", 1: "交流桩"}[b[7]]
		if ptype == "" {
			ptype = fmt.Sprintf("未知(0x%02X)", b[7])
		}
		ver := fmt.Sprintf("V%.1f", float64(b[9])/10.0)
		if b[9] == ProtoVerV15 {
			ver = "V1.5"
		} else if b[9] == ProtoVerV16 {
			ver = "V1.6"
		}
		netType := map[byte]string{0: "SIM", 1: "LAN", 2: "WAN", 3: "其他"}[b[18]]
		if netType == "" {
			netType = fmt.Sprintf("0x%02X", b[18])
		}
		carrier := map[byte]string{0: "移动", 2: "电信", 3: "联通", 4: "其他"}[b[29]]
		if carrier == "" {
			carrier = fmt.Sprintf("0x%02X", b[29])
		}
		return []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
			{Name: "桩类型", Raw: hexRaw(b[7:8]), Value: ptype},
			{Name: "充电枪数量", Raw: hexRaw(b[8:9]), Value: fmt.Sprintf("%d", b[8])},
			{Name: "通信协议版本", Raw: hexRaw(b[9:10]), Value: ver},
			{Name: "程序版本", Raw: hexRaw(b[10:18]), Value: strings.TrimRight(string(b[10:18]), "\x00 ")},
			{Name: "网络链接类型", Raw: hexRaw(b[18:19]), Value: netType},
			{Name: "SIM 卡号", Raw: hexRaw(b[19:29]), Value: core.DecodeBCDDigits(b[19:29], false)},
			{Name: "运营商", Raw: hexRaw(b[29:30]), Value: carrier},
		}
	case TypeLoginAck:
		if len(b) < 8 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("登录应答不足 8B (%dB)", len(b))}}
		}
		res := map[byte]string{0: "登录成功", 1: "登录失败"}[b[7]]
		if res == "" {
			res = fmt.Sprintf("未知(0x%02X)", b[7])
		}
		return []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
			{Name: "登录结果", Raw: hexRaw(b[7:8]), Value: fmt.Sprintf("0x%02X (%s)", b[7], res)},
		}
	case TypeHeartbeatReq:
		if len(b) < 9 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("心跳体不足 9B (%dB)", len(b))}}
		}
		st := map[byte]string{0: "正常", 1: "故障"}[b[8]]
		if st == "" {
			st = fmt.Sprintf("0x%02X", b[8])
		}
		return []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
			{Name: "枪号", Raw: hexRaw(b[7:8]), Value: fmt.Sprintf("%d (BCD)", bcdToUint8(b[7]))},
			{Name: "枪状态", Raw: hexRaw(b[8:9]), Value: fmt.Sprintf("0x%02X (%s)", b[8], st)},
		}
	case TypeHeartbeatAck:
		if len(b) < 9 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("心跳应答不足 9B (%dB)", len(b))}}
		}
		return []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
			{Name: "枪号", Raw: hexRaw(b[7:8]), Value: fmt.Sprintf("%d (BCD)", bcdToUint8(b[7]))},
			{Name: "心跳应答", Raw: hexRaw(b[8:9]), Value: fmt.Sprintf("0x%02X", b[8])},
		}
	case TypeBillingChkReq:
		if len(b) < 9 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("计费验证体不足 9B (%dB)", len(b))}}
		}
		return []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
			{Name: "计费模型编号", Raw: hexRaw(b[7:9]), Value: core.DecodeBCDDigits(b[7:9], false)},
		}
	case TypeBillingChkAck:
		if len(b) < 10 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("计费验证应答不足 10B (%dB)", len(b))}}
		}
		res := map[byte]string{0: "一致", 1: "不一致"}[b[9]]
		if res == "" {
			res = fmt.Sprintf("未知(0x%02X)", b[9])
		}
		return []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
			{Name: "计费模型编号", Raw: hexRaw(b[7:9]), Value: core.DecodeBCDDigits(b[7:9], false)},
			{Name: "验证结果", Raw: hexRaw(b[9:10]), Value: fmt.Sprintf("0x%02X (%s)", b[9], res)},
		}
	case TypeBillingReq:
		if len(b) < 7 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("计费请求体不足 7B (%dB)", len(b))}}
		}
		return []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
		}
	case TypeBillingAck:
		if len(b) < 90 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("计费模型体不足 90B (%dB)", len(b))}}
		}
		tierNames := [4]string{"尖", "峰", "平", "谷"}
		out := []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
			{Name: "计费模型编号", Raw: hexRaw(b[7:9]), Value: core.DecodeBCDDigits(b[7:9], false)},
		}
		for i, name := range tierNames {
			off := 9 + i*8
			eFee := float64(binary.LittleEndian.Uint32(b[off:off+4])) / 1e5
			sFee := float64(binary.LittleEndian.Uint32(b[off+4:off+8])) / 1e5
			out = append(out, core.FieldDetail{
				Name:  name + "费率 (电费+服务费)",
				Raw:   hexRaw(b[off : off+8]),
				Value: fmt.Sprintf("%.5f + %.5f 元/kWh", eFee, sFee),
			})
		}
		var segs []string
		for i := 0; i < 48; i++ {
			segs = append(segs, fmt.Sprintf("%d", b[42+i]))
		}
		out = append(out,
			core.FieldDetail{Name: "计损比例", Raw: hexRaw(b[41:42]), Value: fmt.Sprintf("%d%%", b[41])},
			core.FieldDetail{Name: "48段半小时费率号", Raw: hexRaw(b[42:90]), Value: strings.Join(segs, ",") + " (0尖 1峰 2平 3谷)"},
		)
		return out
	case TypeReadRealtime:
		if len(b) < 8 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("读取实时监测不足 8B (%dB)", len(b))}}
		}
		return []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
			{Name: "枪号", Raw: hexRaw(b[7:8]), Value: fmt.Sprintf("%d (BCD)", bcdToUint8(b[7]))},
		}
	case TypeRealtimeData:
		if len(b) < 60 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("实时监测体不足 60B (%dB)", len(b))}}
		}
		return []core.FieldDetail{
			{Name: "交易流水号", Raw: hexRaw(b[0:16]), Value: core.DecodeBCDDigits(b[0:16], false)},
			{Name: "桩编码", Raw: hexRaw(b[16:23]), Value: core.DecodeBCDDigits(b[16:23], false)},
			{Name: "枪号", Raw: hexRaw(b[23:24]), Value: fmt.Sprintf("%d (BCD)", bcdToUint8(b[23]))},
			{Name: "枪状态", Raw: hexRaw(b[24:25]), Value: fmt.Sprintf("0x%02X (%s)", b[24], gunStatusName(b[24]))},
			{Name: "枪是否归位", Raw: hexRaw(b[25:26]), Value: map[byte]string{0: "否", 1: "是", 2: "未知"}[b[25]]},
			{Name: "是否插枪", Raw: hexRaw(b[26:27]), Value: map[byte]string{0: "否", 1: "是"}[b[26]]},
			{Name: "输出电压", Raw: hexRaw(b[27:29]), Value: fmt.Sprintf("%.1f V", float64(binary.LittleEndian.Uint16(b[27:29]))/10.0)},
			{Name: "输出电流", Raw: hexRaw(b[29:31]), Value: fmt.Sprintf("%.1f A", float64(binary.LittleEndian.Uint16(b[29:31]))/10.0)},
			{Name: "枪线温度", Raw: hexRaw(b[31:32]), Value: fmt.Sprintf("%d ℃", int(b[31])-50)},
			{Name: "枪线编码", Raw: hexRaw(b[32:40]), Value: physCardText(b[32:40])},
			{Name: "SOC", Raw: hexRaw(b[40:41]), Value: fmt.Sprintf("%d%%", b[40])},
			{Name: "电池组最高温度", Raw: hexRaw(b[41:42]), Value: fmt.Sprintf("%d ℃", int(b[41])-50)},
			{Name: "累计充电时间", Raw: hexRaw(b[42:44]), Value: fmt.Sprintf("%d min", binary.LittleEndian.Uint16(b[42:44]))},
			{Name: "剩余时间", Raw: hexRaw(b[44:46]), Value: fmt.Sprintf("%d min", binary.LittleEndian.Uint16(b[44:46]))},
			{Name: "充电度数", Raw: hexRaw(b[46:50]), Value: fmt.Sprintf("%.4f kWh", float64(binary.LittleEndian.Uint32(b[46:50]))/1e4)},
			{Name: "计损充电度数", Raw: hexRaw(b[50:54]), Value: fmt.Sprintf("%.4f kWh", float64(binary.LittleEndian.Uint32(b[50:54]))/1e4)},
			{Name: "已充金额", Raw: hexRaw(b[54:58]), Value: fmt.Sprintf("%.4f 元", float64(binary.LittleEndian.Uint32(b[54:58]))/1e4)},
			{Name: "硬件故障", Raw: hexRaw(b[58:60]), Value: fmt.Sprintf("0x%04X", binary.LittleEndian.Uint16(b[58:60]))},
		}
	case TypeStartCmd:
		if len(b) < 44 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("远程启动指令不足 44B (%dB)", len(b))}}
		}
		return []core.FieldDetail{
			{Name: "交易流水号", Raw: hexRaw(b[0:16]), Value: core.DecodeBCDDigits(b[0:16], false)},
			{Name: "桩编码", Raw: hexRaw(b[16:23]), Value: core.DecodeBCDDigits(b[16:23], false)},
			{Name: "枪号", Raw: hexRaw(b[23:24]), Value: fmt.Sprintf("%d (BCD)", bcdToUint8(b[23]))},
			{Name: "逻辑卡号", Raw: hexRaw(b[24:32]), Value: core.DecodeBCDDigits(b[24:32], false)},
			{Name: "物理卡号", Raw: hexRaw(b[32:40]), Value: physCardText(b[32:40])},
			{Name: "账户余额", Raw: hexRaw(b[40:44]), Value: fmt.Sprintf("%.2f 元", float64(binary.LittleEndian.Uint32(b[40:44]))/100.0)},
		}
	case TypeStartReply:
		if len(b) < 26 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("启动回复不足 26B (%dB)", len(b))}}
		}
		res := map[byte]string{0: "失败", 1: "成功"}[b[24]]
		return []core.FieldDetail{
			{Name: "交易流水号", Raw: hexRaw(b[0:16]), Value: core.DecodeBCDDigits(b[0:16], false)},
			{Name: "桩编码", Raw: hexRaw(b[16:23]), Value: core.DecodeBCDDigits(b[16:23], false)},
			{Name: "枪号", Raw: hexRaw(b[23:24]), Value: fmt.Sprintf("%d (BCD)", bcdToUint8(b[23]))},
			{Name: "启动结果", Raw: hexRaw(b[24:25]), Value: fmt.Sprintf("0x%02X (%s)", b[24], res)},
			{Name: "失败原因", Raw: hexRaw(b[25:26]), Value: fmt.Sprintf("0x%02X (%s)", b[25], StartFailReasonText(b[25]))},
		}
	case TypeStopCmd:
		if len(b) < 8 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("远程停机指令不足 8B (%dB)", len(b))}}
		}
		return []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
			{Name: "枪号", Raw: hexRaw(b[7:8]), Value: fmt.Sprintf("%d (BCD)", bcdToUint8(b[7]))},
		}
	case TypeStopReply:
		if len(b) < 10 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("停机回复不足 10B (%dB)", len(b))}}
		}
		res := map[byte]string{0: "失败", 1: "成功"}[b[8]]
		return []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
			{Name: "枪号", Raw: hexRaw(b[7:8]), Value: fmt.Sprintf("%d (BCD)", bcdToUint8(b[7]))},
			{Name: "停止结果", Raw: hexRaw(b[8:9]), Value: fmt.Sprintf("0x%02X (%s)", b[8], res)},
			{Name: "失败原因", Raw: hexRaw(b[9:10]), Value: fmt.Sprintf("0x%02X (%s)", b[9], StopFailReasonText(b[9]))},
		}
	case TypeTradeRecord:
		if len(b) < 158 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("交易记录体不足 158B (%dB)", len(b))}}
		}
		out := []core.FieldDetail{
			{Name: "交易流水号", Raw: hexRaw(b[0:16]), Value: core.DecodeBCDDigits(b[0:16], false)},
			{Name: "桩编码", Raw: hexRaw(b[16:23]), Value: core.DecodeBCDDigits(b[16:23], false)},
			{Name: "枪号", Raw: hexRaw(b[23:24]), Value: fmt.Sprintf("%d (BCD)", bcdToUint8(b[23]))},
			{Name: "开始时间 (CP56Time2a)", Raw: hexRaw(b[24:31]), Value: DecodeCP56Time2aDetail(b[24:31])},
			{Name: "结束时间 (CP56Time2a)", Raw: hexRaw(b[31:38]), Value: DecodeCP56Time2aDetail(b[31:38])},
		}
		tierNames := [4]string{"尖", "峰", "平", "谷"}
		for i, name := range tierNames {
			off := 38 + i*16
			price := float64(binary.LittleEndian.Uint32(b[off:off+4])) / 1e5
			energy := float64(binary.LittleEndian.Uint32(b[off+4:off+8])) / 1e4
			lossE := float64(binary.LittleEndian.Uint32(b[off+8:off+12])) / 1e4
			amt := float64(binary.LittleEndian.Uint32(b[off+12:off+16])) / 1e4
			out = append(out, core.FieldDetail{
				Name:  name + "时段明细",
				Raw:   hexRaw(b[off : off+16]),
				Value: fmt.Sprintf("单价=%.5f 电量=%.4f 计损=%.4f 金额=%.4f", price, energy, lossE, amt),
			})
		}
		readU40 := func(p []byte) uint64 {
			return uint64(p[0]) | uint64(p[1])<<8 | uint64(p[2])<<16 | uint64(p[3])<<24 | uint64(p[4])<<32
		}
		out = append(out,
			core.FieldDetail{Name: "电表总起值", Raw: hexRaw(b[102:107]), Value: fmt.Sprintf("%.4f kWh", float64(readU40(b[102:107]))/1e4)},
			core.FieldDetail{Name: "电表总止值", Raw: hexRaw(b[107:112]), Value: fmt.Sprintf("%.4f kWh", float64(readU40(b[107:112]))/1e4)},
			core.FieldDetail{Name: "总电量", Raw: hexRaw(b[112:116]), Value: fmt.Sprintf("%.4f kWh", float64(binary.LittleEndian.Uint32(b[112:116]))/1e4)},
			core.FieldDetail{Name: "计损总电量", Raw: hexRaw(b[116:120]), Value: fmt.Sprintf("%.4f kWh", float64(binary.LittleEndian.Uint32(b[116:120]))/1e4)},
			core.FieldDetail{Name: "消费金额", Raw: hexRaw(b[120:124]), Value: fmt.Sprintf("%.4f 元", float64(binary.LittleEndian.Uint32(b[120:124]))/1e4)},
			core.FieldDetail{Name: "电动汽车唯一标识 (VIN)", Raw: hexRaw(b[124:141]), Value: strings.TrimRight(string(b[124:141]), "\x00 ")},
			core.FieldDetail{Name: "交易标识", Raw: hexRaw(b[141:142]), Value: fmt.Sprintf("0x%02X", b[141])},
			core.FieldDetail{Name: "交易日期时间 (CP56Time2a)", Raw: hexRaw(b[142:149]), Value: DecodeCP56Time2aDetail(b[142:149])},
			core.FieldDetail{Name: "停止原因", Raw: hexRaw(b[149:150]), Value: fmt.Sprintf("0x%02X", b[149])},
			core.FieldDetail{Name: "物理卡号 (BIN/HEX)", Raw: hexRaw(b[150:158]), Value: physCardText(b[150:158])},
		)
		return out
	case TypeTradeAck:
		if len(b) < 17 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("交易确认不足 17B (%dB)", len(b))}}
		}
		res := map[byte]string{0: "上传成功", 1: "非法账单"}[b[16]]
		if res == "" {
			res = fmt.Sprintf("未知(0x%02X)", b[16])
		}
		return []core.FieldDetail{
			{Name: "交易流水号", Raw: hexRaw(b[0:16]), Value: core.DecodeBCDDigits(b[0:16], false)},
			{Name: "确认结果", Raw: hexRaw(b[16:17]), Value: fmt.Sprintf("0x%02X (%s)", b[16], res)},
		}
	case TypeTimeSyncCmd, TypeTimeSyncAck:
		if len(b) < 14 {
			return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("对时帧不足 14B (%dB)", len(b))}}
		}
		return []core.FieldDetail{
			{Name: "桩编码", Raw: hexRaw(b[0:7]), Value: core.DecodeBCDDigits(b[0:7], false)},
			{Name: "当前时间 (CP56Time2a)", Raw: hexRaw(b[7:14]), Value: DecodeCP56Time2aDetail(b[7:14])},
		}
	default:
		if len(b) == 0 {
			return nil
		}
		return []core.FieldDetail{{Name: "消息体", Raw: hexRaw(b), Value: fmt.Sprintf("%d 字节", len(b))}}
	}
}
