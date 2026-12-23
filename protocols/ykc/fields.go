package ykc

import (
	"encoding/binary"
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
			return fmt.Sprintf("远程启动失败: 结果=0x%02X 原因=0x%02X", f.Body[24], f.Body[25])
		}
	case TypeStopReply:
		if len(f.Body) >= 10 && f.Body[8] != 0x01 {
			return fmt.Sprintf("远程停机失败: 结果=0x%02X 原因=0x%02X", f.Body[8], f.Body[9])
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
		return m, []core.FieldDetail{
			{Name: "原始帧", Raw: core.FormatHexBytes(raw), Value: fmt.Sprintf("%d 字节", len(raw))},
			{Name: "错误", Raw: "-", Value: m},
		}, true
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
	if len(f.Body) > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "消息体",
			Raw:   core.FormatHexBytes(f.Body),
			Value: describeBody(f),
		})
	}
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

func describeBody(f Frame) string {
	if f.Encrypt != 0x00 {
		return fmt.Sprintf("加密数据 %d 字节 (%s)", len(f.Body), encryptName(f.Encrypt))
	}
	b := f.Body
	switch f.Type {
	case TypeLoginReq:
		if len(b) >= 30 {
			pile := core.DecodeBCDDigits(b[0:7], false)
			ptype := map[byte]string{0: "直流", 1: "交流"}[b[7]]
			if ptype == "" {
				ptype = fmt.Sprintf("0x%02X", b[7])
			}
			ver := fmt.Sprintf("V%.1f(0x%02X)", float64(b[9])/10.0, b[9])
			fw := strings.TrimRight(string(b[10:18]), "\x00 ")
			sim := core.DecodeBCDDigits(b[19:29], false)
			return fmt.Sprintf("桩=%s 类型=%s 枪数=%d 协议=%s 固件=%s 网络=0x%02X SIM=%s 运营商=0x%02X",
				pile, ptype, b[8], ver, fw, b[18], sim, b[29])
		}
		return fmt.Sprintf("登录体不足 30B (%dB)", len(b))
	case TypeLoginAck:
		if len(b) >= 8 {
			res := map[byte]string{0: "成功", 1: "失败"}[b[7]]
			if res == "" {
				res = fmt.Sprintf("未知(0x%02X)", b[7])
			}
			return fmt.Sprintf("桩=%s 结果=0x%02X(%s)", core.DecodeBCDDigits(b[0:7], false), b[7], res)
		}
	case TypeHeartbeatReq:
		if len(b) >= 9 {
			st := map[byte]string{0: "正常", 1: "故障"}[b[8]]
			if st == "" {
				st = fmt.Sprintf("0x%02X", b[8])
			}
			return fmt.Sprintf("桩=%s 枪=%d 状态=0x%02X(%s)", core.DecodeBCDDigits(b[0:7], false), bcdToUint8(b[7]), b[8], st)
		}
	case TypeHeartbeatAck:
		if len(b) >= 9 {
			return fmt.Sprintf("桩=%s 枪=%d 应答=0x%02X", core.DecodeBCDDigits(b[0:7], false), bcdToUint8(b[7]), b[8])
		}
	case TypeBillingChkReq:
		if len(b) >= 9 {
			return fmt.Sprintf("桩=%s 模型号=%s", core.DecodeBCDDigits(b[0:7], false), core.DecodeBCDDigits(b[7:9], false))
		}
	case TypeBillingChkAck:
		if len(b) >= 10 {
			res := map[byte]string{0: "一致", 1: "不一致"}[b[9]]
			if res == "" {
				res = fmt.Sprintf("未知(0x%02X)", b[9])
			}
			return fmt.Sprintf("桩=%s 模型号=%s 结果=0x%02X(%s)",
				core.DecodeBCDDigits(b[0:7], false), core.DecodeBCDDigits(b[7:9], false), b[9], res)
		}
	case TypeBillingReq:
		if len(b) >= 7 {
			return fmt.Sprintf("桩=%s", core.DecodeBCDDigits(b[0:7], false))
		}
	case TypeBillingAck:
		if len(b) >= 90 {
			pile := core.DecodeBCDDigits(b[0:7], false)
			model := core.DecodeBCDDigits(b[7:9], false)
			sharpE := float64(binary.LittleEndian.Uint32(b[9:13])) / 1e5
			sharpS := float64(binary.LittleEndian.Uint32(b[13:17])) / 1e5
			peakE := float64(binary.LittleEndian.Uint32(b[17:21])) / 1e5
			peakS := float64(binary.LittleEndian.Uint32(b[21:25])) / 1e5
			flatE := float64(binary.LittleEndian.Uint32(b[25:29])) / 1e5
			flatS := float64(binary.LittleEndian.Uint32(b[29:33])) / 1e5
			valE := float64(binary.LittleEndian.Uint32(b[33:37])) / 1e5
			valS := float64(binary.LittleEndian.Uint32(b[37:41])) / 1e5
			return fmt.Sprintf("桩=%s 模型=%s 尖=%.5f+%.5f 峰=%.5f+%.5f 平=%.5f+%.5f 谷=%.5f+%.5f 计损=%d%% 时段=48段",
				pile, model, sharpE, sharpS, peakE, peakS, flatE, flatS, valE, valS, b[41])
		}
		return fmt.Sprintf("计费模型体不足 90B (%dB)", len(b))
	case TypeReadRealtime:
		if len(b) >= 8 {
			return fmt.Sprintf("桩=%s 枪=%d", core.DecodeBCDDigits(b[0:7], false), bcdToUint8(b[7]))
		}
	case TypeRealtimeData:
		if len(b) >= 60 {
			trade := core.DecodeBCDDigits(b[0:16], false)
			pile := core.DecodeBCDDigits(b[16:23], false)
			gun := bcdToUint8(b[23])
			st := b[24]
			ret := b[25]
			plug := b[26]
			volt := float64(binary.LittleEndian.Uint16(b[27:29])) / 10.0
			curr := float64(binary.LittleEndian.Uint16(b[29:31])) / 10.0
			gunTemp := int(b[31]) - 50
			soc := b[40]
			batTemp := int(b[41]) - 50
			chgMin := binary.LittleEndian.Uint16(b[42:44])
			remMin := binary.LittleEndian.Uint16(b[44:46])
			energy := float64(binary.LittleEndian.Uint32(b[46:50])) / 1e4
			lossE := float64(binary.LittleEndian.Uint32(b[50:54])) / 1e4
			amt := float64(binary.LittleEndian.Uint32(b[54:58])) / 1e4
			fault := binary.LittleEndian.Uint16(b[58:60])
			return fmt.Sprintf("流水=%s 桩=%s 枪=%d 状态=%s 归位=%d 插枪=%d V=%.1fV I=%.1fA 枪温=%d℃ SOC=%d%% 电池温=%d℃ 充=%dmin 剩=%dmin 电量=%.4f 计损=%.4f 金额=%.4f 故障=0x%04X",
				trade, pile, gun, gunStatusName(st), ret, plug, volt, curr, gunTemp, soc, batTemp, chgMin, remMin, energy, lossE, amt, fault)
		}
		return fmt.Sprintf("实时监测体不足 60B (%dB)", len(b))
	case TypeStartReply:
		if len(b) >= 26 {
			res := map[byte]string{0: "失败", 1: "成功"}[b[24]]
			return fmt.Sprintf("流水=%s 桩=%s 枪=%d 结果=0x%02X(%s) 原因=0x%02X",
				core.DecodeBCDDigits(b[0:16], false), core.DecodeBCDDigits(b[16:23], false), bcdToUint8(b[23]), b[24], res, b[25])
		}
	case TypeStopReply:
		if len(b) >= 10 {
			res := map[byte]string{0: "失败", 1: "成功"}[b[8]]
			return fmt.Sprintf("桩=%s 枪=%d 结果=0x%02X(%s) 原因=0x%02X",
				core.DecodeBCDDigits(b[0:7], false), bcdToUint8(b[7]), b[8], res, b[9])
		}
	case TypeTradeRecord:
		if len(b) >= 158 {
			trade := core.DecodeBCDDigits(b[0:16], false)
			pile := core.DecodeBCDDigits(b[16:23], false)
			gun := bcdToUint8(b[23])
			st := DecodeCP56Time2a(b[24:31])
			et := DecodeCP56Time2a(b[31:38])
			totE := float64(binary.LittleEndian.Uint32(b[112:116])) / 1e4
			totA := float64(binary.LittleEndian.Uint32(b[120:124])) / 1e4
			vin := strings.TrimRight(string(b[124:141]), "\x00 ")
			tt := DecodeCP56Time2a(b[142:149])
			return fmt.Sprintf("流水=%s 桩=%s 枪=%d %s~%s 总电量=%.4f 金额=%.4f VIN=%s 标识=0x%02X 交易时间=%s 停止=0x%02X 卡=%s",
				trade, pile, gun, st, et, totE, totA, vin, b[141], tt, b[149], core.DecodeBCDDigits(b[150:158], false))
		}
		return fmt.Sprintf("交易记录体不足 158B (%dB)", len(b))
	case TypeTradeAck:
		if len(b) >= 17 {
			res := map[byte]string{0: "上传成功", 1: "非法账单"}[b[16]]
			if res == "" {
				res = fmt.Sprintf("未知(0x%02X)", b[16])
			}
			return fmt.Sprintf("流水=%s 结果=0x%02X(%s)", core.DecodeBCDDigits(b[0:16], false), b[16], res)
		}
	case TypeTimeSyncCmd, TypeTimeSyncAck:
		if len(b) >= 14 {
			return fmt.Sprintf("桩=%s 时间=%s", core.DecodeBCDDigits(b[0:7], false), DecodeCP56Time2a(b[7:14]))
		}
	}
	return fmt.Sprintf("%d 字节", len(b))
}
