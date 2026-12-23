package gbt32960

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

func CmdName(c byte) string {
	switch c {
	case CmdVehicleLogin:
		return "车辆登入"
	case CmdRealtimeData:
		return "实时信息上报"
	case CmdReissueData:
		return "补发信息上报"
	case CmdVehicleLogout:
		return "车辆登出"
	case CmdPlatLogin:
		return "平台登入"
	case CmdPlatLogout:
		return "平台登出"
	case CmdHeartbeat:
		return "心跳"
	case CmdTimeSync:
		return "终端校时"
	default:
		return fmt.Sprintf("命令 0x%02X", c)
	}
}

func AckName(a byte) string {
	switch a {
	case AckOK:
		return "成功"
	case AckErr:
		return "错误"
	case AckDup:
		return "VIN重复"
	case AckCmd:
		return "命令"
	default:
		return fmt.Sprintf("未知(0x%02X)", a)
	}
}

func EncryptName(e byte) string {
	switch e {
	case 0x01:
		return "不加密"
	case 0x02:
		return "RSA"
	case 0x03:
		return "AES128"
	default:
		return fmt.Sprintf("未知(0x%02X)", e)
	}
}

func DescribePacket(raw []byte) (string, []core.FieldDetail, bool) {
	p, err := DecodePacket(raw)
	if !p.HasHeader || len(raw) < 25 {
		m := "GB/T 32960 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		return m, []core.FieldDetail{
			{Name: "原始帧", Raw: core.FormatHexBytes(raw), Value: fmt.Sprintf("%d 字节", len(raw))},
			{Name: "错误", Raw: "-", Value: m},
		}, true
	}
	sum := fmt.Sprintf("0x%02X %s Ack=0x%02X(%s) VIN=%s", p.Cmd, CmdName(p.Cmd), p.Ack, AckName(p.Ack), p.VIN)
	bccVal := "通过"
	if !p.BCCValid {
		bccVal = fmt.Sprintf("失败 (期望 0x%02X)", p.BCCExpected)
	}
	fields := []core.FieldDetail{
		{Name: "起始符", Raw: "23 23", Value: "##"},
		{Name: "命令标识", Raw: fmt.Sprintf("%02X", p.Cmd), Value: CmdName(p.Cmd)},
		{Name: "应答标志", Raw: fmt.Sprintf("%02X", p.Ack), Value: AckName(p.Ack)},
		{Name: "VIN", Raw: p.VIN, Value: p.VIN},
		{Name: "加密方式", Raw: fmt.Sprintf("%02X", p.Encrypt), Value: EncryptName(p.Encrypt)},
		{Name: "数据长度", Raw: fmt.Sprintf("%d", p.DeclaredLen), Value: fmt.Sprintf("%d 字节", p.DeclaredLen)},
	}
	if len(p.Data) > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "数据单元",
			Raw:   core.FormatHexBytes(p.Data),
			Value: describeData(p.Cmd, p.Ack, p.Encrypt, p.Data),
		})
	}
	fields = append(fields, core.FieldDetail{Name: "BCC校验", Raw: fmt.Sprintf("%02X", p.BCCByte), Value: bccVal})
	if err != nil {
		sum += " (" + err.Error() + ")"
		if p.BCCValid {
			fields = append(fields, core.FieldDetail{Name: "解析错误", Raw: "-", Value: err.Error()})
		}
	}
	return sum, fields, err != nil
}

func formatTimeBytes(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	return fmt.Sprintf("20%02d-%02d-%02d %02d:%02d:%02d", b[0], b[1], b[2], b[3], b[4], b[5])
}

func describeData(cmd, ack, enc byte, data []byte) string {
	if enc != EncNone {
		return fmt.Sprintf("加密数据 %d 字节 (%s)", len(data), EncryptName(enc))
	}
	if ack != AckCmd && len(data) == 6 {
		return "时间=" + formatTimeBytes(data)
	}
	switch cmd {
	case CmdVehicleLogin:
		if len(data) >= 30 {
			seq := binary.BigEndian.Uint16(data[6:8])
			iccid := strings.TrimRight(string(data[8:28]), "\x00 ")
			return fmt.Sprintf("时间=%s 流水=%d ICCID=%s 储能数=%d 编码长=%d",
				formatTimeBytes(data[0:6]), seq, iccid, data[28], data[29])
		}
		return fmt.Sprintf("车辆登入数据异常(%dB，规范至少30B)", len(data))
	case CmdRealtimeData, CmdReissueData:
		rt, err := ParseRealtimeData(data)
		if err != nil {
			return fmt.Sprintf("上报体异常: %s (%dB)", err.Error(), len(data))
		}
		parts := []string{"时间=" + rt.TimeStr}
		if rt.HasVehicle {
			parts = append(parts, fmt.Sprintf("整车(车速=%.1fkm/h 里程=%.1fkm 电压=%.1fV 电流=%.1fA SOC=%d%%)",
				rt.Speed, rt.Odo, rt.Voltage, rt.Current, rt.SOC))
		}
		if rt.HasPos {
			validStr := "有效"
			if !rt.PosValid {
				validStr = "无效"
			}
			parts = append(parts, fmt.Sprintf("位置(%s 经度=%.6f 纬度=%.6f)", validStr, rt.Lon, rt.Lat))
		}
		if len(rt.Blocks) > 0 {
			parts = append(parts, "块=["+strings.Join(rt.Blocks, ",")+"]")
		}
		return strings.Join(parts, " ")
	case CmdVehicleLogout:
		if len(data) >= 8 {
			return fmt.Sprintf("时间=%s 登出流水=%d", formatTimeBytes(data[0:6]), binary.BigEndian.Uint16(data[6:8]))
		}
		return fmt.Sprintf("车辆登出数据异常(%dB，规范8B)", len(data))
	case CmdPlatLogin:
		if len(data) >= 41 {
			user := strings.TrimRight(string(data[8:20]), "\x00 ")
			return fmt.Sprintf("时间=%s 流水=%d 用户=%s 加密规则=0x%02X(%s)",
				formatTimeBytes(data[0:6]), binary.BigEndian.Uint16(data[6:8]), user, data[40], EncryptName(data[40]))
		}
		return fmt.Sprintf("平台登入数据异常(%dB，规范41B)", len(data))
	case CmdPlatLogout:
		if len(data) >= 8 {
			return fmt.Sprintf("时间=%s 登出流水=%d", formatTimeBytes(data[0:6]), binary.BigEndian.Uint16(data[6:8]))
		}
		return fmt.Sprintf("平台登出数据异常(%dB，规范8B)", len(data))
	case CmdTimeSync:
		if len(data) >= 6 {
			return "校时时间=" + formatTimeBytes(data[0:6])
		}
	}
	return fmt.Sprintf("%d 字节", len(data))
}
