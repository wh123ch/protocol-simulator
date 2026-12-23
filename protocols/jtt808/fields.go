package jtt808

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

func MsgName(id uint16) string {
	switch id {
	case MsgTermGeneralResp:
		return "终端通用应答"
	case MsgTermHeartbeat:
		return "终端心跳"
	case MsgTermUnregister:
		return "终端注销"
	case MsgTermRegister:
		return "终端注册"
	case MsgTermAuth:
		return "终端鉴权"
	case MsgQueryParamsResp:
		return "查询终端参数应答"
	case MsgLocationReport:
		return "位置信息汇报"
	case MsgQueryLocResp:
		return "位置信息查询应答"
	case MsgPlatGeneralResp:
		return "平台通用应答"
	case MsgPlatRegisterResp:
		return "终端注册应答"
	case MsgSetParams:
		return "设置终端参数"
	case MsgQueryParams:
		return "查询终端参数"
	case MsgQueryLocation:
		return "位置信息查询"
	case MsgTempTrackCtrl:
		return "临时位置跟踪控制"
	default:
		return fmt.Sprintf("消息 0x%04X", id)
	}
}

func ResultName(msgID uint16, r byte) string {
	switch r {
	case 0x00:
		return "成功/确认"
	case 0x01:
		return "失败"
	case 0x02:
		return "消息有误"
	case 0x03:
		return "不支持"
	case 0x04:
		if msgID == MsgPlatGeneralResp {
			return "报警处理确认"
		}
		return fmt.Sprintf("未知(0x%02X)", r)
	default:
		return fmt.Sprintf("未知(0x%02X)", r)
	}
}

func RegisterResultName(r byte) string {
	switch r {
	case 0x00:
		return "成功"
	case 0x01:
		return "车辆已被注册"
	case 0x02:
		return "数据库中无该车辆"
	case 0x03:
		return "终端已被注册"
	case 0x04:
		return "数据库中无该终端"
	default:
		return fmt.Sprintf("未知(0x%02X)", r)
	}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if !f.HasHeader || len(raw) < 15 {
		msg := "JT/T 808 短/异常帧"
		if err != nil {
			msg = err.Error()
		}
		return msg, []core.FieldDetail{
			{Name: "原始帧", Raw: core.FormatHexBytes(raw), Value: fmt.Sprintf("%d 字节", len(raw))},
			{Name: "错误", Raw: "-", Value: msg},
		}, true
	}
	ver := "2013"
	if f.Is2019 {
		ver = fmt.Sprintf("2019(v%d)", f.Version)
	}
	sum := fmt.Sprintf("0x%04X %s [%s] 手机号=%s 流水=%d", f.MsgID, MsgName(f.MsgID), ver, f.Phone, f.Serial)
	propsDesc := fmt.Sprintf("体长=%dB", f.BodyLenProp)
	if f.Is2019 {
		propsDesc += ", 2019版"
	}
	if f.IsSubPkg {
		propsDesc += ", 分包"
	}
	if f.Encrypt != 0 {
		propsDesc += fmt.Sprintf(", 加密=0x%X", f.Encrypt)
	}
	fields := []core.FieldDetail{
		{Name: "标识位", Raw: "7E", Value: "帧头/帧尾"},
		{Name: "消息ID", Raw: fmt.Sprintf("%04X", f.MsgID), Value: MsgName(f.MsgID)},
		{Name: "消息体属性", Raw: fmt.Sprintf("%04X", f.BodyProps), Value: propsDesc},
	}
	if f.Is2019 {
		fields = append(fields, core.FieldDetail{Name: "协议版本", Raw: fmt.Sprintf("%02X", f.Version), Value: ver})
	}
	fields = append(fields,
		core.FieldDetail{Name: "终端手机号", Raw: f.Phone, Value: f.Phone},
		core.FieldDetail{Name: "消息流水号", Raw: fmt.Sprintf("%04X", f.Serial), Value: fmt.Sprintf("%d", f.Serial)},
	)
	if f.IsSubPkg {
		fields = append(fields, core.FieldDetail{
			Name:  "消息包封装项",
			Raw:   fmt.Sprintf("%04X %04X", f.PkgTotal, f.PkgSeq),
			Value: fmt.Sprintf("总包数=%d 包序号=%d", f.PkgTotal, f.PkgSeq),
		})
	}
	if len(f.Body) > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "消息体",
			Raw:   core.FormatHexBytes(f.Body),
			Value: describeBody(f.MsgID, f.Body, f.Is2019),
		})
	}
	bccVal := "通过"
	if !f.BCCValid {
		bccVal = fmt.Sprintf("失败 (期望 0x%02X)", f.BCCExpected)
	}
	fields = append(fields, core.FieldDetail{Name: "BCC校验", Raw: fmt.Sprintf("%02X", f.BCCByte), Value: bccVal})
	if err != nil {
		sum += " (" + err.Error() + ")"
		if f.BCCValid {
			fields = append(fields, core.FieldDetail{Name: "解析错误", Raw: "-", Value: err.Error()})
		}
	}
	return sum, fields, err != nil
}

func describeBody(msgID uint16, body []byte, is2019 bool) string {
	switch msgID {
	case MsgPlatGeneralResp, MsgTermGeneralResp:
		if len(body) >= 5 {
			r := body[4]
			return fmt.Sprintf("应答流水=%d 应答ID=0x%04X 结果=0x%02X(%s)",
				binary.BigEndian.Uint16(body[0:2]), binary.BigEndian.Uint16(body[2:4]), r, ResultName(msgID, r))
		}
	case MsgPlatRegisterResp:
		if len(body) >= 3 {
			r := body[2]
			tok := ""
			if len(body) > 3 {
				tok = string(body[3:])
			}
			return fmt.Sprintf("应答流水=%d 结果=0x%02X(%s) 鉴权码=%s",
				binary.BigEndian.Uint16(body[0:2]), r, RegisterResultName(r), tok)
		}
	case MsgTermRegister:
		reg, err := ParseRegisterBody(body, is2019)
		if err != nil {
			return fmt.Sprintf("注册体异常: %s (%dB)", err.Error(), len(body))
		}
		return fmt.Sprintf("省=%d 市=%d 制造商=%s 型号=%s 终端ID=%s 颜色=%d 车牌=%s",
			reg.ProvinceID, reg.CityID, reg.Manufacturer, reg.Model, reg.TermID, reg.PlateColor, reg.Plate)
	case MsgTermAuth:
		tok, imei, swVer, err := ParseAuthBody(body, is2019)
		if err != nil {
			return fmt.Sprintf("鉴权体异常: %s (%dB)", err.Error(), len(body))
		}
		if is2019 {
			return fmt.Sprintf("鉴权码=%s IMEI=%s 软件版本=%s", tok, imei, swVer)
		}
		return fmt.Sprintf("鉴权码=%s", tok)
	case MsgLocationReport:
		loc, err := ParseLocationBody(body)
		if err != nil {
			return fmt.Sprintf("位置体异常: %s (%dB)", err.Error(), len(body))
		}
		return formatLocationSummary(loc)
	case MsgQueryLocResp:
		if len(body) >= 30 {
			loc, err := ParseLocationBody(body[2:])
			if err == nil {
				return fmt.Sprintf("应答流水=%d %s", binary.BigEndian.Uint16(body[0:2]), formatLocationSummary(loc))
			}
		}
	case MsgSetParams:
		if len(body) >= 1 {
			return fmt.Sprintf("参数总数=%d %s", body[0], describeParamList(body[1:], int(body[0])))
		}
	case MsgQueryParamsResp:
		if len(body) >= 3 {
			return fmt.Sprintf("应答流水=%d 参数总数=%d %s",
				binary.BigEndian.Uint16(body[0:2]), body[2], describeParamList(body[3:], int(body[2])))
		}
	case MsgTempTrackCtrl:
		if len(body) >= 6 {
			return fmt.Sprintf("间隔=%ds 有效期=%ds", binary.BigEndian.Uint16(body[0:2]), binary.BigEndian.Uint32(body[2:6]))
		}
		if len(body) >= 2 && binary.BigEndian.Uint16(body[0:2]) == 0 {
			return "间隔=0s (停止跟踪)"
		}
	}
	return fmt.Sprintf("%d 字节", len(body))
}

func formatLocationSummary(loc LocationInfo) string {
	return fmt.Sprintf("报警=0x%08X 状态=0x%08X(%s) 纬度=%.6f 经度=%.6f 高程=%dm 速度=%.1fkm/h 方向=%d° 时间=%s",
		loc.Alarm, loc.Status, describeStatusBits(loc.Status), loc.Lat, loc.Lon, loc.Alt, loc.Speed, loc.Direction, loc.TimeStr)
}

func describeStatusBits(status uint32) string {
	var parts []string
	if status&(1<<0) != 0 {
		parts = append(parts, "ACC开")
	} else {
		parts = append(parts, "ACC关")
	}
	if status&(1<<1) != 0 {
		parts = append(parts, "已定位")
	} else {
		parts = append(parts, "未定位")
	}
	if status&(1<<2) != 0 {
		parts = append(parts, "南纬")
	} else {
		parts = append(parts, "北纬")
	}
	if status&(1<<3) != 0 {
		parts = append(parts, "西经")
	} else {
		parts = append(parts, "东经")
	}
	return strings.Join(parts, ",")
}

func describeParamList(data []byte, count int) string {
	off := 0
	var items []string
	for i := 0; i < count && off+5 <= len(data); i++ {
		id := binary.BigEndian.Uint32(data[off : off+4])
		plen := int(data[off+4])
		off += 5
		if off+plen > len(data) {
			items = append(items, fmt.Sprintf("0x%04X(截断)", id))
			break
		}
		items = append(items, fmt.Sprintf("0x%04X=%s", id, core.FormatHexBytes(data[off:off+plen])))
		off += plen
	}
	if len(items) == 0 {
		return fmt.Sprintf("(%dB)", len(data))
	}
	return "[" + strings.Join(items, "; ") + "]"
}
