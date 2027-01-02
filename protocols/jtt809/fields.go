package jtt809

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"protosim/core"
)

func MsgName(id uint16) string {
	switch id {
	case MsgUpConnectReq:
		return core.Tr("UP_CONNECT_REQ 主链路登录请求", "UP_CONNECT_REQ Main Link Login Req")
	case MsgUpConnectRsp:
		return core.Tr("UP_CONNECT_RSP 主链路登录应答", "UP_CONNECT_RSP Main Link Login Rsp")
	case MsgUpDisconnectReq:
		return core.Tr("UP_DISCONNECT_REQ 主链路注销请求", "UP_DISCONNECT_REQ Main Link Logout Req")
	case MsgUpDisconnectRsp:
		return core.Tr("UP_DISCONNECT_RSP 主链路注销应答", "UP_DISCONNECT_RSP Main Link Logout Rsp")
	case MsgUpLinkTestReq:
		return core.Tr("UP_LINKTEST_REQ 主链路心跳请求", "UP_LINKTEST_REQ Main Link Keepalive Req")
	case MsgUpLinkTestRsp:
		return core.Tr("UP_LINKTEST_RSP 主链路心跳应答", "UP_LINKTEST_RSP Main Link Keepalive Rsp")
	case MsgUpDisconnectInform:
		return core.Tr("UP_DISCONNECT_INFORM 主链路断开通知", "UP_DISCONNECT_INFORM Main Link Disconnect Inform")
	case MsgUpCloseLinkInform:
		return core.Tr("UP_CLOSELINK_INFORM 主动关闭主从链路通知", "UP_CLOSELINK_INFORM Close Link Inform")
	case MsgDownConnectReq:
		return core.Tr("DOWN_CONNECT_REQ 从链路连接请求", "DOWN_CONNECT_REQ Sub Link Connect Req")
	case MsgDownConnectRsp:
		return core.Tr("DOWN_CONNECT_RSP 从链路连接应答", "DOWN_CONNECT_RSP Sub Link Connect Rsp")
	case MsgDownDisconnectReq:
		return core.Tr("DOWN_DISCONNECT_REQ 从链路注销请求", "DOWN_DISCONNECT_REQ Sub Link Disconnect Req")
	case MsgDownDisconnectRsp:
		return core.Tr("DOWN_DISCONNECT_RSP 从链路注销应答", "DOWN_DISCONNECT_RSP Sub Link Disconnect Rsp")
	case MsgDownLinkTestReq:
		return core.Tr("DOWN_LINKTEST_REQ 从链路心跳请求", "DOWN_LINKTEST_REQ Sub Link Keepalive Req")
	case MsgDownLinkTestRsp:
		return core.Tr("DOWN_LINKTEST_RSP 从链路心跳应答", "DOWN_LINKTEST_RSP Sub Link Keepalive Rsp")
	case MsgDownDisconnectInform:
		return core.Tr("DOWN_DISCONNECT_INFORM 从链路断开通知", "DOWN_DISCONNECT_INFORM Sub Link Disconnect Inform")
	case MsgDownCloseLinkInform:
		return core.Tr("DOWN_CLOSELINK_INFORM 上级关闭链路通知", "DOWN_CLOSELINK_INFORM Superior Close Link Inform")
	case MsgUpExgMsg:
		return core.Tr("UP_EXG_MSG 主链路动态信息交换", "UP_EXG_MSG Dynamic Exchange")
	case MsgDownExgMsg:
		return core.Tr("DOWN_EXG_MSG 从链路动态信息交换", "DOWN_EXG_MSG Downlink Dynamic Exchange")
	case MsgUpPlatformMsg:
		return core.Tr("UP_PLATFORM_MSG 主链路平台间信息交互", "UP_PLATFORM_MSG Platform Exchange")
	case MsgDownPlatformMsg:
		return core.Tr("DOWN_PLATFORM_MSG 从链路平台间信息交互", "DOWN_PLATFORM_MSG Downlink Platform Exchange")
	case MsgUpWarnMsg:
		return core.Tr("UP_WARN_MSG 主链路报警信息交互", "UP_WARN_MSG Warning Exchange")
	case MsgDownWarnMsg:
		return core.Tr("DOWN_WARN_MSG 从链路报警信息交互", "DOWN_WARN_MSG Downlink Warning Exchange")
	default:
		return fmt.Sprintf(core.Tr("未知业务 0x%04X", "Unknown Msg 0x%04X"), id)
	}
}

func SubMsgName(id uint16) string {
	switch id {
	case SubUpExgRegister:
		return core.Tr("UP_EXG_MSG_REGISTER 上传车辆注册信息", "UP_EXG_MSG_REGISTER Vehicle Register")
	case SubUpExgRealLocation:
		return core.Tr("UP_EXG_MSG_REAL_LOCATION 实时上传定位", "UP_EXG_MSG_REAL_LOCATION Real Location")
	case SubUpExgHistoryLocation:
		return core.Tr("UP_EXG_MSG_HISTORY_LOCATION 自动补报定位", "UP_EXG_MSG_HISTORY_LOCATION History Location")
	case SubUpExgReturnStartupAck:
		return core.Tr("UP_EXG_MSG_RETURN_STARTUP_ACK 启动定位交换应答", "UP_EXG_MSG_RETURN_STARTUP_ACK Startup Ack")
	case SubUpExgReturnEndAck:
		return core.Tr("UP_EXG_MSG_RETURN_END_ACK 结束定位交换应答", "UP_EXG_MSG_RETURN_END_ACK End Ack")
	case SubUpPlatformPostQueryAck:
		return core.Tr("UP_PLATFORM_MSG_POST_QUERY_ACK 平台查岗应答", "UP_PLATFORM_MSG_POST_QUERY_ACK Post Query Ack")
	case SubUpPlatformInfoAck:
		return core.Tr("UP_PLATFORM_MSG_INFO_ACK 下发报文应答", "UP_PLATFORM_MSG_INFO_ACK Info Ack")
	case SubDownPlatformPostQueryReq:
		return core.Tr("DOWN_PLATFORM_MSG_POST_QUERY_REQ 平台查岗请求", "DOWN_PLATFORM_MSG_POST_QUERY_REQ Post Query Req")
	case SubDownPlatformInfoReq:
		return core.Tr("DOWN_PLATFORM_MSG_INFO_REQ 下发平台间报文", "DOWN_PLATFORM_MSG_INFO_REQ Platform Info Req")
	case SubUpWarnUrgeTodoAck:
		return core.Tr("UP_WARN_MSG_URGE_TODO_ACK 报警督办应答", "UP_WARN_MSG_URGE_TODO_ACK Warn Urge Ack")
	case SubUpWarnAdptInfo:
		return core.Tr("UP_WARN_MSG_ADPT_INFO 上报报警信息", "UP_WARN_MSG_ADPT_INFO Warn Report")
	case SubDownWarnUrgeTodoReq:
		return core.Tr("DOWN_WARN_MSG_URGE_TODO_REQ 报警督办请求", "DOWN_WARN_MSG_URGE_TODO_REQ Warn Urge Req")
	case SubDownWarnInformTips:
		return core.Tr("DOWN_WARN_MSG_INFORM_TIPS 报警预警提示", "DOWN_WARN_MSG_INFORM_TIPS Warn Tips")
	default:
		return fmt.Sprintf(core.Tr("未知子业务 0x%04X", "Unknown SubMsg 0x%04X"), id)
	}
}

func ConnectResultName(r byte) string {
	switch r {
	case 0x00:
		return core.Tr("成功", "Success")
	case 0x01:
		return core.Tr("IP 地址不正确", "Invalid IP address")
	case 0x02:
		return core.Tr("接入码不正确", "Invalid GNSS center ID")
	case 0x03:
		return core.Tr("用户未注册", "User not registered")
	case 0x04:
		return core.Tr("密码错误", "Incorrect password")
	case 0x05:
		return core.Tr("资源紧张，稍后再连接（已占用）", "Resource busy / already connected")
	case 0x06:
		return core.Tr("其他错误", "Other error")
	case 0xFF:
		return core.Tr("其他错误(2019)", "Other error (2019)")
	default:
		return fmt.Sprintf(core.Tr("未知(0x%02X)", "Unknown(0x%02X)"), r)
	}
}

func DownConnectResultName(r byte) string {
	switch r {
	case 0x00:
		return core.Tr("成功", "Success")
	case 0x01:
		return core.Tr("VERIFY_CODE 错误", "Invalid VERIFY_CODE")
	case 0x02:
		return core.Tr("资源紧张（已占用）", "Resource busy / already connected")
	case 0x03:
		return core.Tr("其他错误", "Other error")
	default:
		return fmt.Sprintf(core.Tr("未知(0x%02X)", "Unknown(0x%02X)"), r)
	}
}

func DisconnectErrorName(r byte) string {
	switch r {
	case 0x00:
		return core.Tr("主链路断开", "Main link disconnected")
	case 0x01:
		return core.Tr("其他原因", "Other reason")
	default:
		return fmt.Sprintf(core.Tr("未知(0x%02X)", "Unknown(0x%02X)"), r)
	}
}

func CloseReasonName(r byte) string {
	switch r {
	case 0x00:
		return core.Tr("网关重启", "Gateway restart")
	case 0x01:
		return core.Tr("其他原因", "Other reason")
	default:
		return fmt.Sprintf(core.Tr("未知(0x%02X)", "Unknown(0x%02X)"), r)
	}
}

func VehicleColorName(c byte) string {
	switch c {
	case 0x01:
		return core.Tr("蓝色", "Blue")
	case 0x02:
		return core.Tr("黄色", "Yellow")
	case 0x03:
		return core.Tr("黑色", "Black")
	case 0x04:
		return core.Tr("白色", "White")
	case 0x09:
		return core.Tr("其他", "Other")
	case 91:
		return core.Tr("农黄色", "Agri-Yellow")
	case 92:
		return core.Tr("农绿色", "Agri-Green")
	case 93:
		return core.Tr("黄绿色", "Yellow-Green")
	case 94:
		return core.Tr("渐变绿", "Gradient-Green")
	default:
		return fmt.Sprintf(core.Tr("颜色(%d)", "Color(%d)"), c)
	}
}

func WarnSrcName(s byte) string {
	switch s {
	case 0x01:
		return core.Tr("车载终端", "Vehicle Terminal")
	case 0x02:
		return core.Tr("企业监控平台", "Enterprise Platform")
	case 0x03:
		return core.Tr("政府监管平台", "Gov Regulatory Platform")
	case 0x09:
		return core.Tr("其他", "Other")
	default:
		return fmt.Sprintf(core.Tr("未知(0x%02X)", "Unknown(0x%02X)"), s)
	}
}

func WarnTypeName(w uint16) string {
	switch w {
	case 0x0001:
		return core.Tr("超速报警", "Overspeed")
	case 0x0002:
		return core.Tr("疲劳驾驶报警", "Fatigue Driving")
	case 0x0003:
		return core.Tr("紧急报警", "Emergency")
	case 0x0004:
		return core.Tr("进入指定区域", "Enter Area")
	case 0x0005:
		return core.Tr("离开指定区域", "Leave Area")
	case 0x000B:
		return core.Tr("偏离路线报警", "Route Deviation")
	case 0x0011:
		return core.Tr("前撞报警", "Forward Collision")
	case 0x0012:
		return core.Tr("车道偏离报警", "Lane Departure")
	case 0x000E, 0xA0FF:
		return core.Tr("其他报警", "Other Warning")
	default:
		return fmt.Sprintf(core.Tr("报警(0x%04X)", "Warn(0x%04X)"), w)
	}
}

func SupervisionLevelName(l byte) string {
	switch l {
	case 0x00:
		return core.Tr("紧急", "Urgent")
	case 0x01:
		return core.Tr("一般", "Normal")
	default:
		return fmt.Sprintf(core.Tr("未知(0x%02X)", "Unknown(0x%02X)"), l)
	}
}

func UrgeResultName(r byte) string {
	switch r {
	case 0x00:
		return core.Tr("处理中", "Processing")
	case 0x01:
		return core.Tr("已处理完毕", "Resolved")
	case 0x02:
		return core.Tr("不做处理", "Ignored")
	case 0x03:
		return core.Tr("将来处理", "Deferred")
	default:
		return fmt.Sprintf(core.Tr("未知(0x%02X)", "Unknown(0x%02X)"), r)
	}
}

func ObjectTypeName(t byte) string {
	switch t {
	case 0x01:
		return core.Tr("当前连接的下级平台", "Current Subordinate Platform")
	case 0x02:
		return core.Tr("单一业户", "Single Operator")
	case 0x03:
		return core.Tr("所有业户", "All Operators")
	default:
		return fmt.Sprintf(core.Tr("对象(0x%02X)", "Object(0x%02X)"), t)
	}
}

// DescribeFrame parses raw wire bytes into a log summary, bilingual FieldDetail list,
// password-safe redacted HEX string, and error flag. Every frame always produces non-empty Fields.
func DescribeFrame(raw []byte, opts EncryptOptions, is2019 bool) (string, []core.FieldDetail, string, bool) {
	f, err := DecodeFrame(raw, opts, is2019)
	redactedHex := redactFrameHex(raw, f, is2019)
	if !f.HasHeader {
		msg := core.Tr("JT/T 809 短/异常帧", "JT/T 809 short/malformed frame")
		if err != nil {
			msg = err.Error()
		}
		fields := []core.FieldDetail{
			{Name: core.Tr("原始帧", "Raw Frame"), Raw: redactedHex, Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: core.Tr("解析错误", "Parse Error"), Raw: "-", Value: msg},
		}
		if f.EscapeCount > 0 {
			fields = append(fields, core.FieldDetail{
				Name:  core.Tr("转义还原", "Unescape"),
				Raw:   "-",
				Value: fmt.Sprintf(core.Tr("还原 %d 处转义序列", "Unescaped %d sequence(s)"), f.EscapeCount),
			})
		}
		return msg, fields, redactedHex, true
	}

	verTag := "2011"
	if f.Is2019 {
		verTag = "2019"
	}
	sum := fmt.Sprintf("0x%04X %s [%s] SN=%d Center=%d", f.MsgID, MsgName(f.MsgID), verTag, f.MsgSN, f.CenterID)
	if f.EncryptFlag == 1 {
		sum += core.Tr(" [加密]", " [ENC]")
	}

	verStr := fmt.Sprintf("v%d.%d.%d", f.Version[0], f.Version[1], f.Version[2])
	encVal := core.Tr("0 (不加密)", "0 (Plaintext)")
	encKeyRaw := fmt.Sprintf("%08X", f.EncryptKey)
	encKeyVal := fmt.Sprintf("%d", f.EncryptKey)
	if f.EncryptFlag == 1 {
		encVal = core.Tr("1 (LCG/XOR 流加密，已解密解析)", "1 (LCG/XOR encrypted, decrypted for view)")
		encKeyRaw = "** ** ** **"
		encKeyVal = core.Tr("**** (已脱敏)", "**** (redacted)")
	} else if f.EncryptFlag != 0 {
		encVal = fmt.Sprintf(core.Tr("%d (未知加密标识)", "%d (Unknown flag)"), f.EncryptFlag)
	}

	fields := []core.FieldDetail{
		{Name: core.Tr("头标识", "Begin Flag"), Raw: "5B", Value: "0x5B"},
		{Name: core.Tr("数据长度 MSG_LENGTH", "MSG_LENGTH"), Raw: fmt.Sprintf("%08X", f.MsgLength), Value: fmt.Sprintf(core.Tr("%d 字节 (转义前)", "%d bytes (unescaped)"), f.MsgLength)},
		{Name: core.Tr("报文序列号 MSG_SN", "MSG_SN"), Raw: fmt.Sprintf("%08X", f.MsgSN), Value: fmt.Sprintf("%d", f.MsgSN)},
		{Name: core.Tr("业务类型 MSG_ID", "MSG_ID"), Raw: fmt.Sprintf("%04X", f.MsgID), Value: MsgName(f.MsgID)},
		{Name: core.Tr("接入码 CENTER_ID", "CENTER_ID"), Raw: fmt.Sprintf("%08X", f.CenterID), Value: fmt.Sprintf("%d", f.CenterID)},
		{Name: core.Tr("协议版本 VERSION_FLAG", "VERSION_FLAG"), Raw: fmt.Sprintf("%02X %02X %02X", f.Version[0], f.Version[1], f.Version[2]), Value: fmt.Sprintf("%s (%s)", verStr, verTag)},
		{Name: core.Tr("加密标志 ENCRYPT_FLAG", "ENCRYPT_FLAG"), Raw: fmt.Sprintf("%02X", f.EncryptFlag), Value: encVal},
		{Name: core.Tr("加密密钥 ENCRYPT_KEY", "ENCRYPT_KEY"), Raw: encKeyRaw, Value: encKeyVal},
	}
	if f.Is2019 {
		ts := time.Unix(int64(f.Timestamp), 0).Format("2006-01-02 15:04:05")
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("时间戳 TIME (2019)", "TIME (2019)"),
			Raw:   fmt.Sprintf("%016X", f.Timestamp),
			Value: ts,
		})
	}
	if f.EscapeCount > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("转义还原", "Unescape"),
			Raw:   "-",
			Value: fmt.Sprintf(core.Tr("已还原 %d 处 0x5A/0x5E 转义 (线长 %dB → 净长 %dB)", "Unescaped %d seq(s) (wire %dB -> %dB)"), f.EscapeCount, len(raw), len(f.Unescaped)),
		})
	}

	if len(f.Body) > 0 {
		bodyRaw := core.FormatHexBytes(f.Body)
		if f.MsgID == MsgUpConnectReq || f.MsgID == MsgUpDisconnectReq {
			bodyRaw = formatRedactedBodyHex(f.Body, f.MsgID, f.EncryptFlag == 1)
		} else if f.EncryptFlag == 1 {
			bodyRaw = core.Tr("[已解密查看] ", "[decrypted] ") + bodyRaw
		}
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("消息体", "Body"),
			Raw:   bodyRaw,
			Value: describeBody(f),
		})
	} else {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("消息体", "Body"),
			Raw:   "-",
			Value: core.Tr("(空)", "(empty)"),
		})
	}

	crcVal := core.Tr("通过 (CRC-16/CCITT-FALSE)", "OK (CRC-16/CCITT-FALSE)")
	if !f.CRCValid {
		crcVal = fmt.Sprintf(core.Tr("失败 (期望 0x%04X)", "FAILED (expected 0x%04X)"), f.CRCExpected)
	}
	fields = append(fields,
		core.FieldDetail{Name: core.Tr("CRC16 校验", "CRC-16"), Raw: fmt.Sprintf("%04X", f.CRCByte), Value: crcVal},
		core.FieldDetail{Name: core.Tr("尾标识", "End Flag"), Raw: "5D", Value: "0x5D"},
	)

	if err != nil {
		sum += " (" + err.Error() + ")"
		if f.CRCValid {
			fields = append(fields, core.FieldDetail{Name: core.Tr("解析错误", "Parse Error"), Raw: "-", Value: err.Error()})
		}
	}
	return sum, fields, redactedHex, err != nil
}

func formatRedactedBodyHex(body []byte, msgID uint16, encrypted bool) string {
	cp := append([]byte(nil), body...)
	if len(cp) == 0 {
		return ""
	}
	// Redact PASSWORD bytes [4:12] in 0x1001 and 0x1003.
	parts := strings.Split(core.FormatHexBytes(cp), " ")
	for i := 4; i < 12 && i < len(parts); i++ {
		parts[i] = "**"
	}
	res := strings.Join(parts, " ")
	if encrypted {
		res = core.Tr("[已脱敏/加密] ", "[redacted/enc] ") + res
	}
	return res
}

func redactFrameHex(raw []byte, f Frame, is2019 bool) string {
	if len(raw) == 0 {
		return ""
	}
	isSecret := f.HasHeader && (f.MsgID == MsgUpConnectReq || f.MsgID == MsgUpDisconnectReq)
	if !isSecret {
		return core.FormatHexBytes(raw)
	}
	// For encrypted frames, mask the whole ciphertext body between header and CRC+tail
	// so the keystream cannot expose the password bytes in logs.
	if f.EncryptFlag == 1 && len(f.Unescaped) > 0 {
		hdrLen := HeaderLen2011
		if f.Is2019 {
			hdrLen = HeaderLen2019
		}
		start := 1 + hdrLen
		end := len(f.Unescaped) - 3
		if end >= start && end <= len(f.Unescaped) {
			parts := strings.Split(core.FormatHexBytes(f.Unescaped), " ")
			// Also mask ENCRYPT_KEY bytes (offsets 19..22 in unescaped frame).
			for i := 19; i < 23 && i < len(parts); i++ {
				parts[i] = "**"
			}
			for i := start; i < end && i < len(parts); i++ {
				parts[i] = "**"
			}
			return strings.Join(parts, " ")
		}
	}
	// Plaintext 0x1001 / 0x1003: format unescaped bytes and mask PASSWORD [4:12].
	if len(f.Unescaped) > 0 {
		hdrLen := HeaderLen2011
		if is2019 || f.Is2019 {
			hdrLen = HeaderLen2019
		}
		parts := strings.Split(core.FormatHexBytes(f.Unescaped), " ")
		pwStart := 1 + hdrLen + 4
		for i := pwStart; i < pwStart+8 && i < len(parts)-3; i++ {
			parts[i] = "**"
		}
		return strings.Join(parts, " ")
	}
	return core.FormatHexBytes(raw)
}

func describeBody(f Frame) string {
	body := f.Body
	switch f.MsgID {
	case MsgUpConnectReq:
		req, err := ParseUpConnectReq(body, f.Is2019)
		if err != nil {
			return err.Error()
		}
		if f.Is2019 {
			return fmt.Sprintf(core.Tr("USERID=%d 密码=****** 接入码=%d 从链路=%s:%d", "USERID=%d Password=****** CenterID=%d DownLink=%s:%d"),
				req.UserID, req.CenterID, req.DownLinkIP, req.DownLinkPort)
		}
		return fmt.Sprintf(core.Tr("USERID=%d 密码=****** 从链路=%s:%d", "USERID=%d Password=****** DownLink=%s:%d"),
			req.UserID, req.DownLinkIP, req.DownLinkPort)

	case MsgUpConnectRsp:
		if len(body) >= 5 {
			r := body[0]
			vc := binary.BigEndian.Uint32(body[1:5])
			return fmt.Sprintf(core.Tr("结果=0x%02X(%s) 校验码=%d", "Result=0x%02X(%s) VerifyCode=%d"),
				r, ConnectResultName(r), vc)
		}

	case MsgUpDisconnectReq:
		req, err := ParseUpDisconnectReq(body)
		if err != nil {
			return err.Error()
		}
		return fmt.Sprintf(core.Tr("USERID=%d 密码=******", "USERID=%d Password=******"), req.UserID)

	case MsgUpDisconnectInform:
		if len(body) >= 1 {
			return fmt.Sprintf(core.Tr("错误码=0x%02X(%s)", "ErrorCode=0x%02X(%s)"), body[0], DisconnectErrorName(body[0]))
		}

	case MsgUpCloseLinkInform:
		if len(body) >= 1 {
			return fmt.Sprintf(core.Tr("关闭原因=0x%02X(%s)", "Reason=0x%02X(%s)"), body[0], CloseReasonName(body[0]))
		}

	case MsgDownConnectReq:
		if len(body) >= 4 {
			return fmt.Sprintf(core.Tr("校验码=%d", "VerifyCode=%d"), binary.BigEndian.Uint32(body[0:4]))
		}

	case MsgDownConnectRsp:
		if len(body) >= 1 {
			return fmt.Sprintf(core.Tr("结果=0x%02X(%s)", "Result=0x%02X(%s)"), body[0], DownConnectResultName(body[0]))
		}

	case MsgUpExgMsg:
		env, err := ParseExgEnvelope(body)
		if err != nil {
			return err.Error()
		}
		prefix := fmt.Sprintf(core.Tr("车牌=%s(%s) 子业务=0x%04X(%s)", "Plate=%s(%s) Sub=0x%04X(%s)"),
			env.VehicleNo, VehicleColorName(env.VehicleColor), env.SubType, SubMsgName(env.SubType))
		switch env.SubType {
		case SubUpExgRegister:
			reg, err := ParseRegisterSub(env.SubBody, f.Is2019)
			if err != nil {
				return prefix + " | " + err.Error()
			}
			return fmt.Sprintf(core.Tr("%s | 平台=%s 厂商=%s 型号=%s 终端=%s SIM=%s", "%s | Plat=%s Prod=%s Model=%s Term=%s SIM=%s"),
				prefix, reg.PlatformID, reg.ProducerID, reg.Model, reg.TerminalID, reg.SIM)
		case SubUpExgRealLocation:
			loc, err := ParseLocationSub(env.SubBody, f.Is2019)
			if err != nil {
				return prefix + " | " + err.Error()
			}
			return fmt.Sprintf(core.Tr("%s | 经=%.6f 纬=%.6f 速=%dkm/h 里程=%dkm 向=%d° 高=%dm %s", "%s | Lon=%.6f Lat=%.6f Spd=%dkm/h Odo=%dkm Dir=%d° Alt=%dm %s"),
				prefix, loc.Lon, loc.Lat, loc.Speed1, loc.Mileage, loc.Direction, loc.Altitude, loc.TimeStr)
		case SubUpExgHistoryLocation:
			locs, err := ParseHistoryLocationSub(env.SubBody, f.Is2019)
			if err != nil {
				return prefix + " | " + err.Error()
			}
			if len(locs) > 0 {
				return fmt.Sprintf(core.Tr("%s | 补报条数=%d 首条=(%.6f,%.6f %s)", "%s | Count=%d First=(%.6f,%.6f %s)"),
					prefix, len(locs), locs[0].Lon, locs[0].Lat, locs[0].TimeStr)
			}
			return fmt.Sprintf(core.Tr("%s | 补报条数=0", "%s | Count=0"), prefix)
		case SubUpExgReturnStartupAck, SubUpExgReturnEndAck:
			return prefix
		default:
			return fmt.Sprintf("%s (%dB)", prefix, len(env.SubBody))
		}

	case MsgDownPlatformMsg:
		env, err := ParsePlatformEnvelope(body)
		if err != nil {
			return err.Error()
		}
		prefix := fmt.Sprintf(core.Tr("子业务=0x%04X(%s)", "Sub=0x%04X(%s)"), env.SubType, SubMsgName(env.SubType))
		switch env.SubType {
		case SubDownPlatformPostQueryReq:
			q, err := ParsePostQueryReq(env.SubBody, f.Is2019)
			if err != nil {
				return prefix + " | " + err.Error()
			}
			return fmt.Sprintf(core.Tr("%s | InfoID=%d 内容=%s", "%s | InfoID=%d Content=%s"), prefix, q.InfoID, q.Content)
		case SubDownPlatformInfoReq:
			q, err := ParsePlatformInfoReq(env.SubBody)
			if err != nil {
				return prefix + " | " + err.Error()
			}
			return fmt.Sprintf(core.Tr("%s | 对象=%s ID=%s InfoID=%d 内容=%s", "%s | Obj=%s ID=%s InfoID=%d Content=%s"),
				prefix, ObjectTypeName(q.ObjectType), q.ObjectID, q.InfoID, q.Content)
		}
		return fmt.Sprintf("%s (%dB)", prefix, len(env.SubBody))

	case MsgUpPlatformMsg:
		env, err := ParsePlatformEnvelope(body)
		if err != nil {
			return err.Error()
		}
		prefix := fmt.Sprintf(core.Tr("子业务=0x%04X(%s)", "Sub=0x%04X(%s)"), env.SubType, SubMsgName(env.SubType))
		switch env.SubType {
		case SubUpPlatformPostQueryAck:
			a, err := ParsePostQueryAck(env.SubBody, f.Is2019)
			if err != nil {
				return prefix + " | " + err.Error()
			}
			return fmt.Sprintf(core.Tr("%s | 对象=%s(%s) InfoID=%d 应答=%s", "%s | Obj=%s(%s) InfoID=%d Answer=%s"),
				prefix, ObjectTypeName(a.ObjectType), a.ObjectID, a.InfoID, a.Content)
		case SubUpPlatformInfoAck:
			return fmt.Sprintf("%s (%dB)", prefix, len(env.SubBody))
		}
		return fmt.Sprintf("%s (%dB)", prefix, len(env.SubBody))

	case MsgUpWarnMsg:
		env, err := ParseWarnEnvelope(body, f.Is2019)
		if err != nil {
			return err.Error()
		}
		prefix := fmt.Sprintf(core.Tr("子业务=0x%04X(%s)", "Sub=0x%04X(%s)"), env.SubType, SubMsgName(env.SubType))
		if env.VehicleNo != "" {
			prefix = fmt.Sprintf(core.Tr("车牌=%s(%s) %s", "Plate=%s(%s) %s"), env.VehicleNo, VehicleColorName(env.VehicleColor), prefix)
		}
		switch env.SubType {
		case SubUpWarnAdptInfo:
			w, err := ParseWarnAdptInfo(env.SubBody, f.Is2019)
			if err != nil {
				return prefix + " | " + err.Error()
			}
			return fmt.Sprintf(core.Tr("%s | 来源=%s 类型=%s InfoID=%d 内容=%s", "%s | Src=%s Type=%s InfoID=%d Content=%s"),
				prefix, WarnSrcName(w.WarnSrc), WarnTypeName(w.WarnType), w.InfoID, w.Content)
		case SubUpWarnUrgeTodoAck:
			a, err := ParseWarnUrgeAck(env.SubBody)
			if err != nil {
				return prefix + " | " + err.Error()
			}
			return fmt.Sprintf(core.Tr("%s | 督办ID=%d 结果=%s", "%s | SupID=%d Result=%s"),
				prefix, a.SupervisionID, UrgeResultName(a.Result))
		}
		return fmt.Sprintf("%s (%dB)", prefix, len(env.SubBody))

	case MsgDownWarnMsg:
		env, err := ParseWarnEnvelope(body, f.Is2019)
		if err != nil {
			return err.Error()
		}
		prefix := fmt.Sprintf(core.Tr("子业务=0x%04X(%s)", "Sub=0x%04X(%s)"), env.SubType, SubMsgName(env.SubType))
		if env.VehicleNo != "" {
			prefix = fmt.Sprintf(core.Tr("车牌=%s(%s) %s", "Plate=%s(%s) %s"), env.VehicleNo, VehicleColorName(env.VehicleColor), prefix)
		}
		switch env.SubType {
		case SubDownWarnUrgeTodoReq:
			u, err := ParseWarnUrgeReq(env.SubBody)
			if err != nil {
				return prefix + " | " + err.Error()
			}
			return fmt.Sprintf(core.Tr("%s | 类型=%s 督办ID=%d 级别=%s 督办人=%s", "%s | Type=%s SupID=%d Level=%s Supervisor=%s"),
				prefix, WarnTypeName(u.WarnType), u.SupervisionID, SupervisionLevelName(u.Level), u.Supervisor)
		case SubDownWarnInformTips:
			t, err := ParseWarnInformTips(env.SubBody, f.Is2019)
			if err != nil {
				return prefix + " | " + err.Error()
			}
			return fmt.Sprintf(core.Tr("%s | 类型=%s 内容=%s", "%s | Type=%s Content=%s"), prefix, WarnTypeName(t.WarnType), t.Content)
		}
		return fmt.Sprintf("%s (%dB)", prefix, len(env.SubBody))
	}
	return fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(body))
}
