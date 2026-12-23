package dlt698

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// TagName returns the Chinese/standard name of a DL/T 698.45 APDU CHOICE tag.
func TagName(t byte) string {
	switch t {
	case TagLinkReq:
		return "LINK-Request (预连接请求)"
	case TagLinkResp:
		return "LINK-Response (预连接响应)"
	case TagConnectReq:
		return "CONNECT-Request (建立应用连接)"
	case TagConnectResp:
		return "CONNECT-Response (建立应用连接响应)"
	case TagReleaseReq:
		return "RELEASE-Request (断开应用连接)"
	case TagReleaseResp:
		return "RELEASE-Response (断开应用连接响应)"
	case TagGetReq:
		return "GET-Request (读取请求)"
	case TagGetResp:
		return "GET-Response (读取响应)"
	case TagSetReq:
		return "SET-Request (设置请求)"
	case TagSetResp:
		return "SET-Response (设置响应)"
	case TagActionReq:
		return "ACTION-Request (操作请求)"
	case TagActionResp:
		return "ACTION-Response (操作响应)"
	case TagReportNotif:
		return "REPORT-Notification (上报通知)"
	default:
		return fmt.Sprintf("APDU 0x%02X", t)
	}
}

// DARName returns the hex + Chinese description per DL/T 698.45-2017 Table 34.
func DARName(code byte) string {
	var name string
	switch code {
	case 0:
		name = "成功"
	case 1:
		name = "硬件失效"
	case 2:
		name = "暂时失效"
	case 3:
		name = "拒绝读写"
	case 4:
		name = "对象未定义"
	case 5:
		name = "对象接口类不符合"
	case 6:
		name = "对象不存在"
	case 7:
		name = "类型不匹配"
	case 8:
		name = "越界"
	case 9:
		name = "数据块不可用"
	case 10:
		name = "分帧传输已取消"
	case 11:
		name = "不处于分帧传输状态"
	case 12:
		name = "块写取消"
	case 13:
		name = "不存在块写状态"
	case 14:
		name = "数据块序号无效"
	case 15:
		name = "密码错/未授权"
	case 16:
		name = "通信速率不能更改"
	case 17:
		name = "年时区数超"
	case 18:
		name = "日时段数超"
	case 19:
		name = "费率数超"
	case 20:
		name = "安全认证不匹配"
	case 21:
		name = "重复充值"
	case 22:
		name = "ESAM 验证失败"
	case 23:
		name = "安全认证失败"
	case 24:
		name = "客户编号不匹配"
	case 25:
		name = "充值次数错误"
	case 26:
		name = "购电超囤积"
	case 27:
		name = "地址异常"
	case 28:
		name = "对称解密错误"
	case 29:
		name = "非对称解密错误"
	case 30:
		name = "签名错误"
	case 31:
		name = "电能表挂起"
	case 32:
		name = "时间标签无效"
	case 33:
		name = "请求超时"
	case 34:
		name = "ESAM 的 P1P2 不正确"
	case 35:
		name = "ESAM 的 LC 错误"
	case 255:
		name = "其他"
	default:
		name = "保留/未知"
	}
	return fmt.Sprintf("0x%02X (%s)", code, name)
}

func axdrTypeName(t byte) string {
	switch t {
	case 0x00:
		return "NULL"
	case 0x01:
		return "array"
	case 0x02:
		return "structure"
	case 0x03:
		return "bool"
	case 0x05:
		return "double-long(int32)"
	case 0x06:
		return "double-long-unsigned(uint32)"
	case 0x09:
		return "octet-string"
	case 0x0A:
		return "visible-string"
	case 0x0F:
		return "integer(int8)"
	case 0x10:
		return "long(int16)"
	case 0x11:
		return "unsigned(uint8)"
	case 0x12:
		return "long-unsigned(uint16)"
	case 0x19:
		return "date_time(10B)"
	case 0x1C:
		return "date_time_s(7B)"
	default:
		return fmt.Sprintf("type=0x%02X", t)
	}
}

func ctrlFCName(fc byte) string {
	switch fc {
	case 1:
		return "链路管理"
	case 3:
		return "用户数据"
	default:
		return fmt.Sprintf("保留(%d)", fc)
	}
}

func addrTypeName(t byte) string {
	switch t {
	case 0:
		return "单地址"
	case 1:
		return "通配地址"
	case 2:
		return "组地址"
	case 3:
		return "广播地址"
	default:
		return fmt.Sprintf("未知(%d)", t)
	}
}

func formatAXDRValue(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	switch data[0] {
	case 0x00:
		return "NULL"
	case 0x05:
		if len(data) >= 5 {
			return fmt.Sprintf("%d (int32)", int32(binary.BigEndian.Uint32(data[1:5])))
		}
	case 0x06:
		if len(data) >= 5 {
			return fmt.Sprintf("%d (uint32)", binary.BigEndian.Uint32(data[1:5]))
		}
	case 0x12:
		if len(data) >= 3 {
			return fmt.Sprintf("%d (uint16)", binary.BigEndian.Uint16(data[1:3]))
		}
	case 0x1C:
		if len(data) >= 8 {
			yr := binary.BigEndian.Uint16(data[1:3])
			return fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d", yr, data[3], data[4], data[5], data[6], data[7])
		}
	case 0x09:
		if len(data) >= 2 {
			n := int(data[1])
			if len(data) >= 2+n {
				return core.FormatHexBytes(data[2 : 2+n])
			}
		}
	}
	return fmt.Sprintf("%s %s", axdrTypeName(data[0]), core.FormatHexBytes(data[1:]))
}

// DecodeErrFC classifies a DL/T 698.45 decode failure into FrameLog.FC.
func DecodeErrFC(raw []byte) string {
	if len(raw) < 10 {
		return "SHORT"
	}
	if raw[0] != 0x68 || raw[len(raw)-1] != 0x16 {
		return "BAD_FRAME"
	}
	L := int(binary.LittleEndian.Uint16(raw[1:3]) & 0x3FFF)
	if len(raw) != L+2 {
		return "BAD_FRAME"
	}
	mid := raw[1 : len(raw)-1]
	saLen := int(mid[3]&0x0F) + 1
	hdrEnd := 4 + saLen + 1
	if hdrEnd+4 > len(mid) {
		return "BAD_FRAME"
	}
	hcsOK := binary.LittleEndian.Uint16(mid[hdrEnd:hdrEnd+2]) == core.CRC16X25(mid[:hdrEnd])
	fcsOK := binary.LittleEndian.Uint16(mid[len(mid)-2:]) == core.CRC16X25(mid[:len(mid)-2])
	if !hcsOK {
		return "HCSERR"
	}
	if !fcsOK {
		return "FCSERR"
	}
	return "BAD_FRAME"
}

// DescribeFrame parses a DL/T 698.45 frame into summary, structured field breakdown, and error flag.
// Always returns non-empty Fields.
func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	if len(raw) == 0 {
		return "DL/T 698.45 空帧", []core.FieldDetail{{Name: "Raw", Raw: "", Value: "空报文"}}, true
	}
	f, err := DecodeFrame(raw)
	if len(raw) < 10 || raw[0] != 0x68 || len(f.APDU) == 0 {
		m := "DL/T 698.45 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		return m, []core.FieldDetail{{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: m}}, true
	}

	L := int(binary.LittleEndian.Uint16(raw[1:3]) & 0x3FFF)
	dir := (f.Ctrl >> 7) & 1
	prm := (f.Ctrl >> 6) & 1
	seg := (f.Ctrl >> 5) & 1
	scr := (f.Ctrl >> 3) & 1
	fc := f.Ctrl & 0x07
	saType := (f.SAFlag >> 6) & 0x03
	saLogic := (f.SAFlag >> 4) & 0x03
	saLen := int(f.SAFlag&0x0F) + 1

	dirStr := "客户机"
	if dir == 1 {
		dirStr = "服务器"
	}
	prmStr := "响应"
	if prm == 1 {
		prmStr = "启动"
	}
	ctrlDesc := fmt.Sprintf("DIR=%d(%s) PRM=%d(%s) 分帧=%d 扰码=%d FC=%d(%s)", dir, dirStr, prm, prmStr, seg, scr, fc, ctrlFCName(fc))

	tag := f.APDU[0]
	sum := fmt.Sprintf("%s (0x%02X) SA=%s CA=%d", TagName(tag), tag, f.SA, f.CA)
	fields := []core.FieldDetail{
		{Name: "起始符", Raw: "68", Value: "DL/T 698.45 起始"},
		{Name: "长度域 L", Raw: core.FormatHexBytes(raw[1:3]), Value: fmt.Sprintf("%d 字节", L)},
		{Name: "控制域 C", Raw: fmt.Sprintf("%02X", f.Ctrl), Value: ctrlDesc},
		{Name: "SA 标志字节", Raw: fmt.Sprintf("%02X", f.SAFlag), Value: fmt.Sprintf("%s, 逻辑地址=%d, 长度=%dB", addrTypeName(saType), saLogic, saLen)},
		{Name: "服务器地址 SA", Raw: core.FormatHexBytes(raw[5 : 5+saLen]), Value: f.SA},
		{Name: "客户机地址 CA", Raw: fmt.Sprintf("%02X", f.CA), Value: fmt.Sprintf("%d", f.CA)},
		{Name: "HCS(CRC16/X.25)", Raw: core.FormatHexBytes(raw[5+saLen+1 : 5+saLen+3]), Value: map[bool]string{true: "校验通过", false: "校验失败"}[f.HCSValid]},
		{Name: "APDU 服务", Raw: fmt.Sprintf("%02X", tag), Value: TagName(tag)},
	}

	isDARError := false
	switch tag {
	case TagLinkReq:
		if len(f.APDU) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "PIID-ACD", Raw: fmt.Sprintf("%02X", f.APDU[1]), Value: fmt.Sprintf("序号=%d", f.APDU[1]&0x3F)})
		}
		if len(f.APDU) >= 3 {
			lt := map[byte]string{0: "登录(0)", 1: "心跳(1)", 2: "退出登录(2)"}[f.APDU[2]]
			if lt == "" {
				lt = fmt.Sprintf("未知(%d)", f.APDU[2])
			}
			fields = append(fields, core.FieldDetail{Name: "请求类型", Raw: fmt.Sprintf("%02X", f.APDU[2]), Value: lt})
		}
		if len(f.APDU) >= 5 {
			hb := binary.BigEndian.Uint16(f.APDU[3:5])
			fields = append(fields, core.FieldDetail{Name: "心跳周期", Raw: core.FormatHexBytes(f.APDU[3:5]), Value: fmt.Sprintf("%d s", hb)})
		}
		if len(f.APDU) >= 15 {
			yr := binary.BigEndian.Uint16(f.APDU[5:7])
			ms := binary.BigEndian.Uint16(f.APDU[13:15])
			fields = append(fields, core.FieldDetail{Name: "请求时间(date_time)", Raw: core.FormatHexBytes(f.APDU[5:15]), Value: fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d.%03d", yr, f.APDU[7], f.APDU[8], f.APDU[10], f.APDU[11], f.APDU[12], ms)})
		}
	case TagLinkResp:
		if len(f.APDU) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "PIID", Raw: fmt.Sprintf("%02X", f.APDU[1]), Value: fmt.Sprintf("序号=%d", f.APDU[1]&0x3F)})
		}
		if len(f.APDU) >= 3 {
			trusted := (f.APDU[2] & 0x80) != 0
			rc := f.APDU[2] & 0x07
			rName := map[byte]string{0: "成功", 1: "地址重复", 2: "非法设备", 3: "容量不足"}[rc]
			if rName == "" {
				rName = fmt.Sprintf("保留(%d)", rc)
			}
			if rc != 0 {
				isDARError = true
			}
			fields = append(fields, core.FieldDetail{Name: "Result", Raw: fmt.Sprintf("%02X", f.APDU[2]), Value: fmt.Sprintf("时钟可信=%v, 结果=%s", trusted, rName)})
		}
	case TagConnectReq, TagConnectResp:
		if len(f.APDU) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "PIID", Raw: fmt.Sprintf("%02X", f.APDU[1]), Value: fmt.Sprintf("序号=%d", f.APDU[1]&0x3F)})
		}
		fields = append(fields, core.FieldDetail{Name: "APDU 载荷", Raw: core.FormatHexBytes(f.APDU), Value: fmt.Sprintf("%dB", len(f.APDU))})
	case TagReleaseReq, TagReleaseResp:
		if len(f.APDU) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "PIID", Raw: fmt.Sprintf("%02X", f.APDU[1]), Value: fmt.Sprintf("序号=%d", f.APDU[1]&0x3F)})
		}
		if tag == TagReleaseResp && len(f.APDU) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "释放结果", Raw: fmt.Sprintf("%02X", f.APDU[2]), Value: DARName(f.APDU[2])})
		}
	case TagGetReq:
		if len(f.APDU) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "子服务/PIID", Raw: core.FormatHexBytes(f.APDU[1:3]), Value: fmt.Sprintf("choice=%d 序号=%d", f.APDU[1], f.APDU[2]&0x3F)})
		}
		if len(f.APDU) >= 7 {
			oad := strings.ReplaceAll(core.FormatHexBytes(f.APDU[3:7]), " ", "")
			fields = append(fields, core.FieldDetail{Name: "OAD", Raw: core.FormatHexBytes(f.APDU[3:7]), Value: oad})
			sum += " OAD=" + oad
		}
	case TagGetResp:
		if len(f.APDU) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "子服务/PIID-ACD", Raw: core.FormatHexBytes(f.APDU[1:3]), Value: fmt.Sprintf("choice=%d 序号=%d", f.APDU[1], f.APDU[2]&0x3F)})
		}
		if len(f.APDU) >= 7 {
			oad := strings.ReplaceAll(core.FormatHexBytes(f.APDU[3:7]), " ", "")
			fields = append(fields, core.FieldDetail{Name: "OAD", Raw: core.FormatHexBytes(f.APDU[3:7]), Value: oad})
		}
		if len(f.APDU) >= 9 {
			if f.APDU[7] == 0x00 {
				isDARError = f.APDU[8] != 0
				d := DARName(f.APDU[8])
				fields = append(fields, core.FieldDetail{Name: "Get-Result(DAR)", Raw: fmt.Sprintf("00 %02X", f.APDU[8]), Value: d})
				sum += " DAR=" + d
			} else if f.APDU[7] == 0x01 {
				fields = append(fields, core.FieldDetail{Name: "Get-Result(Data)", Raw: core.FormatHexBytes(f.APDU[8:]), Value: formatAXDRValue(f.APDU[8:])})
			}
		}
	case TagSetReq:
		if len(f.APDU) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "子服务/PIID", Raw: core.FormatHexBytes(f.APDU[1:3]), Value: fmt.Sprintf("choice=%d 序号=%d", f.APDU[1], f.APDU[2]&0x3F)})
		}
		if len(f.APDU) >= 7 {
			fields = append(fields, core.FieldDetail{Name: "OAD", Raw: core.FormatHexBytes(f.APDU[3:7]), Value: strings.ReplaceAll(core.FormatHexBytes(f.APDU[3:7]), " ", "")})
		}
		if len(f.APDU) >= 8 {
			fields = append(fields, core.FieldDetail{Name: "写入数据(Data)", Raw: core.FormatHexBytes(f.APDU[7:]), Value: formatAXDRValue(f.APDU[7:])})
		}
	case TagSetResp:
		if len(f.APDU) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "子服务/PIID-ACD", Raw: core.FormatHexBytes(f.APDU[1:3]), Value: fmt.Sprintf("choice=%d 序号=%d", f.APDU[1], f.APDU[2]&0x3F)})
		}
		if len(f.APDU) >= 7 {
			fields = append(fields, core.FieldDetail{Name: "OAD", Raw: core.FormatHexBytes(f.APDU[3:7]), Value: strings.ReplaceAll(core.FormatHexBytes(f.APDU[3:7]), " ", "")})
		}
		if len(f.APDU) >= 8 {
			isDARError = f.APDU[7] != 0
			d := DARName(f.APDU[7])
			fields = append(fields, core.FieldDetail{Name: "DAR", Raw: fmt.Sprintf("%02X", f.APDU[7]), Value: d})
			sum += " DAR=" + d
		}
	case TagActionReq:
		if len(f.APDU) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "子服务/PIID", Raw: core.FormatHexBytes(f.APDU[1:3]), Value: fmt.Sprintf("choice=%d 序号=%d", f.APDU[1], f.APDU[2]&0x3F)})
		}
		if len(f.APDU) >= 7 {
			fields = append(fields, core.FieldDetail{Name: "OMD", Raw: core.FormatHexBytes(f.APDU[3:7]), Value: strings.ReplaceAll(core.FormatHexBytes(f.APDU[3:7]), " ", "")})
		}
	case TagActionResp:
		if len(f.APDU) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "子服务/PIID-ACD", Raw: core.FormatHexBytes(f.APDU[1:3]), Value: fmt.Sprintf("choice=%d 序号=%d", f.APDU[1], f.APDU[2]&0x3F)})
		}
		if len(f.APDU) >= 7 {
			fields = append(fields, core.FieldDetail{Name: "OMD", Raw: core.FormatHexBytes(f.APDU[3:7]), Value: strings.ReplaceAll(core.FormatHexBytes(f.APDU[3:7]), " ", "")})
		}
		if len(f.APDU) >= 8 {
			isDARError = f.APDU[7] != 0
			d := DARName(f.APDU[7])
			fields = append(fields, core.FieldDetail{Name: "DAR", Raw: fmt.Sprintf("%02X", f.APDU[7]), Value: d})
			sum += " DAR=" + d
		}
	default:
		fields = append(fields, core.FieldDetail{Name: "APDU 内容", Raw: core.FormatHexBytes(f.APDU), Value: fmt.Sprintf("%dB", len(f.APDU))})
	}

	fields = append(fields,
		core.FieldDetail{Name: "FCS(CRC16/X.25)", Raw: core.FormatHexBytes(raw[len(raw)-3 : len(raw)-1]), Value: map[bool]string{true: "校验通过", false: "校验失败"}[f.FCSValid]},
		core.FieldDetail{Name: "结束符", Raw: fmt.Sprintf("%02X", raw[len(raw)-1]), Value: "帧结束(0x16)"},
	)
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil || isDARError
}
