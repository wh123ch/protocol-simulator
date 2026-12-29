package modbusascii

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
	"protosim/protocols/modbustcp"
)

// FormatASCIIPreview renders raw bytes into a safe readable ASCII string (escaping CR/LF/control chars).
func FormatASCIIPreview(raw []byte) string {
	var b strings.Builder
	limit := len(raw)
	if limit > 120 {
		limit = 120
	}
	for i := 0; i < limit; i++ {
		c := raw[i]
		switch {
		case c == '\r':
			b.WriteString("<CR>")
		case c == '\n':
			b.WriteString("<LF>")
		case c >= 0x20 && c <= 0x7E:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "\\x%02X", c)
		}
	}
	if len(raw) > limit {
		fmt.Fprintf(&b, "...(共%d字符)", len(raw))
	}
	return b.String()
}

// DescribeASCIIFrame decodes any Modbus-ASCII frame (valid or malformed) into summary + structured fields + isErr.
// Guaranteed to return non-empty Fields with non-empty Name for every call.
func DescribeASCIIFrame(raw []byte, isRequest bool) (string, []core.FieldDetail, bool) {
	if len(raw) == 0 {
		return "空 ASCII 帧", []core.FieldDetail{{Name: "ASCII.Raw", Raw: "", Value: "空报文"}}, true
	}

	preview := FormatASCIIPreview(raw)
	fields := []core.FieldDetail{
		{Name: "ASCII.Frame", Raw: fmt.Sprintf("%d 字符", len(raw)), Value: preview},
	}

	if raw[0] != ASCIIStartByte {
		fields = append(fields, core.FieldDetail{
			Name:  "ASCII.Start",
			Raw:   fmt.Sprintf("%02X", raw[0]),
			Value: fmt.Sprintf("非法起始符 0x%02X（规范要求 ':' / 0x3A）", raw[0]),
		})
		return fmt.Sprintf("ASCII 帧缺少起始符 ':' (首字节=0x%02X)", raw[0]), fields, true
	}
	fields = append(fields, core.FieldDetail{
		Name:  "ASCII.Start",
		Raw:   "3A",
		Value: ": (起始符)",
	})

	if len(raw) > MaxASCIIFrameLen {
		fields = append(fields, core.FieldDetail{
			Name:  "ASCII.Length",
			Raw:   fmt.Sprintf("%d", len(raw)),
			Value: fmt.Sprintf("超长: %d > %d 字符 (V1.02 §2.5.2.1)", len(raw), MaxASCIIFrameLen),
		})
		return fmt.Sprintf("ASCII 帧超长 (%d > %d 字符)", len(raw), MaxASCIIFrameLen), fields, true
	}

	if len(raw) < 3 || raw[len(raw)-2] != ASCIIEndCR || raw[len(raw)-1] != ASCIIEndLF {
		tail := raw[len(raw)-1:]
		if len(raw) >= 2 {
			tail = raw[len(raw)-2:]
		}
		fields = append(fields, core.FieldDetail{
			Name:  "ASCII.End",
			Raw:   modbustcp.FormatHex(tail),
			Value: "缺少结束符 CR LF (0x0D 0x0A)",
		})
		return fmt.Sprintf("ASCII 帧缺少结束符 CR LF (%d 字符)", len(raw)), fields, true
	}

	body := raw[1 : len(raw)-2]
	if len(body)%2 != 0 {
		fields = append(fields,
			core.FieldDetail{Name: "ASCII.HexBody", Raw: FormatASCIIPreview(body), Value: fmt.Sprintf("奇数长度 %d 字符，无法按字节解码", len(body))},
			core.FieldDetail{Name: "ASCII.End", Raw: "0D 0A", Value: "CR LF (结束符)"},
		)
		return fmt.Sprintf("ASCII 帧十六进制载荷为奇数长度 (%d 字符)", len(body)), fields, true
	}

	bin := make([]byte, len(body)/2)
	hasLower := false
	for i := 0; i < len(bin); i++ {
		hi, l1, ok1 := fromHexNibble(body[i*2])
		if !ok1 {
			fields = append(fields,
				core.FieldDetail{Name: "ASCII.HexBody", Raw: fmt.Sprintf("%02X", body[i*2]), Value: fmt.Sprintf("偏移 %d 含非法十六进制字符 '%s'", 1+i*2, FormatASCIIPreview(body[i*2:i*2+1]))},
				core.FieldDetail{Name: "ASCII.End", Raw: "0D 0A", Value: "CR LF (结束符)"},
			)
			return fmt.Sprintf("ASCII 帧含非法十六进制字符 (偏移 %d)", 1+i*2), fields, true
		}
		lo, l2, ok2 := fromHexNibble(body[i*2+1])
		if !ok2 {
			fields = append(fields,
				core.FieldDetail{Name: "ASCII.HexBody", Raw: fmt.Sprintf("%02X", body[i*2+1]), Value: fmt.Sprintf("偏移 %d 含非法十六进制字符 '%s'", 2+i*2, FormatASCIIPreview(body[i*2+1:i*2+2]))},
				core.FieldDetail{Name: "ASCII.End", Raw: "0D 0A", Value: "CR LF (结束符)"},
			)
			return fmt.Sprintf("ASCII 帧含非法十六进制字符 (偏移 %d)", 2+i*2), fields, true
		}
		if l1 || l2 {
			hasLower = true
		}
		bin[i] = (hi << 4) | lo
	}

	if hasLower {
		fields = append(fields, core.FieldDetail{
			Name:  "ASCII.Case",
			Raw:   "a-f",
			Value: "警告: 含小写十六进制字符（规范建议大写 0-9, A-F）",
		})
	}

	if len(bin) < 3 {
		fields = append(fields,
			core.FieldDetail{Name: "ASCII.HexBody", Raw: modbustcp.FormatHex(bin), Value: fmt.Sprintf("解码仅 %d 字节 (< 3B: 至少需 SlaveAddr + FC + LRC)", len(bin))},
			core.FieldDetail{Name: "ASCII.End", Raw: "0D 0A", Value: "CR LF (结束符)"},
		)
		return fmt.Sprintf("ASCII 帧过短 (%d 字符 < 9)", len(raw)), fields, true
	}

	addr := bin[0]
	pdu := bin[1 : len(bin)-1]
	lrc := bin[len(bin)-1]
	calc := LRC(bin[:len(bin)-1])
	lrcOK := lrc == calc

	addrDesc := fmt.Sprintf("从站 %d", addr)
	if addr == 0 {
		addrDesc = "0 (广播地址, 写操作无应答)"
	} else if addr >= 248 {
		addrDesc = fmt.Sprintf("%d (保留地址)", addr)
	}
	fields = append(fields, core.FieldDetail{
		Name:  "ASCII.SlaveAddr",
		Raw:   fmt.Sprintf("%02X (%q)", addr, string(body[0:2])),
		Value: addrDesc,
	})

	fc := pdu[0]
	fields = append(fields, core.FieldDetail{
		Name:  "PDU.FunctionCode",
		Raw:   fmt.Sprintf("%02X", fc),
		Value: serialFCName(fc),
	})

	isErr := !lrcOK
	var sum string
	switch {
	case fc&0x80 != 0:
		isErr = true
		if len(pdu) >= 2 {
			code := pdu[1]
			fields = append(fields, core.FieldDetail{
				Name:  "PDU.ExceptionCode",
				Raw:   fmt.Sprintf("%02X", code),
				Value: modbustcp.ExceptionCodeName(code),
			})
			sum = fmt.Sprintf("异常应答 FC=0x%02X 码=0x%02X (%s)", fc, code, modbustcp.ExceptionCodeName(code))
		} else {
			sum = fmt.Sprintf("异常应答 FC=0x%02X (缺少异常码)", fc)
		}
	case fc == FCReadExceptionStatus:
		sum, fields = describeReadExcStatus(pdu, isRequest, fields)
	case fc == FCDiagnostics:
		sum, fields = describeDiagnostics(pdu, fields)
	case fc == FCGetCommEventCounter:
		sum, fields = describeCommEventCounter(pdu, isRequest, fields)
	case fc == FCReportServerID:
		sum, fields = describeReportServerID(pdu, isRequest, fields)
	default:
		adu := modbustcp.ADU{UnitID: addr, PDU: pdu}
		s, tcpFields, tcpErr := modbustcp.DescribeADU(adu, isRequest)
		sum = s
		if tcpErr {
			isErr = true
		}
		for _, f := range tcpFields {
			if strings.HasPrefix(f.Name, "MBAP.") || f.Name == "PDU.FunctionCode" {
				continue
			}
			fields = append(fields, f)
		}
	}

	lrcASCII := string(body[len(body)-2:])
	lrcVal := fmt.Sprintf("校验通过 (0x%02X)", lrc)
	if !lrcOK {
		lrcVal = fmt.Sprintf("校验失败! 帧=0x%02X 计算=0x%02X", lrc, calc)
		sum = "[LRC错误] " + sum
	}
	if hasLower {
		sum = "[含小写HEX] " + sum
	}
	fields = append(fields,
		core.FieldDetail{Name: "ASCII.LRC", Raw: fmt.Sprintf("%02X (%q)", lrc, lrcASCII), Value: lrcVal},
		core.FieldDetail{Name: "ASCII.End", Raw: "0D 0A", Value: "CR LF (结束符)"},
	)
	return sum, fields, isErr
}

func serialFCName(fc byte) string {
	base := fc & 0x7F
	switch base {
	case FCReadExceptionStatus:
		if fc&0x80 != 0 {
			return "读异常状态 [异常]"
		}
		return "读异常状态"
	case FCDiagnostics:
		if fc&0x80 != 0 {
			return "串口诊断 [异常]"
		}
		return "串口诊断"
	case FCGetCommEventCounter:
		if fc&0x80 != 0 {
			return "获取通信事件计数 [异常]"
		}
		return "获取通信事件计数"
	case FCReportServerID:
		if fc&0x80 != 0 {
			return "报告从站ID [异常]"
		}
		return "报告从站ID"
	default:
		return modbustcp.FunctionCodeName(fc)
	}
}

func describeReadExcStatus(pdu []byte, isReq bool, fields []core.FieldDetail) (string, []core.FieldDetail) {
	if isReq || len(pdu) < 2 {
		return "读异常状态 (0x07)", fields
	}
	fields = append(fields, core.FieldDetail{
		Name:  "OutputData",
		Raw:   fmt.Sprintf("%02X", pdu[1]),
		Value: fmt.Sprintf("状态字节 0b%08b", pdu[1]),
	})
	return fmt.Sprintf("读异常状态应答 = 0x%02X", pdu[1]), fields
}

func diagSubName(sub uint16) string {
	switch sub {
	case DiagReturnQueryData:
		return "回环查询数据 (0x0000)"
	case DiagClearCounters:
		return "清除计数器 (0x000A)"
	case DiagBusMessageCount:
		return "总线消息计数 (0x000B)"
	case DiagBusCommErrorCount:
		return "总线通信错误计数 (0x000C)"
	case DiagBusExceptionCount:
		return "总线异常响应计数 (0x000D)"
	case DiagSlaveMessageCount:
		return "从站消息计数 (0x000E)"
	case DiagSlaveNoResponseCount:
		return "从站无应答计数 (0x000F)"
	default:
		return fmt.Sprintf("子功能 0x%04X", sub)
	}
}

func describeDiagnostics(pdu []byte, fields []core.FieldDetail) (string, []core.FieldDetail) {
	if len(pdu) < 5 {
		return "串口诊断 (0x08)", fields
	}
	sub := binary.BigEndian.Uint16(pdu[1:3])
	data := binary.BigEndian.Uint16(pdu[3:5])
	fields = append(fields,
		core.FieldDetail{Name: "SubFunction", Raw: modbustcp.FormatHex(pdu[1:3]), Value: diagSubName(sub)},
		core.FieldDetail{Name: "Data", Raw: modbustcp.FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d (0x%04X)", data, data)},
	)
	return fmt.Sprintf("诊断 %s data=0x%04X (%d)", diagSubName(sub), data, data), fields
}

func describeCommEventCounter(pdu []byte, isReq bool, fields []core.FieldDetail) (string, []core.FieldDetail) {
	if isReq || len(pdu) < 5 {
		return "获取通信事件计数 (0x0B)", fields
	}
	st := binary.BigEndian.Uint16(pdu[1:3])
	cnt := binary.BigEndian.Uint16(pdu[3:5])
	fields = append(fields,
		core.FieldDetail{Name: "Status", Raw: modbustcp.FormatHex(pdu[1:3]), Value: fmt.Sprintf("0x%04X", st)},
		core.FieldDetail{Name: "EventCount", Raw: modbustcp.FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d", cnt)},
	)
	return fmt.Sprintf("通信事件计数=%d (Status=0x%04X)", cnt, st), fields
}

func describeReportServerID(pdu []byte, isReq bool, fields []core.FieldDetail) (string, []core.FieldDetail) {
	if isReq || len(pdu) < 2 {
		return "报告从站ID (0x11)", fields
	}
	bc := int(pdu[1])
	body := pdu[2:]
	if bc < len(body) {
		body = body[:bc]
	}
	fields = append(fields, core.FieldDetail{Name: "ByteCount", Raw: fmt.Sprintf("%02X", bc), Value: fmt.Sprintf("%d 字节", bc)})
	if len(body) >= 2 {
		runInd := "OFF"
		if body[1] == 0xFF {
			runInd = "ON (0xFF)"
		}
		fields = append(fields,
			core.FieldDetail{Name: "ServerID", Raw: fmt.Sprintf("%02X", body[0]), Value: fmt.Sprintf("ID=%d", body[0])},
			core.FieldDetail{Name: "RunIndicator", Raw: fmt.Sprintf("%02X", body[1]), Value: runInd},
		)
		if len(body) > 2 {
			fields = append(fields, core.FieldDetail{Name: "AdditionalData", Raw: modbustcp.FormatHex(body[2:]), Value: string(body[2:])})
		}
		return fmt.Sprintf("从站ID=%d Run=%s %s", body[0], runInd, string(body[2:])), fields
	}
	return fmt.Sprintf("报告从站ID (%d B)", bc), fields
}
