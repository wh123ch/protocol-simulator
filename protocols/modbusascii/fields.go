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
		fmt.Fprintf(&b, core.Tr("...(共%d字符)", "...(%d chars total)"), len(raw))
	}
	return b.String()
}

// DescribeASCIIFrame decodes any Modbus-ASCII frame (valid or malformed) into summary + structured fields + isErr.
// Guaranteed to return non-empty Fields with non-empty Name for every call.
func DescribeASCIIFrame(raw []byte, isRequest bool) (string, []core.FieldDetail, bool) {
	if len(raw) == 0 {
		return core.Tr("空 ASCII 帧", "Empty ASCII frame"), []core.FieldDetail{{Name: "ASCII.Raw", Raw: "", Value: core.Tr("空报文", "Empty payload")}}, true
	}

	preview := FormatASCIIPreview(raw)
	fields := []core.FieldDetail{
		{Name: "ASCII.Frame", Raw: fmt.Sprintf(core.Tr("%d 字符", "%d chars"), len(raw)), Value: preview},
	}

	if raw[0] != ASCIIStartByte {
		fields = append(fields, core.FieldDetail{
			Name:  "ASCII.Start",
			Raw:   fmt.Sprintf("%02X", raw[0]),
			Value: fmt.Sprintf(core.Tr("非法起始符 0x%02X（规范要求 ':' / 0x3A）", "Invalid start byte 0x%02X (spec requires ':' / 0x3A)"), raw[0]),
		})
		return fmt.Sprintf(core.Tr("ASCII 帧缺少起始符 ':' (首字节=0x%02X)", "ASCII frame missing start ':' (first byte=0x%02X)"), raw[0]), fields, true
	}
	fields = append(fields, core.FieldDetail{
		Name:  "ASCII.Start",
		Raw:   "3A",
		Value: core.Tr(": (起始符)", ": (start char)"),
	})

	if len(raw) > MaxASCIIFrameLen {
		fields = append(fields, core.FieldDetail{
			Name:  "ASCII.Length",
			Raw:   fmt.Sprintf("%d", len(raw)),
			Value: fmt.Sprintf(core.Tr("超长: %d > %d 字符 (V1.02 §2.5.2.1)", "Too long: %d > %d chars (V1.02 §2.5.2.1)"), len(raw), MaxASCIIFrameLen),
		})
		return fmt.Sprintf(core.Tr("ASCII 帧超长 (%d > %d 字符)", "ASCII frame too long (%d > %d chars)"), len(raw), MaxASCIIFrameLen), fields, true
	}

	if len(raw) < 3 || raw[len(raw)-2] != ASCIIEndCR || raw[len(raw)-1] != ASCIIEndLF {
		tail := raw[len(raw)-1:]
		if len(raw) >= 2 {
			tail = raw[len(raw)-2:]
		}
		fields = append(fields, core.FieldDetail{
			Name:  "ASCII.End",
			Raw:   modbustcp.FormatHex(tail),
			Value: core.Tr("缺少结束符 CR LF (0x0D 0x0A)", "Missing CR LF (0x0D 0x0A) trailer"),
		})
		return fmt.Sprintf(core.Tr("ASCII 帧缺少结束符 CR LF (%d 字符)", "ASCII frame missing CR LF (%d chars)"), len(raw)), fields, true
	}

	body := raw[1 : len(raw)-2]
	if len(body)%2 != 0 {
		fields = append(fields,
			core.FieldDetail{Name: "ASCII.HexBody", Raw: FormatASCIIPreview(body), Value: fmt.Sprintf(core.Tr("奇数长度 %d 字符，无法按字节解码", "Odd length %d chars; cannot decode bytes"), len(body))},
			core.FieldDetail{Name: "ASCII.End", Raw: "0D 0A", Value: core.Tr("CR LF (结束符)", "CR LF (trailer)")},
		)
		return fmt.Sprintf(core.Tr("ASCII 帧十六进制载荷为奇数长度 (%d 字符)", "ASCII frame hex payload has odd length (%d chars)"), len(body)), fields, true
	}

	bin := make([]byte, len(body)/2)
	hasLower := false
	for i := 0; i < len(bin); i++ {
		hi, l1, ok1 := fromHexNibble(body[i*2])
		if !ok1 {
			fields = append(fields,
				core.FieldDetail{Name: "ASCII.HexBody", Raw: fmt.Sprintf("%02X", body[i*2]), Value: fmt.Sprintf(core.Tr("偏移 %d 含非法十六进制字符 '%s'", "Offset %d has invalid hex char '%s'"), 1+i*2, FormatASCIIPreview(body[i*2:i*2+1]))},
				core.FieldDetail{Name: "ASCII.End", Raw: "0D 0A", Value: core.Tr("CR LF (结束符)", "CR LF (trailer)")},
			)
			return fmt.Sprintf(core.Tr("ASCII 帧含非法十六进制字符 (偏移 %d)", "ASCII frame has invalid hex char (offset %d)"), 1+i*2), fields, true
		}
		lo, l2, ok2 := fromHexNibble(body[i*2+1])
		if !ok2 {
			fields = append(fields,
				core.FieldDetail{Name: "ASCII.HexBody", Raw: fmt.Sprintf("%02X", body[i*2+1]), Value: fmt.Sprintf(core.Tr("偏移 %d 含非法十六进制字符 '%s'", "Offset %d has invalid hex char '%s'"), 2+i*2, FormatASCIIPreview(body[i*2+1:i*2+2]))},
				core.FieldDetail{Name: "ASCII.End", Raw: "0D 0A", Value: core.Tr("CR LF (结束符)", "CR LF (trailer)")},
			)
			return fmt.Sprintf(core.Tr("ASCII 帧含非法十六进制字符 (偏移 %d)", "ASCII frame has invalid hex char (offset %d)"), 2+i*2), fields, true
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
			Value: core.Tr("警告: 含小写十六进制字符（规范建议大写 0-9, A-F）", "Warning: contains lowercase hex chars (spec recommends uppercase 0-9, A-F)"),
		})
	}

	if len(bin) < 3 {
		fields = append(fields,
			core.FieldDetail{Name: "ASCII.HexBody", Raw: modbustcp.FormatHex(bin), Value: fmt.Sprintf(core.Tr("解码仅 %d 字节 (< 3B: 至少需 SlaveAddr + FC + LRC)", "Decoded only %d bytes (< 3B: requires SlaveAddr + FC + LRC)"), len(bin))},
			core.FieldDetail{Name: "ASCII.End", Raw: "0D 0A", Value: core.Tr("CR LF (结束符)", "CR LF (trailer)")},
		)
		return fmt.Sprintf(core.Tr("ASCII 帧过短 (%d 字符 < 9)", "ASCII frame too short (%d chars < 9)"), len(raw)), fields, true
	}

	addr := bin[0]
	pdu := bin[1 : len(bin)-1]
	lrc := bin[len(bin)-1]
	calc := LRC(bin[:len(bin)-1])
	lrcOK := lrc == calc

	addrDesc := fmt.Sprintf(core.Tr("从站 %d", "Slave %d"), addr)
	if addr == 0 {
		addrDesc = core.Tr("0 (广播地址, 写操作无应答)", "0 (broadcast address, no reply to writes)")
	} else if addr >= 248 {
		addrDesc = fmt.Sprintf(core.Tr("%d (保留地址)", "%d (reserved address)"), addr)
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
			sum = fmt.Sprintf(core.Tr("异常应答 FC=0x%02X 码=0x%02X (%s)", "Exception response FC=0x%02X code=0x%02X (%s)"), fc, code, modbustcp.ExceptionCodeName(code))
		} else {
			sum = fmt.Sprintf(core.Tr("异常应答 FC=0x%02X (缺少异常码)", "Exception response FC=0x%02X (missing exception code)"), fc)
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
	lrcVal := fmt.Sprintf(core.Tr("校验通过 (0x%02X)", "Valid (0x%02X)"), lrc)
	if !lrcOK {
		lrcVal = fmt.Sprintf(core.Tr("校验失败! 帧=0x%02X 计算=0x%02X", "Failed! frame=0x%02X calc=0x%02X"), lrc, calc)
		sum = core.Tr("[LRC错误] ", "[LRC Error] ") + sum
	}
	if hasLower {
		sum = core.Tr("[含小写HEX] ", "[Lowercase HEX] ") + sum
	}
	fields = append(fields,
		core.FieldDetail{Name: "ASCII.LRC", Raw: fmt.Sprintf("%02X (%q)", lrc, lrcASCII), Value: lrcVal},
		core.FieldDetail{Name: "ASCII.End", Raw: "0D 0A", Value: core.Tr("CR LF (结束符)", "CR LF (trailer)")},
	)
	return sum, fields, isErr
}

func serialFCName(fc byte) string {
	base := fc & 0x7F
	switch base {
	case FCReadExceptionStatus:
		if fc&0x80 != 0 {
			return core.Tr("读异常状态 [异常]", "Read Exception Status [Exception]")
		}
		return core.Tr("读异常状态", "Read Exception Status")
	case FCDiagnostics:
		if fc&0x80 != 0 {
			return core.Tr("串口诊断 [异常]", "Diagnostics [Exception]")
		}
		return core.Tr("串口诊断", "Diagnostics")
	case FCGetCommEventCounter:
		if fc&0x80 != 0 {
			return core.Tr("获取通信事件计数 [异常]", "Get Comm Event Counter [Exception]")
		}
		return core.Tr("获取通信事件计数", "Get Comm Event Counter")
	case FCReportServerID:
		if fc&0x80 != 0 {
			return core.Tr("报告从站ID [异常]", "Report Server ID [Exception]")
		}
		return core.Tr("报告从站ID", "Report Server ID")
	default:
		return modbustcp.FunctionCodeName(fc)
	}
}

func describeReadExcStatus(pdu []byte, isReq bool, fields []core.FieldDetail) (string, []core.FieldDetail) {
	if isReq || len(pdu) < 2 {
		return core.Tr("读异常状态 (0x07)", "Read Exception Status (0x07)"), fields
	}
	fields = append(fields, core.FieldDetail{
		Name:  "OutputData",
		Raw:   fmt.Sprintf("%02X", pdu[1]),
		Value: fmt.Sprintf(core.Tr("状态字节 0b%08b", "Status byte 0b%08b"), pdu[1]),
	})
	return fmt.Sprintf(core.Tr("读异常状态应答 = 0x%02X", "Read Exception Status resp = 0x%02X"), pdu[1]), fields
}

func diagSubName(sub uint16) string {
	switch sub {
	case DiagReturnQueryData:
		return core.Tr("回环查询数据 (0x0000)", "Return Query Data (0x0000)")
	case DiagClearCounters:
		return core.Tr("清除计数器 (0x000A)", "Clear Counters (0x000A)")
	case DiagBusMessageCount:
		return core.Tr("总线消息计数 (0x000B)", "Bus Message Count (0x000B)")
	case DiagBusCommErrorCount:
		return core.Tr("总线通信错误计数 (0x000C)", "Bus Comm Error Count (0x000C)")
	case DiagBusExceptionCount:
		return core.Tr("总线异常响应计数 (0x000D)", "Bus Exception Error Count (0x000D)")
	case DiagSlaveMessageCount:
		return core.Tr("从站消息计数 (0x000E)", "Slave Message Count (0x000E)")
	case DiagSlaveNoResponseCount:
		return core.Tr("从站无应答计数 (0x000F)", "Slave No Response Count (0x000F)")
	default:
		return fmt.Sprintf(core.Tr("子功能 0x%04X", "Sub-function 0x%04X"), sub)
	}
}

func describeDiagnostics(pdu []byte, fields []core.FieldDetail) (string, []core.FieldDetail) {
	if len(pdu) < 5 {
		return core.Tr("串口诊断 (0x08)", "Diagnostics (0x08)"), fields
	}
	sub := binary.BigEndian.Uint16(pdu[1:3])
	data := binary.BigEndian.Uint16(pdu[3:5])
	fields = append(fields,
		core.FieldDetail{Name: "SubFunction", Raw: modbustcp.FormatHex(pdu[1:3]), Value: diagSubName(sub)},
		core.FieldDetail{Name: "Data", Raw: modbustcp.FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d (0x%04X)", data, data)},
	)
	return fmt.Sprintf(core.Tr("诊断 %s data=0x%04X (%d)", "Diagnostics %s data=0x%04X (%d)"), diagSubName(sub), data, data), fields
}

func describeCommEventCounter(pdu []byte, isReq bool, fields []core.FieldDetail) (string, []core.FieldDetail) {
	if isReq || len(pdu) < 5 {
		return core.Tr("获取通信事件计数 (0x0B)", "Get Comm Event Counter (0x0B)"), fields
	}
	st := binary.BigEndian.Uint16(pdu[1:3])
	cnt := binary.BigEndian.Uint16(pdu[3:5])
	fields = append(fields,
		core.FieldDetail{Name: "Status", Raw: modbustcp.FormatHex(pdu[1:3]), Value: fmt.Sprintf("0x%04X", st)},
		core.FieldDetail{Name: "EventCount", Raw: modbustcp.FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d", cnt)},
	)
	return fmt.Sprintf(core.Tr("通信事件计数=%d (Status=0x%04X)", "Comm Event Count=%d (Status=0x%04X)"), cnt, st), fields
}

func describeReportServerID(pdu []byte, isReq bool, fields []core.FieldDetail) (string, []core.FieldDetail) {
	if isReq || len(pdu) < 2 {
		return core.Tr("报告从站ID (0x11)", "Report Server ID (0x11)"), fields
	}
	bc := int(pdu[1])
	body := pdu[2:]
	if bc < len(body) {
		body = body[:bc]
	}
	fields = append(fields, core.FieldDetail{Name: "ByteCount", Raw: fmt.Sprintf("%02X", bc), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), bc)})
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
		return fmt.Sprintf(core.Tr("从站ID=%d Run=%s %s", "ServerID=%d Run=%s %s"), body[0], runInd, string(body[2:])), fields
	}
	return fmt.Sprintf(core.Tr("报告从站ID (%d B)", "Report Server ID (%d B)"), bc), fields
}
