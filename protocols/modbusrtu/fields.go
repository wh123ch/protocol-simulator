package modbusrtu

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
	"protosim/protocols/modbustcp"
)

// DescribeRTUFrame decodes a raw Modbus-RTU frame into summary + structured fields + isErr.
// Guaranteed to return non-empty Fields for any frame (including short/bad-CRC frames).
func DescribeRTUFrame(raw []byte, isRequest bool) (string, []core.FieldDetail, bool) {
	if len(raw) == 0 {
		return "空 RTU 帧", []core.FieldDetail{{Name: "Raw", Raw: "", Value: "空报文"}}, true
	}
	if len(raw) < MinRTUFrameLen {
		return fmt.Sprintf("RTU 帧过短 (%d B)", len(raw)), []core.FieldDetail{
			{Name: "RTU.Raw", Raw: modbustcp.FormatHex(raw), Value: fmt.Sprintf("长度不足 4 字节 (实际 %d B)", len(raw))},
		}, true
	}

	addr := raw[0]
	pdu := raw[1 : len(raw)-2]
	crc := binary.LittleEndian.Uint16(raw[len(raw)-2:])
	calc := CRC16Modbus(raw[:len(raw)-2])
	crcOK := crc == calc

	addrDesc := fmt.Sprintf("从站 %d", addr)
	if addr == 0 {
		addrDesc = "0 (广播地址, 写操作无应答)"
	} else if addr >= 248 {
		addrDesc = fmt.Sprintf("%d (保留地址)", addr)
	}

	fields := []core.FieldDetail{
		{Name: "RTU.SlaveAddr", Raw: fmt.Sprintf("%02X", addr), Value: addrDesc},
	}

	sum := ""
	isErr := !crcOK

	if len(pdu) > 0 {
		fc := pdu[0]
		fields = append(fields, core.FieldDetail{
			Name:  "PDU.FunctionCode",
			Raw:   fmt.Sprintf("%02X", fc),
			Value: serialFCName(fc),
		})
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
			// Reuse modbustcp.DescribeADU for standard public Modbus PDU fields (skipping MBAP rows).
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
	} else {
		sum = "空 PDU"
		isErr = true
	}

	crcLabel := fmt.Sprintf("校验通过 (0x%04X)", crc)
	if !crcOK {
		crcLabel = fmt.Sprintf("校验失败! 帧=0x%04X 计算=0x%04X", crc, calc)
		sum = "[CRC错误] " + sum
	}
	fields = append(fields, core.FieldDetail{
		Name:  "RTU.CRC16",
		Raw:   modbustcp.FormatHex(raw[len(raw)-2:]),
		Value: crcLabel,
	})
	return sum, fields, isErr
}

func serialFCName(fc byte) string {
	base := fc & 0x7F
	switch base {
	case FCReadExceptionStatus:
		name := "读异常状态"
		if fc&0x80 != 0 {
			return name + " [异常]"
		}
		return name
	case FCDiagnostics:
		name := "串口诊断"
		if fc&0x80 != 0 {
			return name + " [异常]"
		}
		return name
	case FCGetCommEventCounter:
		name := "获取通信事件计数"
		if fc&0x80 != 0 {
			return name + " [异常]"
		}
		return name
	case FCReportServerID:
		name := "报告从站ID"
		if fc&0x80 != 0 {
			return name + " [异常]"
		}
		return name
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
