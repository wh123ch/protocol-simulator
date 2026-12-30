package telnet

import (
	"fmt"

	"protosim/core"
)

func DescribeCmdFields(cmd byte, raw []byte) []core.FieldDetail {
	return []core.FieldDetail{
		{Name: "IAC", Raw: "0xFF", Value: "Interpret As Command"},
		{Name: "Command", Raw: fmt.Sprintf("0x%02X", cmd), Value: CmdName(cmd)},
		{Name: "Length", Raw: fmt.Sprintf("%d", len(raw)), Value: fmt.Sprintf("%d B", len(raw))},
	}
}

func DescribeNegFields(cmd, opt byte, raw []byte) []core.FieldDetail {
	return []core.FieldDetail{
		{Name: "IAC", Raw: "0xFF", Value: "Interpret As Command"},
		{Name: "Command", Raw: fmt.Sprintf("0x%02X", cmd), Value: CmdName(cmd)},
		{Name: "Option", Raw: fmt.Sprintf("0x%02X", opt), Value: OptName(opt)},
		{Name: "Length", Raw: fmt.Sprintf("%d", len(raw)), Value: fmt.Sprintf("%d B", len(raw))},
	}
}

func DescribeSubnegFields(opt byte, payload, raw []byte) []core.FieldDetail {
	fields := []core.FieldDetail{
		{Name: "Command", Raw: "FF FA", Value: core.Tr("IAC SB (子协商开始)", "IAC SB (subnegotiation begin)")},
		{Name: "Option", Raw: fmt.Sprintf("0x%02X", opt), Value: OptName(opt)},
	}
	switch opt {
	case OptNAWS:
		if cols, rows, err := DecodeNAWS(payload); err == nil {
			fields = append(fields,
				core.FieldDetail{Name: "Cols", Raw: FormatHex(payload[0:2]), Value: fmt.Sprintf("%d", cols)},
				core.FieldDetail{Name: "Rows", Raw: FormatHex(payload[2:4]), Value: fmt.Sprintf("%d", rows)},
			)
		} else {
			fields = append(fields, core.FieldDetail{Name: "Payload", Raw: FormatHex(payload), Value: fmt.Sprintf("%d B", len(payload))})
		}
	case OptTTYPE:
		if q, name, err := DecodeTTYPE(payload); err == nil {
			qName := fmt.Sprintf("0x%02X", q)
			if q == TTYPESend {
				qName = "SEND (1)"
			} else if q == TTYPEIs {
				qName = "IS (0)"
			}
			fields = append(fields, core.FieldDetail{Name: "Qualifier", Raw: fmt.Sprintf("0x%02X", q), Value: qName})
			if q == TTYPEIs {
				fields = append(fields, core.FieldDetail{Name: "TermType", Raw: FormatHex([]byte(name)), Value: name})
			}
		} else {
			fields = append(fields, core.FieldDetail{Name: "Payload", Raw: FormatHex(payload), Value: fmt.Sprintf("%d B", len(payload))})
		}
	default:
		fields = append(fields, core.FieldDetail{Name: "Payload", Raw: FormatHex(payload), Value: fmt.Sprintf("%d B", len(payload))})
	}
	fields = append(fields, core.FieldDetail{Name: "End", Raw: "FF F0", Value: core.Tr("IAC SE (子协商结束)", "IAC SE (subnegotiation end)")})
	return fields
}

func DescribeDataFields(data []byte, masked bool) []core.FieldDetail {
	if masked {
		return []core.FieldDetail{
			{Name: "Type", Raw: "NVT", Value: core.Tr("密码数据 (已脱敏)", "Password data (redacted)")},
			{Name: "Content", Raw: "******", Value: core.Tr("已隐藏原始字节", "Raw bytes hidden")},
		}
	}
	return []core.FieldDetail{
		{Name: "Type", Raw: "NVT", Value: core.Tr("文本/数据载荷", "Text/data payload")},
		{Name: "Length", Raw: fmt.Sprintf("%d", len(data)), Value: fmt.Sprintf("%d B", len(data))},
		{Name: "Text", Raw: FormatHex(data), Value: SanitizePrintable(data)},
	}
}

func DescribeWireFields(raw []byte, masked bool) []core.FieldDetail {
	if masked {
		return DescribeDataFields(nil, true)
	}
	if len(raw) == 0 {
		return []core.FieldDetail{{Name: "Raw", Raw: "", Value: core.Tr("空报文", "Empty packet")}}
	}
	var p Parser
	events := p.Feed(raw)
	if len(events) == 1 {
		ev := events[0]
		switch ev.Type {
		case EventCmd:
			return DescribeCmdFields(ev.Cmd, ev.RawBytes)
		case EventNeg:
			return DescribeNegFields(ev.Cmd, ev.Option, ev.RawBytes)
		case EventSubneg:
			return DescribeSubnegFields(ev.Option, ev.Data, ev.RawBytes)
		case EventData:
			return DescribeDataFields(ev.Data, false)
		}
	}
	if len(events) == 0 {
		return DescribeDataFields(raw, false)
	}
	fields := []core.FieldDetail{
		{Name: "Elements", Raw: fmt.Sprintf("%d", len(events)), Value: fmt.Sprintf(core.Tr("包含 %d 个 Telnet 元素", "Contains %d Telnet elements"), len(events))},
	}
	for i, ev := range events {
		if i >= 6 {
			fields = append(fields, core.FieldDetail{Name: "More", Raw: fmt.Sprintf("+%d", len(events)-i), Value: core.Tr("其余元素省略", "Remaining elements omitted")})
			break
		}
		key := fmt.Sprintf("Item[%d]", i)
		switch ev.Type {
		case EventCmd:
			fields = append(fields, core.FieldDetail{Name: key, Raw: FormatHex(ev.RawBytes), Value: fmt.Sprintf("IAC %s", CmdName(ev.Cmd))})
		case EventNeg:
			fields = append(fields, core.FieldDetail{Name: key, Raw: FormatHex(ev.RawBytes), Value: fmt.Sprintf("IAC %s %s", CmdName(ev.Cmd), OptName(ev.Option))})
		case EventSubneg:
			fields = append(fields, core.FieldDetail{Name: key, Raw: FormatHex(ev.RawBytes), Value: fmt.Sprintf("IAC SB %s (%dB) IAC SE", OptName(ev.Option), len(ev.Data))})
		case EventData:
			fields = append(fields, core.FieldDetail{Name: key, Raw: FormatHex(ev.Data), Value: SanitizePrintable(ev.Data)})
		}
	}
	return fields
}
