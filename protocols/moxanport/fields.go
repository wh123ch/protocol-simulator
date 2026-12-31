package moxanport

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

func onOff(b byte) string {
	if b != 0 {
		return core.Tr("1 (置高/启用)", "1 (On/Assert)")
	}
	return core.Tr("0 (置低/禁用)", "0 (Off/Deassert)")
}

// DescribeRequestFields builds non-empty field-by-field descriptions for a client->server ASPP request.
func DescribeRequestFields(f *ASPPFrame) []core.FieldDetail {
	if f == nil {
		return []core.FieldDetail{{Name: "Frame", Raw: "", Value: core.Tr("空帧", "Empty frame")}}
	}
	fields := []core.FieldDetail{
		{Name: "Channel", Raw: "CMD", Value: core.Tr("ASPP 控制通道", "ASPP Command Channel")},
		{Name: "Command", Raw: fmt.Sprintf("0x%02X", f.Cmd), Value: CmdName(f.Cmd)},
		{Name: "Length", Raw: fmt.Sprintf("0x%02X", len(f.Payload)), Value: fmt.Sprintf("%d B", len(f.Payload))},
	}
	p := f.Payload
	switch f.Cmd {
	case CmdPortInit:
		if len(p) >= 8 {
			baudLabel := fmt.Sprintf(core.Tr("自定义 (0x%02X，后续发 SETBAUD)", "Custom (0x%02X, followed by SETBAUD)"), p[0])
			if rate, ok := IndexToBaudRate(p[0]); ok {
				baudLabel = fmt.Sprintf("%d bps", rate)
			}
			db, par, sb := DecodeMode(p[1])
			fields = append(fields,
				core.FieldDetail{Name: "BaudIndex", Raw: fmt.Sprintf("0x%02X", p[0]), Value: baudLabel},
				core.FieldDetail{Name: "Mode", Raw: fmt.Sprintf("0x%02X", p[1]), Value: fmt.Sprintf("%d%s%s", db, par, sb)},
				core.FieldDetail{Name: "DTR", Raw: fmt.Sprintf("0x%02X", p[2]), Value: onOff(p[2])},
				core.FieldDetail{Name: "RTS", Raw: fmt.Sprintf("0x%02X", p[3]), Value: onOff(p[3])},
				core.FieldDetail{Name: "HWFlowCTS", Raw: fmt.Sprintf("0x%02X", p[4]), Value: onOff(p[4])},
				core.FieldDetail{Name: "HWFlowDSR", Raw: fmt.Sprintf("0x%02X", p[5]), Value: onOff(p[5])},
				core.FieldDetail{Name: "IXON", Raw: fmt.Sprintf("0x%02X", p[6]), Value: onOff(p[6])},
				core.FieldDetail{Name: "IXOFF", Raw: fmt.Sprintf("0x%02X", p[7]), Value: onOff(p[7])},
			)
		}
	case CmdIOCTL:
		if len(p) >= 2 {
			baudLabel := fmt.Sprintf("0x%02X", p[0])
			if rate, ok := IndexToBaudRate(p[0]); ok {
				baudLabel = fmt.Sprintf("%d bps", rate)
			}
			db, par, sb := DecodeMode(p[1])
			fields = append(fields,
				core.FieldDetail{Name: "BaudIndex", Raw: fmt.Sprintf("0x%02X", p[0]), Value: baudLabel},
				core.FieldDetail{Name: "Mode", Raw: fmt.Sprintf("0x%02X", p[1]), Value: fmt.Sprintf("%d%s%s", db, par, sb)},
			)
		}
	case CmdFlowCtrl:
		if len(p) >= 4 {
			fields = append(fields,
				core.FieldDetail{Name: "HWFlowCTS", Raw: fmt.Sprintf("0x%02X", p[0]), Value: onOff(p[0])},
				core.FieldDetail{Name: "HWFlowDSR", Raw: fmt.Sprintf("0x%02X", p[1]), Value: onOff(p[1])},
				core.FieldDetail{Name: "IXON", Raw: fmt.Sprintf("0x%02X", p[2]), Value: onOff(p[2])},
				core.FieldDetail{Name: "IXOFF", Raw: fmt.Sprintf("0x%02X", p[3]), Value: onOff(p[3])},
			)
		}
	case CmdLineCtrl:
		if len(p) >= 2 {
			fields = append(fields,
				core.FieldDetail{Name: "DTR", Raw: fmt.Sprintf("0x%02X", p[0]), Value: onOff(p[0])},
				core.FieldDetail{Name: "RTS", Raw: fmt.Sprintf("0x%02X", p[1]), Value: onOff(p[1])},
			)
		}
	case CmdFlush:
		if len(p) >= 1 {
			fields = append(fields, core.FieldDetail{Name: "FlushMode", Raw: fmt.Sprintf("0x%02X", p[0]), Value: FlushModeName(p[0])})
		}
	case CmdSetBaud:
		if len(p) >= 4 {
			baud := binary.LittleEndian.Uint32(p[0:4])
			fields = append(fields, core.FieldDetail{Name: "BaudRate(LE32)", Raw: core.FormatHexBytes(p[0:4]), Value: fmt.Sprintf("%d bps", baud)})
		}
	case CmdXonXoff:
		if len(p) >= 2 {
			fields = append(fields,
				core.FieldDetail{Name: "XON(VSTART)", Raw: fmt.Sprintf("0x%02X", p[0]), Value: fmt.Sprintf("ASCII %d", p[0])},
				core.FieldDetail{Name: "XOFF(VSTOP)", Raw: fmt.Sprintf("0x%02X", p[1]), Value: fmt.Sprintf("ASCII %d", p[1])},
			)
		}
	case CmdWaitOQueue:
		if len(p) >= 4 {
			tout := binary.LittleEndian.Uint32(p[0:4])
			fields = append(fields, core.FieldDetail{Name: "Timeout(LE32)", Raw: core.FormatHexBytes(p[0:4]), Value: fmt.Sprintf("%d (ticks/ms)", tout)})
		}
	case CmdTxFIFO:
		if len(p) >= 1 {
			fields = append(fields, core.FieldDetail{Name: "TxFIFO", Raw: fmt.Sprintf("0x%02X", p[0]), Value: fmt.Sprintf("%d B", p[0])})
		}
	case CmdPolling, CmdAlive:
		if len(p) >= 1 {
			fields = append(fields, core.FieldDetail{Name: "Seq", Raw: fmt.Sprintf("0x%02X", p[0]), Value: fmt.Sprintf("%d", p[0])})
		}
	default:
		if len(p) > 0 {
			fields = append(fields, core.FieldDetail{Name: "Payload", Raw: core.FormatHexBytes(p), Value: fmt.Sprintf("%d B", len(p))})
		}
	}
	return fields
}

// DescribeResponseFields builds non-empty field-by-field descriptions for a server->client ASPP packet.
func DescribeResponseFields(f *ASPPFrame) []core.FieldDetail {
	if f == nil {
		return []core.FieldDetail{{Name: "Frame", Raw: "", Value: core.Tr("空帧", "Empty frame")}}
	}
	fields := []core.FieldDetail{
		{Name: "Channel", Raw: "CMD", Value: core.Tr("ASPP 控制通道", "ASPP Command Channel")},
		{Name: "Command", Raw: fmt.Sprintf("0x%02X", f.Cmd), Value: CmdName(f.Cmd)},
	}
	raw := f.Raw
	switch f.Cmd {
	case CmdPortInit, CmdLStatus:
		if len(raw) >= 5 {
			fields = append(fields, core.FieldDetail{Name: "Length", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: fmt.Sprintf("%d B", raw[1])})
			if raw[2] == 0xFF && raw[3] == 0xFF && raw[4] == 0xFF {
				fields = append(fields, core.FieldDetail{Name: "Status", Raw: "FF FF FF", Value: core.Tr("无效波特率", "Invalid baud rate")})
			} else {
				fields = append(fields,
					core.FieldDetail{Name: "DSR", Raw: fmt.Sprintf("0x%02X", raw[2]), Value: onOff(raw[2])},
					core.FieldDetail{Name: "CTS", Raw: fmt.Sprintf("0x%02X", raw[3]), Value: onOff(raw[3])},
					core.FieldDetail{Name: "DCD", Raw: fmt.Sprintf("0x%02X", raw[4]), Value: onOff(raw[4])},
				)
			}
		}
	case CmdNotify:
		if len(raw) >= 4 {
			fields = append(fields,
				core.FieldDetail{Name: "EventMask", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: DescribeNotifyEvents(raw[1])},
				core.FieldDetail{Name: "MSR", Raw: fmt.Sprintf("0x%02X", raw[2]), Value: DescribeMSR(raw[2])},
				core.FieldDetail{Name: "LSR", Raw: fmt.Sprintf("0x%02X", raw[3]), Value: fmt.Sprintf("0x%02X", raw[3])},
			)
		}
	case CmdIQueue, CmdOQueue, CmdWaitOQueue:
		if len(raw) >= 4 {
			val := binary.LittleEndian.Uint16(raw[2:4])
			valDesc := fmt.Sprintf("%d B", val)
			if f.Cmd == CmdWaitOQueue && raw[3] > 0 {
				quirk := int(raw[3])*16 + int(raw[2])
				valDesc = fmt.Sprintf(core.Tr("%d B (LE16; npreal2.c:3608 按 hi*16+lo=%d)", "%d B (LE16; npreal2.c:3608 computes hi*16+lo=%d)"), val, quirk)
			}
			fields = append(fields,
				core.FieldDetail{Name: "Length", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: fmt.Sprintf("%d B", raw[1])},
				core.FieldDetail{Name: "QueueBytes", Raw: core.FormatHexBytes(raw[2:4]), Value: valDesc},
			)
		}
	case CmdPolling, CmdAlive:
		if len(raw) >= 3 {
			fields = append(fields,
				core.FieldDetail{Name: "Length", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: fmt.Sprintf("%d B", raw[1])},
				core.FieldDetail{Name: "Seq", Raw: fmt.Sprintf("0x%02X", raw[2]), Value: fmt.Sprintf("%d", raw[2])},
			)
		}
	default:
		if len(raw) >= 3 && raw[1] == 'O' && raw[2] == 'K' {
			fields = append(fields, core.FieldDetail{Name: "Result", Raw: "4F 4B", Value: "OK"})
		} else if len(raw) > 1 {
			fields = append(fields, core.FieldDetail{Name: "Payload", Raw: core.FormatHexBytes(raw[1:]), Value: fmt.Sprintf("%d B", len(raw)-1)})
		}
	}
	return fields
}

// DescribeDataFields builds non-empty field-by-field descriptions for transparent serial Data port bytes.
func DescribeDataFields(data []byte, note string) []core.FieldDetail {
	fields := []core.FieldDetail{
		{Name: "Channel", Raw: "DATA", Value: core.Tr("透明串口数据通道", "Transparent Serial Data Channel")},
		{Name: "Length", Raw: fmt.Sprintf("%d", len(data)), Value: fmt.Sprintf("%d B", len(data))},
		{Name: "Text", Raw: core.FormatHexBytes(limitBytes(data, 64)), Value: SanitizeText(limitBytes(data, 128))},
	}
	if note != "" {
		fields = append(fields, core.FieldDetail{Name: "Mode", Raw: "MODE", Value: note})
	}
	return fields
}

func limitBytes(b []byte, max int) []byte {
	if len(b) <= max {
		return b
	}
	return b[:max]
}
