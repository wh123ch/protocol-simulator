package canopen

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
	"protosim/protocols/can"
)

// DescribeFrameFields decomposes any 11-bit CANopen frame by pre-defined COB-ID.
func DescribeFrameFields(f can.Frame, slcanRaw string) []core.FieldDetail {
	if f.IsErr || f.IsExt {
		return can.DescribeFrameFields(f, slcanRaw)
	}
	fc := (f.ID >> 7) & 0x0F
	nid := f.ID & 0x7F
	fields := []core.FieldDetail{
		{Name: "COB-ID", Raw: fmt.Sprintf("0x%03X", f.ID), Value: fmt.Sprintf("FuncCode=0x%X NodeID=%d", fc, nid)},
		{Name: "DLC / Data", Raw: formatHex(f.Data), Value: fmt.Sprintf("DLC=%d RTR=%v", f.DLC, f.IsRTR)},
	}
	if slcanRaw != "" {
		fields = append(fields, core.FieldDetail{Name: "SLCAN", Raw: slcanRaw, Value: "ASCII Classic CAN"})
	}
	switch {
	case f.ID == COBID_NMT && len(f.Data) >= 2:
		fields = append(fields,
			core.FieldDetail{Name: core.Tr("服务", "Service"), Value: "NMT Module Control"},
			core.FieldDetail{Name: core.Tr("命令", "Command"), Raw: fmt.Sprintf("0x%02X", f.Data[0]), Value: NMTCmdText(f.Data[0])},
			core.FieldDetail{Name: core.Tr("目标 Node-ID", "Target Node-ID"), Value: fmt.Sprintf(core.Tr("%d (0=全部)", "%d (0=All)"), f.Data[1])},
		)
	case f.ID == COBID_SYNC:
		val := core.Tr("同步广播 (无计数器)", "Sync broadcast (no counter)")
		if len(f.Data) >= 1 {
			val = fmt.Sprintf(core.Tr("同步广播 Counter=%d", "Sync broadcast Counter=%d"), f.Data[0])
		}
		fields = append(fields, core.FieldDetail{Name: core.Tr("服务", "Service"), Value: "SYNC — " + val})
	case f.ID == COBID_TIME && len(f.Data) >= 6:
		ms := binary.LittleEndian.Uint32(f.Data[0:4]) & 0x0FFFFFFF
		days := binary.LittleEndian.Uint16(f.Data[4:6])
		fields = append(fields, core.FieldDetail{Name: core.Tr("服务", "Service"), Value: fmt.Sprintf("TIME ms=%d days_since_1984=%d", ms, days)})
	case fc == 0x1 && nid > 0 && len(f.Data) >= 3:
		ec := binary.LittleEndian.Uint16(f.Data[0:2])
		fields = append(fields,
			core.FieldDetail{Name: core.Tr("服务", "Service"), Value: fmt.Sprintf("EMCY (Node %d)", nid)},
			core.FieldDetail{Name: "ErrorCode / ErrReg", Raw: fmt.Sprintf("0x%04X / 0x%02X", ec, f.Data[2]), Value: core.Tr("紧急故障报文", "Emergency fault frame")},
		)
	case fc == 0xE && nid > 0:
		if f.IsRTR {
			fields = append(fields, core.FieldDetail{Name: core.Tr("服务", "Service"), Value: fmt.Sprintf(core.Tr("Node Guarding RTR 请求 (Node %d)", "Node Guarding RTR request (Node %d)"), nid)})
		} else if len(f.Data) >= 1 {
			tog := (f.Data[0] & 0x80) != 0
			fields = append(fields,
				core.FieldDetail{Name: core.Tr("服务", "Service"), Value: fmt.Sprintf("Boot-up / Heartbeat / NG (Node %d)", nid)},
				core.FieldDetail{Name: core.Tr("状态 / Toggle", "State / Toggle"), Raw: fmt.Sprintf("0x%02X", f.Data[0]), Value: fmt.Sprintf("%s (toggle=%v)", NMTStateText(f.Data[0]), tog)},
			)
		}
	case (fc == 0xB || fc == 0xC) && len(f.Data) >= 1:
		role := "RSDO (C→S)"
		if fc == 0xB {
			role = "TSDO (S→C)"
		}
		cs := f.Data[0]
		fields = append(fields, core.FieldDetail{Name: core.Tr("服务", "Service"), Value: fmt.Sprintf("%s Node %d", role, nid)})
		fields = append(fields, core.FieldDetail{Name: "Command Specifier", Raw: fmt.Sprintf("0x%02X", cs), Value: fmt.Sprintf("cs_top=%d", cs>>5)})
		if cs == 0x80 && len(f.Data) == 8 {
			idx := binary.LittleEndian.Uint16(f.Data[1:3])
			code := binary.LittleEndian.Uint32(f.Data[4:8])
			fields = append(fields, core.FieldDetail{Name: "SDO Abort", Raw: fmt.Sprintf("0x%04X:%d", idx, f.Data[3]), Value: SDOAbortText(code)})
		} else if (cs>>5 == 1 || cs>>5 == 2 || cs>>5 == 3) && len(f.Data) >= 4 && fc == 0xC {
			idx := binary.LittleEndian.Uint16(f.Data[1:3])
			fields = append(fields, core.FieldDetail{Name: core.Tr("OD 目标", "OD Target"), Raw: fmt.Sprintf("0x%04X:%02X", idx, f.Data[3]), Value: "Index:SubIndex"})
		} else if fc == 0xB && (cs>>5 == 2 || cs>>5 == 3) && len(f.Data) >= 4 {
			idx := binary.LittleEndian.Uint16(f.Data[1:3])
			fields = append(fields, core.FieldDetail{Name: core.Tr("OD 目标", "OD Target"), Raw: fmt.Sprintf("0x%04X:%02X", idx, f.Data[3]), Value: "Index:SubIndex"})
		}
	case f.ID == COBID_LSS_M || f.ID == COBID_LSS_S:
		dir := "M→S"
		if f.ID == COBID_LSS_S {
			dir = "S→M"
		}
		cs := byte(0)
		if len(f.Data) > 0 {
			cs = f.Data[0]
		}
		fields = append(fields, core.FieldDetail{Name: core.Tr("服务", "Service"), Raw: fmt.Sprintf("0x%02X", cs), Value: fmt.Sprintf("CiA 305 LSS (%s)", dir)})
	case fc == 0x3 || fc == 0x5 || fc == 0x7 || fc == 0x9:
		fields = append(fields, core.FieldDetail{Name: core.Tr("服务", "Service"), Value: fmt.Sprintf("TPDO%d (Node %d)", (fc-1)/2, nid)})
	case fc == 0x4 || fc == 0x6 || fc == 0x8 || fc == 0xA:
		fields = append(fields, core.FieldDetail{Name: core.Tr("服务", "Service"), Value: fmt.Sprintf("RPDO%d (Node %d)", (fc-2)/2, nid)})
	}
	return fields
}
