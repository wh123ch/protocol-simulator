package profinetio

import (
	"fmt"

	"protosim/core"
)

// DescribeDCERPCFields decodes a connectionless DCE/RPC v4 PROFINET-IO PDU.
func DescribeDCERPCFields(raw []byte, status uint32, hasStatus bool) []core.FieldDetail {
	pkt, err := decodeDCERPC(raw)
	if err != nil {
		return []core.FieldDetail{{Name: "DCE/RPC", Raw: formatHex(raw), Value: err.Error()}}
	}
	ptName := fmt.Sprintf("Type=%d", pkt.PType)
	switch pkt.PType {
	case PTypeRequest:
		ptName = "Request (0)"
	case PTypeResponse:
		ptName = "Response (2)"
	case PTypeFault:
		ptName = "Fault (3)"
	}
	endian := "Big-Endian"
	if pkt.LittleEnd {
		endian = "Little-Endian"
	}
	out := []core.FieldDetail{
		{Name: "Version", Raw: fmt.Sprintf("0x%02X", DCERPCVersion), Value: "DCE/RPC v4"},
		{Name: "PacketType", Raw: fmt.Sprintf("0x%02X", pkt.PType), Value: ptName},
		{Name: "Encoding", Raw: fmt.Sprintf("LE=%t", pkt.LittleEnd), Value: endian},
		{Name: "ObjectUUID", Raw: formatUUID(pkt.ObjectUUID)[:13] + "...", Value: formatUUID(pkt.ObjectUUID)},
		{Name: "InterfaceUUID", Raw: formatUUID(pkt.IfaceUUID)[:13] + "...", Value: formatUUID(pkt.IfaceUUID)},
		{Name: "ActivityID", Raw: formatUUID(pkt.ActivityID)[:13] + "...", Value: formatUUID(pkt.ActivityID)},
		{Name: "SeqNum", Raw: fmt.Sprintf("0x%08X", pkt.SeqNum), Value: fmt.Sprintf("%d", pkt.SeqNum)},
		{Name: "OpNum", Raw: fmt.Sprintf("0x%04X", pkt.OpNum), Value: opName(pkt.OpNum)},
		{Name: "StubLen", Raw: fmt.Sprintf("%d B", len(pkt.Stub)), Value: fmt.Sprintf("PNIO Stub %d 字节", len(pkt.Stub))},
	}
	if hasStatus {
		out = append(out, core.FieldDetail{Name: "PNIOStatus", Raw: fmt.Sprintf("0x%08X", status), Value: statusText(status)})
	}
	return out
}

// DescribeRTFields decodes a simulated PROFINET-IO cyclic UDP RT frame.
func DescribeRTFields(f RTFrame) []core.FieldDetail {
	return []core.FieldDetail{
		{Name: "FrameID", Raw: fmt.Sprintf("0x%04X", RTFrameID), Value: "PROFINET RT 仿真帧"},
		{Name: "Slot/Subslot", Raw: fmt.Sprintf("%d/%d", f.Slot, f.Subslot), Value: fmt.Sprintf("槽位 %d 子槽位 %d", f.Slot, f.Subslot)},
		{Name: "CycleCounter", Raw: fmt.Sprintf("0x%04X", f.CycleCounter), Value: fmt.Sprintf("%d", f.CycleCounter)},
		{Name: "DataStatus", Raw: fmt.Sprintf("0x%02X", f.DataStatus), Value: "Valid/Run/OK 标志"},
		{Name: "IOPS/IOCS", Raw: fmt.Sprintf("%02X/%02X", f.IOPS, f.IOCS), Value: "Provider/Consumer 状态"},
		{Name: "Data", Raw: formatHex(f.Data), Value: fmt.Sprintf("%d 字节", len(f.Data))},
	}
}
