package profinetio

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeDCERPCFields decodes DCE/RPC v4 header, NDR stub header, and nested PNIO blocks.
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
		{Name: "DRep", Raw: fmt.Sprintf("0x%02X", raw[4]), Value: endian},
		{Name: "ObjectUUID", Raw: formatUUID(pkt.ObjectUUID)[:13] + "...", Value: formatUUID(pkt.ObjectUUID)},
		{Name: "InterfaceUUID", Raw: formatUUID(pkt.IfaceUUID)[:13] + "...", Value: formatUUID(pkt.IfaceUUID)},
		{Name: "ActivityID", Raw: formatUUID(pkt.ActivityID)[:13] + "...", Value: formatUUID(pkt.ActivityID)},
		{Name: "SeqNum", Raw: fmt.Sprintf("0x%08X", pkt.SeqNum), Value: fmt.Sprintf("%d", pkt.SeqNum)},
		{Name: "OpNum", Raw: fmt.Sprintf("0x%04X", pkt.OpNum), Value: opName(pkt.OpNum)},
		{Name: "StubLen", Raw: fmt.Sprintf("%d B", len(pkt.Stub)), Value: fmt.Sprintf(core.Tr("PNIO Stub %d 字节", "PNIO Stub %d bytes"), len(pkt.Stub))},
	}
	if hasStatus {
		out = append(out, core.FieldDetail{Name: "PNIOStatus", Raw: fmt.Sprintf("0x%08X", status), Value: statusText(status)})
	}

	var pnioData []byte
	if len(pkt.Stub) >= 20 {
		bo := stubOrder(pkt.LittleEnd)
		if pkt.PType == PTypeResponse {
			st := bo.Uint32(pkt.Stub[0:4])
			actual := int(bo.Uint32(pkt.Stub[16:20]))
			if !hasStatus {
				out = append(out, core.FieldDetail{Name: "PNIOStatus", Raw: fmt.Sprintf("0x%08X", st), Value: statusText(st)})
			}
			out = append(out, core.FieldDetail{Name: "NDR.ArgsLength", Raw: fmt.Sprintf("%d", bo.Uint32(pkt.Stub[4:8])), Value: fmt.Sprintf("ActualCount=%d", actual)})
			if actual >= 0 && 20+actual <= len(pkt.Stub) {
				pnioData = pkt.Stub[20 : 20+actual]
			}
		} else {
			argsMax := bo.Uint32(pkt.Stub[0:4])
			actual := int(bo.Uint32(pkt.Stub[16:20]))
			out = append(out, core.FieldDetail{Name: "NDR.ArgsMax", Raw: fmt.Sprintf("%d", argsMax), Value: fmt.Sprintf("ActualCount=%d", actual)})
			if actual >= 0 && 20+actual <= len(pkt.Stub) {
				pnioData = pkt.Stub[20 : 20+actual]
			}
		}
	}

	for off := 0; off < len(pnioData); {
		bt, body, next, perr := parseBlock(pnioData[off:])
		if perr != nil {
			break
		}
		out = append(out, describeBlockField(bt, body))
		off += next
	}
	return out
}

func describeBlockField(bt uint16, body []byte) core.FieldDetail {
	switch bt {
	case BlkARBlockReq:
		ar, sk, name, err := decodeARBlockReq(body)
		if err == nil {
			return core.FieldDetail{Name: "Block ARBlockReq", Raw: fmt.Sprintf("0x%04X (%dB)", bt, len(body)), Value: fmt.Sprintf("AR=%s Key=%d Station=%s", formatUUID(ar)[:8], sk, name)}
		}
	case BlkARBlockRes:
		if len(body) >= 28 {
			var ar [16]byte
			copy(ar[:], body[2:18])
			sk := binary.BigEndian.Uint16(body[18:20])
			port := binary.BigEndian.Uint16(body[26:28])
			return core.FieldDetail{Name: "Block ARBlockRes", Raw: fmt.Sprintf("0x%04X (%dB)", bt, len(body)), Value: fmt.Sprintf("AR=%s Key=%d RTPort=%d", formatUUID(ar)[:8], sk, port)}
		}
	case BlkIOCRBlockReq:
		if len(body) >= 14 {
			t := binary.BigEndian.Uint16(body[0:2])
			ref := binary.BigEndian.Uint16(body[2:4])
			fid := binary.BigEndian.Uint16(body[12:14])
			return core.FieldDetail{Name: "Block IOCRBlockReq", Raw: fmt.Sprintf("0x%04X (%dB)", bt, len(body)), Value: fmt.Sprintf("Type=%d Ref=%d FrameID=0x%04X", t, ref, fid)}
		}
	case BlkIOCRBlockRes:
		if len(body) >= 6 {
			return core.FieldDetail{Name: "Block IOCRBlockRes", Raw: fmt.Sprintf("0x%04X", bt), Value: fmt.Sprintf("Type=%d Ref=%d FrameID=0x%04X", binary.BigEndian.Uint16(body[0:2]), binary.BigEndian.Uint16(body[2:4]), binary.BigEndian.Uint16(body[4:6]))}
		}
	case BlkAlarmCRBlockReq, BlkAlarmCRBlockRes:
		return core.FieldDetail{Name: fmt.Sprintf("Block AlarmCR (0x%04X)", bt), Raw: fmt.Sprintf("%d B", len(body)), Value: core.Tr("Alarm CR 协商块", "Alarm CR negotiation block")}
	case BlkARServerBlockRes:
		if len(body) >= 2 {
			nl := int(binary.BigEndian.Uint16(body[0:2]))
			if 2+nl <= len(body) {
				return core.FieldDetail{Name: "Block ARServerBlockRes", Raw: fmt.Sprintf("0x%04X", bt), Value: string(body[2 : 2+nl])}
			}
		}
	case BlkExpectedSubReq:
		subs := parseExpectedSubmoduleBlock(body)
		return core.FieldDetail{Name: "Block ExpectedSubmodule", Raw: fmt.Sprintf("0x%04X (%dB)", bt, len(body)), Value: fmt.Sprintf(core.Tr("%d 个预期子模块", "%d expected submodules"), len(subs))}
	case BlkModuleDiffBlock:
		return core.FieldDetail{Name: "Block ModuleDiffBlock", Raw: fmt.Sprintf("0x%04X (%dB)", bt, len(body)), Value: core.Tr("模块差异与 SubmoduleState(FormatInd=1)", "Module diff & SubmoduleState(FormatInd=1)")}
	case BlkIODReadReqHeader, BlkIODReadResHeader, BlkIODWriteReqHeader, BlkIODWriteResHeader:
		if h, err := decodeRWHeader(body); err == nil {
			val := fmt.Sprintf("API=%d Slot=%d/%d Index=0x%04X Len=%d", h.API, h.Slot, h.Subslot, h.Index, h.DataLen)
			if bt == BlkIODWriteResHeader {
				val += fmt.Sprintf(" Status=0x%08X", h.Status)
			}
			return core.FieldDetail{Name: fmt.Sprintf("Block 0x%04X", bt), Raw: fmt.Sprintf("Seq=%d", h.SeqNum), Value: val}
		}
	case BlkControlPrmEndReq, BlkControlPrmEndRes, BlkControlAppRdyReq, BlkControlAppRdyRes, BlkReleaseReq, BlkReleaseRes:
		if _, sk, cmd, err := decodeControlBlock(body); err == nil {
			return core.FieldDetail{Name: fmt.Sprintf("Block Control (0x%04X)", bt), Raw: fmt.Sprintf("Key=%d", sk), Value: fmt.Sprintf("ControlCommand=0x%04X", cmd)}
		}
	case BlkIM0:
		return core.FieldDetail{Name: "Block I&M0", Raw: fmt.Sprintf("0x%04X (%dB)", bt, len(body)), Value: core.Tr("设备标识信息 (VendorID/OrderID/Serial/Rev)", "Device identity (VendorID/OrderID/Serial/Rev)")}
	case BlkIM1:
		return core.FieldDetail{Name: "Block I&M1", Raw: fmt.Sprintf("0x%04X (%dB)", bt, len(body)), Value: strings.TrimSpace(string(body))}
	case BlkIM2, BlkIM3, BlkIM4:
		return core.FieldDetail{Name: fmt.Sprintf("Block I&M%d", bt-BlkIM0), Raw: fmt.Sprintf("0x%04X (%dB)", bt, len(body)), Value: strings.TrimSpace(string(body))}
	}
	return core.FieldDetail{Name: fmt.Sprintf("Block 0x%04X", bt), Raw: fmt.Sprintf("%d B", len(body)), Value: formatHex(body)}
}

// DescribeRTUDPFields decodes a standard PROFINET RT_CLASS_UDP frame.
func DescribeRTUDPFields(f RTUDPFrame) []core.FieldDetail {
	trText := "OK"
	if f.TransferStatus != 0 {
		trText = "ignore this frame"
	}
	dir := "RT_CLASS_UDP"
	if f.FrameID >= 0xC000 && f.FrameID <= 0xF7FF {
		dir = "RT_CLASS_UDP (Unicast)"
	} else if f.FrameID >= 0xF800 && f.FrameID <= 0xFBFF {
		dir = "RT_CLASS_UDP (Multicast)"
	}
	return []core.FieldDetail{
		{Name: "FrameID", Raw: fmt.Sprintf("0x%04X", f.FrameID), Value: dir},
		{Name: "C_SDU", Raw: formatHex(f.CSDU), Value: fmt.Sprintf(core.Tr("过程数据+IOxS 共 %d 字节", "Process data + IOxS (%d bytes)"), len(f.CSDU))},
		{Name: "CycleCounter", Raw: fmt.Sprintf("0x%04X", f.CycleCounter), Value: fmt.Sprintf("%d", f.CycleCounter)},
		{Name: "DataStatus", Raw: fmt.Sprintf("0x%02X", f.DataStatus), Value: dataStatusText(f.DataStatus)},
		{Name: "TransferStatus", Raw: fmt.Sprintf("0x%02X", f.TransferStatus), Value: trText},
	}
}

// DescribeRTAPDUFields decodes a standard PROFINET RTA-PDU alarm frame.
func DescribeRTAPDUFields(p RTAPDU) []core.FieldDetail {
	pType := fmt.Sprintf("0x%02X", p.PDUType)
	switch p.PDUType {
	case RTAPDUData:
		pType = "Data-RTA-PDU (0x11)"
	case RTAPDUNack:
		pType = "NACK-RTA-PDU (0x12)"
	case RTAPDUAck:
		pType = "ACK-RTA-PDU (0x13)"
	case RTAPDUErr:
		pType = "ERR-RTA-PDU (0x14)"
	}
	prio := "Alarm High"
	if p.FrameID == RTAFrameIDLow {
		prio = "Alarm Low"
	}
	out := []core.FieldDetail{
		{Name: "FrameID", Raw: fmt.Sprintf("0x%04X", p.FrameID), Value: prio},
		{Name: "Endpoints", Raw: fmt.Sprintf("Dst=%d Src=%d", p.AlarmDstEndpoint, p.AlarmSrcEndpoint), Value: core.Tr("Alarm CR 端点", "Alarm CR endpoints")},
		{Name: "PDUType", Raw: fmt.Sprintf("0x%02X", p.PDUType), Value: pType},
		{Name: "AddFlags", Raw: fmt.Sprintf("0x%02X", p.AddFlags), Value: fmt.Sprintf("Window=%d TACK=%t", p.AddFlags&0x0F, p.AddFlags&0x10 != 0)},
		{Name: "SeqNum", Raw: fmt.Sprintf("S=%d A=%d", p.SendSeqNum, p.AckSeqNum), Value: core.Tr("Send/Ack 序号", "Send/Ack seq numbers")},
	}
	if p.PDUType == RTAPDUErr {
		out = append(out, core.FieldDetail{Name: "PNIOStatus", Raw: fmt.Sprintf("0x%08X", p.PNIOStatus), Value: statusText(p.PNIOStatus)})
	} else if len(p.Block) >= 6 {
		bt, body, _, err := parseBlock(p.Block)
		if err == nil && len(body) >= 2 {
			at := binary.BigEndian.Uint16(body[0:2])
			out = append(out, core.FieldDetail{Name: fmt.Sprintf("AlarmBlock 0x%04X", bt), Raw: fmt.Sprintf("%d B", len(body)), Value: fmt.Sprintf("AlarmType=%s", alarmTypeName(at))})
		}
	}
	return out
}
