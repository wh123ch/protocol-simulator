package beckhoffads

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

func cmdFC(cmdID uint16, isResp bool) string {
	var base string
	switch cmdID {
	case CmdReadDeviceInfo:
		base = "INFO"
	case CmdRead:
		base = "READ"
	case CmdWrite:
		base = "WRITE"
	case CmdReadState:
		base = "STATE"
	case CmdWriteControl:
		base = "CTRL"
	case CmdAddDeviceNotification:
		base = "ADDNOTE"
	case CmdDelDeviceNotification:
		base = "DELNOTE"
	case CmdDeviceNotification:
		base = "DEVNOTE"
	case CmdReadWrite:
		base = "RW"
	default:
		base = fmt.Sprintf("CMD%d", cmdID)
	}
	if cmdID == CmdDeviceNotification {
		return base
	}
	if isResp {
		return base + "_RES"
	}
	return base + "_REQ"
}

func stateFlagsLabel(flags uint16) string {
	parts := make([]string, 0, 4)
	if flags&FlagResponse != 0 {
		parts = append(parts, "RESP")
	} else {
		parts = append(parts, "REQ")
	}
	if flags&FlagNoReturn != 0 {
		parts = append(parts, "NORET")
	}
	if flags&FlagADSCmd != 0 {
		parts = append(parts, "ADS")
	}
	if flags&FlagSysCmd != 0 {
		parts = append(parts, "SYS")
	}
	if flags&FlagHighPrio != 0 {
		parts = append(parts, "HIGHPRIO")
	}
	if flags&FlagTimestampAdded != 0 {
		parts = append(parts, "TS")
	}
	if flags&FlagUDP != 0 {
		parts = append(parts, "UDP")
	}
	if flags&FlagInitCmd != 0 {
		parts = append(parts, "INIT")
	}
	if flags&FlagBroadcast != 0 {
		parts = append(parts, "BCAST")
	}
	if len(parts) == 0 {
		return "0"
	}
	return strings.Join(parts, "|")
}

// DescribeFrameFields decodes an AMS/TCP + AMS + ADS payload frame into structured FieldDetail items.
// Always returns at least one item with a non-empty Name.
func DescribeFrameFields(frame []byte) []core.FieldDetail {
	if len(frame) == 0 {
		return []core.FieldDetail{{Name: "Raw", Raw: "", Value: core.Tr("空报文", "Empty frame")}}
	}
	if len(frame) < AMSTCPHeaderLen {
		return []core.FieldDetail{
			{Name: "AMSTCP.Raw", Raw: core.FormatHexBytes(frame), Value: fmt.Sprintf(core.Tr("AMS/TCP 头过短 (%d B)", "AMS/TCP header too short (%d B)"), len(frame))},
		}
	}
	reserved := binary.LittleEndian.Uint16(frame[0:2])
	tcpLen := binary.LittleEndian.Uint32(frame[2:6])
	fields := []core.FieldDetail{
		{Name: "AMSTCP.Reserved", Raw: core.FormatHexBytes(frame[0:2]), Value: fmt.Sprintf("0x%04X", reserved)},
		{Name: "AMSTCP.Length", Raw: core.FormatHexBytes(frame[2:6]), Value: fmt.Sprintf("%d B", tcpLen)},
	}
	if len(frame) < AMSTCPHeaderLen+AMSHeaderLen {
		fields = append(fields, core.FieldDetail{
			Name:  "AMS.Raw",
			Raw:   core.FormatHexBytes(frame[AMSTCPHeaderLen:]),
			Value: fmt.Sprintf(core.Tr("AMS 头过短 (%d B)", "AMS header too short (%d B)"), len(frame)-AMSTCPHeaderLen),
		})
		return fields
	}
	off := AMSTCPHeaderLen
	var tgtNet, srcNet NetID
	copy(tgtNet[:], frame[off:off+6])
	tgtPort := binary.LittleEndian.Uint16(frame[off+6 : off+8])
	copy(srcNet[:], frame[off+8:off+14])
	srcPort := binary.LittleEndian.Uint16(frame[off+14 : off+16])
	cmdID := binary.LittleEndian.Uint16(frame[off+16 : off+18])
	flags := binary.LittleEndian.Uint16(frame[off+18 : off+20])
	cbData := binary.LittleEndian.Uint32(frame[off+20 : off+24])
	errCode := binary.LittleEndian.Uint32(frame[off+24 : off+28])
	invokeID := binary.LittleEndian.Uint32(frame[off+28 : off+32])
	isResp := flags&FlagResponse != 0

	fields = append(fields,
		core.FieldDetail{Name: "AMS.TargetNetId", Raw: core.FormatHexBytes(frame[off : off+6]), Value: tgtNet.String()},
		core.FieldDetail{Name: "AMS.TargetPort", Raw: core.FormatHexBytes(frame[off+6 : off+8]), Value: fmt.Sprintf("%d", tgtPort)},
		core.FieldDetail{Name: "AMS.SourceNetId", Raw: core.FormatHexBytes(frame[off+8 : off+14]), Value: srcNet.String()},
		core.FieldDetail{Name: "AMS.SourcePort", Raw: core.FormatHexBytes(frame[off+14 : off+16]), Value: fmt.Sprintf("%d", srcPort)},
		core.FieldDetail{Name: "AMS.CommandId", Raw: core.FormatHexBytes(frame[off+16 : off+18]), Value: fmt.Sprintf("%d (%s)", cmdID, CmdName(cmdID))},
		core.FieldDetail{Name: "AMS.StateFlags", Raw: core.FormatHexBytes(frame[off+18 : off+20]), Value: fmt.Sprintf("0x%04X [%s]", flags, stateFlagsLabel(flags))},
		core.FieldDetail{Name: "AMS.Length", Raw: core.FormatHexBytes(frame[off+20 : off+24]), Value: fmt.Sprintf("%d B", cbData)},
		core.FieldDetail{Name: "AMS.ErrorCode", Raw: core.FormatHexBytes(frame[off+24 : off+28]), Value: fmt.Sprintf("0x%04X (%s)", errCode, ErrorCodeName(errCode))},
		core.FieldDetail{Name: "AMS.InvokeId", Raw: core.FormatHexBytes(frame[off+28 : off+32]), Value: fmt.Sprintf("%d", invokeID)},
	)

	payload := frame[off+AMSHeaderLen:]
	if len(payload) == 0 {
		return fields
	}

	if !isResp {
		fields = append(fields, describeReqPayload(cmdID, payload)...)
	} else {
		fields = append(fields, describeRespPayload(cmdID, payload)...)
	}
	return fields
}

func describeReqPayload(cmdID uint16, p []byte) []core.FieldDetail {
	switch cmdID {
	case CmdRead:
		if len(p) < 12 {
			return []core.FieldDetail{{Name: "ADS.ReadReq", Raw: core.FormatHexBytes(p), Value: core.Tr("载荷截断", "Truncated payload")}}
		}
		ig := binary.LittleEndian.Uint32(p[0:4])
		ioff := binary.LittleEndian.Uint32(p[4:8])
		ln := binary.LittleEndian.Uint32(p[8:12])
		return []core.FieldDetail{
			{Name: "ADS.IndexGroup", Raw: fmt.Sprintf("0x%08X", ig), Value: IndexGroupName(ig)},
			{Name: "ADS.IndexOffset", Raw: fmt.Sprintf("0x%08X", ioff), Value: fmt.Sprintf("%d", ioff)},
			{Name: "ADS.Length", Raw: core.FormatHexBytes(p[8:12]), Value: fmt.Sprintf("%d B", ln)},
		}

	case CmdWrite:
		if len(p) < 12 {
			return []core.FieldDetail{{Name: "ADS.WriteReq", Raw: core.FormatHexBytes(p), Value: core.Tr("载荷截断", "Truncated payload")}}
		}
		ig := binary.LittleEndian.Uint32(p[0:4])
		ioff := binary.LittleEndian.Uint32(p[4:8])
		ln := binary.LittleEndian.Uint32(p[8:12])
		data := p[12:]
		return []core.FieldDetail{
			{Name: "ADS.IndexGroup", Raw: fmt.Sprintf("0x%08X", ig), Value: IndexGroupName(ig)},
			{Name: "ADS.IndexOffset", Raw: fmt.Sprintf("0x%08X", ioff), Value: fmt.Sprintf("%d", ioff)},
			{Name: "ADS.Length", Raw: core.FormatHexBytes(p[8:12]), Value: fmt.Sprintf("%d B", ln)},
			{Name: "ADS.Data", Raw: truncateHex(data, 24), Value: fmt.Sprintf("%d B (%s)", len(data), formatASCIIOrHex(data))},
		}

	case CmdWriteControl:
		if len(p) < 8 {
			return []core.FieldDetail{{Name: "ADS.WriteCtrlReq", Raw: core.FormatHexBytes(p), Value: core.Tr("载荷截断", "Truncated payload")}}
		}
		adsSt := binary.LittleEndian.Uint16(p[0:2])
		devSt := binary.LittleEndian.Uint16(p[2:4])
		ln := binary.LittleEndian.Uint32(p[4:8])
		return []core.FieldDetail{
			{Name: "ADS.AdsState", Raw: core.FormatHexBytes(p[0:2]), Value: fmt.Sprintf("%d (%s)", adsSt, StateName(adsSt))},
			{Name: "ADS.DeviceState", Raw: core.FormatHexBytes(p[2:4]), Value: fmt.Sprintf("%d", devSt)},
			{Name: "ADS.Length", Raw: core.FormatHexBytes(p[4:8]), Value: fmt.Sprintf("%d B", ln)},
		}

	case CmdAddDeviceNotification:
		if len(p) < 24 {
			return []core.FieldDetail{{Name: "ADS.AddNoteReq", Raw: core.FormatHexBytes(p), Value: core.Tr("载荷截断", "Truncated payload")}}
		}
		ig := binary.LittleEndian.Uint32(p[0:4])
		ioff := binary.LittleEndian.Uint32(p[4:8])
		ln := binary.LittleEndian.Uint32(p[8:12])
		tm := binary.LittleEndian.Uint32(p[12:16])
		md := binary.LittleEndian.Uint32(p[16:20])
		ct := binary.LittleEndian.Uint32(p[20:24])
		return []core.FieldDetail{
			{Name: "ADS.IndexGroup", Raw: fmt.Sprintf("0x%08X", ig), Value: IndexGroupName(ig)},
			{Name: "ADS.IndexOffset", Raw: fmt.Sprintf("0x%08X", ioff), Value: fmt.Sprintf("%d", ioff)},
			{Name: "ADS.Length", Raw: core.FormatHexBytes(p[8:12]), Value: fmt.Sprintf("%d B", ln)},
			{Name: "ADS.TransMode", Raw: core.FormatHexBytes(p[12:16]), Value: fmt.Sprintf("%d (%s)", tm, TransModeName(tm))},
			{Name: "ADS.MaxDelay", Raw: core.FormatHexBytes(p[16:20]), Value: fmt.Sprintf("%.1f ms", float64(md)/10000.0)},
			{Name: "ADS.CycleTime", Raw: core.FormatHexBytes(p[20:24]), Value: fmt.Sprintf("%.1f ms", float64(ct)/10000.0)},
		}

	case CmdDelDeviceNotification:
		if len(p) < 4 {
			return []core.FieldDetail{{Name: "ADS.DelNoteReq", Raw: core.FormatHexBytes(p), Value: core.Tr("载荷截断", "Truncated payload")}}
		}
		h := binary.LittleEndian.Uint32(p[0:4])
		return []core.FieldDetail{
			{Name: "ADS.NotificationHandle", Raw: core.FormatHexBytes(p[0:4]), Value: fmt.Sprintf("0x%08X (%d)", h, h)},
		}

	case CmdDeviceNotification:
		return describeNotificationPayload(p)

	case CmdReadWrite:
		if len(p) < 16 {
			return []core.FieldDetail{{Name: "ADS.ReadWriteReq", Raw: core.FormatHexBytes(p), Value: core.Tr("载荷截断", "Truncated payload")}}
		}
		ig := binary.LittleEndian.Uint32(p[0:4])
		ioff := binary.LittleEndian.Uint32(p[4:8])
		rlen := binary.LittleEndian.Uint32(p[8:12])
		wlen := binary.LittleEndian.Uint32(p[12:16])
		data := p[16:]
		out := []core.FieldDetail{
			{Name: "ADS.IndexGroup", Raw: fmt.Sprintf("0x%08X", ig), Value: IndexGroupName(ig)},
			{Name: "ADS.IndexOffset", Raw: fmt.Sprintf("0x%08X", ioff), Value: fmt.Sprintf("%d", ioff)},
			{Name: "ADS.ReadLength", Raw: core.FormatHexBytes(p[8:12]), Value: fmt.Sprintf("%d B", rlen)},
			{Name: "ADS.WriteLength", Raw: core.FormatHexBytes(p[12:16]), Value: fmt.Sprintf("%d B", wlen)},
		}
		if len(data) > 0 {
			val := formatASCIIOrHex(data)
			out = append(out, core.FieldDetail{Name: "ADS.WriteData", Raw: truncateHex(data, 24), Value: val})
		}
		return out

	default:
		return []core.FieldDetail{{Name: "ADS.Payload", Raw: truncateHex(p, 24), Value: fmt.Sprintf("%d B", len(p))}}
	}
}

func describeRespPayload(cmdID uint16, p []byte) []core.FieldDetail {
	if len(p) < 4 {
		return []core.FieldDetail{{Name: "ADS.Resp", Raw: core.FormatHexBytes(p), Value: core.Tr("载荷截断", "Truncated payload")}}
	}
	res := binary.LittleEndian.Uint32(p[0:4])
	out := []core.FieldDetail{
		{Name: "ADS.Result", Raw: core.FormatHexBytes(p[0:4]), Value: fmt.Sprintf("0x%04X (%s)", res, ErrorCodeName(res))},
	}
	switch cmdID {
	case CmdReadDeviceInfo:
		if len(p) >= 24 {
			name := strings.TrimRight(string(p[8:24]), "\x00 ")
			out = append(out,
				core.FieldDetail{Name: "ADS.Version", Raw: core.FormatHexBytes(p[4:8]), Value: fmt.Sprintf("%d.%d.%d", p[4], p[5], binary.LittleEndian.Uint16(p[6:8]))},
				core.FieldDetail{Name: "ADS.DeviceName", Raw: core.FormatHexBytes(p[8:24]), Value: name},
			)
		}
	case CmdRead, CmdReadWrite:
		if len(p) >= 8 {
			ln := binary.LittleEndian.Uint32(p[4:8])
			data := p[8:]
			out = append(out,
				core.FieldDetail{Name: "ADS.Length", Raw: core.FormatHexBytes(p[4:8]), Value: fmt.Sprintf("%d B", ln)},
				core.FieldDetail{Name: "ADS.Data", Raw: truncateHex(data, 24), Value: fmt.Sprintf("%d B", len(data))},
			)
		}
	case CmdReadState:
		if len(p) >= 8 {
			adsSt := binary.LittleEndian.Uint16(p[4:6])
			devSt := binary.LittleEndian.Uint16(p[6:8])
			out = append(out,
				core.FieldDetail{Name: "ADS.AdsState", Raw: core.FormatHexBytes(p[4:6]), Value: fmt.Sprintf("%d (%s)", adsSt, StateName(adsSt))},
				core.FieldDetail{Name: "ADS.DeviceState", Raw: core.FormatHexBytes(p[6:8]), Value: fmt.Sprintf("%d", devSt)},
			)
		}
	case CmdAddDeviceNotification:
		if len(p) >= 8 {
			h := binary.LittleEndian.Uint32(p[4:8])
			out = append(out, core.FieldDetail{Name: "ADS.NotificationHandle", Raw: core.FormatHexBytes(p[4:8]), Value: fmt.Sprintf("0x%08X (%d)", h, h)})
		}
	}
	return out
}

func describeNotificationPayload(p []byte) []core.FieldDetail {
	if len(p) < 8 {
		return []core.FieldDetail{{Name: "ADS.Notification", Raw: core.FormatHexBytes(p), Value: core.Tr("通知载荷过短", "Notification payload too short")}}
	}
	ln := binary.LittleEndian.Uint32(p[0:4])
	stampCnt := binary.LittleEndian.Uint32(p[4:8])
	out := []core.FieldDetail{
		{Name: "ADS.NoteLength", Raw: core.FormatHexBytes(p[0:4]), Value: fmt.Sprintf("%d B", ln)},
		{Name: "ADS.Stamps", Raw: core.FormatHexBytes(p[4:8]), Value: fmt.Sprintf("%d", stampCnt)},
	}
	stamps, err := DecodeDeviceNotification(p)
	if err != nil {
		out = append(out, core.FieldDetail{Name: "ADS.NoteError", Raw: "", Value: err.Error()})
		return out
	}
	shown := 0
	for si, st := range stamps {
		ts := FileTimeToTime(st.Timestamp).Format("15:04:05.000")
		out = append(out, core.FieldDetail{
			Name:  fmt.Sprintf("Stamp[%d].Time", si),
			Raw:   fmt.Sprintf("0x%016X", st.Timestamp),
			Value: fmt.Sprintf("%s UTC (%d samples)", ts, len(st.Samples)),
		})
		for sj, sm := range st.Samples {
			if shown >= 4 {
				break
			}
			out = append(out, core.FieldDetail{
				Name:  fmt.Sprintf("Sample[%d].H%d", shown, sm.Handle),
				Raw:   truncateHex(sm.Data, 16),
				Value: fmt.Sprintf("h=0x%08X len=%d B (idx %d)", sm.Handle, len(sm.Data), sj),
			})
			shown++
		}
		if shown >= 4 {
			break
		}
	}
	return out
}

func truncateHex(b []byte, maxBytes int) string {
	if len(b) <= maxBytes {
		return core.FormatHexBytes(b)
	}
	return core.FormatHexBytes(b[:maxBytes]) + " ..."
}
