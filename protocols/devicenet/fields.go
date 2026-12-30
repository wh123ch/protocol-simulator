package devicenet

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
	"protosim/protocols/can"
)

// DescribeFrameFields decomposes any 11-bit DeviceNet CAN frame by Group 1..4.
func DescribeFrameFields(f can.Frame, slcanRaw string, bodyFmt byte) []core.FieldDetail {
	if f.IsExt || f.IsRTR || f.IsErr {
		return []core.FieldDetail{
			{Name: core.Tr("非法帧", "Invalid frame"), Raw: fmt.Sprintf("0x%X", f.ID), Value: core.Tr("DeviceNet 仅允许 11-bit 标准数据帧 (拒绝 EFF/RTR/ERR)", "DeviceNet allows only 11-bit standard data frames (EFF/RTR/ERR rejected)")},
		}
	}
	p, err := ParseCANID(f.ID)
	if err != nil {
		return []core.FieldDetail{{Name: core.Tr("CAN ID 错误", "CAN ID error"), Raw: fmt.Sprintf("0x%03X", f.ID), Value: err.Error()}}
	}
	fields := []core.FieldDetail{
		{Name: core.Tr("CAN ID / 消息组", "CAN ID / Message group"), Raw: fmt.Sprintf("0x%03X", f.ID), Value: fmt.Sprintf("Group %d | MAC=%d | %s", p.Group, p.MAC, p.Name)},
		{Name: "DLC / Data", Raw: formatHex(f.Data), Value: fmt.Sprintf("%d B", len(f.Data))},
	}
	if slcanRaw != "" {
		fields = append(fields, core.FieldDetail{Name: "SLCAN", Raw: slcanRaw, Value: "ASCII Classic CAN"})
	}
	if p.Group == 2 && p.MsgID == 7 && len(f.Data) >= 7 {
		rr := "Request"
		if f.Data[0]&0x80 != 0 {
			rr = core.Tr("Response (冲突!)", "Response (Conflict!)")
		}
		vid := binary.LittleEndian.Uint16(f.Data[1:3])
		ser := binary.LittleEndian.Uint32(f.Data[3:7])
		fields = append(fields, core.FieldDetail{Name: "Duplicate MAC ID", Value: fmt.Sprintf("%s Port=%d Vendor=0x%04X Serial=0x%08X", rr, f.Data[0]&0x7F, vid, ser)})
		return fields
	}
	if (p.Group == 2 && (p.MsgID == 3 || p.MsgID == 4 || p.MsgID == 6)) || (p.Group == 3 && (p.MsgID == 0x140 || p.MsgID == 0x180)) {
		if len(f.Data) >= 2 && f.Data[0]&0x80 != 0 {
			ft, fc := DecodeFragHeader(f.Data[1])
			ftName := map[byte]string{0: "First", 1: "Middle", 2: "Last", 3: core.Tr("ACK (状态码未在本地源核实)", "ACK (status code not verified against local source)")}[ft]
			fields = append(fields, core.FieldDetail{Name: core.Tr("分片头 (Frag=1)", "Fragment header (Frag=1)"), Raw: fmt.Sprintf("0x%02X", f.Data[1]), Value: fmt.Sprintf("%s Count=%d", ftName, fc)})
			return fields
		}
		if req, err := DecodeExplicitReq(f.Data, bodyFmt); err == nil {
			if req.IsResp {
				status := byte(0)
				if len(req.Data) > 0 {
					status = req.Data[0]
				}
				fields = append(fields, core.FieldDetail{Name: "Explicit Response", Raw: fmt.Sprintf("Svc=0x%02X Status=0x%02X", req.Service|0x80, status), Value: fmt.Sprintf("MAC=%d", req.SrcOrDstMAC)})
			} else {
				fields = append(fields, core.FieldDetail{Name: "Explicit Request", Raw: fmt.Sprintf("Svc=0x%02X", req.Service), Value: fmt.Sprintf("Class=0x%02X Inst=0x%02X Attr=%v(0x%02X)", req.Class, req.Instance, req.HasAttr, req.Attr)})
			}
		}
	}
	return fields
}
