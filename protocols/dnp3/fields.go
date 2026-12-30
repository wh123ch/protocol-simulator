package dnp3

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeLinkFields decodes a DNP3 Data Link FT3 frame header into UI fields.
func DescribeLinkFields(f LinkFrame, raw []byte) []core.FieldDetail {
	ctrl := f.ControlByte()
	dirStr := "Outstation→Master"
	if f.Dir {
		dirStr = "Master→Outstation"
	}
	roleBit := fmt.Sprintf("DFC=%t", f.FCB)
	if f.PRM {
		roleBit = fmt.Sprintf("FCB=%t FCV=%t", f.FCB, f.FCV)
	}
	out := []core.FieldDetail{
		{Name: "Start", Raw: "05 64", Value: core.Tr("DNP3 链路帧起始字节", "DNP3 link frame start bytes")},
	}
	if len(raw) >= 3 {
		out = append(out, core.FieldDetail{Name: "Length", Raw: fmt.Sprintf("0x%02X", raw[2]), Value: fmt.Sprintf(core.Tr("%d (含头5B+数据%dB)", "%d (hdr 5B + data %dB)"), raw[2], len(f.Data))})
	}
	out = append(out,
		core.FieldDetail{Name: "Control", Raw: fmt.Sprintf("0x%02X", ctrl), Value: fmt.Sprintf("%s PRM=%t %s FC=%s", dirStr, f.PRM, roleBit, LinkFuncName(f.PRM, f.FC))},
		core.FieldDetail{Name: "Destination", Raw: fmt.Sprintf("0x%04X", f.Dst), Value: fmt.Sprintf("%d", f.Dst)},
		core.FieldDetail{Name: "Source", Raw: fmt.Sprintf("0x%04X", f.Src), Value: fmt.Sprintf("%d", f.Src)},
	)
	if len(f.Data) > 0 {
		th := f.Data[0]
		out = append(out,
			core.FieldDetail{Name: "TransportHdr", Raw: fmt.Sprintf("0x%02X", th), Value: fmt.Sprintf("FIN=%t FIR=%t SEQ=%d", th&TransFIN != 0, th&TransFIR != 0, th&TransSEQ)},
			core.FieldDetail{Name: "UserData", Raw: fmt.Sprintf("%d B", len(f.Data)-1), Value: fmt.Sprintf(core.Tr("传输层有效载荷 %d 字节", "Transport payload %d bytes"), len(f.Data)-1)},
		)
	}
	return out
}

// DescribeAPDUFields decodes a DNP3 Application Layer PDU into UI fields.
func DescribeAPDUFields(raw []byte, isResp bool) []core.FieldDetail {
	if len(raw) < 2 {
		return []core.FieldDetail{{Name: "APDU", Raw: FormatHex(raw), Value: fmt.Sprintf(core.Tr("长度不足 (%d B)", "Too short (%d B)"), len(raw))}}
	}
	ac := raw[0]
	fc := raw[1]
	flags := []string{}
	if ac&AppCtrlFIR != 0 {
		flags = append(flags, "FIR")
	}
	if ac&AppCtrlFIN != 0 {
		flags = append(flags, "FIN")
	}
	if ac&AppCtrlCON != 0 {
		flags = append(flags, "CON")
	}
	if ac&AppCtrlUNS != 0 {
		flags = append(flags, "UNS")
	}
	out := []core.FieldDetail{
		{Name: "AppControl", Raw: fmt.Sprintf("0x%02X", ac), Value: fmt.Sprintf("[%s] SEQ=%d", strings.Join(flags, "|"), ac&AppCtrlSEQ)},
		{Name: "FuncCode", Raw: fmt.Sprintf("0x%02X", fc), Value: AppFuncName(fc)},
	}
	objOff := 2
	if isResp && len(raw) >= 4 {
		iin1, iin2 := raw[2], raw[3]
		iin := binary.LittleEndian.Uint16(raw[2:4])
		out = append(out, core.FieldDetail{Name: "IIN", Raw: fmt.Sprintf("%02X %02X", iin1, iin2), Value: fmt.Sprintf("0x%04X %s", iin, DescribeIIN(iin1, iin2))})
		objOff = 4
	}
	if len(raw) > objOff {
		objs := raw[objOff:]
		hdrStr := ""
		if len(objs) >= 3 {
			hdrStr = fmt.Sprintf("G%dV%d Qual=0x%02X ", objs[0], objs[1], objs[2])
		}
		out = append(out, core.FieldDetail{Name: "Objects", Raw: fmt.Sprintf("%d B", len(objs)), Value: hdrStr + FormatHex(objs)})
	}
	return out
}
