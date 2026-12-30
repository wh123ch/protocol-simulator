package fins

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"protosim/core"
)

// DescribeFields decodes a raw FINS frame into structured FieldDetail rows.
func DescribeFields(rawHex string) []core.FieldDetail {
	raw, err := hex.DecodeString(rawHex)
	if err != nil {
		if rawHex == "" {
			return nil
		}
		return []core.FieldDetail{{Name: "FINS.Raw", Raw: rawHex, Value: core.Tr("原始报文", "Raw frame")}}
	}
	if len(raw) == 4 {
		node := binary.BigEndian.Uint32(raw[0:4])
		desc := fmt.Sprintf(core.Tr("请求节点号 %d", "Requested node %d"), node)
		if node == 0 {
			desc = core.Tr("请求服务端自动分配节点号", "Request automatic node assignment from server")
		}
		return []core.FieldDetail{
			{Name: "FINS/TCP.Type", Raw: "NODE_REQ", Value: core.Tr("节点地址协商请求 (4B)", "Node address negotiation request (4B)")},
			{Name: "ClientNode", Raw: fmt.Sprintf("0x%08X", node), Value: desc},
		}
	}
	if len(raw) == 8 {
		cNode := binary.BigEndian.Uint32(raw[0:4])
		sNode := binary.BigEndian.Uint32(raw[4:8])
		return []core.FieldDetail{
			{Name: "FINS/TCP.Type", Raw: "NODE_RES", Value: core.Tr("节点地址协商应答 (8B)", "Node address negotiation response (8B)")},
			{Name: "ClientNode", Raw: fmt.Sprintf("0x%08X", cNode), Value: fmt.Sprintf("%d", cNode)},
			{Name: "ServerNode", Raw: fmt.Sprintf("0x%08X", sNode), Value: fmt.Sprintf("%d", sNode)},
		}
	}
	if len(raw) < 12 {
		if len(raw) == 0 {
			return nil
		}
		return []core.FieldDetail{
			{Name: "FINS.Raw", Raw: rawHex, Value: fmt.Sprintf(core.Tr("短报文 (%d B)", "Short frame (%d B)"), len(raw))},
		}
	}
	fields := []core.FieldDetail{
		{Name: "FINS.ICF", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: core.Tr("信息控制域", "Information control field")},
		{Name: "FINS.GCT", Raw: fmt.Sprintf("0x%02X", raw[2]), Value: fmt.Sprintf(core.Tr("网关跳数 %d", "Gateway count %d"), raw[2])},
		{Name: "FINS.Dest", Raw: fmt.Sprintf("%02X.%02X.%02X", raw[3], raw[4], raw[5]), Value: fmt.Sprintf("Net=%d Node=%d Unit=%d", raw[3], raw[4], raw[5])},
		{Name: "FINS.Src", Raw: fmt.Sprintf("%02X.%02X.%02X", raw[6], raw[7], raw[8]), Value: fmt.Sprintf("Net=%d Node=%d Unit=%d", raw[6], raw[7], raw[8])},
		{Name: "FINS.SID", Raw: fmt.Sprintf("0x%02X", raw[9]), Value: fmt.Sprintf("%d", raw[9])},
		{Name: "FINS.MRC/SRC", Raw: fmt.Sprintf("%02X%02X", raw[10], raw[11]), Value: fmt.Sprintf(core.Tr("命令 %02X%02X", "Command %02X%02X"), raw[10], raw[11])},
	}
	if len(raw) >= 18 && raw[10] == 0x01 && (raw[11] == 0x01 || raw[11] == 0x02) {
		fields = append(fields,
			core.FieldDetail{Name: "FINS.Area", Raw: fmt.Sprintf("0x%02X", raw[12]), Value: areaName(raw[12])},
			core.FieldDetail{Name: "FINS.Start", Raw: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(raw[13:15])), Value: fmt.Sprintf("%d", binary.BigEndian.Uint16(raw[13:15]))},
			core.FieldDetail{Name: "FINS.Count", Raw: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(raw[16:18])), Value: fmt.Sprintf("%d", binary.BigEndian.Uint16(raw[16:18]))},
		)
	}
	return fields
}
