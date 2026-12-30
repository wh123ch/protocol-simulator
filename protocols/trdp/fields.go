package trdp

import (
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribePDFields decodes a TRDP PD packet (raw wire bytes or parsed header).
func DescribePDFields(raw []byte) []core.FieldDetail {
	p, err := decodePD(raw)
	if err != nil {
		return []core.FieldDetail{
			{Name: "TRDP-PD", Raw: fmt.Sprintf("%d B", len(raw)), Value: core.Tr("解码失败: ", "Decode failed: ") + err.Error()},
		}
	}
	return []core.FieldDetail{
		{Name: "Sequence", Raw: fmt.Sprintf("%d", p.SeqCounter), Value: core.Tr("PD 序列号", "PD sequence number")},
		{Name: "MsgType", Raw: p.MsgType, Value: core.Tr("Process Data 类型", "Process Data type")},
		{Name: "ComID", Raw: fmt.Sprintf("%d", p.ComID), Value: fmt.Sprintf("0x%08X", p.ComID)},
		{Name: "EtbTopoCnt", Raw: fmt.Sprintf("%d", p.EtbTopoCnt), Value: core.Tr("ETB 拓扑计数", "ETB topology counter")},
		{Name: "OpTrnTopoCnt", Raw: fmt.Sprintf("%d", p.OpTrnTopoCnt), Value: core.Tr("车辆编组拓扑计数", "Operational train topology counter")},
		{Name: "ReplyComID", Raw: fmt.Sprintf("%d", p.ReplyComID), Value: core.Tr("应答 ComID", "Reply ComID")},
		{Name: "DatasetLen", Raw: fmt.Sprintf("%d B", len(p.Dataset)), Value: formatHex(p.Dataset[:min(len(p.Dataset), 16)])},
	}
}

// DescribeMDFields decodes a TRDP MD packet header and payload metadata.
func DescribeMDFields(m MDPacket) []core.FieldDetail {
	sid := strings.ToUpper(hex.EncodeToString(m.SessionID[:]))
	out := []core.FieldDetail{
		{Name: "Sequence", Raw: fmt.Sprintf("%d", m.SeqCounter), Value: core.Tr("MD 序列号", "MD sequence number")},
		{Name: "MsgType", Raw: m.MsgType, Value: core.Tr("Message Data 类型", "Message Data type")},
		{Name: "ComID", Raw: fmt.Sprintf("%d", m.ComID), Value: fmt.Sprintf("0x%08X", m.ComID)},
		{Name: "EtbTopoCnt", Raw: fmt.Sprintf("%d", m.EtbTopoCnt), Value: fmt.Sprintf("OpTrn=%d", m.OpTrnTopoCnt)},
		{Name: "SessionID", Raw: sid[:8] + "...", Value: sid},
		{Name: "ReplyStatus", Raw: fmt.Sprintf("%d", m.ReplyStatus), Value: core.Tr("应答状态码", "Reply status code")},
	}
	if m.SourceURI != "" {
		out = append(out, core.FieldDetail{Name: "SourceURI", Raw: fmt.Sprintf("%d B", len(m.SourceURI)), Value: m.SourceURI})
	}
	if m.DestURI != "" {
		out = append(out, core.FieldDetail{Name: "DestURI", Raw: fmt.Sprintf("%d B", len(m.DestURI)), Value: m.DestURI})
	}
	if len(m.Dataset) > 0 {
		txt := string(m.Dataset)
		if len(txt) > 80 {
			txt = txt[:80] + "..."
		}
		out = append(out, core.FieldDetail{Name: "Dataset", Raw: fmt.Sprintf("%d B", len(m.Dataset)), Value: txt})
	}
	return out
}
