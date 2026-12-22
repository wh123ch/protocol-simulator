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
			{Name: "TRDP-PD", Raw: fmt.Sprintf("%d B", len(raw)), Value: "解码失败: " + err.Error()},
		}
	}
	return []core.FieldDetail{
		{Name: "Sequence", Raw: fmt.Sprintf("%d", p.SeqCounter), Value: "PD 序列号"},
		{Name: "MsgType", Raw: p.MsgType, Value: "Process Data 类型"},
		{Name: "ComID", Raw: fmt.Sprintf("%d", p.ComID), Value: fmt.Sprintf("0x%08X", p.ComID)},
		{Name: "EtbTopoCnt", Raw: fmt.Sprintf("%d", p.EtbTopoCnt), Value: "ETB 拓扑计数"},
		{Name: "OpTrnTopoCnt", Raw: fmt.Sprintf("%d", p.OpTrnTopoCnt), Value: "车辆编组拓扑计数"},
		{Name: "ReplyComID", Raw: fmt.Sprintf("%d", p.ReplyComID), Value: "应答 ComID"},
		{Name: "DatasetLen", Raw: fmt.Sprintf("%d B", len(p.Dataset)), Value: formatHex(p.Dataset[:min(len(p.Dataset), 16)])},
	}
}

// DescribeMDFields decodes a TRDP MD packet header and payload metadata.
func DescribeMDFields(m MDPacket) []core.FieldDetail {
	sid := strings.ToUpper(hex.EncodeToString(m.SessionID[:]))
	out := []core.FieldDetail{
		{Name: "Sequence", Raw: fmt.Sprintf("%d", m.SeqCounter), Value: "MD 序列号"},
		{Name: "MsgType", Raw: m.MsgType, Value: "Message Data 类型"},
		{Name: "ComID", Raw: fmt.Sprintf("%d", m.ComID), Value: fmt.Sprintf("0x%08X", m.ComID)},
		{Name: "EtbTopoCnt", Raw: fmt.Sprintf("%d", m.EtbTopoCnt), Value: fmt.Sprintf("OpTrn=%d", m.OpTrnTopoCnt)},
		{Name: "SessionID", Raw: sid[:8] + "...", Value: sid},
		{Name: "ReplyStatus", Raw: fmt.Sprintf("%d", m.ReplyStatus), Value: "应答状态码"},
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
