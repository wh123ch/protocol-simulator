package snmp

import (
	"fmt"

	"protosim/core"
)

// DescribeMessageFields converts a decoded SNMP v1/v2c/v3 Message into UI inspector fields.
func DescribeMessageFields(m Message, raw []byte) []core.FieldDetail {
	out := []core.FieldDetail{
		{Name: "Version", Raw: fmt.Sprintf("%d", m.Version), Value: "SNMPv" + versionLabel(m.Version)},
	}
	if m.Version == Version3 {
		out = append(out,
			core.FieldDetail{Name: "MsgID", Raw: fmt.Sprintf("%d", m.MsgID), Value: core.Tr("SNMPv3 全局消息ID", "SNMPv3 global message ID")},
			core.FieldDetail{Name: "MsgFlags", Raw: fmt.Sprintf("0x%02X", m.MsgFlags), Value: fmt.Sprintf("auth=%t priv=%t report=%t", m.MsgFlags&0x01 != 0, m.MsgFlags&0x02 != 0, m.MsgFlags&0x04 != 0)},
			core.FieldDetail{Name: "USM.User", Raw: m.USM.UserName, Value: fmt.Sprintf("Boots=%d Time=%d", m.USM.EngineBoots, m.USM.EngineTime)},
		)
	} else {
		out = append(out, core.FieldDetail{Name: "Community", Raw: fmt.Sprintf("%d B", len(m.Community)), Value: m.Community})
	}
	out = append(out,
		core.FieldDetail{Name: "PDUType", Raw: fmt.Sprintf("0x%02X", m.PDU.Type), Value: pduName(m.PDU.Type)},
		core.FieldDetail{Name: "RequestID", Raw: fmt.Sprintf("%d", m.PDU.RequestID), Value: fmt.Sprintf(core.Tr("请求标识 %d", "Request ID %d"), m.PDU.RequestID)},
		core.FieldDetail{Name: "ErrorStatus", Raw: fmt.Sprintf("%d", m.PDU.ErrorStatus), Value: fmt.Sprintf("%s (idx=%d)", errorStatusName(m.PDU.ErrorStatus), m.PDU.ErrorIndex)},
	)
	for i, vb := range m.PDU.VarBinds {
		if i >= 16 {
			out = append(out, core.FieldDetail{Name: "VarBinds", Raw: fmt.Sprintf(core.Tr("%d 项", "%d items"), len(m.PDU.VarBinds)), Value: core.Tr("其余省略", "Remaining omitted")})
			break
		}
		out = append(out, core.FieldDetail{
			Name:  fmt.Sprintf("VB[%d]", i),
			Raw:   vb.OID,
			Value: formatVarBindValue(vb.Tag, vb.Value),
		})
	}
	if len(raw) > 0 && len(m.PDU.VarBinds) == 0 {
		out = append(out, core.FieldDetail{Name: "PacketLen", Raw: fmt.Sprintf("%d B", len(raw)), Value: fmt.Sprintf(core.Tr("总长度 %d 字节", "Total length %d bytes"), len(raw))})
	}
	return out
}

// DescribeRawFields produces fallback inspector fields when decoding/auth failed.
func DescribeRawFields(raw []byte, err error) []core.FieldDetail {
	out := []core.FieldDetail{
		{Name: "PacketLen", Raw: fmt.Sprintf("%d B", len(raw)), Value: fmt.Sprintf(core.Tr("BER 报文 %d 字节", "BER packet %d bytes"), len(raw))},
	}
	if err != nil {
		out = append(out, core.FieldDetail{Name: "DecodeError", Raw: "ERR", Value: err.Error()})
	}
	if len(raw) > 0 {
		out = append(out, core.FieldDetail{Name: "HeadHex", Raw: formatHex(raw[:min(len(raw), 16)]), Value: core.Tr("ASN.1 BER 起始字节", "ASN.1 BER leading bytes")})
	}
	return out
}
