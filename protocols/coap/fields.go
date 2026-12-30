package coap

import (
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeMessageFields decodes a CoAP UDP or TCP Message into UI inspector fields.
func DescribeMessageFields(m Message, raw []byte, isTCP bool) []core.FieldDetail {
	transport := "UDP (RFC 7252)"
	if isTCP {
		transport = "TCP (RFC 8323)"
	}
	out := []core.FieldDetail{
		{Name: "Transport", Raw: fmt.Sprintf("%d B", len(raw)), Value: transport},
		{Name: "Type", Raw: fmt.Sprintf("%d", m.Type), Value: TypeString(m.Type)},
		{Name: "Code", Raw: fmt.Sprintf("0x%02X", m.Code), Value: CodeString(m.Code)},
	}
	if !isTCP {
		out = append(out, core.FieldDetail{Name: "MessageID", Raw: fmt.Sprintf("0x%04X", m.MsgID), Value: fmt.Sprintf("%d", m.MsgID)})
	}
	if len(m.Token) > 0 {
		out = append(out, core.FieldDetail{Name: "Token", Raw: strings.ToUpper(hex.EncodeToString(m.Token)), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(m.Token))})
	}
	if path := m.GetPath(); path != "" && path != "/" {
		out = append(out, core.FieldDetail{Name: "Uri-Path", Raw: fmt.Sprintf("%d", OptUriPath), Value: path})
	}
	for _, opt := range m.Options {
		if opt.Number == OptUriPath {
			continue
		}
		valStr := strings.ToUpper(hex.EncodeToString(opt.Value))
		if opt.Number == OptUriQuery || opt.Number == OptLocationPath || opt.Number == OptLocationQuery || opt.Number == OptUriHost {
			valStr = string(opt.Value)
		}
		out = append(out, core.FieldDetail{
			Name:  fmt.Sprintf("Opt#%d", opt.Number),
			Raw:   fmt.Sprintf("%d B", len(opt.Value)),
			Value: valStr,
		})
	}
	if len(m.Payload) > 0 {
		pv := string(m.Payload)
		if len(pv) > 80 {
			pv = pv[:80] + "..."
		}
		out = append(out, core.FieldDetail{Name: "Payload", Raw: fmt.Sprintf("%d B", len(m.Payload)), Value: pv})
	}
	return out
}

// DescribeRawFields decodes raw CoAP UDP bytes into inspector fields (for cached dedup/ACK replies).
func DescribeRawFields(raw []byte) []core.FieldDetail {
	if m, err := DecodeMessage(raw); err == nil {
		return DescribeMessageFields(m, raw, false)
	}
	return []core.FieldDetail{{Name: "CoAP", Raw: FormatHex(raw), Value: fmt.Sprintf(core.Tr("原始报文 %d 字节", "Raw packet %d bytes"), len(raw))}}
}
