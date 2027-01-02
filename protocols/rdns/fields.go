package rdns

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
	"protosim/protocols/dns"
)

// DescribeMessageFields wraps dns.DescribeMessageFields and enriches TX/RX field
// inspection with parsed IP addresses decoded from in-addr.arpa. and ip6.arpa. names
// (including RFC 2317 classless delegation labels).
func DescribeMessageFields(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	summary, fc, fields, isErr = dns.DescribeMessageFields(raw)
	if len(fields) == 0 {
		fields = []core.FieldDetail{
			{Name: "rDNS.Raw", Raw: "EMPTY", Value: core.Tr("空报文", "Empty message")},
		}
	}
	if len(raw) < dns.HeaderSize {
		return summary, fc, fields, isErr
	}
	msg, err := dns.DecodeMessage(raw)
	if err != nil {
		return summary, fc, fields, isErr
	}

	var firstIP string
	var firstPTR string
	var hasDelegation bool

	for i, q := range msg.Questions {
		if ipStr, fam, cls, ok := ParseReverseName(q.Name); ok {
			tag := fam
			if cls {
				tag += "/RFC2317"
				hasDelegation = true
			}
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("rDNS.Q[%d].IP", i),
				Raw:   tag,
				Value: ipStr,
			})
			if firstIP == "" {
				firstIP = ipStr
			}
		}
	}
	appendRRIPs := func(prefix string, list []dns.ResourceRecord) {
		for i, rr := range list {
			if ipStr, fam, cls, ok := ParseReverseName(rr.Name); ok {
				tag := fam
				if cls {
					tag += "/RFC2317"
					hasDelegation = true
				}
				fields = append(fields, core.FieldDetail{
					Name:  fmt.Sprintf("rDNS.%s[%d].IP", prefix, i),
					Raw:   tag,
					Value: ipStr,
				})
				if firstIP == "" {
					firstIP = ipStr
				}
			}
			if rr.Type == dns.TypeCNAME {
				if _, _, cls, ok := ParseReverseName(rr.Target); ok && cls {
					hasDelegation = true
					fields = append(fields, core.FieldDetail{
						Name:  fmt.Sprintf("rDNS.%s[%d].RFC2317", prefix, i),
						Raw:   "CNAME",
						Value: fmt.Sprintf(core.Tr("无类委派 -> %s", "Classless delegation -> %s"), rr.Target),
					})
				}
			}
			if rr.Type == dns.TypePTR && firstPTR == "" {
				firstPTR = rr.Target
			}
		}
	}
	appendRRIPs("AN", msg.Answers)
	appendRRIPs("NS", msg.Authority)
	appendRRIPs("AR", msg.Additional)

	if firstIP != "" {
		dirTag := "QUERY"
		if msg.Header.QR {
			dirTag = dns.RCodeName(msg.Header.RCode)
		}
		switch {
		case msg.Header.QR && firstPTR != "":
			summary = fmt.Sprintf("rDNS %s ID=0x%04X PTR %s -> %s", dirTag, msg.Header.ID, firstIP, firstPTR)
		case msg.Header.QR && hasDelegation:
			summary = fmt.Sprintf("rDNS %s ID=0x%04X RFC2317 %s (AN=%d NS=%d)", dirTag, msg.Header.ID, firstIP, len(msg.Answers), len(msg.Authority))
		case msg.Header.QR:
			summary = fmt.Sprintf("rDNS %s ID=0x%04X %s %s (AN=%d)", dirTag, msg.Header.ID, fc, firstIP, len(msg.Answers))
		default:
			summary = fmt.Sprintf("rDNS %s ID=0x%04X %s %s (%s)", dirTag, msg.Header.ID, fc, firstIP, msg.Questions[0].Name)
		}
		if msg.Header.TC {
			summary += " [TC]"
		}
		if opt, idx := msg.FindOPT(); idx >= 0 {
			summary += fmt.Sprintf(" EDNS=%d", opt.Class)
		}
	}
	return summary, fc, fields, isErr
}

// DescribeTCPFrameFields parses a length-prefixed TCP DNS frame (2-byte BE length + payload)
// and enriches it with parsed reverse-IP fields.
func DescribeTCPFrameFields(framed []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(framed) < 2 {
		return dns.DescribeTCPFrameFields(framed)
	}
	declared := int(binary.BigEndian.Uint16(framed[0:2]))
	payload := framed[2:]
	if declared == 0 || len(payload) < declared {
		return dns.DescribeTCPFrameFields(framed)
	}
	lenField := core.FieldDetail{
		Name:  "DNS.TCPLength",
		Raw:   fmt.Sprintf("0x%04X", declared),
		Value: fmt.Sprintf(core.Tr("%d 字节 (实际载荷 %dB)", "%d bytes (actual payload %dB)"), declared, len(payload)),
	}
	s, f, inner, ie := DescribeMessageFields(payload[:declared])
	fields = make([]core.FieldDetail, 0, len(inner)+1)
	fields = append(fields, lenField)
	fields = append(fields, inner...)
	return s, f, fields, ie
}
