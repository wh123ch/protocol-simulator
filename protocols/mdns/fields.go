package mdns

import (
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
	"protosim/protocols/dns"
)

func fmtHexPreview(b []byte) string {
	if len(b) == 0 {
		return core.Tr("(空)", "(empty)")
	}
	if len(b) > 64 {
		return strings.ToUpper(hex.EncodeToString(b[:64])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// DescribeMessageFields parses an mDNS wire packet by reusing dns.DescribeMessageFields
// and annotating RFC 6762 specifics: ID=0/AA=1 header compliance, QU (0x8000) question flags,
// Cache-Flush (0x8000) RR flags, and Goodbye (TTL=0) semantics.
// Every returned call guarantees len(fields) > 0 with non-empty field names.
func DescribeMessageFields(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	return DescribeMessageFieldsWithMode(raw, "")
}

// DescribeMessageFieldsWithMode is identical to DescribeMessageFields but appends an optional
// transport/reply mode annotation (e.g. "QU", "QM", "QM-loopback", "LEGACY", "ANNOUNCE", "GOODBYE").
func DescribeMessageFieldsWithMode(raw []byte, mode string) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) < dns.HeaderSize {
		fields = []core.FieldDetail{
			{Name: "mDNS.Raw", Raw: fmtHexPreview(raw), Value: fmt.Sprintf(core.Tr("%d 字节 (不足标准 12B 报文头)", "%d bytes (shorter than 12B header)"), len(raw))},
			{Name: "mDNS.Error", Raw: "SHORT", Value: core.Tr("RFC 6762 复用 RFC 1035 12B 报文头", "RFC 6762 requires at least a 12-byte DNS header")},
		}
		return fmt.Sprintf(core.Tr("mDNS 异常短帧 (%dB < 12B)", "mDNS short frame (%dB < 12B)"), len(raw)), "ERR", fields, true
	}

	_, dnsFC, baseFields, dnsErr := dns.DescribeMessageFields(raw)
	msg, err := dns.DecodeMessage(raw)
	if err != nil {
		fields = make([]core.FieldDetail, 0, len(baseFields)+1)
		fields = append(fields, core.FieldDetail{
			Name:  "mDNS.Proto",
			Raw:   "RFC6762",
			Value: core.Tr("mDNS 报文解析异常", "mDNS message decode error"),
		})
		for _, f := range baseFields {
			if f.Name == "" {
				continue
			}
			fields = append(fields, f)
		}
		if mode != "" {
			fields = append(fields, core.FieldDetail{Name: "mDNS.Mode", Raw: mode, Value: replyModeLabel(mode)})
		}
		return fmt.Sprintf(core.Tr("mDNS 解析错误: %s", "mDNS decode error: %s"), err.Error()), "ERR", fields, true
	}

	hdr := msg.Header
	isErr = dnsErr
	if hdr.Opcode != dns.OpcodeQuery || hdr.RCode != dns.RCodeNoError {
		isErr = true
	}

	fields = make([]core.FieldDetail, 0, 4+len(msg.Questions)+len(msg.Answers)+len(msg.Authority)+len(msg.Additional))
	idNote := core.Tr("符合 RFC 6762 §18.1 (ID=0)", "RFC 6762 §18.1 compliant (ID=0)")
	if hdr.ID != 0 {
		if mode == "LEGACY" {
			idNote = core.Tr("Legacy 单播回显 ID (§6.7)", "Legacy unicast echoed ID (§6.7)")
		} else {
			idNote = core.Tr("非零 ID (常规 mDNS 应为 0)", "Non-zero ID (standard mDNS uses 0)")
		}
	}
	fields = append(fields, core.FieldDetail{
		Name:  "mDNS.ID",
		Raw:   fmt.Sprintf("0x%04X", hdr.ID),
		Value: fmt.Sprintf("%d — %s", hdr.ID, idNote),
	})

	var flags []string
	if hdr.QR {
		flags = append(flags, "QR=1")
	} else {
		flags = append(flags, "QR=0")
	}
	if hdr.AA {
		flags = append(flags, "AA=1")
	} else {
		flags = append(flags, "AA=0")
	}
	if hdr.TC {
		flags = append(flags, "TC=1")
	}
	if hdr.RD {
		flags = append(flags, "RD=1")
	}
	if hdr.RA {
		flags = append(flags, "RA=1")
	}
	fields = append(fields, core.FieldDetail{
		Name:  "mDNS.Flags",
		Raw:   strings.Join(flags, " "),
		Value: fmt.Sprintf("Opcode=%s RCode=%s QD=%d AN=%d NS=%d AR=%d", dns.OpcodeName(hdr.Opcode), dns.RCodeText(hdr.RCode), hdr.QDCount, hdr.ANCount, hdr.NSCount, hdr.ARCount),
	})

	if mode != "" {
		fields = append(fields, core.FieldDetail{
			Name:  "mDNS.Mode",
			Raw:   mode,
			Value: replyModeLabel(mode),
		})
	}

	hasQU := false
	for i, q := range msg.Questions {
		qu := HasTopBit(q.Class)
		if qu {
			hasQU = true
		}
		baseCls := BaseClass(q.Class)
		quFlag := "QM(0x0000)"
		quText := core.Tr("QM 组播应答", "QM multicast reply")
		if qu {
			quFlag = "QU(0x8000)"
			quText = core.Tr("QU 请求单播应答", "QU unicast reply preferred")
		}
		fields = append(fields, core.FieldDetail{
			Name:  fmt.Sprintf("mDNS.Q[%d]", i),
			Raw:   fmt.Sprintf("%s 0x%04X %s", dns.TypeName(q.Type), q.Class, quFlag),
			Value: fmt.Sprintf("%s %s %s [%s]", q.Name, dns.ClassName(baseCls), dns.TypeName(q.Type), quText),
		})
	}

	hasCF := false
	hasGoodbye := false
	allZeroTTL := len(msg.Answers) > 0
	appendRRs := func(prefix string, list []dns.ResourceRecord) {
		for i, rr := range list {
			cf := HasTopBit(rr.Class)
			if cf {
				hasCF = true
			}
			baseCls := BaseClass(rr.Class)
			cfTag := core.Tr("共享(CF=0)", "Shared(CF=0)")
			rawTag := fmt.Sprintf("%s 0x%04X TTL=%d", dns.TypeName(rr.Type), rr.Class, rr.TTL)
			if cf {
				cfTag = core.Tr("唯一/刷缓存(CF=1)", "Unique/Cache-Flush(CF=1)")
				rawTag += " CF"
			}
			if rr.TTL == 0 {
				hasGoodbye = true
				cfTag += " " + core.Tr("GOODBYE", "GOODBYE")
			} else if prefix == "AN" {
				allZeroTTL = false
			}
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("mDNS.%s[%d]", prefix, i),
				Raw:   rawTag,
				Value: fmt.Sprintf("%s %s %s %s [%s]", rr.Name, dns.ClassName(baseCls), dns.TypeName(rr.Type), dns.FormatRRValue(rr), cfTag),
			})
		}
	}
	appendRRs("AN", msg.Answers)
	appendRRs("NS", msg.Authority)
	appendRRs("AR", msg.Additional)

	fc = dnsFC
	if hdr.QR {
		if len(msg.Answers) > 0 && allZeroTTL {
			fc = "GOODBYE"
			summary = fmt.Sprintf("mDNS GOODBYE (TTL=0) AN=%d", len(msg.Answers))
		} else if hdr.QDCount == 0 && len(msg.Answers) > 0 {
			fc = "ANNOUNCE"
			summary = fmt.Sprintf("mDNS ANNOUNCE AN=%d AR=%d", len(msg.Answers), len(msg.Additional))
		} else {
			tag := "RESP"
			if hdr.RCode != dns.RCodeNoError {
				tag = dns.RCodeName(hdr.RCode)
			}
			if len(msg.Questions) > 0 {
				q := msg.Questions[0]
				summary = fmt.Sprintf("mDNS %s %s %s -> AN=%d AR=%d", tag, dns.TypeName(q.Type), q.Name, len(msg.Answers), len(msg.Additional))
			} else {
				summary = fmt.Sprintf("mDNS %s AN=%d NS=%d AR=%d", tag, len(msg.Answers), len(msg.Authority), len(msg.Additional))
			}
		}
		if hasCF {
			summary += " [CF]"
		}
		if hasGoodbye && !(len(msg.Answers) > 0 && allZeroTTL) {
			summary += " [TTL=0]"
		}
	} else {
		qTag := "QM"
		if hasQU {
			qTag = "QU"
		}
		if len(msg.Questions) > 0 {
			q := msg.Questions[0]
			fc = dns.TypeName(q.Type)
			if strings.EqualFold(dns.NormalizeDomainName(q.Name), MetaServicesQuery) {
				fc = "ENUM"
			}
			summary = fmt.Sprintf("mDNS QUERY [%s] %s %s", qTag, dns.TypeName(q.Type), q.Name)
			if len(msg.Questions) > 1 {
				summary += fmt.Sprintf(" (+%d)", len(msg.Questions)-1)
			}
			if len(msg.Answers) > 0 {
				summary += fmt.Sprintf(" KA=%d", len(msg.Answers))
			}
		} else {
			summary = fmt.Sprintf("mDNS QUERY [%s] QD=%d", qTag, hdr.QDCount)
		}
	}
	if mode != "" {
		summary += " (" + mode + ")"
	}
	return summary, fc, fields, isErr
}
