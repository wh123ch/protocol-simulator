package dns

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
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

// DescribeMessageFields parses any raw DNS wire message (including empty, short,
// truncated, malformed, or compression-loop frames) into non-empty FieldDetail entries.
func DescribeMessageFields(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) < HeaderSize {
		fields = []core.FieldDetail{
			{Name: "DNS.Raw", Raw: fmtHexPreview(raw), Value: fmt.Sprintf(core.Tr("%d 字节 (不足标准 12B 报文头)", "%d bytes (shorter than 12B header)"), len(raw))},
			{Name: "DNS.Error", Raw: "SHORT", Value: fmt.Sprintf(core.Tr("RFC 1035 §4.1.1 要求报文头至少 %d 字节", "RFC 1035 §4.1.1 requires at least %d-byte header"), HeaderSize)},
		}
		return fmt.Sprintf(core.Tr("DNS 异常短帧 (%dB < 12B)", "DNS short frame (%dB < 12B)"), len(raw)), "ERR", fields, true
	}

	hdr, _ := DecodeHeader(raw)
	flagsWord := binary.BigEndian.Uint16(raw[2:4])
	var flagNames []string
	if hdr.QR {
		flagNames = append(flagNames, "QR")
	}
	if hdr.AA {
		flagNames = append(flagNames, "AA")
	}
	if hdr.TC {
		flagNames = append(flagNames, "TC")
	}
	if hdr.RD {
		flagNames = append(flagNames, "RD")
	}
	if hdr.RA {
		flagNames = append(flagNames, "RA")
	}
	if hdr.AD {
		flagNames = append(flagNames, "AD")
	}
	if hdr.CD {
		flagNames = append(flagNames, "CD")
	}
	flagDesc := strings.Join(flagNames, ",")
	if flagDesc == "" {
		flagDesc = core.Tr("无", "none")
	}

	fields = []core.FieldDetail{
		{Name: "DNS.ID", Raw: fmt.Sprintf("0x%04X", hdr.ID), Value: fmt.Sprintf("%d", hdr.ID)},
		{Name: "DNS.Flags", Raw: fmt.Sprintf("0x%04X", flagsWord), Value: fmt.Sprintf("Opcode=%s Flags=[%s] RCode=%s", OpcodeName(hdr.Opcode), flagDesc, RCodeText(hdr.RCode))},
		{Name: "DNS.Counts", Raw: fmt.Sprintf("%d/%d/%d/%d", hdr.QDCount, hdr.ANCount, hdr.NSCount, hdr.ARCount), Value: fmt.Sprintf("QD=%d AN=%d NS=%d AR=%d", hdr.QDCount, hdr.ANCount, hdr.NSCount, hdr.ARCount)},
	}

	msg, err := DecodeMessage(raw)
	if err != nil {
		fields = append(fields,
			core.FieldDetail{Name: "DNS.DecodeError", Raw: "ERR", Value: err.Error()},
			core.FieldDetail{Name: "DNS.Raw", Raw: fmtHexPreview(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
		)
		kind := "Q"
		if hdr.QR {
			kind = "R"
		}
		return fmt.Sprintf(core.Tr("DNS %s 解析错误 ID=0x%04X: %s", "DNS %s decode error ID=0x%04X: %s"), kind, hdr.ID, err.Error()), "ERR", fields, true
	}

	for i, q := range msg.Questions {
		fields = append(fields, core.FieldDetail{
			Name:  fmt.Sprintf("DNS.Q[%d]", i),
			Raw:   fmt.Sprintf("%s/%s", TypeName(q.Type), ClassName(q.Class)),
			Value: fmt.Sprintf("%s %s %s", q.Name, ClassName(q.Class), TypeName(q.Type)),
		})
	}
	appendRRFields := func(prefix string, list []ResourceRecord) {
		for i, rr := range list {
			name := rr.Name
			if rr.Type == TypeOPT {
				name = "<OPT>"
			}
			rawCol := fmt.Sprintf("%s TTL=%d", TypeName(rr.Type), rr.TTL)
			if rr.Type == TypeOPT {
				rawCol = fmt.Sprintf("OPT PAYLOAD=%d", rr.Class)
			}
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("DNS.%s[%d]", prefix, i),
				Raw:   rawCol,
				Value: fmt.Sprintf("%s %s %s", name, TypeName(rr.Type), FormatRRValue(rr)),
			})
		}
	}
	appendRRFields("AN", msg.Answers)
	appendRRFields("NS", msg.Authority)
	appendRRFields("AR", msg.Additional)

	dirTag := "QUERY"
	if hdr.QR {
		dirTag = RCodeName(hdr.RCode)
		if hdr.TC {
			dirTag += "+TC"
		}
		if hdr.RCode != RCodeNoError {
			isErr = true
		}
	}
	fc = OpcodeName(hdr.Opcode)
	if len(msg.Questions) > 0 {
		q := msg.Questions[0]
		fc = TypeName(q.Type)
		if hdr.QR {
			summary = fmt.Sprintf("DNS %s ID=0x%04X %s %s -> AN=%d NS=%d AR=%d", dirTag, hdr.ID, TypeName(q.Type), q.Name, len(msg.Answers), len(msg.Authority), len(msg.Additional))
		} else {
			summary = fmt.Sprintf("DNS %s ID=0x%04X %s %s", dirTag, hdr.ID, TypeName(q.Type), q.Name)
		}
	} else {
		summary = fmt.Sprintf("DNS %s ID=0x%04X QD=%d AN=%d", dirTag, hdr.ID, hdr.QDCount, hdr.ANCount)
	}
	if hdr.TC {
		summary += " [TC]"
	}
	if opt, idx := msg.FindOPT(); idx >= 0 {
		summary += fmt.Sprintf(" EDNS=%d", opt.Class)
	}
	return summary, fc, fields, isErr
}

// DescribeTCPFrameFields decodes a TCP/DoT DNS frame (2-byte BE length prefix + DNS payload).
func DescribeTCPFrameFields(framed []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(framed) < 2 {
		return fmt.Sprintf(core.Tr("DNS/TCP 异常短帧 (%dB < 2B 长度头)", "DNS/TCP short frame (%dB < 2B prefix)"), len(framed)), "ERR", []core.FieldDetail{
			{Name: "DNS.TCPLength", Raw: fmtHexPreview(framed), Value: core.Tr("不足 2 字节长度前缀", "Shorter than 2-byte length prefix")},
		}, true
	}
	declared := int(binary.BigEndian.Uint16(framed[0:2]))
	payload := framed[2:]
	lenField := core.FieldDetail{
		Name:  "DNS.TCPLength",
		Raw:   fmt.Sprintf("0x%04X", declared),
		Value: fmt.Sprintf(core.Tr("%d 字节 (实际载荷 %dB)", "%d bytes (actual payload %dB)"), declared, len(payload)),
	}
	if declared == 0 || len(payload) < declared {
		return fmt.Sprintf(core.Tr("DNS/TCP 帧长度不完整 (声明=%dB 实际=%dB)", "DNS/TCP incomplete frame (declared=%dB actual=%dB)"), declared, len(payload)), "ERR", []core.FieldDetail{
			lenField,
			{Name: "DNS.Error", Raw: "TRUNC", Value: core.Tr("TCP 长度前缀与载荷长度不匹配", "TCP length prefix does not match payload length")},
		}, true
	}
	s, f, inner, ie := DescribeMessageFields(payload[:declared])
	fields = make([]core.FieldDetail, 0, len(inner)+1)
	fields = append(fields, lenField)
	fields = append(fields, inner...)
	return s, f, fields, ie
}
