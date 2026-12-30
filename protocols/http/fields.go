package http

import (
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeHTTPWireFields parses an HTTP/1.x request or response wire message into UI inspector fields.
func DescribeHTTPWireFields(raw []byte) []core.FieldDetail {
	if len(raw) == 0 {
		return nil
	}
	s := string(raw)
	head := s
	body := ""
	if idx := strings.Index(s, "\r\n\r\n"); idx >= 0 {
		head = s[:idx]
		body = s[idx+4:]
	} else if idx := strings.Index(s, "\n\n"); idx >= 0 {
		head = s[:idx]
		body = s[idx+2:]
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return []core.FieldDetail{{Name: "HTTP", Raw: FormatHex(raw[:min(len(raw), 16)]), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))}}
	}
	startLine := lines[0]
	label := "RequestLine"
	if strings.HasPrefix(startLine, "HTTP/") {
		label = "StatusLine"
	}
	out := []core.FieldDetail{
		{Name: label, Raw: fmt.Sprintf("%d B", len(startLine)), Value: startLine},
	}
	for _, ln := range lines[1:] {
		if k, v, ok := strings.Cut(ln, ":"); ok {
			out = append(out, core.FieldDetail{
				Name:  strings.TrimSpace(k),
				Raw:   fmt.Sprintf("%d B", len(strings.TrimSpace(v))),
				Value: strings.TrimSpace(v),
			})
		}
	}
	if len(body) > 0 {
		pv := body
		if len(pv) > 80 {
			pv = pv[:80] + "..."
		}
		out = append(out, core.FieldDetail{Name: "Body", Raw: fmt.Sprintf("%d B", len(body)), Value: pv})
	}
	return out
}
