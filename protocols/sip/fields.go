package sip

import (
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

func formatHexBytes(b []byte) string {
	return strings.ToUpper(hex.EncodeToString(b))
}

// DescribeSIPFields decodes a SIP request or response Message into UI inspector fields.
func DescribeSIPFields(m Message) []core.FieldDetail {
	var out []core.FieldDetail
	if m.IsResponse {
		out = append(out, core.FieldDetail{Name: "StatusLine", Raw: fmt.Sprintf("%d", m.StatusCode), Value: fmt.Sprintf("SIP/2.0 %d %s", m.StatusCode, m.Reason)})
	} else {
		out = append(out, core.FieldDetail{Name: "RequestLine", Raw: m.Method, Value: fmt.Sprintf("%s %s SIP/2.0", m.Method, m.URI)})
	}
	for _, h := range []string{"Via", "From", "To", "Call-ID", "CSeq", "Contact", "Content-Type", "Max-Forwards", "Expires", "Event", "WWW-Authenticate", "Authorization", "Proxy-Authenticate", "Proxy-Authorization", "User-Agent", "Server"} {
		if v := m.Get(h); v != "" {
			out = append(out, core.FieldDetail{Name: h, Raw: fmt.Sprintf("%d B", len(v)), Value: v})
		}
	}
	if len(m.Body) > 0 {
		b := string(m.Body)
		if len(b) > 80 {
			b = b[:80] + "..."
		}
		out = append(out, core.FieldDetail{Name: "Body", Raw: fmt.Sprintf("%d B", len(m.Body)), Value: b})
	}
	return out
}
