package gbt28181

import (
	"bufio"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"protosim/core"
)

const maxSIPBodyBytes = 2 << 20 // 2 MiB safety ceiling

// Header is a single ordered SIP header field.
type Header struct {
	Name  string
	Value string
}

// Message represents a parsed or outgoing RFC 3261 SIP request or response.
type Message struct {
	IsResponse bool
	Method     string
	URI        string
	StatusCode int
	Reason     string
	Headers    []Header
	Body       string
}

// RFC 3261 §7.3.3 compact header expansion.
var compactHeaders = map[string]string{
	"v": "Via",
	"f": "From",
	"t": "To",
	"i": "Call-ID",
	"m": "Contact",
	"l": "Content-Length",
	"c": "Content-Type",
	"s": "Subject",
	"e": "Content-Encoding",
	"k": "Supported",
	"o": "Event",
	"u": "Allow-Events",
	"r": "Refer-To",
	"b": "Referred-By",
}

func expandHeaderName(name string) string {
	n := strings.TrimSpace(name)
	if full, ok := compactHeaders[strings.ToLower(n)]; ok {
		return full
	}
	return n
}

func (m *Message) Get(name string) string {
	ln := strings.ToLower(name)
	for _, h := range m.Headers {
		if strings.ToLower(h.Name) == ln {
			return h.Value
		}
	}
	return ""
}

func (m *Message) Set(name, value string) {
	ln := strings.ToLower(name)
	for i := range m.Headers {
		if strings.ToLower(m.Headers[i].Name) == ln {
			m.Headers[i].Value = value
			return
		}
	}
	m.Headers = append(m.Headers, Header{Name: name, Value: value})
}

func (m *Message) Add(name, value string) {
	m.Headers = append(m.Headers, Header{Name: name, Value: value})
}

// Encode serializes m into wire SIP/2.0 bytes with exact Content-Length.
func (m *Message) Encode() []byte {
	var sb strings.Builder
	if m.IsResponse {
		sb.WriteString(fmt.Sprintf("SIP/2.0 %d %s\r\n", m.StatusCode, m.Reason))
	} else {
		sb.WriteString(fmt.Sprintf("%s %s SIP/2.0\r\n", m.Method, m.URI))
	}
	hasCL := false
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, "Content-Length") {
			hasCL = true
			sb.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(m.Body)))
			continue
		}
		sb.WriteString(fmt.Sprintf("%s: %s\r\n", h.Name, h.Value))
	}
	if !hasCL {
		sb.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(m.Body)))
	}
	sb.WriteString("\r\n")
	sb.WriteString(m.Body)
	return []byte(sb.String())
}

// Clone returns a deep copy of m so redaction never mutates wire messages.
func (m Message) Clone() Message {
	cp := m
	if len(m.Headers) > 0 {
		cp.Headers = make([]Header, len(m.Headers))
		copy(cp.Headers, m.Headers)
	}
	return cp
}

// ParseMessage decodes a SIP/2.0 message from a complete datagram or framed buffer.
func ParseMessage(raw []byte) (Message, error) {
	s := string(raw)
	sep := strings.Index(s, "\r\n\r\n")
	hdrLen := 4
	if sep < 0 {
		sep = strings.Index(s, "\n\n")
		hdrLen = 2
		if sep < 0 {
			return Message{}, errors.New(core.Tr("SIP 报文缺少头体分隔符 CRLFCRLF", "SIP message missing CRLFCRLF separator"))
		}
	}
	head := strings.ReplaceAll(s[:sep], "\r\n", "\n")
	body := s[sep+hdrLen:]
	lines := strings.Split(head, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return Message{}, errors.New(core.Tr("SIP 起始行为空", "SIP start-line is empty"))
	}
	var m Message
	parts := strings.SplitN(strings.TrimSpace(lines[0]), " ", 3)
	if len(parts) < 2 {
		return Message{}, fmt.Errorf(core.Tr("SIP 起始行非法: %s", "Invalid SIP start-line: %s"), lines[0])
	}
	if strings.HasPrefix(parts[0], "SIP/") {
		code, err := strconv.Atoi(parts[1])
		if err != nil {
			return Message{}, fmt.Errorf(core.Tr("SIP 状态码非法: %s", "Invalid SIP status code: %s"), parts[1])
		}
		m.IsResponse = true
		m.StatusCode = code
		if len(parts) >= 3 {
			m.Reason = parts[2]
		}
	} else {
		if len(parts) < 3 {
			return Message{}, fmt.Errorf(core.Tr("SIP 请求行非法: %s", "Invalid SIP request-line: %s"), lines[0])
		}
		m.Method = strings.ToUpper(parts[0])
		m.URI = parts[1]
	}
	for _, line := range lines[1:] {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		m.Headers = append(m.Headers, Header{
			Name:  expandHeaderName(line[:idx]),
			Value: strings.TrimSpace(line[idx+1:]),
		})
	}
	if clStr := m.Get("Content-Length"); clStr != "" {
		cl, err := strconv.Atoi(strings.TrimSpace(clStr))
		if err != nil || cl < 0 {
			return Message{}, fmt.Errorf(core.Tr("非法 Content-Length: %s", "Invalid Content-Length: %s"), clStr)
		}
		if cl > len(body) {
			return Message{}, fmt.Errorf(core.Tr("SIP Body 被截断: 期望 %d B, 实际 %d B", "SIP body truncated: want %d B, got %d B"), cl, len(body))
		}
		body = body[:cl]
	}
	m.Body = body
	return m, nil
}

// ReadTCPMessage strictly reads one RFC 3261 SIP message from a TCP stream
// using bufio.Reader for headers and io.ReadFull for Content-Length body bytes.
func ReadTCPMessage(r *bufio.Reader) (Message, []byte, error) {
	var head strings.Builder
	contentLen := 0
	gotStart := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return Message{}, nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if !gotStart {
			// RFC 5626 / RFC 3261 CRLF keep-alive pings between messages.
			if trimmed == "" {
				continue
			}
			gotStart = true
		}
		head.WriteString(line)
		if trimmed == "" {
			break
		}
		if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
			hn := expandHeaderName(trimmed[:idx])
			if strings.EqualFold(hn, "Content-Length") {
				n, nerr := strconv.Atoi(strings.TrimSpace(trimmed[idx+1:]))
				if nerr != nil || n < 0 || n > maxSIPBodyBytes {
					return Message{}, nil, fmt.Errorf(core.Tr("非法 SIP Content-Length: %s", "Invalid SIP Content-Length: %s"), strings.TrimSpace(trimmed[idx+1:]))
				}
				contentLen = n
			}
		}
	}
	body := make([]byte, contentLen)
	if contentLen > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return Message{}, nil, err
		}
	}
	raw := make([]byte, head.Len()+len(body))
	copy(raw, head.String())
	copy(raw[head.Len():], body)
	msg, err := ParseMessage(raw)
	return msg, raw, err
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ParseAuthParams parses Digest WWW-Authenticate or Authorization header parameters.
func ParseAuthParams(h string) map[string]string {
	out := make(map[string]string)
	h = strings.TrimSpace(h)
	if sp := strings.IndexByte(h, ' '); sp > 0 {
		h = strings.TrimSpace(h[sp+1:])
	}
	for _, part := range strings.Split(h, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.Trim(strings.TrimSpace(kv[1]), `"`)
		out[k] = v
	}
	return out
}

// ComputeDigestResponse computes RFC 2617 MD5 Digest response (supports empty qop and qop=auth).
func ComputeDigestResponse(user, realm, pass, method, uri, nonce, nc, cnonce, qop string) string {
	ha1 := md5Hex(fmt.Sprintf("%s:%s:%s", user, realm, pass))
	ha2 := md5Hex(fmt.Sprintf("%s:%s", method, uri))
	if strings.EqualFold(qop, "auth") {
		return md5Hex(fmt.Sprintf("%s:%s:%s:%s:%s:%s", ha1, nonce, nc, cnonce, qop, ha2))
	}
	return md5Hex(fmt.Sprintf("%s:%s:%s", ha1, nonce, ha2))
}

var authRespRe = regexp.MustCompile(`(?i)\b(response|password)\s*=\s*("[^"]*"|[^,\s]+)`)

// RedactAuthHeader masks Digest response / password values in auth headers before logging.
func RedactAuthHeader(v string) string {
	if v == "" {
		return ""
	}
	return authRespRe.ReplaceAllString(v, `$1="***"`)
}

// RedactMessage returns a copy of m with Authorization / Proxy-Authorization secrets masked.
func RedactMessage(m Message) Message {
	cp := m.Clone()
	for i := range cp.Headers {
		hn := strings.ToLower(cp.Headers[i].Name)
		if hn == "authorization" || hn == "proxy-authorization" {
			cp.Headers[i].Value = RedactAuthHeader(cp.Headers[i].Value)
		}
	}
	return cp
}

// RedactRawSIP masks Digest response / password tokens in a raw SIP frame before hex logging.
func RedactRawSIP(raw []byte) []byte {
	return authRespRe.ReplaceAll(raw, []byte(`$1="***"`))
}

func extractSIPUser(hdr string) string {
	s := hdr
	if lt := strings.IndexByte(s, '<'); lt >= 0 {
		if gt := strings.IndexByte(s[lt:], '>'); gt > 0 {
			s = s[lt+1 : lt+gt]
		}
	}
	s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "sip:"), "sips:")
	if at := strings.IndexByte(s, '@'); at >= 0 {
		s = s[:at]
	}
	if semi := strings.IndexByte(s, ';'); semi >= 0 {
		s = s[:semi]
	}
	return strings.TrimSpace(s)
}

func extractSIPParam(val, key string) string {
	prefix := strings.ToLower(key) + "="
	for _, part := range strings.Split(val, ";") {
		p := strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(p), prefix) {
			return strings.Trim(p[len(prefix):], `"`)
		}
	}
	return ""
}

func ensureTag(hdr, tag string) string {
	if extractSIPParam(hdr, "tag") != "" {
		return hdr
	}
	return hdr + ";tag=" + tag
}

func cseqNumberAndMethod(cseq string) (int, string) {
	f := strings.Fields(cseq)
	if len(f) == 0 {
		return 0, ""
	}
	n, _ := strconv.Atoi(f[0])
	m := ""
	if len(f) >= 2 {
		m = strings.ToUpper(f[1])
	}
	return n, m
}

func newBranch() string {
	return "z9hG4bK" + randHex(8)
}

func formatSIPSummary(m Message) string {
	cmd := ""
	if strings.Contains(strings.ToLower(m.Get("Content-Type")), "manscdp") && m.Body != "" {
		if ct, devID, _ := PeekMANSCDP(m.Body); ct != "" {
			cmd = " [" + ct
			if devID != "" {
				cmd += " " + devID
			}
			cmd += "]"
		}
	} else if strings.Contains(strings.ToLower(m.Get("Content-Type")), "sdp") && m.Body != "" {
		if gs, err := ParseGBSDP(m.Body); err == nil {
			cmd = fmt.Sprintf(" [SDP s=%s y=%s %s:%d]", gs.SessionName, gs.SSRC, gs.Proto, gs.Port)
		}
	}
	if m.IsResponse {
		return fmt.Sprintf("SIP/2.0 %d %s | CSeq=%s%s", m.StatusCode, m.Reason, m.Get("CSeq"), cmd)
	}
	return fmt.Sprintf("%s %s | CSeq=%s%s", m.Method, m.URI, m.Get("CSeq"), cmd)
}

func buildResponse(req Message, code int, reason string) Message {
	resp := Message{
		IsResponse: true,
		StatusCode: code,
		Reason:     reason,
	}
	for _, h := range req.Headers {
		if strings.EqualFold(h.Name, "Via") {
			resp.Add("Via", h.Value)
		}
	}
	if v := req.Get("From"); v != "" {
		resp.Add("From", v)
	}
	if v := req.Get("To"); v != "" {
		resp.Add("To", ensureTag(v, randHex(6)))
	}
	if v := req.Get("Call-ID"); v != "" {
		resp.Add("Call-ID", v)
	}
	if v := req.Get("CSeq"); v != "" {
		resp.Add("CSeq", v)
	}
	resp.Add("User-Agent", "ProtoSim-GB28181/1.0")
	return resp
}
