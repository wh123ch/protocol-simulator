package sip

import (
	"bufio"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"protosim/core"
)

type Header struct {
	Name  string
	Value string
}

type Message struct {
	IsResponse bool
	Method     string
	URI        string
	StatusCode int
	Reason     string
	Headers    []Header
	Body       string
}

// RFC 3261 §7.3.3 Compact Header expansion.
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

func (m *Message) GetAll(name string) []string {
	ln := strings.ToLower(name)
	var out []string
	for _, h := range m.Headers {
		if strings.ToLower(h.Name) == ln {
			out = append(out, h.Value)
		}
	}
	return out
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

func parseMessage(raw []byte) (Message, error) {
	s := string(raw)
	sep := strings.Index(s, "\r\n\r\n")
	hdrLen := 4
	if sep < 0 {
		sep = strings.Index(s, "\n\n")
		hdrLen = 2
		if sep < 0 {
			return Message{}, errors.New(core.Tr("SIP 报文缺少头体分隔符 CRLFCRLF", "SIP message missing CRLFCRLF header/body separator"))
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
			return Message{}, err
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
		if cl, err := strconv.Atoi(clStr); err == nil && cl >= 0 && cl <= len(body) {
			body = body[:cl]
		}
	}
	m.Body = body
	return m, nil
}

func readTCPMessage(r *bufio.Reader) (Message, []byte, error) {
	var head strings.Builder
	contentLen := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return Message{}, nil, err
		}
		head.WriteString(line)
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
			hn := expandHeaderName(trimmed[:idx])
			if strings.EqualFold(hn, "Content-Length") {
				if n, nerr := strconv.Atoi(strings.TrimSpace(trimmed[idx+1:])); nerr == nil && n >= 0 && n <= 1<<20 {
					contentLen = n
				}
			}
		}
	}
	body := make([]byte, contentLen)
	if contentLen > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return Message{}, nil, err
		}
	}
	raw := append([]byte(head.String()), body...)
	msg, err := parseMessage(raw)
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

func parseAuthParams(h string) map[string]string {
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

func computeDigestResponse(user, realm, pass, method, uri, nonce, nc, cnonce, qop string) string {
	ha1 := md5Hex(fmt.Sprintf("%s:%s:%s", user, realm, pass))
	ha2 := md5Hex(fmt.Sprintf("%s:%s", method, uri))
	if strings.EqualFold(qop, "auth") {
		return md5Hex(fmt.Sprintf("%s:%s:%s:%s:%s:%s", ha1, nonce, nc, cnonce, qop, ha2))
	}
	return md5Hex(fmt.Sprintf("%s:%s:%s", ha1, nonce, ha2))
}

func extractParam(val, key string) string {
	prefix := strings.ToLower(key) + "="
	for _, part := range strings.Split(val, ";") {
		p := strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(p), prefix) {
			return strings.Trim(p[len(prefix):], `"`)
		}
	}
	return ""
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
		return s[:at]
	}
	return s
}

func buildSDPWithDir(ip string, audioPort int, dir string) string {
	if ip == "" || ip == "0.0.0.0" {
		ip = "127.0.0.1"
	}
	if dir == "" {
		dir = "sendrecv"
	}
	return strings.Join([]string{
		"v=0",
		fmt.Sprintf("o=protosim 1000 1000 IN IP4 %s", ip),
		"s=ProtoSim SIP Call",
		fmt.Sprintf("c=IN IP4 %s", ip),
		"t=0 0",
		fmt.Sprintf("m=audio %d RTP/AVP 0 8", audioPort),
		"a=rtpmap:0 PCMU/8000",
		"a=rtpmap:8 PCMA/8000",
		"a=" + dir,
		"",
	}, "\r\n")
}

func buildSDP(ip string, audioPort int) string { return buildSDPWithDir(ip, audioPort, "sendrecv") }

func formatSummary(m Message) string {
	if m.IsResponse {
		return fmt.Sprintf("SIP/2.0 %d %s | CSeq=%s", m.StatusCode, m.Reason, m.Get("CSeq"))
	}
	return fmt.Sprintf("%s %s | CSeq=%s", m.Method, m.URI, m.Get("CSeq"))
}

// RFC 3550 12-byte RTP header + PCMU payload encoder/decoder.
func encodeRTP(seq uint16, timestamp, ssrc uint32, pt byte, payload []byte) []byte {
	buf := make([]byte, 12+len(payload))
	buf[0] = 0x80 // V=2
	buf[1] = pt & 0x7F
	binary.BigEndian.PutUint16(buf[2:4], seq)
	binary.BigEndian.PutUint32(buf[4:8], timestamp)
	binary.BigEndian.PutUint32(buf[8:12], ssrc)
	copy(buf[12:], payload)
	return buf
}

func decodeRTP(raw []byte) (ver byte, pt byte, seq uint16, ok bool) {
	if len(raw) < 12 {
		return 0, 0, 0, false
	}
	ver = raw[0] >> 6
	pt = raw[1] & 0x7F
	seq = binary.BigEndian.Uint16(raw[2:4])
	return ver, pt, seq, ver == 2
}
