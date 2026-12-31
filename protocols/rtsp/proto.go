// Package rtsp implements RTSP 1.0 (RFC 2326), RTP/RTCP (RFC 3550),
// H.264 RTP (RFC 6184), G.711 (RFC 3551), and SDP (RFC 8866) using the shared
// core/rtp package and only the Go standard library.
package rtsp

import (
	"bufio"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"protosim/core"
)

const (
	Version10              = "RTSP/1.0"
	InterleavedMagic  byte = 0x24 // '$' (ASCII 36 / hex 0x24 — RFC 2326 §10 misprints "decimal 24")
	MaxInterleavedLen      = 65535
	MaxBodyBytes           = 4 << 20
	DefaultPublicMethods   = "OPTIONS, DESCRIBE, ANNOUNCE, SETUP, PLAY, PAUSE, TEARDOWN, GET_PARAMETER, SET_PARAMETER, RECORD"
)

// All 11 RFC 2326 RTSP 1.0 methods.
const (
	MethodOptions      = "OPTIONS"
	MethodDescribe     = "DESCRIBE"
	MethodAnnounce     = "ANNOUNCE"
	MethodSetup        = "SETUP"
	MethodPlay         = "PLAY"
	MethodPause        = "PAUSE"
	MethodTeardown     = "TEARDOWN"
	MethodGetParameter = "GET_PARAMETER"
	MethodSetParameter = "SET_PARAMETER"
	MethodRecord       = "RECORD"
	MethodRedirect     = "REDIRECT"
)

var supportedMethods = map[string]bool{
	MethodOptions:      true,
	MethodDescribe:     true,
	MethodAnnounce:     true,
	MethodSetup:        true,
	MethodPlay:         true,
	MethodPause:        true,
	MethodTeardown:     true,
	MethodGetParameter: true,
	MethodSetParameter: true,
	MethodRecord:       true,
	MethodRedirect:     true,
}

// Header is a single RTSP header name/value pair.
type Header struct {
	Name  string
	Value string
}

// Message represents an RTSP 1.0 request or response.
type Message struct {
	IsResponse bool
	Method     string
	URI        string
	Version    string
	StatusCode int
	Reason     string
	Headers    []Header
	Body       string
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

// Encode serializes m using CRLF line endings and always emits Content-Length when Body is non-empty.
func (m *Message) Encode() []byte {
	ver := m.Version
	if ver == "" {
		ver = Version10
	}
	var sb strings.Builder
	if m.IsResponse {
		sb.WriteString(fmt.Sprintf("%s %d %s\r\n", ver, m.StatusCode, m.Reason))
	} else {
		sb.WriteString(fmt.Sprintf("%s %s %s\r\n", m.Method, m.URI, ver))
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
	if !hasCL && len(m.Body) > 0 {
		sb.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(m.Body)))
	}
	sb.WriteString("\r\n")
	sb.WriteString(m.Body)
	return []byte(sb.String())
}

// ParseMessage decodes a raw RTSP text message (CRLF or LF line endings).
func ParseMessage(raw []byte) (Message, error) {
	s := string(raw)
	sep := strings.Index(s, "\r\n\r\n")
	hdrLen := 4
	if sep < 0 {
		sep = strings.Index(s, "\n\n")
		hdrLen = 2
		if sep < 0 {
			return Message{}, errors.New(core.Tr("RTSP 报文缺少头体分隔符 CRLFCRLF", "RTSP message missing CRLFCRLF separator"))
		}
	}
	head := strings.ReplaceAll(s[:sep], "\r\n", "\n")
	head = strings.ReplaceAll(head, "\r", "\n")
	body := s[sep+hdrLen:]
	lines := strings.Split(head, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return Message{}, errors.New(core.Tr("RTSP 起始行为空", "RTSP start line is empty"))
	}
	start := strings.TrimSpace(lines[0])
	parts := strings.SplitN(start, " ", 3)
	var m Message
	if strings.HasPrefix(parts[0], "RTSP/") {
		if len(parts) < 2 {
			return Message{}, fmt.Errorf(core.Tr("RTSP 响应行非法: %s", "Invalid RTSP status line: %s"), start)
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil {
			return Message{}, fmt.Errorf(core.Tr("RTSP 状态码非法: %s", "Invalid RTSP status code: %s"), parts[1])
		}
		m.IsResponse = true
		m.Version = parts[0]
		m.StatusCode = code
		if len(parts) >= 3 {
			m.Reason = parts[2]
		}
	} else {
		if len(parts) < 3 {
			return Message{}, fmt.Errorf(core.Tr("RTSP 请求行非法: %s", "Invalid RTSP request line: %s"), start)
		}
		// RFC 2326 §10 / RFC 7826 §14: method names are case-sensitive and must not start with '$'.
		if strings.HasPrefix(parts[0], "$") {
			return Message{}, errors.New(core.Tr("RTSP 方法名禁止以 '$' (0x24) 开头", "RTSP method name must not start with '$' (0x24)"))
		}
		m.Method = parts[0]
		m.URI = parts[1]
		m.Version = parts[2]
	}
	for _, line := range lines[1:] {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		m.Headers = append(m.Headers, Header{
			Name:  strings.TrimSpace(line[:idx]),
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

// StreamItem represents either an RTSP text message or a TCP '$' (0x24) interleaved frame.
type StreamItem struct {
	IsInterleaved bool
	Channel       uint8
	Data          []byte // RTP/RTCP bytes when IsInterleaved=true
	Msg           Message
	Raw           []byte
}

// EncodeInterleaved wraps an RTP or RTCP packet in an RFC 2326 §10.12 '$' (0x24) frame.
func EncodeInterleaved(channel uint8, payload []byte) ([]byte, error) {
	if len(payload) > MaxInterleavedLen {
		return nil, fmt.Errorf(core.Tr("交错帧长度 %d 超过上限 65535 B", "Interleaved frame length %d exceeds 65535 B"), len(payload))
	}
	out := make([]byte, 4+len(payload))
	out[0] = InterleavedMagic
	out[1] = channel
	binary.BigEndian.PutUint16(out[2:4], uint16(len(payload)))
	copy(out[4:], payload)
	return out, nil
}

// ReadStreamItem reads either a binary '$' (0x24) interleaved frame or a complete RTSP text message.
func ReadStreamItem(r *bufio.Reader) (*StreamItem, error) {
	b, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	if b[0] == InterleavedMagic {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		ch := hdr[1]
		length := int(binary.BigEndian.Uint16(hdr[2:4]))
		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(r, payload); err != nil {
				return nil, err
			}
		}
		raw := make([]byte, 4+length)
		copy(raw[:4], hdr[:])
		copy(raw[4:], payload)
		return &StreamItem{
			IsInterleaved: true,
			Channel:       ch,
			Data:          payload,
			Raw:           raw,
		}, nil
	}

	var head strings.Builder
	contentLen := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		head.WriteString(line)
		if head.Len() > 128<<10 {
			return nil, errors.New(core.Tr("RTSP 报文头过大", "RTSP header exceeds size limit"))
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
			if strings.EqualFold(strings.TrimSpace(trimmed[:idx]), "Content-Length") {
				n, nerr := strconv.Atoi(strings.TrimSpace(trimmed[idx+1:]))
				if nerr != nil || n < 0 || n > MaxBodyBytes {
					return nil, fmt.Errorf(core.Tr("非法 Content-Length: %s", "Invalid Content-Length: %s"), strings.TrimSpace(trimmed[idx+1:]))
				}
				contentLen = n
			}
		}
	}
	body := make([]byte, contentLen)
	if contentLen > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
	}
	raw := append([]byte(head.String()), body...)
	msg, err := ParseMessage(raw)
	if err != nil {
		return nil, err
	}
	return &StreamItem{Msg: msg, Raw: raw}, nil
}

// ParseSessionHeader extracts the Session ID and optional timeout parameter.
func ParseSessionHeader(v string) (id string, timeoutSec int, hasTimeout bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", 0, false
	}
	parts := strings.Split(v, ";")
	id = strings.TrimSpace(parts[0])
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		kv := strings.SplitN(p, "=", 2)
		if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "timeout") {
			if n, err := strconv.Atoi(strings.TrimSpace(kv[1])); err == nil {
				timeoutSec = n
				hasTimeout = true
			}
		}
	}
	return id, timeoutSec, hasTimeout
}

// FormatSessionHeader formats an RFC 2326 §12.37 response Session header.
func FormatSessionHeader(id string, timeoutSec int) string {
	if timeoutSec > 0 {
		return fmt.Sprintf("%s;timeout=%d", id, timeoutSec)
	}
	return id
}

// TransportSpec represents one option in an RTSP Transport header (RFC 2326 §12.39).
type TransportSpec struct {
	Proto           string // RTP/AVP, RTP/AVP/UDP, RTP/AVP/TCP
	Unicast         bool
	Multicast       bool
	HasInterleaved  bool
	InterleavedRTP  uint8
	InterleavedRTCP uint8
	HasClientPort   bool
	ClientRTP       int
	ClientRTCP      int
	HasServerPort   bool
	ServerRTP       int
	ServerRTCP      int
	HasPort         bool
	PortRTP         int
	PortRTCP        int
	Destination     string
	Source          string
	TTL             int
	HasTTL          bool
	Layers          int
	HasLayers       bool
	SSRC            uint32
	HasSSRC         bool
	Mode            string // "PLAY" or "RECORD"
	Append          bool
	Raw             string
}

func (t TransportSpec) IsTCP() bool {
	return strings.EqualFold(t.Proto, "RTP/AVP/TCP")
}

func (t TransportSpec) IsUDP() bool {
	return strings.EqualFold(t.Proto, "RTP/AVP") || strings.EqualFold(t.Proto, "RTP/AVP/UDP")
}

func parsePortPair(s string) (a, b int, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(s), "-", 2)
	p1, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || p1 < 0 || p1 > 65535 {
		return 0, 0, false
	}
	if len(parts) == 2 {
		p2, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || p2 < 0 || p2 > 65535 {
			return 0, 0, false
		}
		return p1, p2, true
	}
	return p1, p1 + 1, true
}

// ParseTransport parses a comma-separated RTSP Transport header into candidate specs.
func ParseTransport(hdr string) []TransportSpec {
	if strings.TrimSpace(hdr) == "" {
		return nil
	}
	candidates := strings.Split(hdr, ",")
	out := make([]TransportSpec, 0, len(candidates))
	for _, cand := range candidates {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			continue
		}
		parts := strings.Split(cand, ";")
		ts := TransportSpec{
			Proto: strings.ToUpper(strings.TrimSpace(parts[0])),
			Raw:   cand,
		}
		for _, p := range parts[1:] {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			kv := strings.SplitN(p, "=", 2)
			k := strings.ToLower(strings.TrimSpace(kv[0]))
			v := ""
			if len(kv) == 2 {
				v = strings.Trim(strings.TrimSpace(kv[1]), `"`)
			}
			switch k {
			case "unicast":
				ts.Unicast = true
			case "multicast":
				ts.Multicast = true
			case "append":
				ts.Append = true
			case "interleaved":
				if a, b, ok := parsePortPair(v); ok && a <= 255 && b <= 255 {
					ts.HasInterleaved = true
					ts.InterleavedRTP = uint8(a)
					ts.InterleavedRTCP = uint8(b)
				}
			case "client_port":
				if a, b, ok := parsePortPair(v); ok {
					ts.HasClientPort = true
					ts.ClientRTP = a
					ts.ClientRTCP = b
				}
			case "server_port":
				if a, b, ok := parsePortPair(v); ok {
					ts.HasServerPort = true
					ts.ServerRTP = a
					ts.ServerRTCP = b
				}
			case "port":
				if a, b, ok := parsePortPair(v); ok {
					ts.HasPort = true
					ts.PortRTP = a
					ts.PortRTCP = b
				}
			case "destination":
				ts.Destination = v
			case "source":
				ts.Source = v
			case "ttl":
				if n, err := strconv.Atoi(v); err == nil {
					ts.TTL = n
					ts.HasTTL = true
				}
			case "layers":
				if n, err := strconv.Atoi(v); err == nil {
					ts.Layers = n
					ts.HasLayers = true
				}
			case "ssrc":
				if u, err := strconv.ParseUint(v, 16, 32); err == nil {
					ts.SSRC = uint32(u)
					ts.HasSSRC = true
				}
			case "mode":
				ts.Mode = strings.ToUpper(v)
			}
		}
		out = append(out, ts)
	}
	return out
}

// Format serializes a single selected TransportSpec per RFC 2326 §12.39.
func (t TransportSpec) Format() string {
	proto := t.Proto
	if proto == "" {
		proto = "RTP/AVP"
	}
	parts := []string{proto}
	if t.Unicast {
		parts = append(parts, "unicast")
	} else if t.Multicast {
		parts = append(parts, "multicast")
	}
	if t.Destination != "" {
		parts = append(parts, "destination="+t.Destination)
	}
	if t.Source != "" {
		parts = append(parts, "source="+t.Source)
	}
	if t.HasInterleaved {
		parts = append(parts, fmt.Sprintf("interleaved=%d-%d", t.InterleavedRTP, t.InterleavedRTCP))
	}
	if t.HasClientPort {
		parts = append(parts, fmt.Sprintf("client_port=%d-%d", t.ClientRTP, t.ClientRTCP))
	}
	if t.HasServerPort {
		parts = append(parts, fmt.Sprintf("server_port=%d-%d", t.ServerRTP, t.ServerRTCP))
	}
	if t.HasPort {
		parts = append(parts, fmt.Sprintf("port=%d-%d", t.PortRTP, t.PortRTCP))
	}
	if t.HasTTL {
		parts = append(parts, fmt.Sprintf("ttl=%d", t.TTL))
	}
	if t.HasLayers {
		parts = append(parts, fmt.Sprintf("layers=%d", t.Layers))
	}
	if t.HasSSRC {
		parts = append(parts, fmt.Sprintf("ssrc=%08X", t.SSRC))
	}
	if t.Mode != "" {
		parts = append(parts, fmt.Sprintf(`mode="%s"`, strings.ToUpper(t.Mode)))
	}
	if t.Append {
		parts = append(parts, "append")
	}
	return strings.Join(parts, ";")
}

// RTPInfoEntry represents one track inside an RTSP RTP-Info header (RFC 2326 §12.33).
type RTPInfoEntry struct {
	URL     string
	Seq     uint16
	RTPTime uint32
}

// FormatRTPInfo formats an RTP-Info header string.
func FormatRTPInfo(entries []RTPInfoEntry) string {
	parts := make([]string, 0, len(entries))
	for _, e := range entries {
		parts = append(parts, fmt.Sprintf("url=%s;seq=%d;rtptime=%d", e.URL, e.Seq, e.RTPTime))
	}
	return strings.Join(parts, ", ")
}

// ParseRTPInfo parses an RTSP RTP-Info response header.
func ParseRTPInfo(hdr string) []RTPInfoEntry {
	var out []RTPInfoEntry
	for _, item := range strings.Split(hdr, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		var e RTPInfoEntry
		for _, tok := range strings.Split(item, ";") {
			kv := strings.SplitN(strings.TrimSpace(tok), "=", 2)
			if len(kv) != 2 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(kv[0]))
			v := strings.Trim(strings.TrimSpace(kv[1]), `"`)
			switch k {
			case "url":
				e.URL = v
			case "seq":
				if n, err := strconv.ParseUint(v, 10, 16); err == nil {
					e.Seq = uint16(n)
				}
			case "rtptime":
				if n, err := strconv.ParseUint(v, 10, 32); err == nil {
					e.RTPTime = uint32(n)
				}
			}
		}
		if e.URL != "" {
			out = append(out, e)
		}
	}
	return out
}

// ValidateRange checks basic RFC 2326 §3.5-3.7 / §12.29 Range header syntax.
// Negative NPT ranges are rejected per RTSP 1.0 (status 457).
func ValidateRange(hdr string) bool {
	hdr = strings.TrimSpace(hdr)
	if hdr == "" {
		return true
	}
	lower := strings.ToLower(hdr)
	if strings.HasPrefix(lower, "npt=") {
		spec := strings.TrimSpace(lower[4:])
		if strings.HasPrefix(spec, "-") {
			// RFC 2326 §3.6 forbids negative NPT (e.g. npt=-10).
			return false
		}
		bounds := strings.SplitN(spec, "-", 2)
		if bounds[0] == "now" {
			return true
		}
		return bounds[0] != ""
	}
	return strings.HasPrefix(lower, "smpte") || strings.HasPrefix(lower, "clock=")
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// GenerateSessionID returns a random 16-hex-char session ID (>= 8 chars per RFC 2326 §3.4).
func GenerateSessionID() string {
	return strings.ToUpper(randHex(8))
}

func randUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func randUint16() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ParseAuthParams parses scheme and key=value pairs from Authorization / WWW-Authenticate.
func ParseAuthParams(hdr string) (scheme string, params map[string]string) {
	hdr = strings.TrimSpace(hdr)
	params = make(map[string]string)
	if hdr == "" {
		return "", params
	}
	sp := strings.IndexByte(hdr, ' ')
	if sp < 0 {
		return strings.ToLower(hdr), params
	}
	scheme = strings.ToLower(strings.TrimSpace(hdr[:sp]))
	rest := strings.TrimSpace(hdr[sp+1:])
	if scheme == "basic" {
		params["token"] = rest
		return scheme, params
	}
	for _, part := range strings.Split(rest, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.Trim(strings.TrimSpace(kv[1]), `"`)
		params[k] = v
	}
	return scheme, params
}

// ComputeDigestResponse computes RFC 2069 (empty qop) or RFC 2617 (qop="auth") MD5 Digest.
func ComputeDigestResponse(user, realm, pass, method, uri, nonce, nc, cnonce, qop string) string {
	ha1 := md5Hex(fmt.Sprintf("%s:%s:%s", user, realm, pass))
	ha2 := md5Hex(fmt.Sprintf("%s:%s", method, uri))
	if strings.EqualFold(qop, "auth") {
		return md5Hex(fmt.Sprintf("%s:%s:%s:%s:%s:%s", ha1, nonce, nc, cnonce, "auth", ha2))
	}
	return md5Hex(fmt.Sprintf("%s:%s:%s", ha1, nonce, ha2))
}

// BuildBasicHeader builds an HTTP/RTSP Basic Authorization header.
func BuildBasicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// ParseBasicHeader decodes a Basic Authorization header.
func ParseBasicHeader(hdr string) (user, pass string, ok bool) {
	hdr = strings.TrimSpace(hdr)
	if !strings.HasPrefix(strings.ToLower(hdr), "basic ") {
		return "", "", false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[6:]))
	if err != nil {
		return "", "", false
	}
	idx := strings.IndexByte(string(b), ':')
	if idx < 0 {
		return "", "", false
	}
	return string(b[:idx]), string(b[idx+1:]), true
}

// BuildAuthHeader responds to a WWW-Authenticate challenge (Basic or Digest) using nc="00000001".
func BuildAuthHeader(user, pass, chalHeader, method, uri string) string {
	return BuildAuthHeaderNC(user, pass, chalHeader, method, uri, "00000001")
}

// BuildAuthHeaderNC responds to a WWW-Authenticate challenge with an explicit Digest nonce-count (8-hex).
func BuildAuthHeaderNC(user, pass, chalHeader, method, uri, nc string) string {
	scheme, params := ParseAuthParams(chalHeader)
	if scheme == "basic" {
		return BuildBasicHeader(user, pass)
	}
	realm := params["realm"]
	nonce := params["nonce"]
	qop := params["qop"]
	if strings.Contains(qop, ",") {
		qop = "auth"
	} else if !strings.EqualFold(qop, "auth") {
		qop = ""
	}
	if nc == "" {
		nc = "00000001"
	}
	cnonce := randHex(4)
	resp := ComputeDigestResponse(user, realm, pass, method, uri, nonce, nc, cnonce, qop)
	out := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=MD5`,
		user, realm, nonce, uri, resp)
	if qop != "" {
		out += fmt.Sprintf(`, qop=%s, nc=%s, cnonce="%s"`, qop, nc, cnonce)
	}
	return out
}

// RedactAuthHeader masks sensitive credential material in Authorization / WWW-Authenticate logs.
func RedactAuthHeader(name, value string) string {
	ln := strings.ToLower(name)
	if ln == "authorization" || ln == "proxy-authorization" {
		scheme, params := ParseAuthParams(value)
		if scheme == "basic" {
			return "Basic ***"
		}
		if scheme == "digest" {
			var parts []string
			for _, k := range []string{"username", "realm", "uri", "algorithm", "qop", "nc"} {
				if v := params[k]; v != "" {
					parts = append(parts, fmt.Sprintf(`%s="%s"`, k, v))
				}
			}
			if n := params["nonce"]; n != "" {
				if len(n) > 6 {
					n = n[:6] + "***"
				} else {
					n = "***"
				}
				parts = append(parts, fmt.Sprintf(`nonce="%s"`, n))
			}
			parts = append(parts, `response="***"`)
			return "Digest " + strings.Join(parts, ", ")
		}
		return "***"
	}
	if ln == "www-authenticate" || ln == "proxy-authenticate" {
		scheme, params := ParseAuthParams(value)
		if scheme == "digest" {
			var parts []string
			if v := params["realm"]; v != "" {
				parts = append(parts, fmt.Sprintf(`realm="%s"`, v))
			}
			if n := params["nonce"]; n != "" {
				if len(n) > 6 {
					n = n[:6] + "***"
				} else {
					n = "***"
				}
				parts = append(parts, fmt.Sprintf(`nonce="%s"`, n))
			}
			if v := params["algorithm"]; v != "" {
				parts = append(parts, "algorithm="+v)
			}
			if v := params["qop"]; v != "" {
				parts = append(parts, fmt.Sprintf(`qop="%s"`, v))
			}
			return "Digest " + strings.Join(parts, ", ")
		}
	}
	return value
}

// ParseStreamAndTrack extracts the normalized stream path (e.g. "/live") and optional
// track control segment (e.g. "trackID=1") from an RTSP Request-URI.
func ParseStreamAndTrack(rawURI string) (streamPath string, trackID string) {
	if rawURI == "*" || strings.TrimSpace(rawURI) == "" {
		return "/", ""
	}
	path := rawURI
	if u, err := url.Parse(rawURI); err == nil && u.Path != "" {
		path = u.Path
	}
	path = "/" + strings.Trim(path, "/")
	idx := strings.LastIndex(path, "/")
	if idx > 0 {
		tail := path[idx+1:]
		tl := strings.ToLower(tail)
		if strings.HasPrefix(tl, "trackid=") || strings.HasPrefix(tl, "track=") || strings.HasPrefix(tl, "streamid=") {
			return path[:idx], tail
		}
	}
	return path, ""
}

// FormatSummary returns a compact single-line summary for frame logging.
func FormatSummary(m Message) string {
	if m.IsResponse {
		return fmt.Sprintf("RTSP/1.0 %d %s | CSeq=%s", m.StatusCode, m.Reason, m.Get("CSeq"))
	}
	return fmt.Sprintf("%s %s | CSeq=%s", m.Method, m.URI, m.Get("CSeq"))
}
