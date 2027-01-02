// Package stomp implements a pure-Go STOMP 1.0 / 1.1 / 1.2 broker and client simulator.
package stomp

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"protosim/core"
)

const (
	// ProtocolID uniquely identifies this plugin in the ProtoSim registry.
	ProtocolID = "stomp"
	// DefaultPort is the standard STOMP TCP port.
	DefaultPort = 61613
	// ServerBanner is sent in the CONNECTED frame server header.
	ServerBanner = "ProtocolSim-STOMP/1.2"
	// RedactedPlaceholder replaces passcode values in logs, RawHex, and Fields.
	RedactedPlaceholder = "***REDACTED***"
)

// Supported STOMP protocol versions.
const (
	Version10 = "1.0"
	Version11 = "1.1"
	Version12 = "1.2"
)

// STOMP commands (case-sensitive per specification).
const (
	CmdCONNECT     = "CONNECT"
	CmdSTOMP       = "STOMP"
	CmdCONNECTED   = "CONNECTED"
	CmdSEND        = "SEND"
	CmdSUBSCRIBE   = "SUBSCRIBE"
	CmdUNSUBSCRIBE = "UNSUBSCRIBE"
	CmdACK         = "ACK"
	CmdNACK        = "NACK"
	CmdBEGIN       = "BEGIN"
	CmdCOMMIT      = "COMMIT"
	CmdABORT       = "ABORT"
	CmdDISCONNECT  = "DISCONNECT"
	CmdMESSAGE     = "MESSAGE"
	CmdRECEIPT     = "RECEIPT"
	CmdERROR       = "ERROR"
)

// ACK modes for SUBSCRIBE.
const (
	AckAuto             = "auto"
	AckClient           = "client"
	AckClientIndividual = "client-individual"
)

// Default framing size limits.
const (
	DefaultMaxHeaders       = 128
	DefaultMaxHeaderLineLen = 8192
	DefaultMaxBodyBytes     = 1024 * 1024 // 1 MiB
	maxRawLogCaptureBytes   = 4096
)

// ReadLimits constrains incoming STOMP frame parsing to guard against unbounded allocation.
type ReadLimits struct {
	MaxHeaders       int
	MaxHeaderLineLen int
	MaxBodyBytes     int
}

func (l ReadLimits) normalized() ReadLimits {
	if l.MaxHeaders <= 0 {
		l.MaxHeaders = DefaultMaxHeaders
	}
	if l.MaxHeaderLineLen <= 0 {
		l.MaxHeaderLineLen = DefaultMaxHeaderLineLen
	}
	if l.MaxBodyBytes <= 0 {
		l.MaxBodyBytes = DefaultMaxBodyBytes
	}
	return l
}

// Header is a single ordered STOMP header entry.
type Header struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Frame represents a decoded STOMP frame or bare EOL heartbeat ping.
type Frame struct {
	Command     string
	Headers     []Header
	Body        []byte
	IsHeartbeat bool
	EOL         string // raw EOL bytes for heartbeats ("\n" or "\r\n")
}

// Get returns the FIRST matching header value per STOMP 1.2 repeated-header rules.
func (f Frame) Get(key string) (string, bool) {
	for _, h := range f.Headers {
		if h.Key == key {
			return h.Value, true
		}
	}
	return "", false
}

// GetOrEmpty returns the first matching header value or "".
func (f Frame) GetOrEmpty(key string) string {
	v, _ := f.Get(key)
	return v
}

// Has reports whether key is present in f.Headers.
func (f Frame) Has(key string) bool {
	_, ok := f.Get(key)
	return ok
}

// GetAll returns all values for key in wire order.
func (f Frame) GetAll(key string) []string {
	var out []string
	for _, h := range f.Headers {
		if h.Key == key {
			out = append(out, h.Value)
		}
	}
	return out
}

// Set replaces key with a single value (removing any duplicate entries).
func (f *Frame) Set(key, value string) {
	out := make([]Header, 0, len(f.Headers)+1)
	replaced := false
	for _, h := range f.Headers {
		if h.Key == key {
			if !replaced {
				out = append(out, Header{Key: key, Value: value})
				replaced = true
			}
			continue
		}
		out = append(out, h)
	}
	if !replaced {
		out = append(out, Header{Key: key, Value: value})
	}
	f.Headers = out
}

// Add appends a header entry.
func (f *Frame) Add(key, value string) {
	f.Headers = append(f.Headers, Header{Key: key, Value: value})
}

// ShouldEscapeHeaders reports whether STOMP 1.1/1.2 header escaping applies.
// STOMP 1.0 never escapes headers; CONNECT/STOMP/CONNECTED never escape headers.
func ShouldEscapeHeaders(cmd, version string) bool {
	if version == "" || version == Version10 {
		return false
	}
	switch cmd {
	case CmdCONNECT, CmdSTOMP, CmdCONNECTED:
		return false
	default:
		return true
	}
}

// EscapeHeader encodes CR, LF, colon, and backslash per STOMP 1.1/1.2 Value Encoding.
func EscapeHeader(s string) string {
	if !strings.ContainsAny(s, "\\\r\n:") {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			sb.WriteString(`\\`)
		case '\r':
			sb.WriteString(`\r`)
		case '\n':
			sb.WriteString(`\n`)
		case ':':
			sb.WriteString(`\c`)
		default:
			sb.WriteByte(s[i])
		}
	}
	return sb.String()
}

// UnescapeHeader decodes \r, \n, \c, and \\ per STOMP 1.1/1.2 Value Encoding.
// Undefined escape sequences (e.g. \t) or trailing backslashes return a fatal error.
func UnescapeHeader(s string) (string, error) {
	if !strings.ContainsRune(s, '\\') {
		return s, nil
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			sb.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			return "", errors.New(core.Tr("头部包含未闭合的转义符 '\\'", "Header contains trailing incomplete escape '\\'"))
		}
		i++
		switch s[i] {
		case 'r':
			sb.WriteByte('\r')
		case 'n':
			sb.WriteByte('\n')
		case 'c':
			sb.WriteByte(':')
		case '\\':
			sb.WriteByte('\\')
		default:
			return "", fmt.Errorf(core.Tr("头部包含未定义的转义序列 '\\%c'（STOMP 1.1/1.2 仅允许 \\r \\n \\c \\\\）", "Header contains undefined escape sequence '\\%c' (STOMP 1.1/1.2 only permits \\r \\n \\c \\\\)"), s[i])
		}
	}
	return sb.String(), nil
}

// AllowsBody reports whether cmd is allowed to carry a non-empty body per STOMP 1.2.
func AllowsBody(cmd string) bool {
	switch cmd {
	case CmdSEND, CmdMESSAGE, CmdERROR:
		return true
	default:
		return false
	}
}

// FrameError represents a STOMP framing/protocol violation suitable for returning in an ERROR frame.
type FrameError struct {
	Message   string
	ReceiptID string
	Raw       []byte
}

func (e *FrameError) Error() string { return e.Message }

// readBoundedLine reads up to maxLen bytes ending with LF, preserving whether the raw line ended with CRLF or LF.
func readBoundedLine(br *bufio.Reader, maxLen int) (line string, raw string, err error) {
	var buf []byte
	for {
		b, rerr := br.ReadByte()
		if rerr != nil {
			return "", "", rerr
		}
		buf = append(buf, b)
		if b == '\n' {
			raw = string(buf)
			trimmed := buf[:len(buf)-1]
			if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
				trimmed = trimmed[:len(trimmed)-1]
			}
			return string(trimmed), raw, nil
		}
		if len(buf) > maxLen {
			return "", string(buf), fmt.Errorf(core.Tr("帧行长度超过上限 (%d B)", "Frame line exceeds limit (%d B)"), maxLen)
		}
	}
}

// ReadFrame reads a single STOMP frame (or bare EOL heartbeat) from br.
// It uses bufio.Reader + io.ReadFull when content-length is present, handles both
// \r\n and \n EOLs, supports embedded NUL bytes with content-length, coalesced frames,
// and byte-by-byte fragmented streams without blocking past the terminating NUL octet.
func ReadFrame(br *bufio.Reader, version string, limits ReadLimits) (Frame, []byte, error) {
	limits = limits.normalized()
	var rawBuf bytes.Buffer
	captureRaw := func(p []byte) {
		if rawBuf.Len() >= maxRawLogCaptureBytes {
			return
		}
		rem := maxRawLogCaptureBytes - rawBuf.Len()
		if len(p) > rem {
			rawBuf.Write(p[:rem])
			return
		}
		rawBuf.Write(p)
	}

	cmdLine, rawCmd, err := readBoundedLine(br, limits.MaxHeaderLineLen)
	if err != nil {
		if rawCmd != "" {
			captureRaw([]byte(rawCmd))
			return Frame{}, rawBuf.Bytes(), &FrameError{Message: err.Error(), Raw: rawBuf.Bytes()}
		}
		return Frame{}, nil, err
	}
	captureRaw([]byte(rawCmd))

	// Bare EOL ("\n" or "\r\n") is a heartbeat or optional trailing EOL after a previous frame's NUL.
	if cmdLine == "" {
		return Frame{IsHeartbeat: true, EOL: rawCmd}, rawBuf.Bytes(), nil
	}

	if strings.ContainsAny(cmdLine, " \t\r") {
		return Frame{}, rawBuf.Bytes(), &FrameError{
			Message: fmt.Sprintf(core.Tr("非法 STOMP 命令名: %q", "Invalid STOMP command name: %q"), cmdLine),
			Raw:     rawBuf.Bytes(),
		}
	}

	frame := Frame{Command: cmdLine}
	escape := ShouldEscapeHeaders(cmdLine, version)
	if cmdLine == CmdCONNECT || cmdLine == CmdSTOMP || cmdLine == CmdCONNECTED {
		escape = false
	}

	var receiptHint string
	var escapeErr error
	for {
		line, rawLine, herr := readBoundedLine(br, limits.MaxHeaderLineLen)
		if herr != nil {
			captureRaw([]byte(rawLine))
			return frame, rawBuf.Bytes(), &FrameError{Message: herr.Error(), ReceiptID: receiptHint, Raw: rawBuf.Bytes()}
		}
		captureRaw([]byte(rawLine))
		if line == "" {
			break
		}
		if len(frame.Headers) >= limits.MaxHeaders {
			return frame, rawBuf.Bytes(), &FrameError{
				Message:   fmt.Sprintf(core.Tr("头部数量超过上限 (%d)", "Header count exceeds limit (%d)"), limits.MaxHeaders),
				ReceiptID: receiptHint,
				Raw:       rawBuf.Bytes(),
			}
		}
		sep := strings.IndexByte(line, ':')
		if sep <= 0 {
			return frame, rawBuf.Bytes(), &FrameError{
				Message:   fmt.Sprintf(core.Tr("非法头部格式（缺少 ':' 或头部名为空）: %q", "Malformed header line (missing ':' or empty key): %q"), line),
				ReceiptID: receiptHint,
				Raw:       rawBuf.Bytes(),
			}
		}
		k := line[:sep]
		v := line[sep+1:]
		// STOMP 1.2: NEVER trim or pad header names or values.
		if escape {
			var uerr error
			k, uerr = UnescapeHeader(k)
			if uerr != nil && escapeErr == nil {
				escapeErr = uerr
			}
			v, uerr = UnescapeHeader(v)
			if uerr != nil && escapeErr == nil {
				escapeErr = uerr
			}
		}
		if k == "receipt" && receiptHint == "" {
			receiptHint = v
		}
		frame.Headers = append(frame.Headers, Header{Key: k, Value: v})
	}

	if escapeErr != nil {
		// Consume body best-effort? No, connection must close on fatal protocol error per STOMP 1.2.
		return frame, rawBuf.Bytes(), &FrameError{Message: escapeErr.Error(), ReceiptID: receiptHint, Raw: rawBuf.Bytes()}
	}

	if clStr, hasCL := frame.Get("content-length"); hasCL {
		if clStr == "" || strings.ContainsAny(clStr, "+- \t") {
			return frame, rawBuf.Bytes(), &FrameError{
				Message:   fmt.Sprintf(core.Tr("非法 content-length 值: %q", "Invalid content-length value: %q"), clStr),
				ReceiptID: receiptHint,
				Raw:       rawBuf.Bytes(),
			}
		}
		cl, perr := strconv.Atoi(clStr)
		if perr != nil || cl < 0 {
			return frame, rawBuf.Bytes(), &FrameError{
				Message:   fmt.Sprintf(core.Tr("非法 content-length 值: %q", "Invalid content-length value: %q"), clStr),
				ReceiptID: receiptHint,
				Raw:       rawBuf.Bytes(),
			}
		}
		if cl > limits.MaxBodyBytes {
			return frame, rawBuf.Bytes(), &FrameError{
				Message:   fmt.Sprintf(core.Tr("帧体长度超过上限 (%d > %d)", "Frame body exceeds limit (%d > %d)"), cl, limits.MaxBodyBytes),
				ReceiptID: receiptHint,
				Raw:       rawBuf.Bytes(),
			}
		}
		if cl > 0 {
			body := make([]byte, cl)
			if _, rerr := io.ReadFull(br, body); rerr != nil {
				return frame, rawBuf.Bytes(), rerr
			}
			frame.Body = body
			captureRaw(body)
		}
		term, rerr := br.ReadByte()
		if rerr != nil {
			return frame, rawBuf.Bytes(), rerr
		}
		captureRaw([]byte{term})
		if term != 0x00 {
			return frame, rawBuf.Bytes(), &FrameError{
				Message:   fmt.Sprintf(core.Tr("content-length (%d) 之后未遇到终止 NUL (实际 0x%02X)", "Expected terminating NUL after content-length (%d), got 0x%02X"), cl, term),
				ReceiptID: receiptHint,
				Raw:       rawBuf.Bytes(),
			}
		}
	} else {
		var body []byte
		for {
			b, rerr := br.ReadByte()
			if rerr != nil {
				return frame, rawBuf.Bytes(), rerr
			}
			captureRaw([]byte{b})
			if b == 0x00 {
				break
			}
			if len(body) >= limits.MaxBodyBytes {
				return frame, rawBuf.Bytes(), &FrameError{
					Message:   fmt.Sprintf(core.Tr("帧体长度超过上限 (%d B)", "Frame body exceeds limit (%d B)"), limits.MaxBodyBytes),
					ReceiptID: receiptHint,
					Raw:       rawBuf.Bytes(),
				}
			}
			body = append(body, b)
		}
		if len(body) > 0 {
			frame.Body = body
		}
	}

	if len(frame.Body) > 0 && !AllowsBody(frame.Command) {
		return frame, rawBuf.Bytes(), &FrameError{
			Message:   fmt.Sprintf(core.Tr("命令 %s 不允许携带消息体（仅 SEND/MESSAGE/ERROR 允许）", "Command %s MUST NOT carry a body (only SEND/MESSAGE/ERROR permit bodies)"), frame.Command),
			ReceiptID: receiptHint,
			Raw:       rawBuf.Bytes(),
		}
	}

	return frame, rawBuf.Bytes(), nil
}

// Encode serializes a STOMP frame to wire bytes.
// When autoContentLength is true (or whenever Body contains an embedded NUL byte),
// content-length is populated to match len(Body).
func (f Frame) Encode(version string, autoContentLength bool) ([]byte, error) {
	if f.IsHeartbeat {
		if f.EOL == "\r\n" {
			return []byte("\r\n"), nil
		}
		return []byte("\n"), nil
	}
	if f.Command == "" {
		return nil, errors.New(core.Tr("STOMP 命令名不能为空", "STOMP command cannot be empty"))
	}
	if len(f.Body) > 0 && !AllowsBody(f.Command) {
		return nil, fmt.Errorf(core.Tr("命令 %s 不允许携带消息体", "Command %s MUST NOT carry a body"), f.Command)
	}

	headers := make([]Header, len(f.Headers))
	copy(headers, f.Headers)

	needsCL := bytes.IndexByte(f.Body, 0x00) >= 0 || (autoContentLength && len(f.Body) > 0)
	if needsCL {
		clVal := strconv.Itoa(len(f.Body))
		replaced := false
		for i := range headers {
			if headers[i].Key == "content-length" {
				headers[i].Value = clVal
				replaced = true
				break
			}
		}
		if !replaced {
			headers = append(headers, Header{Key: "content-length", Value: clVal})
		}
	}

	escape := ShouldEscapeHeaders(f.Command, version)
	var buf bytes.Buffer
	buf.WriteString(f.Command)
	buf.WriteByte('\n')
	for _, h := range headers {
		k, v := h.Key, h.Value
		if escape {
			k = EscapeHeader(k)
			v = EscapeHeader(v)
		}
		buf.WriteString(k)
		buf.WriteByte(':')
		buf.WriteString(v)
		buf.WriteByte('\n')
	}
	buf.WriteByte('\n')
	if len(f.Body) > 0 {
		buf.Write(f.Body)
	}
	buf.WriteByte(0x00)
	return buf.Bytes(), nil
}

// NegotiateVersion selects the highest version shared by acceptHeader and allowed.
// Per STOMP 1.2 §Protocol Negotiation, a missing accept-version implies "1.0".
func NegotiateVersion(acceptHeader string, allowed []string) (string, error) {
	if len(allowed) == 0 {
		allowed = []string{Version10, Version11, Version12}
	}
	allowSet := make(map[string]bool, len(allowed))
	for _, v := range allowed {
		v = strings.TrimSpace(v)
		if v != "" {
			allowSet[v] = true
		}
	}

	var clientVersions []string
	trimmed := strings.TrimSpace(acceptHeader)
	if trimmed == "" {
		clientVersions = []string{Version10}
	} else {
		for _, part := range strings.Split(trimmed, ",") {
			if v := strings.TrimSpace(part); v != "" {
				clientVersions = append(clientVersions, v)
			}
		}
	}

	clientSet := make(map[string]bool, len(clientVersions))
	for _, v := range clientVersions {
		clientSet[v] = true
	}

	for _, candidate := range []string{Version12, Version11, Version10} {
		if allowSet[candidate] && clientSet[candidate] {
			return candidate, nil
		}
	}
	return "", fmt.Errorf(core.Tr("无共同支持的 STOMP 版本（客户端=%v，服务端支持=%s）", "No common STOMP version (client=%v, server supports=%s)"), clientVersions, strings.Join(allowed, ","))
}

// ParseHeartbeat parses "x,y" (ms). Empty string is equivalent to "0,0".
func ParseHeartbeat(val string) (sendMs, recvMs int, err error) {
	s := strings.TrimSpace(val)
	if s == "" {
		return 0, 0, nil
	}
	parts := strings.Split(s, ",")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf(core.Tr("非法 heart-beat 头部: %q", "Invalid heart-beat header: %q"), val)
	}
	x, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	y, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || x < 0 || y < 0 {
		return 0, 0, fmt.Errorf(core.Tr("非法 heart-beat 数值: %q", "Invalid heart-beat values: %q"), val)
	}
	return x, y, nil
}

// NegotiateHeartbeat calculates negotiated client->server and server->client heartbeat intervals (ms).
func NegotiateHeartbeat(cx, cy, sx, sy int) (c2sMs, s2cMs int) {
	if cx > 0 && sy > 0 {
		c2sMs = cx
		if sy > c2sMs {
			c2sMs = sy
		}
	}
	if sx > 0 && cy > 0 {
		s2cMs = sx
		if cy > s2cMs {
			s2cMs = cy
		}
	}
	return c2sMs, s2cMs
}

// FormatBodyForUI produces JSON-safe string & hex representations without exposing raw []byte.
func FormatBodyForUI(body []byte) (text string, isBinary bool, bodyHex string) {
	if len(body) == 0 {
		return "", false, ""
	}
	hasNul := bytes.IndexByte(body, 0x00) >= 0
	if hasNul || !utf8.Valid(body) {
		isBinary = true
		bodyHex = BytesToHex(body, 512)
		var sb strings.Builder
		sb.Grow(len(body))
		limit := len(body)
		truncated := false
		if limit > 512 {
			limit = 512
			truncated = true
		}
		for i := 0; i < limit; i++ {
			b := body[i]
			if b == 0x00 {
				sb.WriteString(`\x00`)
			} else if b >= 0x20 && b <= 0x7E || b == '\n' || b == '\r' || b == '\t' {
				sb.WriteByte(b)
			} else {
				fmt.Fprintf(&sb, `\x%02x`, b)
			}
		}
		if truncated {
			sb.WriteString("...")
		}
		return sb.String(), true, bodyHex
	}
	return string(body), false, ""
}

// BytesToHex formats up to maxBytes as space-separated uppercase HEX.
func BytesToHex(b []byte, maxBytes int) string {
	if len(b) == 0 {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = 256
	}
	truncated := false
	if len(b) > maxBytes {
		b = b[:maxBytes]
		truncated = true
	}
	enc := strings.ToUpper(hex.EncodeToString(b))
	var out strings.Builder
	out.Grow(len(enc) + len(enc)/2)
	for i := 0; i < len(enc); i += 2 {
		if i > 0 {
			out.WriteByte(' ')
		}
		out.WriteString(enc[i : i+2])
	}
	if truncated {
		out.WriteString(" ...")
	}
	return out.String()
}

// TextToHex formats up to 256 bytes of text as space-separated uppercase HEX.
func TextToHex(s string) string {
	return BytesToHex([]byte(s), 256)
}

// IsTopicDestination reports whether dest uses pub/sub topic fanout semantics.
func IsTopicDestination(dest string) bool {
	return strings.HasPrefix(dest, "/topic/")
}
