// Package nats implements a pure-Go NATS Core Client Protocol (TCP 4222) broker and client simulator.
package nats

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
	ProtocolID = "nats"
	// DefaultPort is the standard NATS client plaintext TCP port.
	DefaultPort = 4222
	// ServerVersion is reported in the INFO frame version field.
	ServerVersion = "2.10.0"
	// ClientVersion is reported in the CONNECT frame version field.
	ClientVersion = "1.0.0"
	// RedactedPlaceholder replaces secrets in RawHex, Summary, and Fields.
	RedactedPlaceholder = "***REDACTED***"
	// HeaderVersionLine is the mandatory first line of NATS/1.0 header blocks.
	HeaderVersionLine = "NATS/1.0"
	// DefaultMaxPayload is the default NATS maximum payload size (1 MiB).
	DefaultMaxPayload = 1024 * 1024
	// DefaultMaxControlLine is the default max control line length (4096 B).
	DefaultMaxControlLine = 4096
	// DefaultMaxConnectLine is the max allowed CONNECT/INFO JSON line length.
	DefaultMaxConnectLine = 16384
	maxRawLogCaptureBytes = 4096
)

// NATS protocol operation names (normalized uppercase).
const (
	OpINFO    = "INFO"
	OpCONNECT = "CONNECT"
	OpPUB     = "PUB"
	OpHPUB    = "HPUB"
	OpSUB     = "SUB"
	OpUNSUB   = "UNSUB"
	OpMSG     = "MSG"
	OpHMSG    = "HMSG"
	OpPING    = "PING"
	OpPONG    = "PONG"
	OpOK      = "+OK"
	OpERR     = "-ERR"
)

// Header is a single ordered NATS message header entry (JSON-safe).
type Header struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// ServerInfo mirrors the JSON payload sent in NATS INFO frames.
type ServerInfo struct {
	ServerID     string `json:"server_id"`
	ServerName   string `json:"server_name"`
	Version      string `json:"version"`
	Proto        int    `json:"proto"`
	Go           string `json:"go"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Headers      bool   `json:"headers"`
	MaxPayload   int    `json:"max_payload"`
	ClientID     uint64 `json:"client_id,omitempty"`
	AuthRequired bool   `json:"auth_required,omitempty"`
	TLSRequired  bool   `json:"tls_required,omitempty"`
	ClientIP     string `json:"client_ip,omitempty"`
	JetStream    bool   `json:"jetstream,omitempty"`
}

// ConnectOpts mirrors the JSON payload sent in NATS CONNECT frames.
type ConnectOpts struct {
	Verbose      bool   `json:"verbose"`
	Pedantic     bool   `json:"pedantic"`
	TLSRequired  bool   `json:"tls_required"`
	AuthToken    string `json:"auth_token,omitempty"`
	User         string `json:"user,omitempty"`
	Pass         string `json:"pass,omitempty"`
	Name         string `json:"name,omitempty"`
	Lang         string `json:"lang"`
	Version      string `json:"version"`
	Protocol     int    `json:"protocol"`
	Echo         *bool  `json:"echo,omitempty"`
	Headers      bool   `json:"headers,omitempty"`
	NoResponders bool   `json:"no_responders,omitempty"`
}

// Command represents any decoded NATS Core Client Protocol frame.
type Command struct {
	Op           string
	RawOp        string
	RawJSON      string
	Subject      string
	ReplyTo      string
	Queue        string
	SID          string
	MaxMsgs      *int
	HeaderBytes  int
	TotalBytes   int
	NumBytes     int
	StatusLine   string
	Headers      []Header
	RawHeader    []byte
	Payload      []byte
	ErrMsg       string
	Raw          []byte
	ControlEnded string // "\r\n" or "\n"
}

// ProtocolError represents a NATS framing or syntax error mapped to -ERR.
type ProtocolError struct {
	Code        string
	Message     string
	Recoverable bool
	Raw         []byte
}

func (e *ProtocolError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return e.Code
}

// readControlLine reads one line ending with '\n' up to maxLen bytes, preserving raw bytes.
func readControlLine(br *bufio.Reader, maxLen int) (line string, ending string, raw []byte, err error) {
	if maxLen <= 0 {
		maxLen = DefaultMaxControlLine
	}
	var buf []byte
	for {
		b, rerr := br.ReadByte()
		if rerr != nil {
			return "", "", buf, rerr
		}
		buf = append(buf, b)
		if b == '\n' {
			trimmed := buf[:len(buf)-1]
			ending = "\n"
			if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
				trimmed = trimmed[:len(trimmed)-1]
				ending = "\r\n"
			}
			return string(trimmed), ending, buf, nil
		}
		if len(buf) > maxLen {
			return "", "", buf, &ProtocolError{
				Code:    "Maximum Control Line Exceeded",
				Message: fmt.Sprintf(core.Tr("控制行超过上限 (%d B)", "Control line exceeds limit (%d B)"), maxLen),
				Raw:     trimLogBytes(buf),
			}
		}
	}
}

func trimLogBytes(b []byte) []byte {
	if len(b) <= maxRawLogCaptureBytes {
		return append([]byte(nil), b...)
	}
	return append([]byte(nil), b[:maxRawLogCaptureBytes]...)
}

func splitFields(s string) []string {
	var out []string
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		start := i
		for i < n && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		out = append(out, s[start:i])
	}
	return out
}

func parseNonNegInt(s string) (int, error) {
	if s == "" {
		return 0, errors.New(core.Tr("数值为空", "empty integer"))
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf(core.Tr("非法非负整数: %q", "invalid non-negative integer: %q"), s)
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf(core.Tr("非法非负整数: %q", "invalid non-negative integer: %q"), s)
	}
	return v, nil
}

// ReadCommand strictly parses one NATS wire frame from br using bufio.Reader + io.ReadFull.
// Handles coalesced pipelined commands, byte-by-byte fragmentation, binary payloads with \r\n/\x00,
// and case-insensitive operation verbs per server/parser.go.
func ReadCommand(br *bufio.Reader, maxControlLine, maxPayload int) (Command, error) {
	if maxControlLine <= 0 {
		maxControlLine = DefaultMaxControlLine
	}
	if maxPayload <= 0 {
		maxPayload = DefaultMaxPayload
	}
	lineLimit := maxControlLine
	if DefaultMaxConnectLine > lineLimit {
		lineLimit = DefaultMaxConnectLine
	}

	line, ending, rawLine, err := readControlLine(br, lineLimit)
	if err != nil {
		return Command{}, err
	}

	// Find first token (verb).
	trimmed := strings.TrimLeft(line, " \t")
	if trimmed == "" {
		return Command{}, &ProtocolError{
			Code:    "Unknown Protocol Operation",
			Message: core.Tr("空控制行", "Empty control line"),
			Raw:     trimLogBytes(rawLine),
		}
	}
	var rawOp, rest string
	if idx := strings.IndexAny(trimmed, " \t"); idx >= 0 {
		rawOp = trimmed[:idx]
		rest = strings.TrimLeft(trimmed[idx+1:], " \t")
	} else {
		rawOp = trimmed
	}
	op := strings.ToUpper(rawOp)

	// Enforce stricter maxControlLine for non-CONNECT/INFO control lines.
	if op != OpCONNECT && op != OpINFO && len(line) > maxControlLine {
		return Command{}, &ProtocolError{
			Code:    "Maximum Control Line Exceeded",
			Message: fmt.Sprintf(core.Tr("控制行超过上限 (%d > %d B)", "Control line exceeds limit (%d > %d B)"), len(line), maxControlLine),
			Raw:     trimLogBytes(rawLine),
		}
	}

	cmd := Command{
		Op:           op,
		RawOp:        rawOp,
		ControlEnded: ending,
	}

	var rawBuf bytes.Buffer
	appendRaw := func(p []byte) {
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
	appendRaw(rawLine)

	switch op {
	case OpPING, OpPONG, OpOK:
		if rest != "" {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("%s 不接受参数: %q", "%s takes no arguments: %q"), op, rest),
				Raw:     rawBuf.Bytes(),
			}
		}
		cmd.Raw = rawBuf.Bytes()
		return cmd, nil

	case OpINFO, OpCONNECT:
		if rest == "" {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("%s 缺少 JSON 参数", "%s missing JSON payload"), op),
				Raw:     rawBuf.Bytes(),
			}
		}
		cmd.RawJSON = strings.TrimSpace(rest)
		cmd.Raw = rawBuf.Bytes()
		return cmd, nil

	case OpERR:
		msg := strings.TrimSpace(rest)
		if len(msg) >= 2 && ((msg[0] == '\'' && msg[len(msg)-1] == '\'') || (msg[0] == '"' && msg[len(msg)-1] == '"')) {
			msg = msg[1 : len(msg)-1]
		}
		cmd.ErrMsg = msg
		cmd.Raw = rawBuf.Bytes()
		return cmd, nil

	case OpSUB:
		args := splitFields(rest)
		if len(args) != 2 && len(args) != 3 {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("SUB 参数数量错误: %q（期望 2 或 3 项）", "Invalid SUB arg count: %q (expected 2 or 3)"), rest),
				Raw:     rawBuf.Bytes(),
			}
		}
		cmd.Subject = args[0]
		if len(args) == 3 {
			cmd.Queue = args[1]
			cmd.SID = args[2]
		} else {
			cmd.SID = args[1]
		}
		cmd.Raw = rawBuf.Bytes()
		return cmd, nil

	case OpUNSUB:
		args := splitFields(rest)
		if len(args) != 1 && len(args) != 2 {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("UNSUB 参数数量错误: %q（期望 1 或 2 项）", "Invalid UNSUB arg count: %q (expected 1 or 2)"), rest),
				Raw:     rawBuf.Bytes(),
			}
		}
		cmd.SID = args[0]
		if len(args) == 2 {
			n, perr := parseNonNegInt(args[1])
			if perr != nil {
				return cmd, &ProtocolError{
					Code:    "Parser Error",
					Message: fmt.Sprintf(core.Tr("UNSUB max_msgs 非法: %v", "Invalid UNSUB max_msgs: %v"), perr),
					Raw:     rawBuf.Bytes(),
				}
			}
			cmd.MaxMsgs = &n
		}
		cmd.Raw = rawBuf.Bytes()
		return cmd, nil

	case OpPUB:
		args := splitFields(rest)
		if len(args) != 2 && len(args) != 3 {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("PUB 参数数量错误: %q（期望 2 或 3 项）", "Invalid PUB arg count: %q (expected 2 or 3)"), rest),
				Raw:     rawBuf.Bytes(),
			}
		}
		cmd.Subject = args[0]
		sizeStr := args[1]
		if len(args) == 3 {
			cmd.ReplyTo = args[1]
			sizeStr = args[2]
		}
		sz, perr := parseNonNegInt(sizeStr)
		if perr != nil {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("PUB 字节长度非法: %v", "Invalid PUB byte count: %v"), perr),
				Raw:     rawBuf.Bytes(),
			}
		}
		if sz > maxPayload {
			return cmd, &ProtocolError{
				Code:    "Maximum Payload Violation",
				Message: fmt.Sprintf(core.Tr("PUB 载荷超过上限 (%d > %d B)", "PUB payload exceeds max_payload (%d > %d B)"), sz, maxPayload),
				Raw:     rawBuf.Bytes(),
			}
		}
		payload, tail, rerr := readPayloadAndCRLF(br, sz)
		if rerr != nil {
			return cmd, rerr
		}
		appendRaw(payload)
		appendRaw(tail)
		cmd.NumBytes = sz
		cmd.TotalBytes = sz
		cmd.Payload = payload
		cmd.Raw = rawBuf.Bytes()
		return cmd, nil

	case OpHPUB:
		args := splitFields(rest)
		if len(args) != 3 && len(args) != 4 {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("HPUB 参数数量错误: %q（期望 3 或 4 项）", "Invalid HPUB arg count: %q (expected 3 or 4)"), rest),
				Raw:     rawBuf.Bytes(),
			}
		}
		cmd.Subject = args[0]
		hdrStr, totalStr := args[1], args[2]
		if len(args) == 4 {
			cmd.ReplyTo = args[1]
			hdrStr, totalStr = args[2], args[3]
		}
		hdrLen, perr := parseNonNegInt(hdrStr)
		if perr != nil {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("HPUB 头部字节数非法: %v", "Invalid HPUB header bytes: %v"), perr),
				Raw:     rawBuf.Bytes(),
			}
		}
		totalLen, perr := parseNonNegInt(totalStr)
		if perr != nil {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("HPUB 总字节数非法: %v", "Invalid HPUB total bytes: %v"), perr),
				Raw:     rawBuf.Bytes(),
			}
		}
		if hdrLen > totalLen {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("HPUB 头部长度 (%d) 大于总长度 (%d)", "HPUB header bytes (%d) exceed total bytes (%d)"), hdrLen, totalLen),
				Raw:     rawBuf.Bytes(),
			}
		}
		if totalLen > maxPayload {
			return cmd, &ProtocolError{
				Code:    "Maximum Payload Violation",
				Message: fmt.Sprintf(core.Tr("HPUB 总载荷超过上限 (%d > %d B)", "HPUB total size exceeds max_payload (%d > %d B)"), totalLen, maxPayload),
				Raw:     rawBuf.Bytes(),
			}
		}
		data, tail, rerr := readPayloadAndCRLF(br, totalLen)
		if rerr != nil {
			return cmd, rerr
		}
		appendRaw(data)
		appendRaw(tail)
		cmd.HeaderBytes = hdrLen
		cmd.TotalBytes = totalLen
		cmd.NumBytes = totalLen - hdrLen
		cmd.RawHeader = data[:hdrLen]
		cmd.Payload = data[hdrLen:]
		if hdrLen > 0 {
			stLine, hdrs, herr := ParseHeaderBlock(cmd.RawHeader)
			if herr != nil {
				return cmd, &ProtocolError{
					Code:    "Parser Error",
					Message: herr.Error(),
					Raw:     rawBuf.Bytes(),
				}
			}
			cmd.StatusLine = stLine
			cmd.Headers = hdrs
		}
		cmd.Raw = rawBuf.Bytes()
		return cmd, nil

	case OpMSG:
		args := splitFields(rest)
		if len(args) != 3 && len(args) != 4 {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("MSG 参数数量错误: %q（期望 3 或 4 项）", "Invalid MSG arg count: %q (expected 3 or 4)"), rest),
				Raw:     rawBuf.Bytes(),
			}
		}
		cmd.Subject = args[0]
		cmd.SID = args[1]
		sizeStr := args[2]
		if len(args) == 4 {
			cmd.ReplyTo = args[2]
			sizeStr = args[3]
		}
		sz, perr := parseNonNegInt(sizeStr)
		if perr != nil {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("MSG 字节长度非法: %v", "Invalid MSG byte count: %v"), perr),
				Raw:     rawBuf.Bytes(),
			}
		}
		if sz > maxPayload {
			return cmd, &ProtocolError{
				Code:    "Maximum Payload Violation",
				Message: fmt.Sprintf(core.Tr("MSG 载荷超过上限 (%d > %d B)", "MSG payload exceeds max_payload (%d > %d B)"), sz, maxPayload),
				Raw:     rawBuf.Bytes(),
			}
		}
		payload, tail, rerr := readPayloadAndCRLF(br, sz)
		if rerr != nil {
			return cmd, rerr
		}
		appendRaw(payload)
		appendRaw(tail)
		cmd.NumBytes = sz
		cmd.TotalBytes = sz
		cmd.Payload = payload
		cmd.Raw = rawBuf.Bytes()
		return cmd, nil

	case OpHMSG:
		args := splitFields(rest)
		if len(args) != 4 && len(args) != 5 {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("HMSG 参数数量错误: %q（期望 4 或 5 项）", "Invalid HMSG arg count: %q (expected 4 or 5)"), rest),
				Raw:     rawBuf.Bytes(),
			}
		}
		cmd.Subject = args[0]
		cmd.SID = args[1]
		hdrStr, totalStr := args[2], args[3]
		if len(args) == 5 {
			cmd.ReplyTo = args[2]
			hdrStr, totalStr = args[3], args[4]
		}
		hdrLen, perr := parseNonNegInt(hdrStr)
		if perr != nil {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("HMSG 头部字节数非法: %v", "Invalid HMSG header bytes: %v"), perr),
				Raw:     rawBuf.Bytes(),
			}
		}
		totalLen, perr := parseNonNegInt(totalStr)
		if perr != nil {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("HMSG 总字节数非法: %v", "Invalid HMSG total bytes: %v"), perr),
				Raw:     rawBuf.Bytes(),
			}
		}
		if hdrLen > totalLen {
			return cmd, &ProtocolError{
				Code:    "Parser Error",
				Message: fmt.Sprintf(core.Tr("HMSG 头部长度 (%d) 大于总长度 (%d)", "HMSG header bytes (%d) exceed total bytes (%d)"), hdrLen, totalLen),
				Raw:     rawBuf.Bytes(),
			}
		}
		if totalLen > maxPayload {
			return cmd, &ProtocolError{
				Code:    "Maximum Payload Violation",
				Message: fmt.Sprintf(core.Tr("HMSG 总载荷超过上限 (%d > %d B)", "HMSG total size exceeds max_payload (%d > %d B)"), totalLen, maxPayload),
				Raw:     rawBuf.Bytes(),
			}
		}
		data, tail, rerr := readPayloadAndCRLF(br, totalLen)
		if rerr != nil {
			return cmd, rerr
		}
		appendRaw(data)
		appendRaw(tail)
		cmd.HeaderBytes = hdrLen
		cmd.TotalBytes = totalLen
		cmd.NumBytes = totalLen - hdrLen
		cmd.RawHeader = data[:hdrLen]
		cmd.Payload = data[hdrLen:]
		if hdrLen > 0 {
			stLine, hdrs, herr := ParseHeaderBlock(cmd.RawHeader)
			if herr != nil {
				return cmd, &ProtocolError{
					Code:    "Parser Error",
					Message: herr.Error(),
					Raw:     rawBuf.Bytes(),
				}
			}
			cmd.StatusLine = stLine
			cmd.Headers = hdrs
		}
		cmd.Raw = rawBuf.Bytes()
		return cmd, nil

	default:
		return cmd, &ProtocolError{
			Code:    "Unknown Protocol Operation",
			Message: fmt.Sprintf(core.Tr("未知协议操作: %q", "Unknown protocol operation: %q"), rawOp),
			Raw:     rawBuf.Bytes(),
		}
	}
}

func readPayloadAndCRLF(br *bufio.Reader, size int) ([]byte, []byte, error) {
	payload := make([]byte, size)
	if size > 0 {
		if _, err := io.ReadFull(br, payload); err != nil {
			return nil, nil, err
		}
	}
	var tail [2]byte
	if _, err := io.ReadFull(br, tail[:]); err != nil {
		return nil, nil, err
	}
	if tail[0] != '\r' || tail[1] != '\n' {
		return nil, nil, &ProtocolError{
			Code:    "Parser Error",
			Message: fmt.Sprintf(core.Tr("载荷后缺少 CRLF 终止符（实际 0x%02X 0x%02X）", "Expected CRLF after payload, got 0x%02X 0x%02X"), tail[0], tail[1]),
		}
	}
	return payload, tail[:], nil
}

// EncodeHeaderBlock encodes NATS/1.0 headers terminated by CRLF CRLF.
func EncodeHeaderBlock(headers []Header) []byte {
	var buf bytes.Buffer
	buf.WriteString(HeaderVersionLine)
	buf.WriteString("\r\n")
	for _, h := range headers {
		k := strings.TrimSpace(h.Key)
		if k == "" {
			continue
		}
		v := strings.ReplaceAll(strings.ReplaceAll(h.Value, "\r", ""), "\n", "")
		buf.WriteString(k)
		buf.WriteString(": ")
		buf.WriteString(v)
		buf.WriteString("\r\n")
	}
	buf.WriteString("\r\n")
	return buf.Bytes()
}

// EncodeStatusHeaderBlock encodes a status-only NATS/1.0 header block (e.g. 503 No Responders).
func EncodeStatusHeaderBlock(statusText string) []byte {
	return []byte(HeaderVersionLine + " " + statusText + "\r\n\r\n")
}

// ParseHeaderBlock parses a NATS/1.0 header block including optional inline status line.
func ParseHeaderBlock(raw []byte) (statusLine string, headers []Header, err error) {
	if len(raw) == 0 {
		return "", nil, nil
	}
	if !bytes.HasSuffix(raw, []byte("\r\n\r\n")) {
		return "", nil, errors.New(core.Tr("NATS 头部块必须以 \\r\\n\\r\\n 结尾", "NATS header block must end with \\r\\n\\r\\n"))
	}
	body := raw[:len(raw)-4]
	lines := strings.Split(string(body), "\r\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], HeaderVersionLine) {
		return "", nil, errors.New(core.Tr("NATS 头部块首行必须为 NATS/1.0", "NATS header block must start with NATS/1.0"))
	}
	first := lines[0]
	if len(first) > len(HeaderVersionLine) {
		statusLine = strings.TrimSpace(first[len(HeaderVersionLine):])
	}
	for _, ln := range lines[1:] {
		if ln == "" {
			continue
		}
		sep := strings.IndexByte(ln, ':')
		if sep <= 0 {
			return statusLine, headers, fmt.Errorf(core.Tr("非法头部行: %q", "Malformed header line: %q"), ln)
		}
		headers = append(headers, Header{
			Key:   strings.TrimSpace(ln[:sep]),
			Value: strings.TrimSpace(ln[sep+1:]),
		})
	}
	return statusLine, headers, nil
}

// Encoders

func EncodeINFO(info ServerInfo) ([]byte, error) {
	data, err := json.Marshal(info)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString("INFO ")
	buf.Write(data)
	buf.WriteString("\r\n")
	return buf.Bytes(), nil
}

func EncodeCONNECT(opts ConnectOpts) ([]byte, error) {
	data, err := json.Marshal(opts)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString("CONNECT ")
	buf.Write(data)
	buf.WriteString("\r\n")
	return buf.Bytes(), nil
}

func EncodePUB(subject, replyTo string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("PUB ")
	buf.WriteString(subject)
	buf.WriteByte(' ')
	if replyTo != "" {
		buf.WriteString(replyTo)
		buf.WriteByte(' ')
	}
	buf.WriteString(strconv.Itoa(len(payload)))
	buf.WriteString("\r\n")
	buf.Write(payload)
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func EncodeHPUB(subject, replyTo string, rawHeader, payload []byte) []byte {
	hdrLen := len(rawHeader)
	totalLen := hdrLen + len(payload)
	var buf bytes.Buffer
	buf.WriteString("HPUB ")
	buf.WriteString(subject)
	buf.WriteByte(' ')
	if replyTo != "" {
		buf.WriteString(replyTo)
		buf.WriteByte(' ')
	}
	buf.WriteString(strconv.Itoa(hdrLen))
	buf.WriteByte(' ')
	buf.WriteString(strconv.Itoa(totalLen))
	buf.WriteString("\r\n")
	buf.Write(rawHeader)
	buf.Write(payload)
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func EncodeSUB(subject, queue, sid string) []byte {
	var buf bytes.Buffer
	buf.WriteString("SUB ")
	buf.WriteString(subject)
	buf.WriteByte(' ')
	if queue != "" {
		buf.WriteString(queue)
		buf.WriteByte(' ')
	}
	buf.WriteString(sid)
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func EncodeUNSUB(sid string, maxMsgs int) []byte {
	var buf bytes.Buffer
	buf.WriteString("UNSUB ")
	buf.WriteString(sid)
	if maxMsgs > 0 {
		buf.WriteByte(' ')
		buf.WriteString(strconv.Itoa(maxMsgs))
	}
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func EncodeMSG(subject, sid, replyTo string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("MSG ")
	buf.WriteString(subject)
	buf.WriteByte(' ')
	buf.WriteString(sid)
	buf.WriteByte(' ')
	if replyTo != "" {
		buf.WriteString(replyTo)
		buf.WriteByte(' ')
	}
	buf.WriteString(strconv.Itoa(len(payload)))
	buf.WriteString("\r\n")
	buf.Write(payload)
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func EncodeHMSG(subject, sid, replyTo string, rawHeader, payload []byte) []byte {
	hdrLen := len(rawHeader)
	totalLen := hdrLen + len(payload)
	var buf bytes.Buffer
	buf.WriteString("HMSG ")
	buf.WriteString(subject)
	buf.WriteByte(' ')
	buf.WriteString(sid)
	buf.WriteByte(' ')
	if replyTo != "" {
		buf.WriteString(replyTo)
		buf.WriteByte(' ')
	}
	buf.WriteString(strconv.Itoa(hdrLen))
	buf.WriteByte(' ')
	buf.WriteString(strconv.Itoa(totalLen))
	buf.WriteString("\r\n")
	buf.Write(rawHeader)
	buf.Write(payload)
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func EncodePING() []byte { return []byte("PING\r\n") }
func EncodePONG() []byte { return []byte("PONG\r\n") }
func EncodeOK() []byte   { return []byte("+OK\r\n") }
func EncodeERR(msg string) []byte {
	clean := strings.ReplaceAll(strings.ReplaceAll(msg, "\r", " "), "\n", " ")
	return []byte("-ERR '" + clean + "'\r\n")
}

// ValidateSubject validates a NATS subject token hierarchy per sublist.go rules.
func ValidateSubject(subj string, allowWildcard bool) error {
	if subj == "" {
		return errors.New(core.Tr("主题不能为空", "subject cannot be empty"))
	}
	if strings.ContainsAny(subj, " \t\r\n") {
		return fmt.Errorf(core.Tr("主题包含空白字符: %q", "subject contains whitespace: %q"), subj)
	}
	tokens := strings.Split(subj, ".")
	for i, tok := range tokens {
		if tok == "" {
			return fmt.Errorf(core.Tr("主题包含空分段: %q", "subject contains empty token: %q"), subj)
		}
		if tok == "*" {
			if !allowWildcard {
				return fmt.Errorf(core.Tr("发布主题不允许包含通配符 '*': %q", "publish subject cannot contain wildcard '*': %q"), subj)
			}
			continue
		}
		if tok == ">" {
			if !allowWildcard {
				return fmt.Errorf(core.Tr("发布主题不允许包含通配符 '>': %q", "publish subject cannot contain wildcard '>': %q"), subj)
			}
			if i != len(tokens)-1 {
				return fmt.Errorf(core.Tr("通配符 '>' 必须位于主题末尾: %q", "wildcard '>' must be the last token: %q"), subj)
			}
			continue
		}
		if strings.ContainsAny(tok, "*>") {
			return fmt.Errorf(core.Tr("通配符必须独占整个分段: %q", "wildcard must occupy an entire token: %q"), subj)
		}
	}
	return nil
}

// MatchSubject reports whether a literal published subject matches a subscription pattern.
// Supports '*' (single token) and '>' (one or more trailing tokens) per NATS spec.
func MatchSubject(pattern, subject string) bool {
	if pattern == subject {
		return true
	}
	ptoks := strings.Split(pattern, ".")
	stoks := strings.Split(subject, ".")
	for i, pt := range ptoks {
		if pt == ">" {
			return i < len(stoks)
		}
		if i >= len(stoks) {
			return false
		}
		if pt != "*" && pt != stoks[i] {
			return false
		}
	}
	return len(ptoks) == len(stoks)
}

// NewInbox returns a unique NATS request-reply inbox subject.
func NewInbox() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "_INBOX." + strings.ToUpper(hex.EncodeToString(b[:]))
}

// FormatPayloadForUI converts payload bytes into JSON-safe text & optional hex preview.
func FormatPayloadForUI(payload []byte) (text string, isBinary bool, payloadHex string) {
	if len(payload) == 0 {
		return "", false, ""
	}
	hasNul := bytes.IndexByte(payload, 0x00) >= 0
	if hasNul || !utf8.Valid(payload) {
		isBinary = true
		payloadHex = BytesToHex(payload, 512)
		limit := len(payload)
		truncated := false
		if limit > 512 {
			limit = 512
			truncated = true
		}
		var sb strings.Builder
		sb.Grow(limit)
		for i := 0; i < limit; i++ {
			b := payload[i]
			if b == 0x00 {
				sb.WriteString(`\x00`)
			} else if (b >= 0x20 && b <= 0x7E) || b == '\n' || b == '\r' || b == '\t' {
				sb.WriteByte(b)
			} else {
				fmt.Fprintf(&sb, `\x%02x`, b)
			}
		}
		if truncated {
			sb.WriteString("...")
		}
		return sb.String(), true, payloadHex
	}
	return string(payload), false, ""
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
