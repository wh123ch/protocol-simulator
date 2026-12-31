// Package pop3 implements an RFC 1939 / RFC 2449 plain-TCP POP3 server and
// client simulator (explicitly without TLS / STLS / POP3S port 995).
package pop3

import (
	"bufio"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"protosim/core"
	"protosim/core/mail"
)

const (
	// ProtocolID uniquely identifies this plugin in the ProtoSim registry.
	ProtocolID = "pop3"
	// DefaultPort is the standard plain-TCP POP3 port (RFC 1939 §3).
	DefaultPort = 110
	// MaxCmdLineLen satisfies RFC 2449 §4 (at least 255 octets incl. CRLF).
	MaxCmdLineLen = 512
	// ImplementationTag is advertised in CAPA IMPLEMENTATION (RFC 2449 §6.9).
	ImplementationTag = "ProtocolSim-POP3-NoTLS-v1"
	// RedactedPlaceholder replaces PASS secrets in logs, fields, and RawHex.
	RedactedPlaceholder = "***REDACTED***"
)

// POP3 session states per RFC 1939 §3.
const (
	StateAuthorization = "AUTHORIZATION"
	StateTransaction   = "TRANSACTION"
	StateUpdate        = "UPDATE"
)

// ParseCommand splits a POP3 command line into uppercase keyword and raw argument.
// Per RFC 1939 §7, PASS allows spaces inside the password argument, so only the
// single separator space after the keyword is consumed.
func ParseCommand(line string) (cmd, arg string) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", ""
	}
	if idx := strings.IndexByte(line, ' '); idx >= 0 {
		cmd = strings.ToUpper(line[:idx])
		arg = line[idx+1:]
		return cmd, arg
	}
	if idx := strings.IndexByte(line, '\t'); idx >= 0 {
		cmd = strings.ToUpper(line[:idx])
		arg = line[idx+1:]
		return cmd, arg
	}
	return strings.ToUpper(line), ""
}

// IsMultiLineCommand reports whether a positive (+OK) response to line is
// expected to be multi-line terminated by CRLF.CRLF per RFC 1939 / RFC 2449.
func IsMultiLineCommand(line string) bool {
	cmd, arg := ParseCommand(line)
	trimmedArg := strings.TrimSpace(arg)
	switch cmd {
	case "CAPA", "RETR", "TOP":
		return true
	case "LIST", "UIDL":
		return trimmedArg == ""
	default:
		return false
	}
}

// ParseReplyFirstLine parses a POP3 status line (+OK / -ERR) and optional
// RFC 2449 §8 bracketed extended response code such as "[IN-USE]".
func ParseReplyFirstLine(line string) (ok bool, respCode string, text string, err error) {
	clean := strings.TrimRight(line, "\r\n")
	if strings.HasPrefix(clean, "+OK") && (len(clean) == 3 || clean[3] == ' ') {
		ok = true
		if len(clean) > 4 {
			text = clean[4:]
		}
	} else if strings.HasPrefix(clean, "-ERR") && (len(clean) == 4 || clean[4] == ' ') {
		ok = false
		if len(clean) > 5 {
			text = clean[5:]
		}
	} else {
		return false, "", "", fmt.Errorf(core.Tr("非法的 POP3 应答状态行: %q", "Invalid POP3 status line: %q"), clean)
	}
	if strings.HasPrefix(text, "[") {
		if end := strings.IndexByte(text, ']'); end > 1 {
			respCode = strings.ToUpper(text[1:end])
			text = strings.TrimLeft(text[end+1:], " ")
		}
	}
	return ok, respCode, text, nil
}

// ReadResponse reads a single-line or multi-line POP3 response from br.
// When multiLine is true and the status line is -ERR, reading stops immediately
// after the first line per RFC 1939 §3. Multi-line bodies are dot-unstuffed.
func ReadResponse(br *bufio.Reader, multiLine bool) (ok bool, firstLine string, bodyLines []string, raw string, err error) {
	var rawBuf strings.Builder
	first, err := br.ReadString('\n')
	if err != nil {
		return false, "", nil, "", err
	}
	rawBuf.WriteString(first)
	firstLine = strings.TrimRight(first, "\r\n")
	ok, _, _, perr := ParseReplyFirstLine(firstLine)
	if perr != nil {
		return false, firstLine, nil, rawBuf.String(), perr
	}
	if !multiLine || !ok {
		return ok, firstLine, nil, rawBuf.String(), nil
	}

	bodyLines, rerr := readMultiLineBody(br, &rawBuf)
	return ok, firstLine, bodyLines, rawBuf.String(), rerr
}

func readMultiLineBody(br *bufio.Reader, rawBuf *strings.Builder) (bodyLines []string, err error) {
	const maxRawCapture = 4096
	for {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			return bodyLines, rerr
		}
		if rawBuf != nil && rawBuf.Len() < maxRawCapture {
			rawBuf.WriteString(line)
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "." {
			break
		}
		if strings.HasPrefix(trimmed, ".") {
			trimmed = trimmed[1:]
		}
		bodyLines = append(bodyLines, trimmed)
	}
	return bodyLines, nil
}

// ExtractAPOPTimestamp extracts the RFC 1939 §7 "<timestamp@host>" banner challenge.
func ExtractAPOPTimestamp(greeting string) string {
	start := strings.IndexByte(greeting, '<')
	if start < 0 {
		return ""
	}
	end := strings.IndexByte(greeting[start:], '>')
	if end <= 1 {
		return ""
	}
	cand := greeting[start : start+end+1]
	if !strings.Contains(cand, "@") {
		return ""
	}
	return cand
}

// ComputeAPOPDigest returns lowercase hex MD5(timestamp + secret) per RFC 1939 §7.
func ComputeAPOPDigest(timestamp, secret string) string {
	sum := md5.Sum([]byte(timestamp + secret))
	return hex.EncodeToString(sum[:])
}

// FormatUIDL returns a persistent, RFC 1939 §7 compliant unique-id (0x21..0x7E, <=70 chars).
func FormatUIDL(uidValidity, uid uint32) string {
	return fmt.Sprintf("%d.%d", uidValidity, uid)
}

// EnsureTrailingCRLF guarantees non-empty raw messages end with CRLF.
func EnsureTrailingCRLF(raw string) string {
	norm := mail.EnsureCRLF(raw)
	if norm != "" && !strings.HasSuffix(norm, "\r\n") {
		return norm + "\r\n"
	}
	return norm
}

// SplitHeadersAndBodyLines splits an RFC 5322 message for POP3 TOP msg n (RFC 1939 §7).
func SplitHeadersAndBodyLines(raw string) (headers string, bodyLines []string) {
	norm := EnsureTrailingCRLF(raw)
	if idx := strings.Index(norm, "\r\n\r\n"); idx >= 0 {
		headers = norm[:idx]
		body := norm[idx+4:]
		if body == "" {
			return headers, nil
		}
		trimmed := strings.TrimSuffix(body, "\r\n")
		return headers, strings.Split(trimmed, "\r\n")
	}
	return strings.TrimSuffix(norm, "\r\n"), nil
}

// BuildTopPayload formats headers + blank line + first n body lines with CRLF endings.
func BuildTopPayload(raw string, n int) string {
	if n < 0 {
		n = 0
	}
	headers, bodyLines := SplitHeadersAndBodyLines(raw)
	var sb strings.Builder
	if headers != "" {
		sb.WriteString(headers)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")
	limit := n
	if limit > len(bodyLines) {
		limit = len(bodyLines)
	}
	for i := 0; i < limit; i++ {
		sb.WriteString(bodyLines[i])
		sb.WriteString("\r\n")
	}
	return sb.String()
}

// TextToHex formats up to 256 bytes of text as space-separated uppercase HEX.
func TextToHex(s string) string {
	if s == "" {
		return ""
	}
	b := []byte(s)
	truncated := false
	if len(b) > 256 {
		b = b[:256]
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

// ReplyResult is a JSON-safe representation of a single-line or multi-line POP3 reply.
type ReplyResult struct {
	OK        bool     `json:"ok"`
	Status    string   `json:"status"` // "+OK" | "-ERR"
	RespCode  string   `json:"respCode,omitempty"`
	FirstLine string   `json:"firstLine"`
	Message   string   `json:"message"`
	Lines     []string `json:"lines,omitempty"`
}

// StatInfo summarizes STAT output (RFC 1939 §5).
type StatInfo struct {
	Count int `json:"count"`
	Size  int `json:"size"`
}

// MessageItem is a JSON-safe POP3 message snapshot (zero raw []byte).
type MessageItem struct {
	Seq         int                   `json:"seq"`
	UIDL        string                `json:"uidl,omitempty"`
	Size        int                   `json:"size"`
	Deleted     bool                  `json:"deleted"`
	Loaded      bool                  `json:"loaded"`
	From        string                `json:"from,omitempty"`
	To          []string              `json:"to,omitempty"`
	Cc          []string              `json:"cc,omitempty"`
	Subject     string                `json:"subject,omitempty"`
	Date        string                `json:"date,omitempty"`
	MessageID   string                `json:"messageId,omitempty"`
	ContentType string                `json:"contentType,omitempty"`
	LineCount   int                   `json:"lineCount,omitempty"`
	TextBody    string                `json:"textBody,omitempty"`
	HTMLBody    string                `json:"htmlBody,omitempty"`
	Raw         string                `json:"raw,omitempty"`
	TopPreview  string                `json:"topPreview,omitempty"`
	Attachments []mail.AttachmentMeta `json:"attachments,omitempty"`
}

// ErrNotConnected indicates the client TCP connection is absent.
var ErrNotConnected = errors.New("POP3 connection not established")
