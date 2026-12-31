// Package mail provides zero-dependency RFC 5322 / MIME message building &
// parsing and a thread-safe in-memory mailbox store shared by SMTP, POP3, and
// IMAP protocol simulators.
package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"

	"protosim/core"
)

// Standard mailbox message flags (RFC 3501 §2.3.2).
const (
	FlagSeen     = `\Seen`
	FlagAnswered = `\Answered`
	FlagFlagged  = `\Flagged`
	FlagDeleted  = `\Deleted`
	FlagDraft    = `\Draft`
	FlagRecent   = `\Recent`
)

// AttachmentInput describes an attachment passed to BuildMessage.
// ContentBase64 carries the binary payload as Base64 text (never raw []byte).
type AttachmentInput struct {
	Filename      string `json:"filename"`
	ContentType   string `json:"contentType"`
	ContentBase64 string `json:"contentBase64"`
	ContentID     string `json:"contentId,omitempty"`
	Inline        bool   `json:"inline,omitempty"`
}

// AttachmentMeta describes a parsed attachment safe for JSON snapshots (no []byte).
type AttachmentMeta struct {
	PartNumber    string `json:"partNumber"`
	Filename      string `json:"filename"`
	ContentType   string `json:"contentType"`
	Encoding      string `json:"encoding"`
	Size          int    `json:"size"`
	ContentID     string `json:"contentId,omitempty"`
	Disposition   string `json:"disposition"`
	ContentBase64 string `json:"contentBase64,omitempty"`
}

// MIMEPart represents a single MIME entity node in a recursive tree.
// It is designed for reuse by IMAP BODYSTRUCTURE and BODY[section] queries
// without exposing raw []byte slices.
type MIMEPart struct {
	Section           string            `json:"section"`
	ContentType       string            `json:"contentType"`
	MediaType         string            `json:"mediaType"`
	MediaSubtype      string            `json:"mediaSubtype"`
	Params            map[string]string `json:"params,omitempty"`
	Disposition       string            `json:"disposition,omitempty"`
	DispositionParams map[string]string `json:"dispositionParams,omitempty"`
	Filename          string            `json:"filename,omitempty"`
	Encoding          string            `json:"encoding"`
	Charset           string            `json:"charset,omitempty"`
	ContentID         string            `json:"contentId,omitempty"`
	Description       string            `json:"description,omitempty"`
	Size              int               `json:"size"`
	Lines             int               `json:"lines"`
	RawHeaders        string            `json:"rawHeaders,omitempty"`
	RawBody           string            `json:"rawBody,omitempty"`
	BodyText          string            `json:"bodyText,omitempty"`
	BodyBase64        string            `json:"bodyBase64,omitempty"`
	Parts             []*MIMEPart       `json:"parts,omitempty"`
}

// MessageInput holds structured fields used by BuildMessage.
type MessageInput struct {
	From         string            `json:"from"`
	To           []string          `json:"to"`
	Cc           []string          `json:"cc,omitempty"`
	Bcc          []string          `json:"bcc,omitempty"`
	ReplyTo      string            `json:"replyTo,omitempty"`
	Subject      string            `json:"subject"`
	Date         time.Time         `json:"date,omitempty"`
	MessageID    string            `json:"messageId,omitempty"`
	TextBody     string            `json:"textBody,omitempty"`
	HTMLBody     string            `json:"htmlBody,omitempty"`
	Attachments  []AttachmentInput `json:"attachments,omitempty"`
	ExtraHeaders map[string]string `json:"extraHeaders,omitempty"`
}

// ParsedMessage holds a parsed RFC 5322 + MIME message safe for JSON serialization.
type ParsedMessage struct {
	Headers     map[string][]string `json:"headers"`
	RawHeaders  string              `json:"rawHeaders"`
	RawBody     string              `json:"rawBody"`
	From        string              `json:"from"`
	To          []string            `json:"to"`
	Cc          []string            `json:"cc,omitempty"`
	Bcc         []string            `json:"bcc,omitempty"`
	ReplyTo     string              `json:"replyTo,omitempty"`
	Subject     string              `json:"subject"`
	Date        string              `json:"date"`
	MessageID   string              `json:"messageId"`
	MIMEVersion string              `json:"mimeVersion,omitempty"`
	ContentType string              `json:"contentType"`
	TextBody    string              `json:"textBody"`
	HTMLBody    string              `json:"htmlBody,omitempty"`
	Attachments []AttachmentMeta    `json:"attachments,omitempty"`
	RootPart    *MIMEPart           `json:"rootPart,omitempty"`
	Parts       []*MIMEPart         `json:"parts,omitempty"`
	Size        int                 `json:"size"`
	LineCount   int                 `json:"lineCount"`
}

// Header returns the first header value matching name case-insensitively.
func (p *ParsedMessage) Header(name string) string {
	vals := p.HeaderValues(name)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// HeaderValues returns all header values matching name case-insensitively.
func (p *ParsedMessage) HeaderValues(name string) []string {
	if p == nil || len(p.Headers) == 0 {
		return nil
	}
	for k, v := range p.Headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// EnsureCRLF normalizes all CR/LF line endings to CRLF ("\r\n").
func EnsureCRLF(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// DotStuff applies RFC 5321 §4.5.2 / RFC 1939 §3 transparency by doubling any
// leading period on a line. Output always uses CRLF line endings.
func DotStuff(raw string) string {
	if raw == "" {
		return ""
	}
	norm := EnsureCRLF(raw)
	lines := strings.Split(norm, "\r\n")
	for i, line := range lines {
		if strings.HasPrefix(line, ".") {
			lines[i] = "." + line
		}
	}
	return strings.Join(lines, "\r\n")
}

// DotUnstuff reverses RFC 5321 §4.5.2 dot transparency. A standalone "." line
// terminates input (and is excluded); any other line starting with ".." has
// one leading period removed.
func DotUnstuff(raw string) string {
	if raw == "" {
		return ""
	}
	norm := EnsureCRLF(raw)
	lines := strings.Split(norm, "\r\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if line == "." {
			break
		}
		if strings.HasPrefix(line, "..") {
			out = append(out, line[1:])
		} else {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\r\n")
}

// isASCII reports whether s contains only printable ASCII (0x20..0x7E) plus tab.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c > 0x7E || (c < 0x20 && c != '\t') {
			return false
		}
	}
	return true
}

// EncodeRFC2047 encodes non-ASCII header text using UTF-8 Base64 encoded-words.
func EncodeRFC2047(s string) string {
	if s == "" || isASCII(s) {
		return s
	}
	return mime.BEncoding.Encode("utf-8", s)
}

// DecodeRFC2047 decodes RFC 2047 encoded-words (both B and Q) using UTF-8 fallback.
func DecodeRFC2047(s string) string {
	if !strings.Contains(s, "=?") {
		return s
	}
	dec := mime.WordDecoder{
		CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
			cs := strings.ToLower(strings.TrimSpace(charset))
			switch cs {
			case "utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1", "latin1", "":
				if cs == "iso-8859-1" || cs == "latin1" {
					b, err := io.ReadAll(input)
					if err != nil {
						return nil, err
					}
					runes := make([]rune, len(b))
					for i, ch := range b {
						runes[i] = rune(ch)
					}
					return strings.NewReader(string(runes)), nil
				}
				return input, nil
			default:
				// Return raw reader so unknown charsets still surface readable text.
				return input, nil
			}
		},
	}
	out, err := dec.DecodeHeader(s)
	if err != nil {
		return s
	}
	return out
}

// EncodeQuotedPrintable encodes UTF-8 text using RFC 2045 §6.7 Quoted-Printable with CRLF.
func EncodeQuotedPrintable(s string) string {
	var buf bytes.Buffer
	w := quotedprintable.NewWriter(&buf)
	_, _ = w.Write([]byte(EnsureCRLF(s)))
	_ = w.Close()
	return buf.String()
}

// DecodeQuotedPrintable decodes RFC 2045 §6.7 Quoted-Printable text.
func DecodeQuotedPrintable(s string) (string, error) {
	r := quotedprintable.NewReader(strings.NewReader(s))
	b, err := io.ReadAll(r)
	if err != nil {
		return string(b), err
	}
	return string(b), nil
}

// EncodeBase64Wrapped encodes binary data in Base64 wrapped at lineLen columns (default 76) with CRLF.
func EncodeBase64Wrapped(data []byte, lineLen int) string {
	if len(data) == 0 {
		return ""
	}
	if lineLen <= 0 {
		lineLen = 76
	}
	enc := base64.StdEncoding.EncodeToString(data)
	var sb strings.Builder
	sb.Grow(len(enc) + (len(enc)/lineLen)*2)
	for i := 0; i < len(enc); i += lineLen {
		end := i + lineLen
		if end > len(enc) {
			end = len(enc)
		}
		sb.WriteString(enc[i:end])
		if end < len(enc) {
			sb.WriteString("\r\n")
		}
	}
	return sb.String()
}

// DecodeBase64String strips ASCII whitespace and decodes standard Base64.
func DecodeBase64String(s string) ([]byte, error) {
	cleaned := strings.NewReplacer("\r", "", "\n", "", " ", "", "\t", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(cleaned)
}

// NormalizeAddress extracts a lowercase bare email address (e.g. "alice@example.com")
// from inputs like "<alice@example.com>" or "Alice <ALICE@EXAMPLE.COM>".
func NormalizeAddress(addr string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		return ""
	}
	if parsed, err := mail.ParseAddress(s); err == nil {
		return strings.ToLower(strings.TrimSpace(parsed.Address))
	}
	s = strings.TrimPrefix(s, "<")
	s = strings.TrimSuffix(s, ">")
	if idx := strings.LastIndex(s, ":"); idx >= 0 && strings.HasPrefix(s, "@") {
		s = s[idx+1:]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// ExtractAddresses parses comma-separated RFC 5322 addresses into normalized email strings.
func ExtractAddresses(headerVal string) []string {
	s := strings.TrimSpace(headerVal)
	if s == "" {
		return nil
	}
	if list, err := mail.ParseAddressList(s); err == nil && len(list) > 0 {
		out := make([]string, 0, len(list))
		for _, a := range list {
			if addr := strings.ToLower(strings.TrimSpace(a.Address)); addr != "" {
				out = append(out, addr)
			}
		}
		return out
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if addr := NormalizeAddress(p); addr != "" {
			out = append(out, addr)
		}
	}
	return out
}

// DomainOf returns the domain part after '@' in an email address.
func DomainOf(addr string) string {
	norm := NormalizeAddress(addr)
	if idx := strings.LastIndex(norm, "@"); idx >= 0 && idx+1 < len(norm) {
		return norm[idx+1:]
	}
	return ""
}

// LocalPartOf returns the local-part before '@' in an email address.
func LocalPartOf(addr string) string {
	norm := NormalizeAddress(addr)
	if idx := strings.LastIndex(norm, "@"); idx >= 0 {
		return norm[:idx]
	}
	return norm
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// FormatReceivedHeader builds an RFC 5321 §4.4 / RFC 4954 §7 trace header line (without CRLF).
func FormatReceivedHeader(fromHost, peerAddr, byHost, proto, queueID, recipient string, ts time.Time) string {
	if fromHost == "" {
		fromHost = "unknown"
	}
	if byHost == "" {
		byHost = "localhost"
	}
	if proto == "" {
		proto = "ESMTP"
	}
	if ts.IsZero() {
		ts = time.Now()
	}
	var sb strings.Builder
	sb.WriteString("Received: from ")
	sb.WriteString(fromHost)
	if peerAddr != "" {
		sb.WriteString(" ([")
		sb.WriteString(peerAddr)
		sb.WriteString("])")
	}
	sb.WriteString(" by ")
	sb.WriteString(byHost)
	sb.WriteString(" with ")
	sb.WriteString(proto)
	if queueID != "" {
		sb.WriteString(" id ")
		sb.WriteString(queueID)
	}
	if recipient != "" {
		sb.WriteString(" for <")
		sb.WriteString(NormalizeAddress(recipient))
		sb.WriteString(">")
	}
	sb.WriteString("; ")
	sb.WriteString(ts.Format(time.RFC1123Z))
	return sb.String()
}

func formatHeaderAddress(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if parsed, err := mail.ParseAddress(s); err == nil {
		if parsed.Name != "" {
			return fmt.Sprintf("%s <%s>", EncodeRFC2047(parsed.Name), parsed.Address)
		}
		return parsed.Address
	}
	return s
}

func formatHeaderAddressList(addrs []string) string {
	cleaned := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if f := formatHeaderAddress(a); f != "" {
			cleaned = append(cleaned, f)
		}
	}
	return strings.Join(cleaned, ", ")
}

func sanitizeHeaderParam(v string) string {
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	v = strings.ReplaceAll(v, "\"", "'")
	return v
}

// BuildMessage constructs a complete RFC 5322 + MIME message using CRLF line endings.
func BuildMessage(in MessageInput) (string, error) {
	from := strings.TrimSpace(in.From)
	if from == "" {
		return "", errors.New(core.Tr("发件人地址不能为空", "From address cannot be empty"))
	}
	if len(in.To) == 0 && len(in.Cc) == 0 && len(in.Bcc) == 0 {
		return "", errors.New(core.Tr("至少需要一个收件人地址", "At least one recipient address is required"))
	}
	ts := in.Date
	if ts.IsZero() {
		ts = time.Now()
	}
	msgID := strings.TrimSpace(in.MessageID)
	if msgID == "" {
		dom := DomainOf(from)
		if dom == "" {
			dom = "localhost"
		}
		msgID = fmt.Sprintf("<%s.%d@%s>", randomHex(8), ts.UnixNano(), dom)
	} else if !strings.HasPrefix(msgID, "<") {
		msgID = "<" + msgID + ">"
	}

	var hdr strings.Builder
	writeHdr := func(k, v string) {
		hdr.WriteString(k)
		hdr.WriteString(": ")
		hdr.WriteString(v)
		hdr.WriteString("\r\n")
	}

	writeHdr("From", formatHeaderAddress(from))
	if len(in.To) > 0 {
		writeHdr("To", formatHeaderAddressList(in.To))
	}
	if len(in.Cc) > 0 {
		writeHdr("Cc", formatHeaderAddressList(in.Cc))
	}
	if strings.TrimSpace(in.ReplyTo) != "" {
		writeHdr("Reply-To", formatHeaderAddress(in.ReplyTo))
	}
	writeHdr("Subject", EncodeRFC2047(in.Subject))
	writeHdr("Date", ts.Format(time.RFC1123Z))
	writeHdr("Message-ID", msgID)
	writeHdr("MIME-Version", "1.0")
	for k, v := range in.ExtraHeaders {
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		low := strings.ToLower(key)
		if low == "from" || low == "to" || low == "cc" || low == "subject" || low == "date" || low == "message-id" || low == "mime-version" || low == "content-type" || low == "content-transfer-encoding" {
			continue
		}
		writeHdr(key, sanitizeHeaderParam(v))
	}

	hasText := in.TextBody != "" || (in.HTMLBody == "" && len(in.Attachments) == 0)
	hasHTML := in.HTMLBody != ""
	hasAtt := len(in.Attachments) > 0

	buildTextPart := func(mediaSubtype, body string) string {
		var pb strings.Builder
		pb.WriteString(fmt.Sprintf("Content-Type: text/%s; charset=utf-8\r\n", mediaSubtype))
		pb.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
		pb.WriteString(EncodeQuotedPrintable(body))
		if !strings.HasSuffix(pb.String(), "\r\n") {
			pb.WriteString("\r\n")
		}
		return pb.String()
	}

	if !hasAtt {
		if hasText && !hasHTML {
			writeHdr("Content-Type", "text/plain; charset=utf-8")
			writeHdr("Content-Transfer-Encoding", "quoted-printable")
			hdr.WriteString("\r\n")
			hdr.WriteString(EncodeQuotedPrintable(in.TextBody))
			return ensureTrailingCRLF(hdr.String()), nil
		}
		if hasHTML && !hasText {
			writeHdr("Content-Type", "text/html; charset=utf-8")
			writeHdr("Content-Transfer-Encoding", "quoted-printable")
			hdr.WriteString("\r\n")
			hdr.WriteString(EncodeQuotedPrintable(in.HTMLBody))
			return ensureTrailingCRLF(hdr.String()), nil
		}
		altBoundary := "=_alt_" + randomHex(10)
		writeHdr("Content-Type", fmt.Sprintf("multipart/alternative; boundary=\"%s\"", altBoundary))
		hdr.WriteString("\r\n")
		hdr.WriteString("--" + altBoundary + "\r\n")
		hdr.WriteString(buildTextPart("plain", in.TextBody))
		hdr.WriteString("--" + altBoundary + "\r\n")
		hdr.WriteString(buildTextPart("html", in.HTMLBody))
		hdr.WriteString("--" + altBoundary + "--\r\n")
		return hdr.String(), nil
	}

	mixBoundary := "=_mix_" + randomHex(10)
	writeHdr("Content-Type", fmt.Sprintf("multipart/mixed; boundary=\"%s\"", mixBoundary))
	hdr.WriteString("\r\n")

	// Body part (single or multipart/alternative)
	if hasText && hasHTML {
		altBoundary := "=_alt_" + randomHex(10)
		hdr.WriteString("--" + mixBoundary + "\r\n")
		hdr.WriteString(fmt.Sprintf("Content-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n", altBoundary))
		hdr.WriteString("--" + altBoundary + "\r\n")
		hdr.WriteString(buildTextPart("plain", in.TextBody))
		hdr.WriteString("--" + altBoundary + "\r\n")
		hdr.WriteString(buildTextPart("html", in.HTMLBody))
		hdr.WriteString("--" + altBoundary + "--\r\n")
	} else if hasHTML {
		hdr.WriteString("--" + mixBoundary + "\r\n")
		hdr.WriteString(buildTextPart("html", in.HTMLBody))
	} else {
		hdr.WriteString("--" + mixBoundary + "\r\n")
		hdr.WriteString(buildTextPart("plain", in.TextBody))
	}

	// Attachments
	for idx, att := range in.Attachments {
		rawBytes, err := DecodeBase64String(att.ContentBase64)
		if err != nil {
			return "", fmt.Errorf(core.Tr("附件 %s Base64 解码失败: %w", "Failed to decode Base64 for attachment %s: %w"), att.Filename, err)
		}
		ct := strings.TrimSpace(att.ContentType)
		if ct == "" {
			ct = "application/octet-stream"
		}
		fn := strings.TrimSpace(att.Filename)
		if fn == "" {
			fn = fmt.Sprintf("attachment-%d.bin", idx+1)
		}
		encFn := sanitizeHeaderParam(EncodeRFC2047(fn))
		disp := "attachment"
		if att.Inline {
			disp = "inline"
		}
		hdr.WriteString("--" + mixBoundary + "\r\n")
		hdr.WriteString(fmt.Sprintf("Content-Type: %s; name=\"%s\"\r\n", ct, encFn))
		hdr.WriteString("Content-Transfer-Encoding: base64\r\n")
		hdr.WriteString(fmt.Sprintf("Content-Disposition: %s; filename=\"%s\"\r\n", disp, encFn))
		if cid := strings.TrimSpace(att.ContentID); cid != "" {
			if !strings.HasPrefix(cid, "<") {
				cid = "<" + cid + ">"
			}
			hdr.WriteString("Content-ID: " + cid + "\r\n")
		}
		hdr.WriteString("\r\n")
		if len(rawBytes) > 0 {
			hdr.WriteString(EncodeBase64Wrapped(rawBytes, 76))
			hdr.WriteString("\r\n")
		}
	}
	hdr.WriteString("--" + mixBoundary + "--\r\n")
	return hdr.String(), nil
}

func ensureTrailingCRLF(s string) string {
	if s == "" || strings.HasSuffix(s, "\r\n") {
		return s
	}
	return s + "\r\n"
}

// splitHeadersAndBody splits an RFC 5322 entity into raw header block and body.
func splitHeadersAndBody(raw string) (rawHeaders, rawBody string) {
	norm := EnsureCRLF(raw)
	if idx := strings.Index(norm, "\r\n\r\n"); idx >= 0 {
		return norm[:idx], norm[idx+4:]
	}
	if strings.HasPrefix(norm, "\r\n") {
		return "", norm[2:]
	}
	// Header-only message or plain body without headers
	if strings.Contains(norm, ":") {
		return norm, ""
	}
	return "", norm
}

// parseRawHeaders unfolds FWS and preserves multi-value headers keyed by canonical lowercase name.
func parseRawHeaders(rawHeaders string) (ordered map[string][]string, displayKeys map[string]string) {
	ordered = make(map[string][]string)
	displayKeys = make(map[string]string)
	if rawHeaders == "" {
		return ordered, displayKeys
	}
	lines := strings.Split(rawHeaders, "\r\n")
	var unfolded []string
	for _, line := range lines {
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') && len(unfolded) > 0 {
			unfolded[len(unfolded)-1] += " " + strings.TrimSpace(line)
			continue
		}
		unfolded = append(unfolded, line)
	}
	for _, line := range unfolded {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if name == "" {
			continue
		}
		low := strings.ToLower(name)
		if _, ok := displayKeys[low]; !ok {
			displayKeys[low] = name
		}
		ordered[name] = append(ordered[name], val)
	}
	return ordered, displayKeys
}

func lookupHeaderMap(hdrs map[string][]string, name string) []string {
	for k, v := range hdrs {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

func firstHeaderMap(hdrs map[string][]string, name string) string {
	vals := lookupHeaderMap(hdrs, name)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// countLines counts CRLF/LF lines in s (matching IMAP RFC 3501 text line counting).
func countLines(s string) int {
	if s == "" {
		return 0
	}
	norm := EnsureCRLF(s)
	n := strings.Count(norm, "\r\n")
	if !strings.HasSuffix(norm, "\r\n") {
		n++
	}
	return n
}

// ParseMIMEParts parses a raw RFC 5322 or MIME entity into a recursive MIMEPart tree.
// Section numbers follow IMAP conventions: root multipart children are "1", "2", ...;
// nested children are "1.1", "1.2", ...; single-part root has section "1".
func ParseMIMEParts(raw string) (*MIMEPart, error) {
	rawHeaders, rawBody := splitHeadersAndBody(raw)
	hdrs, _ := parseRawHeaders(rawHeaders)
	part := parseMIMEEntity(rawHeaders, hdrs, rawBody, "", true)
	return part, nil
}

func parseMIMEEntity(rawHeaders string, hdrs map[string][]string, rawBody, section string, isRoot bool) *MIMEPart {
	ctHeader := firstHeaderMap(hdrs, "Content-Type")
	if ctHeader == "" {
		ctHeader = "text/plain; charset=us-ascii"
	}
	mediaFull, params, err := mime.ParseMediaType(ctHeader)
	if err != nil {
		mediaFull = "text/plain"
		params = map[string]string{}
	}
	mediaFull = strings.ToLower(mediaFull)
	mType, mSub := "text", "plain"
	if slash := strings.IndexByte(mediaFull, '/'); slash > 0 {
		mType = mediaFull[:slash]
		mSub = mediaFull[slash+1:]
	}

	dispHeader := firstHeaderMap(hdrs, "Content-Disposition")
	disp := ""
	dispParams := map[string]string{}
	if dispHeader != "" {
		if d, dp, derr := mime.ParseMediaType(dispHeader); derr == nil {
			disp = strings.ToLower(d)
			dispParams = dp
		} else {
			disp = strings.ToLower(strings.TrimSpace(strings.Split(dispHeader, ";")[0]))
		}
	}

	filename := ""
	if fn, ok := dispParams["filename"]; ok && fn != "" {
		filename = DecodeRFC2047(fn)
	} else if fn, ok := params["name"]; ok && fn != "" {
		filename = DecodeRFC2047(fn)
	}

	encoding := strings.ToLower(strings.TrimSpace(firstHeaderMap(hdrs, "Content-Transfer-Encoding")))
	if encoding == "" {
		encoding = "7bit"
	}

	nodeSection := section
	if isRoot && mType != "multipart" && nodeSection == "" {
		nodeSection = "1"
	}

	node := &MIMEPart{
		Section:           nodeSection,
		ContentType:       mediaFull,
		MediaType:         mType,
		MediaSubtype:      mSub,
		Params:            params,
		Disposition:       disp,
		DispositionParams: dispParams,
		Filename:          filename,
		Encoding:          encoding,
		Charset:           params["charset"],
		ContentID:         strings.Trim(firstHeaderMap(hdrs, "Content-ID"), "<> "),
		Description:       DecodeRFC2047(firstHeaderMap(hdrs, "Content-Description")),
		Size:              len(rawBody),
		Lines:             countLines(rawBody),
		RawHeaders:        rawHeaders,
		RawBody:           rawBody,
	}

	if mType == "multipart" {
		boundary := params["boundary"]
		if boundary != "" {
			chunks := splitMultipartBody(rawBody, boundary)
			for i, ch := range chunks {
				sec := fmt.Sprintf("%d", i+1)
				if nodeSection != "" {
					sec = fmt.Sprintf("%s.%d", nodeSection, i+1)
				}
				cRawHdr, cRawBody := splitHeadersAndBody(ch)
				cHdrs, _ := parseRawHeaders(cRawHdr)
				node.Parts = append(node.Parts, parseMIMEEntity(cRawHdr, cHdrs, cRawBody, sec, false))
			}
		}
		return node
	}

	decoded := decodePartPayload(rawBody, encoding)
	if mType == "text" && disp != "attachment" {
		node.BodyText = string(decoded)
	} else {
		if len(decoded) > 0 {
			node.BodyBase64 = base64.StdEncoding.EncodeToString(decoded)
		}
	}
	return node
}

func splitMultipartBody(body, boundary string) []string {
	delim := "--" + boundary
	norm := EnsureCRLF(body)
	lines := strings.Split(norm, "\r\n")
	var parts []string
	var cur []string
	inPart := false
	for _, line := range lines {
		if line == delim+"--" {
			if inPart {
				parts = append(parts, strings.Join(cur, "\r\n"))
			}
			break
		}
		if line == delim {
			if inPart {
				parts = append(parts, strings.Join(cur, "\r\n"))
			}
			inPart = true
			cur = nil
			continue
		}
		if inPart {
			cur = append(cur, line)
		}
	}
	return parts
}

func decodePartPayload(rawBody, encoding string) []byte {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		if b, err := DecodeBase64String(rawBody); err == nil {
			return b
		}
		return []byte(rawBody)
	case "quoted-printable":
		if s, err := DecodeQuotedPrintable(rawBody); err == nil {
			return []byte(s)
		}
		return []byte(rawBody)
	default:
		return []byte(rawBody)
	}
}

// FindMIMEPart locates a MIME entity by IMAP section specifier (e.g. "", "1", "1.2", "2").
func FindMIMEPart(root *MIMEPart, section string) (*MIMEPart, bool) {
	if root == nil {
		return nil, false
	}
	sec := strings.TrimSpace(section)
	if sec == "" {
		return root, true
	}
	if root.Section == sec {
		return root, true
	}
	for _, child := range root.Parts {
		if hit, ok := FindMIMEPart(child, sec); ok {
			return hit, true
		}
	}
	return nil, false
}

// ParseMessage decodes an RFC 5322 message including folded headers, RFC 2047
// words, text/HTML bodies, and attachments metadata.
func ParseMessage(raw string) (*ParsedMessage, error) {
	norm := EnsureCRLF(raw)
	rawHeaders, rawBody := splitHeadersAndBody(norm)
	hdrs, _ := parseRawHeaders(rawHeaders)
	root, err := ParseMIMEParts(norm)
	if err != nil {
		return nil, err
	}

	pm := &ParsedMessage{
		Headers:     hdrs,
		RawHeaders:  rawHeaders,
		RawBody:     rawBody,
		From:        DecodeRFC2047(firstHeaderMap(hdrs, "From")),
		To:          ExtractAddresses(firstHeaderMap(hdrs, "To")),
		Cc:          ExtractAddresses(firstHeaderMap(hdrs, "Cc")),
		Bcc:         ExtractAddresses(firstHeaderMap(hdrs, "Bcc")),
		ReplyTo:     DecodeRFC2047(firstHeaderMap(hdrs, "Reply-To")),
		Subject:     DecodeRFC2047(firstHeaderMap(hdrs, "Subject")),
		Date:        firstHeaderMap(hdrs, "Date"),
		MessageID:   firstHeaderMap(hdrs, "Message-ID"),
		MIMEVersion: firstHeaderMap(hdrs, "MIME-Version"),
		ContentType: firstHeaderMap(hdrs, "Content-Type"),
		RootPart:    root,
		Size:        len(norm),
		LineCount:   countLines(norm),
	}
	if pm.ContentType == "" {
		pm.ContentType = "text/plain; charset=us-ascii"
	}
	if root != nil {
		if len(root.Parts) > 0 {
			pm.Parts = root.Parts
		} else {
			pm.Parts = []*MIMEPart{root}
		}
		collectMessageContent(root, pm)
	}
	return pm, nil
}

func collectMessageContent(node *MIMEPart, pm *ParsedMessage) {
	if node == nil {
		return
	}
	if node.MediaType == "multipart" {
		for _, child := range node.Parts {
			collectMessageContent(child, pm)
		}
		return
	}
	isAttachment := node.Disposition == "attachment" || (node.Filename != "" && node.MediaType != "text")
	if isAttachment {
		decodedSize := node.Size
		if node.BodyBase64 != "" {
			if b, err := base64.StdEncoding.DecodeString(node.BodyBase64); err == nil {
				decodedSize = len(b)
			}
		}
		pm.Attachments = append(pm.Attachments, AttachmentMeta{
			PartNumber:    node.Section,
			Filename:      node.Filename,
			ContentType:   node.ContentType,
			Encoding:      node.Encoding,
			Size:          decodedSize,
			ContentID:     node.ContentID,
			Disposition:   node.Disposition,
			ContentBase64: node.BodyBase64,
		})
		return
	}
	if node.MediaType == "text" && node.MediaSubtype == "plain" && pm.TextBody == "" {
		pm.TextBody = node.BodyText
		return
	}
	if node.MediaType == "text" && node.MediaSubtype == "html" && pm.HTMLBody == "" {
		pm.HTMLBody = node.BodyText
		return
	}
	if node.Filename != "" || node.Disposition == "inline" {
		decodedSize := node.Size
		if node.BodyBase64 != "" {
			if b, err := base64.StdEncoding.DecodeString(node.BodyBase64); err == nil {
				decodedSize = len(b)
			}
		}
		pm.Attachments = append(pm.Attachments, AttachmentMeta{
			PartNumber:    node.Section,
			Filename:      node.Filename,
			ContentType:   node.ContentType,
			Encoding:      node.Encoding,
			Size:          decodedSize,
			ContentID:     node.ContentID,
			Disposition:   node.Disposition,
			ContentBase64: node.BodyBase64,
		})
	}
}
