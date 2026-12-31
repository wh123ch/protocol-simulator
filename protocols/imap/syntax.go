// Package imap implements an RFC 3501 / RFC 2177 (IDLE) plain-TCP IMAP4rev1
// server and client simulator (explicitly without TLS / STARTTLS / IMAPS 993).
package imap

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"protosim/core"
)

const (
	// ProtocolID uniquely identifies this plugin in the ProtoSim registry.
	ProtocolID = "imap"
	// DefaultPort is the standard plain-TCP IMAP port (RFC 3501 §2.1).
	DefaultPort = 143
	// RedactedPlaceholder replaces secrets in logs, Fields, and RawHex.
	RedactedPlaceholder = "***REDACTED***"
	// MaxLineLen caps a single IMAP command/response line length.
	MaxLineLen = 65536
	// MaxNonSyncLiteralBytes caps RFC 7888 LITERAL- non-synchronizing literals.
	MaxNonSyncLiteralBytes = 4096
	// MaxLiteralBytesDefault is the default cap for synchronizing literals.
	MaxLiteralBytesDefault = 16 * 1024 * 1024
)

// IMAP4rev1 session states (RFC 3501 §3).
const (
	StateNotAuthenticated = "Not Authenticated"
	StateAuthenticated    = "Authenticated"
	StateSelected         = "Selected"
	StateLogout           = "Logout"
)

// CapabilityList is the server capability advertisement (NO STARTTLS, NO LOGINDISABLED).
const CapabilityList = "IMAP4rev1 IDLE LITERAL- AUTH=PLAIN"

// TokenKind classifies a parsed IMAP syntax element.
type TokenKind int

const (
	TokenAtom TokenKind = iota
	TokenQuoted
	TokenLiteral
	TokenList
	TokenNIL
)

// Token represents a parsed IMAP command or response element.
type Token struct {
	Kind TokenKind
	Str  string
	List []Token
}

// IsNIL reports whether t is an unquoted NIL token.
func (t Token) IsNIL() bool {
	return t.Kind == TokenNIL
}

// AsString returns the token's string content (even if atom/quoted/literal/NIL).
func (t Token) AsString() string {
	return t.Str
}

// SeqRange represents an inclusive numeric range [Start, End] (0 = "*" wildcard max).
type SeqRange struct {
	Start uint32
	End   uint32
}

// ServerResponse holds a parsed logical IMAP server response (including any {N} literals).
type ServerResponse struct {
	Tag      string // "*", "+", or client command tag
	Status   string // OK, NO, BAD, BYE, PREAUTH, CAPABILITY, LIST, LSUB, STATUS, SEARCH, FLAGS, EXISTS, RECENT, EXPUNGE, FETCH
	Code     string // optional bracketed resp-text-code (without outer [ ])
	Text     string // human-readable trailing text for status/continuation responses
	Num      uint32 // leading number for EXISTS, RECENT, EXPUNGE, FETCH
	RawLine  string // display line (literals replaced by {N} summary)
	RawText  string // full reconstructed line with literal contents
	Literals []string
	Segments []respSeg
}

type respSeg struct {
	isLit bool
	text  string
}

func readBoundedLine(br *bufio.Reader, maxLen int) (string, int, error) {
	var buf []byte
	wire := 0
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err != nil {
			return "", wire, err
		}
		buf = append(buf, chunk...)
		if len(buf) > maxLen {
			for isPrefix {
				_, isPrefix, err = br.ReadLine()
				if err != nil {
					break
				}
			}
			return "", wire + len(buf), errors.New("line too long")
		}
		if !isPrefix {
			wire = len(buf) + 2 // CRLF nominal
			return string(buf), wire, nil
		}
	}
}

// ReadCommand reads a full IMAP client command line, handling synchronizing literals
// ({N}\r\n -> calls sendContinue before reading N octets) and LITERAL- ({N+}\r\n).
// rawLogLine safely summarizes literal payloads and redacts LOGIN passwords.
func ReadCommand(br *bufio.Reader, sendContinue func() error, maxLiteral int) (tag, cmd string, args []Token, rawLogLine string, wireBytes int, err error) {
	if maxLiteral <= 0 {
		maxLiteral = MaxLiteralBytesDefault
	}
	line, w, err := readBoundedLine(br, MaxLineLen)
	if err != nil {
		return "", "", nil, "", w, err
	}
	wireBytes += w
	if strings.TrimSpace(line) == "" {
		return "", "", nil, line, wireBytes, nil
	}

	p := &cmdReader{
		br:           br,
		buf:          line,
		pos:          0,
		sendContinue: sendContinue,
		maxLiteral:   maxLiteral,
	}

	tagTok, err := p.readAtomToken()
	if err != nil || tagTok == "" {
		return "", "", nil, line, wireBytes, errors.New(core.Tr("缺少命令 tag", "Missing command tag"))
	}
	tag = tagTok
	p.skipSP()
	cmdTok, err := p.readAtomToken()
	if err != nil || cmdTok == "" {
		return tag, "", nil, line, wireBytes, errors.New(core.Tr("缺少命令名称", "Missing command name"))
	}
	cmd = strings.ToUpper(cmdTok)

	for {
		p.skipSP()
		if p.eof() {
			break
		}
		tok, err := p.readToken(0)
		if err != nil {
			return tag, cmd, args, buildSafeCommandLog(tag, cmd, args, line), wireBytes + p.extraWire, err
		}
		args = append(args, tok)
	}
	wireBytes += p.extraWire
	rawLogLine = buildSafeCommandLog(tag, cmd, args, line)
	return tag, cmd, args, rawLogLine, wireBytes, nil
}

func buildSafeCommandLog(tag, cmd string, args []Token, origLine string) string {
	if cmd == "LOGIN" && len(args) >= 2 {
		return fmt.Sprintf("%s LOGIN %s %s", tag, FormatDisplayToken(args[0]), RedactedPlaceholder)
	}
	if cmd == "LOGIN" && len(args) == 1 {
		return fmt.Sprintf("%s LOGIN %s", tag, FormatDisplayToken(args[0]))
	}
	var sb strings.Builder
	sb.WriteString(tag)
	sb.WriteByte(' ')
	sb.WriteString(cmd)
	for _, a := range args {
		sb.WriteByte(' ')
		sb.WriteString(FormatDisplayToken(a))
	}
	if sb.Len() == 0 {
		return origLine
	}
	return sb.String()
}

// FormatDisplayToken formats a token compactly for logs without dumping huge literals.
func FormatDisplayToken(t Token) string {
	switch t.Kind {
	case TokenNIL:
		return "NIL"
	case TokenQuoted:
		return QuoteString(t.Str)
	case TokenLiteral:
		return fmt.Sprintf("{%d}", len(t.Str))
	case TokenList:
		parts := make([]string, len(t.List))
		for i, it := range t.List {
			parts[i] = FormatDisplayToken(it)
		}
		return "(" + strings.Join(parts, " ") + ")"
	default:
		return t.Str
	}
}

type cmdReader struct {
	br           *bufio.Reader
	buf          string
	pos          int
	sendContinue func() error
	maxLiteral   int
	extraWire    int
}

func (p *cmdReader) eof() bool { return p.pos >= len(p.buf) }

func (p *cmdReader) skipSP() {
	for p.pos < len(p.buf) && (p.buf[p.pos] == ' ' || p.buf[p.pos] == '\t') {
		p.pos++
	}
}

func (p *cmdReader) readAtomToken() (string, error) {
	start := p.pos
	for p.pos < len(p.buf) {
		c := p.buf[p.pos]
		if c == ' ' || c == '\t' || c == '(' || c == ')' || c == '{' || c == '"' {
			break
		}
		p.pos++
	}
	return p.buf[start:p.pos], nil
}

func (p *cmdReader) readToken(depth int) (Token, error) {
	if depth > 16 {
		return Token{}, errors.New(core.Tr("括号嵌套过深", "Parentheses nested too deeply"))
	}
	p.skipSP()
	if p.eof() {
		return Token{}, io.EOF
	}
	c := p.buf[p.pos]
	switch c {
	case '"':
		s, err := p.readQuoted()
		if err != nil {
			return Token{}, err
		}
		return Token{Kind: TokenQuoted, Str: s}, nil
	case '{':
		s, err := p.readLiteral()
		if err != nil {
			return Token{}, err
		}
		return Token{Kind: TokenLiteral, Str: s}, nil
	case '(':
		p.pos++
		var items []Token
		for {
			p.skipSP()
			if p.eof() {
				return Token{}, errors.New(core.Tr("括号列表未闭合", "Unterminated parenthesized list"))
			}
			if p.buf[p.pos] == ')' {
				p.pos++
				return Token{Kind: TokenList, List: items}, nil
			}
			it, err := p.readToken(depth + 1)
			if err != nil {
				return Token{}, err
			}
			items = append(items, it)
		}
	case ')':
		return Token{}, errors.New(core.Tr("多余的右括号", "Unexpected closing parenthesis"))
	default:
		atom, err := p.readExtendedAtom()
		if err != nil {
			return Token{}, err
		}
		if strings.EqualFold(atom, "NIL") {
			return Token{Kind: TokenNIL, Str: "NIL"}, nil
		}
		return Token{Kind: TokenAtom, Str: atom}, nil
	}
}

// readExtendedAtom parses IMAP atoms including bracketed section specifiers
// like BODY.PEEK[HEADER.FIELDS (From To)]<0.100> and flags like \Seen or \*.
func (p *cmdReader) readExtendedAtom() (string, error) {
	start := p.pos
	for p.pos < len(p.buf) {
		c := p.buf[p.pos]
		if c == '[' {
			p.pos++
			bracketDepth := 1
			inQuote := false
			escaped := false
			for p.pos < len(p.buf) && bracketDepth > 0 {
				ch := p.buf[p.pos]
				p.pos++
				if inQuote {
					if escaped {
						escaped = false
					} else if ch == '\\' {
						escaped = true
					} else if ch == '"' {
						inQuote = false
					}
					continue
				}
				if ch == '"' {
					inQuote = true
				} else if ch == '[' {
					bracketDepth++
				} else if ch == ']' {
					bracketDepth--
				}
			}
			if bracketDepth != 0 {
				return "", errors.New(core.Tr("方括号节说明未闭合", "Unterminated section bracket"))
			}
			// Optional <offset.count> partial suffix.
			if p.pos < len(p.buf) && p.buf[p.pos] == '<' {
				p.pos++
				for p.pos < len(p.buf) && p.buf[p.pos] != '>' {
					p.pos++
				}
				if p.pos >= len(p.buf) || p.buf[p.pos] != '>' {
					return "", errors.New(core.Tr("部分读取 <offset.count> 未闭合", "Unterminated partial range"))
				}
				p.pos++
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '(' || c == ')' || c == '{' || c == '"' {
			break
		}
		p.pos++
	}
	return p.buf[start:p.pos], nil
}

func (p *cmdReader) readQuoted() (string, error) {
	p.pos++ // skip opening "
	var sb strings.Builder
	for p.pos < len(p.buf) {
		c := p.buf[p.pos]
		p.pos++
		if c == '\\' {
			if p.pos >= len(p.buf) {
				return "", errors.New(core.Tr("引号字符串转义未完成", "Incomplete escape in quoted string"))
			}
			sb.WriteByte(p.buf[p.pos])
			p.pos++
			continue
		}
		if c == '"' {
			return sb.String(), nil
		}
		sb.WriteByte(c)
	}
	return "", errors.New(core.Tr("引号字符串未闭合", "Unterminated quoted string"))
}

func (p *cmdReader) readLiteral() (string, error) {
	p.pos++ // skip '{'
	end := strings.IndexByte(p.buf[p.pos:], '}')
	if end < 0 {
		return "", errors.New(core.Tr("字面量长度标记缺少 '}'", "Literal missing closing '}'"))
	}
	spec := p.buf[p.pos : p.pos+end]
	p.pos += end + 1
	// Literal header must appear at end of current line.
	if strings.Trim(p.buf[p.pos:], " \t") != "" {
		return "", errors.New(core.Tr("字面量标记后必须立即换行", "Literal marker must be followed by CRLF"))
	}
	nonSync := false
	if strings.HasSuffix(spec, "+") {
		nonSync = true
		spec = spec[:len(spec)-1]
	}
	n, err := strconv.Atoi(spec)
	if err != nil || n < 0 {
		return "", fmt.Errorf(core.Tr("非法字面量长度: %q", "Invalid literal size: %q"), spec)
	}
	if nonSync {
		if n > MaxNonSyncLiteralBytes {
			return "", fmt.Errorf(core.Tr("非同步字面量超过 LITERAL- 上限 (%d)", "Non-synchronizing literal exceeds LITERAL- limit (%d)"), MaxNonSyncLiteralBytes)
		}
	} else {
		if n > p.maxLiteral {
			return "", fmt.Errorf(core.Tr("字面量超过上限 (%d 字节)", "Literal exceeds limit (%d bytes)"), p.maxLiteral)
		}
		if p.sendContinue != nil {
			if err := p.sendContinue(); err != nil {
				return "", err
			}
		}
	}
	data := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(p.br, data); err != nil {
			return "", fmt.Errorf(core.Tr("读取字面量载荷失败: %w", "Failed reading literal payload: %w"), err)
		}
	}
	p.extraWire += n

	// Read remainder of the command line following literal octets.
	nextLine, w, err := readBoundedLine(p.br, MaxLineLen)
	if err != nil {
		return "", fmt.Errorf(core.Tr("读取字面量后续命令行失败: %w", "Failed reading continuation line after literal: %w"), err)
	}
	p.extraWire += w
	p.buf = nextLine
	p.pos = 0
	return string(data), nil
}

// ParseSequenceSet parses RFC 3501 sequence-set syntax (e.g. "1:5,8,*", "10:5").
// For Range endpoints, 0 denotes "*" (maximum available sequence/UID).
func ParseSequenceSet(expr string) ([]SeqRange, error) {
	s := strings.TrimSpace(expr)
	if s == "" {
		return nil, errors.New(core.Tr("序列号集不能为空", "Sequence set cannot be empty"))
	}
	parts := strings.Split(s, ",")
	out := make([]SeqRange, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf(core.Tr("非法序列号集: %q", "Invalid sequence set: %q"), expr)
		}
		if colon := strings.IndexByte(p, ':'); colon >= 0 {
			a, err := parseSeqNum(p[:colon])
			if err != nil {
				return nil, err
			}
			b, err := parseSeqNum(p[colon+1:])
			if err != nil {
				return nil, err
			}
			out = append(out, SeqRange{Start: a, End: b})
		} else {
			v, err := parseSeqNum(p)
			if err != nil {
				return nil, err
			}
			out = append(out, SeqRange{Start: v, End: v})
		}
	}
	return out, nil
}

func parseSeqNum(tok string) (uint32, error) {
	t := strings.TrimSpace(tok)
	if t == "*" {
		return 0, nil
	}
	v, err := strconv.ParseUint(t, 10, 32)
	if err != nil || v == 0 {
		return 0, fmt.Errorf(core.Tr("非法序号/UID: %q", "Invalid sequence number/UID: %q"), tok)
	}
	return uint32(v), nil
}

// MatchSequenceSet checks if val matches any range in ranges given maxVal
// (highest sequence number or highest UID in the mailbox).
// Handles RFC 3501 §6.4.8 reversed endpoints and "559:*" when 559 > maxVal.
func MatchSequenceSet(ranges []SeqRange, val, maxVal uint32) bool {
	if maxVal == 0 || val == 0 {
		return false
	}
	for _, r := range ranges {
		a, b := r.Start, r.End
		if a == 0 {
			a = maxVal
		}
		if b == 0 {
			b = maxVal
		}
		if a > b {
			a, b = b, a
		}
		if val >= a && val <= b {
			return true
		}
	}
	return false
}

// QuoteString formats s as an IMAP quoted string with \" and \\ escaping.
func QuoteString(s string) string {
	var sb strings.Builder
	sb.Grow(len(s) + 2)
	sb.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\\' {
			sb.WriteByte('\\')
		} else if c == '\r' || c == '\n' {
			sb.WriteByte(' ')
			continue
		}
		sb.WriteByte(c)
	}
	sb.WriteByte('"')
	return sb.String()
}

// FormatNString formats a nullable IMAP string (NIL or quoted/literal).
func FormatNString(s string, present bool) string {
	if !present {
		return "NIL"
	}
	return FormatStringOrLiteral(s)
}

// FormatStringOrLiteral uses a quoted string for clean single-line 7-bit text
// and a literal {N}\r\n for strings containing CR/LF, quotes, or non-ASCII bytes.
func FormatStringOrLiteral(s string) string {
	needsLit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == '\x00' || c >= 0x80 {
			needsLit = true
			break
		}
	}
	if needsLit {
		return fmt.Sprintf("{%d}\r\n%s", len(s), s)
	}
	return QuoteString(s)
}

// FormatAString formats an atom-or-string argument cleanly.
func FormatAString(s string) string {
	if s == "" {
		return `""`
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || strings.ContainsRune(`(){%"\*]`, rune(c)) {
			return FormatStringOrLiteral(s)
		}
	}
	return s
}

// FormatMailboxName converts a UTF-8 folder name into IMAP wire representation
// (modified UTF-7 per RFC 3501 §5.1.3). Pure ASCII without '&' is unchanged.
func FormatMailboxName(utf8Name string) string {
	enc := EncodeModifiedUTF7(utf8Name)
	return FormatAString(enc)
}

// EncodeModifiedUTF7 encodes a UTF-8 mailbox name per RFC 3501 §5.1.3.
func EncodeModifiedUTF7(s string) string {
	var out strings.Builder
	var nonASCII []rune

	flushNonASCII := func() {
		if len(nonASCII) == 0 {
			return
		}
		u16 := utf16.Encode(nonASCII)
		b := make([]byte, len(u16)*2)
		for i, code := range u16 {
			b[i*2] = byte(code >> 8)
			b[i*2+1] = byte(code)
		}
		enc := base64.RawStdEncoding.EncodeToString(b)
		enc = strings.ReplaceAll(enc, "/", ",")
		out.WriteByte('&')
		out.WriteString(enc)
		out.WriteByte('-')
		nonASCII = nonASCII[:0]
	}

	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			flushNonASCII()
			if r == '&' {
				out.WriteString("&-")
			} else {
				out.WriteRune(r)
			}
		} else {
			nonASCII = append(nonASCII, r)
		}
	}
	flushNonASCII()
	return out.String()
}

// DecodeModifiedUTF7 decodes an IMAP modified UTF-7 mailbox name (RFC 3501 §5.1.3).
// Direct UTF-8 inputs are tolerated cleanly for interactive debugging compatibility.
func DecodeModifiedUTF7(s string) (string, error) {
	if !strings.ContainsRune(s, '&') {
		return s, nil
	}
	// If the string already contains valid non-ASCII UTF-8 runes, treat as direct UTF-8.
	if hasNonASCII(s) && utf8.ValidString(s) {
		return s, nil
	}
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '&' {
			out.WriteByte(s[i])
			i++
			continue
		}
		end := strings.IndexByte(s[i+1:], '-')
		if end < 0 {
			return s, errors.New(core.Tr("Modified UTF-7 缺少结束符 '-'", "Modified UTF-7 missing '-' terminator"))
		}
		seg := s[i+1 : i+1+end]
		if seg == "" {
			out.WriteByte('&')
		} else {
			stdB64 := strings.ReplaceAll(seg, ",", "/")
			raw, err := base64.RawStdEncoding.DecodeString(stdB64)
			if err != nil || len(raw)%2 != 0 {
				return s, fmt.Errorf(core.Tr("Modified UTF-7 Base64 非法: %q", "Invalid Modified UTF-7 Base64: %q"), seg)
			}
			u16 := make([]uint16, len(raw)/2)
			for j := 0; j < len(u16); j++ {
				u16[j] = uint16(raw[j*2])<<8 | uint16(raw[j*2+1])
			}
			out.WriteString(string(utf16.Decode(u16)))
		}
		i += end + 2
	}
	return out.String(), nil
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// MatchListPattern matches a mailbox name against an IMAP LIST/LSUB wildcard pattern.
// "*" matches zero or more characters including delim; "%" excludes delim.
// INBOX matches case-insensitively per RFC 3501 §5.1.
func MatchListPattern(pattern, name, delim string) bool {
	if strings.EqualFold(name, "INBOX") {
		name = "INBOX"
		if strings.EqualFold(pattern, "INBOX") {
			return true
		}
	}
	delimRune := rune(0)
	if delim != "" {
		delimRune, _ = utf8.DecodeRuneInString(delim)
	}
	p := []rune(pattern)
	s := []rune(name)
	return matchWildcards(p, s, delimRune)
}

func matchWildcards(p, s []rune, delim rune) bool {
	pi, si := 0, 0
	starIdx := -1
	starMatch := 0
	pctMode := false

	for si < len(s) {
		if pi < len(p) && (p[pi] == '*' || p[pi] == '%') {
			starIdx = pi
			starMatch = si
			pctMode = p[pi] == '%'
			pi++
			continue
		}
		if pi < len(p) && p[pi] == s[si] {
			pi++
			si++
			continue
		}
		if starIdx != -1 {
			if pctMode && delim != 0 && s[starMatch] == delim {
				return false
			}
			starMatch++
			si = starMatch
			pi = starIdx + 1
			continue
		}
		return false
	}
	for pi < len(p) && (p[pi] == '*' || p[pi] == '%') {
		pi++
	}
	return pi == len(p)
}

// FormatInternalDate formats a time in RFC 3501 INTERNALDATE layout ("02-Jan-2006 15:04:05 -0700").
func FormatInternalDate(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.Format("02-Jan-2006 15:04:05 -0700")
}

// ParseIMAPDate parses IMAP date-time (APPEND) or date (SEARCH) strings.
func ParseIMAPDate(s string) (time.Time, error) {
	t := strings.TrimSpace(s)
	layouts := []string{
		"2-Jan-2006 15:04:05 -0700",
		"02-Jan-2006 15:04:05 -0700",
		"2-Jan-2006",
		"02-Jan-2006",
		time.RFC1123Z,
		time.RFC1123,
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, lay := range layouts {
		if parsed, err := time.Parse(lay, t); err == nil {
			return parsed, nil
		}
	}
	return time.Time{}, fmt.Errorf(core.Tr("无法解析 IMAP 日期: %q", "Invalid IMAP date: %q"), s)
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

// ReadServerResponse reads one logical IMAP server response (tagged, untagged *,
// or continuation +), automatically consuming embedded {N}\r\n literal octets.
func ReadServerResponse(br *bufio.Reader, maxLiteral int) (ServerResponse, error) {
	if maxLiteral <= 0 {
		maxLiteral = MaxLiteralBytesDefault
	}
	var resp ServerResponse
	var dispBuf strings.Builder
	var fullBuf strings.Builder

	for {
		line, _, err := readBoundedLine(br, MaxLineLen*4)
		if err != nil {
			return resp, err
		}
		// Check if line ends with a literal count "{N}".
		litLen, hasLit := trailingLiteralLen(line)
		if !hasLit {
			dispBuf.WriteString(line)
			fullBuf.WriteString(line)
			resp.Segments = append(resp.Segments, respSeg{isLit: false, text: line})
			break
		}
		if litLen > maxLiteral {
			return resp, fmt.Errorf(core.Tr("服务端返回字面量过大: %d 字节", "Server literal exceeds limit: %d bytes"), litLen)
		}
		prefix := line[:strings.LastIndexByte(line, '{')]
		dispBuf.WriteString(line)
		dispBuf.WriteByte(' ')
		fullBuf.WriteString(line)
		fullBuf.WriteString("\r\n")
		resp.Segments = append(resp.Segments, respSeg{isLit: false, text: prefix})

		litBuf := make([]byte, litLen)
		if litLen > 0 {
			if _, err := io.ReadFull(br, litBuf); err != nil {
				return resp, err
			}
		}
		litStr := string(litBuf)
		resp.Literals = append(resp.Literals, litStr)
		resp.Segments = append(resp.Segments, respSeg{isLit: true, text: litStr})
		fullBuf.WriteString(litStr)

		// Do not swallow literals on pure status/continuation lines.
		trimmedStart := strings.TrimLeft(dispBuf.String(), " ")
		if strings.HasPrefix(trimmedStart, "+") {
			break
		}
	}

	resp.RawLine = dispBuf.String()
	resp.RawText = fullBuf.String()
	classifyServerResponse(&resp)
	return resp, nil
}

func trailingLiteralLen(line string) (int, bool) {
	if !strings.HasSuffix(line, "}") {
		return 0, false
	}
	open := strings.LastIndexByte(line, '{')
	if open < 0 || open == len(line)-2 {
		return 0, false
	}
	numStr := line[open+1 : len(line)-1]
	if numStr == "" {
		return 0, false
	}
	for i := 0; i < len(numStr); i++ {
		if numStr[i] < '0' || numStr[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(numStr)
	if err != nil || n < 0 {
		return 0, false
	}
	// Avoid misinterpreting human text on tagged OK/NO/BAD or "+ ..." lines.
	if strings.HasPrefix(line, "+ ") || line == "+" {
		return 0, false
	}
	if strings.HasPrefix(line, "* OK ") || strings.HasPrefix(line, "* NO ") || strings.HasPrefix(line, "* BAD ") || strings.HasPrefix(line, "* BYE ") || strings.HasPrefix(line, "* PREAUTH ") {
		return 0, false
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) >= 2 && (parts[1] == "OK" || parts[1] == "NO" || parts[1] == "BAD") && parts[0] != "*" {
		return 0, false
	}
	return n, true
}

func classifyServerResponse(r *ServerResponse) {
	s := strings.TrimSpace(r.RawLine)
	if s == "" {
		return
	}
	if s == "+" || strings.HasPrefix(s, "+ ") {
		r.Tag = "+"
		r.Status = "CONTINUE"
		if len(s) > 2 {
			r.Text = strings.TrimSpace(s[2:])
		}
		return
	}
	sp := strings.IndexByte(s, ' ')
	if sp < 0 {
		r.Tag = s
		return
	}
	r.Tag = s[:sp]
	rest := strings.TrimLeft(s[sp+1:], " ")
	sp2 := strings.IndexByte(rest, ' ')
	var tok2, tail string
	if sp2 < 0 {
		tok2 = rest
	} else {
		tok2 = rest[:sp2]
		tail = strings.TrimLeft(rest[sp2+1:], " ")
	}
	// Untagged numeric responses: * N EXISTS | RECENT | EXPUNGE | FETCH (...)
	if r.Tag == "*" {
		if n, err := strconv.ParseUint(tok2, 10, 32); err == nil && tail != "" {
			r.Num = uint32(n)
			sp3 := strings.IndexByte(tail, ' ')
			if sp3 < 0 {
				r.Status = strings.ToUpper(tail)
				r.Text = ""
			} else {
				r.Status = strings.ToUpper(tail[:sp3])
				r.Text = strings.TrimLeft(tail[sp3+1:], " ")
			}
			return
		}
	}
	r.Status = strings.ToUpper(tok2)
	if strings.HasPrefix(tail, "[") {
		if closeBr := strings.IndexByte(tail, ']'); closeBr > 1 {
			r.Code = tail[1:closeBr]
			r.Text = strings.TrimSpace(tail[closeBr+1:])
			return
		}
	}
	r.Text = tail
}

// ParseResponseTokens parses a ServerResponse's body starting after the given
// prefix (e.g. "* 1 FETCH " or "* LIST ") while preserving embedded binary/CRLF literals.
func ParseResponseTokens(segs []respSeg) []Token {
	sr := &segReader{segs: segs}
	var out []Token
	for {
		sr.skipSP()
		if sr.eof() {
			break
		}
		tok, ok := sr.readToken()
		if !ok {
			break
		}
		out = append(out, tok)
	}
	return out
}

type segReader struct {
	segs []respSeg
	si   int
	pos  int
}

func (r *segReader) eof() bool {
	for r.si < len(r.segs) {
		if r.segs[r.si].isLit || r.pos < len(r.segs[r.si].text) {
			return false
		}
		r.si++
		r.pos = 0
	}
	return true
}

func (r *segReader) skipSP() {
	for r.si < len(r.segs) {
		if r.segs[r.si].isLit {
			return
		}
		t := r.segs[r.si].text
		for r.pos < len(t) && (t[r.pos] == ' ' || t[r.pos] == '\t') {
			r.pos++
		}
		if r.pos < len(t) {
			return
		}
		r.si++
		r.pos = 0
	}
}

func (r *segReader) readToken() (Token, bool) {
	r.skipSP()
	if r.eof() {
		return Token{}, false
	}
	if r.segs[r.si].isLit {
		lit := r.segs[r.si].text
		r.si++
		r.pos = 0
		return Token{Kind: TokenLiteral, Str: lit}, true
	}
	c := r.segs[r.si].text[r.pos]
	switch c {
	case '"':
		return Token{Kind: TokenQuoted, Str: r.readQuoted()}, true
	case '(':
		r.pos++
		var items []Token
		for {
			r.skipSP()
			if r.eof() {
				break
			}
			if !r.segs[r.si].isLit && r.segs[r.si].text[r.pos] == ')' {
				r.pos++
				break
			}
			it, ok := r.readToken()
			if !ok {
				break
			}
			items = append(items, it)
		}
		return Token{Kind: TokenList, List: items}, true
	case ')':
		r.pos++
		return Token{Kind: TokenAtom, Str: ")"}, true
	default:
		atom := r.readAtom()
		if strings.EqualFold(atom, "NIL") {
			return Token{Kind: TokenNIL, Str: "NIL"}, true
		}
		return Token{Kind: TokenAtom, Str: atom}, true
	}
}

func (r *segReader) readQuoted() string {
	r.pos++ // skip "
	var sb strings.Builder
	for r.si < len(r.segs) && !r.segs[r.si].isLit {
		t := r.segs[r.si].text
		for r.pos < len(t) {
			ch := t[r.pos]
			r.pos++
			if ch == '\\' && r.pos < len(t) {
				sb.WriteByte(t[r.pos])
				r.pos++
				continue
			}
			if ch == '"' {
				return sb.String()
			}
			sb.WriteByte(ch)
		}
		r.si++
		r.pos = 0
	}
	return sb.String()
}

func (r *segReader) readAtom() string {
	var sb strings.Builder
	for r.si < len(r.segs) && !r.segs[r.si].isLit {
		t := r.segs[r.si].text
		for r.pos < len(t) {
			ch := t[r.pos]
			if ch == '[' {
				sb.WriteByte(ch)
				r.pos++
				depth := 1
				for r.pos < len(t) && depth > 0 {
					c2 := t[r.pos]
					r.pos++
					sb.WriteByte(c2)
					if c2 == '[' {
						depth++
					} else if c2 == ']' {
						depth--
					}
				}
				if r.pos < len(t) && t[r.pos] == '<' {
					for r.pos < len(t) {
						c2 := t[r.pos]
						r.pos++
						sb.WriteByte(c2)
						if c2 == '>' {
							break
						}
					}
				}
				continue
			}
			if ch == ' ' || ch == '\t' || ch == '(' || ch == ')' || ch == '"' {
				return sb.String()
			}
			sb.WriteByte(ch)
			r.pos++
		}
		r.si++
		r.pos = 0
	}
	return sb.String()
}

// DecodeAuthPlain decodes Base64(authzid \0 authcid \0 passwd) (RFC 4616).
func DecodeAuthPlain(b64 string) (authzid, authcid, password string, err error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", "", "", fmt.Errorf(core.Tr("AUTHENTICATE PLAIN Base64 非法: %w", "Invalid AUTHENTICATE PLAIN Base64: %w"), err)
	}
	parts := strings.Split(string(raw), "\x00")
	if len(parts) != 3 {
		return "", "", "", errors.New(core.Tr("AUTHENTICATE PLAIN 需包含 3 个 NUL 分隔字段", "AUTHENTICATE PLAIN requires 3 NUL-delimited fields"))
	}
	if parts[1] == "" {
		return "", "", "", errors.New(core.Tr("认证用户名不能为空", "Authentication username cannot be empty"))
	}
	return parts[0], parts[1], parts[2], nil
}

// EncodeAuthPlain encodes Base64(authzid \0 authcid \0 passwd).
func EncodeAuthPlain(authzid, authcid, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(authzid + "\x00" + authcid + "\x00" + password))
}
