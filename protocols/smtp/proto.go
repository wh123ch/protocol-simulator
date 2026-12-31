// Package smtp implements an RFC 5321 / 5322 / 4954 / 4616 plain-TCP SMTP
// server and client simulator (explicitly without TLS / STARTTLS / SMTPS).
package smtp

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
	"protosim/core/mail"
)

const (
	// ProtocolID uniquely identifies this plugin in the ProtoSim registry.
	ProtocolID = "smtp"
	// DefaultPort is the standard plain-TCP SMTP port (RFC 5321).
	DefaultPort = 25
	// MaxAuthLineLen satisfies RFC 4954 §4 (12288 octets for SASL exchanges).
	MaxAuthLineLen = 12288
	// RedactedPlaceholder replaces Base64 credentials in logs and RawHex.
	RedactedPlaceholder = "***REDACTED***"
)

// ParseCommand splits an SMTP command line into uppercase verb and raw argument.
func ParseCommand(line string) (cmd, arg string) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", ""
	}
	if idx := strings.IndexAny(line, " \t"); idx >= 0 {
		return strings.ToUpper(line[:idx]), strings.TrimLeft(line[idx+1:], " \t")
	}
	return strings.ToUpper(line), ""
}

// ParseEnvelopePath extracts the mailbox address and ESMTP parameters from
// arguments like "FROM:<alice@example.com> SIZE=1234 BODY=8BITMIME" or "TO:<>".
// expectedPrefix is "FROM:" or "TO:" (case-insensitive).
func ParseEnvelopePath(arg, expectedPrefix string) (addr string, params map[string]string, isNull bool, err error) {
	params = make(map[string]string)
	s := strings.TrimSpace(arg)
	if len(s) < len(expectedPrefix) || !strings.EqualFold(s[:len(expectedPrefix)], expectedPrefix) {
		return "", nil, false, fmt.Errorf(core.Tr("参数缺少 %s 前缀", "Argument missing %s prefix"), expectedPrefix)
	}
	rest := strings.TrimLeft(s[len(expectedPrefix):], " \t")
	if rest == "" {
		return "", nil, false, errors.New(core.Tr("邮箱路径不能为空", "Mailbox path cannot be empty"))
	}

	var pathPart, paramPart string
	if strings.HasPrefix(rest, "<") {
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return "", nil, false, errors.New(core.Tr("邮箱路径缺少右尖括号 >", "Mailbox path missing closing '>'"))
		}
		pathPart = rest[1:end]
		paramPart = strings.TrimSpace(rest[end+1:])
	} else {
		if sp := strings.IndexAny(rest, " \t"); sp >= 0 {
			pathPart = rest[:sp]
			paramPart = strings.TrimSpace(rest[sp+1:])
		} else {
			pathPart = rest
		}
	}

	// Strip optional RFC 5321 §4.1.2 source route "@host1,@host2:user@domain".
	pathPart = strings.TrimSpace(pathPart)
	if strings.HasPrefix(pathPart, "@") {
		if colon := strings.IndexByte(pathPart, ':'); colon >= 0 {
			pathPart = strings.TrimSpace(pathPart[colon+1:])
		}
	}
	if pathPart == "" {
		isNull = true
	} else {
		addr = mail.NormalizeAddress(pathPart)
		if len(addr) > 256 {
			return "", nil, false, errors.New(core.Tr("邮箱路径超过 256 字节限制", "Mailbox path exceeds 256-octet limit"))
		}
		if strings.ContainsAny(addr, "\r\n\x00") {
			return "", nil, false, errors.New(core.Tr("邮箱路径含非法控制字符", "Mailbox path contains invalid control characters"))
		}
	}

	if paramPart != "" {
		for _, tok := range strings.Fields(paramPart) {
			if eq := strings.IndexByte(tok, '='); eq > 0 {
				params[strings.ToUpper(tok[:eq])] = tok[eq+1:]
			} else {
				params[strings.ToUpper(tok)] = ""
			}
		}
	}
	return addr, params, isNull, nil
}

// ReadReply reads a single-line or multi-line SMTP reply per RFC 5321 §4.2.
func ReadReply(br *bufio.Reader) (code int, lines []string, raw string, err error) {
	var rawBuf strings.Builder
	first, err := br.ReadString('\n')
	if err != nil {
		return 0, nil, "", err
	}
	rawBuf.WriteString(first)
	trimmed := strings.TrimRight(first, "\r\n")
	if len(trimmed) < 3 {
		return 0, nil, rawBuf.String(), fmt.Errorf(core.Tr("SMTP 应答过短: %q", "SMTP reply too short: %q"), trimmed)
	}
	code, err = strconv.Atoi(trimmed[:3])
	if err != nil {
		return 0, nil, rawBuf.String(), fmt.Errorf(core.Tr("SMTP 应答码非法: %q", "Invalid SMTP reply code: %q"), trimmed)
	}
	lines = append(lines, trimmed)
	if len(trimmed) >= 4 && trimmed[3] == '-' {
		prefix := trimmed[:3] + " "
		for {
			next, rerr := br.ReadString('\n')
			if rerr != nil {
				return code, lines, rawBuf.String(), rerr
			}
			rawBuf.WriteString(next)
			nt := strings.TrimRight(next, "\r\n")
			lines = append(lines, nt)
			if strings.HasPrefix(nt, prefix) || nt == trimmed[:3] {
				break
			}
		}
	}
	return code, lines, rawBuf.String(), nil
}

// EncodeAuthPlain encodes RFC 4616 SASL PLAIN payload: Base64(authzid \0 authcid \0 passwd).
func EncodeAuthPlain(authzid, authcid, password string) string {
	payload := authzid + "\x00" + authcid + "\x00" + password
	return base64.StdEncoding.EncodeToString([]byte(payload))
}

// DecodeAuthPlain strictly validates Base64 (RFC 4954 §4) and parses RFC 4616 NUL-delimited fields.
func DecodeAuthPlain(b64 string) (authzid, authcid, password string, err error) {
	if b64 == "" || b64 == "=" {
		return "", "", "", errors.New(core.Tr("AUTH PLAIN 凭据为空", "AUTH PLAIN credentials are empty"))
	}
	raw, err := strictBase64Decode(b64)
	if err != nil {
		return "", "", "", fmt.Errorf(core.Tr("AUTH PLAIN Base64 解码失败: %w", "AUTH PLAIN Base64 decode failed: %w"), err)
	}
	parts := strings.Split(string(raw), "\x00")
	if len(parts) != 3 {
		return "", "", "", errors.New(core.Tr("AUTH PLAIN 字段数必须为 3 (authzid\\0authcid\\0passwd)", "AUTH PLAIN must contain 3 NUL-delimited fields"))
	}
	authzid, authcid, password = parts[0], parts[1], parts[2]
	if authcid == "" || password == "" {
		return "", "", "", errors.New(core.Tr("AUTH PLAIN 用户名或密码为空", "AUTH PLAIN username or password is empty"))
	}
	return authzid, authcid, password, nil
}

// strictBase64Decode rejects illegal characters and mid-string padding per RFC 4954 §4.
func strictBase64Decode(s string) ([]byte, error) {
	if len(s) == 0 {
		return nil, nil
	}
	seenPad := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
		if c == '=' {
			seenPad = true
			continue
		}
		if !isAlphaNum {
			return nil, fmt.Errorf("invalid base64 byte 0x%02x", c)
		}
		if seenPad {
			return nil, errors.New("padding '=' allowed only at end of base64")
		}
	}
	return base64.StdEncoding.DecodeString(s)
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

// ReplyCodeDesc returns a bilingual description for common SMTP reply codes.
func ReplyCodeDesc(code int) string {
	switch code {
	case 211:
		return core.Tr("系统状态或帮助信息", "System status or help")
	case 214:
		return core.Tr("帮助信息", "Help message")
	case 220:
		return core.Tr("服务就绪", "Service ready")
	case 221:
		return core.Tr("服务正在关闭传输通道", "Service closing transmission channel")
	case 235:
		return core.Tr("认证成功", "Authentication successful")
	case 250:
		return core.Tr("请求的邮件操作已完成", "Requested mail action okay, completed")
	case 251:
		return core.Tr("用户非本地，将转发", "User not local; will forward")
	case 252:
		return core.Tr("无法验证用户，但接受投递尝试", "Cannot VRFY user, will accept and attempt delivery")
	case 334:
		return core.Tr("SASL 认证挑战/继续", "SASL authentication challenge")
	case 354:
		return core.Tr("开始输入邮件内容，以 <CRLF>.<CRLF> 结束", "Start mail input; end with <CRLF>.<CRLF>")
	case 421:
		return core.Tr("服务不可用，正在关闭连接", "Service not available, closing channel")
	case 450:
		return core.Tr("邮箱暂时不可用", "Mailbox temporarily unavailable")
	case 451:
		return core.Tr("处理出错，操作中止", "Requested action aborted: local error")
	case 452:
		return core.Tr("系统存储空间不足或收件人超限", "Insufficient storage / too many recipients")
	case 454:
		return core.Tr("临时认证失败", "Temporary authentication failure")
	case 455:
		return core.Tr("暂时无法处理命令参数", "Server unable to accommodate parameters")
	case 500:
		return core.Tr("语法错误，命令未识别", "Syntax error, command unrecognized")
	case 501:
		return core.Tr("参数语法错误", "Syntax error in parameters or arguments")
	case 502:
		return core.Tr("命令未实现（如 TLS 已禁用）", "Command not implemented (e.g. TLS disabled)")
	case 503:
		return core.Tr("命令顺序错误", "Bad sequence of commands")
	case 504:
		return core.Tr("命令参数未实现", "Command parameter not implemented")
	case 530:
		return core.Tr("需要身份认证", "Authentication required")
	case 535:
		return core.Tr("认证凭据无效", "Authentication credentials invalid")
	case 550:
		return core.Tr("邮箱不可用/用户不存在/策略拒绝", "Mailbox unavailable / user unknown / policy reject")
	case 551:
		return core.Tr("用户非本地，请尝试转发地址", "User not local; please try forward-path")
	case 552:
		return core.Tr("超出存储限制或邮件过大", "Exceeded storage allocation / message too large")
	case 553:
		return core.Tr("邮箱名称不允许", "Mailbox name not allowed")
	case 554:
		return core.Tr("事务失败", "Transaction failed")
	case 555:
		return core.Tr("MAIL/RCPT 参数不支持", "MAIL/RCPT parameter not recognized or implemented")
	default:
		switch code / 100 {
		case 2:
			return core.Tr("正向完成应答 (2yz)", "Positive completion reply (2yz)")
		case 3:
			return core.Tr("正向中间应答 (3yz)", "Positive intermediate reply (3yz)")
		case 4:
			return core.Tr("临时负向应答 (4yz)", "Transient negative reply (4yz)")
		case 5:
			return core.Tr("永久负向应答 (5yz)", "Permanent negative reply (5yz)")
		default:
			return core.Tr("未知应答码", "Unknown reply code")
		}
	}
}

// DeliveryRecord is a JSON-safe snapshot of an accepted or rejected SMTP delivery.
type DeliveryRecord struct {
	ID         string   `json:"id"`
	Time       string   `json:"time"`
	Peer       string   `json:"peer"`
	AuthUser   string   `json:"authUser,omitempty"`
	From       string   `json:"from"`
	Recipients []string `json:"recipients"`
	Delivered  []string `json:"delivered,omitempty"`
	Rejected   []string `json:"rejected,omitempty"`
	Subject    string   `json:"subject"`
	Size       int      `json:"size"`
	Status     string   `json:"status"` // "delivered" | "partial" | "rejected"
	Note       string   `json:"note,omitempty"`
}
