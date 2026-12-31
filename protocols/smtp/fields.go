package smtp

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
	"protosim/core/mail"
)

// Auth stage hints passed to DescribeCommand so continuation base64 lines are redacted.
const (
	AuthStageNone      = ""
	AuthStagePlainData = "plain_data"
	AuthStageLoginUser = "login_user"
	AuthStageLoginPass = "login_pass"
)

// MaskAuthLineForLog redacts Base64 credentials in AUTH PLAIN / AUTH LOGIN lines
// and continuation secret lines, returning the masked line, safe RawHex, and a flag.
func MaskAuthLineForLog(rawLine, authStage string) (maskedLine, maskedHex string, redacted bool) {
	clean := strings.TrimRight(rawLine, "\r\n")
	if authStage == AuthStagePlainData || authStage == AuthStageLoginPass {
		trimmed := strings.TrimSpace(clean)
		if trimmed != "" && trimmed != "*" && trimmed != "=" {
			masked := RedactedPlaceholder + "\r\n"
			return strings.TrimRight(masked, "\r\n"), TextToHex(masked), true
		}
		return clean, TextToHex(clean + "\r\n"), false
	}

	cmd, arg := ParseCommand(clean)
	if cmd == "AUTH" && arg != "" {
		parts := strings.Fields(arg)
		if len(parts) >= 2 && strings.EqualFold(parts[0], "PLAIN") && parts[1] != "=" {
			masked := fmt.Sprintf("AUTH %s %s\r\n", parts[0], RedactedPlaceholder)
			return strings.TrimRight(masked, "\r\n"), TextToHex(masked), true
		}
	}
	return clean, TextToHex(clean + "\r\n"), false
}

// DescribeCommand decodes an SMTP client command (or SASL continuation line)
// into structured FrameLog metadata with guaranteed non-empty Fields and
// credential redaction for AUTH PLAIN / AUTH LOGIN.
func DescribeCommand(rawLine, authStage string) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	maskedLine, maskedHex, redacted := MaskAuthLineForLog(rawLine, authStage)
	rawHex = maskedHex
	clean := strings.TrimRight(rawLine, "\r\n")

	// Handle SASL multi-step continuation lines first.
	switch authStage {
	case AuthStagePlainData:
		fc = "AUTH_PLAIN"
		if strings.TrimSpace(clean) == "*" {
			fields = []core.FieldDetail{
				{Name: "SMTP.SASL", Raw: "*", Value: core.Tr("取消 SASL AUTH PLAIN 认证 (RFC 4954 §4)", "Abort SASL AUTH PLAIN exchange (RFC 4954 §4)")},
			}
			return core.Tr("AUTH PLAIN 取消认证 (*)", "AUTH PLAIN aborted (*)"), fc, rawHex, fields, false
		}
		valDesc := core.Tr("Base64 凭据已脱敏 (authzid\\0authcid\\0passwd)", "Redacted Base64 credentials (authzid\\0authcid\\0passwd)")
		if _, authcid, _, err := DecodeAuthPlain(strings.TrimSpace(clean)); err == nil {
			fields = append(fields, core.FieldDetail{Name: "AUTH.Mechanism", Raw: "PLAIN", Value: "RFC 4616 SASL PLAIN"})
			fields = append(fields, core.FieldDetail{Name: "AUTH.User", Raw: authcid, Value: core.Tr("认证身份 (authcid)", "Authentication identity (authcid)")})
		} else {
			fields = append(fields, core.FieldDetail{Name: "AUTH.Mechanism", Raw: "PLAIN", Value: "RFC 4616 SASL PLAIN"})
		}
		fields = append(fields, core.FieldDetail{Name: "AUTH.Credentials", Raw: RedactedPlaceholder, Value: valDesc})
		return core.Tr("C: AUTH PLAIN [已脱敏凭据]", "C: AUTH PLAIN [REDACTED]"), fc, rawHex, fields, false

	case AuthStageLoginUser:
		fc = "AUTH_LOGIN"
		if strings.TrimSpace(clean) == "*" {
			fields = []core.FieldDetail{
				{Name: "SMTP.SASL", Raw: "*", Value: core.Tr("取消 AUTH LOGIN", "Abort AUTH LOGIN")},
			}
			return core.Tr("AUTH LOGIN 取消认证 (*)", "AUTH LOGIN aborted (*)"), fc, rawHex, fields, false
		}
		user := strings.TrimSpace(clean)
		if b, err := strictBase64Decode(user); err == nil {
			user = string(b)
		}
		fields = []core.FieldDetail{
			{Name: "AUTH.Mechanism", Raw: "LOGIN", Value: "SMTP AUTH LOGIN"},
			{Name: "AUTH.Username", Raw: clean, Value: user},
		}
		return fmt.Sprintf(core.Tr("C: AUTH LOGIN 用户名=%s", "C: AUTH LOGIN username=%s"), user), fc, rawHex, fields, false

	case AuthStageLoginPass:
		fc = "AUTH_LOGIN"
		if strings.TrimSpace(clean) == "*" {
			fields = []core.FieldDetail{
				{Name: "SMTP.SASL", Raw: "*", Value: core.Tr("取消 AUTH LOGIN", "Abort AUTH LOGIN")},
			}
			return core.Tr("AUTH LOGIN 取消认证 (*)", "AUTH LOGIN aborted (*)"), fc, rawHex, fields, false
		}
		fields = []core.FieldDetail{
			{Name: "AUTH.Mechanism", Raw: "LOGIN", Value: "SMTP AUTH LOGIN"},
			{Name: "AUTH.Password", Raw: RedactedPlaceholder, Value: core.Tr("Base64 密码已脱敏", "Redacted Base64 password")},
		}
		return core.Tr("C: AUTH LOGIN [已脱敏密码]", "C: AUTH LOGIN [REDACTED]"), fc, rawHex, fields, false
	}

	cmd, arg := ParseCommand(clean)
	if cmd == "" {
		return core.Tr("C: 空行", "C: empty line"), "EMPTY", rawHex, []core.FieldDetail{
			{Name: "SMTP.Command", Raw: "", Value: core.Tr("空命令行", "Empty command line")},
		}, false
	}
	fc = cmd
	fields = append(fields, core.FieldDetail{
		Name:  "SMTP.Command",
		Raw:   cmd,
		Value: commandDesc(cmd),
	})

	switch cmd {
	case "EHLO", "HELO":
		fields = append(fields, core.FieldDetail{Name: "SMTP.ClientDomain", Raw: arg, Value: core.Tr("客户端域名/标识", "Client domain / identifier")})
		summary = fmt.Sprintf("C: %s %s", cmd, arg)

	case "AUTH":
		parts := strings.Fields(arg)
		if len(parts) == 0 {
			summary = "C: AUTH"
			fields = append(fields, core.FieldDetail{Name: "SMTP.Argument", Raw: "", Value: core.Tr("缺少认证机制", "Missing authentication mechanism")})
			return summary, fc, rawHex, fields, true
		}
		mech := strings.ToUpper(parts[0])
		fields = append(fields, core.FieldDetail{Name: "AUTH.Mechanism", Raw: mech, Value: core.Tr("SASL 认证机制", "SASL mechanism")})
		if len(parts) >= 2 {
			if mech == "PLAIN" && redacted {
				if _, authcid, _, err := DecodeAuthPlain(parts[1]); err == nil {
					fields = append(fields, core.FieldDetail{Name: "AUTH.User", Raw: authcid, Value: core.Tr("认证身份 (authcid)", "Authentication identity (authcid)")})
				}
				fields = append(fields, core.FieldDetail{Name: "AUTH.InitialResponse", Raw: RedactedPlaceholder, Value: core.Tr("Base64 凭据已脱敏", "Redacted Base64 credentials")})
				summary = fmt.Sprintf("C: AUTH %s %s", mech, RedactedPlaceholder)
			} else if mech == "LOGIN" {
				u := parts[1]
				if b, err := strictBase64Decode(u); err == nil {
					u = string(b)
				}
				fields = append(fields, core.FieldDetail{Name: "AUTH.Username", Raw: parts[1], Value: u})
				summary = fmt.Sprintf("C: AUTH LOGIN %s", u)
			} else {
				fields = append(fields, core.FieldDetail{Name: "AUTH.InitialResponse", Raw: parts[1], Value: core.Tr("初始响应", "Initial response")})
				summary = fmt.Sprintf("C: %s", maskedLine)
			}
		} else {
			summary = fmt.Sprintf("C: AUTH %s", mech)
		}

	case "MAIL":
		addr, params, isNull, err := ParseEnvelopePath(arg, "FROM:")
		if err != nil {
			fields = append(fields, core.FieldDetail{Name: "SMTP.Argument", Raw: arg, Value: err.Error()})
			return fmt.Sprintf("C: MAIL %s", arg), fc, rawHex, fields, true
		}
		if isNull {
			fields = append(fields, core.FieldDetail{Name: "SMTP.ReversePath", Raw: "<>", Value: core.Tr("空反向路径 (退信/通知)", "Null reverse-path (bounce/DSN)")})
			summary = "C: MAIL FROM:<>"
		} else {
			fields = append(fields, core.FieldDetail{Name: "SMTP.ReversePath", Raw: "<" + addr + ">", Value: core.Tr("信封发件人", "Envelope sender")})
			summary = fmt.Sprintf("C: MAIL FROM:<%s>", addr)
		}
		for k, v := range params {
			fields = append(fields, core.FieldDetail{Name: "ESMTP." + k, Raw: k + "=" + v, Value: esmtpParamDesc(k, v)})
			summary += " " + k + "=" + v
		}

	case "RCPT":
		addr, params, _, err := ParseEnvelopePath(arg, "TO:")
		if err != nil {
			fields = append(fields, core.FieldDetail{Name: "SMTP.Argument", Raw: arg, Value: err.Error()})
			return fmt.Sprintf("C: RCPT %s", arg), fc, rawHex, fields, true
		}
		fields = append(fields, core.FieldDetail{Name: "SMTP.ForwardPath", Raw: "<" + addr + ">", Value: core.Tr("信封收件人", "Envelope recipient")})
		summary = fmt.Sprintf("C: RCPT TO:<%s>", addr)
		for k, v := range params {
			fields = append(fields, core.FieldDetail{Name: "ESMTP." + k, Raw: k + "=" + v, Value: esmtpParamDesc(k, v)})
		}

	case "STARTTLS":
		fields = append(fields, core.FieldDetail{Name: "SMTP.TLS", Raw: "STARTTLS", Value: core.Tr("本模拟器禁用 TLS，将返回 502", "TLS is disabled in this simulator; replies 502")})
		summary = core.Tr("C: STARTTLS（明文模式将拒绝）", "C: STARTTLS (rejected in plain-TCP mode)")

	default:
		if arg != "" {
			fields = append(fields, core.FieldDetail{Name: "SMTP.Argument", Raw: arg, Value: core.Tr("命令参数", "Command argument")})
			summary = fmt.Sprintf("C: %s %s", cmd, arg)
		} else {
			summary = fmt.Sprintf("C: %s", cmd)
		}
	}
	return summary, fc, rawHex, fields, false
}

// DescribeReply decodes a single-line or multi-line SMTP server reply into
// structured FrameLog fields.
func DescribeReply(code int, lines []string, raw string) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	if raw == "" && len(lines) > 0 {
		raw = strings.Join(lines, "\r\n") + "\r\n"
	}
	rawHex = TextToHex(raw)
	fc = fmt.Sprintf("R%d", code)
	isErr = code >= 400

	fields = append(fields, core.FieldDetail{
		Name:  "SMTP.ReplyCode",
		Raw:   strconv.Itoa(code),
		Value: ReplyCodeDesc(code),
	})
	fields = append(fields, core.FieldDetail{
		Name:  "SMTP.Severity",
		Raw:   fmt.Sprintf("%dyz", code/100),
		Value: severityDesc(code / 100),
	})

	if len(lines) == 0 {
		return fmt.Sprintf("S: %d", code), fc, rawHex, fields, isErr
	}

	if len(lines) == 1 {
		text := replyText(lines[0])
		if code == 334 && text != "" {
			decoded := text
			if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text)); err == nil {
				decoded = string(b)
			}
			fields = append(fields, core.FieldDetail{Name: "AUTH.Challenge", Raw: text, Value: decoded})
			return fmt.Sprintf("S: %d %s (%s)", code, text, decoded), fc, rawHex, fields, isErr
		}
		fields = append(fields, core.FieldDetail{Name: "SMTP.ReplyText", Raw: text, Value: core.Tr("应答文本", "Reply text")})
		if text != "" {
			return fmt.Sprintf("S: %d %s", code, text), fc, rawHex, fields, isErr
		}
		return fmt.Sprintf("S: %d", code), fc, rawHex, fields, isErr
	}

	// Multi-line reply (e.g. 250- EHLO capabilities or 214- HELP)
	fields = append(fields, core.FieldDetail{
		Name:  "SMTP.MultiLine",
		Raw:   strconv.Itoa(len(lines)),
		Value: fmt.Sprintf(core.Tr("多行应答，共 %d 行", "Multi-line reply (%d lines)"), len(lines)),
	})
	var caps []string
	for i, ln := range lines {
		txt := replyText(ln)
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		fieldName := fmt.Sprintf("SMTP.Line[%d]", i+1)
		if code == 250 && i > 0 {
			fieldName = "ESMTP.Capability"
			caps = append(caps, txt)
		}
		fields = append(fields, core.FieldDetail{Name: fieldName, Raw: fmt.Sprintf("%d%s%s", code, sep, txt), Value: txt})
	}
	if len(caps) > 0 {
		summary = fmt.Sprintf("S: %d %s [%s]", code, replyText(lines[0]), strings.Join(caps, ", "))
	} else {
		summary = fmt.Sprintf("S: %d %s (+%d)", code, replyText(lines[0]), len(lines)-1)
	}
	return summary, fc, rawHex, fields, isErr
}

// DescribeDataBlock summarizes a transmitted/received RFC 5322 DATA payload.
func DescribeDataBlock(rawMsg string, wireBytes int, dotStuffed bool) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	fc = "DATA_BODY"
	rawHex = TextToHex(rawMsg)
	pm, _ := mail.ParseMessage(rawMsg)

	fields = append(fields, core.FieldDetail{
		Name:  "SMTP.DataBytes",
		Raw:   strconv.Itoa(wireBytes),
		Value: fmt.Sprintf(core.Tr("邮件数据长度 %d 字节（点透明=%v）", "Message payload %d bytes (dot-transparency=%v)"), wireBytes, dotStuffed),
	})
	if pm != nil {
		if pm.From != "" {
			fields = append(fields, core.FieldDetail{Name: "RFC5322.From", Raw: pm.From, Value: core.Tr("发件人头", "From header")})
		}
		if len(pm.To) > 0 {
			fields = append(fields, core.FieldDetail{Name: "RFC5322.To", Raw: strings.Join(pm.To, ", "), Value: core.Tr("收件人头", "To header")})
		}
		if len(pm.Cc) > 0 {
			fields = append(fields, core.FieldDetail{Name: "RFC5322.Cc", Raw: strings.Join(pm.Cc, ", "), Value: core.Tr("抄送头", "Cc header")})
		}
		if pm.Subject != "" {
			fields = append(fields, core.FieldDetail{Name: "RFC5322.Subject", Raw: pm.Subject, Value: core.Tr("主题 (RFC 2047 已解码)", "Subject (RFC 2047 decoded)")})
		}
		if pm.MessageID != "" {
			fields = append(fields, core.FieldDetail{Name: "RFC5322.Message-ID", Raw: pm.MessageID, Value: core.Tr("邮件唯一标识", "Message identifier")})
		}
		if pm.ContentType != "" {
			fields = append(fields, core.FieldDetail{Name: "MIME.Content-Type", Raw: pm.ContentType, Value: core.Tr("内容类型", "Content type")})
		}
		fields = append(fields, core.FieldDetail{
			Name:  "RFC5322.Lines",
			Raw:   strconv.Itoa(pm.LineCount),
			Value: fmt.Sprintf(core.Tr("%d 行，附件 %d 个", "%d line(s), %d attachment(s)"), pm.LineCount, len(pm.Attachments)),
		})
		subj := pm.Subject
		if len([]rune(subj)) > 48 {
			subj = string([]rune(subj)[:48]) + "..."
		}
		summary = fmt.Sprintf(core.Tr("DATA 邮件体 %dB 主题=%q 附件=%d", "DATA body %dB subject=%q attachments=%d"), wireBytes, subj, len(pm.Attachments))
		return summary, fc, rawHex, fields, false
	}
	return fmt.Sprintf(core.Tr("DATA 邮件体 %dB", "DATA body %dB"), wireBytes), fc, rawHex, fields, false
}

func replyText(line string) string {
	if len(line) <= 4 {
		return ""
	}
	return strings.TrimSpace(line[4:])
}

func commandDesc(cmd string) string {
	switch cmd {
	case "EHLO":
		return core.Tr("扩展会话问候 (RFC 5321 §4.1.1.1)", "Extended hello (RFC 5321 §4.1.1.1)")
	case "HELO":
		return core.Tr("传统会话问候 (RFC 5321 §4.1.1.1)", "Legacy hello (RFC 5321 §4.1.1.1)")
	case "AUTH":
		return core.Tr("SASL 身份认证 (RFC 4954 §4)", "SASL authentication (RFC 4954 §4)")
	case "MAIL":
		return core.Tr("开始邮件事务并指定反向路径 (RFC 5321 §4.1.1.2)", "Begin mail transaction / reverse-path")
	case "RCPT":
		return core.Tr("指定转发收件人路径 (RFC 5321 §4.1.1.3)", "Specify forward-path recipient")
	case "DATA":
		return core.Tr("开始传输邮件内容 (RFC 5321 §4.1.1.4)", "Transmit message data")
	case "RSET":
		return core.Tr("中止并重置当前邮件事务 (RFC 5321 §4.1.1.5)", "Abort and reset mail transaction")
	case "VRFY":
		return core.Tr("验证邮箱地址 (RFC 5321 §4.1.1.6)", "Verify mailbox address")
	case "EXPN":
		return core.Tr("展开邮件列表 (RFC 5321 §4.1.1.7)", "Expand mailing list")
	case "HELP":
		return core.Tr("请求帮助信息 (RFC 5321 §4.1.1.8)", "Request help message")
	case "NOOP":
		return core.Tr("空操作保活 (RFC 5321 §4.1.1.9)", "No operation keepalive")
	case "QUIT":
		return core.Tr("结束会话并关闭连接 (RFC 5321 §4.1.1.10)", "Close session and channel")
	case "STARTTLS":
		return core.Tr("TLS 升级请求（本模拟器禁用）", "TLS upgrade request (disabled)")
	default:
		return core.Tr("未知或扩展命令", "Unknown or extension command")
	}
}

func severityDesc(d int) string {
	switch d {
	case 2:
		return core.Tr("正向完成 (Positive Completion)", "Positive Completion")
	case 3:
		return core.Tr("正向中间态 (Positive Intermediate)", "Positive Intermediate")
	case 4:
		return core.Tr("临时负向 (Transient Negative)", "Transient Negative")
	case 5:
		return core.Tr("永久负向 (Permanent Negative)", "Permanent Negative")
	default:
		return core.Tr("非标准应答级别", "Non-standard reply class")
	}
}

func esmtpParamDesc(k, v string) string {
	switch strings.ToUpper(k) {
	case "SIZE":
		return fmt.Sprintf(core.Tr("声明邮件大小 %s 字节 (RFC 1870)", "Declared message size %s bytes (RFC 1870)"), v)
	case "BODY":
		return fmt.Sprintf(core.Tr("正文编码模式 %s", "Body encoding mode %s"), v)
	case "AUTH":
		return core.Tr("提交认证标识 (RFC 4954 §5)", "Authenticated submitter identity (RFC 4954 §5)")
	default:
		return core.Tr("ESMTP 扩展参数", "ESMTP extension parameter")
	}
}
