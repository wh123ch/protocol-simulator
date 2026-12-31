package pop3

import (
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
	"protosim/core/mail"
)

// MaskCommandForLog redacts PASS passwords before generating logs or RawHex.
func MaskCommandForLog(rawLine string) (maskedLine, maskedHex string, redacted bool) {
	clean := strings.TrimRight(rawLine, "\r\n")
	cmd, arg := ParseCommand(clean)
	if cmd == "PASS" && arg != "" {
		masked := fmt.Sprintf("PASS %s\r\n", RedactedPlaceholder)
		return strings.TrimRight(masked, "\r\n"), TextToHex(masked), true
	}
	return clean, TextToHex(clean + "\r\n"), false
}

// DescribeCommand decodes a POP3 client command into structured FrameLog metadata
// with guaranteed non-empty Fields and mandatory PASS password redaction.
func DescribeCommand(rawLine string) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	maskedLine, maskedHex, redacted := MaskCommandForLog(rawLine)
	rawHex = maskedHex
	clean := strings.TrimRight(rawLine, "\r\n")
	cmd, arg := ParseCommand(clean)
	if cmd == "" {
		return core.Tr("C: 空行", "C: empty line"), "EMPTY", rawHex, []core.FieldDetail{
			{Name: "POP3.Command", Raw: "", Value: core.Tr("空命令行", "Empty command line")},
		}, false
	}

	fc = cmd
	fields = append(fields, core.FieldDetail{
		Name:  "POP3.Command",
		Raw:   cmd,
		Value: commandDesc(cmd),
	})

	switch cmd {
	case "USER":
		user := strings.TrimSpace(arg)
		fields = append(fields, core.FieldDetail{
			Name:  "POP3.Username",
			Raw:   user,
			Value: core.Tr("邮箱用户名 (RFC 1939 §7)", "Mailbox username (RFC 1939 §7)"),
		})
		summary = fmt.Sprintf("C: USER %s", user)

	case "PASS":
		if redacted {
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.Password",
				Raw:   RedactedPlaceholder,
				Value: core.Tr("密码已脱敏 (RFC 1939 §7)", "Redacted password (RFC 1939 §7)"),
			})
			summary = fmt.Sprintf("C: PASS %s", RedactedPlaceholder)
		} else {
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.Password",
				Raw:   "",
				Value: core.Tr("缺少密码参数", "Missing password argument"),
			})
			summary = "C: PASS"
		}

	case "APOP":
		parts := strings.Fields(arg)
		if len(parts) >= 1 {
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.Username",
				Raw:   parts[0],
				Value: core.Tr("APOP 邮箱名", "APOP mailbox name"),
			})
		}
		if len(parts) >= 2 {
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.APOPDigest",
				Raw:   parts[1],
				Value: core.Tr("MD5(<timestamp>+secret) 摘要", "MD5(<timestamp>+secret) digest"),
			})
		} else {
			isErr = true
		}
		summary = "C: " + maskedLine

	case "STLS":
		fields = append(fields, core.FieldDetail{
			Name:  "POP3.TLS",
			Raw:   "STLS",
			Value: core.Tr("本模拟器禁用 TLS，将返回 -ERR", "TLS is disabled in this simulator; replies -ERR"),
		})
		summary = core.Tr("C: STLS（明文模式将拒绝）", "C: STLS (rejected in plain-TCP mode)")

	case "LIST", "UIDL":
		if trimmed := strings.TrimSpace(arg); trimmed != "" {
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.MsgNum",
				Raw:   trimmed,
				Value: core.Tr("指定邮件序号（单行应答）", "Target message number (single-line reply)"),
			})
			summary = fmt.Sprintf("C: %s %s", cmd, trimmed)
		} else {
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.Mode",
				Raw:   "ALL",
				Value: core.Tr("列出全部未删除邮件（多行应答）", "List all non-deleted messages (multi-line reply)"),
			})
			summary = fmt.Sprintf("C: %s", cmd)
		}

	case "RETR", "DELE":
		trimmed := strings.TrimSpace(arg)
		fields = append(fields, core.FieldDetail{
			Name:  "POP3.MsgNum",
			Raw:   trimmed,
			Value: core.Tr("邮件序号（1-based）", "Message number (1-based)"),
		})
		summary = fmt.Sprintf("C: %s %s", cmd, trimmed)

	case "TOP":
		parts := strings.Fields(arg)
		if len(parts) >= 1 {
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.MsgNum",
				Raw:   parts[0],
				Value: core.Tr("邮件序号（1-based）", "Message number (1-based)"),
			})
		}
		if len(parts) >= 2 {
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.BodyLines",
				Raw:   parts[1],
				Value: core.Tr("请求正文行数", "Requested body line count"),
			})
		} else {
			isErr = true
		}
		summary = fmt.Sprintf("C: TOP %s", strings.TrimSpace(arg))

	default:
		if trimmed := strings.TrimSpace(arg); trimmed != "" {
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.Argument",
				Raw:   trimmed,
				Value: core.Tr("命令参数", "Command argument"),
			})
			summary = fmt.Sprintf("C: %s %s", cmd, trimmed)
		} else {
			summary = fmt.Sprintf("C: %s", cmd)
		}
	}
	return summary, fc, rawHex, fields, isErr
}

// DescribeReply decodes a POP3 server greeting, single-line, or multi-line
// response into structured FrameLog metadata with guaranteed non-empty Fields.
func DescribeReply(ok bool, firstLine string, bodyLines []string, raw string, cmdHint string) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	if raw == "" {
		if len(bodyLines) > 0 {
			raw = firstLine + "\r\n" + strings.Join(bodyLines, "\r\n") + "\r\n.\r\n"
		} else {
			raw = firstLine + "\r\n"
		}
	}
	rawHex = TextToHex(raw)
	isErr = !ok
	statusTok := "+OK"
	fc = "OK"
	if !ok {
		statusTok = "-ERR"
		fc = "ERR"
	}
	_, respCode, text, perr := ParseReplyFirstLine(firstLine)
	if perr != nil {
		text = firstLine
	}

	fields = append(fields, core.FieldDetail{
		Name:  "POP3.Status",
		Raw:   statusTok,
		Value: statusDesc(ok),
	})
	if respCode != "" {
		fields = append(fields, core.FieldDetail{
			Name:  "POP3.RespCode",
			Raw:   "[" + respCode + "]",
			Value: respCodeDesc(respCode),
		})
	}
	if text != "" {
		fields = append(fields, core.FieldDetail{
			Name:  "POP3.ReplyText",
			Raw:   text,
			Value: core.Tr("应答文本", "Response text"),
		})
	}

	// Highlight APOP challenge banner if present in greeting.
	if ts := ExtractAPOPTimestamp(firstLine); ts != "" {
		fields = append(fields, core.FieldDetail{
			Name:  "POP3.APOPTimestamp",
			Raw:   ts,
			Value: core.Tr("APOP 欢迎挑战时间戳 (RFC 1939 §7)", "APOP greeting challenge timestamp (RFC 1939 §7)"),
		})
	}

	cmd := strings.ToUpper(strings.TrimSpace(cmdHint))
	if cmd == "" {
		summary = "S: " + firstLine
		return summary, fc, rawHex, fields, isErr
	}
	if ok {
		fc = cmd + "_OK"
	} else {
		fc = cmd + "_ERR"
	}

	// Single-line structured enrichment (STAT).
	if ok && cmd == "STAT" {
		parts := strings.Fields(text)
		if len(parts) >= 2 {
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.MsgCount",
				Raw:   parts[0],
				Value: core.Tr("未删除邮件数", "Non-deleted message count"),
			})
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.DropBytes",
				Raw:   parts[1],
				Value: core.Tr("邮箱总字节数 (CRLF)", "Total maildrop octets (CRLF)"),
			})
		}
		return "S: " + firstLine, fc, rawHex, fields, isErr
	}

	if !ok || len(bodyLines) == 0 && (cmd != "CAPA" && cmd != "LIST" && cmd != "UIDL" && cmd != "RETR" && cmd != "TOP") {
		return "S: " + firstLine, fc, rawHex, fields, isErr
	}

	switch cmd {
	case "CAPA":
		if len(bodyLines) == 0 && !strings.HasSuffix(raw, "\r\n.\r\n") {
			return "S: " + firstLine, fc, rawHex, fields, false
		}
		fields = append(fields, core.FieldDetail{
			Name:  "POP3.MultiLine",
			Raw:   strconv.Itoa(len(bodyLines)),
			Value: fmt.Sprintf(core.Tr("RFC 2449 能力列表（%d 项，不含 STLS）", "RFC 2449 capabilities (%d items, no STLS)"), len(bodyLines)),
		})
		for _, line := range bodyLines {
			fields = append(fields, core.FieldDetail{
				Name:  "POP3.Capability",
				Raw:   line,
				Value: capaDesc(line),
			})
		}
		return fmt.Sprintf("S: +OK CAPA [%s]", strings.Join(bodyLines, ", ")), fc, rawHex, fields, false

	case "LIST":
		if len(bodyLines) == 0 && !strings.HasSuffix(raw, "\r\n.\r\n") {
			parts := strings.Fields(text)
			if len(parts) >= 2 {
				fields = append(fields, core.FieldDetail{
					Name:  "POP3.MsgNum",
					Raw:   parts[0],
					Value: core.Tr("邮件序号", "Message number"),
				})
				fields = append(fields, core.FieldDetail{
					Name:  "POP3.MsgBytes",
					Raw:   parts[1],
					Value: core.Tr("邮件字节数 (CRLF)", "Message octets (CRLF)"),
				})
			}
			return "S: " + firstLine, fc, rawHex, fields, false
		}
		fields = append(fields, core.FieldDetail{
			Name:  "POP3.ScanCount",
			Raw:   strconv.Itoa(len(bodyLines)),
			Value: fmt.Sprintf(core.Tr("扫描列表共 %d 封邮件", "Scan listing (%d message(s))"), len(bodyLines)),
		})
		for i, line := range bodyLines {
			if i >= 12 {
				fields = append(fields, core.FieldDetail{
					Name:  "POP3.ScanMore",
					Raw:   strconv.Itoa(len(bodyLines) - i),
					Value: fmt.Sprintf(core.Tr("其余 %d 项已省略", "%d more item(s) omitted"), len(bodyLines)-i),
				})
				break
			}
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("POP3.Scan[%d]", i+1),
				Raw:   line,
				Value: core.Tr("序号与字节数", "Sequence number and octets"),
			})
		}
		return fmt.Sprintf(core.Tr("S: +OK LIST（%d 封邮件）", "S: +OK LIST (%d message(s))"), len(bodyLines)), fc, rawHex, fields, false

	case "UIDL":
		if len(bodyLines) == 0 && !strings.HasSuffix(raw, "\r\n.\r\n") {
			parts := strings.Fields(text)
			if len(parts) >= 2 {
				fields = append(fields, core.FieldDetail{
					Name:  "POP3.MsgNum",
					Raw:   parts[0],
					Value: core.Tr("邮件序号", "Message number"),
				})
				fields = append(fields, core.FieldDetail{
					Name:  "POP3.UIDL",
					Raw:   parts[1],
					Value: core.Tr("持久唯一标识", "Persistent UIDL"),
				})
			}
			return "S: " + firstLine, fc, rawHex, fields, false
		}
		fields = append(fields, core.FieldDetail{
			Name:  "POP3.UIDLCount",
			Raw:   strconv.Itoa(len(bodyLines)),
			Value: fmt.Sprintf(core.Tr("唯一 ID 列表共 %d 封邮件", "UIDL listing (%d message(s))"), len(bodyLines)),
		})
		for i, line := range bodyLines {
			if i >= 12 {
				fields = append(fields, core.FieldDetail{
					Name:  "POP3.UIDLMore",
					Raw:   strconv.Itoa(len(bodyLines) - i),
					Value: fmt.Sprintf(core.Tr("其余 %d 项已省略", "%d more item(s) omitted"), len(bodyLines)-i),
				})
				break
			}
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("POP3.UIDL[%d]", i+1),
				Raw:   line,
				Value: core.Tr("序号与持久唯一标识", "Sequence number and persistent UIDL"),
			})
		}
		return fmt.Sprintf(core.Tr("S: +OK UIDL（%d 封邮件）", "S: +OK UIDL (%d message(s))"), len(bodyLines)), fc, rawHex, fields, false

	case "RETR", "TOP":
		joined := strings.Join(bodyLines, "\r\n")
		if len(bodyLines) > 0 {
			joined += "\r\n"
		}
		fields = append(fields, core.FieldDetail{
			Name:  "POP3.BodyBytes",
			Raw:   strconv.Itoa(len(joined)),
			Value: fmt.Sprintf(core.Tr("返回 %d 行 / %d 字节（已去点转义）", "%d line(s) / %d byte(s) (dot-unstuffed)"), len(bodyLines), len(joined)),
		})
		if pm, err := mail.ParseMessage(joined); err == nil && pm != nil {
			if pm.From != "" {
				fields = append(fields, core.FieldDetail{Name: "RFC5322.From", Raw: pm.From, Value: core.Tr("发件人", "From header")})
			}
			if pm.Subject != "" {
				fields = append(fields, core.FieldDetail{Name: "RFC5322.Subject", Raw: pm.Subject, Value: core.Tr("主题 (RFC 2047)", "Subject (RFC 2047)")})
			}
			if cmd == "RETR" && len(pm.Attachments) > 0 {
				fields = append(fields, core.FieldDetail{
					Name:  "MIME.Attachments",
					Raw:   strconv.Itoa(len(pm.Attachments)),
					Value: fmt.Sprintf(core.Tr("包含 %d 个附件", "%d attachment(s)"), len(pm.Attachments)),
				})
			}
			subj := pm.Subject
			if r := []rune(subj); len(r) > 40 {
				subj = string(r[:40]) + "..."
			}
			return fmt.Sprintf("S: +OK %s (%dB, %q)", cmd, len(joined), subj), fc, rawHex, fields, false
		}
		return fmt.Sprintf("S: +OK %s (%d lines, %dB)", cmd, len(bodyLines), len(joined)), fc, rawHex, fields, false
	}

	return "S: " + firstLine, fc, rawHex, fields, isErr
}

func commandDesc(cmd string) string {
	switch cmd {
	case "USER":
		return core.Tr("指定登录邮箱名 (RFC 1939 §7)", "Identify mailbox user (RFC 1939 §7)")
	case "PASS":
		return core.Tr("提交邮箱密码 (RFC 1939 §7)", "Submit mailbox password (RFC 1939 §7)")
	case "APOP":
		return core.Tr("MD5 挑战-摘要认证 (RFC 1939 §7)", "MD5 challenge-digest auth (RFC 1939 §7)")
	case "CAPA":
		return core.Tr("查询服务端扩展能力 (RFC 2449 §5)", "Query server capabilities (RFC 2449 §5)")
	case "STLS":
		return core.Tr("TLS 升级请求（本模拟器禁用）", "TLS upgrade request (disabled)")
	case "STAT":
		return core.Tr("获取邮箱邮件数与总字节数 (RFC 1939 §5)", "Get maildrop count & octet size")
	case "LIST":
		return core.Tr("获取邮件扫描列表 (RFC 1939 §5)", "Get scan listing")
	case "UIDL":
		return core.Tr("获取持久唯一 ID 列表 (RFC 1939 §7)", "Get unique-id listing")
	case "RETR":
		return core.Tr("获取完整邮件内容 (RFC 1939 §5)", "Retrieve full message")
	case "TOP":
		return core.Tr("获取邮件头与前 N 行正文 (RFC 1939 §7)", "Retrieve headers and top N body lines")
	case "DELE":
		return core.Tr("标记删除邮件（QUIT 时提交）(RFC 1939 §5)", "Mark message deleted (commit on QUIT)")
	case "RSET":
		return core.Tr("撤销本会话全部删除标记 (RFC 1939 §5)", "Unmark all deleted messages")
	case "NOOP":
		return core.Tr("空操作保活 (RFC 1939 §5)", "No operation keepalive")
	case "QUIT":
		return core.Tr("结束会话（事务态进入 UPDATE 提交删除）(RFC 1939 §6)", "End session (commit deletes in UPDATE)")
	default:
		return core.Tr("未知或未实现命令", "Unknown or unimplemented command")
	}
}

func statusDesc(ok bool) string {
	if ok {
		return core.Tr("正向应答 (+OK)", "Positive response (+OK)")
	}
	return core.Tr("负向错误应答 (-ERR)", "Negative error response (-ERR)")
}

func respCodeDesc(code string) string {
	switch strings.ToUpper(code) {
	case "IN-USE":
		return core.Tr("邮箱正被其他会话独占锁定 (RFC 2449 §8.1.2)", "Maildrop locked by another session")
	case "LOGIN-DELAY":
		return core.Tr("登录冷却时间未满 (RFC 2449 §8.1.1)", "Minimum delay between logins not elapsed")
	case "SYS/TEMP":
		return core.Tr("临时系统故障", "Temporary system error")
	case "AUTH":
		return core.Tr("认证失败", "Authentication error")
	default:
		return core.Tr("RFC 2449 扩展响应码", "RFC 2449 extended response code")
	}
}

func capaDesc(line string) string {
	tok := strings.ToUpper(strings.SplitN(strings.TrimSpace(line), " ", 2)[0])
	switch tok {
	case "TOP":
		return core.Tr("支持 TOP msg n 命令 (RFC 2449 §6.1)", "TOP command supported")
	case "USER":
		return core.Tr("支持 USER / PASS 命令 (RFC 2449 §6.2)", "USER/PASS commands supported")
	case "UIDL":
		return core.Tr("支持 UIDL [msg] 命令 (RFC 2449 §6.8)", "UIDL command supported")
	case "RESP-CODES":
		return core.Tr("支持 [RESP-CODE] 扩展错误码 (RFC 2449 §6.4)", "Extended response codes supported")
	case "IMPLEMENTATION":
		return core.Tr("服务端实现标识 (RFC 2449 §6.9)", "Server implementation identifier")
	default:
		return core.Tr("POP3 扩展能力项", "POP3 capability")
	}
}
