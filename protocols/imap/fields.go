package imap

import (
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

// MaskCommandForLog redacts LOGIN passwords (plain atom, quoted string, or {N} literal)
// and returns the masked text line, safe RawHex derived from the masked text, and whether redacted.
func MaskCommandForLog(rawLine string) (maskedLine, maskedHex string, redacted bool) {
	clean := strings.TrimRight(rawLine, "\r\n")
	if clean == "" {
		return "", "", false
	}
	// Check standalone DONE (RFC 2177)
	if strings.EqualFold(strings.TrimSpace(clean), "DONE") {
		return clean, TextToHex(clean + "\r\n"), false
	}

	tag, rest, ok := splitOnceSpace(clean)
	if !ok {
		return clean, TextToHex(clean + "\r\n"), false
	}
	cmd, argStr, hasArg := splitOnceSpace(rest)
	if strings.EqualFold(cmd, "LOGIN") && hasArg {
		userPart, _, ok2 := consumeOneIMAPArg(argStr)
		if ok2 {
			masked := fmt.Sprintf("%s LOGIN %s %s", tag, userPart, RedactedPlaceholder)
			return masked, TextToHex(masked + "\r\n"), true
		}
	}
	return clean, TextToHex(clean + "\r\n"), false
}

func splitOnceSpace(s string) (first, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	if idx := strings.IndexAny(s, " \t"); idx >= 0 {
		return s[:idx], strings.TrimLeft(s[idx+1:], " \t"), true
	}
	return s, "", false
}

func consumeOneIMAPArg(s string) (first, rest string, hasSecond bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", false
	}
	if s[0] == '"' {
		i := 1
		for i < len(s) {
			if s[i] == '\\' && i+1 < len(s) {
				i += 2
				continue
			}
			if s[i] == '"' {
				i++
				break
			}
			i++
		}
		first = s[:i]
		rest = strings.TrimLeft(s[i:], " \t")
		return first, rest, rest != ""
	}
	if idx := strings.IndexAny(s, " \t"); idx >= 0 {
		return s[:idx], strings.TrimLeft(s[idx+1:], " \t"), true
	}
	return s, "", false
}

// DescribeAuthContinuation builds a redacted FrameLog entry for AUTHENTICATE PLAIN
// client continuation lines so Base64 credentials never appear in logs or RawHex.
func DescribeAuthContinuation(isCancel bool) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	fc = "AUTH_PLAIN"
	if isCancel {
		return core.Tr("C: *（取消 AUTHENTICATE）", "C: * (abort AUTHENTICATE)"), fc, TextToHex("*\r\n"), []core.FieldDetail{
			{Name: "IMAP.SASL", Raw: "*", Value: core.Tr("取消 SASL 认证交互 (RFC 3501 §6.2.2)", "Abort SASL exchange (RFC 3501 §6.2.2)")},
		}, false
	}
	masked := RedactedPlaceholder + "\r\n"
	return core.Tr("C: AUTHENTICATE PLAIN [已脱敏凭据]", "C: AUTHENTICATE PLAIN [REDACTED]"), fc, TextToHex(masked), []core.FieldDetail{
		{Name: "IMAP.SASL", Raw: "PLAIN", Value: "RFC 4616 SASL PLAIN"},
		{Name: "AUTH.Credentials", Raw: RedactedPlaceholder, Value: core.Tr("Base64 凭据已脱敏 (authzid\\0authcid\\0passwd)", "Redacted Base64 credentials (authzid\\0authcid\\0passwd)")},
	}, false
}

// DescribeDone produces FrameLog metadata for RFC 2177 DONE continuation termination.
func DescribeDone() (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	return core.Tr("C: DONE（结束 IDLE 监听）", "C: DONE (end IDLE)"), "DONE", TextToHex("DONE\r\n"), []core.FieldDetail{
		{Name: "IMAP.Continuation", Raw: "DONE", Value: core.Tr("结束 RFC 2177 IDLE 实时推送", "Terminate RFC 2177 IDLE")},
	}, false
}

// DescribeCommand decodes any IMAP client command into structured FrameLog metadata
// with guaranteed non-empty Fields and password redaction for LOGIN.
func DescribeCommand(tag, cmd, rawLine string, args []Token) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	maskedLine, maskedHex, _ := MaskCommandForLog(rawLine)
	rawHex = maskedHex
	upper := strings.ToUpper(cmd)
	if upper == "" {
		return core.Tr("C: 空命令行", "C: empty command line"), "EMPTY", rawHex, []core.FieldDetail{
			{Name: "IMAP.Command", Raw: "", Value: core.Tr("空命令行", "Empty command line")},
		}, true
	}
	fc = upper
	fields = append(fields, core.FieldDetail{
		Name:  "IMAP.Tag",
		Raw:   tag,
		Value: core.Tr("命令请求标签 (Tag)", "Command tag"),
	})
	fields = append(fields, core.FieldDetail{
		Name:  "IMAP.Command",
		Raw:   upper,
		Value: imapCommandDesc(upper),
	})

	switch upper {
	case "LOGIN":
		user := ""
		if len(args) >= 1 {
			user, _, _ = consumeOneIMAPArg(args[0].Str)
		}
		fields = append(fields, core.FieldDetail{Name: "AUTH.Username", Raw: user, Value: core.Tr("登录账号", "Login username")})
		fields = append(fields, core.FieldDetail{Name: "AUTH.Password", Raw: RedactedPlaceholder, Value: core.Tr("密码已强制脱敏", "Password redacted")})
		summary = fmt.Sprintf("C: %s LOGIN %s %s", tag, user, RedactedPlaceholder)

	case "AUTHENTICATE":
		mech := ""
		if len(args) >= 1 {
			mech = strings.ToUpper(args[0].Str)
		}
		fields = append(fields, core.FieldDetail{Name: "AUTH.Mechanism", Raw: mech, Value: core.Tr("SASL 认证机制", "SASL mechanism")})
		summary = fmt.Sprintf("C: %s AUTHENTICATE %s", tag, mech)

	case "STARTTLS":
		fields = append(fields, core.FieldDetail{Name: "IMAP.TLS", Raw: "STARTTLS", Value: core.Tr("本模拟器禁用 TLS，返回 NO", "TLS disabled in simulator; replies NO")})
		summary = fmt.Sprintf(core.Tr("C: %s STARTTLS（明文模式将拒绝）", "C: %s STARTTLS (rejected in plain-TCP mode)"), tag)

	case "SELECT", "EXAMINE", "CREATE", "DELETE", "SUBSCRIBE", "UNSUBSCRIBE":
		mb := firstArgStr(args)
		fields = append(fields, core.FieldDetail{Name: "IMAP.Mailbox", Raw: mb, Value: core.Tr("目标文件夹", "Target mailbox")})
		summary = fmt.Sprintf("C: %s %s %s", tag, upper, mb)

	case "RENAME":
		oldMB, newMB := argStrAt(args, 0), argStrAt(args, 1)
		fields = append(fields, core.FieldDetail{Name: "IMAP.OldMailbox", Raw: oldMB, Value: core.Tr("原文件夹名", "Source mailbox")})
		fields = append(fields, core.FieldDetail{Name: "IMAP.NewMailbox", Raw: newMB, Value: core.Tr("新文件夹名", "Target mailbox")})
		summary = fmt.Sprintf("C: %s RENAME %s %s", tag, oldMB, newMB)

	case "LIST", "LSUB":
		ref, pat := argStrAt(args, 0), argStrAt(args, 1)
		fields = append(fields, core.FieldDetail{Name: "IMAP.Reference", Raw: ref, Value: core.Tr("参考路径", "Reference name")})
		fields = append(fields, core.FieldDetail{Name: "IMAP.Pattern", Raw: pat, Value: core.Tr("通配符 (* / %)", "Mailbox wildcard pattern (* / %)")})
		summary = fmt.Sprintf("C: %s %s %q %q", tag, upper, ref, pat)

	case "STATUS":
		mb := firstArgStr(args)
		items := ""
		if len(args) >= 2 {
			items = FormatDisplayToken(args[1])
		}
		fields = append(fields, core.FieldDetail{Name: "IMAP.Mailbox", Raw: mb, Value: core.Tr("查询文件夹", "Mailbox")})
		fields = append(fields, core.FieldDetail{Name: "IMAP.StatusItems", Raw: items, Value: core.Tr("状态属性列表", "Status data items")})
		summary = fmt.Sprintf("C: %s STATUS %s %s", tag, mb, items)

	case "APPEND":
		mb := firstArgStr(args)
		litLen := 0
		for _, a := range args {
			if a.Kind == TokenLiteral {
				litLen = len(a.Str)
			}
		}
		fields = append(fields, core.FieldDetail{Name: "IMAP.Mailbox", Raw: mb, Value: core.Tr("追加目标文件夹", "Destination mailbox")})
		fields = append(fields, core.FieldDetail{Name: "IMAP.LiteralSize", Raw: strconv.Itoa(litLen), Value: fmt.Sprintf(core.Tr("邮件字面量 %d 字节", "Message literal %d bytes"), litLen)})
		summary = fmt.Sprintf("C: %s APPEND %s {%d}", tag, mb, litLen)

	case "FETCH":
		seq, items := argStrAt(args, 0), formatRemainingArgs(args, 1)
		fields = append(fields, core.FieldDetail{Name: "IMAP.SequenceSet", Raw: seq, Value: core.Tr("邮件序号集", "Sequence set")})
		fields = append(fields, core.FieldDetail{Name: "IMAP.FetchItems", Raw: items, Value: core.Tr("拉取数据项/宏", "Fetch data items / macro")})
		summary = fmt.Sprintf("C: %s FETCH %s %s", tag, seq, items)

	case "SEARCH":
		crit := formatRemainingArgs(args, 0)
		fields = append(fields, core.FieldDetail{Name: "IMAP.SearchCriteria", Raw: crit, Value: core.Tr("检索条件", "Search criteria")})
		summary = fmt.Sprintf("C: %s SEARCH %s", tag, crit)

	case "STORE":
		seq, item, val := argStrAt(args, 0), argStrAt(args, 1), formatRemainingArgs(args, 2)
		fields = append(fields, core.FieldDetail{Name: "IMAP.SequenceSet", Raw: seq, Value: core.Tr("邮件序号集", "Sequence set")})
		fields = append(fields, core.FieldDetail{Name: "IMAP.StoreItem", Raw: item, Value: core.Tr("标志修改模式", "Store flag operation")})
		fields = append(fields, core.FieldDetail{Name: "IMAP.Flags", Raw: val, Value: core.Tr("目标标志位", "Target flags")})
		summary = fmt.Sprintf("C: %s STORE %s %s %s", tag, seq, item, val)

	case "COPY", "MOVE":
		seq, dst := argStrAt(args, 0), argStrAt(args, 1)
		fields = append(fields, core.FieldDetail{Name: "IMAP.SequenceSet", Raw: seq, Value: core.Tr("邮件序号集", "Sequence set")})
		fields = append(fields, core.FieldDetail{Name: "IMAP.Mailbox", Raw: dst, Value: core.Tr("目标文件夹", "Destination mailbox")})
		summary = fmt.Sprintf("C: %s %s %s %s", tag, upper, seq, dst)

	case "UID":
		sub := strings.ToUpper(argStrAt(args, 0))
		rest := formatRemainingArgs(args, 1)
		fields = append(fields, core.FieldDetail{Name: "IMAP.SubCommand", Raw: sub, Value: core.Tr("UID 模式子命令 (RFC 3501 §6.4.8)", "UID-based subcommand (RFC 3501 §6.4.8)")})
		if rest != "" {
			fields = append(fields, core.FieldDetail{Name: "IMAP.Arguments", Raw: rest, Value: core.Tr("子命令参数", "Subcommand arguments")})
		}
		summary = fmt.Sprintf("C: %s UID %s %s", tag, sub, rest)

	case "IDLE":
		fields = append(fields, core.FieldDetail{Name: "IMAP.Extension", Raw: "RFC 2177", Value: core.Tr("开启实时推送监听，等待 DONE 结束", "Enter real-time push mode until DONE")})
		summary = fmt.Sprintf("C: %s IDLE", tag)

	default:
		if len(args) > 0 {
			rest := formatRemainingArgs(args, 0)
			fields = append(fields, core.FieldDetail{Name: "IMAP.Arguments", Raw: rest, Value: core.Tr("命令参数", "Command arguments")})
			summary = fmt.Sprintf("C: %s %s %s", tag, upper, rest)
		} else {
			summary = fmt.Sprintf("C: %s %s", tag, upper)
		}
	}

	if summary == "" {
		summary = "C: " + maskedLine
	}
	return summary, fc, rawHex, fields, false
}

// DescribeResponse decodes tagged, untagged (*), and continuation (+) IMAP server
// responses into structured FrameLog metadata with guaranteed non-empty Fields.
func DescribeResponse(rawLine string) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	clean := strings.TrimRight(rawLine, "\r\n")
	rawHex = TextToHex(clean + "\r\n")
	var r ServerResponse
	r.RawLine = clean
	classifyServerResponse(&r)

	switch {
	case r.Tag == "+":
		fc = "CONT"
		fields = []core.FieldDetail{
			{Name: "IMAP.Prefix", Raw: "+", Value: core.Tr("命令续传请求 (RFC 3501 §7.5)", "Command continuation request")},
			{Name: "IMAP.Text", Raw: r.Text, Value: core.Tr("续传提示", "Continuation message")},
		}
		summary = "S: + " + r.Text
		return summary, fc, rawHex, fields, false

	case r.Tag == "*":
		fc = r.Status
		if fc == "" {
			fc = "UNTAGGED"
		}
		fields = append(fields, core.FieldDetail{
			Name:  "IMAP.Prefix",
			Raw:   "*",
			Value: core.Tr("无标签服务端数据/异步推送", "Untagged server data / unsolicited update"),
		})
		switch r.Status {
		case "CAPABILITY":
			fields = append(fields, core.FieldDetail{Name: "IMAP.Capabilities", Raw: r.Text, Value: core.Tr("服务端能力通告（无 STARTTLS）", "Server capabilities (No STARTTLS)")})
			summary = "S: * CAPABILITY " + r.Text
		case "EXISTS":
			fields = append(fields, core.FieldDetail{Name: "IMAP.Exists", Raw: strconv.FormatUint(uint64(r.Num), 10), Value: core.Tr("邮箱当前邮件总数", "Total messages in mailbox")})
			summary = fmt.Sprintf("S: * %d EXISTS", r.Num)
		case "RECENT":
			fields = append(fields, core.FieldDetail{Name: "IMAP.Recent", Raw: strconv.FormatUint(uint64(r.Num), 10), Value: core.Tr("近期新邮件数 (\\Recent)", "Recent message count")})
			summary = fmt.Sprintf("S: * %d RECENT", r.Num)
		case "EXPUNGE":
			fields = append(fields, core.FieldDetail{Name: "IMAP.ExpungedSeq", Raw: strconv.FormatUint(uint64(r.Num), 10), Value: core.Tr("已被永久移除的邮件序号", "Expunged message sequence number")})
			summary = fmt.Sprintf("S: * %d EXPUNGE", r.Num)
		case "FETCH":
			fields = append(fields, core.FieldDetail{Name: "IMAP.Seq", Raw: strconv.FormatUint(uint64(r.Num), 10), Value: core.Tr("邮件序号", "Message sequence number")})
			fields = append(fields, core.FieldDetail{Name: "IMAP.FetchData", Raw: truncateForField(r.Text, 160), Value: core.Tr("FETCH 返回属性", "FETCH message attributes")})
			summary = fmt.Sprintf("S: * %d FETCH %s", r.Num, truncateForField(r.Text, 110))
		case "LIST", "LSUB":
			fields = append(fields, core.FieldDetail{Name: "IMAP." + r.Status, Raw: r.Text, Value: core.Tr("文件夹属性、分隔符与名称", "Mailbox attributes, delimiter, and name")})
			summary = fmt.Sprintf("S: * %s %s", r.Status, r.Text)
		case "STATUS":
			fields = append(fields, core.FieldDetail{Name: "IMAP.Status", Raw: r.Text, Value: core.Tr("邮箱状态统计", "Mailbox status counts")})
			summary = "S: * STATUS " + r.Text
		case "SEARCH":
			fields = append(fields, core.FieldDetail{Name: "IMAP.SearchResult", Raw: r.Text, Value: core.Tr("匹配的序号或 UID 列表", "Matching sequence numbers or UIDs")})
			summary = "S: * SEARCH " + truncateForField(r.Text, 110)
		case "FLAGS":
			fields = append(fields, core.FieldDetail{Name: "IMAP.Flags", Raw: r.Text, Value: core.Tr("邮箱支持的系统标志", "Mailbox defined flags")})
			summary = "S: * FLAGS " + r.Text
		case "OK", "PREAUTH", "NO", "BAD", "BYE":
			isErr = r.Status == "NO" || r.Status == "BAD"
			if r.Code != "" {
				fields = append(fields, core.FieldDetail{Name: "IMAP.RespCode", Raw: r.Code, Value: core.Tr("响应代码", "Response code")})
			}
			fields = append(fields, core.FieldDetail{Name: "IMAP.Status", Raw: r.Status, Value: statusDesc(r.Status)})
			if r.Text != "" {
				fields = append(fields, core.FieldDetail{Name: "IMAP.Text", Raw: r.Text, Value: core.Tr("说明文本", "Human-readable text")})
			}
			summary = "S: " + truncateForField(clean, 140)
		default:
			fields = append(fields, core.FieldDetail{Name: "IMAP.Data", Raw: truncateForField(clean, 160), Value: core.Tr("无标签响应内容", "Untagged response data")})
			summary = "S: " + truncateForField(clean, 140)
		}
		return summary, fc, rawHex, fields, isErr

	default:
		fc = r.Status
		if fc == "" {
			fc = "RESP"
		}
		isErr = r.Status == "NO" || r.Status == "BAD"
		fields = append(fields, core.FieldDetail{Name: "IMAP.Tag", Raw: r.Tag, Value: core.Tr("对应命令标签", "Matching command tag")})
		fields = append(fields, core.FieldDetail{Name: "IMAP.Status", Raw: r.Status, Value: statusDesc(r.Status)})
		if r.Code != "" {
			fields = append(fields, core.FieldDetail{Name: "IMAP.RespCode", Raw: r.Code, Value: core.Tr("响应代码", "Response code")})
		}
		if r.Text != "" {
			fields = append(fields, core.FieldDetail{Name: "IMAP.Text", Raw: r.Text, Value: core.Tr("完成说明", "Completion text")})
		}
		summary = "S: " + truncateForField(clean, 140)
		return summary, fc, rawHex, fields, isErr
	}
}

func firstArgStr(args []Token) string {
	if len(args) == 0 {
		return ""
	}
	return args[0].Str
}

func argStrAt(args []Token, idx int) string {
	if idx < 0 || idx >= len(args) {
		return ""
	}
	return args[idx].Str
}

func formatRemainingArgs(args []Token, start int) string {
	if start >= len(args) {
		return ""
	}
	parts := make([]string, 0, len(args)-start)
	for i := start; i < len(args); i++ {
		parts = append(parts, FormatDisplayToken(args[i]))
	}
	return strings.Join(parts, " ")
}

func truncateForField(s string, maxRunes int) string {
	rs := []rune(s)
	if len(rs) <= maxRunes {
		return s
	}
	return string(rs[:maxRunes]) + "..."
}

func statusDesc(st string) string {
	switch st {
	case "OK":
		return core.Tr("成功 / 就绪 (OK)", "Success / Ready (OK)")
	case "NO":
		return core.Tr("操作失败 / 拒绝 (NO)", "Operational failure / Rejected (NO)")
	case "BAD":
		return core.Tr("协议语法或命令错误 (BAD)", "Protocol syntax or command error (BAD)")
	case "PREAUTH":
		return core.Tr("预认证就绪 (PREAUTH)", "Pre-authenticated greeting (PREAUTH)")
	case "BYE":
		return core.Tr("服务端关闭连接通知 (BYE)", "Server closing connection (BYE)")
	default:
		return core.Tr("IMAP 响应状态", "IMAP response status")
	}
}

func imapCommandDesc(cmd string) string {
	switch cmd {
	case "CAPABILITY":
		return core.Tr("查询服务端扩展能力 (RFC 3501 §6.1.1)", "List server capabilities")
	case "NOOP":
		return core.Tr("空操作并同步邮箱状态 (RFC 3501 §6.1.2)", "No operation & poll updates")
	case "LOGOUT":
		return core.Tr("安全退出会话 (RFC 3501 §6.1.3)", "Logout and close session")
	case "STARTTLS":
		return core.Tr("TLS 升级请求（本模拟器禁用）", "TLS upgrade request (disabled)")
	case "LOGIN":
		return core.Tr("明文账号密码登录 (RFC 3501 §6.2.3，日志脱敏)", "Plaintext login (log redacted)")
	case "AUTHENTICATE":
		return core.Tr("SASL 认证 (RFC 3501 §6.2.2)", "SASL authentication")
	case "SELECT":
		return core.Tr("读写选中邮箱文件夹 (RFC 3501 §6.3.1)", "Select mailbox read-write")
	case "EXAMINE":
		return core.Tr("只读打开邮箱文件夹 (RFC 3501 §6.3.2)", "Select mailbox read-only")
	case "CREATE":
		return core.Tr("创建文件夹 (RFC 3501 §6.3.3)", "Create mailbox")
	case "DELETE":
		return core.Tr("删除文件夹 (RFC 3501 §6.3.4)", "Delete mailbox")
	case "RENAME":
		return core.Tr("重命名文件夹 (RFC 3501 §6.3.5)", "Rename mailbox")
	case "SUBSCRIBE":
		return core.Tr("订阅文件夹 (RFC 3501 §6.3.6)", "Subscribe mailbox")
	case "UNSUBSCRIBE":
		return core.Tr("取消订阅文件夹 (RFC 3501 §6.3.7)", "Unsubscribe mailbox")
	case "LIST":
		return core.Tr("列出文件夹及分隔符 (RFC 3501 §6.3.8)", "List mailboxes with wildcards")
	case "LSUB":
		return core.Tr("列出已订阅文件夹 (RFC 3501 §6.3.9)", "List subscribed mailboxes")
	case "STATUS":
		return core.Tr("查询文件夹状态计数 (RFC 3501 §6.3.10)", "Query mailbox status counts")
	case "APPEND":
		return core.Tr("追加邮件到指定文件夹 (RFC 3501 §6.3.11)", "Append message literal to mailbox")
	case "CHECK":
		return core.Tr("检查点同步 (RFC 3501 §6.4.1)", "Checkpoint mailbox")
	case "CLOSE":
		return core.Tr("关闭文件夹并静默清理已删邮件 (RFC 3501 §6.4.2)", "Close mailbox (silent expunge if RW)")
	case "EXPUNGE":
		return core.Tr("永久移除 \\Deleted 邮件 (RFC 3501 §6.4.3)", "Permanently remove deleted messages")
	case "SEARCH":
		return core.Tr("检索匹配邮件序号/UID (RFC 3501 §6.4.4)", "Search messages matching criteria")
	case "FETCH":
		return core.Tr("获取邮件属性与 MIME 正文 (RFC 3501 §6.4.5)", "Fetch message attributes and sections")
	case "STORE":
		return core.Tr("修改邮件标志位 (RFC 3501 §6.4.6)", "Alter message flags")
	case "COPY":
		return core.Tr("复制邮件到目标文件夹 (RFC 3501 §6.4.7)", "Copy messages to destination mailbox")
	case "MOVE":
		return core.Tr("移动邮件到目标文件夹 (RFC 6851)", "Move messages to destination mailbox")
	case "UID":
		return core.Tr("基于稳定 UID 执行操作 (RFC 3501 §6.4.8)", "UID-based FETCH/STORE/SEARCH/COPY/MOVE")
	case "IDLE":
		return core.Tr("实时推送监听 (RFC 2177)", "Real-time push notification mode (RFC 2177)")
	default:
		return core.Tr("IMAP 扩展或自定义命令", "IMAP extension or custom command")
	}
}
