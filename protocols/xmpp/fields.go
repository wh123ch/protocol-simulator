package xmpp

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strings"

	"protosim/core"
)

var (
	authPlainBlockRe = regexp.MustCompile(`(?is)(<(?:[a-z0-9_-]+:)?auth\b[^>]*mechanism\s*=\s*['"]plain['"][^>]*>)(.*?)(</(?:[a-z0-9_-]+:)?auth\s*>)`)
	xmlDeclRe        = regexp.MustCompile(`(?is)^\s*<\?xml\s+([^?]*)\?>`)
	streamOpenRe     = regexp.MustCompile(`(?is)<(?:stream:)?stream\b([^>]*)>`)
	streamCloseRe    = regexp.MustCompile(`(?is)^\s*</(?:[a-z0-9_-]+:)?stream\s*>\s*$`)
	attrRe           = regexp.MustCompile(`([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:'([^']*)'|"([^"]*)")`)
)

func fmtHexBytes(b []byte) string {
	if len(b) > 256 {
		return strings.ToUpper(hex.EncodeToString(b[:256])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func extractAttrsFromText(raw string) map[string]string {
	out := make(map[string]string)
	for _, m := range attrRe.FindAllStringSubmatch(raw, -1) {
		val := m[2]
		if val == "" {
			val = m[3]
		}
		out[m[1]] = val
	}
	return out
}

// MaskXMPPForLog redacts sensitive SASL PLAIN base64 passwords before logging.
// Returns the masked XML text, masked hex string, and whether redaction occurred.
func MaskXMPPForLog(raw []byte) (maskedXML string, maskedHex string, redacted bool) {
	s := string(raw)
	if m := authPlainBlockRe.FindStringSubmatchIndex(s); m != nil {
		body := strings.TrimSpace(s[m[4]:m[5]])
		if body != "" && body != "=" {
			masked := authPlainBlockRe.ReplaceAllString(s, "${1}***REDACTED***${3}")
			return masked, fmtHexBytes([]byte(masked)), true
		}
	}
	return s, fmtHexBytes(raw), false
}

func parseSingleFragment(raw []byte) (*XMLElement, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.ProcInst, xml.CharData:
			if cd, ok := t.(xml.CharData); ok && len(bytes.TrimSpace(cd)) > 0 {
				return nil, fmt.Errorf("unexpected text: %q", string(cd))
			}
			continue
		case xml.Comment:
			return nil, fmt.Errorf("restricted-xml: comment")
		case xml.Directive:
			return nil, fmt.Errorf("restricted-xml: directive")
		case xml.StartElement:
			return readDOM(dec, t)
		case xml.EndElement:
			return nil, fmt.Errorf("unexpected end tag </%s>", t.Name.Local)
		}
	}
}

func readDOM(dec *xml.Decoder, start xml.StartElement) (*XMLElement, error) {
	node := &XMLElement{
		Space: start.Name.Space,
		Local: start.Name.Local,
		Attrs: convertAttrs(start.Attr),
	}
	var tb strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return node, fmt.Errorf("unexpected EOF before </%s>", start.Name.Local)
			}
			return node, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			c, err := readDOM(dec, t)
			if err != nil {
				return node, err
			}
			node.Children = append(node.Children, c)
		case xml.CharData:
			tb.Write(t)
		case xml.EndElement:
			node.Text = tb.String()
			return node, nil
		}
	}
}

func previewText(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > maxLen {
		return string(r[:maxLen]) + "..."
	}
	return s
}

// DescribeXMPPFrame parses any XMPP wire unit (XML declaration, stream open/close,
// stream features/errors, STARTTLS, SASL with PLAIN password masking, IQ/Message/Presence,
// or malformed XML) into non-empty FieldDetail entries for ProtoSim logs.
func DescribeXMPPFrame(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return core.Tr("XMPP 空白保活", "XMPP whitespace keepalive"), "KEEPALIVE", []core.FieldDetail{
			{Name: "XMPP.Type", Raw: fmtHexBytes(raw), Value: core.Tr("空白字符保活 (RFC 6120 §4.6)", "Whitespace keepalive (RFC 6120 §4.6)")},
		}, false
	}

	maskedStr, _, redacted := MaskXMPPForLog(trimmed)
	text := string(trimmed)

	// 1. Closing stream tag: </stream:stream>
	if streamCloseRe.MatchString(text) {
		return core.Tr("关闭 XML 流 </stream:stream>", "Close XML stream </stream:stream>"), "STREAM_CLOSE", []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "</stream:stream>", Value: core.Tr("XML 流关闭标签 (RFC 6120 §4.4)", "XML stream closing tag (RFC 6120 §4.4)")},
		}, false
	}

	// 2. XML declaration (optionally followed by <stream:stream ...>).
	if dm := xmlDeclRe.FindStringSubmatch(text); dm != nil {
		rest := strings.TrimSpace(text[len(dm[0]):])
		if rest == "" {
			fields = append(fields, core.FieldDetail{
				Name: "XML.Declaration", Raw: dm[0], Value: strings.TrimSpace(dm[1]),
			})
			return core.Tr("XML 声明 ", "XML declaration ") + strings.TrimSpace(dm[1]), "XML_DECL", fields, false
		}
		// Combined XML declaration + <stream:stream>
		fields = append(fields, core.FieldDetail{
			Name: "XML.Declaration", Raw: strings.TrimSpace(dm[1]), Value: core.Tr("XML 声明", "XML declaration"),
		})
		text = rest
	}

	// 3. Opening <stream:stream ...> (not closed in this packet).
	if sm := streamOpenRe.FindStringSubmatch(text); sm != nil && !strings.HasSuffix(strings.TrimSpace(text), "</stream:stream>") {
		attrs := extractAttrsFromText(sm[1])
		fields = append(fields, core.FieldDetail{
			Name: "XMPP.Element", Raw: "stream:stream", Value: core.Tr("打开 XML 流 (RFC 6120 §4.2)", "Open XML stream (RFC 6120 §4.2)"),
		})
		for _, k := range []string{"from", "to", "id", "version", "xml:lang", "xmlns", "xmlns:stream"} {
			if v, ok := attrs[k]; ok {
				fields = append(fields, core.FieldDetail{Name: "Stream." + k, Raw: v, Value: v})
			}
		}
		sum := fmt.Sprintf(core.Tr("打开 XML 流 to=%s", "Open XML stream to=%s"), attrs["to"])
		if id := attrs["id"]; id != "" {
			sum += " id=" + id
		}
		if fr := attrs["from"]; fr != "" && attrs["id"] == "" {
			sum += " from=" + fr
		}
		return sum, "STREAM_OPEN", fields, false
	}

	// 4. Parse as single XML element (using masked text when PLAIN secret existed).
	parseInput := trimmed
	if redacted {
		parseInput = []byte(maskedStr)
	}
	elem, err := parseSingleFragment(parseInput)
	if err != nil {
		// Special case: <stream:error>...</stream:error></stream:stream>
		if idx := strings.Index(strings.ToLower(string(parseInput)), "</stream:error>"); idx >= 0 {
			inner := string(parseInput)[:idx+len("</stream:error>")]
			// Inject xmlns:stream if missing in standalone snippet.
			if !strings.Contains(inner, "xmlns:stream") && strings.Contains(strings.ToLower(inner), "<stream:error") {
				inner = strings.Replace(inner, "<stream:error", "<stream:error xmlns:stream='"+NSStreams+"'", 1)
			}
			if e2, err2 := parseSingleFragment([]byte(inner)); err2 == nil {
				sum, fc2, f2, errFlag := describeElement(e2, redacted, raw)
				f2 = append(f2, core.FieldDetail{Name: "XMPP.Trailing", Raw: "</stream:stream>", Value: core.Tr("伴随流关闭", "With stream close")})
				return sum + core.Tr(" (关闭流)", " (stream closed)"), fc2, f2, errFlag
			}
		}
		// Standalone <stream:features> or <stream:error> without xmlns:stream prefix declaration.
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(string(parseInput))), "<stream:") &&
			!strings.Contains(string(parseInput), "xmlns:stream") {
			patched := strings.Replace(string(parseInput), "<stream:", "<stream:", 1)
			if sp := strings.IndexAny(patched, " >/"); sp > 0 {
				patched = patched[:sp] + " xmlns:stream='" + NSStreams + "'" + patched[sp:]
				if e2, err2 := parseSingleFragment([]byte(patched)); err2 == nil {
					return describeElement(e2, redacted, raw)
				}
			}
		}
		rawShow := previewText(maskedStr, 120)
		if redacted {
			rawShow = "***REDACTED***"
		}
		return core.Tr("XMPP XML 异常: ", "XMPP XML error: ") + err.Error(), "ERR", []core.FieldDetail{
			{Name: "XMPP.Raw", Raw: rawShow, Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "XMPP.Error", Raw: "SYNTAX", Value: err.Error()},
		}, true
	}

	return describeElement(elem, redacted, raw)
}

func describeElement(elem *XMLElement, redacted bool, raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	local := strings.ToLower(elem.Local)
	switch local {
	case "features":
		fc = "FEATURES"
		fields = append(fields, core.FieldDetail{Name: "XMPP.Element", Raw: "stream:features", Value: core.Tr("流特性通告 (RFC 6120 §4.3.2)", "Stream features advertisement (RFC 6120 §4.3.2)")})
		var names []string
		for _, c := range elem.Children {
			switch c.Local {
			case "starttls":
				req := c.Child("required") != nil
				val := core.Tr("支持 STARTTLS", "STARTTLS supported")
				if req {
					val += core.Tr(" (必选)", " (required)")
				}
				fields = append(fields, core.FieldDetail{Name: "Feature.starttls", Raw: c.Space, Value: val})
				names = append(names, "starttls")
			case "mechanisms":
				var mechs []string
				for _, m := range c.Children {
					if m.Local == "mechanism" && strings.TrimSpace(m.Text) != "" {
						mechs = append(mechs, strings.TrimSpace(m.Text))
					}
				}
				fields = append(fields, core.FieldDetail{Name: "Feature.mechanisms", Raw: strings.Join(mechs, ", "), Value: core.Tr("SASL 认证机制", "SASL mechanisms")})
				names = append(names, "sasl("+strings.Join(mechs, "/")+")")
			case "bind":
				fields = append(fields, core.FieldDetail{Name: "Feature.bind", Raw: c.Space, Value: core.Tr("资源绑定 (RFC 6120 §7)", "Resource binding (RFC 6120 §7)")})
				names = append(names, "bind")
			case "session":
				fields = append(fields, core.FieldDetail{Name: "Feature.session", Raw: c.Space, Value: core.Tr("旧版会话兼容", "Legacy session compatibility")})
				names = append(names, "session")
			default:
				fields = append(fields, core.FieldDetail{Name: "Feature." + c.Local, Raw: c.Space, Value: core.Tr("扩展特性", "Extension feature")})
				names = append(names, c.Local)
			}
		}
		if len(names) == 0 {
			return core.Tr("stream:features (空，协商完成)", "stream:features (empty, negotiation complete)"), fc, fields, false
		}
		return "stream:features: " + strings.Join(names, ", "), fc, fields, false

	case "error":
		if elem.Space == NSStreams || elem.Space == "stream" {
			fc = "STREAM_ERR"
			isErr = true
			cond := "undefined-condition"
			txt := ""
			for _, c := range elem.Children {
				if c.Local == "text" {
					txt = strings.TrimSpace(c.Text)
				} else {
					cond = c.Local
				}
			}
			fields = append(fields,
				core.FieldDetail{Name: "XMPP.Element", Raw: "stream:error", Value: core.Tr("不可恢复流错误 (RFC 6120 §4.9)", "Unrecoverable stream error (RFC 6120 §4.9)")},
				core.FieldDetail{Name: "StreamError.Condition", Raw: cond, Value: describeStreamError(cond)},
			)
			if txt != "" {
				fields = append(fields, core.FieldDetail{Name: "StreamError.Text", Raw: txt, Value: txt})
			}
			return fmt.Sprintf(core.Tr("流错误 <%s/> (%s)", "Stream error <%s/> (%s)"), cond, describeStreamError(cond)), fc, fields, true
		}

	case "starttls":
		fields = []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "starttls", Value: core.Tr("发起 STARTTLS 升级 (RFC 6120 §5.4.2)", "Initiate STARTTLS upgrade (RFC 6120 §5.4.2)")},
			{Name: "TLS.Namespace", Raw: elem.Space, Value: "xmpp-tls"},
		}
		return core.Tr("STARTTLS 升级请求", "STARTTLS upgrade request"), "STARTTLS", fields, false

	case "proceed":
		fields = []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "proceed", Value: core.Tr("允许立即开始 TLS 握手", "Proceed with TLS handshake immediately")},
			{Name: "TLS.Namespace", Raw: elem.Space, Value: "xmpp-tls"},
		}
		return core.Tr("STARTTLS Proceed (进入 TLS)", "STARTTLS Proceed (entering TLS)"), "PROCEED", fields, false

	case "auth":
		mech := strings.ToUpper(elem.Attr("mechanism"))
		fields = []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "auth", Value: core.Tr("SASL 认证发起 (RFC 6120 §6.4.2)", "SASL auth initiation (RFC 6120 §6.4.2)")},
			{Name: "SASL.Namespace", Raw: elem.Space, Value: "xmpp-sasl"},
			{Name: "SASL.Mechanism", Raw: mech, Value: mech},
		}
		if mech == SASLPlain {
			// Extract username safely from original unmasked raw, NEVER emit password!
			if orig, oerr := parseSingleFragment(raw); oerr == nil {
				b64 := strings.TrimSpace(orig.Text)
				if b64 != "" && b64 != "=" {
					if az, ac, _, derr := decodeSASLPlain(b64); derr == nil {
						if az != "" {
							fields = append(fields, core.FieldDetail{Name: "SASL.Authzid", Raw: az, Value: core.Tr("授权身份", "Authorization identity")})
						}
						fields = append(fields, core.FieldDetail{Name: "SASL.Username", Raw: ac, Value: core.Tr("认证用户名", "Auth username")})
					}
				}
			}
			fields = append(fields, core.FieldDetail{Name: "SASL.Password", Raw: "***", Value: core.Tr("****** (明文密码已脱敏)", "****** (plaintext password redacted)")})
			return core.Tr("SASL AUTH mechanism=PLAIN (密码已脱敏)", "SASL AUTH mechanism=PLAIN (password redacted)"), "SASL_AUTH", fields, false
		}
		if redacted {
			fields = append(fields, core.FieldDetail{Name: "SASL.Payload", Raw: "***", Value: core.Tr("敏感载荷已脱敏", "Sensitive payload redacted")})
		} else if body := strings.TrimSpace(elem.Text); body != "" {
			if decoded, derr := base64.StdEncoding.DecodeString(body); derr == nil {
				fields = append(fields, core.FieldDetail{Name: "SASL.Decoded", Raw: previewText(string(decoded), 96), Value: core.Tr("SCRAM/SASL 初始响应", "SCRAM/SASL initial response")})
			} else {
				fields = append(fields, core.FieldDetail{Name: "SASL.Payload", Raw: previewText(body, 64), Value: core.Tr("Base64 载荷", "Base64 payload")})
			}
		}
		return fmt.Sprintf("SASL AUTH mechanism=%s", mech), "SASL_AUTH", fields, false

	case "challenge":
		fields = []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "challenge", Value: core.Tr("SASL 质询 (RFC 6120 §6.4.3)", "SASL challenge (RFC 6120 §6.4.3)")},
		}
		if body := strings.TrimSpace(elem.Text); body != "" {
			if dec, derr := base64.StdEncoding.DecodeString(body); derr == nil {
				attrs := parseSCRAMAttrs(string(dec))
				for _, k := range []string{"r", "s", "i"} {
					if v := attrs[k]; v != "" {
						fields = append(fields, core.FieldDetail{Name: "SCRAM." + k, Raw: previewText(v, 48), Value: scramAttrLabel(k)})
					}
				}
			}
		}
		return "SASL CHALLENGE", "SASL_CHAL", fields, false

	case "response":
		fields = []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "response", Value: core.Tr("SASL 响应 (RFC 6120 §6.4.3)", "SASL response (RFC 6120 §6.4.3)")},
		}
		if body := strings.TrimSpace(elem.Text); body != "" {
			if dec, derr := base64.StdEncoding.DecodeString(body); derr == nil {
				attrs := parseSCRAMAttrs(string(dec))
				for _, k := range []string{"c", "r", "p"} {
					if v := attrs[k]; v != "" {
						fields = append(fields, core.FieldDetail{Name: "SCRAM." + k, Raw: previewText(v, 48), Value: scramAttrLabel(k)})
					}
				}
			}
		}
		return "SASL RESPONSE", "SASL_RESP", fields, false

	case "success":
		fields = []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "success", Value: core.Tr("SASL 认证成功 (需重启流)", "SASL auth success (stream restart required)")},
		}
		if body := strings.TrimSpace(elem.Text); body != "" {
			if dec, derr := base64.StdEncoding.DecodeString(body); derr == nil {
				fields = append(fields, core.FieldDetail{Name: "SCRAM.Verify", Raw: previewText(string(dec), 64), Value: core.Tr("服务端签名验证", "Server signature verification")})
			}
		}
		return core.Tr("SASL SUCCESS (准备重启流)", "SASL SUCCESS (restarting stream)"), "SASL_OK", fields, false

	case "abort":
		return "SASL ABORT", "SASL_ABORT", []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "abort", Value: core.Tr("客户端中止 SASL 认证", "Client aborted SASL auth")},
		}, true

	case "failure":
		isErr = true
		if elem.Space == NSTLS {
			return core.Tr("STARTTLS 协商失败", "STARTTLS negotiation failed"), "TLS_FAIL", []core.FieldDetail{
				{Name: "XMPP.Element", Raw: "failure", Value: core.Tr("STARTTLS 失败 (RFC 6120 §5.4.2.2)", "STARTTLS failure (RFC 6120 §5.4.2.2)")},
				{Name: "TLS.Namespace", Raw: NSTLS, Value: "xmpp-tls"},
			}, true
		}
		cond := "not-authorized"
		txt := ""
		for _, c := range elem.Children {
			if c.Local == "text" {
				txt = strings.TrimSpace(c.Text)
			} else {
				cond = c.Local
			}
		}
		fields = []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "failure", Value: core.Tr("SASL 认证失败 (RFC 6120 §6.5)", "SASL failure (RFC 6120 §6.5)")},
			{Name: "SASL.Error", Raw: cond, Value: describeSASLError(cond)},
		}
		if txt != "" {
			fields = append(fields, core.FieldDetail{Name: "SASL.Text", Raw: txt, Value: txt})
		}
		return fmt.Sprintf("SASL FAILURE <%s/> (%s)", cond, describeSASLError(cond)), "SASL_FAIL", fields, true

	case "iq":
		typ := elem.Attr("type")
		id := elem.Attr("id")
		fields = append(fields, core.FieldDetail{Name: "XMPP.Stanza", Raw: "iq", Value: core.Tr("IQ 请求-应答节 (RFC 6120 §8.2.3)", "IQ request-response stanza (RFC 6120 §8.2.3)")})
		addCommonStanzaFields(&fields, elem)
		fc = "IQ"
		childDesc := ""
		if typ == "error" {
			fc = "IQ_ERR"
			isErr = true
			childDesc = addStanzaErrorFields(&fields, elem)
		} else if ch := elem.FirstChild(); ch != nil {
			childDesc = ch.Local
			if ch.Space != "" {
				childDesc += " [" + ch.Space + "]"
			}
			fields = append(fields, core.FieldDetail{Name: "IQ.Payload", Raw: ch.Local, Value: ch.Space})
			switch ch.Space {
			case NSBind:
				if r := ch.ChildText("resource"); r != "" {
					fields = append(fields, core.FieldDetail{Name: "Bind.Resource", Raw: r, Value: core.Tr("请求绑定资源", "Requested bind resource")})
				}
				if j := ch.ChildText("jid"); j != "" {
					fields = append(fields, core.FieldDetail{Name: "Bind.JID", Raw: j, Value: core.Tr("服务端分配完整 JID", "Server-assigned full JID")})
				}
			case NSRoster:
				if ver := ch.Attr("ver"); ver != "" {
					fields = append(fields, core.FieldDetail{Name: "Roster.Ver", Raw: ver, Value: core.Tr("名册版本", "Roster version")})
				}
				cnt := 0
				for _, it := range ch.Children {
					if it.Local == "item" {
						cnt++
						if cnt <= 6 {
							fields = append(fields, core.FieldDetail{
								Name:  "Roster.Item",
								Raw:   it.Attr("jid"),
								Value: fmt.Sprintf("name=%s sub=%s", it.Attr("name"), it.Attr("subscription")),
							})
						}
					}
				}
				childDesc = fmt.Sprintf(core.Tr("roster (%d项)", "roster (%d items)"), cnt)
			case NSPing:
				childDesc = "ping"
			case NSDiscoInfo:
				childDesc = "disco#info"
			case NSDiscoItems:
				childDesc = "disco#items"
			case NSSession:
				childDesc = "session"
			}
		}
		sum := fmt.Sprintf("IQ type=%s id=%s", typ, id)
		if childDesc != "" {
			sum += " " + childDesc
		}
		return sum, fc, fields, isErr

	case "message":
		typ := elem.Attr("type")
		if typ == "" {
			typ = "normal"
		}
		fc = "MESSAGE"
		fields = append(fields, core.FieldDetail{Name: "XMPP.Stanza", Raw: "message", Value: core.Tr("即时消息节 (RFC 6121 §5)", "Instant message stanza (RFC 6121 §5)")})
		addCommonStanzaFields(&fields, elem)
		if typ == "error" {
			fc = "MSG_ERR"
			isErr = true
			desc := addStanzaErrorFields(&fields, elem)
			return "MESSAGE ERROR " + desc, fc, fields, true
		}
		if subj := elem.ChildText("subject"); subj != "" {
			fields = append(fields, core.FieldDetail{Name: "Message.Subject", Raw: subj, Value: core.Tr("主题", "Subject")})
		}
		if th := elem.ChildText("thread"); th != "" {
			fields = append(fields, core.FieldDetail{Name: "Message.Thread", Raw: th, Value: core.Tr("会话线程", "Thread")})
		}
		body := elem.ChildText("body")
		if body != "" {
			fields = append(fields, core.FieldDetail{Name: "Message.Body", Raw: previewText(body, 128), Value: fmt.Sprintf(core.Tr("消息正文 (%d 字符)", "Message body (%d chars)"), len([]rune(body)))})
		}
		return fmt.Sprintf("MSG(%s) %s -> %s: %s", typ, elem.Attr("from"), elem.Attr("to"), previewText(body, 40)), fc, fields, false

	case "presence":
		typ := elem.Attr("type")
		showVal := elem.ChildText("show")
		statusVal := elem.ChildText("status")
		prio := elem.ChildText("priority")
		fc = "PRESENCE"
		fields = append(fields, core.FieldDetail{Name: "XMPP.Stanza", Raw: "presence", Value: core.Tr("在线状态节 (RFC 6121 §4)", "Presence stanza (RFC 6121 §4)")})
		addCommonStanzaFields(&fields, elem)
		if typ == "error" {
			fc = "PRES_ERR"
			isErr = true
			desc := addStanzaErrorFields(&fields, elem)
			return "PRESENCE ERROR " + desc, fc, fields, true
		}
		if showVal != "" {
			fields = append(fields, core.FieldDetail{Name: "Presence.Show", Raw: showVal, Value: core.Tr("状态子类型", "Presence show")})
		}
		if statusVal != "" {
			fields = append(fields, core.FieldDetail{Name: "Presence.Status", Raw: statusVal, Value: core.Tr("状态文本", "Status text")})
		}
		if prio != "" {
			fields = append(fields, core.FieldDetail{Name: "Presence.Priority", Raw: prio, Value: core.Tr("优先级", "Priority")})
		}
		label := typ
		if label == "" {
			label = "available"
			if showVal != "" {
				label += "/" + showVal
			}
		}
		sum := fmt.Sprintf("PRESENCE (%s)", label)
		if fr := elem.Attr("from"); fr != "" {
			sum += " from=" + fr
		}
		if to := elem.Attr("to"); to != "" {
			sum += " to=" + to
		}
		return sum, fc, fields, false
	}

	// Generic XML element fallback (always non-empty Fields).
	fields = append(fields, core.FieldDetail{Name: "XMPP.Element", Raw: elem.Local, Value: core.Tr("XML 元素", "XML element")})
	if elem.Space != "" {
		fields = append(fields, core.FieldDetail{Name: "XML.Namespace", Raw: elem.Space, Value: elem.Space})
	}
	for _, a := range elem.Attrs {
		if a.Space == "xmlns" || a.Name == "xmlns" {
			continue
		}
		fields = append(fields, core.FieldDetail{Name: "Attr." + a.Name, Raw: a.Value, Value: a.Value})
	}
	if t := strings.TrimSpace(elem.Text); t != "" {
		fields = append(fields, core.FieldDetail{Name: "XML.Text", Raw: previewText(t, 96), Value: core.Tr("文本内容", "Text content")})
	}
	return fmt.Sprintf("XML <%s>", elem.Local), "XML", fields, false
}

func scramAttrLabel(k string) string {
	switch k {
	case "r":
		return core.Tr("随机 Nonce", "Random nonce")
	case "s":
		return core.Tr("盐值 Salt (Base64)", "Salt (Base64)")
	case "i":
		return core.Tr("PBKDF2 迭代次数", "PBKDF2 iterations")
	case "c":
		return core.Tr("通道绑定 GS2 头", "Channel binding GS2 header")
	case "p":
		return core.Tr("客户端证明 Proof", "Client proof")
	default:
		return core.Tr("SCRAM 属性", "SCRAM attribute")
	}
}

func addCommonStanzaFields(fields *[]core.FieldDetail, e *XMLElement) {
	for _, k := range []string{"type", "id", "from", "to"} {
		if v := e.Attr(k); v != "" {
			*fields = append(*fields, core.FieldDetail{Name: "Stanza." + k, Raw: v, Value: v})
		}
	}
}

func addStanzaErrorFields(fields *[]core.FieldDetail, e *XMLElement) string {
	errEl := e.Child("error")
	if errEl == nil {
		return "error"
	}
	if et := errEl.Attr("type"); et != "" {
		*fields = append(*fields, core.FieldDetail{Name: "Error.Type", Raw: et, Value: et})
	}
	cond := "undefined-condition"
	txt := ""
	for _, c := range errEl.Children {
		if c.Local == "text" {
			txt = strings.TrimSpace(c.Text)
		} else {
			cond = c.Local
		}
	}
	*fields = append(*fields, core.FieldDetail{Name: "Error.Condition", Raw: cond, Value: describeStanzaError(cond)})
	if txt != "" {
		*fields = append(*fields, core.FieldDetail{Name: "Error.Text", Raw: txt, Value: txt})
	}
	return fmt.Sprintf("<%s/> (%s)", cond, describeStanzaError(cond))
}
