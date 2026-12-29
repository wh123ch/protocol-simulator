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
		return "XMPP 空白保活", "KEEPALIVE", []core.FieldDetail{
			{Name: "XMPP.Type", Raw: fmtHexBytes(raw), Value: "空白字符保活 (RFC 6120 §4.6)"},
		}, false
	}

	maskedStr, _, redacted := MaskXMPPForLog(trimmed)
	text := string(trimmed)

	// 1. Closing stream tag: </stream:stream>
	if streamCloseRe.MatchString(text) {
		return "关闭 XML 流 </stream:stream>", "STREAM_CLOSE", []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "</stream:stream>", Value: "XML 流关闭标签 (RFC 6120 §4.4)"},
		}, false
	}

	// 2. XML declaration (optionally followed by <stream:stream ...>).
	if dm := xmlDeclRe.FindStringSubmatch(text); dm != nil {
		rest := strings.TrimSpace(text[len(dm[0]):])
		if rest == "" {
			fields = append(fields, core.FieldDetail{
				Name: "XML.Declaration", Raw: dm[0], Value: strings.TrimSpace(dm[1]),
			})
			return "XML 声明 " + strings.TrimSpace(dm[1]), "XML_DECL", fields, false
		}
		// Combined XML declaration + <stream:stream>
		fields = append(fields, core.FieldDetail{
			Name: "XML.Declaration", Raw: strings.TrimSpace(dm[1]), Value: "XML 声明",
		})
		text = rest
	}

	// 3. Opening <stream:stream ...> (not closed in this packet).
	if sm := streamOpenRe.FindStringSubmatch(text); sm != nil && !strings.HasSuffix(strings.TrimSpace(text), "</stream:stream>") {
		attrs := extractAttrsFromText(sm[1])
		fields = append(fields, core.FieldDetail{
			Name: "XMPP.Element", Raw: "stream:stream", Value: "打开 XML 流 (RFC 6120 §4.2)",
		})
		for _, k := range []string{"from", "to", "id", "version", "xml:lang", "xmlns", "xmlns:stream"} {
			if v, ok := attrs[k]; ok {
				fields = append(fields, core.FieldDetail{Name: "Stream." + k, Raw: v, Value: v})
			}
		}
		sum := fmt.Sprintf("打开 XML 流 to=%s", attrs["to"])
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
				f2 = append(f2, core.FieldDetail{Name: "XMPP.Trailing", Raw: "</stream:stream>", Value: "伴随流关闭"})
				return sum + " (关闭流)", fc2, f2, errFlag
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
		return "XMPP XML 异常: " + err.Error(), "ERR", []core.FieldDetail{
			{Name: "XMPP.Raw", Raw: rawShow, Value: fmt.Sprintf("%d 字节", len(raw))},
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
		fields = append(fields, core.FieldDetail{Name: "XMPP.Element", Raw: "stream:features", Value: "流特性通告 (RFC 6120 §4.3.2)"})
		var names []string
		for _, c := range elem.Children {
			switch c.Local {
			case "starttls":
				req := c.Child("required") != nil
				val := "支持 STARTTLS"
				if req {
					val += " (必选)"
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
				fields = append(fields, core.FieldDetail{Name: "Feature.mechanisms", Raw: strings.Join(mechs, ", "), Value: "SASL 认证机制"})
				names = append(names, "sasl("+strings.Join(mechs, "/")+")")
			case "bind":
				fields = append(fields, core.FieldDetail{Name: "Feature.bind", Raw: c.Space, Value: "资源绑定 (RFC 6120 §7)"})
				names = append(names, "bind")
			case "session":
				fields = append(fields, core.FieldDetail{Name: "Feature.session", Raw: c.Space, Value: "旧版会话兼容"})
				names = append(names, "session")
			default:
				fields = append(fields, core.FieldDetail{Name: "Feature." + c.Local, Raw: c.Space, Value: "扩展特性"})
				names = append(names, c.Local)
			}
		}
		if len(names) == 0 {
			return "stream:features (空，协商完成)", fc, fields, false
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
				core.FieldDetail{Name: "XMPP.Element", Raw: "stream:error", Value: "不可恢复流错误 (RFC 6120 §4.9)"},
				core.FieldDetail{Name: "StreamError.Condition", Raw: cond, Value: describeStreamError(cond)},
			)
			if txt != "" {
				fields = append(fields, core.FieldDetail{Name: "StreamError.Text", Raw: txt, Value: txt})
			}
			return fmt.Sprintf("流错误 <%s/> (%s)", cond, describeStreamError(cond)), fc, fields, true
		}

	case "starttls":
		fields = []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "starttls", Value: "发起 STARTTLS 升级 (RFC 6120 §5.4.2)"},
			{Name: "TLS.Namespace", Raw: elem.Space, Value: "xmpp-tls"},
		}
		return "STARTTLS 升级请求", "STARTTLS", fields, false

	case "proceed":
		fields = []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "proceed", Value: "允许立即开始 TLS 握手"},
			{Name: "TLS.Namespace", Raw: elem.Space, Value: "xmpp-tls"},
		}
		return "STARTTLS Proceed (进入 TLS)", "PROCEED", fields, false

	case "auth":
		mech := strings.ToUpper(elem.Attr("mechanism"))
		fields = []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "auth", Value: "SASL 认证发起 (RFC 6120 §6.4.2)"},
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
							fields = append(fields, core.FieldDetail{Name: "SASL.Authzid", Raw: az, Value: "授权身份"})
						}
						fields = append(fields, core.FieldDetail{Name: "SASL.Username", Raw: ac, Value: "认证用户名"})
					}
				}
			}
			fields = append(fields, core.FieldDetail{Name: "SASL.Password", Raw: "***", Value: "****** (明文密码已脱敏)"})
			return "SASL AUTH mechanism=PLAIN (密码已脱敏)", "SASL_AUTH", fields, false
		}
		if redacted {
			fields = append(fields, core.FieldDetail{Name: "SASL.Payload", Raw: "***", Value: "敏感载荷已脱敏"})
		} else if body := strings.TrimSpace(elem.Text); body != "" {
			if decoded, derr := base64.StdEncoding.DecodeString(body); derr == nil {
				fields = append(fields, core.FieldDetail{Name: "SASL.Decoded", Raw: previewText(string(decoded), 96), Value: "SCRAM/SASL 初始响应"})
			} else {
				fields = append(fields, core.FieldDetail{Name: "SASL.Payload", Raw: previewText(body, 64), Value: "Base64 载荷"})
			}
		}
		return fmt.Sprintf("SASL AUTH mechanism=%s", mech), "SASL_AUTH", fields, false

	case "challenge":
		fields = []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "challenge", Value: "SASL 质询 (RFC 6120 §6.4.3)"},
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
			{Name: "XMPP.Element", Raw: "response", Value: "SASL 响应 (RFC 6120 §6.4.3)"},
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
			{Name: "XMPP.Element", Raw: "success", Value: "SASL 认证成功 (需重启流)"},
		}
		if body := strings.TrimSpace(elem.Text); body != "" {
			if dec, derr := base64.StdEncoding.DecodeString(body); derr == nil {
				fields = append(fields, core.FieldDetail{Name: "SCRAM.Verify", Raw: previewText(string(dec), 64), Value: "服务端签名验证"})
			}
		}
		return "SASL SUCCESS (准备重启流)", "SASL_OK", fields, false

	case "abort":
		return "SASL ABORT", "SASL_ABORT", []core.FieldDetail{
			{Name: "XMPP.Element", Raw: "abort", Value: "客户端中止 SASL 认证"},
		}, true

	case "failure":
		isErr = true
		if elem.Space == NSTLS {
			return "STARTTLS 协商失败", "TLS_FAIL", []core.FieldDetail{
				{Name: "XMPP.Element", Raw: "failure", Value: "STARTTLS 失败 (RFC 6120 §5.4.2.2)"},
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
			{Name: "XMPP.Element", Raw: "failure", Value: "SASL 认证失败 (RFC 6120 §6.5)"},
			{Name: "SASL.Error", Raw: cond, Value: describeSASLError(cond)},
		}
		if txt != "" {
			fields = append(fields, core.FieldDetail{Name: "SASL.Text", Raw: txt, Value: txt})
		}
		return fmt.Sprintf("SASL FAILURE <%s/> (%s)", cond, describeSASLError(cond)), "SASL_FAIL", fields, true

	case "iq":
		typ := elem.Attr("type")
		id := elem.Attr("id")
		fields = append(fields, core.FieldDetail{Name: "XMPP.Stanza", Raw: "iq", Value: "IQ 请求-应答节 (RFC 6120 §8.2.3)"})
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
					fields = append(fields, core.FieldDetail{Name: "Bind.Resource", Raw: r, Value: "请求绑定资源"})
				}
				if j := ch.ChildText("jid"); j != "" {
					fields = append(fields, core.FieldDetail{Name: "Bind.JID", Raw: j, Value: "服务端分配完整 JID"})
				}
			case NSRoster:
				if ver := ch.Attr("ver"); ver != "" {
					fields = append(fields, core.FieldDetail{Name: "Roster.Ver", Raw: ver, Value: "名册版本"})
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
				childDesc = fmt.Sprintf("roster (%d项)", cnt)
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
		fields = append(fields, core.FieldDetail{Name: "XMPP.Stanza", Raw: "message", Value: "即时消息节 (RFC 6121 §5)"})
		addCommonStanzaFields(&fields, elem)
		if typ == "error" {
			fc = "MSG_ERR"
			isErr = true
			desc := addStanzaErrorFields(&fields, elem)
			return "MESSAGE ERROR " + desc, fc, fields, true
		}
		if subj := elem.ChildText("subject"); subj != "" {
			fields = append(fields, core.FieldDetail{Name: "Message.Subject", Raw: subj, Value: "主题"})
		}
		if th := elem.ChildText("thread"); th != "" {
			fields = append(fields, core.FieldDetail{Name: "Message.Thread", Raw: th, Value: "会话线程"})
		}
		body := elem.ChildText("body")
		if body != "" {
			fields = append(fields, core.FieldDetail{Name: "Message.Body", Raw: previewText(body, 128), Value: fmt.Sprintf("消息正文 (%d 字符)", len([]rune(body)))})
		}
		return fmt.Sprintf("MSG(%s) %s -> %s: %s", typ, elem.Attr("from"), elem.Attr("to"), previewText(body, 40)), fc, fields, false

	case "presence":
		typ := elem.Attr("type")
		showVal := elem.ChildText("show")
		statusVal := elem.ChildText("status")
		prio := elem.ChildText("priority")
		fc = "PRESENCE"
		fields = append(fields, core.FieldDetail{Name: "XMPP.Stanza", Raw: "presence", Value: "在线状态节 (RFC 6121 §4)"})
		addCommonStanzaFields(&fields, elem)
		if typ == "error" {
			fc = "PRES_ERR"
			isErr = true
			desc := addStanzaErrorFields(&fields, elem)
			return "PRESENCE ERROR " + desc, fc, fields, true
		}
		if showVal != "" {
			fields = append(fields, core.FieldDetail{Name: "Presence.Show", Raw: showVal, Value: "状态子类型"})
		}
		if statusVal != "" {
			fields = append(fields, core.FieldDetail{Name: "Presence.Status", Raw: statusVal, Value: "状态文本"})
		}
		if prio != "" {
			fields = append(fields, core.FieldDetail{Name: "Presence.Priority", Raw: prio, Value: "优先级"})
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
	fields = append(fields, core.FieldDetail{Name: "XMPP.Element", Raw: elem.Local, Value: "XML 元素"})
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
		fields = append(fields, core.FieldDetail{Name: "XML.Text", Raw: previewText(t, 96), Value: "文本内容"})
	}
	return fmt.Sprintf("XML <%s>", elem.Local), "XML", fields, false
}

func scramAttrLabel(k string) string {
	switch k {
	case "r":
		return "随机 Nonce"
	case "s":
		return "盐值 Salt (Base64)"
	case "i":
		return "PBKDF2 迭代次数"
	case "c":
		return "通道绑定 GS2 头"
	case "p":
		return "客户端证明 Proof"
	default:
		return "SCRAM 属性"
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
