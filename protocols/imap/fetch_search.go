package imap

import (
	"errors"
	"fmt"
	netmail "net/mail"
	"sort"
	"strconv"
	"strings"
	"time"

	"protosim/core"
	"protosim/core/mail"
)

type fetchItemKind int

const (
	fetchUID fetchItemKind = iota
	fetchFlags
	fetchInternalDate
	fetchSize
	fetchEnvelope
	fetchBody
	fetchBodyStructure
	fetchBodySection
	fetchRFC822
	fetchRFC822Header
	fetchRFC822Text
)

type fetchItem struct {
	kind         fetchItemKind
	peek         bool
	section      string   // e.g. "", "HEADER", "TEXT", "1", "1.2", "1.MIME"
	respLabel    string   // e.g. "BODY[HEADER]", "RFC822", "BODY[1.1]"
	headerFields []string // non-empty for HEADER.FIELDS / HEADER.FIELDS.NOT
	headerNot    bool
	hasPartial   bool
	origin       int
	hasCount     bool
	count        int
}

func parseFetchItems(tok Token) ([]fetchItem, error) {
	var raw []Token
	if tok.Kind == TokenList {
		raw = tok.List
	} else {
		raw = []Token{tok}
	}
	if len(raw) == 0 {
		return nil, errorsBad(core.Tr("FETCH 参数列表不能为空", "FETCH item list cannot be empty"))
	}
	// Macros must be used alone per RFC 3501 §6.4.5.
	if len(raw) == 1 && raw[0].Kind == TokenAtom {
		switch strings.ToUpper(raw[0].Str) {
		case "ALL":
			return []fetchItem{
				{kind: fetchFlags},
				{kind: fetchInternalDate},
				{kind: fetchSize},
				{kind: fetchEnvelope},
			}, nil
		case "FAST":
			return []fetchItem{
				{kind: fetchFlags},
				{kind: fetchInternalDate},
				{kind: fetchSize},
			}, nil
		case "FULL":
			return []fetchItem{
				{kind: fetchFlags},
				{kind: fetchInternalDate},
				{kind: fetchSize},
				{kind: fetchEnvelope},
				{kind: fetchBody},
			}, nil
		}
	}

	items := make([]fetchItem, 0, len(raw))
	for _, rt := range raw {
		if rt.Kind != TokenAtom {
			return nil, fmt.Errorf(core.Tr("非法 FETCH 数据项: %s", "Invalid FETCH item: %s"), FormatDisplayToken(rt))
		}
		it, err := parseOneFetchItem(rt.Str)
		if err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return items, nil
}

func parseOneFetchItem(s string) (fetchItem, error) {
	up := strings.ToUpper(s)
	switch up {
	case "UID":
		return fetchItem{kind: fetchUID}, nil
	case "FLAGS":
		return fetchItem{kind: fetchFlags}, nil
	case "INTERNALDATE":
		return fetchItem{kind: fetchInternalDate}, nil
	case "RFC822.SIZE":
		return fetchItem{kind: fetchSize}, nil
	case "ENVELOPE":
		return fetchItem{kind: fetchEnvelope}, nil
	case "BODY":
		return fetchItem{kind: fetchBody}, nil
	case "BODYSTRUCTURE":
		return fetchItem{kind: fetchBodyStructure}, nil
	case "RFC822":
		return fetchItem{kind: fetchRFC822, respLabel: "RFC822"}, nil
	case "RFC822.HEADER":
		return fetchItem{kind: fetchRFC822Header, peek: true, section: "HEADER", respLabel: "RFC822.HEADER"}, nil
	case "RFC822.TEXT":
		return fetchItem{kind: fetchRFC822Text, section: "TEXT", respLabel: "RFC822.TEXT"}, nil
	}

	if strings.HasPrefix(up, "BODY.PEEK[") || strings.HasPrefix(up, "BODY[") {
		peek := strings.HasPrefix(up, "BODY.PEEK[")
		openIdx := strings.IndexByte(s, '[')
		closeIdx := strings.LastIndexByte(s, ']')
		if openIdx < 0 || closeIdx < openIdx {
			return fetchItem{}, fmt.Errorf(core.Tr("非法 BODY 节语法: %s", "Invalid BODY section syntax: %s"), s)
		}
		secRaw := strings.TrimSpace(s[openIdx+1 : closeIdx])
		partialRaw := strings.TrimSpace(s[closeIdx+1:])
		it := fetchItem{
			kind:      fetchBodySection,
			peek:      peek,
			section:   secRaw,
			respLabel: "BODY[" + secRaw + "]",
		}
		secUp := strings.ToUpper(secRaw)
		if strings.HasPrefix(secUp, "HEADER.FIELDS.NOT ") || strings.HasPrefix(secUp, "HEADER.FIELDS ") {
			isNot := strings.HasPrefix(secUp, "HEADER.FIELDS.NOT ")
			pOpen := strings.IndexByte(secRaw, '(')
			pClose := strings.LastIndexByte(secRaw, ')')
			if pOpen < 0 || pClose <= pOpen {
				return fetchItem{}, fmt.Errorf(core.Tr("HEADER.FIELDS 缺少括号字段列表: %s", "HEADER.FIELDS missing field list: %s"), secRaw)
			}
			inner := secRaw[pOpen+1 : pClose]
			fields, err := parseHeaderFieldList(inner)
			if err != nil {
				return fetchItem{}, err
			}
			it.headerFields = fields
			it.headerNot = isNot
			it.section = "HEADER.FIELDS"
			if isNot {
				it.section = "HEADER.FIELDS.NOT"
			}
		} else if dotIdx := strings.Index(secUp, ".HEADER.FIELDS"); dotIdx > 0 {
			// Nested message/rfc822 section like 1.HEADER.FIELDS (From Subject)
			sub := secRaw[dotIdx+1:]
			subUp := strings.ToUpper(sub)
			isNot := strings.HasPrefix(subUp, "HEADER.FIELDS.NOT ")
			pOpen := strings.IndexByte(sub, '(')
			pClose := strings.LastIndexByte(sub, ')')
			if pOpen >= 0 && pClose > pOpen {
				fields, err := parseHeaderFieldList(sub[pOpen+1 : pClose])
				if err != nil {
					return fetchItem{}, err
				}
				it.headerFields = fields
				it.headerNot = isNot
			}
		}
		if partialRaw != "" {
			if !strings.HasPrefix(partialRaw, "<") || !strings.HasSuffix(partialRaw, ">") {
				return fetchItem{}, fmt.Errorf(core.Tr("非法部分读取范围: %s", "Invalid partial range: %s"), partialRaw)
			}
			rangeStr := partialRaw[1 : len(partialRaw)-1]
			if dot := strings.IndexByte(rangeStr, '.'); dot >= 0 {
				orig, err1 := strconv.Atoi(rangeStr[:dot])
				cnt, err2 := strconv.Atoi(rangeStr[dot+1:])
				if err1 != nil || err2 != nil || orig < 0 || cnt < 0 {
					return fetchItem{}, fmt.Errorf(core.Tr("非法部分读取参数: %s", "Invalid partial parameters: %s"), partialRaw)
				}
				it.hasPartial = true
				it.origin = orig
				it.hasCount = true
				it.count = cnt
			} else {
				orig, err1 := strconv.Atoi(rangeStr)
				if err1 != nil || orig < 0 {
					return fetchItem{}, fmt.Errorf(core.Tr("非法部分读取偏移: %s", "Invalid partial origin: %s"), partialRaw)
				}
				it.hasPartial = true
				it.origin = orig
			}
		}
		return it, nil
	}

	return fetchItem{}, fmt.Errorf(core.Tr("不支持的 FETCH 数据项: %s", "Unsupported FETCH item: %s"), s)
}

func parseHeaderFieldList(inner string) ([]string, error) {
	var out []string
	for _, tok := range strings.Fields(inner) {
		t := strings.Trim(tok, `"`)
		if t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil, errors.New(core.Tr("HEADER.FIELDS 字段列表为空", "HEADER.FIELDS list is empty"))
	}
	return out, nil
}

func errorsBad(msg string) error {
	return fmt.Errorf("%s", msg)
}

func renderFetchItemValue(mv mail.MessageView, root *mail.MIMEPart, it fetchItem, flags []string) (key, val string) {
	switch it.kind {
	case fetchUID:
		return "UID", strconv.FormatUint(uint64(mv.UID), 10)
	case fetchFlags:
		return "FLAGS", formatFlagsList(flags)
	case fetchInternalDate:
		t, err := ParseIMAPDate(mv.InternalDate)
		if err != nil {
			t = time.Now()
		}
		return "INTERNALDATE", QuoteString(FormatInternalDate(t))
	case fetchSize:
		return "RFC822.SIZE", strconv.Itoa(len(mv.Raw))
	case fetchEnvelope:
		return "ENVELOPE", formatEnvelope(mv)
	case fetchBody:
		return "BODY", formatBodyStructure(root, false)
	case fetchBodyStructure:
		return "BODYSTRUCTURE", formatBodyStructure(root, true)
	case fetchRFC822:
		return "RFC822", fmt.Sprintf("{%d}\r\n%s", len(mv.Raw), mv.Raw)
	case fetchRFC822Header:
		hdr := extractHeaderBlock(mv.Raw)
		return "RFC822.HEADER", fmt.Sprintf("{%d}\r\n%s", len(hdr), hdr)
	case fetchRFC822Text:
		txt := extractBodyBlock(mv.Raw)
		return "RFC822.TEXT", fmt.Sprintf("{%d}\r\n%s", len(txt), txt)
	case fetchBodySection:
		data := extractBodySection(mv.Raw, root, it)
		label := it.respLabel
		if it.hasPartial {
			label = fmt.Sprintf("%s<%d>", it.respLabel, it.origin)
			if it.origin >= len(data) {
				data = ""
			} else {
				end := len(data)
				if it.hasCount && it.origin+it.count < end {
					end = it.origin + it.count
				}
				data = data[it.origin:end]
			}
		}
		return label, fmt.Sprintf("{%d}\r\n%s", len(data), data)
	default:
		return "UID", strconv.FormatUint(uint64(mv.UID), 10)
	}
}

func formatFlagsList(flags []string) string {
	cleaned := make([]string, 0, len(flags))
	for _, fl := range flags {
		if t := strings.TrimSpace(fl); t != "" {
			cleaned = append(cleaned, t)
		}
	}
	return "(" + strings.Join(cleaned, " ") + ")"
}

func firstHeaderValue(hdrs map[string][]string, name string) (string, bool) {
	for k, v := range hdrs {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0], true
		}
	}
	return "", false
}

func formatEnvelope(mv mail.MessageView) string {
	dateVal, hasDate := firstHeaderValue(mv.Headers, "Date")
	subjVal, hasSubj := firstHeaderValue(mv.Headers, "Subject")
	if hasSubj {
		subjVal = mail.DecodeRFC2047(subjVal)
	}
	fromRaw, _ := firstHeaderValue(mv.Headers, "From")
	senderRaw, hasSender := firstHeaderValue(mv.Headers, "Sender")
	replyRaw, hasReply := firstHeaderValue(mv.Headers, "Reply-To")
	toRaw, _ := firstHeaderValue(mv.Headers, "To")
	ccRaw, _ := firstHeaderValue(mv.Headers, "Cc")
	bccRaw, _ := firstHeaderValue(mv.Headers, "Bcc")
	inReplyTo, hasIRT := firstHeaderValue(mv.Headers, "In-Reply-To")
	msgID, hasMID := firstHeaderValue(mv.Headers, "Message-ID")

	fromList := formatEnvelopeAddresses(fromRaw)
	senderList := fromList
	if hasSender && strings.TrimSpace(senderRaw) != "" {
		senderList = formatEnvelopeAddresses(senderRaw)
	}
	replyList := fromList
	if hasReply && strings.TrimSpace(replyRaw) != "" {
		replyList = formatEnvelopeAddresses(replyRaw)
	}

	parts := []string{
		FormatNString(dateVal, hasDate),
		FormatNString(subjVal, hasSubj),
		fromList,
		senderList,
		replyList,
		formatEnvelopeAddresses(toRaw),
		formatEnvelopeAddresses(ccRaw),
		formatEnvelopeAddresses(bccRaw),
		FormatNString(inReplyTo, hasIRT),
		FormatNString(msgID, hasMID),
	}
	return "(" + strings.Join(parts, " ") + ")"
}

func formatEnvelopeAddresses(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "NIL"
	}
	parsed, err := netmail.ParseAddressList(s)
	var items []string
	if err == nil && len(parsed) > 0 {
		for _, a := range parsed {
			name := "NIL"
			if strings.TrimSpace(a.Name) != "" {
				name = FormatStringOrLiteral(mail.DecodeRFC2047(a.Name))
			}
			local, host := splitEmailParts(a.Address)
			items = append(items, fmt.Sprintf("(%s NIL %s %s)", name, FormatNString(local, local != ""), FormatNString(host, host != "")))
		}
	} else {
		for _, addr := range mail.ExtractAddresses(s) {
			local, host := splitEmailParts(addr)
			items = append(items, fmt.Sprintf("(NIL NIL %s %s)", FormatNString(local, local != ""), FormatNString(host, host != "")))
		}
	}
	if len(items) == 0 {
		return "NIL"
	}
	return "(" + strings.Join(items, "") + ")"
}

func splitEmailParts(addr string) (local, host string) {
	norm := mail.NormalizeAddress(addr)
	if idx := strings.LastIndexByte(norm, '@'); idx >= 0 {
		return norm[:idx], norm[idx+1:]
	}
	return norm, ""
}

func formatKVList(m map[string]string) string {
	if len(m) == 0 {
		return "NIL"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys)*2)
	for _, k := range keys {
		parts = append(parts, QuoteString(strings.ToUpper(k)))
		parts = append(parts, FormatStringOrLiteral(m[k]))
	}
	return "(" + strings.Join(parts, " ") + ")"
}

func formatDisposition(part *mail.MIMEPart) string {
	if part == nil || strings.TrimSpace(part.Disposition) == "" {
		return "NIL"
	}
	return fmt.Sprintf("(%s %s)", QuoteString(strings.ToUpper(part.Disposition)), formatKVList(part.DispositionParams))
}

func formatBodyStructure(part *mail.MIMEPart, extended bool) string {
	if part == nil {
		return `("TEXT" "PLAIN" ("CHARSET" "us-ascii") NIL NIL "7BIT" 0 0)`
	}
	if strings.EqualFold(part.MediaType, "multipart") {
		var sb strings.Builder
		sb.WriteByte('(')
		for _, ch := range part.Parts {
			sb.WriteString(formatBodyStructure(ch, extended))
		}
		sb.WriteByte(' ')
		sb.WriteString(QuoteString(strings.ToUpper(part.MediaSubtype)))
		if extended {
			sb.WriteByte(' ')
			sb.WriteString(formatKVList(part.Params))
			sb.WriteByte(' ')
			sb.WriteString(formatDisposition(part))
			sb.WriteString(" NIL NIL") // body language, body location
		}
		sb.WriteByte(')')
		return sb.String()
	}

	mType := strings.ToUpper(part.MediaType)
	if mType == "" {
		mType = "TEXT"
	}
	mSub := strings.ToUpper(part.MediaSubtype)
	if mSub == "" {
		mSub = "PLAIN"
	}
	enc := strings.ToUpper(part.Encoding)
	if enc == "" {
		enc = "7BIT"
	}
	params := make(map[string]string, len(part.Params))
	for k, v := range part.Params {
		params[k] = v
	}
	if mType == "TEXT" && len(params) == 0 && part.Charset != "" {
		params["charset"] = part.Charset
	}

	var sb strings.Builder
	sb.WriteByte('(')
	sb.WriteString(QuoteString(mType))
	sb.WriteByte(' ')
	sb.WriteString(QuoteString(mSub))
	sb.WriteByte(' ')
	sb.WriteString(formatKVList(params))
	sb.WriteByte(' ')
	if part.ContentID != "" {
		sb.WriteString(QuoteString("<" + part.ContentID + ">"))
	} else {
		sb.WriteString("NIL")
	}
	sb.WriteByte(' ')
	sb.WriteString(FormatNString(part.Description, part.Description != ""))
	sb.WriteByte(' ')
	sb.WriteString(QuoteString(enc))
	sb.WriteByte(' ')
	sb.WriteString(strconv.Itoa(len(part.RawBody)))
	if mType == "TEXT" {
		sb.WriteByte(' ')
		sb.WriteString(strconv.Itoa(part.Lines))
	} else if mType == "MESSAGE" && mSub == "RFC822" {
		// Embed minimal envelope/body/lines placeholders for RFC822 parts.
		sb.WriteString(" (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) ")
		subRoot, _ := mail.ParseMIMEParts(part.RawBody)
		sb.WriteString(formatBodyStructure(subRoot, extended))
		sb.WriteByte(' ')
		sb.WriteString(strconv.Itoa(part.Lines))
	}
	if extended {
		sb.WriteString(" NIL ") // body MD5
		sb.WriteString(formatDisposition(part))
		sb.WriteString(" NIL NIL") // body language, body location
	}
	sb.WriteByte(')')
	return sb.String()
}

func splitRawCRLF(raw string) (hdr, body string, hasSep bool) {
	norm := mail.EnsureCRLF(raw)
	if idx := strings.Index(norm, "\r\n\r\n"); idx >= 0 {
		return norm[:idx], norm[idx+4:], true
	}
	return norm, "", false
}

func extractHeaderBlock(raw string) string {
	hdr, _, hasSep := splitRawCRLF(raw)
	if hasSep {
		return hdr + "\r\n\r\n"
	}
	if hdr != "" && !strings.HasSuffix(hdr, "\r\n") {
		return hdr + "\r\n"
	}
	return hdr
}

func extractBodyBlock(raw string) string {
	_, body, hasSep := splitRawCRLF(raw)
	if !hasSep {
		return ""
	}
	return body
}

func extractHeaderFieldsSubset(raw string, want []string, invert bool) string {
	hdr, _, hasSep := splitRawCRLF(raw)
	if hdr == "" {
		if hasSep {
			return "\r\n"
		}
		return ""
	}
	wantSet := make(map[string]bool, len(want))
	for _, w := range want {
		wantSet[strings.ToLower(strings.TrimSpace(w))] = true
	}
	lines := strings.Split(hdr, "\r\n")
	var matched []string
	keepCur := false
	for _, ln := range lines {
		if len(ln) > 0 && (ln[0] == ' ' || ln[0] == '\t') {
			if keepCur {
				matched = append(matched, ln)
			}
			continue
		}
		colon := strings.IndexByte(ln, ':')
		if colon <= 0 {
			keepCur = false
			continue
		}
		name := strings.ToLower(strings.TrimSpace(ln[:colon]))
		hit := wantSet[name]
		if invert {
			hit = !hit
		}
		keepCur = hit
		if keepCur {
			matched = append(matched, ln)
		}
	}
	if len(matched) == 0 {
		if hasSep {
			return "\r\n"
		}
		return ""
	}
	out := strings.Join(matched, "\r\n") + "\r\n"
	if hasSep {
		out += "\r\n"
	}
	return out
}

func extractBodySection(raw string, root *mail.MIMEPart, it fetchItem) string {
	sec := strings.TrimSpace(it.section)
	secUp := strings.ToUpper(sec)
	if sec == "" {
		return raw
	}
	if secUp == "HEADER" {
		return extractHeaderBlock(raw)
	}
	if secUp == "TEXT" {
		return extractBodyBlock(raw)
	}
	if (secUp == "HEADER.FIELDS" || secUp == "HEADER.FIELDS.NOT") && len(it.headerFields) > 0 {
		return extractHeaderFieldsSubset(raw, it.headerFields, it.headerNot)
	}
	// Handle nested specifiers: <part>.MIME, <part>.HEADER, <part>.TEXT, <part>.HEADER.FIELDS (...)
	if strings.HasSuffix(secUp, ".MIME") {
		num := sec[:len(sec)-len(".MIME")]
		if part, ok := mail.FindMIMEPart(root, num); ok {
			if part.RawHeaders == "" {
				return ""
			}
			return part.RawHeaders + "\r\n\r\n"
		}
		return ""
	}
	if strings.HasSuffix(secUp, ".HEADER") {
		num := sec[:len(sec)-len(".HEADER")]
		if part, ok := mail.FindMIMEPart(root, num); ok {
			if strings.EqualFold(part.MediaType, "message") {
				return extractHeaderBlock(part.RawBody)
			}
			return part.RawHeaders + "\r\n\r\n"
		}
		return ""
	}
	if strings.HasSuffix(secUp, ".TEXT") {
		num := sec[:len(sec)-len(".TEXT")]
		if part, ok := mail.FindMIMEPart(root, num); ok {
			if strings.EqualFold(part.MediaType, "message") {
				return extractBodyBlock(part.RawBody)
			}
			return part.RawBody
		}
		return ""
	}
	if dot := strings.Index(secUp, ".HEADER.FIELDS"); dot > 0 {
		num := sec[:dot]
		if part, ok := mail.FindMIMEPart(root, num); ok {
			target := part.RawHeaders + "\r\n\r\n"
			if strings.EqualFold(part.MediaType, "message") {
				target = part.RawBody
			}
			return extractHeaderFieldsSubset(target, it.headerFields, it.headerNot)
		}
		return ""
	}

	// Direct numeric section lookup via core/mail.FindMIMEPart (e.g. "1", "1.1", "2").
	if root == nil {
		root, _ = mail.ParseMIMEParts(raw)
	}
	if part, ok := mail.FindMIMEPart(root, sec); ok {
		return part.RawBody
	}
	return ""
}

// --- SEARCH AST & Evaluator (RFC 3501 §6.4.4) ---

type searchContext struct {
	seq      uint32
	maxSeq   uint32
	maxUID   uint32
	mv       mail.MessageView
	isRecent bool
	bodyLow  string
	rawLow   string
	hdrLow   string
}

type searchMatcher func(ctx *searchContext) bool

func parseSearchCriteria(args []Token) (matcher searchMatcher, charset string, err error) {
	idx := 0
	if len(args) >= 2 && args[0].Kind == TokenAtom && strings.EqualFold(args[0].Str, "CHARSET") {
		charset = strings.ToUpper(args[1].Str)
		idx = 2
	}
	if idx >= len(args) {
		return nil, charset, errorsBad(core.Tr("SEARCH 缺少查询条件", "SEARCH missing criteria"))
	}
	var matchers []searchMatcher
	for idx < len(args) {
		m, next, perr := parseOneSearchKey(args, idx)
		if perr != nil {
			return nil, charset, perr
		}
		matchers = append(matchers, m)
		idx = next
	}
	return andMatchers(matchers), charset, nil
}

func andMatchers(ms []searchMatcher) searchMatcher {
	return func(ctx *searchContext) bool {
		for _, m := range ms {
			if !m(ctx) {
				return false
			}
		}
		return true
	}
}

func hasFlagIn(flags []string, target string) bool {
	for _, f := range flags {
		if strings.EqualFold(f, target) {
			return true
		}
	}
	return false
}

func parseOneSearchKey(args []Token, idx int) (searchMatcher, int, error) {
	if idx >= len(args) {
		return nil, idx, errorsBad(core.Tr("SEARCH 条件不完整", "Incomplete SEARCH criteria"))
	}
	tok := args[idx]
	if tok.Kind == TokenList {
		if len(tok.List) == 0 {
			return nil, idx + 1, errorsBad(core.Tr("SEARCH 空括号条件非法", "Empty SEARCH group is invalid"))
		}
		m, _, err := parseSearchCriteria(tok.List)
		if err != nil {
			return nil, idx + 1, err
		}
		return m, idx + 1, nil
	}
	if tok.Kind != TokenAtom {
		return nil, idx + 1, fmt.Errorf(core.Tr("非法 SEARCH 关键字: %s", "Invalid SEARCH key: %s"), FormatDisplayToken(tok))
	}
	key := strings.ToUpper(tok.Str)
	needStr := func() (string, int, error) {
		if idx+1 >= len(args) {
			return "", idx, fmt.Errorf(core.Tr("SEARCH %s 缺少参数", "SEARCH %s missing argument"), key)
		}
		return args[idx+1].Str, idx + 2, nil
	}

	switch key {
	case "ALL":
		return func(*searchContext) bool { return true }, idx + 1, nil
	case "SEEN":
		return func(c *searchContext) bool { return hasFlagIn(c.mv.Flags, mail.FlagSeen) }, idx + 1, nil
	case "UNSEEN":
		return func(c *searchContext) bool { return !hasFlagIn(c.mv.Flags, mail.FlagSeen) }, idx + 1, nil
	case "ANSWERED":
		return func(c *searchContext) bool { return hasFlagIn(c.mv.Flags, mail.FlagAnswered) }, idx + 1, nil
	case "UNANSWERED":
		return func(c *searchContext) bool { return !hasFlagIn(c.mv.Flags, mail.FlagAnswered) }, idx + 1, nil
	case "FLAGGED":
		return func(c *searchContext) bool { return hasFlagIn(c.mv.Flags, mail.FlagFlagged) }, idx + 1, nil
	case "UNFLAGGED":
		return func(c *searchContext) bool { return !hasFlagIn(c.mv.Flags, mail.FlagFlagged) }, idx + 1, nil
	case "DELETED":
		return func(c *searchContext) bool { return hasFlagIn(c.mv.Flags, mail.FlagDeleted) }, idx + 1, nil
	case "UNDELETED":
		return func(c *searchContext) bool { return !hasFlagIn(c.mv.Flags, mail.FlagDeleted) }, idx + 1, nil
	case "DRAFT":
		return func(c *searchContext) bool { return hasFlagIn(c.mv.Flags, mail.FlagDraft) }, idx + 1, nil
	case "UNDRAFT":
		return func(c *searchContext) bool { return !hasFlagIn(c.mv.Flags, mail.FlagDraft) }, idx + 1, nil
	case "RECENT":
		return func(c *searchContext) bool { return c.isRecent }, idx + 1, nil
	case "OLD":
		return func(c *searchContext) bool { return !c.isRecent }, idx + 1, nil
	case "NEW":
		return func(c *searchContext) bool { return c.isRecent && !hasFlagIn(c.mv.Flags, mail.FlagSeen) }, idx + 1, nil

	case "KEYWORD":
		kw, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		return func(c *searchContext) bool { return hasFlagIn(c.mv.Flags, kw) }, next, nil
	case "UNKEYWORD":
		kw, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		return func(c *searchContext) bool { return !hasFlagIn(c.mv.Flags, kw) }, next, nil

	case "FROM":
		q, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		ql := strings.ToLower(q)
		return func(c *searchContext) bool {
			raw, _ := firstHeaderValue(c.mv.Headers, "From")
			return strings.Contains(strings.ToLower(c.mv.From), ql) || strings.Contains(strings.ToLower(raw), ql)
		}, next, nil

	case "TO":
		q, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		ql := strings.ToLower(q)
		return func(c *searchContext) bool {
			raw, _ := firstHeaderValue(c.mv.Headers, "To")
			return strings.Contains(strings.ToLower(strings.Join(c.mv.To, ", ")), ql) || strings.Contains(strings.ToLower(raw), ql)
		}, next, nil

	case "CC":
		q, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		ql := strings.ToLower(q)
		return func(c *searchContext) bool {
			raw, _ := firstHeaderValue(c.mv.Headers, "Cc")
			return strings.Contains(strings.ToLower(strings.Join(c.mv.Cc, ", ")), ql) || strings.Contains(strings.ToLower(raw), ql)
		}, next, nil

	case "BCC":
		q, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		ql := strings.ToLower(q)
		return func(c *searchContext) bool {
			raw, _ := firstHeaderValue(c.mv.Headers, "Bcc")
			return strings.Contains(strings.ToLower(raw), ql)
		}, next, nil

	case "SUBJECT":
		q, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		ql := strings.ToLower(q)
		return func(c *searchContext) bool {
			raw, _ := firstHeaderValue(c.mv.Headers, "Subject")
			return strings.Contains(strings.ToLower(c.mv.Subject), ql) || strings.Contains(strings.ToLower(raw), ql)
		}, next, nil

	case "BODY":
		q, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		ql := strings.ToLower(q)
		return func(c *searchContext) bool {
			return strings.Contains(c.bodyLow, ql)
		}, next, nil

	case "TEXT":
		q, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		ql := strings.ToLower(q)
		return func(c *searchContext) bool {
			return strings.Contains(c.rawLow, ql) || strings.Contains(c.bodyLow, ql) || strings.Contains(strings.ToLower(c.mv.Subject), ql)
		}, next, nil

	case "HEADER":
		if idx+2 >= len(args) {
			return nil, idx, errorsBad(core.Tr("SEARCH HEADER 需要字段名与匹配值", "SEARCH HEADER requires field name and value"))
		}
		name := args[idx+1].Str
		val := strings.ToLower(args[idx+2].Str)
		return func(c *searchContext) bool {
			for k, vs := range c.mv.Headers {
				if strings.EqualFold(k, name) {
					if val == "" {
						return true
					}
					for _, v := range vs {
						if strings.Contains(strings.ToLower(mail.DecodeRFC2047(v)), val) || strings.Contains(strings.ToLower(v), val) {
							return true
						}
					}
				}
			}
			return false
		}, idx + 3, nil

	case "LARGER":
		ns, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		n, perr := strconv.Atoi(ns)
		if perr != nil || n < 0 {
			return nil, next, fmt.Errorf(core.Tr("非法 LARGER 字节数: %s", "Invalid LARGER size: %s"), ns)
		}
		return func(c *searchContext) bool { return len(c.mv.Raw) > n }, next, nil

	case "SMALLER":
		ns, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		n, perr := strconv.Atoi(ns)
		if perr != nil || n < 0 {
			return nil, next, fmt.Errorf(core.Tr("非法 SMALLER 字节数: %s", "Invalid SMALLER size: %s"), ns)
		}
		return func(c *searchContext) bool { return len(c.mv.Raw) < n }, next, nil

	case "BEFORE", "ON", "SINCE":
		ds, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		target, perr := ParseIMAPDate(ds)
		if perr != nil {
			return nil, next, perr
		}
		ty, tm, td := target.Date()
		targetDay := time.Date(ty, tm, td, 0, 0, 0, 0, time.UTC)
		return func(c *searchContext) bool {
			mt, merr := ParseIMAPDate(c.mv.InternalDate)
			if merr != nil {
				return false
			}
			y, m, d := mt.Date()
			msgDay := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
			switch key {
			case "BEFORE":
				return msgDay.Before(targetDay)
			case "ON":
				return msgDay.Equal(targetDay)
			default: // SINCE
				return !msgDay.Before(targetDay)
			}
		}, next, nil

	case "SENTBEFORE", "SENTON", "SENTSINCE":
		ds, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		target, perr := ParseIMAPDate(ds)
		if perr != nil {
			return nil, next, perr
		}
		ty, tm, td := target.Date()
		targetDay := time.Date(ty, tm, td, 0, 0, 0, 0, time.UTC)
		return func(c *searchContext) bool {
			mt, merr := ParseIMAPDate(c.mv.Date)
			if merr != nil {
				return false
			}
			y, m, d := mt.Date()
			msgDay := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
			switch key {
			case "SENTBEFORE":
				return msgDay.Before(targetDay)
			case "SENTON":
				return msgDay.Equal(targetDay)
			default: // SENTSINCE
				return !msgDay.Before(targetDay)
			}
		}, next, nil

	case "UID":
		expr, next, err := needStr()
		if err != nil {
			return nil, next, err
		}
		ranges, perr := ParseSequenceSet(expr)
		if perr != nil {
			return nil, next, perr
		}
		return func(c *searchContext) bool {
			return MatchSequenceSet(ranges, c.mv.UID, c.maxUID)
		}, next, nil

	case "NOT":
		sub, next, err := parseOneSearchKey(args, idx+1)
		if err != nil {
			return nil, next, err
		}
		return func(c *searchContext) bool { return !sub(c) }, next, nil

	case "OR":
		left, next1, err := parseOneSearchKey(args, idx+1)
		if err != nil {
			return nil, next1, err
		}
		right, next2, err := parseOneSearchKey(args, next1)
		if err != nil {
			return nil, next2, err
		}
		return func(c *searchContext) bool { return left(c) || right(c) }, next2, nil

	default:
		// Bare sequence-set criterion (e.g. "1:5", "2,4,*").
		if ranges, perr := ParseSequenceSet(tok.Str); perr == nil {
			return func(c *searchContext) bool {
				return MatchSequenceSet(ranges, c.seq, c.maxSeq)
			}, idx + 1, nil
		}
		return nil, idx + 1, fmt.Errorf(core.Tr("未知 SEARCH 关键字: %s", "Unknown SEARCH key: %s"), tok.Str)
	}
}
