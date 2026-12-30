package xmpp

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"protosim/core"
)

// EventKind categorizes events emitted by StreamReader.
type EventKind int

const (
	EventStreamOpen EventKind = iota + 1
	EventStreamClose
	EventStanza
)

var errRestrictedXML = errors.New("restricted-xml")

// XMLAttr holds an XML attribute with optional namespace URI or prefix.
type XMLAttr struct {
	Space string
	Name  string
	Value string
}

// XMLElement is a lightweight DOM node for decoded XMPP stanzas and features.
type XMLElement struct {
	Space    string
	Local    string
	Attrs    []XMLAttr
	Text     string
	Children []*XMLElement
}

func (e *XMLElement) Attr(name string) string {
	if e == nil {
		return ""
	}
	for _, a := range e.Attrs {
		if a.Name == name && (a.Space == "" || a.Space == "xml" || name == "lang") {
			return a.Value
		}
	}
	for _, a := range e.Attrs {
		if a.Name == name {
			return a.Value
		}
	}
	return ""
}

func (e *XMLElement) Child(local string) *XMLElement {
	if e == nil {
		return nil
	}
	for _, c := range e.Children {
		if c.Local == local {
			return c
		}
	}
	return nil
}

func (e *XMLElement) ChildNS(local, ns string) *XMLElement {
	if e == nil {
		return nil
	}
	for _, c := range e.Children {
		if c.Local == local && c.Space == ns {
			return c
		}
	}
	return nil
}

func (e *XMLElement) ChildText(local string) string {
	c := e.Child(local)
	if c == nil {
		return ""
	}
	return c.Text
}

// FirstChild returns the first direct child element (used for IQ payload).
func (e *XMLElement) FirstChild() *XMLElement {
	if e == nil || len(e.Children) == 0 {
		return nil
	}
	return e.Children[0]
}

// StreamEvent represents one logical XMPP wire unit read from a stream.
type StreamEvent struct {
	Kind    EventKind
	Raw     []byte
	Space   string
	Local   string
	Attrs   []XMLAttr
	XMLDecl string
	Elem    *XMLElement
}

func (ev StreamEvent) Attr(name string) string {
	for _, a := range ev.Attrs {
		if a.Name == name {
			return a.Value
		}
	}
	return ""
}

// captureReader implements io.ByteReader so encoding/xml never wraps it in a
// bufio.Reader and therefore never reads past '>' across STARTTLS/SASL boundaries.
type captureReader struct {
	r   io.Reader
	buf bytes.Buffer
	one [1]byte
}

func (c *captureReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// Read at most 1 byte so the decoder stays byte-precise at tag boundaries.
	n, err := c.r.Read(p[:1])
	if n > 0 {
		c.buf.Write(p[:n])
	}
	return n, err
}

func (c *captureReader) ReadByte() (byte, error) {
	n, err := c.r.Read(c.one[:])
	if n > 0 {
		c.buf.WriteByte(c.one[0])
		return c.one[0], err
	}
	if err == nil {
		return 0, io.EOF
	}
	return 0, err
}

func (c *captureReader) reset() {
	c.buf.Reset()
}

func (c *captureReader) trimRaw() []byte {
	return append([]byte(nil), bytes.TrimSpace(c.buf.Bytes())...)
}

// StreamReader incrementally decodes an XMPP XML stream using pure stdlib encoding/xml.
type StreamReader struct {
	cr    *captureReader
	dec   *xml.Decoder
	depth int
}

func NewStreamReader(r io.Reader) *StreamReader {
	cr := &captureReader{r: r}
	dec := xml.NewDecoder(cr)
	dec.Strict = true
	return &StreamReader{cr: cr, dec: dec}
}

func convertAttrs(attrs []xml.Attr) []XMLAttr {
	if len(attrs) == 0 {
		return nil
	}
	out := make([]XMLAttr, len(attrs))
	for i, a := range attrs {
		out[i] = XMLAttr{
			Space: a.Name.Space,
			Name:  a.Name.Local,
			Value: a.Value,
		}
	}
	return out
}

// Next returns the next stream event. On malformed or restricted XML, it returns
// the exact bytes captured so far alongside a non-nil error for logging and error reply.
func (sr *StreamReader) Next() (StreamEvent, []byte, error) {
	sr.cr.reset()
	var xmlDecl string
	var sawDecl bool

	for {
		tok, err := sr.dec.Token()
		if err != nil {
			raw := sr.cr.trimRaw()
			return StreamEvent{}, raw, err
		}
		switch t := tok.(type) {
		case xml.ProcInst:
			if strings.EqualFold(t.Target, "xml") && sr.depth == 0 {
				xmlDecl = string(t.Inst)
				sawDecl = true
				continue
			}
			raw := sr.cr.trimRaw()
			return StreamEvent{}, raw, fmt.Errorf(core.Tr("%w: 不允许的处理指令 <?%s?>", "%w: disallowed processing instruction <?%s?>"), errRestrictedXML, t.Target)

		case xml.Comment:
			raw := sr.cr.trimRaw()
			return StreamEvent{}, raw, fmt.Errorf(core.Tr("%w: 不允许的 XML 注释", "%w: disallowed XML comment"), errRestrictedXML)

		case xml.Directive:
			raw := sr.cr.trimRaw()
			return StreamEvent{}, raw, fmt.Errorf(core.Tr("%w: 不允许的 DTD/指令", "%w: disallowed DTD/directive"), errRestrictedXML)

		case xml.CharData:
			if len(bytes.TrimSpace(t)) == 0 {
				if !sawDecl {
					sr.cr.reset()
				}
				continue
			}
			raw := sr.cr.trimRaw()
			return StreamEvent{}, raw, fmt.Errorf(core.Tr("流顶层出现非法字符数据: %q", "Invalid character data at stream top level: %q"), string(bytes.TrimSpace(t)))

		case xml.StartElement:
			if sr.depth == 0 && t.Name.Local == "stream" && (t.Name.Space == NSStreams || t.Name.Space == "stream" || t.Name.Space == "") {
				sr.depth = 1
				raw := sr.cr.trimRaw()
				return StreamEvent{
					Kind:    EventStreamOpen,
					Raw:     raw,
					Space:   t.Name.Space,
					Local:   t.Name.Local,
					Attrs:   convertAttrs(t.Attr),
					XMLDecl: xmlDecl,
				}, raw, nil
			}
			elem, err := sr.readElement(t)
			raw := sr.cr.trimRaw()
			if err != nil {
				return StreamEvent{}, raw, err
			}
			return StreamEvent{
				Kind:  EventStanza,
				Raw:   raw,
				Space: elem.Space,
				Local: elem.Local,
				Attrs: elem.Attrs,
				Elem:  elem,
			}, raw, nil

		case xml.EndElement:
			raw := sr.cr.trimRaw()
			if t.Name.Local == "stream" && (t.Name.Space == NSStreams || t.Name.Space == "stream" || t.Name.Space == "") {
				if sr.depth > 0 {
					sr.depth--
				}
				return StreamEvent{
					Kind:  EventStreamClose,
					Raw:   raw,
					Space: t.Name.Space,
					Local: t.Name.Local,
				}, raw, nil
			}
			return StreamEvent{}, raw, fmt.Errorf(core.Tr("意外的闭合标签 </%s>", "Unexpected closing tag </%s>"), t.Name.Local)
		}
	}
}

func (sr *StreamReader) readElement(start xml.StartElement) (*XMLElement, error) {
	node := &XMLElement{
		Space: start.Name.Space,
		Local: start.Name.Local,
		Attrs: convertAttrs(start.Attr),
	}
	var textBuf strings.Builder
	for {
		tok, err := sr.dec.Token()
		if err != nil {
			return node, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			child, err := sr.readElement(t)
			if err != nil {
				return node, err
			}
			node.Children = append(node.Children, child)
		case xml.CharData:
			textBuf.Write(t)
		case xml.EndElement:
			node.Text = textBuf.String()
			return node, nil
		case xml.Comment:
			return node, fmt.Errorf(core.Tr("%w: 不允许的 XML 注释", "%w: disallowed XML comment"), errRestrictedXML)
		case xml.Directive:
			return node, fmt.Errorf(core.Tr("%w: 不允许的 DTD/指令", "%w: disallowed DTD/directive"), errRestrictedXML)
		case xml.ProcInst:
			return node, fmt.Errorf(core.Tr("%w: 不允许的处理指令 <?%s?>", "%w: disallowed processing instruction <?%s?>"), errRestrictedXML, t.Target)
		}
	}
}

// --- XML encoding helpers ---

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func buildStreamOpen(from, to, id, lang string) string {
	var b strings.Builder
	b.WriteString("<?xml version='1.0'?>")
	b.WriteString("<stream:stream")
	if from != "" {
		fmt.Fprintf(&b, " from='%s'", xmlEscape(from))
	}
	if to != "" {
		fmt.Fprintf(&b, " to='%s'", xmlEscape(to))
	}
	if id != "" {
		fmt.Fprintf(&b, " id='%s'", xmlEscape(id))
	}
	if lang == "" {
		lang = DefaultLang
	}
	fmt.Fprintf(&b, " version='1.0' xml:lang='%s' xmlns='%s' xmlns:stream='%s'>",
		xmlEscape(lang), NSClient, NSStreams)
	return b.String()
}

func buildStreamError(condition, text string) string {
	var b strings.Builder
	b.WriteString("<stream:error>")
	fmt.Fprintf(&b, "<%s xmlns='%s'/>", xmlEscape(condition), NSStreamErr)
	if text != "" {
		fmt.Fprintf(&b, "<text xmlns='%s' xml:lang='en'>%s</text>", NSStreamErr, xmlEscape(text))
	}
	b.WriteString("</stream:error></stream:stream>")
	return b.String()
}

func buildStanzaError(kind, from, to, id, errType, condition, text string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<%s", kind)
	if from != "" {
		fmt.Fprintf(&b, " from='%s'", xmlEscape(from))
	}
	if to != "" {
		fmt.Fprintf(&b, " to='%s'", xmlEscape(to))
	}
	if id != "" {
		fmt.Fprintf(&b, " id='%s'", xmlEscape(id))
	}
	fmt.Fprintf(&b, " type='error'><error type='%s'><%s xmlns='%s'/>",
		xmlEscape(errType), xmlEscape(condition), NSStanzaErr)
	if text != "" {
		fmt.Fprintf(&b, "<text xmlns='%s' xml:lang='en'>%s</text>", NSStanzaErr, xmlEscape(text))
	}
	fmt.Fprintf(&b, "</error></%s>", kind)
	return b.String()
}

func buildSASLFailure(condition, text string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<failure xmlns='%s'><%s/>", NSSASL, xmlEscape(condition))
	if text != "" {
		fmt.Fprintf(&b, "<text xml:lang='en'>%s</text>", xmlEscape(text))
	}
	b.WriteString("</failure>")
	return b.String()
}

// SerializeElement serializes an XMLElement back to well-formed XML for forwarding.
func SerializeElement(e *XMLElement, overrideFrom, overrideTo string) string {
	if e == nil {
		return ""
	}
	var b strings.Builder
	writeElement(&b, e, true, overrideFrom, overrideTo)
	return b.String()
}

func writeElement(b *strings.Builder, e *XMLElement, isRoot bool, overrideFrom, overrideTo string) {
	b.WriteByte('<')
	b.WriteString(e.Local)
	wroteFrom, wroteTo := false, false
	wroteDefaultNS := false
	for _, a := range e.Attrs {
		if a.Name == "xmlns" && a.Space == "" {
			// Skip redundant default jabber:client xmlns at stanza root if already on stream.
			if isRoot && a.Value == NSClient {
				continue
			}
			wroteDefaultNS = true
			fmt.Fprintf(b, " xmlns='%s'", xmlEscape(a.Value))
			continue
		}
		if a.Space == "xmlns" {
			fmt.Fprintf(b, " xmlns:%s='%s'", a.Name, xmlEscape(a.Value))
			continue
		}
		if isRoot && a.Name == "from" && overrideFrom != "" {
			fmt.Fprintf(b, " from='%s'", xmlEscape(overrideFrom))
			wroteFrom = true
			continue
		}
		if isRoot && a.Name == "to" && overrideTo != "" {
			fmt.Fprintf(b, " to='%s'", xmlEscape(overrideTo))
			wroteTo = true
			continue
		}
		if a.Space == "http://www.w3.org/XML/1998/namespace" {
			fmt.Fprintf(b, " xml:%s='%s'", a.Name, xmlEscape(a.Value))
			continue
		}
		fmt.Fprintf(b, " %s='%s'", a.Name, xmlEscape(a.Value))
	}
	if !isRoot && !wroteDefaultNS && e.Space != "" && e.Space != NSClient {
		fmt.Fprintf(b, " xmlns='%s'", xmlEscape(e.Space))
	}
	if isRoot && overrideFrom != "" && !wroteFrom {
		fmt.Fprintf(b, " from='%s'", xmlEscape(overrideFrom))
	}
	if isRoot && overrideTo != "" && !wroteTo {
		fmt.Fprintf(b, " to='%s'", xmlEscape(overrideTo))
	}
	if len(e.Children) == 0 && e.Text == "" {
		b.WriteString("/>")
		return
	}
	b.WriteByte('>')
	if e.Text != "" {
		b.WriteString(xmlEscape(e.Text))
	}
	for _, c := range e.Children {
		writeElement(b, c, false, "", "")
	}
	b.WriteString("</")
	b.WriteString(e.Local)
	b.WriteByte('>')
}

// --- JID helpers ---

func splitJID(jid string) (local, domain, resource string) {
	jid = strings.TrimSpace(jid)
	if idx := strings.IndexByte(jid, '/'); idx >= 0 {
		resource = jid[idx+1:]
		jid = jid[:idx]
	}
	if idx := strings.IndexByte(jid, '@'); idx >= 0 {
		local = strings.ToLower(jid[:idx])
		domain = strings.ToLower(jid[idx+1:])
	} else {
		domain = strings.ToLower(jid)
	}
	return local, domain, resource
}

func bareJID(jid string) string {
	l, d, _ := splitJID(jid)
	if l == "" {
		return d
	}
	return l + "@" + d
}

func fullJID(local, domain, resource string) string {
	base := strings.ToLower(local) + "@" + strings.ToLower(domain)
	if resource == "" {
		return base
	}
	return base + "/" + resource
}

func isValidRosterJID(jid string) bool {
	l, d, _ := splitJID(jid)
	return l != "" && d != "" && !strings.ContainsAny(jid, " \t\r\n")
}
