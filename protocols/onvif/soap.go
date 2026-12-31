package onvif

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Verified ONVIF / SOAP / WS-* namespaces from local WSDL/XSD (ver 26.12).
const (
	NSSOAP12 = "http://www.w3.org/2003/05/soap-envelope"
	NSTDS    = "http://www.onvif.org/ver10/device/wsdl"
	NSTRT    = "http://www.onvif.org/ver10/media/wsdl"
	NSTPTZ   = "http://www.onvif.org/ver20/ptz/wsdl"
	NSTEV    = "http://www.onvif.org/ver10/events/wsdl"
	NSTT     = "http://www.onvif.org/ver10/schema"
	NSDN     = "http://www.onvif.org/ver10/network/wsdl"
	NSTER    = "http://www.onvif.org/ver10/error"
	NSWSA    = "http://www.w3.org/2005/08/addressing"
	NSWSD    = "http://schemas.xmlsoap.org/ws/2005/04/discovery"
	NSWSNT   = "http://docs.oasis-open.org/wsn/b-2"
	NSWSTOP  = "http://docs.oasis-open.org/wsn/t-1"
	NSWSSE   = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
	NSWSU    = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"

	// SOAP actions (exact strings verified against local WSDLs).
	ActionGetSystemDateAndTime          = NSTDS + "/GetSystemDateAndTime"
	ActionGetDeviceInformation          = NSTDS + "/GetDeviceInformation"
	ActionGetCapabilities               = NSTDS + "/GetCapabilities"
	ActionGetServices                   = NSTDS + "/GetServices"
	ActionGetNetworkInterfaces          = NSTDS + "/GetNetworkInterfaces"
	ActionSystemReboot                  = NSTDS + "/SystemReboot"
	ActionGetProfiles                   = NSTRT + "/GetProfiles"
	ActionGetVideoSources               = NSTRT + "/GetVideoSources"
	ActionGetVideoSourcesWSDLTypo       = "http://www.onvif.org/ver10/media/wsdlGetVideoSources/"
	ActionGetVideoEncoderConfigurations = NSTRT + "/GetVideoEncoderConfigurations"
	ActionGetStreamUri                  = NSTRT + "/GetStreamUri"
	ActionGetSnapshotUri                = NSTRT + "/GetSnapshotUri"
	ActionPTZGetStatus                  = NSTPTZ + "/GetStatus"
	ActionPTZContinuousMove             = NSTPTZ + "/ContinuousMove"
	ActionPTZRelativeMove               = NSTPTZ + "/RelativeMove"
	ActionPTZStop                       = NSTPTZ + "/Stop"
	ActionPTZGetPresets                 = NSTPTZ + "/GetPresets"
	ActionPTZSetPreset                  = NSTPTZ + "/SetPreset"
	ActionPTZGotoPreset                 = NSTPTZ + "/GotoPreset"
	ActionGetEventProperties            = NSTEV + "/EventPortType/GetEventPropertiesRequest"
	ActionCreatePullPointSubscription   = NSTEV + "/EventPortType/CreatePullPointSubscriptionRequest"
	ActionPullMessages                  = NSTEV + "/PullPointSubscription/PullMessagesRequest"

	// WS-Discovery actions.
	ActionWSDHello        = NSWSD + "/Hello"
	ActionWSDBye          = NSWSD + "/Bye"
	ActionWSDProbe        = NSWSD + "/Probe"
	ActionWSDProbeMatches = NSWSD + "/ProbeMatches"
	WSDToAddr             = "urn:schemas-xmlsoap-org:ws:2005:04:discovery"
	WSAReplyAnon          = "http://www.w3.org/2005/08/addressing/anonymous"
)

// XMLNode is a lightweight namespace-prefix-agnostic XML DOM element.
type XMLNode struct {
	Local    string
	Space    string
	Attrs    map[string]string
	Text     string
	Children []*XMLNode
}

func (n *XMLNode) Child(local string) *XMLNode {
	if n == nil {
		return nil
	}
	for _, c := range n.Children {
		if c.Local == local {
			return c
		}
	}
	return nil
}

func (n *XMLNode) ChildFold(local string) *XMLNode {
	if n == nil {
		return nil
	}
	for _, c := range n.Children {
		if strings.EqualFold(c.Local, local) {
			return c
		}
	}
	return nil
}

func (n *XMLNode) ChildList(local string) []*XMLNode {
	if n == nil {
		return nil
	}
	var out []*XMLNode
	for _, c := range n.Children {
		if c.Local == local {
			out = append(out, c)
		}
	}
	return out
}

func (n *XMLNode) ChildText(local string) string {
	c := n.Child(local)
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.Text)
}

func (n *XMLNode) Attr(local string) string {
	if n == nil || n.Attrs == nil {
		return ""
	}
	return n.Attrs[local]
}

// SOAPFault captures a decoded SOAP 1.2 Fault.
type SOAPFault struct {
	Code    string
	Subcode string
	Reason  string
	Detail  string
}

// ParsedSOAP holds decoded SOAP envelope metadata and body tree.
type ParsedSOAP struct {
	EnvelopeNS   string
	HeaderAction string
	MessageID    string
	RelatesTo    string
	To           string
	WSSE         *WSSEToken
	BodyNode     *XMLNode
	BodyAction   string
	Fault        *SOAPFault
}

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// ParseXMLTree decodes XML into a prefix-agnostic XMLNode tree.
func ParseXMLTree(raw []byte) (*XMLNode, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = false
	var stack []*XMLNode
	var root *XMLNode
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			attrs := make(map[string]string, len(t.Attr))
			for _, a := range t.Attr {
				attrs[a.Name.Local] = a.Value
			}
			node := &XMLNode{
				Local: t.Name.Local,
				Space: t.Name.Space,
				Attrs: attrs,
			}
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, node)
			} else if root == nil {
				root = node
			}
			stack = append(stack, node)
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].Text += string(t)
			}
		case xml.EndElement:
			if len(stack) > 0 {
				cur := stack[len(stack)-1]
				cur.Text = strings.TrimSpace(cur.Text)
				stack = stack[:len(stack)-1]
			}
		}
	}
	if root == nil {
		return nil, fmt.Errorf("empty XML document")
	}
	return root, nil
}

// ParseSOAPEnvelope parses a SOAP 1.1/1.2 XML message regardless of namespace prefix.
func ParseSOAPEnvelope(raw []byte) (*ParsedSOAP, error) {
	root, err := ParseXMLTree(raw)
	if err != nil {
		return nil, err
	}
	out := &ParsedSOAP{EnvelopeNS: root.Space}
	if root.Local != "Envelope" {
		return nil, fmt.Errorf("expected Envelope root element, got %s", root.Local)
	}
	if hdr := root.Child("Header"); hdr != nil {
		out.HeaderAction = hdr.ChildText("Action")
		out.MessageID = hdr.ChildText("MessageID")
		out.RelatesTo = hdr.ChildText("RelatesTo")
		out.To = hdr.ChildText("To")
		if sec := hdr.Child("Security"); sec != nil {
			if ut := sec.Child("UsernameToken"); ut != nil {
				pwNode := ut.Child("Password")
				tok := &WSSEToken{
					Username: ut.ChildText("Username"),
					NonceB64: ut.ChildText("Nonce"),
					Created:  ut.ChildText("Created"),
				}
				if pwNode != nil {
					tok.Password = strings.TrimSpace(pwNode.Text)
					tok.PasswordType = pwNode.Attr("Type")
				}
				out.WSSE = tok
			}
		}
	}
	if body := root.Child("Body"); body != nil && len(body.Children) > 0 {
		first := body.Children[0]
		out.BodyNode = first
		out.BodyAction = first.Local
		if first.Local == "Fault" {
			f := &SOAPFault{}
			if code := first.Child("Code"); code != nil {
				f.Code = code.ChildText("Value")
				if sub := code.Child("Subcode"); sub != nil {
					f.Subcode = sub.ChildText("Value")
				}
			} else if fc := first.ChildText("faultcode"); fc != "" {
				f.Code = fc
			}
			if reason := first.Child("Reason"); reason != nil {
				f.Reason = reason.ChildText("Text")
			} else if fs := first.ChildText("faultstring"); fs != "" {
				f.Reason = fs
			}
			if det := first.Child("Detail"); det != nil {
				if len(det.Children) > 0 {
					f.Detail = det.Children[0].Local
				} else {
					f.Detail = det.Text
				}
			}
			out.Fault = f
		}
	}
	return out, nil
}

// BuildSOAPEnvelope wraps headerXML and bodyXML inside a SOAP 1.2 Envelope declaring standard ONVIF namespaces.
func BuildSOAPEnvelope(headerXML, bodyXML string) []byte {
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	sb.WriteString(fmt.Sprintf(
		`<s:Envelope xmlns:s="%s" xmlns:wsa="%s" xmlns:tds="%s" xmlns:trt="%s" xmlns:tptz="%s" xmlns:tev="%s" xmlns:tt="%s" xmlns:wsnt="%s" xmlns:wstop="%s" xmlns:ter="%s">`,
		NSSOAP12, NSWSA, NSTDS, NSTRT, NSTPTZ, NSTEV, NSTT, NSWSNT, NSWSTOP, NSTER,
	))
	if strings.TrimSpace(headerXML) != "" {
		sb.WriteString(`<s:Header>`)
		sb.WriteString(headerXML)
		sb.WriteString(`</s:Header>`)
	}
	sb.WriteString(`<s:Body>`)
	sb.WriteString(bodyXML)
	sb.WriteString(`</s:Body></s:Envelope>`)
	return []byte(sb.String())
}

// BuildSOAPRequest builds a SOAP 1.2 request envelope with optional WS-Addressing Action and WS-Security header.
func BuildSOAPRequest(toAddr, action, wsseHeader, bodyXML string, withWSA bool) []byte {
	var hdr strings.Builder
	if withWSA && action != "" {
		hdr.WriteString(fmt.Sprintf(`<wsa:Action s:mustUnderstand="1">%s</wsa:Action>`, xmlEscape(action)))
		hdr.WriteString(fmt.Sprintf(`<wsa:MessageID>%s</wsa:MessageID>`, xmlEscape(randomDeviceUUID())))
		hdr.WriteString(fmt.Sprintf(`<wsa:ReplyTo><wsa:Address>%s</wsa:Address></wsa:ReplyTo>`, WSAReplyAnon))
		if toAddr != "" {
			hdr.WriteString(fmt.Sprintf(`<wsa:To s:mustUnderstand="1">%s</wsa:To>`, xmlEscape(toAddr)))
		}
	}
	if wsseHeader != "" {
		hdr.WriteString(wsseHeader)
	}
	return BuildSOAPEnvelope(hdr.String(), bodyXML)
}

// BuildSOAPResponse builds a SOAP 1.2 response envelope with optional wsa:Action and wsa:RelatesTo.
func BuildSOAPResponse(action, relatesTo, bodyXML string) []byte {
	var hdr strings.Builder
	if action != "" {
		hdr.WriteString(fmt.Sprintf(`<wsa:Action s:mustUnderstand="1">%s</wsa:Action>`, xmlEscape(action+"Response")))
	}
	if relatesTo != "" {
		hdr.WriteString(fmt.Sprintf(`<wsa:RelatesTo>%s</wsa:RelatesTo>`, xmlEscape(relatesTo)))
	}
	return BuildSOAPEnvelope(hdr.String(), bodyXML)
}

// BuildSOAPFault builds a SOAP 1.2 Fault response envelope.
func BuildSOAPFault(code, subcode, reason, detailXML string) []byte {
	if code == "" {
		code = "s:Sender"
	}
	if subcode == "" {
		subcode = "ter:InvalidArgVal"
	}
	sub := fmt.Sprintf(`<s:Subcode><s:Value>%s</s:Value></s:Subcode>`, xmlEscape(subcode))
	det := ""
	if strings.TrimSpace(detailXML) != "" {
		det = `<s:Detail>` + detailXML + `</s:Detail>`
	}
	body := fmt.Sprintf(
		`<s:Fault><s:Code><s:Value>%s</s:Value>%s</s:Code><s:Reason><s:Text xml:lang="en">%s</s:Text></s:Reason>%s</s:Fault>`,
		xmlEscape(code), sub, xmlEscape(reason), det,
	)
	return BuildSOAPEnvelope("", body)
}

var reContentTypeAction = regexp.MustCompile(`(?i)action\s*=\s*"([^"]+)"`)

// ExtractHTTPAction extracts the SOAP action from Content-Type (SOAP 1.2) or SOAPAction (SOAP 1.1 compat).
func ExtractHTTPAction(contentType, soapActionHdr string) string {
	if m := reContentTypeAction.FindStringSubmatch(contentType); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	if s := strings.Trim(strings.TrimSpace(soapActionHdr), `"`); s != "" {
		return s
	}
	return ""
}

// NormalizeAction resolves the canonical ONVIF action name from either the SOAP Body element
// or the HTTP/WSA Action header, including compatibility for the official media.wsdl
// "wsdlGetVideoSources/" typo (line 3000).
func NormalizeAction(bodyLocal, headerAction string) string {
	if bodyLocal != "" && bodyLocal != "Fault" {
		return bodyLocal
	}
	a := strings.TrimSpace(headerAction)
	if a == "" {
		return bodyLocal
	}
	// Handle official media.wsdl L3000 typo: ".../wsdlGetVideoSources/"
	if strings.Contains(a, "wsdlGetVideoSources") {
		return "GetVideoSources"
	}
	a = strings.TrimRight(a, "/")
	if idx := strings.LastIndex(a, "/"); idx >= 0 && idx < len(a)-1 {
		a = a[idx+1:]
	}
	a = strings.TrimSuffix(a, "Request")
	return a
}

var reISODur = regexp.MustCompile(`^P(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$`)

// ParseISODuration parses simple ISO-8601 durations like PT0S, PT2S, PT1M30S, PT60S.
func ParseISODuration(s string, fallback time.Duration) time.Duration {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	m := reISODur.FindStringSubmatch(s)
	if m == nil {
		return fallback
	}
	var total time.Duration
	if m[1] != "" {
		if h, err := strconv.Atoi(m[1]); err == nil {
			total += time.Duration(h) * time.Hour
		}
	}
	if m[2] != "" {
		if min, err := strconv.Atoi(m[2]); err == nil {
			total += time.Duration(min) * time.Minute
		}
	}
	if m[3] != "" {
		if sec, err := strconv.ParseFloat(m[3], 64); err == nil {
			total += time.Duration(sec * float64(time.Second))
		}
	}
	return total
}

// Minimal 5x7 ASCII bitmap glyphs for drawing clean status text onto PNG snapshots.
var font5x7 = map[rune][7]uint8{
	' ': {0, 0, 0, 0, 0, 0, 0},
	'-': {0, 0, 0, 0x1F, 0, 0, 0},
	':': {0, 0x04, 0x04, 0, 0x04, 0x04, 0},
	'.': {0, 0, 0, 0, 0, 0x04, 0x04},
	'/': {0x01, 0x02, 0x04, 0x04, 0x08, 0x10, 0},
	'=': {0, 0, 0x1F, 0, 0x1F, 0, 0},
	'+': {0, 0x04, 0x04, 0x1F, 0x04, 0x04, 0},
	'(': {0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02},
	')': {0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08},
	'0': {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E},
	'1': {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'2': {0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F},
	'3': {0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E},
	'4': {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02},
	'5': {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E},
	'6': {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E},
	'7': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08},
	'8': {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E},
	'9': {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
	'A': {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'B': {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E},
	'C': {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E},
	'D': {0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C},
	'E': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F},
	'F': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10},
	'G': {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F},
	'H': {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'I': {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'J': {0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C},
	'K': {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11},
	'L': {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F},
	'M': {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11},
	'N': {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11},
	'O': {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'P': {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10},
	'Q': {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D},
	'R': {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11},
	'S': {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E},
	'T': {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'U': {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'V': {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04},
	'W': {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11},
	'X': {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11},
	'Y': {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04},
	'Z': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F},
	'_': {0, 0, 0, 0, 0, 0, 0x1F},
}

func drawText(img *image.RGBA, x, y int, text string, col color.RGBA, scale int) {
	if scale < 1 {
		scale = 1
	}
	cx := x
	for _, r := range strings.ToUpper(text) {
		g, ok := font5x7[r]
		if !ok {
			g = font5x7['-']
		}
		for row := 0; row < 7; row++ {
			bits := g[row]
			for colIdx := 0; colIdx < 5; colIdx++ {
				if bits&(1<<(4-colIdx)) != 0 {
					for dy := 0; dy < scale; dy++ {
						for dx := 0; dx < scale; dx++ {
							img.SetRGBA(cx+colIdx*scale+dx, y+row*scale+dy, col)
						}
					}
				}
			}
		}
		cx += 6 * scale
	}
}

// GenerateSnapshotPNG creates a crisp synthetic camera test image showing SMPTE-style
// color bars, gridlines, a live PTZ crosshair, zoom rectangle, device label, and timestamp.
func GenerateSnapshotPNG(width, height int, label string, pan, tilt, zoom float64, ts time.Time) []byte {
	if width < 160 {
		width = 320
	}
	if height < 120 {
		height = 240
	}
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	bars := []color.RGBA{
		{200, 200, 200, 255},
		{200, 200, 24, 255},
		{24, 200, 200, 255},
		{24, 180, 40, 255},
		{200, 40, 200, 255},
		{200, 40, 40, 255},
		{30, 60, 200, 255},
	}
	for y := 0; y < height; y++ {
		shade := 1.0
		if y > height*3/4 {
			shade = 0.25
		} else if y%32 == 0 {
			shade = 0.85
		}
		for x := 0; x < width; x++ {
			b := bars[(x*len(bars))/width]
			r := uint8(float64(b.R) * shade)
			g := uint8(float64(b.G) * shade)
			bl := uint8(float64(b.B) * shade)
			if x%40 == 0 && y <= height*3/4 {
				r, g, bl = uint8(float64(r)*0.8), uint8(float64(g)*0.8), uint8(float64(bl)*0.8)
			}
			img.SetRGBA(x, y, color.RGBA{r, g, bl, 255})
		}
	}

	// Draw live PTZ crosshair mapped from pan [-1,1], tilt [-1,1].
	cx := int(math.Round((pan + 1) * 0.5 * float64(width-40))) + 20
	cy := int(math.Round((1 - tilt) * 0.5 * float64(height*3/4-20))) + 10
	ret := color.RGBA{255, 255, 255, 255}
	accent := color.RGBA{255, 80, 40, 255}
	boxR := int(26 - math.Max(0, math.Min(1, zoom))*18)
	if boxR < 8 {
		boxR = 8
	}
	for d := -boxR; d <= boxR; d++ {
		img.SetRGBA(cx+d, cy, ret)
		img.SetRGBA(cx, cy+d, ret)
		img.SetRGBA(cx+d, cy-boxR, accent)
		img.SetRGBA(cx+d, cy+boxR, accent)
		img.SetRGBA(cx-boxR, cy+d, accent)
		img.SetRGBA(cx+boxR, cy+d, accent)
	}

	// Overlay bar for OSD text.
	for y := height - 42; y < height; y++ {
		for x := 0; x < width; x++ {
			img.SetRGBA(x, y, color.RGBA{12, 18, 28, 255})
		}
	}
	white := color.RGBA{240, 248, 255, 255}
	amber := color.RGBA{255, 208, 80, 255}
	drawText(img, 8, height-34, fmt.Sprintf("%s  %s", label, ts.UTC().Format("2006-01-02 15:04:05")), white, 1)
	drawText(img, 8, height-18, fmt.Sprintf("PTZ P=%+.2f T=%+.2f Z=%.2f", pan, tilt, zoom), amber, 1)

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}
