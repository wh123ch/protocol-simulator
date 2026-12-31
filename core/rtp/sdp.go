package rtp

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"protosim/core"
)

// Attribute is an SDP "a=<key>" or "a=<key>:<value>" attribute line.
type Attribute struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Connection is an SDP "c=<nettype> <addrtype> <connection-address>" line.
type Connection struct {
	NetType  string `json:"netType"`
	AddrType string `json:"addrType"`
	Address  string `json:"address"`
}

// Bandwidth is an SDP "b=<bwtype>:<bandwidth>" line.
type Bandwidth struct {
	Type  string `json:"type"`
	Value int    `json:"value"`
}

// Origin is an SDP "o=" line.
type Origin struct {
	Username       string `json:"username"`
	SessionID      string `json:"sessionId"`
	SessionVersion string `json:"sessionVersion"`
	NetType        string `json:"netType"`
	AddrType       string `json:"addrType"`
	Address        string `json:"address"`
}

// Timing is an SDP "t=<start> <stop>" line.
type Timing struct {
	Start string `json:"start"`
	Stop  string `json:"stop"`
}

// MediaDescription represents one SDP "m=" section (RFC 8866 §5.14).
type MediaDescription struct {
	Media      string      `json:"media"` // "video" | "audio"
	Port       int         `json:"port"`
	Proto      string      `json:"proto"` // "RTP/AVP"
	Formats    []string    `json:"formats"`
	Connection *Connection `json:"connection,omitempty"`
	Bandwidth  []Bandwidth `json:"bandwidth,omitempty"`
	Attributes []Attribute `json:"attributes,omitempty"`
}

// SessionDescription represents an RFC 8866 SDP session description.
type SessionDescription struct {
	Version    int                 `json:"version"`
	Origin     Origin              `json:"origin"`
	Name       string              `json:"name"`
	Info       string              `json:"info,omitempty"`
	Connection *Connection         `json:"connection,omitempty"`
	Bandwidth  []Bandwidth         `json:"bandwidth,omitempty"`
	Timing     Timing              `json:"timing"`
	Attributes []Attribute         `json:"attributes,omitempty"`
	Media      []*MediaDescription `json:"media,omitempty"`
}

// Attr returns the first matching attribute value (case-insensitive).
func (sd *SessionDescription) Attr(key string) (string, bool) {
	for _, a := range sd.Attributes {
		if strings.EqualFold(a.Key, key) {
			return a.Value, true
		}
	}
	return "", false
}

// Control returns session-level a=control value, if any.
func (sd *SessionDescription) Control() string {
	v, _ := sd.Attr("control")
	return v
}

// Range returns session-level a=range value, if any.
func (sd *SessionDescription) Range() string {
	v, _ := sd.Attr("range")
	return v
}

// ETag returns session-level a=etag value, if any.
func (sd *SessionDescription) ETag() string {
	v, _ := sd.Attr("etag")
	return v
}

// Attr returns the first matching media attribute value (case-insensitive).
func (md *MediaDescription) Attr(key string) (string, bool) {
	for _, a := range md.Attributes {
		if strings.EqualFold(a.Key, key) {
			return a.Value, true
		}
	}
	return "", false
}

// Control returns the media-level a=control URI.
func (md *MediaDescription) Control() string {
	v, _ := md.Attr("control")
	return v
}

// Direction returns sendrecv/sendonly/recvonly/inactive (defaults to sendrecv).
func (md *MediaDescription) Direction() string {
	for _, d := range []string{"sendrecv", "sendonly", "recvonly", "inactive"} {
		if _, ok := md.Attr(d); ok {
			return d
		}
	}
	return "sendrecv"
}

// FirstPayloadType returns the first integer format PT on the m= line.
func (md *MediaDescription) FirstPayloadType() (uint8, bool) {
	if len(md.Formats) == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(md.Formats[0])
	if err != nil || n < 0 || n > 127 {
		return 0, false
	}
	return uint8(n), true
}

// RTPMap parses a=rtpmap:<pt> <encoding>/<clock>[/<channels>] for the given payload type.
func (md *MediaDescription) RTPMap(pt int) (encoding string, clock int, channels int, ok bool) {
	prefix := strconv.Itoa(pt) + " "
	for _, a := range md.Attributes {
		if !strings.EqualFold(a.Key, "rtpmap") {
			continue
		}
		if !strings.HasPrefix(a.Value, prefix) {
			continue
		}
		spec := strings.TrimSpace(a.Value[len(prefix):])
		parts := strings.Split(spec, "/")
		if len(parts) < 2 {
			continue
		}
		c, err := strconv.Atoi(parts[1])
		if err != nil {
			continue
		}
		ch := 1
		if len(parts) >= 3 {
			if n, cerr := strconv.Atoi(parts[2]); cerr == nil && n > 0 {
				ch = n
			}
		}
		return parts[0], c, ch, true
	}
	// Static RFC 3551 fallback for PT 0 and 8.
	switch pt {
	case int(PTPCMU):
		return "PCMU", 8000, 1, true
	case int(PTPCMA):
		return "PCMA", 8000, 1, true
	case int(PTJPEG):
		return "JPEG", 90000, 1, true
	}
	return "", 0, 0, false
}

// FMTP parses a=fmtp:<pt> key=value; ... parameters (preserving Base64 '=' padding).
func (md *MediaDescription) FMTP(pt int) map[string]string {
	prefix := strconv.Itoa(pt) + " "
	out := make(map[string]string)
	for _, a := range md.Attributes {
		if !strings.EqualFold(a.Key, "fmtp") || !strings.HasPrefix(a.Value, prefix) {
			continue
		}
		params := strings.TrimSpace(a.Value[len(prefix):])
		for _, tok := range strings.Split(params, ";") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			kv := strings.SplitN(tok, "=", 2)
			if len(kv) == 2 {
				out[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
			} else {
				out[strings.ToLower(tok)] = ""
			}
		}
		break
	}
	return out
}

// SpropParameterSets Base64-decodes H.264 sprop-parameter-sets from a=fmtp:<pt>.
func (md *MediaDescription) SpropParameterSets(pt int) [][]byte {
	fm := md.FMTP(pt)
	raw := fm["sprop-parameter-sets"]
	if raw == "" {
		return nil
	}
	var out [][]byte
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if b, err := base64.StdEncoding.DecodeString(part); err == nil && len(b) > 0 {
			out = append(out, b)
		} else if b, err := base64.RawStdEncoding.DecodeString(part); err == nil && len(b) > 0 {
			out = append(out, b)
		}
	}
	return out
}

// FrameRate returns parsed a=framerate value for video tracks.
func (md *MediaDescription) FrameRate() float64 {
	v, ok := md.Attr("framerate")
	if !ok {
		return 0
	}
	f, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
	return f
}

// PTime returns parsed a=ptime value (ms) for audio tracks.
func (md *MediaDescription) PTime() int {
	v, ok := md.Attr("ptime")
	if !ok {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(v))
	return n
}

// Marshal serializes sd in strict RFC 8866 line order using CRLF terminators.
func (sd *SessionDescription) Marshal() string {
	var sb strings.Builder
	write := func(k, v string) {
		sb.WriteString(k)
		sb.WriteByte('=')
		sb.WriteString(v)
		sb.WriteString("\r\n")
	}

	write("v", strconv.Itoa(sd.Version))
	o := sd.Origin
	if o.Username == "" {
		o.Username = "-"
	}
	if o.SessionID == "" {
		o.SessionID = "1"
	}
	if o.SessionVersion == "" {
		o.SessionVersion = "1"
	}
	if o.NetType == "" {
		o.NetType = "IN"
	}
	if o.AddrType == "" {
		o.AddrType = "IP4"
	}
	if o.Address == "" {
		o.Address = "127.0.0.1"
	}
	write("o", fmt.Sprintf("%s %s %s %s %s %s", o.Username, o.SessionID, o.SessionVersion, o.NetType, o.AddrType, o.Address))
	sName := sd.Name
	if sName == "" {
		sName = "-"
	}
	write("s", sName)
	if sd.Info != "" {
		write("i", sd.Info)
	}
	if sd.Connection != nil {
		write("c", fmt.Sprintf("%s %s %s", sd.Connection.NetType, sd.Connection.AddrType, sd.Connection.Address))
	}
	for _, bw := range sd.Bandwidth {
		write("b", fmt.Sprintf("%s:%d", bw.Type, bw.Value))
	}
	ts, te := sd.Timing.Start, sd.Timing.Stop
	if ts == "" {
		ts = "0"
	}
	if te == "" {
		te = "0"
	}
	write("t", ts+" "+te)
	for _, a := range sd.Attributes {
		if a.Value == "" {
			write("a", a.Key)
		} else {
			write("a", a.Key+":"+a.Value)
		}
	}
	for _, m := range sd.Media {
		proto := m.Proto
		if proto == "" {
			proto = "RTP/AVP"
		}
		write("m", fmt.Sprintf("%s %d %s %s", m.Media, m.Port, proto, strings.Join(m.Formats, " ")))
		if m.Connection != nil {
			write("c", fmt.Sprintf("%s %s %s", m.Connection.NetType, m.Connection.AddrType, m.Connection.Address))
		}
		for _, bw := range m.Bandwidth {
			write("b", fmt.Sprintf("%s:%d", bw.Type, bw.Value))
		}
		for _, a := range m.Attributes {
			if a.Value == "" {
				write("a", a.Key)
			} else {
				write("a", a.Key+":"+a.Value)
			}
		}
	}
	return sb.String()
}

// ParseSDP parses an RFC 8866 session description (accepts CRLF or LF).
func ParseSDP(raw string) (*SessionDescription, error) {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	lines := strings.Split(norm, "\n")

	sd := &SessionDescription{
		Version: -1,
		Timing:  Timing{Start: "0", Stop: "0"},
	}
	var cur *MediaDescription
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) < 2 || line[1] != '=' {
			return nil, fmt.Errorf(core.Tr("非法 SDP 行: %q", "Invalid SDP line: %q"), line)
		}
		typ := line[0]
		val := line[2:]
		switch typ {
		case 'v':
			v, err := strconv.Atoi(val)
			if err != nil {
				return nil, fmt.Errorf(core.Tr("非法 SDP 版本: %q", "Invalid SDP version: %q"), val)
			}
			sd.Version = v
		case 'o':
			f := strings.Fields(val)
			if len(f) < 6 {
				return nil, fmt.Errorf(core.Tr("非法 SDP o= 行: %q", "Invalid SDP o= line: %q"), val)
			}
			sd.Origin = Origin{
				Username: f[0], SessionID: f[1], SessionVersion: f[2],
				NetType: f[3], AddrType: f[4], Address: f[5],
			}
		case 's':
			sd.Name = val
		case 'i':
			if cur == nil {
				sd.Info = val
			}
		case 'c':
			f := strings.Fields(val)
			if len(f) < 3 {
				return nil, fmt.Errorf(core.Tr("非法 SDP c= 行: %q", "Invalid SDP c= line: %q"), val)
			}
			c := &Connection{NetType: f[0], AddrType: f[1], Address: f[2]}
			if cur == nil {
				sd.Connection = c
			} else {
				cur.Connection = c
			}
		case 'b':
			kv := strings.SplitN(val, ":", 2)
			if len(kv) == 2 {
				n, _ := strconv.Atoi(strings.TrimSpace(kv[1]))
				bw := Bandwidth{Type: kv[0], Value: n}
				if cur == nil {
					sd.Bandwidth = append(sd.Bandwidth, bw)
				} else {
					cur.Bandwidth = append(cur.Bandwidth, bw)
				}
			}
		case 't':
			f := strings.Fields(val)
			if len(f) >= 2 {
				sd.Timing = Timing{Start: f[0], Stop: f[1]}
			}
		case 'm':
			f := strings.Fields(val)
			if len(f) < 4 {
				return nil, fmt.Errorf(core.Tr("非法 SDP m= 行: %q", "Invalid SDP m= line: %q"), val)
			}
			port, err := strconv.Atoi(f[1])
			if err != nil {
				return nil, fmt.Errorf(core.Tr("非法 SDP 媒体端口: %q", "Invalid SDP media port: %q"), f[1])
			}
			cur = &MediaDescription{
				Media:   strings.ToLower(f[0]),
				Port:    port,
				Proto:   f[2],
				Formats: append([]string(nil), f[3:]...),
			}
			sd.Media = append(sd.Media, cur)
		case 'a':
			var attr Attribute
			if idx := strings.IndexByte(val, ':'); idx >= 0 {
				attr = Attribute{Key: val[:idx], Value: val[idx+1:]}
			} else {
				attr = Attribute{Key: val}
			}
			if cur == nil {
				sd.Attributes = append(sd.Attributes, attr)
			} else {
				cur.Attributes = append(cur.Attributes, attr)
			}
		}
	}
	if sd.Version != 0 {
		return nil, fmt.Errorf(core.Tr("SDP 必须包含 v=0 (当前 v=%d)", "SDP must specify v=0 (got v=%d)"), sd.Version)
	}
	return sd, nil
}

// ResolveControlURL resolves an SDP a=control attribute against baseURI per
// RFC 2326 Appendix C.1.1 / RFC 3986.
func ResolveControlURL(baseURI, control string) string {
	control = strings.TrimSpace(control)
	if control == "" || control == "*" {
		return baseURI
	}
	lc := strings.ToLower(control)
	if strings.HasPrefix(lc, "rtsp://") || strings.HasPrefix(lc, "rtsps://") {
		return control
	}
	base, err := url.Parse(baseURI)
	if err != nil {
		return strings.TrimRight(baseURI, "/") + "/" + strings.TrimLeft(control, "/")
	}
	ref, err := url.Parse(control)
	if err != nil {
		return strings.TrimRight(baseURI, "/") + "/" + strings.TrimLeft(control, "/")
	}
	return base.ResolveReference(ref).String()
}

// BuildH264VideoMedia constructs an RFC 6184 H.264 m=video section.
func BuildH264VideoMedia(pt int, control string, fps int, kbps int, packetizationMode int, sps, pps []byte) *MediaDescription {
	md := &MediaDescription{
		Media:   "video",
		Port:    0,
		Proto:   "RTP/AVP",
		Formats: []string{strconv.Itoa(pt)},
	}
	if kbps > 0 {
		md.Bandwidth = append(md.Bandwidth, Bandwidth{Type: "AS", Value: kbps})
	}
	md.Attributes = append(md.Attributes, Attribute{Key: "rtpmap", Value: fmt.Sprintf("%d H264/90000", pt)})
	var fmtpParts []string
	fmtpParts = append(fmtpParts, fmt.Sprintf("packetization-mode=%d", packetizationMode))
	if pl := ExtractProfileLevelID(sps); pl != "" {
		fmtpParts = append(fmtpParts, "profile-level-id="+pl)
	}
	if len(sps) > 0 && len(pps) > 0 {
		sprop := base64.StdEncoding.EncodeToString(sps) + "," + base64.StdEncoding.EncodeToString(pps)
		fmtpParts = append(fmtpParts, "sprop-parameter-sets="+sprop)
	}
	md.Attributes = append(md.Attributes, Attribute{Key: "fmtp", Value: fmt.Sprintf("%d %s", pt, strings.Join(fmtpParts, "; "))})
	if fps > 0 {
		md.Attributes = append(md.Attributes, Attribute{Key: "framerate", Value: strconv.Itoa(fps)})
	}
	if control != "" {
		md.Attributes = append(md.Attributes, Attribute{Key: "control", Value: control})
	}
	return md
}

// BuildG711AudioMedia constructs an RFC 3551 PCMU (PT=0) or PCMA (PT=8) m=audio section.
func BuildG711AudioMedia(pt uint8, control string, ptimeMs int) *MediaDescription {
	enc := "PCMU"
	if pt == PTPCMA {
		enc = "PCMA"
	}
	if ptimeMs <= 0 {
		ptimeMs = 20
	}
	md := &MediaDescription{
		Media:     "audio",
		Port:      0,
		Proto:     "RTP/AVP",
		Formats:   []string{strconv.Itoa(int(pt))},
		Bandwidth: []Bandwidth{{Type: "AS", Value: 64}},
		Attributes: []Attribute{
			{Key: "rtpmap", Value: fmt.Sprintf("%d %s/8000", pt, enc)},
			{Key: "ptime", Value: strconv.Itoa(ptimeMs)},
		},
	}
	if control != "" {
		md.Attributes = append(md.Attributes, Attribute{Key: "control", Value: control})
	}
	return md
}

// FormatMediaSummary returns a compact human-readable description of a track.
func FormatMediaSummary(md *MediaDescription) string {
	pt, ok := md.FirstPayloadType()
	if !ok {
		return md.Media
	}
	enc, clk, _, rok := md.RTPMap(int(pt))
	if !rok {
		return fmt.Sprintf("%s PT=%d", md.Media, pt)
	}
	return fmt.Sprintf("%s %s/%d (PT=%d)", md.Media, enc, clk, pt)
}

// ValidateSDP checks basic RFC 8866 required fields for RTSP ANNOUNCE/DESCRIBE.
func ValidateSDP(raw string) (*SessionDescription, error) {
	sd, err := ParseSDP(raw)
	if err != nil {
		return nil, err
	}
	if len(sd.Media) == 0 {
		return nil, errors.New(core.Tr("SDP 未包含任何 m= 媒体轨道", "SDP contains no m= media tracks"))
	}
	return sd, nil
}
