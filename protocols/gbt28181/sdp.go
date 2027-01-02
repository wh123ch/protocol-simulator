package gbt28181

import (
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
	"protosim/core/rtp"
)

// GBSDP holds parsed RFC 8866 SDP fields plus GB/T 28181 extensions (y=, f=, u=, a=setup).
type GBSDP struct {
	OriginUser  string
	SessionName string // "Play" | "Playback" | "Download" | "Talk"
	URI         string // u=<channelId>:0 (Playback/Download)
	IP          string
	Port        int
	Proto       string // "RTP/AVP" | "TCP/RTP/AVP"
	PayloadType uint8
	Direction   string // "recvonly" | "sendonly" | "sendrecv"
	Setup       string // "passive" | "active"
	Connection  string // "new" | "existing"
	StartTime   string
	EndTime     string
	SSRC        string // y=<10-digit decimal>
	MediaSpec   string // f=v/2/6/25/1/4000a/6/8/1
	Formats     []string
}

// ParseGBSDP parses standard SDP lines using core/rtp.ParseSDP (zero modification)
// and extracts GB/T 28181 extension lines y=, f=, and u=.
func ParseGBSDP(raw string) (*GBSDP, error) {
	sd, err := rtp.ParseSDP(raw)
	if err != nil {
		return nil, err
	}
	out := &GBSDP{
		OriginUser:  sd.Origin.Username,
		SessionName: sd.Name,
		StartTime:   sd.Timing.Start,
		EndTime:     sd.Timing.Stop,
		PayloadType: 96,
	}
	if sd.Connection != nil {
		out.IP = sd.Connection.Address
	}
	if len(sd.Media) > 0 {
		m := sd.Media[0]
		out.Port = m.Port
		out.Proto = m.Proto
		out.Formats = append([]string(nil), m.Formats...)
		if m.Connection != nil && m.Connection.Address != "" {
			out.IP = m.Connection.Address
		}
		if pt, ok := m.FirstPayloadType(); ok {
			out.PayloadType = pt
		}
		out.Direction = m.Direction()
		if v, ok := m.Attr("setup"); ok {
			out.Setup = strings.ToLower(strings.TrimSpace(v))
		}
		if v, ok := m.Attr("connection"); ok {
			out.Connection = strings.ToLower(strings.TrimSpace(v))
		}
	}
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	for _, line := range strings.Split(norm, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "y="):
			out.SSRC = strings.TrimSpace(line[2:])
		case strings.HasPrefix(line, "f="):
			out.MediaSpec = strings.TrimSpace(line[2:])
		case strings.HasPrefix(line, "u="):
			out.URI = strings.TrimSpace(line[2:])
		}
	}
	return out, nil
}

// IsTCP reports whether the SDP negotiates TCP/RTP/AVP (RFC 4571).
func (g *GBSDP) IsTCP() bool {
	return strings.Contains(strings.ToUpper(g.Proto), "TCP")
}

// SSRCNumber parses the 10-digit decimal y= value into a uint32 RTP SSRC.
func (g *GBSDP) SSRCNumber() uint32 {
	v, err := strconv.ParseUint(strings.TrimSpace(g.SSRC), 10, 32)
	if err != nil {
		return 0
	}
	return uint32(v)
}

// Marshal serializes a GB/T 28181 SDP including y=, f=, and optional u=/a=setup lines.
func (g *GBSDP) Marshal() string {
	originUser := g.OriginUser
	if originUser == "" {
		originUser = DefaultServerID
	}
	ip := g.IP
	if ip == "" || ip == "0.0.0.0" {
		ip = "127.0.0.1"
	}
	sessionName := g.SessionName
	if sessionName == "" {
		sessionName = "Play"
	}
	proto := g.Proto
	if proto == "" {
		proto = "RTP/AVP"
	}
	formats := g.Formats
	if len(formats) == 0 {
		formats = []string{"96", "98", "97"}
	}
	tStart, tEnd := g.StartTime, g.EndTime
	if tStart == "" {
		tStart = "0"
	}
	if tEnd == "" {
		tEnd = "0"
	}
	dir := g.Direction
	if dir == "" {
		dir = "recvonly"
	}

	var sb strings.Builder
	sb.WriteString("v=0\r\n")
	sb.WriteString(fmt.Sprintf("o=%s 0 0 IN IP4 %s\r\n", originUser, ip))
	sb.WriteString(fmt.Sprintf("s=%s\r\n", sessionName))
	if g.URI != "" {
		sb.WriteString(fmt.Sprintf("u=%s\r\n", g.URI))
	}
	sb.WriteString(fmt.Sprintf("c=IN IP4 %s\r\n", ip))
	sb.WriteString(fmt.Sprintf("t=%s %s\r\n", tStart, tEnd))
	sb.WriteString(fmt.Sprintf("m=video %d %s %s\r\n", g.Port, proto, strings.Join(formats, " ")))
	sb.WriteString(fmt.Sprintf("a=%s\r\n", dir))
	sb.WriteString("a=rtpmap:96 PS/90000\r\n")
	sb.WriteString("a=rtpmap:98 H264/90000\r\n")
	sb.WriteString("a=rtpmap:97 MPEG4/90000\r\n")
	if strings.Contains(strings.ToUpper(proto), "TCP") {
		setup := g.Setup
		if setup == "" {
			setup = "passive"
		}
		sb.WriteString(fmt.Sprintf("a=setup:%s\r\n", setup))
		conn := g.Connection
		if conn == "" {
			conn = "new"
		}
		sb.WriteString(fmt.Sprintf("a=connection:%s\r\n", conn))
	}
	if g.SSRC != "" {
		sb.WriteString(fmt.Sprintf("y=%s\r\n", g.SSRC))
	}
	if g.MediaSpec != "" {
		sb.WriteString(fmt.Sprintf("f=%s\r\n", g.MediaSpec))
	}
	return sb.String()
}

// FormatGBSSRC builds a GB/T 28181 10-digit SSRC string.
// live=true sets prefix '0' (Play); live=false sets prefix '1' (Playback).
func FormatGBSSRC(realm string, seq uint32, live bool) string {
	prefix := "0"
	if !live {
		prefix = "1"
	}
	mid := "00000"
	if len(realm) >= 8 {
		mid = realm[3:8]
	} else if len(realm) >= 5 {
		mid = realm[:5]
	}
	return fmt.Sprintf("%s%s%04d", prefix, mid, seq%10000)
}

// FormatMediaSpec builds a GB/T 28181 f= line (e.g. f=v/2/6/25/1/4000a/6/8/1).
// videoCodec: 2=H.264, res: 6=1080p/2=CIF, fps: e.g. 10/25, brType: 1=CBR, kbps: e.g. 1024.
func FormatMediaSpec(videoCodec, res, fps, brType, kbps int) string {
	if videoCodec <= 0 {
		videoCodec = 2
	}
	if res <= 0 {
		res = 2
	}
	if fps <= 0 {
		fps = 10
	}
	if brType <= 0 {
		brType = 1
	}
	if kbps <= 0 {
		kbps = 1024
	}
	return fmt.Sprintf("v/%d/%d/%d/%d/%da///", videoCodec, res, fps, brType, kbps)
}

// DescribeGBSDP summarizes GB/T 28181 SDP attributes for log inspection.
func DescribeGBSDP(raw string) ([]core.FieldDetail, error) {
	gs, err := ParseGBSDP(raw)
	if err != nil {
		return nil, err
	}
	fields := []core.FieldDetail{
		{Name: "SDP.s", Raw: gs.SessionName, Value: gs.SessionName},
		{Name: "SDP.m", Raw: fmt.Sprintf("%s:%d", gs.Proto, gs.Port), Value: fmt.Sprintf("video %d %s %s", gs.Port, gs.Proto, strings.Join(gs.Formats, " "))},
	}
	if gs.IP != "" {
		fields = append(fields, core.FieldDetail{Name: "SDP.c", Raw: gs.IP, Value: "IN IP4 " + gs.IP})
	}
	if gs.URI != "" {
		fields = append(fields, core.FieldDetail{Name: "SDP.u", Raw: gs.URI, Value: gs.URI})
	}
	if gs.Setup != "" {
		fields = append(fields, core.FieldDetail{Name: "SDP.setup", Raw: gs.Setup, Value: gs.Setup})
	}
	if gs.SSRC != "" {
		fields = append(fields, core.FieldDetail{Name: "SDP.y (SSRC)", Raw: gs.SSRC, Value: fmt.Sprintf("SSRC=%s (uint32=%d)", gs.SSRC, gs.SSRCNumber())})
	}
	if gs.MediaSpec != "" {
		fields = append(fields, core.FieldDetail{Name: "SDP.f", Raw: gs.MediaSpec, Value: gs.MediaSpec})
	}
	return fields, nil
}
