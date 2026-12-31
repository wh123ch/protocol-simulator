package rtsp

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"protosim/core"
	"protosim/core/rtp"
)

func hexPreview(b []byte, limit int) string {
	if len(b) == 0 {
		return ""
	}
	if limit <= 0 {
		limit = 48
	}
	if len(b) > limit {
		return strings.ToUpper(hex.EncodeToString(b[:limit])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// RedactMessage returns a copy of m with sensitive auth headers masked for safe logging/RawHex.
func RedactMessage(m Message) Message {
	cp := m
	cp.Headers = make([]Header, len(m.Headers))
	for i, h := range m.Headers {
		cp.Headers[i] = Header{
			Name:  h.Name,
			Value: RedactAuthHeader(h.Name, h.Value),
		}
	}
	return cp
}

// DescribeRTSPMessage produces structured, redacted FieldDetail entries for an RTSP message and optional SDP body.
func DescribeRTSPMessage(m Message) []core.FieldDetail {
	out := make([]core.FieldDetail, 0, 16)
	ver := m.Version
	if ver == "" {
		ver = Version10
	}
	if m.IsResponse {
		out = append(out, core.FieldDetail{
			Name:  "StartLine",
			Raw:   strconv.Itoa(m.StatusCode),
			Value: fmt.Sprintf("%s %d %s", ver, m.StatusCode, m.Reason),
		})
	} else {
		out = append(out, core.FieldDetail{
			Name:  "StartLine",
			Raw:   m.Method,
			Value: fmt.Sprintf("%s %s %s", m.Method, m.URI, ver),
		})
	}

	for _, h := range m.Headers {
		ln := strings.ToLower(h.Name)
		val := RedactAuthHeader(h.Name, h.Value)
		switch ln {
		case "session":
			id, timeout, hasTO := ParseSessionHeader(h.Value)
			desc := "id=" + id
			if hasTO {
				desc += fmt.Sprintf(", timeout=%ds", timeout)
			}
			out = append(out, core.FieldDetail{Name: h.Name, Raw: val, Value: desc})
		case "transport":
			specs := ParseTransport(h.Value)
			for i, sp := range specs {
				name := h.Name
				if len(specs) > 1 {
					name = fmt.Sprintf("%s[%d]", h.Name, i)
				}
				var parts []string
				parts = append(parts, sp.Proto)
				if sp.Unicast {
					parts = append(parts, "unicast")
				} else if sp.Multicast {
					parts = append(parts, "multicast")
				}
				if sp.HasInterleaved {
					parts = append(parts, fmt.Sprintf("interleaved=%d-%d", sp.InterleavedRTP, sp.InterleavedRTCP))
				}
				if sp.HasClientPort {
					parts = append(parts, fmt.Sprintf("client_port=%d-%d", sp.ClientRTP, sp.ClientRTCP))
				}
				if sp.HasServerPort {
					parts = append(parts, fmt.Sprintf("server_port=%d-%d", sp.ServerRTP, sp.ServerRTCP))
				}
				if sp.HasSSRC {
					parts = append(parts, fmt.Sprintf("ssrc=%08X", sp.SSRC))
				}
				if sp.Mode != "" {
					parts = append(parts, "mode="+sp.Mode)
				}
				if sp.Destination != "" {
					parts = append(parts, "destination="+sp.Destination)
				}
				if sp.HasTTL {
					parts = append(parts, fmt.Sprintf("ttl=%d", sp.TTL))
				}
				out = append(out, core.FieldDetail{Name: name, Raw: sp.Raw, Value: strings.Join(parts, "; ")})
			}
		case "rtp-info":
			entries := ParseRTPInfo(h.Value)
			if len(entries) == 0 {
				out = append(out, core.FieldDetail{Name: h.Name, Raw: val, Value: val})
			} else {
				for i, e := range entries {
					out = append(out, core.FieldDetail{
						Name:  fmt.Sprintf("RTP-Info[%d]", i),
						Raw:   fmt.Sprintf("seq=%d", e.Seq),
						Value: fmt.Sprintf("url=%s, seq=%d, rtptime=%d", e.URL, e.Seq, e.RTPTime),
					})
				}
			}
		default:
			out = append(out, core.FieldDetail{
				Name:  h.Name,
				Raw:   fmt.Sprintf("%d B", len(val)),
				Value: val,
			})
		}
	}

	if len(m.Body) > 0 {
		ct := strings.ToLower(m.Get("Content-Type"))
		if strings.Contains(ct, "sdp") || strings.HasPrefix(strings.TrimSpace(m.Body), "v=0") {
			out = append(out, DescribeSDPFields(m.Body)...)
		} else {
			preview := m.Body
			if len(preview) > 160 {
				preview = preview[:160] + "..."
			}
			out = append(out, core.FieldDetail{Name: "Body", Raw: fmt.Sprintf("%d B", len(m.Body)), Value: preview})
		}
	}
	return out
}

// DescribeSDPFields parses an SDP payload into session-level and per-track inspector fields.
func DescribeSDPFields(raw string) []core.FieldDetail {
	sd, err := rtp.ParseSDP(raw)
	if err != nil {
		return []core.FieldDetail{{Name: "SDP.error", Raw: "parse_err", Value: err.Error()}}
	}
	out := []core.FieldDetail{
		{Name: "SDP.v", Raw: strconv.Itoa(sd.Version), Value: fmt.Sprintf("v=%d", sd.Version)},
		{Name: "SDP.o", Raw: sd.Origin.SessionID, Value: fmt.Sprintf("%s %s %s %s %s %s", sd.Origin.Username, sd.Origin.SessionID, sd.Origin.SessionVersion, sd.Origin.NetType, sd.Origin.AddrType, sd.Origin.Address)},
		{Name: "SDP.s", Raw: sd.Name, Value: sd.Name},
	}
	if sd.Connection != nil {
		out = append(out, core.FieldDetail{Name: "SDP.c", Raw: sd.Connection.Address, Value: fmt.Sprintf("%s %s %s", sd.Connection.NetType, sd.Connection.AddrType, sd.Connection.Address)})
	}
	out = append(out, core.FieldDetail{Name: "SDP.t", Raw: sd.Timing.Start + " " + sd.Timing.Stop, Value: sd.Timing.Start + " " + sd.Timing.Stop})
	if ctrl := sd.Control(); ctrl != "" {
		out = append(out, core.FieldDetail{Name: "SDP.a.control", Raw: ctrl, Value: ctrl})
	}
	if rng := sd.Range(); rng != "" {
		out = append(out, core.FieldDetail{Name: "SDP.a.range", Raw: rng, Value: rng})
	}
	if et := sd.ETag(); et != "" {
		out = append(out, core.FieldDetail{Name: "SDP.a.etag", Raw: et, Value: et})
	}
	for i, md := range sd.Media {
		pfx := fmt.Sprintf("SDP.m[%d]", i)
		out = append(out, core.FieldDetail{
			Name:  pfx,
			Raw:   strings.Join(md.Formats, ","),
			Value: fmt.Sprintf("%s %d %s %s (%s)", md.Media, md.Port, md.Proto, strings.Join(md.Formats, " "), md.Direction()),
		})
		if pt, ok := md.FirstPayloadType(); ok {
			if enc, clk, ch, rok := md.RTPMap(int(pt)); rok {
				out = append(out, core.FieldDetail{
					Name:  pfx + ".rtpmap",
					Raw:   strconv.Itoa(int(pt)),
					Value: fmt.Sprintf("%s/%d/%d", enc, clk, ch),
				})
			}
			fm := md.FMTP(int(pt))
			if len(fm) > 0 {
				var parts []string
				for _, k := range []string{"packetization-mode", "profile-level-id", "mode", "sizelength"} {
					if v := fm[k]; v != "" {
						parts = append(parts, k+"="+v)
					}
				}
				if sp := fm["sprop-parameter-sets"]; sp != "" {
					var desc []string
					for _, b64 := range strings.Split(sp, ",") {
						b64 = strings.TrimSpace(b64)
						if rawB, derr := base64.StdEncoding.DecodeString(b64); derr == nil && len(rawB) > 0 {
							desc = append(desc, fmt.Sprintf("%s(%dB)", rtp.NALTypeName(rawB[0]&0x1F), len(rawB)))
						} else {
							desc = append(desc, fmt.Sprintf("b64(%d)", len(b64)))
						}
					}
					parts = append(parts, "sprop="+strings.Join(desc, ","))
				}
				out = append(out, core.FieldDetail{Name: pfx + ".fmtp", Raw: fmt.Sprintf("%d params", len(fm)), Value: strings.Join(parts, "; ")})
			}
		}
		if ctrl := md.Control(); ctrl != "" {
			out = append(out, core.FieldDetail{Name: pfx + ".control", Raw: ctrl, Value: ctrl})
		}
		if fps := md.FrameRate(); fps > 0 {
			out = append(out, core.FieldDetail{Name: pfx + ".framerate", Raw: strconv.FormatFloat(fps, 'f', -1, 64), Value: fmt.Sprintf("%.2f fps", fps)})
		}
		if ptime := md.PTime(); ptime > 0 {
			out = append(out, core.FieldDetail{Name: pfx + ".ptime", Raw: strconv.Itoa(ptime), Value: fmt.Sprintf("%d ms", ptime)})
		}
	}
	return out
}

// DescribeRTPPacket builds FieldDetail entries for an RTP packet and optional H.264 payload summary.
func DescribeRTPPacket(pkt *rtp.Packet, isH264 bool) []core.FieldDetail {
	ptName := fmt.Sprintf("PT=%d", pkt.PayloadType)
	clock := uint32(0)
	switch pkt.PayloadType {
	case rtp.PTPCMU:
		ptName = "PCMU (0)"
		clock = rtp.ClockRateAudio
	case rtp.PTPCMA:
		ptName = "PCMA (8)"
		clock = rtp.ClockRateAudio
	case rtp.PTJPEG:
		ptName = "JPEG (26)"
		clock = rtp.ClockRateVideo
	default:
		if isH264 {
			ptName = fmt.Sprintf("H264 (%d)", pkt.PayloadType)
			clock = rtp.ClockRateVideo
		} else if rtp.IsReservedPT(pkt.PayloadType) {
			ptName = fmt.Sprintf("RESERVED (%d)", pkt.PayloadType)
		}
	}
	out := []core.FieldDetail{
		{Name: "RTP.Flags", Raw: fmt.Sprintf("V=%d P=%t X=%t CC=%d M=%t", pkt.Version, pkt.Padding, pkt.Extension, len(pkt.CSRC), pkt.Marker), Value: fmt.Sprintf("V=%d P=%t X=%t CC=%d M=%t", pkt.Version, pkt.Padding, pkt.Extension, len(pkt.CSRC), pkt.Marker)},
		{Name: "RTP.PT", Raw: strconv.Itoa(int(pkt.PayloadType)), Value: ptName},
		{Name: "RTP.Seq", Raw: fmt.Sprintf("0x%04X", pkt.SequenceNumber), Value: strconv.FormatUint(uint64(pkt.SequenceNumber), 10)},
		{Name: "RTP.Timestamp", Raw: fmt.Sprintf("0x%08X", pkt.Timestamp), Value: func() string {
			if clock > 0 {
				return fmt.Sprintf("%d (%d Hz)", pkt.Timestamp, clock)
			}
			return strconv.FormatUint(uint64(pkt.Timestamp), 10)
		}()},
		{Name: "RTP.SSRC", Raw: fmt.Sprintf("0x%08X", pkt.SSRC), Value: fmt.Sprintf("%08X", pkt.SSRC)},
		{Name: "RTP.PayloadLen", Raw: strconv.Itoa(len(pkt.Payload)), Value: fmt.Sprintf("%d B", len(pkt.Payload))},
	}
	if len(pkt.CSRC) > 0 {
		strs := make([]string, len(pkt.CSRC))
		for i, c := range pkt.CSRC {
			strs[i] = fmt.Sprintf("%08X", c)
		}
		out = append(out, core.FieldDetail{Name: "RTP.CSRC", Raw: strconv.Itoa(len(pkt.CSRC)), Value: strings.Join(strs, ", ")})
	}
	if pkt.Ext != nil {
		out = append(out, core.FieldDetail{Name: "RTP.Extension", Raw: fmt.Sprintf("0x%04X", pkt.Ext.Profile), Value: fmt.Sprintf("%d B", len(pkt.Ext.Data))})
	}
	if pkt.Padding {
		out = append(out, core.FieldDetail{Name: "RTP.PaddingLen", Raw: strconv.Itoa(int(pkt.PaddingLen)), Value: fmt.Sprintf("%d B", pkt.PaddingLen)})
	}
	if isH264 && len(pkt.Payload) > 0 {
		out = append(out, describeH264Payload(pkt.Payload)...)
	}
	return out
}

func describeH264Payload(p []byte) []core.FieldDetail {
	hdr := p[0]
	f := (hdr >> 7) & 1
	nri := (hdr >> 5) & 3
	nt := hdr & 0x1F
	out := []core.FieldDetail{
		{
			Name:  "H264.NALHdr",
			Raw:   fmt.Sprintf("0x%02X", hdr),
			Value: fmt.Sprintf("F=%d NRI=%d Type=%d (%s)", f, nri, nt, rtp.NALTypeName(nt)),
		},
	}
	if nt == rtp.NALSTAPA {
		units, err := rtp.ParseSTAPA(p)
		if err != nil {
			out = append(out, core.FieldDetail{Name: "H264.STAP-A", Raw: "err", Value: err.Error()})
		} else {
			parts := make([]string, len(units))
			for i, u := range units {
				parts[i] = fmt.Sprintf("%s(%dB)", rtp.NALTypeName(u[0]&0x1F), len(u))
			}
			out = append(out, core.FieldDetail{Name: "H264.STAP-A", Raw: strconv.Itoa(len(units)), Value: strings.Join(parts, ", ")})
		}
	} else if nt == rtp.NALFUA && len(p) >= 2 {
		fu := p[1]
		s := (fu >> 7) & 1
		e := (fu >> 6) & 1
		r := (fu >> 5) & 1
		ot := fu & 0x1F
		state := core.Tr("中间片", "Middle")
		if s == 1 && e == 1 {
			state = core.Tr("非法(S=1且E=1)", "INVALID(S=1 & E=1)")
		} else if s == 1 {
			state = core.Tr("首片", "Start")
		} else if e == 1 {
			state = core.Tr("尾片", "End")
		}
		out = append(out, core.FieldDetail{
			Name:  "H264.FU-A",
			Raw:   fmt.Sprintf("0x%02X", fu),
			Value: fmt.Sprintf("S=%d E=%d R=%d Orig=%s (%s)", s, e, r, rtp.NALTypeName(ot), state),
		})
	}
	return out
}

// DescribeRTCPCompound parses an RFC 3550 compound RTCP packet into summary + inspector fields.
func DescribeRTCPCompound(raw []byte) (summary string, fields []core.FieldDetail, isErr bool) {
	pkts, err := rtp.ParseCompound(raw)
	if err != nil {
		return fmt.Sprintf(core.Tr("RTCP 解析失败: %v", "RTCP parse error: %v"), err),
			[]core.FieldDetail{{Name: "RTCP.Error", Raw: fmt.Sprintf("%d B", len(raw)), Value: err.Error()}},
			true
	}
	var names []string
	fields = make([]core.FieldDetail, 0, len(pkts)*6)
	for i, p := range pkts {
		pfx := fmt.Sprintf("RTCP[%d]", i)
		switch x := p.(type) {
		case *rtp.SenderReport:
			names = append(names, "SR")
			ntpStr := rtp.NTPToTime(x.NTPTime).Format(time.RFC3339Nano)
			fields = append(fields,
				core.FieldDetail{Name: pfx + ".Type", Raw: "200", Value: "SR (Sender Report)"},
				core.FieldDetail{Name: pfx + ".SSRC", Raw: fmt.Sprintf("0x%08X", x.SSRC), Value: fmt.Sprintf("%08X", x.SSRC)},
				core.FieldDetail{Name: pfx + ".NTP", Raw: fmt.Sprintf("0x%016X", x.NTPTime), Value: ntpStr},
				core.FieldDetail{Name: pfx + ".RTPTS", Raw: strconv.FormatUint(uint64(x.RTPTime), 10), Value: fmt.Sprintf("%d", x.RTPTime)},
				core.FieldDetail{Name: pfx + ".Counts", Raw: fmt.Sprintf("%d/%d", x.PacketCount, x.OctetCount), Value: fmt.Sprintf("pkts=%d octets=%d", x.PacketCount, x.OctetCount)},
			)
			for j, rb := range x.Reports {
				fields = append(fields, describeReportBlock(fmt.Sprintf("%s.RB[%d]", pfx, j), rb)...)
			}
		case *rtp.ReceiverReport:
			names = append(names, "RR")
			fields = append(fields,
				core.FieldDetail{Name: pfx + ".Type", Raw: "201", Value: "RR (Receiver Report)"},
				core.FieldDetail{Name: pfx + ".SSRC", Raw: fmt.Sprintf("0x%08X", x.SSRC), Value: fmt.Sprintf("%08X", x.SSRC)},
			)
			for j, rb := range x.Reports {
				fields = append(fields, describeReportBlock(fmt.Sprintf("%s.RB[%d]", pfx, j), rb)...)
			}
		case *rtp.SourceDescription:
			names = append(names, "SDES")
			fields = append(fields, core.FieldDetail{Name: pfx + ".Type", Raw: "202", Value: fmt.Sprintf("SDES (%d chunks)", len(x.Chunks))})
			for j, ch := range x.Chunks {
				var items []string
				for _, it := range ch.Items {
					items = append(items, fmt.Sprintf("%s=%s", sdesTypeName(it.Type), it.Text))
				}
				fields = append(fields, core.FieldDetail{
					Name:  fmt.Sprintf("%s.Chunk[%d]", pfx, j),
					Raw:   fmt.Sprintf("0x%08X pad=%d", ch.Source, ch.PadBytes),
					Value: strings.Join(items, ", "),
				})
			}
		case *rtp.Goodbye:
			names = append(names, "BYE")
			srcs := make([]string, len(x.Sources))
			for j, s := range x.Sources {
				srcs[j] = fmt.Sprintf("%08X", s)
			}
			fields = append(fields,
				core.FieldDetail{Name: pfx + ".Type", Raw: "203", Value: "BYE"},
				core.FieldDetail{Name: pfx + ".Sources", Raw: strings.Join(srcs, ","), Value: x.Reason},
			)
		case *rtp.AppDefined:
			names = append(names, "APP")
			fields = append(fields,
				core.FieldDetail{Name: pfx + ".Type", Raw: "204", Value: fmt.Sprintf("APP sub=%d name=%s", x.Subtype, string(x.Name[:]))},
				core.FieldDetail{Name: pfx + ".DataLen", Raw: strconv.Itoa(len(x.Data)), Value: fmt.Sprintf("%d B", len(x.Data))},
			)
		case *rtp.RawRTCPPacket:
			names = append(names, fmt.Sprintf("PT%d", x.PT))
			fields = append(fields, core.FieldDetail{Name: pfx + ".Raw", Raw: strconv.Itoa(int(x.PT)), Value: fmt.Sprintf("len=%d B", len(x.Payload))})
		}
	}
	return fmt.Sprintf("RTCP [%s] (%d B)", strings.Join(names, "+"), len(raw)), fields, false
}

func describeReportBlock(pfx string, rb rtp.ReportBlock) []core.FieldDetail {
	lossPct := float64(rb.FractionLost) * 100.0 / 256.0
	return []core.FieldDetail{
		{
			Name:  pfx,
			Raw:   fmt.Sprintf("0x%08X", rb.SSRC),
			Value: fmt.Sprintf("loss=%.1f%% (%d/256) cum=%d extSeq=%d jitter=%d LSR=0x%08X DLSR=%.3fs", lossPct, rb.FractionLost, rb.CumulativeLost, rb.ExtendedHighestSeq, rb.Jitter, rb.LSR, float64(rb.DLSR)/65536.0),
		},
	}
}

func sdesTypeName(t uint8) string {
	switch t {
	case rtp.SDESCName:
		return "CNAME"
	case rtp.SDESName:
		return "NAME"
	case rtp.SDESEmail:
		return "EMAIL"
	case rtp.SDESPhone:
		return "PHONE"
	case rtp.SDESLoc:
		return "LOC"
	case rtp.SDESTool:
		return "TOOL"
	case rtp.SDESNote:
		return "NOTE"
	case rtp.SDESPriv:
		return "PRIV"
	default:
		return fmt.Sprintf("T%d", t)
	}
}

// DescribeInterleaved builds summary, fc, fields, and isErr for a TCP '$' (0x24) interleaved frame.
func DescribeInterleaved(ch uint8, data []byte, isRTCP, isH264 bool) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	fields = []core.FieldDetail{
		{Name: "Interleaved.Magic", Raw: "0x24", Value: "'$' (0x24, RFC 2326 §10.12)"},
		{Name: "Interleaved.Channel", Raw: strconv.Itoa(int(ch)), Value: func() string {
			if isRTCP {
				return fmt.Sprintf("ch=%d (RTCP)", ch)
			}
			return fmt.Sprintf("ch=%d (RTP)", ch)
		}()},
		{Name: "Interleaved.Length", Raw: strconv.Itoa(len(data)), Value: fmt.Sprintf("%d B", len(data))},
	}
	if isRTCP {
		fc = "RTCP"
		rs, rf, rerr := DescribeRTCPCompound(data)
		fields = append(fields, rf...)
		return fmt.Sprintf("$ch%d %s", ch, rs), fc, fields, rerr
	}
	fc = "RTP"
	pkt, err := rtp.ParsePacket(data)
	if err != nil {
		fields = append(fields, core.FieldDetail{Name: "RTP.Error", Raw: "parse_err", Value: err.Error()})
		return fmt.Sprintf(core.Tr("$ch%d RTP 解析失败: %v", "$ch%d RTP parse error: %v"), ch, err), fc, fields, true
	}
	fields = append(fields, DescribeRTPPacket(pkt, isH264)...)
	tag := "RTP"
	if isH264 && len(pkt.Payload) > 0 {
		nt := pkt.Payload[0] & 0x1F
		tag = rtp.NALTypeName(nt)
		if nt == rtp.NALFUA && len(pkt.Payload) >= 2 {
			fu := pkt.Payload[1]
			if fu&0xC0 == 0xC0 {
				isErr = true
			}
			tag = fmt.Sprintf("FU-A(%s)", rtp.NALTypeName(fu&0x1F))
		}
	} else if pkt.PayloadType == rtp.PTPCMU {
		tag = "PCMU"
	} else if pkt.PayloadType == rtp.PTPCMA {
		tag = "PCMA"
	}
	return fmt.Sprintf("$ch%d %s seq=%d ts=%d M=%t (%dB)", ch, tag, pkt.SequenceNumber, pkt.Timestamp, pkt.Marker, len(pkt.Payload)), fc, fields, isErr
}
