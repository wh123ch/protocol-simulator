package gbt28181

import (
	"fmt"
	"strings"

	"protosim/core"
	"protosim/core/rtp"
)

// DescribeSIPFields parses SIP headers (redacting Digest auth secrets),
// MANSCDP XML commands/PTZ 8-byte checksum instructions, and GB/T 28181 SDP y=/f= lines.
func DescribeSIPFields(m Message) []core.FieldDetail {
	var out []core.FieldDetail
	if m.IsResponse {
		out = append(out, core.FieldDetail{
			Name:  core.Tr("状态行", "Status-Line"),
			Raw:   fmt.Sprintf("%d", m.StatusCode),
			Value: fmt.Sprintf("SIP/2.0 %d %s", m.StatusCode, m.Reason),
		})
	} else {
		out = append(out, core.FieldDetail{
			Name:  core.Tr("请求行", "Request-Line"),
			Raw:   m.Method,
			Value: fmt.Sprintf("%s %s SIP/2.0", m.Method, m.URI),
		})
	}
	headers := []string{
		"Via", "From", "To", "Call-ID", "CSeq", "Contact", "Subject",
		"Content-Type", "Content-Length", "Max-Forwards", "Expires",
		"WWW-Authenticate", "Authorization", "Proxy-Authenticate", "Proxy-Authorization",
		"User-Agent",
	}
	for _, h := range headers {
		v := m.Get(h)
		if v == "" {
			continue
		}
		if strings.EqualFold(h, "Authorization") || strings.EqualFold(h, "Proxy-Authorization") {
			v = RedactAuthHeader(v)
		}
		out = append(out, core.FieldDetail{
			Name:  h,
			Raw:   fmt.Sprintf("%d B", len(v)),
			Value: v,
		})
	}

	ct := strings.ToLower(m.Get("Content-Type"))
	if strings.TrimSpace(m.Body) != "" {
		switch {
		case strings.Contains(ct, "manscdp") || strings.Contains(ct, "xml"):
			cmdType, devID, ptzHex := PeekMANSCDP(m.Body)
			if cmdType != "" {
				out = append(out, core.FieldDetail{Name: "MANSCDP.CmdType", Raw: cmdType, Value: cmdType})
			}
			if devID != "" {
				out = append(out, core.FieldDetail{Name: "MANSCDP.DeviceID", Raw: devID, Value: devID})
			}
			if ptzHex != "" {
				if cmd, err := ParsePTZCmd(ptzHex); err == nil {
					out = append(out, core.FieldDetail{Name: "MANSCDP.PTZCmd", Raw: cmd.Hex, Value: cmd.Action})
				} else {
					out = append(out, core.FieldDetail{Name: "MANSCDP.PTZCmd", Raw: ptzHex, Value: err.Error()})
				}
			}
			if cmdType == "" && devID == "" {
				snippet := strings.TrimSpace(m.Body)
				if len(snippet) > 100 {
					snippet = snippet[:100] + "..."
				}
				out = append(out, core.FieldDetail{Name: "XML Body", Raw: fmt.Sprintf("%d B", len(m.Body)), Value: snippet})
			}
		case strings.Contains(ct, "sdp"):
			if sdpFields, err := DescribeGBSDP(m.Body); err == nil && len(sdpFields) > 0 {
				out = append(out, sdpFields...)
			} else {
				out = append(out, core.FieldDetail{Name: "SDP Body", Raw: fmt.Sprintf("%d B", len(m.Body)), Value: strings.TrimSpace(m.Body)})
			}
		default:
			snippet := m.Body
			if len(snippet) > 80 {
				snippet = snippet[:80] + "..."
			}
			out = append(out, core.FieldDetail{Name: "Body", Raw: fmt.Sprintf("%d B", len(m.Body)), Value: snippet})
		}
	}
	return out
}

// DescribeRTPPSFields decodes an RTP header and summarizes any MPEG-PS / H.264 markers.
func DescribeRTPPSFields(pkt *rtp.Packet, isTCP bool, psInfo *PSDemuxResult) []core.FieldDetail {
	trans := "UDP"
	if isTCP {
		trans = "TCP/RFC4571"
	}
	fields := []core.FieldDetail{
		{Name: "Transport", Raw: trans, Value: trans},
		{Name: "RTP.PT", Raw: fmt.Sprintf("%d", pkt.PayloadType), Value: fmt.Sprintf("PT=%d (PS/90000), M=%v", pkt.PayloadType, pkt.Marker)},
		{Name: "RTP.Seq", Raw: fmt.Sprintf("%d", pkt.SequenceNumber), Value: fmt.Sprintf("%d", pkt.SequenceNumber)},
		{Name: "RTP.Timestamp", Raw: fmt.Sprintf("%d", pkt.Timestamp), Value: fmt.Sprintf("%d (90kHz)", pkt.Timestamp)},
		{Name: "RTP.SSRC", Raw: fmt.Sprintf("0x%08X", pkt.SSRC), Value: fmt.Sprintf("%010d", pkt.SSRC)},
		{Name: "Payload", Raw: fmt.Sprintf("%d B", len(pkt.Payload)), Value: fmt.Sprintf("%d B", len(pkt.Payload))},
	}
	if psInfo != nil {
		var tags []string
		if psInfo.PackHeaders > 0 {
			tags = append(tags, fmt.Sprintf("0x1BA(Pack)x%d", psInfo.PackHeaders))
		}
		if psInfo.SystemHeaders > 0 {
			tags = append(tags, fmt.Sprintf("0x1BB(Sys)x%d", psInfo.SystemHeaders))
		}
		if psInfo.PSMs > 0 {
			tags = append(tags, fmt.Sprintf("0x1BC(PSM)x%d", psInfo.PSMs))
		}
		if psInfo.PESPackets > 0 {
			tags = append(tags, fmt.Sprintf("0x1E0(PES)x%d", psInfo.PESPackets))
		}
		if psInfo.SPSCount > 0 {
			tags = append(tags, fmt.Sprintf("SPS:%d", psInfo.SPSCount))
		}
		if psInfo.PPSCount > 0 {
			tags = append(tags, fmt.Sprintf("PPS:%d", psInfo.PPSCount))
		}
		if psInfo.IDRCount > 0 {
			tags = append(tags, fmt.Sprintf("IDR:%d", psInfo.IDRCount))
		}
		if psInfo.PCount > 0 {
			tags = append(tags, fmt.Sprintf("P:%d", psInfo.PCount))
		}
		if len(tags) > 0 {
			fields = append(fields, core.FieldDetail{Name: "MPEG-PS", Raw: fmt.Sprintf("%d B", len(psInfo.H264Payload)), Value: strings.Join(tags, " ")})
		}
	}
	return fields
}
