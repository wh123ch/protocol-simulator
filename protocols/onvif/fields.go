package onvif

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

// formatRawHex redacts WS-Security secrets first, then returns uppercase hex capped at limit bytes.
func formatRawHex(raw []byte, limit int) string {
	if len(raw) == 0 {
		return ""
	}
	redacted := []byte(RedactSOAPXML(raw))
	if limit <= 0 {
		limit = 256
	}
	if len(redacted) > limit {
		return strings.ToUpper(hex.EncodeToString(redacted[:limit])) + fmt.Sprintf("...(%dB)", len(redacted))
	}
	return strings.ToUpper(hex.EncodeToString(redacted))
}

// DescribeSOAPFields builds non-empty, secret-redacted inspector fields for a SOAP 1.2 HTTP frame.
func DescribeSOAPFields(service, httpLine, contentType string, statusCode int, parsed *ParsedSOAP) []core.FieldDetail {
	out := make([]core.FieldDetail, 0, 20)
	if service != "" {
		out = append(out, core.FieldDetail{Name: "ONVIF.Service", Raw: service, Value: service})
	}
	if httpLine != "" {
		if statusCode > 0 {
			out = append(out, core.FieldDetail{Name: "HTTP.Status", Raw: strconv.Itoa(statusCode), Value: httpLine})
		} else {
			out = append(out, core.FieldDetail{Name: "HTTP.Request", Raw: httpLine, Value: httpLine})
		}
	}
	if contentType != "" {
		out = append(out, core.FieldDetail{Name: "HTTP.ContentType", Raw: "Content-Type", Value: contentType})
	}
	if parsed == nil {
		if len(out) == 0 {
			out = append(out, core.FieldDetail{Name: "SOAP.Raw", Raw: "unparsed", Value: "SOAP/XML payload"})
		}
		return out
	}

	if parsed.EnvelopeNS != "" {
		ver := "SOAP 1.2"
		if strings.Contains(parsed.EnvelopeNS, "schemas.xmlsoap.org/soap/envelope") {
			ver = "SOAP 1.1"
		}
		out = append(out, core.FieldDetail{Name: "SOAP.Version", Raw: ver, Value: parsed.EnvelopeNS})
	}
	if parsed.HeaderAction != "" {
		out = append(out, core.FieldDetail{Name: "WSA.Action", Raw: parsed.HeaderAction, Value: parsed.HeaderAction})
	}
	if parsed.MessageID != "" {
		out = append(out, core.FieldDetail{Name: "WSA.MessageID", Raw: parsed.MessageID, Value: parsed.MessageID})
	}
	if parsed.RelatesTo != "" {
		out = append(out, core.FieldDetail{Name: "WSA.RelatesTo", Raw: parsed.RelatesTo, Value: parsed.RelatesTo})
	}
	if parsed.To != "" {
		out = append(out, core.FieldDetail{Name: "WSA.To", Raw: parsed.To, Value: parsed.To})
	}

	// WS-Security: ALWAYS redact Password/PasswordDigest and Nonce!
	if parsed.WSSE != nil {
		out = append(out, core.FieldDetail{Name: "WSSE.Username", Raw: parsed.WSSE.Username, Value: parsed.WSSE.Username})
		if parsed.WSSE.PasswordType != "" {
			pt := parsed.WSSE.PasswordType
			if idx := strings.LastIndex(pt, "#"); idx >= 0 {
				pt = pt[idx+1:]
			}
			out = append(out, core.FieldDetail{Name: "WSSE.PasswordType", Raw: pt, Value: pt})
		}
		out = append(out, core.FieldDetail{Name: "WSSE.Password", Raw: "***REDACTED***", Value: "***REDACTED***"})
		if parsed.WSSE.NonceB64 != "" {
			out = append(out, core.FieldDetail{Name: "WSSE.Nonce", Raw: "***REDACTED***", Value: "***REDACTED***"})
		}
		if parsed.WSSE.Created != "" {
			out = append(out, core.FieldDetail{Name: "WSSE.Created", Raw: parsed.WSSE.Created, Value: parsed.WSSE.Created})
		}
	}

	if parsed.Fault != nil {
		out = append(out, core.FieldDetail{Name: "SOAP.Fault.Code", Raw: parsed.Fault.Code, Value: parsed.Fault.Code})
		if parsed.Fault.Subcode != "" {
			out = append(out, core.FieldDetail{Name: "SOAP.Fault.Subcode", Raw: parsed.Fault.Subcode, Value: parsed.Fault.Subcode})
		}
		if parsed.Fault.Reason != "" {
			out = append(out, core.FieldDetail{Name: "SOAP.Fault.Reason", Raw: "reason", Value: parsed.Fault.Reason})
		}
		if parsed.Fault.Detail != "" {
			out = append(out, core.FieldDetail{Name: "SOAP.Fault.Detail", Raw: parsed.Fault.Detail, Value: parsed.Fault.Detail})
		}
		return out
	}

	if parsed.BodyNode == nil {
		return out
	}
	bn := parsed.BodyNode
	out = append(out, core.FieldDetail{Name: "SOAP.BodyAction", Raw: bn.Local, Value: bn.Local})
	switch bn.Local {
	case "GetSystemDateAndTimeResponse":
		if sdt := bn.Child("SystemDateAndTime"); sdt != nil {
			out = append(out, core.FieldDetail{Name: "Device.DateTimeType", Raw: sdt.ChildText("DateTimeType"), Value: sdt.ChildText("DateTimeType")})
			if tz := sdt.Child("TimeZone"); tz != nil {
				out = append(out, core.FieldDetail{Name: "Device.TimeZone", Raw: tz.ChildText("TZ"), Value: tz.ChildText("TZ")})
			}
			if u := sdt.Child("UTCDateTime"); u != nil {
				out = append(out, core.FieldDetail{Name: "Device.UTCDateTime", Raw: "utc", Value: fmtDateTimeNode(u)})
			}
		}
	case "GetDeviceInformationResponse":
		for _, k := range []string{"Manufacturer", "Model", "FirmwareVersion", "SerialNumber", "HardwareId"} {
			if v := bn.ChildText(k); v != "" {
				out = append(out, core.FieldDetail{Name: "Device." + k, Raw: v, Value: v})
			}
		}
	case "GetCapabilities":
		if cat := bn.ChildText("Category"); cat != "" {
			out = append(out, core.FieldDetail{Name: "Device.Category", Raw: cat, Value: cat})
		}
	case "GetCapabilitiesResponse":
		if caps := bn.Child("Capabilities"); caps != nil {
			for _, sec := range []string{"Device", "Media", "PTZ", "Events"} {
				if c := caps.Child(sec); c != nil {
					out = append(out, core.FieldDetail{Name: "Capabilities." + sec, Raw: "XAddr", Value: c.ChildText("XAddr")})
				}
			}
		}
	case "GetServicesResponse":
		svcs := bn.ChildList("Service")
		out = append(out, core.FieldDetail{Name: "Device.ServiceCount", Raw: strconv.Itoa(len(svcs)), Value: strconv.Itoa(len(svcs))})
		for i, sv := range svcs {
			if i >= 4 {
				break
			}
			out = append(out, core.FieldDetail{Name: fmt.Sprintf("Service[%d]", i), Raw: sv.ChildText("Namespace"), Value: sv.ChildText("XAddr")})
		}
	case "GetNetworkInterfacesResponse":
		nifs := bn.ChildList("NetworkInterfaces")
		out = append(out, core.FieldDetail{Name: "Network.InterfaceCount", Raw: strconv.Itoa(len(nifs)), Value: strconv.Itoa(len(nifs))})
		for i, nif := range nifs {
			if i >= 2 {
				break
			}
			tok := nif.Attr("token")
			hw := ""
			if info := nif.Child("Info"); info != nil {
				hw = info.ChildText("HwAddress")
			}
			ip := ""
			if ip4 := nif.Child("IPv4"); ip4 != nil {
				if cfg := ip4.Child("Config"); cfg != nil {
					if m := cfg.Child("Manual"); m != nil {
						ip = m.ChildText("Address")
					}
				}
			}
			out = append(out, core.FieldDetail{Name: fmt.Sprintf("Network.NIC[%d]", i), Raw: tok, Value: fmt.Sprintf("hw=%s ip=%s", hw, ip)})
		}
	case "SystemRebootResponse":
		out = append(out, core.FieldDetail{Name: "Device.RebootMessage", Raw: "reboot", Value: bn.ChildText("Message")})
	case "GetProfilesResponse":
		profs := bn.ChildList("Profiles")
		out = append(out, core.FieldDetail{Name: "Media.ProfileCount", Raw: strconv.Itoa(len(profs)), Value: strconv.Itoa(len(profs))})
		for i, p := range profs {
			if i >= 4 {
				break
			}
			enc := ""
			res := ""
			if vec := p.Child("VideoEncoderConfiguration"); vec != nil {
				enc = vec.ChildText("Encoding")
				if r := vec.Child("Resolution"); r != nil {
					res = r.ChildText("Width") + "x" + r.ChildText("Height")
				}
			}
			out = append(out, core.FieldDetail{
				Name:  fmt.Sprintf("Media.Profile[%d]", i),
				Raw:   p.Attr("token"),
				Value: fmt.Sprintf("%s %s %s", p.ChildText("Name"), enc, res),
			})
		}
	case "GetVideoSourcesResponse":
		vss := bn.ChildList("VideoSources")
		out = append(out, core.FieldDetail{Name: "Media.VideoSourceCount", Raw: strconv.Itoa(len(vss)), Value: strconv.Itoa(len(vss))})
		for i, vs := range vss {
			if i >= 2 {
				break
			}
			res := ""
			if r := vs.Child("Resolution"); r != nil {
				res = r.ChildText("Width") + "x" + r.ChildText("Height")
			}
			out = append(out, core.FieldDetail{Name: fmt.Sprintf("Media.VideoSource[%d]", i), Raw: vs.Attr("token"), Value: fmt.Sprintf("%s @ %sfps", res, vs.ChildText("Framerate"))})
		}
	case "GetVideoEncoderConfigurationsResponse":
		cfgs := bn.ChildList("Configurations")
		out = append(out, core.FieldDetail{Name: "Media.EncoderCount", Raw: strconv.Itoa(len(cfgs)), Value: strconv.Itoa(len(cfgs))})
	case "GetStreamUri", "GetSnapshotUri":
		if pt := bn.ChildText("ProfileToken"); pt != "" {
			out = append(out, core.FieldDetail{Name: "Media.ProfileToken", Raw: pt, Value: pt})
		}
		if ss := bn.Child("StreamSetup"); ss != nil {
			proto := ""
			if tr := ss.Child("Transport"); tr != nil {
				proto = tr.ChildText("Protocol")
			}
			out = append(out, core.FieldDetail{Name: "Media.StreamSetup", Raw: ss.ChildText("Stream"), Value: proto})
		}
	case "GetStreamUriResponse", "GetSnapshotUriResponse":
		if mu := bn.Child("MediaUri"); mu != nil {
			out = append(out, core.FieldDetail{Name: "Media.Uri", Raw: "uri", Value: mu.ChildText("Uri")})
			out = append(out, core.FieldDetail{Name: "Media.Timeout", Raw: mu.ChildText("Timeout"), Value: mu.ChildText("Timeout")})
		}
	case "GetStatus", "GetPresets", "Stop":
		if pt := bn.ChildText("ProfileToken"); pt != "" {
			out = append(out, core.FieldDetail{Name: "PTZ.ProfileToken", Raw: pt, Value: pt})
		}
		if bn.Local == "Stop" {
			out = append(out, core.FieldDetail{Name: "PTZ.StopPanTilt", Raw: bn.ChildText("PanTilt"), Value: bn.ChildText("PanTilt")})
			out = append(out, core.FieldDetail{Name: "PTZ.StopZoom", Raw: bn.ChildText("Zoom"), Value: bn.ChildText("Zoom")})
		}
	case "GetStatusResponse":
		if st := bn.Child("PTZStatus"); st != nil {
			if pos := st.Child("Position"); pos != nil {
				out = append(out, describePTZVectorFields("PTZ.Position", pos)...)
			}
			if ms := st.Child("MoveStatus"); ms != nil {
				out = append(out, core.FieldDetail{Name: "PTZ.MoveStatus", Raw: ms.ChildText("PanTilt"), Value: fmt.Sprintf("PanTilt=%s Zoom=%s", ms.ChildText("PanTilt"), ms.ChildText("Zoom"))})
			}
		}
	case "ContinuousMove":
		out = append(out, core.FieldDetail{Name: "PTZ.ProfileToken", Raw: bn.ChildText("ProfileToken"), Value: bn.ChildText("ProfileToken")})
		if vel := bn.Child("Velocity"); vel != nil {
			out = append(out, describePTZVectorFields("PTZ.Velocity", vel)...)
		}
	case "RelativeMove":
		out = append(out, core.FieldDetail{Name: "PTZ.ProfileToken", Raw: bn.ChildText("ProfileToken"), Value: bn.ChildText("ProfileToken")})
		if tr := bn.Child("Translation"); tr != nil {
			out = append(out, describePTZVectorFields("PTZ.Translation", tr)...)
		}
	case "GetPresetsResponse":
		ps := bn.ChildList("Preset")
		out = append(out, core.FieldDetail{Name: "PTZ.PresetCount", Raw: strconv.Itoa(len(ps)), Value: strconv.Itoa(len(ps))})
		for i, p := range ps {
			if i >= 4 {
				break
			}
			out = append(out, core.FieldDetail{Name: fmt.Sprintf("PTZ.Preset[%d]", i), Raw: p.Attr("token"), Value: p.ChildText("Name")})
		}
	case "SetPreset":
		out = append(out, core.FieldDetail{Name: "PTZ.ProfileToken", Raw: bn.ChildText("ProfileToken"), Value: bn.ChildText("ProfileToken")})
		if n := bn.ChildText("PresetName"); n != "" {
			out = append(out, core.FieldDetail{Name: "PTZ.PresetName", Raw: n, Value: n})
		}
		if t := bn.ChildText("PresetToken"); t != "" {
			out = append(out, core.FieldDetail{Name: "PTZ.PresetToken", Raw: t, Value: t})
		}
	case "SetPresetResponse":
		out = append(out, core.FieldDetail{Name: "PTZ.PresetToken", Raw: bn.ChildText("PresetToken"), Value: bn.ChildText("PresetToken")})
	case "GotoPreset":
		out = append(out, core.FieldDetail{Name: "PTZ.ProfileToken", Raw: bn.ChildText("ProfileToken"), Value: bn.ChildText("ProfileToken")})
		out = append(out, core.FieldDetail{Name: "PTZ.PresetToken", Raw: bn.ChildText("PresetToken"), Value: bn.ChildText("PresetToken")})
	case "GetEventPropertiesResponse":
		out = append(out, core.FieldDetail{Name: "Events.FixedTopicSet", Raw: bn.ChildText("FixedTopicSet"), Value: bn.ChildText("FixedTopicSet")})
		dialects := bn.ChildList("TopicExpressionDialect")
		out = append(out, core.FieldDetail{Name: "Events.DialectCount", Raw: strconv.Itoa(len(dialects)), Value: strconv.Itoa(len(dialects))})
	case "CreatePullPointSubscriptionResponse":
		if sr := bn.Child("SubscriptionReference"); sr != nil {
			out = append(out, core.FieldDetail{Name: "Events.SubscriptionRef", Raw: "ref", Value: sr.ChildText("Address")})
		}
		if tt := bn.ChildText("TerminationTime"); tt != "" {
			out = append(out, core.FieldDetail{Name: "Events.TerminationTime", Raw: tt, Value: tt})
		}
	case "PullMessages":
		out = append(out, core.FieldDetail{Name: "Events.Timeout", Raw: bn.ChildText("Timeout"), Value: bn.ChildText("Timeout")})
		out = append(out, core.FieldDetail{Name: "Events.MessageLimit", Raw: bn.ChildText("MessageLimit"), Value: bn.ChildText("MessageLimit")})
	case "PullMessagesResponse":
		msgs := bn.ChildList("NotificationMessage")
		out = append(out, core.FieldDetail{Name: "Events.MessageCount", Raw: strconv.Itoa(len(msgs)), Value: strconv.Itoa(len(msgs))})
		for i, nm := range msgs {
			if i >= 4 {
				break
			}
			out = append(out, core.FieldDetail{
				Name:  fmt.Sprintf("Events.Msg[%d].Topic", i),
				Raw:   nm.ChildText("Topic"),
				Value: nm.ChildText("Topic"),
			})
		}
	}
	return out
}

func describePTZVectorFields(prefix string, v *XMLNode) []core.FieldDetail {
	var out []core.FieldDetail
	if pt := v.Child("PanTilt"); pt != nil {
		out = append(out, core.FieldDetail{Name: prefix + ".PanTilt", Raw: "xy", Value: fmt.Sprintf("x=%s y=%s", pt.Attr("x"), pt.Attr("y"))})
	}
	if z := v.Child("Zoom"); z != nil {
		out = append(out, core.FieldDetail{Name: prefix + ".Zoom", Raw: "x", Value: z.Attr("x")})
	}
	return out
}

func fmtDateTimeNode(dt *XMLNode) string {
	d := dt.Child("Date")
	tm := dt.Child("Time")
	if d == nil || tm == nil {
		return ""
	}
	return fmt.Sprintf("%s-%02s-%02sT%02s:%02s:%02sZ",
		d.ChildText("Year"), d.ChildText("Month"), d.ChildText("Day"),
		tm.ChildText("Hour"), tm.ChildText("Minute"), tm.ChildText("Second"))
}

// DescribeSnapshotFields returns structured inspector fields for HTTP snapshot requests/responses.
func DescribeSnapshotFields(method, path string, status int, contentType string, sizeBytes int) []core.FieldDetail {
	out := []core.FieldDetail{
		{Name: "ONVIF.Service", Raw: "Snapshot", Value: "Snapshot"},
		{Name: "HTTP.Method", Raw: method, Value: method + " " + path},
	}
	if status > 0 {
		out = append(out, core.FieldDetail{Name: "HTTP.Status", Raw: strconv.Itoa(status), Value: strconv.Itoa(status)})
	}
	if contentType != "" {
		out = append(out, core.FieldDetail{Name: "HTTP.ContentType", Raw: contentType, Value: contentType})
	}
	if sizeBytes > 0 {
		out = append(out, core.FieldDetail{Name: "Snapshot.Bytes", Raw: strconv.Itoa(sizeBytes), Value: fmt.Sprintf("%d B", sizeBytes)})
	}
	return out
}

// DescribeDiscoveryFields returns structured inspector fields for WS-Discovery UDP messages.
func DescribeDiscoveryFields(msg *DiscoveryMsg) []core.FieldDetail {
	if msg == nil {
		return []core.FieldDetail{{Name: "WSD.Kind", Raw: "unknown", Value: "WS-Discovery datagram"}}
	}
	out := []core.FieldDetail{
		{Name: "WSD.Kind", Raw: msg.Kind, Value: msg.Kind},
	}
	if msg.Action != "" {
		out = append(out, core.FieldDetail{Name: "WSA.Action", Raw: msg.Action, Value: msg.Action})
	}
	if msg.MessageID != "" {
		out = append(out, core.FieldDetail{Name: "WSA.MessageID", Raw: msg.MessageID, Value: msg.MessageID})
	}
	if msg.RelatesTo != "" {
		out = append(out, core.FieldDetail{Name: "WSA.RelatesTo", Raw: msg.RelatesTo, Value: msg.RelatesTo})
	}
	if msg.To != "" {
		out = append(out, core.FieldDetail{Name: "WSA.To", Raw: msg.To, Value: msg.To})
	}
	if msg.EndpointUUID != "" {
		out = append(out, core.FieldDetail{Name: "WSD.UUID", Raw: msg.EndpointUUID, Value: msg.EndpointUUID})
	}
	if msg.Types != "" {
		out = append(out, core.FieldDetail{Name: "WSD.Types", Raw: msg.Types, Value: msg.Types})
	}
	if msg.XAddrs != "" {
		out = append(out, core.FieldDetail{Name: "WSD.XAddrs", Raw: msg.XAddrs, Value: msg.XAddrs})
	}
	if msg.Scopes != "" {
		out = append(out, core.FieldDetail{Name: "WSD.Scopes", Raw: "scopes", Value: msg.Scopes})
	}
	if len(msg.Matches) > 0 {
		out = append(out, core.FieldDetail{Name: "WSD.MatchCount", Raw: strconv.Itoa(len(msg.Matches)), Value: strconv.Itoa(len(msg.Matches))})
	}
	return out
}
