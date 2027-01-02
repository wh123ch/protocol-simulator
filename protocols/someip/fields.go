package someip

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeSOMEIPFields parses any SOME/IP or SOME/IP-SD frame (including empty,
// short, truncated, or malformed frames) into non-empty FieldDetail slices with
// non-empty Name entries.
func DescribeSOMEIPFields(raw []byte) []core.FieldDetail {
	if len(raw) == 0 {
		return []core.FieldDetail{{
			Name:  core.Tr("状态", "Status"),
			Raw:   "",
			Value: core.Tr("空报文", "Empty frame"),
		}}
	}
	if len(raw) < HeaderLen {
		return []core.FieldDetail{{
			Name:  core.Tr("异常短帧", "Short Frame"),
			Raw:   strings.ToUpper(hex.EncodeToString(raw)),
			Value: fmt.Sprintf(core.Tr("仅 %d 字节，不足 SOME/IP 16 字节报头", "Only %d bytes, shorter than 16-byte SOME/IP header"), len(raw)),
		}}
	}

	h, _ := DecodeHeader(raw[:HeaderLen])
	methodLabel := core.Tr("方法ID (MethodID)", "MethodID")
	if IsEventID(h.MethodID) && !IsSDHeader(h) {
		methodLabel = core.Tr("事件ID (EventID)", "EventID")
	} else if IsSDHeader(h) {
		methodLabel = core.Tr("方法ID (SD 固定)", "MethodID (SD)")
	}
	svcExtra := LookupServiceName(h.ServiceID)
	mExtra := LookupMethodOrEventName(h.ServiceID, h.MethodID)

	svcVal := fmt.Sprintf("0x%04X", h.ServiceID)
	if IsSDHeader(h) {
		svcVal += " (SOME/IP-SD)"
	} else if svcExtra != "" {
		svcVal += " (" + svcExtra + ")"
	}
	methodVal := fmt.Sprintf("0x%04X", h.MethodID)
	if IsSDHeader(h) {
		methodVal += " (Service Discovery)"
	} else if mExtra != "" {
		methodVal += " (" + mExtra + ")"
	} else if IsEventID(h.MethodID) {
		methodVal += core.Tr(" (事件通知位=1)", " (Event bit=1)")
	}

	lengthNote := fmt.Sprintf(core.Tr("%d B (载荷=%d B)", "%d B (payload=%d B)"), h.Length, int64(h.Length)-HeaderPart2Len)
	if h.Length < HeaderPart2Len {
		lengthNote = fmt.Sprintf(core.Tr("%d B (非法: 小于 8!)", "%d B (invalid: < 8!)"), h.Length)
	}
	protoVal := fmt.Sprintf("0x%02X", h.ProtocolVersion)
	if h.ProtocolVersion != SOMEIPProtoVer {
		protoVal += core.Tr(" (非法版本, 期望 0x01)", " (invalid version, expect 0x01)")
	}

	fields := []core.FieldDetail{
		{Name: core.Tr("服务ID (ServiceID)", "ServiceID"), Raw: fmt.Sprintf("%02X %02X", raw[0], raw[1]), Value: svcVal},
		{Name: methodLabel, Raw: fmt.Sprintf("%02X %02X", raw[2], raw[3]), Value: methodVal},
		{Name: core.Tr("长度 (Length)", "Length"), Raw: strings.ToUpper(hex.EncodeToString(raw[4:8])), Value: lengthNote},
		{Name: core.Tr("客户端ID (ClientID)", "ClientID"), Raw: fmt.Sprintf("%02X %02X", raw[8], raw[9]), Value: fmt.Sprintf("0x%04X", h.ClientID)},
		{Name: core.Tr("会话ID (SessionID)", "SessionID"), Raw: fmt.Sprintf("%02X %02X", raw[10], raw[11]), Value: fmt.Sprintf("0x%04X (%d)", h.SessionID, h.SessionID)},
		{Name: core.Tr("协议版本 (ProtocolVersion)", "ProtocolVersion"), Raw: fmt.Sprintf("%02X", h.ProtocolVersion), Value: protoVal},
		{Name: core.Tr("接口版本 (InterfaceVersion)", "InterfaceVersion"), Raw: fmt.Sprintf("%02X", h.InterfaceVersion), Value: fmt.Sprintf("%d (0x%02X)", h.InterfaceVersion, h.InterfaceVersion)},
		{Name: core.Tr("消息类型 (MessageType)", "MessageType"), Raw: fmt.Sprintf("%02X", h.MessageType), Value: MessageTypeName(h.MessageType)},
		{Name: core.Tr("返回码 (ReturnCode)", "ReturnCode"), Raw: fmt.Sprintf("%02X", h.ReturnCode), Value: ReturnCodeDesc(h.ReturnCode)},
	}

	if h.Length < HeaderPart2Len {
		return fields
	}
	payloadOff := HeaderLen
	payloadEnd := HeaderPart1Len + int(h.Length)
	if payloadEnd > len(raw) {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("截断警告", "Truncation Warning"),
			Raw:   fmt.Sprintf("%d/%d", len(raw), payloadEnd),
			Value: fmt.Sprintf(core.Tr("实际收到 %d B，报文头声明总长 %d B", "Received %d B, header declares %d B total"), len(raw), payloadEnd),
		})
		payloadEnd = len(raw)
	}
	if payloadOff >= payloadEnd {
		return fields
	}
	body := raw[payloadOff:payloadEnd]

	// Optional 4-byte SOME/IP-TP header
	if h.MessageType&MsgTypeTPMask != 0 {
		if len(body) < TPHeaderLen {
			fields = append(fields, core.FieldDetail{
				Name:  "SOME/IP-TP",
				Raw:   strings.ToUpper(hex.EncodeToString(body)),
				Value: core.Tr("TP 报头被截断 (<4B)", "Truncated TP header (<4B)"),
			})
			return fields
		}
		tp, _ := DecodeTPHeader(body)
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("SOME/IP-TP 分段头", "SOME/IP-TP Header"),
			Raw:   strings.ToUpper(hex.EncodeToString(body[0:4])),
			Value: fmt.Sprintf("Offset=%d B, MoreSegments=%v", tp.Offset, tp.MoreSegments),
		})
		body = body[TPHeaderLen:]
		if len(body) == 0 {
			return fields
		}
	}

	// SOME/IP-SD detailed dissection
	if IsSDHeader(h) {
		sd, err := DecodeSDPayload(body)
		if err != nil {
			fields = append(fields, core.FieldDetail{
				Name:  core.Tr("SD 解析错误", "SD Decode Error"),
				Raw:   truncateHex(body, 32),
				Value: err.Error(),
			})
			return fields
		}
		var flagParts []string
		if sd.Flags&SDFlagReboot != 0 {
			flagParts = append(flagParts, "Reboot(0x80)")
		}
		if sd.Flags&SDFlagUnicast != 0 {
			flagParts = append(flagParts, "Unicast(0x40)")
		}
		if sd.Flags&SDFlagExplicitInitReq != 0 {
			flagParts = append(flagParts, "ExplicitInit(0x20)")
		}
		flagStr := core.Tr("无", "None")
		if len(flagParts) > 0 {
			flagStr = strings.Join(flagParts, "|")
		}
		entriesLen := binary.BigEndian.Uint32(body[4:8])
		optLenOff := 8 + int(entriesLen)
		optsLen := binary.BigEndian.Uint32(body[optLenOff : optLenOff+4])
		fields = append(fields,
			core.FieldDetail{Name: "SD Flags", Raw: fmt.Sprintf("%02X", sd.Flags), Value: flagStr},
			core.FieldDetail{Name: core.Tr("SD Entries 长度", "SD Entries Length"), Raw: strings.ToUpper(hex.EncodeToString(body[4:8])), Value: fmt.Sprintf(core.Tr("%d B (%d 条)", "%d B (%d entries)"), entriesLen, len(sd.Entries))},
		)
		for i, e := range sd.Entries {
			name := fmt.Sprintf("SD Entry[%d]", i)
			rawOff := 8 + i*SDEntryLen
			rawSlice := body[rawOff : rawOff+SDEntryLen]
			et := SDEntryTypeName(e.Type, e.TTL)
			var val string
			if e.IsServiceEntry() {
				val = fmt.Sprintf("%s Svc=0x%04X Inst=0x%04X Ver=%d.%d TTL=%ds Opt1=%d#%d Opt2=%d#%d",
					et, e.ServiceID, e.InstanceID, e.MajorVersion, e.MinorVersion, e.TTL,
					e.IndexFirstOpt, e.NumFirstOpt, e.IndexSecondOpt, e.NumSecondOpt)
			} else {
				val = fmt.Sprintf("%s Svc=0x%04X Inst=0x%04X EG=0x%04X Ver=%d TTL=%ds Init=%v Cnt=%d Opt1=%d#%d",
					et, e.ServiceID, e.InstanceID, e.EventgroupID, e.MajorVersion, e.TTL,
					e.InitialDataReq, e.Counter, e.IndexFirstOpt, e.NumFirstOpt)
			}
			fields = append(fields, core.FieldDetail{Name: name, Raw: strings.ToUpper(hex.EncodeToString(rawSlice)), Value: val})
		}
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("SD Options 长度", "SD Options Length"),
			Raw:   strings.ToUpper(hex.EncodeToString(body[optLenOff : optLenOff+4])),
			Value: fmt.Sprintf(core.Tr("%d B (%d 项)", "%d B (%d options)"), optsLen, len(sd.Options)),
		})
		for i, opt := range sd.Options {
			name := fmt.Sprintf("SD Option[%d]", i)
			tName := SDOptionTypeName(opt.Type)
			var val string
			switch opt.Type {
			case SDOptionIPv4Endpoint, SDOptionIPv4Multicast, SDOptionIPv4SDEndpoint,
				SDOptionIPv6Endpoint, SDOptionIPv6Multicast, SDOptionIPv6SDEndpoint:
				val = fmt.Sprintf("%s %s:%d (%s)", tName, opt.IP, opt.Port, L4ProtoName(opt.L4Proto))
			case SDOptionLoadBalancing:
				val = fmt.Sprintf("%s priority=%d weight=%d", tName, opt.Priority, opt.Weight)
			case SDOptionConfiguration:
				val = fmt.Sprintf("%s [%s]", tName, strings.Join(opt.Config, "; "))
			default:
				val = fmt.Sprintf("%s data=%s", tName, opt.RawHex)
			}
			fields = append(fields, core.FieldDetail{Name: name, Raw: fmt.Sprintf("Type=0x%02X", opt.Type), Value: val})
		}
		return fields
	}

	// Regular RPC / Event payload preview
	preview := DecodeDemoPayloadPreview(h.ServiceID, h.MethodID, h.MessageType, body)
	fields = append(fields, core.FieldDetail{
		Name:  core.Tr("载荷 (Payload)", "Payload"),
		Raw:   truncateHex(body, 48),
		Value: preview,
	})
	return fields
}

func FormatMessageSummary(msg *Message) string {
	if msg == nil {
		return core.Tr("无效 SOME/IP 报文", "Invalid SOME/IP frame")
	}
	h := msg.Header
	if IsSDHeader(h) {
		sd, err := DecodeSDMessage(msg)
		if err != nil {
			return fmt.Sprintf("SOME/IP-SD (%s)", err.Error())
		}
		var tags []string
		for _, e := range sd.Entries {
			tag := SDEntryTypeName(e.Type, e.TTL)
			if e.IsServiceEntry() {
				tags = append(tags, fmt.Sprintf("[%s 0x%04X]", tag, e.ServiceID))
			} else {
				tags = append(tags, fmt.Sprintf("[%s 0x%04X/EG 0x%04X]", tag, e.ServiceID, e.EventgroupID))
			}
		}
		if len(tags) == 0 {
			return fmt.Sprintf("SOME/IP-SD Session=%d (0 entries)", h.SessionID)
		}
		return "SOME/IP-SD " + strings.Join(tags, " ")
	}
	mt := MessageTypeName(h.MessageType)
	svc := fmt.Sprintf("0x%04X", h.ServiceID)
	if name := LookupServiceName(h.ServiceID); name != "" {
		svc += "(" + name + ")"
	}
	meth := fmt.Sprintf("0x%04X", h.MethodID)
	if name := LookupMethodOrEventName(h.ServiceID, h.MethodID); name != "" {
		meth += "(" + name + ")"
	}
	if h.ReturnCode != RetOK || (h.MessageType&MsgTypeNoFlagsMask) == MsgTypeError {
		return fmt.Sprintf("%s %s.%s Sess=%d %s", mt, svc, meth, h.SessionID, ReturnCodeName(h.ReturnCode))
	}
	return fmt.Sprintf("%s %s.%s Sess=%d (%dB)", mt, svc, meth, h.SessionID, len(msg.Payload))
}

func truncateHex(b []byte, maxBytes int) string {
	if len(b) <= maxBytes {
		return strings.ToUpper(hex.EncodeToString(b))
	}
	return strings.ToUpper(hex.EncodeToString(b[:maxBytes])) + "..."
}
