package h323

import (
	"fmt"
	"strings"

	"protosim/core"
)

func formatAliasList(list []AliasAddr) string {
	parts := make([]string, 0, len(list))
	for _, a := range list {
		if s := a.String(); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ", ")
}

func formatAddrList(list []TransportAddrIPv4) string {
	parts := make([]string, 0, len(list))
	for _, a := range list {
		parts = append(parts, a.String())
	}
	return strings.Join(parts, ", ")
}

func describeQ931Fields(frameLen int, m *Q931Message) []core.FieldDetail {
	if m == nil {
		return []core.FieldDetail{{
			Name:  core.Tr("TPKT 原始帧", "TPKT Raw Frame"),
			Raw:   fmt.Sprintf("%d B", frameLen),
			Value: core.Tr("未解析 Q.931 载荷", "Unparsed Q.931 payload"),
		}}
	}
	crvFlag := "0 (orig→dest)"
	if m.CallRefFlag {
		crvFlag = "1 (dest→orig)"
	}
	out := []core.FieldDetail{
		{Name: "TPKT", Raw: fmt.Sprintf("03 00 %04X", frameLen), Value: fmt.Sprintf("RFC 1006, %d B", frameLen)},
		{Name: core.Tr("Q.931 协议判别符", "Q.931 PD"), Raw: fmt.Sprintf("0x%02X", m.ProtocolDiscriminator), Value: "Q.931 / I.451"},
		{Name: core.Tr("呼叫参考值 (CRV)", "Call Ref Value"), Raw: fmt.Sprintf("0x%04X", m.CallRefValue), Value: fmt.Sprintf("%d (%s)", m.CallRefValue, crvFlag)},
		{Name: core.Tr("消息类型", "Message Type"), Raw: fmt.Sprintf("0x%02X", m.MessageType), Value: Q931MessageName(m.MessageType)},
	}
	if len(m.BearerCapability) > 0 {
		out = append(out, core.FieldDetail{
			Name:  "Bearer Capability (0x04)",
			Raw:   core.FormatHexBytes(m.BearerCapability),
			Value: core.Tr("ITU 64k 语音承载", "ITU 64k speech bearer"),
		})
	}
	if m.CallingParty != "" {
		out = append(out, core.FieldDetail{Name: core.Tr("主叫号码 (0x6C)", "Calling Party (0x6C)"), Raw: m.CallingParty, Value: m.CallingParty})
	}
	if m.CalledParty != "" {
		out = append(out, core.FieldDetail{Name: core.Tr("被叫号码 (0x70)", "Called Party (0x70)"), Raw: m.CalledParty, Value: m.CalledParty})
	}
	if m.Display != "" {
		out = append(out, core.FieldDetail{Name: "Display (0x28)", Raw: fmt.Sprintf("%d B", len(m.Display)), Value: m.Display})
	}
	if m.HasCause {
		out = append(out, core.FieldDetail{
			Name:  core.Tr("释放原因 (Cause 0x08)", "Cause (0x08)"),
			Raw:   fmt.Sprintf("%d (loc=%d)", m.CauseValue, m.CauseLocation),
			Value: Q931CauseName(m.CauseValue),
		})
	}
	if m.UUIE != nil {
		out = append(out, describeUUIEFields(m.UUIE, len(m.UserUserRaw))...)
	} else if len(m.UserUserRaw) > 0 {
		out = append(out, core.FieldDetail{
			Name:  "User-User (0x7E)",
			Raw:   fmt.Sprintf("PD=0x%02X, %d B", m.UserUserPD, len(m.UserUserRaw)),
			Value: core.Tr("原始 ASN.1 PER 载荷", "Raw ASN.1 PER payload"),
		})
	}
	return out
}

func describeUUIEFields(u *H323UserInformation, rawLen int) []core.FieldDetail {
	out := []core.FieldDetail{
		{Name: "H.225 UU-PDU", Raw: fmt.Sprintf("%d B (PER)", rawLen), Value: u.BodyKind},
		{Name: "protocolIdentifier", Raw: u.ProtocolID, Value: u.ProtocolID},
	}
	if u.H245Address != nil {
		out = append(out, core.FieldDetail{Name: "h245Address", Raw: u.H245Address.String(), Value: u.H245Address.String()})
	}
	if len(u.SourceAliases) > 0 {
		s := formatAliasList(u.SourceAliases)
		out = append(out, core.FieldDetail{Name: "sourceAddress", Raw: fmt.Sprintf("%d", len(u.SourceAliases)), Value: s})
	}
	if len(u.DestAliases) > 0 {
		s := formatAliasList(u.DestAliases)
		out = append(out, core.FieldDetail{Name: "destinationAddress", Raw: fmt.Sprintf("%d", len(u.DestAliases)), Value: s})
	}
	if u.HasCallID {
		g := FormatGUID(u.CallIdentifier)
		out = append(out, core.FieldDetail{Name: "callIdentifier", Raw: "16 B GUID", Value: g})
	}
	if u.HasReleaseReason {
		out = append(out, core.FieldDetail{Name: "releaseComplete.reason", Raw: fmt.Sprintf("%d", u.ReleaseReason), Value: fmt.Sprintf("idx=%d", u.ReleaseReason)})
	}
	if u.FacilityStartH245 {
		out = append(out, core.FieldDetail{Name: "facility.reason", Raw: "ext:1", Value: "startH245"})
	}
	out = append(out, core.FieldDetail{Name: "h245Tunnelling", Raw: fmt.Sprintf("%v", u.H245Tunnelling), Value: fmt.Sprintf("%v", u.H245Tunnelling)})
	return out
}

func describeRASFields(m *RASMessage, rawLen int) []core.FieldDetail {
	if m == nil {
		return []core.FieldDetail{{
			Name:  "H.225 RAS",
			Raw:   fmt.Sprintf("%d B", rawLen),
			Value: core.Tr("未解析 RAS 数据报", "Unparsed RAS datagram"),
		}}
	}
	out := []core.FieldDetail{
		{Name: "H.225 RAS", Raw: fmt.Sprintf("idx=%d, %d B", m.RawIndex, rawLen), Value: m.Kind},
		{Name: "requestSeqNum", Raw: fmt.Sprintf("%d", m.RequestSeqNum), Value: fmt.Sprintf("%d", m.RequestSeqNum)},
	}
	if m.ProtocolID != "" {
		out = append(out, core.FieldDetail{Name: "protocolIdentifier", Raw: m.ProtocolID, Value: m.ProtocolID})
	}
	if m.GatekeeperID != "" {
		out = append(out, core.FieldDetail{Name: "gatekeeperIdentifier", Raw: m.GatekeeperID, Value: m.GatekeeperID})
	}
	if m.EndpointID != "" {
		out = append(out, core.FieldDetail{Name: "endpointIdentifier", Raw: m.EndpointID, Value: m.EndpointID})
	}
	if m.RASAddress != nil {
		out = append(out, core.FieldDetail{Name: "rasAddress", Raw: m.RASAddress.String(), Value: m.RASAddress.String()})
	}
	if len(m.RASAddresses) > 0 {
		out = append(out, core.FieldDetail{Name: "rasAddress[]", Raw: fmt.Sprintf("%d", len(m.RASAddresses)), Value: formatAddrList(m.RASAddresses)})
	}
	if len(m.CallSignalAddresses) > 0 {
		out = append(out, core.FieldDetail{Name: "callSignalAddress[]", Raw: fmt.Sprintf("%d", len(m.CallSignalAddresses)), Value: formatAddrList(m.CallSignalAddresses)})
	}
	if m.DestCallSignalAddress != nil {
		out = append(out, core.FieldDetail{Name: "destCallSignalAddress", Raw: m.DestCallSignalAddress.String(), Value: m.DestCallSignalAddress.String()})
	}
	if len(m.Aliases) > 0 {
		out = append(out, core.FieldDetail{Name: "aliasAddress", Raw: fmt.Sprintf("%d", len(m.Aliases)), Value: formatAliasList(m.Aliases)})
	}
	if len(m.SrcAliases) > 0 {
		out = append(out, core.FieldDetail{Name: "srcInfo", Raw: fmt.Sprintf("%d", len(m.SrcAliases)), Value: formatAliasList(m.SrcAliases)})
	}
	if len(m.DestAliases) > 0 {
		out = append(out, core.FieldDetail{Name: "destinationInfo", Raw: fmt.Sprintf("%d", len(m.DestAliases)), Value: formatAliasList(m.DestAliases)})
	}
	if m.BandWidth > 0 {
		out = append(out, core.FieldDetail{Name: "bandWidth", Raw: fmt.Sprintf("%d", m.BandWidth), Value: fmt.Sprintf("%.1f kbps", float64(m.BandWidth)*0.1)})
	}
	if m.TimeToLive > 0 {
		out = append(out, core.FieldDetail{Name: "timeToLive", Raw: fmt.Sprintf("%d", m.TimeToLive), Value: fmt.Sprintf("%d s", m.TimeToLive)})
	}
	if m.CallRefValue > 0 {
		out = append(out, core.FieldDetail{Name: "callReferenceValue", Raw: fmt.Sprintf("0x%04X", m.CallRefValue), Value: fmt.Sprintf("%d", m.CallRefValue)})
	}
	if m.HasCallID {
		out = append(out, core.FieldDetail{Name: "callIdentifier", Raw: "16 B GUID", Value: FormatGUID(m.CallIdentifier)})
	}
	if m.Kind == RASGRJ || m.Kind == RASRRJ || m.Kind == RASURJ || m.Kind == RASARJ || m.Kind == RASDRJ {
		out = append(out, core.FieldDetail{Name: "rejectReason", Raw: fmt.Sprintf("%d", m.RejectReason), Value: fmt.Sprintf("idx=%d", m.RejectReason)})
	}
	return out
}

func describeH245Fields(frameLen int, m *H245Message) []core.FieldDetail {
	if m == nil {
		return []core.FieldDetail{{
			Name:  "H.245",
			Raw:   fmt.Sprintf("%d B", frameLen),
			Value: core.Tr("未解析 H.245 载荷", "Unparsed H.245 payload"),
		}}
	}
	out := []core.FieldDetail{
		{Name: "TPKT", Raw: fmt.Sprintf("03 00 %04X", frameLen), Value: fmt.Sprintf("RFC 1006, %d B", frameLen)},
		{Name: "H.245 PDU", Raw: m.Kind, Value: m.Kind},
	}
	switch m.Kind {
	case H245TCS:
		out = append(out,
			core.FieldDetail{Name: "sequenceNumber", Raw: fmt.Sprintf("%d", m.SeqNum), Value: fmt.Sprintf("%d", m.SeqNum)},
			core.FieldDetail{Name: "protocolIdentifier", Raw: H245ProtocolOID, Value: H245ProtocolOID},
			core.FieldDetail{Name: core.Tr("音频能力", "AudioCodecs"), Raw: fmt.Sprintf("%d", len(m.Codecs)), Value: strings.Join(m.Codecs, ", ")},
		)
	case H245TCSAck, H245TCSReject:
		out = append(out, core.FieldDetail{Name: "sequenceNumber", Raw: fmt.Sprintf("%d", m.SeqNum), Value: fmt.Sprintf("%d", m.SeqNum)})
	case H245MSD:
		out = append(out,
			core.FieldDetail{Name: "terminalType", Raw: fmt.Sprintf("%d", m.TerminalType), Value: fmt.Sprintf("%d", m.TerminalType)},
			core.FieldDetail{Name: "statusDeterminationNumber", Raw: fmt.Sprintf("%d", m.StatusNumber), Value: fmt.Sprintf("%d", m.StatusNumber)},
		)
	case H245MSDAck:
		out = append(out, core.FieldDetail{Name: "decision", Raw: m.MasterSlaveIs, Value: m.MasterSlaveIs})
	case H245OLC:
		out = append(out,
			core.FieldDetail{Name: "forwardLCN", Raw: fmt.Sprintf("%d", m.ForwardLCN), Value: fmt.Sprintf("%d", m.ForwardLCN)},
			core.FieldDetail{Name: "sessionID", Raw: fmt.Sprintf("%d", m.SessionID), Value: fmt.Sprintf("%d", m.SessionID)},
			core.FieldDetail{Name: "dataType", Raw: m.Codec, Value: fmt.Sprintf("%s (%d frames)", m.Codec, m.Frames)},
		)
		if m.MediaChannel != nil {
			out = append(out, core.FieldDetail{Name: "mediaChannel (RTP)", Raw: m.MediaChannel.String(), Value: m.MediaChannel.String()})
		}
		if m.MediaControlCh != nil {
			out = append(out, core.FieldDetail{Name: "mediaControlChannel (RTCP)", Raw: m.MediaControlCh.String(), Value: m.MediaControlCh.String()})
		}
	case H245OLCAck:
		out = append(out, core.FieldDetail{Name: "forwardLCN", Raw: fmt.Sprintf("%d", m.ForwardLCN), Value: fmt.Sprintf("%d", m.ForwardLCN)})
		if m.SessionID > 0 {
			out = append(out, core.FieldDetail{Name: "sessionID", Raw: fmt.Sprintf("%d", m.SessionID), Value: fmt.Sprintf("%d", m.SessionID)})
		}
		if m.MediaChannel != nil {
			out = append(out, core.FieldDetail{Name: "mediaChannel (RTP)", Raw: m.MediaChannel.String(), Value: m.MediaChannel.String()})
		}
		if m.MediaControlCh != nil {
			out = append(out, core.FieldDetail{Name: "mediaControlChannel (RTCP)", Raw: m.MediaControlCh.String(), Value: m.MediaControlCh.String()})
		}
	case H245CLC, H245CLCAck, H245OLCReject, H245OLCConfirm:
		out = append(out, core.FieldDetail{Name: "forwardLCN", Raw: fmt.Sprintf("%d", m.ForwardLCN), Value: fmt.Sprintf("%d", m.ForwardLCN)})
		if m.CLCSource != "" {
			out = append(out, core.FieldDetail{Name: "source", Raw: m.CLCSource, Value: m.CLCSource})
		}
	case H245EndSession:
		out = append(out, core.FieldDetail{Name: "command", Raw: "disconnect", Value: core.Tr("断开 H.245 会话", "Disconnect H.245 session")})
	}
	return out
}

func describeRTPFields(summary string, ssrc uint32, pt uint8, txPkts, rxPkts uint64, jitterMs float64, lossPct float64) []core.FieldDetail {
	codec := CodecPCMU
	if pt == 8 {
		codec = CodecPCMA
	}
	return []core.FieldDetail{
		{Name: "RTP/RTCP", Raw: fmt.Sprintf("PT=%d (%s)", pt, codec), Value: summary},
		{Name: "SSRC", Raw: fmt.Sprintf("0x%08X", ssrc), Value: fmt.Sprintf("0x%08X", ssrc)},
		{Name: core.Tr("收发包数", "RX / TX Packets"), Raw: fmt.Sprintf("%d / %d", rxPkts, txPkts), Value: fmt.Sprintf("RX=%d TX=%d", rxPkts, txPkts)},
		{Name: core.Tr("抖动 / 丢包", "Jitter / Loss"), Raw: fmt.Sprintf("%.2fms / %.1f%%", jitterMs, lossPct), Value: fmt.Sprintf("%.2fms / %.1f%%", jitterMs, lossPct)},
	}
}
