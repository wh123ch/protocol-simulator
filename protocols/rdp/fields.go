package rdp

import (
	"fmt"
	"strings"

	"protosim/core"
)

func hexPreview(b []byte, limit int) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) <= limit {
		return core.FormatHexBytes(b)
	}
	return core.FormatHexBytes(b[:limit]) + fmt.Sprintf(" ... (%dB)", len(b))
}

func f(name, raw, value string) core.FieldDetail {
	return core.FieldDetail{Name: name, Raw: raw, Value: value}
}

func FieldsGenericRaw(layer string, raw []byte) []core.FieldDetail {
	return []core.FieldDetail{
		f(layer, hexPreview(raw, 16), fmt.Sprintf("%dB", len(raw))),
	}
}

// FieldsTPKTX224CR decodes Stage 1 Client->Server TPKT + X.224 CR + RDP_NEG_REQ.
func FieldsTPKTX224CR(frame []byte, cr *X224CR) []core.FieldDetail {
	if cr == nil {
		return FieldsGenericRaw("TPKT/X.224 CR", frame)
	}
	out := []core.FieldDetail{
		f("TPKT", hexPreview(frame[:min(4, len(frame))], 4), fmt.Sprintf("Slow-Path v%d len=%d", TPKTVersion, cr.TPKTLen)),
		f("X.224 CR", fmt.Sprintf("LI=%d Type=0xE0", cr.LI), fmt.Sprintf("dstRef=0x%04X srcRef=0x%04X class=%d", cr.DstRef, cr.SrcRef, cr.ClassOption)),
	}
	if cr.Cookie != "" {
		out = append(out, f("Cookie", "", cr.Cookie))
	}
	if cr.HasNegReq {
		out = append(out, f("RDP_NEG_REQ", fmt.Sprintf("type=0x01 flags=0x%02X len=%d", cr.NegFlags, cr.NegLen),
			fmt.Sprintf("flags=%s requested=%s", NegReqFlagsString(cr.NegFlags), ProtocolFlagsString(cr.RequestedProtocols))))
		if cr.HasCorrelationInfo {
			out = append(out, f("RDP_CORRELATION_INFO", fmt.Sprintf("type=0x06 len=%d", cr.CorrelationLen),
				core.Tr("已跳过 36B 关联扩展", "Skipped 36B correlation extension")))
		}
	} else {
		out = append(out, f("RDP_NEG_REQ", "-", core.Tr("未携带（回退 PROTOCOL_RDP）", "Absent (legacy PROTOCOL_RDP)")))
	}
	return out
}

// FieldsTPKTX224CC decodes Stage 1 Server->Client TPKT + X.224 CC + RDP_NEG_RSP / FAILURE.
func FieldsTPKTX224CC(frame []byte, cc *X224CC) []core.FieldDetail {
	if cc == nil {
		return FieldsGenericRaw("TPKT/X.224 CC", frame)
	}
	out := []core.FieldDetail{
		f("TPKT", hexPreview(frame[:min(4, len(frame))], 4), fmt.Sprintf("Slow-Path v%d len=%d", TPKTVersion, cc.TPKTLen)),
		f("X.224 CC", fmt.Sprintf("LI=%d Type=0xD0", cc.LI), fmt.Sprintf("dstRef=0x%04X srcRef=0x%04X class=%d", cc.DstRef, cc.SrcRef, cc.ClassOption)),
	}
	if !cc.HasNeg {
		return out
	}
	if cc.NegType == NegTypeRsp {
		out = append(out, f("RDP_NEG_RSP", fmt.Sprintf("type=0x02 flags=0x%02X len=%d", cc.NegFlags, cc.NegLen),
			fmt.Sprintf("selected=%s flags=%s", ProtocolFlagsString(cc.SelectedProtocol), NegRspFlagsString(cc.NegFlags))))
	} else {
		out = append(out, f("RDP_NEG_FAILURE", fmt.Sprintf("type=0x03 code=0x%08X", cc.FailureCode), NegFailureCodeString(cc.FailureCode)))
	}
	return out
}

// FieldsMCSConnectInitial decodes Stage 3 MCS Connect-Initial + GCC Client Data Blocks.
func FieldsMCSConnectInitial(frame []byte, ci *MCSConnectInitial) []core.FieldDetail {
	if ci == nil {
		return FieldsGenericRaw("MCS Connect-Initial", frame)
	}
	out := []core.FieldDetail{
		f("TPKT/X.224", hexPreview(frame[:min(7, len(frame))], 7), fmt.Sprintf("DT (02 F0 80) len=%d", len(frame))),
		f("MCS Connect-Initial", "0x7F 0x65 (BER)", fmt.Sprintf("upward=%v userData=%dB", ci.UpwardFlag, len(ci.RawUserData))),
		f("DomainParameters", "target", fmt.Sprintf("ch=%d usr=%d maxPDU=%d ver=%d",
			ci.TargetParams.MaxChannelIDs, ci.TargetParams.MaxUserIDs, ci.TargetParams.MaxMCSPDUsize, ci.TargetParams.ProtocolVersion)),
	}
	if ci.GCC != nil {
		g := ci.GCC
		out = append(out,
			f("GCC Header", "OID 0.0.20.124.0.1", "H.221=Duca"),
			f("CS_CORE", "0xC001", fmt.Sprintf("ver=0x%08X %dx%d name=%s early=0x%04X",
				g.Version, g.DesktopWidth, g.DesktopHeight, g.ClientName, g.EarlyCapabilityFlags)),
		)
		if g.HasServerSelectedProto {
			out = append(out, f("CS_CORE.serverSelectedProtocol", "offset 212", ProtocolFlagsString(g.ServerSelectedProtocol)))
		}
		out = append(out, f("CS_SECURITY", "0xC002", fmt.Sprintf("enc=0x%X ext=0x%X", g.EncryptionMethods, g.ExtEncryptionMethods)))
		if len(g.Channels) > 0 {
			var names []string
			for _, ch := range g.Channels {
				names = append(names, fmt.Sprintf("%s(0x%X)", ch.Name, ch.Options))
			}
			out = append(out, f("CS_NET", "0xC003", fmt.Sprintf("count=%d: %s", len(g.Channels), strings.Join(names, ", "))))
		}
	}
	return out
}

// FieldsMCSConnectResponse decodes Stage 3 MCS Connect-Response + GCC Server Data Blocks.
func FieldsMCSConnectResponse(frame []byte, cr *MCSConnectResponse) []core.FieldDetail {
	if cr == nil {
		return FieldsGenericRaw("MCS Connect-Response", frame)
	}
	out := []core.FieldDetail{
		f("TPKT/X.224", hexPreview(frame[:min(7, len(frame))], 7), fmt.Sprintf("DT (02 F0 80) len=%d", len(frame))),
		f("MCS Connect-Response", "0x7F 0x66 (BER)", fmt.Sprintf("result=%d calledId=%d userData=%dB", cr.Result, cr.CalledConnectID, len(cr.RawUserData))),
		f("DomainParameters", "server", fmt.Sprintf("ch=%d usr=%d maxPDU=%d ver=%d",
			cr.DomainParams.MaxChannelIDs, cr.DomainParams.MaxUserIDs, cr.DomainParams.MaxMCSPDUsize, cr.DomainParams.ProtocolVersion)),
	}
	if cr.GCC != nil {
		g := cr.GCC
		out = append(out,
			f("GCC Header", "OID 0.0.20.124.0.1", "H.221=McDn"),
			f("SC_CORE", "0x0C01", fmt.Sprintf("ver=0x%08X reqProto=%s early=0x%08X",
				g.Version, ProtocolFlagsString(g.ClientRequestedProtocols), g.EarlyCapabilityFlags)),
			f("SC_SECURITY", "0x0C02", fmt.Sprintf("method=%d level=%d (TLS 12B)", g.EncryptionMethod, g.EncryptionLevel)),
		)
		var chs []string
		for i, id := range g.ChannelIDs {
			if i < len(g.Channels) && g.Channels[i].Name != "" {
				chs = append(chs, fmt.Sprintf("%s->%d", g.Channels[i].Name, id))
			} else {
				chs = append(chs, fmt.Sprintf("%d", id))
			}
		}
		padNote := ""
		if len(g.ChannelIDs)%2 == 1 {
			padNote = core.Tr(" (奇数通道含 2B 补零)", " (odd count padded +2B)")
		}
		out = append(out, f("SC_NET", "0x0C03", fmt.Sprintf("mcs=%d count=%d [%s]%s",
			g.MCSChannelID, len(g.ChannelIDs), strings.Join(chs, ", "), padNote)))
	}
	return out
}

// FieldsMCSDomainPDU decodes Stage 4 MCS Domain PDUs.
func FieldsMCSDomainPDU(frame []byte, p *MCSDomainPDU) []core.FieldDetail {
	if p == nil {
		return FieldsGenericRaw("MCS Domain PDU", frame)
	}
	out := []core.FieldDetail{
		f("TPKT/X.224", hexPreview(frame[:min(7, len(frame))], 7), fmt.Sprintf("DT len=%d", len(frame))),
		f("MCS PDU", mcsPDUTypeName(p.Type), fmt.Sprintf("choice=%d", p.Type)),
	}
	switch p.Type {
	case MCSPDU_AttachUserConfirm:
		out = append(out, f("AttachUserConfirm", fmt.Sprintf("result=%d", p.Result), fmt.Sprintf("userId=%d", p.Initiator)))
	case MCSPDU_ChannelJoinRequest:
		out = append(out, f("ChannelJoinRequest", fmt.Sprintf("init=%d", p.Initiator), fmt.Sprintf("channelId=%d", p.ChannelID)))
	case MCSPDU_ChannelJoinConfirm:
		out = append(out, f("ChannelJoinConfirm", fmt.Sprintf("result=%d", p.Result),
			fmt.Sprintf("userId=%d req=%d joined=%d", p.Initiator, p.Requested, p.ChannelID)))
	case MCSPDU_DisconnectProviderUltimatum:
		out = append(out, f("Reason", fmt.Sprintf("%d", p.Reason), mcsReasonName(p.Reason)))
	case MCSPDU_SendDataRequest, MCSPDU_SendDataIndication:
		out = append(out, f("MCS SendData", fmt.Sprintf("init=%d ch=%d", p.Initiator, p.ChannelID),
			fmt.Sprintf("prio=%d seg=%d userData=%dB", p.DataPriority, p.Segmentation, len(p.UserData))))
	}
	return out
}

// FieldsClientInfoPDU decodes Stage 5 Client Info PDU WITH MANDATORY PASSWORD REDACTION.
func FieldsClientInfoPDU(frame []byte, mcs *MCSDomainPDU, info *ClientInfo) []core.FieldDetail {
	if info == nil {
		return FieldsGenericRaw("Client Info PDU", frame)
	}
	out := []core.FieldDetail{
		f("TPKT/MCS", fmt.Sprintf("len=%d", len(frame)), fmt.Sprintf("ch=%d", mcsChannelSafe(mcs))),
	}
	if info.HasSecHeader {
		out = append(out, f("TS_SECURITY_HEADER", fmt.Sprintf("0x%04X / 0x%04X", info.SecFlags, info.SecFlagsHi), "SEC_INFO_PKT"))
	}
	pwdStatus := core.Tr("为空", "empty")
	if info.CbPassword > 0 || info.Password != "" {
		pwdStatus = core.Tr("非空 (已脱敏)", "non-empty (redacted)")
	}
	out = append(out,
		f("TS_INFO_PACKET", fmt.Sprintf("cp=%d flags=0x%08X", info.CodePage, info.Flags),
			fmt.Sprintf("unicode=%v autologon=%v", info.Flags&InfoUnicode != 0, info.Flags&InfoAutoLogon != 0)),
		f("Domain", fmt.Sprintf("cb=%d", info.CbDomain), info.Domain),
		f("UserName", fmt.Sprintf("cb=%d", info.CbUserName), info.UserName),
		// CRITICAL: NEVER output plaintext password bytes or characters!
		f("Password", fmt.Sprintf("cbPassword=%d", info.CbPassword), fmt.Sprintf("*** [%s]", pwdStatus)),
	)
	if info.ClientAddr != "" {
		out = append(out, f("ExtendedInfo", fmt.Sprintf("fam=0x%04X perf=0x%X", info.ClientAddrFam, info.PerfFlags), info.ClientAddr))
	}
	return out
}

// FieldsLicenseErrorPDU decodes Stage 5 License Error Message PDU.
func FieldsLicenseErrorPDU(frame []byte, mcs *MCSDomainPDU, le *LicenseError) []core.FieldDetail {
	if le == nil {
		return FieldsGenericRaw("License Error PDU", frame)
	}
	out := []core.FieldDetail{
		f("TPKT/MCS", fmt.Sprintf("len=%d", len(frame)), fmt.Sprintf("ch=%d userData=%dB", mcsChannelSafe(mcs), mcsUserDataLen(mcs))),
	}
	if le.HasSecHeader {
		out = append(out, f("TS_SECURITY_HEADER", fmt.Sprintf("0x%04X / 0x%04X", le.SecFlags, le.SecFlagsHi), "SEC_LICENSE_PKT"))
	} else {
		out = append(out, f("TS_SECURITY_HEADER", "-", core.Tr("缺失 (异常注入)", "Missing (fault injected)")))
	}
	codeStr := fmt.Sprintf("0x%08X", le.ErrorCode)
	if le.ErrorCode == LicenseErrValidClient {
		codeStr = core.Tr("STATUS_VALID_CLIENT (0x07, 免授权放行)", "STATUS_VALID_CLIENT (0x07, license bypass)")
	}
	out = append(out,
		f("LICENSE_PREAMBLE", fmt.Sprintf("msg=0x%02X ver=0x%02X size=%d", le.MsgType, le.PreambleVersion, le.MsgSize), "ERROR_ALERT"),
		f("dwErrorCode", fmt.Sprintf("0x%08X", le.ErrorCode), codeStr),
		f("dwStateTransition", fmt.Sprintf("0x%08X", le.StateTransition), "ST_NO_TRANSITION"),
		f("bbErrorInfo", fmt.Sprintf("type=0x%04X len=%d", le.BlobType, le.BlobLen), "BB_ERROR_BLOB"),
	)
	return out
}

// FieldsDemandActivePDU decodes Stage 6 Demand Active PDU.
func FieldsDemandActivePDU(frame []byte, sc *ShareControlHeader, da *DemandActivePDU) []core.FieldDetail {
	if da == nil {
		return FieldsGenericRaw("Demand Active PDU", frame)
	}
	out := []core.FieldDetail{
		f("ShareControl", fmt.Sprintf("len=%d type=0x%X ver=0x%X", sc.TotalLength, sc.PDUType, sc.PDUVersion),
			fmt.Sprintf("DEMANDACTIVEPDU src=%d", sc.PDUSource)),
		f("DemandActive", fmt.Sprintf("shareId=0x%08X", da.ShareID), fmt.Sprintf("source=%q caps=%d sessionId=%d", da.SourceDesc, da.NumCapabilities, da.SessionID)),
	}
	for _, s := range SummarizeCapabilities(da.Caps) {
		out = append(out, f("Cap:"+s.Type, fmt.Sprintf("%s (%dB)", s.TypeHex, s.Length), s.Detail))
	}
	return out
}

// FieldsConfirmActivePDU decodes Stage 6 Confirm Active PDU.
func FieldsConfirmActivePDU(frame []byte, sc *ShareControlHeader, ca *ConfirmActivePDU) []core.FieldDetail {
	if ca == nil {
		return FieldsGenericRaw("Confirm Active PDU", frame)
	}
	out := []core.FieldDetail{
		f("ShareControl", fmt.Sprintf("len=%d type=0x%X ver=0x%X", sc.TotalLength, sc.PDUType, sc.PDUVersion),
			fmt.Sprintf("CONFIRMACTIVEPDU src=%d", sc.PDUSource)),
		f("ConfirmActive", fmt.Sprintf("shareId=0x%08X orig=%d", ca.ShareID, ca.OriginatorID), fmt.Sprintf("source=%q caps=%d", ca.SourceDesc, ca.NumCapabilities)),
	}
	for _, s := range SummarizeCapabilities(ca.Caps) {
		out = append(out, f("Cap:"+s.Type, fmt.Sprintf("%s (%dB)", s.TypeHex, s.Length), s.Detail))
	}
	return out
}

// FieldsShareDataPDU decodes Stage 7/8 Slow-Path ShareData PDUs.
func FieldsShareDataPDU(frame []byte, sc *ShareControlHeader, sd *ShareDataHeader) []core.FieldDetail {
	if sd == nil {
		return FieldsGenericRaw("ShareData PDU", frame)
	}
	out := []core.FieldDetail{
		f("ShareControl", fmt.Sprintf("len=%d type=0x%X", sc.TotalLength, sc.PDUType), fmt.Sprintf("%s src=%d", shareControlTypeName(sc.PDUType), sc.PDUSource)),
		f("ShareData", fmt.Sprintf("shareId=0x%08X stream=%d", sd.ShareID, sd.StreamID),
			fmt.Sprintf("%s (0x%02X) len=%d comp=0x%02X", shareDataTypeName(sd.PDUType2), sd.PDUType2, len(sd.Payload), sd.CompressedType)),
	}
	switch sd.PDUType2 {
	case PDUType2Synchronize:
		if len(sd.Payload) >= 4 {
			mt := uint16(sd.Payload[0]) | uint16(sd.Payload[1])<<8
			tu := uint16(sd.Payload[2]) | uint16(sd.Payload[3])<<8
			out = append(out, f("Synchronize", fmt.Sprintf("msgType=%d", mt), fmt.Sprintf("targetUser=%d", tu)))
		}
	case PDUType2Control:
		if len(sd.Payload) >= 8 {
			act := uint16(sd.Payload[0]) | uint16(sd.Payload[1])<<8
			gid := uint16(sd.Payload[2]) | uint16(sd.Payload[3])<<8
			cid := uint32(sd.Payload[4]) | uint32(sd.Payload[5])<<8 | uint32(sd.Payload[6])<<16 | uint32(sd.Payload[7])<<24
			out = append(out, f("Control", controlActionName(act), fmt.Sprintf("grantId=%d controlId=%d", gid, cid)))
		}
	case PDUType2FontList, PDUType2FontMap:
		if len(sd.Payload) >= 8 {
			num := uint16(sd.Payload[0]) | uint16(sd.Payload[1])<<8
			tot := uint16(sd.Payload[2]) | uint16(sd.Payload[3])<<8
			fl := uint16(sd.Payload[4]) | uint16(sd.Payload[5])<<8
			esz := uint16(sd.Payload[6]) | uint16(sd.Payload[7])<<8
			out = append(out, f(shareDataTypeName(sd.PDUType2), fmt.Sprintf("flags=0x%04X", fl), fmt.Sprintf("n=%d total=%d entry=%dB", num, tot, esz)))
		}
	case PDUType2SetErrorInfo:
		if len(sd.Payload) >= 4 {
			code := uint32(sd.Payload[0]) | uint32(sd.Payload[1])<<8 | uint32(sd.Payload[2])<<16 | uint32(sd.Payload[3])<<24
			out = append(out, f("SetErrorInfo", fmt.Sprintf("0x%08X", code), ErrInfoString(code)))
		}
	case PDUType2Update:
		rects, err := ParseBitmapUpdateData(sd.Payload)
		if err == nil {
			out = append(out, bitmapRectFields(rects)...)
		} else {
			out = append(out, f("Update", hexPreview(sd.Payload, 16), err.Error()))
		}
	case PDUType2Input:
		evs, err := ParseSlowPathInputPayload(sd.Payload)
		if err == nil {
			out = append(out, inputEventFields(evs)...)
		} else {
			out = append(out, f("Input", hexPreview(sd.Payload, 16), err.Error()))
		}
	default:
		if len(sd.Payload) > 0 {
			out = append(out, f("Payload", hexPreview(sd.Payload, 16), fmt.Sprintf("%dB", len(sd.Payload))))
		}
	}
	return out
}

// FieldsFastPathOutputPDU decodes Stage 8 Server->Client Fast-Path Output Update PDUs.
func FieldsFastPathOutputPDU(frame []byte, upd *FastPathOutputUpdate) []core.FieldDetail {
	if upd == nil {
		return FieldsGenericRaw("Fast-Path Output", frame)
	}
	out := []core.FieldDetail{
		f("Fast-Path Output", fmt.Sprintf("hdr=0x%02X (%dB len)", frame[0], upd.LenBytes), fmt.Sprintf("pduLen=%d flags=0x%X", upd.PDULen, upd.Flags)),
		f("UpdateHeader", fmt.Sprintf("code=%d frag=%d comp=%d", upd.UpdateCode, upd.Fragmentation, upd.Compression),
			fmt.Sprintf("%s size=%dB", fpUpdateCodeName(upd.UpdateCode), upd.Size)),
	}
	if upd.UpdateCode == FPUpdateTypeBitmap {
		rects, err := ParseBitmapUpdateData(upd.Data)
		if err == nil {
			out = append(out, bitmapRectFields(rects)...)
		} else {
			out = append(out, f("Bitmap", hexPreview(upd.Data, 16), err.Error()))
		}
	} else if len(upd.Data) > 0 {
		out = append(out, f("UpdateData", hexPreview(upd.Data, 16), fmt.Sprintf("%dB", len(upd.Data))))
	}
	return out
}

// FieldsFastPathInputPDU decodes Stage 8 Client->Server Fast-Path Input Event PDUs.
func FieldsFastPathInputPDU(frame []byte, pduLen, lenBytes int, evs []InputEvent) []core.FieldDetail {
	out := []core.FieldDetail{
		f("Fast-Path Input", fmt.Sprintf("hdr=0x%02X (%dB len)", frame[0], lenBytes), fmt.Sprintf("pduLen=%d events=%d", pduLen, len(evs))),
	}
	out = append(out, inputEventFields(evs)...)
	return out
}

func bitmapRectFields(rects []BitmapRect) []core.FieldDetail {
	out := []core.FieldDetail{
		f("TS_UPDATE_BITMAP_DATA", "0x0001", fmt.Sprintf("rects=%d", len(rects))),
	}
	limit := min(len(rects), 4)
	for i := 0; i < limit; i++ {
		r := rects[i]
		compStr := core.Tr("未压缩", "uncompressed")
		if r.Flags&BitmapCompression != 0 {
			compStr = "RLE"
		}
		out = append(out, f(fmt.Sprintf("Rect[%d]", i), hexPreview(r.Data, 16),
			fmt.Sprintf("(%d,%d)-(%d,%d) %dx%d %dbpp %s %dB",
				r.DestLeft, r.DestTop, r.DestRight, r.DestBottom, r.Width, r.Height, r.BPP, compStr, len(r.Data))))
	}
	return out
}

func inputEventFields(evs []InputEvent) []core.FieldDetail {
	out := make([]core.FieldDetail, 0, len(evs))
	for i, ev := range evs {
		switch ev.Kind {
		case "scancode":
			state := "DOWN"
			if ev.Flags&KbdFlagRelease != 0 {
				state = "UP"
			}
			out = append(out, f(fmt.Sprintf("Event[%d]:Scancode", i), fmt.Sprintf("code=0x%02X flags=0x%04X", ev.KeyCode, ev.Flags), state))
		case "unicode":
			state := "DOWN"
			if ev.Flags&KbdFlagRelease != 0 {
				state = "UP"
			}
			out = append(out, f(fmt.Sprintf("Event[%d]:Unicode", i), fmt.Sprintf("U+%04X", ev.Unicode), fmt.Sprintf("%s %q", state, rune(ev.Unicode))))
		case "mouse", "mousex":
			out = append(out, f(fmt.Sprintf("Event[%d]:Mouse", i), fmt.Sprintf("flags=0x%04X", ev.Flags), fmt.Sprintf("(%d,%d)", ev.X, ev.Y)))
		case "sync":
			out = append(out, f(fmt.Sprintf("Event[%d]:Sync", i), fmt.Sprintf("0x%08X", ev.ToggleFlags), "LOCK_TOGGLE"))
		case "qoe":
			out = append(out, f(fmt.Sprintf("Event[%d]:QoE", i), fmt.Sprintf("%dms", ev.TimestampMS), "TIMESTAMP"))
		}
	}
	return out
}

func mcsChannelSafe(m *MCSDomainPDU) uint16 {
	if m == nil {
		return MCSGlobalChannelID
	}
	return m.ChannelID
}

func mcsUserDataLen(m *MCSDomainPDU) int {
	if m == nil {
		return 0
	}
	return len(m.UserData)
}
