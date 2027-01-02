package ptp

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

func fmtHexShort(b []byte) string {
	if len(b) == 0 {
		return core.Tr("(空)", "(empty)")
	}
	if len(b) > 48 {
		return strings.ToUpper(hex.EncodeToString(b[:48])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func appendTimestampFields(fields []core.FieldDetail, prefix string, raw10 []byte) []core.FieldDetail {
	ts := DecodeTimestamp(raw10)
	return append(fields,
		core.FieldDetail{
			Name:  prefix + ".Seconds48",
			Raw:   fmtHexShort(raw10[0:6]),
			Value: fmt.Sprintf("%d s", ts.Seconds),
		},
		core.FieldDetail{
			Name:  prefix + ".Nanoseconds",
			Raw:   fmtHexShort(raw10[6:10]),
			Value: fmt.Sprintf("%d ns (%s)", ts.Nanoseconds, FormatTimestamp(ts)),
		},
	)
}

// DescribePacket decodes any raw PTPv2 UDP payload (including short/corrupt/bad-version/truncated frames)
// into a concise summary, FC code, non-empty FieldDetail slice, and error flag.
func DescribePacket(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) < HeaderSize {
		fields = []core.FieldDetail{
			{Name: "PTP.Raw", Raw: fmtHexShort(raw), Value: fmt.Sprintf(core.Tr("%d 字节 (不足 34B 通用报文头)", "%d bytes (shorter than 34B common header)"), len(raw))},
			{Name: "PTP.Error", Raw: "SHORT", Value: fmt.Sprintf(core.Tr("IEEE 1588 要求通用报文头至少 %d 字节", "IEEE 1588 requires at least %d-byte common header"), HeaderSize)},
		}
		if len(raw) >= 1 {
			fields = append(fields, core.FieldDetail{
				Name:  "PTP.Byte0",
				Raw:   fmt.Sprintf("0x%02X", raw[0]),
				Value: fmt.Sprintf("tsSpec=%d msgType=0x%X (%s)", (raw[0]>>4)&0x0F, raw[0]&0x0F, MsgTypeShortName(raw[0]&0x0F)),
			})
		}
		if len(raw) >= 2 {
			fields = append(fields, core.FieldDetail{
				Name:  "PTP.Byte1",
				Raw:   fmt.Sprintf("0x%02X", raw[1]),
				Value: fmt.Sprintf("minorVer=%d versionPTP=%d", (raw[1]>>4)&0x0F, raw[1]&0x0F),
			})
		}
		return fmt.Sprintf(core.Tr("PTP 异常短包 (%dB < 34B)", "PTP short packet (%dB < 34B)"), len(raw)), "ERR", fields, true
	}

	tsSpec := (raw[0] >> 4) & 0x0F
	msgType := raw[0] & 0x0F
	minorVer := (raw[1] >> 4) & 0x0F
	ver := raw[1] & 0x0F
	msgLen := binary.BigEndian.Uint16(raw[2:4])
	domain := raw[4]
	minorSdo := raw[5]
	flags := binary.BigEndian.Uint16(raw[6:8])
	corr := int64(binary.BigEndian.Uint64(raw[8:16]))
	msgSpec := binary.BigEndian.Uint32(raw[16:20])
	var srcID PortIdentity
	copy(srcID.ClockID[:], raw[20:28])
	srcID.PortNumber = binary.BigEndian.Uint16(raw[28:30])
	seqID := binary.BigEndian.Uint16(raw[30:32])
	ctrl := raw[32]
	logIntv := int8(raw[33])

	fc = MsgTypeShortName(msgType)
	fields = []core.FieldDetail{
		{Name: "PTP.Header.MsgType", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: fmt.Sprintf("tsSpec=%d, %s", tsSpec, MsgTypeName(msgType))},
		{Name: "PTP.Header.VersionPTP", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: fmt.Sprintf("minor=%d, versionPTP=%d", minorVer, ver)},
		{Name: "PTP.Header.MessageLength", Raw: fmt.Sprintf("0x%04X", msgLen), Value: fmt.Sprintf("%d B (UDP=%d B)", msgLen, len(raw))},
		{Name: "PTP.Header.DomainNumber", Raw: fmt.Sprintf("0x%02X", domain), Value: fmt.Sprintf("%d", domain)},
		{Name: "PTP.Header.MinorSdoID", Raw: fmt.Sprintf("0x%02X", minorSdo), Value: fmt.Sprintf("%d", minorSdo)},
		{Name: "PTP.Header.FlagField", Raw: fmt.Sprintf("0x%04X", flags), Value: FormatFlags(flags)},
		{Name: "PTP.Header.CorrectionField", Raw: fmt.Sprintf("0x%016X", uint64(corr)), Value: FormatCorrection(corr)},
		{Name: "PTP.Header.Reserved2", Raw: fmt.Sprintf("0x%08X", msgSpec), Value: core.Tr("消息特定/保留", "Message-type-specific / reserved")},
		{Name: "PTP.Header.SourcePortIdentity", Raw: fmtHexShort(raw[20:30]), Value: srcID.String()},
		{Name: "PTP.Header.SequenceID", Raw: fmt.Sprintf("0x%04X", seqID), Value: fmt.Sprintf("%d", seqID)},
		{Name: "PTP.Header.ControlField", Raw: fmt.Sprintf("0x%02X", ctrl), Value: ControlFieldName(ctrl)},
		{Name: "PTP.Header.LogMessageInterval", Raw: fmt.Sprintf("0x%02X", raw[33]), Value: FormatLogInterval(logIntv)},
	}

	msg, derr := Decode(raw)
	if derr != nil {
		fields = append(fields, core.FieldDetail{
			Name:  "PTP.Error",
			Raw:   "INVALID",
			Value: derr.Error(),
		})
		return fmt.Sprintf(core.Tr("PTPv%d %s seq=%d 校验异常: %s", "PTPv%d %s seq=%d invalid: %s"), ver, fc, seqID, derr.Error()), "ERR", fields, true
	}

	payload := raw[:int(msgLen)]
	bodyEnd := HeaderSize
	switch msgType {
	case MsgSync:
		fields = appendTimestampFields(fields, "PTP.Sync.OriginTS", payload[34:44])
		bodyEnd = 44
		step := core.Tr("1步", "1-step")
		if flags&FlagTwoStep != 0 {
			step = core.Tr("2步", "2-step")
		}
		summary = fmt.Sprintf("PTPv2 Sync dom=%d seq=%d %s", domain, seqID, step)
	case MsgDelayReq:
		fields = appendTimestampFields(fields, "PTP.DelayReq.OriginTS", payload[34:44])
		bodyEnd = 44
		summary = fmt.Sprintf("PTPv2 Delay_Req dom=%d seq=%d from=%s", domain, seqID, srcID.String())
	case MsgFollowUp:
		fields = appendTimestampFields(fields, "PTP.FollowUp.PreciseOriginTS", payload[34:44])
		bodyEnd = 44
		summary = fmt.Sprintf("PTPv2 Follow_Up dom=%d seq=%d t1=%s", domain, seqID, FormatTimestampCompact(msg.Timestamp))
	case MsgPdelayReq:
		fields = appendTimestampFields(fields, "PTP.PdelayReq.OriginTS", payload[34:44])
		fields = append(fields, core.FieldDetail{Name: "PTP.PdelayReq.Reserved", Raw: fmtHexShort(payload[44:54]), Value: core.Tr("保留 (10B)", "Reserved (10B)")})
		bodyEnd = 54
		summary = fmt.Sprintf("PTPv2 Pdelay_Req dom=%d seq=%d from=%s", domain, seqID, srcID.String())
	case MsgPdelayResp:
		fields = appendTimestampFields(fields, "PTP.PdelayResp.ReqReceiptTS", payload[34:44])
		fields = append(fields, core.FieldDetail{Name: "PTP.PdelayResp.RequestingPortID", Raw: fmtHexShort(payload[44:54]), Value: msg.RequestingPortID.String()})
		bodyEnd = 54
		summary = fmt.Sprintf("PTPv2 Pdelay_Resp dom=%d seq=%d t2=%s", domain, seqID, FormatTimestampCompact(msg.Timestamp))
	case MsgDelayResp:
		fields = appendTimestampFields(fields, "PTP.DelayResp.ReceiveTS", payload[34:44])
		fields = append(fields, core.FieldDetail{Name: "PTP.DelayResp.RequestingPortID", Raw: fmtHexShort(payload[44:54]), Value: msg.RequestingPortID.String()})
		bodyEnd = 54
		summary = fmt.Sprintf("PTPv2 Delay_Resp dom=%d seq=%d t4=%s", domain, seqID, FormatTimestampCompact(msg.Timestamp))
	case MsgPdelayRespFollowUp:
		fields = appendTimestampFields(fields, "PTP.PdelayFup.RespOriginTS", payload[34:44])
		fields = append(fields, core.FieldDetail{Name: "PTP.PdelayFup.RequestingPortID", Raw: fmtHexShort(payload[44:54]), Value: msg.RequestingPortID.String()})
		bodyEnd = 54
		summary = fmt.Sprintf("PTPv2 Pdelay_Resp_Follow_Up dom=%d seq=%d t3=%s", domain, seqID, FormatTimestampCompact(msg.Timestamp))
	case MsgAnnounce:
		fields = appendTimestampFields(fields, "PTP.Announce.OriginTS", payload[34:44])
		fields = append(fields,
			core.FieldDetail{Name: "PTP.Announce.CurrentUtcOffset", Raw: fmt.Sprintf("0x%04X", uint16(msg.CurrentUtcOffset)), Value: fmt.Sprintf("%d s", msg.CurrentUtcOffset)},
			core.FieldDetail{Name: "PTP.Announce.Reserved", Raw: fmt.Sprintf("0x%02X", payload[46]), Value: core.Tr("保留", "Reserved")},
			core.FieldDetail{Name: "PTP.Announce.GMPriority1", Raw: fmt.Sprintf("0x%02X", msg.GMPriority1), Value: fmt.Sprintf("%d", msg.GMPriority1)},
			core.FieldDetail{Name: "PTP.Announce.GMClockClass", Raw: fmt.Sprintf("0x%02X", msg.GMClockQuality.ClockClass), Value: fmt.Sprintf("%d", msg.GMClockQuality.ClockClass)},
			core.FieldDetail{Name: "PTP.Announce.GMClockAccuracy", Raw: fmt.Sprintf("0x%02X", msg.GMClockQuality.ClockAccuracy), Value: ClockAccuracyName(msg.GMClockQuality.ClockAccuracy)},
			core.FieldDetail{Name: "PTP.Announce.GMVariance", Raw: fmt.Sprintf("0x%04X", msg.GMClockQuality.OffsetScaledLogVariance), Value: fmt.Sprintf("%d", msg.GMClockQuality.OffsetScaledLogVariance)},
			core.FieldDetail{Name: "PTP.Announce.GMPriority2", Raw: fmt.Sprintf("0x%02X", msg.GMPriority2), Value: fmt.Sprintf("%d", msg.GMPriority2)},
			core.FieldDetail{Name: "PTP.Announce.GMIdentity", Raw: fmtHexShort(payload[53:61]), Value: msg.GMIdentity.String()},
			core.FieldDetail{Name: "PTP.Announce.StepsRemoved", Raw: fmt.Sprintf("0x%04X", msg.StepsRemoved), Value: fmt.Sprintf("%d", msg.StepsRemoved)},
			core.FieldDetail{Name: "PTP.Announce.TimeSource", Raw: fmt.Sprintf("0x%02X", msg.TimeSource), Value: TimeSourceName(msg.TimeSource)},
		)
		bodyEnd = 64
		summary = fmt.Sprintf("PTPv2 Announce dom=%d seq=%d GM=%s p1=%d cls=%d p2=%d",
			domain, seqID, msg.GMIdentity.String(), msg.GMPriority1, msg.GMClockQuality.ClockClass, msg.GMPriority2)
	case MsgSignaling:
		fields = append(fields, core.FieldDetail{Name: "PTP.Signaling.TargetPortID", Raw: fmtHexShort(payload[34:44]), Value: msg.TargetPortID.String()})
		bodyEnd = 44
		summary = fmt.Sprintf("PTPv2 Signaling dom=%d seq=%d target=%s", domain, seqID, msg.TargetPortID.String())
	case MsgManagement:
		fields = append(fields,
			core.FieldDetail{Name: "PTP.Mgmt.TargetPortID", Raw: fmtHexShort(payload[34:44]), Value: msg.TargetPortID.String()},
			core.FieldDetail{Name: "PTP.Mgmt.StartHops", Raw: fmt.Sprintf("0x%02X", msg.StartingBoundaryHops), Value: fmt.Sprintf("%d", msg.StartingBoundaryHops)},
			core.FieldDetail{Name: "PTP.Mgmt.BoundaryHops", Raw: fmt.Sprintf("0x%02X", msg.BoundaryHops), Value: fmt.Sprintf("%d", msg.BoundaryHops)},
			core.FieldDetail{Name: "PTP.Mgmt.ActionField", Raw: fmt.Sprintf("0x%02X", msg.ActionField), Value: fmt.Sprintf("%d", msg.ActionField)},
		)
		bodyEnd = 48
		summary = fmt.Sprintf("PTPv2 Management dom=%d seq=%d action=%d", domain, seqID, msg.ActionField)
	default:
		summary = fmt.Sprintf("PTPv2 %s dom=%d seq=%d len=%d", fc, domain, seqID, msgLen)
	}

	if bodyEnd < len(payload) {
		tlv := payload[bodyEnd:]
		fields = append(fields, core.FieldDetail{
			Name:  "PTP.TLV.Raw",
			Raw:   fmtHexShort(tlv),
			Value: fmt.Sprintf(core.Tr("扩展 TLV 数据 %d 字节", "Extension TLV data %d bytes"), len(tlv)),
		})
	}
	if len(raw) > int(msgLen) {
		pad := raw[int(msgLen):]
		fields = append(fields, core.FieldDetail{
			Name:  "PTP.Trailing",
			Raw:   fmtHexShort(pad),
			Value: fmt.Sprintf(core.Tr("尾部附加/填充 %d 字节", "Trailing/padding %d bytes"), len(pad)),
		})
	}
	if corr != 0 {
		summary += fmt.Sprintf(" corr=%dns", CorrScaledToNs(corr))
	}
	return summary, fc, fields, false
}
