package ntp

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

func fmtHex(b []byte) string {
	if len(b) == 0 {
		return core.Tr("(空)", "(empty)")
	}
	if len(b) > 64 {
		return strings.ToUpper(hex.EncodeToString(b[:64])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// DescribeNTPPacket decodes any raw NTP UDP datagram (including short/malformed packets,
// KoD frames, extension fields, crypto-NAK, and trailing MAC) into non-empty FieldDetail slices.
func DescribeNTPPacket(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) < HeaderSize {
		fields = []core.FieldDetail{
			{Name: "NTP.Raw", Raw: fmtHex(raw), Value: fmt.Sprintf(core.Tr("%d 字节 (不足标准 48B 报文头)", "%d bytes (shorter than standard 48B header)"), len(raw))},
			{Name: "NTP.Error", Raw: "SHORT", Value: fmt.Sprintf(core.Tr("RFC 5905 §7.3 要求标准头至少 %d 字节", "RFC 5905 §7.3 requires at least %d-byte header"), HeaderSize)},
		}
		if len(raw) >= 1 {
			li := (raw[0] >> 6) & 0x03
			vn := (raw[0] >> 3) & 0x07
			mode := raw[0] & 0x07
			fields = append(fields, core.FieldDetail{
				Name:  "NTP.Byte0",
				Raw:   fmt.Sprintf("0x%02X", raw[0]),
				Value: fmt.Sprintf("LI=%d VN=%d Mode=%d (%s)", li, vn, mode, ModeShortName(mode)),
			})
		}
		return fmt.Sprintf(core.Tr("NTP 异常短包 (%dB < 48B)", "NTP short packet (%dB < 48B)"), len(raw)), "ERR", fields, true
	}

	p, err := DecodePacket(raw)
	if err != nil {
		return core.Tr("NTP 解析失败: ", "NTP parse failed: ") + err.Error(), "ERR", []core.FieldDetail{
			{Name: "NTP.Raw", Raw: fmtHex(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "NTP.Error", Raw: "INVALID", Value: err.Error()},
		}, true
	}

	refIDStr := DecodeRefID(p.Stratum, p.RefID)
	refIDVal := refIDStr
	switch {
	case p.Stratum == StratumKoD:
		refIDVal = fmt.Sprintf("%s (KoD: %s)", refIDStr, KoDMeaning(refIDStr))
	case p.Stratum == StratumPrimary:
		refIDVal = fmt.Sprintf("%s (%s)", refIDStr, RefClockMeaning(refIDStr))
	default:
		refIDVal = fmt.Sprintf(core.Tr("%s (上游 IPv4/标识)", "%s (upstream IPv4/ID)"), refIDStr)
	}

	rootDelayMs := ShortSignedToMs(p.RootDelay)
	rootDispMs := ShortUnsignedToMs(p.RootDispersion)

	fields = []core.FieldDetail{
		{Name: "NTP.LI", Raw: fmt.Sprintf("%d (0b%02b)", p.Leap, p.Leap), Value: LeapName(p.Leap)},
		{Name: "NTP.VN", Raw: fmt.Sprintf("%d", p.Version), Value: fmt.Sprintf("NTPv%d", p.Version)},
		{Name: "NTP.Mode", Raw: fmt.Sprintf("%d", p.Mode), Value: ModeName(p.Mode)},
		{Name: "NTP.Stratum", Raw: fmt.Sprintf("%d", p.Stratum), Value: StratumName(p.Stratum)},
		{Name: "NTP.Poll", Raw: fmt.Sprintf("%d", p.Poll), Value: FormatLog2Seconds(p.Poll)},
		{Name: "NTP.Precision", Raw: fmt.Sprintf("%d", p.Precision), Value: FormatLog2Seconds(p.Precision)},
		{Name: "NTP.RootDelay", Raw: fmt.Sprintf("0x%08X", uint32(p.RootDelay)), Value: fmt.Sprintf("%.3f ms", rootDelayMs)},
		{Name: "NTP.RootDispersion", Raw: fmt.Sprintf("0x%08X", p.RootDispersion), Value: fmt.Sprintf("%.3f ms", rootDispMs)},
		{Name: "NTP.RefID", Raw: fmt.Sprintf("0x%08X", binary.BigEndian.Uint32(p.RefID[:])), Value: refIDVal},
		{Name: "NTP.RefTimestamp", Raw: FormatNTPTimeHex(p.RefTS), Value: FormatNTPTime(p.RefTS)},
		{Name: "NTP.OriginTimestamp (T1)", Raw: FormatNTPTimeHex(p.OriginTS), Value: FormatNTPTime(p.OriginTS)},
		{Name: "NTP.ReceiveTimestamp (T2)", Raw: FormatNTPTimeHex(p.ReceiveTS), Value: FormatNTPTime(p.ReceiveTS)},
		{Name: "NTP.TransmitTimestamp (T3)", Raw: FormatNTPTimeHex(p.TransmitTS), Value: FormatNTPTime(p.TransmitTS)},
	}

	for i, ext := range p.Extensions {
		status := core.Tr("4B 对齐有效", "4B aligned valid")
		if !ext.Aligned {
			status = core.Tr("未按 4B 对齐", "Not 4B aligned")
		} else if !ext.MinLenOK {
			status = core.Tr("小于 RFC 5905 最小 16B", "Shorter than RFC 5905 minimum 16B")
		}
		fields = append(fields, core.FieldDetail{
			Name:  fmt.Sprintf("NTP.Ext[%d]", i),
			Raw:   fmt.Sprintf("Type=0x%04X Len=%d", ext.Type, ext.Length),
			Value: fmt.Sprintf("%s; Value=%s", status, fmtHex(ext.Value)),
		})
	}

	if p.HasCryptoNAK {
		fields = append(fields, core.FieldDetail{
			Name:  "NTP.CryptoNAK",
			Raw:   "00000000",
			Value: core.Tr("RFC 5905 §9.2 认证失败指示 (crypto-NAK)", "RFC 5905 §9.2 auth failure indicator (crypto-NAK)"),
		})
	}
	if len(p.MAC) > 0 {
		keyID := ""
		if len(p.MAC) >= 4 {
			keyID = fmt.Sprintf("KeyID=0x%08X ", binary.BigEndian.Uint32(p.MAC[0:4]))
		}
		fields = append(fields, core.FieldDetail{
			Name:  "NTP.MAC",
			Raw:   fmt.Sprintf(core.Tr("%s(%dB 已脱敏)", "%s(%dB redacted)"), keyID, len(p.MAC)),
			Value: core.Tr("可选对称认证字段（本模拟器不做摘要验签）", "Optional symmetric auth field (signature not verified here)"),
		})
	}
	if len(p.Trailing) > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "NTP.Trailing",
			Raw:   fmtHex(p.Trailing),
			Value: fmt.Sprintf(core.Tr("未识别尾部 %d 字节", "Unrecognized trailing %d bytes"), len(p.Trailing)),
		})
	}
	if p.ExtError != "" {
		fields = append(fields, core.FieldDetail{
			Name:  "NTP.ExtWarning",
			Raw:   "WARN",
			Value: p.ExtError,
		})
		isErr = true
	}

	fc = ModeShortName(p.Mode)
	if p.Stratum == StratumKoD {
		fc = "KoD"
		isErr = true
		summary = fmt.Sprintf("NTPv%d %s KoD[%s] %s", p.Version, ModeShortName(p.Mode), refIDStr, KoDMeaning(refIDStr))
		return summary, fc, fields, isErr
	}

	summary = fmt.Sprintf("NTPv%d %s Stratum=%d Ref=%s", p.Version, fc, p.Stratum, refIDStr)
	if p.Mode == ModeClient && p.TransmitTS != 0 {
		summary += " T1=" + NTPToTime(p.TransmitTS).Format("15:04:05.000")
	} else if p.TransmitTS != 0 {
		summary += " T3=" + NTPToTime(p.TransmitTS).Format("15:04:05.000")
	}
	if len(p.Extensions) > 0 {
		summary += fmt.Sprintf(" ext=%d", len(p.Extensions))
	}
	if p.ExtError != "" {
		summary += " [" + p.ExtError + "]"
	}
	return summary, fc, fields, isErr
}
