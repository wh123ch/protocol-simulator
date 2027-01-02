package bfd

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"protosim/core"
)

// SafeRawHex formats raw bytes as uppercase hex (capped at 128B) while redacting
// BFD Authentication Section secret bytes so credentials never leak into logs.
func SafeRawHex(raw []byte, isEcho bool) string {
	if len(raw) == 0 {
		return ""
	}
	limit := raw
	truncated := ""
	if len(limit) > 128 {
		limit = raw[:128]
		truncated = fmt.Sprintf("...(%dB)", len(raw))
	}
	if isEcho || len(limit) < MinAuthPacketSize {
		return strings.ToUpper(hex.EncodeToString(limit)) + truncated
	}
	// Check Authentication Present (A) bit in byte 1 (0x04).
	if (limit[1] & FlagA) == 0 {
		return strings.ToUpper(hex.EncodeToString(limit)) + truncated
	}

	authType := limit[24]
	authLen := int(limit[25])
	end := HeaderSize + authLen
	if end > len(limit) {
		end = len(limit)
	}
	// Determine start of secret bytes to mask:
	// Simple Password (1): Type(24), Len(25), KeyID(26), Password(27..end).
	// MD5/SHA1 (2..5): Type(24), Len(25), KeyID(26), Rsv(27), Seq(28..31), Digest(32..end).
	secretStart := HeaderSize + 2
	switch authType {
	case AuthSimplePassword:
		secretStart = HeaderSize + 3
	case AuthKeyedMD5, AuthMeticulousKeyedMD5, AuthKeyedSHA1, AuthMeticulousSHA1:
		secretStart = HeaderSize + 8
	}
	if secretStart > end {
		secretStart = end
	}

	var b strings.Builder
	b.WriteString(strings.ToUpper(hex.EncodeToString(limit[:secretStart])))
	for i := secretStart; i < end; i++ {
		b.WriteString("**")
	}
	if end < len(limit) {
		b.WriteString(strings.ToUpper(hex.EncodeToString(limit[end:])))
	}
	b.WriteString(truncated)
	return b.String()
}

// DescribeControlPacket decodes any raw BFD Control datagram (valid, malformed, short,
// or authenticated) into a human-readable summary, FC label, and non-empty FieldDetail list.
func DescribeControlPacket(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) < HeaderSize {
		fields = []core.FieldDetail{
			{Name: "BFD.Raw", Raw: SafeRawHex(raw, false), Value: fmt.Sprintf(core.Tr("%d 字节 (不足标准 24B 报文头)", "%d bytes (shorter than standard 24B header)"), len(raw))},
			{Name: "BFD.Error", Raw: "SHORT", Value: fmt.Sprintf(core.Tr("RFC 5880 §4.1 要求至少 %d 字节强制头", "RFC 5880 §4.1 requires at least %d-byte mandatory header"), HeaderSize)},
		}
		if len(raw) >= 1 {
			vers := (raw[0] >> 5) & 0x07
			diag := raw[0] & 0x1F
			fields = append(fields, core.FieldDetail{
				Name:  "BFD.Byte0",
				Raw:   fmt.Sprintf("0x%02X", raw[0]),
				Value: fmt.Sprintf("Vers=%d Diag=%s", vers, DiagName(diag)),
			})
		}
		if len(raw) >= 2 {
			sta := (raw[1] >> 6) & 0x03
			fields = append(fields, core.FieldDetail{
				Name:  "BFD.Byte1",
				Raw:   fmt.Sprintf("0x%02X", raw[1]),
				Value: fmt.Sprintf("Sta=%s Flags=0x%02X", StateShort(sta), raw[1]&0x3F),
			})
		}
		return fmt.Sprintf(core.Tr("BFD 异常短包 (%dB < 24B)", "BFD short packet (%dB < 24B)"), len(raw)), "ERR", fields, true
	}

	p, decErr := DecodeControlPacket(raw)
	fields = []core.FieldDetail{
		{Name: "BFD.Vers", Raw: fmt.Sprintf("%d", p.Version), Value: fmt.Sprintf("v%d", p.Version)},
		{Name: "BFD.Diag", Raw: fmt.Sprintf("%d", p.Diag), Value: DiagName(p.Diag)},
		{Name: "BFD.Sta", Raw: fmt.Sprintf("%d", p.State), Value: StateName(p.State)},
		{Name: "BFD.Flags", Raw: fmt.Sprintf("0x%02X (0b%06b)", p.FlagsByte(), p.FlagsByte()), Value: fmt.Sprintf("P=%d F=%d C=%d A=%d D=%d M=%d [%s]", boolBit(p.Poll), boolBit(p.Final), boolBit(p.ControlPlaneIndep), boolBit(p.AuthPresent), boolBit(p.Demand), boolBit(p.Multipoint), FlagsSummary(p))},
		{Name: "BFD.DetectMult", Raw: fmt.Sprintf("%d", p.DetectMult), Value: fmt.Sprintf("%d", p.DetectMult)},
		{Name: "BFD.Length", Raw: fmt.Sprintf("%d", p.Length), Value: fmt.Sprintf(core.Tr("%d 字节 (实际载荷 %dB)", "%d bytes (wire payload %dB)"), p.Length, len(raw))},
		{Name: "BFD.MyDiscriminator", Raw: fmt.Sprintf("0x%08X", p.MyDiscr), Value: fmt.Sprintf("%d", p.MyDiscr)},
		{Name: "BFD.YourDiscriminator", Raw: fmt.Sprintf("0x%08X", p.YourDiscr), Value: fmt.Sprintf("%d", p.YourDiscr)},
		{Name: "BFD.DesiredMinTX", Raw: fmt.Sprintf("0x%08X", p.DesiredMinTxUs), Value: FormatIntervalUs(p.DesiredMinTxUs)},
		{Name: "BFD.RequiredMinRX", Raw: fmt.Sprintf("0x%08X", p.RequiredMinRxUs), Value: FormatIntervalUs(p.RequiredMinRxUs)},
		{Name: "BFD.RequiredMinEchoRX", Raw: fmt.Sprintf("0x%08X", p.RequiredMinEchoRxUs), Value: FormatIntervalUs(p.RequiredMinEchoRxUs)},
	}

	if p.AuthPresent {
		if p.Auth != nil {
			fields = append(fields,
				core.FieldDetail{Name: "BFD.AuthType", Raw: fmt.Sprintf("%d", p.Auth.Type), Value: AuthTypeName(p.Auth.Type)},
				core.FieldDetail{Name: "BFD.AuthLen", Raw: fmt.Sprintf("%d", p.Auth.Length), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), p.Auth.Length)},
				core.FieldDetail{Name: "BFD.AuthKeyID", Raw: fmt.Sprintf("%d", p.Auth.KeyID), Value: fmt.Sprintf("%d", p.Auth.KeyID)},
			)
			switch p.Auth.Type {
			case AuthSimplePassword:
				fields = append(fields, core.FieldDetail{
					Name:  "BFD.AuthPassword",
					Raw:   fmt.Sprintf(core.Tr("(%dB 已脱敏)", "(%dB redacted)"), len(p.Auth.RawData)),
					Value: core.Tr("Simple Password 凭据已脱敏", "Simple Password credential redacted"),
				})
			case AuthKeyedMD5, AuthMeticulousKeyedMD5, AuthKeyedSHA1, AuthMeticulousSHA1:
				fields = append(fields,
					core.FieldDetail{Name: "BFD.AuthSeq", Raw: fmt.Sprintf("0x%08X", p.Auth.Sequence), Value: fmt.Sprintf("%d", p.Auth.Sequence)},
					core.FieldDetail{Name: "BFD.AuthDigest", Raw: fmt.Sprintf(core.Tr("(%dB 已脱敏)", "(%dB redacted)"), len(p.Auth.Digest)), Value: core.Tr("摘要认证字段已脱敏", "Auth digest redacted")},
				)
			default:
				fields = append(fields, core.FieldDetail{
					Name:  "BFD.AuthData",
					Raw:   fmt.Sprintf(core.Tr("(%dB 已脱敏)", "(%dB redacted)"), len(p.Auth.RawData)),
					Value: core.Tr("认证数据已脱敏", "Auth data redacted"),
				})
			}
		} else if len(raw) >= MinAuthPacketSize {
			fields = append(fields,
				core.FieldDetail{Name: "BFD.AuthType", Raw: fmt.Sprintf("%d", raw[24]), Value: AuthTypeName(raw[24])},
				core.FieldDetail{Name: "BFD.AuthLen", Raw: fmt.Sprintf("%d", raw[25]), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), raw[25])},
			)
		}
	}

	if decErr != nil {
		isErr = true
		fields = append(fields, core.FieldDetail{Name: "BFD.Error", Raw: "AUTH_ERR", Value: decErr.Error()})
		return fmt.Sprintf(core.Tr("BFD 控制报文异常: %s", "BFD control packet error: %s"), decErr.Error()), "ERR", fields, true
	}

	if _, vMsg := ValidateControlPacket(p, len(raw)); vMsg != "" {
		isErr = true
		fields = append(fields, core.FieldDetail{Name: "BFD.Error", Raw: "INVALID", Value: vMsg})
		return fmt.Sprintf("BFD %s [%s]: %s", StateShort(p.State), DiagShort(p.Diag), vMsg), "ERR", fields, true
	}

	fc = strings.ToUpper(StateShort(p.State))
	if p.Poll {
		fc = "POLL"
	} else if p.Final {
		fc = "FINAL"
	}
	if p.Diag != DiagNone && (p.State == StateDown || p.State == StateAdminDown) {
		isErr = true
	}
	summary = fmt.Sprintf("BFD %s My=%#x Your=%#x Mult=%d TX=%dus RX=%dus Flags=[%s]",
		StateShort(p.State), p.MyDiscr, p.YourDiscr, p.DetectMult, p.DesiredMinTxUs, p.RequiredMinRxUs, FlagsSummary(p))
	if p.Diag != DiagNone {
		summary += " Diag=" + DiagShort(p.Diag)
	}
	return summary, fc, fields, isErr
}

// DescribeEchoPacket decodes a UDP port 3785 BFD Echo payload into non-empty FieldDetail entries.
func DescribeEchoPacket(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if ep, ok := DecodeEchoPacket(raw); ok {
		tsStr := core.Tr("未设置", "unset")
		if ep.SentNano > 0 {
			tsStr = time.Unix(0, ep.SentNano).UTC().Format("15:04:05.000000")
		}
		fields = []core.FieldDetail{
			{Name: "BFD.Echo.Magic", Raw: "42464445", Value: "BFDE"},
			{Name: "BFD.Echo.Discriminator", Raw: fmt.Sprintf("0x%08X", ep.Discr), Value: fmt.Sprintf("%d", ep.Discr)},
			{Name: "BFD.Echo.Sequence", Raw: fmt.Sprintf("0x%08X", ep.Seq), Value: fmt.Sprintf("%d", ep.Seq)},
			{Name: "BFD.Echo.Timestamp", Raw: fmt.Sprintf("%d", ep.SentNano), Value: tsStr},
			{Name: "BFD.Echo.Length", Raw: fmt.Sprintf("%d", len(raw)), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
		}
		return fmt.Sprintf("BFD Echo Discr=%#x Seq=%d (%dB)", ep.Discr, ep.Seq, len(raw)), "ECHO", fields, false
	}
	fields = []core.FieldDetail{
		{Name: "BFD.Echo.Length", Raw: fmt.Sprintf("%d", len(raw)), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
		{Name: "BFD.Echo.Payload", Raw: SafeRawHex(raw, true), Value: core.Tr("自定义不透明 Echo 载荷 (RFC 5880 §5)", "Opaque custom Echo payload (RFC 5880 §5)")},
	}
	return fmt.Sprintf("BFD Echo (%dB)", len(raw)), "ECHO", fields, false
}

func boolBit(v bool) int {
	if v {
		return 1
	}
	return 0
}
