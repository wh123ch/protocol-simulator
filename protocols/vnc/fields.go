package vnc

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

// DecodeCtx carries session context needed to parse length-less RFB messages.
type DecodeCtx struct {
	BPP        int // bytesPerPixel (1, 2, or 4)
	Depth      int
	ProtoMinor int // effective minor (3, 7, or 8)
}

func (c DecodeCtx) bpp() int {
	if c.BPP == 1 || c.BPP == 2 || c.BPP == 4 {
		return c.BPP
	}
	return 4
}

func fmtHexPreview(b []byte, limit int) string {
	if len(b) == 0 {
		return ""
	}
	if limit <= 0 {
		limit = 32
	}
	if len(b) > limit {
		return strings.ToUpper(hex.EncodeToString(b[:limit])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func fmtTextPreview(b []byte, limit int) string {
	if len(b) == 0 {
		return core.Tr("(空)", "(empty)")
	}
	if limit <= 0 {
		limit = MaxLogTextPreview
	}
	end := len(b)
	if end > limit {
		end = limit
	}
	var sb strings.Builder
	for _, c := range b[:end] {
		if c >= 0x20 && c <= 0x7E {
			sb.WriteByte(c)
		} else if c == '\n' {
			sb.WriteString("\\n")
		} else {
			sb.WriteByte('.')
		}
	}
	if len(b) > limit {
		sb.WriteString(fmt.Sprintf("...(%dB)", len(b)))
	}
	return sb.String()
}

// RedactPacketHex formats raw RFB bytes for logging while ALWAYS redacting VNC
// Auth 16-byte challenge/response bytes and truncating huge framebuffer payloads.
func RedactPacketHex(raw []byte, stage string) string {
	st := strings.ToLower(strings.TrimSpace(stage))
	switch st {
	case "auth_challenge", "auth_response":
		return fmt.Sprintf("[REDACTED:%dB]", len(raw))
	case "s2c_fb_upd":
		return fmtHexPreview(raw, 24)
	case "c2s_cut", "s2c_cut":
		return fmtHexPreview(raw, 32)
	default:
		return fmtHexPreview(raw, 64)
	}
}

// DescribeVNCPacket decodes any RFB handshake/init/C2S/S2C packet into a localized
// summary, FC tag, and guaranteed non-empty core.FieldDetail slice.
// VNC Auth challenge/response bytes are ALWAYS redacted.
func DescribeVNCPacket(raw []byte, stage string, ctx DecodeCtx) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	st := strings.ToLower(strings.TrimSpace(stage))
	if len(raw) == 0 {
		return core.Tr("RFB 空报文 (0B)", "RFB empty packet (0B)"), "ERR", []core.FieldDetail{
			{Name: "VNC.Stage", Raw: st, Value: st},
			{Name: "VNC.Error", Raw: "EMPTY", Value: core.Tr("报文长度为 0", "Packet length is 0")},
		}, true
	}

	switch st {
	case "server_ver", "client_ver":
		return describeVersion(raw, st == "server_ver")
	case "security_offer":
		return describeSecurityOffer(raw)
	case "security_offer_33":
		return describeSecurityOffer33(raw)
	case "security_select":
		return describeSecuritySelect(raw)
	case "auth_challenge":
		return describeAuthSecret(raw, true)
	case "auth_response":
		return describeAuthSecret(raw, false)
	case "security_result":
		return describeSecurityResult(raw, ctx.ProtoMinor)
	case "client_init":
		return describeClientInit(raw)
	case "server_init":
		return describeServerInit(raw)
	case "c2s_set_pf":
		return describeSetPixelFormat(raw)
	case "c2s_set_enc":
		return describeSetEncodings(raw)
	case "c2s_fb_req":
		return describeFBUpdateRequest(raw)
	case "c2s_key":
		return describeKeyEvent(raw)
	case "c2s_ptr":
		return describePointerEvent(raw)
	case "c2s_cut":
		return describeCutText(raw, true)
	case "s2c_fb_upd":
		return describeFBUpdate(raw, ctx)
	case "s2c_cmap":
		return describeColorMap(raw)
	case "s2c_bell":
		return describeBell(raw)
	case "s2c_cut":
		return describeCutText(raw, false)
	case "ext":
		return describeExt(raw)
	default:
		return fmt.Sprintf(core.Tr("RFB 原始报文 (%dB)", "RFB raw packet (%dB)"), len(raw)), "RAW", []core.FieldDetail{
			{Name: "VNC.Stage", Raw: st, Value: core.Tr("原始/未知阶段", "Raw / unknown stage")},
			{Name: "VNC.Length", Raw: fmt.Sprintf("%d", len(raw)), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "VNC.RawPreview", Raw: fmtHexPreview(raw, 32), Value: fmtTextPreview(raw, 32)},
		}, false
	}
}

func describeVersion(raw []byte, isServer bool) (string, string, []core.FieldDetail, bool) {
	role := core.Tr("客户端", "Client")
	if isServer {
		role = core.Tr("服务端", "Server")
	}
	v, hasQuirk, err := ParseVersion(raw)
	fields := []core.FieldDetail{
		{Name: "VNC.ProtocolVersion", Raw: fmtHexPreview(raw, 12), Value: strings.TrimRight(string(raw), "\n\x00")},
	}
	if len(raw) >= 7 {
		fields = append(fields, core.FieldDetail{Name: "VNC.Major", Raw: string(raw[4:7]), Value: fmt.Sprintf("%d", v.Major)})
	}
	if len(raw) >= 11 {
		fields = append(fields, core.FieldDetail{Name: "VNC.Minor", Raw: string(raw[8:11]), Value: fmt.Sprintf("%d", v.Minor)})
	}
	if len(raw) >= 12 {
		termDesc := "LF (0x0A)"
		if raw[11] == 0x00 {
			termDesc = core.Tr("NUL (0x00，兼容 gtk-vnc 历史 quirk)", "NUL (0x00, tolerated gtk-vnc legacy quirk)")
		} else if raw[11] != '\n' {
			termDesc = core.Tr("非法终止符", "Invalid terminator")
		}
		fields = append(fields, core.FieldDetail{Name: "VNC.Terminator", Raw: fmt.Sprintf("0x%02X", raw[11]), Value: termDesc})
	}
	if err != nil {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "BAD_VER", Value: err.Error()})
		return fmt.Sprintf(core.Tr("%s版本握手错误: %s", "%s version handshake error: %s"), role, err.Error()), "VER", fields, true
	}
	eff := EffectiveMinor(v.Minor)
	note := ""
	if eff != v.Minor {
		note = fmt.Sprintf(core.Tr(" (按 RFC 6143 §6 回退为 3.%d)", " (fallback to 3.%d per RFC 6143 §6)"), eff)
	}
	if hasQuirk {
		note += core.Tr(" [gtk-vnc 0x00 告警]", " [gtk-vnc 0x00 warning]")
	}
	return fmt.Sprintf(core.Tr("%s版本: RFB %d.%d%s", "%s version: RFB %d.%d%s"), role, v.Major, v.Minor, note), "VER", fields, false
}

func describeSecurityOffer(raw []byte) (string, string, []core.FieldDetail, bool) {
	cnt := int(raw[0])
	fields := []core.FieldDetail{
		{Name: "VNC.NumSecurityTypes", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: fmt.Sprintf(core.Tr("%d 种安全类型", "%d security type(s)"), cnt)},
	}
	if cnt == 0 {
		if len(raw) >= 5 {
			rlen := int(binary.BigEndian.Uint32(raw[1:5]))
			fields = append(fields, core.FieldDetail{Name: "VNC.ReasonLength", Raw: fmt.Sprintf("%d", rlen), Value: fmt.Sprintf(core.Tr("原因长度 %dB", "Reason length %dB"), rlen)})
			end := 5 + rlen
			if end > len(raw) {
				end = len(raw)
			}
			reason := string(raw[5:end])
			fields = append(fields, core.FieldDetail{Name: "VNC.Reason", Raw: fmtTextPreview(raw[5:end], MaxLogTextPreview), Value: reason})
			return fmt.Sprintf(core.Tr("安全协商失败 (count=0): %s", "Security negotiation failed (count=0): %s"), reason), "SEC", fields, true
		}
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "NO_SEC", Value: core.Tr("无可用安全类型", "No security types offered")})
		return core.Tr("安全协商失败 (count=0)", "Security negotiation failed (count=0)"), "SEC", fields, true
	}
	var names []string
	for i := 0; i < cnt && 1+i < len(raw); i++ {
		t := raw[1+i]
		names = append(names, fmt.Sprintf("%d", t))
		fields = append(fields, core.FieldDetail{
			Name:  fmt.Sprintf("VNC.SecurityType[%d]", i),
			Raw:   fmt.Sprintf("0x%02X", t),
			Value: SecurityTypeName(t),
		})
	}
	truncated := len(raw) < 1+cnt
	if truncated {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "TRUNCATED", Value: core.Tr("安全类型列表截断", "Security type list truncated")})
	}
	return fmt.Sprintf(core.Tr("安全类型通告: [%s]", "Security types offered: [%s]"), strings.Join(names, ", ")), "SEC", fields, truncated
}

func describeSecurityOffer33(raw []byte) (string, string, []core.FieldDetail, bool) {
	if len(raw) < 4 {
		return core.Tr("RFB 3.3 安全类型短帧", "RFB 3.3 security type truncated"), "SEC", []core.FieldDetail{
			{Name: "VNC.Raw", Raw: fmtHexPreview(raw, 8), Value: core.Tr("不足 4B (U32)", "Shorter than 4B (U32)")},
		}, true
	}
	st := binary.BigEndian.Uint32(raw[0:4])
	fields := []core.FieldDetail{
		{Name: "VNC.SecurityType", Raw: fmt.Sprintf("0x%08X", st), Value: SecurityTypeName(byte(st))},
	}
	if st == 0 {
		if len(raw) >= 8 {
			rlen := int(binary.BigEndian.Uint32(raw[4:8]))
			end := 8 + rlen
			if end > len(raw) {
				end = len(raw)
			}
			fields = append(fields,
				core.FieldDetail{Name: "VNC.ReasonLength", Raw: fmt.Sprintf("%d", rlen), Value: fmt.Sprintf("%dB", rlen)},
				core.FieldDetail{Name: "VNC.Reason", Raw: fmtTextPreview(raw[8:end], MaxLogTextPreview), Value: string(raw[8:end])},
			)
			return fmt.Sprintf(core.Tr("RFB 3.3 握手拒绝: %s", "RFB 3.3 handshake rejected: %s"), string(raw[8:end])), "SEC", fields, true
		}
		return core.Tr("RFB 3.3 握手拒绝 (type=0)", "RFB 3.3 handshake rejected (type=0)"), "SEC", fields, true
	}
	return fmt.Sprintf(core.Tr("RFB 3.3 服务端指定安全类型: %d (%s)", "RFB 3.3 server selected security type: %d (%s)"), st, SecurityTypeName(byte(st))), "SEC", fields, st != 1 && st != 2
}

func describeSecuritySelect(raw []byte) (string, string, []core.FieldDetail, bool) {
	t := raw[0]
	unsupported := t != SecNone && t != SecVNCAuth
	fields := []core.FieldDetail{
		{Name: "VNC.SecurityType", Raw: fmt.Sprintf("0x%02X", t), Value: SecurityTypeName(t)},
	}
	if unsupported {
		fields = append(fields, core.FieldDetail{
			Name:  "VNC.Note",
			Raw:   "UNSUPPORTED",
			Value: core.Tr("当前模拟器仅实现 1=None 与 2=VNC Authentication", "Only 1=None and 2=VNC Authentication are implemented"),
		})
	}
	return fmt.Sprintf(core.Tr("客户端选择安全类型: %d (%s)", "Client selected security type: %d (%s)"), t, SecurityTypeName(t)), "SEC_SEL", fields, unsupported
}

func describeAuthSecret(raw []byte, isChallenge bool) (string, string, []core.FieldDetail, bool) {
	name := "VNC.AuthResponse"
	fc := "AUTH_RESP"
	sum := fmt.Sprintf(core.Tr("VNC Auth 应答: **** [已脱敏 %dB]", "VNC Auth response: **** [REDACTED %dB]"), len(raw))
	val := fmt.Sprintf(core.Tr("已脱敏 (%d 字节，防止离线 DES 爆破)", "Redacted (%d bytes, prevents offline DES cracking)"), len(raw))
	if isChallenge {
		name = "VNC.AuthChallenge"
		fc = "AUTH_CHAL"
		sum = fmt.Sprintf(core.Tr("VNC Auth 质询: **** [已脱敏 %dB]", "VNC Auth challenge: **** [REDACTED %dB]"), len(raw))
		val = fmt.Sprintf(core.Tr("已脱敏 (%d 字节随机质询)", "Redacted (%d-byte random challenge)"), len(raw))
	}
	badLen := len(raw) != VNCAuthChallengeLen
	fields := []core.FieldDetail{
		{Name: name, Raw: fmt.Sprintf("**** [REDACTED:%dB]", len(raw)), Value: val},
	}
	if badLen {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "BAD_LEN", Value: core.Tr("期望长度 16B", "Expected length 16B")})
	}
	return sum, fc, fields, badLen
}

func describeSecurityResult(raw []byte, minor int) (string, string, []core.FieldDetail, bool) {
	if len(raw) < 4 {
		return core.Tr("SecurityResult 短帧", "Truncated SecurityResult"), "SEC_RES", []core.FieldDetail{
			{Name: "VNC.Raw", Raw: fmtHexPreview(raw, 8), Value: core.Tr("不足 4B (U32)", "Shorter than 4B (U32)")},
		}, true
	}
	code := binary.BigEndian.Uint32(raw[0:4])
	label := core.Tr("成功 (OK)", "OK")
	switch code {
	case SecResultOK:
	case SecResultFailed:
		label = core.Tr("认证失败 (Failed)", "Failed")
	case SecResultTooManyAttempts:
		label = core.Tr("失败: 重试次数过多 (Tight 扩展)", "Failed: too many attempts (Tight ext)")
	default:
		label = fmt.Sprintf(core.Tr("未知结果码 (%d)", "Unknown result (%d)"), code)
	}
	fields := []core.FieldDetail{
		{Name: "VNC.AuthResult", Raw: fmt.Sprintf("0x%08X", code), Value: label},
	}
	if code != SecResultOK && minor >= 8 && len(raw) >= 8 {
		rlen := int(binary.BigEndian.Uint32(raw[4:8]))
		end := 8 + rlen
		if end > len(raw) {
			end = len(raw)
		}
		reason := string(raw[8:end])
		fields = append(fields,
			core.FieldDetail{Name: "VNC.ReasonLength", Raw: fmt.Sprintf("%d", rlen), Value: fmt.Sprintf("%dB", rlen)},
			core.FieldDetail{Name: "VNC.Reason", Raw: fmtTextPreview(raw[8:end], MaxLogTextPreview), Value: reason},
		)
		return fmt.Sprintf(core.Tr("SecurityResult: %s (%s)", "SecurityResult: %s (%s)"), label, reason), "SEC_RES", fields, true
	}
	return fmt.Sprintf("SecurityResult: %s", label), "SEC_RES", fields, code != SecResultOK
}

func describeClientInit(raw []byte) (string, string, []core.FieldDetail, bool) {
	shared := raw[0] != 0
	val := core.Tr("独占桌面 (0，可断开其他客户端)", "Exclusive desktop (0, may disconnect others)")
	if shared {
		val = core.Tr("共享桌面 (非 0，保留其他客户端)", "Shared desktop (non-zero, keep others)")
	}
	return fmt.Sprintf(core.Tr("ClientInit: shared=%v", "ClientInit: shared=%v"), shared), "C_INIT", []core.FieldDetail{
		{Name: "VNC.SharedFlag", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: val},
	}, false
}

func describeServerInit(raw []byte) (string, string, []core.FieldDetail, bool) {
	if len(raw) < 24 {
		return core.Tr("ServerInit 短帧", "Truncated ServerInit"), "S_INIT", []core.FieldDetail{
			{Name: "VNC.Raw", Raw: fmtHexPreview(raw, 24), Value: fmt.Sprintf(core.Tr("长度 %dB < 24B", "Length %dB < 24B"), len(raw))},
		}, true
	}
	w := binary.BigEndian.Uint16(raw[0:2])
	h := binary.BigEndian.Uint16(raw[2:4])
	pf, _ := DecodePixelFormat(raw[4:20])
	nlen := binary.BigEndian.Uint32(raw[20:24])
	end := 24 + int(nlen)
	if end > len(raw) {
		end = len(raw)
	}
	name := string(raw[24:end])
	fields := []core.FieldDetail{
		{Name: "VNC.Width", Raw: fmt.Sprintf("0x%04X", w), Value: fmt.Sprintf("%d px", w)},
		{Name: "VNC.Height", Raw: fmt.Sprintf("0x%04X", h), Value: fmt.Sprintf("%d px", h)},
	}
	fields = append(fields, pixelFormatFields(raw[4:20])...)
	fields = append(fields,
		core.FieldDetail{Name: "VNC.NameLength", Raw: fmt.Sprintf("%d", nlen), Value: fmt.Sprintf("%dB", nlen)},
		core.FieldDetail{Name: "VNC.DesktopName", Raw: fmtTextPreview(raw[24:end], MaxLogTextPreview), Value: name},
	)
	pfErr := pf.Validate()
	if pfErr != nil {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "BAD_PF", Value: pfErr.Error()})
	}
	return fmt.Sprintf("ServerInit: %dx%d %s name=%q", w, h, pf.ShortLabel(), name), "S_INIT", fields, pfErr != nil
}

func pixelFormatFields(b []byte) []core.FieldDetail {
	if len(b) < 16 {
		return []core.FieldDetail{{Name: "VNC.PF.Error", Raw: fmtHexPreview(b, 16), Value: core.Tr("PIXEL_FORMAT 不足 16B", "PIXEL_FORMAT < 16B")}}
	}
	pf, _ := DecodePixelFormat(b)
	return []core.FieldDetail{
		{Name: "VNC.PF.BitsPerPixel", Raw: fmt.Sprintf("%d", pf.BitsPerPixel), Value: fmt.Sprintf("%d bpp (PIXEL=%dB, CPIXEL=%dB)", pf.BitsPerPixel, pf.BytesPerPixel(), pf.BytesPerCPixel())},
		{Name: "VNC.PF.Depth", Raw: fmt.Sprintf("%d", pf.Depth), Value: fmt.Sprintf(core.Tr("有效色深 %d 位", "Effective depth %d bits"), pf.Depth)},
		{Name: "VNC.PF.BigEndian", Raw: fmt.Sprintf("0x%02X", b[2]), Value: boolLabel(pf.BigEndian, core.Tr("大端 (BE)", "Big-Endian (BE)"), core.Tr("小端 (LE)", "Little-Endian (LE)"))},
		{Name: "VNC.PF.TrueColor", Raw: fmt.Sprintf("0x%02X", b[3]), Value: boolLabel(pf.TrueColor, core.Tr("真彩 (TrueColor)", "TrueColor"), core.Tr("调色板索引 (ColorMap)", "ColorMap indexed"))},
		{Name: "VNC.PF.RedMax/GreenMax/BlueMax", Raw: fmt.Sprintf("%d/%d/%d", pf.RedMax, pf.GreenMax, pf.BlueMax), Value: fmt.Sprintf("R=%d G=%d B=%d", pf.RedMax, pf.GreenMax, pf.BlueMax)},
		{Name: "VNC.PF.RedShift/GreenShift/BlueShift", Raw: fmt.Sprintf("%d/%d/%d", pf.RedShift, pf.GreenShift, pf.BlueShift), Value: fmt.Sprintf("R>>%d G>>%d B>>%d", pf.RedShift, pf.GreenShift, pf.BlueShift)},
		{Name: "VNC.PF.Padding", Raw: fmtHexPreview(b[13:16], 3), Value: core.Tr("保留填充 3B", "Reserved padding 3B")},
	}
}

func describeSetPixelFormat(raw []byte) (string, string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "VNC.MsgType", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: "SetPixelFormat (0)"},
	}
	if len(raw) < 20 {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "SHORT", Value: fmt.Sprintf(core.Tr("期望 20B，实际 %dB", "Expected 20B, got %dB"), len(raw))})
		return core.Tr("SetPixelFormat 短帧", "Truncated SetPixelFormat"), "SET_PF", fields, true
	}
	pf, _ := DecodePixelFormat(raw[4:20])
	fields = append(fields, core.FieldDetail{Name: "VNC.Padding", Raw: fmtHexPreview(raw[1:4], 3), Value: core.Tr("保留填充 3B", "Reserved padding 3B")})
	fields = append(fields, pixelFormatFields(raw[4:20])...)
	err := pf.Validate()
	if err != nil {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "BAD_PF", Value: err.Error()})
	}
	return fmt.Sprintf("SetPixelFormat: %s", pf.ShortLabel()), "SET_PF", fields, err != nil
}

func describeSetEncodings(raw []byte) (string, string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "VNC.MsgType", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: "SetEncodings (2)"},
	}
	if len(raw) < 4 {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "SHORT", Value: core.Tr("不足 4B", "Shorter than 4B")})
		return core.Tr("SetEncodings 短帧", "Truncated SetEncodings"), "SET_ENC", fields, true
	}
	cnt := int(binary.BigEndian.Uint16(raw[2:4]))
	fields = append(fields,
		core.FieldDetail{Name: "VNC.Padding", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: core.Tr("保留填充 1B", "Reserved padding 1B")},
		core.FieldDetail{Name: "VNC.NumEncodings", Raw: fmt.Sprintf("%d", cnt), Value: fmt.Sprintf(core.Tr("%d 种编码", "%d encoding(s)"), cnt)},
	)
	var names []string
	maxShow := 16
	for i := 0; i < cnt && 4+i*4+4 <= len(raw); i++ {
		enc := int32(binary.BigEndian.Uint32(raw[4+i*4 : 8+i*4]))
		nm := EncodingName(enc)
		names = append(names, fmt.Sprintf("%d(%s)", enc, nm))
		if i < maxShow {
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("VNC.Encoding[%d]", i),
				Raw:   fmt.Sprintf("%d", enc),
				Value: nm,
			})
		}
	}
	if cnt > maxShow {
		fields = append(fields, core.FieldDetail{
			Name:  "VNC.Encoding[...]",
			Raw:   fmt.Sprintf("+%d", cnt-maxShow),
			Value: fmt.Sprintf(core.Tr("其余 %d 项已折叠", "%d more folded"), cnt-maxShow),
		})
	}
	trunc := len(raw) < 4+cnt*4
	return fmt.Sprintf("SetEncodings (%d): [%s]", cnt, strings.Join(names, ", ")), "SET_ENC", fields, trunc
}

func describeFBUpdateRequest(raw []byte) (string, string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "VNC.MsgType", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: "FramebufferUpdateRequest (3)"},
	}
	if len(raw) < 10 {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "SHORT", Value: core.Tr("期望 10B", "Expected 10B")})
		return core.Tr("FramebufferUpdateRequest 短帧", "Truncated FramebufferUpdateRequest"), "FB_REQ", fields, true
	}
	inc := raw[1] != 0
	x := binary.BigEndian.Uint16(raw[2:4])
	y := binary.BigEndian.Uint16(raw[4:6])
	w := binary.BigEndian.Uint16(raw[6:8])
	h := binary.BigEndian.Uint16(raw[8:10])
	fields = append(fields,
		core.FieldDetail{Name: "VNC.Incremental", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: boolLabel(inc, core.Tr("1 (增量脏区更新)", "1 (incremental update)"), core.Tr("0 (全量重传，禁 CopyRect)", "0 (full update, no CopyRect)"))},
		core.FieldDetail{Name: "VNC.X", Raw: fmt.Sprintf("%d", x), Value: fmt.Sprintf("%d px", x)},
		core.FieldDetail{Name: "VNC.Y", Raw: fmt.Sprintf("%d", y), Value: fmt.Sprintf("%d px", y)},
		core.FieldDetail{Name: "VNC.Width", Raw: fmt.Sprintf("%d", w), Value: fmt.Sprintf("%d px", w)},
		core.FieldDetail{Name: "VNC.Height", Raw: fmt.Sprintf("%d", h), Value: fmt.Sprintf("%d px", h)},
	)
	mode := "FULL"
	if inc {
		mode = "INC"
	}
	return fmt.Sprintf("FBUpdateReq %s (%d,%d %dx%d)", mode, x, y, w, h), "FB_REQ", fields, false
}

func describeKeyEvent(raw []byte) (string, string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "VNC.MsgType", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: "KeyEvent (4)"},
	}
	if len(raw) < 8 {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "SHORT", Value: core.Tr("期望 8B", "Expected 8B")})
		return core.Tr("KeyEvent 短帧", "Truncated KeyEvent"), "KEY", fields, true
	}
	down := raw[1] != 0
	ks := binary.BigEndian.Uint32(raw[4:8])
	nm := KeysymName(ks)
	fields = append(fields,
		core.FieldDetail{Name: "VNC.KeyDown", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: boolLabel(down, core.Tr("按下 (Down)", "Down"), core.Tr("释放 (Up)", "Up"))},
		core.FieldDetail{Name: "VNC.Padding", Raw: fmtHexPreview(raw[2:4], 2), Value: core.Tr("保留填充 2B", "Reserved padding 2B")},
		core.FieldDetail{Name: "VNC.Keysym", Raw: fmt.Sprintf("0x%08X", ks), Value: nm},
	)
	act := "UP"
	if down {
		act = "DOWN"
	}
	return fmt.Sprintf("KeyEvent %s %s (0x%04X)", act, nm, ks), "KEY", fields, false
}

func describePointerEvent(raw []byte) (string, string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "VNC.MsgType", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: "PointerEvent (5)"},
	}
	if len(raw) < 6 {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "SHORT", Value: core.Tr("期望 6B", "Expected 6B")})
		return core.Tr("PointerEvent 短帧", "Truncated PointerEvent"), "PTR", fields, true
	}
	mask := raw[1]
	x := binary.BigEndian.Uint16(raw[2:4])
	y := binary.BigEndian.Uint16(raw[4:6])
	var btns []string
	btnNames := []string{"L", "M", "R", "WheelUp", "WheelDn", "WheelL", "WheelR", "Back"}
	for i := 0; i < 8; i++ {
		if mask&(1<<i) != 0 {
			btns = append(btns, fmt.Sprintf("Btn%d(%s)", i+1, btnNames[i]))
		}
	}
	btnDesc := core.Tr("无按键", "None")
	if len(btns) > 0 {
		btnDesc = strings.Join(btns, "|")
	}
	fields = append(fields,
		core.FieldDetail{Name: "VNC.ButtonMask", Raw: fmt.Sprintf("0x%02X", mask), Value: btnDesc},
		core.FieldDetail{Name: "VNC.X", Raw: fmt.Sprintf("%d", x), Value: fmt.Sprintf("%d px", x)},
		core.FieldDetail{Name: "VNC.Y", Raw: fmt.Sprintf("%d", y), Value: fmt.Sprintf("%d px", y)},
	)
	return fmt.Sprintf("PointerEvent (%d,%d) mask=0x%02X [%s]", x, y, mask, btnDesc), "PTR", fields, false
}

func describeCutText(raw []byte, isClient bool) (string, string, []core.FieldDetail, bool) {
	fc := "S_CUT"
	label := "ServerCutText (3)"
	if isClient {
		fc = "C_CUT"
		label = "ClientCutText (6)"
	}
	fields := []core.FieldDetail{
		{Name: "VNC.MsgType", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: label},
	}
	if len(raw) < 8 {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "SHORT", Value: core.Tr("不足 8B", "Shorter than 8B")})
		return fmt.Sprintf(core.Tr("%s 短帧", "Truncated %s"), label), fc, fields, true
	}
	tlen := binary.BigEndian.Uint32(raw[4:8])
	end := 8 + int(tlen)
	if end > len(raw) {
		end = len(raw)
	}
	preview := fmtTextPreview(raw[8:end], MaxLogTextPreview)
	fields = append(fields,
		core.FieldDetail{Name: "VNC.Padding", Raw: fmtHexPreview(raw[1:4], 3), Value: core.Tr("保留填充 3B", "Reserved padding 3B")},
		core.FieldDetail{Name: "VNC.TextLength", Raw: fmt.Sprintf("%d", tlen), Value: fmt.Sprintf("%dB", tlen)},
		core.FieldDetail{Name: "VNC.Text", Raw: preview, Value: preview},
	)
	return fmt.Sprintf("%s (%dB): %s", label, tlen, preview), fc, fields, false
}

// RectMeta summarizes a decoded or encoded FramebufferUpdate rectangle for logging.
type RectMeta struct {
	X, Y, W, H uint16
	Enc        int32
	Detail     string
	Bytes      int
}

// DescribeFBUpdateFromMeta builds a compact FrameLog summary/fields for large FB updates
// without retaining megabytes of pixel buffers in logs.
func DescribeFBUpdateFromMeta(rects []RectMeta, totalBytes int) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	fields = []core.FieldDetail{
		{Name: "VNC.MsgType", Raw: "0x00", Value: "FramebufferUpdate (0)"},
		{Name: "VNC.Padding", Raw: "00", Value: core.Tr("保留填充 1B", "Reserved padding 1B")},
		{Name: "VNC.NumRects", Raw: fmt.Sprintf("%d", len(rects)), Value: fmt.Sprintf(core.Tr("%d 个矩形 (%dB)", "%d rect(s) (%dB)"), len(rects), totalBytes)},
	}
	const maxShow = 12
	var encSummary []string
	for i, rc := range rects {
		nm := EncodingName(rc.Enc)
		if i < maxShow {
			val := fmt.Sprintf("(%d,%d) %dx%d %s (%dB)", rc.X, rc.Y, rc.W, rc.H, nm, rc.Bytes)
			if rc.Detail != "" {
				val += " · " + rc.Detail
			}
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("VNC.Rect[%d]", i),
				Raw:   fmt.Sprintf("enc=%d", rc.Enc),
				Value: val,
			})
		}
		if i < 4 {
			encSummary = append(encSummary, fmt.Sprintf("%s:%dx%d", nm, rc.W, rc.H))
		}
	}
	if len(rects) > maxShow {
		fields = append(fields, core.FieldDetail{
			Name:  "VNC.Rect[...]",
			Raw:   fmt.Sprintf("+%d", len(rects)-maxShow),
			Value: fmt.Sprintf(core.Tr("其余 %d 个矩形已折叠", "%d more rect(s) folded"), len(rects)-maxShow),
		})
	}
	extra := ""
	if len(rects) > 4 {
		extra = fmt.Sprintf("+%d", len(rects)-4)
	}
	return fmt.Sprintf("FBUpdate (%d rects, %dB) [%s%s]", len(rects), totalBytes, strings.Join(encSummary, ", "), extra), "FB_UPD", fields, false
}

func describeFBUpdate(raw []byte, ctx DecodeCtx) (string, string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "VNC.MsgType", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: "FramebufferUpdate (0)"},
	}
	if len(raw) < 4 {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "SHORT", Value: core.Tr("不足 4B", "Shorter than 4B")})
		return core.Tr("FramebufferUpdate 短帧", "Truncated FramebufferUpdate"), "FB_UPD", fields, true
	}
	nRects := int(binary.BigEndian.Uint16(raw[2:4]))
	fields = append(fields,
		core.FieldDetail{Name: "VNC.Padding", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: core.Tr("保留填充 1B", "Reserved padding 1B")},
		core.FieldDetail{Name: "VNC.NumRects", Raw: fmt.Sprintf("%d", nRects), Value: fmt.Sprintf(core.Tr("%d 个矩形", "%d rectangle(s)"), nRects)},
	)
	off := 4
	bpp := ctx.bpp()
	const maxShow = 12
	for i := 0; i < nRects; i++ {
		if off+12 > len(raw) {
			fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "TRUNC", Value: core.Tr("矩形头截断", "Rectangle header truncated")})
			return fmt.Sprintf("FramebufferUpdate (%d rects, truncated)", nRects), "FB_UPD", fields, true
		}
		x := binary.BigEndian.Uint16(raw[off : off+2])
		y := binary.BigEndian.Uint16(raw[off+2 : off+4])
		w := binary.BigEndian.Uint16(raw[off+4 : off+6])
		h := binary.BigEndian.Uint16(raw[off+6 : off+8])
		enc := int32(binary.BigEndian.Uint32(raw[off+8 : off+12]))
		off += 12
		nm := EncodingName(enc)
		detail := ""
		switch enc {
		case EncRaw:
			sz := int(w) * int(h) * bpp
			detail = fmt.Sprintf("Raw.Bytes=%d", sz)
			off += sz
		case EncCopyRect:
			if off+4 <= len(raw) {
				sx := binary.BigEndian.Uint16(raw[off : off+2])
				sy := binary.BigEndian.Uint16(raw[off+2 : off+4])
				detail = fmt.Sprintf("CopyRect.Src=(%d,%d)", sx, sy)
				off += 4
			}
		case EncRRE:
			if off+4 <= len(raw) {
				ns := binary.BigEndian.Uint32(raw[off : off+4])
				detail = fmt.Sprintf("RRE.Subrects=%d", ns)
				off += 4 + bpp + int(ns)*(bpp+8)
			}
		case EncZRLE:
			if off+4 <= len(raw) {
				zl := binary.BigEndian.Uint32(raw[off : off+4])
				detail = fmt.Sprintf("ZRLE.ZlibLen=%dB", zl)
				off += 4 + int(zl)
			}
		case EncDesktopSize:
			detail = fmt.Sprintf("DesktopSize.NewSize=%dx%d", w, h)
		case EncCursor:
			maskLen := ((int(w) + 7) / 8) * int(h)
			detail = fmt.Sprintf("Cursor.Hotspot=(%d,%d) Bitmask=%dB", x, y, maskLen)
			off += int(w)*int(h)*bpp + maskLen
		case EncHextile:
			tx := (int(w) + 15) / 16
			ty := (int(h) + 15) / 16
			detail = fmt.Sprintf("Hextile.Tiles=%d", tx*ty)
			// Exact byte count requires decoding tile stream; stop advancing here.
			off = len(raw)
		}
		if i < maxShow {
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("VNC.Rect[%d]", i),
				Raw:   fmt.Sprintf("enc=%d", enc),
				Value: fmt.Sprintf("(%d,%d) %dx%d %s %s", x, y, w, h, nm, detail),
			})
		}
		if off > len(raw) {
			break
		}
	}
	if nRects > maxShow {
		fields = append(fields, core.FieldDetail{Name: "VNC.Rect[...]", Raw: fmt.Sprintf("+%d", nRects-maxShow), Value: fmt.Sprintf(core.Tr("其余 %d 个矩形已折叠", "%d more folded"), nRects-maxShow)})
	}
	return fmt.Sprintf("FramebufferUpdate (%d rects, %dB)", nRects, len(raw)), "FB_UPD", fields, false
}

func describeColorMap(raw []byte) (string, string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "VNC.MsgType", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: "SetColourMapEntries (1)"},
	}
	if len(raw) < 6 {
		fields = append(fields, core.FieldDetail{Name: "VNC.Error", Raw: "SHORT", Value: core.Tr("不足 6B", "Shorter than 6B")})
		return core.Tr("SetColourMapEntries 短帧", "Truncated SetColourMapEntries"), "CMAP", fields, true
	}
	first := binary.BigEndian.Uint16(raw[2:4])
	cnt := int(binary.BigEndian.Uint16(raw[4:6]))
	fields = append(fields,
		core.FieldDetail{Name: "VNC.Padding", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: core.Tr("保留填充 1B", "Reserved padding 1B")},
		core.FieldDetail{Name: "VNC.FirstColor", Raw: fmt.Sprintf("%d", first), Value: fmt.Sprintf("%d", first)},
		core.FieldDetail{Name: "VNC.NumColors", Raw: fmt.Sprintf("%d", cnt), Value: fmt.Sprintf(core.Tr("%d 色", "%d color(s)"), cnt)},
	)
	const maxShow = 6
	for i := 0; i < cnt && i < maxShow && 6+i*6+6 <= len(raw); i++ {
		o := 6 + i*6
		r := binary.BigEndian.Uint16(raw[o : o+2])
		g := binary.BigEndian.Uint16(raw[o+2 : o+4])
		b := binary.BigEndian.Uint16(raw[o+4 : o+6])
		fields = append(fields, core.FieldDetail{
			Name:  fmt.Sprintf("VNC.Color[%d]", int(first)+i),
			Raw:   fmt.Sprintf("%04X%04X%04X", r, g, b),
			Value: fmt.Sprintf("RGB=(%d,%d,%d)", r, g, b),
		})
	}
	if cnt > maxShow {
		fields = append(fields, core.FieldDetail{Name: "VNC.Color[...]", Raw: fmt.Sprintf("+%d", cnt-maxShow), Value: fmt.Sprintf(core.Tr("其余 %d 项已折叠", "%d more folded"), cnt-maxShow)})
	}
	return fmt.Sprintf("SetColourMapEntries (first=%d, count=%d)", first, cnt), "CMAP", fields, false
}

func describeBell(raw []byte) (string, string, []core.FieldDetail, bool) {
	return "Bell (2)", "BELL", []core.FieldDetail{
		{Name: "VNC.MsgType", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: core.Tr("Bell (2) 振铃提示", "Bell (2) alert")},
	}, false
}

func describeExt(raw []byte) (string, string, []core.FieldDetail, bool) {
	t := raw[0]
	extName := core.Tr("未知扩展消息", "Unknown extension message")
	switch t {
	case 150:
		extName = "ContinuousUpdates (150)"
	case 248:
		extName = "Fence (248)"
	case 250:
		extName = "xvp (250)"
	case 251:
		extName = "SetDesktopSize (251)"
	case 252:
		extName = "Tight (252)"
	case 253:
		extName = "gii (253)"
	case 255:
		extName = "QEMU (255)"
	}
	return fmt.Sprintf(core.Tr("RFB 扩展消息: %s (%dB)", "RFB extension message: %s (%dB)"), extName, len(raw)), "EXT", []core.FieldDetail{
		{Name: "VNC.MsgType", Raw: fmt.Sprintf("0x%02X", t), Value: extName},
		{Name: "VNC.Extension", Raw: extName, Value: core.Tr("边界识别，一期未实现", "Boundary recognized, not implemented")},
		{Name: "VNC.Length", Raw: fmt.Sprintf("%d", len(raw)), Value: fmt.Sprintf("%dB", len(raw))},
		{Name: "VNC.RawPreview", Raw: fmtHexPreview(raw, 24), Value: fmtTextPreview(raw, 32)},
	}, true
}

func boolLabel(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}
