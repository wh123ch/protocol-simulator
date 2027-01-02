package zeromq

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

// DescribeGreetingFields decomposes a 64-byte ZMTP Greeting into FrameLog fields.
func DescribeGreetingFields(g Greeting, raw []byte, validationErr error) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	if len(raw) == 0 {
		raw = g.Raw[:]
	}
	rawHex = BytesToHex(raw, GreetingSize)
	fc = "GREETING"
	isErr = validationErr != nil

	sigHex := fmt.Sprintf("0x%02X ... 0x%02X", raw[0], raw[9])
	sigDesc := core.Tr("ZMTP 签名 (期望 0xFF + 8B padding + 0x7F)", "ZMTP signature (expect 0xFF + 8B padding + 0x7F)")
	if raw[0] != SigHeader || raw[9] != SigFooter {
		sigDesc = core.Tr("签名非法（不是有效的 ZMTP 3.x Greeting）", "Invalid signature (not a valid ZMTP 3.x greeting)")
	}
	fields = append(fields,
		core.FieldDetail{Name: "ZMTP.Signature", Raw: BytesToHex(raw[0:10], 10), Value: sigDesc + " (" + sigHex + ")"},
		core.FieldDetail{Name: "ZMTP.Version", Raw: fmt.Sprintf("%02X %02X", g.Major, g.Minor), Value: fmt.Sprintf("ZMTP %d.%d", g.Major, g.Minor)},
		core.FieldDetail{Name: "ZMTP.Mechanism", Raw: BytesToHex(raw[12:32], 20), Value: fmt.Sprintf(core.Tr("安全机制: %q（仅支持 NULL）", "Security mechanism: %q (NULL only)"), g.Mechanism)},
		core.FieldDetail{Name: "ZMTP.AsServer", Raw: fmt.Sprintf("0x%02X", g.AsServer), Value: asServerDesc(g.AsServer)},
		core.FieldDetail{Name: "ZMTP.Filler", Raw: fmt.Sprintf("%dB", len(g.Filler)), Value: core.Tr("填充字节 (31B，补齐 Greeting 至 64B)", "Filler bytes (31B, pads greeting to 64B)")},
	)
	if validationErr != nil {
		fields = append(fields, core.FieldDetail{
			Name:  "ZMTP.ValidationError",
			Raw:   fc,
			Value: validationErr.Error(),
		})
		summary = fmt.Sprintf(core.Tr("GREETING 校验失败 v=%d.%d mech=%q: %s", "GREETING rejected v=%d.%d mech=%q: %s"), g.Major, g.Minor, g.Mechanism, validationErr.Error())
		return summary, fc, rawHex, fields, true
	}
	summary = fmt.Sprintf("GREETING ZMTP %d.%d mech=%s as-server=%d (64B)", g.Major, g.Minor, g.Mechanism, g.AsServer)
	return summary, fc, rawHex, fields, false
}

func asServerDesc(b byte) string {
	switch b {
	case 0:
		return core.Tr("0 = 客户端/对等端（NULL 机制固定为 0）", "0 = client/peer (MUST be 0 for NULL)")
	case 1:
		return core.Tr("1 = 服务端（用于 PLAIN/CURVE）", "1 = server (used by PLAIN/CURVE)")
	default:
		return core.Tr("非法取值（仅允许 0 或 1）", "Invalid value (expected 0 or 1)")
	}
}

// DescribeCommandFields decomposes a ZMTP command frame (READY, ERROR, PING, PONG, SUBSCRIBE, CANCEL).
func DescribeCommandFields(fr Frame, cmd Command, decodeErr error) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	rawHex = BytesToHex(fr.Raw, 256)
	fc = strings.ToUpper(cmd.Name)
	if fc == "" {
		fc = "COMMAND"
	}
	fields = append(fields,
		core.FieldDetail{Name: "ZMTP.Flags", Raw: fmt.Sprintf("0x%02X", fr.Flags), Value: formatFlagsDesc(fr.Flags)},
		core.FieldDetail{Name: "ZMTP.Length", Raw: formatLengthRaw(fr), Value: fmt.Sprintf(core.Tr("帧体长度 %dB (%s)", "Body length %dB (%s)"), len(fr.Body), lengthKind(fr.IsLong))},
		core.FieldDetail{Name: "ZMTP.CommandName", Raw: cmd.Name, Value: commandDesc(cmd.Name)},
	)
	if decodeErr != nil {
		fields = append(fields, core.FieldDetail{Name: "ZMTP.CommandError", Raw: fc, Value: decodeErr.Error()})
		return fmt.Sprintf("CMD %s ERR: %s", fc, decodeErr.Error()), fc, rawHex, fields, true
	}

	switch fc {
	case CmdReady:
		props, err := DecodeMetadata(cmd.Data)
		if err != nil {
			fields = append(fields, core.FieldDetail{Name: "ZMTP.READY.Error", Raw: BytesToHex(cmd.Data, 64), Value: err.Error()})
			return fmt.Sprintf(core.Tr("READY 元数据解析失败: %s", "READY metadata parse failed: %s"), err.Error()), fc, rawHex, fields, true
		}
		var parts []string
		for _, p := range props {
			valText, isBin, hexPrev := FormatPayloadForUI([]byte(p.Value))
			display := valText
			if isBin {
				display = "HEX:" + hexPrev
			}
			fields = append(fields, core.FieldDetail{
				Name:  "ZMTP.Meta." + p.Key,
				Raw:   fmt.Sprintf("%dB", len(p.Value)),
				Value: display,
			})
			parts = append(parts, p.Key+"="+display)
		}
		if len(parts) == 0 {
			summary = "READY (empty metadata)"
		} else {
			summary = "READY " + strings.Join(parts, ", ")
		}
		return summary, fc, rawHex, fields, false

	case CmdError:
		reason := DecodeErrorReason(cmd.Data)
		fields = append(fields, core.FieldDetail{
			Name:  "ZMTP.ERROR.Reason",
			Raw:   fmt.Sprintf("%dB", len(reason)),
			Value: reason,
		})
		return fmt.Sprintf("ERROR: %s", reason), fc, rawHex, fields, true

	case CmdPing:
		ttl, ctx, err := DecodePing(cmd.Data)
		if err != nil {
			fields = append(fields, core.FieldDetail{Name: "ZMTP.PING.Error", Raw: BytesToHex(cmd.Data, 32), Value: err.Error()})
			return fmt.Sprintf("PING ERR: %s", err.Error()), fc, rawHex, fields, true
		}
		fields = append(fields,
			core.FieldDetail{Name: "ZMTP.PING.TTL", Raw: fmt.Sprintf("%d", ttl), Value: fmt.Sprintf(core.Tr("%.1f 秒 (0.1s/单位)", "%.1f s (0.1s units)"), float64(ttl)/10.0)},
			core.FieldDetail{Name: "ZMTP.PING.Context", Raw: BytesToHex(ctx, 16), Value: formatCtxPreview(ctx)},
		)
		return fmt.Sprintf("PING ttl=%.1fs ctx=%dB", float64(ttl)/10.0, len(ctx)), fc, rawHex, fields, false

	case CmdPong:
		fields = append(fields, core.FieldDetail{
			Name:  "ZMTP.PONG.Context",
			Raw:   BytesToHex(cmd.Data, 16),
			Value: formatCtxPreview(cmd.Data),
		})
		return fmt.Sprintf("PONG ctx=%dB", len(cmd.Data)), fc, rawHex, fields, false

	case CmdSubscribe, CmdCancel:
		text, isBin, hexPrev := FormatPayloadForUI(cmd.Data)
		display := text
		if isBin {
			display = "HEX:" + hexPrev
		}
		if len(cmd.Data) == 0 {
			display = core.Tr("<全部主题>", "<all topics>")
		}
		fields = append(fields, core.FieldDetail{
			Name:  "ZMTP." + fc + ".Topic",
			Raw:   BytesToHex(cmd.Data, 64),
			Value: display,
		})
		return fmt.Sprintf("%s prefix=%s", fc, display), fc, rawHex, fields, false

	default:
		text, isBin, hexPrev := FormatPayloadForUI(cmd.Data)
		display := text
		if isBin {
			display = hexPrev
		}
		fields = append(fields, core.FieldDetail{
			Name:  "ZMTP.CommandData",
			Raw:   fmt.Sprintf("%dB", len(cmd.Data)),
			Value: truncatePreview(display, 120),
		})
		return fmt.Sprintf("CMD %s (%dB)", fc, len(cmd.Data)), fc, rawHex, fields, false
	}
}

// DescribeMessageFields decomposes a complete ZMTP message (1..N frames, including MORE,
// empty REQ/REP delimiter frames, and RFC 23 SUB control bytes 0x01/0x00).
func DescribeMessageFields(msg Message, socketType string) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	if msg.IsCommand && len(msg.Parts) > 0 {
		cmd, err := DecodeCommand(msg.Parts[0].Body)
		return DescribeCommandFields(msg.Parts[0], cmd, err)
	}
	rawAll := msg.RawBytes()
	rawHex = BytesToHex(rawAll, 256)
	st := strings.ToUpper(socketType)
	totalParts := len(msg.Parts)

	// RFC 23 SUB/XSUB control frame: single message frame starting with 0x01 or 0x00.
	if totalParts == 1 && (st == SockSUB || st == SockXSUB || st == SockPUB || st == SockXPUB) {
		if isSub, prefix, ok := DecodeSubControl(msg.Parts[0].Body); ok && (st == SockSUB || st == SockXSUB) {
			return describeSubFrame(msg.Parts[0], isSub, prefix)
		}
	}

	fc = "MSG"
	if totalParts > 1 {
		fc = fmt.Sprintf("MSG(%d)", totalParts)
	}

	totalBytes := 0
	var previewParts []string
	for i, p := range msg.Parts {
		totalBytes += len(p.Body)
		idxTag := fmt.Sprintf("ZMTP.Part[%d]", i)
		fields = append(fields,
			core.FieldDetail{Name: idxTag + ".Flags", Raw: fmt.Sprintf("0x%02X", p.Flags), Value: formatFlagsDesc(p.Flags)},
			core.FieldDetail{Name: idxTag + ".Length", Raw: formatLengthRaw(p), Value: fmt.Sprintf("%dB (%s)", len(p.Body), lengthKind(p.IsLong))},
		)
		if len(p.Body) == 0 && (st == SockREQ || st == SockREP) {
			fields = append(fields, core.FieldDetail{
				Name:  idxTag + ".Body",
				Raw:   "<empty>",
				Value: core.Tr("REQ/REP 信封空分隔帧 (0B)", "REQ/REP empty envelope delimiter frame (0B)"),
			})
			previewParts = append(previewParts, `""`)
			continue
		}
		text, isBin, hexPrev := FormatPayloadForUI(p.Body)
		if len(p.Body) == 0 {
			fields = append(fields, core.FieldDetail{
				Name:  idxTag + ".Body",
				Raw:   "<empty>",
				Value: core.Tr("空帧 (0B)", "Empty frame (0B)"),
			})
			previewParts = append(previewParts, `""`)
		} else if isBin {
			fields = append(fields, core.FieldDetail{
				Name:  idxTag + ".Body",
				Raw:   strconv.Itoa(len(p.Body)) + "B",
				Value: "HEX: " + truncatePreview(hexPrev, 120),
			})
			previewParts = append(previewParts, fmt.Sprintf("<%dB bin>", len(p.Body)))
		} else {
			prev := truncatePreview(text, 120)
			fields = append(fields, core.FieldDetail{
				Name:  idxTag + ".Body",
				Raw:   strconv.Itoa(len(p.Body)) + "B",
				Value: prev,
			})
			previewParts = append(previewParts, truncatePreview(text, 40))
		}
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "ZMTP.Message", Raw: fc, Value: core.Tr("空消息", "Empty message")}}
	}
	summary = fmt.Sprintf("MSG[%s] %d part(s), %dB: %s", st, totalParts, totalBytes, strings.Join(previewParts, " | "))
	return summary, fc, rawHex, fields, false
}

// DescribeSubControlFrame decomposes a RFC 23 PUB/SUB 0x01/0x00 subscription frame explicitly.
func DescribeSubControlFrame(fr Frame, subscribe bool, prefix []byte) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	return describeSubFrame(fr, subscribe, prefix)
}

func describeSubFrame(fr Frame, subscribe bool, prefix []byte) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	rawHex = BytesToHex(fr.Raw, 256)
	ctrlByte := byte(0x00)
	fc = "UNSUB"
	ctrlDesc := core.Tr("0x00 = 取消订阅 (Unsubscribe)", "0x00 = Unsubscribe")
	if subscribe {
		ctrlByte = 0x01
		fc = "SUB"
		ctrlDesc = core.Tr("0x01 = 订阅 (Subscribe)", "0x01 = Subscribe")
	}
	text, isBin, hexPrev := FormatPayloadForUI(prefix)
	pfxLabel := text
	if len(prefix) == 0 {
		pfxLabel = core.Tr("<全部消息>", "<all messages>")
	} else if isBin {
		pfxLabel = "HEX:" + truncatePreview(hexPrev, 80)
	}
	fields = []core.FieldDetail{
		{Name: "ZMTP.Flags", Raw: fmt.Sprintf("0x%02X", fr.Flags), Value: formatFlagsDesc(fr.Flags)},
		{Name: "ZMTP.Length", Raw: formatLengthRaw(fr), Value: fmt.Sprintf("%dB (%s)", len(fr.Body), lengthKind(fr.IsLong))},
		{Name: "ZMTP.SubControl", Raw: fmt.Sprintf("0x%02X", ctrlByte), Value: ctrlDesc},
		{Name: "ZMTP.SubPrefix", Raw: BytesToHex(prefix, 64), Value: pfxLabel},
	}
	if subscribe {
		summary = fmt.Sprintf("SUBSCRIBE (0x01) prefix=%s", pfxLabel)
	} else {
		summary = fmt.Sprintf("UNSUBSCRIBE (0x00) prefix=%s", pfxLabel)
	}
	return summary, fc, rawHex, fields, false
}

// DescribeRawError builds FrameLog metadata for framing, fault-injected, or raw errors.
func DescribeRawError(fc, summary string, raw []byte, reason string) (string, string, string, []core.FieldDetail, bool) {
	if fc == "" {
		fc = "FRAME_ERR"
	}
	fields := []core.FieldDetail{
		{Name: "ZMTP.Error", Raw: fc, Value: reason},
	}
	if len(raw) > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "ZMTP.RawBytes",
			Raw:   strconv.Itoa(len(raw)),
			Value: core.Tr("捕获原始字节数", "Captured raw byte count"),
		})
	}
	return summary, fc, BytesToHex(raw, 256), fields, true
}

// DescribeRawTX describes raw arbitrary bytes sent from the client HEX tester.
func DescribeRawTX(raw []byte) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	rawHex = BytesToHex(raw, 256)
	fc = "RAW"
	fields = []core.FieldDetail{
		{Name: "ZMTP.RawBytes", Raw: strconv.Itoa(len(raw)), Value: core.Tr("手动发送的原始字节", "Manually transmitted raw bytes")},
	}
	if len(raw) > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "ZMTP.FirstByte",
			Raw:   fmt.Sprintf("0x%02X", raw[0]),
			Value: formatFlagsDesc(raw[0]),
		})
	}
	return fmt.Sprintf("RAW TX (%dB)", len(raw)), fc, rawHex, fields, false
}

func formatFlagsDesc(flags byte) string {
	var parts []string
	if flags&FlagCommand != 0 {
		parts = append(parts, "COMMAND=1")
	} else {
		parts = append(parts, "COMMAND=0")
	}
	if flags&FlagLong != 0 {
		parts = append(parts, "LONG=1(8B)")
	} else {
		parts = append(parts, "LONG=0(1B)")
	}
	if flags&FlagMore != 0 {
		parts = append(parts, "MORE=1")
	} else {
		parts = append(parts, "MORE=0")
	}
	if flags&FlagReservedMask != 0 {
		parts = append(parts, fmt.Sprintf("RESERVED=0x%02X", flags&FlagReservedMask))
	}
	return strings.Join(parts, " | ")
}

func formatLengthRaw(fr Frame) string {
	if fr.IsLong && len(fr.Raw) >= 9 {
		return BytesToHex(fr.Raw[1:9], 8)
	}
	if len(fr.Raw) >= 2 {
		return fmt.Sprintf("0x%02X", fr.Raw[1])
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(len(fr.Body)))
	return BytesToHex(b[:], 8)
}

func lengthKind(isLong bool) string {
	if isLong {
		return core.Tr("8B 长帧", "8B long")
	}
	return core.Tr("1B 短帧", "1B short")
}

func formatCtxPreview(ctx []byte) string {
	if len(ctx) == 0 {
		return core.Tr("<空>", "<empty>")
	}
	text, isBin, hexPrev := FormatPayloadForUI(ctx)
	if isBin {
		return "HEX:" + hexPrev
	}
	return text
}

func commandDesc(name string) string {
	switch strings.ToUpper(name) {
	case CmdReady:
		return core.Tr("NULL 安全握手 READY 元数据命令", "NULL security handshake READY metadata command")
	case CmdError:
		return core.Tr("致命错误命令（随后关闭连接）", "Fatal ERROR command (connection closes)")
	case CmdPing:
		return core.Tr("ZMTP 3.1 心跳请求 (PING)", "ZMTP 3.1 heartbeat request (PING)")
	case CmdPong:
		return core.Tr("ZMTP 3.1 心跳应答 (PONG)", "ZMTP 3.1 heartbeat response (PONG)")
	case CmdSubscribe:
		return core.Tr("ZMTP 3.1 订阅命令 (SUBSCRIBE)", "ZMTP 3.1 subscribe command (SUBSCRIBE)")
	case CmdCancel:
		return core.Tr("ZMTP 3.1 退订命令 (CANCEL)", "ZMTP 3.1 cancel command (CANCEL)")
	default:
		return core.Tr("自定义/扩展命令", "Custom / extension command")
	}
}

func truncatePreview(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "..."
}
