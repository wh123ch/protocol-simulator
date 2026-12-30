package http2

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

func formatHexCompact(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > 64 {
		return strings.ToUpper(hex.EncodeToString(b[:64])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// DescribeHTTP2Preface decodes the 24-byte client connection preface (or malformed prefix).
func DescribeHTTP2Preface(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	isValid := bytes.Equal(raw, []byte(ClientPreface))
	asciiPreview := strings.ReplaceAll(strings.ReplaceAll(string(raw), "\r", "\\r"), "\n", "\\n")
	fields = []core.FieldDetail{
		{Name: "HTTP2.Preface", Raw: formatHexCompact(raw), Value: asciiPreview},
		{Name: "HTTP2.PrefaceLen", Raw: fmt.Sprintf("%d", len(raw)), Value: fmt.Sprintf(core.Tr("%d / 24 字节", "%d / 24 bytes"), len(raw))},
	}
	if isValid {
		fields = append(fields, core.FieldDetail{Name: "HTTP2.Mode", Raw: "PRIOR_KNOWLEDGE", Value: core.Tr("RFC 9113 §3.4 客户端连接前言校验通过", "RFC 9113 §3.4 client connection preface verified")})
		return "PREFACE (PRI * HTTP/2.0)", "PREFACE", fields, false
	}
	fields = append(fields, core.FieldDetail{Name: "HTTP2.Error", Raw: "PROTOCOL_ERROR", Value: core.Tr("连接前言不匹配标准 24B 魔法串", "Connection preface does not match standard 24B magic string")})
	return fmt.Sprintf(core.Tr("PREFACE 非法 (%dB)", "Invalid PREFACE (%dB)"), len(raw)), "PREFACE", fields, true
}

// DescribeHTTP2Frame decodes any raw HTTP/2 frame (including connection preface,
// all 10 frame types, unknown extensions, and malformed/truncated frames) into
// non-empty FieldDetail entries with non-empty Names.
func DescribeHTTP2Frame(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) == len(ClientPreface) && bytes.Equal(raw, []byte(ClientPreface)) {
		return DescribeHTTP2Preface(raw)
	}
	if len(raw) >= 4 && bytes.HasPrefix(raw, []byte("PRI ")) && len(raw) <= len(ClientPreface) {
		return DescribeHTTP2Preface(raw)
	}
	if len(raw) < FrameHeaderLen {
		return fmt.Sprintf(core.Tr("HTTP/2 异常短帧 (%dB)", "HTTP/2 short frame (%dB)"), len(raw)), "ERR", []core.FieldDetail{
			{Name: "HTTP2.Raw", Raw: formatHexCompact(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "HTTP2.Error", Raw: "FRAME_SIZE_ERROR", Value: core.Tr("帧长度不足 9 字节固定帧头", "Frame shorter than 9-byte fixed header")},
		}, true
	}

	hdr, err := ParseFrameHeader(raw[:FrameHeaderLen])
	if err != nil {
		return core.Tr("HTTP/2 帧头解析失败", "HTTP/2 frame header parse failed"), "ERR", []core.FieldDetail{
			{Name: "HTTP2.Raw", Raw: formatHexCompact(raw), Value: err.Error()},
			{Name: "HTTP2.Error", Raw: "PROTOCOL_ERROR", Value: err.Error()},
		}, true
	}

	fc = FrameTypeName(hdr.Type)
	flagText := FormatFlags(hdr.Type, hdr.Flags)
	fields = []core.FieldDetail{
		{Name: "Frame.Length", Raw: fmt.Sprintf("0x%06X", hdr.Length), Value: fmt.Sprintf(core.Tr("%d 字节载荷", "%d bytes payload"), hdr.Length)},
		{Name: "Frame.Type", Raw: fmt.Sprintf("0x%02X", hdr.Type), Value: fc},
		{Name: "Frame.Flags", Raw: fmt.Sprintf("0x%02X", hdr.Flags), Value: flagText},
		{Name: "Frame.Reserved", Raw: boolBit(hdr.Reserved), Value: reservedNote(hdr.Reserved)},
		{Name: "Frame.StreamID", Raw: fmt.Sprintf("0x%08X", hdr.StreamID), Value: streamIDLabel(hdr.StreamID)},
	}

	payload := raw[FrameHeaderLen:]
	if len(payload) < int(hdr.Length) {
		fields = append(fields, core.FieldDetail{
			Name:  "Frame.PayloadStatus",
			Raw:   fmt.Sprintf("%d/%d", len(payload), hdr.Length),
			Value: fmt.Sprintf(core.Tr("载荷被截断 (缺 %d 字节)", "Payload truncated (missing %d bytes)"), int(hdr.Length)-len(payload)),
		})
		return fmt.Sprintf(core.Tr("%s sid=%d 截断帧 (%d/%dB)", "%s sid=%d truncated (%d/%dB)"), fc, hdr.StreamID, len(payload), hdr.Length), fc, fields, true
	}
	if len(payload) > int(hdr.Length) {
		payload = payload[:hdr.Length]
	}

	switch hdr.Type {
	case FrameData:
		if hdr.StreamID == 0 {
			fields = append(fields, core.FieldDetail{Name: "Frame.Error", Raw: "PROTOCOL_ERROR", Value: core.Tr("DATA 帧流 ID 不能为 0", "DATA frame stream ID cannot be 0")})
			isErr = true
		}
		data, padLen, derr := DecodeDataPayload(hdr.Flags, payload)
		if derr != nil {
			fields = append(fields, core.FieldDetail{Name: "DATA.Error", Raw: "PROTOCOL_ERROR", Value: derr.Error()})
			return fmt.Sprintf(core.Tr("DATA sid=%d 异常: %s", "DATA sid=%d error: %s"), hdr.StreamID, derr.Error()), fc, fields, true
		}
		if hdr.Flags&FlagPadded != 0 {
			fields = append(fields, core.FieldDetail{Name: "DATA.PadLength", Raw: fmt.Sprintf("%d", padLen), Value: fmt.Sprintf(core.Tr("填充 %d 字节", "Padding %d bytes"), padLen)})
		}
		fields = append(fields, core.FieldDetail{Name: "DATA.Len", Raw: fmt.Sprintf("%d", len(data)), Value: fmt.Sprintf(core.Tr("%d 字节应用数据", "%d bytes app data"), len(data))})
		if len(data) > 0 {
			fields = append(fields, core.FieldDetail{Name: "DATA.Preview", Raw: formatHexCompact(data), Value: safeTextPreview(data, 80)})
		}
		summary = fmt.Sprintf("DATA sid=%d len=%d flags=%s", hdr.StreamID, len(data), flagText)

	case FrameHeaders:
		if hdr.StreamID == 0 {
			fields = append(fields, core.FieldDetail{Name: "Frame.Error", Raw: "PROTOCOL_ERROR", Value: core.Tr("HEADERS 帧流 ID 不能为 0", "HEADERS frame stream ID cannot be 0")})
			isErr = true
		}
		frag, padLen, prio, herr := DecodeHeadersPayload(hdr.Flags, payload)
		if herr != nil {
			fields = append(fields, core.FieldDetail{Name: "HEADERS.Error", Raw: "PROTOCOL_ERROR", Value: herr.Error()})
			return fmt.Sprintf(core.Tr("HEADERS sid=%d 异常: %s", "HEADERS sid=%d error: %s"), hdr.StreamID, herr.Error()), fc, fields, true
		}
		if hdr.Flags&FlagPadded != 0 {
			fields = append(fields, core.FieldDetail{Name: "HEADERS.PadLength", Raw: fmt.Sprintf("%d", padLen), Value: fmt.Sprintf(core.Tr("填充 %d 字节", "Padding %d bytes"), padLen)})
		}
		if prio != nil {
			fields = append(fields,
				core.FieldDetail{Name: "HEADERS.Exclusive", Raw: boolBit(prio.Exclusive), Value: fmt.Sprintf(core.Tr("%v (RFC 9113 已弃用)", "%v (deprecated in RFC 9113)"), prio.Exclusive)},
				core.FieldDetail{Name: "HEADERS.StreamDep", Raw: fmt.Sprintf("%d", prio.StreamDep), Value: fmt.Sprintf(core.Tr("依赖流 #%d", "Depends on stream #%d"), prio.StreamDep)},
				core.FieldDetail{Name: "HEADERS.Weight", Raw: fmt.Sprintf("%d", prio.Weight), Value: fmt.Sprintf(core.Tr("权重 %d (实际 %d)", "Weight %d (actual %d)"), prio.Weight, int(prio.Weight)+1)},
			)
		}
		fields = append(fields, core.FieldDetail{
			Name:  "HEADERS.BlockFragment",
			Raw:   formatHexCompact(frag),
			Value: fmt.Sprintf(core.Tr("HPACK 字段块 %d 字节", "HPACK header block %d bytes"), len(frag)),
		})
		summary = fmt.Sprintf("HEADERS sid=%d block=%dB flags=%s", hdr.StreamID, len(frag), flagText)

	case FramePriority:
		if hdr.StreamID == 0 {
			fields = append(fields, core.FieldDetail{Name: "Frame.Error", Raw: "PROTOCOL_ERROR", Value: core.Tr("PRIORITY 帧流 ID 不能为 0", "PRIORITY frame stream ID cannot be 0")})
			isErr = true
		}
		p, perr := ParsePriorityPayload(payload)
		if perr != nil {
			fields = append(fields, core.FieldDetail{Name: "PRIORITY.Error", Raw: "FRAME_SIZE_ERROR", Value: perr.Error()})
			return fmt.Sprintf(core.Tr("PRIORITY sid=%d 异常: %s", "PRIORITY sid=%d error: %s"), hdr.StreamID, perr.Error()), fc, fields, true
		}
		fields = append(fields,
			core.FieldDetail{Name: "PRIORITY.Exclusive", Raw: boolBit(p.Exclusive), Value: fmt.Sprintf("%v", p.Exclusive)},
			core.FieldDetail{Name: "PRIORITY.StreamDep", Raw: fmt.Sprintf("%d", p.StreamDep), Value: fmt.Sprintf(core.Tr("依赖流 #%d", "Depends on stream #%d"), p.StreamDep)},
			core.FieldDetail{Name: "PRIORITY.Weight", Raw: fmt.Sprintf("%d", p.Weight), Value: fmt.Sprintf(core.Tr("权重 %d (实际 %d)", "Weight %d (actual %d)"), p.Weight, int(p.Weight)+1)},
		)
		summary = fmt.Sprintf("PRIORITY sid=%d dep=%d weight=%d", hdr.StreamID, p.StreamDep, int(p.Weight)+1)

	case FrameRSTStream:
		if hdr.StreamID == 0 {
			fields = append(fields, core.FieldDetail{Name: "Frame.Error", Raw: "PROTOCOL_ERROR", Value: core.Tr("RST_STREAM 帧流 ID 不能为 0", "RST_STREAM frame stream ID cannot be 0")})
			isErr = true
		}
		code, rerr := ParseRSTStreamPayload(payload)
		if rerr != nil {
			fields = append(fields, core.FieldDetail{Name: "RST_STREAM.Error", Raw: "FRAME_SIZE_ERROR", Value: rerr.Error()})
			return fmt.Sprintf(core.Tr("RST_STREAM sid=%d 异常: %s", "RST_STREAM sid=%d error: %s"), hdr.StreamID, rerr.Error()), fc, fields, true
		}
		fields = append(fields, core.FieldDetail{
			Name:  "RST_STREAM.ErrorCode",
			Raw:   fmt.Sprintf("0x%08X", code),
			Value: ErrorCodeText(code),
		})
		isErr = true
		summary = fmt.Sprintf("RST_STREAM sid=%d err=%s", hdr.StreamID, ErrorCodeName(code))

	case FrameSettings:
		if hdr.StreamID != 0 {
			fields = append(fields, core.FieldDetail{Name: "Frame.Error", Raw: "PROTOCOL_ERROR", Value: core.Tr("SETTINGS 帧流 ID 必须为 0", "SETTINGS frame stream ID must be 0")})
			isErr = true
		}
		settings, serr := ParseSettingsPayload(hdr.Flags, payload)
		if serr != nil {
			fields = append(fields, core.FieldDetail{Name: "SETTINGS.Error", Raw: "FRAME_SIZE_ERROR", Value: serr.Error()})
			return fmt.Sprintf(core.Tr("SETTINGS 异常: %s", "SETTINGS error: %s"), serr.Error()), fc, fields, true
		}
		if hdr.Flags&FlagAck != 0 {
			fields = append(fields, core.FieldDetail{Name: "SETTINGS.ACK", Raw: "0x01", Value: core.Tr("确认对端 SETTINGS 参数已生效", "Acknowledge peer SETTINGS applied")})
			summary = "SETTINGS ACK"
		} else {
			if len(settings) == 0 {
				fields = append(fields, core.FieldDetail{Name: "SETTINGS.Count", Raw: "0", Value: core.Tr("空 SETTINGS 参数帧", "Empty SETTINGS frame")})
				summary = "SETTINGS (empty)"
			} else {
				var parts []string
				for _, s := range settings {
					fields = append(fields, core.FieldDetail{
						Name:  "Setting." + SettingName(s.ID),
						Raw:   fmt.Sprintf("0x%04X=%d", s.ID, s.Value),
						Value: fmt.Sprintf("%s = %d", SettingName(s.ID), s.Value),
					})
					parts = append(parts, fmt.Sprintf("%s=%d", shortSettingName(s.ID), s.Value))
				}
				summary = "SETTINGS [" + strings.Join(parts, ", ") + "]"
			}
		}

	case FramePushPromise:
		if hdr.StreamID == 0 {
			fields = append(fields, core.FieldDetail{Name: "Frame.Error", Raw: "PROTOCOL_ERROR", Value: core.Tr("PUSH_PROMISE 帧流 ID 不能为 0", "PUSH_PROMISE frame stream ID cannot be 0")})
			isErr = true
		}
		promID, frag, padLen, perr := DecodePushPromisePayload(hdr.Flags, payload)
		if perr != nil {
			fields = append(fields, core.FieldDetail{Name: "PUSH_PROMISE.Error", Raw: "PROTOCOL_ERROR", Value: perr.Error()})
			return fmt.Sprintf(core.Tr("PUSH_PROMISE sid=%d 异常: %s", "PUSH_PROMISE sid=%d error: %s"), hdr.StreamID, perr.Error()), fc, fields, true
		}
		if hdr.Flags&FlagPadded != 0 {
			fields = append(fields, core.FieldDetail{Name: "PUSH_PROMISE.PadLength", Raw: fmt.Sprintf("%d", padLen), Value: fmt.Sprintf(core.Tr("填充 %d 字节", "Padding %d bytes"), padLen)})
		}
		fields = append(fields,
			core.FieldDetail{Name: "PUSH_PROMISE.PromisedStreamID", Raw: fmt.Sprintf("0x%08X", promID), Value: fmt.Sprintf(core.Tr("承诺流 #%d", "Promised stream #%d"), promID)},
			core.FieldDetail{Name: "PUSH_PROMISE.BlockFragment", Raw: formatHexCompact(frag), Value: fmt.Sprintf(core.Tr("HPACK 字段块 %d 字节", "HPACK header block %d bytes"), len(frag))},
		)
		summary = fmt.Sprintf("PUSH_PROMISE sid=%d promised=%d block=%dB", hdr.StreamID, promID, len(frag))

	case FramePing:
		if hdr.StreamID != 0 {
			fields = append(fields, core.FieldDetail{Name: "Frame.Error", Raw: "PROTOCOL_ERROR", Value: core.Tr("PING 帧流 ID 必须为 0", "PING frame stream ID must be 0")})
			isErr = true
		}
		if len(payload) != 8 {
			fields = append(fields, core.FieldDetail{Name: "PING.Error", Raw: "FRAME_SIZE_ERROR", Value: fmt.Sprintf(core.Tr("PING 载荷必须为 8B (实际 %dB)", "PING payload must be 8B (got %dB)"), len(payload))})
			return fmt.Sprintf(core.Tr("PING 异常长度 %dB", "PING invalid length %dB"), len(payload)), fc, fields, true
		}
		opaque := strings.ToUpper(hex.EncodeToString(payload))
		role := core.Tr("PING 请求", "PING request")
		if hdr.Flags&FlagAck != 0 {
			role = core.Tr("PING ACK 响应", "PING ACK response")
		}
		fields = append(fields, core.FieldDetail{Name: "PING.OpaqueData", Raw: opaque, Value: role})
		summary = fmt.Sprintf("PING %s data=%s", flagText, opaque)

	case FrameGoAway:
		if hdr.StreamID != 0 {
			fields = append(fields, core.FieldDetail{Name: "Frame.Error", Raw: "PROTOCOL_ERROR", Value: core.Tr("GOAWAY 帧流 ID 必须为 0", "GOAWAY frame stream ID must be 0")})
			isErr = true
		}
		lastID, code, debug, gerr := ParseGoAwayPayload(payload)
		if gerr != nil {
			fields = append(fields, core.FieldDetail{Name: "GOAWAY.Error", Raw: "FRAME_SIZE_ERROR", Value: gerr.Error()})
			return fmt.Sprintf(core.Tr("GOAWAY 异常: %s", "GOAWAY error: %s"), gerr.Error()), fc, fields, true
		}
		fields = append(fields,
			core.FieldDetail{Name: "GOAWAY.LastStreamID", Raw: fmt.Sprintf("0x%08X", lastID), Value: fmt.Sprintf(core.Tr("最后处理流 #%d", "Last processed stream #%d"), lastID)},
			core.FieldDetail{Name: "GOAWAY.ErrorCode", Raw: fmt.Sprintf("0x%08X", code), Value: ErrorCodeText(code)},
		)
		if len(debug) > 0 {
			fields = append(fields, core.FieldDetail{Name: "GOAWAY.DebugData", Raw: formatHexCompact(debug), Value: safeTextPreview(debug, 120)})
		}
		isErr = code != ErrCodeNoError
		summary = fmt.Sprintf("GOAWAY last=%d err=%s", lastID, ErrorCodeName(code))

	case FrameWindowUpdate:
		inc, werr := ParseWindowUpdatePayload(payload)
		if werr != nil {
			fields = append(fields, core.FieldDetail{Name: "WINDOW_UPDATE.Error", Raw: "FRAME_SIZE_ERROR", Value: werr.Error()})
			return fmt.Sprintf(core.Tr("WINDOW_UPDATE sid=%d 异常: %s", "WINDOW_UPDATE sid=%d error: %s"), hdr.StreamID, werr.Error()), fc, fields, true
		}
		scope := fmt.Sprintf(core.Tr("流 #%d 发送窗口增量", "stream #%d send window increment"), hdr.StreamID)
		if hdr.StreamID == 0 {
			scope = core.Tr("连接级发送窗口增量", "connection send window increment")
		}
		fields = append(fields, core.FieldDetail{Name: "WINDOW_UPDATE.Increment", Raw: fmt.Sprintf("0x%08X", inc), Value: fmt.Sprintf(core.Tr("+%d 字节 (%s)", "+%d bytes (%s)"), inc, scope)})
		if inc == 0 {
			fields = append(fields, core.FieldDetail{Name: "WINDOW_UPDATE.Error", Raw: "PROTOCOL_ERROR", Value: core.Tr("窗口增量不能为 0", "Window increment cannot be 0")})
			isErr = true
		}
		summary = fmt.Sprintf("WINDOW_UPDATE sid=%d +%d", hdr.StreamID, inc)

	case FrameContinuation:
		if hdr.StreamID == 0 {
			fields = append(fields, core.FieldDetail{Name: "Frame.Error", Raw: "PROTOCOL_ERROR", Value: core.Tr("CONTINUATION 帧流 ID 不能为 0", "CONTINUATION frame stream ID cannot be 0")})
			isErr = true
		}
		fields = append(fields, core.FieldDetail{
			Name:  "CONTINUATION.BlockFragment",
			Raw:   formatHexCompact(payload),
			Value: fmt.Sprintf(core.Tr("续传 HPACK 字段块 %d 字节", "Continuation HPACK block %d bytes"), len(payload)),
		})
		summary = fmt.Sprintf("CONTINUATION sid=%d block=%dB flags=%s", hdr.StreamID, len(payload), flagText)

	default:
		fields = append(fields, core.FieldDetail{
			Name:  "Extension.Payload",
			Raw:   formatHexCompact(payload),
			Value: fmt.Sprintf(core.Tr("未知扩展帧类型 0x%02X (%dB, RFC 9113 §5.5 忽略)", "Unknown extension frame type 0x%02X (%dB, ignored per RFC 9113 §5.5)"), hdr.Type, len(payload)),
		})
		summary = fmt.Sprintf("%s sid=%d len=%dB", fc, hdr.StreamID, len(payload))
	}

	return summary, fc, fields, isErr
}

// DescribeHTTP2FrameWithHeaders enriches a HEADERS/CONTINUATION frame description with decoded HPACK fields.
func DescribeHTTP2FrameWithHeaders(raw []byte, headers []HeaderField) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	summary, fc, fields, isErr = DescribeHTTP2Frame(raw)
	if len(headers) == 0 {
		return summary, fc, fields, isErr
	}
	var method, path, status string
	for _, h := range headers {
		v := h.Value
		if strings.EqualFold(h.Name, "authorization") && len(v) > 8 {
			v = v[:8] + core.Tr("***(脱敏)", "***(redacted)")
		}
		fields = append(fields, core.FieldDetail{
			Name:  "HPACK." + h.Name,
			Raw:   h.Name,
			Value: v,
		})
		switch h.Name {
		case ":method":
			method = h.Value
		case ":path":
			path = h.Value
		case ":status":
			status = h.Value
		}
	}
	if status != "" {
		summary = fmt.Sprintf("%s :status=%s", summary, status)
	} else if method != "" || path != "" {
		summary = fmt.Sprintf("%s %s %s", summary, method, path)
	}
	return summary, fc, fields, isErr
}

func boolBit(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func reservedNote(r bool) string {
	if r {
		return core.Tr("置位 (规范要求发送置 0、接收忽略)", "Set (must be 0 when sent, ignored on receipt)")
	}
	return core.Tr("0 (符合规范)", "0 (compliant)")
}

func streamIDLabel(sid uint32) string {
	if sid == 0 {
		return core.Tr("0 (连接控制流)", "0 (connection control stream)")
	}
	if sid%2 == 1 {
		return fmt.Sprintf(core.Tr("%d (客户端发起流)", "%d (client-initiated stream)"), sid)
	}
	return fmt.Sprintf(core.Tr("%d (服务端发起流)", "%d (server-initiated stream)"), sid)
}

func shortSettingName(id uint16) string {
	switch id {
	case SettingHeaderTableSize:
		return "TABLE_SIZE"
	case SettingEnablePush:
		return "ENABLE_PUSH"
	case SettingMaxConcurrentStreams:
		return "MAX_STREAMS"
	case SettingInitialWindowSize:
		return "INIT_WIN"
	case SettingMaxFrameSize:
		return "MAX_FRAME"
	case SettingMaxHeaderListSize:
		return "MAX_HDR_LIST"
	default:
		return fmt.Sprintf("0x%X", id)
	}
}

func safeTextPreview(b []byte, limit int) string {
	if len(b) > limit {
		b = b[:limit]
	}
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

// ParseRawUint32BE is a tiny helper kept for raw test diagnostics.
func ParseRawUint32BE(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b[:4])
}
