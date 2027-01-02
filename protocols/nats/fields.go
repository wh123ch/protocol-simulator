package nats

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"protosim/core"
)

var secretJSONFieldRe = regexp.MustCompile(`(?i)("(?:pass|auth_token|jwt|sig)"\s*:\s*")([^"]*)(")`)

var secretJSONKeys = map[string]bool{
	"pass":       true,
	"auth_token": true,
	"jwt":        true,
	"sig":        true,
}

// RedactConnectJSON replaces sensitive CONNECT credential fields with RedactedPlaceholder.
// Falls back to regex masking for malformed/truncated JSON so secrets never leak.
func RedactConnectJSON(raw string) (string, bool) {
	if raw == "" {
		return raw, false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err == nil && m != nil {
		redacted := false
		for k, v := range m {
			if secretJSONKeys[strings.ToLower(k)] {
				if s, ok := v.(string); ok && s != "" {
					m[k] = RedactedPlaceholder
					redacted = true
				}
			}
		}
		if redacted {
			if out, merr := json.Marshal(m); merr == nil {
				return string(out), true
			}
		}
		return raw, false
	}
	redacted := false
	masked := secretJSONFieldRe.ReplaceAllStringFunc(raw, func(match string) string {
		parts := secretJSONFieldRe.FindStringSubmatch(match)
		if len(parts) == 4 && parts[2] != "" {
			redacted = true
			return parts[1] + RedactedPlaceholder + parts[3]
		}
		return match
	})
	return masked, redacted
}

// maskRawSecrets redacts secret fields in raw wire bytes when logging CONNECT lines.
func maskRawSecrets(raw []byte) ([]byte, bool) {
	if len(raw) == 0 {
		return raw, false
	}
	s := string(raw)
	up := strings.ToUpper(strings.TrimLeft(s, " \t"))
	if strings.HasPrefix(up, "CONNECT") || strings.Contains(strings.ToLower(s), `"pass"`) || strings.Contains(strings.ToLower(s), `"auth_token"`) {
		redacted := false
		masked := secretJSONFieldRe.ReplaceAllStringFunc(s, func(match string) string {
			parts := secretJSONFieldRe.FindStringSubmatch(match)
			if len(parts) == 4 && parts[2] != "" {
				redacted = true
				return parts[1] + RedactedPlaceholder + parts[3]
			}
			return match
		})
		if redacted {
			return []byte(masked), true
		}
	}
	return raw, false
}

// DescribeCommand produces structured FrameLog metadata with guaranteed non-empty Fields
// and automatic credential redaction for CONNECT frames.
func DescribeCommand(cmd Command) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	op := cmd.Op
	if op == "" {
		op = "UNKNOWN"
	}
	fc = op
	isErr = op == OpERR

	rawBytes := cmd.Raw
	redacted := false
	connectJSON := cmd.RawJSON
	if op == OpCONNECT {
		connectJSON, redacted = RedactConnectJSON(cmd.RawJSON)
		if redacted {
			rawBytes = []byte("CONNECT " + connectJSON + "\r\n")
		} else if len(rawBytes) == 0 {
			rawBytes = []byte("CONNECT " + connectJSON + "\r\n")
		}
	} else if len(rawBytes) > 0 {
		rawBytes, redacted = maskRawSecrets(rawBytes)
	}
	rawHex = BytesToHex(rawBytes, 256)

	fields = append(fields, core.FieldDetail{
		Name:  "NATS.Op",
		Raw:   op,
		Value: opDesc(op),
	})

	switch op {
	case OpINFO:
		appendJSONFields(&fields, "NATS.INFO", cmd.RawJSON, false)
		summary = fmt.Sprintf("INFO %s", compactPreview(cmd.RawJSON, 96))

	case OpCONNECT:
		appendJSONFields(&fields, "NATS.CONNECT", connectJSON, redacted)
		summary = fmt.Sprintf("CONNECT %s", compactPreview(connectJSON, 96))

	case OpSUB:
		fields = append(fields,
			core.FieldDetail{Name: "NATS.Subject", Raw: cmd.Subject, Value: core.Tr("订阅主题（支持 * / > 通配符）", "Subscription subject (* / > wildcards)")},
		)
		if cmd.Queue != "" {
			fields = append(fields, core.FieldDetail{Name: "NATS.Queue", Raw: cmd.Queue, Value: core.Tr("队列组名（轮询投递）", "Queue group (round-robin delivery)")})
		}
		fields = append(fields, core.FieldDetail{Name: "NATS.SID", Raw: cmd.SID, Value: core.Tr("订阅标识 (SID)", "Subscription ID (SID)")})
		if cmd.Queue != "" {
			summary = fmt.Sprintf("SUB %s queue=%s sid=%s", cmd.Subject, cmd.Queue, cmd.SID)
		} else {
			summary = fmt.Sprintf("SUB %s sid=%s", cmd.Subject, cmd.SID)
		}

	case OpUNSUB:
		fields = append(fields, core.FieldDetail{Name: "NATS.SID", Raw: cmd.SID, Value: core.Tr("订阅标识 (SID)", "Subscription ID (SID)")})
		if cmd.MaxMsgs != nil {
			fields = append(fields, core.FieldDetail{
				Name:  "NATS.MaxMsgs",
				Raw:   strconv.Itoa(*cmd.MaxMsgs),
				Value: core.Tr("自动退订前最大接收消息数", "Max messages before auto-unsubscribe"),
			})
			summary = fmt.Sprintf("UNSUB sid=%s max_msgs=%d", cmd.SID, *cmd.MaxMsgs)
		} else {
			summary = fmt.Sprintf("UNSUB sid=%s", cmd.SID)
		}

	case OpPUB, OpHPUB:
		fields = append(fields, core.FieldDetail{Name: "NATS.Subject", Raw: cmd.Subject, Value: core.Tr("发布目标主题", "Publish target subject")})
		if cmd.ReplyTo != "" {
			fields = append(fields, core.FieldDetail{Name: "NATS.ReplyTo", Raw: cmd.ReplyTo, Value: core.Tr("回复主题 (Request-Reply)", "Reply-to subject (Request-Reply)")})
		}
		if op == OpHPUB {
			fields = append(fields,
				core.FieldDetail{Name: "NATS.HeaderBytes", Raw: strconv.Itoa(cmd.HeaderBytes), Value: core.Tr("头部块字节数", "Header section bytes")},
				core.FieldDetail{Name: "NATS.TotalBytes", Raw: strconv.Itoa(cmd.TotalBytes), Value: core.Tr("头部+载荷总字节数", "Total header + payload bytes")},
			)
			appendHeaderFields(&fields, cmd.StatusLine, cmd.Headers)
		}
		appendPayloadFields(&fields, cmd.Payload)
		extra := ""
		if cmd.ReplyTo != "" {
			extra = " reply=" + cmd.ReplyTo
		}
		if op == OpHPUB {
			summary = fmt.Sprintf("HPUB %s%s (hdr=%dB, body=%dB)", cmd.Subject, extra, cmd.HeaderBytes, len(cmd.Payload))
		} else {
			summary = fmt.Sprintf("PUB %s%s (%dB)", cmd.Subject, extra, len(cmd.Payload))
		}

	case OpMSG, OpHMSG:
		fields = append(fields,
			core.FieldDetail{Name: "NATS.Subject", Raw: cmd.Subject, Value: core.Tr("消息主题", "Message subject")},
			core.FieldDetail{Name: "NATS.SID", Raw: cmd.SID, Value: core.Tr("命中的订阅 ID", "Matched subscription ID")},
		)
		if cmd.ReplyTo != "" {
			fields = append(fields, core.FieldDetail{Name: "NATS.ReplyTo", Raw: cmd.ReplyTo, Value: core.Tr("回复主题 (Request-Reply)", "Reply-to subject (Request-Reply)")})
		}
		if op == OpHMSG {
			fields = append(fields,
				core.FieldDetail{Name: "NATS.HeaderBytes", Raw: strconv.Itoa(cmd.HeaderBytes), Value: core.Tr("头部块字节数", "Header section bytes")},
				core.FieldDetail{Name: "NATS.TotalBytes", Raw: strconv.Itoa(cmd.TotalBytes), Value: core.Tr("头部+载荷总字节数", "Total header + payload bytes")},
			)
			appendHeaderFields(&fields, cmd.StatusLine, cmd.Headers)
		}
		appendPayloadFields(&fields, cmd.Payload)
		extra := ""
		if cmd.ReplyTo != "" {
			extra = " reply=" + cmd.ReplyTo
		}
		if op == OpHMSG {
			summary = fmt.Sprintf("HMSG %s sid=%s%s (hdr=%dB, body=%dB)", cmd.Subject, cmd.SID, extra, cmd.HeaderBytes, len(cmd.Payload))
		} else {
			summary = fmt.Sprintf("MSG %s sid=%s%s (%dB)", cmd.Subject, cmd.SID, extra, len(cmd.Payload))
		}

	case OpPING:
		fields = append(fields, core.FieldDetail{Name: "NATS.KeepAlive", Raw: "PING", Value: core.Tr("请求对端回复 PONG", "Request PONG reply from peer")})
		summary = core.Tr("PING 保活探测", "PING keep-alive")

	case OpPONG:
		fields = append(fields, core.FieldDetail{Name: "NATS.KeepAlive", Raw: "PONG", Value: core.Tr("回应 PING 保活", "Acknowledge PING keep-alive")})
		summary = core.Tr("PONG 保活应答", "PONG keep-alive")

	case OpOK:
		fields = append(fields, core.FieldDetail{Name: "NATS.Ack", Raw: "+OK", Value: core.Tr("verbose 模式下确认协议命令成功", "Verbose mode positive acknowledgement")})
		summary = core.Tr("+OK 命令确认", "+OK command acknowledged")

	case OpERR:
		fields = append(fields, core.FieldDetail{Name: "NATS.Error", Raw: cmd.ErrMsg, Value: core.Tr("服务端返回协议/鉴权错误", "Server protocol or authorization error")})
		summary = fmt.Sprintf("-ERR '%s'", cmd.ErrMsg)

	default:
		summary = fmt.Sprintf("%s (%dB)", op, len(rawBytes))
	}

	fields = append(fields, core.FieldDetail{
		Name:  "NATS.CRLF",
		Raw:   `\r\n`,
		Value: core.Tr("行/帧结束定界符", "Line / frame terminator"),
	})
	return summary, fc, rawHex, fields, isErr
}

// DescribeRawError builds FrameLog metadata for malformed, truncated, or fault-injected wire bytes.
func DescribeRawError(fc, summary string, raw []byte, reason string) (string, string, string, []core.FieldDetail, bool) {
	if fc == "" {
		fc = "FRAME_ERR"
	}
	masked, _ := maskRawSecrets(raw)
	rawHex := BytesToHex(masked, 256)
	fields := []core.FieldDetail{
		{Name: "NATS.FrameError", Raw: fc, Value: reason},
	}
	if len(masked) > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "NATS.RawBytes",
			Raw:   strconv.Itoa(len(masked)),
			Value: core.Tr("捕获原始字节数（已执行凭据脱敏）", "Captured raw byte count (secrets redacted)"),
		})
	}
	return summary, fc, rawHex, fields, true
}

func appendJSONFields(fields *[]core.FieldDetail, prefix, rawJSON string, alreadyRedacted bool) {
	var m map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &m); err != nil || len(m) == 0 {
		*fields = append(*fields, core.FieldDetail{
			Name:  prefix,
			Raw:   compactPreview(rawJSON, 120),
			Value: core.Tr("JSON 参数内容", "JSON option payload"),
		})
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		val := fmt.Sprintf("%v", m[k])
		desc := jsonOptionDesc(k)
		if secretJSONKeys[strings.ToLower(k)] && (alreadyRedacted || val == RedactedPlaceholder) {
			desc = core.Tr("敏感凭据已脱敏（禁止明文记录）", "Sensitive credential redacted")
		}
		*fields = append(*fields, core.FieldDetail{
			Name:  prefix + "." + k,
			Raw:   val,
			Value: desc,
		})
	}
}

func appendHeaderFields(fields *[]core.FieldDetail, statusLine string, hdrs []Header) {
	if statusLine != "" {
		*fields = append(*fields, core.FieldDetail{
			Name:  "NATS.StatusLine",
			Raw:   statusLine,
			Value: core.Tr("NATS/1.0 状态行（如 503 No Responders）", "NATS/1.0 status line (e.g. 503 No Responders)"),
		})
	}
	for _, h := range hdrs {
		*fields = append(*fields, core.FieldDetail{
			Name:  "NATS.Header." + h.Key,
			Raw:   h.Value,
			Value: core.Tr("NATS 消息头部字段", "NATS message header"),
		})
	}
}

func appendPayloadFields(fields *[]core.FieldDetail, payload []byte) {
	*fields = append(*fields, core.FieldDetail{
		Name:  "NATS.PayloadBytes",
		Raw:   strconv.Itoa(len(payload)),
		Value: core.Tr("消息载荷字节数", "Message payload length in bytes"),
	})
	if len(payload) == 0 {
		return
	}
	text, isBin, phex := FormatPayloadForUI(payload)
	if isBin {
		if len(phex) > 120 {
			phex = phex[:120] + " ..."
		}
		*fields = append(*fields, core.FieldDetail{
			Name:  "NATS.PayloadHex",
			Raw:   phex,
			Value: core.Tr("二进制载荷预览 (HEX)", "Binary payload preview (HEX)"),
		})
		return
	}
	preview := compactPreview(text, 120)
	*fields = append(*fields, core.FieldDetail{
		Name:  "NATS.Payload",
		Raw:   preview,
		Value: core.Tr("消息载荷 (UTF-8)", "Message payload (UTF-8)"),
	})
}

func compactPreview(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "..."
}

func opDesc(op string) string {
	switch op {
	case OpINFO:
		return core.Tr("服务端能力与配置元数据 (JSON)", "Server metadata & capabilities (JSON)")
	case OpCONNECT:
		return core.Tr("客户端会话选项与鉴权信息 (JSON)", "Client session options & credentials (JSON)")
	case OpPUB:
		return core.Tr("发布消息到指定主题", "Publish message to subject")
	case OpHPUB:
		return core.Tr("发布带 NATS/1.0 头部的消息", "Publish message with NATS/1.0 headers")
	case OpSUB:
		return core.Tr("订阅主题（支持通配符与队列组）", "Subscribe to subject (wildcards / queue group)")
	case OpUNSUB:
		return core.Tr("退订或设置最大消息数自动退订", "Unsubscribe or auto-unsubscribe after max_msgs")
	case OpMSG:
		return core.Tr("服务端投递消息给订阅者", "Server delivers message to subscriber")
	case OpHMSG:
		return core.Tr("服务端投递带头部消息给订阅者", "Server delivers header message to subscriber")
	case OpPING:
		return core.Tr("保活探测帧", "Keep-alive ping")
	case OpPONG:
		return core.Tr("保活应答帧", "Keep-alive pong")
	case OpOK:
		return core.Tr("verbose 模式正向确认", "Verbose positive acknowledgement")
	case OpERR:
		return core.Tr("协议或鉴权错误帧", "Protocol or authorization error")
	default:
		return core.Tr("未知 NATS 操作", "Unknown NATS operation")
	}
}

func jsonOptionDesc(key string) string {
	switch strings.ToLower(key) {
	case "server_id":
		return core.Tr("服务端唯一 ID", "Unique server ID")
	case "server_name":
		return core.Tr("服务端名称", "Server name")
	case "version":
		return core.Tr("NATS 协议/组件版本", "NATS version")
	case "proto":
		return core.Tr("协议级别（1 支持 echo 与异步 INFO）", "Protocol level (1 = echo & async INFO)")
	case "protocol":
		return core.Tr("客户端协议级别（1 支持异步 INFO）", "Client protocol level (1 = async INFO)")
	case "go":
		return core.Tr("服务端 Go 运行时版本", "Server Go runtime version")
	case "host":
		return core.Tr("监听主机地址", "Listening host address")
	case "port":
		return core.Tr("监听端口", "Listening port")
	case "headers":
		return core.Tr("是否支持 HPUB/HMSG 消息头", "Headers (HPUB/HMSG) supported")
	case "max_payload":
		return core.Tr("单消息最大载荷字节数", "Maximum payload size in bytes")
	case "client_id":
		return core.Tr("服务端分配的客户端编号", "Server-assigned client ID")
	case "auth_required":
		return core.Tr("是否要求客户端鉴权", "Authentication required")
	case "tls_required":
		return core.Tr("是否要求 TLS", "TLS required")
	case "client_ip":
		return core.Tr("服务端看到的客户端 IP", "Observed client IP")
	case "jetstream":
		return core.Tr("是否启用 JetStream（本模拟器为 false）", "JetStream enabled (false in simulator)")
	case "verbose":
		return core.Tr("是否开启 +OK 确认", "Enable +OK acknowledgements")
	case "pedantic":
		return core.Tr("是否开启严格主题格式检查", "Enable strict subject checking")
	case "echo":
		return core.Tr("是否回显本连接发布的自订阅消息", "Echo messages back to originating conn")
	case "no_responders":
		return core.Tr("无订阅者时是否返回 503 头消息", "Return 503 No Responders header")
	case "name":
		return core.Tr("客户端名称", "Client name")
	case "lang":
		return core.Tr("客户端实现语言", "Client language")
	case "user":
		return core.Tr("认证用户名", "Authentication username")
	case "pass":
		return core.Tr("认证口令", "Authentication password")
	case "auth_token":
		return core.Tr("认证令牌", "Authentication token")
	default:
		return core.Tr("扩展 JSON 选项", "Extended JSON option")
	}
}
