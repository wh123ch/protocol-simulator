package stomp

import (
	"bytes"
	"fmt"
	"strconv"

	"protosim/core"
)

// MaskFrameForLog redacts passcode headers in CONNECT/STOMP frames for both Fields and RawHex.
func MaskFrameForLog(f Frame, raw []byte) (maskedFrame Frame, maskedRaw []byte, redacted bool) {
	maskedFrame = f
	if len(f.Headers) > 0 {
		maskedFrame.Headers = make([]Header, len(f.Headers))
		copy(maskedFrame.Headers, f.Headers)
	}
	if f.Command == CmdCONNECT || f.Command == CmdSTOMP {
		for i := range maskedFrame.Headers {
			if maskedFrame.Headers[i].Key == "passcode" && maskedFrame.Headers[i].Value != "" {
				maskedFrame.Headers[i].Value = RedactedPlaceholder
				redacted = true
			}
		}
	}
	if len(raw) > 0 {
		if f.Command == CmdCONNECT || f.Command == CmdSTOMP || bytes.HasPrefix(raw, []byte("CONNECT")) || bytes.HasPrefix(raw, []byte("STOMP")) {
			maskedRaw, r := maskPasscodeLines(raw)
			if r {
				redacted = true
			}
			return maskedFrame, maskedRaw, redacted
		}
		return maskedFrame, raw, redacted
	}
	return maskedFrame, raw, redacted
}

// maskPasscodeLines replaces the value of any "passcode:<val>" line inside the header block.
func maskPasscodeLines(raw []byte) ([]byte, bool) {
	var out bytes.Buffer
	out.Grow(len(raw))
	inHeaders := true
	redacted := false
	lineStart := 0
	lineIdx := 0

	for i := 0; i < len(raw); i++ {
		if !inHeaders {
			out.Write(raw[i:])
			return out.Bytes(), redacted
		}
		if raw[i] == '\n' {
			line := raw[lineStart:i]
			hasCR := len(line) > 0 && line[len(line)-1] == '\r'
			content := line
			if hasCR {
				content = line[:len(line)-1]
			}
			if lineIdx > 0 && len(content) == 0 {
				inHeaders = false
				out.Write(raw[lineStart : i+1])
			} else if lineIdx > 0 && bytes.HasPrefix(content, []byte("passcode:")) {
				val := content[len("passcode:"):]
				if len(val) > 0 {
					out.WriteString("passcode:")
					out.WriteString(RedactedPlaceholder)
					redacted = true
				} else {
					out.Write(content)
				}
				if hasCR {
					out.WriteByte('\r')
				}
				out.WriteByte('\n')
			} else {
				out.Write(raw[lineStart : i+1])
			}
			lineStart = i + 1
			lineIdx++
		}
	}
	// Trailing partial header line (e.g. truncated CONNECT frame with passcode).
	if lineStart < len(raw) {
		rem := raw[lineStart:]
		if inHeaders && lineIdx > 0 && bytes.HasPrefix(rem, []byte("passcode:")) {
			val := rem[len("passcode:"):]
			if len(val) > 0 {
				out.WriteString("passcode:")
				out.WriteString(RedactedPlaceholder)
				redacted = true
			} else {
				out.Write(rem)
			}
		} else {
			out.Write(rem)
		}
	}
	return out.Bytes(), redacted
}

// DescribeFrame converts a decoded STOMP frame (or heartbeat) into structured FrameLog metadata
// with guaranteed non-empty Fields and passcode redaction.
func DescribeFrame(f Frame, raw []byte, version string) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	if f.IsHeartbeat {
		eolRaw := f.EOL
		if eolRaw == "" {
			eolRaw = "\n"
		}
		if len(raw) == 0 {
			raw = []byte(eolRaw)
		}
		eolName := "LF (\\n)"
		if eolRaw == "\r\n" {
			eolName = "CRLF (\\r\\n)"
		}
		return core.Tr("HEARTBEAT 心跳保活 (EOL)", "HEARTBEAT keep-alive (EOL)"),
			"HEARTBEAT",
			BytesToHex(raw, 64),
			[]core.FieldDetail{
				{Name: "STOMP.Heartbeat", Raw: eolName, Value: core.Tr("裸 EOL 心跳/尾随换行（刷新会话活跃时间）", "Bare EOL heartbeat / trailing newline (refreshes liveness)")},
			},
			false
	}

	mf, mraw, redacted := MaskFrameForLog(f, raw)
	if len(mraw) == 0 {
		if enc, err := mf.Encode(version, false); err == nil {
			mraw = enc
		}
	}
	rawHex = BytesToHex(mraw, 256)
	fc = mf.Command
	if fc == "" {
		fc = "UNKNOWN"
	}
	isErr = mf.Command == CmdERROR

	fields = append(fields, core.FieldDetail{
		Name:  "STOMP.Command",
		Raw:   mf.Command,
		Value: commandDesc(mf.Command),
	})

	for _, h := range mf.Headers {
		valDesc := headerDesc(h.Key, h.Value)
		if h.Key == "passcode" && redacted {
			valDesc = core.Tr("认证口令已脱敏（禁止明文记录）", "Authentication passcode redacted")
		}
		fields = append(fields, core.FieldDetail{
			Name:  "STOMP.Header." + h.Key,
			Raw:   h.Value,
			Value: valDesc,
		})
	}

	if len(mf.Body) > 0 {
		text, isBin, bhex := FormatBodyForUI(mf.Body)
		fields = append(fields, core.FieldDetail{
			Name:  "STOMP.BodyLength",
			Raw:   strconv.Itoa(len(mf.Body)),
			Value: core.Tr("消息体字节数", "Frame body length in bytes"),
		})
		if isBin {
			if len(bhex) > 120 {
				bhex = bhex[:120] + " ..."
			}
			fields = append(fields, core.FieldDetail{
				Name:  "STOMP.BodyHex",
				Raw:   bhex,
				Value: core.Tr("二进制/含 NUL 消息体预览", "Binary / NUL-containing body preview"),
			})
		} else {
			preview := text
			if r := []rune(preview); len(r) > 120 {
				preview = string(r[:120]) + "..."
			}
			fields = append(fields, core.FieldDetail{
				Name:  "STOMP.Body",
				Raw:   preview,
				Value: core.Tr("消息体内容 (UTF-8)", "Frame body (UTF-8)"),
			})
		}
	}

	fields = append(fields, core.FieldDetail{
		Name:  "STOMP.Terminator",
		Raw:   "0x00",
		Value: core.Tr("帧结束 NULL 八位组 (^@)", "Terminating NULL octet (^@)"),
	})

	summary = buildFrameSummary(mf, redacted)
	return summary, fc, rawHex, fields, isErr
}

// DescribeRawError builds FrameLog metadata for malformed, truncated, or fault-injected frames.
func DescribeRawError(fc, summary string, raw []byte, reason string) (string, string, string, []core.FieldDetail, bool) {
	if fc == "" {
		fc = "FRAME_ERR"
	}
	masked, _ := maskPasscodeLines(raw)
	rawHex := BytesToHex(masked, 256)
	fields := []core.FieldDetail{
		{Name: "STOMP.FrameError", Raw: fc, Value: reason},
	}
	if len(masked) > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "STOMP.RawBytes",
			Raw:   strconv.Itoa(len(masked)),
			Value: core.Tr("捕获原始字节数（已执行 passcode 脱敏）", "Captured raw byte count (passcode redacted)"),
		})
	}
	return summary, fc, rawHex, fields, true
}

func buildFrameSummary(f Frame, redacted bool) string {
	switch f.Command {
	case CmdCONNECT, CmdSTOMP:
		ver := f.GetOrEmpty("accept-version")
		if ver == "" {
			ver = "1.0(implicit)"
		}
		login := f.GetOrEmpty("login")
		hb := f.GetOrEmpty("heart-beat")
		extra := ""
		if login != "" {
			extra += " login=" + login
		}
		if redacted {
			extra += " passcode=" + RedactedPlaceholder
		}
		if hb != "" {
			extra += " hb=" + hb
		}
		return fmt.Sprintf("%s v=[%s] host=%s%s", f.Command, ver, f.GetOrEmpty("host"), extra)

	case CmdCONNECTED:
		return fmt.Sprintf("CONNECTED version=%s session=%s hb=%s", f.GetOrEmpty("version"), f.GetOrEmpty("session"), f.GetOrEmpty("heart-beat"))

	case CmdSEND:
		tx := ""
		if t := f.GetOrEmpty("transaction"); t != "" {
			tx = " tx=" + t
		}
		return fmt.Sprintf("SEND dest=%s (%dB)%s", f.GetOrEmpty("destination"), len(f.Body), tx)

	case CmdSUBSCRIBE:
		ack := f.GetOrEmpty("ack")
		if ack == "" {
			ack = AckAuto
		}
		return fmt.Sprintf("SUBSCRIBE id=%s dest=%s ack=%s", f.GetOrEmpty("id"), f.GetOrEmpty("destination"), ack)

	case CmdUNSUBSCRIBE:
		return fmt.Sprintf("UNSUBSCRIBE id=%s", f.GetOrEmpty("id"))

	case CmdACK, CmdNACK:
		id := f.GetOrEmpty("id")
		if id == "" {
			id = f.GetOrEmpty("message-id")
		}
		tx := ""
		if t := f.GetOrEmpty("transaction"); t != "" {
			tx = " tx=" + t
		}
		return fmt.Sprintf("%s id=%s%s", f.Command, id, tx)

	case CmdBEGIN, CmdCOMMIT, CmdABORT:
		return fmt.Sprintf("%s tx=%s", f.Command, f.GetOrEmpty("transaction"))

	case CmdDISCONNECT:
		if r := f.GetOrEmpty("receipt"); r != "" {
			return fmt.Sprintf("DISCONNECT receipt=%s", r)
		}
		return "DISCONNECT"

	case CmdMESSAGE:
		ack := ""
		if a := f.GetOrEmpty("ack"); a != "" {
			ack = " ack=" + a
		}
		return fmt.Sprintf("MESSAGE sub=%s dest=%s msgId=%s (%dB)%s", f.GetOrEmpty("subscription"), f.GetOrEmpty("destination"), f.GetOrEmpty("message-id"), len(f.Body), ack)

	case CmdRECEIPT:
		return fmt.Sprintf("RECEIPT receipt-id=%s", f.GetOrEmpty("receipt-id"))

	case CmdERROR:
		return fmt.Sprintf("ERROR %s", f.GetOrEmpty("message"))

	default:
		return fmt.Sprintf("%s (%dB)", f.Command, len(f.Body))
	}
}

func commandDesc(cmd string) string {
	switch cmd {
	case CmdCONNECT:
		return core.Tr("建立 STOMP 会话 (1.0/1.1/1.2)", "Initiate STOMP session (1.0/1.1/1.2)")
	case CmdSTOMP:
		return core.Tr("建立 STOMP 会话（1.1/1.2，区分 HTTP）", "Initiate STOMP session (1.1/1.2, distinct from HTTP)")
	case CmdCONNECTED:
		return core.Tr("服务端接受会话连接", "Server accepted STOMP connection")
	case CmdSEND:
		return core.Tr("向目标队列/主题发送消息", "Send message to destination")
	case CmdSUBSCRIBE:
		return core.Tr("订阅队列/主题", "Subscribe to destination")
	case CmdUNSUBSCRIBE:
		return core.Tr("取消订阅", "Cancel subscription")
	case CmdACK:
		return core.Tr("确认消息已消费", "Acknowledge message consumption")
	case CmdNACK:
		return core.Tr("拒绝消息消费（重入队/死信）", "Negatively acknowledge message (requeue/DLQ)")
	case CmdBEGIN:
		return core.Tr("开始事务", "Begin transaction")
	case CmdCOMMIT:
		return core.Tr("提交事务", "Commit transaction")
	case CmdABORT:
		return core.Tr("回滚事务", "Abort transaction")
	case CmdDISCONNECT:
		return core.Tr("优雅断开会话", "Gracefully disconnect session")
	case CmdMESSAGE:
		return core.Tr("服务端投递消息", "Server delivers subscribed message")
	case CmdRECEIPT:
		return core.Tr("服务端确认已处理客户端帧", "Server confirms processing of client frame")
	case CmdERROR:
		return core.Tr("服务端错误帧（随后关闭连接）", "Server error frame (connection closes afterward)")
	default:
		return core.Tr("未知或自定义 STOMP 命令", "Unknown or custom STOMP command")
	}
}

func headerDesc(key, val string) string {
	switch key {
	case "accept-version":
		return core.Tr("客户端支持的协议版本列表", "Client accepted STOMP versions")
	case "version":
		return core.Tr("协商/支持的协议版本", "Negotiated or supported STOMP version")
	case "host":
		return core.Tr("虚拟主机名", "Virtual host name")
	case "login":
		return core.Tr("认证用户名", "Authentication username")
	case "passcode":
		return core.Tr("认证口令", "Authentication passcode")
	case "heart-beat":
		return core.Tr("心跳参数 (发送间隔ms, 期望接收间隔ms)", "Heart-beat (sendMs, recvMs)")
	case "session":
		return core.Tr("服务端会话唯一标识", "Unique server session ID")
	case "server":
		return core.Tr("服务端软件标识", "Server implementation banner")
	case "destination":
		return core.Tr("目标地址（/queue/* 或 /topic/*）", "Destination (/queue/* or /topic/*)")
	case "id":
		return core.Tr("订阅 ID 或 ACK/NACK 确认标识", "Subscription ID or ACK/NACK identifier")
	case "subscription":
		return core.Tr("匹配的订阅 ID", "Matching subscription ID")
	case "message-id":
		return core.Tr("消息唯一标识", "Unique message identifier")
	case "ack":
		return core.Tr("确认模式或待确认句柄", "ACK mode or message ack handle")
	case "transaction":
		return core.Tr("事务标识", "Transaction identifier")
	case "receipt":
		return core.Tr("请求服务端回送 RECEIPT 的标识", "Receipt correlation ID requested by client")
	case "receipt-id":
		return core.Tr("对应的客户端 receipt 标识", "Acknowledged client receipt ID")
	case "content-type":
		return core.Tr("消息体 MIME 类型", "Message body MIME type")
	case "content-length":
		return core.Tr("消息体精确字节数（支持内嵌 NUL）", "Exact body octet count (NUL-safe)")
	case "message":
		return core.Tr("错误简要说明", "Short error description")
	default:
		return core.Tr("自定义/扩展头部", "User-defined / extension header")
	}
}
