package redis

import (
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

// MaskCommandForLog redacts passwords in AUTH and HELLO ... AUTH commands so
// secrets never appear in RawHex, Summary, or Fields.
func MaskCommandForLog(args []string, inline bool, rawWire []byte) (maskedArgs []string, maskedHex string, redacted bool) {
	if len(args) == 0 {
		return nil, BytesToHex(rawWire), false
	}
	maskedArgs = append([]string(nil), args...)
	cmd := strings.ToUpper(maskedArgs[0])
	switch cmd {
	case "AUTH":
		if len(maskedArgs) == 2 && maskedArgs[1] != "" {
			maskedArgs[1] = RedactedPlaceholder
			redacted = true
		} else if len(maskedArgs) >= 3 && maskedArgs[2] != "" {
			maskedArgs[2] = RedactedPlaceholder
			redacted = true
		}
	case "HELLO":
		for i := 1; i < len(maskedArgs); i++ {
			if strings.EqualFold(maskedArgs[i], "AUTH") {
				if i+2 < len(maskedArgs) {
					maskedArgs[i+2] = RedactedPlaceholder
					redacted = true
					i += 2
				} else if i+1 < len(maskedArgs) {
					maskedArgs[i+1] = RedactedPlaceholder
					redacted = true
					i++
				}
			}
		}
	}
	if redacted {
		if inline {
			return maskedArgs, BytesToHex(EncodeInline(maskedArgs)), true
		}
		return maskedArgs, BytesToHex(EncodeCommand(maskedArgs...)), true
	}
	if len(rawWire) > 0 {
		return maskedArgs, BytesToHex(rawWire), false
	}
	if inline {
		return maskedArgs, BytesToHex(EncodeInline(maskedArgs)), false
	}
	return maskedArgs, BytesToHex(EncodeCommand(maskedArgs...)), false
}

// DescribeCommand produces structured FrameLog metadata with guaranteed non-empty
// Fields and mandatory AUTH / HELLO AUTH password redaction.
func DescribeCommand(args []string, inline bool, rawWire []byte) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	masked, maskedHex, redacted := MaskCommandForLog(args, inline, rawWire)
	rawHex = maskedHex
	framing := "RESP Array (*)"
	if inline {
		framing = "Inline"
	}
	if len(masked) == 0 {
		return core.Tr("C: 空命令", "C: empty command"), "EMPTY", rawHex, []core.FieldDetail{
			{Name: "RESP.Framing", Raw: framing, Value: core.Tr("空行或无参数", "Blank line or empty command")},
		}, false
	}

	cmd := strings.ToUpper(masked[0])
	fc = cmd
	fields = append(fields,
		core.FieldDetail{Name: "RESP.Framing", Raw: framing, Value: fmt.Sprintf(core.Tr("%d 个参数", "%d argument(s)"), len(masked))},
		core.FieldDetail{Name: "Redis.Command", Raw: cmd, Value: redisCommandDesc(cmd)},
	)

	switch cmd {
	case "AUTH":
		if len(masked) == 2 {
			fields = append(fields, core.FieldDetail{Name: "AUTH.Password", Raw: masked[1], Value: core.Tr("密码已脱敏", "Password redacted")})
		} else if len(masked) >= 3 {
			fields = append(fields,
				core.FieldDetail{Name: "AUTH.Username", Raw: masked[1], Value: core.Tr("ACL 用户名", "ACL username")},
				core.FieldDetail{Name: "AUTH.Password", Raw: masked[2], Value: core.Tr("密码已脱敏", "Password redacted")},
			)
		}
		summary = "C: " + QuoteInline(masked)
		return summary, fc, rawHex, fields, false

	case "HELLO":
		if len(masked) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "HELLO.Proto", Raw: masked[1], Value: core.Tr("请求 RESP 协议版本", "Requested RESP version")})
		}
		for i := 2; i < len(masked); i++ {
			opt := strings.ToUpper(masked[i])
			if opt == "AUTH" && i+2 < len(masked) {
				fields = append(fields,
					core.FieldDetail{Name: "AUTH.Username", Raw: masked[i+1], Value: core.Tr("ACL 用户名", "ACL username")},
					core.FieldDetail{Name: "AUTH.Password", Raw: masked[i+2], Value: core.Tr("密码已脱敏", "Password redacted")},
				)
				i += 2
			} else if opt == "SETNAME" && i+1 < len(masked) {
				fields = append(fields, core.FieldDetail{Name: "CLIENT.Name", Raw: masked[i+1], Value: core.Tr("设置客户端连接名", "Set client name")})
				i++
			} else {
				fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("Redis.Arg[%d]", i), Raw: masked[i], Value: core.Tr("HELLO 参数", "HELLO option")})
			}
		}
		summary = "C: " + QuoteInline(masked)
		return summary, fc, rawHex, fields, false

	case "SUBSCRIBE", "UNSUBSCRIBE", "PSUBSCRIBE", "PUNSUBSCRIBE":
		if len(masked) > 1 {
			fields = append(fields, core.FieldDetail{Name: "PubSub.Channels", Raw: strings.Join(masked[1:], ", "), Value: core.Tr("频道或模式列表", "Channel or pattern list")})
		}

	case "PUBLISH":
		if len(masked) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "PubSub.Channel", Raw: masked[1], Value: core.Tr("目标频道", "Target channel")})
		}
		if len(masked) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "PubSub.Message", Raw: truncateStr(masked[2], 120), Value: fmt.Sprintf(core.Tr("消息长度 %d B", "Payload %d B"), len(masked[2]))})
		}

	case "SELECT":
		if len(masked) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "Redis.DB", Raw: masked[1], Value: core.Tr("逻辑库编号 (0..15)", "Database index (0..15)")})
		}

	default:
		limit := len(masked)
		if limit > 7 {
			limit = 7
		}
		for i := 1; i < limit; i++ {
			label := fmt.Sprintf("Redis.Arg[%d]", i)
			if i == 1 && isKeyFirstCmd(cmd) {
				label = "Redis.Key"
			}
			fields = append(fields, core.FieldDetail{Name: label, Raw: truncateStr(masked[i], 80), Value: fmt.Sprintf(core.Tr("参数 %d (%d B)", "Arg %d (%d B)"), i, len(masked[i]))})
		}
		if len(masked) > limit {
			fields = append(fields, core.FieldDetail{Name: "Redis.MoreArgs", Raw: strconv.Itoa(len(masked) - limit), Value: fmt.Sprintf(core.Tr("其余 %d 个参数已省略", "%d more arg(s) omitted"), len(masked)-limit)})
		}
	}

	if redacted {
		fields = append(fields, core.FieldDetail{Name: "Security.Redacted", Raw: "true", Value: core.Tr("敏感凭据已脱敏", "Sensitive credentials redacted")})
	}
	summary = "C: " + truncateStr(QuoteInline(masked), 140)
	return summary, fc, rawHex, fields, false
}

// DescribeMalformedCommand formats invalid incoming command framing with non-empty Fields.
func DescribeMalformedCommand(rawWire []byte, parseErr error) (summary, fc, rawHex string, fields []core.FieldDetail) {
	msg := ""
	if parseErr != nil {
		msg = parseErr.Error()
	}
	rawHex = BytesToHex(rawWire)
	fields = []core.FieldDetail{
		{Name: "RESP.Error", Raw: "MALFORMED", Value: msg},
		{Name: "RESP.RawLen", Raw: strconv.Itoa(len(rawWire)), Value: fmt.Sprintf(core.Tr("已捕获 %d 字节", "Captured %d byte(s)"), len(rawWire))},
	}
	return fmt.Sprintf(core.Tr("C: 非法 RESP 帧 (%s)", "C: malformed RESP frame (%s)"), msg), "MALFORMED", rawHex, fields
}

// DescribeValue decodes any RESP2/RESP3 server reply or push frame into structured
// FrameLog metadata with guaranteed non-empty Fields.
func DescribeValue(v Value, rawWire []byte, cmdHint string) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	if len(rawWire) == 0 {
		if enc, err := Encode(v); err == nil {
			rawWire = enc
		}
	}
	rawHex = BytesToHex(rawWire)
	prefix := string(byte(v.Kind))
	isErr = v.IsErrorValue()
	cmd := strings.ToUpper(strings.TrimSpace(cmdHint))

	fields = append(fields, core.FieldDetail{
		Name:  "RESP.Type",
		Raw:   prefix,
		Value: KindName(v.Kind),
	})
	if len(v.Attrs) > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "RESP.Attributes",
			Raw:   strconv.Itoa(len(v.Attrs)),
			Value: fmt.Sprintf(core.Tr("附加 %d 项 RESP3 属性元数据", "%d RESP3 attribute pair(s)"), len(v.Attrs)),
		})
	}

	switch v.Kind {
	case KindSimpleString:
		fc = "STR"
		if cmd != "" {
			fc = cmd + "_OK"
		}
		fields = append(fields, core.FieldDetail{Name: "RESP.Value", Raw: v.Str, Value: core.Tr("简单字符串", "Simple string")})
		summary = "S: +" + v.Str

	case KindError, KindBlobError:
		fc = "ERR"
		errCode := strings.SplitN(strings.TrimSpace(v.Str), " ", 2)[0]
		if errCode != "" {
			fc = errCode
		}
		fields = append(fields,
			core.FieldDetail{Name: "Redis.ErrorCode", Raw: errCode, Value: redisErrCodeDesc(errCode)},
			core.FieldDetail{Name: "Redis.ErrorMessage", Raw: truncateStr(v.Str, 140), Value: core.Tr("错误详情", "Error detail")},
		)
		summary = fmt.Sprintf("S: %s%s", prefix, truncateStr(v.Str, 140))

	case KindInteger:
		fc = "INT"
		if cmd != "" {
			fc = cmd + "_INT"
		}
		fields = append(fields, core.FieldDetail{Name: "RESP.Integer", Raw: strconv.FormatInt(v.Int, 10), Value: core.Tr("64 位有符号整数", "Signed 64-bit integer")})
		summary = fmt.Sprintf("S: :%d", v.Int)

	case KindNull:
		fc = "NULL"
		fields = append(fields, core.FieldDetail{Name: "RESP.Null", Raw: "_", Value: core.Tr("RESP3 空值", "RESP3 Null")})
		summary = "S: (nil)"

	case KindBool:
		fc = "BOOL"
		raw := "f"
		if v.Bool {
			raw = "t"
		}
		fields = append(fields, core.FieldDetail{Name: "RESP.Bool", Raw: "#" + raw, Value: strconv.FormatBool(v.Bool)})
		summary = fmt.Sprintf("S: #%s", raw)

	case KindDouble:
		fc = "DOUBLE"
		raw := v.FloatRaw
		if raw == "" {
			raw = formatRESPFloat(v.Float)
		}
		fields = append(fields, core.FieldDetail{Name: "RESP.Double", Raw: raw, Value: core.Tr("RESP3 浮点数", "RESP3 Double")})
		summary = "S: ," + raw

	case KindBigNumber:
		fc = "BIGNUM"
		fields = append(fields, core.FieldDetail{Name: "RESP.BigNumber", Raw: truncateStr(v.Big, 120), Value: core.Tr("RESP3 任意精度整数", "RESP3 Big Number")})
		summary = "S: (" + truncateStr(v.Big, 100)

	case KindBulkString:
		if v.Null {
			fc = "NULL"
			fields = append(fields, core.FieldDetail{Name: "RESP.Length", Raw: "-1", Value: core.Tr("RESP2 空块字符串", "RESP2 Null Bulk String")})
			summary = "S: (nil)"
		} else {
			fc = "BULK"
			if cmd != "" {
				fc = cmd + "_OK"
			}
			fields = append(fields,
				core.FieldDetail{Name: "RESP.Length", Raw: strconv.Itoa(len(v.Str)), Value: fmt.Sprintf(core.Tr("块字节数 %d", "%d byte(s)"), len(v.Str))},
				core.FieldDetail{Name: "RESP.Payload", Raw: truncateStr(sanitizeLine(v.Str), 120), Value: core.Tr("块载荷", "Bulk payload")},
			)
			summary = fmt.Sprintf("S: $%d %q", len(v.Str), truncateStr(v.Str, 80))
		}

	case KindVerbatim:
		fc = "VERBATIM"
		fields = append(fields,
			core.FieldDetail{Name: "RESP.Format", Raw: v.VerbFormat, Value: core.Tr("3 字节原样编码标识", "3-byte verbatim format tag")},
			core.FieldDetail{Name: "RESP.Payload", Raw: truncateStr(sanitizeLine(v.Str), 120), Value: fmt.Sprintf(core.Tr("载荷 %d B", "%d byte(s)"), len(v.Str))},
		)
		summary = fmt.Sprintf("S: =%s:%s", v.VerbFormat, truncateStr(sanitizeLine(v.Str), 80))

	case KindArray, KindSet, KindPush:
		if v.Null {
			fc = "NULL_ARR"
			fields = append(fields, core.FieldDetail{Name: "RESP.Count", Raw: "-1", Value: core.Tr("RESP2 空数组", "RESP2 Null Array")})
			summary = "S: (nil array)"
			break
		}
		if v.Kind == KindPush || isRESP2PubSubArray(v) {
			fc = "PUSH"
			kindStr := ""
			if len(v.Array) > 0 {
				kindStr = v.Array[0].Str
			}
			fields = append(fields, core.FieldDetail{Name: "PubSub.Event", Raw: kindStr, Value: core.Tr("Pub/Sub 推送事件", "Pub/Sub push event")})
			if len(v.Array) >= 2 {
				fields = append(fields, core.FieldDetail{Name: "PubSub.Target", Raw: FormatValueCompact(v.Array[1]), Value: core.Tr("频道或模式", "Channel or pattern")})
			}
			if len(v.Array) >= 3 {
				fields = append(fields, core.FieldDetail{Name: "PubSub.Data", Raw: truncateStr(FormatValueCompact(v.Array[2]), 100), Value: core.Tr("消息体或订阅计数", "Message payload or sub count")})
			}
			if len(v.Array) >= 4 {
				fields = append(fields, core.FieldDetail{Name: "PubSub.Payload", Raw: truncateStr(FormatValueCompact(v.Array[3]), 100), Value: core.Tr("模式消息载荷", "Pattern message payload")})
			}
			summary = fmt.Sprintf("S: PUSH %s", truncateStr(FormatValueCompact(v), 120))
			break
		}
		fc = "ARRAY"
		if v.Kind == KindSet {
			fc = "SET"
		}
		fields = append(fields, core.FieldDetail{Name: "RESP.Count", Raw: strconv.Itoa(len(v.Array)), Value: fmt.Sprintf(core.Tr("共 %d 个元素", "%d element(s)"), len(v.Array))})
		limit := len(v.Array)
		if limit > 6 {
			limit = 6
		}
		for i := 0; i < limit; i++ {
			fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("RESP.Item[%d]", i), Raw: truncateStr(FormatValueCompact(v.Array[i]), 80), Value: KindName(v.Array[i].Kind)})
		}
		summary = fmt.Sprintf("S: %s%d %s", prefix, len(v.Array), truncateStr(FormatValueCompact(v), 100))

	case KindMap, KindAttribute:
		fc = "MAP"
		if v.Kind == KindAttribute {
			fc = "ATTR"
		}
		fields = append(fields, core.FieldDetail{Name: "RESP.Pairs", Raw: strconv.Itoa(len(v.KV)), Value: fmt.Sprintf(core.Tr("共 %d 组键值对", "%d key-value pair(s)"), len(v.KV))})
		limit := len(v.KV)
		if limit > 8 {
			limit = 8
		}
		for i := 0; i < limit; i++ {
			fields = append(fields, core.FieldDetail{
				Name:  "MAP." + truncateStr(FormatValueCompact(v.KV[i].Key), 32),
				Raw:   truncateStr(FormatValueCompact(v.KV[i].Val), 80),
				Value: KindName(v.KV[i].Val.Kind),
			})
		}
		summary = fmt.Sprintf("S: %s%d %s", prefix, len(v.KV), truncateStr(FormatValueCompact(v), 100))

	default:
		fc = "UNKNOWN"
		fields = append(fields, core.FieldDetail{Name: "RESP.Unknown", Raw: prefix, Value: core.Tr("未知类型", "Unknown RESP type")})
		summary = fmt.Sprintf("S: unknown prefix %s", prefix)
	}
	return summary, fc, rawHex, fields, isErr
}

// DescribeRawFault logs injected truncated/corrupted outgoing wire bytes with non-empty Fields.
func DescribeRawFault(action string, raw []byte) (summary, fc, rawHex string, fields []core.FieldDetail) {
	return fmt.Sprintf(core.Tr("S: 异常注入 (%s)", "S: fault injected (%s)"), action),
		"FAULT",
		BytesToHex(raw),
		[]core.FieldDetail{
			{Name: "Redis.Fault", Raw: action, Value: fmt.Sprintf(core.Tr("已发送畸变/截断字节 %d B", "Sent mutated/truncated bytes (%d B)"), len(raw))},
		}
}

func isRESP2PubSubArray(v Value) bool {
	if v.Kind != KindArray || len(v.Array) < 3 {
		return false
	}
	head := v.Array[0]
	if head.Kind != KindBulkString && head.Kind != KindSimpleString {
		return false
	}
	switch head.Str {
	case "message", "subscribe", "unsubscribe", "psubscribe", "punsubscribe":
		return len(v.Array) == 3
	case "pmessage":
		return len(v.Array) == 4
	default:
		return false
	}
}

func isKeyFirstCmd(cmd string) bool {
	switch cmd {
	case "GET", "SET", "INCR", "DECR", "INCRBY", "APPEND", "STRLEN",
		"DEL", "EXISTS", "EXPIRE", "PEXPIRE", "TTL", "PTTL", "PERSIST", "TYPE", "RENAME",
		"HGET", "HSET", "HMGET", "HGETALL", "HDEL", "HEXISTS", "HLEN", "HKEYS", "HVALS",
		"LPUSH", "RPUSH", "LPOP", "RPOP", "LRANGE", "LLEN",
		"SADD", "SREM", "SMEMBERS", "SISMEMBER", "SCARD",
		"ZADD", "ZREM", "ZRANGE", "ZSCORE", "ZCARD":
		return true
	default:
		return false
	}
}

func redisCommandDesc(cmd string) string {
	switch cmd {
	case "HELLO":
		return core.Tr("RESP 协议协商与可选认证/命名", "Negotiate RESP version, optional AUTH/SETNAME")
	case "AUTH":
		return core.Tr("连接身份认证", "Authenticate connection")
	case "PING":
		return core.Tr("心跳连通性检测", "Connectivity ping")
	case "ECHO":
		return core.Tr("原样回显字符串", "Echo message back")
	case "QUIT":
		return core.Tr("优雅关闭连接", "Close connection gracefully")
	case "RESET":
		return core.Tr("重置会话状态", "Reset connection state")
	case "SELECT":
		return core.Tr("切换逻辑数据库 (0..15)", "Select logical database (0..15)")
	case "DBSIZE":
		return core.Tr("查询当前库键数量", "Return key count of active DB")
	case "FLUSHDB":
		return core.Tr("清空当前逻辑库", "Remove all keys in active DB")
	case "FLUSHALL":
		return core.Tr("清空全部逻辑库", "Remove all keys in all DBs")
	case "INFO":
		return core.Tr("获取服务器状态信息", "Server info and statistics")
	case "CLIENT":
		return core.Tr("客户端连接管理命令", "Client connection management")
	case "CONFIG":
		return core.Tr("运行时配置查询", "Runtime config inspection")
	case "COMMAND":
		return core.Tr("命令元信息查询", "Command metadata inspection")
	case "GET", "SET", "MGET", "MSET", "INCR", "DECR", "INCRBY", "APPEND", "STRLEN":
		return core.Tr("字符串命令", "String command")
	case "DEL", "EXISTS", "EXPIRE", "PEXPIRE", "TTL", "PTTL", "PERSIST", "TYPE", "KEYS", "SCAN", "RENAME":
		return core.Tr("键与 TTL 命令", "Key & TTL command")
	case "HGET", "HSET", "HMGET", "HGETALL", "HDEL", "HEXISTS", "HLEN", "HKEYS", "HVALS":
		return core.Tr("哈希表命令", "Hash command")
	case "LPUSH", "RPUSH", "LPOP", "RPOP", "LRANGE", "LLEN":
		return core.Tr("列表命令", "List command")
	case "SADD", "SREM", "SMEMBERS", "SISMEMBER", "SCARD":
		return core.Tr("集合命令", "Set command")
	case "ZADD", "ZREM", "ZRANGE", "ZSCORE", "ZCARD":
		return core.Tr("有序集合命令", "Sorted set command")
	case "SUBSCRIBE", "UNSUBSCRIBE", "PSUBSCRIBE", "PUNSUBSCRIBE", "PUBLISH", "PUBSUB":
		return core.Tr("发布/订阅命令", "Pub/Sub command")
	default:
		return core.Tr("Redis 命令", "Redis command")
	}
}

func redisErrCodeDesc(code string) string {
	switch strings.ToUpper(code) {
	case "ERR":
		return core.Tr("通用命令错误", "Generic error")
	case "WRONGTYPE":
		return core.Tr("键数据类型不匹配", "Key holds wrong value type")
	case "NOAUTH":
		return core.Tr("需要身份认证 (AUTH)", "Authentication required")
	case "WRONGPASS":
		return core.Tr("用户名或密码错误", "Invalid username or password")
	case "NOPROTO":
		return core.Tr("不支持的 RESP 协议版本", "Unsupported protocol version")
	case "SYNTAX":
		return core.Tr("语法错误", "Syntax error")
	default:
		return core.Tr("Redis 错误响应", "Redis error reply")
	}
}
