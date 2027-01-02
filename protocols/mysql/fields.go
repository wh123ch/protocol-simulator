package mysql

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// PacketKind disambiguates MySQL packets whose leading byte is overloaded (e.g. 0x00, 0xFE).
type PacketKind uint8

const (
	KindAuto PacketKind = iota
	KindHandshakeV10
	KindHandshakeResponse41
	KindAuthSwitchRequest
	KindAuthSwitchResponse
	KindOK
	KindERR
	KindEOF
	KindCommand
	KindColCount
	KindColDef41
	KindTextRow
	KindBinaryRow
	KindStmtPrepareOK
	KindRaw
)

// DescribeOptions supplies optional context for decoding row/execute packets.
type DescribeOptions struct {
	Cols       []ColumnDef
	ParamCount int
	CachedStmt []StmtParam
	DepEOF     bool
}

// MaskPacketForLog returns a redacted hex string for logging.
// For HandshakeResponse41 and AuthSwitchResponse packets, auth-response bytes are
// unconditionally overwritten with 0x00 before hex formatting.
func MaskPacketForLog(pkt Packet, kind PacketKind) (string, bool) {
	if len(pkt.Raw) == 0 {
		return "", false
	}
	if kind != KindHandshakeResponse41 && kind != KindAuthSwitchResponse {
		return formatHexLimit(pkt.Raw), false
	}
	safeRaw := append([]byte(nil), pkt.Raw...)
	redacted := false
	if kind == KindAuthSwitchResponse {
		// Zero every payload byte (skip 4-byte headers across chunks).
		maskPayloadSpan(safeRaw, 0, len(pkt.Payload))
		return formatHexLimit(safeRaw), len(pkt.Payload) > 0
	}
	// KindHandshakeResponse41
	resp, err := DecodeHandshakeResponse41(pkt.Payload)
	if err != nil {
		// Malformed login packet: redact everything past the 32B fixed header + username.
		start := 32
		if start < len(pkt.Payload) {
			maskPayloadSpan(safeRaw, start, len(pkt.Payload))
			redacted = true
		}
		return formatHexLimit(safeRaw), redacted
	}
	if resp.AuthLen > 0 {
		redacted = maskPayloadSpan(safeRaw, resp.AuthOffset, resp.AuthOffset+resp.AuthLen)
	}
	return formatHexLimit(safeRaw), redacted
}

// maskPayloadSpan zeroes logical payload bytes [start, end) inside wire bytes containing 4B packet headers.
func maskPayloadSpan(raw []byte, start, end int) bool {
	if end <= start || len(raw) < PacketHeaderLen {
		return false
	}
	masked := false
	rawOff := 0
	payOff := 0
	for rawOff+PacketHeaderLen <= len(raw) {
		plen := getUint24(raw[rawOff : rawOff+3])
		bodyStart := rawOff + PacketHeaderLen
		bodyEnd := bodyStart + plen
		if bodyEnd > len(raw) {
			break
		}
		ovStart := max(start, payOff)
		ovEnd := min(end, payOff+plen)
		for i := ovStart; i < ovEnd; i++ {
			raw[bodyStart+(i-payOff)] = 0x00
			masked = true
		}
		payOff += plen
		rawOff = bodyEnd
	}
	return masked
}

// DescribePacket decodes a MySQL packet into structured FieldDetail entries.
// Guarantees non-empty Fields with non-empty Name for every packet type.
func DescribePacket(pkt Packet, kind PacketKind, opt DescribeOptions) []core.FieldDetail {
	fields := []core.FieldDetail{
		{
			Name:  "Header.PayloadLen",
			Raw:   fmt.Sprintf("0x%06X", len(pkt.Payload)),
			Value: fmt.Sprintf(core.Tr("负载长度 %d 字节", "Payload length %d bytes"), len(pkt.Payload)),
		},
		{
			Name:  "Header.SeqID",
			Raw:   fmt.Sprintf("0x%02X", pkt.SeqID),
			Value: fmt.Sprintf(core.Tr("序列号 %d", "Sequence ID %d"), pkt.SeqID),
		},
	}
	if pkt.Chunks > 1 {
		fields = append(fields, core.FieldDetail{
			Name:  "Header.Chunks",
			Raw:   fmt.Sprintf("%d", pkt.Chunks),
			Value: fmt.Sprintf(core.Tr("分片重组共 %d 包（>=16MiB 规则）", "Reassembled from %d chunks (>=16MiB rule)"), pkt.Chunks),
		})
	}

	p := pkt.Payload
	if len(p) == 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "Payload",
			Raw:   "(empty)",
			Value: core.Tr("空负载报文（如 16MiB 分片终止符）", "Empty payload packet (e.g. 16MiB terminator)"),
		})
		return fields
	}

	switch kind {
	case KindHandshakeV10:
		return append(fields, describeHandshakeV10(p)...)
	case KindHandshakeResponse41:
		return append(fields, describeHandshakeResp41(p)...)
	case KindAuthSwitchRequest:
		return append(fields, describeAuthSwitchReq(p)...)
	case KindAuthSwitchResponse:
		return append(fields, core.FieldDetail{
			Name:  "AuthSwitchResponse.Data",
			Raw:   RedactedPlaceholder,
			Value: fmt.Sprintf(core.Tr("认证切换响应已强制脱敏 (%d B)", "Auth switch response forcibly redacted (%d B)"), len(p)),
		})
	case KindOK:
		return append(fields, describeOK(p)...)
	case KindERR:
		return append(fields, describeERR(p)...)
	case KindEOF:
		return append(fields, describeEOF(p)...)
	case KindCommand:
		return append(fields, describeCommand(p, opt)...)
	case KindColCount:
		n, _, consumed, err := ReadLenEncInt(p)
		if err != nil {
			return append(fields, core.FieldDetail{Name: "Resultset.ColCount", Raw: formatHexLimit(p), Value: err.Error()})
		}
		return append(fields, core.FieldDetail{
			Name:  "Resultset.ColCount",
			Raw:   fmt.Sprintf("%s (%d B)", core.FormatHexBytes(p[:consumed]), consumed),
			Value: fmt.Sprintf(core.Tr("结果集列数: %d", "Resultset column count: %d"), n),
		})
	case KindColDef41:
		return append(fields, describeColDef41(p)...)
	case KindTextRow:
		return append(fields, describeTextRow(p, len(opt.Cols))...)
	case KindBinaryRow:
		return append(fields, describeBinaryRow(p, opt.Cols)...)
	case KindStmtPrepareOK:
		return append(fields, describeStmtPrepareOK(p)...)
	default:
		return append(fields, describeAuto(p, opt)...)
	}
}

func describeAuto(p []byte, opt DescribeOptions) []core.FieldDetail {
	switch p[0] {
	case PktERR:
		return describeERR(p)
	case PktOK:
		if len(p) >= 7 {
			return describeOK(p)
		}
	case PktEOF:
		if len(p) < 9 {
			return describeEOF(p)
		}
		if opt.DepEOF {
			return describeOK(p)
		}
		return describeAuthSwitchReq(p)
	}
	return []core.FieldDetail{{
		Name:  "Payload.Raw",
		Raw:   fmt.Sprintf("%d B", len(p)),
		Value: previewText(formatHexLimit(p), 200),
	}}
}

func describeHandshakeV10(p []byte) []core.FieldDetail {
	h, err := DecodeHandshakeV10(p)
	if err != nil {
		return []core.FieldDetail{{Name: "HandshakeV10.Error", Raw: fmt.Sprintf("%d B", len(p)), Value: err.Error()}}
	}
	return []core.FieldDetail{
		{Name: "ProtocolVersion", Raw: fmt.Sprintf("0x%02X", h.ProtocolVersion), Value: fmt.Sprintf("v%d", h.ProtocolVersion)},
		{Name: "ServerVersion", Raw: h.ServerVersion, Value: core.Tr("服务端版本", "Server version")},
		{Name: "ConnectionID", Raw: fmt.Sprintf("0x%08X", h.ConnectionID), Value: fmt.Sprintf("%d", h.ConnectionID)},
		{Name: "AuthPluginData", Raw: core.FormatHexBytes(h.AuthPluginData[:]), Value: core.Tr("20B 随机盐（8B part1 + 12B part2）", "20B salt (8B part1 + 12B part2)")},
		{Name: "CapabilityFlags", Raw: fmt.Sprintf("0x%08X", h.CapabilityFlags), Value: formatCapFlags(h.CapabilityFlags)},
		{Name: "CharacterSet", Raw: fmt.Sprintf("0x%02X (%d)", h.CharacterSet, h.CharacterSet), Value: charsetName(h.CharacterSet)},
		{Name: "StatusFlags", Raw: fmt.Sprintf("0x%04X", h.StatusFlags), Value: formatStatusFlags(h.StatusFlags)},
		{Name: "AuthPluginName", Raw: h.AuthPluginName, Value: core.Tr("认证插件", "Auth plugin")},
	}
}

func describeHandshakeResp41(p []byte) []core.FieldDetail {
	r, err := DecodeHandshakeResponse41(p)
	if err != nil {
		return []core.FieldDetail{
			{Name: "HandshakeResponse41.Error", Raw: fmt.Sprintf("%d B", len(p)), Value: err.Error()},
			{Name: "AuthResponse", Raw: RedactedPlaceholder, Value: core.Tr("已脱敏", "Redacted")},
		}
	}
	out := []core.FieldDetail{
		{Name: "CapabilityFlags", Raw: fmt.Sprintf("0x%08X", r.CapabilityFlags), Value: formatCapFlags(r.CapabilityFlags)},
		{Name: "MaxPacketSize", Raw: fmt.Sprintf("%d", r.MaxPacketSize), Value: fmt.Sprintf(core.Tr("最大包长 %d B", "Max packet size %d B"), r.MaxPacketSize)},
		{Name: "CharacterSet", Raw: fmt.Sprintf("0x%02X (%d)", r.CharacterSet, r.CharacterSet), Value: charsetName(r.CharacterSet)},
		{Name: "Username", Raw: r.User, Value: core.Tr("登录用户名", "Login username")},
		{
			Name:  "AuthResponse",
			Raw:   RedactedPlaceholder,
			Value: fmt.Sprintf(core.Tr("认证响应已强制脱敏 (%d B)", "Auth response forcibly redacted (%d B)"), r.AuthLen),
		},
	}
	if r.Database != "" {
		out = append(out, core.FieldDetail{Name: "Database", Raw: r.Database, Value: core.Tr("初始数据库", "Initial database")})
	}
	if r.AuthPluginName != "" {
		out = append(out, core.FieldDetail{Name: "AuthPluginName", Raw: r.AuthPluginName, Value: core.Tr("客户端认证插件", "Client auth plugin")})
	}
	return out
}

func describeAuthSwitchReq(p []byte) []core.FieldDetail {
	req, err := DecodeAuthSwitchRequest(p)
	if err != nil {
		return []core.FieldDetail{{Name: "AuthSwitchRequest.Error", Raw: fmt.Sprintf("%d B", len(p)), Value: err.Error()}}
	}
	return []core.FieldDetail{
		{Name: "Header", Raw: "0xFE", Value: "AuthSwitchRequest"},
		{Name: "PluginName", Raw: req.PluginName, Value: core.Tr("目标认证插件", "Target auth plugin")},
		{Name: "AuthData", Raw: core.FormatHexBytes(req.AuthData), Value: fmt.Sprintf(core.Tr("挑战盐 (%d B)", "Challenge salt (%d B)"), len(req.AuthData))},
	}
}

func describeOK(p []byte) []core.FieldDetail {
	ok, err := DecodeOKPacket(p)
	if err != nil {
		return []core.FieldDetail{{Name: "OK.Error", Raw: fmt.Sprintf("%d B", len(p)), Value: err.Error()}}
	}
	tag := "OK_Packet"
	if ok.Header == PktEOF {
		tag = "OK_Packet (DEPRECATE_EOF)"
	}
	out := []core.FieldDetail{
		{Name: "Header", Raw: fmt.Sprintf("0x%02X", ok.Header), Value: tag},
		{Name: "AffectedRows", Raw: fmt.Sprintf("%d", ok.AffectedRows), Value: core.Tr("影响行数", "Affected rows")},
		{Name: "LastInsertID", Raw: fmt.Sprintf("%d", ok.LastInsertID), Value: core.Tr("最后插入 ID", "Last insert ID")},
		{Name: "StatusFlags", Raw: fmt.Sprintf("0x%04X", ok.StatusFlags), Value: formatStatusFlags(ok.StatusFlags)},
		{Name: "Warnings", Raw: fmt.Sprintf("%d", ok.Warnings), Value: core.Tr("警告数", "Warning count")},
	}
	if ok.Info != "" {
		out = append(out, core.FieldDetail{Name: "Info", Raw: ok.Info, Value: core.Tr("附加信息", "Info message")})
	}
	return out
}

func describeERR(p []byte) []core.FieldDetail {
	er, err := DecodeERRPacket(p)
	if err != nil {
		return []core.FieldDetail{{Name: "ERR.Error", Raw: fmt.Sprintf("%d B", len(p)), Value: err.Error()}}
	}
	return []core.FieldDetail{
		{Name: "Header", Raw: "0xFF", Value: "ERR_Packet"},
		{Name: "ErrorCode", Raw: fmt.Sprintf("%d (0x%04X)", er.ErrorCode, er.ErrorCode), Value: mysqlErrorHint(er.ErrorCode)},
		{Name: "SQLState", Raw: er.SQLState, Value: core.Tr("5 字符 SQLState", "5-char SQLState")},
		{Name: "Message", Raw: er.Message, Value: core.Tr("错误信息", "Error message")},
	}
}

func describeEOF(p []byte) []core.FieldDetail {
	e, err := DecodeEOFPacket(p)
	if err != nil {
		return []core.FieldDetail{{Name: "EOF.Error", Raw: fmt.Sprintf("%d B", len(p)), Value: err.Error()}}
	}
	return []core.FieldDetail{
		{Name: "Header", Raw: "0xFE", Value: "EOF_Packet"},
		{Name: "Warnings", Raw: fmt.Sprintf("%d", e.Warnings), Value: core.Tr("警告数", "Warning count")},
		{Name: "StatusFlags", Raw: fmt.Sprintf("0x%04X", e.StatusFlags), Value: formatStatusFlags(e.StatusFlags)},
	}
}

func describeCommand(p []byte, opt DescribeOptions) []core.FieldDetail {
	cmd := p[0]
	out := []core.FieldDetail{
		{Name: "Command", Raw: fmt.Sprintf("0x%02X", cmd), Value: commandName(cmd)},
	}
	arg := p[1:]
	switch cmd {
	case ComQuit:
		out = append(out, core.FieldDetail{Name: "Action", Raw: "QUIT", Value: core.Tr("请求关闭连接（无应答）", "Close connection (no reply)")})
	case ComPing:
		out = append(out, core.FieldDetail{Name: "Action", Raw: "PING", Value: core.Tr("连接存活探测", "Connection keep-alive ping")})
	case ComInitDB:
		out = append(out, core.FieldDetail{Name: "Schema", Raw: string(arg), Value: core.Tr("切换默认数据库", "Switch default schema")})
	case ComQuery:
		out = append(out, core.FieldDetail{Name: "Query", Raw: fmt.Sprintf("%d B", len(arg)), Value: previewText(string(arg), 240)})
	case ComStmtPrepare:
		out = append(out, core.FieldDetail{Name: "Query", Raw: fmt.Sprintf("%d B", len(arg)), Value: previewText(string(arg), 240)})
	case ComStmtClose:
		if len(arg) >= 4 {
			id := binary.LittleEndian.Uint32(arg[:4])
			out = append(out, core.FieldDetail{Name: "StmtID", Raw: fmt.Sprintf("%d", id), Value: core.Tr("释放预处理语句（无应答）", "Close prepared statement (no reply)")})
		}
	case ComStmtExecute:
		if len(p) >= 10 {
			id := binary.LittleEndian.Uint32(p[1:5])
			fl := p[5]
			it := binary.LittleEndian.Uint32(p[6:10])
			out = append(out,
				core.FieldDetail{Name: "StmtID", Raw: fmt.Sprintf("%d", id), Value: core.Tr("预处理语句 ID", "Statement ID")},
				core.FieldDetail{Name: "Flags", Raw: fmt.Sprintf("0x%02X", fl), Value: core.Tr("游标标志", "Cursor flags")},
				core.FieldDetail{Name: "IterationCount", Raw: fmt.Sprintf("%d", it), Value: core.Tr("迭代次数", "Iteration count")},
			)
			if opt.ParamCount > 0 {
				_, _, params, err := DecodeStmtExecute(p, opt.ParamCount, opt.CachedStmt)
				if err == nil {
					for i, sp := range params {
						val := formatMySQLValue(sp.Value)
						if sp.IsNull {
							val = "NULL"
						}
						out = append(out, core.FieldDetail{
							Name:  fmt.Sprintf("Param[%d]", i),
							Raw:   fieldTypeName(sp.Type),
							Value: previewText(val, 120),
						})
					}
				}
			}
		}
	default:
		if len(arg) > 0 {
			out = append(out, core.FieldDetail{Name: "Args", Raw: fmt.Sprintf("%d B", len(arg)), Value: previewText(formatHexLimit(arg), 160)})
		}
	}
	return out
}

func describeColDef41(p []byte) []core.FieldDetail {
	c, err := DecodeColumnDef41(p)
	if err != nil {
		return []core.FieldDetail{{Name: "ColumnDef41.Error", Raw: fmt.Sprintf("%d B", len(p)), Value: err.Error()}}
	}
	return []core.FieldDetail{
		{Name: "Catalog", Raw: c.Catalog, Value: "catalog"},
		{Name: "Schema", Raw: c.Schema, Value: core.Tr("数据库", "Schema")},
		{Name: "Table", Raw: c.Table, Value: core.Tr("表名", "Table")},
		{Name: "Name", Raw: c.Name, Value: core.Tr("列名", "Column name")},
		{Name: "Type", Raw: fmt.Sprintf("0x%02X", c.Type), Value: fieldTypeName(c.Type)},
		{Name: "Length", Raw: fmt.Sprintf("%d", c.Length), Value: core.Tr("显示长度", "Column length")},
		{Name: "Charset", Raw: fmt.Sprintf("%d", c.Charset), Value: charsetName(byte(c.Charset))},
		{Name: "Flags", Raw: fmt.Sprintf("0x%04X", c.Flags), Value: fmt.Sprintf("decimals=%d", c.Decimals)},
	}
}

func describeTextRow(p []byte, colCount int) []core.FieldDetail {
	if colCount <= 0 {
		return []core.FieldDetail{{Name: "TextRow", Raw: fmt.Sprintf("%d B", len(p)), Value: previewText(formatHexLimit(p), 180)}}
	}
	vals, err := DecodeTextRow(p, colCount)
	if err != nil {
		return []core.FieldDetail{{Name: "TextRow.Error", Raw: fmt.Sprintf("%d B", len(p)), Value: err.Error()}}
	}
	out := make([]core.FieldDetail, 0, len(vals))
	for i, v := range vals {
		out = append(out, core.FieldDetail{
			Name:  fmt.Sprintf("Col[%d]", i),
			Raw:   "lenenc",
			Value: previewText(v, 140),
		})
	}
	return out
}

func describeBinaryRow(p []byte, cols []ColumnDef) []core.FieldDetail {
	if len(cols) == 0 {
		return []core.FieldDetail{{Name: "BinaryRow", Raw: fmt.Sprintf("%d B", len(p)), Value: previewText(formatHexLimit(p), 180)}}
	}
	vals, err := DecodeBinaryRow(p, cols)
	if err != nil {
		return []core.FieldDetail{{Name: "BinaryRow.Error", Raw: fmt.Sprintf("%d B", len(p)), Value: err.Error()}}
	}
	maskLen := (len(cols) + 7 + 2) / 8
	out := []core.FieldDetail{
		{Name: "BinaryRow.Header", Raw: "0x00", Value: fmt.Sprintf("NULL bitmap (%d B, offset=2)", maskLen)},
	}
	for i, v := range vals {
		out = append(out, core.FieldDetail{
			Name:  cols[i].Name,
			Raw:   fieldTypeName(cols[i].Type),
			Value: previewText(v, 140),
		})
	}
	return out
}

func describeStmtPrepareOK(p []byte) []core.FieldDetail {
	ok, err := DecodeStmtPrepareOK(p)
	if err != nil {
		return []core.FieldDetail{{Name: "PrepareOK.Error", Raw: fmt.Sprintf("%d B", len(p)), Value: err.Error()}}
	}
	return []core.FieldDetail{
		{Name: "Status", Raw: "0x00", Value: "COM_STMT_PREPARE_OK"},
		{Name: "StmtID", Raw: fmt.Sprintf("%d", ok.StmtID), Value: core.Tr("预处理语句 ID", "Statement ID")},
		{Name: "NumColumns", Raw: fmt.Sprintf("%d", ok.NumColumns), Value: core.Tr("结果列数", "Result columns")},
		{Name: "NumParams", Raw: fmt.Sprintf("%d", ok.NumParams), Value: core.Tr("占位符参数数 (?)", "Parameter count (?)")},
		{Name: "Warnings", Raw: fmt.Sprintf("%d", ok.Warnings), Value: core.Tr("警告数", "Warning count")},
	}
}

func formatCapFlags(c uint32) string {
	var parts []string
	if c&CapProtocol41 != 0 {
		parts = append(parts, "PROT41")
	}
	if c&CapConnectWithDB != 0 {
		parts = append(parts, "DB")
	}
	if c&CapSSL != 0 {
		parts = append(parts, "SSL")
	}
	if c&CapTransactions != 0 {
		parts = append(parts, "TX")
	}
	if c&CapSecureConnection != 0 {
		parts = append(parts, "SECURE")
	}
	if c&CapPluginAuth != 0 {
		parts = append(parts, "PLUGIN_AUTH")
	}
	if c&CapPluginAuthLenEncClientData != 0 {
		parts = append(parts, "LENENC_AUTH")
	}
	if c&CapDeprecateEOF != 0 {
		parts = append(parts, "DEPRECATE_EOF")
	}
	if len(parts) == 0 {
		return "NONE"
	}
	return strings.Join(parts, "|")
}

func charsetName(id byte) string {
	switch id {
	case 33:
		return "utf8_general_ci"
	case 45:
		return "utf8mb4_general_ci"
	case 46:
		return "utf8mb4_bin"
	case 63:
		return "binary"
	case 255:
		return "utf8mb4_0900_ai_ci"
	default:
		return fmt.Sprintf("charset_%d", id)
	}
}

func mysqlErrorHint(code uint16) string {
	switch code {
	case ErrAccessDenied:
		return core.Tr("拒绝访问（用户名或密码错误）", "Access denied")
	case ErrNoDBSelected:
		return core.Tr("未选择数据库", "No database selected")
	case ErrUnknownCommand:
		return core.Tr("未知命令", "Unknown command")
	case ErrBadDB:
		return core.Tr("未知数据库", "Unknown database")
	case ErrTableExists:
		return core.Tr("表已存在", "Table already exists")
	case ErrBadField:
		return core.Tr("未知列名", "Unknown column")
	case ErrParseError:
		return core.Tr("SQL 语法错误", "SQL syntax error")
	case ErrNoSuchTable:
		return core.Tr("表不存在", "Table doesn't exist")
	case ErrLockWait:
		return core.Tr("锁等待超时", "Lock wait timeout exceeded")
	case ErrUnknownStmt:
		return core.Tr("未知预处理语句 ID", "Unknown prepared statement handler")
	case ErrParamCount:
		return core.Tr("参数数量不匹配", "Incorrect arguments")
	default:
		return fmt.Sprintf("ERR #%d", code)
	}
}

func previewText(s string, maxLen int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen]) + "..."
}
