package sqlserver

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// maskPayloadRangeInRaw overwrites [payStart, payEnd) in msg.Raw (skipping every 8B TDS packet header).
func maskPayloadRangeInRaw(raw []byte, payStart, payEnd int) bool {
	if payEnd <= payStart || len(raw) < TDSHeaderLen {
		return false
	}
	masked := false
	rawOff := 0
	payOff := 0
	for rawOff+TDSHeaderLen <= len(raw) {
		pktLen := int(binary.BigEndian.Uint16(raw[rawOff+2 : rawOff+4]))
		if pktLen < TDSHeaderLen || rawOff+pktLen > len(raw) {
			break
		}
		bodyStart := rawOff + TDSHeaderLen
		bodyLen := pktLen - TDSHeaderLen
		pktPayStart := payOff
		pktPayEnd := payOff + bodyLen

		ovStart := max(payStart, pktPayStart)
		ovEnd := min(payEnd, pktPayEnd)
		for i := ovStart; i < ovEnd; i++ {
			raw[bodyStart+(i-pktPayStart)] = 0x00
			masked = true
		}

		payOff += bodyLen
		rawOff += pktLen
	}
	return masked
}

// MaskTDSMessageForLog returns a safe hex dump for logging. For LOGIN7 packets,
// both Password and ChangePassword byte slices are overwritten with 0x00 before
// hex formatting so neither plaintext nor nibble-swap-XOR 0xA5 bytes are exposed.
func MaskTDSMessageForLog(msg TDSMessage) (rawHex string, redacted bool) {
	if len(msg.Raw) == 0 {
		return "", false
	}
	if msg.Header.Type != TypeLogin7 {
		return formatHexLimit(msg.Raw), false
	}
	safeRaw := append([]byte(nil), msg.Raw...)
	l, err := decodeLogin7(msg.Payload)
	if err != nil {
		// If LOGIN7 is truncated/malformed, still avoid leaking trailing credential bytes.
		if len(safeRaw) > TDSHeaderLen+login7FixedHeaderLen {
			for i := TDSHeaderLen + login7FixedHeaderLen; i < len(safeRaw); i++ {
				safeRaw[i] = 0x00
			}
			redacted = true
		}
		return formatHexLimit(safeRaw), redacted
	}
	if l.PasswordByteLen > 0 {
		if maskPayloadRangeInRaw(safeRaw, l.PasswordOffset, l.PasswordOffset+l.PasswordByteLen) {
			redacted = true
		}
	}
	if l.ChangePasswordByteLen > 0 {
		if maskPayloadRangeInRaw(safeRaw, l.ChangePasswordOffset, l.ChangePasswordOffset+l.ChangePasswordByteLen) {
			redacted = true
		}
	}
	return formatHexLimit(safeRaw), redacted
}

// DescribeTDSMessage decodes a TDS message into structured FieldDetail rows.
// Guarantees non-empty Fields with non-empty Name. Redacts LOGIN7 credentials unconditionally.
func DescribeTDSMessage(msg TDSMessage, isPreloginReply bool) []core.FieldDetail {
	fields := []core.FieldDetail{
		{
			Name:  "TDS.Type",
			Raw:   fmt.Sprintf("0x%02X", msg.Header.Type),
			Value: packetTypeName(msg.Header.Type),
		},
		{
			Name:  "TDS.Status",
			Raw:   fmt.Sprintf("0x%02X", msg.Header.Status),
			Value: statusFlagsDesc(msg.Header.Status),
		},
		{
			Name:  "TDS.Length",
			Raw:   fmt.Sprintf("0x%04X", msg.Header.Length),
			Value: fmt.Sprintf(core.Tr("首包长度 %d 字节（负载 %d B）", "First packet %d bytes (payload %d B)"), msg.Header.Length, len(msg.Payload)),
		},
		{
			Name:  "TDS.SPID",
			Raw:   fmt.Sprintf("0x%04X", msg.Header.SPID),
			Value: fmt.Sprintf("SPID=%d", msg.Header.SPID),
		},
		{
			Name:  "TDS.PacketID",
			Raw:   fmt.Sprintf("0x%02X", msg.Header.PacketID),
			Value: fmt.Sprintf(core.Tr("分片序号 %d", "Packet sequence %d"), msg.Header.PacketID),
		},
		{
			Name:  "TDS.Window",
			Raw:   fmt.Sprintf("0x%02X", msg.Header.Window),
			Value: core.Tr("保留窗口字段", "Reserved window byte"),
		},
	}
	if msg.PacketCount > 1 {
		fields = append(fields, core.FieldDetail{
			Name:  "TDS.PacketCount",
			Raw:   fmt.Sprintf("%d", msg.PacketCount),
			Value: fmt.Sprintf(core.Tr("多包重组共 %d 片", "Reassembled from %d packets"), msg.PacketCount),
		})
	}

	switch msg.Header.Type {
	case TypePrelogin:
		fields = append(fields, describePreloginPayload(msg.Payload)...)
	case TypeLogin7:
		fields = append(fields, describeLogin7Payload(msg.Payload)...)
	case TypeSQLBatch:
		fields = append(fields, describeSQLBatchPayload(msg.Payload)...)
	case TypeRPCRequest:
		fields = append(fields, describeRPCPayload(msg.Payload)...)
	case TypeAttention:
		fields = append(fields, core.FieldDetail{
			Name:  "ATTENTION.Signal",
			Raw:   "0x06",
			Value: core.Tr("取消当前正在执行的请求", "Cancel active request"),
		})
	case TypeTabularResult:
		if isPreloginReply {
			fields = append(fields, core.FieldDetail{
				Name:  "PRELOGIN.Response",
				Raw:   "0x04",
				Value: core.Tr("PRELOGIN 协商应答 (TABULAR_RESULT)", "PRELOGIN negotiation reply (TABULAR_RESULT)"),
			})
			fields = append(fields, describePreloginPayload(msg.Payload)...)
		} else {
			fields = append(fields, describeTokenStreamPayload(msg.Payload)...)
		}
	default:
		if len(msg.Payload) > 0 {
			fields = append(fields, core.FieldDetail{
				Name:  "TDS.Payload",
				Raw:   fmt.Sprintf("%d B", len(msg.Payload)),
				Value: fmt.Sprintf(core.Tr("未详析包类型 %s（%d 字节）", "Undetailed packet type %s (%d bytes)"), packetTypeName(msg.Header.Type), len(msg.Payload)),
			})
		}
	}
	return fields
}

func describePreloginPayload(payload []byte) []core.FieldDetail {
	opts, err := decodePrelogin(payload)
	if err != nil {
		return []core.FieldDetail{{Name: "PRELOGIN.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
	}
	var out []core.FieldDetail
	if opts.HasVersion {
		build := binary.BigEndian.Uint16(opts.Version[2:4])
		sub := binary.BigEndian.Uint16(opts.Version[4:6])
		out = append(out, core.FieldDetail{
			Name:  "PRELOGIN.VERSION",
			Raw:   core.FormatHexBytes(opts.Version[:]),
			Value: fmt.Sprintf("%d.%d.%d.%d", opts.Version[0], opts.Version[1], build, sub),
		})
	}
	if opts.HasEncryption {
		out = append(out, core.FieldDetail{
			Name:  "PRELOGIN.ENCRYPTION",
			Raw:   fmt.Sprintf("0x%02X", opts.Encryption),
			Value: encryptionName(opts.Encryption),
		})
	}
	if opts.HasInstOpt {
		val := opts.InstOpt
		if val == "" {
			val = "(default)"
		}
		out = append(out, core.FieldDetail{
			Name:  "PRELOGIN.INSTOPT",
			Raw:   opts.InstOpt,
			Value: val,
		})
	}
	if opts.HasThreadID {
		out = append(out, core.FieldDetail{
			Name:  "PRELOGIN.THREADID",
			Raw:   fmt.Sprintf("0x%08X", opts.ThreadID),
			Value: fmt.Sprintf("%d", opts.ThreadID),
		})
	}
	if opts.HasMARS {
		desc := core.Tr("关闭", "Off")
		if opts.MARS != 0 {
			desc = core.Tr("开启", "On")
		}
		out = append(out, core.FieldDetail{
			Name:  "PRELOGIN.MARS",
			Raw:   fmt.Sprintf("0x%02X", opts.MARS),
			Value: desc,
		})
	}
	if opts.HasFedAuth {
		out = append(out, core.FieldDetail{
			Name:  "PRELOGIN.FEDAUTHREQUIRED",
			Raw:   fmt.Sprintf("0x%02X", opts.FedAuthRequired),
			Value: fmt.Sprintf("%d", opts.FedAuthRequired),
		})
	}
	for tok, v := range opts.Raw {
		switch tok {
		case PreloginVersion, PreloginEncryption, PreloginInstOpt, PreloginThreadID, PreloginMARS, PreloginFedAuthRequired:
		default:
			out = append(out, core.FieldDetail{
				Name:  "PRELOGIN." + preloginTokenName(tok),
				Raw:   fmt.Sprintf("%d B", len(v)),
				Value: formatHexLimit(v),
			})
		}
	}
	return out
}

func describeLogin7Payload(payload []byte) []core.FieldDetail {
	l, err := decodeLogin7(payload)
	if err != nil {
		return []core.FieldDetail{{Name: "LOGIN7.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
	}
	out := []core.FieldDetail{
		{Name: "LOGIN7.TotalLength", Raw: fmt.Sprintf("%d", l.TotalLength), Value: fmt.Sprintf(core.Tr("总长度 %d 字节", "Total length %d bytes"), l.TotalLength)},
		{Name: "LOGIN7.TDSVersion", Raw: fmt.Sprintf("0x%08X", l.TDSVersion), Value: tdsVersionName(l.TDSVersion)},
		{Name: "LOGIN7.PacketSize", Raw: fmt.Sprintf("%d", l.PacketSize), Value: fmt.Sprintf(core.Tr("协商包大小 %d B", "Packet size %d B"), l.PacketSize)},
		{Name: "LOGIN7.OptionFlags", Raw: fmt.Sprintf("%02X/%02X/%02X/%02X", l.OptionFlags1, l.OptionFlags2, l.TypeFlags, l.OptionFlags3), Value: "Opt1/Opt2/Type/Opt3"},
	}
	if l.HostName != "" {
		out = append(out, core.FieldDetail{Name: "LOGIN7.HostName", Raw: l.HostName, Value: core.Tr("客户端主机名", "Client hostname")})
	}
	out = append(out, core.FieldDetail{Name: "LOGIN7.UserName", Raw: l.UserName, Value: core.Tr("登录用户名", "Login username")})
	// Mandatory password redaction (never print plaintext or obfuscated bytes).
	out = append(out, core.FieldDetail{
		Name:  "LOGIN7.Password",
		Raw:   RedactedPlaceholder,
		Value: core.Tr("密码已强制脱敏（UTF-16LE nibble-swap ^ 0xA5）", "Password forcibly redacted (UTF-16LE nibble-swap ^ 0xA5)"),
	})
	if l.ChangePasswordByteLen > 0 {
		out = append(out, core.FieldDetail{
			Name:  "LOGIN7.ChangePassword",
			Raw:   RedactedPlaceholder,
			Value: core.Tr("修改密码字段已脱敏", "ChangePassword field redacted"),
		})
	}
	if l.AppName != "" {
		out = append(out, core.FieldDetail{Name: "LOGIN7.AppName", Raw: l.AppName, Value: core.Tr("应用名称", "Application name")})
	}
	if l.ServerName != "" {
		out = append(out, core.FieldDetail{Name: "LOGIN7.ServerName", Raw: l.ServerName, Value: core.Tr("目标服务名", "Server name")})
	}
	if l.Database != "" {
		out = append(out, core.FieldDetail{Name: "LOGIN7.Database", Raw: l.Database, Value: core.Tr("初始数据库", "Initial database")})
	}
	if l.CltIntName != "" {
		out = append(out, core.FieldDetail{Name: "LOGIN7.CltIntName", Raw: l.CltIntName, Value: core.Tr("驱动接口名", "Client library name")})
	}
	if l.Language != "" {
		out = append(out, core.FieldDetail{Name: "LOGIN7.Language", Raw: l.Language, Value: core.Tr("语言设置", "Language")})
	}
	if len(l.SSPI) > 0 {
		out = append(out, core.FieldDetail{Name: "LOGIN7.SSPI", Raw: RedactedPlaceholder, Value: fmt.Sprintf(core.Tr("SSPI 令牌已脱敏 (%d B)", "SSPI token redacted (%d B)"), len(l.SSPI))})
	}
	return out
}

func describeSQLBatchPayload(payload []byte) []core.FieldDetail {
	sqlText, hdr, _ := decodeSQLBatch(payload)
	var out []core.FieldDetail
	if hdr.Present {
		out = append(out, core.FieldDetail{
			Name:  "ALL_HEADERS.TotalLen",
			Raw:   fmt.Sprintf("%d B", hdr.TotalLen),
			Value: fmt.Sprintf(core.Tr("TransDescr=0x%X, ReqCnt=%d", "TransDescr=0x%X, ReqCnt=%d"), hdr.TransDescr, hdr.RequestCount),
		})
	}
	out = append(out, core.FieldDetail{
		Name:  "SQL_BATCH.Text",
		Raw:   fmt.Sprintf("%d chars", len([]rune(sqlText))),
		Value: previewText(sqlText, 240),
	})
	return out
}

func describeRPCPayload(payload []byte) []core.FieldDetail {
	req, err := decodeRPCRequest(payload)
	if err != nil {
		return []core.FieldDetail{{Name: "RPC.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
	}
	var out []core.FieldDetail
	if req.Headers.Present {
		out = append(out, core.FieldDetail{
			Name:  "ALL_HEADERS.TotalLen",
			Raw:   fmt.Sprintf("%d B", req.Headers.TotalLen),
			Value: fmt.Sprintf(core.Tr("TransDescr=0x%X, ReqCnt=%d", "TransDescr=0x%X, ReqCnt=%d"), req.Headers.TransDescr, req.Headers.RequestCount),
		})
	}
	out = append(out,
		core.FieldDetail{Name: "RPC.Proc", Raw: rpcProcDisplay(req), Value: core.Tr("存储过程/RPC 目标", "RPC procedure target")},
		core.FieldDetail{Name: "RPC.OptionFlags", Raw: fmt.Sprintf("0x%04X", req.OptionFlags), Value: core.Tr("RPC 选项标志", "RPC option flags")},
	)
	for i, p := range req.Params {
		name := p.Name
		if name == "" {
			name = fmt.Sprintf("param[%d]", i)
		}
		valStr := formatTokenValue(p.Value)
		if p.IsNull {
			valStr = "NULL"
		}
		out = append(out, core.FieldDetail{
			Name:  "RPC.Param." + name,
			Raw:   dataTypeName(p.TypeID),
			Value: previewText(valStr, 140),
		})
	}
	return out
}

func describeTokenStreamPayload(payload []byte) []core.FieldDetail {
	ts, err := parseTokenStream(payload)
	var out []core.FieldDetail
	if err != nil {
		out = append(out, core.FieldDetail{
			Name:  "TOKEN.ParseWarning",
			Raw:   fmt.Sprintf("%d B", len(payload)),
			Value: err.Error(),
		})
	}
	if len(ts.TokenOrder) > 0 {
		names := make([]string, 0, min(len(ts.TokenOrder), 12))
		for i, tk := range ts.TokenOrder {
			if i >= 12 {
				names = append(names, fmt.Sprintf("...(+%d)", len(ts.TokenOrder)-12))
				break
			}
			names = append(names, fmt.Sprintf("%s(0x%02X)", tokenName(tk), tk))
		}
		out = append(out, core.FieldDetail{
			Name:  "TOKEN.Stream",
			Raw:   fmt.Sprintf("%d tokens", len(ts.TokenOrder)),
			Value: strings.Join(names, " -> "),
		})
	}
	for _, ec := range ts.EnvChanges {
		val := fmt.Sprintf("%s -> %s", ec.OldValue, ec.NewValue)
		if ec.Type == EnvSqlCollation {
			val = core.FormatHexBytes(ec.NewBytes)
		} else if ec.Type == EnvResetConnAck {
			val = "ResetConnectionAck"
		}
		out = append(out, core.FieldDetail{
			Name:  "ENVCHANGE." + envChangeTypeName(ec.Type),
			Raw:   fmt.Sprintf("type=%d", ec.Type),
			Value: val,
		})
	}
	if ts.LoginAck != nil {
		out = append(out, core.FieldDetail{
			Name:  "LOGINACK",
			Raw:   fmt.Sprintf("0x%08X", ts.LoginAck.TDSVersion),
			Value: fmt.Sprintf("%s %d.%d.%d", ts.LoginAck.ProgName, ts.LoginAck.ProgVer[0], ts.LoginAck.ProgVer[1], binary.BigEndian.Uint16(ts.LoginAck.ProgVer[2:4])),
		})
	}
	if len(ts.Columns) > 0 {
		var cols []string
		for _, c := range ts.Columns {
			cols = append(cols, fmt.Sprintf("%s:%s", c.Name, dataTypeName(c.TypeID)))
		}
		out = append(out, core.FieldDetail{
			Name:  "COLMETADATA",
			Raw:   fmt.Sprintf("%d cols", len(ts.Columns)),
			Value: previewText(strings.Join(cols, ", "), 220),
		})
	}
	if len(ts.Rows) > 0 {
		var first []string
		for _, v := range ts.Rows[0] {
			first = append(first, formatTokenValue(v))
		}
		out = append(out, core.FieldDetail{
			Name:  "ROW.Count",
			Raw:   fmt.Sprintf("%d", len(ts.Rows)),
			Value: fmt.Sprintf(core.Tr("共 %d 行；首行: [%s]", "%d row(s); first: [%s]"), len(ts.Rows), previewText(strings.Join(first, ", "), 160)),
		})
	}
	if ts.ReturnStatus != nil {
		out = append(out, core.FieldDetail{
			Name:  "RETURNSTATUS",
			Raw:   fmt.Sprintf("%d", *ts.ReturnStatus),
			Value: fmt.Sprintf(core.Tr("返回状态码 %d", "Return status %d"), *ts.ReturnStatus),
		})
	}
	for _, info := range ts.Infos {
		out = append(out, core.FieldDetail{
			Name:  "INFO",
			Raw:   fmt.Sprintf("#%d (cls=%d)", info.Number, info.Class),
			Value: previewText(info.Message, 180),
		})
	}
	for _, er := range ts.Errors {
		out = append(out, core.FieldDetail{
			Name:  "ERROR",
			Raw:   fmt.Sprintf("#%d (cls=%d)", er.Number, er.Class),
			Value: previewText(er.Message, 180),
		})
	}
	for _, d := range ts.Done {
		out = append(out, core.FieldDetail{
			Name:  tokenName(d.TokenID),
			Raw:   fmt.Sprintf("st=0x%04X", d.Status),
			Value: fmt.Sprintf("%s cmd=0x%04X rows=%d", doneStatusDesc(d.Status), d.CurCmd, d.RowCount),
		})
	}
	if len(out) == 0 {
		out = append(out, core.FieldDetail{
			Name:  "TABULAR_RESULT.Payload",
			Raw:   fmt.Sprintf("%d B", len(payload)),
			Value: core.Tr("空 Token 流", "Empty token stream"),
		})
	}
	return out
}

func previewText(s string, maxLen int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen]) + "..."
}
