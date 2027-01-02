package postgresql

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

// MaskMessageForLog returns a safe hex dump for logging.
// For frontend PasswordMessage ('p'), all password/hash bytes after the 5-byte
// header (and before the trailing NUL terminator, if any) are overwritten with 0x00.
func MaskMessageForLog(msg Message, isFrontend bool) (rawHex string, redacted bool) {
	if len(msg.Raw) == 0 {
		return "", false
	}
	if !isFrontend || msg.Type != MsgPassword {
		return formatHexLimit(msg.Raw), false
	}
	safe := append([]byte(nil), msg.Raw...)
	if len(safe) > 5 {
		end := len(safe)
		if safe[end-1] == 0x00 && end-1 > 5 {
			end--
		}
		for i := 5; i < end; i++ {
			safe[i] = 0x00
			redacted = true
		}
	}
	return formatHexLimit(safe), redacted
}

// DescribeStartupPacket decodes StartupMessage, SSLRequest, GSSENCRequest, or CancelRequest.
func DescribeStartupPacket(sp StartupPacket) []core.FieldDetail {
	length := uint32(len(sp.Raw))
	if len(sp.Raw) >= 4 {
		length = binary.BigEndian.Uint32(sp.Raw[0:4])
	}
	fields := []core.FieldDetail{
		{
			Name:  "PG.Length",
			Raw:   fmt.Sprintf("%d", length),
			Value: fmt.Sprintf(core.Tr("启动包总长度 %d 字节（无类型字节）", "Startup packet length %d bytes (no type byte)"), length),
		},
		{
			Name:  "PG.Code",
			Raw:   fmt.Sprintf("0x%08X", sp.Code),
			Value: startupCodeDesc(sp.Code),
		},
	}
	switch sp.Kind {
	case StartupKindSSLRequest:
		fields = append(fields, core.FieldDetail{
			Name:  "SSLRequest",
			Raw:   "80877103",
			Value: core.Tr("客户端请求升级 SSL/TLS（明文模拟器回复 'N'）", "Client requested SSL/TLS upgrade (plaintext server replies 'N')"),
		})
	case StartupKindGSSENCRequest:
		fields = append(fields, core.FieldDetail{
			Name:  "GSSENCRequest",
			Raw:   "80877104",
			Value: core.Tr("客户端请求 GSSAPI 加密（明文模拟器回复 'N'）", "Client requested GSSAPI encryption (plaintext server replies 'N')"),
		})
	case StartupKindCancelRequest:
		fields = append(fields,
			core.FieldDetail{
				Name:  "Cancel.PID",
				Raw:   fmt.Sprintf("%d", sp.PID),
				Value: core.Tr("目标后端进程 ID", "Target backend PID"),
			},
			core.FieldDetail{
				Name:  "Cancel.SecretKey",
				Raw:   RedactedPlaceholder,
				Value: fmt.Sprintf(core.Tr("取消密钥已脱敏 (%d B)", "Cancel secret key redacted (%d B)"), len(sp.SecretKey)),
			},
		)
	default:
		keys := sp.ParamKeys
		if len(keys) == 0 {
			for k := range sp.Params {
				keys = append(keys, k)
			}
		}
		for _, k := range keys {
			fields = append(fields, core.FieldDetail{
				Name:  "Startup." + k,
				Raw:   sp.Params[k],
				Value: core.Tr("启动参数", "Startup parameter"),
			})
		}
	}
	return fields
}

// DescribeSingleByteReply describes the single-byte response ('N' or 'S') to SSLRequest/GSSENCRequest.
func DescribeSingleByteReply(b byte, reqKind string) []core.FieldDetail {
	meaning := core.Tr("拒绝加密，继续明文协议", "Encryption declined; continue plaintext protocol")
	if b == 'S' {
		meaning = core.Tr("接受加密", "Encryption accepted")
	}
	return []core.FieldDetail{
		{
			Name:  reqKind + ".Reply",
			Raw:   fmt.Sprintf("0x%02X (%q)", b, b),
			Value: meaning,
		},
	}
}

func startupCodeDesc(code uint32) string {
	switch code {
	case ProtoVersion30:
		return core.Tr("PostgreSQL 协议版本 3.0 (196608)", "PostgreSQL protocol v3.0 (196608)")
	case SSLRequestCode:
		return "SSLRequest (80877103)"
	case GSSENCReqCode:
		return "GSSENCRequest (80877104)"
	case CancelReqCode:
		return "CancelRequest (80877102)"
	default:
		return fmt.Sprintf(core.Tr("协议版本 %d.%d", "Protocol version %d.%d"), code>>16, code&0xFFFF)
	}
}

// DescribeMessage decodes a standard PostgreSQL v3 typed message into non-empty FieldDetail rows.
// Frontend PasswordMessage ('p') is unconditionally redacted.
func DescribeMessage(msg Message, isFrontend bool) []core.FieldDetail {
	typeName := backendTypeName(msg.Type)
	if isFrontend {
		typeName = frontendTypeName(msg.Type)
	}
	msgLen := 4 + len(msg.Payload)
	if len(msg.Raw) >= 5 {
		msgLen = int(binary.BigEndian.Uint32(msg.Raw[1:5]))
	}
	fields := []core.FieldDetail{
		{
			Name:  "PG.Type",
			Raw:   fmt.Sprintf("0x%02X (%q)", msg.Type, msg.Type),
			Value: typeName,
		},
		{
			Name:  "PG.Length",
			Raw:   fmt.Sprintf("%d", msgLen),
			Value: fmt.Sprintf(core.Tr("长度含自身 4B（负载 %d B）", "Length incl. self 4B (payload %d B)"), len(msg.Payload)),
		},
	}

	if isFrontend {
		fields = append(fields, describeFrontendPayload(msg.Type, msg.Payload)...)
	} else {
		fields = append(fields, describeBackendPayload(msg.Type, msg.Payload)...)
	}
	return fields
}

func describeFrontendPayload(msgType byte, payload []byte) []core.FieldDetail {
	switch msgType {
	case MsgPassword:
		mode := core.Tr("明文密码已强制脱敏", "Cleartext password forcibly redacted")
		if strings.HasPrefix(DecodePasswordPayload(payload), "md5") {
			mode = core.Tr("MD5 密码摘要已强制脱敏", "MD5 password hash forcibly redacted")
		}
		return []core.FieldDetail{
			{Name: "Password.Value", Raw: RedactedPlaceholder, Value: mode},
		}
	case MsgQuery:
		q, _, _ := DecodeCString(payload)
		return []core.FieldDetail{
			{Name: "Query.SQL", Raw: fmt.Sprintf("%d chars", len([]rune(q))), Value: previewText(q, 240)},
		}
	case MsgParse:
		p, err := DecodeParse(payload)
		if err != nil {
			return []core.FieldDetail{{Name: "Parse.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
		}
		stmt := p.StmtName
		if stmt == "" {
			stmt = "<unnamed>"
		}
		out := []core.FieldDetail{
			{Name: "Parse.Statement", Raw: stmt, Value: core.Tr("目标预备语句名", "Target prepared statement")},
			{Name: "Parse.Query", Raw: fmt.Sprintf("%d chars", len([]rune(p.Query))), Value: previewText(p.Query, 240)},
			{Name: "Parse.ParamCount", Raw: fmt.Sprintf("%d", len(p.ParamOIDs)), Value: core.Tr("预指定参数类型数", "Specified parameter OIDs")},
		}
		if len(p.ParamOIDs) > 0 {
			names := make([]string, len(p.ParamOIDs))
			for i, oid := range p.ParamOIDs {
				names[i] = oidName(oid)
			}
			out = append(out, core.FieldDetail{Name: "Parse.ParamOIDs", Raw: fmt.Sprintf("%d", len(p.ParamOIDs)), Value: strings.Join(names, ", ")})
		}
		return out
	case MsgBind:
		b, err := DecodeBind(payload)
		if err != nil {
			return []core.FieldDetail{{Name: "Bind.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
		}
		portal, stmt := b.PortalName, b.StmtName
		if portal == "" {
			portal = "<unnamed>"
		}
		if stmt == "" {
			stmt = "<unnamed>"
		}
		out := []core.FieldDetail{
			{Name: "Bind.Portal", Raw: portal, Value: core.Tr("目标 Portal 名称", "Destination portal")},
			{Name: "Bind.Statement", Raw: stmt, Value: core.Tr("源预备语句名", "Source prepared statement")},
			{Name: "Bind.ParamCount", Raw: fmt.Sprintf("%d", len(b.Params)), Value: core.Tr("绑定参数个数", "Bound parameter count")},
		}
		for i, p := range b.Params {
			val := "NULL"
			if !p.IsNull {
				if p.Format == FormatBinary {
					val = fmt.Sprintf("bin(%dB): %s", len(p.Data), hex.EncodeToString(p.Data))
				} else {
					val = previewText(string(p.Data), 120)
				}
			}
			out = append(out, core.FieldDetail{
				Name:  fmt.Sprintf("Bind.Param[%d]", i+1),
				Raw:   fmt.Sprintf("fmt=%d", p.Format),
				Value: val,
			})
		}
		if len(b.ResultFmts) > 0 {
			fmts := make([]string, len(b.ResultFmts))
			for i, f := range b.ResultFmts {
				fmts[i] = fmt.Sprintf("%d", f)
			}
			out = append(out, core.FieldDetail{Name: "Bind.ResultFormats", Raw: fmt.Sprintf("%d", len(b.ResultFmts)), Value: strings.Join(fmts, ",")})
		}
		return out
	case MsgDescribe:
		d, err := DecodeDescribe(payload)
		if err != nil {
			return []core.FieldDetail{{Name: "Describe.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
		}
		kind := core.Tr("预备语句 (Statement)", "Prepared statement")
		if d.Target == 'P' {
			kind = "Portal"
		}
		name := d.Name
		if name == "" {
			name = "<unnamed>"
		}
		return []core.FieldDetail{
			{Name: "Describe.Target", Raw: string(d.Target), Value: kind},
			{Name: "Describe.Name", Raw: name, Value: core.Tr("目标对象名称", "Target object name")},
		}
	case MsgExecute:
		e, err := DecodeExecute(payload)
		if err != nil {
			return []core.FieldDetail{{Name: "Execute.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
		}
		portal := e.PortalName
		if portal == "" {
			portal = "<unnamed>"
		}
		limitDesc := core.Tr("0 (不限行数)", "0 (unlimited)")
		if e.MaxRows > 0 {
			limitDesc = fmt.Sprintf("%d", e.MaxRows)
		}
		return []core.FieldDetail{
			{Name: "Execute.Portal", Raw: portal, Value: core.Tr("执行 Portal 名称", "Portal to execute")},
			{Name: "Execute.MaxRows", Raw: fmt.Sprintf("%d", e.MaxRows), Value: limitDesc},
		}
	case MsgClose:
		c, err := DecodeClose(payload)
		if err != nil {
			return []core.FieldDetail{{Name: "Close.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
		}
		name := c.Name
		if name == "" {
			name = "<unnamed>"
		}
		return []core.FieldDetail{
			{Name: "Close.Target", Raw: string(c.Target), Value: core.Tr("'S'=语句 / 'P'=Portal", "'S'=statement / 'P'=portal")},
			{Name: "Close.Name", Raw: name, Value: core.Tr("待关闭对象", "Object to close")},
		}
	case MsgSync:
		return []core.FieldDetail{{Name: "Sync", Raw: "-", Value: core.Tr("扩展查询同步点（结束隐式事务并返回 ReadyForQuery）", "Extended query sync point (ends implicit tx & sends ReadyForQuery)")}}
	case MsgFlush:
		return []core.FieldDetail{{Name: "Flush", Raw: "-", Value: core.Tr("请求服务端立即刷新输出缓冲区", "Flush backend output buffer")}}
	case MsgTerminate:
		return []core.FieldDetail{{Name: "Terminate", Raw: "-", Value: core.Tr("客户端正常关闭会话", "Client gracefully terminates session")}}
	default:
		return []core.FieldDetail{{Name: "Frontend.Payload", Raw: fmt.Sprintf("%d B", len(payload)), Value: formatHexLimit(payload)}}
	}
}

func describeBackendPayload(msgType byte, payload []byte) []core.FieldDetail {
	switch msgType {
	case MsgAuth:
		code, salt, hasSalt, err := DecodeAuthPayload(payload)
		if err != nil {
			return []core.FieldDetail{{Name: "Auth.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
		}
		out := []core.FieldDetail{
			{Name: "Auth.Method", Raw: fmt.Sprintf("%d", code), Value: authCodeName(code)},
		}
		if hasSalt {
			out = append(out, core.FieldDetail{
				Name:  "Auth.Salt",
				Raw:   core.FormatHexBytes(salt[:]),
				Value: core.Tr("4 字节随机 MD5 盐值", "4-byte random MD5 salt"),
			})
		}
		return out
	case MsgParamStatus:
		k, v, err := DecodeParameterStatus(payload)
		if err != nil {
			return []core.FieldDetail{{Name: "ParamStatus.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
		}
		return []core.FieldDetail{
			{Name: "Param.Name", Raw: k, Value: core.Tr("运行时参数名", "Runtime parameter name")},
			{Name: "Param.Value", Raw: v, Value: core.Tr("当前参数值", "Current parameter value")},
		}
	case MsgBackendKeyData:
		pid, key, err := DecodeBackendKeyData(payload)
		if err != nil {
			return []core.FieldDetail{{Name: "BackendKey.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
		}
		return []core.FieldDetail{
			{Name: "BackendKey.PID", Raw: fmt.Sprintf("%d", pid), Value: core.Tr("后端进程 ID", "Backend process ID")},
			{Name: "BackendKey.SecretKey", Raw: RedactedPlaceholder, Value: fmt.Sprintf(core.Tr("取消密钥已脱敏 (%d B)", "Cancel secret key redacted (%d B)"), len(key))},
		}
	case MsgReadyForQuery:
		var st byte
		if len(payload) > 0 {
			st = payload[0]
		}
		return []core.FieldDetail{
			{Name: "Ready.TxStatus", Raw: fmt.Sprintf("0x%02X (%q)", st, st), Value: txStatusDesc(st)},
		}
	case MsgRowDescription:
		cols, err := DecodeRowDescription(payload)
		if err != nil {
			return []core.FieldDetail{{Name: "RowDesc.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
		}
		names := make([]string, len(cols))
		for i, c := range cols {
			names[i] = fmt.Sprintf("%s:%s(oid=%d)", c.Name, oidName(c.TypeOID), c.TypeOID)
		}
		return []core.FieldDetail{
			{Name: "RowDesc.Count", Raw: fmt.Sprintf("%d", len(cols)), Value: previewText(strings.Join(names, ", "), 240)},
		}
	case MsgDataRow:
		cells, err := DecodeDataRow(payload)
		if err != nil {
			return []core.FieldDetail{{Name: "DataRow.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
		}
		vals := make([]string, len(cells))
		for i, c := range cells {
			if c.IsNull {
				vals[i] = "NULL"
			} else {
				vals[i] = previewText(string(c.Data), 60)
			}
		}
		return []core.FieldDetail{
			{Name: "DataRow.Cols", Raw: fmt.Sprintf("%d", len(cells)), Value: previewText(strings.Join(vals, " | "), 240)},
		}
	case MsgCommandComplete:
		tag, _, _ := DecodeCString(payload)
		return []core.FieldDetail{
			{Name: "CommandComplete.Tag", Raw: tag, Value: core.Tr("命令完成标签", "Command completion tag")},
		}
	case MsgEmptyQuery:
		return []core.FieldDetail{{Name: "EmptyQuery", Raw: "-", Value: core.Tr("空查询响应（替代 CommandComplete）", "Empty query response (replaces CommandComplete)")}}
	case MsgParseComplete:
		return []core.FieldDetail{{Name: "ParseComplete", Raw: "-", Value: core.Tr("Parse 解析完成", "Prepared statement parsed")}}
	case MsgBindComplete:
		return []core.FieldDetail{{Name: "BindComplete", Raw: "-", Value: core.Tr("Bind 参数绑定完成", "Portal bound successfully")}}
	case MsgCloseComplete:
		return []core.FieldDetail{{Name: "CloseComplete", Raw: "-", Value: core.Tr("Close 关闭完成", "Statement/portal closed")}}
	case MsgNoData:
		return []core.FieldDetail{{Name: "NoData", Raw: "-", Value: core.Tr("该语句不返回结果行", "Statement returns no rows")}}
	case MsgPortalSuspended:
		return []core.FieldDetail{{Name: "PortalSuspended", Raw: "-", Value: core.Tr("达到 Execute maxRows 上限，Portal 已暂停", "Execute maxRows reached; portal suspended")}}
	case MsgParamDesc:
		oids, err := DecodeParameterDescription(payload)
		if err != nil {
			return []core.FieldDetail{{Name: "ParamDesc.Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: err.Error()}}
		}
		names := make([]string, len(oids))
		for i, oid := range oids {
			names[i] = oidName(oid)
		}
		return []core.FieldDetail{
			{Name: "ParamDesc.Count", Raw: fmt.Sprintf("%d", len(oids)), Value: previewText(strings.Join(names, ", "), 220)},
		}
	case MsgErrorResponse, MsgNoticeResponse:
		pe := DecodeErrorNotice(payload)
		out := make([]core.FieldDetail, 0, len(pe.Fields))
		for _, f := range pe.Fields {
			out = append(out, core.FieldDetail{
				Name:  errorFieldName(f.Code),
				Raw:   string(f.Code),
				Value: previewText(f.Value, 220),
			})
		}
		if len(out) == 0 {
			out = append(out, core.FieldDetail{Name: "Response.Empty", Raw: "-", Value: core.Tr("空错误/通知响应", "Empty error/notice response")})
		}
		return out
	default:
		return []core.FieldDetail{{Name: "Backend.Payload", Raw: fmt.Sprintf("%d B", len(payload)), Value: formatHexLimit(payload)}}
	}
}
