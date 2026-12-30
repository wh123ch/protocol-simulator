package ldap

import (
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

func fmtHexPreview(b []byte) string {
	if len(b) > 64 {
		return strings.ToUpper(hex.EncodeToString(b[:64])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func isSensitiveAttr(name string) bool {
	return strings.EqualFold(strings.TrimSpace(name), "userPassword")
}

func maskAttrValue(attr, val string) string {
	if isSensitiveAttr(attr) && val != "" {
		return core.Tr("****** (已脱敏)", "****** (redacted)")
	}
	return val
}

// RedactLDAPMessageHex returns an uppercase hex string of raw with sensitive
// credentials (Simple Bind password, userPassword attribute values) overwritten with 0x2A ('*').
func RedactLDAPMessageHex(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	cp := append([]byte(nil), raw...)
	if root, _, err := DecodeBER(raw); err == nil && len(root.Children) >= 2 {
		op := root.Children[1]
		if op.Class == ClassApplication {
			switch op.Tag {
			case OpBindRequest:
				if len(op.Children) >= 3 && op.Children[2].Class == ClassContext && op.Children[2].Tag == AuthSimple {
					maskRange(cp, op.Children[2].ValOffset, op.Children[2].ValLen)
				}
			case OpAddRequest:
				if len(op.Children) >= 2 {
					for _, a := range op.Children[1].Children {
						maskSensitivePartialAttr(cp, a)
					}
				}
			case OpModifyRequest:
				if len(op.Children) >= 2 {
					for _, ch := range op.Children[1].Children {
						if len(ch.Children) >= 2 {
							maskSensitivePartialAttr(cp, ch.Children[1])
						}
					}
				}
			case OpSearchResultEntry:
				if len(op.Children) >= 2 {
					for _, a := range op.Children[1].Children {
						maskSensitivePartialAttr(cp, a)
					}
				}
			case OpCompareRequest:
				if len(op.Children) >= 2 && len(op.Children[1].Children) >= 2 {
					ava := op.Children[1]
					if isSensitiveAttr(string(ava.Children[0].Bytes)) {
						maskRange(cp, ava.Children[1].ValOffset, ava.Children[1].ValLen)
					}
				}
			}
		}
	}
	return strings.ToUpper(hex.EncodeToString(cp))
}

func maskSensitivePartialAttr(buf []byte, pa BERNode) {
	if len(pa.Children) < 2 {
		return
	}
	if !isSensitiveAttr(string(pa.Children[0].Bytes)) {
		return
	}
	for _, v := range pa.Children[1].Children {
		maskRange(buf, v.ValOffset, v.ValLen)
	}
}

func maskRange(buf []byte, off, length int) {
	if off < 0 || length <= 0 || off+length > len(buf) {
		return
	}
	for i := off; i < off+length; i++ {
		buf[i] = '*'
	}
}

// DescribeLDAPMessage is a pure parser turning any raw LDAPv3 BER frame (including
// short/malformed packets) into rich, non-empty FieldDetail entries with sensitive
// passwords masked.
func DescribeLDAPMessage(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) < 2 {
		return fmt.Sprintf(core.Tr("LDAP 异常短帧 (%dB)", "LDAP abnormally short frame (%dB)"), len(raw)), "ERR", []core.FieldDetail{
			{Name: "LDAP.Raw", Raw: fmtHexPreview(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "LDAP.Error", Raw: "SHORT", Value: core.Tr("报文长度不足 2 字节 BER 头", "Frame shorter than 2-byte BER header")},
		}, true
	}

	msg, err := DecodeMessage(raw)
	if err != nil {
		return core.Tr("LDAP BER 解析失败: ", "LDAP BER decode failed: ") + err.Error(), "ERR", []core.FieldDetail{
			{Name: "LDAP.Raw", Raw: fmtHexPreview(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "LDAP.Error", Raw: "BER_ERROR", Value: err.Error()},
		}, true
	}

	opName := OpName(msg.OpTag)
	fields = []core.FieldDetail{
		{Name: "LDAPMessage.MessageID", Raw: fmt.Sprintf("%d", msg.MessageID), Value: msgIDLabel(msg.MessageID)},
		{Name: "LDAPMessage.ProtocolOp", Raw: fmt.Sprintf("[APPLICATION %d]", msg.OpTag), Value: opName},
	}

	switch msg.OpTag {
	case OpBindRequest:
		br := msg.BindReq
		fc = "BIND"
		fields = append(fields,
			core.FieldDetail{Name: "BindRequest.Version", Raw: fmt.Sprintf("%d", br.Version), Value: fmt.Sprintf("LDAPv%d", br.Version)},
			core.FieldDetail{Name: "BindRequest.Name", Raw: br.Name, Value: emptyLabel(br.Name, core.Tr("(匿名)", "(anonymous)"))},
		)
		if br.AuthKind == AuthSimple {
			if br.Name == "" && br.SimplePassword == "" {
				fields = append(fields, core.FieldDetail{Name: "BindRequest.Auth", Raw: "[0] simple (0B)", Value: core.Tr("匿名绑定 (Anonymous)", "Anonymous bind")})
				summary = fmt.Sprintf(core.Tr("#%d BindRequest 匿名绑定", "#%d BindRequest anonymous bind"), msg.MessageID)
			} else if br.SimplePassword == "" {
				fields = append(fields, core.FieldDetail{Name: "BindRequest.Auth", Raw: "[0] simple (0B)", Value: core.Tr("未认证绑定 (Unauthenticated)", "Unauthenticated bind")})
				summary = fmt.Sprintf(core.Tr("#%d BindRequest 未认证 DN=%s", "#%d BindRequest unauthenticated DN=%s"), msg.MessageID, br.Name)
			} else {
				fields = append(fields, core.FieldDetail{Name: "BindRequest.SimplePassword", Raw: core.Tr("****** (已脱敏)", "****** (redacted)"), Value: fmt.Sprintf(core.Tr("Simple 密码已脱敏 (%dB)", "Simple password redacted (%dB)"), len(br.SimplePassword))})
				summary = fmt.Sprintf(core.Tr("#%d BindRequest Simple DN=%s 密码=******", "#%d BindRequest Simple DN=%s password=******"), msg.MessageID, br.Name)
			}
		} else if br.AuthKind == AuthSASL {
			fields = append(fields, core.FieldDetail{Name: "BindRequest.SASLMechanism", Raw: br.SASLMechanism, Value: br.SASLMechanism})
			if br.HasSASLCreds {
				fields = append(fields, core.FieldDetail{Name: "BindRequest.SASLCreds", Raw: core.Tr("****** (已脱敏)", "****** (redacted)"), Value: fmt.Sprintf(core.Tr("SASL 凭证 (%dB)", "SASL credentials (%dB)"), len(br.SASLCreds))})
			}
			summary = fmt.Sprintf("#%d BindRequest SASL(%s)", msg.MessageID, br.SASLMechanism)
		} else {
			fields = append(fields, core.FieldDetail{Name: "BindRequest.Auth", Raw: fmt.Sprintf("[%d]", br.AuthKind), Value: core.Tr("未知认证选择", "Unknown auth choice")})
			summary = fmt.Sprintf(core.Tr("#%d BindRequest 未知认证 [%d]", "#%d BindRequest unknown auth [%d]"), msg.MessageID, br.AuthKind)
		}

	case OpBindResponse:
		fc = "BIND_RES"
		fields, isErr = appendResultFields(fields, "BindResponse", msg.BindResp.LDAPResult)
		if msg.BindResp.HasServerSASLCreds {
			fields = append(fields, core.FieldDetail{Name: "BindResponse.ServerSASLCreds", Raw: fmtHexPreview(msg.BindResp.ServerSASLCreds), Value: fmt.Sprintf("%dB", len(msg.BindResp.ServerSASLCreds))})
		}
		summary = fmt.Sprintf("#%d BindResponse %s", msg.MessageID, ResultCodeText(msg.BindResp.ResultCode))

	case OpUnbindRequest:
		fc = "UNBIND"
		fields = append(fields, core.FieldDetail{Name: "UnbindRequest", Raw: "NULL", Value: core.Tr("优雅结束 LDAP 会话", "Gracefully terminate LDAP session")})
		summary = fmt.Sprintf("#%d UnbindRequest", msg.MessageID)

	case OpSearchRequest:
		sr := msg.SearchReq
		fc = "SEARCH"
		fStr := sr.Filter.Format()
		attrs := strings.Join(sr.Attributes, ", ")
		if attrs == "" {
			attrs = core.Tr("(全部用户属性)", "(all user attributes)")
		}
		fields = append(fields,
			core.FieldDetail{Name: "SearchRequest.BaseObject", Raw: sr.BaseObject, Value: emptyLabel(sr.BaseObject, "(RootDSE)")},
			core.FieldDetail{Name: "SearchRequest.Scope", Raw: fmt.Sprintf("%d", sr.Scope), Value: ScopeName(sr.Scope)},
			core.FieldDetail{Name: "SearchRequest.DerefAliases", Raw: fmt.Sprintf("%d", sr.DerefAliases), Value: DerefName(sr.DerefAliases)},
			core.FieldDetail{Name: "SearchRequest.SizeLimit", Raw: fmt.Sprintf("%d", sr.SizeLimit), Value: limitLabel(sr.SizeLimit)},
			core.FieldDetail{Name: "SearchRequest.TimeLimit", Raw: fmt.Sprintf("%d", sr.TimeLimit), Value: limitLabel(sr.TimeLimit)},
			core.FieldDetail{Name: "SearchRequest.TypesOnly", Raw: fmt.Sprintf("%v", sr.TypesOnly), Value: fmt.Sprintf("%v", sr.TypesOnly)},
			core.FieldDetail{Name: "SearchRequest.Filter", Raw: fStr, Value: fStr},
			core.FieldDetail{Name: "SearchRequest.Attributes", Raw: attrs, Value: fmt.Sprintf(core.Tr("%d 项", "%d items"), len(sr.Attributes))},
		)
		baseLabel := sr.BaseObject
		if baseLabel == "" {
			baseLabel = "<RootDSE>"
		}
		summary = fmt.Sprintf("#%d Search %s scope=%s filter=%s", msg.MessageID, baseLabel, ScopeName(sr.Scope), fStr)

	case OpSearchResultEntry:
		se := msg.SearchEntry
		fc = "ENTRY"
		fields = append(fields,
			core.FieldDetail{Name: "SearchResultEntry.ObjectName", Raw: se.ObjectName, Value: emptyLabel(se.ObjectName, "<RootDSE>")},
			core.FieldDetail{Name: "SearchResultEntry.AttrCount", Raw: fmt.Sprintf("%d", len(se.Attributes)), Value: fmt.Sprintf(core.Tr("%d 个属性", "%d attributes"), len(se.Attributes))},
		)
		for _, pa := range se.Attributes {
			vals := make([]string, 0, len(pa.Values))
			for _, v := range pa.Values {
				vals = append(vals, maskAttrValue(pa.Type, v))
			}
			fields = append(fields, core.FieldDetail{
				Name:  "Attr." + pa.Type,
				Raw:   strings.Join(vals, "; "),
				Value: fmt.Sprintf(core.Tr("%d 值", "%d values"), len(pa.Values)),
			})
		}
		summary = fmt.Sprintf("#%d SearchResultEntry %s (%d attrs)", msg.MessageID, emptyLabel(se.ObjectName, "<RootDSE>"), len(se.Attributes))

	case OpSearchResultDone:
		fc = "SEARCH_DONE"
		fields, isErr = appendResultFields(fields, "SearchResultDone", *msg.SearchDone)
		summary = fmt.Sprintf("#%d SearchResultDone %s", msg.MessageID, ResultCodeText(msg.SearchDone.ResultCode))

	case OpSearchResultReference:
		fc = "SEARCH_REF"
		for i, u := range msg.SearchRef {
			fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("Referral[%d]", i), Raw: u, Value: u})
		}
		summary = fmt.Sprintf("#%d SearchResultReference (%d URIs)", msg.MessageID, len(msg.SearchRef))

	case OpModifyRequest:
		mr := msg.ModifyReq
		fc = "MODIFY"
		fields = append(fields, core.FieldDetail{Name: "ModifyRequest.Object", Raw: mr.Object, Value: mr.Object})
		for i, c := range mr.Changes {
			vals := make([]string, 0, len(c.Values))
			for _, v := range c.Values {
				vals = append(vals, maskAttrValue(c.Type, v))
			}
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("Change[%d].%s", i, c.Type),
				Raw:   ModifyOpName(c.Operation),
				Value: strings.Join(vals, "; "),
			})
		}
		summary = fmt.Sprintf("#%d ModifyRequest %s (%d changes)", msg.MessageID, mr.Object, len(mr.Changes))

	case OpModifyResponse:
		fc = "MODIFY_RES"
		fields, isErr = appendResultFields(fields, "ModifyResponse", *msg.ModifyResp)
		summary = fmt.Sprintf("#%d ModifyResponse %s", msg.MessageID, ResultCodeText(msg.ModifyResp.ResultCode))

	case OpAddRequest:
		ar := msg.AddReq
		fc = "ADD"
		fields = append(fields, core.FieldDetail{Name: "AddRequest.Entry", Raw: ar.Entry, Value: ar.Entry})
		for _, a := range ar.Attributes {
			vals := make([]string, 0, len(a.Values))
			for _, v := range a.Values {
				vals = append(vals, maskAttrValue(a.Type, v))
			}
			fields = append(fields, core.FieldDetail{
				Name:  "Attr." + a.Type,
				Raw:   strings.Join(vals, "; "),
				Value: fmt.Sprintf(core.Tr("%d 值", "%d values"), len(a.Values)),
			})
		}
		summary = fmt.Sprintf("#%d AddRequest %s (%d attrs)", msg.MessageID, ar.Entry, len(ar.Attributes))

	case OpAddResponse:
		fc = "ADD_RES"
		fields, isErr = appendResultFields(fields, "AddResponse", *msg.AddResp)
		summary = fmt.Sprintf("#%d AddResponse %s", msg.MessageID, ResultCodeText(msg.AddResp.ResultCode))

	case OpDelRequest:
		fc = "DELETE"
		fields = append(fields, core.FieldDetail{Name: "DelRequest.DN", Raw: msg.DelDN, Value: msg.DelDN})
		summary = fmt.Sprintf("#%d DelRequest %s", msg.MessageID, msg.DelDN)

	case OpDelResponse:
		fc = "DELETE_RES"
		fields, isErr = appendResultFields(fields, "DelResponse", *msg.DelResp)
		summary = fmt.Sprintf("#%d DelResponse %s", msg.MessageID, ResultCodeText(msg.DelResp.ResultCode))

	case OpModifyDNRequest:
		req := msg.ModDNReq
		fc = "MODDN"
		fields = append(fields,
			core.FieldDetail{Name: "ModifyDN.Entry", Raw: req.Entry, Value: req.Entry},
			core.FieldDetail{Name: "ModifyDN.NewRDN", Raw: req.NewRDN, Value: req.NewRDN},
			core.FieldDetail{Name: "ModifyDN.DeleteOldRDN", Raw: fmt.Sprintf("%v", req.DeleteOldRDN), Value: fmt.Sprintf("%v", req.DeleteOldRDN)},
		)
		if req.HasSuperior {
			fields = append(fields, core.FieldDetail{Name: "ModifyDN.NewSuperior", Raw: req.NewSuperior, Value: req.NewSuperior})
		}
		summary = fmt.Sprintf("#%d ModifyDN %s -> %s", msg.MessageID, req.Entry, req.NewRDN)

	case OpModifyDNResponse:
		fc = "MODDN_RES"
		fields, isErr = appendResultFields(fields, "ModifyDNResponse", *msg.ModDNResp)
		summary = fmt.Sprintf("#%d ModifyDNResponse %s", msg.MessageID, ResultCodeText(msg.ModDNResp.ResultCode))

	case OpCompareRequest:
		cr := msg.CompareReq
		fc = "COMPARE"
		val := maskAttrValue(cr.AVA.Attr, cr.AVA.Value)
		fields = append(fields,
			core.FieldDetail{Name: "Compare.Entry", Raw: cr.Entry, Value: cr.Entry},
			core.FieldDetail{Name: "Compare.Attribute", Raw: cr.AVA.Attr, Value: cr.AVA.Attr},
			core.FieldDetail{Name: "Compare.Value", Raw: val, Value: val},
		)
		summary = fmt.Sprintf("#%d Compare %s %s=%s", msg.MessageID, cr.Entry, cr.AVA.Attr, val)

	case OpCompareResponse:
		fc = "COMPARE_RES"
		fields, isErr = appendResultFields(fields, "CompareResponse", *msg.CompareResp)
		summary = fmt.Sprintf("#%d CompareResponse %s", msg.MessageID, ResultCodeText(msg.CompareResp.ResultCode))

	case OpAbandonRequest:
		fc = "ABANDON"
		fields = append(fields, core.FieldDetail{Name: "AbandonRequest.TargetMessageID", Raw: fmt.Sprintf("%d", msg.AbandonID), Value: fmt.Sprintf(core.Tr("取消消息 #%d", "Cancel message #%d"), msg.AbandonID)})
		summary = fmt.Sprintf("#%d AbandonRequest target=#%d", msg.MessageID, msg.AbandonID)

	case OpExtendedRequest:
		er := msg.ExtendedReq
		fc = "EXT"
		label := oidLabel(er.Name)
		fields = append(fields, core.FieldDetail{Name: "ExtendedRequest.Name", Raw: er.Name, Value: label})
		if er.HasValue {
			fields = append(fields, core.FieldDetail{Name: "ExtendedRequest.Value", Raw: fmtHexPreview(er.Value), Value: fmt.Sprintf("%dB", len(er.Value))})
		}
		summary = fmt.Sprintf("#%d ExtendedRequest %s", msg.MessageID, label)

	case OpExtendedResponse:
		er := msg.ExtendedResp
		fc = "EXT_RES"
		fields, isErr = appendResultFields(fields, "ExtendedResponse", er.LDAPResult)
		if er.Name != "" {
			fields = append(fields, core.FieldDetail{Name: "ExtendedResponse.Name", Raw: er.Name, Value: oidLabel(er.Name)})
		}
		if er.HasValue {
			val := string(er.Value)
			if er.Name == OIDWhoAmI {
				fields = append(fields, core.FieldDetail{Name: "ExtendedResponse.AuthzID", Raw: val, Value: emptyLabel(val, core.Tr("(匿名)", "(anonymous)"))})
			} else {
				fields = append(fields, core.FieldDetail{Name: "ExtendedResponse.Value", Raw: fmtHexPreview(er.Value), Value: fmt.Sprintf("%dB", len(er.Value))})
			}
		}
		if msg.MessageID == 0 && er.Name == OIDNoticeOfDisconnection {
			fc = "NOTICE_DISC"
			summary = fmt.Sprintf("Unsolicited NoticeOfDisconnection: %s", ResultCodeText(er.ResultCode))
		} else {
			summary = fmt.Sprintf("#%d ExtendedResponse %s %s", msg.MessageID, oidLabel(er.Name), ResultCodeText(er.ResultCode))
		}

	case OpIntermediateResponse:
		ir := msg.InterResp
		fc = "INTER"
		if ir.Name != "" {
			fields = append(fields, core.FieldDetail{Name: "IntermediateResponse.Name", Raw: ir.Name, Value: oidLabel(ir.Name)})
		}
		if ir.HasValue {
			fields = append(fields, core.FieldDetail{Name: "IntermediateResponse.Value", Raw: fmtHexPreview(ir.Value), Value: fmt.Sprintf("%dB", len(ir.Value))})
		}
		summary = fmt.Sprintf("#%d IntermediateResponse %s", msg.MessageID, oidLabel(ir.Name))

	default:
		fc = "ERR"
		isErr = true
		summary = fmt.Sprintf("#%d %s", msg.MessageID, opName)
	}

	for i, c := range msg.Controls {
		fields = append(fields, core.FieldDetail{
			Name:  fmt.Sprintf("Control[%d]", i),
			Raw:   c.Type,
			Value: fmt.Sprintf("critical=%v len=%dB", c.Criticality, len(c.Value)),
		})
	}
	return summary, fc, fields, isErr
}

func appendResultFields(fields []core.FieldDetail, prefix string, r LDAPResult) ([]core.FieldDetail, bool) {
	isErr := !IsNonErrorResult(r.ResultCode)
	fields = append(fields, core.FieldDetail{
		Name:  prefix + ".ResultCode",
		Raw:   fmt.Sprintf("%d", r.ResultCode),
		Value: ResultCodeText(r.ResultCode),
	})
	if r.MatchedDN != "" {
		fields = append(fields, core.FieldDetail{Name: prefix + ".MatchedDN", Raw: r.MatchedDN, Value: r.MatchedDN})
	}
	if r.DiagnosticMessage != "" {
		fields = append(fields, core.FieldDetail{Name: prefix + ".DiagnosticMessage", Raw: r.DiagnosticMessage, Value: r.DiagnosticMessage})
	}
	for i, u := range r.Referrals {
		fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("%s.Referral[%d]", prefix, i), Raw: u, Value: u})
	}
	return fields, isErr
}

func msgIDLabel(id int) string {
	if id == 0 {
		return core.Tr("0 (非请求通知 / Unsolicited)", "0 (Unsolicited notification)")
	}
	return fmt.Sprintf("%d", id)
}

func emptyLabel(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func limitLabel(v int) string {
	if v == 0 {
		return core.Tr("0 (无限制)", "0 (unlimited)")
	}
	return fmt.Sprintf("%d", v)
}

func oidLabel(oid string) string {
	switch oid {
	case OIDStartTLS:
		return "StartTLS (" + oid + ")"
	case OIDWhoAmI:
		return "WhoAmI (" + oid + ")"
	case OIDNoticeOfDisconnection:
		return "NoticeOfDisconnection (" + oid + ")"
	case "":
		return core.Tr("(无 OID)", "(no OID)")
	default:
		return oid
	}
}
