package iccp

import (
	"fmt"
	"strings"

	"protosim/core"
	"protosim/protocols/mms"
)

// DescribeCOTPExt wraps mms.DescribeCOTP and adds ER (0x70) support.
func DescribeCOTPExt(rawTPKT []byte, pkt mms.COTPPacket) (string, []core.FieldDetail) {
	if pkt.Code == COTPCodeER {
		fields := []core.FieldDetail{
			{Name: "TPKT.Version", Raw: fmt.Sprintf("%02X", rawTPKT[0]), Value: "3 (RFC 1006)"},
			{Name: "TPKT.Length", Raw: mms.FormatHex(rawTPKT[2:4]), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(rawTPKT))},
			{Name: "COTP.TPDU", Raw: "70", Value: "ER (TPDU Error)"},
			{Name: "COTP.DstRef", Raw: fmt.Sprintf("%04X", pkt.DstRef), Value: fmt.Sprintf("%d", pkt.DstRef)},
			{Name: "COTP.Reason", Raw: fmt.Sprintf("%02X", pkt.Reason), Value: fmt.Sprintf("%d", pkt.Reason)},
		}
		return core.Tr("COTP ER 错误帧", "COTP ER Error"), fields
	}
	return mms.DescribeCOTP(rawTPKT, pkt)
}

// DescribeACSEFields appends detailed ACSE fields while strictly redacting authentication passwords.
func DescribeACSEFields(acse ACSEExt, fields *[]core.FieldDetail) {
	apduName := "UNKNOWN"
	switch acse.Tag {
	case mms.ACSEAARQ:
		apduName = "AARQ (0x60)"
	case mms.ACSEAARE:
		apduName = "AARE (0x61)"
	case mms.ACSERLRQ:
		apduName = "RLRQ (0x62)"
	case mms.ACSERLRE:
		apduName = "RLRE (0x63)"
	case mms.ACSEABRT:
		apduName = "ABRT (0x64)"
	}
	*fields = append(*fields, core.FieldDetail{Name: "ACSE.APDU", Raw: fmt.Sprintf("%02X", acse.Tag), Value: apduName})
	if acse.AppContext != "" {
		*fields = append(*fields, core.FieldDetail{Name: "ACSE.AppContext", Raw: "-", Value: acse.AppContext})
	}
	if acse.CalledAPTitle != "" {
		*fields = append(*fields, core.FieldDetail{Name: "ACSE.CalledAPTitle", Raw: "-", Value: acse.CalledAPTitle})
	}
	if acse.HasCalledAE {
		*fields = append(*fields, core.FieldDetail{Name: "ACSE.CalledAEQual", Raw: "-", Value: fmt.Sprintf("%d", acse.CalledAEQual)})
	}
	if acse.CallingAPTitle != "" {
		*fields = append(*fields, core.FieldDetail{Name: "ACSE.CallingAPTitle", Raw: "-", Value: acse.CallingAPTitle})
	}
	if acse.HasCallingAE {
		*fields = append(*fields, core.FieldDetail{Name: "ACSE.CallingAEQual", Raw: "-", Value: fmt.Sprintf("%d", acse.CallingAEQual)})
	}
	if acse.HasResult {
		resText := "accepted (0)"
		if acse.Result != 0 {
			resText = fmt.Sprintf("rejected (%d)", acse.Result)
		}
		*fields = append(*fields, core.FieldDetail{Name: "ACSE.Result", Raw: fmt.Sprintf("%d", acse.Result), Value: resText})
	}
	if acse.HasDiag {
		*fields = append(*fields, core.FieldDetail{Name: "ACSE.Diagnostic", Raw: fmt.Sprintf("%d:%d", acse.DiagSource, acse.Diagnostic), Value: fmt.Sprintf("src=%d diag=%d", acse.DiagSource, acse.Diagnostic)})
	}
	if acse.HasReason {
		*fields = append(*fields, core.FieldDetail{Name: "ACSE.Reason", Raw: fmt.Sprintf("%d", acse.Reason), Value: fmt.Sprintf("%d", acse.Reason)})
	}
	if acse.DirectRef != "" {
		*fields = append(*fields, core.FieldDetail{Name: "ACSE.DirectRef", Raw: "-", Value: acse.DirectRef})
	}
	if acse.HasAuth {
		mech := acse.AuthMechStr
		if mech == "" {
			mech = mms.FormatHex(acse.AuthMechOID)
		}
		*fields = append(*fields,
			core.FieldDetail{Name: "ACSE.AuthPresent", Raw: "true", Value: "true"},
			core.FieldDetail{Name: "ACSE.AuthMechanism", Raw: mech, Value: mech},
			core.FieldDetail{Name: "ACSE.AuthLen", Raw: fmt.Sprintf("%d", acse.AuthLen), Value: fmt.Sprintf("*** (redacted, %d bytes)", acse.AuthLen)},
		)
	}
}

// DescribeICCP builds a full OSI + MMS + TASE.2 frame description with sensitive-field redaction.
func DescribeICCP(mmsPDU []byte, layerNote string, acseOpt *ACSEExt, showIMPayload bool, compat CompatOptions) (summary string, invID *uint32, fc string, fields []core.FieldDetail, isErr bool) {
	if layerNote != "" {
		fields = append(fields, core.FieldDetail{Name: "OSI.Stack", Raw: "-", Value: layerNote})
	}
	if acseOpt != nil {
		DescribeACSEFields(*acseOpt, &fields)
	}
	if len(mmsPDU) == 0 {
		if acseOpt != nil {
			return fmt.Sprintf("ACSE %02X", acseOpt.Tag), nil, "ACSE", fields, acseOpt.Tag == mms.ACSEABRT || (acseOpt.HasResult && acseOpt.Result != 0)
		}
		fields = append(fields, core.FieldDetail{Name: "ICCP.Empty", Raw: "-", Value: "empty"})
		return core.Tr("空 ICCP 帧", "Empty ICCP frame"), nil, "EMPTY", fields, true
	}

	tlv, _, err := mms.DecodeTLV(mmsPDU)
	if err != nil {
		fields = append(fields, core.FieldDetail{Name: "MMS.DecodeError", Raw: "-", Value: err.Error()})
		return core.Tr("MMS BER 解析失败: ", "MMS BER decode failed: ") + err.Error(), nil, "ERR", fields, true
	}
	fields = append(fields, core.FieldDetail{
		Name:  "MMS.PDU",
		Raw:   mms.FormatHex(tlv.TagBytes),
		Value: iccpPDUName(tlv.Number),
	})
	fc = fmt.Sprintf("P%d", tlv.Number)

	switch tlv.Number {
	case mms.PDUInitiateRequest, mms.PDUInitiateResponse:
		det, _ := ParseInitiateDetail(tlv)
		fields = append(fields,
			core.FieldDetail{Name: "MMS.LocalDetail", Raw: "-", Value: fmt.Sprintf("%d B", det.LocalDetail)},
			core.FieldDetail{Name: "MMS.MaxOutstanding", Raw: "-", Value: fmt.Sprintf("%d / %d", det.MaxOutstandingCall, det.MaxOutstandingCalled)},
			core.FieldDetail{Name: "MMS.Version", Raw: "-", Value: fmt.Sprintf("%d", det.Version)},
		)
		if det.ParamCBB != "" {
			fields = append(fields, core.FieldDetail{Name: "MMS.ParamCBB", Raw: "-", Value: TruncStr(det.ParamCBB, 64)})
		}
		if det.ServicesSupported != "" {
			fields = append(fields, core.FieldDetail{Name: "MMS.ServicesSupported", Raw: "-", Value: TruncStr(det.ServicesSupported, 96)})
		}
		if tlv.Number == mms.PDUInitiateRequest {
			return core.Tr("ICCP AARQ + MMS Initiate 请求", "ICCP AARQ + MMS Initiate Request"), nil, "INIT", fields, false
		}
		return core.Tr("ICCP AARE + MMS Initiate 应答", "ICCP AARE + MMS Initiate Response"), nil, "INIT", fields, false

	case mms.PDUInitiateError:
		return core.Tr("ICCP MMS Initiate 错误", "ICCP MMS Initiate Error"), nil, "INIT", fields, true

	case mms.PDUConcludeRequest:
		return core.Tr("ICCP Conclude 请求", "ICCP Conclude Request"), nil, "CONC", fields, false
	case mms.PDUConcludeResponse:
		return core.Tr("ICCP Conclude 应答", "ICCP Conclude Response"), nil, "CONC", fields, false

	case mms.PDUConfirmedRequest, mms.PDUConfirmedResponse:
		dec, err := mms.DecodeConfirmedPDU(tlv)
		if err != nil {
			fields = append(fields, core.FieldDetail{Name: "MMS.DecodeError", Raw: "-", Value: err.Error()})
			return core.Tr("MMS Confirmed PDU 解析失败", "MMS Confirmed PDU decode failed"), nil, fc, fields, true
		}
		id := dec.InvokeID
		invID = &id
		sName := mms.ServiceName(dec.ServiceTag)
		isResp := tlv.Number == mms.PDUConfirmedResponse
		kind := core.Tr("请求", "Request")
		if isResp {
			kind = core.Tr("应答", "Response")
		}
		fc = fmt.Sprintf("%02d", dec.ServiceTag)
		fields = append(fields,
			core.FieldDetail{Name: "MMS.InvokeID", Raw: fmt.Sprintf("%08X", id), Value: fmt.Sprintf("%d", id)},
			core.FieldDetail{Name: "MMS.Service", Raw: mms.FormatHex(dec.ServiceTLV.TagBytes), Value: sName},
		)
		extra := describeICCPService(dec.ServiceTag, dec.ServiceTLV, isResp, showIMPayload, compat, &fields)
		if extra != "" {
			return fmt.Sprintf("%s %s (%s)", sName, kind, extra), invID, fc, fields, false
		}
		return fmt.Sprintf("%s %s", sName, kind), invID, fc, fields, false

	case mms.PDUConfirmedError:
		de, _ := DecodeConfirmedErrorExt(tlv)
		id := de.InvokeID
		invID = &id
		clsLabel := ErrorClassNameExt(de.ErrClass)
		fields = append(fields,
			core.FieldDetail{Name: "MMS.InvokeID", Raw: "-", Value: fmt.Sprintf("%d", id)},
			core.FieldDetail{Name: "MMS.ErrorClass", Raw: fmt.Sprintf("%d", de.ErrClass), Value: clsLabel},
			core.FieldDetail{Name: "MMS.ErrorCode", Raw: fmt.Sprintf("%d", de.ErrCode), Value: fmt.Sprintf("%d", de.ErrCode)},
		)
		if de.HasAddCode {
			fields = append(fields, core.FieldDetail{Name: "MMS.AdditionalCode", Raw: fmt.Sprintf("%d", de.AdditionalCode), Value: fmt.Sprintf("%d", de.AdditionalCode)})
		}
		if de.Desc != "" {
			fields = append(fields, core.FieldDetail{Name: "MMS.Description", Raw: "-", Value: TruncStr(de.Desc, 256)})
		}
		return fmt.Sprintf("Confirmed-Error %s code=%d %s", clsLabel, de.ErrCode, TruncStr(de.Desc, 128)), invID, "ERR", fields, true

	case mms.PDUUnconfirmed:
		// Check InformationReport [0] or EventNotification [2]
		sub, err := mms.DecodeAllTLVs(tlv.Value)
		if err == nil && len(sub) > 0 && sub[0].Match(mms.ClassContext, UnconfEventNotification) {
			ev, derr := DecodeEventNotification(tlv)
			if derr == nil {
				fields = append(fields,
					core.FieldDetail{Name: "ICCP.Control.Action", Raw: "device_action", Value: "EventNotification [2]"},
					core.FieldDetail{Name: "ICCP.Event.Enrollment", Raw: "-", Value: ev.Enrollment.String()},
					core.FieldDetail{Name: "ICCP.Event.Condition", Raw: "-", Value: ev.Condition.String()},
					core.FieldDetail{Name: "ICCP.Event.Severity", Raw: "-", Value: fmt.Sprintf("%d", ev.Severity)},
					core.FieldDetail{Name: "ICCP.Event.TransitionTime", Raw: "-", Value: ev.TransitionTime},
					core.FieldDetail{Name: "ICCP.Event.NotifLost", Raw: "-", Value: fmt.Sprintf("%v", ev.NotificationLost)},
				)
				if ev.HasCurrentState {
					fields = append(fields, core.FieldDetail{Name: "ICCP.Event.CurrentState", Raw: "-", Value: fmt.Sprintf("%d", ev.CurrentState)})
				}
				return fmt.Sprintf("EventNotification (%s -> %s)", ev.Enrollment.String(), ev.Condition.String()), nil, "EVT", fields, false
			}
		}
		ir, err := mms.DecodeInformationReport(tlv)
		if err == nil {
			describeInfoReport(ir, showIMPayload, compat, &fields)
			target := ir.Spec.ListName.String()
			if !ir.Spec.IsListName {
				parts := make([]string, 0, len(ir.Spec.Variables))
				for _, v := range ir.Spec.Variables {
					parts = append(parts, v.String())
				}
				target = strings.Join(parts, ", ")
			}
			return fmt.Sprintf(core.Tr("InformationReport (%s, %d 项)", "InformationReport (%s, %d items)"), TruncStr(target, 96), len(ir.Results)), nil, "RPT", fields, false
		}
		return "MMS Unconfirmed PDU", nil, "UNC", fields, false

	default:
		return iccpPDUName(tlv.Number), nil, fc, fields, tlv.Number == mms.PDUReject
	}
}

func describeICCPService(tag uint32, svcTLV mms.TLV, isResp, showIMPayload bool, compat CompatOptions, fields *[]core.FieldDetail) string {
	switch tag {
	case mms.SvcGetNameList:
		if !isResp {
			cls, sc, dom, _, _ := DecodeGetNameListReqExt(svcTLV)
			*fields = append(*fields,
				core.FieldDetail{Name: "MMS.ObjectClass", Raw: fmt.Sprintf("%d", cls), Value: mms.ObjectClassName(cls)},
				core.FieldDetail{Name: "ICCP.DomainKind", Raw: sc, Value: sc + " " + dom},
			)
			return fmt.Sprintf("%s @ %s:%s", mms.ObjectClassName(cls), sc, dom)
		}
		sub, _ := mms.DecodeAllTLVs(svcTLV.Value)
		cnt := 0
		more := false
		for _, f := range sub {
			if f.Match(mms.ClassContext, 0) {
				ids, _ := mms.DecodeAllTLVs(f.Value)
				cnt = len(ids)
			} else if f.Match(mms.ClassContext, 1) {
				more = mms.DecodeBool(f.Value)
			}
		}
		*fields = append(*fields,
			core.FieldDetail{Name: "MMS.Count", Raw: "-", Value: fmt.Sprintf("%d", cnt)},
			core.FieldDetail{Name: "MMS.MoreFollows", Raw: "-", Value: fmt.Sprintf("%v", more)},
		)
		return fmt.Sprintf("%d items, more=%v", cnt, more)

	case mms.SvcIdentify:
		if isResp {
			sub, _ := mms.DecodeAllTLVs(svcTLV.Value)
			var parts []string
			for _, f := range sub {
				parts = append(parts, TruncStr(string(f.Value), 64))
			}
			*fields = append(*fields, core.FieldDetail{Name: "MMS.Identify", Raw: "-", Value: strings.Join(parts, " / ")})
			return strings.Join(parts, " / ")
		}

	case mms.SvcRead:
		if !isResp {
			sub, _ := mms.DecodeAllTLVs(svcTLV.Value)
			for _, f := range sub {
				if f.Match(mms.ClassContext, 1) {
					vasTLV, _, err := mms.DecodeTLV(f.Value)
					if err == nil {
						if spec, err := mms.DecodeVarAccessSpec(vasTLV); err == nil {
							if spec.IsListName {
								*fields = append(*fields, core.FieldDetail{Name: "ICCP.DSName", Raw: "-", Value: spec.ListName.String()})
								return "DataSet=" + spec.ListName.String()
							}
							if len(spec.Variables) > 0 {
								first := spec.Variables[0]
								describeSpecialName(first, fields)
								if strings.HasSuffix(first.ItemID, "_SBO") {
									*fields = append(*fields, core.FieldDetail{Name: "ICCP.Control.Action", Raw: "select", Value: first.String()})
								} else if strings.HasSuffix(first.ItemID, "_TAG") {
									*fields = append(*fields, core.FieldDetail{Name: "ICCP.Control.Action", Raw: "get_tag", Value: first.String()})
								}
								return first.String()
							}
						}
					}
				}
			}
		} else {
			sub, _ := mms.DecodeAllTLVs(svcTLV.Value)
			for _, f := range sub {
				if f.Match(mms.ClassContext, 1) {
					res, err := mms.DecodeAccessResults(f.Value)
					if err == nil && len(res) > 0 {
						*fields = append(*fields, core.FieldDetail{Name: "MMS.ResultCount", Raw: "-", Value: fmt.Sprintf("%d", len(res))})
						if res[0].OK && res[0].Value != nil {
							describeValueSample(*res[0].Value, compat, fields)
						}
						return fmt.Sprintf("%d results", len(res))
					}
				}
			}
		}

	case mms.SvcWrite:
		if !isResp {
			sub, _ := mms.DecodeAllTLVs(svcTLV.Value)
			if len(sub) >= 2 {
				spec, err := mms.DecodeVarAccessSpec(sub[0])
				if err == nil && len(spec.Variables) > 0 {
					first := spec.Variables[0]
					describeSpecialName(first, fields)
					valTLVs, _ := mms.DecodeAllTLVs(sub[1].Value)
					if len(valTLVs) > 0 {
						if dv, derr := mms.DecodeData(valTLVs[0]); derr == nil {
							describeWriteValue(first, dv, compat, fields)
						}
					}
					return first.String()
				}
			}
		} else {
			sub, _ := mms.DecodeAllTLVs(svcTLV.Value)
			*fields = append(*fields, core.FieldDetail{Name: "MMS.WriteResultCount", Raw: "-", Value: fmt.Sprintf("%d", len(sub))})
			return fmt.Sprintf("%d write results", len(sub))
		}

	case mms.SvcGetVariableAccessAttributes:
		if !isResp {
			if onTLV, _, err := mms.DecodeTLV(svcTLV.Value); err == nil {
				if inner, _, err2 := mms.DecodeTLV(onTLV.Value); err2 == nil {
					if on, err3 := mms.DecodeObjectName(inner); err3 == nil {
						describeSpecialName(on, fields)
						return on.String()
					}
				}
			}
		} else {
			sub, _ := mms.DecodeAllTLVs(svcTLV.Value)
			for _, f := range sub {
				if f.Match(mms.ClassContext, 2) {
					if specTLV, _, err := mms.DecodeTLV(f.Value); err == nil {
						sum := SummarizeTypeSpecTLV(specTLV)
						*fields = append(*fields, core.FieldDetail{Name: "ICCP.TypeSpec", Raw: "-", Value: TruncStr(sum, 256)})
						return TruncStr(sum, 96)
					}
				}
			}
		}

	case mms.SvcDefineNamedVariableList:
		if !isResp {
			if ln, mems, err := CheckDefineNVLNoAltAccess(svcTLV); err == nil {
				names := make([]string, len(mems))
				for i, m := range mems {
					names[i] = m.String()
				}
				*fields = append(*fields,
					core.FieldDetail{Name: "ICCP.DSName", Raw: "-", Value: ln.String()},
					core.FieldDetail{Name: "ICCP.Members", Raw: "-", Value: TruncStr(strings.Join(names, ", "), 256)},
				)
				return ln.String()
			}
		}
	case mms.SvcDeleteNamedVariableList:
		if !isResp {
			return "DeleteDataSet"
		}
	}
	return ""
}

func describeSpecialName(on mms.ObjectName, fields *[]core.FieldDetail) {
	*fields = append(*fields, core.FieldDetail{Name: "ICCP.Object", Raw: on.Scope, Value: on.String()})
	switch on.ItemID {
	case VarTASE2Version, VarLegacyTASE2Version:
		*fields = append(*fields, core.FieldDetail{Name: "ICCP.ObjectCategory", Raw: "TASE2_VERSION", Value: on.ItemID})
	case VarSupportedFeatures:
		*fields = append(*fields, core.FieldDetail{Name: "ICCP.ObjectCategory", Raw: "SUPPORTED_FEATURES", Value: on.ItemID})
	case VarBilateralTableID:
		*fields = append(*fields, core.FieldDetail{Name: "ICCP.ObjectCategory", Raw: "BILATERAL_TABLE", Value: on.ItemID})
	case VarNextDSTransferSet:
		*fields = append(*fields, core.FieldDetail{Name: "ICCP.ObjectCategory", Raw: "TRANSFER_SUPPORT", Value: on.ItemID})
	case VarIMTransferSet:
		*fields = append(*fields, core.FieldDetail{Name: "ICCP.IM.Control", Raw: "IM_Transfer_Set", Value: on.String()})
	}
	if strings.HasPrefix(on.ItemID, "DSTransferSet") {
		*fields = append(*fields, core.FieldDetail{Name: "ICCP.DSTransferSet", Raw: on.DomainID, Value: on.ItemID})
	}
}

func describeWriteValue(on mms.ObjectName, dv mms.DataValue, compat CompatOptions, fields *[]core.FieldDetail) {
	if strings.HasPrefix(on.ItemID, "DSTransferSet") {
		if p, twoF, err := DecodeDSTransferSetDV(dv, compat.TwoFieldDataSetName); err == nil {
			*fields = append(*fields,
				core.FieldDetail{Name: "ICCP.DSName", Raw: fmt.Sprintf("2field=%v", twoF), Value: p.DataSetName.String()},
				core.FieldDetail{Name: "ICCP.StartTime", Raw: fmt.Sprintf("%d", p.StartTime), Value: fmt.Sprintf("%d", p.StartTime)},
				core.FieldDetail{Name: "ICCP.Interval", Raw: fmt.Sprintf("%d", p.Interval), Value: fmt.Sprintf("%ds", p.Interval)},
				core.FieldDetail{Name: "ICCP.TLE", Raw: fmt.Sprintf("%d", p.TLE), Value: fmt.Sprintf("%ds", p.TLE)},
				core.FieldDetail{Name: "ICCP.BufferTime", Raw: fmt.Sprintf("%d", p.BufferTime), Value: fmt.Sprintf("%ds", p.BufferTime)},
				core.FieldDetail{Name: "ICCP.IntegrityCheck", Raw: fmt.Sprintf("%d", p.IntegrityCheck), Value: fmt.Sprintf("%ds", p.IntegrityCheck)},
				core.FieldDetail{Name: "ICCP.DSConditions", Raw: fmt.Sprintf("0x%02X", p.DSConditionsRequested), Value: strings.Join(DSConditionsLabels(p.DSConditionsRequested), ",")},
				core.FieldDetail{Name: "ICCP.BlockData", Raw: fmt.Sprintf("%v", p.BlockData), Value: fmt.Sprintf("%v", p.BlockData)},
				core.FieldDetail{Name: "ICCP.Critical", Raw: fmt.Sprintf("%v", p.Critical), Value: fmt.Sprintf("%v", p.Critical)},
				core.FieldDetail{Name: "ICCP.RBE", Raw: fmt.Sprintf("%v", p.RBE), Value: fmt.Sprintf("%v", p.RBE)},
				core.FieldDetail{Name: "ICCP.AllChangesReported", Raw: fmt.Sprintf("%v", p.AllChangesReported), Value: fmt.Sprintf("%v", p.AllChangesReported)},
				core.FieldDetail{Name: "ICCP.Status", Raw: fmt.Sprintf("%v", p.Status), Value: map[bool]string{true: "START", false: "STOP"}[p.Status]},
				core.FieldDetail{Name: "ICCP.EventCode", Raw: fmt.Sprintf("%d", p.EventCodeRequested), Value: fmt.Sprintf("%d", p.EventCodeRequested)},
			)
			return
		}
	}
	if strings.HasSuffix(on.ItemID, "_TAG") {
		if ts, err := DecodeTagValueDV(dv); err == nil {
			*fields = append(*fields,
				core.FieldDetail{Name: "ICCP.Control.Action", Raw: "set_tag", Value: on.String()},
				core.FieldDetail{Name: "ICCP.Control.TagValue", Raw: fmt.Sprintf("%d", ts.Tag), Value: TagName(ts.Tag)},
				core.FieldDetail{Name: "ICCP.Control.TagState", Raw: fmt.Sprintf("%v", ts.Armed), Value: map[bool]string{true: "armed", false: "idle"}[ts.Armed]},
				core.FieldDetail{Name: "ICCP.Control.TagReason", Raw: "-", Value: TruncStr(ts.Reason, 256)},
			)
			return
		}
	}
	if on.ItemID == VarIMTransferSet && dv.Type == "boolean" {
		*fields = append(*fields, core.FieldDetail{Name: "ICCP.IM.Control", Raw: fmt.Sprintf("%v", dv.BoolVal), Value: map[bool]string{true: "START", false: "STOP"}[dv.BoolVal]})
		return
	}
	*fields = append(*fields, core.FieldDetail{Name: "ICCP.Value", Raw: dv.Type, Value: TruncStr(mms.FormatDataValue(dv), 128)})
}

func describeValueSample(dv mms.DataValue, compat CompatOptions, fields *[]core.FieldDetail) {
	if maj, min, err := DecodeTASE2VersionDV(dv); err == nil && maj >= 1996 {
		*fields = append(*fields, core.FieldDetail{Name: "ICCP.Version", Raw: fmt.Sprintf("%d.%d", maj, min), Value: fmt.Sprintf("{%d, %d}", maj, min)})
		return
	}
	if dv.Type == "bit-string" && len(dv.StrVal) == 12 {
		if _, label, err := DecodeSupportedFeatures(dv); err == nil {
			*fields = append(*fields, core.FieldDetail{Name: "ICCP.SupportedFeatures", Raw: dv.StrVal, Value: label})
			return
		}
	}
	if dv.Type == "bit-string" && len(dv.StrVal) == 8 {
		if b, _, err := BitStringToByte(dv.StrVal); err == nil {
			fl := DecodeDataFlagsByte(b)
			*fields = append(*fields,
				core.FieldDetail{Name: "ICCP.DataFlags", Raw: fmt.Sprintf("0x%02X", b), Value: fl.Summary()},
				core.FieldDetail{Name: "ICCP.Validity", Raw: fmt.Sprintf("%d", fl.Validity), Value: ValidityName(fl.Validity)},
				core.FieldDetail{Name: "ICCP.Source", Raw: fmt.Sprintf("%d", fl.Source), Value: SourceName(fl.Source)},
			)
			return
		}
	}
	if p, _, err := DecodeDSTransferSetDV(dv, compat.TwoFieldDataSetName); err == nil {
		*fields = append(*fields,
			core.FieldDetail{Name: "ICCP.DSName", Raw: "-", Value: p.DataSetName.String()},
			core.FieldDetail{Name: "ICCP.Status", Raw: fmt.Sprintf("%v", p.Status), Value: fmt.Sprintf("%v", p.Status)},
		)
		return
	}
	if ts, err := DecodeTagValueDV(dv); err == nil {
		*fields = append(*fields,
			core.FieldDetail{Name: "ICCP.Control.TagValue", Raw: fmt.Sprintf("%d", ts.Tag), Value: TagName(ts.Tag)},
			core.FieldDetail{Name: "ICCP.Control.TagState", Raw: fmt.Sprintf("%v", ts.Armed), Value: map[bool]string{true: "armed", false: "idle"}[ts.Armed]},
		)
		return
	}
	*fields = append(*fields, core.FieldDetail{Name: "ICCP.Value", Raw: dv.Type, Value: TruncStr(mms.FormatDataValue(dv), 128)})
}

func describeInfoReport(ir mms.DecodedInfoReport, showIMPayload bool, compat CompatOptions, fields *[]core.FieldDetail) {
	if ir.Spec.IsListName {
		*fields = append(*fields, core.FieldDetail{Name: "ICCP.DSName", Raw: "list", Value: ir.Spec.ListName.String()})
	} else {
		names := make([]string, len(ir.Spec.Variables))
		for i, v := range ir.Spec.Variables {
			names[i] = v.String()
		}
		*fields = append(*fields, core.FieldDetail{Name: "ICCP.ReportVars", Raw: "explicit", Value: TruncStr(strings.Join(names, ", "), 256)})
	}
	*fields = append(*fields, core.FieldDetail{Name: "ICCP.ItemCount", Raw: "-", Value: fmt.Sprintf("%d", len(ir.Results))})

	// Detect Block 4 Information Message pair [Info_Mess_Header, Info_Buff_XX]
	if !ir.Spec.IsListName && len(ir.Spec.Variables) >= 2 && ir.Spec.Variables[0].ItemID == VarInfoMessHeader && len(ir.Results) >= 2 {
		if ir.Results[0].OK && ir.Results[0].Value != nil {
			if h, err := DecodeInfoMessHeaderDV(*ir.Results[0].Value); err == nil {
				*fields = append(*fields,
					core.FieldDetail{Name: "ICCP.IM.InfoRef", Raw: fmt.Sprintf("%d", h.InfoRef), Value: fmt.Sprintf("%d", h.InfoRef)},
					core.FieldDetail{Name: "ICCP.IM.LocalRef", Raw: fmt.Sprintf("%d", h.LocalRef), Value: fmt.Sprintf("%d", h.LocalRef)},
					core.FieldDetail{Name: "ICCP.IM.MessageID", Raw: fmt.Sprintf("%d", h.MsgID), Value: fmt.Sprintf("%d", h.MsgID)},
					core.FieldDetail{Name: "ICCP.IM.MessageSize", Raw: fmt.Sprintf("%d", h.MsgSize), Value: fmt.Sprintf("%d", h.MsgSize)},
				)
			}
		}
		capBytes, _ := ParseInfoBuffCapacity(ir.Spec.Variables[1].ItemID)
		*fields = append(*fields, core.FieldDetail{Name: "ICCP.IM.BufferCapacity", Raw: ir.Spec.Variables[1].ItemID, Value: fmt.Sprintf("%d bytes", capBytes)})
		if ir.Results[1].OK && ir.Results[1].Value != nil {
			rawBytes, _ := mms.ParseHexString(ir.Results[1].Value.StrVal)
			if showIMPayload {
				*fields = append(*fields, core.FieldDetail{Name: "ICCP.IM.BufferLength", Raw: fmt.Sprintf("%d", len(rawBytes)), Value: TruncStr(ir.Results[1].Value.StrVal, 256)})
			} else {
				*fields = append(*fields, core.FieldDetail{Name: "ICCP.IM.BufferLength", Raw: fmt.Sprintf("%d", len(rawBytes)), Value: fmt.Sprintf("<redacted %d bytes>", len(rawBytes))})
			}
		}
		return
	}

	// Highlight first data value quality/timestamp metadata if present
	for i, r := range ir.Results {
		if !r.OK || r.Value == nil {
			continue
		}
		if !ir.Spec.IsListName && i < len(ir.Spec.Variables) {
			name := ir.Spec.Variables[i].ItemID
			if name == VarDSConditionsDetect {
				if m, err := DecodeDSConditionsDV(*r.Value); err == nil {
					*fields = append(*fields, core.FieldDetail{Name: "ICCP.DSConditions", Raw: fmt.Sprintf("0x%02X", m), Value: strings.Join(DSConditionsLabels(m), ",")})
				}
				continue
			}
			if name == VarTransferSetName {
				if on, _, err := DecodeTASE2ObjectName(*r.Value, compat.TwoFieldDataSetName); err == nil {
					*fields = append(*fields, core.FieldDetail{Name: "ICCP.DSTransferSet", Raw: "-", Value: on.String()})
				}
				continue
			}
		}
		// Limit field spam on large reports
		if i < 2 {
			describeValueSample(*r.Value, compat, fields)
		}
	}
}

func iccpPDUName(tag uint32) string {
	switch tag {
	case mms.PDUConfirmedRequest:
		return "Confirmed-RequestPDU [0]"
	case mms.PDUConfirmedResponse:
		return "Confirmed-ResponsePDU [1]"
	case mms.PDUConfirmedError:
		return "Confirmed-ErrorPDU [2]"
	case mms.PDUUnconfirmed:
		return "Unconfirmed-PDU [3]"
	case mms.PDUReject:
		return "RejectPDU [4]"
	case mms.PDUInitiateRequest:
		return "Initiate-RequestPDU [8]"
	case mms.PDUInitiateResponse:
		return "Initiate-ResponsePDU [9]"
	case mms.PDUInitiateError:
		return "Initiate-ErrorPDU [10]"
	case mms.PDUConcludeRequest:
		return "Conclude-RequestPDU [11]"
	case mms.PDUConcludeResponse:
		return "Conclude-ResponsePDU [12]"
	default:
		return fmt.Sprintf("MMSpdu[%d]", tag)
	}
}
