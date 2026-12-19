package mms

import (
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeCOTP builds a concise summary and field breakdown for a TPKT+COTP frame.
func DescribeCOTP(rawTPKT []byte, pkt COTPPacket) (string, []core.FieldDetail) {
	fields := []core.FieldDetail{
		{Name: "TPKT.Version", Raw: fmt.Sprintf("%02X", rawTPKT[0]), Value: "3 (RFC 1006)"},
		{Name: "TPKT.Length", Raw: FormatHex(rawTPKT[2:4]), Value: fmt.Sprintf("%d 字节", len(rawTPKT))},
	}
	switch pkt.Code {
	case COTPCodeCR:
		fields = append(fields,
			core.FieldDetail{Name: "COTP.TPDU", Raw: "E0", Value: "CR (Connect Request)"},
			core.FieldDetail{Name: "COTP.SrcRef", Raw: fmt.Sprintf("%04X", pkt.SrcRef), Value: fmt.Sprintf("%d", pkt.SrcRef)},
			core.FieldDetail{Name: "COTP.TPDUSize", Raw: fmt.Sprintf("%02X", TPDUSizeToCode(pkt.TPDUSize)), Value: fmt.Sprintf("%d 字节", pkt.TPDUSize)},
			core.FieldDetail{Name: "COTP.CallingTSAP", Raw: FormatHex(pkt.CallingSel), Value: fmt.Sprintf("%dB", len(pkt.CallingSel))},
			core.FieldDetail{Name: "COTP.CalledTSAP", Raw: FormatHex(pkt.CalledSel), Value: fmt.Sprintf("%dB", len(pkt.CalledSel))},
		)
		return "COTP CR 连接请求", fields
	case COTPCodeCC:
		fields = append(fields,
			core.FieldDetail{Name: "COTP.TPDU", Raw: "D0", Value: "CC (Connect Confirm)"},
			core.FieldDetail{Name: "COTP.DstRef", Raw: fmt.Sprintf("%04X", pkt.DstRef), Value: fmt.Sprintf("%d", pkt.DstRef)},
			core.FieldDetail{Name: "COTP.SrcRef", Raw: fmt.Sprintf("%04X", pkt.SrcRef), Value: fmt.Sprintf("%d", pkt.SrcRef)},
			core.FieldDetail{Name: "COTP.TPDUSize", Raw: fmt.Sprintf("%02X", TPDUSizeToCode(pkt.TPDUSize)), Value: fmt.Sprintf("%d 字节", pkt.TPDUSize)},
		)
		return "COTP CC 连接确认", fields
	case COTPCodeDR:
		fields = append(fields,
			core.FieldDetail{Name: "COTP.TPDU", Raw: "80", Value: "DR (Disconnect Request)"},
			core.FieldDetail{Name: "COTP.Reason", Raw: fmt.Sprintf("%02X", pkt.Reason), Value: fmt.Sprintf("%d", pkt.Reason)},
		)
		return "COTP DR 断开请求", fields
	default:
		fields = append(fields, core.FieldDetail{Name: "COTP.TPDU", Raw: fmt.Sprintf("%02X", pkt.Code), Value: fmt.Sprintf("DT (EOT=%v)", pkt.EOT)})
		return "COTP DT", fields
	}
}

// DescribeMMS builds a rich OSI + MMS summary, invokeID pointer, service tag string, fields, and error flag.
func DescribeMMS(mmsPDU []byte, layerNote string) (summary string, invID *uint32, fc string, fields []core.FieldDetail, isErr bool) {
	if layerNote != "" {
		fields = append(fields, core.FieldDetail{Name: "OSI.Stack", Raw: "-", Value: layerNote})
	}
	tlv, _, err := DecodeTLV(mmsPDU)
	if err != nil {
		return "MMS BER 解析失败: " + err.Error(), nil, "", fields, true
	}
	fields = append(fields, core.FieldDetail{
		Name:  "MMS.PDU",
		Raw:   FormatHex(tlv.TagBytes),
		Value: mmsPDUName(tlv.Number),
	})
	fc = fmt.Sprintf("P%d", tlv.Number)

	switch tlv.Number {
	case PDUInitiateRequest:
		p, _ := ParseInitiatePDU(tlv)
		fields = append(fields,
			core.FieldDetail{Name: "LocalDetail", Raw: "-", Value: fmt.Sprintf("%d B", p.LocalDetail)},
			core.FieldDetail{Name: "MaxOutstanding", Raw: "-", Value: fmt.Sprintf("%d / %d", p.MaxOutstandingCall, p.MaxOutstandingCalled)},
			core.FieldDetail{Name: "Version", Raw: "-", Value: fmt.Sprintf("%d", p.Version)},
		)
		return "ACSE AARQ + MMS Initiate 请求", nil, "INIT", fields, false

	case PDUInitiateResponse:
		p, _ := ParseInitiatePDU(tlv)
		fields = append(fields,
			core.FieldDetail{Name: "LocalDetail", Raw: "-", Value: fmt.Sprintf("%d B", p.LocalDetail)},
			core.FieldDetail{Name: "MaxOutstanding", Raw: "-", Value: fmt.Sprintf("%d / %d", p.MaxOutstandingCall, p.MaxOutstandingCalled)},
			core.FieldDetail{Name: "Version", Raw: "-", Value: fmt.Sprintf("%d", p.Version)},
		)
		return "ACSE AARE + MMS Initiate 应答", nil, "INIT", fields, false

	case PDUConcludeRequest:
		return "MMS Conclude 请求", nil, "CONC", fields, false
	case PDUConcludeResponse:
		return "MMS Conclude 应答", nil, "CONC", fields, false

	case PDUConfirmedRequest, PDUConfirmedResponse:
		dec, err := DecodeConfirmedPDU(tlv)
		if err != nil {
			return "MMS Confirmed PDU 解析失败", nil, fc, fields, true
		}
		id := dec.InvokeID
		invID = &id
		sName := ServiceName(dec.ServiceTag)
		kind := "请求"
		if tlv.Number == PDUConfirmedResponse {
			kind = "应答"
		}
		fc = fmt.Sprintf("%02d", dec.ServiceTag)
		fields = append(fields,
			core.FieldDetail{Name: "InvokeID", Raw: fmt.Sprintf("%08X", id), Value: fmt.Sprintf("%d", id)},
			core.FieldDetail{Name: "Service", Raw: FormatHex(dec.ServiceTLV.TagBytes), Value: sName},
		)
		extra := summarizeService(dec.ServiceTag, dec.ServiceTLV, tlv.Number == PDUConfirmedResponse, &fields)
		if extra != "" {
			return fmt.Sprintf("%s %s (%s)", sName, kind, extra), invID, fc, fields, false
		}
		return fmt.Sprintf("%s %s", sName, kind), invID, fc, fields, false

	case PDUConfirmedError:
		de, _ := DecodeConfirmedError(tlv)
		id := de.InvokeID
		invID = &id
		fields = append(fields,
			core.FieldDetail{Name: "InvokeID", Raw: "-", Value: fmt.Sprintf("%d", id)},
			core.FieldDetail{Name: "ErrorClass", Raw: fmt.Sprintf("%d", de.ErrClass), Value: fmt.Sprintf("code=%d", de.ErrCode)},
		)
		if de.Desc != "" {
			fields = append(fields, core.FieldDetail{Name: "Description", Raw: "-", Value: de.Desc})
		}
		return fmt.Sprintf("MMS Confirmed-Error class=%d code=%d %s", de.ErrClass, de.ErrCode, de.Desc), invID, "ERR", fields, true

	case PDUUnconfirmed:
		ir, err := DecodeInformationReport(tlv)
		if err == nil {
			label := ir.Spec.ListName.String()
			if !ir.Spec.IsListName {
				parts := make([]string, len(ir.Spec.Variables))
				for i, v := range ir.Spec.Variables {
					parts[i] = v.String()
				}
				label = strings.Join(parts, ", ")
			}
			fields = append(fields, core.FieldDetail{Name: "ReportTarget", Raw: "-", Value: label})
			fields = append(fields, core.FieldDetail{Name: "ItemCount", Raw: "-", Value: fmt.Sprintf("%d 项", len(ir.Results))})
			return fmt.Sprintf("InformationReport 主动报告 (%s, %d 项)", label, len(ir.Results)), nil, "RPT", fields, false
		}
		return "MMS Unconfirmed PDU", nil, "UNC", fields, false

	default:
		return mmsPDUName(tlv.Number), nil, fc, fields, tlv.Number == PDUReject || tlv.Number == PDUInitiateError
	}
}

func summarizeService(tag uint32, svcTLV TLV, isResp bool, fields *[]core.FieldDetail) string {
	switch tag {
	case SvcGetNameList:
		if !isResp {
			sub, _ := DecodeAllTLVs(svcTLV.Value)
			var cls int64
			dom := "VMD"
			for _, f := range sub {
				if f.Match(ClassContext, 0) {
					if c, _, err := DecodeTLV(f.Value); err == nil {
						cls = DecodeInt(c.Value)
					}
				} else if f.Match(ClassContext, 1) {
					if sc, _, err := DecodeTLV(f.Value); err == nil && sc.Number == 1 {
						dom = string(sc.Value)
					}
				}
			}
			*fields = append(*fields,
				core.FieldDetail{Name: "ObjectClass", Raw: fmt.Sprintf("%d", cls), Value: ObjectClassName(cls)},
				core.FieldDetail{Name: "Scope", Raw: "-", Value: dom},
			)
			return fmt.Sprintf("%s @ %s", ObjectClassName(cls), dom)
		}
		sub, _ := DecodeAllTLVs(svcTLV.Value)
		cnt := 0
		more := false
		for _, f := range sub {
			if f.Match(ClassContext, 0) {
				ids, _ := DecodeAllTLVs(f.Value)
				cnt = len(ids)
			} else if f.Match(ClassContext, 1) {
				more = DecodeBool(f.Value)
			}
		}
		*fields = append(*fields,
			core.FieldDetail{Name: "Count", Raw: "-", Value: fmt.Sprintf("%d", cnt)},
			core.FieldDetail{Name: "MoreFollows", Raw: "-", Value: fmt.Sprintf("%v", more)},
		)
		return fmt.Sprintf("%d 项, more=%v", cnt, more)

	case SvcRead:
		if !isResp {
			sub, _ := DecodeAllTLVs(svcTLV.Value)
			for _, f := range sub {
				if f.Match(ClassContext, 1) {
					vasTLV, _, err := DecodeTLV(f.Value)
					if err == nil {
						if spec, err := DecodeVarAccessSpec(vasTLV); err == nil {
							if spec.IsListName {
								return "DataSet=" + spec.ListName.String()
							}
							if len(spec.Variables) > 0 {
								return fmt.Sprintf("%d 个变量 (%s)", len(spec.Variables), spec.Variables[0].String())
							}
						}
					}
				}
			}
		} else {
			sub, _ := DecodeAllTLVs(svcTLV.Value)
			for _, f := range sub {
				if f.Match(ClassContext, 1) {
					res, err := DecodeAccessResults(f.Value)
					if err == nil {
						return fmt.Sprintf("%d 个结果", len(res))
					}
				}
			}
		}

	case SvcWrite:
		if !isResp {
			sub, _ := DecodeAllTLVs(svcTLV.Value)
			if len(sub) >= 1 {
				if spec, err := DecodeVarAccessSpec(sub[0]); err == nil && len(spec.Variables) > 0 {
					return fmt.Sprintf("%d 个变量 (%s)", len(spec.Variables), spec.Variables[0].String())
				}
			}
		} else {
			sub, _ := DecodeAllTLVs(svcTLV.Value)
			return fmt.Sprintf("%d 个写结果", len(sub))
		}
	}
	return ""
}

func mmsPDUName(tag uint32) string {
	switch tag {
	case PDUConfirmedRequest:
		return "Confirmed-RequestPDU [0]"
	case PDUConfirmedResponse:
		return "Confirmed-ResponsePDU [1]"
	case PDUConfirmedError:
		return "Confirmed-ErrorPDU [2]"
	case PDUUnconfirmed:
		return "Unconfirmed-PDU [3]"
	case PDUReject:
		return "RejectPDU [4]"
	case PDUInitiateRequest:
		return "Initiate-RequestPDU [8]"
	case PDUInitiateResponse:
		return "Initiate-ResponsePDU [9]"
	case PDUInitiateError:
		return "Initiate-ErrorPDU [10]"
	case PDUConcludeRequest:
		return "Conclude-RequestPDU [11]"
	case PDUConcludeResponse:
		return "Conclude-ResponsePDU [12]"
	case PDUConcludeError:
		return "Conclude-ErrorPDU [13]"
	default:
		return fmt.Sprintf("MMSpdu[%d]", tag)
	}
}
