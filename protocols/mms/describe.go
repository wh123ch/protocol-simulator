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
		{Name: "TPKT.Length", Raw: FormatHex(rawTPKT[2:4]), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(rawTPKT))},
	}
	switch pkt.Code {
	case COTPCodeCR:
		fields = append(fields,
			core.FieldDetail{Name: "COTP.TPDU", Raw: "E0", Value: "CR (Connect Request)"},
			core.FieldDetail{Name: "COTP.SrcRef", Raw: fmt.Sprintf("%04X", pkt.SrcRef), Value: fmt.Sprintf("%d", pkt.SrcRef)},
			core.FieldDetail{Name: "COTP.TPDUSize", Raw: fmt.Sprintf("%02X", TPDUSizeToCode(pkt.TPDUSize)), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), pkt.TPDUSize)},
			core.FieldDetail{Name: "COTP.CallingTSAP", Raw: FormatHex(pkt.CallingSel), Value: fmt.Sprintf("%dB", len(pkt.CallingSel))},
			core.FieldDetail{Name: "COTP.CalledTSAP", Raw: FormatHex(pkt.CalledSel), Value: fmt.Sprintf("%dB", len(pkt.CalledSel))},
		)
		return core.Tr("COTP CR 连接请求", "COTP CR Connect Request"), fields
	case COTPCodeCC:
		fields = append(fields,
			core.FieldDetail{Name: "COTP.TPDU", Raw: "D0", Value: "CC (Connect Confirm)"},
			core.FieldDetail{Name: "COTP.DstRef", Raw: fmt.Sprintf("%04X", pkt.DstRef), Value: fmt.Sprintf("%d", pkt.DstRef)},
			core.FieldDetail{Name: "COTP.SrcRef", Raw: fmt.Sprintf("%04X", pkt.SrcRef), Value: fmt.Sprintf("%d", pkt.SrcRef)},
			core.FieldDetail{Name: "COTP.TPDUSize", Raw: fmt.Sprintf("%02X", TPDUSizeToCode(pkt.TPDUSize)), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), pkt.TPDUSize)},
		)
		return core.Tr("COTP CC 连接确认", "COTP CC Connect Confirm"), fields
	case COTPCodeDR:
		fields = append(fields,
			core.FieldDetail{Name: "COTP.TPDU", Raw: "80", Value: "DR (Disconnect Request)"},
			core.FieldDetail{Name: "COTP.Reason", Raw: fmt.Sprintf("%02X", pkt.Reason), Value: fmt.Sprintf("%d", pkt.Reason)},
		)
		return core.Tr("COTP DR 断开请求", "COTP DR Disconnect Request"), fields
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
		return core.Tr("MMS BER 解析失败: ", "MMS BER decode failed: ") + err.Error(), nil, "", fields, true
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
		return core.Tr("ACSE AARQ + MMS Initiate 请求", "ACSE AARQ + MMS Initiate Request"), nil, "INIT", fields, false

	case PDUInitiateResponse:
		p, _ := ParseInitiatePDU(tlv)
		fields = append(fields,
			core.FieldDetail{Name: "LocalDetail", Raw: "-", Value: fmt.Sprintf("%d B", p.LocalDetail)},
			core.FieldDetail{Name: "MaxOutstanding", Raw: "-", Value: fmt.Sprintf("%d / %d", p.MaxOutstandingCall, p.MaxOutstandingCalled)},
			core.FieldDetail{Name: "Version", Raw: "-", Value: fmt.Sprintf("%d", p.Version)},
		)
		return core.Tr("ACSE AARE + MMS Initiate 应答", "ACSE AARE + MMS Initiate Response"), nil, "INIT", fields, false

	case PDUConcludeRequest:
		return core.Tr("MMS Conclude 请求", "MMS Conclude Request"), nil, "CONC", fields, false
	case PDUConcludeResponse:
		return core.Tr("MMS Conclude 应答", "MMS Conclude Response"), nil, "CONC", fields, false

	case PDUConfirmedRequest, PDUConfirmedResponse:
		dec, err := DecodeConfirmedPDU(tlv)
		if err != nil {
			return core.Tr("MMS Confirmed PDU 解析失败", "MMS Confirmed PDU decode failed"), nil, fc, fields, true
		}
		id := dec.InvokeID
		invID = &id
		sName := ServiceName(dec.ServiceTag)
		kind := core.Tr("请求", "Request")
		if tlv.Number == PDUConfirmedResponse {
			kind = core.Tr("应答", "Response")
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
		clsLabel := ErrorClassName(de.ErrClass)
		codeLabel := fmt.Sprintf("code=%d", de.ErrCode)
		if de.ErrClass == ErrClassFile {
			codeLabel = FileErrorName(de.ErrCode)
		}
		fields = append(fields,
			core.FieldDetail{Name: "InvokeID", Raw: "-", Value: fmt.Sprintf("%d", id)},
			core.FieldDetail{Name: "ErrorClass", Raw: fmt.Sprintf("%d", de.ErrClass), Value: clsLabel + " / " + codeLabel},
		)
		if de.Desc != "" {
			fields = append(fields, core.FieldDetail{Name: "Description", Raw: "-", Value: de.Desc})
		}
		return fmt.Sprintf("MMS Confirmed-Error %s %s %s", clsLabel, codeLabel, de.Desc), invID, "ERR", fields, true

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
			fields = append(fields, core.FieldDetail{Name: "ItemCount", Raw: "-", Value: fmt.Sprintf(core.Tr("%d 项", "%d items"), len(ir.Results))})
			return fmt.Sprintf(core.Tr("InformationReport 主动报告 (%s, %d 项)", "InformationReport (%s, %d items)"), label, len(ir.Results)), nil, "RPT", fields, false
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
		return fmt.Sprintf(core.Tr("%d 项, more=%v", "%d items, more=%v"), cnt, more)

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
								return fmt.Sprintf(core.Tr("%d 个变量 (%s)", "%d vars (%s)"), len(spec.Variables), spec.Variables[0].String())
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
						return fmt.Sprintf(core.Tr("%d 个结果", "%d results"), len(res))
					}
				}
			}
		}

	case SvcWrite:
		if !isResp {
			sub, _ := DecodeAllTLVs(svcTLV.Value)
			if len(sub) >= 1 {
				if spec, err := DecodeVarAccessSpec(sub[0]); err == nil && len(spec.Variables) > 0 {
					return fmt.Sprintf(core.Tr("%d 个变量 (%s)", "%d vars (%s)"), len(spec.Variables), spec.Variables[0].String())
				}
			}
		} else {
			sub, _ := DecodeAllTLVs(svcTLV.Value)
			return fmt.Sprintf(core.Tr("%d 个写结果", "%d write results"), len(sub))
		}

	case SvcObtainFile:
		if !isResp {
			_, src, dst, err := DecodeObtainFileReq(svcTLV)
			if err == nil {
				*fields = append(*fields,
					core.FieldDetail{Name: "SourceFile", Raw: "-", Value: src},
					core.FieldDetail{Name: "DestinationFile", Raw: "-", Value: dst},
				)
				return fmt.Sprintf("%s → %s", src, dst)
			}
		} else {
			return "OK"
		}

	case SvcFileOpen:
		if !isResp {
			name, pos, err := DecodeFileOpenReq(svcTLV)
			if err == nil {
				*fields = append(*fields,
					core.FieldDetail{Name: "FileName", Raw: "-", Value: name},
					core.FieldDetail{Name: "InitialPos", Raw: "-", Value: fmt.Sprintf("%d", pos)},
				)
				return fmt.Sprintf("%s (pos=%d)", name, pos)
			}
		} else {
			frsm, attrs, err := DecodeFileOpenRsp(svcTLV)
			if err == nil {
				*fields = append(*fields,
					core.FieldDetail{Name: "frsmID", Raw: "-", Value: fmt.Sprintf("%d", frsm)},
					core.FieldDetail{Name: "SizeOfFile", Raw: "-", Value: fmt.Sprintf("%d B", attrs.SizeOfFile)},
				)
				return fmt.Sprintf("frsmID=%d, %d B", frsm, attrs.SizeOfFile)
			}
		}

	case SvcFileRead:
		if !isResp {
			frsm := int32(DecodeInt(svcTLV.Value))
			*fields = append(*fields, core.FieldDetail{Name: "frsmID", Raw: "-", Value: fmt.Sprintf("%d", frsm)})
			return fmt.Sprintf("frsmID=%d", frsm)
		}
		data, more, err := DecodeFileReadRsp(svcTLV)
		if err == nil {
			*fields = append(*fields,
				core.FieldDetail{Name: "ChunkBytes", Raw: "-", Value: fmt.Sprintf("%d B", len(data))},
				core.FieldDetail{Name: "MoreFollows", Raw: "-", Value: fmt.Sprintf("%v", more)},
			)
			return fmt.Sprintf("%d B, more=%v", len(data), more)
		}

	case SvcFileClose:
		if !isResp {
			frsm := int32(DecodeInt(svcTLV.Value))
			*fields = append(*fields, core.FieldDetail{Name: "frsmID", Raw: "-", Value: fmt.Sprintf("%d", frsm)})
			return fmt.Sprintf("frsmID=%d", frsm)
		}
		return "OK"

	case SvcFileRename:
		if !isResp {
			oldName, newName, err := DecodeFileRenameReq(svcTLV)
			if err == nil {
				*fields = append(*fields,
					core.FieldDetail{Name: "CurrentFile", Raw: "-", Value: oldName},
					core.FieldDetail{Name: "NewFile", Raw: "-", Value: newName},
				)
				return fmt.Sprintf("%s → %s", oldName, newName)
			}
		}
		return "OK"

	case SvcFileDelete:
		if !isResp {
			name, err := DecodeFileNameContent(svcTLV.Value)
			if err == nil {
				*fields = append(*fields, core.FieldDetail{Name: "FileName", Raw: "-", Value: name})
				return name
			}
		}
		return "OK"

	case SvcFileDirectory:
		if !isResp {
			spec, ca, err := DecodeFileDirectoryReq(svcTLV)
			if err == nil {
				if spec == "" {
					spec = "*"
				}
				*fields = append(*fields, core.FieldDetail{Name: "FileSpec", Raw: "-", Value: spec})
				if ca != "" {
					*fields = append(*fields, core.FieldDetail{Name: "ContinueAfter", Raw: "-", Value: ca})
				}
				return spec
			}
		} else {
			entries, more, err := DecodeFileDirectoryRsp(svcTLV)
			if err == nil {
				*fields = append(*fields,
					core.FieldDetail{Name: "Entries", Raw: "-", Value: fmt.Sprintf(core.Tr("%d 个文件", "%d files"), len(entries))},
					core.FieldDetail{Name: "MoreFollows", Raw: "-", Value: fmt.Sprintf("%v", more)},
				)
				return fmt.Sprintf(core.Tr("%d 个文件, more=%v", "%d files, more=%v"), len(entries), more)
			}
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
