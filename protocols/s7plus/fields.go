package s7plus

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeCOTPFields returns non-empty bilingual FieldDetail entries for a TPKT+COTP frame.
func DescribeCOTPFields(tpktFrame []byte, cotp COTPPacket) []core.FieldDetail {
	fields := []core.FieldDetail{}
	if len(tpktFrame) >= 4 {
		fields = append(fields, core.FieldDetail{
			Name:  "TPKT",
			Raw:   core.FormatHexBytes(tpktFrame[:4]),
			Value: fmt.Sprintf("v=%d, Len=%d", tpktFrame[0], binary.BigEndian.Uint16(tpktFrame[2:4])),
		})
	}
	fields = append(fields, core.FieldDetail{
		Name:  core.Tr("COTP 类型", "COTP Type"),
		Raw:   fmt.Sprintf("0x%02X", cotp.Type),
		Value: COTPTypeName(cotp.Type),
	})
	switch cotp.Type {
	case COTPCR, COTPCC:
		fields = append(fields,
			core.FieldDetail{Name: "DstRef / SrcRef", Raw: fmt.Sprintf("0x%04X / 0x%04X", cotp.DstRef, cotp.SrcRef), Value: fmt.Sprintf("%d / %d", cotp.DstRef, cotp.SrcRef)},
			core.FieldDetail{Name: "SrcTSAP (0xC1)", Raw: core.FormatHexBytes(cotp.SrcTSAP), Value: FormatTSAP(cotp.SrcTSAP)},
			core.FieldDetail{Name: "DstTSAP (0xC2)", Raw: core.FormatHexBytes(cotp.DstTSAP), Value: FormatTSAP(cotp.DstTSAP)},
		)
		if cotp.TPDUSize > 0 {
			fields = append(fields, core.FieldDetail{
				Name:  "TPDU Size (0xC0)",
				Raw:   fmt.Sprintf("0x%02X", cotp.TPDUSize),
				Value: fmt.Sprintf("%d B", tpduSizeFromExp(cotp.TPDUSize)),
			})
		}
	case COTPDR:
		fields = append(fields,
			core.FieldDetail{Name: "DstRef / SrcRef", Raw: fmt.Sprintf("0x%04X / 0x%04X", cotp.DstRef, cotp.SrcRef), Value: fmt.Sprintf("%d / %d", cotp.DstRef, cotp.SrcRef)},
			core.FieldDetail{Name: core.Tr("断开原因", "Reason"), Raw: fmt.Sprintf("0x%02X", cotp.Reason), Value: fmt.Sprintf("0x%02X", cotp.Reason)},
		)
	case COTPDC:
		fields = append(fields,
			core.FieldDetail{Name: "DstRef / SrcRef", Raw: fmt.Sprintf("0x%04X / 0x%04X", cotp.DstRef, cotp.SrcRef), Value: fmt.Sprintf("%d / %d", cotp.DstRef, cotp.SrcRef)},
		)
	case COTPDT:
		eotStr := "0"
		if cotp.EOT {
			eotStr = "1"
		}
		fields = append(fields, core.FieldDetail{
			Name:  "EOT / TPDU-NR",
			Raw:   fmt.Sprintf("0x%02X", cotp.TPDUNr),
			Value: fmt.Sprintf("EOT=%s, Payload=%d B", eotStr, len(cotp.Data)),
		})
	}
	return fields
}

// DescribeS7PlusFields returns rich bilingual FieldDetail entries for any S7commPlus (0x72) frame.
// Always guarantees len(fields) >= 1 with non-empty Name so TX/RX audits pass cleanly.
func DescribeS7PlusFields(tpktFrame []byte, f Frame) []core.FieldDetail {
	var fields []core.FieldDetail
	if len(tpktFrame) >= 7 {
		fields = append(fields,
			core.FieldDetail{
				Name:  "TPKT",
				Raw:   core.FormatHexBytes(tpktFrame[:4]),
				Value: fmt.Sprintf("v=%d, Len=%d", tpktFrame[0], binary.BigEndian.Uint16(tpktFrame[2:4])),
			},
			core.FieldDetail{
				Name:  "COTP DT",
				Raw:   core.FormatHexBytes(tpktFrame[4:7]),
				Value: fmt.Sprintf("EOT=%t", (tpktFrame[6]&0x80) != 0),
			},
		)
	}
	fields = append(fields,
		core.FieldDetail{
			Name:  "Protocol ID",
			Raw:   fmt.Sprintf("0x%02X", ProtocolByte),
			Value: "S7commPlus (0x72)",
		},
		core.FieldDetail{
			Name:  core.Tr("版本 / PDU 类型", "Version / PDU-Type"),
			Raw:   fmt.Sprintf("0x%02X", f.PDUType),
			Value: PDUTypeName(f.PDUType),
		},
	)
	if f.PDUType == PDUTypeKeepAlive {
		fields = append(fields,
			core.FieldDetail{
				Name:  "KeepAlive Seq",
				Raw:   fmt.Sprintf("0x%02X", f.KeepAliveSeq),
				Value: fmt.Sprintf("%d", f.KeepAliveSeq),
			},
			core.FieldDetail{
				Name:  "Reserved",
				Raw:   fmt.Sprintf("0x%02X", f.KeepAliveRes),
				Value: fmt.Sprintf("0x%02X", f.KeepAliveRes),
			},
		)
		return fields
	}

	fields = append(fields, core.FieldDetail{
		Name:  core.Tr("数据长度", "Data Length"),
		Raw:   fmt.Sprintf("0x%04X", f.DataLen),
		Value: fmt.Sprintf("%d B", f.DataLen),
	})

	if f.IsV3Protected {
		fields = append(fields,
			core.FieldDetail{
				Name:  core.Tr("V3 完整性摘要长度", "V3 Integrity Digest Len"),
				Raw:   fmt.Sprintf("0x%02X", f.DigestLen),
				Value: fmt.Sprintf("%d B", f.DigestLen),
			},
			core.FieldDetail{
				Name:  core.Tr("V3 安全边界说明", "V3 Security Boundary"),
				Raw:   "0x03 DataFW1_5",
				Value: core.Tr("含西门子专有 Legitimation/OMS+ 加密完整性校验，本模拟器仅识别帧头并显式拒绝", "Uses Siemens proprietary Legitimation/OMS+ encryption & integrity; header parsed only, explicitly rejected"),
			},
		)
		if f.Opcode != 0 {
			fields = append(fields, core.FieldDetail{Name: "Opcode", Raw: fmt.Sprintf("0x%02X", f.Opcode), Value: OpcodeName(f.Opcode)})
		}
		if f.Function != 0 {
			fields = append(fields, core.FieldDetail{Name: "Function", Raw: fmt.Sprintf("0x%04X", f.Function), Value: FuncName(f.Function)})
		}
		if f.HasTrailer {
			fields = append(fields, core.FieldDetail{Name: "Trailer", Raw: fmt.Sprintf("72 %02X 00 00", f.TrailerPDUType), Value: PDUTypeName(f.TrailerPDUType)})
		}
		return fields
	}

	fields = append(fields, core.FieldDetail{
		Name:  "Opcode",
		Raw:   fmt.Sprintf("0x%02X", f.Opcode),
		Value: OpcodeName(f.Opcode),
	})

	if f.Opcode == OpcodeNotification {
		if msg, err := DecodeNotificationBody(f.Body); err == nil {
			fields = append(fields,
				core.FieldDetail{Name: "Subscription ObjID", Raw: fmt.Sprintf("0x%08X", msg.SubscrObjID), Value: fmt.Sprintf("0x%08X", msg.SubscrObjID)},
				core.FieldDetail{Name: "CreditTick / NSeq", Raw: fmt.Sprintf("%d / %d", msg.CreditTick, msg.SeqNum), Value: fmt.Sprintf("tick=%d, seq=%d, items=%d", msg.CreditTick, msg.SeqNum, len(msg.Items))},
			)
			for i, it := range msg.Items {
				if i >= 6 {
					break
				}
				fields = append(fields, core.FieldDetail{
					Name:  fmt.Sprintf("ItemRef 0x%08X", it.ItemRef),
					Raw:   fmt.Sprintf("ret=0x%02X", it.ReturnCode),
					Value: fmt.Sprintf("%s (%s)", it.ValueStr, it.DataType),
				})
			}
		}
	} else {
		fields = append(fields,
			core.FieldDetail{Name: "Function", Raw: fmt.Sprintf("0x%04X", f.Function), Value: FuncName(f.Function)},
			core.FieldDetail{Name: "SeqNum", Raw: fmt.Sprintf("0x%04X", f.SeqNum), Value: fmt.Sprintf("%d", f.SeqNum)},
		)
		if f.Opcode == OpcodeRequest {
			fields = append(fields, core.FieldDetail{
				Name:  "Session ID",
				Raw:   fmt.Sprintf("0x%08X", f.SessionID),
				Value: fmt.Sprintf("%d", f.SessionID),
			})
		}
		fields = append(fields, decodeFunctionFields(f)...)
	}

	if f.HasIntegrityID {
		fields = append(fields, core.FieldDetail{
			Name:  "Integrity ID / Digest",
			Raw:   fmt.Sprintf("id=%d, len=%d", f.IntegrityID, f.DigestLen),
			Value: core.FormatHexBytes(f.Digest[:minInt(len(f.Digest), 8)]) + "...",
		})
	} else if f.DigestLen > 0 {
		fields = append(fields, core.FieldDetail{
			Name:  "Integrity Digest",
			Raw:   fmt.Sprintf("len=%d", f.DigestLen),
			Value: core.FormatHexBytes(f.Digest[:minInt(len(f.Digest), 8)]) + "...",
		})
	}
	if f.HasTrailer {
		fields = append(fields, core.FieldDetail{
			Name:  "Trailer",
			Raw:   fmt.Sprintf("72 %02X 00 00", f.TrailerPDUType),
			Value: core.Tr("帧尾校验 OK", "Trailer OK"),
		})
	}
	return fields
}

func decodeFunctionFields(f Frame) []core.FieldDetail {
	var out []core.FieldDetail
	switch f.Function {
	case FuncCreateObject:
		if f.Opcode == OpcodeRequest {
			info := ParseCreateObjectReq(f.Body)
			kind := core.Tr("会话对象", "Session Object")
			if info.IsSubscription {
				kind = core.Tr("订阅对象", "Subscription Object")
			}
			out = append(out, core.FieldDetail{Name: "ObjectKind", Raw: fmt.Sprintf("objs=%d", info.ObjectCount), Value: fmt.Sprintf("%s name=%s rate=%dms addrs=%d", kind, info.Name, info.UpdateRateMs, len(info.Addrs))})
		} else {
			if ec, ids, err := DecodeCreateObjectRes(f.Body); err == nil {
				out = append(out, core.FieldDetail{Name: "ReturnValue", Raw: fmt.Sprintf("%d", ec), Value: ErrorCodeName(ec)})
				if len(ids) > 0 {
					parts := make([]string, 0, len(ids))
					for _, id := range ids {
						parts = append(parts, fmt.Sprintf("0x%08X", id))
					}
					out = append(out, core.FieldDetail{Name: "Object IDs", Raw: fmt.Sprintf("n=%d", len(ids)), Value: strings.Join(parts, ", ")})
				}
			}
		}
	case FuncDeleteObject:
		if f.Opcode == OpcodeRequest && len(f.Body) >= 4 {
			id := binary.BigEndian.Uint32(f.Body[0:4])
			out = append(out, core.FieldDetail{Name: "Delete ObjID", Raw: fmt.Sprintf("0x%08X", id), Value: fmt.Sprintf("%d", id)})
		} else if f.Opcode != OpcodeRequest && len(f.Body) >= 1 {
			if ec, _, off, err := DecodeReturnValue(f.Body, 0); err == nil {
				out = append(out, core.FieldDetail{Name: "ReturnValue", Raw: fmt.Sprintf("%d", ec), Value: ErrorCodeName(ec)})
				if off+4 <= len(f.Body) {
					id := binary.BigEndian.Uint32(f.Body[off : off+4])
					out = append(out, core.FieldDetail{Name: "Deleted ObjID", Raw: fmt.Sprintf("0x%08X", id), Value: fmt.Sprintf("%d", id)})
				}
			}
		}
	case FuncExplore:
		if f.Opcode == OpcodeRequest && len(f.Body) >= 4 {
			area := binary.BigEndian.Uint32(f.Body[0:4])
			out = append(out, core.FieldDetail{Name: "Explore Area", Raw: fmt.Sprintf("0x%08X", area), Value: DescribeExploreArea(area)})
		} else if f.Opcode != OpcodeRequest {
			if ec, tags, objs, err := DecodeExploreRes(f.Body); err == nil {
				out = append(out, core.FieldDetail{Name: "ReturnValue", Raw: fmt.Sprintf("%d", ec), Value: ErrorCodeName(ec)})
				out = append(out, core.FieldDetail{Name: core.Tr("浏览结果", "Explore Result"), Raw: fmt.Sprintf("objs=%d, tags=%d", len(objs), len(tags)), Value: strings.Join(objs[:minInt(len(objs), 5)], ", ")})
			}
		}
	case FuncGetMultiVariables:
		if f.Opcode == OpcodeRequest {
			if linkID, addrs, aids, err := DecodeGetMultiVarReq(f.Body); err == nil {
				if linkID == 0 {
					var list []string
					for i, a := range addrs {
						if i >= 4 {
							list = append(list, "...")
							break
						}
						list = append(list, a.Describe())
					}
					out = append(out, core.FieldDetail{Name: core.Tr("读取项", "Read Items"), Raw: fmt.Sprintf("n=%d", len(addrs)), Value: strings.Join(list, "; ")})
				} else {
					out = append(out, core.FieldDetail{Name: "Link-ID / AIDs", Raw: fmt.Sprintf("0x%08X", linkID), Value: fmt.Sprintf("%v", aids)})
				}
			}
		} else {
			if ec, vals, errs, err := DecodeGetMultiVarRes(f.Body); err == nil {
				out = append(out, core.FieldDetail{Name: "ReturnValue", Raw: fmt.Sprintf("%d", ec), Value: ErrorCodeName(ec)})
				for i, nv := range vals {
					if i >= 6 {
						break
					}
					out = append(out, core.FieldDetail{
						Name:  fmt.Sprintf("Item #%d", nv.ItemNumber),
						Raw:   DataTypeName(nv.Value.DataType),
						Value: nv.Value.String(),
					})
				}
				for _, ie := range errs {
					out = append(out, core.FieldDetail{
						Name:  fmt.Sprintf("ItemErr #%d", ie.ItemNumber),
						Raw:   fmt.Sprintf("%d", ie.ErrorCode),
						Value: ErrorCodeName(ie.ErrorCode),
					})
				}
			}
		}
	case FuncSetMultiVariables:
		if f.Opcode == OpcodeRequest {
			if objID, addrs, vals, err := DecodeSetMultiVarReq(f.Body); err == nil {
				if objID != 0 {
					out = append(out, core.FieldDetail{Name: "Target ObjID", Raw: fmt.Sprintf("0x%08X", objID), Value: fmt.Sprintf("%d items", len(vals))})
				} else {
					out = append(out, core.FieldDetail{Name: core.Tr("写入项", "Write Items"), Raw: fmt.Sprintf("n=%d", len(addrs)), Value: fmt.Sprintf("%d addr(s), %d val(s)", len(addrs), len(vals))})
					for i, nv := range vals {
						if i >= 4 {
							break
						}
						out = append(out, core.FieldDetail{Name: fmt.Sprintf("Write #%d", nv.ItemNumber), Raw: DataTypeName(nv.Value.DataType), Value: nv.Value.String()})
					}
				}
			}
		} else {
			if ec, errs, err := DecodeSetMultiVarRes(f.Body); err == nil {
				out = append(out, core.FieldDetail{Name: "ReturnValue", Raw: fmt.Sprintf("%d", ec), Value: ErrorCodeName(ec)})
				for _, ie := range errs {
					out = append(out, core.FieldDetail{Name: fmt.Sprintf("ItemErr #%d", ie.ItemNumber), Raw: fmt.Sprintf("%d", ie.ErrorCode), Value: ErrorCodeName(ie.ErrorCode)})
				}
			}
		}
	case FuncSetVariable:
		if f.Opcode == OpcodeRequest {
			if objID, items, err := DecodeSetVariableReq(f.Body); err == nil {
				out = append(out, core.FieldDetail{Name: "Target ObjID", Raw: fmt.Sprintf("0x%08X", objID), Value: fmt.Sprintf("%d attr(s)", len(items))})
				for i, it := range items {
					if i >= 4 {
						break
					}
					out = append(out, core.FieldDetail{Name: fmt.Sprintf("AID %d", it.ItemNumber), Raw: DataTypeName(it.Value.DataType), Value: it.Value.String()})
				}
			}
		} else if len(f.Body) >= 1 {
			if ec, _, _, err := DecodeReturnValue(f.Body, 0); err == nil {
				out = append(out, core.FieldDetail{Name: "ReturnValue", Raw: fmt.Sprintf("%d", ec), Value: ErrorCodeName(ec)})
			}
		}
	case FuncGetLink:
		if f.Opcode == OpcodeRequest {
			if _, id, err := DecodeGetLinkReq(f.Body); err == nil {
				out = append(out, core.FieldDetail{Name: "Query ID", Raw: fmt.Sprintf("%d", id), Value: fmt.Sprintf("0x%X", id)})
			}
		} else {
			if ec, ids, err := DecodeGetLinkRes(f.Body); err == nil {
				out = append(out, core.FieldDetail{Name: "ReturnValue", Raw: fmt.Sprintf("%d", ec), Value: ErrorCodeName(ec)})
				out = append(out, core.FieldDetail{Name: "Link IDs", Raw: fmt.Sprintf("n=%d", len(ids)), Value: fmt.Sprintf("%v", ids)})
			}
		}
	case FuncBeginSequence, FuncEndSequence:
		if f.Opcode != OpcodeRequest && len(f.Body) >= 1 {
			if ec, _, _, err := DecodeReturnValue(f.Body, 0); err == nil {
				out = append(out, core.FieldDetail{Name: "ReturnValue", Raw: fmt.Sprintf("%d", ec), Value: ErrorCodeName(ec)})
			}
		}
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
