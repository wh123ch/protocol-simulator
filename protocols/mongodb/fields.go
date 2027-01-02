package mongodb

import (
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeMessageFields returns rich field-by-field annotations for any MongoDB wire message.
// It guarantees non-empty Fields with non-empty Names for every TX/RX frame (including malformed/raw frames).
func DescribeMessageFields(msg *WireMessage, note string) []core.FieldDetail {
	if msg == nil {
		return []core.FieldDetail{{
			Name:  core.Tr("报文错误", "Frame Error"),
			Raw:   "",
			Value: note,
		}}
	}
	fields := make([]core.FieldDetail, 0, 12)
	if len(msg.Raw) >= MsgHeaderLen {
		h := msg.Header
		fields = append(fields,
			core.FieldDetail{
				Name:  "MsgHeader.messageLength",
				Raw:   core.FormatHexBytes(msg.Raw[0:4]),
				Value: fmt.Sprintf(core.Tr("%d 字节 (含 16B 消息头)", "%d bytes (incl. 16B header)"), h.MessageLength),
			},
			core.FieldDetail{
				Name:  "MsgHeader.requestID",
				Raw:   core.FormatHexBytes(msg.Raw[4:8]),
				Value: fmt.Sprintf("%d", h.RequestID),
			},
			core.FieldDetail{
				Name:  "MsgHeader.responseTo",
				Raw:   core.FormatHexBytes(msg.Raw[8:12]),
				Value: fmt.Sprintf("%d", h.ResponseTo),
			},
			core.FieldDetail{
				Name:  "MsgHeader.opCode",
				Raw:   core.FormatHexBytes(msg.Raw[12:16]),
				Value: fmt.Sprintf("%d (%s)", h.OpCode, OpCodeName(h.OpCode)),
			},
		)
	} else {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("原始长度", "Raw Length"),
			Raw:   core.FormatHexBytes(msg.Raw),
			Value: fmt.Sprintf(core.Tr("%d 字节 (< 16B MsgHeader)", "%d bytes (< 16B MsgHeader)"), len(msg.Raw)),
		})
		if note != "" {
			fields = append(fields, core.FieldDetail{Name: core.Tr("说明", "Note"), Raw: "", Value: note})
		}
		return fields
	}

	switch msg.Header.OpCode {
	case OpMsg:
		opm, err := DecodeOpMsg(msg)
		if err != nil {
			if len(msg.Body) >= 4 {
				rawFlags := core.FormatHexBytes(msg.Body[0:4])
				fields = append(fields, core.FieldDetail{
					Name:  "OP_MSG.flagBits",
					Raw:   rawFlags,
					Value: core.Tr("解码失败: ", "Decode error: ") + err.Error(),
				})
			} else {
				fields = append(fields, core.FieldDetail{
					Name:  "OP_MSG.error",
					Raw:   core.FormatHexBytes(msg.Body),
					Value: err.Error(),
				})
			}
			return fields
		}
		fields = append(fields, core.FieldDetail{
			Name:  "OP_MSG.flagBits",
			Raw:   fmt.Sprintf("0x%08X", opm.FlagBits),
			Value: FormatOpMsgFlags(opm.FlagBits),
		})
		for i, sec := range opm.Sections {
			switch sec.Kind {
			case SectionKindBody:
				cmdName := ""
				if len(sec.Body) > 0 {
					cmdName = sec.Body[0].Key
				}
				fields = append(fields, core.FieldDetail{
					Name:  fmt.Sprintf("Section[%d] (Kind 0 Body)", i),
					Raw:   fmt.Sprintf("kind=0x00, cmd=%s", cmdName),
					Value: previewDoc(sec.Body, 220),
				})
			case SectionKindDocSeq:
				previews := make([]string, 0, len(sec.Docs))
				for j, d := range sec.Docs {
					if j >= 2 {
						previews = append(previews, fmt.Sprintf("...+%d", len(sec.Docs)-2))
						break
					}
					previews = append(previews, previewDoc(d, 90))
				}
				fields = append(fields, core.FieldDetail{
					Name:  fmt.Sprintf("Section[%d] (Kind 1 DocSeq)", i),
					Raw:   fmt.Sprintf("id=%s, count=%d", sec.SeqID, len(sec.Docs)),
					Value: strings.Join(previews, " "),
				})
			case SectionKindTelemetry:
				fields = append(fields, core.FieldDetail{
					Name:  fmt.Sprintf("Section[%d] (Kind 3 Telemetry)", i),
					Raw:   "kind=0x03",
					Value: previewDoc(sec.Body, 160),
				})
			}
		}
		if opm.HasChecksum {
			status := core.Tr("校验通过", "OK")
			if !opm.ChecksumValid {
				status = core.Tr("CRC-32C 校验失败", "CRC-32C MISMATCH")
			}
			fields = append(fields, core.FieldDetail{
				Name:  "OP_MSG.checksum (CRC-32C)",
				Raw:   fmt.Sprintf("0x%08X", opm.Checksum),
				Value: status,
			})
		}

	case OpQuery:
		q, err := DecodeOpQuery(msg)
		if err != nil {
			fields = append(fields, core.FieldDetail{
				Name:  "OP_QUERY.error",
				Raw:   core.FormatHexBytes(msg.Body),
				Value: err.Error(),
			})
			return fields
		}
		fields = append(fields,
			core.FieldDetail{
				Name:  "OP_QUERY.flags",
				Raw:   fmt.Sprintf("0x%08X", q.Flags),
				Value: FormatQueryFlags(q.Flags),
			},
			core.FieldDetail{
				Name:  "OP_QUERY.fullCollectionName",
				Raw:   q.FullCollectionName,
				Value: q.FullCollectionName,
			},
			core.FieldDetail{
				Name:  "OP_QUERY.numberToSkip",
				Raw:   fmt.Sprintf("%d", q.NumberToSkip),
				Value: fmt.Sprintf("%d", q.NumberToSkip),
			},
			core.FieldDetail{
				Name:  "OP_QUERY.numberToReturn",
				Raw:   fmt.Sprintf("%d", q.NumberToReturn),
				Value: fmt.Sprintf("%d", q.NumberToReturn),
			},
			core.FieldDetail{
				Name:  "OP_QUERY.query",
				Raw:   "BSON",
				Value: previewDoc(q.Query, 220),
			},
		)
		if q.HasSelector {
			fields = append(fields, core.FieldDetail{
				Name:  "OP_QUERY.returnFieldsSelector",
				Raw:   "BSON",
				Value: previewDoc(q.ReturnFieldsSelector, 140),
			})
		}

	case OpReply:
		r, err := DecodeOpReply(msg)
		if err != nil {
			fields = append(fields, core.FieldDetail{
				Name:  "OP_REPLY.error",
				Raw:   core.FormatHexBytes(msg.Body),
				Value: err.Error(),
			})
			return fields
		}
		fields = append(fields,
			core.FieldDetail{
				Name:  "OP_REPLY.responseFlags",
				Raw:   fmt.Sprintf("0x%08X", r.ResponseFlags),
				Value: FormatReplyFlags(r.ResponseFlags),
			},
			core.FieldDetail{
				Name:  "OP_REPLY.cursorID",
				Raw:   fmt.Sprintf("%d", r.CursorID),
				Value: fmt.Sprintf("%d", r.CursorID),
			},
			core.FieldDetail{
				Name:  "OP_REPLY.startingFrom",
				Raw:   fmt.Sprintf("%d", r.StartingFrom),
				Value: fmt.Sprintf("%d", r.StartingFrom),
			},
			core.FieldDetail{
				Name:  "OP_REPLY.numberReturned",
				Raw:   fmt.Sprintf("%d", r.NumberReturned),
				Value: fmt.Sprintf("%d", r.NumberReturned),
			},
		)
		for i, d := range r.Documents {
			if i >= 3 {
				fields = append(fields, core.FieldDetail{
					Name:  "OP_REPLY.documents",
					Raw:   fmt.Sprintf("+%d", len(r.Documents)-3),
					Value: core.Tr("其余文档已省略预览", "Remaining docs omitted from preview"),
				})
				break
			}
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("OP_REPLY.document[%d]", i),
				Raw:   "BSON",
				Value: previewDoc(d, 220),
			})
		}

	default:
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("未知/未支持操作码负载", "Unsupported OpCode Payload"),
			Raw:   fmt.Sprintf("%d B", len(msg.Body)),
			Value: fmt.Sprintf("%s (%d)", OpCodeName(msg.Header.OpCode), msg.Header.OpCode),
		})
	}

	if note != "" {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("备注", "Note"),
			Raw:   "",
			Value: note,
		})
	}
	return fields
}

func formatFrameHexPreview(raw []byte) string {
	const maxBytes = 512
	if len(raw) <= maxBytes {
		return core.FormatHexBytes(raw)
	}
	return core.FormatHexBytes(raw[:maxBytes]) + fmt.Sprintf(" ... (+%d B)", len(raw)-maxBytes)
}
