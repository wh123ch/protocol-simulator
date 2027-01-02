package smb

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeSMB2Packet decodes a NetBIOS-framed SMB2 packet (including compound chains)
// into human-readable bilingual fields for TX/RX FrameLog inspection.
// Always returns non-empty fields with non-empty Name, even on short/malformed frames.
// Sensitive NTLMSSP Type 3 credential bytes are redacted in output summaries and fields.
func DescribeSMB2Packet(raw []byte) (summary, fc string, fields []core.FieldDetail, isErr bool, rawRedacted []byte) {
	rawRedacted = raw
	if len(raw) == 0 {
		return core.Tr("空帧", "Empty frame"), "EMPTY", []core.FieldDetail{
			{Name: core.Tr("状态", "State"), Value: core.Tr("空数据帧", "Empty payload")},
		}, true, raw
	}
	if len(raw) < NetBIOSHeaderSize {
		return core.Tr("NetBIOS 头不完整", "Truncated NetBIOS header"), "SHORT", []core.FieldDetail{
			{Name: "NetBIOS", Raw: core.FormatHexBytes(raw), Value: fmt.Sprintf(core.Tr("长度不足 (%d < 4)", "Too short (%d < 4)"), len(raw))},
		}, true, raw
	}

	nbType := raw[0]
	nbLen := int(raw[1])<<16 | int(raw[2])<<8 | int(raw[3])
	fields = append(fields, core.FieldDetail{
		Name:  core.Tr("NetBIOS 会话头", "NetBIOS Session"),
		Raw:   core.FormatHexBytes(raw[0:4]),
		Value: fmt.Sprintf("type=0x%02X len=%d", nbType, nbLen),
	})

	if nbType != 0x00 {
		return fmt.Sprintf(core.Tr("非法 NetBIOS 类型 0x%02X", "Invalid NetBIOS type 0x%02X"), nbType), "BAD_NB", fields, true, raw
	}

	payload := raw[NetBIOSHeaderSize:]
	if len(payload) < SMB2HeaderSize {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("SMB2 载荷", "SMB2 Payload"),
			Raw:   core.FormatHexBytes(payload),
			Value: fmt.Sprintf(core.Tr("长度不足 (%d < 64)", "Too short (%d < 64)"), len(payload)),
		})
		return core.Tr("SMB2 帧头不完整", "Truncated SMB2 header"), "SHORT", fields, true, raw
	}

	if redacted, did := RedactSMB2ForLog(raw); did {
		rawRedacted = redacted
		payload = rawRedacted[NetBIOSHeaderSize:]
	}

	parts, splitErr := SplitCompound(payload)
	if splitErr != nil {
		// Fall back to decoding the first 64B header if possible.
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("复合链解析错误", "Compound Parse Error"),
			Raw:   core.FormatHexBytes(payload[:minInt(len(payload), 16)]),
			Value: splitErr.Error(),
		})
		return splitErr.Error(), "BAD_SMB2", fields, true, rawRedacted
	}

	var sumParts []string
	var fcParts []string
	for idx, pkt := range parts {
		prefix := ""
		if len(parts) > 1 {
			prefix = fmt.Sprintf("[#%d] ", idx+1)
		}
		h, err := DecodeHeader(pkt)
		if err != nil {
			fields = append(fields, core.FieldDetail{
				Name:  prefix + core.Tr("SMB2 协议头", "SMB2 Header"),
				Raw:   core.FormatHexBytes(pkt[:minInt(len(pkt), 16)]),
				Value: err.Error(),
			})
			sumParts = append(sumParts, err.Error())
			fcParts = append(fcParts, "BAD_HDR")
			isErr = true
			continue
		}

		cmdName := CommandName(h.Command)
		dirLabel := core.Tr("请求", "REQ")
		if h.IsResponse() {
			dirLabel = core.Tr("响应", "RESP")
		}
		fcParts = append(fcParts, cmdName)

		fields = append(fields,
			core.FieldDetail{
				Name:  prefix + "SMB2 Header",
				Raw:   core.FormatHexBytes(pkt[0:6]),
				Value: fmt.Sprintf("magic=\\xFESMB StructSize=64 %s", cmdName),
			},
			core.FieldDetail{
				Name:  prefix + core.Tr("命令 / 方向 / 额度", "Cmd / Dir / Credits"),
				Raw:   fmt.Sprintf("%04X / %04X", h.Command, h.Credits),
				Value: fmt.Sprintf("%s %s charge=%d credits=%d", cmdName, dirLabel, h.CreditCharge, h.Credits),
			},
			core.FieldDetail{
				Name:  prefix + core.Tr("标志 / 复合偏移", "Flags / NextCommand"),
				Raw:   fmt.Sprintf("0x%08X / %d", h.Flags, h.NextCommand),
				Value: formatHeaderFlags(h.Flags, h.NextCommand),
			},
			core.FieldDetail{
				Name:  prefix + "MessageId / TreeId / SessionId",
				Raw:   fmt.Sprintf("mid=%d tid=%d", h.MessageID, h.TreeID),
				Value: fmt.Sprintf("mid=%d tid=0x%X sid=0x%X", h.MessageID, h.TreeID, h.SessionID),
			},
		)

		statusTag := ""
		if h.IsResponse() {
			statusName := NTStatusName(h.Status)
			fields = append(fields, core.FieldDetail{
				Name:  prefix + "NTSTATUS",
				Raw:   fmt.Sprintf("0x%08X", h.Status),
				Value: fmt.Sprintf("%s (%s)", statusName, ntStatusDesc(h.Status)),
			})
			if h.Status != StatusSuccess {
				statusTag = " " + statusName
			}
			if h.Status >= 0xC0000000 && h.Status != StatusMoreProcessingRequired {
				isErr = true
			}
		}

		body := pkt[SMB2HeaderSize:]
		extra := describeCommandBody(prefix, h, pkt, body, &fields)
		if extra != "" {
			sumParts = append(sumParts, fmt.Sprintf("%s %s%s (%s)", cmdName, dirLabel, statusTag, extra))
		} else {
			sumParts = append(sumParts, fmt.Sprintf("%s %s%s", cmdName, dirLabel, statusTag))
		}
	}

	if len(parts) > 1 {
		summary = fmt.Sprintf(core.Tr("复合(%d): %s", "Compound(%d): %s"), len(parts), strings.Join(sumParts, " + "))
		fc = strings.Join(fcParts, "+")
	} else {
		summary = sumParts[0]
		fc = fcParts[0]
	}
	return summary, fc, fields, isErr, rawRedacted
}

func formatHeaderFlags(flags, nextCmd uint32) string {
	var tags []string
	if flags&FlagServerToRedir != 0 {
		tags = append(tags, "RESPONSE")
	} else {
		tags = append(tags, "REQUEST")
	}
	if flags&FlagAsyncCommand != 0 {
		tags = append(tags, "ASYNC")
	}
	if flags&FlagRelatedOps != 0 {
		tags = append(tags, "RELATED")
	}
	if flags&FlagSigned != 0 {
		tags = append(tags, "SIGNED")
	}
	if flags&FlagDFSOperations != 0 {
		tags = append(tags, "DFS")
	}
	if flags&FlagReplayOperation != 0 {
		tags = append(tags, "REPLAY")
	}
	if nextCmd > 0 {
		tags = append(tags, fmt.Sprintf("Next=%d", nextCmd))
	}
	return strings.Join(tags, "|")
}

func describeCommandBody(prefix string, h Header, pkt, body []byte, fields *[]core.FieldDetail) string {
	if len(body) < 2 {
		return ""
	}
	ss := binary.LittleEndian.Uint16(body[0:2])
	// Error response (MS-SMB2 §2.2.2)
	if h.IsResponse() && h.Status != StatusSuccess && h.Status != StatusMoreProcessingRequired && ss == 9 && len(body) >= 8 {
		*fields = append(*fields, core.FieldDetail{
			Name:  prefix + core.Tr("错误响应体", "Error Body"),
			Raw:   core.FormatHexBytes(body[:minInt(len(body), 9)]),
			Value: fmt.Sprintf("StructSize=9 ErrCtxCount=%d ByteCount=%d", body[2], binary.LittleEndian.Uint32(body[4:8])),
		})
		return ""
	}

	switch h.Command {
	case CmdNegotiate:
		if !h.IsResponse() && len(body) >= 36 {
			cnt := int(binary.LittleEndian.Uint16(body[2:4]))
			secMode := binary.LittleEndian.Uint16(body[4:6])
			var dnames []string
			for i := 0; i < cnt && 36+i*2+2 <= len(body); i++ {
				dnames = append(dnames, DialectName(binary.LittleEndian.Uint16(body[36+i*2:38+i*2])))
			}
			ctxOff := int(binary.LittleEndian.Uint32(body[28:32]))
			ctxCnt := int(binary.LittleEndian.Uint16(body[32:34]))
			*fields = append(*fields, core.FieldDetail{
				Name:  prefix + core.Tr("协商方言", "Negotiate Dialects"),
				Raw:   fmt.Sprintf("cnt=%d sec=0x%04X", cnt, secMode),
				Value: strings.Join(dnames, ", "),
			})
			if ctxCnt > 0 && ctxOff >= SMB2HeaderSize && ctxOff < len(pkt) {
				ctxs := DecodeNegotiateContexts(pkt[ctxOff:], ctxCnt)
				var cn []string
				for _, c := range ctxs {
					cn = append(cn, NegCtxName(c.Type))
				}
				*fields = append(*fields, core.FieldDetail{
					Name:  prefix + core.Tr("3.1.1 协商上下文", "3.1.1 Neg Contexts"),
					Raw:   fmt.Sprintf("off=%d cnt=%d", ctxOff, ctxCnt),
					Value: strings.Join(cn, ", "),
				})
			}
			return strings.Join(dnames, "/")
		}
		if h.IsResponse() && len(body) >= 64 {
			secMode := binary.LittleEndian.Uint16(body[2:4])
			dialect := binary.LittleEndian.Uint16(body[4:6])
			ctxCnt := int(binary.LittleEndian.Uint16(body[6:8]))
			caps := binary.LittleEndian.Uint32(body[24:28])
			maxTrans := binary.LittleEndian.Uint32(body[28:32])
			*fields = append(*fields, core.FieldDetail{
				Name:  prefix + core.Tr("选中方言 / 能力", "Dialect / Caps"),
				Raw:   fmt.Sprintf("0x%04X / 0x%08X", dialect, caps),
				Value: fmt.Sprintf("%s secMode=0x%04X maxTrans=%d negCtx=%d", DialectName(dialect), secMode, maxTrans, ctxCnt),
			})
			return DialectName(dialect)
		}

	case CmdSessionSetup:
		if !h.IsResponse() && len(body) >= 24 {
			secOff := int(binary.LittleEndian.Uint16(body[12:14]))
			secLen := int(binary.LittleEndian.Uint16(body[14:16]))
			prevSID := binary.LittleEndian.Uint64(body[16:24])
			desc := core.Tr("空令牌 (Guest/匿名)", "Empty token (Guest/Anon)")
			if secLen > 0 && secOff >= SMB2HeaderSize && secOff+secLen <= len(pkt) {
				desc = describeSecBlob(pkt[secOff : secOff+secLen])
			}
			*fields = append(*fields, core.FieldDetail{
				Name:  prefix + core.Tr("安全认证令牌", "Security Token"),
				Raw:   fmt.Sprintf("off=%d len=%d prevSID=0x%X", secOff, secLen, prevSID),
				Value: desc,
			})
			return desc
		}
		if h.IsResponse() && len(body) >= 8 {
			sflags := binary.LittleEndian.Uint16(body[2:4])
			secOff := int(binary.LittleEndian.Uint16(body[4:6]))
			secLen := int(binary.LittleEndian.Uint16(body[6:8]))
			ftag := ""
			if sflags&SessionFlagIsGuest != 0 {
				ftag = "GUEST"
			} else if sflags&SessionFlagIsNull != 0 {
				ftag = "NULL"
			}
			desc := ftag
			if secLen > 0 && secOff >= SMB2HeaderSize && secOff+secLen <= len(pkt) {
				sd := describeSecBlob(pkt[secOff : secOff+secLen])
				if desc != "" {
					desc += " | " + sd
				} else {
					desc = sd
				}
			}
			if desc == "" {
				desc = core.Tr("已建立会话", "Session established")
			}
			*fields = append(*fields, core.FieldDetail{
				Name:  prefix + core.Tr("会话标志 / 令牌", "SessionFlags / Token"),
				Raw:   fmt.Sprintf("flags=0x%04X len=%d", sflags, secLen),
				Value: desc,
			})
			return desc
		}

	case CmdTreeConnect:
		if !h.IsResponse() && len(body) >= 8 {
			po := int(binary.LittleEndian.Uint16(body[4:6]))
			pl := int(binary.LittleEndian.Uint16(body[6:8]))
			pathStr := ""
			if pl > 0 && po >= SMB2HeaderSize && po+pl <= len(pkt) {
				pathStr = decodeUTF16LE(pkt[po : po+pl])
			}
			*fields = append(*fields, core.FieldDetail{
				Name:  prefix + core.Tr("共享路径", "Share Path"),
				Raw:   fmt.Sprintf("off=%d len=%d", po, pl),
				Value: pathStr,
			})
			return pathStr
		}
		if h.IsResponse() && len(body) >= 16 {
			st := body[2]
			stName := map[uint8]string{ShareTypeDisk: "DISK", ShareTypePipe: "PIPE", ShareTypePrint: "PRINT"}[st]
			ma := binary.LittleEndian.Uint32(body[12:16])
			*fields = append(*fields, core.FieldDetail{
				Name:  prefix + core.Tr("共享类型 / 最大权限", "ShareType / MaxAccess"),
				Raw:   fmt.Sprintf("type=%d access=0x%08X", st, ma),
				Value: fmt.Sprintf("%s (0x%08X)", stName, ma),
			})
			return stName
		}

	case CmdCreate:
		if !h.IsResponse() && len(body) >= 56 {
			disp := binary.LittleEndian.Uint32(body[36:40])
			opts := binary.LittleEndian.Uint32(body[40:44])
			no := int(binary.LittleEndian.Uint16(body[44:46]))
			nl := int(binary.LittleEndian.Uint16(body[46:48]))
			name := "<root>"
			if nl > 0 && no >= SMB2HeaderSize && no+nl <= len(pkt) {
				name = decodeUTF16LE(pkt[no : no+nl])
			}
			*fields = append(*fields, core.FieldDetail{
				Name:  prefix + core.Tr("打开目标 / 策略", "Target / Disposition"),
				Raw:   fmt.Sprintf("disp=%d opts=0x%08X", disp, opts),
				Value: fmt.Sprintf("%s (disp=%d, dir=%v, delOnClose=%v)", name, disp, opts&CreateOptDirectoryFile != 0, opts&CreateOptDeleteOnClose != 0),
			})
			return name
		}
		if h.IsResponse() && len(body) >= 88 {
			act := binary.LittleEndian.Uint32(body[4:8])
			eof := binary.LittleEndian.Uint64(body[48:56])
			attrs := binary.LittleEndian.Uint32(body[56:60])
			fid := DecodeFileID(body[64:80])
			*fields = append(*fields, core.FieldDetail{
				Name:  prefix + "FileId / EndOfFile",
				Raw:   fid.String(),
				Value: fmt.Sprintf("action=%d eof=%d attrs=0x%08X", act, eof, attrs),
			})
			return fmt.Sprintf("eof=%d", eof)
		}

	case CmdClose:
		if !h.IsResponse() && len(body) >= 24 {
			fid := DecodeFileID(body[8:24])
			*fields = append(*fields, core.FieldDetail{Name: prefix + "FileId", Raw: fid.String(), Value: fmt.Sprintf("flags=0x%04X", binary.LittleEndian.Uint16(body[2:4]))})
			return fid.String()[:8]
		}
		if h.IsResponse() && len(body) >= 60 {
			eof := binary.LittleEndian.Uint64(body[48:56])
			*fields = append(*fields, core.FieldDetail{Name: prefix + core.Tr("关闭属性", "Close Attrs"), Raw: fmt.Sprintf("eof=%d", eof), Value: fmt.Sprintf("eof=%d attrs=0x%08X", eof, binary.LittleEndian.Uint32(body[56:60]))})
		}

	case CmdFlush:
		if !h.IsResponse() && len(body) >= 24 {
			fid := DecodeFileID(body[8:24])
			*fields = append(*fields, core.FieldDetail{Name: prefix + "FileId", Raw: fid.String(), Value: core.Tr("刷盘同步", "Flush to storage")})
		}

	case CmdRead:
		if !h.IsResponse() && len(body) >= 32 {
			rlen := binary.LittleEndian.Uint32(body[4:8])
			roff := binary.LittleEndian.Uint64(body[8:16])
			fid := DecodeFileID(body[16:32])
			*fields = append(*fields, core.FieldDetail{Name: prefix + core.Tr("读取范围", "Read Range"), Raw: fid.String(), Value: fmt.Sprintf("offset=%d length=%d", roff, rlen)})
			return fmt.Sprintf("off=%d len=%d", roff, rlen)
		}
		if h.IsResponse() && len(body) >= 16 {
			dlen := binary.LittleEndian.Uint32(body[4:8])
			*fields = append(*fields, core.FieldDetail{Name: prefix + core.Tr("返回数据", "Data Length"), Raw: fmt.Sprintf("off=%d", body[2]), Value: fmt.Sprintf("%d bytes", dlen)})
			return fmt.Sprintf("%dB", dlen)
		}

	case CmdWrite:
		if !h.IsResponse() && len(body) >= 32 {
			wlen := binary.LittleEndian.Uint32(body[4:8])
			woff := binary.LittleEndian.Uint64(body[8:16])
			fid := DecodeFileID(body[16:32])
			*fields = append(*fields, core.FieldDetail{Name: prefix + core.Tr("写入范围", "Write Range"), Raw: fid.String(), Value: fmt.Sprintf("offset=%d length=%d", woff, wlen)})
			return fmt.Sprintf("off=%d len=%d", woff, wlen)
		}
		if h.IsResponse() && len(body) >= 8 {
			cnt := binary.LittleEndian.Uint32(body[4:8])
			*fields = append(*fields, core.FieldDetail{Name: prefix + core.Tr("写入字节", "Bytes Written"), Raw: fmt.Sprintf("%d", cnt), Value: fmt.Sprintf("%d bytes", cnt)})
			return fmt.Sprintf("%dB", cnt)
		}

	case CmdQueryDirectory:
		if !h.IsResponse() && len(body) >= 32 {
			ic := body[2]
			fl := body[3]
			po := int(binary.LittleEndian.Uint16(body[24:26]))
			pl := int(binary.LittleEndian.Uint16(body[26:28]))
			pat := "*"
			if pl > 0 && po >= SMB2HeaderSize && po+pl <= len(pkt) {
				pat = decodeUTF16LE(pkt[po : po+pl])
			}
			*fields = append(*fields, core.FieldDetail{Name: prefix + core.Tr("目录查询", "QueryDir"), Raw: fmt.Sprintf("class=%d flags=0x%02X", ic, fl), Value: fmt.Sprintf("%s pattern=%q", InfoClassName(InfoTypeFile, ic), pat)})
			return pat
		}
		if h.IsResponse() && len(body) >= 8 {
			blen := binary.LittleEndian.Uint32(body[4:8])
			*fields = append(*fields, core.FieldDetail{Name: prefix + core.Tr("目录缓冲区", "Dir Buffer"), Raw: fmt.Sprintf("%dB", blen), Value: fmt.Sprintf("%d bytes", blen)})
			return fmt.Sprintf("%dB", blen)
		}

	case CmdQueryInfo:
		if !h.IsResponse() && len(body) >= 40 {
			it, ic := body[2], body[3]
			*fields = append(*fields, core.FieldDetail{Name: prefix + core.Tr("信息查询", "QueryInfo"), Raw: fmt.Sprintf("type=%d class=%d", it, ic), Value: InfoClassName(it, ic)})
			return InfoClassName(it, ic)
		}
		if h.IsResponse() && len(body) >= 8 {
			blen := binary.LittleEndian.Uint32(body[4:8])
			*fields = append(*fields, core.FieldDetail{Name: prefix + core.Tr("查询结果", "Info Buffer"), Raw: fmt.Sprintf("%dB", blen), Value: fmt.Sprintf("%d bytes", blen)})
			return fmt.Sprintf("%dB", blen)
		}

	case CmdSetInfo:
		if !h.IsResponse() && len(body) >= 32 {
			it, ic := body[2], body[3]
			blen := binary.LittleEndian.Uint32(body[4:8])
			*fields = append(*fields, core.FieldDetail{Name: prefix + core.Tr("信息设置", "SetInfo"), Raw: fmt.Sprintf("type=%d class=%d len=%d", it, ic, blen), Value: InfoClassName(it, ic)})
			return InfoClassName(it, ic)
		}

	case CmdEcho:
		*fields = append(*fields, core.FieldDetail{Name: prefix + "ECHO", Raw: fmt.Sprintf("StructSize=%d", ss), Value: core.Tr("心跳保活", "Keepalive echo")})
		return "keepalive"

	default:
		*fields = append(*fields, core.FieldDetail{Name: prefix + core.Tr("命令体", "Body"), Raw: fmt.Sprintf("StructSize=%d", ss), Value: fmt.Sprintf("%d bytes", len(body))})
	}
	return ""
}

func describeSecBlob(blob []byte) string {
	tok, _, wrapped := extractNTLMToken(blob)
	wrapStr := "RAW"
	if wrapped {
		wrapStr = "SPNEGO"
	}
	if len(tok) >= 12 && bytes.HasPrefix(tok, ntlmSignature) {
		msgType := binary.LittleEndian.Uint32(tok[8:12])
		switch msgType {
		case ntlmTypeNegotiate:
			return fmt.Sprintf("%s/NTLMSSP Type 1 Negotiate", wrapStr)
		case ntlmTypeChallenge:
			return fmt.Sprintf("%s/NTLMSSP Type 2 Challenge", wrapStr)
		case ntlmTypeAuthenticate:
			user := ""
			dom := ""
			if len(tok) >= 64 {
				flags := binary.LittleEndian.Uint32(tok[60:64])
				minOff := uint32(64)
				if flags&ntlmFlagVersion != 0 {
					minOff = 72
				}
				db, _ := decodeSecBuf(tok, 28, minOff)
				ub, _ := decodeSecBuf(tok, 36, minOff)
				if flags&ntlmFlagUnicode != 0 {
					user = decodeUTF16LE(ub)
					dom = decodeUTF16LE(db)
				} else {
					user = string(ub)
					dom = string(db)
				}
			}
			if user == "" {
				return fmt.Sprintf("%s/NTLMSSP Type 3 Auth (Anonymous) [%s]", wrapStr, core.Tr("已脱敏", "REDACTED"))
			}
			if dom != "" {
				return fmt.Sprintf("%s/NTLMSSP Type 3 Auth user=%s\\%s [%s]", wrapStr, dom, user, core.Tr("凭据已脱敏", "CREDS REDACTED"))
			}
			return fmt.Sprintf("%s/NTLMSSP Type 3 Auth user=%s [%s]", wrapStr, user, core.Tr("凭据已脱敏", "CREDS REDACTED"))
		}
	}
	if wrapped {
		return "SPNEGO NegTokenInit (NTLMSSP)"
	}
	return fmt.Sprintf("SecurityBlob (%dB)", len(blob))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
