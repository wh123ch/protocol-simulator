package quic

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

func fmtHexPreview(b []byte, maxBytes int) string {
	if len(b) == 0 {
		return "(empty)"
	}
	if len(b) > maxBytes {
		return strings.ToUpper(hex.EncodeToString(b[:maxBytes])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func longTypeName(t uint8) string {
	switch t {
	case LongTypeInitial:
		return "Initial"
	case LongType0RTT:
		return "0-RTT"
	case LongTypeHandshake:
		return "Handshake"
	case LongTypeRetry:
		return "Retry"
	default:
		return fmt.Sprintf("Long(0x%X)", t)
	}
}

func describeFrame(f Frame) string {
	switch {
	case f.Type == FramePadding:
		if f.PadLen > 0 {
			return fmt.Sprintf("PADDING x%dB", f.PadLen)
		}
		return "PADDING"
	case f.Type == FramePing:
		return "PING"
	case f.Type == FrameAck:
		return fmt.Sprintf("ACK largest=%d firstRange=%d extraRanges=%d delay=%d", f.LargestAck, f.FirstRange, len(f.AckRanges), f.AckDelay)
	case f.Type == FrameAckECN:
		return fmt.Sprintf("ACK_ECN largest=%d ranges=%d ect0=%d ect1=%d ce=%d", f.LargestAck, 1+len(f.AckRanges), f.ECT0, f.ECT1, f.ECNCE)
	case f.Type == FrameResetStream:
		return fmt.Sprintf("RESET_STREAM sid=%d err=0x%X final=%d", f.StreamID, f.ErrorCode, f.FinalSize)
	case f.Type == FrameStopSending:
		return fmt.Sprintf("STOP_SENDING sid=%d err=0x%X", f.StreamID, f.ErrorCode)
	case f.Type == FrameCrypto:
		return fmt.Sprintf("CRYPTO off=%d len=%d", f.Offset, len(f.Data))
	case f.Type == FrameNewToken:
		return fmt.Sprintf("NEW_TOKEN len=%d", len(f.Data))
	case f.Type >= FrameStreamBase && f.Type <= FrameStreamEnd:
		finStr := ""
		if f.Fin {
			finStr = " FIN"
		}
		return fmt.Sprintf("STREAM id=%d off=%d len=%d%s", f.StreamID, f.Offset, len(f.Data), finStr)
	case f.Type == FrameMaxData:
		return fmt.Sprintf("MAX_DATA max=%d", f.MaxVal)
	case f.Type == FrameMaxStreamData:
		return fmt.Sprintf("MAX_STREAM_DATA sid=%d max=%d", f.StreamID, f.MaxVal)
	case f.Type == FrameMaxStreamsBidi:
		return fmt.Sprintf("MAX_STREAMS_BIDI max=%d", f.MaxVal)
	case f.Type == FrameMaxStreamsUni:
		return fmt.Sprintf("MAX_STREAMS_UNI max=%d", f.MaxVal)
	case f.Type == FrameDataBlocked:
		return fmt.Sprintf("DATA_BLOCKED max=%d", f.MaxVal)
	case f.Type == FrameStreamDataBlocked:
		return fmt.Sprintf("STREAM_DATA_BLOCKED sid=%d max=%d", f.StreamID, f.MaxVal)
	case f.Type == FrameStreamsBlockedBidi:
		return fmt.Sprintf("STREAMS_BLOCKED_BIDI max=%d", f.MaxVal)
	case f.Type == FrameStreamsBlockedUni:
		return fmt.Sprintf("STREAMS_BLOCKED_UNI max=%d", f.MaxVal)
	case f.Type == FrameNewConnectionID:
		return fmt.Sprintf("NEW_CONNECTION_ID seq=%d retire=%d cid=%s", f.SeqNum, f.RetirePriorTo, fmtHexPreview(f.ConnID, 20))
	case f.Type == FrameRetireConnectionID:
		return fmt.Sprintf("RETIRE_CONNECTION_ID seq=%d", f.SeqNum)
	case f.Type == FramePathChallenge:
		return fmt.Sprintf("PATH_CHALLENGE %s", strings.ToUpper(hex.EncodeToString(f.PathData[:])))
	case f.Type == FramePathResponse:
		return fmt.Sprintf("PATH_RESPONSE %s", strings.ToUpper(hex.EncodeToString(f.PathData[:])))
	case f.Type == FrameConnectionClose:
		if f.Reason != "" {
			return fmt.Sprintf("CONNECTION_CLOSE %s frame=0x%X reason=%q", ErrorCodeText(f.ErrorCode), f.FrameType, f.Reason)
		}
		return fmt.Sprintf("CONNECTION_CLOSE %s frame=0x%X", ErrorCodeText(f.ErrorCode), f.FrameType)
	case f.Type == FrameConnectionCloseApp:
		if f.Reason != "" {
			return fmt.Sprintf("CONNECTION_CLOSE_APP err=0x%X reason=%q", f.ErrorCode, f.Reason)
		}
		return fmt.Sprintf("CONNECTION_CLOSE_APP err=0x%X", f.ErrorCode)
	case f.Type == FrameHandshakeDone:
		return "HANDSHAKE_DONE"
	default:
		return fmt.Sprintf("FRAME(0x%X)", f.Type)
	}
}

// DescribeQUICPacket produces human-readable summary, FC tag, and guaranteed non-empty Fields
// for any QUIC Long Header, Short Header, or malformed datagram.
func DescribeQUICPacket(raw []byte, decodedSummary string, frames []Frame) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	return DescribeQUICPacketFull(raw, "", 0, nil, false, decodedSummary, frames, "")
}

// DescribeQUICPacketFull enriches DescribeQUICPacket with encryption level, cipher suite,
// decoded packet number, key phase, and optional error description.
func DescribeQUICPacketFull(
	raw []byte,
	encLevel string,
	cipherSuite uint16,
	decodedPN *uint64,
	keyPhase bool,
	decodedSummary string,
	frames []Frame,
	errMsg string,
) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) == 0 {
		return core.Tr("QUIC 空数据报 (0B)", "QUIC empty datagram (0B)"), "ERR", []core.FieldDetail{
			{Name: "QUIC.Raw", Raw: "(empty)", Value: core.Tr("0 字节", "0 bytes")},
			{Name: "QUIC.Error", Raw: "EMPTY", Value: core.Tr("数据报为空", "Datagram is empty")},
		}, true
	}

	b0 := raw[0]
	isLong := (b0 & 0x80) != 0
	fixedBit := (b0 & 0x40) != 0

	if isLong {
		fields = append(fields, core.FieldDetail{
			Name:  "QUIC.HeaderForm",
			Raw:   fmt.Sprintf("0x%02X", b0),
			Value: fmt.Sprintf("Long Header (Fixed=%d)", boolToInt(fixedBit)),
		})
		if len(raw) < 6 {
			errText := errMsg
			if errText == "" {
				errText = fmt.Sprintf(core.Tr("Long Header 长度不足 6 字节 (%dB)", "Long Header shorter than 6 bytes (%dB)"), len(raw))
			}
			fields = append(fields,
				core.FieldDetail{Name: "QUIC.Raw", Raw: fmtHexPreview(raw, 32), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
				core.FieldDetail{Name: "QUIC.Error", Raw: "SHORT", Value: errText},
			)
			return core.Tr("QUIC 异常短包: ", "QUIC malformed short packet: ") + errText, "ERR", fields, true
		}

		ver := binary.BigEndian.Uint32(raw[1:5])
		fc = "LONG"
		if ver == QUICVersionNegotiation {
			fc = "VERNEG"
		} else {
			ltype := (b0 & 0x30) >> 4
			fc = strings.ToUpper(longTypeName(ltype))
		}
		fields = append(fields, core.FieldDetail{
			Name:  "QUIC.Version",
			Raw:   fmt.Sprintf("0x%08X", ver),
			Value: versionLabel(ver),
		})

		pos := 5
		dcidLen := int(raw[pos])
		pos++
		if ver == QUICVersion1 && dcidLen > MaxCIDLen && errMsg == "" {
			errMsg = fmt.Sprintf(core.Tr("DCID 长度 %d 超过 RFC 9000 上限 20", "DCID length %d exceeds RFC 9000 limit 20"), dcidLen)
		}
		if pos+dcidLen <= len(raw) {
			fields = append(fields, core.FieldDetail{
				Name:  "QUIC.DCID",
				Raw:   fmt.Sprintf("len=%d", dcidLen),
				Value: fmtHexPreview(raw[pos:pos+dcidLen], 20),
			})
			pos += dcidLen
		} else {
			if errMsg == "" {
				errMsg = fmt.Sprintf(core.Tr("Long Header DCID 被截断 (需要 %dB)", "Long Header DCID truncated (need %dB)"), dcidLen)
			}
			fields = append(fields, core.FieldDetail{
				Name:  "QUIC.DCID",
				Raw:   fmt.Sprintf("len=%d", dcidLen),
				Value: core.Tr("截断", "Truncated"),
			})
			pos = len(raw)
		}

		if pos < len(raw) {
			scidLen := int(raw[pos])
			pos++
			if ver == QUICVersion1 && scidLen > MaxCIDLen && errMsg == "" {
				errMsg = fmt.Sprintf(core.Tr("SCID 长度 %d 超过 RFC 9000 上限 20", "SCID length %d exceeds RFC 9000 limit 20"), scidLen)
			}
			if pos+scidLen <= len(raw) {
				fields = append(fields, core.FieldDetail{
					Name:  "QUIC.SCID",
					Raw:   fmt.Sprintf("len=%d", scidLen),
					Value: fmtHexPreview(raw[pos:pos+scidLen], 20),
				})
				pos += scidLen
			} else {
				if errMsg == "" {
					errMsg = fmt.Sprintf(core.Tr("Long Header SCID 被截断 (需要 %dB)", "Long Header SCID truncated (need %dB)"), scidLen)
				}
				fields = append(fields, core.FieldDetail{
					Name:  "QUIC.SCID",
					Raw:   fmt.Sprintf("len=%d", scidLen),
					Value: core.Tr("截断", "Truncated"),
				})
				pos = len(raw)
			}
		} else if errMsg == "" {
			errMsg = core.Tr("Long Header 缺少 SCID 长度字段", "Long Header missing SCID length field")
		}

		if ver != QUICVersionNegotiation {
			if !fixedBit && errMsg == "" {
				errMsg = core.Tr("Long Header Fixed Bit 为 0", "Long Header Fixed Bit is 0")
			}
			ltype := (b0 & 0x30) >> 4
			fields = append(fields, core.FieldDetail{
				Name:  "QUIC.PacketType",
				Raw:   fmt.Sprintf("0x%02X", ltype),
				Value: longTypeName(ltype),
			})
			if encLevel == "" {
				encLevel = longTypeName(ltype)
			}
			if ltype == LongTypeRetry {
				if len(raw)-pos >= 16 {
					tok := raw[pos : len(raw)-16]
					tag := raw[len(raw)-16:]
					fields = append(fields,
						core.FieldDetail{Name: "QUIC.RetryToken", Raw: fmt.Sprintf("%dB", len(tok)), Value: fmtHexPreview(tok, 24)},
						core.FieldDetail{Name: "QUIC.RetryTag", Raw: "16B", Value: fmtHexPreview(tag, 16)},
					)
				} else if errMsg == "" {
					errMsg = core.Tr("Retry 报文缺少 16B Integrity Tag", "Retry packet missing 16B Integrity Tag")
				}
			} else {
				if ltype == LongTypeInitial && pos < len(raw) {
					if tlen, tn, err := ReadVarInt(raw[pos:]); err == nil {
						pos += tn
						tokEnd := pos + int(tlen)
						if tokEnd <= len(raw) {
							fields = append(fields, core.FieldDetail{
								Name:  "QUIC.Token",
								Raw:   fmt.Sprintf("len=%d", tlen),
								Value: fmtHexPreview(raw[pos:tokEnd], 24),
							})
							pos = tokEnd
						}
					}
				}
				if pos < len(raw) {
					if plen, pln, err := ReadVarInt(raw[pos:]); err == nil {
						fields = append(fields, core.FieldDetail{
							Name:  "QUIC.Length",
							Raw:   fmt.Sprintf("%d", plen),
							Value: fmt.Sprintf(core.Tr("%d 字节 (PN+Payload+Tag)", "%d bytes (PN+Payload+Tag)"), plen),
						})
						pos += pln
					}
				}
			}
		} else if encLevel == "" {
			encLevel = "Unprotected"
		}
	} else {
		// Short Header (1-RTT)
		fc = "1-RTT"
		spin := (b0 & 0x20) != 0
		if encLevel == "" {
			encLevel = "1-RTT"
		}
		if !fixedBit && errMsg == "" {
			errMsg = core.Tr("Short Header Fixed Bit 为 0", "Short Header Fixed Bit is 0")
		}
		if len(raw) < 21 && errMsg == "" {
			errMsg = fmt.Sprintf(core.Tr("Short Header 过短 (%dB < 21B，不足以获取 16B HP Sample)", "Short Header too short (%dB < 21B, insufficient for 16B HP sample)"), len(raw))
		}
		fields = append(fields,
			core.FieldDetail{
				Name:  "QUIC.HeaderForm",
				Raw:   fmt.Sprintf("0x%02X", b0),
				Value: fmt.Sprintf("Short Header / 1-RTT (Fixed=%d)", boolToInt(fixedBit)),
			},
			core.FieldDetail{
				Name:  "QUIC.SpinBit",
				Raw:   fmt.Sprintf("%d", boolToInt(spin)),
				Value: fmt.Sprintf(core.Tr("延迟自旋位=%d", "Latency spin bit=%d"), boolToInt(spin)),
			},
		)
		if decodedPN != nil {
			fields = append(fields, core.FieldDetail{
				Name:  "QUIC.KeyPhase",
				Raw:   fmt.Sprintf("%d", boolToInt(keyPhase)),
				Value: fmt.Sprintf(core.Tr("密钥阶段 KeyPhase=%d", "Key phase KeyPhase=%d"), boolToInt(keyPhase)),
			})
		}
		if len(raw) >= 9 {
			fields = append(fields, core.FieldDetail{
				Name:  "QUIC.DCID",
				Raw:   "8B (preview)",
				Value: fmtHexPreview(raw[1:9], 8),
			})
		} else if len(raw) > 1 {
			fields = append(fields, core.FieldDetail{
				Name:  "QUIC.DCID",
				Raw:   fmt.Sprintf("%dB", len(raw)-1),
				Value: fmtHexPreview(raw[1:], 8),
			})
		}
	}

	if decodedPN != nil {
		fields = append(fields, core.FieldDetail{
			Name:  "QUIC.PacketNumber",
			Raw:   fmt.Sprintf("%d", *decodedPN),
			Value: fmt.Sprintf("PN=#%d", *decodedPN),
		})
	}
	fields = append(fields,
		core.FieldDetail{
			Name:  "QUIC.EncLevel",
			Raw:   encLevel,
			Value: fmt.Sprintf(core.Tr("加密级别: %s", "Encryption level: %s"), encLevel),
		},
		core.FieldDetail{
			Name:  "QUIC.CipherSuite",
			Raw:   fmt.Sprintf("0x%04X", cipherSuite),
			Value: CipherSuiteName(cipherSuite),
		},
		core.FieldDetail{
			Name:  "QUIC.DatagramSize",
			Raw:   fmt.Sprintf("%d", len(raw)),
			Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw)),
		},
	)

	var frameSummaries []string
	for i, f := range frames {
		txt := describeFrame(f)
		frameSummaries = append(frameSummaries, txt)
		if i < 8 {
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("Frame[%d].%s", i, FrameTypeName(f.Type)),
				Raw:   fmt.Sprintf("0x%02X", f.Type),
				Value: txt,
			})
		}
		if f.Type == FrameConnectionClose || f.Type == FrameConnectionCloseApp {
			if f.ErrorCode != ErrNoError {
				isErr = true
			}
		}
	}
	if len(frames) > 8 {
		fields = append(fields, core.FieldDetail{
			Name:  "Frames.More",
			Raw:   fmt.Sprintf("+%d", len(frames)-8),
			Value: fmt.Sprintf(core.Tr("另有 %d 个帧", "%d more frame(s)"), len(frames)-8),
		})
	}

	if errMsg != "" {
		isErr = true
		fields = append(fields, core.FieldDetail{
			Name:  "QUIC.Error",
			Raw:   "ERROR",
			Value: errMsg,
		})
	}

	switch {
	case decodedSummary != "":
		summary = decodedSummary
	case errMsg != "":
		summary = fmt.Sprintf("[%s] %s (%dB)", fc, errMsg, len(raw))
	case len(frameSummaries) > 0:
		pnPart := ""
		if decodedPN != nil {
			pnPart = fmt.Sprintf(" PN=%d", *decodedPN)
		}
		summary = fmt.Sprintf("[%s%s] %s", encLevel, pnPart, strings.Join(frameSummaries, ", "))
	default:
		summary = fmt.Sprintf(core.Tr("[%s] QUIC 报文 (%dB)", "[%s] QUIC packet (%dB)"), fc, len(raw))
	}
	if len(summary) > 180 {
		summary = summary[:177] + "..."
	}
	return summary, fc, fields, isErr
}

func versionLabel(v uint32) string {
	switch v {
	case QUICVersion1:
		return "QUIC v1 (RFC 9000)"
	case QUICVersionNegotiation:
		return "Version Negotiation"
	default:
		if (v & 0x0f0f0f0f) == 0x0a0a0a0a {
			return "Reserved GREASE Version"
		}
		return fmt.Sprintf("Unknown (0x%08X)", v)
	}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
