package rtmp

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"protosim/core"
)

var sensitiveQueryKeys = map[string]bool{
	"token":     true,
	"auth":      true,
	"sig":       true,
	"signature": true,
	"key":       true,
	"secret":    true,
	"pass":      true,
	"password":  true,
	"sign":      true,
	"txsecret":  true,
	"expires":   true,
}

// RedactURL masks sensitive query-string parameters in tcUrl/swfUrl/pageUrl/streamName.
func RedactURL(raw string) string {
	idx := strings.IndexByte(raw, '?')
	if idx < 0 {
		return raw
	}
	base := raw[:idx]
	qs := raw[idx+1:]
	vals, err := url.ParseQuery(qs)
	if err != nil {
		return base + "?***"
	}
	changed := false
	for k := range vals {
		if sensitiveQueryKeys[strings.ToLower(k)] {
			vals[k] = []string{"***"}
			changed = true
		}
	}
	if !changed {
		return raw
	}
	// Preserve deterministic key ordering via manual scan of original pairs.
	parts := strings.Split(qs, "&")
	for i, part := range parts {
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		key := part[:eq]
		if sensitiveQueryKeys[strings.ToLower(key)] {
			parts[i] = key + "=***"
		}
	}
	return base + "?" + strings.Join(parts, "&")
}

// RedactStreamKey masks stream keys when maskEnabled is true while keeping enough prefix for routing diagnosis.
func RedactStreamKey(stream string, maskEnabled bool) string {
	if stream == "" {
		return ""
	}
	s := RedactURL(stream)
	if !maskEnabled {
		return s
	}
	qIdx := strings.IndexByte(s, '?')
	base := s
	suffix := ""
	if qIdx >= 0 {
		base = s[:qIdx]
		suffix = "?***"
	}
	if len(base) <= 3 {
		return "***" + suffix
	}
	return base[:3] + "***" + suffix
}

func redactAppStream(appStream string, maskEnabled bool) string {
	if appStream == "" {
		return ""
	}
	slash := strings.IndexByte(appStream, '/')
	if slash < 0 {
		return RedactStreamKey(appStream, maskEnabled)
	}
	return appStream[:slash+1] + RedactStreamKey(appStream[slash+1:], maskEnabled)
}

func hexPreview(b []byte, limit int) string {
	if len(b) == 0 {
		return ""
	}
	if limit <= 0 {
		limit = 32
	}
	if len(b) > limit {
		return strings.ToUpper(hex.EncodeToString(b[:limit])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// DescribeHandshake converts a HandshakeInfo event into localized summary, FC, and non-empty Fields.
func DescribeHandshake(info HandshakeInfo) (summary, fc string, fields []core.FieldDetail) {
	fc = "HS_" + strings.ReplaceAll(strings.ToUpper(info.Stage), "+", "_")
	fields = []core.FieldDetail{
		{Name: "handshake.stage", Raw: info.Stage, Value: info.Stage},
		{Name: "handshake.version", Raw: fmt.Sprintf("0x%02X", info.Version), Value: versionLabel(info.Version)},
		{Name: "handshake.mode", Raw: info.Mode, Value: info.Mode},
	}
	if info.Stage != "C0" && info.Stage != "S0" {
		fields = append(fields,
			core.FieldDetail{Name: "handshake.time", Raw: strconv.FormatUint(uint64(info.Time), 10), Value: fmt.Sprintf("%d ms", info.Time)},
		)
		if info.Stage == "C2" || info.Stage == "S2" || info.Stage == "S0+S1+S2" {
			fields = append(fields, core.FieldDetail{Name: "handshake.time2", Raw: strconv.FormatUint(uint64(info.Time2), 10), Value: fmt.Sprintf("%d ms", info.Time2)})
		} else {
			zeroNote := "Simple (0)"
			if info.Zero != 0 {
				zeroNote = "complex_detected"
			}
			fields = append(fields, core.FieldDetail{Name: "handshake.zero", Raw: fmt.Sprintf("0x%08X", info.Zero), Value: zeroNote})
		}
		if info.RandomLen > 0 {
			fields = append(fields,
				core.FieldDetail{Name: "handshake.random_len", Raw: strconv.Itoa(info.RandomLen), Value: fmt.Sprintf("%d B", info.RandomLen)},
				core.FieldDetail{Name: "handshake.random_prefix", Raw: info.RandomPrefixHex, Value: info.RandomPrefixHex},
			)
		}
	}
	if info.EchoMatch != nil {
		m := "false"
		if *info.EchoMatch {
			m = "true"
		}
		fields = append(fields, core.FieldDetail{Name: "handshake.echo_match", Raw: m, Value: m})
	}
	switch info.Mode {
	case "rtmpe_rejected":
		summary = fmt.Sprintf(core.Tr("拒绝 RTMPE 加密握手 %s (ver=0x%02X)", "Rejected RTMPE handshake %s (ver=0x%02X)"), info.Stage, info.Version)
	case "unsupported":
		summary = fmt.Sprintf(core.Tr("不支持的握手版本 %s (ver=0x%02X)", "Unsupported handshake version %s (ver=0x%02X)"), info.Stage, info.Version)
	case "complex_fallback":
		summary = fmt.Sprintf(core.Tr("握手 %s (ver=0x%02X, 检测到 Complex 指纹→Simple 回显)", "Handshake %s (ver=0x%02X, complex detected -> simple echo)"), info.Stage, info.Version)
	default:
		summary = fmt.Sprintf(core.Tr("握手 %s (ver=0x%02X, Simple)", "Handshake %s (ver=0x%02X, Simple)"), info.Stage, info.Version)
	}
	return summary, fc, fields
}

func versionLabel(v byte) string {
	switch v {
	case 0x03:
		return "RTMP 1.0 (3)"
	case 0x06, 0x08, 0x09:
		return fmt.Sprintf("RTMPE (%d, unsupported)", v)
	default:
		return fmt.Sprintf("Unknown (%d)", v)
	}
}

func appendChunkFields(fields []core.FieldDetail, hdr ChunkHeader) []core.FieldDetail {
	fields = append(fields,
		core.FieldDetail{Name: "chunk.fmt", Raw: strconv.Itoa(int(hdr.Fmt)), Value: fmt.Sprintf("Type %d", hdr.Fmt)},
		core.FieldDetail{Name: "chunk.csid", Raw: strconv.FormatUint(uint64(hdr.CSID), 10), Value: fmt.Sprintf("%d", hdr.CSID)},
		core.FieldDetail{Name: "chunk.basic_hdr_len", Raw: strconv.Itoa(hdr.BasicHdrLen), Value: fmt.Sprintf("%d B", hdr.BasicHdrLen)},
	)
	if hdr.Fmt == 0 {
		fields = append(fields, core.FieldDetail{Name: "chunk.timestamp", Raw: fmt.Sprintf("0x%06X", hdr.RawTS), Value: fmt.Sprintf("%d ms", hdr.RawTS)})
	} else {
		fields = append(fields, core.FieldDetail{Name: "chunk.timestamp_delta", Raw: fmt.Sprintf("0x%06X", hdr.RawTS), Value: fmt.Sprintf("%d ms", hdr.RawTS)})
	}
	if hdr.HasExtTS {
		fields = append(fields, core.FieldDetail{Name: "chunk.extended_timestamp", Raw: fmt.Sprintf("0x%08X", hdr.ExtTS), Value: fmt.Sprintf("%d ms", hdr.ExtTS)})
	}
	fields = append(fields,
		core.FieldDetail{Name: "chunk.calc_timestamp", Raw: strconv.FormatUint(uint64(hdr.CalcTimestamp), 10), Value: fmt.Sprintf("%d ms", hdr.CalcTimestamp)},
		core.FieldDetail{Name: "chunk.msg_len", Raw: strconv.FormatUint(uint64(hdr.MsgLen), 10), Value: fmt.Sprintf("%d B", hdr.MsgLen)},
		core.FieldDetail{Name: "chunk.msg_type_id", Raw: strconv.Itoa(int(hdr.MsgTypeID)), Value: MsgTypeName(hdr.MsgTypeID)},
		core.FieldDetail{Name: "chunk.msg_stream_id", Raw: strconv.FormatUint(uint64(hdr.MsgStreamID), 10), Value: fmt.Sprintf("%d (fmt0 LE)", hdr.MsgStreamID)},
	)
	return fields
}

// DescribeMessage produces localized summary, FC, non-empty Fields, redacted RawHex, and isErr for any RTMP message.
func DescribeMessage(msg *Message, maskStreamKey bool) (summary, fc string, fields []core.FieldDetail, rawHex string, isErr bool) {
	if msg == nil {
		return core.Tr("RTMP 空消息", "RTMP empty message"), "EMPTY", []core.FieldDetail{
			{Name: "chunk.error", Raw: "nil", Value: "nil message"},
		}, "", true
	}
	fields = make([]core.FieldDetail, 0, 20)
	fields = appendChunkFields(fields, msg.Header)
	rawHex = hexPreview(msg.Header.RawHeader, 20)
	if len(msg.Payload) > 0 && msg.TypeID != MsgVideo && msg.TypeID != MsgAudio {
		if rawHex != "" {
			rawHex += " | "
		}
		rawHex += hexPreview(msg.Payload, 32)
	} else if len(msg.Payload) > 0 {
		if rawHex != "" {
			rawHex += " | "
		}
		rawHex += hexPreview(msg.Payload, 16)
	}

	switch msg.TypeID {
	case MsgSetChunkSize:
		fc = "SET_CHUNK"
		if len(msg.Payload) >= 4 {
			raw := binary.BigEndian.Uint32(msg.Payload[:4])
			msb := (raw >> 31) & 1
			sz := raw & MaxChunkSize
			fields = append(fields,
				core.FieldDetail{Name: "ctrl.chunk_size", Raw: fmt.Sprintf("0x%08X", raw), Value: fmt.Sprintf("%d B (msb=%d)", sz, msb)},
			)
			summary = fmt.Sprintf(core.Tr("Set Chunk Size = %d B", "Set Chunk Size = %d B"), sz)
			if msb != 0 || sz == 0 {
				isErr = true
			}
		} else {
			summary = core.Tr("Set Chunk Size (长度不足)", "Set Chunk Size (truncated)")
			isErr = true
		}

	case MsgAbort:
		fc = "ABORT"
		if len(msg.Payload) >= 4 {
			csid := binary.BigEndian.Uint32(msg.Payload[:4])
			fields = append(fields, core.FieldDetail{Name: "ctrl.abort_csid", Raw: strconv.FormatUint(uint64(csid), 10), Value: fmt.Sprintf("csid=%d", csid)})
			summary = fmt.Sprintf(core.Tr("Abort Message (csid=%d)", "Abort Message (csid=%d)"), csid)
		} else {
			summary = core.Tr("Abort Message (长度不足)", "Abort Message (truncated)")
			isErr = true
		}

	case MsgAck:
		fc = "ACK"
		if len(msg.Payload) >= 4 {
			seq := binary.BigEndian.Uint32(msg.Payload[:4])
			fields = append(fields, core.FieldDetail{Name: "ctrl.ack_seq", Raw: strconv.FormatUint(uint64(seq), 10), Value: fmt.Sprintf("%d B", seq)})
			summary = fmt.Sprintf(core.Tr("Acknowledgement (seq=%d)", "Acknowledgement (seq=%d)"), seq)
		} else {
			summary = core.Tr("Acknowledgement (长度不足)", "Acknowledgement (truncated)")
			isErr = true
		}

	case MsgUserControl:
		fc = "UCM"
		if len(msg.Payload) >= 2 {
			ev := binary.BigEndian.Uint16(msg.Payload[:2])
			evName := UCMEventName(ev)
			fields = append(fields, core.FieldDetail{Name: "ctrl.ucm_event", Raw: strconv.Itoa(int(ev)), Value: evName})
			switch ev {
			case UCMStreamBegin, UCMStreamEOF, UCMStreamDry, UCMStreamIsRecorded:
				if len(msg.Payload) >= 6 {
					sid := binary.BigEndian.Uint32(msg.Payload[2:6])
					fields = append(fields, core.FieldDetail{Name: "ctrl.ucm_stream_id", Raw: strconv.FormatUint(uint64(sid), 10), Value: fmt.Sprintf("streamID=%d", sid)})
					summary = fmt.Sprintf("UserControl %s (streamID=%d)", evName, sid)
				} else {
					summary = fmt.Sprintf("UserControl %s", evName)
				}
			case UCMSetBufferLength:
				if len(msg.Payload) >= 10 {
					sid := binary.BigEndian.Uint32(msg.Payload[2:6])
					ms := binary.BigEndian.Uint32(msg.Payload[6:10])
					fields = append(fields,
						core.FieldDetail{Name: "ctrl.ucm_stream_id", Raw: strconv.FormatUint(uint64(sid), 10), Value: fmt.Sprintf("%d", sid)},
						core.FieldDetail{Name: "ctrl.buffer_ms", Raw: strconv.FormatUint(uint64(ms), 10), Value: fmt.Sprintf("%d ms", ms)},
					)
					summary = fmt.Sprintf("SetBufferLength (stream=%d, %dms)", sid, ms)
				} else {
					summary = "SetBufferLength"
				}
			case UCMPingRequest, UCMPingResponse:
				if len(msg.Payload) >= 6 {
					ts := binary.BigEndian.Uint32(msg.Payload[2:6])
					fields = append(fields, core.FieldDetail{Name: "ctrl.ping_ts", Raw: strconv.FormatUint(uint64(ts), 10), Value: fmt.Sprintf("%d ms", ts)})
					summary = fmt.Sprintf("%s (ts=%d)", evName, ts)
				} else {
					summary = evName
				}
			default:
				summary = fmt.Sprintf("UserControl %s (%dB)", evName, len(msg.Payload)-2)
			}
		} else {
			summary = core.Tr("User Control (长度不足)", "User Control (truncated)")
			isErr = true
		}

	case MsgWindowAckSize:
		fc = "WIN_ACK"
		if len(msg.Payload) >= 4 {
			sz := binary.BigEndian.Uint32(msg.Payload[:4])
			fields = append(fields, core.FieldDetail{Name: "ctrl.window_ack_size", Raw: strconv.FormatUint(uint64(sz), 10), Value: fmt.Sprintf("%d B", sz)})
			summary = fmt.Sprintf("Window Ack Size = %d B", sz)
		} else {
			summary = core.Tr("Window Ack Size (长度不足)", "Window Ack Size (truncated)")
			isErr = true
		}

	case MsgSetPeerBandwidth:
		fc = "PEER_BW"
		if len(msg.Payload) >= 5 {
			sz := binary.BigEndian.Uint32(msg.Payload[:4])
			lt := msg.Payload[4]
			ltName := "Hard"
			switch lt {
			case BandwidthSoft:
				ltName = "Soft"
			case BandwidthDynamic:
				ltName = "Dynamic"
			}
			fields = append(fields,
				core.FieldDetail{Name: "ctrl.window_ack_size", Raw: strconv.FormatUint(uint64(sz), 10), Value: fmt.Sprintf("%d B", sz)},
				core.FieldDetail{Name: "ctrl.limit_type", Raw: strconv.Itoa(int(lt)), Value: ltName},
			)
			summary = fmt.Sprintf("Set Peer Bandwidth = %d B (%s)", sz, ltName)
		} else {
			summary = core.Tr("Set Peer Bandwidth (长度不足)", "Set Peer Bandwidth (truncated)")
			isErr = true
		}

	case MsgAMF0Cmd, MsgAMF3Cmd:
		var vals []any
		var err error
		if msg.TypeID == MsgAMF3Cmd {
			var leadZero bool
			vals, leadZero, err = UnwrapAMF3Payload(msg.Payload)
			fields = append(fields, core.FieldDetail{Name: "amf3.leading_zero", Raw: strconv.FormatBool(leadZero), Value: strconv.FormatBool(leadZero)})
		} else {
			vals, err = DecodeAMF0Values(msg.Payload)
		}
		if err != nil || len(vals) == 0 {
			fc = "CMD_ERR"
			isErr = true
			if err != nil {
				fields = append(fields, core.FieldDetail{Name: "cmd.error", Raw: "decode_err", Value: err.Error()})
				summary = fmt.Sprintf(core.Tr("AMF 命令解码失败: %v", "AMF command decode failed: %v"), err)
			} else {
				fields = append(fields, core.FieldDetail{Name: "cmd.error", Raw: "empty", Value: core.Tr("命令载荷为空", "Empty command payload")})
				summary = core.Tr("AMF 空命令", "AMF empty command")
			}
		} else {
			cmdName, _ := vals[0].(string)
			if cmdName == "" {
				cmdName = FormatAMF0Short(vals[0])
			}
			fc = strings.ToUpper(cmdName)
			if len(fc) > 12 {
				fc = fc[:12]
			}
			fields = append(fields, core.FieldDetail{Name: "cmd.name", Raw: cmdName, Value: cmdName})
			txID := 0.0
			if len(vals) >= 2 {
				if n, ok := vals[1].(float64); ok {
					txID = n
				}
				fields = append(fields, core.FieldDetail{Name: "cmd.tx_id", Raw: strconv.FormatFloat(txID, 'f', -1, 64), Value: strconv.FormatFloat(txID, 'f', -1, 64)})
			}
			fields, summary, isErr = appendCmdFields(fields, cmdName, txID, vals, maskStreamKey)
		}

	case MsgAMF0Data, MsgAMF3Data:
		fc = "DATA"
		var vals []any
		var err error
		if msg.TypeID == MsgAMF3Data {
			var leadZero bool
			vals, leadZero, err = UnwrapAMF3Payload(msg.Payload)
			fields = append(fields, core.FieldDetail{Name: "amf3.leading_zero", Raw: strconv.FormatBool(leadZero), Value: strconv.FormatBool(leadZero)})
		} else {
			vals, err = DecodeAMF0Values(msg.Payload)
		}
		if err != nil || len(vals) == 0 {
			isErr = err != nil
			summary = fmt.Sprintf("Data (%dB)", len(msg.Payload))
			if err != nil {
				fields = append(fields, core.FieldDetail{Name: "data.error", Raw: "decode_err", Value: err.Error()})
			}
		} else {
			evName, clean, stripped := StripSetDataFrame(vals)
			fields = append(fields,
				core.FieldDetail{Name: "data.has_set_data_frame", Raw: strconv.FormatBool(stripped), Value: strconv.FormatBool(stripped)},
				core.FieldDetail{Name: "data.event_name", Raw: evName, Value: evName},
			)
			if len(clean) >= 2 {
				appendMetaFields(&fields, clean[1])
			}
			if stripped {
				summary = fmt.Sprintf("Data @setDataFrame -> %s (%dB)", evName, len(msg.Payload))
			} else {
				summary = fmt.Sprintf("Data %s (%dB)", evName, len(msg.Payload))
			}
		}

	case MsgVideo:
		fc = "VIDEO"
		info, err := ParseVideoTag(msg.Payload)
		if err != nil {
			isErr = true
			fields = append(fields, core.FieldDetail{Name: "video.error", Raw: "parse_err", Value: err.Error()})
			summary = fmt.Sprintf(core.Tr("Video 解析失败: %v", "Video parse failed: %v"), err)
		} else {
			fields = append(fields,
				core.FieldDetail{Name: "video.is_ex_header", Raw: strconv.FormatBool(info.IsExHeader), Value: strconv.FormatBool(info.IsExHeader)},
				core.FieldDetail{Name: "video.frame_type", Raw: strconv.Itoa(int(info.FrameType)), Value: videoFrameTypeName(info.FrameType)},
				core.FieldDetail{Name: "video.codec_id", Raw: strconv.Itoa(int(info.CodecID)), Value: videoCodecName(info.CodecID)},
				core.FieldDetail{Name: "video.payload_len", Raw: strconv.Itoa(info.PayloadLen), Value: fmt.Sprintf("%d B", info.PayloadLen)},
			)
			if info.IsExHeader {
				fc = "VIDEO_EX"
				summary = fmt.Sprintf(core.Tr("Enhanced RTMP Video (未实现边界, %dB)", "Enhanced RTMP Video (unsupported boundary, %dB)"), info.PayloadLen)
			} else if info.CodecID == VideoCodecAVC {
				pktLabel := "NALU"
				switch info.AVCPacketType {
				case AVCPacketSeqHeader:
					pktLabel = "SeqHeader"
				case AVCPacketEndOfSeq:
					pktLabel = "EndOfSeq"
				}
				fields = append(fields,
					core.FieldDetail{Name: "video.avc_packet_type", Raw: strconv.Itoa(int(info.AVCPacketType)), Value: pktLabel},
					core.FieldDetail{Name: "video.composition_time_ms", Raw: strconv.Itoa(int(info.CTSMs)), Value: fmt.Sprintf("%d ms", info.CTSMs)},
				)
				if info.AVCPacketType == AVCPacketSeqHeader {
					fc = "AVC_SEQ"
					fields = append(fields,
						core.FieldDetail{Name: "video.avcc_profile", Raw: fmt.Sprintf("0x%02X", info.Profile), Value: strconv.Itoa(int(info.Profile))},
						core.FieldDetail{Name: "video.avcc_level", Raw: fmt.Sprintf("0x%02X", info.Level), Value: fmt.Sprintf("%.1f", float64(info.Level)/10)},
						core.FieldDetail{Name: "video.sps_len", Raw: strconv.Itoa(info.SPSLen), Value: fmt.Sprintf("%d B", info.SPSLen)},
						core.FieldDetail{Name: "video.pps_len", Raw: strconv.Itoa(info.PPSLen), Value: fmt.Sprintf("%d B", info.PPSLen)},
					)
					summary = fmt.Sprintf("AVC SeqHeader (profile=%d, lvl=%.1f, SPS=%dB, PPS=%dB)", info.Profile, float64(info.Level)/10, info.SPSLen, info.PPSLen)
				} else if info.AVCPacketType == AVCPacketNALU {
					names := make([]string, 0, len(info.NALUTypes))
					for _, nt := range info.NALUTypes {
						names = append(names, naluTypeName(nt))
					}
					nstr := strings.Join(names, ",")
					fields = append(fields,
						core.FieldDetail{Name: "video.nalu_count", Raw: strconv.Itoa(info.NALUCount), Value: strconv.Itoa(info.NALUCount)},
						core.FieldDetail{Name: "video.nalu_types", Raw: nstr, Value: nstr},
					)
					if info.FrameType == VideoFrameKey {
						fc = "VID_KEY"
					}
					summary = fmt.Sprintf("Video %s %s [%s] ts=%d (%dB)", videoFrameTypeName(info.FrameType), pktLabel, nstr, msg.Timestamp, info.PayloadLen)
				} else {
					summary = fmt.Sprintf("Video AVC EndOfSeq ts=%d", msg.Timestamp)
				}
			} else {
				summary = fmt.Sprintf("Video %s %s ts=%d (%dB)", videoFrameTypeName(info.FrameType), videoCodecName(info.CodecID), msg.Timestamp, info.PayloadLen)
			}
		}

	case MsgAudio:
		fc = "AUDIO"
		info, err := ParseAudioTag(msg.Payload)
		if err != nil {
			isErr = true
			fields = append(fields, core.FieldDetail{Name: "audio.error", Raw: "parse_err", Value: err.Error()})
			summary = fmt.Sprintf(core.Tr("Audio 解析失败: %v", "Audio parse failed: %v"), err)
		} else {
			fields = append(fields,
				core.FieldDetail{Name: "audio.is_ex_header", Raw: strconv.FormatBool(info.IsExHeader), Value: strconv.FormatBool(info.IsExHeader)},
				core.FieldDetail{Name: "audio.sound_format", Raw: strconv.Itoa(int(info.SoundFormat)), Value: audioFormatName(info.SoundFormat)},
				core.FieldDetail{Name: "audio.sound_rate", Raw: strconv.Itoa(int(info.SoundRate)), Value: strconv.Itoa(int(info.SoundRate))},
				core.FieldDetail{Name: "audio.sound_size", Raw: strconv.Itoa(int(info.SoundSize)), Value: strconv.Itoa(int(info.SoundSize))},
				core.FieldDetail{Name: "audio.sound_type", Raw: strconv.Itoa(int(info.SoundType)), Value: strconv.Itoa(int(info.SoundType))},
				core.FieldDetail{Name: "audio.payload_len", Raw: strconv.Itoa(info.PayloadLen), Value: fmt.Sprintf("%d B", info.PayloadLen)},
			)
			if info.IsExHeader {
				fc = "AUDIO_EX"
				summary = fmt.Sprintf(core.Tr("Enhanced RTMP Audio (未实现边界, %dB)", "Enhanced RTMP Audio (unsupported boundary, %dB)"), info.PayloadLen)
			} else if info.SoundFormat == AudioFormatAAC {
				pktLabel := "Raw"
				if info.AACPacketType == AACPacketSeqHeader {
					pktLabel = "SeqHeader"
					fc = "AAC_SEQ"
					fields = append(fields,
						core.FieldDetail{Name: "audio.asc_aot", Raw: strconv.Itoa(int(info.AOT)), Value: fmt.Sprintf("AOT=%d", info.AOT)},
						core.FieldDetail{Name: "audio.asc_sample_rate", Raw: strconv.Itoa(info.SampleRateHz), Value: fmt.Sprintf("%d Hz", info.SampleRateHz)},
						core.FieldDetail{Name: "audio.asc_channels", Raw: strconv.Itoa(int(info.Channels)), Value: fmt.Sprintf("%d ch", info.Channels)},
					)
					summary = fmt.Sprintf("AAC SeqHeader (AOT=%d, %dHz, %dch)", info.AOT, info.SampleRateHz, info.Channels)
				} else {
					summary = fmt.Sprintf("Audio AAC %s ts=%d (%dB)", pktLabel, msg.Timestamp, info.PayloadLen)
				}
				fields = append(fields, core.FieldDetail{Name: "audio.aac_packet_type", Raw: strconv.Itoa(int(info.AACPacketType)), Value: pktLabel})
			} else {
				summary = fmt.Sprintf("Audio %s ts=%d (%dB)", audioFormatName(info.SoundFormat), msg.Timestamp, info.PayloadLen)
			}
		}

	case MsgAggregate:
		fc = "AGGREGATE"
		subs, err := ParseAggregate(msg.Payload, msg.StreamID)
		fields = append(fields,
			core.FieldDetail{Name: "agg.sub_count", Raw: strconv.Itoa(len(subs)), Value: strconv.Itoa(len(subs))},
			core.FieldDetail{Name: "agg.total_len", Raw: strconv.Itoa(len(msg.Payload)), Value: fmt.Sprintf("%d B", len(msg.Payload))},
		)
		if err != nil {
			isErr = true
			fields = append(fields, core.FieldDetail{Name: "agg.error", Raw: "parse_err", Value: err.Error()})
		}
		summary = fmt.Sprintf("Aggregate (%d sub-msgs, %dB)", len(subs), len(msg.Payload))

	case MsgAMF0SO, MsgAMF3SO:
		fc = "SHARED_OBJ"
		fields = append(fields, core.FieldDetail{Name: "so.status", Raw: "boundary", Value: core.Tr("未实现 Shared Object 状态同步", "Shared Object sync not implemented")})
		summary = fmt.Sprintf("%s (%dB, boundary)", MsgTypeName(msg.TypeID), len(msg.Payload))

	default:
		fc = fmt.Sprintf("TYPE_%d", msg.TypeID)
		fields = append(fields, core.FieldDetail{Name: "msg.payload_len", Raw: strconv.Itoa(len(msg.Payload)), Value: fmt.Sprintf("%d B", len(msg.Payload))})
		summary = fmt.Sprintf("RTMP %s (%dB)", MsgTypeName(msg.TypeID), len(msg.Payload))
	}
	return summary, fc, fields, rawHex, isErr
}

func appendCmdFields(fields []core.FieldDetail, cmdName string, txID float64, vals []any, maskStreamKey bool) ([]core.FieldDetail, string, bool) {
	isErr := false
	summary := fmt.Sprintf("CMD %s (tx=%.0f)", cmdName, txID)
	switch cmdName {
	case "connect":
		if len(vals) >= 3 {
			if obj, ok := vals[2].(AMFObject); ok {
				app := obj.GetString("app")
				tcURL := RedactURL(obj.GetString("tcUrl"))
				flashVer := obj.GetString("flashVer")
				swfURL := RedactURL(obj.GetString("swfUrl"))
				pageURL := RedactURL(obj.GetString("pageUrl"))
				if app != "" {
					fields = append(fields, core.FieldDetail{Name: "cmd.app", Raw: app, Value: app})
				}
				if tcURL != "" {
					fields = append(fields, core.FieldDetail{Name: "cmd.tc_url", Raw: tcURL, Value: tcURL})
				}
				if flashVer != "" {
					fields = append(fields, core.FieldDetail{Name: "cmd.flash_ver", Raw: flashVer, Value: flashVer})
				}
				if swfURL != "" {
					fields = append(fields, core.FieldDetail{Name: "cmd.swf_url", Raw: swfURL, Value: swfURL})
				}
				if pageURL != "" {
					fields = append(fields, core.FieldDetail{Name: "cmd.page_url", Raw: pageURL, Value: pageURL})
				}
				if v, ok := obj.GetFloat("audioCodecs"); ok {
					fields = append(fields, core.FieldDetail{Name: "cmd.audio_codecs", Raw: fmt.Sprintf("0x%04X", uint32(v)), Value: fmt.Sprintf("0x%04X", uint32(v))})
				}
				if v, ok := obj.GetFloat("videoCodecs"); ok {
					fields = append(fields, core.FieldDetail{Name: "cmd.video_codecs", Raw: fmt.Sprintf("0x%04X", uint32(v)), Value: fmt.Sprintf("0x%04X", uint32(v))})
				}
				if v, ok := obj.GetFloat("objectEncoding"); ok {
					fields = append(fields, core.FieldDetail{Name: "cmd.object_encoding", Raw: strconv.Itoa(int(v)), Value: fmt.Sprintf("AMF%d", int(v))})
				}
				summary = fmt.Sprintf("connect (app=%s, tcUrl=%s)", app, tcURL)
			}
		}

	case "releaseStream", "FCPublish", "FCUnpublish":
		if len(vals) >= 4 {
			if sn, ok := vals[3].(string); ok {
				masked := RedactStreamKey(sn, maskStreamKey)
				fields = append(fields, core.FieldDetail{Name: "cmd.stream_name", Raw: masked, Value: masked})
				summary = fmt.Sprintf("%s (stream=%s)", cmdName, masked)
			}
		}

	case "publish":
		sn := ""
		ptype := "live"
		if len(vals) >= 4 {
			if s, ok := vals[3].(string); ok {
				sn = s
			}
		}
		if len(vals) >= 5 {
			if s, ok := vals[4].(string); ok && s != "" {
				ptype = s
			}
		}
		masked := RedactStreamKey(sn, maskStreamKey)
		fields = append(fields,
			core.FieldDetail{Name: "cmd.stream_name", Raw: masked, Value: masked},
			core.FieldDetail{Name: "cmd.publish_type", Raw: ptype, Value: ptype},
		)
		summary = fmt.Sprintf("publish (stream=%s, type=%s)", masked, ptype)

	case "play":
		sn := ""
		if len(vals) >= 4 {
			if s, ok := vals[3].(string); ok {
				sn = s
			}
		}
		start := -2.0
		dur := -1.0
		reset := true
		if len(vals) >= 5 {
			if v, ok := vals[4].(float64); ok {
				start = v
			}
		}
		if len(vals) >= 6 {
			if v, ok := vals[5].(float64); ok {
				dur = v
			}
		}
		if len(vals) >= 7 {
			if b, ok := vals[6].(bool); ok {
				reset = b
			}
		}
		masked := RedactStreamKey(sn, maskStreamKey)
		fields = append(fields,
			core.FieldDetail{Name: "cmd.stream_name", Raw: masked, Value: masked},
			core.FieldDetail{Name: "cmd.play_start", Raw: strconv.FormatFloat(start, 'f', -1, 64), Value: strconv.FormatFloat(start, 'f', -1, 64)},
			core.FieldDetail{Name: "cmd.play_duration", Raw: strconv.FormatFloat(dur, 'f', -1, 64), Value: strconv.FormatFloat(dur, 'f', -1, 64)},
			core.FieldDetail{Name: "cmd.play_reset", Raw: strconv.FormatBool(reset), Value: strconv.FormatBool(reset)},
		)
		summary = fmt.Sprintf("play (stream=%s, start=%.0f)", masked, start)

	case "deleteStream":
		if len(vals) >= 4 {
			if sid, ok := vals[3].(float64); ok {
				fields = append(fields, core.FieldDetail{Name: "cmd.stream_id", Raw: strconv.Itoa(int(sid)), Value: strconv.Itoa(int(sid))})
				summary = fmt.Sprintf("deleteStream (id=%d)", int(sid))
			}
		}

	case "_result", "_error", "onStatus", "onFCPublish":
		if cmdName == "_error" {
			isErr = true
		}
		if len(vals) >= 4 {
			switch x := vals[3].(type) {
			case float64:
				fields = append(fields, core.FieldDetail{Name: "cmd.stream_id", Raw: strconv.FormatFloat(x, 'f', -1, 64), Value: strconv.FormatFloat(x, 'f', -1, 64)})
				summary = fmt.Sprintf("%s (tx=%.0f, id=%.0f)", cmdName, txID, x)
			case AMFObject:
				lvl := x.GetString("level")
				code := x.GetString("code")
				desc := x.GetString("description")
				if lvl != "" {
					fields = append(fields, core.FieldDetail{Name: "cmd.status_level", Raw: lvl, Value: lvl})
					if strings.EqualFold(lvl, "error") {
						isErr = true
					}
				}
				if code != "" {
					fields = append(fields, core.FieldDetail{Name: "cmd.status_code", Raw: code, Value: code})
				}
				if desc != "" {
					fields = append(fields, core.FieldDetail{Name: "cmd.status_desc", Raw: desc, Value: desc})
				}
				if code != "" {
					summary = fmt.Sprintf("%s (tx=%.0f, code=%s)", cmdName, txID, code)
				}
			}
		}
	}
	return fields, summary, isErr
}

func appendMetaFields(fields *[]core.FieldDetail, v any) {
	var get func(key string) (any, bool)
	switch obj := v.(type) {
	case AMFObject:
		get = obj.Get
	case AMFECMAArray:
		get = obj.Get
	default:
		return
	}
	keys := []string{"width", "height", "framerate", "videodatarate", "videocodecid", "audiocodecid", "audiosamplerate", "stereo"}
	for _, k := range keys {
		if val, ok := get(k); ok {
			s := FormatAMF0Short(val)
			*fields = append(*fields, core.FieldDetail{Name: "meta." + k, Raw: s, Value: s})
		}
	}
}
