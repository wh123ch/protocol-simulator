package dds

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"protosim/core"
)

// DescribeRTPSFields parses any RTPS datagram (including short/corrupt frames)
// into non-empty FieldDetail slices with non-empty Name entries.
func DescribeRTPSFields(raw []byte) []core.FieldDetail {
	if len(raw) == 0 {
		return []core.FieldDetail{{Name: core.Tr("状态", "Status"), Raw: "", Value: core.Tr("空报文", "Empty packet")}}
	}
	if len(raw) < HeaderLen {
		return []core.FieldDetail{{
			Name:  core.Tr("异常短帧", "Short frame"),
			Raw:   strings.ToUpper(hex.EncodeToString(raw)),
			Value: fmt.Sprintf(core.Tr("仅 %d 字节，不足 RTPS 20 字节报头", "Only %d bytes, shorter than 20-byte RTPS header"), len(raw)),
		}}
	}
	fields := []core.FieldDetail{
		{Name: core.Tr("协议魔数", "Protocol Magic"), Raw: strings.ToUpper(hex.EncodeToString(raw[0:4])), Value: fmt.Sprintf("%q (%s)", string(raw[0:4]), cond(string(raw[0:4]) == RTPSMagic, core.Tr("合法 RTPS", "Valid RTPS"), core.Tr("非法魔数", "Invalid magic")))},
		{Name: core.Tr("协议版本", "Protocol Version"), Raw: fmt.Sprintf("%02X %02X", raw[4], raw[5]), Value: fmt.Sprintf("RTPS %d.%d", raw[4], raw[5])},
		{Name: core.Tr("厂商标识 VendorID", "VendorID"), Raw: fmt.Sprintf("%02X %02X", raw[6], raw[7]), Value: fmt.Sprintf("0x%02X%02X", raw[6], raw[7])},
		{Name: core.Tr("参与者 GuidPrefix", "Participant GuidPrefix"), Raw: strings.ToUpper(hex.EncodeToString(raw[8:20])), Value: core.Tr("12 字节全局前缀", "12-byte global prefix")},
	}
	msg, err := DecodeMessage(raw)
	if err != nil {
		fields = append(fields, core.FieldDetail{Name: core.Tr("报文校验错误", "Packet validation error"), Raw: "", Value: err.Error()})
		return fields
	}
	for i, sm := range msg.Submessages {
		pfx := fmt.Sprintf(core.Tr("子消息[%d] ", "SubMsg[%d] "), i+1)
		fields = append(fields, core.FieldDetail{
			Name:  pfx + SubmessageLabel(sm.ID),
			Raw:   fmt.Sprintf("ID=0x%02X Flags=0x%02X Len=%d", sm.ID, sm.Flags, len(sm.Body)),
			Value: fmt.Sprintf(core.Tr("E=%d (小端LE=%v)", "E=%d (Little-Endian=%v)"), sm.Flags&1, (sm.Flags&1) == 1),
		})
		switch sm.ID {
		case SubInfoTS:
			if (sm.Flags & FlagInvTS) != 0 {
				fields = append(fields, core.FieldDetail{Name: pfx + core.Tr("时间戳", "Timestamp"), Raw: "FLAG_I", Value: core.Tr("无效/清除时间戳", "Invalid/cleared timestamp")})
			} else if len(sm.Body) >= 8 {
				sec := binary.LittleEndian.Uint32(sm.Body[0:4])
				frac := binary.LittleEndian.Uint32(sm.Body[4:8])
				var tsVal string
				switch {
				case sec == 0xFFFFFFFF && frac == 0xFFFFFFFF:
					tsVal = "TIME_INVALID"
				case sec == 0xFFFFFFFF && frac == 0xFFFFFFFE:
					tsVal = "TIME_INFINITE"
				case sec == 0 && frac == 0:
					tsVal = "TIME_ZERO"
				default:
					ns := int64((uint64(frac) * 1e9) >> 32)
					tsVal = time.Unix(int64(sec), ns).Format("2006-01-02 15:04:05.000")
				}
				fields = append(fields, core.FieldDetail{
					Name:  pfx + core.Tr("时间戳 Time_t", "Timestamp Time_t"),
					Raw:   strings.ToUpper(hex.EncodeToString(sm.Body[0:8])),
					Value: tsVal,
				})
			}
		case SubInfoDST:
			if len(sm.Body) >= 12 {
				fields = append(fields, core.FieldDetail{
					Name:  pfx + core.Tr("目标 GuidPrefix", "Target GuidPrefix"),
					Raw:   strings.ToUpper(hex.EncodeToString(sm.Body[0:12])),
					Value: core.Tr("定向单播/指定参与者", "Directed unicast / target participant"),
				})
			}
		case SubHeartbeat:
			if len(sm.Body) >= 28 {
				var rid, wid [4]byte
				copy(rid[:], sm.Body[0:4])
				copy(wid[:], sm.Body[4:8])
				fields = append(fields,
					core.FieldDetail{Name: pfx + "Reader/Writer", Raw: fmt.Sprintf("%X / %X", rid, wid), Value: fmt.Sprintf("%s ← %s", EntityIDLabel(rid), EntityIDLabel(wid))},
					core.FieldDetail{Name: pfx + core.Tr("序号范围", "Sequence Range"), Raw: fmt.Sprintf("count=%d", binary.LittleEndian.Uint32(sm.Body[24:28])), Value: fmt.Sprintf("firstSN=%d .. lastSN=%d (F=%v, L=%v)", decodeSN(sm.Body[8:16]), decodeSN(sm.Body[16:24]), sm.Flags&FlagFinal != 0, sm.Flags&FlagLive != 0)},
				)
			}
		case SubAckNack:
			if len(sm.Body) >= 20 {
				var rid, wid [4]byte
				copy(rid[:], sm.Body[0:4])
				copy(wid[:], sm.Body[4:8])
				sns, used, err := decodeSNSet(sm.Body[8:])
				cnt := uint32(0)
				if err == nil && len(sm.Body) >= 8+used+4 {
					cnt = binary.LittleEndian.Uint32(sm.Body[8+used : 12+used])
				}
				fields = append(fields,
					core.FieldDetail{Name: pfx + "Reader/Writer", Raw: fmt.Sprintf("%X / %X", rid, wid), Value: fmt.Sprintf("%s → %s", EntityIDLabel(rid), EntityIDLabel(wid))},
					core.FieldDetail{Name: pfx + core.Tr("确认/缺口", "Ack/Gap"), Raw: fmt.Sprintf("count=%d F=%v", cnt, sm.Flags&FlagFinal != 0), Value: fmt.Sprintf(core.Tr("base=%d, numBits=%d, 缺失=%v", "base=%d, numBits=%d, missing=%v"), sns.Base, sns.NumBits, sns.Missing)},
				)
			}
		case SubGap:
			if len(sm.Body) >= 28 {
				var rid, wid [4]byte
				copy(rid[:], sm.Body[0:4])
				copy(wid[:], sm.Body[4:8])
				gs := decodeSN(sm.Body[8:16])
				sns, _, _ := decodeSNSet(sm.Body[16:])
				fields = append(fields, core.FieldDetail{
					Name:  pfx + core.Tr("跳过序号范围", "Skipped Sequence Range"),
					Raw:   fmt.Sprintf("%X -> %X", wid, rid),
					Value: fmt.Sprintf(core.Tr("gapStart=%d, 附加跳过=%v", "gapStart=%d, extra=%v"), gs, sns.Missing),
				})
			}
		case SubData:
			if len(sm.Body) >= 20 {
				var rid, wid [4]byte
				copy(rid[:], sm.Body[4:8])
				copy(wid[:], sm.Body[8:12])
				sn := decodeSN(sm.Body[12:20])
				octInline := int(binary.LittleEndian.Uint16(sm.Body[2:4]))
				fields = append(fields,
					core.FieldDetail{Name: pfx + "Reader/Writer", Raw: fmt.Sprintf("%X / %X", rid, wid), Value: fmt.Sprintf("%s ← %s", EntityIDLabel(rid), EntityIDLabel(wid))},
					core.FieldDetail{Name: pfx + "WriterSN", Raw: strings.ToUpper(hex.EncodeToString(sm.Body[12:20])), Value: fmt.Sprintf("%d (Q=%v D=%v K=%v)", sn, sm.Flags&FlagQos != 0, sm.Flags&FlagData != 0, sm.Flags&FlagKey != 0)},
				)
				off := 4 + octInline
				if off > len(sm.Body) {
					off = 20
				}
				if sm.Flags&FlagQos != 0 && off < len(sm.Body) {
					ps, _, used, _ := parseParameterListEnd(sm.Body[off:])
					for _, p := range ps {
						fields = append(fields, describeParam(pfx+"InlineQoS ", p))
					}
					off += used
				}
				if (sm.Flags&FlagData != 0 || sm.Flags&FlagKey != 0) && off+4 <= len(sm.Body) {
					enc := binary.BigEndian.Uint16(sm.Body[off : off+2])
					if enc == EncapPLCDRLE {
						ps, _, _ := parseParameterList(sm.Body[off:])
						for i, p := range ps {
							if i >= 12 {
								fields = append(fields, core.FieldDetail{Name: pfx + core.Tr("其余参数", "Remaining Params"), Raw: "...", Value: fmt.Sprintf(core.Tr("共 %d 项 PID", "%d PIDs total"), len(ps))})
								break
							}
							fields = append(fields, describeParam(pfx, p))
						}
					} else {
						fields = append(fields, core.FieldDetail{
							Name:  pfx + core.Tr("CDR_LE 样本载荷", "CDR_LE Sample Payload"),
							Raw:   fmt.Sprintf("Encap=0x%04X (%d B)", enc, len(sm.Body)-off),
							Value: UnwrapCDRPayload(sm.Body[off:]),
						})
					}
				}
			}
		}
	}
	return fields
}

func describeParam(pfx string, p Param) core.FieldDetail {
	val := strings.ToUpper(hex.EncodeToString(p.Val))
	switch p.ID {
	case PIDTopicName, PIDTypeName:
		val = decodeCDRString(p.Val)
	case PIDProtocolVersion:
		if len(p.Val) >= 2 {
			val = fmt.Sprintf("RTPS %d.%d", p.Val[0], p.Val[1])
		}
	case PIDVendorID:
		if len(p.Val) >= 2 {
			val = fmt.Sprintf("0x%02X%02X", p.Val[0], p.Val[1])
		}
	case PIDReliability:
		if len(p.Val) >= 4 {
			k := binary.LittleEndian.Uint32(p.Val[0:4])
			val = cond(k == ReliabilityReliable, "RELIABLE (2)", "BEST_EFFORT (1)")
		}
	case PIDDurability:
		if len(p.Val) >= 4 {
			k := binary.LittleEndian.Uint32(p.Val[0:4])
			val = map[uint32]string{0: "VOLATILE", 1: "TRANSIENT_LOCAL", 2: "TRANSIENT", 3: "PERSISTENT"}[k]
		}
	case PIDHistory:
		if len(p.Val) >= 8 {
			k := binary.LittleEndian.Uint32(p.Val[0:4])
			d := binary.LittleEndian.Uint32(p.Val[4:8])
			val = fmt.Sprintf("%s (depth=%d)", cond(k == HistoryKeepAll, "KEEP_ALL", "KEEP_LAST"), d)
		}
	case PIDOwnership:
		if len(p.Val) >= 4 {
			val = cond(binary.LittleEndian.Uint32(p.Val[0:4]) == OwnershipExclusive, "EXCLUSIVE", "SHARED")
		}
	case PIDBuiltinEndpointSet:
		if len(p.Val) >= 4 {
			val = fmt.Sprintf("0x%08X", binary.LittleEndian.Uint32(p.Val[0:4]))
		}
	case PIDMetaUnicastLocator, PIDDefaultUnicastLocator, PIDMetaMulticastLocator, PIDDefaultMulticastLocator:
		ip, port := decodeLocatorUDPv4(p.Val)
		val = fmt.Sprintf("UDPv4 %s:%d", ip, port)
	case PIDParticipantLeaseDur:
		if len(p.Val) >= 4 {
			val = fmt.Sprintf("%d s", binary.LittleEndian.Uint32(p.Val[0:4]))
		}
	case PIDStatusInfo:
		if len(p.Val) >= 4 {
			st := binary.BigEndian.Uint32(p.Val[0:4])
			var tags []string
			if st&StatusInfoDisposed != 0 {
				tags = append(tags, "DISPOSED")
			}
			if st&StatusInfoUnregistered != 0 {
				tags = append(tags, "UNREGISTERED")
			}
			if st&StatusInfoFiltered != 0 {
				tags = append(tags, "FILTERED")
			}
			if len(tags) == 0 {
				tags = append(tags, "ALIVE")
			}
			val = fmt.Sprintf("0x%08X (%s)", st, strings.Join(tags, "|"))
		}
	}
	return core.FieldDetail{Name: pfx + PIDLabel(p.ID), Raw: fmt.Sprintf("0x%04X (%dB)", p.ID, len(p.Val)), Value: val}
}

func cond(b bool, t, f string) string {
	if b {
		return t
	}
	return f
}
