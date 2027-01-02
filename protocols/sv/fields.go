package sv

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeSVFrameFields breaks down either a full Ethernet II (+VLAN) SV frame
// or a bare SV PDU (used by udp-sim) into non-empty FieldDetail entries.
func DescribeSVFrameFields(raw []byte, isEth bool) []core.FieldDetail {
	if len(raw) == 0 {
		return []core.FieldDetail{{Name: "Frame", Raw: "", Value: core.Tr("空报文", "Empty frame")}}
	}
	out := make([]core.FieldDetail, 0, 20)
	pdu := raw

	if isEth {
		eth, err := core.DecodeEthFrame(raw)
		if err != nil {
			return []core.FieldDetail{{Name: "Ethernet", Raw: core.FormatHexBytes(raw), Value: err.Error()}}
		}
		out = append(out,
			core.FieldDetail{Name: "Eth.DstMAC", Raw: core.FormatMAC(eth.Dst), Value: dstMACDesc(eth.Dst)},
			core.FieldDetail{Name: "Eth.SrcMAC", Raw: core.FormatMAC(eth.Src), Value: core.Tr("发布端源 MAC", "Publisher source MAC")},
		)
		if eth.HasVLAN {
			out = append(out, core.FieldDetail{
				Name:  "802.1Q VLAN",
				Raw:   fmt.Sprintf("PCP=%d VID=%d", eth.VLANPrio, eth.VLANID),
				Value: fmt.Sprintf("TPID=0x8100 Prio=%d VLAN=%d", eth.VLANPrio, eth.VLANID),
			})
		}
		out = append(out, core.FieldDetail{
			Name:  "EtherType",
			Raw:   fmt.Sprintf("0x%04X", eth.EtherType),
			Value: etherTypeDesc(eth.EtherType),
		})
		if eth.EtherType != EtherTypeSV {
			return out
		}
		pdu = eth.Payload
	}

	// Check udp-sim control beacons so they also carry rich fields.
	if !isEth && len(pdu) == len(udpSimSubMagic) {
		s := string(pdu)
		if s == udpSimSubMagic {
			return []core.FieldDetail{
				{Name: "UDP-Sim", Raw: core.FormatHexBytes(pdu), Value: core.Tr("订阅注册信标 (非标准 SV，仅限 UDP 回环仿真)", "Subscriber register beacon (non-standard, UDP loopback sim only)")},
			}
		}
		if s == udpSimUnsubMagic {
			return []core.FieldDetail{
				{Name: "UDP-Sim", Raw: core.FormatHexBytes(pdu), Value: core.Tr("取消订阅信标 (非标准 SV，仅限 UDP 回环仿真)", "Subscriber unregister beacon (non-standard, UDP loopback sim only)")},
			}
		}
	}

	if len(pdu) < SVHeaderLen {
		out = append(out, core.FieldDetail{
			Name:  "SV.Header",
			Raw:   core.FormatHexBytes(pdu),
			Value: fmt.Sprintf(core.Tr("报文头截断 (%d/8 字节)", "Truncated SV header (%d/8 bytes)"), len(pdu)),
		})
		return out
	}
	appID := binary.BigEndian.Uint16(pdu[0:2])
	svLen := binary.BigEndian.Uint16(pdu[2:4])
	res1 := binary.BigEndian.Uint16(pdu[4:6])
	res2 := binary.BigEndian.Uint16(pdu[6:8])

	simStr := "0"
	if res1&Reserve1SimulatedBit != 0 {
		simStr = core.Tr("1 (仿真帧 Simulated)", "1 (Simulated)")
	}
	out = append(out,
		core.FieldDetail{Name: "SV.APPID", Raw: fmt.Sprintf("0x%04X", appID), Value: appIDDesc(appID)},
		core.FieldDetail{Name: "SV.Length", Raw: fmt.Sprintf("%d", svLen), Value: fmt.Sprintf(core.Tr("8B 头 + %dB savPdu", "8B hdr + %dB savPdu"), int(svLen)-8)},
		core.FieldDetail{Name: "SV.Reserved1", Raw: fmt.Sprintf("0x%04X", res1), Value: "S=" + simStr},
		core.FieldDetail{Name: "SV.Reserved2", Raw: fmt.Sprintf("0x%04X", res2), Value: core.Tr("保留", "Reserved")},
	)
	if len(pdu) > int(svLen) && int(svLen) >= SVHeaderLen {
		out = append(out, core.FieldDetail{
			Name:  "Eth.Padding",
			Raw:   fmt.Sprintf("%d B", len(pdu)-int(svLen)),
			Value: core.Tr("已按 SV.Length 剥离尾部填充", "Trailing padding stripped per SV.Length"),
		})
	}

	f, err := DecodeSVPDU(pdu)
	if err != nil {
		out = append(out, core.FieldDetail{
			Name:  "SV.DecodeError",
			Raw:   core.FormatHexBytes(truncateSlice(pdu[SVHeaderLen:], 32)),
			Value: err.Error(),
		})
		return out
	}
	out = append(out, core.FieldDetail{
		Name:  "savPdu.noASDU",
		Raw:   fmt.Sprintf("%d", f.SavPdu.NoASDU),
		Value: fmt.Sprintf(core.Tr("本帧含 %d 个 ASDU", "%d ASDU(s) in frame"), len(f.SavPdu.ASDUs)),
	})
	if f.SavPdu.HasSecurity {
		out = append(out, core.FieldDetail{
			Name:  "savPdu.security",
			Raw:   core.FormatHexBytes(truncateSlice(f.SavPdu.SecurityRaw, 24)),
			Value: fmt.Sprintf("%d B", len(f.SavPdu.SecurityRaw)),
		})
	}
	for i, a := range f.SavPdu.ASDUs {
		pfx := ""
		if len(f.SavPdu.ASDUs) > 1 {
			pfx = fmt.Sprintf("ASDU[%d].", i)
		} else {
			pfx = "ASDU."
		}
		out = append(out,
			core.FieldDetail{Name: pfx + "svID", Raw: a.SvID, Value: core.Tr("采样值流标识", "Sampled Values ID")},
			core.FieldDetail{Name: pfx + "smpCnt", Raw: fmt.Sprintf("%d", a.SmpCnt), Value: core.Tr("采样计数器", "Sample counter")},
			core.FieldDetail{Name: pfx + "confRev", Raw: fmt.Sprintf("%d", a.ConfRev), Value: core.Tr("配置版本", "Config revision")},
		)
		if a.HasDatSet {
			out = append(out, core.FieldDetail{Name: pfx + "datSet", Raw: a.DatSet, Value: core.Tr("数据集引用", "Dataset reference")})
		}
		if a.HasRefrTm {
			out = append(out, core.FieldDetail{Name: pfx + "refrTm", Raw: a.RefrTm.Format("15:04:05.000000"), Value: fmt.Sprintf("TQ=0x%02X", a.RefrTmTQ)})
		}
		if a.HasSmpSynch {
			out = append(out, core.FieldDetail{Name: pfx + "smpSynch", Raw: fmt.Sprintf("%d", a.SmpSynch), Value: SmpSynchLabel(a.SmpSynch)})
		}
		if a.HasSmpRate {
			out = append(out, core.FieldDetail{Name: pfx + "smpRate", Raw: fmt.Sprintf("%d", a.SmpRate), Value: core.Tr("每周期采样点数/采样率", "Sample rate / per period")})
		}
		if a.HasSmpMod {
			out = append(out, core.FieldDetail{Name: pfx + "smpMod", Raw: fmt.Sprintf("%d", a.SmpMod), Value: smpModLabel(a.SmpMod)})
		}
		if len(a.SeqData) == PhsMeas1Size {
			if chs, cerr := DecodePhsMeas1(a.SeqData); cerr == nil {
				// Compact summary for Ia..Vn on ASDU[0], or single concise field for extra ASDUs so inspector stays readable.
				if i == 0 {
					var abn int
					var vals [ChannelCount]string
					for ci := 0; ci < ChannelCount; ci++ {
						unit := "V"
						if IsCurrentChannel(ci) {
							unit = "A"
						}
						vals[ci] = fmt.Sprintf("%s=%.2f%s", ChannelNames[ci], RawToEng(ci, chs[ci].Raw), unit)
						if chs[ci].Quality != 0 {
							abn++
						}
					}
					out = append(out,
						core.FieldDetail{Name: pfx + "PhsMeas1.I", Raw: "4x(i32+q32)", Value: strings.Join(vals[:4], ", ")},
						core.FieldDetail{Name: pfx + "PhsMeas1.V", Raw: "4x(i32+q32)", Value: strings.Join(vals[4:], ", ")},
					)
					qSummary := core.Tr("全部 Good (0x0000)", "All Good (0x0000)")
					if abn > 0 {
						qSummary = fmt.Sprintf(core.Tr("%d 通道异常: %s", "%d ch abnormal: %s"), abn, firstAbnormalQuality(chs))
					}
					out = append(out, core.FieldDetail{Name: pfx + "Quality", Raw: fmt.Sprintf("abn=%d", abn), Value: qSummary})
				} else {
					out = append(out, core.FieldDetail{
						Name:  pfx + "seqData",
						Raw:   "64 B",
						Value: fmt.Sprintf("Ia=%.2fA Va=%.2fV", RawToEng(0, chs[0].Raw), RawToEng(4, chs[4].Raw)),
					})
				}
			}
		} else {
			out = append(out, core.FieldDetail{
				Name:  pfx + "seqData",
				Raw:   fmt.Sprintf("%d B", len(a.SeqData)),
				Value: core.Tr("非标准 64B PhsMeas1 载荷", "Non-64B PhsMeas1 payload"),
			})
		}
	}
	return out
}

func firstAbnormalQuality(chs [ChannelCount]ChannelSample) string {
	for i := 0; i < ChannelCount; i++ {
		if chs[i].Quality != 0 {
			return fmt.Sprintf("%s=%s", ChannelNames[i], QualityFlagsText(chs[i].Quality))
		}
	}
	return ""
}

func dstMACDesc(mac [6]byte) string {
	if IsValidSVMulticastMAC(mac) {
		return core.Tr("IEC 61850 SV 组播地址", "IEC 61850 SV multicast MAC")
	}
	return core.Tr("非标准 SV 目的 MAC (推荐 01:0C:CD:04:00:00..01:FF)", "Non-standard SV dst MAC (expected 01:0C:CD:04:00:00..01:FF)")
}

func etherTypeDesc(et uint16) string {
	if et == EtherTypeSV {
		return "IEC 61850 Sampled Values"
	}
	return core.Tr("非 SV 以太网类型", "Non-SV EtherType")
}

func appIDDesc(id uint16) string {
	if id >= MinSVAPPID && id <= MaxSVAPPID {
		return core.Tr("标准 SV 范围 (0x4000..0x7FFF)", "Standard SV range (0x4000..0x7FFF)")
	}
	return core.Tr("超出标准 SV 范围 (0x4000..0x7FFF)", "Outside standard SV range (0x4000..0x7FFF)")
}

func smpModLabel(m uint16) string {
	switch m {
	case SmpModPerNormalPeriod:
		return "0 (samplesPerNormalPeriod)"
	case SmpModPerSecond:
		return "1 (samplesPerSecond)"
	case SmpModSecondsPerSamp:
		return "2 (secondsPerSample)"
	default:
		return fmt.Sprintf("%d", m)
	}
}

func truncateSlice(b []byte, max int) []byte {
	if len(b) <= max {
		return b
	}
	return b[:max]
}
