package c37118

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"time"

	"protosim/core"
)

// DescribeFrame parses any raw IEEE C37.118.2 frame (or noise/truncated/bad-CRC bytes)
// into a localized summary, FC badge, error flag, and guaranteed non-empty FieldDetail slice.
func DescribeFrame(raw []byte, cfg *ConfigFrame) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) == 0 {
		return core.Tr("空帧 (0B)", "Empty frame (0B)"), "ERR", []core.FieldDetail{
			{Name: "C37.Error", Raw: "", Value: core.Tr("收到 0 字节空帧", "Received 0-byte empty frame")},
		}, true
	}

	if raw[0] != SyncByte {
		return fmt.Sprintf(core.Tr("无效同步字节/噪声 (%dB)", "Invalid sync/noise bytes (%dB)"), len(raw)), "NOISE", []core.FieldDetail{
			{Name: "SYNC.Invalid", Raw: core.FormatHexBytes(raw), Value: fmt.Sprintf(core.Tr("期望 0xAA，实际 0x%02X（已丢弃并重新同步）", "Expected 0xAA, got 0x%02X (discarded to resync)"), raw[0])},
		}, true
	}

	if len(raw) < HeaderSize {
		return fmt.Sprintf(core.Tr("帧过短 (%dB < 16B)", "Short frame (%dB < 16B)"), len(raw)), "SHORT", []core.FieldDetail{
			{Name: "C37.Raw", Raw: core.FormatHexBytes(raw), Value: fmt.Sprintf(core.Tr("仅 %d 字节，小于 14B 公共头", "Only %d bytes, shorter than 14B header"), len(raw))},
		}, true
	}

	h, err := ParseHeader(raw)
	if err != nil {
		return core.Tr("帧头错误: ", "Header error: ") + err.Error(), "ERR", []core.FieldDetail{
			{Name: "C37.Error", Raw: core.FormatHexBytes(raw[:min(len(raw), 4)]), Value: err.Error()},
		}, true
	}

	tb := DefaultTimeBase
	if cfg != nil && cfg.TimeBase > 0 {
		tb = cfg.TimeBase
	}
	ts := SOCFracToTime(h.SOC, h.FracSec, tb)
	tqCode := h.TimeQuality & 0x0F

	fields = []core.FieldDetail{
		{Name: "SYNC", Raw: fmt.Sprintf("%02X %02X", raw[0], raw[1]), Value: fmt.Sprintf("%s, Ver=%d", FrameTypeName(h.FrameType), h.Version)},
		{Name: "FRAMESIZE", Raw: fmt.Sprintf("%02X %02X", raw[2], raw[3]), Value: fmt.Sprintf(core.Tr("%d 字节 (实际 %dB)", "%d bytes (actual %dB)"), h.FrameSize, len(raw))},
		{Name: "IDCODE", Raw: fmt.Sprintf("%02X %02X", raw[4], raw[5]), Value: fmt.Sprintf("%d", h.IDCode)},
		{Name: "SOC", Raw: core.FormatHexBytes(raw[6:10]), Value: fmt.Sprintf("%d (%s)", h.SOC, ts.Format("2006-01-02 15:04:05 UTC"))},
		{Name: "FRACSEC", Raw: core.FormatHexBytes(raw[10:14]), Value: fmt.Sprintf("TQ=0x%02X (%s), Frac=%d (%.3f ms)", h.TimeQuality, TimeQualityName(tqCode), h.FracSec, float64(h.FracSec)*1000.0/float64(tb))},
	}

	fc = FrameTypeShort(h.FrameType)

	if len(raw) < MinFrameSize || int(h.FrameSize) != len(raw) || int(h.FrameSize) < MinFrameSize {
		fields = append(fields, core.FieldDetail{
			Name:  "Frame.Error",
			Raw:   fmt.Sprintf("%d!=%d", h.FrameSize, len(raw)),
			Value: core.Tr("FRAMESIZE 与实际接收长度不一致或过短", "FRAMESIZE mismatch or truncated frame"),
		})
		return fmt.Sprintf("%s ID=%d %s", fc, h.IDCode, core.Tr("长度异常/截断", "Length mismatch/truncated")), "ERR", fields, true
	}

	wantCRC := CRC16CCITT(raw[:len(raw)-CRCSize])
	gotCRC := binary.BigEndian.Uint16(raw[len(raw)-CRCSize:])
	payload := raw[HeaderSize : len(raw)-CRCSize]

	if gotCRC != wantCRC {
		fields = append(fields,
			core.FieldDetail{Name: "Payload", Raw: fmt.Sprintf("%dB", len(payload)), Value: core.Tr("CRC 校验失败，载荷未解析", "CRC check failed; payload not decoded")},
			core.FieldDetail{Name: "CHK", Raw: fmt.Sprintf("0x%04X", gotCRC), Value: fmt.Sprintf(core.Tr("CRC-16-CCITT 错误（期望 0x%04X）", "CRC-16-CCITT mismatch (want 0x%04X)"), wantCRC)},
		)
		return fmt.Sprintf("%s ID=%d %s (0x%04X!=0x%04X)", fc, h.IDCode, core.Tr("CRC 错误", "Bad CRC"), gotCRC, wantCRC), "BADCRC", fields, true
	}

	detail := ""
	switch h.FrameType {
	case FrameTypeCMD:
		if len(payload) < 2 {
			fields = append(fields, core.FieldDetail{Name: "CMD.Error", Raw: core.FormatHexBytes(payload), Value: core.Tr("命令载荷不足 2B", "Command payload < 2B")})
			isErr = true
			detail = core.Tr("载荷过短", "short payload")
		} else {
			cmd := binary.BigEndian.Uint16(payload[0:2])
			fc = CmdShort(cmd)
			fields = append(fields, core.FieldDetail{Name: "CMD", Raw: fmt.Sprintf("%02X %02X", payload[0], payload[1]), Value: CmdName(cmd)})
			detail = CmdName(cmd)
			if len(payload) > 2 {
				fields = append(fields, core.FieldDetail{Name: "EXT_DATA", Raw: core.FormatHexBytes(payload[2:]), Value: fmt.Sprintf(core.Tr("%d 字节扩展载荷", "%d bytes extended data"), len(payload)-2)})
				detail += fmt.Sprintf(" (%dB ext)", len(payload)-2)
			}
		}

	case FrameTypeHeader:
		txt := trimASCII(payload)
		fields = append(fields, core.FieldDetail{Name: "HEADER", Raw: fmt.Sprintf("%dB", len(payload)), Value: txt})
		if len(txt) > 64 {
			detail = txt[:64] + "..."
		} else {
			detail = txt
		}

	case FrameTypeCFG1, FrameTypeCFG2:
		cf, cerr := parseConfig12Payload(h, payload)
		if cerr != nil {
			fields = append(fields, core.FieldDetail{Name: "CFG.Error", Raw: "", Value: cerr.Error()})
			isErr = true
			detail = cerr.Error()
		} else {
			appendConfigFields(&fields, cf)
			detail = fmt.Sprintf(core.Tr("PMU=%d Rate=%d TIME_BASE=%d", "PMUs=%d Rate=%d TIME_BASE=%d"), len(cf.PMUs), cf.DataRate, cf.TimeBase)
		}

	case FrameTypeCFG3:
		cf, cerr := parseConfig3Payload(h, payload)
		if cerr != nil {
			fields = append(fields, core.FieldDetail{Name: "CFG3.Error", Raw: "", Value: cerr.Error()})
			isErr = true
			detail = cerr.Error()
		} else {
			appendConfigFields(&fields, cf)
			detail = fmt.Sprintf(core.Tr("PMU=%d Rate=%d TIME_BASE=%d", "PMUs=%d Rate=%d TIME_BASE=%d"), len(cf.PMUs), cf.DataRate, cf.TimeBase)
		}

	case FrameTypeData:
		if cfg == nil {
			fields = append(fields, core.FieldDetail{Name: "DATA", Raw: fmt.Sprintf("%dB", len(payload)), Value: core.Tr("尚未收到 CFG-2/CFG-3，暂显示原始长度", "No CFG-2/CFG-3 loaded; showing raw length")})
			detail = fmt.Sprintf("%dB (%s)", len(payload), core.Tr("未解析", "no CFG-2"))
		} else {
			df, derr := parseDataPayload(h, payload, cfg)
			if derr != nil {
				fields = append(fields, core.FieldDetail{Name: "DATA.Error", Raw: fmt.Sprintf("%dB", len(payload)), Value: derr.Error()})
				isErr = true
				detail = derr.Error()
			} else {
				var parts []string
				for i, blk := range df.Blocks {
					pmu := cfg.PMUs[i]
					errBits := (blk.Stat & StatDataErrMask) >> 14
					if errBits != 0 || blk.Stat&StatPMUSyncBit != 0 {
						isErr = true
					}
					fields = append(fields, core.FieldDetail{
						Name:  fmt.Sprintf("PMU[%d] %s STAT", i, pmu.StationName),
						Raw:   fmt.Sprintf("0x%04X", blk.Stat),
						Value: formatStatFlags(blk.Stat),
					})
					for j, ph := range blk.Phasors {
						if j >= 8 {
							break
						}
						unit := "V"
						if pmu.Phasors[j].IsCurrent {
							unit = "A"
						}
						if ph.Absent {
							fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("  %s", pmu.Phasors[j].Name), Raw: "ABSENT", Value: core.Tr("数据缺失 (0x8000)", "Absent (0x8000)")})
						} else {
							deg := ph.AngleRad * 180.0 / math.Pi
							fields = append(fields, core.FieldDetail{
								Name:  fmt.Sprintf("  %s", pmu.Phasors[j].Name),
								Raw:   fmt.Sprintf("%.2f+j%.2f", ph.Real, ph.Imag),
								Value: fmt.Sprintf("%.3f %s ∠ %.2f°", ph.Mag, unit, deg),
							})
						}
					}
					fields = append(fields,
						core.FieldDetail{Name: fmt.Sprintf("  %s FREQ", pmu.StationName), Raw: fmt.Sprintf("%.4f Hz", blk.FreqHz), Value: fmt.Sprintf("%.3f Hz (ROCOF %.3f Hz/s)", blk.FreqHz, blk.DFreqHzS)},
					)
					for j, an := range blk.Analogs {
						if j >= 4 {
							break
						}
						fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("  %s", pmu.Analogs[j].Name), Raw: fmt.Sprintf("%.3f", an), Value: fmt.Sprintf("%.3f", an)})
					}
					for j, dw := range blk.Digitals {
						fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("  DIG[%d]", j), Raw: fmt.Sprintf("0x%04X", dw), Value: fmt.Sprintf("%016b", dw)})
					}
					parts = append(parts, fmt.Sprintf("%s %.3fHz STAT=0x%04X", pmu.StationName, blk.FreqHz, blk.Stat))
				}
				detail = strings.Join(parts, " | ")
			}
		}

	default:
		fields = append(fields, core.FieldDetail{Name: "Payload", Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf("%dB", len(payload))})
		isErr = true
		detail = core.Tr("未知帧类型", "Unknown frame type")
	}

	fields = append(fields, core.FieldDetail{
		Name:  "CHK",
		Raw:   fmt.Sprintf("0x%04X", gotCRC),
		Value: core.Tr("CRC-16-CCITT 校验通过", "CRC-16-CCITT OK"),
	})

	sum := fmt.Sprintf("%s ID=%d", fc, h.IDCode)
	if detail != "" {
		sum += " | " + detail
	}
	return sum, fc, fields, isErr
}

func appendConfigFields(fields *[]core.FieldDetail, cf *ConfigFrame) {
	*fields = append(*fields,
		core.FieldDetail{Name: "TIME_BASE", Raw: fmt.Sprintf("%d", cf.TimeBase), Value: fmt.Sprintf(core.Tr("分辨率 1/%d 秒", "Resolution 1/%d s"), cf.TimeBase)},
		core.FieldDetail{Name: "NUM_PMU", Raw: fmt.Sprintf("%d", len(cf.PMUs)), Value: fmt.Sprintf(core.Tr("包含 %d 个 PMU 块", "%d PMU block(s)"), len(cf.PMUs))},
	)
	for i, pmu := range cf.PMUs {
		names := make([]string, 0, len(pmu.Phasors))
		for _, ph := range pmu.Phasors {
			u := "V"
			if ph.IsCurrent {
				u = "A"
			}
			names = append(names, fmt.Sprintf("%s(%s)", ph.Name, u))
		}
		*fields = append(*fields,
			core.FieldDetail{
				Name:  fmt.Sprintf("PMU[%d] %s", i, pmu.StationName),
				Raw:   fmt.Sprintf("ID=%d FMT=0x%X", pmu.IDCode, pmu.Format),
				Value: fmt.Sprintf("%s | %dHz CFGCNT=%d", FormatBitsSummary(pmu.Format), pmu.FNomHz, pmu.CfgCount),
			},
			core.FieldDetail{
				Name:  fmt.Sprintf("  Channels[%d]", i),
				Raw:   fmt.Sprintf("PH=%d AN=%d DG=%d", len(pmu.Phasors), len(pmu.Analogs), len(pmu.Digitals)),
				Value: strings.Join(names, ", "),
			},
		)
	}
	rateText := fmt.Sprintf(core.Tr("%d 帧/秒", "%d frame(s)/s"), cf.DataRate)
	if cf.DataRate < 0 {
		rateText = fmt.Sprintf(core.Tr("每 %d 秒 1 帧", "1 frame per %d s"), -cf.DataRate)
	}
	*fields = append(*fields, core.FieldDetail{
		Name:  "DATA_RATE",
		Raw:   fmt.Sprintf("%d", cf.DataRate),
		Value: rateText,
	})
}

func formatStatFlags(stat uint16) string {
	parts := []string{StatErrorDesc(stat)}
	if stat&StatPMUSyncBit != 0 {
		parts = append(parts, core.Tr("未同步", "Not Synced"))
	} else {
		parts = append(parts, core.Tr("已同步", "Synced"))
	}
	if stat&StatDataSortBit != 0 {
		parts = append(parts, core.Tr("按到达排序", "Sort:Arrival"))
	}
	if stat&StatTriggerBit != 0 {
		parts = append(parts, fmt.Sprintf(core.Tr("触发(原因0x%X)", "Trigger(0x%X)"), stat&StatTrigReasMask))
	}
	if stat&StatCfgChangeBit != 0 {
		parts = append(parts, core.Tr("配置即将变更", "CfgChange"))
	}
	if stat&StatDataModBit != 0 {
		parts = append(parts, core.Tr("已后处理修改", "Modified"))
	}
	return strings.Join(parts, " | ")
}

func formatTimeShort(t time.Time) string {
	return t.Format("15:04:05.000")
}
