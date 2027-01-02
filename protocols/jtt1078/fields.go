package jtt1078

import (
	"fmt"
	"strings"

	"protosim/core"
	"protosim/core/rtp"
)

// DescribePacketFields produces a full field-by-field breakdown for a decoded Table 19 packet.
func DescribePacketFields(p Packet, raw []byte) []core.FieldDetail {
	wire := raw
	if len(wire) == 0 {
		wire = p.Raw
	}
	if len(wire) < 16 {
		return DescribeRawOrErrorFields(wire, core.Tr("JT/T 1078 报文长度不足 16B", "JT/T 1078 packet shorter than 16 bytes"))
	}
	hdrLen := HeaderLen(p.DataType)
	fields := []core.FieldDetail{
		{
			Name:  core.Tr("帧头标识", "Magic Header"),
			Raw:   core.FormatHexBytes(wire[0:4]),
			Value: fmt.Sprintf(`"%s" (%s)`, sanitizeASCII(wire[0:4]), core.Tr("JT/T 1078 固定魔数", "JT/T 1078 fixed sync")),
		},
		{
			Name:  "V / P / X / CC",
			Raw:   fmt.Sprintf("%02X", wire[4]),
			Value: fmt.Sprintf("V=%d, P=%d, X=%d, CC=%d", p.V, p.P, p.X, p.CC),
		},
		{
			Name:  "M / PT",
			Raw:   fmt.Sprintf("%02X", wire[5]),
			Value: fmt.Sprintf("M=%d (%s), PT=%d (%s)", p.M, markerMeaning(p.M), p.PT, PTName(p.PT)),
		},
		{
			Name:  core.Tr("包序号 (Seq)", "Sequence Number"),
			Raw:   core.FormatHexBytes(wire[6:8]),
			Value: fmt.Sprintf("%d", p.Seq),
		},
		{
			Name:  core.Tr("SIM 卡号 (BCD[6])", "SIM Number (BCD[6])"),
			Raw:   core.FormatHexBytes(wire[8:14]),
			Value: p.SIM,
		},
		{
			Name:  core.Tr("逻辑通道号", "Logical Channel"),
			Raw:   fmt.Sprintf("%02X", wire[14]),
			Value: fmt.Sprintf("%d", p.Channel),
		},
		{
			Name:  core.Tr("数据类型 / 分包标记", "DataType / Subpackage"),
			Raw:   fmt.Sprintf("%02X", wire[15]),
			Value: fmt.Sprintf("%s (0x%X) | %s (0x%X)", DataTypeName(p.DataType), p.DataType, SubpkgName(p.SubpkgFlag), p.SubpkgFlag),
		},
	}

	off := 16
	if p.DataType != DataTypeTransparent && len(wire) >= off+8 {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("时间戳 (Timestamp)", "Timestamp (ms)"),
			Raw:   core.FormatHexBytes(wire[off : off+8]),
			Value: fmt.Sprintf("%d ms", p.Timestamp),
		})
		off += 8
	}
	if IsVideoDataType(p.DataType) && len(wire) >= off+4 {
		fields = append(fields,
			core.FieldDetail{
				Name:  core.Tr("上一关键帧间隔", "Last I-Frame Interval"),
				Raw:   core.FormatHexBytes(wire[off : off+2]),
				Value: fmt.Sprintf("%d ms", p.LastIFrameInterval),
			},
			core.FieldDetail{
				Name:  core.Tr("上一帧间隔", "Last Frame Interval"),
				Raw:   core.FormatHexBytes(wire[off+2 : off+4]),
				Value: fmt.Sprintf("%d ms", p.LastFrameInterval),
			},
		)
		off += 4
	}
	if hdrLen > 0 && len(wire) >= off+2 {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("数据体长度", "Body Length"),
			Raw:   core.FormatHexBytes(wire[off : off+2]),
			Value: fmt.Sprintf("%d B (hdr=%d B)", p.BodyLen, hdrLen),
		})
		off += 2
	}

	body := p.Body
	if len(body) == 0 && hdrLen > 0 && len(wire) > hdrLen {
		body = wire[hdrLen:]
	}
	if len(body) > 0 {
		preview := body
		suffix := ""
		if len(preview) > 24 {
			preview = preview[:24]
			suffix = " ..."
		}
		val := fmt.Sprintf("%d B", len(body))
		if p.PT == PTH264 && IsVideoDataType(p.DataType) && (p.SubpkgFlag == SubpkgAtomic || p.SubpkgFlag == SubpkgFirst) {
			if nalInfo := describeH264Start(body); nalInfo != "" {
				val += " (" + nalInfo + ")"
			}
		} else if p.DataType == DataTypeTransparent {
			val += fmt.Sprintf(` ("%s")`, sanitizeASCII(preview))
		}
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("数据体载荷", "Payload Body"),
			Raw:   core.FormatHexBytes(preview) + suffix,
			Value: val,
		})
	} else {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("数据体载荷", "Payload Body"),
			Raw:   "-",
			Value: "0 B",
		})
	}
	return fields
}

// DescribeRawOrErrorFields ensures malformed, truncated, or noise frames always have non-empty Fields.
func DescribeRawOrErrorFields(raw []byte, reason string) []core.FieldDetail {
	preview := raw
	suffix := ""
	if len(preview) > 32 {
		preview = preview[:32]
		suffix = " ..."
	}
	rawHex := "-"
	if len(preview) > 0 {
		rawHex = core.FormatHexBytes(preview) + suffix
	}
	return []core.FieldDetail{
		{
			Name:  core.Tr("异常/原始帧", "Error / Raw Frame"),
			Raw:   rawHex,
			Value: fmt.Sprintf("%s (%d B)", reason, len(raw)),
		},
	}
}

func markerMeaning(m uint8) string {
	if m != 0 {
		return core.Tr("完整帧边界", "Frame boundary")
	}
	return core.Tr("分片未结束", "More fragments")
}

func sanitizeASCII(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func describeH264Start(body []byte) string {
	nalus := rtp.SplitAnnexB(body)
	if len(nalus) == 0 {
		return ""
	}
	names := make([]string, 0, 3)
	for i, u := range nalus {
		if i >= 3 || len(u) == 0 {
			break
		}
		names = append(names, rtp.NALTypeName(u[0]&0x1F))
	}
	return "NALU: " + strings.Join(names, ", ")
}

func formatHexTruncated(b []byte, maxBytes int) string {
	if len(b) == 0 {
		return ""
	}
	if maxBytes <= 0 || len(b) <= maxBytes {
		return core.FormatHexBytes(b)
	}
	return core.FormatHexBytes(b[:maxBytes]) + fmt.Sprintf(" ... (%dB)", len(b))
}
