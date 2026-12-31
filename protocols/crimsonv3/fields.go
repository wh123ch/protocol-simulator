package crimsonv3

import (
	"fmt"

	"protosim/core"
)

// DescribeProbeRequestFields decodes a Crimson V3 probe frame into structured
// bilingual FieldDetails without inventing semantics for undocumented bytes.
func DescribeProbeRequestFields(f *Frame) []core.FieldDetail {
	if f == nil || len(f.Raw) == 0 {
		return []core.FieldDetail{
			{
				Name:  core.Tr("报文状态", "Frame Status"),
				Raw:   "",
				Value: core.Tr("空报文", "Empty frame"),
			},
		}
	}
	if len(f.Raw) < LenPrefixBytes {
		return DescribeRawFields(f.Raw, core.Tr("长度不足 2 字节（无法读取长度前缀）", "Shorter than 2 bytes (missing length prefix)"))
	}

	lenStatus := core.Tr("匹配", "match")
	if !f.LenMatches {
		lenStatus = fmt.Sprintf(core.Tr("不匹配(实际体长=%d)", "mismatch (actual body=%d)"), len(f.Body))
	}
	fields := []core.FieldDetail{
		{
			Name:  core.Tr("长度前缀 (uint16 BE)", "Length Prefix (uint16 BE)"),
			Raw:   core.FormatHexBytes(f.Raw[0:2]),
			Value: fmt.Sprintf("%d B (%s)", f.DeclaredLen, lenStatus),
		},
		{
			Name:  core.Tr("报文体 ([2:])", "Opaque Body ([2:])"),
			Raw:   core.FormatHexBytes(limitBytes(f.Body, 64)),
			Value: fmt.Sprintf("%d B", len(f.Body)),
		},
	}

	if len(f.Header4) == OpaqueHeaderLen {
		fields = append(fields,
			core.FieldDetail{
				Name:  core.Tr("探测字节 [2..5]", "Probe Bytes [2..5]"),
				Raw:   core.FormatHexBytes(f.Header4),
				Value: core.Tr("按 cr3-fingerprint.nse 字面量精确匹配；各子字节正式语义未公开", "Matched literally per cr3-fingerprint.nse; internal byte semantics undocumented"),
			},
		)
	}

	fields = append(fields, core.FieldDetail{
		Name:  core.Tr("识别操作", "Matched Operation"),
		Raw:   f.Op,
		Value: OpDisplayName(f.Op),
	})
	return fields
}

// DescribeProbeResponseFields decodes a Crimson V3 response frame using the
// exact Lua `string.sub(resp, 7, -2)` slicing rule from cr3-fingerprint.nse.
func DescribeProbeResponseFields(f *Frame, note string) []core.FieldDetail {
	if f == nil || len(f.Raw) == 0 {
		return []core.FieldDetail{
			{
				Name:  core.Tr("报文状态", "Frame Status"),
				Raw:   "",
				Value: core.Tr("空报文", "Empty frame"),
			},
		}
	}
	if len(f.Raw) < LenPrefixBytes {
		return DescribeRawFields(f.Raw, core.Tr("长度不足 2 字节（响应不完整）", "Shorter than 2 bytes (incomplete response)"))
	}

	lenStatus := core.Tr("匹配", "match")
	if !f.LenMatches {
		lenStatus = fmt.Sprintf(core.Tr("不匹配(实际体长=%d)", "mismatch (actual body=%d)"), len(f.Body))
	}
	fields := []core.FieldDetail{
		{
			Name:  core.Tr("长度前缀 (uint16 BE)", "Length Prefix (uint16 BE)"),
			Raw:   core.FormatHexBytes(f.Raw[0:2]),
			Value: fmt.Sprintf("%d B (%s)", f.DeclaredLen, lenStatus),
		},
	}

	if len(f.Header4) == OpaqueHeaderLen {
		hdrNote := core.Tr("兼容 4 字节响应头（.nse 跳过前 6 字节，不校验此内容）", "Compatible 4-byte header (.nse skips first 6 bytes without asserting contents)")
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("响应头 ([2:6])", "Response Header ([2:6])"),
			Raw:   core.FormatHexBytes(f.Header4),
			Value: hdrNote,
		})
	} else {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("响应体 ([2:])", "Response Body ([2:])"),
			Raw:   core.FormatHexBytes(limitBytes(f.Body, 64)),
			Value: core.Tr("长度不足 6 字节头，无法按 string.sub(resp, 7, -2) 提取", "Shorter than 6-byte header; cannot slice string.sub(resp, 7, -2)"),
		})
	}

	fields = append(fields, core.FieldDetail{
		Name:  core.Tr("探测类型", "Probe Kind"),
		Raw:   f.Op,
		Value: OpDisplayName(f.Op),
	})

	if len(f.Raw) >= MinResponseLen {
		valSlice := f.Raw[HeaderLen : len(f.Raw)-1]
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("提取字符串 ([6:-1])", "Extracted Value ([6:-1])"),
			Raw:   core.FormatHexBytes(limitBytes(valSlice, 64)),
			Value: fmt.Sprintf("%q (%d B)", SanitizeDisplayString(f.Value), len(valSlice)),
		})
		nullLabel := fmt.Sprintf("0x%02X", f.TrailingByte)
		if f.HasTrailingNull {
			nullLabel = core.Tr("0x00 (NUL 结尾，符合 .nse 切片)", "0x00 (NUL terminator, matches .nse slice)")
		} else {
			nullLabel = fmt.Sprintf(core.Tr("0x%02X (非 NUL 结尾，异常)", "0x%02X (non-NUL trailing byte)"), f.TrailingByte)
		}
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("结尾字节 ([-1])", "Trailing Byte ([-1])"),
			Raw:   fmt.Sprintf("%02X", f.TrailingByte),
			Value: nullLabel,
		})
	} else {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("提取状态", "Extraction Status"),
			Raw:   fmt.Sprintf("%d B", len(f.Raw)),
			Value: fmt.Sprintf(core.Tr("报文长度 %d 低于最小合法长度 %d 字节", "Frame length %d is below minimum %d bytes"), len(f.Raw), MinResponseLen),
		})
	}

	if note != "" {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("备注", "Note"),
			Raw:   "INFO",
			Value: note,
		})
	}
	return fields
}

// DescribeRawFields produces a guaranteed non-empty field breakdown for arbitrary raw bytes.
func DescribeRawFields(raw []byte, label string) []core.FieldDetail {
	return []core.FieldDetail{
		{
			Name:  core.Tr("原始报文", "Raw Payload"),
			Raw:   core.FormatHexBytes(limitBytes(raw, 64)),
			Value: fmt.Sprintf("%d B — %s", len(raw), label),
		},
	}
}
