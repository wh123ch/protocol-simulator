package proconos

import (
	"fmt"

	"protosim/core"
)

func limitBytes(b []byte, maxLen int) []byte {
	if len(b) <= maxLen {
		return b
	}
	return b[:maxLen]
}

// DescribeInfoRequestFields builds non-empty field-by-field descriptions for the
// verified 10-byte proconos-info.nse request frame without inventing undocumented meanings.
func DescribeInfoRequestFields(raw []byte) []core.FieldDetail {
	if len(raw) == 0 {
		return []core.FieldDetail{{
			Name:  "Frame",
			Raw:   "",
			Value: core.Tr("空帧", "Empty frame"),
		}}
	}
	fields := []core.FieldDetail{
		{
			Name:  "Magic [0] (Lua 1)",
			Raw:   fmt.Sprintf("0x%02X", raw[0]),
			Value: core.Tr("ProConOS 起始标记 (proconos-info.nse 已核实)", "ProConOS header marker (verified in proconos-info.nse)"),
		},
	}
	if len(raw) > 1 {
		fields = append(fields, core.FieldDetail{
			Name:  fmt.Sprintf("QueryPayload [1..%d]", len(raw)-1),
			Raw:   core.FormatHexBytes(raw[1:]),
			Value: core.Tr("固定查询载荷（内部子字段语义未在公开脚本中定义）", "Fixed query bytes (sub-field semantics not defined in public NSE script)"),
		})
	}
	statusVal := core.Tr("精确匹配 proconos-info.nse 请求帧 (10 B)", "Exact match to proconos-info.nse request (10 B)")
	if !IsInfoRequest(raw) {
		statusVal = core.Tr("与已核实 10 B 查询帧不一致（未实现其他专有命令）", "Does not match verified 10 B query frame (proprietary commands not implemented)")
	}
	fields = append(fields, core.FieldDetail{
		Name:  "Verification",
		Raw:   fmt.Sprintf("%d B", len(raw)),
		Value: statusVal,
	})
	return fields
}

// DescribeInfoResponseFields builds non-empty field-by-field descriptions for a ProConOS
// info response frame, referencing exact 0-based Go and 1-based Lua offsets.
func DescribeInfoResponseFields(raw []byte, resp *InfoResponse, parseErr error) []core.FieldDetail {
	if len(raw) == 0 {
		return []core.FieldDetail{{
			Name:  "Frame",
			Raw:   "",
			Value: core.Tr("空响应帧", "Empty response frame"),
		}}
	}
	fields := []core.FieldDetail{
		{
			Name:  "Magic [0] (Lua 1)",
			Raw:   fmt.Sprintf("0x%02X", raw[0]),
			Value: magicDesc(raw[0]),
		},
	}
	if resp != nil {
		if resp.HeaderHex != "" {
			hdrLabel := fmt.Sprintf("Header [1..%d] (Lua 2..%d)", min(len(raw)-1, RespHeaderLen), min(len(raw), RespRuntimeOffset))
			fields = append(fields, core.FieldDetail{
				Name:  hdrLabel,
				Raw:   resp.HeaderHex,
				Value: core.Tr("未公开定义/未被 NSE 脚本校验的头部字节", "Header bytes not defined or validated by proconos-info.nse"),
			})
		}
		if resp.HasRuntime {
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("Ladder Logic Runtime [%d..%d] (Lua 13)", resp.RuntimeStart, resp.RuntimeEnd-1),
				Raw:   core.FormatHexBytes(limitBytes(raw[resp.RuntimeStart:resp.RuntimeEnd], 40)),
				Value: resp.Info.LadderLogicRuntime,
			})
		}
		if resp.HasPLCType {
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("PLC Type [%d..%d] (Lua 45)", resp.PLCTypeStart, resp.PLCTypeEnd-1),
				Raw:   core.FormatHexBytes(limitBytes(raw[resp.PLCTypeStart:resp.PLCTypeEnd], 40)),
				Value: resp.Info.PLCType,
			})
		}
		if resp.HasProjectName {
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("Project Name [%d..%d] (Lua 78)", resp.ProjectStart, resp.ProjectEnd-1),
				Raw:   core.FormatHexBytes(limitBytes(raw[resp.ProjectStart:resp.ProjectEnd], 40)),
				Value: resp.Info.ProjectName,
			})
		}
		if resp.HasBootProject {
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("Boot Project [%d..%d] (seq)", resp.BootStart, resp.BootEnd-1),
				Raw:   core.FormatHexBytes(limitBytes(raw[resp.BootStart:resp.BootEnd], 40)),
				Value: resp.Info.BootProject,
			})
		}
		if resp.HasSourceCode {
			fields = append(fields, core.FieldDetail{
				Name:  fmt.Sprintf("Project Source Code [%d..%d] (seq)", resp.SourceStart, resp.SourceEnd-1),
				Raw:   core.FormatHexBytes(limitBytes(raw[resp.SourceStart:resp.SourceEnd], 40)),
				Value: resp.Info.SourceCode,
			})
		}
	}
	if parseErr != nil {
		fields = append(fields, core.FieldDetail{
			Name:  "ParseError",
			Raw:   fmt.Sprintf("%d B", len(raw)),
			Value: parseErr.Error(),
		})
	} else {
		fields = append(fields, core.FieldDetail{
			Name:  "FrameLength",
			Raw:   fmt.Sprintf("%d B", len(raw)),
			Value: core.Tr("已核实 5 字段响应解析成功", "Verified 5-field response parsed cleanly"),
		})
	}
	return fields
}

// DescribeUnknownFrameFields produces honest non-empty fields for unverified/proprietary bytes.
func DescribeUnknownFrameFields(raw []byte, note string) []core.FieldDetail {
	if len(raw) == 0 {
		return []core.FieldDetail{{
			Name:  "Frame",
			Raw:   "",
			Value: note,
		}}
	}
	return []core.FieldDetail{
		{
			Name:  "RawBytes",
			Raw:   core.FormatHexBytes(limitBytes(raw, 64)),
			Value: fmt.Sprintf(core.Tr("长度 %d B（首字节 0x%02X）", "Length %d B (first byte 0x%02X)"), len(raw), raw[0]),
		},
		{
			Name:  "Status",
			Raw:   "UNVERIFIED",
			Value: note,
		},
	}
}

func magicDesc(b byte) string {
	if b == MagicByte {
		return core.Tr("0xCC 有效标记 (proconos-info.nse 已核实)", "0xCC valid magic (verified in proconos-info.nse)")
	}
	return core.Tr("非 0xCC 起始字节（不符合 proconos-info.nse）", "Unexpected magic byte (not 0xCC per proconos-info.nse)")
}
