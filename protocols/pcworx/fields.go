package pcworx

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

// DescribeFrameFields returns non-empty field-by-field descriptions for any PCWorx request or response frame.
func DescribeFrameFields(raw []byte, isResponse bool) []core.FieldDetail {
	if len(raw) == 0 {
		return []core.FieldDetail{{Name: "Frame", Raw: "", Value: core.Tr("空帧", "Empty frame")}}
	}
	if len(raw) < MinHeaderLen {
		return []core.FieldDetail{
			{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: core.Tr(fmt.Sprintf("截断帧 (%d B)", len(raw)), fmt.Sprintf("Truncated frame (%d B)", len(raw)))},
		}
	}

	marker := raw[0]
	subCmd := raw[1]
	length := binary.BigEndian.Uint16(raw[2:4])
	fields := []core.FieldDetail{
		{Name: "Marker", Raw: fmt.Sprintf("0x%02X", marker), Value: markerLabel(marker)},
		{Name: "SubCmd", Raw: fmt.Sprintf("0x%02X", subCmd), Value: SubCmdName(marker, subCmd)},
		{Name: "Length", Raw: core.FormatHexBytes(raw[2:4]), Value: fmt.Sprintf("%d B", length)},
	}
	if len(raw) >= 6 {
		seq := binary.BigEndian.Uint16(raw[4:6])
		fields = append(fields, core.FieldDetail{
			Name:  "Seq",
			Raw:   core.FormatHexBytes(raw[4:6]),
			Value: fmt.Sprintf("%d", seq),
		})
	}
	if len(raw) >= 10 {
		tag := core.FormatHexBytes(raw[8:10])
		fields = append(fields, core.FieldDetail{
			Name:  "HeaderTag[8..9]",
			Raw:   tag,
			Value: headerTagDesc(raw[8], raw[9]),
		})
	}

	if isResponse || marker == MarkerResponse {
		describeResponseBody(&fields, raw, subCmd)
	} else {
		describeRequestBody(&fields, raw, subCmd)
	}
	return fields
}

func markerLabel(m byte) string {
	switch m {
	case MarkerRequest:
		return core.Tr("请求 (Request)", "Request")
	case MarkerResponse:
		return core.Tr("应答 (Response)", "Response")
	default:
		return core.Tr("未知标志", "Unknown marker")
	}
}

func headerTagDesc(b8, b9 byte) string {
	if b8 == 0x78 && b9 == 0x80 {
		return core.Tr("握手固定常量 (0x7880，语义未公开)", "Verified handshake constant (0x7880, undocumented semantics)")
	}
	if b8 == 0x00 && b9 == 0x00 {
		return core.Tr("0x0000 (信息查询/保留)", "0x0000 (info query / reserved)")
	}
	return core.Tr("保留/未定义常量", "Reserved / undocumented constant")
}

func describeRequestBody(fields *[]core.FieldDetail, raw []byte, subCmd byte) {
	switch subCmd {
	case SubCmdInit1:
		if len(raw) > OffsetReqSID {
			*fields = append(*fields, core.FieldDetail{
				Name:  "Slot[11]",
				Raw:   fmt.Sprintf("0x%02X", raw[OffsetReqSID]),
				Value: core.Tr("Init1 固定值 (0x03)", "Fixed Init1 byte (0x03)"),
			})
		}
		if len(raw) >= 14 {
			strLen := binary.BigEndian.Uint16(raw[12:14])
			*fields = append(*fields, core.FieldDetail{
				Name:  "ClientNameLen",
				Raw:   core.FormatHexBytes(raw[12:14]),
				Value: fmt.Sprintf("%d B", strLen),
			})
			name := ParseInit1ClientName(raw)
			end := 14 + int(strLen)
			if end > len(raw) {
				end = len(raw)
			}
			*fields = append(*fields, core.FieldDetail{
				Name:  "ClientName",
				Raw:   core.FormatHexBytes(raw[14:end]),
				Value: name,
			})
		}
	case SubCmdInit2:
		if len(raw) > OffsetReqSID {
			*fields = append(*fields, core.FieldDetail{
				Name:  "SessionID[11]",
				Raw:   fmt.Sprintf("0x%02X", raw[OffsetReqSID]),
				Value: fmt.Sprintf("%d", raw[OffsetReqSID]),
			})
		}
		if len(raw) >= 16 {
			subLen := binary.BigEndian.Uint16(raw[14:16])
			*fields = append(*fields, core.FieldDetail{
				Name:  "ParamLen[14..15]",
				Raw:   core.FormatHexBytes(raw[14:16]),
				Value: fmt.Sprintf("%d B", subLen),
			})
		}
		if len(raw) > 16 {
			*fields = append(*fields, core.FieldDetail{
				Name:  "OpaqueParams[16..]",
				Raw:   core.FormatHexBytes(raw[16:]),
				Value: core.Tr("pcworx-info.nse 固定不透明参数", "Fixed opaque params from pcworx-info.nse"),
			})
		}
	case SubCmdInfoRequest:
		if len(raw) > OffsetReqSID {
			*fields = append(*fields, core.FieldDetail{
				Name:  "SessionID[11]",
				Raw:   fmt.Sprintf("0x%02X", raw[OffsetReqSID]),
				Value: fmt.Sprintf("%d", raw[OffsetReqSID]),
			})
		}
		if len(raw) >= 14 {
			*fields = append(*fields, core.FieldDetail{
				Name:  "Selector[12..13]",
				Raw:   core.FormatHexBytes(raw[12:14]),
				Value: core.Tr("pcworx-info.nse 固定查询选择器 (04 00)", "Fixed query selector from pcworx-info.nse (04 00)"),
			})
		}
	default:
		if len(raw) > MinHeaderLen {
			*fields = append(*fields, core.FieldDetail{
				Name:  "Payload",
				Raw:   core.FormatHexBytes(limitBytes(raw[MinHeaderLen:], 64)),
				Value: core.Tr(fmt.Sprintf("未公开载荷 (%d B)", len(raw)-MinHeaderLen), fmt.Sprintf("Undocumented payload (%d B)", len(raw)-MinHeaderLen)),
			})
		}
	}
}

func describeResponseBody(fields *[]core.FieldDetail, raw []byte, subCmd byte) {
	switch subCmd {
	case SubCmdInit1:
		if len(raw) > OffsetInit1RespSID {
			*fields = append(*fields, core.FieldDetail{
				Name:  "SessionID[17 / Lua 18]",
				Raw:   fmt.Sprintf("0x%02X", raw[OffsetInit1RespSID]),
				Value: fmt.Sprintf("%d", raw[OffsetInit1RespSID]),
			})
		} else {
			*fields = append(*fields, core.FieldDetail{
				Name:  "Note",
				Raw:   core.FormatHexBytes(raw),
				Value: core.Tr("长度不足 18 B，无法提取 SessionID", "Shorter than 18 B; cannot read SessionID"),
			})
		}
	case SubCmdInit2:
		if len(raw) > OffsetReqSID {
			*fields = append(*fields, core.FieldDetail{
				Name:  "SessionID[11]",
				Raw:   fmt.Sprintf("0x%02X", raw[OffsetReqSID]),
				Value: core.Tr(fmt.Sprintf("%d (仿真回显)", raw[OffsetReqSID]), fmt.Sprintf("%d (simulator echo)", raw[OffsetReqSID])),
			})
		}
	case SubCmdInfoRequest:
		if len(raw) > OffsetReqSID {
			*fields = append(*fields, core.FieldDetail{
				Name:  "SessionID[11]",
				Raw:   fmt.Sprintf("0x%02X", raw[OffsetReqSID]),
				Value: fmt.Sprintf("%d", raw[OffsetReqSID]),
			})
		}
		if len(raw) > OffsetInfoRespPLCType {
			*fields = append(*fields, core.FieldDetail{
				Name:  "PLC Type[30 / Lua 31]",
				Raw:   fmt.Sprintf("offset=%d", OffsetInfoRespPLCType),
				Value: readCString(raw, OffsetInfoRespPLCType),
			})
		}
		if len(raw) > OffsetInfoRespFWVersion {
			*fields = append(*fields, core.FieldDetail{
				Name:  "Firmware Version[66 / Lua 67]",
				Raw:   fmt.Sprintf("offset=%d", OffsetInfoRespFWVersion),
				Value: readCString(raw, OffsetInfoRespFWVersion),
			})
		}
		if len(raw) > OffsetInfoRespFWDate {
			*fields = append(*fields, core.FieldDetail{
				Name:  "Firmware Date[79 / Lua 80]",
				Raw:   fmt.Sprintf("offset=%d", OffsetInfoRespFWDate),
				Value: readCString(raw, OffsetInfoRespFWDate),
			})
		}
		if len(raw) > OffsetInfoRespFWTime {
			*fields = append(*fields, core.FieldDetail{
				Name:  "Firmware Time[91 / Lua 92]",
				Raw:   fmt.Sprintf("offset=%d", OffsetInfoRespFWTime),
				Value: readCString(raw, OffsetInfoRespFWTime),
			})
		}
		if len(raw) > OffsetInfoRespModelNo {
			*fields = append(*fields, core.FieldDetail{
				Name:  "Model Number[152 / Lua 153]",
				Raw:   fmt.Sprintf("offset=%d", OffsetInfoRespModelNo),
				Value: readCString(raw, OffsetInfoRespModelNo),
			})
		}
	default:
		if len(raw) > MinHeaderLen {
			*fields = append(*fields, core.FieldDetail{
				Name:  "Payload",
				Raw:   core.FormatHexBytes(limitBytes(raw[MinHeaderLen:], 64)),
				Value: fmt.Sprintf("%d B", len(raw)-MinHeaderLen),
			})
		}
	}
}

func limitBytes(b []byte, max int) []byte {
	if len(b) <= max {
		return b
	}
	return b[:max]
}
