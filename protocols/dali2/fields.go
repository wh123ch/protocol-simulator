package dali2

import (
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeFrameFields produces non-empty structured FieldDetail entries for every
// DALI-2 TX/RX frame (16-bit, 24-bit, 8-bit, silence, collision, or malformed raw).
func DescribeFrameFields(f Frame, queryOp byte, frameErr error) []core.FieldDetail {
	fields := make([]core.FieldDetail, 0, 8)
	if len(f.Raw) > 0 && f.Raw[0] == TCPFrameSync && len(f.Raw) >= 3 {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("网关帧头", "Gateway Sync"),
			Raw:   fmt.Sprintf("%02X", f.Raw[0]),
			Value: "0xAA",
		})
	}

	switch f.Bits {
	case BitsSilence:
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("帧类型", "Frame Type"),
			Raw:   "00",
			Value: core.Tr("NO / 总线静默 (无从站应答)", "NO / Bus Silence (No Reply)"),
		})
	case BitsCollision:
		raw := "FF"
		if len(f.Data) == 1 {
			raw = fmt.Sprintf("%02X", f.Data[0])
		}
		fields = append(fields,
			core.FieldDetail{
				Name:  core.Tr("帧类型", "Frame Type"),
				Raw:   "09",
				Value: core.Tr("8-bit 后向帧 (多机碰撞/多个 YES)", "8-bit Backward (Collision / Multi-YES)"),
			},
			core.FieldDetail{
				Name:  core.Tr("应答解释", "Answer"),
				Raw:   raw,
				Value: core.Tr("YES (多台驱动器同时响应)", "YES (multiple gears responded)"),
			},
		)
	case BitsBackward:
		val := byte(0)
		if len(f.Data) == 1 {
			val = f.Data[0]
		}
		fields = append(fields,
			core.FieldDetail{
				Name:  core.Tr("帧类型", "Frame Type"),
				Raw:   "08",
				Value: core.Tr("8-bit 后向应答帧 (IEC 62386-101)", "8-bit Backward Frame (IEC 62386-101)"),
			},
			core.FieldDetail{
				Name:  core.Tr("应答字节", "Answer Byte"),
				Raw:   fmt.Sprintf("%02X", val),
				Value: formatBackwardMeaning(val, queryOp),
			},
		)
	case BitsForward16:
		if len(f.Data) == 2 {
			d := DecodeGear16(f.Data[0], f.Data[1])
			fields = append(fields,
				core.FieldDetail{
					Name:  core.Tr("帧类型", "Frame Type"),
					Raw:   "10",
					Value: core.Tr("16-bit 前向帧 (IEC 62386-102)", "16-bit Forward Frame (IEC 62386-102)"),
				},
				core.FieldDetail{
					Name:  core.Tr("高字节 (地址/特殊码)", "High Byte (Addr/Special)"),
					Raw:   fmt.Sprintf("%02X", f.Data[0]),
					Value: FormatGearAddr(d),
				},
			)
			if d.IsDAPC {
				fields = append(fields, core.FieldDetail{
					Name:  core.Tr("直接弧光亮度 (DAPC)", "Direct Arc Power (DAPC)"),
					Raw:   fmt.Sprintf("%02X", f.Data[1]),
					Value: formatArcLevel(f.Data[1]),
				})
			} else if d.IsSpecial {
				fields = append(fields,
					core.FieldDetail{
						Name:  core.Tr("特殊指令", "Special Command"),
						Raw:   fmt.Sprintf("%02X", f.Data[0]),
						Value: d.OpName,
					},
					core.FieldDetail{
						Name:  core.Tr("参数字节", "Parameter Byte"),
						Raw:   fmt.Sprintf("%02X", f.Data[1]),
						Value: formatSpecialParam(f.Data[0], f.Data[1]),
					},
				)
			} else {
				fields = append(fields, core.FieldDetail{
					Name:  core.Tr("控制/查询指令", "Command / Query"),
					Raw:   fmt.Sprintf("%02X", f.Data[1]),
					Value: d.OpName,
				})
			}
			if d.SendTwice {
				fields = append(fields, core.FieldDetail{
					Name:  core.Tr("发送规则", "Repeat Rule"),
					Raw:   "2x",
					Value: core.Tr("需在 100ms 内连续发送两次", "Requires send-twice within 100ms"),
				})
			}
		} else {
			fields = append(fields, core.FieldDetail{
				Name:  core.Tr("原始帧", "Raw Frame"),
				Raw:   core.FormatHexBytes(f.Data),
				Value: core.Tr("16-bit 帧长度异常", "Invalid 16-bit frame length"),
			})
		}
	case BitsForward24:
		if len(f.Data) == 3 {
			d := DecodeDevice24(f.Data[0], f.Data[1], f.Data[2])
			fields = append(fields,
				core.FieldDetail{
					Name:  core.Tr("帧类型", "Frame Type"),
					Raw:   "18",
					Value: core.Tr("24-bit 前向帧 (IEC 62386-103)", "24-bit Forward Frame (IEC 62386-103)"),
				},
				core.FieldDetail{
					Name:  core.Tr("设备地址字节", "Device Address"),
					Raw:   fmt.Sprintf("%02X", f.Data[0]),
					Value: d.AddrLabel,
				},
				core.FieldDetail{
					Name:  core.Tr("实例字节", "Instance Byte"),
					Raw:   fmt.Sprintf("%02X", f.Data[1]),
					Value: d.InstLabel,
				},
				core.FieldDetail{
					Name:  core.Tr("操作码", "Opcode"),
					Raw:   fmt.Sprintf("%02X", f.Data[2]),
					Value: d.OpName,
				},
			)
		} else {
			fields = append(fields, core.FieldDetail{
				Name:  core.Tr("原始帧", "Raw Frame"),
				Raw:   core.FormatHexBytes(f.Data),
				Value: core.Tr("24-bit 帧长度异常", "Invalid 24-bit frame length"),
			})
		}
	default:
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("原始数据", "Raw Data"),
			Raw:   core.FormatHexBytes(f.Raw),
			Value: core.Tr("无法识别的 DALI-2 网关帧", "Unrecognized DALI-2 gateway frame"),
		})
	}

	if len(f.Raw) > 0 && f.Raw[0] == TCPFrameSync && len(f.Raw) >= 3 {
		calc := core.XOR8(f.Raw[1 : len(f.Raw)-1])
		got := f.Raw[len(f.Raw)-1]
		status := core.Tr("通过", "OK")
		if got != calc {
			status = fmt.Sprintf(core.Tr("校验失败 (期望 0x%02X)", "Mismatch (expected 0x%02X)"), calc)
		}
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("XOR 校验", "XOR Checksum"),
			Raw:   fmt.Sprintf("%02X", got),
			Value: status,
		})
	}
	if frameErr != nil {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("错误说明", "Error"),
			Raw:   "ERR",
			Value: frameErr.Error(),
		})
	}
	if len(fields) == 0 {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("帧信息", "Frame Info"),
			Raw:   core.FormatHexBytes(f.Raw),
			Value: core.Tr("空帧", "Empty frame"),
		})
	}
	return fields
}

func formatArcLevel(lvl byte) string {
	switch lvl {
	case 0:
		return core.Tr("0 (关灯 / OFF)", "0 (OFF)")
	case 255:
		return core.Tr("255 (MASK / 保持当前亮度)", "255 (MASK / Stop fade)")
	default:
		pct := int(lvl) * 100 / 254
		return fmt.Sprintf("%d / 254 (%d%%)", lvl, pct)
	}
}

func formatSpecialParam(op, param byte) string {
	switch op {
	case SpecialInitialise:
		switch param {
		case 0x00:
			return core.Tr("0x00 (全部控制驱动器)", "0x00 (All control gear)")
		case 0xFF:
			return core.Tr("0xFF (仅未编址驱动器)", "0xFF (Unaddressed gear only)")
		default:
			if param&0x81 == 0x01 {
				return fmt.Sprintf(core.Tr("短地址 %d", "Short Addr %d"), param>>1)
			}
			return fmt.Sprintf("0x%02X (%d)", param, param)
		}
	case SpecialProgramShortAddr, SpecialVerifyShortAddr:
		if param == 0xFF {
			return core.Tr("0xFF (删除短地址 / MASK)", "0xFF (Delete short address / MASK)")
		}
		if param&0x81 == 0x01 {
			return fmt.Sprintf(core.Tr("短地址 %d (0x%02X)", "Short Addr %d (0x%02X)"), param>>1, param)
		}
		return fmt.Sprintf("0x%02X", param)
	default:
		return fmt.Sprintf("%d (0x%02X)", param, param)
	}
}

func formatBackwardMeaning(val, queryOp byte) string {
	switch queryOp {
	case CmdQueryStatus:
		return fmt.Sprintf("0x%02X [%s]", val, FormatStatusBitmap(val))
	case CmdQueryGroups0To7:
		return fmt.Sprintf("0x%02X [%s]", val, FormatGroupsBitmap(val, 0))
	case CmdQueryGroups8To15:
		return fmt.Sprintf("0x%02X [%s]", val, FormatGroupsBitmap(val, 8))
	case CmdQueryFadeTimeFadeRate:
		return fmt.Sprintf(core.Tr("fadeTime=%d, fadeRate=%d (0x%02X)", "fadeTime=%d, fadeRate=%d (0x%02X)"), val>>4, val&0x0F, val)
	case CmdQueryActualLevel, CmdQueryMaxLevel, CmdQueryMinLevel, CmdQueryPowerOnLevel, CmdQuerySystemFailureLevel:
		if val == DALIMask {
			return core.Tr("255 (MASK / 无效)", "255 (MASK)")
		}
		return fmt.Sprintf("%d (0x%02X, %d%%)", val, val, int(val)*100/254)
	case CmdQueryControlGearPresent, CmdQueryLampFailure, CmdQueryLampPowerOn,
		CmdQueryLimitError, CmdQueryResetState, CmdQueryMissingShortAddress,
		CmdQueryPowerFailure, CmdQueryMfgSpecificMode, CmdQueryControlGearFailure,
		SpecialCompare, SpecialVerifyShortAddr:
		if val == DALIYes {
			return core.Tr("YES (0xFF)", "YES (0xFF)")
		}
		return fmt.Sprintf("0x%02X (%d)", val, val)
	case SpecialQueryShortAddr:
		if val == DALIMask {
			return core.Tr("0xFF (未分配短地址)", "0xFF (No short address)")
		}
		if val&0x81 == 0x01 {
			return fmt.Sprintf(core.Tr("短地址 %d (0x%02X)", "Short Addr %d (0x%02X)"), val>>1, val)
		}
		return fmt.Sprintf("0x%02X", val)
	default:
		if queryOp >= CmdQuerySceneLevelBase && queryOp <= CmdQuerySceneLevelBase+15 {
			if val == DALIMask {
				return core.Tr("255 (MASK / 不属于该场景)", "255 (MASK / Not in scene)")
			}
			return fmt.Sprintf("%d (0x%02X)", val, val)
		}
		if val == DALIYes {
			return core.Tr("255 / 0xFF (YES 或 MASK)", "255 / 0xFF (YES or MASK)")
		}
		return fmt.Sprintf("%d (0x%02X)", val, val)
	}
}

// FrameSummary produces a concise human-readable summary string for TX/RX logs.
func FrameSummary(f Frame, queryOp byte) string {
	switch f.Bits {
	case BitsSilence:
		return core.Tr("后向应答: NO (静默/无从站响应)", "Backward: NO (silence / no reply)")
	case BitsCollision:
		return core.Tr("后向应答: YES (多机碰撞)", "Backward: YES (multi-gear collision)")
	case BitsBackward:
		if len(f.Data) == 1 {
			return fmt.Sprintf(core.Tr("后向应答: 0x%02X (%s)", "Backward: 0x%02X (%s)"), f.Data[0], formatBackwardMeaning(f.Data[0], queryOp))
		}
		return core.Tr("后向应答 (异常长度)", "Backward (bad length)")
	case BitsForward16:
		if len(f.Data) == 2 {
			d := DecodeGear16(f.Data[0], f.Data[1])
			if d.IsDAPC {
				return fmt.Sprintf("DAPC %s -> %s", FormatGearAddr(d), formatArcLevel(f.Data[1]))
			}
			if d.IsSpecial {
				return fmt.Sprintf("%s param=0x%02X", d.OpName, f.Data[1])
			}
			return fmt.Sprintf("%s -> %s", d.OpName, FormatGearAddr(d))
		}
		return core.Tr("16-bit 前向帧 (异常长度)", "16-bit Forward (bad length)")
	case BitsForward24:
		if len(f.Data) == 3 {
			d := DecodeDevice24(f.Data[0], f.Data[1], f.Data[2])
			return fmt.Sprintf("Part103 %s [%s] %s", d.OpName, d.InstLabel, d.AddrLabel)
		}
		return core.Tr("24-bit 前向帧 (异常长度)", "24-bit Forward (bad length)")
	default:
		return fmt.Sprintf(core.Tr("原始/异常帧 (%s)", "Raw/Invalid frame (%s)"), strings.TrimSpace(core.FormatHexBytes(f.Raw)))
	}
}
