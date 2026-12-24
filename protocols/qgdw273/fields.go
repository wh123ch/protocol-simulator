package qgdw273

import (
	"encoding/binary"
	"fmt"
	"math"

	"protosim/core"
)

// DescribeAPDUFields decodes any Q/GDW 273-2009 APDU (including short, corrupt,
// U/S/I frames, and every Appendix A ASDU) into non-empty FieldDetail entries.
func DescribeAPDUFields(raw []byte) []core.FieldDetail {
	if len(raw) == 0 {
		return []core.FieldDetail{{Name: "状态", Raw: "", Value: "空报文"}}
	}
	if len(raw) < 3 {
		return []core.FieldDetail{{
			Name:  "异常短帧",
			Raw:   fmt.Sprintf("% X", raw),
			Value: fmt.Sprintf("仅 %d 字节，不足 APDU 头 (3 字节)", len(raw)),
		}}
	}
	apduLen := int(raw[1]) | (int(raw[2]&0x07) << 8)
	fields := []core.FieldDetail{
		{Name: "起始字符", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: condStr(raw[0] == StartByte, "0x68 (合法)", "非法起始字符")},
		{Name: "APDU 长度 (13位LE)", Raw: fmt.Sprintf("%02X %02X", raw[1], raw[2]), Value: fmt.Sprintf("%d 字节 (保留高5位=0x%02X)", apduLen, raw[2]&0xF8)},
	}
	if len(raw) < 7 {
		fields = append(fields, core.FieldDetail{
			Name:  "截断数据",
			Raw:   fmt.Sprintf("% X", raw[3:]),
			Value: fmt.Sprintf("仅 %d 字节，缺少完整 4 字节 APCI 控制域", len(raw)-3),
		})
		return fields
	}
	c0, c1, c2, c3 := raw[3], raw[4], raw[5], raw[6]
	ctrlRaw := fmt.Sprintf("%02X %02X %02X %02X", c0, c1, c2, c3)
	if raw[0] != StartByte || raw[2]&0xF8 != 0 || apduLen < MinAPDULen || apduLen > MaxAPDULen || len(raw) != 3+apduLen {
		fields = append(fields, core.FieldDetail{
			Name:  "帧校验提示",
			Raw:   ctrlRaw,
			Value: fmt.Sprintf("帧长/头异常 (实际总长 %d, 声明 APDU %d)", len(raw), apduLen),
		})
	}
	switch {
	case c0&0x03 == 0x03:
		fields = append(fields, core.FieldDetail{Name: "APCI 帧类型", Raw: ctrlRaw, Value: "U 帧 — " + UCtrlLabel(c0)})
		return fields
	case c0&0x03 == 0x01:
		nr := uint16(c2>>1) | (uint16(c3) << 7)
		fields = append(fields,
			core.FieldDetail{Name: "APCI 帧类型", Raw: ctrlRaw, Value: "S 帧 (编号监视确认)"},
			core.FieldDetail{Name: "接收序号 N(R)", Raw: fmt.Sprintf("%02X %02X", c2, c3), Value: fmt.Sprintf("%d", nr)},
		)
		return fields
	default:
		ns := uint16(c0>>1) | (uint16(c1) << 7)
		nr := uint16(c2>>1) | (uint16(c3) << 7)
		fields = append(fields,
			core.FieldDetail{Name: "APCI 帧类型", Raw: ctrlRaw, Value: "I 帧 (信息传输)"},
			core.FieldDetail{Name: "发送序号 N(S)", Raw: fmt.Sprintf("%02X %02X", c0, c1), Value: fmt.Sprintf("%d", ns)},
			core.FieldDetail{Name: "接收序号 N(R)", Raw: fmt.Sprintf("%02X %02X", c2, c3), Value: fmt.Sprintf("%d", nr)},
		)
	}
	asdu := raw[7:]
	if len(asdu) < 5 {
		fields = append(fields, core.FieldDetail{Name: "ASDU", Raw: fmt.Sprintf("% X", asdu), Value: "ASDU 不足 5 字节公共头"})
		return fields
	}
	typ, vsq, cot := asdu[0], asdu[1], asdu[2]
	addr := DecodeASDUAddr(asdu[3], asdu[4])
	fields = append(fields,
		core.FieldDetail{Name: "类型标识 TYP", Raw: fmt.Sprintf("0x%02X", typ), Value: TypeLabel(typ)},
		core.FieldDetail{Name: "可变结构限定词 VSQ", Raw: fmt.Sprintf("0x%02X", vsq), Value: fmt.Sprintf("SQ=%d, N=%d", (vsq>>7)&1, vsq&0x7F)},
		core.FieldDetail{Name: "传送原因 COT", Raw: fmt.Sprintf("0x%02X", cot), Value: COTLabel(cot)},
		core.FieldDetail{Name: "ASDU 公共地址", Raw: fmt.Sprintf("%02X %02X", asdu[3], asdu[4]), Value: addr.String()},
	)
	fields = append(fields, describeASDUBody(asdu)...)
	return fields
}

func describeASDUBody(asdu []byte) []core.FieldDetail {
	typ := asdu[0]
	var out []core.FieldDetail
	if len(asdu) >= 7 && typ != TypASDU42 {
		out = append(out,
			core.FieldDetail{Name: "功能类型 FUN", Raw: fmt.Sprintf("0x%02X", asdu[5]), Value: FUNLabel(asdu[5])},
			core.FieldDetail{Name: "信息序号 INF", Raw: fmt.Sprintf("0x%02X", asdu[6]), Value: fmt.Sprintf("%d", asdu[6])},
		)
	}
	switch typ {
	case TypASDU1:
		if len(asdu) >= 23 {
			out = append(out,
				core.FieldDetail{Name: "双点信息 DPI", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: DPILabel(asdu[7])},
				core.FieldDetail{Name: "实际发生时间", Raw: fmt.Sprintf("% X", asdu[8:15]), Value: formatCP56(asdu[8:15])},
				core.FieldDetail{Name: "子站接收时间", Raw: fmt.Sprintf("% X", asdu[15:22]), Value: formatCP56(asdu[15:22])},
				core.FieldDetail{Name: "附加信息 SIN", Raw: fmt.Sprintf("0x%02X", asdu[22]), Value: fmt.Sprintf("%d", asdu[22])},
			)
		}
	case TypASDU2:
		if len(asdu) >= 27 {
			ret := binary.LittleEndian.Uint16(asdu[8:10])
			fan := binary.LittleEndian.Uint16(asdu[10:12])
			out = append(out,
				core.FieldDetail{Name: "双点信息 DPI", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: DPILabel(asdu[7])},
				core.FieldDetail{Name: "相对时间 RET", Raw: fmt.Sprintf("%02X %02X", asdu[8], asdu[9]), Value: fmt.Sprintf("%d ms", ret)},
				core.FieldDetail{Name: "故障序号 FAN", Raw: fmt.Sprintf("%02X %02X", asdu[10], asdu[11]), Value: fmt.Sprintf("%d", fan)},
				core.FieldDetail{Name: "实际故障时间", Raw: fmt.Sprintf("% X", asdu[12:19]), Value: formatCP56(asdu[12:19])},
				core.FieldDetail{Name: "子站接收时间", Raw: fmt.Sprintf("% X", asdu[19:26]), Value: formatCP56(asdu[19:26])},
				core.FieldDetail{Name: "附加信息 SIN", Raw: fmt.Sprintf("0x%02X", asdu[26]), Value: fmt.Sprintf("%d", asdu[26])},
			)
		}
	case TypASDU4:
		if len(asdu) >= 23 {
			scl := math.Float32frombits(binary.LittleEndian.Uint32(asdu[7:11]))
			ret := binary.LittleEndian.Uint16(asdu[11:13])
			fan := binary.LittleEndian.Uint16(asdu[13:15])
			out = append(out,
				core.FieldDetail{Name: "故障测距 SCL", Raw: fmt.Sprintf("% X", asdu[7:11]), Value: fmt.Sprintf("%.3f km", scl)},
				core.FieldDetail{Name: "相对时间 RET", Raw: fmt.Sprintf("%02X %02X", asdu[11], asdu[12]), Value: fmt.Sprintf("%d ms", ret)},
				core.FieldDetail{Name: "故障序号 FAN", Raw: fmt.Sprintf("%02X %02X", asdu[13], asdu[14]), Value: fmt.Sprintf("%d", fan)},
				core.FieldDetail{Name: "发生时间", Raw: fmt.Sprintf("% X", asdu[15:22]), Value: formatCP56(asdu[15:22])},
				core.FieldDetail{Name: "附加信息 SIN", Raw: fmt.Sprintf("0x%02X", asdu[22]), Value: fmt.Sprintf("%d", asdu[22])},
			)
		}
	case TypASDU6:
		if len(asdu) >= 14 {
			out = append(out, core.FieldDetail{Name: "对时时标 CP56Time2a", Raw: fmt.Sprintf("% X", asdu[7:14]), Value: formatCP56(asdu[7:14])})
		}
	case TypASDU7, TypASDU8:
		if len(asdu) >= 8 {
			out = append(out, core.FieldDetail{Name: "扫描序号 SCN", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: fmt.Sprintf("%d", asdu[7])})
		}
	case TypASDU21:
		if len(asdu) >= 9 {
			out = append(out,
				core.FieldDetail{Name: "返回标识符 RII", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: fmt.Sprintf("%d", asdu[7])},
				core.FieldDetail{Name: "通用标识数目 NOG", Raw: fmt.Sprintf("0x%02X", asdu[8]), Value: fmt.Sprintf("%d", asdu[8])},
			)
			if len(asdu) >= 12 {
				out = append(out,
					core.FieldDetail{Name: "通用标识 GIN", Raw: fmt.Sprintf("%02X %02X", asdu[9], asdu[10]), Value: fmt.Sprintf("组=%d, 条目=%d", asdu[9], asdu[10])},
					core.FieldDetail{Name: "描述类别 KOD", Raw: fmt.Sprintf("0x%02X", asdu[11]), Value: KODLabel(asdu[11])},
				)
			}
		}
	case TypASDU10:
		if len(asdu) >= 9 {
			rii, ngd, cont, items, err := parseASDU10Items(asdu)
			out = append(out,
				core.FieldDetail{Name: "返回标识符 RII", Raw: fmt.Sprintf("0x%02X", rii), Value: fmt.Sprintf("%d", rii)},
				core.FieldDetail{Name: "数据集数目 NGD", Raw: fmt.Sprintf("0x%02X", asdu[8]), Value: fmt.Sprintf("数目=%d, CONT=%v", ngd, cont)},
			)
			if err != nil {
				out = append(out, core.FieldDetail{Name: "条目解析", Raw: fmt.Sprintf("% X", asdu[9:]), Value: err.Error()})
			} else {
				for i, it := range items {
					if i >= 12 {
						out = append(out, core.FieldDetail{Name: "其余条目", Raw: "...", Value: fmt.Sprintf("共 %d 项 (已显示前 12 项)", len(items))})
						break
					}
					out = append(out, core.FieldDetail{
						Name:  fmt.Sprintf("条目%d GIN(%d,%d)", i+1, it.Group, it.Entry),
						Raw:   fmt.Sprintf("KOD=%02X DT=%d SZ=%d", it.KOD, it.DataType, it.DataSize),
						Value: fmt.Sprintf("%s | %v", KODLabel(it.KOD), it.Value),
					})
				}
			}
		}
	case TypASDU11:
		if len(asdu) >= 11 {
			out = append(out,
				core.FieldDetail{Name: "返回标识符 RII", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: fmt.Sprintf("%d", asdu[7])},
				core.FieldDetail{Name: "通用标识 GIN", Raw: fmt.Sprintf("%02X %02X", asdu[8], asdu[9]), Value: fmt.Sprintf("组=%d, 条目=%d", asdu[8], asdu[9])},
				core.FieldDetail{Name: "描述元素数 NGD", Raw: fmt.Sprintf("0x%02X", asdu[10]), Value: fmt.Sprintf("%d", asdu[10]&0x3F)},
			)
		}
	case TypASDU12:
		if len(asdu) >= 16 {
			scl := math.Float32frombits(binary.LittleEndian.Uint32(asdu[9:13]))
			rcMs := binary.LittleEndian.Uint16(asdu[14:16])
			out = append(out,
				core.FieldDetail{Name: "故障相别 FPT", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: FPTLabel(asdu[7])},
				core.FieldDetail{Name: "跳闸相别 JPT", Raw: fmt.Sprintf("0x%02X", asdu[8]), Value: JPTLabel(asdu[8])},
				core.FieldDetail{Name: "故障距离 SCL", Raw: fmt.Sprintf("% X", asdu[9:13]), Value: fmt.Sprintf("%.3f km", scl)},
				core.FieldDetail{Name: "重合闸状态", Raw: fmt.Sprintf("0x%02X", asdu[13]), Value: condStr(asdu[13] == 2, "2 (有重合闸)", condStr(asdu[13] == 1, "1 (未重合)", fmt.Sprintf("%d", asdu[13])))},
				core.FieldDetail{Name: "重合闸时间", Raw: fmt.Sprintf("%02X %02X", asdu[14], asdu[15]), Value: fmt.Sprintf("%d ms", rcMs)},
			)
			if len(asdu) >= 230 {
				out = append(out,
					core.FieldDetail{Name: "故障时间", Raw: fmt.Sprintf("% X", asdu[112:119]), Value: formatCP56(asdu[112:119])},
					core.FieldDetail{Name: "录波文件名", Raw: "64B", Value: getFixedStr(asdu[119:183])},
					core.FieldDetail{Name: "间隔名称", Raw: "40B", Value: getFixedStr(asdu[183:223])},
					core.FieldDetail{Name: "子站接收时间", Raw: fmt.Sprintf("% X", asdu[223:230]), Value: formatCP56(asdu[223:230])},
				)
			}
		}
	case TypASDU13:
		if len(asdu) >= 80 {
			out = append(out,
				core.FieldDetail{Name: "返回标识符 RII", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: fmt.Sprintf("%d", asdu[7])},
				core.FieldDetail{Name: "录波文件名", Raw: "64B", Value: getFixedStr(asdu[8:72])},
				core.FieldDetail{Name: "起始偏移 StartPos", Raw: fmt.Sprintf("% X", asdu[72:76]), Value: fmt.Sprintf("%d 字节", binary.LittleEndian.Uint32(asdu[72:76]))},
				core.FieldDetail{Name: "装置文件编号", Raw: fmt.Sprintf("% X", asdu[76:80]), Value: fmt.Sprintf("%d", binary.LittleEndian.Uint32(asdu[76:80]))},
			)
		}
	case TypASDU14, TypASDU104:
		if len(asdu) >= 13 {
			out = append(out,
				core.FieldDetail{Name: "返回标识符 RII", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: fmt.Sprintf("%d", asdu[7])},
				core.FieldDetail{Name: "后续标志 ENDFLAG", Raw: fmt.Sprintf("0x%02X", asdu[8]), Value: condStr(asdu[8] == 0, "0 (最后帧)", "1 (有后续帧)")},
				core.FieldDetail{Name: "起始偏移 StartPos", Raw: fmt.Sprintf("% X", asdu[9:13]), Value: fmt.Sprintf("%d 字节", binary.LittleEndian.Uint32(asdu[9:13]))},
				core.FieldDetail{Name: "本帧文件数据", Raw: fmt.Sprintf("%d B", len(asdu)-13), Value: fmt.Sprintf("长度 %d 字节", len(asdu)-13)},
			)
		}
	case TypASDU15:
		if len(asdu) >= 22 {
			out = append(out,
				core.FieldDetail{Name: "返回标识符 RII", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: fmt.Sprintf("%d", asdu[7])},
				core.FieldDetail{Name: "查询起始时间", Raw: fmt.Sprintf("% X", asdu[8:15]), Value: formatCP56(asdu[8:15])},
				core.FieldDetail{Name: "查询终止时间", Raw: fmt.Sprintf("% X", asdu[15:22]), Value: formatCP56(asdu[15:22])},
			)
		}
	case TypASDU16, TypASDU102:
		if len(asdu) >= 25 {
			fnum := binary.LittleEndian.Uint16(asdu[9:11])
			out = append(out,
				core.FieldDetail{Name: "返回标识符 RII", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: fmt.Sprintf("%d", asdu[7])},
				core.FieldDetail{Name: "后续标志 ENDFLAG", Raw: fmt.Sprintf("0x%02X", asdu[8]), Value: condStr(asdu[8] == 0, "0 (最后帧)", "1 (有后续帧)")},
				core.FieldDetail{Name: "本帧文件数", Raw: fmt.Sprintf("%02X %02X", asdu[9], asdu[10]), Value: fmt.Sprintf("%d", fnum)},
				core.FieldDetail{Name: "查询起始时间", Raw: fmt.Sprintf("% X", asdu[11:18]), Value: formatCP56(asdu[11:18])},
				core.FieldDetail{Name: "查询终止时间", Raw: fmt.Sprintf("% X", asdu[18:25]), Value: formatCP56(asdu[18:25])},
			)
		}
	case TypASDU101:
		if len(asdu) >= 122 {
			out = append(out,
				core.FieldDetail{Name: "返回标识符 RII", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: fmt.Sprintf("%d", asdu[7])},
				core.FieldDetail{Name: "查询起始时间", Raw: fmt.Sprintf("% X", asdu[8:15]), Value: formatCP56(asdu[8:15])},
				core.FieldDetail{Name: "查询终止时间", Raw: fmt.Sprintf("% X", asdu[15:22]), Value: formatCP56(asdu[15:22])},
				core.FieldDetail{Name: "文件名/通配符", Raw: "100B", Value: getFixedStr(asdu[22:122])},
			)
		}
	case TypASDU103:
		if len(asdu) >= 112 {
			out = append(out,
				core.FieldDetail{Name: "返回标识符 RII", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: fmt.Sprintf("%d", asdu[7])},
				core.FieldDetail{Name: "文件名", Raw: "100B", Value: getFixedStr(asdu[8:108])},
				core.FieldDetail{Name: "起始偏移 StartPos", Raw: fmt.Sprintf("% X", asdu[108:112]), Value: fmt.Sprintf("%d 字节", binary.LittleEndian.Uint32(asdu[108:112]))},
			)
		}
	case TypASDU17:
		if len(asdu) >= 22 {
			evName := map[byte]string{1: "1 (故障动作带故障量)", 2: "2 (装置自检)", 3: "3 (开关量变位)", 0xFF: "0xFF (全部事件)"}[asdu[7]]
			if evName == "" {
				evName = fmt.Sprintf("%d", asdu[7])
			}
			out = append(out,
				core.FieldDetail{Name: "事件类型", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: evName},
				core.FieldDetail{Name: "起始时间", Raw: fmt.Sprintf("% X", asdu[8:15]), Value: formatCP56(asdu[8:15])},
				core.FieldDetail{Name: "结束时间", Raw: fmt.Sprintf("% X", asdu[15:22]), Value: formatCP56(asdu[15:22])},
			)
		}
	case TypASDU18:
		if len(asdu) >= 23 {
			out = append(out,
				core.FieldDetail{Name: "后续标志 ENDFLAG", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: condStr(asdu[7] == 0, "0 (最后帧)", "1 (有后续帧)")},
				core.FieldDetail{Name: "起始时间", Raw: fmt.Sprintf("% X", asdu[8:15]), Value: formatCP56(asdu[8:15])},
				core.FieldDetail{Name: "结束时间", Raw: fmt.Sprintf("% X", asdu[15:22]), Value: formatCP56(asdu[15:22])},
				core.FieldDetail{Name: "本帧记录条数", Raw: fmt.Sprintf("0x%02X", asdu[22]), Value: fmt.Sprintf("%d 条", asdu[22])},
			)
		}
	case TypASDU42:
		cnt := int(asdu[1] & 0x7F)
		pos := 5
		for i := 0; i < cnt && pos+3 <= len(asdu)-1; i++ {
			if i < 10 {
				out = append(out, core.FieldDetail{
					Name:  fmt.Sprintf("状态点%d FUN=%d INF=%d", i+1, asdu[pos], asdu[pos+1]),
					Raw:   fmt.Sprintf("%02X %02X %02X", asdu[pos], asdu[pos+1], asdu[pos+2]),
					Value: DPILabel(asdu[pos+2]),
				})
			}
			pos += 3
		}
		if pos < len(asdu) {
			out = append(out, core.FieldDetail{Name: "扫描序号 SCN", Raw: fmt.Sprintf("0x%02X", asdu[len(asdu)-1]), Value: fmt.Sprintf("%d", asdu[len(asdu)-1])})
		}
	case TypASDU105:
		if len(asdu) >= 8 {
			n := int(asdu[7])
			out = append(out, core.FieldDetail{Name: "归档报告文件数", Raw: fmt.Sprintf("0x%02X", asdu[7]), Value: fmt.Sprintf("%d", n)})
			pos := 8
			for i := 0; i < n && pos+100 <= len(asdu); i++ {
				out = append(out, core.FieldDetail{Name: fmt.Sprintf("归档文件%d", i+1), Raw: "100B", Value: getFixedStr(asdu[pos : pos+100])})
				pos += 100
			}
			if pos+7 <= len(asdu) {
				out = append(out, core.FieldDetail{Name: "报告生成时间", Raw: fmt.Sprintf("% X", asdu[pos:pos+7]), Value: formatCP56(asdu[pos : pos+7])})
			}
		}
	default:
		if len(asdu) > 7 {
			out = append(out, core.FieldDetail{Name: "ASDU 数据体", Raw: fmt.Sprintf("%d B", len(asdu)-7), Value: fmt.Sprintf("% X", asdu[7:])})
		}
	}
	return out
}

func condStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
