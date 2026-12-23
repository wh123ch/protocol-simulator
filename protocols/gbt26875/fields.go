package gbt26875

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"protosim/core"
)

func typeIDName(t byte) string {
	switch t {
	case 1:
		return "上传建筑消防设施系统状态"
	case 2:
		return "上传建筑消防设施部件运行状态"
	case 3:
		return "上传建筑消防设施部件模拟量值"
	case 4:
		return "上传建筑消防设施操作信息"
	case 5:
		return "上传建筑消防设施软件版本"
	case 6:
		return "上传建筑消防设施系统配置情况"
	case 7:
		return "上传建筑消防设施部件配置情况"
	case 8:
		return "上传建筑消防设施系统时间"
	case 21:
		return "上传用户信息传输装置运行状态"
	case 24:
		return "上传用户信息传输装置操作信息"
	case 25:
		return "上传用户信息传输装置软件版本"
	case 26:
		return "上传用户信息传输装置配置情况"
	case 28:
		return "上传用户信息传输装置系统时间"
	case 61:
		return "读建筑消防设施系统状态"
	case 62:
		return "读建筑消防设施部件运行状态"
	case 63:
		return "读建筑消防设施部件模拟量值"
	case 64:
		return "读建筑消防设施操作信息"
	case 65:
		return "读建筑消防设施软件版本"
	case 66:
		return "读建筑消防设施系统配置情况"
	case 67:
		return "读建筑消防设施部件配置情况"
	case 68:
		return "读建筑消防设施系统时间"
	case 81:
		return "读用户信息传输装置运行状态"
	case 84:
		return "读用户信息传输装置操作信息"
	case 85:
		return "读用户信息传输装置软件版本"
	case 86:
		return "读用户信息传输装置配置情况"
	case 88:
		return "读用户信息传输装置系统时间"
	case 89:
		return "初始化用户信息传输装置"
	case 90:
		return "同步用户信息传输装置时钟"
	case 91:
		return "查岗命令"
	default:
		return fmt.Sprintf("类型 %d", t)
	}
}

func formatTimeTag(b []byte) string {
	if len(b) < 6 {
		return core.FormatHexBytes(b)
	}
	return fmt.Sprintf("20%02d-%02d-%02d %02d:%02d:%02d", b[5], b[4], b[3], b[2], b[1], b[0])
}

func encodeTimeTag(t time.Time) [6]byte {
	return [6]byte{
		byte(t.Second()),
		byte(t.Minute()),
		byte(t.Hour()),
		byte(t.Day()),
		byte(t.Month()),
		byte(t.Year() - 2000),
	}
}

func describeAppData(app []byte) []core.FieldDetail {
	if len(app) == 0 {
		return []core.FieldDetail{{Name: "应用数据", Raw: "", Value: "空"}}
	}
	tid := app[0]
	fields := []core.FieldDetail{
		{Name: "类型标志", Raw: fmt.Sprintf("%02X", tid), Value: fmt.Sprintf("%d (%s)", tid, typeIDName(tid))},
	}
	if len(app) == 1 {
		return fields
	}
	cnt := int(app[1])
	fields = append(fields, core.FieldDetail{Name: "信息对象数目", Raw: fmt.Sprintf("%02X", app[1]), Value: fmt.Sprintf("%d", cnt)})
	body := app[2:]
	switch tid {
	case 2:
		if len(body) >= 46 {
			sysT, sysA, compT := body[0], body[1], body[2]
			compAddr := binary.LittleEndian.Uint32(body[3:7])
			st := binary.LittleEndian.Uint16(body[7:9])
			desc := strings.TrimRight(string(body[9:40]), "\x00 ")
			fields = append(fields, core.FieldDetail{
				Name:  "部件运行状态[1]",
				Raw:   core.FormatHexBytes(body[:46]),
				Value: fmt.Sprintf("系统=%d/%d 部件=%d/0x%08X 状态=0x%04X 说明=%q 时间=%s", sysT, sysA, compT, compAddr, st, desc, formatTimeTag(body[40:46])),
			})
		} else {
			fields = append(fields, core.FieldDetail{Name: "部件状态数据", Raw: core.FormatHexBytes(body), Value: fmt.Sprintf("长度异常(%dB，期望%dB)", len(body), cnt*46)})
		}
	case 3:
		if len(body) >= 16 {
			sysT, sysA, compT := body[0], body[1], body[2]
			compAddr := binary.LittleEndian.Uint32(body[3:7])
			aType := body[7]
			aVal := int16(binary.LittleEndian.Uint16(body[8:10]))
			fields = append(fields, core.FieldDetail{
				Name:  "部件模拟量[1]",
				Raw:   core.FormatHexBytes(body[:16]),
				Value: fmt.Sprintf("系统=%d/%d 部件=%d/0x%08X 模拟量类型=%d 值=%d 时间=%s", sysT, sysA, compT, compAddr, aType, aVal, formatTimeTag(body[10:16])),
			})
		} else {
			fields = append(fields, core.FieldDetail{Name: "模拟量数据", Raw: core.FormatHexBytes(body), Value: fmt.Sprintf("长度异常(%dB，期望%dB)", len(body), cnt*16)})
		}
	case 21:
		if len(body) >= 7 {
			fields = append(fields, core.FieldDetail{
				Name:  "用传运行状态[1]",
				Raw:   core.FormatHexBytes(body[:7]),
				Value: fmt.Sprintf("状态=0x%02X 时间=%s", body[0], formatTimeTag(body[1:7])),
			})
		} else {
			fields = append(fields, core.FieldDetail{Name: "用传运行状态", Raw: core.FormatHexBytes(body), Value: fmt.Sprintf("长度异常(%dB，期望%dB)", len(body), cnt*7)})
		}
	case 24:
		if len(body) >= 8 {
			fields = append(fields, core.FieldDetail{
				Name:  "用传操作信息[1]",
				Raw:   core.FormatHexBytes(body[:8]),
				Value: fmt.Sprintf("操作=0x%02X 操作员=%d 时间=%s", body[0], body[1], formatTimeTag(body[2:8])),
			})
		} else {
			fields = append(fields, core.FieldDetail{Name: "用传操作信息", Raw: core.FormatHexBytes(body), Value: fmt.Sprintf("长度异常(%dB，期望%dB)", len(body), cnt*8)})
		}
	case 26:
		if len(body) >= 1 && 1+int(body[0]) <= len(body) {
			l := int(body[0])
			fields = append(fields, core.FieldDetail{
				Name:  "用传配置情况",
				Raw:   core.FormatHexBytes(body[:1+l]),
				Value: fmt.Sprintf("长度=%d 说明=%q", l, string(body[1:1+l])),
			})
		} else {
			fields = append(fields, core.FieldDetail{Name: "用传配置情况", Raw: core.FormatHexBytes(body), Value: fmt.Sprintf("长度异常(%dB)", len(body))})
		}
	case 28:
		if len(body) >= 6 {
			fields = append(fields, core.FieldDetail{Name: "用传系统时间", Raw: core.FormatHexBytes(body[:6]), Value: formatTimeTag(body[:6])})
		} else {
			fields = append(fields, core.FieldDetail{Name: "用传系统时间", Raw: core.FormatHexBytes(body), Value: fmt.Sprintf("长度异常(%dB)", len(body))})
		}
	case 90:
		if len(body) >= 6 {
			fields = append(fields, core.FieldDetail{Name: "同步时钟", Raw: core.FormatHexBytes(body[:6]), Value: formatTimeTag(body[:6])})
		}
	default:
		if len(body) > 0 {
			fields = append(fields, core.FieldDetail{Name: "信息体", Raw: core.FormatHexBytes(body), Value: fmt.Sprintf("%dB", len(body))})
		}
	}
	return fields
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if len(raw) < 30 || raw[0] != 0x40 || raw[1] != 0x40 || raw[len(raw)-2] != 0x23 || raw[len(raw)-1] != 0x23 {
		msg := "GB/T 26875.3 短/异常帧"
		if err != nil {
			msg = err.Error()
		}
		return msg, []core.FieldDetail{{Name: "异常帧", Raw: core.FormatHexBytes(raw), Value: msg}}, true
	}
	appLen := int(binary.LittleEndian.Uint16(raw[24:26]))
	if appLen > MaxAppLen || len(raw) != 30+appLen {
		msg := "GB/T 26875.3 应用数据长度异常"
		if err != nil {
			msg = err.Error()
		}
		return msg, []core.FieldDetail{
			{Name: "启动符", Raw: "40 40", Value: "@@"},
			{Name: "应用数据长度", Raw: core.FormatHexBytes(raw[24:26]), Value: fmt.Sprintf("声明=%dB 实际=%dB (上限%dB)", appLen, len(raw)-30, MaxAppLen)},
			{Name: "异常帧", Raw: core.FormatHexBytes(raw), Value: msg},
		}, true
	}
	sum := fmt.Sprintf("Cmd=0x%02X(%s) Seq=%d AppLen=%dB", f.Cmd, CmdName(f.Cmd), f.Seq, len(f.AppData))
	fields := []core.FieldDetail{
		{Name: "启动符", Raw: "40 40", Value: "@@"},
		{Name: "业务流水号", Raw: core.FormatHexBytes(raw[2:4]), Value: fmt.Sprintf("%d", f.Seq)},
		{Name: "协议版本", Raw: core.FormatHexBytes(raw[4:6]), Value: fmt.Sprintf("v%d.%d", f.VerMaj, f.VerMin)},
		{Name: "时间标签", Raw: core.FormatHexBytes(raw[6:12]), Value: formatTimeTag(raw[6:12])},
		{Name: "源地址", Raw: core.FormatHexBytes(f.Src[:]), Value: core.FormatHexBytes(f.Src[:])},
		{Name: "目的地址", Raw: core.FormatHexBytes(f.Dst[:]), Value: core.FormatHexBytes(f.Dst[:])},
		{Name: "应用数据长度", Raw: core.FormatHexBytes(raw[24:26]), Value: fmt.Sprintf("%dB", appLen)},
		{Name: "命令字节", Raw: fmt.Sprintf("%02X", f.Cmd), Value: CmdName(f.Cmd)},
	}
	fields = append(fields, describeAppData(f.AppData)...)
	csVal := "通过"
	if !f.CSValid {
		csVal = fmt.Sprintf("失败(期望 0x%02X)", core.Sum8(raw[2:27+appLen]))
	}
	fields = append(fields,
		core.FieldDetail{Name: "累加校验和", Raw: fmt.Sprintf("%02X", raw[27+appLen]), Value: csVal},
		core.FieldDetail{Name: "结束符", Raw: "23 23", Value: "##"},
	)
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil
}
