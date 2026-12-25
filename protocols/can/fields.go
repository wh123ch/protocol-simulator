package can

import (
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeSLCANFields returns structured field details for any SLCAN frame or command.
func DescribeSLCANFields(line string) []core.FieldDetail {
	clean := strings.TrimRight(line, "\r\n\a")
	f, isCtrl, ctrl, err := DecodeSLCAN(line)
	if err != nil {
		return []core.FieldDetail{
			{Name: "SLCAN ASCII", Raw: clean, Value: "解析失败: " + err.Error()},
		}
	}
	if isCtrl {
		desc := ctrl
		switch ctrl[0] {
		case 'S':
			if bps, ok := ParseBitrateCode(ctrl); ok {
				desc = fmt.Sprintf("设置 CAN 速率 %d bps (%s)", bps, ctrl)
			}
		case 's':
			desc = fmt.Sprintf("设置自定义 BTR 寄存器: %s", ctrl[1:])
		case 'O':
			desc = "打开 CAN 通道 (正常模式)"
		case 'L':
			desc = "打开 CAN 通道 (只听 Listen-Only)"
		case 'C':
			desc = "关闭 CAN 通道"
		case 'F':
			desc = "读取并复位状态标志"
		case 'V':
			desc = "查询固件版本 (Lawicel 扩展)"
		case 'N':
			desc = "查询序列号 (Lawicel 扩展)"
		}
		return []core.FieldDetail{
			{Name: "SLCAN 控制命令", Raw: clean, Value: desc},
			{Name: "结束符", Raw: "0x0D (\\r)", Value: "CR"},
		}
	}
	return DescribeFrameFields(f, clean)
}

// DescribeFrameFields decomposes a decoded CAN Frame into field rows.
func DescribeFrameFields(f Frame, slcanRaw string) []core.FieldDetail {
	var fields []core.FieldDetail
	if slcanRaw != "" {
		fields = append(fields, core.FieldDetail{Name: "SLCAN ASCII", Raw: strings.TrimRight(slcanRaw, "\r\n\a"), Value: strings.TrimRight(slcanRaw, "\r\n\a")})
	}
	if f.IsErr {
		if f.State != 0 {
			fields = append(fields,
				core.FieldDetail{Name: "帧类型", Value: "SLCAN 状态上报帧 (s)"},
				core.FieldDetail{Name: "总线状态", Raw: string(f.State), Value: slcanStateText(f.State)},
				core.FieldDetail{Name: "REC (RX 错误计数)", Value: fmt.Sprintf("%d", f.RxCnt)},
				core.FieldDetail{Name: "TEC (TX 错误计数)", Value: fmt.Sprintf("%d", f.TxCnt)},
			)
		} else {
			var parts []string
			for i := 0; i < len(f.ErrStr); i++ {
				parts = append(parts, fmt.Sprintf("%c=%s", f.ErrStr[i], slcanErrCodeText(f.ErrStr[i])))
			}
			fields = append(fields,
				core.FieldDetail{Name: "帧类型", Value: "SLCAN 错误帧 (e)"},
				core.FieldDetail{Name: "错误码数量", Value: fmt.Sprintf("%d", len(f.ErrStr))},
				core.FieldDetail{Name: "错误明细", Raw: f.ErrStr, Value: strings.Join(parts, "; ")},
			)
		}
		return fields
	}
	fmtStr := "11-bit 标准帧 (SFF)"
	idHex := fmt.Sprintf("0x%03X", f.ID)
	if f.IsExt {
		fmtStr = "29-bit 扩展帧 (EFF)"
		idHex = fmt.Sprintf("0x%08X", f.ID)
	}
	if f.IsRTR {
		fmtStr += " / 远程帧 (RTR)"
	}
	fields = append(fields,
		core.FieldDetail{Name: "帧类型", Value: fmtStr},
		core.FieldDetail{Name: "CAN ID", Raw: idHex, Value: fmt.Sprintf("%s (十进制 %d)", idHex, f.ID)},
		core.FieldDetail{Name: "SocketCAN can_id", Raw: fmt.Sprintf("0x%08X", f.SocketCANID()), Value: "含 EFF/RTR/ERR 标志位"},
		core.FieldDetail{Name: "DLC", Value: fmt.Sprintf("%d (载荷 %d B)", f.DLC, len(f.Data))},
	)
	if !f.IsRTR && len(f.Data) > 0 {
		fields = append(fields, core.FieldDetail{Name: "Data", Raw: FormatFrameHex(f.Data), Value: fmt.Sprintf("%d 字节", len(f.Data))})
	}
	return fields
}
