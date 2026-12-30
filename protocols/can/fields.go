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
			{Name: "SLCAN ASCII", Raw: clean, Value: core.Tr("解析失败: ", "Parse failed: ") + err.Error()},
		}
	}
	if isCtrl {
		desc := ctrl
		switch ctrl[0] {
		case 'S':
			if bps, ok := ParseBitrateCode(ctrl); ok {
				desc = fmt.Sprintf(core.Tr("设置 CAN 速率 %d bps (%s)", "Set CAN bitrate %d bps (%s)"), bps, ctrl)
			}
		case 's':
			desc = fmt.Sprintf(core.Tr("设置自定义 BTR 寄存器: %s", "Set custom BTR register: %s"), ctrl[1:])
		case 'O':
			desc = core.Tr("打开 CAN 通道 (正常模式)", "Open CAN channel (Normal)")
		case 'L':
			desc = core.Tr("打开 CAN 通道 (只听 Listen-Only)", "Open CAN channel (Listen-Only)")
		case 'C':
			desc = core.Tr("关闭 CAN 通道", "Close CAN channel")
		case 'F':
			desc = core.Tr("读取并复位状态标志", "Read and clear status flags")
		case 'V':
			desc = core.Tr("查询固件版本 (Lawicel 扩展)", "Query firmware version (Lawicel ext)")
		case 'N':
			desc = core.Tr("查询序列号 (Lawicel 扩展)", "Query serial number (Lawicel ext)")
		}
		return []core.FieldDetail{
			{Name: core.Tr("SLCAN 控制命令", "SLCAN Control Cmd"), Raw: clean, Value: desc},
			{Name: core.Tr("结束符", "Terminator"), Raw: "0x0D (\\r)", Value: "CR"},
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
				core.FieldDetail{Name: core.Tr("帧类型", "Frame Type"), Value: core.Tr("SLCAN 状态上报帧 (s)", "SLCAN status frame (s)")},
				core.FieldDetail{Name: core.Tr("总线状态", "Bus State"), Raw: string(f.State), Value: slcanStateText(f.State)},
				core.FieldDetail{Name: core.Tr("REC (RX 错误计数)", "REC (RX Error Counter)"), Value: fmt.Sprintf("%d", f.RxCnt)},
				core.FieldDetail{Name: core.Tr("TEC (TX 错误计数)", "TEC (TX Error Counter)"), Value: fmt.Sprintf("%d", f.TxCnt)},
			)
		} else {
			var parts []string
			for i := 0; i < len(f.ErrStr); i++ {
				parts = append(parts, fmt.Sprintf("%c=%s", f.ErrStr[i], slcanErrCodeText(f.ErrStr[i])))
			}
			fields = append(fields,
				core.FieldDetail{Name: core.Tr("帧类型", "Frame Type"), Value: core.Tr("SLCAN 错误帧 (e)", "SLCAN error frame (e)")},
				core.FieldDetail{Name: core.Tr("错误码数量", "Error Code Count"), Value: fmt.Sprintf("%d", len(f.ErrStr))},
				core.FieldDetail{Name: core.Tr("错误明细", "Error Details"), Raw: f.ErrStr, Value: strings.Join(parts, "; ")},
			)
		}
		return fields
	}
	fmtStr := core.Tr("11-bit 标准帧 (SFF)", "11-bit Standard Frame (SFF)")
	idHex := fmt.Sprintf("0x%03X", f.ID)
	if f.IsExt {
		fmtStr = core.Tr("29-bit 扩展帧 (EFF)", "29-bit Extended Frame (EFF)")
		idHex = fmt.Sprintf("0x%08X", f.ID)
	}
	if f.IsRTR {
		fmtStr += core.Tr(" / 远程帧 (RTR)", " / Remote Frame (RTR)")
	}
	fields = append(fields,
		core.FieldDetail{Name: core.Tr("帧类型", "Frame Type"), Value: fmtStr},
		core.FieldDetail{Name: "CAN ID", Raw: idHex, Value: fmt.Sprintf(core.Tr("%s (十进制 %d)", "%s (dec %d)"), idHex, f.ID)},
		core.FieldDetail{Name: "SocketCAN can_id", Raw: fmt.Sprintf("0x%08X", f.SocketCANID()), Value: core.Tr("含 EFF/RTR/ERR 标志位", "With EFF/RTR/ERR flags")},
		core.FieldDetail{Name: "DLC", Value: fmt.Sprintf(core.Tr("%d (载荷 %d B)", "%d (payload %d B)"), f.DLC, len(f.Data))},
	)
	if !f.IsRTR && len(f.Data) > 0 {
		fields = append(fields, core.FieldDetail{Name: "Data", Raw: FormatFrameHex(f.Data), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(f.Data))})
	}
	return fields
}
