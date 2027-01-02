package osdp

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeResult bundles the parsed log metadata for an OSDP frame.
type DescribeResult struct {
	FC      string
	Summary string
	RawHex  string
	Fields  []core.FieldDetail
	IsError bool
}

// DescribePacketFields builds non-empty field details for any OSDP wire frame,
// including noise/truncated frames, CRC/checksum errors, POLL/ACK, BUSY, NAK,
// SC handshake (SCS_11..14), and active SC (SCS_15..18 with optional decrypted payload).
func DescribePacketFields(raw []byte, plainPayload []byte, scDecrypted bool, redactCard bool) DescribeResult {
	rawHex := core.FormatHexBytes(raw)
	if len(raw) == 0 {
		return DescribeResult{
			FC:      "ERR",
			Summary: core.Tr("空 OSDP 帧 (0B)", "Empty OSDP frame (0B)"),
			RawHex:  "",
			Fields: []core.FieldDetail{
				{Name: "OSDP.Error", Raw: "", Value: core.Tr("0 字节空帧", "0-byte empty frame")},
			},
			IsError: true,
		}
	}

	p, err := DecodePacket(raw)
	if err != nil && p.BodyRaw == nil {
		return DescribeResult{
			FC:      "ERR",
			Summary: core.Tr("OSDP 帧格式错误: ", "OSDP frame error: ") + err.Error(),
			RawHex:  rawHex,
			Fields: []core.FieldDetail{
				{Name: "OSDP.Raw", Raw: rawHex, Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
				{Name: "OSDP.Error", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: err.Error()},
			},
			IsError: true,
		}
	}

	fields := make([]core.FieldDetail, 0, 12)
	if p.HasMark {
		fields = append(fields, core.FieldDetail{
			Name:  "OSDP.Mark",
			Raw:   "FF",
			Value: core.Tr("唤醒前导字节 (不计入长度和校验)", "Preamble mark byte (excluded from LEN/CRC)"),
		})
	}
	dirText := core.Tr("CP→PD 命令", "CP→PD Command")
	if p.IsReply {
		dirText = core.Tr("PD→CP 应答", "PD→CP Reply")
	}
	addrText := fmt.Sprintf("%d (%s)", p.Address, dirText)
	if p.Address == AddrBroadcast {
		addrText = fmt.Sprintf(core.Tr("0x7F 广播 (%s)", "0x7F Broadcast (%s)"), dirText)
	}
	chkMode := core.Tr("8位补码校验", "8-bit checksum")
	if p.UseCRC {
		chkMode = "CRC-16-CCITT"
	}
	ctrlVal := fmt.Sprintf("SQN=%d, %s, SCB=%v", p.SQN, chkMode, p.HasSCB)

	somIdx := 0
	if p.HasMark {
		somIdx = 1
	}
	fields = append(fields,
		core.FieldDetail{Name: "OSDP.SOM", Raw: "53", Value: core.Tr("帧起始 (0x53)", "Start of Message (0x53)")},
		core.FieldDetail{Name: "OSDP.ADDR", Raw: fmt.Sprintf("%02X", raw[somIdx+1]), Value: addrText},
		core.FieldDetail{Name: "OSDP.LEN", Raw: core.FormatHexBytes(raw[somIdx+2 : somIdx+4]), Value: fmt.Sprintf("%d B", binary.LittleEndian.Uint16(raw[somIdx+2:somIdx+4]))},
		core.FieldDetail{Name: "OSDP.CTRL", Raw: fmt.Sprintf("%02X", raw[somIdx+4]), Value: ctrlVal},
	)

	if p.HasSCB {
		scbVal := SCSName(p.SCBType)
		if len(p.SCBData) > 0 {
			switch p.SCBType {
			case SCS11, SCS12, SCS13:
				if p.SCBData[0] == 0 {
					scbVal += core.Tr(" [SCBK-D 默认密钥]", " [SCBK-D default key]")
				} else {
					scbVal += core.Tr(" [SCBK 自定义密钥]", " [SCBK custom key]")
				}
			case SCS14:
				if p.SCBData[0] == 1 {
					scbVal += core.Tr(" [认证通过]", " [Auth OK]")
				} else {
					scbVal += core.Tr(" [认证失败]", " [Auth Failed]")
				}
			}
		}
		fields = append(fields, core.FieldDetail{
			Name:  "OSDP.SCB",
			Raw:   core.FormatHexBytes(raw[somIdx+5 : somIdx+5+int(p.SCBLen)]),
			Value: scbVal,
		})
	}

	var name string
	if p.IsReply {
		name = ReplyName(p.MsgID)
	} else {
		name = CmdName(p.MsgID)
	}
	idField := core.FieldDetail{
		Name:  core.Tr("OSDP.MsgID", "OSDP.MsgID"),
		Raw:   fmt.Sprintf("%02X", p.MsgID),
		Value: name,
	}
	if p.IsReply {
		idField.Name = "OSDP.REPLY"
	} else {
		idField.Name = "OSDP.CMND"
	}
	fields = append(fields, idField)

	payload := p.Payload
	if scDecrypted {
		payload = plainPayload
	}
	isErr := !p.CheckOK || (p.IsReply && p.MsgID == ReplyNAK)
	summary := name

	// Describe message payload (or redacted representation).
	msgFields, msgSum, redactedWire := describeMsgPayload(p.IsReply, p.MsgID, payload, scDecrypted, p.HasSCB && (p.SCBType == SCS17 || p.SCBType == SCS18), redactCard)
	fields = append(fields, msgFields...)
	if msgSum != "" {
		summary = msgSum
	}
	if redactedWire {
		rawHex = fmt.Sprintf("%s %s", core.FormatHexBytes(raw[:min(len(raw), somIdx+8)]), core.Tr("[敏感载荷已脱敏]", "[Sensitive payload redacted]"))
	}

	if len(p.MAC) == 4 {
		fields = append(fields, core.FieldDetail{
			Name:  "OSDP.MAC",
			Raw:   core.FormatHexBytes(p.MAC),
			Value: core.Tr("4字节截断 CBC-MAC", "4-byte truncated CBC-MAC"),
		})
	}

	chkRaw := core.FormatHexBytes(raw[len(raw)-1:])
	chkName := "OSDP.CKSUM"
	chkVal := fmt.Sprintf(core.Tr("OK (0x%02X)", "OK (0x%02X)"), p.CheckGot)
	if p.UseCRC {
		chkRaw = core.FormatHexBytes(raw[len(raw)-2:])
		chkName = "OSDP.CRC16"
		chkVal = fmt.Sprintf(core.Tr("OK (0x%04X)", "OK (0x%04X)"), p.CheckGot)
	}
	if !p.CheckOK {
		if p.UseCRC {
			chkVal = fmt.Sprintf(core.Tr("校验失败! 帧=0x%04X 期望=0x%04X", "Mismatch! got=0x%04X exp=0x%04X"), p.CheckGot, p.CheckExp)
		} else {
			chkVal = fmt.Sprintf(core.Tr("校验失败! 帧=0x%02X 期望=0x%02X", "Mismatch! got=0x%02X exp=0x%02X"), p.CheckGot, p.CheckExp)
		}
		summary = core.Tr("[校验错] ", "[CheckErr] ") + summary
		isErr = true
	}
	fields = append(fields, core.FieldDetail{Name: chkName, Raw: chkRaw, Value: chkVal})

	fc := name
	if !p.CheckOK {
		fc = "CHKERR"
	} else if p.HasSCB && p.SCBType >= SCS15 && p.SCBType <= SCS18 {
		fc = fmt.Sprintf("%s/%s", fmt.Sprintf("SCS%X", p.SCBType), name)
	}
	if p.Address == AddrBroadcast {
		summary += core.Tr(" [广播]", " [BCAST]")
	}
	if p.HasSCB && p.SCBType >= SCS15 && p.SCBType <= SCS18 {
		if scDecrypted {
			summary = fmt.Sprintf("[SCS_%X] %s", p.SCBType, summary)
		} else {
			summary = fmt.Sprintf("[SCS_%X %s] %s", p.SCBType, core.Tr("密文", "ENC"), summary)
		}
	}
	return DescribeResult{
		FC:      fc,
		Summary: summary,
		RawHex:  rawHex,
		Fields:  fields,
		IsError: isErr,
	}
}

func describeMsgPayload(isReply bool, id byte, payload []byte, scDecrypted, isEncrypted, redactCard bool) (fields []core.FieldDetail, sum string, redactWire bool) {
	if isEncrypted && !scDecrypted {
		return []core.FieldDetail{{
			Name:  "OSDP.Ciphertext",
			Raw:   fmt.Sprintf("%d B", len(payload)),
			Value: core.Tr("AES-128-CBC 密文（尚未解密）", "AES-128-CBC ciphertext (undecrypted)"),
		}}, "", false
	}

	prefix := ""
	if scDecrypted && isEncrypted {
		prefix = core.Tr("(已解密) ", "(Decrypted) ")
	}

	if !isReply {
		switch id {
		case CmdPoll:
			return []core.FieldDetail{{Name: "DATA", Raw: "-", Value: prefix + core.Tr("无载荷（轮询事件）", "No payload (event poll)")}}, core.Tr("POLL 轮询", "POLL"), false
		case CmdID:
			return []core.FieldDetail{{Name: "ID.ReqType", Raw: core.FormatHexBytes(payload), Value: prefix + core.Tr("请求 PDID 标识", "Request PDID identification")}}, "ID", false
		case CmdCAP:
			return []core.FieldDetail{{Name: "CAP.ReqType", Raw: core.FormatHexBytes(payload), Value: prefix + core.Tr("请求 PDCAP 能力清单", "Request PDCAP capabilities")}}, "CAP", false
		case CmdLSTAT:
			return nil, core.Tr("LSTAT 本地状态查询", "LSTAT local status query"), false
		case CmdISTAT:
			return nil, core.Tr("ISTAT 输入状态查询", "ISTAT input status query"), false
		case CmdOSTAT:
			return nil, core.Tr("OSTAT 输出状态查询", "OSTAT output status query"), false
		case CmdRSTAT:
			return nil, core.Tr("RSTAT 读卡器状态查询", "RSTAT reader status query"), false
		case CmdOUT:
			if len(payload) == 4 {
				tm := binary.LittleEndian.Uint16(payload[2:4])
				return []core.FieldDetail{
					{Name: "OUT.Params", Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf(core.Tr("%s输出#%d 控制码=%d 定时=%d×100ms", "%sOut#%d ctrl=%d timer=%d×100ms"), prefix, payload[0], payload[1], tm)},
				}, fmt.Sprintf("OUT #%d ctrl=%d timer=%d", payload[0], payload[1], tm), false
			}
		case CmdLED:
			if l, err := DecodeLEDPayload(payload); err == nil {
				return []core.FieldDetail{
					{Name: "LED.Target", Raw: fmt.Sprintf("%02X %02X", l.Reader, l.LEDNumber), Value: fmt.Sprintf(core.Tr("%s读卡器#%d LED#%d", "%sReader#%d LED#%d"), prefix, l.Reader, l.LEDNumber)},
					{Name: "LED.Temp", Raw: core.FormatHexBytes(payload[2:9]), Value: fmt.Sprintf(core.Tr("临时 ctrl=%d ON=%s OFF=%s t=%d×100ms", "Temp ctrl=%d ON=%s OFF=%s t=%d×100ms"), l.TempCtrl, LEDColorName(l.TempOnColor), LEDColorName(l.TempOffColor), l.TempTimer)},
					{Name: "LED.Perm", Raw: core.FormatHexBytes(payload[9:14]), Value: fmt.Sprintf(core.Tr("永久 ctrl=%d ON=%s OFF=%s", "Perm ctrl=%d ON=%s OFF=%s"), l.PermCtrl, LEDColorName(l.PermOnColor), LEDColorName(l.PermOffColor))},
				}, fmt.Sprintf("LED #%d %s/%s", l.LEDNumber, LEDColorName(l.TempOnColor), LEDColorName(l.PermOnColor)), false
			}
		case CmdBUZ:
			if len(payload) == 5 {
				return []core.FieldDetail{
					{Name: "BUZ.Params", Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf(core.Tr("%s读卡器#%d 音调=%d ON=%d OFF=%d 重复=%d", "%sReader#%d tone=%d ON=%d OFF=%d rep=%d"), prefix, payload[0], payload[1], payload[2], payload[3], payload[4])},
				}, fmt.Sprintf("BUZ tone=%d on=%d off=%d rep=%d", payload[1], payload[2], payload[3], payload[4]), false
			}
		case CmdTEXT:
			if len(payload) >= 6 {
				ln := int(payload[5])
				txt := ""
				if 6+ln <= len(payload) {
					txt = string(payload[6 : 6+ln])
				}
				return []core.FieldDetail{
					{Name: "TEXT.Header", Raw: core.FormatHexBytes(payload[:6]), Value: fmt.Sprintf(core.Tr("%s读卡器#%d ctrl=%d 持续=%ds 行=%d 列=%d 长=%d", "%sReader#%d ctrl=%d t=%ds row=%d col=%d len=%d"), prefix, payload[0], payload[1], payload[2], payload[3], payload[4], ln)},
					{Name: "TEXT.String", Raw: core.FormatHexBytes(payload[6:]), Value: fmt.Sprintf("%q", txt)},
				}, fmt.Sprintf("TEXT %q", txt), false
			}
		case CmdCOMSET:
			if len(payload) == 5 {
				baud := binary.LittleEndian.Uint32(payload[1:5])
				return []core.FieldDetail{
					{Name: "COMSET.Params", Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf(core.Tr("%s新地址=%d 新波特率=%d", "%sNewAddr=%d NewBaud=%d"), prefix, payload[0], baud)},
				}, fmt.Sprintf("COMSET addr=%d baud=%d", payload[0], baud), false
			}
		case CmdBIOREAD:
			if len(payload) == 4 {
				return []core.FieldDetail{
					{Name: "BIOREAD.Params", Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf(core.Tr("%s读卡器#%d 类型=%d 格式=%d 质量=%d", "%sReader#%d type=%d fmt=%d quality=%d"), prefix, payload[0], payload[1], payload[2], payload[3])},
				}, fmt.Sprintf("BIOREAD type=%d fmt=%d", payload[1], payload[2]), false
			}
		case CmdKEYSET:
			if len(payload) == 18 {
				return []core.FieldDetail{
					{Name: "KEYSET.TypeLen", Raw: fmt.Sprintf("%02X %02X", payload[0], payload[1]), Value: fmt.Sprintf(core.Tr("%s密钥类型=%d (SCBK) 长度=%dB", "%sKeyType=%d (SCBK) Len=%dB"), prefix, payload[0], payload[1])},
					{Name: "KEYSET.KeyData", Raw: "[REDACTED]", Value: core.Tr("16字节密钥已脱敏", "16-byte key redacted")},
				}, core.Tr("KEYSET 更新 SCBK 密钥 [已脱敏]", "KEYSET update SCBK [redacted]"), !isEncrypted
			}
		case CmdCHLNG:
			if len(payload) == 8 {
				return []core.FieldDetail{
					{Name: "CHLNG.RND.A", Raw: core.FormatHexBytes(payload), Value: core.Tr("CP 8字节随机数 RND.A", "CP 8-byte nonce RND.A")},
				}, core.Tr("CHLNG 安全信道挑战", "CHLNG SC challenge"), false
			}
		case CmdSCRYPT:
			if len(payload) == 16 {
				return []core.FieldDetail{
					{Name: "SCRYPT.ServerCrypt", Raw: core.FormatHexBytes(payload), Value: core.Tr("16字节服务端密文 (RND.B||RND.A)", "16-byte server cryptogram (RND.B||RND.A)")},
				}, core.Tr("SCRYPT 安全信道认证", "SCRYPT SC verify"), false
			}
		}
	} else {
		switch id {
		case ReplyACK:
			return []core.FieldDetail{{Name: "DATA", Raw: "-", Value: prefix + core.Tr("肯定确认 / 无待报事件", "Positive ACK / no pending event")}}, "ACK", false
		case ReplyBUSY:
			return []core.FieldDetail{{Name: "DATA", Raw: "-", Value: core.Tr("设备忙（SQN=0，无 SCB），CP 应重发", "PD busy (SQN=0, no SCB); CP should retry")}}, "BUSY", false
		case ReplyNAK:
			if len(payload) >= 1 {
				return []core.FieldDetail{
					{Name: "NAK.Code", Raw: fmt.Sprintf("%02X", payload[0]), Value: NAKReason(payload[0])},
				}, fmt.Sprintf("NAK %s", NAKReason(payload[0])), false
			}
		case ReplyPDID:
			if pdid, err := DecodePDIDPayload(payload); err == nil {
				fw := fmt.Sprintf("%d.%d.%d", (pdid.FirmwareVer>>16)&0xFF, (pdid.FirmwareVer>>8)&0xFF, pdid.FirmwareVer&0xFF)
				return []core.FieldDetail{
					{Name: "PDID.VendorModel", Raw: core.FormatHexBytes(payload[:5]), Value: fmt.Sprintf(core.Tr("%s厂商=0x%06X 型号=%d 版本=%d", "%sVendor=0x%06X Model=%d Ver=%d"), prefix, pdid.VendorCode, pdid.Model, pdid.Version)},
					{Name: "PDID.SerialFW", Raw: core.FormatHexBytes(payload[5:12]), Value: fmt.Sprintf(core.Tr("序列号=0x%08X 固件=%s", "SN=0x%08X FW=%s"), pdid.SerialNumber, fw)},
				}, fmt.Sprintf("PDID OUI=0x%06X SN=0x%08X FW=%s", pdid.VendorCode, pdid.SerialNumber, fw), false
			}
		case ReplyPDCAP:
			if caps, err := DecodePDCAPPayload(payload); err == nil {
				parts := make([]string, 0, len(caps))
				for _, c := range caps {
					parts = append(parts, fmt.Sprintf("%s(%d/%d)", CapName(c.FunctionCode), c.ComplianceLevel, c.NumItems))
				}
				return []core.FieldDetail{
					{Name: "PDCAP.Entries", Raw: fmt.Sprintf("%d×3B", len(caps)), Value: prefix + strings.Join(parts, ", ")},
				}, fmt.Sprintf(core.Tr("PDCAP (%d 项能力)", "PDCAP (%d capabilities)"), len(caps)), false
			}
		case ReplyLSTATR:
			if len(payload) == 2 {
				return []core.FieldDetail{
					{Name: "LSTATR.Tamper", Raw: fmt.Sprintf("%02X", payload[0]), Value: boolText(payload[0] != 0, core.Tr("防拆报警", "Tamper"), core.Tr("正常", "Normal"))},
					{Name: "LSTATR.Power", Raw: fmt.Sprintf("%02X", payload[1]), Value: boolText(payload[1] != 0, core.Tr("掉电/低压", "Power Failure"), core.Tr("正常", "Normal"))},
				}, fmt.Sprintf("LSTATR tamper=%d power=%d", payload[0], payload[1]), false
			}
		case ReplyISTATR:
			return []core.FieldDetail{{Name: "ISTATR.States", Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf(core.Tr("%s%d 路输入状态", "%s%d input states"), prefix, len(payload))}}, fmt.Sprintf("ISTATR [%s]", core.FormatHexBytes(payload)), false
		case ReplyOSTATR:
			return []core.FieldDetail{{Name: "OSTATR.States", Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf(core.Tr("%s%d 路输出状态", "%s%d output states"), prefix, len(payload))}}, fmt.Sprintf("OSTATR [%s]", core.FormatHexBytes(payload)), false
		case ReplyRSTATR:
			return []core.FieldDetail{{Name: "RSTATR.States", Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf(core.Tr("%s%d 个读卡器状态", "%s%d reader states"), prefix, len(payload))}}, fmt.Sprintf("RSTATR [%s]", core.FormatHexBytes(payload)), false
		case ReplyRAW:
			if len(payload) >= 4 {
				bits := binary.LittleEndian.Uint16(payload[2:4])
				data := payload[4:]
				dataStr := UpperHex(data)
				dataRaw := core.FormatHexBytes(data)
				if redactCard {
					dataStr = RedactHex(data)
					dataRaw = "[REDACTED]"
				}
				return []core.FieldDetail{
					{Name: "RAW.Meta", Raw: core.FormatHexBytes(payload[:4]), Value: fmt.Sprintf(core.Tr("%s读卡器#%d 格式=%d 位数=%d", "%sReader#%d fmt=%d bits=%d"), prefix, payload[0], payload[1], bits)},
					{Name: "RAW.CardData", Raw: dataRaw, Value: dataStr},
				}, fmt.Sprintf(core.Tr("RAW 刷卡 bits=%d data=%s", "RAW card bits=%d data=%s"), bits, dataStr), redactCard && !isEncrypted
			}
		case ReplyFMT:
			return []core.FieldDetail{{Name: "FMT.Data", Raw: RedactHex(payload), Value: core.Tr("格式化卡数据 (libosdp issue #206 仅解析)", "Formatted card data (parse-only per libosdp #206)")}}, "FMT", redactCard && !isEncrypted
		case ReplyKEYPAD:
			if len(payload) >= 2 {
				keys := FormatKeypadBytes(payload[2:])
				return []core.FieldDetail{
					{Name: "KEYPAD.Meta", Raw: core.FormatHexBytes(payload[:2]), Value: fmt.Sprintf(core.Tr("%s读卡器#%d 按键数=%d", "%sReader#%d count=%d"), prefix, payload[0], payload[1])},
					{Name: "KEYPAD.Keys", Raw: core.FormatHexBytes(payload[2:]), Value: keys},
				}, fmt.Sprintf("KEYPAD %q", keys), false
			}
		case ReplyCOM:
			if len(payload) == 5 {
				baud := binary.LittleEndian.Uint32(payload[1:5])
				return []core.FieldDetail{
					{Name: "COM.Params", Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf(core.Tr("%s确认地址=%d 波特率=%d", "%sConfirmed addr=%d baud=%d"), prefix, payload[0], baud)},
				}, fmt.Sprintf("COM addr=%d baud=%d", payload[0], baud), false
			}
		case ReplyCCRYPT:
			if len(payload) == 32 {
				return []core.FieldDetail{
					{Name: "CCRYPT.cUID", Raw: core.FormatHexBytes(payload[0:8]), Value: core.Tr("8字节设备唯一标识 cUID", "8-byte client UID")},
					{Name: "CCRYPT.RND.B", Raw: core.FormatHexBytes(payload[8:16]), Value: core.Tr("PD 8字节随机数 RND.B", "PD 8-byte nonce RND.B")},
					{Name: "CCRYPT.ClientCrypt", Raw: core.FormatHexBytes(payload[16:32]), Value: core.Tr("16字节客户端密文 (RND.A||RND.B)", "16-byte client cryptogram (RND.A||RND.B)")},
				}, core.Tr("CCRYPT 安全信道响应", "CCRYPT SC response"), false
			}
		case ReplyRMAC_I:
			if len(payload) == 16 {
				return []core.FieldDetail{
					{Name: "RMAC_I", Raw: core.FormatHexBytes(payload), Value: core.Tr("16字节初始应答 MAC (SC 已激活)", "16-byte initial reply MAC (SC active)")},
				}, core.Tr("RMAC_I 安全信道已激活", "RMAC_I SC active"), false
			}
		}
	}

	if len(payload) > 0 {
		return []core.FieldDetail{{
			Name:  "OSDP.Payload",
			Raw:   core.FormatHexBytes(payload),
			Value: fmt.Sprintf(core.Tr("%s%d 字节载荷", "%s%d-byte payload"), prefix, len(payload)),
		}}, "", false
	}
	return nil, "", false
}

func boolText(b bool, t, f string) string {
	if b {
		return t
	}
	return f
}
