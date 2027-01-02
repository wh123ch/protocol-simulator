package doip

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// RedactDoIPRawHex redacts UDS SecurityAccess (0x27 / 0x67) seed/key bytes in RawHex logs.
func RedactDoIPRawHex(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	cp := append([]byte(nil), raw...)
	if len(cp) > DoIPHeaderLen+4 && binary.BigEndian.Uint16(cp[2:4]) == PayloadDiagMsg {
		uds := cp[DoIPHeaderLen+4:]
		if len(uds) > 2 && (uds[0] == SIDSecurityAccess || uds[0] == SIDSecurityAccess+UDSPositiveOffset) {
			for i := 2; i < len(uds); i++ {
				uds[i] = 0xAA // masked placeholder
			}
			// Append explicit marker so operators recognize redaction.
			return core.FormatHexBytes(cp) + " [REDACTED]"
		}
	}
	return core.FormatHexBytes(cp)
}

// DescribeDoIPFields decodes any DoIP frame (including short/malformed frames) into
// non-empty field details for FrameLog inspection. Sensitive SecurityAccess seed/key
// bytes are redacted.
func DescribeDoIPFields(raw []byte) []core.FieldDetail {
	if len(raw) == 0 {
		return []core.FieldDetail{{
			Name:  core.Tr("空报文", "Empty Frame"),
			Raw:   "",
			Value: core.Tr("无字节内容", "No bytes"),
		}}
	}
	if len(raw) < DoIPHeaderLen {
		return []core.FieldDetail{{
			Name:  core.Tr("残缺 DoIP 报文头", "Truncated DoIP Header"),
			Raw:   core.FormatHexBytes(raw),
			Value: fmt.Sprintf(core.Tr("仅 %d B（规范要求 8 B）", "Only %d B (requires 8 B)"), len(raw)),
		}}
	}

	ver := raw[0]
	inv := raw[1]
	ptype := binary.BigEndian.Uint16(raw[2:4])
	plen := binary.BigEndian.Uint32(raw[4:8])
	invOK := inv == ^ver
	verNote := fmt.Sprintf("0x%02X", ver)
	switch ver {
	case ProtoVer2010:
		verNote = "ISO 13400-2:2010"
	case ProtoVer2012:
		verNote = "ISO 13400-2:2012"
	case ProtoVer2019:
		verNote = "ISO 13400-2:2019 (TLS)"
	case ProtoVer2019Amd1:
		verNote = "ISO 13400-2:2019 Amd1"
	case ProtoVerDefault:
		verNote = core.Tr("默认发现版本 (0xFF)", "Default discovery (0xFF)")
	}
	invVal := core.Tr("校验通过", "Valid")
	if !invOK {
		invVal = core.Tr("取反校验失败", "Inverse check FAILED")
	}

	fields := []core.FieldDetail{
		{Name: core.Tr("协议版本 (protoVer)", "Protocol Version"), Raw: fmt.Sprintf("%02X", ver), Value: verNote},
		{Name: core.Tr("版本取反 (invVer)", "Inverse Version"), Raw: fmt.Sprintf("%02X", inv), Value: invVal},
		{Name: core.Tr("载荷类型 (payloadType)", "Payload Type"), Raw: core.FormatHexBytes(raw[2:4]), Value: fmt.Sprintf("0x%04X %s", ptype, PayloadTypeName(ptype))},
		{Name: core.Tr("载荷长度 (payloadLen)", "Payload Length"), Raw: core.FormatHexBytes(raw[4:8]), Value: fmt.Sprintf("%d B", plen)},
	}

	payload := raw[DoIPHeaderLen:]
	if len(payload) == 0 {
		if plen > 0 {
			fields = append(fields, core.FieldDetail{
				Name:  core.Tr("载荷", "Payload"),
				Raw:   "",
				Value: fmt.Sprintf(core.Tr("截断（期望 %d B）", "Truncated (expected %d B)"), plen),
			})
		}
		return fields
	}

	switch ptype {
	case PayloadGenericNACK:
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("通用 NACK 码", "Generic NACK Code"),
			Raw:   fmt.Sprintf("%02X", payload[0]),
			Value: fmt.Sprintf("0x%02X %s", payload[0], HeaderNACKDesc(payload[0])),
		})

	case PayloadVehicleIDReqEID:
		fields = append(fields, core.FieldDetail{
			Name:  "EID",
			Raw:   core.FormatHexBytes(payload),
			Value: core.FormatHexBytes(payload),
		})

	case PayloadVehicleIDReqVIN:
		fields = append(fields, core.FieldDetail{
			Name:  "VIN",
			Raw:   core.FormatHexBytes(payload),
			Value: strings.TrimSpace(string(payload)),
		})

	case PayloadVehicleAnnounceRes:
		if len(payload) >= 17 {
			fields = append(fields, core.FieldDetail{
				Name:  "VIN",
				Raw:   core.FormatHexBytes(payload[0:17]),
				Value: strings.TrimSpace(string(payload[0:17])),
			})
		}
		if len(payload) >= 19 {
			la := binary.BigEndian.Uint16(payload[17:19])
			fields = append(fields, core.FieldDetail{
				Name:  core.Tr("逻辑地址 (LA)", "Logical Address"),
				Raw:   core.FormatHexBytes(payload[17:19]),
				Value: fmt.Sprintf("0x%04X", la),
			})
		}
		if len(payload) >= 25 {
			fields = append(fields, core.FieldDetail{Name: "EID", Raw: core.FormatHexBytes(payload[19:25]), Value: core.FormatHexBytes(payload[19:25])})
		}
		if len(payload) >= 31 {
			fields = append(fields, core.FieldDetail{Name: "GID", Raw: core.FormatHexBytes(payload[25:31]), Value: core.FormatHexBytes(payload[25:31])})
		}
		if len(payload) >= 32 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("进一步动作 (FurtherAction)", "Further Action"), Raw: fmt.Sprintf("%02X", payload[31]), Value: fmt.Sprintf("0x%02X", payload[31])})
		}
		if len(payload) >= 33 {
			syncDesc := core.Tr("已同步", "Synchronized")
			if payload[32] == 0x10 {
				syncDesc = core.Tr("未同步", "Not synchronized")
			}
			fields = append(fields, core.FieldDetail{Name: core.Tr("同步状态 (SyncStatus)", "Sync Status"), Raw: fmt.Sprintf("%02X", payload[32]), Value: fmt.Sprintf("0x%02X %s", payload[32], syncDesc)})
		}

	case PayloadRoutingActReq:
		if len(payload) >= 2 {
			sa := binary.BigEndian.Uint16(payload[0:2])
			fields = append(fields, core.FieldDetail{Name: core.Tr("源地址 (SA)", "Source Address"), Raw: core.FormatHexBytes(payload[0:2]), Value: fmt.Sprintf("0x%04X", sa)})
		}
		if len(payload) >= 3 {
			at := payload[2]
			atDesc := core.Tr("保留", "Reserved")
			switch at {
			case RoutingActDefault:
				atDesc = core.Tr("默认 (Default)", "Default")
			case RoutingActWWHOBD:
				atDesc = "WWH-OBD"
			case RoutingActCentral:
				atDesc = core.Tr("中央安全", "Central security")
			}
			fields = append(fields, core.FieldDetail{Name: core.Tr("激活类型", "Activation Type"), Raw: fmt.Sprintf("%02X", at), Value: fmt.Sprintf("0x%02X %s", at, atDesc)})
		}
		if len(payload) >= 7 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("ISO 保留", "ISO Reserved"), Raw: core.FormatHexBytes(payload[3:7]), Value: core.FormatHexBytes(payload[3:7])})
		}

	case PayloadRoutingActRes:
		if len(payload) >= 2 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("测试仪地址 (TesterSA)", "Tester Logical Addr"), Raw: core.FormatHexBytes(payload[0:2]), Value: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(payload[0:2]))})
		}
		if len(payload) >= 4 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("实体地址 (EntityLA)", "Entity Logical Addr"), Raw: core.FormatHexBytes(payload[2:4]), Value: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(payload[2:4]))})
		}
		if len(payload) >= 5 {
			rc := payload[4]
			fields = append(fields, core.FieldDetail{Name: core.Tr("激活应答码", "Response Code"), Raw: fmt.Sprintf("%02X", rc), Value: fmt.Sprintf("0x%02X %s", rc, RoutingResDesc(rc))})
		}

	case PayloadAliveCheckRes:
		if len(payload) >= 2 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("源地址 (SA)", "Source Address"), Raw: core.FormatHexBytes(payload[0:2]), Value: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(payload[0:2]))})
		}

	case PayloadEntityStatusRes:
		if len(payload) >= 1 {
			nt := core.Tr("DoIP 网关", "DoIP gateway")
			if payload[0] == 0x01 {
				nt = core.Tr("DoIP 节点", "DoIP node")
			}
			fields = append(fields, core.FieldDetail{Name: core.Tr("节点类型 (NT)", "Node Type"), Raw: fmt.Sprintf("%02X", payload[0]), Value: nt})
		}
		if len(payload) >= 3 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("最大并发套接字 (MCTS)", "Max Sockets (MCTS)"), Raw: fmt.Sprintf("%02X", payload[1]), Value: fmt.Sprintf("%d", payload[1])})
			fields = append(fields, core.FieldDetail{Name: core.Tr("当前打开套接字 (NCTS)", "Current Sockets (NCTS)"), Raw: fmt.Sprintf("%02X", payload[2]), Value: fmt.Sprintf("%d", payload[2])})
		}
		if len(payload) >= 7 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("最大数据长度 (MDS)", "Max Data Size (MDS)"), Raw: core.FormatHexBytes(payload[3:7]), Value: fmt.Sprintf("%d B", binary.BigEndian.Uint32(payload[3:7]))})
		}

	case PayloadPowerModeRes:
		pm := payload[0]
		desc := core.Tr("未就绪", "Not ready")
		switch pm {
		case 0x01:
			desc = core.Tr("就绪 (Ready)", "Ready")
		case 0x02:
			desc = core.Tr("不支持", "Not supported")
		}
		fields = append(fields, core.FieldDetail{Name: core.Tr("诊断电源模式", "Diagnostic Power Mode"), Raw: fmt.Sprintf("%02X", pm), Value: fmt.Sprintf("0x%02X %s", pm, desc)})

	case PayloadDiagMsg:
		if len(payload) >= 2 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("源地址 (SA)", "Source Address"), Raw: core.FormatHexBytes(payload[0:2]), Value: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(payload[0:2]))})
		}
		if len(payload) >= 4 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("目标地址 (TA)", "Target Address"), Raw: core.FormatHexBytes(payload[2:4]), Value: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(payload[2:4]))})
		}
		if len(payload) > 4 {
			fields = append(fields, DescribeUDSFields(payload[4:])...)
		}

	case PayloadDiagMsgPosACK, PayloadDiagMsgNegACK:
		if len(payload) >= 2 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("源地址 (SA)", "Source Address"), Raw: core.FormatHexBytes(payload[0:2]), Value: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(payload[0:2]))})
		}
		if len(payload) >= 4 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("目标地址 (TA)", "Target Address"), Raw: core.FormatHexBytes(payload[2:4]), Value: fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(payload[2:4]))})
		}
		if len(payload) >= 5 {
			c := payload[4]
			if ptype == PayloadDiagMsgPosACK {
				fields = append(fields, core.FieldDetail{Name: core.Tr("ACK 码", "ACK Code"), Raw: fmt.Sprintf("%02X", c), Value: core.Tr("0x00 确认接收", "0x00 ACK")})
			} else {
				fields = append(fields, core.FieldDetail{Name: core.Tr("NACK 码", "NACK Code"), Raw: fmt.Sprintf("%02X", c), Value: fmt.Sprintf("0x%02X %s", c, DiagNACKDesc(c))})
			}
		}
		if len(payload) > 5 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("原诊断数据片段", "Previous Diag Msg"), Raw: core.FormatHexBytes(payload[5:]), Value: fmt.Sprintf("%d B", len(payload)-5)})
		}

	default:
		fields = append(fields, core.FieldDetail{Name: core.Tr("载荷数据", "Payload Data"), Raw: core.FormatHexBytes(payload), Value: fmt.Sprintf("%d B", len(payload))})
	}
	return fields
}

// DescribeUDSFields decodes a UDS PDU into detailed fields with SecurityAccess redaction.
func DescribeUDSFields(uds []byte) []core.FieldDetail {
	if len(uds) == 0 {
		return []core.FieldDetail{{Name: "UDS", Raw: "", Value: core.Tr("空 UDS 数据", "Empty UDS data")}}
	}
	sid := uds[0]
	fields := []core.FieldDetail{{
		Name:  core.Tr("UDS 服务 (SID)", "UDS Service (SID)"),
		Raw:   fmt.Sprintf("%02X", sid),
		Value: fmt.Sprintf("0x%02X %s", sid, UDSSIDName(sid)),
	}}
	if sid == SIDNegResponse {
		if len(uds) >= 2 {
			fields = append(fields, core.FieldDetail{
				Name:  core.Tr("被拒 SID", "Rejected SID"),
				Raw:   fmt.Sprintf("%02X", uds[1]),
				Value: fmt.Sprintf("0x%02X %s", uds[1], UDSSIDName(uds[1])),
			})
		}
		if len(uds) >= 3 {
			fields = append(fields, core.FieldDetail{
				Name:  core.Tr("否定响应码 (NRC)", "NRC"),
				Raw:   fmt.Sprintf("%02X", uds[2]),
				Value: fmt.Sprintf("0x%02X %s", uds[2], UDSNRCDesc(uds[2])),
			})
		}
		return fields
	}

	isPos := (sid & UDSPositiveOffset) != 0
	base := sid & 0xBF
	rest := uds[1:]
	if len(rest) == 0 {
		return fields
	}

	switch base {
	case SIDSessionControl:
		sf := rest[0] & UDSSubFuncMask
		suppress := (rest[0] & UDSSuppressPosRspMask) != 0
		val := SessionName(sf)
		if !isPos && suppress {
			val += core.Tr(" [抑制肯定响应]", " [suppressPosRsp]")
		}
		fields = append(fields, core.FieldDetail{Name: core.Tr("会话子功能", "Session SubFunc"), Raw: fmt.Sprintf("%02X", rest[0]), Value: val})
		if isPos && len(rest) >= 5 {
			p2 := binary.BigEndian.Uint16(rest[1:3])
			p2s := uint32(binary.BigEndian.Uint16(rest[3:5])) * 10
			fields = append(fields, core.FieldDetail{Name: "P2 / P2*", Raw: core.FormatHexBytes(rest[1:5]), Value: fmt.Sprintf("P2=%dms, P2*=%dms", p2, p2s)})
		}

	case SIDECUReset:
		sf := rest[0] & UDSSubFuncMask
		name := fmt.Sprintf("0x%02X", sf)
		switch sf {
		case ResetHard:
			name = "HardReset (0x01)"
		case ResetKeyOffOn:
			name = "KeyOffOnReset (0x02)"
		case ResetSoft:
			name = "SoftReset (0x03)"
		}
		if !isPos && (rest[0]&UDSSuppressPosRspMask) != 0 {
			name += core.Tr(" [抑制肯定响应]", " [suppressPosRsp]")
		}
		fields = append(fields, core.FieldDetail{Name: core.Tr("复位类型", "Reset Type"), Raw: fmt.Sprintf("%02X", rest[0]), Value: name})

	case SIDClearDTC:
		if !isPos && len(rest) >= 3 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("DTC 组 (GroupOfDTC)", "Group of DTC"), Raw: core.FormatHexBytes(rest[:3]), Value: "0x" + FormatDTC3(rest[:3])})
		}

	case SIDReadDTC:
		sf := rest[0]
		fields = append(fields, core.FieldDetail{Name: core.Tr("DTC 子功能", "DTC SubFunc"), Raw: fmt.Sprintf("%02X", sf), Value: fmt.Sprintf("0x%02X", sf)})
		if !isPos {
			if (sf == DTCSubCountByMask || sf == DTCSubListByMask) && len(rest) >= 2 {
				fields = append(fields, core.FieldDetail{Name: core.Tr("状态掩码", "Status Mask"), Raw: fmt.Sprintf("%02X", rest[1]), Value: fmt.Sprintf("0x%02X", rest[1])})
			} else if sf == DTCSubSnapshotByDTC && len(rest) >= 5 {
				fields = append(fields, core.FieldDetail{Name: "DTC / RecNo", Raw: core.FormatHexBytes(rest[1:5]), Value: fmt.Sprintf("%s #%d", FormatDTC3(rest[1:4]), rest[4])})
			}
		} else {
			if sf == DTCSubCountByMask && len(rest) >= 5 {
				cnt := binary.BigEndian.Uint16(rest[3:5])
				fields = append(fields, core.FieldDetail{Name: core.Tr("DTC 数量", "DTC Count"), Raw: core.FormatHexBytes(rest[3:5]), Value: fmt.Sprintf("%d (mask=0x%02X fmt=0x%02X)", cnt, rest[1], rest[2])})
			} else if (sf == DTCSubListByMask || sf == DTCSubSupportedDTC) && len(rest) >= 2 {
				n := (len(rest) - 2) / 4
				fields = append(fields, core.FieldDetail{Name: core.Tr("DTC 列表", "DTC List"), Raw: core.FormatHexBytes(rest[1:]), Value: fmt.Sprintf(core.Tr("可用掩码=0x%02X, 共 %d 条", "availMask=0x%02X, %d DTC(s)"), rest[1], n)})
			} else if len(rest) > 1 {
				fields = append(fields, core.FieldDetail{Name: core.Tr("快照数据", "Snapshot Data"), Raw: core.FormatHexBytes(rest[1:]), Value: fmt.Sprintf("%d B", len(rest)-1)})
			}
		}

	case SIDReadDID, SIDWriteDID:
		if len(rest) >= 2 {
			did := binary.BigEndian.Uint16(rest[0:2])
			fields = append(fields, core.FieldDetail{Name: "DID", Raw: core.FormatHexBytes(rest[0:2]), Value: fmt.Sprintf("0x%04X", did)})
			if len(rest) > 2 {
				fields = append(fields, core.FieldDetail{Name: core.Tr("数据记录", "Data Record"), Raw: core.FormatHexBytes(rest[2:]), Value: formatASCIIOrHex(rest[2:])})
			}
		}

	case SIDSecurityAccess:
		sf := rest[0]
		kind := core.Tr("请求种子 (RequestSeed)", "RequestSeed")
		if sf%2 == 0 {
			kind = core.Tr("发送密钥 (SendKey)", "SendKey")
		}
		fields = append(fields, core.FieldDetail{Name: core.Tr("安全子功能", "Security SubFunc"), Raw: fmt.Sprintf("%02X", sf), Value: fmt.Sprintf("0x%02X %s", sf, kind)})
		if len(rest) > 1 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("种子/密钥", "Seed / Key"), Raw: "***", Value: fmt.Sprintf(core.Tr("已脱敏 (%d B)", "REDACTED (%d B)"), len(rest)-1)})
		}

	case SIDRoutineControl:
		if len(rest) >= 3 {
			sf := rest[0]
			rid := binary.BigEndian.Uint16(rest[1:3])
			sfName := map[uint8]string{1: "startRoutine", 2: "stopRoutine", 3: "requestRoutineResults"}[sf]
			if sfName == "" {
				sfName = fmt.Sprintf("0x%02X", sf)
			}
			fields = append(fields, core.FieldDetail{Name: core.Tr("例程控制/RID", "Routine Control / RID"), Raw: core.FormatHexBytes(rest[:3]), Value: fmt.Sprintf("%s RID=0x%04X", sfName, rid)})
			if len(rest) > 3 {
				fields = append(fields, core.FieldDetail{Name: core.Tr("例程记录", "Routine Record"), Raw: core.FormatHexBytes(rest[3:]), Value: formatASCIIOrHex(rest[3:])})
			}
		}

	case SIDRequestDownload:
		if !isPos && len(rest) >= 2 {
			addrLen := int(rest[1] & 0x0F)
			sizeLen := int((rest[1] >> 4) & 0x0F)
			fields = append(fields, core.FieldDetail{Name: core.Tr("格式/长度标识", "Format / LenID"), Raw: core.FormatHexBytes(rest[:2]), Value: fmt.Sprintf("fmt=0x%02X addrLen=%d sizeLen=%d", rest[0], addrLen, sizeLen)})
			if len(rest) >= 2+addrLen+sizeLen {
				fields = append(fields, core.FieldDetail{Name: core.Tr("内存地址/大小", "MemAddr / MemSize"), Raw: core.FormatHexBytes(rest[2 : 2+addrLen+sizeLen]), Value: fmt.Sprintf("addr=0x%s size=0x%s", strings.ReplaceAll(core.FormatHexBytes(rest[2:2+addrLen]), " ", ""), strings.ReplaceAll(core.FormatHexBytes(rest[2+addrLen:2+addrLen+sizeLen]), " ", ""))})
			}
		} else if isPos && len(rest) >= 2 {
			n := int((rest[0] >> 4) & 0x0F)
			if len(rest) >= 1+n {
				var mbl uint64
				for _, b := range rest[1 : 1+n] {
					mbl = (mbl << 8) | uint64(b)
				}
				fields = append(fields, core.FieldDetail{Name: core.Tr("最大块长度", "Max Block Length"), Raw: core.FormatHexBytes(rest[:1+n]), Value: fmt.Sprintf("%d B", mbl)})
			}
		}

	case SIDTransferData:
		fields = append(fields, core.FieldDetail{Name: core.Tr("块序号 (BSC)", "Block Seq Counter"), Raw: fmt.Sprintf("%02X", rest[0]), Value: fmt.Sprintf("%d", rest[0])})
		if len(rest) > 1 {
			fields = append(fields, core.FieldDetail{Name: core.Tr("传输数据", "Transfer Data"), Raw: core.FormatHexBytes(rest[1:]), Value: fmt.Sprintf("%d B", len(rest)-1)})
		}

	case SIDTransferExit:
		fields = append(fields, core.FieldDetail{Name: core.Tr("退出参数", "Exit Parameter"), Raw: core.FormatHexBytes(rest), Value: fmt.Sprintf("%d B", len(rest))})

	case SIDTesterPresent:
		val := core.Tr("在线维持 (0x00)", "TesterPresent (0x00)")
		if !isPos && (rest[0]&UDSSuppressPosRspMask) != 0 {
			val += core.Tr(" [抑制肯定响应]", " [suppressPosRsp]")
		}
		fields = append(fields, core.FieldDetail{Name: core.Tr("子功能", "SubFunc"), Raw: fmt.Sprintf("%02X", rest[0]), Value: val})

	case SIDControlDTC:
		sf := rest[0] & UDSSubFuncMask
		mode := map[uint8]string{1: "ON (0x01)", 2: "OFF (0x02)"}[sf]
		if mode == "" {
			mode = fmt.Sprintf("0x%02X", sf)
		}
		if !isPos && (rest[0]&UDSSuppressPosRspMask) != 0 {
			mode += core.Tr(" [抑制肯定响应]", " [suppressPosRsp]")
		}
		fields = append(fields, core.FieldDetail{Name: core.Tr("DTC 设置控制", "DTC Setting"), Raw: fmt.Sprintf("%02X", rest[0]), Value: mode})

	default:
		fields = append(fields, core.FieldDetail{Name: core.Tr("UDS 载荷", "UDS Payload"), Raw: core.FormatHexBytes(rest), Value: fmt.Sprintf("%d B", len(rest))})
	}
	return fields
}
