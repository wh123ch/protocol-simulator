package goose

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

// DescribeGOOSEFrameFields decodes an Ethernet II (+ optional 802.1Q VLAN) GOOSE frame
// into bilingual field-by-field details for ProtoSim's FrameLog inspector.
// It always returns at least one FieldDetail even for truncated or malformed frames.
func DescribeGOOSEFrameFields(raw []byte) []core.FieldDetail {
	if len(raw) < 14 {
		return []core.FieldDetail{
			{
				Name:  core.Tr("以太网帧 (异常)", "Ethernet Frame (Malformed)"),
				Raw:   formatLogHex(raw),
				Value: fmt.Sprintf(core.Tr("长度不足 14 字节 (实际 %d B)", "Shorter than 14 bytes (got %d B)"), len(raw)),
			},
		}
	}

	eth, err := core.DecodeEthFrame(raw)
	if err != nil {
		return []core.FieldDetail{
			{
				Name:  core.Tr("以太网帧 (解析失败)", "Ethernet Frame (Decode Error)"),
				Raw:   formatLogHex(raw),
				Value: err.Error(),
			},
		}
	}

	dstInfo := core.FormatMAC(eth.Dst)
	if IsValidGOOSEMulticastMAC(eth.Dst) {
		dstInfo += core.Tr(" (IEC 61850 组播)", " (IEC 61850 Multicast)")
	}
	fields := []core.FieldDetail{
		{
			Name:  core.Tr("目标 MAC", "Dst MAC"),
			Raw:   core.FormatHexBytes(eth.Dst[:]),
			Value: dstInfo,
		},
		{
			Name:  core.Tr("源 MAC", "Src MAC"),
			Raw:   core.FormatHexBytes(eth.Src[:]),
			Value: core.FormatMAC(eth.Src),
		},
	}

	if eth.HasVLAN {
		tci := (uint16(eth.VLANPrio&0x07) << 13) | (eth.VLANID & 0x0FFF)
		fields = append(fields, core.FieldDetail{
			Name:  "802.1Q VLAN",
			Raw:   fmt.Sprintf("81 00 %02X %02X", tci>>8, tci&0xFF),
			Value: fmt.Sprintf(core.Tr("优先级 PCP=%d, VID=%d", "Priority PCP=%d, VID=%d"), eth.VLANPrio, eth.VLANID),
		})
	}

	etDesc := fmt.Sprintf("0x%04X", eth.EtherType)
	if eth.EtherType == EtherTypeGOOSE {
		etDesc += " (IEC 61850 GOOSE)"
	} else {
		etDesc += core.Tr(" (非 GOOSE)", " (Not GOOSE)")
	}
	fields = append(fields, core.FieldDetail{
		Name:  "EtherType",
		Raw:   fmt.Sprintf("%02X %02X", eth.EtherType>>8, eth.EtherType&0xFF),
		Value: etDesc,
	})

	if eth.EtherType != EtherTypeGOOSE {
		return fields
	}
	if len(eth.Payload) < GOOSEHeaderLen {
		fields = append(fields, core.FieldDetail{
			Name:  core.Tr("GOOSE 帧头 (异常)", "GOOSE Header (Truncated)"),
			Raw:   core.FormatHexBytes(eth.Payload),
			Value: fmt.Sprintf(core.Tr("不足 8 字节 (实际 %d B)", "Shorter than 8 bytes (got %d B)"), len(eth.Payload)),
		})
		return fields
	}

	appID := binary.BigEndian.Uint16(eth.Payload[0:2])
	length := binary.BigEndian.Uint16(eth.Payload[2:4])
	res1 := binary.BigEndian.Uint16(eth.Payload[4:6])
	res2 := binary.BigEndian.Uint16(eth.Payload[6:8])

	lenDesc := fmt.Sprintf(core.Tr("%d B (含 8B 帧头)", "%d B (incl. 8B header)"), length)
	if int(length) >= GOOSEHeaderLen && int(length) < len(eth.Payload) {
		pad := len(eth.Payload) - int(length)
		lenDesc += fmt.Sprintf(core.Tr("，剥离补零 %d B", ", stripped %d B pad"), pad)
	} else if int(length) < GOOSEHeaderLen || int(length) > len(eth.Payload) {
		lenDesc += fmt.Sprintf(core.Tr(" [非法! 可用载荷 %d B]", " [Invalid! payload %d B]"), len(eth.Payload))
	}

	fields = append(fields,
		core.FieldDetail{Name: "APPID", Raw: core.FormatHexBytes(eth.Payload[0:2]), Value: fmt.Sprintf("0x%04X (%d)", appID, appID)},
		core.FieldDetail{Name: "Length", Raw: core.FormatHexBytes(eth.Payload[2:4]), Value: lenDesc},
		core.FieldDetail{Name: "Reserved1", Raw: core.FormatHexBytes(eth.Payload[4:6]), Value: fmt.Sprintf("0x%04X", res1)},
		core.FieldDetail{Name: "Reserved2", Raw: core.FormatHexBytes(eth.Payload[6:8]), Value: fmt.Sprintf("0x%04X", res2)},
	)

	if int(length) < GOOSEHeaderLen || int(length) > len(eth.Payload) {
		return fields
	}

	apdu := eth.Payload[GOOSEHeaderLen:int(length)]
	fields = append(fields, describeGOOSEPDUFields(apdu)...)
	return fields
}

func describeGOOSEPDUFields(apdu []byte) []core.FieldDetail {
	if len(apdu) == 0 {
		return []core.FieldDetail{{Name: "APDU", Raw: "", Value: core.Tr("空 APDU", "Empty APDU")}}
	}
	if apdu[0] == TagGSEMngtPDU {
		return []core.FieldDetail{{Name: "gseMngtPdu", Raw: "0x60", Value: core.Tr("GOOSE 管理报文 (未实现)", "GOOSE Management PDU (not implemented)")}}
	}
	if apdu[0] != TagGOOSEPDU {
		return []core.FieldDetail{{Name: "APDU", Raw: fmt.Sprintf("0x%02X", apdu[0]), Value: core.Tr("非 goosePdu 标签 (期望 0x61)", "Unexpected PDU tag (expected 0x61)")}}
	}
	pduLen, off, err := decodeBERLength(apdu, 1)
	if err != nil {
		return []core.FieldDetail{{Name: "goosePdu (0x61)", Raw: formatLogHex(apdu), Value: err.Error()}}
	}
	out := []core.FieldDetail{
		{Name: "goosePdu", Raw: "0x61", Value: fmt.Sprintf(core.Tr("APDU 载荷 %d B", "APDU body %d B"), pduLen)},
	}
	end := off + pduLen
	for off < end {
		tag := apdu[off]
		tagOff := off
		off++
		elen, next, lerr := decodeBERLength(apdu, off)
		if lerr != nil || next+elen > end {
			msg := core.Tr("BER 长度越界", "BER length out of bounds")
			if lerr != nil {
				msg = lerr.Error()
			}
			out = append(out, core.FieldDetail{Name: fmt.Sprintf(core.Tr("标签 0x%02X (异常)", "Tag 0x%02X (Error)"), tag), Raw: formatLogHex(apdu[tagOff:end]), Value: msg})
			break
		}
		val := apdu[next : next+elen]
		off = next + elen
		rawStr := formatLogHex(val)
		if len(rawStr) > 48 {
			rawStr = rawStr[:45] + "..."
		}

		switch tag {
		case TagGocbRef:
			out = append(out, core.FieldDetail{Name: "gocbRef [0x80]", Raw: rawStr, Value: string(val)})
		case TagTimeAllowedLive:
			u, uerr := decodeBERUint(val)
			v := fmt.Sprintf("%d ms", u)
			if uerr != nil {
				v = uerr.Error()
			}
			out = append(out, core.FieldDetail{Name: "timeAllowedToLive [0x81]", Raw: rawStr, Value: v})
		case TagDatSet:
			out = append(out, core.FieldDetail{Name: "datSet [0x82]", Raw: rawStr, Value: string(val)})
		case TagGoID:
			out = append(out, core.FieldDetail{Name: "goID [0x83]", Raw: rawStr, Value: string(val)})
		case TagTimestamp:
			ms, q, terr := decodeUTCTime8(val)
			v := fmt.Sprintf("%s (q=0x%02X)", formatUTCTimeISO(ms), q)
			if terr != nil {
				v = terr.Error()
			}
			out = append(out, core.FieldDetail{Name: "t [0x84]", Raw: rawStr, Value: v})
		case TagStNum:
			u, uerr := decodeBERUint(val)
			v := fmt.Sprintf("%d", u)
			if uerr != nil {
				v = uerr.Error()
			}
			out = append(out, core.FieldDetail{Name: "stNum [0x85]", Raw: rawStr, Value: v})
		case TagSqNum:
			u, uerr := decodeBERUint(val)
			v := fmt.Sprintf("%d", u)
			if uerr != nil {
				v = uerr.Error()
			}
			out = append(out, core.FieldDetail{Name: "sqNum [0x86]", Raw: rawStr, Value: v})
		case TagSimulation:
			b := decodeBERBool(val)
			out = append(out, core.FieldDetail{Name: "simulation [0x87]", Raw: rawStr, Value: fmt.Sprintf("%v", b)})
		case TagConfRev:
			u, uerr := decodeBERUint(val)
			v := fmt.Sprintf("%d", u)
			if uerr != nil {
				v = uerr.Error()
			}
			out = append(out, core.FieldDetail{Name: "confRev [0x88]", Raw: rawStr, Value: v})
		case TagNdsCom:
			b := decodeBERBool(val)
			out = append(out, core.FieldDetail{Name: "ndsCom [0x89]", Raw: rawStr, Value: fmt.Sprintf("%v", b)})
		case TagNumDatSetEntries:
			u, uerr := decodeBERUint(val)
			v := fmt.Sprintf("%d", u)
			if uerr != nil {
				v = uerr.Error()
			}
			out = append(out, core.FieldDetail{Name: "numDatSetEntries [0x8A]", Raw: rawStr, Value: v})
		case TagAllData:
			list, derr := decodeDataList(val)
			if derr != nil {
				out = append(out, core.FieldDetail{Name: "allData [0xAB]", Raw: rawStr, Value: derr.Error()})
				continue
			}
			out = append(out, core.FieldDetail{
				Name:  "allData [0xAB]",
				Raw:   fmt.Sprintf("%d B", len(val)),
				Value: fmt.Sprintf(core.Tr("%d 个数据集条目", "%d dataset entries"), len(list)),
			})
			for i, dv := range list {
				out = append(out, core.FieldDetail{
					Name:  fmt.Sprintf("  Data[%d] (%s)", i, dv.Type),
					Raw:   dv.Type,
					Value: dv.Display(),
				})
			}
		case TagSecurityPrim, TagSecurityCons:
			out = append(out, core.FieldDetail{Name: fmt.Sprintf("security [0x%02X]", tag), Raw: fmt.Sprintf("%d B", len(val)), Value: core.Tr("可选安全扩展 (未验签)", "Optional security extension (not verified)")})
		default:
			out = append(out, core.FieldDetail{Name: fmt.Sprintf(core.Tr("未知标签 [0x%02X]", "Unknown Tag [0x%02X]"), tag), Raw: rawStr, Value: fmt.Sprintf("%d B", len(val))})
		}
	}
	return out
}

func formatLogHex(b []byte) string {
	if len(b) > 512 {
		return core.FormatHexBytes(b[:512]) + " ..."
	}
	return core.FormatHexBytes(b)
}
