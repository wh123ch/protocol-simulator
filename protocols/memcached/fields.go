package memcached

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

// prependUDPFields prepends the 8-byte UDP header FieldDetails when hdr != nil.
func prependUDPFields(hdr *UDPHeader, fields []core.FieldDetail) []core.FieldDetail {
	if hdr == nil {
		return fields
	}
	udpFields := []core.FieldDetail{
		{Name: "UDP.ReqID", Raw: fmt.Sprintf("0x%04X", hdr.ReqID), Value: fmt.Sprintf(core.Tr("请求 ID (%d)", "Request ID (%d)"), hdr.ReqID)},
		{Name: "UDP.Seq", Raw: strconv.Itoa(int(hdr.Seq)), Value: fmt.Sprintf(core.Tr("分片序号 (%d/%d)", "Sequence (%d/%d)"), hdr.Seq, hdr.Total)},
		{Name: "UDP.Total", Raw: strconv.Itoa(int(hdr.Total)), Value: fmt.Sprintf(core.Tr("总数据报数 (%d)", "Total datagrams (%d)"), hdr.Total)},
		{Name: "UDP.Reserved", Raw: fmt.Sprintf("0x%04X", hdr.Reserved), Value: core.Tr("保留字段（规范要求为 0）", "Reserved (must be 0 per spec)")},
	}
	return append(udpFields, fields...)
}

// DescribeMalformedUDP returns non-empty structured fields for invalid/short UDP datagrams.
func DescribeMalformedUDP(raw []byte, reason string) (summary, fc, rawHex string, fields []core.FieldDetail) {
	summary = fmt.Sprintf(core.Tr("UDP 异常数据报: %s", "Malformed UDP datagram: %s"), reason)
	fc = "UDP_ERR"
	rawHex = FormatRawHex(raw, 256)
	fields = []core.FieldDetail{
		{Name: "UDP.Length", Raw: strconv.Itoa(len(raw)), Value: core.Tr("实际数据报长度（字节）", "Actual datagram length (bytes)")},
		{Name: "UDP.Error", Raw: "MALFORMED", Value: reason},
	}
	return summary, fc, rawHex, fields
}

// DescribeASCIIRequest builds structured Fields for an ASCII client command (with optional payload and UDP header).
func DescribeASCIIRequest(line string, payload []byte, udpHdr *UDPHeader, rawWire []byte) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	rawHex = FormatRawHex(rawWire, 256)
	parts := strings.Fields(line)
	if len(parts) == 0 {
		fields = []core.FieldDetail{
			{Name: "ASCII.Command", Raw: "", Value: core.Tr("空命令行", "Empty command line")},
		}
		return core.Tr("ASCII 空命令行", "ASCII empty command line"), "EMPTY", rawHex, prependUDPFields(udpHdr, fields), true
	}
	cmd := parts[0]
	fc = strings.ToUpper(cmd)
	fields = append(fields, core.FieldDetail{
		Name:  "ASCII.Command",
		Raw:   cmd,
		Value: asciiCmdDesc(cmd),
	})

	switch cmd {
	case "set", "add", "replace", "append", "prepend":
		if len(parts) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Key", Raw: parts[1], Value: core.Tr("键名", "Key")})
		}
		if len(parts) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Flags", Raw: parts[2], Value: core.Tr("客户端标志位", "Client flags")})
		}
		if len(parts) >= 4 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Exptime", Raw: parts[3], Value: core.Tr("过期时间（0=永久，<=30d 相对，>30d Unix）", "Exptime (0=never, <=30d rel, >30d unix)")})
		}
		if len(parts) >= 5 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Bytes", Raw: parts[4], Value: core.Tr("数据块字节长度", "Payload byte length")})
		}
		if len(parts) >= 6 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Option", Raw: parts[5], Value: core.Tr("可选标志（noreply 等）", "Optional flag (e.g. noreply)")})
		}
		if len(payload) > 0 {
			prev, isBin := FormatValuePreview(payload)
			if len(prev) > 80 {
				prev = prev[:80] + "..."
			}
			label := core.Tr("数据块值", "Payload value")
			if isBin {
				label = core.Tr("数据块值 (HEX)", "Payload value (HEX)")
			}
			fields = append(fields, core.FieldDetail{Name: "ASCII.Value", Raw: strconv.Itoa(len(payload)) + "B", Value: fmt.Sprintf("%s: %s", label, prev)})
		}
		if len(parts) < 5 {
			isErr = true
			fields = append(fields, core.FieldDetail{Name: "ASCII.Error", Raw: "SYNTAX", Value: core.Tr("参数数量不足", "Insufficient arguments")})
		}
		summary = fmt.Sprintf("ASCII %s", line)

	case "cas":
		if len(parts) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Key", Raw: parts[1], Value: core.Tr("键名", "Key")})
		}
		if len(parts) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Flags", Raw: parts[2], Value: core.Tr("客户端标志位", "Client flags")})
		}
		if len(parts) >= 4 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Exptime", Raw: parts[3], Value: core.Tr("过期时间", "Expiration time")})
		}
		if len(parts) >= 5 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Bytes", Raw: parts[4], Value: core.Tr("数据块字节长度", "Payload byte length")})
		}
		if len(parts) >= 6 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.CAS", Raw: parts[5], Value: core.Tr("CAS 唯一令牌 (64-bit)", "CAS unique token (64-bit)")})
		}
		if len(parts) >= 7 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Option", Raw: parts[6], Value: core.Tr("可选标志（noreply 等）", "Optional flag (e.g. noreply)")})
		}
		if len(payload) > 0 {
			prev, _ := FormatValuePreview(payload)
			if len(prev) > 80 {
				prev = prev[:80] + "..."
			}
			fields = append(fields, core.FieldDetail{Name: "ASCII.Value", Raw: strconv.Itoa(len(payload)) + "B", Value: prev})
		}
		if len(parts) < 6 {
			isErr = true
			fields = append(fields, core.FieldDetail{Name: "ASCII.Error", Raw: "SYNTAX", Value: core.Tr("cas 参数不足", "Insufficient cas arguments")})
		}
		summary = fmt.Sprintf("ASCII %s", line)

	case "get", "gets":
		keys := parts[1:]
		fields = append(fields, core.FieldDetail{Name: "ASCII.Keys", Raw: strings.Join(keys, " "), Value: fmt.Sprintf(core.Tr("查询 %d 个键", "Query %d key(s)"), len(keys))})
		if len(keys) == 0 {
			isErr = true
		}
		summary = fmt.Sprintf("ASCII %s", line)

	case "gat", "gats":
		if len(parts) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Exptime", Raw: parts[1], Value: core.Tr("新过期时间", "New expiration time")})
		}
		if len(parts) >= 3 {
			keys := parts[2:]
			fields = append(fields, core.FieldDetail{Name: "ASCII.Keys", Raw: strings.Join(keys, " "), Value: fmt.Sprintf(core.Tr("读取并续期 %d 个键", "Get and touch %d key(s)"), len(keys))})
		} else {
			isErr = true
		}
		summary = fmt.Sprintf("ASCII %s", line)

	case "delete":
		if len(parts) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Key", Raw: parts[1], Value: core.Tr("目标键", "Target key")})
		} else {
			isErr = true
		}
		if len(parts) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Option", Raw: parts[2], Value: core.Tr("可选参数", "Optional parameter")})
		}
		summary = fmt.Sprintf("ASCII %s", line)

	case "incr", "decr":
		if len(parts) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Key", Raw: parts[1], Value: core.Tr("目标键", "Target key")})
		}
		if len(parts) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Delta", Raw: parts[2], Value: core.Tr("增减步长 (uint64)", "Delta value (uint64)")})
		} else {
			isErr = true
		}
		if len(parts) >= 4 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Option", Raw: parts[3], Value: core.Tr("可选参数", "Optional parameter")})
		}
		summary = fmt.Sprintf("ASCII %s", line)

	case "touch":
		if len(parts) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Key", Raw: parts[1], Value: core.Tr("目标键", "Target key")})
		}
		if len(parts) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Exptime", Raw: parts[2], Value: core.Tr("新过期时间", "New expiration time")})
		} else {
			isErr = true
		}
		if len(parts) >= 4 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Option", Raw: parts[3], Value: core.Tr("可选参数", "Optional parameter")})
		}
		summary = fmt.Sprintf("ASCII %s", line)

	case "flush_all":
		if len(parts) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Delay", Raw: parts[1], Value: core.Tr("延迟秒数或 noreply", "Delay seconds or noreply")})
		}
		if len(parts) >= 3 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Option", Raw: parts[2], Value: core.Tr("可选参数", "Optional parameter")})
		}
		summary = fmt.Sprintf("ASCII %s", line)

	case "stats":
		if len(parts) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Section", Raw: parts[1], Value: core.Tr("统计子集", "Stats section")})
		} else {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Section", Raw: "general", Value: core.Tr("通用统计信息", "General statistics")})
		}
		summary = fmt.Sprintf("ASCII %s", line)

	case "version", "quit":
		summary = fmt.Sprintf("ASCII %s", line)

	default:
		if len(parts) > 1 {
			fields = append(fields, core.FieldDetail{Name: "ASCII.Args", Raw: strings.Join(parts[1:], " "), Value: core.Tr("命令参数", "Command arguments")})
		}
		isErr = true
		summary = fmt.Sprintf(core.Tr("ASCII 未知/原始命令: %s", "ASCII unknown/raw command: %s"), line)
	}
	return summary, fc, rawHex, prependUDPFields(udpHdr, fields), isErr
}

// DescribeASCIIResponse builds structured Fields for an ASCII response (single or multi-line).
func DescribeASCIIResponse(rawWire []byte, cmdHint string, udpHdr *UDPHeader) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	rawHex = FormatRawHex(rawWire, 256)
	text := strings.TrimRight(string(rawWire), "\r\n")
	lines := strings.Split(text, "\r\n")
	first := ""
	if len(lines) > 0 {
		first = lines[0]
	}
	fc = strings.ToUpper(strings.TrimSpace(cmdHint))
	if fc == "" {
		fc = "ASCII_RES"
	}

	switch {
	case strings.HasPrefix(first, "ERROR"):
		isErr = true
		fc = "ERROR"
		fields = []core.FieldDetail{{Name: "ASCII.Status", Raw: first, Value: core.Tr("不存在的命令 (ERROR)", "Nonexistent command (ERROR)")}}
		summary = "ASCII ERROR"
	case strings.HasPrefix(first, "CLIENT_ERROR"):
		isErr = true
		fc = "CLIENT_ERROR"
		msg := strings.TrimSpace(strings.TrimPrefix(first, "CLIENT_ERROR"))
		fields = []core.FieldDetail{
			{Name: "ASCII.Status", Raw: "CLIENT_ERROR", Value: core.Tr("客户端请求错误", "Client protocol error")},
			{Name: "ASCII.Message", Raw: msg, Value: msg},
		}
		summary = fmt.Sprintf("ASCII CLIENT_ERROR: %s", msg)
	case strings.HasPrefix(first, "SERVER_ERROR"):
		isErr = true
		fc = "SERVER_ERROR"
		msg := strings.TrimSpace(strings.TrimPrefix(first, "SERVER_ERROR"))
		fields = []core.FieldDetail{
			{Name: "ASCII.Status", Raw: "SERVER_ERROR", Value: core.Tr("服务端错误", "Server error")},
			{Name: "ASCII.Message", Raw: msg, Value: msg},
		}
		summary = fmt.Sprintf("ASCII SERVER_ERROR: %s", msg)
	case first == "STORED" || first == "DELETED" || first == "TOUCHED" || first == "OK":
		fields = []core.FieldDetail{{Name: "ASCII.Status", Raw: first, Value: asciiRespDesc(first)}}
		summary = "ASCII " + first
	case first == "NOT_STORED" || first == "EXISTS" || first == "NOT_FOUND":
		if first == "EXISTS" || first == "NOT_FOUND" || first == "NOT_STORED" {
			isErr = false
		}
		fields = []core.FieldDetail{{Name: "ASCII.Status", Raw: first, Value: asciiRespDesc(first)}}
		summary = "ASCII " + first
	case strings.HasPrefix(first, "VERSION "):
		ver := strings.TrimPrefix(first, "VERSION ")
		fields = []core.FieldDetail{
			{Name: "ASCII.Status", Raw: "VERSION", Value: core.Tr("版本应答", "Version response")},
			{Name: "ASCII.Version", Raw: ver, Value: core.Tr("服务端版本", "Server version")},
		}
		summary = "ASCII " + first
	case strings.HasPrefix(first, "VALUE "):
		count := 0
		for i := 0; i < len(lines); i++ {
			l := lines[i]
			if !strings.HasPrefix(l, "VALUE ") {
				continue
			}
			count++
			if count <= 8 {
				parts := strings.Fields(l)
				val := l
				if len(parts) >= 5 {
					val = fmt.Sprintf("key=%s flags=%s bytes=%s cas=%s", parts[1], parts[2], parts[3], parts[4])
				} else if len(parts) >= 4 {
					val = fmt.Sprintf("key=%s flags=%s bytes=%s", parts[1], parts[2], parts[3])
				}
				fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("ASCII.VALUE[%d]", count), Raw: l, Value: val})
			}
		}
		fields = append(fields, core.FieldDetail{Name: "ASCII.End", Raw: "END", Value: fmt.Sprintf(core.Tr("共返回 %d 条记录", "Returned %d item(s)"), count)})
		summary = fmt.Sprintf(core.Tr("ASCII VALUE (%d 条) ... END", "ASCII VALUE (%d item(s)) ... END"), count)
	case strings.HasPrefix(first, "STAT "):
		count := 0
		for _, l := range lines {
			if strings.HasPrefix(l, "STAT ") {
				count++
				if count <= 8 {
					kv := strings.TrimPrefix(l, "STAT ")
					fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("ASCII.STAT[%d]", count), Raw: kv, Value: core.Tr("统计项", "Stat entry")})
				}
			}
		}
		fields = append(fields, core.FieldDetail{Name: "ASCII.End", Raw: "END", Value: fmt.Sprintf(core.Tr("共 %d 项统计", "%d stat entry(ies)"), count)})
		summary = fmt.Sprintf(core.Tr("ASCII STAT (%d 项) ... END", "ASCII STAT (%d item(s)) ... END"), count)
	case first == "END":
		fields = []core.FieldDetail{{Name: "ASCII.End", Raw: "END", Value: core.Tr("结果结束（未命中或空集）", "End of response (miss or empty)")}}
		summary = "ASCII END"
	default:
		if _, err := ParseUint64Strict(strings.TrimSpace(first)); err == nil {
			fields = []core.FieldDetail{
				{Name: "ASCII.NumValue", Raw: strings.TrimSpace(first), Value: core.Tr("增减后的 64 位无符号整数", "Updated 64-bit unsigned integer")},
			}
			summary = fmt.Sprintf("ASCII %s", strings.TrimSpace(first))
		} else {
			fields = []core.FieldDetail{
				{Name: "ASCII.Line", Raw: first, Value: core.Tr("ASCII 应答内容（或异常/截断帧）", "ASCII response line (or fault/truncated frame)")},
			}
			if cmdHint == "FAULT" {
				isErr = true
			}
			summary = fmt.Sprintf("ASCII %s", first)
		}
	}
	return summary, fc, rawHex, prependUDPFields(udpHdr, fields), isErr
}

// DescribeBinPacket builds structured Fields for a Binary request or response packet (including malformed/short packets).
func DescribeBinPacket(pkt *BinPacket, rawWire []byte, udpHdr *UDPHeader, errNote string) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	rawHex = FormatRawHex(rawWire, 256)
	if pkt == nil {
		isErr = true
		fc = "BIN_ERR"
		fields = []core.FieldDetail{
			{Name: "Bin.Length", Raw: strconv.Itoa(len(rawWire)), Value: core.Tr("实际字节数（完整包头需 24B）", "Actual byte count (header requires 24B)")},
		}
		if len(rawWire) >= 1 {
			fields = append(fields, core.FieldDetail{Name: "Bin.Magic", Raw: fmt.Sprintf("0x%02X", rawWire[0]), Value: core.Tr("魔数字节", "Magic byte")})
		}
		if len(rawWire) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "Bin.Opcode", Raw: fmt.Sprintf("0x%02X", rawWire[1]), Value: OpcodeName(rawWire[1])})
		}
		fields = append(fields, core.FieldDetail{Name: "Bin.Error", Raw: "MALFORMED", Value: errNote})
		summary = fmt.Sprintf(core.Tr("Binary 异常帧: %s", "Malformed Binary frame: %s"), errNote)
		return summary, fc, rawHex, prependUDPFields(udpHdr, fields), true
	}

	isRes := pkt.Magic == MagicRes
	magicLabel := core.Tr("请求 (REQ)", "Request (REQ)")
	if isRes {
		magicLabel = core.Tr("应答 (RES)", "Response (RES)")
	}
	opName := OpcodeName(pkt.Opcode)
	fc = fmt.Sprintf("BIN_%s", strings.ToUpper(opName))
	bodyLen := len(pkt.Extras) + len(pkt.Key) + len(pkt.Value)

	fields = []core.FieldDetail{
		{Name: "Bin.Magic", Raw: fmt.Sprintf("0x%02X", pkt.Magic), Value: magicLabel},
		{Name: "Bin.Opcode", Raw: fmt.Sprintf("0x%02X", pkt.Opcode), Value: opName},
		{Name: "Bin.KeyLen", Raw: strconv.Itoa(len(pkt.Key)), Value: core.Tr("键长度（字节）", "Key length (bytes)")},
		{Name: "Bin.ExtLen", Raw: strconv.Itoa(len(pkt.Extras)), Value: core.Tr("Extras 长度（字节）", "Extras length (bytes)")},
		{Name: "Bin.DataType", Raw: fmt.Sprintf("0x%02X", pkt.DataType), Value: core.Tr("数据类型 (0x00=RawBytes)", "Data type (0x00=RawBytes)")},
	}
	if isRes {
		if pkt.Status != StatusSuccess {
			isErr = true
		}
		fields = append(fields, core.FieldDetail{Name: "Bin.Status", Raw: fmt.Sprintf("0x%04X", pkt.Status), Value: StatusName(pkt.Status)})
	} else {
		fields = append(fields, core.FieldDetail{Name: "Bin.Reserved", Raw: fmt.Sprintf("0x%04X", pkt.Status), Value: core.Tr("保留/vBucketID", "Reserved / vBucketID")})
	}
	fields = append(fields,
		core.FieldDetail{Name: "Bin.BodyLen", Raw: strconv.Itoa(bodyLen), Value: core.Tr("包体总长度 (Extras+Key+Value)", "Total body length (Extras+Key+Value)")},
		core.FieldDetail{Name: "Bin.Opaque", Raw: fmt.Sprintf("0x%08X", pkt.Opaque), Value: core.Tr("不透明事务标识", "Opaque correlation token")},
		core.FieldDetail{Name: "Bin.CAS", Raw: strconv.FormatUint(pkt.CAS, 10), Value: core.Tr("64 位 CAS 令牌", "64-bit CAS token")},
	)

	// Decode Extras detail per opcode.
	if len(pkt.Extras) > 0 {
		switch {
		case !isRes && (pkt.Opcode == OpSet || pkt.Opcode == OpSetQ || pkt.Opcode == OpAdd || pkt.Opcode == OpAddQ || pkt.Opcode == OpReplace || pkt.Opcode == OpReplaceQ) && len(pkt.Extras) == 8:
			fl := binary.BigEndian.Uint32(pkt.Extras[0:4])
			exp := binary.BigEndian.Uint32(pkt.Extras[4:8])
			fields = append(fields,
				core.FieldDetail{Name: "Extras.Flags", Raw: fmt.Sprintf("0x%08X", fl), Value: fmt.Sprintf("%d", fl)},
				core.FieldDetail{Name: "Extras.Expiration", Raw: fmt.Sprintf("%d", exp), Value: core.Tr("过期时间", "Expiration time")},
			)
		case !isRes && (pkt.Opcode == OpIncrement || pkt.Opcode == OpIncrementQ || pkt.Opcode == OpDecrement || pkt.Opcode == OpDecrementQ) && len(pkt.Extras) == 20:
			delta := binary.BigEndian.Uint64(pkt.Extras[0:8])
			initial := binary.BigEndian.Uint64(pkt.Extras[8:16])
			exp := binary.BigEndian.Uint32(pkt.Extras[16:20])
			fields = append(fields,
				core.FieldDetail{Name: "Extras.Delta", Raw: strconv.FormatUint(delta, 10), Value: core.Tr("增减量", "Delta")},
				core.FieldDetail{Name: "Extras.Initial", Raw: strconv.FormatUint(initial, 10), Value: core.Tr("不存在时的初始值", "Initial value if missing")},
				core.FieldDetail{Name: "Extras.Expiration", Raw: fmt.Sprintf("0x%08X", exp), Value: core.Tr("过期时间 (0xFFFFFFFF=不新建)", "Expiration (0xFFFFFFFF=no create)")},
			)
		case !isRes && (pkt.Opcode == OpTouch || pkt.Opcode == OpFlush || pkt.Opcode == OpFlushQ || pkt.Opcode == OpGAT || pkt.Opcode == OpGATQ || pkt.Opcode == OpGATK || pkt.Opcode == OpGATKQ) && len(pkt.Extras) == 4:
			exp := binary.BigEndian.Uint32(pkt.Extras[0:4])
			fields = append(fields, core.FieldDetail{Name: "Extras.Expiration", Raw: fmt.Sprintf("%d", exp), Value: core.Tr("过期时间/延迟秒", "Expiration / delay seconds")})
		case isRes && len(pkt.Extras) == 4:
			fl := binary.BigEndian.Uint32(pkt.Extras[0:4])
			fields = append(fields, core.FieldDetail{Name: "Extras.Flags", Raw: fmt.Sprintf("0x%08X", fl), Value: fmt.Sprintf("%d", fl)})
		default:
			fields = append(fields, core.FieldDetail{Name: "Bin.Extras", Raw: FormatRawHex(pkt.Extras, 32), Value: core.Tr("扩展字段", "Extras bytes")})
		}
	}
	if len(pkt.Key) > 0 {
		fields = append(fields, core.FieldDetail{Name: "Bin.Key", Raw: string(pkt.Key), Value: core.Tr("键名", "Key")})
	}
	if len(pkt.Value) > 0 {
		if isRes && (pkt.Opcode == OpIncrement || pkt.Opcode == OpDecrement) && pkt.Status == StatusSuccess && len(pkt.Value) == 8 {
			nv := binary.BigEndian.Uint64(pkt.Value)
			fields = append(fields, core.FieldDetail{Name: "Bin.NumValue", Raw: FormatRawHex(pkt.Value, 8), Value: strconv.FormatUint(nv, 10)})
		} else {
			prev, isBin := FormatValuePreview(pkt.Value)
			if len(prev) > 80 {
				prev = prev[:80] + "..."
			}
			label := core.Tr("值", "Value")
			if isBin {
				label = core.Tr("值 (HEX)", "Value (HEX)")
			}
			fields = append(fields, core.FieldDetail{Name: "Bin.Value", Raw: strconv.Itoa(len(pkt.Value)) + "B", Value: fmt.Sprintf("%s: %s", label, prev)})
		}
	}
	if errNote != "" {
		isErr = true
		fields = append(fields, core.FieldDetail{Name: "Bin.Note", Raw: "NOTE", Value: errNote})
	}

	if isRes {
		summary = fmt.Sprintf("BIN RES %s (0x%02X) status=0x%04X opaque=%d", opName, pkt.Opcode, pkt.Status, pkt.Opaque)
	} else {
		keyPart := ""
		if len(pkt.Key) > 0 {
			keyPart = " key=" + string(pkt.Key)
		}
		summary = fmt.Sprintf("BIN REQ %s (0x%02X)%s opaque=%d", opName, pkt.Opcode, keyPart, pkt.Opaque)
	}
	return summary, fc, rawHex, prependUDPFields(udpHdr, fields), isErr
}

// DescribeBinStatMulti builds summary/fields for a concatenated Binary STAT response.
func DescribeBinStatMulti(pkts []BinPacket, rawWire []byte, udpHdr *UDPHeader) (summary, fc, rawHex string, fields []core.FieldDetail, isErr bool) {
	if len(pkts) == 1 {
		return DescribeBinPacket(&pkts[0], rawWire, udpHdr, "")
	}
	rawHex = FormatRawHex(rawWire, 256)
	fc = "BIN_STAT"
	statCount := 0
	fields = []core.FieldDetail{
		{Name: "Bin.Magic", Raw: "0x81", Value: core.Tr("应答 (RES)", "Response (RES)")},
		{Name: "Bin.Opcode", Raw: "0x10", Value: "Stat"},
		{Name: "Bin.PacketCount", Raw: strconv.Itoa(len(pkts)), Value: core.Tr("STAT 连续应答包数（含空终止包）", "STAT packet count (incl. empty terminator)")},
	}
	for _, p := range pkts {
		if len(p.Key) == 0 && len(p.Value) == 0 {
			continue
		}
		statCount++
		if statCount <= 8 {
			fields = append(fields, core.FieldDetail{Name: fmt.Sprintf("STAT.%s", string(p.Key)), Raw: string(p.Value), Value: core.Tr("统计项", "Stat entry")})
		}
	}
	fields = append(fields, core.FieldDetail{Name: "Bin.StatEnd", Raw: "len=0", Value: fmt.Sprintf(core.Tr("共 %d 项统计", "%d stat entry(ies)"), statCount)})
	summary = fmt.Sprintf(core.Tr("BIN RES Stat (%d 项, %d 包)", "BIN RES Stat (%d item(s), %d pkt(s))"), statCount, len(pkts))
	return summary, fc, rawHex, prependUDPFields(udpHdr, fields), false
}

func asciiCmdDesc(cmd string) string {
	switch cmd {
	case "set":
		return core.Tr("无条件写入键值", "Unconditionally store item")
	case "add":
		return core.Tr("仅键不存在时写入", "Store only if key does not exist")
	case "replace":
		return core.Tr("仅键存在时覆盖", "Store only if key already exists")
	case "append":
		return core.Tr("向已有值末尾追加", "Append data to existing item")
	case "prepend":
		return core.Tr("向已有值头部前插", "Prepend data to existing item")
	case "cas":
		return core.Tr("CAS 原子检查并写入", "Check-and-set atomic update")
	case "get":
		return core.Tr("读取一个或多个键", "Retrieve one or more keys")
	case "gets":
		return core.Tr("读取键并返回 64 位 CAS", "Retrieve keys with 64-bit CAS")
	case "gat":
		return core.Tr("读取并更新过期时间", "Get and touch expiration")
	case "gats":
		return core.Tr("读取、续期并返回 CAS", "Get, touch, and return CAS")
	case "delete":
		return core.Tr("删除指定键", "Delete key")
	case "incr":
		return core.Tr("64 位无符号整数自增", "Increment 64-bit unsigned counter")
	case "decr":
		return core.Tr("64 位无符号整数自减", "Decrement 64-bit unsigned counter")
	case "touch":
		return core.Tr("更新键的过期时间", "Update key expiration time")
	case "stats":
		return core.Tr("查询服务端统计信息", "Query server statistics")
	case "flush_all":
		return core.Tr("立即或延迟清空缓存", "Invalidate all cache items")
	case "version":
		return core.Tr("查询服务端版本", "Query server version")
	case "quit":
		return core.Tr("关闭当前连接", "Close connection")
	default:
		return core.Tr("未知或未实现命令", "Unknown or unsupported command")
	}
}

func asciiRespDesc(tok string) string {
	switch tok {
	case "STORED":
		return core.Tr("写入成功", "Stored successfully")
	case "NOT_STORED":
		return core.Tr("未满足条件，未写入", "Condition not met; not stored")
	case "EXISTS":
		return core.Tr("CAS 令牌不匹配（已被修改）", "CAS token mismatch (modified)")
	case "NOT_FOUND":
		return core.Tr("目标键不存在或已过期", "Key not found or expired")
	case "DELETED":
		return core.Tr("已删除", "Deleted successfully")
	case "TOUCHED":
		return core.Tr("过期时间已更新", "Expiration updated")
	case "OK":
		return core.Tr("操作成功", "Operation succeeded")
	default:
		return core.Tr("ASCII 应答状态", "ASCII response status")
	}
}
