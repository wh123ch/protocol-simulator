package netflow

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"

	"protosim/core"
)

// TemplateLookup resolves a cached TemplateDef by template ID.
type TemplateLookup func(templateID uint16) (TemplateDef, bool)

// DecodeNetFlow9 parses a NetFlow v9 export packet (RFC 3954).
func DecodeNetFlow9(raw []byte, peer string, lookup TemplateLookup) (*DecodedFlowEnvelope, error) {
	if len(raw) < NF9HeaderSize {
		return nil, fmt.Errorf(core.Tr("NetFlow v9 报文过短: %dB < 20B", "NetFlow v9 packet too short: %dB < 20B"), len(raw))
	}
	ver := binary.BigEndian.Uint16(raw[0:2])
	if ver != VersionNetFlow9 {
		return nil, fmt.Errorf(core.Tr("NetFlow v9 版本无效: %d (期望 9)", "Invalid NetFlow v9 version: %d (expected 9)"), ver)
	}
	env := &DecodedFlowEnvelope{
		Format:        FormatNetFlow9,
		Version:       uint32(ver),
		Length:        len(raw),
		RecordCount:   int(binary.BigEndian.Uint16(raw[2:4])),
		SysUptimeMs:   binary.BigEndian.Uint32(raw[4:8]),
		ExportTimeSec: binary.BigEndian.Uint32(raw[8:12]),
		SeqNum:        binary.BigEndian.Uint32(raw[12:16]),
		DomainID:      binary.BigEndian.Uint32(raw[16:20]),
	}

	// Local templates defined earlier within the same packet take effect immediately.
	localTmpl := make(map[uint16]TemplateDef)
	resolve := func(id uint16) (TemplateDef, bool) {
		if td, ok := localTmpl[id]; ok {
			return td, true
		}
		if lookup != nil {
			return lookup(id)
		}
		return TemplateDef{}, false
	}

	nowStr := time.Now().Format("15:04:05.000")
	off := NF9HeaderSize
	for off+4 <= len(raw) {
		fsID := binary.BigEndian.Uint16(raw[off : off+2])
		fsLen := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
		if fsLen < 4 {
			env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("FlowSet ID=%d 长度非法: %d", "Invalid FlowSet ID=%d length: %d"), fsID, fsLen))
			env.IsError = true
			break
		}
		if off+fsLen > len(raw) {
			env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("FlowSet ID=%d 被截断: 需要 %dB, 剩余 %dB", "FlowSet ID=%d truncated: need %dB, left %dB"), fsID, fsLen, len(raw)-off))
			env.IsError = true
			break
		}
		body := raw[off+4 : off+fsLen]
		off += fsLen

		switch fsID {
		case NF9FlowSetTemplate:
			pos := 0
			for pos+4 <= len(body) {
				tid := binary.BigEndian.Uint16(body[pos : pos+2])
				fcnt := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
				pos += 4
				if tid < 256 || pos+fcnt*4 > len(body) {
					if allZero(body[pos-4:]) {
						break
					}
					env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("模板 FlowSet 解析异常: tid=%d fieldCount=%d", "Malformed Template FlowSet: tid=%d fieldCount=%d"), tid, fcnt))
					env.IsError = true
					break
				}
				td := TemplateDef{
					Format:     FormatNetFlow9,
					TemplateID: tid,
					IsOptions:  false,
					Fields:     make([]TemplateFieldSpec, 0, fcnt),
				}
				for i := 0; i < fcnt; i++ {
					ft := binary.BigEndian.Uint16(body[pos : pos+2])
					fl := binary.BigEndian.Uint16(body[pos+2 : pos+4])
					pos += 4
					td.Fields = append(td.Fields, TemplateFieldSpec{
						TypeID: ft,
						Length: fl,
						Name:   lookupNF9FieldName(ft),
					})
				}
				localTmpl[tid] = td
				env.Templates = append(env.Templates, td)
			}

		case NF9FlowSetOptionsTemplate:
			pos := 0
			for pos+6 <= len(body) {
				if allZero(body[pos:]) {
					break
				}
				tid := binary.BigEndian.Uint16(body[pos : pos+2])
				scopeLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
				optLen := int(binary.BigEndian.Uint16(body[pos+4 : pos+6]))
				pos += 6
				if tid < 256 || scopeLen%4 != 0 || optLen%4 != 0 || pos+scopeLen+optLen > len(body) {
					env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("选项模板解析异常: tid=%d scopeLen=%d optLen=%d", "Malformed Options Template: tid=%d scopeLen=%d optLen=%d"), tid, scopeLen, optLen))
					env.IsError = true
					break
				}
				scopeCount := scopeLen / 4
				optCount := optLen / 4
				td := TemplateDef{
					Format:     FormatNetFlow9,
					TemplateID: tid,
					IsOptions:  true,
					ScopeCount: scopeCount,
					Fields:     make([]TemplateFieldSpec, 0, scopeCount+optCount),
				}
				for i := 0; i < scopeCount; i++ {
					ft := binary.BigEndian.Uint16(body[pos : pos+2])
					fl := binary.BigEndian.Uint16(body[pos+2 : pos+4])
					pos += 4
					td.Fields = append(td.Fields, TemplateFieldSpec{
						TypeID:  ft,
						Length:  fl,
						IsScope: true,
						Name:    "SCOPE." + nf9ScopeTypeName(ft),
					})
				}
				for i := 0; i < optCount; i++ {
					ft := binary.BigEndian.Uint16(body[pos : pos+2])
					fl := binary.BigEndian.Uint16(body[pos+2 : pos+4])
					pos += 4
					td.Fields = append(td.Fields, TemplateFieldSpec{
						TypeID: ft,
						Length: fl,
						Name:   lookupNF9FieldName(ft),
					})
				}
				localTmpl[tid] = td
				env.Templates = append(env.Templates, td)
			}

		default:
			if fsID < 256 {
				env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("保留 FlowSet ID=%d 已忽略", "Ignored reserved FlowSet ID=%d"), fsID))
				continue
			}
			td, ok := resolve(fsID)
			if !ok {
				env.MissingTmpls = append(env.MissingTmpls, MissingTemplateAlert{
					Time:       nowStr,
					Format:     FormatNetFlow9,
					Peer:       peer,
					DomainID:   env.DomainID,
					TemplateID: fsID,
					Length:     uint16(fsLen),
					Message:    fmt.Sprintf(core.Tr("收到未知模板 %d 的数据 FlowSet (Domain=%d, %dB)", "Data FlowSet references unknown template %d (Domain=%d, %dB)"), fsID, env.DomainID, fsLen),
				})
				continue
			}
			recLen := td.RecordFixedLength()
			if recLen <= 0 {
				env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("模板 %d 记录长度为 0", "Template %d has zero record length"), fsID))
				env.IsError = true
				continue
			}
			pos := 0
			for pos+recLen <= len(body) {
				if td.IsOptions {
					or := OptionsRecord{
						Time:       nowStr,
						Format:     FormatNetFlow9,
						Peer:       peer,
						DomainID:   env.DomainID,
						TemplateID: fsID,
						Fields:     make([]DecodedKV, 0, len(td.Fields)),
					}
					for _, f := range td.Fields {
						val := body[pos : pos+int(f.Length)]
						pos += int(f.Length)
						vstr := formatFieldValue(f, val, false)
						if f.IsScope && len(val) <= 8 {
							vstr = fmt.Sprintf("%d", readUintBE(val))
						}
						or.Fields = append(or.Fields, DecodedKV{
							TypeID:  f.TypeID,
							Name:    f.Name,
							Value:   vstr,
							RawHex:  strings.ToUpper(hex.EncodeToString(val)),
							IsScope: f.IsScope,
						})
					}
					env.Options = append(env.Options, or)
					env.DataRecordCount++
				} else {
					fr := FlowRecord{
						Time:       nowStr,
						Format:     FormatNetFlow9,
						Transport:  TransportUDP,
						Peer:       peer,
						DomainID:   env.DomainID,
						TemplateID: fsID,
						SeqNum:     env.SeqNum,
						Fields:     make([]DecodedKV, 0, len(td.Fields)),
					}
					for _, f := range td.Fields {
						val := body[pos : pos+int(f.Length)]
						pos += int(f.Length)
						applyFieldToFlow(&fr, f, val, false)
						fr.Fields = append(fr.Fields, DecodedKV{
							TypeID: f.TypeID,
							Name:   f.Name,
							Value:  formatFieldValue(f, val, false),
							RawHex: strings.ToUpper(hex.EncodeToString(val)),
						})
					}
					if fr.ProtocolName == "" && fr.Protocol > 0 {
						fr.ProtocolName = protoName(fr.Protocol)
					}
					env.Flows = append(env.Flows, fr)
					env.DataRecordCount++
				}
			}
		}
	}
	if off < len(raw) && !allZero(raw[off:]) {
		env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("报文末尾存在 %dB 未解析字节", "%d trailing unparsed bytes"), len(raw)-off))
	}
	return env, nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func pad4(b []byte) []byte {
	if rem := len(b) % 4; rem != 0 {
		return append(b, make([]byte, 4-rem)...)
	}
	return b
}

// DefaultNF9Template returns a standard NetFlow v9 IPv4 or IPv6 template.
func DefaultNF9Template(tmplID uint16, ipv6 bool) TemplateDef {
	if tmplID < 256 {
		tmplID = 256
	}
	srcAddr := TemplateFieldSpec{TypeID: 8, Length: 4, Name: "IPV4_SRC_ADDR"}
	dstAddr := TemplateFieldSpec{TypeID: 12, Length: 4, Name: "IPV4_DST_ADDR"}
	if ipv6 {
		srcAddr = TemplateFieldSpec{TypeID: 27, Length: 16, Name: "IPV6_SRC_ADDR"}
		dstAddr = TemplateFieldSpec{TypeID: 28, Length: 16, Name: "IPV6_DST_ADDR"}
	}
	return TemplateDef{
		Format:     FormatNetFlow9,
		TemplateID: tmplID,
		Fields: []TemplateFieldSpec{
			srcAddr,
			dstAddr,
			{TypeID: 7, Length: 2, Name: "L4_SRC_PORT"},
			{TypeID: 11, Length: 2, Name: "L4_DST_PORT"},
			{TypeID: 4, Length: 1, Name: "PROTOCOL"},
			{TypeID: 6, Length: 1, Name: "TCP_FLAGS"},
			{TypeID: 61, Length: 1, Name: "DIRECTION"},
			{TypeID: 5, Length: 1, Name: "TOS"},
			{TypeID: 10, Length: 2, Name: "INPUT_SNMP"},
			{TypeID: 14, Length: 2, Name: "OUTPUT_SNMP"},
			{TypeID: 1, Length: 4, Name: "IN_BYTES"},
			{TypeID: 2, Length: 4, Name: "IN_PKTS"},
			{TypeID: 22, Length: 4, Name: "FIRST_SWITCHED"},
			{TypeID: 21, Length: 4, Name: "LAST_SWITCHED"},
			{TypeID: 58, Length: 2, Name: "SRC_VLAN"},
			{TypeID: 59, Length: 2, Name: "DST_VLAN"},
		},
	}
}

// DefaultNF9OptionsTemplate returns a standard NetFlow v9 Options Template for sampling metadata.
func DefaultNF9OptionsTemplate(tmplID uint16) TemplateDef {
	if tmplID < 256 {
		tmplID = 260
	}
	return TemplateDef{
		Format:     FormatNetFlow9,
		TemplateID: tmplID,
		IsOptions:  true,
		ScopeCount: 1,
		Fields: []TemplateFieldSpec{
			{TypeID: 2, Length: 2, IsScope: true, Name: "SCOPE.Interface"},
			{TypeID: 34, Length: 4, Name: "SAMPLING_INTERVAL"},
			{TypeID: 35, Length: 1, Name: "SAMPLING_ALGORITHM"},
			{TypeID: 41, Length: 4, Name: "TOTAL_PKTS_EXP"},
			{TypeID: 42, Length: 4, Name: "TOTAL_FLOWS_EXP"},
		},
	}
}

func encodeNF9TemplateFlowSet(tmpls []TemplateDef) []byte {
	var body []byte
	for _, t := range tmpls {
		if t.IsOptions {
			continue
		}
		var rec [4]byte
		binary.BigEndian.PutUint16(rec[0:2], t.TemplateID)
		binary.BigEndian.PutUint16(rec[2:4], uint16(len(t.Fields)))
		body = append(body, rec[:]...)
		for _, f := range t.Fields {
			binary.BigEndian.PutUint16(rec[0:2], f.TypeID)
			binary.BigEndian.PutUint16(rec[2:4], f.Length)
			body = append(body, rec[:]...)
		}
	}
	if len(body) == 0 {
		return nil
	}
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(out[0:2], NF9FlowSetTemplate)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	copy(out[4:], body)
	return out
}

func encodeNF9OptionsTemplateFlowSet(t TemplateDef) []byte {
	scopeLen := t.ScopeCount * 4
	optLen := (len(t.Fields) - t.ScopeCount) * 4
	body := make([]byte, 6+len(t.Fields)*4)
	binary.BigEndian.PutUint16(body[0:2], t.TemplateID)
	binary.BigEndian.PutUint16(body[2:4], uint16(scopeLen))
	binary.BigEndian.PutUint16(body[4:6], uint16(optLen))
	pos := 6
	for _, f := range t.Fields {
		binary.BigEndian.PutUint16(body[pos:pos+2], f.TypeID)
		binary.BigEndian.PutUint16(body[pos+2:pos+4], f.Length)
		pos += 4
	}
	body = pad4(body)
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(out[0:2], NF9FlowSetOptionsTemplate)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	copy(out[4:], body)
	return out
}

func encodeFlowField(buf []byte, spec TemplateFieldSpec, f FlowSpec, uptime uint32) int {
	n := int(spec.Length)
	switch spec.TypeID {
	case 1:
		putUintBE(buf[:n], f.Bytes)
	case 2:
		putUintBE(buf[:n], f.Packets)
	case 4:
		buf[0] = f.Protocol
	case 5:
		buf[0] = f.TOS
	case 6:
		buf[0] = f.TCPFlags
	case 7:
		binary.BigEndian.PutUint16(buf[:2], f.SrcPort)
	case 8:
		ip := net.ParseIP(f.SrcIP).To4()
		if ip == nil {
			ip = net.IPv4(192, 0, 2, 10).To4()
		}
		copy(buf[:4], ip)
	case 10:
		putUintBE(buf[:n], uint64(f.InputIf))
	case 11:
		binary.BigEndian.PutUint16(buf[:2], f.DstPort)
	case 12:
		ip := net.ParseIP(f.DstIP).To4()
		if ip == nil {
			ip = net.IPv4(198, 51, 100, 20).To4()
		}
		copy(buf[:4], ip)
	case 14:
		putUintBE(buf[:n], uint64(f.OutputIf))
	case 15:
		ip := net.ParseIP(f.NextHop).To4()
		if ip == nil {
			ip = net.IPv4(10, 0, 0, 254).To4()
		}
		copy(buf[:4], ip)
	case 16:
		putUintBE(buf[:n], uint64(f.SrcAS))
	case 17:
		putUintBE(buf[:n], uint64(f.DstAS))
	case 21:
		binary.BigEndian.PutUint32(buf[:4], uptime)
	case 22:
		if uptime > 1500 {
			binary.BigEndian.PutUint32(buf[:4], uptime-1500)
		} else {
			binary.BigEndian.PutUint32(buf[:4], 0)
		}
	case 27:
		ip := net.ParseIP(f.SrcIP).To16()
		if ip == nil {
			ip = net.ParseIP("2001:db8::10").To16()
		}
		copy(buf[:16], ip)
	case 28:
		ip := net.ParseIP(f.DstIP).To16()
		if ip == nil {
			ip = net.ParseIP("2001:db8::20").To16()
		}
		copy(buf[:16], ip)
	case 58:
		binary.BigEndian.PutUint16(buf[:2], f.SrcVLAN)
	case 59:
		binary.BigEndian.PutUint16(buf[:2], f.DstVLAN)
	case 60:
		if f.IPv6 {
			buf[0] = 6
		} else {
			buf[0] = 4
		}
	case 61:
		buf[0] = f.Direction
	}
	return n
}

func putUintBE(dst []byte, v uint64) {
	for i := len(dst) - 1; i >= 0; i-- {
		dst[i] = byte(v)
		v >>= 8
	}
}

// BuildNetFlow9Packet encodes a complete RFC 3954 NetFlow v9 export packet.
func BuildNetFlow9Packet(sourceID, seq, uptimeMs uint32, unixSecs uint32, req NF9SendRequest, exportedPkts, exportedFlows uint32) []byte {
	tmplID := req.TemplateID
	if tmplID < 256 {
		tmplID = 256
	}
	tmpl := DefaultNF9Template(tmplID, req.IPv6)

	var sets []byte
	count := 0

	if req.IncludeTemplate {
		fs := encodeNF9TemplateFlowSet([]TemplateDef{tmpl})
		sets = append(sets, fs...)
		count++
	}
	if req.IncludeData && len(req.Flows) > 0 {
		recLen := tmpl.RecordFixedLength()
		body := make([]byte, len(req.Flows)*recLen)
		pos := 0
		for _, fl := range req.Flows {
			for _, spec := range tmpl.Fields {
				pos += encodeFlowField(body[pos:], spec, fl, uptimeMs)
			}
			count++
		}
		body = pad4(body)
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint16(hdr[0:2], tmplID)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(4+len(body)))
		sets = append(sets, hdr...)
		sets = append(sets, body...)
	}
	if req.IncludeOptions {
		optTmpl := DefaultNF9OptionsTemplate(tmplID + 4)
		if req.IncludeTemplate || req.IncludeOptions {
			sets = append(sets, encodeNF9OptionsTemplateFlowSet(optTmpl)...)
			count++
		}
		optBody := make([]byte, optTmpl.RecordFixedLength())
		// Scope.Interface=1, SAMPLING_INTERVAL=100, SAMPLING_ALGORITHM=2 (random), TOTAL_PKTS_EXP, TOTAL_FLOWS_EXP
		binary.BigEndian.PutUint16(optBody[0:2], 1)
		binary.BigEndian.PutUint32(optBody[2:6], 100)
		optBody[6] = 2
		binary.BigEndian.PutUint32(optBody[7:11], exportedPkts)
		binary.BigEndian.PutUint32(optBody[11:15], exportedFlows)
		optBody = pad4(optBody)
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint16(hdr[0:2], optTmpl.TemplateID)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(4+len(optBody)))
		sets = append(sets, hdr...)
		sets = append(sets, optBody...)
		count++
	}

	out := make([]byte, NF9HeaderSize+len(sets))
	binary.BigEndian.PutUint16(out[0:2], VersionNetFlow9)
	binary.BigEndian.PutUint16(out[2:4], uint16(count))
	binary.BigEndian.PutUint32(out[4:8], uptimeMs)
	binary.BigEndian.PutUint32(out[8:12], unixSecs)
	binary.BigEndian.PutUint32(out[12:16], seq)
	binary.BigEndian.PutUint32(out[16:20], sourceID)
	copy(out[NF9HeaderSize:], sets)
	return out
}
