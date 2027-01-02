package netflow

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"protosim/core"
)

// ReadIPFIXStreamFrame reads a single length-framed IPFIX message from a TCP stream (RFC 7011 §10.4.3).
func ReadIPFIXStreamFrame(r io.Reader) ([]byte, error) {
	var hdr [IPFIXHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	ver := binary.BigEndian.Uint16(hdr[0:2])
	msgLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if ver != VersionIPFIX {
		return hdr[:], fmt.Errorf(core.Tr("IPFIX TCP 版本无效: %d (期望 10)", "Invalid IPFIX TCP version: %d (expected 10)"), ver)
	}
	if msgLen < IPFIXHeaderSize || msgLen > MaxIPFIXMessageBytes {
		return hdr[:], fmt.Errorf(core.Tr("IPFIX TCP 消息长度非法: %d", "Invalid IPFIX TCP message length: %d"), msgLen)
	}
	frame := make([]byte, msgLen)
	copy(frame[:IPFIXHeaderSize], hdr[:])
	if msgLen > IPFIXHeaderSize {
		if _, err := io.ReadFull(r, frame[IPFIXHeaderSize:]); err != nil {
			return frame[:IPFIXHeaderSize], err
		}
	}
	return frame, nil
}

// DecodeIPFIX parses a complete IPFIX message (RFC 7011).
func DecodeIPFIX(raw []byte, peer string, lookup TemplateLookup) (*DecodedFlowEnvelope, error) {
	if len(raw) < IPFIXHeaderSize {
		return nil, fmt.Errorf(core.Tr("IPFIX 报文过短: %dB < 16B", "IPFIX message too short: %dB < 16B"), len(raw))
	}
	ver := binary.BigEndian.Uint16(raw[0:2])
	if ver != VersionIPFIX {
		return nil, fmt.Errorf(core.Tr("IPFIX 版本无效: %d (期望 10)", "Invalid IPFIX version: %d (expected 10)"), ver)
	}
	msgLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if msgLen < IPFIXHeaderSize || msgLen > len(raw) {
		return nil, fmt.Errorf(core.Tr("IPFIX 长度与实收不符: header=%d actual=%d", "IPFIX length mismatch: header=%d actual=%d"), msgLen, len(raw))
	}
	msg := raw[:msgLen]
	env := &DecodedFlowEnvelope{
		Format:        FormatIPFIX,
		Version:       uint32(ver),
		Length:        msgLen,
		ExportTimeSec: binary.BigEndian.Uint32(msg[4:8]),
		SeqNum:        binary.BigEndian.Uint32(msg[8:12]),
		DomainID:      binary.BigEndian.Uint32(msg[12:16]),
	}

	localTmpl := make(map[uint16]TemplateDef)
	withdrawnLocal := make(map[uint16]bool)
	resolve := func(id uint16) (TemplateDef, bool) {
		if withdrawnLocal[id] {
			return TemplateDef{}, false
		}
		if td, ok := localTmpl[id]; ok {
			return td, true
		}
		if lookup != nil {
			return lookup(id)
		}
		return TemplateDef{}, false
	}

	nowStr := time.Now().Format("15:04:05.000")
	off := IPFIXHeaderSize
	for off+4 <= msgLen {
		setID := binary.BigEndian.Uint16(msg[off : off+2])
		setLen := int(binary.BigEndian.Uint16(msg[off+2 : off+4]))
		if setLen < 4 {
			env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("IPFIX Set ID=%d 长度非法: %d", "Invalid IPFIX Set ID=%d length: %d"), setID, setLen))
			env.IsError = true
			break
		}
		if off+setLen > msgLen {
			env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("IPFIX Set ID=%d 被截断: need=%d left=%d", "IPFIX Set ID=%d truncated: need=%d left=%d"), setID, setLen, msgLen-off))
			env.IsError = true
			break
		}
		body := msg[off+4 : off+setLen]
		off += setLen

		switch setID {
		case IPFIXSetTemplate:
			pos := 0
			for pos+4 <= len(body) {
				if allZero(body[pos:]) {
					break
				}
				tid := binary.BigEndian.Uint16(body[pos : pos+2])
				fcnt := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
				pos += 4
				if fcnt == 0 {
					// RFC 7011 §8.1 Template Withdrawal.
					if tid == IPFIXSetTemplate {
						env.WithdrawAll = true
						clear(localTmpl)
					} else {
						delete(localTmpl, tid)
						withdrawnLocal[tid] = true
						env.WithdrawnIDs = append(env.WithdrawnIDs, tid)
					}
					continue
				}
				if tid < 256 {
					env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("IPFIX 模板 ID 非法: %d", "Invalid IPFIX Template ID: %d"), tid))
					env.IsError = true
					break
				}
				td := TemplateDef{
					Format:     FormatIPFIX,
					TemplateID: tid,
					IsOptions:  false,
					Fields:     make([]TemplateFieldSpec, 0, fcnt),
				}
				bad := false
				for i := 0; i < fcnt; i++ {
					if pos+4 > len(body) {
						bad = true
						break
					}
					ieRaw := binary.BigEndian.Uint16(body[pos : pos+2])
					fl := binary.BigEndian.Uint16(body[pos+2 : pos+4])
					pos += 4
					ent := (ieRaw & IPFIXEnterpriseBit) != 0
					ieID := ieRaw &^ IPFIXEnterpriseBit
					var pen uint32
					if ent {
						if pos+4 > len(body) {
							bad = true
							break
						}
						pen = binary.BigEndian.Uint32(body[pos : pos+4])
						pos += 4
					}
					td.Fields = append(td.Fields, TemplateFieldSpec{
						TypeID:           ieID,
						Length:           fl,
						Enterprise:       ent,
						EnterpriseNumber: pen,
						Name:             lookupIPFIXIEName(ent, pen, ieID),
					})
				}
				if bad {
					env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("IPFIX 模板 %d 字段被截断", "IPFIX Template %d fields truncated"), tid))
					env.IsError = true
					break
				}
				delete(withdrawnLocal, tid)
				localTmpl[tid] = td
				env.Templates = append(env.Templates, td)
				env.RecordCount++
			}

		case IPFIXSetOptionsTemplate:
			pos := 0
			for pos+4 <= len(body) {
				if allZero(body[pos:]) {
					break
				}
				tid := binary.BigEndian.Uint16(body[pos : pos+2])
				fcnt := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
				pos += 4
				if fcnt == 0 {
					if tid == IPFIXSetOptionsTemplate {
						env.WithdrawOptsAll = true
					} else {
						delete(localTmpl, tid)
						withdrawnLocal[tid] = true
						env.WithdrawnIDs = append(env.WithdrawnIDs, tid)
					}
					continue
				}
				if pos+2 > len(body) {
					env.Warnings = append(env.Warnings, core.Tr("IPFIX 选项模板缺少 ScopeFieldCount", "IPFIX Options Template missing ScopeFieldCount"))
					env.IsError = true
					break
				}
				scopeCnt := int(binary.BigEndian.Uint16(body[pos : pos+2]))
				pos += 2
				if tid < 256 || scopeCnt == 0 || scopeCnt > fcnt {
					env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("IPFIX 选项模板异常: tid=%d fields=%d scope=%d", "Malformed IPFIX Options Template: tid=%d fields=%d scope=%d"), tid, fcnt, scopeCnt))
					env.IsError = true
					break
				}
				td := TemplateDef{
					Format:     FormatIPFIX,
					TemplateID: tid,
					IsOptions:  true,
					ScopeCount: scopeCnt,
					Fields:     make([]TemplateFieldSpec, 0, fcnt),
				}
				bad := false
				for i := 0; i < fcnt; i++ {
					if pos+4 > len(body) {
						bad = true
						break
					}
					ieRaw := binary.BigEndian.Uint16(body[pos : pos+2])
					fl := binary.BigEndian.Uint16(body[pos+2 : pos+4])
					pos += 4
					ent := (ieRaw & IPFIXEnterpriseBit) != 0
					ieID := ieRaw &^ IPFIXEnterpriseBit
					var pen uint32
					if ent {
						if pos+4 > len(body) {
							bad = true
							break
						}
						pen = binary.BigEndian.Uint32(body[pos : pos+4])
						pos += 4
					}
					isScope := i < scopeCnt
					name := lookupIPFIXIEName(ent, pen, ieID)
					if isScope {
						name = "SCOPE." + name
					}
					td.Fields = append(td.Fields, TemplateFieldSpec{
						TypeID:           ieID,
						Length:           fl,
						Enterprise:       ent,
						EnterpriseNumber: pen,
						IsScope:          isScope,
						Name:             name,
					})
				}
				if bad {
					env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("IPFIX 选项模板 %d 字段被截断", "IPFIX Options Template %d truncated"), tid))
					env.IsError = true
					break
				}
				delete(withdrawnLocal, tid)
				localTmpl[tid] = td
				env.Templates = append(env.Templates, td)
				env.RecordCount++
			}

		default:
			if setID < 256 {
				env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("保留 IPFIX Set ID=%d 已忽略", "Ignored reserved IPFIX Set ID=%d"), setID))
				continue
			}
			td, ok := resolve(setID)
			if !ok {
				env.MissingTmpls = append(env.MissingTmpls, MissingTemplateAlert{
					Time:       nowStr,
					Format:     FormatIPFIX,
					Peer:       peer,
					DomainID:   env.DomainID,
					TemplateID: setID,
					Length:     uint16(setLen),
					Message:    fmt.Sprintf(core.Tr("收到未知模板 %d 的 IPFIX Data Set (Domain=%d, %dB)", "IPFIX Data Set references unknown template %d (Domain=%d, %dB)"), setID, env.DomainID, setLen),
				})
				continue
			}
			pos := 0
			fixedLen := td.RecordFixedLength()
			for pos < len(body) {
				if allZero(body[pos:]) {
					break
				}
				if fixedLen > 0 && pos+fixedLen > len(body) {
					break
				}
				// Minimum check for variable-length records: at least 1 byte per varlen field + fixed fields.
				if fixedLen < 0 {
					minNeed := 0
					for _, f := range td.Fields {
						if f.Length == IPFIXVarLength {
							minNeed++
						} else {
							minNeed += int(f.Length)
						}
					}
					if pos+minNeed > len(body) {
						break
					}
				}
				vals := make([][]byte, 0, len(td.Fields))
				okRec := true
				for _, f := range td.Fields {
					if f.Length == IPFIXVarLength {
						if pos >= len(body) {
							okRec = false
							break
						}
						vlen := int(body[pos])
						pos++
						if vlen == 255 {
							if pos+2 > len(body) {
								okRec = false
								break
							}
							vlen = int(binary.BigEndian.Uint16(body[pos : pos+2]))
							pos += 2
						}
						if pos+vlen > len(body) {
							okRec = false
							break
						}
						vals = append(vals, body[pos:pos+vlen])
						pos += vlen
					} else {
						fl := int(f.Length)
						if pos+fl > len(body) {
							okRec = false
							break
						}
						vals = append(vals, body[pos:pos+fl])
						pos += fl
					}
				}
				if !okRec {
					env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("IPFIX Data Set (tmpl=%d) 记录被截断", "IPFIX Data Set (tmpl=%d) record truncated"), setID))
					env.IsError = true
					break
				}
				if td.IsOptions {
					or := OptionsRecord{
						Time:       nowStr,
						Format:     FormatIPFIX,
						Peer:       peer,
						DomainID:   env.DomainID,
						TemplateID: setID,
						Fields:     make([]DecodedKV, 0, len(td.Fields)),
					}
					for i, f := range td.Fields {
						or.Fields = append(or.Fields, DecodedKV{
							TypeID:           f.TypeID,
							EnterpriseNumber: f.EnterpriseNumber,
							Name:             f.Name,
							Value:            formatFieldValue(f, vals[i], true),
							RawHex:           strings.ToUpper(hex.EncodeToString(vals[i])),
							IsScope:          f.IsScope,
						})
					}
					env.Options = append(env.Options, or)
				} else {
					fr := FlowRecord{
						Time:       nowStr,
						Format:     FormatIPFIX,
						Transport:  TransportUDP,
						Peer:       peer,
						DomainID:   env.DomainID,
						TemplateID: setID,
						SeqNum:     env.SeqNum,
						Fields:     make([]DecodedKV, 0, len(td.Fields)),
					}
					for i, f := range td.Fields {
						applyFieldToFlow(&fr, f, vals[i], true)
						fr.Fields = append(fr.Fields, DecodedKV{
							TypeID:           f.TypeID,
							EnterpriseNumber: f.EnterpriseNumber,
							Name:             f.Name,
							Value:            formatFieldValue(f, vals[i], true),
							RawHex:           strings.ToUpper(hex.EncodeToString(vals[i])),
						})
					}
					if fr.ProtocolName == "" && fr.Protocol > 0 {
						fr.ProtocolName = protoName(fr.Protocol)
					}
					env.Flows = append(env.Flows, fr)
				}
				env.DataRecordCount++
				env.RecordCount++
			}
		}
	}
	return env, nil
}

// DefaultIPFIXTemplate constructs a standard or Enterprise-IE-enabled IPFIX template.
func DefaultIPFIXTemplate(tmplID uint16, ipv6, enterpriseIE bool, pen uint32) TemplateDef {
	if tmplID < 256 {
		tmplID = 256
	}
	if pen == 0 {
		pen = DemoEnterprisePEN
	}
	srcAddr := TemplateFieldSpec{TypeID: 8, Length: 4, Name: "sourceIPv4Address"}
	dstAddr := TemplateFieldSpec{TypeID: 12, Length: 4, Name: "destinationIPv4Address"}
	if ipv6 {
		srcAddr = TemplateFieldSpec{TypeID: 27, Length: 16, Name: "sourceIPv6Address"}
		dstAddr = TemplateFieldSpec{TypeID: 28, Length: 16, Name: "destinationIPv6Address"}
	}
	fields := []TemplateFieldSpec{
		srcAddr,
		dstAddr,
		{TypeID: 7, Length: 2, Name: "sourceTransportPort"},
		{TypeID: 11, Length: 2, Name: "destinationTransportPort"},
		{TypeID: 4, Length: 1, Name: "protocolIdentifier"},
		{TypeID: 6, Length: 1, Name: "tcpControlBits"},
		{TypeID: 61, Length: 1, Name: "flowDirection"},
		{TypeID: 10, Length: 4, Name: "ingressInterface"},
		{TypeID: 14, Length: 4, Name: "egressInterface"},
		{TypeID: 1, Length: 8, Name: "octetDeltaCount"},
		{TypeID: 2, Length: 8, Name: "packetDeltaCount"},
	}
	if enterpriseIE {
		fields = append(fields,
			TemplateFieldSpec{TypeID: 1, Length: IPFIXVarLength, Enterprise: true, EnterpriseNumber: pen, Name: lookupIPFIXIEName(true, pen, 1)},
			TemplateFieldSpec{TypeID: 2, Length: 4, Enterprise: true, EnterpriseNumber: pen, Name: lookupIPFIXIEName(true, pen, 2)},
		)
	}
	return TemplateDef{
		Format:     FormatIPFIX,
		TemplateID: tmplID,
		Fields:     fields,
	}
}

// DefaultIPFIXOptionsTemplate constructs an RFC 7011 Options Template (meteringProcessId scope).
func DefaultIPFIXOptionsTemplate(tmplID uint16) TemplateDef {
	if tmplID < 256 {
		tmplID = 260
	}
	return TemplateDef{
		Format:     FormatIPFIX,
		TemplateID: tmplID,
		IsOptions:  true,
		ScopeCount: 2,
		Fields: []TemplateFieldSpec{
			{TypeID: 149, Length: 4, IsScope: true, Name: "SCOPE.observationDomainId"},
			{TypeID: 143, Length: 4, IsScope: true, Name: "SCOPE.meteringProcessId"},
			{TypeID: 163, Length: 8, Name: "observedFlowTotalCount"},
			{TypeID: 164, Length: 8, Name: "ignoredPacketTotalCount"},
		},
	}
}

func encodeIPFIXFieldSpec(f TemplateFieldSpec) []byte {
	ie := f.TypeID &^ IPFIXEnterpriseBit
	if f.Enterprise {
		ie |= IPFIXEnterpriseBit
		out := make([]byte, 8)
		binary.BigEndian.PutUint16(out[0:2], ie)
		binary.BigEndian.PutUint16(out[2:4], f.Length)
		binary.BigEndian.PutUint32(out[4:8], f.EnterpriseNumber)
		return out
	}
	out := make([]byte, 4)
	binary.BigEndian.PutUint16(out[0:2], ie)
	binary.BigEndian.PutUint16(out[2:4], f.Length)
	return out
}

func encodeIPFIXTemplateSet(t TemplateDef) []byte {
	var body []byte
	var hdr4 [4]byte
	binary.BigEndian.PutUint16(hdr4[0:2], t.TemplateID)
	binary.BigEndian.PutUint16(hdr4[2:4], uint16(len(t.Fields)))
	body = append(body, hdr4[:]...)
	for _, f := range t.Fields {
		body = append(body, encodeIPFIXFieldSpec(f)...)
	}
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(out[0:2], IPFIXSetTemplate)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	copy(out[4:], body)
	return out
}

func encodeIPFIXOptionsTemplateSet(t TemplateDef) []byte {
	var body []byte
	var hdr6 [6]byte
	binary.BigEndian.PutUint16(hdr6[0:2], t.TemplateID)
	binary.BigEndian.PutUint16(hdr6[2:4], uint16(len(t.Fields)))
	binary.BigEndian.PutUint16(hdr6[4:6], uint16(t.ScopeCount))
	body = append(body, hdr6[:]...)
	for _, f := range t.Fields {
		body = append(body, encodeIPFIXFieldSpec(f)...)
	}
	body = pad4(body)
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(out[0:2], IPFIXSetOptionsTemplate)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	copy(out[4:], body)
	return out
}

func encodeIPFIXVarLen(b []byte) []byte {
	if len(b) < 255 {
		out := make([]byte, 1+len(b))
		out[0] = byte(len(b))
		copy(out[1:], b)
		return out
	}
	out := make([]byte, 3+len(b))
	out[0] = 255
	binary.BigEndian.PutUint16(out[1:3], uint16(len(b)))
	copy(out[3:], b)
	return out
}

// BuildIPFIXTemplateWithdrawal encodes an RFC 7011 §8.1 Template Withdrawal message.
func BuildIPFIXTemplateWithdrawal(obsDomainID, seq, exportTime uint32, templateID uint16, allTemplates bool) []byte {
	tid := templateID
	if allTemplates {
		tid = IPFIXSetTemplate
	}
	set := make([]byte, 8)
	binary.BigEndian.PutUint16(set[0:2], IPFIXSetTemplate)
	binary.BigEndian.PutUint16(set[2:4], 8)
	binary.BigEndian.PutUint16(set[4:6], tid)
	binary.BigEndian.PutUint16(set[6:8], 0)
	out := make([]byte, IPFIXHeaderSize+len(set))
	binary.BigEndian.PutUint16(out[0:2], VersionIPFIX)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint32(out[4:8], exportTime)
	binary.BigEndian.PutUint32(out[8:12], seq)
	binary.BigEndian.PutUint32(out[12:16], obsDomainID)
	copy(out[IPFIXHeaderSize:], set)
	return out
}

// BuildIPFIXMessage encodes a complete RFC 7011 IPFIX message and returns (wireBytes, dataRecordCount).
func BuildIPFIXMessage(obsDomainID, seq, exportTime uint32, req IPFIXSendRequest, totalFlows uint64) ([]byte, uint32) {
	if req.WithdrawOnly || req.WithdrawAll {
		return BuildIPFIXTemplateWithdrawal(obsDomainID, seq, exportTime, req.TemplateID, req.WithdrawAll), 0
	}
	tmplID := req.TemplateID
	if tmplID < 256 {
		tmplID = 256
	}
	pen := req.EnterprisePEN
	if pen == 0 {
		pen = DemoEnterprisePEN
	}
	tmpl := DefaultIPFIXTemplate(tmplID, req.IPv6, req.EnterpriseIE, pen)

	var sets []byte
	var dataRecs uint32

	if req.IncludeTemplate {
		sets = append(sets, encodeIPFIXTemplateSet(tmpl)...)
	}
	if req.IncludeData && len(req.Flows) > 0 {
		var body []byte
		for _, fl := range req.Flows {
			for _, spec := range tmpl.Fields {
				if spec.Enterprise {
					if spec.TypeID == 1 {
						app := fl.AppName
						if app == "" {
							app = "protosim-http"
						}
						body = append(body, encodeIPFIXVarLen([]byte(app))...)
					} else if spec.TypeID == 2 {
						var b [4]byte
						lat := fl.AppLatencyMs
						if lat == 0 {
							lat = 12
						}
						binary.BigEndian.PutUint32(b[:], lat)
						body = append(body, b[:]...)
					} else {
						body = append(body, make([]byte, spec.Length)...)
					}
					continue
				}
				tmp := make([]byte, spec.Length)
				encodeFlowField(tmp, spec, fl, 0)
				body = append(body, tmp...)
			}
			dataRecs++
		}
		body = pad4(body)
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint16(hdr[0:2], tmplID)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(4+len(body)))
		sets = append(sets, hdr...)
		sets = append(sets, body...)
	}
	if req.IncludeOptions {
		optTmpl := DefaultIPFIXOptionsTemplate(tmplID + 4)
		sets = append(sets, encodeIPFIXOptionsTemplateSet(optTmpl)...)
		optBody := make([]byte, optTmpl.RecordFixedLength())
		binary.BigEndian.PutUint32(optBody[0:4], obsDomainID)
		binary.BigEndian.PutUint32(optBody[4:8], 101)
		binary.BigEndian.PutUint64(optBody[8:16], totalFlows+uint64(dataRecs))
		binary.BigEndian.PutUint64(optBody[16:24], 0)
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint16(hdr[0:2], optTmpl.TemplateID)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(4+len(optBody)))
		sets = append(sets, hdr...)
		sets = append(sets, optBody...)
		dataRecs++
	}

	out := make([]byte, IPFIXHeaderSize+len(sets))
	binary.BigEndian.PutUint16(out[0:2], VersionIPFIX)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint32(out[4:8], exportTime)
	binary.BigEndian.PutUint32(out[8:12], seq)
	binary.BigEndian.PutUint32(out[12:16], obsDomainID)
	copy(out[IPFIXHeaderSize:], sets)
	return out, dataRecs
}
