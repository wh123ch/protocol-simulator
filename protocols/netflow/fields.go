package netflow

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"protosim/core"
)

func protoName(p uint8) string {
	switch p {
	case 1:
		return "ICMP"
	case 2:
		return "IGMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 41:
		return "IPv6"
	case 47:
		return "GRE"
	case 50:
		return "ESP"
	case 51:
		return "AH"
	case 58:
		return "ICMPv6"
	case 89:
		return "OSPF"
	case 132:
		return "SCTP"
	default:
		return fmt.Sprintf("IP-%d", p)
	}
}

func tcpFlagsString(flags uint8) string {
	if flags == 0 {
		return "-"
	}
	var parts []string
	if flags&0x01 != 0 {
		parts = append(parts, "FIN")
	}
	if flags&0x02 != 0 {
		parts = append(parts, "SYN")
	}
	if flags&0x04 != 0 {
		parts = append(parts, "RST")
	}
	if flags&0x08 != 0 {
		parts = append(parts, "PSH")
	}
	if flags&0x10 != 0 {
		parts = append(parts, "ACK")
	}
	if flags&0x20 != 0 {
		parts = append(parts, "URG")
	}
	if flags&0x40 != 0 {
		parts = append(parts, "ECE")
	}
	if flags&0x80 != 0 {
		parts = append(parts, "CWR")
	}
	return strings.Join(parts, "|")
}

func nf9ScopeTypeName(id uint16) string {
	switch id {
	case 1:
		return "System"
	case 2:
		return "Interface"
	case 3:
		return "LineCard"
	case 4:
		return "Cache"
	case 5:
		return "Template"
	default:
		return fmt.Sprintf("Scope#%d", id)
	}
}

func lookupNF9FieldName(id uint16) string {
	switch id {
	case 1:
		return "IN_BYTES"
	case 2:
		return "IN_PKTS"
	case 3:
		return "FLOWS"
	case 4:
		return "PROTOCOL"
	case 5:
		return "TOS"
	case 6:
		return "TCP_FLAGS"
	case 7:
		return "L4_SRC_PORT"
	case 8:
		return "IPV4_SRC_ADDR"
	case 9:
		return "SRC_MASK"
	case 10:
		return "INPUT_SNMP"
	case 11:
		return "L4_DST_PORT"
	case 12:
		return "IPV4_DST_ADDR"
	case 13:
		return "DST_MASK"
	case 14:
		return "OUTPUT_SNMP"
	case 15:
		return "IPV4_NEXT_HOP"
	case 16:
		return "SRC_AS"
	case 17:
		return "DST_AS"
	case 18:
		return "BGP_IPV4_NEXT_HOP"
	case 19:
		return "MUL_DST_PKTS"
	case 20:
		return "MUL_DST_BYTES"
	case 21:
		return "LAST_SWITCHED"
	case 22:
		return "FIRST_SWITCHED"
	case 23:
		return "OUT_BYTES"
	case 24:
		return "OUT_PKTS"
	case 27:
		return "IPV6_SRC_ADDR"
	case 28:
		return "IPV6_DST_ADDR"
	case 29:
		return "IPV6_SRC_MASK"
	case 30:
		return "IPV6_DST_MASK"
	case 31:
		return "IPV6_FLOW_LABEL"
	case 32:
		return "ICMP_TYPE"
	case 33:
		return "MUL_IGMP_TYPE"
	case 34:
		return "SAMPLING_INTERVAL"
	case 35:
		return "SAMPLING_ALGORITHM"
	case 36:
		return "FLOW_ACTIVE_TIMEOUT"
	case 37:
		return "FLOW_INACTIVE_TIMEOUT"
	case 38:
		return "ENGINE_TYPE"
	case 39:
		return "ENGINE_ID"
	case 40:
		return "TOTAL_BYTES_EXP"
	case 41:
		return "TOTAL_PKTS_EXP"
	case 42:
		return "TOTAL_FLOWS_EXP"
	case 46:
		return "MPLS_TOP_LABEL_TYPE"
	case 47:
		return "MPLS_TOP_LABEL_IP_ADDR"
	case 48:
		return "FLOW_SAMPLER_ID"
	case 49:
		return "FLOW_SAMPLER_MODE"
	case 50:
		return "FLOW_SAMPLER_RANDOM_INTERVAL"
	case 55:
		return "DST_TOS"
	case 56:
		return "SRC_MAC"
	case 57:
		return "DST_MAC"
	case 58:
		return "SRC_VLAN"
	case 59:
		return "DST_VLAN"
	case 60:
		return "IP_PROTOCOL_VERSION"
	case 61:
		return "DIRECTION"
	case 62:
		return "IPV6_NEXT_HOP"
	case 63:
		return "BGP_IPV6_NEXT_HOP"
	case 64:
		return "IPV6_OPTION_HEADERS"
	default:
		if id >= 70 && id <= 79 {
			return fmt.Sprintf("MPLS_LABEL_%d", id-69)
		}
		return fmt.Sprintf("FIELD_%d", id)
	}
}

func lookupIPFIXIEName(enterprise bool, pen uint32, id uint16) string {
	if enterprise {
		if pen == DemoEnterprisePEN {
			switch id {
			case 1:
				return "appName"
			case 2:
				return "appLatencyMs"
			case 3:
				return "tenantId"
			}
		}
		return fmt.Sprintf("PEN(%d).IE(%d)", pen, id)
	}
	switch id {
	case 1:
		return "octetDeltaCount"
	case 2:
		return "packetDeltaCount"
	case 3:
		return "deltaFlowCount"
	case 4:
		return "protocolIdentifier"
	case 5:
		return "ipClassOfService"
	case 6:
		return "tcpControlBits"
	case 7:
		return "sourceTransportPort"
	case 8:
		return "sourceIPv4Address"
	case 9:
		return "sourceIPv4PrefixLength"
	case 10:
		return "ingressInterface"
	case 11:
		return "destinationTransportPort"
	case 12:
		return "destinationIPv4Address"
	case 13:
		return "destinationIPv4PrefixLength"
	case 14:
		return "egressInterface"
	case 15:
		return "ipNextHopIPv4Address"
	case 16:
		return "bgpSourceAsNumber"
	case 17:
		return "bgpDestinationAsNumber"
	case 21:
		return "flowEndSysUpTime"
	case 22:
		return "flowStartSysUpTime"
	case 23:
		return "postOctetDeltaCount"
	case 24:
		return "postPacketDeltaCount"
	case 27:
		return "sourceIPv6Address"
	case 28:
		return "destinationIPv6Address"
	case 32:
		return "icmpTypeCodeIPv4"
	case 56:
		return "sourceMacAddress"
	case 57:
		return "postDestinationMacAddress"
	case 58:
		return "vlanId"
	case 59:
		return "postVlanId"
	case 60:
		return "ipVersion"
	case 61:
		return "flowDirection"
	case 62:
		return "ipNextHopIPv6Address"
	case 130:
		return "exporterIPv4Address"
	case 131:
		return "exporterIPv6Address"
	case 136:
		return "flowEndReason"
	case 143:
		return "meteringProcessId"
	case 144:
		return "exportingProcessId"
	case 145:
		return "templateId"
	case 148:
		return "flowId"
	case 149:
		return "observationDomainId"
	case 150:
		return "flowStartSeconds"
	case 151:
		return "flowEndSeconds"
	case 152:
		return "flowStartMilliseconds"
	case 153:
		return "flowEndMilliseconds"
	case 160:
		return "systemInitTimeMilliseconds"
	case 163:
		return "observedFlowTotalCount"
	case 164:
		return "ignoredPacketTotalCount"
	case 210:
		return "paddingOctets"
	default:
		return fmt.Sprintf("IE_%d", id)
	}
}

func readUintBE(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v
}

func formatFieldValue(spec TemplateFieldSpec, val []byte, isIPFIX bool) string {
	if len(val) == 0 {
		return ""
	}
	if spec.Enterprise && spec.EnterpriseNumber == DemoEnterprisePEN && spec.TypeID == 1 {
		return string(val)
	}
	if spec.Length == IPFIXVarLength {
		printable := true
		for _, c := range val {
			if c < 0x20 || c > 0x7e {
				printable = false
				break
			}
		}
		if printable {
			return string(val)
		}
		return "0x" + strings.ToUpper(hex.EncodeToString(val))
	}
	if isIPFIX && spec.IsScope {
		if spec.TypeID == 130 && len(val) == 4 {
			return net.IP(val).String()
		}
		if spec.TypeID == 131 && len(val) == 16 {
			return net.IP(val).String()
		}
	}
	switch spec.TypeID {
	case 8, 12, 15, 18, 47:
		if len(val) == 4 {
			return net.IP(val).String()
		}
	case 27, 28, 62, 63:
		if len(val) == 16 {
			return net.IP(val).String()
		}
	case 56, 57:
		if len(val) == 6 {
			return net.HardwareAddr(val).String()
		}
	case 4:
		if len(val) == 1 {
			return fmt.Sprintf("%d (%s)", val[0], protoName(val[0]))
		}
	case 6:
		if len(val) == 1 {
			return fmt.Sprintf("0x%02X (%s)", val[0], tcpFlagsString(val[0]))
		}
	case 61:
		if len(val) == 1 {
			if val[0] == 0 {
				return "0 (ingress)"
			}
			if val[0] == 1 {
				return "1 (egress)"
			}
		}
	}
	if len(val) <= 8 {
		return fmt.Sprintf("%d", readUintBE(val))
	}
	return "0x" + strings.ToUpper(hex.EncodeToString(val))
}

func applyFieldToFlow(fr *FlowRecord, spec TemplateFieldSpec, val []byte, isIPFIX bool) {
	if len(val) == 0 {
		return
	}
	if spec.Enterprise {
		fr.Enterprise = true
		if spec.EnterpriseNumber == DemoEnterprisePEN {
			switch spec.TypeID {
			case 1:
				fr.AppName = string(val)
			case 2:
				fr.AppLatencyMs = uint32(readUintBE(val))
			}
		}
		return
	}
	switch spec.TypeID {
	case 1:
		fr.Bytes = readUintBE(val)
	case 2:
		fr.Packets = readUintBE(val)
	case 4:
		if len(val) >= 1 {
			fr.Protocol = val[0]
			fr.ProtocolName = protoName(val[0])
		}
	case 6:
		if len(val) >= 1 {
			fr.TCPFlags = val[0]
			fr.TCPFlagsStr = tcpFlagsString(val[0])
		}
	case 7:
		fr.SrcPort = uint16(readUintBE(val))
	case 8:
		if len(val) == 4 {
			fr.SrcIP = net.IP(val).String()
		}
	case 10:
		fr.InputIf = uint32(readUintBE(val))
	case 11:
		fr.DstPort = uint16(readUintBE(val))
	case 12:
		if len(val) == 4 {
			fr.DstIP = net.IP(val).String()
		}
	case 14:
		fr.OutputIf = uint32(readUintBE(val))
	case 27:
		if len(val) == 16 {
			fr.SrcIP = net.IP(val).String()
		}
	case 28:
		if len(val) == 16 {
			fr.DstIP = net.IP(val).String()
		}
	case 58:
		fr.SrcVLAN = uint16(readUintBE(val))
	case 59:
		fr.DstVLAN = uint16(readUintBE(val))
	case 61:
		if len(val) >= 1 {
			if val[0] == 0 {
				fr.Direction = "ingress"
			} else if val[0] == 1 {
				fr.Direction = "egress"
			} else {
				fr.Direction = fmt.Sprintf("%d", val[0])
			}
		}
	}
	_ = isIPFIX
}

// DecodeRawPacketHeader dissects Ethernet II (optional 802.1Q VLAN), IPv4/IPv6, TCP/UDP/ICMP headers.
func DecodeRawPacketHeader(hdr []byte, headerProto uint32, frameLen, stripped uint32) RawPacketSummary {
	s := RawPacketSummary{
		HeaderProtocol: headerProto,
		FrameLength:    frameLen,
		Stripped:       stripped,
	}
	off := 0
	var ethType uint16
	switch headerProto {
	case SFlowHdrEthernet:
		if len(hdr) < 14 {
			s.Summary = core.Tr("以太网头过短", "Truncated Ethernet header")
			return s
		}
		s.DstMAC = net.HardwareAddr(hdr[0:6]).String()
		s.SrcMAC = net.HardwareAddr(hdr[6:12]).String()
		ethType = binary.BigEndian.Uint16(hdr[12:14])
		off = 14
		if ethType == 0x8100 && len(hdr) >= off+4 {
			tci := binary.BigEndian.Uint16(hdr[off : off+2])
			s.VLAN = tci & 0x0FFF
			ethType = binary.BigEndian.Uint16(hdr[off+2 : off+4])
			off += 4
		}
		s.EtherType = fmt.Sprintf("0x%04X", ethType)
	case SFlowHdrIPv4:
		ethType = 0x0800
		s.EtherType = "0x0800"
	case SFlowHdrIPv6:
		ethType = 0x86DD
		s.EtherType = "0x86DD"
	default:
		s.Summary = fmt.Sprintf(core.Tr("头协议=%d (%dB)", "headerProto=%d (%dB)"), headerProto, len(hdr))
		return s
	}

	if ethType == 0x0800 && len(hdr) >= off+20 {
		ip := hdr[off:]
		ver := ip[0] >> 4
		ihl := int(ip[0]&0x0F) * 4
		if ver == 4 && ihl >= 20 && len(ip) >= ihl {
			s.IPVersion = 4
			s.IPLength = binary.BigEndian.Uint16(ip[2:4])
			s.TTL = ip[8]
			s.Protocol = ip[9]
			s.ProtocolName = protoName(s.Protocol)
			s.SrcIP = net.IP(ip[12:16]).String()
			s.DstIP = net.IP(ip[16:20]).String()
			l4 := ip[ihl:]
			dissectL4(&s, l4)
		}
	} else if ethType == 0x86DD && len(hdr) >= off+40 {
		ip := hdr[off:]
		if ip[0]>>4 == 6 {
			s.IPVersion = 6
			s.IPLength = binary.BigEndian.Uint16(ip[4:6])
			s.Protocol = ip[6]
			s.ProtocolName = protoName(s.Protocol)
			s.TTL = ip[7]
			s.SrcIP = net.IP(ip[8:24]).String()
			s.DstIP = net.IP(ip[24:40]).String()
			l4 := ip[40:]
			dissectL4(&s, l4)
		}
	} else if ethType == 0x0806 {
		s.ProtocolName = "ARP"
	}

	switch {
	case s.SrcIP != "" && s.DstPort > 0:
		if s.TCPFlagsStr != "" && s.TCPFlagsStr != "-" {
			s.Summary = fmt.Sprintf("%s %s:%d -> %s:%d [%s]", s.ProtocolName, s.SrcIP, s.SrcPort, s.DstIP, s.DstPort, s.TCPFlagsStr)
		} else {
			s.Summary = fmt.Sprintf("%s %s:%d -> %s:%d", s.ProtocolName, s.SrcIP, s.SrcPort, s.DstIP, s.DstPort)
		}
	case s.SrcIP != "":
		s.Summary = fmt.Sprintf("%s %s -> %s", s.ProtocolName, s.SrcIP, s.DstIP)
	case s.SrcMAC != "":
		s.Summary = fmt.Sprintf("ETH %s -> %s (%s)", s.SrcMAC, s.DstMAC, s.EtherType)
	default:
		s.Summary = fmt.Sprintf("raw %dB", len(hdr))
	}
	if s.VLAN > 0 {
		s.Summary += fmt.Sprintf(" VLAN=%d", s.VLAN)
	}
	return s
}

func dissectL4(s *RawPacketSummary, l4 []byte) {
	switch s.Protocol {
	case 6: // TCP
		if len(l4) >= 4 {
			s.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			s.DstPort = binary.BigEndian.Uint16(l4[2:4])
		}
		if len(l4) >= 14 {
			s.TCPFlags = l4[13]
			s.TCPFlagsStr = tcpFlagsString(l4[13])
		}
	case 17: // UDP
		if len(l4) >= 4 {
			s.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			s.DstPort = binary.BigEndian.Uint16(l4[2:4])
		}
	case 1, 58: // ICMP / ICMPv6
		if len(l4) >= 2 {
			s.TCPFlagsStr = fmt.Sprintf("type=%d/code=%d", l4[0], l4[1])
		}
	}
}

// DescribeEnvelopeFields builds non-empty FrameLog fields/summary for any decoded or raw packet.
func DescribeEnvelopeFields(raw []byte, env *DecodedFlowEnvelope, hintFormat string, parseErr error) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) == 0 {
		return core.Tr("空报文 (0B)", "Empty packet (0B)"), "EMPTY", []core.FieldDetail{
			{Name: core.Tr("长度", "Length"), Raw: "0", Value: core.Tr("空报文", "Empty packet")},
		}, true
	}

	if parseErr != nil || env == nil {
		verStr := "?"
		if len(raw) >= 4 && hintFormat == FormatSFlow5 {
			verStr = fmt.Sprintf("%d", binary.BigEndian.Uint32(raw[0:4]))
		} else if len(raw) >= 2 {
			verStr = fmt.Sprintf("%d", binary.BigEndian.Uint16(raw[0:2]))
		}
		fc = "MALFORMED"
		if hintFormat != "" {
			fc = strings.ToUpper(hintFormat) + "_ERR"
		}
		errMsg := ""
		if parseErr != nil {
			errMsg = parseErr.Error()
		} else {
			errMsg = core.Tr("未知解析错误", "Unknown decode error")
		}
		fields = []core.FieldDetail{
			{Name: core.Tr("协议提示", "Format Hint"), Raw: hintFormat, Value: strings.ToUpper(hintFormat)},
			{Name: core.Tr("版本字段", "Version"), Raw: verStr, Value: verStr},
			{Name: core.Tr("报文长度", "Length"), Raw: fmt.Sprintf("%d", len(raw)), Value: fmt.Sprintf("%d B", len(raw))},
			{Name: core.Tr("错误信息", "Error"), Raw: "-", Value: errMsg},
		}
		return fmt.Sprintf(core.Tr("解析失败 (%dB): %s", "Decode error (%dB): %s"), len(raw), errMsg), fc, fields, true
	}

	isErr = env.IsError || len(env.MissingTmpls) > 0
	switch env.Format {
	case FormatNetFlow9:
		fc = "NFv9"
		fields = append(fields,
			core.FieldDetail{Name: "Version", Raw: "0x0009", Value: "9 (NetFlow v9)"},
			core.FieldDetail{Name: "Count", Raw: fmt.Sprintf("%d", env.RecordCount), Value: fmt.Sprintf("%d records", env.RecordCount)},
			core.FieldDetail{Name: "SysUptime", Raw: fmt.Sprintf("%d", env.SysUptimeMs), Value: fmt.Sprintf("%d ms", env.SysUptimeMs)},
			core.FieldDetail{Name: "UnixSecs", Raw: fmt.Sprintf("%d", env.ExportTimeSec), Value: fmt.Sprintf("%d", env.ExportTimeSec)},
			core.FieldDetail{Name: "Sequence", Raw: fmt.Sprintf("%d", env.SeqNum), Value: fmt.Sprintf("%d", env.SeqNum)},
			core.FieldDetail{Name: "SourceID", Raw: fmt.Sprintf("%d", env.DomainID), Value: fmt.Sprintf("%d", env.DomainID)},
		)
		appendEnvBodyFields(&fields, env)
		summary = fmt.Sprintf(core.Tr("NFv9 seq=%d src=%d tmpl=%d flow=%d opt=%d miss=%d", "NFv9 seq=%d src=%d tmpl=%d flow=%d opt=%d miss=%d"),
			env.SeqNum, env.DomainID, len(env.Templates), len(env.Flows), len(env.Options), len(env.MissingTmpls))

	case FormatIPFIX:
		fc = "IPFIX"
		fields = append(fields,
			core.FieldDetail{Name: "Version", Raw: "0x000A", Value: "10 (IPFIX RFC 7011)"},
			core.FieldDetail{Name: "Length", Raw: fmt.Sprintf("%d", env.Length), Value: fmt.Sprintf("%d B", env.Length)},
			core.FieldDetail{Name: "ExportTime", Raw: fmt.Sprintf("%d", env.ExportTimeSec), Value: fmt.Sprintf("%d", env.ExportTimeSec)},
			core.FieldDetail{Name: "Sequence", Raw: fmt.Sprintf("%d", env.SeqNum), Value: fmt.Sprintf("%d (data recs=%d)", env.SeqNum, env.DataRecordCount)},
			core.FieldDetail{Name: "ObsDomainID", Raw: fmt.Sprintf("%d", env.DomainID), Value: fmt.Sprintf("%d", env.DomainID)},
		)
		if len(env.WithdrawnIDs) > 0 || env.WithdrawAll || env.WithdrawOptsAll {
			fields = append(fields, core.FieldDetail{
				Name:  core.Tr("模板撤回", "Template Withdrawal"),
				Raw:   fmt.Sprintf("ids=%v", env.WithdrawnIDs),
				Value: fmt.Sprintf("all=%v optsAll=%v ids=%v", env.WithdrawAll, env.WithdrawOptsAll, env.WithdrawnIDs),
			})
		}
		appendEnvBodyFields(&fields, env)
		summary = fmt.Sprintf(core.Tr("IPFIX seq=%d dom=%d len=%d tmpl=%d flow=%d opt=%d miss=%d", "IPFIX seq=%d dom=%d len=%d tmpl=%d flow=%d opt=%d miss=%d"),
			env.SeqNum, env.DomainID, env.Length, len(env.Templates), len(env.Flows), len(env.Options), len(env.MissingTmpls))

	case FormatSFlow5:
		fc = "sFlow5"
		fields = append(fields,
			core.FieldDetail{Name: "Version", Raw: "5", Value: "5 (sFlow v5 XDR)"},
			core.FieldDetail{Name: "AgentAddr", Raw: env.AgentAddr, Value: env.AgentAddr},
			core.FieldDetail{Name: "SubAgentID", Raw: fmt.Sprintf("%d", env.DomainID), Value: fmt.Sprintf("%d", env.DomainID)},
			core.FieldDetail{Name: "Sequence", Raw: fmt.Sprintf("%d", env.SeqNum), Value: fmt.Sprintf("%d", env.SeqNum)},
			core.FieldDetail{Name: "Uptime", Raw: fmt.Sprintf("%d", env.SysUptimeMs), Value: fmt.Sprintf("%d ms", env.SysUptimeMs)},
			core.FieldDetail{Name: "Samples", Raw: fmt.Sprintf("%d", env.RecordCount), Value: fmt.Sprintf("%d", env.RecordCount)},
		)
		appendEnvBodyFields(&fields, env)
		summary = fmt.Sprintf(core.Tr("sFlow v5 agent=%s sub=%d seq=%d flows=%d ctrs=%d", "sFlow v5 agent=%s sub=%d seq=%d flows=%d ctrs=%d"),
			env.AgentAddr, env.DomainID, env.SeqNum, len(env.Flows), len(env.Counters))

	default:
		fc = "UNKNOWN"
		fields = append(fields, core.FieldDetail{Name: core.Tr("报文长度", "Length"), Raw: fmt.Sprintf("%d", len(raw)), Value: fmt.Sprintf("%d B", len(raw))})
		summary = fmt.Sprintf(core.Tr("未知格式 (%dB)", "Unknown format (%dB)"), len(raw))
		isErr = true
	}

	if len(env.Warnings) > 0 {
		for i, w := range env.Warnings {
			if i >= 4 {
				break
			}
			fields = append(fields, core.FieldDetail{Name: core.Tr("告警", "Warning"), Raw: "-", Value: w})
		}
	}
	return summary, fc, fields, isErr
}

func appendEnvBodyFields(fields *[]core.FieldDetail, env *DecodedFlowEnvelope) {
	for i, t := range env.Templates {
		if i >= 4 {
			break
		}
		names := make([]string, 0, len(t.Fields))
		for _, f := range t.Fields {
			if f.Enterprise {
				names = append(names, fmt.Sprintf("%s[PEN=%d,L=%d]", f.Name, f.EnterpriseNumber, f.Length))
			} else {
				names = append(names, fmt.Sprintf("%s(L=%d)", f.Name, f.Length))
			}
		}
		kind := "Template"
		if t.IsOptions {
			kind = fmt.Sprintf("OptionsTmpl(scope=%d)", t.ScopeCount)
		}
		*fields = append(*fields, core.FieldDetail{
			Name:  fmt.Sprintf("%s #%d", kind, t.TemplateID),
			Raw:   fmt.Sprintf("%d fields", len(t.Fields)),
			Value: strings.Join(names, ", "),
		})
	}
	for i, f := range env.Flows {
		if i >= 5 {
			break
		}
		val := fmt.Sprintf("%s %s:%d -> %s:%d (%dB/%dp)", f.ProtocolName, f.SrcIP, f.SrcPort, f.DstIP, f.DstPort, f.Bytes, f.Packets)
		if f.AppName != "" {
			val += fmt.Sprintf(" app=%s(%dms)", f.AppName, f.AppLatencyMs)
		}
		if f.RawSummary != "" && f.SrcIP == "" {
			val = f.RawSummary
		}
		*fields = append(*fields, core.FieldDetail{
			Name:  fmt.Sprintf("Flow[%d]", i+1),
			Raw:   fmt.Sprintf("tmpl=%d", f.TemplateID),
			Value: val,
		})
	}
	for i, o := range env.Options {
		if i >= 3 {
			break
		}
		kvs := make([]string, 0, len(o.Fields))
		for _, kv := range o.Fields {
			kvs = append(kvs, kv.Name+"="+kv.Value)
		}
		*fields = append(*fields, core.FieldDetail{
			Name:  fmt.Sprintf("Options[%d]", i+1),
			Raw:   fmt.Sprintf("tmpl=%d", o.TemplateID),
			Value: strings.Join(kvs, ", "),
		})
	}
	for i, c := range env.Counters {
		if i >= 4 {
			break
		}
		val := fmt.Sprintf("if=%d speed=%dMbps in=%dB/%dp out=%dB/%dp err=%d/%d",
			c.IfIndex, c.IfSpeed/1_000_000, c.InOctets, c.InUcastPkts, c.OutOctets, c.OutUcastPkts, c.InErrors, c.OutErrors)
		if c.HasProcessor {
			val += fmt.Sprintf(" cpu=%.1f%%", c.CPU5sPct)
		}
		*fields = append(*fields, core.FieldDetail{
			Name:  fmt.Sprintf("Counter[%d]", i+1),
			Raw:   fmt.Sprintf("src=%d", c.SourceID),
			Value: val,
		})
	}
	for i, m := range env.MissingTmpls {
		if i >= 4 {
			break
		}
		*fields = append(*fields, core.FieldDetail{
			Name:  core.Tr("缺失模板", "Missing Template"),
			Raw:   fmt.Sprintf("tmpl=%d len=%d", m.TemplateID, m.Length),
			Value: m.Message,
		})
	}
}
