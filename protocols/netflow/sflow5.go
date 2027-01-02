package netflow

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"protosim/core"
)

type xdrReader struct {
	b   []byte
	pos int
}

func (r *xdrReader) left() int { return len(r.b) - r.pos }

func (r *xdrReader) u32() (uint32, error) {
	if r.left() < 4 {
		return 0, fmt.Errorf(core.Tr("XDR uint32 越界 (offset=%d)", "XDR uint32 out of bounds (offset=%d)"), r.pos)
	}
	v := binary.BigEndian.Uint32(r.b[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (r *xdrReader) i32() (int32, error) {
	v, err := r.u32()
	return int32(v), err
}

func (r *xdrReader) u64() (uint64, error) {
	if r.left() < 8 {
		return 0, fmt.Errorf(core.Tr("XDR uint64 越界 (offset=%d)", "XDR uint64 out of bounds (offset=%d)"), r.pos)
	}
	v := binary.BigEndian.Uint64(r.b[r.pos : r.pos+8])
	r.pos += 8
	return v, nil
}

func (r *xdrReader) opaque() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	pad := (4 - (int(n) % 4)) % 4
	if int(n) < 0 || r.left() < int(n)+pad {
		return nil, fmt.Errorf(core.Tr("XDR opaque 越界: len=%d left=%d", "XDR opaque out of bounds: len=%d left=%d"), n, r.left())
	}
	data := r.b[r.pos : r.pos+int(n)]
	r.pos += int(n) + pad
	return data, nil
}

func (r *xdrReader) address() (string, error) {
	at, err := r.u32()
	if err != nil {
		return "", err
	}
	switch at {
	case SFlowAddrUnknown:
		return "0.0.0.0", nil
	case SFlowAddrIPv4:
		if r.left() < 4 {
			return "", errors.New(core.Tr("sFlow IPv4 地址越界", "sFlow IPv4 address truncated"))
		}
		ip := net.IP(r.b[r.pos : r.pos+4]).String()
		r.pos += 4
		return ip, nil
	case SFlowAddrIPv6:
		if r.left() < 16 {
			return "", errors.New(core.Tr("sFlow IPv6 地址越界", "sFlow IPv6 address truncated"))
		}
		ip := net.IP(r.b[r.pos : r.pos+16]).String()
		r.pos += 16
		return ip, nil
	default:
		return "", fmt.Errorf(core.Tr("未知 sFlow 地址类型: %d", "Unknown sFlow address type: %d"), at)
	}
}

type xdrWriter struct {
	b []byte
}

func (w *xdrWriter) u32(v uint32) {
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], v)
	w.b = append(w.b, tmp[:]...)
}

func (w *xdrWriter) i32(v int32) { w.u32(uint32(v)) }

func (w *xdrWriter) u64(v uint64) {
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], v)
	w.b = append(w.b, tmp[:]...)
}

func (w *xdrWriter) opaque(data []byte) {
	w.u32(uint32(len(data)))
	w.b = append(w.b, data...)
	if rem := len(data) % 4; rem != 0 {
		w.b = append(w.b, make([]byte, 4-rem)...)
	}
}

func (w *xdrWriter) address(ipStr string) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		w.u32(SFlowAddrIPv4)
		w.b = append(w.b, 10, 0, 0, 1)
		return
	}
	if v4 := ip.To4(); v4 != nil {
		w.u32(SFlowAddrIPv4)
		w.b = append(w.b, v4...)
		return
	}
	v6 := ip.To16()
	w.u32(SFlowAddrIPv6)
	w.b = append(w.b, v6...)
}

func splitDataFormat(df uint32) (enterprise, format uint32) {
	return df >> 12, df & 0x0FFF
}

// DecodeSFlow5 parses an sFlow v5 XDR datagram (sflow_version_5.txt §5).
func DecodeSFlow5(raw []byte, peer string) (*DecodedFlowEnvelope, error) {
	if len(raw) < 28 {
		return nil, fmt.Errorf(core.Tr("sFlow v5 报文过短: %dB < 28B", "sFlow v5 datagram too short: %dB < 28B"), len(raw))
	}
	r := &xdrReader{b: raw}
	ver, err := r.u32()
	if err != nil {
		return nil, err
	}
	if ver != VersionSFlow5 {
		return nil, fmt.Errorf(core.Tr("sFlow 版本无效: %d (期望 5)", "Invalid sFlow version: %d (expected 5)"), ver)
	}
	agentAddr, err := r.address()
	if err != nil {
		return nil, err
	}
	subAgentID, err := r.u32()
	if err != nil {
		return nil, err
	}
	seqNum, err := r.u32()
	if err != nil {
		return nil, err
	}
	uptime, err := r.u32()
	if err != nil {
		return nil, err
	}
	numSamples, err := r.u32()
	if err != nil {
		return nil, err
	}
	if numSamples > 1024 {
		return nil, fmt.Errorf(core.Tr("sFlow 样本数量异常: %d", "Unreasonable sFlow sample count: %d"), numSamples)
	}

	env := &DecodedFlowEnvelope{
		Format:      FormatSFlow5,
		Version:     ver,
		Length:      len(raw),
		AgentAddr:   agentAddr,
		DomainID:    subAgentID,
		SeqNum:      seqNum,
		SysUptimeMs: uptime,
		RecordCount: int(numSamples),
	}
	nowStr := time.Now().Format("15:04:05.000")

	for i := uint32(0); i < numSamples; i++ {
		st, err := r.u32()
		if err != nil {
			env.Warnings = append(env.Warnings, err.Error())
			env.IsError = true
			break
		}
		sdata, err := r.opaque()
		if err != nil {
			env.Warnings = append(env.Warnings, err.Error())
			env.IsError = true
			break
		}
		ent, sf := splitDataFormat(st)
		if ent != 0 {
			env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("跳过企业 sFlow 样本 (%d,%d)", "Skipped enterprise sFlow sample (%d,%d)"), ent, sf))
			continue
		}
		switch sf {
		case SFlowSampleFlow:
			if fr, err := decodeSFlowSample(sdata, false, nowStr, peer, env); err != nil {
				env.Warnings = append(env.Warnings, err.Error())
				env.IsError = true
			} else if fr != nil {
				env.Flows = append(env.Flows, *fr)
			}
		case SFlowSampleFlowExpanded:
			if fr, err := decodeSFlowSample(sdata, true, nowStr, peer, env); err != nil {
				env.Warnings = append(env.Warnings, err.Error())
				env.IsError = true
			} else if fr != nil {
				env.Flows = append(env.Flows, *fr)
			}
		case SFlowSampleCounter:
			if ctr, err := decodeSFlowCounterSample(sdata, false, nowStr, peer, env); err != nil {
				env.Warnings = append(env.Warnings, err.Error())
				env.IsError = true
			} else if ctr != nil {
				env.Counters = append(env.Counters, *ctr)
			}
		case SFlowSampleCounterExpanded:
			if ctr, err := decodeSFlowCounterSample(sdata, true, nowStr, peer, env); err != nil {
				env.Warnings = append(env.Warnings, err.Error())
				env.IsError = true
			} else if ctr != nil {
				env.Counters = append(env.Counters, *ctr)
			}
		default:
			env.Warnings = append(env.Warnings, fmt.Sprintf(core.Tr("忽略未支持 sFlow 样本格式: %d", "Ignored unsupported sFlow sample format: %d"), sf))
		}
	}
	return env, nil
}

func decodeSFlowSample(data []byte, expanded bool, nowStr, peer string, env *DecodedFlowEnvelope) (*FlowRecord, error) {
	sr := &xdrReader{b: data}
	sampleSeq, err := sr.u32()
	if err != nil {
		return nil, err
	}
	var srcID uint32
	if expanded {
		srcType, err := sr.u32()
		if err != nil {
			return nil, err
		}
		srcIdx, err := sr.u32()
		if err != nil {
			return nil, err
		}
		srcID = (srcType << 24) | (srcIdx & 0x00FFFFFF)
	} else {
		srcID, err = sr.u32()
		if err != nil {
			return nil, err
		}
	}
	samplingRate, err := sr.u32()
	if err != nil {
		return nil, err
	}
	samplePool, err := sr.u32()
	if err != nil {
		return nil, err
	}
	drops, err := sr.u32()
	if err != nil {
		return nil, err
	}
	var inputIf, outputIf uint32
	if expanded {
		if _, err = sr.u32(); err != nil {
			return nil, err
		}
		if inputIf, err = sr.u32(); err != nil {
			return nil, err
		}
		if _, err = sr.u32(); err != nil {
			return nil, err
		}
		if outputIf, err = sr.u32(); err != nil {
			return nil, err
		}
	} else {
		if inputIf, err = sr.u32(); err != nil {
			return nil, err
		}
		if outputIf, err = sr.u32(); err != nil {
			return nil, err
		}
		inputIf &= 0x3FFFFFFF
		outputIf &= 0x3FFFFFFF
	}
	numRecs, err := sr.u32()
	if err != nil {
		return nil, err
	}

	fr := &FlowRecord{
		Time:         nowStr,
		Format:       FormatSFlow5,
		Transport:    TransportUDP,
		Peer:         peer,
		DomainID:     env.DomainID,
		SeqNum:       sampleSeq,
		InputIf:      inputIf,
		OutputIf:     outputIf,
		SamplingRate: samplingRate,
		Packets:      1,
		Fields: []DecodedKV{
			{Name: "agent_address", Value: env.AgentAddr},
			{Name: "source_id", Value: fmt.Sprintf("%d", srcID)},
			{Name: "sampling_rate", Value: fmt.Sprintf("1:%d", samplingRate)},
			{Name: "sample_pool", Value: fmt.Sprintf("%d", samplePool)},
			{Name: "drops", Value: fmt.Sprintf("%d", drops)},
		},
	}

	for j := uint32(0); j < numRecs; j++ {
		rfmt, err := sr.u32()
		if err != nil {
			return fr, err
		}
		rdata, err := sr.opaque()
		if err != nil {
			return fr, err
		}
		ent, ff := splitDataFormat(rfmt)
		if ent != 0 {
			continue
		}
		rr := &xdrReader{b: rdata}
		switch ff {
		case SFlowFlowRawHeader:
			hp, err1 := rr.u32()
			flen, err2 := rr.u32()
			stripped, err3 := rr.u32()
			hdrBytes, err4 := rr.opaque()
			if err1 == nil && err2 == nil && err3 == nil && err4 == nil {
				ps := DecodeRawPacketHeader(hdrBytes, hp, flen, stripped)
				fr.Bytes = uint64(flen)
				fr.RawSummary = ps.Summary
				if ps.SrcIP != "" {
					fr.SrcIP = ps.SrcIP
					fr.DstIP = ps.DstIP
					fr.SrcPort = ps.SrcPort
					fr.DstPort = ps.DstPort
					fr.Protocol = ps.Protocol
					fr.ProtocolName = ps.ProtocolName
					fr.TCPFlags = ps.TCPFlags
					fr.TCPFlagsStr = ps.TCPFlagsStr
				}
				if ps.VLAN > 0 {
					fr.SrcVLAN = ps.VLAN
				}
				fr.Fields = append(fr.Fields,
					DecodedKV{Name: "raw_header.protocol", Value: fmt.Sprintf("%d", hp)},
					DecodedKV{Name: "raw_header.frame_length", Value: fmt.Sprintf("%d", flen)},
					DecodedKV{Name: "raw_header.summary", Value: ps.Summary},
				)
				if ps.SrcMAC != "" {
					fr.Fields = append(fr.Fields,
						DecodedKV{Name: "eth.src_mac", Value: ps.SrcMAC},
						DecodedKV{Name: "eth.dst_mac", Value: ps.DstMAC},
					)
				}
			}
		case SFlowFlowSampledEth:
			if len(rdata) >= 20 {
				l := binary.BigEndian.Uint32(rdata[0:4])
				sm := net.HardwareAddr(rdata[4:10]).String()
				dm := net.HardwareAddr(rdata[10:16]).String()
				et := binary.BigEndian.Uint32(rdata[16:20])
				if fr.Bytes == 0 {
					fr.Bytes = uint64(l)
				}
				fr.Fields = append(fr.Fields, DecodedKV{Name: "sampled_ethernet", Value: fmt.Sprintf("%s -> %s (0x%04X, %dB)", sm, dm, et, l)})
			}
		case SFlowFlowSampledIPv4:
			if len(rdata) >= 32 {
				l := binary.BigEndian.Uint32(rdata[0:4])
				p := uint8(binary.BigEndian.Uint32(rdata[4:8]))
				fr.Bytes = uint64(l)
				fr.Protocol = p
				fr.ProtocolName = protoName(p)
				fr.SrcIP = net.IP(rdata[8:12]).String()
				fr.DstIP = net.IP(rdata[12:16]).String()
				fr.SrcPort = uint16(binary.BigEndian.Uint32(rdata[16:20]))
				fr.DstPort = uint16(binary.BigEndian.Uint32(rdata[20:24]))
				fr.TCPFlags = uint8(binary.BigEndian.Uint32(rdata[24:28]))
				fr.TCPFlagsStr = tcpFlagsString(fr.TCPFlags)
			}
		case SFlowFlowSampledIPv6:
			if len(rdata) >= 56 {
				l := binary.BigEndian.Uint32(rdata[0:4])
				p := uint8(binary.BigEndian.Uint32(rdata[4:8]))
				fr.Bytes = uint64(l)
				fr.Protocol = p
				fr.ProtocolName = protoName(p)
				fr.SrcIP = net.IP(rdata[8:24]).String()
				fr.DstIP = net.IP(rdata[24:40]).String()
				fr.SrcPort = uint16(binary.BigEndian.Uint32(rdata[40:44]))
				fr.DstPort = uint16(binary.BigEndian.Uint32(rdata[44:48]))
				fr.TCPFlags = uint8(binary.BigEndian.Uint32(rdata[48:52]))
				fr.TCPFlagsStr = tcpFlagsString(fr.TCPFlags)
			}
		case SFlowFlowExtendedSwitch:
			if len(rdata) >= 16 {
				sv := uint16(binary.BigEndian.Uint32(rdata[0:4]))
				sp := binary.BigEndian.Uint32(rdata[4:8])
				dv := uint16(binary.BigEndian.Uint32(rdata[8:12]))
				dp := binary.BigEndian.Uint32(rdata[12:16])
				fr.SrcVLAN = sv
				fr.DstVLAN = dv
				fr.Fields = append(fr.Fields, DecodedKV{Name: "extended_switch", Value: fmt.Sprintf("srcVLAN=%d(p=%d) dstVLAN=%d(p=%d)", sv, sp, dv, dp)})
			}
		case SFlowFlowExtendedRouter:
			if nh, err := rr.address(); err == nil {
				sm, err1 := rr.u32()
				dm, err2 := rr.u32()
				if err1 == nil && err2 == nil {
					fr.Fields = append(fr.Fields, DecodedKV{Name: "extended_router", Value: fmt.Sprintf("nexthop=%s srcMask=/%d dstMask=/%d", nh, sm, dm)})
				}
			}
		}
	}
	return fr, nil
}

func decodeSFlowCounterSample(data []byte, expanded bool, nowStr, peer string, env *DecodedFlowEnvelope) (*InterfaceCounter, error) {
	sr := &xdrReader{b: data}
	seq, err := sr.u32()
	if err != nil {
		return nil, err
	}
	var srcID uint32
	if expanded {
		st, err := sr.u32()
		if err != nil {
			return nil, err
		}
		si, err := sr.u32()
		if err != nil {
			return nil, err
		}
		srcID = (st << 24) | (si & 0x00FFFFFF)
	} else {
		srcID, err = sr.u32()
		if err != nil {
			return nil, err
		}
	}
	numRecs, err := sr.u32()
	if err != nil {
		return nil, err
	}
	ctr := &InterfaceCounter{
		Time:       nowStr,
		Peer:       peer,
		AgentAddr:  env.AgentAddr,
		SubAgentID: env.DomainID,
		SourceID:   srcID,
		SeqNum:     seq,
		IfIndex:    srcID & 0x00FFFFFF,
	}

	for j := uint32(0); j < numRecs; j++ {
		cfmt, err := sr.u32()
		if err != nil {
			return ctr, err
		}
		cdata, err := sr.opaque()
		if err != nil {
			return ctr, err
		}
		ent, cf := splitDataFormat(cfmt)
		if ent != 0 {
			continue
		}
		cr := &xdrReader{b: cdata}
		switch cf {
		case SFlowCounterGenericIf:
			if len(cdata) >= 88 {
				ctr.IfIndex, _ = cr.u32()
				ctr.IfType, _ = cr.u32()
				ctr.IfSpeed, _ = cr.u64()
				ctr.IfDirection, _ = cr.u32()
				ctr.IfStatus, _ = cr.u32()
				ctr.AdminUp = ctr.IfStatus&0x01 != 0
				ctr.OperUp = ctr.IfStatus&0x02 != 0
				ctr.InOctets, _ = cr.u64()
				ctr.InUcastPkts, _ = cr.u32()
				ctr.InMulticastPkts, _ = cr.u32()
				ctr.InBroadcastPkts, _ = cr.u32()
				ctr.InDiscards, _ = cr.u32()
				ctr.InErrors, _ = cr.u32()
				ctr.InUnknownProtos, _ = cr.u32()
				ctr.OutOctets, _ = cr.u64()
				ctr.OutUcastPkts, _ = cr.u32()
				ctr.OutMulticastPkts, _ = cr.u32()
				ctr.OutBroadcastPkts, _ = cr.u32()
				ctr.OutDiscards, _ = cr.u32()
				ctr.OutErrors, _ = cr.u32()
				ctr.PromiscuousMode, _ = cr.u32()
			}
		case SFlowCounterEthernet:
			if len(cdata) >= 52 {
				ctr.FCSErrors = binary.BigEndian.Uint32(cdata[4:8])
			}
		case SFlowCounterVLAN:
			if len(cdata) >= 28 {
				ctr.VLANID = binary.BigEndian.Uint32(cdata[0:4])
			}
		case SFlowCounterProcessor:
			if len(cdata) >= 28 {
				c5, _ := cr.i32()
				c1, _ := cr.i32()
				c5m, _ := cr.i32()
				tmem, _ := cr.u64()
				fmem, _ := cr.u64()
				ctr.HasProcessor = true
				ctr.CPU5sPct = float64(c5) / 100.0
				ctr.CPU1mPct = float64(c1) / 100.0
				ctr.CPU5mPct = float64(c5m) / 100.0
				ctr.TotalMemory = tmem
				ctr.FreeMemory = fmem
			}
		}
	}
	ctr.Key = fmt.Sprintf("%s|sub=%d|if=%d", ctr.AgentAddr, ctr.SubAgentID, ctr.IfIndex)
	return ctr, nil
}

// BuildSampledRawPacketHeader builds a realistic Ethernet II (+ optional 802.1Q) + IPv4 + TCP/UDP raw packet header.
func BuildSampledRawPacketHeader(srcMAC, dstMAC string, vlan uint16, srcIP, dstIP string, proto uint8, srcPort, dstPort uint16, tcpFlags uint8, totalFrameLen uint32) []byte {
	sm, err := net.ParseMAC(srcMAC)
	if err != nil || len(sm) != 6 {
		sm = net.HardwareAddr{0x02, 0x00, 0x5E, 0x00, 0x01, 0x10}
	}
	dm, err := net.ParseMAC(dstMAC)
	if err != nil || len(dm) != 6 {
		dm = net.HardwareAddr{0x02, 0x00, 0x5E, 0x00, 0x02, 0x20}
	}
	sip := net.ParseIP(srcIP).To4()
	if sip == nil {
		sip = net.IPv4(192, 0, 2, 10).To4()
	}
	dip := net.ParseIP(dstIP).To4()
	if dip == nil {
		dip = net.IPv4(198, 51, 100, 20).To4()
	}
	if proto == 0 {
		proto = 6
	}
	ethLen := 14
	if vlan > 0 {
		ethLen = 18
	}
	ipLen := uint16(60)
	if totalFrameLen > uint32(ethLen+4+20) && totalFrameLen < 65000 {
		ipLen = uint16(totalFrameLen - uint32(ethLen+4))
	}

	var l4 []byte
	if proto == 6 { // TCP 20B header
		l4 = make([]byte, 20)
		binary.BigEndian.PutUint16(l4[0:2], srcPort)
		binary.BigEndian.PutUint16(l4[2:4], dstPort)
		binary.BigEndian.PutUint32(l4[4:8], 0x10002000)
		l4[12] = 0x50 // 20B header
		l4[13] = tcpFlags
		binary.BigEndian.PutUint16(l4[14:16], 65535)
	} else { // UDP 8B header
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4[0:2], srcPort)
		binary.BigEndian.PutUint16(l4[2:4], dstPort)
		binary.BigEndian.PutUint16(l4[4:6], uint16(8+24))
	}

	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], ipLen)
	ip[8] = 64
	ip[9] = proto
	copy(ip[12:16], sip)
	copy(ip[16:20], dip)
	// IPv4 header checksum
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(ip[10:12], ^uint16(sum))

	out := make([]byte, 0, ethLen+len(ip)+len(l4))
	out = append(out, dm...)
	out = append(out, sm...)
	if vlan > 0 {
		out = append(out, 0x81, 0x00, byte((vlan>>8)&0x0F), byte(vlan))
	}
	out = append(out, 0x08, 0x00)
	out = append(out, ip...)
	out = append(out, l4...)
	return out
}

// BuildSFlow5Datagram encodes an sFlow v5 XDR datagram carrying Flow and/or Counter samples.
func BuildSFlow5Datagram(datagramSeq, flowSeq, counterSeq, uptimeMs uint32, req SFlowSendRequest) []byte {
	agent := req.AgentAddr
	if agent == "" {
		agent = "10.0.0.1"
	}
	srcID := req.SourceID
	if srcID == 0 {
		srcID = req.IfIndex
	}
	if srcID == 0 {
		srcID = 1
	}
	samplingRate := req.SamplingRate
	if samplingRate == 0 {
		samplingRate = 100
	}
	frameLen := req.FrameLength
	if frameLen == 0 {
		frameLen = 1514
	}
	ifIndex := req.IfIndex
	if ifIndex == 0 {
		ifIndex = 1
	}
	ifSpeedMbps := req.IfSpeedMbps
	if ifSpeedMbps == 0 {
		ifSpeedMbps = 1000
	}

	var samples []struct {
		fmt  uint32
		data []byte
	}

	if req.IncludeFlow {
		var sw xdrWriter
		sw.u32(flowSeq)
		if req.Expanded {
			sw.u32(0)
			sw.u32(srcID)
		} else {
			sw.u32(srcID & 0x00FFFFFF)
		}
		sw.u32(samplingRate)
		sw.u32(flowSeq * samplingRate)
		sw.u32(0) // drops
		inIf := req.InputIf
		if inIf == 0 {
			inIf = ifIndex
		}
		outIf := req.OutputIf
		if outIf == 0 {
			outIf = ifIndex + 1
		}
		if req.Expanded {
			sw.u32(0)
			sw.u32(inIf)
			sw.u32(0)
			sw.u32(outIf)
		} else {
			sw.u32(inIf & 0x3FFFFFFF)
			sw.u32(outIf & 0x3FFFFFFF)
		}

		var recs []struct {
			fmt  uint32
			data []byte
		}
		// Raw Packet Header (0,1)
		rawHdr := BuildSampledRawPacketHeader(req.SrcMAC, req.DstMAC, req.VLAN, req.SrcIP, req.DstIP, req.Protocol, req.SrcPort, req.DstPort, req.TCPFlags, frameLen)
		var rw xdrWriter
		rw.u32(SFlowHdrEthernet)
		rw.u32(frameLen)
		rw.u32(4) // stripped FCS
		rw.opaque(rawHdr)
		recs = append(recs, struct {
			fmt  uint32
			data []byte
		}{SFlowFlowRawHeader, rw.b})

		if req.VLAN > 0 {
			var vw xdrWriter
			vw.u32(uint32(req.VLAN))
			vw.u32(0)
			vw.u32(uint32(req.VLAN))
			vw.u32(0)
			recs = append(recs, struct {
				fmt  uint32
				data []byte
			}{SFlowFlowExtendedSwitch, vw.b})
		}

		sw.u32(uint32(len(recs)))
		for _, rec := range recs {
			sw.u32(rec.fmt)
			sw.opaque(rec.data)
		}
		sf := SFlowSampleFlow
		if req.Expanded {
			sf = SFlowSampleFlowExpanded
		}
		samples = append(samples, struct {
			fmt  uint32
			data []byte
		}{sf, sw.b})
	}

	if req.IncludeCounter {
		var cw xdrWriter
		cw.u32(counterSeq)
		if req.Expanded {
			cw.u32(0)
			cw.u32(srcID)
		} else {
			cw.u32(srcID & 0x00FFFFFF)
		}

		var crecs []struct {
			fmt  uint32
			data []byte
		}
		var ifw xdrWriter
		ifw.u32(ifIndex)
		ifw.u32(6) // ethernetCsmacd
		ifw.u64(ifSpeedMbps * 1_000_000)
		ifw.u32(1) // full-duplex
		ifw.u32(3) // admin=up, oper=up
		ifw.u64(req.InOctets)
		ifw.u32(req.InUcastPkts)
		ifw.u32(12)
		ifw.u32(4)
		ifw.u32(0)
		ifw.u32(req.InErrors)
		ifw.u32(0)
		ifw.u64(req.OutOctets)
		ifw.u32(req.OutUcastPkts)
		ifw.u32(8)
		ifw.u32(2)
		ifw.u32(0)
		ifw.u32(req.OutErrors)
		ifw.u32(0)
		crecs = append(crecs, struct {
			fmt  uint32
			data []byte
		}{SFlowCounterGenericIf, ifw.b})

		if req.IncludeProc {
			var pw xdrWriter
			pw.i32(2350) // 23.50%
			pw.i32(2110) // 21.10%
			pw.i32(1980) // 19.80%
			pw.u64(16 * 1024 * 1024 * 1024)
			pw.u64(9 * 1024 * 1024 * 1024)
			crecs = append(crecs, struct {
				fmt  uint32
				data []byte
			}{SFlowCounterProcessor, pw.b})
		}

		cw.u32(uint32(len(crecs)))
		for _, rec := range crecs {
			cw.u32(rec.fmt)
			cw.opaque(rec.data)
		}
		cf := SFlowSampleCounter
		if req.Expanded {
			cf = SFlowSampleCounterExpanded
		}
		samples = append(samples, struct {
			fmt  uint32
			data []byte
		}{cf, cw.b})
	}

	var w xdrWriter
	w.u32(VersionSFlow5)
	w.address(agent)
	w.u32(req.SubAgentID)
	w.u32(datagramSeq)
	w.u32(uptimeMs)
	w.u32(uint32(len(samples)))
	for _, s := range samples {
		w.u32(s.fmt)
		w.opaque(s.data)
	}
	return w.b
}
