package profinetio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"protosim/core"
)

func (s *Server) serveL2(lh core.L2Handle, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		raw, err := lh.ReadPacket()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		if len(raw) == 0 {
			continue
		}
		eth, err := core.DecodeEthFrame(raw)
		if err != nil || eth.EtherType != core.EtherTypePROFINET || len(eth.Payload) < 2 {
			continue
		}
		fid := binary.BigEndian.Uint16(eth.Payload[0:2])
		switch {
		case fid == FrameIDDCPIdentReq || fid == FrameIDDCPGetSet || fid == FrameIDDCPHello:
			s.handleL2DCP(lh, eth)
		case fid == FrameIDPTCPAnn || fid == FrameIDPTCPSync || fid == FrameIDPTCPSyncFU || fid == FrameIDPTCPDelay || fid == FrameIDPTCPFollow:
			s.gov.IncRx(len(raw))
			s.host.Log(core.FrameLog{
				Direction: core.DirRX, Peer: core.FormatMAC(eth.Src), FC: "L2-PTCP",
				Summary: fmt.Sprintf("PN-PTCP FrameID=0x%04X (%s)", fid, core.FormatMAC(eth.Src)),
				RawHex:  formatHex(raw), Fields: DescribePTCPL2Fields(eth, eth.Payload),
			})
		case (fid >= 0x8000 && fid <= 0xFBFF):
			s.handleL2RT(lh, eth)
		}
	}
}

func (s *Server) handleL2DCP(lh core.L2Handle, eth core.EthFrame) {
	req, err := DecodeDCPFrame(eth.Payload)
	if err != nil {
		s.gov.IncError()
		return
	}
	if req.ServiceType != DCPSvcTypeReq {
		return // ignore responses/loopbacks
	}
	s.gov.IncRx(len(eth.Payload))
	s.host.Log(core.FrameLog{
		Direction: core.DirRX, Peer: core.FormatMAC(eth.Src), FC: "L2-DCP",
		Summary: fmt.Sprintf("PN-DCP FrameID=0x%04X Svc=%d Xid=0x%08X", req.FrameID, req.ServiceID, req.Xid),
		RawHex:  formatHex(eth.Payload), Fields: DescribeDCPL2Fields(eth, req),
	})

	s.mu.Lock()
	cfg := s.cfg
	myMAC := s.l2SrcMAC
	s.mu.Unlock()

	var resp *DCPFrame
	switch req.ServiceID {
	case DCPSvcIdentify:
		match := false
		for _, b := range req.Blocks {
			if b.Option == DCPOptAll && b.Suboption == DCPSubAll {
				match = true
				break
			}
			if b.Option == DCPOptDevice && b.Suboption == DCPSubDevName && strings.EqualFold(string(b.Data), cfg.StationName) {
				match = true
				break
			}
		}
		if match {
			resp = &DCPFrame{
				FrameID:     FrameIDDCPIdentRes,
				ServiceID:   DCPSvcIdentify,
				ServiceType: DCPSvcTypeResOK,
				Xid:         req.Xid,
				Blocks:      BuildDCPDeviceBlocks(cfg, true),
			}
		}

	case DCPSvcGet:
		var outBlocks []DCPBlock
		all := BuildDCPDeviceBlocks(cfg, true)
		for _, rb := range req.Blocks {
			for _, ab := range all {
				if ab.Option == rb.Option && ab.Suboption == rb.Suboption {
					outBlocks = append(outBlocks, ab)
				}
			}
		}
		resp = &DCPFrame{
			FrameID:     FrameIDDCPGetSet,
			ServiceID:   DCPSvcGet,
			ServiceType: DCPSvcTypeResOK,
			Xid:         req.Xid,
			Blocks:      outBlocks,
		}

	case DCPSvcSet:
		var ackBlocks []DCPBlock
		s.mu.Lock()
		for _, b := range req.Blocks {
			d := b.Data
			if len(d) >= 2 {
				d = d[2:] // skip BlockQualifier
			}
			errCode := byte(0x00)
			switch {
			case b.Option == DCPOptDevice && b.Suboption == DCPSubDevName && len(d) > 0:
				s.cfg.StationName = string(d)
			case b.Option == DCPOptIP && b.Suboption == DCPSubIPParam && len(d) >= 12:
				s.cfg.L2IP = net.IPv4(d[0], d[1], d[2], d[3]).String()
				s.cfg.L2Mask = net.IPv4(d[4], d[5], d[6], d[7]).String()
				s.cfg.L2GW = net.IPv4(d[8], d[9], d[10], d[11]).String()
			case b.Option == DCPOptControl && b.Suboption == DCPSubCtrlSig:
				// LED Signal Flash acknowledged
			case b.Option == DCPOptControl && b.Suboption == DCPSubCtrlReset:
				s.cfg.StationName = "protosim-pnio-dev1"
			case b.Option == DCPOptControl && (b.Suboption == DCPSubCtrlStart || b.Suboption == DCPSubCtrlEnd):
				continue
			default:
				errCode = 0x01 // Option not supported
			}
			ackBlocks = append(ackBlocks, DCPBlock{
				Option:    DCPOptControl,
				Suboption: DCPSubCtrlResp,
				Data:      []byte{b.Option, b.Suboption, errCode},
			})
		}
		s.mu.Unlock()
		resp = &DCPFrame{
			FrameID:     FrameIDDCPGetSet,
			ServiceID:   DCPSvcSet,
			ServiceType: DCPSvcTypeResOK,
			Xid:         req.Xid,
			Blocks:      ackBlocks,
		}
	}

	if resp == nil {
		return
	}
	payload := EncodeDCPFrame(*resp)
	frame := core.EncodeEthFrame(eth.Src, myMAC, core.EtherTypePROFINET, payload)
	if err := lh.SendPacket(frame); err == nil {
		s.gov.IncTx(len(frame))
		re, _ := core.DecodeEthFrame(frame)
		s.host.Log(core.FrameLog{
			Direction: core.DirTX, Peer: core.FormatMAC(eth.Src), FC: "L2-DCP",
			Summary: fmt.Sprintf(core.Tr("PN-DCP 应答 FrameID=0x%04X Svc=%d", "PN-DCP reply FrameID=0x%04X Svc=%d"), resp.FrameID, resp.ServiceID),
			RawHex:  formatHex(payload), Fields: DescribeDCPL2Fields(re, *resp),
		})
	}
}

func (s *Server) handleL2RT(lh core.L2Handle, eth core.EthFrame) {
	rt, err := decodeRTUDPFrame(eth.Payload)
	if err != nil {
		return
	}
	// Filter out our own replied ProviderState=Run frames only when src==myMAC
	s.mu.RLock()
	myMAC := s.l2SrcMAC
	s.mu.RUnlock()
	if eth.Src == myMAC {
		return
	}
	s.gov.IncRx(len(eth.Payload))
	s.rtFrames.Add(1)
	s.host.Log(core.FrameLog{
		Direction: core.DirRX, Peer: core.FormatMAC(eth.Src), FC: "L2-RT",
		Summary: fmt.Sprintf("L2 RT Class 1 FrameID=0x%04X Cycle=%d CSDU=%dB", rt.FrameID, rt.CycleCounter, len(rt.CSDU)),
		RawHex:  formatHex(eth.Payload), Fields: DescribeRTUDPFields(rt),
	})

	s.mu.Lock()
	var inCSDU []byte
	for _, sl := range s.orderedSlotsLocked() {
		if len(sl.InputHex) > 0 {
			if b, err := parseHexBytes(sl.InputHex); err == nil {
				inCSDU = append(inCSDU, b...)
				inCSDU = append(inCSDU, sl.IOPS)
			}
		}
	}
	if len(inCSDU) == 0 {
		inCSDU = []byte{0x00, 0x80}
	}
	// IEC 61158 RTC1 minimum C_SDU is 40B so Ethernet padding never shifts APDUStatus off the tail.
	if len(inCSDU) < 40 {
		padded := make([]byte, 40)
		copy(padded, inCSDU)
		inCSDU = padded
	}
	s.mu.Unlock()

	resp := RTUDPFrame{
		FrameID:        rt.FrameID + 1,
		CSDU:           inCSDU,
		CycleCounter:   uint16(s.cycle.Add(1)),
		DataStatus:     DataStatusGood,
		TransferStatus: 0x00,
	}
	payload := encodeRTUDPFrame(resp)
	frame := core.EncodeEthVLANFrame(eth.Src, myMAC, 6, 0, core.EtherTypePROFINET, payload)
	if err := lh.SendPacket(frame); err == nil {
		s.gov.IncTx(len(frame))
		s.host.Log(core.FrameLog{
			Direction: core.DirTX, Peer: core.FormatMAC(eth.Src), FC: "L2-RT",
			Summary: fmt.Sprintf(core.Tr("L2 RT Class 1 应答 FrameID=0x%04X Cycle=%d", "L2 RT Class 1 reply FrameID=0x%04X Cycle=%d"), resp.FrameID, resp.CycleCounter),
			RawHex:  formatHex(payload), Fields: DescribeRTUDPFields(resp),
		})
	}
}

// SendDCPHello broadcasts a PN-DCP Hello frame (0xFEFC -> 01:0E:CF:00:00:01).
func (s *Server) SendDCPHello() error {
	s.mu.RLock()
	lh := s.l2
	cfg := s.cfg
	myMAC := s.l2SrcMAC
	s.mu.RUnlock()
	if lh == nil {
		return errors.New(core.Tr("未启用 Npcap L2 通道", "Npcap L2 channel is not enabled"))
	}
	f := DCPFrame{
		FrameID:     FrameIDDCPHello,
		ServiceID:   DCPSvcHello,
		ServiceType: DCPSvcTypeReq,
		Xid:         uint32(time.Now().UnixNano()),
		Blocks:      BuildDCPDeviceBlocks(cfg, true),
	}
	payload := EncodeDCPFrame(f)
	frame := core.EncodeEthFrame(core.PNMCastHello, myMAC, core.EtherTypePROFINET, payload)
	if err := lh.SendPacket(frame); err != nil {
		return err
	}
	re, _ := core.DecodeEthFrame(frame)
	s.gov.IncTx(len(frame))
	s.host.Log(core.FrameLog{
		Direction: core.DirTX, Peer: core.FormatMAC(core.PNMCastHello), FC: "L2-DCP-HELLO",
		Summary: fmt.Sprintf("PN-DCP Hello (%s)", cfg.StationName),
		RawHex:  formatHex(payload), Fields: DescribeDCPL2Fields(re, f),
	})
	return nil
}

// DCPIdentify broadcasts PN-DCP Identify Req (0xFEFE) over Npcap L2 and gathers replies.
func (c *Client) DCPIdentify(stationName string, timeoutMs int) ([]DCPDeviceInfo, error) {
	cfg := c.GetConfig()
	if strings.TrimSpace(cfg.L2Adapter) == "" {
		return nil, errors.New(core.Tr("请先在连接配置中选择 Npcap 以太网网卡", "Select an Npcap Ethernet adapter in connection config first"))
	}
	srcMAC, _ := core.ParseMAC(cfg.L2MAC)
	if timeoutMs <= 0 {
		timeoutMs = 1000
	}
	lh, err := core.OpenL2(cfg.L2Adapter, 1600, true, 50, "ether proto 0x8892")
	if err != nil {
		return nil, err
	}
	defer func() { _ = lh.Close() }()

	xid := uint32(time.Now().UnixNano() & 0xFFFFFFFF)
	req := BuildDCPIdentifyReq(xid, stationName)
	payload := EncodeDCPFrame(req)
	frame := core.EncodeEthFrame(core.PNMCastIdentify, srcMAC, core.EtherTypePROFINET, payload)
	if err := lh.SendPacket(frame); err != nil {
		return nil, err
	}
	re, _ := core.DecodeEthFrame(frame)
	c.host.Log(core.FrameLog{
		Direction: core.DirTX, Peer: core.FormatMAC(core.PNMCastIdentify), FC: "L2-DCP",
		Summary: fmt.Sprintf("PN-DCP Identify Req Xid=0x%08X", xid),
		RawHex:  formatHex(payload), Fields: DescribeDCPL2Fields(re, req),
	})

	deadline := time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)
	seen := map[string]bool{}
	var found []DCPDeviceInfo
	for time.Now().Before(deadline) {
		raw, rerr := lh.ReadPacket()
		if rerr != nil {
			break
		}
		if len(raw) == 0 {
			continue
		}
		eth, derr := core.DecodeEthFrame(raw)
		if derr != nil || eth.EtherType != core.EtherTypePROFINET {
			continue
		}
		df, derr := DecodeDCPFrame(eth.Payload)
		if derr != nil || df.FrameID != FrameIDDCPIdentRes || df.ServiceType != DCPSvcTypeResOK || df.Xid != xid {
			continue
		}
		info := ParseDCPDeviceInfo(eth.Src, df)
		c.host.Log(core.FrameLog{
			Direction: core.DirRX, Peer: info.MAC, FC: "L2-DCP",
			Summary: fmt.Sprintf("PN-DCP Identify Res: %s (%s)", info.StationName, info.IP),
			RawHex:  formatHex(eth.Payload), Fields: DescribeDCPL2Fields(eth, df),
		})
		if !seen[info.MAC] {
			seen[info.MAC] = true
			found = append(found, info)
		}
	}
	return found, nil
}

// DCPSet sends a unicast PN-DCP SET request (NameOfStation, IP suite, or Signal LED flash).
func (c *Client) DCPSet(dstMACStr, stationName, ip, mask, gw string, signalFlash bool) (map[string]any, error) {
	cfg := c.GetConfig()
	if strings.TrimSpace(cfg.L2Adapter) == "" {
		return nil, errors.New(core.Tr("请先选择 Npcap 网卡", "Select an Npcap adapter first"))
	}
	dstMAC, err := core.ParseMAC(dstMACStr)
	if err != nil {
		return nil, err
	}
	srcMAC, _ := core.ParseMAC(cfg.L2MAC)
	var blocks []DCPBlock
	if strings.TrimSpace(stationName) != "" {
		blocks = append(blocks, DCPBlock{Option: DCPOptDevice, Suboption: DCPSubDevName, Data: append([]byte{0x00, 0x01}, []byte(strings.TrimSpace(stationName))...)})
	}
	if ip4, m4, g4 := net.ParseIP(ip).To4(), net.ParseIP(mask).To4(), net.ParseIP(gw).To4(); ip4 != nil && m4 != nil && g4 != nil {
		d := make([]byte, 14)
		d[0], d[1] = 0x00, 0x01 // permanent
		copy(d[2:6], ip4)
		copy(d[6:10], m4)
		copy(d[10:14], g4)
		blocks = append(blocks, DCPBlock{Option: DCPOptIP, Suboption: DCPSubIPParam, Data: d})
	}
	if signalFlash {
		blocks = append(blocks, DCPBlock{Option: DCPOptControl, Suboption: DCPSubCtrlSig, Data: []byte{0x00, 0x00, 0x01, 0x00}})
	}
	if len(blocks) == 0 {
		return nil, errors.New(core.Tr("未指定任何要设置的 DCP 块", "No DCP blocks specified to set"))
	}
	lh, err := core.OpenL2(cfg.L2Adapter, 1600, true, 50, "ether proto 0x8892")
	if err != nil {
		return nil, err
	}
	defer func() { _ = lh.Close() }()

	xid := uint32(time.Now().UnixNano() & 0xFFFFFFFF)
	req := DCPFrame{FrameID: FrameIDDCPGetSet, ServiceID: DCPSvcSet, ServiceType: DCPSvcTypeReq, Xid: xid, Blocks: blocks}
	payload := EncodeDCPFrame(req)
	frame := core.EncodeEthFrame(dstMAC, srcMAC, core.EtherTypePROFINET, payload)
	if err := lh.SendPacket(frame); err != nil {
		return nil, err
	}
	re, _ := core.DecodeEthFrame(frame)
	c.host.Log(core.FrameLog{
		Direction: core.DirTX, Peer: core.FormatMAC(dstMAC), FC: "L2-DCP-SET",
		Summary: fmt.Sprintf("PN-DCP SET → %s", core.FormatMAC(dstMAC)),
		RawHex:  formatHex(payload), Fields: DescribeDCPL2Fields(re, req),
	})
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		raw, _ := lh.ReadPacket()
		if len(raw) == 0 {
			continue
		}
		eth, derr := core.DecodeEthFrame(raw)
		if derr != nil || eth.EtherType != core.EtherTypePROFINET {
			continue
		}
		df, derr := DecodeDCPFrame(eth.Payload)
		if derr != nil || df.FrameID != FrameIDDCPGetSet || df.ServiceType != DCPSvcTypeResOK || df.Xid != xid {
			continue
		}
		c.host.Log(core.FrameLog{
			Direction: core.DirRX, Peer: core.FormatMAC(eth.Src), FC: "L2-DCP-SET",
			Summary: fmt.Sprintf(core.Tr("PN-DCP SET 应答 OK (%d blocks)", "PN-DCP SET reply OK (%d blocks)"), len(df.Blocks)),
			RawHex:  formatHex(eth.Payload), Fields: DescribeDCPL2Fields(eth, df),
		})
		return map[string]any{"ok": true, "blocks": len(df.Blocks)}, nil
	}
	return nil, errors.New(core.Tr("等待 PN-DCP SET 应答超时", "Timed out waiting for PN-DCP SET reply"))
}

// L2RTExchange sends a raw Ethernet II / 802.1Q PROFINET RT Class 1 frame (0x8892).
func (c *Client) L2RTExchange(dstMACStr string, frameID uint16, outputHex string) (map[string]any, error) {
	cfg := c.GetConfig()
	if strings.TrimSpace(cfg.L2Adapter) == "" {
		return nil, errors.New(core.Tr("请先选择 Npcap 网卡", "Select an Npcap adapter first"))
	}
	dstMAC, err := core.ParseMAC(dstMACStr)
	if err != nil {
		return nil, err
	}
	srcMAC, _ := core.ParseMAC(cfg.L2MAC)
	outB, err := parseHexBytes(outputHex)
	if err != nil {
		return nil, err
	}
	if frameID == 0 {
		frameID = 0xC000
	}
	lh, err := core.OpenL2(cfg.L2Adapter, 1600, true, 50, "ether proto 0x8892")
	if err != nil {
		return nil, err
	}
	defer func() { _ = lh.Close() }()

	csdu := append(outB, 0x80)
	// Pad C_SDU to IEC 61158 RTC1 40B minimum so 60B Ethernet min frame never appends after APDUStatus.
	if len(csdu) < 40 {
		padded := make([]byte, 40)
		copy(padded, csdu)
		csdu = padded
	}
	rt := RTUDPFrame{
		FrameID:        frameID,
		CSDU:           csdu,
		CycleCounter:   uint16(c.rtCycle.Add(1)),
		DataStatus:     DataStatusGood,
		TransferStatus: 0x00,
	}
	payload := encodeRTUDPFrame(rt)
	frame := core.EncodeEthVLANFrame(dstMAC, srcMAC, 6, 0, core.EtherTypePROFINET, payload)
	if err := lh.SendPacket(frame); err != nil {
		return nil, err
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX, Peer: core.FormatMAC(dstMAC), FC: "L2-RT",
		Summary: fmt.Sprintf("L2 RT Class 1 FrameID=0x%04X Cycle=%d", rt.FrameID, rt.CycleCounter),
		RawHex:  formatHex(payload), Fields: DescribeRTUDPFields(rt),
	})
	deadline := time.Now().Add(1000 * time.Millisecond)
	for time.Now().Before(deadline) {
		raw, _ := lh.ReadPacket()
		if len(raw) == 0 {
			continue
		}
		eth, derr := core.DecodeEthFrame(raw)
		if derr != nil || eth.EtherType != core.EtherTypePROFINET {
			continue
		}
		r, derr := decodeRTUDPFrame(eth.Payload)
		if derr != nil || r.FrameID == frameID {
			continue
		}
		c.host.Log(core.FrameLog{
			Direction: core.DirRX, Peer: core.FormatMAC(eth.Src), FC: "L2-RT",
			Summary: fmt.Sprintf(core.Tr("L2 RT 应答 FrameID=0x%04X CSDU=%dB", "L2 RT reply FrameID=0x%04X CSDU=%dB"), r.FrameID, len(r.CSDU)),
			RawHex:  formatHex(eth.Payload), Fields: DescribeRTUDPFields(r),
		})
		return map[string]any{"frameId": fmt.Sprintf("0x%04X", r.FrameID), "csduHex": formatHex(r.CSDU), "cycle": r.CycleCounter}, nil
	}
	return map[string]any{"sent": true, "note": core.Tr("已发送 L2 RT 帧（超时未收到回包）", "L2 RT frame sent (timed out waiting for reply)")}, nil
}

// L2PTCPAnnounce sends a basic PTCP Announce frame over 0x8892 (no hardware ns timestamp).
func (c *Client) L2PTCPAnnounce() error {
	cfg := c.GetConfig()
	if strings.TrimSpace(cfg.L2Adapter) == "" {
		return errors.New(core.Tr("请先选择 Npcap 网卡", "Select an Npcap adapter first"))
	}
	srcMAC, _ := core.ParseMAC(cfg.L2MAC)
	lh, err := core.OpenL2(cfg.L2Adapter, 1600, false, 50, "")
	if err != nil {
		return err
	}
	defer func() { _ = lh.Close() }()
	var sub [16]byte
	payload := EncodePTCPAnnounce(1, sub)
	frame := core.EncodeEthFrame(core.PNMCastPTCPSync, srcMAC, core.EtherTypePROFINET, payload)
	if err := lh.SendPacket(frame); err != nil {
		return err
	}
	re, _ := core.DecodeEthFrame(frame)
	c.host.Log(core.FrameLog{
		Direction: core.DirTX, Peer: core.FormatMAC(core.PNMCastPTCPSync), FC: "L2-PTCP",
		Summary: core.Tr("PN-PTCP Announce (软件模式)", "PN-PTCP Announce (software mode)"),
		RawHex:  formatHex(payload), Fields: DescribePTCPL2Fields(re, payload),
	})
	return nil
}
