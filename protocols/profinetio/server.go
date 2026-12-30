package profinetio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type arEntry struct {
	ARUUID      string `json:"arUuid"`
	SessionKey  uint16 `json:"sessionKey"`
	StationName string `json:"stationName"`
	RemoteAddr  string `json:"remoteAddr"`
	RTAddr      string `json:"rtAddr"`
	State       string `json:"state"`
	ConnectedAt string `json:"connectedAt"`
}

type ServerStats struct {
	core.ServerGovStats
	ActiveARs int    `json:"activeARs"`
	Requests  uint64 `json:"requests"`
	Reads     uint64 `json:"reads"`
	Writes    uint64 `json:"writes"`
	RTFrames  uint64 `json:"rtFrames"`
	Alarms    int    `json:"alarms"`
	Errors    uint64 `json:"errors"`
}

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	conn       *net.UDPConn
	rtConn     *net.UDPConn
	l2         core.L2Handle
	l2SrcMAC   [6]byte
	stopCh     chan struct{}
	listenAddr string
	rtAddr     string

	ars     map[[16]byte]*arEntry
	slots   map[string]*SlotConfig
	records map[string]*RecordConfig
	alarms  []AlarmEntry
	rtPeers []*net.UDPAddr

	alarmSeq atomic.Uint32
	cycle    atomic.Uint32
	requests atomic.Uint64
	reads    atomic.Uint64
	writes   atomic.Uint64
	rtFrames atomic.Uint64
	errCount atomic.Uint64
	simTick  uint64
	simCur   map[string]float64
	wg       sync.WaitGroup
}

func slotKey(api uint32, slot, sub uint16) string {
	return fmt.Sprintf("%d:%d:%d", api, slot, sub)
}

func recKey(api uint32, slot, sub, idx uint16) string {
	return fmt.Sprintf("%d:%d:%d:%04X", api, slot, sub, idx)
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:    host,
		gov:     core.NewServerGov(cfg.Governance),
		cfg:     cfg,
		ars:     make(map[[16]byte]*arEntry),
		slots:   make(map[string]*SlotConfig),
		records: make(map[string]*RecordConfig),
		simCur:  make(map[string]float64),
	}
	s.loadStateLocked(s.cfg)
	return s
}

func (s *Server) loadStateLocked(cfg ServerConfig) {
	s.slots = make(map[string]*SlotConfig, len(cfg.Slots))
	for _, sl := range cfg.Slots {
		cp := sl
		s.slots[slotKey(cp.API, cp.Slot, cp.Subslot)] = &cp
	}
	s.records = make(map[string]*RecordConfig, len(cfg.Records))
	for _, r := range cfg.Records {
		cp := r
		s.records[recKey(cp.API, cp.Slot, cp.Subslot, cp.Index)] = &cp
	}
}

func (s *Server) orderedSlotsLocked() []*SlotConfig {
	out := make([]*SlotConfig, 0, len(s.slots))
	for _, sl := range s.slots {
		out = append(out, sl)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].API != out[j].API {
			return out[i].API < out[j].API
		}
		if out[i].Slot != out[j].Slot {
			return out[i].Slot < out[j].Slot
		}
		return out[i].Subslot < out[j].Subslot
	})
	return out
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	cp.Slots = append([]SlotConfig(nil), s.cfg.Slots...)
	cp.Records = append([]RecordConfig(nil), s.cfg.Records...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cfg
	s.loadStateLocked(cfg)
	s.mu.Unlock()
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.requests.Store(0)
	s.reads.Store(0)
	s.writes.Store(0)
	s.rtFrames.Store(0)
	s.errCount.Store(0)
}

func (s *Server) ListenAddr() string   { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) RTListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.rtAddr }

func (s *Server) ListARs() []arEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]arEntry, 0, len(s.ars))
	for _, a := range s.ars {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ARUUID < out[j].ARUUID })
	return out
}

func (s *Server) ListSlots() []SlotConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ordered := s.orderedSlotsLocked()
	out := make([]SlotConfig, len(ordered))
	for i, sl := range ordered {
		out[i] = *sl
	}
	return out
}

func (s *Server) ListRecords() []RecordConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]RecordConfig, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Slot != out[j].Slot {
			return out[i].Slot < out[j].Slot
		}
		return out[i].Index < out[j].Index
	})
	return out
}

func (s *Server) Stats() ServerStats {
	gst, _ := s.gov.Snapshot(true)
	s.mu.RLock()
	nAR := len(s.ars)
	nAl := len(s.alarms)
	s.mu.RUnlock()
	return ServerStats{
		ServerGovStats: gst,
		ActiveARs:      nAR,
		Requests:       s.requests.Load(),
		Reads:          s.reads.Load(),
		Writes:         s.writes.Load(),
		RTFrames:       s.rtFrames.Load(),
		Alarms:         nAl,
		Errors:         s.errCount.Load(),
	}
}

func (s *Server) Conns() []core.ConnInfo {
	_, list := s.gov.Snapshot(true)
	return list
}

func (s *Server) UpdateSlotInput(api uint32, slot, sub uint16, inputHex string, iops uint8) error {
	if _, err := parseHexBytes(inputHex); err != nil {
		return err
	}
	s.mu.Lock()
	sl, ok := s.slots[slotKey(api, slot, sub)]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("Slot %d/%d 不存在", "Slot %d/%d does not exist"), slot, sub)
	}
	sl.InputHex = strings.ToUpper(strings.TrimSpace(inputHex))
	if iops != 0 {
		sl.IOPS = iops
	}
	s.mu.Unlock()
	s.host.Emit("pnio:slots", s.ListSlots())
	return nil
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("PROFINET-IO 服务端已在运行中", "PROFINET-IO server is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.loadStateLocked(cfg)
	s.ars = make(map[[16]byte]*arEntry)
	s.rtPeers = nil
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	rtAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.RTPort)))
	if err != nil {
		_ = conn.Close()
		s.mu.Unlock()
		return err
	}
	rtConn, err := net.ListenUDP("udp", rtAddr)
	if err != nil {
		_ = conn.Close()
		s.mu.Unlock()
		return err
	}
	s.conn = conn
	s.rtConn = rtConn
	s.l2 = nil
	s.l2SrcMAC = [6]byte{}
	s.stopCh = make(chan struct{})
	s.listenAddr = conn.LocalAddr().String()
	s.rtAddr = rtConn.LocalAddr().String()
	s.running = true
	s.gov.MarkStarted()
	stopCh := s.stopCh
	extraWG := 0
	if cfg.EnableL2 && strings.TrimSpace(cfg.L2Adapter) != "" {
		lh, lerr := core.OpenL2(cfg.L2Adapter, 1600, true, 50, "ether proto 0x8892")
		if lerr != nil {
			s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "WARN", Summary: fmt.Sprintf(core.Tr("开启 PROFINET L2 (0x8892) 失败: %v", "Failed to open PROFINET L2 (0x8892): %v"), lerr), IsError: true})
		} else {
			s.l2 = lh
			if m, merr := core.ParseMAC(cfg.L2MAC); merr == nil {
				s.l2SrcMAC = m
			}
			extraWG = 1
			s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "L2", Summary: fmt.Sprintf(core.Tr("已启动 PROFINET L2 0x8892 (DCP/RT Class 1/PTCP): %s MAC=%s", "Started PROFINET L2 0x8892 (DCP/RT Class 1/PTCP): %s MAC=%s"), cfg.L2Adapter, core.FormatMAC(s.l2SrcMAC))})
		}
	}
	l2Handle := s.l2
	s.mu.Unlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "START",
		Summary:   fmt.Sprintf(core.Tr("PROFINET-IO 服务端已启动: DCE/RPC UDP %s, RT_CLASS_UDP/RTA UDP %s", "PROFINET-IO server started: DCE/RPC UDP %s, RT_CLASS_UDP/RTA UDP %s"), s.listenAddr, s.rtAddr),
	})
	s.wg.Add(3 + extraWG)
	go s.serveDCERPC(conn)
	go s.serveRT(rtConn)
	go s.simLoop(stopCh)
	if l2Handle != nil {
		go s.serveL2(l2Handle, stopCh)
	}
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	conn, rtConn := s.conn, s.rtConn
	l2 := s.l2
	s.conn, s.rtConn, s.l2 = nil, nil, nil
	s.ars = make(map[[16]byte]*arEntry)
	s.rtPeers = nil
	s.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if rtConn != nil {
		_ = rtConn.Close()
	}
	if l2 != nil {
		_ = l2.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("PROFINET-IO 服务端已停止", "PROFINET-IO server stopped")})
	return nil
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	last := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			rules := s.gov.GetConfig().SimRules
			if len(rules) == 0 {
				continue
			}
			changed := false
			s.mu.Lock()
			s.simTick++
			tick := s.simTick
			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				if l, ok := last[r.ID]; ok && now.Sub(l) < time.Duration(r.IntervalMs)*time.Millisecond {
					continue
				}
				last[r.ID] = now
				// target format: "slot:subslot" e.g. "1:1" or "3:1"
				for _, sl := range s.slots {
					key := fmt.Sprintf("%d:%d", sl.Slot, sl.Subslot)
					if r.Target == "" || r.Target == "*" || r.Target == key || strings.EqualFold(r.Target, sl.Name) {
						next := core.EvalSimValue(r, s.simCur[key], tick)
						s.simCur[key] = next
						raw, _ := parseHexBytes(sl.InputHex)
						if len(raw) == 0 {
							raw = []byte{byte(int(next) & 0xFF)}
						} else if len(raw) == 1 {
							raw[0] = byte(int(next) & 0xFF)
						} else {
							binary.BigEndian.PutUint16(raw[0:2], uint16(int(next)&0xFFFF))
						}
						sl.InputHex = formatHex(raw)
						changed = true
					}
				}
			}
			s.mu.Unlock()
			if changed {
				s.host.Emit("pnio:slots", s.ListSlots())
			}
		}
	}
}

func (s *Server) serveDCERPC(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 8192)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		peer := remote.String()
		raw := append([]byte(nil), buf[:n]...)
		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)
		req, err := decodeDCERPC(raw)
		if err != nil {
			s.errCount.Add(1)
			s.gov.IncError()
			s.gov.TouchPeer(peer, 0, 0, true)
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				FC:        "BAD-RPC",
				Summary:   err.Error(),
				RawHex:    formatHex(raw),
				Fields:    []core.FieldDetail{{Name: "Error", Raw: formatHex(raw), Value: err.Error()}},
				IsError:   true,
			})
			continue
		}
		s.requests.Add(1)
		op := opName(req.OpNum)
		s.gov.SetLastSummary(fmt.Sprintf("RPC %s seq=%d", op, req.SeqNum))
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      peer,
			FC:        op,
			Summary:   fmt.Sprintf("DCE/RPC %s seq=%d stub=%dB", op, req.SeqNum, len(req.Stub)),
			RawHex:    formatHex(raw),
			Fields:    DescribeDCERPCFields(raw, 0, false),
		})

		if s.gov.IsOpDisabled(op) {
			s.gov.IncDropped()
			s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "DISABLED", Summary: fmt.Sprintf(core.Tr("RPC 操作 %s 已被禁用，已忽略", "RPC operation %s is disabled, ignored"), op), IsError: true})
			continue
		}
		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		var faultOut core.FaultOutcome
		if fo, hit := s.gov.MatchFault(op, peer); hit {
			faultOut = fo
			s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "FAULT", Summary: fmt.Sprintf(core.Tr("命中故障规则 %s: op=%s action=%s", "Fault rule hit %s: op=%s action=%s"), fo.RuleID, op, fo.Action), IsError: true})
			switch fo.Action {
			case core.FaultDelay:
				time.Sleep(fo.Delay)
			case core.FaultDrop:
				s.gov.IncDropped()
				continue
			case core.FaultErrorCode:
				st := parseFaultPNIOStatus(fo.ErrorCode, req.OpNum)
				resStub := encodeResStubOrder(st, 0, nil, req.LittleEnd)
				s.sendRPCResp(conn, remote, req, resStub, st)
				continue
			}
		}

		resStub, status := s.dispatch(remote, req)
		resp := DCERPCPacket{
			PType:      PTypeResponse,
			LittleEnd:  req.LittleEnd,
			ObjectUUID: req.ObjectUUID,
			IfaceUUID:  req.IfaceUUID,
			ActivityID: req.ActivityID,
			ServerBoot: 1,
			IfVers:     req.IfVers,
			SeqNum:     req.SeqNum,
			OpNum:      req.OpNum,
			Stub:       resStub,
		}
		out, err := encodeDCERPC(resp)
		if err != nil {
			continue
		}
		if faultOut.Action == core.FaultCorruptChecksum || faultOut.Action == core.FaultTruncate {
			out = core.ApplyFrameFault(faultOut.Action, out)
		}
		_, _ = conn.WriteToUDP(out, remote)
		s.gov.IncTx(len(out))
		s.gov.TouchPeer(peer, 0, len(out), status != StatusOK)
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      peer,
			FC:        op,
			Summary:   fmt.Sprintf(core.Tr("DCE/RPC %s 应答 %s", "DCE/RPC %s reply %s"), op, statusText(status)),
			RawHex:    formatHex(out),
			Fields:    DescribeDCERPCFields(out, status, true),
			IsError:   status != StatusOK,
		})
	}
}

func (s *Server) sendRPCResp(conn *net.UDPConn, remote *net.UDPAddr, req DCERPCPacket, resStub []byte, status uint32) {
	resp := DCERPCPacket{
		PType:      PTypeResponse,
		LittleEnd:  req.LittleEnd,
		ObjectUUID: req.ObjectUUID,
		IfaceUUID:  req.IfaceUUID,
		ActivityID: req.ActivityID,
		ServerBoot: 1,
		IfVers:     req.IfVers,
		SeqNum:     req.SeqNum,
		OpNum:      req.OpNum,
		Stub:       resStub,
	}
	out, err := encodeDCERPC(resp)
	if err != nil {
		return
	}
	_, _ = conn.WriteToUDP(out, remote)
	s.gov.IncTx(len(out))
	s.gov.TouchPeer(remote.String(), 0, len(out), status != StatusOK)
	s.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      remote.String(),
		FC:        opName(req.OpNum),
		Summary:   fmt.Sprintf(core.Tr("DCE/RPC %s 故障注入应答 %s", "DCE/RPC %s fault-injected reply %s"), opName(req.OpNum), statusText(status)),
		RawHex:    formatHex(out),
		Fields:    DescribeDCERPCFields(out, status, true),
		IsError:   status != StatusOK,
	})
}

func parseFaultPNIOStatus(s string, op uint16) uint32 {
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	if v, err := strconv.ParseUint(clean, 16, 32); err == nil && v > 0 {
		return uint32(v)
	}
	return statusAccessDenied(op)
}

func (s *Server) ListAlarms() []AlarmEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]AlarmEntry(nil), s.alarms...)
}

func (s *Server) RaiseAlarm(slot, sub, alarmType uint16, msg string) AlarmEntry {
	seq := uint16(s.alarmSeq.Add(1))
	entry := AlarmEntry{
		Seq:       seq,
		Slot:      slot,
		Subslot:   sub,
		AlarmType: alarmType,
		Message:   msg,
		Time:      time.Now().Format("15:04:05.000"),
	}
	s.mu.Lock()
	s.alarms = append([]AlarmEntry{entry}, s.alarms...)
	if len(s.alarms) > 100 {
		s.alarms = s.alarms[:100]
	}
	rtConn := s.rtConn
	peers := append([]*net.UDPAddr(nil), s.rtPeers...)
	s.mu.Unlock()
	s.host.Emit("pnio:alarms", s.ListAlarms())
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "ALARM",
		Summary:   fmt.Sprintf("RTA Alarm seq=%d Slot=%d/%d type=%s %s", seq, slot, sub, alarmTypeName(alarmType), msg),
		IsError:   true,
	})

	// Push standard RTA-PDU Alarm Notification to active RT_CLASS_UDP peers.
	if rtConn != nil && len(peers) > 0 {
		fid := RTAFrameIDLow
		blkType := BlkAlarmNotifLow
		if alarmType == AlarmTypeProcess {
			fid = RTAFrameIDHigh
			blkType = BlkAlarmNotifHigh
		}
		pdu := RTAPDU{
			FrameID:          fid,
			AlarmDstEndpoint: 1,
			AlarmSrcEndpoint: 1,
			PDUType:          RTAPDUData,
			AddFlags:         0x11, // WindowSize=1 | TACK=1
			SendSeqNum:       seq,
			AckSeqNum:        0,
			Block:            encodeAlarmNotificationBlock(blkType, entry),
		}
		raw := encodeRTAPDU(pdu)
		for _, p := range peers {
			_, _ = rtConn.WriteToUDP(raw, p)
			s.gov.IncTx(len(raw))
			s.gov.TouchPeer(p.String(), 0, len(raw), false)
			s.host.Log(core.FrameLog{
				Direction: core.DirTX,
				Peer:      p.String(),
				FC:        "RTA-ALM",
				Summary:   fmt.Sprintf(core.Tr("推送 RTA Alarm seq=%d Slot=%d/%d %s", "Pushed RTA Alarm seq=%d Slot=%d/%d %s"), seq, slot, sub, alarmTypeName(alarmType)),
				RawHex:    formatHex(raw),
				Fields:    DescribeRTAPDUFields(pdu),
				IsError:   true,
			})
		}
	}
	return entry
}

func (s *Server) AckAlarm(seq uint16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.alarms {
		if s.alarms[i].Seq == seq {
			s.alarms[i].Acked = true
			s.host.Emit("pnio:alarms", append([]AlarmEntry(nil), s.alarms...))
			return true
		}
	}
	return false
}

func (s *Server) dispatch(remote *net.UDPAddr, req DCERPCPacket) ([]byte, uint32) {
	pnioIn, err := decodeReqStubOrder(req.Stub, req.LittleEnd)
	if err != nil {
		s.errCount.Add(1)
		s.gov.IncError()
		st := statusInvalidIndex(req.OpNum)
		return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
	}
	blkType, body, _, err := parseBlock(pnioIn)
	if err != nil {
		s.errCount.Add(1)
		s.gov.IncError()
		st := statusFaultyBlock(req.OpNum, 0x01)
		return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
	}

	switch req.OpNum {
	case OpConnect:
		arUUID, sessKey, station, iocrs, hasAlarm, alarmRef, expected, err := parseConnectBlocks(pnioIn)
		if err != nil {
			s.errCount.Add(1)
			s.gov.IncError()
			st := statusFaultyBlock(OpConnect, 0x01)
			return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
		}
		s.mu.Lock()
		remoteStr := ""
		if remote != nil {
			remoteStr = remote.String()
		}
		s.ars[arUUID] = &arEntry{
			ARUUID:      formatUUID(arUUID),
			SessionKey:  sessKey,
			StationName: station,
			RemoteAddr:  remoteStr,
			State:       "Connected",
			ConnectedAt: time.Now().Format("15:04:05"),
		}
		rtPort := uint16(s.cfg.RTPort)
		if s.rtConn != nil {
			if ua, ok := s.rtConn.LocalAddr().(*net.UDPAddr); ok {
				rtPort = uint16(ua.Port)
			}
		}
		resBlk := encodeARBlockRes(arUUID, sessKey, rtPort)
		for _, ic := range iocrs {
			fid := ic.FrameID
			if fid == 0 {
				if ic.Type == 1 {
					fid = RTFrameIDInput
				} else {
					fid = RTFrameIDOutput
				}
			}
			resBlk = append(resBlk, encodeIOCRBlockRes(ic.Type, ic.Ref, fid)...)
		}
		if hasAlarm {
			resBlk = append(resBlk, encodeAlarmCRBlockRes(1, alarmRef)...)
		}
		resBlk = append(resBlk, encodeARServerBlockRes(s.cfg.StationName)...)
		if len(expected) > 0 {
			resBlk = append(resBlk, encodeModuleDiffBlock(expected, s.slots)...)
		}
		s.mu.Unlock()
		if remote != nil {
			s.gov.SetPeerIdentity(remote.String(), "IOC="+station)
		}
		s.host.Emit("pnio:ars", s.ListARs())
		return encodeResStubOrder(StatusOK, uint32(len(resBlk)), resBlk, req.LittleEnd), StatusOK

	case OpControl:
		arUUID, sessKey, cmd, err := decodeControlBlock(body)
		if err != nil {
			s.errCount.Add(1)
			s.gov.IncError()
			st := statusFaultyBlock(OpControl, 0x14)
			return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
		}
		s.mu.Lock()
		ar, ok := s.ars[arUUID]
		if !ok {
			s.mu.Unlock()
			s.errCount.Add(1)
			s.gov.IncError()
			st := statusInvalidARUUID(OpControl)
			return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
		}
		resType := BlkControlPrmEndRes
		if blkType == BlkControlAppRdyReq {
			resType = BlkControlAppRdyRes
			ar.State = "AppReady"
		} else {
			ar.State = "ParamEnded"
		}
		s.mu.Unlock()
		s.host.Emit("pnio:ars", s.ListARs())
		resBlk := encodeControlBlock(resType, arUUID, sessKey, cmd|0x0008) // Done
		return encodeResStubOrder(StatusOK, uint32(len(resBlk)), resBlk, req.LittleEnd), StatusOK

	case OpRelease:
		arUUID, sessKey, cmd, err := decodeControlBlock(body)
		if err != nil {
			s.errCount.Add(1)
			s.gov.IncError()
			st := statusFaultyBlock(OpRelease, 0x28)
			return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
		}
		s.mu.Lock()
		delete(s.ars, arUUID)
		s.mu.Unlock()
		s.host.Emit("pnio:ars", s.ListARs())
		resBlk := encodeControlBlock(BlkReleaseRes, arUUID, sessKey, cmd|0x0008)
		return encodeResStubOrder(StatusOK, uint32(len(resBlk)), resBlk, req.LittleEnd), StatusOK

	case OpRead, OpReadImplicit:
		s.reads.Add(1)
		if blkType != BlkIODReadReqHeader {
			st := statusFaultyBlock(req.OpNum, 0x08)
			return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
		}
		h, err := decodeRWHeader(body)
		if err != nil {
			st := statusFaultyBlock(req.OpNum, 0x08)
			return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
		}
		if req.OpNum == OpRead {
			s.mu.RLock()
			_, ok := s.ars[h.ARUUID]
			s.mu.RUnlock()
			if !ok {
				s.errCount.Add(1)
				s.gov.IncError()
				st := statusInvalidARUUID(OpRead)
				return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
			}
		}
		data, st := s.readRecordLocked(req.OpNum, h.API, h.Slot, h.Subslot, h.Index)
		if st != StatusOK {
			s.errCount.Add(1)
			s.gov.IncError()
			return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
		}
		rh := h
		rh.DataLen = uint32(len(data))
		hdr := encodeRWHeader(BlkIODReadResHeader, rh)
		payload := append(hdr, data...)
		return encodeResStubOrder(StatusOK, uint32(len(payload)), payload, req.LittleEnd), StatusOK

	case OpWrite:
		s.writes.Add(1)
		if blkType != BlkIODWriteReqHeader {
			st := statusFaultyBlock(OpWrite, 0x08)
			return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
		}
		h, err := decodeRWHeader(body)
		if err != nil {
			st := statusFaultyBlock(OpWrite, 0x08)
			return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
		}
		s.mu.RLock()
		_, ok := s.ars[h.ARUUID]
		s.mu.RUnlock()
		if !ok {
			s.errCount.Add(1)
			s.gov.IncError()
			st := statusInvalidARUUID(OpWrite)
			return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
		}
		if len(pnioIn) < 64 {
			st := statusWriteLengthErr(OpWrite)
			return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
		}
		val := pnioIn[64:]
		if int(h.DataLen) <= len(val) {
			val = val[:h.DataLen]
		}
		st := s.writeRecord(h.API, h.Slot, h.Subslot, h.Index, val)
		if st != StatusOK {
			s.errCount.Add(1)
			s.gov.IncError()
		}
		rh := h
		rh.DataLen = uint32(len(val))
		rh.Status = st
		resBlk := encodeRWHeader(BlkIODWriteResHeader, rh)
		return encodeResStubOrder(st, uint32(len(resBlk)), resBlk, req.LittleEnd), st

	default:
		s.errCount.Add(1)
		s.gov.IncError()
		st := statusInvalidIndex(req.OpNum)
		return encodeResStubOrder(st, 0, nil, req.LittleEnd), st
	}
}

func (s *Server) readRecordLocked(op uint16, api uint32, slot, sub, idx uint16) ([]byte, uint32) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.slots[slotKey(api, slot, sub)]; !ok {
		return nil, statusInvalidSlot(op)
	}
	switch idx {
	case IdxIM0:
		return encodeIM0(s.cfg), StatusOK
	case IdxIM1:
		return encodeIM1(s.cfg.TagFunction, s.cfg.TagLocation), StatusOK
	case IdxIM2:
		return encodeIM2(s.cfg.IMDate), StatusOK
	case IdxIM3:
		return encodeIM3(s.cfg.IMDescriptor), StatusOK
	case IdxIM4:
		return encodeIM4(s.cfg.IMSignature), StatusOK
	case IdxIM0FilterData:
		return []byte(fmt.Sprintf("Slots=%d;Station=%s", len(s.slots), s.cfg.StationName)), StatusOK
	}
	if ext, ok := s.buildExtendedRecordLocked(idx); ok {
		return ext, StatusOK
	}
	r, ok := s.records[recKey(api, slot, sub, idx)]
	if !ok {
		return nil, statusInvalidIndex(op)
	}
	b, err := parseHexBytes(r.DataHex)
	if err != nil {
		return nil, statusInvalidIndex(op)
	}
	return b, StatusOK
}

// stripIMBlockHeader removes an optional 6-byte big-endian I&M BlockHeader (0x0021..0x0024).
func stripIMBlockHeader(expectedBlk uint16, data []byte) []byte {
	if len(data) >= 6 {
		bt, body, _, err := parseBlock(data)
		if err == nil && bt == expectedBlk {
			return body
		}
	}
	return data
}

func (s *Server) writeRecord(api uint32, slot, sub, idx uint16, data []byte) uint32 {
	s.mu.Lock()
	if _, ok := s.slots[slotKey(api, slot, sub)]; !ok {
		s.mu.Unlock()
		return statusInvalidSlot(OpWrite)
	}
	switch idx {
	case IdxIM0:
		s.mu.Unlock()
		return statusAccessDenied(OpWrite)
	case IdxIM1:
		payload := stripIMBlockHeader(BlkIM1, data)
		if len(payload) > 32 {
			s.cfg.TagFunction = strings.TrimSpace(string(payload[:32]))
			s.cfg.TagLocation = strings.TrimSpace(string(payload[32:]))
		} else {
			s.cfg.TagFunction = strings.TrimSpace(string(payload))
		}
		s.mu.Unlock()
		return StatusOK
	case IdxIM2:
		s.cfg.IMDate = strings.TrimSpace(string(stripIMBlockHeader(BlkIM2, data)))
		s.mu.Unlock()
		return StatusOK
	case IdxIM3:
		s.cfg.IMDescriptor = strings.TrimSpace(string(stripIMBlockHeader(BlkIM3, data)))
		s.mu.Unlock()
		return StatusOK
	case IdxIM4:
		s.cfg.IMSignature = strings.TrimSpace(string(stripIMBlockHeader(BlkIM4, data)))
		s.mu.Unlock()
		return StatusOK
	}
	rk := recKey(api, slot, sub, idx)
	if r, ok := s.records[rk]; ok {
		if !r.Writable {
			s.mu.Unlock()
			return statusAccessDenied(OpWrite)
		}
		r.DataHex = formatHex(data)
		s.mu.Unlock()
		s.host.Emit("pnio:records", s.ListRecords())
		return StatusOK
	}
	s.records[rk] = &RecordConfig{
		API:      api,
		Slot:     slot,
		Subslot:  sub,
		Index:    idx,
		Name:     fmt.Sprintf("Record 0x%04X", idx),
		DataHex:  formatHex(data),
		Writable: true,
	}
	s.mu.Unlock()
	s.host.Emit("pnio:records", s.ListRecords())
	return StatusOK
}

func (s *Server) registerRTPeer(remote *net.UDPAddr) {
	if remote == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.rtPeers {
		if p.String() == remote.String() {
			return
		}
	}
	s.rtPeers = append(s.rtPeers, remote)
	if len(s.rtPeers) > 32 {
		s.rtPeers = s.rtPeers[len(s.rtPeers)-32:]
	}
}

func (s *Server) serveRT(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		peer := remote.String()
		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)
		s.registerRTPeer(remote)

		if len(raw) < 2 {
			s.gov.IncError()
			s.host.Log(core.FrameLog{
				Direction: core.DirRX, Peer: peer, FC: "BAD-RT", Summary: core.Tr("RT/RTA 帧不足 2 字节", "RT/RTA frame shorter than 2 bytes"),
				RawHex: formatHex(raw), Fields: []core.FieldDetail{{Name: "Error", Raw: formatHex(raw), Value: core.Tr("帧长度不足 2 字节", "Frame length shorter than 2 bytes")}}, IsError: true,
			})
			continue
		}
		fid := binary.BigEndian.Uint16(raw[0:2])
		if isRTAFrameID(fid) {
			s.handleIncomingRTA(conn, remote, raw)
			continue
		}

		f, err := decodeRTUDPFrame(raw)
		if err != nil {
			s.errCount.Add(1)
			s.gov.IncError()
			s.host.Log(core.FrameLog{
				Direction: core.DirRX, Peer: peer, FC: "BAD-RT", Summary: err.Error(),
				RawHex: formatHex(raw), Fields: []core.FieldDetail{{Name: "Error", Raw: formatHex(raw), Value: err.Error()}}, IsError: true,
			})
			continue
		}
		s.rtFrames.Add(1)
		s.gov.SetLastSummary(fmt.Sprintf("RT_CLASS_UDP 0x%04X cyc=%d", f.FrameID, f.CycleCounter))
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      peer,
			FC:        "RT-IO",
			Summary:   fmt.Sprintf("RT_CLASS_UDP 0x%04X Cycle=%d CSDU=%dB DS=0x%02X", f.FrameID, f.CycleCounter, len(f.CSDU), f.DataStatus),
			RawHex:    formatHex(raw),
			Fields:    DescribeRTUDPFields(f),
		})

		if s.gov.IsOpDisabled("RT-IO") {
			s.gov.IncDropped()
			continue
		}
		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		var faultOut core.FaultOutcome
		if fo, hit := s.gov.MatchFault("RT-IO", peer); hit {
			faultOut = fo
			if fo.Action == core.FaultDelay {
				time.Sleep(fo.Delay)
			} else if fo.Action == core.FaultDrop {
				s.gov.IncDropped()
				continue
			}
		}

		// Parse output C_SDU across slots with existing output length (or first non-empty DQ slot).
		s.mu.Lock()
		ordered := s.orderedSlotsLocked()
		off := 0
		slotsChanged := false
		for _, sl := range ordered {
			curOut, _ := parseHexBytes(sl.OutputHex)
			if len(curOut) == 0 {
				continue
			}
			if off+len(curOut) <= len(f.CSDU) {
				sl.OutputHex = formatHex(f.CSDU[off : off+len(curOut)])
				off += len(curOut)
				if off < len(f.CSDU) {
					sl.IOCS = f.CSDU[off]
					off++
				}
				slotsChanged = true
			}
		}
		// Build standard input C_SDU: concatenated [InputBytes + IOPS(1B)] per slot in sorted order.
		var inCSDU []byte
		for _, sl := range ordered {
			inBytes, _ := parseHexBytes(sl.InputHex)
			if len(inBytes) == 0 {
				continue
			}
			inCSDU = append(inCSDU, inBytes...)
			inCSDU = append(inCSDU, sl.IOPS)
		}
		s.mu.Unlock()
		if slotsChanged {
			s.host.Emit("pnio:slots", s.ListSlots())
		}

		resp := RTUDPFrame{
			FrameID:        RTFrameIDInput,
			CSDU:           inCSDU,
			CycleCounter:   uint16(s.cycle.Add(1)),
			DataStatus:     DataStatusGood,
			TransferStatus: 0x00,
		}
		out := encodeRTUDPFrame(resp)
		if faultOut.Action == core.FaultCorruptChecksum || faultOut.Action == core.FaultTruncate {
			out = core.ApplyFrameFault(faultOut.Action, out)
		}
		_, _ = conn.WriteToUDP(out, remote)
		s.gov.IncTx(len(out))
		s.gov.TouchPeer(peer, 0, len(out), false)
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      peer,
			FC:        "RT-IO",
			Summary:   fmt.Sprintf("RT_CLASS_UDP 0x%04X Cycle=%d CSDU=%dB DS=0x%02X", resp.FrameID, resp.CycleCounter, len(resp.CSDU), resp.DataStatus),
			RawHex:    formatHex(out),
			Fields:    DescribeRTUDPFields(resp),
		})
	}
}

func (s *Server) handleIncomingRTA(conn *net.UDPConn, remote *net.UDPAddr, raw []byte) {
	peer := remote.String()
	pdu, err := decodeRTAPDU(raw)
	if err != nil {
		s.gov.IncError()
		s.host.Log(core.FrameLog{
			Direction: core.DirRX, Peer: peer, FC: "BAD-RTA", Summary: err.Error(),
			RawHex: formatHex(raw), Fields: []core.FieldDetail{{Name: "Error", Raw: formatHex(raw), Value: err.Error()}}, IsError: true,
		})
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        "RTA-ACK",
		Summary:   fmt.Sprintf("RTA FrameID=0x%04X PDUType=0x%02X AckSeq=%d", pdu.FrameID, pdu.PDUType, pdu.AckSeqNum),
		RawHex:    formatHex(raw),
		Fields:    DescribeRTAPDUFields(pdu),
	})
	if pdu.PDUType == RTAPDUAck || pdu.PDUType == RTAPDUData {
		if pdu.AckSeqNum > 0 {
			s.AckAlarm(pdu.AckSeqNum)
		} else if len(pdu.Block) >= 18 {
			bt, body, _, perr := parseBlock(pdu.Block)
			if perr == nil && (bt == BlkAlarmAckHigh || bt == BlkAlarmAckLow) {
				spec := binary.BigEndian.Uint16(body[10:12])
				s.AckAlarm(spec & 0x07FF)
			}
		}
		if pdu.PDUType == RTAPDUData {
			ack := RTAPDU{
				FrameID:          pdu.FrameID,
				AlarmDstEndpoint: pdu.AlarmSrcEndpoint,
				AlarmSrcEndpoint: pdu.AlarmDstEndpoint,
				PDUType:          RTAPDUAck,
				AddFlags:         0x01,
				SendSeqNum:       pdu.AckSeqNum,
				AckSeqNum:        pdu.SendSeqNum,
			}
			out := encodeRTAPDU(ack)
			_, _ = conn.WriteToUDP(out, remote)
			s.gov.IncTx(len(out))
			s.gov.TouchPeer(peer, 0, len(out), false)
			s.host.Log(core.FrameLog{
				Direction: core.DirTX, Peer: peer, FC: "RTA-ACK",
				Summary: fmt.Sprintf("RTA ACK AckSeq=%d", ack.AckSeqNum),
				RawHex:  formatHex(out), Fields: DescribeRTAPDUFields(ack),
			})
		}
	}
}
