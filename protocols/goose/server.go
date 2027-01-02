package goose

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// Fault error-code identifiers supported by ServerFaultSimPane for GOOSE.
const (
	FaultCodeWrongStNum   = "wrong_stnum"
	FaultCodeBadStNumOOO  = "bad_stnum_ooo"
	FaultCodeBadSqNum     = "bad_sqnum"
	FaultCodeWrongConfRev = "wrong_confrev"
	FaultCodeSimulation   = "simulation"
	FaultCodeNdsCom       = "ndscom"
	FaultCodeBadLength    = "bad_length"
	FaultCodeCorruptBER   = "corrupt_ber"
)

// PublisherCBView is a JSON-safe runtime snapshot of a Publisher Control Block.
type PublisherCBView struct {
	ID            string      `json:"id"`
	Enabled       bool        `json:"enabled"`
	Name          string      `json:"name"`
	GocbRef       string      `json:"gocbRef"`
	DatSet        string      `json:"datSet"`
	GoID          string      `json:"goID"`
	AppID         uint16      `json:"appId"`
	AppIDHex      string      `json:"appIdHex"`
	DstMAC        string      `json:"dstMac"`
	UseVLAN       bool        `json:"useVlan"`
	VLANPrio      uint8       `json:"vlanPrio"`
	VLANID        uint16      `json:"vlanId"`
	ConfRev       uint32      `json:"confRev"`
	Simulation    bool        `json:"simulation"`
	NdsCom        bool        `json:"ndsCom"`
	MinTimeMs     int         `json:"minTimeMs"`
	MaxTimeMs     int         `json:"maxTimeMs"`
	StNum         uint32      `json:"stNum"`
	SqNum         uint32      `json:"sqNum"`
	CurIntervalMs int         `json:"curIntervalMs"`
	LastTALMs     uint32      `json:"lastTalMs"`
	LastTxAt      string      `json:"lastTxAt"`
	TxCount       uint64      `json:"txCount"`
	BurstCount    uint64      `json:"burstCount"`
	HeartbeatCnt  uint64      `json:"heartbeatCount"`
	Tripped       bool        `json:"tripped"`
	Entries       []DataValue `json:"entries"`
}

type pubCBState struct {
	cfg           ControlBlockConfig
	stNum         uint32
	sqNum         uint32
	eventTimeMs   uint64
	curIntervalMs int
	lastTALMs     uint32
	lastTxAt      string
	txCount       uint64
	burstCount    uint64
	heartbeatCnt  uint64
	pendingBurst  bool
	isBurstPhase  bool
	wakeCh        chan struct{}
}

// Server implements an IEC 61850-8-1 GOOSE Publisher (IED).
type Server struct {
	host   core.Host
	gov    *core.ServerGov
	openL2 func(adapter string) (core.L2Handle, error) // injectable for unit tests

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	l2         core.L2Handle
	l2SrcMAC   [6]byte
	udpConn    *net.UDPConn
	udpTarget  *net.UDPAddr
	stopCh     chan struct{}
	listenAddr string
	cbs        []*pubCBState
	cbIndex    map[string]*pubCBState
	simTick    uint64
	simCur     map[string]float64
	wg         sync.WaitGroup

	totalBursts     atomic.Uint64
	totalHeartbeats atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host: host,
		gov:  core.NewServerGov(cfg.Governance),
		openL2: func(adapter string) (core.L2Handle, error) {
			return core.OpenL2(adapter, 1600, true, 50, BPFFilterGOOSE)
		},
		cfg:     cfg,
		cbIndex: make(map[string]*pubCBState),
		simCur:  make(map[string]float64),
	}
	s.rebuildCBsLocked()
	return s
}

func (s *Server) rebuildCBsLocked() {
	s.cbs = make([]*pubCBState, 0, len(s.cfg.ControlBlocks))
	s.cbIndex = make(map[string]*pubCBState, len(s.cfg.ControlBlocks))
	nowMs := uint64(time.Now().UnixMilli())
	for _, c := range s.cfg.ControlBlocks {
		cbCfg := c
		cbCfg.Entries = cloneDataSlice(c.Entries)
		st := &pubCBState{
			cfg:           cbCfg,
			stNum:         1,
			sqNum:         0,
			eventTimeMs:   nowMs,
			curIntervalMs: cbCfg.MinTimeMs,
			isBurstPhase:  true,
			wakeCh:        make(chan struct{}, 1),
		}
		s.cbs = append(s.cbs, st)
		s.cbIndex[cbCfg.ID] = st
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := cloneServerConfig(s.cfg)
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cloneServerConfig(cfg)
	if !s.running {
		s.rebuildCBsLocked()
	} else {
		// Hot-update mutable parameters on matching CBs when running.
		for _, c := range cfg.ControlBlocks {
			if st, ok := s.cbIndex[c.ID]; ok {
				st.cfg.Enabled = c.Enabled
				st.cfg.Name = c.Name
				st.cfg.DstMAC = c.DstMAC
				st.cfg.UseVLAN = c.UseVLAN
				st.cfg.VLANPrio = c.VLANPrio
				st.cfg.VLANID = c.VLANID
				st.cfg.Simulation = c.Simulation
				st.cfg.NdsCom = c.NdsCom
				st.cfg.MinTimeMs = c.MinTimeMs
				st.cfg.MaxTimeMs = c.MaxTimeMs
				if c.ConfRev != st.cfg.ConfRev {
					st.cfg.ConfRev = c.ConfRev
				}
			}
		}
	}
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
	s.totalBursts.Store(0)
	s.totalHeartbeats.Store(0)
	s.mu.Lock()
	for _, st := range s.cbs {
		st.txCount = 0
		st.burstCount = 0
		st.heartbeatCnt = 0
	}
	s.mu.Unlock()
}

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) ListCBs() []PublisherCBView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PublisherCBView, len(s.cbs))
	for i, st := range s.cbs {
		tripped := false
		if len(st.cfg.Entries) > 0 && strings.EqualFold(st.cfg.Entries[0].Type, TypeBoolean) {
			b, _ := parseBoolString(st.cfg.Entries[0].Value)
			tripped = b
		}
		out[i] = PublisherCBView{
			ID:            st.cfg.ID,
			Enabled:       st.cfg.Enabled,
			Name:          st.cfg.Name,
			GocbRef:       st.cfg.GocbRef,
			DatSet:        st.cfg.DatSet,
			GoID:          st.cfg.GoID,
			AppID:         st.cfg.AppID,
			AppIDHex:      formatAppIDHex(st.cfg.AppID),
			DstMAC:        st.cfg.DstMAC,
			UseVLAN:       st.cfg.UseVLAN,
			VLANPrio:      st.cfg.VLANPrio,
			VLANID:        st.cfg.VLANID,
			ConfRev:       st.cfg.ConfRev,
			Simulation:    st.cfg.Simulation,
			NdsCom:        st.cfg.NdsCom,
			MinTimeMs:     st.cfg.MinTimeMs,
			MaxTimeMs:     st.cfg.MaxTimeMs,
			StNum:         st.stNum,
			SqNum:         st.sqNum,
			CurIntervalMs: st.curIntervalMs,
			LastTALMs:     st.lastTALMs,
			LastTxAt:      st.lastTxAt,
			TxCount:       st.txCount,
			BurstCount:    st.burstCount,
			HeartbeatCnt:  st.heartbeatCnt,
			Tripped:       tripped,
			Entries:       cloneDataSlice(st.cfg.Entries),
		}
	}
	return out
}

func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(true)
	return map[string]any{
		"config":        s.GetConfig(),
		"listenAddr":    s.ListenAddr(),
		"controlBlocks": s.ListCBs(),
		"stats":         gst,
		"conns":         conns,
		"burstCount":    s.totalBursts.Load(),
		"heartbeatCnt":  s.totalHeartbeats.Load(),
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("GOOSE 发布端已在运行", "GOOSE publisher is already running"))
	}
	s.cfg = cloneServerConfig(cfg)
	s.gov.SetConfig(cfg.Governance)
	s.rebuildCBsLocked()

	var l2Handle core.L2Handle
	var udpConn *net.UDPConn
	var udpTarget *net.UDPAddr
	var srcMAC [6]byte
	var listenAddr string

	if cfg.Transport == TransportL2 {
		openFn := s.openL2
		s.mu.Unlock()
		lh, err := openFn(cfg.L2Adapter)
		if err != nil {
			return err
		}
		if m, merr := core.ParseMAC(cfg.L2MAC); merr == nil {
			srcMAC = m
		} else {
			srcMAC = [6]byte{0x02, 0x61, 0x85, 0x00, 0x00, 0x01}
		}
		listenAddr = fmt.Sprintf("l2://%s (0x88B8)", core.FormatMAC(srcMAC))
		l2Handle = lh
		s.mu.Lock()
		if s.running {
			s.mu.Unlock()
			_ = lh.Close()
			return errors.New(core.Tr("GOOSE 发布端已在运行", "GOOSE publisher is already running"))
		}
	} else {
		addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		target, err := net.ResolveUDPAddr("udp4", addrStr)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			s.mu.Unlock()
			return err
		}
		udpConn = uc
		udpTarget = target
		srcMAC = [6]byte{0x02, 0x61, 0x85, 0x00, 0x00, 0x01}
		if m, merr := core.ParseMAC(cfg.L2MAC); merr == nil {
			srcMAC = m
		}
		listenAddr = fmt.Sprintf("udp-sim://%s", target.String())
	}

	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.l2 = l2Handle
	s.l2SrcMAC = srcMAC
	s.udpConn = udpConn
	s.udpTarget = udpTarget
	s.listenAddr = listenAddr
	s.running = true
	s.gov.MarkStarted()

	cbList := append([]*pubCBState(nil), s.cbs...)
	s.wg.Add(len(cbList) + 1) // 1 goroutine per CB + simLoop
	s.mu.Unlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "START",
		Summary: fmt.Sprintf(
			core.Tr("GOOSE 发布端已启动 (%s, %d 个控制块)", "GOOSE publisher started (%s, %d control block(s))"),
			listenAddr, len(cbList),
		),
	})

	for _, st := range cbList {
		go s.publishLoop(st, stopCh)
	}
	go s.simLoop(stopCh)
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
	lh := s.l2
	uc := s.udpConn
	s.l2 = nil
	s.udpConn = nil
	s.udpTarget = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if lh != nil {
		_ = lh.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "STOP",
		Summary:   core.Tr("GOOSE 发布端已停止", "GOOSE publisher stopped"),
	})
	return nil
}

func (s *Server) publishLoop(st *pubCBState, stopCh <-chan struct{}) {
	defer s.wg.Done()
	// Publish initial frame immediately on startup (stNum=1, sqNum=0).
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-st.wakeCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}

		delay, ok := s.stepControlBlock(st, stopCh)
		if !ok {
			return
		}
		if delay < time.Millisecond {
			delay = time.Millisecond
		}
		timer.Reset(delay)
	}
}

func (s *Server) stepControlBlock(st *pubCBState, stopCh <-chan struct{}) (time.Duration, bool) {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return 0, false
	}
	if !st.cfg.Enabled {
		next := time.Duration(st.cfg.MaxTimeMs) * time.Millisecond
		s.mu.Unlock()
		return next, true
	}

	isBurst := st.pendingBurst
	st.pendingBurst = false
	if isBurst {
		st.stNum = nextSeqNum(st.stNum)
		st.sqNum = 0
		st.eventTimeMs = uint64(time.Now().UnixMilli())
		st.curIntervalMs = st.cfg.MinTimeMs
		st.isBurstPhase = true
	} else if st.curIntervalMs <= 0 {
		st.curIntervalMs = st.cfg.MinTimeMs
	}

	// Next interval is curIntervalMs; TAL = 2 * curIntervalMs per IEC 61850-8-1 §15.2.2.
	waitMs := st.curIntervalMs
	talMs := uint32(waitMs * 2)
	if talMs == 0 {
		talMs = 1
	}
	pdu := GOOSEPDU{
		GocbRef:           st.cfg.GocbRef,
		TimeAllowedToLive: talMs,
		DatSet:            st.cfg.DatSet,
		GoID:              st.cfg.GoID,
		TimestampMs:       st.eventTimeMs,
		TimeQuality:       0x0A,
		StNum:             st.stNum,
		SqNum:             st.sqNum,
		Simulation:        st.cfg.Simulation,
		ConfRev:           st.cfg.ConfRev,
		NdsCom:            st.cfg.NdsCom,
		NumDatSetEntries:  uint32(len(st.cfg.Entries)),
		AllData:           cloneDataSlice(st.cfg.Entries),
	}
	cbCfg := st.cfg
	srcMAC := s.l2SrcMAC
	lh := s.l2
	uc := s.udpConn
	utarget := s.udpTarget
	isInitialBurst := isBurst || (st.sqNum == 0 && st.isBurstPhase)

	// Advance sqNum and exponential backoff interval for next send (matching libiec61850).
	st.lastTALMs = talMs
	st.sqNum = nextSeqNum(st.sqNum)
	nextInt := st.curIntervalMs * 2
	if nextInt > st.cfg.MaxTimeMs {
		nextInt = st.cfg.MaxTimeMs
		st.isBurstPhase = false
	}
	st.curIntervalMs = nextInt
	s.mu.Unlock()

	op := "HEARTBEAT"
	if isInitialBurst {
		op = "CHANGE"
	}
	target := fmt.Sprintf("%s|0x%04X|%s", cbCfg.GocbRef, cbCfg.AppID, cbCfg.DstMAC)

	// Check disabled ops (by op name, gocbRef, or APPID hex).
	if s.gov.IsOpDisabled(op) || s.gov.IsOpDisabled("PUBLISH") ||
		s.gov.IsOpDisabled(cbCfg.GocbRef) || s.gov.IsOpDisabled(formatAppIDHex(cbCfg.AppID)) {
		s.gov.IncDropped()
		return time.Duration(waitMs) * time.Millisecond, true
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		if !sleepInterruptible(d, stopCh) {
			return 0, false
		}
	}

	var fo core.FaultOutcome
	var hasFault bool
	if matched, hit := s.gov.MatchFault(op, target); hit {
		fo = matched
		hasFault = true
		s.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      cbCfg.DstMAC,
			FC:        "FAULT",
			Summary: fmt.Sprintf(
				core.Tr("命中故障规则 %s: %s (%s)", "Fault rule %s hit: %s (%s)"),
				fo.RuleID, fo.Action, fo.ErrorCode,
			),
			IsError: true,
		})
		switch fo.Action {
		case core.FaultDelay:
			if !sleepInterruptible(fo.Delay, stopCh) {
				return 0, false
			}
		case core.FaultDrop:
			s.gov.IncDropped()
			return time.Duration(waitMs) * time.Millisecond, true
		case core.FaultErrorCode:
			applySemanticFault(&pdu, fo.ErrorCode)
		}
	}

	pduBytes, err := EncodeGOOSEPDU(pdu)
	if err != nil {
		s.gov.IncError()
		s.host.Log(core.FrameLog{
			Direction: core.DirSYS, Peer: cbCfg.DstMAC, FC: "ERROR",
			Summary: err.Error(), IsError: true,
		})
		return time.Duration(waitMs) * time.Millisecond, true
	}

	hdr := GOOSEHeader{APPID: cbCfg.AppID}
	if hasFault && fo.Action == core.FaultErrorCode {
		switch fo.ErrorCode {
		case FaultCodeBadLength:
			hdr.Length = uint16(GOOSEHeaderLen + len(pduBytes) + 40)
		case FaultCodeCorruptBER:
			if len(pduBytes) > 4 {
				pduBytes[len(pduBytes)-3] ^= 0xFF
			}
		}
	}

	dstMAC, merr := core.ParseMAC(cbCfg.DstMAC)
	if merr != nil {
		dstMAC = [6]byte{0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01}
	}
	frame := EncodeGOOSEEthFrame(dstMAC, srcMAC, cbCfg.UseVLAN, cbCfg.VLANPrio, cbCfg.VLANID, hdr, pduBytes)

	isErrFrame := false
	if hasFault {
		switch fo.Action {
		case core.FaultCorruptChecksum:
			// Corrupt GOOSE Length bytes (immediately after 14B or 18B VLAN + 2B APPID).
			lenOff := 14 + 2
			if cbCfg.UseVLAN {
				lenOff = 18 + 2
			}
			frame = core.ApplyFrameFault(core.FaultCorruptChecksum, frame, lenOff, lenOff+1)
			isErrFrame = true
		case core.FaultTruncate:
			frame = core.ApplyFrameFault(core.FaultTruncate, frame)
			isErrFrame = true
		case core.FaultErrorCode:
			isErrFrame = true
		}
	}

	// Re-check running state right before transmitting (Npcap rule).
	s.mu.RLock()
	stillRunning := s.running
	s.mu.RUnlock()
	if !stillRunning {
		return 0, false
	}

	var sendErr error
	peer := core.FormatMAC(dstMAC)
	if lh != nil {
		sendErr = lh.SendPacket(frame)
	} else if uc != nil && utarget != nil {
		peer = utarget.String()
		_, sendErr = uc.WriteToUDP(frame, utarget)
	} else {
		return 0, false
	}
	if sendErr != nil {
		s.gov.IncError()
		s.host.Log(core.FrameLog{
			Direction: core.DirSYS, Peer: peer, FC: "TX_ERR",
			Summary: fmt.Sprintf(core.Tr("GOOSE 发送失败: %v", "GOOSE send failed: %v"), sendErr),
			IsError: true,
		})
		return time.Duration(waitMs) * time.Millisecond, true
	}

	nowStr := time.Now().Format("15:04:05.000")
	s.mu.Lock()
	if s.running {
		st.txCount++
		st.lastTxAt = nowStr
		if isInitialBurst {
			st.burstCount++
			s.totalBursts.Add(1)
		} else {
			st.heartbeatCnt++
			s.totalHeartbeats.Add(1)
		}
	}
	s.mu.Unlock()

	s.gov.IncTx(len(frame))
	s.gov.TouchPeer(peer, 0, len(frame), isErrFrame)
	summary := fmt.Sprintf(
		core.Tr("%s %s st=%d sq=%d TAL=%dms (%dB)", "%s %s st=%d sq=%d TAL=%dms (%dB)"),
		op, formatAppIDHex(cbCfg.AppID), pdu.StNum, pdu.SqNum, pdu.TimeAllowedToLive, len(frame),
	)
	s.gov.SetLastSummary(summary)
	s.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        op,
		Summary:   summary,
		RawHex:    formatLogHex(frame),
		Fields:    DescribeGOOSEFrameFields(frame),
		IsError:   isErrFrame,
	})
	s.host.Emit("goose:server_cbs", s.ListCBs())
	return time.Duration(waitMs) * time.Millisecond, true
}

func applySemanticFault(pdu *GOOSEPDU, code string) {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case FaultCodeWrongStNum:
		pdu.StNum += 5
	case FaultCodeBadStNumOOO:
		if pdu.StNum > 1 {
			pdu.StNum--
		} else {
			pdu.StNum = 1
		}
	case FaultCodeBadSqNum:
		pdu.SqNum += 5
	case FaultCodeWrongConfRev:
		pdu.ConfRev += 99
	case FaultCodeSimulation:
		pdu.Simulation = true
	case FaultCodeNdsCom:
		pdu.NdsCom = true
	}
}

func sleepInterruptible(d time.Duration, stopCh <-chan struct{}) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stopCh:
		return false
	case <-t.C:
		return true
	}
}

func (s *Server) triggerWake(st *pubCBState) {
	select {
	case st.wakeCh <- struct{}{}:
	default:
	}
}

// TripCB toggles the breaker trip point (first boolean or Dbpos bitstring) and fires an immediate burst.
func (s *Server) TripCB(cbID string, entryIndex int) (PublisherCBView, error) {
	s.mu.Lock()
	st, ok := s.cbIndex[cbID]
	if !ok {
		s.mu.Unlock()
		return PublisherCBView{}, fmt.Errorf(core.Tr("未找到控制块 %s", "Control block %s not found"), cbID)
	}
	if len(st.cfg.Entries) == 0 {
		s.mu.Unlock()
		return PublisherCBView{}, errors.New(core.Tr("控制块数据集为空", "Control block dataset is empty"))
	}
	if entryIndex < 0 || entryIndex >= len(st.cfg.Entries) {
		entryIndex = 0
	}
	dv := &st.cfg.Entries[entryIndex]
	switch strings.ToLower(dv.Type) {
	case TypeBoolean:
		cur, _ := parseBoolString(dv.Value)
		if cur {
			dv.Value = "false"
		} else {
			dv.Value = "true"
		}
	case TypeBitString:
		if dv.Value == "10" {
			dv.Value = "01"
		} else {
			dv.Value = "10"
		}
	default:
		// Fallback: toggle associated UTC timestamp or numeric value.
		dv.Value = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}
	// If there is a paired Dbpos or UtcTime entry, keep them coherent for PTRC1/XCBR1 demo CB.
	nowISO := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	if entryIndex == 0 && strings.EqualFold(st.cfg.Entries[0].Type, TypeBoolean) {
		tripped, _ := parseBoolString(st.cfg.Entries[0].Value)
		for i := 1; i < len(st.cfg.Entries); i++ {
			if strings.EqualFold(st.cfg.Entries[i].Type, TypeUTCTime) {
				st.cfg.Entries[i].Value = nowISO
			} else if strings.EqualFold(st.cfg.Entries[i].Name, "XCBR1.Pos.stVal") {
				if tripped {
					st.cfg.Entries[i].Value = "01" // OFF/Open on trip
				} else {
					st.cfg.Entries[i].Value = "10" // ON/Closed
				}
			}
		}
	}
	st.pendingBurst = true
	s.mu.Unlock()

	s.triggerWake(st)
	views := s.ListCBs()
	s.host.Emit("goose:server_cbs", views)
	for _, v := range views {
		if v.ID == cbID {
			return v, nil
		}
	}
	return PublisherCBView{}, nil
}

// UpdateCBEntries replaces a control block's allData entries and optionally triggers a burst retransmission.
func (s *Server) UpdateCBEntries(cbID string, entries []DataValue, triggerBurst bool) error {
	// Validate BER encoding before mutating live state.
	for i, dv := range entries {
		if _, err := EncodeDataValue(dv); err != nil {
			return fmt.Errorf(core.Tr("条目[%d]校验失败: %w", "Entry[%d] validation failed: %w"), i, err)
		}
	}
	s.mu.Lock()
	st, ok := s.cbIndex[cbID]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到控制块 %s", "Control block %s not found"), cbID)
	}
	st.cfg.Entries = cloneDataSlice(entries)
	for i := range s.cfg.ControlBlocks {
		if s.cfg.ControlBlocks[i].ID == cbID {
			s.cfg.ControlBlocks[i].Entries = cloneDataSlice(entries)
			break
		}
	}
	if triggerBurst {
		st.pendingBurst = true
	}
	s.mu.Unlock()
	if triggerBurst {
		s.triggerWake(st)
	}
	s.host.Emit("goose:server_cbs", s.ListCBs())
	return nil
}

// PublishNow forces an immediate send for a control block.
func (s *Server) PublishNow(cbID string, bumpStNum bool) error {
	s.mu.Lock()
	st, ok := s.cbIndex[cbID]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到控制块 %s", "Control block %s not found"), cbID)
	}
	if bumpStNum {
		st.pendingBurst = true
	}
	s.mu.Unlock()
	s.triggerWake(st)
	return nil
}

// SetCBEnabled enables or disables publishing for a specific control block.
func (s *Server) SetCBEnabled(cbID string, enabled bool) error {
	s.mu.Lock()
	st, ok := s.cbIndex[cbID]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到控制块 %s", "Control block %s not found"), cbID)
	}
	st.cfg.Enabled = enabled
	for i := range s.cfg.ControlBlocks {
		if s.cfg.ControlBlocks[i].ID == cbID {
			s.cfg.ControlBlocks[i].Enabled = enabled
			break
		}
	}
	s.mu.Unlock()
	if enabled {
		s.triggerWake(st)
	}
	s.host.Emit("goose:server_cbs", s.ListCBs())
	return nil
}

// BumpConfRev increments confRev on a control block and triggers a burst.
func (s *Server) BumpConfRev(cbID string) (uint32, error) {
	s.mu.Lock()
	st, ok := s.cbIndex[cbID]
	if !ok {
		s.mu.Unlock()
		return 0, fmt.Errorf(core.Tr("未找到控制块 %s", "Control block %s not found"), cbID)
	}
	st.cfg.ConfRev++
	rev := st.cfg.ConfRev
	for i := range s.cfg.ControlBlocks {
		if s.cfg.ControlBlocks[i].ID == cbID {
			s.cfg.ControlBlocks[i].ConfRev = rev
			break
		}
	}
	st.pendingBurst = true
	s.mu.Unlock()
	s.triggerWake(st)
	s.host.Emit("goose:server_cbs", s.ListCBs())
	return rev, nil
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	t := time.NewTicker(200 * time.Millisecond)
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
			var toWake []*pubCBState
			s.mu.Lock()
			if !s.running {
				s.mu.Unlock()
				return
			}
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
				for _, st := range s.cbs {
					for idx := range st.cfg.Entries {
						dv := &st.cfg.Entries[idx]
						key := fmt.Sprintf("%s:%d", st.cfg.ID, idx)
						if !matchSimTarget(r.Target, st.cfg.ID, st.cfg.GocbRef, idx, dv.Name) {
							continue
						}
						cur := s.simCur[key]
						if cur == 0 {
							if f, err := strconv.ParseFloat(dv.Value, 64); err == nil {
								cur = f
							} else if b, berr := parseBoolString(dv.Value); berr == nil && b {
								cur = 1
							}
						}
						next := core.EvalSimValue(r, cur, tick)
						s.simCur[key] = next
						if applySimValue(dv, next, r.Mode) && r.AutoPush {
							st.pendingBurst = true
							toWake = append(toWake, st)
						}
					}
				}
			}
			s.mu.Unlock()
			for _, st := range toWake {
				s.triggerWake(st)
			}
		}
	}
}

func matchSimTarget(pattern, cbID, gocbRef string, idx int, entryName string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" || p == "*" {
		return true
	}
	lp := strings.ToLower(p)
	key1 := strings.ToLower(fmt.Sprintf("%s:%d", cbID, idx))
	key2 := strings.ToLower(fmt.Sprintf("%s:%d", gocbRef, idx))
	return lp == key1 || lp == key2 || strings.EqualFold(p, entryName) || strings.EqualFold(p, cbID)
}

func applySimValue(dv *DataValue, next float64, mode string) bool {
	old := dv.Value
	switch strings.ToLower(dv.Type) {
	case TypeBoolean:
		if strings.EqualFold(mode, "toggle") {
			b, _ := parseBoolString(dv.Value)
			if b {
				dv.Value = "false"
			} else {
				dv.Value = "true"
			}
		} else if next >= 0.5 {
			dv.Value = "true"
		} else {
			dv.Value = "false"
		}
	case TypeBitString:
		if len(dv.Value) == 2 {
			if dv.Value == "10" {
				dv.Value = "01"
			} else {
				dv.Value = "10"
			}
		}
	case TypeInt:
		dv.Value = strconv.FormatInt(int64(next), 10)
	case TypeUint:
		if next < 0 {
			next = 0
		}
		dv.Value = strconv.FormatUint(uint64(next), 10)
	case TypeFloat:
		dv.Value = strconv.FormatFloat(next, 'f', 2, 32)
	case TypeFloat64:
		dv.Value = strconv.FormatFloat(next, 'f', 3, 64)
	default:
		return false
	}
	return dv.Value != old
}
