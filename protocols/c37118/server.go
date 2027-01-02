package c37118

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type tcpSession struct {
	id               string
	conn             net.Conn
	peer             string
	writeMu          sync.Mutex
	streaming        atomic.Bool
	pendingStatFault atomic.Uint32
}

func (ts *tcpSession) send(raw []byte) error {
	ts.writeMu.Lock()
	defer ts.writeMu.Unlock()
	_ = ts.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err := ts.conn.Write(raw)
	_ = ts.conn.SetWriteDeadline(time.Time{})
	return err
}

type udpSession struct {
	addr             *net.UDPAddr
	peer             string
	streaming        bool
	lastSeen         time.Time
	pendingStatFault uint16
}

// Server simulates an IEEE C37.118.2-2011 PMU / PDC over TCP, UDP, or both.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu          sync.RWMutex
	cfg         ServerConfig
	activeCFG   *ConfigFrame
	running     bool
	tcpLn       net.Listener
	udpConn     *net.UDPConn
	rawConns    map[string]net.Conn
	tcpSessions map[string]*tcpSession
	udpSessions map[string]*udpSession
	stopCh      chan struct{}
	wg          sync.WaitGroup
	startTime   time.Time
	simVals     map[string]float64
	simTick     uint64
	lastData    []LivePMUView

	dataSentCnt atomic.Uint64
	cmdRecvCnt  atomic.Uint64
	badCRCCnt   atomic.Uint64
	lastEmitAt  atomic.Int64
	dataLogSeq  atomic.Uint64
}

// NewServer constructs an IEEE C37.118.2 PMU/PDC server initialized with defaults.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:        host,
		gov:         core.NewServerGov(cfg.Governance),
		cfg:         cfg,
		activeCFG:   cfg.BuildConfigFrame(FrameTypeCFG2),
		rawConns:    make(map[string]net.Conn),
		tcpSessions: make(map[string]*tcpSession),
		udpSessions: make(map[string]*udpSession),
		simVals:     make(map[string]float64),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.PMUs = clonePMUs(s.cfg.PMUs)
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	if s.running {
		cfg.Transport = s.cfg.Transport
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.UDPPort = s.cfg.UDPPort
	}
	// Bump CfgCount if PMU format/count changed while running.
	if s.running && (cfg.DataFormat != s.cfg.DataFormat || len(cfg.PMUs) != len(s.cfg.PMUs)) {
		for i := range cfg.PMUs {
			cfg.PMUs[i].CfgCount++
		}
	}
	s.cfg = cfg
	s.activeCFG = cfg.BuildConfigFrame(FrameTypeCFG2)
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.dataSentCnt.Store(0)
	s.cmdRecvCnt.Store(0)
	s.badCRCCnt.Store(0)
	s.dataLogSeq.Store(0)
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var parts []string
	if s.tcpLn != nil {
		parts = append(parts, "tcp://"+s.tcpLn.Addr().String())
	} else if s.cfg.Transport == TransportTCP || s.cfg.Transport == TransportBoth {
		parts = append(parts, fmt.Sprintf("tcp://%s:%d", s.cfg.Host, s.cfg.Port))
	}
	if s.udpConn != nil {
		parts = append(parts, "udp://"+s.udpConn.LocalAddr().String())
	} else if s.cfg.Transport == TransportUDP {
		parts = append(parts, fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.Port))
	} else if s.cfg.Transport == TransportBoth {
		parts = append(parts, fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.UDPPort))
	}
	return strings.Join(parts, " + ")
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("IEEE C37.118 服务端已在运行", "IEEE C37.118 server is already running"))
	}
	s.mu.Unlock()

	s.gov.SetConfig(cfg.Governance)
	stopCh := make(chan struct{})

	var tcpLn net.Listener
	var udpConn *net.UDPConn
	var err error

	if cfg.Transport == TransportTCP || cfg.Transport == TransportBoth {
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		tcpLn, err = net.Listen("tcp", addr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("监听 TCP %s 失败: %v", "Failed to listen TCP %s: %v"), addr, err)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
	}

	if cfg.Transport == TransportUDP || cfg.Transport == TransportBoth {
		uPort := cfg.Port
		if cfg.Transport == TransportBoth {
			uPort = cfg.UDPPort
		}
		uAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(uPort))
		la, rerr := net.ResolveUDPAddr("udp", uAddr)
		if rerr != nil {
			if tcpLn != nil {
				_ = tcpLn.Close()
			}
			msg := fmt.Sprintf(core.Tr("解析 UDP %s 失败: %v", "Failed to resolve UDP %s: %v"), uAddr, rerr)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		udpConn, err = net.ListenUDP("udp", la)
		if err != nil {
			if tcpLn != nil {
				_ = tcpLn.Close()
			}
			msg := fmt.Sprintf(core.Tr("监听 UDP %s 失败: %v", "Failed to listen UDP %s: %v"), uAddr, err)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
	}

	s.mu.Lock()
	s.cfg = cfg
	s.activeCFG = cfg.BuildConfigFrame(FrameTypeCFG2)
	s.running = true
	s.tcpLn = tcpLn
	s.udpConn = udpConn
	s.rawConns = make(map[string]net.Conn)
	s.tcpSessions = make(map[string]*tcpSession)
	s.udpSessions = make(map[string]*udpSession)
	s.stopCh = stopCh
	s.startTime = time.Now()
	s.dataLogSeq.Store(0)
	if tcpLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(tcpLn, stopCh)
	}
	if udpConn != nil {
		s.wg.Add(1)
		go s.udpLoop(udpConn, stopCh)
	}
	s.wg.Add(2)
	go s.streamLoop(stopCh)
	go s.simLoop(stopCh)
	s.mu.Unlock()

	s.gov.MarkStarted()
	s.logSys("START", fmt.Sprintf(
		core.Tr("IEEE C37.118 PMU/PDC 服务端已启动: %s (ID=%d, PMU=%d, %d fps, %s)", "IEEE C37.118 PMU/PDC server started: %s (ID=%d, PMUs=%d, %d fps, %s)"),
		s.ListenAddr(), cfg.IDCode, len(cfg.PMUs), cfg.DataRate, cfg.DataFormat,
	), false)
	s.emitData(true)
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
	ln := s.tcpLn
	uc := s.udpConn
	s.stopCh = nil
	s.tcpLn = nil
	s.udpConn = nil
	conns := make([]net.Conn, 0, len(s.rawConns))
	for _, c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[string]net.Conn)
	s.tcpSessions = make(map[string]*tcpSession)
	s.udpSessions = make(map[string]*udpSession)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("IEEE C37.118 服务端已停止", "IEEE C37.118 server stopped"), false)
	if s.host != nil {
		s.host.NotifyStopped(core.Tr("IEEE C37.118 服务端已停止", "IEEE C37.118 server stopped"))
	}
	s.emitData(true)
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if !running {
				return
			}
			select {
			case <-stopCh:
				return
			default:
			}
			s.logSys("ERROR", fmt.Sprintf(core.Tr("接收 TCP 连接异常: %v", "TCP accept error: %v"), err), true)
			continue
		}
		peer := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			s.logSys("REJECT", fmt.Sprintf(core.Tr("拒绝 PDC 连接 %s: %s", "Rejected PDC %s: %s"), peer, reason), true)
			_ = conn.Close()
			continue
		}
		connID := fmt.Sprintf("tcp-%s-%d", peer, time.Now().UnixNano())
		sess := &tcpSession{id: connID, conn: conn, peer: peer}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		autoStream := s.cfg.AutoStreamOnConnect
		s.rawConns[connID] = conn
		s.tcpSessions[connID] = sess
		s.mu.Unlock()

		sess.streaming.Store(autoStream)
		s.gov.RegisterConn(connID, peer, "PDC (idle)", func() {
			_ = conn.Close()
		})
		if autoStream {
			s.gov.SetConnIdentity(connID, "PDC (streaming)")
		}
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("PDC 客户端已连接: %s", "PDC client connected: %s"), peer), false)
		s.emitData(true)

		s.wg.Add(1)
		go s.handleTCPConn(sess, stopCh)
	}
}

func (s *Server) handleTCPConn(sess *tcpSession, stopCh <-chan struct{}) {
	defer func() {
		_ = sess.conn.Close()
		s.mu.Lock()
		delete(s.rawConns, sess.id)
		delete(s.tcpSessions, sess.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(sess.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("PDC 客户端已断开: %s", "PDC client disconnected: %s"), sess.peer), false)
		s.emitData(true)
		s.wg.Done()
	}()

	for {
		select {
		case <-stopCh:
			return
		default:
		}
		raw, skipped, err := ReadTCPFrame(sess.conn)
		if len(skipped) > 0 {
			s.gov.IncRx(len(skipped))
			s.gov.IncError()
			s.gov.TouchConn(sess.id, len(skipped), 0, true)
			s.logFrame(core.DirRX, sess.peer, skipped, false, true)
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			if errors.Is(err, ErrBadCRC) || errors.Is(err, ErrBadFrameSize) {
				s.badCRCCnt.Add(1)
				s.gov.IncRx(len(raw))
				s.gov.IncError()
				s.gov.TouchConn(sess.id, len(raw), 0, true)
				s.logFrame(core.DirRX, sess.peer, raw, false, true)
				continue
			}
			select {
			case <-stopCh:
				return
			default:
			}
			if len(raw) > 0 && !errors.Is(err, io.ErrUnexpectedEOF) {
				s.gov.IncRx(len(raw))
				s.gov.IncError()
				s.gov.TouchConn(sess.id, len(raw), 0, true)
				s.logFrame(core.DirRX, sess.peer, raw, false, true)
			}
			return
		}
		s.processIncomingFrame(sess.id, sess.peer, raw, sess.send, func() { _ = sess.conn.Close() }, func(on bool) {
			sess.streaming.Store(on)
			if on {
				s.gov.SetConnIdentity(sess.id, "PDC (streaming)")
			} else {
				s.gov.SetConnIdentity(sess.id, "PDC (idle)")
			}
		}, func(stat uint16) {
			sess.pendingStatFault.Store(uint32(stat))
		}, true)
	}
}

func (s *Server) udpLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		raw := append([]byte(nil), buf[:n]...)
		peer := addr.String()
		s.gov.TouchPeer(peer, len(raw), 0, false)

		send := func(b []byte) error {
			_, werr := conn.WriteToUDP(b, addr)
			return werr
		}
		s.processIncomingFrame("", peer, raw, send, func() {}, func(on bool) {
			s.mu.Lock()
			us, ok := s.udpSessions[peer]
			if !ok {
				us = &udpSession{addr: addr, peer: peer}
				s.udpSessions[peer] = us
			}
			us.streaming = on
			us.lastSeen = time.Now()
			s.mu.Unlock()
			if on {
				s.gov.SetPeerIdentity(peer, "PDC (streaming)")
			} else {
				s.gov.SetPeerIdentity(peer, "PDC (idle)")
			}
		}, func(stat uint16) {
			s.mu.Lock()
			us, ok := s.udpSessions[peer]
			if !ok {
				us = &udpSession{addr: addr, peer: peer}
				s.udpSessions[peer] = us
			}
			us.pendingStatFault = stat
			us.lastSeen = time.Now()
			s.mu.Unlock()
		}, false)
	}
}

func (s *Server) processIncomingFrame(
	connID, peer string,
	raw []byte,
	send func([]byte) error,
	closeFn func(),
	setStream func(bool),
	setPendingStat func(uint16),
	isTCP bool,
) {
	h, _, verr := VerifyFrame(raw)
	if verr != nil {
		s.badCRCCnt.Add(1)
		s.gov.IncRx(len(raw))
		s.gov.IncError()
		if connID != "" {
			s.gov.TouchConn(connID, len(raw), 0, true)
		} else {
			s.gov.TouchPeer(peer, 0, 0, true)
		}
		s.logFrame(core.DirRX, peer, raw, false, true)
		return
	}

	s.gov.IncRx(len(raw))
	if connID != "" {
		s.gov.TouchConn(connID, len(raw), 0, false)
	}
	s.logFrame(core.DirRX, peer, raw, false, false)

	if h.FrameType != FrameTypeCMD {
		return
	}
	_, cmd, _, err := DecodeCommandFrame(raw)
	if err != nil {
		s.gov.IncError()
		return
	}
	s.cmdRecvCnt.Add(1)
	if !isTCP {
		s.mu.Lock()
		if us, ok := s.udpSessions[peer]; ok {
			us.lastSeen = time.Now()
		}
		s.mu.Unlock()
	}

	op := CmdShort(cmd)
	if s.gov.IsOpDisabled(op) || s.gov.IsOpDisabled(fmt.Sprintf("%d", cmd)) {
		s.gov.IncDropped()
		s.logSys("DROP", fmt.Sprintf(core.Tr("命令 %s 已被禁用，已丢弃", "Command %s is disabled and dropped"), op), true)
		s.emitData(false)
		return
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}

	target := fmt.Sprintf("%d", h.IDCode)
	fault, hasFault := s.gov.MatchFault(op, target)
	if !hasFault {
		fault, hasFault = s.gov.MatchFault(fmt.Sprintf("%d", cmd), target)
	}
	if hasFault {
		switch fault.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入: 丢弃 %s 响应", "Fault injection: dropped %s response"), op), true)
			s.emitData(false)
			return
		case core.FaultDisconnect:
			if isTCP {
				s.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入: 收到 %s 后断开连接", "Fault injection: disconnect on %s"), op), true)
				closeFn()
				return
			}
		case core.FaultDelay:
			if fault.Delay > 0 {
				time.Sleep(fault.Delay)
			}
		case core.FaultErrorCode:
			statErr := parseStatCode(fault.ErrorCode)
			setPendingStat(statErr)
			s.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入: 将在下帧 Data STAT 置位 0x%04X", "Fault injection: arming Data STAT=0x%04X"), statErr), true)
		}
	}

	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	now := time.Now().UTC()
	soc, frac := TimeToSOCFrac(now, cfg.TimeBase)

	var resp []byte
	switch cmd {
	case CmdDataOff:
		setStream(false)
		s.emitData(true)
		return
	case CmdDataOn:
		setStream(true)
		s.emitData(true)
		return
	case CmdSendHDR:
		resp, _ = EncodeHeaderFrame(cfg.IDCode, soc, 0x00, frac, cfg.HeaderText)
	case CmdSendCFG1:
		resp, _ = EncodeConfig12(FrameTypeCFG1, cfg.IDCode, soc, 0x00, frac, cfg.BuildConfigFrame(FrameTypeCFG1))
	case CmdSendCFG2:
		resp, _ = EncodeConfig12(FrameTypeCFG2, cfg.IDCode, soc, 0x00, frac, cfg.BuildConfigFrame(FrameTypeCFG2))
	case CmdSendCFG3:
		resp, _ = EncodeConfig3(cfg.IDCode, soc, 0x00, frac, cfg.BuildConfigFrame(FrameTypeCFG3))
	case CmdExtended:
		return
	default:
		return
	}

	if len(resp) == 0 {
		return
	}
	faulted := false
	if hasFault {
		if fault.Action == core.FaultCorruptChecksum && len(resp) >= 2 {
			resp = core.ApplyFrameFault(fault.Action, resp, len(resp)-2, len(resp)-1)
			faulted = true
		} else if fault.Action == core.FaultTruncate && len(resp) > 2 {
			resp = core.ApplyFrameFault(fault.Action, resp)
			faulted = true
		}
	}

	if err := send(resp); err != nil {
		s.gov.IncError()
		return
	}
	s.gov.IncTx(len(resp))
	if connID != "" {
		s.gov.TouchConn(connID, 0, len(resp), faulted)
	} else {
		s.gov.TouchPeer(peer, 0, len(resp), faulted)
	}
	s.logFrame(core.DirTX, peer, resp, false, faulted)
	s.emitData(false)
}

func (s *Server) streamLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		s.mu.RLock()
		rate := s.cfg.DataRate
		s.mu.RUnlock()
		var interval time.Duration
		if rate > 0 {
			interval = time.Second / time.Duration(rate)
		} else if rate < 0 {
			interval = time.Duration(-rate) * time.Second
		} else {
			interval = 100 * time.Millisecond
		}
		if interval < 8*time.Millisecond {
			interval = 8 * time.Millisecond
		}

		timer := time.NewTimer(interval)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}

		s.mu.RLock()
		var tcpTargets []*tcpSession
		for _, ts := range s.tcpSessions {
			if ts.streaming.Load() {
				tcpTargets = append(tcpTargets, ts)
			}
		}
		var udpTargets []udpSession
		for _, us := range s.udpSessions {
			if us.streaming {
				udpTargets = append(udpTargets, *us)
			}
		}
		uc := s.udpConn
		cfg := s.cfg
		cf := s.activeCFG
		elapsed := time.Since(s.startTime).Seconds()
		s.mu.RUnlock()

		// Build live measurement blocks even with no subscribers so Server UI stays live.
		now := time.Now().UTC()
		soc, frac := TimeToSOCFrac(now, cfg.TimeBase)
		blocks, views := s.buildLiveBlocks(cfg, elapsed, now)

		s.mu.Lock()
		s.lastData = views
		s.mu.Unlock()

		if len(tcpTargets) == 0 && (uc == nil || len(udpTargets) == 0) {
			s.emitData(false)
			continue
		}

		// Check global DATA disabled op.
		if s.gov.IsOpDisabled("DATA") {
			s.gov.IncDropped()
			continue
		}

		for _, ts := range tcpTargets {
			pendStat := uint16(ts.pendingStatFault.Swap(0))
			s.sendDataFrame(cfg, cf, soc, frac, blocks, pendStat, ts.id, ts.peer, ts.send, func() { _ = ts.conn.Close() }, true)
		}
		if uc != nil {
			for _, us := range udpTargets {
				pendStat := us.pendingStatFault
				if pendStat != 0 {
					s.mu.Lock()
					if cur, ok := s.udpSessions[us.peer]; ok {
						cur.pendingStatFault = 0
					}
					s.mu.Unlock()
				}
				addr := us.addr
				s.sendDataFrame(cfg, cf, soc, frac, blocks, pendStat, "", us.peer, func(b []byte) error {
					_, werr := uc.WriteToUDP(b, addr)
					return werr
				}, func() {}, false)
			}
		}
		s.emitData(false)
	}
}

func (s *Server) sendDataFrame(
	cfg ServerConfig,
	cf *ConfigFrame,
	soc, frac uint32,
	baseBlocks []PMUDataBlock,
	pendingStat uint16,
	connID, peer string,
	send func([]byte) error,
	closeFn func(),
	isTCP bool,
) {
	blocks := make([]PMUDataBlock, len(baseBlocks))
	for i, b := range baseBlocks {
		b.Stat |= pendingStat
		b.Phasors = append([]PhasorSample(nil), b.Phasors...)
		b.Analogs = append([]float64(nil), b.Analogs...)
		b.Digitals = append([]uint16(nil), b.Digitals...)
		blocks[i] = b
	}

	faulted := pendingStat != 0
	fault, hasFault := s.gov.MatchFault("DATA", fmt.Sprintf("%d", cfg.IDCode))
	if hasFault {
		switch fault.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			return
		case core.FaultDisconnect:
			if isTCP {
				s.logSys("FAULT", core.Tr("故障注入: 推送 Data 帧时断开连接", "Fault injection: disconnect on Data push"), true)
				closeFn()
				return
			}
		case core.FaultDelay:
			if fault.Delay > 0 {
				time.Sleep(fault.Delay)
			}
		case core.FaultErrorCode:
			st := parseStatCode(fault.ErrorCode)
			for i := range blocks {
				blocks[i].Stat |= st
			}
			faulted = true
		}
	}

	raw, err := EncodeDataFrame(cfg.IDCode, soc, 0x00, frac, cf, blocks)
	if err != nil {
		s.gov.IncError()
		return
	}
	if hasFault {
		if fault.Action == core.FaultCorruptChecksum && len(raw) >= 2 {
			raw = core.ApplyFrameFault(fault.Action, raw, len(raw)-2, len(raw)-1)
			faulted = true
		} else if fault.Action == core.FaultTruncate && len(raw) > 2 {
			raw = core.ApplyFrameFault(fault.Action, raw)
			faulted = true
		}
	}

	if err := send(raw); err != nil {
		s.gov.IncError()
		return
	}
	s.dataSentCnt.Add(1)
	s.gov.IncTx(len(raw))
	if connID != "" {
		s.gov.TouchConn(connID, 0, len(raw), faulted)
	} else {
		s.gov.TouchPeer(peer, 0, len(raw), faulted)
	}
	s.logFrame(core.DirTX, peer, raw, true, faulted)
}

func (s *Server) buildLiveBlocks(cfg ServerConfig, elapsed float64, now time.Time) ([]PMUDataBlock, []LivePMUView) {
	blocks := make([]PMUDataBlock, 0, len(cfg.PMUs))
	views := make([]LivePMUView, 0, len(cfg.PMUs))

	for i, pmu := range cfg.PMUs {
		fnom := float64(pmu.FNomHz)
		if fnom == 0 {
			fnom = 50
		}
		// Smooth sinusoidal frequency drift + analytical derivative ROCOF (Hz/s).
		omega := 2 * math.Pi * 0.1
		freq := fnom + pmu.FreqDriftHz*math.Sin(omega*elapsed+float64(i)*0.7)
		dfreq := pmu.FreqDriftHz * omega * math.Cos(omega*elapsed+float64(i)*0.7)

		s.mu.RLock()
		if v, ok := s.simVals[fmt.Sprintf("%d:FREQ", pmu.IDCode)]; ok {
			freq = v
		}
		s.mu.RUnlock()

		blk := PMUDataBlock{
			Stat:     0x0000,
			Phasors:  make([]PhasorSample, len(pmu.Phasors)),
			FreqHz:   freq,
			DFreqHzS: dfreq,
			Analogs:  make([]float64, len(pmu.Analogs)),
			Digitals: append([]uint16(nil), pmu.Digitals...),
		}
		view := LivePMUView{
			StationName: pmu.StationName,
			IDCode:      pmu.IDCode,
			FNomHz:      pmu.FNomHz,
			Stat:        0x0000,
			StatHex:     "0x0000",
			StatText:    formatStatFlags(0x0000),
			FreqHz:      freq,
			DFreqHzS:    dfreq,
			Timestamp:   formatTimeShort(now),
			Phasors:     make([]LivePhasorView, len(pmu.Phasors)),
			Analogs:     make([]LiveAnalogView, len(pmu.Analogs)),
			Digitals:    make([]LiveDigitalView, len(pmu.Digitals)),
		}

		// Slowly rotating phase slip proportional to integrated frequency deviation.
		slipDeg := 360.0 * (freq - fnom) * 0.5
		for j, ph := range pmu.Phasors {
			mag := ph.Magnitude * (1.0 + 0.005*math.Sin(0.4*elapsed+float64(j)))
			s.mu.RLock()
			if v, ok := s.simVals[fmt.Sprintf("%d:%s", pmu.IDCode, ph.Name)]; ok {
				mag = v
			}
			s.mu.RUnlock()

			deg := ph.AngleDeg + slipDeg
			rad := deg * math.Pi / 180.0
			re := mag * math.Cos(rad)
			im := mag * math.Sin(rad)
			blk.Phasors[j] = PhasorSample{Mag: mag, AngleRad: rad, Real: re, Imag: im}
			u := "V"
			if ph.IsCurrent {
				u = "A"
			}
			view.Phasors[j] = LivePhasorView{
				Name:     ph.Name,
				Unit:     u,
				Mag:      mag,
				AngleDeg: normalizeAngleDeg(deg),
				Real:     re,
				Imag:     im,
			}
		}

		for j, an := range pmu.Analogs {
			val := an.Value * (1.0 + 0.01*math.Cos(0.3*elapsed+float64(j)))
			s.mu.RLock()
			if v, ok := s.simVals[fmt.Sprintf("%d:%s", pmu.IDCode, an.Name)]; ok {
				val = v
			}
			s.mu.RUnlock()
			blk.Analogs[j] = val
			view.Analogs[j] = LiveAnalogView{Name: an.Name, Value: val}
		}

		for j, dw := range pmu.Digitals {
			view.Digitals[j] = LiveDigitalView{
				Index:  j,
				RawHex: fmt.Sprintf("0x%04X", dw),
				Binary: fmt.Sprintf("%016b", dw),
				Value:  dw,
			}
		}

		blocks = append(blocks, blk)
		views = append(views, view)
	}
	return blocks, views
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)

	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			govCfg := s.gov.GetConfig()
			if len(govCfg.SimRules) == 0 {
				continue
			}
			s.mu.Lock()
			for _, rule := range govCfg.SimRules {
				if !rule.Enabled {
					continue
				}
				intv := time.Duration(rule.IntervalMs) * time.Millisecond
				if lt, ok := lastRun[rule.ID]; ok && now.Sub(lt) < intv {
					continue
				}
				lastRun[rule.ID] = now
				s.simTick++
				for _, pmu := range s.cfg.PMUs {
					if matchPMUSimTarget(rule.Target, pmu.IDCode, "FREQ") {
						k := fmt.Sprintf("%d:FREQ", pmu.IDCode)
						cur := s.simVals[k]
						if cur == 0 {
							cur = float64(pmu.FNomHz)
						}
						s.simVals[k] = core.EvalSimValue(rule, cur, s.simTick)
					}
					for _, ph := range pmu.Phasors {
						if matchPMUSimTarget(rule.Target, pmu.IDCode, ph.Name) {
							k := fmt.Sprintf("%d:%s", pmu.IDCode, ph.Name)
							cur := s.simVals[k]
							if cur == 0 {
								cur = ph.Magnitude
							}
							s.simVals[k] = core.EvalSimValue(rule, cur, s.simTick)
						}
					}
					for _, an := range pmu.Analogs {
						if matchPMUSimTarget(rule.Target, pmu.IDCode, an.Name) {
							k := fmt.Sprintf("%d:%s", pmu.IDCode, an.Name)
							cur := s.simVals[k]
							if cur == 0 {
								cur = an.Value
							}
							s.simVals[k] = core.EvalSimValue(rule, cur, s.simTick)
						}
					}
				}
			}
			s.mu.Unlock()
		}
	}
}

func matchPMUSimTarget(pattern string, idCode uint16, name string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" || p == "*" {
		return true
	}
	return p == strings.ToLower(name) || p == strings.ToLower(fmt.Sprintf("%d:%s", idCode, name))
}

func parseStatCode(s string) uint16 {
	t := strings.TrimSpace(s)
	if t == "" {
		return StatErrInvalid
	}
	if strings.HasPrefix(strings.ToLower(t), "0x") {
		if v, err := strconv.ParseUint(t[2:], 16, 16); err == nil {
			return uint16(v)
		}
	}
	if v, err := strconv.ParseUint(t, 16, 16); err == nil && (len(t) == 4) {
		return uint16(v)
	}
	if v, err := strconv.ParseUint(t, 10, 16); err == nil {
		return uint16(v)
	}
	return StatErrInvalid
}

func normalizeAngleDeg(deg float64) float64 {
	for deg > 180 {
		deg -= 360
	}
	for deg <= -180 {
		deg += 360
	}
	return deg
}

func (s *Server) SnapshotMap() map[string]any {
	s.mu.RLock()
	cfg := s.cfg
	cfg.PMUs = clonePMUs(s.cfg.PMUs)
	cfg.Governance = s.gov.GetConfig()
	running := s.running
	cfView := BuildConfigFrameView(s.activeCFG)
	lastData := append([]LivePMUView(nil), s.lastData...)
	streamCount := 0
	for _, ts := range s.tcpSessions {
		if ts.streaming.Load() {
			streamCount++
		}
	}
	for _, us := range s.udpSessions {
		if us.streaming {
			streamCount++
		}
	}
	s.mu.RUnlock()

	gs, conns := s.gov.Snapshot(cfg.Transport == TransportUDP || cfg.Transport == TransportBoth)
	stats := map[string]any{
		"startedAt":     gs.StartedAt,
		"uptimeSec":     gs.UptimeSec,
		"activeConns":   gs.ActiveConns,
		"totalRx":       gs.TotalRx,
		"totalTx":       gs.TotalTx,
		"rxBytes":       gs.RxBytes,
		"txBytes":       gs.TxBytes,
		"totalErrors":   gs.TotalErrors,
		"droppedFrames": gs.DroppedFrames,
		"rejectedConns": gs.RejectedConns,
		"faultHits":     gs.FaultHits,
		"lastSummary":   gs.LastSummary,
		"dataFrames":    s.dataSentCnt.Load(),
		"cmdFrames":     s.cmdRecvCnt.Load(),
		"badCrcCount":   s.badCRCCnt.Load(),
		"streamingCnt":  streamCount,
	}
	return map[string]any{
		"running":    running,
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"cfgView":    cfView,
		"liveData":   lastData,
		"stats":      stats,
		"conns":      conns,
	}
}

func (s *Server) logSys(fc, msg string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        fc,
		Summary:   msg,
		IsError:   isErr,
	})
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte, isNormalData bool, forceErr bool) {
	s.mu.RLock()
	everyN := s.cfg.LogDataEveryN
	cf := s.activeCFG
	s.mu.RUnlock()
	if isNormalData && !forceErr && everyN > 1 {
		seq := s.dataLogSeq.Add(1)
		if (seq-1)%uint64(everyN) != 0 {
			return
		}
	}
	sum, fc, fields, isErr := DescribeFrame(raw, cf)
	if forceErr {
		isErr = true
	}
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    core.FormatHexBytes(raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmitAt.Load() < 150 {
		return
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("c37118:data", s.SnapshotMap())
}

// Keep binary imported if needed for future helpers.
var _ = binary.BigEndian
