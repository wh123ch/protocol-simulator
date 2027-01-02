package bfd

import (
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

type serverSession struct {
	sess  *Session
	raddr *net.UDPAddr
}

// Server implements a multi-session BFD UDP peer (single-hop 3784 / multi-hop 4784 + optional echo 3785).
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu              sync.RWMutex
	cfg             ServerConfig
	running         bool
	conn            *net.UDPConn
	echoConn        *net.UDPConn
	stopCh          chan struct{}
	wakeCh          chan struct{}
	wg              sync.WaitGroup
	sessionsByLocal map[uint32]*serverSession
	sessionsByPeer  map[string]*serverSession
	nextDiscr       uint32
	lastEmitAt      atomic.Int64
	rxLogSeq        uint64
	txLogSeq        uint64

	echoRxCnt      atomic.Uint64
	echoTxCnt      atomic.Uint64
	discardedCnt   atomic.Uint64
	timeoutCnt     atomic.Uint64
	pollReplyCnt   atomic.Uint64
	authFailCnt    atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:            host,
		gov:             core.NewServerGov(cfg.Governance),
		cfg:             cfg,
		wakeCh:          make(chan struct{}, 1),
		sessionsByLocal: make(map[uint32]*serverSession),
		sessionsByPeer:  make(map[string]*serverSession),
		nextDiscr:       cfg.BaseDiscriminator,
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.SessionMode = s.cfg.SessionMode
		cfg.EchoPort = s.cfg.EchoPort
		cfg.EchoEnabled = s.cfg.EchoEnabled
	}
	s.cfg = cfg
	for _, entry := range s.sessionsByLocal {
		entry.sess.ControlPlaneIndep = cfg.ControlPlaneIndep
		entry.sess.RequiredMinEchoRxUs = cfg.RequiredMinEchoRxUs
		entry.sess.JitterEnabled = cfg.JitterEnabled
		entry.sess.Auth = cfg.authConfig()
		entry.sess.Passive = cfg.LocalRole != "active"
	}
	s.mu.Unlock()
	s.wake()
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

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.conn != nil {
		return "udp://" + s.conn.LocalAddr().String()
	}
	return fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) EchoListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.echoConn != nil {
		return "udp://" + s.echoConn.LocalAddr().String()
	}
	if s.cfg.EchoEnabled && s.cfg.SessionMode == SessionModeSingleHop {
		return fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.EchoPort)
	}
	return ""
}

func (s *Server) wake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	if err := cfg.authConfig().validate(); err != nil {
		return err
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("BFD 服务端已在运行", "BFD server is already running"))
	}
	s.mu.Unlock()

	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("BFD 控制端口 udp://%s 监听失败: %v", "BFD control listen on udp://%s failed: %v"), addr.String(), err), true)
		return err
	}

	var echoConn *net.UDPConn
	if cfg.EchoEnabled && cfg.SessionMode == SessionModeSingleHop {
		eAddr, eErr := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.EchoPort)))
		if eErr != nil {
			_ = conn.Close()
			return eErr
		}
		echoConn, eErr = net.ListenUDP("udp", eAddr)
		if eErr != nil {
			_ = conn.Close()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("BFD Echo 端口 udp://%s 监听失败: %v", "BFD Echo listen on udp://%s failed: %v"), eAddr.String(), eErr), true)
			return eErr
		}
	}

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.conn = conn
	s.echoConn = echoConn
	s.running = true
	s.stopCh = make(chan struct{})
	s.sessionsByLocal = make(map[uint32]*serverSession)
	s.sessionsByPeer = make(map[string]*serverSession)
	s.nextDiscr = cfg.BaseDiscriminator
	s.rxLogSeq = 0
	s.txLogSeq = 0
	stopCh := s.stopCh
	s.gov.MarkStarted()
	goroutines := 2
	if echoConn != nil {
		goroutines = 3
	}
	s.wg.Add(goroutines)
	s.mu.Unlock()

	echoInfo := core.Tr("禁用", "disabled")
	if echoConn != nil {
		echoInfo = "udp://" + echoConn.LocalAddr().String()
	}
	s.logSys("START", fmt.Sprintf(core.Tr("BFD 服务启动: control=udp://%s mode=%s role=%s echo=%s auth=%d Mult=%d TX=%dus RX=%dus", "BFD server started: control=udp://%s mode=%s role=%s echo=%s auth=%d Mult=%d TX=%dus RX=%dus"),
		conn.LocalAddr().String(), cfg.SessionMode, cfg.LocalRole, echoInfo, cfg.AuthType, cfg.DetectMult, cfg.DesiredMinTxUs, cfg.RequiredMinRxUs), false)

	go s.controlLoop(conn, stopCh)
	go s.timerLoop(conn, stopCh)
	if echoConn != nil {
		go s.echoLoop(echoConn, stopCh)
	}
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
	conn := s.conn
	echoConn := s.echoConn
	s.conn = nil
	s.echoConn = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if echoConn != nil {
		_ = echoConn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("BFD 服务已停止", "BFD server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.echoRxCnt.Store(0)
	s.echoTxCnt.Store(0)
	s.discardedCnt.Store(0)
	s.timeoutCnt.Store(0)
	s.pollReplyCnt.Store(0)
	s.authFailCnt.Store(0)
	s.emitData(true)
}

func (s *Server) allocLocalDiscrLocked() uint32 {
	for {
		d := s.nextDiscr
		s.nextDiscr++
		if s.nextDiscr == 0 {
			s.nextDiscr = 1
		}
		if d != 0 {
			if _, exists := s.sessionsByLocal[d]; !exists {
				return d
			}
		}
	}
}

func (s *Server) controlLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		now := time.Now()
		raw := append([]byte(nil), buf[:n]...)
		peer := raddr.String()

		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)

		pkt, decErr := DecodeControlPacket(raw)
		if decErr != nil {
			s.gov.IncError()
			s.discardedCnt.Add(1)
			s.gov.TouchPeer(peer, 0, 0, true)
			s.logControlFrame(core.DirRX, peer, raw, ControlPacket{}, true, true)
			s.emitData(false)
			continue
		}

		opName := controlOpName(pkt)
		if s.gov.IsOpDisabled(opName) {
			s.gov.IncDropped()
			s.logControlFrame(core.DirRX, peer, raw, pkt, true, false)
			s.emitData(false)
			continue
		}

		if d := s.gov.ResponseDelay(); d > 0 {
			if !sleepCancelable(d, stopCh) {
				return
			}
		}

		var faultOut core.FaultOutcome
		var faultHit bool
		if fo, hit := s.gov.MatchFault(opName, peer); hit {
			faultOut = fo
			faultHit = true
			if fo.Action == core.FaultDrop {
				s.gov.IncDropped()
				s.logControlFrame(core.DirRX, peer, raw, pkt, true, false)
				s.emitData(false)
				continue
			}
			if fo.Action == core.FaultDelay {
				if !sleepCancelable(fo.Delay, stopCh) {
					return
				}
			}
		}

		var (
			txRaw        []byte
			txPkt        ControlPacket
			txStateChg   bool
			txForceErr   bool
			logRx        bool
			sysEvents    []sysLogEntry
			peerIdentity string
		)

		s.mu.Lock()
		cfg := s.cfg
		var entry *serverSession
		createdNew := false
		if pkt.YourDiscr != 0 {
			entry = s.sessionsByLocal[pkt.YourDiscr]
		} else if pkt.State == StateDown || pkt.State == StateAdminDown {
			entry = s.sessionsByPeer[peer]
			if entry == nil {
				localDiscr := s.allocLocalDiscrLocked()
				sess := newSession(fmt.Sprintf("%#x", localDiscr), peer, sessionParams{
					LocalDiscr:          localDiscr,
					RemoteDiscr:         pkt.MyDiscr,
					DetectMult:          cfg.DetectMult,
					DesiredMinTxUs:      cfg.DesiredMinTxUs,
					RequiredMinRxUs:     cfg.RequiredMinRxUs,
					RequiredMinEchoRxUs: cfg.RequiredMinEchoRxUs,
					ControlPlaneIndep:   cfg.ControlPlaneIndep,
					DemandMode:          cfg.DemandMode,
					Passive:             cfg.LocalRole != "active",
					JitterEnabled:       cfg.JitterEnabled,
					Auth:                cfg.authConfig(),
				})
				entry = &serverSession{sess: sess, raddr: cloneUDPAddr(raddr)}
				s.sessionsByLocal[localDiscr] = entry
				s.sessionsByPeer[peer] = entry
				createdNew = true
				sysEvents = append(sysEvents, sysLogEntry{
					fc:      "CONNECT",
					summary: fmt.Sprintf(core.Tr("新建 BFD 会话: peer=%s LocalDiscr=%#x RemoteDiscr=%#x", "Created BFD session: peer=%s LocalDiscr=%#x RemoteDiscr=%#x"), peer, localDiscr, pkt.MyDiscr),
				})
			} else {
				entry.raddr = cloneUDPAddr(raddr)
			}
		}

		if entry == nil {
			s.mu.Unlock()
			s.gov.IncError()
			s.discardedCnt.Add(1)
			s.gov.TouchPeer(peer, 0, 0, true)
			s.logControlFrame(core.DirRX, peer, raw, pkt, true, true)
			s.emitData(false)
			continue
		}

		entry.raddr = cloneUDPAddr(raddr)
		out := entry.sess.applyControlPacket(pkt, len(raw), now)
		if !out.Accepted {
			if createdNew {
				delete(s.sessionsByLocal, entry.sess.LocalDiscr)
				if s.sessionsByPeer[peer] == entry {
					delete(s.sessionsByPeer, peer)
				}
				sysEvents = nil
			}
			if strings.HasPrefix(out.DiscardCode, "auth_") || out.DiscardCode == "missing_auth" || out.DiscardCode == "unexpected_auth" {
				s.authFailCnt.Add(1)
			}
			s.gov.IncError()
			s.discardedCnt.Add(1)
			s.gov.TouchPeer(peer, 0, 0, true)
			logRx = true
			sysEvents = append(sysEvents, sysLogEntry{
				fc:      "DISCARD",
				summary: fmt.Sprintf(core.Tr("丢弃 BFD 报文 (%s): %s", "Discarded BFD packet (%s): %s"), peer, out.DiscardReason),
				isErr:   true,
			})
		} else {
			logRx = shouldLogControl(pkt, pkt.Diag != DiagNone, out.StateChanged, cfg.LogEveryN, &s.rxLogSeq)
			peerIdentity = fmt.Sprintf("%s (Local=%#x Remote=%#x)", StateShort(entry.sess.State), entry.sess.LocalDiscr, entry.sess.RemoteDiscr)

			if out.StateChanged {
				sysEvents = append(sysEvents, sysLogEntry{
					fc:      "STATE",
					summary: fmt.Sprintf(core.Tr("会话 %#x 状态迁移: %s -> %s (Diag=%s)", "Session %#x state: %s -> %s (Diag=%s)"), entry.sess.LocalDiscr, StateShort(out.FromState), StateShort(out.ToState), DiagShort(entry.sess.LocalDiag)),
					isErr:   out.ToState == StateDown && entry.sess.LocalDiag != DiagNone,
				})
			}
			if out.PollCompleted {
				sysEvents = append(sysEvents, sysLogEntry{
					fc:      "FINAL",
					summary: fmt.Sprintf(core.Tr("会话 %#x 收到 Final，参数生效: TX=%dus RX=%dus Mult=%d", "Session %#x received Final, params active: TX=%dus RX=%dus Mult=%d"), entry.sess.LocalDiscr, entry.sess.ActiveTxUs, entry.sess.ActiveRxUs, entry.sess.DetectMult),
				})
			}

			// Immediate Final response (RFC 5880 §6.8.7), state-change TX, or immediate faulted reply.
			forceFaultReply := faultHit && (faultOut.Action == core.FaultCorruptChecksum || faultOut.Action == core.FaultTruncate || faultOut.Action == core.FaultErrorCode)
			if out.NeedFinal || out.NeedImmediate || forceFaultReply {
				if out.NeedFinal {
					s.pollReplyCnt.Add(1)
				}
				txPkt = entry.sess.buildPacket(out.NeedFinal)
				txStateChg = out.StateChanged
				if rawOut, eErr := txPkt.Encode(); eErr == nil {
					txRaw = rawOut
					if faultHit {
						txRaw, txForceErr = applyControlFault(txRaw, faultOut)
					}
					entry.sess.TxCount++
					entry.sess.LastTxAt = now
					entry.sess.scheduleNextTx(now)
				}
			}
		}
		s.mu.Unlock()

		if logRx {
			s.logControlFrame(core.DirRX, peer, raw, pkt, true, !out.Accepted)
		}
		for _, ev := range sysEvents {
			s.logSys(ev.fc, ev.summary, ev.isErr)
		}
		if peerIdentity != "" {
			s.gov.SetPeerIdentity(peer, peerIdentity)
		}
		if len(txRaw) > 0 {
			s.sendControlRaw(conn, raddr, txRaw, txPkt, txStateChg, txForceErr)
		}
		s.wake()
		s.emitData(out.StateChanged || out.PollCompleted || !out.Accepted)
	}
}

func (s *Server) isBlackholedForTX(pkt ControlPacket, peer string) bool {
	opName := controlOpName(pkt)
	if s.gov.IsOpDisabled(opName) {
		return true
	}
	g := s.gov.GetConfig()
	for _, r := range g.FaultRules {
		if !r.Enabled || r.Action != core.FaultDrop || r.Remaining > 0 {
			continue
		}
		if r.ProbPct > 0 && r.ProbPct < 100 {
			continue
		}
		op := strings.TrimSpace(r.Op)
		if op != "" && op != "*" && !strings.EqualFold(op, opName) {
			continue
		}
		tgt := strings.TrimSpace(r.Target)
		if tgt != "" && tgt != "*" && !strings.Contains(strings.ToLower(peer), strings.ToLower(tgt)) {
			continue
		}
		return true
	}
	return false
}

func (s *Server) timerLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	type pendingTx struct {
		raddr      *net.UDPAddr
		raw        []byte
		pkt        ControlPacket
		stateChg   bool
		sysFC      string
		sysSummary string
		sysErr     bool
	}

	for {
		select {
		case <-stopCh:
			return
		case <-s.wakeCh:
		case <-ticker.C:
		}

		now := time.Now()
		var sends []pendingTx

		s.mu.Lock()
		for _, entry := range s.sessionsByLocal {
			sess := entry.sess
			timedOut, recovered := sess.checkExpiry(now)
			if timedOut {
				s.timeoutCnt.Add(1)
				pkt := sess.buildPacket(false)
				if raw, err := pkt.Encode(); err == nil {
					sess.TxCount++
					sess.LastTxAt = now
					sess.scheduleNextTx(now)
					sends = append(sends, pendingTx{
						raddr:      cloneUDPAddr(entry.raddr),
						raw:        raw,
						pkt:        pkt,
						stateChg:   true,
						sysFC:      "DETECT_TIMEOUT",
						sysSummary: fmt.Sprintf(core.Tr("会话 %#x 检测超时 -> Down (Diag=1)", "Session %#x detection timeout -> Down (Diag=1)"), sess.LocalDiscr),
						sysErr:     true,
					})
				}
				continue
			}
			if recovered {
				pkt := sess.buildPacket(false)
				if raw, err := pkt.Encode(); err == nil {
					sess.TxCount++
					sess.LastTxAt = now
					sess.scheduleNextTx(now)
					sends = append(sends, pendingTx{
						raddr:      cloneUDPAddr(entry.raddr),
						raw:        raw,
						pkt:        pkt,
						stateChg:   true,
						sysFC:      "FLAP",
						sysSummary: fmt.Sprintf(core.Tr("会话 %#x 链路抖动结束，恢复握手", "Session %#x link flap ended, resuming handshake"), sess.LocalDiscr),
					})
				}
				continue
			}

			if !sess.shouldSendPeriodic() {
				continue
			}
			if sess.NextTxAt.IsZero() || !now.Before(sess.NextTxAt) {
				pkt := sess.buildPacket(false)
				if raw, err := pkt.Encode(); err == nil {
					sess.TxCount++
					sess.LastTxAt = now
					sess.scheduleNextTx(now)
					sends = append(sends, pendingTx{
						raddr: cloneUDPAddr(entry.raddr),
						raw:   raw,
						pkt:   pkt,
					})
				}
			}
		}
		s.mu.Unlock()

		for _, item := range sends {
			if item.sysFC != "" {
				s.logSys(item.sysFC, item.sysSummary, item.sysErr)
			}
			if item.raddr != nil {
				if s.isBlackholedForTX(item.pkt, item.raddr.String()) {
					s.gov.IncDropped()
					continue
				}
				s.sendControlRaw(conn, item.raddr, item.raw, item.pkt, item.stateChg, false)
			}
		}
		if len(sends) > 0 {
			s.emitData(false)
		}
	}
}

func (s *Server) echoLoop(echoConn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, raddr, err := echoConn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		raw := append([]byte(nil), buf[:n]...)
		peer := raddr.String()
		s.echoRxCnt.Add(1)
		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)
		s.logEchoFrame(core.DirRX, peer, raw)

		if s.gov.IsOpDisabled("ECHO") {
			s.gov.IncDropped()
			s.emitData(false)
			continue
		}
		if fo, hit := s.gov.MatchFault("ECHO", peer); hit {
			if fo.Action == core.FaultDrop {
				s.gov.IncDropped()
				s.emitData(false)
				continue
			}
			if fo.Action == core.FaultDelay {
				if !sleepCancelable(fo.Delay, stopCh) {
					return
				}
			}
			if fo.Action == core.FaultTruncate {
				raw = core.ApplyFrameFault(core.FaultTruncate, raw)
			}
		}

		// RFC 5881 §4: Loop Echo payload verbatim back to sender.
		if _, werr := echoConn.WriteToUDP(raw, raddr); werr != nil {
			s.gov.IncError()
			continue
		}
		s.echoTxCnt.Add(1)
		s.gov.IncTx(len(raw))
		s.gov.TouchPeer(peer, 0, len(raw), false)
		s.logEchoFrame(core.DirTX, peer, raw)
		s.emitData(false)
	}
}

func (s *Server) SetAdminDown(localDiscr uint32, down bool, diag uint8) error {
	s.mu.Lock()
	entry := s.findSessionLocked(localDiscr)
	if entry == nil {
		s.mu.Unlock()
		return errors.New(core.Tr("未找到匹配的 BFD 会话", "matching BFD session not found"))
	}
	entry.sess.setAdminDown(down, diag)
	pkt := entry.sess.buildPacket(false)
	raw, err := pkt.Encode()
	now := time.Now()
	raddr := cloneUDPAddr(entry.raddr)
	conn := s.conn
	if err == nil {
		entry.sess.TxCount++
		entry.sess.LastTxAt = now
		entry.sess.scheduleNextTx(now)
	}
	d := entry.sess.LocalDiscr
	s.mu.Unlock()

	s.logSys("ADMIN_DOWN", fmt.Sprintf(core.Tr("会话 %#x AdminDown=%v Diag=%d", "Session %#x AdminDown=%v Diag=%d"), d, down, diag), false)
	if conn != nil && raddr != nil && err == nil {
		s.sendControlRaw(conn, raddr, raw, pkt, true, false)
	}
	s.wake()
	s.emitData(true)
	return nil
}

func (s *Server) ResetSession(localDiscr uint32) error {
	s.mu.Lock()
	entry := s.findSessionLocked(localDiscr)
	if entry == nil {
		s.mu.Unlock()
		return errors.New(core.Tr("未找到匹配的 BFD 会话", "matching BFD session not found"))
	}
	entry.sess.resetSession()
	pkt := entry.sess.buildPacket(false)
	raw, err := pkt.Encode()
	now := time.Now()
	raddr := cloneUDPAddr(entry.raddr)
	conn := s.conn
	if err == nil {
		entry.sess.TxCount++
		entry.sess.LastTxAt = now
		entry.sess.scheduleNextTx(now)
	}
	d := entry.sess.LocalDiscr
	s.mu.Unlock()

	s.logSys("RESET", fmt.Sprintf(core.Tr("重置 BFD 会话 %#x -> Down", "Reset BFD session %#x -> Down"), d), false)
	if conn != nil && raddr != nil && err == nil {
		s.sendControlRaw(conn, raddr, raw, pkt, true, false)
	}
	s.wake()
	s.emitData(true)
	return nil
}

func (s *Server) SimulateFlap(localDiscr uint32, durationMs int) error {
	if durationMs <= 0 {
		durationMs = 1500
	}
	s.mu.Lock()
	entry := s.findSessionLocked(localDiscr)
	if entry == nil {
		s.mu.Unlock()
		return errors.New(core.Tr("未找到匹配的 BFD 会话", "matching BFD session not found"))
	}
	now := time.Now()
	entry.sess.startFlap(time.Duration(durationMs)*time.Millisecond, now)
	pkt := entry.sess.buildPacket(false)
	raw, err := pkt.Encode()
	raddr := cloneUDPAddr(entry.raddr)
	conn := s.conn
	if err == nil {
		entry.sess.TxCount++
		entry.sess.LastTxAt = now
		entry.sess.scheduleNextTx(now)
	}
	d := entry.sess.LocalDiscr
	s.mu.Unlock()

	s.logSys("FLAP", fmt.Sprintf(core.Tr("会话 %#x 模拟链路抖动 Down (%dms)", "Session %#x simulating link flap Down (%dms)"), d, durationMs), true)
	if conn != nil && raddr != nil && err == nil {
		s.sendControlRaw(conn, raddr, raw, pkt, true, false)
	}
	s.wake()
	s.emitData(true)
	return nil
}

func (s *Server) PollChange(u PollUpdate) error {
	s.mu.Lock()
	entry := s.findSessionLocked(u.LocalDiscr)
	if entry == nil {
		s.mu.Unlock()
		return errors.New(core.Tr("未找到匹配的 BFD 会话", "matching BFD session not found"))
	}
	now := time.Now()
	entry.sess.startPoll(u.DesiredMinTxUs, u.RequiredMinRxUs, u.DetectMult, now)
	pkt := entry.sess.buildPacket(false)
	raw, err := pkt.Encode()
	raddr := cloneUDPAddr(entry.raddr)
	conn := s.conn
	if err == nil {
		entry.sess.TxCount++
		entry.sess.LastTxAt = now
		entry.sess.scheduleNextTx(now)
	}
	d := entry.sess.LocalDiscr
	tx, rx, mult := entry.sess.DesiredMinTxUs, entry.sess.RequiredMinRxUs, entry.sess.DetectMult
	s.mu.Unlock()

	s.logSys("POLL", fmt.Sprintf(core.Tr("会话 %#x 发起 Poll (P=1): TX=%dus RX=%dus Mult=%d", "Session %#x sent Poll (P=1): TX=%dus RX=%dus Mult=%d"), d, tx, rx, mult), false)
	if conn != nil && raddr != nil && err == nil {
		s.sendControlRaw(conn, raddr, raw, pkt, false, false)
	}
	s.wake()
	s.emitData(true)
	return nil
}

func (s *Server) DeleteSession(localDiscr uint32) error {
	s.mu.Lock()
	entry, ok := s.sessionsByLocal[localDiscr]
	if !ok {
		s.mu.Unlock()
		return errors.New(core.Tr("未找到匹配的 BFD 会话", "matching BFD session not found"))
	}
	delete(s.sessionsByLocal, localDiscr)
	if peerEntry := s.sessionsByPeer[entry.sess.PeerAddr]; peerEntry == entry {
		delete(s.sessionsByPeer, entry.sess.PeerAddr)
	}
	s.mu.Unlock()
	s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("删除 BFD 会话: peer=%s LocalDiscr=%#x", "Deleted BFD session: peer=%s LocalDiscr=%#x"), entry.sess.PeerAddr, localDiscr), false)
	s.emitData(true)
	return nil
}

func (s *Server) findSessionLocked(localDiscr uint32) *serverSession {
	if localDiscr != 0 {
		return s.sessionsByLocal[localDiscr]
	}
	for _, entry := range s.sessionsByLocal {
		return entry
	}
	return nil
}

func (s *Server) sendControlRaw(conn *net.UDPConn, raddr *net.UDPAddr, raw []byte, pkt ControlPacket, stateChanged, forceErr bool) {
	if _, err := conn.WriteToUDP(raw, raddr); err != nil {
		s.gov.IncError()
		return
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchPeer(raddr.String(), 0, len(raw), forceErr)

	s.mu.Lock()
	logEvery := s.cfg.LogEveryN
	doLog := shouldLogControl(pkt, forceErr || pkt.Diag != DiagNone, stateChanged, logEvery, &s.txLogSeq)
	s.mu.Unlock()
	if doLog {
		s.logControlFrame(core.DirTX, raddr.String(), raw, pkt, true, forceErr)
	}
}

func (s *Server) logControlFrame(dir core.Direction, peer string, raw []byte, _ ControlPacket, forceLog, forceErr bool) {
	if !forceLog {
		return
	}
	sum, fc, fields, isErr := DescribeControlPacket(raw)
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
		RawHex:    SafeRawHex(raw, false),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logEchoFrame(dir core.Direction, peer string, raw []byte) {
	sum, fc, fields, isErr := DescribeEchoPacket(raw)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    SafeRawHex(raw, true),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      s.ListenAddr(),
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(true)
	cfg := s.GetConfig()

	s.mu.RLock()
	sessions := make([]SessionView, 0, len(s.sessionsByLocal))
	var upCnt, downCnt, initCnt, adminDownCnt int
	for _, entry := range s.sessionsByLocal {
		v := entry.sess.view()
		sessions = append(sessions, v)
		switch v.State {
		case StateUp:
			upCnt++
		case StateInit:
			initCnt++
		case StateAdminDown:
			adminDownCnt++
		default:
			downCnt++
		}
	}
	s.mu.RUnlock()

	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].LocalDiscr < sessions[j].LocalDiscr
	})

	return map[string]any{
		"running":        s.IsRunning(),
		"listenAddr":     s.ListenAddr(),
		"echoListenAddr": s.EchoListenAddr(),
		"config":         cfg,
		"conns":          conns,
		"sessions":       sessions,
		"stats": map[string]any{
			"startedAt":         st.StartedAt,
			"uptimeSec":         st.UptimeSec,
			"totalRx":           st.TotalRx,
			"totalTx":           st.TotalTx,
			"rxBytes":           st.RxBytes,
			"txBytes":           st.TxBytes,
			"totalErrors":       st.TotalErrors,
			"droppedFrames":     st.DroppedFrames,
			"faultHits":         st.FaultHits,
			"lastSummary":       st.LastSummary,
			"sessionCount":      len(sessions),
			"sessionsUp":        upCnt,
			"sessionsInit":      initCnt,
			"sessionsDown":      downCnt,
			"sessionsAdminDown": adminDownCnt,
			"echoRx":            s.echoRxCnt.Load(),
			"echoTx":            s.echoTxCnt.Load(),
			"discarded":         s.discardedCnt.Load(),
			"detectTimeouts":    s.timeoutCnt.Load(),
			"pollReplies":       s.pollReplyCnt.Load(),
			"authFailures":      s.authFailCnt.Load(),
		},
	}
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
	s.host.Emit("bfd:data", s.SnapshotMap())
}

type sysLogEntry struct {
	fc      string
	summary string
	isErr   bool
}

func controlOpName(pkt ControlPacket) string {
	if pkt.Poll {
		return "POLL"
	}
	switch pkt.State {
	case StateAdminDown:
		return "CONTROL_ADMIN_DOWN"
	case StateDown:
		return "CONTROL_DOWN"
	case StateInit:
		return "CONTROL_INIT"
	case StateUp:
		return "CONTROL_UP"
	default:
		return "CONTROL_DOWN"
	}
}

func applyControlFault(raw []byte, fo core.FaultOutcome) ([]byte, bool) {
	switch fo.Action {
	case core.FaultCorruptChecksum:
		out := append([]byte(nil), raw...)
		if len(out) >= 1 {
			// Flip Vers bits [7:5] (from 1 to 6) so peers reject invalid version.
			out[0] ^= 0xE0
		}
		return out, true
	case core.FaultTruncate:
		return core.ApplyFrameFault(core.FaultTruncate, raw), true
	case core.FaultErrorCode:
		out := append([]byte(nil), raw...)
		if len(out) >= 1 {
			diag := parseDiagCode(fo.ErrorCode)
			out[0] = (out[0] & 0xE0) | (diag & 0x1F)
		}
		return out, true
	default:
		return raw, false
	}
}

func parseDiagCode(s string) uint8 {
	t := strings.TrimSpace(s)
	if t == "" {
		return DiagNeighborSignaledDown
	}
	base := 10
	if strings.HasPrefix(t, "0x") || strings.HasPrefix(t, "0X") {
		base = 16
		t = t[2:]
	}
	v, err := strconv.ParseUint(t, base, 8)
	if err != nil || v > 31 {
		return DiagNeighborSignaledDown
	}
	return uint8(v)
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	ip := append(net.IP(nil), a.IP...)
	return &net.UDPAddr{IP: ip, Port: a.Port, Zone: a.Zone}
}

func sleepCancelable(d time.Duration, stopCh <-chan struct{}) bool {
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
