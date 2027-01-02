package ptp

import (
	"encoding/hex"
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

const maxTrackedPeers = 64

type trackedPeer struct {
	key         string
	eventAddr   *net.UDPAddr
	generalAddr *net.UDPAddr
	clockID     string
	lastSeen    time.Time
}

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu              sync.RWMutex
	cfg             ServerConfig
	running         bool
	eventConn       *net.UDPConn
	generalConn     *net.UDPConn
	mcastPrimaryEv  *net.UDPAddr
	mcastPrimaryGen *net.UDPAddr
	mcastPdelayEv   *net.UDPAddr
	mcastPdelayGen  *net.UDPAddr
	peers           map[string]trackedPeer
	stopCh          chan struct{}
	announceWakeCh  chan struct{}
	syncWakeCh      chan struct{}
	wg              sync.WaitGroup

	announceSeq atomic.Uint32
	syncSeq     atomic.Uint32
	lastEmitAt  atomic.Int64
	rxLogSeq    atomic.Uint64
	txLogSeq    atomic.Uint64

	announceSent       atomic.Uint64
	syncSent           atomic.Uint64
	followUpSent       atomic.Uint64
	delayReqRecv       atomic.Uint64
	delayRespSent      atomic.Uint64
	pdelayReqRecv      atomic.Uint64
	pdelayRespSent     atomic.Uint64
	pdelayFollowUpSent atomic.Uint64
	badPackets         atomic.Uint64
	domainMismatch     atomic.Uint64
	ignoredMsgs        atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:           host,
		gov:            core.NewServerGov(cfg.Governance),
		cfg:            cfg,
		peers:          make(map[string]trackedPeer),
		announceWakeCh: make(chan struct{}, 1),
		syncWakeCh:     make(chan struct{}, 1),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.UnicastPeers = append([]string(nil), s.cfg.UnicastPeers...)
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.EventPort = s.cfg.EventPort
		cfg.GeneralPort = s.cfg.GeneralPort
		cfg.MulticastEnabled = s.cfg.MulticastEnabled
		cfg.MulticastAddr = s.cfg.MulticastAddr
		cfg.PdelayMulticastAddr = s.cfg.PdelayMulticastAddr
		cfg.MulticastInterface = s.cfg.MulticastInterface
	}
	s.cfg = cfg
	s.mu.Unlock()
	s.wakeLoops()
	s.emitData(true)
}

func (s *Server) ApplyDataset(u DatasetUpdate) {
	s.mu.Lock()
	cfg := s.cfg
	if u.DomainNumber != nil {
		cfg.DomainNumber = *u.DomainNumber
	}
	if u.ClockIdentity != nil {
		cfg.ClockIdentity = *u.ClockIdentity
	}
	if u.Priority1 != nil {
		cfg.Priority1 = *u.Priority1
	}
	if u.ClockClass != nil {
		cfg.ClockClass = *u.ClockClass
	}
	if u.ClockAccuracy != nil {
		cfg.ClockAccuracy = *u.ClockAccuracy
	}
	if u.OffsetScaledLogVariance != nil {
		cfg.OffsetScaledLogVariance = *u.OffsetScaledLogVariance
	}
	if u.Priority2 != nil {
		cfg.Priority2 = *u.Priority2
	}
	if u.TimeSource != nil {
		cfg.TimeSource = *u.TimeSource
	}
	if u.StepsRemoved != nil {
		cfg.StepsRemoved = *u.StepsRemoved
	}
	if u.UtcOffset != nil {
		cfg.UtcOffset = *u.UtcOffset
	}
	if u.PtpTimescale != nil {
		cfg.PtpTimescale = *u.PtpTimescale
	}
	if u.TwoStep != nil {
		cfg.TwoStep = *u.TwoStep
	}
	if u.TimeOffsetNs != nil {
		cfg.TimeOffsetNs = *u.TimeOffsetNs
	}
	if u.CorrectionFieldNs != nil {
		cfg.CorrectionFieldNs = *u.CorrectionFieldNs
	}
	if u.AnnounceIntervalMs != nil {
		cfg.AnnounceIntervalMs = *u.AnnounceIntervalMs
	}
	if u.SyncIntervalMs != nil {
		cfg.SyncIntervalMs = *u.SyncIntervalMs
	}
	if u.LogEveryN != nil {
		cfg.LogEveryN = *u.LogEveryN
	}
	cfg.normalize()
	s.cfg = cfg
	s.mu.Unlock()
	s.wakeLoops()
	s.logSys("DATASET", fmt.Sprintf(core.Tr(
		"更新主钟数据集: dom=%d id=%s p1=%d cls=%d acc=0x%02X p2=%d twoStep=%v skew=%dns corr=%dns",
		"Updated GM dataset: dom=%d id=%s p1=%d cls=%d acc=0x%02X p2=%d twoStep=%v skew=%dns corr=%dns",
	), cfg.DomainNumber, cfg.ClockIdentity, cfg.Priority1, cfg.ClockClass, cfg.ClockAccuracy, cfg.Priority2, cfg.TwoStep, cfg.TimeOffsetNs, cfg.CorrectionFieldNs), false)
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

func (s *Server) wakeLoops() {
	select {
	case s.announceWakeCh <- struct{}{}:
	default:
	}
	select {
	case s.syncWakeCh <- struct{}{}:
	default:
	}
}

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.eventConn != nil && s.generalConn != nil {
		base := fmt.Sprintf("udp://%s (+%d)", s.eventConn.LocalAddr().String(), s.generalConn.LocalAddr().(*net.UDPAddr).Port)
		if s.cfg.MulticastEnabled && s.mcastPrimaryEv != nil {
			return fmt.Sprintf("%s [mcast %s]", base, s.mcastPrimaryEv.IP.String())
		}
		return base
	}
	base := fmt.Sprintf("udp://%s:%d/%d", s.cfg.Host, s.cfg.EventPort, s.cfg.GeneralPort)
	if s.cfg.MulticastEnabled {
		return fmt.Sprintf("%s [mcast %s]", base, s.cfg.MulticastAddr)
	}
	return base
}

func (s *Server) serverNow(offsetNs int64) time.Time {
	return time.Now().UTC().Add(time.Duration(offsetNs))
}

func (s *Server) myPortIdentity(cfg ServerConfig) PortIdentity {
	cid, err := ParseClockIdentity(cfg.ClockIdentity)
	if err != nil {
		cid, _ = ParseClockIdentity(DefaultServerClockID)
	}
	return PortIdentity{ClockID: cid, PortNumber: cfg.PortNumber}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("PTP 服务端已在运行", "PTP server is already running"))
	}
	s.mu.Unlock()

	var (
		evConn, genConn         *net.UDPConn
		mcEv, mcGen, pdEv, pdGn *net.UDPAddr
		err                     error
	)

	if cfg.MulticastEnabled {
		var ifi *net.Interface
		if cfg.MulticastInterface != "" {
			ifi, err = net.InterfaceByName(cfg.MulticastInterface)
			if err != nil {
				return fmt.Errorf(core.Tr("未找到组播网卡 %s: %w", "Multicast interface %s not found: %w"), cfg.MulticastInterface, err)
			}
		}
		mcEv, err = net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.MulticastAddr, strconv.Itoa(cfg.EventPort)))
		if err != nil {
			return err
		}
		mcGen, err = net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.MulticastAddr, strconv.Itoa(cfg.GeneralPort)))
		if err != nil {
			return err
		}
		pdEv, err = net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.PdelayMulticastAddr, strconv.Itoa(cfg.EventPort)))
		if err != nil {
			return err
		}
		pdGn, err = net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.PdelayMulticastAddr, strconv.Itoa(cfg.GeneralPort)))
		if err != nil {
			return err
		}
		evConn, err = net.ListenMulticastUDP("udp4", ifi, mcEv)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("加入 PTP 组播 %s 失败: %v（Windows/CI 回环请关闭 multicastEnabled）",
				"Failed to join PTP multicast %s: %v (disable multicastEnabled for loopback testing)"), mcEv.String(), err)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		genConn, err = net.ListenMulticastUDP("udp4", ifi, mcGen)
		if err != nil {
			_ = evConn.Close()
			msg := fmt.Sprintf(core.Tr("加入 PTP 组播 %s 失败: %v", "Failed to join PTP multicast %s: %v"), mcGen.String(), err)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
	} else {
		evAddr, rerr := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.EventPort)))
		if rerr != nil {
			return rerr
		}
		genAddr, rerr := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.GeneralPort)))
		if rerr != nil {
			return rerr
		}
		evConn, err = net.ListenUDP("udp4", evAddr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("PTP Event UDP 监听 %s 失败: %v", "PTP Event UDP listen on %s failed: %v"), evAddr.String(), err)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		genConn, err = net.ListenUDP("udp4", genAddr)
		if err != nil {
			_ = evConn.Close()
			msg := fmt.Sprintf(core.Tr("PTP General UDP 监听 %s 失败: %v", "PTP General UDP listen on %s failed: %v"), genAddr.String(), err)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
	}

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.eventConn = evConn
	s.generalConn = genConn
	s.mcastPrimaryEv = mcEv
	s.mcastPrimaryGen = mcGen
	s.mcastPdelayEv = pdEv
	s.mcastPdelayGen = pdGn
	s.peers = make(map[string]trackedPeer)
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(4)
	s.mu.Unlock()

	modeDesc := core.Tr("单播回环", "unicast loopback")
	if cfg.MulticastEnabled {
		modeDesc = fmt.Sprintf(core.Tr("组播 %s (Pdelay→%s)", "multicast %s (Pdelay→%s)"), cfg.MulticastAddr, cfg.PdelayMulticastAddr)
	}
	s.logSys("START", fmt.Sprintf(core.Tr(
		"PTP 服务启动: %s [%s] (dom=%d, id=%s, twoStep=%v, p1=%d, cls=%d, skew=%dns, 软件时间戳)",
		"PTP server started: %s [%s] (dom=%d, id=%s, twoStep=%v, p1=%d, cls=%d, skew=%dns, software timestamps)",
	), s.ListenAddr(), modeDesc, cfg.DomainNumber, cfg.ClockIdentity, cfg.TwoStep, cfg.Priority1, cfg.ClockClass, cfg.TimeOffsetNs), false)

	go s.serveLoop(evConn, true, stopCh)
	go s.serveLoop(genConn, false, stopCh)
	go s.announceLoop(stopCh)
	go s.syncLoop(stopCh)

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
	evConn := s.eventConn
	genConn := s.generalConn
	s.eventConn = nil
	s.generalConn = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if evConn != nil {
		_ = evConn.Close()
	}
	if genConn != nil {
		_ = genConn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("PTP 服务已停止", "PTP server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.announceSent.Store(0)
	s.syncSent.Store(0)
	s.followUpSent.Store(0)
	s.delayReqRecv.Store(0)
	s.delayRespSent.Store(0)
	s.pdelayReqRecv.Store(0)
	s.pdelayRespSent.Store(0)
	s.pdelayFollowUpSent.Store(0)
	s.badPackets.Store(0)
	s.domainMismatch.Store(0)
	s.ignoredMsgs.Store(0)
	s.emitData(true)
}

func (s *Server) serveLoop(conn *net.UDPConn, isEventPort bool, stopCh <-chan struct{}) {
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
		cfg := s.GetConfig()
		rxTime := s.serverNow(cfg.TimeOffsetNs)
		rxTS := TimeToTimestamp(rxTime)
		raw := append([]byte(nil), buf[:n]...)
		peer := raddr.String()

		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)
		s.logFrame(core.DirRX, peer, raw, cfg.LogEveryN)

		msg, derr := Decode(raw)
		if derr != nil {
			s.gov.IncError()
			s.badPackets.Add(1)
			s.gov.TouchPeer(peer, 0, 0, true)
			s.emitData(false)
			continue
		}

		if msg.Header.DomainNumber != cfg.DomainNumber {
			s.domainMismatch.Add(1)
			s.ignoredMsgs.Add(1)
			s.gov.SetPeerIdentity(peer, fmt.Sprintf("dom=%d (mismatch)", msg.Header.DomainNumber))
			s.emitData(false)
			continue
		}

		s.gov.SetPeerIdentity(peer, msg.Header.SourcePortIdentity.String())
		evTarget, genTarget := s.registerAndResolvePeer(raddr, isEventPort, msg.Header.SourcePortIdentity.ClockID.String(), cfg)

		switch msg.Header.MessageType {
		case MsgDelayReq:
			s.delayReqRecv.Add(1)
			s.handleDelayReq(msg, rxTS, genTarget, cfg, stopCh)
		case MsgPdelayReq:
			s.pdelayReqRecv.Add(1)
			s.handlePdelayReq(msg, rxTS, evTarget, genTarget, cfg, stopCh)
		default:
			s.ignoredMsgs.Add(1)
		}
		s.emitData(false)
	}
}

func (s *Server) registerAndResolvePeer(raddr *net.UDPAddr, isEventPort bool, clockID string, cfg ServerConfig) (evAddr, genAddr *net.UDPAddr) {
	ipCopy := append(net.IP(nil), raddr.IP...)
	if isEventPort {
		evAddr = &net.UDPAddr{IP: ipCopy, Port: raddr.Port}
		genPort := raddr.Port + 1
		if raddr.Port == cfg.EventPort {
			genPort = cfg.GeneralPort
		} else if raddr.Port >= 65535 {
			genPort = cfg.GeneralPort
		}
		genAddr = &net.UDPAddr{IP: ipCopy, Port: genPort}
	} else {
		genAddr = &net.UDPAddr{IP: ipCopy, Port: raddr.Port}
		evPort := raddr.Port - 1
		if raddr.Port == cfg.GeneralPort {
			evPort = cfg.EventPort
		} else if raddr.Port <= 1 {
			evPort = cfg.EventPort
		}
		evAddr = &net.UDPAddr{IP: ipCopy, Port: evPort}
	}

	if !cfg.MulticastEnabled {
		key := evAddr.String()
		s.mu.Lock()
		if _, exists := s.peers[key]; !exists && len(s.peers) >= maxTrackedPeers {
			var oldestKey string
			var oldestTime time.Time
			for k, p := range s.peers {
				if oldestKey == "" || p.lastSeen.Before(oldestTime) {
					oldestKey, oldestTime = k, p.lastSeen
				}
			}
			delete(s.peers, oldestKey)
		}
		s.peers[key] = trackedPeer{
			key:         key,
			eventAddr:   evAddr,
			generalAddr: genAddr,
			clockID:     clockID,
			lastSeen:    time.Now(),
		}
		s.mu.Unlock()
	}
	return evAddr, genAddr
}

func (s *Server) handleDelayReq(req Message, t4 Timestamp, genTarget *net.UDPAddr, cfg ServerConfig, stopCh <-chan struct{}) {
	if s.gov.IsOpDisabled("DELAY_REQ") || s.gov.IsOpDisabled("DELAY_RESP") {
		s.gov.IncDropped()
		return
	}
	if d := s.gov.ResponseDelay(); d > 0 {
		if !sleepCancelable(d, stopCh) {
			return
		}
	}

	dst := genTarget
	if cfg.MulticastEnabled && s.mcastPrimaryGen != nil {
		dst = s.mcastPrimaryGen
	}
	flags := s.commonFlags(cfg, false)
	if !cfg.MulticastEnabled {
		flags |= FlagUnicast
	}
	resp := Message{
		Header: Header{
			MessageType:        MsgDelayResp,
			MinorVersionPTP:    cfg.MinorVersionPTP,
			VersionPTP:         MajorVersionPTP2,
			DomainNumber:       cfg.DomainNumber,
			Flags:              flags,
			CorrectionField:    req.Header.CorrectionField + NsToCorrScaled(cfg.CorrectionFieldNs),
			SourcePortIdentity: s.myPortIdentity(cfg),
			SequenceID:         req.Header.SequenceID,
			ControlField:       ControlDelayResp,
			LogMessageInterval: defaultLogUnknown,
		},
		Timestamp:        t4,
		RequestingPortID: req.Header.SourcePortIdentity,
	}
	raw, err := resp.Encode()
	if err != nil {
		s.gov.IncError()
		return
	}
	if s.sendWithFault(false, "DELAY_RESP", dst, raw, cfg, stopCh) {
		s.delayRespSent.Add(1)
	}
}

func (s *Server) handlePdelayReq(req Message, t2 Timestamp, evTarget, genTarget *net.UDPAddr, cfg ServerConfig, stopCh <-chan struct{}) {
	if s.gov.IsOpDisabled("PDELAY_REQ") || s.gov.IsOpDisabled("PDELAY_RESP") {
		s.gov.IncDropped()
		return
	}
	if d := s.gov.ResponseDelay(); d > 0 {
		if !sleepCancelable(d, stopCh) {
			return
		}
	}

	evDst := evTarget
	genDst := genTarget
	if cfg.MulticastEnabled && s.mcastPdelayEv != nil && s.mcastPdelayGen != nil {
		evDst = s.mcastPdelayEv
		genDst = s.mcastPdelayGen
	}

	flags := s.commonFlags(cfg, cfg.TwoStep)
	if !cfg.MulticastEnabled {
		flags |= FlagUnicast
	}

	corrBase := NsToCorrScaled(cfg.CorrectionFieldNs)
	if cfg.TwoStep {
		resp := Message{
			Header: Header{
				MessageType:        MsgPdelayResp,
				MinorVersionPTP:    cfg.MinorVersionPTP,
				VersionPTP:         MajorVersionPTP2,
				DomainNumber:       cfg.DomainNumber,
				Flags:              flags,
				CorrectionField:    0,
				SourcePortIdentity: s.myPortIdentity(cfg),
				SequenceID:         req.Header.SequenceID,
				ControlField:       ControlOther,
				LogMessageInterval: defaultLogUnknown,
			},
			Timestamp:        t2,
			RequestingPortID: req.Header.SourcePortIdentity,
		}
		rawResp, err := resp.Encode()
		if err != nil {
			s.gov.IncError()
			return
		}
		t3TS := TimeToTimestamp(s.serverNow(cfg.TimeOffsetNs))
		if !s.sendWithFault(true, "PDELAY_RESP", evDst, rawResp, cfg, stopCh) {
			return
		}
		s.pdelayRespSent.Add(1)

		if s.gov.IsOpDisabled("PDELAY_RESP_FOLLOW_UP") {
			s.gov.IncDropped()
			return
		}
		fup := Message{
			Header: Header{
				MessageType:        MsgPdelayRespFollowUp,
				MinorVersionPTP:    cfg.MinorVersionPTP,
				VersionPTP:         MajorVersionPTP2,
				DomainNumber:       cfg.DomainNumber,
				Flags:              s.commonFlags(cfg, false),
				CorrectionField:    corrBase,
				SourcePortIdentity: s.myPortIdentity(cfg),
				SequenceID:         req.Header.SequenceID,
				ControlField:       ControlOther,
				LogMessageInterval: defaultLogUnknown,
			},
			Timestamp:        t3TS,
			RequestingPortID: req.Header.SourcePortIdentity,
		}
		if !cfg.MulticastEnabled {
			fup.Header.Flags |= FlagUnicast
		}
		rawFup, err := fup.Encode()
		if err != nil {
			s.gov.IncError()
			return
		}
		if s.sendWithFault(false, "PDELAY_RESP_FOLLOW_UP", genDst, rawFup, cfg, stopCh) {
			s.pdelayFollowUpSent.Add(1)
		}
		return
	}

	// 1-step P2P: embed turnaround (t3 - t2) + configured TC correction in Pdelay_Resp correctionField.
	t3TS := TimeToTimestamp(s.serverNow(cfg.TimeOffsetNs))
	turnaroundNs := TimestampDiffNs(t3TS, t2)
	if turnaroundNs < 0 {
		turnaroundNs = 0
	}
	resp := Message{
		Header: Header{
			MessageType:        MsgPdelayResp,
			MinorVersionPTP:    cfg.MinorVersionPTP,
			VersionPTP:         MajorVersionPTP2,
			DomainNumber:       cfg.DomainNumber,
			Flags:              flags,
			CorrectionField:    NsToCorrScaled(turnaroundNs) + corrBase,
			SourcePortIdentity: s.myPortIdentity(cfg),
			SequenceID:         req.Header.SequenceID,
			ControlField:       ControlOther,
			LogMessageInterval: defaultLogUnknown,
		},
		Timestamp:        t2,
		RequestingPortID: req.Header.SourcePortIdentity,
	}
	rawResp, err := resp.Encode()
	if err != nil {
		s.gov.IncError()
		return
	}
	if s.sendWithFault(true, "PDELAY_RESP", evDst, rawResp, cfg, stopCh) {
		s.pdelayRespSent.Add(1)
	}
}

func (s *Server) commonFlags(cfg ServerConfig, twoStep bool) uint16 {
	var f uint16
	if twoStep {
		f |= FlagTwoStep
	}
	if cfg.PtpTimescale {
		f |= FlagPtpTimescale
	}
	if cfg.UtcOffset != 0 {
		f |= FlagUtcOffsetValid
	}
	return f
}

func (s *Server) targets(cfg ServerConfig) []trackedPeer {
	if cfg.MulticastEnabled {
		s.mu.RLock()
		ev, gen := s.mcastPrimaryEv, s.mcastPrimaryGen
		s.mu.RUnlock()
		if ev != nil && gen != nil {
			return []trackedPeer{{key: ev.IP.String(), eventAddr: ev, generalAddr: gen}}
		}
		return nil
	}
	byKey := make(map[string]trackedPeer)
	s.mu.RLock()
	for k, p := range s.peers {
		byKey[k] = p
	}
	s.mu.RUnlock()
	for _, entry := range cfg.UnicastPeers {
		if p, ok := parsePeerEntry(entry, cfg.EventPort, cfg.GeneralPort); ok {
			byKey[p.key] = p
		}
	}
	out := make([]trackedPeer, 0, len(byKey))
	for _, p := range byKey {
		out = append(out, p)
	}
	return out
}

func parsePeerEntry(entry string, defaultEvPort, defaultGenPort int) (trackedPeer, bool) {
	s := strings.TrimSpace(entry)
	if s == "" {
		return trackedPeer{}, false
	}
	parts := strings.Split(s, ":")
	if len(parts) == 1 {
		ip := net.ParseIP(parts[0])
		if ip == nil {
			return trackedPeer{}, false
		}
		ev := &net.UDPAddr{IP: ip, Port: defaultEvPort}
		gn := &net.UDPAddr{IP: ip, Port: defaultGenPort}
		return trackedPeer{key: ev.String(), eventAddr: ev, generalAddr: gn}, true
	}
	if len(parts) == 2 {
		ip := net.ParseIP(parts[0])
		evPort, err := strconv.Atoi(parts[1])
		if ip == nil || err != nil || evPort <= 0 || evPort > 65535 {
			return trackedPeer{}, false
		}
		genPort := evPort + 1
		if evPort == defaultEvPort {
			genPort = defaultGenPort
		} else if evPort >= 65535 {
			genPort = defaultGenPort
		}
		ev := &net.UDPAddr{IP: ip, Port: evPort}
		gn := &net.UDPAddr{IP: ip, Port: genPort}
		return trackedPeer{key: ev.String(), eventAddr: ev, generalAddr: gn}, true
	}
	if len(parts) == 3 {
		ip := net.ParseIP(parts[0])
		evPort, err1 := strconv.Atoi(parts[1])
		genPort, err2 := strconv.Atoi(parts[2])
		if ip == nil || err1 != nil || err2 != nil || evPort <= 0 || evPort > 65535 || genPort <= 0 || genPort > 65535 {
			return trackedPeer{}, false
		}
		ev := &net.UDPAddr{IP: ip, Port: evPort}
		gn := &net.UDPAddr{IP: ip, Port: genPort}
		return trackedPeer{key: ev.String(), eventAddr: ev, generalAddr: gn}, true
	}
	return trackedPeer{}, false
}

// TriggerAnnounce immediately transmits an Announce message to multicast or all unicast peers.
func (s *Server) TriggerAnnounce() (int, error) {
	if !s.IsRunning() {
		return 0, errors.New(core.Tr("PTP 服务端未运行", "PTP server is not running"))
	}
	cfg := s.GetConfig()
	if s.gov.IsOpDisabled("ANNOUNCE") {
		s.gov.IncDropped()
		return 0, nil
	}
	peers := s.targets(cfg)
	if len(peers) == 0 {
		return 0, nil
	}
	myID := s.myPortIdentity(cfg)
	seq := uint16(s.announceSeq.Add(1))
	flags := s.commonFlags(cfg, cfg.TwoStep) | FlagTimeTraceable | FlagFreqTraceable
	if !cfg.MulticastEnabled {
		flags |= FlagUnicast
	}
	msg := Message{
		Header: Header{
			MessageType:        MsgAnnounce,
			MinorVersionPTP:    cfg.MinorVersionPTP,
			VersionPTP:         MajorVersionPTP2,
			DomainNumber:       cfg.DomainNumber,
			Flags:              flags,
			CorrectionField:    0,
			SourcePortIdentity: myID,
			SequenceID:         seq,
			ControlField:       ControlOther,
			LogMessageInterval: IntervalMsToLog2(cfg.AnnounceIntervalMs),
		},
		Timestamp:        TimeToTimestamp(s.serverNow(cfg.TimeOffsetNs)),
		CurrentUtcOffset: cfg.UtcOffset,
		GMPriority1:      cfg.Priority1,
		GMClockQuality: ClockQuality{
			ClockClass:              cfg.ClockClass,
			ClockAccuracy:           cfg.ClockAccuracy,
			OffsetScaledLogVariance: cfg.OffsetScaledLogVariance,
		},
		GMPriority2:  cfg.Priority2,
		GMIdentity:   myID.ClockID,
		StepsRemoved: cfg.StepsRemoved,
		TimeSource:   cfg.TimeSource,
	}
	raw, err := msg.Encode()
	if err != nil {
		return 0, err
	}
	s.mu.RLock()
	stopCh := s.stopCh
	s.mu.RUnlock()
	sent := 0
	for _, p := range peers {
		if s.sendWithFault(false, "ANNOUNCE", p.generalAddr, raw, cfg, stopCh) {
			sent++
			s.announceSent.Add(1)
		}
	}
	s.emitData(true)
	return sent, nil
}

// TriggerSync immediately transmits Sync (and Follow_Up if twoStep=true) to multicast or all unicast peers.
func (s *Server) TriggerSync() (int, error) {
	if !s.IsRunning() {
		return 0, errors.New(core.Tr("PTP 服务端未运行", "PTP server is not running"))
	}
	cfg := s.GetConfig()
	if s.gov.IsOpDisabled("SYNC") {
		s.gov.IncDropped()
		return 0, nil
	}
	peers := s.targets(cfg)
	if len(peers) == 0 {
		return 0, nil
	}
	myID := s.myPortIdentity(cfg)
	seq := uint16(s.syncSeq.Add(1))
	syncFlags := s.commonFlags(cfg, cfg.TwoStep)
	if !cfg.MulticastEnabled {
		syncFlags |= FlagUnicast
	}
	s.mu.RLock()
	stopCh := s.stopCh
	s.mu.RUnlock()

	t1TS := TimeToTimestamp(s.serverNow(cfg.TimeOffsetNs))
	syncTS := t1TS
	syncCorr := NsToCorrScaled(cfg.CorrectionFieldNs)
	if cfg.TwoStep {
		syncTS = Timestamp{} // precise t1 follows in Follow_Up
		syncCorr = 0
	}
	syncMsg := Message{
		Header: Header{
			MessageType:        MsgSync,
			MinorVersionPTP:    cfg.MinorVersionPTP,
			VersionPTP:         MajorVersionPTP2,
			DomainNumber:       cfg.DomainNumber,
			Flags:              syncFlags,
			CorrectionField:    syncCorr,
			SourcePortIdentity: myID,
			SequenceID:         seq,
			ControlField:       ControlSync,
			LogMessageInterval: IntervalMsToLog2(cfg.SyncIntervalMs),
		},
		Timestamp: syncTS,
	}
	rawSync, err := syncMsg.Encode()
	if err != nil {
		return 0, err
	}

	sent := 0
	for _, p := range peers {
		if !s.sendWithFault(true, "SYNC", p.eventAddr, rawSync, cfg, stopCh) {
			continue
		}
		sent++
		s.syncSent.Add(1)
		if cfg.TwoStep && !s.gov.IsOpDisabled("FOLLOW_UP") {
			fupFlags := s.commonFlags(cfg, false)
			if !cfg.MulticastEnabled {
				fupFlags |= FlagUnicast
			}
			fupMsg := Message{
				Header: Header{
					MessageType:        MsgFollowUp,
					MinorVersionPTP:    cfg.MinorVersionPTP,
					VersionPTP:         MajorVersionPTP2,
					DomainNumber:       cfg.DomainNumber,
					Flags:              fupFlags,
					CorrectionField:    NsToCorrScaled(cfg.CorrectionFieldNs),
					SourcePortIdentity: myID,
					SequenceID:         seq,
					ControlField:       ControlFollowUp,
					LogMessageInterval: IntervalMsToLog2(cfg.SyncIntervalMs),
				},
				Timestamp: t1TS,
			}
			rawFup, ferr := fupMsg.Encode()
			if ferr == nil {
				if s.sendWithFault(false, "FOLLOW_UP", p.generalAddr, rawFup, cfg, stopCh) {
					s.followUpSent.Add(1)
				}
			}
		}
	}
	s.emitData(true)
	return sent, nil
}

func (s *Server) announceLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		cfg := s.GetConfig()
		interval := cfg.AnnounceIntervalMs
		if interval <= 0 {
			select {
			case <-stopCh:
				return
			case <-s.announceWakeCh:
				continue
			}
		}
		timer := time.NewTimer(time.Duration(interval) * time.Millisecond)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-s.announceWakeCh:
			timer.Stop()
			continue
		case <-timer.C:
		}
		_, _ = s.TriggerAnnounce()
	}
}

func (s *Server) syncLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		cfg := s.GetConfig()
		interval := cfg.SyncIntervalMs
		if interval <= 0 {
			select {
			case <-stopCh:
				return
			case <-s.syncWakeCh:
				continue
			}
		}
		timer := time.NewTimer(time.Duration(interval) * time.Millisecond)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-s.syncWakeCh:
			timer.Stop()
			continue
		case <-timer.C:
		}
		_, _ = s.TriggerSync()
	}
}

func (s *Server) sendWithFault(useEvent bool, opName string, dst *net.UDPAddr, raw []byte, cfg ServerConfig, stopCh <-chan struct{}) bool {
	if dst == nil {
		return false
	}
	out := raw
	isErr := false
	if fo, hit := s.gov.MatchFault(opName, dst.String()); hit {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			return false
		case core.FaultDelay:
			if !sleepCancelable(fo.Delay, stopCh) {
				return false
			}
		case core.FaultTruncate:
			out = core.ApplyFrameFault(core.FaultTruncate, raw)
			isErr = true
		case core.FaultCorruptChecksum:
			// Corrupt versionPTP nibble (byte 1) or messageLength (byte 2..3) if specified.
			out = append([]byte(nil), raw...)
			if strings.Contains(strings.ToLower(fo.ErrorCode), "len") && len(out) >= 4 {
				out[2] ^= 0x01
				out[3] ^= 0xFF
			} else if len(out) >= 2 {
				out[1] ^= 0x0F // flips versionPTP 2 -> 13
			}
			isErr = true
		case core.FaultErrorCode:
			out = append([]byte(nil), raw...)
			code := strings.ToLower(strings.TrimSpace(fo.ErrorCode))
			switch code {
			case "bad_len":
				if len(out) >= 4 {
					out[3] += 10
				}
			case "bad_domain":
				if len(out) >= 5 {
					out[4] ^= 0xFF
				}
			default: // bad_ver
				if len(out) >= 2 {
					out[1] = (out[1] & 0xF0) | 0x01
				}
			}
			isErr = true
		}
	}

	s.mu.RLock()
	conn := s.generalConn
	if useEvent {
		conn = s.eventConn
	}
	s.mu.RUnlock()
	if conn == nil {
		return false
	}
	if _, err := conn.WriteToUDP(out, dst); err != nil {
		s.gov.IncError()
		return false
	}
	s.gov.IncTx(len(out))
	s.gov.TouchPeer(dst.String(), 0, len(out), isErr)
	s.logFrame(core.DirTX, dst.String(), out, cfg.LogEveryN)
	return true
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte, everyN int) {
	sum, fc, fields, isErr := DescribePacket(raw)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	var seq uint64
	if dir == core.DirTX {
		seq = s.txLogSeq.Add(1)
	} else {
		seq = s.rxLogSeq.Add(1)
	}
	if !isErr && everyN > 1 && seq > 1 && seq%uint64(everyN) != 0 {
		return
	}
	hexLimit := raw
	if len(hexLimit) > 128 {
		hexLimit = raw[:128]
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(hex.EncodeToString(hexLimit)),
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
	simNow := s.serverNow(cfg.TimeOffsetNs)
	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"conns":      conns,
		"clock": map[string]any{
			"serverTimeUtc":     simNow.Format(time.RFC3339Nano),
			"hostTimeUtc":       time.Now().UTC().Format(time.RFC3339Nano),
			"timeOffsetNs":      cfg.TimeOffsetNs,
			"correctionFieldNs": cfg.CorrectionFieldNs,
			"clockIdentity":     cfg.ClockIdentity,
			"domainNumber":      cfg.DomainNumber,
			"priority1":         cfg.Priority1,
			"clockClass":        cfg.ClockClass,
			"clockAccuracy":     cfg.ClockAccuracy,
			"priority2":         cfg.Priority2,
			"timeSource":        cfg.TimeSource,
			"twoStep":           cfg.TwoStep,
			"utcOffset":         cfg.UtcOffset,
			"timestampMode":     "software",
		},
		"stats": map[string]any{
			"startedAt":          st.StartedAt,
			"uptimeSec":          st.UptimeSec,
			"totalRx":            st.TotalRx,
			"totalTx":            st.TotalTx,
			"rxBytes":            st.RxBytes,
			"txBytes":            st.TxBytes,
			"totalErrors":        st.TotalErrors,
			"droppedFrames":      st.DroppedFrames,
			"faultHits":          st.FaultHits,
			"lastSummary":        st.LastSummary,
			"announceSent":       s.announceSent.Load(),
			"syncSent":           s.syncSent.Load(),
			"followUpSent":       s.followUpSent.Load(),
			"delayReqRecv":       s.delayReqRecv.Load(),
			"delayRespSent":      s.delayRespSent.Load(),
			"pdelayReqRecv":      s.pdelayReqRecv.Load(),
			"pdelayRespSent":     s.pdelayRespSent.Load(),
			"pdelayFollowUpSent": s.pdelayFollowUpSent.Load(),
			"badPackets":         s.badPackets.Load(),
			"domainMismatch":     s.domainMismatch.Load(),
			"ignoredMsgs":        s.ignoredMsgs.Load(),
		},
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmitAt.Load() < 200 {
		return
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("ptp:data", s.SnapshotMap())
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
