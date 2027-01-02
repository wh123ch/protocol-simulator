package netflow

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type cachedTemplate struct {
	entry    TemplateCacheEntry
	def      TemplateDef
	lastSeen time.Time
}

type seqTracker struct {
	initialized bool
	expected    uint32
	lastRaw     uint32
}

type talkerKey struct {
	srcIP   string
	dstIP   string
	proto   string
	dstPort uint16
}

type ipfixTCPConn struct {
	id          string
	remoteAddr  string
	conn        net.Conn
	closeOnce   sync.Once
	domainCount map[uint32]bool
}

func (c *ipfixTCPConn) closeGraceful() {
	c.closeOnce.Do(func() {
		if c.conn != nil {
			_ = c.conn.Close()
		}
	})
}

func (c *ipfixTCPConn) closeAbrupt() {
	c.closeOnce.Do(func() {
		if tc, ok := c.conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		if c.conn != nil {
			_ = c.conn.Close()
		}
	})
}

// Server implements a unified NetFlow v9 / IPFIX / sFlow v5 Collector.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu          sync.RWMutex
	cfg         ServerConfig
	running     bool
	stopCh      chan struct{}
	nf9Conn     *net.UDPConn
	ipfixUDP    *net.UDPConn
	sflowConn   *net.UDPConn
	ipfixTCPLn  net.Listener
	tcpConns    map[*ipfixTCPConn]struct{}
	templates   map[string]*cachedTemplate
	seqTrackers map[string]*seqTracker
	flows       []FlowRecord
	options     []OptionsRecord
	counters    map[string]*InterfaceCounter
	talkers     map[talkerKey]*TopTalker
	missAlerts  []MissingTemplateAlert
	seqAlerts   []SeqAlert

	nf9Pkts       atomic.Uint64
	ipfixPkts     atomic.Uint64
	sflowPkts     atomic.Uint64
	flowsDecoded  atomic.Uint64
	ctrsUpdated   atomic.Uint64
	missingTmplNo atomic.Uint64
	seqGapNo      atomic.Uint64
	malformedNo   atomic.Uint64
	faultDropNo   atomic.Uint64

	wg         sync.WaitGroup
	nextConnID atomic.Uint64
	nextRecID  atomic.Uint64
	lastEmitAt atomic.Int64
}

// NewServer creates a new unified Collector server instance.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:        host,
		gov:         core.NewServerGov(cfg.Governance),
		cfg:         cfg,
		tcpConns:    make(map[*ipfixTCPConn]struct{}),
		templates:   make(map[string]*cachedTemplate),
		seqTrackers: make(map[string]*seqTracker),
		counters:    make(map[string]*InterfaceCounter),
		talkers:     make(map[talkerKey]*TopTalker),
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
		cfg.Format = s.cfg.Format
		cfg.Transport = s.cfg.Transport
		cfg.NetFlow9Port = s.cfg.NetFlow9Port
		cfg.IPFIXPort = s.cfg.IPFIXPort
		cfg.IPFIXTCPEnabled = s.cfg.IPFIXTCPEnabled
		cfg.IPFIXTCPPort = s.cfg.IPFIXTCPPort
		cfg.SFlowPort = s.cfg.SFlowPort
	}
	if len(s.flows) > cfg.RingBufferSize {
		s.flows = append([]FlowRecord(nil), s.flows[len(s.flows)-cfg.RingBufferSize:]...)
	}
	s.cfg = cfg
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

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var parts []string
	if s.nf9Conn != nil {
		parts = append(parts, "nf9 udp://"+s.nf9Conn.LocalAddr().String())
	}
	if s.ipfixUDP != nil {
		parts = append(parts, "ipfix udp://"+s.ipfixUDP.LocalAddr().String())
	}
	if s.ipfixTCPLn != nil {
		parts = append(parts, "ipfix tcp://"+s.ipfixTCPLn.Addr().String())
	}
	if s.sflowConn != nil {
		parts = append(parts, "sflow udp://"+s.sflowConn.LocalAddr().String())
	}
	if len(parts) > 0 {
		return strings.Join(parts, " | ")
	}
	return fmt.Sprintf("nf9:%d / ipfix:%d / sflow:%d", s.cfg.effectiveNF9Port(), s.cfg.effectiveIPFIXUDPPort(), s.cfg.effectiveSFlowPort())
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.nf9Pkts.Store(0)
	s.ipfixPkts.Store(0)
	s.sflowPkts.Store(0)
	s.flowsDecoded.Store(0)
	s.ctrsUpdated.Store(0)
	s.missingTmplNo.Store(0)
	s.seqGapNo.Store(0)
	s.malformedNo.Store(0)
	s.faultDropNo.Store(0)
	s.mu.Lock()
	s.seqTrackers = make(map[string]*seqTracker)
	s.talkers = make(map[talkerKey]*TopTalker)
	s.missAlerts = nil
	s.seqAlerts = nil
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ClearFlows() {
	s.mu.Lock()
	s.flows = nil
	s.options = nil
	s.talkers = make(map[talkerKey]*TopTalker)
	s.missAlerts = nil
	s.seqAlerts = nil
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ClearCounters() {
	s.mu.Lock()
	s.counters = make(map[string]*InterfaceCounter)
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ClearTemplates() {
	s.mu.Lock()
	s.templates = make(map[string]*cachedTemplate)
	s.mu.Unlock()
	s.logSys("TEMPLATE_CLEAR", core.Tr("已清空全部缓存模板", "Cleared all cached templates"), false)
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// Start binds all configured UDP/TCP collector sockets.
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("NetFlow/IPFIX/sFlow 采集器已在运行", "NetFlow/IPFIX/sFlow collector is already running"))
	}
	s.mu.Unlock()

	var nf9Conn, ipfixUDP, sflowConn *net.UDPConn
	var ipfixTCPLn net.Listener
	cleanup := func() {
		if nf9Conn != nil {
			_ = nf9Conn.Close()
		}
		if ipfixUDP != nil {
			_ = ipfixUDP.Close()
		}
		if sflowConn != nil {
			_ = sflowConn.Close()
		}
		if ipfixTCPLn != nil {
			_ = ipfixTCPLn.Close()
		}
	}

	bindUDP := func(port int, label string) (*net.UDPConn, error) {
		addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", port)))
		if err != nil {
			return nil, err
		}
		c, err := net.ListenUDP("udp", addr)
		if err != nil {
			s.logSys("ERROR", fmt.Sprintf(core.Tr("%s UDP 监听失败 (%s): %v", "%s UDP listen failed (%s): %v"), label, addr.String(), err), true)
			return nil, err
		}
		return c, nil
	}

	var err error
	if cfg.wantNF9UDP() {
		if nf9Conn, err = bindUDP(cfg.effectiveNF9Port(), "NetFlow v9"); err != nil {
			cleanup()
			return err
		}
	}
	if cfg.wantIPFIXUDP() {
		if ipfixUDP, err = bindUDP(cfg.effectiveIPFIXUDPPort(), "IPFIX"); err != nil {
			cleanup()
			return err
		}
	}
	if cfg.wantSFlowUDP() {
		if sflowConn, err = bindUDP(cfg.effectiveSFlowPort(), "sFlow v5"); err != nil {
			cleanup()
			return err
		}
	}
	if cfg.wantIPFIXTCP() {
		addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.effectiveIPFIXTCPPort()))
		ipfixTCPLn, err = net.Listen("tcp", addr)
		if err != nil {
			cleanup()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("IPFIX TCP 监听失败 (%s): %v", "IPFIX TCP listen failed (%s): %v"), addr, err), true)
			return err
		}
	}
	if nf9Conn == nil && ipfixUDP == nil && sflowConn == nil && ipfixTCPLn == nil {
		return errors.New(core.Tr("未启用任何监听端口，请检查 format 与 transport 配置", "No collector listener enabled; check format and transport settings"))
	}

	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.nf9Conn = nf9Conn
	s.ipfixUDP = ipfixUDP
	s.sflowConn = sflowConn
	s.ipfixTCPLn = ipfixTCPLn
	s.stopCh = stopCh
	s.running = true
	s.gov.MarkStarted()
	if nf9Conn != nil {
		s.wg.Add(1)
		go s.udpLoop(nf9Conn, FormatNetFlow9, stopCh)
	}
	if ipfixUDP != nil {
		s.wg.Add(1)
		go s.udpLoop(ipfixUDP, FormatIPFIX, stopCh)
	}
	if sflowConn != nil {
		s.wg.Add(1)
		go s.udpLoop(sflowConn, FormatSFlow5, stopCh)
	}
	if ipfixTCPLn != nil {
		s.wg.Add(1)
		go s.acceptIPFIXTCP(ipfixTCPLn, stopCh)
	}
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("遥测采集器已启动: %s (单向无 ACK, format=%s)", "Telemetry collector started: %s (simplex no-ACK, format=%s)"), s.ListenAddr(), cfg.Format), false)
	s.emitData(true)
	return nil
}

// Stop closes all listeners and tracked TCP connections promptly (<2s even with live clients).
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	nf9Conn := s.nf9Conn
	ipfixUDP := s.ipfixUDP
	sflowConn := s.sflowConn
	ipfixTCPLn := s.ipfixTCPLn
	s.nf9Conn = nil
	s.ipfixUDP = nil
	s.sflowConn = nil
	s.ipfixTCPLn = nil
	s.stopCh = nil
	conns := make([]*ipfixTCPConn, 0, len(s.tcpConns))
	for tc := range s.tcpConns {
		conns = append(conns, tc)
	}
	s.tcpConns = make(map[*ipfixTCPConn]struct{})
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if nf9Conn != nil {
		_ = nf9Conn.Close()
	}
	if ipfixUDP != nil {
		_ = ipfixUDP.Close()
	}
	if sflowConn != nil {
		_ = sflowConn.Close()
	}
	if ipfixTCPLn != nil {
		_ = ipfixTCPLn.Close()
	}
	for _, tc := range conns {
		tc.closeGraceful()
	}
	s.wg.Wait()

	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("遥测采集器已停止", "Telemetry collector stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) udpLoop(conn *net.UDPConn, format string, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.gov.IncError()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("%s UDP 读取错误: %v", "%s UDP read error: %v"), strings.ToUpper(format), err), true)
			continue
		}
		peer := raddr.String()
		if s.gov.GetConfig().IPWhitelistEnabled {
			if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
				s.gov.IncDropped()
				s.logSys("REJECT", reason, true)
				continue
			}
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		s.processPacket(raw, format, TransportUDP, peer, peerHost(peer), nil, stopCh)
	}
}

func (s *Server) acceptIPFIXTCP(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.logSys("ERROR", fmt.Sprintf(core.Tr("IPFIX TCP Accept 错误: %v", "IPFIX TCP Accept error: %v"), err), true)
			return
		}
		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			_ = conn.Close()
			s.logSys("REJECT", reason, true)
			continue
		}

		// Lock and verify s.running BEFORE registering conn or calling wg.Add(1).
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		id := fmt.Sprintf("ipfix-tcp-%d", s.nextConnID.Add(1))
		tc := &ipfixTCPConn{
			id:          id,
			remoteAddr:  remote,
			conn:        conn,
			domainCount: make(map[uint32]bool),
		}
		s.tcpConns[tc] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, remote, "IPFIX/TCP", tc.closeGraceful)
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("IPFIX TCP 客户端接入: %s (%s)", "IPFIX TCP client connected: %s (%s)"), remote, id), false)
		s.emitData(true)
		go s.handleIPFIXTCP(tc, stopCh)
	}
}

func (s *Server) handleIPFIXTCP(tc *ipfixTCPConn, stopCh <-chan struct{}) {
	defer func() {
		s.mu.Lock()
		delete(s.tcpConns, tc)
		// RFC 7011 §8.1: closing a TCP transport session implicitly withdraws all its templates.
		prefix := tc.id + "|ipfix|"
		for k := range s.templates {
			if strings.HasPrefix(k, prefix) {
				delete(s.templates, k)
			}
		}
		s.mu.Unlock()
		s.gov.UnregisterConn(tc.id)
		tc.closeGraceful()
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("IPFIX TCP 客户端断开: %s (已隐式撤回会话模板)", "IPFIX TCP client disconnected: %s (session templates withdrawn)"), tc.remoteAddr), false)
		s.emitData(true)
		s.wg.Done()
	}()

	for {
		select {
		case <-stopCh:
			return
		default:
		}
		frame, err := ReadIPFIXStreamFrame(tc.conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if len(frame) > 0 && !errors.Is(err, io.EOF) {
				s.processMalformed(frame, FormatIPFIX, TransportTCP, tc.remoteAddr, tc, err, "")
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			s.gov.IncError()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("IPFIX TCP 分帧错误 (%s): %v", "IPFIX TCP framing error (%s): %v"), tc.remoteAddr, err), true)
			return
		}
		keep := s.processPacket(frame, FormatIPFIX, TransportTCP, tc.remoteAddr, tc.id, tc, stopCh)
		if !keep {
			return
		}
	}
}

func (s *Server) processMalformed(raw []byte, format, transport, peer string, tc *ipfixTCPConn, err error, faultNote string) {
	summary, fc, fields, _ := DescribeEnvelopeFields(raw, nil, format, err)
	if faultNote != "" {
		summary += " [" + faultNote + "]"
	}
	s.malformedNo.Add(1)
	s.gov.IncRx(len(raw))
	s.gov.IncError()
	s.gov.SetLastSummary(summary)
	if tc != nil {
		s.gov.TouchConn(tc.id, len(raw), 0, true)
	} else {
		s.gov.TouchPeer(peer, len(raw), 0, true)
		s.gov.SetPeerIdentity(peer, strings.ToUpper(format))
	}
	s.logFrame(core.DirRX, peer, fc, summary, raw, fields, true)
	s.emitData(false)
}

func (s *Server) processPacket(raw []byte, format, transport, peer, scopePeer string, tc *ipfixTCPConn, stopCh <-chan struct{}) (keepConn bool) {
	keepConn = true
	if s.gov.IsOpDisabled(format) || s.gov.IsOpDisabled(transport) {
		s.gov.IncDropped()
		s.faultDropNo.Add(1)
		summary, fc, fields, _ := DescribeEnvelopeFields(raw, nil, format, errors.New(core.Tr("已禁用规则丢弃", "Dropped by disabled-op rule")))
		s.logFrame(core.DirRX, peer, fc, summary, raw, fields, false)
		s.emitData(false)
		return true
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		sleepCancelable(d, stopCh)
	}

	var faultNote string
	opStr := fmt.Sprintf("%s %s", format, transport)
	if fo, hit := s.gov.MatchFault(opStr, peer); hit {
		switch fo.Action {
		case core.FaultDelay:
			if fo.Delay > 0 {
				sleepCancelable(fo.Delay, stopCh)
			}
			faultNote = fmt.Sprintf(core.Tr("异常注入: 延时 %s", "Fault injected: delay %s"), fo.Delay)
		case core.FaultDrop:
			s.gov.IncDropped()
			s.faultDropNo.Add(1)
			faultNote = core.Tr("异常注入: 静默丢包", "Fault injected: silent drop")
			s.processMalformed(raw, format, transport, peer, tc, errors.New(faultNote), "")
			return true
		case core.FaultCorruptChecksum:
			// Corrupt version/length header bytes so parser detects invalid packet.
			raw = core.ApplyFrameFault(core.FaultCorruptChecksum, raw, 0, 1)
			faultNote = core.Tr("异常注入: 损坏版本/报头", "Fault injected: corrupted version/header")
		case core.FaultTruncate:
			raw = core.ApplyFrameFault(core.FaultTruncate, raw)
			faultNote = fmt.Sprintf(core.Tr("异常注入: 截断至 %dB", "Fault injected: truncated to %dB"), len(raw))
		case core.FaultDisconnect:
			faultNote = core.Tr("异常注入: 强制断开 TCP 连接", "Fault injected: forced TCP disconnect")
			s.processMalformed(raw, format, transport, peer, tc, errors.New(faultNote), "")
			if tc != nil {
				tc.closeAbrupt()
				return false
			}
			return true
		}
	}

	// Build lookup function scoped by (scopePeer, format, domainID, tmplID).
	var env *DecodedFlowEnvelope
	var err error
	timeoutSec := s.GetConfig().TemplateTimeoutSec

	makeLookup := func(domainID uint32) TemplateLookup {
		return func(tid uint16) (TemplateDef, bool) {
			key := templateKey(scopePeer, format, domainID, tid)
			s.mu.Lock()
			defer s.mu.Unlock()
			ct, ok := s.templates[key]
			if !ok {
				return TemplateDef{}, false
			}
			if timeoutSec > 0 && time.Since(ct.lastSeen) > time.Duration(timeoutSec)*time.Second {
				delete(s.templates, key)
				return TemplateDef{}, false
			}
			ct.entry.UseCount++
			return ct.def, true
		}
	}

	switch format {
	case FormatNetFlow9:
		var domID uint32
		if len(raw) >= NF9HeaderSize {
			domID = uint32(raw[16])<<24 | uint32(raw[17])<<16 | uint32(raw[18])<<8 | uint32(raw[19])
		}
		env, err = DecodeNetFlow9(raw, peer, makeLookup(domID))
		if err == nil {
			s.nf9Pkts.Add(1)
		}
	case FormatIPFIX:
		var domID uint32
		if len(raw) >= IPFIXHeaderSize {
			domID = uint32(raw[12])<<24 | uint32(raw[13])<<16 | uint32(raw[14])<<8 | uint32(raw[15])
		}
		env, err = DecodeIPFIX(raw, peer, makeLookup(domID))
		if err == nil {
			s.ipfixPkts.Add(1)
		}
	case FormatSFlow5:
		env, err = DecodeSFlow5(raw, peer)
		if err == nil {
			s.sflowPkts.Add(1)
		}
	default:
		err = fmt.Errorf(core.Tr("未知遥测格式: %s", "Unknown telemetry format: %s"), format)
	}

	if err != nil {
		s.processMalformed(raw, format, transport, peer, tc, err, faultNote)
		return true
	}

	// Update per-template cache, withdrawals, sequence tracking, flows, options, counters, top talkers.
	s.ingestEnvelope(env, transport, peer, scopePeer, tc)

	summary, fc, fields, isErr := DescribeEnvelopeFields(raw, env, format, nil)
	if faultNote != "" {
		summary += " [" + faultNote + "]"
		isErr = true
	}
	s.gov.IncRx(len(raw))
	s.gov.SetLastSummary(summary)
	if isErr {
		s.gov.IncError()
	}
	if tc != nil {
		s.gov.TouchConn(tc.id, len(raw), 0, isErr)
		s.gov.SetConnIdentity(tc.id, fmt.Sprintf("IPFIX dom=%d", env.DomainID))
	} else {
		s.gov.TouchPeer(peer, len(raw), 0, isErr)
		if format == FormatSFlow5 {
			s.gov.SetPeerIdentity(peer, fmt.Sprintf("sFlow5 %s", env.AgentAddr))
		} else {
			s.gov.SetPeerIdentity(peer, fmt.Sprintf("%s dom=%d", strings.ToUpper(format), env.DomainID))
		}
	}
	s.logFrame(core.DirRX, peer, fc, summary, raw, fields, isErr)
	s.emitData(false)
	return true
}

func (s *Server) ingestEnvelope(env *DecodedFlowEnvelope, transport, peer, scopePeer string, tc *ipfixTCPConn) {
	now := time.Now()
	nowStr := now.Format("15:04:05.000")
	maxRing := s.GetConfig().RingBufferSize

	var learnedLogs []string
	var withdrawLogs []string
	var seqAlert *SeqAlert

	s.mu.Lock()

	// Process template withdrawals BEFORE new templates when needed; actually RFC 7011 handles interleaved order,
	// here withdraw-only packets have zero new templates, and if both appear, we remove withdrawn IDs not re-added.
	if env.WithdrawAll {
		prefix := fmt.Sprintf("%s|%s|%d|", scopePeer, env.Format, env.DomainID)
		for k, ct := range s.templates {
			if strings.HasPrefix(k, prefix) && !ct.def.IsOptions {
				delete(s.templates, k)
			}
		}
		withdrawLogs = append(withdrawLogs, fmt.Sprintf(core.Tr("已撤回域 %d 的全部数据模板 (%s)", "Withdrew all data templates for domain %d (%s)"), env.DomainID, peer))
	}
	if env.WithdrawOptsAll {
		prefix := fmt.Sprintf("%s|%s|%d|", scopePeer, env.Format, env.DomainID)
		for k, ct := range s.templates {
			if strings.HasPrefix(k, prefix) && ct.def.IsOptions {
				delete(s.templates, k)
			}
		}
		withdrawLogs = append(withdrawLogs, fmt.Sprintf(core.Tr("已撤回域 %d 的全部选项模板 (%s)", "Withdrew all options templates for domain %d (%s)"), env.DomainID, peer))
	}
	for _, wid := range env.WithdrawnIDs {
		k := templateKey(scopePeer, env.Format, env.DomainID, wid)
		delete(s.templates, k)
		withdrawLogs = append(withdrawLogs, fmt.Sprintf(core.Tr("已撤回模板 %d (domain=%d, %s)", "Withdrew template %d (domain=%d, %s)"), wid, env.DomainID, peer))
	}

	// Store/refresh learned templates.
	for _, td := range env.Templates {
		k := templateKey(scopePeer, env.Format, env.DomainID, td.TemplateID)
		if existing, ok := s.templates[k]; ok {
			existing.def = td
			existing.entry.Fields = td.Fields
			existing.entry.IsOptions = td.IsOptions
			existing.entry.ScopeCount = td.ScopeCount
			existing.entry.LastSeenAt = nowStr
			existing.entry.RefreshCnt++
			existing.lastSeen = now
		} else {
			s.templates[k] = &cachedTemplate{
				def: td,
				entry: TemplateCacheEntry{
					Key:        k,
					Peer:       peer,
					Transport:  transport,
					Format:     env.Format,
					DomainID:   env.DomainID,
					TemplateID: td.TemplateID,
					IsOptions:  td.IsOptions,
					ScopeCount: td.ScopeCount,
					Fields:     td.Fields,
					LearnedAt:  nowStr,
					LastSeenAt: nowStr,
					RefreshCnt: 1,
					Status:     "active",
				},
				lastSeen: now,
			}
			learnedLogs = append(learnedLogs, fmt.Sprintf(core.Tr("学习新模板: %s dom=%d tmpl=%d (%d 字段, %s)", "Learned template: %s dom=%d tmpl=%d (%d fields, %s)"),
				strings.ToUpper(env.Format), env.DomainID, td.TemplateID, len(td.Fields), peer))
		}
	}

	// Sequence tracking per protocol rules.
	seqKey := fmt.Sprintf("%s|%s|%s|%d", scopePeer, env.Format, env.AgentAddr, env.DomainID)
	st := s.seqTrackers[seqKey]
	if st == nil {
		st = &seqTracker{}
		s.seqTrackers[seqKey] = st
	}
	if !st.initialized {
		st.initialized = true
		if env.Format == FormatIPFIX {
			st.expected = env.SeqNum + uint32(env.DataRecordCount)
		} else {
			st.expected = env.SeqNum + 1
		}
		st.lastRaw = env.SeqNum
	} else {
		diff := int32(env.SeqNum - st.expected)
		if diff > 0 {
			al := SeqAlert{
				ID:       s.nextRecID.Add(1),
				Time:     nowStr,
				Format:   env.Format,
				Peer:     peer,
				DomainID: env.DomainID,
				Expected: st.expected,
				Received: env.SeqNum,
				Kind:     "gap",
				Message:  fmt.Sprintf(core.Tr("序号跳号 (%s dom=%d): 期望=%d 实收=%d (缺失 %d)", "Sequence gap (%s dom=%d): expected=%d got=%d (missed %d)"), strings.ToUpper(env.Format), env.DomainID, st.expected, env.SeqNum, diff),
			}
			seqAlert = &al
			s.seqAlerts = appendBounded(s.seqAlerts, al, 100)
			s.seqGapNo.Add(1)
		} else if diff < 0 && !(env.Format == FormatIPFIX && env.DataRecordCount == 0 && env.SeqNum == st.lastRaw) {
			kind := "out_of_order"
			if env.SeqNum == st.lastRaw {
				kind = "duplicate"
			}
			al := SeqAlert{
				ID:       s.nextRecID.Add(1),
				Time:     nowStr,
				Format:   env.Format,
				Peer:     peer,
				DomainID: env.DomainID,
				Expected: st.expected,
				Received: env.SeqNum,
				Kind:     kind,
				Message:  fmt.Sprintf(core.Tr("序号异常 %s (%s dom=%d): 期望=%d 实收=%d", "Sequence %s (%s dom=%d): expected=%d got=%d"), kind, strings.ToUpper(env.Format), env.DomainID, st.expected, env.SeqNum),
			}
			seqAlert = &al
			s.seqAlerts = appendBounded(s.seqAlerts, al, 100)
			s.seqGapNo.Add(1)
		}
		if env.Format == FormatIPFIX {
			// RFC 7011 §3.1: Sequence advances by count of Data Records ONLY.
			if diff >= 0 {
				st.expected = env.SeqNum + uint32(env.DataRecordCount)
				st.lastRaw = env.SeqNum
			}
		} else {
			if diff >= 0 {
				st.expected = env.SeqNum + 1
				st.lastRaw = env.SeqNum
			}
		}
	}

	// Missing template alerts.
	for _, m := range env.MissingTmpls {
		m.ID = s.nextRecID.Add(1)
		s.missAlerts = appendBounded(s.missAlerts, m, 100)
		s.missingTmplNo.Add(1)
	}

	// Append decoded flows & update top talkers.
	for _, fr := range env.Flows {
		fr.ID = s.nextRecID.Add(1)
		fr.Transport = transport
		s.flows = appendBounded(s.flows, fr, maxRing)
		s.flowsDecoded.Add(1)
		if fr.SrcIP != "" || fr.DstIP != "" {
			tk := talkerKey{srcIP: fr.SrcIP, dstIP: fr.DstIP, proto: fr.ProtocolName, dstPort: fr.DstPort}
			tt := s.talkers[tk]
			if tt == nil {
				tt = &TopTalker{SrcIP: tk.srcIP, DstIP: tk.dstIP, ProtocolName: tk.proto, DstPort: tk.dstPort}
				s.talkers[tk] = tt
			}
			tt.Bytes += fr.Bytes
			tt.Packets += fr.Packets
			tt.Flows++
		}
	}

	for _, or := range env.Options {
		or.ID = s.nextRecID.Add(1)
		s.options = appendBounded(s.options, or, 200)
	}

	for _, ctr := range env.Counters {
		if prev, ok := s.counters[ctr.Key]; ok {
			ctr.UpdateCount = prev.UpdateCount + 1
			if !ctr.HasProcessor && prev.HasProcessor {
				ctr.HasProcessor = prev.HasProcessor
				ctr.CPU5sPct = prev.CPU5sPct
				ctr.CPU1mPct = prev.CPU1mPct
				ctr.CPU5mPct = prev.CPU5mPct
				ctr.TotalMemory = prev.TotalMemory
				ctr.FreeMemory = prev.FreeMemory
			}
		} else {
			ctr.UpdateCount = 1
		}
		cp := ctr
		s.counters[ctr.Key] = &cp
		s.ctrsUpdated.Add(1)
	}

	if tc != nil {
		tc.domainCount[env.DomainID] = true
	}
	s.mu.Unlock()

	for _, msg := range learnedLogs {
		s.logSys("TEMPLATE_LEARN", msg, false)
	}
	for _, msg := range withdrawLogs {
		s.logSys("TEMPLATE_WITHDRAW", msg, false)
	}
	for _, m := range env.MissingTmpls {
		s.logSys("TEMPLATE_MISS", m.Message, true)
	}
	if seqAlert != nil {
		s.logSys("SEQ_GAP", seqAlert.Message, true)
	}
}

func templateKey(scopePeer, format string, domainID uint32, tmplID uint16) string {
	return fmt.Sprintf("%s|%s|%d|%d", scopePeer, format, domainID, tmplID)
}

func peerHost(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.TrimSpace(addr)
	}
	return strings.TrimSpace(h)
}

func appendBounded[T any](slice []T, item T, limit int) []T {
	slice = append(slice, item)
	if limit > 0 && len(slice) > limit {
		return append([]T(nil), slice[len(slice)-limit:]...)
	}
	return slice
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if s.host == nil {
		return
	}
	hexPart := raw
	if len(hexPart) > 256 {
		hexPart = raw[:256]
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(hexPart)),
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
	s.mu.RLock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()

	flows := make([]FlowRecord, len(s.flows))
	copy(flows, s.flows)
	// Reverse so newest flow shows first.
	for i, j := 0, len(flows)-1; i < j; i, j = i+1, j-1 {
		flows[i], flows[j] = flows[j], flows[i]
	}

	opts := make([]OptionsRecord, len(s.options))
	copy(opts, s.options)
	for i, j := 0, len(opts)-1; i < j; i, j = i+1, j-1 {
		opts[i], opts[j] = opts[j], opts[i]
	}

	tmpls := make([]TemplateCacheEntry, 0, len(s.templates))
	for _, ct := range s.templates {
		tmpls = append(tmpls, ct.entry)
	}
	sort.Slice(tmpls, func(i, j int) bool {
		if tmpls[i].Format != tmpls[j].Format {
			return tmpls[i].Format < tmpls[j].Format
		}
		if tmpls[i].DomainID != tmpls[j].DomainID {
			return tmpls[i].DomainID < tmpls[j].DomainID
		}
		return tmpls[i].TemplateID < tmpls[j].TemplateID
	})

	ctrs := make([]InterfaceCounter, 0, len(s.counters))
	for _, c := range s.counters {
		ctrs = append(ctrs, *c)
	}
	sort.Slice(ctrs, func(i, j int) bool { return ctrs[i].Key < ctrs[j].Key })

	talkers := make([]TopTalker, 0, len(s.talkers))
	for _, tt := range s.talkers {
		talkers = append(talkers, *tt)
	}
	sort.Slice(talkers, func(i, j int) bool { return talkers[i].Bytes > talkers[j].Bytes })
	if len(talkers) > 20 {
		talkers = talkers[:20]
	}

	missAlerts := make([]MissingTemplateAlert, len(s.missAlerts))
	copy(missAlerts, s.missAlerts)
	for i, j := 0, len(missAlerts)-1; i < j; i, j = i+1, j-1 {
		missAlerts[i], missAlerts[j] = missAlerts[j], missAlerts[i]
	}

	seqAlerts := make([]SeqAlert, len(s.seqAlerts))
	copy(seqAlerts, s.seqAlerts)
	for i, j := 0, len(seqAlerts)-1; i < j; i, j = i+1, j-1 {
		seqAlerts[i], seqAlerts[j] = seqAlerts[j], seqAlerts[i]
	}

	var nf9Port, ipfixUDPPort, ipfixTCPPort, sflowPort int
	if s.nf9Conn != nil {
		nf9Port = s.nf9Conn.LocalAddr().(*net.UDPAddr).Port
	}
	if s.ipfixUDP != nil {
		ipfixUDPPort = s.ipfixUDP.LocalAddr().(*net.UDPAddr).Port
	}
	if s.ipfixTCPLn != nil {
		ipfixTCPPort = s.ipfixTCPLn.Addr().(*net.TCPAddr).Port
	}
	if s.sflowConn != nil {
		sflowPort = s.sflowConn.LocalAddr().(*net.UDPAddr).Port
	}
	running := s.running
	s.mu.RUnlock()

	return map[string]any{
		"running":    running,
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"conns":      conns,
		"boundPorts": map[string]int{
			"netflow9": nf9Port,
			"ipfixUdp": ipfixUDPPort,
			"ipfixTcp": ipfixTCPPort,
			"sflow5":   sflowPort,
		},
		"flows":           flows,
		"options":         opts,
		"templates":       tmpls,
		"counters":        ctrs,
		"topTalkers":      talkers,
		"missingTemplates": missAlerts,
		"seqAlerts":       seqAlerts,
		"stats": map[string]any{
			"startedAt":        st.StartedAt,
			"uptimeSec":        st.UptimeSec,
			"activeConns":      st.ActiveConns,
			"totalRx":          st.TotalRx,
			"totalTx":          st.TotalTx,
			"rxBytes":          st.RxBytes,
			"txBytes":          st.TxBytes,
			"totalErrors":      st.TotalErrors,
			"droppedFrames":    st.DroppedFrames,
			"rejectedConns":    st.RejectedConns,
			"faultHits":        st.FaultHits,
			"lastSummary":      st.LastSummary,
			"nf9Packets":       s.nf9Pkts.Load(),
			"ipfixPackets":     s.ipfixPkts.Load(),
			"sflowPackets":     s.sflowPkts.Load(),
			"flowsDecoded":     s.flowsDecoded.Load(),
			"countersUpdated":  s.ctrsUpdated.Load(),
			"templatesCached":  len(tmpls),
			"missingTemplates": s.missingTmplNo.Load(),
			"seqGaps":          s.seqGapNo.Load(),
			"malformed":        s.malformedNo.Load(),
			"faultDropped":     s.faultDropNo.Load(),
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
	s.host.Emit("netflow:data", s.SnapshotMap())
}

func sleepCancelable(d time.Duration, stopCh <-chan struct{}) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stopCh:
	case <-t.C:
	}
}
