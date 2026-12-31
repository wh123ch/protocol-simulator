package syslog

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type syslogConn struct {
	id           string
	remoteAddr   string
	transport    string // "tcp" | "tls"
	connectedAt  time.Time
	rawConn      net.Conn
	tlsConn      *tls.Conn
	closeOnce    sync.Once
	mu           sync.RWMutex
	lastFraming  string
	tlsVersion   string
	tlsCipher    string
	clientCertFP string
}

func (sc *syslogConn) conn() net.Conn {
	if sc.tlsConn != nil {
		return sc.tlsConn
	}
	return sc.rawConn
}

func (sc *syslogConn) closeGraceful() {
	sc.closeOnce.Do(func() {
		if sc.tlsConn != nil {
			_ = sc.tlsConn.SetWriteDeadline(time.Now().Add(40 * time.Millisecond))
			_ = sc.tlsConn.Close()
		}
		if sc.rawConn != nil {
			_ = sc.rawConn.Close()
		}
	})
}

func (sc *syslogConn) closeAbrupt() {
	sc.closeOnce.Do(func() {
		// Bypass TLS close_notify to simulate RFC 5425 §4.4 incomplete close.
		if tc, ok := sc.rawConn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		if sc.rawConn != nil {
			_ = sc.rawConn.Close()
		}
	})
}

func (sc *syslogConn) setTLSInfo(ver, cipher, fp string) {
	sc.mu.Lock()
	sc.tlsVersion = ver
	sc.tlsCipher = cipher
	sc.clientCertFP = fp
	sc.mu.Unlock()
}

func (sc *syslogConn) setFraming(f string) {
	sc.mu.Lock()
	sc.lastFraming = f
	sc.mu.Unlock()
}

func (sc *syslogConn) metaSnapshot() (framing, ver, cipher, fp string) {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.lastFraming, sc.tlsVersion, sc.tlsCipher, sc.clientCertFP
}

// Server implements a simplex Syslog collector supporting UDP, TCP (RFC 6587),
// and TLS (RFC 5425) with zero application-layer ACKs.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu        sync.RWMutex
	cfg       ServerConfig
	running   bool
	stopCh    chan struct{}
	udpConn   net.PacketConn
	tcpLn     net.Listener
	tlsLn     net.Listener
	tlsCfg    *tls.Config
	certInfo  CertInfo
	conns     map[*syslogConn]struct{}
	logs      []LogRecord
	facCounts [24]uint64
	sevCounts [8]uint64

	fmt5424       atomic.Uint64
	fmt3164       atomic.Uint64
	fmt3164NonStd atomic.Uint64
	fmtRaw        atomic.Uint64
	truncatedCnt  atomic.Uint64
	malformedCnt  atomic.Uint64
	oversizeDrop  atomic.Uint64
	oversizeTrunc atomic.Uint64
	framingViol   atomic.Uint64
	faultDrop     atomic.Uint64
	faultTrunc    atomic.Uint64
	faultDisc     atomic.Uint64

	rateMu      sync.Mutex
	lastRateTs  time.Time
	lastRateRx  uint64
	lastRateByt uint64
	rxMsgRate   float64
	rxByteRate  float64

	wg         sync.WaitGroup
	nextConnID atomic.Uint64
	nextLogID  atomic.Uint64
	lastEmitAt atomic.Int64
}

// NewServer creates a new Syslog Server collector.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		cfg:        cfg,
		conns:      make(map[*syslogConn]struct{}),
		lastRateTs: time.Now(),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.AllowedFingerprints = append([]string(nil), s.cfg.AllowedFingerprints...)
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
		cfg.UDPPort = s.cfg.UDPPort
		cfg.TCPPort = s.cfg.TCPPort
		cfg.TLSPort = s.cfg.TLSPort
		cfg.Transport = s.cfg.Transport
	}
	if len(s.logs) > cfg.RingBufferSize {
		s.logs = append([]LogRecord(nil), s.logs[len(s.logs)-cfg.RingBufferSize:]...)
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

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.mu.Lock()
	s.facCounts = [24]uint64{}
	s.sevCounts = [8]uint64{}
	s.mu.Unlock()
	s.fmt5424.Store(0)
	s.fmt3164.Store(0)
	s.fmt3164NonStd.Store(0)
	s.fmtRaw.Store(0)
	s.truncatedCnt.Store(0)
	s.malformedCnt.Store(0)
	s.oversizeDrop.Store(0)
	s.oversizeTrunc.Store(0)
	s.framingViol.Store(0)
	s.faultDrop.Store(0)
	s.faultTrunc.Store(0)
	s.faultDisc.Store(0)
	s.rateMu.Lock()
	s.lastRateTs = time.Now()
	s.lastRateRx = 0
	s.lastRateByt = 0
	s.rxMsgRate = 0
	s.rxByteRate = 0
	s.rateMu.Unlock()
	s.emitData(true)
}

func (s *Server) ClearLogs() {
	s.mu.Lock()
	s.logs = nil
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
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
	if s.udpConn != nil {
		parts = append(parts, "udp://"+s.udpConn.LocalAddr().String())
	}
	if s.tcpLn != nil {
		parts = append(parts, "tcp://"+s.tcpLn.Addr().String())
	}
	if s.tlsLn != nil {
		parts = append(parts, "tls://"+s.tlsLn.Addr().String())
	}
	if len(parts) > 0 {
		return strings.Join(parts, " + ")
	}
	switch s.cfg.Transport {
	case TransportUDP:
		return fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.effectiveUDPPort())
	case TransportTCP:
		return fmt.Sprintf("tcp://%s:%d", s.cfg.Host, s.cfg.effectiveTCPPort())
	case TransportTLS:
		return fmt.Sprintf("tls://%s:%d", s.cfg.Host, s.cfg.TLSPort)
	default:
		return fmt.Sprintf("udp://%s:%d + tcp://%s:%d", s.cfg.Host, s.cfg.effectiveUDPPort(), s.cfg.Host, s.cfg.effectiveTCPPort())
	}
}

// RegenerateCert generates a fresh self-signed ECDSA P-256 certificate in CertsDir.
func (s *Server) RegenerateCert() (CertInfo, error) {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	tlsCfg, info, err := loadOrGenerateServerTLSConfig(cfg.CertsDir, cfg.ClientAuthMode, cfg.AllowedFingerprints, true)
	if err != nil {
		return CertInfo{}, err
	}
	s.mu.Lock()
	s.tlsCfg = tlsCfg
	s.certInfo = info
	s.mu.Unlock()
	s.logSys("TLS_CERT", fmt.Sprintf(core.Tr("已重新生成自签名证书: %s", "Regenerated self-signed certificate: %s"), info.SHA256Fingerprint), false)
	s.emitData(true)
	return info, nil
}

// EnsureCertInfo loads or creates certificate info so fingerprints are visible even before Start().
func (s *Server) EnsureCertInfo() {
	s.mu.RLock()
	cfg := s.cfg
	has := s.certInfo.SHA256Fingerprint != ""
	s.mu.RUnlock()
	if has || cfg.CertsDir == "" {
		return
	}
	tlsCfg, info, err := loadOrGenerateServerTLSConfig(cfg.CertsDir, cfg.ClientAuthMode, cfg.AllowedFingerprints, false)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.tlsCfg = tlsCfg
	s.certInfo = info
	s.mu.Unlock()
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("Syslog 服务端已在运行", "Syslog server is already running"))
	}
	s.mu.Unlock()

	var udpConn net.PacketConn
	var tcpLn net.Listener
	var tlsLn net.Listener
	var tlsCfg *tls.Config
	var certInfo CertInfo
	var err error

	cleanup := func() {
		if udpConn != nil {
			_ = udpConn.Close()
		}
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
		if tlsLn != nil {
			_ = tlsLn.Close()
		}
	}

	if cfg.Transport == TransportUDP || cfg.Transport == TransportBoth {
		addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.effectiveUDPPort()))
		udpConn, err = net.ListenPacket("udp", addr)
		if err != nil {
			s.logSys("ERROR", fmt.Sprintf(core.Tr("Syslog UDP 监听失败 (%s): %v", "Syslog UDP listen failed (%s): %v"), addr, err), true)
			return err
		}
	}
	if cfg.Transport == TransportTCP || cfg.Transport == TransportBoth {
		addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.effectiveTCPPort()))
		tcpLn, err = net.Listen("tcp", addr)
		if err != nil {
			cleanup()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("Syslog TCP 监听失败 (%s): %v", "Syslog TCP listen failed (%s): %v"), addr, err), true)
			return err
		}
	}
	if cfg.Transport == TransportTLS {
		tlsCfg, certInfo, err = loadOrGenerateServerTLSConfig(cfg.CertsDir, cfg.ClientAuthMode, cfg.AllowedFingerprints, false)
		if err != nil {
			cleanup()
			s.logSys("ERROR", core.Tr("加载/生成 Syslog TLS 证书失败: ", "Failed to load/generate Syslog TLS cert: ")+err.Error(), true)
			return err
		}
		addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.TLSPort))
		tlsLn, err = net.Listen("tcp", addr)
		if err != nil {
			cleanup()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("Syslog TLS 监听失败 (%s): %v", "Syslog TLS listen failed (%s): %v"), addr, err), true)
			return err
		}
	}

	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.udpConn = udpConn
	s.tcpLn = tcpLn
	s.tlsLn = tlsLn
	if tlsCfg != nil {
		s.tlsCfg = tlsCfg
		s.certInfo = certInfo
	}
	s.stopCh = stopCh
	s.running = true
	s.gov.MarkStarted()
	if udpConn != nil {
		s.wg.Add(1)
		go s.udpLoop(udpConn, stopCh)
	}
	if tcpLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(tcpLn, false, stopCh)
	}
	if tlsLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(tlsLn, true, stopCh)
	}
	s.mu.Unlock()

	listenStr := s.ListenAddr()
	if cfg.Transport == TransportTLS {
		s.logSys("START", fmt.Sprintf(core.Tr("Syslog TLS 服务启动: %s (强制 Octet-Counting, %s)", "Syslog TLS server started: %s (mandatory Octet-Counting, %s)"), listenStr, certInfo.SHA256Fingerprint), false)
	} else {
		s.logSys("START", fmt.Sprintf(core.Tr("Syslog 服务启动: %s (maxFrame=%d, oversize=%s, 单向无 ACK)", "Syslog server started: %s (maxFrame=%d, oversize=%s, simplex no-ACK)"), listenStr, cfg.MaxFrameBytes, cfg.OversizePolicy), false)
	}
	s.emitData(true)
	return nil
}

// Stop closes all listeners and tracked connections promptly (<2s even with live clients).
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	udpConn := s.udpConn
	tcpLn := s.tcpLn
	tlsLn := s.tlsLn
	s.udpConn = nil
	s.tcpLn = nil
	s.tlsLn = nil
	s.stopCh = nil
	conns := make([]*syslogConn, 0, len(s.conns))
	for sc := range s.conns {
		conns = append(conns, sc)
	}
	s.conns = make(map[*syslogConn]struct{})
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if tlsLn != nil {
		_ = tlsLn.Close()
	}
	var cwg sync.WaitGroup
	for _, sc := range conns {
		cwg.Add(1)
		go func(c *syslogConn) {
			defer cwg.Done()
			c.closeGraceful()
		}(sc)
	}
	cwg.Wait()
	s.wg.Wait()

	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("Syslog 服务已停止", "Syslog server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) udpLoop(pc net.PacketConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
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
			s.logSys("ERROR", core.Tr("Syslog UDP 读取错误: ", "Syslog UDP read error: ")+err.Error(), true)
			continue
		}
		remote := addr.String()
		// Enforce IP whitelist on UDP packets if enabled.
		if s.gov.GetConfig().IPWhitelistEnabled {
			if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
				s.gov.IncDropped()
				s.logSys("REJECT", reason, true)
				continue
			}
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		meta := FrameMeta{
			Transport:   TransportUDP,
			Framing:     FramingUDP,
			OriginalLen: n,
		}
		if n > s.GetConfig().MaxFrameBytes {
			meta.Oversize = true
		}
		s.processFrame(raw, meta, remote, nil, stopCh)
	}
}

func (s *Server) acceptLoop(ln net.Listener, isTLS bool, stopCh <-chan struct{}) {
	defer s.wg.Done()
	transport := TransportTCP
	if isTLS {
		transport = TransportTLS
	}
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
			s.logSys("ERROR", fmt.Sprintf(core.Tr("Syslog %s Accept 错误: %v", "Syslog %s Accept error: %v"), strings.ToUpper(transport), err), true)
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
		id := fmt.Sprintf("syslog-%s-%d", transport, s.nextConnID.Add(1))
		sc := &syslogConn{
			id:          id,
			remoteAddr:  remote,
			transport:   transport,
			connectedAt: time.Now(),
			rawConn:     conn,
			lastFraming: FramingOctetCount,
		}
		if isTLS {
			sc.lastFraming = FramingTLSOctet
			if s.tlsCfg != nil {
				sc.tlsConn = tls.Server(conn, s.tlsCfg)
			}
		}
		s.conns[sc] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, remote, strings.ToUpper(transport), sc.closeGraceful)
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端接入: %s (%s, %s)", "Client connected: %s (%s, %s)"), remote, strings.ToUpper(transport), id), false)
		s.emitData(true)
		go s.handleStreamConn(sc, isTLS, stopCh)
	}
}

func (s *Server) handleStreamConn(sc *syslogConn, isTLS bool, stopCh <-chan struct{}) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, sc)
		s.mu.Unlock()
		s.gov.UnregisterConn(sc.id)
		sc.closeGraceful()
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端断开: %s (%s)", "Client disconnected: %s (%s)"), sc.remoteAddr, strings.ToUpper(sc.transport)), false)
		s.emitData(true)
		s.wg.Done()
	}()

	if isTLS && sc.tlsConn != nil {
		_ = sc.tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := sc.tlsConn.Handshake(); err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.gov.IncError()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("TLS 握手失败 (%s): %v", "TLS handshake failed (%s): %v"), sc.remoteAddr, err), true)
			return
		}
		_ = sc.tlsConn.SetDeadline(time.Time{})
		st := sc.tlsConn.ConnectionState()
		ver := tlsVersionName(st.Version)
		cipher := tls.CipherSuiteName(st.CipherSuite)
		var cfp string
		if len(st.PeerCertificates) > 0 {
			_, cfp = certFingerprints(st.PeerCertificates[0].Raw)
		}
		sc.setTLSInfo(ver, cipher, cfp)
		extra := ver + " / " + cipher
		s.gov.SetConnIdentity(sc.id, "TLS · "+ver)
		s.gov.SetConnExtra(sc.id, extra)
		s.emitData(true)
	}

	br := bufio.NewReaderSize(sc.conn(), 16384)
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		cfg := s.GetConfig()
		if cfg.IdleTimeoutSec > 0 {
			_ = sc.conn().SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		} else {
			_ = sc.conn().SetReadDeadline(time.Time{})
		}

		payload, meta, err := ReadStreamFrame(br, isTLS, cfg.MaxFrameBytes, cfg.AcceptedTrailers, cfg.StrictFraming)
		if err == nil {
			if meta.Framing != "" {
				sc.setFraming(meta.Framing)
				if !isTLS {
					s.gov.SetConnIdentity(sc.id, "TCP · "+meta.Framing)
				}
			}
			_, ver, cipher, cfp := sc.metaSnapshot()
			meta.TLSVersion = ver
			meta.TLSCipher = cipher
			meta.ClientCertFP = cfp
			keep := s.processFrame(payload, meta, sc.remoteAddr, sc, stopCh)
			if !keep {
				return
			}
			continue
		}

		// Handle errors & truncated/violating frames gracefully so they appear in logs with Fields.
		select {
		case <-stopCh:
			return
		default:
		}
		if len(payload) > 0 || meta.FramingViolation {
			_, ver, cipher, cfp := sc.metaSnapshot()
			meta.TLSVersion = ver
			meta.TLSCipher = cipher
			meta.ClientCertFP = cfp
			if meta.FramingViolation {
				s.framingViol.Add(1)
			}
			s.processFrame(payload, meta, sc.remoteAddr, sc, stopCh)
		}
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || isConnResetErr(err) {
			return
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			s.logSys("ERROR", fmt.Sprintf(core.Tr("连接空闲超时关闭: %s", "Closing idle connection: %s"), sc.remoteAddr), false)
			return
		}
		s.gov.IncError()
		s.logSys("ERROR", fmt.Sprintf(core.Tr("分帧错误 (%s): %v", "Framing error (%s): %v"), sc.remoteAddr, err), true)
		return
	}
}

func (s *Server) processFrame(raw []byte, meta FrameMeta, remote string, sc *syslogConn, stopCh <-chan struct{}) (keepConn bool) {
	keepConn = true
	cfg := s.GetConfig()

	// Oversize policy handling (RFC 5424 §6.1 / RFC 5425 §4.3.1).
	if meta.Oversize {
		if cfg.OversizePolicy == OversizeDrop {
			s.oversizeDrop.Add(1)
			s.gov.IncDropped()
			meta.FaultNote = fmt.Sprintf(core.Tr("超长丢弃（%d > %d 字节）", "Dropped oversize frame (%d > %d bytes)"), meta.OriginalLen, cfg.MaxFrameBytes)
			s.logAndCount(raw, meta, remote, sc, false)
			s.emitData(false)
			return true
		}
		if len(raw) > cfg.MaxFrameBytes {
			raw = raw[:cfg.MaxFrameBytes]
			meta.Truncated = true
			s.oversizeTrunc.Add(1)
			meta.FaultNote = fmt.Sprintf(core.Tr("超长末尾截断（%d → %d 字节）", "Truncated oversize frame (%d → %d bytes)"), meta.OriginalLen, cfg.MaxFrameBytes)
		}
	}

	// Preliminary parse to inspect facility/severity/format/host/app for fault rules.
	info := ParseSyslogFrame(raw, meta)
	sevOp := fmt.Sprintf("sev%d", info.Severity)
	facOp := fmt.Sprintf("fac%d", info.Facility)

	// DisabledOps acts as silent drop filter.
	if s.gov.IsOpDisabled(meta.Transport) || s.gov.IsOpDisabled(info.Format) || s.gov.IsOpDisabled(sevOp) {
		s.gov.IncDropped()
		s.faultDrop.Add(1)
		meta.FaultNote = core.Tr("已禁用规则静默丢弃", "Dropped by disabled-op rule")
		s.logAndCount(raw, meta, remote, sc, false)
		s.emitData(false)
		return true
	}

	// Global receive delay (interruptible on Stop).
	if d := s.gov.ResponseDelay(); d > 0 {
		sleepInterruptible(d, stopCh)
	}

	// Single MatchFault evaluation so ProbPct/Remaining/FaultHits are accurate.
	compOp := fmt.Sprintf("%s %s %s %s", meta.Transport, info.Format, sevOp, facOp)
	compTarget := fmt.Sprintf("%s host=%s app=%s msgid=%s tag=%s", remote, info.Hostname, info.AppName, info.MsgID, info.Tag)
	if fo, hit := s.gov.MatchFault(compOp, compTarget); hit {
		switch fo.Action {
		case core.FaultDelay:
			if fo.Delay > 0 {
				sleepInterruptible(fo.Delay, stopCh)
			}
			meta.FaultNote = fmt.Sprintf(core.Tr("异常注入：延时 %s", "Fault injected: delay %s"), fo.Delay)
		case core.FaultDrop:
			s.faultDrop.Add(1)
			s.gov.IncDropped()
			meta.FaultNote = core.Tr("异常注入：静默丢弃", "Fault injected: silent drop")
			s.logAndCount(raw, meta, remote, sc, false)
			s.emitData(false)
			return true
		case core.FaultTruncate:
			s.faultTrunc.Add(1)
			raw = core.ApplyFrameFault(core.FaultTruncate, raw)
			meta.Truncated = true
			meta.FaultNote = fmt.Sprintf(core.Tr("异常注入：截断至 %d 字节", "Fault injected: truncated to %d bytes"), len(raw))
		case core.FaultCorruptChecksum:
			raw = core.ApplyFrameFault(core.FaultCorruptChecksum, raw)
			meta.Malformed = true
			meta.FaultNote = core.Tr("异常注入：字节篡改", "Fault injected: corrupted byte")
		case core.FaultDisconnect:
			s.faultDisc.Add(1)
			if sc != nil && sc.transport == TransportTLS {
				meta.FaultNote = core.Tr("异常注入：未发送 close_notify 直接断链 (RFC 5425 §4.4)", "Fault injected: abrupt close without close_notify (RFC 5425 §4.4)")
			} else {
				meta.FaultNote = core.Tr("异常注入：强制断开连接", "Fault injected: forced disconnect")
			}
			s.logAndCount(raw, meta, remote, sc, true)
			s.emitData(true)
			if sc != nil {
				sc.closeAbrupt()
				return false
			}
			return true
		}
	}

	s.logAndCount(raw, meta, remote, sc, true)
	s.emitData(false)
	return true
}

func (s *Server) logAndCount(raw []byte, meta FrameMeta, remote string, sc *syslogConn, storeInRing bool) {
	summary, fc, fields, info, isErr := DescribeSyslogFrame(raw, meta)
	if meta.FaultNote != "" {
		summary += " [" + meta.FaultNote + "]"
	}
	s.gov.IncRx(len(raw))
	s.gov.SetLastSummary(summary)
	if isErr {
		s.gov.IncError()
	}
	if sc != nil {
		s.gov.TouchConn(sc.id, len(raw), 0, isErr)
	} else {
		s.gov.TouchPeer(remote, len(raw), 0, isErr)
		if info.Hostname != "" && info.Hostname != "-" {
			s.gov.SetPeerIdentity(remote, info.Hostname)
		} else {
			s.gov.SetPeerIdentity(remote, "UDP")
		}
	}

	if info.HasPRI && info.Facility >= 0 && info.Facility < 24 && info.Severity >= 0 && info.Severity < 8 {
		s.mu.Lock()
		s.facCounts[info.Facility]++
		s.sevCounts[info.Severity]++
		s.mu.Unlock()
	}
	switch info.Format {
	case FormatRFC5424:
		s.fmt5424.Add(1)
	case FormatRFC3164:
		s.fmt3164.Add(1)
	case FormatRFC3164NonStd:
		s.fmt3164NonStd.Add(1)
	default:
		s.fmtRaw.Add(1)
	}
	if info.Truncated {
		s.truncatedCnt.Add(1)
	}
	if info.Malformed {
		s.malformedCnt.Add(1)
	}

	if storeInRing {
		rec := LogRecord{
			ID:           s.nextLogID.Add(1),
			Time:         time.Now().Format("15:04:05.000"),
			Transport:    meta.Transport,
			Framing:      meta.Framing,
			RemoteAddr:   remote,
			Format:       info.Format,
			PRI:          info.PRI,
			HasPRI:       info.HasPRI,
			Facility:     info.Facility,
			FacilityName: info.FacilityName,
			Severity:     info.Severity,
			SeverityName: info.SeverityName,
			Version:      info.Version,
			Timestamp:    info.Timestamp,
			Hostname:     info.Hostname,
			AppName:      info.AppName,
			ProcID:       info.ProcID,
			MsgID:        info.MsgID,
			Tag:          info.Tag,
			PID3164:      info.PID3164,
			SDElements:   info.SDElements,
			SDWarnings:   info.SDWarnings,
			HasUTF8BOM:   info.HasUTF8BOM,
			MsgEncoding:  info.MsgEncoding,
			Msg:          info.Msg,
			RawLen:       info.RawLen,
			Truncated:    info.Truncated,
			Malformed:    info.Malformed,
			Errors:       info.Errors,
			Warnings:     info.Warnings,
			FaultNote:    meta.FaultNote,
			Fields:       fields,
		}
		s.mu.Lock()
		capLimit := s.cfg.RingBufferSize
		if capLimit < 50 {
			capLimit = 500
		}
		s.logs = append(s.logs, rec)
		if len(s.logs) > capLimit {
			s.logs = append([]LogRecord(nil), s.logs[len(s.logs)-capLimit:]...)
		}
		s.mu.Unlock()
	}

	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      remote,
			FC:        fc,
			Summary:   summary,
			RawHex:    fmtRawHex(raw),
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (s *Server) updateRates(totalRx, rxBytes uint64) (float64, float64) {
	now := time.Now()
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	dt := now.Sub(s.lastRateTs).Seconds()
	if dt >= 0.5 {
		if totalRx >= s.lastRateRx {
			s.rxMsgRate = float64(totalRx-s.lastRateRx) / dt
		}
		if rxBytes >= s.lastRateByt {
			s.rxByteRate = float64(rxBytes-s.lastRateByt) / dt
		}
		s.lastRateTs = now
		s.lastRateRx = totalRx
		s.lastRateByt = rxBytes
	}
	return s.rxMsgRate, s.rxByteRate
}

// SnapshotMap builds the full JSON snapshot for the Syslog server UI.
func (s *Server) SnapshotMap() map[string]any {
	cfg := s.GetConfig()
	includeUDP := cfg.Transport == TransportUDP || cfg.Transport == TransportBoth
	st, conns := s.gov.Snapshot(includeUDP)
	msgRate, byteRate := s.updateRates(st.TotalRx, st.RxBytes)

	s.mu.RLock()
	facCopy := s.facCounts
	sevCopy := s.sevCounts
	cert := s.certInfo
	logsCopy := make([]LogRecord, len(s.logs))
	// Reverse so newest received logs appear first in the UI table.
	for i := range s.logs {
		logsCopy[len(s.logs)-1-i] = s.logs[i]
	}
	s.mu.RUnlock()

	facList := make([]map[string]any, 24)
	for i := 0; i < 24; i++ {
		facList[i] = map[string]any{
			"code":  i,
			"name":  facilityCodes[i],
			"count": facCopy[i],
		}
	}
	var highSev uint64
	sevList := make([]map[string]any, 8)
	for i := 0; i < 8; i++ {
		if i <= 3 {
			highSev += sevCopy[i]
		}
		sevList[i] = map[string]any{
			"code":  i,
			"name":  severityCodes[i],
			"count": sevCopy[i],
		}
	}

	return map[string]any{
		"running":        s.IsRunning(),
		"listenAddr":     s.ListenAddr(),
		"config":         cfg,
		"cert":           cert,
		"conns":          conns,
		"logs":           logsCopy,
		"facilityCounts": facList,
		"severityCounts": sevList,
		"stats": map[string]any{
			"startedAt":         st.StartedAt,
			"uptimeSec":         st.UptimeSec,
			"activeConns":       st.ActiveConns,
			"totalRx":           st.TotalRx,
			"totalTx":           st.TotalTx,
			"rxBytes":           st.RxBytes,
			"txBytes":           st.TxBytes,
			"totalErrors":       st.TotalErrors,
			"droppedFrames":     st.DroppedFrames,
			"rejectedConns":     st.RejectedConns,
			"faultHits":         st.FaultHits,
			"lastSummary":       st.LastSummary,
			"highSeverity":      highSev,
			"fmt5424":           s.fmt5424.Load(),
			"fmt3164":           s.fmt3164.Load(),
			"fmt3164NonStd":     s.fmt3164NonStd.Load(),
			"fmtRaw":            s.fmtRaw.Load(),
			"truncated":         s.truncatedCnt.Load(),
			"malformed":         s.malformedCnt.Load(),
			"oversizeDropped":   s.oversizeDrop.Load(),
			"oversizeTruncated": s.oversizeTrunc.Load(),
			"framingViolations": s.framingViol.Load(),
			"faultDropped":      s.faultDrop.Load(),
			"faultTruncated":    s.faultTrunc.Load(),
			"faultDisconnected": s.faultDisc.Load(),
			"rxMsgPerSec":       msgRate,
			"rxBytesPerSec":     byteRate,
		},
	}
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

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force {
		last := s.lastEmitAt.Load()
		if now-last < 120 {
			return
		}
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("syslog:data", s.SnapshotMap())
}

func sleepInterruptible(d time.Duration, stopCh <-chan struct{}) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-stopCh:
	}
}
