package quic

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type serverSession struct {
	id         string
	qc         *quicConn
	origDCID   string
	localCID   string
	bufMu      sync.Mutex
	streamBufs map[uint64][]byte
	closedOnce sync.Once
}

// Server implements a pure-Go RFC 9000/9001/9002 QUIC v1 UDP server.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	conn       *net.UDPConn
	stopCh     chan struct{}
	wg         sync.WaitGroup
	cert       tls.Certificate
	certPath   string
	keyPath    string
	sessions   map[string]*serverSession // key = hex(localCID)
	byOrigDCID map[string]*serverSession // key = hex(origClientDCID)
	messages   []StreamMessageRecord

	nextSessSeq atomic.Uint64
	nextMsgSeq  atomic.Uint64
	lastEmitAt  atomic.Int64

	handshakeOK  atomic.Uint64
	streamMsgs   atomic.Uint64
	badPackets   atomic.Uint64
	pingCount    atomic.Uint64
	pathProbeCnt atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		cfg:        cfg,
		sessions:   make(map[string]*serverSession),
		byOrigDCID: make(map[string]*serverSession),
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
	if s.conn != nil {
		return "udp://" + s.conn.LocalAddr().String()
	}
	return fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) EnsureCerts(certDir string) error {
	cert, cp, kp, err := EnsureServerCert(certDir)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cert = cert
	s.certPath = cp
	s.keyPath = kp
	s.mu.Unlock()
	return nil
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("QUIC 服务端已在运行", "QUIC server is already running"))
	}
	certDir := cfg.CertDir
	if certDir == "" && s.host != nil && s.host.ConfigDir() != "" {
		certDir = filepath.Join(s.host.ConfigDir(), CertDirName)
		cfg.CertDir = certDir
	}
	s.mu.Unlock()

	if err := s.EnsureCerts(certDir); err != nil {
		s.logSys("ERROR", core.Tr("准备 QUIC TLS 证书失败: ", "Failed to prepare QUIC TLS certificate: ")+err.Error(), true)
		return err
	}
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("QUIC UDP 监听 %s 失败: %v", "QUIC UDP listen on %s failed: %v"), addr.String(), err), true)
		return err
	}

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.conn = conn
	s.running = true
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.sessions = make(map[string]*serverSession)
	s.byOrigDCID = make(map[string]*serverSession)
	s.gov.MarkStarted()
	s.wg.Add(2)
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("QUIC v1 服务启动: udp://%s (ALPN=%s, 模式=%s, 证书=%s)", "QUIC v1 server started: udp://%s (ALPN=%s, mode=%s, certs=%s)"),
		conn.LocalAddr().String(), cfg.ALPN, cfg.EchoMode, cfg.CertDir), false)
	go s.serveLoop(conn, stopCh)
	go s.timerLoop(stopCh)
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
	s.conn = nil
	active := make([]*serverSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		active = append(active, sess)
	}
	s.sessions = make(map[string]*serverSession)
	s.byOrigDCID = make(map[string]*serverSession)
	s.mu.Unlock()

	for _, sess := range active {
		reason := core.Tr("服务端停止", "Server stopped")
		sess.qc.sendConnectionClose(ErrNoError, reason)
		sess.qc.closeLocal()
		s.logSessionClosed(sess, reason)
	}
	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("QUIC v1 服务已停止", "QUIC v1 server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.handshakeOK.Store(0)
	s.streamMsgs.Store(0)
	s.badPackets.Store(0)
	s.pingCount.Store(0)
	s.pathProbeCnt.Store(0)
	s.emitData(true)
}

func (s *Server) CloseSession(id string) error {
	s.mu.Lock()
	var target *serverSession
	for _, sess := range s.sessions {
		if sess.id == id {
			target = sess
			delete(s.sessions, sess.localCID)
			delete(s.byOrigDCID, sess.origDCID)
			break
		}
	}
	s.mu.Unlock()
	if target == nil {
		return fmt.Errorf(core.Tr("未找到 QUIC 会话 %s", "QUIC session %s not found"), id)
	}
	reason := core.Tr("管理员手动关闭", "Closed manually by admin")
	target.qc.sendConnectionClose(ErrNoError, reason)
	target.qc.closeLocal()
	s.logSessionClosed(target, reason)
	s.emitData(true)
	return nil
}

func (s *Server) serveLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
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
		datagram := append([]byte(nil), buf[:n]...)
		peer := raddr.String()
		s.gov.IncRx(len(datagram))
		s.gov.TouchPeer(peer, len(datagram), 0, false)

		hdr, herr := ParsePacketHeader(datagram, 8)
		if herr != nil {
			s.gov.IncError()
			s.badPackets.Add(1)
			s.logPacket(core.DirRX, peer, datagram, "", 0, nil, false, nil, herr.Error())
			continue
		}

		dcidKey := hex.EncodeToString(hdr.DCID)
		s.mu.RLock()
		sess := s.sessions[dcidKey]
		if sess == nil && hdr.IsLong && hdr.LongType == LongTypeInitial {
			sess = s.byOrigDCID[dcidKey]
		}
		s.mu.RUnlock()

		if sess == nil {
			if !hdr.IsLong || hdr.LongType != LongTypeInitial {
				s.gov.IncDropped()
				s.logPacket(core.DirRX, peer, datagram, "", 0, nil, false, nil, core.Tr("未匹配到活跃 QUIC 会话", "No active QUIC session matched"))
				continue
			}
			if hdr.Version != QUICVersion1 {
				s.gov.IncError()
				s.badPackets.Add(1)
				s.logPacket(core.DirRX, peer, datagram, "Initial", 0, nil, false, nil, fmt.Sprintf(core.Tr("不支持的 QUIC 版本 0x%08X", "Unsupported QUIC version 0x%08X"), hdr.Version))
				continue
			}
			if len(datagram) < MinInitialDatagramSize {
				s.gov.IncError()
				s.badPackets.Add(1)
				s.logPacket(core.DirRX, peer, datagram, "Initial", 0, nil, false, nil, fmt.Sprintf(core.Tr("客户端 Initial 数据报不足 1200B (%dB, RFC 9000 §14.1)", "Client Initial datagram shorter than 1200B (%dB, RFC 9000 §14.1)"), len(datagram)))
				continue
			}
			cfg := s.GetConfig()
			if s.gov.IsOpDisabled("INITIAL") {
				s.gov.IncDropped()
				s.logPacket(core.DirRX, peer, datagram, "Initial", 0, nil, false, nil, core.Tr("INITIAL 握手已被禁用", "INITIAL handshake is disabled"))
				continue
			}
			// Check IP whitelist / max connections via ServerGov.
			s.mu.RLock()
			curCount := len(s.sessions)
			s.mu.RUnlock()
			if cfg.Governance.IPWhitelistEnabled && len(cfg.Governance.IPWhitelist) > 0 {
				hostIP, _, _ := net.SplitHostPort(peer)
				allowed := false
				for _, entry := range cfg.Governance.IPWhitelist {
					if strings.EqualFold(entry, hostIP) || entry == "*" {
						allowed = true
						break
					}
				}
				if !allowed {
					s.gov.IncRejected()
					s.logPacket(core.DirRX, peer, datagram, "Initial", 0, nil, false, nil, fmt.Sprintf(core.Tr("IP %s 不在白名单中，拒绝握手", "IP %s not in whitelist, handshake rejected"), hostIP))
					continue
				}
			}
			if cfg.Governance.MaxConnections > 0 && curCount >= cfg.Governance.MaxConnections {
				s.gov.IncRejected()
				s.logPacket(core.DirRX, peer, datagram, "Initial", 0, nil, false, nil, fmt.Sprintf(core.Tr("已达最大会话数 %d，拒绝握手", "Max sessions (%d) reached, handshake rejected"), cfg.Governance.MaxConnections))
				continue
			}
			if d := s.gov.ResponseDelay(); d > 0 {
				time.Sleep(d)
			}
			if fo, hit := s.gov.MatchFault("INITIAL", peer); hit {
				switch fo.Action {
				case core.FaultDrop:
					s.gov.IncDropped()
					s.logPacket(core.DirRX, peer, datagram, "Initial", 0, nil, false, nil, core.Tr("故障注入丢弃 INITIAL", "Fault injection: dropped INITIAL"))
					continue
				case core.FaultDelay:
					time.Sleep(fo.Delay)
				case core.FaultCorruptChecksum, core.FaultTruncate:
					bad := core.ApplyFrameFault(fo.Action, datagram)
					_, _ = conn.WriteToUDP(bad, raddr)
					s.gov.IncTx(len(bad))
					s.logPacket(core.DirTX, peer, bad, "Initial", 0, nil, false, nil, core.Tr("故障注入损坏/截断报文", "Fault injection: corrupted/truncated packet"))
					continue
				}
			}
			var nerr error
			sess, nerr = s.createSession(conn, raddr, hdr.SCID, hdr.DCID, cfg)
			if nerr != nil {
				s.gov.IncError()
				s.logSys("ERROR", core.Tr("创建 QUIC 会话失败: ", "Failed to create QUIC session: ")+nerr.Error(), true)
				continue
			}
		}

		// Apply optional global delay or fault injection on active session packets? Only on INITIAL/STREAM so handshakes stay crisp.
		sess.qc.mu.Lock()
		sess.qc.peerAddr = raddr
		sess.qc.mu.Unlock()
		sess.qc.handleDatagram(datagram, time.Now())
	}
}

func (s *Server) createSession(conn *net.UDPConn, raddr *net.UDPAddr, clientSCID, origDCID []byte, cfg ServerConfig) (*serverSession, error) {
	localCID := randomBytes(8)
	localKey := hex.EncodeToString(localCID)
	origKey := hex.EncodeToString(origDCID)
	sid := fmt.Sprintf("quic-%d", s.nextSessSeq.Add(1))

	s.mu.RLock()
	cert := s.cert
	s.mu.RUnlock()

	alpnList := splitALPNs(cfg.ALPN)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   alpnList,
		MinVersion:   tls.VersionTLS13,
	}
	tp := TransportParams{
		MaxIdleTimeoutMs:            uint64(cfg.IdleTimeoutMs),
		MaxUDPPayloadSize:           1452,
		HasMaxUDPPayloadSize:        true,
		InitialMaxData:              cfg.MaxData,
		InitialMaxStreamDataBidiLoc: cfg.MaxStreamData,
		InitialMaxStreamDataBidiRem: cfg.MaxStreamData,
		InitialMaxStreamDataUni:     1024 * 1024,
		InitialMaxStreamsBidi:       cfg.MaxStreamsBidi,
		InitialMaxStreamsUni:        16,
		AckDelayExponent:            3,
		HasAckDelayExponent:         true,
		MaxAckDelayMs:               25,
		HasMaxAckDelay:              true,
		DisableActiveMigration:      true,
		ActiveConnIDLimit:           4,
		HasActiveConnIDLimit:        true,
	}

	sess := &serverSession{
		id:         sid,
		localCID:   localKey,
		origDCID:   origKey,
		streamBufs: make(map[uint64][]byte),
	}
	peerStr := raddr.String()
	cb := sessionCallbacks{
		onLogPacket: func(ev logPacketEvent) {
			dir := core.DirRX
			if ev.dir == "TX" {
				dir = core.DirTX
				s.gov.IncTx(len(ev.raw))
				s.gov.TouchPeer(peerStr, 0, len(ev.raw), ev.errMsg != "")
			} else if ev.errMsg != "" {
				s.gov.IncError()
				s.badPackets.Add(1)
			}
			for _, f := range ev.frames {
				if ev.dir == "RX" && f.Type == FramePing {
					s.pingCount.Add(1)
				}
				if ev.dir == "RX" && f.Type == FramePathChallenge {
					s.pathProbeCnt.Add(1)
				}
			}
			s.logPacket(dir, peerStr, ev.raw, ev.enc, ev.suite, ev.pn, ev.kp, ev.frames, ev.errMsg)
		},
		onHandshake: func(suite uint16, alpn string, peerTP TransportParams) {
			s.handshakeOK.Add(1)
			s.gov.SetPeerIdentity(peerStr, fmt.Sprintf("%s / %s", alpn, CipherSuiteName(suite)))
			s.logSys("CONNECT", fmt.Sprintf(core.Tr("QUIC 会话已建立: %s (%s, ALPN=%s, 套件=%s, maxData=%d)", "QUIC session established: %s (%s, ALPN=%s, suite=%s, maxData=%d)"),
				peerStr, sid, alpn, CipherSuiteName(suite), peerTP.InitialMaxData), false)
			s.emitData(false)
		},
		onStreamData: func(streamID uint64, data []byte, fin bool) {
			s.handleStreamData(sess, streamID, data, fin)
		},
		onClosed: func(code uint64, reason string) {
			s.mu.Lock()
			delete(s.sessions, sess.localCID)
			delete(s.byOrigDCID, sess.origDCID)
			s.mu.Unlock()
			s.logSessionClosed(sess, fmt.Sprintf("%s %s", ErrorCodeText(code), reason))
			s.emitData(true)
		},
	}

	qc, err := newQuicConn(
		true, conn, raddr, localCID, clientSCID, origDCID,
		tlsCfg, tp, time.Duration(cfg.IdleTimeoutMs)*time.Millisecond, cb,
	)
	if err != nil {
		return nil, err
	}
	sess.qc = qc
	if err := qc.startHandshake(context.Background()); err != nil {
		return nil, err
	}

	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		qc.closeLocal()
		return nil, errors.New(core.Tr("服务正在停止", "Server is stopping"))
	}
	s.sessions[localKey] = sess
	s.byOrigDCID[origKey] = sess
	s.mu.Unlock()
	return sess, nil
}

func (s *Server) handleStreamData(sess *serverSession, streamID uint64, data []byte, fin bool) {
	sess.bufMu.Lock()
	if len(data) > 0 {
		sess.streamBufs[streamID] = append(sess.streamBufs[streamID], data...)
	}
	if !fin {
		sess.bufMu.Unlock()
		return
	}
	full := sess.streamBufs[streamID]
	delete(sess.streamBufs, streamID)
	sess.bufMu.Unlock()

	s.streamMsgs.Add(1)
	cfg := s.GetConfig()
	peer := ""
	alpn := ""
	sess.qc.mu.Lock()
	if sess.qc.peerAddr != nil {
		peer = sess.qc.peerAddr.String()
	}
	alpn = sess.qc.alpn
	rttMs := sess.qc.rtt.rttMs()
	sess.qc.mu.Unlock()

	s.recordMessage(StreamMessageRecord{
		ID:        fmt.Sprintf("msg-%d", s.nextMsgSeq.Add(1)),
		Peer:      peer,
		StreamID:  streamID,
		Direction: "IN",
		Size:      len(full),
		Preview:   previewText(full),
		RTTMs:     rttMs,
		Time:      time.Now().Format("15:04:05"),
	})

	if s.gov.IsOpDisabled("STREAM") {
		s.gov.IncDropped()
		s.emitData(false)
		return
	}
	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	if fo, hit := s.gov.MatchFault("STREAM", fmt.Sprintf("%d", streamID)); hit {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.emitData(false)
			return
		case core.FaultDelay:
			time.Sleep(fo.Delay)
		case core.FaultErrorCode:
			code := ErrApplicationError
			if v, perr := strconv.ParseUint(fo.ErrorCode, 0, 64); perr == nil {
				code = v
			}
			sess.qc.sendConnectionClose(code, core.Tr("故障注入关闭", "Fault injection close"))
			return
		}
	}

	var reply []byte
	switch cfg.EchoMode {
	case "json":
		sum := sha256.Sum256(full)
		obj := map[string]any{
			"protocol":   "quic",
			"streamId":   streamID,
			"bytes":      len(full),
			"alpn":       alpn,
			"sha256":     hex.EncodeToString(sum[:]),
			"echo":       previewText(full),
			"serverTime": time.Now().Format(time.RFC3339Nano),
		}
		reply, _ = json.Marshal(obj)
	case "custom":
		reply = []byte(cfg.CustomReply)
	default: // echo
		reply = full
	}

	if err := sess.qc.queueStreamData(streamID, reply, true); err == nil {
		s.recordMessage(StreamMessageRecord{
			ID:        fmt.Sprintf("msg-%d", s.nextMsgSeq.Add(1)),
			Peer:      peer,
			StreamID:  streamID,
			Direction: "OUT",
			Size:      len(reply),
			Preview:   previewText(reply),
			RTTMs:     rttMs,
			Time:      time.Now().Format("15:04:05"),
		})
	}
	s.emitData(false)
}

func (s *Server) timerLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			s.mu.RLock()
			list := make([]*serverSession, 0, len(s.sessions))
			for _, sess := range s.sessions {
				list = append(list, sess)
			}
			s.mu.RUnlock()
			for _, sess := range list {
				if expired := sess.qc.tickPTO(now); expired {
					s.mu.Lock()
					delete(s.sessions, sess.localCID)
					delete(s.byOrigDCID, sess.origDCID)
					s.mu.Unlock()
				}
			}
		}
	}
}

func (s *Server) logSessionClosed(sess *serverSession, reason string) {
	sess.closedOnce.Do(func() {
		peer := ""
		sess.qc.mu.Lock()
		if sess.qc.peerAddr != nil {
			peer = sess.qc.peerAddr.String()
		}
		sess.qc.mu.Unlock()
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("QUIC 会话断开: %s (%s) 原因: %s", "QUIC session disconnected: %s (%s) reason: %s"), peer, sess.id, reason), false)
	})
}

func (s *Server) recordMessage(m StreamMessageRecord) {
	s.mu.Lock()
	s.messages = append([]StreamMessageRecord{m}, s.messages...)
	if len(s.messages) > 100 {
		s.messages = s.messages[:100]
	}
	s.mu.Unlock()
}

func (s *Server) SnapshotMap() map[string]any {
	cfg := s.GetConfig()
	govStats, conns := s.gov.Snapshot(true)

	s.mu.RLock()
	sessions := make([]SessionRecord, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess.qc.snapshot(sess.id))
	}
	msgs := append([]StreamMessageRecord(nil), s.messages...)
	certPath := s.certPath
	running := s.running
	s.mu.RUnlock()

	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ConnectedAt > sessions[j].ConnectedAt })
	if msgs == nil {
		msgs = []StreamMessageRecord{}
	}
	if certPath != "" {
		if _, err := os.Stat(certPath); err != nil {
			certPath = ""
		}
	}

	return map[string]any{
		"running":    running,
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"certPath":   certPath,
		"sessions":   sessions,
		"messages":   msgs,
		"conns":      conns,
		"stats": map[string]any{
			"startedAt":     govStats.StartedAt,
			"uptimeSec":     govStats.UptimeSec,
			"activeConns":   len(sessions),
			"totalRx":       govStats.TotalRx,
			"totalTx":       govStats.TotalTx,
			"rxBytes":       govStats.RxBytes,
			"txBytes":       govStats.TxBytes,
			"totalErrors":   govStats.TotalErrors,
			"droppedFrames": govStats.DroppedFrames,
			"rejectedConns": govStats.RejectedConns,
			"faultHits":     govStats.FaultHits,
			"lastSummary":   govStats.LastSummary,
			"handshakeOK":   s.handshakeOK.Load(),
			"streamMsgs":    s.streamMsgs.Load(),
			"badPackets":    s.badPackets.Load(),
			"pingCount":     s.pingCount.Load(),
			"pathProbes":    s.pathProbeCnt.Load(),
		},
	}
}

func (s *Server) logPacket(dir core.Direction, peer string, raw []byte, enc string, suite uint16, pn *uint64, kp bool, frames []Frame, errMsg string) {
	sum, fc, fields, isErr := DescribeQUICPacketFull(raw, enc, suite, pn, kp, "", frames, errMsg)
	s.gov.SetLastSummary(sum)
	if s.host != nil {
		hexCap := raw
		if len(hexCap) > 128 {
			hexCap = raw[:128]
		}
		s.host.Log(core.FrameLog{
			Direction: dir,
			Peer:      peer,
			FC:        fc,
			Summary:   sum,
			RawHex:    strings.ToUpper(hex.EncodeToString(hexCap)),
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: "quic-server", FC: fc, Summary: summary, IsError: isErr})
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmitAt.Load() < 60 {
		return
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("quic:data", s.SnapshotMap())
}

func splitALPNs(s string) []string {
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return []string{DefaultALPN}
	}
	return out
}

func previewText(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	s := string(b)
	printable := true
	for _, r := range s {
		if r < 0x20 && r != '\n' && r != '\r' && r != '\t' {
			printable = false
			break
		}
	}
	if !printable {
		if len(b) > 64 {
			return "HEX:" + strings.ToUpper(hex.EncodeToString(b[:64])) + fmt.Sprintf("...(%dB)", len(b))
		}
		return "HEX:" + strings.ToUpper(hex.EncodeToString(b))
	}
	if len(s) > 160 {
		return s[:160] + fmt.Sprintf("...(%dB)", len(b))
	}
	return s
}
