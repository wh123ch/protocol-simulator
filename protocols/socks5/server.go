package socks5

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu        sync.RWMutex
	cfg       ServerConfig
	running   bool
	ln        net.Listener
	rawConns  map[net.Conn]struct{}
	listeners map[net.Listener]struct{}
	udpConns  map[*net.UDPConn]struct{}
	sessions  []SessionRecord
	stopCh    chan struct{}
	wg        sync.WaitGroup
	seq       atomic.Uint64
	sessSeq   atomic.Uint64
	lastEmit  atomic.Int64

	echoTCPAddr string
	echoUDPAddr string

	connectCnt  atomic.Uint64
	bindCnt     atomic.Uint64
	udpAssocCnt atomic.Uint64
	authOKCnt   atomic.Uint64
	authFailCnt atomic.Uint64
	udpDropCnt  atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:      host,
		gov:       core.NewServerGov(cfg.Governance),
		cfg:       cfg,
		rawConns:  make(map[net.Conn]struct{}),
		listeners: make(map[net.Listener]struct{}),
		udpConns:  make(map[*net.UDPConn]struct{}),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]UserEntry(nil), s.cfg.Users...)
	cp.BlockedHosts = append([]string(nil), s.cfg.BlockedHosts...)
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
		cfg.Transport = "tcp"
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
	if s.ln != nil {
		return "tcp://" + s.ln.Addr().String()
	}
	return fmt.Sprintf("tcp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("SOCKS5 服务端已在运行", "SOCKS5 server is already running"))
	}
	s.mu.Unlock()

	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("SOCKS5 TCP 监听 %s:%d 失败: %v", "SOCKS5 TCP listen on %s:%d failed: %v"), cfg.Host, cfg.Port, err), true)
		return err
	}

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.ln = ln
	s.running = true
	s.stopCh = make(chan struct{})
	s.echoTCPAddr = ""
	s.echoUDPAddr = ""
	stopCh := s.stopCh
	s.gov.MarkStarted()
	s.wg.Add(1)
	s.mu.Unlock()

	if cfg.EnableEchoTarget {
		s.startEchoTarget(cfg.EchoPort, stopCh)
	}

	authDesc := core.Tr("允许免认证(0x00)", "No-Auth allowed (0x00)")
	if cfg.RequireAuth {
		authDesc = core.Tr("强制用户名/密码(0x02)", "Username/Password required (0x02)")
	} else if cfg.AllowUserPass {
		authDesc = core.Tr("免认证(0x00)/用户密码(0x02)", "No-Auth (0x00) / Username/Password (0x02)")
	}
	s.logSys("START", fmt.Sprintf(core.Tr("SOCKS5 服务启动: tcp://%s (%s, CONNECT=%v, BIND=%v, UDP=%v)", "SOCKS5 server started: tcp://%s (%s, CONNECT=%v, BIND=%v, UDP=%v)"),
		ln.Addr().String(), authDesc, cfg.EnableConnect, cfg.EnableBind, cfg.EnableUDP), false)

	go s.acceptLoop(ln, stopCh)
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
	ln := s.ln
	s.ln = nil
	s.echoTCPAddr = ""
	s.echoUDPAddr = ""

	conns := make([]net.Conn, 0, len(s.rawConns))
	for c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[net.Conn]struct{})

	lns := make([]net.Listener, 0, len(s.listeners))
	for l := range s.listeners {
		lns = append(lns, l)
	}
	s.listeners = make(map[net.Listener]struct{})

	udps := make([]*net.UDPConn, 0, len(s.udpConns))
	for u := range s.udpConns {
		udps = append(udps, u)
	}
	s.udpConns = make(map[*net.UDPConn]struct{})
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, l := range lns {
		_ = l.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	for _, u := range udps {
		_ = u.Close()
	}

	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("SOCKS5 服务已停止", "SOCKS5 server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.connectCnt.Store(0)
	s.bindCnt.Store(0)
	s.udpAssocCnt.Store(0)
	s.authOKCnt.Store(0)
	s.authFailCnt.Store(0)
	s.udpDropCnt.Store(0)
	s.emitData(true)
}

func (s *Server) ClearSessions() {
	s.mu.Lock()
	s.sessions = nil
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) registerConn(c net.Conn) bool {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		_ = c.Close()
		return false
	}
	s.rawConns[c] = struct{}{}
	s.mu.Unlock()
	return true
}

func (s *Server) unregisterConn(c net.Conn) {
	s.mu.Lock()
	delete(s.rawConns, c)
	s.mu.Unlock()
}

func (s *Server) registerListener(l net.Listener) bool {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		_ = l.Close()
		return false
	}
	s.listeners[l] = struct{}{}
	s.mu.Unlock()
	return true
}

func (s *Server) unregisterListener(l net.Listener) {
	s.mu.Lock()
	delete(s.listeners, l)
	s.mu.Unlock()
}

func (s *Server) registerUDP(u *net.UDPConn) bool {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		_ = u.Close()
		return false
	}
	s.udpConns[u] = struct{}{}
	s.mu.Unlock()
	return true
}

func (s *Server) unregisterUDP(u *net.UDPConn) {
	s.mu.Lock()
	delete(s.udpConns, u)
	s.mu.Unlock()
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}

		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			s.logSys("REJECT", reason, true)
			_ = conn.Close()
			continue
		}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.rawConns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		connID := fmt.Sprintf("c-%d", s.seq.Add(1))
		s.gov.RegisterConn(connID, remote, "协商中", func() { _ = conn.Close() })
		go s.handleConn(connID, conn, stopCh)
	}
}

func (s *Server) handleConn(connID string, conn net.Conn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	peer := conn.RemoteAddr().String()
	sessID := fmt.Sprintf("s-%d", s.sessSeq.Add(1))
	nowStr := time.Now().Format("15:04:05")
	sess := SessionRecord{
		ID:         sessID,
		ClientAddr: peer,
		Status:     "协商中",
		StartedAt:  nowStr,
		UpdatedAt:  nowStr,
	}
	s.logSys("CONNECT", fmt.Sprintf(core.Tr("SOCKS5 客户端已连接: %s (id=%s)", "SOCKS5 client connected: %s (id=%s)"), peer, connID), false)
	s.saveSession(sess)
	s.emitData(false)

	defer func() {
		_ = conn.Close()
		s.unregisterConn(conn)
		s.gov.UnregisterConn(connID)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("SOCKS5 客户端已断开: %s (id=%s)", "SOCKS5 client disconnected: %s (id=%s)"), peer, connID), false)
		s.emitData(false)
	}()

	// 1. Read method greeting (RFC 1928 §3).
	greeting, gRaw, err := ReadGreeting(conn)
	if len(gRaw) > 0 {
		s.gov.IncRx(len(gRaw))
		s.gov.TouchConn(connID, len(gRaw), 0, err != nil)
		s.logFrame(core.DirRX, peer, gRaw, "greeting", err != nil)
	}
	if err != nil {
		if !errors.Is(err, io.EOF) {
			s.gov.IncError()
			sess.Status, sess.Error = "失败", err.Error()
			s.saveSession(sess)
		}
		return
	}

	cfg := s.GetConfig()
	if s.gov.IsOpDisabled("AUTH") {
		s.gov.IncDropped()
		s.sendRaw(conn, connID, peer, EncodeMethodChoice(MethodNoAccept), "method", true)
		sess.Status, sess.Error = "拒绝", core.Tr("AUTH 已被禁用", "AUTH is disabled")
		s.saveSession(sess)
		return
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		if !sleepStop(d, stopCh) {
			return
		}
	}

	if fo, hit := s.gov.MatchFault("AUTH", peer); hit {
		if s.handlePreRelayFault(conn, connID, peer, fo, EncodeMethodChoice(MethodNoAccept), "method", stopCh) {
			sess.Status, sess.Error = "拒绝", core.Tr("命中认证异常注入", "Auth fault injection triggered")
			s.saveSession(sess)
			return
		}
	}

	chosen := s.selectAuthMethod(greeting.Methods, cfg)
	if err := s.sendRaw(conn, connID, peer, EncodeMethodChoice(chosen), "method", chosen == MethodNoAccept); err != nil {
		sess.Status, sess.Error = "失败", err.Error()
		s.saveSession(sess)
		return
	}
	if chosen == MethodNoAccept {
		s.gov.IncError()
		sess.Status, sess.Error = "拒绝", core.Tr("无匹配认证方法 (0xFF)", "No acceptable auth method (0xFF)")
		s.saveSession(sess)
		return
	}
	sess.AuthMethod = fmt.Sprintf("0x%02X", chosen)

	// 2. Optional RFC 1929 Username/Password subnegotiation.
	if chosen == MethodUserPass {
		authReq, aRaw, aErr := ReadAuthRequest(conn)
		if len(aRaw) > 0 {
			s.gov.IncRx(len(aRaw))
			s.gov.TouchConn(connID, len(aRaw), 0, aErr != nil)
			s.logFrame(core.DirRX, peer, aRaw, "auth_req", aErr != nil)
		}
		if aErr != nil {
			s.authFailCnt.Add(1)
			s.gov.IncError()
			_ = s.sendRaw(conn, connID, peer, EncodeAuthReply(AuthStatusFailure), "auth_rep", true)
			sess.Status, sess.Error = "拒绝", aErr.Error()
			s.saveSession(sess)
			return
		}
		sess.Username = authReq.Username
		if !s.verifyUser(authReq.Username, authReq.Password, cfg) {
			s.authFailCnt.Add(1)
			s.gov.IncError()
			_ = s.sendRaw(conn, connID, peer, EncodeAuthReply(AuthStatusFailure), "auth_rep", true)
			sess.Status, sess.Error = "拒绝", fmt.Sprintf(core.Tr("用户 %s 认证失败 (0x01)", "User %s auth failed (0x01)"), authReq.Username)
			s.saveSession(sess)
			return
		}
		s.authOKCnt.Add(1)
		if err := s.sendRaw(conn, connID, peer, EncodeAuthReply(AuthStatusSuccess), "auth_rep", false); err != nil {
			sess.Status, sess.Error = "失败", err.Error()
			s.saveSession(sess)
			return
		}
		s.gov.SetConnIdentity(connID, "user:"+authReq.Username)
	} else {
		s.gov.SetConnIdentity(connID, "no-auth")
	}

	sess.Status = "已认证"
	s.saveSession(sess)
	s.emitData(false)

	// 3. Read SOCKS5 request (blocks cleanly while idle client keeps control conn open).
	req, rRaw, err := ReadRequest(conn)
	if len(rRaw) > 0 {
		s.gov.IncRx(len(rRaw))
		s.gov.TouchConn(connID, len(rRaw), 0, err != nil)
		s.logFrame(core.DirRX, peer, rRaw, "request", err != nil)
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			sess.Status = "完成"
			s.saveSession(sess)
			return
		}
		var atypErr *ATYPError
		repCode := RepGeneralFailure
		if errors.As(err, &atypErr) {
			repCode = RepATYPNotSupported
		}
		s.gov.IncError()
		s.sendReply(conn, connID, peer, repCode, zeroAddr(), 0)
		sess.Status, sess.Error = "失败", err.Error()
		s.saveSession(sess)
		return
	}

	opName := cmdOpName(req.Cmd)
	sess.Cmd = opName
	sess.Target = req.Addr.HostPort(req.Port)
	s.saveSession(sess)

	cfg = s.GetConfig()
	if s.gov.IsOpDisabled(opName) {
		s.gov.IncDropped()
		s.sendReply(conn, connID, peer, RepNotAllowedByRuleset, zeroAddr(), 0)
		sess.Status, sess.Error = "拒绝", fmt.Sprintf(core.Tr("命令 %s 已被禁用", "Command %s is disabled"), opName)
		s.saveSession(sess)
		return
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		if !sleepStop(d, stopCh) {
			return
		}
	}

	if fo, hit := s.gov.MatchFault(opName, sess.Target); hit {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			sess.Status, sess.Error = "拒绝", core.Tr("故障注入丢包", "Fault injection: packet dropped")
			s.saveSession(sess)
			return
		case core.FaultDisconnect:
			sess.Status, sess.Error = "拒绝", core.Tr("故障注入断开", "Fault injection: disconnected")
			s.saveSession(sess)
			return
		case core.FaultDelay:
			if !sleepStop(fo.Delay, stopCh) {
				return
			}
		case core.FaultErrorCode:
			code := parseRepCode(fo.ErrorCode)
			s.sendReply(conn, connID, peer, code, zeroAddr(), 0)
			sess.Status, sess.Error = "拒绝", core.Tr("故障注入: ", "Fault injection: ")+RepCodeText(code)
			s.saveSession(sess)
			return
		case core.FaultCorruptChecksum, core.FaultTruncate:
			repRaw, _ := EncodeReply(RepSucceeded, zeroAddr(), 0)
			bad := core.ApplyFrameFault(fo.Action, repRaw)
			_ = s.sendRaw(conn, connID, peer, bad, "reply", true)
			sess.Status, sess.Error = "失败", core.Tr("故障注入破坏报文", "Fault injection: corrupted packet")
			s.saveSession(sess)
			return
		}
	}

	switch req.Cmd {
	case CmdConnect:
		s.handleConnect(connID, conn, req, cfg, &sess, stopCh)
	case CmdBind:
		s.handleBind(connID, conn, req, cfg, &sess, stopCh)
	case CmdUDPAssociate:
		s.handleUDPAssociate(connID, conn, req, cfg, &sess, stopCh)
	default:
		s.gov.IncError()
		s.sendReply(conn, connID, peer, RepCmdNotSupported, zeroAddr(), 0)
		sess.Status, sess.Error = "拒绝", fmt.Sprintf(core.Tr("不支持命令 0x%02X", "Unsupported command 0x%02X"), req.Cmd)
		s.saveSession(sess)
	}
}

func (s *Server) handlePreRelayFault(conn net.Conn, connID, peer string, fo core.FaultOutcome, errFrame []byte, stage string, stopCh <-chan struct{}) bool {
	switch fo.Action {
	case core.FaultDrop:
		s.gov.IncDropped()
		return true
	case core.FaultDisconnect:
		return true
	case core.FaultDelay:
		return !sleepStop(fo.Delay, stopCh)
	case core.FaultErrorCode:
		_ = s.sendRaw(conn, connID, peer, errFrame, stage, true)
		return true
	case core.FaultCorruptChecksum, core.FaultTruncate:
		bad := core.ApplyFrameFault(fo.Action, errFrame)
		_ = s.sendRaw(conn, connID, peer, bad, stage, true)
		return true
	default:
		return false
	}
}

func (s *Server) selectAuthMethod(offered []byte, cfg ServerConfig) byte {
	has := func(m byte) bool {
		for _, v := range offered {
			if v == m {
				return true
			}
		}
		return false
	}
	if cfg.RequireAuth {
		if has(MethodUserPass) {
			return MethodUserPass
		}
		return MethodNoAccept
	}
	if cfg.AllowNoAuth && has(MethodNoAuth) {
		return MethodNoAuth
	}
	if cfg.AllowUserPass && has(MethodUserPass) {
		return MethodUserPass
	}
	return MethodNoAccept
}

func (s *Server) verifyUser(username, password string, cfg ServerConfig) bool {
	for _, u := range cfg.Users {
		if u.Enabled && u.Username == username && u.Password == password {
			return true
		}
	}
	return false
}

func (s *Server) isTargetAllowed(addr Address, cfg ServerConfig) bool {
	host := strings.ToLower(strings.TrimSpace(addr.String()))
	for _, blocked := range cfg.BlockedHosts {
		b := strings.ToLower(strings.TrimSpace(blocked))
		if b != "" && (host == b || strings.Contains(host, b)) {
			return false
		}
	}
	if !cfg.AllowLoopback {
		if host == "localhost" {
			return false
		}
		if addr.IP != nil && addr.IP.IsLoopback() {
			return false
		}
	}
	return true
}

func (s *Server) handleConnect(connID string, clientConn net.Conn, req Request, cfg ServerConfig, sess *SessionRecord, stopCh <-chan struct{}) {
	peer := clientConn.RemoteAddr().String()
	s.connectCnt.Add(1)
	if !cfg.EnableConnect {
		s.sendReply(clientConn, connID, peer, RepCmdNotSupported, zeroAddr(), 0)
		sess.Status, sess.Error = "拒绝", core.Tr("服务端已禁用 CONNECT", "CONNECT is disabled on server")
		s.saveSession(*sess)
		return
	}
	if !s.isTargetAllowed(req.Addr, cfg) {
		s.gov.IncError()
		s.sendReply(clientConn, connID, peer, RepNotAllowedByRuleset, zeroAddr(), 0)
		sess.Status, sess.Error = "拒绝", core.Tr("目标地址被规则集拦截", "Target address blocked by ruleset")
		s.saveSession(*sess)
		return
	}

	targetAddr := req.Addr.HostPort(req.Port)
	targetConn, err := net.DialTimeout("tcp", targetAddr, time.Duration(cfg.DialTimeoutMs)*time.Millisecond)
	if err != nil {
		s.gov.IncError()
		repCode := mapDialErrToRep(err)
		s.sendReply(clientConn, connID, peer, repCode, zeroAddr(), 0)
		sess.Status, sess.Error = "失败", fmt.Sprintf("%s: %v", RepCodeText(repCode), err)
		s.saveSession(*sess)
		return
	}
	if !s.registerConn(targetConn) {
		return
	}
	defer func() {
		_ = targetConn.Close()
		s.unregisterConn(targetConn)
	}()

	bndAddr, bndPort := AddrFromNetAddr(targetConn.LocalAddr())
	sess.BindAddr = bndAddr.HostPort(bndPort)
	if err := s.sendReply(clientConn, connID, peer, RepSucceeded, bndAddr, bndPort); err != nil {
		sess.Status, sess.Error = "失败", err.Error()
		s.saveSession(*sess)
		return
	}
	sess.Status = "中继中"
	s.saveSession(*sess)
	s.emitData(false)

	s.relayBidirectional(connID, clientConn, targetConn, sess, time.Duration(cfg.RelayIdleTimeoutSec)*time.Second, stopCh)
	sess.Status = "完成"
	s.saveSession(*sess)
}

func (s *Server) handleBind(connID string, clientConn net.Conn, req Request, cfg ServerConfig, sess *SessionRecord, stopCh <-chan struct{}) {
	peer := clientConn.RemoteAddr().String()
	s.bindCnt.Add(1)
	if !cfg.EnableBind {
		s.sendReply(clientConn, connID, peer, RepCmdNotSupported, zeroAddr(), 0)
		sess.Status, sess.Error = "拒绝", core.Tr("服务端已禁用 BIND", "BIND is disabled on server")
		s.saveSession(*sess)
		return
	}

	localIP := localIPForConn(clientConn)
	ln, err := net.Listen("tcp", net.JoinHostPort(localIP, "0"))
	if err != nil {
		s.gov.IncError()
		s.sendReply(clientConn, connID, peer, RepGeneralFailure, zeroAddr(), 0)
		sess.Status, sess.Error = "失败", err.Error()
		s.saveSession(*sess)
		return
	}
	if !s.registerListener(ln) {
		return
	}
	defer func() {
		_ = ln.Close()
		s.unregisterListener(ln)
	}()

	listenAddr, listenPort := AddrFromNetAddr(ln.Addr())
	// Replace unspecified bind IP with client's local interface IP so client can reach it.
	if listenAddr.IsUnspecified() {
		if ip := net.ParseIP(localIP); ip != nil && !ip.IsUnspecified() {
			listenAddr = addrFromIP(ip)
		}
	}
	sess.BindAddr = listenAddr.HostPort(listenPort)
	sess.Status = "等待入站"
	s.saveSession(*sess)

	// RFC 1928 §6: first BIND reply with listening socket address/port.
	if err := s.sendReply(clientConn, connID, peer, RepSucceeded, listenAddr, listenPort); err != nil {
		sess.Status, sess.Error = "失败", err.Error()
		s.saveSession(*sess)
		return
	}

	if tl, ok := ln.(*net.TCPListener); ok {
		_ = tl.SetDeadline(time.Now().Add(time.Duration(cfg.BindTimeoutSec) * time.Second))
	}

	inConn, err := ln.Accept()
	if err != nil {
		repCode := RepGeneralFailure
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			repCode = RepTTLExpired
		}
		s.gov.IncError()
		s.sendReply(clientConn, connID, peer, repCode, zeroAddr(), 0)
		sess.Status, sess.Error = "失败", core.Tr("等待入站连接失败: ", "Waiting for inbound connection failed: ")+err.Error()
		s.saveSession(*sess)
		return
	}
	if !s.registerConn(inConn) {
		return
	}
	defer func() {
		_ = inConn.Close()
		s.unregisterConn(inConn)
	}()

	// RFC 1928 §6: second BIND reply with connecting host address/port.
	inAddr, inPort := AddrFromNetAddr(inConn.RemoteAddr())
	sess.Target = inAddr.HostPort(inPort)
	if err := s.sendReply(clientConn, connID, peer, RepSucceeded, inAddr, inPort); err != nil {
		sess.Status, sess.Error = "失败", err.Error()
		s.saveSession(*sess)
		return
	}
	sess.Status = "中继中"
	s.saveSession(*sess)
	s.emitData(false)

	s.relayBidirectional(connID, clientConn, inConn, sess, time.Duration(cfg.RelayIdleTimeoutSec)*time.Second, stopCh)
	sess.Status = "完成"
	s.saveSession(*sess)
}

func (s *Server) handleUDPAssociate(connID string, clientConn net.Conn, req Request, cfg ServerConfig, sess *SessionRecord, stopCh <-chan struct{}) {
	peer := clientConn.RemoteAddr().String()
	s.udpAssocCnt.Add(1)
	if !cfg.EnableUDP {
		s.sendReply(clientConn, connID, peer, RepCmdNotSupported, zeroAddr(), 0)
		sess.Status, sess.Error = "拒绝", core.Tr("服务端已禁用 UDP ASSOCIATE", "UDP ASSOCIATE is disabled on server")
		s.saveSession(*sess)
		return
	}

	localIP := localIPForConn(clientConn)
	bindIP := net.ParseIP(localIP)
	network := "udp4"
	if bindIP != nil && bindIP.To4() == nil {
		network = "udp6"
	}
	clientRelay, err := net.ListenUDP(network, &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		s.gov.IncError()
		s.sendReply(clientConn, connID, peer, RepGeneralFailure, zeroAddr(), 0)
		sess.Status, sess.Error = "失败", err.Error()
		s.saveSession(*sess)
		return
	}
	if !s.registerUDP(clientRelay) {
		return
	}

	// Dual-socket relay prevents source-address ambiguity when both client and target are loopback.
	upstream4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		_ = clientRelay.Close()
		s.unregisterUDP(clientRelay)
		s.gov.IncError()
		s.sendReply(clientConn, connID, peer, RepGeneralFailure, zeroAddr(), 0)
		sess.Status, sess.Error = "失败", err.Error()
		s.saveSession(*sess)
		return
	}
	if !s.registerUDP(upstream4) {
		_ = clientRelay.Close()
		s.unregisterUDP(clientRelay)
		return
	}

	var upstream6 *net.UDPConn
	var u6Mu sync.Mutex
	closeAllUDP := func() {
		_ = clientRelay.Close()
		s.unregisterUDP(clientRelay)
		_ = upstream4.Close()
		s.unregisterUDP(upstream4)
		u6Mu.Lock()
		u6 := upstream6
		upstream6 = nil
		u6Mu.Unlock()
		if u6 != nil {
			_ = u6.Close()
			s.unregisterUDP(u6)
		}
	}
	defer closeAllUDP()

	bndAddr, bndPort := AddrFromNetAddr(clientRelay.LocalAddr())
	sess.BindAddr = bndAddr.HostPort(bndPort)
	sess.Status = "中继中"
	s.saveSession(*sess)

	if err := s.sendReply(clientConn, connID, peer, RepSucceeded, bndAddr, bndPort); err != nil {
		sess.Status, sess.Error = "失败", err.Error()
		s.saveSession(*sess)
		return
	}

	// Expected client IP per RFC 1928 §7.
	tcpPeerIP := net.ParseIP(extractIP(peer))
	var expectedIP net.IP
	if !req.Addr.IsUnspecified() && req.Addr.IP != nil {
		expectedIP = req.Addr.IP
	} else {
		expectedIP = tcpPeerIP
	}

	var clientUDPMu sync.RWMutex
	var clientUDPAddr *net.UDPAddr
	assocDone := make(chan struct{})
	var relayWG sync.WaitGroup

	// Client -> Upstream target
	relayWG.Add(1)
	go func() {
		defer relayWG.Done()
		buf := make([]byte, 65535)
		for {
			n, src, rerr := clientRelay.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			// RFC 1928 §7: drop datagrams from unexpected source IPs silently.
			if expectedIP != nil && !src.IP.Equal(expectedIP) && !(tcpPeerIP != nil && src.IP.Equal(tcpPeerIP)) {
				s.udpDropCnt.Add(1)
				s.gov.IncDropped()
				continue
			}
			raw := append([]byte(nil), buf[:n]...)
			s.gov.IncRx(len(raw))
			s.gov.TouchConn(connID, len(raw), 0, false)
			s.logFrame(core.DirRX, src.String(), raw, "udp", false)

			d, derr := DecodeUDPDatagram(raw)
			if derr != nil || d.RSV != 0 {
				s.udpDropCnt.Add(1)
				s.gov.IncDropped()
				continue
			}
			// RFC 1928 §7: fragmentation is optional; drop FRAG != 0x00.
			if d.Frag != 0x00 {
				s.udpDropCnt.Add(1)
				s.gov.IncDropped()
				continue
			}
			if !s.isTargetAllowed(d.Addr, s.GetConfig()) {
				s.udpDropCnt.Add(1)
				s.gov.IncDropped()
				continue
			}
			targetAddr, rslErr := net.ResolveUDPAddr("udp", d.Addr.HostPort(d.Port))
			if rslErr != nil {
				s.udpDropCnt.Add(1)
				s.gov.IncDropped()
				continue
			}

			clientUDPMu.Lock()
			clientUDPAddr = src
			clientUDPMu.Unlock()

			var outSock *net.UDPConn
			if targetAddr.IP != nil && targetAddr.IP.To4() != nil {
				outSock = upstream4
			} else {
				u6Mu.Lock()
				if upstream6 == nil {
					if u6, e := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0}); e == nil && s.registerUDP(u6) {
						upstream6 = u6
						relayWG.Add(1)
						go s.forwardUpstreamUDP(connID, u6, clientRelay, &clientUDPMu, &clientUDPAddr, sess, assocDone)
					}
				}
				outSock = upstream6
				u6Mu.Unlock()
			}
			if outSock == nil {
				s.udpDropCnt.Add(1)
				s.gov.IncDropped()
				continue
			}
			if wn, werr := outSock.WriteToUDP(d.Data, targetAddr); werr == nil {
				sess.RxBytes += uint64(wn)
				sess.UpdatedAt = time.Now().Format("15:04:05")
				s.saveSession(*sess)
			}
		}
	}()

	// Upstream IPv4 target -> Client
	relayWG.Add(1)
	go func() {
		defer relayWG.Done()
		s.forwardUpstreamUDP(connID, upstream4, clientRelay, &clientUDPMu, &clientUDPAddr, sess, assocDone)
	}()

	// Wait until TCP control connection terminates (RFC 1928 §6) or server stops.
	var drain [64]byte
drainLoop:
	for {
		_, rerr := clientConn.Read(drain[:])
		if rerr != nil {
			break drainLoop
		}
		select {
		case <-stopCh:
			break drainLoop
		default:
		}
	}
	close(assocDone)
	closeAllUDP()
	relayWG.Wait()
	sess.Status = "完成"
	s.saveSession(*sess)
}

func (s *Server) forwardUpstreamUDP(connID string, upstream, clientRelay *net.UDPConn, mu *sync.RWMutex, clientUDP **net.UDPAddr, sess *SessionRecord, done <-chan struct{}) {
	buf := make([]byte, 65535)
	for {
		n, remote, err := upstream.ReadFromUDP(buf)
		if err != nil {
			return
		}
		select {
		case <-done:
			return
		default:
		}
		mu.RLock()
		dst := *clientUDP
		mu.RUnlock()
		if dst == nil {
			continue
		}
		rAddr, rPort := AddrFromNetAddr(remote)
		enc, eerr := EncodeUDPDatagram(0x00, rAddr, rPort, buf[:n])
		if eerr != nil {
			continue
		}
		if _, werr := clientRelay.WriteToUDP(enc, dst); werr == nil {
			s.gov.IncTx(len(enc))
			s.gov.TouchConn(connID, 0, len(enc), false)
			s.logFrame(core.DirTX, dst.String(), enc, "udp", false)
			sess.TxBytes += uint64(n)
			sess.UpdatedAt = time.Now().Format("15:04:05")
			s.saveSession(*sess)
		}
	}
}

func (s *Server) relayBidirectional(connID string, clientConn, targetConn net.Conn, sess *SessionRecord, idleTimeout time.Duration, stopCh <-chan struct{}) {
	var wg sync.WaitGroup
	var bytesMu sync.Mutex
	peer := clientConn.RemoteAddr().String()
	tPeer := targetConn.RemoteAddr().String()

	pipe := func(dst, src net.Conn, fromClient bool) {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			if idleTimeout > 0 {
				_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			n, err := src.Read(buf)
			if n > 0 {
				chunk := append([]byte(nil), buf[:n]...)
				if fromClient {
					s.gov.IncRx(n)
					s.gov.TouchConn(connID, n, 0, false)
					s.logFrame(core.DirRX, peer, chunk, "data", false)
				}
				if _, werr := dst.Write(chunk); werr != nil {
					break
				}
				if !fromClient {
					s.gov.IncTx(n)
					s.gov.TouchConn(connID, 0, n, false)
					s.logFrame(core.DirTX, peer, chunk, "data", false)
				}
				bytesMu.Lock()
				if fromClient {
					sess.RxBytes += uint64(n)
				} else {
					sess.TxBytes += uint64(n)
				}
				sess.UpdatedAt = time.Now().Format("15:04:05")
				bytesMu.Unlock()
			}
			if err != nil {
				break
			}
			select {
			case <-stopCh:
				return
			default:
			}
		}
		// Signal half-close to unwind opposite direction cleanly.
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = dst.Close()
		}
		_ = tPeer
	}

	wg.Add(2)
	go pipe(targetConn, clientConn, true)
	go pipe(clientConn, targetConn, false)
	wg.Wait()
	_ = clientConn.SetReadDeadline(time.Time{})
}

func (s *Server) startEchoTarget(port int, stopCh <-chan struct{}) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	tln, err := net.Listen("tcp", addr)
	if err == nil && s.registerListener(tln) {
		s.mu.Lock()
		s.echoTCPAddr = tln.Addr().String()
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			for {
				c, aerr := tln.Accept()
				if aerr != nil {
					return
				}
				if !s.registerConn(c) {
					return
				}
				s.mu.Lock()
				if !s.running {
					s.mu.Unlock()
					_ = c.Close()
					s.unregisterConn(c)
					return
				}
				s.wg.Add(1)
				s.mu.Unlock()
				go func(ec net.Conn) {
					defer s.wg.Done()
					defer func() {
						_ = ec.Close()
						s.unregisterConn(ec)
					}()
					_, _ = io.Copy(ec, ec)
				}(c)
			}
		}()
	}

	uaddr, err := net.ResolveUDPAddr("udp4", addr)
	if err == nil {
		if uc, uerr := net.ListenUDP("udp4", uaddr); uerr == nil && s.registerUDP(uc) {
			s.mu.Lock()
			s.echoUDPAddr = uc.LocalAddr().String()
			s.wg.Add(1)
			s.mu.Unlock()
			go func() {
				defer s.wg.Done()
				buf := make([]byte, 65535)
				for {
					n, r, rerr := uc.ReadFromUDP(buf)
					if rerr != nil {
						return
					}
					select {
					case <-stopCh:
						return
					default:
						_, _ = uc.WriteToUDP(buf[:n], r)
					}
				}
			}()
		}
	}
}

func (s *Server) sendRaw(conn net.Conn, connID, peer string, raw []byte, stage string, isErr bool) error {
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		s.gov.IncError()
		return err
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(connID, 0, len(raw), isErr)
	s.logFrame(core.DirTX, peer, raw, stage, isErr)
	return nil
}

func (s *Server) sendReply(conn net.Conn, connID, peer string, rep byte, addr Address, port uint16) error {
	raw, err := EncodeReply(rep, addr, port)
	if err != nil {
		raw, _ = EncodeReply(RepGeneralFailure, zeroAddr(), 0)
	}
	return s.sendRaw(conn, connID, peer, raw, "reply", rep != RepSucceeded)
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte, stage string, forceErr bool) {
	sum, fc, fields, isErr := DescribeSOCKS5Packet(raw, stage)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	rawHex := RedactPacketHex(raw, stage)
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr || forceErr,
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

func (s *Server) saveSession(rec SessionRecord) {
	rec.UpdatedAt = time.Now().Format("15:04:05")
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.sessions {
		if s.sessions[i].ID == rec.ID {
			s.sessions[i] = rec
			return
		}
	}
	s.sessions = append([]SessionRecord{rec}, s.sessions...)
	if len(s.sessions) > 100 {
		s.sessions = s.sessions[:100]
	}
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	sess := append([]SessionRecord(nil), s.sessions...)
	echoTCP := s.echoTCPAddr
	echoUDP := s.echoUDPAddr
	s.mu.RUnlock()
	if sess == nil {
		sess = []SessionRecord{}
	}
	return map[string]any{
		"running":     s.IsRunning(),
		"listenAddr":  s.ListenAddr(),
		"echoTcpAddr": echoTCP,
		"echoUdpAddr": echoUDP,
		"config":      s.GetConfig(),
		"sessions":    sess,
		"conns":       conns,
		"stats": map[string]any{
			"startedAt":     st.StartedAt,
			"uptimeSec":     st.UptimeSec,
			"activeConns":   st.ActiveConns,
			"totalRx":       st.TotalRx,
			"totalTx":       st.TotalTx,
			"rxBytes":       st.RxBytes,
			"txBytes":       st.TxBytes,
			"totalErrors":   st.TotalErrors,
			"droppedFrames": st.DroppedFrames,
			"rejectedConns": st.RejectedConns,
			"faultHits":     st.FaultHits,
			"lastSummary":   st.LastSummary,
			"connectCount":  s.connectCnt.Load(),
			"bindCount":     s.bindCnt.Load(),
			"udpAssocCount": s.udpAssocCnt.Load(),
			"authOkCount":   s.authOKCnt.Load(),
			"authFailCount": s.authFailCnt.Load(),
			"udpDropCount":  s.udpDropCnt.Load(),
		},
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmit.Load() < 200 {
		return
	}
	s.lastEmit.Store(now)
	s.host.Emit("socks5:data", s.SnapshotMap())
}

func zeroAddr() Address {
	return Address{ATYP: ATYPIPv4, IP: net.IPv4zero.To4()}
}

func cmdOpName(cmd byte) string {
	switch cmd {
	case CmdConnect:
		return "CONNECT"
	case CmdBind:
		return "BIND"
	case CmdUDPAssociate:
		return "UDP_ASSOCIATE"
	default:
		return fmt.Sprintf("CMD_0x%02X", cmd)
	}
}

func parseRepCode(s string) byte {
	t := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(s), "0x"))
	if t == "" {
		return RepNotAllowedByRuleset
	}
	if v, err := strconv.ParseUint(t, 16, 8); err == nil {
		return byte(v)
	}
	if v, err := strconv.ParseUint(t, 10, 8); err == nil {
		return byte(v)
	}
	return RepNotAllowedByRuleset
}

func mapDialErrToRep(err error) byte {
	if err == nil {
		return RepSucceeded
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return RepTTLExpired
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"):
		return RepConnectionRefused
	case strings.Contains(msg, "network is unreachable"):
		return RepNetworkUnreachable
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "unreachable"):
		return RepHostUnreachable
	default:
		return RepGeneralFailure
	}
}

func localIPForConn(c net.Conn) string {
	if ta, ok := c.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil {
		return ta.IP.String()
	}
	h, _, err := net.SplitHostPort(c.LocalAddr().String())
	if err == nil && h != "" {
		return h
	}
	return "127.0.0.1"
}

func extractIP(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

func sleepStop(d time.Duration, stopCh <-chan struct{}) bool {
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

var _ = binary.BigEndian
var _ = hex.EncodeToString
