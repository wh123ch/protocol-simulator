package radius

import (
	"crypto/hmac"
	"crypto/rand"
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

type pendingChallenge struct {
	username  string
	code      string
	expiresAt time.Time
}

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	authConn   *net.UDPConn
	acctConn   *net.UDPConn
	coaConn    *net.UDPConn
	stopCh     chan struct{}
	wg         sync.WaitGroup
	acctLogs   []AcctRecord
	challenges map[string]pendingChallenge
	nextSeq    atomic.Uint64
	lastEmitAt atomic.Int64

	authReqCnt  atomic.Uint64
	acceptCnt   atomic.Uint64
	rejectCnt   atomic.Uint64
	chalCnt     atomic.Uint64
	acctReqCnt  atomic.Uint64
	coaReqCnt   atomic.Uint64
	dmReqCnt    atomic.Uint64
	badPktCnt   atomic.Uint64
	badAuthCnt  atomic.Uint64
	badMsgAuth  atomic.Uint64
	unknownNas  atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		cfg:        cfg,
		challenges: make(map[string]pendingChallenge),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]UserEntry(nil), s.cfg.Users...)
	cp.Clients = append([]NASClient(nil), s.cfg.Clients...)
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
		cfg.AcctPort = s.cfg.AcctPort
		cfg.CoAPort = s.cfg.CoAPort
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
	if s.authConn != nil {
		parts = append(parts, "auth="+s.authConn.LocalAddr().String())
	} else {
		parts = append(parts, fmt.Sprintf("auth=%s:%d", s.cfg.Host, s.cfg.Port))
	}
	if s.acctConn != nil {
		parts = append(parts, "acct="+s.acctConn.LocalAddr().String())
	} else if s.cfg.AcctPort > 0 {
		parts = append(parts, fmt.Sprintf("acct=%s:%d", s.cfg.Host, s.cfg.AcctPort))
	}
	if s.coaConn != nil {
		parts = append(parts, "coa="+s.coaConn.LocalAddr().String())
	} else if s.cfg.CoAPort > 0 {
		parts = append(parts, fmt.Sprintf("coa=%s:%d", s.cfg.Host, s.cfg.CoAPort))
	}
	return "udp://" + strings.Join(parts, " | ")
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("RADIUS 服务端已在运行", "RADIUS server is already running"))
	}
	s.mu.Unlock()

	bindUDP := func(port int, label string) (*net.UDPConn, error) {
		addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(port)))
		if err != nil {
			return nil, fmt.Errorf(core.Tr("解析 RADIUS %s 地址失败: %w", "failed to resolve RADIUS %s address: %w"), label, err)
		}
		c, err := net.ListenUDP("udp", addr)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("监听 RADIUS %s udp://%s 失败: %w", "failed to listen RADIUS %s udp://%s: %w"), label, addr.String(), err)
		}
		return c, nil
	}

	authConn, err := bindUDP(cfg.Port, "Auth")
	if err != nil {
		s.logSys("ERROR", err.Error(), true)
		return err
	}
	var acctConn, coaConn *net.UDPConn
	if cfg.AcctPort > 0 {
		acctConn, err = bindUDP(cfg.AcctPort, "Acct")
		if err != nil {
			_ = authConn.Close()
			s.logSys("ERROR", err.Error(), true)
			return err
		}
	}
	if cfg.CoAPort > 0 {
		coaConn, err = bindUDP(cfg.CoAPort, "CoA/DM")
		if err != nil {
			_ = authConn.Close()
			if acctConn != nil {
				_ = acctConn.Close()
			}
			s.logSys("ERROR", err.Error(), true)
			return err
		}
	}

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.authConn = authConn
	s.acctConn = acctConn
	s.coaConn = coaConn
	s.running = true
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.gov.MarkStarted()
	s.wg.Add(1)
	if acctConn != nil {
		s.wg.Add(1)
	}
	if coaConn != nil {
		s.wg.Add(1)
	}
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("RADIUS 服务启动: %s (用户=%d, NAS规则=%d, 发送MsgAuth=%v, 强制MsgAuth=%v)", "RADIUS server started: %s (users=%d, NAS rules=%d, sendMsgAuth=%v, requireMsgAuth=%v)"),
		s.ListenAddr(), len(cfg.Users), len(cfg.Clients), cfg.SendMessageAuth, cfg.RequireMessageAuth), false)

	go s.serveLoop(authConn, "AUTH", s.handleAuth, stopCh)
	if acctConn != nil {
		go s.serveLoop(acctConn, "ACCT", s.handleAcct, stopCh)
	}
	if coaConn != nil {
		go s.serveLoop(coaConn, "COA", s.handleCoA, stopCh)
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
	c1, c2, c3 := s.authConn, s.acctConn, s.coaConn
	s.authConn, s.acctConn, s.coaConn = nil, nil, nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if c1 != nil {
		_ = c1.Close()
	}
	if c2 != nil {
		_ = c2.Close()
	}
	if c3 != nil {
		_ = c3.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("RADIUS 服务已停止", "RADIUS server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.authReqCnt.Store(0)
	s.acceptCnt.Store(0)
	s.rejectCnt.Store(0)
	s.chalCnt.Store(0)
	s.acctReqCnt.Store(0)
	s.coaReqCnt.Store(0)
	s.dmReqCnt.Store(0)
	s.badPktCnt.Store(0)
	s.badAuthCnt.Store(0)
	s.badMsgAuth.Store(0)
	s.unknownNas.Store(0)
	s.emitData(true)
}

func (s *Server) UpsertUser(u UserEntry) error {
	u.Username = strings.TrimSpace(u.Username)
	if u.Username == "" {
		return errors.New(core.Tr("用户名不能为空", "username cannot be empty"))
	}
	if u.FramedIP != "" && net.ParseIP(strings.TrimSpace(u.FramedIP)).To4() == nil {
		return fmt.Errorf(core.Tr("无效 Framed-IP-Address: %q", "invalid Framed-IP-Address: %q"), u.FramedIP)
	}
	if u.ChallengeMode && strings.TrimSpace(u.ChallengeCode) == "" {
		u.ChallengeCode = "654321"
	}
	s.mu.Lock()
	replaced := false
	for i := range s.cfg.Users {
		if s.cfg.Users[i].Username == u.Username {
			s.cfg.Users[i] = u
			replaced = true
			break
		}
	}
	if !replaced {
		s.cfg.Users = append(s.cfg.Users, u)
	}
	s.mu.Unlock()
	s.emitData(true)
	return nil
}

func (s *Server) DeleteUser(username string) {
	username = strings.TrimSpace(username)
	s.mu.Lock()
	out := s.cfg.Users[:0]
	for _, u := range s.cfg.Users {
		if u.Username != username {
			out = append(out, u)
		}
	}
	s.cfg.Users = out
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) UpsertClient(cl NASClient) error {
	cl.IP = strings.TrimSpace(cl.IP)
	cl.Name = strings.TrimSpace(cl.Name)
	if cl.IP == "" {
		return errors.New(core.Tr("客户端 IP 或 CIDR 不能为空", "client IP or CIDR cannot be empty"))
	}
	if strings.Contains(cl.IP, "/") {
		if _, _, err := net.ParseCIDR(cl.IP); err != nil {
			return fmt.Errorf(core.Tr("无效 CIDR %q: %w", "invalid CIDR %q: %w"), cl.IP, err)
		}
	} else if net.ParseIP(cl.IP) == nil {
		return fmt.Errorf(core.Tr("无效 IP 地址 %q", "invalid IP address %q"), cl.IP)
	}
	if cl.Secret == "" {
		return errors.New(core.Tr("共享密钥不能为空 (RFC 2865 §3)", "shared secret cannot be empty (RFC 2865 §3)"))
	}
	if cl.ID == "" {
		cl.ID = fmt.Sprintf("nas-%d", s.nextSeq.Add(1))
	}
	s.mu.Lock()
	replaced := false
	for i := range s.cfg.Clients {
		if s.cfg.Clients[i].ID == cl.ID {
			s.cfg.Clients[i] = cl
			replaced = true
			break
		}
	}
	if !replaced {
		s.cfg.Clients = append(s.cfg.Clients, cl)
	}
	s.mu.Unlock()
	s.emitData(true)
	return nil
}

func (s *Server) DeleteClient(id string) {
	id = strings.TrimSpace(id)
	s.mu.Lock()
	out := s.cfg.Clients[:0]
	for _, cl := range s.cfg.Clients {
		if cl.ID != id {
			out = append(out, cl)
		}
	}
	s.cfg.Clients = out
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ClearAcct() {
	s.mu.Lock()
	s.acctLogs = nil
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) serveLoop(conn *net.UDPConn, kind string, handler func(*net.UDPConn, *net.UDPAddr, []byte), stopCh <-chan struct{}) {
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
		raw := append([]byte(nil), buf[:n]...)
		peer := raddr.String()
		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)
		s.logFrame(core.DirRX, peer, raw, kind)
		handler(conn, raddr, raw)
	}
}

func (s *Server) findClient(raddr *net.UDPAddr) (NASClient, bool) {
	s.mu.RLock()
	clients := append([]NASClient(nil), s.cfg.Clients...)
	s.mu.RUnlock()
	return matchClientSecret(clients, raddr.IP)
}

func (s *Server) findUser(name string) (UserEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.cfg.Users {
		if u.Username == name {
			return u, true
		}
	}
	return UserEntry{}, false
}

func (s *Server) checkGov(conn *net.UDPConn, raddr *net.UDPAddr, opName, target, kind string, onErrorCode func(string)) bool {
	if s.gov.IsOpDisabled(opName) {
		s.gov.IncDropped()
		s.logSys("DROP", fmt.Sprintf(core.Tr("命令 %s 已被禁用 (peer=%s)", "Command %s is disabled (peer=%s)"), opName, raddr.String()), true)
		return false
	}
	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	if fo, hit := s.gov.MatchFault(opName, target); hit {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			return false
		case core.FaultDelay:
			time.Sleep(fo.Delay)
			return true
		case core.FaultErrorCode:
			onErrorCode(fo.ErrorCode)
			return false
		case core.FaultCorruptChecksum, core.FaultTruncate:
			// Handled on outbound response bytes if desired; for request-scoped drop note clearly
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入 %s 命中 %s/%s (peer=%s)", "Fault injection %s matched %s/%s (peer=%s)"), fo.Action, opName, target, raddr.String()), true)
			return false
		}
	}
	_ = conn
	_ = kind
	return true
}

func (s *Server) handleAuth(conn *net.UDPConn, raddr *net.UDPAddr, raw []byte) {
	pkt, err := DecodePacket(raw)
	if err != nil {
		s.gov.IncError()
		s.gov.IncDropped()
		s.badPktCnt.Add(1)
		return
	}
	if pkt.Code != CodeAccessRequest {
		s.gov.IncDropped()
		s.badPktCnt.Add(1)
		return
	}
	s.authReqCnt.Add(1)

	nas, ok := s.findClient(raddr)
	if !ok {
		s.gov.IncDropped()
		s.unknownNas.Add(1)
		s.logSys("DROP", fmt.Sprintf(core.Tr("未知 NAS 来源 %s（未配置共享密钥），按 RFC 2865 §3 静默丢弃", "Unknown NAS source %s (no shared secret), silently dropped per RFC 2865 §3"), raddr.IP.String()), true)
		return
	}
	s.gov.SetPeerIdentity(raddr.String(), nas.Name)
	cfg := s.GetConfig()

	hasMsgAuth, validMsgAuth, maErr := VerifyMessageAuthenticator(raw, pkt.Authenticator, nas.Secret)
	if maErr != nil || (hasMsgAuth && !validMsgAuth) {
		s.gov.IncError()
		s.gov.IncDropped()
		s.badMsgAuth.Add(1)
		s.logSys("DROP", fmt.Sprintf(core.Tr("Message-Authenticator (80) 校验失败 (peer=%s)，静默丢弃", "Message-Authenticator (80) verification failed (peer=%s), silently dropped"), raddr.String()), true)
		return
	}
	if cfg.RequireMessageAuth && !hasMsgAuth {
		s.gov.IncError()
		s.gov.IncDropped()
		s.badMsgAuth.Add(1)
		s.logSys("DROP", fmt.Sprintf(core.Tr("严格模式要求携带 Message-Authenticator (80) (peer=%s)，静默丢弃", "Strict mode requires Message-Authenticator (80) (peer=%s), silently dropped"), raddr.String()), true)
		return
	}

	userName, _ := pkt.GetString(AttrUserName)
	sendMsgAuth := cfg.SendMessageAuth || hasMsgAuth
	proxyStates := pkt.GetAttrs(AttrProxyState)

	replyReject := func(msg string) {
		s.rejectCnt.Add(1)
		resp := Packet{Code: CodeAccessReject, Identifier: pkt.Identifier}
		if msg != "" {
			resp.AddText(AttrReplyMessage, msg)
		}
		for _, ps := range proxyStates {
			resp.AddAttr(AttrProxyState, ps)
		}
		s.sendResp(conn, raddr, &resp, pkt.Authenticator, nas.Secret, sendMsgAuth, "AUTH")
	}

	if !s.checkGov(conn, raddr, "Access-Request", userName, "AUTH", func(code string) {
		replyReject(fmt.Sprintf(core.Tr("故障注入拒绝 (code=%s)", "Fault injected reject (code=%s)"), code))
	}) {
		return
	}

	// EAP inner methods boundary check (RFC 2869 §5.13)
	if _, hasEAP := pkt.GetAttr(AttrEAPMessage); hasEAP {
		replyReject("EAP inner authentication methods are not supported by ProtoSim")
		return
	}

	papCipher, hasPAP := pkt.GetAttr(AttrUserPassword)
	chapVal, hasCHAP := pkt.GetAttr(AttrCHAPPassword)
	if hasPAP && hasCHAP {
		// RFC 2865 §4.1 mutual exclusivity
		replyReject("Invalid request: both User-Password and CHAP-Password present")
		return
	}

	if userName == "" {
		replyReject("Missing User-Name")
		return
	}
	user, found := s.findUser(userName)
	if !found || !user.Enabled {
		replyReject("Authentication failed")
		return
	}

	// Check Access-Challenge follow-up (State Attr 24)
	if stateBytes, hasState := pkt.GetAttr(AttrState); hasState {
		stateKey := hex.EncodeToString(stateBytes)
		s.mu.Lock()
		pend, exists := s.challenges[stateKey]
		if exists {
			delete(s.challenges, stateKey)
		}
		s.mu.Unlock()
		if !exists || pend.username != userName || time.Now().After(pend.expiresAt) {
			replyReject("Invalid or expired challenge State")
			return
		}
		if !hasPAP {
			replyReject("Missing challenge response")
			return
		}
		respText, derr := DecryptUserPassword(papCipher, nas.Secret, pkt.Authenticator)
		if derr != nil || !hmac.Equal([]byte(respText), []byte(pend.code)) {
			replyReject("Invalid OTP challenge response")
			return
		}
		s.sendAccept(conn, raddr, pkt, user, proxyStates, nas.Secret, sendMsgAuth)
		return
	}

	// Initial PAP / CHAP verification
	authed := false
	if hasPAP {
		plain, derr := DecryptUserPassword(papCipher, nas.Secret, pkt.Authenticator)
		if derr != nil {
			s.badPktCnt.Add(1)
			replyReject("Invalid User-Password encoding")
			return
		}
		authed = hmac.Equal([]byte(plain), []byte(user.Password))
	} else if hasCHAP {
		if len(chapVal) != 17 {
			s.badPktCnt.Add(1)
			replyReject("Invalid CHAP-Password length")
			return
		}
		challenge := pkt.Authenticator[:]
		if cc, hasCC := pkt.GetAttr(AttrCHAPChallenge); hasCC && len(cc) >= 5 {
			challenge = cc
		}
		authed = VerifyCHAPPassword(chapVal, user.Password, challenge)
	} else {
		replyReject("Missing authentication credentials")
		return
	}

	if !authed {
		replyReject("Authentication failed")
		return
	}

	if user.ChallengeMode {
		var stateRaw [8]byte
		_, _ = rand.Read(stateRaw[:])
		stateKey := hex.EncodeToString(stateRaw[:])
		s.mu.Lock()
		s.challenges[stateKey] = pendingChallenge{
			username:  user.Username,
			code:      user.ChallengeCode,
			expiresAt: time.Now().Add(5 * time.Minute),
		}
		s.mu.Unlock()
		s.chalCnt.Add(1)
		resp := Packet{Code: CodeAccessChallenge, Identifier: pkt.Identifier}
		resp.AddText(AttrReplyMessage, "Challenge issued: enter OTP response")
		resp.AddAttr(AttrState, stateRaw[:])
		for _, ps := range proxyStates {
			resp.AddAttr(AttrProxyState, ps)
		}
		s.sendResp(conn, raddr, &resp, pkt.Authenticator, nas.Secret, sendMsgAuth, "AUTH")
		return
	}

	s.sendAccept(conn, raddr, pkt, user, proxyStates, nas.Secret, sendMsgAuth)
}

func (s *Server) sendAccept(conn *net.UDPConn, raddr *net.UDPAddr, req Packet, user UserEntry, proxyStates [][]byte, secret string, sendMsgAuth bool) {
	s.acceptCnt.Add(1)
	resp := Packet{Code: CodeAccessAccept, Identifier: req.Identifier}
	resp.AddText(AttrUserName, user.Username)
	resp.AddUint32(AttrServiceType, ServiceTypeFramed)
	resp.AddUint32(AttrFramedProtocol, FramedProtoPPP)
	if user.FramedIP != "" {
		_ = resp.AddIPv4(AttrFramedIPAddress, user.FramedIP)
	}
	if user.SessionTimeout > 0 {
		resp.AddUint32(AttrSessionTimeout, user.SessionTimeout)
	}
	if user.IdleTimeout > 0 {
		resp.AddUint32(AttrIdleTimeout, user.IdleTimeout)
	}
	if user.FilterID != "" {
		resp.AddText(AttrFilterID, user.FilterID)
	}
	if user.ReplyMessage != "" {
		resp.AddText(AttrReplyMessage, user.ReplyMessage)
	}
	if user.VendorID > 0 && user.VendorType > 0 && user.VendorValue != "" {
		if vsa, err := EncodeVSA(user.VendorID, []VSAAttr{{Type: user.VendorType, Value: []byte(user.VendorValue)}}); err == nil {
			resp.AddAttr(AttrVendorSpecific, vsa)
		}
	}
	for _, ps := range proxyStates {
		resp.AddAttr(AttrProxyState, ps)
	}
	s.sendResp(conn, raddr, &resp, req.Authenticator, secret, sendMsgAuth, "AUTH")
}

func (s *Server) handleAcct(conn *net.UDPConn, raddr *net.UDPAddr, raw []byte) {
	pkt, err := DecodePacket(raw)
	if err != nil {
		s.gov.IncError()
		s.gov.IncDropped()
		s.badPktCnt.Add(1)
		return
	}
	if pkt.Code != CodeAccountingRequest {
		s.gov.IncDropped()
		s.badPktCnt.Add(1)
		return
	}
	s.acctReqCnt.Add(1)

	nas, ok := s.findClient(raddr)
	if !ok {
		s.gov.IncDropped()
		s.unknownNas.Add(1)
		s.logSys("DROP", fmt.Sprintf(core.Tr("未知计费客户端 %s，静默丢弃", "Unknown accounting client %s, silently dropped"), raddr.IP.String()), true)
		return
	}
	s.gov.SetPeerIdentity(raddr.String(), nas.Name)

	hasMsgAuth, validMsgAuth, maErr := VerifyMessageAuthenticator(raw, pkt.Authenticator, nas.Secret)
	if maErr != nil || (hasMsgAuth && !validMsgAuth) {
		s.gov.IncError()
		s.gov.IncDropped()
		s.badMsgAuth.Add(1)
		s.logSys("DROP", fmt.Sprintf(core.Tr("Accounting Message-Authenticator 校验失败 (peer=%s)", "Accounting Message-Authenticator verification failed (peer=%s)"), raddr.String()), true)
		return
	}
	if !VerifyAccountingRequestAuth(pkt, nas.Secret) {
		s.gov.IncError()
		s.gov.IncDropped()
		s.badAuthCnt.Add(1)
		s.logSys("DROP", fmt.Sprintf(core.Tr("Accounting-Request Authenticator 校验失败 (peer=%s)，静默丢弃", "Accounting-Request Authenticator verification failed (peer=%s), silently dropped"), raddr.String()), true)
		return
	}

	userName, _ := pkt.GetString(AttrUserName)
	sessionID, _ := pkt.GetString(AttrAcctSessionID)
	if !s.checkGov(conn, raddr, "Accounting-Request", userName, "ACCT", func(string) {
		// RFC 2866: server MUST NOT send Accounting-Response when recording fails
		s.gov.IncDropped()
	}) {
		return
	}

	statusType, _ := pkt.GetUint32(AttrAcctStatusType)
	nasIP, _ := pkt.GetIPv4(AttrNASIPAddress)
	framedIP, _ := pkt.GetIPv4(AttrFramedIPAddress)
	callingID, _ := pkt.GetString(AttrCallingStationID)
	inOctets, _ := pkt.GetUint32(AttrAcctInputOctets)
	outOctets, _ := pkt.GetUint32(AttrAcctOutputOctets)
	inPkts, _ := pkt.GetUint32(AttrAcctInputPackets)
	outPkts, _ := pkt.GetUint32(AttrAcctOutputPackets)
	sessTime, _ := pkt.GetUint32(AttrAcctSessionTime)
	termCause, _ := pkt.GetUint32(AttrAcctTerminateCause)
	filterID, _ := pkt.GetString(AttrFilterID)
	sessTimeout, _ := pkt.GetUint32(AttrSessionTimeout)

	rec := AcctRecord{
		ID:             fmt.Sprintf("acct-%d", s.nextSeq.Add(1)),
		SessionID:      sessionID,
		Username:       userName,
		StatusType:     statusType,
		StatusName:     AcctStatusName(statusType),
		NasIP:          nasIP,
		FramedIP:       framedIP,
		CallingID:      callingID,
		FilterID:       filterID,
		SessionTimeout: sessTimeout,
		InputOctets:    inOctets,
		OutputOctets:   outOctets,
		InputPackets:   inPkts,
		OutputPackets:  outPkts,
		SessionTime:    sessTime,
		TerminateCause: termCause,
		TerminateText:  "",
		ClientPeer:     raddr.String(),
		Active:         statusType == AcctStatusStart || statusType == AcctStatusInterimUpdate,
		UpdatedAt:      time.Now().Format("2006-01-02 15:04:05"),
	}
	if termCause > 0 {
		rec.TerminateText = AcctTermCauseName(termCause)
	}
	s.upsertAcctRecord(rec)

	resp := Packet{Code: CodeAccountingResponse, Identifier: pkt.Identifier}
	for _, ps := range pkt.GetAttrs(AttrProxyState) {
		resp.AddAttr(AttrProxyState, ps)
	}
	s.sendResp(conn, raddr, &resp, pkt.Authenticator, nas.Secret, false, "ACCT")
	s.emitData(true)
}

func (s *Server) upsertAcctRecord(rec AcctRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.SessionID != "" {
		for i := range s.acctLogs {
			if s.acctLogs[i].SessionID == rec.SessionID {
				rec.ID = s.acctLogs[i].ID
				if rec.Username == "" {
					rec.Username = s.acctLogs[i].Username
				}
				if rec.FramedIP == "" {
					rec.FramedIP = s.acctLogs[i].FramedIP
				}
				if rec.FilterID == "" {
					rec.FilterID = s.acctLogs[i].FilterID
				}
				if rec.SessionTimeout == 0 {
					rec.SessionTimeout = s.acctLogs[i].SessionTimeout
				}
				s.acctLogs[i] = rec
				return
			}
		}
	}
	s.acctLogs = append([]AcctRecord{rec}, s.acctLogs...)
	if len(s.acctLogs) > 200 {
		s.acctLogs = s.acctLogs[:200]
	}
}

func (s *Server) handleCoA(conn *net.UDPConn, raddr *net.UDPAddr, raw []byte) {
	pkt, err := DecodePacket(raw)
	if err != nil {
		s.gov.IncError()
		s.gov.IncDropped()
		s.badPktCnt.Add(1)
		return
	}
	if pkt.Code != CodeDisconnectRequest && pkt.Code != CodeCoARequest {
		s.gov.IncDropped()
		s.badPktCnt.Add(1)
		return
	}
	isDM := pkt.Code == CodeDisconnectRequest
	if isDM {
		s.dmReqCnt.Add(1)
	} else {
		s.coaReqCnt.Add(1)
	}

	nas, ok := s.findClient(raddr)
	if !ok {
		s.gov.IncDropped()
		s.unknownNas.Add(1)
		s.logSys("DROP", fmt.Sprintf(core.Tr("未知 DAC 来源 %s，静默丢弃", "Unknown DAC source %s, silently dropped"), raddr.IP.String()), true)
		return
	}
	s.gov.SetPeerIdentity(raddr.String(), nas.Name)
	cfg := s.GetConfig()

	hasMsgAuth, validMsgAuth, maErr := VerifyMessageAuthenticator(raw, pkt.Authenticator, nas.Secret)
	if maErr != nil || (hasMsgAuth && !validMsgAuth) {
		s.gov.IncError()
		s.gov.IncDropped()
		s.badMsgAuth.Add(1)
		s.logSys("DROP", fmt.Sprintf(core.Tr("CoA/DM Message-Authenticator 校验失败 (peer=%s)", "CoA/DM Message-Authenticator verification failed (peer=%s)"), raddr.String()), true)
		return
	}
	if cfg.RequireMessageAuth && !hasMsgAuth {
		s.gov.IncError()
		s.gov.IncDropped()
		s.badMsgAuth.Add(1)
		s.logSys("DROP", fmt.Sprintf(core.Tr("严格模式要求 CoA/DM 携带 Message-Authenticator (peer=%s)", "Strict mode requires Message-Authenticator for CoA/DM (peer=%s)"), raddr.String()), true)
		return
	}
	if !VerifyAccountingRequestAuth(pkt, nas.Secret) {
		s.gov.IncError()
		s.gov.IncDropped()
		s.badAuthCnt.Add(1)
		s.logSys("DROP", fmt.Sprintf(core.Tr("CoA/DM Request Authenticator 校验失败 (peer=%s)，静默丢弃", "CoA/DM Request Authenticator verification failed (peer=%s), silently dropped"), raddr.String()), true)
		return
	}

	proxyStates := pkt.GetAttrs(AttrProxyState)
	sendMsgAuth := cfg.SendMessageAuth || hasMsgAuth
	sessionID, _ := pkt.GetString(AttrAcctSessionID)
	userName, _ := pkt.GetString(AttrUserName)
	framedIP, _ := pkt.GetIPv4(AttrFramedIPAddress)
	opName := "CoA-Request"
	ackCode, nakCode := CodeCoAACK, CodeCoANAK
	if isDM {
		opName = "Disconnect-Request"
		ackCode, nakCode = CodeDisconnectACK, CodeDisconnectNAK
	}

	replyNAK := func(cause uint32, msg string) {
		resp := Packet{Code: nakCode, Identifier: pkt.Identifier}
		resp.AddUint32(AttrErrorCause, cause)
		if msg != "" {
			resp.AddText(AttrReplyMessage, msg)
		}
		for _, ps := range proxyStates {
			resp.AddAttr(AttrProxyState, ps)
		}
		s.sendResp(conn, raddr, &resp, pkt.Authenticator, nas.Secret, sendMsgAuth, "COA")
	}

	if !s.checkGov(conn, raddr, opName, sessionID+userName, "COA", func(code string) {
		cause := ErrorCauseAdminProhibited
		if v, perr := strconv.ParseUint(code, 10, 32); perr == nil && v > 0 {
			cause = uint32(v)
		}
		replyNAK(cause, "Fault injected NAK")
	}) {
		return
	}

	if sessionID == "" && userName == "" && framedIP == "" {
		replyNAK(ErrorCauseMissingAttribute, "Missing session identification attributes")
		return
	}
	if !isDM {
		if st, hasST := pkt.GetUint32(AttrServiceType); hasST && st != ServiceTypeFramed && st != ServiceTypeLogin {
			replyNAK(ErrorCauseUnsupportedService, "Unsupported Service-Type")
			return
		}
	}

	// Match active sessions atomically
	s.mu.Lock()
	var matchedIdxs []int
	for i := range s.acctLogs {
		r := &s.acctLogs[i]
		if !r.Active {
			continue
		}
		if sessionID != "" && r.SessionID != sessionID {
			continue
		}
		if userName != "" && r.Username != userName {
			continue
		}
		if framedIP != "" && r.FramedIP != framedIP {
			continue
		}
		matchedIdxs = append(matchedIdxs, i)
	}
	if len(matchedIdxs) == 0 {
		s.mu.Unlock()
		replyNAK(ErrorCauseSessionNotFound, "No matching active session")
		return
	}

	newFilter, hasFilter := pkt.GetString(AttrFilterID)
	newTimeout, hasTimeout := pkt.GetUint32(AttrSessionTimeout)
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	for _, idx := range matchedIdxs {
		if isDM {
			s.acctLogs[idx].Active = false
			s.acctLogs[idx].StatusType = AcctStatusStop
			s.acctLogs[idx].StatusName = AcctStatusName(AcctStatusStop)
			s.acctLogs[idx].TerminateCause = AcctTermAdminReset
			s.acctLogs[idx].TerminateText = AcctTermCauseName(AcctTermAdminReset)
			s.acctLogs[idx].UpdatedAt = nowStr
		} else {
			if hasFilter {
				s.acctLogs[idx].FilterID = newFilter
			}
			if hasTimeout {
				s.acctLogs[idx].SessionTimeout = newTimeout
			}
			s.acctLogs[idx].UpdatedAt = nowStr
		}
	}
	s.mu.Unlock()

	resp := Packet{Code: ackCode, Identifier: pkt.Identifier}
	if isDM {
		resp.AddUint32(AttrAcctTerminateCause, AcctTermAdminReset)
		resp.AddText(AttrReplyMessage, fmt.Sprintf("Disconnected %d session(s)", len(matchedIdxs)))
	} else {
		resp.AddText(AttrReplyMessage, fmt.Sprintf("Updated %d session(s)", len(matchedIdxs)))
	}
	for _, ps := range proxyStates {
		resp.AddAttr(AttrProxyState, ps)
	}
	s.sendResp(conn, raddr, &resp, pkt.Authenticator, nas.Secret, sendMsgAuth, "COA")
	s.emitData(true)
}

func (s *Server) sendResp(conn *net.UDPConn, raddr *net.UDPAddr, resp *Packet, reqAuth [16]byte, secret string, addMsgAuth bool, kind string) {
	wire, err := FinalizeResponsePacket(resp, reqAuth, secret, addMsgAuth)
	if err != nil {
		s.gov.IncError()
		s.logSys("ERROR", core.Tr("构造 RADIUS 应答失败: ", "Failed to build RADIUS reply: ")+err.Error(), true)
		return
	}
	if _, werr := conn.WriteToUDP(wire, raddr); werr != nil {
		s.gov.IncError()
		return
	}
	isErr := resp.Code == CodeAccessReject || resp.Code == CodeDisconnectNAK || resp.Code == CodeCoANAK
	s.gov.IncTx(len(wire))
	s.gov.TouchPeer(raddr.String(), 0, len(wire), isErr)
	s.logFrame(core.DirTX, raddr.String(), wire, kind)
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte, kind string) {
	sum, fc, fields, isErr := DescribeRADIUSPacket(raw, kind)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	redacted := RedactPacketForHex(raw)
	if len(redacted) > 256 {
		redacted = redacted[:256]
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(hex.EncodeToString(redacted)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: s.ListenAddr(), FC: fc, Summary: summary, IsError: isErr})
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(true)
	if conns == nil {
		conns = []core.ConnInfo{}
	}
	s.mu.RLock()
	accts := append([]AcctRecord(nil), s.acctLogs...)
	s.mu.RUnlock()
	if accts == nil {
		accts = []AcctRecord{}
	}
	return map[string]any{
		"running":     s.IsRunning(),
		"listenAddr":  s.ListenAddr(),
		"config":      s.GetConfig(),
		"acctRecords": accts,
		"conns":       conns,
		"stats": map[string]any{
			"startedAt":     st.StartedAt,
			"uptimeSec":     st.UptimeSec,
			"totalRx":       st.TotalRx,
			"totalTx":       st.TotalTx,
			"rxBytes":       st.RxBytes,
			"txBytes":       st.TxBytes,
			"totalErrors":   st.TotalErrors,
			"droppedFrames": st.DroppedFrames,
			"faultHits":     st.FaultHits,
			"lastSummary":   st.LastSummary,
			"authRequests":  s.authReqCnt.Load(),
			"acceptCount":   s.acceptCnt.Load(),
			"rejectCount":   s.rejectCnt.Load(),
			"challengeCnt":  s.chalCnt.Load(),
			"acctRequests":  s.acctReqCnt.Load(),
			"coaRequests":   s.coaReqCnt.Load(),
			"dmRequests":    s.dmReqCnt.Load(),
			"badPackets":    s.badPktCnt.Load(),
			"badAuthCount":  s.badAuthCnt.Load(),
			"badMsgAuth":    s.badMsgAuth.Load(),
			"unknownNas":    s.unknownNas.Load(),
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
	s.host.Emit("radius:data", s.SnapshotMap())
}
