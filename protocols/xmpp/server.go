package xmpp

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const (
	maxServerMessages = 200
	maxOfflinePerUser = 100
)

type xmppConn struct {
	id          string
	remoteAddr  string
	connectedAt time.Time

	connMu  sync.Mutex
	rawConn net.Conn
	tlsConn *tls.Conn
	closed  bool

	writeMu sync.Mutex

	stateMu      sync.RWMutex
	stage        string // "connected" | "authenticated" | "bound"
	streamOpened bool
	streamID     string
	tlsActive    bool
	saslMech     string
	username     string
	bareJID      string
	resource     string
	fullJID      string
	interested   bool
	available    bool
	show         string
	statusText   string
	priority     int
	lastPresence *XMLElement
	lastActive   time.Time

	scram *scramServer
}

func (xc *xmppConn) currentConn() net.Conn {
	xc.connMu.Lock()
	defer xc.connMu.Unlock()
	if xc.tlsConn != nil {
		return xc.tlsConn
	}
	return xc.rawConn
}

func (xc *xmppConn) setTLSConn(tc *tls.Conn) bool {
	xc.connMu.Lock()
	defer xc.connMu.Unlock()
	if xc.closed {
		_ = tc.Close()
		return false
	}
	xc.tlsConn = tc
	return true
}

func (xc *xmppConn) close() {
	xc.connMu.Lock()
	if xc.closed {
		xc.connMu.Unlock()
		return
	}
	xc.closed = true
	rc := xc.rawConn
	tc := xc.tlsConn
	xc.connMu.Unlock()
	if tc != nil {
		_ = tc.Close()
	}
	if rc != nil {
		_ = rc.Close()
	}
}

func (xc *xmppConn) writeXML(s *Server, xmlStr string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	raw := []byte(xmlStr)
	xc.writeMu.Lock()
	conn := xc.currentConn()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	xc.writeMu.Unlock()
	if err == nil {
		s.gov.IncTx(len(raw))
		s.gov.TouchConn(xc.id, 0, len(raw), false)
		s.logFrame(core.DirTX, xc.remoteAddr, raw)
	}
	return err
}

func (xc *xmppConn) writeRawUnlogged(raw []byte, timeout time.Duration) error {
	xc.writeMu.Lock()
	defer xc.writeMu.Unlock()
	conn := xc.currentConn()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func (xc *xmppConn) info() SessionInfo {
	xc.stateMu.RLock()
	defer xc.stateMu.RUnlock()
	return SessionInfo{
		ID:            xc.id,
		RemoteAddr:    xc.remoteAddr,
		JID:           xc.fullJID,
		BareJID:       xc.bareJID,
		Username:      xc.username,
		Resource:      xc.resource,
		Stage:         xc.stage,
		TLSActive:     xc.tlsActive,
		SASLMechanism: xc.saslMech,
		Available:     xc.available,
		Show:          xc.show,
		StatusText:    xc.statusText,
		Priority:      xc.priority,
		ConnectedAt:   xc.connectedAt.Format("15:04:05"),
		LastActive:    xc.lastActive.Format("15:04:05"),
	}
}

func (xc *xmppConn) touch() {
	xc.stateMu.Lock()
	xc.lastActive = time.Now()
	xc.stateMu.Unlock()
}

// Server implements an RFC 6120 / RFC 6121 / RFC 7590 XMPP C2S TCP server.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu          sync.RWMutex
	cfg         ServerConfig
	running     bool
	ln          net.Listener
	stopCh      chan struct{}
	tlsCfg      *tls.Config
	certPath    string
	rawConns    map[*xmppConn]struct{}
	sessions    map[string]*xmppConn // fullJID -> session
	rosters     map[string]map[string]RosterItem
	rosterVer   map[string]int
	offlineMsgs map[string][]string
	messages    []ChatMessageRecord

	wg         sync.WaitGroup
	nextConnID atomic.Uint64
	nextMsgID  atomic.Uint64
	lastEmitAt atomic.Int64

	authOKCnt   atomic.Uint64
	authFailCnt atomic.Uint64
	msgCnt      atomic.Uint64
	iqCnt       atomic.Uint64
	presCnt     atomic.Uint64
	streamErrs  atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:        host,
		gov:         core.NewServerGov(cfg.Governance),
		cfg:         cfg,
		rawConns:    make(map[*xmppConn]struct{}),
		sessions:    make(map[string]*xmppConn),
		rosters:     make(map[string]map[string]RosterItem),
		rosterVer:   make(map[string]int),
		offlineMsgs: make(map[string][]string),
	}
	s.seedDefaultRostersLocked(cfg.Domain, cfg.Users)
	return s
}

func (s *Server) seedDefaultRostersLocked(domain string, users []UserAccount) {
	if len(users) < 2 {
		return
	}
	for _, u := range users {
		myBare := fullJID(u.Username, domain, "")
		if _, exists := s.rosters[myBare]; exists {
			continue
		}
		m := make(map[string]RosterItem)
		for _, peer := range users {
			if strings.EqualFold(peer.Username, u.Username) {
				continue
			}
			peerBare := fullJID(peer.Username, domain, "")
			m[peerBare] = RosterItem{
				JID:          peerBare,
				Name:         peer.DisplayName,
				Subscription: "both",
				Groups:       []string{"Friends"},
			}
		}
		s.rosters[myBare] = m
		s.rosterVer[myBare] = 1
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]UserAccount(nil), s.cfg.Users...)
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
	s.seedDefaultRostersLocked(cfg.Domain, cfg.Users)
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

func (s *Server) UpsertUser(u UserAccount) error {
	name := strings.ToLower(strings.TrimSpace(u.Username))
	if name == "" {
		return errors.New(core.Tr("用户名不能为空", "Username cannot be empty"))
	}
	if u.Password == "" {
		return errors.New(core.Tr("密码不能为空", "Password cannot be empty"))
	}
	dn := strings.TrimSpace(u.DisplayName)
	if dn == "" {
		dn = name
	}
	s.mu.Lock()
	found := false
	for i := range s.cfg.Users {
		if strings.EqualFold(s.cfg.Users[i].Username, name) {
			s.cfg.Users[i].Password = u.Password
			s.cfg.Users[i].DisplayName = dn
			found = true
			break
		}
	}
	if !found {
		s.cfg.Users = append(s.cfg.Users, UserAccount{Username: name, Password: u.Password, DisplayName: dn})
	}
	s.mu.Unlock()
	s.logSys("USER", fmt.Sprintf(core.Tr("更新 XMPP 用户: %s@%s", "Updated XMPP user: %s@%s"), name, s.GetConfig().Domain), false)
	s.emitData(true)
	return nil
}

func (s *Server) DeleteUser(username string) error {
	target := strings.ToLower(strings.TrimSpace(username))
	if target == "" {
		return errors.New(core.Tr("用户名不能为空", "Username cannot be empty"))
	}
	s.mu.Lock()
	next := make([]UserAccount, 0, len(s.cfg.Users))
	removed := false
	for _, u := range s.cfg.Users {
		if strings.EqualFold(u.Username, target) {
			removed = true
			continue
		}
		next = append(next, u)
	}
	if removed {
		s.cfg.Users = next
	}
	s.mu.Unlock()
	if !removed {
		return fmt.Errorf(core.Tr("未找到用户 %s", "User %s not found"), target)
	}
	s.logSys("USER", fmt.Sprintf(core.Tr("删除 XMPP 用户: %s", "Deleted XMPP user: %s"), target), false)
	s.emitData(true)
	return nil
}

func (s *Server) ClearMessages() {
	s.mu.Lock()
	s.messages = nil
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.authOKCnt.Store(0)
	s.authFailCnt.Store(0)
	s.msgCnt.Store(0)
	s.iqCnt.Store(0)
	s.presCnt.Store(0)
	s.streamErrs.Store(0)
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
		return errors.New(core.Tr("XMPP 服务端已在运行", "XMPP server is already running"))
	}
	s.mu.Unlock()

	var tlsCfg *tls.Config
	var certPath string
	if cfg.TLSPolicy != TLSPolicyDisabled {
		var terr error
		tlsCfg, certPath, terr = loadOrGenerateServerTLSConfig(cfg.CertsDir, cfg.Domain)
		if terr != nil {
			s.logSys("ERROR", core.Tr("加载/生成 XMPP TLS 证书失败: ", "Failed to load/generate XMPP TLS certificate: ")+terr.Error(), true)
			return terr
		}
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("XMPP TCP 监听失败: %v", "XMPP TCP listen failed: %v"), err), true)
		return err
	}

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.ln = ln
	s.tlsCfg = tlsCfg
	s.certPath = certPath
	s.running = true
	s.stopCh = make(chan struct{})
	s.seedDefaultRostersLocked(cfg.Domain, cfg.Users)
	stopCh := s.stopCh
	s.gov.MarkStarted()
	s.wg.Add(1)
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("XMPP 服务启动: tcp://%s (domain=%s, tlsPolicy=%s, cert=%s)", "XMPP server started: tcp://%s (domain=%s, tlsPolicy=%s, cert=%s)"),
		ln.Addr().String(), cfg.Domain, cfg.TLSPolicy, certPath), false)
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
	conns := make([]*xmppConn, 0, len(s.rawConns))
	for xc := range s.rawConns {
		conns = append(conns, xc)
	}
	s.rawConns = make(map[*xmppConn]struct{})
	s.sessions = make(map[string]*xmppConn)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}

	// Best-effort RFC 6120 §4.9.3.20 <system-shutdown/> notification in parallel.
	shutdownRaw := []byte(buildStreamError("system-shutdown", "Server shutting down"))
	var cwg sync.WaitGroup
	for _, xc := range conns {
		cwg.Add(1)
		go func(c *xmppConn) {
			defer cwg.Done()
			c.stateMu.RLock()
			opened := c.streamOpened
			c.stateMu.RUnlock()
			if opened {
				if err := c.writeRawUnlogged(shutdownRaw, 40*time.Millisecond); err == nil {
					s.gov.IncTx(len(shutdownRaw))
					s.logFrame(core.DirTX, c.remoteAddr, shutdownRaw)
				}
			}
			c.close()
		}(xc)
	}
	cwg.Wait()
	s.wg.Wait()

	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("XMPP 服务已停止", "XMPP server stopped"), false)
	s.emitData(true)
	return nil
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
				s.logSys("ERROR", core.Tr("XMPP Accept 错误: ", "XMPP Accept error: ")+err.Error(), true)
				return
			}
		}
		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			_ = conn.Close()
			s.logSys("REJECT", reason, true)
			continue
		}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		id := fmt.Sprintf("xmpp-%d", s.nextConnID.Add(1))
		xc := &xmppConn{
			id:          id,
			remoteAddr:  remote,
			connectedAt: time.Now(),
			lastActive:  time.Now(),
			rawConn:     conn,
			stage:       "connected",
		}
		s.rawConns[xc] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, remote, "未认证", xc.close)
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端接入: %s (%s)", "Client connected: %s (%s)"), remote, id), false)
		s.emitData(true)
		go s.handleConn(xc, stopCh)
	}
}

func (s *Server) handleConn(xc *xmppConn, stopCh <-chan struct{}) {
	defer func() {
		xc.stateMu.RLock()
		wasAvail := xc.available
		fJID := xc.fullJID
		bJID := xc.bareJID
		xc.stateMu.RUnlock()

		s.mu.Lock()
		delete(s.rawConns, xc)
		if fJID != "" {
			if cur, ok := s.sessions[fJID]; ok && cur == xc {
				delete(s.sessions, fJID)
			}
		}
		s.mu.Unlock()

		if wasAvail && fJID != "" && bJID != "" {
			s.broadcastPresence(xc, buildUnavailablePresence(fJID, ""))
		}
		s.gov.UnregisterConn(xc.id)
		xc.close()
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端断开: %s (%s)", "Client disconnected: %s (%s)"), xc.remoteAddr, fJID), false)
		s.emitData(true)
		s.wg.Done()
	}()

	sr := NewStreamReader(xc.currentConn())
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		ev, raw, err := sr.Next()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if len(raw) > 0 {
				s.gov.IncRx(len(raw))
				s.gov.TouchConn(xc.id, len(raw), 0, true)
				s.logFrame(core.DirRX, xc.remoteAddr, raw)
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || isConnResetErr(err) {
				return
			}
			s.gov.IncError()
			s.streamErrs.Add(1)
			cond := "not-well-formed"
			if errors.Is(err, errRestrictedXML) {
				cond = "restricted-xml"
			}
			_ = xc.writeXML(s, buildStreamError(cond, err.Error()), 2*time.Second)
			return
		}

		if len(raw) > 0 {
			s.gov.IncRx(len(raw))
			s.gov.TouchConn(xc.id, len(raw), 0, false)
			s.logFrame(core.DirRX, xc.remoteAddr, raw)
		}
		xc.touch()

		switch ev.Kind {
		case EventStreamClose:
			_ = xc.writeXML(s, "</stream:stream>", 1*time.Second)
			return

		case EventStreamOpen:
			if !s.handleStreamOpen(xc, ev) {
				return
			}

		case EventStanza:
			if ev.Elem == nil {
				continue
			}
			resetStream, keep := s.handleElement(xc, ev.Elem)
			if !keep {
				return
			}
			if resetStream {
				// Recreate StreamReader on TLS upgrade or SASL restart (RFC 6120 §4.3.3 / §5.4.3.3 / §6.3.2).
				sr = NewStreamReader(xc.currentConn())
			}
		}
	}
}

func (s *Server) handleStreamOpen(xc *xmppConn, ev StreamEvent) bool {
	cfg := s.GetConfig()
	if ver := ev.Attr("version"); ver != "" && ver != "1.0" {
		sid := newRandomID()
		_ = xc.writeXML(s, buildStreamOpen(cfg.Domain, "", sid, DefaultLang), 2*time.Second)
		s.streamErrs.Add(1)
		_ = xc.writeXML(s, buildStreamError("unsupported-version", core.Tr("仅支持 XMPP version='1.0'", "Only XMPP version='1.0' is supported")), 2*time.Second)
		return false
	}
	sid := newRandomID()
	xc.stateMu.Lock()
	xc.streamOpened = true
	xc.streamID = sid
	stage := xc.stage
	tlsActive := xc.tlsActive
	toClient := ev.Attr("from")
	xc.stateMu.Unlock()

	var resp strings.Builder
	resp.WriteString(buildStreamOpen(cfg.Domain, toClient, sid, DefaultLang))
	if err := xc.writeXML(s, resp.String(), 3*time.Second); err != nil {
		return false
	}

	// Send <stream:features> appropriate for current negotiation stage.
	var feat strings.Builder
	feat.WriteString("<stream:features>")
	switch stage {
	case "connected":
		if !tlsActive && cfg.TLSPolicy != TLSPolicyDisabled {
			feat.WriteString("<starttls xmlns='")
			feat.WriteString(NSTLS)
			feat.WriteString("'>")
			if cfg.TLSPolicy == TLSPolicyRequired {
				feat.WriteString("<required/>")
			}
			feat.WriteString("</starttls>")
		}
		// Offer SASL mechanisms unless TLS is strictly required and not yet active.
		if tlsActive || cfg.TLSPolicy != TLSPolicyRequired {
			feat.WriteString("<mechanisms xmlns='")
			feat.WriteString(NSSASL)
			feat.WriteString("'>")
			feat.WriteString("<mechanism>SCRAM-SHA-1</mechanism>")
			if tlsActive || cfg.AllowPlainWithoutTLS {
				feat.WriteString("<mechanism>PLAIN</mechanism>")
			}
			feat.WriteString("</mechanisms>")
		}
	case "authenticated":
		feat.WriteString("<bind xmlns='")
		feat.WriteString(NSBind)
		feat.WriteString("'/><session xmlns='")
		feat.WriteString(NSSession)
		feat.WriteString("'/>")
	}
	feat.WriteString("</stream:features>")
	return xc.writeXML(s, feat.String(), 3*time.Second) == nil
}

func (s *Server) handleElement(xc *xmppConn, el *XMLElement) (upgradedTLS bool, keepGoing bool) {
	xc.stateMu.RLock()
	stage := xc.stage
	tlsActive := xc.tlsActive
	scramActive := xc.scram != nil
	xc.stateMu.RUnlock()

	switch el.Local {
	case "starttls":
		return s.handleStartTLS(xc, tlsActive)

	case "auth":
		if stage != "connected" {
			s.streamErrs.Add(1)
			_ = xc.writeXML(s, buildStreamError("unexpected-request", core.Tr("已完成认证", "Already authenticated")), 2*time.Second)
			return false, false
		}
		authed, keep := s.handleSASLAuth(xc, el, tlsActive)
		return authed, keep

	case "response":
		if stage != "connected" || !scramActive {
			_ = xc.writeXML(s, buildSASLFailure("malformed-request", core.Tr("无进行中的 SASL 质询", "No SASL challenge in progress")), 2*time.Second)
			return false, true
		}
		authed, keep := s.handleSASLResponse(xc, el)
		return authed, keep

	case "abort":
		xc.stateMu.Lock()
		xc.scram = nil
		xc.stateMu.Unlock()
		_ = xc.writeXML(s, buildSASLFailure("aborted", core.Tr("客户端中止认证", "Client aborted authentication")), 2*time.Second)
		return false, true

	case "iq":
		return false, s.handleIQ(xc, el)

	case "message":
		if stage != "bound" {
			s.streamErrs.Add(1)
			_ = xc.writeXML(s, buildStreamError("not-authorized", core.Tr("必须先完成认证和资源绑定", "Must authenticate and bind resource first")), 2*time.Second)
			return false, false
		}
		return false, s.handleMessage(xc, el)

	case "presence":
		if stage != "bound" {
			s.streamErrs.Add(1)
			_ = xc.writeXML(s, buildStreamError("not-authorized", core.Tr("必须先完成认证和资源绑定", "Must authenticate and bind resource first")), 2*time.Second)
			return false, false
		}
		return false, s.handlePresence(xc, el)

	default:
		s.streamErrs.Add(1)
		_ = xc.writeXML(s, buildStreamError("unsupported-stanza-type", core.Tr("不支持的顶层元素: ", "Unsupported top-level element: ")+el.Local), 2*time.Second)
		return false, false
	}
}

func (s *Server) handleStartTLS(xc *xmppConn, alreadyTLS bool) (upgraded bool, keep bool) {
	s.mu.RLock()
	cfg := s.cfg
	tlsCfg := s.tlsCfg
	s.mu.RUnlock()

	if alreadyTLS || cfg.TLSPolicy == TLSPolicyDisabled || tlsCfg == nil {
		_ = xc.writeXML(s, fmt.Sprintf("<failure xmlns='%s'/></stream:stream>", NSTLS), 2*time.Second)
		return false, false
	}
	if err := xc.writeXML(s, fmt.Sprintf("<proceed xmlns='%s'/>", NSTLS), 3*time.Second); err != nil {
		return false, false
	}
	tConn := tls.Server(xc.currentConn(), tlsCfg)
	if !xc.setTLSConn(tConn) {
		return false, false
	}
	_ = tConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tConn.Handshake(); err != nil {
		s.gov.IncError()
		s.logSys("ERROR", fmt.Sprintf(core.Tr("STARTTLS 握手失败 (%s): %v", "STARTTLS handshake failed (%s): %v"), xc.remoteAddr, err), true)
		return false, false
	}
	_ = tConn.SetDeadline(time.Time{})

	xc.stateMu.Lock()
	xc.tlsActive = true
	xc.streamOpened = false
	xc.scram = nil
	xc.stateMu.Unlock()
	s.gov.SetConnExtra(xc.id, "TLS")
	s.emitData(false)
	return true, true
}

func (s *Server) lookupPassword(username string) (string, bool) {
	u := strings.ToLower(strings.TrimSpace(username))
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, acc := range s.cfg.Users {
		if strings.EqualFold(acc.Username, u) {
			return acc.Password, true
		}
	}
	return "", false
}

func (s *Server) handleSASLAuth(xc *xmppConn, el *XMLElement, tlsActive bool) (authed bool, keep bool) {
	cfg := s.GetConfig()
	if !tlsActive && cfg.TLSPolicy == TLSPolicyRequired {
		s.authFailCnt.Add(1)
		_ = xc.writeXML(s, buildSASLFailure("encryption-required", core.Tr("必须先完成 STARTTLS 协商", "STARTTLS must be completed first")), 2*time.Second)
		return false, true
	}
	if s.applyFaultOrDisable(xc, "AUTH", el.Attr("mechanism"), "", "") {
		return false, true
	}

	mech := strings.ToUpper(strings.TrimSpace(el.Attr("mechanism")))
	xc.stateMu.Lock()
	xc.scram = nil
	xc.stateMu.Unlock()

	switch mech {
	case SASLPlain:
		if !tlsActive && !cfg.AllowPlainWithoutTLS {
			s.authFailCnt.Add(1)
			_ = xc.writeXML(s, buildSASLFailure("encryption-required", core.Tr("未加密连接禁止 PLAIN 认证", "PLAIN authentication forbidden on unencrypted connection")), 2*time.Second)
			return false, true
		}
		_, authcid, passwd, err := decodeSASLPlain(el.Text)
		if err != nil {
			s.authFailCnt.Add(1)
			_ = xc.writeXML(s, buildSASLFailure("incorrect-encoding", err.Error()), 2*time.Second)
			return false, true
		}
		user := strings.ToLower(strings.TrimSpace(authcid))
		if idx := strings.IndexByte(user, '@'); idx >= 0 {
			user = user[:idx]
		}
		expected, ok := s.lookupPassword(user)
		if !ok || expected != passwd {
			s.authFailCnt.Add(1)
			s.gov.IncError()
			_ = xc.writeXML(s, buildSASLFailure("not-authorized", core.Tr("用户名或密码错误", "Invalid username or password")), 2*time.Second)
			return false, true
		}
		s.completeAuth(xc, user, SASLPlain)
		return true, xc.writeXML(s, fmt.Sprintf("<success xmlns='%s'/>", NSSASL), 3*time.Second) == nil

	case SASLScramSHA1:
		rawFirst, err := decodeBase64Flexible(el.Text)
		if err != nil {
			s.authFailCnt.Add(1)
			_ = xc.writeXML(s, buildSASLFailure("incorrect-encoding", core.Tr("SCRAM Base64 解码失败", "SCRAM Base64 decode failed")), 2*time.Second)
			return false, true
		}
		ss, serverFirst, saslErr, serr := newSCRAMServer(string(rawFirst), s.lookupPassword)
		if serr != nil {
			s.authFailCnt.Add(1)
			_ = xc.writeXML(s, buildSASLFailure(saslErr, serr.Error()), 2*time.Second)
			return false, true
		}
		xc.stateMu.Lock()
		xc.scram = ss
		xc.stateMu.Unlock()
		chalB64 := encodeBase64(serverFirst)
		return false, xc.writeXML(s, fmt.Sprintf("<challenge xmlns='%s'>%s</challenge>", NSSASL, chalB64), 3*time.Second) == nil

	default:
		s.authFailCnt.Add(1)
		_ = xc.writeXML(s, buildSASLFailure("invalid-mechanism", core.Tr("不支持的机制: ", "Unsupported mechanism: ")+mech), 2*time.Second)
		return false, true
	}
}

func (s *Server) handleSASLResponse(xc *xmppConn, el *XMLElement) (authed bool, keep bool) {
	xc.stateMu.Lock()
	ss := xc.scram
	xc.scram = nil
	xc.stateMu.Unlock()
	if ss == nil {
		_ = xc.writeXML(s, buildSASLFailure("malformed-request", core.Tr("无 SCRAM 会话", "No SCRAM session")), 2*time.Second)
		return false, true
	}
	rawResp, err := decodeBase64Flexible(el.Text)
	if err != nil {
		s.authFailCnt.Add(1)
		_ = xc.writeXML(s, buildSASLFailure("incorrect-encoding", core.Tr("Base64 解码错误", "Base64 decode error")), 2*time.Second)
		return false, true
	}
	serverFinal, saslErr, verr := ss.verifyClientFinal(string(rawResp))
	if verr != nil {
		s.authFailCnt.Add(1)
		s.gov.IncError()
		_ = xc.writeXML(s, buildSASLFailure(saslErr, verr.Error()), 2*time.Second)
		return false, true
	}
	s.completeAuth(xc, ss.username, SASLScramSHA1)
	return true, xc.writeXML(s, fmt.Sprintf("<success xmlns='%s'>%s</success>", NSSASL, encodeBase64(serverFinal)), 3*time.Second) == nil
}

func (s *Server) completeAuth(xc *xmppConn, username, mech string) {
	cfg := s.GetConfig()
	bare := fullJID(username, cfg.Domain, "")
	xc.stateMu.Lock()
	xc.stage = "authenticated"
	xc.streamOpened = false
	xc.username = strings.ToLower(username)
	xc.bareJID = bare
	xc.saslMech = mech
	xc.stateMu.Unlock()
	s.authOKCnt.Add(1)
	s.gov.SetConnIdentity(xc.id, bare)
	s.emitData(true)
}

func (s *Server) handleIQ(xc *xmppConn, el *XMLElement) bool {
	s.iqCnt.Add(1)
	cfg := s.GetConfig()
	id := el.Attr("id")
	typ := el.Attr("type")
	to := el.Attr("to")
	ch := el.FirstChild()

	xc.stateMu.RLock()
	stage := xc.stage
	fromJID := xc.fullJID
	bare := xc.bareJID
	user := xc.username
	xc.stateMu.RUnlock()

	if typ == "result" || typ == "error" {
		// RFC 6120 §8.2.3 rule 4: never reply to result/error IQ.
		return true
	}
	if typ != "get" && typ != "set" {
		_ = xc.writeXML(s, buildStanzaError("iq", cfg.Domain, fromJID, id, "modify", "bad-request", core.Tr("IQ type 非法", "Invalid IQ type")), 2*time.Second)
		return true
	}
	if ch == nil {
		_ = xc.writeXML(s, buildStanzaError("iq", cfg.Domain, fromJID, id, "modify", "bad-request", core.Tr("IQ 缺少子元素", "IQ missing child element")), 2*time.Second)
		return true
	}

	// Resource binding (RFC 6120 §7) allowed when authenticated.
	if ch.Local == "bind" && ch.Space == NSBind {
		if stage != "authenticated" && stage != "bound" {
			s.streamErrs.Add(1)
			_ = xc.writeXML(s, buildStreamError("not-authorized", core.Tr("尚未完成 SASL 认证", "SASL authentication not completed yet")), 2*time.Second)
			return false
		}
		reqRes := strings.TrimSpace(ch.ChildText("resource"))
		if reqRes == "" {
			reqRes = "res-" + newRandomID()[:8]
		}
		candidate := fullJID(user, cfg.Domain, reqRes)
		s.mu.Lock()
		if existing, exists := s.sessions[candidate]; exists && existing != xc {
			// RFC 6120 §7.7.2.2 option 1: override conflicting resource with server-generated suffix.
			reqRes = reqRes + "-" + newRandomID()[:4]
			candidate = fullJID(user, cfg.Domain, reqRes)
		}
		if old := xc.fullJID; old != "" {
			delete(s.sessions, old)
		}
		s.sessions[candidate] = xc
		s.mu.Unlock()

		xc.stateMu.Lock()
		xc.resource = reqRes
		xc.fullJID = candidate
		xc.stage = "bound"
		xc.stateMu.Unlock()
		s.gov.SetConnIdentity(xc.id, candidate)
		s.emitData(true)

		reply := fmt.Sprintf("<iq id='%s' type='result'><bind xmlns='%s'><jid>%s</jid></bind></iq>",
			xmlEscape(id), NSBind, xmlEscape(candidate))
		return xc.writeXML(s, reply, 3*time.Second) == nil
	}

	if stage != "bound" {
		s.streamErrs.Add(1)
		_ = xc.writeXML(s, buildStreamError("not-authorized", core.Tr("必须先完成资源绑定", "Resource binding required first")), 2*time.Second)
		return false
	}

	// Legacy session establishment (RFC 3921 / compatibility).
	if ch.Local == "session" && ch.Space == NSSession {
		reply := fmt.Sprintf("<iq id='%s' type='result' from='%s' to='%s'/>",
			xmlEscape(id), xmlEscape(cfg.Domain), xmlEscape(fromJID))
		return xc.writeXML(s, reply, 3*time.Second) == nil
	}

	// XEP-0199 Ping.
	if ch.Local == "ping" && ch.Space == NSPing {
		if s.applyFaultOrDisable(xc, "IQ_PING", to, id, "iq") {
			return true
		}
		if to != "" && !strings.EqualFold(to, cfg.Domain) && strings.Contains(to, "/") {
			if target := s.findSession(to); target != nil && target != xc {
				_ = target.writeXML(s, SerializeElement(el, fromJID, to), 2*time.Second)
				return true
			}
		}
		reply := fmt.Sprintf("<iq id='%s' type='result' from='%s' to='%s'/>",
			xmlEscape(id), xmlEscape(cfg.Domain), xmlEscape(fromJID))
		return xc.writeXML(s, reply, 3*time.Second) == nil
	}

	// XEP-0030 Service Discovery (disco#info / disco#items).
	if ch.Local == "query" && ch.Space == NSDiscoInfo {
		if s.applyFaultOrDisable(xc, "IQ_DISCO", to, id, "iq") {
			return true
		}
		features := []string{NSDiscoInfo, NSDiscoItems, NSPing, NSRoster, NSTLS, NSSASL, NSBind, NSSession}
		var b strings.Builder
		fmt.Fprintf(&b, "<iq id='%s' type='result' from='%s' to='%s'><query xmlns='%s'>",
			xmlEscape(id), xmlEscape(cfg.Domain), xmlEscape(fromJID), NSDiscoInfo)
		b.WriteString("<identity category='server' type='im' name='ProtoSim XMPP Server'/>")
		for _, f := range features {
			fmt.Fprintf(&b, "<feature var='%s'/>", xmlEscape(f))
		}
		b.WriteString("</query></iq>")
		return xc.writeXML(s, b.String(), 3*time.Second) == nil
	}
	if ch.Local == "query" && ch.Space == NSDiscoItems {
		if s.applyFaultOrDisable(xc, "IQ_DISCO", to, id, "iq") {
			return true
		}
		reply := fmt.Sprintf("<iq id='%s' type='result' from='%s' to='%s'><query xmlns='%s'/></iq>",
			xmlEscape(id), xmlEscape(cfg.Domain), xmlEscape(fromJID), NSDiscoItems)
		return xc.writeXML(s, reply, 3*time.Second) == nil
	}

	// RFC 6121 §2 Roster get/set.
	if ch.Local == "query" && ch.Space == NSRoster {
		if s.applyFaultOrDisable(xc, "IQ_ROSTER", bare, id, "iq") {
			return true
		}
		return s.handleRosterIQ(xc, id, typ, ch, bare, fromJID)
	}

	// Unknown IQ namespace.
	_ = xc.writeXML(s, buildStanzaError("iq", cfg.Domain, fromJID, id, "cancel", "service-unavailable", core.Tr("不支持的 IQ 命名空间: ", "Unsupported IQ namespace: ")+ch.Space), 2*time.Second)
	return true
}

func (s *Server) handleRosterIQ(xc *xmppConn, id, typ string, query *XMLElement, bare, fromJID string) bool {
	if typ == "get" {
		xc.stateMu.Lock()
		xc.interested = true
		xc.stateMu.Unlock()

		s.mu.RLock()
		items := s.listRosterLocked(bare)
		ver := fmt.Sprintf("ver%d", s.rosterVer[bare])
		s.mu.RUnlock()

		var b strings.Builder
		fmt.Fprintf(&b, "<iq id='%s' type='result' to='%s'><query xmlns='%s' ver='%s'>",
			xmlEscape(id), xmlEscape(fromJID), NSRoster, xmlEscape(ver))
		for _, it := range items {
			writeRosterItemXML(&b, it)
		}
		b.WriteString("</query></iq>")
		return xc.writeXML(s, b.String(), 3*time.Second) == nil
	}

	// Roster set: RFC 6121 §2.1.5 requires exactly 1 <item>.
	var itemEls []*XMLElement
	for _, c := range query.Children {
		if c.Local == "item" {
			itemEls = append(itemEls, c)
		}
	}
	if len(itemEls) != 1 {
		_ = xc.writeXML(s, buildStanzaError("iq", "", fromJID, id, "modify", "bad-request", core.Tr("roster set 必须且只能包含一个 item", "roster set must contain exactly one item")), 2*time.Second)
		return true
	}
	ie := itemEls[0]
	itemJID := bareJID(ie.Attr("jid"))
	if !isValidRosterJID(itemJID) {
		_ = xc.writeXML(s, buildStanzaError("iq", "", fromJID, id, "modify", "jid-malformed", core.Tr("名册联系人 JID 非法", "Invalid roster contact JID")), 2*time.Second)
		return true
	}
	subReq := strings.ToLower(strings.TrimSpace(ie.Attr("subscription")))
	var pushed RosterItem

	s.mu.Lock()
	if s.rosters[bare] == nil {
		s.rosters[bare] = make(map[string]RosterItem)
	}
	s.rosterVer[bare]++
	ver := fmt.Sprintf("ver%d", s.rosterVer[bare])
	if subReq == "remove" {
		delete(s.rosters[bare], itemJID)
		pushed = RosterItem{JID: itemJID, Subscription: "remove"}
	} else {
		cur, exists := s.rosters[bare][itemJID]
		sub := "none"
		if exists && cur.Subscription != "" {
			sub = cur.Subscription
		}
		var groups []string
		for _, g := range ie.Children {
			if g.Local == "group" && strings.TrimSpace(g.Text) != "" {
				groups = append(groups, strings.TrimSpace(g.Text))
			}
		}
		pushed = RosterItem{
			JID:          itemJID,
			Name:         ie.Attr("name"),
			Subscription: sub,
			Groups:       groups,
		}
		s.rosters[bare][itemJID] = pushed
	}
	interested := s.findInterestedSessionsLocked(bare)
	s.mu.Unlock()

	if err := xc.writeXML(s, fmt.Sprintf("<iq id='%s' type='result' to='%s'/>", xmlEscape(id), xmlEscape(fromJID)), 3*time.Second); err != nil {
		return false
	}
	// RFC 6121 §2.1.6 Roster Push to all interested resources.
	pushID := "push-" + newRandomID()[:8]
	var ib strings.Builder
	writeRosterItemXML(&ib, pushed)
	itemXML := ib.String()
	for _, sess := range interested {
		sinfo := sess.info()
		targeted := fmt.Sprintf("<iq id='%s' type='set' to='%s'><query xmlns='%s' ver='%s'>%s</query></iq>",
			pushID, xmlEscape(sinfo.JID), NSRoster, xmlEscape(ver), itemXML)
		_ = sess.writeXML(s, targeted, 2*time.Second)
	}
	s.emitData(false)
	return true
}

func writeRosterItemXML(b *strings.Builder, it RosterItem) {
	fmt.Fprintf(b, "<item jid='%s'", xmlEscape(it.JID))
	if it.Name != "" {
		fmt.Fprintf(b, " name='%s'", xmlEscape(it.Name))
	}
	if it.Subscription != "" {
		fmt.Fprintf(b, " subscription='%s'", xmlEscape(it.Subscription))
	}
	if len(it.Groups) == 0 {
		b.WriteString("/>")
		return
	}
	b.WriteByte('>')
	for _, g := range it.Groups {
		fmt.Fprintf(b, "<group>%s</group>", xmlEscape(g))
	}
	b.WriteString("</item>")
}

func (s *Server) handleMessage(xc *xmppConn, el *XMLElement) bool {
	s.msgCnt.Add(1)
	xc.stateMu.RLock()
	fromJID := xc.fullJID
	xc.stateMu.RUnlock()

	to := strings.TrimSpace(el.Attr("to"))
	msgType := el.Attr("type")
	if msgType == "" {
		msgType = "normal"
	}
	id := el.Attr("id")
	if id == "" {
		id = fmt.Sprintf("m-%d", s.nextMsgID.Add(1))
	}
	if s.applyFaultOrDisable(xc, "MESSAGE", to, id, "message") {
		return true
	}

	outXML := SerializeElement(el, fromJID, to)
	targets := s.routeTargets(to)
	status := "离线缓存"
	if len(targets) > 0 {
		status = "已投递"
		for _, t := range targets {
			_ = t.writeXML(s, outXML, 3*time.Second)
		}
	} else if to != "" {
		tb := bareJID(to)
		s.mu.Lock()
		q := append(s.offlineMsgs[tb], outXML)
		if len(q) > maxOfflinePerUser {
			q = q[len(q)-maxOfflinePerUser:]
		}
		s.offlineMsgs[tb] = q
		s.mu.Unlock()
	}

	s.recordMessage(ChatMessageRecord{
		ID:        id,
		Time:      time.Now().Format("15:04:05"),
		Direction: "route",
		Type:      msgType,
		From:      fromJID,
		To:        to,
		Subject:   el.ChildText("subject"),
		Body:      el.ChildText("body"),
		Thread:    el.ChildText("thread"),
		Status:    status,
	})
	s.emitData(false)
	return true
}

func (s *Server) handlePresence(xc *xmppConn, el *XMLElement) bool {
	s.presCnt.Add(1)
	xc.stateMu.RLock()
	fromJID := xc.fullJID
	myBare := xc.bareJID
	wasAvail := xc.available
	xc.stateMu.RUnlock()

	to := strings.TrimSpace(el.Attr("to"))
	typ := strings.ToLower(strings.TrimSpace(el.Attr("type")))

	if s.applyFaultOrDisable(xc, "PRESENCE", to, el.Attr("id"), "presence") {
		return true
	}

	// Directed presence or subscription stanza with 'to'.
	if to != "" {
		if typ == "subscribe" || typ == "subscribed" || typ == "unsubscribe" || typ == "unsubscribed" {
			s.handleSubscriptionPresence(xc, myBare, bareJID(to), typ, el)
			return true
		}
		out := SerializeElement(el, fromJID, to)
		for _, t := range s.routeTargets(to) {
			_ = t.writeXML(s, out, 2*time.Second)
		}
		return true
	}

	// Broadcast presence (no 'to').
	if typ == "unavailable" {
		xc.stateMu.Lock()
		xc.available = false
		xc.lastPresence = nil
		xc.stateMu.Unlock()
		s.gov.SetConnExtra(xc.id, formatConnExtra(xc))
		s.broadcastPresence(xc, buildUnavailablePresence(fromJID, el.ChildText("status")))
		s.emitData(true)
		return true
	}

	prio := 0
	if ps := strings.TrimSpace(el.ChildText("priority")); ps != "" {
		if v, err := strconv.Atoi(ps); err == nil {
			prio = v
		}
	}
	xc.stateMu.Lock()
	xc.available = true
	xc.show = strings.TrimSpace(el.ChildText("show"))
	xc.statusText = el.ChildText("status")
	xc.priority = prio
	xc.lastPresence = el
	xc.stateMu.Unlock()
	s.gov.SetConnExtra(xc.id, formatConnExtra(xc))

	// Broadcast user's presence to subscribed contacts and own resources.
	out := SerializeElement(el, fromJID, "")
	s.broadcastPresence(xc, out)

	// On initial presence, send current presence of online roster contacts and flush offline msgs.
	if !wasAvail {
		s.sendContactPresences(xc, myBare)
		s.flushOfflineMessages(xc, myBare)
	}
	s.emitData(true)
	return true
}

func (s *Server) handleSubscriptionPresence(xc *xmppConn, myBare, peerBare, typ string, el *XMLElement) {
	// Update subscription state in both users' rosters if local, then forward stanza.
	s.mu.Lock()
	if s.rosters[myBare] == nil {
		s.rosters[myBare] = make(map[string]RosterItem)
	}
	it := s.rosters[myBare][peerBare]
	it.JID = peerBare
	switch typ {
	case "subscribed":
		if it.Subscription == "to" {
			it.Subscription = "both"
		} else if it.Subscription != "both" {
			it.Subscription = "from"
		}
	case "unsubscribed":
		if it.Subscription == "both" {
			it.Subscription = "to"
		} else {
			it.Subscription = "none"
		}
	}
	if it.Subscription == "" {
		it.Subscription = "none"
	}
	s.rosters[myBare][peerBare] = it
	s.mu.Unlock()

	out := SerializeElement(el, myBare, peerBare)
	for _, t := range s.routeTargets(peerBare) {
		_ = t.writeXML(s, out, 2*time.Second)
	}
}

func (s *Server) broadcastPresence(sender *xmppConn, stanza string) {
	sender.stateMu.RLock()
	myBare := sender.bareJID
	sender.stateMu.RUnlock()

	s.mu.RLock()
	var targets []*xmppConn
	seen := make(map[*xmppConn]bool)
	// Own resources.
	for _, sess := range s.sessions {
		if sess.info().BareJID == myBare && !seen[sess] {
			seen[sess] = true
			targets = append(targets, sess)
		}
	}
	// Contacts with subscription 'from' or 'both'.
	for contactBare, item := range s.rosters[myBare] {
		if item.Subscription != "from" && item.Subscription != "both" {
			continue
		}
		for _, sess := range s.sessions {
			if sess.info().BareJID == contactBare && !seen[sess] {
				seen[sess] = true
				targets = append(targets, sess)
			}
		}
	}
	s.mu.RUnlock()

	for _, t := range targets {
		_ = t.writeXML(s, stanza, 2*time.Second)
	}
}

func (s *Server) sendContactPresences(xc *xmppConn, myBare string) {
	s.mu.RLock()
	var stanzas []string
	for contactBare, item := range s.rosters[myBare] {
		if item.Subscription != "to" && item.Subscription != "both" {
			continue
		}
		for _, sess := range s.sessions {
			sess.stateMu.RLock()
			if sess.bareJID == contactBare && sess.available && sess.lastPresence != nil {
				stanzas = append(stanzas, SerializeElement(sess.lastPresence, sess.fullJID, myBare))
			}
			sess.stateMu.RUnlock()
		}
	}
	s.mu.RUnlock()
	for _, st := range stanzas {
		_ = xc.writeXML(s, st, 2*time.Second)
	}
}

func (s *Server) flushOfflineMessages(xc *xmppConn, myBare string) {
	s.mu.Lock()
	queued := s.offlineMsgs[myBare]
	delete(s.offlineMsgs, myBare)
	s.mu.Unlock()
	for _, rawMsg := range queued {
		_ = xc.writeXML(s, rawMsg, 2*time.Second)
	}
}

func (s *Server) SendServerMessage(to, msgType, subject, body string) (int, error) {
	body = strings.TrimSpace(body)
	if body == "" {
		return 0, errors.New(core.Tr("消息内容不能为空", "Message body cannot be empty"))
	}
	cfg := s.GetConfig()
	if msgType == "" {
		msgType = "headline"
	}
	id := fmt.Sprintf("srv-%d", s.nextMsgID.Add(1))
	to = strings.TrimSpace(to)

	var targets []*xmppConn
	if to == "" || to == "*" {
		s.mu.RLock()
		for _, sess := range s.sessions {
			targets = append(targets, sess)
		}
		s.mu.RUnlock()
	} else {
		targets = s.routeTargets(to)
	}

	sent := 0
	for _, t := range targets {
		dest := t.info().JID
		var b strings.Builder
		fmt.Fprintf(&b, "<message from='%s' to='%s' id='%s' type='%s'>",
			xmlEscape(cfg.Domain), xmlEscape(dest), xmlEscape(id), xmlEscape(msgType))
		if subject != "" {
			fmt.Fprintf(&b, "<subject>%s</subject>", xmlEscape(subject))
		}
		fmt.Fprintf(&b, "<body>%s</body></message>", xmlEscape(body))
		if err := t.writeXML(s, b.String(), 3*time.Second); err == nil {
			sent++
		}
	}
	s.recordMessage(ChatMessageRecord{
		ID:        id,
		Time:      time.Now().Format("15:04:05"),
		Direction: "server",
		Type:      msgType,
		From:      cfg.Domain,
		To:        to,
		Subject:   subject,
		Body:      body,
		Status:    fmt.Sprintf("已发往 %d 会话", sent),
	})
	s.emitData(true)
	return sent, nil
}

func (s *Server) applyFaultOrDisable(xc *xmppConn, op, target, id, stanzaKind string) bool {
	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		if stanzaKind != "" {
			_ = xc.writeXML(s, buildStanzaError(stanzaKind, s.GetConfig().Domain, xc.info().JID, id, "cancel", "forbidden", core.Tr("命令已禁用: ", "Command disabled: ")+op), 2*time.Second)
		} else {
			_ = xc.writeXML(s, buildSASLFailure("not-authorized", core.Tr("认证命令已禁用", "Auth command disabled")), 2*time.Second)
		}
		return true
	}
	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	fo, hit := s.gov.MatchFault(op, target)
	if !hit {
		return false
	}
	switch fo.Action {
	case core.FaultDrop:
		s.gov.IncDropped()
		return true
	case core.FaultDelay:
		time.Sleep(fo.Delay)
		return false
	case core.FaultDisconnect:
		xc.close()
		return true
	case core.FaultErrorCode:
		code := strings.TrimSpace(fo.ErrorCode)
		if code == "" {
			code = "service-unavailable"
		}
		if stanzaKind != "" {
			_ = xc.writeXML(s, buildStanzaError(stanzaKind, s.GetConfig().Domain, xc.info().JID, id, "cancel", code, core.Tr("故障注入: ", "Fault injection: ")+describeStanzaError(code)), 2*time.Second)
		} else {
			_ = xc.writeXML(s, buildSASLFailure(code, core.Tr("故障注入: ", "Fault injection: ")+describeSASLError(code)), 2*time.Second)
		}
		return true
	case core.FaultCorruptChecksum:
		bad := []byte("<iq type='error' id='" + id + "'><broken_xml")
		_ = xc.writeRawUnlogged(bad, 2*time.Second)
		s.gov.IncTx(len(bad))
		s.logFrame(core.DirTX, xc.remoteAddr, bad)
		return true
	case core.FaultTruncate:
		trunc := []byte("<iq type='result' id='" + id + "'")
		_ = xc.writeRawUnlogged(trunc, 2*time.Second)
		s.gov.IncTx(len(trunc))
		s.logFrame(core.DirTX, xc.remoteAddr, trunc)
		return true
	}
	return false
}

func (s *Server) findSession(full string) *xmppConn {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessions[strings.ToLower(full)]
}

func (s *Server) routeTargets(to string) []*xmppConn {
	to = strings.TrimSpace(to)
	if to == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if strings.Contains(to, "/") {
		// Exact full JID match.
		for k, sess := range s.sessions {
			if strings.EqualFold(k, to) {
				return []*xmppConn{sess}
			}
		}
		return nil
	}
	tb := bareJID(to)
	var avail []*xmppConn
	for _, sess := range s.sessions {
		sess.stateMu.RLock()
		if sess.bareJID == tb && sess.available && sess.priority >= 0 {
			avail = append(avail, sess)
		}
		sess.stateMu.RUnlock()
	}
	return avail
}

func (s *Server) listRosterLocked(bare string) []RosterItem {
	m := s.rosters[bare]
	out := make([]RosterItem, 0, len(m))
	for _, it := range m {
		cp := it
		cp.Groups = append([]string(nil), it.Groups...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].JID < out[j].JID })
	return out
}

func (s *Server) findInterestedSessionsLocked(bare string) []*xmppConn {
	var out []*xmppConn
	for _, sess := range s.sessions {
		sess.stateMu.RLock()
		if sess.bareJID == bare && sess.interested {
			out = append(out, sess)
		}
		sess.stateMu.RUnlock()
	}
	return out
}

func (s *Server) recordMessage(rec ChatMessageRecord) {
	s.mu.Lock()
	s.messages = append(s.messages, rec)
	if len(s.messages) > maxServerMessages {
		s.messages = s.messages[len(s.messages)-maxServerMessages:]
	}
	s.mu.Unlock()
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	sessions := make([]SessionInfo, 0, len(s.rawConns))
	for xc := range s.rawConns {
		sessions = append(sessions, xc.info())
	}
	msgs := append([]ChatMessageRecord(nil), s.messages...)
	rosters := make(map[string][]RosterItem, len(s.rosters))
	for bare := range s.rosters {
		rosters[bare] = s.listRosterLocked(bare)
	}
	certPath := s.certPath
	offlineCnt := 0
	for _, q := range s.offlineMsgs {
		offlineCnt += len(q)
	}
	s.mu.RUnlock()

	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].ID < sessions[j].ID
	})

	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"certPath":   certPath,
		"config":     s.GetConfig(),
		"sessions":   sessions,
		"messages":   msgs,
		"rosters":    rosters,
		"conns":      conns,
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
			"authOk":        s.authOKCnt.Load(),
			"authFail":      s.authFailCnt.Load(),
			"messages":      s.msgCnt.Load(),
			"iqs":           s.iqCnt.Load(),
			"presences":     s.presCnt.Load(),
			"streamErrors":  s.streamErrs.Load(),
			"offlineQueued": offlineCnt,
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

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte) {
	summary, fc, fields, isErr := DescribeXMPPFrame(raw)
	_, maskedHex, _ := MaskXMPPForLog(raw)
	s.gov.SetLastSummary(summary)
	if isErr {
		s.gov.IncError()
	}
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    maskedHex,
		Fields:    fields,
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
	s.host.Emit("xmpp:data", s.SnapshotMap())
}

func buildUnavailablePresence(from, status string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<presence from='%s' type='unavailable'", xmlEscape(from))
	if status == "" {
		b.WriteString("/>")
		return b.String()
	}
	fmt.Fprintf(&b, "><status>%s</status></presence>", xmlEscape(status))
	return b.String()
}

func formatConnExtra(xc *xmppConn) string {
	xc.stateMu.RLock()
	defer xc.stateMu.RUnlock()
	var parts []string
	if xc.tlsActive {
		parts = append(parts, "TLS")
	}
	if xc.saslMech != "" {
		parts = append(parts, xc.saslMech)
	}
	if xc.available {
		st := "在线"
		if xc.show != "" {
			st += "/" + xc.show
		}
		parts = append(parts, st)
	}
	return strings.Join(parts, " · ")
}

func newRandomID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func isConnResetErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "wsarecv") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "use of closed network connection")
}
