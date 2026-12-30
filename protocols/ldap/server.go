package ldap

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type serverConn struct {
	id       uint64
	govID    string
	remote   string
	baseConn net.Conn
	conn     net.Conn
	isTLS    bool
	boundDN  string
	wmu      sync.Mutex
	pendMu   sync.Mutex
	pending  map[int]context.CancelFunc
}

func (sc *serverConn) getBoundDN() string {
	sc.wmu.Lock()
	defer sc.wmu.Unlock()
	return sc.boundDN
}

func (sc *serverConn) setBoundDN(dn string) {
	sc.wmu.Lock()
	sc.boundDN = dn
	sc.wmu.Unlock()
}

func (sc *serverConn) closeAll() {
	sc.wmu.Lock()
	c := sc.conn
	bc := sc.baseConn
	sc.wmu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	if bc != nil && bc != c {
		_ = bc.Close()
	}
}

// Server implements a pure-Go LDAPv3 TCP server with optional StartTLS and LDAPS.
type Server struct {
	host core.Host
	gov  *core.ServerGov
	dit  *DIT

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	tlsLn      net.Listener
	tlsCfg     *tls.Config
	certPath   string
	listenAddr string
	ldapsAddr  string
	rawConns   map[uint64]*serverConn
	stopCh     chan struct{}
	wg         sync.WaitGroup
	nextConnID atomic.Uint64
	lastEmitAt atomic.Int64

	binds      atomic.Uint64
	searches   atomic.Uint64
	modifies   atomic.Uint64
	adds       atomic.Uint64
	deletes    atomic.Uint64
	compares   atomic.Uint64
	extended   atomic.Uint64
	startTLSOk atomic.Uint64
	badPackets atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		dit:      NewDIT(cfg.BaseDN, cfg.Entries),
		cfg:      cfg,
		rawConns: make(map[uint64]*serverConn),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Entries = s.dit.Export()
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.dit.Load(cfg.BaseDN, cfg.Entries)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.EnableLDAPS = s.cfg.EnableLDAPS
		cfg.LDAPSPort = s.cfg.LDAPSPort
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
	if s.listenAddr != "" {
		if s.ldapsAddr != "" {
			return s.listenAddr + " | " + s.ldapsAddr
		}
		return s.listenAddr
	}
	return fmt.Sprintf("tcp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.binds.Store(0)
	s.searches.Store(0)
	s.modifies.Store(0)
	s.adds.Store(0)
	s.deletes.Store(0)
	s.compares.Store(0)
	s.extended.Store(0)
	s.startTLSOk.Store(0)
	s.badPackets.Store(0)
	s.emitData(true)
}

func (s *Server) DisconnectConn(govID string) error {
	return s.gov.DisconnectConn(govID)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("LDAP 服务端已在运行", "LDAP server is already running"))
	}
	s.mu.Unlock()

	var tlsCfg *tls.Config
	var certPath string
	if cfg.EnableStartTLS || (cfg.EnableLDAPS && cfg.LDAPSPort > 0) {
		certDir := ""
		if s.host != nil && s.host.ConfigDir() != "" {
			certDir = filepath.Join(s.host.ConfigDir(), CertsDirName)
		}
		tc, cp, err := loadOrCreateServerTLS(certDir, cfg.CertFile, cfg.KeyFile, cfg.Host)
		if err != nil {
			s.logSys("ERROR", core.Tr("准备 LDAP TLS 证书失败: ", "Failed to prepare LDAP TLS certificate: ")+err.Error(), true)
			return err
		}
		tlsCfg, certPath = tc, cp
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("LDAP TCP 监听 %s 失败: %v", "LDAP TCP listen on %s failed: %v"), addr, err), true)
		return err
	}

	var tlsLn net.Listener
	ldapsAddr := ""
	if cfg.EnableLDAPS && cfg.LDAPSPort > 0 {
		laddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.LDAPSPort))
		tl, terr := tls.Listen("tcp", laddr, tlsCfg)
		if terr != nil {
			_ = ln.Close()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("LDAPS TLS 监听 %s 失败: %v", "LDAPS TLS listen on %s failed: %v"), laddr, terr), true)
			return terr
		}
		tlsLn = tl
		ldapsAddr = "ldaps://" + tl.Addr().String()
	}

	s.dit.Load(cfg.BaseDN, cfg.Entries)
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()

	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg = cfg
	s.ln = ln
	s.tlsLn = tlsLn
	s.tlsCfg = tlsCfg
	s.certPath = certPath
	s.listenAddr = "ldap://" + ln.Addr().String()
	s.ldapsAddr = ldapsAddr
	s.rawConns = make(map[uint64]*serverConn)
	s.stopCh = stopCh
	s.running = true
	s.wg.Add(1)
	go s.acceptLoop(ln, false, stopCh)
	if tlsLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(tlsLn, true, stopCh)
	}
	s.mu.Unlock()

	summary := fmt.Sprintf(core.Tr("LDAPv3 服务启动: ldap://%s (BaseDN=%s, StartTLS=%v", "LDAPv3 server started: ldap://%s (BaseDN=%s, StartTLS=%v"), ln.Addr().String(), cfg.BaseDN, cfg.EnableStartTLS)
	if ldapsAddr != "" {
		summary += ", " + ldapsAddr
	}
	if certPath != "" {
		summary += ", cert=" + certPath
	}
	summary += ")"
	s.logSys("START", summary, false)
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
	tlsLn := s.tlsLn
	s.ln = nil
	s.tlsLn = nil
	s.listenAddr = ""
	s.ldapsAddr = ""
	conns := make([]*serverConn, 0, len(s.rawConns))
	for _, sc := range s.rawConns {
		conns = append(conns, sc)
	}
	s.rawConns = make(map[uint64]*serverConn)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if tlsLn != nil {
		_ = tlsLn.Close()
	}

	// Best-effort RFC 4511 §4.4.1 NoticeOfDisconnection without blocking Stop().
	noticeBytes, _ := EncodeMessage(&LDAPMessage{
		MessageID: 0,
		OpTag:     OpExtendedResponse,
		ExtendedResp: &ExtendedResponse{
			LDAPResult: LDAPResult{ResultCode: ResultUnavailable, DiagnosticMessage: "server shutting down"},
			Name:       OIDNoticeOfDisconnection,
		},
	})
	for _, sc := range conns {
		if len(noticeBytes) > 0 && sc.wmu.TryLock() {
			_ = sc.conn.SetWriteDeadline(time.Now().Add(25 * time.Millisecond))
			_, _ = sc.conn.Write(noticeBytes)
			sc.wmu.Unlock()
			s.gov.IncTx(len(noticeBytes))
			s.logFrame(core.DirTX, sc.remote, noticeBytes)
		}
		sc.closeAll()
	}

	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("LDAPv3 服务已停止", "LDAPv3 server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, isTLS bool, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		remote := c.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			_ = c.Close()
			s.logSys("REJECT", reason, true)
			s.emitData(false)
			continue
		}

		id := s.nextConnID.Add(1)
		govID := fmt.Sprintf("ldap-%d", id)
		sc := &serverConn{
			id:       id,
			govID:    govID,
			remote:   remote,
			baseConn: c,
			conn:     c,
			isTLS:    isTLS,
			pending:  make(map[int]context.CancelFunc),
		}

		// Secondary running check under lock prevents Stop() wg.Wait() race.
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.rawConns[id] = sc
		s.wg.Add(1)
		s.mu.Unlock()

		tlsLabel := "TCP"
		if isTLS {
			tlsLabel = "LDAPS(TLS)"
		}
		s.gov.RegisterConn(govID, remote, "(匿名)", sc.closeAll)
		s.gov.SetConnExtra(govID, tlsLabel)
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), remote, tlsLabel), false)
		s.emitData(false)

		go s.serveConn(sc, stopCh)
	}
}

func (s *Server) serveConn(sc *serverConn, stopCh <-chan struct{}) {
	defer func() {
		sc.closeAll()
		s.mu.Lock()
		delete(s.rawConns, sc.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(sc.govID)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s", "Client disconnected: %s"), sc.remote), false)
		s.emitData(false)
		s.wg.Done()
	}()

	for {
		raw, err := ReadLDAPMessage(sc.conn)
		if err != nil {
			if err != io.EOF {
				select {
				case <-stopCh:
				default:
					// Record malformed BER framing errors (not normal closes).
					if !errors.Is(err, net.ErrClosed) && !strings.Contains(err.Error(), "forcibly closed") && !strings.Contains(err.Error(), "reset by peer") {
						s.badPackets.Add(1)
						s.gov.IncError()
						s.sendNoticeAndClose(sc, ResultProtocolError, err.Error())
					}
				}
			}
			return
		}

		s.gov.IncRx(len(raw))
		s.gov.TouchConn(sc.govID, len(raw), 0, false)
		s.logFrame(core.DirRX, sc.remote, raw)

		msg, derr := DecodeMessage(raw)
		if derr != nil {
			s.badPackets.Add(1)
			s.gov.IncError()
			s.gov.TouchConn(sc.govID, 0, 0, true)
			s.sendNoticeAndClose(sc, ResultProtocolError, core.Tr("BER 解析失败: ", "BER decode failed: ")+derr.Error())
			return
		}

		if msg.MessageID == 0 {
			s.gov.IncError()
			s.sendNoticeAndClose(sc, ResultProtocolError, core.Tr("RFC 4511 §4.1.1.1: 客户端请求 messageID 不得为 0", "RFC 4511 §4.1.1.1: client request messageID must not be 0"))
			return
		}

		if msg.OpTag == OpUnbindRequest {
			return
		}
		if msg.OpTag == OpAbandonRequest {
			sc.pendMu.Lock()
			if cancel, ok := sc.pending[msg.AbandonID]; ok {
				cancel()
				delete(sc.pending, msg.AbandonID)
			}
			sc.pendMu.Unlock()
			continue
		}

		// Critical control check (RFC 4511 §4.1.11)
		critFail := false
		for _, ctrl := range msg.Controls {
			if ctrl.Criticality {
				critFail = true
				break
			}
		}
		if critFail {
			s.sendOpResult(sc, msg.MessageID, msg.OpTag, LDAPResult{
				ResultCode:        ResultUnavailableCriticalExtension,
				DiagnosticMessage: core.Tr("不支持的关键扩展 Control", "Unsupported critical control"),
			})
			continue
		}

		opName := OpName(msg.OpTag)
		if s.gov.IsOpDisabled(opName) {
			s.gov.IncDropped()
			s.sendOpResult(sc, msg.MessageID, msg.OpTag, LDAPResult{
				ResultCode:        ResultUnwillingToPerform,
				DiagnosticMessage: fmt.Sprintf(core.Tr("操作 %s 已被服务端禁用", "Operation %s is disabled by server"), opName),
			})
			continue
		}

		if d := s.gov.ResponseDelay(); d > 0 {
			select {
			case <-time.After(d):
			case <-stopCh:
				return
			}
		}

		if fo, hit := s.gov.MatchFault(opName, faultTargetForMsg(msg)); hit {
			if s.applyFault(sc, msg, raw, fo) {
				return
			}
			continue
		}

		if s.handleOp(sc, msg, stopCh) {
			return
		}
	}
}

func faultTargetForMsg(m *LDAPMessage) string {
	switch m.OpTag {
	case OpBindRequest:
		if m.BindReq != nil {
			return m.BindReq.Name
		}
	case OpSearchRequest:
		if m.SearchReq != nil {
			return m.SearchReq.BaseObject
		}
	case OpModifyRequest:
		if m.ModifyReq != nil {
			return m.ModifyReq.Object
		}
	case OpAddRequest:
		if m.AddReq != nil {
			return m.AddReq.Entry
		}
	case OpDelRequest:
		return m.DelDN
	case OpModifyDNRequest:
		if m.ModDNReq != nil {
			return m.ModDNReq.Entry
		}
	case OpCompareRequest:
		if m.CompareReq != nil {
			return m.CompareReq.Entry
		}
	case OpExtendedRequest:
		if m.ExtendedReq != nil {
			return m.ExtendedReq.Name
		}
	}
	return ""
}

func (s *Server) applyFault(sc *serverConn, msg *LDAPMessage, raw []byte, fo core.FaultOutcome) (closeConn bool) {
	switch fo.Action {
	case core.FaultDrop:
		s.gov.IncDropped()
		return false
	case core.FaultDelay:
		time.Sleep(fo.Delay)
		return s.handleOp(sc, msg, s.stopCh)
	case core.FaultDisconnect:
		return true
	case core.FaultErrorCode:
		code := ResultOther
		if v, ok := ParseResultCode(fo.ErrorCode); ok {
			code = v
		}
		s.sendOpResult(sc, msg.MessageID, msg.OpTag, LDAPResult{
			ResultCode:        code,
			DiagnosticMessage: core.Tr("故障注入错误: ", "Fault-injected error: ") + ResultCodeText(code),
		})
		return false
	case core.FaultCorruptChecksum, core.FaultTruncate:
		bad := core.ApplyFrameFault(fo.Action, raw)
		s.writeRaw(sc, bad)
		return false
	default:
		return false
	}
}

func (s *Server) handleOp(sc *serverConn, msg *LDAPMessage, stopCh <-chan struct{}) (closeConn bool) {
	cfg := s.GetConfig()
	switch msg.OpTag {
	case OpBindRequest:
		s.binds.Add(1)
		s.handleBind(sc, msg, cfg)

	case OpSearchRequest:
		s.searches.Add(1)
		s.handleSearch(sc, msg, cfg, stopCh)

	case OpModifyRequest:
		s.modifies.Add(1)
		if !s.canWrite(sc, cfg) {
			s.sendResult(sc, msg.MessageID, OpModifyResponse, LDAPResult{
				ResultCode:        ResultInsufficientAccessRights,
				DiagnosticMessage: core.Tr("匿名连接禁止修改目录（请先 Bind 或开启匿名写）", "Anonymous connection cannot modify directory (Bind first or enable anonymous write)"),
			})
			return false
		}
		res := s.dit.Modify(msg.ModifyReq, actorLabel(sc.getBoundDN()))
		s.sendResult(sc, msg.MessageID, OpModifyResponse, res)
		if res.ResultCode == ResultSuccess {
			s.emitData(false)
		}

	case OpAddRequest:
		s.adds.Add(1)
		if !s.canWrite(sc, cfg) {
			s.sendResult(sc, msg.MessageID, OpAddResponse, LDAPResult{
				ResultCode:        ResultInsufficientAccessRights,
				DiagnosticMessage: core.Tr("匿名连接禁止新增条目（请先 Bind 或开启匿名写）", "Anonymous connection cannot add entries (Bind first or enable anonymous write)"),
			})
			return false
		}
		res := s.dit.Add(msg.AddReq, actorLabel(sc.getBoundDN()))
		s.sendResult(sc, msg.MessageID, OpAddResponse, res)
		if res.ResultCode == ResultSuccess {
			s.emitData(false)
		}

	case OpDelRequest:
		s.deletes.Add(1)
		if !s.canWrite(sc, cfg) {
			s.sendResult(sc, msg.MessageID, OpDelResponse, LDAPResult{
				ResultCode:        ResultInsufficientAccessRights,
				DiagnosticMessage: core.Tr("匿名连接禁止删除条目（请先 Bind 或开启匿名写）", "Anonymous connection cannot delete entries (Bind first or enable anonymous write)"),
			})
			return false
		}
		res := s.dit.Delete(msg.DelDN)
		s.sendResult(sc, msg.MessageID, OpDelResponse, res)
		if res.ResultCode == ResultSuccess {
			s.emitData(false)
		}

	case OpModifyDNRequest:
		s.modifies.Add(1)
		if !s.canWrite(sc, cfg) {
			s.sendResult(sc, msg.MessageID, OpModifyDNResponse, LDAPResult{
				ResultCode:        ResultInsufficientAccessRights,
				DiagnosticMessage: core.Tr("匿名连接禁止重命名/移动条目（请先 Bind 或开启匿名写）", "Anonymous connection cannot rename/move entries (Bind first or enable anonymous write)"),
			})
			return false
		}
		res := s.dit.ModifyDN(msg.ModDNReq, actorLabel(sc.getBoundDN()))
		s.sendResult(sc, msg.MessageID, OpModifyDNResponse, res)
		if res.ResultCode == ResultSuccess {
			s.emitData(false)
		}

	case OpCompareRequest:
		s.compares.Add(1)
		res := s.dit.Compare(msg.CompareReq)
		s.sendResult(sc, msg.MessageID, OpCompareResponse, res)

	case OpExtendedRequest:
		s.extended.Add(1)
		return s.handleExtended(sc, msg, cfg)

	default:
		s.gov.IncError()
		s.sendNoticeAndClose(sc, ResultProtocolError, fmt.Sprintf(core.Tr("未支持的请求类型 [APPLICATION %d]", "Unsupported request type [APPLICATION %d]"), msg.OpTag))
		return true
	}
	return false
}

func (s *Server) canWrite(sc *serverConn, cfg ServerConfig) bool {
	return cfg.AllowAnonWrite || sc.getBoundDN() != ""
}

func actorLabel(dn string) string {
	if dn == "" {
		return "anonymous"
	}
	return dn
}

func (s *Server) handleBind(sc *serverConn, msg *LDAPMessage, cfg ServerConfig) {
	br := msg.BindReq
	// RFC 4513 §4: any BindRequest resets session to anonymous first.
	sc.setBoundDN("")
	s.gov.SetConnIdentity(sc.govID, "(匿名)")

	if br.Version != LDAPVersion3 {
		s.sendBindResp(sc, msg.MessageID, LDAPResult{
			ResultCode:        ResultProtocolError,
			DiagnosticMessage: fmt.Sprintf(core.Tr("仅支持 LDAPv3，收到版本 %d", "Only LDAPv3 is supported, got version %d"), br.Version),
		})
		return
	}
	if br.AuthKind != AuthSimple {
		s.sendBindResp(sc, msg.MessageID, LDAPResult{
			ResultCode:        ResultAuthMethodNotSupported,
			DiagnosticMessage: core.Tr("当前仅支持 Simple 认证，不支持 SASL", "Only Simple auth is supported; SASL is not supported"),
		})
		return
	}

	// 1. Anonymous Simple Bind (name="" && password="")
	if br.Name == "" && br.SimplePassword == "" {
		if !cfg.AllowAnonymous {
			s.sendBindResp(sc, msg.MessageID, LDAPResult{
				ResultCode:        ResultInappropriateAuthentication,
				DiagnosticMessage: core.Tr("服务端已禁用匿名绑定", "Anonymous bind is disabled by server"),
			})
			return
		}
		s.sendBindResp(sc, msg.MessageID, LDAPResult{ResultCode: ResultSuccess})
		return
	}

	// 2. Unauthenticated Simple Bind (name!="" && password="") per RFC 4513 §5.1.2
	if br.Name != "" && br.SimplePassword == "" {
		if !cfg.AllowUnauthenticatedBind {
			s.sendBindResp(sc, msg.MessageID, LDAPResult{
				ResultCode:        ResultUnwillingToPerform,
				DiagnosticMessage: core.Tr("RFC 4513 §5.1.2: 默认拒绝未认证绑定 (空密码)", "RFC 4513 §5.1.2: unauthenticated bind (empty password) rejected by default"),
			})
			return
		}
		s.sendBindResp(sc, msg.MessageID, LDAPResult{ResultCode: ResultSuccess})
		return
	}

	// 3. Name/Password Simple Bind
	if cfg.RequireTLSForBind && !sc.isTLS {
		s.sendBindResp(sc, msg.MessageID, LDAPResult{
			ResultCode:        ResultConfidentialityRequired,
			DiagnosticMessage: core.Tr("策略要求在 TLS/StartTLS 通道上执行 Simple 密码绑定", "Policy requires TLS/StartTLS for Simple password bind"),
		})
		return
	}
	res := s.dit.Authenticate(br.Name, br.SimplePassword, cfg.AdminDN, cfg.AdminPassword)
	if res.ResultCode == ResultSuccess {
		sc.setBoundDN(br.Name)
		s.gov.SetConnIdentity(sc.govID, br.Name)
	}
	s.sendBindResp(sc, msg.MessageID, res)
}

func (s *Server) handleSearch(sc *serverConn, msg *LDAPMessage, cfg ServerConfig, stopCh <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	sc.pendMu.Lock()
	sc.pending[msg.MessageID] = cancel
	sc.pendMu.Unlock()
	defer func() {
		sc.pendMu.Lock()
		delete(sc.pending, msg.MessageID)
		sc.pendMu.Unlock()
		cancel()
	}()

	entries, done := s.dit.Search(msg.SearchReq, cfg.MaxSizeLimit, cfg.EnableStartTLS)
	for _, e := range entries {
		select {
		case <-ctx.Done():
			return // Abandoned: MUST NOT send SearchResultDone (RFC 4511 §4.11)
		case <-stopCh:
			return
		default:
		}
		se := e
		raw, err := EncodeMessage(&LDAPMessage{
			MessageID:   msg.MessageID,
			OpTag:       OpSearchResultEntry,
			SearchEntry: &se,
		})
		if err == nil {
			s.writeRaw(sc, raw)
		}
	}
	select {
	case <-ctx.Done():
		return
	default:
	}
	s.sendResult(sc, msg.MessageID, OpSearchResultDone, done)
}

func (s *Server) handleExtended(sc *serverConn, msg *LDAPMessage, cfg ServerConfig) (closeConn bool) {
	er := msg.ExtendedReq
	switch er.Name {
	case OIDWhoAmI:
		authzID := ""
		if dn := sc.getBoundDN(); dn != "" {
			authzID = "dn:" + dn
		}
		raw, _ := EncodeMessage(&LDAPMessage{
			MessageID: msg.MessageID,
			OpTag:     OpExtendedResponse,
			ExtendedResp: &ExtendedResponse{
				LDAPResult: LDAPResult{ResultCode: ResultSuccess},
				Name:       OIDWhoAmI,
				Value:      []byte(authzID),
				HasValue:   true,
			},
		})
		s.writeRaw(sc, raw)
		return false

	case OIDStartTLS:
		if sc.isTLS {
			s.sendExtResp(sc, msg.MessageID, OIDStartTLS, LDAPResult{
				ResultCode:        ResultOperationsError,
				DiagnosticMessage: core.Tr("RFC 4513 §3.1.1: 当前会话已启用 TLS", "RFC 4513 §3.1.1: TLS is already active on this session"),
			})
			return false
		}
		if er.HasValue && len(er.Value) > 0 {
			s.sendExtResp(sc, msg.MessageID, OIDStartTLS, LDAPResult{
				ResultCode:        ResultProtocolError,
				DiagnosticMessage: core.Tr("RFC 4511 §4.14.1: StartTLS 请求不得包含 requestValue", "RFC 4511 §4.14.1: StartTLS request must not include requestValue"),
			})
			return false
		}
		s.mu.RLock()
		tlsCfg := s.tlsCfg
		s.mu.RUnlock()
		if !cfg.EnableStartTLS || tlsCfg == nil {
			s.sendExtResp(sc, msg.MessageID, OIDStartTLS, LDAPResult{
				ResultCode:        ResultUnavailable,
				DiagnosticMessage: core.Tr("服务端未启用 StartTLS", "StartTLS is not enabled on server"),
			})
			return false
		}
		sc.pendMu.Lock()
		inFlight := len(sc.pending)
		sc.pendMu.Unlock()
		if inFlight > 0 {
			s.sendExtResp(sc, msg.MessageID, OIDStartTLS, LDAPResult{
				ResultCode:        ResultOperationsError,
				DiagnosticMessage: core.Tr("RFC 4513 §3.1.1: 存在未完成操作时禁止 StartTLS", "RFC 4513 §3.1.1: StartTLS forbidden while operations are in flight"),
			})
			return false
		}

		// Respond success first, then immediately run TLS handshake on the same TCP conn.
		s.sendExtResp(sc, msg.MessageID, OIDStartTLS, LDAPResult{ResultCode: ResultSuccess})
		tlsConn := tls.Server(sc.baseConn, tlsCfg)
		_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			s.gov.IncError()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("StartTLS 握手失败 (%s): %v", "StartTLS handshake failed (%s): %v"), sc.remote, err), true)
			return true
		}
		_ = tlsConn.SetDeadline(time.Time{})
		sc.wmu.Lock()
		sc.conn = tlsConn
		sc.isTLS = true
		sc.boundDN = ""
		sc.wmu.Unlock()
		s.startTLSOk.Add(1)
		s.gov.SetConnIdentity(sc.govID, "(匿名)")
		s.gov.SetConnExtra(sc.govID, "StartTLS(TLS)")
		s.logSys("STARTTLS", fmt.Sprintf(core.Tr("会话已升级为 TLS: %s", "Session upgraded to TLS: %s"), sc.remote), false)
		s.emitData(false)
		return false

	default:
		s.sendExtResp(sc, msg.MessageID, "", LDAPResult{
			ResultCode:        ResultProtocolError,
			DiagnosticMessage: core.Tr("不支持的扩展操作 OID: ", "Unsupported extended operation OID: ") + er.Name,
		})
		return false
	}
}

func (s *Server) sendBindResp(sc *serverConn, msgID int, res LDAPResult) {
	if !IsNonErrorResult(res.ResultCode) {
		s.gov.IncError()
		s.gov.TouchConn(sc.govID, 0, 0, true)
	}
	raw, err := EncodeMessage(&LDAPMessage{
		MessageID: msgID,
		OpTag:     OpBindResponse,
		BindResp:  &BindResponse{LDAPResult: res},
	})
	if err == nil {
		s.writeRaw(sc, raw)
	}
}

func (s *Server) sendExtResp(sc *serverConn, msgID int, oid string, res LDAPResult) {
	if !IsNonErrorResult(res.ResultCode) {
		s.gov.IncError()
		s.gov.TouchConn(sc.govID, 0, 0, true)
	}
	raw, err := EncodeMessage(&LDAPMessage{
		MessageID: msgID,
		OpTag:     OpExtendedResponse,
		ExtendedResp: &ExtendedResponse{
			LDAPResult: res,
			Name:       oid,
		},
	})
	if err == nil {
		s.writeRaw(sc, raw)
	}
}

func (s *Server) sendResult(sc *serverConn, msgID, respTag int, res LDAPResult) {
	if !IsNonErrorResult(res.ResultCode) {
		s.gov.IncError()
		s.gov.TouchConn(sc.govID, 0, 0, true)
	}
	m := &LDAPMessage{MessageID: msgID, OpTag: respTag}
	switch respTag {
	case OpSearchResultDone:
		m.SearchDone = &res
	case OpModifyResponse:
		m.ModifyResp = &res
	case OpAddResponse:
		m.AddResp = &res
	case OpDelResponse:
		m.DelResp = &res
	case OpModifyDNResponse:
		m.ModDNResp = &res
	case OpCompareResponse:
		m.CompareResp = &res
	}
	raw, err := EncodeMessage(m)
	if err == nil {
		s.writeRaw(sc, raw)
	}
}

func (s *Server) sendOpResult(sc *serverConn, msgID, reqTag int, res LDAPResult) {
	switch reqTag {
	case OpBindRequest:
		s.sendBindResp(sc, msgID, res)
	case OpSearchRequest:
		s.sendResult(sc, msgID, OpSearchResultDone, res)
	case OpModifyRequest:
		s.sendResult(sc, msgID, OpModifyResponse, res)
	case OpAddRequest:
		s.sendResult(sc, msgID, OpAddResponse, res)
	case OpDelRequest:
		s.sendResult(sc, msgID, OpDelResponse, res)
	case OpModifyDNRequest:
		s.sendResult(sc, msgID, OpModifyDNResponse, res)
	case OpCompareRequest:
		s.sendResult(sc, msgID, OpCompareResponse, res)
	case OpExtendedRequest:
		s.sendExtResp(sc, msgID, "", res)
	}
}

func (s *Server) sendNoticeAndClose(sc *serverConn, code int, msg string) {
	raw, err := EncodeMessage(&LDAPMessage{
		MessageID: 0,
		OpTag:     OpExtendedResponse,
		ExtendedResp: &ExtendedResponse{
			LDAPResult: LDAPResult{ResultCode: code, DiagnosticMessage: msg},
			Name:       OIDNoticeOfDisconnection,
		},
	})
	if err == nil {
		s.writeRaw(sc, raw)
	}
}

func (s *Server) writeRaw(sc *serverConn, raw []byte) {
	sc.wmu.Lock()
	_ = sc.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := sc.conn.Write(raw)
	_ = sc.conn.SetWriteDeadline(time.Time{})
	sc.wmu.Unlock()
	if err != nil {
		return
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sc.govID, 0, len(raw), false)
	s.logFrame(core.DirTX, sc.remote, raw)
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte) {
	summary, fc, fields, isErr := DescribeLDAPMessage(raw)
	s.gov.SetLastSummary(summary)
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: dir,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			RawHex:    RedactLDAPMessageHex(raw),
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      s.ListenAddr(),
			FC:        fc,
			Summary:   summary,
			IsError:   isErr,
		})
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force {
		prev := s.lastEmitAt.Load()
		if now-prev < 120 {
			return
		}
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("ldap:data", s.SnapshotMap())
}

func (s *Server) SnapshotMap() map[string]any {
	govStats, conns := s.gov.Snapshot(false)
	stats := map[string]any{
		"startedAt":     govStats.StartedAt,
		"uptimeSec":     govStats.UptimeSec,
		"activeConns":   govStats.ActiveConns,
		"totalRx":       govStats.TotalRx,
		"totalTx":       govStats.TotalTx,
		"rxBytes":       govStats.RxBytes,
		"txBytes":       govStats.TxBytes,
		"totalErrors":   govStats.TotalErrors,
		"droppedFrames": govStats.DroppedFrames,
		"rejectedConns": govStats.RejectedConns,
		"faultHits":     govStats.FaultHits,
		"lastSummary":   govStats.LastSummary,
		"binds":         s.binds.Load(),
		"searches":      s.searches.Load(),
		"modifies":      s.modifies.Load(),
		"adds":          s.adds.Load(),
		"deletes":       s.deletes.Load(),
		"compares":      s.compares.Load(),
		"extended":      s.extended.Load(),
		"startTlsOk":    s.startTLSOk.Load(),
		"badPackets":    s.badPackets.Load(),
	}
	s.mu.RLock()
	cfg := s.cfg
	certPath := s.certPath
	running := s.running
	s.mu.RUnlock()
	cfg.Entries = s.dit.SnapshotMasked()
	cfg.Governance = s.gov.GetConfig()
	return map[string]any{
		"running":    running,
		"listenAddr": s.ListenAddr(),
		"certPath":   certPath,
		"config":     cfg,
		"stats":      stats,
		"conns":      conns,
		"entries":    cfg.Entries,
	}
}
