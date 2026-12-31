package sqlserver

import (
	"bytes"
	"context"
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

// ServerStats extends core.ServerGovStats with SQL Server TDS counters.
type ServerStats struct {
	core.ServerGovStats
	LoginOK      uint64 `json:"loginOk"`
	LoginFail    uint64 `json:"loginFail"`
	BatchQueries uint64 `json:"batchQueries"`
	RPCCalls     uint64 `json:"rpcCalls"`
	Attentions   uint64 `json:"attentions"`
	SQLErrors    uint64 `json:"sqlErrors"`
}

// SessionInfo exposes an active TDS client session to the GUI.
type SessionInfo struct {
	ID           string `json:"id"`
	SPID         uint16 `json:"spid"`
	Remote       string `json:"remote"`
	UserName     string `json:"userName"`
	Database     string `json:"database"`
	AppName      string `json:"appName"`
	ClientHost   string `json:"clientHost"`
	State        string `json:"state"`
	ConnectedAt  string `json:"connectedAt"`
	PreloginDone bool   `json:"preloginDone"`
	LoggedIn     bool   `json:"loggedIn"`
}

type serverSession struct {
	id           string
	spid         uint16
	conn         net.Conn
	remote       string
	packetSize   int
	tdsVersion   uint32
	userName     string
	database     string
	appName      string
	clientHost   string
	preloginDone bool
	loggedIn     bool
	state        string
	connectedAt  string

	writeMu sync.Mutex

	actMu        sync.Mutex
	activeCancel context.CancelFunc
	activeBusy   bool
}

func (ss *serverSession) tryBeginQuery(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	ss.actMu.Lock()
	ss.activeCancel = cancel
	ss.activeBusy = true
	ss.actMu.Unlock()
	return ctx, func() {
		ss.actMu.Lock()
		ss.activeCancel = nil
		ss.activeBusy = false
		ss.actMu.Unlock()
		cancel()
	}
}

func (ss *serverSession) cancelActiveQuery() bool {
	ss.actMu.Lock()
	defer ss.actMu.Unlock()
	if !ss.activeBusy || ss.activeCancel == nil {
		return false
	}
	ss.activeCancel()
	return true
}

// Server is a plain-TCP MS-TDS 7.4 SQL Server simulator.
// Default encryption negotiation responds ENCRYPT_NOT_SUP (0x02).
type Server struct {
	host core.Host
	gov  *core.ServerGov
	db   *sqlEngine

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string
	stopCh     chan struct{}
	conns      map[string]net.Conn
	sessions   map[string]*serverSession
	wg         sync.WaitGroup

	nextConnID atomic.Uint64
	nextSPID   atomic.Uint32

	loginOK      atomic.Uint64
	loginFail    atomic.Uint64
	batchQueries atomic.Uint64
	rpcCalls     atomic.Uint64
	attentions   atomic.Uint64
	sqlErrors    atomic.Uint64
}

// NewServer constructs a SQL Server TDS simulator initialized with default config and seeded DBs.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		db:       newSQLEngine(""),
		cfg:      cfg,
		conns:    make(map[string]net.Conn),
		sessions: make(map[string]*serverSession),
	}
	s.nextSPID.Store(50)
	return s
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]SQLUser(nil), s.cfg.Users...)
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.loginOK.Store(0)
	s.loginFail.Store(0)
	s.batchQueries.Store(0)
	s.rpcCalls.Store(0)
	s.attentions.Store(0)
	s.sqlErrors.Store(0)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) ListSessions() []SessionInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SessionInfo, 0, len(s.sessions))
	for _, ss := range s.sessions {
		out = append(out, SessionInfo{
			ID:           ss.id,
			SPID:         ss.spid,
			Remote:       ss.remote,
			UserName:     ss.userName,
			Database:     ss.database,
			AppName:      ss.appName,
			ClientHost:   ss.clientHost,
			State:        ss.state,
			ConnectedAt:  ss.connectedAt,
			PreloginDone: ss.preloginDone,
			LoggedIn:     ss.loggedIn,
		})
	}
	return out
}

func (s *Server) ListTables() []TableInfo {
	return s.db.ListTables()
}

func (s *Server) QueryTable(db, name string) (TableData, bool) {
	return s.db.GetTableData(db, name)
}

func (s *Server) ResetDatabases() {
	s.db.Reset()
	s.emitSnapshot()
}

func (s *Server) UpsertUser(u SQLUser) error {
	u.UserName = strings.TrimSpace(u.UserName)
	if u.UserName == "" {
		return errors.New(core.Tr("用户名不能为空", "Username cannot be empty"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.cfg.Users {
		if strings.EqualFold(s.cfg.Users[i].UserName, u.UserName) {
			if u.Password == "" {
				u.Password = s.cfg.Users[i].Password
			}
			s.cfg.Users[i] = u
			return nil
		}
	}
	s.cfg.Users = append(s.cfg.Users, u)
	return nil
}

func (s *Server) DeleteUser(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.cfg.Users[:0]
	for _, u := range s.cfg.Users {
		if !strings.EqualFold(u.UserName, strings.TrimSpace(name)) {
			out = append(out, u)
		}
	}
	s.cfg.Users = out
}

func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	running := s.running
	listen := s.listenAddr
	s.mu.RUnlock()
	return map[string]any{
		"running":    running,
		"listenAddr": listen,
		"config":     s.GetConfig(),
		"stats": ServerStats{
			ServerGovStats: gst,
			LoginOK:        s.loginOK.Load(),
			LoginFail:      s.loginFail.Load(),
			BatchQueries:   s.batchQueries.Load(),
			RPCCalls:       s.rpcCalls.Load(),
			Attentions:     s.attentions.Load(),
			SQLErrors:      s.sqlErrors.Load(),
		},
		"conns":    conns,
		"sessions": s.ListSessions(),
		"tables":   s.db.ListTables(),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("sqlserver:data", s.SnapshotMap())
	}
}

func (s *Server) logSys(fc, summary, peer string, isErr bool) {
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Time:      time.Now().Format("15:04:05.000"),
			Direction: core.DirSYS,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			IsError:   isErr,
		})
	}
}

func (s *Server) logTDS(dir core.Direction, peer, fc, summary string, msg TDSMessage, isPreloginReply, isErr bool) {
	if s.host == nil {
		return
	}
	rawHex, _ := MaskTDSMessageForLog(msg)
	fields := DescribeTDSMessage(msg, isPreloginReply)
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

// Start begins listening on plain TCP for MS-TDS 7.4 connections.
func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("SQL Server TDS 服务端已在运行中", "SQL Server TDS server is already running"))
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("启动 SQL Server 监听失败 (%s): %w", "Failed to listen SQL Server (%s): %w"), addr, err)
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.running = true
	s.stopCh = make(chan struct{})
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln)
	listenAddr := s.listenAddr
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("SQL Server (MS-TDS 7.4) 已启动，监听 %s（纯明文 ENCRYPT_NOT_SUP）", "SQL Server (MS-TDS 7.4) started on %s (plaintext ENCRYPT_NOT_SUP)"), listenAddr), "", false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active connections, returning promptly (<2s).
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.ln
	s.ln = nil
	stopCh := s.stopCh
	s.stopCh = nil
	conns := make([]net.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	sessions := make([]*serverSession, 0, len(s.sessions))
	for _, ss := range s.sessions {
		sessions = append(sessions, ss)
	}
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, ss := range sessions {
		ss.cancelActiveQuery()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("SQL Server (MS-TDS 7.4) 服务端已停止", "SQL Server (MS-TDS 7.4) server stopped"), "", false)
	s.emitSnapshot()
	return nil
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			if !s.running {
				s.mu.Unlock()
				return
			}
			s.mu.Unlock()
			continue
		}
		peer := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			_ = conn.Close()
			s.logSys("REJECT", reason, peer, true)
			continue
		}
		id := fmt.Sprintf("tds-%d", s.nextConnID.Add(1))
		spid := uint16(s.nextSPID.Add(1))
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		ss := &serverSession{
			id:          id,
			spid:        spid,
			conn:        conn,
			remote:      peer,
			packetSize:  s.cfg.PacketSize,
			tdsVersion:  TDSVer74,
			database:    s.cfg.DefaultDatabase,
			state:       "PRELOGIN",
			connectedAt: time.Now().Format("15:04:05"),
		}
		s.conns[id] = conn
		s.sessions[id] = ss
		stopCh := s.stopCh
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, fmt.Sprintf("SPID=%d", spid), func() { _ = conn.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("TDS 客户端已连接: %s (SPID=%d)", "TDS client connected: %s (SPID=%d)"), peer, spid), peer, false)
		s.emitSnapshot()

		s.wg.Add(1)
		go s.handleConn(ss, stopCh)
	}
}

func (s *Server) sendTDS(ss *serverSession, pktType uint8, payload []byte, fc, summary string, isPreloginReply, isErr bool, faultAction string) error {
	msg := makeTDSMessage(pktType, ss.spid, ss.packetSize, payload)
	wire := msg.Raw
	if faultAction == core.FaultTruncate {
		wire = core.ApplyFrameFault(core.FaultTruncate, wire)
	}
	ss.writeMu.Lock()
	_ = ss.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := ss.conn.Write(wire)
	_ = ss.conn.SetWriteDeadline(time.Time{})
	ss.writeMu.Unlock()
	if err != nil {
		return err
	}
	s.gov.IncTx(len(wire))
	s.gov.TouchConn(ss.id, 0, len(wire), isErr)
	s.gov.SetLastSummary(summary)
	s.logTDS(core.DirTX, ss.remote, fc, summary, msg, isPreloginReply, isErr)
	return nil
}

func (s *Server) sendErrorReply(ss *serverSession, number int32, class uint8, msgText string, isRPC bool) error {
	s.sqlErrors.Add(1)
	cfg := s.GetConfig()
	var buf bytes.Buffer
	buf.Write(encodeErrorToken(number, 1, class, msgText, cfg.ServerName, "", 1))
	tokDone := TokDone
	if isRPC {
		buf.Write(encodeReturnStatus(1))
		tokDone = TokDoneProc
	}
	buf.Write(encodeDoneToken(tokDone, DoneError, CmdNone, 0))
	return s.sendTDS(ss, TypeTabularResult, buf.Bytes(), "ERROR",
		fmt.Sprintf(core.Tr("ERROR #%d: %s", "ERROR #%d: %s"), number, previewText(msgText, 120)),
		false, true, "")
}

func (s *Server) authenticate(user, pass string) (bool, string) {
	s.mu.RLock()
	cfg := s.cfg
	users := append([]SQLUser(nil), s.cfg.Users...)
	s.mu.RUnlock()

	if cfg.AllowAnonymous {
		if user == "" {
			user = "anonymous"
		}
		return true, user
	}
	for _, u := range users {
		if !u.Enabled {
			continue
		}
		if strings.EqualFold(u.UserName, user) && u.Password == pass {
			return true, u.UserName
		}
	}
	return false, user
}

func (s *Server) sleepWithCtx(ctx context.Context, stopCh <-chan struct{}, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	case <-stopCh:
		return false
	}
}

func (s *Server) handleConn(ss *serverSession, stopCh <-chan struct{}) {
	defer s.wg.Done()
	msgCh := make(chan TDSMessage, 8)
	readDone := make(chan struct{})

	go func() {
		defer close(readDone)
		defer close(msgCh)
		for {
			msg, err := readTDSMessage(ss.conn)
			if err != nil {
				return
			}
			// If ATTENTION arrives while a query is running, cancel it immediately so
			// simulated delay unblocks and emits DONE_ATTN without waiting.
			if msg.Header.Type == TypeAttention {
				s.gov.IncRx(len(msg.Raw))
				s.gov.TouchConn(ss.id, len(msg.Raw), 0, false)
				s.attentions.Add(1)
				s.logTDS(core.DirRX, ss.remote, "ATTENTION",
					fmt.Sprintf(core.Tr("收到 ATTENTION 取消信号 (SPID=%d)", "Received ATTENTION cancel signal (SPID=%d)"), ss.spid),
					msg, false, false)
				if ss.cancelActiveQuery() {
					continue
				}
			}
			select {
			case msgCh <- msg:
			case <-stopCh:
				return
			}
		}
	}()

	defer func() {
		ss.cancelActiveQuery()
		_ = ss.conn.Close()
		<-readDone
		s.mu.Lock()
		delete(s.conns, ss.id)
		delete(s.sessions, ss.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(ss.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TDS 客户端断开: %s (SPID=%d, user=%s)", "TDS client disconnected: %s (SPID=%d, user=%s)"), ss.remote, ss.spid, ss.userName), ss.remote, false)
		s.emitSnapshot()
	}()

	baseCtx, baseCancel := context.WithCancel(context.Background())
	defer baseCancel()

	for {
		select {
		case <-stopCh:
			return
		case msg, ok := <-msgCh:
			if !ok {
				return
			}
			if !s.dispatchMessage(baseCtx, stopCh, ss, msg) {
				return
			}
		}
	}
}

func (s *Server) dispatchMessage(baseCtx context.Context, stopCh <-chan struct{}, ss *serverSession, msg TDSMessage) bool {
	if msg.Header.Type != TypeAttention {
		s.gov.IncRx(len(msg.Raw))
		s.gov.TouchConn(ss.id, len(msg.Raw), 0, false)
	}
	op := packetTypeName(msg.Header.Type)

	switch msg.Header.Type {
	case TypePrelogin:
		opts, err := decodePrelogin(msg.Payload)
		encReq := EncryptOff
		if opts.HasEncryption {
			encReq = opts.Encryption
		}
		s.logTDS(core.DirRX, ss.remote, "PRELOGIN",
			fmt.Sprintf(core.Tr("收到 PRELOGIN (enc=%s)", "Received PRELOGIN (enc=%s)"), encryptionName(encReq)),
			msg, false, err != nil)
		if err != nil {
			_ = s.sendErrorReply(ss, 17832, 20, err.Error(), false)
			return false
		}
		if opts.HasEncryption && (opts.Encryption == EncryptReq || opts.Encryption == EncryptStrict) {
			s.logSys("WARN", core.Tr("客户端请求加密登录，但当前模拟器仅支持纯明文 ENCRYPT_NOT_SUP (0x02)", "Client requested encrypted login; simulator only supports plaintext ENCRYPT_NOT_SUP (0x02)"), ss.remote, true)
		}
		proceed, trunc, _ := s.execPolicy(baseCtx, stopCh, ss, op, ss.remote, false)
		if proceed == policyClose {
			return false
		}
		if proceed == policyDrop {
			return true
		}
		cfg := s.GetConfig()
		respOpts := defaultServerPrelogin(uint16(cfg.VersionMajor), uint16(cfg.VersionMinor), uint16(cfg.VersionBuild), cfg.InstanceName, uint32(ss.spid))
		payload := encodePrelogin(respOpts)
		faultAct := ""
		if trunc {
			faultAct = core.FaultTruncate
		}
		s.mu.Lock()
		ss.preloginDone = true
		ss.state = "LOGIN7"
		s.mu.Unlock()
		s.emitSnapshot()
		if err := s.sendTDS(ss, TypeTabularResult, payload, "PRELOGIN_ACK",
			core.Tr("返回 PRELOGIN 应答 (ENCRYPT_NOT_SUP 0x02)", "Sent PRELOGIN reply (ENCRYPT_NOT_SUP 0x02)"),
			true, false, faultAct); err != nil {
			return false
		}
		return true

	case TypeLogin7:
		l, err := decodeLogin7(msg.Payload)
		sum := fmt.Sprintf(core.Tr("收到 LOGIN7 user=%s db=%s (密码已脱敏)", "Received LOGIN7 user=%s db=%s (password redacted)"), l.UserName, l.Database)
		s.logTDS(core.DirRX, ss.remote, "LOGIN7", sum, msg, false, err != nil)
		if err != nil {
			s.loginFail.Add(1)
			_ = s.sendErrorReply(ss, 17832, 20, err.Error(), false)
			return false
		}
		proceed, trunc, _ := s.execPolicy(baseCtx, stopCh, ss, op, l.UserName, false)
		if proceed == policyClose {
			return false
		}
		if proceed == policyDrop {
			return true
		}
		ok, authUser := s.authenticate(l.UserName, l.Password)
		if !ok {
			s.loginFail.Add(1)
			_ = s.sendErrorReply(ss, 18456, 14, fmt.Sprintf("Login failed for user '%s'.", l.UserName), false)
			s.emitSnapshot()
			return false
		}
		cfg := s.GetConfig()
		initDB := strings.TrimSpace(l.Database)
		if initDB == "" || !s.db.HasDatabase(initDB) {
			initDB = cfg.DefaultDatabase
		}
		if !s.db.HasDatabase(initDB) {
			initDB = "master"
		}
		ps := clampPacketSize(int(l.PacketSize))
		s.mu.Lock()
		ss.userName = authUser
		ss.database = initDB
		ss.appName = l.AppName
		ss.clientHost = l.HostName
		ss.packetSize = ps
		ss.tdsVersion = TDSVer74
		ss.loggedIn = true
		ss.state = "READY"
		s.mu.Unlock()
		s.gov.SetConnIdentity(ss.id, fmt.Sprintf("%s@%s (SPID=%d)", authUser, initDB, ss.spid))
		s.loginOK.Add(1)
		s.emitSnapshot()

		stream := encodeLoginSuccessStream(initDB, "us_english", cfg.ServerName, uint32(ps), TDSVer74)
		faultAct := ""
		if trunc {
			faultAct = core.FaultTruncate
		}
		if err := s.sendTDS(ss, TypeTabularResult, stream, "LOGINACK",
			fmt.Sprintf(core.Tr("登录成功 user=%s db=%s SPID=%d", "Login OK user=%s db=%s SPID=%d"), authUser, initDB, ss.spid),
			false, false, faultAct); err != nil {
			return false
		}
		return true

	case TypeSQLBatch:
		s.batchQueries.Add(1)
		sqlText, _, _ := decodeSQLBatch(msg.Payload)
		s.logTDS(core.DirRX, ss.remote, "SQL_BATCH",
			fmt.Sprintf("SQL_BATCH: %s", previewText(sqlText, 120)),
			msg, false, false)
		if !ss.loggedIn {
			_ = s.sendErrorReply(ss, 18456, 14, "Client is not logged in.", false)
			return false
		}
		qCtx, doneQuery := ss.tryBeginQuery(baseCtx)
		defer doneQuery()
		proceed, trunc, cancelled := s.execPolicyWithCtx(qCtx, stopCh, ss, op, sqlText, false)
		if cancelled {
			return s.sendAttentionAck(ss)
		}
		if proceed == policyClose {
			return false
		}
		if proceed == policyDrop {
			return true
		}
		return s.executeBatchAndSend(ss, sqlText, trunc)

	case TypeRPCRequest:
		s.rpcCalls.Add(1)
		req, err := decodeRPCRequest(msg.Payload)
		procLabel := rpcProcDisplay(req)
		s.logTDS(core.DirRX, ss.remote, "RPC_REQUEST",
			fmt.Sprintf("RPC %s (%d params)", procLabel, len(req.Params)),
			msg, false, err != nil)
		if err != nil {
			_ = s.sendErrorReply(ss, 102, 15, err.Error(), true)
			return true
		}
		if !ss.loggedIn {
			_ = s.sendErrorReply(ss, 18456, 14, "Client is not logged in.", true)
			return false
		}
		qCtx, doneQuery := ss.tryBeginQuery(baseCtx)
		defer doneQuery()
		proceed, trunc, cancelled := s.execPolicyWithCtx(qCtx, stopCh, ss, op, procLabel, true)
		if cancelled {
			return s.sendAttentionAck(ss)
		}
		if proceed == policyClose {
			return false
		}
		if proceed == policyDrop {
			return true
		}
		return s.executeRPCAndSend(ss, req, trunc)

	case TypeAttention:
		return s.sendAttentionAck(ss)

	default:
		s.logTDS(core.DirRX, ss.remote, op,
			fmt.Sprintf(core.Tr("收到不支持的 TDS 包类型 %s (%d B)", "Received unsupported TDS packet type %s (%d B)"), op, len(msg.Payload)),
			msg, false, true)
		_ = s.sendErrorReply(ss, 17832, 16, fmt.Sprintf("Unsupported TDS packet type 0x%02X (%s).", msg.Header.Type, op), false)
		return true
	}
}

type policyResult uint8

const (
	policyProceed policyResult = iota
	policyDrop
	policyClose
)

func (s *Server) execPolicy(ctx context.Context, stopCh <-chan struct{}, ss *serverSession, op, target string, isRPC bool) (policyResult, bool, bool) {
	return s.execPolicyWithCtx(ctx, stopCh, ss, op, target, isRPC)
}

func (s *Server) execPolicyWithCtx(ctx context.Context, stopCh <-chan struct{}, ss *serverSession, op, target string, isRPC bool) (policyResult, bool, bool) {
	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		_ = s.sendErrorReply(ss, 50001, 16, fmt.Sprintf("Operation '%s' is disabled by server policy.", op), isRPC)
		return policyDrop, false, false
	}
	if gd := s.gov.ResponseDelay(); gd > 0 {
		if !s.sleepWithCtx(ctx, stopCh, gd) {
			return policyDrop, false, ctx.Err() != nil
		}
	}
	outcome, matched := s.gov.MatchFault(op, target)
	if !matched {
		return policyProceed, false, false
	}
	s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常规则 %s: op=%s action=%s", "Fault rule %s matched: op=%s action=%s"), outcome.RuleID, op, outcome.Action), ss.remote, true)
	switch outcome.Action {
	case core.FaultDrop:
		s.gov.IncDropped()
		return policyDrop, false, false
	case core.FaultDisconnect:
		return policyClose, false, false
	case core.FaultDelay:
		if !s.sleepWithCtx(ctx, stopCh, outcome.Delay) {
			return policyDrop, false, ctx.Err() != nil
		}
		return policyProceed, false, false
	case core.FaultTruncate:
		return policyProceed, true, false
	case core.FaultErrorCode:
		errNum := int32(50000)
		if n, err := strconv.Atoi(strings.TrimSpace(outcome.ErrorCode)); err == nil && n > 0 {
			errNum = int32(n)
		}
		msgText := fmt.Sprintf("Injected fault error #%d on %s (rule %s).", errNum, op, outcome.RuleID)
		if outcome.Note != "" {
			msgText = outcome.Note
		}
		_ = s.sendErrorReply(ss, errNum, 16, msgText, isRPC)
		return policyDrop, false, false
	default:
		return policyProceed, false, false
	}
}

func (s *Server) sendAttentionAck(ss *serverSession) bool {
	payload := encodeDoneToken(TokDone, DoneAttn, CmdNone, 0)
	err := s.sendTDS(ss, TypeTabularResult, payload, "DONE_ATTN",
		fmt.Sprintf(core.Tr("已确认 ATTENTION 取消 (SPID=%d, DONE_ATTN)", "Confirmed ATTENTION cancel (SPID=%d, DONE_ATTN)"), ss.spid),
		false, false, "")
	return err == nil
}

func splitSQLStatements(sqlText string) []string {
	var out []string
	inStr := false
	start := 0
	for i := 0; i < len(sqlText); i++ {
		ch := sqlText[i]
		if ch == '\'' {
			if inStr && i+1 < len(sqlText) && sqlText[i+1] == '\'' {
				i++
				continue
			}
			inStr = !inStr
		} else if !inStr && ch == ';' {
			if s := strings.TrimSpace(sqlText[start:i]); s != "" {
				out = append(out, s)
			}
			start = i + 1
		}
	}
	if s := strings.TrimSpace(sqlText[start:]); s != "" {
		out = append(out, s)
	}
	return out
}

func (s *Server) encodeResultTokens(ss *serverSession, res SQLResult, isRPC bool, more bool) (bytes.Buffer, bool) {
	var buf bytes.Buffer
	cfg := s.GetConfig()
	if res.ErrorMsg != "" {
		s.sqlErrors.Add(1)
		cls := res.ErrorClass
		if cls == 0 {
			cls = 16
		}
		num := res.ErrorNum
		if num == 0 {
			num = 50000
		}
		buf.Write(encodeErrorToken(num, 1, cls, res.ErrorMsg, cfg.ServerName, "", 1))
		st := DoneError
		if more {
			st |= DoneMore
		}
		tok := TokDone
		if isRPC {
			tok = TokDoneProc
		}
		buf.Write(encodeDoneToken(tok, st, CmdNone, 0))
		return buf, true
	}
	if res.DBChanged != "" {
		oldDB := ss.database
		s.mu.Lock()
		ss.database = res.DBChanged
		s.mu.Unlock()
		s.gov.SetConnIdentity(ss.id, fmt.Sprintf("%s@%s (SPID=%d)", ss.userName, res.DBChanged, ss.spid))
		buf.Write(encodeEnvChangeString(EnvDatabase, res.DBChanged, oldDB))
		buf.Write(encodeInfoToken(5701, 2, 0, res.InfoMsg, cfg.ServerName, "", 1))
	}
	if len(res.Columns) > 0 {
		buf.Write(encodeColMetadata(res.Columns))
		for _, row := range res.RawRows {
			buf.Write(encodeRow(res.Columns, row))
		}
	}
	st := DoneFinal
	if more {
		st |= DoneMore
	}
	if res.CurCmd != CmdNone || res.RowsAffected > 0 {
		st |= DoneCount
	}
	tok := TokDone
	if isRPC {
		tok = TokDoneProc
	}
	buf.Write(encodeDoneToken(tok, st, res.CurCmd, res.RowsAffected))
	return buf, false
}

func (s *Server) executeBatchAndSend(ss *serverSession, sqlText string, truncate bool) bool {
	stmts := splitSQLStatements(sqlText)
	if len(stmts) == 0 {
		_ = s.sendErrorReply(ss, 102, 15, "Empty SQL batch.", false)
		return true
	}
	var allBuf bytes.Buffer
	hasErr := false
	totalRows := uint64(0)
	for i, stmt := range stmts {
		res := s.db.Execute(ss.database, ss.spid, stmt)
		totalRows += res.RowsAffected
		part, isErr := s.encodeResultTokens(ss, res, false, i < len(stmts)-1)
		allBuf.Write(part.Bytes())
		if isErr {
			hasErr = true
		}
	}
	faultAct := ""
	if truncate {
		faultAct = core.FaultTruncate
	}
	s.emitSnapshot()
	sum := fmt.Sprintf("TABULAR_RESULT (SQL_BATCH, rows=%d)", totalRows)
	if hasErr {
		sum = core.Tr("TABULAR_RESULT (含 SQL ERROR)", "TABULAR_RESULT (with SQL ERROR)")
	}
	return s.sendTDS(ss, TypeTabularResult, allBuf.Bytes(), "TABULAR_RESULT", sum, false, hasErr, faultAct) == nil
}

func (s *Server) executeRPCAndSend(ss *serverSession, req RPCRequest, truncate bool) bool {
	faultAct := ""
	if truncate {
		faultAct = core.FaultTruncate
	}
	procName := strings.ToLower(strings.TrimSpace(req.ProcName))
	if req.UseProcID && req.ProcID == ProcIDExecuteSQL {
		procName = "sp_executesql"
	}

	switch procName {
	case "sp_reset_connection":
		cfg := s.GetConfig()
		var buf bytes.Buffer
		buf.Write(encodeEnvChangeResetConnAck())
		buf.Write(encodeInfoToken(5701, 2, 0, fmt.Sprintf("Connection reset; context database '%s'.", ss.database), cfg.ServerName, procName, 1))
		buf.Write(encodeReturnStatus(0))
		buf.Write(encodeDoneToken(TokDoneProc, DoneFinal, CmdProc, 0))
		return s.sendTDS(ss, TypeTabularResult, buf.Bytes(), "RPC_RESET",
			core.Tr("RPC sp_reset_connection 完成", "RPC sp_reset_connection completed"),
			false, false, faultAct) == nil

	case "sp_executesql":
		if len(req.Params) == 0 {
			_ = s.sendErrorReply(ss, 201, 16, "Procedure or function 'sp_executesql' expects parameter '@statement'.", true)
			return true
		}
		stmt := formatTokenValue(req.Params[0].Value)
		var bindParams []RPCParam
		if len(req.Params) >= 3 {
			bindParams = req.Params[2:]
		} else if len(req.Params) == 2 && strings.HasPrefix(strings.TrimSpace(req.Params[1].Name), "@") && !strings.EqualFold(req.Params[1].Name, "@params") {
			bindParams = req.Params[1:]
		}
		resolved := substituteSQLParams(stmt, bindParams)
		res := s.db.Execute(ss.database, ss.spid, resolved)
		var buf bytes.Buffer
		part, hasErr := s.encodeResultTokens(ss, res, true, false)
		buf.Write(part.Bytes())
		ret := int32(0)
		if hasErr {
			ret = 1
		}
		buf.Write(encodeReturnStatus(ret))
		s.emitSnapshot()
		return s.sendTDS(ss, TypeTabularResult, buf.Bytes(), "RPC_RESULT",
			fmt.Sprintf("RPC sp_executesql (rows=%d, ret=%d)", res.RowsAffected, ret),
			false, hasErr, faultAct) == nil

	case "sp_databases":
		res := s.db.Execute(ss.database, ss.spid, "SELECT name FROM sys.databases")
		var buf bytes.Buffer
		part, hasErr := s.encodeResultTokens(ss, res, true, false)
		buf.Write(part.Bytes())
		buf.Write(encodeReturnStatus(0))
		return s.sendTDS(ss, TypeTabularResult, buf.Bytes(), "RPC_RESULT",
			fmt.Sprintf("RPC sp_databases (rows=%d)", res.RowsAffected),
			false, hasErr, faultAct) == nil

	case "sp_tables":
		res := s.db.Execute(ss.database, ss.spid, "SELECT name, schema_name, row_count FROM sys.tables")
		var buf bytes.Buffer
		part, hasErr := s.encodeResultTokens(ss, res, true, false)
		buf.Write(part.Bytes())
		buf.Write(encodeReturnStatus(0))
		return s.sendTDS(ss, TypeTabularResult, buf.Bytes(), "RPC_RESULT",
			fmt.Sprintf("RPC sp_tables (rows=%d)", res.RowsAffected),
			false, hasErr, faultAct) == nil

	default:
		_ = s.sendErrorReply(ss, 2812, 16, fmt.Sprintf("Could not find stored procedure '%s'.", rpcProcDisplay(req)), true)
		return true
	}
}
