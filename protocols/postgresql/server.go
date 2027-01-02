package postgresql

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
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

// ServerStats extends core.ServerGovStats with PostgreSQL v3 protocol counters.
type ServerStats struct {
	core.ServerGovStats
	AuthOK          uint64 `json:"authOk"`
	AuthFail        uint64 `json:"authFail"`
	SSLDeclined     uint64 `json:"sslDeclined"`
	SimpleQueries   uint64 `json:"simpleQueries"`
	ExtendedQueries uint64 `json:"extendedQueries"`
	CancelRequests  uint64 `json:"cancelRequests"`
	SQLErrors       uint64 `json:"sqlErrors"`
}

// SessionInfo exposes an active PostgreSQL backend session to the GUI.
type SessionInfo struct {
	ID          string `json:"id"`
	PID         uint32 `json:"pid"`
	Remote      string `json:"remote"`
	UserName    string `json:"userName"`
	Database    string `json:"database"`
	AppName     string `json:"appName"`
	AuthMode    string `json:"authMode"`
	TxState     string `json:"txState"`
	State       string `json:"state"`
	ConnectedAt string `json:"connectedAt"`
}

type preparedStmt struct {
	name      string
	query     string
	paramOIDs []uint32
}

type portalState struct {
	name       string
	stmtName   string
	query      string
	paramOIDs  []uint32
	params     []BindParam
	resultFmts []int16
	executed   bool
	cols       []ColumnDesc
	rows       [][]any
	cursor     int
	tag        string
	emptyQuery bool
}

type serverSession struct {
	id          string
	pid         uint32
	secretKey   [4]byte
	conn        net.Conn
	remote      string
	userName    string
	database    string
	appName     string
	authMode    string
	state       string
	connectedAt string

	writeMu sync.Mutex
	sql     *SessionSQLState
	stmts   map[string]*preparedStmt
	portals map[string]*portalState

	syncDiscard bool // extended query error recovery until Sync ('S')

	actMu        sync.Mutex
	activeCancel context.CancelFunc
	activeBusy   bool
}

func (ss *serverSession) beginCancelable(parent context.Context) (context.Context, context.CancelFunc) {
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

func (ss *serverSession) cancelActive() bool {
	ss.actMu.Lock()
	defer ss.actMu.Unlock()
	if !ss.activeBusy || ss.activeCancel == nil {
		return false
	}
	ss.activeCancel()
	return true
}

// Server is a pure-Go plaintext PostgreSQL v3 Wire Protocol server simulator.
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
	nextPID    atomic.Uint32

	authOK          atomic.Uint64
	authFail        atomic.Uint64
	sslDeclined     atomic.Uint64
	simpleQueries   atomic.Uint64
	extendedQueries atomic.Uint64
	cancelRequests  atomic.Uint64
	sqlErrors       atomic.Uint64
}

// NewServer constructs a PostgreSQL v3 server simulator with defaults and demo schema.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		db:       newSQLEngine(cfg.ServerVersion),
		cfg:      cfg,
		conns:    make(map[string]net.Conn),
		sessions: make(map[string]*serverSession),
	}
	s.nextPID.Store(1000)
	return s
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]PGUser(nil), s.cfg.Users...)
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.db.SetVersion(cfg.ServerVersion)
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
	s.authOK.Store(0)
	s.authFail.Store(0)
	s.sslDeclined.Store(0)
	s.simpleQueries.Store(0)
	s.extendedQueries.Store(0)
	s.cancelRequests.Store(0)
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
		tx := string(TxIdle)
		if ss.sql != nil && ss.sql.TxState != 0 {
			tx = string(ss.sql.TxState)
		}
		out = append(out, SessionInfo{
			ID:          ss.id,
			PID:         ss.pid,
			Remote:      ss.remote,
			UserName:    ss.userName,
			Database:    ss.database,
			AppName:     ss.appName,
			AuthMode:    ss.authMode,
			TxState:     tx,
			State:       ss.state,
			ConnectedAt: ss.connectedAt,
		})
	}
	return out
}

func (s *Server) ListTables() []TableInfo { return s.db.ListTables() }
func (s *Server) QueryTable(db, name string) (TableData, bool) {
	return s.db.GetTableData(db, name)
}
func (s *Server) ResetDatabases() {
	s.db.Reset()
	s.emitSnapshot()
}

func (s *Server) UpsertUser(u PGUser) error {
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
			ServerGovStats:  gst,
			AuthOK:          s.authOK.Load(),
			AuthFail:        s.authFail.Load(),
			SSLDeclined:     s.sslDeclined.Load(),
			SimpleQueries:   s.simpleQueries.Load(),
			ExtendedQueries: s.extendedQueries.Load(),
			CancelRequests:  s.cancelRequests.Load(),
			SQLErrors:       s.sqlErrors.Load(),
		},
		"conns":    conns,
		"sessions": s.ListSessions(),
		"tables":   s.db.ListTables(),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("postgresql:data", s.SnapshotMap())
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

func (s *Server) logMsg(dir core.Direction, peer, fc, summary string, msg Message, isFrontend, isErr bool) {
	if s.host == nil {
		return
	}
	rawHex, _ := MaskMessageForLog(msg, isFrontend)
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    DescribeMessage(msg, isFrontend),
		IsError:   isErr,
	})
}

func (s *Server) logStartup(dir core.Direction, peer, fc, summary string, sp StartupPacket, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    formatHexLimit(sp.Raw),
		Fields:    DescribeStartupPacket(sp),
		IsError:   isErr,
	})
}

func (s *Server) logSingleByte(dir core.Direction, peer, fc, summary string, b byte, reqKind string) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    fmt.Sprintf("%02X", b),
		Fields:    DescribeSingleByteReply(b, reqKind),
	})
}

// Start begins listening on plaintext TCP for PostgreSQL v3 connections.
func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("PostgreSQL 服务端已在运行中", "PostgreSQL server is already running"))
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("启动 PostgreSQL 监听失败 (%s): %w", "Failed to listen PostgreSQL (%s): %w"), addr, err)
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.running = true
	s.stopCh = make(chan struct{})
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln)
	listenAddr := s.listenAddr
	authMode := s.cfg.AuthMode
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("PostgreSQL v3 服务端已启动，监听 %s（明文 TCP，认证=%s）", "PostgreSQL v3 server started on %s (plaintext TCP, auth=%s)"), listenAddr, authMode), "", false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active sessions promptly (<2s).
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
		ss.cancelActive()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("PostgreSQL v3 服务端已停止", "PostgreSQL v3 server stopped"), "", false)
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
		id := fmt.Sprintf("pg-%d", s.nextConnID.Add(1))
		pid := s.nextPID.Add(1)
		var secKey [4]byte
		_, _ = rand.Read(secKey[:])
		if binary.BigEndian.Uint32(secKey[:]) == 0 {
			secKey = [4]byte{0x50, 0x47, 0x53, 0x33}
		}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		ss := &serverSession{
			id:          id,
			pid:         pid,
			secretKey:   secKey,
			conn:        conn,
			remote:      peer,
			database:    s.cfg.DefaultDatabase,
			authMode:    s.cfg.AuthMode,
			state:       "STARTUP",
			connectedAt: time.Now().Format("15:04:05"),
			stmts:       make(map[string]*preparedStmt),
			portals:     make(map[string]*portalState),
		}
		s.conns[id] = conn
		s.sessions[id] = ss
		stopCh := s.stopCh
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, fmt.Sprintf("PID=%d", pid), func() { _ = conn.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("PostgreSQL 客户端已连接: %s (PID=%d)", "PostgreSQL client connected: %s (PID=%d)"), peer, pid), peer, false)
		s.emitSnapshot()

		s.wg.Add(1)
		go s.handleConn(ss, stopCh)
	}
}

func (s *Server) writeRaw(ss *serverSession, data []byte) error {
	ss.writeMu.Lock()
	_ = ss.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := ss.conn.Write(data)
	_ = ss.conn.SetWriteDeadline(time.Time{})
	ss.writeMu.Unlock()
	return err
}

func (s *Server) sendMsg(ss *serverSession, msg Message, fc, summary string, isErr bool, faultAction string) error {
	wire := msg.Raw
	if faultAction == core.FaultTruncate {
		wire = core.ApplyFrameFault(core.FaultTruncate, wire)
	} else if faultAction == core.FaultCorruptChecksum && len(wire) >= 5 {
		wire = core.ApplyFrameFault(core.FaultCorruptChecksum, wire, 1)
	}
	if err := s.writeRaw(ss, wire); err != nil {
		return err
	}
	s.gov.IncTx(len(wire))
	s.gov.TouchConn(ss.id, 0, len(wire), isErr)
	s.gov.SetLastSummary(summary)
	s.logMsg(core.DirTX, ss.remote, fc, summary, msg, false, isErr)
	return nil
}

func (s *Server) sendError(ss *serverSession, severity, sqlstate, msgText, detail, hint string) error {
	s.sqlErrors.Add(1)
	msg := EncodeErrorResponse(severity, sqlstate, msgText, detail, hint)
	return s.sendMsg(ss, msg, "ERROR",
		fmt.Sprintf("%s [%s]: %s", severity, sqlstate, previewText(msgText, 120)),
		true, "")
}

func (s *Server) sendNotice(ss *serverSession, noticeText string) error {
	msg := EncodeNoticeResponse("NOTICE", "00000", noticeText)
	return s.sendMsg(ss, msg, "NOTICE", "NOTICE: "+previewText(noticeText, 120), false, "")
}

func (s *Server) sendReady(ss *serverSession) error {
	st := TxIdle
	if ss.sql != nil && ss.sql.TxState != 0 {
		st = ss.sql.TxState
	}
	msg := EncodeReadyForQuery(st)
	return s.sendMsg(ss, msg, "ReadyForQuery",
		fmt.Sprintf(core.Tr("ReadyForQuery (%s)", "ReadyForQuery (%s)"), txStatusDesc(st)),
		false, "")
}

func (s *Server) findUser(name string) (PGUser, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.cfg.Users {
		if u.Enabled && u.UserName == name {
			return u, true
		}
	}
	return PGUser{}, false
}

func (s *Server) handleCancelRequest(sp StartupPacket) {
	s.cancelRequests.Add(1)
	s.mu.RLock()
	var target *serverSession
	for _, ss := range s.sessions {
		if ss.pid == sp.PID && bytes.Equal(ss.secretKey[:], sp.SecretKey) {
			target = ss
			break
		}
	}
	s.mu.RUnlock()
	if target != nil {
		if target.cancelActive() {
			s.logSys("CANCEL", fmt.Sprintf(core.Tr("已取消 PID=%d 的在途查询", "Cancelled active query on PID=%d"), sp.PID), target.remote, false)
		}
	}
}

func (s *Server) handleConn(ss *serverSession, stopCh <-chan struct{}) {
	defer s.wg.Done()
	defer func() {
		ss.cancelActive()
		_ = ss.conn.Close()
		s.mu.Lock()
		delete(s.conns, ss.id)
		delete(s.sessions, ss.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(ss.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("PostgreSQL 客户端断开: %s (PID=%d, user=%s)", "PostgreSQL client disconnected: %s (PID=%d, user=%s)"), ss.remote, ss.pid, ss.userName), ss.remote, false)
		s.emitSnapshot()
	}()

	// Stage 1: Startup loop (handles optional SSLRequest / GSSENCRequest before StartupMessage).
	var startup StartupPacket
	for {
		sp, err := ReadStartupPacket(ss.conn)
		if err != nil {
			return
		}
		s.gov.IncRx(len(sp.Raw))
		s.gov.TouchConn(ss.id, len(sp.Raw), 0, false)
		switch sp.Kind {
		case StartupKindSSLRequest:
			s.sslDeclined.Add(1)
			s.logStartup(core.DirRX, ss.remote, "SSLRequest",
				core.Tr("收到 SSLRequest (80877103)", "Received SSLRequest (80877103)"), sp, false)
			if err := s.writeRaw(ss, []byte{'N'}); err != nil {
				return
			}
			s.gov.IncTx(1)
			s.gov.TouchConn(ss.id, 0, 1, false)
			s.logSingleByte(core.DirTX, ss.remote, "SSL_NO",
				core.Tr("回复 'N'（拒绝 SSL，继续明文）", "Replied 'N' (SSL declined; stay plaintext)"), 'N', "SSLRequest")
			continue

		case StartupKindGSSENCRequest:
			s.logStartup(core.DirRX, ss.remote, "GSSENCRequest",
				core.Tr("收到 GSSENCRequest (80877104)", "Received GSSENCRequest (80877104)"), sp, false)
			if err := s.writeRaw(ss, []byte{'N'}); err != nil {
				return
			}
			s.gov.IncTx(1)
			s.gov.TouchConn(ss.id, 0, 1, false)
			s.logSingleByte(core.DirTX, ss.remote, "GSS_NO",
				core.Tr("回复 'N'（拒绝 GSSAPI 加密，继续明文）", "Replied 'N' (GSSAPI encryption declined; stay plaintext)"), 'N', "GSSENCRequest")
			continue

		case StartupKindCancelRequest:
			s.logStartup(core.DirRX, ss.remote, "CancelRequest",
				fmt.Sprintf(core.Tr("收到 CancelRequest (PID=%d)", "Received CancelRequest (PID=%d)"), sp.PID), sp, false)
			s.handleCancelRequest(sp)
			return

		case StartupKindInit:
			startup = sp
		}
		break
	}

	user := strings.TrimSpace(startup.Params["user"])
	dbName := strings.TrimSpace(startup.Params["database"])
	if dbName == "" {
		dbName = user
	}
	if dbName == "" {
		dbName = s.GetConfig().DefaultDatabase
	}
	appName := startup.Params["application_name"]

	s.logStartup(core.DirRX, ss.remote, "StartupMessage",
		fmt.Sprintf(core.Tr("收到 StartupMessage v%d.%d user=%s db=%s", "Received StartupMessage v%d.%d user=%s db=%s"), startup.Code>>16, startup.Code&0xFFFF, user, dbName),
		startup, false)

	if startup.Code>>16 != 3 {
		_ = s.sendError(ss, "FATAL", "0A000", fmt.Sprintf("unsupported frontend protocol %d.%d: server supports 3.0", startup.Code>>16, startup.Code&0xFFFF), "", "")
		return
	}
	if user == "" {
		s.authFail.Add(1)
		_ = s.sendError(ss, "FATAL", "28000", "no PostgreSQL user name specified in startup packet", "", "")
		return
	}

	cfg := s.GetConfig()
	authMode := normalizeAuthMode(cfg.AuthMode)
	s.mu.Lock()
	ss.userName = user
	ss.database = dbName
	ss.appName = appName
	ss.authMode = authMode
	ss.state = "AUTH"
	s.mu.Unlock()

	// Stage 2: Authentication (trust | cleartext | md5).
	switch authMode {
	case AuthModeTrust:
		// Accept immediately without password challenge.
	case AuthModeCleartext:
		if err := s.sendMsg(ss, EncodeAuthCleartext(), "AuthCleartext",
			core.Tr("请求明文口令认证 (AuthCleartext=3)", "Request cleartext password auth (code=3)"), false, ""); err != nil {
			return
		}
		pwMsg, err := ReadMessage(ss.conn)
		if err != nil {
			return
		}
		s.gov.IncRx(len(pwMsg.Raw))
		s.gov.TouchConn(ss.id, len(pwMsg.Raw), 0, false)
		s.logMsg(core.DirRX, ss.remote, "PasswordMessage",
			core.Tr("收到 PasswordMessage（密码已脱敏）", "Received PasswordMessage (password redacted)"),
			pwMsg, true, pwMsg.Type != MsgPassword)
		if pwMsg.Type != MsgPassword {
			s.authFail.Add(1)
			_ = s.sendError(ss, "FATAL", "08P01", "expected password message", "", "")
			return
		}
		u, exists := s.findUser(user)
		got := DecodePasswordPayload(pwMsg.Payload)
		if !exists || got != u.Password {
			s.authFail.Add(1)
			_ = s.sendError(ss, "FATAL", "28P01", fmt.Sprintf("password authentication failed for user %q", user), "", "")
			s.emitSnapshot()
			return
		}

	default: // AuthModeMD5
		var salt [4]byte
		_, _ = rand.Read(salt[:])
		if err := s.sendMsg(ss, EncodeAuthMD5(salt), "AuthMD5",
			core.Tr("请求 MD5 口令认证 (AuthMD5=5)", "Request MD5 password auth (code=5)"), false, ""); err != nil {
			return
		}
		pwMsg, err := ReadMessage(ss.conn)
		if err != nil {
			return
		}
		s.gov.IncRx(len(pwMsg.Raw))
		s.gov.TouchConn(ss.id, len(pwMsg.Raw), 0, false)
		s.logMsg(core.DirRX, ss.remote, "PasswordMessage",
			core.Tr("收到 PasswordMessage MD5（摘要已脱敏）", "Received PasswordMessage MD5 (digest redacted)"),
			pwMsg, true, pwMsg.Type != MsgPassword)
		if pwMsg.Type != MsgPassword {
			s.authFail.Add(1)
			_ = s.sendError(ss, "FATAL", "08P01", "expected password message", "", "")
			return
		}
		u, exists := s.findUser(user)
		got := DecodePasswordPayload(pwMsg.Payload)
		expected := ""
		if exists {
			expected = ComputeMD5Password(user, u.Password, salt)
		}
		if !exists || got != expected {
			s.authFail.Add(1)
			_ = s.sendError(ss, "FATAL", "28P01", fmt.Sprintf("password authentication failed for user %q", user), "", "")
			s.emitSnapshot()
			return
		}
	}

	if !s.db.HasDatabase(dbName) {
		dbName = cfg.DefaultDatabase
	}

	initParams := map[string]string{
		"server_version":              cfg.ServerVersion,
		"server_encoding":             "UTF8",
		"client_encoding":             "UTF8",
		"DateStyle":                   "ISO, MDY",
		"TimeZone":                    cfg.TimeZone,
		"standard_conforming_strings": "on",
		"integer_datetimes":           "on",
		"is_superuser":                "on",
		"session_authorization":       user,
	}
	if appName != "" {
		initParams["application_name"] = appName
	}

	ss.sql = newSessionSQLState(dbName, user, ss.pid, initParams)
	s.mu.Lock()
	ss.database = dbName
	ss.state = "READY"
	s.mu.Unlock()
	s.authOK.Add(1)
	s.gov.SetConnIdentity(ss.id, fmt.Sprintf("%s@%s (PID=%d)", user, dbName, ss.pid))
	s.emitSnapshot()

	if err := s.sendMsg(ss, EncodeAuthOK(), "AuthOK",
		fmt.Sprintf(core.Tr("认证成功 user=%s (%s)", "Authentication OK user=%s (%s)"), user, authMode), false, ""); err != nil {
		return
	}
	for _, k := range []string{"server_version", "server_encoding", "client_encoding", "DateStyle", "TimeZone", "standard_conforming_strings", "integer_datetimes", "is_superuser", "session_authorization", "application_name"} {
		if v, ok := initParams[k]; ok {
			if err := s.sendMsg(ss, EncodeParameterStatus(k, v), "ParameterStatus",
				fmt.Sprintf("ParameterStatus %s=%s", k, v), false, ""); err != nil {
				return
			}
		}
	}
	if err := s.sendMsg(ss, EncodeBackendKeyData(ss.pid, ss.secretKey[:]), "BackendKeyData",
		fmt.Sprintf("BackendKeyData PID=%d", ss.pid), false, ""); err != nil {
		return
	}
	if err := s.sendReady(ss); err != nil {
		return
	}

	// Stage 3: Message loop (read in goroutine so CancelRequest can interrupt delays immediately).
	msgCh := make(chan Message, 16)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		defer close(msgCh)
		for {
			m, err := ReadMessage(ss.conn)
			if err != nil {
				return
			}
			select {
			case msgCh <- m:
			case <-stopCh:
				return
			}
		}
	}()
	defer func() {
		_ = ss.conn.Close()
		<-readDone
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

type policyResult uint8

const (
	policyProceed policyResult = iota
	policySilentDrop
	policyHandledErr
	policyClose
)

func (s *Server) sleepCtx(ctx context.Context, stopCh <-chan struct{}, d time.Duration) bool {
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

func (s *Server) applyPolicy(ctx context.Context, stopCh <-chan struct{}, ss *serverSession, op, target string) (res policyResult, faultAction string, cancelled bool) {
	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		_ = s.sendError(ss, "ERROR", "0A000", fmt.Sprintf("operation %q is disabled by server policy", op), "", "")
		return policyHandledErr, "", false
	}
	if gd := s.gov.ResponseDelay(); gd > 0 {
		if !s.sleepCtx(ctx, stopCh, gd) {
			return policySilentDrop, "", ctx.Err() != nil
		}
	}
	outcome, matched := s.gov.MatchFault(op, target)
	if !matched {
		return policyProceed, "", false
	}
	s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常规则 %s: op=%s action=%s", "Fault rule %s matched: op=%s action=%s"), outcome.RuleID, op, outcome.Action), ss.remote, true)
	switch outcome.Action {
	case core.FaultDrop:
		s.gov.IncDropped()
		return policySilentDrop, "", false
	case core.FaultDisconnect:
		return policyClose, "", false
	case core.FaultDelay:
		if !s.sleepCtx(ctx, stopCh, outcome.Delay) {
			return policySilentDrop, "", ctx.Err() != nil
		}
		return policyProceed, "", false
	case core.FaultTruncate, core.FaultCorruptChecksum:
		return policyProceed, outcome.Action, false
	case core.FaultErrorCode:
		code := strings.TrimSpace(outcome.ErrorCode)
		if code == "" {
			code = "XX000"
		}
		msgText := outcome.Note
		if msgText == "" {
			msgText = fmt.Sprintf("Injected fault error [%s] on %s (rule %s)", code, op, outcome.RuleID)
		}
		_ = s.sendError(ss, "ERROR", code, msgText, "", "")
		return policyHandledErr, "", false
	default:
		return policyProceed, "", false
	}
}

func (s *Server) dispatchMessage(baseCtx context.Context, stopCh <-chan struct{}, ss *serverSession, msg Message) bool {
	s.gov.IncRx(len(msg.Raw))
	s.gov.TouchConn(ss.id, len(msg.Raw), 0, false)

	// Extended query error recovery: discard everything until Sync ('S').
	if ss.syncDiscard && msg.Type != MsgSync && msg.Type != MsgTerminate {
		s.logMsg(core.DirRX, ss.remote, frontendTypeName(msg.Type),
			core.Tr("错误恢复期跳过消息（等待 Sync）", "Skipping message in extended-query error recovery (awaiting Sync)"),
			msg, true, false)
		return true
	}

	switch msg.Type {
	case MsgTerminate:
		s.logMsg(core.DirRX, ss.remote, "Terminate",
			core.Tr("收到 Terminate ('X')，优雅关闭会话", "Received Terminate ('X'); closing session"),
			msg, true, false)
		return false

	case MsgFlush:
		s.logMsg(core.DirRX, ss.remote, "Flush", "Flush ('H')", msg, true, false)
		return true

	case MsgSync:
		s.logMsg(core.DirRX, ss.remote, "Sync",
			core.Tr("收到 Sync ('S')", "Received Sync ('S')"), msg, true, false)
		ss.syncDiscard = false
		return s.sendReady(ss) == nil

	case MsgQuery:
		s.simpleQueries.Add(1)
		sqlText, _, _ := DecodeCString(msg.Payload)
		s.logMsg(core.DirRX, ss.remote, "Query",
			fmt.Sprintf("Query: %s", previewText(sqlText, 120)), msg, true, false)
		qCtx, done := ss.beginCancelable(baseCtx)
		defer done()
		pol, faultAct, cancelled := s.applyPolicy(qCtx, stopCh, ss, "QUERY", sqlText)
		if cancelled {
			_ = s.sendError(ss, "ERROR", "57014", "canceling statement due to user request", "", "")
			return s.sendReady(ss) == nil
		}
		if pol == policyClose {
			return false
		}
		if pol == policyHandledErr {
			return s.sendReady(ss) == nil
		}
		if pol == policySilentDrop {
			return true
		}
		return s.handleSimpleQuery(ss, sqlText, faultAct)

	case MsgParse:
		s.extendedQueries.Add(1)
		p, err := DecodeParse(msg.Payload)
		s.logMsg(core.DirRX, ss.remote, "Parse",
			fmt.Sprintf("Parse stmt=%q: %s", p.StmtName, previewText(p.Query, 100)), msg, true, err != nil)
		if err != nil {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", "08P01", err.Error(), "", "")
			return true
		}
		pol, faultAct, _ := s.applyPolicy(baseCtx, stopCh, ss, "PARSE", p.Query)
		if pol == policyClose {
			return false
		}
		if pol == policyHandledErr || pol == policySilentDrop {
			ss.syncDiscard = true
			return true
		}
		if len(splitStatements(p.Query)) > 1 {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", "42601", "cannot insert multiple commands into a prepared statement", "", "")
			return true
		}
		if p.StmtName != "" {
			if _, exists := ss.stmts[p.StmtName]; exists {
				ss.syncDiscard = true
				_ = s.sendError(ss, "ERROR", "42P05", fmt.Sprintf("prepared statement %q already exists", p.StmtName), "", "")
				return true
			}
		}
		ss.stmts[p.StmtName] = &preparedStmt{
			name:      p.StmtName,
			query:     p.Query,
			paramOIDs: append([]uint32(nil), p.ParamOIDs...),
		}
		return s.sendMsg(ss, EncodeParseComplete(), "ParseComplete", "ParseComplete ('1')", false, faultAct) == nil

	case MsgBind:
		b, err := DecodeBind(msg.Payload)
		s.logMsg(core.DirRX, ss.remote, "Bind",
			fmt.Sprintf("Bind portal=%q stmt=%q (%d params)", b.PortalName, b.StmtName, len(b.Params)), msg, true, err != nil)
		if err != nil {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", "08P01", err.Error(), "", "")
			return true
		}
		stmt, ok := ss.stmts[b.StmtName]
		if !ok {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", "26000", fmt.Sprintf("prepared statement %q does not exist", b.StmtName), "", "")
			return true
		}
		if b.PortalName != "" {
			if _, exists := ss.portals[b.PortalName]; exists {
				ss.syncDiscard = true
				_ = s.sendError(ss, "ERROR", "42P03", fmt.Sprintf("cursor %q already exists", b.PortalName), "", "")
				return true
			}
		}
		pol, faultAct, _ := s.applyPolicy(baseCtx, stopCh, ss, "BIND", stmt.query)
		if pol == policyClose {
			return false
		}
		if pol == policyHandledErr || pol == policySilentDrop {
			ss.syncDiscard = true
			return true
		}
		ss.portals[b.PortalName] = &portalState{
			name:       b.PortalName,
			stmtName:   b.StmtName,
			query:      stmt.query,
			paramOIDs:  append([]uint32(nil), stmt.paramOIDs...),
			params:     append([]BindParam(nil), b.Params...),
			resultFmts: append([]int16(nil), b.ResultFmts...),
		}
		return s.sendMsg(ss, EncodeBindComplete(), "BindComplete", "BindComplete ('2')", false, faultAct) == nil

	case MsgDescribe:
		d, err := DecodeDescribe(msg.Payload)
		s.logMsg(core.DirRX, ss.remote, "Describe",
			fmt.Sprintf("Describe %c %q", d.Target, d.Name), msg, true, err != nil)
		if err != nil {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", "08P01", err.Error(), "", "")
			return true
		}
		if d.Target == 'S' {
			stmt, ok := ss.stmts[d.Name]
			if !ok {
				ss.syncDiscard = true
				_ = s.sendError(ss, "ERROR", "26000", fmt.Sprintf("prepared statement %q does not exist", d.Name), "", "")
				return true
			}
			cols, inferredOIDs, hasRows, sqlState, errMsg := s.db.DescribeStatement(ss.sql, stmt.query)
			if errMsg != "" {
				ss.syncDiscard = true
				_ = s.sendError(ss, "ERROR", sqlState, errMsg, "", "")
				return true
			}
			oids := stmt.paramOIDs
			if len(oids) < len(inferredOIDs) {
				merged := make([]uint32, len(inferredOIDs))
				copy(merged, inferredOIDs)
				copy(merged, oids)
				oids = merged
			}
			if err := s.sendMsg(ss, EncodeParameterDescription(oids), "ParameterDescription",
				fmt.Sprintf("ParameterDescription (%d params)", len(oids)), false, ""); err != nil {
				return false
			}
			if hasRows && len(cols) > 0 {
				return s.sendMsg(ss, EncodeRowDescription(cols), "RowDescription",
					fmt.Sprintf("RowDescription (%d cols)", len(cols)), false, "") == nil
			}
			return s.sendMsg(ss, EncodeNoData(), "NoData", "NoData ('n')", false, "") == nil
		}
		portal, ok := ss.portals[d.Name]
		if !ok {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", "34000", fmt.Sprintf("portal %q does not exist", d.Name), "", "")
			return true
		}
		resolved := substituteParams(portal.query, portal.params, portal.paramOIDs)
		cols, _, hasRows, sqlState, errMsg := s.db.DescribeStatement(ss.sql, resolved)
		if errMsg != "" {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", sqlState, errMsg, "", "")
			return true
		}
		if hasRows && len(cols) > 0 {
			for i := range cols {
				cols[i].FormatCode = pickResultFormat(portal.resultFmts, i)
			}
			return s.sendMsg(ss, EncodeRowDescription(cols), "RowDescription",
				fmt.Sprintf("RowDescription (%d cols)", len(cols)), false, "") == nil
		}
		return s.sendMsg(ss, EncodeNoData(), "NoData", "NoData ('n')", false, "") == nil

	case MsgExecute:
		ex, err := DecodeExecute(msg.Payload)
		s.logMsg(core.DirRX, ss.remote, "Execute",
			fmt.Sprintf("Execute portal=%q maxRows=%d", ex.PortalName, ex.MaxRows), msg, true, err != nil)
		if err != nil {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", "08P01", err.Error(), "", "")
			return true
		}
		portal, ok := ss.portals[ex.PortalName]
		if !ok {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", "34000", fmt.Sprintf("portal %q does not exist", ex.PortalName), "", "")
			return true
		}
		qCtx, done := ss.beginCancelable(baseCtx)
		defer done()
		pol, faultAct, cancelled := s.applyPolicy(qCtx, stopCh, ss, "EXECUTE", portal.query)
		if cancelled {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", "57014", "canceling statement due to user request", "", "")
			return true
		}
		if pol == policyClose {
			return false
		}
		if pol == policyHandledErr || pol == policySilentDrop {
			ss.syncDiscard = true
			return true
		}
		return s.handleExecutePortal(ss, portal, ex.MaxRows, faultAct)

	case MsgClose:
		cl, err := DecodeClose(msg.Payload)
		s.logMsg(core.DirRX, ss.remote, "Close",
			fmt.Sprintf("Close %c %q", cl.Target, cl.Name), msg, true, err != nil)
		if err != nil {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", "08P01", err.Error(), "", "")
			return true
		}
		if cl.Target == 'S' {
			delete(ss.stmts, cl.Name)
			for pn, pt := range ss.portals {
				if pt.stmtName == cl.Name {
					delete(ss.portals, pn)
				}
			}
		} else {
			delete(ss.portals, cl.Name)
		}
		return s.sendMsg(ss, EncodeCloseComplete(), "CloseComplete", "CloseComplete ('3')", false, "") == nil

	default:
		s.logMsg(core.DirRX, ss.remote, frontendTypeName(msg.Type),
			fmt.Sprintf(core.Tr("收到未支持的消息类型 %q", "Unsupported frontend message type %q"), msg.Type), msg, true, true)
		_ = s.sendError(ss, "ERROR", "0A000", fmt.Sprintf("unsupported message type %q", msg.Type), "", "")
		return true
	}
}

func pickResultFormat(fmts []int16, colIdx int) int16 {
	if len(fmts) == 1 {
		return fmts[0]
	}
	if colIdx < len(fmts) {
		return fmts[colIdx]
	}
	return FormatText
}

func (s *Server) handleSimpleQuery(ss *serverSession, sqlText, faultAct string) bool {
	// Per PG §54.2.3, simple Query destroys unnamed prepared statement/portal.
	delete(ss.stmts, "")
	delete(ss.portals, "")

	stmts := splitStatements(sqlText)
	if len(stmts) == 0 {
		if err := s.sendMsg(ss, EncodeEmptyQuery(), "EmptyQuery", "EmptyQueryResponse ('I')", false, faultAct); err != nil {
			return false
		}
		return s.sendReady(ss) == nil
	}

	// Track implicit transaction snapshot for multi-statement Simple Query rollback on error.
	var implicitSnap map[string]map[string]*pgTable
	if len(stmts) > 1 && ss.sql.TxState == TxIdle {
		s.db.mu.RLock()
		implicitSnap = cloneDBs(s.db.dbs)
		s.db.mu.RUnlock()
	}

	for _, stmt := range stmts {
		res := s.db.Execute(ss.sql, stmt)
		if res.NoticeMsg != "" {
			if err := s.sendNotice(ss, res.NoticeMsg); err != nil {
				return false
			}
		}
		if res.ErrMsg != "" {
			if implicitSnap != nil && ss.sql.TxState == TxIdle {
				s.db.mu.Lock()
				s.db.dbs = implicitSnap
				s.db.mu.Unlock()
			}
			_ = s.sendError(ss, "ERROR", res.SQLState, res.ErrMsg, res.ErrDetail, res.ErrHint)
			break
		}
		for k, v := range res.ParamChange {
			if err := s.sendMsg(ss, EncodeParameterStatus(k, v), "ParameterStatus",
				fmt.Sprintf("ParameterStatus %s=%s", k, v), false, ""); err != nil {
				return false
			}
		}
		if len(res.Columns) > 0 {
			if err := s.sendMsg(ss, EncodeRowDescription(res.Columns), "RowDescription",
				fmt.Sprintf("RowDescription (%d cols)", len(res.Columns)), false, faultAct); err != nil {
				return false
			}
			for _, row := range res.Rows {
				cells := make([]DataRowCell, len(res.Columns))
				for ci, col := range res.Columns {
					var val any
					if ci < len(row) {
						val = row[ci]
					}
					cells[ci] = encodeCellBytes(val, col.TypeOID, FormatText)
				}
				if err := s.sendMsg(ss, EncodeDataRow(cells), "DataRow",
					fmt.Sprintf("DataRow (%d cols)", len(cells)), false, ""); err != nil {
					return false
				}
			}
		}
		if err := s.sendMsg(ss, EncodeCommandComplete(res.Tag), "CommandComplete",
			fmt.Sprintf("CommandComplete: %s", res.Tag), false, ""); err != nil {
			return false
		}
	}
	s.emitSnapshot()
	return s.sendReady(ss) == nil
}

func (s *Server) handleExecutePortal(ss *serverSession, portal *portalState, maxRows int32, faultAct string) bool {
	if !portal.executed {
		resolved := substituteParams(portal.query, portal.params, portal.paramOIDs)
		res := s.db.Execute(ss.sql, resolved)
		if res.NoticeMsg != "" {
			if err := s.sendNotice(ss, res.NoticeMsg); err != nil {
				return false
			}
		}
		if res.ErrMsg != "" {
			ss.syncDiscard = true
			_ = s.sendError(ss, "ERROR", res.SQLState, res.ErrMsg, res.ErrDetail, res.ErrHint)
			return true
		}
		for k, v := range res.ParamChange {
			if err := s.sendMsg(ss, EncodeParameterStatus(k, v), "ParameterStatus",
				fmt.Sprintf("ParameterStatus %s=%s", k, v), false, ""); err != nil {
				return false
			}
		}
		portal.executed = true
		portal.cols = res.Columns
		portal.rows = res.Rows
		portal.cursor = 0
		portal.tag = res.Tag
		portal.emptyQuery = res.EmptyQuery
		s.emitSnapshot()
	}

	if portal.emptyQuery {
		return s.sendMsg(ss, EncodeEmptyQuery(), "EmptyQuery", "EmptyQueryResponse ('I')", false, faultAct) == nil
	}

	if len(portal.cols) > 0 {
		sent := int32(0)
		for portal.cursor < len(portal.rows) {
			if maxRows > 0 && sent >= maxRows {
				return s.sendMsg(ss, EncodePortalSuspended(), "PortalSuspended", "PortalSuspended ('s')", false, "") == nil
			}
			row := portal.rows[portal.cursor]
			portal.cursor++
			sent++
			cells := make([]DataRowCell, len(portal.cols))
			for ci, col := range portal.cols {
				var val any
				if ci < len(row) {
					val = row[ci]
				}
				fmtCode := pickResultFormat(portal.resultFmts, ci)
				cells[ci] = encodeCellBytes(val, col.TypeOID, fmtCode)
			}
			if err := s.sendMsg(ss, EncodeDataRow(cells), "DataRow",
				fmt.Sprintf("DataRow (%d cols)", len(cells)), false, ""); err != nil {
				return false
			}
		}
	}

	return s.sendMsg(ss, EncodeCommandComplete(portal.tag), "CommandComplete",
		fmt.Sprintf("CommandComplete: %s", portal.tag), false, faultAct) == nil
}
