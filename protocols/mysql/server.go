package mysql

import (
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

// ServerStats extends core.ServerGovStats with MySQL protocol counters.
type ServerStats struct {
	core.ServerGovStats
	LoginOK    uint64 `json:"loginOk"`
	LoginFail  uint64 `json:"loginFail"`
	Queries    uint64 `json:"queries"`
	Pings      uint64 `json:"pings"`
	InitDBs    uint64 `json:"initDbs"`
	StmtsExec  uint64 `json:"stmtsExec"`
	MySQLErrs  uint64 `json:"mysqlErrors"`
}

// SessionInfo exposes an active MySQL client session (JSON-safe, zero raw []byte).
type SessionInfo struct {
	ID           string `json:"id"`
	ConnectionID uint32 `json:"connectionId"`
	Remote       string `json:"remote"`
	User         string `json:"user"`
	Database     string `json:"database"`
	AuthPlugin   string `json:"authPlugin"`
	DeprecateEOF bool   `json:"deprecateEOF"`
	Autocommit   bool   `json:"autocommit"`
	InTrans      bool   `json:"inTrans"`
	State        string `json:"state"`
	ConnectedAt  string `json:"connectedAt"`
	StmtCount    int    `json:"stmtCount"`
}

type preparedStmt struct {
	id          uint32
	sql         string
	paramCount  int
	cols        []ColumnDef
	cachedTypes []StmtParam
}

type serverSession struct {
	id           string
	connID       uint32
	conn         net.Conn
	remote       string
	user         string
	database     string
	authPlugin   string
	clientCaps   uint32
	deprecateEOF bool
	autocommit   bool
	inTrans      bool
	txSnapshot   dbSnapshot
	state        string
	connectedAt  string
	seqID        byte
	stmts        map[uint32]*preparedStmt
	nextStmtID   uint32

	writeMu sync.Mutex
}

func (ss *serverSession) statusFlags() uint16 {
	var st uint16
	if ss.inTrans {
		st |= StatusInTrans
	}
	if ss.autocommit {
		st |= StatusAutocommit
	}
	return st
}

// Server is a pure-Go plaintext TCP MySQL Wire Protocol v10 simulator.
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

	nextConnID atomic.Uint32
	nextKeyID  atomic.Uint64

	loginOK   atomic.Uint64
	loginFail atomic.Uint64
	queries   atomic.Uint64
	pings     atomic.Uint64
	initDBs   atomic.Uint64
	stmtsExec atomic.Uint64
	mysqlErrs atomic.Uint64
}

// NewServer constructs a MySQL v10 simulator initialized with default config and seeded demo DB.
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
	return s
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]MySQLUser(nil), s.cfg.Users...)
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
	s.loginOK.Store(0)
	s.loginFail.Store(0)
	s.queries.Store(0)
	s.pings.Store(0)
	s.initDBs.Store(0)
	s.stmtsExec.Store(0)
	s.mysqlErrs.Store(0)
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
			ConnectionID: ss.connID,
			Remote:       ss.remote,
			User:         ss.user,
			Database:     ss.database,
			AuthPlugin:   ss.authPlugin,
			DeprecateEOF: ss.deprecateEOF,
			Autocommit:   ss.autocommit,
			InTrans:      ss.inTrans,
			State:        ss.state,
			ConnectedAt:  ss.connectedAt,
			StmtCount:    len(ss.stmts),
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

func (s *Server) UpsertUser(u MySQLUser) error {
	u.UserName = strings.TrimSpace(u.UserName)
	if u.UserName == "" {
		return errors.New(core.Tr("用户名不能为空", "Username cannot be empty"))
	}
	if strings.TrimSpace(u.Host) == "" {
		u.Host = "%"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.cfg.Users {
		if s.cfg.Users[i].UserName == u.UserName {
			if u.Password == "" && !s.cfg.AllowEmptyPassword {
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
	target := strings.TrimSpace(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.cfg.Users[:0]
	for _, u := range s.cfg.Users {
		if u.UserName != target {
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
			Queries:        s.queries.Load(),
			Pings:          s.pings.Load(),
			InitDBs:        s.initDBs.Load(),
			StmtsExec:      s.stmtsExec.Load(),
			MySQLErrs:      s.mysqlErrs.Load(),
		},
		"conns":    conns,
		"sessions": s.ListSessions(),
		"tables":   s.db.ListTables(),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("mysql:data", s.SnapshotMap())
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

func (s *Server) logPkt(dir core.Direction, peer, fc, summary string, pkt Packet, kind PacketKind, opt DescribeOptions, isErr bool) {
	if s.host == nil {
		return
	}
	rawHex, _ := MaskPacketForLog(pkt, kind)
	fields := DescribePacket(pkt, kind, opt)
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

// Start begins listening on plaintext TCP for MySQL Wire Protocol v10 clients.
func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("MySQL 服务端已在运行中", "MySQL server is already running"))
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("启动 MySQL 监听失败 (%s): %w", "Failed to listen MySQL (%s): %w"), addr, err)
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

	s.logSys("START", fmt.Sprintf(core.Tr("MySQL (Wire v10) 已启动，监听 %s（纯明文，无 CLIENT_SSL）", "MySQL (Wire v10) started on %s (plaintext, no CLIENT_SSL)"), listenAddr), "", false)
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
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("MySQL (Wire v10) 服务端已停止", "MySQL (Wire v10) server stopped"), "", false)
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
		id := fmt.Sprintf("mysql-%d", s.nextKeyID.Add(1))
		connID := s.nextConnID.Add(1)
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		ss := &serverSession{
			id:          id,
			connID:      connID,
			conn:        conn,
			remote:      peer,
			authPlugin:  DefaultAuthPlugin,
			autocommit:  true,
			state:       "HANDSHAKE",
			connectedAt: time.Now().Format("15:04:05"),
			stmts:       make(map[uint32]*preparedStmt),
		}
		s.conns[id] = conn
		s.sessions[id] = ss
		stopCh := s.stopCh
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, fmt.Sprintf("id=%d", connID), func() { _ = conn.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("MySQL 客户端已连接: %s (connID=%d)", "MySQL client connected: %s (connID=%d)"), peer, connID), peer, false)
		s.emitSnapshot()

		s.wg.Add(1)
		go s.handleConn(ss, stopCh)
	}
}

func (s *Server) writePkt(ss *serverSession, payload []byte, fc, summary string, kind PacketKind, opt DescribeOptions, isErr bool, faultAction string) error {
	pkt, next := MakePacket(ss.seqID, payload)
	ss.seqID = next
	wire := pkt.Raw
	if faultAction == core.FaultTruncate {
		wire = core.ApplyFrameFault(core.FaultTruncate, wire)
	} else if faultAction == core.FaultCorruptChecksum {
		wire = core.ApplyFrameFault(core.FaultCorruptChecksum, wire)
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
	s.logPkt(core.DirTX, ss.remote, fc, summary, pkt, kind, opt, isErr)
	return nil
}

func (s *Server) sendOK(ss *serverSession, affected, lastID uint64, info, faultAction string) error {
	pl := EncodeOKPacket(OKPacket{
		Header:       PktOK,
		AffectedRows: affected,
		LastInsertID: lastID,
		StatusFlags:  ss.statusFlags(),
		Warnings:     0,
		Info:         info,
	})
	sum := fmt.Sprintf(core.Tr("OK (影响=%d, insertID=%d, 状态=%s)", "OK (affected=%d, insertID=%d, status=%s)"), affected, lastID, formatStatusFlags(ss.statusFlags()))
	if info != "" {
		sum = info
	}
	return s.writePkt(ss, pl, "OK", sum, KindOK, DescribeOptions{}, false, faultAction)
}

func (s *Server) sendERR(ss *serverSession, code uint16, sqlState, msg string) error {
	s.mysqlErrs.Add(1)
	pl := EncodeERRPacket(code, sqlState, msg)
	sum := fmt.Sprintf("ERR #%d (%s): %s", code, sqlState, previewText(msg, 120))
	return s.writePkt(ss, pl, "ERR", sum, KindERR, DescribeOptions{}, true, "")
}

func (s *Server) sendEOF(ss *serverSession, faultAction string) error {
	pl := EncodeEOFPacket(0, ss.statusFlags())
	return s.writePkt(ss, pl, "EOF", fmt.Sprintf("EOF (%s)", formatStatusFlags(ss.statusFlags())), KindEOF, DescribeOptions{}, false, faultAction)
}

func (s *Server) authenticate(user string, authResp []byte, salt []byte) (bool, string) {
	s.mu.RLock()
	cfg := s.cfg
	users := append([]MySQLUser(nil), s.cfg.Users...)
	s.mu.RUnlock()

	if cfg.TrustAuth {
		if user == "" {
			user = "guest"
		}
		return true, user
	}
	for _, u := range users {
		if !u.Enabled {
			continue
		}
		if u.UserName != user {
			continue
		}
		if u.Password == "" || (cfg.AllowEmptyPassword && len(authResp) == 0) {
			return true, u.UserName
		}
		if VerifyNativePassword(salt, u.Password, authResp) {
			return true, u.UserName
		}
		return false, user
	}
	return false, user
}

func (s *Server) handleConn(ss *serverSession, stopCh <-chan struct{}) {
	defer func() {
		_ = ss.conn.Close()
		s.mu.Lock()
		delete(s.conns, ss.id)
		delete(s.sessions, ss.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(ss.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("MySQL 客户端断开: %s (connID=%d, user=%s)", "MySQL client disconnected: %s (connID=%d, user=%s)"), ss.remote, ss.connID, ss.user), ss.remote, false)
		s.emitSnapshot()
		s.wg.Done()
	}()

	cfg := s.GetConfig()
	salt := GenerateSalt()
	serverCaps := DefaultServerCapabilities(cfg.DeprecateEOF)

	// 1. Send HandshakeV10 (seqID=0)
	hs := HandshakeV10{
		ProtocolVersion: ProtocolVersionV10,
		ServerVersion:   cfg.ServerVersion,
		ConnectionID:    ss.connID,
		AuthPluginData:  salt,
		CapabilityFlags: serverCaps,
		CharacterSet:    byte(cfg.CharsetID),
		StatusFlags:     ss.statusFlags(),
		AuthPluginName:  DefaultAuthPlugin,
	}
	if err := s.writePkt(ss, EncodeHandshakeV10(hs), "HandshakeV10",
		fmt.Sprintf(core.Tr("发送 HandshakeV10 (%s, connID=%d, %s)", "Sent HandshakeV10 (%s, connID=%d, %s)"), cfg.ServerVersion, ss.connID, DefaultAuthPlugin),
		KindHandshakeV10, DescribeOptions{}, false, ""); err != nil {
		return
	}

	// 2. Read HandshakeResponse41
	pkt, err := ReadPacket(ss.conn)
	if err != nil {
		return
	}
	ss.seqID = pkt.SeqID + 1
	s.gov.IncRx(len(pkt.Raw))
	s.gov.TouchConn(ss.id, len(pkt.Raw), 0, false)

	resp, err := DecodeHandshakeResponse41(pkt.Payload)
	if err != nil {
		s.logPkt(core.DirRX, ss.remote, "HandshakeResp41", err.Error(), pkt, KindHandshakeResponse41, DescribeOptions{}, true)
		_ = s.sendERR(ss, ErrParseError, "08S01", err.Error())
		return
	}
	s.logPkt(core.DirRX, ss.remote, "HandshakeResp41",
		fmt.Sprintf(core.Tr("收到登录请求 user=%s db=%s (密码响应已脱敏)", "Received login user=%s db=%s (auth redacted)"), resp.User, resp.Database),
		pkt, KindHandshakeResponse41, DescribeOptions{}, false)

	if resp.CapabilityFlags&CapProtocol41 == 0 {
		s.loginFail.Add(1)
		_ = s.sendERR(ss, ErrAccessDenied, "08004", "CLIENT_PROTOCOL_41 is required")
		return
	}

	ss.clientCaps = resp.CapabilityFlags
	ss.deprecateEOF = cfg.DeprecateEOF && (resp.CapabilityFlags&CapDeprecateEOF != 0)
	authResp := resp.AuthResponse
	authSalt := salt[:]

	// Optional AuthSwitchRequest (0xFE) when forced or plugin mismatch.
	if cfg.ForceAuthSwitch || (resp.AuthPluginName != "" && resp.AuthPluginName != DefaultAuthPlugin) {
		newSalt := GenerateSalt()
		authSalt = newSalt[:]
		if err := s.writePkt(ss, EncodeAuthSwitchRequest(DefaultAuthPlugin, newSalt), "AuthSwitchReq",
			fmt.Sprintf(core.Tr("发送 AuthSwitchRequest -> %s", "Sent AuthSwitchRequest -> %s"), DefaultAuthPlugin),
			KindAuthSwitchRequest, DescribeOptions{}, false, ""); err != nil {
			return
		}
		swPkt, rerr := ReadPacket(ss.conn)
		if rerr != nil {
			return
		}
		ss.seqID = swPkt.SeqID + 1
		s.gov.IncRx(len(swPkt.Raw))
		s.gov.TouchConn(ss.id, len(swPkt.Raw), 0, false)
		s.logPkt(core.DirRX, ss.remote, "AuthSwitchResp",
			core.Tr("收到 AuthSwitchResponse (已脱敏)", "Received AuthSwitchResponse (redacted)"),
			swPkt, KindAuthSwitchResponse, DescribeOptions{}, false)
		authResp = swPkt.Payload
	}

	ok, authUser := s.authenticate(resp.User, authResp, authSalt)
	if !ok {
		s.loginFail.Add(1)
		_ = s.sendERR(ss, ErrAccessDenied, "28000", fmt.Sprintf("Access denied for user '%s'@'%s' (using password: %s)", resp.User, hostOnly(ss.remote), yesNo(len(authResp) > 0)))
		s.emitSnapshot()
		return
	}

	initDB := strings.TrimSpace(resp.Database)
	if initDB != "" && !s.db.HasDatabase(initDB) {
		s.loginFail.Add(1)
		_ = s.sendERR(ss, ErrBadDB, "42000", fmt.Sprintf("Unknown database '%s'", initDB))
		s.emitSnapshot()
		return
	}
	if initDB == "" && s.db.HasDatabase(cfg.DefaultDatabase) {
		initDB = cfg.DefaultDatabase
	}

	s.mu.Lock()
	ss.user = authUser
	ss.database = initDB
	ss.state = "READY"
	s.mu.Unlock()
	s.gov.SetConnIdentity(ss.id, fmt.Sprintf("%s@%s (id=%d)", authUser, initDB, ss.connID))
	s.loginOK.Add(1)
	s.emitSnapshot()

	if err := s.sendOK(ss, 0, 0, "", ""); err != nil {
		return
	}

	// 3. Command loop
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		cpkt, err := ReadPacket(ss.conn)
		if err != nil {
			return
		}
		ss.seqID = cpkt.SeqID + 1
		s.gov.IncRx(len(cpkt.Raw))
		s.gov.TouchConn(ss.id, len(cpkt.Raw), 0, false)
		if len(cpkt.Payload) == 0 {
			s.logPkt(core.DirRX, ss.remote, "EMPTY", core.Tr("收到空命令包", "Received empty command packet"), cpkt, KindRaw, DescribeOptions{}, true)
			continue
		}
		if !s.dispatchCommand(stopCh, ss, cpkt) {
			return
		}
	}
}

func yesNo(b bool) string {
	if b {
		return "YES"
	}
	return "NO"
}

type policyAction uint8

const (
	policyProceed policyAction = iota
	policyDrop
	policyClose
)

func (s *Server) sleepCancelable(stopCh <-chan struct{}, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-stopCh:
		return false
	}
}

func (s *Server) applyPolicy(stopCh <-chan struct{}, ss *serverSession, op, target string) (policyAction, string) {
	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		_ = s.sendERR(ss, ErrUnknownCommand, "08S01", fmt.Sprintf("Command '%s' is disabled by server policy", op))
		return policyDrop, ""
	}
	if gd := s.gov.ResponseDelay(); gd > 0 {
		if !s.sleepCancelable(stopCh, gd) {
			return policyClose, ""
		}
	}
	outcome, matched := s.gov.MatchFault(op, target)
	if !matched {
		return policyProceed, ""
	}
	s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常规则 %s: op=%s action=%s", "Fault rule %s matched: op=%s action=%s"), outcome.RuleID, op, outcome.Action), ss.remote, true)
	switch outcome.Action {
	case core.FaultDrop:
		s.gov.IncDropped()
		return policyDrop, ""
	case core.FaultDisconnect:
		return policyClose, ""
	case core.FaultDelay:
		if !s.sleepCancelable(stopCh, outcome.Delay) {
			return policyClose, ""
		}
		return policyProceed, ""
	case core.FaultTruncate, core.FaultCorruptChecksum:
		return policyProceed, outcome.Action
	case core.FaultErrorCode:
		code := ErrLockWait
		if n, err := strconv.Atoi(strings.TrimSpace(outcome.ErrorCode)); err == nil && n > 0 && n <= 65535 {
			code = uint16(n)
		}
		msg := fmt.Sprintf("Injected MySQL fault #%d on %s (rule %s)", code, op, outcome.RuleID)
		if outcome.Note != "" {
			msg = outcome.Note
		}
		_ = s.sendERR(ss, code, "HY000", msg)
		return policyDrop, ""
	default:
		return policyProceed, ""
	}
}

func (s *Server) dispatchCommand(stopCh <-chan struct{}, ss *serverSession, pkt Packet) bool {
	cmd := pkt.Payload[0]
	arg := pkt.Payload[1:]
	op := commandName(cmd)

	switch cmd {
	case ComQuit:
		s.logPkt(core.DirRX, ss.remote, op, core.Tr("收到 COM_QUIT，关闭会话", "Received COM_QUIT, closing session"), pkt, KindCommand, DescribeOptions{}, false)
		return false

	case ComPing:
		s.pings.Add(1)
		s.logPkt(core.DirRX, ss.remote, op, "COM_PING", pkt, KindCommand, DescribeOptions{}, false)
		act, faultAct := s.applyPolicy(stopCh, ss, op, ss.remote)
		if act == policyClose {
			return false
		}
		if act == policyDrop {
			return true
		}
		return s.sendOK(ss, 0, 0, "", faultAct) == nil

	case ComInitDB:
		s.initDBs.Add(1)
		dbName := strings.TrimSpace(string(arg))
		s.logPkt(core.DirRX, ss.remote, op, fmt.Sprintf("COM_INIT_DB: %s", dbName), pkt, KindCommand, DescribeOptions{}, false)
		act, faultAct := s.applyPolicy(stopCh, ss, op, dbName)
		if act == policyClose {
			return false
		}
		if act == policyDrop {
			return true
		}
		if !s.db.HasDatabase(dbName) {
			return s.sendERR(ss, ErrBadDB, "42000", fmt.Sprintf("Unknown database '%s'", dbName)) == nil
		}
		s.mu.Lock()
		ss.database = strings.ToLower(dbName)
		s.mu.Unlock()
		s.gov.SetConnIdentity(ss.id, fmt.Sprintf("%s@%s (id=%d)", ss.user, ss.database, ss.connID))
		s.emitSnapshot()
		return s.sendOK(ss, 0, 0, "Database changed", faultAct) == nil

	case ComQuery:
		s.queries.Add(1)
		sqlText := string(arg)
		s.logPkt(core.DirRX, ss.remote, op, fmt.Sprintf("COM_QUERY: %s", previewText(sqlText, 120)), pkt, KindCommand, DescribeOptions{}, false)
		act, faultAct := s.applyPolicy(stopCh, ss, op, sqlText)
		if act == policyClose {
			return false
		}
		if act == policyDrop {
			return true
		}
		res := s.execSQLForSession(ss, sqlText)
		return s.sendSQLResult(ss, res, false, faultAct)

	case ComStmtPrepare:
		sqlText := string(arg)
		s.logPkt(core.DirRX, ss.remote, op, fmt.Sprintf("COM_STMT_PREPARE: %s", previewText(sqlText, 120)), pkt, KindCommand, DescribeOptions{}, false)
		act, faultAct := s.applyPolicy(stopCh, ss, op, sqlText)
		if act == policyClose {
			return false
		}
		if act == policyDrop {
			return true
		}
		return s.handleStmtPrepare(ss, sqlText, faultAct)

	case ComStmtExecute:
		s.stmtsExec.Add(1)
		if len(pkt.Payload) < 10 {
			s.logPkt(core.DirRX, ss.remote, op, core.Tr("COM_STMT_EXECUTE 过短", "COM_STMT_EXECUTE too short"), pkt, KindCommand, DescribeOptions{}, true)
			return s.sendERR(ss, ErrParseError, "08S01", "Malformed COM_STMT_EXECUTE") == nil
		}
		stmtID := binary.LittleEndian.Uint32(pkt.Payload[1:5])
		st, ok := ss.stmts[stmtID]
		if !ok {
			s.logPkt(core.DirRX, ss.remote, op, fmt.Sprintf("COM_STMT_EXECUTE unknown stmt=%d", stmtID), pkt, KindCommand, DescribeOptions{}, true)
			return s.sendERR(ss, ErrUnknownStmt, "HY000", fmt.Sprintf("Unknown prepared statement handler (%d)", stmtID)) == nil
		}
		_, _, params, err := DecodeStmtExecute(pkt.Payload, st.paramCount, st.cachedTypes)
		s.logPkt(core.DirRX, ss.remote, op, fmt.Sprintf("COM_STMT_EXECUTE stmt=%d (%d params)", stmtID, st.paramCount), pkt, KindCommand, DescribeOptions{ParamCount: st.paramCount, CachedStmt: st.cachedTypes}, err != nil)
		if err != nil {
			return s.sendERR(ss, ErrParamCount, "HY000", err.Error()) == nil
		}
		if len(params) == st.paramCount && len(pkt.Payload) > 10+((st.paramCount+7)/8) && pkt.Payload[10+((st.paramCount+7)/8)] == 1 {
			st.cachedTypes = params
		}
		act, faultAct := s.applyPolicy(stopCh, ss, op, st.sql)
		if act == policyClose {
			return false
		}
		if act == policyDrop {
			return true
		}
		finalSQL := substitutePlaceholders(st.sql, params)
		res := s.execSQLForSession(ss, finalSQL)
		return s.sendSQLResult(ss, res, true, faultAct)

	case ComStmtClose:
		var id uint32
		if len(arg) >= 4 {
			id = binary.LittleEndian.Uint32(arg[:4])
			delete(ss.stmts, id)
		}
		s.logPkt(core.DirRX, ss.remote, op, fmt.Sprintf("COM_STMT_CLOSE stmt=%d", id), pkt, KindCommand, DescribeOptions{}, false)
		s.emitSnapshot()
		return true // no response per MySQL spec

	default:
		s.logPkt(core.DirRX, ss.remote, op, fmt.Sprintf(core.Tr("不支持的命令 %s", "Unsupported command %s"), op), pkt, KindCommand, DescribeOptions{}, true)
		return s.sendERR(ss, ErrUnknownCommand, "08S01", fmt.Sprintf("Unknown command 0x%02X (%s)", cmd, op)) == nil
	}
}

func (s *Server) execSQLForSession(ss *serverSession, sqlText string) SQLResult {
	ctx := SessionCtx{
		Database:   ss.database,
		User:       ss.user,
		Remote:     ss.remote,
		ConnID:     ss.connID,
		Autocommit: ss.autocommit,
		InTrans:    ss.inTrans,
	}
	res := s.db.Execute(ctx, sqlText)
	if res.ErrCode != 0 {
		return res
	}
	switch res.TxAction {
	case "begin":
		s.mu.Lock()
		if !ss.inTrans {
			ss.txSnapshot = s.db.Snapshot()
			ss.inTrans = true
		}
		s.mu.Unlock()
		s.emitSnapshot()
	case "commit":
		s.mu.Lock()
		ss.txSnapshot = nil
		ss.inTrans = false
		s.mu.Unlock()
		s.emitSnapshot()
	case "rollback":
		s.mu.Lock()
		snap := ss.txSnapshot
		ss.txSnapshot = nil
		ss.inTrans = false
		s.mu.Unlock()
		if snap != nil {
			s.db.Restore(snap)
		}
		s.emitSnapshot()
	}
	if res.SetAC != nil {
		s.mu.Lock()
		ss.autocommit = *res.SetAC
		s.mu.Unlock()
		s.emitSnapshot()
	}
	if res.DBChanged != "" {
		s.mu.Lock()
		ss.database = res.DBChanged
		s.mu.Unlock()
		s.gov.SetConnIdentity(ss.id, fmt.Sprintf("%s@%s (id=%d)", ss.user, ss.database, ss.connID))
		s.emitSnapshot()
	}
	return res
}

func (s *Server) sendSQLResult(ss *serverSession, res SQLResult, binaryRows bool, faultAction string) bool {
	if res.ErrCode != 0 {
		return s.sendERR(ss, res.ErrCode, res.SQLState, res.ErrMsg) == nil
	}
	if len(res.Columns) == 0 {
		s.emitSnapshot()
		return s.sendOK(ss, res.AffectedRows, res.LastInsertID, res.Info, faultAction) == nil
	}

	// Column count packet
	ccPayload := AppendLenEncInt(nil, uint64(len(res.Columns)))
	if err := s.writePkt(ss, ccPayload, "ColCount",
		fmt.Sprintf(core.Tr("结果集列数: %d", "Resultset columns: %d"), len(res.Columns)),
		KindColCount, DescribeOptions{}, false, ""); err != nil {
		return false
	}

	// ColumnDefinition41 packets
	for _, col := range res.Columns {
		if err := s.writePkt(ss, EncodeColumnDef41(col), "ColDef41",
			fmt.Sprintf("Column %s (%s)", col.Name, fieldTypeName(col.Type)),
			KindColDef41, DescribeOptions{}, false, ""); err != nil {
			return false
		}
	}

	// Classic EOF_Packet after columns if CLIENT_DEPRECATE_EOF is NOT negotiated
	if !ss.deprecateEOF {
		if err := s.sendEOF(ss, ""); err != nil {
			return false
		}
	}

	// Row packets
	for _, row := range res.RawRows {
		if binaryRows {
			if err := s.writePkt(ss, EncodeBinaryRow(res.Columns, row), "BinaryRow",
				fmt.Sprintf("BinaryRow (%d cols)", len(res.Columns)),
				KindBinaryRow, DescribeOptions{Cols: res.Columns}, false, ""); err != nil {
				return false
			}
		} else {
			if err := s.writePkt(ss, EncodeTextRow(row), "TextRow",
				fmt.Sprintf("TextRow (%d cols)", len(res.Columns)),
				KindTextRow, DescribeOptions{Cols: res.Columns}, false, ""); err != nil {
				return false
			}
		}
	}

	s.emitSnapshot()
	// End-of-rows terminator: EOF_Packet or OK(0xFE) when CLIENT_DEPRECATE_EOF negotiated.
	if ss.deprecateEOF {
		okPL := EncodeOKPacket(OKPacket{
			Header:      PktEOF,
			StatusFlags: ss.statusFlags(),
			Warnings:    0,
		})
		return s.writePkt(ss, okPL, "OK_EOF", fmt.Sprintf("OK(0xFE) %s", formatStatusFlags(ss.statusFlags())), KindOK, DescribeOptions{}, false, faultAction) == nil
	}
	return s.sendEOF(ss, faultAction) == nil
}

func (s *Server) handleStmtPrepare(ss *serverSession, sqlText, faultAction string) bool {
	if strings.TrimSpace(sqlText) == "" {
		return s.sendERR(ss, ErrParseError, "42000", "Query was empty") == nil
	}
	ss.nextStmtID++
	id := ss.nextStmtID
	paramCount := countPlaceholders(sqlText)
	cols := s.db.InferSelectColumns(SessionCtx{Database: ss.database}, sqlText)
	ss.stmts[id] = &preparedStmt{
		id:         id,
		sql:        sqlText,
		paramCount: paramCount,
		cols:       cols,
	}

	okPL := EncodeStmtPrepareOK(StmtPrepareOK{
		StmtID:     id,
		NumColumns: uint16(len(cols)),
		NumParams:  uint16(paramCount),
		Warnings:   0,
	})
	if err := s.writePkt(ss, okPL, "PREPARE_OK",
		fmt.Sprintf("PREPARE_OK stmt=%d cols=%d params=%d", id, len(cols), paramCount),
		KindStmtPrepareOK, DescribeOptions{}, false, faultAction); err != nil {
		return false
	}
	if paramCount > 0 {
		for i := 0; i < paramCount; i++ {
			pcol := ColumnDef{Catalog: "def", Name: "?", Charset: 63, Type: FieldTypeVarString, Length: 255}
			if err := s.writePkt(ss, EncodeColumnDef41(pcol), "ParamDef", fmt.Sprintf("Param[%d] (?)", i), KindColDef41, DescribeOptions{}, false, ""); err != nil {
				return false
			}
		}
		if !ss.deprecateEOF {
			if err := s.sendEOF(ss, ""); err != nil {
				return false
			}
		}
	}
	if len(cols) > 0 {
		for _, col := range cols {
			if err := s.writePkt(ss, EncodeColumnDef41(col), "ColDef41", fmt.Sprintf("Column %s (%s)", col.Name, fieldTypeName(col.Type)), KindColDef41, DescribeOptions{}, false, ""); err != nil {
				return false
			}
		}
		if !ss.deprecateEOF {
			if err := s.sendEOF(ss, ""); err != nil {
				return false
			}
		}
	}
	s.emitSnapshot()
	return true
}
