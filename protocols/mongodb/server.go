package mongodb

import (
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

// ServerStats extends core.ServerGovStats with MongoDB protocol counters.
type ServerStats struct {
	core.ServerGovStats
	OpMsgCount    uint64 `json:"opMsgCount"`
	OpQueryCount  uint64 `json:"opQueryCount"`
	HandshakeOK   uint64 `json:"handshakeOk"`
	Reads         uint64 `json:"reads"`
	Writes        uint64 `json:"writes"`
	ChecksumErrs  uint64 `json:"checksumErrs"`
	MongoErrs     uint64 `json:"mongoErrors"`
	ActiveCursors int    `json:"activeCursors"`
}

// SessionInfo exposes an active MongoDB client session (JSON-safe, zero raw []byte).
type SessionInfo struct {
	ID           string `json:"id"`
	ConnectionID int32  `json:"connectionId"`
	Remote       string `json:"remote"`
	AppName      string `json:"appName"`
	Driver       string `json:"driver"`
	LastOpCode   string `json:"lastOpCode"`
	LastCommand  string `json:"lastCommand"`
	State        string `json:"state"`
	ConnectedAt  string `json:"connectedAt"`
}

type serverSession struct {
	id          string
	connID      int32
	conn        net.Conn
	remote      string
	appName     string
	driver      string
	lastOpCode  string
	lastCommand string
	state       string
	connectedAt string
	writeMu     sync.Mutex
}

// Server is a pure-Go plaintext TCP MongoDB Wire Protocol (OP_MSG + legacy OP_QUERY) simulator.
type Server struct {
	host  core.Host
	gov   *core.ServerGov
	store *memStore

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string
	stopCh     chan struct{}
	conns      map[string]net.Conn
	sessions   map[string]*serverSession
	wg         sync.WaitGroup

	nextConnID atomic.Int32
	nextReqID  atomic.Int32
	nextKeyID  atomic.Uint64

	opMsgCount   atomic.Uint64
	opQueryCount atomic.Uint64
	handshakeOK  atomic.Uint64
	reads        atomic.Uint64
	writes       atomic.Uint64
	checksumErrs atomic.Uint64
	mongoErrs    atomic.Uint64
}

// NewServer constructs a MongoDB server simulator initialized with default config and seeded demo DB.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		store:    newMemStore(),
		cfg:      cfg,
		conns:    make(map[string]net.Conn),
		sessions: make(map[string]*serverSession),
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
	s.opMsgCount.Store(0)
	s.opQueryCount.Store(0)
	s.handshakeOK.Store(0)
	s.reads.Store(0)
	s.writes.Store(0)
	s.checksumErrs.Store(0)
	s.mongoErrs.Store(0)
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
			AppName:      ss.appName,
			Driver:       ss.driver,
			LastOpCode:   ss.lastOpCode,
			LastCommand:  ss.lastCommand,
			State:        ss.state,
			ConnectedAt:  ss.connectedAt,
		})
	}
	return out
}

func (s *Server) ListCollections() []CollectionSummary {
	return s.store.ListCollectionSummaries()
}

func (s *Server) QueryCollection(db, coll string, limit int) (CollectionPreview, bool) {
	return s.store.GetCollectionPreview(db, coll, limit)
}

func (s *Server) ResetDatabases() {
	s.store.Reset()
	s.emitSnapshot()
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
			OpMsgCount:     s.opMsgCount.Load(),
			OpQueryCount:   s.opQueryCount.Load(),
			HandshakeOK:    s.handshakeOK.Load(),
			Reads:          s.reads.Load(),
			Writes:         s.writes.Load(),
			ChecksumErrs:   s.checksumErrs.Load(),
			MongoErrs:      s.mongoErrs.Load(),
			ActiveCursors:  s.store.ActiveCursorCount(),
		},
		"conns":       conns,
		"sessions":    s.ListSessions(),
		"collections": s.store.ListCollectionSummaries(),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("mongodb:data", s.SnapshotMap())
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

func (s *Server) logMsg(dir core.Direction, peer, fc, summary string, msg *WireMessage, note string, isErr bool) {
	if s.host == nil {
		return
	}
	var rawHex string
	if msg != nil {
		rawHex = formatFrameHexPreview(msg.Raw)
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    DescribeMessageFields(msg, note),
		IsError:   isErr,
	})
}

// Start begins listening on plaintext TCP for MongoDB wire protocol clients.
func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("MongoDB 服务端已在运行中", "MongoDB server is already running"))
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("启动 MongoDB 监听失败 (%s): %w", "Failed to listen MongoDB (%s): %w"), addr, err)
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

	s.logSys("START", fmt.Sprintf(core.Tr("MongoDB (OP_MSG/OP_QUERY) 已启动，监听 %s（纯明文）", "MongoDB (OP_MSG/OP_QUERY) started on %s (plaintext)"), listenAddr), "", false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active connections promptly (<2s).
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
	s.store.ClearCursors()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("MongoDB 服务端已停止", "MongoDB server stopped"), "", false)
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
		id := fmt.Sprintf("mongo-%d", s.nextKeyID.Add(1))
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
			state:       "CONNECTED",
			connectedAt: time.Now().Format("15:04:05"),
		}
		s.conns[id] = conn
		s.sessions[id] = ss
		stopCh := s.stopCh
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, fmt.Sprintf("id=%d", connID), func() { _ = conn.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("MongoDB 客户端已连接: %s (connID=%d)", "MongoDB client connected: %s (connID=%d)"), peer, connID), peer, false)
		s.emitSnapshot()

		go s.handleConn(ss, stopCh)
	}
}

func (s *Server) handleConn(ss *serverSession, stopCh <-chan struct{}) {
	defer func() {
		_ = ss.conn.Close()
		s.mu.Lock()
		delete(s.conns, ss.id)
		delete(s.sessions, ss.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(ss.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("MongoDB 客户端断开: %s (connID=%d, app=%s)", "MongoDB client disconnected: %s (connID=%d, app=%s)"), ss.remote, ss.connID, ss.appName), ss.remote, false)
		s.emitSnapshot()
		s.wg.Done()
	}()

	for {
		select {
		case <-stopCh:
			return
		default:
		}
		msg, err := ReadMessage(ss.conn)
		if err != nil {
			return
		}
		s.gov.IncRx(len(msg.Raw))
		s.gov.TouchConn(ss.id, len(msg.Raw), 0, false)

		if !s.dispatchMessage(stopCh, ss, msg) {
			return
		}
	}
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

func (s *Server) applyPolicy(stopCh <-chan struct{}, ss *serverSession, cmdName, target string) (policyAction, string, *Doc) {
	if s.gov.IsOpDisabled(cmdName) {
		s.gov.IncDropped()
		errDoc := ErrorDoc(ErrCodeIllegalOperation, "IllegalOperation", fmt.Sprintf(core.Tr("命令 '%s' 已被服务端策略禁用", "Command '%s' is disabled by server policy"), cmdName))
		return policyProceed, "", &errDoc
	}
	if gd := s.gov.ResponseDelay(); gd > 0 {
		if !s.sleepCancelable(stopCh, gd) {
			return policyClose, "", nil
		}
	}
	outcome, matched := s.gov.MatchFault(cmdName, target)
	if !matched {
		return policyProceed, "", nil
	}
	s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常规则 %s: cmd=%s target=%s action=%s", "Fault rule %s matched: cmd=%s target=%s action=%s"), outcome.RuleID, cmdName, target, outcome.Action), ss.remote, true)
	switch outcome.Action {
	case core.FaultDrop:
		s.gov.IncDropped()
		return policyDrop, "", nil
	case core.FaultDisconnect:
		return policyClose, "", nil
	case core.FaultDelay:
		if !s.sleepCancelable(stopCh, outcome.Delay) {
			return policyClose, "", nil
		}
		return policyProceed, "", nil
	case core.FaultTruncate, core.FaultCorruptChecksum:
		return policyProceed, outcome.Action, nil
	case core.FaultErrorCode:
		code := ErrCodeIllegalOperation
		if n, err := strconv.Atoi(strings.TrimSpace(outcome.ErrorCode)); err == nil && n > 0 {
			code = int32(n)
		}
		msg := fmt.Sprintf(core.Tr("注入 MongoDB 错误码 #%d (%s, 规则 %s)", "Injected MongoDB error #%d (%s, rule %s)"), code, ErrorCodeName(code), outcome.RuleID)
		if outcome.Note != "" {
			msg = outcome.Note
		}
		errDoc := ErrorDoc(code, ErrorCodeName(code), msg)
		return policyProceed, "", &errDoc
	default:
		return policyProceed, "", nil
	}
}

func (s *Server) sendWire(ss *serverSession, fc, summary string, msg *WireMessage, isErr bool, faultAction string) error {
	wire := msg.Raw
	note := ""
	switch faultAction {
	case core.FaultTruncate:
		wire = core.ApplyFrameFault(core.FaultTruncate, wire)
		note = core.Tr("已注入截断故障", "Fault injected: truncated")
		isErr = true
	case core.FaultCorruptChecksum:
		if msg.Header.OpCode == OpMsg && len(msg.Body) >= 4 && (msg.Body[0]&byte(FlagChecksumPresent)) != 0 {
			wire = core.ApplyFrameFault(core.FaultCorruptChecksum, wire)
			note = core.Tr("已注入 CRC-32C 校验和损坏", "Fault injected: corrupted CRC-32C")
		} else if len(wire) > 12 {
			wire = core.ApplyFrameFault(core.FaultCorruptChecksum, wire, 12)
			note = core.Tr("已注入 opCode 字节损坏", "Fault injected: corrupted opCode")
		}
		isErr = true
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
	s.logMsg(core.DirTX, ss.remote, fc, summary, &WireMessage{Header: msg.Header, Body: wire[minInt(len(wire), MsgHeaderLen):], Raw: wire}, note, isErr)
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (s *Server) sendOpMsgReply(ss *serverSession, respTo int32, cmdName string, doc Doc, useChecksum bool, faultAction string) bool {
	if okVal, hasOK := doc.Get("ok"); hasOK {
		if f, ok := toFloat64(okVal); ok && f == 0 {
			s.mongoErrs.Add(1)
		}
	}
	reqID := s.nextReqID.Add(1)
	msg, err := EncodeOpMsg(reqID, respTo, 0, []OpMsgSection{{Kind: SectionKindBody, Body: doc}}, useChecksum)
	if err != nil {
		s.logSys("ERROR", err.Error(), ss.remote, true)
		return false
	}
	isErr := false
	if okVal, hasOK := doc.Get("ok"); hasOK {
		if f, ok := toFloat64(okVal); ok && f == 0 {
			isErr = true
		}
	}
	sum := fmt.Sprintf("OP_MSG %s %s", cmdName, previewDoc(doc, 110))
	return s.sendWire(ss, "OP_MSG:"+cmdName, sum, msg, isErr, faultAction) == nil
}

func (s *Server) dispatchMessage(stopCh <-chan struct{}, ss *serverSession, msg *WireMessage) bool {
	cfg := s.GetConfig()
	switch msg.Header.OpCode {
	case OpMsg:
		s.opMsgCount.Add(1)
		opm, err := DecodeOpMsg(msg)
		if err != nil {
			s.gov.IncError()
			s.logMsg(core.DirRX, ss.remote, "OP_MSG_ERR", err.Error(), msg, err.Error(), true)
			s.sendOpMsgReply(ss, msg.Header.RequestID, "error", ErrorDoc(ErrCodeFailedToParse, "FailedToParse", err.Error()), cfg.RequireChecksum, "")
			return false // unknown section / bad frame requires closing socket per spec
		}
		if opm.HasChecksum && !opm.ChecksumValid {
			s.checksumErrs.Add(1)
			s.gov.IncError()
			s.logMsg(core.DirRX, ss.remote, "OP_MSG_CRC_ERR", core.Tr("OP_MSG CRC-32C 校验失败", "OP_MSG CRC-32C checksum mismatch"), msg, "checksum mismatch", true)
			return s.sendOpMsgReply(ss, msg.Header.RequestID, "error", ErrorDoc(ErrCodeFailedToParse, "FailedToParse", core.Tr("OP_MSG CRC-32C 校验和错误", "OP_MSG CRC-32C checksum mismatch")), true, "")
		}
		if cfg.RequireChecksum && !opm.HasChecksum {
			s.checksumErrs.Add(1)
			s.gov.IncError()
			s.logMsg(core.DirRX, ss.remote, "OP_MSG_CRC_REQ", core.Tr("服务端要求 CRC-32C 校验和但报文未携带", "Server requires CRC-32C checksum"), msg, "checksum required", true)
			return s.sendOpMsgReply(ss, msg.Header.RequestID, "error", ErrorDoc(ErrCodeBadValue, "BadValue", core.Tr("服务端要求开启 checksumPresent", "Server requires checksumPresent flag")), true, "")
		}

		cmdDoc := opm.EffectiveCommandDoc()
		cmdName := opm.CommandName()
		dbName, _ := cmdDoc.GetString("$db")
		if dbName == "" {
			dbName = cfg.DefaultDatabase
		}
		target := buildFaultTarget(cmdName, dbName, cmdDoc)
		moreToCome := opm.FlagBits&FlagMoreToCome != 0

		s.mu.Lock()
		ss.lastOpCode = "OP_MSG"
		ss.lastCommand = cmdName
		s.mu.Unlock()
		s.logMsg(core.DirRX, ss.remote, "OP_MSG:"+cmdName, fmt.Sprintf("OP_MSG %s db=%s %s", cmdName, dbName, previewDoc(cmdDoc, 100)), msg, "", false)

		act, faultAct, injectedErr := s.applyPolicy(stopCh, ss, cmdName, target)
		if act == policyClose {
			return false
		}
		if act == policyDrop || moreToCome {
			if moreToCome && injectedErr == nil {
				// Per OP_MSG spec: still execute unacknowledged write, send NO response.
				_ = s.executeCommand(ss, cfg, cmdName, dbName, cmdDoc)
			}
			return true
		}
		if injectedErr != nil {
			return s.sendOpMsgReply(ss, msg.Header.RequestID, cmdName, *injectedErr, opm.HasChecksum || cfg.RequireChecksum, faultAct)
		}
		replyDoc := s.executeCommand(ss, cfg, cmdName, dbName, cmdDoc)
		return s.sendOpMsgReply(ss, msg.Header.RequestID, cmdName, replyDoc, opm.HasChecksum || cfg.RequireChecksum, faultAct)

	case OpQuery:
		s.opQueryCount.Add(1)
		q, err := DecodeOpQuery(msg)
		if err != nil {
			s.gov.IncError()
			s.logMsg(core.DirRX, ss.remote, "OP_QUERY_ERR", err.Error(), msg, err.Error(), true)
			reply, _ := EncodeOpReply(s.nextReqID.Add(1), msg.Header.RequestID, ReplyFlagQueryFailure, 0, 0, []Doc{ErrorDoc(ErrCodeFailedToParse, "FailedToParse", err.Error())})
			_ = s.sendWire(ss, "OP_REPLY", err.Error(), reply, true, "")
			return true
		}
		dbName, coll := SplitFullCollectionName(q.FullCollectionName)
		cmdName := ""
		if len(q.Query) > 0 {
			cmdName = q.Query[0].Key
		}
		s.mu.Lock()
		ss.lastOpCode = "OP_QUERY"
		ss.lastCommand = cmdName
		s.mu.Unlock()
		s.logMsg(core.DirRX, ss.remote, "OP_QUERY:"+cmdName, fmt.Sprintf("OP_QUERY %s %s", q.FullCollectionName, previewDoc(q.Query, 100)), msg, "", false)

		target := q.FullCollectionName
		if cmdName != "" {
			target = cmdName
		}
		act, faultAct, injectedErr := s.applyPolicy(stopCh, ss, cmdName, target)
		if act == policyClose {
			return false
		}
		if act == policyDrop {
			return true
		}
		var replyDoc Doc
		var rflags uint32
		if injectedErr != nil {
			replyDoc = *injectedErr
			rflags = ReplyFlagQueryFailure
			s.mongoErrs.Add(1)
		} else if coll == "$cmd" {
			replyDoc = s.executeCommand(ss, cfg, cmdName, dbName, q.Query)
			if okVal, hasOK := replyDoc.Get("ok"); hasOK {
				if f, ok := toFloat64(okVal); ok && f == 0 {
					s.mongoErrs.Add(1)
					rflags = ReplyFlagQueryFailure
				}
			}
		} else {
			s.mongoErrs.Add(1)
			rflags = ReplyFlagQueryFailure
			replyDoc = ErrorDoc(ErrCodeIllegalOperation, "IllegalOperation", core.Tr("旧版 OP_QUERY 仅支持 admin.$cmd hello/isMaster 握手，请使用 OP_MSG", "Legacy OP_QUERY only supports $cmd hello/isMaster handshake; use OP_MSG"))
		}
		reply, rerr := EncodeOpReply(s.nextReqID.Add(1), msg.Header.RequestID, rflags, 0, 0, []Doc{replyDoc})
		if rerr != nil {
			return false
		}
		return s.sendWire(ss, "OP_REPLY:"+cmdName, fmt.Sprintf("OP_REPLY %s %s", cmdName, previewDoc(replyDoc, 110)), reply, rflags&ReplyFlagQueryFailure != 0, faultAct) == nil

	default:
		s.gov.IncError()
		errMsg := fmt.Sprintf(core.Tr("不支持的 MongoDB opCode: %d (%s)，请使用 OP_MSG (2013)", "Unsupported MongoDB opCode: %d (%s); use OP_MSG (2013)"), msg.Header.OpCode, OpCodeName(msg.Header.OpCode))
		s.logMsg(core.DirRX, ss.remote, OpCodeName(msg.Header.OpCode), errMsg, msg, errMsg, true)
		return s.sendOpMsgReply(ss, msg.Header.RequestID, "error", ErrorDoc(ErrCodeIllegalOperation, "IllegalOperation", errMsg), cfg.RequireChecksum, "")
	}
}

func buildFaultTarget(cmdName, dbName string, doc Doc) string {
	if coll, ok := doc.GetString(cmdName); ok && coll != "" {
		return dbName + "." + coll
	}
	if coll, ok := doc.GetString("collection"); ok && coll != "" {
		return dbName + "." + coll
	}
	return dbName
}

func (s *Server) recordClientMetadata(ss *serverSession, doc Doc) {
	clientDoc, ok := doc.GetDoc("client")
	if !ok {
		return
	}
	appName := ""
	if app, ok := clientDoc.GetDoc("application"); ok {
		appName, _ = app.GetString("name")
	}
	driver := ""
	if drv, ok := clientDoc.GetDoc("driver"); ok {
		n, _ := drv.GetString("name")
		v, _ := drv.GetString("version")
		if n != "" {
			driver = strings.TrimSpace(n + " " + v)
		}
	}
	s.mu.Lock()
	if appName != "" {
		ss.appName = appName
	}
	if driver != "" {
		ss.driver = driver
	}
	ss.state = "READY"
	s.mu.Unlock()
	idLabel := fmt.Sprintf("id=%d", ss.connID)
	if appName != "" {
		idLabel = fmt.Sprintf("%s (id=%d)", appName, ss.connID)
	}
	s.gov.SetConnIdentity(ss.id, idLabel)
}

func (s *Server) executeCommand(ss *serverSession, cfg ServerConfig, cmdName, dbName string, doc Doc) Doc {
	switch cmdName {
	case "hello", "isMaster", "ismaster":
		s.handshakeOK.Add(1)
		s.recordClientMetadata(ss, doc)
		s.emitSnapshot()
		resp := Doc{
			{Key: "isWritablePrimary", Value: true},
			{Key: "topologyVersion", Value: Doc{
				{Key: "processId", Value: mustOID("67000000000000000000ffff")},
				{Key: "counter", Value: int64(0)},
			}},
			{Key: "maxBsonObjectSize", Value: int32(MaxBSONObjectSize)},
			{Key: "maxMessageSizeBytes", Value: int32(MaxMessageSizeBytes)},
			{Key: "maxWriteBatchSize", Value: int32(MaxWriteBatchSize)},
			{Key: "localTime", Value: DateTime(time.Now().UTC().UnixMilli())},
			{Key: "logicalSessionTimeoutMinutes", Value: int32(30)},
			{Key: "connectionId", Value: ss.connID},
			{Key: "minWireVersion", Value: int32(MinWireVersion)},
			{Key: "maxWireVersion", Value: int32(cfg.MaxWireVersion)},
			{Key: "readOnly", Value: false},
			{Key: "ok", Value: float64(1)},
		}
		if cmdName == "isMaster" || cmdName == "ismaster" {
			resp = append(Doc{{Key: "ismaster", Value: true}, {Key: "helloOk", Value: true}}, resp...)
		} else {
			resp = append(Doc{{Key: "helloOk", Value: true}}, resp...)
		}
		return resp

	case "ping":
		return Doc{{Key: "ok", Value: float64(1)}}

	case "buildInfo", "buildinfo":
		return Doc{
			{Key: "version", Value: cfg.ServerVersion},
			{Key: "gitVersion", Value: "protosim-mongodb-pure-go"},
			{Key: "modules", Value: []any{}},
			{Key: "versionArray", Value: []any{int32(7), int32(0), int32(14), int32(0)}},
			{Key: "maxBsonObjectSize", Value: int32(MaxBSONObjectSize)},
			{Key: "storageEngines", Value: []any{"inMemory"}},
			{Key: "ok", Value: float64(1)},
		}

	case "whatsmyuri":
		return Doc{{Key: "you", Value: ss.remote}, {Key: "ok", Value: float64(1)}}

	case "listDatabases":
		s.reads.Add(1)
		return s.store.ListDatabases()

	case "listCollections":
		s.reads.Add(1)
		return s.store.ListCollections(dbName)

	case "create":
		s.writes.Add(1)
		coll, _ := doc.GetString("create")
		res := s.store.CreateCollection(dbName, coll)
		s.emitSnapshot()
		return res

	case "drop":
		s.writes.Add(1)
		coll, _ := doc.GetString("drop")
		res := s.store.DropCollection(dbName, coll)
		s.emitSnapshot()
		return res

	case "dropDatabase":
		s.writes.Add(1)
		res := s.store.DropDatabase(dbName)
		s.emitSnapshot()
		return res

	case "insert":
		s.writes.Add(1)
		coll, _ := doc.GetString("insert")
		ordered := true
		if b, ok := doc.GetBool("ordered"); ok {
			ordered = b
		}
		var docs []Doc
		if arr, ok := doc.GetArray("documents"); ok {
			for _, item := range arr {
				if sub, ok := item.(Doc); ok {
					docs = append(docs, sub)
				}
			}
		}
		res := s.store.Insert(dbName, coll, docs, ordered)
		s.emitSnapshot()
		return res

	case "find":
		s.reads.Add(1)
		coll, _ := doc.GetString("find")
		filter, _ := doc.GetDoc("filter")
		proj, _ := doc.GetDoc("projection")
		sortSpec, _ := doc.GetDoc("sort")
		skip, _ := doc.GetInt64("skip")
		limit, _ := doc.GetInt64("limit")
		batchSize, _ := doc.GetInt64("batchSize")
		singleBatch, _ := doc.GetBool("singleBatch")
		return s.store.Find(dbName, coll, filter, proj, sortSpec, skip, limit, batchSize, cfg.DefaultBatchSize, singleBatch)

	case "getMore":
		s.reads.Add(1)
		cursorID, ok := doc.GetInt64("getMore")
		if !ok || cursorID <= 0 {
			return ErrorDoc(ErrCodeBadValue, "BadValue", core.Tr("getMore 需要正整数 cursorID", "getMore requires a positive integer cursorID"))
		}
		coll, _ := doc.GetString("collection")
		batchSize, _ := doc.GetInt64("batchSize")
		return s.store.GetMore(cursorID, dbName, coll, batchSize)

	case "killCursors":
		var ids []int64
		if arr, ok := doc.GetArray("cursors"); ok {
			for _, item := range arr {
				if id, ok := toInt64(item); ok {
					ids = append(ids, id)
				}
			}
		}
		return s.store.KillCursors(ids)

	case "update":
		s.writes.Add(1)
		coll, _ := doc.GetString("update")
		ordered := true
		if b, ok := doc.GetBool("ordered"); ok {
			ordered = b
		}
		var updates []Doc
		if arr, ok := doc.GetArray("updates"); ok {
			for _, item := range arr {
				if sub, ok := item.(Doc); ok {
					updates = append(updates, sub)
				}
			}
		}
		res := s.store.Update(dbName, coll, updates, ordered)
		s.emitSnapshot()
		return res

	case "delete":
		s.writes.Add(1)
		coll, _ := doc.GetString("delete")
		var deletes []Doc
		if arr, ok := doc.GetArray("deletes"); ok {
			for _, item := range arr {
				if sub, ok := item.(Doc); ok {
					deletes = append(deletes, sub)
				}
			}
		}
		res := s.store.Delete(dbName, coll, deletes)
		s.emitSnapshot()
		return res

	case "count":
		s.reads.Add(1)
		coll, _ := doc.GetString("count")
		query, _ := doc.GetDoc("query")
		return s.store.Count(dbName, coll, query)

	case "endSessions":
		return Doc{{Key: "ok", Value: float64(1)}}

	case "saslStart", "saslContinue", "authenticate":
		return ErrorDoc(ErrCodeUnauthorized, "Unauthorized", core.Tr("明文模拟器未启用 SCRAM/SASL/X.509/Kerberos 认证", "SCRAM/SASL/X.509/Kerberos auth is not enabled in plaintext simulator mode"))

	default:
		return ErrorDoc(ErrCodeCommandNotFound, "CommandNotFound", fmt.Sprintf("no such command: '%s'", cmdName))
	}
}
