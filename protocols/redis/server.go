package redis

import (
	"bufio"
	"crypto/subtle"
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

// ServerStats extends core.ServerGovStats with Redis-specific runtime counters.
type ServerStats struct {
	core.ServerGovStats
	TotalCommands uint64      `json:"totalCommands"`
	TotalKeys     int         `json:"totalKeys"`
	ExpiredKeys   uint64      `json:"expiredKeys"`
	PubSubClients int         `json:"pubsubClients"`
	PubSubMsgs    uint64      `json:"pubsubMsgs"`
	AuthOK        uint64      `json:"authOk"`
	AuthFail      uint64      `json:"authFail"`
	DBCounts      map[int]int `json:"dbCounts"`
}

type redisSession struct {
	id          string
	numericID   int64
	conn        net.Conn
	br          *bufio.Reader
	writeMu     sync.Mutex
	peer        string
	peerIP      string
	respVer     int
	db          int
	authed      bool
	clientName  string
	connectedAt time.Time
	subChannels map[string]struct{}
	subPatterns map[string]struct{}
}

// Server is a pure-Go plain-TCP RESP2/RESP3 Redis simulator server.
type Server struct {
	host   core.Host
	store  *Store
	broker *pubsubBroker
	gov    *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string
	stopCh     chan struct{}
	rawConns   map[string]net.Conn
	sessions   map[string]*redisSession
	nextConnID atomic.Int64
	wg         sync.WaitGroup

	totalCommands atomic.Uint64
	pubsubMsgs    atomic.Uint64
	authOK        atomic.Uint64
	authFail      atomic.Uint64
}

// NewServer constructs a Redis simulator server with demo data seeded if enabled.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	st := NewStore(cfg.Databases)
	if cfg.SeedDemoData {
		st.SeedDemo()
	}
	return &Server{
		host:     host,
		store:    st,
		broker:   newPubSubBroker(),
		gov:      core.NewServerGov(cfg.Governance),
		cfg:      cfg,
		rawConns: make(map[string]net.Conn),
		sessions: make(map[string]*redisSession),
	}
}

// Store returns the server's in-memory Redis store.
func (s *Server) Store() *Store { return s.store }

// GetConfig returns a defensive copy of the server configuration.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	return cp
}

// ApplyConfig updates live server config and governance rules.
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

// ApplyGovernance updates governance & fault rules live.
func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
}

// ResetStats clears governance and Redis-specific counters.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.totalCommands.Store(0)
	s.pubsubMsgs.Store(0)
	s.authOK.Store(0)
	s.authFail.Store(0)
}

// DisconnectConn forcibly disconnects an active client connection by ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// Start begins listening on TCP and starts the active TTL expiration loop.
func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("启动 Redis 监听失败 (%s): %w", "Failed to listen Redis (%s): %w"), addr, err)
	}
	stopCh := make(chan struct{})
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = stopCh
	s.running = true
	s.gov.MarkStarted()
	expireInterval := time.Duration(s.cfg.ActiveExpireIntervalMs) * time.Millisecond
	s.wg.Add(2)
	go s.acceptLoop(ln)
	go s.activeExpireLoop(stopCh, expireInterval)
	listenAddr := s.listenAddr
	hasPass := s.cfg.RequirePass != ""
	s.mu.Unlock()

	authLabel := core.Tr("无密码", "no auth")
	if hasPass {
		authLabel = core.Tr("已启用密码认证", "auth required")
	}
	s.logSys("START", fmt.Sprintf(core.Tr("Redis 服务端已启动，监听 %s（RESP2/RESP3，%s）", "Redis server started on %s (RESP2/RESP3, %s)"), listenAddr, authLabel), "", false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active/unauthenticated rawConns cleanly (<2s).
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
	conns := make([]net.Conn, 0, len(s.rawConns))
	for _, c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[string]net.Conn)
	s.sessions = make(map[string]*redisSession)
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
	s.logSys("STOP", core.Tr("Redis 服务端已停止", "Redis server stopped"), "", false)
	s.emitSnapshot()
	return nil
}

// PublishFromServer dispatches a message from the server UI Pub/Sub panel.
func (s *Server) PublishFromServer(channel, message string) int {
	return s.dispatchPublish(channel, message)
}

// SnapshotMap returns a JSON-safe server snapshot (zero []byte).
func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	running := s.running
	listen := s.listenAddr
	pubsubClients := 0
	for _, sess := range s.sessions {
		if s.broker.subCount(sess) > 0 {
			pubsubClients++
		}
	}
	s.mu.RUnlock()

	dbCounts := s.store.DBCounts()
	totalKeys := 0
	for _, cnt := range dbCounts {
		totalKeys += cnt
	}
	channels, pubHistory := s.broker.snapshot()

	return map[string]any{
		"running":    running,
		"listenAddr": listen,
		"config":     s.GetConfig(),
		"stats": ServerStats{
			ServerGovStats: gst,
			TotalCommands:  s.totalCommands.Load(),
			TotalKeys:      totalKeys,
			ExpiredKeys:    s.store.ExpiredTotal(),
			PubSubClients:  pubsubClients,
			PubSubMsgs:     s.pubsubMsgs.Load(),
			AuthOK:         s.authOK.Load(),
			AuthFail:       s.authFail.Load(),
			DBCounts:       dbCounts,
		},
		"conns":         conns,
		"pubsubStats":   channels,
		"pubsubHistory": pubHistory,
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("redis:data", s.SnapshotMap())
	}
}

func (s *Server) logSys(fc, summary, peer string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary, rawHex string, fields []core.FieldDetail, isErr bool) {
	if s.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "RESP.Frame", Raw: fc, Value: summary}}
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) activeExpireLoop(stopCh <-chan struct{}, interval time.Duration) {
	defer s.wg.Done()
	if interval < 50*time.Millisecond {
		interval = 500 * time.Millisecond
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			s.store.ExpireSweep(now)
		}
	}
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
			_, _ = conn.Write([]byte("-ERR max number of clients reached or IP rejected\r\n"))
			_ = conn.Close()
			s.logSys("REJECT", reason, peer, true)
			continue
		}

		numID := s.nextConnID.Add(1)
		id := fmt.Sprintf("redis-%d", numID)
		hostIP, _, splitErr := net.SplitHostPort(peer)
		if splitErr != nil {
			hostIP = peer
		}
		cfg := s.GetConfig()
		sess := &redisSession{
			id:          id,
			numericID:   numID,
			conn:        conn,
			br:          bufio.NewReaderSize(conn, 16384),
			peer:        peer,
			peerIP:      hostIP,
			respVer:     2,
			db:          0,
			authed:      cfg.RequirePass == "",
			connectedAt: time.Now(),
			subChannels: make(map[string]struct{}),
			subPatterns: make(map[string]struct{}),
		}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.rawConns[id] = conn
		s.sessions[id] = sess
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, s.sessionIdentity(sess), func() { _ = conn.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), peer, id), peer, false)

		go s.handleConn(sess)
	}
}

func (s *Server) sessionIdentity(sess *redisSession) string {
	auth := "noauth"
	if sess.authed {
		auth = "auth"
	}
	sub := s.broker.subCount(sess)
	name := ""
	if sess.clientName != "" {
		name = " " + sess.clientName
	}
	return fmt.Sprintf("DB%d RESP%d %s sub=%d%s", sess.db, sess.respVer, auth, sub, name)
}

func (s *Server) updateConnIdentity(sess *redisSession) {
	s.gov.SetConnIdentity(sess.id, s.sessionIdentity(sess))
}

func (s *Server) writeValue(sess *redisSession, v Value, cmdHint string) error {
	wire, err := Encode(v)
	if err != nil {
		return err
	}
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, werr := sess.conn.Write(wire)
	_ = sess.conn.SetWriteDeadline(time.Time{})
	sess.writeMu.Unlock()
	if werr != nil {
		return werr
	}
	sum, fc, rhex, fields, isErr := DescribeValue(v, wire, cmdHint)
	s.gov.IncTx(len(wire))
	s.gov.TouchConn(sess.id, 0, len(wire), isErr)
	s.gov.SetLastSummary(sum)
	if isErr {
		s.gov.IncError()
	}
	s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, isErr)
	return nil
}

func (s *Server) writeRawFault(sess *redisSession, action string, raw []byte) error {
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, werr := sess.conn.Write(raw)
	_ = sess.conn.SetWriteDeadline(time.Time{})
	sess.writeMu.Unlock()
	if werr != nil {
		return werr
	}
	sum, fc, rhex, fields := DescribeRawFault(action, raw)
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sess.id, 0, len(raw), true)
	s.gov.IncError()
	s.gov.SetLastSummary(sum)
	s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, true)
	return nil
}

func (s *Server) handleConn(sess *redisSession) {
	defer s.wg.Done()
	defer func() {
		s.broker.removeSession(sess)
		_ = sess.conn.Close()
		s.mu.Lock()
		delete(s.rawConns, sess.id)
		delete(s.sessions, sess.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(sess.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), sess.peer, sess.id), sess.peer, false)
		s.emitSnapshot()
	}()

	for {
		cfg := s.GetConfig()
		_ = sess.conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		args, inline, rawWire, err := ReadCommand(sess.br, cfg.MaxBulkLen)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return
			}
			// Protocol framing error: log RX malformed frame with Fields and send -ERR before closing.
			s.gov.IncRx(len(rawWire))
			s.gov.IncError()
			s.gov.TouchConn(sess.id, len(rawWire), 0, true)
			sum, fc, rhex, fields := DescribeMalformedCommand(rawWire, err)
			s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, true)
			_ = s.writeValue(sess, ErrVal(err.Error()), "MALFORMED")
			return
		}
		if len(args) == 0 {
			// Ignore empty inline lines per Redis spec.
			continue
		}

		s.gov.IncRx(len(rawWire))
		s.gov.TouchConn(sess.id, len(rawWire), 0, false)
		sum, fc, rhex, fields, isErr := DescribeCommand(args, inline, rawWire)
		s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, isErr)
		s.gov.SetLastSummary(sum)
		s.totalCommands.Add(1)

		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		cmd := strings.ToUpper(args[0])
		if s.gov.IsOpDisabled(cmd) {
			_ = s.writeValue(sess, ErrVal(fmt.Sprintf("ERR command '%s' is disabled by simulator policy", cmd)), cmd)
			continue
		}
		target := sess.peerIP
		if len(args) >= 2 {
			target = args[1]
		}
		if outcome, hit := s.gov.MatchFault(cmd, target); hit {
			stop, handled := s.applyFault(sess, cmd, outcome, args, cfg)
			if stop {
				return
			}
			if handled {
				continue
			}
		}

		closeConn := s.execCommand(sess, cmd, args[1:], cfg)
		s.updateConnIdentity(sess)
		if closeConn {
			return
		}
	}
}

func (s *Server) applyFault(sess *redisSession, cmd string, outcome core.FaultOutcome, args []string, cfg ServerConfig) (stopConn bool, handled bool) {
	switch outcome.Action {
	case core.FaultDrop:
		s.gov.IncDropped()
		s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入：静默丢弃 %s", "Fault injection: silently dropped %s"), cmd), sess.peer, true)
		return false, true
	case core.FaultDisconnect:
		s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入：断开连接 (%s)", "Fault injection: disconnect (%s)"), cmd), sess.peer, true)
		return true, true
	case core.FaultDelay:
		if outcome.Delay > 0 {
			time.Sleep(outcome.Delay)
		}
		return false, false
	case core.FaultErrorCode:
		msg := strings.TrimSpace(outcome.ErrorCode)
		if msg == "" {
			msg = "ERR injected fault"
		}
		msg = strings.TrimPrefix(msg, "-")
		_ = s.writeValue(sess, ErrVal(msg), cmd)
		return false, true
	case core.FaultCorruptChecksum, core.FaultTruncate:
		resp := SimpleStr("OK")
		if cmd == "PING" {
			resp = SimpleStr("PONG")
		} else if cmd == "GET" {
			resp = BulkStr("corrupted-value")
		}
		enc, _ := Encode(resp)
		mut := core.ApplyFrameFault(outcome.Action, enc, 0, len(enc)-1)
		_ = s.writeRawFault(sess, outcome.Action, mut)
		return false, true
	default:
		return false, false
	}
}

func (s *Server) checkAuth(cfg ServerConfig, user, pass string) bool {
	if cfg.RequirePass == "" {
		return true
	}
	wantUser := cfg.Username
	if wantUser == "" {
		wantUser = "default"
	}
	if user != "" && user != wantUser {
		return false
	}
	if len(pass) != len(cfg.RequirePass) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pass), []byte(cfg.RequirePass)) == 1
}

func (s *Server) execCommand(sess *redisSession, cmd string, args []string, cfg ServerConfig) (closeConn bool) {
	// RESP2 Pub/Sub context restriction (RESP3 keeps connection unlocked via '>' push frames).
	if sess.respVer < 3 && s.broker.subCount(sess) > 0 {
		switch cmd {
		case "SUBSCRIBE", "UNSUBSCRIBE", "PSUBSCRIBE", "PUNSUBSCRIBE", "PING", "QUIT", "RESET":
		default:
			_ = s.writeValue(sess, ErrVal(fmt.Sprintf("ERR Can't execute '%s': only (P|S)SUBSCRIBE / (P|S)UNSUBSCRIBE / PING / QUIT / RESET are allowed in this context", strings.ToLower(cmd))), cmd)
			return false
		}
	}

	// Enforce AUTH for commands other than HELLO, AUTH, PING, QUIT, RESET.
	if cfg.RequirePass != "" && !sess.authed {
		switch cmd {
		case "HELLO", "AUTH", "QUIT", "RESET":
		default:
			_ = s.writeValue(sess, ErrVal("NOAUTH Authentication required."), cmd)
			return false
		}
	}

	switch cmd {
	case "HELLO":
		return s.cmdHello(sess, args, cfg)

	case "AUTH":
		if cfg.RequirePass == "" {
			_ = s.writeValue(sess, ErrVal("ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?"), cmd)
			return false
		}
		var user, pass string
		if len(args) == 1 {
			user = cfg.Username
			pass = args[0]
		} else if len(args) == 2 {
			user, pass = args[0], args[1]
		} else {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		if !s.checkAuth(cfg, user, pass) {
			s.authFail.Add(1)
			_ = s.writeValue(sess, ErrVal("WRONGPASS invalid username-password pair or user is disabled."), cmd)
			return false
		}
		sess.authed = true
		s.authOK.Add(1)
		_ = s.writeValue(sess, SimpleStr("OK"), cmd)
		return false

	case "PING":
		if len(args) > 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		if sess.respVer < 3 && s.broker.subCount(sess) > 0 {
			msg := ""
			if len(args) == 1 {
				msg = args[0]
			}
			_ = s.writeValue(sess, ArrayVal(BulkStr("pong"), BulkStr(msg)), cmd)
			return false
		}
		if len(args) == 1 {
			_ = s.writeValue(sess, BulkStr(args[0]), cmd)
			return false
		}
		_ = s.writeValue(sess, SimpleStr("PONG"), cmd)
		return false

	case "ECHO":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		_ = s.writeValue(sess, BulkStr(args[0]), cmd)
		return false

	case "QUIT":
		_ = s.writeValue(sess, SimpleStr("OK"), cmd)
		return true

	case "RESET":
		s.broker.removeSession(sess)
		sess.db = 0
		sess.respVer = 2
		sess.clientName = ""
		sess.authed = cfg.RequirePass == ""
		_ = s.writeValue(sess, SimpleStr("RESET"), cmd)
		return false

	case "SELECT":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		idx, err := strconv.Atoi(args[0])
		if err != nil {
			_ = s.writeValue(sess, ErrVal(ErrNotInteger.Error()), cmd)
			return false
		}
		if idx < 0 || idx >= cfg.Databases {
			_ = s.writeValue(sess, ErrVal("ERR DB index is out of range"), cmd)
			return false
		}
		sess.db = idx
		_ = s.writeValue(sess, SimpleStr("OK"), cmd)
		return false

	case "DBSIZE":
		_ = s.writeValue(sess, IntVal(int64(s.store.DBSize(sess.db))), cmd)
		return false

	case "FLUSHDB":
		s.store.FlushDB(sess.db)
		_ = s.writeValue(sess, SimpleStr("OK"), cmd)
		return false

	case "FLUSHALL":
		s.store.FlushAll()
		_ = s.writeValue(sess, SimpleStr("OK"), cmd)
		return false

	case "INFO":
		section := "all"
		if len(args) >= 1 {
			section = strings.ToLower(args[0])
		}
		_ = s.writeValue(sess, BulkStr(s.buildInfo(cfg, section)), cmd)
		return false

	case "CLIENT":
		return s.cmdClient(sess, args)

	case "CONFIG":
		return s.cmdConfig(sess, args, cfg)

	case "COMMAND":
		return s.cmdCommand(sess, args)

	// --- String Commands ---
	case "GET":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		val, ok, err := s.store.Get(sess.db, args[0])
		if err != nil {
			_ = s.writeValue(sess, ErrVal(err.Error()), cmd)
			return false
		}
		if !ok {
			_ = s.writeValue(sess, NullBulk(sess.respVer), cmd)
			return false
		}
		_ = s.writeValue(sess, BulkStr(val), cmd)
		return false

	case "SET":
		return s.cmdSet(sess, args)

	case "MGET":
		if len(args) < 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		vals := s.store.MGet(sess.db, args)
		if sess.respVer >= 3 {
			for i := range vals {
				if vals[i].IsNull() {
					vals[i] = NullVal()
				}
			}
		}
		_ = s.writeValue(sess, ArrayVal(vals...), cmd)
		return false

	case "MSET":
		if len(args) < 2 || len(args)%2 != 0 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		s.store.MSet(sess.db, args)
		_ = s.writeValue(sess, SimpleStr("OK"), cmd)
		return false

	case "INCR":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		v, err := s.store.IncrBy(sess.db, args[0], 1)
		s.replyIntOrErr(sess, cmd, v, err)
		return false

	case "DECR":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		v, err := s.store.IncrBy(sess.db, args[0], -1)
		s.replyIntOrErr(sess, cmd, v, err)
		return false

	case "INCRBY":
		if len(args) != 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		delta, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			_ = s.writeValue(sess, ErrVal(ErrNotInteger.Error()), cmd)
			return false
		}
		v, ierr := s.store.IncrBy(sess.db, args[0], delta)
		s.replyIntOrErr(sess, cmd, v, ierr)
		return false

	case "APPEND":
		if len(args) != 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.Append(sess.db, args[0], args[1])
		s.replyIntOrErr(sess, cmd, int64(n), err)
		return false

	case "STRLEN":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.StrLen(sess.db, args[0])
		s.replyIntOrErr(sess, cmd, int64(n), err)
		return false

	// --- Key / TTL Commands ---
	case "DEL":
		if len(args) < 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		_ = s.writeValue(sess, IntVal(s.store.Del(sess.db, args)), cmd)
		return false

	case "EXISTS":
		if len(args) < 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		_ = s.writeValue(sess, IntVal(s.store.Exists(sess.db, args)), cmd)
		return false

	case "EXPIRE":
		if len(args) != 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		sec, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			_ = s.writeValue(sess, ErrVal(ErrNotInteger.Error()), cmd)
			return false
		}
		if s.store.SetExpireDuration(sess.db, args[0], time.Duration(sec)*time.Second) {
			_ = s.writeValue(sess, IntVal(1), cmd)
		} else {
			_ = s.writeValue(sess, IntVal(0), cmd)
		}
		return false

	case "PEXPIRE":
		if len(args) != 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		ms, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			_ = s.writeValue(sess, ErrVal(ErrNotInteger.Error()), cmd)
			return false
		}
		if s.store.SetExpireDuration(sess.db, args[0], time.Duration(ms)*time.Millisecond) {
			_ = s.writeValue(sess, IntVal(1), cmd)
		} else {
			_ = s.writeValue(sess, IntVal(0), cmd)
		}
		return false

	case "TTL":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		_ = s.writeValue(sess, IntVal(s.store.TTL(sess.db, args[0])), cmd)
		return false

	case "PTTL":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		_ = s.writeValue(sess, IntVal(s.store.PTTL(sess.db, args[0])), cmd)
		return false

	case "PERSIST":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		if s.store.Persist(sess.db, args[0]) {
			_ = s.writeValue(sess, IntVal(1), cmd)
		} else {
			_ = s.writeValue(sess, IntVal(0), cmd)
		}
		return false

	case "TYPE":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		_ = s.writeValue(sess, SimpleStr(s.store.Type(sess.db, args[0])), cmd)
		return false

	case "KEYS":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		keys := s.store.Keys(sess.db, args[0])
		items := make([]Value, len(keys))
		for i, k := range keys {
			items[i] = BulkStr(k)
		}
		_ = s.writeValue(sess, ArrayVal(items...), cmd)
		return false

	case "SCAN":
		return s.cmdScan(sess, args)

	case "RENAME":
		if len(args) != 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		if err := s.store.Rename(sess.db, args[0], args[1]); err != nil {
			_ = s.writeValue(sess, ErrVal(err.Error()), cmd)
			return false
		}
		_ = s.writeValue(sess, SimpleStr("OK"), cmd)
		return false

	// --- Hash Commands ---
	case "HGET":
		if len(args) != 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		v, ok, err := s.store.HGet(sess.db, args[0], args[1])
		if err != nil {
			_ = s.writeValue(sess, ErrVal(err.Error()), cmd)
			return false
		}
		if !ok {
			_ = s.writeValue(sess, NullBulk(sess.respVer), cmd)
			return false
		}
		_ = s.writeValue(sess, BulkStr(v), cmd)
		return false

	case "HSET":
		if len(args) < 3 || (len(args)-1)%2 != 0 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.HSet(sess.db, args[0], args[1:])
		s.replyIntOrErr(sess, cmd, n, err)
		return false

	case "HMGET":
		if len(args) < 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		vals, err := s.store.HMGet(sess.db, args[0], args[1:])
		if err != nil {
			_ = s.writeValue(sess, ErrVal(err.Error()), cmd)
			return false
		}
		if sess.respVer >= 3 {
			for i := range vals {
				if vals[i].IsNull() {
					vals[i] = NullVal()
				}
			}
		}
		_ = s.writeValue(sess, ArrayVal(vals...), cmd)
		return false

	case "HGETALL":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		pairs, err := s.store.HGetAll(sess.db, args[0])
		if err != nil {
			_ = s.writeValue(sess, ErrVal(err.Error()), cmd)
			return false
		}
		if sess.respVer >= 3 {
			_ = s.writeValue(sess, MapVal(pairs...), cmd)
			return false
		}
		items := make([]Value, 0, len(pairs)*2)
		for _, p := range pairs {
			items = append(items, p.Key, p.Val)
		}
		_ = s.writeValue(sess, ArrayVal(items...), cmd)
		return false

	case "HDEL":
		if len(args) < 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.HDel(sess.db, args[0], args[1:])
		s.replyIntOrErr(sess, cmd, n, err)
		return false

	case "HEXISTS":
		if len(args) != 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		ok, err := s.store.HExists(sess.db, args[0], args[1])
		if err != nil {
			_ = s.writeValue(sess, ErrVal(err.Error()), cmd)
			return false
		}
		if ok {
			_ = s.writeValue(sess, IntVal(1), cmd)
		} else {
			_ = s.writeValue(sess, IntVal(0), cmd)
		}
		return false

	case "HLEN":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.HLen(sess.db, args[0])
		s.replyIntOrErr(sess, cmd, int64(n), err)
		return false

	case "HKEYS":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		keys, err := s.store.HKeys(sess.db, args[0])
		s.replyStrSliceOrErr(sess, cmd, keys, err, false)
		return false

	case "HVALS":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		vals, err := s.store.HVals(sess.db, args[0])
		s.replyStrSliceOrErr(sess, cmd, vals, err, false)
		return false

	// --- List Commands ---
	case "LPUSH":
		if len(args) < 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.LPush(sess.db, args[0], args[1:])
		s.replyIntOrErr(sess, cmd, int64(n), err)
		return false

	case "RPUSH":
		if len(args) < 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.RPush(sess.db, args[0], args[1:])
		s.replyIntOrErr(sess, cmd, int64(n), err)
		return false

	case "LPOP", "RPOP":
		return s.cmdPop(sess, cmd, args)

	case "LRANGE":
		if len(args) != 3 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		start, err1 := strconv.Atoi(args[1])
		stop, err2 := strconv.Atoi(args[2])
		if err1 != nil || err2 != nil {
			_ = s.writeValue(sess, ErrVal(ErrNotInteger.Error()), cmd)
			return false
		}
		vals, err := s.store.LRange(sess.db, args[0], start, stop)
		s.replyStrSliceOrErr(sess, cmd, vals, err, false)
		return false

	case "LLEN":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.LLen(sess.db, args[0])
		s.replyIntOrErr(sess, cmd, int64(n), err)
		return false

	// --- Set Commands ---
	case "SADD":
		if len(args) < 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.SAdd(sess.db, args[0], args[1:])
		s.replyIntOrErr(sess, cmd, n, err)
		return false

	case "SREM":
		if len(args) < 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.SRem(sess.db, args[0], args[1:])
		s.replyIntOrErr(sess, cmd, n, err)
		return false

	case "SMEMBERS":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		members, err := s.store.SMembers(sess.db, args[0])
		s.replyStrSliceOrErr(sess, cmd, members, err, sess.respVer >= 3)
		return false

	case "SISMEMBER":
		if len(args) != 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		ok, err := s.store.SIsMember(sess.db, args[0], args[1])
		if err != nil {
			_ = s.writeValue(sess, ErrVal(err.Error()), cmd)
			return false
		}
		if ok {
			_ = s.writeValue(sess, IntVal(1), cmd)
		} else {
			_ = s.writeValue(sess, IntVal(0), cmd)
		}
		return false

	case "SCARD":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.SCard(sess.db, args[0])
		s.replyIntOrErr(sess, cmd, int64(n), err)
		return false

	// --- ZSet Commands ---
	case "ZADD":
		return s.cmdZAdd(sess, args)

	case "ZREM":
		if len(args) < 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.ZRem(sess.db, args[0], args[1:])
		s.replyIntOrErr(sess, cmd, n, err)
		return false

	case "ZRANGE":
		return s.cmdZRange(sess, args)

	case "ZSCORE":
		if len(args) != 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		score, ok, err := s.store.ZScore(sess.db, args[0], args[1])
		if err != nil {
			_ = s.writeValue(sess, ErrVal(err.Error()), cmd)
			return false
		}
		if !ok {
			_ = s.writeValue(sess, NullBulk(sess.respVer), cmd)
			return false
		}
		if sess.respVer >= 3 {
			_ = s.writeValue(sess, DoubleVal(score), cmd)
		} else {
			_ = s.writeValue(sess, BulkStr(formatRESPFloat(score)), cmd)
		}
		return false

	case "ZCARD":
		if len(args) != 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n, err := s.store.ZCard(sess.db, args[0])
		s.replyIntOrErr(sess, cmd, int64(n), err)
		return false

	// --- Pub/Sub Commands ---
	case "SUBSCRIBE":
		if len(args) < 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		for _, ch := range args {
			cnt := s.broker.subscribe(sess, ch)
			_ = s.writeValue(sess, s.pushOrArray(sess.respVer, BulkStr("subscribe"), BulkStr(ch), IntVal(int64(cnt))), cmd)
		}
		return false

	case "UNSUBSCRIBE":
		targets := args
		if len(targets) == 0 {
			targets = s.broker.listSessionChannels(sess)
			if len(targets) == 0 {
				_ = s.writeValue(sess, s.pushOrArray(sess.respVer, BulkStr("unsubscribe"), NullBulk(sess.respVer), IntVal(int64(s.broker.subCount(sess)))), cmd)
				return false
			}
		}
		for _, ch := range targets {
			cnt := s.broker.unsubscribe(sess, ch)
			_ = s.writeValue(sess, s.pushOrArray(sess.respVer, BulkStr("unsubscribe"), BulkStr(ch), IntVal(int64(cnt))), cmd)
		}
		return false

	case "PSUBSCRIBE":
		if len(args) < 1 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		for _, pat := range args {
			cnt := s.broker.psubscribe(sess, pat)
			_ = s.writeValue(sess, s.pushOrArray(sess.respVer, BulkStr("psubscribe"), BulkStr(pat), IntVal(int64(cnt))), cmd)
		}
		return false

	case "PUNSUBSCRIBE":
		targets := args
		if len(targets) == 0 {
			targets = s.broker.listSessionPatterns(sess)
			if len(targets) == 0 {
				_ = s.writeValue(sess, s.pushOrArray(sess.respVer, BulkStr("punsubscribe"), NullBulk(sess.respVer), IntVal(int64(s.broker.subCount(sess)))), cmd)
				return false
			}
		}
		for _, pat := range targets {
			cnt := s.broker.punsubscribe(sess, pat)
			_ = s.writeValue(sess, s.pushOrArray(sess.respVer, BulkStr("punsubscribe"), BulkStr(pat), IntVal(int64(cnt))), cmd)
		}
		return false

	case "PUBLISH":
		if len(args) != 2 {
			_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
			return false
		}
		n := s.dispatchPublish(args[0], args[1])
		_ = s.writeValue(sess, IntVal(int64(n)), cmd)
		return false

	case "PUBSUB":
		return s.cmdPubSub(sess, args)

	default:
		_ = s.writeValue(sess, ErrVal(fmt.Sprintf("ERR unknown command '%s'", strings.ToLower(cmd))), cmd)
		return false
	}
}

func (s *Server) pushOrArray(respVer int, elems ...Value) Value {
	if respVer >= 3 {
		return PushVal(elems...)
	}
	return ArrayVal(elems...)
}

func (s *Server) dispatchPublish(channel, message string) int {
	ts := time.Now().Format("15:04:05")
	count, targets := s.broker.publish(ts, channel, message)
	s.pubsubMsgs.Add(1)
	for _, t := range targets {
		var frame Value
		if t.pattern != "" {
			frame = s.pushOrArray(t.sess.respVer, BulkStr("pmessage"), BulkStr(t.pattern), BulkStr(channel), BulkStr(message))
		} else {
			frame = s.pushOrArray(t.sess.respVer, BulkStr("message"), BulkStr(channel), BulkStr(message))
		}
		_ = s.writeValue(t.sess, frame, "PUSH")
	}
	return count
}

func (s *Server) cmdHello(sess *redisSession, args []string, cfg ServerConfig) bool {
	targetVer := sess.respVer
	var authUser, authPass, setName string
	hasAuth := false
	i := 0
	if len(args) > 0 {
		v, err := strconv.Atoi(args[0])
		if err != nil {
			_ = s.writeValue(sess, ErrVal("ERR Protocol version is not an integer or out of range"), "HELLO")
			return false
		}
		if v != 2 && v != 3 {
			_ = s.writeValue(sess, ErrVal("NOPROTO unsupported protocol version"), "HELLO")
			return false
		}
		targetVer = v
		i = 1
	}
	for i < len(args) {
		opt := strings.ToUpper(args[i])
		switch opt {
		case "AUTH":
			if i+2 >= len(args) {
				_ = s.writeValue(sess, ErrVal("ERR Syntax error in HELLO option 'auth'"), "HELLO")
				return false
			}
			authUser, authPass = args[i+1], args[i+2]
			hasAuth = true
			i += 3
		case "SETNAME":
			if i+1 >= len(args) {
				_ = s.writeValue(sess, ErrVal("ERR Syntax error in HELLO option 'setname'"), "HELLO")
				return false
			}
			setName = args[i+1]
			i += 2
		default:
			_ = s.writeValue(sess, ErrVal(fmt.Sprintf("ERR Syntax error in HELLO option '%s'", args[i])), "HELLO")
			return false
		}
	}

	if hasAuth {
		if cfg.RequirePass != "" && !s.checkAuth(cfg, authUser, authPass) {
			s.authFail.Add(1)
			_ = s.writeValue(sess, ErrVal("WRONGPASS invalid username-password pair or user is disabled."), "HELLO")
			return false
		}
		sess.authed = true
		s.authOK.Add(1)
	} else if cfg.RequirePass != "" && !sess.authed {
		_ = s.writeValue(sess, ErrVal("NOAUTH Authentication required."), "HELLO")
		return false
	}

	sess.respVer = targetVer
	if setName != "" {
		sess.clientName = setName
	}

	pairs := []Pair{
		{Key: BulkStr("server"), Val: BulkStr("redis")},
		{Key: BulkStr("version"), Val: BulkStr(cfg.ServerVersion)},
		{Key: BulkStr("proto"), Val: IntVal(int64(sess.respVer))},
		{Key: BulkStr("id"), Val: IntVal(sess.numericID)},
		{Key: BulkStr("mode"), Val: BulkStr("standalone")},
		{Key: BulkStr("role"), Val: BulkStr("master")},
		{Key: BulkStr("modules"), Val: ArrayVal()},
	}
	if sess.respVer >= 3 {
		_ = s.writeValue(sess, MapVal(pairs...), "HELLO")
		return false
	}
	items := make([]Value, 0, len(pairs)*2)
	for _, p := range pairs {
		items = append(items, p.Key, p.Val)
	}
	_ = s.writeValue(sess, ArrayVal(items...), "HELLO")
	return false
}

func (s *Server) cmdSet(sess *redisSession, args []string) bool {
	if len(args) < 2 {
		_ = s.writeValue(sess, wrongArgsErr("SET"), "SET")
		return false
	}
	key, val := args[0], args[1]
	var opts SetOptions
	now := time.Now()
	for i := 2; i < len(args); i++ {
		opt := strings.ToUpper(args[i])
		switch opt {
		case "NX":
			opts.NX = true
		case "XX":
			opts.XX = true
		case "KEEPTTL":
			opts.KeepTTL = true
		case "GET":
			opts.Get = true
		case "EX":
			if i+1 >= len(args) {
				_ = s.writeValue(sess, ErrVal("ERR syntax error"), "SET")
				return false
			}
			sec, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || sec <= 0 {
				_ = s.writeValue(sess, ErrVal("ERR invalid expire time in 'set' command"), "SET")
				return false
			}
			opts.HasTTL = true
			opts.ExpireAt = now.Add(time.Duration(sec) * time.Second)
			i++
		case "PX":
			if i+1 >= len(args) {
				_ = s.writeValue(sess, ErrVal("ERR syntax error"), "SET")
				return false
			}
			ms, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || ms <= 0 {
				_ = s.writeValue(sess, ErrVal("ERR invalid expire time in 'set' command"), "SET")
				return false
			}
			opts.HasTTL = true
			opts.ExpireAt = now.Add(time.Duration(ms) * time.Millisecond)
			i++
		case "EXAT":
			if i+1 >= len(args) {
				_ = s.writeValue(sess, ErrVal("ERR syntax error"), "SET")
				return false
			}
			ts, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || ts <= 0 {
				_ = s.writeValue(sess, ErrVal("ERR invalid expire time in 'set' command"), "SET")
				return false
			}
			opts.HasTTL = true
			opts.ExpireAt = time.Unix(ts, 0)
			i++
		case "PXAT":
			if i+1 >= len(args) {
				_ = s.writeValue(sess, ErrVal("ERR syntax error"), "SET")
				return false
			}
			ts, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || ts <= 0 {
				_ = s.writeValue(sess, ErrVal("ERR invalid expire time in 'set' command"), "SET")
				return false
			}
			opts.HasTTL = true
			opts.ExpireAt = time.UnixMilli(ts)
			i++
		default:
			_ = s.writeValue(sess, ErrVal("ERR syntax error"), "SET")
			return false
		}
	}
	if opts.NX && opts.XX {
		_ = s.writeValue(sess, ErrVal("ERR XX and NX options at the same time are not compatible"), "SET")
		return false
	}
	stored, prev, hadPrev, err := s.store.Set(sess.db, key, val, opts)
	if err != nil {
		_ = s.writeValue(sess, ErrVal(err.Error()), "SET")
		return false
	}
	if opts.Get {
		if !hadPrev {
			_ = s.writeValue(sess, NullBulk(sess.respVer), "SET")
		} else {
			_ = s.writeValue(sess, BulkStr(prev), "SET")
		}
		return false
	}
	if !stored {
		_ = s.writeValue(sess, NullBulk(sess.respVer), "SET")
		return false
	}
	_ = s.writeValue(sess, SimpleStr("OK"), "SET")
	return false
}

func (s *Server) cmdScan(sess *redisSession, args []string) bool {
	if len(args) < 1 {
		_ = s.writeValue(sess, wrongArgsErr("SCAN"), "SCAN")
		return false
	}
	cursor, err := strconv.Atoi(args[0])
	if err != nil || cursor < 0 {
		_ = s.writeValue(sess, ErrVal("ERR invalid cursor"), "SCAN")
		return false
	}
	pattern := "*"
	count := 10
	typeFilter := ""
	for i := 1; i < len(args); i++ {
		opt := strings.ToUpper(args[i])
		switch opt {
		case "MATCH":
			if i+1 >= len(args) {
				_ = s.writeValue(sess, ErrVal("ERR syntax error"), "SCAN")
				return false
			}
			pattern = args[i+1]
			i++
		case "COUNT":
			if i+1 >= len(args) {
				_ = s.writeValue(sess, ErrVal("ERR syntax error"), "SCAN")
				return false
			}
			c, cerr := strconv.Atoi(args[i+1])
			if cerr != nil || c <= 0 {
				_ = s.writeValue(sess, ErrVal("ERR value is not an integer or out of range"), "SCAN")
				return false
			}
			count = c
			i++
		case "TYPE":
			if i+1 >= len(args) {
				_ = s.writeValue(sess, ErrVal("ERR syntax error"), "SCAN")
				return false
			}
			typeFilter = args[i+1]
			i++
		default:
			_ = s.writeValue(sess, ErrVal("ERR syntax error"), "SCAN")
			return false
		}
	}
	next, keys := s.store.Scan(sess.db, cursor, pattern, count, typeFilter)
	items := make([]Value, len(keys))
	for i, k := range keys {
		items[i] = BulkStr(k)
	}
	_ = s.writeValue(sess, ArrayVal(BulkStr(strconv.Itoa(next)), ArrayVal(items...)), "SCAN")
	return false
}

func (s *Server) cmdPop(sess *redisSession, cmd string, args []string) bool {
	if len(args) < 1 || len(args) > 2 {
		_ = s.writeValue(sess, wrongArgsErr(cmd), cmd)
		return false
	}
	hasCount := len(args) == 2
	count := 1
	if hasCount {
		c, err := strconv.Atoi(args[1])
		if err != nil || c < 0 {
			_ = s.writeValue(sess, ErrVal("ERR value is out of range, must be positive"), cmd)
			return false
		}
		count = c
	}
	var vals []string
	var ok bool
	var err error
	if cmd == "LPOP" {
		vals, ok, err = s.store.LPop(sess.db, args[0], count)
	} else {
		vals, ok, err = s.store.RPop(sess.db, args[0], count)
	}
	if err != nil {
		_ = s.writeValue(sess, ErrVal(err.Error()), cmd)
		return false
	}
	if !ok {
		if hasCount {
			_ = s.writeValue(sess, NullArray(sess.respVer), cmd)
		} else {
			_ = s.writeValue(sess, NullBulk(sess.respVer), cmd)
		}
		return false
	}
	if hasCount {
		items := make([]Value, len(vals))
		for i, v := range vals {
			items[i] = BulkStr(v)
		}
		_ = s.writeValue(sess, ArrayVal(items...), cmd)
		return false
	}
	_ = s.writeValue(sess, BulkStr(vals[0]), cmd)
	return false
}

func (s *Server) cmdZAdd(sess *redisSession, args []string) bool {
	if len(args) < 3 {
		_ = s.writeValue(sess, wrongArgsErr("ZADD"), "ZADD")
		return false
	}
	key := args[0]
	var opts ZAddOptions
	i := 1
	for i < len(args) {
		switch strings.ToUpper(args[i]) {
		case "NX":
			opts.NX = true
			i++
		case "XX":
			opts.XX = true
			i++
		case "GT":
			opts.GT = true
			i++
		case "LT":
			opts.LT = true
			i++
		case "CH":
			opts.CH = true
			i++
		default:
			goto parsePairs
		}
	}
parsePairs:
	rem := args[i:]
	if len(rem) < 2 || len(rem)%2 != 0 {
		_ = s.writeValue(sess, ErrVal("ERR syntax error"), "ZADD")
		return false
	}
	items := make([]ZMember, 0, len(rem)/2)
	for j := 0; j < len(rem); j += 2 {
		score, err := parseRESPFloat(rem[j])
		if err != nil {
			_ = s.writeValue(sess, ErrVal(ErrNotFloat.Error()), "ZADD")
			return false
		}
		items = append(items, ZMember{Score: score, Member: rem[j+1]})
	}
	n, err := s.store.ZAdd(sess.db, key, items, opts)
	s.replyIntOrErr(sess, "ZADD", n, err)
	return false
}

func (s *Server) cmdZRange(sess *redisSession, args []string) bool {
	if len(args) < 3 {
		_ = s.writeValue(sess, wrongArgsErr("ZRANGE"), "ZRANGE")
		return false
	}
	start, err1 := strconv.Atoi(args[1])
	stop, err2 := strconv.Atoi(args[2])
	if err1 != nil || err2 != nil {
		_ = s.writeValue(sess, ErrVal(ErrNotInteger.Error()), "ZRANGE")
		return false
	}
	rev := false
	withScores := false
	for _, opt := range args[3:] {
		switch strings.ToUpper(opt) {
		case "REV":
			rev = true
		case "WITHSCORES":
			withScores = true
		default:
			_ = s.writeValue(sess, ErrVal("ERR syntax error"), "ZRANGE")
			return false
		}
	}
	members, err := s.store.ZRange(sess.db, args[0], start, stop, rev)
	if err != nil {
		_ = s.writeValue(sess, ErrVal(err.Error()), "ZRANGE")
		return false
	}
	if !withScores {
		items := make([]Value, len(members))
		for i, m := range members {
			items[i] = BulkStr(m.Member)
		}
		_ = s.writeValue(sess, ArrayVal(items...), "ZRANGE")
		return false
	}
	if sess.respVer >= 3 {
		items := make([]Value, len(members))
		for i, m := range members {
			items[i] = ArrayVal(BulkStr(m.Member), DoubleVal(m.Score))
		}
		_ = s.writeValue(sess, ArrayVal(items...), "ZRANGE")
		return false
	}
	items := make([]Value, 0, len(members)*2)
	for _, m := range members {
		items = append(items, BulkStr(m.Member), BulkStr(formatRESPFloat(m.Score)))
	}
	_ = s.writeValue(sess, ArrayVal(items...), "ZRANGE")
	return false
}

func (s *Server) cmdClient(sess *redisSession, args []string) bool {
	if len(args) < 1 {
		_ = s.writeValue(sess, wrongArgsErr("CLIENT"), "CLIENT")
		return false
	}
	sub := strings.ToUpper(args[0])
	switch sub {
	case "SETNAME":
		if len(args) != 2 {
			_ = s.writeValue(sess, wrongArgsErr("CLIENT|SETNAME"), "CLIENT")
			return false
		}
		sess.clientName = args[1]
		_ = s.writeValue(sess, SimpleStr("OK"), "CLIENT")
	case "GETNAME":
		if sess.clientName == "" {
			_ = s.writeValue(sess, NullBulk(sess.respVer), "CLIENT")
		} else {
			_ = s.writeValue(sess, BulkStr(sess.clientName), "CLIENT")
		}
	case "ID":
		_ = s.writeValue(sess, IntVal(sess.numericID), "CLIENT")
	case "PING":
		_ = s.writeValue(sess, SimpleStr("PONG"), "CLIENT")
	case "LIST", "INFO":
		s.mu.RLock()
		var sb strings.Builder
		for _, cs := range s.sessions {
			fmt.Fprintf(&sb, "id=%d addr=%s name=%s db=%d resp=%d sub=%d\n",
				cs.numericID, cs.peer, cs.clientName, cs.db, cs.respVer, s.broker.subCount(cs))
		}
		s.mu.RUnlock()
		_ = s.writeValue(sess, BulkStr(sb.String()), "CLIENT")
	default:
		_ = s.writeValue(sess, ErrVal(fmt.Sprintf("ERR unknown subcommand '%s'", args[0])), "CLIENT")
	}
	return false
}

func (s *Server) cmdConfig(sess *redisSession, args []string, cfg ServerConfig) bool {
	if len(args) < 2 || !strings.EqualFold(args[0], "GET") {
		_ = s.writeValue(sess, ErrVal("ERR only CONFIG GET is supported by simulator"), "CONFIG")
		return false
	}
	reqPassVal := ""
	if cfg.RequirePass != "" {
		reqPassVal = RedactedPlaceholder
	}
	params := []struct{ k, v string }{
		{"databases", strconv.Itoa(cfg.Databases)},
		{"maxclients", strconv.Itoa(cfg.Governance.MaxConnections)},
		{"timeout", strconv.Itoa(cfg.IdleTimeoutSec)},
		{"port", strconv.Itoa(cfg.Port)},
		{"bind", cfg.Host},
		{"proto-max-bulk-len", strconv.Itoa(cfg.MaxBulkLen)},
		{"requirepass", reqPassVal},
	}
	var matched []Pair
	for _, pat := range args[1:] {
		for _, p := range params {
			if GlobMatch(strings.ToLower(pat), p.k) {
				matched = append(matched, Pair{Key: BulkStr(p.k), Val: BulkStr(p.v)})
			}
		}
	}
	if sess.respVer >= 3 {
		_ = s.writeValue(sess, MapVal(matched...), "CONFIG")
		return false
	}
	items := make([]Value, 0, len(matched)*2)
	for _, p := range matched {
		items = append(items, p.Key, p.Val)
	}
	_ = s.writeValue(sess, ArrayVal(items...), "CONFIG")
	return false
}

func (s *Server) cmdCommand(sess *redisSession, args []string) bool {
	if len(args) >= 1 && strings.EqualFold(args[0], "COUNT") {
		_ = s.writeValue(sess, IntVal(int64(len(supportedCommandNames))), "COMMAND")
		return false
	}
	if len(args) >= 1 && strings.EqualFold(args[0], "LIST") {
		items := make([]Value, len(supportedCommandNames))
		for i, name := range supportedCommandNames {
			items[i] = BulkStr(strings.ToLower(name))
		}
		_ = s.writeValue(sess, ArrayVal(items...), "COMMAND")
		return false
	}
	if len(args) >= 1 && strings.EqualFold(args[0], "DOCS") {
		if sess.respVer >= 3 {
			_ = s.writeValue(sess, MapVal(), "COMMAND")
		} else {
			_ = s.writeValue(sess, ArrayVal(), "COMMAND")
		}
		return false
	}
	items := make([]Value, 0, len(supportedCommandNames))
	for _, name := range supportedCommandNames {
		items = append(items, ArrayVal(BulkStr(strings.ToLower(name))))
	}
	_ = s.writeValue(sess, ArrayVal(items...), "COMMAND")
	return false
}

func (s *Server) cmdPubSub(sess *redisSession, args []string) bool {
	if len(args) < 1 {
		_ = s.writeValue(sess, wrongArgsErr("PUBSUB"), "PUBSUB")
		return false
	}
	sub := strings.ToUpper(args[0])
	switch sub {
	case "CHANNELS":
		pat := "*"
		if len(args) >= 2 {
			pat = args[1]
		}
		chs := s.broker.channelsMatching(pat)
		s.replyStrSliceOrErr(sess, "PUBSUB", chs, nil, false)
	case "NUMSUB":
		pairs := s.broker.numSub(args[1:])
		if sess.respVer >= 3 {
			_ = s.writeValue(sess, MapVal(pairs...), "PUBSUB")
		} else {
			items := make([]Value, 0, len(pairs)*2)
			for _, p := range pairs {
				items = append(items, p.Key, p.Val)
			}
			_ = s.writeValue(sess, ArrayVal(items...), "PUBSUB")
		}
	case "NUMPAT":
		_ = s.writeValue(sess, IntVal(int64(s.broker.numPat())), "PUBSUB")
	default:
		_ = s.writeValue(sess, ErrVal(fmt.Sprintf("ERR unknown PUBSUB subcommand '%s'", args[0])), "PUBSUB")
	}
	return false
}

func (s *Server) replyIntOrErr(sess *redisSession, cmd string, v int64, err error) {
	if err != nil {
		_ = s.writeValue(sess, ErrVal(err.Error()), cmd)
		return
	}
	_ = s.writeValue(sess, IntVal(v), cmd)
}

func (s *Server) replyStrSliceOrErr(sess *redisSession, cmd string, vals []string, err error, asSet bool) {
	if err != nil {
		_ = s.writeValue(sess, ErrVal(err.Error()), cmd)
		return
	}
	items := make([]Value, len(vals))
	for i, v := range vals {
		items[i] = BulkStr(v)
	}
	if asSet {
		_ = s.writeValue(sess, SetVal(items...), cmd)
		return
	}
	_ = s.writeValue(sess, ArrayVal(items...), cmd)
}

func (s *Server) buildInfo(cfg ServerConfig, section string) string {
	gst, _ := s.gov.Snapshot(false)
	dbCounts := s.store.DBCounts()
	var sb strings.Builder
	all := section == "all" || section == "default"
	if all || section == "server" {
		fmt.Fprintf(&sb, "# Server\r\nredis_version:%s\r\nredis_mode:standalone\r\ntcp_port:%d\r\nuptime_in_seconds:%d\r\nsimulator:ProtoSim\r\n\r\n",
			cfg.ServerVersion, cfg.Port, gst.UptimeSec)
	}
	if all || section == "clients" {
		fmt.Fprintf(&sb, "# Clients\r\nconnected_clients:%d\r\n\r\n", gst.ActiveConns)
	}
	if all || section == "stats" {
		fmt.Fprintf(&sb, "# Stats\r\ntotal_commands_processed:%d\r\nexpired_keys:%d\r\npubsub_channels:%d\r\npubsub_patterns:%d\r\n\r\n",
			s.totalCommands.Load(), s.store.ExpiredTotal(), len(s.broker.channelsMatching("*")), s.broker.numPat())
	}
	if all || section == "keyspace" {
		sb.WriteString("# Keyspace\r\n")
		for i := 0; i < cfg.Databases; i++ {
			if cnt := dbCounts[i]; cnt > 0 {
				fmt.Fprintf(&sb, "db%d:keys=%d,expires=0,avg_ttl=0\r\n", i, cnt)
			}
		}
		sb.WriteString("\r\n")
	}
	return sb.String()
}

func wrongArgsErr(cmd string) Value {
	return ErrVal(fmt.Sprintf("ERR wrong number of arguments for '%s' command", strings.ToLower(cmd)))
}

var supportedCommandNames = []string{
	"HELLO", "AUTH", "PING", "ECHO", "QUIT", "RESET", "SELECT", "DBSIZE", "FLUSHDB", "FLUSHALL",
	"INFO", "CLIENT", "CONFIG", "COMMAND",
	"GET", "SET", "MGET", "MSET", "INCR", "DECR", "INCRBY", "APPEND", "STRLEN",
	"DEL", "EXISTS", "EXPIRE", "PEXPIRE", "TTL", "PTTL", "PERSIST", "TYPE", "KEYS", "SCAN", "RENAME",
	"HGET", "HSET", "HMGET", "HGETALL", "HDEL", "HEXISTS", "HLEN", "HKEYS", "HVALS",
	"LPUSH", "RPUSH", "LPOP", "RPOP", "LRANGE", "LLEN",
	"SADD", "SREM", "SMEMBERS", "SISMEMBER", "SCARD",
	"ZADD", "ZREM", "ZRANGE", "ZSCORE", "ZCARD",
	"SUBSCRIBE", "UNSUBSCRIBE", "PSUBSCRIBE", "PUNSUBSCRIBE", "PUBLISH", "PUBSUB",
}
