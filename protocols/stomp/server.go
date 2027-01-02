package stomp

import (
	"bufio"
	"crypto/subtle"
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

// ServerStats extends core.ServerGovStats with STOMP broker counters.
type ServerStats struct {
	core.ServerGovStats
	AuthOK        uint64 `json:"authOk"`
	AuthFail      uint64 `json:"authFail"`
	MessagesIn    uint64 `json:"messagesIn"`
	MessagesOut   uint64 `json:"messagesOut"`
	AckedCount    uint64 `json:"ackedCount"`
	NackedCount   uint64 `json:"nackedCount"`
	DLQCount      uint64 `json:"dlqCount"`
	TxCommitted   uint64 `json:"txCommitted"`
	TxAborted     uint64 `json:"txAborted"`
	HeartbeatsTX  uint64 `json:"heartbeatsTx"`
	HeartbeatsRX  uint64 `json:"heartbeatsRx"`
	ErrorFramesTX uint64 `json:"errorFramesTx"`
	ActiveSubs    int    `json:"activeSubs"`
	ActiveTxns    int    `json:"activeTxns"`
}

// DestinationView is a JSON-safe summary of a queue or topic (zero raw []byte).
type DestinationView struct {
	Name          string `json:"name"`
	Kind          string `json:"kind"` // "queue" | "topic"
	Note          string `json:"note"`
	Subscribers   int    `json:"subscribers"`
	PendingCount  int    `json:"pendingCount"`
	TotalIn       uint64 `json:"totalIn"`
	TotalOut      uint64 `json:"totalOut"`
	LastMessageAt string `json:"lastMessageAt"`
	LastPreview   string `json:"lastPreview"`
}

// MessageView is a JSON-safe recent broker message record (zero raw []byte).
type MessageView struct {
	ID           string   `json:"id"`
	Time         string   `json:"time"`
	Destination  string   `json:"destination"`
	Kind         string   `json:"kind"` // "queue" | "topic"
	Sender       string   `json:"sender"`
	ContentType  string   `json:"contentType"`
	Size         int      `json:"size"`
	IsBinary     bool     `json:"isBinary"`
	Body         string   `json:"body"`
	BodyHex      string   `json:"bodyHex,omitempty"`
	Headers      []Header `json:"headers,omitempty"`
	Redeliveries int      `json:"redeliveries"`
	Status       string   `json:"status"` // "queued" | "delivered" | "acked" | "nacked" | "dlq"
}

type brokerMessage struct {
	id           string
	timestamp    string
	destination  string
	sender       string
	headers      []Header
	body         []byte
	redeliveries int
	status       string
}

type pendingDelivery struct {
	ackID string
	msg   *brokerMessage
	subID string
}

type serverSub struct {
	sess      *serverSession
	id        string
	dest      string
	ackMode   string
	unacked   []pendingDelivery
	delivered uint64
}

type txnActionKind int

const (
	txnSend txnActionKind = iota
	txnAck
	txnNack
)

type txnAction struct {
	kind  txnActionKind
	msg   *brokerMessage
	ackID string
}

type serverSession struct {
	id      string
	conn    net.Conn
	peer    string
	peerIP  string
	done    chan struct{}
	onceEnd sync.Once

	writeMu sync.Mutex
	lastTx  atomic.Int64 // UnixMilli
	lastRx  atomic.Int64 // UnixMilli

	mu            sync.RWMutex
	authenticated bool
	version       string
	login         string
	c2sMs         int
	s2cMs         int
	subs          map[string]*serverSub // subID -> sub
	txns          map[string][]txnAction
}

func (sess *serverSession) closeConn() {
	sess.onceEnd.Do(func() {
		close(sess.done)
		_ = sess.conn.Close()
	})
}

func (sess *serverSession) identityLabel() string {
	sess.mu.RLock()
	defer sess.mu.RUnlock()
	if !sess.authenticated {
		return core.Tr("未握手", "Pre-CONNECT")
	}
	user := sess.login
	if user == "" {
		user = "anonymous"
	}
	return fmt.Sprintf("%s (v%s, subs=%d, tx=%d)", user, sess.version, len(sess.subs), len(sess.txns))
}

type destMeta struct {
	name          string
	note          string
	totalIn       uint64
	totalOut      uint64
	lastMessageAt string
	lastPreview   string
}

type deliveryTask struct {
	sess      *serverSession
	sub       *serverSub
	msg       *brokerMessage
	ackID     string
	fromQueue bool
}

// Server is a pure-Go STOMP 1.0 / 1.1 / 1.2 TCP broker simulator.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string
	stopCh     chan struct{}
	rawConns   map[string]net.Conn
	sessions   map[string]*serverSession
	wg         sync.WaitGroup

	brokerMu   sync.Mutex
	dests      map[string]*destMeta
	queues     map[string][]*brokerMessage
	subsByDest map[string][]*serverSub
	rrCursor   map[string]int
	recentMsgs []MessageView

	nextConnID atomic.Uint64
	nextMsgID  atomic.Uint64
	nextAckID  atomic.Uint64

	authOK        atomic.Uint64
	authFail      atomic.Uint64
	messagesIn    atomic.Uint64
	messagesOut   atomic.Uint64
	ackedCount    atomic.Uint64
	nackedCount   atomic.Uint64
	dlqCount      atomic.Uint64
	txCommitted   atomic.Uint64
	txAborted     atomic.Uint64
	heartbeatsTX  atomic.Uint64
	heartbeatsRX  atomic.Uint64
	errorFramesTX atomic.Uint64
}

const maxRecentBrokerMsgs = 200

// NewServer constructs a STOMP broker server.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		cfg:        cfg,
		rawConns:   make(map[string]net.Conn),
		sessions:   make(map[string]*serverSession),
		dests:      make(map[string]*destMeta),
		queues:     make(map[string][]*brokerMessage),
		subsByDest: make(map[string][]*serverSub),
		rrCursor:   make(map[string]int),
	}
	s.syncDestinationsLocked(cfg.Destinations)
	return s
}

func (s *Server) syncDestinationsLocked(list []DestinationConfig) {
	for _, d := range list {
		name := strings.TrimSpace(d.Name)
		if name == "" {
			continue
		}
		if dm, ok := s.dests[name]; ok {
			if d.Note != "" {
				dm.note = d.Note
			}
		} else {
			s.dests[name] = &destMeta{name: name, note: d.Note}
		}
	}
}

func (s *Server) ensureDestLocked(name string) *destMeta {
	dm, ok := s.dests[name]
	if !ok {
		dm = &destMeta{name: name}
		s.dests[name] = dm
	}
	return dm
}

// GetConfig returns a defensive copy of the current server configuration.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.AllowedVersions = append([]string(nil), s.cfg.AllowedVersions...)
	cp.Users = append([]UserConfig(nil), s.cfg.Users...)
	cp.Destinations = append([]DestinationConfig(nil), s.cfg.Destinations...)
	cp.Governance = s.gov.GetConfig()
	return cp
}

// ApplyConfig updates server config live.
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.brokerMu.Lock()
	s.syncDestinationsLocked(cfg.Destinations)
	s.brokerMu.Unlock()
}

// ApplyGovernance updates governance & fault-injection rules live.
func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
}

// ResetStats clears governance and STOMP counters.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.authOK.Store(0)
	s.authFail.Store(0)
	s.messagesIn.Store(0)
	s.messagesOut.Store(0)
	s.ackedCount.Store(0)
	s.nackedCount.Store(0)
	s.dlqCount.Store(0)
	s.txCommitted.Store(0)
	s.txAborted.Store(0)
	s.heartbeatsTX.Store(0)
	s.heartbeatsRX.Store(0)
	s.errorFramesTX.Store(0)
}

// DisconnectConn forcefully disconnects an active TCP session by ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// Start begins listening for STOMP TCP connections.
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
		return fmt.Errorf(core.Tr("启动 STOMP 监听失败 (%s): %w", "Failed to listen STOMP (%s): %w"), addr, err)
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = make(chan struct{})
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln)
	listenAddr := s.listenAddr
	vers := strings.Join(s.cfg.AllowedVersions, ",")
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("STOMP 服务端已启动，监听 %s（支持版本=%s）", "STOMP server started on %s (versions=%s)"), listenAddr, vers), "", false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active raw/session connections cleanly (<2s).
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
	sessions := make([]*serverSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, sess := range sessions {
		sess.closeConn()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("STOMP 服务端已停止", "STOMP server stopped"), "", false)
	s.emitSnapshot()
	return nil
}

// SnapshotMap builds a JSON-safe snapshot for get_snapshot and stomp:data events.
func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	running := s.running
	listenAddr := s.listenAddr
	sessions := make([]*serverSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.RUnlock()

	activeSubs := 0
	activeTxns := 0
	for _, sess := range sessions {
		sess.mu.RLock()
		activeSubs += len(sess.subs)
		activeTxns += len(sess.txns)
		sess.mu.RUnlock()
	}

	s.brokerMu.Lock()
	destViews := make([]DestinationView, 0, len(s.dests))
	for _, dm := range s.dests {
		kind := "queue"
		if IsTopicDestination(dm.name) {
			kind = "topic"
		}
		destViews = append(destViews, DestinationView{
			Name:          dm.name,
			Kind:          kind,
			Note:          dm.note,
			Subscribers:   len(s.subsByDest[dm.name]),
			PendingCount:  len(s.queues[dm.name]),
			TotalIn:       dm.totalIn,
			TotalOut:      dm.totalOut,
			LastMessageAt: dm.lastMessageAt,
			LastPreview:   dm.lastPreview,
		})
	}
	sort.Slice(destViews, func(i, j int) bool { return destViews[i].Name < destViews[j].Name })
	msgs := make([]MessageView, len(s.recentMsgs))
	copy(msgs, s.recentMsgs)
	s.brokerMu.Unlock()

	return map[string]any{
		"running":      running,
		"listenAddr":   listenAddr,
		"config":       s.GetConfig(),
		"conns":        conns,
		"destinations": destViews,
		"messages":     msgs,
		"stats": ServerStats{
			ServerGovStats: gst,
			AuthOK:         s.authOK.Load(),
			AuthFail:       s.authFail.Load(),
			MessagesIn:     s.messagesIn.Load(),
			MessagesOut:    s.messagesOut.Load(),
			AckedCount:     s.ackedCount.Load(),
			NackedCount:    s.nackedCount.Load(),
			DLQCount:       s.dlqCount.Load(),
			TxCommitted:    s.txCommitted.Load(),
			TxAborted:      s.txAborted.Load(),
			HeartbeatsTX:   s.heartbeatsTX.Load(),
			HeartbeatsRX:   s.heartbeatsRX.Load(),
			ErrorFramesTX:  s.errorFramesTX.Load(),
			ActiveSubs:     activeSubs,
			ActiveTxns:     activeTxns,
		},
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("stomp:data", s.SnapshotMap())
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
		fields = []core.FieldDetail{{Name: "STOMP.Frame", Raw: fc, Value: summary}}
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
			ef := Frame{
				Command: CmdERROR,
				Headers: []Header{
					{Key: "message", Value: "Connection rejected"},
					{Key: "content-type", Value: "text/plain"},
				},
				Body: []byte(reason),
			}
			if raw, encErr := ef.Encode(Version12, true); encErr == nil {
				_, _ = conn.Write(raw)
				sum, fc, rhex, fields, _ := DescribeFrame(ef, raw, Version12)
				s.logFrame(core.DirTX, peer, fc, sum, rhex, fields, true)
			}
			_ = conn.Close()
			s.logSys("REJECT", reason, peer, true)
			continue
		}

		seq := s.nextConnID.Add(1)
		id := fmt.Sprintf("stomp-%d", seq)
		hostIP, _, splitErr := net.SplitHostPort(peer)
		if splitErr != nil {
			hostIP = peer
		}
		nowMs := time.Now().UnixMilli()
		sess := &serverSession{
			id:     id,
			conn:   conn,
			peer:   peer,
			peerIP: hostIP,
			done:   make(chan struct{}),
			subs:   make(map[string]*serverSub),
			txns:   make(map[string][]txnAction),
		}
		sess.lastTx.Store(nowMs)
		sess.lastRx.Store(nowMs)

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.rawConns[id] = conn
		s.sessions[id] = sess
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, sess.identityLabel(), func() { sess.closeConn() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), peer, id), peer, false)

		s.wg.Add(1)
		go s.handleConn(sess)
	}
}

func (s *Server) handleConn(sess *serverSession) {
	defer s.wg.Done()
	defer func() {
		sess.closeConn()
		s.cleanupSession(sess)
		s.mu.Lock()
		delete(s.rawConns, sess.id)
		delete(s.sessions, sess.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(sess.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), sess.peer, sess.id), sess.peer, false)
		s.emitSnapshot()
	}()

	br := bufio.NewReaderSize(sess.conn, 16384)
	for {
		cfg := s.GetConfig()
		if cfg.IdleTimeoutSec > 0 {
			_ = sess.conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		} else {
			_ = sess.conn.SetReadDeadline(time.Time{})
		}
		sess.mu.RLock()
		ver := sess.version
		authed := sess.authenticated
		sess.mu.RUnlock()

		f, raw, err := ReadFrame(br, ver, cfg.readLimits())
		if err != nil {
			var ferr *FrameError
			if errors.As(err, &ferr) {
				sum, fc, rhex, fields, _ := DescribeRawError("FRAME_ERR", fmt.Sprintf(core.Tr("协议帧错误: %s", "Framing error: %s"), ferr.Message), ferr.Raw, ferr.Message)
				s.gov.IncRx(len(ferr.Raw))
				s.gov.IncError()
				s.gov.TouchConn(sess.id, len(ferr.Raw), 0, true)
				s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, true)
				s.sendError(sess, ver, ferr.ReceiptID, "Malformed frame", ferr.Message, nil)
				return
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}

		sess.lastRx.Store(time.Now().UnixMilli())
		s.gov.IncRx(len(raw))
		s.gov.TouchConn(sess.id, len(raw), 0, false)

		if f.IsHeartbeat {
			s.heartbeatsRX.Add(1)
			sum, fc, rhex, fields, _ := DescribeFrame(f, raw, ver)
			s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, false)
			continue
		}

		sum, fc, rhex, fields, isErr := DescribeFrame(f, raw, ver)
		s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, isErr)
		s.gov.SetLastSummary(sum)

		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		if s.gov.IsOpDisabled(f.Command) {
			s.sendError(sess, ver, f.GetOrEmpty("receipt"), "Command disabled", fmt.Sprintf(core.Tr("命令 %s 已被服务端禁用", "Command %s is disabled by server policy"), f.Command), nil)
			return
		}
		target := s.faultTarget(sess, f)
		if outcome, hit := s.gov.MatchFault(f.Command, target); hit {
			if s.applyFault(sess, ver, f, outcome) {
				if outcome.Action == core.FaultDisconnect || outcome.Action == core.FaultErrorCode {
					return
				}
				continue
			}
		}

		if !authed {
			if f.Command != CmdCONNECT && f.Command != CmdSTOMP {
				s.sendError(sess, Version12, f.GetOrEmpty("receipt"), "Not connected", core.Tr("必须先发送 CONNECT 或 STOMP 帧", "Must send CONNECT or STOMP frame first"), nil)
				return
			}
			if !s.handleConnect(sess, f, cfg) {
				return
			}
			continue
		}

		if f.Command == CmdCONNECT || f.Command == CmdSTOMP {
			s.sendError(sess, ver, f.GetOrEmpty("receipt"), "Already connected", core.Tr("当前会话已完成握手，禁止重复 CONNECT/STOMP", "Session is already connected"), nil)
			return
		}

		shouldClose := s.handleCommand(sess, ver, f, cfg)
		if shouldClose {
			return
		}
	}
}

func (s *Server) handleConnect(sess *serverSession, f Frame, cfg ServerConfig) bool {
	acceptVer := f.GetOrEmpty("accept-version")
	chosenVer, err := NegotiateVersion(acceptVer, cfg.AllowedVersions)
	if err != nil {
		s.authFail.Add(1)
		extra := []Header{{Key: "version", Value: strings.Join(cfg.AllowedVersions, ",")}}
		s.sendError(sess, Version12, "", "Unsupported STOMP version", err.Error(), extra)
		return false
	}

	login, hasLogin := f.Get("login")
	passcode, _ := f.Get("passcode")
	if !s.checkAuth(cfg, hasLogin, login, passcode) {
		s.authFail.Add(1)
		s.sendError(sess, chosenVer, "", "Authentication failed", core.Tr("用户名或口令校验失败", "Invalid login or passcode"), nil)
		return false
	}

	cx, cy, hbErr := ParseHeartbeat(f.GetOrEmpty("heart-beat"))
	if hbErr != nil {
		s.sendError(sess, chosenVer, "", "Invalid heart-beat", hbErr.Error(), nil)
		return false
	}
	c2sMs, s2cMs := NegotiateHeartbeat(cx, cy, cfg.HeartbeatSendMs, cfg.HeartbeatRecvMs)

	sess.mu.Lock()
	sess.authenticated = true
	sess.version = chosenVer
	sess.login = login
	sess.c2sMs = c2sMs
	sess.s2cMs = s2cMs
	sess.mu.Unlock()

	s.authOK.Add(1)
	s.gov.SetConnIdentity(sess.id, sess.identityLabel())

	resp := Frame{
		Command: CmdCONNECTED,
		Headers: []Header{
			{Key: "version", Value: chosenVer},
			{Key: "session", Value: sess.id},
			{Key: "server", Value: ServerBanner},
			{Key: "heart-beat", Value: fmt.Sprintf("%d,%d", cfg.HeartbeatSendMs, cfg.HeartbeatRecvMs)},
		},
	}
	if err := s.writeFrame(sess, resp, chosenVer); err != nil {
		return false
	}

	if c2sMs > 0 || s2cMs > 0 {
		s.mu.RLock()
		stopCh := s.stopCh
		s.mu.RUnlock()
		s.wg.Add(1)
		go s.heartbeatLoop(sess, stopCh, c2sMs, s2cMs)
	}
	s.emitSnapshot()
	return true
}

func (s *Server) checkAuth(cfg ServerConfig, hasLogin bool, login, passcode string) bool {
	if !cfg.AllowAnonymous {
		if !hasLogin || login == "" {
			return false
		}
		return matchUser(cfg.Users, login, passcode)
	}
	if hasLogin && login != "" {
		// If credentials were explicitly supplied, verify against configured users when present.
		if matchUser(cfg.Users, login, passcode) {
			return true
		}
		for _, u := range cfg.Users {
			if u.Login == login {
				return false
			}
		}
		if passcode != "" {
			return false
		}
	}
	return true
}

func matchUser(users []UserConfig, login, passcode string) bool {
	for _, u := range users {
		if u.Login == login {
			if len(u.Passcode) == len(passcode) && subtle.ConstantTimeCompare([]byte(u.Passcode), []byte(passcode)) == 1 {
				return true
			}
			return false
		}
	}
	return false
}

func (s *Server) heartbeatLoop(sess *serverSession, stopCh <-chan struct{}, c2sMs, s2cMs int) {
	defer s.wg.Done()
	tickMs := 200
	if s2cMs > 0 && s2cMs/2 < tickMs {
		tickMs = s2cMs / 2
	}
	if c2sMs > 0 && c2sMs/2 < tickMs {
		tickMs = c2sMs / 2
	}
	if tickMs < 20 {
		tickMs = 20
	}
	ticker := time.NewTicker(time.Duration(tickMs) * time.Millisecond)
	defer ticker.Stop()

	graceMs := int64(float64(c2sMs) * 2.5)
	if graceMs < 1500 {
		graceMs = 1500
	}

	for {
		select {
		case <-sess.done:
			return
		case <-stopCh:
			return
		case <-ticker.C:
			now := time.Now().UnixMilli()
			if c2sMs > 0 && now-sess.lastRx.Load() > graceMs {
				s.logSys("HB_TIMEOUT", fmt.Sprintf(core.Tr("客户端心跳超时 (%s, 期望 %dms)", "Client heartbeat timeout (%s, expected %dms)"), sess.peer, c2sMs), sess.peer, true)
				sess.closeConn()
				return
			}
			if s2cMs > 0 && now-sess.lastTx.Load() >= int64(s2cMs) {
				if err := s.writeHeartbeat(sess); err != nil {
					return
				}
			}
		}
	}
}

func (s *Server) handleCommand(sess *serverSession, ver string, f Frame, cfg ServerConfig) bool {
	receiptID := f.GetOrEmpty("receipt")

	switch f.Command {
	case CmdSEND:
		dest := f.GetOrEmpty("destination")
		if dest == "" {
			s.sendError(sess, ver, receiptID, "Missing destination", core.Tr("SEND 帧缺少必需的 destination 头部", "SEND frame requires destination header"), nil)
			return true
		}
		msg := s.buildBrokerMessage(dest, sess.login, f)
		if txID := f.GetOrEmpty("transaction"); txID != "" {
			if !s.appendTxnAction(sess, txID, txnAction{kind: txnSend, msg: msg}) {
				s.sendError(sess, ver, receiptID, "Unknown transaction", fmt.Sprintf(core.Tr("事务 %s 不存在", "Transaction %s does not exist"), txID), nil)
				return true
			}
			s.sendReceiptIfRequested(sess, ver, receiptID)
			return false
		}
		deliveries := s.publishMessageLocked(msg)
		s.dispatchDeliveries(deliveries)
		s.sendReceiptIfRequested(sess, ver, receiptID)
		s.emitSnapshot()
		return false

	case CmdSUBSCRIBE:
		dest := f.GetOrEmpty("destination")
		subID := f.GetOrEmpty("id")
		if dest == "" || subID == "" {
			s.sendError(sess, ver, receiptID, "Missing header", core.Tr("SUBSCRIBE 必须同时包含 destination 和 id 头部", "SUBSCRIBE requires both destination and id headers"), nil)
			return true
		}
		ackMode := f.GetOrEmpty("ack")
		if ackMode == "" {
			ackMode = AckAuto
		}
		if ackMode != AckAuto && ackMode != AckClient && ackMode != AckClientIndividual {
			s.sendError(sess, ver, receiptID, "Invalid ack mode", fmt.Sprintf(core.Tr("不支持的 ack 模式: %s", "Unsupported ack mode: %s"), ackMode), nil)
			return true
		}
		if ackMode == AckClientIndividual && ver == Version10 {
			ackMode = AckClient
		}

		sub := &serverSub{sess: sess, id: subID, dest: dest, ackMode: ackMode}
		sess.mu.Lock()
		if _, dup := sess.subs[subID]; dup {
			sess.mu.Unlock()
			s.sendError(sess, ver, receiptID, "Duplicate subscription id", fmt.Sprintf(core.Tr("订阅 ID %s 已存在", "Subscription id %s already exists"), subID), nil)
			return true
		}
		sess.subs[subID] = sub
		sess.mu.Unlock()

		var drain []deliveryTask
		s.brokerMu.Lock()
		s.ensureDestLocked(dest)
		s.subsByDest[dest] = append(s.subsByDest[dest], sub)
		if !IsTopicDestination(dest) && len(s.queues[dest]) > 0 {
			pending := s.queues[dest]
			s.queues[dest] = nil
			for _, msg := range pending {
				task := s.prepareDeliveryLocked(sub, msg, true)
				drain = append(drain, task)
			}
		}
		s.brokerMu.Unlock()

		s.gov.SetConnIdentity(sess.id, sess.identityLabel())
		s.sendReceiptIfRequested(sess, ver, receiptID)
		s.dispatchDeliveries(drain)
		s.emitSnapshot()
		return false

	case CmdUNSUBSCRIBE:
		subID := f.GetOrEmpty("id")
		if subID == "" {
			s.sendError(sess, ver, receiptID, "Missing id", core.Tr("UNSUBSCRIBE 缺少必需的 id 头部", "UNSUBSCRIBE requires id header"), nil)
			return true
		}
		sess.mu.Lock()
		sub, ok := sess.subs[subID]
		if ok {
			delete(sess.subs, subID)
		}
		sess.mu.Unlock()
		if !ok {
			s.sendError(sess, ver, receiptID, "Unknown subscription", fmt.Sprintf(core.Tr("未找到订阅 ID: %s", "Unknown subscription id: %s"), subID), nil)
			return true
		}
		requeued := s.removeSubAndRequeue(sub)
		s.gov.SetConnIdentity(sess.id, sess.identityLabel())
		s.sendReceiptIfRequested(sess, ver, receiptID)
		s.dispatchDeliveries(requeued)
		s.emitSnapshot()
		return false

	case CmdACK:
		ackID := s.extractAckID(f, ver)
		if ackID == "" {
			s.sendError(sess, ver, receiptID, "Missing ack id", core.Tr("ACK 缺少必需的 id（1.2）或 message-id（1.0/1.1）头部", "ACK requires id (1.2) or message-id (1.0/1.1) header"), nil)
			return true
		}
		if txID := f.GetOrEmpty("transaction"); txID != "" {
			if !s.appendTxnAction(sess, txID, txnAction{kind: txnAck, ackID: ackID}) {
				s.sendError(sess, ver, receiptID, "Unknown transaction", fmt.Sprintf(core.Tr("事务 %s 不存在", "Transaction %s does not exist"), txID), nil)
				return true
			}
			s.sendReceiptIfRequested(sess, ver, receiptID)
			return false
		}
		if err := s.applyAck(sess, ackID); err != nil {
			s.sendError(sess, ver, receiptID, "ACK failed", err.Error(), nil)
			return true
		}
		s.sendReceiptIfRequested(sess, ver, receiptID)
		s.emitSnapshot()
		return false

	case CmdNACK:
		if ver == Version10 {
			s.sendError(sess, ver, receiptID, "NACK not supported in 1.0", core.Tr("NACK 命令仅在 STOMP 1.1 / 1.2 中支持", "NACK command requires STOMP 1.1 or 1.2"), nil)
			return true
		}
		ackID := s.extractAckID(f, ver)
		if ackID == "" {
			s.sendError(sess, ver, receiptID, "Missing nack id", core.Tr("NACK 缺少必需的 id（1.2）或 message-id（1.1）头部", "NACK requires id (1.2) or message-id (1.1) header"), nil)
			return true
		}
		if txID := f.GetOrEmpty("transaction"); txID != "" {
			if !s.appendTxnAction(sess, txID, txnAction{kind: txnNack, ackID: ackID}) {
				s.sendError(sess, ver, receiptID, "Unknown transaction", fmt.Sprintf(core.Tr("事务 %s 不存在", "Transaction %s does not exist"), txID), nil)
				return true
			}
			s.sendReceiptIfRequested(sess, ver, receiptID)
			return false
		}
		deliveries, err := s.applyNack(sess, ackID, cfg)
		if err != nil {
			s.sendError(sess, ver, receiptID, "NACK failed", err.Error(), nil)
			return true
		}
		s.sendReceiptIfRequested(sess, ver, receiptID)
		s.dispatchDeliveries(deliveries)
		s.emitSnapshot()
		return false

	case CmdBEGIN:
		txID := f.GetOrEmpty("transaction")
		if txID == "" {
			s.sendError(sess, ver, receiptID, "Missing transaction", core.Tr("BEGIN 缺少必需的 transaction 头部", "BEGIN requires transaction header"), nil)
			return true
		}
		sess.mu.Lock()
		if _, dup := sess.txns[txID]; dup {
			sess.mu.Unlock()
			s.sendError(sess, ver, receiptID, "Duplicate transaction", fmt.Sprintf(core.Tr("事务 %s 已开启", "Transaction %s is already active"), txID), nil)
			return true
		}
		sess.txns[txID] = []txnAction{}
		sess.mu.Unlock()
		s.gov.SetConnIdentity(sess.id, sess.identityLabel())
		s.sendReceiptIfRequested(sess, ver, receiptID)
		s.emitSnapshot()
		return false

	case CmdCOMMIT:
		txID := f.GetOrEmpty("transaction")
		if txID == "" {
			s.sendError(sess, ver, receiptID, "Missing transaction", core.Tr("COMMIT 缺少必需的 transaction 头部", "COMMIT requires transaction header"), nil)
			return true
		}
		sess.mu.Lock()
		actions, ok := sess.txns[txID]
		if ok {
			delete(sess.txns, txID)
		}
		sess.mu.Unlock()
		if !ok {
			s.sendError(sess, ver, receiptID, "Unknown transaction", fmt.Sprintf(core.Tr("事务 %s 不存在", "Transaction %s does not exist"), txID), nil)
			return true
		}
		var deliveries []deliveryTask
		for _, act := range actions {
			switch act.kind {
			case txnSend:
				deliveries = append(deliveries, s.publishMessageLocked(act.msg)...)
			case txnAck:
				_ = s.applyAck(sess, act.ackID)
			case txnNack:
				d, _ := s.applyNack(sess, act.ackID, cfg)
				deliveries = append(deliveries, d...)
			}
		}
		s.txCommitted.Add(1)
		s.gov.SetConnIdentity(sess.id, sess.identityLabel())
		s.dispatchDeliveries(deliveries)
		s.sendReceiptIfRequested(sess, ver, receiptID)
		s.emitSnapshot()
		return false

	case CmdABORT:
		txID := f.GetOrEmpty("transaction")
		if txID == "" {
			s.sendError(sess, ver, receiptID, "Missing transaction", core.Tr("ABORT 缺少必需的 transaction 头部", "ABORT requires transaction header"), nil)
			return true
		}
		sess.mu.Lock()
		_, ok := sess.txns[txID]
		if ok {
			delete(sess.txns, txID)
		}
		sess.mu.Unlock()
		if !ok {
			s.sendError(sess, ver, receiptID, "Unknown transaction", fmt.Sprintf(core.Tr("事务 %s 不存在", "Transaction %s does not exist"), txID), nil)
			return true
		}
		s.txAborted.Add(1)
		s.gov.SetConnIdentity(sess.id, sess.identityLabel())
		s.sendReceiptIfRequested(sess, ver, receiptID)
		s.emitSnapshot()
		return false

	case CmdDISCONNECT:
		if receiptID != "" {
			s.sendReceiptIfRequested(sess, ver, receiptID)
			// Brief linger so client receives final RECEIPT before socket shutdown (STOMP 1.2 §Connection Lingering).
			time.Sleep(25 * time.Millisecond)
		}
		return true

	default:
		s.sendError(sess, ver, receiptID, "Unknown command", fmt.Sprintf(core.Tr("未知命令: %s", "Unknown command: %s"), f.Command), nil)
		return true
	}
}

func (s *Server) extractAckID(f Frame, ver string) string {
	if ver == Version12 {
		return f.GetOrEmpty("id")
	}
	if id := f.GetOrEmpty("id"); id != "" {
		return id
	}
	return f.GetOrEmpty("message-id")
}

func (s *Server) appendTxnAction(sess *serverSession, txID string, act txnAction) bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	list, ok := sess.txns[txID]
	if !ok {
		return false
	}
	sess.txns[txID] = append(list, act)
	return true
}

func (s *Server) buildBrokerMessage(dest, sender string, f Frame) *brokerMessage {
	id := fmt.Sprintf("msg-%d", s.nextMsgID.Add(1))
	userHeaders := make([]Header, 0, len(f.Headers))
	for _, h := range f.Headers {
		switch h.Key {
		case "destination", "transaction", "receipt", "content-length":
			continue
		default:
			userHeaders = append(userHeaders, h)
		}
	}
	bodyCopy := make([]byte, len(f.Body))
	copy(bodyCopy, f.Body)
	if sender == "" {
		sender = "anonymous"
	}
	return &brokerMessage{
		id:          id,
		timestamp:   time.Now().Format("15:04:05.000"),
		destination: dest,
		sender:      sender,
		headers:     userHeaders,
		body:        bodyCopy,
		status:      "queued",
	}
}

func (s *Server) recordMessageViewLocked(msg *brokerMessage) {
	text, isBin, bhex := FormatBodyForUI(msg.body)
	if len(text) > 1024 {
		text = text[:1024] + "..."
	}
	contentType := ""
	for _, h := range msg.headers {
		if h.Key == "content-type" {
			contentType = h.Value
			break
		}
	}
	kind := "queue"
	if IsTopicDestination(msg.destination) {
		kind = "topic"
	}
	mv := MessageView{
		ID:           msg.id,
		Time:         msg.timestamp,
		Destination:  msg.destination,
		Kind:         kind,
		Sender:       msg.sender,
		ContentType:  contentType,
		Size:         len(msg.body),
		IsBinary:     isBin,
		Body:         text,
		BodyHex:      bhex,
		Headers:      append([]Header(nil), msg.headers...),
		Redeliveries: msg.redeliveries,
		Status:       msg.status,
	}
	s.recentMsgs = append([]MessageView{mv}, s.recentMsgs...)
	if len(s.recentMsgs) > maxRecentBrokerMsgs {
		s.recentMsgs = s.recentMsgs[:maxRecentBrokerMsgs]
	}
}

func (s *Server) updateRecentMsgStatusLocked(msgID, status string, redeliveries int) {
	for i := range s.recentMsgs {
		if s.recentMsgs[i].ID == msgID {
			s.recentMsgs[i].Status = status
			s.recentMsgs[i].Redeliveries = redeliveries
			return
		}
	}
}

func (s *Server) publishMessageLocked(msg *brokerMessage) []deliveryTask {
	s.messagesIn.Add(1)
	s.brokerMu.Lock()
	defer s.brokerMu.Unlock()
	dm := s.ensureDestLocked(msg.destination)
	dm.totalIn++
	dm.lastMessageAt = msg.timestamp
	preview, isBin, _ := FormatBodyForUI(msg.body)
	if isBin && len(preview) > 48 {
		preview = preview[:48] + "..."
	} else if r := []rune(preview); len(r) > 64 {
		preview = string(r[:64]) + "..."
	}
	dm.lastPreview = preview

	subs := s.subsByDest[msg.destination]
	var tasks []deliveryTask
	if IsTopicDestination(msg.destination) {
		msg.status = "delivered"
		for _, sub := range subs {
			tasks = append(tasks, s.prepareDeliveryLocked(sub, msg, false))
		}
		s.recordMessageViewLocked(msg)
		return tasks
	}

	// Queue semantics: point-to-point round-robin; buffer if no active subscriber.
	if len(subs) == 0 {
		msg.status = "queued"
		s.queues[msg.destination] = append(s.queues[msg.destination], msg)
		s.recordMessageViewLocked(msg)
		return nil
	}
	idx := s.rrCursor[msg.destination] % len(subs)
	s.rrCursor[msg.destination] = idx + 1
	target := subs[idx]
	msg.status = "delivered"
	s.recordMessageViewLocked(msg)
	tasks = append(tasks, s.prepareDeliveryLocked(target, msg, true))
	return tasks
}

func (s *Server) prepareDeliveryLocked(sub *serverSub, msg *brokerMessage, fromQueue bool) deliveryTask {
	sub.sess.mu.RLock()
	ver := sub.sess.version
	sub.sess.mu.RUnlock()

	var ackID string
	if sub.ackMode != AckAuto {
		if ver == Version12 {
			ackID = fmt.Sprintf("ack-%d", s.nextAckID.Add(1))
		} else {
			ackID = msg.id
		}
		sub.unacked = append(sub.unacked, pendingDelivery{ackID: ackID, msg: msg, subID: sub.id})
	}
	sub.delivered++
	if dm, ok := s.dests[msg.destination]; ok {
		dm.totalOut++
	}
	msg.status = "delivered"
	s.updateRecentMsgStatusLocked(msg.id, "delivered", msg.redeliveries)
	return deliveryTask{sess: sub.sess, sub: sub, msg: msg, ackID: ackID, fromQueue: fromQueue}
}

func (s *Server) dispatchDeliveries(tasks []deliveryTask) {
	for _, t := range tasks {
		t.sess.mu.RLock()
		ver := t.sess.version
		t.sess.mu.RUnlock()

		f := Frame{
			Command: CmdMESSAGE,
			Headers: []Header{
				{Key: "subscription", Value: t.sub.id},
				{Key: "message-id", Value: t.msg.id},
				{Key: "destination", Value: t.msg.destination},
			},
			Body: t.msg.body,
		}
		if t.ackID != "" {
			f.Add("ack", t.ackID)
		}
		for _, h := range t.msg.headers {
			if h.Key == "subscription" || h.Key == "message-id" || h.Key == "destination" || h.Key == "ack" || h.Key == "content-length" {
				continue
			}
			f.Add(h.Key, h.Value)
		}
		if err := s.writeFrame(t.sess, f, ver); err != nil {
			if t.fromQueue && t.ackID != "" {
				s.requeueSingleDelivery(t.sub, t.ackID)
			}
			continue
		}
		s.messagesOut.Add(1)
	}
}

func (s *Server) requeueSingleDelivery(sub *serverSub, ackID string) {
	s.brokerMu.Lock()
	defer s.brokerMu.Unlock()
	for i, pd := range sub.unacked {
		if pd.ackID == ackID {
			sub.unacked = append(sub.unacked[:i], sub.unacked[i+1:]...)
			pd.msg.status = "queued"
			s.queues[pd.msg.destination] = append([]*brokerMessage{pd.msg}, s.queues[pd.msg.destination]...)
			s.updateRecentMsgStatusLocked(pd.msg.id, "queued", pd.msg.redeliveries)
			return
		}
	}
}

func (s *Server) applyAck(sess *serverSession, ackID string) error {
	sess.mu.RLock()
	subs := make([]*serverSub, 0, len(sess.subs))
	for _, sub := range sess.subs {
		subs = append(subs, sub)
	}
	sess.mu.RUnlock()

	s.brokerMu.Lock()
	defer s.brokerMu.Unlock()
	for _, sub := range subs {
		for i, pd := range sub.unacked {
			if pd.ackID == ackID || pd.msg.id == ackID {
				var acked []pendingDelivery
				if sub.ackMode == AckClient {
					acked = append([]pendingDelivery(nil), sub.unacked[:i+1]...)
					sub.unacked = append([]pendingDelivery(nil), sub.unacked[i+1:]...)
				} else {
					acked = []pendingDelivery{pd}
					sub.unacked = append(sub.unacked[:i], sub.unacked[i+1:]...)
				}
				for _, a := range acked {
					a.msg.status = "acked"
					s.updateRecentMsgStatusLocked(a.msg.id, "acked", a.msg.redeliveries)
					s.ackedCount.Add(1)
				}
				return nil
			}
		}
	}
	return fmt.Errorf(core.Tr("未找到待确认句柄: %s", "Unknown ack id: %s"), ackID)
}

func (s *Server) applyNack(sess *serverSession, ackID string, cfg ServerConfig) ([]deliveryTask, error) {
	sess.mu.RLock()
	subs := make([]*serverSub, 0, len(sess.subs))
	for _, sub := range sess.subs {
		subs = append(subs, sub)
	}
	sess.mu.RUnlock()

	var tasks []deliveryTask
	s.brokerMu.Lock()
	defer s.brokerMu.Unlock()
	for _, sub := range subs {
		for i, pd := range sub.unacked {
			if pd.ackID == ackID || pd.msg.id == ackID {
				var rejected []pendingDelivery
				if sub.ackMode == AckClient {
					rejected = append([]pendingDelivery(nil), sub.unacked[:i+1]...)
					sub.unacked = append([]pendingDelivery(nil), sub.unacked[i+1:]...)
				} else {
					rejected = []pendingDelivery{pd}
					sub.unacked = append(sub.unacked[:i], sub.unacked[i+1:]...)
				}
				for _, r := range rejected {
					s.nackedCount.Add(1)
					r.msg.redeliveries++
					sendToDLQ := cfg.NackPolicy == "dlq" || r.msg.redeliveries > cfg.MaxRedeliveries
					if sendToDLQ {
						r.msg.status = "dlq"
						s.updateRecentMsgStatusLocked(r.msg.id, "dlq", r.msg.redeliveries)
						dlqMsg := &brokerMessage{
							id:          fmt.Sprintf("msg-%d", s.nextMsgID.Add(1)),
							timestamp:   time.Now().Format("15:04:05.000"),
							destination: cfg.DLQDestination,
							sender:      r.msg.sender,
							headers: append(append([]Header(nil), r.msg.headers...),
								Header{Key: "x-original-destination", Value: r.msg.destination},
								Header{Key: "x-redeliveries", Value: strconv.Itoa(r.msg.redeliveries)},
								Header{Key: "x-reason", Value: "nack"},
							),
							body:   append([]byte(nil), r.msg.body...),
							status: "queued",
						}
						s.dlqCount.Add(1)
						dm := s.ensureDestLocked(cfg.DLQDestination)
						dm.totalIn++
						dm.lastMessageAt = dlqMsg.timestamp
						p, _, _ := FormatBodyForUI(dlqMsg.body)
						if len(p) > 64 {
							p = p[:64] + "..."
						}
						dm.lastPreview = p
						dlqSubs := s.subsByDest[cfg.DLQDestination]
						if len(dlqSubs) > 0 {
							idx := s.rrCursor[cfg.DLQDestination] % len(dlqSubs)
							s.rrCursor[cfg.DLQDestination] = idx + 1
							s.recordMessageViewLocked(dlqMsg)
							tasks = append(tasks, s.prepareDeliveryLocked(dlqSubs[idx], dlqMsg, true))
						} else {
							s.queues[cfg.DLQDestination] = append(s.queues[cfg.DLQDestination], dlqMsg)
							s.recordMessageViewLocked(dlqMsg)
						}
					} else if !IsTopicDestination(r.msg.destination) {
						r.msg.status = "queued"
						s.updateRecentMsgStatusLocked(r.msg.id, "queued", r.msg.redeliveries)
						destSubs := s.subsByDest[r.msg.destination]
						if len(destSubs) > 0 {
							idx := s.rrCursor[r.msg.destination] % len(destSubs)
							s.rrCursor[r.msg.destination] = idx + 1
							tasks = append(tasks, s.prepareDeliveryLocked(destSubs[idx], r.msg, true))
						} else {
							s.queues[r.msg.destination] = append(s.queues[r.msg.destination], r.msg)
						}
					} else {
						r.msg.status = "nacked"
						s.updateRecentMsgStatusLocked(r.msg.id, "nacked", r.msg.redeliveries)
					}
				}
				return tasks, nil
			}
		}
	}
	return nil, fmt.Errorf(core.Tr("未找到待拒绝句柄: %s", "Unknown nack id: %s"), ackID)
}

func (s *Server) removeSubAndRequeue(sub *serverSub) []deliveryTask {
	var tasks []deliveryTask
	s.brokerMu.Lock()
	defer s.brokerMu.Unlock()
	list := s.subsByDest[sub.dest]
	next := make([]*serverSub, 0, len(list))
	for _, it := range list {
		if it != sub {
			next = append(next, it)
		}
	}
	if len(next) == 0 {
		delete(s.subsByDest, sub.dest)
	} else {
		s.subsByDest[sub.dest] = next
	}
	if len(sub.unacked) > 0 {
		for _, pd := range sub.unacked {
			if IsTopicDestination(pd.msg.destination) {
				continue
			}
			pd.msg.status = "queued"
			s.updateRecentMsgStatusLocked(pd.msg.id, "queued", pd.msg.redeliveries)
			if len(next) > 0 {
				idx := s.rrCursor[pd.msg.destination] % len(next)
				s.rrCursor[pd.msg.destination] = idx + 1
				tasks = append(tasks, s.prepareDeliveryLocked(next[idx], pd.msg, true))
			} else {
				s.queues[pd.msg.destination] = append(s.queues[pd.msg.destination], pd.msg)
			}
		}
		sub.unacked = nil
	}
	return tasks
}

func (s *Server) cleanupSession(sess *serverSession) {
	sess.mu.Lock()
	subs := make([]*serverSub, 0, len(sess.subs))
	for _, sub := range sess.subs {
		subs = append(subs, sub)
	}
	sess.subs = make(map[string]*serverSub)
	sess.txns = make(map[string][]txnAction) // Uncommitted transactions implicitly aborted.
	sess.mu.Unlock()

	var requeued []deliveryTask
	for _, sub := range subs {
		requeued = append(requeued, s.removeSubAndRequeue(sub)...)
	}
	s.dispatchDeliveries(requeued)
}

func (s *Server) sendReceiptIfRequested(sess *serverSession, ver, receiptID string) {
	if receiptID == "" {
		return
	}
	_ = s.writeFrame(sess, Frame{
		Command: CmdRECEIPT,
		Headers: []Header{{Key: "receipt-id", Value: receiptID}},
	}, ver)
}

func (s *Server) sendError(sess *serverSession, ver, receiptID, shortMsg, detail string, extra []Header) {
	if ver == "" {
		ver = Version12
	}
	headers := make([]Header, 0, len(extra)+4)
	if receiptID != "" {
		headers = append(headers, Header{Key: "receipt-id", Value: receiptID})
	}
	headers = append(headers, Header{Key: "message", Value: shortMsg})
	headers = append(headers, Header{Key: "content-type", Value: "text/plain"})
	headers = append(headers, extra...)
	ef := Frame{
		Command: CmdERROR,
		Headers: headers,
		Body:    []byte(detail),
	}
	s.errorFramesTX.Add(1)
	s.gov.IncError()
	_ = s.writeFrame(sess, ef, ver)
}

func (s *Server) writeFrame(sess *serverSession, f Frame, ver string) error {
	raw, err := f.Encode(ver, true)
	if err != nil {
		return err
	}
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, werr := sess.conn.Write(raw)
	if werr == nil {
		sess.lastTx.Store(time.Now().UnixMilli())
	}
	sess.writeMu.Unlock()
	if werr != nil {
		return werr
	}
	sum, fc, rhex, fields, isErr := DescribeFrame(f, raw, ver)
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sess.id, 0, len(raw), isErr)
	s.gov.SetLastSummary(sum)
	s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, isErr)
	return nil
}

func (s *Server) writeHeartbeat(sess *serverSession) error {
	raw := []byte("\n")
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, werr := sess.conn.Write(raw)
	if werr == nil {
		sess.lastTx.Store(time.Now().UnixMilli())
	}
	sess.writeMu.Unlock()
	if werr != nil {
		return werr
	}
	s.heartbeatsTX.Add(1)
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sess.id, 0, len(raw), false)
	sum, fc, rhex, fields, _ := DescribeFrame(Frame{IsHeartbeat: true, EOL: "\n"}, raw, Version12)
	s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, false)
	return nil
}

func (s *Server) writeRawFault(sess *serverSession, fc, summary string, raw []byte, reason string) {
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, werr := sess.conn.Write(raw)
	if werr == nil {
		sess.lastTx.Store(time.Now().UnixMilli())
	}
	sess.writeMu.Unlock()
	if werr != nil {
		return
	}
	s.gov.IncTx(len(raw))
	s.gov.IncError()
	s.gov.TouchConn(sess.id, 0, len(raw), true)
	sum, outFC, rhex, fields, isErr := DescribeRawError(fc, summary, raw, reason)
	s.logFrame(core.DirTX, sess.peer, outFC, sum, rhex, fields, isErr)
}

func (s *Server) faultTarget(sess *serverSession, f Frame) string {
	parts := []string{sess.peerIP}
	if d := f.GetOrEmpty("destination"); d != "" {
		parts = append(parts, d)
	}
	if sess.login != "" {
		parts = append(parts, sess.login)
	}
	return strings.Join(parts, " ")
}

func (s *Server) applyFault(sess *serverSession, ver string, f Frame, outcome core.FaultOutcome) bool {
	if outcome.Delay > 0 {
		time.Sleep(outcome.Delay)
	}
	switch outcome.Action {
	case core.FaultDelay:
		return false
	case core.FaultDrop:
		s.gov.IncDropped()
		s.logSys("FAULT_DROP", fmt.Sprintf(core.Tr("异常注入：静默丢弃帧 %s (%s)", "Fault injection: dropped %s (%s)"), f.Command, outcome.RuleID), sess.peer, true)
		return true
	case core.FaultDisconnect:
		s.gov.IncDropped()
		s.logSys("FAULT_DISC", fmt.Sprintf(core.Tr("异常注入：强制断开 (%s)", "Fault injection: disconnected (%s)"), outcome.RuleID), sess.peer, true)
		sess.closeConn()
		return true
	case core.FaultTruncate:
		raw := []byte("RECEIPT\nreceipt-id:fault\n\n\x00")
		if r := f.GetOrEmpty("receipt"); r != "" {
			raw = []byte(fmt.Sprintf("RECEIPT\nreceipt-id:%s\n\n\x00", r))
		}
		trunc := core.ApplyFrameFault(core.FaultTruncate, raw)
		s.writeRawFault(sess, "FAULT_TRUNC", core.Tr("异常注入：截断应答帧", "Fault injection: truncated frame"), trunc, outcome.Note)
		return true
	case core.FaultCorruptChecksum:
		raw := []byte("ERROR\nmalformed-header-without-colon\n\nmissing-nul")
		s.writeRawFault(sess, "FAULT_CORRUPT", core.Tr("异常注入：畸形帧（无冒号/无终止 NUL）", "Fault injection: malformed frame"), raw, outcome.Note)
		return true
	case core.FaultErrorCode:
		code := outcome.ErrorCode
		if code == "" {
			code = "FAULT_INJECTED"
		}
		note := outcome.Note
		if note == "" {
			note = core.Tr("模拟器注入错误", "Fault injected by simulator")
		}
		s.sendError(sess, ver, f.GetOrEmpty("receipt"), code, note, nil)
		return true
	default:
		return false
	}
}

// --- Broker UI Control Methods ---

// BrokerPublish publishes a message directly from the server UI into a queue or topic.
func (s *Server) BrokerPublish(dest, body, contentType string, extraHeaders []Header) (MessageView, error) {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return MessageView{}, errors.New(core.Tr("目标地址不能为空", "Destination cannot be empty"))
	}
	if contentType == "" {
		contentType = "text/plain"
	}
	headers := []Header{{Key: "content-type", Value: contentType}}
	headers = append(headers, extraHeaders...)
	msg := &brokerMessage{
		id:          fmt.Sprintf("msg-%d", s.nextMsgID.Add(1)),
		timestamp:   time.Now().Format("15:04:05.000"),
		destination: dest,
		sender:      "broker",
		headers:     headers,
		body:        []byte(body),
		status:      "queued",
	}
	deliveries := s.publishMessageLocked(msg)
	s.dispatchDeliveries(deliveries)
	s.emitSnapshot()

	text, isBin, bhex := FormatBodyForUI(msg.body)
	kind := "queue"
	if IsTopicDestination(dest) {
		kind = "topic"
	}
	return MessageView{
		ID:          msg.id,
		Time:        msg.timestamp,
		Destination: dest,
		Kind:        kind,
		Sender:      "broker",
		ContentType: contentType,
		Size:        len(msg.body),
		IsBinary:    isBin,
		Body:        text,
		BodyHex:     bhex,
		Headers:     headers,
		Status:      msg.status,
	}, nil
}

// AddDestination registers a destination in the broker view and config.
func (s *Server) AddDestination(name, note string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New(core.Tr("目标名称不能为空", "Destination name cannot be empty"))
	}
	s.brokerMu.Lock()
	dm := s.ensureDestLocked(name)
	if note != "" {
		dm.note = note
	}
	s.brokerMu.Unlock()

	s.mu.Lock()
	found := false
	for i := range s.cfg.Destinations {
		if s.cfg.Destinations[i].Name == name {
			s.cfg.Destinations[i].Note = note
			found = true
			break
		}
	}
	if !found {
		s.cfg.Destinations = append(s.cfg.Destinations, DestinationConfig{Name: name, Note: note})
	}
	s.mu.Unlock()
	s.emitSnapshot()
	return nil
}

// DeleteDestination removes a destination entry (clears pending queue).
func (s *Server) DeleteDestination(name string) {
	s.brokerMu.Lock()
	delete(s.dests, name)
	delete(s.queues, name)
	s.brokerMu.Unlock()

	s.mu.Lock()
	out := make([]DestinationConfig, 0, len(s.cfg.Destinations))
	for _, d := range s.cfg.Destinations {
		if d.Name != name {
			out = append(out, d)
		}
	}
	s.cfg.Destinations = out
	s.mu.Unlock()
	s.emitSnapshot()
}

// PurgeDestination empties pending buffered messages for a queue.
func (s *Server) PurgeDestination(name string) {
	s.brokerMu.Lock()
	delete(s.queues, name)
	s.brokerMu.Unlock()
	s.emitSnapshot()
}

// ClearRecentMessages empties the broker recent messages history list.
func (s *Server) ClearRecentMessages() {
	s.brokerMu.Lock()
	s.recentMsgs = nil
	s.brokerMu.Unlock()
	s.emitSnapshot()
}
