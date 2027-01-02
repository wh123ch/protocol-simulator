package zeromq

import (
	"bytes"
	"encoding/json"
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

// ServerStats extends core.ServerGovStats with ZeroMQ counters.
type ServerStats struct {
	core.ServerGovStats
	MessagesIn     uint64 `json:"messagesIn"`
	MessagesOut    uint64 `json:"messagesOut"`
	PublishedCount uint64 `json:"publishedCount"`
	SubFramesIn    uint64 `json:"subFramesIn"`
	PingsRX        uint64 `json:"pingsRx"`
	PongsTX        uint64 `json:"pongsTx"`
	ErrorFramesTX  uint64 `json:"errorFramesTx"`
	RejectedPeers  uint64 `json:"rejectedPeers"`
	ActiveSubs     int    `json:"activeSubs"`
}

// PartView is a JSON-safe view of a single ZMTP frame part (zero raw []byte).
type PartView struct {
	Index    int    `json:"index"`
	Size     int    `json:"size"`
	IsBinary bool   `json:"isBinary"`
	Text     string `json:"text"`
	Hex      string `json:"hex,omitempty"`
}

// MessageView is a JSON-safe inbox/published message record (zero raw []byte).
type MessageView struct {
	ID         uint64     `json:"id"`
	Time       string     `json:"time"`
	Direction  string     `json:"direction"` // "IN" | "OUT"
	SocketType string     `json:"socketType"`
	Peer       string     `json:"peer"`
	Topic      string     `json:"topic,omitempty"`
	Parts      []PartView `json:"parts"`
	TotalBytes int        `json:"totalBytes"`
	Summary    string     `json:"summary"`
}

// SubEntryView exposes a peer's active PUB/SUB prefix subscriptions.
type SubEntryView struct {
	ConnID   string `json:"connId"`
	Peer     string `json:"peer"`
	Identity string `json:"identity"`
	Prefix   string `json:"prefix"`
	Count    int    `json:"count"`
}

// PeerView summarizes an active ZMTP session for UI pickers.
type PeerView struct {
	ID             string `json:"id"`
	RemoteAddr     string `json:"remoteAddr"`
	PeerSocketType string `json:"peerSocketType"`
	PeerIdentity   string `json:"peerIdentity"`
	PeerVersion    string `json:"peerVersion"`
	Handshaked     bool   `json:"handshaked"`
	SubCount       int    `json:"subCount"`
}

type serverSession struct {
	id      string
	conn    net.Conn
	peer    string
	peerIP  string
	done    chan struct{}
	onceEnd sync.Once
	writeMu sync.Mutex

	mu             sync.RWMutex
	handshaked     bool
	peerSocketType string
	peerIdentity   string
	peerVersion    string
	subs           map[string]int // prefix -> refcount (RFC 23 additive)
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
	if !sess.handshaked {
		return core.Tr("未握手", "Pre-READY")
	}
	id := sess.peerIdentity
	if id == "" {
		id = "-"
	}
	if sess.peerSocketType == SockSUB || sess.peerSocketType == SockXSUB {
		return fmt.Sprintf("%s (%s, v%s, subs=%d)", sess.peerSocketType, id, sess.peerVersion, len(sess.subs))
	}
	return fmt.Sprintf("%s (%s, v%s)", sess.peerSocketType, id, sess.peerVersion)
}

func (sess *serverSession) addSub(prefix string) int {
	sess.mu.Lock()
	sess.subs[prefix]++
	n := sess.subs[prefix]
	sess.mu.Unlock()
	return n
}

func (sess *serverSession) removeSub(prefix string) int {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	n := sess.subs[prefix]
	if n <= 1 {
		delete(sess.subs, prefix)
		return 0
	}
	sess.subs[prefix] = n - 1
	return n - 1
}

func (sess *serverSession) matchesTopic(firstFrame []byte) bool {
	sess.mu.RLock()
	defer sess.mu.RUnlock()
	for pfx, cnt := range sess.subs {
		if cnt <= 0 {
			continue
		}
		if pfx == "" || bytes.HasPrefix(firstFrame, []byte(pfx)) {
			return true
		}
	}
	return false
}

const maxServerInbox = 200

// Server is a pure-Go ZeroMQ (ZMTP 3.0, NULL plaintext) TCP server simulator.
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

	inboxMu sync.Mutex
	inbox   []MessageView

	nextConnID atomic.Uint64
	nextMsgID  atomic.Uint64

	messagesIn     atomic.Uint64
	messagesOut    atomic.Uint64
	publishedCount atomic.Uint64
	subFramesIn    atomic.Uint64
	pingsRX        atomic.Uint64
	pongsTX        atomic.Uint64
	errorFramesTX  atomic.Uint64
	rejectedPeers  atomic.Uint64
}

// NewServer constructs a ZeroMQ ZMTP 3.0 server simulator.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		cfg:      cfg,
		rawConns: make(map[string]net.Conn),
		sessions: make(map[string]*serverSession),
	}
}

// GetConfig returns a defensive copy of the current ServerConfig.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	return cp
}

// ApplyConfig updates ServerConfig live.
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

// ApplyGovernance updates governance & fault-injection rules live.
func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
}

// ResetStats clears governance and ZeroMQ runtime counters.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.messagesIn.Store(0)
	s.messagesOut.Store(0)
	s.publishedCount.Store(0)
	s.subFramesIn.Store(0)
	s.pingsRX.Store(0)
	s.pongsTX.Store(0)
	s.errorFramesTX.Store(0)
	s.rejectedPeers.Store(0)
}

// ClearMessages empties the server inbox/history.
func (s *Server) ClearMessages() {
	s.inboxMu.Lock()
	s.inbox = nil
	s.inboxMu.Unlock()
	s.emitSnapshot()
}

// DisconnectConn forcefully disconnects an active TCP session by ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// Start begins listening for ZMTP 3.0 TCP connections.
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
		return fmt.Errorf(core.Tr("启动 ZeroMQ 监听失败 (%s): %w", "Failed to listen ZeroMQ (%s): %w"), addr, err)
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = make(chan struct{})
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln)
	listenAddr := s.listenAddr
	sockType := s.cfg.SocketType
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("ZeroMQ (ZMTP 3.0) 服务端已启动，监听 %s（Socket-Type=%s，机制=NULL）", "ZeroMQ (ZMTP 3.0) server started on %s (Socket-Type=%s, mech=NULL)"), listenAddr, sockType), "", false)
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
	s.logSys("STOP", core.Tr("ZeroMQ 服务端已停止", "ZeroMQ server stopped"), "", false)
	s.emitSnapshot()
	return nil
}

// SnapshotMap builds a JSON-safe snapshot for get_snapshot and zeromq:data events.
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

	peers := make([]PeerView, 0, len(sessions))
	var subs []SubEntryView
	for _, sess := range sessions {
		sess.mu.RLock()
		pv := PeerView{
			ID:             sess.id,
			RemoteAddr:     sess.peer,
			PeerSocketType: sess.peerSocketType,
			PeerIdentity:   sess.peerIdentity,
			PeerVersion:    sess.peerVersion,
			Handshaked:     sess.handshaked,
			SubCount:       len(sess.subs),
		}
		for pfx, cnt := range sess.subs {
			subs = append(subs, SubEntryView{
				ConnID:   sess.id,
				Peer:     sess.peer,
				Identity: sess.peerIdentity,
				Prefix:   pfx,
				Count:    cnt,
			})
		}
		sess.mu.RUnlock()
		peers = append(peers, pv)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].ID < peers[j].ID })
	sort.Slice(subs, func(i, j int) bool {
		if subs[i].Prefix != subs[j].Prefix {
			return subs[i].Prefix < subs[j].Prefix
		}
		return subs[i].ConnID < subs[j].ConnID
	})

	s.inboxMu.Lock()
	msgs := make([]MessageView, len(s.inbox))
	copy(msgs, s.inbox)
	s.inboxMu.Unlock()

	return map[string]any{
		"running":    running,
		"listenAddr": listenAddr,
		"config":     s.GetConfig(),
		"conns":      conns,
		"peers":      peers,
		"subs":       subs,
		"messages":   msgs,
		"stats": ServerStats{
			ServerGovStats: gst,
			MessagesIn:     s.messagesIn.Load(),
			MessagesOut:    s.messagesOut.Load(),
			PublishedCount: s.publishedCount.Load(),
			SubFramesIn:    s.subFramesIn.Load(),
			PingsRX:        s.pingsRX.Load(),
			PongsTX:        s.pongsTX.Load(),
			ErrorFramesTX:  s.errorFramesTX.Load(),
			RejectedPeers:  s.rejectedPeers.Load(),
			ActiveSubs:     len(subs),
		},
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("zeromq:data", s.SnapshotMap())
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
		fields = []core.FieldDetail{{Name: "ZMTP.Frame", Raw: fc, Value: summary}}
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
			_ = conn.Close()
			s.logSys("REJECT", reason, peer, true)
			continue
		}

		seq := s.nextConnID.Add(1)
		id := fmt.Sprintf("zmq-%d", seq)
		hostIP, _, splitErr := net.SplitHostPort(peer)
		if splitErr != nil {
			hostIP = peer
		}
		sess := &serverSession{
			id:     id,
			conn:   conn,
			peer:   peer,
			peerIP: hostIP,
			done:   make(chan struct{}),
			subs:   make(map[string]int),
		}

		// Recheck s.running under lock before registering conn & calling wg.Add(1).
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

		s.gov.RegisterConn(id, peer, sess.identityLabel(), func() { sess.closeConn() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), peer, id), peer, false)
		go s.handleConn(sess)
	}
}

func (s *Server) handleConn(sess *serverSession) {
	defer s.wg.Done()
	defer func() {
		sess.closeConn()
		s.mu.Lock()
		delete(s.rawConns, sess.id)
		delete(s.sessions, sess.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(sess.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), sess.peer, sess.id), sess.peer, false)
		s.emitSnapshot()
	}()

	cfg := s.GetConfig()
	if !s.performHandshake(sess, cfg) {
		return
	}

	for {
		cfg = s.GetConfig()
		if cfg.IdleTimeoutSec > 0 {
			_ = sess.conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		} else {
			_ = sess.conn.SetReadDeadline(time.Time{})
		}
		msg, err := ReadMessage(sess.conn, cfg.MaxFrameBytes, cfg.MaxMultipartFrames)
		if err != nil {
			var perr *ProtocolError
			if errors.As(err, &perr) {
				s.gov.IncRx(len(perr.Raw))
				s.gov.IncError()
				s.gov.TouchConn(sess.id, len(perr.Raw), 0, true)
				sum, fc, rhex, fields, _ := DescribeRawError(perr.Code, perr.Message, perr.Raw, perr.Message)
				s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, true)
				_ = s.sendError(sess, perr.Message)
				return
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}

		// Re-read config after blocking ReadMessage so live updates apply immediately.
		cfg = s.GetConfig()

		rawAll := msg.RawBytes()
		s.gov.IncRx(len(rawAll))
		s.gov.TouchConn(sess.id, len(rawAll), 0, false)

		if msg.IsCommand {
			if !s.handleCommand(sess, msg.Parts[0], cfg) {
				return
			}
			continue
		}

		if !s.handleDataMessage(sess, msg, cfg) {
			return
		}
	}
}

func (s *Server) performHandshake(sess *serverSession, cfg ServerConfig) bool {
	_ = sess.conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer sess.conn.SetDeadline(time.Time{})

	// 1. Send our 64-byte Greeting immediately (non-deadlocking per RFC 23).
	greet := NewGreeting(MechNull, false)
	greetRaw := greet.Raw[:]
	if outcome, hit := s.gov.MatchFault("GREETING", sess.peerIP); hit {
		if !s.applyRawFault(sess, "GREETING", greetRaw, outcome, 0, 9) {
			return false
		}
		if outcome.Action == core.FaultDrop {
			return false
		}
		if outcome.Action == core.FaultCorruptChecksum || outcome.Action == core.FaultTruncate {
			return false
		}
	} else {
		if err := s.writeRaw(sess, greetRaw); err != nil {
			return false
		}
		sum, fc, rhex, fields, _ := DescribeGreetingFields(greet, greetRaw, nil)
		s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, false)
		s.gov.IncTx(len(greetRaw))
		s.gov.TouchConn(sess.id, 0, len(greetRaw), false)
	}

	// 2. Read and validate peer's 64-byte Greeting.
	peerGreet, peerRaw, err := ReadGreeting(sess.conn)
	if err != nil {
		if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			s.gov.IncError()
			s.gov.TouchConn(sess.id, len(peerRaw), 0, true)
			sum, fc, rhex, fields, _ := DescribeRawError("GREETING_ERR", fmt.Sprintf(core.Tr("读取 Greeting 失败: %v", "Failed reading greeting: %v"), err), peerRaw, err.Error())
			s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, true)
		}
		return false
	}
	valErr := ValidateGreeting(peerGreet)
	s.gov.IncRx(len(peerRaw))
	s.gov.TouchConn(sess.id, len(peerRaw), 0, valErr != nil)
	sum, fc, rhex, fields, isErr := DescribeGreetingFields(peerGreet, peerRaw, valErr)
	s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, isErr)
	s.gov.SetLastSummary(sum)
	if valErr != nil {
		s.gov.IncError()
		s.rejectedPeers.Add(1)
		_ = s.sendError(sess, asciiErrorReason(valErr))
		return false
	}

	// 3. Read and validate peer's READY command before replying READY/ERROR
	// (RFC 23/37 compliant peers send READY without waiting; replying ERROR on failure
	// avoids sending a misleading READY before immediately disconnecting).
	msg, err := ReadMessage(sess.conn, cfg.MaxFrameBytes, 1)
	if err != nil {
		if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			s.gov.IncError()
			s.gov.TouchConn(sess.id, 0, 0, true)
			sum, fc, rhex, fields, _ := DescribeRawError("READY_ERR", fmt.Sprintf(core.Tr("读取 READY 失败: %v", "Failed reading READY: %v"), err), nil, err.Error())
			s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, true)
		}
		return false
	}
	rawMsg := msg.RawBytes()
	s.gov.IncRx(len(rawMsg))
	s.gov.TouchConn(sess.id, len(rawMsg), 0, false)
	msum, mfc, mrhex, mfields, misErr := DescribeMessageFields(msg, cfg.SocketType)
	s.logFrame(core.DirRX, sess.peer, mfc, msum, mrhex, mfields, misErr)

	if !msg.IsCommand {
		s.gov.IncError()
		s.rejectedPeers.Add(1)
		_ = s.sendError(sess, "Expected READY command")
		return false
	}
	cmd, err := DecodeCommand(msg.Parts[0].Body)
	if err != nil {
		s.gov.IncError()
		s.rejectedPeers.Add(1)
		_ = s.sendError(sess, "Malformed READY command")
		return false
	}
	if strings.EqualFold(cmd.Name, CmdError) {
		s.gov.IncError()
		s.rejectedPeers.Add(1)
		return false
	}
	if !strings.EqualFold(cmd.Name, CmdReady) {
		s.gov.IncError()
		s.rejectedPeers.Add(1)
		_ = s.sendError(sess, "Expected READY command, got "+cmd.Name)
		return false
	}
	props, err := DecodeMetadata(cmd.Data)
	if err != nil {
		s.gov.IncError()
		s.rejectedPeers.Add(1)
		_ = s.sendError(sess, "Malformed READY metadata")
		return false
	}
	peerType, hasType := LookupMeta(props, "Socket-Type")
	peerType = strings.ToUpper(strings.TrimSpace(peerType))
	peerID, _ := LookupMeta(props, "Identity")
	if !hasType || !IsValidSocketType(peerType) {
		s.gov.IncError()
		s.rejectedPeers.Add(1)
		_ = s.sendError(sess, fmt.Sprintf("Invalid Socket-Type: %q", peerType))
		return false
	}
	if !IsCompatibleSocketType(cfg.SocketType, peerType) {
		s.gov.IncError()
		s.rejectedPeers.Add(1)
		reason := fmt.Sprintf("Incompatible Socket-Type: peer=%s, server=%s (expected %s)", peerType, cfg.SocketType, ExpectedPeerTypes(cfg.SocketType))
		s.logSys("REJECT", fmt.Sprintf(core.Tr("拒绝不兼容 Socket-Type: 对端=%s，服务端=%s（期望 %s）", "Rejected incompatible Socket-Type: peer=%s, server=%s (expected %s)"), peerType, cfg.SocketType, ExpectedPeerTypes(cfg.SocketType)), sess.peer, true)
		_ = s.sendError(sess, reason)
		return false
	}

	// RFC 31: PAIR socket is exclusive to a single active peer.
	if cfg.SocketType == SockPAIR {
		s.mu.RLock()
		busy := false
		for _, other := range s.sessions {
			if other.id == sess.id {
				continue
			}
			other.mu.RLock()
			if other.handshaked {
				busy = true
			}
			other.mu.RUnlock()
			if busy {
				break
			}
		}
		s.mu.RUnlock()
		if busy {
			s.gov.IncError()
			s.rejectedPeers.Add(1)
			s.logSys("REJECT", core.Tr("PAIR 模式仅允许单个排他对端连接，已拒绝新连接", "PAIR mode allows only one exclusive peer; new connection rejected"), sess.peer, true)
			_ = s.sendError(sess, "PAIR socket already connected to an exclusive peer")
			return false
		}
	}

	// 4. Send our READY command with Socket-Type & optional Identity.
	readyRaw, err := EncodeReady(cfg.SocketType, cfg.Identity)
	if err != nil {
		s.logSys("ERROR", err.Error(), sess.peer, true)
		return false
	}
	if outcome, hit := s.gov.MatchFault("READY", sess.peerIP); hit {
		if !s.applyRawFault(sess, "READY", readyRaw, outcome, 0) {
			return false
		}
		if outcome.Action == core.FaultDrop || outcome.Action == core.FaultCorruptChecksum || outcome.Action == core.FaultTruncate {
			return false
		}
	} else {
		if err := s.writeRaw(sess, readyRaw); err != nil {
			return false
		}
		if rmsg, rerr := ReadMessage(bytes.NewReader(readyRaw), cfg.MaxFrameBytes, 1); rerr == nil {
			rsum, rfc, rrhex, rfields, _ := DescribeMessageFields(rmsg, cfg.SocketType)
			s.logFrame(core.DirTX, sess.peer, rfc, rsum, rrhex, rfields, false)
		}
		s.gov.IncTx(len(readyRaw))
		s.gov.TouchConn(sess.id, 0, len(readyRaw), false)
	}

	sess.mu.Lock()
	sess.handshaked = true
	sess.peerSocketType = peerType
	sess.peerIdentity = peerID
	sess.peerVersion = fmt.Sprintf("%d.%d", peerGreet.Major, peerGreet.Minor)
	sess.mu.Unlock()

	s.gov.SetConnIdentity(sess.id, sess.identityLabel())
	s.logSys("READY", fmt.Sprintf(core.Tr("握手完成: %s (对端=%s, Identity=%q, v%d.%d)", "Handshake complete: %s (peer=%s, Identity=%q, v%d.%d)"), sess.peer, peerType, peerID, peerGreet.Major, peerGreet.Minor), sess.peer, false)
	s.emitSnapshot()
	return true
}

func (s *Server) handleCommand(sess *serverSession, fr Frame, cfg ServerConfig) bool {
	cmd, err := DecodeCommand(fr.Body)
	sum, fc, rhex, fields, isErr := DescribeCommandFields(fr, cmd, err)
	s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, isErr)
	s.gov.SetLastSummary(sum)
	if err != nil {
		s.gov.IncError()
		_ = s.sendError(sess, "Malformed command frame")
		return false
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	if s.gov.IsOpDisabled(strings.ToUpper(cmd.Name)) {
		s.gov.IncError()
		_ = s.sendError(sess, fmt.Sprintf("Command %s disabled", cmd.Name))
		return false
	}
	if outcome, hit := s.gov.MatchFault(strings.ToUpper(cmd.Name), sess.peerIP); hit {
		if !s.applyMessageFault(sess, strings.ToUpper(cmd.Name), outcome) {
			return false
		}
		if outcome.Action == core.FaultDrop {
			return true
		}
	}

	switch strings.ToUpper(cmd.Name) {
	case CmdPing:
		s.pingsRX.Add(1)
		_, ctx, perr := DecodePing(cmd.Data)
		if perr != nil {
			s.gov.IncError()
			return true
		}
		if !cfg.EnablePingReply {
			return true
		}
		pongRaw, err := EncodePong(ctx)
		if err != nil {
			return true
		}
		if err := s.writeRaw(sess, pongRaw); err != nil {
			return false
		}
		s.pongsTX.Add(1)
		if pfr, err := ReadFrame(bytes.NewReader(pongRaw), 64); err == nil {
			if pcmd, cerr := DecodeCommand(pfr.Body); cerr == nil {
				psum, pfc, prhex, pfields, _ := DescribeCommandFields(pfr, pcmd, nil)
				s.logFrame(core.DirTX, sess.peer, pfc, psum, prhex, pfields, false)
			}
		}
		s.gov.IncTx(len(pongRaw))
		s.gov.TouchConn(sess.id, 0, len(pongRaw), false)
		return true

	case CmdPong:
		return true

	case CmdSubscribe:
		if cfg.SocketType == SockPUB {
			pfx := string(cmd.Data)
			cnt := sess.addSub(pfx)
			s.subFramesIn.Add(1)
			s.gov.SetConnIdentity(sess.id, sess.identityLabel())
			s.logSys("SUB", fmt.Sprintf(core.Tr("对端 %s 通过 SUBSCRIBE 命令订阅前缀 %q (计数=%d)", "Peer %s subscribed prefix %q via SUBSCRIBE cmd (count=%d)"), sess.peer, pfx, cnt), sess.peer, false)
			s.emitSnapshot()
		}
		return true

	case CmdCancel:
		if cfg.SocketType == SockPUB {
			pfx := string(cmd.Data)
			cnt := sess.removeSub(pfx)
			s.subFramesIn.Add(1)
			s.gov.SetConnIdentity(sess.id, sess.identityLabel())
			s.logSys("UNSUB", fmt.Sprintf(core.Tr("对端 %s 通过 CANCEL 命令退订前缀 %q (剩余计数=%d)", "Peer %s unsubscribed prefix %q via CANCEL cmd (remaining=%d)"), sess.peer, pfx, cnt), sess.peer, false)
			s.emitSnapshot()
		}
		return true

	case CmdError:
		s.gov.IncError()
		return false

	default:
		return true
	}
}

func (s *Server) handleDataMessage(sess *serverSession, msg Message, cfg ServerConfig) bool {
	// RFC 23 PUB/SUB: SUB/XSUB sends 0x01/0x00 control frame as a single message frame.
	if cfg.SocketType == SockPUB && len(msg.Parts) == 1 {
		if isSub, prefix, ok := DecodeSubControl(msg.Parts[0].Body); ok {
			s.subFramesIn.Add(1)
			sum, fc, rhex, fields, _ := DescribeSubControlFrame(msg.Parts[0], isSub, prefix)
			s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, false)
			s.gov.SetLastSummary(sum)

			if s.gov.IsOpDisabled("SUBSCRIBE") {
				s.gov.IncDropped()
				return true
			}
			if outcome, hit := s.gov.MatchFault("SUBSCRIBE", string(prefix)); hit {
				if !s.applyMessageFault(sess, "SUBSCRIBE", outcome) {
					return false
				}
				if outcome.Action == core.FaultDrop {
					return true
				}
			}
			if isSub {
				cnt := sess.addSub(string(prefix))
				s.logSys("SUB", fmt.Sprintf(core.Tr("对端 %s 订阅前缀 %q (计数=%d)", "Peer %s subscribed prefix %q (count=%d)"), sess.peer, string(prefix), cnt), sess.peer, false)
			} else {
				cnt := sess.removeSub(string(prefix))
				s.logSys("UNSUB", fmt.Sprintf(core.Tr("对端 %s 退订前缀 %q (剩余计数=%d)", "Peer %s unsubscribed prefix %q (remaining=%d)"), sess.peer, string(prefix), cnt), sess.peer, false)
			}
			s.gov.SetConnIdentity(sess.id, sess.identityLabel())
			s.emitSnapshot()
			return true
		}
	}

	s.messagesIn.Add(1)
	sum, fc, rhex, fields, isErr := DescribeMessageFields(msg, cfg.SocketType)
	s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, isErr)
	s.gov.SetLastSummary(sum)

	frames := msg.Frames()
	if cfg.SocketType == SockREP {
		envelope, payload, _ := splitReqEnvelope(frames)
		s.recordInbox("IN", cfg.SocketType, sess.peer, "", payload)
		s.emitSnapshot()

		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		if s.gov.IsOpDisabled("MESSAGE") {
			s.gov.IncDropped()
			return true
		}
		target := sess.peerIP
		if len(payload) > 0 {
			target = string(payload[0])
		}
		replyFrames := s.buildReplyFrames(cfg, payload)
		wireFrames := joinReqEnvelope(envelope, replyFrames)
		rawOut := EncodeMessage(wireFrames)

		if outcome, hit := s.gov.MatchFault("MESSAGE", target); hit {
			switch outcome.Action {
			case core.FaultDrop:
				s.gov.IncDropped()
				s.logSys("FAULT", core.Tr("故障注入: 静默丢弃 REP 应答", "Fault injection: silently dropped REP reply"), sess.peer, true)
				return true
			case core.FaultDelay:
				if outcome.Delay > 0 {
					time.Sleep(outcome.Delay)
				}
			case core.FaultCorruptChecksum:
				corrupted := append([]byte(nil), rawOut...)
				corrupted[0] ^= 0x80 // set reserved flag bit 7
				_ = s.writeRaw(sess, corrupted)
				s.gov.IncTx(len(corrupted))
				s.gov.IncError()
				s.gov.TouchConn(sess.id, 0, len(corrupted), true)
				esum, efc, erhex, efields, _ := DescribeRawError("FAULT_CORRUPT", core.Tr("故障注入: 损坏 REP 帧标志位 (reserved=1)", "Fault injection: corrupted REP frame flags (reserved=1)"), corrupted, outcome.Note)
				s.logFrame(core.DirTX, sess.peer, efc, esum, erhex, efields, true)
				return true
			case core.FaultTruncate:
				trunc := core.ApplyFrameFault(core.FaultTruncate, rawOut)
				_ = s.writeRaw(sess, trunc)
				s.gov.IncTx(len(trunc))
				s.gov.IncError()
				s.gov.TouchConn(sess.id, 0, len(trunc), true)
				esum, efc, erhex, efields, _ := DescribeRawError("FAULT_TRUNC", core.Tr("故障注入: 截断 REP 应答帧", "Fault injection: truncated REP reply frame"), trunc, outcome.Note)
				s.logFrame(core.DirTX, sess.peer, efc, esum, erhex, efields, true)
				return true
			case core.FaultErrorCode:
				code := outcome.ErrorCode
				if code == "" {
					code = "FAULT_INJECTED"
				}
				_ = s.sendError(sess, code)
				return false
			case core.FaultDisconnect:
				s.logSys("FAULT", core.Tr("故障注入: 强制断开 TCP 连接", "Fault injection: forcefully closed TCP connection"), sess.peer, true)
				return false
			}
		}

		if err := s.sendFrames(sess, wireFrames, cfg.SocketType); err != nil {
			return false
		}
		s.messagesOut.Add(1)
		s.recordInbox("OUT", cfg.SocketType, sess.peer, "", replyFrames)
		s.emitSnapshot()
		return true
	}

	// PULL or PAIR
	s.recordInbox("IN", cfg.SocketType, sess.peer, "", frames)
	s.emitSnapshot()

	if cfg.SocketType == SockPAIR && cfg.PairAutoEcho {
		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		replyFrames := s.buildReplyFrames(cfg, frames)
		if err := s.sendFrames(sess, replyFrames, cfg.SocketType); err != nil {
			return false
		}
		s.messagesOut.Add(1)
		s.recordInbox("OUT", cfg.SocketType, sess.peer, "", replyFrames)
		s.emitSnapshot()
	}
	return true
}

func (s *Server) buildReplyFrames(cfg ServerConfig, payload [][]byte) [][]byte {
	switch cfg.ReplyMode {
	case "template":
		first := ""
		if len(payload) > 0 {
			first, _, _ = FormatPayloadForUI(payload[0])
		}
		out := strings.ReplaceAll(cfg.ReplyTemplate, "{{payload}}", first)
		out = strings.ReplaceAll(out, "{{parts}}", strconv.Itoa(len(payload)))
		out = strings.ReplaceAll(out, "{{time}}", time.Now().Format(time.RFC3339))
		return [][]byte{[]byte(out)}
	case "json":
		parts := make([]string, len(payload))
		for i, p := range payload {
			t, isBin, hx := FormatPayloadForUI(p)
			if isBin {
				parts[i] = "hex:" + hx
			} else {
				parts[i] = t
			}
		}
		obj := map[string]any{
			"ok":         true,
			"socketType": cfg.SocketType,
			"seq":        s.messagesOut.Load() + 1,
			"time":       time.Now().Format(time.RFC3339),
			"parts":      parts,
		}
		b, _ := json.Marshal(obj)
		return [][]byte{b}
	default: // echo
		if len(payload) == 0 {
			return [][]byte{[]byte("OK")}
		}
		out := make([][]byte, len(payload))
		for i, p := range payload {
			out[i] = append([]byte(nil), p...)
		}
		return out
	}
}

// Publish sends a message on a PUB server to all matching SUB/XSUB peers.
// Returns the number of matched subscriber sessions.
func (s *Server) Publish(topic, payload string, extraFrames []string, isHex bool) (int, error) {
	cfg := s.GetConfig()
	if cfg.SocketType != SockPUB {
		return 0, fmt.Errorf(core.Tr("当前服务端模式为 %s，仅 PUB 模式支持发布主题消息", "Current server mode is %s; Publish is only supported in PUB mode"), cfg.SocketType)
	}
	var frames [][]byte
	if topic != "" {
		frames = append(frames, []byte(topic))
	}
	if payload != "" || len(frames) == 0 {
		b, err := ParseHexOrText(payload, isHex)
		if err != nil {
			return 0, err
		}
		frames = append(frames, b)
	}
	for _, ef := range extraFrames {
		frames = append(frames, []byte(ef))
	}
	firstFrame := frames[0]
	topicLabel := topic
	if topicLabel == "" {
		topicLabel, _, _ = FormatPayloadForUI(firstFrame)
	}

	if s.gov.IsOpDisabled("PUBLISH") {
		s.gov.IncDropped()
		return 0, errors.New(core.Tr("PUBLISH 操作已被服务端策略禁用", "PUBLISH is disabled by server policy"))
	}
	if outcome, hit := s.gov.MatchFault("PUBLISH", topicLabel); hit {
		if outcome.Action == core.FaultDrop {
			s.gov.IncDropped()
			return 0, nil
		}
		if outcome.Action == core.FaultDelay && outcome.Delay > 0 {
			time.Sleep(outcome.Delay)
		}
		if outcome.Action == core.FaultErrorCode {
			return 0, fmt.Errorf(core.Tr("故障注入拦截发布: %s", "Fault injection blocked publish: %s"), outcome.ErrorCode)
		}
	}

	s.mu.RLock()
	sessions := make([]*serverSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.RUnlock()

	delivered := 0
	for _, sess := range sessions {
		sess.mu.RLock()
		ready := sess.handshaked
		sess.mu.RUnlock()
		if !ready || !sess.matchesTopic(firstFrame) {
			continue
		}
		if err := s.sendFrames(sess, frames, cfg.SocketType); err != nil {
			continue
		}
		delivered++
		s.messagesOut.Add(1)
	}
	s.publishedCount.Add(1)
	s.recordInbox("OUT", cfg.SocketType, fmt.Sprintf(core.Tr("%d 订阅者", "%d sub(s)"), delivered), topicLabel, frames)
	s.emitSnapshot()
	return delivered, nil
}

// SendPair sends a message on a PAIR server to the connected peer (or specific connID).
func (s *Server) SendPair(connID string, frames [][]byte) (int, error) {
	cfg := s.GetConfig()
	if cfg.SocketType != SockPAIR {
		return 0, fmt.Errorf(core.Tr("当前服务端模式为 %s，仅 PAIR 模式支持主动发送", "Current server mode is %s; SendPair is only supported in PAIR mode"), cfg.SocketType)
	}
	if len(frames) == 0 {
		return 0, errors.New(core.Tr("消息帧不能为空", "Message frames cannot be empty"))
	}
	s.mu.RLock()
	var targets []*serverSession
	for _, sess := range s.sessions {
		if connID != "" && sess.id != connID {
			continue
		}
		sess.mu.RLock()
		ok := sess.handshaked
		sess.mu.RUnlock()
		if ok {
			targets = append(targets, sess)
		}
	}
	s.mu.RUnlock()
	if len(targets) == 0 {
		return 0, errors.New(core.Tr("当前无已握手的 PAIR 对端连接", "No handshaked PAIR peer connected"))
	}
	sent := 0
	for _, sess := range targets {
		if err := s.sendFrames(sess, frames, cfg.SocketType); err != nil {
			continue
		}
		sent++
		s.messagesOut.Add(1)
		s.recordInbox("OUT", cfg.SocketType, sess.peer, "", frames)
	}
	s.emitSnapshot()
	return sent, nil
}

// SendPing sends a ZMTP 3.1 PING command to a specific session (or all handshaked sessions).
func (s *Server) SendPing(connID string, ttl uint16, ctx []byte) (int, error) {
	raw, err := EncodePing(ttl, ctx)
	if err != nil {
		return 0, err
	}
	s.mu.RLock()
	var targets []*serverSession
	for _, sess := range s.sessions {
		if connID != "" && sess.id != connID {
			continue
		}
		sess.mu.RLock()
		ok := sess.handshaked
		sess.mu.RUnlock()
		if ok {
			targets = append(targets, sess)
		}
	}
	s.mu.RUnlock()
	if len(targets) == 0 {
		return 0, errors.New(core.Tr("无可用的已握手连接", "No handshaked connections available"))
	}
	sent := 0
	for _, sess := range targets {
		if err := s.writeRaw(sess, raw); err != nil {
			continue
		}
		if fr, rerr := ReadFrame(bytes.NewReader(raw), 64); rerr == nil {
			if cmd, cerr := DecodeCommand(fr.Body); cerr == nil {
				sum, fc, rhex, fields, _ := DescribeCommandFields(fr, cmd, nil)
				s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, false)
			}
		}
		s.gov.IncTx(len(raw))
		s.gov.TouchConn(sess.id, 0, len(raw), false)
		sent++
	}
	return sent, nil
}

func (s *Server) applyRawFault(sess *serverSession, op string, raw []byte, outcome core.FaultOutcome, checksumIdxs ...int) bool {
	switch outcome.Action {
	case core.FaultDelay:
		if outcome.Delay > 0 {
			time.Sleep(outcome.Delay)
		}
		_ = s.writeRaw(sess, raw)
		return true
	case core.FaultDrop:
		s.gov.IncDropped()
		s.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入: 丢弃 %s 帧", "Fault injection: dropped %s frame"), op), sess.peer, true)
		return true
	case core.FaultCorruptChecksum:
		corrupted := core.ApplyFrameFault(core.FaultCorruptChecksum, raw, checksumIdxs...)
		_ = s.writeRaw(sess, corrupted)
		s.gov.IncTx(len(corrupted))
		s.gov.IncError()
		s.gov.TouchConn(sess.id, 0, len(corrupted), true)
		sum, fc, rhex, fields, _ := DescribeRawError("FAULT_CORRUPT", fmt.Sprintf(core.Tr("故障注入: 损坏 %s 签名/标志位", "Fault injection: corrupted %s signature/flags"), op), corrupted, outcome.Note)
		s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, true)
		return true
	case core.FaultTruncate:
		trunc := core.ApplyFrameFault(core.FaultTruncate, raw)
		_ = s.writeRaw(sess, trunc)
		s.gov.IncTx(len(trunc))
		s.gov.IncError()
		s.gov.TouchConn(sess.id, 0, len(trunc), true)
		sum, fc, rhex, fields, _ := DescribeRawError("FAULT_TRUNC", fmt.Sprintf(core.Tr("故障注入: 截断 %s 帧", "Fault injection: truncated %s frame"), op), trunc, outcome.Note)
		s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, true)
		return true
	case core.FaultErrorCode:
		code := outcome.ErrorCode
		if code == "" {
			code = "FAULT_INJECTED"
		}
		_ = s.sendError(sess, code)
		return false
	case core.FaultDisconnect:
		s.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入: 在 %s 阶段断开连接", "Fault injection: disconnected during %s"), op), sess.peer, true)
		return false
	default:
		return true
	}
}

func (s *Server) applyMessageFault(sess *serverSession, op string, outcome core.FaultOutcome) bool {
	switch outcome.Action {
	case core.FaultDelay:
		if outcome.Delay > 0 {
			time.Sleep(outcome.Delay)
		}
		return true
	case core.FaultDrop:
		s.gov.IncDropped()
		s.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入: 丢弃 %s 处理", "Fault injection: dropped %s"), op), sess.peer, true)
		return true
	case core.FaultErrorCode:
		code := outcome.ErrorCode
		if code == "" {
			code = "FAULT_INJECTED"
		}
		_ = s.sendError(sess, code)
		return false
	case core.FaultDisconnect:
		s.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入: 收到 %s 后断开连接", "Fault injection: disconnected after %s"), op), sess.peer, true)
		return false
	default:
		return true
	}
}

func (s *Server) sendFrames(sess *serverSession, frames [][]byte, socketType string) error {
	raw := EncodeMessage(frames)
	if err := s.writeRaw(sess, raw); err != nil {
		return err
	}
	parts := make([]Frame, len(frames))
	for i, b := range frames {
		var fl byte
		if i < len(frames)-1 {
			fl |= FlagMore
		}
		fraw := EncodeFrame(fl, b, false)
		parts[i] = Frame{Flags: fraw[0], IsLong: fraw[0]&FlagLong != 0, Body: b, Raw: fraw}
	}
	msg := Message{IsCommand: false, Parts: parts}
	sum, fc, rhex, fields, _ := DescribeMessageFields(msg, socketType)
	s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, false)
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sess.id, 0, len(raw), false)
	return nil
}

func (s *Server) sendError(sess *serverSession, reason string) error {
	raw := EncodeError(reason)
	err := s.writeRaw(sess, raw)
	s.errorFramesTX.Add(1)
	if fr, rerr := ReadFrame(bytes.NewReader(raw), 512); rerr == nil {
		if cmd, cerr := DecodeCommand(fr.Body); cerr == nil {
			sum, fc, rhex, fields, _ := DescribeCommandFields(fr, cmd, nil)
			s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, true)
		}
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sess.id, 0, len(raw), true)
	return err
}

func (s *Server) writeRaw(sess *serverSession, raw []byte) error {
	sess.writeMu.Lock()
	defer sess.writeMu.Unlock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := sess.conn.Write(raw)
	_ = sess.conn.SetWriteDeadline(time.Time{})
	return err
}

func (s *Server) recordInbox(dir, sockType, peer, topic string, frames [][]byte) {
	parts := make([]PartView, len(frames))
	total := 0
	var previews []string
	for i, b := range frames {
		total += len(b)
		text, isBin, hx := FormatPayloadForUI(b)
		parts[i] = PartView{
			Index:    i,
			Size:     len(b),
			IsBinary: isBin,
			Text:     text,
			Hex:      hx,
		}
		if len(b) == 0 {
			previews = append(previews, `""`)
		} else if isBin {
			previews = append(previews, fmt.Sprintf("<%dB bin>", len(b)))
		} else {
			previews = append(previews, truncatePreview(text, 48))
		}
	}
	mv := MessageView{
		ID:         s.nextMsgID.Add(1),
		Time:       time.Now().Format("15:04:05.000"),
		Direction:  dir,
		SocketType: sockType,
		Peer:       peer,
		Topic:      topic,
		Parts:      parts,
		TotalBytes: total,
		Summary:    strings.Join(previews, " | "),
	}
	s.inboxMu.Lock()
	s.inbox = append([]MessageView{mv}, s.inbox...)
	if len(s.inbox) > maxServerInbox {
		s.inbox = s.inbox[:maxServerInbox]
	}
	s.inboxMu.Unlock()
}

func splitReqEnvelope(frames [][]byte) (envelope, payload [][]byte, hasDelim bool) {
	for i, f := range frames {
		if len(f) == 0 {
			return frames[:i], frames[i+1:], true
		}
	}
	return nil, frames, false
}

func joinReqEnvelope(envelope, payload [][]byte) [][]byte {
	out := make([][]byte, 0, len(envelope)+1+len(payload))
	out = append(out, envelope...)
	out = append(out, []byte{})
	out = append(out, payload...)
	return out
}

func asciiErrorReason(err error) string {
	var perr *ProtocolError
	if errors.As(err, &perr) {
		switch perr.Code {
		case "BAD_SIGNATURE":
			return "Invalid ZMTP greeting signature"
		case "UNSUPPORTED_VERSION":
			return "Unsupported ZMTP version (requires >= 3.0)"
		case "UNSUPPORTED_MECH_PLAIN":
			return "Unsupported mechanism: PLAIN (only NULL plaintext supported)"
		case "UNSUPPORTED_MECH_CURVE":
			return "Unsupported mechanism: CURVE (only NULL plaintext supported)"
		case "UNSUPPORTED_MECH":
			return "Unsupported security mechanism (only NULL supported)"
		case "BAD_AS_SERVER":
			return "Invalid greeting as-server field"
		}
	}
	return "ZMTP handshake error"
}
