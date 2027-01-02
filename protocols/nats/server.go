package nats

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ServerStats extends core.ServerGovStats with NATS broker counters.
type ServerStats struct {
	core.ServerGovStats
	AuthOK       uint64 `json:"authOk"`
	AuthFail     uint64 `json:"authFail"`
	PubCount     uint64 `json:"pubCount"`
	HPubCount    uint64 `json:"hpubCount"`
	MsgOutCount  uint64 `json:"msgOutCount"`
	HMsgOutCount uint64 `json:"hmsgOutCount"`
	SubCount     int    `json:"subCount"`
	QueueGroups  int    `json:"queueGroups"`
	PingRX       uint64 `json:"pingRx"`
	PongTX       uint64 `json:"pongTx"`
	PingTX       uint64 `json:"pingTx"`
	PongRX       uint64 `json:"pongRx"`
	OKTX         uint64 `json:"okTx"`
	ErrTX        uint64 `json:"errTx"`
}

// SubView is a JSON-safe active subscription record (zero raw []byte).
type SubView struct {
	ConnID     string `json:"connId"`
	ClientName string `json:"clientName"`
	Peer       string `json:"peer"`
	SID        string `json:"sid"`
	Subject    string `json:"subject"`
	Queue      string `json:"queue,omitempty"`
	Delivered  uint64 `json:"delivered"`
	MaxMsgs    int    `json:"maxMsgs,omitempty"`
}

// SubjectView is a JSON-safe summary of a tracked/seeded subject (zero raw []byte).
type SubjectView struct {
	Subject     string `json:"subject"`
	Note        string `json:"note"`
	Subscribers int    `json:"subscribers"`
	TotalIn     uint64 `json:"totalIn"`
	TotalOut    uint64 `json:"totalOut"`
	LastAt      string `json:"lastAt"`
	LastPreview string `json:"lastPreview"`
}

// MessageView is a JSON-safe recent broker message record (zero raw []byte).
type MessageView struct {
	ID          string   `json:"id"`
	Time        string   `json:"time"`
	Subject     string   `json:"subject"`
	ReplyTo     string   `json:"replyTo,omitempty"`
	Sender      string   `json:"sender"`
	HasHeaders  bool     `json:"hasHeaders"`
	Headers     []Header `json:"headers,omitempty"`
	Size        int      `json:"size"`
	IsBinary    bool     `json:"isBinary"`
	Payload     string   `json:"payload"`
	PayloadHex  string   `json:"payloadHex,omitempty"`
	DeliveredTo int      `json:"deliveredTo"`
}

type serverSub struct {
	sess      *serverSession
	sid       string
	subject   string
	queue     string
	maxMsgs   int
	delivered uint64
}

type serverSession struct {
	id       string
	clientID uint64
	conn     net.Conn
	peer     string
	peerIP   string
	done     chan struct{}
	onceEnd  sync.Once
	writeMu  sync.Mutex

	lastRx   atomic.Int64 // UnixMilli
	pingsOut atomic.Int32

	mu           sync.RWMutex
	connected    bool
	authed       bool
	name         string
	user         string
	verbose      bool
	pedantic     bool
	echo         bool
	wantsHeaders bool
	noResponders bool
	subs         map[string]*serverSub // sid -> sub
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
	authTxt := core.Tr("免密", "no-auth")
	if sess.user != "" {
		authTxt = sess.user
	} else if sess.authed && sess.connected {
		authTxt = core.Tr("已认证", "authed")
	} else if !sess.connected {
		authTxt = core.Tr("未握手", "pre-connect")
	}
	name := sess.name
	if name == "" {
		name = sess.id
	}
	return fmt.Sprintf("%s (%s, subs=%d)", name, authTxt, len(sess.subs))
}

type subjectMeta struct {
	subject     string
	note        string
	totalIn     uint64
	totalOut    uint64
	lastAt      string
	lastPreview string
}

const maxRecentBrokerMsgs = 200

// Server is a pure-Go NATS Core Client Protocol broker simulator.
type Server struct {
	host     core.Host
	gov      *core.ServerGov
	serverID string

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
	subjects   map[string]*subjectMeta
	rrCursor   map[string]uint64
	recentMsgs []MessageView

	nextClientID atomic.Uint64
	nextMsgID    atomic.Uint64

	authOK       atomic.Uint64
	authFail     atomic.Uint64
	pubCount     atomic.Uint64
	hpubCount    atomic.Uint64
	msgOutCount  atomic.Uint64
	hmsgOutCount atomic.Uint64
	pingRX       atomic.Uint64
	pongTX       atomic.Uint64
	pingTX       atomic.Uint64
	pongRX       atomic.Uint64
	okTX         atomic.Uint64
	errTX        atomic.Uint64
}

func makeServerID() string {
	var b [10]byte
	_, _ = rand.Read(b[:])
	return "N" + strings.ToUpper(hex.EncodeToString(b[:]))
}

// NewServer constructs a NATS broker server.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		serverID: makeServerID(),
		cfg:      cfg,
		rawConns: make(map[string]net.Conn),
		sessions: make(map[string]*serverSession),
		subjects: make(map[string]*subjectMeta),
		rrCursor: make(map[string]uint64),
	}
	s.syncSubjectsLocked(cfg.SeededSubjects)
	return s
}

func (s *Server) syncSubjectsLocked(list []SeededSubject) {
	for _, item := range list {
		name := strings.TrimSpace(item.Subject)
		if name == "" {
			continue
		}
		if sm, ok := s.subjects[name]; ok {
			if item.Note != "" {
				sm.note = item.Note
			}
		} else {
			s.subjects[name] = &subjectMeta{subject: name, note: item.Note}
		}
	}
}

func (s *Server) ensureSubjectLocked(name string) *subjectMeta {
	sm, ok := s.subjects[name]
	if !ok {
		sm = &subjectMeta{subject: name}
		s.subjects[name] = sm
	}
	return sm
}

// GetConfig returns a defensive copy of the current server configuration.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.SeededSubjects = append([]SeededSubject(nil), s.cfg.SeededSubjects...)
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
	s.syncSubjectsLocked(cfg.SeededSubjects)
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

// ResetStats clears governance and NATS counters.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.authOK.Store(0)
	s.authFail.Store(0)
	s.pubCount.Store(0)
	s.hpubCount.Store(0)
	s.msgOutCount.Store(0)
	s.hmsgOutCount.Store(0)
	s.pingRX.Store(0)
	s.pongTX.Store(0)
	s.pingTX.Store(0)
	s.pongRX.Store(0)
	s.okTX.Store(0)
	s.errTX.Store(0)
}

// DisconnectConn forcefully closes an active connection by ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// Start begins listening for NATS plaintext TCP connections.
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
		return fmt.Errorf(core.Tr("启动 NATS 监听失败 (%s): %w", "Failed to listen NATS (%s): %w"), addr, err)
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = make(chan struct{})
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln)
	listenAddr := s.listenAddr
	authMode := s.cfg.AuthMode
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("NATS 服务端已启动，监听 %s（鉴权模式=%s）", "NATS server started on %s (auth=%s)"), listenAddr, authMode), "", false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active connections cleanly (<2s).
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
	s.logSys("STOP", core.Tr("NATS 服务端已停止", "NATS server stopped"), "", false)
	s.emitSnapshot()
	return nil
}

// MonitorPublish publishes a message directly from the broker monitor UI to matching subscribers.
func (s *Server) MonitorPublish(subject, replyTo, payload string, headers []Header) (MessageView, error) {
	subject = strings.TrimSpace(subject)
	replyTo = strings.TrimSpace(replyTo)
	if err := ValidateSubject(subject, false); err != nil {
		return MessageView{}, err
	}
	if replyTo != "" {
		if err := ValidateSubject(replyTo, false); err != nil {
			return MessageView{}, err
		}
	}
	var rawHdr []byte
	hasHdr := len(headers) > 0
	if hasHdr {
		rawHdr = EncodeHeaderBlock(headers)
	}
	mv := s.routePublish(nil, subject, replyTo, hasHdr, rawHdr, headers, []byte(payload), "broker-monitor", false)
	s.emitSnapshot()
	return mv, nil
}

// AddSubject registers a subject entry in the monitor table and persisted config.
func (s *Server) AddSubject(subject, note string) error {
	subject = strings.TrimSpace(subject)
	if err := ValidateSubject(subject, true); err != nil {
		return err
	}
	s.brokerMu.Lock()
	sm := s.ensureSubjectLocked(subject)
	sm.note = strings.TrimSpace(note)
	s.brokerMu.Unlock()

	s.mu.Lock()
	found := false
	for i := range s.cfg.SeededSubjects {
		if s.cfg.SeededSubjects[i].Subject == subject {
			s.cfg.SeededSubjects[i].Note = strings.TrimSpace(note)
			found = true
			break
		}
	}
	if !found {
		s.cfg.SeededSubjects = append(s.cfg.SeededSubjects, SeededSubject{Subject: subject, Note: strings.TrimSpace(note)})
	}
	s.mu.Unlock()
	s.emitSnapshot()
	return nil
}

// DeleteSubject removes a subject entry from the monitor table and persisted config.
func (s *Server) DeleteSubject(subject string) {
	subject = strings.TrimSpace(subject)
	s.brokerMu.Lock()
	delete(s.subjects, subject)
	s.brokerMu.Unlock()

	s.mu.Lock()
	out := make([]SeededSubject, 0, len(s.cfg.SeededSubjects))
	for _, item := range s.cfg.SeededSubjects {
		if item.Subject != subject {
			out = append(out, item)
		}
	}
	s.cfg.SeededSubjects = out
	s.mu.Unlock()
	s.emitSnapshot()
}

// ClearRecentMessages empties the broker recent message monitor list.
func (s *Server) ClearRecentMessages() {
	s.brokerMu.Lock()
	s.recentMsgs = nil
	s.brokerMu.Unlock()
	s.emitSnapshot()
}

// SnapshotMap builds a JSON-safe snapshot for get_snapshot and nats:data events.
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

	var subs []SubView
	queueSet := make(map[string]bool)
	subCountBySubject := make(map[string]int)

	for _, sess := range sessions {
		sess.mu.RLock()
		cname := sess.name
		for _, sub := range sess.subs {
			subs = append(subs, SubView{
				ConnID:     sess.id,
				ClientName: cname,
				Peer:       sess.peer,
				SID:        sub.sid,
				Subject:    sub.subject,
				Queue:      sub.queue,
				Delivered:  sub.delivered,
				MaxMsgs:    sub.maxMsgs,
			})
			subCountBySubject[sub.subject]++
			if sub.queue != "" {
				queueSet[sub.queue] = true
			}
		}
		sess.mu.RUnlock()
	}
	sort.Slice(subs, func(i, j int) bool {
		if subs[i].Subject != subs[j].Subject {
			return subs[i].Subject < subs[j].Subject
		}
		if subs[i].ConnID != subs[j].ConnID {
			return subs[i].ConnID < subs[j].ConnID
		}
		return subs[i].SID < subs[j].SID
	})

	s.brokerMu.Lock()
	subjViews := make([]SubjectView, 0, len(s.subjects))
	for _, sm := range s.subjects {
		matchedSubs := subCountBySubject[sm.subject]
		subjViews = append(subjViews, SubjectView{
			Subject:     sm.subject,
			Note:        sm.note,
			Subscribers: matchedSubs,
			TotalIn:     sm.totalIn,
			TotalOut:    sm.totalOut,
			LastAt:      sm.lastAt,
			LastPreview: sm.lastPreview,
		})
	}
	sort.Slice(subjViews, func(i, j int) bool { return subjViews[i].Subject < subjViews[j].Subject })
	msgs := make([]MessageView, len(s.recentMsgs))
	copy(msgs, s.recentMsgs)
	s.brokerMu.Unlock()

	return map[string]any{
		"running":    running,
		"listenAddr": listenAddr,
		"serverId":   s.serverID,
		"config":     s.GetConfig(),
		"conns":      conns,
		"subs":       subs,
		"subjects":   subjViews,
		"messages":   msgs,
		"stats": ServerStats{
			ServerGovStats: gst,
			AuthOK:         s.authOK.Load(),
			AuthFail:       s.authFail.Load(),
			PubCount:       s.pubCount.Load(),
			HPubCount:      s.hpubCount.Load(),
			MsgOutCount:    s.msgOutCount.Load(),
			HMsgOutCount:   s.hmsgOutCount.Load(),
			SubCount:       len(subs),
			QueueGroups:    len(queueSet),
			PingRX:         s.pingRX.Load(),
			PongTX:         s.pongTX.Load(),
			PingTX:         s.pingTX.Load(),
			PongRX:         s.pongRX.Load(),
			OKTX:           s.okTX.Load(),
			ErrTX:          s.errTX.Load(),
		},
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("nats:data", s.SnapshotMap())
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

func (s *Server) logCommand(dir core.Direction, peer string, cmd Command) {
	if s.host == nil {
		return
	}
	sum, fc, rhex, fields, isErr := DescribeCommand(cmd)
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    rhex,
		Fields:    fields,
		IsError:   isErr,
	})
	s.gov.SetLastSummary(sum)
}

func (s *Server) logRawError(dir core.Direction, peer, fc, summary string, raw []byte, reason string) {
	if s.host == nil {
		return
	}
	sum, outFC, rhex, fields, _ := DescribeRawError(fc, summary, raw, reason)
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        outFC,
		Summary:   sum,
		RawHex:    rhex,
		Fields:    fields,
		IsError:   true,
	})
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			running := s.running
			s.mu.Unlock()
			if !running {
				return
			}
			continue
		}
		peer := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			errMsg := "Maximum Connections Exceeded"
			if strings.Contains(strings.ToLower(reason), "whitelist") || strings.Contains(reason, "白名单") {
				errMsg = "Authorization Violation"
			}
			raw := EncodeERR(errMsg)
			_, _ = conn.Write(raw)
			s.logCommand(core.DirTX, peer, Command{Op: OpERR, ErrMsg: errMsg, Raw: raw})
			_ = conn.Close()
			s.logSys("REJECT", reason, peer, true)
			continue
		}

		cid := s.nextClientID.Add(1)
		id := fmt.Sprintf("nats-%d", cid)
		hostIP, _, splitErr := net.SplitHostPort(peer)
		if splitErr != nil {
			hostIP = peer
		}

		cfg := s.GetConfig()
		sess := &serverSession{
			id:           id,
			clientID:     cid,
			conn:         conn,
			peer:         peer,
			peerIP:       hostIP,
			done:         make(chan struct{}),
			verbose:      cfg.DefaultVerbose,
			echo:         true,
			wantsHeaders: true,
			subs:         make(map[string]*serverSub),
		}
		sess.lastRx.Store(time.Now().UnixMilli())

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
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (cid=%d)", "Client connected: %s (cid=%d)"), peer, cid), peer, false)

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
	_, listenPortStr, _ := net.SplitHostPort(s.listenAddr)
	listenPort, _ := strconv.Atoi(listenPortStr)
	if listenPort <= 0 {
		listenPort = cfg.Port
	}

	info := ServerInfo{
		ServerID:     s.serverID,
		ServerName:   cfg.ServerName,
		Version:      ServerVersion,
		Proto:        1,
		Go:           runtime.Version(),
		Host:         cfg.Host,
		Port:         listenPort,
		Headers:      true,
		MaxPayload:   cfg.MaxPayload,
		ClientID:     sess.clientID,
		AuthRequired: cfg.AuthMode != AuthNone,
		TLSRequired:  false,
		ClientIP:     sess.peerIP,
		JetStream:    false,
	}
	infoBytes, err := EncodeINFO(info)
	if err != nil {
		return
	}
	infoJSON, _ := json.Marshal(info)
	if err := s.writeRaw(sess, infoBytes, Command{Op: OpINFO, RawJSON: string(infoJSON), Raw: infoBytes}); err != nil {
		return
	}

	if cfg.PingIntervalSec > 0 {
		s.mu.Lock()
		if s.running && s.stopCh != nil {
			stopCh := s.stopCh
			s.wg.Add(1)
			go s.pingLoop(sess, stopCh, time.Duration(cfg.PingIntervalSec)*time.Second, cfg.MaxPingsOut)
		}
		s.mu.Unlock()
	}

	br := bufio.NewReaderSize(sess.conn, 16384)
	for {
		curCfg := s.GetConfig()
		if curCfg.IdleTimeoutSec > 0 {
			_ = sess.conn.SetReadDeadline(time.Now().Add(time.Duration(curCfg.IdleTimeoutSec) * time.Second))
		} else {
			_ = sess.conn.SetReadDeadline(time.Time{})
		}

		cmd, rerr := ReadCommand(br, curCfg.MaxControlLine, curCfg.MaxPayload)
		if rerr != nil {
			var perr *ProtocolError
			if errors.As(rerr, &perr) {
				s.gov.IncRx(len(perr.Raw))
				s.gov.IncError()
				s.gov.TouchConn(sess.id, len(perr.Raw), 0, true)
				s.logRawError(core.DirRX, sess.peer, "PARSE_ERR", fmt.Sprintf(core.Tr("协议解析错误: %s", "Parse error: %s"), perr.Error()), perr.Raw, perr.Error())
				s.sendErr(sess, perr.Code)
				if !perr.Recoverable {
					return
				}
				continue
			}
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, net.ErrClosed) {
				return
			}
			return
		}

		sess.lastRx.Store(time.Now().UnixMilli())
		s.gov.IncRx(len(cmd.Raw))
		s.gov.TouchConn(sess.id, len(cmd.Raw), 0, false)
		s.logCommand(core.DirRX, sess.peer, cmd)

		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		if s.gov.IsOpDisabled(cmd.Op) {
			s.sendErr(sess, fmt.Sprintf("Command %s Disabled", cmd.Op))
			continue
		}

		target := s.faultTarget(sess, cmd)
		if outcome, hit := s.gov.MatchFault(cmd.Op, target); hit {
			if s.applyFault(sess, cmd, outcome) {
				if outcome.Action == core.FaultDisconnect {
					return
				}
				continue
			}
		}

		if shouldClose := s.handleCommand(sess, cmd, curCfg); shouldClose {
			return
		}
	}
}

func (s *Server) pingLoop(sess *serverSession, stopCh <-chan struct{}, interval time.Duration, maxOut int) {
	defer s.wg.Done()
	if maxOut <= 0 {
		maxOut = 2
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-sess.done:
			return
		case <-stopCh:
			return
		case <-ticker.C:
			out := sess.pingsOut.Add(1)
			if int(out) > maxOut {
				s.logSys("STALE", fmt.Sprintf(core.Tr("客户端心跳超时 (%s)", "Client stale connection timeout (%s)"), sess.peer), sess.peer, true)
				s.sendErr(sess, "Stale Connection")
				sess.closeConn()
				return
			}
			raw := EncodePING()
			if err := s.writeRaw(sess, raw, Command{Op: OpPING, Raw: raw}); err != nil {
				return
			}
			s.pingTX.Add(1)
		}
	}
}

func (s *Server) handleCommand(sess *serverSession, cmd Command, cfg ServerConfig) bool {
	sess.mu.RLock()
	authed := sess.authed
	connected := sess.connected
	verbose := sess.verbose
	pedantic := sess.pedantic
	sess.mu.RUnlock()

	authRequired := cfg.AuthMode != AuthNone
	if cmd.Op != OpCONNECT && cmd.Op != OpPING && cmd.Op != OpPONG {
		if authRequired && !authed {
			s.authFail.Add(1)
			s.sendErr(sess, "Authorization Violation")
			return true
		}
		if !cfg.AllowNoConnect && !connected {
			s.authFail.Add(1)
			s.sendErr(sess, "Authorization Violation")
			return true
		}
	}

	switch cmd.Op {
	case OpPING:
		s.pingRX.Add(1)
		raw := EncodePONG()
		if err := s.writeRaw(sess, raw, Command{Op: OpPONG, Raw: raw}); err != nil {
			return true
		}
		s.pongTX.Add(1)
		return false

	case OpPONG:
		s.pongRX.Add(1)
		sess.pingsOut.Store(0)
		return false

	case OpCONNECT:
		var opts ConnectOpts
		if err := json.Unmarshal([]byte(cmd.RawJSON), &opts); err != nil {
			s.sendErr(sess, "Invalid Client Protocol")
			return true
		}
		if opts.TLSRequired {
			s.sendErr(sess, "Secure Connection - TLS Required")
			return true
		}
		if !s.checkAuth(cfg, opts) {
			s.authFail.Add(1)
			s.sendErr(sess, "Authorization Violation")
			return true
		}
		echoVal := true
		if opts.Echo != nil {
			echoVal = *opts.Echo
		}
		wantsHdr := true
		if opts.Name != "" || strings.Contains(strings.ToLower(cmd.RawJSON), `"headers"`) {
			if strings.Contains(strings.ToLower(cmd.RawJSON), `"headers"`) {
				wantsHdr = opts.Headers
			}
		}
		sess.mu.Lock()
		sess.connected = true
		sess.authed = true
		sess.name = opts.Name
		sess.user = opts.User
		sess.verbose = opts.Verbose
		sess.pedantic = opts.Pedantic
		sess.echo = echoVal
		sess.wantsHeaders = wantsHdr
		sess.noResponders = opts.NoResponders
		sess.mu.Unlock()

		s.authOK.Add(1)
		s.gov.SetConnIdentity(sess.id, sess.identityLabel())
		if opts.Verbose {
			s.sendOK(sess)
		}
		s.emitSnapshot()
		return false

	case OpSUB:
		if err := ValidateSubject(cmd.Subject, true); err != nil {
			s.sendErr(sess, "Invalid Subject")
			return false // recoverable per NATS spec
		}
		if cmd.SID == "" {
			s.sendErr(sess, "Parser Error")
			return true
		}
		sess.mu.Lock()
		sess.subs[cmd.SID] = &serverSub{
			sess:    sess,
			sid:     cmd.SID,
			subject: cmd.Subject,
			queue:   cmd.Queue,
		}
		sess.mu.Unlock()

		s.brokerMu.Lock()
		s.ensureSubjectLocked(cmd.Subject)
		s.brokerMu.Unlock()

		s.gov.SetConnIdentity(sess.id, sess.identityLabel())
		if verbose {
			s.sendOK(sess)
		}
		s.emitSnapshot()
		return false

	case OpUNSUB:
		remove := false
		sess.mu.Lock()
		sub, ok := sess.subs[cmd.SID]
		if ok {
			if cmd.MaxMsgs == nil || *cmd.MaxMsgs <= 0 || sub.delivered >= uint64(*cmd.MaxMsgs) {
				delete(sess.subs, cmd.SID)
				remove = true
			} else {
				sub.maxMsgs = *cmd.MaxMsgs
			}
		}
		sess.mu.Unlock()
		if remove {
			s.gov.SetConnIdentity(sess.id, sess.identityLabel())
		}
		if verbose {
			s.sendOK(sess)
		}
		s.emitSnapshot()
		return false

	case OpPUB, OpHPUB:
		if pedantic {
			if err := ValidateSubject(cmd.Subject, false); err != nil {
				s.sendErr(sess, "Invalid Subject")
				return false
			}
			if cmd.ReplyTo != "" {
				if err := ValidateSubject(cmd.ReplyTo, false); err != nil {
					s.sendErr(sess, "Invalid Subject")
					return false
				}
			}
		} else if cmd.Subject == "" || strings.ContainsAny(cmd.Subject, " \t\r\n") {
			s.sendErr(sess, "Invalid Subject")
			return false
		}

		if cmd.Op == OpHPUB {
			s.hpubCount.Add(1)
		} else {
			s.pubCount.Add(1)
		}
		if verbose {
			s.sendOK(sess)
		}

		sess.mu.RLock()
		senderName := sess.name
		noResp := sess.noResponders
		wantsHdr := sess.wantsHeaders
		sess.mu.RUnlock()
		if senderName == "" {
			senderName = sess.id
		}

		mv := s.routePublish(sess, cmd.Subject, cmd.ReplyTo, cmd.Op == OpHPUB, cmd.RawHeader, cmd.Headers, cmd.Payload, senderName, noResp && wantsHdr)
		_ = mv
		s.emitSnapshot()
		return false

	default:
		s.sendErr(sess, "Unknown Protocol Operation")
		return true
	}
}

func (s *Server) checkAuth(cfg ServerConfig, opts ConnectOpts) bool {
	switch cfg.AuthMode {
	case AuthNone:
		return true
	case AuthUserPass:
		uOK := len(cfg.Username) == len(opts.User) && subtle.ConstantTimeCompare([]byte(cfg.Username), []byte(opts.User)) == 1
		pOK := len(cfg.Password) == len(opts.Pass) && subtle.ConstantTimeCompare([]byte(cfg.Password), []byte(opts.Pass)) == 1
		return uOK && pOK
	case AuthToken:
		return cfg.AuthToken != "" &&
			len(cfg.AuthToken) == len(opts.AuthToken) &&
			subtle.ConstantTimeCompare([]byte(cfg.AuthToken), []byte(opts.AuthToken)) == 1
	default:
		return true
	}
}

func (s *Server) routePublish(origin *serverSession, subject, replyTo string, hasHeaders bool, rawHeader []byte, headers []Header, payload []byte, sender string, sendNoResponders bool) MessageView {
	s.mu.RLock()
	sessions := make([]*serverSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.RUnlock()

	var originEcho = true
	if origin != nil {
		origin.mu.RLock()
		originEcho = origin.echo
		origin.mu.RUnlock()
	}

	var normalSubs []*serverSub
	queueGroups := make(map[string][]*serverSub)

	for _, sess := range sessions {
		if origin != nil && sess == origin && !originEcho {
			continue
		}
		sess.mu.RLock()
		for _, sub := range sess.subs {
			if MatchSubject(sub.subject, subject) {
				if sub.queue == "" {
					normalSubs = append(normalSubs, sub)
				} else {
					queueGroups[sub.queue] = append(queueGroups[sub.queue], sub)
				}
			}
		}
		sess.mu.RUnlock()
	}

	targets := make([]*serverSub, 0, len(normalSubs)+len(queueGroups))
	targets = append(targets, normalSubs...)

	s.brokerMu.Lock()
	for qname, members := range queueGroups {
		sort.Slice(members, func(i, j int) bool {
			if members[i].sess.id != members[j].sess.id {
				return members[i].sess.id < members[j].sess.id
			}
			return members[i].sid < members[j].sid
		})
		cur := s.rrCursor[qname]
		chosen := members[cur%uint64(len(members))]
		s.rrCursor[qname] = cur + 1
		targets = append(targets, chosen)
	}
	s.brokerMu.Unlock()

	delivered := 0
	for _, sub := range targets {
		targetSess := sub.sess
		targetSess.mu.Lock()
		// Verify sub is still active and hasn't already hit maxMsgs.
		cur, ok := targetSess.subs[sub.sid]
		if !ok || cur != sub {
			targetSess.mu.Unlock()
			continue
		}
		if sub.maxMsgs > 0 && sub.delivered >= uint64(sub.maxMsgs) {
			delete(targetSess.subs, sub.sid)
			targetSess.mu.Unlock()
			continue
		}
		sub.delivered++
		autoUnsub := sub.maxMsgs > 0 && sub.delivered >= uint64(sub.maxMsgs)
		if autoUnsub {
			delete(targetSess.subs, sub.sid)
		}
		wantsHdr := targetSess.wantsHeaders
		targetSess.mu.Unlock()

		var wire []byte
		var outCmd Command
		if hasHeaders && wantsHdr {
			wire = EncodeHMSG(subject, sub.sid, replyTo, rawHeader, payload)
			hdrLen := len(rawHeader)
			stLine, decHdrs, _ := ParseHeaderBlock(rawHeader)
			outCmd = Command{
				Op:          OpHMSG,
				Subject:     subject,
				SID:         sub.sid,
				ReplyTo:     replyTo,
				HeaderBytes: hdrLen,
				TotalBytes:  hdrLen + len(payload),
				NumBytes:    len(payload),
				StatusLine:  stLine,
				Headers:     decHdrs,
				RawHeader:   rawHeader,
				Payload:     payload,
				Raw:         wire,
			}
			s.hmsgOutCount.Add(1)
		} else {
			wire = EncodeMSG(subject, sub.sid, replyTo, payload)
			outCmd = Command{
				Op:         OpMSG,
				Subject:    subject,
				SID:        sub.sid,
				ReplyTo:    replyTo,
				NumBytes:   len(payload),
				TotalBytes: len(payload),
				Payload:    payload,
				Raw:        wire,
			}
			s.msgOutCount.Add(1)
		}
		if err := s.writeRaw(targetSess, wire, outCmd); err == nil {
			delivered++
		}
		if autoUnsub {
			s.gov.SetConnIdentity(targetSess.id, targetSess.identityLabel())
		}
	}

	// Optional NATS 503 No Responders reply when requested by publisher.
	if delivered == 0 && sendNoResponders && replyTo != "" && origin != nil {
		statusHdr := EncodeStatusHeaderBlock("503 No Responders")
		s.routePublish(nil, replyTo, "", true, statusHdr, nil, nil, "server-no-responders", false)
	}

	text, isBin, phex := FormatPayloadForUI(payload)
	now := time.Now().Format("15:04:05.000")
	mv := MessageView{
		ID:          strconv.FormatUint(s.nextMsgID.Add(1), 10),
		Time:        now,
		Subject:     subject,
		ReplyTo:     replyTo,
		Sender:      sender,
		HasHeaders:  hasHeaders,
		Headers:     append([]Header(nil), headers...),
		Size:        len(payload),
		IsBinary:    isBin,
		Payload:     text,
		PayloadHex:  phex,
		DeliveredTo: delivered,
	}

	preview := text
	if r := []rune(preview); len(r) > 60 {
		preview = string(r[:60]) + "..."
	}
	s.brokerMu.Lock()
	sm := s.ensureSubjectLocked(subject)
	sm.totalIn++
	sm.totalOut += uint64(delivered)
	sm.lastAt = now
	sm.lastPreview = preview
	s.recentMsgs = append([]MessageView{mv}, s.recentMsgs...)
	if len(s.recentMsgs) > maxRecentBrokerMsgs {
		s.recentMsgs = s.recentMsgs[:maxRecentBrokerMsgs]
	}
	s.brokerMu.Unlock()

	return mv
}

func (s *Server) sendOK(sess *serverSession) {
	raw := EncodeOK()
	if err := s.writeRaw(sess, raw, Command{Op: OpOK, Raw: raw}); err == nil {
		s.okTX.Add(1)
	}
}

func (s *Server) sendErr(sess *serverSession, msg string) {
	raw := EncodeERR(msg)
	if err := s.writeRaw(sess, raw, Command{Op: OpERR, ErrMsg: msg, Raw: raw}); err == nil {
		s.errTX.Add(1)
		s.gov.IncError()
	}
}

func (s *Server) writeRaw(sess *serverSession, wire []byte, cmd Command) error {
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := sess.conn.Write(wire)
	_ = sess.conn.SetWriteDeadline(time.Time{})
	sess.writeMu.Unlock()
	if err != nil {
		return err
	}
	s.gov.IncTx(len(wire))
	s.gov.TouchConn(sess.id, 0, len(wire), cmd.Op == OpERR)
	s.logCommand(core.DirTX, sess.peer, cmd)
	return nil
}

func (s *Server) faultTarget(sess *serverSession, cmd Command) string {
	if cmd.Subject != "" {
		return cmd.Subject
	}
	return sess.peerIP
}

func (s *Server) applyFault(sess *serverSession, cmd Command, outcome core.FaultOutcome) bool {
	switch outcome.Action {
	case core.FaultDelay:
		if outcome.Delay > 0 {
			time.Sleep(outcome.Delay)
		}
		return false

	case core.FaultDrop:
		s.gov.IncDropped()
		s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入丢弃 %s (%s)", "Fault injected drop %s (%s)"), cmd.Op, outcome.Note), sess.peer, true)
		return true

	case core.FaultDisconnect:
		s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入断开连接 %s (%s)", "Fault injected disconnect %s (%s)"), cmd.Op, outcome.Note), sess.peer, true)
		sess.closeConn()
		return true

	case core.FaultErrorCode:
		code := outcome.ErrorCode
		if code == "" {
			code = "Simulated Error"
		}
		s.sendErr(sess, code)
		s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入返回错误 -ERR '%s'", "Fault injected -ERR '%s'"), code), sess.peer, true)
		return true

	case core.FaultCorruptChecksum:
		base := EncodeOK()
		if cmd.Op == OpPING {
			base = EncodePONG()
		}
		bad := core.ApplyFrameFault(core.FaultCorruptChecksum, base)
		sess.writeMu.Lock()
		_, _ = sess.conn.Write(bad)
		sess.writeMu.Unlock()
		s.gov.IncTx(len(bad))
		s.logRawError(core.DirTX, sess.peer, "FAULT_CORRUPT", fmt.Sprintf(core.Tr("异常注入损坏帧 (%s)", "Fault injected corrupt frame (%s)"), cmd.Op), bad, outcome.Note)
		return true

	case core.FaultTruncate:
		base := EncodeOK()
		if cmd.Op == OpPING {
			base = EncodePONG()
		}
		trunc := core.ApplyFrameFault(core.FaultTruncate, base)
		sess.writeMu.Lock()
		_, _ = sess.conn.Write(trunc)
		sess.writeMu.Unlock()
		s.gov.IncTx(len(trunc))
		s.logRawError(core.DirTX, sess.peer, "FAULT_TRUNC", fmt.Sprintf(core.Tr("异常注入截断帧 (%s)", "Fault injected truncated frame (%s)"), cmd.Op), trunc, outcome.Note)
		return true

	default:
		return false
	}
}
