package diameter

import (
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

// ServerStats extends core.ServerGovStats with Diameter OCS / AAA counters.
type ServerStats struct {
	core.ServerGovStats
	CERCount        uint64 `json:"cerCount"`
	DWRCount        uint64 `json:"dwrCount"`
	DPRCount        uint64 `json:"dprCount"`
	AARCount        uint64 `json:"aarCount"`
	AuthOK          uint64 `json:"authOk"`
	AuthFail        uint64 `json:"authFail"`
	CCRCount        uint64 `json:"ccrCount"`
	QuotaExhausted  uint64 `json:"quotaExhausted"`
	STRCount        uint64 `json:"strCount"`
	ASRCount        uint64 `json:"asrCount"`
	ErrorAnswersTX  uint64 `json:"errorAnswersTx"`
	ActiveSessions  int    `json:"activeSessions"`
	OpenPeers       int    `json:"openPeers"`
}

// PeerView is a JSON-safe snapshot of a connected Diameter peer (zero raw []byte).
type PeerView struct {
	ConnID       string   `json:"connId"`
	RemoteAddr   string   `json:"remoteAddr"`
	OriginHost   string   `json:"originHost"`
	OriginRealm  string   `json:"originRealm"`
	ProductName  string   `json:"productName"`
	HostIP       string   `json:"hostIp"`
	PeerState    string   `json:"peerState"` // CLOSED | OPEN | CLOSING
	AuthAppIDs   []uint32 `json:"authAppIds,omitempty"`
	AcctAppIDs   []uint32 `json:"acctAppIds,omitempty"`
	ConnectedAt  string   `json:"connectedAt"`
	LastWatchdog string   `json:"lastWatchdog"`
}

// SubscriberView is a JSON-safe runtime quota view for an OCS subscriber.
type SubscriberView struct {
	Username          string `json:"username"`
	Enabled           bool   `json:"enabled"`
	SubscriptionID    string `json:"subscriptionId"`
	IMSI              string `json:"imsi"`
	InitialQuotaBytes uint64 `json:"initialQuotaBytes"`
	RemainingBytes    uint64 `json:"remainingBytes"`
	UsedBytes         uint64 `json:"usedBytes"`
	InitialQuotaSec   uint32 `json:"initialQuotaSec"`
	RemainingSec      uint32 `json:"remainingSec"`
	UsedSec           uint32 `json:"usedSec"`
	GrantChunkBytes   uint64 `json:"grantChunkBytes"`
	GrantChunkSec     uint32 `json:"grantChunkSec"`
	Note              string `json:"note"`
}

// SessionView is a JSON-safe Diameter session entry (AAR/CCR tracked by Session-Id).
type SessionView struct {
	SessionID            string `json:"sessionId"`
	SessionType          string `json:"sessionType"` // AUTH | CC
	State                string `json:"state"`       // ACTIVE | TERMINATED | ABORTED
	ConnID               string `json:"connId"`
	OriginHost           string `json:"originHost"`
	OriginRealm          string `json:"originRealm"`
	Username             string `json:"username"`
	SubscriptionID       string `json:"subscriptionId"`
	LastCCReqType        uint32 `json:"lastCcReqType,omitempty"`
	LastCCReqTypeName    string `json:"lastCcReqTypeName,omitempty"`
	LastCCReqNum         uint32 `json:"lastCcReqNum"`
	RequestedOctets      uint64 `json:"requestedOctets"`
	GrantedOctets        uint64 `json:"grantedOctets"`
	UsedOctets           uint64 `json:"usedOctets"`
	RemainingQuotaBytes  uint64 `json:"remainingQuotaBytes"`
	RequestedSec         uint32 `json:"requestedSec"`
	GrantedSec           uint32 `json:"grantedSec"`
	UsedSec              uint32 `json:"usedSec"`
	RemainingQuotaSec    uint32 `json:"remainingQuotaSec"`
	TerminationCause     uint32 `json:"terminationCause,omitempty"`
	TerminationCauseName string `json:"terminationCauseName,omitempty"`
	StartedAt            string `json:"startedAt"`
	UpdatedAt            string `json:"updatedAt"`
}

type subscriberBalance struct {
	username       string
	remainingBytes uint64
	usedBytes      uint64
	remainingSec   uint32
	usedSec        uint32
}

type peerSession struct {
	id      string
	conn    net.Conn
	peer    string
	done    chan struct{}
	onceEnd sync.Once
	writeMu sync.Mutex

	mu           sync.RWMutex
	originHost   string
	originRealm  string
	productName  string
	hostIP       string
	peerState    string // CLOSED | OPEN | CLOSING
	authAppIDs   []uint32
	acctAppIDs   []uint32
	connectedAt  string
	lastWatchdog string
}

func (ps *peerSession) closeConn() {
	ps.onceEnd.Do(func() {
		close(ps.done)
		_ = ps.conn.Close()
	})
}

func (ps *peerSession) identityLabel() string {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	if ps.originHost == "" {
		return fmt.Sprintf("%s (%s)", core.Tr("未握手", "Pre-CER"), ps.peerState)
	}
	if ps.originRealm != "" {
		return fmt.Sprintf("%s / %s (%s)", ps.originHost, ps.originRealm, ps.peerState)
	}
	return fmt.Sprintf("%s (%s)", ps.originHost, ps.peerState)
}

const maxSessionRecords = 200

// Server is a pure-Go Diameter Base + NASREQ AAR/AAA + Credit-Control CCR/CCA TCP server.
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
	peers      map[string]*peerSession
	wg         sync.WaitGroup

	stateMu     sync.Mutex
	balances    map[string]*subscriberBalance // username -> quota balance
	sessions    map[string]*SessionView       // Session-Id -> session record
	sessionOrd  []string                      // insertion order
	originState uint32

	nextConnID atomic.Uint64
	nextHBH    atomic.Uint32
	nextE2E    atomic.Uint32

	cerCount       atomic.Uint64
	dwrCount       atomic.Uint64
	dprCount       atomic.Uint64
	aarCount       atomic.Uint64
	authOK         atomic.Uint64
	authFail       atomic.Uint64
	ccrCount       atomic.Uint64
	quotaExhausted atomic.Uint64
	strCount       atomic.Uint64
	asrCount       atomic.Uint64
	errorAnswersTX atomic.Uint64
}

// NewServer constructs a Diameter Server / OCS / AAA instance.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:        host,
		gov:         core.NewServerGov(cfg.Governance),
		cfg:         cfg,
		rawConns:    make(map[string]net.Conn),
		peers:       make(map[string]*peerSession),
		balances:    make(map[string]*subscriberBalance),
		sessions:    make(map[string]*SessionView),
		originState: uint32(time.Now().Unix()),
	}
	s.nextHBH.Store(uint32(time.Now().UnixNano() & 0x7FFFFFFF))
	s.nextE2E.Store(uint32((time.Now().Unix()&0xFFF)<<20) | 1)
	s.stateMu.Lock()
	s.syncBalancesLocked(cfg.Users, false)
	s.stateMu.Unlock()
	return s
}

func (s *Server) syncBalancesLocked(users []UserConfig, reset bool) {
	seen := make(map[string]bool, len(users))
	for _, u := range users {
		seen[u.Username] = true
		b, ok := s.balances[u.Username]
		if !ok || reset {
			s.balances[u.Username] = &subscriberBalance{
				username:       u.Username,
				remainingBytes: u.InitialQuotaBytes,
				remainingSec:   u.InitialQuotaSec,
			}
		} else {
			_ = b
		}
	}
	for k := range s.balances {
		if !seen[k] {
			delete(s.balances, k)
		}
	}
}

// GetConfig returns a defensive copy of the server config.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.AuthAppIDs = append([]uint32(nil), s.cfg.AuthAppIDs...)
	cp.AcctAppIDs = append([]uint32(nil), s.cfg.AcctAppIDs...)
	cp.Users = append([]UserConfig(nil), s.cfg.Users...)
	cp.Governance = s.gov.GetConfig()
	return cp
}

// ApplyConfig replaces server config live and refreshes subscriber balance entries.
// When the server is stopped, balances are reset to each user's configured initial quota.
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	wasRunning := s.running
	s.cfg = cfg
	s.mu.Unlock()
	s.stateMu.Lock()
	s.syncBalancesLocked(cfg.Users, !wasRunning)
	s.stateMu.Unlock()
}

// ApplyGovernance updates connection control & fault injection rules live.
func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
}

// ResetStats clears runtime statistics counters.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.cerCount.Store(0)
	s.dwrCount.Store(0)
	s.dprCount.Store(0)
	s.aarCount.Store(0)
	s.authOK.Store(0)
	s.authFail.Store(0)
	s.ccrCount.Store(0)
	s.quotaExhausted.Store(0)
	s.strCount.Store(0)
	s.asrCount.Store(0)
	s.errorAnswersTX.Store(0)
}

// DisconnectConn forcefully terminates a connected peer socket.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// Start begins listening on TCP host:port (default 3868).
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
		return fmt.Errorf(core.Tr("启动 Diameter 监听失败 (%s): %w", "Failed to listen Diameter (%s): %w"), addr, err)
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = make(chan struct{})
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln)
	listenAddr := s.listenAddr
	oh := s.cfg.OriginHost
	or := s.cfg.OriginRealm
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("Diameter 服务端已启动，监听 %s（Origin=%s / %s，明文 TCP）", "Diameter server started on %s (Origin=%s / %s, plaintext TCP)"), listenAddr, oh, or), "", false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active peer connections promptly (<2s).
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
	peers := make([]*peerSession, 0, len(s.peers))
	for _, ps := range s.peers {
		peers = append(peers, ps)
	}
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, ps := range peers {
		ps.closeConn()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("Diameter 服务端已停止", "Diameter server stopped"), "", false)
	s.emitSnapshot()
	return nil
}

// SnapshotMap builds a JSON-safe snapshot for get_snapshot and diameter:data events.
func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(false)
	cfg := s.GetConfig()

	s.mu.RLock()
	running := s.running
	listenAddr := s.listenAddr
	peerList := make([]PeerView, 0, len(s.peers))
	openPeers := 0
	for _, ps := range s.peers {
		ps.mu.RLock()
		if ps.peerState == "OPEN" {
			openPeers++
		}
		peerList = append(peerList, PeerView{
			ConnID:       ps.id,
			RemoteAddr:   ps.peer,
			OriginHost:   ps.originHost,
			OriginRealm:  ps.originRealm,
			ProductName:  ps.productName,
			HostIP:       ps.hostIP,
			PeerState:    ps.peerState,
			AuthAppIDs:   append([]uint32(nil), ps.authAppIDs...),
			AcctAppIDs:   append([]uint32(nil), ps.acctAppIDs...),
			ConnectedAt:  ps.connectedAt,
			LastWatchdog: ps.lastWatchdog,
		})
		ps.mu.RUnlock()
	}
	s.mu.RUnlock()
	sort.Slice(peerList, func(i, j int) bool { return peerList[i].ConnID < peerList[j].ConnID })

	s.stateMu.Lock()
	subs := make([]SubscriberView, 0, len(cfg.Users))
	for _, u := range cfg.Users {
		b := s.balances[u.Username]
		remB, usedB := u.InitialQuotaBytes, uint64(0)
		remS, usedS := u.InitialQuotaSec, uint32(0)
		if b != nil {
			remB, usedB = b.remainingBytes, b.usedBytes
			remS, usedS = b.remainingSec, b.usedSec
		}
		subs = append(subs, SubscriberView{
			Username:          u.Username,
			Enabled:           u.Enabled,
			SubscriptionID:    u.SubscriptionID,
			IMSI:              u.IMSI,
			InitialQuotaBytes: u.InitialQuotaBytes,
			RemainingBytes:    remB,
			UsedBytes:         usedB,
			InitialQuotaSec:   u.InitialQuotaSec,
			RemainingSec:      remS,
			UsedSec:           usedS,
			GrantChunkBytes:   u.GrantChunkBytes,
			GrantChunkSec:     u.GrantChunkSec,
			Note:              u.Note,
		})
	}
	sessViews := make([]SessionView, 0, len(s.sessionOrd))
	activeSess := 0
	for i := len(s.sessionOrd) - 1; i >= 0; i-- {
		if sv, ok := s.sessions[s.sessionOrd[i]]; ok {
			cp := *sv
			if cp.State == "ACTIVE" {
				activeSess++
			}
			sessViews = append(sessViews, cp)
		}
	}
	s.stateMu.Unlock()

	return map[string]any{
		"running":     running,
		"listenAddr":  listenAddr,
		"config":      cfg,
		"conns":       conns,
		"peers":       peerList,
		"subscribers": subs,
		"sessions":    sessViews,
		"stats": ServerStats{
			ServerGovStats: gst,
			CERCount:       s.cerCount.Load(),
			DWRCount:       s.dwrCount.Load(),
			DPRCount:       s.dprCount.Load(),
			AARCount:       s.aarCount.Load(),
			AuthOK:         s.authOK.Load(),
			AuthFail:       s.authFail.Load(),
			CCRCount:       s.ccrCount.Load(),
			QuotaExhausted: s.quotaExhausted.Load(),
			STRCount:       s.strCount.Load(),
			ASRCount:       s.asrCount.Load(),
			ErrorAnswersTX: s.errorAnswersTX.Load(),
			ActiveSessions: activeSess,
			OpenPeers:      openPeers,
		},
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("diameter:data", s.SnapshotMap())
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
		fields = []core.FieldDetail{{Name: "Diameter.Frame", Raw: fc, Value: summary}}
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
		id := fmt.Sprintf("dia-%d", seq)
		ps := &peerSession{
			id:          id,
			conn:        conn,
			peer:        peer,
			done:        make(chan struct{}),
			peerState:   "CLOSED",
			connectedAt: time.Now().Format("15:04:05"),
		}

		// Recheck s.running under lock before storing connection & wg.Add(1).
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.rawConns[id] = conn
		s.peers[id] = ps
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, ps.identityLabel(), func() { ps.closeConn() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), peer, id), peer, false)
		go s.handleConn(ps)
	}
}

func (s *Server) handleConn(ps *peerSession) {
	defer s.wg.Done()
	defer func() {
		ps.closeConn()
		s.mu.Lock()
		delete(s.rawConns, ps.id)
		delete(s.peers, ps.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(ps.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), ps.peer, ps.id), ps.peer, false)
		s.emitSnapshot()
	}()

	for {
		cfg := s.GetConfig()
		if cfg.IdleTimeoutSec > 0 {
			_ = ps.conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		} else {
			_ = ps.conn.SetReadDeadline(time.Time{})
		}

		msg, raw, err := ReadMessage(ps.conn, cfg.MaxMessageBytes)
		if err != nil {
			var ferr *FrameError
			if errors.As(err, &ferr) {
				s.gov.IncRx(len(ferr.Raw))
				s.gov.IncError()
				s.gov.TouchConn(ps.id, len(ferr.Raw), 0, true)
				sum, fc, rhex, fields, _ := DescribeRawError("FRAME_ERR", fmt.Sprintf(core.Tr("Diameter 帧错误: %s", "Diameter framing error: %s"), ferr.Message), ferr.Raw, ferr.Message)
				s.logFrame(core.DirRX, ps.peer, fc, sum, rhex, fields, true)
				if len(ferr.Raw) >= HeaderSize {
					rc := ResultInvalidMessageLength
					if msg.Header.Version != ProtocolVersion {
						rc = ResultUnsupportedVersion
					}
					errAns := s.baseErrorAnswer(msg.Header, cfg, rc, ferr.Message)
					_ = s.sendMsg(ps, errAns, nil)
				}
				return
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}

		s.gov.IncRx(len(raw))
		sum, fc, rhex, fields, isErr := DescribeMessage(msg, raw)
		s.gov.TouchConn(ps.id, len(raw), 0, isErr)
		s.gov.SetLastSummary(sum)
		s.logFrame(core.DirRX, ps.peer, fc, sum, rhex, fields, isErr)

		// Answers to server-initiated requests (DWA / ASA).
		if !msg.IsRequest() {
			s.handleAnswer(ps, msg)
			continue
		}

		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}

		cmdCodeStr := strconv.FormatUint(uint64(msg.Header.CommandCode), 10)
		if s.gov.IsOpDisabled(fc) || s.gov.IsOpDisabled(cmdCodeStr) {
			ans := s.baseErrorAnswer(msg.Header, cfg, ResultCommandUnsupported, fmt.Sprintf(core.Tr("命令 %s (%s) 已被服务端禁用", "Command %s (%s) disabled by server policy"), fc, cmdCodeStr))
			_ = s.sendMsg(ps, ans, nil)
			continue
		}

		target := s.faultTarget(ps, msg)
		if outcome, hit := s.matchCommandFault(fc, cmdCodeStr, target); hit {
			switch outcome.Action {
			case core.FaultDrop:
				s.gov.IncDropped()
				s.logSys("FAULT", fmt.Sprintf(core.Tr("注入丢包: 静默丢弃 %s (%s)", "Fault drop: silently dropped %s (%s)"), fc, outcome.RuleID), ps.peer, true)
				continue
			case core.FaultDisconnect:
				s.logSys("FAULT", fmt.Sprintf(core.Tr("注入断开: 主动关闭连接 (%s)", "Fault disconnect: closing connection (%s)"), outcome.RuleID), ps.peer, true)
				return
			case core.FaultDelay:
				if outcome.Delay > 0 {
					time.Sleep(outcome.Delay)
				}
			case core.FaultErrorCode:
				rc := parseFaultResultCode(outcome.ErrorCode)
				note := outcome.Note
				if note == "" {
					note = fmt.Sprintf(core.Tr("注入结果码 %d (%s)", "Injected Result-Code %d (%s)"), rc, ResultCodeName(rc))
				}
				ans := s.baseErrorAnswer(msg.Header, cfg, rc, note)
				_ = s.sendMsg(ps, ans, nil)
				continue
			case core.FaultCorruptChecksum, core.FaultTruncate:
				ans := s.dispatchRequest(ps, msg, cfg)
				_ = s.sendMsg(ps, ans, &outcome)
				continue
			}
		}

		if cfg.RequireCER && msg.Header.CommandCode != CmdCER && msg.Header.CommandCode != CmdDPR {
			ps.mu.RLock()
			open := ps.peerState == "OPEN"
			ps.mu.RUnlock()
			if !open {
				ans := s.baseErrorAnswer(msg.Header, cfg, ResultUnableToComply, core.Tr("服务端要求先完成 CER/CEA 握手", "Server requires CER/CEA handshake first"))
				_ = s.sendMsg(ps, ans, nil)
				continue
			}
		}

		ans := s.dispatchRequest(ps, msg, cfg)
		if err := s.sendMsg(ps, ans, nil); err != nil {
			return
		}
		if msg.Header.CommandCode == CmdDPR {
			// RFC 6733 §5.4: wait briefly so peer receives DPA cleanly before closing.
			time.Sleep(20 * time.Millisecond)
			return
		}
	}
}

func (s *Server) matchCommandFault(fc, cmdCodeStr, target string) (core.FaultOutcome, bool) {
	if out, hit := s.gov.MatchFault(fc, target); hit {
		return out, true
	}
	return s.gov.MatchFault(cmdCodeStr, target)
}

func (s *Server) faultTarget(ps *peerSession, msg Message) string {
	var parts []string
	parts = append(parts, ps.peer)
	if oh, ok := msg.GetString(AVPOriginHost); ok && oh != "" {
		parts = append(parts, oh)
	}
	if u, ok := msg.GetString(AVPUserName); ok && u != "" {
		parts = append(parts, u)
	}
	if sid, ok := msg.GetString(AVPSessionId); ok && sid != "" {
		parts = append(parts, sid)
	}
	if _, sub, ok := msg.GetSubscriptionID(); ok && sub != "" {
		parts = append(parts, sub)
	}
	return strings.Join(parts, " ")
}

func parseFaultResultCode(raw string) uint32 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ResultUnableToComply
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 {
		return ResultUnableToComply
	}
	return uint32(v)
}

func (s *Server) handleAnswer(ps *peerSession, msg Message) {
	switch msg.Header.CommandCode {
	case CmdDWR:
		ps.mu.Lock()
		ps.lastWatchdog = time.Now().Format("15:04:05")
		ps.mu.Unlock()
	case CmdASR:
		if sid, ok := msg.GetString(AVPSessionId); ok && sid != "" {
			rc, _ := msg.GetUint32(AVPResultCode)
			if rc == ResultSuccess {
				s.stateMu.Lock()
				if sv, exists := s.sessions[sid]; exists {
					sv.State = "ABORTED"
					sv.UpdatedAt = time.Now().Format("15:04:05")
				}
				s.stateMu.Unlock()
				s.emitSnapshot()
			}
		}
	}
}

func (s *Server) dispatchRequest(ps *peerSession, msg Message, cfg ServerConfig) Message {
	switch msg.Header.CommandCode {
	case CmdCER:
		return s.handleCER(ps, msg, cfg)
	case CmdDWR:
		return s.handleDWR(ps, msg, cfg)
	case CmdDPR:
		return s.handleDPR(ps, msg, cfg)
	case CmdAAR:
		return s.handleAAR(ps, msg, cfg)
	case CmdCCR:
		return s.handleCCR(ps, msg, cfg)
	case CmdSTR:
		return s.handleSTR(ps, msg, cfg)
	default:
		return s.baseErrorAnswer(msg.Header, cfg, ResultCommandUnsupported, fmt.Sprintf(core.Tr("不支持的 Diameter 命令码: %d", "Unsupported Diameter command code: %d"), msg.Header.CommandCode))
	}
}

func (s *Server) baseErrorAnswer(reqHdr Header, cfg ServerConfig, rc uint32, errMsg string) Message {
	flags := reqHdr.Flags & FlagProxiable // clear R and T
	if IsProtocolErrorCode(rc) {
		flags |= FlagError
	}
	if reqHdr.CommandCode == CmdCER || reqHdr.CommandCode == CmdDWR || reqHdr.CommandCode == CmdDPR {
		flags &^= FlagProxiable
	}
	avps := []AVP{
		NewUint32AVP(AVPResultCode, true, rc),
		NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
		NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
	}
	if errMsg != "" {
		avps = append(avps, NewStringAVP(AVPErrorMessage, false, errMsg))
	}
	return Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         flags,
			CommandCode:   reqHdr.CommandCode,
			ApplicationID: reqHdr.ApplicationID,
			HopByHopID:    reqHdr.HopByHopID,
			EndToEndID:    reqHdr.EndToEndID,
		},
		AVPs: avps,
	}
}

func (s *Server) serverIdentityAVPs(cfg ServerConfig) []AVP {
	avps := []AVP{
		NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
		NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
	}
	if hostIP, err := NewAddressAVP(AVPHostIPAddress, true, cfg.HostIP); err == nil {
		avps = append(avps, hostIP)
	}
	avps = append(avps,
		NewUint32AVP(AVPVendorId, true, cfg.VendorID),
		NewStringAVP(AVPProductName, false, cfg.ProductName),
		NewUint32AVP(AVPOriginStateId, true, s.originState),
		NewUint32AVP(AVPInbandSecurityId, true, 0), // NO_INBAND_SECURITY (plaintext TCP)
		NewUint32AVP(AVPFirmwareRevision, false, cfg.FirmwareRevision),
	)
	for _, id := range cfg.AuthAppIDs {
		avps = append(avps, NewUint32AVP(AVPAuthApplicationId, true, id))
	}
	for _, id := range cfg.AcctAppIDs {
		avps = append(avps, NewUint32AVP(AVPAcctApplicationId, true, id))
	}
	return avps
}

func (s *Server) handleCER(ps *peerSession, msg Message, cfg ServerConfig) Message {
	s.cerCount.Add(1)
	oh, _ := msg.GetString(AVPOriginHost)
	or, _ := msg.GetString(AVPOriginRealm)
	prod, _ := msg.GetString(AVPProductName)
	peerAuth := msg.GetUint32All(AVPAuthApplicationId)
	peerAcct := msg.GetUint32All(AVPAcctApplicationId)
	var peerIP string
	if a, ok := msg.GetAVP(AVPHostIPAddress); ok {
		peerIP, _ = DecodeAddress(a.Data)
	}

	rc := ResultSuccess
	errMsg := ""
	if oh == "" || or == "" {
		rc = ResultMissingAVP
		errMsg = core.Tr("CER 缺少 Origin-Host 或 Origin-Realm", "CER missing Origin-Host or Origin-Realm")
	} else if len(peerAuth) > 0 || len(peerAcct) > 0 {
		if !hasCommonApp(cfg.AuthAppIDs, peerAuth) && !hasCommonApp(cfg.AcctAppIDs, peerAcct) {
			rc = ResultNoCommonApplication
			errMsg = core.Tr("无共同支持的 Application-Id", "No common Application-Id")
		}
	}

	ps.mu.Lock()
	ps.originHost = oh
	ps.originRealm = or
	ps.productName = prod
	ps.hostIP = peerIP
	ps.authAppIDs = peerAuth
	ps.acctAppIDs = peerAcct
	ps.lastWatchdog = time.Now().Format("15:04:05")
	if rc == ResultSuccess {
		ps.peerState = "OPEN"
	}
	ps.mu.Unlock()
	s.gov.SetConnIdentity(ps.id, ps.identityLabel())

	avps := []AVP{NewUint32AVP(AVPResultCode, true, rc)}
	avps = append(avps, s.serverIdentityAVPs(cfg)...)
	if errMsg != "" {
		avps = append(avps, NewStringAVP(AVPErrorMessage, false, errMsg))
	}
	if rc == ResultMissingAVP {
		missing := NewStringAVP(AVPOriginHost, true, "")
		if oh != "" {
			missing = NewStringAVP(AVPOriginRealm, true, "")
		}
		if favp, err := NewGroupedAVP(AVPFailedAVP, true, missing); err == nil {
			avps = append(avps, favp)
		}
	}
	s.emitSnapshot()
	return Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         0, // R=0, P=0 for CEA
			CommandCode:   CmdCER,
			ApplicationID: AppIDCommon,
			HopByHopID:    msg.Header.HopByHopID,
			EndToEndID:    msg.Header.EndToEndID,
		},
		AVPs: avps,
	}
}

func hasCommonApp(srvApps, peerApps []uint32) bool {
	for _, p := range peerApps {
		if p == AppIDRelay || p == AppIDCommon {
			return true
		}
		for _, s := range srvApps {
			if s == p || s == AppIDRelay {
				return true
			}
		}
	}
	return false
}

func (s *Server) handleDWR(ps *peerSession, msg Message, cfg ServerConfig) Message {
	s.dwrCount.Add(1)
	ps.mu.Lock()
	ps.lastWatchdog = time.Now().Format("15:04:05")
	ps.mu.Unlock()
	return Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         0,
			CommandCode:   CmdDWR,
			ApplicationID: AppIDCommon,
			HopByHopID:    msg.Header.HopByHopID,
			EndToEndID:    msg.Header.EndToEndID,
		},
		AVPs: []AVP{
			NewUint32AVP(AVPResultCode, true, ResultSuccess),
			NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
			NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
			NewUint32AVP(AVPOriginStateId, true, s.originState),
		},
	}
}

func (s *Server) handleDPR(ps *peerSession, msg Message, cfg ServerConfig) Message {
	s.dprCount.Add(1)
	ps.mu.Lock()
	ps.peerState = "CLOSING"
	ps.mu.Unlock()
	s.gov.SetConnIdentity(ps.id, ps.identityLabel())
	s.emitSnapshot()
	return Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         0,
			CommandCode:   CmdDPR,
			ApplicationID: AppIDCommon,
			HopByHopID:    msg.Header.HopByHopID,
			EndToEndID:    msg.Header.EndToEndID,
		},
		AVPs: []AVP{
			NewUint32AVP(AVPResultCode, true, ResultSuccess),
			NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
			NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
		},
	}
}

func findUser(users []UserConfig, username, subID string) (*UserConfig, int) {
	if username != "" {
		for i := range users {
			if users[i].Username == username {
				return &users[i], i
			}
		}
	}
	if subID != "" {
		for i := range users {
			if users[i].SubscriptionID == subID || users[i].IMSI == subID {
				return &users[i], i
			}
		}
	}
	return nil, -1
}

func (s *Server) handleAAR(ps *peerSession, msg Message, cfg ServerConfig) Message {
	s.aarCount.Add(1)
	sid, _ := msg.GetString(AVPSessionId)
	oh, _ := msg.GetString(AVPOriginHost)
	or, _ := msg.GetString(AVPOriginRealm)
	userName, hasUser := msg.GetString(AVPUserName)
	pwAVP, hasPW := msg.GetAVP(AVPUserPassword)

	avps := make([]AVP, 0, 10)
	if sid != "" {
		avps = append(avps, NewStringAVP(AVPSessionId, true, sid))
	}
	avps = append(avps,
		NewUint32AVP(AVPAuthApplicationId, true, AppIDNASREQ),
		NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
		NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
	)

	var rc uint32
	var errMsg string
	var missingCode uint32

	switch {
	case !hasUser || strings.TrimSpace(userName) == "":
		rc = ResultMissingAVP
		missingCode = AVPUserName
		errMsg = core.Tr("AAR 缺少 User-Name AVP", "AAR missing User-Name AVP")
	case !hasPW:
		rc = ResultMissingAVP
		missingCode = AVPUserPassword
		errMsg = core.Tr("AAR 缺少 User-Password AVP", "AAR missing User-Password AVP")
	default:
		u, _ := findUser(cfg.Users, userName, "")
		if u == nil {
			rc = ResultUserUnknown
			errMsg = fmt.Sprintf(core.Tr("未知用户: %s", "Unknown user: %s"), userName)
		} else if !u.Enabled {
			rc = ResultAuthorizationRejected
			errMsg = fmt.Sprintf(core.Tr("用户已禁用: %s", "User disabled: %s"), userName)
		} else if len(pwAVP.Data) != len(u.Password) || subtle.ConstantTimeCompare(pwAVP.Data, []byte(u.Password)) != 1 {
			rc = ResultAuthenticationRejected
			errMsg = core.Tr("用户名或口令校验失败", "Invalid username or password")
		} else {
			rc = ResultSuccess
		}
	}

	avps = append(avps, NewUint32AVP(AVPResultCode, true, rc))
	if rc == ResultSuccess {
		s.authOK.Add(1)
		avps = append(avps,
			NewUint32AVP(AVPAuthRequestType, true, 3), // AUTHORIZE_AUTHENTICATE
			NewUint32AVP(AVPAuthSessionState, true, 0), // STATE_MAINTAINED
			NewUint32AVP(AVPSessionTimeout, true, 3600),
			NewStringAVP(AVPUserName, true, userName),
		)
		if sid != "" {
			now := time.Now().Format("15:04:05")
			s.stateMu.Lock()
			sv := s.getOrCreateSessionLocked(sid)
			sv.SessionType = "AUTH"
			sv.State = "ACTIVE"
			sv.ConnID = ps.id
			sv.OriginHost = oh
			sv.OriginRealm = or
			sv.Username = userName
			if sv.StartedAt == "" {
				sv.StartedAt = now
			}
			sv.UpdatedAt = now
			s.stateMu.Unlock()
		}
	} else {
		s.authFail.Add(1)
		if errMsg != "" {
			avps = append(avps, NewStringAVP(AVPErrorMessage, false, errMsg))
		}
		if missingCode != 0 {
			if favp, err := NewGroupedAVP(AVPFailedAVP, true, NewStringAVP(missingCode, true, "")); err == nil {
				avps = append(avps, favp)
			}
		}
	}
	s.emitSnapshot()
	return Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagProxiable,
			CommandCode:   CmdAAR,
			ApplicationID: AppIDNASREQ,
			HopByHopID:    msg.Header.HopByHopID,
			EndToEndID:    msg.Header.EndToEndID,
		},
		AVPs: avps,
	}
}

func (s *Server) handleCCR(ps *peerSession, msg Message, cfg ServerConfig) Message {
	s.ccrCount.Add(1)
	sid, _ := msg.GetString(AVPSessionId)
	oh, _ := msg.GetString(AVPOriginHost)
	or, _ := msg.GetString(AVPOriginRealm)
	userName, _ := msg.GetString(AVPUserName)
	_, subID, _ := msg.GetSubscriptionID()
	ccType, _ := msg.GetUint32(AVPCCRequestType)
	ccNum, _ := msg.GetUint32(AVPCCRequestNumber)
	reqOctets, reqSec, hasRSU := msg.GetServiceUnits(AVPRequestedServiceUnit)
	usedOctets, usedSec, _ := msg.GetServiceUnits(AVPUsedServiceUnit)
	termCause, _ := msg.GetUint32(AVPTerminationCause)

	avps := make([]AVP, 0, 14)
	if sid != "" {
		avps = append(avps, NewStringAVP(AVPSessionId, true, sid))
	}
	avps = append(avps,
		NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
		NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
		NewUint32AVP(AVPAuthApplicationId, true, AppIDCreditControl),
		NewUint32AVP(AVPCCRequestType, true, ccType),
		NewUint32AVP(AVPCCRequestNumber, true, ccNum),
	)

	if ccType < CCReqInitial || ccType > CCReqEvent {
		avps = append(avps,
			NewUint32AVP(AVPResultCode, true, ResultInvalidAVPValue),
			NewStringAVP(AVPErrorMessage, false, fmt.Sprintf(core.Tr("无效的 CC-Request-Type: %d", "Invalid CC-Request-Type: %d"), ccType)),
		)
		return buildCCA(msg.Header, avps)
	}

	u, _ := findUser(cfg.Users, userName, subID)
	if (userName != "" || subID != "") && u == nil {
		avps = append(avps,
			NewUint32AVP(AVPResultCode, true, ResultUserUnknown),
			NewStringAVP(AVPErrorMessage, false, fmt.Sprintf(core.Tr("未找到订户/用户: user=%s sub=%s", "Subscriber/user not found: user=%s sub=%s"), userName, subID)),
		)
		return buildCCA(msg.Header, avps)
	}
	if u != nil && !u.Enabled {
		avps = append(avps,
			NewUint32AVP(AVPResultCode, true, ResultEndUserServiceDenied),
			NewStringAVP(AVPErrorMessage, false, fmt.Sprintf(core.Tr("订户已停用: %s", "Subscriber disabled: %s"), u.Username)),
		)
		return buildCCA(msg.Header, avps)
	}

	now := time.Now().Format("15:04:05")
	rc := ResultSuccess
	var grantOctets uint64
	var grantSec uint32
	var remBytes uint64
	var remSec uint32
	var errMsg string
	quotaHit := false

	s.stateMu.Lock()
	var bal *subscriberBalance
	if u != nil {
		var ok bool
		bal, ok = s.balances[u.Username]
		if !ok {
			bal = &subscriberBalance{
				username:       u.Username,
				remainingBytes: u.InitialQuotaBytes,
				remainingSec:   u.InitialQuotaSec,
			}
			s.balances[u.Username] = bal
		}
		if usedOctets > 0 {
			if usedOctets >= bal.remainingBytes {
				bal.usedBytes += bal.remainingBytes
				bal.remainingBytes = 0
			} else {
				bal.remainingBytes -= usedOctets
				bal.usedBytes += usedOctets
			}
		}
		if usedSec > 0 {
			if usedSec >= bal.remainingSec {
				bal.usedSec += bal.remainingSec
				bal.remainingSec = 0
			} else {
				bal.remainingSec -= usedSec
				bal.usedSec += usedSec
			}
		}
	}

	chunkBytes := cfg.DefaultGrantBytes
	chunkSec := cfg.DefaultGrantSec
	if u != nil {
		if u.GrantChunkBytes > 0 {
			chunkBytes = u.GrantChunkBytes
		}
		if u.GrantChunkSec > 0 {
			chunkSec = u.GrantChunkSec
		}
	}

	switch ccType {
	case CCReqInitial, CCReqUpdate:
		wantOctets := reqOctets
		wantSec := reqSec
		if !hasRSU || (wantOctets == 0 && wantSec == 0) {
			wantOctets = chunkBytes
			wantSec = chunkSec
		}
		if bal != nil {
			needOctets := wantOctets > 0
			needSec := wantSec > 0
			if needOctets {
				if bal.remainingBytes == 0 {
					quotaHit = true
				} else {
					g := wantOctets
					if g > chunkBytes {
						g = chunkBytes
					}
					if g > bal.remainingBytes {
						g = bal.remainingBytes
					}
					grantOctets = g
				}
			}
			if needSec {
				if bal.remainingSec == 0 {
					quotaHit = true
				} else {
					g := wantSec
					if g > chunkSec {
						g = chunkSec
					}
					if g > bal.remainingSec {
						g = bal.remainingSec
					}
					grantSec = g
				}
			}
			if quotaHit && grantOctets == 0 && grantSec == 0 {
				rc = ResultCreditLimitReached
				errMsg = core.Tr("账户配额已耗尽", "Credit limit reached")
				s.quotaExhausted.Add(1)
			}
			remBytes = bal.remainingBytes
			remSec = bal.remainingSec
		} else {
			if wantOctets > 0 {
				grantOctets = wantOctets
				if grantOctets > chunkBytes {
					grantOctets = chunkBytes
				}
			}
			if wantSec > 0 {
				grantSec = wantSec
				if grantSec > chunkSec {
					grantSec = chunkSec
				}
			}
		}

	case CCReqTermination:
		if bal != nil {
			remBytes = bal.remainingBytes
			remSec = bal.remainingSec
		}

	case CCReqEvent:
		debitOct := reqOctets
		if debitOct == 0 {
			debitOct = usedOctets
		}
		debitSec := reqSec
		if debitSec == 0 {
			debitSec = usedSec
		}
		if bal != nil {
			if (debitOct > 0 && bal.remainingBytes < debitOct) || (debitSec > 0 && bal.remainingSec < debitSec) {
				rc = ResultCreditLimitReached
				quotaHit = true
				errMsg = core.Tr("事件扣费失败：余额不足", "Event direct debit failed: insufficient credit")
				s.quotaExhausted.Add(1)
			} else {
				bal.remainingBytes -= debitOct
				bal.usedBytes += debitOct
				bal.remainingSec -= debitSec
				bal.usedSec += debitSec
			}
			remBytes = bal.remainingBytes
			remSec = bal.remainingSec
		}
	}

	if sid != "" {
		sv := s.getOrCreateSessionLocked(sid)
		sv.SessionType = "CC"
		sv.ConnID = ps.id
		sv.OriginHost = oh
		sv.OriginRealm = or
		if userName != "" {
			sv.Username = userName
		} else if u != nil {
			sv.Username = u.Username
		}
		if subID != "" {
			sv.SubscriptionID = subID
		} else if u != nil {
			sv.SubscriptionID = u.SubscriptionID
		}
		sv.LastCCReqType = ccType
		sv.LastCCReqTypeName = CCRequestTypeName(ccType)
		sv.LastCCReqNum = ccNum
		sv.RequestedOctets += reqOctets
		sv.GrantedOctets += grantOctets
		sv.UsedOctets += usedOctets
		sv.RemainingQuotaBytes = remBytes
		sv.RequestedSec += reqSec
		sv.GrantedSec += grantSec
		sv.UsedSec += usedSec
		sv.RemainingQuotaSec = remSec
		if ccType == CCReqTermination {
			sv.State = "TERMINATED"
			sv.TerminationCause = termCause
			sv.TerminationCauseName = TerminationCauseName(termCause)
		} else if rc == ResultCreditLimitReached {
			sv.State = "EXHAUSTED"
		} else {
			sv.State = "ACTIVE"
		}
		if sv.StartedAt == "" {
			sv.StartedAt = now
		}
		sv.UpdatedAt = now
	}
	s.stateMu.Unlock()

	avps = append(avps, NewUint32AVP(AVPResultCode, true, rc))
	if grantOctets > 0 || grantSec > 0 {
		var gsuKids []AVP
		if grantOctets > 0 {
			gsuKids = append(gsuKids, NewUint64AVP(AVPCCTotalOctets, true, grantOctets))
		}
		if grantSec > 0 {
			gsuKids = append(gsuKids, NewUint32AVP(AVPCCTime, true, grantSec))
		}
		if gsu, err := NewGroupedAVP(AVPGrantedServiceUnit, true, gsuKids...); err == nil {
			avps = append(avps, gsu)
		}
		avps = append(avps, NewUint32AVP(AVPValidityTime, true, cfg.ValidityTimeSec))
	}
	if quotaHit {
		if fui, err := NewGroupedAVP(AVPFinalUnitIndication, true, NewUint32AVP(AVPFinalUnitAction, true, FinalUnitTerminate)); err == nil {
			avps = append(avps, fui)
		}
	}
	if errMsg != "" {
		avps = append(avps, NewStringAVP(AVPErrorMessage, false, errMsg))
	}
	s.emitSnapshot()
	return buildCCA(msg.Header, avps)
}

func buildCCA(reqHdr Header, avps []AVP) Message {
	return Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagProxiable,
			CommandCode:   CmdCCR,
			ApplicationID: AppIDCreditControl,
			HopByHopID:    reqHdr.HopByHopID,
			EndToEndID:    reqHdr.EndToEndID,
		},
		AVPs: avps,
	}
}

func (s *Server) handleSTR(ps *peerSession, msg Message, cfg ServerConfig) Message {
	s.strCount.Add(1)
	sid, _ := msg.GetString(AVPSessionId)
	termCause, _ := msg.GetUint32(AVPTerminationCause)

	rc := ResultSuccess
	errMsg := ""
	s.stateMu.Lock()
	sv, ok := s.sessions[sid]
	if !ok || sv.State != "ACTIVE" {
		rc = ResultUnknownSessionId
		errMsg = fmt.Sprintf(core.Tr("未知或已结束会话: %s", "Unknown or inactive session: %s"), sid)
	} else {
		sv.State = "TERMINATED"
		sv.TerminationCause = termCause
		sv.TerminationCauseName = TerminationCauseName(termCause)
		sv.UpdatedAt = time.Now().Format("15:04:05")
	}
	s.stateMu.Unlock()

	avps := make([]AVP, 0, 6)
	if sid != "" {
		avps = append(avps, NewStringAVP(AVPSessionId, true, sid))
	}
	avps = append(avps,
		NewUint32AVP(AVPResultCode, true, rc),
		NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
		NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
	)
	if errMsg != "" {
		avps = append(avps, NewStringAVP(AVPErrorMessage, false, errMsg))
	}
	s.emitSnapshot()
	return Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagProxiable,
			CommandCode:   CmdSTR,
			ApplicationID: msg.Header.ApplicationID,
			HopByHopID:    msg.Header.HopByHopID,
			EndToEndID:    msg.Header.EndToEndID,
		},
		AVPs: avps,
	}
}

func (s *Server) getOrCreateSessionLocked(sid string) *SessionView {
	if sv, ok := s.sessions[sid]; ok {
		return sv
	}
	sv := &SessionView{SessionID: sid, State: "ACTIVE"}
	s.sessions[sid] = sv
	s.sessionOrd = append(s.sessionOrd, sid)
	if len(s.sessionOrd) > maxSessionRecords {
		drop := s.sessionOrd[0]
		s.sessionOrd = s.sessionOrd[1:]
		delete(s.sessions, drop)
	}
	return sv
}

func (s *Server) sendMsg(ps *peerSession, msg Message, fault *core.FaultOutcome) error {
	raw, err := msg.Encode()
	if err != nil {
		return err
	}
	wire := raw
	isFault := false
	if fault != nil {
		switch fault.Action {
		case core.FaultCorruptChecksum:
			wire = append([]byte(nil), raw...)
			if len(wire) > 0 {
				wire[0] = 0x02 // corrupt Diameter Version field (must be 1)
			}
			isFault = true
			s.logSys("FAULT", fmt.Sprintf(core.Tr("注入损坏: 篡改 Diameter Version=2 (%s)", "Fault corrupt: mutated Diameter Version=2 (%s)"), fault.RuleID), ps.peer, true)
		case core.FaultTruncate:
			wire = core.ApplyFrameFault(core.FaultTruncate, raw)
			isFault = true
			s.logSys("FAULT", fmt.Sprintf(core.Tr("注入截断: 发送 %dB/%dB (%s)", "Fault truncate: sent %dB/%dB (%s)"), len(wire), len(raw), fault.RuleID), ps.peer, true)
		}
	}

	ps.writeMu.Lock()
	_ = ps.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, werr := ps.conn.Write(wire)
	_ = ps.conn.SetWriteDeadline(time.Time{})
	ps.writeMu.Unlock()
	if werr != nil {
		return werr
	}

	s.gov.IncTx(len(wire))
	if isFault {
		sum, fc, rhex, fields, _ := DescribeRawError("FAULT_TX", fmt.Sprintf(core.Tr("注入异常帧 %s (%dB)", "Injected malformed frame %s (%dB)"), CommandAbbrev(msg.Header.CommandCode, msg.IsRequest()), len(wire)), wire, fault.Action)
		s.gov.TouchConn(ps.id, 0, len(wire), true)
		s.logFrame(core.DirTX, ps.peer, fc, sum, rhex, fields, true)
		return nil
	}

	sum, fc, rhex, fields, isErr := DescribeMessage(msg, wire)
	if isErr {
		s.errorAnswersTX.Add(1)
	}
	s.gov.TouchConn(ps.id, 0, len(wire), isErr)
	s.logFrame(core.DirTX, ps.peer, fc, sum, rhex, fields, isErr)
	return nil
}

// --- Server-initiated operations & subscriber management ---

// SendServerDWR sends a Device-Watchdog-Request to a connected peer.
func (s *Server) SendServerDWR(connID string) error {
	cfg := s.GetConfig()
	ps := s.findPeer(connID)
	if ps == nil {
		return errors.New(core.Tr("未找到在线 Diameter 对端连接", "No connected Diameter peer found"))
	}
	msg := Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagRequest,
			CommandCode:   CmdDWR,
			ApplicationID: AppIDCommon,
			HopByHopID:    s.nextHBH.Add(1),
			EndToEndID:    s.nextE2E.Add(1),
		},
		AVPs: []AVP{
			NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
			NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
			NewUint32AVP(AVPOriginStateId, true, s.originState),
		},
	}
	return s.sendMsg(ps, msg, nil)
}

// SendASR sends an Abort-Session-Request to the peer holding sessionID.
func (s *Server) SendASR(sessionID string) error {
	cfg := s.GetConfig()
	s.stateMu.Lock()
	sv, ok := s.sessions[sessionID]
	if !ok {
		s.stateMu.Unlock()
		return fmt.Errorf(core.Tr("未找到会话: %s", "Session not found: %s"), sessionID)
	}
	connID := sv.ConnID
	destHost := sv.OriginHost
	destRealm := sv.OriginRealm
	user := sv.Username
	appID := AppIDCreditControl
	if sv.SessionType == "AUTH" {
		appID = AppIDNASREQ
	}
	s.stateMu.Unlock()

	ps := s.findPeer(connID)
	if ps == nil {
		return errors.New(core.Tr("会话所属对端已断开，无法发送 ASR", "Owning peer is disconnected; cannot send ASR"))
	}
	if destHost == "" {
		ps.mu.RLock()
		destHost = ps.originHost
		destRealm = ps.originRealm
		ps.mu.RUnlock()
	}
	if destRealm == "" {
		destRealm = cfg.OriginRealm
	}
	avps := []AVP{
		NewStringAVP(AVPSessionId, true, sessionID),
		NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
		NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
		NewStringAVP(AVPDestinationRealm, true, destRealm),
		NewStringAVP(AVPDestinationHost, true, destHost),
		NewUint32AVP(AVPAuthApplicationId, true, appID),
	}
	if user != "" {
		avps = append(avps, NewStringAVP(AVPUserName, true, user))
	}
	msg := Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagRequest | FlagProxiable,
			CommandCode:   CmdASR,
			ApplicationID: appID,
			HopByHopID:    s.nextHBH.Add(1),
			EndToEndID:    s.nextE2E.Add(1),
		},
		AVPs: avps,
	}
	s.asrCount.Add(1)
	return s.sendMsg(ps, msg, nil)
}

func (s *Server) findPeer(connID string) *peerSession {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if connID != "" {
		return s.peers[connID]
	}
	for _, ps := range s.peers {
		return ps
	}
	return nil
}

// UpsertUser adds or updates a subscriber/AAA user and initializes its quota if new.
func (s *Server) UpsertUser(u UserConfig) error {
	u.Username = strings.TrimSpace(u.Username)
	if u.Username == "" {
		return errors.New(core.Tr("用户名不能为空", "Username cannot be empty"))
	}
	s.mu.Lock()
	found := false
	for i := range s.cfg.Users {
		if s.cfg.Users[i].Username == u.Username {
			s.cfg.Users[i] = u
			found = true
			break
		}
	}
	if !found {
		s.cfg.Users = append(s.cfg.Users, u)
	}
	s.mu.Unlock()

	s.stateMu.Lock()
	if _, ok := s.balances[u.Username]; !ok {
		s.balances[u.Username] = &subscriberBalance{
			username:       u.Username,
			remainingBytes: u.InitialQuotaBytes,
			remainingSec:   u.InitialQuotaSec,
		}
	}
	s.stateMu.Unlock()
	s.emitSnapshot()
	return nil
}

// DeleteUser removes a subscriber/AAA user.
func (s *Server) DeleteUser(username string) {
	s.mu.Lock()
	out := make([]UserConfig, 0, len(s.cfg.Users))
	for _, u := range s.cfg.Users {
		if u.Username != username {
			out = append(out, u)
		}
	}
	s.cfg.Users = out
	s.mu.Unlock()
	s.stateMu.Lock()
	delete(s.balances, username)
	s.stateMu.Unlock()
	s.emitSnapshot()
}

// TopUpQuota resets or adds quota bytes/seconds for a subscriber.
func (s *Server) TopUpQuota(username string, addBytes uint64, addSec uint32, reset bool) error {
	s.mu.RLock()
	u, _ := findUser(s.cfg.Users, username, "")
	var initB uint64
	var initS uint32
	if u != nil {
		initB = u.InitialQuotaBytes
		initS = u.InitialQuotaSec
	}
	s.mu.RUnlock()
	if u == nil {
		return fmt.Errorf(core.Tr("未找到订户: %s", "Subscriber not found: %s"), username)
	}
	s.stateMu.Lock()
	bal, ok := s.balances[username]
	if !ok {
		bal = &subscriberBalance{username: username, remainingBytes: initB, remainingSec: initS}
		s.balances[username] = bal
	}
	if reset {
		bal.remainingBytes = initB
		bal.remainingSec = initS
		bal.usedBytes = 0
		bal.usedSec = 0
	} else {
		bal.remainingBytes += addBytes
		bal.remainingSec += addSec
	}
	s.stateMu.Unlock()
	s.emitSnapshot()
	return nil
}

// ClearSessions removes stored session records.
func (s *Server) ClearSessions() {
	s.stateMu.Lock()
	s.sessions = make(map[string]*SessionView)
	s.sessionOrd = nil
	s.stateMu.Unlock()
	s.emitSnapshot()
}
