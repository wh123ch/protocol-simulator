package h323

import (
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
	"protosim/core/rtp"
)

// EndpointRegistration stores a Gatekeeper-registered endpoint.
type EndpointRegistration struct {
	EndpointID        string   `json:"endpointId"`
	Aliases           []string `json:"aliases"`
	CallSignalAddr    string   `json:"callSignalAddr"`
	RASAddr           string   `json:"rasAddr"`
	TTL               uint32   `json:"ttl"`
	ExpiresAt         string   `json:"expiresAt"`
	UpdatedAt         string   `json:"updatedAt"`
	ProductID         string   `json:"productId"`
}

// CallRecord describes an active or recently ended H.323 call on the server.
type CallRecord struct {
	CallID         string `json:"callId"`
	CRV            uint16 `json:"crv"`
	CallingParty   string `json:"callingParty"`
	CalledParty    string `json:"calledParty"`
	State          string `json:"state"` // "Proceeding" | "Alerting" | "Connected" | "H245Ready" | "Released"
	RemoteAddr     string `json:"remoteAddr"`
	H245Addr       string `json:"h245Addr"`
	Codec          string `json:"codec"`
	MasterSlave    string `json:"masterSlave"`
	LogicalChannel uint16 `json:"logicalChannel"`
	RTPAddr        string `json:"rtpAddr"`
	RTCPAddr       string `json:"rtcpAddr"`
	RTPRxPkts      uint64 `json:"rtpRxPkts"`
	RTPTxPkts      uint64 `json:"rtpTxPkts"`
	RTCPSR         uint64 `json:"rtcpSr"`
	RTCPRR         uint64 `json:"rtcpRr"`
	JitterMs       float64 `json:"jitterMs"`
	LossPct        float64 `json:"lossPct"`
	LastCause      uint8  `json:"lastCause"`
	UpdatedAt      string `json:"updatedAt"`
}

// ServerExtraStats holds H.323-specific counters shown alongside ServerGovStats.
type ServerExtraStats struct {
	Registrations int    `json:"registrations"`
	ActiveCalls   int    `json:"activeCalls"`
	RASRequests   uint64 `json:"rasRequests"`
	SetupCount    uint64 `json:"setupCount"`
	H245Msgs      uint64 `json:"h245Msgs"`
	RTPPackets    uint64 `json:"rtpPackets"`
	RTCPPackets   uint64 `json:"rtcpPackets"`
}

type rtpSession struct {
	rtpConn    *net.UDPConn
	rtcpConn   *net.UDPConn
	rtpAddr    *net.UDPAddr
	rtcpAddr   *net.UDPAddr
	ssrc       uint32
	pt         uint8
	codec      string
	toneMode   string
	tracker    *rtp.SeqTracker
	stopCh     chan struct{}
	txPkts     atomic.Uint64
	rxPkts     atomic.Uint64
	txOctets   atomic.Uint64
	rtcpSr     atomic.Uint64
	rtcpRr     atomic.Uint64
	seq        atomic.Uint32
	ts         atomic.Uint32
	peerRTPMu  sync.RWMutex
	peerRTP    *net.UDPAddr
	peerRTCP   *net.UDPAddr
	once       sync.Once
}

func (rs *rtpSession) close() {
	rs.once.Do(func() {
		close(rs.stopCh)
		if rs.rtpConn != nil {
			_ = rs.rtpConn.Close()
		}
		if rs.rtcpConn != nil {
			_ = rs.rtcpConn.Close()
		}
	})
}

type serverCall struct {
	mu       sync.Mutex
	rec      CallRecord
	confID   [16]byte
	callGUID [16]byte
	q931Conn net.Conn
	q931WrMu sync.Mutex
	h245Conn net.Conn
	h245WrMu sync.Mutex
	h245Addr TransportAddrIPv4
	rtpSess  *rtpSession
	decided  atomic.Bool
}

func (sc *serverCall) sendQ931(m *Q931Message, s *Server, connID string) error {
	raw, err := EncodeQ931TPKT(m)
	if err != nil {
		return err
	}
	sc.q931WrMu.Lock()
	conn := sc.q931Conn
	if conn == nil {
		sc.q931WrMu.Unlock()
		return errors.New(core.Tr("Q.931 连接已关闭", "Q.931 connection closed"))
	}
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err = conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	peer := conn.RemoteAddr().String()
	sc.q931WrMu.Unlock()
	if err == nil {
		s.gov.IncTx(len(raw))
		if connID != "" {
			s.gov.TouchConn(connID, 0, len(raw), false)
		}
		s.logFrame(core.DirTX, peer, "Q931:"+Q931MessageName(m.MessageType),
			fmt.Sprintf("Q.931 %s (CRV=%d)", Q931MessageName(m.MessageType), m.CallRefValue),
			raw, describeQ931Fields(len(raw), m), false)
	}
	return err
}

func (sc *serverCall) sendH245(m *H245Message, s *Server) error {
	raw, err := EncodeH245TPKT(m)
	if err != nil {
		return err
	}
	sc.h245WrMu.Lock()
	conn := sc.h245Conn
	if conn == nil {
		sc.h245WrMu.Unlock()
		return errors.New(core.Tr("H.245 连接未建立", "H.245 connection not established"))
	}
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err = conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	peer := conn.RemoteAddr().String()
	sc.h245WrMu.Unlock()
	if err == nil {
		s.h245Msgs.Add(1)
		s.gov.IncTx(len(raw))
		s.logFrame(core.DirTX, peer, "H245:"+m.Kind,
			fmt.Sprintf("H.245 %s", m.Kind),
			raw, describeH245Fields(len(raw), m), false)
	}
	return err
}

// Server simulates an H.323 Gatekeeper (RAS UDP) + Called Terminal (Q.931 TCP + H.245 TCP + optional RTP/RTCP).
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	q931Ln     net.Listener
	h245Ln     net.Listener
	rasConn    *net.UDPConn
	q931Addr   string
	h245Addr   string
	rasAddr    string
	allConns   map[net.Conn]string // conn -> connID
	regs       map[string]EndpointRegistration
	aliasToEP  map[string]string
	calls      map[uint16]*serverCall // CRV -> call
	callOrder  []uint16
	epSeq      atomic.Uint64
	connSeq    atomic.Uint64
	stopCh     chan struct{}
	wg         sync.WaitGroup

	rasReqs  atomic.Uint64
	setups   atomic.Uint64
	h245Msgs atomic.Uint64
	rtpPkts  atomic.Uint64
	rtcpPkts atomic.Uint64
	emitMu   sync.Mutex
	lastEmit time.Time
}

// NewServer creates a new stopped H.323 Server.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:      host,
		gov:       core.NewServerGov(cfg.Governance),
		cfg:       cfg,
		allConns:  make(map[net.Conn]string),
		regs:      make(map[string]EndpointRegistration),
		aliasToEP: make(map[string]string),
		calls:     make(map[uint16]*serverCall),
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
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.gov.SetConfig(cfg.Governance)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.rasReqs.Store(0)
	s.setups.Store(0)
	s.h245Msgs.Store(0)
	s.rtpPkts.Store(0)
	s.rtcpPkts.Store(0)
	s.emitSnapshot(true)
}

func (s *Server) ListenAddr() string     { s.mu.RLock(); defer s.mu.RUnlock(); return s.q931Addr }
func (s *Server) RASListenAddr() string  { s.mu.RLock(); defer s.mu.RUnlock(); return s.rasAddr }
func (s *Server) H245ListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.h245Addr }

func (s *Server) logSys(fc, peer, summary string, isErr bool) {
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

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if s.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "H.323", Raw: fmt.Sprintf("%d B", len(raw)), Value: summary}}
	}
	s.gov.SetLastSummary(summary)
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    core.FormatHexBytes(raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) trackConn(conn net.Conn, id string) {
	s.mu.Lock()
	s.allConns[conn] = id
	s.mu.Unlock()
}

func (s *Server) untrackConn(conn net.Conn) {
	s.mu.Lock()
	delete(s.allConns, conn)
	s.mu.Unlock()
}

// Start opens Q.931 TCP, optional RAS UDP, and H.245 TCP listeners.
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("H.323 服务端已在运行", "H.323 server is already running"))
	}
	s.cfg = cfg
	s.mu.Unlock()
	s.gov.SetConfig(cfg.Governance)

	qAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	qLn, err := net.Listen("tcp", qAddr)
	if err != nil {
		s.logSys("ERROR", qAddr, fmt.Sprintf(core.Tr("监听 H.323 Q.931 TCP %s 失败: %v", "Failed to listen H.323 Q.931 TCP %s: %v"), qAddr, err), true)
		return err
	}

	hAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.H245Port))
	hLn, err := net.Listen("tcp", hAddr)
	if err != nil {
		_ = qLn.Close()
		s.logSys("ERROR", hAddr, fmt.Sprintf(core.Tr("监听 H.245 TCP %s 失败: %v", "Failed to listen H.245 TCP %s: %v"), hAddr, err), true)
		return err
	}

	var rConn *net.UDPConn
	var rAddrStr string
	if cfg.EnableRAS {
		ua, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.RASPort)))
		if err != nil {
			_ = qLn.Close()
			_ = hLn.Close()
			return err
		}
		uc, err := net.ListenUDP("udp", ua)
		if err != nil {
			_ = qLn.Close()
			_ = hLn.Close()
			s.logSys("ERROR", ua.String(), fmt.Sprintf(core.Tr("监听 H.225 RAS UDP %s 失败: %v", "Failed to listen H.225 RAS UDP %s: %v"), ua.String(), err), true)
			return err
		}
		rConn = uc
		rAddrStr = uc.LocalAddr().String()
	}

	stopCh := make(chan struct{})
	s.mu.Lock()
	s.running = true
	s.q931Ln = qLn
	s.h245Ln = hLn
	s.rasConn = rConn
	s.q931Addr = qLn.Addr().String()
	s.h245Addr = hLn.Addr().String()
	s.rasAddr = rAddrStr
	s.allConns = make(map[net.Conn]string)
	s.calls = make(map[uint16]*serverCall)
	s.callOrder = nil
	s.stopCh = stopCh
	s.mu.Unlock()

	s.gov.MarkStarted()
	s.wg.Add(2)
	go s.acceptQ931Loop(qLn, stopCh)
	go s.acceptH245Loop(hLn, stopCh)
	if rConn != nil {
		s.wg.Add(1)
		go s.rasLoop(rConn, stopCh)
	}

	s.logSys("START", s.q931Addr,
		fmt.Sprintf(core.Tr("H.323 服务端已启动: Q.931=%s, H.245=%s, RAS=%s", "H.323 server started: Q.931=%s, H.245=%s, RAS=%s"),
			s.q931Addr, s.h245Addr, orDash(s.rasAddr)), false)
	s.emitSnapshot(true)
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "disabled"
	}
	return s
}

// Stop closes all listeners, active Q.931/H.245 TCP connections, RAS UDP, and RTP/RTCP sockets.
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	qLn := s.q931Ln
	hLn := s.h245Ln
	rConn := s.rasConn
	qAddr := s.q931Addr
	s.q931Ln = nil
	s.h245Ln = nil
	s.rasConn = nil
	s.stopCh = nil

	conns := make([]net.Conn, 0, len(s.allConns))
	for c := range s.allConns {
		conns = append(conns, c)
	}
	s.allConns = make(map[net.Conn]string)

	rtpSessions := make([]*rtpSession, 0, len(s.calls))
	for _, sc := range s.calls {
		sc.mu.Lock()
		if sc.rtpSess != nil {
			rtpSessions = append(rtpSessions, sc.rtpSess)
			sc.rtpSess = nil
		}
		sc.mu.Unlock()
	}
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if qLn != nil {
		_ = qLn.Close()
	}
	if hLn != nil {
		_ = hLn.Close()
	}
	if rConn != nil {
		_ = rConn.Close()
	}
	for _, rs := range rtpSessions {
		rs.close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", qAddr, core.Tr("H.323 服务端已停止", "H.323 server stopped"), false)
	s.emitSnapshot(true)
	return nil
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) acceptQ931Loop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if !running {
				return
			}
			continue
		}
		s.mu.RLock()
		running := s.running
		s.mu.RUnlock()
		if !running {
			_ = conn.Close()
			return
		}
		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			s.logSys("DISCONNECT", remote, reason, true)
			_ = conn.Close()
			continue
		}
		connID := fmt.Sprintf("q931-%d", s.connSeq.Add(1))
		s.trackConn(conn, connID)
		s.gov.RegisterConn(connID, remote, "Q.931", func() { _ = conn.Close() })
		s.logSys("CONNECT", remote, fmt.Sprintf(core.Tr("Q.931 客户端已连接: %s", "Q.931 client connected: %s"), remote), false)
		s.emitSnapshot(false)
		s.wg.Add(1)
		go s.handleQ931Conn(conn, connID, stopCh)
	}
}

func (s *Server) acceptH245Loop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if !running {
				return
			}
			continue
		}
		s.mu.RLock()
		running := s.running
		s.mu.RUnlock()
		if !running {
			_ = conn.Close()
			return
		}
		remote := conn.RemoteAddr().String()
		connID := fmt.Sprintf("h245-%d", s.connSeq.Add(1))
		s.trackConn(conn, connID)
		s.gov.RegisterConn(connID, remote, "H.245", func() { _ = conn.Close() })
		s.logSys("CONNECT", remote, fmt.Sprintf(core.Tr("H.245 控制信道已连接: %s", "H.245 control channel connected: %s"), remote), false)
		s.wg.Add(1)
		go s.handleH245Conn(conn, connID, stopCh)
	}
}

func (s *Server) h245TransportForPeer(localHost string) TransportAddrIPv4 {
	_, portStr, err := net.SplitHostPort(s.H245ListenAddr())
	var port uint16
	if err == nil {
		if p, perr := strconv.Atoi(portStr); perr == nil {
			port = uint16(p)
		}
	}
	return TransportAddrIPv4{IP: parseHostToIPv4(localHost), Port: port}
}

func (s *Server) localIPFor(conn net.Conn) string {
	if conn != nil {
		if h, _, err := net.SplitHostPort(conn.LocalAddr().String()); err == nil && h != "" {
			return h
		}
	}
	return s.GetConfig().Host
}

func (s *Server) handleQ931Conn(conn net.Conn, connID string, stopCh <-chan struct{}) {
	remote := conn.RemoteAddr().String()
	defer func() {
		s.untrackConn(conn)
		s.gov.UnregisterConn(connID)
		_ = conn.Close()
		s.logSys("DISCONNECT", remote, fmt.Sprintf(core.Tr("Q.931 连接已断开: %s", "Q.931 connection closed: %s"), remote), false)
		s.emitSnapshot(false)
		s.wg.Done()
	}()

	for {
		full, payload, err := ReadTPKT(conn)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.mu.RLock()
				running := s.running
				s.mu.RUnlock()
				if running {
					s.gov.IncError()
					s.gov.TouchConn(connID, 0, 0, true)
					s.logSys("ERROR", remote, fmt.Sprintf(core.Tr("读取 Q.931 TPKT 失败: %v", "Failed to read Q.931 TPKT: %v"), err), true)
				}
			}
			return
		}
		s.gov.IncRx(len(full))
		s.gov.TouchConn(connID, len(full), 0, false)

		msg, err := ParseQ931(payload)
		if err != nil {
			s.gov.IncError()
			s.gov.TouchConn(connID, 0, 0, true)
			s.logFrame(core.DirRX, remote, "Q931:ERR",
				fmt.Sprintf(core.Tr("Q.931 解码失败: %v", "Q.931 decode error: %v"), err),
				full, describeQ931Fields(len(full), nil), true)
			continue
		}
		s.logFrame(core.DirRX, remote, "Q931:"+Q931MessageName(msg.MessageType),
			fmt.Sprintf("Q.931 %s (CRV=%d)", Q931MessageName(msg.MessageType), msg.CallRefValue),
			full, describeQ931Fields(len(full), msg), false)

		opName := strings.ToUpper(strings.ReplaceAll(Q931MessageName(msg.MessageType), " ", "_"))
		if s.gov.IsOpDisabled(opName) {
			s.gov.IncDropped()
			continue
		}
		if d := s.gov.ResponseDelay(); d > 0 {
			sleepOrStop(d, stopCh)
		}
		if fo, hit := s.gov.MatchFault(opName, remote); hit {
			if fo.Action == core.FaultDelay && fo.Delay > 0 {
				sleepOrStop(fo.Delay, stopCh)
			} else if fo.Action == core.FaultDrop {
				s.gov.IncDropped()
				s.logSys("ERROR", remote, fmt.Sprintf(core.Tr("故障注入: 丢弃 %s", "Fault injection: dropped %s"), opName), true)
				continue
			} else if fo.Action == core.FaultDisconnect {
				return
			} else if fo.Action == core.FaultTruncate {
				bad := core.ApplyFrameFault(core.FaultTruncate, full)
				_, _ = conn.Write(bad)
				continue
			} else if fo.Action == core.FaultErrorCode {
				cause := parseCauseCode(fo.ErrorCode, CauseCallRejected)
				s.sendReleaseComplete(conn, connID, msg.CallRefValue, cause, [16]byte{}, false)
				continue
			}
		}

		switch msg.MessageType {
		case Q931MsgSetup:
			s.handleSetup(conn, connID, msg, stopCh)
		case Q931MsgReleaseComplete:
			s.handleReleaseComplete(msg)
		case Q931MsgFacility:
			s.handleFacility(conn, connID, msg)
		case Q931MsgStatusEnquiry:
			resp := &Q931Message{
				CallRefFlag:  true,
				CallRefValue: msg.CallRefValue,
				MessageType:  Q931MsgStatus,
				HasCause:     true,
				CauseValue:   30, // Response to STATUS ENQUIRY
			}
			sc := s.getCall(msg.CallRefValue)
			if sc != nil {
				_ = sc.sendQ931(resp, s, connID)
			} else if raw, err := EncodeQ931TPKT(resp); err == nil {
				_, _ = conn.Write(raw)
				s.gov.IncTx(len(raw))
				s.logFrame(core.DirTX, remote, "Q931:Status", fmt.Sprintf("Q.931 Status (CRV=%d)", msg.CallRefValue), raw, describeQ931Fields(len(raw), resp), false)
			}
		}
	}
}

func parseCauseCode(s string, fallback uint8) uint8 {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	v, err := strconv.Atoi(s)
	if err != nil || v <= 0 || v > 127 {
		return fallback
	}
	return uint8(v)
}

func (s *Server) sendReleaseComplete(conn net.Conn, connID string, crv uint16, cause uint8, callGUID [16]byte, hasGUID bool) {
	rcReason := RCReasonDestinationRejection
	if cause == CauseUserBusy {
		rcReason = RCReasonAdaptiveBusy
	} else if cause == CauseUnallocatedNumber {
		rcReason = RCReasonUnreachableDestination
	} else if cause == CauseNormalClearing {
		rcReason = RCReasonUndefinedReason
	}
	msg := &Q931Message{
		CallRefFlag:  true,
		CallRefValue: crv,
		MessageType:  Q931MsgReleaseComplete,
		HasCause:     true,
		CauseValue:   cause,
		UUIE: &H323UserInformation{
			BodyKind:         H225BodyReleaseComplete,
			ProtocolID:       H225ProtocolOID,
			HasReleaseReason: true,
			ReleaseReason:    rcReason,
			CallIdentifier:   callGUID,
			HasCallID:        hasGUID,
		},
	}
	raw, err := EncodeQ931TPKT(msg)
	if err != nil {
		return
	}
	_, err = conn.Write(raw)
	if err == nil {
		s.gov.IncTx(len(raw))
		if connID != "" {
			s.gov.TouchConn(connID, 0, len(raw), false)
		}
		s.logFrame(core.DirTX, conn.RemoteAddr().String(), "Q931:Release Complete",
			fmt.Sprintf("Q.931 Release Complete (CRV=%d, Cause=%d)", crv, cause),
			raw, describeQ931Fields(len(raw), msg), cause != CauseNormalClearing)
	}
}

func (s *Server) getCall(crv uint16) *serverCall {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.calls[crv]
}

func (s *Server) handleSetup(conn net.Conn, connID string, msg *Q931Message, stopCh <-chan struct{}) {
	s.setups.Add(1)
	cfg := s.GetConfig()
	localIP := s.localIPFor(conn)
	h245TA := s.h245TransportForPeer(localIP)

	confID := NewGUID()
	callGUID := NewGUID()
	calling := msg.CallingParty
	called := msg.CalledParty
	if msg.UUIE != nil {
		if msg.UUIE.ConferenceID != ([16]byte{}) {
			confID = msg.UUIE.ConferenceID
		}
		if msg.UUIE.HasCallID {
			callGUID = msg.UUIE.CallIdentifier
		}
		if calling == "" && len(msg.UUIE.SourceAliases) > 0 {
			calling = msg.UUIE.SourceAliases[0].String()
		}
		if called == "" && len(msg.UUIE.DestAliases) > 0 {
			called = msg.UUIE.DestAliases[0].String()
		}
	}
	if called == "" {
		called = cfg.CalledAlias
	}
	s.gov.SetConnIdentity(connID, fmt.Sprintf("%s→%s", calling, called))

	sc := &serverCall{
		rec: CallRecord{
			CallID:       FormatGUID(callGUID),
			CRV:          msg.CallRefValue,
			CallingParty: calling,
			CalledParty:  called,
			State:        "Proceeding",
			RemoteAddr:   conn.RemoteAddr().String(),
			H245Addr:     h245TA.String(),
			Codec:        cfg.PreferredCodec,
			UpdatedAt:    time.Now().Format("15:04:05"),
		},
		confID:   confID,
		callGUID: callGUID,
		q931Conn: conn,
		h245Addr: h245TA,
	}

	s.mu.Lock()
	s.calls[msg.CallRefValue] = sc
	s.callOrder = append(s.callOrder, msg.CallRefValue)
	if len(s.callOrder) > 64 {
		oldCRV := s.callOrder[0]
		s.callOrder = s.callOrder[1:]
		if old := s.calls[oldCRV]; old != nil && old.rec.State == "Released" {
			delete(s.calls, oldCRV)
		}
	}
	s.mu.Unlock()

	epInfo := EndpointInfo{IsTerminal: true, IsGatekeeper: cfg.EnableRAS, ProductID: "ProtoSim H.323", VersionID: "1.0"}

	// Call Proceeding
	cp := &Q931Message{
		CallRefFlag:  true,
		CallRefValue: msg.CallRefValue,
		MessageType:  Q931MsgCallProceeding,
		UUIE: &H323UserInformation{
			BodyKind:       H225BodyCallProceeding,
			ProtocolID:     H225ProtocolOID,
			DestInfo:       epInfo,
			CallIdentifier: callGUID,
			HasCallID:      true,
		},
	}
	_ = sc.sendQ931(cp, s, connID)

	if cfg.AnswerMode == "busy" || cfg.AnswerMode == "reject" {
		cause := CauseUserBusy
		if cfg.AnswerMode == "reject" {
			cause = CauseCallRejected
		}
		sc.mu.Lock()
		sc.rec.State = "Released"
		sc.rec.LastCause = cause
		sc.rec.UpdatedAt = time.Now().Format("15:04:05")
		sc.mu.Unlock()
		s.sendReleaseComplete(conn, connID, msg.CallRefValue, cause, callGUID, true)
		s.emitSnapshot(true)
		return
	}

	// Alerting
	al := &Q931Message{
		CallRefFlag:  true,
		CallRefValue: msg.CallRefValue,
		MessageType:  Q931MsgAlerting,
		UUIE: &H323UserInformation{
			BodyKind:       H225BodyAlerting,
			ProtocolID:     H225ProtocolOID,
			DestInfo:       epInfo,
			CallIdentifier: callGUID,
			HasCallID:      true,
		},
	}
	sc.mu.Lock()
	sc.rec.State = "Alerting"
	sc.rec.UpdatedAt = time.Now().Format("15:04:05")
	sc.mu.Unlock()
	_ = sc.sendQ931(al, s, connID)
	s.emitSnapshot(true)

	if cfg.AnswerMode == "alerting" {
		// Wait for manual AnswerCall or RejectCall.
		return
	}
	if cfg.AlertingDelayMs > 0 {
		sleepOrStop(time.Duration(cfg.AlertingDelayMs)*time.Millisecond, stopCh)
	}
	s.mu.RLock()
	running := s.running
	s.mu.RUnlock()
	if !running || !sc.decided.CompareAndSwap(false, true) {
		return
	}
	s.sendConnect(sc, connID, epInfo)
}

func (s *Server) sendConnect(sc *serverCall, connID string, epInfo EndpointInfo) {
	sc.mu.Lock()
	h245TA := sc.h245Addr
	crv := sc.rec.CRV
	confID := sc.confID
	callGUID := sc.callGUID
	sc.rec.State = "Connected"
	sc.rec.UpdatedAt = time.Now().Format("15:04:05")
	sc.mu.Unlock()

	cn := &Q931Message{
		CallRefFlag:  true,
		CallRefValue: crv,
		MessageType:  Q931MsgConnect,
		Display:      "ProtoSim H.323",
		UUIE: &H323UserInformation{
			BodyKind:       H225BodyConnect,
			ProtocolID:     H225ProtocolOID,
			H245Address:    &h245TA,
			DestInfo:       epInfo,
			ConferenceID:   confID,
			CallIdentifier: callGUID,
			HasCallID:      true,
		},
	}
	_ = sc.sendQ931(cn, s, connID)
	s.emitSnapshot(true)
}

// AnswerCall manually sends Connect for an Alerting call.
func (s *Server) AnswerCall(crv uint16) error {
	sc := s.getCall(crv)
	if sc == nil {
		return errors.New(core.Tr("未找到指定 CRV 呼叫", "Call with specified CRV not found"))
	}
	sc.mu.Lock()
	st := sc.rec.State
	sc.mu.Unlock()
	if st != "Alerting" {
		return errors.New(core.Tr("当前呼叫不在振铃状态", "Call is not in Alerting state"))
	}
	if !sc.decided.CompareAndSwap(false, true) {
		return errors.New(core.Tr("呼叫已处理", "Call already handled"))
	}
	cfg := s.GetConfig()
	epInfo := EndpointInfo{IsTerminal: true, IsGatekeeper: cfg.EnableRAS, ProductID: "ProtoSim H.323", VersionID: "1.0"}
	s.sendConnect(sc, "", epInfo)
	return nil
}

// ReleaseCall hangs up or rejects an active call with a Q.931 Cause code.
func (s *Server) ReleaseCall(crv uint16, cause uint8) error {
	if cause == 0 {
		cause = CauseNormalClearing
	}
	sc := s.getCall(crv)
	if sc == nil {
		return errors.New(core.Tr("未找到指定 CRV 呼叫", "Call with specified CRV not found"))
	}
	sc.decided.CompareAndSwap(false, true)
	sc.mu.Lock()
	if sc.rtpSess != nil {
		sc.rtpSess.close()
		sc.rtpSess = nil
	}
	conn := sc.q931Conn
	h245Conn := sc.h245Conn
	guid := sc.callGUID
	sc.rec.State = "Released"
	sc.rec.LastCause = cause
	sc.rec.UpdatedAt = time.Now().Format("15:04:05")
	sc.mu.Unlock()
	if h245Conn != nil {
		_ = sc.sendH245(&H245Message{Kind: H245EndSession}, s)
		_ = h245Conn.Close()
	}
	if conn != nil {
		s.sendReleaseComplete(conn, "", crv, cause, guid, true)
	}
	s.emitSnapshot(true)
	return nil
}

func (s *Server) handleReleaseComplete(msg *Q931Message) {
	sc := s.getCall(msg.CallRefValue)
	if sc == nil {
		return
	}
	sc.decided.CompareAndSwap(false, true)
	sc.mu.Lock()
	if sc.rtpSess != nil {
		sc.rtpSess.close()
		sc.rtpSess = nil
	}
	if sc.h245Conn != nil {
		_ = sc.h245Conn.Close()
		sc.h245Conn = nil
	}
	sc.rec.State = "Released"
	if msg.HasCause {
		sc.rec.LastCause = msg.CauseValue
	}
	sc.rec.UpdatedAt = time.Now().Format("15:04:05")
	sc.mu.Unlock()
	s.emitSnapshot(true)
}

func (s *Server) handleFacility(conn net.Conn, connID string, msg *Q931Message) {
	sc := s.getCall(msg.CallRefValue)
	if sc == nil {
		return
	}
	localIP := s.localIPFor(conn)
	h245TA := s.h245TransportForPeer(localIP)
	reply := &Q931Message{
		CallRefFlag:  true,
		CallRefValue: msg.CallRefValue,
		MessageType:  Q931MsgFacility,
		UUIE: &H323UserInformation{
			BodyKind:          H225BodyFacility,
			ProtocolID:        H225ProtocolOID,
			FacilityStartH245: true,
			H245Address:       &h245TA,
			CallIdentifier:    sc.callGUID,
			HasCallID:         true,
		},
	}
	_ = sc.sendQ931(reply, s, connID)
}

func (s *Server) findCallForH245(conn net.Conn) *serverCall {
	s.mu.RLock()
	defer s.mu.RUnlock()
	// Prefer most recent Connected call without H.245 attached.
	for i := len(s.callOrder) - 1; i >= 0; i-- {
		sc := s.calls[s.callOrder[i]]
		if sc == nil {
			continue
		}
		sc.mu.Lock()
		st := sc.rec.State
		attached := sc.h245Conn
		sc.mu.Unlock()
		if (st == "Connected" || st == "Alerting" || st == "Proceeding") && attached == nil {
			return sc
		}
	}
	return nil
}

func (s *Server) handleH245Conn(conn net.Conn, connID string, stopCh <-chan struct{}) {
	remote := conn.RemoteAddr().String()
	sc := s.findCallForH245(conn)
	if sc != nil {
		sc.mu.Lock()
		sc.h245Conn = conn
		sc.mu.Unlock()
	} else {
		// Standalone H.245 connection fallback for unit tests/manual probes.
		sc = &serverCall{
			rec: CallRecord{
				CallID:     fmt.Sprintf("h245-%s", connID),
				State:      "Connected",
				RemoteAddr: remote,
				Codec:      s.GetConfig().PreferredCodec,
				UpdatedAt:  time.Now().Format("15:04:05"),
			},
			h245Conn: conn,
		}
	}

	defer func() {
		sc.mu.Lock()
		if sc.h245Conn == conn {
			sc.h245Conn = nil
		}
		if sc.rtpSess != nil {
			sc.rtpSess.close()
			sc.rtpSess = nil
		}
		sc.mu.Unlock()
		s.untrackConn(conn)
		s.gov.UnregisterConn(connID)
		_ = conn.Close()
		s.logSys("DISCONNECT", remote, fmt.Sprintf(core.Tr("H.245 控制信道已断开: %s", "H.245 control channel closed: %s"), remote), false)
		s.emitSnapshot(false)
		s.wg.Done()
	}()

	cfg := s.GetConfig()
	localStatusNum := uint32(1000 + s.connSeq.Load()%100000)

	// Send server's initial TCS + MSD proactively per H.245.
	codecs := []string{CodecPCMU, CodecPCMA}
	if cfg.PreferredCodec == CodecPCMA {
		codecs = []string{CodecPCMA, CodecPCMU}
	}
	_ = sc.sendH245(&H245Message{Kind: H245TCS, SeqNum: 1, Codecs: codecs, Frames: 20}, s)
	_ = sc.sendH245(&H245Message{Kind: H245MSD, TerminalType: 60, StatusNumber: localStatusNum}, s)

	for {
		full, payload, err := ReadTPKT(conn)
		if err != nil {
			return
		}
		s.h245Msgs.Add(1)
		s.gov.IncRx(len(full))
		s.gov.TouchConn(connID, len(full), 0, false)

		m, err := DecodeH245(payload)
		if err != nil {
			s.gov.IncError()
			s.logFrame(core.DirRX, remote, "H245:ERR",
				fmt.Sprintf(core.Tr("H.245 解码失败: %v", "H.245 decode error: %v"), err),
				full, describeH245Fields(len(full), nil), true)
			continue
		}
		s.logFrame(core.DirRX, remote, "H245:"+m.Kind,
			fmt.Sprintf("H.245 %s", m.Kind),
			full, describeH245Fields(len(full), m), false)

		switch m.Kind {
		case H245TCS:
			_ = sc.sendH245(&H245Message{Kind: H245TCSAck, SeqNum: m.SeqNum}, s)
		case H245MSD:
			decision := "slave"
			peerIs := "master"
			if m.TerminalType < 60 || (m.TerminalType == 60 && m.StatusNumber < localStatusNum) {
				decision = "master"
				peerIs = "slave"
			}
			sc.mu.Lock()
			sc.rec.MasterSlave = decision
			sc.rec.UpdatedAt = time.Now().Format("15:04:05")
			sc.mu.Unlock()
			_ = sc.sendH245(&H245Message{Kind: H245MSDAck, MasterSlaveIs: peerIs}, s)
			s.emitSnapshot(false)
		case H245OLC:
			codec := m.Codec
			if codec == "" {
				codec = cfg.PreferredCodec
			}
			ack := &H245Message{
				Kind:       H245OLCAck,
				ForwardLCN: m.ForwardLCN,
				SessionID:  m.SessionID,
			}
			if ack.SessionID == 0 {
				ack.SessionID = 1
			}
			if cfg.EnableRTP {
				localIP := s.localIPFor(conn)
				rs, rerr := s.startRTPSession(sc, localIP, codec, cfg.RTPToneMode, m.MediaControlCh, stopCh)
				if rerr == nil {
					medTA := TransportAddrIPv4{IP: parseHostToIPv4(localIP), Port: uint16(rs.rtpAddr.Port)}
					ctlTA := TransportAddrIPv4{IP: parseHostToIPv4(localIP), Port: uint16(rs.rtcpAddr.Port)}
					ack.MediaChannel = &medTA
					ack.MediaControlCh = &ctlTA
					sc.mu.Lock()
					sc.rec.RTPAddr = medTA.String()
					sc.rec.RTCPAddr = ctlTA.String()
					sc.mu.Unlock()
				}
			}
			sc.mu.Lock()
			sc.rec.Codec = codec
			sc.rec.LogicalChannel = m.ForwardLCN
			sc.rec.State = "H245Ready"
			sc.rec.UpdatedAt = time.Now().Format("15:04:05")
			sc.mu.Unlock()
			_ = sc.sendH245(ack, s)
			s.emitSnapshot(true)
		case H245CLC:
			sc.mu.Lock()
			if sc.rtpSess != nil {
				sc.rtpSess.close()
				sc.rtpSess = nil
			}
			sc.rec.LogicalChannel = 0
			sc.rec.UpdatedAt = time.Now().Format("15:04:05")
			sc.mu.Unlock()
			_ = sc.sendH245(&H245Message{Kind: H245CLCAck, ForwardLCN: m.ForwardLCN}, s)
			s.emitSnapshot(true)
		case H245EndSession:
			_ = sc.sendH245(&H245Message{Kind: H245EndSession}, s)
			return
		}
	}
}

func (s *Server) startRTPSession(sc *serverCall, localIP, codec, toneMode string, peerRTCP *TransportAddrIPv4, stopCh <-chan struct{}) (*rtpSession, error) {
	ip := parseHostToIPv4(localIP).String()
	rtpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		return nil, err
	}
	rtcpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		_ = rtpConn.Close()
		return nil, err
	}
	pt := rtp.PTPCMU
	if codec == CodecPCMA {
		pt = rtp.PTPCMA
	}
	ssrc := uint32(0x32300000) | uint32(sc.rec.CRV&0xFFFF)
	rs := &rtpSession{
		rtpConn:  rtpConn,
		rtcpConn: rtcpConn,
		rtpAddr:  rtpConn.LocalAddr().(*net.UDPAddr),
		rtcpAddr: rtcpConn.LocalAddr().(*net.UDPAddr),
		ssrc:     ssrc,
		pt:       pt,
		codec:    codec,
		toneMode: toneMode,
		tracker:  rtp.NewSeqTracker(ssrc, rtp.ClockRateAudio),
		stopCh:   make(chan struct{}),
	}
	if peerRTCP != nil && peerRTCP.Port > 0 {
		rs.peerRTCP = &net.UDPAddr{IP: peerRTCP.IP, Port: int(peerRTCP.Port)}
	}
	sc.mu.Lock()
	if sc.rtpSess != nil {
		sc.rtpSess.close()
	}
	sc.rtpSess = rs
	sc.mu.Unlock()

	s.wg.Add(2)
	go s.rtpMediaLoop(sc, rs, stopCh)
	go s.rtcpLoop(sc, rs, stopCh)
	if toneMode == "tone440" {
		s.wg.Add(1)
		go s.rtpToneSender(sc, rs, stopCh)
	}
	return rs, nil
}

func (s *Server) rtpMediaLoop(sc *serverCall, rs *rtpSession, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, addr, err := rs.rtpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		select {
		case <-rs.stopCh:
			return
		case <-stopCh:
			return
		default:
		}
		pkt, perr := rtp.ParsePacket(buf[:n])
		if perr != nil {
			continue
		}
		rs.peerRTPMu.Lock()
		rs.peerRTP = addr
		rs.peerRTPMu.Unlock()
		rs.rxPkts.Add(1)
		s.rtpPkts.Add(1)
		rs.tracker.Update(pkt.SequenceNumber, pkt.Timestamp, time.Now(), len(pkt.Payload))
		if rs.toneMode == "echo" {
			outPkt := &rtp.Packet{
				Version:        rtp.Version,
				PayloadType:    pkt.PayloadType,
				SequenceNumber: uint16(rs.seq.Add(1)),
				Timestamp:      pkt.Timestamp,
				SSRC:           rs.ssrc,
				Payload:        pkt.Payload,
			}
			if raw, eerr := outPkt.Encode(); eerr == nil {
				_, _ = rs.rtpConn.WriteToUDP(raw, addr)
				rs.txPkts.Add(1)
				rs.txOctets.Add(uint64(len(pkt.Payload)))
				s.rtpPkts.Add(1)
			}
		}
		st := rs.tracker.PeekStats()
		sc.mu.Lock()
		sc.rec.RTPRxPkts = rs.rxPkts.Load()
		sc.rec.RTPTxPkts = rs.txPkts.Load()
		sc.rec.JitterMs = st.JitterMs
		sc.rec.LossPct = st.LossPct
		sc.mu.Unlock()
	}
}

func (s *Server) rtpToneSender(sc *serverCall, rs *rtpSession, stopCh <-chan struct{}) {
	defer s.wg.Done()
	gen := rtp.NewToneGenerator(440, rs.pt)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-rs.stopCh:
			return
		case <-stopCh:
			return
		case <-ticker.C:
			rs.peerRTPMu.RLock()
			dst := rs.peerRTP
			rs.peerRTPMu.RUnlock()
			if dst == nil {
				continue
			}
			payload := gen.NextFrame(160)
			pkt := &rtp.Packet{
				Version:        rtp.Version,
				PayloadType:    rs.pt,
				SequenceNumber: uint16(rs.seq.Add(1)),
				Timestamp:      rs.ts.Add(160),
				SSRC:           rs.ssrc,
				Payload:        payload,
			}
			if raw, err := pkt.Encode(); err == nil {
				_, _ = rs.rtpConn.WriteToUDP(raw, dst)
				rs.txPkts.Add(1)
				rs.txOctets.Add(uint64(len(payload)))
				s.rtpPkts.Add(1)
			}
		}
	}
}

func (s *Server) rtcpLoop(sc *serverCall, rs *rtpSession, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 1500)
	for {
		_ = rs.rtcpConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, addr, err := rs.rtcpConn.ReadFromUDP(buf)
		select {
		case <-rs.stopCh:
			return
		case <-stopCh:
			return
		default:
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		pkts, perr := rtp.ParseCompound(buf[:n])
		if perr != nil {
			continue
		}
		rs.rtcpRr.Add(1)
		s.rtcpPkts.Add(1)
		for _, p := range pkts {
			if sr, ok := p.(*rtp.SenderReport); ok {
				rs.tracker.RecordSR(sr.NTPTime, time.Now())
			}
		}
		// Reply with RTCP SR + SDES using core/rtp.
		rb := rs.tracker.MakeReportBlock(time.Now())
		sr := &rtp.SenderReport{
			SSRC:        rs.ssrc,
			NTPTime:     rtp.TimeToNTP(time.Now()),
			RTPTime:     rs.ts.Load(),
			PacketCount: uint32(rs.txPkts.Load()),
			OctetCount:  uint32(rs.txOctets.Load()),
			Reports:     []rtp.ReportBlock{rb},
		}
		sdes := &rtp.SourceDescription{
			Chunks: []rtp.SDESChunk{{Source: rs.ssrc, Items: []rtp.SDESItem{{Type: rtp.SDESCName, Text: "protosim-h323-srv"}}}},
		}
		if raw, merr := rtp.MarshalCompound(sr, sdes); merr == nil {
			_, _ = rs.rtcpConn.WriteToUDP(raw, addr)
			rs.rtcpSr.Add(1)
			s.rtcpPkts.Add(1)
		}
		st := rs.tracker.PeekStats()
		sc.mu.Lock()
		sc.rec.RTCPSR = rs.rtcpSr.Load()
		sc.rec.RTCPRR = rs.rtcpRr.Load()
		sc.rec.JitterMs = st.JitterMs
		sc.rec.LossPct = st.LossPct
		sc.mu.Unlock()
	}
}

// ---- H.225.0 RAS (UDP 1719) Gatekeeper Handler ----

func (s *Server) rasLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if !running {
				return
			}
			continue
		}
		raw := append([]byte(nil), buf[:n]...)
		peer := addr.String()
		s.rasReqs.Add(1)
		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)

		msg, err := DecodeRAS(raw)
		if err != nil {
			s.gov.IncError()
			s.gov.TouchPeer(peer, 0, 0, true)
			s.logFrame(core.DirRX, peer, "RAS:ERR",
				fmt.Sprintf(core.Tr("RAS 解码失败: %v", "RAS decode error: %v"), err),
				raw, describeRASFields(nil, len(raw)), true)
			continue
		}
		s.logFrame(core.DirRX, peer, "RAS:"+msg.Kind,
			fmt.Sprintf("H.225 RAS %s (seq=%d)", msg.Kind, msg.RequestSeqNum),
			raw, describeRASFields(msg, len(raw)), false)

		if s.gov.IsOpDisabled(msg.Kind) {
			s.gov.IncDropped()
			continue
		}
		if fo, hit := s.gov.MatchFault(msg.Kind, peer); hit {
			if fo.Action == core.FaultDelay && fo.Delay > 0 {
				sleepOrStop(fo.Delay, stopCh)
			} else if fo.Action == core.FaultDrop {
				s.gov.IncDropped()
				continue
			} else if fo.Action == core.FaultErrorCode {
				if rej := s.buildRASReject(msg, fo.ErrorCode); rej != nil {
					s.sendRAS(conn, addr, rej)
					continue
				}
			}
		}

		cfg := s.GetConfig()
		_, qPortStr, _ := net.SplitHostPort(s.ListenAddr())
		qPort, _ := strconv.Atoi(qPortStr)
		_, rPortStr, _ := net.SplitHostPort(s.RASListenAddr())
		rPort, _ := strconv.Atoi(rPortStr)
		gkIP := parseHostToIPv4(cfg.Host)
		gkRAS := TransportAddrIPv4{IP: gkIP, Port: uint16(rPort)}
		gkCS := TransportAddrIPv4{IP: gkIP, Port: uint16(qPort)}

		var reply *RASMessage
		switch msg.Kind {
		case RASGRQ:
			reply = &RASMessage{
				Kind:          RASGCF,
				RequestSeqNum: msg.RequestSeqNum,
				ProtocolID:    H225ProtocolOID,
				GatekeeperID:  cfg.GatekeeperID,
				RASAddress:    &gkRAS,
			}
		case RASRRQ:
			epID := msg.EndpointID
			if epID == "" {
				epID = fmt.Sprintf("EP-%04d", s.epSeq.Add(1))
			}
			aliases := make([]string, 0, len(msg.Aliases))
			for _, a := range msg.Aliases {
				aliases = append(aliases, a.String())
			}
			csAddr := ""
			if len(msg.CallSignalAddresses) > 0 {
				csAddr = msg.CallSignalAddresses[0].String()
			}
			rasAddr := peer
			if len(msg.RASAddresses) > 0 {
				rasAddr = msg.RASAddresses[0].String()
			}
			ttl := cfg.RegistrationTTL
			now := time.Now()
			reg := EndpointRegistration{
				EndpointID:     epID,
				Aliases:        aliases,
				CallSignalAddr: csAddr,
				RASAddr:        rasAddr,
				TTL:            ttl,
				ExpiresAt:      now.Add(time.Duration(ttl) * time.Second).Format("15:04:05"),
				UpdatedAt:      now.Format("15:04:05"),
				ProductID:      msg.EndpointInfo.ProductID,
			}
			s.mu.Lock()
			s.regs[epID] = reg
			for _, a := range aliases {
				s.aliasToEP[a] = epID
			}
			s.mu.Unlock()
			s.gov.SetPeerIdentity(peer, strings.Join(aliases, ","))
			reply = &RASMessage{
				Kind:                RASRCF,
				RequestSeqNum:       msg.RequestSeqNum,
				ProtocolID:          H225ProtocolOID,
				CallSignalAddresses: []TransportAddrIPv4{gkCS},
				Aliases:             msg.Aliases,
				GatekeeperID:        cfg.GatekeeperID,
				EndpointID:          epID,
				TimeToLive:          ttl,
			}
			s.emitSnapshot(true)
		case RASURQ:
			s.mu.Lock()
			if msg.EndpointID != "" {
				if reg, ok := s.regs[msg.EndpointID]; ok {
					for _, a := range reg.Aliases {
						delete(s.aliasToEP, a)
					}
					delete(s.regs, msg.EndpointID)
				}
			} else {
				for _, a := range msg.Aliases {
					if epID, ok := s.aliasToEP[a.String()]; ok {
						delete(s.aliasToEP, a.String())
						delete(s.regs, epID)
					}
				}
			}
			s.mu.Unlock()
			reply = &RASMessage{
				Kind:          RASUCF,
				RequestSeqNum: msg.RequestSeqNum,
			}
			s.emitSnapshot(true)
		case RASARQ:
			dst := gkCS
			// Route to registered alias if found and different from local called alias.
			if len(msg.DestAliases) > 0 {
				alias := msg.DestAliases[0].String()
				s.mu.RLock()
				epID, ok := s.aliasToEP[alias]
				reg := s.regs[epID]
				s.mu.RUnlock()
				if ok && reg.CallSignalAddr != "" {
					if h, pstr, err := net.SplitHostPort(reg.CallSignalAddr); err == nil {
						if p, perr := strconv.Atoi(pstr); perr == nil && p > 0 {
							dst = TransportAddrIPv4{IP: parseHostToIPv4(h), Port: uint16(p)}
						}
					}
				}
			}
			reply = &RASMessage{
				Kind:                  RASACF,
				RequestSeqNum:         msg.RequestSeqNum,
				BandWidth:             msg.BandWidth,
				CallModel:             CallModelDirect,
				DestCallSignalAddress: &dst,
			}
			if reply.BandWidth == 0 {
				reply.BandWidth = 1280
			}
		case RASDRQ:
			reply = &RASMessage{
				Kind:          RASDCF,
				RequestSeqNum: msg.RequestSeqNum,
			}
		}
		if reply != nil {
			s.sendRAS(conn, addr, reply)
		}
	}
}

func (s *Server) buildRASReject(req *RASMessage, codeStr string) *RASMessage {
	code := 0
	if v, err := strconv.Atoi(strings.TrimSpace(codeStr)); err == nil && v >= 0 {
		code = v
	}
	switch req.Kind {
	case RASGRQ:
		return &RASMessage{Kind: RASGRJ, RequestSeqNum: req.RequestSeqNum, RejectReason: code}
	case RASRRQ:
		return &RASMessage{Kind: RASRRJ, RequestSeqNum: req.RequestSeqNum, RejectReason: code}
	case RASURQ:
		return &RASMessage{Kind: RASURJ, RequestSeqNum: req.RequestSeqNum, RejectReason: code}
	case RASARQ:
		return &RASMessage{Kind: RASARJ, RequestSeqNum: req.RequestSeqNum, RejectReason: code}
	case RASDRQ:
		return &RASMessage{Kind: RASDRJ, RequestSeqNum: req.RequestSeqNum, RejectReason: code}
	default:
		return nil
	}
}

func (s *Server) sendRAS(conn *net.UDPConn, addr *net.UDPAddr, msg *RASMessage) {
	raw, err := EncodeRAS(msg)
	if err != nil {
		return
	}
	if _, err := conn.WriteToUDP(raw, addr); err == nil {
		peer := addr.String()
		s.gov.IncTx(len(raw))
		s.gov.TouchPeer(peer, 0, len(raw), false)
		s.logFrame(core.DirTX, peer, "RAS:"+msg.Kind,
			fmt.Sprintf("H.225 RAS %s (seq=%d)", msg.Kind, msg.RequestSeqNum),
			raw, describeRASFields(msg, len(raw)), false)
	}
}

func (s *Server) ListRegistrations() []EndpointRegistration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]EndpointRegistration, 0, len(s.regs))
	for _, r := range s.regs {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EndpointID < out[j].EndpointID })
	return out
}

func (s *Server) ListCalls() []CallRecord {
	s.mu.RLock()
	order := append([]uint16(nil), s.callOrder...)
	calls := make([]*serverCall, 0, len(order))
	for _, crv := range order {
		if sc := s.calls[crv]; sc != nil {
			calls = append(calls, sc)
		}
	}
	s.mu.RUnlock()

	out := make([]CallRecord, 0, len(calls))
	for i := len(calls) - 1; i >= 0; i-- {
		calls[i].mu.Lock()
		out = append(out, calls[i].rec)
		calls[i].mu.Unlock()
	}
	return out
}

// SnapshotMap builds the JSON-serializable server snapshot pushed to the UI.
func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(true)
	regs := s.ListRegistrations()
	calls := s.ListCalls()
	activeCalls := 0
	for _, c := range calls {
		if c.State != "Released" {
			activeCalls++
		}
	}
	return map[string]any{
		"config":        s.GetConfig(),
		"listenAddr":    s.ListenAddr(),
		"rasAddr":       s.RASListenAddr(),
		"h245Addr":      s.H245ListenAddr(),
		"stats":         st,
		"conns":         conns,
		"registrations": regs,
		"calls":         calls,
		"extraStats": ServerExtraStats{
			Registrations: len(regs),
			ActiveCalls:   activeCalls,
			RASRequests:   s.rasReqs.Load(),
			SetupCount:    s.setups.Load(),
			H245Msgs:      s.h245Msgs.Load(),
			RTPPackets:    s.rtpPkts.Load(),
			RTCPPackets:   s.rtcpPkts.Load(),
		},
	}
}

func (s *Server) emitSnapshot(force bool) {
	if s.host == nil {
		return
	}
	s.emitMu.Lock()
	now := time.Now()
	if !force && now.Sub(s.lastEmit) < 120*time.Millisecond {
		s.emitMu.Unlock()
		return
	}
	s.lastEmit = now
	s.emitMu.Unlock()
	s.host.Emit("h323:data", s.SnapshotMap())
}

func sleepOrStop(d time.Duration, stopCh <-chan struct{}) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-stopCh:
	}
}
