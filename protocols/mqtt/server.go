package mqtt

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
)

type ServerStats struct {
	ActiveClients int    `json:"activeClients"`
	TotalConns    uint64 `json:"totalConns"`
	PublishedIn   uint64 `json:"publishedIn"`
	DeliveredOut  uint64 `json:"deliveredOut"`
	RetainedCount int    `json:"retainedCount"`
	SubCount      int    `json:"subCount"`
	ErrorCount    uint64 `json:"errorCount"`
}

type ClientInfo struct {
	ClientID     string `json:"clientId"`
	RemoteAddr   string `json:"remoteAddr"`
	Version      string `json:"version"`
	Username     string `json:"username"`
	CleanSession bool   `json:"cleanSession"`
	KeepAlive    uint16 `json:"keepAlive"`
	SubCount     int    `json:"subCount"`
	HasWill      bool   `json:"hasWill"`
	ConnectedAt  string `json:"connectedAt"`
	LastActiveAt string `json:"lastActiveAt"`
}

type SubSnapshot struct {
	ClientID string `json:"clientId"`
	Filter   string `json:"filter"`
	QoS      byte   `json:"qos"`
	NoLocal  bool   `json:"noLocal"`
	RAP      bool   `json:"rap"`
}

type RetainedSnapshot struct {
	Topic     string `json:"topic"`
	Payload   string `json:"payload"`
	QoS       byte   `json:"qos"`
	UpdatedAt string `json:"updatedAt"`
}

type retainedMsg struct {
	topic     string
	payload   []byte
	qos       byte
	props     Properties
	storedAt  time.Time
	expiresAt time.Time
}

type offlineMsg struct {
	topic     string
	payload   []byte
	qos       byte
	retain    bool
	props     Properties
	expiresAt time.Time
}

type clientSub struct {
	filter            string
	qos               byte
	noLocal           bool
	retainAsPublished bool
	retainHandling    byte
	subID             uint32
}

type brokerSession struct {
	clientID      string
	subs          map[string]clientSub
	offlineQueue  []offlineMsg
	expirySec     uint32
	disconnected  bool
	expiresAt     time.Time
	willTimer     *time.Timer
	pendingInQoS2 map[uint16]bool
}

type inflightMsg struct {
	pktID     uint16
	qos       byte
	state     string // "puback", "pubrec", "pubcomp"
	pkt       PublishPacket
	sentAt    time.Time
}

type brokerConn struct {
	server       *Server
	conn         net.Conn
	writeMu      sync.Mutex
	remoteAddr   string
	clientID     string
	username     string
	v5           bool
	cleanSession bool
	keepAlive    uint16
	maxPktSize   uint32
	connectedAt  time.Time
	lastActiveAt time.Time
	normalDisc   bool
	takenOver    bool
	discWithWill bool
	willFlag     bool
	willTopic    string
	willPayload  []byte
	willQoS      byte
	willRetain   bool
	willProps    Properties
	topicAliases map[uint16]string
	nextPktID    uint16
	inflight     map[uint16]*inflightMsg
	session      *brokerSession
	closed       atomic.Bool
}

func (bc *brokerConn) allocPktID() uint16 {
	bc.nextPktID++
	if bc.nextPktID == 0 {
		bc.nextPktID = 1
	}
	return bc.nextPktID
}

func (bc *brokerConn) sendRaw(raw []byte, pktType byte, pktID *uint16, summary string, isErr bool) error {
	bc.writeMu.Lock()
	_ = bc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := bc.conn.Write(raw)
	bc.writeMu.Unlock()
	if bc.server != nil {
		bc.server.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      bc.remoteAddr,
			TxID:      pktID,
			FC:        PacketTypeName(pktType),
			Summary:   summary,
			RawHex:    FormatHex(raw),
			Fields:    DescribePacketFields(raw, pktType, pktID, summary),
			IsError:   isErr || err != nil,
		})
	}
	return err
}

// Server implements a standards-compliant MQTT v3.1.1 / v5.0 broker simulator.
type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string

	clients  map[string]*brokerConn
	rawConns map[net.Conn]bool
	sessions map[string]*brokerSession
	retained map[string]*retainedMsg
	shareRR  map[string]uint64

	nextAutoID atomic.Uint64
	stopCh     chan struct{}
	wg         sync.WaitGroup

	totalConns   atomic.Uint64
	publishedIn  atomic.Uint64
	deliveredOut atomic.Uint64
	errorCount   atomic.Uint64
}

func NewServer(host core.Host) *Server {
	return &Server{
		host:     host,
		cfg:      DefaultServerConfig(),
		clients:  make(map[string]*brokerConn),
		rawConns: make(map[net.Conn]bool),
		sessions: make(map[string]*brokerSession),
		retained: make(map[string]*retainedMsg),
		shareRR:  make(map[string]uint64),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]UserAccount(nil), s.cfg.Users...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	active := len(s.clients)
	ret := len(s.retained)
	subCount := 0
	for _, sess := range s.sessions {
		subCount += len(sess.subs)
	}
	s.mu.RUnlock()
	return ServerStats{
		ActiveClients: active,
		TotalConns:    s.totalConns.Load(),
		PublishedIn:   s.publishedIn.Load(),
		DeliveredOut:  s.deliveredOut.Load(),
		RetainedCount: ret,
		SubCount:      subCount,
		ErrorCount:    s.errorCount.Load(),
	}
}

func (s *Server) ListClients() []ClientInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ClientInfo, 0, len(s.clients))
	for _, bc := range s.clients {
		ver := "v3.1.1"
		if bc.v5 {
			ver = "v5.0"
		}
		sc := 0
		if bc.session != nil {
			sc = len(bc.session.subs)
		}
		out = append(out, ClientInfo{
			ClientID:     bc.clientID,
			RemoteAddr:   bc.remoteAddr,
			Version:      ver,
			Username:     bc.username,
			CleanSession: bc.cleanSession,
			KeepAlive:    bc.keepAlive,
			SubCount:     sc,
			HasWill:      bc.willFlag,
			ConnectedAt:  bc.connectedAt.Format("15:04:05"),
			LastActiveAt: bc.lastActiveAt.Format("15:04:05"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ClientID < out[j].ClientID })
	return out
}

func (s *Server) ListSubscriptions() []SubSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []SubSnapshot
	for cid, sess := range s.sessions {
		for _, sub := range sess.subs {
			out = append(out, SubSnapshot{
				ClientID: cid,
				Filter:   sub.filter,
				QoS:      sub.qos,
				NoLocal:  sub.noLocal,
				RAP:      sub.retainAsPublished,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ClientID != out[j].ClientID {
			return out[i].ClientID < out[j].ClientID
		}
		return out[i].Filter < out[j].Filter
	})
	return out
}

func (s *Server) ListRetained() []RetainedSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	out := make([]RetainedSnapshot, 0, len(s.retained))
	for _, rm := range s.retained {
		if !rm.expiresAt.IsZero() && now.After(rm.expiresAt) {
			continue
		}
		out = append(out, RetainedSnapshot{
			Topic:     rm.topic,
			Payload:   string(rm.payload),
			QoS:       rm.qos,
			UpdatedAt: rm.storedAt.Format("15:04:05"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Topic < out[j].Topic })
	return out
}

func (s *Server) emitSnapshots() {
	s.host.Emit("mqtt:clients", s.ListClients())
	s.host.Emit("mqtt:subs", s.ListSubscriptions())
	s.host.Emit("mqtt:retained", s.ListRetained())
}

func (s *Server) KickClient(clientID string) {
	s.mu.RLock()
	bc := s.clients[clientID]
	s.mu.RUnlock()
	if bc != nil {
		if bc.v5 {
			_ = bc.sendRaw(EncodeDisconnect(true, RCSessionTakenOver, "Kicked by operator"), PktDISCONNECT, nil, core.Tr("踢出客户端", "Kick client"), false)
		}
		_ = bc.conn.Close()
	}
}

func (s *Server) ClearRetained(topic string) {
	s.mu.Lock()
	delete(s.retained, topic)
	s.mu.Unlock()
	s.emitSnapshots()
}

func (s *Server) BrokerPublish(topic string, payload []byte, qos byte, retain bool) error {
	if err := ValidateTopicName(topic); err != nil {
		return err
	}
	if qos > 2 {
		qos = 2
	}
	s.routePublish("", PublishPacket{
		Topic:   topic,
		Payload: payload,
		QoS:     qos,
		Retain:  retain,
	})
	return nil
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("MQTT Broker 已在运行中", "MQTT broker is already running"))
	}
	s.cfg = cfg
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("监听 %s 失败: %w", "Failed to listen on %s: %w"), addr, err)
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.running = true
	s.stopCh = make(chan struct{})
	s.mu.Unlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "START",
		Summary:   fmt.Sprintf(core.Tr("MQTT Broker 已启动，监听 %s (v3.1.1=%v, v5.0=%v, 匿名=%v)", "MQTT broker started, listening on %s (v3.1.1=%v, v5.0=%v, anon=%v)"), s.listenAddr, cfg.AllowV311, cfg.AllowV5, cfg.AllowAnonymous),
	})

	s.wg.Add(1)
	go s.acceptLoop(ln)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.ln
	s.ln = nil
	close(s.stopCh)
	conns := make([]*brokerConn, 0, len(s.clients))
	for _, bc := range s.clients {
		conns = append(conns, bc)
	}
	raws := make([]net.Conn, 0, len(s.rawConns))
	for c := range s.rawConns {
		raws = append(raws, c)
	}
	s.rawConns = make(map[net.Conn]bool)
	for _, sess := range s.sessions {
		if sess.willTimer != nil {
			sess.willTimer.Stop()
		}
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, bc := range conns {
		bc.normalDisc = true // broker shutdown shouldn't spam wills
		if bc.v5 {
			_ = bc.sendRaw(EncodeDisconnect(true, RCServerUnavailable, "Broker shutting down"), PktDISCONNECT, nil, core.Tr("Broker 关闭", "Broker shutdown"), false)
		}
		_ = bc.conn.Close()
	}
	for _, c := range raws {
		_ = c.Close()
	}
	s.wg.Wait()
	s.emitSnapshots()
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "STOP",
		Summary:   core.Tr("MQTT Broker 已停止", "MQTT broker stopped"),
	})
	return nil
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
			}
			return
		}
		s.mu.RLock()
		maxConns := s.cfg.MaxConnections
		cur := len(s.clients)
		maxPkt := s.cfg.MaxPacketSize
		s.mu.RUnlock()
		if cur >= maxConns {
			_ = conn.Close()
			continue
		}
		s.totalConns.Add(1)
		s.wg.Add(1)
		go s.handleConn(conn, maxPkt)
	}
}

func (s *Server) handleConn(conn net.Conn, maxPkt int) {
	defer s.wg.Done()
	remote := conn.RemoteAddr().String()
	s.mu.Lock()
	if s.rawConns == nil {
		s.rawConns = make(map[net.Conn]bool)
	}
	s.rawConns[conn] = true
	s.mu.Unlock()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: remote, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("MQTT TCP 客户端已连接: %s", "MQTT TCP client connected: %s"), remote)})
	bc := &brokerConn{
		server:       s,
		conn:         conn,
		remoteAddr:   remote,
		maxPktSize:   uint32(maxPkt),
		topicAliases: make(map[uint16]string),
		inflight:     make(map[uint16]*inflightMsg),
	}
	defer func() {
		bc.closed.Store(true)
		_ = conn.Close()
		s.mu.Lock()
		delete(s.rawConns, conn)
		s.mu.Unlock()
		if bc.clientID != "" {
			s.cleanupConn(bc)
		} else {
			s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: remote, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("MQTT TCP 客户端已断开: %s", "MQTT TCP client disconnected: %s"), remote)})
		}
	}()

	// Step 1: First packet MUST be CONNECT (OASIS [MQTT-3.1.0-1]).
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	rawPkt, err := ReadPacket(conn, maxPkt)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			s.errorCount.Add(1)
			s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: remote, FC: "ERR", Summary: fmt.Sprintf(core.Tr("首包读取失败: %v", "Failed to read first packet: %v"), err), IsError: true})
		}
		return
	}
	if rawPkt.Type != PktCONNECT {
		s.errorCount.Add(1)
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote, FC: PacketTypeName(rawPkt.Type), Summary: core.Tr("协议错误: 首包必须为 CONNECT", "Protocol error: first packet must be CONNECT"), RawHex: FormatHex(rawPkt.RawFrame), Fields: DescribePacketFields(rawPkt.RawFrame, rawPkt.Type, nil, core.Tr("首包必须为 CONNECT", "First packet must be CONNECT")), IsError: true})
		return
	}
	cp, err := ParseConnect(rawPkt.Body)
	if err != nil {
		s.errorCount.Add(1)
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("畸形 CONNECT: %v", "Malformed CONNECT: %v"), err), RawHex: FormatHex(rawPkt.RawFrame), Fields: DescribePacketFields(rawPkt.RawFrame, PktCONNECT, nil, err.Error()), IsError: true})
		return
	}

	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	if cp.ProtocolName != "MQTT" {
		s.errorCount.Add(1)
		return
	}
	v5 := cp.ProtocolLevel == ProtoLevel50
	if (!v5 && cp.ProtocolLevel != ProtoLevel311) || (v5 && !cfg.AllowV5) || (!v5 && !cfg.AllowV311) {
		code := V311ConnBadProto
		if v5 || cp.ProtocolLevel >= 5 {
			code = RCUnsupportedProtoVer
		}
		s.errorCount.Add(1)
		_ = bc.sendRaw(EncodeConnAck(cp.ProtocolLevel == 5, false, code, Properties{ReasonString: "Unsupported protocol version"}), PktCONNACK, nil, core.Tr("拒绝连接: 协议版本不支持", "Connection rejected: unsupported protocol version"), true)
		return
	}

	// Empty ClientID rules.
	assignedID := ""
	cid := cp.ClientID
	if cid == "" {
		if !v5 && !cp.CleanSession {
			s.errorCount.Add(1)
			_ = bc.sendRaw(EncodeConnAck(false, false, V311ConnIDRejected, Properties{}), PktCONNACK, nil, core.Tr("拒绝连接: v3.1.1 空 ClientID 不允许 CleanSession=0", "Connection rejected: v3.1.1 empty ClientID disallows CleanSession=0"), true)
			return
		}
		cid = fmt.Sprintf("auto-%04d", s.nextAutoID.Add(1))
		if v5 {
			assignedID = cid
		}
	}

	// Authentication check.
	if !s.authenticate(cfg, cp.HasUsername, cp.Username, cp.HasPassword, cp.Password) {
		code := V311ConnNotAuthorized
		if v5 {
			code = RCNotAuthorized
		}
		s.errorCount.Add(1)
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("认证失败 (ClientID=%s, User=%s)", "Auth failed (ClientID=%s, User=%s)"), cid, cp.Username), RawHex: FormatHex(rawPkt.RawFrame), Fields: DescribePacketFields(rawPkt.RawFrame, PktCONNECT, nil, fmt.Sprintf(core.Tr("认证失败 ClientID=%s User=%s", "Auth failed ClientID=%s User=%s"), cid, cp.Username)), IsError: true})
		_ = bc.sendRaw(EncodeConnAck(v5, false, code, Properties{ReasonString: "Not authorized"}), PktCONNACK, nil, core.Tr("认证失败并断开", "Auth failed, disconnecting"), true)
		return
	}

	keepAlive := cp.KeepAlive
	var serverKA uint16
	if v5 && cfg.ServerKeepAlive > 0 {
		keepAlive = uint16(cfg.ServerKeepAlive)
		serverKA = keepAlive
	}

	bc.clientID = cid
	bc.username = cp.Username
	bc.v5 = v5
	bc.cleanSession = cp.CleanSession
	bc.keepAlive = keepAlive
	bc.connectedAt = time.Now()
	bc.lastActiveAt = bc.connectedAt
	bc.willFlag = cp.WillFlag
	bc.willTopic = cp.WillTopic
	bc.willPayload = cp.WillPayload
	bc.willQoS = cp.WillQoS
	bc.willRetain = cp.WillRetain
	bc.willProps = cp.WillProps
	if v5 && cp.Props.HasMaxPacketSize {
		bc.maxPktSize = cp.Props.MaxPacketSize
	}

	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      remote,
		FC:        "CONNECT",
		Summary:   fmt.Sprintf("CONNECT ClientID=%s (%s, Clean=%v, KA=%ds, Will=%v)", cid, map[bool]string{true: "v5.0", false: "v3.1.1"}[v5], cp.CleanSession, cp.KeepAlive, cp.WillFlag),
		RawHex:    FormatHex(rawPkt.RawFrame),
		Fields:    DescribePacketFields(rawPkt.RawFrame, PktCONNECT, nil, fmt.Sprintf("ClientID=%s Ver=%s Clean=%v KA=%ds Will=%v", cid, map[bool]string{true: "v5.0", false: "v3.1.1"}[v5], cp.CleanSession, cp.KeepAlive, cp.WillFlag)),
	})

	// Takeover existing client with same ClientID (old connection MUST NOT send Will).
	s.mu.Lock()
	if old, exists := s.clients[cid]; exists {
		old.takenOver = true
		if old.v5 {
			_ = old.sendRaw(EncodeDisconnect(true, RCSessionTakenOver, "Session taken over"), PktDISCONNECT, nil, core.Tr("会话被同名 ClientID 接管", "Session taken over by duplicate ClientID"), false)
		}
		_ = old.conn.Close()
	}

	sessionPresent := false
	sess, existed := s.sessions[cid]
	if existed && sess.willTimer != nil {
		sess.willTimer.Stop()
		sess.willTimer = nil
	}
	if cp.CleanSession || !existed || (!sess.expiresAt.IsZero() && time.Now().After(sess.expiresAt)) {
		sess = &brokerSession{
			clientID:      cid,
			subs:          make(map[string]clientSub),
			pendingInQoS2: make(map[uint16]bool),
		}
		s.sessions[cid] = sess
	} else {
		sessionPresent = true
		sess.disconnected = false
		sess.expiresAt = time.Time{}
	}
	if v5 && cp.Props.HasSessionExpiry {
		sess.expirySec = cp.Props.SessionExpiry
	} else if !cp.CleanSession {
		sess.expirySec = uint32(cfg.SessionExpiryDefaultSec)
	} else {
		sess.expirySec = 0
	}
	bc.session = sess
	s.clients[cid] = bc
	offline := sess.offlineQueue
	sess.offlineQueue = nil
	s.mu.Unlock()

	var ackProps Properties
	if v5 {
		ackProps = Properties{
			AssignedClientID:  assignedID,
			HasMaxQoS:         true,
			MaxQoS:            byte(cfg.MaxQoS),
			HasRetainAvail:    true,
			RetainAvailable:   boolByte(cfg.RetainAvailable),
			HasMaxPacketSize:  true,
			MaxPacketSize:     uint32(cfg.MaxPacketSize),
			HasTopicAliasMax:  true,
			TopicAliasMax:     uint16(cfg.TopicAliasMax),
			HasReceiveMax:     true,
			ReceiveMax:        uint16(cfg.ReceiveMaximum),
			HasWildcardAvail:  true,
			WildcardAvailable: boolByte(cfg.WildcardAvailable),
			HasSubIDAvail:     true,
			SubIDAvailable:    1,
			HasSharedAvail:    true,
			SharedAvailable:   boolByte(cfg.SharedSubAvailable),
		}
		if serverKA > 0 {
			ackProps.HasServerKeepAlive = true
			ackProps.ServerKeepAlive = serverKA
		}
	}
	if err := bc.sendRaw(EncodeConnAck(v5, sessionPresent, RCSuccess, ackProps), PktCONNACK, nil, fmt.Sprintf("CONNACK Accepted (SessionPresent=%v)", sessionPresent), false); err != nil {
		return
	}
	s.emitSnapshots()

	// Flush queued offline messages for persistent session.
	now := time.Now()
	for _, om := range offline {
		if !om.expiresAt.IsZero() && now.After(om.expiresAt) {
			continue
		}
		s.deliverToClient(bc, PublishPacket{
			Topic:   om.topic,
			Payload: om.payload,
			QoS:     om.qos,
			Retain:  om.retain,
			Props:   om.props,
		}, 0)
	}

	// Main packet read loop with 1.5x Keep Alive enforcement.
	for {
		if cfg.EnforceKeepAlive && bc.keepAlive > 0 {
			timeout := time.Duration(float64(bc.keepAlive)*1.5) * time.Second
			_ = conn.SetReadDeadline(time.Now().Add(timeout))
		} else {
			_ = conn.SetReadDeadline(time.Time{})
		}
		pkt, err := ReadPacket(conn, cfg.MaxPacketSize)
		if err != nil {
			if !errors.Is(err, io.EOF) && !bc.normalDisc && !bc.takenOver {
				s.errorCount.Add(1)
				s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: remote, FC: "ERR", Summary: fmt.Sprintf(core.Tr("客户端 %s 读取异常/超时: %v", "Client %s read error/timeout: %v"), cid, err), IsError: true})
				if v5 {
					rc := RCMalformedPacket
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						rc = RCKeepAliveTimeout
					}
					_ = bc.sendRaw(EncodeDisconnect(true, rc, err.Error()), PktDISCONNECT, nil, core.Tr("发送异常 DISCONNECT", "Send error DISCONNECT"), true)
				}
			}
			return
		}
		s.mu.Lock()
		bc.lastActiveAt = time.Now()
		s.mu.Unlock()

		if !s.handlePacket(bc, pkt) {
			return
		}
	}
}

func (s *Server) authenticate(cfg ServerConfig, hasUser bool, user string, hasPass bool, pass string) bool {
	if !hasUser && !hasPass {
		return cfg.AllowAnonymous
	}
	for _, u := range cfg.Users {
		if u.Username == user && u.Password == pass {
			return true
		}
	}
	return false
}

func (s *Server) handlePacket(bc *brokerConn, pkt RawPacket) bool {
	switch pkt.Type {
	case PktCONNECT:
		// Second CONNECT is a Protocol Error per [MQTT-3.1.0-2].
		s.errorCount.Add(1)
		if bc.v5 {
			_ = bc.sendRaw(EncodeDisconnect(true, RCProtocolError, "Second CONNECT"), PktDISCONNECT, nil, core.Tr("协议错误: 重复 CONNECT", "Protocol error: duplicate CONNECT"), true)
		}
		return false

	case PktPINGREQ:
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: bc.remoteAddr, FC: "PINGREQ", Summary: fmt.Sprintf(core.Tr("心跳请求 (%s)", "Heartbeat request (%s)"), bc.clientID), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktPINGREQ, nil, "ClientID="+bc.clientID)})
		return bc.sendRaw(EncodePingResp(), PktPINGRESP, nil, core.Tr("心跳应答", "Heartbeat response"), false) == nil

	case PktDISCONNECT:
		rc, _, err := ParseDisconnect(bc.v5, pkt.Body)
		if err != nil {
			s.errorCount.Add(1)
			return false
		}
		if rc == RCDisconnectWithWill {
			bc.discWithWill = true
		} else {
			bc.normalDisc = true
		}
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: bc.remoteAddr, FC: "DISCONNECT", Summary: fmt.Sprintf("DISCONNECT (%s): %s", bc.clientID, ReasonCodeName(rc, bc.v5)), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktDISCONNECT, nil, ReasonCodeName(rc, bc.v5))})
		return false

	case PktPUBLISH:
		pub, err := ParsePublish(bc.v5, pkt.Flags, pkt.Body)
		if err != nil {
			s.errorCount.Add(1)
			if bc.v5 {
				_ = bc.sendRaw(EncodeDisconnect(true, RCMalformedPacket, err.Error()), PktDISCONNECT, nil, core.Tr("畸形 PUBLISH", "Malformed PUBLISH"), true)
			}
			return false
		}
		return s.handlePublish(bc, pub, pkt.RawFrame)

	case PktPUBACK:
		id, _, _, err := ParsePubAckLike(bc.v5, pkt.Body)
		if err != nil {
			return false
		}
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: bc.remoteAddr, TxID: &id, FC: "PUBACK", Summary: fmt.Sprintf("PUBACK pktID=%d", id), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktPUBACK, &id, "PUBACK")})
		s.mu.Lock()
		delete(bc.inflight, id)
		s.mu.Unlock()
		return true

	case PktPUBREC:
		id, _, _, err := ParsePubAckLike(bc.v5, pkt.Body)
		if err != nil {
			return false
		}
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: bc.remoteAddr, TxID: &id, FC: "PUBREC", Summary: fmt.Sprintf("PUBREC pktID=%d", id), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktPUBREC, &id, "PUBREC")})
		s.mu.Lock()
		if inf, ok := bc.inflight[id]; ok {
			inf.state = "pubcomp"
		}
		s.mu.Unlock()
		return bc.sendRaw(EncodePubAckLike(PktPUBREL, bc.v5, id, RCSuccess, ""), PktPUBREL, &id, fmt.Sprintf("PUBREL pktID=%d", id), false) == nil

	case PktPUBREL:
		id, _, _, err := ParsePubAckLike(bc.v5, pkt.Body)
		if err != nil {
			return false
		}
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: bc.remoteAddr, TxID: &id, FC: "PUBREL", Summary: fmt.Sprintf("PUBREL pktID=%d", id), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktPUBREL, &id, "PUBREL")})
		s.mu.Lock()
		pending := false
		if bc.session != nil && bc.session.pendingInQoS2[id] {
			delete(bc.session.pendingInQoS2, id)
			pending = true
		}
		s.mu.Unlock()
		rc := RCSuccess
		if !pending && bc.v5 {
			rc = RCPacketIDNotFound
		}
		return bc.sendRaw(EncodePubAckLike(PktPUBCOMP, bc.v5, id, rc, ""), PktPUBCOMP, &id, fmt.Sprintf("PUBCOMP pktID=%d", id), false) == nil

	case PktPUBCOMP:
		id, _, _, err := ParsePubAckLike(bc.v5, pkt.Body)
		if err != nil {
			return false
		}
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: bc.remoteAddr, TxID: &id, FC: "PUBCOMP", Summary: fmt.Sprintf("PUBCOMP pktID=%d", id), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktPUBCOMP, &id, "PUBCOMP")})
		s.mu.Lock()
		delete(bc.inflight, id)
		s.mu.Unlock()
		return true

	case PktSUBSCRIBE:
		sub, err := ParseSubscribe(bc.v5, pkt.Body)
		if err != nil {
			s.errorCount.Add(1)
			if bc.v5 {
				_ = bc.sendRaw(EncodeDisconnect(true, RCMalformedPacket, err.Error()), PktDISCONNECT, nil, err.Error(), true)
			}
			return false
		}
		return s.handleSubscribe(bc, sub, pkt.RawFrame)

	case PktUNSUBSCRIBE:
		id, filters, err := ParseUnsubscribe(bc.v5, pkt.Body)
		if err != nil {
			s.errorCount.Add(1)
			return false
		}
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: bc.remoteAddr, TxID: &id, FC: "UNSUBSCRIBE", Summary: strings.Join(filters, ", "), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktUNSUBSCRIBE, &id, strings.Join(filters, ", "))})
		codes := make([]byte, len(filters))
		s.mu.Lock()
		for i, f := range filters {
			if _, ok := bc.session.subs[f]; ok {
				delete(bc.session.subs, f)
				codes[i] = RCSuccess
			} else {
				codes[i] = RCNoSubscriptionExisted
			}
		}
		s.mu.Unlock()
		s.emitSnapshots()
		return bc.sendRaw(EncodeUnsubAck(bc.v5, id, codes), PktUNSUBACK, &id, fmt.Sprintf(core.Tr("UNSUBACK (%d 项)", "UNSUBACK (%d items)"), len(filters)), false) == nil

	default:
		s.errorCount.Add(1)
		return false
	}
}

func (s *Server) handlePublish(bc *brokerConn, pub PublishPacket, raw []byte) bool {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	if pub.QoS > byte(cfg.MaxQoS) {
		s.errorCount.Add(1)
		if bc.v5 {
			_ = bc.sendRaw(EncodeDisconnect(true, RCQoSNotSupported, "QoS exceeds Maximum QoS"), PktDISCONNECT, nil, core.Tr("QoS 超出上限", "QoS exceeds limit"), true)
		}
		return false
	}
	if pub.Retain && !cfg.RetainAvailable {
		s.errorCount.Add(1)
		if bc.v5 {
			_ = bc.sendRaw(EncodeDisconnect(true, RCRetainNotSupported, "Retain not supported"), PktDISCONNECT, nil, core.Tr("不支持 Retain", "Retain not supported"), true)
		}
		return false
	}

	// v5.0 Topic Alias resolution & validation.
	if bc.v5 && pub.Props.HasTopicAlias {
		alias := pub.Props.TopicAlias
		if int(alias) > cfg.TopicAliasMax {
			s.errorCount.Add(1)
			_ = bc.sendRaw(EncodeDisconnect(true, RCTopicAliasInvalid, "Topic Alias exceeds max"), PktDISCONNECT, nil, core.Tr("Topic Alias 越界", "Topic Alias out of range"), true)
			return false
		}
		if pub.Topic != "" {
			bc.topicAliases[alias] = pub.Topic
		} else {
			mapped, ok := bc.topicAliases[alias]
			if !ok {
				s.errorCount.Add(1)
				_ = bc.sendRaw(EncodeDisconnect(true, RCProtocolError, "Unknown Topic Alias"), PktDISCONNECT, nil, core.Tr("未知 Topic Alias", "Unknown Topic Alias"), true)
				return false
			}
			pub.Topic = mapped
		}
	}

	if err := ValidateTopicName(pub.Topic); err != nil {
		s.errorCount.Add(1)
		if bc.v5 {
			_ = bc.sendRaw(EncodeDisconnect(true, RCTopicNameInvalid, err.Error()), PktDISCONNECT, nil, err.Error(), true)
		}
		return false
	}

	var idPtr *uint16
	if pub.QoS > 0 {
		id := pub.PacketID
		idPtr = &id
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      bc.remoteAddr,
		TxID:      idPtr,
		FC:        "PUBLISH",
		Summary:   fmt.Sprintf("topic=%s qos=%d retain=%v len=%d", pub.Topic, pub.QoS, pub.Retain, len(pub.Payload)),
		RawHex:    FormatHex(raw),
		Fields:    DescribePacketFields(raw, PktPUBLISH, idPtr, fmt.Sprintf("topic=%s qos=%d retain=%v len=%d", pub.Topic, pub.QoS, pub.Retain, len(pub.Payload))),
	})

	s.publishedIn.Add(1)
	switch pub.QoS {
	case 0:
		s.routePublish(bc.clientID, pub)
	case 1:
		matched := s.routePublish(bc.clientID, pub)
		rc := RCSuccess
		if matched == 0 && bc.v5 {
			rc = RCNoMatchingSubscribers
		}
		return bc.sendRaw(EncodePubAckLike(PktPUBACK, bc.v5, pub.PacketID, rc, ""), PktPUBACK, idPtr, fmt.Sprintf("PUBACK pktID=%d (%s)", pub.PacketID, ReasonCodeName(rc, bc.v5)), false) == nil
	case 2:
		s.mu.Lock()
		dup := bc.session.pendingInQoS2[pub.PacketID]
		if !dup {
			bc.session.pendingInQoS2[pub.PacketID] = true
		}
		s.mu.Unlock()
		matched := 0
		if !dup {
			matched = s.routePublish(bc.clientID, pub)
		}
		rc := RCSuccess
		if matched == 0 && bc.v5 {
			rc = RCNoMatchingSubscribers
		}
		return bc.sendRaw(EncodePubAckLike(PktPUBREC, bc.v5, pub.PacketID, rc, ""), PktPUBREC, idPtr, fmt.Sprintf("PUBREC pktID=%d (%s)", pub.PacketID, ReasonCodeName(rc, bc.v5)), false) == nil
	}
	return true
}

func (s *Server) handleSubscribe(bc *brokerConn, sub SubscribePacket, raw []byte) bool {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	filters := make([]string, 0, len(sub.Items))
	codes := make([]byte, len(sub.Items))
	var retainDeliver []struct {
		sub clientSub
		msg *retainedMsg
	}

	s.mu.Lock()
	for i, it := range sub.Items {
		filters = append(filters, it.Filter)
		if err := ValidateTopicFilter(it.Filter, cfg.WildcardAvailable, cfg.SharedSubAvailable); err != nil {
			if bc.v5 {
				if strings.Contains(err.Error(), "通配符") || strings.Contains(strings.ToLower(err.Error()), "wildcard") {
					codes[i] = RCWildcardNotSupported
				} else if strings.Contains(err.Error(), "共享订阅") || strings.Contains(strings.ToLower(err.Error()), "shared subscription") {
					codes[i] = RCSharedSubNotSupported
				} else {
					codes[i] = RCTopicFilterInvalid
				}
			} else {
				codes[i] = 0x80
			}
			continue
		}
		granted := it.QoS
		if granted > byte(cfg.MaxQoS) {
			granted = byte(cfg.MaxQoS)
		}
		_, existed := bc.session.subs[it.Filter]
		cs := clientSub{
			filter:            it.Filter,
			qos:               granted,
			noLocal:           it.NoLocal,
			retainAsPublished: it.RetainAsPublished,
			retainHandling:    it.RetainHandling,
			subID:             sub.Props.SubscriptionID,
		}
		bc.session.subs[it.Filter] = cs
		codes[i] = granted

		// Retained delivery rules (v5.0 RetainHandling 0/1/2; shared subs do not get retained per §4.8.2).
		_, _, isShared := ParseSharedFilter(it.Filter)
		sendRetained := !isShared && (it.RetainHandling == 0 || (it.RetainHandling == 1 && !existed))
		if sendRetained {
			now := time.Now()
			for _, rm := range s.retained {
				if !rm.expiresAt.IsZero() && now.After(rm.expiresAt) {
					continue
				}
				if TopicMatches(it.Filter, rm.topic) {
					retainDeliver = append(retainDeliver, struct {
						sub clientSub
						msg *retainedMsg
					}{sub: cs, msg: rm})
				}
			}
		}
	}
	s.mu.Unlock()

	id := sub.PacketID
	s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: bc.remoteAddr, TxID: &id, FC: "SUBSCRIBE", Summary: strings.Join(filters, ", "), RawHex: FormatHex(raw), Fields: DescribePacketFields(raw, PktSUBSCRIBE, &id, strings.Join(filters, ", "))})
	if err := bc.sendRaw(EncodeSubAck(bc.v5, id, codes), PktSUBACK, &id, fmt.Sprintf(core.Tr("SUBACK (%d 项)", "SUBACK (%d items)"), len(codes)), false); err != nil {
		return false
	}
	s.emitSnapshots()

	for _, rd := range retainDeliver {
		effQoS := rd.msg.qos
		if rd.sub.qos < effQoS {
			effQoS = rd.sub.qos
		}
		s.deliverToClient(bc, PublishPacket{
			Topic:   rd.msg.topic,
			Payload: rd.msg.payload,
			QoS:     effQoS,
			Retain:  true,
			Props:   rd.msg.props,
		}, rd.sub.subID)
	}
	return true
}

func (s *Server) routePublish(senderID string, pub PublishPacket) int {
	now := time.Now()
	var expiresAt time.Time
	if pub.Props.HasMsgExpiry && pub.Props.MessageExpiry > 0 {
		expiresAt = now.Add(time.Duration(pub.Props.MessageExpiry) * time.Second)
	}

	s.mu.Lock()
	if pub.Retain {
		if len(pub.Payload) == 0 {
			delete(s.retained, pub.Topic)
		} else {
			s.retained[pub.Topic] = &retainedMsg{
				topic:     pub.Topic,
				payload:   append([]byte(nil), pub.Payload...),
				qos:       pub.QoS,
				props:     pub.Props,
				storedAt:  now,
				expiresAt: expiresAt,
			}
		}
	}

	// Collect matched non-shared subscriptions (deduplicated per client taking max QoS)
	// and shared subscriptions grouped by (shareName + "/" + innerFilter).
	type target struct {
		sess   *brokerSession
		bc     *brokerConn
		qos    byte
		retain bool
		subID  uint32
	}
	targets := make(map[string]target)
	shareGroups := make(map[string][]target)

	for cid, sess := range s.sessions {
		if sess.disconnected && sess.expirySec == 0 {
			continue
		}
		bc := s.clients[cid]
		for _, sub := range sess.subs {
			if sub.noLocal && cid == senderID {
				continue
			}
			if !TopicMatches(sub.filter, pub.Topic) {
				continue
			}
			effQoS := pub.QoS
			if sub.qos < effQoS {
				effQoS = sub.qos
			}
			retFlag := false
			if sub.retainAsPublished {
				retFlag = pub.Retain
			}
			t := target{sess: sess, bc: bc, qos: effQoS, retain: retFlag, subID: sub.subID}
			if shareName, inner, isShared := ParseSharedFilter(sub.filter); isShared {
				key := shareName + "/" + inner
				shareGroups[key] = append(shareGroups[key], t)
				continue
			}
			if prev, ok := targets[cid]; !ok || t.qos > prev.qos {
				targets[cid] = t
			}
		}
	}

	// Pick one subscriber per shared subscription group via round-robin.
	for gKey, list := range shareGroups {
		sort.Slice(list, func(i, j int) bool { return list[i].sess.clientID < list[j].sess.clientID })
		idx := s.shareRR[gKey] % uint64(len(list))
		s.shareRR[gKey]++
		chosen := list[idx]
		if prev, ok := targets[chosen.sess.clientID]; !ok || chosen.qos > prev.qos {
			targets[chosen.sess.clientID] = chosen
		}
	}

	toSend := make([]target, 0, len(targets))
	for _, t := range targets {
		if t.bc != nil && !t.bc.closed.Load() {
			toSend = append(toSend, t)
		} else if t.qos > 0 && t.sess.expirySec > 0 {
			t.sess.offlineQueue = append(t.sess.offlineQueue, offlineMsg{
				topic:     pub.Topic,
				payload:   append([]byte(nil), pub.Payload...),
				qos:       t.qos,
				retain:    t.retain,
				props:     pub.Props,
				expiresAt: expiresAt,
			})
		}
	}
	s.mu.Unlock()

	if pub.Retain {
		s.emitSnapshots()
	}

	for _, t := range toSend {
		s.deliverToClient(t.bc, PublishPacket{
			Topic:   pub.Topic,
			Payload: pub.Payload,
			QoS:     t.qos,
			Retain:  t.retain,
			Props:   pub.Props,
		}, t.subID)
	}
	return len(targets)
}

func (s *Server) deliverToClient(bc *brokerConn, pub PublishPacket, subID uint32) {
	if bc == nil || bc.closed.Load() {
		return
	}
	if bc.v5 && subID > 0 {
		pub.Props.HasSubID = true
		pub.Props.SubscriptionID = subID
	}
	// Strip inbound TopicAlias before forwarding.
	pub.Props.HasTopicAlias = false
	pub.Props.TopicAlias = 0

	var idPtr *uint16
	if pub.QoS > 0 {
		s.mu.Lock()
		id := bc.allocPktID()
		pub.PacketID = id
		state := "puback"
		if pub.QoS == 2 {
			state = "pubrec"
		}
		bc.inflight[id] = &inflightMsg{pktID: id, qos: pub.QoS, state: state, pkt: pub, sentAt: time.Now()}
		s.mu.Unlock()
		idPtr = &id
	}
	raw := EncodePublish(bc.v5, pub)
	if bc.maxPktSize > 0 && uint32(len(raw)) > bc.maxPktSize {
		return
	}
	s.deliveredOut.Add(1)
	_ = bc.sendRaw(raw, PktPUBLISH, idPtr, fmt.Sprintf(core.Tr("转发 topic=%s qos=%d retain=%v len=%d", "Forward topic=%s qos=%d retain=%v len=%d"), pub.Topic, pub.QoS, pub.Retain, len(pub.Payload)), false)
}

func (s *Server) cleanupConn(bc *brokerConn) {
	publishWill := bc.willFlag && !bc.takenOver && (!bc.normalDisc || bc.discWithWill)
	willMsg := PublishPacket{
		Topic:   bc.willTopic,
		Payload: append([]byte(nil), bc.willPayload...),
		QoS:     bc.willQoS,
		Retain:  bc.willRetain,
		Props:   bc.willProps,
	}
	willDelay := uint32(0)
	if bc.v5 && bc.willProps.HasWillDelay {
		willDelay = bc.willProps.WillDelayInterval
	}

	s.mu.Lock()
	if cur, ok := s.clients[bc.clientID]; ok && cur == bc {
		delete(s.clients, bc.clientID)
	}
	sess := bc.session
	if sess != nil && !bc.takenOver {
		if sess.expirySec == 0 {
			delete(s.sessions, bc.clientID)
		} else {
			sess.disconnected = true
			sess.expiresAt = time.Now().Add(time.Duration(sess.expirySec) * time.Second)
		}
		if publishWill && willDelay > 0 && sess.expirySec > 0 {
			cid := bc.clientID
			sess.willTimer = time.AfterFunc(time.Duration(willDelay)*time.Second, func() {
				s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "WILL", Summary: fmt.Sprintf(core.Tr("触发延迟遗嘱消息 ClientID=%s topic=%s", "Triggered delayed will message ClientID=%s topic=%s"), cid, willMsg.Topic)})
				s.routePublish(cid, willMsg)
			})
			publishWill = false
		}
	}
	s.mu.Unlock()

	s.emitSnapshots()
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      bc.remoteAddr,
		FC:        "DISC",
		Summary:   fmt.Sprintf(core.Tr("客户端 %s 已断开 (normal=%v, takenOver=%v, will=%v)", "Client %s disconnected (normal=%v, takenOver=%v, will=%v)"), bc.clientID, bc.normalDisc, bc.takenOver, publishWill),
	})
	if publishWill {
		s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "WILL", Summary: fmt.Sprintf(core.Tr("发布遗嘱消息 ClientID=%s topic=%s", "Publishing will message ClientID=%s topic=%s"), bc.clientID, willMsg.Topic)})
		s.routePublish(bc.clientID, willMsg)
	}
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}
