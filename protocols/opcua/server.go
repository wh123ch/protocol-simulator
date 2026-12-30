package opcua

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type ServerStats struct {
	ActiveConns   int    `json:"activeConns"`
	ActiveSession int    `json:"activeSessions"`
	Subscriptions int    `json:"subscriptions"`
	Requests      uint64 `json:"requests"`
	Faults        uint64 `json:"faults"`
	Notifications uint64 `json:"notifications"`
}

type SessionSnapshot struct {
	SessionID   string `json:"sessionId"`
	Name        string `json:"name"`
	RemoteAddr  string `json:"remoteAddr"`
	User        string `json:"user"`
	Policy      string `json:"policy"`
	Mode        string `json:"mode"`
	Activated   bool   `json:"activated"`
	SubCount    int    `json:"subCount"`
	CreatedAt   string `json:"createdAt"`
	LastReqAt   string `json:"lastReqAt"`
}

type monitoredItem struct {
	id           uint32
	clientHandle uint32
	nodeID       NodeID
	attrID       uint32
	deadband     float64
	hasLast      bool
	lastVal      DataValue
	dirty        bool
	pending      []DataValue
}

type notifMessage struct {
	seqNum uint32
	time   time.Time
	items  []monitoredItemNotif
}

type monitoredItemNotif struct {
	clientHandle uint32
	value        DataValue
}

type subscription struct {
	id            uint32
	sessionID     string
	pubInterval   float64
	lifetimeCnt   uint32
	maxKeepAlive  uint32
	maxNotifs     uint32
	enabled       bool
	priority      byte
	nextSeqNum    uint32
	nextItemID    uint32
	items         map[uint32]*monitoredItem
	retransmit    map[uint32]notifMessage
	lastPublish   time.Time
	keepAliveTick uint32
}

type uaSession struct {
	id            NodeID
	authToken     NodeID
	name          string
	user          string
	activated     bool
	clientCertDER []byte
	clientPub     *rsa.PublicKey
	serverNonce   []byte
	policyURI     string
	mode          uint32
	remoteAddr    string
	createdAt     time.Time
	lastReqAt     time.Time
	subs          map[uint32]*subscription
	contPoints    map[string][]RefDesc
	notifyCh      chan struct{}
}

type secureChannel struct {
	conn         net.Conn
	writeMu      sync.Mutex
	remoteAddr   string
	channelID    uint32
	tokenID      uint32
	policyURI    string
	mode         uint32
	clientCert   []byte
	clientPub    *rsa.PublicKey
	clientKeys   *ChannelKeys
	serverKeys   *ChannelKeys
	nextSeq      uint32
	recvBufSize  uint32
	sendBufSize  uint32
	maxMsgSize   uint32
	maxChunks     uint32
	reasmBuf      []byte
	endpointURL   string
	discoveryOnly bool
	sessions      map[string]*uaSession
}

func (sc *secureChannel) nextSeqNum() uint32 {
	sc.nextSeq++
	if sc.nextSeq == 0 {
		sc.nextSeq = 1
	}
	return sc.nextSeq
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	cert       *AppCert
	as         *AddressSpace
	running    bool
	ln         net.Listener
	listenAddr string

	conns    map[net.Conn]*secureChannel
	sessions map[string]*uaSession
	nextChID atomic.Uint32
	nextTkID atomic.Uint32
	nextSID  atomic.Uint32
	nextSub  atomic.Uint32
	nextCP   atomic.Uint32

	stopCh chan struct{}
	wg     sync.WaitGroup

	requests      atomic.Uint64
	faults        atomic.Uint64
	notifications atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:     host,
		cfg:      cfg,
		conns:    make(map[net.Conn]*secureChannel),
		sessions: make(map[string]*uaSession),
	}
	if host != nil && host.ConfigDir() != "" {
		certPath := filepath.Join(host.ConfigDir(), "opcua-certs", "server-cert.pem")
		keyPath := filepath.Join(host.ConfigDir(), "opcua-certs", "server-key.pem")
		cert, created, err := LoadOrCreateCert(certPath, keyPath, "ProtoSim OPC UA Server", cfg.ApplicationURI)
		if err != nil {
			s.cert, _ = GenerateSelfSignedCert("ProtoSim OPC UA Server", cfg.ApplicationURI)
			host.Log(core.FrameLog{Direction: core.DirSYS, FC: "CERT", Summary: fmt.Sprintf(core.Tr("持久化默认服务端证书失败，已回退内存证书: %v", "Failed to persist default server cert, using in-memory cert: %v"), err), IsError: true})
		} else {
			s.cert = cert
			if created {
				host.Log(core.FrameLog{Direction: core.DirSYS, FC: "CERT", Summary: fmt.Sprintf(core.Tr("已生成默认 OPC UA 服务端证书: %s", "Generated default OPC UA server cert: %s"), certPath)})
			} else {
				host.Log(core.FrameLog{Direction: core.DirSYS, FC: "CERT", Summary: fmt.Sprintf(core.Tr("已加载默认 OPC UA 服务端证书: %s", "Loaded default OPC UA server cert: %s"), certPath)})
			}
		}
	} else {
		s.cert, _ = GenerateSelfSignedCert("ProtoSim OPC UA Server", cfg.ApplicationURI)
	}
	s.as = NewAddressSpace(cfg, s.onNodeChanged)
	return s
}

func (s *Server) onNodeChanged(nodeID string, dv DataValue) {
	s.mu.Lock()
	for _, sess := range s.sessions {
		if !sess.activated {
			continue
		}
		for _, sub := range sess.subs {
			if !sub.enabled {
				continue
			}
			for _, mi := range sub.items {
				if mi.nodeID.String() != nodeID || mi.attrID != AttrValue {
					continue
				}
				if mi.hasLast && mi.deadband > 0 {
					a, ok1 := asFloat64(mi.lastVal.Value)
					b, ok2 := asFloat64(dv.Value)
					if ok1 && ok2 && absFloat(b-a) < mi.deadband {
						continue
					}
				}
				mi.lastVal = dv
				mi.hasLast = true
				mi.dirty = true
				mi.pending = append(mi.pending, dv)
				if len(mi.pending) > 100 {
					mi.pending = mi.pending[len(mi.pending)-100:]
				}
				select {
				case sess.notifyCh <- struct{}{}:
				default:
				}
			}
		}
	}
	s.mu.Unlock()
}

func absFloat(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]UserAccount(nil), s.cfg.Users...)
	cp.Nodes = append([]SimNodeConfig(nil), s.cfg.Nodes...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.as = NewAddressSpace(cfg, s.onNodeChanged)
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) EndpointURL() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.listenAddr == "" {
		return fmt.Sprintf("opc.tcp://%s:%d%s", s.cfg.Host, s.cfg.Port, s.cfg.EndpointPath)
	}
	return fmt.Sprintf("opc.tcp://%s%s", s.listenAddr, s.cfg.EndpointPath)
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	ac := len(s.conns)
	asCount := len(s.sessions)
	subCount := 0
	for _, sess := range s.sessions {
		subCount += len(sess.subs)
	}
	s.mu.RUnlock()
	return ServerStats{
		ActiveConns:   ac,
		ActiveSession: asCount,
		Subscriptions: subCount,
		Requests:      s.requests.Load(),
		Faults:        s.faults.Load(),
		Notifications: s.notifications.Load(),
	}
}

func (s *Server) ListSessions() []SessionSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SessionSnapshot, 0, len(s.sessions))
	for _, sess := range s.sessions {
		mode := "None"
		switch sess.mode {
		case SecurityModeSign:
			mode = "Sign"
		case SecurityModeSignAndEncrypt:
			mode = "SignAndEncrypt"
		}
		pol := "None"
		if strings.Contains(sess.policyURI, "Basic256Sha256") {
			pol = "Basic256Sha256"
		}
		out = append(out, SessionSnapshot{
			SessionID:  sess.id.String(),
			Name:       sess.name,
			RemoteAddr: sess.remoteAddr,
			User:       sess.user,
			Policy:     pol,
			Mode:       mode,
			Activated:  sess.activated,
			SubCount:   len(sess.subs),
			CreatedAt:  sess.createdAt.Local().Format("15:04:05"),
			LastReqAt:  sess.lastReqAt.Local().Format("15:04:05"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SessionID < out[j].SessionID })
	return out
}

func (s *Server) ListNodes() []NodeSnapshot {
	s.mu.RLock()
	as := s.as
	s.mu.RUnlock()
	return as.ListSnapshots()
}

func (s *Server) WriteNodeByString(nodeIDStr, dataType, valStr string) error {
	nid, err := ParseNodeID(nodeIDStr)
	if err != nil {
		return err
	}
	v, err := ParseVariantString(dataType, valStr)
	if err != nil {
		return err
	}
	st := s.as.WriteAttr(nid, AttrValue, NewDataValue(v, StatusGood))
	if st != StatusGood {
		return fmt.Errorf(core.Tr("写入失败: %s", "Write failed: %s"), StatusCodeName(st))
	}
	s.host.Emit("opcua:nodes", s.ListNodes())
	return nil
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("OPC UA 服务端已在运行中", "OPC UA server is already running"))
	}
	s.cfg = cfg
	if s.cert == nil {
		s.cert, _ = GenerateSelfSignedCert("ProtoSim OPC UA Server", cfg.ApplicationURI)
	}
	s.as = NewAddressSpace(cfg, s.onNodeChanged)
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
		Summary:   fmt.Sprintf(core.Tr("OPC UA 服务端已启动: opc.tcp://%s%s (None=%v, Basic256Sha256=%v)", "OPC UA server started: opc.tcp://%s%s (None=%v, Basic256Sha256=%v)"), s.listenAddr, cfg.EndpointPath, cfg.AllowNone, cfg.AllowBasic256Sha256),
	})

	s.wg.Add(2)
	go s.acceptLoop(ln)
	go s.simLoop()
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
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.host.Emit("opcua:sessions", s.ListSessions())
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("OPC UA 服务端已停止", "OPC UA server stopped")})
	return nil
}

func (s *Server) simLoop() {
	defer s.wg.Done()
	tick := 0
	for {
		s.mu.RLock()
		ms := s.cfg.SimIntervalMs
		nodes := append([]SimNodeConfig(nil), s.cfg.Nodes...)
		as := s.as
		s.mu.RUnlock()
		t := time.NewTimer(time.Duration(ms) * time.Millisecond)
		select {
		case <-s.stopCh:
			t.Stop()
			return
		case <-t.C:
		}
		tick++
		as.TickSimulation(nodes, tick)
		s.host.Emit("opcua:nodes", as.ListSnapshots())
	}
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
		sc := &secureChannel{
			conn:        conn,
			remoteAddr:  conn.RemoteAddr().String(),
			recvBufSize: 65536,
			sendBufSize: 65536,
			sessions:    make(map[string]*uaSession),
		}
		s.mu.Lock()
		s.conns[conn] = sc
		s.mu.Unlock()
		s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: sc.remoteAddr, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("OPC UA 客户端已连接: %s", "OPC UA client connected: %s"), sc.remoteAddr)})

		s.wg.Add(1)
		go s.handleConn(sc)
	}
}

func (s *Server) handleConn(sc *secureChannel) {
	defer s.wg.Done()
	defer func() {
		_ = sc.conn.Close()
		s.mu.Lock()
		delete(s.conns, sc.conn)
		for authKey, sess := range sc.sessions {
			delete(s.sessions, authKey)
			_ = sess
		}
		s.mu.Unlock()
		s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: sc.remoteAddr, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("OPC UA 客户端已断开: %s", "OPC UA client disconnected: %s"), sc.remoteAddr)})
		s.host.Emit("opcua:sessions", s.ListSessions())
	}()

	for {
		frame, err := ReadUACPFrame(sc.conn, 16*1024*1024)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				select {
				case <-s.stopCh:
					return
				default:
				}
			}
			return
		}
		switch frame.MsgType {
		case "HEL":
			hel, err := ParseHEL(frame.Body)
			if err != nil {
				_ = s.writeRaw(sc, BuildERR(StatusBadInvalidArgument, err.Error()), "ERR", err.Error(), true)
				return
			}
			sc.endpointURL = hel.EndpointURL
			sc.recvBufSize = minUint32(maxUint32(hel.SendBufferSize, 8192), 65536)
			sc.sendBufSize = minUint32(maxUint32(hel.ReceiveBufferSize, 8192), 65536)
			s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: sc.remoteAddr, FC: "HEL", Summary: fmt.Sprintf("UACP HEL url=%s recv=%d send=%d", hel.EndpointURL, hel.ReceiveBufferSize, hel.SendBufferSize), RawHex: FormatHex(frame.Raw), Fields: DescribeUACPFields(frame.Raw, "Hello")})
			ack := BuildACK(AckMessage{
				ProtocolVersion:   0,
				ReceiveBufferSize: sc.recvBufSize,
				SendBufferSize:    sc.sendBufSize,
				MaxMessageSize:    16 * 1024 * 1024,
				MaxChunkCount:     0,
			})
			if werr := s.writeRaw(sc, ack, "ACK", fmt.Sprintf("UACP ACK recv=%d send=%d", sc.recvBufSize, sc.sendBufSize), false); werr != nil {
				return
			}

		case "OPN":
			if !s.handleOPN(sc, frame) {
				return
			}

		case "CLO":
			s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: sc.remoteAddr, FC: "CLO", Summary: fmt.Sprintf("CloseSecureChannel ch=%d", sc.channelID), RawHex: FormatHex(frame.Raw), Fields: DescribeUACPFields(frame.Raw, "CloseSecureChannel")})
			return

		case "MSG":
			if frame.ChunkType == 'A' {
				sc.reasmBuf = nil
				continue
			}
			sym, err := ParseSymChunk(frame.Raw, sc.mode, sc.clientKeys)
			if err != nil {
				s.faults.Add(1)
				s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: sc.remoteAddr, FC: "MSG ERR", Summary: fmt.Sprintf(core.Tr("对称解密/验签失败: %v", "Symmetric decrypt/verify failed: %v"), err), RawHex: FormatHex(frame.Raw), Fields: DescribeUACPFields(frame.Raw, "MSG Decrypt Error"), IsError: true})
				_ = s.writeRaw(sc, BuildERR(StatusBadSecurityChecksFailed, err.Error()), "ERR", err.Error(), true)
				return
			}
			if sym.ChannelID != sc.channelID {
				_ = s.writeRaw(sc, BuildERR(StatusBadSecureChannelInvalid, "channelId mismatch"), "ERR", core.Tr("SecureChannelId 不匹配", "SecureChannelId mismatch"), true)
				return
			}
			sc.reasmBuf = append(sc.reasmBuf, sym.Body...)
			if frame.ChunkType == 'C' {
				continue
			}
			body := sc.reasmBuf
			sc.reasmBuf = nil
			// Handle Publish asynchronously so other services on the same channel never block!
			d := NewDecoder(body)
			typeID := d.NodeID()
			if d.Err() == nil && typeID.Num == IDPublishReq {
				reqCopy := append([]byte(nil), body...)
				s.wg.Add(1)
				go func(rid uint32) {
					defer s.wg.Done()
					s.dispatchService(sc, rid, reqCopy)
				}(sym.ReqID)
				continue
			}
			s.dispatchService(sc, sym.ReqID, body)

		default:
			_ = s.writeRaw(sc, BuildERR(StatusBadUnexpectedError, "Unknown message type"), "ERR", core.Tr("未知 UACP 类型 ", "Unknown UACP type ")+frame.MsgType, true)
			return
		}
	}
}

func (s *Server) writeRaw(sc *secureChannel, raw []byte, fc, summary string, isErr bool) error {
	sc.writeMu.Lock()
	_ = sc.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := sc.conn.Write(raw)
	sc.writeMu.Unlock()
	if summary != "" {
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      sc.remoteAddr,
			FC:        fc,
			Summary:   summary,
			RawHex:    FormatHex(raw),
			Fields:    DescribeUACPFields(raw, fc),
			IsError:   isErr,
		})
	}
	return err
}

func (s *Server) sendSym(sc *secureChannel, reqID uint32, serviceID uint32, body []byte, isErr bool) {
	chunk, err := BuildSymChunk("MSG", 'F', sc.channelID, sc.tokenID, sc.nextSeqNum(), reqID, sc.mode, sc.serverKeys, body)
	if err != nil {
		return
	}
	_ = s.writeRaw(sc, chunk, ServiceName(serviceID), "", isErr)
	s.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      sc.remoteAddr,
		FC:        ServiceName(serviceID),
		Summary:   fmt.Sprintf(core.Tr("%s 响应 (reqId=%d, %d B)", "%s response (reqId=%d, %d B)"), ServiceName(serviceID), reqID, len(body)),
		RawHex:    FormatHex(chunk),
		Fields:    DescribeUACPFields(chunk, ServiceName(serviceID)),
		IsError:   isErr,
	})
}

func (s *Server) sendFault(sc *secureChannel, reqID, reqHandle, status uint32) {
	s.faults.Add(1)
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDServiceFault))
	e.ResponseHeader(reqHandle, status)
	s.sendSym(sc, reqID, IDServiceFault, e.Bytes(), true)
}

func (s *Server) handleOPN(sc *secureChannel, frame UACPFrame) bool {
	opn, err := ParseOPNChunk(frame.Raw, s.cert)
	if err != nil {
		s.faults.Add(1)
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: sc.remoteAddr, FC: "OPN ERR", Summary: err.Error(), RawHex: FormatHex(frame.Raw), Fields: DescribeUACPFields(frame.Raw, "OPN Error"), IsError: true})
		_ = s.writeRaw(sc, BuildERR(StatusBadSecurityChecksFailed, err.Error()), "ERR", err.Error(), true)
		return false
	}

	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	if opn.PolicyURI == SecurityPolicyNone && !cfg.AllowNone {
		// Per OPC 10000-4 discovery practice, allow SecurityPolicy#None strictly for
		// GetEndpoints/FindServers when a secured policy is enabled; reject CreateSession
		// and all non-discovery services with BadSecurityPolicyRejected.
		if !cfg.AllowBasic256Sha256 {
			s.faults.Add(1)
			_ = s.writeRaw(sc, BuildERR(StatusBadSecurityPolicyRej, "SecurityPolicy#None disabled"), "ERR", core.Tr("已禁用 SecurityPolicy#None", "SecurityPolicy#None is disabled"), true)
			return false
		}
		sc.discoveryOnly = true
	} else {
		sc.discoveryOnly = false
	}
	if opn.PolicyURI == SecurityPolicyBasic256Sha256 && !cfg.AllowBasic256Sha256 {
		s.faults.Add(1)
		_ = s.writeRaw(sc, BuildERR(StatusBadSecurityPolicyRej, "Basic256Sha256 disabled"), "ERR", core.Tr("已禁用 Basic256Sha256", "Basic256Sha256 is disabled"), true)
		return false
	}

	d := NewDecoder(opn.Body)
	typeID := d.NodeID()
	if typeID.Num != IDOpenSecureChannelReq {
		s.faults.Add(1)
		_ = s.writeRaw(sc, BuildERR(StatusBadInvalidArgument, "Expected OpenSecureChannelRequest"), "ERR", core.Tr("非 OPN 请求", "Not an OPN request"), true)
		return false
	}
	_, reqHandle, _ := d.RequestHeader()
	_ = d.Uint32() // clientProtocolVersion
	reqType := d.Uint32()
	secMode := d.Uint32()
	clientNonce := d.ByteString()
	lifetime := d.Uint32()
	if d.Err() != nil {
		s.faults.Add(1)
		_ = s.writeRaw(sc, BuildERR(StatusBadInvalidArgument, d.Err().Error()), "ERR", d.Err().Error(), true)
		return false
	}
	if opn.PolicyURI == SecurityPolicyNone && secMode != SecurityModeNone {
		s.faults.Add(1)
		_ = s.writeRaw(sc, BuildERR(StatusBadSecurityModeRejected, "None policy requires mode None"), "ERR", core.Tr("安全模式不匹配", "Security mode mismatch"), true)
		return false
	}
	if opn.PolicyURI == SecurityPolicyBasic256Sha256 && secMode != SecurityModeSign && secMode != SecurityModeSignAndEncrypt {
		s.faults.Add(1)
		_ = s.writeRaw(sc, BuildERR(StatusBadSecurityModeRejected, "Basic256Sha256 requires Sign or SignAndEncrypt"), "ERR", core.Tr("安全模式不匹配", "Security mode mismatch"), true)
		return false
	}
	if opn.PolicyURI == SecurityPolicyBasic256Sha256 && len(clientNonce) < 32 {
		s.faults.Add(1)
		_ = s.writeRaw(sc, BuildERR(StatusBadNonceInvalid, "ClientNonce must be >= 32 bytes"), "ERR", core.Tr("Nonce 长度不足", "Nonce too short"), true)
		return false
	}

	if reqType == TokenReqIssue || sc.channelID == 0 {
		sc.channelID = s.nextChID.Add(1)
	}
	sc.tokenID = s.nextTkID.Add(1)
	sc.policyURI = opn.PolicyURI
	sc.mode = secMode
	if len(opn.SenderDER) > 0 {
		sc.clientCert = opn.SenderDER
		if c, perr := x509.ParseCertificate(opn.SenderDER); perr == nil {
			if pub, ok := c.PublicKey.(*rsa.PublicKey); ok {
				sc.clientPub = pub
			}
		}
	}
	var serverNonce []byte
	if opn.PolicyURI == SecurityPolicyBasic256Sha256 {
		serverNonce = RandomNonce(32)
		ck, sk := DeriveChannelKeys(clientNonce, serverNonce)
		sc.clientKeys = &ck
		sc.serverKeys = &sk
	}
	if lifetime == 0 {
		lifetime = 600000
	}

	modeTag := ""
	if sc.discoveryOnly {
		modeTag = core.Tr(" (仅发现)", " (discovery only)")
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sc.remoteAddr,
		FC:        "OPN",
		Summary:   fmt.Sprintf("OpenSecureChannel reqType=%d mode=%d policy=%s%s ch=%d tok=%d", reqType, secMode, shortPolicy(opn.PolicyURI), modeTag, sc.channelID, sc.tokenID),
		RawHex:    FormatHex(frame.Raw),
		Fields:    DescribeUACPFields(frame.Raw, "OpenSecureChannel"),
	})

	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDOpenSecureChannelRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Uint32(0) // serverProtocolVersion
	// ChannelSecurityToken
	e.Uint32(sc.channelID)
	e.Uint32(sc.tokenID)
	e.DateTime(time.Now().UTC())
	e.Uint32(lifetime)
	e.ByteString(serverNonce)

	var recvThumb []byte
	if len(sc.clientCert) > 0 {
		recvThumb = CertThumbprintSHA1(sc.clientCert)
	}
	respChunk, err := BuildOPNChunk(sc.channelID, sc.nextSeqNum(), opn.ReqID, sc.policyURI, s.cert, sc.clientPub, recvThumb, e.Bytes())
	if err != nil {
		return false
	}
	_ = s.writeRaw(sc, respChunk, "OPN", "", false)
	s.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      sc.remoteAddr,
		FC:        "OPN",
		Summary:   fmt.Sprintf(core.Tr("OpenSecureChannel 应答%s ch=%d tok=%d lifetime=%dms", "OpenSecureChannel reply%s ch=%d tok=%d lifetime=%dms"), modeTag, sc.channelID, sc.tokenID, lifetime),
		RawHex:    FormatHex(respChunk),
		Fields:    DescribeUACPFields(respChunk, "OpenSecureChannelResponse"),
	})
	return true
}

func shortPolicy(uri string) string {
	if strings.Contains(uri, "Basic256Sha256") {
		return "Basic256Sha256"
	}
	return "None"
}

func minUint32(a, b uint32) uint32 {
	if a < b {
		return a
	}
	return b
}

func maxUint32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}
