package someip

import (
	"encoding/hex"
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

// Subscription tracks an active SOME/IP-SD Eventgroup subscription.
type Subscription struct {
	Key          string `json:"key"`
	ServiceID    uint16 `json:"serviceId"`
	ServiceName  string `json:"serviceName"`
	InstanceID   uint16 `json:"instanceId"`
	EventgroupID uint16 `json:"eventgroupId"`
	MajorVersion byte   `json:"majorVersion"`
	Peer         string `json:"peer"`
	EndpointIP   string `json:"endpointIp"`
	EndpointPort uint16 `json:"endpointPort"`
	L4Proto      byte   `json:"l4Proto"`
	L4ProtoName  string `json:"l4ProtoName"`
	TTL          uint32 `json:"ttl"`
	Counter      byte   `json:"counter"`
	ExpiresAt    string `json:"expiresAt"`
	ConnID       string `json:"connId,omitempty"`
	expiresAt    time.Time
	udpAddr      *net.UDPAddr
}

// ServiceStateView exposes live demo service signal values (no raw []byte).
type ServiceStateView struct {
	Speed          float32 `json:"speed"`
	RPM            uint16  `json:"rpm"`
	DriveMode      byte    `json:"driveMode"`
	DriveModeName  string  `json:"driveModeName"`
	Gear           byte    `json:"gear"`
	TripResetCount uint64  `json:"tripResetCount"`
	CabinTemp      float32 `json:"cabinTemp"`
	TargetTemp     float32 `json:"targetTemp"`
	ACOn           bool    `json:"acOn"`
}

type tcpConnState struct {
	id      string
	conn    net.Conn
	peer    string
	writeMu sync.Mutex
}

func (c *tcpConnState) writeFrame(raw []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := c.conn.Write(raw)
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

// Server implements a SOME/IP + SOME/IP-SD Service Provider.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu        sync.RWMutex
	cfg       ServerConfig
	running   bool
	tcpLn     net.Listener
	udpConn   *net.UDPConn
	sdConn    *net.UDPConn // separate SD UDP socket when SDPort != Port
	mcConn    *net.UDPConn // optional multicast listener
	stopCh    chan struct{}
	wg        sync.WaitGroup
	conns     map[string]*tcpConnState
	connSeq   uint64
	subs      map[string]*Subscription
	sdPeers   map[string]*net.UDPAddr
	sdSession uint16
	sdReboot  bool
	notifSeq  map[uint32]uint16

	// Demo service runtime state
	speed          float32
	rpm            uint16
	driveMode      byte
	gear           byte
	tripResetCount uint64
	cabinTemp      float32
	targetTemp     float32
	acOn           bool

	simTick uint64
	simCur  map[string]float64

	sdFindCount  atomic.Uint64
	notifSent    atomic.Uint64
	errorReplies atomic.Uint64
	offersSent   atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		cfg:        cfg,
		conns:      make(map[string]*tcpConnState),
		subs:       make(map[string]*Subscription),
		sdPeers:    make(map[string]*net.UDPAddr),
		sdSession:  1,
		sdReboot:   true,
		notifSeq:   make(map[uint32]uint16),
		speed:      65.5,
		rpm:        2200,
		driveMode:  1,
		gear:       4,
		cabinTemp:  23.5,
		targetTemp: 22.0,
		acOn:       true,
		simCur:     make(map[string]float64),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Services = cloneServices(s.cfg.Services)
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.Transport = s.cfg.Transport
	}
	s.cfg = cfg
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var parts []string
	if s.tcpLn != nil {
		parts = append(parts, "tcp://"+s.tcpLn.Addr().String())
	}
	if s.udpConn != nil {
		parts = append(parts, "udp://"+s.udpConn.LocalAddr().String())
	}
	if s.sdConn != nil {
		parts = append(parts, "sd://"+s.sdConn.LocalAddr().String())
	}
	if len(parts) > 0 {
		return strings.Join(parts, " | ")
	}
	return fmt.Sprintf("%s://%s:%d", s.cfg.Transport, s.cfg.Host, s.cfg.Port)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("SOME/IP 服务端已在运行", "SOME/IP server is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.conns = make(map[string]*tcpConnState)
	s.subs = make(map[string]*Subscription)
	s.sdPeers = make(map[string]*net.UDPAddr)
	s.sdSession = 1
	s.sdReboot = true
	s.notifSeq = make(map[uint32]uint16)

	wantTCP := cfg.Transport == "tcp" || cfg.Transport == "both"
	wantUDP := cfg.Transport == "udp" || cfg.Transport == "both"
	addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))

	var tcpLn net.Listener
	var udpConn, sdConn, mcConn *net.UDPConn
	var warnings []string

	cleanup := func() {
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
		if udpConn != nil {
			_ = udpConn.Close()
		}
		if sdConn != nil {
			_ = sdConn.Close()
		}
		if mcConn != nil {
			_ = mcConn.Close()
		}
	}

	if wantTCP {
		ln, err := net.Listen("tcp", addrStr)
		if err != nil {
			s.mu.Unlock()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("TCP 监听 %s 失败: %v", "TCP listen on %s failed: %v"), addrStr, err), true)
			return err
		}
		tcpLn = ln
	}

	if wantUDP {
		ua, err := net.ResolveUDPAddr("udp4", addrStr)
		if err != nil {
			cleanup()
			s.mu.Unlock()
			return err
		}
		uc, err := net.ListenUDP("udp4", ua)
		if err != nil {
			cleanup()
			s.mu.Unlock()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("UDP 监听 %s 失败: %v", "UDP listen on %s failed: %v"), addrStr, err), true)
			return err
		}
		udpConn = uc
	}

	if cfg.SDEnabled {
		effSDPort := cfg.effectiveSDPort()
		if udpConn != nil && effSDPort == cfg.Port {
			// Share main UDP socket with SOME/IP-SD
		} else {
			sdAddrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(effSDPort))
			ua, err := net.ResolveUDPAddr("udp4", sdAddrStr)
			if err != nil {
				if wantUDP || cfg.SDPort > 0 {
					cleanup()
					s.mu.Unlock()
					return err
				}
				warnings = append(warnings, fmt.Sprintf(core.Tr("解析 SD UDP 地址 %s 失败: %v", "Failed to resolve SD UDP addr %s: %v"), sdAddrStr, err))
			} else {
				sc, err := net.ListenUDP("udp4", ua)
				if err != nil {
					if cfg.SDPort > 0 {
						cleanup()
						s.mu.Unlock()
						s.logSys("ERROR", fmt.Sprintf(core.Tr("SD UDP 监听 %s 失败: %v", "SD UDP listen on %s failed: %v"), sdAddrStr, err), true)
						return err
					}
					warnings = append(warnings, fmt.Sprintf(core.Tr("TCP 模式下 SD UDP %s 绑定失败（已仅启用 TCP，仍支持 TCP 内携带 SD）: %v", "SD UDP bind on %s failed in TCP mode (continuing TCP-only; SD-over-TCP still supported): %v"), sdAddrStr, err))
				} else {
					sdConn = sc
				}
			}
		}

		if cfg.SDMulticastEnabled && cfg.Host != "127.0.0.1" {
			maddr, merr := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.SDMulticastGroup, strconv.Itoa(effSDPort)))
			if merr == nil {
				if mc, lerr := net.ListenMulticastUDP("udp4", nil, maddr); lerr == nil {
					mcConn = mc
				} else {
					warnings = append(warnings, fmt.Sprintf(core.Tr("加入 SD 组播 %s:%d 失败（已降级单播）: %v", "Failed to join SD multicast %s:%d (fallback to unicast): %v"), cfg.SDMulticastGroup, effSDPort, lerr))
				}
			}
		}
	}

	s.tcpLn = tcpLn
	s.udpConn = udpConn
	s.sdConn = sdConn
	s.mcConn = mcConn
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.running = true
	s.gov.MarkStarted()

	goroutines := 1 // housekeepLoop
	if tcpLn != nil {
		goroutines++
	}
	if udpConn != nil {
		goroutines++
	}
	if sdConn != nil {
		goroutines++
	}
	if mcConn != nil {
		goroutines++
	}
	s.wg.Add(goroutines)
	s.mu.Unlock()

	for _, w := range warnings {
		s.logSys("WARN", w, false)
	}
	s.logSys("START", fmt.Sprintf(core.Tr("SOME/IP 服务已启动: %s (SD=%v 组播=%v)", "SOME/IP server started: %s (SD=%v multicast=%v)"), s.ListenAddr(), cfg.SDEnabled, mcConn != nil), false)

	if tcpLn != nil {
		go s.acceptLoop(tcpLn, stopCh)
	}
	if udpConn != nil {
		go s.udpReadLoop(udpConn, stopCh)
	}
	if sdConn != nil {
		go s.udpReadLoop(sdConn, stopCh)
	}
	if mcConn != nil {
		go s.udpReadLoop(mcConn, stopCh)
	}
	go s.housekeepLoop(stopCh)
	s.emitSnapshot()
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	tcpLn := s.tcpLn
	udpConn := s.udpConn
	sdConn := s.sdConn
	mcConn := s.mcConn
	s.stopCh = nil
	s.tcpLn = nil
	s.udpConn = nil
	s.sdConn = nil
	s.mcConn = nil

	conns := make([]*tcpConnState, 0, len(s.conns))
	for _, cs := range s.conns {
		conns = append(conns, cs)
	}
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	if sdConn != nil {
		_ = sdConn.Close()
	}
	if mcConn != nil {
		_ = mcConn.Close()
	}
	for _, cs := range conns {
		_ = cs.conn.Close()
	}
	s.wg.Wait()

	s.mu.Lock()
	s.conns = make(map[string]*tcpConnState)
	s.subs = make(map[string]*Subscription)
	s.mu.Unlock()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("SOME/IP 服务已停止", "SOME/IP server stopped"), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.sdFindCount.Store(0)
	s.notifSent.Store(0)
	s.errorReplies.Store(0)
	s.offersSent.Store(0)
	s.emitSnapshot()
}

func (s *Server) DisconnectConn(id string) error {
	err := s.gov.DisconnectConn(id)
	s.emitSnapshot()
	return err
}

func (s *Server) UpdateState(speed float32, rpm uint16, driveMode byte, gear byte, cabinTemp, targetTemp float32, acOn bool) {
	s.mu.Lock()
	s.speed = speed
	s.rpm = rpm
	if driveMode <= 2 {
		s.driveMode = driveMode
	}
	s.gear = gear
	s.cabinTemp = cabinTemp
	s.targetTemp = targetTemp
	s.acOn = acOn
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) ServiceState() ServiceStateView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ServiceStateView{
		Speed:          s.speed,
		RPM:            s.rpm,
		DriveMode:      s.driveMode,
		DriveModeName:  DriveModeName(s.driveMode),
		Gear:           s.gear,
		TripResetCount: s.tripResetCount,
		CabinTemp:      s.cabinTemp,
		TargetTemp:     s.targetTemp,
		ACOn:           s.acOn,
	}
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			continue
		}
		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			s.logSys("REJECT", reason, true)
			_ = conn.Close()
			s.emitSnapshot()
			continue
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.connSeq++
		id := fmt.Sprintf("tcp-%d", s.connSeq)
		cs := &tcpConnState{id: id, conn: conn, peer: remote}
		s.conns[id] = cs
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, remote, "TCP SOME/IP", func() { _ = conn.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("TCP 客户端已连接: %s (%s)", "TCP client connected: %s (%s)"), remote, id), false)
		s.emitSnapshot()
		go s.handleTCPConn(cs, stopCh)
	}
}

func (s *Server) handleTCPConn(cs *tcpConnState, stopCh <-chan struct{}) {
	defer func() {
		_ = cs.conn.Close()
		s.mu.Lock()
		delete(s.conns, cs.id)
		for k, sub := range s.subs {
			if sub.ConnID == cs.id {
				delete(s.subs, k)
			}
		}
		s.mu.Unlock()
		s.gov.UnregisterConn(cs.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TCP 客户端已断开: %s (%s)", "TCP client disconnected: %s (%s)"), cs.peer, cs.id), false)
		s.emitSnapshot()
		s.wg.Done()
	}()

	for {
		maxLen := uint32(HeaderPart2Len + s.GetConfig().MaxPayloadBytes)
		msg, raw, err := ReadTCPMessage(cs.conn, maxLen)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			if len(raw) > 0 {
				s.gov.IncError()
				s.gov.TouchConn(cs.id, len(raw), 0, true)
				s.logFrame(core.DirRX, cs.peer, nil, "BAD", err.Error(), raw, true)
				if len(raw) >= HeaderLen {
					if h, herr := DecodeHeader(raw[:HeaderLen]); herr == nil {
						s.sendErrorTCP(cs, h, RetMalformedMessage)
					}
				}
			}
			return
		}
		s.handleIncomingMessage(msg, raw, cs.peer, cs, nil, nil)
	}
}

func (s *Server) udpReadLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			continue
		}
		dgram := append([]byte(nil), buf[:n]...)
		frames, err := SplitDatagramMessages(dgram)
		if err != nil {
			s.gov.IncError()
			s.gov.TouchPeer(raddr.String(), len(dgram), 0, true)
			s.logFrame(core.DirRX, raddr.String(), nil, "BAD", err.Error(), dgram, true)
			if len(frames) == 0 && len(dgram) >= HeaderLen {
				if h, herr := DecodeHeader(dgram[:HeaderLen]); herr == nil && !IsSDHeader(h) {
					s.sendErrorUDP(conn, raddr, h, RetMalformedMessage)
				}
			}
		}
		for _, raw := range frames {
			msg, merr := DecodeMessage(raw)
			if merr != nil {
				s.gov.IncError()
				s.gov.TouchPeer(raddr.String(), len(raw), 0, true)
				s.logFrame(core.DirRX, raddr.String(), nil, "BAD", merr.Error(), raw, true)
				continue
			}
			s.handleIncomingMessage(msg, raw, raddr.String(), nil, conn, raddr)
		}
	}
}

func (s *Server) handleIncomingMessage(msg *Message, raw []byte, peer string, cs *tcpConnState, uconn *net.UDPConn, raddr *net.UDPAddr) {
	h := msg.Header
	sid := h.SessionID
	s.gov.IncRx(len(raw))
	if cs != nil {
		s.gov.TouchConn(cs.id, len(raw), 0, false)
	} else {
		s.gov.TouchPeer(peer, len(raw), 0, false)
	}
	fc := fcLabelForMsg(msg)
	s.logFrame(core.DirRX, peer, &sid, fc, FormatMessageSummary(msg), raw, false)

	// Validate ProtocolVersion = 0x01
	if h.ProtocolVersion != SOMEIPProtoVer {
		s.gov.IncError()
		if !IsSDHeader(h) && (h.MessageType&MsgTypeNoFlagsMask) == MsgTypeRequest {
			s.sendError(h, RetWrongProtocolVersion, cs, uconn, raddr)
		}
		return
	}

	// Route SOME/IP-SD messages
	if IsSDHeader(h) {
		s.handleSDMessage(msg, peer, cs, uconn, raddr)
		return
	}

	baseType := h.MessageType & MsgTypeNoFlagsMask
	opKey := "REQUEST"
	if baseType == MsgTypeRequestNoReturn {
		opKey = "REQUEST_NO_RETURN"
	}
	if s.gov.IsOpDisabled(opKey) {
		s.gov.IncDropped()
		s.logSys("DISABLED", fmt.Sprintf(core.Tr("操作 %s 已被禁用，已忽略来自 %s 的请求", "Operation %s is disabled; ignored request from %s"), opKey, peer), true)
		return
	}
	if !s.sleepInterruptible(s.gov.ResponseDelay()) {
		return
	}
	target := fmt.Sprintf("%s %04X:%04X", peer, h.ServiceID, h.MethodID)
	fo, hit := s.gov.MatchFault(opKey, target)
	if hit {
		s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常注入规则 %s: op=%s action=%s", "Fault rule %s matched: op=%s action=%s"), fo.RuleID, opKey, fo.Action), true)
		switch fo.Action {
		case core.FaultDelay:
			if !s.sleepInterruptible(fo.Delay) {
				return
			}
		case core.FaultDrop:
			s.gov.IncDropped()
			return
		case core.FaultDisconnect:
			if cs != nil {
				_ = cs.conn.Close()
			}
			return
		case core.FaultErrorCode:
			if baseType == MsgTypeRequest {
				rc := parseReturnCode(fo.ErrorCode, RetNotOK)
				s.sendError(h, rc, cs, uconn, raddr)
			}
			return
		}
	}

	// Update client identity on connection/peer tracking
	if cs != nil {
		s.gov.SetConnIdentity(cs.id, fmt.Sprintf("ClientID=0x%04X", h.ClientID))
	} else {
		s.gov.SetPeerIdentity(peer, fmt.Sprintf("ClientID=0x%04X", h.ClientID))
	}

	svc, ok := s.findService(h.ServiceID)
	if !ok {
		if baseType == MsgTypeRequest {
			s.sendError(h, RetUnknownService, cs, uconn, raddr)
		}
		return
	}
	if h.InterfaceVersion != svc.MajorVersion {
		if baseType == MsgTypeRequest {
			s.sendError(h, RetWrongInterfaceVersion, cs, uconn, raddr)
		}
		return
	}
	meth, ok := findMethod(svc, h.MethodID)
	if !ok {
		if baseType == MsgTypeRequest {
			s.sendError(h, RetUnknownMethod, cs, uconn, raddr)
		}
		return
	}

	if meth.Kind == "ff" {
		if baseType != MsgTypeRequestNoReturn {
			if baseType == MsgTypeRequest {
				s.sendError(h, RetWrongMessageType, cs, uconn, raddr)
			}
			return
		}
		s.execFireAndForget(h, msg.Payload)
		return
	}

	// Standard Request / Response method
	if baseType != MsgTypeRequest {
		s.gov.IncError()
		s.logSys("WARN", fmt.Sprintf(core.Tr("方法 0x%04X.%04X 仅接受 REQUEST(0x00)，收到 %s", "Method 0x%04X.%04X expects REQUEST(0x00), got %s"), h.ServiceID, h.MethodID, MessageTypeName(h.MessageType)), true)
		return
	}

	respPayload, rc := s.execRequestResponse(h, msg.Payload)
	if rc != RetOK {
		s.sendError(h, rc, cs, uconn, raddr)
		return
	}
	respFrame := EncodeMessage(Message{
		Header: Header{
			ServiceID:        h.ServiceID,
			MethodID:         h.MethodID,
			ClientID:         h.ClientID,
			SessionID:        h.SessionID,
			ProtocolVersion:  SOMEIPProtoVer,
			InterfaceVersion: h.InterfaceVersion,
			MessageType:      MsgTypeResponse,
			ReturnCode:       RetOK,
		},
		Payload: respPayload,
	})
	s.sendWithFault(respFrame, &sid, "RESPONSE", FormatMessageSummary(&Message{Header: Header{ServiceID: h.ServiceID, MethodID: h.MethodID, SessionID: h.SessionID, MessageType: MsgTypeResponse, ReturnCode: RetOK}, Payload: respPayload}), fo, cs, uconn, raddr, false)
}

func (s *Server) execFireAndForget(h Header, _ []byte) {
	if h.ServiceID == 0x1234 && h.MethodID == 0x0003 {
		s.mu.Lock()
		s.tripResetCount++
		cnt := s.tripResetCount
		s.mu.Unlock()
		s.logSys("METHOD", fmt.Sprintf(core.Tr("执行 ResetTrip (Fire&Forget)，累计次数=%d", "Executed ResetTrip (Fire&Forget), total=%d"), cnt), false)
		s.emitSnapshot()
	}
}

func (s *Server) execRequestResponse(h Header, payload []byte) ([]byte, byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch h.ServiceID {
	case 0x1234: // VehicleState
		switch h.MethodID {
		case 0x0001: // GetSpeed
			return EncodeFloat32BE(s.speed), RetOK
		case 0x0002: // SetDriveMode
			if len(payload) != 1 || payload[0] > 2 {
				return nil, RetMalformedMessage
			}
			s.driveMode = payload[0]
			return []byte{s.driveMode}, RetOK
		}
	case 0x2000: // ClimateControl
		switch h.MethodID {
		case 0x0001: // GetCabinTemp
			return EncodeFloat32BE(s.cabinTemp), RetOK
		case 0x0002: // SetTargetTemp
			if len(payload) != 4 {
				return nil, RetMalformedMessage
			}
			v, ok := DecodeFloat32BE(payload)
			if !ok {
				return nil, RetMalformedMessage
			}
			s.targetTemp = v
			return EncodeFloat32BE(s.targetTemp), RetOK
		case 0x0003: // ToggleAC
			s.acOn = !s.acOn
			var b byte
			if s.acOn {
				b = 1
			}
			return []byte{b}, RetOK
		}
	}
	// Custom configured methods echo payload with E_OK
	return append([]byte(nil), payload...), RetOK
}

func (s *Server) handleSDMessage(msg *Message, peer string, cs *tcpConnState, uconn *net.UDPConn, raddr *net.UDPAddr) {
	sd, err := DecodeSDMessage(msg)
	if err != nil {
		s.gov.IncError()
		s.logSys("ERROR", fmt.Sprintf(core.Tr("解析 SOME/IP-SD 失败: %v", "Failed to decode SOME/IP-SD: %v"), err), true)
		return
	}
	if raddr != nil {
		s.mu.Lock()
		s.sdPeers[peer] = raddr
		s.mu.Unlock()
	}

	var replyEntries []SDEntry
	var replyOpts []SDOption

	for _, e := range sd.Entries {
		switch e.Type {
		case SDEntryFindService:
			s.sdFindCount.Add(1)
			if s.gov.IsOpDisabled("SD_FIND") {
				s.gov.IncDropped()
				continue
			}
			target := fmt.Sprintf("%s %04X:FIND", peer, e.ServiceID)
			if fo, hit := s.gov.MatchFault("SD_FIND", target); hit {
				s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常注入规则 %s: op=SD_FIND action=%s", "Fault rule %s matched: op=SD_FIND action=%s"), fo.RuleID, fo.Action), true)
				if fo.Action == core.FaultDrop {
					s.gov.IncDropped()
					continue
				}
				if fo.Action == core.FaultDelay {
					if !s.sleepInterruptible(fo.Delay) {
						return
					}
				}
			}
			if !s.sleepInterruptible(s.gov.ResponseDelay()) {
				return
			}
			matches := s.matchServicesForFind(e)
			for _, svc := range matches {
				ent, opts := s.buildOfferEntry(svc, len(replyOpts), s.GetConfig().OfferTTL, peer)
				replyEntries = append(replyEntries, ent)
				replyOpts = append(replyOpts, opts...)
			}

		case SDEntrySubscribeEventgroup:
			if e.TTL == 0 {
				s.handleStopSubscribe(e, peer, cs, raddr)
				continue
			}
			if s.gov.IsOpDisabled("SD_SUBSCRIBE") {
				s.gov.IncDropped()
				continue
			}
			target := fmt.Sprintf("%s %04X:%04X", peer, e.ServiceID, e.EventgroupID)
			if fo, hit := s.gov.MatchFault("SD_SUBSCRIBE", target); hit {
				s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常注入规则 %s: op=SD_SUBSCRIBE action=%s", "Fault rule %s matched: op=SD_SUBSCRIBE action=%s"), fo.RuleID, fo.Action), true)
				if fo.Action == core.FaultDrop {
					s.gov.IncDropped()
					continue
				}
				if fo.Action == core.FaultDelay {
					if !s.sleepInterruptible(fo.Delay) {
						return
					}
				}
				if fo.Action == core.FaultErrorCode {
					replyEntries = append(replyEntries, SDEntry{
						Type:         SDEntrySubscribeAck,
						ServiceID:    e.ServiceID,
						InstanceID:   e.InstanceID,
						MajorVersion: e.MajorVersion,
						TTL:          0, // NACK
						Counter:      e.Counter,
						EventgroupID: e.EventgroupID,
					})
					continue
				}
			}
			ack := s.handleSubscribe(e, sd.Options, peer, cs, raddr)
			replyEntries = append(replyEntries, ack)
		}
	}

	if len(replyEntries) > 0 {
		s.sendSD(replyEntries, replyOpts, cs, uconn, raddr)
	}
	s.emitSnapshot()
}

func (s *Server) matchServicesForFind(e SDEntry) []ServiceDef {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []ServiceDef
	for _, svc := range s.cfg.Services {
		if e.ServiceID != SDAnyServiceID && e.ServiceID != svc.ServiceID {
			continue
		}
		if e.InstanceID != SDAnyInstanceID && e.InstanceID != svc.InstanceID {
			continue
		}
		if e.MajorVersion != SDAnyMajorVer && e.MajorVersion != svc.MajorVersion {
			continue
		}
		if e.MinorVersion != SDAnyMinorVer && e.MinorVersion != svc.MinorVersion {
			continue
		}
		out = append(out, svc)
	}
	return out
}

func (s *Server) advertiseIP(peer string) string {
	s.mu.RLock()
	host := s.cfg.Host
	s.mu.RUnlock()
	if host != "" && host != "0.0.0.0" && host != "::" {
		return host
	}
	if ph, _, err := net.SplitHostPort(peer); err == nil {
		ip := net.ParseIP(ph)
		if ip != nil && ip.IsLoopback() {
			return "127.0.0.1"
		}
	}
	return "127.0.0.1"
}

func (s *Server) buildOfferEntry(svc ServiceDef, optStartIdx int, ttl uint32, peer string) (SDEntry, []SDOption) {
	ip := s.advertiseIP(peer)
	s.mu.RLock()
	port := uint16(s.cfg.Port)
	hasTCP := s.tcpLn != nil
	hasUDP := s.udpConn != nil
	s.mu.RUnlock()
	var opts []SDOption
	if hasTCP {
		opts = append(opts, NewIPv4EndpointOption(ip, L4ProtoTCP, port))
	}
	if hasUDP {
		opts = append(opts, NewIPv4EndpointOption(ip, L4ProtoUDP, port))
	}
	if len(opts) == 0 {
		opts = append(opts, NewIPv4EndpointOption(ip, L4ProtoUDP, port))
	}
	ent := SDEntry{
		Type:           SDEntryOfferService,
		IndexFirstOpt:  byte(optStartIdx),
		IndexSecondOpt: 0,
		NumFirstOpt:    byte(len(opts)),
		NumSecondOpt:   0,
		ServiceID:      svc.ServiceID,
		InstanceID:     svc.InstanceID,
		MajorVersion:   svc.MajorVersion,
		TTL:            ttl,
		MinorVersion:   svc.MinorVersion,
	}
	return ent, opts
}

func (s *Server) handleSubscribe(e SDEntry, opts []SDOption, peer string, cs *tcpConnState, raddr *net.UDPAddr) SDEntry {
	svc, ok := s.findService(e.ServiceID)
	if !ok || (e.InstanceID != SDAnyInstanceID && e.InstanceID != svc.InstanceID) || e.MajorVersion != svc.MajorVersion || !hasEventgroup(svc, e.EventgroupID) {
		s.logSys("SD_NACK", fmt.Sprintf(core.Tr("拒绝订阅 0x%04X/EG 0x%04X (来自 %s): 服务/事件组或版本不匹配", "Rejected subscribe 0x%04X/EG 0x%04X (from %s): service/eventgroup or version mismatch"), e.ServiceID, e.EventgroupID, peer), true)
		return SDEntry{
			Type:         SDEntrySubscribeAck,
			ServiceID:    e.ServiceID,
			InstanceID:   e.InstanceID,
			MajorVersion: e.MajorVersion,
			TTL:          0,
			Counter:      e.Counter,
			EventgroupID: e.EventgroupID,
		}
	}

	epIP := ""
	epPort := uint16(0)
	l4Proto := byte(0)

	// Parse first referenced IPv4 Endpoint option
	if e.NumFirstOpt > 0 {
		idx := int(e.IndexFirstOpt)
		end := idx + int(e.NumFirstOpt)
		if end > len(opts) {
			end = len(opts)
		}
		for i := idx; i < end; i++ {
			if opts[i].Type == SDOptionIPv4Endpoint || opts[i].Type == SDOptionIPv6Endpoint {
				epIP = opts[i].IP
				epPort = opts[i].Port
				l4Proto = opts[i].L4Proto
				break
			}
		}
	}

	var matchedConnID string
	var subUDP *net.UDPAddr

	if cs != nil {
		// Subscription arrived over TCP
		matchedConnID = cs.id
		if h, p, err := net.SplitHostPort(cs.peer); err == nil {
			epIP = h
			if pn, perr := strconv.Atoi(p); perr == nil {
				epPort = uint16(pn)
			}
		}
		l4Proto = L4ProtoTCP
	} else if l4Proto == L4ProtoTCP && epIP != "" && epPort > 0 {
		targetAddr := net.JoinHostPort(epIP, strconv.Itoa(int(epPort)))
		s.mu.RLock()
		for _, c := range s.conns {
			if c.peer == targetAddr {
				matchedConnID = c.id
				break
			}
		}
		// Fallback: match by remote IP if ephemeral port mismatch (NAT)
		if matchedConnID == "" {
			for _, c := range s.conns {
				if ch, _, err := net.SplitHostPort(c.peer); err == nil && ch == epIP {
					matchedConnID = c.id
					break
				}
			}
		}
		s.mu.RUnlock()
		if matchedConnID == "" {
			s.logSys("SD_NACK", fmt.Sprintf(core.Tr("TCP 订阅 0x%04X/EG 0x%04X 失败: 未找到 TCP 连接 %s", "TCP subscribe 0x%04X/EG 0x%04X failed: no TCP connection %s"), e.ServiceID, e.EventgroupID, targetAddr), true)
			return SDEntry{
				Type:         SDEntrySubscribeAck,
				ServiceID:    e.ServiceID,
				InstanceID:   e.InstanceID,
				MajorVersion: e.MajorVersion,
				TTL:          0,
				Counter:      e.Counter,
				EventgroupID: e.EventgroupID,
			}
		}
	} else {
		// UDP subscription
		l4Proto = L4ProtoUDP
		if epIP != "" && epPort > 0 {
			if ua, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(epIP, strconv.Itoa(int(epPort)))); err == nil {
				subUDP = ua
			}
		}
		if subUDP == nil && raddr != nil {
			subUDP = raddr
			epIP = raddr.IP.String()
			epPort = uint16(raddr.Port)
		}
	}

	exp := time.Now().Add(time.Duration(e.TTL) * time.Second)
	key := fmt.Sprintf("%04X|%04X|%04X|%s:%d|%d", e.ServiceID, e.InstanceID, e.EventgroupID, epIP, epPort, l4Proto)
	sub := &Subscription{
		Key:          key,
		ServiceID:    e.ServiceID,
		ServiceName:  svc.Name,
		InstanceID:   e.InstanceID,
		EventgroupID: e.EventgroupID,
		MajorVersion: e.MajorVersion,
		Peer:         peer,
		EndpointIP:   epIP,
		EndpointPort: epPort,
		L4Proto:      l4Proto,
		L4ProtoName:  L4ProtoName(l4Proto),
		TTL:          e.TTL,
		Counter:      e.Counter,
		ExpiresAt:    exp.Format("15:04:05"),
		ConnID:       matchedConnID,
		expiresAt:    exp,
		udpAddr:      subUDP,
	}
	s.mu.Lock()
	s.subs[key] = sub
	s.mu.Unlock()
	s.logSys("SD_SUB", fmt.Sprintf(core.Tr("已接受订阅 %s(0x%04X)/EG 0x%04X -> %s:%d (%s) TTL=%ds", "Accepted subscribe %s(0x%04X)/EG 0x%04X -> %s:%d (%s) TTL=%ds"), svc.Name, e.ServiceID, e.EventgroupID, epIP, epPort, L4ProtoName(l4Proto), e.TTL), false)
	return SDEntry{
		Type:         SDEntrySubscribeAck,
		ServiceID:    e.ServiceID,
		InstanceID:   svc.InstanceID,
		MajorVersion: svc.MajorVersion,
		TTL:          e.TTL,
		Counter:      e.Counter,
		EventgroupID: e.EventgroupID,
	}
}

func (s *Server) handleStopSubscribe(e SDEntry, peer string, cs *tcpConnState, raddr *net.UDPAddr) {
	removed := 0
	s.mu.Lock()
	for k, sub := range s.subs {
		if sub.ServiceID != e.ServiceID || sub.EventgroupID != e.EventgroupID {
			continue
		}
		if cs != nil && sub.ConnID == cs.id {
			delete(s.subs, k)
			removed++
		} else if raddr != nil && (sub.Peer == peer || (sub.udpAddr != nil && sub.udpAddr.IP.Equal(raddr.IP))) {
			delete(s.subs, k)
			removed++
		}
	}
	s.mu.Unlock()
	s.logSys("SD_UNSUB", fmt.Sprintf(core.Tr("收到 StopSubscribe 0x%04X/EG 0x%04X (%s)，移除 %d 项订阅", "Received StopSubscribe 0x%04X/EG 0x%04X (%s), removed %d subscription(s)"), e.ServiceID, e.EventgroupID, peer, removed), false)
}

func (s *Server) nextSDSession() (uint16, byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sid := s.sdSession
	var flags byte = SDFlagUnicast
	if s.sdReboot {
		flags |= SDFlagReboot
	}
	if s.sdSession == 0xFFFF {
		s.sdSession = 1
		s.sdReboot = false
	} else {
		s.sdSession++
	}
	return sid, flags
}

func (s *Server) nextNotifSession(serviceID, eventID uint16) uint16 {
	k := (uint32(serviceID) << 16) | uint32(eventID)
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.notifSeq[k] + 1
	if n == 0 {
		n = 1
	}
	s.notifSeq[k] = n
	return n
}

func (s *Server) sendSD(entries []SDEntry, opts []SDOption, cs *tcpConnState, uconn *net.UDPConn, raddr *net.UDPAddr) {
	sid, flags := s.nextSDSession()
	raw, err := EncodeSDMessage(sid, SDMessage{Flags: flags, Entries: entries, Options: opts})
	if err != nil {
		return
	}
	msg, _ := DecodeMessage(raw)
	sum := FormatMessageSummary(msg)
	if cs != nil {
		if err := cs.writeFrame(raw); err == nil {
			s.gov.IncTx(len(raw))
			s.gov.TouchConn(cs.id, 0, len(raw), false)
			s.logFrame(core.DirTX, cs.peer, &sid, "SD", sum, raw, false)
			s.offersSent.Add(1)
		}
		return
	}
	conn := uconn
	if conn == nil {
		s.mu.RLock()
		if s.sdConn != nil {
			conn = s.sdConn
		} else {
			conn = s.udpConn
		}
		s.mu.RUnlock()
	}
	if conn == nil || raddr == nil {
		return
	}
	if _, err := conn.WriteToUDP(raw, raddr); err == nil {
		s.gov.IncTx(len(raw))
		s.gov.TouchPeer(raddr.String(), 0, len(raw), false)
		s.logFrame(core.DirTX, raddr.String(), &sid, "SD", sum, raw, false)
		s.offersSent.Add(1)
	}
}

// SendOffer manually broadcasts/unicasts OfferService (or StopOfferService if stop=true).
func (s *Server) SendOffer(serviceID uint16, stop bool) error {
	if !s.IsRunning() {
		return errors.New(core.Tr("SOME/IP 服务端未启动", "SOME/IP server not running"))
	}
	cfg := s.GetConfig()
	var targets []*net.UDPAddr
	if cfg.SDMulticastEnabled && cfg.Host != "127.0.0.1" {
		if ma, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.SDMulticastGroup, strconv.Itoa(cfg.effectiveSDPort()))); err == nil {
			targets = append(targets, ma)
		}
	}
	s.mu.RLock()
	for _, p := range s.sdPeers {
		targets = append(targets, p)
	}
	var tcpConns []*tcpConnState
	for _, c := range s.conns {
		tcpConns = append(tcpConns, c)
	}
	var svcs []ServiceDef
	for _, svc := range s.cfg.Services {
		if serviceID == 0 || serviceID == SDAnyServiceID || svc.ServiceID == serviceID {
			svcs = append(svcs, svc)
		}
	}
	s.mu.RUnlock()

	if len(svcs) == 0 {
		return fmt.Errorf(core.Tr("未找到服务 0x%04X", "Service 0x%04X not found"), serviceID)
	}
	ttl := cfg.OfferTTL
	if stop {
		ttl = 0
	}
	for _, ta := range targets {
		var entries []SDEntry
		var opts []SDOption
		for _, svc := range svcs {
			ent, eo := s.buildOfferEntry(svc, len(opts), ttl, ta.String())
			entries = append(entries, ent)
			opts = append(opts, eo...)
		}
		s.sendSD(entries, opts, nil, nil, ta)
	}
	// If no UDP peers exist, still emit Offer over any active TCP connections (helpful in TCP-only setups).
	if len(targets) == 0 && len(tcpConns) > 0 {
		for _, cs := range tcpConns {
			var entries []SDEntry
			var opts []SDOption
			for _, svc := range svcs {
				ent, eo := s.buildOfferEntry(svc, len(opts), ttl, cs.peer)
				entries = append(entries, ent)
				opts = append(opts, eo...)
			}
			s.sendSD(entries, opts, cs, nil, nil)
		}
	}
	s.emitSnapshot()
	return nil
}

// PushEvent pushes a NOTIFICATION (0x02) event to all active subscribers of (serviceID, eventgroupID).
func (s *Server) PushEvent(serviceID, eventgroupID, eventID uint16, payload []byte) (int, error) {
	if !s.IsRunning() {
		return 0, errors.New(core.Tr("SOME/IP 服务端未启动", "SOME/IP server not running"))
	}
	if s.gov.IsOpDisabled("NOTIFICATION") {
		s.gov.IncDropped()
		return 0, errors.New(core.Tr("NOTIFICATION 已被禁用", "NOTIFICATION is disabled"))
	}
	svc, ok := s.findService(serviceID)
	if !ok {
		return 0, fmt.Errorf(core.Tr("未知服务 0x%04X", "Unknown service 0x%04X"), serviceID)
	}
	if eventID == 0 {
		for _, eg := range svc.Eventgroups {
			if eg.EventgroupID == eventgroupID && len(eg.Events) > 0 {
				eventID = eg.Events[0].EventID
				break
			}
		}
	}
	if len(payload) == 0 {
		payload = s.buildDemoEventPayload(serviceID, eventID)
	}

	s.mu.RLock()
	var targets []*Subscription
	now := time.Now()
	for _, sub := range s.subs {
		if sub.ServiceID == serviceID && sub.EventgroupID == eventgroupID && now.Before(sub.expiresAt) {
			cp := *sub
			targets = append(targets, &cp)
		}
	}
	s.mu.RUnlock()

	sid := s.nextNotifSession(serviceID, eventID)
	msg := Message{
		Header: Header{
			ServiceID:        serviceID,
			MethodID:         eventID,
			ClientID:         0x0000,
			SessionID:        sid,
			ProtocolVersion:  SOMEIPProtoVer,
			InterfaceVersion: svc.MajorVersion,
			MessageType:      MsgTypeNotification,
			ReturnCode:       RetOK,
		},
		Payload: payload,
	}
	raw := EncodeMessage(msg)
	sum := FormatMessageSummary(&msg)
	sent := 0

	for _, sub := range targets {
		target := fmt.Sprintf("%s:%d %04X:%04X", sub.EndpointIP, sub.EndpointPort, serviceID, eventID)
		fo, hit := s.gov.MatchFault("NOTIFICATION", target)
		if hit && fo.Action == core.FaultDrop {
			s.gov.IncDropped()
			continue
		}
		if sub.ConnID != "" {
			s.mu.RLock()
			cs := s.conns[sub.ConnID]
			s.mu.RUnlock()
			if cs != nil {
				s.sendWithFault(raw, &sid, "NOTIFY", sum, fo, cs, nil, nil, false)
				sent++
			}
		} else if sub.udpAddr != nil {
			s.mu.RLock()
			uconn := s.udpConn
			if uconn == nil {
				uconn = s.sdConn
			}
			s.mu.RUnlock()
			if uconn != nil {
				s.sendWithFault(raw, &sid, "NOTIFY", sum, fo, nil, uconn, sub.udpAddr, false)
				sent++
			}
		}
	}
	if sent > 0 {
		s.notifSent.Add(uint64(sent))
		s.emitSnapshot()
	}
	return sent, nil
}

func (s *Server) buildDemoEventPayload(serviceID, eventID uint16) []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if serviceID == 0x1234 && eventID == 0x8001 {
		return EncodeSpeedEvent(s.speed, s.rpm, s.driveMode, s.gear)
	}
	if serviceID == 0x2000 && eventID == 0x8001 {
		return EncodeTempEvent(s.cabinTemp, s.targetTemp, s.acOn)
	}
	return []byte("OK")
}

func (s *Server) sendError(req Header, rc byte, cs *tcpConnState, uconn *net.UDPConn, raddr *net.UDPAddr) {
	s.errorReplies.Add(1)
	s.gov.IncError()
	msg := Message{
		Header: Header{
			ServiceID:        req.ServiceID,
			MethodID:         req.MethodID,
			ClientID:         req.ClientID,
			SessionID:        req.SessionID,
			ProtocolVersion:  SOMEIPProtoVer,
			InterfaceVersion: req.InterfaceVersion,
			MessageType:      MsgTypeError,
			ReturnCode:       rc,
		},
	}
	raw := EncodeMessage(msg)
	sid := req.SessionID
	sum := FormatMessageSummary(&msg)
	s.sendWithFault(raw, &sid, "ERROR", sum, core.FaultOutcome{}, cs, uconn, raddr, true)
}

func (s *Server) sendErrorTCP(cs *tcpConnState, req Header, rc byte) {
	s.sendError(req, rc, cs, nil, nil)
}

func (s *Server) sendErrorUDP(uconn *net.UDPConn, raddr *net.UDPAddr, req Header, rc byte) {
	s.sendError(req, rc, nil, uconn, raddr)
}

func (s *Server) sendWithFault(raw []byte, sid *uint16, fc, summary string, fo core.FaultOutcome, cs *tcpConnState, uconn *net.UDPConn, raddr *net.UDPAddr, isErr bool) {
	out := raw
	if fo.Action == core.FaultCorruptChecksum {
		out = core.ApplyFrameFault(fo.Action, raw, 12) // flip ProtocolVersion byte (SOME/IP has no CRC)
		fc += "-FAULT"
		summary = core.Tr("异常注入(破坏报头版本): ", "Fault(corrupt ProtoVer): ") + summary
		isErr = true
	} else if fo.Action == core.FaultTruncate {
		out = core.ApplyFrameFault(fo.Action, raw)
		fc += "-FAULT"
		summary = core.Tr("异常注入(截断): ", "Fault(truncate): ") + summary
		isErr = true
	}
	if cs != nil {
		if err := cs.writeFrame(out); err != nil {
			return
		}
		s.gov.IncTx(len(out))
		s.gov.TouchConn(cs.id, 0, len(out), isErr)
		s.logFrame(core.DirTX, cs.peer, sid, fc, summary, out, isErr)
		return
	}
	if uconn != nil && raddr != nil {
		if _, err := uconn.WriteToUDP(out, raddr); err != nil {
			return
		}
		s.gov.IncTx(len(out))
		s.gov.TouchPeer(raddr.String(), 0, len(out), isErr)
		s.logFrame(core.DirTX, raddr.String(), sid, fc, summary, out, isErr)
	}
}

func (s *Server) housekeepLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	tk := time.NewTicker(250 * time.Millisecond)
	defer tk.Stop()
	lastOffer := time.Now()
	lastEvent := time.Now()
	lastSim := make(map[string]time.Time)

	for {
		select {
		case <-stopCh:
			return
		case <-tk.C:
			now := time.Now()
			// Expire TTL-elapsed subscriptions
			s.mu.Lock()
			expired := 0
			for k, sub := range s.subs {
				if now.After(sub.expiresAt) {
					delete(s.subs, k)
					expired++
				}
			}
			cfg := s.cfg
			hasSubs := len(s.subs) > 0
			var subGroups [][2]uint16
			if hasSubs {
				seen := make(map[uint32]bool)
				for _, sub := range s.subs {
					key := (uint32(sub.ServiceID) << 16) | uint32(sub.EventgroupID)
					if !seen[key] {
						seen[key] = true
						subGroups = append(subGroups, [2]uint16{sub.ServiceID, sub.EventgroupID})
					}
				}
			}
			s.mu.Unlock()
			if expired > 0 {
				s.logSys("SD_EXP", fmt.Sprintf(core.Tr("已过期清理 %d 项事件订阅", "Expired and removed %d subscription(s)"), expired), false)
				s.emitSnapshot()
			}

			// Periodic OfferService announcement
			if cfg.SDEnabled && cfg.OfferIntervalMs > 0 && now.Sub(lastOffer) >= time.Duration(cfg.OfferIntervalMs)*time.Millisecond {
				lastOffer = now
				_ = s.SendOffer(0, false)
			}

			// Periodic Eventgroup notification push
			if cfg.EventIntervalMs > 0 && hasSubs && now.Sub(lastEvent) >= time.Duration(cfg.EventIntervalMs)*time.Millisecond {
				lastEvent = now
				for _, g := range subGroups {
					_, _ = s.PushEvent(g[0], g[1], 0, nil)
				}
			}

			// Governance simulation rules
			rules := s.gov.GetConfig().SimRules
			for _, r := range rules {
				if !r.Enabled || r.Target == "" {
					continue
				}
				if prev, ok := lastSim[r.ID]; ok && now.Sub(prev) < time.Duration(r.IntervalMs)*time.Millisecond {
					continue
				}
				lastSim[r.ID] = now
				s.mu.Lock()
				s.simTick++
				cur := s.simCur[r.Target]
				next := core.EvalSimValue(r, cur, s.simTick)
				s.simCur[r.Target] = next
				var pushSvc, pushEG uint16
				switch strings.ToLower(r.Target) {
				case "vehiclestate.speed", "speed":
					s.speed = float32(next)
					s.rpm = uint16(800 + next*35)
					pushSvc, pushEG = 0x1234, 0x0001
				case "climatecontrol.temp", "cabintemp", "temp":
					s.cabinTemp = float32(next)
					pushSvc, pushEG = 0x2000, 0x0001
				}
				s.mu.Unlock()
				if r.AutoPush && pushSvc != 0 {
					_, _ = s.PushEvent(pushSvc, pushEG, 0, nil)
				}
			}
		}
	}
}

func (s *Server) sleepInterruptible(d time.Duration) bool {
	if d <= 0 {
		return true
	}
	s.mu.RLock()
	ch := s.stopCh
	s.mu.RUnlock()
	if ch == nil {
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ch:
		return false
	}
}

func (s *Server) findService(id uint16) (ServiceDef, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, svc := range s.cfg.Services {
		if svc.ServiceID == id {
			return svc, true
		}
	}
	return ServiceDef{}, false
}

func findMethod(svc ServiceDef, id uint16) (MethodDef, bool) {
	for _, m := range svc.Methods {
		if m.MethodID == id {
			return m, true
		}
	}
	return MethodDef{}, false
}

func hasEventgroup(svc ServiceDef, egID uint16) bool {
	for _, eg := range svc.Eventgroups {
		if eg.EventgroupID == egID {
			return true
		}
	}
	return false
}

func parseReturnCode(s string, fallback byte) byte {
	t := strings.TrimSpace(strings.ToLower(s))
	if t == "" {
		return fallback
	}
	t = strings.TrimPrefix(t, "0x")
	if v, err := strconv.ParseUint(t, 16, 8); err == nil {
		return byte(v)
	}
	if v, err := strconv.ParseUint(strings.TrimSpace(s), 10, 8); err == nil {
		return byte(v)
	}
	return fallback
}

func fcLabelForMsg(msg *Message) string {
	if msg == nil {
		return "BAD"
	}
	if IsSDHeader(msg.Header) {
		return "SD"
	}
	switch msg.Header.MessageType & MsgTypeNoFlagsMask {
	case MsgTypeRequest:
		return "REQUEST"
	case MsgTypeRequestNoReturn:
		return "NO_RET"
	case MsgTypeNotification:
		return "NOTIFY"
	case MsgTypeResponse:
		return "RESPONSE"
	case MsgTypeError:
		return "ERROR"
	default:
		return fmt.Sprintf("0x%02X", msg.Header.MessageType)
	}
}

func (s *Server) ListSubscriptions() []Subscription {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Subscription, 0, len(s.subs))
	for _, sub := range s.subs {
		out = append(out, *sub)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func (s *Server) SnapshotMap() map[string]any {
	cfg := s.GetConfig()
	includeUDP := cfg.Transport == "udp" || cfg.Transport == "both"
	st, conns := s.gov.Snapshot(includeUDP)
	subs := s.ListSubscriptions()
	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"state":      s.ServiceState(),
		"subs":       subs,
		"conns":      conns,
		"stats": map[string]any{
			"startedAt":     st.StartedAt,
			"uptimeSec":     st.UptimeSec,
			"activeConns":   st.ActiveConns,
			"totalRx":       st.TotalRx,
			"totalTx":       st.TotalTx,
			"rxBytes":       st.RxBytes,
			"txBytes":       st.TxBytes,
			"totalErrors":   st.TotalErrors,
			"droppedFrames": st.DroppedFrames,
			"rejectedConns": st.RejectedConns,
			"faultHits":     st.FaultHits,
			"lastSummary":   st.LastSummary,
			"sdFindCount":   s.sdFindCount.Load(),
			"activeSubs":    len(subs),
			"notifSent":     s.notifSent.Load(),
			"errorReplies":  s.errorReplies.Load(),
			"offersSent":    s.offersSent.Load(),
		},
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("someip:data", s.SnapshotMap())
	}
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      s.ListenAddr(),
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) logFrame(dir core.Direction, peer string, sid *uint16, fc, summary string, raw []byte, isErr bool) {
	s.gov.SetLastSummary(summary)
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		TxID:      sid,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields:    DescribeSOMEIPFields(raw),
		IsError:   isErr,
	})
}
