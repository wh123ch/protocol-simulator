package gbt28181

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/rtp"
)

type deviceState struct {
	rec        DeviceRecord
	udpAddr    *net.UDPAddr
	tcpConn    net.Conn
	tcpWriteMu *sync.Mutex
	connID     string
	lastSeen   time.Time
}

type catalogAccum struct {
	sumNum int
	items  map[string]ChannelInfo
}

type serverMediaSession struct {
	info         StreamSessionInfo
	callID       string
	toHeader     string
	fromHeader   string
	reqURI       string
	cseq         int
	ssrcNum      uint32
	tracker      *rtp.SeqTracker
	udpConn      *net.UDPConn
	tcpLn        net.Listener
	tcpConn      net.Conn
	stopCh       chan struct{}
	stopped      atomic.Bool
	psBuf        bytes.Buffer
	lastPacketAt time.Time
	mu           sync.Mutex
}

// Server implements a GB/T 28181-2016/2022 signaling platform (SIP server + PS/RTP receiver).
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu           sync.RWMutex
	cfg          ServerConfig
	running      bool
	stopCh       chan struct{}
	udpConn      *net.UDPConn
	tcpLn        net.Listener
	rawConns     map[net.Conn]string
	connWriteMus map[net.Conn]*sync.Mutex
	listenAddr   string
	transportAct string

	nonces       map[string]time.Time
	devices      map[string]*deviceState
	catalogParts map[string]*catalogAccum
	alarms       []AlarmRecord
	sessions     map[string]*serverMediaSession

	pendMu  sync.Mutex
	pending map[string]chan Message

	recMu   sync.Mutex
	recPS   bytes.Buffer
	recH264 bytes.Buffer

	cseq     atomic.Int32
	ssrcSeq  atomic.Uint32
	connSeq  atomic.Uint64
	authChal atomic.Uint64
	authFail atomic.Uint64
	keepCnt  atomic.Uint64
	ptzCnt   atomic.Uint64
	rtpPkts  atomic.Uint64
	psPacks  atomic.Uint64
	pesPkts  atomic.Uint64
	h264Frms atomic.Uint64
	wg       sync.WaitGroup
}

// NewServer creates a stopped GB/T 28181 platform server.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:         host,
		gov:          core.NewServerGov(cfg.Governance),
		cfg:          cfg,
		rawConns:     make(map[net.Conn]string),
		connWriteMus: make(map[net.Conn]*sync.Mutex),
		nonces:       make(map[string]time.Time),
		devices:      make(map[string]*deviceState),
		catalogParts: make(map[string]*catalogAccum),
		sessions:     make(map[string]*serverMediaSession),
		pending:      make(map[string]chan Message),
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
	s.gov.SetConfig(g)
	s.mu.Lock()
	s.cfg.Governance = s.gov.GetConfig()
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.authChal.Store(0)
	s.authFail.Store(0)
	s.keepCnt.Store(0)
	s.ptzCnt.Store(0)
	s.rtpPkts.Store(0)
	s.psPacks.Store(0)
	s.pesPkts.Store(0)
	s.h264Frms.Store(0)
	s.recMu.Lock()
	s.recPS.Reset()
	s.recH264.Reset()
	s.recMu.Unlock()
	s.emitSnapshot()
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) ClearAlarms() {
	s.mu.Lock()
	s.alarms = nil
	s.mu.Unlock()
	s.emitSnapshot()
}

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

func (s *Server) logSIP(dir core.Direction, peer string, m Message, raw []byte, isErr bool) {
	if s.host == nil {
		return
	}
	fc := m.Method
	if m.IsResponse {
		fc = fmt.Sprintf("%d", m.StatusCode)
	}
	redacted := RedactRawSIP(raw)
	sum := formatSIPSummary(m)
	s.gov.SetLastSummary(sum)
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    core.FormatHexBytes(redacted),
		Fields:    DescribeSIPFields(m),
		IsError:   isErr,
	})
}

func (s *Server) emitSnapshot() {
	if s.host == nil {
		return
	}
	s.host.Emit("gbt28181:server", s.SnapshotMap())
}

// Start binds UDP and/or TCP SIP listeners per cfg.Transport.
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("GB/T 28181 平台已在运行", "GB/T 28181 platform already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	var udpConn *net.UDPConn
	var tcpLn net.Listener
	var boundAddr string

	wantUDP := cfg.Transport == "udp" || cfg.Transport == "both"
	wantTCP := cfg.Transport == "tcp" || cfg.Transport == "both"

	if wantUDP {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		uc, err := net.ListenUDP("udp", ua)
		if err != nil {
			return fmt.Errorf(core.Tr("监听 SIP/UDP %s 失败: %w", "Failed to listen SIP/UDP %s: %w"), addr, err)
		}
		udpConn = uc
		boundAddr = uc.LocalAddr().String()
	}

	if wantTCP {
		tcpAddr := addr
		if udpConn != nil && cfg.Port == 0 {
			tcpAddr = udpConn.LocalAddr().String()
		}
		ln, err := net.Listen("tcp", tcpAddr)
		if err != nil {
			if udpConn != nil {
				_ = udpConn.Close()
			}
			return fmt.Errorf(core.Tr("监听 SIP/TCP %s 失败: %w", "Failed to listen SIP/TCP %s: %w"), tcpAddr, err)
		}
		tcpLn = ln
		if boundAddr == "" {
			boundAddr = ln.Addr().String()
		}
	}

	stopCh := make(chan struct{})
	s.mu.Lock()
	s.running = true
	s.stopCh = stopCh
	s.udpConn = udpConn
	s.tcpLn = tcpLn
	s.listenAddr = boundAddr
	s.transportAct = strings.ToUpper(cfg.Transport)
	s.rawConns = make(map[net.Conn]string)
	s.connWriteMus = make(map[net.Conn]*sync.Mutex)
	s.mu.Unlock()

	s.gov.MarkStarted()
	if udpConn != nil {
		s.wg.Add(1)
		go s.udpLoop(udpConn, stopCh)
	}
	if tcpLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(tcpLn, stopCh)
	}
	s.logSys("START", boundAddr, fmt.Sprintf(core.Tr("GB/T 28181 平台已启动 (%s %s, ServerID=%s)", "GB/T 28181 platform started (%s %s, ServerID=%s)"), strings.ToUpper(cfg.Transport), boundAddr, cfg.ServerID), false)
	s.emitSnapshot()
	return nil
}

// Stop closes all listeners, TCP connections, and active media receivers, then waits for goroutines.
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	s.stopCh = nil
	udpConn := s.udpConn
	s.udpConn = nil
	tcpLn := s.tcpLn
	s.tcpLn = nil
	conns := make([]net.Conn, 0, len(s.rawConns))
	for c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[net.Conn]string)
	s.connWriteMus = make(map[net.Conn]*sync.Mutex)
	sessions := make([]*serverMediaSession, 0, len(s.sessions))
	for _, ms := range s.sessions {
		sessions = append(sessions, ms)
	}
	addr := s.listenAddr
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
	for _, c := range conns {
		_ = c.Close()
	}
	for _, ms := range sessions {
		s.closeMediaSession(ms, "Stopped")
	}

	s.wg.Wait()
	s.gov.MarkStopped()
	s.failAllPending()
	s.logSys("STOP", addr, core.Tr("GB/T 28181 平台已停止", "GB/T 28181 platform stopped"), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) failAllPending() {
	s.pendMu.Lock()
	for k, ch := range s.pending {
		close(ch)
		delete(s.pending, k)
	}
	s.pendMu.Unlock()
}

func (s *Server) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			return
		}
		peer := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			_ = conn.Close()
			s.logSys("REJECT", peer, reason, true)
			continue
		}
		connID := fmt.Sprintf("tcp-%d", s.connSeq.Add(1))
		wmu := &sync.Mutex{}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.rawConns[conn] = connID
		s.connWriteMus[conn] = wmu
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(connID, peer, core.Tr("未注册", "Unregistered"), func() { _ = conn.Close() })
		s.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("TCP 设备连接接入: %s", "TCP device connected: %s"), peer), false)
		s.emitSnapshot()
		go s.handleTCPConn(conn, connID, wmu, stopCh)
	}
}

func (s *Server) handleTCPConn(conn net.Conn, connID string, wmu *sync.Mutex, stopCh chan struct{}) {
	peer := conn.RemoteAddr().String()
	defer func() {
		s.mu.Lock()
		delete(s.rawConns, conn)
		delete(s.connWriteMus, conn)
		for _, dev := range s.devices {
			if dev.tcpConn == conn {
				dev.tcpConn = nil
				dev.tcpWriteMu = nil
			}
		}
		s.mu.Unlock()
		_ = conn.Close()
		s.gov.UnregisterConn(connID)
		s.logSys("DISCONNECT", peer, fmt.Sprintf(core.Tr("TCP 设备连接断开: %s", "TCP device disconnected: %s"), peer), false)
		s.emitSnapshot()
		s.wg.Done()
	}()

	r := bufio.NewReader(conn)
	sendFn := func(raw []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err := conn.Write(raw)
		_ = conn.SetWriteDeadline(time.Time{})
		return err
	}
	for {
		msg, raw, err := ReadTCPMessage(r)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			return
		}
		s.gov.IncRx(len(raw))
		s.gov.TouchConn(connID, len(raw), 0, false)
		s.handleMessage(msg, raw, peer, "TCP", nil, conn, wmu, connID, sendFn)
	}
}

func (s *Server) udpLoop(uc *net.UDPConn, stopCh chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, raddr, err := uc.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			return
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		peer := raddr.String()
		// Ignore RFC 5626 CRLF keep-alive pings.
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		msg, perr := ParseMessage(raw)
		if perr != nil {
			s.gov.IncError()
			s.gov.TouchPeer(peer, n, 0, true)
			if s.host != nil {
				s.host.Log(core.FrameLog{
					Direction: core.DirRX,
					Peer:      peer,
					FC:        "BAD_SIP",
					Summary:   core.Tr("解析 SIP/UDP 报文失败: ", "Failed to parse SIP/UDP message: ") + perr.Error(),
					RawHex:    core.FormatHexBytes(raw),
					Fields:    []core.FieldDetail{{Name: "Error", Raw: fmt.Sprintf("%d B", len(raw)), Value: perr.Error()}},
					IsError:   true,
				})
			}
			continue
		}
		s.gov.IncRx(n)
		s.gov.TouchPeer(peer, n, 0, false)
		raCopy := *raddr
		sendFn := func(out []byte) error {
			_, werr := uc.WriteToUDP(out, &raCopy)
			return werr
		}
		s.handleMessage(msg, raw, peer, "UDP", &raCopy, nil, nil, "", sendFn)
	}
}

func (s *Server) reply(sendFn func([]byte) error, peer, connID string, isTCP bool, resp Message, faultAction string) {
	raw := resp.Encode()
	if faultAction == core.FaultCorruptChecksum || faultAction == core.FaultTruncate {
		raw = core.ApplyFrameFault(faultAction, raw)
	}
	if err := sendFn(raw); err == nil {
		s.gov.IncTx(len(raw))
		if isTCP {
			s.gov.TouchConn(connID, 0, len(raw), resp.StatusCode >= 400)
		} else {
			s.gov.TouchPeer(peer, 0, len(raw), resp.StatusCode >= 400)
		}
		s.logSIP(core.DirTX, peer, resp, raw, resp.StatusCode >= 400)
	} else {
		s.gov.IncError()
	}
}

func (s *Server) handleMessage(
	msg Message, raw []byte, peer, transport string,
	udpAddr *net.UDPAddr, tcpConn net.Conn, wmu *sync.Mutex, connID string,
	sendFn func([]byte) error,
) {
	isTCP := tcpConn != nil
	s.logSIP(core.DirRX, peer, msg, raw, msg.IsResponse && msg.StatusCode >= 400)

	if msg.IsResponse {
		cseqNum, _ := cseqNumberAndMethod(msg.Get("CSeq"))
		key := msg.Get("Call-ID") + "|" + strconv.Itoa(cseqNum)
		s.pendMu.Lock()
		ch, ok := s.pending[key]
		if ok {
			delete(s.pending, key)
		}
		s.pendMu.Unlock()
		if ok {
			select {
			case ch <- msg:
			default:
			}
		}
		return
	}

	op := msg.Method
	target := extractSIPUser(msg.Get("From"))
	if msg.Method == "MESSAGE" && strings.Contains(strings.ToLower(msg.Get("Content-Type")), "manscdp") {
		if ct, devID, _ := PeekMANSCDP(msg.Body); ct != "" {
			op = ct
			if devID != "" {
				target = devID
			}
		}
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	if s.gov.IsOpDisabled(op) || s.gov.IsOpDisabled(msg.Method) {
		s.gov.IncDropped()
		s.logSys("DISABLED", peer, fmt.Sprintf(core.Tr("指令 %s 已被禁用，已忽略", "Op %s disabled; ignored"), op), true)
		return
	}
	faultAction := ""
	if f, hit := s.gov.MatchFault(op, target); hit {
		switch f.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", peer, fmt.Sprintf(core.Tr("故障注入丢弃 %s (%s)", "Fault injected DROP %s (%s)"), op, f.RuleID), true)
			return
		case core.FaultDelay:
			if f.Delay > 0 {
				time.Sleep(f.Delay)
			}
		case core.FaultDisconnect:
			if tcpConn != nil {
				s.logSys("FAULT", peer, fmt.Sprintf(core.Tr("故障注入断开连接 (%s)", "Fault injected DISCONNECT (%s)"), f.RuleID), true)
				_ = tcpConn.Close()
				return
			}
		case core.FaultErrorCode:
			code := 500
			if c, err := strconv.Atoi(strings.TrimSpace(f.ErrorCode)); err == nil && c >= 400 && c < 700 {
				code = c
			}
			s.gov.IncError()
			s.reply(sendFn, peer, connID, isTCP, buildResponse(msg, code, sipReasonText(code)), "")
			return
		default:
			faultAction = f.Action
		}
	}

	switch msg.Method {
	case "REGISTER":
		s.handleRegister(msg, peer, transport, udpAddr, tcpConn, wmu, connID, sendFn, faultAction)
	case "MESSAGE":
		s.handleMANSCDPMessage(msg, peer, transport, udpAddr, tcpConn, wmu, connID, sendFn, faultAction)
	case "ACK":
		// ACK terminates INVITE handshake.
	case "BYE":
		cid := msg.Get("Call-ID")
		s.mu.RLock()
		ms := s.sessions[cid]
		s.mu.RUnlock()
		if ms != nil {
			s.closeMediaSession(ms, "Stopped")
		}
		s.reply(sendFn, peer, connID, isTCP, buildResponse(msg, 200, "OK"), faultAction)
		s.emitSnapshot()
	default:
		s.reply(sendFn, peer, connID, isTCP, buildResponse(msg, 200, "OK"), faultAction)
	}
}

func (s *Server) issueNonce() string {
	n := randHex(12)
	s.mu.Lock()
	if len(s.nonces) > 1024 {
		cutoff := time.Now().Add(-10 * time.Minute)
		for k, ts := range s.nonces {
			if ts.Before(cutoff) {
				delete(s.nonces, k)
			}
		}
	}
	s.nonces[n] = time.Now()
	s.mu.Unlock()
	return n
}

func (s *Server) verifyDigest(msg Message, cfg ServerConfig) bool {
	auth := msg.Get("Authorization")
	if auth == "" {
		return false
	}
	params := ParseAuthParams(auth)
	user := params["username"]
	realm := params["realm"]
	nonce := params["nonce"]
	uri := params["uri"]
	resp := params["response"]
	qop := params["qop"]
	nc := params["nc"]
	cnonce := params["cnonce"]
	if user == "" || nonce == "" || uri == "" || resp == "" {
		return false
	}
	s.mu.RLock()
	_, knownNonce := s.nonces[nonce]
	s.mu.RUnlock()
	if !knownNonce {
		return false
	}
	if realm == "" {
		realm = cfg.Realm
	}
	want := ComputeDigestResponse(user, realm, cfg.AuthPassword, msg.Method, uri, nonce, nc, cnonce, qop)
	return strings.EqualFold(want, resp)
}

func (s *Server) handleRegister(
	msg Message, peer, transport string,
	udpAddr *net.UDPAddr, tcpConn net.Conn, wmu *sync.Mutex, connID string,
	sendFn func([]byte) error, faultAction string,
) {
	cfg := s.GetConfig()
	isTCP := tcpConn != nil
	devID := extractSIPUser(msg.Get("From"))
	if devID == "" {
		devID = extractSIPUser(msg.Get("Contact"))
	}

	expires := 3600
	if expStr := msg.Get("Expires"); expStr != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(expStr)); err == nil && n >= 0 {
			expires = n
		}
	} else if cExp := extractSIPParam(msg.Get("Contact"), "expires"); cExp != "" {
		if n, err := strconv.Atoi(cExp); err == nil && n >= 0 {
			expires = n
		}
	}

	authed := !cfg.RequireAuth
	if cfg.RequireAuth && expires > 0 {
		if !s.verifyDigest(msg, cfg) {
			if msg.Get("Authorization") != "" {
				s.authFail.Add(1)
			}
			s.authChal.Add(1)
			nonce := s.issueNonce()
			resp := buildResponse(msg, 401, "Unauthorized")
			challenge := fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=MD5`, cfg.Realm, nonce)
			if cfg.AuthQop {
				challenge += `, qop="auth"`
			}
			resp.Add("WWW-Authenticate", challenge)
			s.reply(sendFn, peer, connID, isTCP, resp, faultAction)
			return
		}
		authed = true
	}

	nowStr := time.Now().Format("15:04:05")
	s.mu.Lock()
	ds, ok := s.devices[devID]
	if !ok {
		ds = &deviceState{
			rec: DeviceRecord{
				DeviceID: devID,
				Realm:    cfg.Realm,
				Status:   "OK",
			},
		}
		s.devices[devID] = ds
	}
	ds.rec.RemoteAddr = peer
	ds.rec.Transport = transport
	ds.rec.Contact = msg.Get("Contact")
	ds.rec.Expires = expires
	ds.rec.Online = expires > 0
	ds.rec.Authenticated = authed
	ds.rec.LastRegisterAt = nowStr
	if expires > 0 {
		ds.udpAddr = udpAddr
		ds.tcpConn = tcpConn
		ds.tcpWriteMu = wmu
		ds.connID = connID
		ds.lastSeen = time.Now()
	}
	s.mu.Unlock()

	if isTCP {
		s.gov.SetConnIdentity(connID, devID)
	} else {
		s.gov.SetPeerIdentity(peer, devID)
	}

	resp := buildResponse(msg, 200, "OK")
	resp.Add("Date", time.Now().Format("2006-01-02T15:04:05.000"))
	resp.Add("Expires", strconv.Itoa(expires))
	if c := msg.Get("Contact"); c != "" {
		resp.Add("Contact", c)
	}
	s.reply(sendFn, peer, connID, isTCP, resp, faultAction)
	s.emitSnapshot()
}

func (s *Server) handleMANSCDPMessage(
	msg Message, peer, transport string,
	udpAddr *net.UDPAddr, tcpConn net.Conn, wmu *sync.Mutex, connID string,
	sendFn func([]byte) error, faultAction string,
) {
	isTCP := tcpConn != nil
	cmdType, devID, _ := PeekMANSCDP(msg.Body)
	if devID == "" {
		devID = extractSIPUser(msg.Get("From"))
	}
	nowStr := time.Now().Format("15:04:05")

	ensureDev := func(id string) *deviceState {
		ds, ok := s.devices[id]
		if !ok {
			ds = &deviceState{
				rec: DeviceRecord{
					DeviceID:  id,
					Realm:     s.cfg.Realm,
					Status:    "OK",
					Online:    true,
					Transport: transport,
				},
			}
			s.devices[id] = ds
		}
		ds.rec.RemoteAddr = peer
		ds.rec.Transport = transport
		ds.udpAddr = udpAddr
		if tcpConn != nil {
			ds.tcpConn = tcpConn
			ds.tcpWriteMu = wmu
			ds.connID = connID
		}
		ds.lastSeen = time.Now()
		return ds
	}

	switch cmdType {
	case "Keepalive":
		s.keepCnt.Add(1)
		var ka KeepaliveNotify
		_ = unmarshalXML([]byte(msg.Body), &ka)
		status := strings.TrimSpace(ka.Status)
		if status == "" {
			status = "OK"
		}
		s.mu.Lock()
		ds := ensureDev(devID)
		ds.rec.LastKeepalive = nowStr
		ds.rec.Online = !strings.EqualFold(status, "OFF") && !strings.EqualFold(status, "OFFLINE")
		ds.rec.Status = status
		s.mu.Unlock()
		if isTCP {
			s.gov.SetConnIdentity(connID, devID)
		} else {
			s.gov.SetPeerIdentity(peer, devID)
		}
		s.reply(sendFn, peer, connID, isTCP, buildResponse(msg, 200, "OK"), faultAction)

	case "Catalog":
		var cr CatalogResponse
		if err := unmarshalXML([]byte(msg.Body), &cr); err == nil {
			id := cr.DeviceID
			if id == "" {
				id = devID
			}
			key := fmt.Sprintf("%s|%d", id, cr.SN)
			s.mu.Lock()
			ds := ensureDev(id)
			acc, ok := s.catalogParts[key]
			if !ok {
				acc = &catalogAccum{sumNum: cr.SumNum, items: make(map[string]ChannelInfo)}
				s.catalogParts[key] = acc
			}
			for _, it := range cr.DeviceList.Items {
				if it.DeviceID == "" {
					continue
				}
				it.UpdatedAt = nowStr
				if it.ParentID == "" {
					it.ParentID = id
				}
				acc.items[it.DeviceID] = it
			}
			merged := make([]ChannelInfo, 0, len(acc.items))
			for _, it := range acc.items {
				merged = append(merged, it)
			}
			sort.Slice(merged, func(i, j int) bool { return merged[i].DeviceID < merged[j].DeviceID })
			ds.rec.Channels = merged
			ds.rec.ChannelCount = len(merged)
			if acc.sumNum == 0 || len(acc.items) >= acc.sumNum {
				delete(s.catalogParts, key)
			}
			s.mu.Unlock()
		}
		s.reply(sendFn, peer, connID, isTCP, buildResponse(msg, 200, "OK"), faultAction)

	case "DeviceInfo":
		var di DeviceInfoResponse
		if err := unmarshalXML([]byte(msg.Body), &di); err == nil {
			id := di.DeviceID
			if id == "" {
				id = devID
			}
			s.mu.Lock()
			ds := ensureDev(id)
			ds.rec.DeviceName = di.DeviceName
			ds.rec.Manufacturer = di.Manufacturer
			ds.rec.Model = di.Model
			ds.rec.Firmware = di.Firmware
			s.mu.Unlock()
		}
		s.reply(sendFn, peer, connID, isTCP, buildResponse(msg, 200, "OK"), faultAction)

	case "DeviceStatus":
		var st DeviceStatusResponse
		if err := unmarshalXML([]byte(msg.Body), &st); err == nil {
			id := st.DeviceID
			if id == "" {
				id = devID
			}
			s.mu.Lock()
			ds := ensureDev(id)
			ds.rec.Online = !strings.EqualFold(st.Online, "OFFLINE")
			ds.rec.Status = st.Status
			ds.rec.Encode = st.Encode
			ds.rec.Record = st.Record
			ds.rec.DeviceTime = st.DeviceTime
			s.mu.Unlock()
		}
		s.reply(sendFn, peer, connID, isTCP, buildResponse(msg, 200, "OK"), faultAction)

	case "Alarm":
		var al AlarmNotify
		if err := unmarshalXML([]byte(msg.Body), &al); err == nil {
			rec := AlarmRecord{
				Time:             nowStr,
				DeviceID:         al.DeviceID,
				AlarmPriority:    al.AlarmPriority,
				AlarmMethod:      al.AlarmMethod,
				AlarmTime:        al.AlarmTime,
				AlarmDescription: al.AlarmDescription,
				Peer:             peer,
			}
			s.mu.Lock()
			s.alarms = append([]AlarmRecord{rec}, s.alarms...)
			if len(s.alarms) > MaxAlarms {
				s.alarms = s.alarms[:MaxAlarms]
			}
			s.mu.Unlock()
		}
		s.reply(sendFn, peer, connID, isTCP, buildResponse(msg, 200, "OK"), faultAction)

	default:
		// DeviceControl response or unknown MANSCDP notification.
		s.reply(sendFn, peer, connID, isTCP, buildResponse(msg, 200, "OK"), faultAction)
	}
	s.emitSnapshot()
}

func (s *Server) getDeviceTarget(deviceID string) (*deviceState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ds, ok := s.devices[deviceID]
	if !ok {
		// Fallback to first online device if caller omitted ID.
		if deviceID == "" {
			for _, cand := range s.devices {
				if cand.rec.Online {
					return cand, nil
				}
			}
		}
		return nil, fmt.Errorf(core.Tr("未找到设备 %s", "Device %s not found"), deviceID)
	}
	if ds.tcpConn == nil && ds.udpAddr == nil {
		return nil, fmt.Errorf(core.Tr("设备 %s 当前不可达", "Device %s is unreachable"), deviceID)
	}
	return ds, nil
}

func (s *Server) sendRequestAndWait(ds *deviceState, msg Message, timeout time.Duration) (Message, error) {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	raw := msg.Encode()
	cseqNum, _ := cseqNumberAndMethod(msg.Get("CSeq"))
	callID := msg.Get("Call-ID")
	key := callID + "|" + strconv.Itoa(cseqNum)

	ch := make(chan Message, 1)
	s.pendMu.Lock()
	s.pending[key] = ch
	s.pendMu.Unlock()
	defer func() {
		s.pendMu.Lock()
		delete(s.pending, key)
		s.pendMu.Unlock()
	}()

	s.mu.RLock()
	uc := s.udpConn
	tc := ds.tcpConn
	wmu := ds.tcpWriteMu
	ua := ds.udpAddr
	connID := ds.connID
	peer := ds.rec.RemoteAddr
	s.mu.RUnlock()

	var err error
	if tc != nil && wmu != nil {
		wmu.Lock()
		_ = tc.SetWriteDeadline(time.Now().Add(timeout))
		_, err = tc.Write(raw)
		_ = tc.SetWriteDeadline(time.Time{})
		wmu.Unlock()
	} else if uc != nil && ua != nil {
		_, err = uc.WriteToUDP(raw, ua)
	} else {
		return Message{}, errors.New(core.Tr("设备传输链路不可用", "Device transport link unavailable"))
	}
	if err != nil {
		s.gov.IncError()
		return Message{}, err
	}
	s.gov.IncTx(len(raw))
	if tc != nil {
		s.gov.TouchConn(connID, 0, len(raw), false)
	} else {
		s.gov.TouchPeer(peer, 0, len(raw), false)
	}
	s.logSIP(core.DirTX, peer, msg, raw, false)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp, ok := <-ch:
		if !ok {
			return Message{}, errors.New(core.Tr("平台已停止", "Platform stopped"))
		}
		return resp, nil
	case <-timer.C:
		return Message{}, fmt.Errorf(core.Tr("等待设备应答超时 (%s)", "Timed out waiting for device response (%s)"), msg.Method)
	}
}

func (s *Server) sendOneWay(ds *deviceState, msg Message) error {
	raw := msg.Encode()
	s.mu.RLock()
	uc := s.udpConn
	tc := ds.tcpConn
	wmu := ds.tcpWriteMu
	ua := ds.udpAddr
	connID := ds.connID
	peer := ds.rec.RemoteAddr
	s.mu.RUnlock()

	var err error
	if tc != nil && wmu != nil {
		wmu.Lock()
		_ = tc.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err = tc.Write(raw)
		_ = tc.SetWriteDeadline(time.Time{})
		wmu.Unlock()
	} else if uc != nil && ua != nil {
		_, err = uc.WriteToUDP(raw, ua)
	} else {
		return errors.New(core.Tr("设备传输链路不可用", "Device transport link unavailable"))
	}
	if err != nil {
		s.gov.IncError()
		return err
	}
	s.gov.IncTx(len(raw))
	if tc != nil {
		s.gov.TouchConn(connID, 0, len(raw), false)
	} else {
		s.gov.TouchPeer(peer, 0, len(raw), false)
	}
	s.logSIP(core.DirTX, peer, msg, raw, false)
	return nil
}

func (s *Server) newServerRequest(ds *deviceState, method, targetID, contentType, body string) Message {
	cfg := s.GetConfig()
	tr := "UDP"
	if ds.tcpConn != nil {
		tr = "TCP"
	}
	localHost := s.listenAddr
	if localHost == "" {
		localHost = net.JoinHostPort(cfg.MediaIP, strconv.Itoa(cfg.Port))
	}
	if targetID == "" {
		targetID = ds.rec.DeviceID
	}
	reqURI := fmt.Sprintf("sip:%s@%s", targetID, cfg.Realm)
	seq := s.cseq.Add(1)
	m := Message{
		Method: method,
		URI:    reqURI,
		Body:   body,
	}
	m.Add("Via", fmt.Sprintf("SIP/2.0/%s %s;rport;branch=%s", tr, localHost, newBranch()))
	m.Add("From", fmt.Sprintf("<sip:%s@%s>;tag=%s", cfg.ServerID, cfg.Realm, randHex(6)))
	m.Add("To", fmt.Sprintf("<sip:%s@%s>", targetID, cfg.Realm))
	m.Add("Call-ID", fmt.Sprintf("%s@%s", randHex(8), cfg.MediaIP))
	m.Add("CSeq", fmt.Sprintf("%d %s", seq, method))
	m.Add("Max-Forwards", "70")
	m.Add("User-Agent", "ProtoSim-GB28181/1.0")
	if contentType != "" {
		m.Add("Content-Type", contentType)
	}
	return m
}

func (s *Server) QueryCatalog(deviceID string) (Message, error) {
	ds, err := s.getDeviceTarget(deviceID)
	if err != nil {
		return Message{}, err
	}
	sn := int(s.cseq.Add(1))
	body := MarshalQuery("Catalog", sn, ds.rec.DeviceID)
	req := s.newServerRequest(ds, "MESSAGE", ds.rec.DeviceID, "Application/MANSCDP+xml", body)
	return s.sendRequestAndWait(ds, req, 4*time.Second)
}

func (s *Server) QueryDeviceInfo(deviceID string) (Message, error) {
	ds, err := s.getDeviceTarget(deviceID)
	if err != nil {
		return Message{}, err
	}
	sn := int(s.cseq.Add(1))
	body := MarshalQuery("DeviceInfo", sn, ds.rec.DeviceID)
	req := s.newServerRequest(ds, "MESSAGE", ds.rec.DeviceID, "Application/MANSCDP+xml", body)
	return s.sendRequestAndWait(ds, req, 4*time.Second)
}

func (s *Server) QueryDeviceStatus(deviceID string) (Message, error) {
	ds, err := s.getDeviceTarget(deviceID)
	if err != nil {
		return Message{}, err
	}
	sn := int(s.cseq.Add(1))
	body := MarshalQuery("DeviceStatus", sn, ds.rec.DeviceID)
	req := s.newServerRequest(ds, "MESSAGE", ds.rec.DeviceID, "Application/MANSCDP+xml", body)
	return s.sendRequestAndWait(ds, req, 4*time.Second)
}

// PTZControl sends an 8-byte GB/T 28181 PTZ DeviceControl MESSAGE to a device channel.
func (s *Server) PTZControl(deviceID, channelID, action string, hSpeed, vSpeed, zoomSpeed, presetID byte, customHex string) (PTZCommand, error) {
	ds, err := s.getDeviceTarget(deviceID)
	if err != nil {
		return PTZCommand{}, err
	}
	if channelID == "" {
		if len(ds.rec.Channels) > 0 {
			channelID = ds.rec.Channels[0].DeviceID
		} else {
			channelID = ds.rec.DeviceID
		}
	}
	var cmd PTZCommand
	if strings.TrimSpace(customHex) != "" {
		cmd, err = ParsePTZCmd(customHex)
		if err != nil {
			return PTZCommand{}, err
		}
	} else {
		cmd = BuildPTZAction(action, hSpeed, vSpeed, zoomSpeed, presetID)
	}
	sn := int(s.cseq.Add(1))
	body := MarshalDeviceControlPTZ(sn, channelID, cmd.Hex, 5)
	req := s.newServerRequest(ds, "MESSAGE", channelID, "Application/MANSCDP+xml", body)
	resp, err := s.sendRequestAndWait(ds, req, 4*time.Second)
	if err != nil {
		return cmd, err
	}
	if resp.StatusCode >= 300 {
		return cmd, fmt.Errorf(core.Tr("设备拒绝 PTZ 指令: %d %s", "Device rejected PTZ command: %d %s"), resp.StatusCode, resp.Reason)
	}
	s.ptzCnt.Add(1)
	s.mu.Lock()
	ds.rec.LastPTZ = fmt.Sprintf("%s (%s)", cmd.Action, cmd.Hex)
	s.mu.Unlock()
	s.emitSnapshot()
	return cmd, nil
}

// InvitePlay initiates a GB/T 28181 INVITE (s=Play) session and opens a UDP or TCP-passive PS/RTP receiver.
func (s *Server) InvitePlay(deviceID, channelID, mediaMode string) (StreamSessionInfo, error) {
	cfg := s.GetConfig()
	ds, err := s.getDeviceTarget(deviceID)
	if err != nil {
		return StreamSessionInfo{}, err
	}
	if channelID == "" {
		if len(ds.rec.Channels) > 0 {
			channelID = ds.rec.Channels[0].DeviceID
		} else {
			channelID = DefaultChannel1ID
		}
	}
	mode := strings.ToLower(strings.TrimSpace(mediaMode))
	if mode == "" || mode == "auto" {
		mode = cfg.MediaMode
	}
	if mode == "" || mode == "auto" {
		if ds.tcpConn != nil {
			mode = "tcp-passive"
		} else {
			mode = "udp"
		}
	}

	ssrcStr := FormatGBSSRC(cfg.Realm, s.ssrcSeq.Add(1), true)
	ssrcVal, _ := strconv.ParseUint(ssrcStr, 10, 32)
	listenAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.MediaPortStart))

	ms := &serverMediaSession{
		ssrcNum: uint32(ssrcVal),
		tracker: rtp.NewSeqTracker(uint32(ssrcVal), 90000),
		stopCh:  make(chan struct{}),
		info: StreamSessionInfo{
			DeviceID:  ds.rec.DeviceID,
			ChannelID: channelID,
			SSRC:      ssrcStr,
			Mode:      mode,
			State:     "Inviting",
			StartedAt: time.Now().Format("15:04:05"),
		},
	}

	sdpProto := "RTP/AVP"
	sdpSetup := ""
	mediaPort := 0
	switch mode {
	case "tcp-passive":
		ln, lerr := net.Listen("tcp", listenAddr)
		if lerr != nil {
			return StreamSessionInfo{}, fmt.Errorf(core.Tr("监听 TCP/RTP 媒体端口 %s 失败: %w", "Failed to listen TCP/RTP media port %s: %w"), listenAddr, lerr)
		}
		ms.tcpLn = ln
		mediaPort = ln.Addr().(*net.TCPAddr).Port
		ms.info.MediaAddr = ln.Addr().String()
		sdpProto = "TCP/RTP/AVP"
		sdpSetup = "passive"
	case "tcp-active":
		sdpProto = "TCP/RTP/AVP"
		sdpSetup = "active"
		mediaPort = 9 // RFC 4145 placeholder; device returns listening port
	default:
		mode = "udp"
		ms.info.Mode = "udp"
		ua, rerr := net.ResolveUDPAddr("udp", listenAddr)
		if rerr != nil {
			return StreamSessionInfo{}, rerr
		}
		uc, lerr := net.ListenUDP("udp", ua)
		if lerr != nil {
			return StreamSessionInfo{}, fmt.Errorf(core.Tr("监听 UDP/RTP 媒体端口 %s 失败: %w", "Failed to listen UDP/RTP media port %s: %w"), listenAddr, lerr)
		}
		ms.udpConn = uc
		mediaPort = uc.LocalAddr().(*net.UDPAddr).Port
		ms.info.MediaAddr = uc.LocalAddr().String()
	}

	offer := &GBSDP{
		OriginUser:  cfg.ServerID,
		SessionName: "Play",
		IP:          cfg.MediaIP,
		Port:        mediaPort,
		Proto:       sdpProto,
		Direction:   "recvonly",
		Setup:       sdpSetup,
		Connection:  "new",
		SSRC:        ssrcStr,
		MediaSpec:   FormatMediaSpec(2, 2, 10, 1, 1024),
	}
	req := s.newServerRequest(ds, "INVITE", channelID, "application/sdp", offer.Marshal())
	req.Add("Contact", fmt.Sprintf("<sip:%s@%s>", cfg.ServerID, s.listenAddr))
	req.Add("Subject", fmt.Sprintf("%s:%s,%s:%s", channelID, ssrcStr, cfg.ServerID, ssrcStr))
	ms.callID = req.Get("Call-ID")
	ms.info.CallID = ms.callID
	ms.fromHeader = req.Get("From")
	ms.reqURI = req.URI
	ms.cseq, _ = cseqNumberAndMethod(req.Get("CSeq"))

	s.mu.Lock()
	s.sessions[ms.callID] = ms
	s.mu.Unlock()

	if ms.udpConn != nil {
		s.wg.Add(1)
		go s.readUDPMedia(ms)
	} else if ms.tcpLn != nil {
		s.wg.Add(1)
		go s.acceptTCPMedia(ms)
	}

	resp, err := s.sendRequestAndWait(ds, req, 5*time.Second)
	if err != nil {
		s.closeMediaSession(ms, "Failed")
		ms.mu.Lock()
		ms.info.LastError = err.Error()
		info := ms.info
		s.mu.Unlock()
		return info, err
	}
	if resp.StatusCode >= 300 {
		s.closeMediaSession(ms, "Failed")
		emsg := fmt.Sprintf(core.Tr("INVITE 被拒绝: %d %s", "INVITE rejected: %d %s"), resp.StatusCode, resp.Reason)
		ms.mu.Lock()
		ms.info.LastError = emsg
		info := ms.info
		s.mu.Unlock()
		return info, errors.New(emsg)
	}
	ms.toHeader = resp.Get("To")

	ack := Message{
		Method: "ACK",
		URI:    req.URI,
	}
	ack.Add("Via", fmt.Sprintf("SIP/2.0/%s %s;rport;branch=%s", strings.ToUpper(ds.rec.Transport), s.listenAddr, newBranch()))
	ack.Add("From", ms.fromHeader)
	ack.Add("To", ms.toHeader)
	ack.Add("Call-ID", ms.callID)
	ack.Add("CSeq", fmt.Sprintf("%d ACK", ms.cseq))
	ack.Add("Max-Forwards", "70")
	ack.Add("User-Agent", "ProtoSim-GB28181/1.0")
	if err := s.sendOneWay(ds, ack); err != nil {
		s.closeMediaSession(ms, "Failed")
		return ms.info, err
	}

	ms.mu.Lock()
	ms.info.State = "Streaming"
	ms.mu.Unlock()

	if mode == "tcp-active" {
		ans, perr := ParseGBSDP(resp.Body)
		if perr != nil || ans.Port <= 0 {
			s.closeMediaSession(ms, "Failed")
			return ms.info, errors.New(core.Tr("设备 TCP-Active 应答 SDP 缺少有效端口", "Device TCP-Active answer SDP missing valid port"))
		}
		target := net.JoinHostPort(ans.IP, strconv.Itoa(ans.Port))
		tc, derr := net.DialTimeout("tcp", target, 3*time.Second)
		if derr != nil {
			s.closeMediaSession(ms, "Failed")
			return ms.info, derr
		}
		ms.mu.Lock()
		ms.tcpConn = tc
		ms.info.MediaAddr = tc.RemoteAddr().String()
		ms.mu.Unlock()
		s.wg.Add(1)
		go s.readTCPMedia(ms, tc)
	}

	s.emitSnapshot()
	ms.mu.Lock()
	defer ms.mu.Unlock()
	return ms.info, nil
}

// ByeStream sends SIP BYE for an active media session and closes its media receiver.
func (s *Server) ByeStream(callID string) error {
	s.mu.RLock()
	ms, ok := s.sessions[callID]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf(core.Tr("未找到流会话 %s", "Stream session %s not found"), callID)
	}
	s.closeMediaSession(ms, "Stopped")
	ds, err := s.getDeviceTarget(ms.info.DeviceID)
	if err != nil {
		s.emitSnapshot()
		return nil
	}
	bye := Message{
		Method: "BYE",
		URI:    ms.reqURI,
	}
	bye.Add("Via", fmt.Sprintf("SIP/2.0/%s %s;rport;branch=%s", strings.ToUpper(ds.rec.Transport), s.listenAddr, newBranch()))
	bye.Add("From", ms.fromHeader)
	bye.Add("To", ms.toHeader)
	bye.Add("Call-ID", ms.callID)
	bye.Add("CSeq", fmt.Sprintf("%d BYE", s.cseq.Add(1)))
	bye.Add("Max-Forwards", "70")
	bye.Add("User-Agent", "ProtoSim-GB28181/1.0")
	_, _ = s.sendRequestAndWait(ds, bye, 2*time.Second)
	s.emitSnapshot()
	return nil
}

func (s *Server) closeMediaSession(ms *serverMediaSession, state string) {
	if ms == nil || !ms.stopped.CompareAndSwap(false, true) {
		return
	}
	close(ms.stopCh)
	ms.mu.Lock()
	if state != "" {
		ms.info.State = state
	}
	uc := ms.udpConn
	ln := ms.tcpLn
	tc := ms.tcpConn
	ms.mu.Unlock()
	if uc != nil {
		_ = uc.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if tc != nil {
		_ = tc.Close()
	}
}

func (s *Server) readUDPMedia(ms *serverMediaSession) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, raddr, err := ms.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		s.processRTPPacket(ms, raw, raddr.String(), false)
	}
}

func (s *Server) acceptTCPMedia(ms *serverMediaSession) {
	defer s.wg.Done()
	conn, err := ms.tcpLn.Accept()
	if err != nil {
		return
	}
	ms.mu.Lock()
	if ms.stopped.Load() {
		ms.mu.Unlock()
		_ = conn.Close()
		return
	}
	ms.tcpConn = conn
	ms.mu.Unlock()
	s.readTCPMedia(ms, conn)
}

func (s *Server) readTCPMedia(ms *serverMediaSession, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	peer := conn.RemoteAddr().String()
	for {
		select {
		case <-ms.stopCh:
			return
		default:
		}
		raw, err := ReadRFC4571(conn)
		if err != nil {
			return
		}
		s.processRTPPacket(ms, raw, peer, true)
	}
}

func (s *Server) processRTPPacket(ms *serverMediaSession, raw []byte, peer string, isTCP bool) {
	pkt, err := rtp.ParsePacket(raw)
	if err != nil {
		s.gov.IncError()
		if s.host != nil {
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				FC:        "BAD_RTP",
				Summary:   core.Tr("解析 RTP/PS 包失败: ", "Failed to parse RTP/PS packet: ") + err.Error(),
				RawHex:    core.FormatHexBytes(raw[:minInt(len(raw), 64)]),
				Fields:    []core.FieldDetail{{Name: "Error", Raw: fmt.Sprintf("%d B", len(raw)), Value: err.Error()}},
				IsError:   true,
			})
		}
		return
	}

	ms.tracker.Update(pkt.SequenceNumber, pkt.Timestamp, time.Now(), len(pkt.Payload))
	trStats := ms.tracker.PeekStats()
	nPkt := s.rtpPkts.Add(1)
	cfg := s.GetConfig()

	var psResult *PSDemuxResult
	flushBuf := func(buf []byte) {
		if len(buf) == 0 {
			return
		}
		res := DemuxPS(buf)
		psResult = &res
		ms.mu.Lock()
		ms.info.PSPacks += uint64(res.PackHeaders)
		ms.info.PESPackets += uint64(res.PESPackets)
		ms.info.SPSCount += uint64(res.SPSCount)
		ms.info.PPSCount += uint64(res.PPSCount)
		ms.info.IDRFrames += uint64(res.IDRCount)
		ms.info.PFrames += uint64(res.PCount)
		ms.info.H264Frames += uint64(res.IDRCount + res.PCount)
		ms.mu.Unlock()
		if res.PackHeaders > 0 {
			s.psPacks.Add(uint64(res.PackHeaders))
		}
		if res.PESPackets > 0 {
			s.pesPkts.Add(uint64(res.PESPackets))
		}
		if res.IDRCount+res.PCount > 0 {
			s.h264Frms.Add(uint64(res.IDRCount + res.PCount))
		}
		if cfg.EnableRecording {
			s.recMu.Lock()
			if s.recPS.Len()+len(buf) <= MaxRecordBytes {
				s.recPS.Write(buf)
			}
			if len(res.H264Payload) > 0 && s.recH264.Len()+len(res.H264Payload) <= MaxRecordBytes {
				s.recH264.Write(res.H264Payload)
			}
			s.recMu.Unlock()
		}
	}

	ms.mu.Lock()
	// Flush previous pack if a new PS pack header starts at beginning of payload.
	if len(pkt.Payload) >= 4 && pkt.Payload[0] == 0x00 && pkt.Payload[1] == 0x00 && pkt.Payload[2] == 0x01 && pkt.Payload[3] == 0xBA && ms.psBuf.Len() > 0 {
		prev := append([]byte(nil), ms.psBuf.Bytes()...)
		ms.psBuf.Reset()
		ms.mu.Unlock()
		flushBuf(prev)
		ms.mu.Lock()
	}
	if ms.psBuf.Len()+len(pkt.Payload) <= 2<<20 {
		ms.psBuf.Write(pkt.Payload)
	}
	ms.info.RTPPackets++
	ms.info.RTPBytes += uint64(len(raw))
	ms.info.LossPct = trStats.LossPct
	ms.info.JitterMs = trStats.JitterMs
	ms.info.LastPacketAt = time.Now().Format("15:04:05")
	ms.lastPacketAt = time.Now()
	var ready []byte
	if pkt.Marker && ms.psBuf.Len() > 0 {
		ready = append([]byte(nil), ms.psBuf.Bytes()...)
		ms.psBuf.Reset()
	}
	ms.mu.Unlock()

	if len(ready) > 0 {
		flushBuf(ready)
	}

	if nPkt == 1 || (psResult != nil && psResult.IDRCount > 0) || nPkt%uint64(cfg.LogMediaEveryN) == 0 {
		if s.host != nil {
			sum := fmt.Sprintf("RTP/PS PT=%d seq=%d ts=%d M=%v (%d B)", pkt.PayloadType, pkt.SequenceNumber, pkt.Timestamp, pkt.Marker, len(pkt.Payload))
			if psResult != nil && psResult.PackHeaders > 0 {
				sum += fmt.Sprintf(" | PS=%d PES=%d IDR=%d P=%d", psResult.PackHeaders, psResult.PESPackets, psResult.IDRCount, psResult.PCount)
			}
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				FC:        "RTP/PS",
				Summary:   sum,
				RawHex:    core.FormatHexBytes(raw[:minInt(len(raw), 48)]),
				Fields:    DescribeRTPPSFields(pkt, isTCP, psResult),
			})
		}
	}
}

func (s *Server) ExportPS(path string) (int, error) {
	if strings.TrimSpace(path) == "" {
		return 0, errors.New(core.Tr("导出路径不能为空", "Export path cannot be empty"))
	}
	s.recMu.Lock()
	data := append([]byte(nil), s.recPS.Bytes()...)
	s.recMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (s *Server) ExportH264(path string) (int, error) {
	if strings.TrimSpace(path) == "" {
		return 0, errors.New(core.Tr("导出路径不能为空", "Export path cannot be empty"))
	}
	s.recMu.Lock()
	data := append([]byte(nil), s.recH264.Bytes()...)
	s.recMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return 0, err
	}
	return len(data), nil
}

// SnapshotMap builds a JSON-safe snapshot (zero raw []byte fields) for UI & tests.
func (s *Server) SnapshotMap() map[string]any {
	cfg := s.GetConfig()
	govStats, conns := s.gov.Snapshot(cfg.Transport != "tcp")

	s.mu.RLock()
	devs := make([]DeviceRecord, 0, len(s.devices))
	onlineCnt := 0
	chCnt := 0
	for _, ds := range s.devices {
		cp := ds.rec
		cp.Channels = append([]ChannelInfo(nil), ds.rec.Channels...)
		if cp.Online {
			onlineCnt++
		}
		chCnt += len(cp.Channels)
		devs = append(devs, cp)
	}
	alarms := append([]AlarmRecord(nil), s.alarms...)
	sessions := make([]StreamSessionInfo, 0, len(s.sessions))
	activeStreams := 0
	for _, ms := range s.sessions {
		ms.mu.Lock()
		info := ms.info
		ms.mu.Unlock()
		if info.State == "Streaming" || info.State == "Inviting" {
			activeStreams++
		}
		sessions = append(sessions, info)
	}
	listenAddr := s.listenAddr
	s.mu.RUnlock()

	sort.Slice(devs, func(i, j int) bool { return devs[i].DeviceID < devs[j].DeviceID })
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].StartedAt > sessions[j].StartedAt })

	s.recMu.Lock()
	psB := s.recPS.Len()
	h264B := s.recH264.Len()
	s.recMu.Unlock()

	stats := ServerStats{
		ServerGovStats: govStats,
		DevicesOnline:  onlineCnt,
		TotalChannels:  chCnt,
		ActiveStreams:  activeStreams,
		AlarmsCount:    len(alarms),
		AuthChal:       s.authChal.Load(),
		AuthFailed:     s.authFail.Load(),
		Keepalives:     s.keepCnt.Load(),
		PTZCommands:    s.ptzCnt.Load(),
		RTPPackets:     s.rtpPkts.Load(),
		PSPacks:        s.psPacks.Load(),
		PESPackets:     s.pesPkts.Load(),
		H264Frames:     s.h264Frms.Load(),
		RecordedPSB:    psB,
		RecordedH264B:  h264B,
	}

	return map[string]any{
		"config":     cfg,
		"governance": cfg.Governance,
		"listenAddr": listenAddr,
		"conns":      conns,
		"devices":    devs,
		"alarms":     alarms,
		"sessions":   sessions,
		"stats":      stats,
	}
}

func sipReasonText(code int) string {
	switch code {
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 408:
		return "Request Timeout"
	case 486:
		return "Busy Here"
	case 487:
		return "Request Terminated"
	case 500:
		return "Server Internal Error"
	case 503:
		return "Service Unavailable"
	default:
		return "Error"
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
