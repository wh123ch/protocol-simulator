package sip

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type Registration struct {
	User      string `json:"user"`
	Contact   string `json:"contact"`
	Expires   int    `json:"expires"`
	Remote    string `json:"remote"`
	UpdatedAt string `json:"updatedAt"`
}

type DialogInfo struct {
	CallID    string `json:"callId"`
	From      string `json:"from"`
	To        string `json:"to"`
	State     string `json:"state"` // "Ringing" | "Established" | "Held" | "Terminated" | "Cancelled"
	Transport string `json:"transport"`
	UpdatedAt string `json:"updatedAt"`
}

type SubscriptionInfo struct {
	CallID    string `json:"callId"`
	Event     string `json:"event"`
	Expires   int    `json:"expires"`
	State     string `json:"state"`
	UpdatedAt string `json:"updatedAt"`
}

type TextMessage struct {
	Time string `json:"time"`
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
	Body string `json:"body"`
}

type ServerStats struct {
	Registrations int    `json:"registrations"`
	ActiveDialogs int    `json:"activeDialogs"`
	Subscriptions int    `json:"subscriptions"`
	Requests      uint64 `json:"requests"`
	Messages      uint64 `json:"messages"`
	AuthChal      uint64 `json:"authChallenges"`
	RTPEchoes     uint64 `json:"rtpEchoes"`
}

type activeDialog struct {
	info     DialogInfo
	toTag    string
	rseq     uint32
	req      Message
	sendFn   func(Message)
	cancelCh chan struct{}
	decided  atomic.Bool
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	udpConn    *net.UDPConn
	rtpConn    *net.UDPConn
	tcpLn      net.Listener
	tlsLn      net.Listener
	tcpConns   map[net.Conn]bool
	listenAddr string
	tlsAddr    string
	rtpAddr    string

	users   map[string]SIPUser
	nonces  map[string]time.Time
	regs    map[string]Registration
	dialogs map[string]*activeDialog
	subs    map[string]SubscriptionInfo
	msgs    []TextMessage
	seenReq map[string]time.Time

	requests  atomic.Uint64
	msgCount  atomic.Uint64
	authChal  atomic.Uint64
	rtpEchoes atomic.Uint64
	wg        sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:    host,
		cfg:     DefaultServerConfig(),
		users:   make(map[string]SIPUser),
		nonces:  make(map[string]time.Time),
		regs:    make(map[string]Registration),
		dialogs: make(map[string]*activeDialog),
		subs:     make(map[string]SubscriptionInfo),
		seenReq:  make(map[string]time.Time),
		tcpConns: make(map[net.Conn]bool),
	}
	s.loadUsersLocked(s.cfg)
	return s
}

func (s *Server) loadUsersLocked(cfg ServerConfig) {
	s.users = make(map[string]SIPUser, len(cfg.Users))
	for _, u := range cfg.Users {
		s.users[u.UserName] = u
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]SIPUser(nil), s.cfg.Users...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.loadUsersLocked(cfg)
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string    { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) TLSListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.tlsAddr }
func (s *Server) RTPListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.rtpAddr }

func (s *Server) ListRegistrations() []Registration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Registration, 0, len(s.regs))
	for _, r := range s.regs {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].User < out[j].User })
	return out
}

func (s *Server) ListDialogs() []DialogInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DialogInfo, 0, len(s.dialogs))
	for _, d := range s.dialogs {
		out = append(out, d.info)
	}
	return out
}

func (s *Server) ListSubscriptions() []SubscriptionInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SubscriptionInfo, 0, len(s.subs))
	for _, sub := range s.subs {
		out = append(out, sub)
	}
	return out
}

func (s *Server) ListMessages() []TextMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]TextMessage(nil), s.msgs...)
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	nr, ns := len(s.regs), len(s.subs)
	nd := 0
	for _, d := range s.dialogs {
		if d.info.State == "Ringing" || d.info.State == "Established" || d.info.State == "Held" {
			nd++
		}
	}
	s.mu.RUnlock()
	return ServerStats{
		Registrations: nr, ActiveDialogs: nd, Subscriptions: ns,
		Requests: s.requests.Load(), Messages: s.msgCount.Load(),
		AuthChal: s.authChal.Load(), RTPEchoes: s.rtpEchoes.Load(),
	}
}

// AnswerDialog manually sends 200 OK + SDP for a ringing call.
func (s *Server) AnswerDialog(callID string) error {
	s.mu.Lock()
	d, ok := s.dialogs[callID]
	if !ok || d.info.State != "Ringing" {
		s.mu.Unlock()
		return errors.New(core.Tr("未找到振铃中的会话", "No ringing dialog found"))
	}
	if !d.decided.CompareAndSwap(false, true) {
		s.mu.Unlock()
		return errors.New(core.Tr("会话已应答或已取消", "Dialog already answered or cancelled"))
	}
	close(d.cancelCh)
	hostIP := s.cfg.Host
	rtpPort := s.rtpPortLocked()
	d.info.State = "Established"
	d.info.UpdatedAt = time.Now().Format("15:04:05")
	s.mu.Unlock()
	resp := makeResponse(d.req, 200, "OK", d.toTag)
	resp.Set("Contact", fmt.Sprintf("<sip:uas@%s>", s.listenAddr))
	resp.Set("Content-Type", "application/sdp")
	resp.Body = buildSDP(hostIP, rtpPort)
	d.sendFn(resp)
	s.host.Emit("sip:dialogs", s.ListDialogs())
	return nil
}

// RejectDialog manually rejects a ringing call with 486 Busy or 603 Decline.
func (s *Server) RejectDialog(callID string, code int) error {
	if code == 0 {
		code = 603
	}
	reason := "Decline"
	if code == 486 {
		reason = "Busy Here"
	}
	s.mu.Lock()
	d, ok := s.dialogs[callID]
	if !ok || d.info.State != "Ringing" {
		s.mu.Unlock()
		return errors.New(core.Tr("未找到振铃中的会话", "No ringing dialog found"))
	}
	if !d.decided.CompareAndSwap(false, true) {
		s.mu.Unlock()
		return errors.New(core.Tr("会话已处理", "Dialog already handled"))
	}
	close(d.cancelCh)
	d.info.State = "Terminated"
	d.info.UpdatedAt = time.Now().Format("15:04:05")
	s.mu.Unlock()
	d.sendFn(makeResponse(d.req, code, reason, d.toTag))
	s.host.Emit("sip:dialogs", s.ListDialogs())
	return nil
}

func (s *Server) rtpPortLocked() int {
	if s.rtpConn != nil {
		if ua, ok := s.rtpConn.LocalAddr().(*net.UDPAddr); ok {
			return ua.Port
		}
	}
	return s.cfg.SDPAudioPort
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("SIP 服务端已在运行中", "SIP server is already running"))
	}
	s.cfg = cfg
	s.loadUsersLocked(cfg)
	s.listenAddr = ""
	useUDP := cfg.Transport != "tcp"
	useTCP := cfg.Transport != "udp"
	actualPort := cfg.Port
	var uconn *net.UDPConn
	if useUDP {
		uaddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
		if err != nil {
			s.mu.Unlock()
			return err
		}
		uc, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		uconn = uc
		s.udpConn = uc
		s.listenAddr = uc.LocalAddr().String()
		actualPort = uc.LocalAddr().(*net.UDPAddr).Port
	}
	var tln net.Listener
	if useTCP {
		tl, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(actualPort)))
		if err != nil {
			if uconn != nil {
				_ = uconn.Close()
				s.udpConn = nil
			}
			s.mu.Unlock()
			return err
		}
		tln = tl
		s.tcpLn = tl
		if s.listenAddr == "" {
			s.listenAddr = tl.Addr().String()
		}
	}

	if cfg.EnableTLS {
		if cert, cerr := generateSelfSignedTLS(cfg.Domain); cerr == nil {
			tcfg := &tls.Config{Certificates: []tls.Certificate{cert}}
			if sln, serr := tls.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.TLSPort)), tcfg); serr == nil {
				s.tlsLn = sln
				s.tlsAddr = sln.Addr().String()
				s.wg.Add(1)
				go s.serveTCP(sln, "TLS")
			}
		}
	}
	if cfg.EnableRTP {
		if ra, rerr := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.SDPAudioPort))); rerr == nil {
			if rc, lerr := net.ListenUDP("udp", ra); lerr == nil {
				s.rtpConn = rc
				s.rtpAddr = rc.LocalAddr().String()
				s.wg.Add(1)
				go s.serveRTP(rc)
			}
		}
	}
	s.running = true
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf(core.Tr("SIP 服务端已启动 (%s): %s | TLS %s | RTP %s", "SIP server started (%s): %s | TLS %s | RTP %s"), strings.ToUpper(cfg.Transport), s.listenAddr, s.tlsAddr, s.rtpAddr)})
	if uconn != nil {
		s.wg.Add(1)
		go s.serveUDP(uconn)
	}
	if tln != nil {
		s.wg.Add(1)
		go s.serveTCP(tln, "TCP")
	}
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	uc, rc, tl, sl := s.udpConn, s.rtpConn, s.tcpLn, s.tlsLn
	s.udpConn, s.rtpConn, s.tcpLn, s.tlsLn = nil, nil, nil, nil
	active := make([]net.Conn, 0, len(s.tcpConns))
	for c := range s.tcpConns {
		active = append(active, c)
	}
	s.tcpConns = make(map[net.Conn]bool)
	s.mu.Unlock()
	if uc != nil {
		_ = uc.Close()
	}
	if rc != nil {
		_ = rc.Close()
	}
	if tl != nil {
		_ = tl.Close()
	}
	if sl != nil {
		_ = sl.Close()
	}
	for _, c := range active {
		_ = c.Close()
	}
	s.wg.Wait()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("SIP 服务端已停止", "SIP server stopped")})
	return nil
}

func (s *Server) serveRTP(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if _, _, _, ok := decodeRTP(buf[:n]); !ok {
			continue
		}
		s.rtpEchoes.Add(1)
		_, _ = conn.WriteToUDP(buf[:n], remote)
	}
}

func (s *Server) serveUDP(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		msg, err := parseMessage(raw)
		if err != nil || msg.IsResponse {
			continue
		}
		sendFn := func(resp Message) {
			out := resp.Encode()
			_, _ = conn.WriteToUDP(out, remote)
			s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "udp:" + remote.String(), FC: fmt.Sprintf("%d", resp.StatusCode), Summary: formatSummary(resp), RawHex: formatHexBytes(out), Fields: DescribeSIPFields(resp), IsError: resp.StatusCode >= 400})
		}
		s.handleRequest("UDP", remote.String(), msg, sendFn)
	}
}

func (s *Server) serveTCP(ln net.Listener, label string) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			peer := conn.RemoteAddr().String()
			s.mu.Lock()
			if s.tcpConns == nil {
				s.tcpConns = make(map[net.Conn]bool)
			}
			s.tcpConns[conn] = true
			s.mu.Unlock()
			s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: strings.ToLower(label) + ":" + peer, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("SIP %s 客户端已连接: %s", "SIP %s client connected: %s"), label, peer)})
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				delete(s.tcpConns, conn)
				s.mu.Unlock()
				s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: strings.ToLower(label) + ":" + peer, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("SIP %s 客户端已断开: %s", "SIP %s client disconnected: %s"), label, peer)})
			}()
			var wmu sync.Mutex
			sendFn := func(resp Message) {
				out := resp.Encode()
				wmu.Lock()
				_, _ = conn.Write(out)
				wmu.Unlock()
				s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: strings.ToLower(label) + ":" + conn.RemoteAddr().String(), FC: fmt.Sprintf("%d", resp.StatusCode), Summary: formatSummary(resp), RawHex: formatHexBytes(out), Fields: DescribeSIPFields(resp), IsError: resp.StatusCode >= 400})
			}
			r := bufio.NewReader(conn)
			for {
				msg, _, err := readTCPMessage(r)
				if err != nil {
					return
				}
				if msg.IsResponse {
					continue
				}
				s.handleRequest(label, conn.RemoteAddr().String(), msg, sendFn)
			}
		}(c)
	}
}

func makeResponse(req Message, code int, reason string, toTag string) Message {
	r := Message{IsResponse: true, StatusCode: code, Reason: reason}
	for _, via := range req.GetAll("Via") {
		r.Add("Via", via)
	}
	r.Set("From", req.Get("From"))
	to := req.Get("To")
	if toTag != "" && extractParam(to, "tag") == "" {
		to += ";tag=" + toTag
	}
	r.Set("To", to)
	r.Set("Call-ID", req.Get("Call-ID"))
	r.Set("CSeq", req.Get("CSeq"))
	r.Set("Server", "ProtoSim-SIP/2.0")
	return r
}

func (s *Server) handleRequest(transport, remote string, req Message, send func(Message)) {
	s.requests.Add(1)
	s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: strings.ToLower(transport) + ":" + remote, FC: req.Method, Summary: formatSummary(req), RawHex: formatHexBytes(req.Encode()), Fields: DescribeSIPFields(req)})

	// RFC 3261 §16.3 Max-Forwards check
	if mf := req.Get("Max-Forwards"); mf != "" {
		if n, err := strconv.Atoi(mf); err == nil && n <= 0 && req.Method != "OPTIONS" {
			send(makeResponse(req, 483, "Too Many Hops", randHex(6)))
			return
		}
	}

	callID := req.Get("Call-ID")
	switch req.Method {
	case "REGISTER":
		s.mu.RLock()
		reqAuth, realm := s.cfg.RequireAuth, s.cfg.Realm
		s.mu.RUnlock()
		user := extractSIPUser(req.Get("To"))
		if reqAuth && !s.verifyDigest(req, "Authorization", realm) {
			nonce := randHex(12)
			s.mu.Lock()
			s.nonces[nonce] = time.Now()
			s.mu.Unlock()
			s.authChal.Add(1)
			resp := makeResponse(req, 401, "Unauthorized", randHex(6))
			resp.Set("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=MD5, qop="auth"`, realm, nonce))
			send(resp)
			return
		}
		expires := 3600
		if ex := req.Get("Expires"); ex != "" {
			if n, err := strconv.Atoi(ex); err == nil {
				expires = n
			}
		} else if c := req.Get("Contact"); c != "" {
			if ep := extractParam(c, "expires"); ep != "" {
				if n, err := strconv.Atoi(ep); err == nil {
					expires = n
				}
			}
		}
		s.mu.Lock()
		if expires <= 0 {
			delete(s.regs, user)
		} else {
			s.regs[user] = Registration{User: user, Contact: req.Get("Contact"), Expires: expires, Remote: remote, UpdatedAt: time.Now().Format("15:04:05")}
		}
		s.mu.Unlock()
		s.host.Emit("sip:regs", s.ListRegistrations())
		resp := makeResponse(req, 200, "OK", randHex(6))
		if c := req.Get("Contact"); c != "" {
			resp.Set("Contact", fmt.Sprintf("%s;expires=%d", c, expires))
		}
		send(resp)

	case "OPTIONS":
		resp := makeResponse(req, 200, "OK", randHex(6))
		resp.Set("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, MESSAGE, INFO, PRACK, UPDATE, REFER, SUBSCRIBE, NOTIFY, REGISTER")
		resp.Set("Supported", "100rel, timer, replaces")
		resp.Set("Accept", "application/sdp, text/plain, application/dtmf-relay, message/sipfrag")
		send(resp)

	case "MESSAGE", "INFO":
		s.msgCount.Add(1)
		s.mu.Lock()
		s.msgs = append([]TextMessage{{Time: time.Now().Format("15:04:05"), From: req.Get("From"), To: req.Get("To"), Kind: req.Method, Body: req.Body}}, s.msgs...)
		if len(s.msgs) > 100 {
			s.msgs = s.msgs[:100]
		}
		s.mu.Unlock()
		s.host.Emit("sip:messages", s.ListMessages())
		send(makeResponse(req, 200, "OK", randHex(6)))

	case "SUBSCRIBE":
		event := req.Get("Event")
		if event == "" {
			event = "presence"
		}
		expires := 600
		if ex := req.Get("Expires"); ex != "" {
			if n, err := strconv.Atoi(ex); err == nil {
				expires = n
			}
		}
		toTag := randHex(6)
		state := "active;expires=" + strconv.Itoa(expires)
		if expires <= 0 {
			state = "terminated;reason=timeout"
			s.mu.Lock()
			delete(s.subs, callID)
			s.mu.Unlock()
		} else {
			s.mu.Lock()
			s.subs[callID] = SubscriptionInfo{CallID: callID, Event: event, Expires: expires, State: "active", UpdatedAt: time.Now().Format("15:04:05")}
			s.mu.Unlock()
		}
		s.host.Emit("sip:subs", s.ListSubscriptions())
		resp := makeResponse(req, 200, "OK", toTag)
		resp.Set("Expires", strconv.Itoa(expires))
		send(resp)
		// Send RFC 6665 NOTIFY
		n := Message{Method: "NOTIFY", URI: req.Get("Contact"), Body: fmt.Sprintf("event=%s;status=online", event)}
		n.Add("Via", req.Get("Via"))
		n.Set("From", req.Get("To")+";tag="+toTag)
		n.Set("To", req.Get("From"))
		n.Set("Call-ID", callID)
		n.Set("CSeq", "1 NOTIFY")
		n.Set("Event", event)
		n.Set("Subscription-State", state)
		n.Set("Content-Type", "text/plain")
		send(n)

	case "REFER":
		toTag := randHex(6)
		resp := makeResponse(req, 202, "Accepted", toTag)
		send(resp)
		s.msgCount.Add(1)
		s.mu.Lock()
		s.msgs = append([]TextMessage{{Time: time.Now().Format("15:04:05"), From: req.Get("From"), To: req.Get("Refer-To"), Kind: "REFER", Body: "Refer-To: " + req.Get("Refer-To")}}, s.msgs...)
		s.mu.Unlock()
		s.host.Emit("sip:messages", s.ListMessages())

	case "UPDATE":
		s.mu.RLock()
		d, ok := s.dialogs[callID]
		hostIP := s.cfg.Host
		rtpPort := s.rtpPortLocked()
		s.mu.RUnlock()
		if !ok {
			send(makeResponse(req, 481, "Call/Transaction Does Not Exist", randHex(6)))
			return
		}
		resp := makeResponse(req, 200, "OK", d.toTag)
		resp.Set("Content-Type", "application/sdp")
		resp.Body = buildSDP(hostIP, rtpPort)
		send(resp)

	case "PRACK":
		s.mu.RLock()
		d, ok := s.dialogs[callID]
		s.mu.RUnlock()
		if !ok {
			send(makeResponse(req, 481, "Call/Transaction Does Not Exist", randHex(6)))
			return
		}
		send(makeResponse(req, 200, "OK", d.toTag))

	case "INVITE":
		s.mu.RLock()
		proxyAuth, realm := s.cfg.ProxyAuth, s.cfg.Realm
		mode := s.cfg.AnswerMode
		delay := time.Duration(s.cfg.RingingDelayMs) * time.Millisecond
		hostIP := s.cfg.Host
		rtpPort := s.rtpPortLocked()
		existing, isReinvite := s.dialogs[callID]
		s.mu.RUnlock()

		// re-INVITE (Hold / Resume) inside established dialog
		if isReinvite && (existing.info.State == "Established" || existing.info.State == "Held") {
			dir := "sendrecv"
			if strings.Contains(req.Body, "a=sendonly") {
				dir = "recvonly"
				s.mu.Lock()
				existing.info.State = "Held"
				s.mu.Unlock()
			} else if strings.Contains(req.Body, "a=inactive") {
				dir = "inactive"
				s.mu.Lock()
				existing.info.State = "Held"
				s.mu.Unlock()
			} else {
				s.mu.Lock()
				existing.info.State = "Established"
				s.mu.Unlock()
			}
			s.host.Emit("sip:dialogs", s.ListDialogs())
			resp := makeResponse(req, 200, "OK", existing.toTag)
			resp.Set("Content-Type", "application/sdp")
			resp.Body = buildSDPWithDir(hostIP, rtpPort, dir)
			send(resp)
			return
		}

		// Optional 407 Proxy Authentication challenge
		if proxyAuth && !s.verifyDigest(req, "Proxy-Authorization", realm) {
			nonce := randHex(12)
			s.mu.Lock()
			s.nonces[nonce] = time.Now()
			s.mu.Unlock()
			s.authChal.Add(1)
			resp := makeResponse(req, 407, "Proxy Authentication Required", randHex(6))
			resp.Set("Proxy-Authenticate", fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=MD5, qop="auth"`, realm, nonce))
			send(resp)
			return
		}

		send(makeResponse(req, 100, "Trying", ""))
		toTag := randHex(6)
		if mode == "486" {
			send(makeResponse(req, 486, "Busy Here", toTag))
			return
		}
		d := &activeDialog{
			toTag: toTag, rseq: 1, req: req, sendFn: send, cancelCh: make(chan struct{}),
			info: DialogInfo{
				CallID: callID, From: req.Get("From"), To: req.Get("To") + ";tag=" + toTag,
				State: "Ringing", Transport: transport, UpdatedAt: time.Now().Format("15:04:05"),
			},
		}
		s.mu.Lock()
		s.dialogs[callID] = d
		s.mu.Unlock()
		s.host.Emit("sip:dialogs", s.ListDialogs())

		ring := makeResponse(req, 180, "Ringing", toTag)
		if strings.Contains(strings.ToLower(req.Get("Supported")), "100rel") || strings.Contains(strings.ToLower(req.Get("Require")), "100rel") {
			ring.Set("Require", "100rel")
			ring.Set("RSeq", "1")
		}
		send(ring)
		if mode == "ringing" {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-d.cancelCh:
				return
			case <-timer.C:
				if !d.decided.CompareAndSwap(false, true) {
					return
				}
				s.mu.Lock()
				d.info.State = "Established"
				d.info.UpdatedAt = time.Now().Format("15:04:05")
				s.mu.Unlock()
				resp := makeResponse(req, 200, "OK", toTag)
				resp.Set("Contact", fmt.Sprintf("<sip:uas@%s>", s.listenAddr))
				resp.Set("Content-Type", "application/sdp")
				resp.Body = buildSDP(hostIP, rtpPort)
				send(resp)
				s.host.Emit("sip:dialogs", s.ListDialogs())
			}
		}()

	case "ACK":
		s.mu.Lock()
		if d, ok := s.dialogs[callID]; ok && d.info.State == "Ringing" {
			d.info.State = "Established"
			d.info.UpdatedAt = time.Now().Format("15:04:05")
		}
		s.mu.Unlock()
		s.host.Emit("sip:dialogs", s.ListDialogs())

	case "CANCEL":
		s.mu.Lock()
		d, ok := s.dialogs[callID]
		cancelledNow := false
		if ok && d.info.State == "Ringing" && d.decided.CompareAndSwap(false, true) {
			close(d.cancelCh)
			d.info.State = "Cancelled"
			d.info.UpdatedAt = time.Now().Format("15:04:05")
			cancelledNow = true
		}
		s.mu.Unlock()
		s.host.Emit("sip:dialogs", s.ListDialogs())
		if ok {
			send(makeResponse(req, 200, "OK", d.toTag))
			if cancelledNow {
				send(makeResponse(d.req, 487, "Request Terminated", d.toTag))
			}
		} else {
			send(makeResponse(req, 481, "Call/Transaction Does Not Exist", randHex(6)))
		}

	case "BYE":
		s.mu.Lock()
		d, ok := s.dialogs[callID]
		if ok {
			d.info.State = "Terminated"
			d.info.UpdatedAt = time.Now().Format("15:04:05")
		}
		s.mu.Unlock()
		s.host.Emit("sip:dialogs", s.ListDialogs())
		if !ok {
			send(makeResponse(req, 481, "Call/Transaction Does Not Exist", randHex(6)))
			return
		}
		send(makeResponse(req, 200, "OK", d.toTag))

	default:
		send(makeResponse(req, 405, "Method Not Allowed", randHex(6)))
	}
}

func (s *Server) verifyDigest(req Message, hdrName, realm string) bool {
	auth := req.Get(hdrName)
	if auth == "" || !strings.HasPrefix(strings.ToLower(auth), "digest ") {
		return false
	}
	p := parseAuthParams(auth)
	s.mu.RLock()
	u, uok := s.users[p["username"]]
	_, nok := s.nonces[p["nonce"]]
	s.mu.RUnlock()
	if !uok || !nok {
		return false
	}
	uri := p["uri"]
	if uri == "" {
		uri = req.URI
	}
	exp := computeDigestResponse(u.UserName, realm, u.Password, req.Method, uri, p["nonce"], p["nc"], p["cnonce"], p["qop"])
	return strings.EqualFold(exp, p["response"])
}
