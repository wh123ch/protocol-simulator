package sip

import (
	"bufio"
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
	State     string `json:"state"` // "Ringing" | "Established" | "Terminated" | "Cancelled"
	Transport string `json:"transport"`
	UpdatedAt string `json:"updatedAt"`
}

type TextMessage struct {
	Time string `json:"time"`
	From string `json:"from"`
	To   string `json:"to"`
	Body string `json:"body"`
}

type ServerStats struct {
	Registrations int    `json:"registrations"`
	ActiveDialogs int    `json:"activeDialogs"`
	Requests      uint64 `json:"requests"`
	Messages      uint64 `json:"messages"`
	AuthChal      uint64 `json:"authChallenges"`
}

type activeDialog struct {
	info     DialogInfo
	toTag    string
	cancelCh chan struct{}
	canceled atomic.Bool
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	udpConn    *net.UDPConn
	tcpLn      net.Listener
	listenAddr string

	users   map[string]SIPUser
	nonces  map[string]time.Time
	regs    map[string]Registration
	dialogs map[string]*activeDialog
	msgs    []TextMessage

	requests atomic.Uint64
	msgCount atomic.Uint64
	authChal atomic.Uint64
	wg       sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:    host,
		cfg:     DefaultServerConfig(),
		users:   make(map[string]SIPUser),
		nonces:  make(map[string]time.Time),
		regs:    make(map[string]Registration),
		dialogs: make(map[string]*activeDialog),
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

func (s *Server) ListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }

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

func (s *Server) ListMessages() []TextMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]TextMessage(nil), s.msgs...)
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	nr := len(s.regs)
	nd := 0
	for _, d := range s.dialogs {
		if d.info.State == "Ringing" || d.info.State == "Established" {
			nd++
		}
	}
	s.mu.RUnlock()
	return ServerStats{
		Registrations: nr,
		ActiveDialogs: nd,
		Requests:      s.requests.Load(),
		Messages:      s.msgCount.Load(),
		AuthChal:      s.authChal.Load(),
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("SIP 服务端已在运行中")
	}
	s.cfg = cfg
	s.loadUsersLocked(cfg)

	uaddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	uconn, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	actualPort := uconn.LocalAddr().(*net.UDPAddr).Port
	tln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(actualPort)))
	if err != nil {
		_ = uconn.Close()
		s.mu.Unlock()
		return err
	}
	s.udpConn = uconn
	s.tcpLn = tln
	s.listenAddr = uconn.LocalAddr().String()
	s.running = true
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf("SIP 服务端已启动，监听 UDP+TCP %s", s.listenAddr)})
	s.wg.Add(2)
	go s.serveUDP(uconn)
	go s.serveTCP(tln)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	uc, tl := s.udpConn, s.tcpLn
	s.udpConn, s.tcpLn = nil, nil
	s.mu.Unlock()
	if uc != nil {
		_ = uc.Close()
	}
	if tl != nil {
		_ = tl.Close()
	}
	s.wg.Wait()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: "SIP 服务端已停止"})
	return nil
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
			s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "udp:" + remote.String(), FC: fmt.Sprintf("%d", resp.StatusCode), Summary: formatSummary(resp), IsError: resp.StatusCode >= 400})
		}
		s.handleRequest("UDP", remote.String(), msg, sendFn)
	}
}

func (s *Server) serveTCP(ln net.Listener) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			defer func() { _ = conn.Close() }()
			var wmu sync.Mutex
			sendFn := func(resp Message) {
				out := resp.Encode()
				wmu.Lock()
				_, _ = conn.Write(out)
				wmu.Unlock()
				s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "tcp:" + conn.RemoteAddr().String(), FC: fmt.Sprintf("%d", resp.StatusCode), Summary: formatSummary(resp), IsError: resp.StatusCode >= 400})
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
				s.handleRequest("TCP", conn.RemoteAddr().String(), msg, sendFn)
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
	r.Set("Server", "ProtoSim-SIP/1.0")
	return r
}

func (s *Server) handleRequest(transport, remote string, req Message, send func(Message)) {
	s.requests.Add(1)
	s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: strings.ToLower(transport) + ":" + remote, FC: req.Method, Summary: formatSummary(req)})

	callID := req.Get("Call-ID")
	switch req.Method {
	case "REGISTER":
		s.mu.RLock()
		reqAuth := s.cfg.RequireAuth
		realm := s.cfg.Realm
		s.mu.RUnlock()
		user := extractSIPUser(req.Get("To"))
		if reqAuth {
			if !s.verifyDigest(req, realm) {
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
		resp.Set("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, MESSAGE, REGISTER")
		resp.Set("Accept", "application/sdp, text/plain")
		send(resp)

	case "MESSAGE":
		s.msgCount.Add(1)
		s.mu.Lock()
		s.msgs = append([]TextMessage{{Time: time.Now().Format("15:04:05"), From: req.Get("From"), To: req.Get("To"), Body: req.Body}}, s.msgs...)
		if len(s.msgs) > 100 {
			s.msgs = s.msgs[:100]
		}
		s.mu.Unlock()
		s.host.Emit("sip:messages", s.ListMessages())
		send(makeResponse(req, 200, "OK", randHex(6)))

	case "INVITE":
		send(makeResponse(req, 100, "Trying", ""))
		s.mu.RLock()
		mode := s.cfg.AnswerMode
		delay := time.Duration(s.cfg.RingingDelayMs) * time.Millisecond
		hostIP := s.cfg.Host
		audioPort := s.cfg.SDPAudioPort
		s.mu.RUnlock()
		toTag := randHex(6)
		if mode == "486" {
			send(makeResponse(req, 486, "Busy Here", toTag))
			return
		}
		d := &activeDialog{
			toTag:    toTag,
			cancelCh: make(chan struct{}),
			info: DialogInfo{
				CallID: callID, From: req.Get("From"), To: req.Get("To") + ";tag=" + toTag,
				State: "Ringing", Transport: transport, UpdatedAt: time.Now().Format("15:04:05"),
			},
		}
		s.mu.Lock()
		s.dialogs[callID] = d
		s.mu.Unlock()
		s.host.Emit("sip:dialogs", s.ListDialogs())
		send(makeResponse(req, 180, "Ringing", toTag))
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
				send(makeResponse(req, 487, "Request Terminated", toTag))
				return
			case <-timer.C:
				if d.canceled.Load() {
					send(makeResponse(req, 487, "Request Terminated", toTag))
					return
				}
				resp := makeResponse(req, 200, "OK", toTag)
				resp.Set("Contact", fmt.Sprintf("<sip:uas@%s>", s.listenAddr))
				resp.Set("Content-Type", "application/sdp")
				resp.Body = buildSDP(hostIP, audioPort)
				send(resp)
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
		if ok && d.info.State == "Ringing" {
			if d.canceled.CompareAndSwap(false, true) {
				close(d.cancelCh)
			}
			d.info.State = "Cancelled"
			d.info.UpdatedAt = time.Now().Format("15:04:05")
		}
		s.mu.Unlock()
		s.host.Emit("sip:dialogs", s.ListDialogs())
		if ok {
			send(makeResponse(req, 200, "OK", d.toTag))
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

func (s *Server) verifyDigest(req Message, realm string) bool {
	auth := req.Get("Authorization")
	if auth == "" || !strings.HasPrefix(strings.ToLower(auth), "digest ") {
		return false
	}
	p := parseAuthParams(auth)
	userName := p["username"]
	s.mu.RLock()
	u, uok := s.users[userName]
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
