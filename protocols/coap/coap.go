package coap

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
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
)

type observer struct {
	addr   *net.UDPAddr
	token  []byte
	path   string
	seq    uint32
	isTCP  bool
	tcpCon net.Conn
	fails  int
}

type dedupEntry struct {
	raw       []byte
	expiresAt time.Time
}

type block1State struct {
	data      []byte
	nextNum   uint32
	updatedAt time.Time
}

type ServerStats struct {
	Resources     int    `json:"resources"`
	Observers     int    `json:"observers"`
	Requests      uint64 `json:"requests"`
	DedupHits     uint64 `json:"dedupHits"`
	Notifications uint64 `json:"notifications"`
	SeparateSent  uint64 `json:"separateSent"`
	Errors        uint64 `json:"errors"`
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	conn       *net.UDPConn
	mcastConn  *net.UDPConn
	tcpLn      net.Listener
	tcpConns   map[net.Conn]bool
	listenAddr string
	tcpAddr    string
	mcastAddr  string

	resources map[string]*ResourceConfig
	observers map[string]*observer
	dedup     map[string]dedupEntry
	block1Buf map[string]*block1State
	conPend   map[uint16]chan byte // tracks ACK/RST for CON Observe / Separate responses

	nextMsgID atomic.Uint32
	wg        sync.WaitGroup

	requests  atomic.Uint64
	dedupHits atomic.Uint64
	notifs    atomic.Uint64
	sepSent   atomic.Uint64
	errCount  atomic.Uint64
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:      host,
		cfg:       DefaultServerConfig(),
		resources: make(map[string]*ResourceConfig),
		observers: make(map[string]*observer),
		dedup:     make(map[string]dedupEntry),
		block1Buf: make(map[string]*block1State),
		conPend:   make(map[uint16]chan byte),
		tcpConns:  make(map[net.Conn]bool),
	}
	s.loadResourcesLocked(s.cfg)
	return s
}

func (s *Server) loadResourcesLocked(cfg ServerConfig) {
	s.resources = make(map[string]*ResourceConfig, len(cfg.Resources))
	for _, r := range cfg.Resources {
		rc := r
		if !strings.HasPrefix(rc.Path, "/") {
			rc.Path = "/" + rc.Path
		}
		if rc.MaxAge == 0 {
			rc.MaxAge = 60
		}
		s.resources[rc.Path] = &rc
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Resources = append([]ResourceConfig(nil), s.cfg.Resources...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.loadResourcesLocked(cfg)
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string    { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) TCPListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.tcpAddr }

func (s *Server) ListResources() []ResourceConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ResourceConfig, 0, len(s.resources))
	for _, r := range s.resources {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	nr, no := len(s.resources), len(s.observers)
	s.mu.RUnlock()
	return ServerStats{
		Resources:     nr,
		Observers:     no,
		Requests:      s.requests.Load(),
		DedupHits:     s.dedupHits.Load(),
		Notifications: s.notifs.Load(),
		SeparateSent:  s.sepSent.Load(),
		Errors:        s.errCount.Load(),
	}
}

func (s *Server) UpdateResourceAndNotify(path, payload string) {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	s.mu.Lock()
	r, ok := s.resources[path]
	if !ok {
		r = &ResourceConfig{Path: path, ContentFormat: FormatTextPlain, Observable: true, Writable: true, MaxAge: 60}
		s.resources[path] = r
	}
	r.Payload = payload
	cf := r.ContentFormat
	maxAge := r.MaxAge
	notifyCON := s.cfg.NotifyCON
	ackTimeout := time.Duration(s.cfg.AckTimeoutMs) * time.Millisecond
	maxRetx := s.cfg.MaxRetransmit
	var targets []*observer
	for _, o := range s.observers {
		if o.path == path {
			o.seq = (o.seq + 1) & 0xFFFFFF
			cp := *o
			targets = append(targets, &cp)
		}
	}
	conn := s.conn
	s.mu.Unlock()

	for _, o := range targets {
		msgType := TypeNON
		if notifyCON {
			msgType = TypeCON
		}
		mid := uint16(s.nextMsgID.Add(1))
		m := Message{Type: msgType, Code: CodeContent, MsgID: mid, Token: o.token, Payload: []byte(payload)}
		m.AddUintOpt(OptObserve, o.seq)
		m.AddUintOpt(OptContentFormat, uint32(cf))
		m.AddUintOpt(OptMaxAge, maxAge)
		m.AddBytesOpt(OptETag, computeETag([]byte(payload)))
		if o.isTCP && o.tcpCon != nil {
			if raw, err := EncodeTCPMessage(m); err == nil {
				_, _ = o.tcpCon.Write(raw)
				s.notifs.Add(1)
			}
			continue
		}
		if conn == nil {
			continue
		}
		raw, err := EncodeMessage(m)
		if err != nil {
			continue
		}
		if !notifyCON {
			_, _ = conn.WriteToUDP(raw, o.addr)
			s.notifs.Add(1)
			s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: o.addr.String(), FC: "NOTIFY", Summary: fmt.Sprintf("NON Observe %s seq=%d (%d B)", path, o.seq, len(payload)), RawHex: FormatHex(raw), Fields: DescribeMessageFields(m, raw, false)})
			continue
		}
		s.notifs.Add(1)
		s.wg.Add(1)
		go s.sendCONWithRetry(conn, o.addr, mid, raw, ackTimeout, maxRetx, o.addr.String()+"|"+path, true)
	}
	s.host.Emit("coap:resources", s.ListResources())
}

func (s *Server) sendCONWithRetry(conn *net.UDPConn, addr *net.UDPAddr, mid uint16, raw []byte, baseTimeout time.Duration, maxRetx int, obsKey string, isObs bool) {
	defer s.wg.Done()
	ch := make(chan byte, 1)
	s.mu.Lock()
	s.conPend[mid] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conPend, mid)
		s.mu.Unlock()
	}()
	wait := time.Duration(float64(baseTimeout) * (1.0 + rand.Float64()*0.5))
	for attempt := 0; attempt <= maxRetx; attempt++ {
		if _, err := conn.WriteToUDP(raw, addr); err != nil {
			return
		}
		t := time.NewTimer(wait)
		select {
		case replyType := <-ch:
			t.Stop()
			if replyType == TypeRST && isObs {
				s.mu.Lock()
				delete(s.observers, obsKey)
				s.mu.Unlock()
				s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr.String(), FC: "OBS-RST", Summary: fmt.Sprintf(core.Tr("收到 RST，已取消 Observe %s", "Received RST, cancelled Observe %s"), obsKey)})
			}
			return
		case <-t.C:
			wait *= 2
		}
	}
	if isObs {
		s.mu.Lock()
		delete(s.observers, obsKey)
		s.mu.Unlock()
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("CoAP 服务端已在运行中", "CoAP server is already running"))
	}
	s.cfg = cfg
	s.loadResourcesLocked(cfg)
	s.dedup = make(map[string]dedupEntry)
	s.block1Buf = make(map[string]*block1State)
	s.listenAddr = ""
	s.tcpAddr = ""
	s.mcastAddr = ""
	useUDP := cfg.Transport != "tcp"
	useTCP := cfg.Transport == "tcp" || cfg.Transport == "both" || cfg.EnableTCP
	actualPort := cfg.Port
	var conn *net.UDPConn
	if useUDP {
		addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
		if err != nil {
			s.mu.Unlock()
			return err
		}
		uc, err := net.ListenUDP("udp", addr)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		conn = uc
		s.conn = uc
		s.listenAddr = uc.LocalAddr().String()
		actualPort = uc.LocalAddr().(*net.UDPAddr).Port
	}

	if useTCP {
		tln, terr := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(actualPort)))
		if terr != nil {
			if !useUDP {
				s.mu.Unlock()
				return terr
			}
		} else {
			s.tcpLn = tln
			s.tcpAddr = tln.Addr().String()
			if s.listenAddr == "" {
				s.listenAddr = s.tcpAddr
			}
			s.wg.Add(1)
			go s.serveTCP(tln)
		}
	}
	if useUDP && cfg.EnableMulticast {
		if maddr, merr := net.ResolveUDPAddr("udp4", MulticastAddrV4); merr == nil {
			if mc, lerr := net.ListenMulticastUDP("udp4", nil, maddr); lerr == nil {
				s.mcastConn = mc
				s.mcastAddr = MulticastAddrV4
				s.wg.Add(1)
				go s.serveUDP(mc, true)
			}
		}
	}

	s.running = true
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf(core.Tr("CoAP 服务端已启动 (%s): UDP %s | TCP %s | Multicast %s", "CoAP server started (%s): UDP %s | TCP %s | Multicast %s"), strings.ToUpper(cfg.Transport), s.listenAddr, s.tcpAddr, s.mcastAddr)})
	if conn != nil {
		s.wg.Add(1)
		go s.serveUDP(conn, false)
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
	conn, mc, tl := s.conn, s.mcastConn, s.tcpLn
	s.conn, s.mcastConn, s.tcpLn = nil, nil, nil
	active := make([]net.Conn, 0, len(s.tcpConns))
	for c := range s.tcpConns {
		active = append(active, c)
	}
	s.tcpConns = make(map[net.Conn]bool)
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if mc != nil {
		_ = mc.Close()
	}
	if tl != nil {
		_ = tl.Close()
	}
	for _, c := range active {
		_ = c.Close()
	}
	s.wg.Wait()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("CoAP 服务端已停止", "CoAP server stopped")})
	return nil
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
			peer := conn.RemoteAddr().String()
			s.mu.Lock()
			if s.tcpConns == nil {
				s.tcpConns = make(map[net.Conn]bool)
			}
			s.tcpConns[conn] = true
			s.mu.Unlock()
			s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: "tcp:" + peer, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("CoAP/TCP 客户端已连接: %s", "CoAP/TCP client connected: %s"), peer)})
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				delete(s.tcpConns, conn)
				s.mu.Unlock()
				s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: "tcp:" + peer, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("CoAP/TCP 客户端已断开: %s", "CoAP/TCP client disconnected: %s"), peer)})
			}()
			for {
				req, raw, err := ReadTCPMessage(conn)
				if err != nil {
					return
				}
				s.requests.Add(1)
				s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: "tcp:" + conn.RemoteAddr().String(), FC: CodeString(req.Code), Summary: fmt.Sprintf("TCP %s %s (%d B)", CodeString(req.Code), req.GetPath(), len(req.Payload)), RawHex: FormatHex(raw), Fields: DescribeMessageFields(req, raw, true)})
				resp, _ := s.handleRequest(conn.RemoteAddr().String(), nil, conn, req, false)
				out, err := EncodeTCPMessage(resp)
				if err != nil {
					continue
				}
				_, _ = conn.Write(out)
				s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "tcp:" + conn.RemoteAddr().String(), FC: CodeString(resp.Code), Summary: fmt.Sprintf("TCP %s (%d B)", CodeString(resp.Code), len(resp.Payload)), RawHex: FormatHex(out), Fields: DescribeMessageFields(resp, out, true), IsError: resp.Code >= (4 << 5)})
			}
		}(c)
	}
}

func (s *Server) serveUDP(conn *net.UDPConn, isMulticast bool) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		req, err := DecodeMessage(raw)
		if err != nil {
			s.errCount.Add(1)
			continue
		}

		// Deliver ACK/RST to waiting CON notifications / separate responses.
		if req.Type == TypeACK || req.Type == TypeRST {
			s.mu.Lock()
			ch := s.conPend[req.MsgID]
			if req.Type == TypeRST && len(req.Token) > 0 {
				for k, o := range s.observers {
					if o.addr != nil && o.addr.String() == remote.String() && bytes.Equal(o.token, req.Token) {
						delete(s.observers, k)
					}
				}
			}
			s.mu.Unlock()
			if ch != nil {
				select {
				case ch <- req.Type:
				default:
				}
				continue
			}
			if req.Code == CodeEmpty {
				continue
			}
		}

		// RFC 7252 §4.5 Deduplication cache (CON/NON).
		dedupKey := remote.String() + "|" + strconv.Itoa(int(req.MsgID))
		if !isMulticast {
			s.mu.Lock()
			now := time.Now()
			if ent, ok := s.dedup[dedupKey]; ok && now.Before(ent.expiresAt) {
				cached := ent.raw
				s.mu.Unlock()
				s.dedupHits.Add(1)
				_, _ = conn.WriteToUDP(cached, remote)
				s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: remote.String(), FC: "DEDUP", Summary: fmt.Sprintf(core.Tr("重复 MsgID=%d 命中去重缓存，重发应答", "Duplicate MsgID=%d hit dedup cache, resent reply"), req.MsgID), RawHex: FormatHex(cached), Fields: DescribeRawFields(cached)})
				continue
			}
			s.mu.Unlock()
		}

		s.requests.Add(1)
		path := req.GetPath()
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: CodeString(req.Code), Summary: fmt.Sprintf("%s %s %s mid=%d (%d B)", TypeString(req.Type), CodeString(req.Code), path, req.MsgID, len(req.Payload)), RawHex: FormatHex(raw), Fields: DescribeMessageFields(req, raw, false)})

		// RFC 7252 §8.2: multicast requests must not receive RST.
		if isMulticast && req.Code == CodeEmpty {
			continue
		}

		resp, sepDelay := s.handleRequest(remote.String(), remote, nil, req, isMulticast)
		if sepDelay > 0 && req.Type == TypeCON && !isMulticast {
			// RFC 7252 §5.2.2 Separate Response: send empty ACK now, then CON response later with same Token!
			emptyAck, _ := EncodeMessage(Message{Type: TypeACK, Code: CodeEmpty, MsgID: req.MsgID})
			_, _ = conn.WriteToUDP(emptyAck, remote)
			s.cacheDedup(dedupKey, emptyAck)
			s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: remote.String(), FC: "ACK", Summary: fmt.Sprintf(core.Tr("空 ACK mid=%d (Separate 延迟 %dms)", "Empty ACK mid=%d (Separate delay %dms)"), req.MsgID, sepDelay.Milliseconds()), RawHex: FormatHex(emptyAck), Fields: DescribeRawFields(emptyAck)})
			s.sepSent.Add(1)
			s.wg.Add(1)
			go func() {
				time.Sleep(sepDelay)
				resp.Type = TypeCON
				resp.MsgID = uint16(s.nextMsgID.Add(1))
				out, err := EncodeMessage(resp)
				if err != nil {
					s.wg.Done()
					return
				}
				s.mu.RLock()
				at := time.Duration(s.cfg.AckTimeoutMs) * time.Millisecond
				mr := s.cfg.MaxRetransmit
				s.mu.RUnlock()
				s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: remote.String(), FC: CodeString(resp.Code), Summary: fmt.Sprintf("Separate CON %s mid=%d tok=%s (%d B)", CodeString(resp.Code), resp.MsgID, hex.EncodeToString(resp.Token), len(resp.Payload)), RawHex: FormatHex(out), Fields: DescribeMessageFields(resp, out, false)})
				s.sendCONWithRetry(conn, remote, resp.MsgID, out, at, mr, "", false)
			}()
			continue
		}

		out, err := EncodeMessage(resp)
		if err != nil {
			continue
		}
		if !isMulticast {
			s.cacheDedup(dedupKey, out)
		}
		_, _ = conn.WriteToUDP(out, remote)
		s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: remote.String(), FC: CodeString(resp.Code), Summary: fmt.Sprintf("%s %s mid=%d (%d B)", TypeString(resp.Type), CodeString(resp.Code), resp.MsgID, len(resp.Payload)), RawHex: FormatHex(out), Fields: DescribeMessageFields(resp, out, false), IsError: resp.Code >= (4 << 5)})
	}
}

func (s *Server) cacheDedup(key string, raw []byte) {
	s.mu.Lock()
	life := time.Duration(s.cfg.DedupLifetimeSec) * time.Second
	now := time.Now()
	if len(s.dedup) > 1024 {
		for k, v := range s.dedup {
			if now.After(v.expiresAt) {
				delete(s.dedup, k)
			}
		}
	}
	s.dedup[key] = dedupEntry{raw: append([]byte(nil), raw...), expiresAt: now.Add(life)}
	s.mu.Unlock()
}

func (s *Server) handleRequest(peerKey string, udpRemote *net.UDPAddr, tcpConn net.Conn, req Message, isMulticast bool) (Message, time.Duration) {
	respType := TypeACK
	if req.Type == TypeNON || isMulticast {
		respType = TypeNON
	}
	resp := Message{Type: respType, MsgID: req.MsgID, Token: req.Token}

	// RFC 7252 §4.2 Empty CON Ping -> RST 0.00.
	if req.Code == CodeEmpty {
		if req.Type == TypeCON {
			return Message{Type: TypeRST, Code: CodeEmpty, MsgID: req.MsgID}, 0
		}
		return resp, 0
	}

	// RFC 7252 §5.4.1 Critical vs Elective option validation.
	for _, o := range req.Options {
		if !IsSupportedOption(o.Number) && IsCriticalOption(o.Number) {
			resp.Code = CodeBadOption
			resp.Payload = []byte(fmt.Sprintf("unsupported critical option %d", o.Number))
			return resp, 0
		}
	}

	path := req.GetPath()

	switch req.Code {
	case CodeGET, CodeFETCH:
		if req.Code == CodeGET && path == "/.well-known/core" {
			qv := req.GetQueryValues()
			rtFilter := qv.Get("rt")
			ctFilter := qv.Get("ct")
			titleFilter := qv.Get("title")
			var links []string
			for _, r := range s.ListResources() {
				if rtFilter != "" && !strings.Contains(r.RT, rtFilter) {
					continue
				}
				if ctFilter != "" && strconv.Itoa(int(r.ContentFormat)) != ctFilter {
					continue
				}
				if titleFilter != "" && !strings.Contains(strings.ToLower(r.Title), strings.ToLower(titleFilter)) {
					continue
				}
				meta := fmt.Sprintf("<%s>;ct=%d", r.Path, r.ContentFormat)
				if r.RT != "" {
					meta += fmt.Sprintf(`;rt="%s"`, r.RT)
				}
				if r.Title != "" {
					meta += fmt.Sprintf(`;title="%s"`, r.Title)
				}
				if r.Observable {
					meta += ";obs"
				}
				links = append(links, meta)
			}
			resp.Code = CodeContent
			resp.AddUintOpt(OptContentFormat, uint32(FormatLinkFmt))
			resp.Payload = []byte(strings.Join(links, ","))
			return resp, 0
		}
		s.mu.Lock()
		r, ok := s.resources[path]
		if !ok {
			s.mu.Unlock()
			resp.Code = CodeNotFound
			return resp, 0
		}
		if acc, hasAcc := req.GetUintOpt(OptAccept); hasAcc && uint16(acc) != r.ContentFormat {
			s.mu.Unlock()
			resp.Code = CodeNotAcceptable
			return resp, 0
		}
		obsKey := peerKey + "|" + path
		if ov, hasObs := req.GetUintOpt(OptObserve); hasObs && !isMulticast {
			if ov == 0 && r.Observable {
				s.observers[obsKey] = &observer{
					addr: udpRemote, token: append([]byte(nil), req.Token...), path: path, seq: 1,
					isTCP: tcpConn != nil, tcpCon: tcpConn,
				}
				resp.AddUintOpt(OptObserve, 1)
			} else if ov == 1 {
				delete(s.observers, obsKey)
			}
		}
		payload := []byte(r.Payload)
		cf := r.ContentFormat
		maxAge := r.MaxAge
		sepDelay := time.Duration(r.SeparateDelayMs) * time.Millisecond
		defBlockSz := s.cfg.DefaultBlockSz
		s.mu.Unlock()

		// RFC 8132 FETCH: optional JSON field projection.
		if req.Code == CodeFETCH && len(req.Payload) > 0 {
			var src map[string]any
			if err := json.Unmarshal(payload, &src); err == nil {
				var fields []string
				if err := json.Unmarshal(req.Payload, &fields); err != nil {
					for _, f := range strings.Split(string(req.Payload), ",") {
						if ft := strings.TrimSpace(f); ft != "" {
							fields = append(fields, ft)
						}
					}
				}
				sub := make(map[string]any)
				for _, f := range fields {
					if v, exists := src[f]; exists {
						sub[f] = v
					}
				}
				if b, err := json.Marshal(sub); err == nil {
					payload = b
					cf = FormatJSON
				}
			}
		}

		etag := computeETag(payload)
		// RFC 7252 §5.10.6 ETag validation -> 2.03 Valid.
		for _, reqETag := range req.GetAllOpt(OptETag) {
			if bytes.Equal(reqETag, etag) {
				resp.Code = CodeValid
				resp.AddBytesOpt(OptETag, etag)
				resp.AddUintOpt(OptMaxAge, maxAge)
				return resp, 0
			}
		}

		resp.Code = CodeContent
		resp.AddUintOpt(OptContentFormat, uint32(cf))
		resp.AddUintOpt(OptMaxAge, maxAge)
		resp.AddBytesOpt(OptETag, etag)
		if bv, hasB2 := req.GetUintOpt(OptBlock2); hasB2 || len(payload) > defBlockSz {
			var num uint32
			sz := defBlockSz
			szx := SizeToSZX(sz)
			if hasB2 {
				num, _, sz, szx = DecodeBlock(bv)
			}
			if sz > defBlockSz {
				sz = defBlockSz
				szx = SizeToSZX(sz)
			}
			start := int(num) * sz
			if start > len(payload) {
				resp.Code = CodeBadOption
				return resp, 0
			}
			end := start + sz
			more := end < len(payload)
			if !more {
				end = len(payload)
			}
			resp.AddUintOpt(OptBlock2, EncodeBlock(num, more, szx))
			resp.AddUintOpt(OptSize2, uint32(len(payload)))
			resp.Payload = payload[start:end]
			return resp, sepDelay
		}
		resp.Payload = payload
		return resp, sepDelay

	case CodePUT, CodePOST, CodePATCH, CodeiPATCH:
		s.mu.RLock()
		maxSz := s.cfg.MaxPayloadSize
		existing, existed := s.resources[path]
		writable := true
		if existed {
			writable = existing.Writable
		}
		var curPayload []byte
		if existed {
			curPayload = []byte(existing.Payload)
		}
		s.mu.RUnlock()

		// RFC 7959 Size1 check -> 4.13 Request Entity Too Large.
		if s1, hasS1 := req.GetUintOpt(OptSize1); hasS1 && int(s1) > maxSz {
			resp.Code = CodeEntityTooLarge
			resp.AddUintOpt(OptSize1, uint32(maxSz))
			return resp, 0
		}
		if existed && !writable {
			resp.Code = CodeMethodNA
			return resp, 0
		}
		// RFC 7252 §5.10.8 Conditional requests.
		if _, hasINM := req.GetBytesOpt(OptIfNoneMatch); hasINM && existed {
			resp.Code = CodePrecondFailed
			return resp, 0
		}
		if imList := req.GetAllOpt(OptIfMatch); len(imList) > 0 {
			if !existed {
				resp.Code = CodePrecondFailed
				return resp, 0
			}
			curETag := computeETag(curPayload)
			matched := false
			for _, im := range imList {
				if len(im) == 0 || bytes.Equal(im, curETag) {
					matched = true
					break
				}
			}
			if !matched {
				resp.Code = CodePrecondFailed
				return resp, 0
			}
		}

		// RFC 7959 Block1 reassembly with sequence check (4.08 Incomplete).
		data := req.Payload
		if bv, hasB1 := req.GetUintOpt(OptBlock1); hasB1 {
			num, more, _, szx := DecodeBlock(bv)
			key := peerKey + "|" + path
			s.mu.Lock()
			st := s.block1Buf[key]
			if num == 0 {
				st = &block1State{data: append([]byte(nil), req.Payload...), nextNum: 1, updatedAt: time.Now()}
				s.block1Buf[key] = st
			} else if st == nil || num != st.nextNum {
				s.mu.Unlock()
				resp.Code = CodeIncomplete
				return resp, 0
			} else {
				st.data = append(st.data, req.Payload...)
				st.nextNum++
				st.updatedAt = time.Now()
			}
			if len(st.data) > maxSz {
				delete(s.block1Buf, key)
				s.mu.Unlock()
				resp.Code = CodeEntityTooLarge
				resp.AddUintOpt(OptSize1, uint32(maxSz))
				return resp, 0
			}
			if more {
				s.mu.Unlock()
				resp.Code = CodeContinue
				resp.AddUintOpt(OptBlock1, EncodeBlock(num, true, szx))
				return resp, 0
			}
			data = st.data
			delete(s.block1Buf, key)
			s.mu.Unlock()
			resp.AddUintOpt(OptBlock1, EncodeBlock(num, false, szx))
		}

		finalPath := path
		if req.Code == CodePOST && existed && strings.HasSuffix(path, "/") {
			finalPath = path + strconv.FormatUint(uint64(s.nextMsgID.Add(1)), 10)
			existed = false
		}
		if req.Code == CodePATCH || req.Code == CodeiPATCH {
			if !existed {
				resp.Code = CodeNotFound
				return resp, 0
			}
			merged, err := applyJSONMergePatch(curPayload, data)
			if err != nil {
				resp.Code = CodeBadRequest
				resp.Payload = []byte(err.Error())
				return resp, 0
			}
			data = merged
		}
		s.UpdateResourceAndNotify(finalPath, string(data))
		if existed {
			resp.Code = CodeChanged
		} else {
			resp.Code = CodeCreated
			for _, seg := range strings.Split(strings.Trim(finalPath, "/"), "/") {
				if seg != "" {
					resp.Options = append(resp.Options, Option{Number: OptLocationPath, Value: []byte(seg)})
				}
			}
		}
		resp.AddBytesOpt(OptETag, computeETag(data))
		return resp, 0

	case CodeDELETE:
		s.mu.Lock()
		r, ok := s.resources[path]
		if !ok {
			s.mu.Unlock()
			resp.Code = CodeNotFound
			return resp, 0
		}
		if !r.Writable {
			s.mu.Unlock()
			resp.Code = CodeMethodNA
			return resp, 0
		}
		if imList := req.GetAllOpt(OptIfMatch); len(imList) > 0 {
			curETag := computeETag([]byte(r.Payload))
			matched := false
			for _, im := range imList {
				if len(im) == 0 || bytes.Equal(im, curETag) {
					matched = true
					break
				}
			}
			if !matched {
				s.mu.Unlock()
				resp.Code = CodePrecondFailed
				return resp, 0
			}
		}
		delete(s.resources, path)
		s.mu.Unlock()
		s.host.Emit("coap:resources", s.ListResources())
		resp.Code = CodeDeleted
		return resp, 0

	default:
		resp.Code = CodeMethodNA
		return resp, 0
	}
}

func applyJSONMergePatch(orig, patch []byte) ([]byte, error) {
	var pObj map[string]any
	if err := json.Unmarshal(patch, &pObj); err != nil {
		return nil, errors.New(core.Tr("PATCH 载荷必须是合法 JSON 对象 (RFC 7396)", "PATCH payload must be a valid JSON object (RFC 7396)"))
	}
	var base map[string]any
	if err := json.Unmarshal(orig, &base); err != nil || base == nil {
		base = make(map[string]any)
	}
	for k, v := range pObj {
		if v == nil {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	return json.Marshal(base)
}

// --- Client ---

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "udp" | "tcp" (RFC 8323)
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	MaxRetransmit       int    `json:"maxRetransmit"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "udp",
		RequestTimeoutMs:    1500,
		MaxRetransmit:       3,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

type ClientStatus struct {
	State      string `json:"state"`
	RemoteAddr string `json:"remoteAddr"`
	Transport  string `json:"transport"`
	LastError  string `json:"lastError"`
	Requests   uint64 `json:"requests"`
	Notifs     uint64 `json:"notifs"`
}

type RequestOptions struct {
	Method      string `json:"method"` // GET/POST/PUT/DELETE/FETCH/PATCH/iPATCH/PING
	Path        string `json:"path"`
	Payload     string `json:"payload"`
	MsgType     string `json:"msgType"` // "CON" | "NON"
	Observe     bool   `json:"observe"`
	CancelObs   bool   `json:"cancelObserve"`
	BlockSz     int    `json:"blockSize"`
	ETagHex     string `json:"etagHex"`
	IfMatchHex  string `json:"ifMatchHex"`
	IfNoneMatch bool   `json:"ifNoneMatch"`
	Accept      int    `json:"accept"` // -1 = omit
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Path       string `json:"path"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type Client struct {
	host      core.Host
	mu        sync.RWMutex
	cfg       ClientConfig
	running   bool
	conn      *net.UDPConn
	tcpConn   net.Conn
	remote    string
	state     string
	lastError string

	pendMu     sync.Mutex
	pendingMID map[uint16]chan Message
	pendingTok map[string]chan Message
	nextMsgID  atomic.Uint32
	nextTok    atomic.Uint32

	notifs      []map[string]any
	pollsMu     sync.RWMutex
	polls       []PollTask
	tcpMu       sync.Mutex
	reconnectCh chan bool
	stopCh      chan struct{}
	wg          sync.WaitGroup

	reqCount   atomic.Uint64
	notifCount atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		cfg:        DefaultClientConfig(),
		state:      "stopped",
		pendingMID: make(map[uint16]chan Message),
		pendingTok: make(map[string]chan Message),
	}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State: c.state, RemoteAddr: c.remote, Transport: strings.ToUpper(c.cfg.Transport),
		LastError: c.lastError, Requests: c.reqCount.Load(), Notifs: c.notifCount.Load(),
	}
}
func (c *Client) ListNotifs() []map[string]any { c.mu.RLock(); defer c.mu.RUnlock(); return append([]map[string]any(nil), c.notifs...) }
func (c *Client) ListPolls() []PollTask        { c.pollsMu.RLock(); defer c.pollsMu.RUnlock(); return append([]PollTask(nil), c.polls...) }
func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	c.pollsMu.Lock()
	c.polls = append([]PollTask(nil), tasks...)
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.Transport != "tcp" {
		cfg.Transport = "udp"
	}
	if cfg.RequestTimeoutMs <= 0 {
		cfg.RequestTimeoutMs = 1500
	}
	if cfg.MaxRetransmit <= 0 {
		cfg.MaxRetransmit = 3
	}
	cfg.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	var uconn *net.UDPConn
	var tconn net.Conn
	if cfg.Transport == "tcp" {
		tc, err := net.DialTimeout("tcp", addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
		if err != nil {
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 CoAP/TCP 服务端 %s 失败: %v", "Failed to connect to CoAP/TCP server %s: %v"), addr, err), IsError: true})
			return err
		}
		tconn = tc
	} else {
		ra, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("解析 CoAP/UDP 地址 %s 失败: %v", "Failed to resolve CoAP/UDP address %s: %v"), addr, err), IsError: true})
			return err
		}
		uc, err := net.DialUDP("udp", nil, ra)
		if err != nil {
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 CoAP/UDP 服务端 %s 失败: %v", "Failed to connect to CoAP/UDP server %s: %v"), addr, err), IsError: true})
			return err
		}
		uconn = uc
	}
	stopCh := make(chan struct{})
	var rch chan bool
	if tconn != nil {
		rch = make(chan bool, 1)
	}
	c.mu.Lock()
	c.cfg = cfg
	c.conn = uconn
	c.tcpConn = tconn
	c.remote = addr
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.mu.Unlock()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("CoAP 客户端已连接到 %s (%s)", "CoAP client connected to %s (%s)"), addr, strings.ToUpper(cfg.Transport))})
	c.host.Emit("coap:client_status", c.Status())
	if tconn != nil {
		c.wg.Add(3)
		go c.readTCPLoop(tconn, stopCh)
		go c.reconnectTCPLoop(stopCh, rch)
	} else {
		c.wg.Add(2)
		go c.readUDPLoop(uconn)
	}
	go c.pollLoop()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.cfg.Transport != "tcp" || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("当前非运行中的 CoAP/TCP 会话", "Not an active CoAP/TCP session"))
	}
	tc := c.tcpConn
	c.tcpConn = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()
	if tc != nil {
		_ = tc.Close()
	}
	c.host.Emit("coap:client_status", c.Status())
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) markTCPDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.tcpConn != conn || c.tcpConn == nil {
		c.mu.Unlock()
		return
	}
	old := c.tcpConn
	peer := c.remote
	c.tcpConn = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()
	_ = old.Close()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("与 CoAP/TCP 服务端 %s 的连接已断开: %v", "Disconnected from CoAP/TCP server %s: %v"), peer, err), IsError: true})
	c.host.Emit("coap:client_status", c.Status())
	if autoRec && rch != nil {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) reconnectTCPLoop(stopCh chan struct{}, rch chan bool) {
	defer c.wg.Done()
	for {
		var manual bool
		select {
		case <-stopCh:
			return
		case manual = <-rch:
		}
		first := true
		for {
			c.mu.RLock()
			running, connected, cfg := c.running, c.tcpConn != nil, c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !(manual && first) {
				interval := time.Duration(core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)) * time.Millisecond
				timer := time.NewTimer(interval)
				select {
				case <-stopCh:
					timer.Stop()
					return
				case manual = <-rch:
					timer.Stop()
				case <-timer.C:
				}
			}
			first = false
			c.mu.RLock()
			running, connected, cfg = c.running, c.tcpConn != nil, c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !cfg.AutoReconnect && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.host.Emit("coap:client_status", c.Status())
				break
			}
			manual = false
			addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			tc, err := net.DialTimeout("tcp", addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if cfg.AutoReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "RECONNECT", Summary: fmt.Sprintf(core.Tr("重连 CoAP/TCP %s 失败: %v", "Reconnect to CoAP/TCP %s failed: %v"), addr, err), IsError: true})
				c.host.Emit("coap:client_status", c.Status())
				if !cfg.AutoReconnect {
					break
				}
				continue
			}
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = tc.Close()
				return
			}
			c.tcpConn = tc
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readTCPLoop(tc, stopCh)
			c.mu.Unlock()
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "RECONNECT", Summary: fmt.Sprintf(core.Tr("重新连接 CoAP/TCP 成功: %s", "Reconnected to CoAP/TCP successfully: %s"), addr)})
			c.host.Emit("coap:client_status", c.Status())
			break
		}
	}
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	close(c.stopCh)
	uc, tc := c.conn, c.tcpConn
	c.conn, c.tcpConn = nil, nil
	c.state = "stopped"
	c.mu.Unlock()
	if uc != nil {
		_ = uc.Close()
	}
	if tc != nil {
		_ = tc.Close()
	}
	c.wg.Wait()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("CoAP 客户端已断开并停止", "CoAP client disconnected and stopped")})
	c.host.Emit("coap:client_status", c.Status())
	return nil
}

func (c *Client) dispatchIncoming(m Message, raw []byte, peer string, ackFn func(Message)) {
	c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: CodeString(m.Code), Summary: fmt.Sprintf("%s %s mid=%d tok=%s (%d B)", TypeString(m.Type), CodeString(m.Code), m.MsgID, hex.EncodeToString(m.Token), len(m.Payload)), RawHex: FormatHex(raw), Fields: DescribeMessageFields(m, raw, strings.HasPrefix(peer, "tcp:")), IsError: m.Code >= (4 << 5)})

	// Empty ACK for a Separate Response (RFC 7252 §5.2.2) — keep waiting on Token!
	if m.Type == TypeACK && m.Code == CodeEmpty {
		c.pendMu.Lock()
		delete(c.pendingMID, m.MsgID)
		c.pendMu.Unlock()
		return
	}

	// Send empty ACK back to server if this is a separate CON response or CON Observe notification.
	if m.Type == TypeCON && ackFn != nil {
		ackFn(Message{Type: TypeACK, Code: CodeEmpty, MsgID: m.MsgID})
	}

	tokKey := hex.EncodeToString(m.Token)
	c.pendMu.Lock()
	var ch chan Message
	if m.MsgID != 0 {
		ch = c.pendingMID[m.MsgID]
	}
	if ch == nil && tokKey != "" {
		ch = c.pendingTok[tokKey]
	}
	if ch != nil {
		delete(c.pendingMID, m.MsgID)
		if tokKey != "" {
			delete(c.pendingTok, tokKey)
		}
	}
	c.pendMu.Unlock()
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
		return
	}
	if seq, ok := m.GetUintOpt(OptObserve); ok {
		c.notifCount.Add(1)
		c.mu.Lock()
		c.notifs = append([]map[string]any{{"time": time.Now().Format("15:04:05.000"), "seq": seq, "type": TypeString(m.Type), "code": CodeString(m.Code), "payload": string(m.Payload)}}, c.notifs...)
		if len(c.notifs) > 100 {
			c.notifs = c.notifs[:100]
		}
		c.mu.Unlock()
		c.host.Emit("coap:notifs", c.ListNotifs())
	}
}

func (c *Client) readUDPLoop(conn *net.UDPConn) {
	defer c.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		m, err := DecodeMessage(raw)
		if err != nil {
			continue
		}
		c.dispatchIncoming(m, raw, conn.RemoteAddr().String(), func(ack Message) {
			if out, e := EncodeMessage(ack); e == nil {
				_, _ = conn.Write(out)
			}
		})
	}
}

func (c *Client) readTCPLoop(conn net.Conn, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		m, raw, err := ReadTCPMessage(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markTCPDisconnected(conn, err)
			return
		}
		c.dispatchIncoming(m, raw, "tcp:"+conn.RemoteAddr().String(), nil)
	}
}

func (c *Client) sendOnce(m Message) (Message, error) {
	c.mu.RLock()
	uc, tc := c.conn, c.tcpConn
	ackTimeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	maxRetx := c.cfg.MaxRetransmit
	remote := c.remote
	c.mu.RUnlock()
	if uc == nil && tc == nil {
		return Message{}, errors.New(core.Tr("CoAP 客户端未启动", "CoAP client is not started"))
	}
	m.MsgID = uint16(c.nextMsgID.Add(1))
	if len(m.Token) == 0 && m.Code != CodeEmpty {
		t := make([]byte, 4)
		binary.BigEndian.PutUint32(t, c.nextTok.Add(1))
		m.Token = t
	}
	tokKey := hex.EncodeToString(m.Token)
	ch := make(chan Message, 1)
	c.pendMu.Lock()
	c.pendingMID[m.MsgID] = ch
	if tokKey != "" {
		c.pendingTok[tokKey] = ch
	}
	c.pendMu.Unlock()
	defer func() {
		c.pendMu.Lock()
		delete(c.pendingMID, m.MsgID)
		if tokKey != "" {
			delete(c.pendingTok, tokKey)
		}
		c.pendMu.Unlock()
	}()

	if tc != nil {
		raw, err := EncodeTCPMessage(m)
		if err != nil {
			return Message{}, err
		}
		c.tcpMu.Lock()
		_, err = tc.Write(raw)
		c.tcpMu.Unlock()
		if err != nil {
			c.markTCPDisconnected(tc, err)
			return Message{}, err
		}
		c.reqCount.Add(1)
		c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "tcp:" + remote, FC: CodeString(m.Code), Summary: fmt.Sprintf("TCP %s %s (%d B)", CodeString(m.Code), m.GetPath(), len(m.Payload)), RawHex: FormatHex(raw), Fields: DescribeMessageFields(m, raw, true)})
		t := time.NewTimer(ackTimeout * 2)
		defer t.Stop()
		select {
		case resp := <-ch:
			return resp, nil
		case <-t.C:
			return Message{}, errors.New(core.Tr("CoAP TCP 等待应答超时", "CoAP TCP timed out waiting for response"))
		}
	}

	raw, err := EncodeMessage(m)
	if err != nil {
		return Message{}, err
	}
	retries := 0
	if m.Type == TypeCON {
		retries = maxRetx
	}
	// RFC 7252 §4.2 exponential backoff with ACK_RANDOM_FACTOR=1.5.
	wait := time.Duration(float64(ackTimeout) * (1.0 + rand.Float64()*0.5))
	for attempt := 0; attempt <= retries; attempt++ {
		if _, err := uc.Write(raw); err != nil {
			return Message{}, err
		}
		c.reqCount.Add(1)
		c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: remote, FC: CodeString(m.Code), Summary: fmt.Sprintf("%s %s %s mid=%d try=%d (%d B)", TypeString(m.Type), CodeString(m.Code), m.GetPath(), m.MsgID, attempt+1, len(m.Payload)), RawHex: FormatHex(raw), Fields: DescribeMessageFields(m, raw, false)})
		t := time.NewTimer(wait)
		select {
		case resp := <-ch:
			t.Stop()
			return resp, nil
		case <-t.C:
			wait *= 2
		}
	}
	return Message{}, errors.New(core.Tr("CoAP 等待应答超时（已达最大重传次数）", "CoAP timed out waiting for response (max retransmits reached)"))
}

func (c *Client) Request(method, path, payload string, observe bool, blockSz int) (map[string]any, error) {
	return c.RequestEx(RequestOptions{Method: method, Path: path, Payload: payload, Observe: observe, BlockSz: blockSz, Accept: -1})
}

func (c *Client) RequestEx(opt RequestOptions) (map[string]any, error) {
	var code byte
	switch strings.ToUpper(opt.Method) {
	case "GET":
		code = CodeGET
	case "POST":
		code = CodePOST
	case "PUT":
		code = CodePUT
	case "DELETE":
		code = CodeDELETE
	case "FETCH":
		code = CodeFETCH
	case "PATCH":
		code = CodePATCH
	case "IPATCH":
		code = CodeiPATCH
	case "PING":
		code = CodeEmpty
	default:
		code = CodeGET
	}
	msgType := TypeCON
	if strings.EqualFold(opt.MsgType, "NON") {
		msgType = TypeNON
	}
	if code == CodeEmpty {
		resp, err := c.sendOnce(Message{Type: TypeCON, Code: CodeEmpty})
		if err != nil {
			return nil, err
		}
		return map[string]any{"code": CodeString(resp.Code), "type": TypeString(resp.Type), "payload": ""}, nil
	}

	attachCond := func(m *Message) error {
		if opt.ETagHex != "" {
			b, err := parseHexBytes(opt.ETagHex)
			if err != nil {
				return err
			}
			m.AddBytesOpt(OptETag, b)
		}
		if opt.IfMatchHex != "" {
			b, err := parseHexBytes(opt.IfMatchHex)
			if err != nil {
				return err
			}
			m.AddBytesOpt(OptIfMatch, b)
		}
		if opt.IfNoneMatch {
			m.AddBytesOpt(OptIfNoneMatch, nil)
		}
		if opt.Accept >= 0 {
			m.AddUintOpt(OptAccept, uint32(opt.Accept))
		}
		return nil
	}

	if (code == CodePUT || code == CodePOST) && opt.BlockSz > 0 && len(opt.Payload) > opt.BlockSz {
		data := []byte(opt.Payload)
		szx := SizeToSZX(opt.BlockSz)
		bs := 1 << (szx + 4)
		var lastResp Message
		for i, num := 0, uint32(0); i < len(data); i, num = i+bs, num+1 {
			end := i + bs
			more := end < len(data)
			if !more {
				end = len(data)
			}
			m := Message{Type: msgType, Code: code, Payload: data[i:end]}
			m.SetPath(opt.Path)
			if num == 0 {
				m.AddUintOpt(OptSize1, uint32(len(data)))
				if err := attachCond(&m); err != nil {
					return nil, err
				}
			}
			m.AddUintOpt(OptBlock1, EncodeBlock(num, more, szx))
			resp, err := c.sendOnce(m)
			if err != nil {
				return nil, err
			}
			lastResp = resp
			if more && resp.Code != CodeContinue {
				return map[string]any{"code": CodeString(resp.Code), "payload": string(resp.Payload)}, fmt.Errorf(core.Tr("Block1 预期 2.31 Continue，实际 %s", "Block1 expected 2.31 Continue, got %s"), CodeString(resp.Code))
			}
		}
		et, _ := lastResp.GetBytesOpt(OptETag)
		return map[string]any{"code": CodeString(lastResp.Code), "payload": string(lastResp.Payload), "etagHex": hex.EncodeToString(et)}, nil
	}

	var full bytes.Buffer
	var lastResp Message
	blocks := 0
	for num := uint32(0); num < 128; num++ {
		m := Message{Type: msgType, Code: code, Payload: []byte(opt.Payload)}
		m.SetPath(opt.Path)
		if num == 0 {
			if err := attachCond(&m); err != nil {
				return nil, err
			}
			if opt.CancelObs {
				m.AddUintOpt(OptObserve, 1)
			} else if opt.Observe {
				m.AddUintOpt(OptObserve, 0)
			}
		}
		if opt.BlockSz > 0 && (code == CodeGET || code == CodeFETCH) && (num > 0 || (!opt.Observe && !opt.CancelObs)) {
			m.AddUintOpt(OptBlock2, EncodeBlock(num, false, SizeToSZX(opt.BlockSz)))
		}
		resp, err := c.sendOnce(m)
		if err != nil {
			return nil, err
		}
		lastResp = resp
		full.Write(resp.Payload)
		blocks++
		bv, hasB2 := resp.GetUintOpt(OptBlock2)
		if !hasB2 {
			break
		}
		_, more, _, _ := DecodeBlock(bv)
		if !more {
			break
		}
	}
	et, _ := lastResp.GetBytesOpt(OptETag)
	maxAge, _ := lastResp.GetUintOpt(OptMaxAge)
	var locParts []string
	for _, lp := range lastResp.GetAllOpt(OptLocationPath) {
		locParts = append(locParts, string(lp))
	}
	loc := ""
	if len(locParts) > 0 {
		loc = "/" + strings.Join(locParts, "/")
	}
	return map[string]any{
		"code":     CodeString(lastResp.Code),
		"type":     TypeString(lastResp.Type),
		"payload":  full.String(),
		"blocks":   blocks,
		"etagHex":  hex.EncodeToString(et),
		"maxAge":   maxAge,
		"location": loc,
	}, nil
}

func (c *Client) pollLoop() {
	defer c.wg.Done()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	last := make(map[string]time.Time)
	for {
		select {
		case <-c.stopCh:
			return
		case now := <-t.C:
			c.pollsMu.RLock()
			snap := append([]PollTask(nil), c.polls...)
			c.pollsMu.RUnlock()
			changed := false
			for i, task := range snap {
				if !task.Enabled {
					continue
				}
				iv := task.IntervalMs
				if iv < 200 {
					iv = 1000
				}
				if l, ok := last[task.ID]; ok && now.Sub(l) < time.Duration(iv)*time.Millisecond {
					continue
				}
				last[task.ID] = now
				res, err := c.Request("GET", task.Path, "", false, 0)
				c.pollsMu.Lock()
				if i < len(c.polls) && c.polls[i].ID == task.ID {
					c.polls[i].UpdatedAt = now.Format("15:04:05.000")
					if err != nil {
						c.polls[i].LastError = err.Error()
						c.polls[i].LastValue = ""
					} else {
						c.polls[i].LastError = ""
						c.polls[i].LastValue = fmt.Sprintf("%s: %s", res["code"], res["payload"])
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("coap:polls", c.ListPolls())
			}
		}
	}
}

// --- Plugin Registration ---

const ProtocolID = "coap"

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{ID: ProtocolID, Name: "CoAP", Description: "受限应用协议 (UDP/TCP 5683、RFC 7252/6690/7641/7959/8132/8323、重传去重/Separate/ETag/Observe/Block/FETCH+PATCH)", Roles: []core.Role{core.RoleServer, core.RoleClient}, Available: true, Version: "RFC 7252/7641/7959/8132/8323", DefaultPort: DefaultPort}
}
func (f *factory) DefaultConfigFileName(role core.Role) string {
	if role == core.RoleServer {
		return ServerConfigFileName
	}
	return ""
}
func (f *factory) DefaultConfigJSON(role core.Role) ([]byte, error) {
	return json.MarshalIndent(ServerFileConfig{Version: 1, Server: DefaultServerConfig()}, "", "  ")
}
func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		si := &serverInst{host: host, srv: NewServer(host)}
		if dir := host.ConfigDir(); dir != "" {
			p := filepath.Join(dir, ServerConfigFileName)
			si.cfgPath = p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				_ = saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
			} else if err == nil {
				if fc, lerr := loadServerFileConfig(p); lerr == nil {
					si.srv.ApplyConfig(fc.Server)
				}
			}
		}
		return si, nil
	}
	return &clientInst{cli: NewClient(host)}, nil
}

type serverInst struct {
	host    core.Host
	srv     *Server
	cfgPath string
}

func (si *serverInst) Start(raw json.RawMessage) error {
	cfg := si.srv.GetConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	if err := si.srv.Start(cfg); err != nil {
		return err
	}
	if si.cfgPath != "" {
		_ = saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
	}
	return nil
}
func (si *serverInst) Stop() error { return si.srv.Stop() }
func (si *serverInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": si.srv.GetConfig(), "configPath": si.cfgPath, "listenAddr": si.srv.ListenAddr(), "tcpAddr": si.srv.TCPListenAddr(), "resources": si.srv.ListResources(), "stats": si.srv.Stats()}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.srv.ApplyConfig(cfg)
		if si.cfgPath != "" {
			_ = saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.srv.GetConfig(), nil
	case "notify":
		var p struct {
			Path    string `json:"path"`
			Payload string `json:"payload"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.srv.UpdateResourceAndNotify(p.Path, p.Payload)
		return map[string]any{"ok": true}, nil
	case "reset_config":
		si.srv.ApplyConfig(DefaultServerConfig())
		return si.srv.GetConfig(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 CoAP 服务端指令: %s", "Unknown CoAP server command: %s"), method)
	}
}

type clientInst struct{ cli *Client }

func (ci *clientInst) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	return ci.cli.Start(cfg)
}
func (ci *clientInst) Stop() error { return ci.cli.Stop() }
func (ci *clientInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": ci.cli.GetConfig(), "status": ci.cli.Status(), "notifs": ci.cli.ListNotifs(), "polls": ci.cli.ListPolls()}, nil
	case "request":
		var opt RequestOptions
		opt.Accept = -1
		if err := json.Unmarshal(params, &opt); err != nil {
			return nil, err
		}
		return ci.cli.RequestEx(opt)
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	case "reconnect":
		return map[string]any{"ok": ci.cli.Reconnect() == nil}, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 CoAP 客户端指令: %s", "Unknown CoAP client command: %s"), method)
	}
}
