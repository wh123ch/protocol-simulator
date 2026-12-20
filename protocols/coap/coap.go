package coap

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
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
)

type observer struct {
	addr  *net.UDPAddr
	token []byte
	path  string
	seq   uint32
}

type ServerStats struct {
	Resources     int    `json:"resources"`
	Observers     int    `json:"observers"`
	Requests      uint64 `json:"requests"`
	Notifications uint64 `json:"notifications"`
	Errors        uint64 `json:"errors"`
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	conn       *net.UDPConn
	listenAddr string

	resources map[string]*ResourceConfig
	observers map[string]*observer
	block1Buf map[string][]byte

	nextMsgID atomic.Uint32
	wg        sync.WaitGroup

	requests atomic.Uint64
	notifs   atomic.Uint64
	errCount atomic.Uint64
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:      host,
		cfg:       DefaultServerConfig(),
		resources: make(map[string]*ResourceConfig),
		observers: make(map[string]*observer),
		block1Buf: make(map[string][]byte),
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

func (s *Server) ListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }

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
	return ServerStats{Resources: nr, Observers: no, Requests: s.requests.Load(), Notifications: s.notifs.Load(), Errors: s.errCount.Load()}
}

func (s *Server) UpdateResourceAndNotify(path, payload string) {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	s.mu.Lock()
	r, ok := s.resources[path]
	if !ok {
		r = &ResourceConfig{Path: path, ContentFormat: FormatTextPlain, Observable: true, Writable: true}
		s.resources[path] = r
	}
	r.Payload = payload
	cf := r.ContentFormat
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

	if conn != nil {
		for _, o := range targets {
			m := Message{Type: TypeNON, Code: CodeContent, MsgID: uint16(s.nextMsgID.Add(1)), Token: o.token, Payload: []byte(payload)}
			m.AddUintOpt(OptObserve, o.seq)
			m.AddUintOpt(OptContentFormat, uint32(cf))
			if raw, err := EncodeMessage(m); err == nil {
				_, _ = conn.WriteToUDP(raw, o.addr)
				s.notifs.Add(1)
				s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: o.addr.String(), FC: "NOTIFY", Summary: fmt.Sprintf("Observe %s seq=%d (%d B)", path, o.seq, len(payload)), RawHex: FormatHex(raw)})
			}
		}
	}
	s.host.Emit("coap:resources", s.ListResources())
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("CoAP 服务端已在运行中")
	}
	s.cfg = cfg
	s.loadResourcesLocked(cfg)
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.conn = conn
	s.listenAddr = conn.LocalAddr().String()
	s.running = true
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf("CoAP 服务端已启动，监听 UDP %s", s.listenAddr)})
	s.wg.Add(1)
	go s.serveLoop(conn)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	conn := s.conn
	s.conn = nil
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	s.wg.Wait()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: "CoAP 服务端已停止"})
	return nil
}

func (s *Server) serveLoop(conn *net.UDPConn) {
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
		s.requests.Add(1)
		path := req.GetPath()
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: CodeString(req.Code), Summary: fmt.Sprintf("%s %s %s mid=%d (%d B)", TypeString(req.Type), CodeString(req.Code), path, req.MsgID, len(req.Payload)), RawHex: FormatHex(raw)})

		resp := s.handleRequest(remote, req)
		out, err := EncodeMessage(resp)
		if err != nil {
			continue
		}
		_, _ = conn.WriteToUDP(out, remote)
		s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: remote.String(), FC: CodeString(resp.Code), Summary: fmt.Sprintf("%s %s mid=%d (%d B)", TypeString(resp.Type), CodeString(resp.Code), resp.MsgID, len(resp.Payload)), RawHex: FormatHex(out), IsError: resp.Code >= (4 << 5)})
	}
}

func (s *Server) handleRequest(remote *net.UDPAddr, req Message) Message {
	respType := TypeACK
	if req.Type == TypeNON {
		respType = TypeNON
	}
	resp := Message{Type: respType, MsgID: req.MsgID, Token: req.Token}
	path := req.GetPath()

	switch req.Code {
	case CodeEmpty:
		// RFC 7252 §4.2: CoAP Ping (CON 0.00) must be answered with RST 0.00.
		if req.Type == TypeCON {
			return Message{Type: TypeRST, Code: CodeEmpty, MsgID: req.MsgID}
		}
		return resp
	case CodeGET:
		if path == "/.well-known/core" {
			var links []string
			for _, r := range s.ListResources() {
				obs := ""
				if r.Observable {
					obs = ";obs"
				}
				links = append(links, fmt.Sprintf("<%s>;ct=%d%s", r.Path, r.ContentFormat, obs))
			}
			resp.Code = CodeContent
			resp.AddUintOpt(OptContentFormat, uint32(FormatLinkFmt))
			resp.Payload = []byte(strings.Join(links, ","))
			return resp
		}
		s.mu.Lock()
		r, ok := s.resources[path]
		if !ok {
			s.mu.Unlock()
			resp.Code = CodeNotFound
			return resp
		}
		obsKey := remote.String() + "|" + path
		if ov, hasObs := req.GetUintOpt(OptObserve); hasObs {
			if ov == 0 && r.Observable {
				s.observers[obsKey] = &observer{addr: remote, token: append([]byte(nil), req.Token...), path: path, seq: 1}
				resp.AddUintOpt(OptObserve, 1)
			} else if ov == 1 {
				delete(s.observers, obsKey)
			}
		}
		payload := []byte(r.Payload)
		cf := r.ContentFormat
		defBlockSz := s.cfg.DefaultBlockSz
		s.mu.Unlock()

		// RFC 7959 Block2 handling.
		resp.Code = CodeContent
		resp.AddUintOpt(OptContentFormat, uint32(cf))
		if bv, hasB2 := req.GetUintOpt(OptBlock2); hasB2 || len(payload) > defBlockSz {
			var num uint32
			sz := defBlockSz
			szx := SizeToSZX(sz)
			if hasB2 {
				num, _, sz, szx = DecodeBlock(bv)
			}
			start := int(num) * sz
			if start > len(payload) {
				resp.Code = CodeBadOption
				return resp
			}
			end := start + sz
			more := false
			if end < len(payload) {
				more = true
			} else {
				end = len(payload)
			}
			resp.AddUintOpt(OptBlock2, EncodeBlock(num, more, szx))
			resp.AddUintOpt(OptSize2, uint32(len(payload)))
			resp.Payload = payload[start:end]
			return resp
		}
		resp.Payload = payload
		return resp

	case CodePUT, CodePOST:
		// RFC 7959 Block1 reassembly.
		data := req.Payload
		if bv, hasB1 := req.GetUintOpt(OptBlock1); hasB1 {
			num, more, _, szx := DecodeBlock(bv)
			key := remote.String() + "|" + path
			s.mu.Lock()
			if num == 0 {
				s.block1Buf[key] = append([]byte(nil), req.Payload...)
			} else {
				s.block1Buf[key] = append(s.block1Buf[key], req.Payload...)
			}
			if more {
				s.mu.Unlock()
				resp.Code = CodeContinue
				resp.AddUintOpt(OptBlock1, EncodeBlock(num, true, szx))
				return resp
			}
			data = s.block1Buf[key]
			delete(s.block1Buf, key)
			s.mu.Unlock()
			resp.AddUintOpt(OptBlock1, EncodeBlock(num, false, szx))
		}
		s.mu.RLock()
		existing, existed := s.resources[path]
		writable := true
		if existed {
			writable = existing.Writable
		}
		s.mu.RUnlock()
		if !writable {
			resp.Code = CodeMethodNA
			return resp
		}
		s.UpdateResourceAndNotify(path, string(data))
		if existed {
			resp.Code = CodeChanged
		} else {
			resp.Code = CodeCreated
		}
		return resp

	case CodeDELETE:
		s.mu.Lock()
		r, ok := s.resources[path]
		if !ok {
			s.mu.Unlock()
			resp.Code = CodeNotFound
			return resp
		}
		if !r.Writable {
			s.mu.Unlock()
			resp.Code = CodeMethodNA
			return resp
		}
		delete(s.resources, path)
		s.mu.Unlock()
		s.host.Emit("coap:resources", s.ListResources())
		resp.Code = CodeDeleted
		return resp

	default:
		resp.Code = CodeMethodNA
		return resp
	}
}

type ClientConfig struct {
	Host             string `json:"host"`
	Port             int    `json:"port"`
	RequestTimeoutMs int    `json:"requestTimeoutMs"`
	AutoReconnect    bool   `json:"autoReconnect"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{Host: "127.0.0.1", Port: DefaultPort, RequestTimeoutMs: 4000, AutoReconnect: true}
}

type ClientStatus struct {
	State      string `json:"state"`
	RemoteAddr string `json:"remoteAddr"`
	LastError  string `json:"lastError"`
	Requests   uint64 `json:"requests"`
	Notifs     uint64 `json:"notifs"`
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
	remote    *net.UDPAddr
	state     string
	lastError string

	pendMu    sync.Mutex
	pending   map[uint16]chan Message
	nextMsgID atomic.Uint32
	nextTok   atomic.Uint32

	notifs  []map[string]any
	pollsMu sync.RWMutex
	polls   []PollTask
	stopCh  chan struct{}
	wg      sync.WaitGroup

	reqCount   atomic.Uint64
	notifCount atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped", pending: make(map[uint16]chan Message)}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	r := ""
	if c.remote != nil {
		r = c.remote.String()
	}
	return ClientStatus{State: c.state, RemoteAddr: r, LastError: c.lastError, Requests: c.reqCount.Load(), Notifs: c.notifCount.Load()}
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
	if cfg.RequestTimeoutMs <= 0 {
		cfg.RequestTimeoutMs = 4000
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.cfg = cfg
	c.conn = conn
	c.remote = raddr
	c.running = true
	c.state = "connected"
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.mu.Unlock()
	c.host.Emit("coap:client_status", c.Status())
	c.wg.Add(2)
	go c.readLoop(conn)
	go c.pollLoop()
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	close(c.stopCh)
	conn := c.conn
	c.conn = nil
	c.state = "stopped"
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.host.Emit("coap:client_status", c.Status())
	return nil
}

func (c *Client) readLoop(conn *net.UDPConn) {
	defer c.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		m, err := DecodeMessage(buf[:n])
		if err != nil {
			continue
		}
		c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: conn.RemoteAddr().String(), FC: CodeString(m.Code), Summary: fmt.Sprintf("%s %s mid=%d (%d B)", TypeString(m.Type), CodeString(m.Code), m.MsgID, len(m.Payload)), RawHex: FormatHex(buf[:n]), IsError: m.Code >= (4 << 5)})
		c.pendMu.Lock()
		ch := c.pending[m.MsgID]
		delete(c.pending, m.MsgID)
		c.pendMu.Unlock()
		if ch != nil {
			ch <- m
			close(ch)
			continue
		}
		if seq, ok := m.GetUintOpt(OptObserve); ok {
			c.notifCount.Add(1)
			c.mu.Lock()
			c.notifs = append([]map[string]any{{"time": time.Now().Format("15:04:05.000"), "seq": seq, "code": CodeString(m.Code), "payload": string(m.Payload)}}, c.notifs...)
			if len(c.notifs) > 100 {
				c.notifs = c.notifs[:100]
			}
			c.mu.Unlock()
			c.host.Emit("coap:notifs", c.ListNotifs())
		}
	}
}

func (c *Client) sendOnce(m Message) (Message, error) {
	c.mu.RLock()
	conn, timeout := c.conn, time.Duration(c.cfg.RequestTimeoutMs)*time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return Message{}, errors.New("CoAP 客户端未启动")
	}
	m.MsgID = uint16(c.nextMsgID.Add(1))
	if len(m.Token) == 0 && m.Code != CodeEmpty {
		t := make([]byte, 2)
		binary.BigEndian.PutUint16(t, uint16(c.nextTok.Add(1)))
		m.Token = t
	}
	raw, err := EncodeMessage(m)
	if err != nil {
		return Message{}, err
	}
	ch := make(chan Message, 1)
	c.pendMu.Lock()
	c.pending[m.MsgID] = ch
	c.pendMu.Unlock()
	if _, err := conn.Write(raw); err != nil {
		c.pendMu.Lock()
		delete(c.pending, m.MsgID)
		c.pendMu.Unlock()
		return Message{}, err
	}
	c.reqCount.Add(1)
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: conn.RemoteAddr().String(), FC: CodeString(m.Code), Summary: fmt.Sprintf("%s %s %s mid=%d (%d B)", TypeString(m.Type), CodeString(m.Code), m.GetPath(), m.MsgID, len(m.Payload)), RawHex: FormatHex(raw)})
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp, ok := <-ch:
		if !ok {
			return Message{}, errors.New("连接已关闭")
		}
		return resp, nil
	case <-timer.C:
		c.pendMu.Lock()
		delete(c.pending, m.MsgID)
		c.pendMu.Unlock()
		return Message{}, errors.New("CoAP 等待应答超时")
	}
}

func (c *Client) Request(method, path, payload string, observe bool, blockSz int) (map[string]any, error) {
	var code byte
	switch strings.ToUpper(method) {
	case "GET":
		code = CodeGET
	case "POST":
		code = CodePOST
	case "PUT":
		code = CodePUT
	case "DELETE":
		code = CodeDELETE
	case "PING":
		code = CodeEmpty
	default:
		code = CodeGET
	}

	// Block1 chunked upload when PUT/POST exceeds blockSz.
	if (code == CodePUT || code == CodePOST) && blockSz > 0 && len(payload) > blockSz {
		data := []byte(payload)
		szx := SizeToSZX(blockSz)
		bs := 1 << (szx + 4)
		var lastResp Message
		for i, num := 0, uint32(0); i < len(data); i, num = i+bs, num+1 {
			end := i + bs
			more := end < len(data)
			if !more {
				end = len(data)
			}
			m := Message{Type: TypeCON, Code: code, Payload: data[i:end]}
			m.SetPath(path)
			m.AddUintOpt(OptBlock1, EncodeBlock(num, more, szx))
			resp, err := c.sendOnce(m)
			if err != nil {
				return nil, err
			}
			lastResp = resp
			if more && resp.Code != CodeContinue {
				return nil, fmt.Errorf("Block1 预期 2.31 Continue，实际 %s", CodeString(resp.Code))
			}
		}
		return map[string]any{"code": CodeString(lastResp.Code), "payload": string(lastResp.Payload)}, nil
	}

	if code == CodeEmpty {
		m := Message{Type: TypeCON, Code: CodeEmpty}
		resp, err := c.sendOnce(m)
		if err != nil {
			return nil, err
		}
		return map[string]any{"code": CodeString(resp.Code), "type": TypeString(resp.Type), "payload": ""}, nil
	}

	// Block2 auto-reassembly for GET.
	var full bytes.Buffer
	var lastResp Message
	blocks := 0
	for num := uint32(0); num < 64; num++ {
		m := Message{Type: TypeCON, Code: code, Payload: []byte(payload)}
		m.SetPath(path)
		if observe && num == 0 {
			m.AddUintOpt(OptObserve, 0)
		}
		if blockSz > 0 && code == CodeGET && (num > 0 || !observe) {
			m.AddUintOpt(OptBlock2, EncodeBlock(num, false, SizeToSZX(blockSz)))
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
	return map[string]any{"code": CodeString(lastResp.Code), "payload": full.String(), "blocks": blocks}, nil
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
	return core.Info{ID: ProtocolID, Name: "CoAP", Description: "受限应用协议 (UDP 5683、CON/NON/ACK、Observe 观测、Block1/Block2 分块、.well-known/core)", Roles: []core.Role{core.RoleServer, core.RoleClient}, Available: true, Version: "RFC 7252 / 7641 / 7959", DefaultPort: DefaultPort}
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
		return map[string]any{"config": si.srv.GetConfig(), "configPath": si.cfgPath, "listenAddr": si.srv.ListenAddr(), "resources": si.srv.ListResources(), "stats": si.srv.Stats()}, nil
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
		return nil, fmt.Errorf("未知 CoAP 服务端指令: %s", method)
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
		var p struct {
			Method  string `json:"method"`
			Path    string `json:"path"`
			Payload string `json:"payload"`
			Observe bool   `json:"observe"`
			BlockSz int    `json:"blockSize"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.Request(p.Method, p.Path, p.Payload, p.Observe, p.BlockSz)
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	default:
		return nil, fmt.Errorf("未知 CoAP 客户端指令: %s", method)
	}
}
