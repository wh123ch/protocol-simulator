package jtt808

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "JT/T 808",
		Description: "车联网部标 JT/T 808-2013/2019 协议（0x7E 帧/转义/BCC、注册鉴权心跳、位置汇报、参数配置与查询）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "2013 / 2019",
		DefaultPort: DefaultPort,
	}
}

func (f *factory) DefaultConfigFileName(role core.Role) string {
	if role == core.RoleServer {
		return ServerConfigFileName
	}
	return ""
}

func (f *factory) DefaultConfigJSON(role core.Role) ([]byte, error) {
	return json.MarshalIndent(DefaultServerConfig(), "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		s := NewServer(host)
		si := &serverInstance{host: host, server: s}
		if dir := host.ConfigDir(); dir != "" {
			p := filepath.Join(dir, ServerConfigFileName)
			si.defPath, si.cfgPath = p, p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				_ = core.WriteJSONFileAtomic(p, s.GetConfig())
			} else if err == nil {
				var cfg ServerConfig
				if core.ReadJSONFile(p, &cfg) == nil {
					s.ApplyConfig(cfg)
				}
			}
		}
		return si, nil
	}
	return &clientInstance{client: NewClient(host)}, nil
}

type ServerConfig struct {
	Host            string            `json:"host"`
	Port            int               `json:"port"`
	Transport       string            `json:"transport"` // always "tcp"
	AuthTokenPrefix string            `json:"authTokenPrefix"`
	DefaultParams   map[string]string `json:"defaultParams"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Transport:       "tcp",
		AuthTokenPrefix: "AUTH-",
		DefaultParams: map[string]string{
			"0x0001": "60", // 心跳间隔(s)
			"0x0029": "30", // 缺省时间汇报间隔(s)
			"0x0055": "80", // 最高速度(km/h)
		},
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if strings.TrimSpace(c.AuthTokenPrefix) == "" {
		c.AuthTokenPrefix = "AUTH-"
	}
	if c.DefaultParams == nil {
		c.DefaultParams = map[string]string{}
	}
}

type TerminalRecord struct {
	Phone       string  `json:"phone"`
	Version     string  `json:"version"`
	Plate       string  `json:"plate"`
	AuthToken   string  `json:"authToken"`
	Authed      bool    `json:"authed"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Speed       float64 `json:"speed"`
	Direction   uint16  `json:"direction"`
	Alarm       uint32  `json:"alarm"`
	Status      uint32  `json:"status"`
	Peer        string  `json:"peer"`
	LastSeen    string  `json:"lastSeen"`
	Heartbeats  uint64  `json:"heartbeats"`
	LocReports  uint64  `json:"locReports"`
}

type ServerStats struct {
	ActiveConns uint64 `json:"activeConns"`
	TotalRX     uint64 `json:"totalRx"`
	TotalTX     uint64 `json:"totalTx"`
	Terminals   int    `json:"terminals"`
}

type Server struct {
	host      core.Host
	mu        sync.RWMutex
	cfg       ServerConfig
	running   bool
	ln        net.Listener
	stopCh    chan struct{}
	conns     map[net.Conn]struct{}
	terminals map[string]*TerminalRecord
	serial    atomic.Uint32
	rxCnt     atomic.Uint64
	txCnt     atomic.Uint64
	wg        sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{
		host:      host,
		cfg:       DefaultServerConfig(),
		conns:     make(map[net.Conn]struct{}),
		terminals: make(map[string]*TerminalRecord),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.DefaultParams = make(map[string]string, len(s.cfg.DefaultParams))
	for k, v := range s.cfg.DefaultParams {
		cp.DefaultParams[k] = v
	}
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

func (s *Server) ListTerminals() []TerminalRecord {
	s.mu.RLock()
	out := make([]TerminalRecord, 0, len(s.terminals))
	for _, r := range s.terminals {
		out = append(out, *r)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Phone < out[j].Phone })
	return out
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	ac := uint64(len(s.conns))
	tc := len(s.terminals)
	s.mu.RUnlock()
	return ServerStats{ActiveConns: ac, TotalRX: s.rxCnt.Load(), TotalTX: s.txCnt.Load(), Terminals: tc}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("JT/T 808 服务端已在运行")
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.cfg = cfg
	s.ln = ln
	s.stopCh = make(chan struct{})
	s.running = true
	stopCh := s.stopCh
	s.wg.Add(1)
	go s.acceptLoop(ln, stopCh)
	s.mu.Unlock()
	s.logSys("START", "JT/T 808 服务端启动，监听 "+ln.Addr().String(), false)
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
	s.logSys("STOP", "JT/T 808 服务端已停止", false)
	return nil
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
			return
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		peer := conn.RemoteAddr().String()
		s.logSys("CONNECT", "终端已连接: "+peer, false)
		s.wg.Add(1)
		go s.serveConn(conn, peer, stopCh)
	}
}

func (s *Server) serveConn(conn net.Conn, peer string, stopCh <-chan struct{}) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		s.logSys("DISCONNECT", "终端已断开: "+peer, false)
		s.emitData()
		s.wg.Done()
	}()
	for {
		raw, err := ReadFrame(conn)
		if err != nil {
			return
		}
		s.rxCnt.Add(1)
		sum, fields, isErr := DescribeFrame(raw)
		f, derr := DecodeFrame(raw)
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%04X", f.MsgID), Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
		if derr != nil {
			continue
		}
		rsp := s.handleFrame(f, peer)
		if len(rsp) == 0 {
			continue
		}
		if _, werr := conn.Write(rsp); werr != nil {
			return
		}
		s.txCnt.Add(1)
		rsum, rfields, risErr := DescribeFrame(rsp)
		rf, _ := DecodeFrame(rsp)
		s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%04X", rf.MsgID), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: risErr})
		s.emitData()
	}
}

func (s *Server) handleFrame(f Frame, peer string) []byte {
	s.mu.Lock()
	cfg := s.cfg
	rec, ok := s.terminals[f.Phone]
	if !ok {
		rec = &TerminalRecord{Phone: f.Phone, Version: map[bool]string{true: "2019", false: "2013"}[f.Is2019]}
		s.terminals[f.Phone] = rec
	}
	rec.Peer = peer
	rec.LastSeen = time.Now().Format("15:04:05")
	rec.Version = map[bool]string{true: "2019", false: "2013"}[f.Is2019]

	seq := uint16(s.serial.Add(1))
	var rspID uint16 = MsgPlatGeneralResp
	var body []byte
	switch f.MsgID {
	case MsgTermRegister:
		if len(f.Body) > 25 {
			rec.Plate = strings.TrimRight(string(f.Body[25:]), "\x00 ")
		}
		tok := cfg.AuthTokenPrefix + f.Phone
		rec.AuthToken = tok
		rspID = MsgPlatRegisterResp
		body = make([]byte, 3+len(tok))
		binary.BigEndian.PutUint16(body[0:2], f.Serial)
		body[2] = 0x00 // success
		copy(body[3:], tok)
	case MsgTermAuth:
		rec.Authed = true
		body = BuildGeneralResp(f.Serial, f.MsgID, 0x00)
	case MsgTermHeartbeat:
		rec.Heartbeats++
		body = BuildGeneralResp(f.Serial, f.MsgID, 0x00)
	case MsgTermUnregister:
		rec.Authed = false
		body = BuildGeneralResp(f.Serial, f.MsgID, 0x00)
	case MsgLocationReport:
		rec.LocReports++
		if len(f.Body) >= 22 {
			rec.Alarm = binary.BigEndian.Uint32(f.Body[0:4])
			rec.Status = binary.BigEndian.Uint32(f.Body[4:8])
			rec.Lat = float64(binary.BigEndian.Uint32(f.Body[8:12])) / 1e6
			rec.Lon = float64(binary.BigEndian.Uint32(f.Body[12:16])) / 1e6
			rec.Speed = float64(binary.BigEndian.Uint16(f.Body[18:20])) / 10.0
			rec.Direction = binary.BigEndian.Uint16(f.Body[20:22])
		}
		body = BuildGeneralResp(f.Serial, f.MsgID, 0x00)
	default:
		body = BuildGeneralResp(f.Serial, f.MsgID, 0x00)
	}
	s.mu.Unlock()
	return EncodeFrame(rspID, f.Phone, seq, body, f.Is2019)
}

func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("jtt808:data", map[string]any{"terminals": s.ListTerminals(), "stats": s.Stats()})
	}
}
func (s *Server) logFrame(l core.FrameLog) {
	if s.host != nil {
		s.host.Log(l)
	}
}
func (s *Server) logSys(fc, msg string, isErr bool) {
	s.logFrame(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, FC: fc, Summary: msg, IsError: isErr})
}

type serverInstance struct {
	host    core.Host
	server  *Server
	cfgPath string
	defPath string
}

func (si *serverInstance) Start(raw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	if si.cfgPath != "" {
		_ = core.WriteJSONFileAtomic(si.cfgPath, si.server.GetConfig())
	}
	return nil
}

func (si *serverInstance) Stop() error { return si.server.Stop() }

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": si.server.GetConfig(), "configPath": si.cfgPath, "defaultConfigPath": si.defPath, "terminals": si.server.ListTerminals(), "stats": si.server.Stats()}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		if si.cfgPath != "" {
			_ = core.WriteJSONFileAtomic(si.cfgPath, si.server.GetConfig())
		}
		return si.server.GetConfig(), nil
	case "save_config_file":
		var p struct {
			Path   string        `json:"path"`
			Config *ServerConfig `json:"config,omitempty"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Config != nil {
			si.server.ApplyConfig(*p.Config)
		}
		t := si.cfgPath
		if p.Path != "" {
			t = p.Path
		}
		if err := core.WriteJSONFileAtomic(t, si.server.GetConfig()); err != nil {
			return nil, err
		}
		si.cfgPath = t
		return map[string]any{"configPath": t}, nil
	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(params, &p)
		t := si.cfgPath
		if p.Path != "" {
			t = p.Path
		}
		var cfg ServerConfig
		if err := core.ReadJSONFile(t, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.cfgPath = t
		return si.Invoke("get_snapshot", nil)
	case "reset_config_path":
		if si.defPath == "" {
			return nil, errors.New("未设置默认配置路径")
		}
		def := DefaultServerConfig()
		_ = core.WriteJSONFileAtomic(si.defPath, def)
		si.server.ApplyConfig(def)
		si.cfgPath = si.defPath
		return si.Invoke("get_snapshot", nil)
	default:
		return nil, fmt.Errorf("未知 JT/T 808 服务端指令: %s", method)
	}
}

// --- Client ---

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	Phone               string `json:"phone"`
	Is2019              bool   `json:"is2019"`
	Plate               string `json:"plate"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	TimeoutMs           int    `json:"timeoutMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp",
		Phone: "013800138000", Is2019: true, Plate: "京A12345",
		AutoReconnect: true, ReconnectIntervalMs: 3000, TimeoutMs: 3000,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if strings.TrimSpace(c.Phone) == "" {
		c.Phone = "013800138000"
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 3000
	}
}

type Client struct {
	host      core.Host
	mu        sync.RWMutex
	cfg       ClientConfig
	authToken string
	serial    atomic.Uint32
	tcp       *core.TCPReqRespClient
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig()}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() map[string]any {
	st, lastErr, conn := core.ConnStateStopped, "", false
	peer := ""
	c.mu.RLock()
	t := c.tcp
	tok := c.authToken
	c.mu.RUnlock()
	if t != nil {
		st, lastErr, conn, peer = t.State()
	}
	return map[string]any{"state": st, "lastError": lastErr, "connected": conn, "peer": peer, "authToken": tok}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	c.cfg = cfg
	c.mu.Unlock()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	cli := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    time.Duration(cfg.TimeoutMs) * time.Millisecond,
		DialAndHandshake: func() (net.Conn, error) {
			return net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) { return ReadFrame(conn) },
		OnDisconnected: func(peer string, err error, willReconnect bool) {
			c.logSys("DISCONNECT", fmt.Sprintf("与服务端 %s 连接已断开: %v", peer, err), true)
		},
		OnReconnectResult: func(peer string, err error) {
			if err == nil {
				c.logSys("RECONNECT", "已自动重连到服务端 "+peer, false)
			} else {
				c.logSys("ERROR", "自动重连失败: "+err.Error(), true)
			}
		},
		OnStateChange: func(state, lastError string) {
			if c.host != nil {
				c.host.Emit("jtt808:client_status", c.Status())
			}
		},
	})
	c.mu.Lock()
	c.tcp = cli
	c.mu.Unlock()
	peer, err := cli.Start()
	if err != nil {
		c.logSys("ERROR", fmt.Sprintf("连接 %s 失败: %v", addr, err), true)
		return err
	}
	c.logSys("CONNECT", "已连接到 JT/T 808 服务端 "+peer, false)
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	t := c.tcp
	c.tcp = nil
	c.mu.Unlock()
	if t != nil {
		t.Stop(nil)
		c.logSys("STOP", "JT/T 808 客户端已断开并停止", false)
	}
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	t := c.tcp
	c.mu.RUnlock()
	if t == nil {
		return errors.New("客户端未启动")
	}
	return t.Reconnect()
}

func (c *Client) Send(msgID uint16, body []byte) (map[string]any, error) {
	c.mu.RLock()
	t := c.tcp
	cfg := c.cfg
	c.mu.RUnlock()
	if t == nil {
		return nil, errors.New("请先建立 TCP 连接")
	}
	seq := uint16(c.serial.Add(1))
	tx := EncodeFrame(msgID, cfg.Phone, seq, body, cfg.Is2019)
	tsum, tfields, _ := DescribeFrame(tx)
	rx, err := t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(peer string) {
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%04X", msgID), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
	})
	if err != nil {
		return nil, err
	}
	rsum, rfields, risErr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	_, _, _, peer := t.State()
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%04X", rf.MsgID), Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: risErr || derr != nil})
	if rf.MsgID == MsgPlatRegisterResp && len(rf.Body) > 3 && rf.Body[2] == 0 {
		c.mu.Lock()
		c.authToken = string(rf.Body[3:])
		c.mu.Unlock()
	}
	return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": rsum, "msgId": fmt.Sprintf("0x%04X", rf.MsgID), "authToken": c.Status()["authToken"]}, derr
}

func (c *Client) logFrame(l core.FrameLog) {
	if c.host != nil {
		c.host.Log(l)
	}
}
func (c *Client) logSys(fc, msg string, isErr bool) {
	s := lTime()
	c.logFrame(core.FrameLog{Time: s, Direction: core.DirSYS, FC: fc, Summary: msg, IsError: isErr})
}
func lTime() string { return time.Now().Format("15:04:05.000") }

type clientInstance struct{ client *Client }

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	return ci.client.Start(cfg)
}
func (ci *clientInstance) Stop() error { return ci.client.Stop() }

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": ci.client.GetConfig(), "status": ci.client.Status()}, nil
	case "reconnect":
		return map[string]any{"ok": ci.client.Reconnect() == nil}, nil
	case "register":
		cfg := ci.client.GetConfig()
		return ci.client.Send(MsgTermRegister, BuildRegisterBody(11, 100, "PROSM", "SIM-808", "T000001", 1, cfg.Plate))
	case "auth":
		tok, _ := ci.client.Status()["authToken"].(string)
		if tok == "" {
			tok = "AUTH-" + ci.client.GetConfig().Phone
		}
		if ci.client.GetConfig().Is2019 {
			b := append([]byte{byte(len(tok))}, []byte(tok)...)
			imei := make([]byte, 15)
			copy(imei, "123456789012345")
			ver := make([]byte, 20)
			copy(ver, "V1.0.0")
			b = append(b, imei...)
			b = append(b, ver...)
			return ci.client.Send(MsgTermAuth, b)
		}
		return ci.client.Send(MsgTermAuth, []byte(tok))
	case "heartbeat":
		return ci.client.Send(MsgTermHeartbeat, nil)
	case "unregister":
		return ci.client.Send(MsgTermUnregister, nil)
	case "report_location":
		var p struct {
			Lat   float64 `json:"lat"`
			Lon   float64 `json:"lon"`
			Alt   uint16  `json:"alt"`
			Speed float64 `json:"speed"`
			Dir   uint16  `json:"direction"`
			Alarm uint32  `json:"alarm"`
		}
		p.Lat, p.Lon, p.Speed = 39.9042, 116.4074, 42.5
		_ = json.Unmarshal(params, &p)
		return ci.client.Send(MsgLocationReport, BuildLocationBody(p.Lat, p.Lon, p.Alt, p.Speed, p.Dir, p.Alarm, 0x03, time.Now()))
	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		raw, err := core.ParseHexString(p.Hex)
		if err != nil {
			return nil, err
		}
		ci.client.mu.RLock()
		t := ci.client.tcp
		ci.client.mu.RUnlock()
		if t == nil {
			return nil, errors.New("请先连接服务端")
		}
		tsum, tfields, terr := DescribeFrame(raw)
		rx, err := t.RoundTrip(raw, 3*time.Second, func(peer string) {
			ci.client.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: "RAW", Summary: tsum, RawHex: core.FormatHexBytes(raw), Fields: tfields, IsError: terr})
		})
		if err != nil {
			return nil, err
		}
		rsum, rfields, rerr := DescribeFrame(rx)
		_, _, _, peer := t.State()
		ci.client.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "RAW", Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr})
		return map[string]any{"reqHex": core.FormatHexBytes(raw), "rspHex": core.FormatHexBytes(rx), "summary": rsum}, nil
	default:
		return nil, fmt.Errorf("未知 JT/T 808 客户端指令: %s", method)
	}
}
var _ io.Reader = (*net.TCPConn)(nil)
