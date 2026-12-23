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
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					if err := core.WriteJSONFileAtomic(p, s.GetConfig()); err != nil {
						s.logSys("ERROR", "写入默认配置失败: "+err.Error(), true)
					}
				} else if err == nil {
					var cfg ServerConfig
					if err := core.ReadJSONFile(p, &cfg); err != nil {
						s.logSys("ERROR", "读取配置文件失败: "+err.Error(), true)
					} else {
						s.ApplyConfig(cfg)
					}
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
	Phone      string  `json:"phone"`
	Version    string  `json:"version"`
	Plate      string  `json:"plate"`
	AuthToken  string  `json:"authToken"`
	Authed     bool    `json:"authed"`
	Lat        float64 `json:"lat"`
	Lon        float64 `json:"lon"`
	Alt        uint16  `json:"alt"`
	Speed      float64 `json:"speed"`
	Direction  uint16  `json:"direction"`
	Alarm      uint32  `json:"alarm"`
	Status     uint32  `json:"status"`
	LocTime    string  `json:"locTime"`
	Peer       string  `json:"peer"`
	LastSeen   string  `json:"lastSeen"`
	Heartbeats uint64  `json:"heartbeats"`
	LocReports uint64  `json:"locReports"`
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
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if running {
				s.logSys("ERROR", "JT/T 808 Accept 异常: "+err.Error(), true)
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
		go s.serveConn(conn, peer)
	}
}

func (s *Server) serveConn(conn net.Conn, peer string) {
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
		fc := "ERR"
		if f.HasHeader {
			fc = fmt.Sprintf("0x%04X", f.MsgID)
		}
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fc, Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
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
		rfc := fmt.Sprintf("0x%04X", rf.MsgID)
		s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: rfc, Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: risErr})
		s.emitData()
	}
}

func isPlatformMsgID(id uint16) bool {
	switch id {
	case MsgPlatGeneralResp, MsgPlatRegisterResp, MsgSetParams, MsgQueryParams, MsgQueryLocation, MsgTempTrackCtrl:
		return true
	default:
		return false
	}
}

func (s *Server) handleFrame(f Frame, peer string) []byte {
	s.mu.Lock()
	cfg := s.cfg
	ver := "2013"
	if f.Is2019 {
		ver = "2019"
	}
	seq := uint16(s.serial.Add(1))
	rspID := MsgPlatGeneralResp
	var body []byte

	if isPlatformMsgID(f.MsgID) {
		s.mu.Unlock()
		body = BuildGeneralResp(f.Serial, f.MsgID, 0x03) // 不支持下行方向消息
		return s.encodeChecked(rspID, f.Phone, seq, body, f.Is2019)
	}

	switch f.MsgID {
	case MsgTermRegister:
		reg, err := ParseRegisterBody(f.Body, f.Is2019)
		if err != nil {
			body = BuildGeneralResp(f.Serial, f.MsgID, 0x02) // 消息有误
			break
		}
		rec, ok := s.terminals[f.Phone]
		if !ok {
			rec = &TerminalRecord{Phone: f.Phone}
			s.terminals[f.Phone] = rec
		}
		rec.Version = ver
		rec.Peer = peer
		rec.LastSeen = time.Now().Format("15:04:05")
		rec.Plate = reg.Plate
		tok := cfg.AuthTokenPrefix + f.Phone
		rec.AuthToken = tok
		rec.Authed = false
		rspID = MsgPlatRegisterResp
		body = make([]byte, 3+len(tok))
		binary.BigEndian.PutUint16(body[0:2], f.Serial)
		body[2] = 0x00
		copy(body[3:], tok)

	case MsgTermAuth:
		tok, _, _, err := ParseAuthBody(f.Body, f.Is2019)
		if err != nil {
			body = BuildGeneralResp(f.Serial, f.MsgID, 0x02) // 消息有误
			break
		}
		rec, ok := s.terminals[f.Phone]
		if !ok || rec.AuthToken == "" || tok != rec.AuthToken {
			if ok {
				rec.Authed = false
				rec.Peer = peer
				rec.LastSeen = time.Now().Format("15:04:05")
			}
			body = BuildGeneralResp(f.Serial, f.MsgID, 0x01) // 鉴权失败
			break
		}
		rec.Version = ver
		rec.Peer = peer
		rec.LastSeen = time.Now().Format("15:04:05")
		rec.Authed = true
		body = BuildGeneralResp(f.Serial, f.MsgID, 0x00)

	case MsgTermHeartbeat:
		rec, ok := s.terminals[f.Phone]
		if !ok || !rec.Authed {
			body = BuildGeneralResp(f.Serial, f.MsgID, 0x01) // 未鉴权
			break
		}
		rec.Peer = peer
		rec.LastSeen = time.Now().Format("15:04:05")
		rec.Heartbeats++
		body = BuildGeneralResp(f.Serial, f.MsgID, 0x00)

	case MsgTermUnregister:
		rec, ok := s.terminals[f.Phone]
		if ok {
			rec.Peer = peer
			rec.LastSeen = time.Now().Format("15:04:05")
			rec.Authed = false
			rec.AuthToken = ""
		}
		body = BuildGeneralResp(f.Serial, f.MsgID, 0x00)

	case MsgLocationReport:
		rec, ok := s.terminals[f.Phone]
		if !ok || !rec.Authed {
			body = BuildGeneralResp(f.Serial, f.MsgID, 0x01) // 未鉴权
			break
		}
		loc, err := ParseLocationBody(f.Body)
		if err != nil {
			body = BuildGeneralResp(f.Serial, f.MsgID, 0x02) // 消息有误
			break
		}
		rec.Peer = peer
		rec.LastSeen = time.Now().Format("15:04:05")
		rec.LocReports++
		rec.Alarm = loc.Alarm
		rec.Status = loc.Status
		rec.Lat = loc.Lat
		rec.Lon = loc.Lon
		rec.Alt = loc.Alt
		rec.Speed = loc.Speed
		rec.Direction = loc.Direction
		rec.LocTime = loc.TimeStr
		body = BuildGeneralResp(f.Serial, f.MsgID, 0x00)

	default:
		body = BuildGeneralResp(f.Serial, f.MsgID, 0x03) // 不支持
	}
	s.mu.Unlock()
	return s.encodeChecked(rspID, f.Phone, seq, body, f.Is2019)
}

func (s *Server) encodeChecked(msgID uint16, phone string, serial uint16, body []byte, is2019 bool) []byte {
	out, err := EncodeFrameChecked(msgID, phone, serial, body, is2019)
	if err != nil {
		s.logSys("ERROR", "编码应答帧失败: "+err.Error(), true)
		return nil
	}
	return out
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
	mu      sync.Mutex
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
	si.mu.Lock()
	cp := si.cfgPath
	si.mu.Unlock()
	if cp != "" {
		if err := core.WriteJSONFileAtomic(cp, si.server.GetConfig()); err != nil {
			si.server.logSys("ERROR", "保存配置失败: "+err.Error(), true)
		}
	}
	return nil
}

func (si *serverInstance) Stop() error { return si.server.Stop() }

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		si.mu.Lock()
		cp, dp := si.cfgPath, si.defPath
		si.mu.Unlock()
		return map[string]any{"config": si.server.GetConfig(), "configPath": cp, "defaultConfigPath": dp, "terminals": si.server.ListTerminals(), "stats": si.server.Stats()}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.mu.Lock()
		cp := si.cfgPath
		si.mu.Unlock()
		if cp != "" {
			if err := core.WriteJSONFileAtomic(cp, si.server.GetConfig()); err != nil {
				return nil, err
			}
		}
		return si.server.GetConfig(), nil
	case "save_config_file":
		var p struct {
			Path   string        `json:"path"`
			Config *ServerConfig `json:"config,omitempty"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if p.Config != nil {
			si.server.ApplyConfig(*p.Config)
		}
		si.mu.Lock()
		t := si.cfgPath
		si.mu.Unlock()
		if strings.TrimSpace(p.Path) != "" {
			t = strings.TrimSpace(p.Path)
		}
		if err := core.WriteJSONFileAtomic(t, si.server.GetConfig()); err != nil {
			return nil, err
		}
		si.mu.Lock()
		si.cfgPath = t
		si.mu.Unlock()
		return map[string]any{"configPath": t}, nil
	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		si.mu.Lock()
		t := si.cfgPath
		si.mu.Unlock()
		if strings.TrimSpace(p.Path) != "" {
			t = strings.TrimSpace(p.Path)
		}
		var cfg ServerConfig
		if err := core.ReadJSONFile(t, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.mu.Lock()
		si.cfgPath = t
		si.mu.Unlock()
		return si.Invoke("get_snapshot", nil)
	case "reset_config_path":
		si.mu.Lock()
		dp := si.defPath
		si.mu.Unlock()
		if dp == "" {
			return nil, errors.New("未设置默认配置路径")
		}
		def := DefaultServerConfig()
		if err := core.WriteJSONFileAtomic(dp, def); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(def)
		si.mu.Lock()
		si.cfgPath = dp
		si.mu.Unlock()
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
	if c.tcp != nil {
		c.mu.Unlock()
		return errors.New("JT/T 808 客户端已在运行")
	}
	c.cfg = cfg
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
	c.tcp = cli
	c.mu.Unlock()
	peer, err := cli.Start()
	if err != nil {
		c.mu.Lock()
		if c.tcp == cli {
			c.tcp = nil
		}
		c.mu.Unlock()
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

func checkResponseResult(rf Frame) error {
	switch rf.MsgID {
	case MsgPlatGeneralResp:
		if len(rf.Body) >= 5 && rf.Body[4] != 0x00 {
			r := rf.Body[4]
			return fmt.Errorf("平台通用应答异常: 应答ID=0x%04X 结果=0x%02X (%s)",
				binary.BigEndian.Uint16(rf.Body[2:4]), r, ResultName(rf.MsgID, r))
		}
	case MsgPlatRegisterResp:
		if len(rf.Body) >= 3 && rf.Body[2] != 0x00 {
			r := rf.Body[2]
			return fmt.Errorf("终端注册被拒绝: 结果=0x%02X (%s)", r, RegisterResultName(r))
		}
	}
	return nil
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
	tx, err := EncodeFrameChecked(msgID, cfg.Phone, seq, body, cfg.Is2019)
	if err != nil {
		return nil, err
	}
	tsum, tfields, tisErr := DescribeFrame(tx)
	rx, err := t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(peer string) {
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%04X", msgID), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields, IsError: tisErr})
	})
	if err != nil {
		return nil, err
	}
	rsum, rfields, risErr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	var respErr error
	if derr == nil {
		respErr = checkResponseResult(rf)
	}
	rfc := "ERR"
	if rf.HasHeader {
		rfc = fmt.Sprintf("0x%04X", rf.MsgID)
	}
	_, _, _, peer := t.State()
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: rfc, Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: risErr || derr != nil || respErr != nil})
	if derr == nil && rf.MsgID == MsgPlatRegisterResp && len(rf.Body) > 3 && rf.Body[2] == 0x00 {
		c.mu.Lock()
		c.authToken = string(rf.Body[3:])
		c.mu.Unlock()
	}
	if derr == nil && msgID == MsgTermUnregister && respErr == nil {
		c.mu.Lock()
		c.authToken = ""
		c.mu.Unlock()
	}
	retErr := derr
	if retErr == nil {
		retErr = respErr
	}
	return map[string]any{
		"reqHex":    core.FormatHexBytes(tx),
		"rspHex":    core.FormatHexBytes(rx),
		"summary":   rsum,
		"msgId":     rfc,
		"authToken": c.Status()["authToken"],
	}, retErr
}

func (c *Client) logFrame(l core.FrameLog) {
	if c.host != nil {
		c.host.Log(l)
	}
}
func (c *Client) logSys(fc, msg string, isErr bool) {
	c.logFrame(core.FrameLog{Time: lTime(), Direction: core.DirSYS, FC: fc, Summary: msg, IsError: isErr})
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
		if err := ci.client.Reconnect(); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, err
		}
		return map[string]any{"ok": true}, nil
	case "register":
		cfg := ci.client.GetConfig()
		return ci.client.Send(MsgTermRegister, BuildRegisterBodyForVersion(11, 100, "PROSM", "SIM-808", "T000001", 1, cfg.Plate, cfg.Is2019))
	case "auth":
		tok, _ := ci.client.Status()["authToken"].(string)
		if tok == "" {
			return nil, errors.New("尚未获取鉴权码，请先执行 0x0100 终端注册")
		}
		if ci.client.GetConfig().Is2019 {
			if len(tok) > 255 {
				return nil, errors.New("鉴权码长度超过 255 字节")
			}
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
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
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
		if len(raw) == 0 {
			return nil, errors.New("原始帧 HEX 不能为空")
		}
		ci.client.mu.RLock()
		t := ci.client.tcp
		cfg := ci.client.cfg
		ci.client.mu.RUnlock()
		if t == nil {
			return nil, errors.New("请先连接服务端")
		}
		tsum, tfields, terr := DescribeFrame(raw)
		tf, _ := DecodeFrame(raw)
		tfc := "RAW"
		if tf.HasHeader {
			tfc = fmt.Sprintf("0x%04X", tf.MsgID)
		}
		rx, err := t.RoundTrip(raw, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(peer string) {
			ci.client.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: tfc, Summary: tsum, RawHex: core.FormatHexBytes(raw), Fields: tfields, IsError: terr})
		})
		if err != nil {
			return nil, err
		}
		rsum, rfields, rerr := DescribeFrame(rx)
		rf, derr := DecodeFrame(rx)
		var respErr error
		if derr == nil {
			respErr = checkResponseResult(rf)
		}
		rfc := "RAW"
		if rf.HasHeader {
			rfc = fmt.Sprintf("0x%04X", rf.MsgID)
		}
		_, _, _, peer := t.State()
		ci.client.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: rfc, Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || derr != nil || respErr != nil})
		if derr == nil && rf.MsgID == MsgPlatRegisterResp && len(rf.Body) > 3 && rf.Body[2] == 0x00 {
			ci.client.mu.Lock()
			ci.client.authToken = string(rf.Body[3:])
			ci.client.mu.Unlock()
		}
		if derr == nil && tf.MsgID == MsgTermUnregister && respErr == nil {
			ci.client.mu.Lock()
			ci.client.authToken = ""
			ci.client.mu.Unlock()
		}
		retErr := derr
		if retErr == nil {
			retErr = respErr
		}
		return map[string]any{"reqHex": core.FormatHexBytes(raw), "rspHex": core.FormatHexBytes(rx), "summary": rsum, "msgId": rfc, "authToken": ci.client.Status()["authToken"]}, retErr
	default:
		return nil, fmt.Errorf("未知 JT/T 808 客户端指令: %s", method)
	}
}

var _ io.Reader = (*net.TCPConn)(nil)
