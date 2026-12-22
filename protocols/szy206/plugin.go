package szy206

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "szy206"
	DefaultPort          = 6060
	ServerConfigFileName = "szy206-server.json"
)

const (
	AFNLinkCheck byte = 0x02
	AFNSetParam  byte = 0x10
	AFNGetParam  byte = 0x11
	AFNReadRT    byte = 0x12
	AFNReadHist  byte = 0xB0
	AFNConfirm   byte = 0xB1
	AFNAutoRep   byte = 0xC0
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "SZY 206-2016",
		Description: "水资源监测数据传输规约（TCP / UDP 双模、0x68 L 0x68 帧、CRC8 多项式 0xE5、流量/水量/水位/电压）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "SZY 206-2016",
		DefaultPort: DefaultPort,
	}
}
func (f *factory) DefaultConfigFileName(role core.Role) string {
	if role == core.RoleServer {
		return ServerConfigFileName
	}
	return ""
}
func (f *factory) DefaultConfigJSON(core.Role) ([]byte, error) {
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

type Frame struct {
	Ctrl     byte
	Region   string
	Station  uint16
	AFN      byte
	Data     []byte
	Raw      []byte
	CRCValid bool
}

func EncodeFrame(ctrl byte, region string, station uint16, afn byte, data []byte) []byte {
	body := make([]byte, 0, 1+5+1+len(data))
	body = append(body, ctrl)
	body = append(body, core.EncodeBCDDigits(region, 3, false)...)
	var sb [2]byte
	binary.LittleEndian.PutUint16(sb[:], station)
	body = append(body, sb[:]...)
	body = append(body, afn)
	body = append(body, data...)
	crc := core.CRC8E5(body)
	out := make([]byte, 0, 5+len(body))
	out = append(out, 0x68, byte(len(body)), 0x68)
	out = append(out, body...)
	out = append(out, crc, 0x16)
	return out
}

func DecodeFrame(raw []byte) (Frame, error) {
	f := Frame{Raw: raw}
	if len(raw) < 12 || raw[0] != 0x68 || raw[2] != 0x68 || raw[len(raw)-1] != 0x16 {
		return f, errors.New("SZY 206 帧定界错误")
	}
	L := int(raw[1])
	if len(raw) != 5+L {
		return f, fmt.Errorf("长度不匹配: L=%d 实际=%d", L, len(raw)-5)
	}
	body := raw[3 : 3+L]
	f.Ctrl = body[0]
	f.Region = core.DecodeBCDDigits(body[1:4], false)
	f.Station = binary.LittleEndian.Uint16(body[4:6])
	f.AFN = body[6]
	f.Data = append([]byte(nil), body[7:]...)
	want := core.CRC8E5(body)
	f.CRCValid = (raw[3+L] == want)
	if !f.CRCValid {
		return f, fmt.Errorf("CRC8(0xE5) 校验失败: 收到=0x%02X 期望=0x%02X", raw[3+L], want)
	}
	return f, nil
}

func ReadFrameTCP(r io.Reader) ([]byte, error) {
	var h [3]byte
	for {
		if _, err := io.ReadFull(r, h[:1]); err != nil {
			return nil, err
		}
		if h[0] != 0x68 {
			continue
		}
		if _, err := io.ReadFull(r, h[1:3]); err != nil {
			return nil, err
		}
		if h[2] == 0x68 {
			break
		}
	}
	L := int(h[1])
	if L < 7 {
		return nil, fmt.Errorf("非法 SZY 206 长度: %d", L)
	}
	rest := make([]byte, L+2)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return append(h[:], rest...), nil
}

func AFNName(afn byte) string {
	switch afn {
	case AFNLinkCheck:
		return "链路检测"
	case AFNSetParam:
		return "设置参数"
	case AFNGetParam:
		return "查询参数"
	case AFNReadRT:
		return "查询实时值"
	case AFNReadHist:
		return "查询历史数据"
	case AFNConfirm:
		return "确认/否认"
	case AFNAutoRep:
		return "自报实时数据"
	default:
		return fmt.Sprintf("AFN 0x%02X", afn)
	}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if len(raw) < 12 {
		m := "SZY 206 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		return m, []core.FieldDetail{{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: m}}, true
	}
	sum := fmt.Sprintf("AFN=0x%02X(%s) 行政区=%s 测站=%d", f.AFN, AFNName(f.AFN), f.Region, f.Station)
	fields := []core.FieldDetail{
		{Name: "帧头", Raw: core.FormatHexBytes(raw[:3]), Value: fmt.Sprintf("L=%dB", raw[1])},
		{Name: "控制域 C", Raw: fmt.Sprintf("%02X", f.Ctrl), Value: fmt.Sprintf("C=0x%02X", f.Ctrl)},
		{Name: "地址域 A", Raw: fmt.Sprintf("%s/%d", f.Region, f.Station), Value: fmt.Sprintf("区划=%s 测站=%d", f.Region, f.Station)},
		{Name: "AFN", Raw: fmt.Sprintf("%02X", f.AFN), Value: AFNName(f.AFN)},
		{Name: "数据域", Raw: core.FormatHexBytes(f.Data), Value: fmt.Sprintf("%dB", len(f.Data))},
		{Name: "CRC8(0xE5)", Raw: fmt.Sprintf("%02X", raw[len(raw)-2]), Value: map[bool]string{true: "通过", false: "失败"}[f.CRCValid]},
	}
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil
}

type ServerConfig struct {
	Host       string  `json:"host"`
	Port       int     `json:"port"`
	Transport  string  `json:"transport"` // "tcp" | "udp"
	Region     string  `json:"region"`
	Station    uint16  `json:"station"`
	FlowRate   float64 `json:"flowRate"`   // m3/h
	TotalWater float64 `json:"totalWater"` // m3
	WaterLevel float64 `json:"waterLevel"` // m
	Voltage    float64 `json:"voltage"`    // V
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{Host: "0.0.0.0", Port: DefaultPort, Transport: "tcp", Region: "110100", Station: 1, FlowRate: 45.6, TotalWater: 12345.0, WaterLevel: 3.45, Voltage: 12.5}
}
func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	if c.Transport != "udp" {
		c.Transport = "tcp"
	}
	if strings.TrimSpace(c.Region) == "" {
		c.Region = "110100"
	}
	if c.Station == 0 {
		c.Station = 1
	}
}

type Server struct {
	host    core.Host
	mu      sync.RWMutex
	cfg     ServerConfig
	running bool
	ln      net.Listener
	pc      net.PacketConn
	stopCh  chan struct{}
	conns   map[net.Conn]struct{}
	rxCnt   atomic.Uint64
	txCnt   atomic.Uint64
	wg      sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{host: host, cfg: DefaultServerConfig(), conns: make(map[net.Conn]struct{})}
}
func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.emitData()
}
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if cfg.Transport == "udp" {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.cfg, s.pc, s.stopCh, s.running = cfg, pc, make(chan struct{}), true
		s.wg.Add(1)
		go s.serveUDP(pc)
		s.mu.Unlock()
		s.logSys("START", "SZY 206-2016 服务端启动，监听 UDP "+pc.LocalAddr().String(), false)
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg, s.ln, s.stopCh, s.running = cfg, ln, make(chan struct{}), true
	s.wg.Add(1)
	go s.acceptLoop(ln)
	s.mu.Unlock()
	s.logSys("START", "SZY 206-2016 服务端启动，监听 TCP "+ln.Addr().String(), false)
	return nil
}
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln, pc := s.ln, s.pc
	s.ln, s.pc = nil, nil
	close(s.stopCh)
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if pc != nil {
		_ = pc.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.logSys("STOP", "SZY 206-2016 服务端已停止", false)
	return nil
}
func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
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
		s.logSys("CONNECT", "客户端已连接: "+peer, false)
		s.wg.Add(1)
		go s.serveTCP(conn, peer)
	}
}
func (s *Server) serveTCP(conn net.Conn, peer string) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		s.logSys("DISCONNECT", "客户端已断开: "+peer, false)
		s.wg.Done()
	}()
	for {
		raw, err := ReadFrameTCP(conn)
		if err != nil {
			return
		}
		rsp := s.handleRaw(raw, peer)
		if len(rsp) > 0 {
			if _, err := conn.Write(rsp); err != nil {
				return
			}
			s.txCnt.Add(1)
			rsum, rfields, rerr := DescribeFrame(rsp)
			rf, _ := DecodeFrame(rsp)
			s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("AFN=0x%02X", rf.AFN), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
		}
	}
}
func (s *Server) serveUDP(pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		rsp := s.handleRaw(append([]byte(nil), buf[:n]...), addr.String())
		if len(rsp) > 0 {
			if _, werr := pc.WriteTo(rsp, addr); werr == nil {
				s.txCnt.Add(1)
				rsum, rfields, rerr := DescribeFrame(rsp)
				rf, _ := DecodeFrame(rsp)
				s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: addr.String(), FC: fmt.Sprintf("AFN=0x%02X", rf.AFN), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
			}
		}
	}
}
func (s *Server) handleRaw(raw []byte, peer string) []byte {
	s.rxCnt.Add(1)
	sum, fields, isErr := DescribeFrame(raw)
	f, derr := DecodeFrame(raw)
	s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("AFN=0x%02X", f.AFN), Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
	if derr != nil {
		return nil
	}
	cfg := s.GetConfig()
	data := []byte{0x00}
	afn := AFNConfirm
	if f.AFN == AFNReadRT || f.AFN == AFNAutoRep {
		afn = f.AFN
		data = make([]byte, 12)
		binary.LittleEndian.PutUint32(data[0:4], uint32(cfg.FlowRate*100))
		binary.LittleEndian.PutUint32(data[4:8], uint32(cfg.TotalWater*10))
		binary.LittleEndian.PutUint16(data[8:10], uint16(cfg.WaterLevel*100))
		binary.LittleEndian.PutUint16(data[10:12], uint16(cfg.Voltage*100))
	}
	s.emitData()
	return EncodeFrame(0xB2, cfg.Region, cfg.Station, afn, data)
}
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	ac := len(s.conns)
	s.mu.RUnlock()
	return map[string]any{"activeConns": ac, "totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load()}
}
func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("szy206:data", map[string]any{"config": s.GetConfig(), "stats": s.Stats()})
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
		return map[string]any{"config": si.server.GetConfig(), "configPath": si.cfgPath, "defaultConfigPath": si.defPath, "stats": si.server.Stats()}, nil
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
		def := DefaultServerConfig()
		_ = core.WriteJSONFileAtomic(si.defPath, def)
		si.server.ApplyConfig(def)
		si.cfgPath = si.defPath
		return si.Invoke("get_snapshot", nil)
	default:
		return nil, fmt.Errorf("未知 SZY 206 服务端指令: %s", method)
	}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	Region              string `json:"region"`
	Station             uint16 `json:"station"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	TimeoutMs           int    `json:"timeoutMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp",
		Region: "110100", Station: 1, AutoReconnect: true, ReconnectIntervalMs: 3000, TimeoutMs: 3000,
	}
}
func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	if c.Transport != "udp" {
		c.Transport = "tcp"
	}
	if strings.TrimSpace(c.Region) == "" {
		c.Region = "110100"
	}
	if c.Station == 0 {
		c.Station = 1
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 3000
	}
}

type Client struct {
	host    core.Host
	mu      sync.RWMutex
	cfg     ClientConfig
	tcp     *core.TCPReqRespClient
	udpConn net.Conn
}

func NewClient(host core.Host) *Client { return &Client{host: host, cfg: DefaultClientConfig()} }
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	cfg, t, uc := c.cfg, c.tcp, c.udpConn
	c.mu.RUnlock()
	if cfg.Transport == "udp" {
		st := core.ConnStateStopped
		if uc != nil {
			st = core.ConnStateConnected
		}
		return map[string]any{"state": st, "connected": uc != nil, "transport": "udp"}
	}
	st, lastErr, conn, peer := core.ConnStateStopped, "", false, ""
	if t != nil {
		st, lastErr, conn, peer = t.State()
	}
	return map[string]any{"state": st, "lastError": lastErr, "connected": conn, "transport": "tcp", "peer": peer}
}
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	c.cfg = cfg
	c.mu.Unlock()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if cfg.Transport == "udp" {
		uc, err := net.Dial("udp", addr)
		if err != nil {
			return err
		}
		c.mu.Lock()
		c.udpConn = uc
		c.mu.Unlock()
		c.logSys("START", "SZY 206 UDP 客户端已就绪 -> "+addr, false)
		return nil
	}
	cli := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    time.Duration(cfg.TimeoutMs) * time.Millisecond,
		DialAndHandshake: func() (net.Conn, error) {
			return net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) { return ReadFrameTCP(conn) },
		OnDisconnected: func(peer string, err error, _ bool) {
			c.logSys("DISCONNECT", fmt.Sprintf("与服务端 %s 连接已断开: %v", peer, err), true)
		},
		OnReconnectResult: func(peer string, err error) {
			if err == nil {
				c.logSys("RECONNECT", "已自动重连到服务端 "+peer, false)
			} else {
				c.logSys("ERROR", "自动重连失败: "+err.Error(), true)
			}
		},
		OnStateChange: func(string, string) {
			if c.host != nil {
				c.host.Emit("szy206:client_status", c.Status())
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
	c.logSys("CONNECT", "已连接到 SZY 206 服务端 "+peer, false)
	return nil
}
func (c *Client) Stop() error {
	c.mu.Lock()
	t, uc := c.tcp, c.udpConn
	c.tcp, c.udpConn = nil, nil
	c.mu.Unlock()
	if t != nil {
		t.Stop(nil)
	}
	if uc != nil {
		_ = uc.Close()
	}
	c.logSys("STOP", "SZY 206 客户端已停止", false)
	return nil
}
func (c *Client) Reconnect() error {
	c.mu.RLock()
	t := c.tcp
	c.mu.RUnlock()
	if t == nil {
		return errors.New("TCP 客户端未启动")
	}
	return t.Reconnect()
}
func (c *Client) SendAFN(afn byte, data []byte) (map[string]any, error) {
	c.mu.RLock()
	cfg, t, uc := c.cfg, c.tcp, c.udpConn
	c.mu.RUnlock()
	tx := EncodeFrame(0x32, cfg.Region, cfg.Station, afn, data)
	tsum, tfields, _ := DescribeFrame(tx)
	var rx []byte
	var err error
	var peer string
	if cfg.Transport == "udp" {
		if uc == nil {
			return nil, errors.New("请先启动 UDP 客户端")
		}
		peer = uc.RemoteAddr().String()
		_, err = uc.Write(tx)
		if err != nil {
			return nil, err
		}
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("AFN=0x%02X", afn), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
		_ = uc.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
		buf := make([]byte, 2048)
		n, rerr := uc.Read(buf)
		if rerr != nil {
			return nil, rerr
		}
		rx = buf[:n]
	} else {
		if t == nil {
			return nil, errors.New("请先连接服务端")
		}
		rx, err = t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(p string) {
			c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: p, FC: fmt.Sprintf("AFN=0x%02X", afn), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
		})
		_, _, _, peer = t.State()
	}
	if err != nil {
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("AFN=0x%02X", rf.AFN), Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || derr != nil})
	return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": rsum}, derr
}
func (c *Client) logFrame(l core.FrameLog) {
	if c.host != nil {
		c.host.Log(l)
	}
}
func (c *Client) logSys(fc, msg string, isErr bool) {
	c.logFrame(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, FC: fc, Summary: msg, IsError: isErr})
}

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
	case "send_afn":
		var p struct {
			AFN byte `json:"afn"`
		}
		p.AFN = AFNReadRT
		_ = json.Unmarshal(params, &p)
		return ci.client.SendAFN(p.AFN, []byte{0x00})
	default:
		return nil, fmt.Errorf("未知 SZY 206 客户端指令: %s", method)
	}
}
