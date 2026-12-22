package sl651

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
	ProtocolID           = "sl651"
	DefaultPort          = 6510
	ServerConfigFileName = "sl651-server.json"
)

const (
	FCHeartbeat byte = 0x2F
	FCTest      byte = 0x30
	FCTimed     byte = 0x32
	FCAlarm     byte = 0x33
	FCHourly    byte = 0x34
	FCReadRT    byte = 0x37
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "SL 651-2014",
		Description: "水文监测数据通信规约（TCP / UDP 双模、7E7E 帧/STX/ETX/CRC16-Modbus、心跳/定时/加报/召测）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "SL 651-2014",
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
	Center   byte
	Station  string
	Password uint16
	FC       byte
	Downlink bool
	Body     []byte
	Raw      []byte
	CRCValid bool
}

func EncodeFrame(center byte, station string, pwd uint16, fc byte, downlink bool, body []byte) []byte {
	dirLen := uint16(len(body) & 0x0FFF)
	if downlink {
		dirLen |= 0x8000
	}
	mid := make([]byte, 0, 1+5+2+1+2+1+len(body)+1)
	mid = append(mid, center)
	mid = append(mid, core.EncodeBCDDigits(station, 5, false)...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], pwd)
	mid = append(mid, pb[:]...)
	mid = append(mid, fc)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], dirLen)
	mid = append(mid, lb[:]...)
	mid = append(mid, 0x02) // STX
	mid = append(mid, body...)
	mid = append(mid, 0x03) // ETX
	out := make([]byte, 0, 2+len(mid)+2)
	out = append(out, 0x7E, 0x7E)
	out = append(out, mid...)
	crc := core.CRC16Modbus(out)
	out = append(out, byte(crc>>8), byte(crc&0xFF))
	return out
}

func DecodeFrame(raw []byte) (Frame, error) {
	f := Frame{Raw: raw}
	if len(raw) < 17 || raw[0] != 0x7E || raw[1] != 0x7E {
		return f, errors.New("缺少 7E7E 起始符或帧过短")
	}
	f.Center = raw[2]
	f.Station = core.DecodeBCDDigits(raw[3:8], false)
	f.Password = binary.BigEndian.Uint16(raw[8:10])
	f.FC = raw[10]
	dl := binary.BigEndian.Uint16(raw[11:13])
	f.Downlink = (dl & 0x8000) != 0
	blen := int(dl & 0x0FFF)
	if len(raw) != 17+blen {
		return f, fmt.Errorf("SL651 长度不匹配: 声明=%d 实际=%d", blen, len(raw)-17)
	}
	if raw[13] != 0x02 || raw[14+blen] != 0x03 {
		return f, errors.New("缺少 STX(0x02) 或 ETX(0x03)")
	}
	f.Body = append([]byte(nil), raw[14:14+blen]...)
	got := binary.BigEndian.Uint16(raw[15+blen:])
	want := core.CRC16Modbus(raw[:15+blen])
	f.CRCValid = (got == want)
	if !f.CRCValid {
		return f, fmt.Errorf("CRC16-Modbus 校验失败: 收到=0x%04X 期望=0x%04X", got, want)
	}
	return f, nil
}

func ReadFrameTCP(r io.Reader) ([]byte, error) {
	var h [2]byte
	for {
		if _, err := io.ReadFull(r, h[:1]); err != nil {
			return nil, err
		}
		if h[0] != 0x7E {
			continue
		}
		if _, err := io.ReadFull(r, h[1:2]); err != nil {
			return nil, err
		}
		if h[1] == 0x7E {
			break
		}
	}
	hdr := make([]byte, 11) // Center(1)+Station(5)+Pwd(2)+FC(1)+DirLen(2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	blen := int(binary.BigEndian.Uint16(hdr[9:11]) & 0x0FFF)
	rest := make([]byte, 1+blen+1+2) // STX+Body+ETX+CRC16
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 2+len(hdr)+len(rest))
	out = append(out, 0x7E, 0x7E)
	out = append(out, hdr...)
	out = append(out, rest...)
	return out, nil
}

func FCName(fc byte) string {
	switch fc {
	case FCHeartbeat:
		return "链路维持报(心跳)"
	case FCTest:
		return "测试报"
	case FCTimed:
		return "定时报"
	case FCAlarm:
		return "加报报"
	case FCHourly:
		return "小时报"
	case FCReadRT:
		return "查询实时数据"
	default:
		return fmt.Sprintf("功能码 0x%02X", fc)
	}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if len(raw) < 17 {
		m := "SL 651 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		return m, []core.FieldDetail{{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: m}}, true
	}
	dir := "上行"
	if f.Downlink {
		dir = "下行"
	}
	sum := fmt.Sprintf("FC=0x%02X %s [%s] 站号=%s", f.FC, FCName(f.FC), dir, f.Station)
	fields := []core.FieldDetail{
		{Name: "起始符", Raw: "7E 7E", Value: "SL 651-2014"},
		{Name: "中心站", Raw: fmt.Sprintf("%02X", f.Center), Value: fmt.Sprintf("%d", f.Center)},
		{Name: "遥测站地址", Raw: f.Station, Value: f.Station},
		{Name: "密码", Raw: fmt.Sprintf("%04X", f.Password), Value: fmt.Sprintf("%04X", f.Password)},
		{Name: "功能码", Raw: fmt.Sprintf("%02X", f.FC), Value: FCName(f.FC)},
		{Name: "方向/长度", Raw: dir, Value: fmt.Sprintf("%dB", len(f.Body))},
		{Name: "CRC16(Modbus)", Raw: core.FormatHexBytes(raw[len(raw)-2:]), Value: map[bool]string{true: "通过", false: "失败"}[f.CRCValid]},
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
	CenterAddr byte    `json:"centerAddr"`
	Station    string  `json:"station"`
	WaterLevel float64 `json:"waterLevel"` // m
	Rainfall   float64 `json:"rainfall"`   // mm
	Voltage    float64 `json:"voltage"`    // V
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{Host: "0.0.0.0", Port: DefaultPort, Transport: "tcp", CenterAddr: 1, Station: "0012345678", WaterLevel: 12.345, Rainfall: 25.4, Voltage: 12.6}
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
	if c.CenterAddr == 0 {
		c.CenterAddr = 1
	}
	if strings.TrimSpace(c.Station) == "" {
		c.Station = "0012345678"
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
	lastMsg atomic.Value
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
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("SL 651 服务端已在运行")
	}
	s.mu.Unlock()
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
		s.logSys("START", "SL 651-2014 服务端启动，监听 UDP "+pc.LocalAddr().String(), false)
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
	s.logSys("START", "SL 651-2014 服务端启动，监听 TCP "+ln.Addr().String(), false)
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
	s.logSys("STOP", "SL 651-2014 服务端已停止", false)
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
		s.logSys("CONNECT", "遥测站已连接: "+peer, false)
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
		s.logSys("DISCONNECT", "遥测站已断开: "+peer, false)
		s.wg.Done()
	}()
	for {
		raw, err := ReadFrameTCP(conn)
		if err != nil {
			return
		}
		rsp := s.handleRaw(raw, peer)
		if len(rsp) > 0 {
			if _, werr := conn.Write(rsp); werr != nil {
				return
			}
			s.txCnt.Add(1)
			rsum, rfields, rerr := DescribeFrame(rsp)
			rf, _ := DecodeFrame(rsp)
			s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", rf.FC), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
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
		raw := append([]byte(nil), buf[:n]...)
		peer := addr.String()
		rsp := s.handleRaw(raw, peer)
		if len(rsp) > 0 {
			if _, werr := pc.WriteTo(rsp, addr); werr == nil {
				s.txCnt.Add(1)
				rsum, rfields, rerr := DescribeFrame(rsp)
				rf, _ := DecodeFrame(rsp)
				s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", rf.FC), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
			}
		}
	}
}
func (s *Server) handleRaw(raw []byte, peer string) []byte {
	s.rxCnt.Add(1)
	sum, fields, isErr := DescribeFrame(raw)
	f, derr := DecodeFrame(raw)
	s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", f.FC), Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
	if derr != nil {
		return nil
	}
	s.lastMsg.Store(sum)
	s.emitData()
	cfg := s.GetConfig()
	body := make([]byte, 8)
	if len(f.Body) >= 2 {
		copy(body[0:2], f.Body[0:2])
	}
	copy(body[2:8], core.TimeToBCD6(time.Now()))
	if f.FC == FCReadRT {
		// Elements: Rainfall(0x20), WaterLevel(0x39), Voltage(0x38)
		body = append(body, 0x20, 0x19)
		body = append(body, core.EncodeBCDDigits(fmt.Sprintf("%06d", int(cfg.Rainfall*10)), 3, false)...)
		body = append(body, 0x39, 0x23)
		body = append(body, core.EncodeBCDDigits(fmt.Sprintf("%08d", int(cfg.WaterLevel*1000)), 4, false)...)
		body = append(body, 0x38, 0x12)
		body = append(body, core.EncodeBCDDigits(fmt.Sprintf("%04d", int(cfg.Voltage*100)), 2, false)...)
	}
	return EncodeFrame(f.Center, f.Station, f.Password, f.FC, true, body)
}
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	ac := len(s.conns)
	s.mu.RUnlock()
	lm, _ := s.lastMsg.Load().(string)
	return map[string]any{"activeConns": ac, "totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load(), "lastSummary": lm}
}
func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("sl651:data", map[string]any{"config": s.GetConfig(), "stats": s.Stats()})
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
		return nil, fmt.Errorf("未知 SL 651 服务端指令: %s", method)
	}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "tcp" | "udp"
	CenterAddr          byte   `json:"centerAddr"`
	Station             string `json:"station"`
	Password            uint16 `json:"password"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	TimeoutMs           int    `json:"timeoutMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp",
		CenterAddr: 1, Station: "0012345678", Password: 0x1234,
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
	c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	if c.Transport != "udp" {
		c.Transport = "tcp"
	}
	if c.CenterAddr == 0 {
		c.CenterAddr = 1
	}
	if strings.TrimSpace(c.Station) == "" {
		c.Station = "0012345678"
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
	seq     atomic.Uint32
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
		c.logSys("START", "SL 651 UDP 客户端已就绪 -> "+addr, false)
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
			c.logSys("DISCONNECT", fmt.Sprintf("与中心站 %s 连接已断开: %v", peer, err), true)
		},
		OnReconnectResult: func(peer string, err error) {
			if err == nil {
				c.logSys("RECONNECT", "已自动重连到中心站 "+peer, false)
			} else {
				c.logSys("ERROR", "自动重连失败: "+err.Error(), true)
			}
		},
		OnStateChange: func(string, string) {
			if c.host != nil {
				c.host.Emit("sl651:client_status", c.Status())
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
	c.logSys("CONNECT", "已连接到 SL 651 中心站 "+peer, false)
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
	c.logSys("STOP", "SL 651 客户端已停止", false)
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
func (c *Client) SendFC(fc byte) (map[string]any, error) {
	c.mu.RLock()
	cfg, t, uc := c.cfg, c.tcp, c.udpConn
	c.mu.RUnlock()
	body := make([]byte, 8)
	binary.BigEndian.PutUint16(body[0:2], uint16(c.seq.Add(1)))
	copy(body[2:8], core.TimeToBCD6(time.Now()))
	tx := EncodeFrame(cfg.CenterAddr, cfg.Station, cfg.Password, fc, fc == FCReadRT, body)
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
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", fc), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
		_ = uc.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
		buf := make([]byte, 2048)
		n, rerr := uc.Read(buf)
		if rerr != nil {
			return nil, rerr
		}
		rx = buf[:n]
	} else {
		if t == nil {
			return nil, errors.New("请先连接中心站")
		}
		rx, err = t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(p string) {
			c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: p, FC: fmt.Sprintf("0x%02X", fc), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
		})
		_, _, _, peer = t.State()
	}
	if err != nil {
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", rf.FC), Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || derr != nil})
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
	case "send_fc":
		var p struct {
			FC byte `json:"fc"`
		}
		p.FC = FCHeartbeat
		_ = json.Unmarshal(params, &p)
		return ci.client.SendFC(p.FC)
	default:
		return nil, fmt.Errorf("未知 SL 651 客户端指令: %s", method)
	}
}
