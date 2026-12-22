package gbt26875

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
	ProtocolID           = "gbt26875"
	DefaultPort          = 7799
	ServerConfigFileName = "gbt26875-server.json"
)

const (
	CmdControl  byte = 0x01
	CmdSendData byte = 0x02
	CmdConfirm  byte = 0x03
	CmdRequest  byte = 0x04
	CmdResponse byte = 0x05
	CmdDeny     byte = 0x06
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "GB/T 26875.3",
		Description: "城市消防远程监控报警传输协议（TCP / UDP 双模、@@...## 帧、累加校验和、火警/故障/查岗/状态）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "GB/T 26875.3-2011",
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
	Seq     uint16
	VerMaj  byte
	VerMin  byte
	Src     [6]byte
	Dst     [6]byte
	Cmd     byte
	AppData []byte
	Raw     []byte
	CSValid bool
}

func EncodeFrame(seq uint16, src, dst [6]byte, cmd byte, appData []byte) []byte {
	t := time.Now()
	ctrl := make([]byte, 25)
	binary.LittleEndian.PutUint16(ctrl[0:2], seq)
	ctrl[2], ctrl[3] = 1, 1 // version 1.1
	ctrl[4] = byte(t.Second())
	ctrl[5] = byte(t.Minute())
	ctrl[6] = byte(t.Hour())
	ctrl[7] = byte(t.Day())
	ctrl[8] = byte(t.Month())
	ctrl[9] = byte(t.Year() - 2000)
	copy(ctrl[10:16], src[:])
	copy(ctrl[16:22], dst[:])
	binary.LittleEndian.PutUint16(ctrl[22:24], uint16(len(appData)))
	ctrl[24] = cmd
	mid := append(ctrl, appData...)
	cs := core.Sum8(mid)
	out := make([]byte, 0, 2+len(mid)+3)
	out = append(out, 0x40, 0x40)
	out = append(out, mid...)
	out = append(out, cs, 0x23, 0x23)
	return out
}

func DecodeFrame(raw []byte) (Frame, error) {
	f := Frame{Raw: raw}
	if len(raw) < 30 || raw[0] != 0x40 || raw[1] != 0x40 || raw[len(raw)-2] != 0x23 || raw[len(raw)-1] != 0x23 {
		return f, errors.New("GB/T 26875.3 帧定界错误 (需 40 40 ... 23 23)")
	}
	ctrl := raw[2:27]
	appLen := int(binary.LittleEndian.Uint16(ctrl[22:24]))
	if len(raw) != 30+appLen {
		return f, fmt.Errorf("应用数据长度不匹配: 声明=%d 实际=%d", appLen, len(raw)-30)
	}
	f.Seq = binary.LittleEndian.Uint16(ctrl[0:2])
	f.VerMaj, f.VerMin = ctrl[2], ctrl[3]
	copy(f.Src[:], ctrl[10:16])
	copy(f.Dst[:], ctrl[16:22])
	f.Cmd = ctrl[24]
	f.AppData = append([]byte(nil), raw[27:27+appLen]...)
	want := core.Sum8(raw[2 : 27+appLen])
	f.CSValid = (raw[27+appLen] == want)
	if !f.CSValid {
		return f, fmt.Errorf("累加和校验失败: 收到=0x%02X 期望=0x%02X", raw[27+appLen], want)
	}
	return f, nil
}

func ReadFrameTCP(r io.Reader) ([]byte, error) {
	var h [2]byte
	for {
		if _, err := io.ReadFull(r, h[:1]); err != nil {
			return nil, err
		}
		if h[0] != 0x40 {
			continue
		}
		if _, err := io.ReadFull(r, h[1:2]); err != nil {
			return nil, err
		}
		if h[1] == 0x40 {
			break
		}
	}
	ctrl := make([]byte, 25)
	if _, err := io.ReadFull(r, ctrl); err != nil {
		return nil, err
	}
	appLen := int(binary.LittleEndian.Uint16(ctrl[22:24]))
	if appLen > 4096 {
		return nil, fmt.Errorf("非法应用数据长度: %d", appLen)
	}
	rest := make([]byte, appLen+3) // appData + CS + 23 23
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 30+appLen)
	out = append(out, 0x40, 0x40)
	out = append(out, ctrl...)
	out = append(out, rest...)
	return out, nil
}

func CmdName(c byte) string {
	switch c {
	case CmdControl:
		return "控制命令"
	case CmdSendData:
		return "发送数据"
	case CmdConfirm:
		return "确认"
	case CmdRequest:
		return "请求"
	case CmdResponse:
		return "应答"
	case CmdDeny:
		return "否认"
	default:
		return fmt.Sprintf("命令 0x%02X", c)
	}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if len(raw) < 30 {
		m := "GB/T 26875.3 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		return m, []core.FieldDetail{{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: m}}, true
	}
	sum := fmt.Sprintf("Cmd=0x%02X(%s) Seq=%d AppLen=%dB", f.Cmd, CmdName(f.Cmd), f.Seq, len(f.AppData))
	fields := []core.FieldDetail{
		{Name: "启动符", Raw: "40 40", Value: "@@"},
		{Name: "业务流水号", Raw: fmt.Sprintf("%04X", f.Seq), Value: fmt.Sprintf("%d", f.Seq)},
		{Name: "协议版本", Raw: fmt.Sprintf("%d.%d", f.VerMaj, f.VerMin), Value: fmt.Sprintf("v%d.%d", f.VerMaj, f.VerMin)},
		{Name: "源地址", Raw: core.FormatHexBytes(f.Src[:]), Value: core.FormatHexBytes(f.Src[:])},
		{Name: "目的地址", Raw: core.FormatHexBytes(f.Dst[:]), Value: core.FormatHexBytes(f.Dst[:])},
		{Name: "命令字节", Raw: fmt.Sprintf("%02X", f.Cmd), Value: CmdName(f.Cmd)},
		{Name: "应用数据", Raw: core.FormatHexBytes(f.AppData), Value: fmt.Sprintf("%dB", len(f.AppData))},
		{Name: "累加校验和", Raw: fmt.Sprintf("%02X", raw[len(raw)-3]), Value: map[bool]string{true: "通过", false: "失败"}[f.CSValid]},
	}
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil
}

type AlarmRecord struct {
	Time    string `json:"time"`
	Seq     uint16 `json:"seq"`
	TypeID  byte   `json:"typeId"`
	TypeTxt string `json:"typeTxt"`
	Detail  string `json:"detail"`
	Peer    string `json:"peer"`
}

type ServerConfig struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport"` // "tcp" | "udp"
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{Host: "0.0.0.0", Port: DefaultPort, Transport: "tcp"}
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
	alarms  []AlarmRecord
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
}
func (s *Server) ListAlarms() []AlarmRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]AlarmRecord(nil), s.alarms...)
}
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	ac, alc := len(s.conns), len(s.alarms)
	s.mu.RUnlock()
	return map[string]any{"activeConns": ac, "alarms": alc, "totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load()}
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
		s.logSys("START", "GB/T 26875.3 服务端启动，监听 UDP "+pc.LocalAddr().String(), false)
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
	s.logSys("START", "GB/T 26875.3 服务端启动，监听 TCP "+ln.Addr().String(), false)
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
	s.logSys("STOP", "GB/T 26875.3 服务端已停止", false)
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
		s.logSys("CONNECT", "消防用传已连接: "+peer, false)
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
		s.logSys("DISCONNECT", "消防用传已断开: "+peer, false)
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
			s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: "0x03", Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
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
				s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: addr.String(), FC: "0x03", Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
			}
		}
	}
}
func (s *Server) handleRaw(raw []byte, peer string) []byte {
	s.rxCnt.Add(1)
	sum, fields, isErr := DescribeFrame(raw)
	f, derr := DecodeFrame(raw)
	s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", f.Cmd), Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
	if derr != nil {
		return nil
	}
	if f.Cmd == CmdSendData && len(f.AppData) >= 1 {
		tid := f.AppData[0]
		tt := map[byte]string{2: "建筑消防部件状态(火警/故障)", 21: "用传运行状态", 24: "操作信息", 26: "模拟量值"}[tid]
		if tt == "" {
			tt = fmt.Sprintf("类型 %d", tid)
		}
		s.mu.Lock()
		s.alarms = append([]AlarmRecord{{Time: time.Now().Format("15:04:05"), Seq: f.Seq, TypeID: tid, TypeTxt: tt, Detail: core.FormatHexBytes(f.AppData), Peer: peer}}, s.alarms...)
		if len(s.alarms) > 100 {
			s.alarms = s.alarms[:100]
		}
		s.mu.Unlock()
		s.emitData()
	}
	return EncodeFrame(f.Seq, f.Dst, f.Src, CmdConfirm, nil)
}
func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("gbt26875:data", map[string]any{"alarms": s.ListAlarms(), "stats": s.Stats()})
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
		return map[string]any{"config": si.server.GetConfig(), "configPath": si.cfgPath, "defaultConfigPath": si.defPath, "alarms": si.server.ListAlarms(), "stats": si.server.Stats()}, nil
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
		return nil, fmt.Errorf("未知 GB/T 26875.3 服务端指令: %s", method)
	}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	TimeoutMs           int    `json:"timeoutMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp", AutoReconnect: true, ReconnectIntervalMs: 3000, TimeoutMs: 3000}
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
		c.logSys("START", "GB/T 26875.3 UDP 客户端已就绪 -> "+addr, false)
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
			c.logSys("DISCONNECT", fmt.Sprintf("与监控中心 %s 连接已断开: %v", peer, err), true)
		},
		OnReconnectResult: func(peer string, err error) {
			if err == nil {
				c.logSys("RECONNECT", "已自动重连到监控中心 "+peer, false)
			} else {
				c.logSys("ERROR", "自动重连失败: "+err.Error(), true)
			}
		},
		OnStateChange: func(string, string) {
			if c.host != nil {
				c.host.Emit("gbt26875:client_status", c.Status())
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
	c.logSys("CONNECT", "已连接到 GB/T 26875.3 监控中心 "+peer, false)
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
	c.logSys("STOP", "GB/T 26875.3 客户端已停止", false)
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
func (c *Client) Send(cmd byte, appData []byte) (map[string]any, error) {
	c.mu.RLock()
	cfg, t, uc := c.cfg, c.tcp, c.udpConn
	c.mu.RUnlock()
	src := [6]byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x01}
	dst := [6]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	tx := EncodeFrame(uint16(c.seq.Add(1)), src, dst, cmd, appData)
	tsum, tfields, _ := DescribeFrame(tx)
	var rx []byte
	var err error
	var peer string
	if cfg.Transport == "udp" {
		if uc == nil {
			return nil, errors.New("请先启动 UDP 客户端")
		}
		peer = uc.RemoteAddr().String()
		if _, err = uc.Write(tx); err != nil {
			return nil, err
		}
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", cmd), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
		_ = uc.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
		buf := make([]byte, 2048)
		n, rerr := uc.Read(buf)
		if rerr != nil {
			return nil, rerr
		}
		rx = buf[:n]
	} else {
		if t == nil {
			return nil, errors.New("请先连接监控中心")
		}
		rx, err = t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(p string) {
			c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: p, FC: fmt.Sprintf("0x%02X", cmd), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
		})
		_, _, _, peer = t.State()
	}
	if err != nil {
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", rf.Cmd), Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || derr != nil})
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
	case "send_alarm":
		// Type 2: Building fire facility component status (fire alarm bit set)
		return ci.client.Send(CmdSendData, []byte{2, 1, 1, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00})
	case "send_status":
		// Type 21: Transmission device running status
		return ci.client.Send(CmdSendData, []byte{21, 1, 0x01})
	case "send_analog":
		// Type 26: Analog sensor value
		return ci.client.Send(CmdSendData, []byte{26, 1, 1, 0x00, 0x01, 0x00, 0x20, 0x00})
	case "send_request":
		return ci.client.Send(CmdRequest, []byte{21})
	default:
		return nil, fmt.Errorf("未知 GB/T 26875.3 客户端指令: %s", method)
	}
}
