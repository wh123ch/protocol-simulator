package qgdw1376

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
	ProtocolID           = "qgdw1376"
	DefaultPort          = 9001
	ServerConfigFileName = "qgdw1376-server.json"
)

const (
	AFNConfirm   byte = 0x00
	AFNReset     byte = 0x01
	AFNLinkTest  byte = 0x02
	AFNSetParam  byte = 0x04
	AFNGetParam  byte = 0x0A
	AFNClass1    byte = 0x0C
	AFNClass2    byte = 0x0D
	AFNClass3    byte = 0x0E
	AFNTransFwd  byte = 0x10
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "Q/GDW 1376.1",
		Description: "国网集抄终端主站通信协议（TCP / 串口双模、双 0x68/双 L 帧、AFN 0x00~0x10、CS 校验）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "2013",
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
	Ctrl    byte
	Region  string
	TermID  uint16
	MSA     byte
	AFN     byte
	SEQ     byte
	Payload []byte
	Raw     []byte
	CSValid bool
}

func EncodeFrame(ctrl byte, region string, termID uint16, msa, afn, seq byte, payload []byte) []byte {
	userLen := 1 + 5 + 2 + len(payload) // C + A + AFN + SEQ + payload
	L := uint16((userLen << 2) | 0x02)  // protocol flag 0b10 for 1376.1
	body := make([]byte, userLen)
	body[0] = ctrl
	copy(body[1:3], core.EncodeBCDDigits(region, 2, true))
	binary.LittleEndian.PutUint16(body[3:5], termID)
	body[5] = msa
	body[6] = afn
	body[7] = seq
	copy(body[8:], payload)
	cs := core.Sum8(body)
	out := make([]byte, 0, 8+userLen)
	out = append(out, 0x68, byte(L&0xFF), byte(L>>8), byte(L&0xFF), byte(L>>8), 0x68)
	out = append(out, body...)
	out = append(out, cs, 0x16)
	return out
}

func ExtractFrame(buf []byte) ([]byte, int) {
	for i := 0; i < len(buf); i++ {
		if buf[i] != 0x68 {
			continue
		}
		if i+6 > len(buf) {
			return nil, i
		}
		if buf[i+5] != 0x68 || buf[i+1] != buf[i+3] || buf[i+2] != buf[i+4] {
			continue
		}
		L := int(binary.LittleEndian.Uint16(buf[i+1:i+3]) >> 2)
		total := 8 + L
		if i+total > len(buf) {
			return nil, i
		}
		if buf[i+total-1] == 0x16 {
			return append([]byte(nil), buf[i:i+total]...), i + total
		}
	}
	return nil, len(buf)
}

func DecodeFrame(raw []byte) (Frame, error) {
	f := Frame{Raw: raw}
	if len(raw) < 16 || raw[0] != 0x68 || raw[5] != 0x68 || raw[len(raw)-1] != 0x16 {
		return f, errors.New("Q/GDW 1376.1 帧定界错误")
	}
	L := int(binary.LittleEndian.Uint16(raw[1:3]) >> 2)
	if len(raw) != 8+L {
		return f, fmt.Errorf("长度不匹配: L=%d 实际=%d", L, len(raw)-8)
	}
	body := raw[6 : 6+L]
	f.Ctrl = body[0]
	f.Region = core.DecodeBCDDigits(body[1:3], true)
	f.TermID = binary.LittleEndian.Uint16(body[3:5])
	f.MSA = body[5]
	f.AFN = body[6]
	f.SEQ = body[7]
	f.Payload = append([]byte(nil), body[8:]...)
	want := core.Sum8(body)
	f.CSValid = (raw[6+L] == want)
	if !f.CSValid {
		return f, fmt.Errorf("CS 校验失败: 收到=0x%02X 期望=0x%02X", raw[6+L], want)
	}
	return f, nil
}

func ReadFrameTCP(r io.Reader) ([]byte, error) {
	var h [6]byte
	for {
		if _, err := io.ReadFull(r, h[:1]); err != nil {
			return nil, err
		}
		if h[0] != 0x68 {
			continue
		}
		if _, err := io.ReadFull(r, h[1:6]); err != nil {
			return nil, err
		}
		if h[5] == 0x68 && h[1] == h[3] && h[2] == h[4] {
			break
		}
	}
	L := int(binary.LittleEndian.Uint16(h[1:3]) >> 2)
	if L < 8 || L > 4096 {
		return nil, fmt.Errorf("非法 1376.1 帧长: %d", L)
	}
	rest := make([]byte, L+2)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return append(h[:], rest...), nil
}

func AFNName(afn byte) string {
	switch afn {
	case AFNConfirm:
		return "确认/否认"
	case AFNReset:
		return "复位"
	case AFNLinkTest:
		return "链路接口检测"
	case AFNSetParam:
		return "设置参数"
	case AFNGetParam:
		return "查询参数"
	case AFNClass1:
		return "请求1类数据(实时)"
	case AFNClass2:
		return "请求2类数据(历史)"
	case AFNClass3:
		return "请求3类数据(事件)"
	case AFNTransFwd:
		return "透明转发"
	default:
		return fmt.Sprintf("AFN 0x%02X", afn)
	}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if len(raw) < 16 {
		m := "Q/GDW 1376.1 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		return m, []core.FieldDetail{{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: m}}, true
	}
	sum := fmt.Sprintf("AFN=0x%02X(%s) 行政区=%s 终端=%d", f.AFN, AFNName(f.AFN), f.Region, f.TermID)
	fields := []core.FieldDetail{
		{Name: "双帧头/双L", Raw: core.FormatHexBytes(raw[:6]), Value: fmt.Sprintf("用户区=%dB", len(raw)-8)},
		{Name: "控制域 C", Raw: fmt.Sprintf("%02X", f.Ctrl), Value: fmt.Sprintf("C=0x%02X", f.Ctrl)},
		{Name: "地址域 A", Raw: fmt.Sprintf("%s/%d", f.Region, f.TermID), Value: fmt.Sprintf("区划=%s 终端=%d 主站=%d", f.Region, f.TermID, f.MSA)},
		{Name: "AFN", Raw: fmt.Sprintf("%02X", f.AFN), Value: AFNName(f.AFN)},
		{Name: "SEQ", Raw: fmt.Sprintf("%02X", f.SEQ), Value: fmt.Sprintf("Seq=%d", f.SEQ&0x0F)},
		{Name: "数据单元", Raw: core.FormatHexBytes(f.Payload), Value: fmt.Sprintf("%dB", len(f.Payload))},
		{Name: "CS校验", Raw: fmt.Sprintf("%02X", raw[len(raw)-2]), Value: map[bool]string{true: "通过", false: "失败"}[f.CSValid]},
	}
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil
}

type ServerConfig struct {
	core.SerialConfig
	Mode      string  `json:"mode"` // "tcp" | "serial"
	Host      string  `json:"host"`
	Port      int     `json:"port"`
	Transport string  `json:"transport"`
	Region    string  `json:"region"`
	TermID    uint16  `json:"termId"`
	VoltageA  float64 `json:"voltageA"`
	CurrentA  float64 `json:"currentA"`
	ActivePwr float64 `json:"activePower"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig: core.DefaultSerialConfig(9600, 8, "E", "1", 1500),
		Mode:         "tcp", Host: "0.0.0.0", Port: DefaultPort, Transport: "tcp",
		Region: "1101", TermID: 1, VoltageA: 220.5, CurrentA: 15.2, ActivePwr: 3.35,
	}
}
func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "E", "1", 1500)
	if c.Mode != "serial" {
		c.Mode = "tcp"
	}
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if strings.TrimSpace(c.Region) == "" {
		c.Region = "1101"
	}
	if c.TermID == 0 {
		c.TermID = 1
	}
}

type Server struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)
	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	port       io.ReadWriteCloser
	stopCh     chan struct{}
	conns      map[net.Conn]struct{}
	rxCnt      atomic.Uint64
	txCnt      atomic.Uint64
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{host: host, openStream: core.OpenSerial, cfg: DefaultServerConfig(), conns: make(map[net.Conn]struct{})}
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
	if cfg.Mode == "serial" {
		if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
			return err
		}
		port, err := s.openStream(cfg.SerialConfig)
		if err != nil {
			s.logSys("ERROR", err.Error(), true)
			return err
		}
		stopCh := make(chan struct{})
		s.mu.Lock()
		s.cfg, s.port, s.stopCh, s.running = cfg, port, stopCh, true
		s.wg.Add(1)
		go s.serveSerial(port, stopCh, cfg.PortName)
		s.mu.Unlock()
		s.logSys("START", "Q/GDW 1376.1 服务端已打开串口 "+cfg.PortName, false)
		return nil
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg, s.ln, s.stopCh, s.running = cfg, ln, make(chan struct{}), true
	s.wg.Add(1)
	go s.acceptLoop(ln)
	s.mu.Unlock()
	s.logSys("START", "Q/GDW 1376.1 服务端启动，监听 TCP "+ln.Addr().String(), false)
	return nil
}
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln, port, stopCh := s.ln, s.port, s.stopCh
	s.ln, s.port, s.stopCh = nil, nil, nil
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if port != nil {
		_ = port.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.logSys("STOP", "Q/GDW 1376.1 服务端已停止", false)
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
		s.logSys("CONNECT", "主站已连接: "+peer, false)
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
		s.logSys("DISCONNECT", "主站已断开: "+peer, false)
		s.wg.Done()
	}()
	for {
		raw, err := ReadFrameTCP(conn)
		if err != nil {
			return
		}
		if !s.processRaw(raw, peer, conn.Write) {
			return
		}
	}
}
func (s *Server) serveSerial(port io.ReadWriteCloser, stopCh <-chan struct{}, peer string) {
	defer s.wg.Done()
	sr := core.NewSerialFrameReader(port)
	for {
		raw, err := sr.ReadFrame(stopCh, 0, ExtractFrame)
		if err != nil {
			return
		}
		if !s.processRaw(raw, peer, port.Write) {
			return
		}
	}
}
func (s *Server) processRaw(raw []byte, peer string, writeFn func([]byte) (int, error)) bool {
	s.rxCnt.Add(1)
	sum, fields, isErr := DescribeFrame(raw)
	f, derr := DecodeFrame(raw)
	s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("AFN=0x%02X", f.AFN), Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
	if derr != nil {
		return true
	}
	cfg := s.GetConfig()
	rspAFN := AFNConfirm
	rspPayload := []byte{0x00, 0x00, 0x01, 0x00} // Pn=0, F1 confirm all
	switch f.AFN {
	case AFNClass1:
		// DA(0,0) + DT(F25=0x01,0x03) + ActivePwr + VoltageA + CurrentA
		rspAFN = AFNClass1
		rspPayload = []byte{0x00, 0x00, 0x01, 0x03}
		rspPayload = append(rspPayload, core.EncodeBCDDigits(fmt.Sprintf("%06d", int(cfg.ActivePwr*10000)), 3, true)...)
		rspPayload = append(rspPayload, core.EncodeBCDDigits(fmt.Sprintf("%04d", int(cfg.VoltageA*10)), 2, true)...)
		rspPayload = append(rspPayload, core.EncodeBCDDigits(fmt.Sprintf("%06d", int(cfg.CurrentA*1000)), 3, true)...)
	case AFNGetParam:
		rspAFN = AFNGetParam
		rspPayload = []byte{0x00, 0x00, 0x01, 0x00, 0x3C} // 60s heartbeat param
	case AFNClass2:
		rspAFN = AFNClass2
		rspPayload = append([]byte{0x00, 0x00, 0x01, 0x00}, core.EncodeBCDDigits("00012345", 4, true)...)
	case AFNClass3:
		rspAFN = AFNClass3
		rspPayload = []byte{0x00, 0x00, 0x01, 0x00, 0x00}
	case AFNTransFwd:
		rspAFN = AFNTransFwd
		rspPayload = append([]byte(nil), f.Payload...)
	}
	rsp := EncodeFrame(0x88, cfg.Region, cfg.TermID, f.MSA, rspAFN, (f.SEQ&0x0F)|0x60, rspPayload)
	if _, err := writeFn(rsp); err != nil {
		return false
	}
	s.txCnt.Add(1)
	rsum, rfields, rerr := DescribeFrame(rsp)
	s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("AFN=0x%02X", rspAFN), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
	return true
}
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	ac := len(s.conns)
	s.mu.RUnlock()
	return map[string]any{"activeConns": ac, "totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load()}
}
func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("qgdw1376:data", map[string]any{"config": s.GetConfig(), "stats": s.Stats()})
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
		return nil, fmt.Errorf("未知 Q/GDW 1376.1 服务端指令: %s", method)
	}
}

type ClientConfig struct {
	core.SerialConfig
	Mode                string `json:"mode"` // "tcp" | "serial"
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	Region              string `json:"region"`
	TermID              uint16 `json:"termId"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig: core.DefaultSerialConfig(9600, 8, "E", "1", 1500),
		Mode:         "tcp", Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp",
		Region: "1101", TermID: 1, AutoReconnect: true, ReconnectIntervalMs: 3000,
	}
}
func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "E", "1", 1500)
	if c.Mode != "serial" {
		c.Mode = "tcp"
	}
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if strings.TrimSpace(c.Region) == "" {
		c.Region = "1101"
	}
	if c.TermID == 0 {
		c.TermID = 1
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

type Client struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)
	mu         sync.RWMutex
	ioMu       sync.Mutex
	cfg        ClientConfig
	seq        atomic.Uint32
	tcp        *core.TCPReqRespClient
	port       io.ReadWriteCloser
	sr         *core.SerialFrameReader
	stopCh     chan struct{}
	serialOn   bool
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, openStream: core.OpenSerial, cfg: DefaultClientConfig()}
}
func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	cfg, t, son := c.cfg, c.tcp, c.serialOn
	c.mu.RUnlock()
	if cfg.Mode == "serial" {
		st := core.ConnStateStopped
		if son {
			st = core.ConnStateConnected
		}
		return map[string]any{"state": st, "connected": son, "mode": "serial", "portName": cfg.PortName}
	}
	st, lastErr, conn, peer := core.ConnStateStopped, "", false, ""
	if t != nil {
		st, lastErr, conn, peer = t.State()
	}
	return map[string]any{"state": st, "lastError": lastErr, "connected": conn, "mode": "tcp", "peer": peer}
}
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	c.cfg = cfg
	c.mu.Unlock()
	if cfg.Mode == "serial" {
		if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
			return err
		}
		port, err := c.openStream(cfg.SerialConfig)
		if err != nil {
			c.logSys("ERROR", err.Error(), true)
			return err
		}
		c.mu.Lock()
		c.port, c.sr, c.stopCh, c.serialOn = port, core.NewSerialFrameReader(port), make(chan struct{}), true
		c.mu.Unlock()
		c.logSys("START", "Q/GDW 1376.1 客户端已打开串口 "+cfg.PortName, false)
		return nil
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	cli := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    time.Duration(cfg.TimeoutMs) * time.Millisecond,
		DialAndHandshake: func() (net.Conn, error) {
			return net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) { return ReadFrameTCP(conn) },
		OnDisconnected: func(peer string, err error, _ bool) {
			c.logSys("DISCONNECT", fmt.Sprintf("与终端 %s 连接已断开: %v", peer, err), true)
		},
		OnReconnectResult: func(peer string, err error) {
			if err == nil {
				c.logSys("RECONNECT", "已自动重连到终端 "+peer, false)
			} else {
				c.logSys("ERROR", "自动重连失败: "+err.Error(), true)
			}
		},
		OnStateChange: func(string, string) {
			if c.host != nil {
				c.host.Emit("qgdw1376:client_status", c.Status())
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
	c.logSys("CONNECT", "已连接到 Q/GDW 1376.1 终端 "+peer, false)
	return nil
}
func (c *Client) Stop() error {
	c.mu.Lock()
	t, port, stopCh := c.tcp, c.port, c.stopCh
	c.tcp, c.port, c.sr, c.stopCh, c.serialOn = nil, nil, nil, nil, false
	c.mu.Unlock()
	if t != nil {
		t.Stop(nil)
	}
	if stopCh != nil {
		close(stopCh)
	}
	if port != nil {
		_ = port.Close()
	}
	c.logSys("STOP", "Q/GDW 1376.1 客户端已停止", false)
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
func (c *Client) SendAFN(afn byte, payload []byte) (map[string]any, error) {
	c.mu.RLock()
	cfg, t, port, sr, stopCh := c.cfg, c.tcp, c.port, c.sr, c.stopCh
	c.mu.RUnlock()
	seq := byte(c.seq.Add(1)&0x0F) | 0x70
	tx := EncodeFrame(0x4B, cfg.Region, cfg.TermID, 0x02, afn, seq, payload)
	tsum, tfields, _ := DescribeFrame(tx)
	var rx []byte
	var err error
	var peer string
	if cfg.Mode == "serial" {
		c.ioMu.Lock()
		defer c.ioMu.Unlock()
		if port == nil || sr == nil {
			return nil, errors.New("请先打开串口")
		}
		peer = cfg.PortName
		if _, err = port.Write(tx); err != nil {
			return nil, err
		}
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("AFN=0x%02X", afn), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
		rx, err = sr.ReadFrame(stopCh, time.Duration(cfg.TimeoutMs)*time.Millisecond, ExtractFrame)
	} else {
		if t == nil {
			return nil, errors.New("请先连接终端")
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
			AFN     byte   `json:"afn"`
			Payload string `json:"payloadHex"`
		}
		p.AFN = AFNClass1
		_ = json.Unmarshal(params, &p)
		pl, _ := core.ParseHexString(p.Payload)
		if len(pl) == 0 {
			pl = []byte{0x00, 0x00, 0x01, 0x03}
		}
		return ci.client.SendAFN(p.AFN, pl)
	default:
		return nil, fmt.Errorf("未知 Q/GDW 1376.1 客户端指令: %s", method)
	}
}
