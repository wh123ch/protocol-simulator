package gbt32960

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

const (
	ProtocolID           = "gbt32960"
	DefaultPort          = 32960
	ServerConfigFileName = "gbt32960-server.json"
)

const (
	CmdVehicleLogin  byte = 0x01
	CmdRealtimeData  byte = 0x02
	CmdReissueData   byte = 0x03
	CmdVehicleLogout byte = 0x04
	CmdPlatLogin     byte = 0x05
	CmdPlatLogout    byte = 0x06
	CmdHeartbeat     byte = 0x07
	CmdTimeSync      byte = 0x08
)

const (
	AckOK   byte = 0x01
	AckErr  byte = 0x02
	AckDup  byte = 0x03
	AckCmd  byte = 0xFE
	EncNone byte = 0x01
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "GB/T 32960",
		Description: "新能源汽车远程服务与管理国标（GB/T 32960.3-2016，0x2323 帧/BCC、登入/实时/补发/登出/心跳/校时）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "32960.3-2016",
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

type Packet struct {
	Cmd      byte
	Ack      byte
	VIN      string
	Encrypt  byte
	Data     []byte
	Raw      []byte
	BCCValid bool
}

func EncodePacket(cmd, ack byte, vin string, data []byte) []byte {
	v := make([]byte, 17)
	copy(v, []byte(vin))
	out := make([]byte, 24+len(data)+1)
	out[0], out[1] = 0x23, 0x23
	out[2] = cmd
	out[3] = ack
	copy(out[4:21], v)
	out[21] = EncNone
	binary.BigEndian.PutUint16(out[22:24], uint16(len(data)))
	copy(out[24:24+len(data)], data)
	out[len(out)-1] = core.XOR8(out[2 : len(out)-1])
	return out
}

func DecodePacket(raw []byte) (Packet, error) {
	p := Packet{Raw: raw}
	if len(raw) < 25 || raw[0] != 0x23 || raw[1] != 0x23 {
		return p, errors.New("缺少 0x2323 帧头或长度不足 25B")
	}
	p.Cmd = raw[2]
	p.Ack = raw[3]
	p.VIN = strings.TrimRight(string(raw[4:21]), "\x00 ")
	p.Encrypt = raw[21]
	dlen := int(binary.BigEndian.Uint16(raw[22:24]))
	if len(raw) != 25+dlen {
		return p, fmt.Errorf("数据长度不匹配: 声明=%d 实际=%d", dlen, len(raw)-25)
	}
	p.Data = append([]byte(nil), raw[24:24+dlen]...)
	want := core.XOR8(raw[2 : len(raw)-1])
	p.BCCValid = (raw[len(raw)-1] == want)
	if !p.BCCValid {
		return p, fmt.Errorf("BCC 校验失败: 收到=0x%02X 期望=0x%02X", raw[len(raw)-1], want)
	}
	return p, nil
}

func ReadPacket(r io.Reader) ([]byte, error) {
	var h [2]byte
	for {
		if _, err := io.ReadFull(r, h[:1]); err != nil {
			return nil, err
		}
		if h[0] != 0x23 {
			continue
		}
		if _, err := io.ReadFull(r, h[1:2]); err != nil {
			return nil, err
		}
		if h[1] == 0x23 {
			break
		}
	}
	restHdr := make([]byte, 22)
	if _, err := io.ReadFull(r, restHdr); err != nil {
		return nil, err
	}
	dlen := int(binary.BigEndian.Uint16(restHdr[20:22]))
	bodyAndBCC := make([]byte, dlen+1)
	if _, err := io.ReadFull(r, bodyAndBCC); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 25+dlen)
	out = append(out, 0x23, 0x23)
	out = append(out, restHdr...)
	out = append(out, bodyAndBCC...)
	return out, nil
}

func CmdName(c byte) string {
	switch c {
	case CmdVehicleLogin:
		return "车辆登入"
	case CmdRealtimeData:
		return "实时信息上报"
	case CmdReissueData:
		return "补发信息上报"
	case CmdVehicleLogout:
		return "车辆登出"
	case CmdPlatLogin:
		return "平台登入"
	case CmdPlatLogout:
		return "平台登出"
	case CmdHeartbeat:
		return "心跳"
	case CmdTimeSync:
		return "终端校时"
	default:
		return fmt.Sprintf("命令 0x%02X", c)
	}
}

func DescribePacket(raw []byte) (string, []core.FieldDetail, bool) {
	p, err := DecodePacket(raw)
	if len(raw) < 25 {
		m := "GB/T 32960 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		return m, []core.FieldDetail{{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: m}}, true
	}
	sum := fmt.Sprintf("0x%02X %s Ack=0x%02X VIN=%s", p.Cmd, CmdName(p.Cmd), p.Ack, p.VIN)
	fields := []core.FieldDetail{
		{Name: "起始符", Raw: "23 23", Value: "##"},
		{Name: "命令标识", Raw: fmt.Sprintf("%02X", p.Cmd), Value: CmdName(p.Cmd)},
		{Name: "应答标志", Raw: fmt.Sprintf("%02X", p.Ack), Value: map[byte]string{0x01: "成功", 0x02: "错误", 0x03: "VIN重复", 0xFE: "命令"}[p.Ack]},
		{Name: "VIN", Raw: p.VIN, Value: p.VIN},
		{Name: "加密方式", Raw: fmt.Sprintf("%02X", p.Encrypt), Value: map[byte]string{0x01: "不加密", 0x02: "RSA", 0x03: "AES128"}[p.Encrypt]},
		{Name: "数据长度", Raw: fmt.Sprintf("%d", len(p.Data)), Value: fmt.Sprintf("%d 字节", len(p.Data))},
		{Name: "BCC校验", Raw: fmt.Sprintf("%02X", raw[len(raw)-1]), Value: map[bool]string{true: "通过", false: "失败"}[p.BCCValid]},
	}
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil
}

func timeBytes(t time.Time) []byte {
	return []byte{byte(t.Year() - 2000), byte(t.Month()), byte(t.Day()), byte(t.Hour()), byte(t.Minute()), byte(t.Second())}
}

func BuildLoginBody(seq uint16, iccid string) []byte {
	b := make([]byte, 29)
	copy(b[0:6], timeBytes(time.Now()))
	binary.BigEndian.PutUint16(b[6:8], seq)
	copy(b[8:28], []byte(iccid))
	b[28] = 0 // 0 sub-systems
	return b
}

func BuildRealtimeBody(speedKmh float64, soc uint8, voltageV float64, currentA float64, odoKm float64, lat, lon float64) []byte {
	out := make([]byte, 0, 6+21+10)
	out = append(out, timeBytes(time.Now())...)
	// 0x01 Vehicle data (20 bytes)
	v := make([]byte, 21)
	v[0] = 0x01
	v[1] = 1                                                    // vehicle running
	v[2] = 3                                                    // charging status: off
	v[3] = 1                                                    // mode: EV
	binary.BigEndian.PutUint16(v[4:6], uint16(speedKmh*10))     // 0.1 km/h
	binary.BigEndian.PutUint32(v[6:10], uint32(odoKm*10))       // 0.1 km
	binary.BigEndian.PutUint16(v[10:12], uint16(voltageV*10))   // 0.1 V
	binary.BigEndian.PutUint16(v[12:14], uint16((currentA+1000)*10))
	v[14] = soc
	v[15] = 1 // DC-DC ON
	v[16] = 0x20
	binary.BigEndian.PutUint16(v[17:19], 5000) // insulation kOhm
	out = append(out, v...)
	// 0x05 Position (9 bytes)
	pos := make([]byte, 10)
	pos[0] = 0x05
	pos[1] = 0x00 // valid
	binary.BigEndian.PutUint32(pos[2:6], uint32(lon*1e6))
	binary.BigEndian.PutUint32(pos[6:10], uint32(lat*1e6))
	out = append(out, pos...)
	return out
}

type ServerConfig struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport"`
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
	c.Transport = "tcp"
}

type VehicleRecord struct {
	VIN      string  `json:"vin"`
	Online   bool    `json:"online"`
	Speed    float64 `json:"speed"`
	SOC      uint8   `json:"soc"`
	Voltage  float64 `json:"voltage"`
	Odo      float64 `json:"odo"`
	Lat      float64 `json:"lat"`
	Lon      float64 `json:"lon"`
	Reports  uint64  `json:"reports"`
	LastSeen string  `json:"lastSeen"`
	Peer     string  `json:"peer"`
}

type Server struct {
	host     core.Host
	mu       sync.RWMutex
	cfg      ServerConfig
	running  bool
	ln       net.Listener
	stopCh   chan struct{}
	conns    map[net.Conn]struct{}
	vehicles map[string]*VehicleRecord
	rxCnt    atomic.Uint64
	txCnt    atomic.Uint64
	wg       sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{host: host, cfg: DefaultServerConfig(), conns: make(map[net.Conn]struct{}), vehicles: make(map[string]*VehicleRecord)}
}
func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}
func (s *Server) ListVehicles() []VehicleRecord {
	s.mu.RLock()
	out := make([]VehicleRecord, 0, len(s.vehicles))
	for _, v := range s.vehicles {
		out = append(out, *v)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].VIN < out[j].VIN })
	return out
}
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	ac, vc := len(s.conns), len(s.vehicles)
	s.mu.RUnlock()
	return map[string]any{"activeConns": ac, "vehicles": vc, "totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load()}
}
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("GB/T 32960 服务端已在运行")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.cfg, s.ln, s.stopCh, s.running = cfg, ln, make(chan struct{}), true
	stopCh := s.stopCh
	s.wg.Add(1)
	go s.acceptLoop(ln, stopCh)
	s.mu.Unlock()
	s.logSys("START", "GB/T 32960 服务端启动，监听 "+ln.Addr().String(), false)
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
	s.logSys("STOP", "GB/T 32960 服务端已停止", false)
	return nil
}
func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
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
		raw, err := ReadPacket(conn)
		if err != nil {
			return
		}
		s.rxCnt.Add(1)
		sum, fields, isErr := DescribePacket(raw)
		p, derr := DecodePacket(raw)
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", p.Cmd), Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
		if derr != nil {
			continue
		}
		s.mu.Lock()
		vr, ok := s.vehicles[p.VIN]
		if !ok {
			vr = &VehicleRecord{VIN: p.VIN}
			s.vehicles[p.VIN] = vr
		}
		vr.Peer = peer
		vr.LastSeen = time.Now().Format("15:04:05")
		var rspData []byte
		switch p.Cmd {
		case CmdVehicleLogin, CmdPlatLogin:
			vr.Online = true
			if len(p.Data) >= 6 {
				rspData = p.Data[:6]
			}
		case CmdVehicleLogout, CmdPlatLogout:
			vr.Online = false
			if len(p.Data) >= 6 {
				rspData = p.Data[:6]
			}
		case CmdRealtimeData, CmdReissueData:
			vr.Reports++
			if len(p.Data) >= 27 && p.Data[6] == 0x01 {
				vr.Speed = float64(binary.BigEndian.Uint16(p.Data[10:12])) / 10.0
				vr.Odo = float64(binary.BigEndian.Uint32(p.Data[12:16])) / 10.0
				vr.Voltage = float64(binary.BigEndian.Uint16(p.Data[16:18])) / 10.0
				vr.SOC = p.Data[20]
			}
			if len(p.Data) >= 37 && p.Data[27] == 0x05 {
				vr.Lon = float64(binary.BigEndian.Uint32(p.Data[29:33])) / 1e6
				vr.Lat = float64(binary.BigEndian.Uint32(p.Data[33:37])) / 1e6
			}
			if len(p.Data) >= 6 {
				rspData = p.Data[:6]
			}
		case CmdTimeSync:
			rspData = timeBytes(time.Now())
		}
		s.mu.Unlock()
		rsp := EncodePacket(p.Cmd, AckOK, p.VIN, rspData)
		if _, werr := conn.Write(rsp); werr != nil {
			return
		}
		s.txCnt.Add(1)
		rsum, rfields, rerr := DescribePacket(rsp)
		s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", p.Cmd), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
		s.emitData()
	}
}
func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("gbt32960:data", map[string]any{"vehicles": s.ListVehicles(), "stats": s.Stats()})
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
		return map[string]any{"config": si.server.GetConfig(), "configPath": si.cfgPath, "defaultConfigPath": si.defPath, "vehicles": si.server.ListVehicles(), "stats": si.server.Stats()}, nil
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
		return nil, fmt.Errorf("未知 GB/T 32960 服务端指令: %s", method)
	}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	VIN                 string `json:"vin"`
	ICCID               string `json:"iccid"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	TimeoutMs           int    `json:"timeoutMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp",
		VIN: "LNBSCU3H9JU000001", ICCID: "89860012345678901234",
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
	if len(c.VIN) == 0 {
		c.VIN = "LNBSCU3H9JU000001"
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 3000
	}
}

type Client struct {
	host core.Host
	mu   sync.RWMutex
	cfg  ClientConfig
	seq  atomic.Uint32
	tcp  *core.TCPReqRespClient
}

func NewClient(host core.Host) *Client { return &Client{host: host, cfg: DefaultClientConfig()} }
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}
func (c *Client) Status() map[string]any {
	st, lastErr, conn, peer := core.ConnStateStopped, "", false, ""
	c.mu.RLock()
	t := c.tcp
	c.mu.RUnlock()
	if t != nil {
		st, lastErr, conn, peer = t.State()
	}
	return map[string]any{"state": st, "lastError": lastErr, "connected": conn, "peer": peer}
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
		ReadFrame: func(conn net.Conn) ([]byte, error) { return ReadPacket(conn) },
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
				c.host.Emit("gbt32960:client_status", c.Status())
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
	c.logSys("CONNECT", "已连接到 GB/T 32960 服务端 "+peer, false)
	return nil
}
func (c *Client) Stop() error {
	c.mu.Lock()
	t := c.tcp
	c.tcp = nil
	c.mu.Unlock()
	if t != nil {
		t.Stop(nil)
		c.logSys("STOP", "GB/T 32960 客户端已断开并停止", false)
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
func (c *Client) Send(cmd byte, data []byte) (map[string]any, error) {
	c.mu.RLock()
	t, cfg := c.tcp, c.cfg
	c.mu.RUnlock()
	if t == nil {
		return nil, errors.New("请先连接服务端")
	}
	tx := EncodePacket(cmd, AckCmd, cfg.VIN, data)
	tsum, tfields, _ := DescribePacket(tx)
	rx, err := t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(peer string) {
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", cmd), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
	})
	if err != nil {
		return nil, err
	}
	rsum, rfields, rerr := DescribePacket(rx)
	_, _, _, peer := t.State()
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", cmd), Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr})
	return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": rsum}, nil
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
	case "login":
		return ci.client.Send(CmdVehicleLogin, BuildLoginBody(uint16(ci.client.seq.Add(1)), ci.client.GetConfig().ICCID))
	case "logout":
		b := make([]byte, 8)
		copy(b[0:6], timeBytes(time.Now()))
		binary.BigEndian.PutUint16(b[6:8], uint16(ci.client.seq.Add(1)))
		return ci.client.Send(CmdVehicleLogout, b)
	case "heartbeat":
		return ci.client.Send(CmdHeartbeat, nil)
	case "time_sync":
		return ci.client.Send(CmdTimeSync, nil)
	case "report_realtime", "report_reissue":
		var p struct {
			Speed   float64 `json:"speed"`
			SOC     uint8   `json:"soc"`
			Voltage float64 `json:"voltage"`
			Current float64 `json:"current"`
			Odo     float64 `json:"odo"`
			Lat     float64 `json:"lat"`
			Lon     float64 `json:"lon"`
		}
		p.Speed, p.SOC, p.Voltage, p.Current, p.Odo, p.Lat, p.Lon = 60, 82, 360.5, 12.4, 1024.5, 39.9042, 116.4074
		_ = json.Unmarshal(params, &p)
		cmd := CmdRealtimeData
		if method == "report_reissue" {
			cmd = CmdReissueData
		}
		return ci.client.Send(cmd, BuildRealtimeBody(p.Speed, p.SOC, p.Voltage, p.Current, p.Odo, p.Lat, p.Lon))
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
		tsum, tfields, terr := DescribePacket(raw)
		rx, err := t.RoundTrip(raw, 3*time.Second, func(peer string) {
			ci.client.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: "RAW", Summary: tsum, RawHex: core.FormatHexBytes(raw), Fields: tfields, IsError: terr})
		})
		if err != nil {
			return nil, err
		}
		rsum, rfields, rerr := DescribePacket(rx)
		_, _, _, peer := t.State()
		ci.client.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "RAW", Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr})
		return map[string]any{"reqHex": core.FormatHexBytes(raw), "rspHex": core.FormatHexBytes(rx), "summary": rsum}, nil
	default:
		return nil, fmt.Errorf("未知 GB/T 32960 客户端指令: %s", method)
	}
}
