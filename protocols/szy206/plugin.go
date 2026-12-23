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

// AFN constants aligned with SZY 206-2016 / SL/T 427-2021.
const (
	AFNLinkTest byte = 0x02 // 链路检测
	AFNSetAddr  byte = 0x10 // 设置终端地址
	AFNSetClock byte = 0x11 // 设置时钟
	AFNSetMode  byte = 0x12 // 设置工作方式
	AFNReadRT   byte = 0xB0 // 查询实时数据
	AFNReadHist byte = 0xB1 // 查询固态/历史数据
	AFNAutoRep  byte = 0xC0 // 自报实时数据
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "SZY 206-2016",
		Description: "水资源监测数据传输规约 / SL/T 427-2021（TCP / UDP 双模、0x68 L 0x68 帧、CRC8 0xE5、BCD 流量/水量/水位/电压）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "SL/T 427-2021",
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
				if werr := core.WriteJSONFileAtomic(p, s.GetConfig()); werr != nil {
					s.logSys("ERROR", "创建默认配置失败: "+werr.Error(), true)
				}
			} else if err == nil {
				var cfg ServerConfig
				if rerr := core.ReadJSONFile(p, &cfg); rerr != nil {
					s.logSys("ERROR", "读取配置文件失败: "+rerr.Error(), true)
				} else {
					s.ApplyConfig(cfg)
				}
			} else {
				s.logSys("ERROR", "访问配置文件失败: "+err.Error(), true)
			}
		}
		return si, nil
	}
	return &clientInstance{client: NewClient(host)}, nil
}

type Frame struct {
	Ctrl     byte
	Dir      bool
	HasDIV   bool
	DIVS     byte
	FCB      byte
	LinkFC   byte
	Region   string
	Station  uint16
	AFN      byte
	Data     []byte
	Raw      []byte
	CRCValid bool
}

func normRegion(r string) string {
	return core.DecodeBCDDigits(core.EncodeBCDDigits(strings.TrimSpace(r), 3, false), false)
}

func EncodeFrameChecked(ctrl byte, region string, station uint16, afn byte, data []byte) ([]byte, error) {
	return EncodeFrameCheckedEx(ctrl, 0, region, station, afn, data)
}

func EncodeFrameCheckedEx(ctrl, divs byte, region string, station uint16, afn byte, data []byte) ([]byte, error) {
	hasDIV := (ctrl & 0x40) != 0
	extra := 0
	if hasDIV {
		extra = 1
	}
	bodyLen := 1 + extra + 5 + 1 + len(data)
	if bodyLen > 255 {
		return nil, fmt.Errorf("SZY 206 帧用户数据区超长: %dB (最大 255B)", bodyLen)
	}
	body := make([]byte, 0, bodyLen)
	body = append(body, ctrl)
	if hasDIV {
		body = append(body, divs)
	}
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
	return out, nil
}

// EncodeFrame returns nil if the body exceeds 255 bytes; prefer EncodeFrameChecked for error handling.
func EncodeFrame(ctrl byte, region string, station uint16, afn byte, data []byte) []byte {
	b, err := EncodeFrameChecked(ctrl, region, station, afn, data)
	if err != nil {
		return nil
	}
	return b
}

func DecodeFrame(raw []byte) (Frame, error) {
	f := Frame{Raw: raw}
	if len(raw) < 12 || raw[0] != 0x68 || raw[2] != 0x68 || raw[len(raw)-1] != 0x16 {
		return f, errors.New("SZY 206 帧定界错误")
	}
	L := int(raw[1])
	if L < 7 || L > 255 {
		return f, fmt.Errorf("非法 SZY 206 长度 L=%d (允许 7~255)", L)
	}
	if len(raw) != 5+L {
		return f, fmt.Errorf("长度不匹配: L=%d 实际=%d", L, len(raw)-5)
	}
	body := raw[3 : 3+L]
	f.Ctrl = body[0]
	f.Dir = (f.Ctrl & 0x80) != 0
	f.HasDIV = (f.Ctrl & 0x40) != 0
	f.FCB = (f.Ctrl >> 4) & 0x03
	f.LinkFC = f.Ctrl & 0x0F
	off := 1
	if f.HasDIV {
		if len(body) < 8 {
			return f, errors.New("DIV=1 分帧报文长度不足(至少 8B)")
		}
		f.DIVS = body[1]
		off = 2
	}
	f.Region = core.DecodeBCDDigits(body[off:off+3], false)
	f.Station = binary.LittleEndian.Uint16(body[off+3 : off+5])
	f.AFN = body[off+5]
	f.Data = append([]byte(nil), body[off+6:]...)
	want := core.CRC8E5(body)
	f.CRCValid = (raw[3+L] == want)
	if !f.CRCValid {
		return f, fmt.Errorf("CRC8(0xE5) 校验失败: 收到=0x%02X 期望=0x%02X", raw[3+L], want)
	}
	return f, nil
}

func ReadFrameTCP(r io.Reader) ([]byte, error) {
	var h [3]byte
	have := 0
	for {
		if have < 1 {
			if _, err := io.ReadFull(r, h[0:1]); err != nil {
				return nil, err
			}
			have = 1
		}
		if h[0] != 0x68 {
			copy(h[:], h[1:have])
			have--
			continue
		}
		if have < 3 {
			if _, err := io.ReadFull(r, h[have:3]); err != nil {
				return nil, err
			}
			have = 3
		}
		if h[2] == 0x68 && h[1] >= 7 {
			L := int(h[1])
			rest := make([]byte, L+2)
			if _, err := io.ReadFull(r, rest); err != nil {
				return nil, err
			}
			return append(h[:], rest...), nil
		}
		// Slide 1 byte instead of discarding h[1:3].
		copy(h[:], h[1:3])
		have = 2
	}
}

func AFNName(afn byte) string {
	switch afn {
	case AFNLinkTest:
		return "链路检测"
	case AFNSetAddr:
		return "设置终端地址"
	case AFNSetClock:
		return "设置时钟"
	case AFNSetMode:
		return "设置工作方式"
	case AFNReadRT:
		return "查询实时数据"
	case AFNReadHist:
		return "查询固态/历史数据"
	case AFNAutoRep:
		return "自报实时数据"
	default:
		return fmt.Sprintf("AFN 0x%02X", afn)
	}
}

func frameFC(raw []byte, f Frame, derr error) string {
	if derr != nil && (len(raw) < 12 || raw[0] != 0x68 || raw[2] != 0x68) {
		return "ERR"
	}
	return fmt.Sprintf("AFN=0x%02X", f.AFN)
}

func buildTelemetryPayload(cfg ServerConfig) []byte {
	out := make([]byte, 0, 20)
	out = append(out, encodeFlowBCD(cfg.FlowRate)...)
	out = append(out, encodeTotalWaterBCD(cfg.TotalWater)...)
	out = append(out, encodeLevelBCD(cfg.WaterLevel)...)
	out = append(out, encodeVoltageBCD(cfg.Voltage)...)
	// 2B alarm flags + 2B terminal status (low 2 bits = work mode)
	out = append(out, 0x00, 0x00, cfg.WorkMode&0x03, 0x00)
	return out
}

type ServerConfig struct {
	Host       string  `json:"host"`
	Port       int     `json:"port"`
	Transport  string  `json:"transport"` // "tcp" | "udp"
	Region     string  `json:"region"`
	Station    uint16  `json:"station"`
	WorkMode   byte    `json:"workMode"`   // 0..3
	FlowRate   float64 `json:"flowRate"`   // m3/h
	TotalWater float64 `json:"totalWater"` // m3
	WaterLevel float64 `json:"waterLevel"` // m
	Voltage    float64 `json:"voltage"`    // V
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host: "0.0.0.0", Port: DefaultPort, Transport: "tcp",
		Region: "110100", Station: 1, WorkMode: 1,
		FlowRate: 45.6, TotalWater: 12345.0, WaterLevel: 3.45, Voltage: 12.5,
	}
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
	} else {
		c.Region = normRegion(c.Region)
	}
	if c.WorkMode > 3 {
		c.WorkMode = 1
	}
}
func (c *ServerConfig) validate() error {
	if c.Station == 0 {
		return errors.New("测站地址不能为 0 (0000H 为无效地址)")
	}
	return nil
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
	if cfg.Station == 0 {
		cfg.Station = 1
	}
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.emitData()
}
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	if err := cfg.validate(); err != nil {
		s.logSys("ERROR", err.Error(), true)
		return err
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("SZY 206 服务端已在运行")
	}
	s.mu.Unlock()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if cfg.Transport == "udp" {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			s.logSys("ERROR", fmt.Sprintf("UDP 监听 %s 失败: %v", addr, err), true)
			return err
		}
		s.mu.Lock()
		if s.running {
			s.mu.Unlock()
			_ = pc.Close()
			return errors.New("SZY 206 服务端已在运行")
		}
		s.cfg, s.pc, s.stopCh, s.running = cfg, pc, make(chan struct{}), true
		s.wg.Add(1)
		go s.serveUDP(pc)
		s.mu.Unlock()
		s.logSys("START", "SZY 206-2016 服务端启动，监听 UDP "+pc.LocalAddr().String(), false)
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf("TCP 监听 %s 失败: %v", addr, err), true)
		return err
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		_ = ln.Close()
		return errors.New("SZY 206 服务端已在运行")
	}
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
			rf, derr := DecodeFrame(rsp)
			s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: frameFC(rsp, rf, derr), Summary: rsum, RawHex: redactRawHex(rsp), Fields: rfields, IsError: rerr || derr != nil})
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
				rf, derr := DecodeFrame(rsp)
				s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: addr.String(), FC: frameFC(rsp, rf, derr), Summary: rsum, RawHex: redactRawHex(rsp), Fields: rfields, IsError: rerr || derr != nil})
			}
		}
	}
}
func (s *Server) handleRaw(raw []byte, peer string) []byte {
	s.rxCnt.Add(1)
	sum, fields, isErr := DescribeFrame(raw)
	f, derr := DecodeFrame(raw)
	fcLabel := frameFC(raw, f, derr)
	if derr != nil {
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum, RawHex: redactRawHex(raw), Fields: fields, IsError: true})
		return nil
	}
	cfg := s.GetConfig()
	if f.Station == 0 {
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum + " (无效测站地址0000H已忽略)", RawHex: redactRawHex(raw), Fields: fields, IsError: true})
		return nil
	}
	isBroadcast := f.Station == 0xFFFF
	addrMatch := strings.EqualFold(f.Region, normRegion(cfg.Region)) && (f.Station == cfg.Station || isBroadcast)
	if !addrMatch {
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum + " (地址不匹配已忽略)", RawHex: redactRawHex(raw), Fields: fields, IsError: false})
		return nil
	}
	if f.AFN == AFNSetMode && len(f.Data) >= 1 && f.Data[0] <= 3 {
		s.mu.Lock()
		s.cfg.WorkMode = f.Data[0]
		cfg = s.cfg
		s.mu.Unlock()
		s.emitData()
	}
	note := ""
	if isBroadcast {
		note = " (广播报文已处理，按规范不应答)"
	}
	s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum + note, RawHex: redactRawHex(raw), Fields: fields, IsError: isErr})
	if isBroadcast {
		return nil
	}

	var rspCtrl byte
	var rspData []byte
	switch f.AFN {
	case AFNAutoRep:
		// Client sends DIR=1 self-report -> server confirms with DIR=0 (0x32), 1B work mode + 7B Tp.
		rspCtrl = 0x32
		rspData = append([]byte{cfg.WorkMode & 0x03}, encodeTp7(time.Now(), 0)...)
	case AFNReadRT, AFNReadHist:
		// Client sends DIR=0 query -> server replies DIR=1 (0xB2) with BCD telemetry + 4B alarm/status.
		rspCtrl = 0xB2
		rspData = buildTelemetryPayload(cfg)
	case AFNLinkTest:
		rspCtrl = 0x32
		rspData = []byte{0x00}
	default:
		// Setting confirmations (0x10..0x12) etc.
		rspCtrl = 0xB2
		rspData = []byte{0x00}
	}
	s.emitData()
	rsp, err := EncodeFrameChecked(rspCtrl, cfg.Region, cfg.Station, f.AFN, rspData)
	if err != nil {
		s.logSys("ERROR", err.Error(), true)
		return nil
	}
	return rsp
}
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	ac := len(s.conns)
	wm := s.cfg.WorkMode
	s.mu.RUnlock()
	return map[string]any{"activeConns": ac, "totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load(), "workMode": wm}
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
	mu      sync.Mutex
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
	p := si.cfgPath
	si.mu.Unlock()
	if p != "" {
		if err := core.WriteJSONFileAtomic(p, si.server.GetConfig()); err != nil {
			si.server.logSys("ERROR", "保存配置文件失败: "+err.Error(), true)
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
		return map[string]any{"config": si.server.GetConfig(), "configPath": cp, "defaultConfigPath": dp, "stats": si.server.Stats()}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		if err := cfg.validate(); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.mu.Lock()
		p := si.cfgPath
		si.mu.Unlock()
		if p != "" {
			if err := core.WriteJSONFileAtomic(p, si.server.GetConfig()); err != nil {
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
			if err := p.Config.validate(); err != nil {
				return nil, err
			}
			si.server.ApplyConfig(*p.Config)
		}
		si.mu.Lock()
		t := si.cfgPath
		if p.Path != "" {
			t = p.Path
		}
		si.mu.Unlock()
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
		if p.Path != "" {
			t = p.Path
		}
		si.mu.Unlock()
		var cfg ServerConfig
		if err := core.ReadJSONFile(t, &cfg); err != nil {
			return nil, err
		}
		if err := cfg.validate(); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.mu.Lock()
		si.cfgPath = t
		si.mu.Unlock()
		return si.Invoke("get_snapshot", nil)
	case "reset_config_path":
		def := DefaultServerConfig()
		si.mu.Lock()
		dp := si.defPath
		si.mu.Unlock()
		if dp != "" {
			if err := core.WriteJSONFileAtomic(dp, def); err != nil {
				return nil, err
			}
		}
		si.server.ApplyConfig(def)
		si.mu.Lock()
		si.cfgPath = dp
		si.mu.Unlock()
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
	} else {
		c.Region = normRegion(c.Region)
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 3000
	}
}
func (c *ClientConfig) validate() error {
	if c.Station == 0 {
		return errors.New("测站地址不能为 0 (0000H 为无效地址)")
	}
	return nil
}

type Client struct {
	host    core.Host
	mu      sync.RWMutex
	ioMu    sync.Mutex
	cfg     ClientConfig
	lastErr string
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
	cfg, t, uc, le := c.cfg, c.tcp, c.udpConn, c.lastErr
	c.mu.RUnlock()
	if cfg.Transport == "udp" {
		st := core.ConnStateStopped
		if uc != nil {
			st = core.ConnStateConnected
		}
		return map[string]any{"state": st, "lastError": le, "connected": uc != nil, "transport": "udp"}
	}
	st, lastErr, conn, peer := core.ConnStateStopped, le, false, ""
	if t != nil {
		st, lastErr, conn, peer = t.State()
	}
	return map[string]any{"state": st, "lastError": lastErr, "connected": conn, "transport": "tcp", "peer": peer}
}
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	if err := cfg.validate(); err != nil {
		c.setLastErr(err.Error())
		c.logSys("ERROR", err.Error(), true)
		return err
	}
	c.mu.Lock()
	if c.tcp != nil || c.udpConn != nil {
		c.mu.Unlock()
		return errors.New("SZY 206 客户端已在运行，请先停止")
	}
	c.cfg = cfg
	c.lastErr = ""
	c.mu.Unlock()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if cfg.Transport == "udp" {
		uc, err := net.Dial("udp", addr)
		if err != nil {
			c.setLastErr(err.Error())
			c.logSys("ERROR", fmt.Sprintf("UDP 连接 %s 失败: %v", addr, err), true)
			return err
		}
		c.mu.Lock()
		if c.tcp != nil || c.udpConn != nil {
			c.mu.Unlock()
			_ = uc.Close()
			return errors.New("SZY 206 客户端已在运行，请先停止")
		}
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
				c.setLastErr("")
				c.logSys("RECONNECT", "已自动重连到服务端 "+peer, false)
			} else {
				c.setLastErr(err.Error())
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
		c.mu.Lock()
		if c.tcp == cli {
			c.tcp = nil
		}
		c.lastErr = err.Error()
		c.mu.Unlock()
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

func defaultClientData(afn byte) (byte, []byte) {
	now := time.Now()
	switch afn {
	case AFNAutoRep:
		// Terminal-initiated self-report: DIR=1 (0xB2) + BCD telemetry + 7B Tp
		d := append(buildTelemetryPayload(DefaultServerConfig()), encodeTp7(now, 0)...)
		return 0xB2, d
	case AFNLinkTest:
		return 0xB2, []byte{0x00}
	case AFNSetAddr:
		d := []byte{0x01, 0x00, 0x12, 0x34} // addr + PW(redacted in logs)
		return 0x32, append(d, encodeTp7(now, 0)...)
	case AFNSetClock:
		d := append(encodeTp7(now, 0)[:6], 0x12, 0x34) // clock + PW
		return 0x32, append(d, encodeTp7(now, 0)...)
	case AFNSetMode:
		d := []byte{0x01, 0x12, 0x34} // mode=01H + PW
		return 0x32, append(d, encodeTp7(now, 0)...)
	default:
		// Downlink query (0xB0, 0xB1, ...)
		return 0x32, []byte{0x00}
	}
}

func (c *Client) SendAFN(afn byte, data []byte) (map[string]any, error) {
	c.mu.RLock()
	cfg, t, uc := c.cfg, c.tcp, c.udpConn
	c.mu.RUnlock()
	ctrl, defData := defaultClientData(afn)
	if len(data) == 0 {
		data = defData
	}
	tx, err := EncodeFrameChecked(ctrl, cfg.Region, cfg.Station, afn, data)
	if err != nil {
		c.setLastErr(err.Error())
		return nil, err
	}
	tsum, tfields, _ := DescribeFrame(tx)
	txHexRedacted := redactRawHex(tx)
	var rx []byte
	var peer string
	if cfg.Transport == "udp" {
		c.ioMu.Lock()
		defer c.ioMu.Unlock()
		if uc == nil {
			return nil, errors.New("请先启动 UDP 客户端")
		}
		peer = uc.RemoteAddr().String()
		if _, err = uc.Write(tx); err != nil {
			c.setLastErr(err.Error())
			c.logSys("ERROR", "UDP 发送失败: "+err.Error(), true)
			return nil, err
		}
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("AFN=0x%02X", afn), Summary: tsum, RawHex: txHexRedacted, Fields: tfields})
		_ = uc.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
		buf := make([]byte, 2048)
		n, rerr := uc.Read(buf)
		if rerr != nil {
			c.setLastErr(rerr.Error())
			return nil, rerr
		}
		rx = buf[:n]
	} else {
		if t == nil {
			return nil, errors.New("请先连接服务端")
		}
		rx, err = t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(p string) {
			c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: p, FC: fmt.Sprintf("AFN=0x%02X", afn), Summary: tsum, RawHex: txHexRedacted, Fields: tfields})
		})
		_, _, _, peer = t.State()
	}
	if err != nil {
		c.setLastErr(err.Error())
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	fcLabel := frameFC(rx, rf, derr)
	var verr error
	if derr != nil {
		verr = derr
	} else {
		switch {
		case !strings.EqualFold(rf.Region, normRegion(cfg.Region)):
			verr = fmt.Errorf("应答行政区划不匹配: 收到=%s 期望=%s", rf.Region, normRegion(cfg.Region))
		case rf.Station != cfg.Station:
			verr = fmt.Errorf("应答测站地址不匹配: 收到=%d 期望=%d", rf.Station, cfg.Station)
		case rf.AFN != afn:
			verr = fmt.Errorf("应答功能码 AFN 不匹配: 收到=0x%02X 期望=0x%02X", rf.AFN, afn)
		}
	}
	if verr != nil {
		rsum += " (" + verr.Error() + ")"
		c.setLastErr(verr.Error())
	} else {
		c.setLastErr("")
	}
	rxHexRedacted := redactRawHex(rx)
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: rsum, RawHex: rxHexRedacted, Fields: rfields, IsError: rerr || verr != nil})
	return map[string]any{"reqHex": txHexRedacted, "rspHex": rxHexRedacted, "summary": rsum}, verr
}
func (c *Client) setLastErr(s string) {
	c.mu.Lock()
	c.lastErr = s
	c.mu.Unlock()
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
		if err := ci.client.Reconnect(); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, err
		}
		return map[string]any{"ok": true}, nil
	case "send_afn":
		var p struct {
			AFN byte `json:"afn"`
		}
		p.AFN = AFNReadRT
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, fmt.Errorf("参数解析失败: %w", err)
			}
		}
		return ci.client.SendAFN(p.AFN, nil)
	default:
		return nil, fmt.Errorf("未知 SZY 206 客户端指令: %s", method)
	}
}
