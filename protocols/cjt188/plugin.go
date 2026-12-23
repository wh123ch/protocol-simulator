package cjt188

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "cjt188"
	ServerConfigFileName = "cjt188-server.json"
	CtrlReadData    = 0x01
	CtrlReadAddr    = 0x03
	CtrlWriteData   = 0x04
	CtrlWriteAddr   = 0x15
	CtrlWriteOffset = 0x16

	DIReadData    uint16 = 0x901F
	DIReadAddr    uint16 = 0x810A
	DIWriteValve  uint16 = 0xA017
	DIWriteAddr   uint16 = 0xA018
	DIWriteOffset uint16 = 0xA016
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "CJ/T 188",
		Description: "户用计量仪表协议（水表/热表/气表，纯串口 默认 2400 8E1，FE 前导符、仪表类型、7B BCD 地址、DI/SER、CS 校验）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "2004 / 2018",
		DefaultPort: 0,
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
					s.logSys("ERROR", fmt.Sprintf("生成默认配置文件失败 (%s): %v", p, werr), true)
				}
			} else if err == nil {
				var cfg ServerConfig
				if lerr := core.ReadJSONFile(p, &cfg); lerr != nil {
					s.logSys("ERROR", fmt.Sprintf("加载配置文件失败，保留默认配置 (%s): %v", p, lerr), true)
				} else {
					s.ApplyConfig(cfg)
				}
			} else {
				s.logSys("ERROR", fmt.Sprintf("访问配置文件失败 (%s): %v", p, err), true)
			}
		}
		return si, nil
	}
	return &clientInstance{client: NewClient(host)}, nil
}

type Frame struct {
	MeterType byte
	Addr      string
	Ctrl      byte
	Data      []byte
	Raw       []byte
	CSValid   bool
}

func EncodeFrame(meterType byte, addr string, ctrl byte, data []byte, preamble bool) []byte {
	n := len(data)
	body := make([]byte, 13+n)
	body[0] = 0x68
	body[1] = meterType
	copy(body[2:9], core.EncodeBCDDigits(addr, 7, true))
	body[9] = ctrl
	body[10] = byte(n)
	copy(body[11:11+n], data)
	body[11+n] = core.Sum8(body[:11+n])
	body[12+n] = 0x16
	if preamble {
		return append([]byte{0xFE, 0xFE, 0xFE, 0xFE}, body...)
	}
	return body
}

func ExtractFrame(buf []byte) ([]byte, int) {
	for i := 0; i < len(buf); i++ {
		if buf[i] != 0x68 {
			continue
		}
		if i+13 > len(buf) {
			return nil, i
		}
		dlen := int(buf[i+10])
		if dlen > 200 {
			continue
		}
		total := 13 + dlen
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
	start := 0
	for start < len(raw) && raw[start] == 0xFE {
		start++
	}
	b := raw[start:]
	if len(b) < 13 || b[0] != 0x68 || b[len(b)-1] != 0x16 {
		return f, errors.New("CJ/T 188 帧定界错误")
	}
	dlen := int(b[10])
	if len(b) != 13+dlen {
		return f, fmt.Errorf("长度不匹配: L=%d 实际=%d", dlen, len(b)-13)
	}
	f.MeterType = b[1]
	f.Addr = core.DecodeBCDDigits(b[2:9], true)
	f.Ctrl = b[9]
	f.Data = append([]byte(nil), b[11:11+dlen]...)
	want := core.Sum8(b[:11+dlen])
	f.CSValid = (b[11+dlen] == want)
	if !f.CSValid {
		return f, fmt.Errorf("CS 校验失败: 收到=0x%02X 期望=0x%02X", b[11+dlen], want)
	}
	return f, nil
}

func MeterTypeName(t byte) string {
	switch t {
	case 0x10:
		return "冷水水表"
	case 0x11:
		return "热水水表"
	case 0x12:
		return "直饮水水表"
	case 0x13:
		return "中水水表"
	case 0x20:
		return "热量表(计热量)"
	case 0x21:
		return "热量表(计冷量)"
	case 0x30:
		return "燃气表"
	case 0x40:
		return "电度表"
	case 0xAA:
		return "通配仪表类型"
	default:
		return fmt.Sprintf("仪表 0x%02X", t)
	}
}

type ServerConfig struct {
	core.SerialConfig
	MeterType byte   `json:"meterType"`
	MeterAddr string `json:"meterAddr"`
	FlowValue string `json:"flowValue"` // 8-digit BCD e.g. "00012345" -> 123.45 m3
	ValveOpen bool   `json:"valveOpen"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig: core.DefaultSerialConfig(2400, 8, "E", "1", 1000),
		MeterType:    0x10,
		MeterAddr:    "00000000000001",
		FlowValue:    "00012345",
		ValveOpen:    true,
	}
}
func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 2400, 8, "E", "1", 1000)
	if c.MeterType == 0 {
		c.MeterType = 0x10
	}
	if strings.TrimSpace(c.MeterAddr) == "" {
		c.MeterAddr = "00000000000001"
	}
	if strings.TrimSpace(c.FlowValue) == "" {
		c.FlowValue = "00012345"
	}
}

type Server struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)
	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	starting   bool
	port       io.ReadWriteCloser
	sr         *core.SerialFrameReader
	stopCh     chan struct{}
	rxCnt      atomic.Uint64
	txCnt      atomic.Uint64
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{host: host, openStream: core.OpenSerial, cfg: DefaultServerConfig()}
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
	if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
		return err
	}
	s.mu.Lock()
	if s.running || s.starting {
		s.mu.Unlock()
		return errors.New("CJ/T 188 服务端已在运行")
	}
	s.starting = true
	opener := s.openStream
	s.mu.Unlock()
	port, err := opener(cfg.SerialConfig)
	if err != nil {
		s.mu.Lock()
		s.starting = false
		s.mu.Unlock()
		s.logSys("ERROR", err.Error(), true)
		return err
	}
	stopCh := make(chan struct{})
	sr := core.NewSerialFrameReader(port)
	s.mu.Lock()
	if s.running {
		s.starting = false
		s.mu.Unlock()
		sr.Close()
		_ = port.Close()
		return errors.New("CJ/T 188 服务端已在运行")
	}
	s.cfg, s.port, s.sr, s.running, s.starting, s.stopCh = cfg, port, sr, true, false, stopCh
	s.wg.Add(1)
	go s.serveLoop(port, sr, stopCh, cfg.PortName)
	s.mu.Unlock()
	s.logSys("START", fmt.Sprintf("CJ/T 188 服务端已打开串口 %s (%s)", cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
	return nil
}
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh, port, sr := s.stopCh, s.port, s.sr
	s.stopCh, s.port, s.sr = nil, nil, nil
	s.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	if sr != nil {
		sr.Close()
	}
	if port != nil {
		_ = port.Close()
	}
	s.wg.Wait()
	s.logSys("STOP", "CJ/T 188 服务端已关闭串口", false)
	return nil
}
func (s *Server) serveLoop(port io.ReadWriteCloser, sr *core.SerialFrameReader, stopCh <-chan struct{}, peer string) {
	defer s.wg.Done()
	defer sr.Close()
	for {
		raw, err := sr.ReadFrame(stopCh, 0, ExtractFrame)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.logSys("ERROR", fmt.Sprintf("串口 %s 读取异常: %v", peer, err), true)
			return
		}
		s.rxCnt.Add(1)
		sum, fields, isErr := DescribeFrame(raw)
		f, derr := DecodeFrame(raw)
		fc := fmt.Sprintf("0x%02X", f.Ctrl)
		if derr != nil {
			fc = DecodeErrFC(raw)
		}
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fc, Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
		if derr != nil {
			continue
		}
		rsp := s.handleFrame(f)
		if len(rsp) == 0 {
			continue
		}
		if _, werr := port.Write(rsp); werr != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.logSys("ERROR", fmt.Sprintf("串口 %s 写入应答失败: %v", peer, werr), true)
			return
		}
		s.txCnt.Add(1)
		rsum, rfields, rerr := DescribeFrame(rsp)
		rf, _ := DecodeFrame(rsp)
		s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", rf.Ctrl), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
	}
}
func (s *Server) handleFrame(f Frame) []byte {
	s.mu.Lock()
	dirty := false
	defer func() {
		s.mu.Unlock()
		if dirty {
			s.emitData()
		}
	}()
	// Enforce MeterType match (or wildcard 0xAA).
	if f.MeterType != s.cfg.MeterType && f.MeterType != 0xAA {
		return nil
	}
	addrNorm := core.DecodeBCDDigits(core.EncodeBCDDigits(s.cfg.MeterAddr, 7, false), false)
	isWild := f.Addr == "AAAAAAAAAAAAAA"
	// Restrict AA..AA wildcard strictly to ReadAddr (0x03) and WriteAddr (0x15).
	if isWild {
		if f.Ctrl != CtrlReadAddr && f.Ctrl != CtrlWriteAddr {
			return nil
		}
	} else if f.Addr != addrNorm {
		return nil
	}
	st0 := byte(0x00)
	if !s.cfg.ValveOpen {
		st0 = 0x01 // valve closed
	}
	ser := byte(0)
	if len(f.Data) >= 3 {
		ser = f.Data[2]
	}
	switch f.Ctrl {
	case CtrlReadAddr:
		if len(f.Data) >= 2 && (f.Data[0] != 0x81 || f.Data[1] != 0x0A) {
			return EncodeFrame(s.cfg.MeterType, addrNorm, 0xC3, []byte{ser, st0, 0x04}, true)
		}
		return EncodeFrame(s.cfg.MeterType, addrNorm, 0x83, []byte{0x81, 0x0A, ser}, true)
	case CtrlReadData:
		if len(f.Data) < 3 || f.Data[0] != 0x90 || f.Data[1] != 0x1F {
			return EncodeFrame(s.cfg.MeterType, addrNorm, 0xC1, []byte{ser, st0, 0x02}, true)
		}
		// Standard 90 1F response: DI0 DI1 SER + 4B BCD flow + unit(0x2C=m3) + 4B settle flow + unit + 7B time(YYYYMMDDhhmmss) + 2B ST
		out := []byte{0x90, 0x1F, ser}
		flow := core.EncodeBCDDigits(s.cfg.FlowValue, 4, true)
		out = append(out, flow...)
		out = append(out, 0x2C) // m3
		out = append(out, flow...)
		out = append(out, 0x2C)
		now := time.Now()
		out = append(out, core.EncodeBCDDigits(fmt.Sprintf("%04d%02d%02d%02d%02d%02d", now.Year(), int(now.Month()), now.Day(), now.Hour(), now.Minute(), now.Second()), 7, false)...)
		out = append(out, st0, 0x00)
		return EncodeFrame(s.cfg.MeterType, addrNorm, 0x81, out, true)
	case CtrlWriteData:
		if len(f.Data) < 4 || f.Data[0] != 0xA0 || f.Data[1] != 0x17 {
			return EncodeFrame(s.cfg.MeterType, addrNorm, 0xC4, []byte{ser, st0, 0x02}, true)
		}
		switch f.Data[3] {
		case 0x55:
			s.cfg.ValveOpen = true
			dirty = true
			st0 = 0x00
		case 0x99:
			s.cfg.ValveOpen = false
			dirty = true
			st0 = 0x01
		default:
			return EncodeFrame(s.cfg.MeterType, addrNorm, 0xC4, []byte{ser, st0, 0x01}, true)
		}
		return EncodeFrame(s.cfg.MeterType, addrNorm, 0x84, []byte{0xA0, 0x17, ser, st0, 0x00}, true)
	case CtrlWriteAddr:
		if len(f.Data) != 10 || f.Data[0] != 0xA0 || f.Data[1] != 0x18 {
			return EncodeFrame(s.cfg.MeterType, addrNorm, 0xD5, []byte{ser, st0, 0x01}, true)
		}
		newAddr := core.DecodeBCDDigits(f.Data[3:10], true)
		if newAddr == "AAAAAAAAAAAAAA" {
			return EncodeFrame(s.cfg.MeterType, addrNorm, 0xD5, []byte{ser, st0, 0x01}, true)
		}
		s.cfg.MeterAddr = newAddr
		dirty = true
		return EncodeFrame(s.cfg.MeterType, s.cfg.MeterAddr, 0x95, []byte{0xA0, 0x18, ser}, true)
	case CtrlWriteOffset:
		if len(f.Data) != 7 || f.Data[0] != 0xA0 || f.Data[1] != 0x16 {
			return EncodeFrame(s.cfg.MeterType, addrNorm, 0xD6, []byte{ser, st0, 0x01}, true)
		}
		s.cfg.FlowValue = core.DecodeBCDDigits(f.Data[3:7], true)
		dirty = true
		return EncodeFrame(s.cfg.MeterType, addrNorm, 0x96, []byte{0xA0, 0x16, ser, st0, 0x00}, true)
	default:
		return EncodeFrame(s.cfg.MeterType, addrNorm, f.Ctrl|0xC0, []byte{ser, st0, 0x01}, true)
	}
}
func (s *Server) Stats() map[string]any {
	return map[string]any{"totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load()}
}
func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("cjt188:data", map[string]any{"config": s.GetConfig(), "stats": s.Stats()})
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
	cfgMu   sync.RWMutex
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
	si.cfgMu.RLock()
	p := si.cfgPath
	si.cfgMu.RUnlock()
	if p != "" {
		if err := core.WriteJSONFileAtomic(p, si.server.GetConfig()); err != nil {
			si.server.logSys("ERROR", fmt.Sprintf("保存配置文件失败 (%s): %v", p, err), true)
		}
	}
	return nil
}
func (si *serverInstance) Stop() error { return si.server.Stop() }
func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		si.cfgMu.RLock()
		cp, dp := si.cfgPath, si.defPath
		si.cfgMu.RUnlock()
		return map[string]any{"config": si.server.GetConfig(), "configPath": cp, "defaultConfigPath": dp, "stats": si.server.Stats()}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.cfgMu.RLock()
		p := si.cfgPath
		si.cfgMu.RUnlock()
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
			si.server.ApplyConfig(*p.Config)
		}
		si.cfgMu.RLock()
		t := si.cfgPath
		si.cfgMu.RUnlock()
		if p.Path != "" {
			t = p.Path
		}
		if err := core.WriteJSONFileAtomic(t, si.server.GetConfig()); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.cfgPath = t
		si.cfgMu.Unlock()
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
		si.cfgMu.RLock()
		t := si.cfgPath
		si.cfgMu.RUnlock()
		if p.Path != "" {
			t = p.Path
		}
		var cfg ServerConfig
		if err := core.ReadJSONFile(t, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.cfgMu.Lock()
		si.cfgPath = t
		si.cfgMu.Unlock()
		return si.Invoke("get_snapshot", nil)
	case "reset_config_path":
		si.cfgMu.RLock()
		dp := si.defPath
		si.cfgMu.RUnlock()
		if dp == "" {
			return nil, errors.New("当前环境未设置默认配置文件路径")
		}
		def := DefaultServerConfig()
		if err := core.WriteJSONFileAtomic(dp, def); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(def)
		si.cfgMu.Lock()
		si.cfgPath = dp
		si.cfgMu.Unlock()
		return si.Invoke("get_snapshot", nil)
	default:
		return nil, fmt.Errorf("未知 CJ/T 188 服务端指令: %s", method)
	}
}

type ClientConfig struct {
	core.SerialConfig
	MeterType byte   `json:"meterType"`
	MeterAddr string `json:"meterAddr"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{SerialConfig: core.DefaultSerialConfig(2400, 8, "E", "1", 1000), MeterType: 0x10, MeterAddr: "00000000000001"}
}
func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 2400, 8, "E", "1", 1000)
	if c.MeterType == 0 {
		c.MeterType = 0x10
	}
	if strings.TrimSpace(c.MeterAddr) == "" {
		c.MeterAddr = "00000000000001"
	}
}

type Client struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)
	mu         sync.RWMutex
	ioMu       sync.Mutex
	cfg        ClientConfig
	running    bool
	starting   bool
	lastError  string
	port       io.ReadWriteCloser
	sr         *core.SerialFrameReader
	stopCh     chan struct{}
	ser        atomic.Uint32
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, openStream: core.OpenSerial, cfg: DefaultClientConfig()}
}
func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	st := core.ConnStateStopped
	if c.running {
		st = core.ConnStateConnected
	}
	return map[string]any{"state": st, "connected": c.running, "portName": c.cfg.PortName, "lineSpec": core.FormatSerialSummary(c.cfg.SerialConfig), "lastError": c.lastError}
}
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
		return err
	}
	c.mu.Lock()
	if c.running || c.starting {
		c.mu.Unlock()
		return errors.New("CJ/T 188 客户端已打开串口")
	}
	c.starting = true
	opener := c.openStream
	c.mu.Unlock()
	port, err := opener(cfg.SerialConfig)
	if err != nil {
		c.mu.Lock()
		c.starting = false
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", err.Error(), true)
		if c.host != nil {
			c.host.Emit("cjt188:client_status", c.Status())
		}
		return err
	}
	sr := core.NewSerialFrameReader(port)
	c.mu.Lock()
	if c.running {
		c.starting = false
		c.mu.Unlock()
		sr.Close()
		_ = port.Close()
		return errors.New("CJ/T 188 客户端已打开串口")
	}
	c.cfg, c.port, c.sr, c.running, c.starting, c.lastError, c.stopCh = cfg, port, sr, true, false, "", make(chan struct{})
	c.mu.Unlock()
	c.logSys("START", fmt.Sprintf("CJ/T 188 客户端已打开串口 %s (%s)", cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
	if c.host != nil {
		c.host.Emit("cjt188:client_status", c.Status())
	}
	return nil
}
func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	port, sr, stopCh := c.port, c.sr, c.stopCh
	c.port, c.sr, c.stopCh = nil, nil, nil
	c.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	if sr != nil {
		sr.Close()
	}
	if port != nil {
		_ = port.Close()
	}
	c.logSys("STOP", "CJ/T 188 客户端已关闭串口", false)
	if c.host != nil {
		c.host.Emit("cjt188:client_status", c.Status())
	}
	return nil
}
func (c *Client) setLastError(msg string) {
	c.mu.Lock()
	c.lastError = msg
	c.mu.Unlock()
	if c.host != nil {
		c.host.Emit("cjt188:client_status", c.Status())
	}
}
func (c *Client) Exchange(meterType byte, addr string, ctrl byte, data []byte) (map[string]any, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	port, sr, stopCh, cfg := c.port, c.sr, c.stopCh, c.cfg
	c.mu.RUnlock()
	if port == nil || sr == nil {
		return nil, errors.New("请先打开串口")
	}
	reqAddrNorm := core.DecodeBCDDigits(core.EncodeBCDDigits(addr, 7, false), false)
	tx := EncodeFrame(meterType, reqAddrNorm, ctrl, data, true)
	tsum, tfields, _ := DescribeFrame(tx)
	if _, err := port.Write(tx); err != nil {
		c.setLastError(err.Error())
		c.logSys("ERROR", fmt.Sprintf("串口 %s 写入失败: %v", cfg.PortName, err), true)
		return nil, err
	}
	c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: cfg.PortName, FC: fmt.Sprintf("0x%02X", ctrl), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
	rx, err := sr.ReadFrame(stopCh, time.Duration(cfg.TimeoutMs)*time.Millisecond, ExtractFrame)
	if err != nil {
		c.setLastError(err.Error())
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	fc := fmt.Sprintf("0x%02X", rf.Ctrl)
	if derr != nil {
		fc = DecodeErrFC(rx)
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: cfg.PortName, FC: fc, Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(derr.Error())
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": rsum, "isException": false}, derr
	}
	// Verify meter type, address, control code, and SER.
	if meterType != 0xAA && rf.MeterType != meterType {
		mErr := fmt.Errorf("应答仪表类型不匹配: 期望=0x%02X 实际=0x%02X", meterType, rf.MeterType)
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: cfg.PortName, FC: "TYPEERR", Summary: mErr.Error(), RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(mErr.Error())
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": mErr.Error()}, mErr
	}
	if ctrl != CtrlReadAddr && ctrl != CtrlWriteAddr && reqAddrNorm != "AAAAAAAAAAAAAA" && rf.Addr != reqAddrNorm {
		aErr := fmt.Errorf("应答表地址不匹配: 期望=%s 实际=%s", reqAddrNorm, rf.Addr)
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: cfg.PortName, FC: "ADDRERR", Summary: aErr.Error(), RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(aErr.Error())
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": aErr.Error()}, aErr
	}
	if (rf.Ctrl&0x80) == 0 || (rf.Ctrl&0x3F) != (ctrl&0x3F) {
		cErr := fmt.Errorf("应答控制码不匹配: 期望=0x%02X/0x%02X 实际=0x%02X", (ctrl&0x3F)|0x80, (ctrl&0x3F)|0xC0, rf.Ctrl)
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: cfg.PortName, FC: "CTRLERR", Summary: cErr.Error(), RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(cErr.Error())
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": cErr.Error()}, cErr
	}
	isExc := (rf.Ctrl & 0x40) != 0
	if len(data) >= 3 {
		reqSER := data[2]
		var rspSER byte
		hasSER := false
		if isExc && len(rf.Data) >= 1 {
			rspSER, hasSER = rf.Data[0], true
		} else if !isExc && len(rf.Data) >= 3 {
			rspSER, hasSER = rf.Data[2], true
		}
		if hasSER && rspSER != reqSER {
			sErr := fmt.Errorf("应答序列号 SER 不匹配: 期望=0x%02X 实际=0x%02X", reqSER, rspSER)
			c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: cfg.PortName, FC: "SERERR", Summary: sErr.Error(), RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
			c.setLastError(sErr.Error())
			return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": sErr.Error()}, sErr
		}
	}
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: cfg.PortName, FC: fc, Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || isExc})
	res := map[string]any{
		"reqHex":      core.FormatHexBytes(tx),
		"rspHex":      core.FormatHexBytes(rx),
		"summary":     rsum,
		"ctrl":        fc,
		"addr":        rf.Addr,
		"isException": isExc,
	}
	if isExc {
		c.setLastError(rsum)
		return res, nil
	}
	c.setLastError("")
	val := ""
	if rf.Ctrl == 0x81 && len(rf.Data) >= 7 {
		val = core.DecodeBCDDigits(rf.Data[3:7], true)
	} else if rf.Ctrl == 0x83 {
		val = rf.Addr
	}
	res["value"] = val
	return res, nil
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
	cfg := ci.client.GetConfig()
	ser := byte(ci.client.ser.Add(1))
	switch method {
	case "get_snapshot":
		return map[string]any{"config": cfg, "status": ci.client.Status()}, nil
	case "read_data":
		return ci.client.Exchange(cfg.MeterType, cfg.MeterAddr, CtrlReadData, []byte{0x90, 0x1F, ser})
	case "read_addr":
		return ci.client.Exchange(0xAA, "AAAAAAAAAAAAAA", CtrlReadAddr, []byte{0x81, 0x0A, ser})
	case "valve_ctrl":
		var p struct {
			Open bool `json:"open"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		val := byte(0x99)
		if p.Open {
			val = 0x55
		}
		return ci.client.Exchange(cfg.MeterType, cfg.MeterAddr, CtrlWriteData, []byte{0xA0, 0x17, ser, val})
	case "write_offset":
		var p struct {
			FlowValue string `json:"flowValue"`
		}
		p.FlowValue = "00010000"
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		data := append([]byte{0xA0, 0x16, ser}, core.EncodeBCDDigits(p.FlowValue, 4, true)...)
		return ci.client.Exchange(cfg.MeterType, cfg.MeterAddr, CtrlWriteOffset, data)
	default:
		return nil, fmt.Errorf("未知 CJ/T 188 客户端指令: %s", method)
	}
}
