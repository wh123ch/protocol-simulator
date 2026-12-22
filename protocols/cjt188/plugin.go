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
	CtrlReadData         = 0x01
	CtrlReadAddr         = 0x03
	CtrlWriteData        = 0x04
	CtrlWriteAddr        = 0x15
	CtrlWriteOffset      = 0x16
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
	case 0x20:
		return "热量表(计热量)"
	case 0x30:
		return "燃气表"
	case 0x40:
		return "电度表"
	default:
		return fmt.Sprintf("仪表 0x%02X", t)
	}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if f.Addr == "" {
		m := "CJ/T 188 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		return m, []core.FieldDetail{{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: m}}, true
	}
	sum := fmt.Sprintf("T=0x%02X(%s) C=0x%02X 表号=%s", f.MeterType, MeterTypeName(f.MeterType), f.Ctrl, f.Addr)
	fields := []core.FieldDetail{
		{Name: "帧起始符", Raw: "68", Value: "CJ/T 188"},
		{Name: "仪表类型", Raw: fmt.Sprintf("%02X", f.MeterType), Value: MeterTypeName(f.MeterType)},
		{Name: "表地址(7B BCD)", Raw: f.Addr, Value: f.Addr},
		{Name: "控制码", Raw: fmt.Sprintf("%02X", f.Ctrl), Value: fmt.Sprintf("C=0x%02X", f.Ctrl)},
		{Name: "数据长度", Raw: fmt.Sprintf("%02X", len(f.Data)), Value: fmt.Sprintf("%dB", len(f.Data))},
	}
	if len(f.Data) >= 3 {
		fields = append(fields, core.FieldDetail{Name: "DI/SER", Raw: core.FormatHexBytes(f.Data[:3]), Value: fmt.Sprintf("DI=%02X%02X SER=%02X", f.Data[0], f.Data[1], f.Data[2])})
	}
	fields = append(fields, core.FieldDetail{Name: "CS校验", Raw: fmt.Sprintf("%v", f.CSValid), Value: map[bool]string{true: "通过", false: "失败"}[f.CSValid]})
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil || (f.Ctrl&0x40) != 0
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
	port       io.ReadWriteCloser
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
	if s.running {
		s.mu.Unlock()
		return errors.New("CJ/T 188 服务端已在运行")
	}
	opener := s.openStream
	s.mu.Unlock()
	port, err := opener(cfg.SerialConfig)
	if err != nil {
		s.logSys("ERROR", err.Error(), true)
		return err
	}
	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg, s.port, s.running, s.stopCh = cfg, port, true, stopCh
	s.wg.Add(1)
	go s.serveLoop(port, stopCh, cfg.PortName)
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
	stopCh, port := s.stopCh, s.port
	s.stopCh, s.port = nil, nil
	s.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	if port != nil {
		_ = port.Close()
	}
	s.wg.Wait()
	s.logSys("STOP", "CJ/T 188 服务端已关闭串口", false)
	return nil
}
func (s *Server) serveLoop(port io.ReadWriteCloser, stopCh <-chan struct{}, peer string) {
	defer s.wg.Done()
	sr := core.NewSerialFrameReader(port)
	for {
		raw, err := sr.ReadFrame(stopCh, 0, ExtractFrame)
		if err != nil {
			return
		}
		s.rxCnt.Add(1)
		sum, fields, isErr := DescribeFrame(raw)
		f, derr := DecodeFrame(raw)
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", f.Ctrl), Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
		if derr != nil {
			continue
		}
		rsp := s.handleFrame(f)
		if len(rsp) == 0 {
			continue
		}
		if _, werr := port.Write(rsp); werr != nil {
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
	addrNorm := core.DecodeBCDDigits(core.EncodeBCDDigits(s.cfg.MeterAddr, 7, false), false)
	isWild := f.Addr == "AAAAAAAAAAAAAA"
	if !isWild && f.Addr != addrNorm {
		return nil
	}
	ser := byte(0)
	if len(f.Data) >= 3 {
		ser = f.Data[2]
	}
	switch f.Ctrl {
	case CtrlReadAddr:
		return EncodeFrame(s.cfg.MeterType, addrNorm, 0x83, []byte{0x0A, 0x81, ser}, true)
	case CtrlReadData:
		// Standard 90 1F response: DI0 DI1 SER + 4B BCD flow + unit(0x2C=m3) + 4B settle flow + unit + 7B time + 2B ST
		out := []byte{0x90, 0x1F, ser}
		if len(f.Data) >= 2 {
			out[0], out[1] = f.Data[0], f.Data[1]
		}
		flow := core.EncodeBCDDigits(s.cfg.FlowValue, 4, true)
		out = append(out, flow...)
		out = append(out, 0x2C) // m3
		out = append(out, flow...)
		out = append(out, 0x2C)
		now := time.Now()
		out = append(out, core.EncodeBCDDigits(fmt.Sprintf("%02d%02d%02d%02d%02d%04d", now.Second(), now.Minute(), now.Hour(), now.Day(), int(now.Month()), now.Year()), 7, false)...)
		st := byte(0x00)
		if !s.cfg.ValveOpen {
			st = 0x01 // valve closed
		}
		out = append(out, st, 0x00)
		return EncodeFrame(s.cfg.MeterType, addrNorm, 0x81, out, true)
	case CtrlWriteData:
		if len(f.Data) >= 4 && f.Data[0] == 0x17 && f.Data[1] == 0xA0 {
			s.cfg.ValveOpen = (f.Data[3] == 0x55)
			dirty = true
		}
		st := byte(0x00)
		if !s.cfg.ValveOpen {
			st = 0x01
		}
		return EncodeFrame(s.cfg.MeterType, addrNorm, 0x84, []byte{0x17, 0xA0, ser, st, 0x00}, true)
	case CtrlWriteAddr:
		if len(f.Data) >= 10 {
			s.cfg.MeterAddr = core.DecodeBCDDigits(f.Data[3:10], true)
			dirty = true
			return EncodeFrame(s.cfg.MeterType, s.cfg.MeterAddr, 0x95, []byte{0x18, 0xA0, ser}, true)
		}
		return EncodeFrame(s.cfg.MeterType, addrNorm, 0xD5, []byte{ser}, true)
	case CtrlWriteOffset:
		if len(f.Data) >= 7 {
			s.cfg.FlowValue = core.DecodeBCDDigits(f.Data[3:7], true)
			dirty = true
		}
		return EncodeFrame(s.cfg.MeterType, addrNorm, 0x96, []byte{0x16, 0xA0, ser, 0x00, 0x00}, true)
	default:
		return EncodeFrame(s.cfg.MeterType, addrNorm, f.Ctrl|0xC0, []byte{ser}, true)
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
	return map[string]any{"state": st, "connected": c.running, "portName": c.cfg.PortName, "lineSpec": core.FormatSerialSummary(c.cfg.SerialConfig)}
}
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
		return err
	}
	port, err := c.openStream(cfg.SerialConfig)
	if err != nil {
		c.logSys("ERROR", err.Error(), true)
		return err
	}
	c.mu.Lock()
	c.cfg, c.port, c.sr, c.running, c.stopCh = cfg, port, core.NewSerialFrameReader(port), true, make(chan struct{})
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
	port, stopCh := c.port, c.stopCh
	c.port, c.sr, c.stopCh = nil, nil, nil
	c.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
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
func (c *Client) Exchange(meterType byte, addr string, ctrl byte, data []byte) (map[string]any, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	port, sr, stopCh, cfg := c.port, c.sr, c.stopCh, c.cfg
	c.mu.RUnlock()
	if port == nil || sr == nil {
		return nil, errors.New("请先打开串口")
	}
	tx := EncodeFrame(meterType, addr, ctrl, data, true)
	tsum, tfields, _ := DescribeFrame(tx)
	if _, err := port.Write(tx); err != nil {
		return nil, err
	}
	c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: cfg.PortName, FC: fmt.Sprintf("0x%02X", ctrl), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
	rx, err := sr.ReadFrame(stopCh, time.Duration(cfg.TimeoutMs)*time.Millisecond, ExtractFrame)
	if err != nil {
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: cfg.PortName, FC: fmt.Sprintf("0x%02X", rf.Ctrl), Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || derr != nil})
	val := ""
	if rf.Ctrl == 0x81 && len(rf.Data) >= 7 {
		val = core.DecodeBCDDigits(rf.Data[3:7], true)
	} else if rf.Ctrl == 0x83 {
		val = rf.Addr
	}
	return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": rsum, "value": val}, derr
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
		return ci.client.Exchange(0xAA, "AAAAAAAAAAAAAA", CtrlReadAddr, []byte{0x0A, 0x81, ser})
	case "valve_ctrl":
		var p struct {
			Open bool `json:"open"`
		}
		_ = json.Unmarshal(params, &p)
		val := byte(0x99)
		if p.Open {
			val = 0x55
		}
		return ci.client.Exchange(cfg.MeterType, cfg.MeterAddr, CtrlWriteData, []byte{0x17, 0xA0, ser, val})
	case "write_offset":
		var p struct {
			FlowValue string `json:"flowValue"`
		}
		p.FlowValue = "00010000"
		_ = json.Unmarshal(params, &p)
		data := append([]byte{0x16, 0xA0, ser}, core.EncodeBCDDigits(p.FlowValue, 4, true)...)
		return ci.client.Exchange(cfg.MeterType, cfg.MeterAddr, CtrlWriteOffset, data)
	default:
		return nil, fmt.Errorf("未知 CJ/T 188 客户端指令: %s", method)
	}
}
