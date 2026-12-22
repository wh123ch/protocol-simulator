package dlt645

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "dlt645"
	ServerConfigFileName = "dlt645-server.json"
	CtrlReadData         = 0x11
	CtrlReadAddr         = 0x13
	CtrlWriteData        = 0x14
	CtrlWriteAddr        = 0x15
	CtrlBroadcastTime    = 0x08
	CtrlFreeze           = 0x16
	CtrlSwitchCtrl       = 0x1C
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "DL/T 645-2007",
		Description: "多功能电能表通信规约（纯串口 默认 2400 8E1，FE 前导符、6B BCD 地址、数据加减 33H、CS 校验）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "DL/T 645-2007",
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
	Addr     string
	Ctrl     byte
	Data     []byte // already minus 0x33
	Raw      []byte
	CSValid  bool
}

func EncodeFrame(addr string, ctrl byte, data []byte, preamble bool) []byte {
	n := len(data)
	body := make([]byte, 12+n)
	body[0] = 0x68
	copy(body[1:7], core.EncodeBCDDigits(addr, 6, true))
	body[7] = 0x68
	body[8] = ctrl
	body[9] = byte(n)
	for i, b := range data {
		body[10+i] = b + 0x33
	}
	body[10+n] = core.Sum8(body[:10+n])
	body[11+n] = 0x16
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
		if i+12 > len(buf) {
			return nil, i
		}
		if buf[i+7] != 0x68 {
			continue
		}
		dlen := int(buf[i+9])
		total := 12 + dlen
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
	if len(b) < 12 || b[0] != 0x68 || b[7] != 0x68 || b[len(b)-1] != 0x16 {
		return f, errors.New("DL/T 645 帧定界错误")
	}
	dlen := int(b[9])
	if len(b) != 12+dlen {
		return f, fmt.Errorf("长度不匹配: L=%d 实际=%d", dlen, len(b)-12)
	}
	f.Addr = core.DecodeBCDDigits(b[1:7], true)
	f.Ctrl = b[8]
	f.Data = make([]byte, dlen)
	for i := 0; i < dlen; i++ {
		f.Data[i] = b[10+i] - 0x33
	}
	wantCS := core.Sum8(b[:10+dlen])
	f.CSValid = (b[10+dlen] == wantCS)
	if !f.CSValid {
		return f, fmt.Errorf("CS 校验失败: 收到=0x%02X 期望=0x%02X", b[10+dlen], wantCS)
	}
	return f, nil
}

func CtrlName(c byte) string {
	switch c {
	case CtrlReadData:
		return "读数据"
	case 0x91:
		return "读数据应答"
	case 0xD1:
		return "读数据异常"
	case CtrlReadAddr:
		return "读通信地址"
	case 0x93:
		return "读地址应答"
	case CtrlWriteData:
		return "写数据"
	case 0x94:
		return "写数据应答"
	case CtrlWriteAddr:
		return "写通信地址"
	case 0x95:
		return "写地址应答"
	case CtrlBroadcastTime:
		return "广播校时"
	case CtrlFreeze:
		return "冻结命令"
	case 0x96:
		return "冻结应答"
	case CtrlSwitchCtrl:
		return "拉合闸控制"
	case 0x9C:
		return "控制应答"
	default:
		return fmt.Sprintf("控制码 0x%02X", c)
	}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if f.Addr == "" {
		m := "DL/T 645 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		return m, []core.FieldDetail{{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: m}}, true
	}
	sum := fmt.Sprintf("C=0x%02X %s 表地址=%s", f.Ctrl, CtrlName(f.Ctrl), f.Addr)
	fields := []core.FieldDetail{
		{Name: "帧起始符", Raw: "68", Value: "DL/T 645-2007"},
		{Name: "表地址(BCD LE)", Raw: f.Addr, Value: f.Addr},
		{Name: "控制码", Raw: fmt.Sprintf("%02X", f.Ctrl), Value: CtrlName(f.Ctrl)},
		{Name: "数据长度", Raw: fmt.Sprintf("%02X", len(f.Data)), Value: fmt.Sprintf("%d 字节", len(f.Data))},
	}
	if len(f.Data) >= 4 {
		di := core.FormatHexBytes(core.ReverseBytesCopy(f.Data[:4]))
		fields = append(fields, core.FieldDetail{Name: "数据标识(DI)", Raw: di, Value: di})
	}
	if len(f.Data) > 0 {
		fields = append(fields, core.FieldDetail{Name: "数据域(-33H)", Raw: core.FormatHexBytes(f.Data), Value: fmt.Sprintf("%dB", len(f.Data))})
	}
	fields = append(fields, core.FieldDetail{Name: "CS校验", Raw: fmt.Sprintf("%v", f.CSValid), Value: map[bool]string{true: "通过", false: "失败"}[f.CSValid]})
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil || (f.Ctrl&0x40) != 0
}

type DIPoint struct {
	DI    string `json:"di"` // e.g. "00010000" (big-endian display)
	Name  string `json:"name"`
	Value string `json:"value"` // BCD digits display
	Unit  string `json:"unit"`
	Bytes int    `json:"bytes"`
}

type ServerConfig struct {
	core.SerialConfig
	MeterAddr string    `json:"meterAddr"`
	Points    []DIPoint `json:"points"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig: core.DefaultSerialConfig(2400, 8, "E", "1", 1000),
		MeterAddr:    "000000000001",
		Points: []DIPoint{
			{DI: "00000000", Name: "组合有功总电能", Value: "00012345", Unit: "kWh (×0.01)", Bytes: 4},
			{DI: "00010000", Name: "正向有功总电能", Value: "00012345", Unit: "kWh (×0.01)", Bytes: 4},
			{DI: "00020000", Name: "反向有功总电能", Value: "00000120", Unit: "kWh (×0.01)", Bytes: 4},
			{DI: "02010100", Name: "A相电压", Value: "2205", Unit: "V (×0.1)", Bytes: 2},
			{DI: "02020100", Name: "A相电流", Value: "001520", Unit: "A (×0.001)", Bytes: 3},
			{DI: "02030000", Name: "瞬时总有功功率", Value: "003350", Unit: "kW (×0.0001)", Bytes: 3},
			{DI: "04000101", Name: "日期及星期", Value: "26122303", Unit: "YYMMDDWW", Bytes: 4},
			{DI: "04000102", Name: "时间", Value: "120000", Unit: "hhmmss", Bytes: 3},
		},
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 2400, 8, "E", "1", 1000)
	if len(strings.TrimSpace(c.MeterAddr)) == 0 {
		c.MeterAddr = "000000000001"
	}
	if len(c.Points) == 0 {
		c.Points = DefaultServerConfig().Points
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
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Points = append([]DIPoint(nil), s.cfg.Points...)
	return cp
}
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
		return errors.New("DL/T 645 服务端已在运行")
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
	s.logSys("START", fmt.Sprintf("DL/T 645-2007 服务端已打开串口 %s (%s)", cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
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
	s.logSys("STOP", "DL/T 645-2007 服务端已关闭串口", false)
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
	addrNorm := strings.Repeat("0", 12)
	if len(s.cfg.MeterAddr) > 0 {
		addrNorm = core.DecodeBCDDigits(core.EncodeBCDDigits(s.cfg.MeterAddr, 6, false), false)
	}
	if f.Ctrl == CtrlBroadcastTime {
		return nil
	}
	isWild := f.Addr == "AAAAAAAAAAAA" || f.Addr == "999999999999"
	if !isWild && f.Addr != addrNorm {
		return nil
	}
	switch f.Ctrl {
	case CtrlReadAddr:
		return EncodeFrame(addrNorm, 0x93, core.EncodeBCDDigits(addrNorm, 6, true), true)
	case CtrlReadData:
		if len(f.Data) < 4 {
			return EncodeFrame(addrNorm, 0xD1, []byte{0x01}, true)
		}
		diHex := strings.ToUpper(strings.ReplaceAll(core.FormatHexBytes(core.ReverseBytesCopy(f.Data[:4])), " ", ""))
		for _, pt := range s.cfg.Points {
			if strings.ToUpper(pt.DI) == diHex {
				n := pt.Bytes
				if n <= 0 {
					n = 4
				}
				valBytes := core.EncodeBCDDigits(pt.Value, n, true)
				out := append(append([]byte(nil), f.Data[:4]...), valBytes...)
				return EncodeFrame(addrNorm, 0x91, out, true)
			}
		}
		return EncodeFrame(addrNorm, 0xD1, []byte{0x02}, true) // 无请求数据
	case CtrlWriteData:
		if len(f.Data) >= 12 {
			diHex := strings.ToUpper(strings.ReplaceAll(core.FormatHexBytes(core.ReverseBytesCopy(f.Data[:4])), " ", ""))
			valHex := core.DecodeBCDDigits(f.Data[12:], true)
			for i := range s.cfg.Points {
				if strings.ToUpper(s.cfg.Points[i].DI) == diHex {
					s.cfg.Points[i].Value = valHex
					dirty = true
					return EncodeFrame(addrNorm, 0x94, nil, true)
				}
			}
		}
		return EncodeFrame(addrNorm, 0xD4, []byte{0x02}, true)
	case CtrlWriteAddr:
		if len(f.Data) >= 6 {
			s.cfg.MeterAddr = core.DecodeBCDDigits(f.Data[:6], true)
			dirty = true
			return EncodeFrame(s.cfg.MeterAddr, 0x95, nil, true)
		}
		return EncodeFrame(addrNorm, 0xD5, []byte{0x01}, true)
	case CtrlFreeze:
		return EncodeFrame(addrNorm, 0x96, nil, true)
	case CtrlSwitchCtrl:
		return EncodeFrame(addrNorm, 0x9C, nil, true)
	default:
		return EncodeFrame(addrNorm, f.Ctrl|0xC0, []byte{0x01}, true)
	}
}
func (s *Server) Stats() map[string]any {
	return map[string]any{"totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load(), "points": len(s.GetConfig().Points)}
}
func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("dlt645:data", map[string]any{"config": s.GetConfig(), "stats": s.Stats()})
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
		cfg := si.server.GetConfig()
		sort.Slice(cfg.Points, func(i, j int) bool { return cfg.Points[i].DI < cfg.Points[j].DI })
		return map[string]any{"config": cfg, "configPath": si.cfgPath, "defaultConfigPath": si.defPath, "stats": si.server.Stats()}, nil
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
		return nil, fmt.Errorf("未知 DL/T 645 服务端指令: %s", method)
	}
}

type ClientConfig struct {
	core.SerialConfig
	MeterAddr string `json:"meterAddr"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{SerialConfig: core.DefaultSerialConfig(2400, 8, "E", "1", 1000), MeterAddr: "000000000001"}
}
func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 2400, 8, "E", "1", 1000)
	if strings.TrimSpace(c.MeterAddr) == "" {
		c.MeterAddr = "000000000001"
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
	c.logSys("START", fmt.Sprintf("DL/T 645 客户端已打开串口 %s (%s)", cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
	if c.host != nil {
		c.host.Emit("dlt645:client_status", c.Status())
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
	c.logSys("STOP", "DL/T 645 客户端已关闭串口", false)
	if c.host != nil {
		c.host.Emit("dlt645:client_status", c.Status())
	}
	return nil
}
func (c *Client) Exchange(addr string, ctrl byte, data []byte, expectReply bool) (map[string]any, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	port, sr, stopCh, cfg := c.port, c.sr, c.stopCh, c.cfg
	c.mu.RUnlock()
	if port == nil || sr == nil {
		return nil, errors.New("请先打开串口")
	}
	tx := EncodeFrame(addr, ctrl, data, true)
	tsum, tfields, _ := DescribeFrame(tx)
	if _, err := port.Write(tx); err != nil {
		return nil, err
	}
	c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: cfg.PortName, FC: fmt.Sprintf("0x%02X", ctrl), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
	if !expectReply {
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "summary": "广播帧已发送（不应答）"}, nil
	}
	rx, err := sr.ReadFrame(stopCh, time.Duration(cfg.TimeoutMs)*time.Millisecond, ExtractFrame)
	if err != nil {
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: cfg.PortName, FC: fmt.Sprintf("0x%02X", rf.Ctrl), Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || derr != nil})
	valStr := ""
	if len(rf.Data) > 4 {
		valStr = core.DecodeBCDDigits(rf.Data[4:], true)
	} else if rf.Ctrl == 0x93 && len(rf.Data) == 6 {
		valStr = core.DecodeBCDDigits(rf.Data, true)
	}
	return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": rsum, "value": valStr, "ctrl": fmt.Sprintf("0x%02X", rf.Ctrl)}, derr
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
	case "read_data":
		var p struct {
			Addr string `json:"addr"`
			DI   string `json:"di"`
		}
		p.Addr = ci.client.GetConfig().MeterAddr
		p.DI = "00010000"
		_ = json.Unmarshal(params, &p)
		diBytes, err := core.ParseHexString(p.DI)
		if err != nil || len(diBytes) != 4 {
			return nil, errors.New("数据标识 DI 必须为 4 字节 HEX（如 00010000）")
		}
		return ci.client.Exchange(p.Addr, CtrlReadData, core.ReverseBytesCopy(diBytes), true)
	case "read_addr":
		return ci.client.Exchange("AAAAAAAAAAAA", CtrlReadAddr, nil, true)
	case "write_data":
		var p struct {
			Addr  string `json:"addr"`
			DI    string `json:"di"`
			Value string `json:"value"`
		}
		p.Addr = ci.client.GetConfig().MeterAddr
		_ = json.Unmarshal(params, &p)
		diBytes, err := core.ParseHexString(p.DI)
		if err != nil || len(diBytes) != 4 {
			return nil, errors.New("DI 必须为 4 字节 HEX")
		}
		data := append(core.ReverseBytesCopy(diBytes), make([]byte, 8)...) // 4B pwd + 4B op
		n := len(strings.TrimSpace(p.Value)) / 2
		if n <= 0 {
			n = 4
		}
		data = append(data, core.EncodeBCDDigits(p.Value, n, true)...)
		return ci.client.Exchange(p.Addr, CtrlWriteData, data, true)
	case "broadcast_time":
		return ci.client.Exchange("999999999999", CtrlBroadcastTime, core.ReverseBytesCopy(core.TimeToBCD6(time.Now())), false)
	case "freeze":
		return ci.client.Exchange(ci.client.GetConfig().MeterAddr, CtrlFreeze, []byte{0x99, 0x99, 0x99, 0x99}, true)
	default:
		return nil, fmt.Errorf("未知 DL/T 645 客户端指令: %s", method)
	}
}
