package dlt645

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	ProtocolID           = "dlt645"
	ServerConfigFileName = "dlt645-server.json"
	CtrlReadData      = 0x11
	CtrlReadNext      = 0x12
	CtrlReadAddr      = 0x13
	CtrlWriteData     = 0x14
	CtrlWriteAddr     = 0x15
	CtrlBroadcastTime = 0x08
	CtrlFreeze        = 0x16
	CtrlSetBaud       = 0x17
	CtrlChangePwd     = 0x18
	CtrlClearDemand   = 0x19
	CtrlClearMeter    = 0x1A
	CtrlClearEvent    = 0x1B
	CtrlSwitchCtrl    = 0x1C // 扩展拉合闸控制（国网 2009 扩充）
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
		if i+8 > len(buf) {
			return nil, i
		}
		if buf[i+7] != 0x68 {
			// Spurious 0x68 byte: advance past i and keep scanning.
			continue
		}
		if i+12 > len(buf) {
			return nil, i
		}
		dlen := int(buf[i+9])
		if dlen > 200 {
			continue
		}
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

// addrMatchesWildcard checks DL/T 645-2007 §5.2.2 reduced/suffix wildcard addressing
// (leading 'A' nibbles match any digit, remaining low digits must equal meter addr).
func addrMatchesWildcard(reqAddr, meterAddr string) bool {
	if len(reqAddr) != 12 || len(meterAddr) != 12 {
		return false
	}
	seenDigit := false
	for i := 0; i < 12; i++ {
		if reqAddr[i] == 'A' {
			if seenDigit {
				return false
			}
			continue
		}
		seenDigit = true
		if reqAddr[i] != meterAddr[i] {
			return false
		}
	}
	return true
}

func isValidConcreteAddr(addr string) bool {
	if len(addr) != 12 {
		return false
	}
	if addr == "AAAAAAAAAAAA" || addr == "999999999999" {
		return false
	}
	for i := 0; i < 12; i++ {
		if addr[i] < '0' || addr[i] > '9' {
			return false
		}
	}
	return true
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
	MeterAddr  string                `json:"meterAddr"`
	Points     []DIPoint             `json:"points"`
	Governance core.GovernanceConfig `json:"governance"`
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
		Governance: core.DefaultGovernanceConfig(),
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
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func sleepAbortable(stopCh <-chan struct{}, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-stopCh:
		return false
	case <-timer.C:
		return true
	}
}

func parseErrCode(s string) byte {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0x01
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "0x") {
		if v, err := strconv.ParseUint(low[2:], 16, 8); err == nil {
			return byte(v)
		}
		return 0x01
	}
	if v, err := strconv.ParseUint(s, 16, 8); err == nil {
		return byte(v)
	}
	return 0x01
}

func formatSimBCD(val float64, bytesLen int) string {
	if bytesLen <= 0 {
		bytesLen = 4
	}
	digits := bytesLen * 2
	if math.IsNaN(val) || math.IsInf(val, 0) || val < 0 {
		val = 0
	}
	s := fmt.Sprintf("%0*.0f", digits, math.Round(val))
	if len(s) > digits {
		return strings.Repeat("9", digits)
	}
	return s
}

func frameTarget(f Frame) string {
	if (f.Ctrl == CtrlReadData || f.Ctrl == CtrlReadNext || f.Ctrl == CtrlWriteData) && len(f.Data) >= 4 {
		return strings.ToUpper(strings.ReplaceAll(core.FormatHexBytes(core.ReverseBytesCopy(f.Data[:4])), " ", ""))
	}
	return f.Addr
}

func meterAddrNorm(raw string) string {
	if len(raw) > 0 {
		return core.DecodeBCDDigits(core.EncodeBCDDigits(raw, 6, false), false)
	}
	return strings.Repeat("0", 12)
}

type Server struct {
	host              core.Host
	openStream        func(core.SerialConfig) (io.ReadWriteCloser, error)
	mu                sync.RWMutex
	cfg               ServerConfig
	gov               *core.ServerGov
	running           bool
	starting          bool
	port              io.ReadWriteCloser
	sr                *core.SerialFrameReader
	stopCh            chan struct{}
	broadcastCount    atomic.Uint64
	addrMismatchCount atomic.Uint64
	csErrCount        atomic.Uint64
	wg                sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:       host,
		openStream: core.OpenSerial,
		cfg:        cfg,
		gov:        core.NewServerGov(cfg.Governance),
	}
}
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Points = append([]DIPoint(nil), s.cfg.Points...)
	if s.gov != nil {
		cp.Governance = s.gov.GetConfig()
	}
	return cp
}
func (s *Server) ListenAddr() string {
	cfg := s.GetConfig()
	sum := core.FormatSerialSummary(cfg.SerialConfig)
	if cfg.PortName == "" {
		return sum
	}
	return fmt.Sprintf("%s (%s)", cfg.PortName, sum)
}
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.emitData()
}
func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
	s.emitData()
}
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.broadcastCount.Store(0)
	s.addrMismatchCount.Store(0)
	s.csErrCount.Store(0)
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
		return errors.New("DL/T 645 服务端已在运行")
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
		return errors.New("DL/T 645 服务端已在运行")
	}
	s.cfg, s.port, s.sr, s.running, s.starting, s.stopCh = cfg, port, sr, true, false, stopCh
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()
	s.wg.Add(2)
	go s.serveLoop(port, sr, stopCh, cfg.PortName)
	go s.simLoop(stopCh)
	s.mu.Unlock()
	s.logSys("START", fmt.Sprintf("DL/T 645-2007 服务端已打开串口 %s (%s)", cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
	s.emitData()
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
	s.gov.MarkStopped()
	s.logSys("STOP", "DL/T 645-2007 服务端已关闭串口", false)
	s.emitData()
	return nil
}
func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	ticks := make(map[string]uint64)
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			rules := s.gov.GetConfig().SimRules
			if len(rules) == 0 {
				continue
			}
			dirty := false
			s.mu.Lock()
			for _, r := range rules {
				if !r.Enabled || r.Target == "" {
					continue
				}
				interval := time.Duration(r.IntervalMs) * time.Millisecond
				if interval < 200*time.Millisecond {
					interval = 200 * time.Millisecond
				}
				if last, ok := lastRun[r.ID]; ok && now.Sub(last) < interval {
					continue
				}
				for i := range s.cfg.Points {
					if !strings.EqualFold(s.cfg.Points[i].DI, r.Target) {
						continue
					}
					cur, _ := strconv.ParseFloat(strings.TrimSpace(s.cfg.Points[i].Value), 64)
					tick := ticks[r.ID]
					next := core.EvalSimValue(r, cur, tick)
					ticks[r.ID] = tick + 1
					lastRun[r.ID] = now
					valStr := formatSimBCD(next, s.cfg.Points[i].Bytes)
					if s.cfg.Points[i].Value != valStr {
						s.cfg.Points[i].Value = valStr
						dirty = true
					}
					break
				}
			}
			s.mu.Unlock()
			if dirty {
				s.emitData()
			}
		}
	}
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
		s.gov.IncRx(len(raw))
		sum, fields, isErr := DescribeFrame(raw)
		s.gov.SetLastSummary(sum)
		f, derr := DecodeFrame(raw)
		fc := fmt.Sprintf("0x%02X", f.Ctrl)
		if derr != nil {
			fc = DecodeErrFC(raw)
			s.gov.IncError()
			if fc == "CSERR" {
				s.csErrCount.Add(1)
			}
		}
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fc, Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
		if derr != nil {
			s.emitData()
			continue
		}
		rsp := s.handleFrame(f, stopCh)
		if len(rsp) == 0 {
			s.emitData()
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
		s.gov.IncTx(len(rsp))
		rsum, rfields, rerr := DescribeFrame(rsp)
		s.gov.SetLastSummary(rsum)
		rf, rderr := DecodeFrame(rsp)
		rfc := fmt.Sprintf("0x%02X", rf.Ctrl)
		if rderr != nil {
			rfc = DecodeErrFC(rsp)
		} else if (rf.Ctrl & 0x40) != 0 {
			s.gov.IncError()
		}
		s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: rfc, Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
		s.emitData()
	}
}
func (s *Server) handleFrame(f Frame, stopCh <-chan struct{}) []byte {
	s.mu.RLock()
	addrNorm := meterAddrNorm(s.cfg.MeterAddr)
	s.mu.RUnlock()

	isBroadcast := f.Addr == "999999999999"
	isFullWild := f.Addr == "AAAAAAAAAAAA"

	// Broadcast time sync (0x08) and broadcast address (99..99): NEVER reply.
	if f.Ctrl == CtrlBroadcastTime || isBroadcast {
		s.broadcastCount.Add(1)
		s.gov.IncDropped()
		return nil
	}
	// Full wildcard (AA..AA): ONLY allow 0x13 (read addr) and 0x15 (write addr per §7.5).
	if isFullWild {
		switch f.Ctrl {
		case CtrlReadAddr:
			if len(f.Data) != 0 {
				s.gov.IncDropped()
				return nil
			}
		case CtrlWriteAddr:
			if len(f.Data) != 6 {
				s.gov.IncDropped()
				return nil
			}
		default:
			s.addrMismatchCount.Add(1)
			s.gov.IncDropped()
			return nil
		}
	} else if strings.Contains(f.Addr, "A") {
		// Reduced/suffix wildcard addressing (AA..AA + low digits): allowed for read data (0x11) per §5.2.2.
		if f.Ctrl != CtrlReadData || !addrMatchesWildcard(f.Addr, addrNorm) {
			s.addrMismatchCount.Add(1)
			s.gov.IncDropped()
			return nil
		}
	} else if f.Addr != addrNorm || f.Ctrl == CtrlReadAddr || f.Ctrl == CtrlWriteAddr {
		// Per DL/T 645-2007 §7.4/§7.5, read/write address require wildcard AA..AA.
		s.addrMismatchCount.Add(1)
		s.gov.IncDropped()
		return nil
	}

	op := fmt.Sprintf("0x%02X", f.Ctrl)
	target := frameTarget(f)

	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		s.logSys("DROP", fmt.Sprintf("命令 %s 已禁用，丢弃帧 (target=%s)", op, target), true)
		return nil
	}

	if !sleepAbortable(stopCh, s.gov.ResponseDelay()) {
		return nil
	}

	fault, hasFault := s.gov.MatchFault(op, target)
	if hasFault {
		switch fault.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf("注入丢包 [%s]: op=%s target=%s %s", fault.RuleID, op, target, fault.Note), true)
			return nil
		case core.FaultDelay:
			s.logSys("FAULT", fmt.Sprintf("注入延时 [%s]: op=%s target=%s delay=%v %s", fault.RuleID, op, target, fault.Delay, fault.Note), false)
			if !sleepAbortable(stopCh, fault.Delay) {
				return nil
			}
		case core.FaultErrorCode:
			errByte := parseErrCode(fault.ErrorCode)
			s.logSys("FAULT", fmt.Sprintf("注入异常码 [%s]: op=%s target=%s err=0x%02X %s", fault.RuleID, op, target, errByte, fault.Note), true)
			return EncodeFrame(addrNorm, f.Ctrl|0xC0, []byte{errByte}, true)
		}
	}

	rsp := s.processFrame(f, isFullWild)
	if len(rsp) > 0 && hasFault {
		switch fault.Action {
		case core.FaultCorruptChecksum:
			rsp = core.ApplyFrameFault(core.FaultCorruptChecksum, rsp, len(rsp)-2)
			s.logSys("FAULT", fmt.Sprintf("注入损坏校验和 [%s]: op=%s target=%s %s", fault.RuleID, op, target, fault.Note), true)
		case core.FaultTruncate:
			rsp = core.ApplyFrameFault(core.FaultTruncate, rsp)
			s.logSys("FAULT", fmt.Sprintf("注入截断帧 [%s]: op=%s target=%s len=%d %s", fault.RuleID, op, target, len(rsp), fault.Note), true)
		}
	}
	return rsp
}
func (s *Server) processFrame(f Frame, isFullWild bool) []byte {
	s.mu.Lock()
	dirty := false
	defer func() {
		s.mu.Unlock()
		if dirty {
			s.emitData()
		}
	}()
	addrNorm := meterAddrNorm(s.cfg.MeterAddr)

	if isFullWild {
		switch f.Ctrl {
		case CtrlReadAddr:
			return EncodeFrame(addrNorm, 0x93, core.EncodeBCDDigits(addrNorm, 6, true), true)
		case CtrlWriteAddr:
			newAddr := core.DecodeBCDDigits(f.Data[:6], true)
			if !isValidConcreteAddr(newAddr) {
				s.gov.IncDropped()
				return nil
			}
			s.cfg.MeterAddr = newAddr
			dirty = true
			return EncodeFrame(s.cfg.MeterAddr, 0x95, nil, true)
		default:
			s.gov.IncDropped()
			return nil
		}
	}

	switch f.Ctrl {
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
		if len(f.Data) < 12 {
			return EncodeFrame(addrNorm, 0xD4, []byte{0x04}, true) // 密码/授权字段缺失
		}
		if len(f.Data) == 12 {
			return EncodeFrame(addrNorm, 0xD4, []byte{0x02}, true) // 无请求数据
		}
		diHex := strings.ToUpper(strings.ReplaceAll(core.FormatHexBytes(core.ReverseBytesCopy(f.Data[:4])), " ", ""))
		payload := f.Data[12:]
		for i := range s.cfg.Points {
			if strings.ToUpper(s.cfg.Points[i].DI) == diHex {
				if s.cfg.Points[i].Bytes > 0 && len(payload) != s.cfg.Points[i].Bytes {
					return EncodeFrame(addrNorm, 0xD4, []byte{0x01}, true) // 长度不符
				}
				s.cfg.Points[i].Value = core.DecodeBCDDigits(payload, true)
				dirty = true
				return EncodeFrame(addrNorm, 0x94, nil, true)
			}
		}
		return EncodeFrame(addrNorm, 0xD4, []byte{0x02}, true)
	case CtrlFreeze:
		if len(f.Data) != 4 {
			return EncodeFrame(addrNorm, 0xD6, []byte{0x01}, true)
		}
		return EncodeFrame(addrNorm, 0x96, nil, true)
	case CtrlSwitchCtrl:
		if len(f.Data) < 8 {
			return EncodeFrame(addrNorm, 0xDC, []byte{0x04}, true) // 密码/操作者字段缺失
		}
		return EncodeFrame(addrNorm, 0x9C, nil, true)
	default:
		return EncodeFrame(addrNorm, f.Ctrl|0xC0, []byte{0x01}, true)
	}
}
func (s *Server) Stats() map[string]any {
	gs, _ := s.gov.Snapshot(false)
	return map[string]any{
		"startedAt":         gs.StartedAt,
		"uptimeSec":         gs.UptimeSec,
		"activeConns":       gs.ActiveConns,
		"totalRx":           gs.TotalRx,
		"totalTx":           gs.TotalTx,
		"rxBytes":           gs.RxBytes,
		"txBytes":           gs.TxBytes,
		"totalErrors":       gs.TotalErrors,
		"droppedFrames":     gs.DroppedFrames,
		"rejectedConns":     gs.RejectedConns,
		"faultHits":         gs.FaultHits,
		"lastSummary":       gs.LastSummary,
		"broadcastCount":    s.broadcastCount.Load(),
		"addrMismatchCount": s.addrMismatchCount.Load(),
		"csErrCount":        s.csErrCount.Load(),
		"points":            len(s.GetConfig().Points),
	}
}
func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("dlt645:data", map[string]any{
			"config":     s.GetConfig(),
			"listenAddr": s.ListenAddr(),
			"stats":      s.Stats(),
		})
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
		cfg := si.server.GetConfig()
		sort.Slice(cfg.Points, func(i, j int) bool { return cfg.Points[i].DI < cfg.Points[j].DI })
		si.cfgMu.RLock()
		cp, dp := si.cfgPath, si.defPath
		si.cfgMu.RUnlock()
		return map[string]any{
			"config":            cfg,
			"configPath":        cp,
			"defaultConfigPath": dp,
			"listenAddr":        si.server.ListenAddr(),
			"stats":             si.server.Stats(),
		}, nil
	case "reset_stats":
		si.server.ResetStats()
		return si.Invoke("get_snapshot", nil)
	case "save_governance":
		var g core.GovernanceConfig
		if len(params) > 0 {
			if err := json.Unmarshal(params, &g); err != nil {
				return nil, err
			}
		}
		si.server.ApplyGovernance(g)
		si.cfgMu.RLock()
		p := si.cfgPath
		si.cfgMu.RUnlock()
		if p != "" {
			if err := core.WriteJSONFileAtomic(p, si.server.GetConfig()); err != nil {
				return nil, err
			}
		}
		return si.Invoke("get_snapshot", nil)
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
	starting   bool
	lastError  string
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
		return errors.New("DL/T 645 客户端已打开串口")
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
			c.host.Emit("dlt645:client_status", c.Status())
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
		return errors.New("DL/T 645 客户端已打开串口")
	}
	c.cfg, c.port, c.sr, c.running, c.starting, c.lastError, c.stopCh = cfg, port, sr, true, false, "", make(chan struct{})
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
	c.logSys("STOP", "DL/T 645 客户端已关闭串口", false)
	if c.host != nil {
		c.host.Emit("dlt645:client_status", c.Status())
	}
	return nil
}
func (c *Client) setLastError(msg string) {
	c.mu.Lock()
	c.lastError = msg
	c.mu.Unlock()
	if c.host != nil {
		c.host.Emit("dlt645:client_status", c.Status())
	}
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
	reqAddrNorm := core.DecodeBCDDigits(core.EncodeBCDDigits(addr, 6, false), false)
	tx := EncodeFrame(reqAddrNorm, ctrl, data, true)
	tsum, tfields, _ := DescribeFrame(tx)
	if _, err := port.Write(tx); err != nil {
		c.setLastError(err.Error())
		c.logSys("ERROR", fmt.Sprintf("串口 %s 写入失败: %v", cfg.PortName, err), true)
		return nil, err
	}
	c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: cfg.PortName, FC: fmt.Sprintf("0x%02X", ctrl), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
	if !expectReply {
		c.setLastError("")
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "summary": "广播帧已发送（不应答）", "isException": false}, nil
	}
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
	// Verify control code direction & function match.
	if (rf.Ctrl&0x80) == 0 || (rf.Ctrl&0x1F) != (ctrl&0x1F) {
		mErr := fmt.Errorf("应答控制码不匹配: 期望=0x%02X/0x%02X 实际=0x%02X", (ctrl&0x1F)|0x80, (ctrl&0x1F)|0xC0, rf.Ctrl)
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: cfg.PortName, FC: "CTRLERR", Summary: mErr.Error(), RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(mErr.Error())
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": mErr.Error()}, mErr
	}
	// Verify address match (except 0x13/0x15 or wildcard addressing).
	if ctrl != CtrlReadAddr && ctrl != CtrlWriteAddr && !strings.Contains(reqAddrNorm, "A") && rf.Addr != reqAddrNorm {
		aErr := fmt.Errorf("应答表地址不匹配: 期望=%s 实际=%s", reqAddrNorm, rf.Addr)
		c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: cfg.PortName, FC: "ADDRERR", Summary: aErr.Error(), RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: true})
		c.setLastError(aErr.Error())
		return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": aErr.Error()}, aErr
	}
	isExc := (rf.Ctrl & 0x40) != 0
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
		var errByte byte
		if len(rf.Data) >= 1 {
			errByte = rf.Data[0]
		}
		errDesc := ErrCodeDesc(errByte)
		res["errCode"] = fmt.Sprintf("0x%02X", errByte)
		res["errDesc"] = errDesc
		res["summary"] = fmt.Sprintf("%s 异常应答: %s", CtrlName(rf.Ctrl), errDesc)
		c.setLastError(res["summary"].(string))
		return res, nil
	}
	c.setLastError("")
	valStr := ""
	if rf.Ctrl == 0x93 && len(rf.Data) == 6 {
		valStr = core.DecodeBCDDigits(rf.Data, true)
	} else if len(rf.Data) > 4 {
		valStr = core.DecodeBCDDigits(rf.Data[4:], true)
	}
	res["value"] = valStr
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
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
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
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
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
		var p struct {
			Addr string `json:"addr"`
		}
		p.Addr = ci.client.GetConfig().MeterAddr
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		expect := core.DecodeBCDDigits(core.EncodeBCDDigits(p.Addr, 6, false), false) != "999999999999"
		return ci.client.Exchange(p.Addr, CtrlFreeze, []byte{0x99, 0x99, 0x99, 0x99}, expect)
	default:
		return nil, fmt.Errorf("未知 DL/T 645 客户端指令: %s", method)
	}
}
