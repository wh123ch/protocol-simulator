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

const (
	CtrlSTX byte = 0x02
	CtrlETX byte = 0x03
	CtrlEOT byte = 0x04
	CtrlENQ byte = 0x05
	CtrlACK byte = 0x06
	CtrlSYN byte = 0x16
	CtrlETB byte = 0x17
	CtrlESC byte = 0x1B
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "SL 651-2014",
		Description: "水文监测数据通信规约（TCP / UDP 双模、7E7E 帧/STX/ETX/ETB/CRC16-Modbus、心跳/定时/加报/召测）",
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
	Center    byte
	Station   string
	Password  uint16
	FC        byte
	DirNibble byte
	Downlink  bool
	StartCtrl byte
	EndCtrl   byte
	Body      []byte
	Raw       []byte
	CRCValid  bool
}

func normStation(s string) string {
	return core.DecodeBCDDigits(core.EncodeBCDDigits(strings.TrimSpace(s), 5, false), false)
}

func isValidStartCtrl(b byte) bool { return b == CtrlSTX || b == CtrlSYN }

func isValidEndCtrl(b byte) bool {
	switch b {
	case CtrlETX, CtrlETB, CtrlENQ, CtrlACK, CtrlEOT, CtrlESC:
		return true
	default:
		return false
	}
}

func EncodeFrame(center byte, station string, pwd uint16, fc byte, downlink bool, body []byte) []byte {
	return EncodeFrameEx(center, station, pwd, fc, downlink, CtrlSTX, CtrlETX, body)
}

func EncodeFrameEx(center byte, station string, pwd uint16, fc byte, downlink bool, startCtrl, endCtrl byte, body []byte) []byte {
	if !isValidStartCtrl(startCtrl) {
		startCtrl = CtrlSTX
	}
	if !isValidEndCtrl(endCtrl) {
		endCtrl = CtrlETX
	}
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
	mid = append(mid, startCtrl)
	mid = append(mid, body...)
	mid = append(mid, endCtrl)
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
	f.DirNibble = byte((dl >> 12) & 0x0F)
	f.Downlink = (dl & 0x8000) != 0
	blen := int(dl & 0x0FFF)
	if len(raw) != 17+blen {
		return f, fmt.Errorf("SL651 长度不匹配: 声明=%d 实际=%d", blen, len(raw)-17)
	}
	f.StartCtrl = raw[13]
	f.EndCtrl = raw[14+blen]
	if !isValidStartCtrl(f.StartCtrl) {
		return f, fmt.Errorf("不支持的报文起始符: 0x%02X (期望 STX 0x02 / SYN 0x16)", f.StartCtrl)
	}
	if !isValidEndCtrl(f.EndCtrl) {
		return f, fmt.Errorf("不支持的报文结束符: 0x%02X (期望 ETX/ETB/ENQ/ACK/EOT/ESC)", f.EndCtrl)
	}
	if f.StartCtrl == CtrlSYN && blen < 3 {
		return f, errors.New("SYN 多包帧正文至少包含 3 字节包总数/序列号")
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
	rest := make([]byte, 1+blen+1+2) // StartCtrl+Body+EndCtrl+CRC16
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
	case 0x38:
		return "查询时段数据"
	case 0x40:
		return "修改遥测站基本配置表"
	case 0x41:
		return "读取遥测站基本配置表"
	default:
		return fmt.Sprintf("功能码 0x%02X", fc)
	}
}

func frameFC(raw []byte, f Frame, derr error) string {
	if derr != nil && (len(raw) < 17 || raw[0] != 0x7E || raw[1] != 0x7E) {
		return "ERR"
	}
	return fmt.Sprintf("0x%02X", f.FC)
}

func timeToBCD5(t time.Time) []byte {
	return core.EncodeBCDDigits(fmt.Sprintf("%02d%02d%02d%02d%02d",
		t.Year()%100, int(t.Month()), t.Day(), t.Hour(), t.Minute()), 5, false)
}

func buildTelemetryElements(station string, cfg ServerConfig, now time.Time) []byte {
	out := make([]byte, 0, 32)
	out = append(out, 0xF1, 0xF1)
	out = append(out, core.EncodeBCDDigits(station, 5, false)...)
	out = append(out, 0xF0, 0xF0)
	out = append(out, timeToBCD5(now)...)
	out = append(out, encodeSL651Element(0x20, cfg.Rainfall, 3, 1)...)
	out = append(out, encodeSL651Element(0x39, cfg.WaterLevel, 4, 3)...)
	out = append(out, encodeSL651Element(0x38, cfg.Voltage, 2, 2)...)
	return out
}

type ServerConfig struct {
	Host       string                `json:"host"`
	Port       int                   `json:"port"`
	Transport  string                `json:"transport"` // "tcp" | "udp"
	CenterAddr byte                  `json:"centerAddr"`
	Station    string                `json:"station"`
	Password   uint16                `json:"password"`
	WaterLevel float64               `json:"waterLevel"` // m
	Rainfall   float64               `json:"rainfall"`   // mm
	Voltage    float64               `json:"voltage"`    // V
	Governance core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host: "0.0.0.0", Port: DefaultPort, Transport: "tcp",
		CenterAddr: 1, Station: "0012345678", Password: 0x1234,
		WaterLevel: 12.345, Rainfall: 25.4, Voltage: 12.6,
		Governance: core.DefaultGovernanceConfig(),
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
	if c.CenterAddr == 0 {
		c.CenterAddr = 1
	}
	if strings.TrimSpace(c.Station) == "" {
		c.Station = "0012345678"
	} else {
		c.Station = normStation(c.Station)
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func noteSuffix(note string) string {
	if s := strings.TrimSpace(note); s != "" {
		return " (" + s + ")"
	}
	return ""
}

func parseFaultEndCtrl(code string) (endCtrl byte, extraByte byte, hasExtra bool) {
	c := strings.ToUpper(strings.TrimSpace(code))
	switch c {
	case "", "0X04", "04", "EOT":
		return CtrlEOT, 0, false
	case "0X1B", "1B", "ESC":
		return CtrlESC, 0, false
	case "0X15", "15", "NAK":
		return CtrlEOT, 0x15, true
	default:
		s := strings.TrimPrefix(c, "0X")
		if v, err := strconv.ParseUint(s, 16, 8); err == nil {
			b := byte(v)
			if isValidEndCtrl(b) {
				return b, 0, false
			}
			return CtrlEOT, b, true
		}
		return CtrlEOT, 0, false
	}
}

type Server struct {
	host         core.Host
	gov          *core.ServerGov
	mu           sync.RWMutex
	cfg          ServerConfig
	running      bool
	ln           net.Listener
	pc           net.PacketConn
	stopCh       chan struct{}
	conns        map[net.Conn]struct{}
	connSeq      atomic.Uint64
	addrMismatch atomic.Uint64
	crcErrors    atomic.Uint64
	wg           sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:  host,
		gov:   core.NewServerGov(cfg.Governance),
		cfg:   cfg,
		conns: make(map[net.Conn]struct{}),
	}
}
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	cfg.Governance = s.gov.GetConfig()
	return cfg
}
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.gov.SetConfig(cfg.Governance)
	s.emitData()
}
func (s *Server) ListenAddr() string {
	s.mu.RLock()
	ln, pc, cfg := s.ln, s.pc, s.cfg
	s.mu.RUnlock()
	if ln != nil {
		return "TCP " + ln.Addr().String()
	}
	if pc != nil {
		return "UDP " + pc.LocalAddr().String()
	}
	return strings.ToUpper(cfg.Transport) + " " + net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
}
func (s *Server) waitDelay(d time.Duration) bool {
	if d <= 0 {
		return true
	}
	s.mu.RLock()
	ch := s.stopCh
	s.mu.RUnlock()
	if ch == nil {
		time.Sleep(d)
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ch:
		return false
	case <-t.C:
		return true
	}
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
			s.logSys("ERROR", fmt.Sprintf("UDP 监听 %s 失败: %v", addr, err), true)
			return err
		}
		s.mu.Lock()
		if s.running {
			s.mu.Unlock()
			_ = pc.Close()
			return errors.New("SL 651 服务端已在运行")
		}
		stopCh := make(chan struct{})
		s.cfg, s.pc, s.stopCh, s.running = cfg, pc, stopCh, true
		s.gov.SetConfig(cfg.Governance)
		s.gov.MarkStarted()
		s.wg.Add(2)
		go s.serveUDP(pc)
		go s.simLoop(stopCh)
		s.mu.Unlock()
		s.logSys("START", "SL 651-2014 服务端启动，监听 UDP "+pc.LocalAddr().String(), false)
		s.emitData()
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
		return errors.New("SL 651 服务端已在运行")
	}
	stopCh := make(chan struct{})
	s.cfg, s.ln, s.stopCh, s.running = cfg, ln, stopCh, true
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()
	s.wg.Add(2)
	go s.acceptLoop(ln)
	go s.simLoop(stopCh)
	s.mu.Unlock()
	s.logSys("START", "SL 651-2014 服务端启动，监听 TCP "+ln.Addr().String(), false)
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
	s.gov.MarkStopped()
	s.logSys("STOP", "SL 651-2014 服务端已停止", false)
	s.emitData()
	return nil
}
func (s *Server) simLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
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
			changed := false
			s.mu.Lock()
			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				interval := time.Duration(r.IntervalMs) * time.Millisecond
				if interval < 200*time.Millisecond {
					interval = 200 * time.Millisecond
				}
				if prev, ok := lastRun[r.ID]; ok && now.Sub(prev) < interval {
					continue
				}
				lastRun[r.ID] = now
				ticks[r.ID]++
				switch strings.TrimSpace(r.Target) {
				case "waterLevel":
					s.cfg.WaterLevel = core.EvalSimValue(r, s.cfg.WaterLevel, ticks[r.ID])
					changed = true
				case "rainfall":
					s.cfg.Rainfall = core.EvalSimValue(r, s.cfg.Rainfall, ticks[r.ID])
					changed = true
				case "voltage":
					s.cfg.Voltage = core.EvalSimValue(r, s.cfg.Voltage, ticks[r.ID])
					changed = true
				}
			}
			s.mu.Unlock()
			if changed {
				s.emitData()
			}
		}
	}
}
func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		peer := conn.RemoteAddr().String()
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		ok, reason := s.gov.CheckTCPAccept(peer)
		if !ok {
			s.mu.Unlock()
			_ = conn.Close()
			s.logSys("REJECT", reason, true)
			s.emitData()
			continue
		}
		connID := fmt.Sprintf("tcp-%d", s.connSeq.Add(1))
		s.conns[conn] = struct{}{}
		s.gov.RegisterConn(connID, peer, "", func() { _ = conn.Close() })
		s.mu.Unlock()
		s.logSys("CONNECT", "遥测站已连接: "+peer, false)
		s.emitData()
		s.wg.Add(1)
		go s.serveTCP(conn, connID, peer)
	}
}
func (s *Server) serveTCP(conn net.Conn, connID, peer string) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		s.gov.UnregisterConn(connID)
		s.logSys("DISCONNECT", "遥测站已断开: "+peer, false)
		s.emitData()
		s.wg.Done()
	}()
	for {
		raw, err := ReadFrameTCP(conn)
		if err != nil {
			return
		}
		rsp, closeConn, faultTag := s.handleFrame(raw, connID, peer, true)
		if len(rsp) > 0 {
			if _, werr := conn.Write(rsp); werr != nil {
				return
			}
			s.gov.IncTx(len(rsp))
			s.gov.TouchConn(connID, 0, len(rsp), false)
			rsum, rfields, rerr := DescribeFrame(rsp)
			rf, derr := DecodeFrame(rsp)
			s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: frameFC(rsp, rf, derr), Summary: rsum + faultTag, RawHex: redactRawHex(rsp), Fields: rfields, IsError: rerr || derr != nil || faultTag != ""})
			s.emitData()
		}
		if closeConn {
			return
		}
	}
}
func (s *Server) serveUDP(pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		peer := addr.String()
		rsp, _, faultTag := s.handleFrame(raw, "", peer, false)
		if len(rsp) > 0 {
			if _, werr := pc.WriteTo(rsp, addr); werr == nil {
				s.gov.IncTx(len(rsp))
				s.gov.TouchPeer(peer, 0, len(rsp), false)
				rsum, rfields, rerr := DescribeFrame(rsp)
				rf, derr := DecodeFrame(rsp)
				s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: frameFC(rsp, rf, derr), Summary: rsum + faultTag, RawHex: redactRawHex(rsp), Fields: rfields, IsError: rerr || derr != nil || faultTag != ""})
				s.emitData()
			}
		}
	}
}
func (s *Server) handleRaw(raw []byte, peer string) []byte {
	rsp, _, _ := s.handleFrame(raw, "", peer, false)
	return rsp
}
func (s *Server) handleFrame(raw []byte, connID, peer string, isTCP bool) ([]byte, bool, string) {
	s.gov.IncRx(len(raw))
	sum, fields, isErr := DescribeFrame(raw)
	f, derr := DecodeFrame(raw)
	fcLabel := frameFC(raw, f, derr)
	if derr != nil {
		s.gov.IncError()
		if strings.Contains(derr.Error(), "CRC16") {
			s.crcErrors.Add(1)
		}
		if isTCP {
			s.gov.TouchConn(connID, len(raw), 0, true)
		} else {
			s.gov.TouchPeer(peer, len(raw), 0, true)
		}
		s.gov.SetLastSummary(sum)
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum, RawHex: redactRawHex(raw), Fields: fields, IsError: true})
		s.emitData()
		return nil, false, ""
	}
	cfg := s.GetConfig()
	if f.Center != cfg.CenterAddr || f.Station != normStation(cfg.Station) || f.Password != cfg.Password {
		reason := "中心站/遥测站/密码不匹配，已忽略"
		fullSum := sum + " (" + reason + ")"
		s.addrMismatch.Add(1)
		s.gov.IncError()
		s.gov.IncDropped()
		if isTCP {
			s.gov.TouchConn(connID, len(raw), 0, true)
		} else {
			s.gov.TouchPeer(peer, len(raw), 0, true)
		}
		s.gov.SetLastSummary(fullSum)
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: fullSum, RawHex: redactRawHex(raw), Fields: fields, IsError: true})
		s.emitData()
		return nil, false, ""
	}
	idLabel := "站号=" + f.Station
	if isTCP {
		s.gov.TouchConn(connID, len(raw), 0, isErr)
		s.gov.SetConnIdentity(connID, idLabel)
	} else {
		s.gov.TouchPeer(peer, len(raw), 0, isErr)
		s.gov.SetPeerIdentity(peer, idLabel)
	}
	s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum, RawHex: redactRawHex(raw), Fields: fields, IsError: isErr})
	s.gov.SetLastSummary(sum)
	s.emitData()

	op := fmt.Sprintf("0x%02X", f.FC)
	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		s.logSys("DISABLE", fmt.Sprintf("命令 %s 已禁用，丢弃来自 %s (站号=%s) 的请求", op, peer, f.Station), true)
		s.emitData()
		return nil, false, ""
	}
	if !s.waitDelay(s.gov.ResponseDelay()) {
		return nil, false, ""
	}
	fault, hasFault := s.gov.MatchFault(op, f.Station)
	if hasFault {
		switch fault.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf("异常注入 [drop] rule=%s %s 站号=%s，静默丢弃%s", fault.RuleID, op, f.Station, noteSuffix(fault.Note)), true)
			s.emitData()
			return nil, false, ""
		case core.FaultDisconnect:
			s.gov.IncDropped()
			if isTCP {
				s.logSys("FAULT", fmt.Sprintf("异常注入 [disconnect] rule=%s %s 站号=%s，断开连接 %s%s", fault.RuleID, op, f.Station, peer, noteSuffix(fault.Note)), true)
				s.emitData()
				return nil, true, ""
			}
			s.logSys("FAULT", fmt.Sprintf("异常注入 [disconnect] rule=%s %s 站号=%s（UDP 无连接，已丢弃应答）%s", fault.RuleID, op, f.Station, noteSuffix(fault.Note)), true)
			s.emitData()
			return nil, false, ""
		case core.FaultDelay:
			s.logSys("FAULT", fmt.Sprintf("异常注入 [delay] rule=%s %s 站号=%s 延时 %v%s", fault.RuleID, op, f.Station, fault.Delay, noteSuffix(fault.Note)), false)
			s.emitData()
			if !s.waitDelay(fault.Delay) {
				return nil, false, ""
			}
		}
	}

	// Refresh config after any delay so simLoop updates are reflected.
	cfg = s.GetConfig()
	now := time.Now()
	body := make([]byte, 8)
	if len(f.Body) >= 2 {
		copy(body[0:2], f.Body[0:2])
	}
	copy(body[2:8], core.TimeToBCD6(now))
	// FC=0x37: center queries RTU (downlink=true) -> RTU replies with uplink=false!
	// Other uplink reports (0x2F/0x30/0x32/0x33/0x34): center ACKs with downlink=true.
	rspDownlink := true
	if f.FC == FCReadRT {
		rspDownlink = false
	}

	var rsp []byte
	var faultTag string
	if hasFault && fault.Action == core.FaultErrorCode {
		endCtrl, extraByte, hasExtra := parseFaultEndCtrl(fault.ErrorCode)
		if hasExtra {
			body = append(body, extraByte)
			faultTag = fmt.Sprintf(" [注入 error_code rule=%s endCtrl=0x%02X byte=0x%02X%s]", fault.RuleID, endCtrl, extraByte, noteSuffix(fault.Note))
		} else {
			faultTag = fmt.Sprintf(" [注入 error_code rule=%s endCtrl=0x%02X(%s)%s]", fault.RuleID, endCtrl, endCtrlName(endCtrl), noteSuffix(fault.Note))
		}
		rsp = EncodeFrameEx(f.Center, f.Station, f.Password, f.FC, rspDownlink, CtrlSTX, endCtrl, body)
		s.logSys("FAULT", fmt.Sprintf("异常注入 [error_code] rule=%s %s 站号=%s%s", fault.RuleID, op, f.Station, faultTag), true)
	} else {
		if f.FC == FCReadRT {
			body = append(body, buildTelemetryElements(f.Station, cfg, now)...)
		}
		rsp = EncodeFrame(f.Center, f.Station, f.Password, f.FC, rspDownlink, body)
	}

	if hasFault && (fault.Action == core.FaultCorruptChecksum || fault.Action == core.FaultTruncate) {
		if fault.Action == core.FaultCorruptChecksum && len(rsp) >= 2 {
			rsp = core.ApplyFrameFault(fault.Action, rsp, len(rsp)-2, len(rsp)-1)
		} else {
			rsp = core.ApplyFrameFault(fault.Action, rsp)
		}
		faultTag = fmt.Sprintf(" [注入 %s rule=%s%s]", fault.Action, fault.RuleID, noteSuffix(fault.Note))
		s.logSys("FAULT", fmt.Sprintf("异常注入 [%s] rule=%s %s 站号=%s%s", fault.Action, fault.RuleID, op, f.Station, noteSuffix(fault.Note)), true)
	}
	return rsp, false, faultTag
}
func (s *Server) statsAndConns() (map[string]any, []core.ConnInfo) {
	s.mu.RLock()
	includeUDP := s.cfg.Transport == "udp"
	s.mu.RUnlock()
	gs, conns := s.gov.Snapshot(includeUDP)
	if conns == nil {
		conns = []core.ConnInfo{}
	}
	st := map[string]any{
		"startedAt":     gs.StartedAt,
		"uptimeSec":     gs.UptimeSec,
		"activeConns":   gs.ActiveConns,
		"totalRx":       gs.TotalRx,
		"totalTx":       gs.TotalTx,
		"rxBytes":       gs.RxBytes,
		"txBytes":       gs.TxBytes,
		"totalErrors":   gs.TotalErrors,
		"droppedFrames": gs.DroppedFrames,
		"rejectedConns": gs.RejectedConns,
		"faultHits":     gs.FaultHits,
		"lastSummary":   gs.LastSummary,
		"addrMismatch":  s.addrMismatch.Load(),
		"crcErrors":     s.crcErrors.Load(),
	}
	return st, conns
}
func (s *Server) Stats() map[string]any {
	st, _ := s.statsAndConns()
	return st
}
func (s *Server) emitData() {
	if s.host != nil {
		cfg := s.GetConfig()
		st, conns := s.statsAndConns()
		s.host.Emit("sl651:data", map[string]any{
			"config": cfg,
			"stats":  st,
			"conns":  conns,
			"telemetry": map[string]any{
				"waterLevel": cfg.WaterLevel,
				"rainfall":   cfg.Rainfall,
				"voltage":    cfg.Voltage,
			},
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
func (si *serverInstance) snapshot() map[string]any {
	si.mu.Lock()
	cp, dp := si.cfgPath, si.defPath
	si.mu.Unlock()
	st, conns := si.server.statsAndConns()
	return map[string]any{
		"config":            si.server.GetConfig(),
		"configPath":        cp,
		"defaultConfigPath": dp,
		"listenAddr":        si.server.ListenAddr(),
		"stats":             st,
		"conns":             conns,
	}
}
func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return si.snapshot(), nil
	case "reset_stats":
		si.server.gov.ResetStats()
		si.server.addrMismatch.Store(0)
		si.server.crcErrors.Store(0)
		si.server.emitData()
		return si.snapshot(), nil
	case "disconnect_conn":
		var p struct {
			ID string `json:"id"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if err := si.server.gov.DisconnectConn(strings.TrimSpace(p.ID)); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	case "save_governance":
		var gov core.GovernanceConfig
		if len(params) > 0 {
			if err := json.Unmarshal(params, &gov); err != nil {
				return nil, err
			}
		}
		cfg := si.server.GetConfig()
		cfg.Governance = core.NormalizeGovernanceConfig(gov)
		si.server.ApplyConfig(cfg)
		si.mu.Lock()
		p := si.cfgPath
		si.mu.Unlock()
		if p != "" {
			if err := core.WriteJSONFileAtomic(p, si.server.GetConfig()); err != nil {
				return nil, err
			}
		}
		return si.snapshot(), nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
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
	} else {
		c.Station = normStation(c.Station)
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 3000
	}
}

type Client struct {
	host    core.Host
	mu      sync.RWMutex
	ioMu    sync.Mutex
	cfg     ClientConfig
	lastErr string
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
	c.mu.Lock()
	if c.tcp != nil || c.udpConn != nil {
		c.mu.Unlock()
		return errors.New("SL 651 客户端已在运行，请先停止")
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
			return errors.New("SL 651 客户端已在运行，请先停止")
		}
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
				c.setLastErr("")
				c.logSys("RECONNECT", "已自动重连到中心站 "+peer, false)
			} else {
				c.setLastErr(err.Error())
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
		c.mu.Lock()
		if c.tcp == cli {
			c.tcp = nil
		}
		c.lastErr = err.Error()
		c.mu.Unlock()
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
	now := time.Now()
	body := make([]byte, 8)
	binary.BigEndian.PutUint16(body[0:2], uint16(c.seq.Add(1)))
	copy(body[2:8], core.TimeToBCD6(now))
	if fc == FCTest || fc == FCTimed || fc == FCAlarm || fc == FCHourly {
		body = append(body, 0xF1, 0xF1)
		body = append(body, core.EncodeBCDDigits(cfg.Station, 5, false)...)
		body = append(body, 0xF0, 0xF0)
		body = append(body, timeToBCD5(now)...)
	}
	reqDownlink := (fc == FCReadRT)
	tx := EncodeFrame(cfg.CenterAddr, cfg.Station, cfg.Password, fc, reqDownlink, body)
	tsum, tfields, _ := DescribeFrame(tx)
	txHexRedacted := redactRawHex(tx)
	var rx []byte
	var err error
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
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", fc), Summary: tsum, RawHex: txHexRedacted, Fields: tfields})
		_ = uc.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
		buf := make([]byte, 4096)
		n, rerr := uc.Read(buf)
		if rerr != nil {
			c.setLastErr(rerr.Error())
			return nil, rerr
		}
		rx = buf[:n]
	} else {
		if t == nil {
			return nil, errors.New("请先连接中心站")
		}
		rx, err = t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(p string) {
			c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: p, FC: fmt.Sprintf("0x%02X", fc), Summary: tsum, RawHex: txHexRedacted, Fields: tfields})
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
	wantDownlink := !reqDownlink
	var verr error
	if derr != nil {
		verr = derr
	} else {
		switch {
		case rf.Center != cfg.CenterAddr:
			verr = fmt.Errorf("应答中心站地址不匹配: 收到=%d 期望=%d", rf.Center, cfg.CenterAddr)
		case rf.Station != normStation(cfg.Station):
			verr = fmt.Errorf("应答遥测站地址不匹配: 收到=%s 期望=%s", rf.Station, normStation(cfg.Station))
		case rf.FC != fc:
			verr = fmt.Errorf("应答功能码不匹配: 收到=0x%02X 期望=0x%02X", rf.FC, fc)
		case rf.Downlink != wantDownlink:
			verr = fmt.Errorf("应答方向位不匹配: 收到Downlink=%v 期望=%v", rf.Downlink, wantDownlink)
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
	case "send_fc":
		var p struct {
			FC byte `json:"fc"`
		}
		p.FC = FCHeartbeat
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, fmt.Errorf("参数解析失败: %w", err)
			}
		}
		return ci.client.SendFC(p.FC)
	default:
		return nil, fmt.Errorf("未知 SL 651 客户端指令: %s", method)
	}
}
