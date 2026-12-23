package qgdw1376

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	minUserLen           = 8
	maxUserLen           = 4096
)

const (
	AFNConfirm  byte = 0x00
	AFNReset    byte = 0x01
	AFNLinkTest byte = 0x02
	AFNSetParam byte = 0x04
	AFNGetParam byte = 0x0A
	AFNClass1   byte = 0x0C
	AFNClass2   byte = 0x0D
	AFNClass3   byte = 0x0E
	AFNTransFwd byte = 0x10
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
	LFlag     byte
	Ctrl      byte
	Dir       bool
	PRM       bool
	FCBOrACD  bool
	FCV       bool
	LinkFC    byte
	Region    string
	TermID    uint16
	A3        byte
	MSA       byte
	GroupFlag bool
	AFN       byte
	SEQ       byte
	TpV       bool
	FIR       bool
	FIN       bool
	CON       bool
	SEQNum    byte
	Payload   []byte
	Raw       []byte
	CSValid   bool
}

func normRegion(r string) string {
	return core.DecodeBCDDigits(core.EncodeBCDDigits(strings.TrimSpace(r), 2, false), false)
}

func EncodeFrame(ctrl byte, region string, termID uint16, a3, afn, seq byte, payload []byte) []byte {
	userLen := 1 + 5 + 2 + len(payload) // C + A + AFN + SEQ + payload
	L := uint16((userLen << 2) | 0x02)  // protocol flag 0b10 for Q/GDW 1376.1
	body := make([]byte, userLen)
	body[0] = ctrl
	copy(body[1:3], core.EncodeBCDDigits(region, 2, true))
	binary.LittleEndian.PutUint16(body[3:5], termID)
	body[5] = a3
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
		rawL := binary.LittleEndian.Uint16(buf[i+1 : i+3])
		if (rawL & 0x03) != 0x02 {
			continue
		}
		L := int(rawL >> 2)
		if L < minUserLen || L > maxUserLen {
			continue
		}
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
	if raw[1] != raw[3] || raw[2] != raw[4] {
		return f, fmt.Errorf("双长度域 L 不一致: L1=%02X%02X L2=%02X%02X", raw[1], raw[2], raw[3], raw[4])
	}
	rawL := binary.LittleEndian.Uint16(raw[1:3])
	f.LFlag = byte(rawL & 0x03)
	if f.LFlag != 0x02 {
		return f, fmt.Errorf("协议标识位错误: 收到=%s 期望=10B(Q/GDW 1376.1)", protocolFlagDesc(f.LFlag))
	}
	L := int(rawL >> 2)
	if L < minUserLen || L > maxUserLen {
		return f, fmt.Errorf("非法帧长 L=%d (允许 %d~%d)", L, minUserLen, maxUserLen)
	}
	if len(raw) != 8+L {
		return f, fmt.Errorf("长度不匹配: L=%d 实际=%d", L, len(raw)-8)
	}
	body := raw[6 : 6+L]
	f.Ctrl = body[0]
	f.Dir = (f.Ctrl & 0x80) != 0
	f.PRM = (f.Ctrl & 0x40) != 0
	f.FCBOrACD = (f.Ctrl & 0x20) != 0
	f.FCV = (f.Ctrl & 0x10) != 0
	f.LinkFC = f.Ctrl & 0x0F
	f.Region = core.DecodeBCDDigits(body[1:3], true)
	f.TermID = binary.LittleEndian.Uint16(body[3:5])
	f.A3 = body[5]
	f.GroupFlag = (f.A3 & 0x01) != 0
	f.MSA = f.A3 >> 1
	f.AFN = body[6]
	f.SEQ = body[7]
	f.TpV = (f.SEQ & 0x80) != 0
	f.FIR = (f.SEQ & 0x40) != 0
	f.FIN = (f.SEQ & 0x20) != 0
	f.CON = (f.SEQ & 0x10) != 0
	f.SEQNum = f.SEQ & 0x0F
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
		if have < 6 {
			if _, err := io.ReadFull(r, h[have:6]); err != nil {
				return nil, err
			}
			have = 6
		}
		if h[5] == 0x68 && h[1] == h[3] && h[2] == h[4] {
			rawL := binary.LittleEndian.Uint16(h[1:3])
			if (rawL & 0x03) == 0x02 {
				L := int(rawL >> 2)
				if L >= minUserLen && L <= maxUserLen {
					rest := make([]byte, L+2)
					if _, err := io.ReadFull(r, rest); err != nil {
						return nil, err
					}
					return append(h[:], rest...), nil
				}
			}
		}
		// Slide 1 byte instead of discarding h[1:6].
		copy(h[:], h[1:6])
		have = 5
	}
}

func AFNName(afn byte) string {
	switch afn {
	case AFNConfirm:
		return "确认/否认"
	case AFNReset:
		return "复位"
	case AFNLinkTest:
		return "链路接口检测"
	case 0x03:
		return "中继站命令"
	case AFNSetParam:
		return "设置参数"
	case 0x05:
		return "控制命令"
	case 0x06:
		return "身份认证及密钥协商"
	case 0x08:
		return "请求被级联终端主动上报"
	case 0x09:
		return "请求终端配置"
	case AFNGetParam:
		return "查询参数"
	case 0x0B:
		return "请求任务数据"
	case AFNClass1:
		return "请求1类数据(实时)"
	case AFNClass2:
		return "请求2类数据(历史)"
	case AFNClass3:
		return "请求3类数据(事件)"
	case 0x0F:
		return "文件传输"
	case AFNTransFwd:
		return "数据转发(透明转发)"
	default:
		return fmt.Sprintf("AFN 0x%02X", afn)
	}
}

func clientCtrlForAFN(afn byte) byte {
	switch afn {
	case AFNConfirm:
		return 0x00 // DIR=0, PRM=0, FC=0 (确认)
	case AFNReset:
		return 0x41 // DIR=0, PRM=1, FCB=0, FCV=0, FC=1 (复位命令)
	case AFNLinkTest:
		return 0x49 // DIR=0, PRM=1, FC=9 (链路测试)
	case AFNClass2:
		return 0x4B // DIR=0, PRM=1, FC=11 (请求2级数据)
	default:
		return 0x4A // DIR=0, PRM=1, FC=10 (请求1级数据/确认服务)
	}
}

func defaultPayloadForAFN(afn byte) []byte {
	switch afn {
	case AFNClass1:
		return []byte{0x01, 0x00, 0x01, 0x03} // p1 / F25
	case AFNSetParam:
		// p0 / F1: RTS=1(20ms), delay=5min, timeout=10s retries=2, CON=0, heartbeat=5min
		return []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x05, 0x0A, 0x20, 0x00, 0x05}
	default:
		return []byte{0x00, 0x00, 0x01, 0x00} // p0 / F1
	}
}

func frameFC(f Frame, derr error) string {
	if derr != nil && len(f.Raw) < 16 {
		return "ERR"
	}
	if derr != nil && (f.Raw[0] != 0x68 || f.Raw[5] != 0x68 || f.Raw[1] != f.Raw[3] || f.Raw[2] != f.Raw[4] || f.LFlag != 0x02) {
		return "ERR"
	}
	return fmt.Sprintf("AFN=0x%02X", f.AFN)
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
	} else {
		c.Region = normRegion(c.Region)
	}
}
func (c *ServerConfig) validate() error {
	if c.TermID == 0 {
		return errors.New("终端地址 A2 不能为 0 (0000H 为无效地址)")
	}
	return nil
}

type Server struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)
	mu         sync.RWMutex
	cfg        ServerConfig
	commParam  [6]byte // AFN=0x04/0x0A F1 persisted 6-byte communication parameter (byte[5]=heartbeat min)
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
	return &Server{
		host:       host,
		openStream: core.OpenSerial,
		cfg:        DefaultServerConfig(),
		commParam:  [6]byte{0x01, 0x05, 0x0A, 0x20, 0x00, 0x01}, // default heartbeat 1 min
		conns:      make(map[net.Conn]struct{}),
	}
}
func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	if cfg.TermID == 0 {
		cfg.TermID = 1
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
		return errors.New("Q/GDW 1376.1 服务端已在运行")
	}
	s.mu.Unlock()
	if cfg.Mode == "serial" {
		if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
			s.logSys("ERROR", err.Error(), true)
			return err
		}
		port, err := s.openStream(cfg.SerialConfig)
		if err != nil {
			s.logSys("ERROR", err.Error(), true)
			return err
		}
		stopCh := make(chan struct{})
		s.mu.Lock()
		if s.running {
			s.mu.Unlock()
			_ = port.Close()
			return errors.New("Q/GDW 1376.1 服务端已在运行")
		}
		s.cfg, s.port, s.stopCh, s.running = cfg, port, stopCh, true
		s.wg.Add(1)
		go s.serveSerial(port, stopCh, cfg.PortName)
		s.mu.Unlock()
		s.logSys("START", "Q/GDW 1376.1 服务端已打开串口 "+cfg.PortName, false)
		return nil
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf("监听 %s 失败: %v", addr, err), true)
		return err
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		_ = ln.Close()
		return errors.New("Q/GDW 1376.1 服务端已在运行")
	}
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
	defer sr.Close()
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

func buildF25Payload(cfg ServerConfig, da []byte) []byte {
	out := make([]byte, 0, 4+f25DataLen)
	if len(da) >= 2 {
		out = append(out, da[0], da[1])
	} else {
		out = append(out, 0x01, 0x00) // p1
	}
	out = append(out, 0x01, 0x03) // F25
	out = append(out, encodeA15(time.Now())...)
	// Active power: total, A, B, C (A.9, 3B each)
	out = append(out, encodeA9(cfg.ActivePwr)...)
	out = append(out, encodeA9(cfg.ActivePwr)...)
	out = append(out, encodeA9(0)...)
	out = append(out, encodeA9(0)...)
	// Reactive power: total, A, B, C (A.9, 3B each)
	out = append(out, encodeA9(0)...)
	out = append(out, encodeA9(0)...)
	out = append(out, encodeA9(0)...)
	out = append(out, encodeA9(0)...)
	// Power factor: total, A, B, C (A.5, 2B each, unit %)
	out = append(out, encodeA5(98.5)...)
	out = append(out, encodeA5(98.5)...)
	out = append(out, encodeA5(0)...)
	out = append(out, encodeA5(0)...)
	// Voltage: A, B, C (A.7, 2B each, unit V)
	out = append(out, encodeA7(cfg.VoltageA)...)
	out = append(out, encodeA7(cfg.VoltageA)...)
	out = append(out, encodeA7(cfg.VoltageA)...)
	// Current: A, B, C, zero-seq (A.25, 3B each, unit A)
	out = append(out, encodeA25(cfg.CurrentA)...)
	out = append(out, encodeA25(0)...)
	out = append(out, encodeA25(0)...)
	out = append(out, encodeA25(0)...)
	// Apparent power: total, A, B, C (A.9, 3B each, unit kVA, non-negative magnitude)
	apparent := cfg.VoltageA * math.Abs(cfg.CurrentA) / 1000.0
	out = append(out, encodeA9(apparent)...)
	out = append(out, encodeA9(apparent)...)
	out = append(out, encodeA9(0)...)
	out = append(out, encodeA9(0)...)
	return out
}

func (s *Server) processRaw(raw []byte, peer string, writeFn func([]byte) (int, error)) bool {
	s.rxCnt.Add(1)
	sum, fields, isErr := DescribeFrame(raw)
	f, derr := DecodeFrame(raw)
	fcLabel := frameFC(f, derr)
	if derr != nil {
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: true})
		return true
	}
	cfg := s.GetConfig()
	if f.TermID == 0 {
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum + " (无效终端地址0000H已忽略)", RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: true})
		return true
	}
	isBroadcast := f.GroupFlag && f.TermID == 0xFFFF
	regionMatch := strings.EqualFold(f.Region, normRegion(cfg.Region))
	addrMatch := regionMatch && (f.TermID == cfg.TermID || isBroadcast)
	if !addrMatch {
		// Silently drop address mismatch without reply.
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum + " (地址不匹配已忽略)", RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: false})
		return true
	}
	if f.Dir && f.AFN != AFNLinkTest {
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum + " (方向位DIR=1非主站下行已忽略)", RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: true})
		return true
	}

	// Execute applicable state update (including broadcast AFN=0x04).
	if f.AFN == AFNSetParam && len(f.Payload) >= 5 {
		_, fn := decodeDT(f.Payload[2:4])
		data := f.Payload[4:]
		if fn == 1 {
			s.mu.Lock()
			if len(data) >= 6 {
				copy(s.commParam[:], data[:6])
			} else if len(data) >= 1 {
				// Compact heartbeat update compatibility
				s.commParam[5] = data[0]
			}
			s.mu.Unlock()
		}
	}

	note := ""
	if isBroadcast {
		note = " (广播报文已处理，按规范不应答)"
	} else if f.AFN == AFNLinkTest && f.Dir {
		note = " (终端发起链路检测，返回认可)"
	}
	s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum + note, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr})
	if isBroadcast {
		return true
	}

	rspCtrl := byte(0x88) // DIR=1, PRM=0, FC=8 (user data response)
	rspAFN := AFNConfirm
	rspPayload := []byte{0x00, 0x00, 0x01, 0x00} // p0, F1 confirm all
	switch f.AFN {
	case AFNConfirm, AFNReset, AFNLinkTest, AFNSetParam:
		rspCtrl = 0x80 // DIR=1, PRM=0, FC=0 (认可)
	case AFNClass1:
		rspAFN = AFNClass1
		fn := 25
		var da []byte
		if len(f.Payload) >= 4 {
			da = f.Payload[0:2]
			_, fn = decodeDT(f.Payload[2:4])
		}
		if fn == 2 {
			rspPayload = append([]byte{0x00, 0x00, 0x02, 0x00}, encodeA1(time.Now())...)
		} else {
			rspPayload = buildF25Payload(cfg, da)
		}
	case AFNGetParam:
		rspAFN = AFNGetParam
		s.mu.RLock()
		cp := s.commParam
		s.mu.RUnlock()
		rspPayload = append([]byte{0x00, 0x00, 0x01, 0x00}, cp[:]...)
	case AFNClass2:
		rspAFN = AFNClass2
		da := []byte{0x01, 0x00}
		if len(f.Payload) >= 2 {
			da = f.Payload[0:2]
		}
		rspPayload = append(append([]byte(nil), da...), 0x01, 0x00)
		rspPayload = append(rspPayload, core.EncodeBCDDigits("00012345", 4, true)...)
	case AFNClass3:
		rspAFN = AFNClass3
		rspPayload = []byte{0x00, 0x00, 0x01, 0x00, 0x00}
	case AFNTransFwd:
		rspAFN = AFNTransFwd
		rspPayload = append([]byte(nil), f.Payload...)
	default:
		rspCtrl = 0x80
		rspPayload = []byte{0x00, 0x00, 0x02, 0x00} // F2 deny unsupported AFN
	}
	rsp := EncodeFrame(rspCtrl, cfg.Region, cfg.TermID, f.A3, rspAFN, (f.SEQ&0x0F)|0x60, rspPayload)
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
	hb := s.commParam[5]
	s.mu.RUnlock()
	return map[string]any{"activeConns": ac, "totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load(), "heartbeatMin": hb}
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
	} else {
		c.Region = normRegion(c.Region)
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}
func (c *ClientConfig) validate() error {
	if c.TermID == 0 {
		return errors.New("终端地址 A2 不能为 0 (0000H 为无效地址)")
	}
	return nil
}

type Client struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)
	mu         sync.RWMutex
	ioMu       sync.Mutex
	cfg        ClientConfig
	lastErr    string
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
	cfg, t, son, le := c.cfg, c.tcp, c.serialOn, c.lastErr
	c.mu.RUnlock()
	if cfg.Mode == "serial" {
		st := core.ConnStateStopped
		if son {
			st = core.ConnStateConnected
		}
		return map[string]any{"state": st, "lastError": le, "connected": son, "mode": "serial", "portName": cfg.PortName}
	}
	st, lastErr, conn, peer := core.ConnStateStopped, le, false, ""
	if t != nil {
		st, lastErr, conn, peer = t.State()
	}
	return map[string]any{"state": st, "lastError": lastErr, "connected": conn, "mode": "tcp", "peer": peer}
}
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	if err := cfg.validate(); err != nil {
		c.setLastErr(err.Error())
		c.logSys("ERROR", err.Error(), true)
		return err
	}
	c.mu.Lock()
	if c.tcp != nil || c.serialOn {
		c.mu.Unlock()
		return errors.New("Q/GDW 1376.1 客户端已在运行，请先停止")
	}
	c.cfg = cfg
	c.lastErr = ""
	c.mu.Unlock()
	if cfg.Mode == "serial" {
		if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
			c.setLastErr(err.Error())
			c.logSys("ERROR", err.Error(), true)
			return err
		}
		port, err := c.openStream(cfg.SerialConfig)
		if err != nil {
			c.setLastErr(err.Error())
			c.logSys("ERROR", err.Error(), true)
			return err
		}
		c.mu.Lock()
		if c.tcp != nil || c.serialOn {
			c.mu.Unlock()
			_ = port.Close()
			return errors.New("Q/GDW 1376.1 客户端已在运行，请先停止")
		}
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
				c.setLastErr("")
				c.logSys("RECONNECT", "已自动重连到终端 "+peer, false)
			} else {
				c.setLastErr(err.Error())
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
		c.mu.Lock()
		if c.tcp == cli {
			c.tcp = nil
		}
		c.lastErr = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf("连接 %s 失败: %v", addr, err), true)
		return err
	}
	c.logSys("CONNECT", "已连接到 Q/GDW 1376.1 终端 "+peer, false)
	return nil
}
func (c *Client) Stop() error {
	c.mu.Lock()
	t, port, sr, stopCh := c.tcp, c.port, c.sr, c.stopCh
	c.tcp, c.port, c.sr, c.stopCh, c.serialOn = nil, nil, nil, nil, false
	c.mu.Unlock()
	if t != nil {
		t.Stop(nil)
	}
	if sr != nil {
		sr.Close()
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
	pseq := byte(c.seq.Add(1) & 0x0F)
	seq := pseq | 0x70 // FIR=1, FIN=1, CON=1
	if afn == AFNConfirm {
		seq = pseq | 0x60
	}
	ctrl := clientCtrlForAFN(afn)
	a3 := byte(0x02) // MSA=1, GroupFlag=0
	tx := EncodeFrame(ctrl, cfg.Region, cfg.TermID, a3, afn, seq, payload)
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
			c.setLastErr(err.Error())
			c.logSys("ERROR", "串口发送失败: "+err.Error(), true)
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
		c.setLastErr(err.Error())
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	fcLabel := frameFC(rf, derr)
	var verr error
	if derr != nil {
		verr = derr
	} else {
		switch {
		case !rf.Dir:
			verr = errors.New("应答方向位 DIR 应为 1 (上行)")
		case !strings.EqualFold(rf.Region, normRegion(cfg.Region)):
			verr = fmt.Errorf("应答行政区划不匹配: 收到=%s 期望=%s", rf.Region, normRegion(cfg.Region))
		case rf.TermID != cfg.TermID:
			verr = fmt.Errorf("应答终端地址不匹配: 收到=%d 期望=%d", rf.TermID, cfg.TermID)
		case rf.SEQNum != pseq:
			verr = fmt.Errorf("应答帧序号不匹配: RSEQ=%d PSEQ=%d", rf.SEQNum, pseq)
		}
	}
	if verr != nil {
		rsum += " (" + verr.Error() + ")"
		c.setLastErr(verr.Error())
	} else {
		c.setLastErr("")
	}
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || verr != nil})
	return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": rsum}, verr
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
			AFN     byte   `json:"afn"`
			Payload string `json:"payloadHex"`
		}
		p.AFN = AFNClass1
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, fmt.Errorf("参数解析失败: %w", err)
			}
		}
		pl, err := core.ParseHexString(p.Payload)
		if err != nil {
			return nil, fmt.Errorf("数据单元 HEX 无效: %w", err)
		}
		if len(pl) == 0 {
			pl = defaultPayloadForAFN(p.AFN)
		}
		return ci.client.SendAFN(p.AFN, pl)
	default:
		return nil, fmt.Errorf("未知 Q/GDW 1376.1 客户端指令: %s", method)
	}
}
