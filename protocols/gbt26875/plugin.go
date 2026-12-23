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
	MaxAppLen            = 1024
)

const (
	CmdControl  byte = 0x01 // 控制命令（含时间同步）
	CmdTimeSync byte = 0x01
	CmdSendData byte = 0x02 // 发送数据
	CmdConfirm  byte = 0x03 // 确认
	CmdRequest  byte = 0x04 // 请求
	CmdResponse byte = 0x05 // 应答
	CmdDeny     byte = 0x06 // 否认
)

var broadcastAddr = [6]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "GB/T 26875.3",
		Description: "城市消防远程监控报警传输协议（TCP / UDP 双模、@@...## 帧、累加校验和、火警/故障/操作/配置/模拟量）",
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
	Seq     uint16
	VerMaj  byte
	VerMin  byte
	TimeTag [6]byte
	Src     [6]byte
	Dst     [6]byte
	Cmd     byte
	AppData []byte
	Raw     []byte
	CSValid bool
}

func parseAddr6(s string) ([6]byte, error) {
	var out [6]byte
	b, err := core.ParseHexString(s)
	if err != nil {
		return out, fmt.Errorf("6字节地址 HEX 无效: %w", err)
	}
	if len(b) != 6 {
		return out, fmt.Errorf("地址长度必须为 6 字节(12位 HEX)，当前=%dB", len(b))
	}
	copy(out[:], b)
	return out, nil
}

func EncodeFrameChecked(seq uint16, src, dst [6]byte, cmd byte, appData []byte) ([]byte, error) {
	if len(appData) > MaxAppLen {
		return nil, fmt.Errorf("GB/T 26875.3 应用数据单元超长: %dB (上限 %dB)", len(appData), MaxAppLen)
	}
	tt := encodeTimeTag(time.Now())
	ctrl := make([]byte, 25)
	binary.LittleEndian.PutUint16(ctrl[0:2], seq)
	ctrl[2], ctrl[3] = 1, 1 // major=1, user=1
	copy(ctrl[4:10], tt[:])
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
	return out, nil
}

// EncodeFrame returns nil if len(appData) > 1024; prefer EncodeFrameChecked.
func EncodeFrame(seq uint16, src, dst [6]byte, cmd byte, appData []byte) []byte {
	b, err := EncodeFrameChecked(seq, src, dst, cmd, appData)
	if err != nil {
		return nil
	}
	return b
}

func validateTimeTag(tt [6]byte) error {
	sec, min, hour, day, mon, yr := tt[0], tt[1], tt[2], tt[3], tt[4], tt[5]
	if sec > 59 || min > 59 || hour > 23 || day < 1 || day > 31 || mon < 1 || mon > 12 || yr > 99 {
		return fmt.Errorf("时间标签越界: %s", formatTimeTag(tt[:]))
	}
	return nil
}

func DecodeFrame(raw []byte) (Frame, error) {
	f := Frame{Raw: raw}
	if len(raw) < 30 || raw[0] != 0x40 || raw[1] != 0x40 || raw[len(raw)-2] != 0x23 || raw[len(raw)-1] != 0x23 {
		return f, errors.New("GB/T 26875.3 帧定界错误 (需 40 40 ... 23 23)")
	}
	ctrl := raw[2:27]
	appLen := int(binary.LittleEndian.Uint16(ctrl[22:24]))
	if appLen > MaxAppLen {
		return f, fmt.Errorf("应用数据单元超长: %dB (上限 %dB)", appLen, MaxAppLen)
	}
	if len(raw) != 30+appLen {
		return f, fmt.Errorf("应用数据长度不匹配: 声明=%d 实际=%d", appLen, len(raw)-30)
	}
	f.Seq = binary.LittleEndian.Uint16(ctrl[0:2])
	f.VerMaj, f.VerMin = ctrl[2], ctrl[3]
	copy(f.TimeTag[:], ctrl[4:10])
	copy(f.Src[:], ctrl[10:16])
	copy(f.Dst[:], ctrl[16:22])
	f.Cmd = ctrl[24]
	f.AppData = append([]byte(nil), raw[27:27+appLen]...)
	want := core.Sum8(raw[2 : 27+appLen])
	f.CSValid = (raw[27+appLen] == want)
	if !f.CSValid {
		return f, fmt.Errorf("累加和校验失败: 收到=0x%02X 期望=0x%02X", raw[27+appLen], want)
	}
	if f.VerMaj == 0 || f.VerMin == 0 {
		return f, fmt.Errorf("协议版本号无效: v%d.%d (主/次版本需大于 0)", f.VerMaj, f.VerMin)
	}
	if err := validateTimeTag(f.TimeTag); err != nil {
		return f, err
	}
	return f, nil
}

func ReadFrameTCP(r io.Reader) ([]byte, error) {
	var h [2]byte
	have := 0
	for {
		if have < 1 {
			if _, err := io.ReadFull(r, h[0:1]); err != nil {
				return nil, err
			}
			have = 1
		}
		if h[0] != 0x40 {
			copy(h[:], h[1:have])
			have--
			continue
		}
		if have < 2 {
			if _, err := io.ReadFull(r, h[1:2]); err != nil {
				return nil, err
			}
			have = 2
		}
		if h[1] == 0x40 {
			break
		}
		h[0] = h[1]
		have = 1
	}
	ctrl := make([]byte, 25)
	if _, err := io.ReadFull(r, ctrl); err != nil {
		return nil, err
	}
	appLen := int(binary.LittleEndian.Uint16(ctrl[22:24]))
	if appLen > MaxAppLen {
		return nil, fmt.Errorf("非法应用数据长度: %d (上限 %d)", appLen, MaxAppLen)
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
		return "控制命令(时间同步)"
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

func frameFC(raw []byte, f Frame, derr error) string {
	if derr != nil && (len(raw) < 30 || raw[0] != 0x40 || raw[1] != 0x40 || raw[len(raw)-2] != 0x23 || raw[len(raw)-1] != 0x23) {
		return "ERR"
	}
	return fmt.Sprintf("0x%02X", f.Cmd)
}

func validateSendDataPayload(app []byte) error {
	if len(app) < 2 {
		return errors.New("应用数据长度不足(至少含类型标志+对象数目)")
	}
	tid, cnt := app[0], int(app[1])
	if cnt == 0 {
		return errors.New("信息对象数目不能为 0")
	}
	bodyLen := len(app) - 2
	switch tid {
	case 1: // 系统状态: 4B + 6B time
		if bodyLen != cnt*10 {
			return fmt.Errorf("Type 1 长度不符: %dB (期望 %dB)", bodyLen, cnt*10)
		}
	case 2: // 部件运行状态: 40B + 6B time
		if bodyLen != cnt*46 {
			return fmt.Errorf("Type 2 长度不符: %dB (期望 %dB)", bodyLen, cnt*46)
		}
	case 3: // 部件模拟量值: 10B + 6B time
		if bodyLen != cnt*16 {
			return fmt.Errorf("Type 3 长度不符: %dB (期望 %dB)", bodyLen, cnt*16)
		}
	case 21: // 用传运行状态: 1B + 6B time
		if bodyLen != cnt*7 {
			return fmt.Errorf("Type 21 长度不符: %dB (期望 %dB)", bodyLen, cnt*7)
		}
	case 24: // 用传操作信息: 2B + 6B time
		if bodyLen != cnt*8 {
			return fmt.Errorf("Type 24 长度不符: %dB (期望 %dB)", bodyLen, cnt*8)
		}
	case 26: // 用传配置情况 (Fig. 29): count=1, descLen(1B) + desc(L)
		if cnt != 1 || bodyLen < 1 || bodyLen != 1+int(app[2]) {
			return fmt.Errorf("Type 26 长度不符: count=%d bodyLen=%dB", cnt, bodyLen)
		}
	case 28: // 用传系统时间: 6B
		if cnt != 1 || bodyLen != 6 {
			return fmt.Errorf("Type 28 长度不符: count=%d bodyLen=%dB", cnt, bodyLen)
		}
	}
	return nil
}

func buildType2AlarmPayload() []byte {
	// Type 2 (Fig. 19): type(1) + cnt(1) + [sysType(1) sysAddr(1) compType(1) compAddr(4) status(2) desc(31) time(6)]
	out := make([]byte, 2+46)
	out[0], out[1] = 2, 1
	out[2], out[3], out[4] = 1, 1, 41 // 火灾报警系统, 地址1, 点型离子感烟探测器
	binary.LittleEndian.PutUint32(out[5:9], 0x00000001)
	binary.LittleEndian.PutUint16(out[9:11], 0x0002) // 火警位 bit1
	copy(out[11:42], []byte("1F Lobby Smoke Detector #01"))
	tt := encodeTimeTag(time.Now())
	copy(out[42:48], tt[:])
	return out
}

func buildType3AnalogPayload() []byte {
	// Type 3 (Fig. 20): type(1) + cnt(1) + [sysType(1) sysAddr(1) compType(1) compAddr(4) analogType(1) val(2 LE signed) time(6)]
	out := make([]byte, 2+16)
	out[0], out[1] = 3, 1
	out[2], out[3], out[4] = 1, 1, 30 // 感温探测器
	binary.LittleEndian.PutUint32(out[5:9], 0x00000002)
	out[9] = 3 // 温度 (0.1℃)
	binary.LittleEndian.PutUint16(out[10:12], uint16(256))
	tt := encodeTimeTag(time.Now())
	copy(out[12:18], tt[:])
	return out
}

func buildType21StatusPayload() []byte {
	out := make([]byte, 2+7)
	out[0], out[1], out[2] = 21, 1, 0x01 // 正常监视状态
	tt := encodeTimeTag(time.Now())
	copy(out[3:9], tt[:])
	return out
}

func buildType24OpPayload() []byte {
	out := make([]byte, 2+8)
	out[0], out[1] = 24, 1
	out[2], out[3] = 0x02, 0x01 // 消音/复位操作, 操作员 1
	tt := encodeTimeTag(time.Now())
	copy(out[4:10], tt[:])
	return out
}

func buildType26ConfigPayload() []byte {
	desc := []byte("ProtocolSim Fire Transmission Unit v1.1")
	out := make([]byte, 3+len(desc))
	out[0], out[1], out[2] = 26, 1, byte(len(desc))
	copy(out[3:], desc)
	return out
}

func buildRequestResponsePayload(reqApp []byte) ([]byte, bool) {
	if len(reqApp) < 1 {
		return nil, false
	}
	switch reqApp[0] {
	case 61, 1:
		out := make([]byte, 2+10)
		out[0], out[1] = 1, 1
		out[2], out[3] = 1, 1
		binary.LittleEndian.PutUint16(out[4:6], 0x0001)
		tt := encodeTimeTag(time.Now())
		copy(out[6:12], tt[:])
		return out, true
	case 63, 3:
		return buildType3AnalogPayload(), true
	case 81, 21:
		return buildType21StatusPayload(), true
	case 84, 24:
		return buildType24OpPayload(), true
	case 86, 26:
		return buildType26ConfigPayload(), true
	case 88, 28:
		out := make([]byte, 2+6)
		out[0], out[1] = 28, 1
		tt := encodeTimeTag(time.Now())
		copy(out[2:8], tt[:])
		return out, true
	default:
		return nil, false
	}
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
	LocalAddr string `json:"localAddr"` // 6B HEX (12 chars)
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{Host: "0.0.0.0", Port: DefaultPort, Transport: "tcp", LocalAddr: "020000000000"}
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
	if strings.TrimSpace(c.LocalAddr) == "" {
		c.LocalAddr = "020000000000"
	}
}
func (c *ServerConfig) validate() error {
	_, err := parseAddr6(c.LocalAddr)
	return err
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
	if _, err := parseAddr6(cfg.LocalAddr); err != nil {
		cfg.LocalAddr = "020000000000"
	}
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
	if err := cfg.validate(); err != nil {
		s.logSys("ERROR", err.Error(), true)
		return err
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("GB/T 26875.3 服务端已在运行")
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
			return errors.New("GB/T 26875.3 服务端已在运行")
		}
		s.cfg, s.pc, s.stopCh, s.running = cfg, pc, make(chan struct{}), true
		s.wg.Add(1)
		go s.serveUDP(pc)
		s.mu.Unlock()
		s.logSys("START", "GB/T 26875.3 服务端启动，监听 UDP "+pc.LocalAddr().String(), false)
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
		return errors.New("GB/T 26875.3 服务端已在运行")
	}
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
			rf, derr := DecodeFrame(rsp)
			s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: frameFC(rsp, rf, derr), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr || derr != nil})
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
				s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: addr.String(), FC: frameFC(rsp, rf, derr), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr || derr != nil})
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
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: true})
		return nil
	}
	cfg := s.GetConfig()
	localAddr, _ := parseAddr6(cfg.LocalAddr)
	if f.Dst != localAddr && f.Dst != broadcastAddr {
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum + " (目的地址不匹配已忽略)", RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: false})
		return nil
	}
	s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fcLabel, Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr})

	reply := func(cmd byte, app []byte) []byte {
		rsp, err := EncodeFrameChecked(f.Seq, localAddr, f.Src, cmd, app)
		if err != nil {
			s.logSys("ERROR", err.Error(), true)
			return nil
		}
		return rsp
	}

	switch f.Cmd {
	case CmdControl:
		return reply(CmdConfirm, nil)
	case CmdSendData:
		if err := validateSendDataPayload(f.AppData); err != nil {
			s.logSys("ERROR", "发送数据载荷无效，返回否认(0x06): "+err.Error(), true)
			return reply(CmdDeny, nil)
		}
		tid := f.AppData[0]
		tt := typeIDName(tid)
		s.mu.Lock()
		s.alarms = append([]AlarmRecord{{Time: time.Now().Format("15:04:05"), Seq: f.Seq, TypeID: tid, TypeTxt: tt, Detail: core.FormatHexBytes(f.AppData), Peer: peer}}, s.alarms...)
		if len(s.alarms) > 100 {
			s.alarms = s.alarms[:100]
		}
		s.mu.Unlock()
		s.emitData()
		return reply(CmdConfirm, nil)
	case CmdRequest:
		app, ok := buildRequestResponsePayload(f.AppData)
		if !ok {
			return reply(CmdDeny, nil)
		}
		return reply(CmdResponse, app)
	default:
		return reply(CmdDeny, nil)
	}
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
		return map[string]any{"config": si.server.GetConfig(), "configPath": cp, "defaultConfigPath": dp, "alarms": si.server.ListAlarms(), "stats": si.server.Stats()}, nil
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
		return nil, fmt.Errorf("未知 GB/T 26875.3 服务端指令: %s", method)
	}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	SrcAddr             string `json:"srcAddr"` // 6B HEX
	DstAddr             string `json:"dstAddr"` // 6B HEX
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	TimeoutMs           int    `json:"timeoutMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp",
		SrcAddr: "010000000000", DstAddr: "020000000000",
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
	if strings.TrimSpace(c.SrcAddr) == "" {
		c.SrcAddr = "010000000000"
	}
	if strings.TrimSpace(c.DstAddr) == "" {
		c.DstAddr = "020000000000"
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 3000
	}
}
func (c *ClientConfig) validate() error {
	if _, err := parseAddr6(c.SrcAddr); err != nil {
		return fmt.Errorf("源地址错误: %w", err)
	}
	if _, err := parseAddr6(c.DstAddr); err != nil {
		return fmt.Errorf("目的地址错误: %w", err)
	}
	return nil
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
	if err := cfg.validate(); err != nil {
		c.setLastErr(err.Error())
		c.logSys("ERROR", err.Error(), true)
		return err
	}
	c.mu.Lock()
	if c.tcp != nil || c.udpConn != nil {
		c.mu.Unlock()
		return errors.New("GB/T 26875.3 客户端已在运行，请先停止")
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
			return errors.New("GB/T 26875.3 客户端已在运行，请先停止")
		}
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
				c.setLastErr("")
				c.logSys("RECONNECT", "已自动重连到监控中心 "+peer, false)
			} else {
				c.setLastErr(err.Error())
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
		c.mu.Lock()
		if c.tcp == cli {
			c.tcp = nil
		}
		c.lastErr = err.Error()
		c.mu.Unlock()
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
	src, err := parseAddr6(cfg.SrcAddr)
	if err != nil {
		return nil, err
	}
	dst, err := parseAddr6(cfg.DstAddr)
	if err != nil {
		return nil, err
	}
	seq := uint16(c.seq.Add(1))
	tx, err := EncodeFrameChecked(seq, src, dst, cmd, appData)
	if err != nil {
		c.setLastErr(err.Error())
		return nil, err
	}
	tsum, tfields, _ := DescribeFrame(tx)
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
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", cmd), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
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
			return nil, errors.New("请先连接监控中心")
		}
		rx, err = t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(p string) {
			c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: p, FC: fmt.Sprintf("0x%02X", cmd), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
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
		wantCmd := CmdConfirm
		if cmd == CmdRequest {
			wantCmd = CmdResponse
		}
		switch {
		case rf.Seq != seq:
			verr = fmt.Errorf("应答流水号不匹配: 收到=%d 期望=%d", rf.Seq, seq)
		case rf.Src != dst || rf.Dst != src:
			verr = errors.New("应答源/目的地址未按规范对调")
		case rf.Cmd == CmdDeny:
			verr = fmt.Errorf("对端返回否认应答 (Cmd=0x%02X)", rf.Cmd)
		case rf.Cmd != wantCmd:
			verr = fmt.Errorf("应答命令字不匹配: 收到=0x%02X 期望=0x%02X", rf.Cmd, wantCmd)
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
	case "send_time_sync":
		tt := encodeTimeTag(time.Now())
		return ci.client.Send(CmdTimeSync, append([]byte{90, 1}, tt[:]...))
	case "send_alarm":
		return ci.client.Send(CmdSendData, buildType2AlarmPayload())
	case "send_status":
		return ci.client.Send(CmdSendData, buildType21StatusPayload())
	case "send_operation":
		return ci.client.Send(CmdSendData, buildType24OpPayload())
	case "send_analog":
		return ci.client.Send(CmdSendData, buildType3AnalogPayload())
	case "send_config":
		return ci.client.Send(CmdSendData, buildType26ConfigPayload())
	case "send_request":
		var p struct {
			TypeID byte `json:"typeId"`
		}
		p.TypeID = 81
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, fmt.Errorf("参数解析失败: %w", err)
			}
		}
		return ci.client.Send(CmdRequest, []byte{p.TypeID, 1, 0})
	default:
		return nil, fmt.Errorf("未知 GB/T 26875.3 客户端指令: %s", method)
	}
}
