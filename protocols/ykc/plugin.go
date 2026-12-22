package ykc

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
	ProtocolID           = "ykc"
	DefaultPort          = 8768
	ServerConfigFileName = "ykc-server.json"
)

const (
	TypeLoginReq      byte = 0x01
	TypeLoginAck      byte = 0x02
	TypeHeartbeatReq  byte = 0x03
	TypeHeartbeatAck  byte = 0x04
	TypeBillingChkReq byte = 0x05
	TypeBillingChkAck byte = 0x06
	TypeBillingReq    byte = 0x09
	TypeBillingAck    byte = 0x0A
	TypeReadRealtime  byte = 0x12
	TypeRealtimeData  byte = 0x13
	TypeStartReply    byte = 0x33
	TypeStartCmd      byte = 0x34
	TypeStopReply     byte = 0x35
	TypeStopCmd       byte = 0x36
	TypeTradeRecord   byte = 0x3B
	TypeTradeAck      byte = 0x40
	TypeTimeSyncAck   byte = 0x55
	TypeTimeSyncCmd   byte = 0x56
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "云快充 (YKC)",
		Description: "国内主流充电桩接入协议 V1.5/V1.6（TCP 8768、0x68 帧/奇偶类型/CRC16-0x180D 小端、登录/心跳/监测/启停/交易记录）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "V1.5 / V1.6",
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
	Seq      uint16
	Encrypt  byte
	Type     byte
	Body     []byte
	Raw      []byte
	CRCValid bool
}

func EncodeFrame(seq uint16, frameType byte, body []byte) []byte {
	n := len(body)
	payload := make([]byte, 4+n)
	binary.LittleEndian.PutUint16(payload[0:2], seq)
	payload[2] = 0x00 // unencrypted
	payload[3] = frameType
	copy(payload[4:], body)
	crc := core.CRC16YKC(payload)
	out := make([]byte, 0, 2+len(payload)+2)
	out = append(out, 0x68, byte(len(payload)))
	out = append(out, payload...)
	out = append(out, byte(crc&0xFF), byte(crc>>8))
	return out
}

func DecodeFrame(raw []byte) (Frame, error) {
	f := Frame{Raw: raw}
	if len(raw) < 8 || raw[0] != 0x68 {
		return f, errors.New("YKC 帧头错误或过短")
	}
	dlen := int(raw[1])
	if dlen < 4 || len(raw) != dlen+4 {
		return f, fmt.Errorf("YKC 长度不匹配: Len=%d 实际=%d", dlen, len(raw)-4)
	}
	payload := raw[2 : 2+dlen]
	gotCRC := binary.LittleEndian.Uint16(raw[2+dlen:])
	wantCRC := core.CRC16YKC(payload)
	f.Seq = binary.LittleEndian.Uint16(payload[0:2])
	f.Encrypt = payload[2]
	f.Type = payload[3]
	f.Body = append([]byte(nil), payload[4:]...)
	f.CRCValid = (gotCRC == wantCRC)
	if !f.CRCValid {
		return f, fmt.Errorf("CRC16-180D 校验失败: 收到=0x%04X 期望=0x%04X", gotCRC, wantCRC)
	}
	return f, nil
}

func ReadFrame(r io.Reader) ([]byte, error) {
	var h [2]byte
	for {
		if _, err := io.ReadFull(r, h[:1]); err != nil {
			return nil, err
		}
		if h[0] == 0x68 {
			break
		}
	}
	if _, err := io.ReadFull(r, h[1:2]); err != nil {
		return nil, err
	}
	dlen := int(h[1])
	rest := make([]byte, dlen+2)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return append(h[:], rest...), nil
}

func TypeName(t byte) string {
	switch t {
	case TypeLoginReq:
		return "登录认证请求"
	case TypeLoginAck:
		return "登录认证应答"
	case TypeHeartbeatReq:
		return "心跳包"
	case TypeHeartbeatAck:
		return "心跳应答"
	case TypeBillingChkReq:
		return "计费模型验证"
	case TypeBillingChkAck:
		return "计费模型验证应答"
	case TypeBillingReq:
		return "计费模型请求"
	case TypeBillingAck:
		return "计费模型下发"
	case TypeReadRealtime:
		return "读取实时监测"
	case TypeRealtimeData:
		return "实时监测数据"
	case TypeStartCmd:
		return "远程启动充电"
	case TypeStartReply:
		return "启动充电回复"
	case TypeStopCmd:
		return "远程停机"
	case TypeStopReply:
		return "停机回复"
	case TypeTradeRecord:
		return "交易记录上报"
	case TypeTradeAck:
		return "交易记录确认"
	case TypeTimeSyncCmd:
		return "对时设置"
	case TypeTimeSyncAck:
		return "对时应答"
	default:
		return fmt.Sprintf("帧类型 0x%02X", t)
	}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if len(raw) < 8 {
		m := "YKC 短/异常帧"
		if err != nil {
			m = err.Error()
		}
		return m, []core.FieldDetail{{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: m}}, true
	}
	dir := "平台→桩(偶)"
	if f.Type%2 == 1 {
		dir = "桩→平台(奇)"
	}
	sum := fmt.Sprintf("0x%02X %s [%s] Seq=%d", f.Type, TypeName(f.Type), dir, f.Seq)
	fields := []core.FieldDetail{
		{Name: "起始标志", Raw: "68", Value: "YKC 1.5/1.6"},
		{Name: "数据长度", Raw: fmt.Sprintf("%02X", raw[1]), Value: fmt.Sprintf("%dB", raw[1])},
		{Name: "序列号", Raw: fmt.Sprintf("%04X", f.Seq), Value: fmt.Sprintf("%d", f.Seq)},
		{Name: "加密标志", Raw: fmt.Sprintf("%02X", f.Encrypt), Value: map[byte]string{0: "不加密", 1: "3DES"}[f.Encrypt]},
		{Name: "帧类型", Raw: fmt.Sprintf("%02X", f.Type), Value: TypeName(f.Type) + " (" + dir + ")"},
		{Name: "CRC16(180D)", Raw: core.FormatHexBytes(raw[len(raw)-2:]), Value: map[bool]string{true: "通过", false: "失败"}[f.CRCValid]},
	}
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil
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

type PileRecord struct {
	PileNo   string  `json:"pileNo"`
	GunNo    uint8   `json:"gunNo"`
	Online   bool    `json:"online"`
	Status   string  `json:"status"`
	Voltage  float64 `json:"voltage"`
	Current  float64 `json:"current"`
	SOC      uint8   `json:"soc"`
	Energy   float64 `json:"energy"`
	LastSeen string  `json:"lastSeen"`
	Peer     string  `json:"peer"`
	Trades   uint64  `json:"trades"`
}

type Server struct {
	host    core.Host
	mu      sync.RWMutex
	cfg     ServerConfig
	running bool
	ln      net.Listener
	stopCh  chan struct{}
	conns   map[net.Conn]struct{}
	piles   map[string]*PileRecord
	rxCnt   atomic.Uint64
	txCnt   atomic.Uint64
	wg      sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{host: host, cfg: DefaultServerConfig(), conns: make(map[net.Conn]struct{}), piles: make(map[string]*PileRecord)}
}
func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}
func (s *Server) ListPiles() []PileRecord {
	s.mu.RLock()
	out := make([]PileRecord, 0, len(s.piles))
	for _, p := range s.piles {
		out = append(out, *p)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].PileNo < out[j].PileNo })
	return out
}
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	ac, pc := len(s.conns), len(s.piles)
	s.mu.RUnlock()
	return map[string]any{"activeConns": ac, "piles": pc, "totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load()}
}
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("云快充服务端已在运行")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.cfg, s.ln, s.stopCh, s.running = cfg, ln, make(chan struct{}), true
	s.wg.Add(1)
	go s.acceptLoop(ln)
	s.mu.Unlock()
	s.logSys("START", "云快充 YKC 服务端启动，监听 "+ln.Addr().String(), false)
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
	s.logSys("STOP", "云快充 YKC 服务端已停止", false)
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
		s.logSys("CONNECT", "充电桩已连接: "+peer, false)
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
		s.logSys("DISCONNECT", "充电桩已断开: "+peer, false)
		s.emitData()
		s.wg.Done()
	}()
	for {
		raw, err := ReadFrame(conn)
		if err != nil {
			return
		}
		s.rxCnt.Add(1)
		sum, fields, isErr := DescribeFrame(raw)
		f, derr := DecodeFrame(raw)
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", f.Type), Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil})
		if derr != nil {
			continue
		}
		rsp := s.handleFrame(f, peer)
		if len(rsp) == 0 {
			continue
		}
		if _, werr := conn.Write(rsp); werr != nil {
			return
		}
		s.txCnt.Add(1)
		rsum, rfields, rerr := DescribeFrame(rsp)
		rf, _ := DecodeFrame(rsp)
		s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", rf.Type), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
		s.emitData()
	}
}
func (s *Server) handleFrame(f Frame, peer string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	pileNo := "00000000000001"
	if len(f.Body) >= 7 {
		pileNo = core.DecodeBCDDigits(f.Body[:7], false)
	}
	if f.Type == TypeRealtimeData && len(f.Body) >= 23 {
		pileNo = core.DecodeBCDDigits(f.Body[16:23], false)
	}
	if f.Type == TypeTradeRecord && len(f.Body) >= 23 {
		pileNo = core.DecodeBCDDigits(f.Body[16:23], false)
	}
	pr, ok := s.piles[pileNo]
	if !ok {
		pr = &PileRecord{PileNo: pileNo, GunNo: 1, Status: "空闲"}
		s.piles[pileNo] = pr
	}
	pr.Peer = peer
	pr.LastSeen = time.Now().Format("15:04:05")
	switch f.Type {
	case TypeLoginReq:
		pr.Online = true
		body := append(core.EncodeBCDDigits(pileNo, 7, false), 0x00) // 0x00=login ok
		return EncodeFrame(f.Seq, TypeLoginAck, body)
	case TypeHeartbeatReq:
		gun := byte(1)
		if len(f.Body) >= 8 {
			gun = f.Body[7]
		}
		pr.GunNo = gun
		return EncodeFrame(f.Seq, TypeHeartbeatAck, append(core.EncodeBCDDigits(pileNo, 7, false), gun, 0x00))
	case TypeBillingChkReq:
		body := append(core.EncodeBCDDigits(pileNo, 7, false), 0x01, 0x00, 0x01) // model ok
		return EncodeFrame(f.Seq, TypeBillingChkAck, body)
	case TypeBillingReq:
		body := append(core.EncodeBCDDigits(pileNo, 7, false), 0x01, 0x00)
		rates := make([]byte, 8) // simplified sample rates
		binary.LittleEndian.PutUint32(rates[0:4], 120000)
		binary.LittleEndian.PutUint32(rates[4:8], 40000)
		return EncodeFrame(f.Seq, TypeBillingAck, append(body, rates...))
	case TypeRealtimeData:
		if len(f.Body) >= 35 {
			pr.GunNo = f.Body[23]
			st := f.Body[24]
			pr.Status = map[byte]string{0: "离线", 1: "故障", 2: "空闲", 3: "充电中"}[st]
			pr.Voltage = float64(binary.LittleEndian.Uint16(f.Body[26:28])) / 10.0
			pr.Current = float64(binary.LittleEndian.Uint16(f.Body[28:30])) / 10.0
			pr.SOC = f.Body[30]
			pr.Energy = float64(binary.LittleEndian.Uint32(f.Body[31:35])) / 10000.0
		}
		return EncodeFrame(f.Seq, TypeReadRealtime, []byte{0x01})
	case TypeTradeRecord:
		pr.Trades++
		orderNo := make([]byte, 16)
		if len(f.Body) >= 16 {
			copy(orderNo, f.Body[:16])
		}
		return EncodeFrame(f.Seq, TypeTradeAck, append(orderNo, 0x00))
	default:
		return nil
	}
}
func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("ykc:data", map[string]any{"piles": s.ListPiles(), "stats": s.Stats()})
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
		return map[string]any{"config": si.server.GetConfig(), "configPath": si.cfgPath, "defaultConfigPath": si.defPath, "piles": si.server.ListPiles(), "stats": si.server.Stats()}, nil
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
		return nil, fmt.Errorf("未知 YKC 服务端指令: %s", method)
	}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	PileNo              string `json:"pileNo"`
	GunNo               uint8  `json:"gunNo"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	TimeoutMs           int    `json:"timeoutMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp",
		PileNo: "32010200000001", GunNo: 1,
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
	if strings.TrimSpace(c.PileNo) == "" {
		c.PileNo = "32010200000001"
	}
	if c.GunNo == 0 {
		c.GunNo = 1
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
		ReadFrame: func(conn net.Conn) ([]byte, error) { return ReadFrame(conn) },
		OnDisconnected: func(peer string, err error, _ bool) {
			c.logSys("DISCONNECT", fmt.Sprintf("与平台 %s 连接已断开: %v", peer, err), true)
		},
		OnReconnectResult: func(peer string, err error) {
			if err == nil {
				c.logSys("RECONNECT", "已自动重连到平台 "+peer, false)
			} else {
				c.logSys("ERROR", "自动重连失败: "+err.Error(), true)
			}
		},
		OnStateChange: func(string, string) {
			if c.host != nil {
				c.host.Emit("ykc:client_status", c.Status())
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
	c.logSys("CONNECT", "已连接到云快充平台 "+peer, false)
	return nil
}
func (c *Client) Stop() error {
	c.mu.Lock()
	t := c.tcp
	c.tcp = nil
	c.mu.Unlock()
	if t != nil {
		t.Stop(nil)
		c.logSys("STOP", "云快充客户端已断开并停止", false)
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
func (c *Client) Send(frameType byte, body []byte) (map[string]any, error) {
	c.mu.RLock()
	t, cfg := c.tcp, c.cfg
	c.mu.RUnlock()
	if t == nil {
		return nil, errors.New("请先连接平台")
	}
	tx := EncodeFrame(uint16(c.seq.Add(1)), frameType, body)
	tsum, tfields, _ := DescribeFrame(tx)
	rx, err := t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(peer string) {
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", frameType), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields})
	})
	if err != nil {
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	_, _, _, peer := t.State()
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", rx[5]), Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr})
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
	cfg := ci.client.GetConfig()
	pile := core.EncodeBCDDigits(cfg.PileNo, 7, false)
	switch method {
	case "get_snapshot":
		return map[string]any{"config": cfg, "status": ci.client.Status()}, nil
	case "reconnect":
		return map[string]any{"ok": ci.client.Reconnect() == nil}, nil
	case "login":
		body := append(pile, 0x00, cfg.GunNo, 0x16)
		body = append(body, []byte("V1.6.000")...)
		body = append(body, 0x00)
		return ci.client.Send(TypeLoginReq, body)
	case "heartbeat":
		return ci.client.Send(TypeHeartbeatReq, append(pile, cfg.GunNo, 0x00))
	case "billing_check":
		return ci.client.Send(TypeBillingChkReq, append(pile, 0x01, 0x00))
	case "billing_req":
		return ci.client.Send(TypeBillingReq, pile)
	case "report_realtime":
		var p struct {
			Status  uint8   `json:"status"`
			Voltage float64 `json:"voltage"`
			Current float64 `json:"current"`
			SOC     uint8   `json:"soc"`
			Energy  float64 `json:"energy"`
		}
		p.Status, p.Voltage, p.Current, p.SOC, p.Energy = 3, 400.5, 62.5, 78, 18.4321
		_ = json.Unmarshal(params, &p)
		body := make([]byte, 35)
		copy(body[0:16], core.EncodeBCDDigits("2026122300010001", 16, false))
		copy(body[16:23], pile)
		body[23] = cfg.GunNo
		body[24] = p.Status
		body[25] = 0x01 // plugged
		binary.LittleEndian.PutUint16(body[26:28], uint16(p.Voltage*10))
		binary.LittleEndian.PutUint16(body[28:30], uint16(p.Current*10))
		body[30] = p.SOC
		binary.LittleEndian.PutUint32(body[31:35], uint32(p.Energy*10000))
		return ci.client.Send(TypeRealtimeData, body)
	case "report_trade":
		body := make([]byte, 24)
		copy(body[0:16], core.EncodeBCDDigits("2026122300010001", 16, false))
		copy(body[16:23], pile)
		body[23] = cfg.GunNo
		return ci.client.Send(TypeTradeRecord, body)
	default:
		return nil, fmt.Errorf("未知 YKC 客户端指令: %s", method)
	}
}
