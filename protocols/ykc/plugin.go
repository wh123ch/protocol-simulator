package ykc

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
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

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "云快充 (YKC)",
		Description: "国内主流充电桩接入协议 V1.5/V1.6（TCP 8768、0x68 帧/奇偶类型/CRC16-Modbus 小端、登录/心跳/监测/启停/交易记录）",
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
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					if err := core.WriteJSONFileAtomic(p, s.GetConfig()); err != nil {
						s.logSys("ERROR", "写入默认配置失败: "+err.Error(), true)
					}
				} else if err == nil {
					var cfg ServerConfig
					if err := core.ReadJSONFile(p, &cfg); err != nil {
						s.logSys("ERROR", "读取配置文件失败: "+err.Error(), true)
					} else {
						s.ApplyConfig(cfg)
					}
				}
			}
		}
		return si, nil
	}
	return &clientInstance{client: NewClient(host)}, nil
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
	stopCh := s.stopCh
	s.wg.Add(1)
	go s.acceptLoop(ln, stopCh)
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
func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if running {
				s.logSys("ERROR", "YKC Accept 异常: "+err.Error(), true)
			}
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
		fc := "ERR"
		if f.HasHeader {
			fc = fmt.Sprintf("0x%02X", f.Type)
		}
		rsp, rejReason, stateChanged := s.processFrame(f, derr, peer)
		if rejReason != "" {
			sum = rejReason + ": " + sum
		}
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fc, Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil || rejReason != ""})
		if len(rsp) > 0 {
			if _, werr := conn.Write(rsp); werr != nil {
				return
			}
			s.txCnt.Add(1)
			rsum, rfields, rerr := DescribeFrame(rsp)
			rf, _ := DecodeFrame(rsp)
			s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", rf.Type), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr})
		}
		if stateChanged || len(rsp) > 0 {
			s.emitData()
		}
	}
}

func (s *Server) processFrame(f Frame, derr error, peer string) (rsp []byte, rejReason string, changed bool) {
	if derr != nil {
		return nil, "", false
	}
	if f.Type%2 == 0 {
		return nil, "方向错误(收到平台→桩偶数帧类型，已拒绝)", false
	}
	if f.Encrypt != 0x00 {
		return nil, fmt.Sprintf("不支持加密标志 0x%02X (%s)", f.Encrypt, encryptName(f.Encrypt)), false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	getOrCreate := func(pileNo string) *PileRecord {
		pr, ok := s.piles[pileNo]
		if !ok {
			pr = &PileRecord{PileNo: pileNo, GunNo: 1, Status: "空闲"}
			s.piles[pileNo] = pr
		}
		pr.Peer = peer
		pr.LastSeen = time.Now().Format("15:04:05")
		return pr
	}

	switch f.Type {
	case TypeLoginReq:
		if len(f.Body) < 30 {
			return nil, fmt.Sprintf("登录认证体长度不足(%dB，规范 30B)", len(f.Body)), false
		}
		pileNo := core.DecodeBCDDigits(f.Body[0:7], false)
		pr := getOrCreate(pileNo)
		pr.Online = true
		body := append(append([]byte(nil), f.Body[0:7]...), 0x00) // 0x00 = 登录成功
		return s.encodeChecked(f.Seq, TypeLoginAck, body), "", true

	case TypeHeartbeatReq:
		if len(f.Body) < 9 {
			return nil, fmt.Sprintf("心跳体长度不足(%dB，规范 9B)", len(f.Body)), false
		}
		pileNo := core.DecodeBCDDigits(f.Body[0:7], false)
		pr := getOrCreate(pileNo)
		pr.GunNo = bcdToUint8(f.Body[7])
		body := append(append([]byte(nil), f.Body[0:8]...), 0x00) // echo pileNo + gunNo BCD + 0x00
		return s.encodeChecked(f.Seq, TypeHeartbeatAck, body), "", true

	case TypeBillingChkReq:
		if len(f.Body) < 9 {
			return nil, fmt.Sprintf("计费验证体长度不足(%dB，规范 9B)", len(f.Body)), false
		}
		pileNo := core.DecodeBCDDigits(f.Body[0:7], false)
		_ = getOrCreate(pileNo)
		// V1.6 p.14: 0x00 = 一致 (ok), 0x01 = 不一致 (mismatch)
		body := append(append([]byte(nil), f.Body[0:9]...), 0x00)
		return s.encodeChecked(f.Seq, TypeBillingChkAck, body), "", true

	case TypeBillingReq:
		if len(f.Body) < 7 {
			return nil, fmt.Sprintf("计费请求体长度不足(%dB，规范 7B)", len(f.Body)), false
		}
		pileNo := core.DecodeBCDDigits(f.Body[0:7], false)
		_ = getOrCreate(pileNo)
		return s.encodeChecked(f.Seq, TypeBillingAck, BuildBillingModelAck(pileNo)), "", true

	case TypeRealtimeData:
		if len(f.Body) < 60 {
			return nil, fmt.Sprintf("实时监测体长度不足(%dB，规范 60B)", len(f.Body)), false
		}
		pileNo := core.DecodeBCDDigits(f.Body[16:23], false)
		pr := getOrCreate(pileNo)
		pr.GunNo = bcdToUint8(f.Body[23])
		pr.Status = gunStatusName(f.Body[24])
		pr.Voltage = float64(binary.LittleEndian.Uint16(f.Body[27:29])) / 10.0
		pr.Current = float64(binary.LittleEndian.Uint16(f.Body[29:31])) / 10.0
		pr.SOC = f.Body[40]
		pr.Energy = float64(binary.LittleEndian.Uint32(f.Body[46:50])) / 10000.0
		// V1.6: 0x13 实时监测为充电桩单向上送，无平台 ACK（切勿伪造 0x12 下行召唤帧）
		return nil, "", true

	case TypeTradeRecord:
		if len(f.Body) < 158 {
			return nil, fmt.Sprintf("交易记录体长度不足(%dB，规范 158B)", len(f.Body)), false
		}
		pileNo := core.DecodeBCDDigits(f.Body[16:23], false)
		pr := getOrCreate(pileNo)
		pr.Trades++
		body := append(append([]byte(nil), f.Body[0:16]...), 0x00) // 0x00 = 上传成功
		return s.encodeChecked(f.Seq, TypeTradeAck, body), "", true

	default:
		return nil, fmt.Sprintf("未支持的帧类型 0x%02X", f.Type), false
	}
}

func (s *Server) encodeChecked(seq uint16, frameType byte, body []byte) []byte {
	out, err := EncodeFrameChecked(seq, frameType, body)
	if err != nil {
		s.logSys("ERROR", "编码应答帧失败: "+err.Error(), true)
		return nil
	}
	return out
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
	mu      sync.Mutex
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
	si.mu.Lock()
	cp := si.cfgPath
	si.mu.Unlock()
	if cp != "" {
		if err := core.WriteJSONFileAtomic(cp, si.server.GetConfig()); err != nil {
			si.server.logSys("ERROR", "保存配置失败: "+err.Error(), true)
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
		return map[string]any{"config": si.server.GetConfig(), "configPath": cp, "defaultConfigPath": dp, "piles": si.server.ListPiles(), "stats": si.server.Stats()}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.mu.Lock()
		cp := si.cfgPath
		si.mu.Unlock()
		if cp != "" {
			if err := core.WriteJSONFileAtomic(cp, si.server.GetConfig()); err != nil {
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
		si.mu.Unlock()
		if strings.TrimSpace(p.Path) != "" {
			t = strings.TrimSpace(p.Path)
		}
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
		si.mu.Unlock()
		if strings.TrimSpace(p.Path) != "" {
			t = strings.TrimSpace(p.Path)
		}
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
		si.mu.Lock()
		dp := si.defPath
		si.mu.Unlock()
		if dp == "" {
			return nil, errors.New("未设置默认配置路径")
		}
		def := DefaultServerConfig()
		if err := core.WriteJSONFileAtomic(dp, def); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(def)
		si.mu.Lock()
		si.cfgPath = dp
		si.mu.Unlock()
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
	} else if c.GunNo > 99 {
		c.GunNo = 99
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
	if c.tcp != nil {
		c.mu.Unlock()
		return errors.New("云快充客户端已在运行")
	}
	c.cfg = cfg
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
	c.tcp = cli
	c.mu.Unlock()
	peer, err := cli.Start()
	if err != nil {
		c.mu.Lock()
		if c.tcp == cli {
			c.tcp = nil
		}
		c.mu.Unlock()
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
	seq := uint16(c.seq.Add(1))
	tx, err := EncodeFrameChecked(seq, frameType, body)
	if err != nil {
		return nil, err
	}
	tsum, tfields, tisErr := DescribeFrame(tx)
	rx, err := t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(peer string) {
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", frameType), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields, IsError: tisErr})
	})
	if err != nil {
		return nil, err
	}
	rsum, rfields, rerr := DescribeFrame(rx)
	rf, derr := DecodeFrame(rx)
	rfc := "RAW"
	if len(rx) >= 6 && rf.HasHeader {
		rfc = fmt.Sprintf("0x%02X", rx[5])
	}
	var respErr error
	if derr == nil {
		switch {
		case rf.Seq != seq:
			respErr = fmt.Errorf("应答序列号不匹配: 收到=%d 期望=%d", rf.Seq, seq)
		case rf.Type%2 != 0:
			respErr = fmt.Errorf("方向错误: 收到奇数帧类型 0x%02X", rf.Type)
		default:
			if msg := ResultError(rf); msg != "" {
				respErr = errors.New(msg)
			}
		}
	}
	_, _, _, peer := t.State()
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: rfc, Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || derr != nil || respErr != nil})
	retErr := derr
	if retErr == nil {
		retErr = respErr
	}
	return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": rsum, "type": rfc}, retErr
}

// SendOneWay transmits a protocol-defined one-way uplink frame (e.g. 0x13) without waiting for an ACK.
func (c *Client) SendOneWay(frameType byte, body []byte) (map[string]any, error) {
	c.mu.RLock()
	t, cfg := c.tcp, c.cfg
	c.mu.RUnlock()
	if t == nil {
		return nil, errors.New("请先连接平台")
	}
	seq := uint16(c.seq.Add(1))
	tx, err := EncodeFrameChecked(seq, frameType, body)
	if err != nil {
		return nil, err
	}
	tsum, tfields, tisErr := DescribeFrame(tx)
	err = t.SendOnly(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(peer string) {
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", frameType), Summary: tsum + " (单向上送，无需应答)", RawHex: core.FormatHexBytes(tx), Fields: tfields, IsError: tisErr})
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"reqHex":        core.FormatHexBytes(tx),
		"rspHex":        "",
		"summary":       tsum + " (已单向上送，无需平台应答)",
		"sent":          true,
		"noAckExpected": true,
	}, nil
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
		if err := ci.client.Reconnect(); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, err
		}
		return map[string]any{"ok": true}, nil
	case "login":
		// V1.6: 30B = 7B pileNo + 1B pileType(0=DC) + 1B gunCnt + 1B protoVer(0x10=V1.6) + 8B fwVer + 1B netType + 10B sim + 1B carrier
		body := BuildLoginBody(cfg.PileNo, 0x00, cfg.GunNo, ProtoVerV16, "V1.6.000", 0x00, "00000000000000000000", 0x04)
		return ci.client.Send(TypeLoginReq, body)
	case "heartbeat":
		return ci.client.Send(TypeHeartbeatReq, append(pile, uint8ToBCD(cfg.GunNo), 0x00))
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
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		body := BuildRealtimeBody("20261223000100010000000000000001", cfg.PileNo, cfg.GunNo,
			p.Status, 0x00, 0x01, p.Voltage, p.Current, 32, nil, p.SOC, 36, 15, 25, p.Energy, p.Energy, p.Energy*1.2, 0)
		return ci.client.SendOneWay(TypeRealtimeData, body)
	case "report_trade":
		now := time.Now()
		body := BuildTradeRecordBody("20261223000100010000000000000001", cfg.PileNo, cfg.GunNo,
			now.Add(-15*time.Minute), now, 18.4321, 22.1185, "LNBSCU3H9JU000001", 0x01, 0x00, "00000000D14B0A54")
		return ci.client.Send(TypeTradeRecord, body)
	default:
		return nil, fmt.Errorf("未知 YKC 客户端指令: %s", method)
	}
}
