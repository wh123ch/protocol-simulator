package gbt32960

import (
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
		Name:        "GB/T 32960",
		Description: "新能源汽车远程服务与管理国标（GB/T 32960.3-2016，0x2323 帧/BCC、登入/实时/补发/登出/心跳/校时）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "32960.3-2016",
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

type VehicleRecord struct {
	VIN       string   `json:"vin"`
	Online    bool     `json:"online"`
	Speed     float64  `json:"speed"`
	SOC       uint8    `json:"soc"`
	Voltage   float64  `json:"voltage"`
	Current   float64  `json:"current"`
	Odo       float64  `json:"odo"`
	Lat       float64  `json:"lat"`
	Lon       float64  `json:"lon"`
	Reports   uint64   `json:"reports"`
	LastSeen  string   `json:"lastSeen"`
	Peer      string   `json:"peer"`
	ownerConn net.Conn // unexported
}

type PlatformRecord struct {
	Key       string `json:"key"`
	Online    bool   `json:"online"`
	LastSeen  string `json:"lastSeen"`
	Peer      string `json:"peer"`
	ownerConn net.Conn
}

type Server struct {
	host      core.Host
	mu        sync.RWMutex
	cfg       ServerConfig
	running   bool
	ln        net.Listener
	stopCh    chan struct{}
	conns     map[net.Conn]struct{}
	vehicles  map[string]*VehicleRecord
	platforms map[string]*PlatformRecord
	rxCnt     atomic.Uint64
	txCnt     atomic.Uint64
	wg        sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{
		host:      host,
		cfg:       DefaultServerConfig(),
		conns:     make(map[net.Conn]struct{}),
		vehicles:  make(map[string]*VehicleRecord),
		platforms: make(map[string]*PlatformRecord),
	}
}
func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}
func (s *Server) ListVehicles() []VehicleRecord {
	s.mu.RLock()
	out := make([]VehicleRecord, 0, len(s.vehicles))
	for _, v := range s.vehicles {
		cp := *v
		cp.ownerConn = nil
		out = append(out, cp)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].VIN < out[j].VIN })
	return out
}
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	ac, vc, pc := len(s.conns), len(s.vehicles), len(s.platforms)
	s.mu.RUnlock()
	return map[string]any{"activeConns": ac, "vehicles": vc, "platforms": pc, "totalRx": s.rxCnt.Load(), "totalTx": s.txCnt.Load()}
}
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("GB/T 32960 服务端已在运行")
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
	s.logSys("START", "GB/T 32960 服务端启动，监听 "+ln.Addr().String(), false)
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
	s.logSys("STOP", "GB/T 32960 服务端已停止", false)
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
				s.logSys("ERROR", "GB/T 32960 Accept 异常: "+err.Error(), true)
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
		s.logSys("CONNECT", "终端已连接: "+peer, false)
		s.wg.Add(1)
		go s.serveConn(conn, peer)
	}
}
func (s *Server) serveConn(conn net.Conn, peer string) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		for _, vr := range s.vehicles {
			if vr.ownerConn == conn {
				vr.Online = false
				vr.ownerConn = nil
			}
		}
		for _, pr := range s.platforms {
			if pr.ownerConn == conn {
				pr.Online = false
				pr.ownerConn = nil
			}
		}
		s.mu.Unlock()
		s.logSys("DISCONNECT", "终端已断开: "+peer, false)
		s.emitData()
		s.wg.Done()
	}()
	for {
		raw, err := ReadPacket(conn)
		if err != nil {
			return
		}
		s.rxCnt.Add(1)
		sum, fields, isErr := DescribePacket(raw)
		p, derr := DecodePacket(raw)
		fc := "ERR"
		if p.HasHeader {
			fc = fmt.Sprintf("0x%02X", p.Cmd)
		}
		ignore := derr == nil && p.Ack != AckCmd
		if ignore {
			sum = fmt.Sprintf("非命令包(Ack=0x%02X %s)，已忽略: %s", p.Ack, AckName(p.Ack), sum)
		}
		s.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fc, Summary: sum, RawHex: core.FormatHexBytes(raw), Fields: fields, IsError: isErr || derr != nil || ignore})
		if derr != nil || ignore {
			continue
		}
		rsp := s.handlePacket(p, conn, peer)
		if len(rsp) == 0 {
			continue
		}
		if _, werr := conn.Write(rsp); werr != nil {
			return
		}
		s.txCnt.Add(1)
		rsum, rfields, rerr := DescribePacket(rsp)
		rf, _ := DecodePacket(rsp)
		s.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", rf.Cmd), Summary: rsum, RawHex: core.FormatHexBytes(rsp), Fields: rfields, IsError: rerr || rf.Ack != AckOK})
		s.emitData()
	}
}

func (s *Server) handlePacket(p Packet, conn net.Conn, peer string) []byte {
	now := time.Now().Format("15:04:05")
	ack := AckOK
	var rspData []byte

	if p.Encrypt != EncNone {
		return s.encodeChecked(p.Cmd, AckErr, p.VIN, nil)
	}
	if !IsValidVIN(p.VIN) {
		return s.encodeChecked(p.Cmd, AckErr, p.VIN, nil)
	}

	s.mu.Lock()
	switch p.Cmd {
	case CmdVehicleLogin:
		if len(p.Data) < 30 {
			ack = AckErr
			break
		}
		vr, ok := s.vehicles[p.VIN]
		if ok && vr.Online && vr.ownerConn != nil && vr.ownerConn != conn {
			ack = AckDup
			rspData = append([]byte(nil), p.Data[:6]...)
			break
		}
		if !ok {
			vr = &VehicleRecord{VIN: p.VIN}
			s.vehicles[p.VIN] = vr
		}
		vr.Online = true
		vr.ownerConn = conn
		vr.Peer = peer
		vr.LastSeen = now
		rspData = append([]byte(nil), p.Data[:6]...)

	case CmdVehicleLogout:
		vr, ok := s.vehicles[p.VIN]
		if !ok || !vr.Online || len(p.Data) < 8 {
			ack = AckErr
			break
		}
		vr.Online = false
		vr.ownerConn = nil
		vr.Peer = peer
		vr.LastSeen = now
		rspData = append([]byte(nil), p.Data[:6]...)

	case CmdRealtimeData, CmdReissueData:
		vr, ok := s.vehicles[p.VIN]
		if !ok || !vr.Online {
			ack = AckErr
			break
		}
		rt, err := ParseRealtimeData(p.Data)
		if err != nil {
			ack = AckErr
			break
		}
		vr.Peer = peer
		vr.LastSeen = now
		vr.Reports++
		if rt.HasVehicle {
			vr.Speed = rt.Speed
			vr.Odo = rt.Odo
			vr.Voltage = rt.Voltage
			vr.Current = rt.Current
			vr.SOC = rt.SOC
		}
		if rt.HasPos && rt.PosValid {
			vr.Lon = rt.Lon
			vr.Lat = rt.Lat
		}
		rspData = append([]byte(nil), p.Data[:6]...)

	case CmdPlatLogin:
		if len(p.Data) < 41 {
			ack = AckErr
			break
		}
		pr, ok := s.platforms[p.VIN]
		if !ok {
			pr = &PlatformRecord{Key: p.VIN}
			s.platforms[p.VIN] = pr
		}
		pr.Online = true
		pr.ownerConn = conn
		pr.Peer = peer
		pr.LastSeen = now
		rspData = append([]byte(nil), p.Data[:6]...)

	case CmdPlatLogout:
		pr, ok := s.platforms[p.VIN]
		if !ok || !pr.Online || len(p.Data) < 8 {
			ack = AckErr
			break
		}
		pr.Online = false
		pr.ownerConn = nil
		pr.Peer = peer
		pr.LastSeen = now
		rspData = append([]byte(nil), p.Data[:6]...)

	case CmdHeartbeat:
		// 保持链路活跃，无需强制已登入
	case CmdTimeSync:
		rspData = timeBytes(time.Now())
	default:
		ack = AckErr
	}
	s.mu.Unlock()
	return s.encodeChecked(p.Cmd, ack, p.VIN, rspData)
}

func (s *Server) encodeChecked(cmd, ack byte, vin string, data []byte) []byte {
	out, err := EncodePacketChecked(cmd, ack, vin, data)
	if err != nil {
		s.logSys("ERROR", "编码应答帧失败: "+err.Error(), true)
		return nil
	}
	return out
}

func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("gbt32960:data", map[string]any{"vehicles": s.ListVehicles(), "stats": s.Stats()})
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
		return map[string]any{"config": si.server.GetConfig(), "configPath": cp, "defaultConfigPath": dp, "vehicles": si.server.ListVehicles(), "stats": si.server.Stats()}, nil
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
		return nil, fmt.Errorf("未知 GB/T 32960 服务端指令: %s", method)
	}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	VIN                 string `json:"vin"`
	ICCID               string `json:"iccid"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	TimeoutMs           int    `json:"timeoutMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp",
		VIN: "LNBSCU3H9JU000001", ICCID: "89860012345678901234",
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
	c.VIN = strings.TrimSpace(c.VIN)
	if len(c.VIN) == 0 {
		c.VIN = "LNBSCU3H9JU000001"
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
	if !IsValidVIN(cfg.VIN) {
		return fmt.Errorf("无效 VIN 码 %q（需 17 位大写字母/数字且不含 I/O/Q）", cfg.VIN)
	}
	c.mu.Lock()
	if c.tcp != nil {
		c.mu.Unlock()
		return errors.New("GB/T 32960 客户端已在运行")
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
		ReadFrame: func(conn net.Conn) ([]byte, error) { return ReadPacket(conn) },
		OnDisconnected: func(peer string, err error, _ bool) {
			c.logSys("DISCONNECT", fmt.Sprintf("与服务端 %s 连接已断开: %v", peer, err), true)
		},
		OnReconnectResult: func(peer string, err error) {
			if err == nil {
				c.logSys("RECONNECT", "已自动重连到服务端 "+peer, false)
			} else {
				c.logSys("ERROR", "自动重连失败: "+err.Error(), true)
			}
		},
		OnStateChange: func(string, string) {
			if c.host != nil {
				c.host.Emit("gbt32960:client_status", c.Status())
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
	c.logSys("CONNECT", "已连接到 GB/T 32960 服务端 "+peer, false)
	return nil
}
func (c *Client) Stop() error {
	c.mu.Lock()
	t := c.tcp
	c.tcp = nil
	c.mu.Unlock()
	if t != nil {
		t.Stop(nil)
		c.logSys("STOP", "GB/T 32960 客户端已断开并停止", false)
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
func (c *Client) Send(cmd byte, data []byte) (map[string]any, error) {
	c.mu.RLock()
	t, cfg := c.tcp, c.cfg
	c.mu.RUnlock()
	if t == nil {
		return nil, errors.New("请先连接服务端")
	}
	if !IsValidVIN(cfg.VIN) {
		return nil, fmt.Errorf("无效 VIN 码 %q（需 17 位大写字母/数字且不含 I/O/Q）", cfg.VIN)
	}
	tx, err := EncodePacketChecked(cmd, AckCmd, cfg.VIN, data)
	if err != nil {
		return nil, err
	}
	tsum, tfields, tisErr := DescribePacket(tx)
	rx, err := t.RoundTrip(tx, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(peer string) {
		c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("0x%02X", cmd), Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields, IsError: tisErr})
	})
	if err != nil {
		return nil, err
	}
	rsum, rfields, rerr := DescribePacket(rx)
	rf, derr := DecodePacket(rx)
	rfc := "RAW"
	if rf.HasHeader {
		rfc = fmt.Sprintf("0x%02X", rf.Cmd)
	}
	var respErr error
	if derr == nil && rf.Ack != AckOK {
		respErr = fmt.Errorf("服务端应答异常: Ack=0x%02X (%s)", rf.Ack, AckName(rf.Ack))
	}
	_, _, _, peer := t.State()
	c.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: rfc, Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || derr != nil || respErr != nil})
	retErr := derr
	if retErr == nil {
		retErr = respErr
	}
	return map[string]any{"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rx), "summary": rsum, "cmd": rfc}, retErr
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
	case "login":
		return ci.client.Send(CmdVehicleLogin, BuildLoginBody(uint16(ci.client.seq.Add(1)), ci.client.GetConfig().ICCID))
	case "logout":
		b := make([]byte, 8)
		copy(b[0:6], timeBytes(time.Now()))
		b[6] = byte(ci.client.seq.Add(1) >> 8)
		b[7] = byte(ci.client.seq.Load())
		return ci.client.Send(CmdVehicleLogout, b)
	case "heartbeat":
		return ci.client.Send(CmdHeartbeat, nil)
	case "time_sync":
		return ci.client.Send(CmdTimeSync, nil)
	case "report_realtime", "report_reissue":
		var p struct {
			Speed   float64 `json:"speed"`
			SOC     uint8   `json:"soc"`
			Voltage float64 `json:"voltage"`
			Current float64 `json:"current"`
			Odo     float64 `json:"odo"`
			Lat     float64 `json:"lat"`
			Lon     float64 `json:"lon"`
		}
		p.Speed, p.SOC, p.Voltage, p.Current, p.Odo, p.Lat, p.Lon = 60, 82, 360.5, 12.4, 1024.5, 39.9042, 116.4074
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		cmd := CmdRealtimeData
		if method == "report_reissue" {
			cmd = CmdReissueData
		}
		return ci.client.Send(cmd, BuildRealtimeBody(p.Speed, p.SOC, p.Voltage, p.Current, p.Odo, p.Lat, p.Lon))
	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		raw, err := core.ParseHexString(p.Hex)
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 {
			return nil, errors.New("原始帧 HEX 不能为空")
		}
		ci.client.mu.RLock()
		t, cfg := ci.client.tcp, ci.client.cfg
		ci.client.mu.RUnlock()
		if t == nil {
			return nil, errors.New("请先连接服务端")
		}
		tsum, tfields, terr := DescribePacket(raw)
		tf, _ := DecodePacket(raw)
		tfc := "RAW"
		if tf.HasHeader {
			tfc = fmt.Sprintf("0x%02X", tf.Cmd)
		}
		rx, err := t.RoundTrip(raw, time.Duration(cfg.TimeoutMs)*time.Millisecond, func(peer string) {
			ci.client.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: tfc, Summary: tsum, RawHex: core.FormatHexBytes(raw), Fields: tfields, IsError: terr})
		})
		if err != nil {
			return nil, err
		}
		rsum, rfields, rerr := DescribePacket(rx)
		rf, derr := DecodePacket(rx)
		rfc := "RAW"
		if rf.HasHeader {
			rfc = fmt.Sprintf("0x%02X", rf.Cmd)
		}
		var respErr error
		if derr == nil && rf.Ack != AckOK {
			respErr = fmt.Errorf("服务端应答异常: Ack=0x%02X (%s)", rf.Ack, AckName(rf.Ack))
		}
		_, _, _, peer := t.State()
		ci.client.logFrame(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: rfc, Summary: rsum, RawHex: core.FormatHexBytes(rx), Fields: rfields, IsError: rerr || derr != nil || respErr != nil})
		retErr := derr
		if retErr == nil {
			retErr = respErr
		}
		return map[string]any{"reqHex": core.FormatHexBytes(raw), "rspHex": core.FormatHexBytes(rx), "summary": rsum, "cmd": rfc}, retErr
	default:
		return nil, fmt.Errorf("未知 GB/T 32960 客户端指令: %s", method)
	}
}
