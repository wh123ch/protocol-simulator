package hj212

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "hj212"
	DefaultPort          = 9000
	ServerConfigFileName = "hj212-server.json"
)

func init() { core.Register(&factory{}) }

// CRC16 calculates the exact HJ 212-2017 Appendix A CRC16 (init 0xFFFF, poly 0xA001).
func CRC16(data []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range data {
		crc = (crc >> 8) ^ uint16(b)
		for i := 0; i < 8; i++ {
			check := crc & 0x0001
			crc >>= 1
			if check == 0x0001 {
				crc ^= 0xA001
			}
		}
	}
	return crc
}

type Packet struct {
	QN   string            `json:"qn"`
	ST   string            `json:"st"`
	CN   string            `json:"cn"`
	PW   string            `json:"pw"`
	MN   string            `json:"mn"`
	Flag string            `json:"flag"`
	PNUM int               `json:"pnum,omitempty"`
	PNO  int               `json:"pno,omitempty"`
	CP   string            `json:"cp"`
	Raw  string            `json:"raw,omitempty"`
	Tags map[string]string `json:"tags,omitempty"`
}

func EncodePacket(p Packet) string {
	if p.QN == "" {
		p.QN = time.Now().Format("20060102150405") + "000"
	}
	if p.Flag == "" {
		p.Flag = "4"
	}
	pseg := ""
	if p.PNUM > 0 {
		pseg = fmt.Sprintf("PNUM=%d;PNO=%d;", p.PNUM, p.PNO)
	}
	body := fmt.Sprintf("QN=%s;ST=%s;CN=%s;PW=%s;MN=%s;Flag=%s;%sCP=&&%s&&", p.QN, p.ST, p.CN, p.PW, p.MN, p.Flag, pseg, p.CP)
	crc := CRC16([]byte(body))
	return fmt.Sprintf("##%04d%s%04X\r\n", len(body), body, crc)
}

func DecodePacket(line string) (Packet, error) {
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "##") || len(line) < 10 {
		return Packet{}, errors.New("HJ 212 报文缺少 ## 头或过短")
	}
	ln, err := strconv.Atoi(line[2:6])
	if err != nil || 6+ln+4 > len(line) {
		return Packet{}, fmt.Errorf("HJ 212 长度字段无效: %q", line[2:6])
	}
	body := line[6 : 6+ln]
	gotCRC := strings.ToUpper(line[6+ln : 6+ln+4])
	wantCRC := fmt.Sprintf("%04X", CRC16([]byte(body)))
	if gotCRC != wantCRC {
		return Packet{}, fmt.Errorf("CRC16 校验失败: got=%s want=%s", gotCRC, wantCRC)
	}
	p := Packet{Raw: line + "\r\n", Tags: make(map[string]string)}
	cpIdx := strings.Index(body, "CP=&&")
	head := body
	if cpIdx >= 0 {
		head = body[:cpIdx]
		cpRest := body[cpIdx+5:]
		if end := strings.LastIndex(cpRest, "&&"); end >= 0 {
			p.CP = cpRest[:end]
		}
	}
	for _, seg := range strings.Split(head, ";") {
		if seg == "" {
			continue
		}
		kv := strings.SplitN(seg, "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "QN":
			p.QN = kv[1]
		case "ST":
			p.ST = kv[1]
		case "CN":
			p.CN = kv[1]
		case "PW":
			p.PW = kv[1]
		case "MN":
			p.MN = kv[1]
		case "Flag":
			p.Flag = kv[1]
		case "PNUM":
			p.PNUM, _ = strconv.Atoi(kv[1])
		case "PNO":
			p.PNO, _ = strconv.Atoi(kv[1])
		}
		p.Tags[kv[0]] = kv[1]
	}
	return p, nil
}

type ServerConfig struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ST         string `json:"st"`
	PW         string `json:"pw"`
	AutoAck    bool   `json:"autoAck"`
	AutoExeRtn bool   `json:"autoExeRtn,omitempty"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{Host: "0.0.0.0", Port: DefaultPort, ST: "91", PW: "123456", AutoAck: true}
}

type Record struct {
	Time string `json:"time"`
	Peer string `json:"peer"`
	CN   string `json:"cn"`
	MN   string `json:"mn"`
	ST   string `json:"st"`
	CP   string `json:"cp"`
}

type Server struct {
	host       core.Host
	mu         sync.RWMutex
	cfg        ServerConfig
	assembler  *PacketAssembler
	ln         net.Listener
	listenAddr string
	records    []Record
	active     net.Conn
	conns      map[net.Conn]bool
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{host: host, cfg: DefaultServerConfig(), assembler: NewPacketAssembler(), conns: make(map[net.Conn]bool)}
}
func (s *Server) ApplyConfig(cfg ServerConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.Host == "" {
		cfg.Host = "0.0.0.0"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	s.cfg = cfg
}
func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ListenAddr() string      { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) ListRecords() []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Record, len(s.records))
	copy(out, s.records)
	return out
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.ln != nil {
		s.mu.Unlock()
		return nil
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = make(chan struct{})
	s.mu.Unlock()
	s.log(core.DirSYS, "", "START", fmt.Sprintf("HJ 212 平台服务端已监听 TCP %s", s.listenAddr))
	s.wg.Add(1)
	go s.acceptLoop(ln, s.stopCh)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	ln := s.ln
	ch := s.stopCh
	s.ln = nil
	s.active = nil
	s.stopCh = nil
	s.listenAddr = ""
	cs := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		cs = append(cs, c)
	}
	s.conns = make(map[net.Conn]bool)
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range cs {
		_ = c.Close()
	}
	s.wg.Wait()
	s.log(core.DirSYS, "", "STOP", "HJ 212 服务端已停止")
	return nil
}

func (s *Server) SendCommand(cn, mn, cp string) error {
	s.mu.RLock()
	c := s.active
	cfg := s.cfg
	s.mu.RUnlock()
	if c == nil {
		return errors.New("当前无在线数采仪连接")
	}
	raw := EncodePacket(Packet{ST: cfg.ST, CN: cn, PW: cfg.PW, MN: mn, Flag: "5", CP: cp})
	_, err := c.Write([]byte(raw))
	s.log(core.DirTX, c.RemoteAddr().String(), "CN="+cn, strings.TrimSpace(raw))
	return err
}

func (s *Server) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				continue
			}
		}
		s.wg.Add(1)
		go s.serveConn(c)
	}
}

func (s *Server) serveConn(c net.Conn) {
	defer s.wg.Done()
	peer := c.RemoteAddr().String()
	s.mu.Lock()
	if s.conns == nil {
		s.conns = make(map[net.Conn]bool)
	}
	s.conns[c] = true
	s.active = c
	s.mu.Unlock()
	s.log(core.DirSYS, peer, "CONNECT", fmt.Sprintf("HJ 212 数采仪已连接: %s", peer))
	defer func() {
		_ = c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		if s.active == c {
			s.active = nil
		}
		s.mu.Unlock()
		s.log(core.DirSYS, peer, "DISCONNECT", fmt.Sprintf("HJ 212 数采仪已断开: %s", peer))
	}()

	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 4096), 65536)
	for sc.Scan() {
		line := sc.Text()
		p, err := DecodePacket(line)
		if err != nil {
			s.log(core.DirRX, peer, "ERR", err.Error())
			continue
		}
		s.log(core.DirRX, peer, "CN="+p.CN, line)
		if s.assembler != nil {
			merged, done := s.assembler.Add(p)
			if !done {
				continue
			}
			p = merged
		}
		s.mu.Lock()
		s.records = append([]Record{{Time: time.Now().Format("15:04:05.000"), Peer: peer, CN: p.CN, MN: p.MN, ST: p.ST, CP: p.CP}}, s.records...)
		if len(s.records) > 100 {
			s.records = s.records[:100]
		}
		autoAck := s.cfg.AutoAck
		autoExe := s.cfg.AutoExeRtn
		pw := s.cfg.PW
		st := s.cfg.ST
		s.mu.Unlock()
		if s.host != nil {
			s.host.Emit("hj212:records", s.ListRecords())
		}
		flagVal, _ := strconv.Atoi(p.Flag)
		if autoAck && flagVal&0x01 != 0 && !strings.HasPrefix(p.CN, "90") {
			ackCN := "9014"
			ackCP := ""
			if strings.HasPrefix(p.CN, "10") || strings.HasPrefix(p.CN, "2012") {
				ackCN = "9011"
				ackCP = "QnRtn=1"
			}
			ack := EncodePacket(Packet{QN: p.QN, ST: st, CN: ackCN, PW: pw, MN: p.MN, Flag: "4", CP: ackCP})
			_, _ = c.Write([]byte(ack))
			s.log(core.DirTX, peer, "CN="+ackCN, strings.TrimSpace(ack))
			if autoExe && ackCN == "9011" {
				ex := EncodePacket(BuildExeRtnPacket(p, st, pw, 1))
				_, _ = c.Write([]byte(ex))
				s.log(core.DirTX, peer, "CN=9012", strings.TrimSpace(ex))
			}
		}
	}
}

func (s *Server) log(dir core.Direction, peer, fc, sum string) {
	if s.host != nil {
		var fds []core.FieldDetail
		hx := ""
		if len(sum) > 2 && sum[:2] == "##" {
			fds = DescribeFields(sum)
			hx = strings.ToUpper(hex.EncodeToString([]byte(sum)))
		} else if dir == core.DirRX || dir == core.DirTX {
			fds = []core.FieldDetail{{Name: fc, Raw: sum, Value: sum}}
		}
		s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, RawHex: hx, Fields: fds})
	}
}

// --- Client (Environmental DTU / 数采仪) ---

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	ST                  string `json:"st"`
	PW                  string `json:"pw"`
	MN                  string `json:"mn"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{Host: "127.0.0.1", Port: DefaultPort, ST: "31", PW: "123456", MN: "88888880000001", AutoReconnect: true, ReconnectIntervalMs: 3000}
}

type Client struct {
	host        core.Host
	mu          sync.RWMutex
	cfg         ClientConfig
	conn        net.Conn
	connected   bool
	running     bool
	state       string
	lastError   string
	acks        []Packet
	reconnectCh chan struct{}
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped"}
}
func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	st := c.state
	if st == "" {
		if c.connected {
			st = "connected"
		} else {
			st = "stopped"
		}
	}
	return map[string]any{"connected": c.connected, "state": st, "lastError": c.lastError, "target": net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))}
}
func (c *Client) ListAcks() []Packet {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Packet, len(c.acks))
	copy(out, c.acks)
	return out
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.ReconnectIntervalMs < 500 {
		cfg.ReconnectIntervalMs = 3000
	} else if cfg.ReconnectIntervalMs > 60000 {
		cfg.ReconnectIntervalMs = 60000
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		c.mu.Lock()
		c.state = "disconnected"
		c.lastError = err.Error()
		c.mu.Unlock()
		if c.host != nil {
			c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf("连接 HJ 212 服务端 %s 失败: %v", addr, err), IsError: true})
		}
		return err
	}
	c.mu.Lock()
	c.cfg = cfg
	c.conn = conn
	c.connected = true
	c.running = true
	c.state = "connected"
	c.lastError = ""
	c.reconnectCh = make(chan struct{}, 1)
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.mu.Unlock()
	c.wg.Add(1)
	go c.connLoop(conn, stopCh)
	c.log(core.DirSYS, addr, "CONNECT", fmt.Sprintf("HJ 212 数采仪已连接到 %s", addr))
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New("HJ 212 客户端未启动")
	}
	conn := c.conn
	rch := c.reconnectCh
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if rch != nil {
		select {
		case rch <- struct{}{}:
		default:
		}
	}
	return nil
}

func (c *Client) connLoop(initial net.Conn, stopCh chan struct{}) {
	defer c.wg.Done()
	conn := initial
	for {
		c.readLoop(conn, stopCh)
		_ = conn.Close()
		select {
		case <-stopCh:
			return
		default:
		}
		c.mu.Lock()
		if c.conn == conn {
			c.conn = nil
			c.connected = false
		}
		cfg := c.cfg
		rch := c.reconnectCh
		if cfg.AutoReconnect {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		c.lastError = "连接已断开"
		c.mu.Unlock()
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		if cfg.AutoReconnect {
			c.log(core.DirSYS, addr, "DISCONNECT", fmt.Sprintf("与 HJ 212 服务端 %s 连接已断开，准备重连", addr))
		} else {
			c.log(core.DirSYS, addr, "DISCONNECT", fmt.Sprintf("与 HJ 212 服务端 %s 连接已断开", addr))
		}
		interval := time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond
		if interval < 500*time.Millisecond {
			interval = 3 * time.Second
		}
		for {
			if cfg.AutoReconnect {
				t := time.NewTimer(interval)
				select {
				case <-stopCh:
					t.Stop()
					return
				case <-rch:
					t.Stop()
				case <-t.C:
				}
			} else {
				select {
				case <-stopCh:
					return
				case <-rch:
				}
			}
			c.mu.Lock()
			c.state = "reconnecting"
			c.mu.Unlock()
			next, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				if !cfg.AutoReconnect {
					c.state = "disconnected"
				}
				c.mu.Unlock()
				c.log(core.DirSYS, addr, "RECONNECT", fmt.Sprintf("重连 HJ 212 %s 失败: %v", addr, err))
				continue
			}
			conn = next
			c.mu.Lock()
			c.conn = conn
			c.connected = true
			c.state = "connected"
			c.lastError = ""
			c.mu.Unlock()
			c.log(core.DirSYS, addr, "RECONNECT", fmt.Sprintf("重新连接 HJ 212 服务端成功: %s", addr))
			break
		}
	}
}

func (c *Client) Stop() error {
	c.mu.Lock()
	conn := c.conn
	stop := c.stopCh
	c.running = false
	c.conn = nil
	c.connected = false
	c.state = "stopped"
	c.lastError = ""
	c.stopCh = nil
	c.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.log(core.DirSYS, "", "STOP", "HJ 212 客户端已断开")
	return nil
}

func (c *Client) readLoop(conn net.Conn, stopCh chan struct{}) {
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		line := sc.Text()
		p, err := DecodePacket(line)
		if err != nil {
			continue
		}
		c.mu.Lock()
		c.acks = append([]Packet{p}, c.acks...)
		if len(c.acks) > 100 {
			c.acks = c.acks[:100]
		}
		c.mu.Unlock()
		c.log(core.DirRX, conn.RemoteAddr().String(), "CN="+p.CN, line)
		if c.host != nil {
			c.host.Emit("hj212:acks", c.ListAcks())
		}
	}
}

func (c *Client) Send(cn, cp string, needAck bool) error {
	c.mu.RLock()
	conn := c.conn
	cfg := c.cfg
	c.mu.RUnlock()
	if conn == nil {
		return errors.New("HJ 212 客户端未连接")
	}
	flag := "4"
	if needAck {
		flag = "5"
	}
	raw := EncodePacket(Packet{ST: cfg.ST, CN: cn, PW: cfg.PW, MN: cfg.MN, Flag: flag, CP: cp})
	_, err := conn.Write([]byte(raw))
	c.log(core.DirTX, conn.RemoteAddr().String(), "CN="+cn, strings.TrimSpace(raw))
	return err
}

func (c *Client) log(dir core.Direction, peer, fc, sum string) {
	if c.host != nil {
		var fds []core.FieldDetail
		hx := ""
		if len(sum) > 2 && sum[:2] == "##" {
			fds = DescribeFields(sum)
			hx = strings.ToUpper(hex.EncodeToString([]byte(sum)))
		}
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, RawHex: hx, Fields: fds})
	}
}

// --- Plugin ---

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "HJ 212",
		Description: "生态环境部污染源在线监控传输标准 (TCP 9000、##长度+CRC16/A001、CN 2011/2051/2061/2031/9014)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "HJ 212-2017",
		DefaultPort: DefaultPort,
	}
}
func (f *factory) DefaultConfigFileName(role core.Role) string {
	if role == core.RoleServer {
		return ServerConfigFileName
	}
	return ""
}
func (f *factory) DefaultConfigJSON(role core.Role) ([]byte, error) {
	return json.MarshalIndent(ServerFileConfig{Version: 1, Server: DefaultServerConfig()}, "", "  ")
}
func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		si := &serverInst{srv: NewServer(host)}
		if dir := host.ConfigDir(); dir != "" {
			p := filepath.Join(dir, ServerConfigFileName)
			si.cfgPath = p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				_ = saveCfg(p, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
			} else if err == nil {
				if fc, lerr := loadCfg(p); lerr == nil {
					si.srv.ApplyConfig(fc.Server)
				}
			}
		}
		return si, nil
	}
	return &clientInst{cli: NewClient(host)}, nil
}

type serverInst struct {
	srv     *Server
	cfgPath string
}

func (si *serverInst) Start(raw json.RawMessage) error {
	cfg := si.srv.GetConfig()
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	if err := si.srv.Start(cfg); err != nil {
		return err
	}
	if si.cfgPath != "" {
		_ = saveCfg(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
	}
	return nil
}
func (si *serverInst) Stop() error { return si.srv.Stop() }
func (si *serverInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": si.srv.GetConfig(), "configPath": si.cfgPath, "listenAddr": si.srv.ListenAddr(), "records": si.srv.ListRecords()}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.srv.ApplyConfig(cfg)
		if si.cfgPath != "" {
			_ = saveCfg(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.srv.GetConfig(), nil
	case "send_cmd":
		var p struct {
			CN string `json:"cn"`
			MN string `json:"mn"`
			CP string `json:"cp"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, si.srv.SendCommand(p.CN, p.MN, p.CP)
	default:
		return nil, fmt.Errorf("未知 HJ 212 服务端指令: %s", method)
	}
}

type clientInst struct{ cli *Client }

func (ci *clientInst) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	return ci.cli.Start(cfg)
}
func (ci *clientInst) Stop() error { return ci.cli.Stop() }
func (ci *clientInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": ci.cli.GetConfig(), "status": ci.cli.Status(), "acks": ci.cli.ListAcks()}, nil
	case "reconnect":
		return map[string]any{"ok": true}, ci.cli.Reconnect()
	case "send":
		var p struct {
			CN      string `json:"cn"`
			CP      string `json:"cp"`
			NeedAck bool   `json:"needAck"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.Send(p.CN, p.CP, p.NeedAck)
	default:
		return nil, fmt.Errorf("未知 HJ 212 客户端指令: %s", method)
	}
}

func loadCfg(path string) (ServerFileConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	var fc ServerFileConfig
	err = json.Unmarshal(b, &fc)
	return fc, err
}

func saveCfg(path string, fc ServerFileConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
