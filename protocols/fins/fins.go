package fins

import (
	"encoding/binary"
	"encoding/hex"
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
	ProtocolID           = "fins"
	DefaultPort          = 9600
	ServerConfigFileName = "fins-server.json"

	TCPCmdNodeReq uint32 = 0
	TCPCmdNodeRes uint32 = 1
	TCPCmdFrame   uint32 = 2
	TCPCmdError   uint32 = 3

	AreaDMWord  byte = 0x82
	AreaCIOWord byte = 0xB0
	AreaWRWord  byte = 0xB1
	AreaHRWord  byte = 0xB2
	AreaDMBit   byte = 0x02
	AreaCIOBit  byte = 0x30
)

func init() { core.Register(&factory{}) }

var magic = []byte{'F', 'I', 'N', 'S'}

func areaName(code byte) string {
	switch code {
	case AreaDMWord:
		return "DM"
	case AreaCIOWord:
		return "CIO"
	case AreaWRWord:
		return "WR"
	case AreaHRWord:
		return "HR"
	default:
		return fmt.Sprintf("0x%02X", code)
	}
}

func parseAreaCode(s string) byte {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "DM", "D":
		return AreaDMWord
	case "CIO":
		return AreaCIOWord
	case "WR", "W":
		return AreaWRWord
	case "HR", "H":
		return AreaHRWord
	default:
		return AreaDMWord
	}
}

func writeTCPFrame(w io.Writer, cmd, errCode uint32, body []byte) error {
	out := make([]byte, 16+len(body))
	copy(out[0:4], magic)
	binary.BigEndian.PutUint32(out[4:8], uint32(8+len(body)))
	binary.BigEndian.PutUint32(out[8:12], cmd)
	binary.BigEndian.PutUint32(out[12:16], errCode)
	copy(out[16:], body)
	_, err := w.Write(out)
	return err
}

func readTCPFrame(r io.Reader) (cmd, errCode uint32, body []byte, err error) {
	var hdr [16]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	if string(hdr[0:4]) != "FINS" {
		return 0, 0, nil, errors.New(core.Tr("无效 FINS/TCP 魔数", "Invalid FINS/TCP magic header"))
	}
	ln := binary.BigEndian.Uint32(hdr[4:8])
	if ln < 8 || ln > 65536 {
		return 0, 0, nil, fmt.Errorf(core.Tr("无效 FINS/TCP 长度: %d", "Invalid FINS/TCP length: %d"), ln)
	}
	cmd = binary.BigEndian.Uint32(hdr[8:12])
	errCode = binary.BigEndian.Uint32(hdr[12:16])
	body = make([]byte, ln-8)
	if len(body) > 0 {
		if _, err = io.ReadFull(r, body); err != nil {
			return 0, 0, nil, err
		}
	}
	return cmd, errCode, body, nil
}

type ServerConfig struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Transport  string `json:"transport"` // tcp or udp
	ServerNode byte   `json:"serverNode"`
	Model      string `json:"model"`
}
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{Host: "0.0.0.0", Port: DefaultPort, Transport: "tcp", ServerNode: 10, Model: "CJ2M-CPU33"}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	ServerNode          byte   `json:"serverNode"`
	ClientNode          byte   `json:"clientNode"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp", ServerNode: 10, ClientNode: 0, AutoReconnect: true, ReconnectIntervalMs: 3000}
}

type Server struct {
	host       core.Host
	mu         sync.RWMutex
	cfg        ServerConfig
	mem         map[byte][]uint16
	forced      map[string]bool
	routes      map[byte]byte
	clockOffset time.Duration
	nextNode    byte
	ln          net.Listener
	conns       map[net.Conn]bool
	uconn       *net.UDPConn
	listenAddr  string
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host: host, cfg: DefaultServerConfig(), nextNode: 1,
		conns: make(map[net.Conn]bool),
		mem: map[byte][]uint16{
			AreaDMWord:  make([]uint16, 1024),
			AreaCIOWord: make([]uint16, 256),
			AreaWRWord:  make([]uint16, 256),
			AreaHRWord:  make([]uint16, 256),
		},
	}
	s.mem[AreaDMWord][0] = 100
	s.mem[AreaDMWord][1] = 200
	s.mem[AreaDMWord][100] = 0x1234
	s.mem[AreaDMWord][101] = 0x5678
	return s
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
	if cfg.Transport != "udp" {
		cfg.Transport = "tcp"
	}
	if cfg.ServerNode == 0 {
		cfg.ServerNode = 10
	}
	s.cfg = cfg
}
func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ListenAddr() string      { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) ReadSlice(area byte, start, count int) []uint16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	buf := s.mem[area]
	if start < 0 || start >= len(buf) {
		return nil
	}
	end := start + count
	if end > len(buf) {
		end = len(buf)
	}
	out := make([]uint16, end-start)
	copy(out, buf[start:end])
	return out
}
func (s *Server) WriteWord(area byte, addr int, val uint16) {
	s.mu.Lock()
	if buf, ok := s.mem[area]; ok && addr >= 0 && addr < len(buf) {
		buf[addr] = val
	}
	s.mu.Unlock()
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.ln != nil || s.uconn != nil {
		s.mu.Unlock()
		return nil
	}
	s.stopCh = make(chan struct{})
	s.mu.Unlock()
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	if s.cfg.Transport == "udp" {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		uc, err := net.ListenUDP("udp", ua)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.uconn = uc
		s.listenAddr = uc.LocalAddr().String()
		s.mu.Unlock()
		s.log(core.DirSYS, "", "START", fmt.Sprintf(core.Tr("Omron FINS 服务端已监听 UDP %s", "Omron FINS server listening on UDP %s"), s.listenAddr))
		s.wg.Add(1)
		go s.udpLoop(uc, s.stopCh)
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.mu.Unlock()
	s.log(core.DirSYS, "", "START", fmt.Sprintf(core.Tr("Omron FINS/TCP 服务端已监听 %s", "Omron FINS/TCP server listening on %s"), s.listenAddr))
	s.wg.Add(1)
	go s.acceptLoop(ln, s.stopCh)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	ln := s.ln
	uc := s.uconn
	ch := s.stopCh
	s.ln = nil
	s.uconn = nil
	s.stopCh = nil
	s.listenAddr = ""
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.conns = make(map[net.Conn]bool)
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range active {
		_ = c.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	s.wg.Wait()
	s.log(core.DirSYS, "", "STOP", core.Tr("Omron FINS 服务端已停止", "Omron FINS server stopped"))
	return nil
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
		go s.serveTCP(c)
	}
}

func (s *Server) serveTCP(c net.Conn) {
	defer s.wg.Done()
	peer := c.RemoteAddr().String()
	s.mu.Lock()
	if s.conns == nil {
		s.conns = make(map[net.Conn]bool)
	}
	s.conns[c] = true
	s.mu.Unlock()
	s.log(core.DirSYS, peer, "CONNECT", fmt.Sprintf(core.Tr("FINS/TCP 客户端已连接: %s", "FINS/TCP client connected: %s"), peer))
	defer func() {
		_ = c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		s.log(core.DirSYS, peer, "DISCONNECT", fmt.Sprintf(core.Tr("FINS/TCP 客户端已断开: %s", "FINS/TCP client disconnected: %s"), peer))
	}()
	for {
		cmd, _, body, err := readTCPFrame(c)
		if err != nil {
			return
		}
		switch cmd {
		case TCPCmdNodeReq:
			s.logRaw(core.DirRX, peer, "NODE_REQ", fmt.Sprintf(core.Tr("节点地址请求 bodyLen=%d", "Node address request bodyLen=%d"), len(body)), body)
			s.mu.Lock()
			reqNode := byte(0)
			if len(body) >= 4 {
				reqNode = body[3]
			}
			if reqNode == 0 {
				reqNode = s.nextNode
				s.nextNode++
				if s.nextNode == s.cfg.ServerNode {
					s.nextNode++
				}
			}
			srvNode := s.cfg.ServerNode
			s.mu.Unlock()
			var res [8]byte
			res[3] = reqNode
			res[7] = srvNode
			_ = writeTCPFrame(c, TCPCmdNodeRes, 0, res[:])
			s.logRaw(core.DirTX, peer, "NODE_RES", fmt.Sprintf(core.Tr("分配 ClientNode=%d ServerNode=%d", "Assigned ClientNode=%d ServerNode=%d"), reqNode, srvNode), res[:])
		case TCPCmdFrame:
			resp := s.handleFINS(peer, body)
			_ = writeTCPFrame(c, TCPCmdFrame, 0, resp)
			s.logRaw(core.DirTX, peer, "FINS_RSP", fmt.Sprintf(core.Tr("FINS 响应 (%d B)", "FINS response (%d B)"), len(resp)), resp)
		}
	}
}

func (s *Server) udpLoop(uc *net.UDPConn, stopCh chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, remote, err := uc.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				continue
			}
		}
		peer := remote.String()
		resp := s.handleFINS(peer, buf[:n])
		_, _ = uc.WriteToUDP(resp, remote)
		s.logRaw(core.DirTX, peer, "FINS_RSP", fmt.Sprintf(core.Tr("FINS UDP 响应 (%d B)", "FINS UDP response (%d B)"), len(resp)), resp)
	}
}

func (s *Server) handleFINS(peer string, raw []byte) []byte {
	if len(raw) < 12 {
		return nil
	}
	mrc, src := raw[10], raw[11]
	gct := raw[2]
	hdr := []byte{0xC0, 0x00, gct, raw[6], raw[7], raw[8], raw[3], raw[4], raw[5], raw[9], mrc, src}
	s.logRaw(core.DirRX, peer, fmt.Sprintf("%02X%02X", mrc, src), fmt.Sprintf("FINS %02X%02X (%d B)", mrc, src, len(raw)), raw)

	// Relay / routing table check: non-local DNA requires route entry and GCT > 0
	if raw[3] != 0 {
		if gct == 0 {
			return append(hdr, 0x02, 0x05) // GCT exhausted
		}
		s.mu.RLock()
		_, hasRoute := s.routes[raw[3]]
		s.mu.RUnlock()
		if !hasRoute {
			return append(hdr, 0x02, 0x01) // No route to destination network
		}
		hdr[2] = gct - 1
	}

	if resp, ok := s.handleExtendedFINS(hdr, mrc, src, raw); ok {
		return resp
	}

	switch {
	case mrc == 0x01 && src == 0x01 && len(raw) >= 18: // Memory Area Read
		area := raw[12]
		addr := int(binary.BigEndian.Uint16(raw[13:15]))
		cnt := int(binary.BigEndian.Uint16(raw[16:18]))
		s.mu.RLock()
		buf, ok := s.mem[area]
		if !ok || addr+cnt > len(buf) {
			s.mu.RUnlock()
			return append(hdr, 0x11, 0x01) // Area/Address range error
		}
		out := append(hdr, 0x00, 0x00)
		for i := 0; i < cnt; i++ {
			var wb [2]byte
			binary.BigEndian.PutUint16(wb[:], buf[addr+i])
			out = append(out, wb[:]...)
		}
		s.mu.RUnlock()
		return out
	case mrc == 0x01 && src == 0x02 && len(raw) >= 18: // Memory Area Write
		area := raw[12]
		addr := int(binary.BigEndian.Uint16(raw[13:15]))
		cnt := int(binary.BigEndian.Uint16(raw[16:18]))
		data := raw[18:]
		if len(data) < cnt*2 {
			return append(hdr, 0x10, 0x02) // Too short
		}
		s.mu.Lock()
		buf, ok := s.mem[area]
		if !ok || addr+cnt > len(buf) {
			s.mu.Unlock()
			return append(hdr, 0x11, 0x01)
		}
		for i := 0; i < cnt; i++ {
			buf[addr+i] = binary.BigEndian.Uint16(data[i*2 : i*2+2])
		}
		s.mu.Unlock()
		return append(hdr, 0x00, 0x00)
	case mrc == 0x05 && src == 0x01: // Controller Data Read
		s.mu.RLock()
		model := s.cfg.Model
		s.mu.RUnlock()
		out := append(hdr, 0x00, 0x00)
		m := make([]byte, 20)
		copy(m, []byte(model))
		return append(out, m...)
	default:
		return append(hdr, 0x04, 0x01) // Undefined command
	}
}

func (s *Server) logRaw(dir core.Direction, peer, fc, sum string, raw []byte) {
	if s.host == nil {
		return
	}
	hx := strings.ToUpper(hex.EncodeToString(raw))
	s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, RawHex: hx, Fields: DescribeFields(hx)})
}

func (s *Server) log(dir core.Direction, peer, fc, sum string) {
	if s.host != nil {
		hx := ""
		var fds []core.FieldDetail
		if dir == core.DirRX || dir == core.DirTX {
			hx = sum
			fds = DescribeFields(sum)
		}
		s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, RawHex: hx, Fields: fds})
	}
}

// --- Client ---

type Client struct {
	host       core.Host
	mu         sync.Mutex
	cfg        ClientConfig
	tcpCli     *core.TCPReqRespClient
	udp        *net.UDPConn
	uaddr      *net.UDPAddr
	clientNode byte
	serverNode byte
	state      string
	lastError  string
	sid        atomic.Uint32
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: core.ConnStateStopped}
}
func (c *Client) GetConfig() ClientConfig { c.mu.Lock(); defer c.mu.Unlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.Lock()
	cli := c.tcpCli
	udpOK := c.udp != nil
	st := c.state
	lastErr := c.lastError
	cn, sn := c.clientNode, c.serverNode
	c.mu.Unlock()
	connected := udpOK
	if cli != nil {
		st, lastErr, connected, _ = cli.State()
	}
	if st == "" {
		st = core.ConnStateStopped
	}
	return map[string]any{"connected": connected, "state": st, "lastError": lastErr, "clientNode": cn, "serverNode": sn}
}

func encodeTCPFrame(cmd, errCode uint32, body []byte) []byte {
	out := make([]byte, 16+len(body))
	copy(out[0:4], magic)
	binary.BigEndian.PutUint32(out[4:8], uint32(8+len(body)))
	binary.BigEndian.PutUint32(out[8:12], cmd)
	binary.BigEndian.PutUint32(out[12:16], errCode)
	copy(out[16:], body)
	return out
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.Transport != "udp" {
		cfg.Transport = "tcp"
	}
	cfg.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	c.mu.Lock()
	c.cfg = cfg
	c.mu.Unlock()
	if cfg.Transport == "udp" {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			c.logErr("ERROR", fmt.Sprintf(core.Tr("解析 FINS UDP 地址 %s 失败: %v", "Failed to resolve FINS UDP address %s: %v"), addr, err))
			return err
		}
		uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			c.logErr("ERROR", fmt.Sprintf(core.Tr("绑定 FINS UDP 端口失败: %v", "Failed to bind FINS UDP port: %v"), err))
			return err
		}
		c.mu.Lock()
		c.udp = uc
		c.uaddr = ua
		c.state = core.ConnStateConnected
		c.lastError = ""
		c.clientNode = 1
		if cfg.ClientNode > 0 {
			c.clientNode = cfg.ClientNode
		}
		c.serverNode = cfg.ServerNode
		c.mu.Unlock()
		c.log(core.DirSYS, addr, "START", fmt.Sprintf(core.Tr("FINS/UDP 客户端已就绪 → %s", "FINS/UDP client ready → %s"), addr))
		return nil
	}

	cli := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    2 * time.Second,
		DialAndHandshake: func() (net.Conn, error) {
			conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				return nil, err
			}
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			var req [4]byte
			req[3] = cfg.ClientNode
			if err := writeTCPFrame(conn, TCPCmdNodeReq, 0, req[:]); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf(core.Tr("发送 FINS 节点握手失败: %w", "Failed to send FINS node handshake: %w"), err)
			}
			c.logRaw(core.DirTX, addr, "NODE_REQ", core.Tr("节点地址请求", "Node address request"), req[:])
			cmd, ec, body, err := readTCPFrame(conn)
			if err != nil || cmd != TCPCmdNodeRes || ec != 0 || len(body) < 8 {
				_ = conn.Close()
				return nil, fmt.Errorf(core.Tr("FINS/TCP 节点握手失败: cmd=%d err=0x%X %v", "FINS/TCP node handshake failed: cmd=%d err=0x%X %v"), cmd, ec, err)
			}
			c.logRaw(core.DirRX, addr, "NODE_RES", fmt.Sprintf("ClientNode=%d ServerNode=%d", body[3], body[7]), body)
			c.mu.Lock()
			c.clientNode = body[3]
			c.serverNode = body[7]
			c.mu.Unlock()
			_ = conn.SetDeadline(time.Time{})
			return conn, nil
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) {
			_, ec, body, err := readTCPFrame(conn)
			if err != nil {
				return nil, err
			}
			if ec != 0 {
				return nil, fmt.Errorf(core.Tr("FINS/TCP 错误码: 0x%X", "FINS/TCP error code: 0x%X"), ec)
			}
			return body, nil
		},
		OnDisconnected: func(peer string, err error, _ bool) {
			c.logErr("DISCONNECT", fmt.Sprintf(core.Tr("与 FINS/TCP 服务端 %s 的连接已断开: %v", "Disconnected from FINS/TCP server %s: %v"), peer, err))
		},
		OnReconnectResult: func(peer string, err error) {
			if err != nil {
				c.logErr("RECONNECT", fmt.Sprintf(core.Tr("重连 FINS/TCP %s 失败: %v", "Failed to reconnect FINS/TCP %s: %v"), addr, err))
			} else {
				c.mu.Lock()
				cn, sn := c.clientNode, c.serverNode
				c.mu.Unlock()
				c.log(core.DirSYS, addr, "RECONNECT", fmt.Sprintf(core.Tr("重新连接 FINS/TCP 成功: %s (ClientNode=%d ServerNode=%d)", "Reconnected FINS/TCP: %s (ClientNode=%d ServerNode=%d)"), addr, cn, sn))
			}
		},
		OnStateChange: func(state, lastErr string) {
			c.mu.Lock()
			c.state = state
			c.lastError = lastErr
			c.mu.Unlock()
		},
	})

	if _, err := cli.Start(); err != nil {
		c.logErr("ERROR", fmt.Sprintf(core.Tr("连接 FINS/TCP 服务端 %s 失败: %v", "Failed to connect to FINS/TCP server %s: %v"), addr, err))
		return err
	}
	c.mu.Lock()
	c.tcpCli = cli
	cn, sn := c.clientNode, c.serverNode
	c.mu.Unlock()
	c.log(core.DirSYS, addr, "CONNECT", fmt.Sprintf(core.Tr("已连接到 FINS/TCP 服务端 %s (ClientNode=%d ServerNode=%d)", "Connected to FINS/TCP server %s (ClientNode=%d ServerNode=%d)"), addr, cn, sn))
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	cli := c.tcpCli
	c.mu.Unlock()
	if cli == nil {
		return errors.New(core.Tr("当前非运行中的 TCP 会话", "No active TCP session running"))
	}
	return cli.Reconnect()
}

func (c *Client) Stop() error {
	c.mu.Lock()
	cli := c.tcpCli
	u := c.udp
	c.tcpCli, c.udp, c.uaddr = nil, nil, nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()
	if cli != nil {
		cli.Stop(nil)
	}
	if u != nil {
		_ = u.Close()
	}
	c.log(core.DirSYS, "", "STOP", core.Tr("FINS 客户端已断开并停止", "FINS client disconnected and stopped"))
	return nil
}

func (c *Client) exchange(mrc, src byte, payload []byte) ([]byte, error) {
	c.mu.Lock()
	cli := c.tcpCli
	u := c.udp
	ua := c.uaddr
	cfg := c.cfg
	cn, sn := c.clientNode, c.serverNode
	c.mu.Unlock()

	sid := byte(c.sid.Add(1) & 0xFF)
	fins := []byte{0x80, 0x00, 0x02, 0x00, sn, 0x00, 0x00, cn, 0x00, sid, mrc, src}
	fins = append(fins, payload...)
	peer := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	fc := fmt.Sprintf("%02X%02X", mrc, src)

	var resp []byte
	if u != nil {
		_ = u.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := u.WriteToUDP(fins, ua); err != nil {
			c.logErr("ERROR", fmt.Sprintf(core.Tr("FINS/UDP 发送失败: %v", "FINS/UDP send failed: %v"), err))
			return nil, err
		}
		c.logRaw(core.DirTX, peer, fc, fmt.Sprintf("FINS UDP %s (%d B)", fc, len(fins)), fins)
		buf := make([]byte, 2048)
		n, _, err := u.ReadFromUDP(buf)
		if err != nil {
			c.logErr("ERROR", fmt.Sprintf(core.Tr("FINS/UDP 接收失败: %v", "FINS/UDP receive failed: %v"), err))
			return nil, err
		}
		resp = buf[:n]
	} else if cli != nil {
		raw := encodeTCPFrame(TCPCmdFrame, 0, fins)
		var err error
		resp, err = cli.RoundTrip(raw, 2*time.Second, func(p string) {
			c.logRaw(core.DirTX, peer, fc, fmt.Sprintf("FINS TCP %s (%d B)", fc, len(fins)), fins)
		})
		if err != nil {
			return nil, err
		}
	} else {
		return nil, errors.New(core.Tr("FINS 客户端未连接", "FINS client is not connected"))
	}
	c.logRaw(core.DirRX, peer, fc, fmt.Sprintf(core.Tr("FINS 响应 %s (%d B)", "FINS response %s (%d B)"), fc, len(resp)), resp)
	if len(resp) < 14 {
		return nil, errors.New(core.Tr("FINS 应答过短", "FINS response too short"))
	}
	endCode := binary.BigEndian.Uint16(resp[12:14])
	if endCode != 0 {
		return nil, fmt.Errorf("FINS EndCode=0x%04X", endCode)
	}
	return resp[14:], nil
}

func (c *Client) ReadWords(areaNameStr string, start, count uint16) ([]uint16, error) {
	p := []byte{parseAreaCode(areaNameStr), byte(start >> 8), byte(start), 0x00, byte(count >> 8), byte(count)}
	data, err := c.exchange(0x01, 0x01, p)
	if err != nil {
		return nil, err
	}
	out := make([]uint16, len(data)/2)
	for i := range out {
		out[i] = binary.BigEndian.Uint16(data[i*2 : i*2+2])
	}
	return out, nil
}

func (c *Client) WriteWords(areaNameStr string, start uint16, vals []uint16) error {
	p := []byte{parseAreaCode(areaNameStr), byte(start >> 8), byte(start), 0x00, byte(len(vals) >> 8), byte(len(vals))}
	for _, v := range vals {
		p = append(p, byte(v>>8), byte(v))
	}
	_, err := c.exchange(0x01, 0x02, p)
	return err
}

func (c *Client) ReadControllerModel() (string, error) {
	data, err := c.exchange(0x05, 0x01, nil)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func (c *Client) logRaw(dir core.Direction, peer, fc, sum string, raw []byte) {
	if c.host == nil {
		return
	}
	hx := strings.ToUpper(hex.EncodeToString(raw))
	c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, RawHex: hx, Fields: DescribeFields(hx)})
}

func (c *Client) logErr(fc, sum string) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, FC: fc, Summary: sum, IsError: true})
	}
}

func (c *Client) log(dir core.Direction, peer, fc, sum string) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum})
	}
}

// --- Plugin ---

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "FINS",
		Description: "欧姆龙 Omron PLC 以太网协议 (TCP/UDP 9600、节点握手、DM/CIO/WR/HR 读写、控制器型号)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "Omron FINS",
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
		return map[string]any{"config": si.srv.GetConfig(), "configPath": si.cfgPath, "listenAddr": si.srv.ListenAddr(), "dm": si.srv.ReadSlice(AreaDMWord, 0, 120)}, nil
	case "update_config":
		var cfg ServerConfig
		_ = json.Unmarshal(params, &cfg)
		si.srv.ApplyConfig(cfg)
		if si.cfgPath != "" {
			_ = saveCfg(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.srv.GetConfig(), nil
	case "write_word":
		var p struct {
			Area  string `json:"area"`
			Addr  int    `json:"addr"`
			Value uint16 `json:"value"`
		}
		_ = json.Unmarshal(params, &p)
		si.srv.WriteWord(parseAreaCode(p.Area), p.Addr, p.Value)
		return map[string]any{"ok": true}, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 FINS 服务端指令: %s", "Unknown FINS server command: %s"), method)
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
		return map[string]any{"config": ci.cli.GetConfig(), "status": ci.cli.Status()}, nil
	case "reconnect":
		return map[string]any{"ok": true}, ci.cli.Reconnect()
	case "read":
		var p struct {
			Area  string `json:"area"`
			Start uint16 `json:"start"`
			Count uint16 `json:"count"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Count == 0 {
			p.Count = 1
		}
		vals, err := ci.cli.ReadWords(p.Area, p.Start, p.Count)
		return map[string]any{"values": vals}, err
	case "write":
		var p struct {
			Area   string   `json:"area"`
			Start  uint16   `json:"start"`
			Values []uint16 `json:"values"`
		}
		_ = json.Unmarshal(params, &p)
		return map[string]any{"ok": true}, ci.cli.WriteWords(p.Area, p.Start, p.Values)
	case "model":
		m, err := ci.cli.ReadControllerModel()
		return map[string]any{"model": m}, err
	default:
		return nil, fmt.Errorf(core.Tr("未知 FINS 客户端指令: %s", "Unknown FINS client command: %s"), method)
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
