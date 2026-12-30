package mc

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
	ProtocolID           = "mc"
	DefaultPort          = 5000
	ServerConfigFileName = "mc-server.json"

	DevM  byte = 0x90
	DevX  byte = 0x9C
	DevY  byte = 0x9D
	DevB  byte = 0xA0
	DevD  byte = 0xA8
	DevR  byte = 0xAF
	DevZR byte = 0xB0
	DevW  byte = 0xB4
)

func init() { core.Register(&factory{}) }

func parseDeviceCode(s string) (byte, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "D":
		return DevD, false
	case "W":
		return DevW, false
	case "R":
		return DevR, false
	case "ZR":
		return DevZR, false
	case "M":
		return DevM, true
	case "X":
		return DevX, true
	case "Y":
		return DevY, true
	case "B":
		return DevB, true
	default:
		return DevD, false
	}
}

type ServerConfig struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport"` // "tcp" or "udp"
	FrameType string `json:"frameType"` // "3E" or "4E"
	Model     string `json:"model"`
}
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{Host: "0.0.0.0", Port: DefaultPort, Transport: "tcp", FrameType: "3E", Model: "Q06UDVCPU"}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "tcp" or "udp"
	FrameType           string `json:"frameType"` // "3E" or "4E"
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{Host: "127.0.0.1", Port: DefaultPort, Transport: "tcp", FrameType: "3E", AutoReconnect: true, ReconnectIntervalMs: 3000}
}

type Server struct {
	host       core.Host
	mu         sync.RWMutex
	cfg        ServerConfig
	words      map[byte][]uint16
	bits       map[byte][]bool
	ln         net.Listener
	conns      map[net.Conn]bool
	uconn      *net.UDPConn
	listenAddr string
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host: host, cfg: DefaultServerConfig(),
		conns: make(map[net.Conn]bool),
		words: map[byte][]uint16{DevD: make([]uint16, 1024), DevW: make([]uint16, 256), DevR: make([]uint16, 256), DevZR: make([]uint16, 256)},
		bits:  map[byte][]bool{DevM: make([]bool, 512), DevX: make([]bool, 256), DevY: make([]bool, 256), DevB: make([]bool, 256)},
	}
	s.words[DevD][0] = 1234
	s.words[DevD][1] = 5678
	s.words[DevD][100] = 0x2222
	s.bits[DevM][0] = true
	s.bits[DevM][2] = true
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
	if cfg.FrameType != "4E" {
		cfg.FrameType = "3E"
	}
	s.cfg = cfg
}
func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ListenAddr() string      { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) ReadWordSlice(dev byte, start, count int) []uint16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b := s.words[dev]
	if start < 0 || start >= len(b) {
		return nil
	}
	end := start + count
	if end > len(b) {
		end = len(b)
	}
	out := make([]uint16, end-start)
	copy(out, b[start:end])
	return out
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.ln != nil || s.uconn != nil {
		s.mu.Unlock()
		return nil
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	if s.cfg.Transport == "udp" {
		s.mu.Unlock()
		uc, err := s.ListenUDP(addr)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.listenAddr = uc.LocalAddr().String()
		s.mu.Unlock()
		s.log(core.DirSYS, "", "START", fmt.Sprintf(core.Tr("三菱 MC/SLMP 服务端已监听 UDP %s (%s)", "Mitsubishi MC/SLMP server listening on UDP %s (%s)"), s.listenAddr, s.cfg.FrameType))
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	if s.stopCh == nil {
		s.stopCh = make(chan struct{})
	}
	ch := s.stopCh
	s.mu.Unlock()
	s.log(core.DirSYS, "", "START", fmt.Sprintf(core.Tr("三菱 MC/SLMP 服务端已监听 TCP %s (%s)", "Mitsubishi MC/SLMP server listening on TCP %s (%s)"), s.listenAddr, s.cfg.FrameType))
	s.wg.Add(1)
	go s.acceptLoop(ln, ch)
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
	s.log(core.DirSYS, "", "STOP", core.Tr("三菱 MC 服务端已停止", "Mitsubishi MC server stopped"))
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
	s.mu.Unlock()
	s.log(core.DirSYS, peer, "CONNECT", fmt.Sprintf(core.Tr("MC/SLMP 客户端已连接: %s", "MC/SLMP client connected: %s"), peer))
	defer func() {
		_ = c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		s.log(core.DirSYS, peer, "DISCONNECT", fmt.Sprintf(core.Tr("MC/SLMP 客户端已断开: %s", "MC/SLMP client disconnected: %s"), peer))
	}()
	for {
		var sub [2]byte
		if _, err := io.ReadFull(c, sub[:]); err != nil {
			return
		}
		if (sub[0] == '5' && sub[1] == '0') || (sub[0] == '5' && sub[1] == '4') {
			s.serveASCII(c, sub)
			return
		}
		is4E := sub[0] == 0x54 && sub[1] == 0x00
		if !is4E && !(sub[0] == 0x50 && sub[1] == 0x00) {
			return
		}
		var serial [4]byte
		if is4E {
			if _, err := io.ReadFull(c, serial[:]); err != nil {
				return
			}
		}
		var route [7]byte // net(1) pc(1) io(2) sta(1) len(2)
		if _, err := io.ReadFull(c, route[:]); err != nil {
			return
		}
		dataLen := int(binary.LittleEndian.Uint16(route[5:7]))
		if dataLen < 6 || dataLen > 65535 {
			return
		}
		body := make([]byte, dataLen)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		endCode, respData := s.execCommand(peer, body[2:])
		var resp []byte
		if is4E {
			resp = append(resp, 0xD4, 0x00, serial[0], serial[1], serial[2], serial[3])
		} else {
			resp = append(resp, 0xD0, 0x00)
		}
		resp = append(resp, route[0], route[1], route[2], route[3], route[4])
		var dl [2]byte
		binary.LittleEndian.PutUint16(dl[:], uint16(2+len(respData)))
		resp = append(resp, dl[:]...)
		var ec [2]byte
		binary.LittleEndian.PutUint16(ec[:], endCode)
		resp = append(resp, ec[:]...)
		resp = append(resp, respData...)
		_, _ = c.Write(resp)
		if s.host != nil {
			s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirTX, Peer: peer, FC: fmt.Sprintf("EC=%04X", endCode), Summary: fmt.Sprintf("EndCode=0x%04X len=%d", endCode, len(respData)), RawHex: strings.ToUpper(hex.EncodeToString(resp)), Fields: DescribeCommandFields(body[2:]), IsError: endCode != 0})
		}
	}
}

func (s *Server) execCommand(peer string, req []byte) (uint16, []byte) {
	if len(req) < 4 {
		return 0xC059, nil
	}
	cmd := binary.LittleEndian.Uint16(req[0:2])
	subcmd := binary.LittleEndian.Uint16(req[2:4])
	if s.host != nil {
		s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("%04X/%04X", cmd, subcmd), Summary: fmt.Sprintf("cmd=0x%04X sub=0x%04X len=%d", cmd, subcmd, len(req)), RawHex: strings.ToUpper(hex.EncodeToString(req)), Fields: DescribeCommandFields(req)})
	}

	switch cmd {
	case 0x0101: // Read Type Name
		s.mu.RLock()
		model := s.cfg.Model
		s.mu.RUnlock()
		out := make([]byte, 18)
		copy(out[:16], []byte(model))
		return 0, out
	case 0x0401: // Batch Read
		if len(req) < 10 {
			return 0xC059, nil
		}
		head := int(req[4]) | int(req[5])<<8 | int(req[6])<<16
		dev := req[7]
		pts := int(binary.LittleEndian.Uint16(req[8:10]))
		if subcmd == 0x0001 { // Bit
			s.mu.RLock()
			bs, ok := s.bits[dev]
			if !ok || head+pts > len(bs) {
				s.mu.RUnlock()
				return 0xC056, nil
			}
			out := make([]byte, (pts+1)/2)
			for i := 0; i < pts; i++ {
				if bs[head+i] {
					if i%2 == 0 {
						out[i/2] |= 0x10
					} else {
						out[i/2] |= 0x01
					}
				}
			}
			s.mu.RUnlock()
			return 0, out
		}
		// Word read: supports word devices (D/W/R/ZR) and bit devices packed 16-bits/word (M/X/Y/B per SLMP)
		s.mu.RLock()
		ws, ok := s.words[dev]
		if ok {
			if head+pts > len(ws) {
				s.mu.RUnlock()
				return 0xC056, nil
			}
			out := make([]byte, pts*2)
			for i := 0; i < pts; i++ {
				binary.LittleEndian.PutUint16(out[i*2:i*2+2], ws[head+i])
			}
			s.mu.RUnlock()
			return 0, out
		}
		if bs, bok := s.bits[dev]; bok {
			if head+pts*16 > len(bs) {
				s.mu.RUnlock()
				return 0xC056, nil
			}
			out := make([]byte, pts*2)
			for i := 0; i < pts; i++ {
				var w uint16
				for b := 0; b < 16; b++ {
					if bs[head+i*16+b] {
						w |= 1 << uint(b)
					}
				}
				binary.LittleEndian.PutUint16(out[i*2:i*2+2], w)
			}
			s.mu.RUnlock()
			return 0, out
		}
		s.mu.RUnlock()
		return 0xC056, nil
	case 0x1401: // Batch Write
		if len(req) < 10 {
			return 0xC059, nil
		}
		head := int(req[4]) | int(req[5])<<8 | int(req[6])<<16
		dev := req[7]
		pts := int(binary.LittleEndian.Uint16(req[8:10]))
		data := req[10:]
		if subcmd == 0x0001 { // Bit
			s.mu.Lock()
			bs, ok := s.bits[dev]
			if !ok || head+pts > len(bs) {
				s.mu.Unlock()
				return 0xC056, nil
			}
			for i := 0; i < pts; i++ {
				b := data[i/2]
				if i%2 == 0 {
					bs[head+i] = b&0x10 != 0
				} else {
					bs[head+i] = b&0x01 != 0
				}
			}
			s.mu.Unlock()
			return 0, nil
		}
		// Word
		if len(data) < pts*2 {
			return 0xC051, nil
		}
		s.mu.Lock()
		ws, ok := s.words[dev]
		if !ok || head+pts > len(ws) {
			s.mu.Unlock()
			return 0xC056, nil
		}
		for i := 0; i < pts; i++ {
			ws[head+i] = binary.LittleEndian.Uint16(data[i*2 : i*2+2])
		}
		s.mu.Unlock()
		return 0, nil
	default:
		if ec, out, ok := s.execExtendedCommand(cmd, subcmd, req); ok {
			return ec, out
		}
		return 0xC059, nil
	}
}

func (s *Server) log(dir core.Direction, peer, fc, sum string) {
	if s.host != nil {
		s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum})
	}
}

// --- Client ---

type Client struct {
	host      core.Host
	mu        sync.Mutex
	cfg       ClientConfig
	tcpCli    *core.TCPReqRespClient
	uconn     *net.UDPConn
	uaddr     *net.UDPAddr
	state     string
	lastError string
	serial    atomic.Uint32
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: core.ConnStateStopped}
}
func (c *Client) GetConfig() ClientConfig { c.mu.Lock(); defer c.mu.Unlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.Lock()
	cli := c.tcpCli
	udpOK := c.uconn != nil
	st := c.state
	lastErr := c.lastError
	cfg := c.cfg
	c.mu.Unlock()
	connected := udpOK
	if cli != nil {
		st, lastErr, connected, _ = cli.State()
	}
	if st == "" {
		st = core.ConnStateStopped
	}
	return map[string]any{"connected": connected, "state": st, "lastError": lastErr, "transport": cfg.Transport, "frameType": cfg.FrameType}
}

func readMCRespFrame(conn net.Conn) ([]byte, error) {
	var sub [2]byte
	if _, err := io.ReadFull(conn, sub[:]); err != nil {
		return nil, err
	}
	var ser []byte
	if sub[0] == 0xD4 {
		var sb [4]byte
		if _, err := io.ReadFull(conn, sb[:]); err != nil {
			return nil, err
		}
		ser = sb[:]
	}
	var route [7]byte
	if _, err := io.ReadFull(conn, route[:]); err != nil {
		return nil, err
	}
	rl := int(binary.LittleEndian.Uint16(route[5:7]))
	if rl < 2 || rl > 65535 {
		return nil, fmt.Errorf(core.Tr("无效 MC 应答长度: %d", "Invalid MC response length: %d"), rl)
	}
	body := make([]byte, rl)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(sub)+len(ser)+len(route)+len(body))
	out = append(out, sub[:]...)
	out = append(out, ser...)
	out = append(out, route[:]...)
	out = append(out, body...)
	return out, nil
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
	if cfg.FrameType != "4E" {
		cfg.FrameType = "3E"
	}
	cfg.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if cfg.Transport == "udp" {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			c.logErr("ERROR", fmt.Sprintf(core.Tr("解析 MC/SLMP UDP 地址 %s 失败: %v", "Failed to resolve MC/SLMP UDP address %s: %v"), addr, err))
			return err
		}
		uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			c.logErr("ERROR", fmt.Sprintf(core.Tr("绑定 MC/SLMP UDP 端口失败: %v", "Failed to bind MC/SLMP UDP port: %v"), err))
			return err
		}
		c.mu.Lock()
		c.cfg = cfg
		c.uconn = uc
		c.uaddr = ua
		c.state = core.ConnStateConnected
		c.lastError = ""
		c.mu.Unlock()
		c.log(core.DirSYS, addr, "START", fmt.Sprintf(core.Tr("MC/SLMP UDP 客户端已就绪 → %s (%s)", "MC/SLMP UDP client ready → %s (%s)"), addr, cfg.FrameType))
		return nil
	}

	c.mu.Lock()
	c.cfg = cfg
	c.mu.Unlock()
	cli := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    2 * time.Second,
		DialAndHandshake: func() (net.Conn, error) {
			return net.DialTimeout("tcp", addr, 3*time.Second)
		},
		ReadFrame: readMCRespFrame,
		OnDisconnected: func(peer string, err error, _ bool) {
			c.logErr("DISCONNECT", fmt.Sprintf(core.Tr("与 MC/SLMP 服务端 %s 的连接已断开: %v", "Disconnected from MC/SLMP server %s: %v"), peer, err))
		},
		OnReconnectResult: func(peer string, err error) {
			if err != nil {
				c.logErr("RECONNECT", fmt.Sprintf(core.Tr("重连 MC/SLMP %s 失败: %v", "Failed to reconnect MC/SLMP %s: %v"), addr, err))
			} else {
				c.log(core.DirSYS, addr, "RECONNECT", fmt.Sprintf(core.Tr("重新连接 MC/SLMP 成功: %s (%s)", "Reconnected MC/SLMP: %s (%s)"), addr, cfg.FrameType))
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
		c.logErr("ERROR", fmt.Sprintf(core.Tr("连接 MC/SLMP 服务端 %s 失败: %v", "Failed to connect to MC/SLMP server %s: %v"), addr, err))
		return err
	}
	c.mu.Lock()
	c.tcpCli = cli
	c.mu.Unlock()
	c.log(core.DirSYS, addr, "CONNECT", fmt.Sprintf(core.Tr("已连接到 MC/SLMP 服务端 %s (%s)", "Connected to MC/SLMP server %s (%s)"), addr, cfg.FrameType))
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
	uc := c.uconn
	c.tcpCli = nil
	c.uconn = nil
	c.uaddr = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()
	if cli != nil {
		cli.Stop(nil)
	}
	if uc != nil {
		_ = uc.Close()
	}
	c.log(core.DirSYS, "", "STOP", core.Tr("MC/SLMP 客户端已断开并停止", "MC/SLMP client disconnected and stopped"))
	return nil
}

func (c *Client) exchange(cmd, subcmd uint16, payload []byte) ([]byte, error) {
	c.mu.Lock()
	cli := c.tcpCli
	uc := c.uconn
	ua := c.uaddr
	cfg := c.cfg
	c.mu.Unlock()
	if cli == nil && uc == nil {
		return nil, errors.New(core.Tr("MC 客户端未连接", "MC client is not connected"))
	}
	is4E := cfg.FrameType == "4E"
	var frame []byte
	if is4E {
		sn := uint16(c.serial.Add(1))
		frame = append(frame, 0x54, 0x00, byte(sn), byte(sn>>8), 0x00, 0x00)
	} else {
		frame = append(frame, 0x50, 0x00)
	}
	dataLen := 6 + len(payload)
	frame = append(frame, 0x00, 0xFF, 0xFF, 0x03, 0x00, byte(dataLen), byte(dataLen>>8))
	frame = append(frame, 0x10, 0x00) // monitoring timer
	frame = append(frame, byte(cmd), byte(cmd>>8), byte(subcmd), byte(subcmd>>8))
	frame = append(frame, payload...)

	peer := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	reqSlice := frame[len(frame)-len(payload)-4:]
	var rawResp []byte
	var body []byte
	if uc != nil {
		_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := uc.WriteToUDP(frame, ua); err != nil {
			c.logErr("ERROR", fmt.Sprintf(core.Tr("MC/SLMP UDP 发送失败: %v", "MC/SLMP UDP send failed: %v"), err))
			return nil, err
		}
		c.logFrame(core.DirTX, peer, fmt.Sprintf("%04X/%04X", cmd, subcmd), fmt.Sprintf("UDP cmd=0x%04X sub=0x%04X len=%d", cmd, subcmd, len(payload)), frame, DescribeCommandFields(reqSlice), false)
		buf := make([]byte, 4096)
		n, _, err := uc.ReadFromUDP(buf)
		if err != nil {
			c.logErr("ERROR", fmt.Sprintf(core.Tr("MC/SLMP UDP 接收失败: %v", "MC/SLMP UDP receive failed: %v"), err))
			return nil, err
		}
		rawResp = append([]byte(nil), buf[:n]...)
		off := 2
		if rawResp[0] == 0xD4 {
			off = 6
		}
		if len(rawResp) < off+9 {
			return nil, errors.New(core.Tr("MC UDP 应答过短", "MC UDP response too short"))
		}
		body = rawResp[off+7:]
	} else {
		var err error
		rawResp, err = cli.RoundTrip(frame, 2*time.Second, func(p string) {
			c.logFrame(core.DirTX, peer, fmt.Sprintf("%04X/%04X", cmd, subcmd), fmt.Sprintf("cmd=0x%04X sub=0x%04X len=%d", cmd, subcmd, len(payload)), frame, DescribeCommandFields(reqSlice), false)
		})
		if err != nil {
			return nil, err
		}
		off := 2
		if rawResp[0] == 0xD4 {
			off = 6
		}
		body = rawResp[off+7:]
	}
	ec := binary.LittleEndian.Uint16(body[0:2])
	c.logFrame(core.DirRX, peer, fmt.Sprintf("EC=%04X", ec), fmt.Sprintf("EndCode=0x%04X len=%d", ec, len(body)-2), rawResp, DescribeCommandFields(reqSlice), ec != 0)
	if ec != 0 {
		switch ec {
		case 0xC056:
			return nil, errors.New(core.Tr("MC EndCode=0xC056（软元件类型不支持该子命令或地址越界；字软元件 D/W/R/ZR 请用读字，位软元件 M/X/Y/B 可用读位）", "MC EndCode=0xC056 (device type does not support subcommand or address out of range; use word read for D/W/R/ZR, bit read for M/X/Y/B)"))
		case 0xC059:
			return nil, errors.New(core.Tr("MC EndCode=0xC059（命令/子命令不支持或报文过短）", "MC EndCode=0xC059 (unsupported command/subcommand or frame too short)"))
		case 0xC051:
			return nil, errors.New(core.Tr("MC EndCode=0xC051（写入数据长度不足）", "MC EndCode=0xC051 (insufficient write data length)"))
		default:
			return nil, fmt.Errorf("MC EndCode=0x%04X", ec)
		}
	}
	return body[2:], nil
}

func (c *Client) log(dir core.Direction, peer, fc, sum string) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum})
	}
}
func (c *Client) logErr(fc, sum string) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, FC: fc, Summary: sum, IsError: true})
	}
}
func (c *Client) logFrame(dir core.Direction, peer, fc, sum string, raw []byte, fds []core.FieldDetail, isErr bool) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, RawHex: strings.ToUpper(hex.EncodeToString(raw)), Fields: fds, IsError: isErr})
	}
}

func (c *Client) ReadWords(devName string, start uint32, count uint16) ([]uint16, error) {
	dev, _ := parseDeviceCode(devName)
	p := []byte{byte(start), byte(start >> 8), byte(start >> 16), dev, byte(count), byte(count >> 8)}
	data, err := c.exchange(0x0401, 0x0000, p)
	if err != nil {
		return nil, err
	}
	out := make([]uint16, len(data)/2)
	for i := range out {
		out[i] = binary.LittleEndian.Uint16(data[i*2 : i*2+2])
	}
	return out, nil
}

func (c *Client) WriteWords(devName string, start uint32, vals []uint16) error {
	dev, _ := parseDeviceCode(devName)
	p := []byte{byte(start), byte(start >> 8), byte(start >> 16), dev, byte(len(vals)), byte(len(vals) >> 8)}
	for _, v := range vals {
		p = append(p, byte(v), byte(v>>8))
	}
	_, err := c.exchange(0x1401, 0x0000, p)
	return err
}

func (c *Client) ReadBits(devName string, start uint32, count uint16) ([]bool, error) {
	dev, _ := parseDeviceCode(devName)
	p := []byte{byte(start), byte(start >> 8), byte(start >> 16), dev, byte(count), byte(count >> 8)}
	data, err := c.exchange(0x0401, 0x0001, p)
	if err != nil {
		return nil, err
	}
	out := make([]bool, count)
	for i := uint16(0); i < count; i++ {
		b := data[i/2]
		if i%2 == 0 {
			out[i] = b&0x10 != 0
		} else {
			out[i] = b&0x01 != 0
		}
	}
	return out, nil
}

func (c *Client) ReadModel() (string, error) {
	data, err := c.exchange(0x0101, 0x0000, nil)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data[:16]), "\x00 "), nil
}

// --- Plugin ---

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "MC / SLMP",
		Description: "三菱 MELSEC MC/SLMP 协议 (TCP 5000、3E/4E 二进制帧、0401/1401 D/W/R/ZR/M/X/Y/B 读写、型号查询)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "MC 3E/4E",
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
		return map[string]any{"config": si.srv.GetConfig(), "configPath": si.cfgPath, "listenAddr": si.srv.ListenAddr(), "d": si.srv.ReadWordSlice(DevD, 0, 120)}, nil
	case "update_config":
		var cfg ServerConfig
		_ = json.Unmarshal(params, &cfg)
		si.srv.ApplyConfig(cfg)
		if si.cfgPath != "" {
			_ = saveCfg(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.srv.GetConfig(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 MC 服务端指令: %s", "Unknown MC server command: %s"), method)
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
	case "read_words":
		var p struct {
			Device string `json:"device"`
			Start  uint32 `json:"start"`
			Count  uint16 `json:"count"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Count == 0 {
			p.Count = 1
		}
		vals, err := ci.cli.ReadWords(p.Device, p.Start, p.Count)
		return map[string]any{"values": vals}, err
	case "write_words":
		var p struct {
			Device string   `json:"device"`
			Start  uint32   `json:"start"`
			Values []uint16 `json:"values"`
		}
		_ = json.Unmarshal(params, &p)
		return map[string]any{"ok": true}, ci.cli.WriteWords(p.Device, p.Start, p.Values)
	case "read_bits":
		var p struct {
			Device string `json:"device"`
			Start  uint32 `json:"start"`
			Count  uint16 `json:"count"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Count == 0 {
			p.Count = 1
		}
		vals, err := ci.cli.ReadBits(p.Device, p.Start, p.Count)
		return map[string]any{"values": vals}, err
	case "model":
		m, err := ci.cli.ReadModel()
		return map[string]any{"model": m}, err
	default:
		return nil, fmt.Errorf(core.Tr("未知 MC 客户端指令: %s", "Unknown MC client command: %s"), method)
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
