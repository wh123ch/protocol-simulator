package hartip

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type Client struct {
	host core.Host

	mu        sync.Mutex
	cfg       ClientConfig
	tcpConn   net.Conn
	udpConn   *net.UDPConn
	udpTarget *net.UDPAddr
	seq         atomic.Uint32
	connected   bool
	running     bool
	state       string
	lastError   string
	reconnectCh chan struct{}
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped"}
}

func (c *Client) GetConfig() ClientConfig { c.mu.Lock(); defer c.mu.Unlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.state
	if st == "" {
		if c.connected {
			st = "connected"
		} else {
			st = "stopped"
		}
	}
	return map[string]any{"connected": c.connected, "state": st, "lastError": c.lastError, "transport": c.cfg.Transport, "target": net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))}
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
	if cfg.TimeoutMs < 200 {
		cfg.TimeoutMs = 2500
	}
	if cfg.ReconnectIntervalMs < 500 {
		cfg.ReconnectIntervalMs = 3000
	} else if cfg.ReconnectIntervalMs > 60000 {
		cfg.ReconnectIntervalMs = 60000
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	c.mu.Lock()
	c.cfg = cfg
	if cfg.Transport == "udp" {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			c.mu.Unlock()
			return err
		}
		uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			c.mu.Unlock()
			return err
		}
		c.udpConn = uc
		c.udpTarget = ua
	} else {
		conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
		if err != nil {
			c.state = "disconnected"
			c.lastError = err.Error()
			c.mu.Unlock()
			c.logFrame(core.DirSYS, addr, "ERROR", fmt.Sprintf("连接 HART-IP 服务端 %s 失败: %v", addr, err), nil, true)
			return err
		}
		c.tcpConn = conn
	}
	c.connected = true
	c.mu.Unlock()

	resp, err := c.exchange(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDSessionInitiate, Payload: []byte{1, 0, 0, 0x75, 0x30}})
	if err != nil || resp.Status != StatusOK {
		_ = c.Stop()
		if err != nil {
			c.logFrame(core.DirSYS, addr, "ERROR", fmt.Sprintf("HART-IP 会话建立失败: %v", err), nil, true)
			return err
		}
		errMsg := fmt.Errorf("SessionInitiate 失败: status=0x%02X", resp.Status)
		c.logFrame(core.DirSYS, addr, "ERROR", errMsg.Error(), nil, true)
		return errMsg
	}
	c.mu.Lock()
	c.state = "connected"
	c.lastError = ""
	if cfg.Transport == "tcp" {
		c.running = true
		c.reconnectCh = make(chan struct{}, 1)
		c.stopCh = make(chan struct{})
		stopCh := c.stopCh
		c.mu.Unlock()
		c.wg.Add(1)
		go c.reconnectLoop(stopCh)
	} else {
		c.mu.Unlock()
	}
	c.logSys("CONNECT", fmt.Sprintf("HART-IP 会话已建立 (%s %s)", strings.ToUpper(cfg.Transport), addr))
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil || c.cfg.Transport != "tcp" {
		c.mu.Unlock()
		return errors.New("当前非运行中的 TCP 会话")
	}
	if c.tcpConn != nil {
		_ = c.tcpConn.Close()
		c.tcpConn = nil
	}
	c.connected = false
	c.state = "reconnecting"
	rch := c.reconnectCh
	c.mu.Unlock()
	if rch != nil {
		select {
		case rch <- struct{}{}:
		default:
		}
	}
	return nil
}

func (c *Client) reconnectLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	c.mu.Lock()
	interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
	rch := c.reconnectCh
	c.mu.Unlock()
	if interval < 500*time.Millisecond {
		interval = 3 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		manual := false
		select {
		case <-stopCh:
			return
		case <-rch:
			manual = true
		case <-t.C:
		}
		c.mu.Lock()
		need := c.running && !c.connected && c.cfg.Transport == "tcp" && (manual || c.cfg.AutoReconnect)
		cfg := c.cfg
		c.mu.Unlock()
		if !need {
			continue
		}
		c.mu.Lock()
		c.state = "reconnecting"
		c.mu.Unlock()
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
		if err != nil {
			c.mu.Lock()
			c.lastError = err.Error()
			if !cfg.AutoReconnect {
				c.state = "disconnected"
			}
			c.mu.Unlock()
			c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf("重连 HART-IP %s 失败: %v", addr, err), nil, true)
			continue
		}
		c.mu.Lock()
		if !c.running {
			_ = conn.Close()
			c.mu.Unlock()
			return
		}
		c.tcpConn = conn
		c.connected = true
		c.mu.Unlock()
		resp, err := c.exchange(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDSessionInitiate, Payload: []byte{1, 0, 0, 0x75, 0x30}})
		if err != nil || resp.Status != StatusOK {
			c.mu.Lock()
			c.connected = false
			if c.tcpConn != nil {
				_ = c.tcpConn.Close()
				c.tcpConn = nil
			}
			c.lastError = "SessionInitiate 失败"
			if !cfg.AutoReconnect {
				c.state = "disconnected"
			}
			c.mu.Unlock()
			c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf("重连 HART-IP %s 会话建立失败", addr), nil, true)
			continue
		}
		c.mu.Lock()
		c.state = "connected"
		c.lastError = ""
		c.mu.Unlock()
		c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf("重新连接 HART-IP 会话成功: %s", addr), nil, false)
	}
}

func (c *Client) Stop() error {
	c.mu.Lock()
	has := c.connected
	stop := c.stopCh
	c.running = false
	c.stopCh = nil
	c.state = "stopped"
	c.lastError = ""
	c.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	if has {
		_, _ = c.exchange(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDSessionClose})
	}
	c.mu.Lock()
	tc := c.tcpConn
	uc := c.udpConn
	c.tcpConn = nil
	c.udpConn = nil
	c.connected = false
	c.mu.Unlock()
	if tc != nil {
		_ = tc.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", "HART-IP 客户端已断开")
	return nil
}

func (c *Client) exchange(f Frame) (Frame, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.connected {
		return Frame{}, errors.New("HART-IP 客户端未连接")
	}
	f.SeqNum = uint16(c.seq.Add(1))
	raw := EncodeFrame(f)
	fc, sum := DescribeFrame(f)
	peer := fmt.Sprintf("%s:%d", c.cfg.Host, c.cfg.Port)
	to := time.Duration(c.cfg.TimeoutMs) * time.Millisecond

	if c.udpConn != nil {
		_ = c.udpConn.SetDeadline(time.Now().Add(to))
		if _, err := c.udpConn.WriteToUDP(raw, c.udpTarget); err != nil {
			return Frame{}, err
		}
		c.logFrame(core.DirTX, peer, fc, sum, raw, false)
		buf := make([]byte, 2048)
		n, _, err := c.udpConn.ReadFromUDP(buf)
		if err != nil {
			return Frame{}, err
		}
		resp, err := DecodeFrameBytes(buf[:n])
		if err != nil {
			return Frame{}, err
		}
		rfc, rsum := DescribeFrame(resp)
		c.logFrame(core.DirRX, peer, rfc, rsum, buf[:n], resp.Status != 0)
		return resp, nil
	}

	if c.tcpConn == nil {
		return Frame{}, errors.New("TCP 连接已关闭")
	}
	_ = c.tcpConn.SetDeadline(time.Now().Add(to))
	if _, err := c.tcpConn.Write(raw); err != nil {
		c.connected = false
		_ = c.tcpConn.Close()
		c.tcpConn = nil
		c.lastError = err.Error()
		if c.cfg.AutoReconnect {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		c.logSys("DISCONNECT", fmt.Sprintf("与服务端连接已断开: %v", err))
		return Frame{}, err
	}
	c.logFrame(core.DirTX, peer, fc, sum, raw, false)
	resp, err := ReadFrame(c.tcpConn)
	if err != nil {
		c.connected = false
		_ = c.tcpConn.Close()
		c.tcpConn = nil
		c.lastError = err.Error()
		if c.cfg.AutoReconnect {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		c.logSys("DISCONNECT", fmt.Sprintf("与服务端连接已断开: %v", err))
		return Frame{}, err
	}
	rfc, rsum := DescribeFrame(resp)
	c.logFrame(core.DirRX, peer, rfc, rsum, EncodeFrame(resp), resp.Status != 0)
	return resp, nil
}

func (c *Client) KeepAlive() error {
	resp, err := c.exchange(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDKeepAlive})
	if err != nil {
		return err
	}
	if resp.Status != StatusOK {
		return fmt.Errorf("KeepAlive status=0x%02X", resp.Status)
	}
	return nil
}

func (c *Client) SendCommand(cmd byte, data []byte) (map[string]any, error) {
	hp := EncodeHARTPDU(HARTPDU{Delimiter: 0x02, Addr: []byte{0x00}, Command: cmd, Data: data})
	resp, err := c.exchange(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDPassThrough, Payload: hp})
	if err != nil {
		return nil, err
	}
	if resp.Status != StatusOK {
		return nil, fmt.Errorf("HART-IP 错误 status=0x%02X", resp.Status)
	}
	rp, err := DecodeHARTPDU(resp.Payload)
	if err != nil {
		return nil, err
	}
	if len(rp.Data) < 2 {
		return nil, errors.New("HART 应答缺少状态字节")
	}
	rc, ds := rp.Data[0], rp.Data[1]
	body := rp.Data[2:]
	decoded := ""
	switch cmd {
	case 0:
		if len(body) >= 12 {
			id := uint32(body[9])<<16 | uint32(body[10])<<8 | uint32(body[11])
			decoded = fmt.Sprintf("Mfg=0x%02X Type=0x%02X Rev=%d DeviceID=0x%06X", body[1], body[2], body[4], id)
		}
	case 1:
		if len(body) >= 5 {
			decoded = fmt.Sprintf("PV=%.3f (unit=%d)", getFloat32(body[1:5]), body[0])
		}
	case 2:
		if len(body) >= 8 {
			decoded = fmt.Sprintf("I=%.3f mA, Range=%.2f%%", getFloat32(body[0:4]), getFloat32(body[4:8]))
		}
	case 3:
		if len(body) >= 24 {
			decoded = fmt.Sprintf("I=%.2fmA PV=%.2f SV=%.2f TV=%.2f QV=%.2f",
				getFloat32(body[0:4]), getFloat32(body[5:9]), getFloat32(body[10:14]), getFloat32(body[15:19]), getFloat32(body[20:24]))
		}
	case 12:
		decoded = UnpackASCII(body)
	case 13:
		if len(body) >= 21 {
			decoded = fmt.Sprintf("Tag=%s Desc=%s Date=%02d/%02d/%d", UnpackASCII(body[0:6]), UnpackASCII(body[6:18]), body[18], body[19], 1900+int(body[20]))
		}
	case 14:
		if len(body) >= 16 {
			decoded = fmt.Sprintf("Unit=%d Upper=%.2f Lower=%.2f Span=%.2f", body[3], getFloat32(body[4:8]), getFloat32(body[8:12]), getFloat32(body[12:16]))
		}
	default:
		decoded = strings.ToUpper(hex.EncodeToString(body))
	}
	return map[string]any{
		"command":      cmd,
		"responseCode": rc,
		"deviceStatus": ds,
		"decoded":      decoded,
		"rawHex":       strings.ToUpper(hex.EncodeToString(body)),
	}, nil
}

func (c *Client) logSys(fc, msg string) { c.logFrame(core.DirSYS, "", fc, msg, nil, false) }
func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	if c.host == nil {
		return
	}
	var hx string
	if len(raw) > 0 {
		hx = strings.ToUpper(hex.EncodeToString(raw))
	}
	c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: summary, RawHex: hx, Fields: DescribeFields(raw), IsError: isErr})
}
