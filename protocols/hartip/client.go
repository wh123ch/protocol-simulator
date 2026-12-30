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
	tcpCli    *core.TCPReqRespClient
	udpConn   *net.UDPConn
	udpTarget *net.UDPAddr
	seq       atomic.Uint32
	connected bool
	state     string
	lastError string
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: core.ConnStateStopped}
}

func (c *Client) GetConfig() ClientConfig { c.mu.Lock(); defer c.mu.Unlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.Lock()
	cli := c.tcpCli
	udpConnected := c.udpConn != nil && c.connected
	st := c.state
	lastErr := c.lastError
	cfg := c.cfg
	c.mu.Unlock()
	connected := udpConnected
	if cli != nil {
		st, lastErr, connected, _ = cli.State()
	}
	if st == "" {
		st = core.ConnStateStopped
	}
	return map[string]any{"connected": connected, "state": st, "lastError": lastErr, "transport": cfg.Transport, "target": net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))}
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
	cfg.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	to := time.Duration(cfg.TimeoutMs) * time.Millisecond

	c.mu.Lock()
	c.cfg = cfg
	c.mu.Unlock()

	if cfg.Transport == "udp" {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			return err
		}
		c.mu.Lock()
		c.udpConn = uc
		c.udpTarget = ua
		c.connected = true
		c.mu.Unlock()
		resp, err := c.exchange(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDSessionInitiate, Payload: []byte{1, 0, 0, 0x75, 0x30}})
		if err != nil || resp.Status != StatusOK {
			_ = c.Stop()
			if err != nil {
				c.logFrame(core.DirSYS, addr, "ERROR", fmt.Sprintf(core.Tr("HART-IP 会话建立失败: %v", "Failed to establish HART-IP session: %v"), err), nil, true)
				return err
			}
			errMsg := fmt.Errorf(core.Tr("SessionInitiate 失败: status=0x%02X", "SessionInitiate failed: status=0x%02X"), resp.Status)
			c.logFrame(core.DirSYS, addr, "ERROR", errMsg.Error(), nil, true)
			return errMsg
		}
		c.mu.Lock()
		c.state = core.ConnStateConnected
		c.lastError = ""
		c.mu.Unlock()
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("HART-IP 会话已建立 (UDP %s)", "HART-IP session established (UDP %s)"), addr))
		return nil
	}

	cli := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    to,
		DialAndHandshake: func() (net.Conn, error) {
			conn, err := net.DialTimeout("tcp", addr, to)
			if err != nil {
				return nil, err
			}
			_ = conn.SetDeadline(time.Now().Add(to))
			initFrame := Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDSessionInitiate, SeqNum: uint16(c.seq.Add(1)), Payload: []byte{1, 0, 0, 0x75, 0x30}}
			raw := EncodeFrame(initFrame)
			if _, err := conn.Write(raw); err != nil {
				_ = conn.Close()
				return nil, err
			}
			fc, sum := DescribeFrame(initFrame)
			c.logFrame(core.DirTX, addr, fc, sum, raw, false)
			resp, err := ReadFrame(conn)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			rfc, rsum := DescribeFrame(resp)
			c.logFrame(core.DirRX, addr, rfc, rsum, EncodeFrame(resp), resp.Status != 0)
			if resp.Status != StatusOK {
				_ = conn.Close()
				return nil, fmt.Errorf(core.Tr("SessionInitiate 失败: status=0x%02X", "SessionInitiate failed: status=0x%02X"), resp.Status)
			}
			_ = conn.SetDeadline(time.Time{})
			return conn, nil
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) {
			resp, err := ReadFrame(conn)
			if err != nil {
				return nil, err
			}
			return EncodeFrame(resp), nil
		},
		OnDisconnected: func(peer string, err error, _ bool) {
			c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 HART-IP 服务端 %s 连接已断开: %v", "Disconnected from HART-IP server %s: %v"), peer, err))
		},
		OnReconnectResult: func(peer string, err error) {
			if err != nil {
				c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf(core.Tr("重连 HART-IP %s 失败: %v", "Failed to reconnect HART-IP %s: %v"), addr, err), nil, true)
			} else {
				c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf(core.Tr("重新连接 HART-IP 会话成功: %s", "Reconnected HART-IP session: %s"), addr), nil, false)
			}
		},
		OnStateChange: func(state, lastErr string) {
			c.mu.Lock()
			c.state = state
			c.lastError = lastErr
			c.connected = state == core.ConnStateConnected
			c.mu.Unlock()
		},
	})

	if _, err := cli.Start(); err != nil {
		c.logFrame(core.DirSYS, addr, "ERROR", fmt.Sprintf(core.Tr("连接 HART-IP 服务端 %s 失败: %v", "Failed to connect to HART-IP server %s: %v"), addr, err), nil, true)
		return err
	}
	c.mu.Lock()
	c.tcpCli = cli
	c.connected = true
	c.mu.Unlock()
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("HART-IP 会话已建立 (TCP %s)", "HART-IP session established (TCP %s)"), addr))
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
	uc := c.udpConn
	hasUDP := uc != nil && c.connected
	c.tcpCli = nil
	c.udpConn = nil
	c.connected = false
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()
	if cli != nil {
		cli.Stop(func(conn net.Conn) {
			raw := EncodeFrame(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDSessionClose, SeqNum: uint16(c.seq.Add(1))})
			_, _ = conn.Write(raw)
		})
	}
	if hasUDP {
		raw := EncodeFrame(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDSessionClose, SeqNum: uint16(c.seq.Add(1))})
		_ = uc.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = uc.WriteToUDP(raw, c.udpTarget)
	}
	if uc != nil {
		_ = uc.Close()
	}
	c.logSys("STOP", core.Tr("HART-IP 客户端已断开", "HART-IP client disconnected"))
	return nil
}

func (c *Client) exchange(f Frame) (Frame, error) {
	c.mu.Lock()
	cli := c.tcpCli
	uc := c.udpConn
	ut := c.udpTarget
	cfg := c.cfg
	udpOK := uc != nil && c.connected
	c.mu.Unlock()

	f.SeqNum = uint16(c.seq.Add(1))
	raw := EncodeFrame(f)
	fc, sum := DescribeFrame(f)
	peer := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	to := time.Duration(cfg.TimeoutMs) * time.Millisecond

	if uc != nil {
		if !udpOK {
			return Frame{}, errors.New(core.Tr("HART-IP 客户端未连接", "HART-IP client is not connected"))
		}
		_ = uc.SetDeadline(time.Now().Add(to))
		if _, err := uc.WriteToUDP(raw, ut); err != nil {
			return Frame{}, err
		}
		c.logFrame(core.DirTX, peer, fc, sum, raw, false)
		buf := make([]byte, 2048)
		n, _, err := uc.ReadFromUDP(buf)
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
	if cli == nil {
		return Frame{}, errors.New(core.Tr("HART-IP 客户端未连接", "HART-IP client is not connected"))
	}
	rxRaw, err := cli.RoundTrip(raw, to, func(p string) {
		c.logFrame(core.DirTX, peer, fc, sum, raw, false)
	})
	if err != nil {
		return Frame{}, err
	}
	resp, err := DecodeFrameBytes(rxRaw)
	if err != nil {
		return Frame{}, err
	}
	rfc, rsum := DescribeFrame(resp)
	c.logFrame(core.DirRX, peer, rfc, rsum, rxRaw, resp.Status != 0)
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
		return nil, fmt.Errorf(core.Tr("HART-IP 错误 status=0x%02X", "HART-IP error status=0x%02X"), resp.Status)
	}
	rp, err := DecodeHARTPDU(resp.Payload)
	if err != nil {
		return nil, err
	}
	if len(rp.Data) < 2 {
		return nil, errors.New(core.Tr("HART 应答缺少状态字节", "HART response missing status bytes"))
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
