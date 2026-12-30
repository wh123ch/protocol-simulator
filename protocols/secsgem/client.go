package secsgem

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

type InboxMsg struct {
	Time string `json:"time"`
	SF   string `json:"sf"`
	SML  string `json:"sml"`
}

type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	conn        net.Conn
	selected    bool
	running     bool
	state       string
	lastError   string
	sysSeq      atomic.Uint32
	pending     map[uint32]chan HSMSMessage
	inbox       []InboxMsg
	reconnectCh chan struct{}
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped", pending: make(map[uint32]chan HSMSMessage)}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	st := c.state
	if st == "" {
		if c.selected {
			st = "connected"
		} else {
			st = "stopped"
		}
	}
	return map[string]any{"connected": c.conn != nil, "selected": c.selected, "state": st, "lastError": c.lastError, "target": net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))}
}
func (c *Client) ListInbox() []InboxMsg {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]InboxMsg, len(c.inbox))
	copy(out, c.inbox)
	return out
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.TimeoutMs < 300 {
		cfg.TimeoutMs = 3000
	}
	if cfg.ReconnectIntervalMs < 500 {
		cfg.ReconnectIntervalMs = 3000
	} else if cfg.ReconnectIntervalMs > 60000 {
		cfg.ReconnectIntervalMs = 60000
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
	if err != nil {
		c.mu.Lock()
		c.state = "disconnected"
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logFrame(core.DirSYS, addr, "ERROR", fmt.Sprintf(core.Tr("连接 SECS/GEM 服务端 %s 失败: %v", "Failed to connect to SECS/GEM server %s: %v"), addr, err), nil, true)
		return err
	}
	c.mu.Lock()
	c.cfg = cfg
	c.conn = conn
	c.selected = false
	c.running = true
	c.state = "reconnecting"
	c.lastError = ""
	c.reconnectCh = make(chan struct{}, 1)
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.pending = make(map[uint32]chan HSMSMessage)
	c.mu.Unlock()
	c.logFrame(core.DirSYS, addr, "CONNECT", fmt.Sprintf(core.Tr("TCP 已连接到 SECS/GEM 服务端 %s", "TCP connected to SECS/GEM server %s"), addr), nil, false)

	c.wg.Add(1)
	go c.connLoop(conn, stopCh)

	rsp, err := c.sendControl(STypeSelectReq, cfg.SessionID)
	if err != nil || rsp.SType != STypeSelectRsp || rsp.HeaderByte3 != 0 {
		_ = c.Stop()
		if err != nil {
			c.logFrame(core.DirSYS, addr, "ERROR", fmt.Sprintf(core.Tr("HSMS Select 握手失败: %v", "HSMS Select handshake failed: %v"), err), nil, true)
			return err
		}
		errMsg := fmt.Errorf(core.Tr("Select.rsp 拒绝: status=%d", "Select.rsp rejected: status=%d"), rsp.HeaderByte3)
		c.logFrame(core.DirSYS, addr, "ERROR", errMsg.Error(), nil, true)
		return errMsg
	}
	c.mu.Lock()
	c.selected = true
	c.state = "connected"
	c.lastError = ""
	c.mu.Unlock()
	c.logSys("SELECTED", fmt.Sprintf(core.Tr("HSMS 会话已建立 (SessionID=%d)", "HSMS session established (SessionID=%d)"), cfg.SessionID))
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("SECS/GEM 客户端未启动", "SECS/GEM client is not started"))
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
			c.selected = false
		}
		for k, ch := range c.pending {
			close(ch)
			delete(c.pending, k)
		}
		cfg := c.cfg
		rch := c.reconnectCh
		if cfg.AutoReconnect {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		c.lastError = core.Tr("连接已断开", "Connection disconnected")
		c.mu.Unlock()
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		if cfg.AutoReconnect {
			c.logFrame(core.DirSYS, addr, "DISCONNECT", fmt.Sprintf(core.Tr("与 SECS/GEM 服务端 %s 连接已断开，准备重连", "Disconnected from SECS/GEM server %s, preparing to reconnect"), addr), nil, true)
		} else {
			c.logFrame(core.DirSYS, addr, "DISCONNECT", fmt.Sprintf(core.Tr("与 SECS/GEM 服务端 %s 连接已断开", "Disconnected from SECS/GEM server %s"), addr), nil, true)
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
			next, err := net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				if !cfg.AutoReconnect {
					c.state = "disconnected"
				}
				c.mu.Unlock()
				c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf(core.Tr("重连 SECS/GEM %s 失败: %v", "Failed to reconnect SECS/GEM %s: %v"), addr, err), nil, true)
				continue
			}
			conn = next
			c.mu.Lock()
			c.conn = conn
			c.selected = false
			c.mu.Unlock()
			go func() {
				if rsp, err := c.sendControl(STypeSelectReq, cfg.SessionID); err == nil && rsp.SType == STypeSelectRsp && rsp.HeaderByte3 == 0 {
					c.mu.Lock()
					c.selected = true
					c.state = "connected"
					c.lastError = ""
					c.mu.Unlock()
					c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf(core.Tr("重新连接并 Select 成功: %s", "Reconnected and selected successfully: %s"), addr), nil, false)
				}
			}()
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
	c.selected = false
	c.state = "stopped"
	c.lastError = ""
	for k, ch := range c.pending {
		close(ch)
		delete(c.pending, k)
	}
	c.mu.Unlock()
	if stop != nil {
		select {
		case <-stop:
		default:
			close(stop)
		}
	}
	if conn != nil {
		sep := HSMSMessage{SessionID: c.cfg.SessionID, SType: STypeSeparateReq, SystemBytes: c.sysSeq.Add(1)}
		raw := EncodeHSMS(sep)
		_, _ = conn.Write(raw)
		fc, sum := DescribeHSMS(sep)
		c.logFrame(core.DirTX, conn.RemoteAddr().String(), fc, sum, raw, false)
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("SECS/GEM 客户端已断开", "SECS/GEM client disconnected"))
	return nil
}

func (c *Client) readLoop(conn net.Conn, stopCh chan struct{}) {
	for {
		m, err := ReadHSMS(conn)
		if err != nil {
			return
		}
		fc, sum := DescribeHSMS(m)
		c.logFrame(core.DirRX, conn.RemoteAddr().String(), fc, sum, EncodeHSMS(m), m.SType == STypeRejectReq)

		if m.SType == STypeLinktestReq {
			rsp := HSMSMessage{SessionID: 0xFFFF, SType: STypeLinktestRsp, SystemBytes: m.SystemBytes}
			raw := EncodeHSMS(rsp)
			_, _ = conn.Write(raw)
			rfc, rsum := DescribeHSMS(rsp)
			c.logFrame(core.DirTX, conn.RemoteAddr().String(), rfc, rsum, raw, false)
			continue
		}
		if m.SType == STypeData && m.Function()%2 == 1 {
			// Primary message from equipment (e.g. S6F11 event or S5F1 alarm)
			sml := ""
			if len(m.Body) > 0 {
				if it, _, derr := DecodeItem(m.Body); derr == nil {
					sml = FormatSML(it, 0)
				}
			}
			c.mu.Lock()
			c.inbox = append([]InboxMsg{{Time: time.Now().Format("15:04:05.000"), SF: fmt.Sprintf("S%dF%d", m.Stream(), m.Function()), SML: sml}}, c.inbox...)
			if len(c.inbox) > 100 {
				c.inbox = c.inbox[:100]
			}
			c.mu.Unlock()
			if c.host != nil {
				c.host.Emit("secs:inbox", c.ListInbox())
			}
			if m.WBit() {
				ack := HSMSMessage{SessionID: m.SessionID, HeaderByte2: m.Stream(), HeaderByte3: m.Function() + 1, SystemBytes: m.SystemBytes, Body: EncodeItem(B(0))}
				raw := EncodeHSMS(ack)
				_, _ = conn.Write(raw)
				afc, asum := DescribeHSMS(ack)
				c.logFrame(core.DirTX, conn.RemoteAddr().String(), afc, asum, raw, false)
			}
			continue
		}
		c.mu.Lock()
		ch, ok := c.pending[m.SystemBytes]
		if ok {
			delete(c.pending, m.SystemBytes)
		}
		c.mu.Unlock()
		if ok {
			ch <- m
		}
	}
}

func (c *Client) sendAndWait(m HSMSMessage) (HSMSMessage, error) {
	c.mu.Lock()
	conn := c.conn
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	if conn == nil {
		c.mu.Unlock()
		return HSMSMessage{}, errors.New(core.Tr("SECS/GEM 客户端未连接", "SECS/GEM client is not connected"))
	}
	sys := c.sysSeq.Add(1)
	m.SystemBytes = sys
	ch := make(chan HSMSMessage, 1)
	c.pending[sys] = ch
	c.mu.Unlock()

	raw := EncodeHSMS(m)
	if _, err := conn.Write(raw); err != nil {
		c.mu.Lock()
		delete(c.pending, sys)
		c.mu.Unlock()
		return HSMSMessage{}, err
	}
	fc, sum := DescribeHSMS(m)
	c.logFrame(core.DirTX, conn.RemoteAddr().String(), fc, sum, raw, false)

	select {
	case rsp, ok := <-ch:
		if !ok {
			return HSMSMessage{}, errors.New(core.Tr("连接已断开", "Connection disconnected"))
		}
		return rsp, nil
	case <-time.After(timeout):
		c.mu.Lock()
		delete(c.pending, sys)
		c.mu.Unlock()
		return HSMSMessage{}, errors.New(core.Tr("T3/T6 超时", "T3/T6 timeout"))
	}
}

func (c *Client) sendControl(stype byte, sessionID uint16) (HSMSMessage, error) {
	return c.sendAndWait(HSMSMessage{SessionID: sessionID, SType: stype})
}

func (c *Client) Linktest() error {
	rsp, err := c.sendControl(STypeLinktestReq, 0xFFFF)
	if err != nil {
		return err
	}
	if rsp.SType != STypeLinktestRsp {
		return fmt.Errorf(core.Tr("异常 Linktest 应答: %d", "Unexpected Linktest response: %d"), rsp.SType)
	}
	return nil
}

func (c *Client) SendSF(stream, fn byte, body *Item) (map[string]any, error) {
	var raw []byte
	if body != nil {
		raw = EncodeItem(*body)
	}
	c.mu.RLock()
	sid := c.cfg.SessionID
	c.mu.RUnlock()
	rsp, err := c.sendAndWait(HSMSMessage{SessionID: sid, HeaderByte2: 0x80 | stream, HeaderByte3: fn, SType: STypeData, Body: raw})
	if err != nil {
		return nil, err
	}
	sml := ""
	if len(rsp.Body) > 0 {
		if it, _, derr := DecodeItem(rsp.Body); derr == nil {
			sml = FormatSML(it, 0)
		}
	}
	return map[string]any{"sf": fmt.Sprintf("S%dF%d", rsp.Stream(), rsp.Function()), "sml": sml}, nil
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
	var fds []core.FieldDetail
	if len(raw) >= 14 {
		fds = DescribeFields(HSMSMessage{
			SessionID: uint16(raw[4])<<8 | uint16(raw[5]), HeaderByte2: raw[6], HeaderByte3: raw[7],
			PType: raw[8], SType: raw[9], Body: raw[14:],
		})
	}
	c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: summary, RawHex: hx, Fields: fds, IsError: isErr})
}
