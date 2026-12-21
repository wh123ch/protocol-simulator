package dlmscosem

import (
	"encoding/binary"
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

	mu          sync.RWMutex
	cfg         ClientConfig
	conn        net.Conn
	associated  bool
	running     bool
	state       string
	lastError   string
	reconnectCh chan struct{}
	stopCh      chan struct{}
	wg          sync.WaitGroup
	invokeSeq   atomic.Uint32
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
		if c.associated {
			st = "connected"
		} else {
			st = "stopped"
		}
	}
	return map[string]any{"connected": c.conn != nil, "associated": c.associated, "state": st, "lastError": c.lastError, "target": net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))}
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.ClientWPort == 0 {
		cfg.ClientWPort = 16
	}
	if cfg.ServerWPort == 0 {
		cfg.ServerWPort = 1
	}
	if cfg.MaxPDUSize < 128 {
		cfg.MaxPDUSize = 1024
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
		c.logFrame(core.DirSYS, addr, "ERROR", fmt.Sprintf("连接 DLMS/COSEM 服务端 %s 失败: %v", addr, err), nil, true)
		return err
	}
	c.mu.Lock()
	c.cfg = cfg
	c.conn = conn
	c.associated = false
	c.mu.Unlock()
	c.logSys("CONNECT", fmt.Sprintf("TCP 已连接到 DLMS/COSEM 服务端 %s", addr))

	resp, err := c.exchange(BuildAARQ(cfg.Password, cfg.MaxPDUSize))
	if err != nil {
		_ = c.Stop()
		c.logFrame(core.DirSYS, "", "ERROR", fmt.Sprintf("DLMS AARQ 握手失败: %v", err), nil, true)
		return err
	}
	if !ParseAAREAccepted(resp) {
		_ = c.Stop()
		c.logFrame(core.DirSYS, "", "ERROR", "DLMS AARE 拒绝建立应用关联（请检查 LLS 密码）", nil, true)
		return errors.New("DLMS AARE 拒绝建立应用关联（请检查 LLS 密码）")
	}
	c.mu.Lock()
	c.associated = true
	c.running = true
	c.state = "connected"
	c.lastError = ""
	c.reconnectCh = make(chan struct{}, 1)
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.mu.Unlock()
	c.wg.Add(1)
	go c.reconnectLoop(stopCh)
	c.logSys("ASSOC", fmt.Sprintf("已建立 DLMS/COSEM 关联 %s (WPort %d→%d)", addr, cfg.ClientWPort, cfg.ServerWPort))
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New("DLMS/COSEM 客户端未启动")
	}
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.associated = false
	}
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
	c.mu.RLock()
	interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
	rch := c.reconnectCh
	c.mu.RUnlock()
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
		c.mu.RLock()
		need := c.running && c.conn == nil && (manual || c.cfg.AutoReconnect)
		cfg := c.cfg
		c.mu.RUnlock()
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
			c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf("重连 DLMS/COSEM %s 失败: %v", addr, err), nil, true)
			continue
		}
		c.mu.Lock()
		if !c.running {
			_ = conn.Close()
			c.mu.Unlock()
			return
		}
		c.conn = conn
		c.associated = false
		c.mu.Unlock()
		resp, err := c.exchange(BuildAARQ(cfg.Password, cfg.MaxPDUSize))
		if err != nil || !ParseAAREAccepted(resp) {
			c.mu.Lock()
			if c.conn != nil {
				_ = c.conn.Close()
				c.conn = nil
			}
			c.lastError = "AARQ 握手失败"
			if !cfg.AutoReconnect {
				c.state = "disconnected"
			}
			c.mu.Unlock()
			c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf("重连 DLMS/COSEM %s AARQ 握手失败", addr), nil, true)
			continue
		}
		c.mu.Lock()
		c.associated = true
		c.state = "connected"
		c.lastError = ""
		c.mu.Unlock()
		c.logFrame(core.DirSYS, addr, "RECONNECT", fmt.Sprintf("重新连接并建立 DLMS/COSEM 关联成功: %s", addr), nil, false)
	}
}

func (c *Client) Stop() error {
	c.mu.Lock()
	conn := c.conn
	assoc := c.associated
	stop := c.stopCh
	c.running = false
	c.associated = false
	c.conn = nil
	c.state = "stopped"
	c.lastError = ""
	c.stopCh = nil
	c.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	if conn != nil {
		if assoc {
			_, _ = conn.Write(EncodeWrapper(c.cfg.ClientWPort, c.cfg.ServerWPort, berTLV(TagRLRQ, berTLV(0x80, []byte{0x00}))))
		}
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", "DLMS/COSEM 客户端已断开")
	return nil
}

func (c *Client) exchange(apdu []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil, errors.New("DLMS/COSEM 客户端未连接")
	}
	_ = c.conn.SetDeadline(time.Now().Add(time.Duration(c.cfg.TimeoutMs) * time.Millisecond))
	out := EncodeWrapper(c.cfg.ClientWPort, c.cfg.ServerWPort, apdu)
	if _, err := c.conn.Write(out); err != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.associated = false
		c.lastError = err.Error()
		if c.cfg.AutoReconnect {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		c.logSys("DISCONNECT", fmt.Sprintf("与服务端连接已断开: %v", err))
		return nil, err
	}
	fc, sum := DescribeAPDU(apdu)
	c.logFrame(core.DirTX, c.conn.RemoteAddr().String(), fc, sum, apdu, false)

	wf, err := ReadWrapper(c.conn)
	if err != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.associated = false
		c.lastError = err.Error()
		if c.cfg.AutoReconnect {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		c.logSys("DISCONNECT", fmt.Sprintf("与服务端连接已断开: %v", err))
		return nil, err
	}
	rfc, rsum := DescribeAPDU(wf.Payload)
	c.logFrame(core.DirRX, fmt.Sprintf("%s:%d", c.cfg.Host, c.cfg.Port), rfc, rsum, wf.Payload, rfc == "EXC")
	return wf.Payload, nil
}

func (c *Client) Get(classID uint16, obisStr string, attr byte) (COSEMValue, error) {
	ob, err := ParseOBIS(obisStr)
	if err != nil {
		return COSEMValue{}, err
	}
	inv := byte(c.invokeSeq.Add(1) & 0x7F)
	req := make([]byte, 13)
	req[0], req[1], req[2] = TagGetRequest, 0x01, inv
	binary.BigEndian.PutUint16(req[3:5], classID)
	copy(req[5:11], ob[:])
	req[11], req[12] = attr, 0x00 // access-selection absent
	resp, err := c.exchange(req)
	if err != nil {
		return COSEMValue{}, err
	}
	if len(resp) < 5 || resp[0] != TagGetResponse {
		return COSEMValue{}, fmt.Errorf("异常 GET 应答: % X", resp)
	}
	if resp[3] != 0x00 {
		return COSEMValue{}, fmt.Errorf("Data-Access-Result 错误码: %d", resp[4])
	}
	val, _, err := DecodeCOSEMData(resp[4:])
	return val, err
}

func (c *Client) Set(classID uint16, obisStr string, attr byte, val COSEMValue) error {
	ob, err := ParseOBIS(obisStr)
	if err != nil {
		return err
	}
	enc, err := EncodeCOSEMData(val)
	if err != nil {
		return err
	}
	inv := byte(c.invokeSeq.Add(1) & 0x7F)
	req := make([]byte, 13)
	req[0], req[1], req[2] = TagSetRequest, 0x01, inv
	binary.BigEndian.PutUint16(req[3:5], classID)
	copy(req[5:11], ob[:])
	req[11], req[12] = attr, 0x00
	req = append(req, enc...)
	resp, err := c.exchange(req)
	if err != nil {
		return err
	}
	if len(resp) < 4 || resp[0] != TagSetResponse || resp[3] != ResSuccess {
		return fmt.Errorf("SET 失败: % X", resp)
	}
	return nil
}

func (c *Client) Action(classID uint16, obisStr string, method byte) error {
	ob, err := ParseOBIS(obisStr)
	if err != nil {
		return err
	}
	inv := byte(c.invokeSeq.Add(1) & 0x7F)
	req := make([]byte, 13)
	req[0], req[1], req[2] = TagActionRequest, 0x01, inv
	binary.BigEndian.PutUint16(req[3:5], classID)
	copy(req[5:11], ob[:])
	req[11], req[12] = method, 0x00
	resp, err := c.exchange(req)
	if err != nil {
		return err
	}
	if len(resp) < 4 || resp[0] != TagActionResponse || resp[3] != ResSuccess {
		return fmt.Errorf("ACTION 失败: % X", resp)
	}
	return nil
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
