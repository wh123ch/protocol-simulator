package oracle

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	UseTLS              bool   `json:"useTls"`
	ServiceName         string `json:"serviceName"`
	UserName            string `json:"userName"`
	Password            string `json:"password"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{Host: "127.0.0.1", Port: DefaultPort, ServiceName: "ORCL", UserName: "SYSTEM", Password: "oracle", RequestTimeoutMs: 5000, AutoReconnect: true, ReconnectIntervalMs: 3000}
}

type ClientStatus struct {
	State       string `json:"state"`
	RemoteAddr  string `json:"remoteAddr"`
	ServiceName string `json:"serviceName"`
	UserName    string `json:"userName"`
	LastError   string `json:"lastError"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	SQL        string `json:"sql"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type respEvent struct {
	pkt TNSPacket
	err error
}

type Client struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ClientConfig
	running   bool
	conn      net.Conn
	state     string
	lastError string

	ioMu        sync.Mutex
	respMu      sync.Mutex
	pendingCh   chan respEvent
	pendingFC   string
	pollsMu     sync.RWMutex
	polls       []PollTask
	stopCh      chan struct{}
	reconnectCh chan struct{}
	wg          sync.WaitGroup
}

func NewClient(host core.Host) *Client { return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped"} }
func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{State: c.state, RemoteAddr: net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port)), ServiceName: c.cfg.ServiceName, UserName: c.cfg.UserName, LastError: c.lastError}
}
func (c *Client) ListPolls() []PollTask { c.pollsMu.RLock(); defer c.pollsMu.RUnlock(); return append([]PollTask(nil), c.polls...) }
func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	c.pollsMu.Lock()
	c.polls = append([]PollTask(nil), tasks...)
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func (c *Client) logRaw(dir core.Direction, peer, fc, sum string, raw []byte, isErr bool) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, RawHex: formatHex(raw), Fields: DescribeTNSFields(raw), IsError: isErr})
	}
}

func (c *Client) logSys(fc, sum string, isErr bool) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, FC: fc, Summary: sum, IsError: isErr})
	}
}

func (c *Client) writePkt(conn net.Conn, raw []byte, fc, sum string) error {
	_, err := conn.Write(raw)
	if err == nil {
		c.logRaw(core.DirTX, conn.RemoteAddr().String(), fc, sum, raw, false)
	}
	return err
}

func (c *Client) readPkt(conn net.Conn, fc string) (TNSPacket, error) {
	pkt, raw, err := readTNSPacket(conn)
	if err == nil {
		c.logRaw(core.DirRX, conn.RemoteAddr().String(), tnsTypeName(pkt.Type), fmt.Sprintf("TNS %s (%s, %d B)", tnsTypeName(pkt.Type), fc, len(raw)), raw, pkt.Type == TNSTypeRefuse)
	}
	return pkt, err
}

func (c *Client) dialAndLogin(cfg ClientConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	var conn net.Conn
	var err error
	if cfg.UseTLS {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = net.DialTimeout("tcp", addr, timeout)
	}
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if err := c.writePkt(conn, encodeConnect(cfg.Host, cfg.Port, cfg.ServiceName, 8192), "CONNECT", "TNS CONNECT svc="+cfg.ServiceName); err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp, err := c.readPkt(conn, "CONNECT")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.Type == TNSTypeRefuse {
		_ = conn.Close()
		return nil, errors.New(decodeRefuse(resp.Body))
	}
	if resp.Type != TNSTypeAccept {
		_ = conn.Close()
		return nil, fmt.Errorf(core.Tr("预期 TNS Accept(2)，实际 %s(%d)", "Expected TNS Accept(2), got %s(%d)"), tnsTypeName(resp.Type), resp.Type)
	}

	if err := c.writePkt(conn, encodeData(TNSFlagNormal, TTCFuncPRO, encodeTTCKV([][2]string{{"TTC_PROTO", "6"}})), "TTC_PRO", "TTC Protocol Negotiation"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := c.readPkt(conn, "TTC_PRO"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := c.writePkt(conn, encodeData(TNSFlagNormal, TTCFuncDTY, encodeTTCKV([][2]string{{"CHARSET", "AL32UTF8"}})), "TTC_DTY", "TTC DataType Negotiation"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := c.readPkt(conn, "TTC_DTY"); err != nil {
		_ = conn.Close()
		return nil, err
	}

	userUp := strings.ToUpper(strings.TrimSpace(cfg.UserName))
	if err := c.writePkt(conn, encodeData(TNSFlagNormal, TTCFuncOSessKey, encodeTTCKV([][2]string{{"AUTH_USER", userUp}})), "OSESSKEY", "OSESSKEY user="+userUp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	skPkt, err := c.readPkt(conn, "OSESSKEY")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_, _, skPay, err := decodeData(skPkt.Body)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	skKV, err := decodeTTCKV(skPay)
	if err != nil || skKV["AUTH_SESSKEY_NONCE"] == "" {
		_ = conn.Close()
		return nil, errors.New(core.Tr("TTC OSESSKEY 应答缺少 nonce", "TTC OSESSKEY response missing nonce"))
	}
	proof := computeAuthProof(userUp, cfg.Password, skKV["AUTH_SESSKEY_NONCE"])
	if err := c.writePkt(conn, encodeData(TNSFlagNormal, TTCFuncOAuth, encodeTTCKV([][2]string{{"AUTH_USER", userUp}, {"AUTH_PASSWORD", proof}})), "OAUTH", "OAUTH user="+userUp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	ap, err := c.readPkt(conn, "OAUTH")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_, _, apay, err := decodeData(ap.Body)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	authKV, _ := decodeTTCKV(apay)
	if authKV["STATUS"] != "OK" {
		_ = conn.Close()
		msg := authKV["ERROR"]
		if msg == "" {
			msg = "ORA-01017: invalid username/password; logon denied"
		}
		return nil, errors.New(msg)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.RequestTimeoutMs <= 0 {
		cfg.RequestTimeoutMs = 5000
	}
	if cfg.ReconnectIntervalMs < 500 {
		cfg.ReconnectIntervalMs = 3000
	} else if cfg.ReconnectIntervalMs > 60000 {
		cfg.ReconnectIntervalMs = 60000
	}
	conn, err := c.dialAndLogin(cfg)
	if err != nil {
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接/登录 Oracle %s/%s 失败: %v", "Failed to connect/login Oracle %s/%s: %v"), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), cfg.ServiceName, err), true)
		return err
	}
	stopCh := make(chan struct{})
	c.mu.Lock()
	c.cfg = cfg
	c.conn = conn
	c.running = true
	c.state = "connected"
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = make(chan struct{}, 1)
	c.mu.Unlock()
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接并登录 Oracle %s/%s (%s)", "Connected and logged into Oracle %s/%s (%s)"), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), cfg.ServiceName, cfg.UserName), false)
	c.host.Emit("oracle:client_status", c.Status())
	c.wg.Add(3)
	go c.readLoop(conn, stopCh)
	go c.reconnectLoop(stopCh)
	go c.pollLoop(stopCh)
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	close(c.stopCh)
	conn := c.conn
	c.conn = nil
	c.state = "stopped"
	c.mu.Unlock()
	c.failPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = c.writePkt(conn, encodeData(TNSFlagEOF, TTCFuncLogoff, nil), "LOGOFF", "TTC LOGOFF")
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("Oracle 客户端已断开并停止", "Oracle client disconnected and stopped"), false)
	c.host.Emit("oracle:client_status", c.Status())
	return nil
}

func (c *Client) failPending(err error) {
	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
	c.pendingFC = ""
	c.respMu.Unlock()
	if ch != nil {
		ch <- respEvent{err: err}
	}
}

func (c *Client) readLoop(conn net.Conn, stopCh chan struct{}) {
	defer c.wg.Done()
	peer := conn.RemoteAddr().String()
	for {
		pkt, raw, err := readTNSPacket(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		c.respMu.Lock()
		ch := c.pendingCh
		fc := c.pendingFC
		c.pendingCh = nil
		c.pendingFC = ""
		c.respMu.Unlock()

		label := tnsTypeName(pkt.Type)
		sum := fmt.Sprintf("TNS %s (%d B)", label, len(raw))
		if fc != "" {
			sum = fmt.Sprintf("TNS %s (%s, %d B)", label, fc, len(raw))
		}
		c.logRaw(core.DirRX, peer, label, sum, raw, pkt.Type == TNSTypeRefuse)
		if ch != nil {
			ch <- respEvent{pkt: pkt}
		}
	}
}

func (c *Client) ReconnectNow() error {
	c.mu.RLock()
	running, rch := c.running, c.reconnectCh
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	select {
	case rch <- struct{}{}:
	default:
	}
	return nil
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || (conn != nil && c.conn != conn) || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	c.conn = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = "reconnecting"
	} else {
		c.state = "disconnected"
	}
	rch := c.reconnectCh
	c.mu.Unlock()
	_ = old.Close()
	c.failPending(err)
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 Oracle 服务端连接已断开: %v", "Disconnected from Oracle server: %v"), err), true)
	c.host.Emit("oracle:client_status", c.Status())
	if autoRec {
		select {
		case rch <- struct{}{}:
		default:
		}
	}
}

func (c *Client) reconnectLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		select {
		case <-stopCh:
			return
		case <-c.reconnectCh:
		}
		for {
			c.mu.RLock()
			running := c.running
			connected := c.conn != nil
			autoRec := c.cfg.AutoReconnect
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if interval < 500*time.Millisecond {
				interval = 3 * time.Second
			}
			timer := time.NewTimer(interval)
			select {
			case <-stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			c.mu.RLock()
			running = c.running
			connected = c.conn != nil
			autoRec = c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec {
				c.mu.Lock()
				c.state = "disconnected"
				c.mu.Unlock()
				c.host.Emit("oracle:client_status", c.Status())
				break
			}
			if c.tryReconnect(stopCh) {
				break
			}
		}
	}
}

func (c *Client) tryReconnect(stopCh chan struct{}) bool {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	conn, err := c.dialAndLogin(cfg)
	if err != nil {
		c.mu.Lock()
		if !c.running {
			c.mu.Unlock()
			return false
		}
		c.lastError = err.Error()
		c.state = "reconnecting"
		c.mu.Unlock()
		c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重连 Oracle 失败: %v", "Failed to reconnect Oracle: %v"), err), true)
		c.host.Emit("oracle:client_status", c.Status())
		return false
	}
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		_ = conn.Close()
		return false
	}
	c.conn = conn
	c.state = "connected"
	c.lastError = ""
	c.wg.Add(1)
	go c.readLoop(conn, stopCh)
	c.mu.Unlock()
	c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重新连接 Oracle 成功: %s/%s", "Reconnected to Oracle: %s/%s"), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), cfg.ServiceName), false)
	c.host.Emit("oracle:client_status", c.Status())
	return true
}

func (c *Client) roundTrip(raw []byte, fc, sum string) (TNSPacket, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return TNSPacket{}, errors.New(core.Tr("未连接到 Oracle 服务端", "Not connected to Oracle server"))
	}
	ch := make(chan respEvent, 1)
	c.respMu.Lock()
	c.pendingCh = ch
	c.pendingFC = fc
	c.respMu.Unlock()

	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	err := c.writePkt(conn, raw, fc, sum)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
			c.pendingFC = ""
		}
		c.respMu.Unlock()
		c.markDisconnected(conn, err)
		return TNSPacket{}, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		return ev.pkt, ev.err
	case <-timer.C:
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
			c.pendingFC = ""
		}
		c.respMu.Unlock()
		terr := fmt.Errorf(core.Tr("等待 Oracle 应答超时 (%s)", "Timed out waiting for Oracle response (%s)"), timeout)
		c.markDisconnected(conn, terr)
		return TNSPacket{}, terr
	case <-stopCh:
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
			c.pendingFC = ""
		}
		c.respMu.Unlock()
		return TNSPacket{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) Query(sqlText string) (SQLResult, error) {
	resp, err := c.roundTrip(encodeData(TNSFlagNormal, TTCFuncOAll8, []byte(sqlText)), "OALL8", sqlText)
	if err != nil {
		return SQLResult{}, err
	}
	_, _, payload, err := decodeData(resp.Body)
	if err != nil {
		return SQLResult{}, err
	}
	return decodeBinarySQLResult(payload)
}

func (c *Client) SendMarker() (map[string]any, error) {
	resp, err := c.roundTrip(encodeMarker(1, 2), "MARKER", "TNS MARKER")
	if err != nil {
		return nil, err
	}
	return map[string]any{"type": tnsTypeName(resp.Type)}, nil
}

func (c *Client) pollLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	last := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			c.pollsMu.RLock()
			snap := append([]PollTask(nil), c.polls...)
			c.pollsMu.RUnlock()
			changed := false
			for i, task := range snap {
				if !task.Enabled {
					continue
				}
				iv := task.IntervalMs
				if iv < 200 {
					iv = 2000
				}
				if l, ok := last[task.ID]; ok && now.Sub(l) < time.Duration(iv)*time.Millisecond {
					continue
				}
				last[task.ID] = now
				res, err := c.Query(task.SQL)
				c.pollsMu.Lock()
				if i < len(c.polls) && c.polls[i].ID == task.ID {
					c.polls[i].UpdatedAt = now.Format("15:04:05.000")
					if err != nil {
						c.polls[i].LastError = err.Error()
						c.polls[i].LastValue = ""
					} else if res.Error != "" {
						c.polls[i].LastError = res.Error
						c.polls[i].LastValue = ""
					} else {
						c.polls[i].LastError = ""
						c.polls[i].LastValue = fmt.Sprintf("rows=%d %v", len(res.Rows), res.Rows)
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("oracle:polls", c.ListPolls())
			}
		}
	}
}
