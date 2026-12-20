package oracle

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"protosim/core"
)

type ClientConfig struct {
	Host             string `json:"host"`
	Port             int    `json:"port"`
	ServiceName      string `json:"serviceName"`
	UserName         string `json:"userName"`
	Password         string `json:"password"`
	RequestTimeoutMs int    `json:"requestTimeoutMs"`
	AutoReconnect    bool   `json:"autoReconnect"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:             "127.0.0.1",
		Port:             DefaultPort,
		ServiceName:      "ORCL",
		UserName:         "SYSTEM",
		Password:         "oracle",
		RequestTimeoutMs: 5000,
		AutoReconnect:    true,
	}
}

type ClientStatus struct {
	State       string `json:"state"` // "stopped" | "connected" | "reconnecting" | "disconnected"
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

type Client struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ClientConfig
	running   bool
	conn      net.Conn
	state     string
	lastError string

	ioMu        sync.Mutex
	pollsMu     sync.RWMutex
	polls       []PollTask
	stopCh      chan struct{}
	reconnectCh chan struct{}
	wg          sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped"}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:       c.state,
		RemoteAddr:  net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port)),
		ServiceName: c.cfg.ServiceName,
		UserName:    c.cfg.UserName,
		LastError:   c.lastError,
	}
}

func (c *Client) ListPolls() []PollTask {
	c.pollsMu.RLock()
	defer c.pollsMu.RUnlock()
	return append([]PollTask(nil), c.polls...)
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	c.pollsMu.Lock()
	c.polls = append([]PollTask(nil), tasks...)
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func (c *Client) dialAndLogin(cfg ClientConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 1. TNS Connect -> Accept / Refuse
	conPkt := encodeConnect(cfg.Host, cfg.Port, cfg.ServiceName, 8192)
	if _, err := conn.Write(conPkt); err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp, _, err := readTNSPacket(conn)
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
		return nil, fmt.Errorf("预期 TNS Accept(2)，实际 %s(%d)", tnsTypeName(resp.Type), resp.Type)
	}

	// 2. TTC PRO + DTY
	if _, err := conn.Write(encodeData(TNSFlagNormal, TTCFuncPRO, []byte(`{"protocol":6}`))); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, _, err := readTNSPacket(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(encodeData(TNSFlagNormal, TTCFuncDTY, []byte(`{"charset":"AL32UTF8"}`))); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, _, err := readTNSPacket(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}

	// 3. TTC Auth
	authJSON, _ := json.Marshal(map[string]string{"userName": cfg.UserName, "password": cfg.Password})
	if _, err := conn.Write(encodeData(TNSFlagNormal, TTCFuncAuth, authJSON)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	ap, _, err := readTNSPacket(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_, _, apay, err := decodeData(ap.Body)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var authRes struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	_ = json.Unmarshal(apay, &authRes)
	if !authRes.OK {
		_ = conn.Close()
		if authRes.Error == "" {
			authRes.Error = "ORA-01017: 登录失败"
		}
		return nil, errors.New(authRes.Error)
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
	conn, err := c.dialAndLogin(cfg)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.cfg = cfg
	c.conn = conn
	c.running = true
	c.state = "connected"
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.reconnectCh = make(chan struct{}, 1)
	c.mu.Unlock()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "LOGIN", Summary: fmt.Sprintf("已登录 Oracle TNS %s/%s (%s)", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), cfg.ServiceName, cfg.UserName)})
	c.host.Emit("oracle:client_status", c.Status())
	c.wg.Add(2)
	go c.reconnectLoop()
	go c.pollLoop()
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
	if conn != nil {
		_, _ = conn.Write(encodeData(TNSFlagEOF, TTCFuncLogoff, nil))
		_ = conn.Close()
	}
	c.wg.Wait()
	c.host.Emit("oracle:client_status", c.Status())
	return nil
}

func (c *Client) ReconnectNow() error {
	c.mu.RLock()
	running := c.running
	rch := c.reconnectCh
	c.mu.RUnlock()
	if !running {
		return errors.New("客户端未启动")
	}
	select {
	case rch <- struct{}{}:
	default:
	}
	return nil
}

func (c *Client) markDisconnected(err error) {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return
	}
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	c.lastError = err.Error()
	if c.cfg.AutoReconnect {
		c.state = "reconnecting"
	} else {
		c.state = "disconnected"
	}
	c.mu.Unlock()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "DROP", Summary: fmt.Sprintf("与 Oracle 服务端连接断开: %v", err), IsError: true})
	c.host.Emit("oracle:client_status", c.Status())
}

func (c *Client) reconnectLoop() {
	defer c.wg.Done()
	t := time.NewTicker(1500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-c.reconnectCh:
			c.tryReconnect()
		case <-t.C:
			c.mu.RLock()
			need := c.running && c.conn == nil && c.cfg.AutoReconnect
			c.mu.RUnlock()
			if need {
				c.tryReconnect()
			}
		}
	}
}

func (c *Client) tryReconnect() {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	conn, err := c.dialAndLogin(cfg)
	if err != nil {
		c.mu.Lock()
		c.lastError = err.Error()
		c.mu.Unlock()
		c.host.Emit("oracle:client_status", c.Status())
		return
	}
	c.mu.Lock()
	if !c.running {
		_ = conn.Close()
		c.mu.Unlock()
		return
	}
	c.conn = conn
	c.state = "connected"
	c.lastError = ""
	c.mu.Unlock()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "RECONN", Summary: "Oracle TNS 已重连成功"})
	c.host.Emit("oracle:client_status", c.Status())
}

func (c *Client) Query(sqlText string) (SQLResult, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return SQLResult{}, errors.New("未连接到 Oracle 服务端")
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := encodeData(TNSFlagNormal, TTCFuncSQL, []byte(sqlText))
	if _, err := conn.Write(req); err != nil {
		c.markDisconnected(err)
		return SQLResult{}, err
	}
	c.host.Log(core.FrameLog{Direction: core.DirTX, FC: "SQL", Summary: sqlText})
	resp, _, err := readTNSPacket(conn)
	if err != nil {
		c.markDisconnected(err)
		return SQLResult{}, err
	}
	_, _, payload, err := decodeData(resp.Body)
	if err != nil {
		return SQLResult{}, err
	}
	var out SQLResult
	if err := json.Unmarshal(payload, &out); err != nil {
		return SQLResult{}, err
	}
	c.host.Log(core.FrameLog{Direction: core.DirRX, FC: "SQL-RES", Summary: fmt.Sprintf("rows=%d affected=%d err=%s", len(out.Rows), out.RowsAffected, out.Error), IsError: out.Error != ""})
	return out, nil
}

func (c *Client) SendMarker() (map[string]any, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New("未连接到 Oracle 服务端")
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(encodeMarker(1, 2)); err != nil {
		c.markDisconnected(err)
		return nil, err
	}
	resp, _, err := readTNSPacket(conn)
	if err != nil {
		c.markDisconnected(err)
		return nil, err
	}
	return map[string]any{"type": tnsTypeName(resp.Type)}, nil
}

func (c *Client) pollLoop() {
	defer c.wg.Done()
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	last := make(map[string]time.Time)
	for {
		select {
		case <-c.stopCh:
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
