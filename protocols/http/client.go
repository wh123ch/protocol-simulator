package http

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	HttpVersion         string `json:"httpVersion"` // "HTTP/1.1" or "HTTP/1.0"
	KeepAlive           bool   `json:"keepAlive"`
	FollowRedirects     bool   `json:"followRedirects"`
	MaxRedirects        int    `json:"maxRedirects"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		HttpVersion:         "HTTP/1.1",
		KeepAlive:           true,
		FollowRedirects:     true,
		MaxRedirects:        5,
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    8000,
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.HttpVersion != "HTTP/1.0" {
		c.HttpVersion = "HTTP/1.1"
	}
	if c.MaxRedirects < 0 || c.MaxRedirects > 20 {
		c.MaxRedirects = 5
	}
	if c.ConnectTimeoutMs <= 0 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs <= 0 {
		c.RequestTimeoutMs = 8000
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 3000
	}
}

type ClientStatus struct {
	State      string `json:"state"` // stopped, connected, reconnecting, disconnected
	RemoteAddr string `json:"remoteAddr"`
	LocalAddr  string `json:"localAddr"`
	LastError  string `json:"lastError"`
	Requests   uint64 `json:"requests"`
	Responses  uint64 `json:"responses"`
	Errors     uint64 `json:"errors"`
}

type RequestInput struct {
	Method         string     `json:"method"`
	Target         string     `json:"target"`
	Headers        []HeaderKV `json:"headers"`
	Body           string     `json:"body"`
	SendChunked    bool       `json:"sendChunked"`
	ExpectContinue bool       `json:"expectContinue"`
	ConnectionMode string     `json:"connectionMode"` // "", "keep-alive", "close"
}

type ResponseResult struct {
	Version    string     `json:"version"`
	StatusCode int        `json:"statusCode"`
	Reason     string     `json:"reason"`
	Headers    []HeaderKV `json:"headers"`
	Body       string     `json:"body"`
	Chunked    bool       `json:"chunked"`
	ChunkSizes []int      `json:"chunkSizes"`
	Got100     bool       `json:"got100"`
	ElapsedMs  int64      `json:"elapsedMs"`
	Redirects  []string   `json:"redirects"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Method     string `json:"method"`
	Target     string `json:"target"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type Client struct {
	host core.Host

	ioMu       sync.Mutex
	mu         sync.RWMutex
	cfg        ClientConfig
	running    bool
	conn       net.Conn
	br         *bufio.Reader
	state      string
	remoteAddr string
	localAddr  string
	lastError  string

	pollsMu sync.RWMutex
	polls   []PollTask

	stopCh      chan struct{}
	reconnectCh chan struct{}
	wg          sync.WaitGroup

	requests  atomic.Uint64
	responses atomic.Uint64
	errCount  atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:  host,
		cfg:   DefaultClientConfig(),
		state: "stopped",
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:      c.state,
		RemoteAddr: c.remoteAddr,
		LocalAddr:  c.localAddr,
		LastError:  c.lastError,
		Requests:   c.requests.Load(),
		Responses:  c.responses.Load(),
		Errors:     c.errCount.Load(),
	}
}

func (c *Client) emitStatus() {
	c.host.Emit("http:client_status", c.Status())
}

func (c *Client) ListPolls() []PollTask {
	c.pollsMu.RLock()
	defer c.pollsMu.RUnlock()
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	return out
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	cleaned := make([]PollTask, 0, len(tasks))
	for i, t := range tasks {
		if strings.TrimSpace(t.Target) == "" {
			continue
		}
		if t.ID == "" {
			t.ID = fmt.Sprintf("hpoll-%d", i+1)
		}
		if t.Method == "" {
			t.Method = "GET"
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 2000
		}
		cleaned = append(cleaned, t)
	}
	c.pollsMu.Lock()
	c.polls = cleaned
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("HTTP 客户端已在运行中", "HTTP client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.state = "reconnecting"
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.reconnectCh = make(chan struct{}, 1)
	c.mu.Unlock()

	c.ioMu.Lock()
	err := c.dialLocked()
	c.ioMu.Unlock()
	if err != nil {
		c.mu.Lock()
		c.running = false
		c.state = "stopped"
		c.lastError = err.Error()
		close(c.stopCh)
		c.mu.Unlock()
		c.emitStatus()
		return err
	}

	c.wg.Add(3)
	go c.connMonitorLoop()
	go c.connManagerLoop()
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
	c.state = "stopped"
	c.mu.Unlock()

	c.ioMu.Lock()
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.br = nil
	}
	c.ioMu.Unlock()

	c.wg.Wait()
	c.emitStatus()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("HTTP 客户端已断开连接", "HTTP client disconnected")})
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	running := c.running
	ch := c.reconnectCh
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	c.ioMu.Lock()
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.br = nil
	}
	err := c.dialLocked()
	c.ioMu.Unlock()
	if err != nil {
		c.markDisconnected(err)
		select {
		case ch <- struct{}{}:
		default:
		}
		return err
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "RECONN", Summary: core.Tr("HTTP 重新连接成功", "HTTP reconnected successfully")})
	return nil
}

func (c *Client) dialLocked() error {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		return fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}
	c.conn = conn
	c.br = bufio.NewReaderSize(conn, 16384)
	c.mu.Lock()
	c.remoteAddr = addr
	c.localAddr = conn.LocalAddr().String()
	c.state = "connected"
	c.lastError = ""
	c.mu.Unlock()
	c.emitStatus()
	return nil
}

func (c *Client) markDisconnected(err error) {
	c.mu.Lock()
	if !c.running || (c.state != "connected" && c.state != "reconnecting") {
		c.mu.Unlock()
		return
	}
	peer := c.remoteAddr
	autoRec := c.cfg.AutoReconnect
	msg := fmt.Sprintf(core.Tr("与 HTTP 服务端 %s 的连接已断开", "Disconnected from HTTP server %s"), peer)
	if err != nil {
		msg = fmt.Sprintf(core.Tr("与 HTTP 服务端 %s 的连接已断开: %v", "Disconnected from HTTP server %s: %v"), peer, err)
	}
	c.lastError = msg
	if autoRec {
		c.state = "reconnecting"
	} else {
		c.state = "disconnected"
	}
	ch := c.reconnectCh
	c.mu.Unlock()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "DISC", Summary: msg, IsError: true})
	c.emitStatus()
	if autoRec {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (c *Client) connMonitorLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(800 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			if !c.ioMu.TryLock() {
				continue
			}
			conn := c.conn
			br := c.br
			if conn != nil && br != nil {
				_ = conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
				_, err := br.Peek(1)
				_ = conn.SetReadDeadline(time.Time{})
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						c.ioMu.Unlock()
						continue
					}
					_ = conn.Close()
					c.conn = nil
					c.br = nil
					c.ioMu.Unlock()
					c.markDisconnected(err)
					continue
				}
			}
			c.ioMu.Unlock()
		}
	}
}

func (c *Client) connManagerLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.stopCh:
			return
		case <-c.reconnectCh:
		}
		for {
			c.mu.RLock()
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			c.mu.RUnlock()
			t := time.NewTimer(interval)
			select {
			case <-c.stopCh:
				t.Stop()
				return
			case <-t.C:
			}
			c.mu.RLock()
			running := c.running
			autoRec := c.cfg.AutoReconnect
			state := c.state
			c.mu.RUnlock()
			if !running || state == "connected" {
				break
			}
			if !autoRec {
				c.mu.Lock()
				c.state = "disconnected"
				c.mu.Unlock()
				c.emitStatus()
				break
			}
			c.ioMu.Lock()
			if c.conn != nil {
				c.ioMu.Unlock()
				break
			}
			err := c.dialLocked()
			c.ioMu.Unlock()
			if err != nil {
				c.mu.Lock()
				c.state = "reconnecting"
				c.lastError = err.Error()
				c.mu.Unlock()
				c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "RECONN", Summary: fmt.Sprintf(core.Tr("HTTP 重连失败: %v", "HTTP reconnect failed: %v"), err), IsError: true})
				c.emitStatus()
				continue
			}
			c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "RECONN", Summary: core.Tr("HTTP 重新连接成功", "HTTP reconnected successfully")})
			break
		}
	}
}

func (c *Client) SendRequest(in RequestInput) (ResponseResult, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()

	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = "GET"
	}
	target := strings.TrimSpace(in.Target)
	if target == "" {
		target = "/"
	}
	headers := append([]HeaderKV(nil), in.Headers...)
	body := []byte(in.Body)
	var redirects []string
	start := time.Now()
	maxRedir := 0
	if cfg.FollowRedirects {
		maxRedir = cfg.MaxRedirects
	}

	for hop := 0; hop <= maxRedir; hop++ {
		resp, err := c.sendSingle(cfg, method, target, headers, body, in.SendChunked, in.ExpectContinue, in.ConnectionMode)
		if err != nil {
			return ResponseResult{}, err
		}
		if hop < maxRedir && (resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 303 || resp.StatusCode == 307 || resp.StatusCode == 308) {
			loc := getHeader(resp.Headers, "Location")
			if loc != "" {
				redirects = append(redirects, fmt.Sprintf("%d -> %s", resp.StatusCode, loc))
				nextTarget := loc
				if u, perr := url.Parse(loc); perr == nil && u.Scheme != "" {
					// Cross-origin redirect: strip Authorization/Cookie per RFC 9110 §15.4.
					filtered := headers[:0]
					for _, h := range headers {
						if strings.EqualFold(h.Key, "Authorization") || strings.EqualFold(h.Key, "Cookie") {
							continue
						}
						filtered = append(filtered, h)
					}
					headers = filtered
					nextTarget = u.RequestURI()
				}
				// Method rewrite semantics (RFC 9110 §15.4): 303 always GET; 301/302 POST->GET; 307/308 preserve.
				if resp.StatusCode == 303 && method != "GET" && method != "HEAD" {
					method = "GET"
					body = nil
				} else if (resp.StatusCode == 301 || resp.StatusCode == 302) && method == "POST" {
					method = "GET"
					body = nil
				}
				target = nextTarget
				continue
			}
		}
		return ResponseResult{
			Version:    resp.Version,
			StatusCode: resp.StatusCode,
			Reason:     resp.Reason,
			Headers:    resp.Headers,
			Body:       string(resp.Body),
			Chunked:    resp.Chunked,
			ChunkSizes: resp.ChunkSizes,
			Got100:     resp.Got100,
			ElapsedMs:  time.Since(start).Milliseconds(),
			Redirects:  redirects,
		}, nil
	}
	return ResponseResult{}, errors.New(core.Tr("重定向次数超出上限", "Redirect limit exceeded"))
}

func (c *Client) sendSingle(cfg ClientConfig, method, target string, headers []HeaderKV, body []byte, sendChunked, expect100 bool, connMode string) (HTTPResponse, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	if c.conn == nil {
		if err := c.dialLocked(); err != nil {
			return HTTPResponse{}, err
		}
	}
	peer := c.remoteAddr
	hdrs := append([]HeaderKV(nil), headers...)
	mode := strings.ToLower(strings.TrimSpace(connMode))
	if mode == "" {
		if cfg.KeepAlive {
			mode = "keep-alive"
		} else {
			mode = "close"
		}
	}
	if getHeader(hdrs, "Connection") == "" && (mode == "close" || cfg.HttpVersion == "HTTP/1.0") {
		hdrs = append(hdrs, HeaderKV{Key: "Connection", Value: mode})
	}
	if expect100 && len(body) > 0 && cfg.HttpVersion == "HTTP/1.1" && getHeader(hdrs, "Expect") == "" {
		hdrs = append(hdrs, HeaderKV{Key: "Expect", Value: "100-continue"})
	}
	hostHdr := cfg.Host
	if strings.Contains(hostHdr, ":") && !strings.HasPrefix(hostHdr, "[") {
		hostHdr = "[" + hostHdr + "]"
	}
	if cfg.Port != DefaultPort {
		hostHdr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	}
	head, wireBody := BuildRequestHeadAndBody(method, target, cfg.HttpVersion, hostHdr, hdrs, body, sendChunked)

	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	_ = c.conn.SetDeadline(time.Now().Add(timeout))
	c.requests.Add(1)

	got100 := false
	if expect100 && len(wireBody) > 0 && cfg.HttpVersion == "HTTP/1.1" {
		if _, err := c.conn.Write(head); err != nil {
			_ = c.conn.Close()
			c.conn = nil
			c.br = nil
			go c.markDisconnected(err)
			return HTTPResponse{}, err
		}
		// Wait briefly for 100 Continue or early rejection (e.g. 413 / 417).
		_ = c.conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		peek, perr := c.br.Peek(12)
		if perr == nil && strings.HasPrefix(string(peek), "HTTP/1.1 100") {
			// Consume interim status line and any interim headers up to empty CRLF line.
			for {
				line, _, lerr := readCRLFLine(c.br, 4096)
				if lerr != nil || line == "" {
					break
				}
			}
			got100 = true
			c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "100", Summary: core.Tr("收到 HTTP/1.1 100 Continue，继续发送正文", "Received HTTP/1.1 100 Continue, sending body"), RawHex: FormatHex([]byte("HTTP/1.1 100 Continue\r\n\r\n")), Fields: DescribeHTTPWireFields([]byte("HTTP/1.1 100 Continue\r\n\r\n"))})
		} else if perr == nil && strings.HasPrefix(string(peek), "HTTP/1.") {
			// Server sent final error (e.g. 413 / 417) without wanting body.
			resp, rerr := ReadResponse(c.br, method)
			_ = c.conn.SetDeadline(time.Time{})
			return resp, rerr
		}
		_ = c.conn.SetDeadline(time.Now().Add(timeout))
		if _, err := c.conn.Write(wireBody); err != nil {
			_ = c.conn.Close()
			c.conn = nil
			c.br = nil
			go c.markDisconnected(err)
			return HTTPResponse{}, err
		}
	} else {
		full := append(append([]byte(nil), head...), wireBody...)
		if _, err := c.conn.Write(full); err != nil {
			_ = c.conn.Close()
			c.conn = nil
			c.br = nil
			go c.markDisconnected(err)
			return HTTPResponse{}, err
		}
	}

	rawReq := append(append([]byte(nil), head...), wireBody...)
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        method,
		Summary:   fmt.Sprintf("%s %s %s (body=%d B%s)", method, target, cfg.HttpVersion, len(body), map[bool]string{true: ", chunked", false: ""}[sendChunked]),
		RawHex:    FormatHex(rawReq),
		Fields:    DescribeHTTPWireFields(rawReq),
	})

	resp, err := ReadResponse(c.br, method)
	if got100 {
		resp.Got100 = true
	}
	_ = c.conn.SetDeadline(time.Time{})
	if err != nil {
		c.errCount.Add(1)
		_ = c.conn.Close()
		c.conn = nil
		c.br = nil
		go c.markDisconnected(err)
		return HTTPResponse{}, err
	}
	c.responses.Add(1)
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        strconv.Itoa(resp.StatusCode),
		Summary:   fmt.Sprintf("%s %d %s (body=%d B%s)", resp.Version, resp.StatusCode, resp.Reason, len(resp.Body), map[bool]string{true: ", chunked", false: ""}[resp.Chunked]),
		RawHex:    FormatHex(resp.RawWire),
		Fields:    DescribeHTTPWireFields(resp.RawWire),
		IsError:   resp.StatusCode >= 400,
	})

	if !ShouldKeepAlive(resp.Version, resp.Headers, cfg.KeepAlive) || mode == "close" {
		_ = c.conn.Close()
		c.conn = nil
		c.br = nil
	}
	return resp, nil
}

// SendRawText sends raw HTTP wire bytes on a dedicated short-lived TCP connection (for testing RFC edge cases).
func (c *Client) SendRawText(text string) (map[string]any, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	// Normalize literal "\r\n" escapes entered in UI text boxes if no real CRLF exists.
	wire := text
	if !strings.Contains(wire, "\r\n") && strings.Contains(wire, "\\r\\n") {
		wire = strings.ReplaceAll(wire, "\\r\\n", "\r\n")
	}
	_ = conn.SetDeadline(time.Now().Add(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond))
	if _, err := conn.Write([]byte(wire)); err != nil {
		return nil, err
	}
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: addr, FC: "RAW", Summary: fmt.Sprintf(core.Tr("发送原始 HTTP 报文 (%d B)", "Sent raw HTTP message (%d B)"), len(wire)), RawHex: FormatHex([]byte(wire)), Fields: DescribeHTTPWireFields([]byte(wire))})
	br := bufio.NewReader(conn)
	resp, err := ReadResponse(br, "GET")
	if err != nil {
		return nil, err
	}
	c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: addr, FC: strconv.Itoa(resp.StatusCode), Summary: fmt.Sprintf(core.Tr("RAW 响应 %d %s", "RAW response %d %s"), resp.StatusCode, resp.Reason), RawHex: FormatHex(resp.RawWire), Fields: DescribeHTTPWireFields(resp.RawWire), IsError: resp.StatusCode >= 400})
	return map[string]any{
		"statusCode": resp.StatusCode,
		"reason":     resp.Reason,
		"headers":    resp.Headers,
		"body":       string(resp.Body),
	}, nil
}

func (c *Client) pollLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-c.stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			state := c.state
			c.mu.RUnlock()
			if state != "connected" {
				continue
			}
			c.pollsMu.RLock()
			snap := make([]PollTask, len(c.polls))
			copy(snap, c.polls)
			c.pollsMu.RUnlock()
			changed := false
			for idx, task := range snap {
				if !task.Enabled {
					continue
				}
				if last, ok := lastRun[task.ID]; ok && now.Sub(last) < time.Duration(task.IntervalMs)*time.Millisecond {
					continue
				}
				lastRun[task.ID] = now
				res, err := c.SendRequest(RequestInput{Method: task.Method, Target: task.Target})
				c.pollsMu.Lock()
				if idx < len(c.polls) && c.polls[idx].ID == task.ID {
					c.polls[idx].UpdatedAt = now.Format("15:04:05.000")
					if err != nil {
						c.polls[idx].LastError = err.Error()
						c.polls[idx].LastValue = ""
					} else {
						c.polls[idx].LastError = ""
						c.polls[idx].LastValue = fmt.Sprintf("%d %s (%dms) %s", res.StatusCode, res.Reason, res.ElapsedMs, res.Body)
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("http:polls", c.ListPolls())
			}
		}
	}
}
