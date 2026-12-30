package ftp

import (
	"bufio"
	"bytes"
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

// ClientConfig configures the FTP client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Username            string `json:"username"`
	Password            string `json:"password"`
	DataMode            string `json:"dataMode"`     // "epsv" | "pasv" | "eprt" | "port"
	TransferType        string `json:"transferType"` // "I" | "A"
	UseUTF8             bool   `json:"useUtf8"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	TimeoutMs           int    `json:"timeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	KeepAliveSec        int    `json:"keepAliveSec"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Username:            "admin",
		Password:            "admin123",
		DataMode:            "epsv",
		TransferType:        "I",
		UseUTF8:             true,
		ConnectTimeoutMs:    5000,
		TimeoutMs:           10000,
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
		KeepAliveSec:        30,
	}
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.Username == "" {
		c.Username = "anonymous"
	}
	c.DataMode = strings.ToLower(strings.TrimSpace(c.DataMode))
	switch c.DataMode {
	case "epsv", "pasv", "eprt", "port":
	default:
		c.DataMode = "epsv"
	}
	c.TransferType = strings.ToUpper(strings.TrimSpace(c.TransferType))
	if c.TransferType != "A" && c.TransferType != "I" {
		c.TransferType = "I"
	}
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.TimeoutMs < 500 {
		c.TimeoutMs = 10000
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 3000
	}
	if c.KeepAliveSec <= 0 {
		c.KeepAliveSec = 30
	}
}

// ClientStatus reports live FTP client connection and session metadata.
type ClientStatus struct {
	State      string   `json:"state"` // "stopped" | "connected" | "disconnected"
	RemoteAddr string   `json:"remoteAddr"`
	LocalAddr  string   `json:"localAddr,omitempty"`
	Username   string   `json:"username"`
	CWD        string   `json:"cwd"`
	SystemType string   `json:"systemType,omitempty"`
	Features   []string `json:"features"`
	LastError  string   `json:"lastError,omitempty"`
	TotalCmd   uint64   `json:"totalCmd"`
	TotalOK    uint64   `json:"totalOk"`
	TotalErr   uint64   `json:"totalErr"`
	BytesSent  uint64   `json:"bytesSent"`
	BytesRecv  uint64   `json:"bytesRecv"`
}

// PollTask defines a periodic FTP client command task.
type PollTask struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Enabled       bool    `json:"enabled"`
	Action        string  `json:"action"` // "noop" | "pwd" | "list" | "size" | "mdtm" | "syst" | "stat" | "feat"
	Path          string  `json:"path"`
	IntervalMs    int     `json:"intervalMs"`
	OkCount       uint64  `json:"okCount"`
	ErrCount      uint64  `json:"errCount"`
	LastLatencyMs float64 `json:"lastLatencyMs"`
	LastValue     string  `json:"lastValue"`
	LastError     string  `json:"lastError"`
	LastAt        string  `json:"lastAt"`
}

// Client implements an RFC 959/2389/2428/2640/3659 FTP client.
type Client struct {
	host core.Host

	ctrlMu sync.Mutex // serializes control-connection command/reply dialogues

	mu         sync.RWMutex
	cfg        ClientConfig
	running    bool
	conn       net.Conn
	br         *bufio.Reader
	state      string
	remoteAddr string
	localAddr  string
	cwd        string
	syst       string
	features   []string
	lastErr    string
	stopCh     chan struct{}

	pollMu    sync.Mutex
	polls     []PollTask
	pollDirty atomic.Bool

	totalCmd  atomic.Uint64
	totalOK   atomic.Uint64
	totalErr  atomic.Uint64
	bytesSent atomic.Uint64
	bytesRecv atomic.Uint64
	wg        sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:     host,
		cfg:      DefaultClientConfig(),
		state:    "stopped",
		cwd:      "/",
		features: []string{},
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
	feat := make([]string, len(c.features))
	copy(feat, c.features)
	return ClientStatus{
		State:      c.state,
		RemoteAddr: c.remoteAddr,
		LocalAddr:  c.localAddr,
		Username:   c.cfg.Username,
		CWD:        c.cwd,
		SystemType: c.syst,
		Features:   feat,
		LastError:  c.lastErr,
		TotalCmd:   c.totalCmd.Load(),
		TotalOK:    c.totalOK.Load(),
		TotalErr:   c.totalErr.Load(),
		BytesSent:  c.bytesSent.Load(),
		BytesRecv:  c.bytesRecv.Load(),
	}
}

func (c *Client) ListPolls() []PollTask {
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	return out
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	c.pollMu.Lock()
	prev := make(map[string]PollTask, len(c.polls))
	for _, t := range c.polls {
		prev[t.ID] = t
	}
	next := make([]PollTask, 0, len(tasks))
	for i, t := range tasks {
		if t.ID == "" {
			t.ID = fmt.Sprintf("ftp-poll-%d-%d", time.Now().UnixNano(), i)
		}
		if t.Action == "" {
			t.Action = "noop"
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 5000
		}
		if old, ok := prev[t.ID]; ok {
			t.OkCount = old.OkCount
			t.ErrCount = old.ErrCount
			t.LastLatencyMs = old.LastLatencyMs
			t.LastValue = old.LastValue
			t.LastError = old.LastError
			t.LastAt = old.LastAt
		}
		next = append(next, t)
	}
	c.polls = next
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	c.pollMu.Unlock()
	c.host.Emit("ftp:polls", out)
	return out
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("FTP 客户端已在运行", "FTP client is already running"))
	}
	c.cfg = cfg
	c.remoteAddr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.mu.Unlock()

	c.ctrlMu.Lock()
	err := c.connectAndLoginLocked(cfg)
	c.ctrlMu.Unlock()
	if err != nil {
		c.mu.Lock()
		c.lastErr = err.Error()
		c.state = "stopped"
		c.mu.Unlock()
		c.emitStatus()
		return err
	}
	c.mu.Lock()
	c.running = true
	c.mu.Unlock()
	c.emitStatus()

	c.wg.Add(2)
	go c.connMonitorLoop(stopCh)
	go c.pollLoop(stopCh)
	return nil
}

// Reconnect closes any existing control socket and performs an immediate login attempt.
func (c *Client) Reconnect() error {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	oldConn := c.conn
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("FTP 客户端未启动", "FTP client is not started"))
	}
	if oldConn != nil {
		_ = oldConn.Close()
	}

	c.ctrlMu.Lock()
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		c.ctrlMu.Unlock()
		return errors.New(core.Tr("FTP 客户端已停止", "FTP client has stopped"))
	}
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.br = nil
		c.localAddr = ""
	}
	c.state = "reconnecting"
	c.mu.Unlock()

	err := c.connectAndLoginLocked(cfg)
	if err != nil {
		c.mu.Lock()
		stillRunning := c.running
		if stillRunning {
			c.lastErr = err.Error()
			if cfg.AutoReconnect {
				c.state = "reconnecting"
			} else {
				c.state = "disconnected"
			}
		}
		c.mu.Unlock()
		c.ctrlMu.Unlock()
		if stillRunning {
			c.logSys(fmt.Sprintf(core.Tr("重连失败: %v", "Reconnect failed: %v"), err), true)
			c.emitStatus()
		}
		return err
	}

	c.mu.Lock()
	stillRunning := c.running
	if !stillRunning {
		conn := c.conn
		c.conn = nil
		c.br = nil
		c.state = "stopped"
		c.localAddr = ""
		c.mu.Unlock()
		c.ctrlMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		return nil
	}
	peer := c.remoteAddr
	c.mu.Unlock()
	c.ctrlMu.Unlock()
	c.logSys(fmt.Sprintf(core.Tr("重新连接成功: %s", "Reconnected successfully: %s"), peer), false)
	c.emitStatus()
	return nil
}

// connectAndLoginLocked requires caller to hold c.ctrlMu so concurrent UI/poll commands
// cannot touch the control socket while dialing or handshaking.
func (c *Client) connectAndLoginLocked(cfg ClientConfig) error {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	d := net.Dialer{
		Timeout:   time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond,
		KeepAlive: time.Duration(cfg.KeepAliveSec) * time.Second,
	}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}
	br := bufio.NewReaderSize(conn, 4096)
	c.mu.Lock()
	c.conn = conn
	c.br = br
	c.localAddr = conn.LocalAddr().String()
	c.remoteAddr = addr
	c.lastErr = ""
	c.cwd = "/"
	c.features = []string{}
	c.syst = ""
	c.mu.Unlock()

	clearConn := func() {
		_ = conn.Close()
		c.mu.Lock()
		c.conn = nil
		c.br = nil
		c.mu.Unlock()
	}

	// Wait for 220 greeting.
	code, lines, err := c.readReplyLocked(time.Duration(cfg.TimeoutMs) * time.Millisecond)
	if err != nil || (code != 220 && code != 120) {
		clearConn()
		if err != nil {
			return fmt.Errorf(core.Tr("读取 FTP 欢迎应答失败: %w", "Failed to read FTP welcome reply: %w"), err)
		}
		return fmt.Errorf(core.Tr("服务端拒绝连接: %s", "Server refused connection: %s"), strings.Join(lines, " "))
	}
	if code == 120 {
		code, lines, err = c.readReplyLocked(time.Duration(cfg.TimeoutMs) * time.Millisecond)
		if err != nil || code != 220 {
			clearConn()
			return fmt.Errorf(core.Tr("等待 220 就绪应答失败: %v %v", "Failed waiting for 220 ready reply: %v %v"), code, err)
		}
	}

	code, lines, err = c.cmdLocked("USER", cfg.Username)
	if err != nil {
		clearConn()
		return err
	}
	if code == 331 {
		pass := cfg.Password
		if strings.EqualFold(cfg.Username, "anonymous") && pass == "" {
			pass = "anonymous@protosim.local"
		}
		code, lines, err = c.cmdLocked("PASS", pass)
		if err != nil {
			clearConn()
			return err
		}
	}
	if code != 230 && code != 202 {
		clearConn()
		return fmt.Errorf(core.Tr("FTP 登录失败 (%d): %s", "FTP login failed (%d): %s"), code, lastLine(lines))
	}

	c.mu.Lock()
	c.state = "connected"
	c.mu.Unlock()

	if cfg.UseUTF8 {
		_, _, _ = c.cmdLocked("OPTS", "UTF8 ON")
	}
	_, _, _ = c.cmdLocked("TYPE", cfg.TransferType)
	if sc, sl, serr := c.cmdLocked("SYST", ""); serr == nil && sc == 215 && len(sl) > 0 {
		c.mu.Lock()
		c.syst = strings.TrimSpace(strings.TrimPrefix(sl[0], "215"))
		c.mu.Unlock()
	}
	if fc, fl, ferr := c.cmdLocked("FEAT", ""); ferr == nil && fc == 211 && len(fl) >= 2 {
		feats := make([]string, 0, len(fl))
		for _, ln := range fl[1 : len(fl)-1] {
			f := strings.TrimSpace(ln)
			if f != "" {
				feats = append(feats, f)
			}
		}
		c.mu.Lock()
		c.features = feats
		c.mu.Unlock()
	}
	if pc, pl, perr := c.cmdLocked("PWD", ""); perr == nil && pc == 257 && len(pl) > 0 {
		if dir := parseQuotedPath(pl[0]); dir != "" {
			c.mu.Lock()
			c.cwd = dir
			c.mu.Unlock()
		}
	}

	c.logSys(fmt.Sprintf(core.Tr("FTP 已登录 %s (用户: %s, 模式: %s, 类型: %s)", "FTP logged in to %s (user: %s, mode: %s, type: %s)"), addr, cfg.Username, strings.ToUpper(cfg.DataMode), cfg.TransferType), false)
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
	c.mu.Unlock()

	if conn != nil {
		c.ctrlMu.Lock()
		_, _, _ = c.cmdLocked("QUIT", "")
		c.ctrlMu.Unlock()
		_ = conn.Close()
	}
	c.wg.Wait()
	c.mu.Lock()
	c.conn = nil
	c.br = nil
	c.state = "stopped"
	c.localAddr = ""
	c.mu.Unlock()
	c.logSys(core.Tr("FTP 客户端已断开", "FTP client disconnected"), false)
	c.emitStatus()
	return nil
}

func (c *Client) readReplyLocked(timeout time.Duration) (int, []string, error) {
	c.mu.RLock()
	conn := c.conn
	br := c.br
	peer := c.remoteAddr
	c.mu.RUnlock()
	if conn == nil || br == nil {
		return 0, nil, errors.New(core.Tr("当前未建立 FTP 连接", "No active FTP connection"))
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	code, lines, raw, err := ReadReply(br)
	if err != nil {
		c.totalErr.Add(1)
		if !isTimeoutErr(err) {
			c.markDisconnected(conn, err)
		}
		return 0, nil, err
	}
	sum := lines[0]
	if len(lines) > 1 {
		sum = fmt.Sprintf(core.Tr("%s ... (%d 行)", "%s ... (%d lines)"), lines[0], len(lines))
	}
	isErr := code >= 400
	if isErr {
		c.totalErr.Add(1)
	} else {
		c.totalOK.Add(1)
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        strconv.Itoa(code),
		Summary:   sum,
		RawHex:    TextToHex(raw),
		Fields: []core.FieldDetail{
			{Name: "Code", Raw: strconv.Itoa(code), Value: lastLine(lines)},
		},
		IsError: isErr,
	})
	if code == 421 {
		c.markDisconnected(conn, errors.New(lastLine(lines)))
	}
	return code, lines, nil
}

func (c *Client) cmdLocked(cmd, arg string) (int, []string, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.remoteAddr
	cfg := c.cfg
	c.mu.RUnlock()
	if conn == nil {
		return 0, nil, errors.New(core.Tr("当前未建立 FTP 连接，请先点击“启动连接”", "No active FTP connection; click \"Start Connection\" first"))
	}
	line := cmd
	if arg != "" {
		line += " " + arg
	}
	line += "\r\n"
	c.totalCmd.Add(1)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(line)); err != nil {
		c.totalErr.Add(1)
		c.markDisconnected(conn, err)
		return 0, nil, err
	}
	masked := MaskCommandArg(strings.ToUpper(cmd), arg)
	rawMasked := strings.ToUpper(cmd)
	if masked != "" {
		rawMasked += " " + masked
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        strings.ToUpper(cmd),
		Summary:   rawMasked,
		RawHex:    TextToHex(rawMasked + "\r\n"),
		Fields: []core.FieldDetail{
			{Name: "Command", Raw: strings.ToUpper(cmd), Value: strings.ToUpper(cmd)},
			{Name: "Argument", Raw: masked, Value: masked},
		},
	})
	return c.readReplyLocked(time.Duration(cfg.TimeoutMs) * time.Millisecond)
}

func (c *Client) setupDataChannelLocked(cfg ClientConfig) (open func() (net.Conn, error), cleanup func(), err error) {
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	mode := cfg.DataMode

	tryPASV := func() (func() (net.Conn, error), func(), error) {
		code, lines, e := c.cmdLocked("PASV", "")
		if e != nil {
			return nil, nil, e
		}
		if code != 227 {
			return nil, nil, fmt.Errorf(core.Tr("PASV 失败 (%d): %s", "PASV failed (%d): %s"), code, lastLine(lines))
		}
		host, port, e := ParsePASVReply(lastLine(lines))
		if e != nil {
			return nil, nil, e
		}
		// Prefer control host if server returned 0.0.0.0.
		if host == "0.0.0.0" {
			host = cfg.Host
		}
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		return func() (net.Conn, error) {
			return net.DialTimeout("tcp", addr, timeout)
		}, func() {}, nil
	}

	tryEPSV := func() (func() (net.Conn, error), func(), error) {
		code, lines, e := c.cmdLocked("EPSV", "")
		if e != nil {
			return nil, nil, e
		}
		if code != 229 {
			return nil, nil, fmt.Errorf(core.Tr("EPSV 失败 (%d): %s", "EPSV failed (%d): %s"), code, lastLine(lines))
		}
		port, e := ParseEPSVReply(lastLine(lines))
		if e != nil {
			return nil, nil, e
		}
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(port))
		return func() (net.Conn, error) {
			return net.DialTimeout("tcp", addr, timeout)
		}, func() {}, nil
	}

	tryActive := func(extended bool) (func() (net.Conn, error), func(), error) {
		c.mu.RLock()
		local := c.conn.LocalAddr().(*net.TCPAddr)
		c.mu.RUnlock()
		ln, e := net.Listen("tcp", net.JoinHostPort(local.IP.String(), "0"))
		if e != nil {
			return nil, nil, e
		}
		ta := ln.Addr().(*net.TCPAddr)
		if extended {
			arg, fe := FormatEPRT(local.IP, ta.Port)
			if fe != nil {
				_ = ln.Close()
				return nil, nil, fe
			}
			code, lines, ce := c.cmdLocked("EPRT", arg)
			if ce != nil || code != 200 {
				_ = ln.Close()
				if ce != nil {
					return nil, nil, ce
				}
				return nil, nil, fmt.Errorf(core.Tr("EPRT 失败 (%d): %s", "EPRT failed (%d): %s"), code, lastLine(lines))
			}
		} else {
			arg, fe := FormatPORT(local.IP, ta.Port)
			if fe != nil {
				_ = ln.Close()
				return nil, nil, fe
			}
			code, lines, ce := c.cmdLocked("PORT", arg)
			if ce != nil || code != 200 {
				_ = ln.Close()
				if ce != nil {
					return nil, nil, ce
				}
				return nil, nil, fmt.Errorf(core.Tr("PORT 失败 (%d): %s", "PORT failed (%d): %s"), code, lastLine(lines))
			}
		}
		return func() (net.Conn, error) {
				if tl, ok := ln.(*net.TCPListener); ok {
					_ = tl.SetDeadline(time.Now().Add(timeout))
				}
				return ln.Accept()
			}, func() {
				_ = ln.Close()
			}, nil
	}

	switch mode {
	case "pasv":
		return tryPASV()
	case "port":
		return tryActive(false)
	case "eprt":
		return tryActive(true)
	default: // "epsv" with transparent fallback to PASV if server lacks RFC 2428
		op, cl, e := tryEPSV()
		if e == nil {
			return op, cl, nil
		}
		return tryPASV()
	}
}

func (c *Client) List(dir string, preferMLSD bool) ([]FileEntry, string, error) {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	cfg := c.GetConfig()
	if dir == "" {
		c.mu.RLock()
		dir = c.cwd
		c.mu.RUnlock()
	}
	cmd := "LIST"
	if preferMLSD {
		cmd = "MLSD"
	}
	openData, cleanup, err := c.setupDataChannelLocked(cfg)
	if err != nil {
		return nil, "", err
	}
	defer cleanup()

	code, lines, err := c.cmdLocked(cmd, dir)
	if err != nil {
		return nil, "", err
	}
	if preferMLSD && (code == 500 || code == 502) {
		cleanup()
		openData, cleanup, err = c.setupDataChannelLocked(cfg)
		if err != nil {
			return nil, "", err
		}
		defer cleanup()
		cmd = "LIST"
		code, lines, err = c.cmdLocked("LIST", dir)
		if err != nil {
			return nil, "", err
		}
	}
	if code != 150 && code != 125 {
		return nil, "", fmt.Errorf(core.Tr("%s 失败 (%d): %s", "%s failed (%d): %s"), cmd, code, lastLine(lines))
	}
	dc, err := openData()
	if err != nil {
		return nil, "", err
	}
	_ = dc.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
	data, rerr := io.ReadAll(dc)
	_ = dc.Close()
	endCode, endLines, eerr := c.readReplyLocked(time.Duration(cfg.TimeoutMs) * time.Millisecond)
	if rerr != nil {
		return nil, "", rerr
	}
	if eerr != nil {
		return nil, "", eerr
	}
	if endCode != 226 && endCode != 250 {
		return nil, "", fmt.Errorf(core.Tr("%s 结束异常 (%d): %s", "%s ended abnormally (%d): %s"), cmd, endCode, lastLine(endLines))
	}
	raw := string(data)
	var entries []FileEntry
	if cmd == "MLSD" {
		entries = ParseMLSD(dir, raw)
	} else {
		entries = ParseLIST(dir, raw)
	}
	c.bytesRecv.Add(uint64(len(data)))
	c.emitStatus()
	return entries, cmd, nil
}

func (c *Client) ChangeDir(dir string) (string, error) {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	var code int
	var lines []string
	var err error
	if dir == ".." {
		code, lines, err = c.cmdLocked("CDUP", "")
	} else {
		code, lines, err = c.cmdLocked("CWD", dir)
	}
	if err != nil {
		return "", err
	}
	if code != 250 && code != 200 {
		return "", fmt.Errorf(core.Tr("切换目录失败 (%d): %s", "Failed to change directory (%d): %s"), code, lastLine(lines))
	}
	if pc, pl, perr := c.cmdLocked("PWD", ""); perr == nil && pc == 257 && len(pl) > 0 {
		if pwd := parseQuotedPath(pl[0]); pwd != "" {
			c.mu.Lock()
			c.cwd = pwd
			c.mu.Unlock()
		}
	}
	c.emitStatus()
	c.mu.RLock()
	cur := c.cwd
	c.mu.RUnlock()
	return cur, nil
}

func (c *Client) MakeDir(dir string) (string, error) {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	code, lines, err := c.cmdLocked("MKD", dir)
	if err != nil {
		return "", err
	}
	if code != 257 && code != 250 {
		return "", fmt.Errorf(core.Tr("创建目录失败 (%d): %s", "Failed to create directory (%d): %s"), code, lastLine(lines))
	}
	return lastLine(lines), nil
}

func (c *Client) RemoveDir(dir string) error {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	code, lines, err := c.cmdLocked("RMD", dir)
	if err != nil {
		return err
	}
	if code != 250 {
		return fmt.Errorf(core.Tr("删除目录失败 (%d): %s", "Failed to remove directory (%d): %s"), code, lastLine(lines))
	}
	return nil
}

func (c *Client) DeleteFile(path string) error {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	code, lines, err := c.cmdLocked("DELE", path)
	if err != nil {
		return err
	}
	if code != 250 {
		return fmt.Errorf(core.Tr("删除文件失败 (%d): %s", "Failed to delete file (%d): %s"), code, lastLine(lines))
	}
	return nil
}

func (c *Client) Rename(from, to string) error {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	code, lines, err := c.cmdLocked("RNFR", from)
	if err != nil {
		return err
	}
	if code != 350 {
		return fmt.Errorf(core.Tr("RNFR 失败 (%d): %s", "RNFR failed (%d): %s"), code, lastLine(lines))
	}
	code, lines, err = c.cmdLocked("RNTO", to)
	if err != nil {
		return err
	}
	if code != 250 {
		return fmt.Errorf(core.Tr("RNTO 失败 (%d): %s", "RNTO failed (%d): %s"), code, lastLine(lines))
	}
	return nil
}

func (c *Client) SetTransferType(t string) error {
	t = strings.ToUpper(strings.TrimSpace(t))
	if t != "A" && t != "I" {
		return errors.New(core.Tr("传输类型仅支持 A 或 I", "Transfer type only supports A or I"))
	}
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	code, lines, err := c.cmdLocked("TYPE", t)
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf(core.Tr("切换 TYPE 失败 (%d): %s", "Failed to switch TYPE (%d): %s"), code, lastLine(lines))
	}
	c.mu.Lock()
	c.cfg.TransferType = t
	c.mu.Unlock()
	return nil
}

func (c *Client) StatFile(path string) (map[string]any, error) {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	out := map[string]any{"path": path}
	if code, lines, err := c.cmdLocked("SIZE", path); err == nil && code == 213 && len(lines) > 0 {
		szStr := strings.TrimSpace(strings.TrimPrefix(lines[0], "213"))
		if sz, perr := strconv.ParseInt(szStr, 10, 64); perr == nil {
			out["size"] = sz
		}
	}
	if code, lines, err := c.cmdLocked("MDTM", path); err == nil && code == 213 && len(lines) > 0 {
		out["mdtm"] = strings.TrimSpace(strings.TrimPrefix(lines[0], "213"))
	}
	if code, lines, err := c.cmdLocked("MLST", path); err == nil && code == 250 && len(lines) >= 2 {
		out["mlst"] = strings.TrimSpace(lines[1])
	}
	return out, nil
}

func (c *Client) Download(remotePath, localPath string, restOffset int64) (map[string]any, error) {
	if remotePath == "" || localPath == "" {
		return nil, errors.New(core.Tr("远端路径和本地保存路径不能为空", "Remote path and local save path cannot be empty"))
	}
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	cfg := c.GetConfig()
	start := time.Now()

	var totalSize int64
	if sc, sl, serr := c.cmdLocked("SIZE", remotePath); serr == nil && sc == 213 && len(sl) > 0 {
		totalSize, _ = strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(sl[0], "213")), 10, 64)
	}
	if restOffset > 0 {
		rc, rl, rerr := c.cmdLocked("REST", strconv.FormatInt(restOffset, 10))
		if rerr != nil {
			return nil, rerr
		}
		if rc != 350 {
			return nil, fmt.Errorf(core.Tr("REST 失败 (%d): %s", "REST failed (%d): %s"), rc, lastLine(rl))
		}
	}

	openData, cleanup, err := c.setupDataChannelLocked(cfg)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	code, lines, err := c.cmdLocked("RETR", remotePath)
	if err != nil {
		return nil, err
	}
	if code != 150 && code != 125 {
		return nil, fmt.Errorf(core.Tr("RETR 失败 (%d): %s", "RETR failed (%d): %s"), code, lastLine(lines))
	}
	dc, err := openData()
	if err != nil {
		return nil, err
	}
	_ = dc.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
	data, rerr := io.ReadAll(dc)
	_ = dc.Close()
	endCode, endLines, eerr := c.readReplyLocked(time.Duration(cfg.TimeoutMs) * time.Millisecond)
	if rerr != nil {
		return nil, rerr
	}
	if eerr != nil {
		return nil, eerr
	}
	if endCode != 226 && endCode != 250 {
		return nil, fmt.Errorf(core.Tr("RETR 完成异常 (%d): %s", "RETR completed abnormally (%d): %s"), endCode, lastLine(endLines))
	}

	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
		return nil, err
	}
	flags := os.O_CREATE | os.O_WRONLY
	if restOffset > 0 {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	f, oerr := os.OpenFile(localPath, flags, 0o644)
	if oerr != nil {
		return nil, oerr
	}
	if _, werr := f.Write(data); werr != nil {
		_ = f.Close()
		return nil, werr
	}
	_ = f.Close()

	c.bytesRecv.Add(uint64(len(data)))
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	c.host.Emit("ftp:file_progress", map[string]any{
		"direction": "download",
		"path":      remotePath,
		"bytes":     len(data),
		"total":     totalSize,
	})
	c.emitStatus()
	return map[string]any{
		"remotePath": remotePath,
		"localPath":  localPath,
		"bytes":      len(data),
		"restOffset": restOffset,
		"latencyMs":  elapsed,
	}, nil
}

func (c *Client) Upload(localPath, remotePath, mode string, restOffset int64) (map[string]any, error) {
	if localPath == "" {
		return nil, errors.New(core.Tr("本地文件路径不能为空", "Local file path cannot be empty"))
	}
	mode = strings.ToUpper(strings.TrimSpace(mode))
	if mode != "APPE" && mode != "STOU" {
		mode = "STOR"
	}
	if mode != "STOU" && remotePath == "" {
		remotePath = filepath.Base(localPath)
	}
	raw, err := os.ReadFile(localPath)
	if err != nil {
		return nil, err
	}

	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	cfg := c.GetConfig()
	start := time.Now()

	payload := raw
	if cfg.TransferType == "A" {
		payload = ToNVTASCII(raw)
	}
	if restOffset > 0 {
		if restOffset > int64(len(payload)) {
			return nil, errors.New(core.Tr("REST 偏移量超出本地文件长度", "REST offset exceeds local file size"))
		}
		rc, rl, rerr := c.cmdLocked("REST", strconv.FormatInt(restOffset, 10))
		if rerr != nil {
			return nil, rerr
		}
		if rc != 350 {
			return nil, fmt.Errorf(core.Tr("REST 失败 (%d): %s", "REST failed (%d): %s"), rc, lastLine(rl))
		}
		payload = payload[restOffset:]
	}

	openData, cleanup, err := c.setupDataChannelLocked(cfg)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	arg := remotePath
	if mode == "STOU" {
		arg = ""
	}
	code, lines, err := c.cmdLocked(mode, arg)
	if err != nil {
		return nil, err
	}
	if code != 150 && code != 125 {
		return nil, fmt.Errorf(core.Tr("%s 失败 (%d): %s", "%s failed (%d): %s"), mode, code, lastLine(lines))
	}
	assignedName := remotePath
	if mode == "STOU" && len(lines) > 0 {
		if idx := strings.Index(strings.ToUpper(lines[0]), "FILE:"); idx >= 0 {
			assignedName = strings.TrimSpace(lines[0][idx+5:])
		}
	}

	dc, err := openData()
	if err != nil {
		return nil, err
	}
	_ = dc.SetWriteDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
	n, werr := io.Copy(dc, bytes.NewReader(payload))
	_ = dc.Close()
	endCode, endLines, eerr := c.readReplyLocked(time.Duration(cfg.TimeoutMs) * time.Millisecond)
	if werr != nil {
		return nil, werr
	}
	if eerr != nil {
		return nil, eerr
	}
	if endCode != 226 && endCode != 250 {
		return nil, fmt.Errorf(core.Tr("%s 结束异常 (%d): %s", "%s ended abnormally (%d): %s"), mode, endCode, lastLine(endLines))
	}

	c.bytesSent.Add(uint64(n))
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	c.host.Emit("ftp:file_progress", map[string]any{
		"direction": "upload",
		"path":      assignedName,
		"bytes":     n,
		"total":     len(raw),
	})
	c.emitStatus()
	return map[string]any{
		"localPath":  localPath,
		"remotePath": assignedName,
		"mode":       mode,
		"bytes":      n,
		"restOffset": restOffset,
		"latencyMs":  elapsed,
	}, nil
}

func (c *Client) SendRaw(cmdLine string) (map[string]any, error) {
	cmd, arg := ParseCommand(cmdLine)
	if cmd == "" {
		return nil, errors.New(core.Tr("命令不能为空", "Command cannot be empty"))
	}
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	code, lines, err := c.cmdLocked(cmd, arg)
	if err != nil {
		return nil, err
	}
	return map[string]any{"code": code, "lines": lines}, nil
}

func (c *Client) markDisconnected(failedConn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.state != "connected" {
		c.mu.Unlock()
		return
	}
	if failedConn != nil && c.conn != failedConn {
		c.mu.Unlock()
		return
	}
	conn := c.conn
	c.conn = nil
	c.br = nil
	c.localAddr = ""
	if err != nil {
		c.lastErr = err.Error()
	} else {
		c.lastErr = core.Tr("服务端关闭连接", "Server closed connection")
	}
	auto := c.cfg.AutoReconnect
	if auto {
		c.state = "reconnecting"
	} else {
		c.state = "disconnected"
	}
	peer := c.remoteAddr
	reason := c.lastErr
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	if err != nil && !errors.Is(err, io.EOF) {
		c.logSys(fmt.Sprintf(core.Tr("与服务端 %s 的连接已断开: %s", "Disconnected from server %s: %s"), peer, reason), true)
	} else {
		c.logSys(fmt.Sprintf(core.Tr("与服务端 %s 的连接已断开", "Disconnected from server %s"), peer), true)
	}
	c.emitStatus()
}

func (c *Client) connMonitorLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
		}

		c.mu.RLock()
		running := c.running
		state := c.state
		cfg := c.cfg
		c.mu.RUnlock()
		if !running {
			return
		}

		switch state {
		case "connected":
			if !c.ctrlMu.TryLock() {
				continue
			}
			c.mu.RLock()
			conn := c.conn
			br := c.br
			curState := c.state
			peer := c.remoteAddr
			c.mu.RUnlock()
			if conn == nil || br == nil || curState != "connected" {
				c.ctrlMu.Unlock()
				continue
			}
			_ = conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
			_, perr := br.Peek(1)
			if perr == nil {
				// Server pushed unsolicited bytes (e.g. 421 idle timeout / shutdown).
				_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
				code, lines, raw, rerr := ReadReply(br)
				_ = conn.SetReadDeadline(time.Time{})
				if rerr != nil {
					c.ctrlMu.Unlock()
					c.markDisconnected(conn, rerr)
					continue
				}
				sum := lines[0]
				if len(lines) > 1 {
					sum = fmt.Sprintf(core.Tr("%s ... (%d 行)", "%s ... (%d lines)"), lines[0], len(lines))
				}
				c.host.Log(core.FrameLog{
					Direction: core.DirRX,
					Peer:      peer,
					FC:        strconv.Itoa(code),
					Summary:   sum,
					RawHex:    TextToHex(raw),
					Fields:    []core.FieldDetail{{Name: "Code", Raw: strconv.Itoa(code), Value: lastLine(lines)}},
					IsError:   code >= 400,
				})
				c.ctrlMu.Unlock()
				if code == 421 {
					c.markDisconnected(conn, errors.New(lastLine(lines)))
				}
				continue
			}
			_ = conn.SetReadDeadline(time.Time{})
			c.ctrlMu.Unlock()
			if !isTimeoutErr(perr) {
				c.markDisconnected(conn, perr)
			}

		case "reconnecting":
			interval := time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond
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
			if !c.ctrlMu.TryLock() {
				continue
			}
			c.mu.RLock()
			stillReconn := c.running && c.state == "reconnecting"
			latestCfg := c.cfg
			c.mu.RUnlock()
			if !stillReconn {
				c.ctrlMu.Unlock()
				continue
			}
			if err := c.connectAndLoginLocked(latestCfg); err != nil {
				c.mu.Lock()
				stillRunning := c.running
				if stillRunning {
					c.lastErr = err.Error()
					c.state = "reconnecting"
				}
				c.mu.Unlock()
				c.ctrlMu.Unlock()
				if !stillRunning {
					return
				}
				c.logSys(fmt.Sprintf(core.Tr("重连失败: %v", "Reconnect failed: %v"), err), true)
				c.emitStatus()
				continue
			}
			c.mu.Lock()
			stillRunning := c.running
			if !stillRunning {
				conn := c.conn
				c.conn = nil
				c.br = nil
				c.state = "stopped"
				c.localAddr = ""
				c.mu.Unlock()
				c.ctrlMu.Unlock()
				if conn != nil {
					_ = conn.Close()
				}
				return
			}
			peer := c.remoteAddr
			c.mu.Unlock()
			c.ctrlMu.Unlock()
			c.logSys(fmt.Sprintf(core.Tr("重新连接成功: %s", "Reconnected successfully: %s"), peer), false)
			c.emitStatus()
		}
	}
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *Client) pollLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			if c.pollDirty.Swap(false) {
				c.host.Emit("ftp:polls", c.ListPolls())
			}
			c.mu.RLock()
			connected := c.conn != nil && c.state == "connected"
			c.mu.RUnlock()
			if !connected {
				continue
			}
			c.pollMu.Lock()
			tasks := append([]PollTask(nil), c.polls...)
			c.pollMu.Unlock()
			for _, tk := range tasks {
				if !tk.Enabled {
					continue
				}
				iv := time.Duration(tk.IntervalMs) * time.Millisecond
				if iv < 200*time.Millisecond {
					iv = 5 * time.Second
				}
				if prev, ok := lastRun[tk.ID]; ok && now.Sub(prev) < iv {
					continue
				}
				lastRun[tk.ID] = now
				start := time.Now()
				var val string
				var err error
				switch strings.ToLower(tk.Action) {
				case "noop":
					c.ctrlMu.Lock()
					code, lines, e := c.cmdLocked("NOOP", "")
					c.ctrlMu.Unlock()
					err = e
					val = fmt.Sprintf("%d %s", code, lastLine(lines))
				case "pwd":
					c.ctrlMu.Lock()
					code, lines, e := c.cmdLocked("PWD", "")
					c.ctrlMu.Unlock()
					err = e
					val = fmt.Sprintf("%d %s", code, lastLine(lines))
				case "syst":
					c.ctrlMu.Lock()
					code, lines, e := c.cmdLocked("SYST", "")
					c.ctrlMu.Unlock()
					err = e
					val = fmt.Sprintf("%d %s", code, lastLine(lines))
				case "feat":
					c.ctrlMu.Lock()
					code, lines, e := c.cmdLocked("FEAT", "")
					c.ctrlMu.Unlock()
					err = e
					val = fmt.Sprintf(core.Tr("%d (%d 行特性)", "%d (%d feature lines)"), code, max(len(lines)-2, 0))
				case "stat":
					c.ctrlMu.Lock()
					code, lines, e := c.cmdLocked("STAT", tk.Path)
					c.ctrlMu.Unlock()
					err = e
					val = fmt.Sprintf("%d %s", code, strings.Join(lines, " | "))
				case "size":
					c.ctrlMu.Lock()
					code, lines, e := c.cmdLocked("SIZE", tk.Path)
					c.ctrlMu.Unlock()
					err = e
					val = fmt.Sprintf("%d %s", code, lastLine(lines))
					if err == nil && code >= 400 {
						err = errors.New(val)
					}
				case "mdtm":
					c.ctrlMu.Lock()
					code, lines, e := c.cmdLocked("MDTM", tk.Path)
					c.ctrlMu.Unlock()
					err = e
					val = fmt.Sprintf("%d %s", code, lastLine(lines))
					if err == nil && code >= 400 {
						err = errors.New(val)
					}
				case "list":
					entries, modeUsed, e := c.List(tk.Path, true)
					err = e
					val = fmt.Sprintf(core.Tr("%s 共 %d 项", "%s %d items"), modeUsed, len(entries))
				}
				lat := float64(time.Since(start).Microseconds()) / 1000.0
				at := time.Now().Format("15:04:05")
				c.pollMu.Lock()
				for i := range c.polls {
					if c.polls[i].ID != tk.ID {
						continue
					}
					c.polls[i].LastAt = at
					c.polls[i].LastLatencyMs = lat
					if err != nil {
						c.polls[i].ErrCount++
						c.polls[i].LastError = err.Error()
					} else {
						c.polls[i].OkCount++
						c.polls[i].LastError = ""
						c.polls[i].LastValue = val
					}
					break
				}
				c.pollMu.Unlock()
				c.pollDirty.Store(true)
			}
		}
	}
}

func (c *Client) emitStatus() {
	c.host.Emit("ftp:client_status", c.Status())
}

func (c *Client) logSys(msg string, isErr bool) {
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Summary:   msg,
		IsError:   isErr,
	})
}

func lastLine(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}

func parseQuotedPath(replyLine string) string {
	l := strings.IndexByte(replyLine, '"')
	r := strings.LastIndexByte(replyLine, '"')
	if l >= 0 && r > l {
		return strings.ReplaceAll(replyLine[l+1:r], `""`, `"`)
	}
	return ""
}
