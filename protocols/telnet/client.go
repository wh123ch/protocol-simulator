package telnet

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientConfig configures the Telnet client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	AutoLogin           bool   `json:"autoLogin"`
	Username            string `json:"username"`
	Password            string `json:"password"`
	TermType            string `json:"termType"`
	Cols                uint16 `json:"cols"`
	Rows                uint16 `json:"rows"`
	LineEnding          string `json:"lineEnding"` // "crlf" | "lf" | "cr"
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	KeepAliveSec        int    `json:"keepAliveSec"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		AutoLogin:           true,
		Username:            "admin",
		Password:            "admin123",
		TermType:            "xterm-256color",
		Cols:                80,
		Rows:                24,
		LineEnding:          "crlf",
		ConnectTimeoutMs:    5000,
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
	c.TermType = strings.TrimSpace(c.TermType)
	if c.TermType == "" {
		c.TermType = "xterm-256color"
	}
	if c.Cols == 0 {
		c.Cols = 80
	}
	if c.Rows == 0 {
		c.Rows = 24
	}
	switch strings.ToLower(c.LineEnding) {
	case "crlf", "lf", "cr":
		c.LineEnding = strings.ToLower(c.LineEnding)
	default:
		c.LineEnding = "crlf"
	}
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 3000
	}
	if c.KeepAliveSec <= 0 {
		c.KeepAliveSec = 30
	}
}

// ClientStatus exposes live Telnet connection and option negotiation state.
type ClientStatus struct {
	State      string   `json:"state"` // "stopped" | "connected" | "reconnecting" | "disconnected"
	RemoteAddr string   `json:"remoteAddr"`
	LocalAddr  string   `json:"localAddr,omitempty"`
	Options    []string `json:"options"`
	LastError  string   `json:"lastError,omitempty"`
	BytesSent  uint64   `json:"bytesSent"`
	BytesRecv  uint64   `json:"bytesRecv"`
	Commands   uint64   `json:"commands"`
	Negs       uint64   `json:"negs"`
}

// PollTask defines a periodic Telnet keepalive/command task.
type PollTask struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Enabled       bool    `json:"enabled"`
	Action        string  `json:"action"` // "ayt" | "nop" | "command"
	Command       string  `json:"command"`
	IntervalMs    int     `json:"intervalMs"`
	OkCount       uint64  `json:"okCount"`
	ErrCount      uint64  `json:"errCount"`
	LastLatencyMs float64 `json:"lastLatencyMs"`
	LastValue     string  `json:"lastValue"`
	LastError     string  `json:"lastError"`
	LastAt        string  `json:"lastAt"`
}

const maxTerminalBytes = 64 * 1024

// Client implements an RFC 854/855/857/858/1073/1091 Telnet client with persistent readLoop & AutoReconnect.
type Client struct {
	host core.Host

	writeMu sync.Mutex

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	state       string
	remoteAddr  string
	localAddr   string
	lastErr     string
	localOpt    [256]bool
	remoteOpt   [256]bool
	sentUser    bool
	sentPass    bool
	promptTail  string
	termBuf     string
	parser      Parser
	stopCh      chan struct{}

	pollMu    sync.Mutex
	polls     []PollTask
	pollDirty atomic.Bool

	bytesSent atomic.Uint64
	bytesRecv atomic.Uint64
	commands  atomic.Uint64
	negs      atomic.Uint64
	outDirty  atomic.Bool
	stDirty   atomic.Bool
	wg        sync.WaitGroup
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
	var opts []string
	for _, opt := range []byte{OptBinary, OptEcho, OptSGA, OptTTYPE, OptNAWS} {
		if c.localOpt[opt] {
			opts = append(opts, "L:"+OptName(opt))
		}
		if c.remoteOpt[opt] {
			opts = append(opts, "R:"+OptName(opt))
		}
	}
	if opts == nil {
		opts = []string{}
	}
	return ClientStatus{
		State:      c.state,
		RemoteAddr: c.remoteAddr,
		LocalAddr:  c.localAddr,
		Options:    opts,
		LastError:  c.lastErr,
		BytesSent:  c.bytesSent.Load(),
		BytesRecv:  c.bytesRecv.Load(),
		Commands:   c.commands.Load(),
		Negs:       c.negs.Load(),
	}
}

func (c *Client) TerminalOutput() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.termBuf
}

func (c *Client) ClearTerminal() {
	c.mu.Lock()
	c.termBuf = ""
	c.mu.Unlock()
	c.host.Emit("telnet:output", "")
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
			t.ID = fmt.Sprintf("telnet-poll-%d-%d", time.Now().UnixNano(), i)
		}
		if t.Action == "" {
			t.Action = "ayt"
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
	c.host.Emit("telnet:polls", out)
	return out
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("Telnet 客户端已在运行", "Telnet client is already running"))
	}
	c.cfg = cfg
	c.remoteAddr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.mu.Unlock()

	conn, err := c.dial(cfg)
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
	c.conn = conn
	c.localAddr = conn.LocalAddr().String()
	c.state = "connected"
	c.lastErr = ""
	c.resetSessionStateLocked()
	c.mu.Unlock()

	c.logSys(fmt.Sprintf(core.Tr("已建立 Telnet 连接: %s", "Telnet connected: %s"), c.remoteAddr), false)
	c.emitStatus()

	c.wg.Add(3)
	go c.connManagerLoop(conn, stopCh)
	go c.pollLoop(stopCh)
	go c.notifyLoop(stopCh)
	return nil
}

func (c *Client) resetSessionStateLocked() {
	c.localOpt = [256]bool{}
	c.remoteOpt = [256]bool{}
	c.sentUser = false
	c.sentPass = false
	c.promptTail = ""
	c.parser = Parser{}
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
	c.localAddr = ""
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys(core.Tr("Telnet 客户端已断开", "Telnet client disconnected"), false)
	c.emitStatus()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	running := c.running
	conn := c.conn
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	if conn != nil {
		_ = conn.Close()
	}
	return nil
}

func (c *Client) dial(cfg ClientConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	d := net.Dialer{
		Timeout:   time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond,
		KeepAlive: time.Duration(cfg.KeepAliveSec) * time.Second,
	}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(time.Duration(cfg.KeepAliveSec) * time.Second)
	}
	return conn, nil
}

func (c *Client) connManagerLoop(initial net.Conn, stopCh chan struct{}) {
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
		c.conn = nil
		c.localAddr = ""
		if c.lastErr == "" {
			c.lastErr = core.Tr("服务端关闭连接", "Server closed connection")
		}
		cfg := c.cfg
		if cfg.AutoReconnect {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		peer := c.remoteAddr
		c.mu.Unlock()
		c.emitStatus()
		c.logSys(fmt.Sprintf(core.Tr("与服务端 %s 的连接已断开", "Disconnected from server %s"), peer), true)

		if !cfg.AutoReconnect {
			return
		}

		for {
			t := time.NewTimer(time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond)
			select {
			case <-stopCh:
				t.Stop()
				return
			case <-t.C:
			}
			next, err := c.dial(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastErr = err.Error()
				c.mu.Unlock()
				c.emitStatus()
				c.logSys(fmt.Sprintf(core.Tr("Telnet 重连失败: %v", "Telnet reconnect failed: %v"), err), true)
				continue
			}
			conn = next
			c.mu.Lock()
			c.conn = conn
			c.localAddr = conn.LocalAddr().String()
			c.state = "connected"
			c.lastErr = ""
			c.resetSessionStateLocked()
			c.mu.Unlock()
			c.emitStatus()
			c.logSys(core.Tr("Telnet 重新连接成功", "Telnet reconnected successfully"), false)
			break
		}
	}
}

func (c *Client) readLoop(conn net.Conn, stopCh chan struct{}) {
	buf := make([]byte, 2048)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				c.mu.Lock()
				c.lastErr = err.Error()
				c.mu.Unlock()
				c.logSys(fmt.Sprintf(core.Tr("Telnet 接收错误: %v", "Telnet receive error: %v"), err), true)
			}
			return
		}
		if n == 0 {
			continue
		}
		c.bytesRecv.Add(uint64(n))
		c.stDirty.Store(true)

		c.mu.Lock()
		events := c.parser.Feed(buf[:n])
		c.mu.Unlock()

		for _, ev := range events {
			switch ev.Type {
			case EventNeg:
				c.handleNeg(ev.Cmd, ev.Option, ev.RawBytes)
			case EventSubneg:
				c.handleSubneg(ev.Option, ev.Data, ev.RawBytes)
			case EventCmd:
				c.negs.Add(1)
				c.host.Log(core.FrameLog{
					Direction: core.DirRX,
					Peer:      c.remoteAddr,
					FC:        CmdName(ev.Cmd),
					Summary:   fmt.Sprintf("IAC %s", CmdName(ev.Cmd)),
					RawHex:    FormatHex(ev.RawBytes),
					Fields:    DescribeCmdFields(ev.Cmd, ev.RawBytes),
				})
			case EventData:
				c.handleData(ev.Data)
			}
		}
	}
}

func (c *Client) handleNeg(cmd, opt byte, raw []byte) {
	c.negs.Add(1)
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      c.remoteAddr,
		FC:        CmdName(cmd),
		Summary:   fmt.Sprintf("IAC %s %s", CmdName(cmd), OptName(opt)),
		RawHex:    FormatHex(raw),
		Fields:    DescribeNegFields(cmd, opt, raw),
	})

	c.mu.Lock()
	cfg := c.cfg
	var reply []byte
	var label string
	sendNAWS := false

	switch cmd {
	case CmdDO:
		accept := opt == OptNAWS || opt == OptTTYPE || opt == OptSGA || opt == OptBinary
		if accept {
			if !c.localOpt[opt] {
				c.localOpt[opt] = true
				reply = EncodeNeg(CmdWILL, opt)
				label = fmt.Sprintf("IAC WILL %s", OptName(opt))
				if opt == OptNAWS {
					sendNAWS = true
				}
			}
		} else {
			c.localOpt[opt] = false
			reply = EncodeNeg(CmdWONT, opt)
			label = fmt.Sprintf("IAC WONT %s", OptName(opt))
		}
	case CmdDONT:
		if c.localOpt[opt] {
			c.localOpt[opt] = false
			reply = EncodeNeg(CmdWONT, opt)
			label = fmt.Sprintf("IAC WONT %s", OptName(opt))
		}
	case CmdWILL:
		accept := opt == OptEcho || opt == OptSGA || opt == OptBinary
		if accept {
			if !c.remoteOpt[opt] {
				c.remoteOpt[opt] = true
				reply = EncodeNeg(CmdDO, opt)
				label = fmt.Sprintf("IAC DO %s", OptName(opt))
			}
		} else {
			reply = EncodeNeg(CmdDONT, opt)
			label = fmt.Sprintf("IAC DONT %s", OptName(opt))
		}
	case CmdWONT:
		if c.remoteOpt[opt] {
			c.remoteOpt[opt] = false
			reply = EncodeNeg(CmdDONT, opt)
			label = fmt.Sprintf("IAC DONT %s", OptName(opt))
		}
	}
	c.mu.Unlock()
	c.stDirty.Store(true)

	if reply != nil {
		_ = c.sendRaw(reply, label, false)
	}
	if sendNAWS {
		_ = c.SendNAWS(cfg.Cols, cfg.Rows)
	}
}

func (c *Client) handleSubneg(opt byte, payload, raw []byte) {
	c.negs.Add(1)
	if opt == OptTTYPE {
		if q, _, err := DecodeTTYPE(payload); err == nil && q == TTYPESend {
			c.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      c.remoteAddr,
				FC:        "TTYPE",
				Summary:   "IAC SB TTYPE SEND IAC SE",
				RawHex:    FormatHex(raw),
				Fields:    DescribeSubnegFields(opt, payload, raw),
			})
			cfg := c.GetConfig()
			_ = c.sendRaw(EncodeTTYPEIs(cfg.TermType), fmt.Sprintf("IAC SB TTYPE IS %s IAC SE", cfg.TermType), false)
			return
		}
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      c.remoteAddr,
		FC:        "SB",
		Summary:   fmt.Sprintf("IAC SB %s (%dB) IAC SE", OptName(opt), len(payload)),
		RawHex:    FormatHex(raw),
		Fields:    DescribeSubnegFields(opt, payload, raw),
	})
}

func (c *Client) handleData(data []byte) {
	text := string(data)
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      c.remoteAddr,
		FC:        "DATA",
		Summary:   SanitizePrintable(data),
		RawHex:    FormatHex(data),
		Fields:    DescribeDataFields(data, false),
	})

	c.mu.Lock()
	c.termBuf += text
	if len(c.termBuf) > maxTerminalBytes {
		c.termBuf = c.termBuf[len(c.termBuf)-maxTerminalBytes:]
	}
	c.promptTail += text
	if len(c.promptTail) > 128 {
		c.promptTail = c.promptTail[len(c.promptTail)-128:]
	}
	lowerTail := strings.ToLower(strings.TrimRight(c.promptTail, " \t"))
	cfg := c.cfg
	var autoUser, autoPass bool
	if cfg.AutoLogin && cfg.Username != "" {
		if !c.sentUser && (strings.HasSuffix(lowerTail, "login:") || strings.HasSuffix(lowerTail, "username:")) {
			c.sentUser = true
			autoUser = true
		} else if !c.sentPass && strings.HasSuffix(lowerTail, "password:") {
			c.sentPass = true
			autoPass = true
		}
	}
	c.mu.Unlock()
	c.outDirty.Store(true)

	if autoUser {
		go func() {
			time.Sleep(30 * time.Millisecond)
			_ = c.SendLine(cfg.Username)
		}()
	} else if autoPass {
		go func() {
			time.Sleep(30 * time.Millisecond)
			_ = c.sendLineMasked(cfg.Password, true)
		}()
	}
}

func (c *Client) SendLine(line string) error {
	return c.sendLineMasked(line, false)
}

func (c *Client) sendLineMasked(line string, masked bool) error {
	cfg := c.GetConfig()
	ending := "\r\n"
	switch cfg.LineEnding {
	case "lf":
		ending = "\n"
	case "cr":
		ending = "\r\x00"
	}
	raw := append(EscapeIAC([]byte(line)), []byte(ending)...)
	summary := line
	if masked {
		summary = core.Tr("****** (密码已脱敏)", "****** (password redacted)")
	}
	c.commands.Add(1)
	c.stDirty.Store(true)
	return c.sendRaw(raw, summary, masked)
}

func (c *Client) SendText(text string) error {
	return c.sendRaw(ToNVTBytes(text), SanitizePrintable([]byte(text)), false)
}

func (c *Client) SendCommand(cmd byte) error {
	c.negs.Add(1)
	return c.sendRaw(EncodeCmd(cmd), fmt.Sprintf("IAC %s", CmdName(cmd)), false)
}

func (c *Client) SendNAWS(cols, rows uint16) error {
	c.mu.Lock()
	c.cfg.Cols = cols
	c.cfg.Rows = rows
	c.mu.Unlock()
	c.negs.Add(1)
	return c.sendRaw(EncodeNAWS(cols, rows), fmt.Sprintf("IAC SB NAWS %dx%d IAC SE", cols, rows), false)
}

func (c *Client) SendHex(hexStr string) error {
	raw, err := ParseHex(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("十六进制内容不能为空", "Hex payload cannot be empty"))
	}
	return c.sendRaw(raw, fmt.Sprintf("RAW (%dB)", len(raw)), false)
}

func (c *Client) sendRaw(raw []byte, summary string, hideHex bool) error {
	c.mu.RLock()
	conn := c.conn
	peer := c.remoteAddr
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("当前未建立 Telnet 连接，请先点击“启动连接”", "No active Telnet connection; click \"Start Connection\" first"))
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Write(raw)
	c.writeMu.Unlock()
	if err != nil {
		return err
	}
	c.bytesSent.Add(uint64(n))
	c.stDirty.Store(true)
	rawHex := FormatHex(raw)
	if hideHex {
		rawHex = ""
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        "TX",
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    DescribeWireFields(raw, hideHex),
	})
	return nil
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
				c.host.Emit("telnet:polls", c.ListPolls())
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
				case "ayt":
					err = c.SendCommand(CmdAYT)
					val = core.Tr("已发送 IAC AYT", "Sent IAC AYT")
				case "nop":
					err = c.SendCommand(CmdNOP)
					val = core.Tr("已发送 IAC NOP", "Sent IAC NOP")
				case "command":
					if tk.Command == "" {
						err = errors.New(core.Tr("命令为空", "Command is empty"))
					} else {
						err = c.SendLine(tk.Command)
						val = core.Tr("已发送: ", "Sent: ") + tk.Command
					}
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

func (c *Client) notifyLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if c.stDirty.Swap(false) {
				c.emitStatus()
			}
			if c.outDirty.Swap(false) {
				c.host.Emit("telnet:output", c.TerminalOutput())
			}
		}
	}
}

func (c *Client) emitStatus() {
	c.host.Emit("telnet:client_status", c.Status())
}

func (c *Client) logSys(msg string, isErr bool) {
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Summary:   msg,
		IsError:   isErr,
	})
}
