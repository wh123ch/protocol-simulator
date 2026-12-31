package pop3

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/mail"
)

// ClientStatus exposes live connection & session status to the client UI.
type ClientStatus struct {
	State             string   `json:"state"`
	SessionState      string   `json:"sessionState"` // AUTHORIZATION | TRANSACTION | UPDATE | ""
	Connected         bool     `json:"connected"`
	Peer              string   `json:"peer"`
	LocalAddr         string   `json:"localAddr"`
	Greeting          string   `json:"greeting"`
	APOPTimestamp     string   `json:"apopTimestamp,omitempty"`
	Capabilities      []string `json:"capabilities"`
	Authenticated     bool     `json:"authenticated"`
	AuthUser          string   `json:"authUser"`
	AuthMethod        string   `json:"authMethod"`
	StatCount         int      `json:"statCount"`
	StatSize          int      `json:"statSize"`
	LastError         string   `json:"lastError"`
	TXCount           uint64   `json:"txCount"`
	RXCount           uint64   `json:"rxCount"`
	ErrCount          uint64   `json:"errCount"`
	ReconnectAttempts uint64   `json:"reconnectAttempts"`
}

type pop3ReplyEvent struct {
	ok        bool
	firstLine string
	bodyLines []string
	raw       string
	err       error
}

type pendingReq struct {
	multiLine bool
	cmdHint   string
	ch        chan pop3ReplyEvent
}

// Client is a plain-TCP POP3 client simulator with persistent background read
// (for instant idle disconnect detection) and automatic/manual reconnection.
type Client struct {
	host core.Host

	mu                sync.RWMutex
	cfg               ClientConfig
	running           bool
	suppressReconnect bool
	conn              net.Conn
	br                *bufio.Reader
	peer              string
	localAddr         string
	state             string
	sessionState      string
	lastError         string
	greeting          string
	apopTimestamp     string
	capabilities      []string
	authenticated     bool
	authUser          string
	authMethodUsed    string
	statCount         int
	statSize          int
	messages          []MessageItem
	stopCh            chan struct{}
	reconnectCh       chan bool
	wg                sync.WaitGroup
	ioMu              sync.Mutex
	respMu            sync.Mutex
	pending           *pendingReq
	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient constructs a stopped plain-TCP POP3 client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:  host,
		cfg:   DefaultClientConfig(),
		state: core.ConnStateStopped,
	}
}

// GetConfig returns a copy of the current client configuration.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// Status returns a snapshot of the client state.
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:             c.state,
		SessionState:      c.sessionState,
		Connected:         c.conn != nil,
		Peer:              c.peer,
		LocalAddr:         c.localAddr,
		Greeting:          c.greeting,
		APOPTimestamp:     c.apopTimestamp,
		Capabilities:      append([]string(nil), c.capabilities...),
		Authenticated:     c.authenticated,
		AuthUser:          c.authUser,
		AuthMethod:        c.authMethodUsed,
		StatCount:         c.statCount,
		StatSize:          c.statSize,
		LastError:         c.lastError,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

// ListMessages returns a copy of cached maildrop items.
func (c *Client) ListMessages() []MessageItem {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]MessageItem, len(c.messages))
	copy(out, c.messages)
	return out
}

// SnapshotMap builds a UI snapshot payload.
func (c *Client) SnapshotMap() map[string]any {
	return map[string]any{
		"config":   c.GetConfig(),
		"status":   c.Status(),
		"messages": c.ListMessages(),
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("pop3:client", c.SnapshotMap())
	}
}

func (c *Client) logSys(fc, summary, peer string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary, rawHex string, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "POP3.Frame", Raw: fc, Value: summary}}
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

// Start connects to the POP3 server, reads +OK greeting, runs optional CAPA & login,
// starts background readLoop and reconnectLoop, and optionally refreshes maildrop list.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.suppressReconnect = false
	c.mu.Unlock()

	hs, err := c.dialAndHandshake(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.sessionState = ""
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 POP3 服务端失败: %v", "POP3 connect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
		c.emitSnapshot()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	peer := hs.conn.RemoteAddr().String()
	localAddr := hs.conn.LocalAddr().String()

	c.mu.Lock()
	c.conn = hs.conn
	c.br = hs.br
	c.peer = peer
	c.localAddr = localAddr
	c.greeting = hs.greeting
	c.apopTimestamp = hs.apopTS
	c.capabilities = hs.caps
	c.authenticated = hs.authDone
	c.authUser = hs.authUser
	c.authMethodUsed = hs.authMethod
	c.sessionState = hs.sessionState
	c.messages = nil
	c.statCount = 0
	c.statSize = 0
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(hs.conn, hs.br, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 POP3 服务端 %s（纯明文无 TLS）", "Connected to POP3 server %s (plain TCP no TLS)"), peer), peer, false)

	if hs.authDone && cfg.AutoRefresh {
		_, _, _ = c.RefreshMaildrop()
	}
	c.emitSnapshot()
	return nil
}

// Stop sends QUIT (unless already closed), shuts down goroutines, and emits SYS STOP.
func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	conn := c.conn
	peer := c.peer
	c.conn = nil
	c.br = nil
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.sessionState = ""
	c.lastError = ""
	c.authenticated = false
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = conn.Write([]byte("QUIT\r\n"))
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("POP3 客户端已停止", "POP3 client stopped"), peer, false)
	c.emitSnapshot()
	return nil
}

// Reconnect forces an immediate disconnect and reconnect attempt.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	conn := c.conn
	c.conn = nil
	c.br = nil
	c.authenticated = false
	c.sessionState = ""
	c.suppressReconnect = false
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
		c.failPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	}
	c.emitSnapshot()
	select {
	case rch <- true:
	default:
	}
	return nil
}

type handshakeResult struct {
	conn         net.Conn
	br           *bufio.Reader
	greeting     string
	apopTS       string
	caps         []string
	authDone     bool
	authUser     string
	authMethod   string
	sessionState string
}

func (c *Client) dialAndHandshake(cfg ClientConfig) (handshakeResult, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialTimeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	reqTimeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond

	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return handshakeResult{}, err
	}
	peer := conn.RemoteAddr().String()
	br := bufio.NewReaderSize(conn, 16384)
	closeOnErr := func() { _ = conn.Close() }

	_ = conn.SetReadDeadline(time.Now().Add(reqTimeout))
	ok, firstLine, _, raw, rerr := ReadResponse(br, false)
	if rerr != nil {
		closeOnErr()
		return handshakeResult{}, fmt.Errorf(core.Tr("读取欢迎行失败: %w", "Failed reading greeting: %w"), rerr)
	}
	c.recordRX(peer, ok, firstLine, nil, raw, "")
	if !ok {
		closeOnErr()
		return handshakeResult{}, fmt.Errorf(core.Tr("服务端拒绝连接: %s", "Server rejected connection: %s"), firstLine)
	}
	res := handshakeResult{
		conn:         conn,
		br:           br,
		greeting:     firstLine,
		apopTS:       ExtractAPOPTimestamp(firstLine),
		sessionState: StateAuthorization,
	}

	if cfg.AutoCapa {
		cok, cfirst, cbody, cerr := c.syncCmd(conn, br, peer, "CAPA", reqTimeout)
		if cerr != nil {
			closeOnErr()
			return handshakeResult{}, cerr
		}
		if cok {
			res.caps = append([]string(nil), cbody...)
		} else {
			_ = cfirst // RFC 2449 §5: -ERR means CAPA unsupported, continue normally
		}
	}

	if cfg.AuthMethod != "manual" && strings.TrimSpace(cfg.Username) != "" {
		switch cfg.AuthMethod {
		case "apop":
			if res.apopTS == "" {
				closeOnErr()
				return handshakeResult{}, errors.New(core.Tr("服务端欢迎语未提供 APOP 时间戳挑战", "Server greeting did not provide APOP timestamp challenge"))
			}
			digest := ComputeAPOPDigest(res.apopTS, cfg.Password)
			aok, afirst, _, aerr := c.syncCmd(conn, br, peer, fmt.Sprintf("APOP %s %s", cfg.Username, digest), reqTimeout)
			if aerr != nil {
				closeOnErr()
				return handshakeResult{}, aerr
			}
			if !aok {
				closeOnErr()
				return handshakeResult{}, fmt.Errorf(core.Tr("APOP 认证失败: %s", "APOP authentication failed: %s"), afirst)
			}
			res.authDone = true
			res.authUser = cfg.Username
			res.authMethod = "APOP"
			res.sessionState = StateTransaction

		default: // user_pass
			uok, ufirst, _, uerr := c.syncCmd(conn, br, peer, "USER "+cfg.Username, reqTimeout)
			if uerr != nil {
				closeOnErr()
				return handshakeResult{}, uerr
			}
			if !uok {
				closeOnErr()
				return handshakeResult{}, fmt.Errorf(core.Tr("USER 命令被拒绝: %s", "USER rejected: %s"), ufirst)
			}
			pok, pfirst, _, perr := c.syncCmd(conn, br, peer, "PASS "+cfg.Password, reqTimeout)
			if perr != nil {
				closeOnErr()
				return handshakeResult{}, perr
			}
			if !pok {
				closeOnErr()
				return handshakeResult{}, fmt.Errorf(core.Tr("PASS 认证失败: %s", "PASS rejected: %s"), pfirst)
			}
			res.authDone = true
			res.authUser = cfg.Username
			res.authMethod = "USER/PASS"
			res.sessionState = StateTransaction
		}
	}

	_ = conn.SetDeadline(time.Time{})
	return res, nil
}

func (c *Client) syncCmd(conn net.Conn, br *bufio.Reader, peer, line string, timeout time.Duration) (ok bool, firstLine string, bodyLines []string, err error) {
	wire := strings.TrimRight(line, "\r\n") + "\r\n"
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err = conn.Write([]byte(wire)); err != nil {
		return false, "", nil, err
	}
	c.recordTX(peer, line)

	cmd, _ := ParseCommand(line)
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	ok, firstLine, bodyLines, raw, err := ReadResponse(br, IsMultiLineCommand(line))
	if err != nil {
		return false, "", nil, err
	}
	c.recordRX(peer, ok, firstLine, bodyLines, raw, cmd)
	return ok, firstLine, bodyLines, nil
}

func (c *Client) recordTX(peer, line string) {
	c.txCount.Add(1)
	sum, fc, rhex, fields, isErr := DescribeCommand(line)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, isErr)
}

func (c *Client) recordRX(peer string, ok bool, firstLine string, bodyLines []string, raw, cmdHint string) {
	c.rxCount.Add(1)
	sum, fc, rhex, fields, isErr := DescribeReply(ok, firstLine, bodyLines, raw, cmdHint)
	if isErr {
		c.errCount.Add(1)
	}
	c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)
}

func (c *Client) readLoop(conn net.Conn, br *bufio.Reader, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		// Wait on the first status line so idle disconnects are detected immediately
		// and pending multi-line metadata is read strictly after the line arrives.
		first, err := br.ReadString('\n')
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
		req := c.pending
		c.respMu.Unlock()

		var rawBuf strings.Builder
		rawBuf.WriteString(first)
		firstLine := strings.TrimRight(first, "\r\n")
		ok, _, _, perr := ParseReplyFirstLine(firstLine)
		if perr != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, perr)
			return
		}

		var bodyLines []string
		cmdHint := ""
		if req != nil {
			cmdHint = req.cmdHint
			if req.multiLine && ok {
				bodyLines, err = readMultiLineBody(br, &rawBuf)
				if err != nil {
					select {
					case <-stopCh:
						return
					default:
					}
					c.markDisconnected(conn, err)
					return
				}
			}
		}

		raw := rawBuf.String()
		c.mu.RLock()
		peer := c.peer
		c.mu.RUnlock()
		c.recordRX(peer, ok, firstLine, bodyLines, raw, cmdHint)

		c.respMu.Lock()
		cur := c.pending
		if cur == req {
			c.pending = nil
		}
		c.respMu.Unlock()
		if cur != nil && cur == req {
			cur.ch <- pop3ReplyEvent{ok: ok, firstLine: firstLine, bodyLines: bodyLines, raw: raw}
		}
	}
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	peer := c.peer
	autoRec := c.cfg.AutoReconnect && !c.suppressReconnect
	c.conn = nil
	c.br = nil
	c.authenticated = false
	c.sessionState = ""
	c.lastError = err.Error()
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.failPending(err)
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 POP3 服务端连接已断开: %v", "Disconnected from POP3 server: %v"), err), peer, true)
	c.emitSnapshot()
	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) reconnectLoop(stopCh chan struct{}, rch chan bool) {
	defer c.wg.Done()
	for {
		var manual bool
		select {
		case <-stopCh:
			return
		case manual = <-rch:
		}
		first := true
		for {
			c.mu.RLock()
			running := c.running
			connected := c.conn != nil
			cfg := c.cfg
			suppressed := c.suppressReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !(manual && first) {
				timer := time.NewTimer(time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond)
				select {
				case <-stopCh:
					timer.Stop()
					return
				case manual = <-rch:
					timer.Stop()
				case <-timer.C:
				}
			}
			first = false

			c.mu.RLock()
			running = c.running
			connected = c.conn != nil
			cfg = c.cfg
			suppressed = c.suppressReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if (!cfg.AutoReconnect || suppressed) && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.emitSnapshot()
				break
			}
			manual = false

			c.reconnectAttempts.Add(1)
			hs, err := c.dialAndHandshake(cfg)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if cfg.AutoReconnect && !c.suppressReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("POP3 重连失败: %v", "POP3 reconnect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect || suppressed {
					break
				}
				continue
			}

			peer := hs.conn.RemoteAddr().String()
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = hs.conn.Close()
				return
			}
			c.conn = hs.conn
			c.br = hs.br
			c.peer = peer
			c.localAddr = hs.conn.LocalAddr().String()
			c.greeting = hs.greeting
			c.apopTimestamp = hs.apopTS
			c.capabilities = hs.caps
			c.authenticated = hs.authDone
			c.authUser = hs.authUser
			c.authMethodUsed = hs.authMethod
			c.sessionState = hs.sessionState
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(hs.conn, hs.br, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("POP3 已自动重连至 %s", "POP3 reconnected to %s"), peer), peer, false)
			if hs.authDone && cfg.AutoRefresh {
				_, _, _ = c.RefreshMaildrop()
			}
			c.emitSnapshot()
			break
		}
	}
}

func (c *Client) clearPending(req *pendingReq) {
	c.respMu.Lock()
	if c.pending == req {
		c.pending = nil
	}
	c.respMu.Unlock()
}

func (c *Client) failPending(err error) {
	c.respMu.Lock()
	req := c.pending
	c.pending = nil
	c.respMu.Unlock()
	if req != nil {
		req.ch <- pop3ReplyEvent{err: err}
	}
}

func toReplyResult(ok bool, firstLine string, bodyLines []string) ReplyResult {
	status := "+OK"
	if !ok {
		status = "-ERR"
	}
	_, rc, text, err := ParseReplyFirstLine(firstLine)
	if err != nil {
		text = firstLine
	}
	return ReplyResult{
		OK:        ok,
		Status:    status,
		RespCode:  rc,
		FirstLine: firstLine,
		Message:   text,
		Lines:     append([]string(nil), bodyLines...),
	}
}

func (c *Client) command(line string) (ReplyResult, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	return c.commandLocked(line)
}

func (c *Client) commandLocked(line string) (ReplyResult, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return ReplyResult{}, ErrNotConnected
	}

	cmd, _ := ParseCommand(line)
	req := &pendingReq{
		multiLine: IsMultiLineCommand(line),
		cmdHint:   cmd,
		ch:        make(chan pop3ReplyEvent, 1),
	}
	c.respMu.Lock()
	c.pending = req
	c.respMu.Unlock()

	wire := strings.TrimRight(line, "\r\n") + "\r\n"
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(wire)); err != nil {
		c.clearPending(req)
		c.markDisconnected(conn, err)
		return ReplyResult{}, err
	}
	c.recordTX(peer, line)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-req.ch:
		if ev.err != nil {
			return ReplyResult{}, ev.err
		}
		return toReplyResult(ev.ok, ev.firstLine, ev.bodyLines), nil
	case <-timer.C:
		c.clearPending(req)
		err := fmt.Errorf(core.Tr("等待 POP3 应答超时 (%s)", "Timed out waiting for POP3 reply (%s)"), timeout)
		c.markDisconnected(conn, err)
		return ReplyResult{}, err
	case <-stopCh:
		c.clearPending(req)
		return ReplyResult{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// Capa queries RFC 2449 capabilities.
func (c *Client) Capa() ([]string, ReplyResult, error) {
	r, err := c.command("CAPA")
	if err != nil {
		return nil, r, err
	}
	if r.OK {
		c.mu.Lock()
		c.capabilities = append([]string(nil), r.Lines...)
		c.mu.Unlock()
		c.emitSnapshot()
	}
	return r.Lines, r, nil
}

// User sends USER <name>.
func (c *Client) User(name string) (ReplyResult, error) {
	u := strings.TrimSpace(name)
	r, err := c.command("USER " + u)
	if err != nil {
		return r, err
	}
	if r.OK {
		c.mu.Lock()
		c.authUser = u
		c.mu.Unlock()
		c.emitSnapshot()
	}
	return r, nil
}

// Pass sends PASS <secret>.
func (c *Client) Pass(secret string) (ReplyResult, error) {
	r, err := c.command("PASS " + secret)
	if err != nil {
		return r, err
	}
	if r.OK {
		c.mu.Lock()
		c.authenticated = true
		c.authMethodUsed = "USER/PASS"
		c.sessionState = StateTransaction
		c.mu.Unlock()
		if c.GetConfig().AutoRefresh {
			_, _, _ = c.RefreshMaildrop()
		}
		c.emitSnapshot()
	}
	return r, nil
}

// APOP sends APOP <name> MD5(<timestamp>+secret).
func (c *Client) APOP(name, secret string) (ReplyResult, error) {
	c.mu.RLock()
	ts := c.apopTimestamp
	c.mu.RUnlock()
	if ts == "" {
		return ReplyResult{}, errors.New(core.Tr("服务端欢迎语未提供 APOP 时间戳", "Server greeting did not provide APOP timestamp"))
	}
	u := strings.TrimSpace(name)
	digest := ComputeAPOPDigest(ts, secret)
	r, err := c.command(fmt.Sprintf("APOP %s %s", u, digest))
	if err != nil {
		return r, err
	}
	if r.OK {
		c.mu.Lock()
		c.authenticated = true
		c.authUser = u
		c.authMethodUsed = "APOP"
		c.sessionState = StateTransaction
		c.mu.Unlock()
		if c.GetConfig().AutoRefresh {
			_, _, _ = c.RefreshMaildrop()
		}
		c.emitSnapshot()
	}
	return r, nil
}

// Stat executes STAT and updates cached counts.
func (c *Client) Stat() (StatInfo, ReplyResult, error) {
	r, err := c.command("STAT")
	if err != nil {
		return StatInfo{}, r, err
	}
	var st StatInfo
	if r.OK {
		parts := strings.Fields(r.Message)
		if len(parts) >= 2 {
			st.Count, _ = strconv.Atoi(parts[0])
			st.Size, _ = strconv.Atoi(parts[1])
		}
		c.mu.Lock()
		c.statCount = st.Count
		c.statSize = st.Size
		c.mu.Unlock()
		c.emitSnapshot()
	}
	return st, r, nil
}

// List executes LIST (msg<=0 for multi-line) and returns parsed items.
func (c *Client) List(msg int) ([]MessageItem, ReplyResult, error) {
	cmd := "LIST"
	if msg > 0 {
		cmd = fmt.Sprintf("LIST %d", msg)
	}
	r, err := c.command(cmd)
	if err != nil || !r.OK {
		return nil, r, err
	}
	if msg > 0 {
		parts := strings.Fields(r.Message)
		if len(parts) >= 2 {
			seq, _ := strconv.Atoi(parts[0])
			sz, _ := strconv.Atoi(parts[1])
			return []MessageItem{{Seq: seq, Size: sz}}, r, nil
		}
		return nil, r, nil
	}
	items := make([]MessageItem, 0, len(r.Lines))
	for _, ln := range r.Lines {
		parts := strings.Fields(ln)
		if len(parts) >= 2 {
			seq, _ := strconv.Atoi(parts[0])
			sz, _ := strconv.Atoi(parts[1])
			items = append(items, MessageItem{Seq: seq, Size: sz})
		}
	}
	return items, r, nil
}

// UIDL executes UIDL (msg<=0 for multi-line) and returns parsed items.
func (c *Client) UIDL(msg int) ([]MessageItem, ReplyResult, error) {
	cmd := "UIDL"
	if msg > 0 {
		cmd = fmt.Sprintf("UIDL %d", msg)
	}
	r, err := c.command(cmd)
	if err != nil || !r.OK {
		return nil, r, err
	}
	if msg > 0 {
		parts := strings.Fields(r.Message)
		if len(parts) >= 2 {
			seq, _ := strconv.Atoi(parts[0])
			return []MessageItem{{Seq: seq, UIDL: parts[1]}}, r, nil
		}
		return nil, r, nil
	}
	items := make([]MessageItem, 0, len(r.Lines))
	for _, ln := range r.Lines {
		parts := strings.Fields(ln)
		if len(parts) >= 2 {
			seq, _ := strconv.Atoi(parts[0])
			items = append(items, MessageItem{Seq: seq, UIDL: parts[1]})
		}
	}
	return items, r, nil
}

// RefreshMaildrop runs STAT + LIST + UIDL and merges metadata while keeping
// any already-retrieved message bodies and deleted flags.
func (c *Client) RefreshMaildrop() (StatInfo, []MessageItem, error) {
	st, sr, err := c.Stat()
	if err != nil {
		return st, nil, err
	}
	if !sr.OK {
		return st, nil, fmt.Errorf("STAT failed: %s", sr.FirstLine)
	}
	listItems, lr, err := c.List(0)
	if err != nil {
		return st, nil, err
	}
	if !lr.OK {
		return st, nil, fmt.Errorf("LIST failed: %s", lr.FirstLine)
	}
	uidlMap := make(map[int]string)
	if uidlItems, ur, uerr := c.UIDL(0); uerr == nil && ur.OK {
		for _, it := range uidlItems {
			uidlMap[it.Seq] = it.UIDL
		}
	}

	c.mu.Lock()
	existing := make(map[int]MessageItem, len(c.messages))
	for _, old := range c.messages {
		existing[old.Seq] = old
	}
	merged := make([]MessageItem, 0, len(listItems))
	for _, it := range listItems {
		item := MessageItem{
			Seq:  it.Seq,
			Size: it.Size,
			UIDL: uidlMap[it.Seq],
		}
		if prev, ok := existing[it.Seq]; ok && (prev.UIDL == "" || prev.UIDL == item.UIDL) {
			prev.Size = item.Size
			if item.UIDL != "" {
				prev.UIDL = item.UIDL
			}
			item = prev
		}
		merged = append(merged, item)
	}
	c.messages = merged
	c.statCount = st.Count
	c.statSize = st.Size
	out := make([]MessageItem, len(merged))
	copy(out, merged)
	c.mu.Unlock()

	c.emitSnapshot()
	return st, out, nil
}

// Retr retrieves message msg, parses RFC 5322 + MIME content via mail.ParseMessage,
// and updates the cached message item.
func (c *Client) Retr(msg int) (MessageItem, ReplyResult, error) {
	if msg < 1 {
		return MessageItem{}, ReplyResult{}, errors.New(core.Tr("邮件序号必须 >= 1", "Message number must be >= 1"))
	}
	r, err := c.command(fmt.Sprintf("RETR %d", msg))
	if err != nil || !r.OK {
		return MessageItem{}, r, err
	}
	raw := ""
	if len(r.Lines) > 0 {
		raw = strings.Join(r.Lines, "\r\n") + "\r\n"
	}
	item := MessageItem{
		Seq:    msg,
		Size:   len(raw),
		Loaded: true,
		Raw:    raw,
	}
	if pm, perr := mail.ParseMessage(raw); perr == nil && pm != nil {
		item.From = pm.From
		item.To = append([]string(nil), pm.To...)
		item.Cc = append([]string(nil), pm.Cc...)
		item.Subject = pm.Subject
		item.Date = pm.Date
		item.MessageID = pm.MessageID
		item.ContentType = pm.ContentType
		item.LineCount = pm.LineCount
		item.TextBody = pm.TextBody
		item.HTMLBody = pm.HTMLBody
		item.Attachments = append([]mail.AttachmentMeta(nil), pm.Attachments...)
	}

	c.mu.Lock()
	found := false
	for i := range c.messages {
		if c.messages[i].Seq == msg {
			item.UIDL = c.messages[i].UIDL
			item.Deleted = c.messages[i].Deleted
			item.TopPreview = c.messages[i].TopPreview
			if c.messages[i].Size > 0 {
				item.Size = c.messages[i].Size
			}
			c.messages[i] = item
			found = true
			break
		}
	}
	if !found {
		c.messages = append(c.messages, item)
	}
	c.mu.Unlock()
	c.emitSnapshot()
	return item, r, nil
}

// Top retrieves headers + first lines of message body.
func (c *Client) Top(msg, lines int) (string, ReplyResult, error) {
	if msg < 1 || lines < 0 {
		return "", ReplyResult{}, errors.New(core.Tr("TOP 参数非法（msg>=1 且 lines>=0）", "Invalid TOP arguments (msg>=1 and lines>=0)"))
	}
	r, err := c.command(fmt.Sprintf("TOP %d %d", msg, lines))
	if err != nil || !r.OK {
		return "", r, err
	}
	preview := strings.Join(r.Lines, "\r\n")
	c.mu.Lock()
	for i := range c.messages {
		if c.messages[i].Seq == msg {
			c.messages[i].TopPreview = preview
			break
		}
	}
	c.mu.Unlock()
	c.emitSnapshot()
	return preview, r, nil
}

// Dele marks message msg for deletion (committed on server only upon QUIT).
func (c *Client) Dele(msg int) (ReplyResult, error) {
	if msg < 1 {
		return ReplyResult{}, errors.New(core.Tr("邮件序号必须 >= 1", "Message number must be >= 1"))
	}
	r, err := c.command(fmt.Sprintf("DELE %d", msg))
	if err != nil || !r.OK {
		return r, err
	}
	c.mu.Lock()
	for i := range c.messages {
		if c.messages[i].Seq == msg {
			c.messages[i].Deleted = true
			break
		}
	}
	c.mu.Unlock()
	c.emitSnapshot()
	return r, nil
}

// Rset unmarks all deleted messages in the current session.
func (c *Client) Rset() (ReplyResult, error) {
	r, err := c.command("RSET")
	if err != nil || !r.OK {
		return r, err
	}
	c.mu.Lock()
	for i := range c.messages {
		c.messages[i].Deleted = false
	}
	c.mu.Unlock()
	c.emitSnapshot()
	return r, nil
}

// Noop sends NOOP keepalive.
func (c *Client) Noop() (ReplyResult, error) {
	return c.command("NOOP")
}

// Quit sends QUIT (entering UPDATE on server to commit pending DELEs) and closes
// the session without triggering an auto-reconnect storm.
func (c *Client) Quit() (ReplyResult, error) {
	c.mu.Lock()
	c.suppressReconnect = true
	c.mu.Unlock()

	r, err := c.command("QUIT")
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.br = nil
	c.authenticated = false
	c.sessionState = StateUpdate
	c.state = core.ConnStateDisconnected
	c.lastError = ""
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.emitSnapshot()
	return r, err
}

// SendRaw sends an arbitrary POP3 command line and returns the reply.
func (c *Client) SendRaw(cmd string) (ReplyResult, error) {
	trimmed := strings.TrimRight(cmd, "\r\n")
	if strings.TrimSpace(trimmed) == "" {
		return ReplyResult{}, errors.New(core.Tr("命令不能为空", "Command cannot be empty"))
	}
	verb, arg := ParseCommand(trimmed)
	r, err := c.command(trimmed)
	if err != nil {
		return r, err
	}
	if r.OK {
		c.mu.Lock()
		switch verb {
		case "CAPA":
			c.capabilities = append([]string(nil), r.Lines...)
		case "USER":
			c.authUser = strings.TrimSpace(arg)
		case "PASS":
			c.authenticated = true
			c.authMethodUsed = "USER/PASS"
			c.sessionState = StateTransaction
		case "APOP":
			parts := strings.Fields(arg)
			if len(parts) >= 1 {
				c.authUser = parts[0]
			}
			c.authenticated = true
			c.authMethodUsed = "APOP"
			c.sessionState = StateTransaction
		case "DELE":
			if n, nerr := strconv.Atoi(strings.TrimSpace(arg)); nerr == nil {
				for i := range c.messages {
					if c.messages[i].Seq == n {
						c.messages[i].Deleted = true
						break
					}
				}
			}
		case "RSET":
			for i := range c.messages {
				c.messages[i].Deleted = false
			}
		case "QUIT":
			c.suppressReconnect = true
			c.authenticated = false
			c.sessionState = StateUpdate
		}
		c.mu.Unlock()
		c.emitSnapshot()
	}
	return r, nil
}
