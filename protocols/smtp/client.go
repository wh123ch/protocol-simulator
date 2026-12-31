package smtp

import (
	"bufio"
	"encoding/base64"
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

const maxSentHistory = 100

// SendMailRequest describes an outgoing email submitted by the SMTP client.
type SendMailRequest struct {
	From        string                 `json:"from"`
	To          []string               `json:"to"`
	Cc          []string               `json:"cc,omitempty"`
	ReplyTo     string                 `json:"replyTo,omitempty"`
	Subject     string                 `json:"subject"`
	TextBody    string                 `json:"textBody"`
	HTMLBody    string                 `json:"htmlBody,omitempty"`
	Attachments []mail.AttachmentInput `json:"attachments,omitempty"`
}

// ReplyResult is a JSON-safe representation of an SMTP reply.
type ReplyResult struct {
	Code    int      `json:"code"`
	Lines   []string `json:"lines"`
	Message string   `json:"message"`
}

// SendMailResult reports the outcome of a mail transaction.
type SendMailResult struct {
	Accepted []string `json:"accepted"`
	Rejected []string `json:"rejected,omitempty"`
	Code     int      `json:"code"`
	Message  string   `json:"message"`
	Size     int      `json:"size"`
}

// SentRecord records a sent email summary for the client UI (zero []byte).
type SentRecord struct {
	ID              string   `json:"id"`
	Time            string   `json:"time"`
	From            string   `json:"from"`
	To              []string `json:"to"`
	Cc              []string `json:"cc,omitempty"`
	Subject         string   `json:"subject"`
	Size            int      `json:"size"`
	AttachmentCount int      `json:"attachmentCount"`
	Code            int      `json:"code"`
	Status          string   `json:"status"`
	Reply           string   `json:"reply"`
}

// ClientStatus exposes live connection & session status to the client UI.
type ClientStatus struct {
	State             string   `json:"state"`
	Connected         bool     `json:"connected"`
	Peer              string   `json:"peer"`
	LocalAddr         string   `json:"localAddr"`
	Greeting          string   `json:"greeting"`
	Capabilities      []string `json:"capabilities"`
	Authenticated     bool     `json:"authenticated"`
	AuthUser          string   `json:"authUser"`
	AuthMethod        string   `json:"authMethod"`
	LastError         string   `json:"lastError"`
	TXCount           uint64   `json:"txCount"`
	RXCount           uint64   `json:"rxCount"`
	ErrCount          uint64   `json:"errCount"`
	SentCount         uint64   `json:"sentCount"`
	ReconnectAttempts uint64   `json:"reconnectAttempts"`
}

type smtpReplyEvent struct {
	code  int
	lines []string
	raw   string
	err   error
}

// Client is a plain-TCP SMTP client simulator with persistent background read
// (for instant idle disconnect detection) and automatic/manual reconnection.
type Client struct {
	host core.Host

	mu                sync.RWMutex
	cfg               ClientConfig
	running           bool
	conn              net.Conn
	br                *bufio.Reader
	peer              string
	localAddr         string
	state             string
	lastError         string
	greeting          string
	capabilities      []string
	authenticated     bool
	authUser          string
	authMethodUsed    string
	sent              []SentRecord
	stopCh            chan struct{}
	reconnectCh       chan bool
	wg                sync.WaitGroup
	ioMu              sync.Mutex
	respMu            sync.Mutex
	pendingCh         chan smtpReplyEvent
	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	sentCount         atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient constructs a stopped plain-TCP SMTP client.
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
		Connected:         c.conn != nil,
		Peer:              c.peer,
		LocalAddr:         c.localAddr,
		Greeting:          c.greeting,
		Capabilities:      append([]string(nil), c.capabilities...),
		Authenticated:     c.authenticated,
		AuthUser:          c.authUser,
		AuthMethod:        c.authMethodUsed,
		LastError:         c.lastError,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		SentCount:         c.sentCount.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

// ListSent returns recent sent mail summaries (zero []byte).
func (c *Client) ListSent() []SentRecord {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]SentRecord, len(c.sent))
	copy(out, c.sent)
	return out
}

// ClearSent clears sent mail history.
func (c *Client) ClearSent() {
	c.mu.Lock()
	c.sent = nil
	c.mu.Unlock()
	c.emitSnapshot()
}

// SnapshotMap builds a UI snapshot payload.
func (c *Client) SnapshotMap() map[string]any {
	return map[string]any{
		"config": c.GetConfig(),
		"status": c.Status(),
		"sent":   c.ListSent(),
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("smtp:client", c.SnapshotMap())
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
		fields = []core.FieldDetail{{Name: "SMTP.Frame", Raw: fc, Value: summary}}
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

// Start connects to the SMTP server, reads 220, negotiates EHLO, performs optional AUTH,
// and starts background readLoop and reconnectLoop.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	conn, br, greeting, caps, authDone, authUser, authMech, err := c.dialAndHandshake(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 SMTP 服务端失败: %v", "SMTP connect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
		c.emitSnapshot()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	peer := conn.RemoteAddr().String()
	localAddr := conn.LocalAddr().String()

	c.mu.Lock()
	c.conn = conn
	c.br = br
	c.peer = peer
	c.localAddr = localAddr
	c.greeting = greeting
	c.capabilities = caps
	c.authenticated = authDone
	c.authUser = authUser
	c.authMethodUsed = authMech
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, br, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 SMTP 服务端 %s（纯明文无 TLS）", "Connected to SMTP server %s (plain TCP no TLS)"), peer), peer, false)
	c.emitSnapshot()
	return nil
}

// Stop sends QUIT politely, closes the socket, waits for goroutines, and emits SYS STOP.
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
	c.logSys("STOP", core.Tr("SMTP 客户端已停止", "SMTP client stopped"), peer, false)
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

func (c *Client) dialAndHandshake(cfg ClientConfig) (conn net.Conn, br *bufio.Reader, greeting string, caps []string, authDone bool, authUser, authMech string, err error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialTimeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	reqTimeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond

	conn, err = net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, nil, "", nil, false, "", "", err
	}
	peer := conn.RemoteAddr().String()
	br = bufio.NewReaderSize(conn, 16384)
	closeOnErr := func() { _ = conn.Close() }

	// 1. Read 220 greeting
	_ = conn.SetReadDeadline(time.Now().Add(reqTimeout))
	code, lines, raw, rerr := ReadReply(br)
	if rerr != nil {
		closeOnErr()
		return nil, nil, "", nil, false, "", "", fmt.Errorf(core.Tr("读取 220 欢迎行失败: %w", "Failed reading 220 greeting: %w"), rerr)
	}
	c.recordRX(peer, code, lines, raw)
	if code != 220 {
		closeOnErr()
		return nil, nil, "", nil, false, "", "", fmt.Errorf(core.Tr("服务端返回非 220 欢迎码: %d", "Unexpected greeting code: %d"), code)
	}
	if len(lines) > 0 {
		greeting = replyText(lines[0])
	}

	// 2. EHLO (fallback HELO on 500/502)
	code, lines, rerr = c.syncCmd(conn, br, peer, "EHLO "+cfg.HeloDomain, AuthStageNone, reqTimeout)
	if rerr != nil {
		closeOnErr()
		return nil, nil, "", nil, false, "", "", rerr
	}
	if code == 500 || code == 502 {
		code, lines, rerr = c.syncCmd(conn, br, peer, "HELO "+cfg.HeloDomain, AuthStageNone, reqTimeout)
		if rerr != nil {
			closeOnErr()
			return nil, nil, "", nil, false, "", "", rerr
		}
	}
	if code != 250 {
		closeOnErr()
		return nil, nil, "", nil, false, "", "", fmt.Errorf(core.Tr("EHLO/HELO 失败: %d", "EHLO/HELO failed: %d"), code)
	}
	for i := 1; i < len(lines); i++ {
		if t := replyText(lines[i]); t != "" {
			caps = append(caps, t)
		}
	}

	// 3. Optional AUTH PLAIN / LOGIN (only if configured and username set)
	if cfg.AuthMethod != "none" && strings.TrimSpace(cfg.Username) != "" {
		chosen := pickAuthMethod(cfg.AuthMethod, caps)
		if chosen == "plain" {
			b64 := EncodeAuthPlain("", cfg.Username, cfg.Password)
			code, _, aerr := c.syncCmd(conn, br, peer, "AUTH PLAIN "+b64, AuthStageNone, reqTimeout)
			if aerr != nil {
				closeOnErr()
				return nil, nil, "", nil, false, "", "", aerr
			}
			if code == 334 {
				code, _, aerr = c.syncCmd(conn, br, peer, b64, AuthStagePlainData, reqTimeout)
				if aerr != nil {
					closeOnErr()
					return nil, nil, "", nil, false, "", "", aerr
				}
			}
			if code != 235 {
				closeOnErr()
				return nil, nil, "", nil, false, "", "", fmt.Errorf(core.Tr("AUTH PLAIN 认证失败: %d", "AUTH PLAIN failed: %d"), code)
			}
			authDone = true
			authUser = cfg.Username
			authMech = "PLAIN"
		} else if chosen == "login" {
			code, _, aerr := c.syncCmd(conn, br, peer, "AUTH LOGIN", AuthStageNone, reqTimeout)
			if aerr != nil || code != 334 {
				closeOnErr()
				if aerr != nil {
					return nil, nil, "", nil, false, "", "", aerr
				}
				return nil, nil, "", nil, false, "", "", fmt.Errorf(core.Tr("AUTH LOGIN 失败: %d", "AUTH LOGIN failed: %d"), code)
			}
			uB64 := base64.StdEncoding.EncodeToString([]byte(cfg.Username))
			code, _, aerr = c.syncCmd(conn, br, peer, uB64, AuthStageLoginUser, reqTimeout)
			if aerr != nil || code != 334 {
				closeOnErr()
				if aerr != nil {
					return nil, nil, "", nil, false, "", "", aerr
				}
				return nil, nil, "", nil, false, "", "", fmt.Errorf(core.Tr("AUTH LOGIN 用户名被拒: %d", "AUTH LOGIN username rejected: %d"), code)
			}
			pB64 := base64.StdEncoding.EncodeToString([]byte(cfg.Password))
			code, _, aerr = c.syncCmd(conn, br, peer, pB64, AuthStageLoginPass, reqTimeout)
			if aerr != nil || code != 235 {
				closeOnErr()
				if aerr != nil {
					return nil, nil, "", nil, false, "", "", aerr
				}
				return nil, nil, "", nil, false, "", "", fmt.Errorf(core.Tr("AUTH LOGIN 认证失败: %d", "AUTH LOGIN failed: %d"), code)
			}
			authDone = true
			authUser = cfg.Username
			authMech = "LOGIN"
		}
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, br, greeting, caps, authDone, authUser, authMech, nil
}

func pickAuthMethod(pref string, caps []string) string {
	supports := func(mech string) bool {
		for _, capLine := range caps {
			up := strings.ToUpper(capLine)
			if strings.HasPrefix(up, "AUTH ") || strings.HasPrefix(up, "AUTH=") {
				for _, tok := range strings.Fields(strings.ReplaceAll(up, "=", " "))[1:] {
					if tok == mech {
						return true
					}
				}
			}
		}
		return false
	}
	switch pref {
	case "plain":
		return "plain"
	case "login":
		return "login"
	case "auto":
		if supports("PLAIN") {
			return "plain"
		}
		if supports("LOGIN") {
			return "login"
		}
		return ""
	default:
		return ""
	}
}

func (c *Client) syncCmd(conn net.Conn, br *bufio.Reader, peer, line, authStage string, timeout time.Duration) (int, []string, error) {
	wire := strings.TrimRight(line, "\r\n") + "\r\n"
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(wire)); err != nil {
		return 0, nil, err
	}
	c.recordTX(peer, line, authStage)

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	code, lines, raw, err := ReadReply(br)
	if err != nil {
		return 0, nil, err
	}
	c.recordRX(peer, code, lines, raw)
	return code, lines, nil
}

func (c *Client) recordTX(peer, line, authStage string) {
	c.txCount.Add(1)
	sum, fc, rhex, fields, isErr := DescribeCommand(line, authStage)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, isErr)
}

func (c *Client) recordRX(peer string, code int, lines []string, raw string) {
	c.rxCount.Add(1)
	sum, fc, rhex, fields, isErr := DescribeReply(code, lines, raw)
	if isErr {
		c.errCount.Add(1)
	}
	c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)
}

func (c *Client) readLoop(conn net.Conn, br *bufio.Reader, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		code, lines, raw, err := ReadReply(br)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		c.mu.RLock()
		peer := c.peer
		c.mu.RUnlock()
		c.recordRX(peer, code, lines, raw)

		c.respMu.Lock()
		ch := c.pendingCh
		c.pendingCh = nil
		c.respMu.Unlock()
		if ch != nil {
			ch <- smtpReplyEvent{code: code, lines: lines, raw: raw}
		} else if code == 421 {
			c.markDisconnected(conn, fmt.Errorf("server closed: 421 %s", strings.Join(lines, " ")))
			return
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
	autoRec := c.cfg.AutoReconnect
	c.conn = nil
	c.br = nil
	c.authenticated = false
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
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 SMTP 服务端连接已断开: %v", "Disconnected from SMTP server: %v"), err), peer, true)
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
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !cfg.AutoReconnect && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.emitSnapshot()
				break
			}
			manual = false

			c.reconnectAttempts.Add(1)
			conn, br, greeting, caps, authDone, authUser, authMech, err := c.dialAndHandshake(cfg)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if cfg.AutoReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("SMTP 重连失败: %v", "SMTP reconnect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect {
					break
				}
				continue
			}

			peer := conn.RemoteAddr().String()
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = conn.Close()
				return
			}
			c.conn = conn
			c.br = br
			c.peer = peer
			c.localAddr = conn.LocalAddr().String()
			c.greeting = greeting
			c.capabilities = caps
			c.authenticated = authDone
			c.authUser = authUser
			c.authMethodUsed = authMech
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, br, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("SMTP 已自动重连至 %s", "SMTP reconnected to %s"), peer), peer, false)
			c.emitSnapshot()
			break
		}
	}
}

func (c *Client) clearPending(ch chan smtpReplyEvent) {
	c.respMu.Lock()
	if c.pendingCh == ch {
		c.pendingCh = nil
	}
	c.respMu.Unlock()
}

func (c *Client) failPending(err error) {
	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
	c.respMu.Unlock()
	if ch != nil {
		ch <- smtpReplyEvent{err: err}
	}
}

func (c *Client) command(line, authStage string) (ReplyResult, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	return c.commandLocked(line, authStage)
}

func (c *Client) commandLocked(line, authStage string) (ReplyResult, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return ReplyResult{}, errors.New(core.Tr("SMTP 连接未建立或已断开", "SMTP connection not established or disconnected"))
	}

	ch := make(chan smtpReplyEvent, 1)
	c.respMu.Lock()
	c.pendingCh = ch
	c.respMu.Unlock()

	wire := strings.TrimRight(line, "\r\n") + "\r\n"
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(wire)); err != nil {
		c.clearPending(ch)
		c.markDisconnected(conn, err)
		return ReplyResult{}, err
	}
	c.recordTX(peer, line, authStage)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		if ev.err != nil {
			return ReplyResult{}, ev.err
		}
		return ReplyResult{Code: ev.code, Lines: ev.lines, Message: joinReplyMessage(ev.lines)}, nil
	case <-timer.C:
		c.clearPending(ch)
		err := fmt.Errorf(core.Tr("等待 SMTP 应答超时 (%s)", "Timed out waiting for SMTP reply (%s)"), timeout)
		c.markDisconnected(conn, err)
		return ReplyResult{}, err
	case <-stopCh:
		c.clearPending(ch)
		return ReplyResult{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// SendMail builds an RFC 5322/MIME message and executes MAIL -> RCPT -> DATA with dot-stuffing.
func (c *Client) SendMail(req SendMailRequest) (SendMailResult, error) {
	from := mail.NormalizeAddress(req.From)
	if from == "" {
		return SendMailResult{}, errors.New(core.Tr("请填写发件人地址", "Sender address is required"))
	}
	var allRcpts []string
	seen := make(map[string]bool)
	for _, r := range append(append([]string(nil), req.To...), req.Cc...) {
		addr := mail.NormalizeAddress(r)
		if addr != "" && !seen[addr] {
			seen[addr] = true
			allRcpts = append(allRcpts, addr)
		}
	}
	if len(allRcpts) == 0 {
		return SendMailResult{}, errors.New(core.Tr("请至少填写一个收件人", "At least one recipient is required"))
	}

	rawMsg, err := mail.BuildMessage(mail.MessageInput{
		From:        req.From,
		To:          req.To,
		Cc:          req.Cc,
		ReplyTo:     req.ReplyTo,
		Subject:     req.Subject,
		TextBody:    req.TextBody,
		HTMLBody:    req.HTMLBody,
		Attachments: req.Attachments,
	})
	if err != nil {
		return SendMailResult{}, err
	}
	stuffed := mail.DotStuff(rawMsg)
	if !strings.HasSuffix(stuffed, "\r\n") {
		stuffed += "\r\n"
	}
	wirePayload := stuffed + ".\r\n"

	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	mailCmd := fmt.Sprintf("MAIL FROM:<%s> SIZE=%d BODY=8BITMIME", from, len(rawMsg))
	res, err := c.commandLocked(mailCmd, AuthStageNone)
	if err != nil {
		return SendMailResult{}, err
	}
	if res.Code >= 400 {
		return SendMailResult{Code: res.Code, Message: res.Message}, fmt.Errorf("MAIL FROM rejected: %d %s", res.Code, res.Message)
	}

	var accepted, rejected []string
	for _, rcpt := range allRcpts {
		rres, rerr := c.commandLocked(fmt.Sprintf("RCPT TO:<%s>", rcpt), AuthStageNone)
		if rerr != nil {
			return SendMailResult{}, rerr
		}
		if rres.Code >= 200 && rres.Code < 300 {
			accepted = append(accepted, rcpt)
		} else {
			rejected = append(rejected, rcpt)
		}
	}
	if len(accepted) == 0 {
		_, _ = c.commandLocked("RSET", AuthStageNone)
		return SendMailResult{Rejected: rejected, Code: 550, Message: core.Tr("全部收件人均被拒绝", "All recipients rejected")}, errors.New(core.Tr("全部收件人均被拒绝", "All recipients rejected"))
	}

	dres, err := c.commandLocked("DATA", AuthStageNone)
	if err != nil {
		return SendMailResult{}, err
	}
	if dres.Code != 354 {
		_, _ = c.commandLocked("RSET", AuthStageNone)
		return SendMailResult{Accepted: accepted, Rejected: rejected, Code: dres.Code, Message: dres.Message}, fmt.Errorf("DATA rejected: %d %s", dres.Code, dres.Message)
	}

	// Send dot-stuffed message body + <CRLF>.<CRLF> and wait for final 250 reply.
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return SendMailResult{}, errors.New(core.Tr("SMTP 连接已断开", "SMTP connection closed"))
	}
	if timeout < 10*time.Second {
		timeout = 10 * time.Second
	}

	ch := make(chan smtpReplyEvent, 1)
	c.respMu.Lock()
	c.pendingCh = ch
	c.respMu.Unlock()

	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(wirePayload)); err != nil {
		c.clearPending(ch)
		c.markDisconnected(conn, err)
		return SendMailResult{}, err
	}
	c.txCount.Add(1)
	sum, fc, rhex, fields, _ := DescribeDataBlock(rawMsg, len(wirePayload), true)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var ev smtpReplyEvent
	select {
	case ev = <-ch:
		if ev.err != nil {
			return SendMailResult{}, ev.err
		}
	case <-timer.C:
		c.clearPending(ch)
		err = fmt.Errorf(core.Tr("等待 DATA 应答超时 (%s)", "Timed out waiting for DATA reply (%s)"), timeout)
		c.markDisconnected(conn, err)
		return SendMailResult{}, err
	case <-stopCh:
		c.clearPending(ch)
		return SendMailResult{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}

	finalMsg := joinReplyMessage(ev.lines)
	status := "sent"
	if ev.code >= 400 {
		status = "failed"
	} else {
		c.sentCount.Add(1)
	}
	c.recordSent(SentRecord{
		ID:              newQueueID(),
		Time:            time.Now().Format("15:04:05"),
		From:            from,
		To:              append([]string(nil), req.To...),
		Cc:              append([]string(nil), req.Cc...),
		Subject:         req.Subject,
		Size:            len(rawMsg),
		AttachmentCount: len(req.Attachments),
		Code:            ev.code,
		Status:          status,
		Reply:           finalMsg,
	})
	c.emitSnapshot()

	if ev.code >= 400 {
		return SendMailResult{Accepted: accepted, Rejected: rejected, Code: ev.code, Message: finalMsg, Size: len(rawMsg)}, fmt.Errorf("DATA failed: %d %s", ev.code, finalMsg)
	}
	return SendMailResult{Accepted: accepted, Rejected: rejected, Code: ev.code, Message: finalMsg, Size: len(rawMsg)}, nil
}

func (c *Client) recordSent(rec SentRecord) {
	c.mu.Lock()
	c.sent = append([]SentRecord{rec}, c.sent...)
	if len(c.sent) > maxSentHistory {
		c.sent = c.sent[:maxSentHistory]
	}
	c.mu.Unlock()
}

// Noop sends NOOP.
func (c *Client) Noop() (ReplyResult, error) { return c.command("NOOP", AuthStageNone) }

// Reset sends RSET.
func (c *Client) Reset() (ReplyResult, error) { return c.command("RSET", AuthStageNone) }

// Verify sends VRFY <user>.
func (c *Client) Verify(user string) (ReplyResult, error) {
	return c.command("VRFY "+strings.TrimSpace(user), AuthStageNone)
}

// Expand sends EXPN <list>.
func (c *Client) Expand(list string) (ReplyResult, error) {
	return c.command("EXPN "+strings.TrimSpace(list), AuthStageNone)
}

// Help sends HELP [topic].
func (c *Client) Help(topic string) (ReplyResult, error) {
	if t := strings.TrimSpace(topic); t != "" {
		return c.command("HELP "+t, AuthStageNone)
	}
	return c.command("HELP", AuthStageNone)
}

// SendRaw sends an arbitrary SMTP command line and returns the reply.
func (c *Client) SendRaw(cmd string) (ReplyResult, error) {
	trimmed := strings.TrimRight(cmd, "\r\n")
	if strings.TrimSpace(trimmed) == "" {
		return ReplyResult{}, errors.New(core.Tr("命令不能为空", "Command cannot be empty"))
	}
	return c.command(trimmed, AuthStageNone)
}

func joinReplyMessage(lines []string) string {
	parts := make([]string, 0, len(lines))
	for _, ln := range lines {
		if t := replyText(ln); t != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, " | ")
}
