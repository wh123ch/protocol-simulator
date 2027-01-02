package nats

import (
	"bufio"
	"encoding/json"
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

// ClientStatus exposes live NATS client state to the GUI.
type ClientStatus struct {
	State             string `json:"state"`
	Connected         bool   `json:"connected"`
	Peer              string `json:"peer"`
	LocalAddr         string `json:"localAddr"`
	ServerName        string `json:"serverName"`
	ServerVersion     string `json:"serverVersion"`
	ClientID          uint64 `json:"clientId"`
	MaxPayload        int    `json:"maxPayload"`
	LastError         string `json:"lastError"`
	TXCount           uint64 `json:"txCount"`
	RXCount           uint64 `json:"rxCount"`
	ErrCount          uint64 `json:"errCount"`
	OKCount           uint64 `json:"okCount"`
	PingRX            uint64 `json:"pingRx"`
	PongTX            uint64 `json:"pongTx"`
	PingTX            uint64 `json:"pingTx"`
	PongRX            uint64 `json:"pongRx"`
	ReconnectAttempts uint64 `json:"reconnectAttempts"`
}

// ClientSub describes an active NATS subscription on the client side.
type ClientSub struct {
	SID      string `json:"sid"`
	Subject  string `json:"subject"`
	Queue    string `json:"queue,omitempty"`
	MaxMsgs  int    `json:"maxMsgs,omitempty"`
	Received uint64 `json:"received"`
}

// ReceivedMessage is a JSON-safe received MSG/HMSG record (zero raw []byte).
type ReceivedMessage struct {
	Time       string   `json:"time"`
	Subject    string   `json:"subject"`
	SID        string   `json:"sid"`
	ReplyTo    string   `json:"replyTo,omitempty"`
	HasHeaders bool     `json:"hasHeaders"`
	StatusLine string   `json:"statusLine,omitempty"`
	Headers    []Header `json:"headers,omitempty"`
	Size       int      `json:"size"`
	IsBinary   bool     `json:"isBinary"`
	Payload    string   `json:"payload"`
	PayloadHex string   `json:"payloadHex,omitempty"`
}

const maxReceivedClientMsgs = 200

type reqResult struct {
	msg ReceivedMessage
	err error
}

// Client is a pure-Go NATS Core Client Protocol client with persistent background readLoop
// (instant idle disconnect detection & auto-PONG), request-reply via _INBOX.*, and auto-reconnect.
type Client struct {
	host core.Host

	mu            sync.RWMutex
	cfg           ClientConfig
	running       bool
	conn          net.Conn
	peer          string
	localAddr     string
	state         string
	serverName    string
	serverVersion string
	clientID      uint64
	maxPayload    int
	lastError     string
	subs          map[string]*ClientSub
	subOrder      []string
	messages      []ReceivedMessage
	stopCh        chan struct{}
	reconnectCh   chan bool
	wg            sync.WaitGroup

	writeMu sync.Mutex

	waitMu     sync.Mutex
	pongChs    []chan error
	reqWaiters map[string]chan reqResult // inbox subject -> waiter

	nextSID atomic.Uint64

	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	okCount           atomic.Uint64
	pingRX            atomic.Uint64
	pongTX            atomic.Uint64
	pingTX            atomic.Uint64
	pongRX            atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient constructs a stopped NATS client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		cfg:        DefaultClientConfig(),
		state:      core.ConnStateStopped,
		subs:       make(map[string]*ClientSub),
		reqWaiters: make(map[string]chan reqResult),
	}
}

// GetConfig returns a copy of the client configuration.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// Status returns live connection state and counters.
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:             c.state,
		Connected:         c.conn != nil,
		Peer:              c.peer,
		LocalAddr:         c.localAddr,
		ServerName:        c.serverName,
		ServerVersion:     c.serverVersion,
		ClientID:          c.clientID,
		MaxPayload:        c.maxPayload,
		LastError:         c.lastError,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		OKCount:           c.okCount.Load(),
		PingRX:            c.pingRX.Load(),
		PongTX:            c.pongTX.Load(),
		PingTX:            c.pingTX.Load(),
		PongRX:            c.pongRX.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

// ListSubs returns active subscriptions in creation order.
func (c *Client) ListSubs() []ClientSub {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ClientSub, 0, len(c.subOrder))
	for _, sid := range c.subOrder {
		if sub, ok := c.subs[sid]; ok {
			out = append(out, *sub)
		}
	}
	return out
}

// ListMessages returns received messages (newest first).
func (c *Client) ListMessages() []ReceivedMessage {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ReceivedMessage, len(c.messages))
	copy(out, c.messages)
	return out
}

// SnapshotMap builds a JSON-safe UI snapshot.
func (c *Client) SnapshotMap() map[string]any {
	return map[string]any{
		"config":   c.GetConfig(),
		"status":   c.Status(),
		"subs":     c.ListSubs(),
		"messages": c.ListMessages(),
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("nats:client", c.SnapshotMap())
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

func (c *Client) logCommand(dir core.Direction, peer string, cmd Command) {
	if c.host == nil {
		return
	}
	sum, fc, rhex, fields, isErr := DescribeCommand(cmd)
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    rhex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logRawError(dir core.Direction, peer, fc, summary string, raw []byte, reason string) {
	if c.host == nil {
		return
	}
	sum, outFC, rhex, fields, _ := DescribeRawError(fc, summary, raw, reason)
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        outFC,
		Summary:   sum,
		RawHex:    rhex,
		Fields:    fields,
		IsError:   true,
	})
}

type dialResult struct {
	conn net.Conn
	br   *bufio.Reader
	info ServerInfo
}

// Start dials TCP, reads INFO, sends CONNECT (with optional auth), verifies with PING/PONG,
// and launches background readLoop & reconnectLoop.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	res, err := c.dialAndHandshake(cfg)
	if err != nil {
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 NATS 服务端失败: %v", "NATS connect failed: %v"), err), addr, true)
		c.emitSnapshot()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	peer := res.conn.RemoteAddr().String()

	c.mu.Lock()
	c.conn = res.conn
	c.peer = peer
	c.localAddr = res.conn.LocalAddr().String()
	c.serverName = res.info.ServerName
	c.serverVersion = res.info.Version
	c.clientID = res.info.ClientID
	c.maxPayload = res.info.MaxPayload
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(res.conn, res.br, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 NATS 服务端 %s (cid=%d, server=%s)", "Connected to NATS server %s (cid=%d, server=%s)"), peer, res.info.ClientID, res.info.ServerName), peer, false)
	c.emitSnapshot()
	return nil
}

// Stop closes the active connection and stops all background goroutines cleanly.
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
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.failWaiters(errors.New(core.Tr("客户端已停止", "Client stopped")))
	c.wg.Wait()
	c.logSys("STOP", core.Tr("NATS 客户端已停止", "NATS client stopped"), peer, false)
	c.emitSnapshot()
	return nil
}

// Reconnect drops the active connection (if any) and triggers an immediate retry.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	conn := c.conn
	c.conn = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.failWaiters(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	c.emitSnapshot()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) dialAndHandshake(cfg ClientConfig) (dialResult, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialTimeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	reqTimeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond

	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return dialResult{}, err
	}
	peer := conn.RemoteAddr().String()
	br := bufio.NewReaderSize(conn, 16384)

	// 1. Read server INFO banner
	_ = conn.SetReadDeadline(time.Now().Add(reqTimeout))
	infoCmd, err := ReadCommand(br, DefaultMaxControlLine, DefaultMaxPayload)
	if err != nil {
		_ = conn.Close()
		return dialResult{}, fmt.Errorf(core.Tr("读取 INFO 失败: %w", "Failed reading INFO: %w"), err)
	}
	c.rxCount.Add(1)
	c.logCommand(core.DirRX, peer, infoCmd)
	if infoCmd.Op == OpERR {
		_ = conn.Close()
		return dialResult{}, fmt.Errorf(core.Tr("服务端拒绝连接 (-ERR): %s", "Server rejected connection (-ERR): %s"), infoCmd.ErrMsg)
	}
	if infoCmd.Op != OpINFO {
		_ = conn.Close()
		return dialResult{}, fmt.Errorf(core.Tr("期望 INFO，收到 %s", "Expected INFO, got %s"), infoCmd.Op)
	}
	var info ServerInfo
	_ = json.Unmarshal([]byte(infoCmd.RawJSON), &info)

	// 2. Send CONNECT
	echo := cfg.Echo
	opts := ConnectOpts{
		Verbose:      cfg.Verbose,
		Pedantic:     cfg.Pedantic,
		TLSRequired:  false,
		Name:         cfg.Name,
		Lang:         "go",
		Version:      ClientVersion,
		Protocol:     1,
		Echo:         &echo,
		Headers:      cfg.Headers,
		NoResponders: cfg.NoResponders,
	}
	switch cfg.AuthMode {
	case AuthUserPass:
		opts.User = cfg.User
		opts.Pass = cfg.Pass
	case AuthToken:
		opts.AuthToken = cfg.AuthToken
	}
	connRaw, err := EncodeCONNECT(opts)
	if err != nil {
		_ = conn.Close()
		return dialResult{}, err
	}
	optJSON, _ := json.Marshal(opts)
	_ = conn.SetWriteDeadline(time.Now().Add(reqTimeout))
	if _, err := conn.Write(connRaw); err != nil {
		_ = conn.Close()
		return dialResult{}, err
	}
	c.txCount.Add(1)
	c.logCommand(core.DirTX, peer, Command{Op: OpCONNECT, RawJSON: string(optJSON), Raw: connRaw})

	// 3. Flush with PING -> wait for PONG (catches -ERR 'Authorization Violation' synchronously!)
	pingRaw := EncodePING()
	if _, err := conn.Write(pingRaw); err != nil {
		_ = conn.Close()
		return dialResult{}, err
	}
	c.txCount.Add(1)
	c.pingTX.Add(1)
	c.logCommand(core.DirTX, peer, Command{Op: OpPING, Raw: pingRaw})

	maxPay := info.MaxPayload
	if maxPay <= 0 {
		maxPay = DefaultMaxPayload
	}
	for {
		_ = conn.SetReadDeadline(time.Now().Add(reqTimeout))
		resp, rerr := ReadCommand(br, DefaultMaxControlLine, maxPay)
		if rerr != nil {
			_ = conn.Close()
			return dialResult{}, fmt.Errorf(core.Tr("等待握手 PONG 失败: %w", "Failed waiting for handshake PONG: %w"), rerr)
		}
		c.rxCount.Add(1)
		c.logCommand(core.DirRX, peer, resp)
		switch resp.Op {
		case OpERR:
			c.errCount.Add(1)
			_ = conn.Close()
			return dialResult{}, fmt.Errorf(core.Tr("服务端拒绝握手 (-ERR): %s", "Server rejected handshake (-ERR): %s"), resp.ErrMsg)
		case OpOK:
			c.okCount.Add(1)
			continue
		case OpINFO:
			_ = json.Unmarshal([]byte(resp.RawJSON), &info)
			continue
		case OpPING:
			c.pingRX.Add(1)
			pong := EncodePONG()
			_, _ = conn.Write(pong)
			c.txCount.Add(1)
			c.pongTX.Add(1)
			c.logCommand(core.DirTX, peer, Command{Op: OpPONG, Raw: pong})
			continue
		case OpPONG:
			c.pongRX.Add(1)
			_ = conn.SetDeadline(time.Time{})
			return dialResult{conn: conn, br: br, info: info}, nil
		}
	}
}

func (c *Client) readLoop(conn net.Conn, br *bufio.Reader, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		c.mu.RLock()
		maxPay := c.maxPayload
		c.mu.RUnlock()
		if maxPay <= 0 {
			maxPay = DefaultMaxPayload
		}

		cmd, err := ReadCommand(br, DefaultMaxControlLine, maxPay)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			var perr *ProtocolError
			if errors.As(err, &perr) {
				c.mu.RLock()
				peer := c.peer
				c.mu.RUnlock()
				c.errCount.Add(1)
				c.logRawError(core.DirRX, peer, "FRAME_ERR", fmt.Sprintf(core.Tr("接收帧错误: %s", "Receive frame error: %s"), perr.Error()), perr.Raw, perr.Error())
			}
			c.markDisconnected(conn, err)
			return
		}

		c.rxCount.Add(1)
		c.mu.RLock()
		peer := c.peer
		c.mu.RUnlock()
		c.logCommand(core.DirRX, peer, cmd)

		switch cmd.Op {
		case OpPING:
			c.pingRX.Add(1)
			pong := EncodePONG()
			if werr := c.writeOn(conn, peer, pong, Command{Op: OpPONG, Raw: pong}); werr == nil {
				c.pongTX.Add(1)
			}

		case OpPONG:
			c.pongRX.Add(1)
			c.resolvePong(nil)

		case OpOK:
			c.okCount.Add(1)

		case OpERR:
			c.errCount.Add(1)
			c.mu.Lock()
			c.lastError = "-ERR '" + cmd.ErrMsg + "'"
			c.mu.Unlock()
			c.resolvePong(fmt.Errorf("-ERR '%s'", cmd.ErrMsg))
			c.emitSnapshot()

		case OpINFO:
			var info ServerInfo
			if json.Unmarshal([]byte(cmd.RawJSON), &info) == nil {
				c.mu.Lock()
				if info.ServerName != "" {
					c.serverName = info.ServerName
				}
				if info.Version != "" {
					c.serverVersion = info.Version
				}
				if info.MaxPayload > 0 {
					c.maxPayload = info.MaxPayload
				}
				c.mu.Unlock()
				c.emitSnapshot()
			}

		case OpMSG, OpHMSG:
			c.handleIncomingMsg(cmd)
			c.emitSnapshot()
		}
	}
}

func (c *Client) handleIncomingMsg(cmd Command) {
	text, isBin, phex := FormatPayloadForUI(cmd.Payload)
	rm := ReceivedMessage{
		Time:       time.Now().Format("15:04:05.000"),
		Subject:    cmd.Subject,
		SID:        cmd.SID,
		ReplyTo:    cmd.ReplyTo,
		HasHeaders: cmd.Op == OpHMSG,
		StatusLine: cmd.StatusLine,
		Headers:    append([]Header(nil), cmd.Headers...),
		Size:       len(cmd.Payload),
		IsBinary:   isBin,
		Payload:    text,
		PayloadHex: phex,
	}

	c.mu.Lock()
	if sub, ok := c.subs[cmd.SID]; ok {
		sub.Received++
		if sub.MaxMsgs > 0 && sub.Received >= uint64(sub.MaxMsgs) {
			delete(c.subs, cmd.SID)
			c.removeSubOrderLocked(cmd.SID)
		}
	}
	c.messages = append([]ReceivedMessage{rm}, c.messages...)
	if len(c.messages) > maxReceivedClientMsgs {
		c.messages = c.messages[:maxReceivedClientMsgs]
	}
	c.mu.Unlock()

	c.waitMu.Lock()
	if ch, ok := c.reqWaiters[cmd.Subject]; ok {
		delete(c.reqWaiters, cmd.Subject)
		c.waitMu.Unlock()
		ch <- reqResult{msg: rm}
		return
	}
	c.waitMu.Unlock()
}

func (c *Client) removeSubOrderLocked(sid string) {
	out := c.subOrder[:0]
	for _, s := range c.subOrder {
		if s != sid {
			out = append(out, s)
		}
	}
	c.subOrder = out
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
	c.lastError = err.Error()
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.failWaiters(err)
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 NATS 服务端连接已断开: %v", "Disconnected from NATS server: %v"), err), peer, true)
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
			res, err := c.dialAndHandshake(cfg)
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
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("NATS 重连失败: %v", "NATS reconnect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect {
					break
				}
				continue
			}

			peer := res.conn.RemoteAddr().String()
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = res.conn.Close()
				return
			}
			c.conn = res.conn
			c.peer = peer
			c.localAddr = res.conn.LocalAddr().String()
			c.serverName = res.info.ServerName
			c.serverVersion = res.info.Version
			c.clientID = res.info.ClientID
			c.maxPayload = res.info.MaxPayload
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(res.conn, res.br, stopCh)
			var restore []ClientSub
			if cfg.ResubscribeOnReconnect {
				for _, sid := range c.subOrder {
					if sub, ok := c.subs[sid]; ok {
						restore = append(restore, *sub)
					}
				}
			} else {
				c.subs = make(map[string]*ClientSub)
				c.subOrder = nil
			}
			c.mu.Unlock()

			for _, sub := range restore {
				_ = c.writeRaw(EncodeSUB(sub.Subject, sub.Queue, sub.SID), Command{Op: OpSUB, Subject: sub.Subject, Queue: sub.Queue, SID: sub.SID})
				if sub.MaxMsgs > 0 {
					rem := sub.MaxMsgs - int(sub.Received)
					if rem > 0 {
						mm := rem
						_ = c.writeRaw(EncodeUNSUB(sub.SID, rem), Command{Op: OpUNSUB, SID: sub.SID, MaxMsgs: &mm})
					}
				}
			}
			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("NATS 已自动重连至 %s (cid=%d)", "NATS reconnected to %s (cid=%d)"), peer, res.info.ClientID), peer, false)
			c.emitSnapshot()
			break
		}
	}
}

func (c *Client) writeOn(conn net.Conn, peer string, wire []byte, cmd Command) error {
	if len(cmd.Raw) == 0 {
		cmd.Raw = wire
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := conn.Write(wire)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		return err
	}
	c.txCount.Add(1)
	c.logCommand(core.DirTX, peer, cmd)
	return nil
}

func (c *Client) writeRaw(wire []byte, cmd Command) error {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("连接未建立或已断开", "Not connected"))
	}
	if err := c.writeOn(conn, peer, wire, cmd); err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	return nil
}

func (c *Client) resolvePong(err error) {
	c.waitMu.Lock()
	chs := c.pongChs
	c.pongChs = nil
	c.waitMu.Unlock()
	for _, ch := range chs {
		select {
		case ch <- err:
		default:
		}
	}
}

func (c *Client) failWaiters(err error) {
	c.waitMu.Lock()
	pchs := c.pongChs
	c.pongChs = nil
	rchs := c.reqWaiters
	c.reqWaiters = make(map[string]chan reqResult)
	c.waitMu.Unlock()
	for _, ch := range pchs {
		select {
		case ch <- err:
		default:
		}
	}
	for _, ch := range rchs {
		select {
		case ch <- reqResult{err: err}:
		default:
		}
	}
}

// Publish sends a PUB (or HPUB when headers are non-empty).
func (c *Client) Publish(subject, replyTo string, payload []byte, headers []Header) error {
	subject = strings.TrimSpace(subject)
	replyTo = strings.TrimSpace(replyTo)
	if subject == "" {
		return errors.New(core.Tr("发布主题不能为空", "Publish subject cannot be empty"))
	}
	if len(headers) > 0 {
		rawHdr := EncodeHeaderBlock(headers)
		wire := EncodeHPUB(subject, replyTo, rawHdr, payload)
		cmd := Command{
			Op:          OpHPUB,
			Subject:     subject,
			ReplyTo:     replyTo,
			HeaderBytes: len(rawHdr),
			TotalBytes:  len(rawHdr) + len(payload),
			NumBytes:    len(payload),
			Headers:     headers,
			RawHeader:   rawHdr,
			Payload:     payload,
			Raw:         wire,
		}
		return c.writeRaw(wire, cmd)
	}
	wire := EncodePUB(subject, replyTo, payload)
	cmd := Command{
		Op:         OpPUB,
		Subject:    subject,
		ReplyTo:    replyTo,
		NumBytes:   len(payload),
		TotalBytes: len(payload),
		Payload:    payload,
		Raw:        wire,
	}
	return c.writeRaw(wire, cmd)
}

// Request performs a NATS request-reply exchange using a temporary _INBOX.* subscription with UNSUB <sid> 1.
func (c *Client) Request(subject string, payload []byte, headers []Header, timeoutMs int) (ReceivedMessage, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return ReceivedMessage{}, errors.New(core.Tr("请求主题不能为空", "Request subject cannot be empty"))
	}
	if timeoutMs <= 0 {
		timeoutMs = c.GetConfig().RequestTimeoutMs
	}
	inbox := NewInbox()
	sid := fmt.Sprintf("r%d", c.nextSID.Add(1))
	ch := make(chan reqResult, 1)

	c.waitMu.Lock()
	c.reqWaiters[inbox] = ch
	c.waitMu.Unlock()

	subWire := EncodeSUB(inbox, "", sid)
	if err := c.writeRaw(subWire, Command{Op: OpSUB, Subject: inbox, SID: sid, Raw: subWire}); err != nil {
		c.waitMu.Lock()
		delete(c.reqWaiters, inbox)
		c.waitMu.Unlock()
		return ReceivedMessage{}, err
	}
	mm := 1
	unsubWire := EncodeUNSUB(sid, 1)
	if err := c.writeRaw(unsubWire, Command{Op: OpUNSUB, SID: sid, MaxMsgs: &mm, Raw: unsubWire}); err != nil {
		c.waitMu.Lock()
		delete(c.reqWaiters, inbox)
		c.waitMu.Unlock()
		return ReceivedMessage{}, err
	}

	if err := c.Publish(subject, inbox, payload, headers); err != nil {
		c.waitMu.Lock()
		delete(c.reqWaiters, inbox)
		c.waitMu.Unlock()
		_ = c.writeRaw(EncodeUNSUB(sid, 0), Command{Op: OpUNSUB, SID: sid})
		return ReceivedMessage{}, err
	}

	timer := time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case res := <-ch:
		return res.msg, res.err
	case <-timer.C:
		c.waitMu.Lock()
		delete(c.reqWaiters, inbox)
		c.waitMu.Unlock()
		_ = c.writeRaw(EncodeUNSUB(sid, 0), Command{Op: OpUNSUB, SID: sid})
		return ReceivedMessage{}, fmt.Errorf(core.Tr("请求超时 (%dms)，未收到 %s 应答", "Request timed out (%dms) waiting on %s"), timeoutMs, inbox)
	}
}

// Subscribe creates a subscription and optionally registers an immediate UNSUB <sid> <maxMsgs>.
func (c *Client) Subscribe(subject, queue, sid string, maxMsgs int) (ClientSub, error) {
	subject = strings.TrimSpace(subject)
	queue = strings.TrimSpace(queue)
	sid = strings.TrimSpace(sid)
	if err := ValidateSubject(subject, true); err != nil {
		return ClientSub{}, err
	}
	if sid == "" {
		sid = strconv.FormatUint(c.nextSID.Add(1), 10)
	}
	subWire := EncodeSUB(subject, queue, sid)
	if err := c.writeRaw(subWire, Command{Op: OpSUB, Subject: subject, Queue: queue, SID: sid, Raw: subWire}); err != nil {
		return ClientSub{}, err
	}
	if maxMsgs > 0 {
		mm := maxMsgs
		uWire := EncodeUNSUB(sid, maxMsgs)
		if err := c.writeRaw(uWire, Command{Op: OpUNSUB, SID: sid, MaxMsgs: &mm, Raw: uWire}); err != nil {
			return ClientSub{}, err
		}
	}
	sub := ClientSub{SID: sid, Subject: subject, Queue: queue, MaxMsgs: maxMsgs}
	c.mu.Lock()
	if _, exists := c.subs[sid]; !exists {
		c.subOrder = append(c.subOrder, sid)
	}
	c.subs[sid] = &sub
	c.mu.Unlock()
	c.emitSnapshot()
	return sub, nil
}

// Unsubscribe removes a subscription immediately or sets maxMsgs auto-unsubscribe.
func (c *Client) Unsubscribe(sid string, maxMsgs int) error {
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return errors.New(core.Tr("SID 不能为空", "SID cannot be empty"))
	}
	var mm *int
	if maxMsgs > 0 {
		v := maxMsgs
		mm = &v
	}
	wire := EncodeUNSUB(sid, maxMsgs)
	if err := c.writeRaw(wire, Command{Op: OpUNSUB, SID: sid, MaxMsgs: mm, Raw: wire}); err != nil {
		return err
	}
	c.mu.Lock()
	if maxMsgs <= 0 {
		delete(c.subs, sid)
		c.removeSubOrderLocked(sid)
	} else if sub, ok := c.subs[sid]; ok {
		if sub.Received >= uint64(maxMsgs) {
			delete(c.subs, sid)
			c.removeSubOrderLocked(sid)
		} else {
			sub.MaxMsgs = maxMsgs
		}
	}
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

// Ping sends PING and waits for PONG, returning round-trip latency in milliseconds.
func (c *Client) Ping() (int64, error) {
	ch := make(chan error, 1)
	c.waitMu.Lock()
	c.pongChs = append(c.pongChs, ch)
	c.waitMu.Unlock()

	start := time.Now()
	wire := EncodePING()
	if err := c.writeRaw(wire, Command{Op: OpPING, Raw: wire}); err != nil {
		return 0, err
	}
	c.pingTX.Add(1)
	timeout := time.Duration(c.GetConfig().RequestTimeoutMs) * time.Millisecond
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-ch:
		if err != nil {
			return 0, err
		}
		return time.Since(start).Milliseconds(), nil
	case <-timer.C:
		return 0, errors.New(core.Tr("等待 PONG 超时", "Timed out waiting for PONG"))
	}
}

// SendRaw writes a raw NATS protocol command string (converting literal "\r\n" escapes if needed).
func (c *Client) SendRaw(raw string, appendCRLF bool) error {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\n", "\r\n")
	if appendCRLF && !strings.HasSuffix(normalized, "\r\n") {
		normalized += "\r\n"
	}
	data := []byte(normalized)
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("连接未建立或已断开", "Not connected"))
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := conn.Write(data)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	c.txCount.Add(1)
	// Parse best-effort for structured Fields; fall back cleanly on arbitrary raw frames.
	if cmd, perr := ReadCommand(bufio.NewReader(strings.NewReader(normalized)), DefaultMaxControlLine, DefaultMaxPayload); perr == nil {
		c.logCommand(core.DirTX, peer, cmd)
	} else {
		c.logRawError(core.DirTX, peer, "RAW", core.Tr("发送原始 NATS 帧", "Sent raw NATS frame"), data, core.Tr("原始自定义帧", "Custom raw frame"))
	}
	return nil
}

// ClearMessages empties the client's received message buffer.
func (c *Client) ClearMessages() {
	c.mu.Lock()
	c.messages = nil
	c.mu.Unlock()
	c.emitSnapshot()
}
