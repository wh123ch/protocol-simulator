package stomp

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
)

// ClientStatus exposes live connection & session status to the client UI.
type ClientStatus struct {
	State             string `json:"state"`
	Connected         bool   `json:"connected"`
	Peer              string `json:"peer"`
	LocalAddr         string `json:"localAddr"`
	NegotiatedVersion string `json:"negotiatedVersion"`
	SessionID         string `json:"sessionId"`
	ServerInfo        string `json:"serverInfo"`
	HeartbeatSendMs   int    `json:"heartbeatSendMs"`
	HeartbeatRecvMs   int    `json:"heartbeatRecvMs"`
	LastError         string `json:"lastError"`
	TXCount           uint64 `json:"txCount"`
	RXCount           uint64 `json:"rxCount"`
	ErrCount          uint64 `json:"errCount"`
	HeartbeatsTX      uint64 `json:"heartbeatsTx"`
	HeartbeatsRX      uint64 `json:"heartbeatsRx"`
	ReconnectAttempts uint64 `json:"reconnectAttempts"`
}

// ClientSub describes an active client subscription.
type ClientSub struct {
	ID          string `json:"id"`
	Destination string `json:"destination"`
	AckMode     string `json:"ackMode"`
}

// ReceivedMessage is a JSON-safe received STOMP MESSAGE record (zero raw []byte).
type ReceivedMessage struct {
	Time          string   `json:"time"`
	Subscription  string   `json:"subscription"`
	MessageID     string   `json:"messageId"`
	Destination   string   `json:"destination"`
	AckID         string   `json:"ackId,omitempty"`
	ContentType   string   `json:"contentType,omitempty"`
	ContentLength int      `json:"contentLength"`
	IsBinary      bool     `json:"isBinary"`
	Body          string   `json:"body"`
	BodyHex       string   `json:"bodyHex,omitempty"`
	Headers       []Header `json:"headers,omitempty"`
	AckStatus     string   `json:"ackStatus"` // "auto" | "pending" | "acked" | "nacked"
}

const maxReceivedClientMsgs = 200

// Client is a pure-Go STOMP 1.0 / 1.1 / 1.2 client with persistent background readLoop
// (instant idle disconnect detection), heartbeats, receipt waiters, and auto-reconnect.
type Client struct {
	host core.Host

	mu                sync.RWMutex
	cfg               ClientConfig
	running           bool
	suppressReconnect bool
	conn              net.Conn
	peer              string
	localAddr         string
	state             string
	negotiatedVer     string
	sessionID         string
	serverInfo        string
	hbC2SMs           int
	hbS2CMs           int
	lastError         string
	subs              map[string]ClientSub
	subOrder          []string
	txns              []string
	messages          []ReceivedMessage
	stopCh            chan struct{}
	reconnectCh       chan bool
	connDone          chan struct{}
	wg                sync.WaitGroup

	writeMu sync.Mutex
	lastTx  atomic.Int64
	lastRx  atomic.Int64

	receiptMu sync.Mutex
	receipts  map[string]chan Frame

	nextSubSeq     atomic.Uint64
	nextTxSeq      atomic.Uint64
	nextReceiptSeq atomic.Uint64

	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	heartbeatsTX      atomic.Uint64
	heartbeatsRX      atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient constructs a stopped STOMP client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:     host,
		cfg:      DefaultClientConfig(),
		state:    core.ConnStateStopped,
		subs:     make(map[string]ClientSub),
		receipts: make(map[string]chan Frame),
	}
}

// GetConfig returns a copy of the client configuration.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// Status returns a snapshot of live client status.
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:             c.state,
		Connected:         c.conn != nil,
		Peer:              c.peer,
		LocalAddr:         c.localAddr,
		NegotiatedVersion: c.negotiatedVer,
		SessionID:         c.sessionID,
		ServerInfo:        c.serverInfo,
		HeartbeatSendMs:   c.hbC2SMs,
		HeartbeatRecvMs:   c.hbS2CMs,
		LastError:         c.lastError,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		HeartbeatsTX:      c.heartbeatsTX.Load(),
		HeartbeatsRX:      c.heartbeatsRX.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

// ListSubs returns active subscriptions in creation order.
func (c *Client) ListSubs() []ClientSub {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ClientSub, 0, len(c.subOrder))
	for _, id := range c.subOrder {
		if sub, ok := c.subs[id]; ok {
			out = append(out, sub)
		}
	}
	return out
}

// ListTxns returns active transaction IDs.
func (c *Client) ListTxns() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.txns...)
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
		"txns":     c.ListTxns(),
		"messages": c.ListMessages(),
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("stomp:client", c.SnapshotMap())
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
		fields = []core.FieldDetail{{Name: "STOMP.Frame", Raw: fc, Value: summary}}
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

type connectResult struct {
	conn       net.Conn
	br         *bufio.Reader
	ver        string
	sessionID  string
	serverInfo string
	c2sMs      int
	s2cMs      int
}

// Start dials TCP, completes CONNECT/STOMP handshake, and starts background read/heartbeat/reconnect loops.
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

	res, err := c.dialAndHandshake(cfg)
	if err != nil {
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 STOMP 服务端失败: %v", "STOMP connect failed: %v"), err), addr, true)
		c.emitSnapshot()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	connDone := make(chan struct{})
	now := time.Now().UnixMilli()
	c.lastTx.Store(now)
	c.lastRx.Store(now)

	peer := res.conn.RemoteAddr().String()
	c.mu.Lock()
	c.conn = res.conn
	c.peer = peer
	c.localAddr = res.conn.LocalAddr().String()
	c.negotiatedVer = res.ver
	c.sessionID = res.sessionID
	c.serverInfo = res.serverInfo
	c.hbC2SMs = res.c2sMs
	c.hbS2CMs = res.s2cMs
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.connDone = connDone
	c.wg.Add(2)
	go c.readLoop(res.conn, res.br, res.ver, stopCh, connDone)
	go c.reconnectLoop(stopCh, rch)
	if res.c2sMs > 0 {
		c.wg.Add(1)
		go c.heartbeatLoop(res.conn, stopCh, connDone, res.c2sMs)
	}
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 STOMP 服务端 %s（版本=%s，session=%s）", "Connected to STOMP server %s (version=%s, session=%s)"), peer, res.ver, res.sessionID), peer, false)
	c.emitSnapshot()
	return nil
}

// Stop sends DISCONNECT (best-effort) and shuts down all goroutines promptly.
func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	connDone := c.connDone
	conn := c.conn
	peer := c.peer
	ver := c.negotiatedVer
	c.conn = nil
	c.stopCh = nil
	c.connDone = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.txns = nil
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if connDone != nil {
		select {
		case <-connDone:
		default:
			close(connDone)
		}
	}
	c.failAllReceipts()
	if conn != nil {
		disc := Frame{Command: CmdDISCONNECT}
		if raw, err := disc.Encode(ver, false); err == nil {
			_ = conn.SetWriteDeadline(time.Now().Add(400 * time.Millisecond))
			_, _ = conn.Write(raw)
		}
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("STOMP 客户端已停止", "STOMP client stopped"), peer, false)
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
	connDone := c.connDone
	c.conn = nil
	c.connDone = nil
	c.suppressReconnect = false
	c.state = core.ConnStateReconnecting
	c.txns = nil
	rch := c.reconnectCh
	c.mu.Unlock()

	if connDone != nil {
		select {
		case <-connDone:
		default:
			close(connDone)
		}
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.failAllReceipts()
	c.emitSnapshot()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) dialAndHandshake(cfg ClientConfig) (connectResult, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialTimeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	reqTimeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond

	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return connectResult{}, err
	}
	peer := conn.RemoteAddr().String()
	br := bufio.NewReaderSize(conn, 16384)

	cmd := CmdCONNECT
	if cfg.UseStompCmd {
		cmd = CmdSTOMP
	}
	cf := Frame{
		Command: cmd,
		Headers: []Header{
			{Key: "accept-version", Value: cfg.AcceptVersion},
			{Key: "host", Value: cfg.VirtualHost},
			{Key: "heart-beat", Value: fmt.Sprintf("%d,%d", cfg.HeartbeatSendMs, cfg.HeartbeatRecvMs)},
		},
	}
	if cfg.Login != "" {
		cf.Add("login", cfg.Login)
	}
	if cfg.Passcode != "" {
		cf.Add("passcode", cfg.Passcode)
	}
	raw, err := cf.Encode(Version12, false)
	if err != nil {
		_ = conn.Close()
		return connectResult{}, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(reqTimeout))
	if _, err := conn.Write(raw); err != nil {
		_ = conn.Close()
		return connectResult{}, err
	}
	c.txCount.Add(1)
	sum, fc, rhex, fields, _ := DescribeFrame(cf, raw, Version12)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)

	_ = conn.SetReadDeadline(time.Now().Add(reqTimeout))
	var resp Frame
	var respRaw []byte
	for {
		resp, respRaw, err = ReadFrame(br, Version12, ReadLimits{})
		if err != nil {
			_ = conn.Close()
			return connectResult{}, fmt.Errorf(core.Tr("读取 CONNECTED 失败: %w", "Failed reading CONNECTED: %w"), err)
		}
		if !resp.IsHeartbeat {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})

	c.rxCount.Add(1)
	rsum, rfc, rrhex, rfields, isErr := DescribeFrame(resp, respRaw, resp.GetOrEmpty("version"))
	if isErr {
		c.errCount.Add(1)
	}
	c.logFrame(core.DirRX, peer, rfc, rsum, rrhex, rfields, isErr)

	if resp.Command == CmdERROR {
		_ = conn.Close()
		msg := resp.GetOrEmpty("message")
		if len(resp.Body) > 0 {
			msg = msg + ": " + string(resp.Body)
		}
		return connectResult{}, fmt.Errorf(core.Tr("服务端拒绝连接 (ERROR): %s", "Server rejected connection (ERROR): %s"), msg)
	}
	if resp.Command != CmdCONNECTED {
		_ = conn.Close()
		return connectResult{}, fmt.Errorf(core.Tr("期望 CONNECTED，收到 %s", "Expected CONNECTED, got %s"), resp.Command)
	}

	ver := resp.GetOrEmpty("version")
	if ver == "" {
		ver = Version10
	}
	sx, sy, _ := ParseHeartbeat(resp.GetOrEmpty("heart-beat"))
	c2sMs, s2cMs := NegotiateHeartbeat(cfg.HeartbeatSendMs, cfg.HeartbeatRecvMs, sx, sy)

	return connectResult{
		conn:       conn,
		br:         br,
		ver:        ver,
		sessionID:  resp.GetOrEmpty("session"),
		serverInfo: resp.GetOrEmpty("server"),
		c2sMs:      c2sMs,
		s2cMs:      s2cMs,
	}, nil
}

func (c *Client) readLoop(conn net.Conn, br *bufio.Reader, ver string, stopCh, connDone chan struct{}) {
	defer c.wg.Done()
	limits := ReadLimits{}
	for {
		f, raw, err := ReadFrame(br, ver, limits)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			var ferr *FrameError
			if errors.As(err, &ferr) {
				c.mu.RLock()
				peer := c.peer
				c.mu.RUnlock()
				c.errCount.Add(1)
				sum, fc, rhex, fields, _ := DescribeRawError("FRAME_ERR", fmt.Sprintf(core.Tr("接收帧错误: %s", "Receive frame error: %s"), ferr.Message), ferr.Raw, ferr.Message)
				c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
			}
			c.markDisconnected(conn, err)
			return
		}

		c.lastRx.Store(time.Now().UnixMilli())
		c.rxCount.Add(1)
		c.mu.RLock()
		peer := c.peer
		c.mu.RUnlock()

		sum, fc, rhex, fields, isErr := DescribeFrame(f, raw, ver)
		if isErr {
			c.errCount.Add(1)
		}
		if f.IsHeartbeat {
			c.heartbeatsRX.Add(1)
			c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, false)
			continue
		}
		c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)

		switch f.Command {
		case CmdMESSAGE:
			c.recordIncomingMessage(f)
			c.emitSnapshot()
		case CmdRECEIPT:
			if rid := f.GetOrEmpty("receipt-id"); rid != "" {
				c.deliverReceipt(rid, f)
			}
		case CmdERROR:
			if rid := f.GetOrEmpty("receipt-id"); rid != "" {
				c.deliverReceipt(rid, f)
			}
			msg := f.GetOrEmpty("message")
			if len(f.Body) > 0 {
				msg = msg + ": " + string(f.Body)
			}
			c.mu.Lock()
			c.lastError = "ERROR: " + msg
			c.mu.Unlock()
			c.emitSnapshot()
		}
	}
}

func (c *Client) heartbeatLoop(conn net.Conn, stopCh, connDone chan struct{}, c2sMs int) {
	defer c.wg.Done()
	tickMs := c2sMs / 2
	if tickMs < 20 {
		tickMs = 20
	}
	if tickMs > 500 {
		tickMs = 500
	}
	ticker := time.NewTicker(time.Duration(tickMs) * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-connDone:
			return
		case <-ticker.C:
			if time.Now().UnixMilli()-c.lastTx.Load() >= int64(c2sMs) {
				if err := c.sendHeartbeatOn(conn); err != nil {
					return
				}
			}
		}
	}
}

func (c *Client) recordIncomingMessage(f Frame) {
	text, isBin, bhex := FormatBodyForUI(f.Body)
	subID := f.GetOrEmpty("subscription")
	ackID := f.GetOrEmpty("ack")
	msgID := f.GetOrEmpty("message-id")

	c.mu.Lock()
	defer c.mu.Unlock()
	ackStatus := "auto"
	if sub, ok := c.subs[subID]; ok && sub.AckMode != AckAuto {
		ackStatus = "pending"
		if ackID == "" {
			ackID = msgID // STOMP 1.0/1.1 fallback
		}
	} else if ackID != "" {
		ackStatus = "pending"
	}

	rm := ReceivedMessage{
		Time:          time.Now().Format("15:04:05.000"),
		Subscription:  subID,
		MessageID:     msgID,
		Destination:   f.GetOrEmpty("destination"),
		AckID:         ackID,
		ContentType:   f.GetOrEmpty("content-type"),
		ContentLength: len(f.Body),
		IsBinary:      isBin,
		Body:          text,
		BodyHex:       bhex,
		Headers:       append([]Header(nil), f.Headers...),
		AckStatus:     ackStatus,
	}
	c.messages = append([]ReceivedMessage{rm}, c.messages...)
	if len(c.messages) > maxReceivedClientMsgs {
		c.messages = c.messages[:maxReceivedClientMsgs]
	}
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	connDone := c.connDone
	peer := c.peer
	autoRec := c.cfg.AutoReconnect && !c.suppressReconnect
	c.conn = nil
	c.connDone = nil
	c.lastError = err.Error()
	c.txns = nil
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	if connDone != nil {
		select {
		case <-connDone:
		default:
			close(connDone)
		}
	}
	_ = old.Close()
	c.failAllReceipts()
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 STOMP 服务端连接已断开: %v", "Disconnected from STOMP server: %v"), err), peer, true)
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
			res, err := c.dialAndHandshake(cfg)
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
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("STOMP 重连失败: %v", "STOMP reconnect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect || suppressed {
					break
				}
				continue
			}

			connDone := make(chan struct{})
			now := time.Now().UnixMilli()
			c.lastTx.Store(now)
			c.lastRx.Store(now)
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
			c.negotiatedVer = res.ver
			c.sessionID = res.sessionID
			c.serverInfo = res.serverInfo
			c.hbC2SMs = res.c2sMs
			c.hbS2CMs = res.s2cMs
			c.connDone = connDone
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(res.conn, res.br, res.ver, stopCh, connDone)
			if res.c2sMs > 0 {
				c.wg.Add(1)
				go c.heartbeatLoop(res.conn, stopCh, connDone, res.c2sMs)
			}
			subsToRestore := make([]ClientSub, 0, len(c.subs))
			if cfg.ResubscribeOnReconnect {
				for _, id := range c.subOrder {
					if sub, ok := c.subs[id]; ok {
						subsToRestore = append(subsToRestore, sub)
					}
				}
			} else {
				c.subs = make(map[string]ClientSub)
				c.subOrder = nil
			}
			c.mu.Unlock()

			for _, sub := range subsToRestore {
				sf := Frame{
					Command: CmdSUBSCRIBE,
					Headers: []Header{
						{Key: "id", Value: sub.ID},
						{Key: "destination", Value: sub.Destination},
						{Key: "ack", Value: sub.AckMode},
					},
				}
				_ = c.sendFrame(sf, false)
			}
			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("STOMP 已自动重连至 %s（版本=%s）", "STOMP reconnected to %s (version=%s)"), peer, res.ver), peer, false)
			c.emitSnapshot()
			break
		}
	}
}

func (c *Client) registerReceipt(id string) chan Frame {
	ch := make(chan Frame, 1)
	c.receiptMu.Lock()
	c.receipts[id] = ch
	c.receiptMu.Unlock()
	return ch
}

func (c *Client) removeReceipt(id string) {
	c.receiptMu.Lock()
	delete(c.receipts, id)
	c.receiptMu.Unlock()
}

func (c *Client) deliverReceipt(id string, f Frame) {
	c.receiptMu.Lock()
	ch, ok := c.receipts[id]
	if ok {
		delete(c.receipts, id)
	}
	c.receiptMu.Unlock()
	if ok {
		ch <- f
	}
}

func (c *Client) failAllReceipts() {
	c.receiptMu.Lock()
	for id, ch := range c.receipts {
		close(ch)
		delete(c.receipts, id)
	}
	c.receiptMu.Unlock()
}

func (c *Client) sendFrame(f Frame, waitReceipt bool) error {
	_, err := c.sendFrameWithReceipt(f, waitReceipt, "")
	return err
}

func (c *Client) sendFrameWithReceipt(f Frame, waitReceipt bool, receiptID string) (Frame, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	ver := c.negotiatedVer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return Frame{}, errors.New(core.Tr("STOMP 连接未建立或已断开", "STOMP connection not established or disconnected"))
	}

	var rch chan Frame
	if waitReceipt {
		if receiptID == "" {
			receiptID = fmt.Sprintf("rcpt-%d", c.nextReceiptSeq.Add(1))
		}
		f.Set("receipt", receiptID)
		rch = c.registerReceipt(receiptID)
		defer c.removeReceipt(receiptID)
	}

	raw, err := f.Encode(ver, true)
	if err != nil {
		return Frame{}, err
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, werr := conn.Write(raw)
	if werr == nil {
		c.lastTx.Store(time.Now().UnixMilli())
	}
	c.writeMu.Unlock()
	if werr != nil {
		c.markDisconnected(conn, werr)
		return Frame{}, werr
	}

	c.txCount.Add(1)
	sum, fc, rhex, fields, _ := DescribeFrame(f, raw, ver)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)

	if !waitReceipt {
		return Frame{}, nil
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rf, ok := <-rch:
		if !ok {
			return Frame{}, errors.New(core.Tr("等待 RECEIPT 期间连接断开", "Connection closed while waiting for RECEIPT"))
		}
		if rf.Command == CmdERROR {
			return rf, fmt.Errorf("ERROR: %s %s", rf.GetOrEmpty("message"), string(rf.Body))
		}
		return rf, nil
	case <-timer.C:
		return Frame{}, fmt.Errorf(core.Tr("等待 RECEIPT (%s) 超时", "Timed out waiting for RECEIPT (%s)"), receiptID)
	}
}

func (c *Client) sendHeartbeatOn(conn net.Conn) error {
	raw := []byte("\n")
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, werr := conn.Write(raw)
	if werr == nil {
		c.lastTx.Store(time.Now().UnixMilli())
	}
	c.writeMu.Unlock()
	if werr != nil {
		c.markDisconnected(conn, werr)
		return werr
	}
	c.mu.RLock()
	peer := c.peer
	ver := c.negotiatedVer
	c.mu.RUnlock()
	c.heartbeatsTX.Add(1)
	c.txCount.Add(1)
	sum, fc, rhex, fields, _ := DescribeFrame(Frame{IsHeartbeat: true, EOL: "\n"}, raw, ver)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)
	return nil
}

// --- Client High-Level Operations ---

// SendHeartbeat transmits a single bare LF heartbeat frame.
func (c *Client) SendHeartbeat() error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("STOMP 连接未建立", "STOMP connection not established"))
	}
	return c.sendHeartbeatOn(conn)
}

// Subscribe registers a subscription to destination.
func (c *Client) Subscribe(id, dest, ackMode string, waitReceipt bool) (ClientSub, error) {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return ClientSub{}, errors.New(core.Tr("订阅目标不能为空", "Destination cannot be empty"))
	}
	if strings.TrimSpace(id) == "" {
		id = fmt.Sprintf("sub-%d", c.nextSubSeq.Add(1))
	}
	ackMode = strings.TrimSpace(ackMode)
	if ackMode == "" {
		ackMode = AckAuto
	}
	f := Frame{
		Command: CmdSUBSCRIBE,
		Headers: []Header{
			{Key: "id", Value: id},
			{Key: "destination", Value: dest},
			{Key: "ack", Value: ackMode},
		},
	}
	if _, err := c.sendFrameWithReceipt(f, waitReceipt, ""); err != nil {
		return ClientSub{}, err
	}
	sub := ClientSub{ID: id, Destination: dest, AckMode: ackMode}
	c.mu.Lock()
	if _, exists := c.subs[id]; !exists {
		c.subOrder = append(c.subOrder, id)
	}
	c.subs[id] = sub
	c.mu.Unlock()
	c.emitSnapshot()
	return sub, nil
}

// Unsubscribe cancels a subscription by ID.
func (c *Client) Unsubscribe(id string, waitReceipt bool) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New(core.Tr("订阅 ID 不能为空", "Subscription id cannot be empty"))
	}
	f := Frame{
		Command: CmdUNSUBSCRIBE,
		Headers: []Header{{Key: "id", Value: id}},
	}
	if _, err := c.sendFrameWithReceipt(f, waitReceipt, ""); err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.subs, id)
	next := make([]string, 0, len(c.subOrder))
	for _, s := range c.subOrder {
		if s != id {
			next = append(next, s)
		}
	}
	c.subOrder = next
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

// Send publishes a message to destination.
func (c *Client) Send(dest string, body []byte, contentType, txID, receiptID string, extraHeaders []Header, includeCL, waitReceipt bool) error {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return errors.New(core.Tr("目标地址不能为空", "Destination cannot be empty"))
	}
	f := Frame{
		Command: CmdSEND,
		Headers: []Header{{Key: "destination", Value: dest}},
		Body:    body,
	}
	if contentType != "" {
		f.Add("content-type", contentType)
	}
	if txID != "" {
		f.Add("transaction", txID)
	}
	if receiptID != "" && !waitReceipt {
		f.Add("receipt", receiptID)
	}
	for _, h := range extraHeaders {
		if h.Key != "" {
			f.Add(h.Key, h.Value)
		}
	}
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	ver := c.negotiatedVer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("STOMP 连接未建立或已断开", "STOMP connection not established or disconnected"))
	}
	if waitReceipt {
		_, err := c.sendFrameWithReceipt(f, true, receiptID)
		return err
	}
	raw, err := f.Encode(ver, includeCL)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, werr := conn.Write(raw)
	if werr == nil {
		c.lastTx.Store(time.Now().UnixMilli())
	}
	c.writeMu.Unlock()
	if werr != nil {
		c.markDisconnected(conn, werr)
		return werr
	}
	c.txCount.Add(1)
	sum, fc, rhex, fields, _ := DescribeFrame(f, raw, ver)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)
	return nil
}

// Ack acknowledges a received message.
func (c *Client) Ack(ackID, txID string, waitReceipt bool) error {
	return c.sendAckOrNack(CmdACK, ackID, txID, waitReceipt)
}

// Nack negatively acknowledges a received message.
func (c *Client) Nack(ackID, txID string, waitReceipt bool) error {
	return c.sendAckOrNack(CmdNACK, ackID, txID, waitReceipt)
}

func (c *Client) sendAckOrNack(cmd, ackID, txID string, waitReceipt bool) error {
	ackID = strings.TrimSpace(ackID)
	if ackID == "" {
		return errors.New(core.Tr("ACK/NACK ID 不能为空", "ACK/NACK id cannot be empty"))
	}
	c.mu.RLock()
	ver := c.negotiatedVer
	c.mu.RUnlock()
	headerKey := "id"
	if ver == Version10 || ver == Version11 {
		headerKey = "message-id"
	}
	f := Frame{
		Command: cmd,
		Headers: []Header{{Key: headerKey, Value: ackID}},
	}
	if txID != "" {
		f.Add("transaction", txID)
	}
	if _, err := c.sendFrameWithReceipt(f, waitReceipt, ""); err != nil {
		return err
	}
	if txID == "" {
		c.mu.Lock()
		nextStatus := "acked"
		if cmd == CmdNACK {
			nextStatus = "nacked"
		}
		for i := range c.messages {
			if c.messages[i].AckID == ackID || c.messages[i].MessageID == ackID {
				c.messages[i].AckStatus = nextStatus
				break
			}
		}
		c.mu.Unlock()
		c.emitSnapshot()
	}
	return nil
}

// Begin starts a transaction.
func (c *Client) Begin(txID string, waitReceipt bool) (string, error) {
	txID = strings.TrimSpace(txID)
	if txID == "" {
		txID = fmt.Sprintf("tx-%d", c.nextTxSeq.Add(1))
	}
	f := Frame{Command: CmdBEGIN, Headers: []Header{{Key: "transaction", Value: txID}}}
	if _, err := c.sendFrameWithReceipt(f, waitReceipt, ""); err != nil {
		return "", err
	}
	c.mu.Lock()
	c.txns = append(c.txns, txID)
	c.mu.Unlock()
	c.emitSnapshot()
	return txID, nil
}

// Commit commits an active transaction.
func (c *Client) Commit(txID string, waitReceipt bool) error {
	return c.finishTxn(CmdCOMMIT, txID, waitReceipt)
}

// Abort rolls back an active transaction.
func (c *Client) Abort(txID string, waitReceipt bool) error {
	return c.finishTxn(CmdABORT, txID, waitReceipt)
}

func (c *Client) finishTxn(cmd, txID string, waitReceipt bool) error {
	txID = strings.TrimSpace(txID)
	if txID == "" {
		return errors.New(core.Tr("事务 ID 不能为空", "Transaction id cannot be empty"))
	}
	f := Frame{Command: cmd, Headers: []Header{{Key: "transaction", Value: txID}}}
	if _, err := c.sendFrameWithReceipt(f, waitReceipt, ""); err != nil {
		return err
	}
	c.mu.Lock()
	next := make([]string, 0, len(c.txns))
	for _, t := range c.txns {
		if t != txID {
			next = append(next, t)
		}
	}
	c.txns = next
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

// Disconnect gracefully sends DISCONNECT with a receipt header, waits briefly for RECEIPT, and closes.
func (c *Client) Disconnect(waitReceipt bool) error {
	c.mu.Lock()
	c.suppressReconnect = true
	c.mu.Unlock()
	f := Frame{Command: CmdDISCONNECT}
	_, err := c.sendFrameWithReceipt(f, waitReceipt, "")
	c.mu.Lock()
	conn := c.conn
	connDone := c.connDone
	c.conn = nil
	c.connDone = nil
	c.state = core.ConnStateDisconnected
	c.txns = nil
	c.mu.Unlock()
	if connDone != nil {
		select {
		case <-connDone:
		default:
			close(connDone)
		}
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.emitSnapshot()
	return err
}

// SendRaw writes arbitrary raw STOMP text to the active socket (optionally appending NUL).
func (c *Client) SendRaw(rawText string, appendNull bool) error {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	ver := c.negotiatedVer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("STOMP 连接未建立", "STOMP connection not established"))
	}
	data := []byte(rawText)
	if appendNull && (len(data) == 0 || data[len(data)-1] != 0x00) {
		data = append(data, 0x00)
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, werr := conn.Write(data)
	if werr == nil {
		c.lastTx.Store(time.Now().UnixMilli())
	}
	c.writeMu.Unlock()
	if werr != nil {
		c.markDisconnected(conn, werr)
		return werr
	}
	c.txCount.Add(1)
	sum, fc, rhex, fields, isErr := DescribeRawError("RAW", fmt.Sprintf(core.Tr("发送原始 STOMP 帧 (%dB)", "Sent raw STOMP frame (%dB)"), len(data)), data, core.Tr("自定义原始帧发送（已对 passcode 脱敏）", "Custom raw STOMP frame (passcode redacted)"))
	_ = ver
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, !isErr)
	return nil
}

// ClearMessages clears received client message history.
func (c *Client) ClearMessages() {
	c.mu.Lock()
	c.messages = nil
	c.mu.Unlock()
	c.emitSnapshot()
}
