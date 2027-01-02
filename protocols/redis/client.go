package redis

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

const maxClientPubSubEvents = 200

// PubSubEvent records a live push message or subscription confirmation received by the client.
type PubSubEvent struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"` // message | pmessage | subscribe | unsubscribe | psubscribe | punsubscribe
	Pattern string `json:"pattern,omitempty"`
	Channel string `json:"channel"`
	Payload string `json:"payload"`
	Count   int64  `json:"count,omitempty"`
	RESPVer int    `json:"respVer"`
}

// ClientStatus exposes live connection & Redis session metadata to the client UI.
type ClientStatus struct {
	State             string   `json:"state"`
	Connected         bool     `json:"connected"`
	Peer              string   `json:"peer"`
	LocalAddr         string   `json:"localAddr"`
	RespVersion       int      `json:"respVersion"`
	DB                int      `json:"db"`
	ClientID          int64    `json:"clientId"`
	ClientName        string   `json:"clientName"`
	ServerVersion     string   `json:"serverVersion"`
	Authenticated     bool     `json:"authenticated"`
	Subscriptions     []string `json:"subscriptions"`
	Patterns          []string `json:"patterns"`
	PubSubCount       int      `json:"pubsubCount"`
	LastError         string   `json:"lastError"`
	TXCount           uint64   `json:"txCount"`
	RXCount           uint64   `json:"rxCount"`
	ErrCount          uint64   `json:"errCount"`
	ReconnectAttempts uint64   `json:"reconnectAttempts"`
}

type respWaitEvent struct {
	val Value
	err error
}

type pendingRedisReq struct {
	cmdHint string
	isSub   bool // true for SUBSCRIBE/UNSUBSCRIBE/PSUBSCRIBE/PUNSUBSCRIBE confirmation frames
	expect  int
	got     []Value
	ch      chan respWaitEvent
}

// Client is a plain-TCP RESP2/RESP3 Redis client simulator with persistent background
// reading (Pub/Sub push fanout + instant idle disconnect detection) and auto-reconnect.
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
	respVer           int
	db                int
	clientID          int64
	clientName        string
	serverVersion     string
	authenticated     bool
	subscriptions     map[string]struct{}
	patterns          map[string]struct{}
	pubsubEvents      []PubSubEvent
	stopCh            chan struct{}
	reconnectCh       chan bool
	wg                sync.WaitGroup
	writeMu           sync.Mutex
	respMu            sync.Mutex
	pendingQueue      []*pendingRedisReq
	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient constructs a stopped Redis client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:          host,
		cfg:           DefaultClientConfig(),
		state:         core.ConnStateStopped,
		respVer:       2,
		subscriptions: make(map[string]struct{}),
		patterns:      make(map[string]struct{}),
	}
}

// GetConfig returns a copy of the active client config.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// Status returns current live client status.
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	subs := make([]string, 0, len(c.subscriptions))
	for ch := range c.subscriptions {
		subs = append(subs, ch)
	}
	pats := make([]string, 0, len(c.patterns))
	for p := range c.patterns {
		pats = append(pats, p)
	}
	return ClientStatus{
		State:             c.state,
		Connected:         c.conn != nil,
		Peer:              c.peer,
		LocalAddr:         c.localAddr,
		RespVersion:       c.respVer,
		DB:                c.db,
		ClientID:          c.clientID,
		ClientName:        c.clientName,
		ServerVersion:     c.serverVersion,
		Authenticated:     c.authenticated,
		Subscriptions:     subs,
		Patterns:          pats,
		PubSubCount:       len(c.pubsubEvents),
		LastError:         c.lastError,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

// SnapshotMap builds a JSON-safe client snapshot (zero []byte).
func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	events := make([]PubSubEvent, len(c.pubsubEvents))
	copy(events, c.pubsubEvents)
	c.mu.RUnlock()
	return map[string]any{
		"config":       c.GetConfig(),
		"status":       c.Status(),
		"pubsubEvents": events,
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("redis:client", c.SnapshotMap())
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
	if s := c.host; s != nil {
		if len(fields) == 0 {
			fields = []core.FieldDetail{{Name: "RESP.Frame", Raw: fc, Value: summary}}
		}
		s.Log(core.FrameLog{
			Direction: dir,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			RawHex:    rawHex,
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

// Start connects to the Redis server, negotiates HELLO/AUTH/SELECT if enabled,
// and launches background readLoop (Pub/Sub + idle disconnect detection) and reconnectLoop.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	hs, err := c.dialAndHandshake(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 Redis 服务端失败: %v", "Redis connect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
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
	c.respVer = hs.respVer
	c.db = hs.db
	c.clientID = hs.clientID
	c.clientName = cfg.ClientName
	c.serverVersion = hs.serverVer
	c.authenticated = hs.authed
	c.subscriptions = make(map[string]struct{})
	c.patterns = make(map[string]struct{})
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(hs.conn, hs.br, cfg.MaxBulkLen, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 Redis 服务端 %s（RESP%d，DB%d）", "Connected to Redis server %s (RESP%d, DB%d)"), peer, hs.respVer, hs.db), peer, false)
	c.emitSnapshot()
	return nil
}

// Stop sends QUIT best-effort, terminates background loops, and emits SYS STOP.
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
	clear(c.subscriptions)
	clear(c.patterns)
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failAllPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = conn.Write(EncodeCommand("QUIT"))
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("Redis 客户端已停止", "Redis client stopped"), peer, false)
	c.emitSnapshot()
	return nil
}

// Reconnect drops the active socket and triggers an immediate reconnect attempt.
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
	clear(c.subscriptions)
	clear(c.patterns)
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
		c.failAllPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	}
	c.emitSnapshot()
	select {
	case rch <- true:
	default:
	}
	return nil
}

type clientHandshake struct {
	conn      net.Conn
	br        *bufio.Reader
	respVer   int
	db        int
	clientID  int64
	serverVer string
	authed    bool
}

func (c *Client) dialAndHandshake(cfg ClientConfig) (clientHandshake, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialTimeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	reqTimeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return clientHandshake{}, err
	}
	peer := conn.RemoteAddr().String()
	br := bufio.NewReaderSize(conn, 16384)
	res := clientHandshake{conn: conn, br: br, respVer: 2, db: 0}

	if cfg.AutoHello {
		args := []string{"HELLO", strconv.Itoa(cfg.RespVersion)}
		if cfg.Password != "" {
			user := cfg.Username
			if user == "" {
				user = "default"
			}
			args = append(args, "AUTH", user, cfg.Password)
		}
		if cfg.ClientName != "" {
			args = append(args, "SETNAME", cfg.ClientName)
		}
		val, herr := c.syncHandshakeCmd(conn, br, peer, args, cfg.MaxBulkLen, reqTimeout)
		if herr != nil {
			_ = conn.Close()
			return clientHandshake{}, herr
		}
		if val.IsErrorValue() {
			// If HELLO is unsupported on older servers, fall back cleanly to AUTH.
			if strings.Contains(strings.ToLower(val.Str), "unknown command") {
				if cfg.Password != "" {
					aval, aerr := c.syncAuth(conn, br, peer, cfg, reqTimeout)
					if aerr != nil || aval.IsErrorValue() {
						_ = conn.Close()
						if aerr != nil {
							return clientHandshake{}, aerr
						}
						return clientHandshake{}, errors.New(aval.Str)
					}
					res.authed = true
				}
			} else {
				_ = conn.Close()
				return clientHandshake{}, errors.New(val.Str)
			}
		} else {
			res.respVer = cfg.RespVersion
			if cfg.Password != "" {
				res.authed = true
			}
			extractHelloMeta(val, &res)
		}
	} else if cfg.Password != "" {
		aval, aerr := c.syncAuth(conn, br, peer, cfg, reqTimeout)
		if aerr != nil || aval.IsErrorValue() {
			_ = conn.Close()
			if aerr != nil {
				return clientHandshake{}, aerr
			}
			return clientHandshake{}, errors.New(aval.Str)
		}
		res.authed = true
	}

	if cfg.DB > 0 {
		sval, serr := c.syncHandshakeCmd(conn, br, peer, []string{"SELECT", strconv.Itoa(cfg.DB)}, cfg.MaxBulkLen, reqTimeout)
		if serr != nil || sval.IsErrorValue() {
			_ = conn.Close()
			if serr != nil {
				return clientHandshake{}, serr
			}
			return clientHandshake{}, errors.New(sval.Str)
		}
		res.db = cfg.DB
	}
	_ = conn.SetDeadline(time.Time{})
	return res, nil
}

func (c *Client) syncAuth(conn net.Conn, br *bufio.Reader, peer string, cfg ClientConfig, timeout time.Duration) (Value, error) {
	args := []string{"AUTH", cfg.Password}
	if cfg.Username != "" && cfg.Username != "default" {
		args = []string{"AUTH", cfg.Username, cfg.Password}
	}
	return c.syncHandshakeCmd(conn, br, peer, args, cfg.MaxBulkLen, timeout)
}

func (c *Client) syncHandshakeCmd(conn net.Conn, br *bufio.Reader, peer string, args []string, maxBulk int, timeout time.Duration) (Value, error) {
	wire := EncodeCommand(args...)
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(wire); err != nil {
		return Value{}, err
	}
	c.recordTX(peer, args, false, wire)

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	val, raw, err := ReadValue(br, maxBulk)
	if err != nil {
		return Value{}, err
	}
	c.recordRX(peer, val, raw, strings.ToUpper(args[0]))
	return val, nil
}

func extractHelloMeta(v Value, res *clientHandshake) {
	applyKV := func(k, val Value) {
		switch strings.ToLower(k.Str) {
		case "proto":
			if val.Kind == KindInteger {
				res.respVer = int(val.Int)
			}
		case "id":
			if val.Kind == KindInteger {
				res.clientID = val.Int
			}
		case "version":
			if val.Kind == KindBulkString || val.Kind == KindSimpleString {
				res.serverVer = val.Str
			}
		}
	}
	if v.Kind == KindMap {
		for _, p := range v.KV {
			applyKV(p.Key, p.Val)
		}
		return
	}
	if v.Kind == KindArray {
		for i := 0; i+1 < len(v.Array); i += 2 {
			applyKV(v.Array[i], v.Array[i+1])
		}
	}
}

func (c *Client) recordTX(peer string, args []string, inline bool, wire []byte) {
	c.txCount.Add(1)
	sum, fc, rhex, fields, isErr := DescribeCommand(args, inline, wire)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, isErr)
}

func (c *Client) recordRX(peer string, val Value, raw []byte, cmdHint string) {
	c.rxCount.Add(1)
	sum, fc, rhex, fields, isErr := DescribeValue(val, raw, cmdHint)
	if isErr {
		c.errCount.Add(1)
	}
	c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)
}

func (c *Client) readLoop(conn net.Conn, br *bufio.Reader, maxBulk int, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		val, raw, err := ReadValue(br, maxBulk)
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
		respVer := c.respVer
		c.mu.RUnlock()

		isPush := val.Kind == KindPush || isRESP2PubSubArray(val)
		cmdHint := ""
		if isPush {
			cmdHint = "PUSH"
		} else {
			c.respMu.Lock()
			if len(c.pendingQueue) > 0 {
				cmdHint = c.pendingQueue[0].cmdHint
			}
			c.respMu.Unlock()
		}
		c.recordRX(peer, val, raw, cmdHint)

		if isPush {
			ev, isSubAck := c.handlePushFrame(val, respVer)
			if isSubAck {
				c.respMu.Lock()
				if len(c.pendingQueue) > 0 && c.pendingQueue[0].isSub {
					req := c.pendingQueue[0]
					req.got = append(req.got, val)
					if len(req.got) >= req.expect {
						c.pendingQueue = c.pendingQueue[1:]
						c.respMu.Unlock()
						req.ch <- respWaitEvent{val: ArrayVal(req.got...)}
						c.emitSnapshot()
						continue
					}
				}
				c.respMu.Unlock()
			}
			_ = ev
			c.emitSnapshot()
			continue
		}

		c.respMu.Lock()
		var req *pendingRedisReq
		if len(c.pendingQueue) > 0 {
			req = c.pendingQueue[0]
			c.pendingQueue = c.pendingQueue[1:]
		}
		c.respMu.Unlock()
		if req != nil {
			req.ch <- respWaitEvent{val: val}
		}
	}
}

func (c *Client) handlePushFrame(val Value, respVer int) (PubSubEvent, bool) {
	items := val.Array
	if len(items) < 2 {
		return PubSubEvent{}, false
	}
	kind := strings.ToLower(items[0].Str)
	ev := PubSubEvent{
		Time:    time.Now().Format("15:04:05"),
		Kind:    kind,
		RESPVer: respVer,
	}
	isSubAck := false
	c.mu.Lock()
	switch kind {
	case "subscribe":
		if len(items) >= 3 {
			ev.Channel = items[1].Str
			ev.Count = items[2].Int
			if ev.Channel != "" {
				c.subscriptions[ev.Channel] = struct{}{}
			}
			ev.Payload = fmt.Sprintf("total=%d", ev.Count)
		}
		isSubAck = true
	case "unsubscribe":
		if len(items) >= 3 {
			ev.Channel = items[1].Str
			ev.Count = items[2].Int
			if ev.Channel != "" {
				delete(c.subscriptions, ev.Channel)
			}
			ev.Payload = fmt.Sprintf("total=%d", ev.Count)
		}
		isSubAck = true
	case "psubscribe":
		if len(items) >= 3 {
			ev.Pattern = items[1].Str
			ev.Channel = items[1].Str
			ev.Count = items[2].Int
			if ev.Pattern != "" {
				c.patterns[ev.Pattern] = struct{}{}
			}
			ev.Payload = fmt.Sprintf("total=%d", ev.Count)
		}
		isSubAck = true
	case "punsubscribe":
		if len(items) >= 3 {
			ev.Pattern = items[1].Str
			ev.Channel = items[1].Str
			ev.Count = items[2].Int
			if ev.Pattern != "" {
				delete(c.patterns, ev.Pattern)
			}
			ev.Payload = fmt.Sprintf("total=%d", ev.Count)
		}
		isSubAck = true
	case "message":
		if len(items) >= 3 {
			ev.Channel = items[1].Str
			ev.Payload = items[2].Str
		}
	case "pmessage":
		if len(items) >= 4 {
			ev.Pattern = items[1].Str
			ev.Channel = items[2].Str
			ev.Payload = items[3].Str
		}
	}
	c.pubsubEvents = append(c.pubsubEvents, ev)
	if len(c.pubsubEvents) > maxClientPubSubEvents {
		c.pubsubEvents = c.pubsubEvents[len(c.pubsubEvents)-maxClientPubSubEvents:]
	}
	c.mu.Unlock()
	return ev, isSubAck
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
	clear(c.subscriptions)
	clear(c.patterns)
	c.lastError = err.Error()
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.failAllPending(err)
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 Redis 服务端连接已断开: %v", "Disconnected from Redis server: %v"), err), peer, true)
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
			hs, err := c.dialAndHandshake(cfg)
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
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("Redis 重连失败: %v", "Redis reconnect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect {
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
			c.respVer = hs.respVer
			c.db = hs.db
			c.clientID = hs.clientID
			c.serverVersion = hs.serverVer
			c.authenticated = hs.authed
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(hs.conn, hs.br, cfg.MaxBulkLen, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("Redis 已自动重连至 %s", "Redis reconnected to %s"), peer), peer, false)
			c.emitSnapshot()
			break
		}
	}
}

func (c *Client) removePending(target *pendingRedisReq) {
	c.respMu.Lock()
	for i, r := range c.pendingQueue {
		if r == target {
			c.pendingQueue = append(c.pendingQueue[:i], c.pendingQueue[i+1:]...)
			break
		}
	}
	c.respMu.Unlock()
}

func (c *Client) failAllPending(err error) {
	c.respMu.Lock()
	list := c.pendingQueue
	c.pendingQueue = nil
	c.respMu.Unlock()
	for _, r := range list {
		select {
		case r.ch <- respWaitEvent{err: err}:
		default:
		}
	}
}

// ClearPubSubEvents clears the client-side Pub/Sub message history.
func (c *Client) ClearPubSubEvents() {
	c.mu.Lock()
	c.pubsubEvents = nil
	c.mu.Unlock()
	c.emitSnapshot()
}

// Exec executes a structured Redis command and returns the decoded RESP value.
func (c *Client) Exec(args []string) (Value, error) {
	return c.execInternal(args, false, nil)
}

// ExecInline sends a raw inline command line and returns the decoded RESP value.
func (c *Client) ExecInline(line string) (Value, error) {
	clean := strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(clean) == "" {
		return Value{}, errors.New(core.Tr("命令不能为空", "Command cannot be empty"))
	}
	args, err := ParseInlineArgs(clean)
	if err != nil {
		return Value{}, err
	}
	wire := []byte(clean + "\r\n")
	return c.execInternal(args, true, wire)
}

func (c *Client) execInternal(args []string, inline bool, rawOverride []byte) (Value, error) {
	if len(args) == 0 {
		return Value{}, errors.New(core.Tr("命令不能为空", "Command cannot be empty"))
	}
	cmd := strings.ToUpper(args[0])
	isSub := cmd == "SUBSCRIBE" || cmd == "UNSUBSCRIBE" || cmd == "PSUBSCRIBE" || cmd == "PUNSUBSCRIBE"
	expect := 1
	if isSub && len(args) > 2 {
		expect = len(args) - 1
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return Value{}, errors.New(core.Tr("未连接到 Redis 服务端", "Not connected to Redis server"))
	}

	req := &pendingRedisReq{
		cmdHint: cmd,
		isSub:   isSub,
		expect:  expect,
		ch:      make(chan respWaitEvent, 1),
	}
	c.respMu.Lock()
	c.pendingQueue = append(c.pendingQueue, req)
	c.respMu.Unlock()

	wire := rawOverride
	if len(wire) == 0 {
		wire = EncodeCommand(args...)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(wire); err != nil {
		c.removePending(req)
		c.markDisconnected(conn, err)
		return Value{}, err
	}
	_ = conn.SetWriteDeadline(time.Time{})
	c.recordTX(peer, args, inline, wire)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-req.ch:
		if ev.err != nil {
			return Value{}, ev.err
		}
		c.applyLocalSideEffects(cmd, args[1:], ev.val)
		c.emitSnapshot()
		return ev.val, nil
	case <-timer.C:
		c.removePending(req)
		terr := fmt.Errorf(core.Tr("等待 Redis 应答超时 (%s)", "Timed out waiting for Redis reply (%s)"), timeout)
		c.markDisconnected(conn, terr)
		return Value{}, terr
	case <-stopCh:
		c.removePending(req)
		return Value{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) applyLocalSideEffects(cmd string, args []string, val Value) {
	if val.IsErrorValue() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch cmd {
	case "HELLO":
		var hs clientHandshake
		hs.respVer = c.respVer
		hs.clientID = c.clientID
		hs.serverVer = c.serverVersion
		extractHelloMeta(val, &hs)
		c.respVer = hs.respVer
		c.clientID = hs.clientID
		c.serverVersion = hs.serverVer
		for i := 0; i < len(args); i++ {
			if strings.EqualFold(args[i], "AUTH") {
				c.authenticated = true
			} else if strings.EqualFold(args[i], "SETNAME") && i+1 < len(args) {
				c.clientName = args[i+1]
			}
		}
	case "AUTH":
		c.authenticated = true
	case "SELECT":
		if len(args) >= 1 {
			if db, err := strconv.Atoi(args[0]); err == nil {
				c.db = db
			}
		}
	case "RESET":
		c.db = 0
		c.respVer = 2
		clear(c.subscriptions)
		clear(c.patterns)
	}
}
