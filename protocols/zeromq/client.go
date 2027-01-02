package zeromq

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientStatus exposes live ZMTP connection & session metadata to the UI.
type ClientStatus struct {
	State             string `json:"state"`
	Connected         bool   `json:"connected"`
	Peer              string `json:"peer"`
	LocalAddr         string `json:"localAddr"`
	SocketType        string `json:"socketType"`
	PeerSocketType    string `json:"peerSocketType"`
	PeerIdentity      string `json:"peerIdentity"`
	PeerVersion       string `json:"peerVersion"`
	PeerMechanism     string `json:"peerMechanism"`
	LastError         string `json:"lastError"`
	TXCount           uint64 `json:"txCount"`
	RXCount           uint64 `json:"rxCount"`
	ErrCount          uint64 `json:"errCount"`
	PingsTX           uint64 `json:"pingsTx"`
	PongsRX           uint64 `json:"pongsRx"`
	ReconnectAttempts uint64 `json:"reconnectAttempts"`
}

// ClientSubEntry represents an active client subscription prefix (with RFC 23 refcount).
type ClientSubEntry struct {
	Prefix string `json:"prefix"`
	Count  int    `json:"count"`
}

// ReceivedMessage is a JSON-safe received ZMTP message record (zero raw []byte).
type ReceivedMessage struct {
	ID         uint64     `json:"id"`
	Time       string     `json:"time"`
	Direction  string     `json:"direction"` // "IN" | "OUT"
	SocketType string     `json:"socketType"`
	Peer       string     `json:"peer"`
	Topic      string     `json:"topic,omitempty"`
	Parts      []PartView `json:"parts"`
	TotalBytes int        `json:"totalBytes"`
	Summary    string     `json:"summary"`
}

const maxClientInbox = 200

type replyEvent struct {
	msg Message
	err error
}

// Client is a pure-Go ZeroMQ (ZMTP 3.0, NULL plaintext) TCP client with a persistent
// background readLoop for instant idle disconnect detection and automatic reconnection.
type Client struct {
	host core.Host

	mu             sync.RWMutex
	cfg            ClientConfig
	running        bool
	conn           net.Conn
	peer           string
	localAddr      string
	state          string
	peerSocketType string
	peerIdentity   string
	peerVersion    string
	peerMechanism  string
	lastError      string
	subs           map[string]int
	messages       []ReceivedMessage
	stopCh         chan struct{}
	reconnectCh    chan bool
	wg             sync.WaitGroup

	writeMu sync.Mutex
	replyMu sync.Mutex
	replyCh chan replyEvent
	pongMu  sync.Mutex
	pongCh  chan []byte

	nextMsgID         atomic.Uint64
	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	pingsTX           atomic.Uint64
	pongsRX           atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient constructs a stopped ZeroMQ client simulator.
func NewClient(host core.Host) *Client {
	return &Client{
		host:  host,
		cfg:   DefaultClientConfig(),
		state: core.ConnStateStopped,
		subs:  make(map[string]int),
	}
}

// GetConfig returns a defensive copy of ClientConfig.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.cfg
	cp.InitialSubscriptions = append([]string(nil), c.cfg.InitialSubscriptions...)
	return cp
}

// Status returns current live client connection status.
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:             c.state,
		Connected:         c.conn != nil,
		Peer:              c.peer,
		LocalAddr:         c.localAddr,
		SocketType:        c.cfg.SocketType,
		PeerSocketType:    c.peerSocketType,
		PeerIdentity:      c.peerIdentity,
		PeerVersion:       c.peerVersion,
		PeerMechanism:     c.peerMechanism,
		LastError:         c.lastError,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		PingsTX:           c.pingsTX.Load(),
		PongsRX:           c.pongsRX.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

// ListSubs returns active client subscription prefixes sorted alphabetically.
func (c *Client) ListSubs() []ClientSubEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ClientSubEntry, 0, len(c.subs))
	for pfx, cnt := range c.subs {
		if cnt > 0 {
			out = append(out, ClientSubEntry{Prefix: pfx, Count: cnt})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Prefix < out[j].Prefix })
	return out
}

// ListMessages returns received/sent message records (newest first).
func (c *Client) ListMessages() []ReceivedMessage {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ReceivedMessage, len(c.messages))
	copy(out, c.messages)
	return out
}

// ClearMessages empties the client inbox/history.
func (c *Client) ClearMessages() {
	c.mu.Lock()
	c.messages = nil
	c.mu.Unlock()
	c.emitSnapshot()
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
		c.host.Emit("zeromq:client", c.SnapshotMap())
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
		fields = []core.FieldDetail{{Name: "ZMTP.Frame", Raw: fc, Value: summary}}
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

type dialResult struct {
	conn           net.Conn
	peer           string
	localAddr      string
	peerSocketType string
	peerIdentity   string
	peerVersion    string
	peerMechanism  string
}

// Start dials TCP, completes ZMTP 3.0 NULL handshake, and launches readLoop & reconnectLoop.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.subs = make(map[string]int)
	if cfg.SocketType == SockSUB {
		for _, pfx := range cfg.InitialSubscriptions {
			c.subs[pfx]++
		}
	}
	c.mu.Unlock()

	res, err := c.dialAndHandshake(cfg)
	if err != nil {
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 ZeroMQ 服务端失败: %v", "ZeroMQ connect failed: %v"), err), addr, true)
		c.emitSnapshot()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.conn = res.conn
	c.peer = res.peer
	c.localAddr = res.localAddr
	c.peerSocketType = res.peerSocketType
	c.peerIdentity = res.peerIdentity
	c.peerVersion = res.peerVersion
	c.peerMechanism = res.peerMechanism
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(res.conn, res.peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	initSubs := c.copySubsLocked()
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 ZeroMQ 服务端 %s（本地=%s，对端=%s，v%s）", "Connected to ZeroMQ server %s (local=%s, peer=%s, v%s)"), res.peer, cfg.SocketType, res.peerSocketType, res.peerVersion), res.peer, false)

	if cfg.SocketType == SockSUB && len(initSubs) > 0 {
		for _, ent := range initSubs {
			for i := 0; i < ent.Count; i++ {
				_ = c.sendSubFrame(res.conn, res.peer, true, []byte(ent.Prefix))
			}
		}
	}
	c.emitSnapshot()
	return nil
}

// Stop closes the active connection and stops background loops cleanly (<2s).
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
	c.failWaiters(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("ZeroMQ 客户端已停止", "ZeroMQ client stopped"), peer, false)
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
	_ = conn.SetDeadline(time.Now().Add(reqTimeout))

	// 1. Send our 64B Greeting.
	greet := NewGreeting(MechNull, false)
	if _, err := conn.Write(greet.Raw[:]); err != nil {
		_ = conn.Close()
		return dialResult{}, err
	}
	c.txCount.Add(1)
	sum, fc, rhex, fields, _ := DescribeGreetingFields(greet, greet.Raw[:], nil)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)

	// 2. Read & validate server's 64B Greeting.
	peerGreet, peerRaw, err := ReadGreeting(conn)
	if err != nil {
		_ = conn.Close()
		c.errCount.Add(1)
		esum, efc, erhex, efields, _ := DescribeRawError("GREETING_ERR", fmt.Sprintf(core.Tr("读取服务端 Greeting 失败: %v", "Failed reading server greeting: %v"), err), peerRaw, err.Error())
		c.logFrame(core.DirRX, peer, efc, esum, erhex, efields, true)
		return dialResult{}, err
	}
	valErr := ValidateGreeting(peerGreet)
	c.rxCount.Add(1)
	gsum, gfc, grhex, gfields, gisErr := DescribeGreetingFields(peerGreet, peerRaw, valErr)
	c.logFrame(core.DirRX, peer, gfc, gsum, grhex, gfields, gisErr)
	if valErr != nil {
		c.errCount.Add(1)
		_ = conn.Close()
		return dialResult{}, valErr
	}

	// 3. Send our READY command.
	readyRaw, err := EncodeReady(cfg.SocketType, cfg.Identity)
	if err != nil {
		_ = conn.Close()
		return dialResult{}, err
	}
	if _, err := conn.Write(readyRaw); err != nil {
		_ = conn.Close()
		return dialResult{}, err
	}
	c.txCount.Add(1)
	if rmsg, rerr := ReadMessage(bytes.NewReader(readyRaw), cfg.MaxFrameBytes, 1); rerr == nil {
		rsum, rfc, rrhex, rfields, _ := DescribeMessageFields(rmsg, cfg.SocketType)
		c.logFrame(core.DirTX, peer, rfc, rsum, rrhex, rfields, false)
	}

	// 4. Read server's READY command (or ERROR command).
	msg, err := ReadMessage(conn, cfg.MaxFrameBytes, 1)
	if err != nil {
		c.errCount.Add(1)
		_ = conn.Close()
		return dialResult{}, fmt.Errorf(core.Tr("读取服务端 READY 失败: %w", "Failed reading server READY: %w"), err)
	}
	c.rxCount.Add(1)
	msum, mfc, mrhex, mfields, misErr := DescribeMessageFields(msg, cfg.SocketType)
	c.logFrame(core.DirRX, peer, mfc, msum, mrhex, mfields, misErr)
	if !msg.IsCommand {
		c.errCount.Add(1)
		_ = conn.Close()
		return dialResult{}, errors.New(core.Tr("期望服务端返回 READY 命令", "Expected READY command from server"))
	}
	cmd, err := DecodeCommand(msg.Parts[0].Body)
	if err != nil {
		c.errCount.Add(1)
		_ = conn.Close()
		return dialResult{}, err
	}
	if strings.EqualFold(cmd.Name, CmdError) {
		c.errCount.Add(1)
		_ = conn.Close()
		return dialResult{}, fmt.Errorf(core.Tr("服务端返回 ERROR: %s", "Server returned ERROR: %s"), DecodeErrorReason(cmd.Data))
	}
	if !strings.EqualFold(cmd.Name, CmdReady) {
		c.errCount.Add(1)
		_ = conn.Close()
		return dialResult{}, fmt.Errorf(core.Tr("期望 READY 命令，收到 %s", "Expected READY command, got %s"), cmd.Name)
	}
	props, err := DecodeMetadata(cmd.Data)
	if err != nil {
		c.errCount.Add(1)
		_ = conn.Close()
		return dialResult{}, err
	}
	peerType, hasType := LookupMeta(props, "Socket-Type")
	peerType = strings.ToUpper(strings.TrimSpace(peerType))
	peerID, _ := LookupMeta(props, "Identity")
	if !hasType || !IsValidSocketType(peerType) {
		c.errCount.Add(1)
		_ = conn.Close()
		return dialResult{}, fmt.Errorf(core.Tr("服务端 READY 缺少或非法 Socket-Type: %q", "Server READY missing/invalid Socket-Type: %q"), peerType)
	}
	if !IsCompatibleSocketType(cfg.SocketType, peerType) {
		c.errCount.Add(1)
		_ = conn.Close()
		return dialResult{}, fmt.Errorf(core.Tr("Socket-Type 不兼容: 客户端=%s, 服务端=%s（期望 %s）", "Incompatible Socket-Type: client=%s, server=%s (expected %s)"), cfg.SocketType, peerType, ExpectedPeerTypes(cfg.SocketType))
	}

	_ = conn.SetDeadline(time.Time{})
	return dialResult{
		conn:           conn,
		peer:           peer,
		localAddr:      conn.LocalAddr().String(),
		peerSocketType: peerType,
		peerIdentity:   peerID,
		peerVersion:    fmt.Sprintf("%d.%d", peerGreet.Major, peerGreet.Minor),
		peerMechanism:  peerGreet.Mechanism,
	}, nil
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		c.mu.RLock()
		cfg := c.cfg
		c.mu.RUnlock()

		msg, err := ReadMessage(conn, cfg.MaxFrameBytes, cfg.MaxMultipartFrames)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			var perr *ProtocolError
			if errors.As(err, &perr) {
				c.errCount.Add(1)
				sum, fc, rhex, fields, _ := DescribeRawError(perr.Code, perr.Message, perr.Raw, perr.Message)
				c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
			}
			c.markDisconnected(conn, err)
			return
		}

		c.rxCount.Add(1)
		if msg.IsCommand {
			cmd, cerr := DecodeCommand(msg.Parts[0].Body)
			sum, fc, rhex, fields, isErr := DescribeCommandFields(msg.Parts[0], cmd, cerr)
			if isErr {
				c.errCount.Add(1)
			}
			c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)
			if cerr != nil {
				continue
			}
			switch strings.ToUpper(cmd.Name) {
			case CmdPing:
				_, ctx, perr := DecodePing(cmd.Data)
				if perr == nil {
					if pongRaw, err := EncodePong(ctx); err == nil {
						if err := c.writeRaw(conn, pongRaw); err == nil {
							c.txCount.Add(1)
							if pfr, err := ReadFrame(bytes.NewReader(pongRaw), 64); err == nil {
								if pcmd, derr := DecodeCommand(pfr.Body); derr == nil {
									psum, pfc, prhex, pfields, _ := DescribeCommandFields(pfr, pcmd, nil)
									c.logFrame(core.DirTX, peer, pfc, psum, prhex, pfields, false)
								}
							}
						}
					}
				}
			case CmdPong:
				c.pongsRX.Add(1)
				c.pongMu.Lock()
				ch := c.pongCh
				c.pongCh = nil
				c.pongMu.Unlock()
				if ch != nil {
					ch <- append([]byte(nil), cmd.Data...)
				}
			case CmdError:
				reason := DecodeErrorReason(cmd.Data)
				c.errCount.Add(1)
				c.failWaiters(fmt.Errorf(core.Tr("服务端返回 ERROR: %s", "Server returned ERROR: %s"), reason))
				c.markDisconnected(conn, fmt.Errorf("ZMTP ERROR: %s", reason))
				return
			}
			continue
		}

		sum, fc, rhex, fields, isErr := DescribeMessageFields(msg, cfg.SocketType)
		c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)

		// Deliver REQ reply waiter if active.
		c.replyMu.Lock()
		rch := c.replyCh
		c.replyCh = nil
		c.replyMu.Unlock()

		frames := msg.Frames()
		topic := ""
		payload := frames
		if cfg.SocketType == SockREQ {
			_, payload, _ = splitReqEnvelope(frames)
		} else if cfg.SocketType == SockSUB && len(frames) > 0 {
			topic, _, _ = FormatPayloadForUI(frames[0])
		}
		c.recordMessage("IN", cfg.SocketType, peer, topic, payload)
		c.emitSnapshot()

		if rch != nil {
			rch <- replyEvent{msg: msg}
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
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 ZeroMQ 服务端连接已断开: %v", "Disconnected from ZeroMQ server: %v"), err), peer, true)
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
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("ZeroMQ 重连失败: %v", "ZeroMQ reconnect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect {
					break
				}
				continue
			}

			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = res.conn.Close()
				return
			}
			c.conn = res.conn
			c.peer = res.peer
			c.localAddr = res.localAddr
			c.peerSocketType = res.peerSocketType
			c.peerIdentity = res.peerIdentity
			c.peerVersion = res.peerVersion
			c.peerMechanism = res.peerMechanism
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(res.conn, res.peer, stopCh)
			var subsToRestore []ClientSubEntry
			if cfg.SocketType == SockSUB {
				if cfg.ResubscribeOnReconnect {
					subsToRestore = c.copySubsLocked()
				} else {
					c.subs = make(map[string]int)
				}
			}
			c.mu.Unlock()

			if len(subsToRestore) > 0 {
				for _, ent := range subsToRestore {
					for i := 0; i < ent.Count; i++ {
						_ = c.sendSubFrame(res.conn, res.peer, true, []byte(ent.Prefix))
					}
				}
			}
			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("ZeroMQ 已自动重连至 %s（对端=%s）", "ZeroMQ reconnected to %s (peer=%s)"), res.peer, res.peerSocketType), res.peer, false)
			c.emitSnapshot()
			break
		}
	}
}

// SendMultipart sends 1..N payload frames. For REQ sockets, an empty delimiter frame ""
// is automatically prepended per RFC 28 and the method waits for the REP reply when waitReply=true.
func (c *Client) SendMultipart(frames [][]byte, waitReply bool) ([]PartView, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	cfg := c.cfg
	stopCh := c.stopCh
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("未连接 ZeroMQ 服务端", "Not connected to ZeroMQ server"))
	}
	if cfg.SocketType == SockSUB {
		return nil, errors.New(core.Tr("SUB 模式为只读订阅端，请使用订阅/退订操作", "SUB mode is receive-only; use Subscribe/Unsubscribe"))
	}
	if len(frames) == 0 {
		return nil, errors.New(core.Tr("发送帧列表不能为空", "Payload frames cannot be empty"))
	}

	wireFrames := frames
	if cfg.SocketType == SockREQ {
		wireFrames = make([][]byte, 0, 1+len(frames))
		wireFrames = append(wireFrames, []byte{})
		wireFrames = append(wireFrames, frames...)
	}

	var rch chan replyEvent
	if cfg.SocketType == SockREQ && waitReply {
		rch = make(chan replyEvent, 1)
		c.replyMu.Lock()
		c.replyCh = rch
		c.replyMu.Unlock()
	}

	raw := EncodeMessage(wireFrames)
	if err := c.writeRaw(conn, raw); err != nil {
		if rch != nil {
			c.clearReplyCh(rch)
		}
		c.markDisconnected(conn, err)
		return nil, err
	}
	c.txCount.Add(1)
	parts := make([]Frame, len(wireFrames))
	for i, b := range wireFrames {
		var fl byte
		if i < len(wireFrames)-1 {
			fl |= FlagMore
		}
		fraw := EncodeFrame(fl, b, false)
		parts[i] = Frame{Flags: fraw[0], IsLong: fraw[0]&FlagLong != 0, Body: b, Raw: fraw}
	}
	msg := Message{IsCommand: false, Parts: parts}
	sum, fc, rhex, fields, _ := DescribeMessageFields(msg, cfg.SocketType)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)
	c.recordMessage("OUT", cfg.SocketType, peer, "", frames)
	c.emitSnapshot()

	if rch == nil {
		return nil, nil
	}

	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-rch:
		if ev.err != nil {
			return nil, ev.err
		}
		_, payload, _ := splitReqEnvelope(ev.msg.Frames())
		out := make([]PartView, len(payload))
		for i, b := range payload {
			text, isBin, hx := FormatPayloadForUI(b)
			out[i] = PartView{Index: i, Size: len(b), IsBinary: isBin, Text: text, Hex: hx}
		}
		return out, nil
	case <-timer.C:
		c.clearReplyCh(rch)
		return nil, fmt.Errorf(core.Tr("等待 REP 应答超时 (%s)", "Timed out waiting for REP reply (%s)"), timeout)
	case <-stopCh:
		c.clearReplyCh(rch)
		return nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// Subscribe sends a RFC 23 0x01+prefix control frame on a SUB socket.
func (c *Client) Subscribe(prefix string) error {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	cfg := c.cfg
	c.mu.RUnlock()
	if cfg.SocketType != SockSUB {
		return fmt.Errorf(core.Tr("当前模式为 %s，仅 SUB 模式支持订阅", "Current mode is %s; Subscribe is only supported in SUB mode"), cfg.SocketType)
	}
	if conn == nil {
		return errors.New(core.Tr("未连接 ZeroMQ 服务端", "Not connected to ZeroMQ server"))
	}
	if err := c.sendSubFrame(conn, peer, true, []byte(prefix)); err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	c.mu.Lock()
	c.subs[prefix]++
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

// Unsubscribe sends a RFC 23 0x00+prefix control frame on a SUB socket.
func (c *Client) Unsubscribe(prefix string) error {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	cfg := c.cfg
	c.mu.RUnlock()
	if cfg.SocketType != SockSUB {
		return fmt.Errorf(core.Tr("当前模式为 %s，仅 SUB 模式支持退订", "Current mode is %s; Unsubscribe is only supported in SUB mode"), cfg.SocketType)
	}
	if conn == nil {
		return errors.New(core.Tr("未连接 ZeroMQ 服务端", "Not connected to ZeroMQ server"))
	}
	if err := c.sendSubFrame(conn, peer, false, []byte(prefix)); err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	c.mu.Lock()
	if n := c.subs[prefix]; n <= 1 {
		delete(c.subs, prefix)
	} else {
		c.subs[prefix] = n - 1
	}
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

func (c *Client) sendSubFrame(conn net.Conn, peer string, subscribe bool, prefix []byte) error {
	body := EncodeSubControl(subscribe, prefix)
	raw := EncodeFrame(0x00, body, false)
	if err := c.writeRaw(conn, raw); err != nil {
		return err
	}
	c.txCount.Add(1)
	fr := Frame{Flags: raw[0], IsLong: raw[0]&FlagLong != 0, Body: body, Raw: raw}
	sum, fc, rhex, fields, _ := DescribeSubControlFrame(fr, subscribe, prefix)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)
	return nil
}

// Ping sends a ZMTP 3.1 PING command and waits for the matching PONG context.
func (c *Client) Ping(ttl uint16, ctx []byte) ([]byte, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	cfg := c.cfg
	stopCh := c.stopCh
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("未连接 ZeroMQ 服务端", "Not connected to ZeroMQ server"))
	}
	raw, err := EncodePing(ttl, ctx)
	if err != nil {
		return nil, err
	}
	pch := make(chan []byte, 1)
	c.pongMu.Lock()
	c.pongCh = pch
	c.pongMu.Unlock()

	if err := c.writeRaw(conn, raw); err != nil {
		c.clearPongCh(pch)
		c.markDisconnected(conn, err)
		return nil, err
	}
	c.txCount.Add(1)
	c.pingsTX.Add(1)
	if fr, rerr := ReadFrame(bytes.NewReader(raw), 64); rerr == nil {
		if cmd, cerr := DecodeCommand(fr.Body); cerr == nil {
			sum, fc, rhex, fields, _ := DescribeCommandFields(fr, cmd, nil)
			c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)
		}
	}

	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case echo := <-pch:
		return echo, nil
	case <-timer.C:
		c.clearPongCh(pch)
		return nil, fmt.Errorf(core.Tr("等待 PONG 应答超时 (%s)", "Timed out waiting for PONG (%s)"), timeout)
	case <-stopCh:
		c.clearPongCh(pch)
		return nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// SendRawHex sends arbitrary raw hex bytes directly over TCP (for malformed/boundary testing).
func (c *Client) SendRawHex(hexStr string) error {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("未连接 ZeroMQ 服务端", "Not connected to ZeroMQ server"))
	}
	raw, err := ParseHexOrText(hexStr, true)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("HEX 内容不能为空", "HEX payload cannot be empty"))
	}
	if err := c.writeRaw(conn, raw); err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	c.txCount.Add(1)
	sum, fc, rhex, fields, _ := DescribeRawTX(raw)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)
	return nil
}

func (c *Client) writeRaw(conn net.Conn, raw []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func (c *Client) clearReplyCh(ch chan replyEvent) {
	c.replyMu.Lock()
	if c.replyCh == ch {
		c.replyCh = nil
	}
	c.replyMu.Unlock()
}

func (c *Client) clearPongCh(ch chan []byte) {
	c.pongMu.Lock()
	if c.pongCh == ch {
		c.pongCh = nil
	}
	c.pongMu.Unlock()
}

func (c *Client) failWaiters(err error) {
	c.replyMu.Lock()
	rch := c.replyCh
	c.replyCh = nil
	c.replyMu.Unlock()
	if rch != nil {
		rch <- replyEvent{err: err}
	}
	c.pongMu.Lock()
	pch := c.pongCh
	c.pongCh = nil
	c.pongMu.Unlock()
	if pch != nil {
		close(pch)
	}
}

func (c *Client) copySubsLocked() []ClientSubEntry {
	out := make([]ClientSubEntry, 0, len(c.subs))
	for pfx, cnt := range c.subs {
		if cnt > 0 {
			out = append(out, ClientSubEntry{Prefix: pfx, Count: cnt})
		}
	}
	return out
}

func (c *Client) recordMessage(dir, sockType, peer, topic string, frames [][]byte) {
	parts := make([]PartView, len(frames))
	total := 0
	var previews []string
	for i, b := range frames {
		total += len(b)
		text, isBin, hx := FormatPayloadForUI(b)
		parts[i] = PartView{
			Index:    i,
			Size:     len(b),
			IsBinary: isBin,
			Text:     text,
			Hex:      hx,
		}
		if len(b) == 0 {
			previews = append(previews, `""`)
		} else if isBin {
			previews = append(previews, fmt.Sprintf("<%dB bin>", len(b)))
		} else {
			previews = append(previews, truncatePreview(text, 48))
		}
	}
	rm := ReceivedMessage{
		ID:         c.nextMsgID.Add(1),
		Time:       time.Now().Format("15:04:05.000"),
		Direction:  dir,
		SocketType: sockType,
		Peer:       peer,
		Topic:      topic,
		Parts:      parts,
		TotalBytes: total,
		Summary:    strings.Join(previews, " | "),
	}
	c.mu.Lock()
	c.messages = append([]ReceivedMessage{rm}, c.messages...)
	if len(c.messages) > maxClientInbox {
		c.messages = c.messages[:maxClientInbox]
	}
	c.mu.Unlock()
}
