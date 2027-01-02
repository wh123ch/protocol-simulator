package mongodb

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientStatus exposes MongoDB client runtime status (JSON-safe, zero raw []byte).
type ClientStatus struct {
	State             string `json:"state"`
	Connected         bool   `json:"connected"`
	Peer              string `json:"peer"`
	Database          string `json:"database"`
	HandshakeMode     string `json:"handshakeMode"`
	MaxWireVersion    int    `json:"maxWireVersion"`
	ConnectionID      int32  `json:"connectionId"`
	ServerOK          bool   `json:"serverOk"`
	LastError         string `json:"lastError"`
	TXCount           uint64 `json:"txCount"`
	RXCount           uint64 `json:"rxCount"`
	ErrCount          uint64 `json:"errCount"`
	ReconnectAttempts uint64 `json:"reconnectAttempts"`
}

// CommandResult is returned to the client UI and unit tests for every MongoDB call.
type CommandResult struct {
	OK            bool               `json:"ok"`
	Command       string             `json:"command"`
	Database      string             `json:"database"`
	OpCode        string             `json:"opCode"`
	RequestID     int32              `json:"requestId"`
	ResponseTo    int32              `json:"responseTo"`
	CursorID      int64              `json:"cursorId,omitempty"`
	ChecksumValid bool               `json:"checksumValid"`
	DurationMs    int64              `json:"durationMs"`
	ResultJSON    string             `json:"resultJson"`
	Result        map[string]any     `json:"result,omitempty"`
	RawHex        string             `json:"rawHex"`
	Fields        []core.FieldDetail `json:"fields,omitempty"`
	Error         string             `json:"error,omitempty"`
}

type msgEvent struct {
	msg *WireMessage
	err error
}

// Client is a managed plaintext TCP MongoDB client with background readLoop
// (instant idle disconnect detection) and auto-reconnect.
type Client struct {
	host core.Host

	mu             sync.RWMutex
	cfg            ClientConfig
	running        bool
	conn           net.Conn
	peer           string
	state          string
	lastError      string
	handshakeMode  string
	maxWireVersion int
	connID         int32
	serverOK       bool
	stopCh         chan struct{}
	reconnectCh    chan bool
	wg             sync.WaitGroup

	ioMu      sync.Mutex
	respMu    sync.Mutex
	pendingCh chan msgEvent

	nextReqID         atomic.Int32
	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient constructs a stopped MongoDB client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:  host,
		cfg:   DefaultClientConfig(),
		state: core.ConnStateStopped,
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
		State:             c.state,
		Connected:         c.conn != nil,
		Peer:              c.peer,
		Database:          c.cfg.Database,
		HandshakeMode:     c.handshakeMode,
		MaxWireVersion:    c.maxWireVersion,
		ConnectionID:      c.connID,
		ServerOK:          c.serverOK,
		LastError:         c.lastError,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("mongodb:client", c.Status())
	}
}

func (c *Client) logSys(fc, sum, peer string, isErr bool) {
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Time:      time.Now().Format("15:04:05.000"),
			Direction: core.DirSYS,
			Peer:      peer,
			FC:        fc,
			Summary:   sum,
			IsError:   isErr,
		})
	}
}

func (c *Client) logMsg(dir core.Direction, peer, fc, sum string, msg *WireMessage, note string, isErr bool) {
	if c.host == nil {
		return
	}
	var rawHex string
	if msg != nil {
		rawHex = formatFrameHexPreview(msg.Raw)
	}
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    rawHex,
		Fields:    DescribeMessageFields(msg, note),
		IsError:   isErr,
	})
}

func buildClientMetadata(appName string) Doc {
	meta := Doc{
		{Key: "driver", Value: Doc{
			{Key: "name", Value: "ProtoSim-Go-Mongo"},
			{Key: "version", Value: "1.0.0"},
		}},
		{Key: "os", Value: Doc{
			{Key: "type", Value: runtime.GOOS},
			{Key: "architecture", Value: runtime.GOARCH},
		}},
	}
	if appName != "" {
		meta = append(Doc{{Key: "application", Value: Doc{{Key: "name", Value: appName}}}}, meta...)
	}
	return meta
}

func (c *Client) dialAndHandshake(cfg ClientConfig) (conn net.Conn, maxWire int, connID int32, mode string, err error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	conn, err = net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, 0, 0, "", err
	}
	peer := conn.RemoteAddr().String()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()

	reqID := c.nextReqID.Add(1)
	var tx *WireMessage
	var cmdDoc Doc
	if cfg.UseLegacyIsMaster {
		mode = "OP_QUERY isMaster"
		cmdDoc = Doc{
			{Key: "isMaster", Value: int32(1)},
			{Key: "helloOk", Value: true},
			{Key: "client", Value: buildClientMetadata(cfg.AppName)},
		}
		tx, err = EncodeOpQuery(reqID, QueryFlagSlaveOk, "admin.$cmd", 0, -1, cmdDoc, nil)
	} else {
		mode = "OP_MSG hello"
		cmdDoc = Doc{
			{Key: "hello", Value: int32(1)},
			{Key: "$db", Value: "admin"},
			{Key: "client", Value: buildClientMetadata(cfg.AppName)},
		}
		tx, err = EncodeOpMsg(reqID, 0, 0, []OpMsgSection{{Kind: SectionKindBody, Body: cmdDoc}}, cfg.UseChecksum)
	}
	if err != nil {
		return nil, 0, 0, "", err
	}
	if _, err = conn.Write(tx.Raw); err != nil {
		return nil, 0, 0, "", err
	}
	c.txCount.Add(1)
	c.logMsg(core.DirTX, peer, OpCodeName(tx.Header.OpCode)+":handshake", fmt.Sprintf(core.Tr("发送握手 (%s)", "Sent handshake (%s)"), mode), tx, "", false)

	rx, err := ReadMessage(conn)
	if err != nil {
		return nil, 0, 0, "", err
	}
	c.rxCount.Add(1)

	var doc Doc
	if rx.Header.OpCode == OpReply {
		rep, derr := DecodeOpReply(rx)
		if derr != nil {
			c.logMsg(core.DirRX, peer, "OP_REPLY_ERR", derr.Error(), rx, derr.Error(), true)
			return nil, 0, 0, "", derr
		}
		if len(rep.Documents) == 0 {
			c.logMsg(core.DirRX, peer, "OP_REPLY_EMPTY", core.Tr("OP_REPLY 空文档", "Empty OP_REPLY"), rx, "", true)
			return nil, 0, 0, "", errors.New(core.Tr("OP_REPLY 未返回文档", "OP_REPLY returned no documents"))
		}
		doc = rep.Documents[0]
		c.logMsg(core.DirRX, peer, "OP_REPLY:handshake", fmt.Sprintf(core.Tr("收到握手应答 (%s)", "Received handshake reply (%s)"), previewDoc(doc, 80)), rx, "", false)
	} else if rx.Header.OpCode == OpMsg {
		opm, derr := DecodeOpMsg(rx)
		if derr != nil {
			c.logMsg(core.DirRX, peer, "OP_MSG_ERR", derr.Error(), rx, derr.Error(), true)
			return nil, 0, 0, "", derr
		}
		if opm.HasChecksum && !opm.ChecksumValid {
			c.logMsg(core.DirRX, peer, "OP_MSG_CRC_ERR", core.Tr("握手响应 CRC-32C 校验失败", "Handshake reply CRC-32C mismatch"), rx, "checksum mismatch", true)
			return nil, 0, 0, "", errors.New(core.Tr("握手响应 CRC-32C 校验失败", "Handshake reply CRC-32C mismatch"))
		}
		doc = opm.PrimaryDoc()
		c.logMsg(core.DirRX, peer, "OP_MSG:handshake", fmt.Sprintf(core.Tr("收到握手应答 (%s)", "Received handshake reply (%s)"), previewDoc(doc, 80)), rx, "", false)
	} else {
		err = fmt.Errorf(core.Tr("握手收到意外 opCode: %d", "Unexpected handshake opCode: %d"), rx.Header.OpCode)
		c.logMsg(core.DirRX, peer, OpCodeName(rx.Header.OpCode), err.Error(), rx, err.Error(), true)
		return nil, 0, 0, "", err
	}

	if okVal, hasOK := doc.Get("ok"); hasOK {
		if f, ok := toFloat64(okVal); ok && f == 0 {
			em, _ := doc.GetString("errmsg")
			return nil, 0, 0, "", fmt.Errorf(core.Tr("握手失败: %s", "Handshake failed: %s"), em)
		}
	}
	mw, _ := doc.GetInt64("maxWireVersion")
	cid, _ := doc.GetInt64("connectionId")
	_ = conn.SetDeadline(time.Time{})
	return conn, int(mw), int32(cid), mode, nil
}

// Start dials TCP, performs hello/isMaster handshake, and launches background readLoop/reconnectLoop.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	conn, maxWire, cid, mode, err := c.dialAndHandshake(cfg)
	if err != nil {
		c.errCount.Add(1)
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.serverOK = false
		c.mu.Unlock()
		peer := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 MongoDB %s 失败: %v", "Failed to connect MongoDB %s: %v"), peer, err), peer, true)
		c.emitStatus()
		return err
	}

	peer := conn.RemoteAddr().String()
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.conn = conn
	c.peer = peer
	c.handshakeMode = mode
	c.maxWireVersion = maxWire
	c.connID = cid
	c.serverOK = true
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 MongoDB %s (%s, connID=%d, wire=%d)", "Connected to MongoDB %s (%s, connID=%d, wire=%d)"), peer, mode, cid, maxWire), peer, false)
	c.emitStatus()
	return nil
}

// Stop terminates background loops and closes the TCP connection cleanly.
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
	c.serverOK = false
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("MongoDB 客户端已停止", "MongoDB client stopped"), peer, false)
	c.emitStatus()
	return nil
}

// Reconnect drops the active connection and triggers an immediate reconnect attempt.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	conn := c.conn
	c.conn = nil
	c.state = core.ConnStateReconnecting
	c.serverOK = false
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
		c.failPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	}
	c.emitStatus()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		msg, err := ReadMessage(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		c.rxCount.Add(1)
		c.respMu.Lock()
		ch := c.pendingCh
		c.respMu.Unlock()
		if ch != nil {
			select {
			case ch <- msgEvent{msg: msg}:
			default:
			}
		} else {
			c.logMsg(core.DirRX, peer, OpCodeName(msg.Header.OpCode), core.Tr("收到异步/未请求报文", "Received unsolicited message"), msg, "", false)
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
	c.conn = nil
	c.serverOK = false
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.failPending(err)
	c.errCount.Add(1)
	if autoRec {
		c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("连接已断开 (%s): %v，准备自动重连", "Disconnected (%s): %v; scheduling auto-reconnect"), peer, err), peer, true)
	} else {
		c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("连接已断开 (%s): %v", "Disconnected (%s): %v"), peer, err), peer, true)
	}
	c.emitStatus()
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
			interval := time.Duration(core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)) * time.Millisecond
			if !(manual && first) {
				timer := time.NewTimer(interval)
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
			c.reconnectAttempts.Add(1)
			conn, maxWire, cid, mode, err := c.dialAndHandshake(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				if cfg.AutoReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重连 MongoDB 失败: %v", "Reconnect MongoDB failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
				c.emitStatus()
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
			c.peer = peer
			c.handshakeMode = mode
			c.maxWireVersion = maxWire
			c.connID = cid
			c.serverOK = true
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, peer, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已重连 MongoDB %s (connID=%d)", "Reconnected to MongoDB %s (connID=%d)"), peer, cid), peer, false)
			c.emitStatus()
			break
		}
	}
}

func (c *Client) failPending(err error) {
	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
	c.respMu.Unlock()
	if ch != nil {
		select {
		case ch <- msgEvent{err: err}:
		default:
		}
	}
}

func (c *Client) roundTrip(tx *WireMessage, fc, sum string) (*WireMessage, int64, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return nil, 0, errors.New(core.Tr("未连接 MongoDB 服务端", "Not connected to MongoDB server"))
	}
	if timeout < 500*time.Millisecond {
		timeout = 5 * time.Second
	}

	ch := make(chan msgEvent, 4)
	c.respMu.Lock()
	c.pendingCh = ch
	c.respMu.Unlock()
	defer func() {
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
		}
		c.respMu.Unlock()
	}()

	start := time.Now()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(tx.Raw)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.markDisconnected(conn, err)
		return nil, 0, err
	}
	c.txCount.Add(1)
	c.logMsg(core.DirTX, peer, fc, sum, tx, "", false)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		return ev.msg, time.Since(start).Milliseconds(), ev.err
	case <-timer.C:
		c.errCount.Add(1)
		return nil, time.Since(start).Milliseconds(), fmt.Errorf(core.Tr("等待 MongoDB 应答超时 (%s)", "Timed out waiting for MongoDB response (%s)"), timeout)
	case <-stopCh:
		return nil, time.Since(start).Milliseconds(), errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// RunCommandDoc executes an ordered BSON command via OP_MSG (optionally pulling
// insert/update/delete batches into Payload Type 1 document sequence).
func (c *Client) RunCommandDoc(db string, cmd Doc, useDocSeq, useChecksum bool) (CommandResult, error) {
	if len(cmd) == 0 {
		return CommandResult{}, errors.New(core.Tr("命令文档不能为空", "Command document cannot be empty"))
	}
	cfg := c.GetConfig()
	if db == "" {
		db = cfg.Database
	}
	cmdName := cmd[0].Key
	body := cmd.Clone()
	if _, hasDB := body.Get("$db"); !hasDB {
		body = append(body, Elem{Key: "$db", Value: db})
	}

	sections := make([]OpMsgSection, 0, 2)
	if useDocSeq {
		seqArg := ""
		switch cmdName {
		case "insert":
			seqArg = "documents"
		case "update":
			seqArg = "updates"
		case "delete":
			seqArg = "deletes"
		}
		if seqArg != "" {
			if arr, ok := body.GetArray(seqArg); ok && len(arr) > 0 {
				var docs []Doc
				allDocs := true
				for _, item := range arr {
					sub, isDoc := item.(Doc)
					if !isDoc {
						allDocs = false
						break
					}
					docs = append(docs, sub)
				}
				if allDocs {
					body.Delete(seqArg)
					sections = append(sections,
						OpMsgSection{Kind: SectionKindBody, Body: body},
						OpMsgSection{Kind: SectionKindDocSeq, SeqID: seqArg, Docs: docs},
					)
				}
			}
		}
	}
	if len(sections) == 0 {
		sections = append(sections, OpMsgSection{Kind: SectionKindBody, Body: body})
	}

	reqID := c.nextReqID.Add(1)
	tx, err := EncodeOpMsg(reqID, 0, 0, sections, useChecksum)
	if err != nil {
		return CommandResult{}, err
	}
	rx, dur, err := c.roundTrip(tx, "OP_MSG:"+cmdName, fmt.Sprintf("OP_MSG %s db=%s %s", cmdName, db, previewDoc(body, 100)))
	if err != nil {
		return CommandResult{Command: cmdName, Database: db, DurationMs: dur, Error: err.Error()}, err
	}

	return c.decodeReplyToResult(rx, cmdName, db, dur)
}

// RunCommandJSON parses an ordered JSON command string and runs it via OP_MSG.
func (c *Client) RunCommandJSON(db, cmdJSON string, useDocSeq, useChecksum bool) (CommandResult, error) {
	doc, err := ParseOrderedJSONDoc(cmdJSON)
	if err != nil {
		return CommandResult{}, err
	}
	return c.RunCommandDoc(db, doc, useDocSeq, useChecksum)
}

// RunLegacyIsMaster sends a legacy OP_QUERY (2004) isMaster command to admin.$cmd and decodes OP_REPLY.
func (c *Client) RunLegacyIsMaster() (CommandResult, error) {
	reqID := c.nextReqID.Add(1)
	cmd := Doc{
		{Key: "isMaster", Value: int32(1)},
		{Key: "helloOk", Value: true},
	}
	tx, err := EncodeOpQuery(reqID, QueryFlagSlaveOk, "admin.$cmd", 0, -1, cmd, nil)
	if err != nil {
		return CommandResult{}, err
	}
	rx, dur, err := c.roundTrip(tx, "OP_QUERY:isMaster", "OP_QUERY admin.$cmd isMaster")
	if err != nil {
		return CommandResult{Command: "isMaster", Database: "admin", DurationMs: dur, Error: err.Error()}, err
	}
	return c.decodeReplyToResult(rx, "isMaster", "admin", dur)
}

// SendMoreToCome sends a fire-and-forget OP_MSG write (FlagMoreToCome set) without waiting for reply.
func (c *Client) SendMoreToCome(db string, cmd Doc, useChecksum bool) error {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("未连接 MongoDB 服务端", "Not connected to MongoDB server"))
	}
	body := cmd.Clone()
	if _, hasDB := body.Get("$db"); !hasDB {
		body = append(body, Elem{Key: "$db", Value: db})
	}
	reqID := c.nextReqID.Add(1)
	tx, err := EncodeOpMsg(reqID, 0, FlagMoreToCome, []OpMsgSection{{Kind: SectionKindBody, Body: body}}, useChecksum)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err = conn.Write(tx.Raw)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	c.txCount.Add(1)
	cmdName := ""
	if len(body) > 0 {
		cmdName = body[0].Key
	}
	c.logMsg(core.DirTX, peer, "OP_MSG:"+cmdName, fmt.Sprintf("OP_MSG %s (moreToCome=true)", cmdName), tx, "", false)
	return nil
}

// SendRawHex transmits raw hex bytes over TCP and waits for the next framed MongoDB response.
func (c *Client) SendRawHex(hexStr string) (CommandResult, error) {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return CommandResult{}, err
	}
	if len(raw) == 0 {
		return CommandResult{}, errors.New(core.Tr("HEX 内容不能为空", "HEX payload cannot be empty"))
	}
	var hdr MsgHeader
	if len(raw) >= MsgHeaderLen {
		hdr, _ = ParseHeader(raw)
	}
	tx := &WireMessage{Header: hdr, Body: raw[minInt(len(raw), MsgHeaderLen):], Raw: raw}
	rx, dur, err := c.roundTrip(tx, "RAW", fmt.Sprintf(core.Tr("发送原始 MongoDB 报文 (%d B)", "Sent raw MongoDB frame (%d B)"), len(raw)))
	if err != nil {
		return CommandResult{Command: "raw", DurationMs: dur, Error: err.Error()}, err
	}
	return c.decodeReplyToResult(rx, "raw", "", dur)
}

func (c *Client) decodeReplyToResult(rx *WireMessage, cmdName, db string, dur int64) (CommandResult, error) {
	peer := c.Status().Peer
	res := CommandResult{
		Command:       cmdName,
		Database:      db,
		OpCode:        OpCodeName(rx.Header.OpCode),
		RequestID:     rx.Header.RequestID,
		ResponseTo:    rx.Header.ResponseTo,
		ChecksumValid: true,
		DurationMs:    dur,
		RawHex:        formatFrameHexPreview(rx.Raw),
		Fields:        DescribeMessageFields(rx, ""),
	}

	var doc Doc
	switch rx.Header.OpCode {
	case OpMsg:
		opm, err := DecodeOpMsg(rx)
		if err != nil {
			res.Error = err.Error()
			res.ChecksumValid = false
			c.errCount.Add(1)
			c.logMsg(core.DirRX, peer, "OP_MSG_ERR", err.Error(), rx, err.Error(), true)
			return res, nil
		}
		res.ChecksumValid = !opm.HasChecksum || opm.ChecksumValid
		if !res.ChecksumValid {
			res.Error = core.Tr("OP_MSG CRC-32C 校验和失败", "OP_MSG CRC-32C checksum mismatch")
			c.errCount.Add(1)
			c.logMsg(core.DirRX, peer, "OP_MSG_CRC_ERR", res.Error, rx, "checksum mismatch", true)
			return res, nil
		}
		doc = opm.PrimaryDoc()

	case OpReply:
		rep, err := DecodeOpReply(rx)
		if err != nil {
			res.Error = err.Error()
			c.errCount.Add(1)
			c.logMsg(core.DirRX, peer, "OP_REPLY_ERR", err.Error(), rx, err.Error(), true)
			return res, nil
		}
		if len(rep.Documents) > 0 {
			doc = rep.Documents[0]
		}
		res.CursorID = rep.CursorID

	default:
		res.Error = fmt.Sprintf(core.Tr("意外响应 opCode: %d (%s)", "Unexpected reply opCode: %d (%s)"), rx.Header.OpCode, OpCodeName(rx.Header.OpCode))
		c.errCount.Add(1)
		c.logMsg(core.DirRX, peer, OpCodeName(rx.Header.OpCode), res.Error, rx, res.Error, true)
		return res, nil
	}

	res.Result = DocToJSONMap(doc, true)
	res.ResultJSON = DocToJSONString(doc, true)
	if curDoc, ok := doc.GetDoc("cursor"); ok {
		if cid, ok := curDoc.GetInt64("id"); ok {
			res.CursorID = cid
		}
	}
	res.OK = true
	if okVal, hasOK := doc.Get("ok"); hasOK {
		if f, ok := toFloat64(okVal); ok && f == 0 {
			res.OK = false
			em, _ := doc.GetString("errmsg")
			code, _ := doc.GetInt64("code")
			cn, _ := doc.GetString("codeName")
			res.Error = fmt.Sprintf("[%d %s] %s", code, strings.TrimSpace(cn), em)
			c.errCount.Add(1)
		}
	}
	c.logMsg(core.DirRX, peer, res.OpCode+":"+cmdName, fmt.Sprintf("%s %s %s", res.OpCode, cmdName, previewDoc(doc, 110)), rx, "", !res.OK)
	return res, nil
}
