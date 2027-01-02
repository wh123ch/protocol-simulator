package mysql

import (
	"encoding/binary"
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

// ClientStatus exposes MySQL client runtime status (JSON-safe, zero raw []byte).
type ClientStatus struct {
	State             string `json:"state"`
	Connected         bool   `json:"connected"`
	Peer              string `json:"peer"`
	ConnectionID      uint32 `json:"connectionId"`
	ServerVersion     string `json:"serverVersion"`
	Database          string `json:"database"`
	User              string `json:"user"`
	StatusFlags       uint16 `json:"statusFlags"`
	StatusText        string `json:"statusText"`
	InTrans           bool   `json:"inTrans"`
	DeprecateEOF      bool   `json:"deprecateEOF"`
	LastError         string `json:"lastError"`
	TXCount           uint64 `json:"txCount"`
	RXCount           uint64 `json:"rxCount"`
	ErrCount          uint64 `json:"errCount"`
	ReconnectAttempts uint64 `json:"reconnectAttempts"`
}

// ClientQueryResult is returned to the UI and tests for queries, pings, prepared executes, and raw sends.
type ClientQueryResult struct {
	Columns      []string           `json:"columns"`
	ColumnTypes  []string           `json:"columnTypes"`
	Rows         [][]string         `json:"rows"`
	AffectedRows uint64             `json:"affectedRows"`
	LastInsertID uint64             `json:"lastInsertId"`
	StatusFlags  uint16             `json:"statusFlags"`
	StatusText   string             `json:"statusText"`
	InTrans      bool               `json:"inTrans"`
	Info         string             `json:"info,omitempty"`
	ErrCode      uint16             `json:"errCode,omitempty"`
	SQLState     string             `json:"sqlState,omitempty"`
	Error        string             `json:"error,omitempty"`
	DurationMs   int64              `json:"durationMs"`
	RawHex       string             `json:"rawHex"`
	Fields       []core.FieldDetail `json:"fields,omitempty"`
}

// PrepareResult summarizes a COM_STMT_PREPARE response.
type PrepareResult struct {
	StmtID     uint32   `json:"stmtId"`
	NumParams  uint16   `json:"numParams"`
	NumColumns uint16   `json:"numColumns"`
	Columns    []string `json:"columns"`
	Error      string   `json:"error,omitempty"`
	DurationMs int64    `json:"durationMs"`
}

// StmtParamInput describes a prepared statement parameter submitted from the UI or tests.
type StmtParamInput struct {
	Type  string `json:"type"` // int | float | string | null
	Value string `json:"value"`
}

type pktEvent struct {
	pkt Packet
	err error
}

// Client is a managed plaintext TCP MySQL Wire Protocol v10 client with
// persistent background readLoop (idle disconnect detection) and auto-reconnect.
type Client struct {
	host core.Host

	mu           sync.RWMutex
	cfg          ClientConfig
	running      bool
	conn         net.Conn
	peer         string
	connID       uint32
	serverVer    string
	database     string
	statusFlags  uint16
	deprecateEOF bool
	state        string
	lastError    string
	stopCh       chan struct{}
	reconnectCh  chan bool
	wg           sync.WaitGroup

	ioMu      sync.Mutex
	respMu    sync.Mutex
	pendingCh chan pktEvent

	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient creates a stopped MySQL client.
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
		ConnectionID:      c.connID,
		ServerVersion:     c.serverVer,
		Database:          c.database,
		User:              c.cfg.User,
		StatusFlags:       c.statusFlags,
		StatusText:        formatStatusFlags(c.statusFlags),
		InTrans:           c.statusFlags&StatusInTrans != 0,
		DeprecateEOF:      c.deprecateEOF,
		LastError:         c.lastError,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("mysql:client", c.Status())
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

func (c *Client) logPkt(dir core.Direction, peer, fc, sum string, pkt Packet, kind PacketKind, opt DescribeOptions, isErr bool) {
	if c.host == nil {
		return
	}
	rawHex, _ := MaskPacketForLog(pkt, kind)
	fields := DescribePacket(pkt, kind, opt)
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) dialAndAuth(cfg ClientConfig) (conn net.Conn, connID uint32, ver, db string, st uint16, depEOF bool, err error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	conn, err = net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, 0, "", "", 0, false, err
	}
	peer := conn.RemoteAddr().String()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()

	// 1. Read HandshakeV10
	hsPkt, err := ReadPacket(conn)
	if err != nil {
		return nil, 0, "", "", 0, false, err
	}
	c.rxCount.Add(1)
	if len(hsPkt.Payload) > 0 && hsPkt.Payload[0] == PktERR {
		er, _ := DecodeERRPacket(hsPkt.Payload)
		c.logPkt(core.DirRX, peer, "ERR", er.Message, hsPkt, KindERR, DescribeOptions{}, true)
		return nil, 0, "", "", 0, false, fmt.Errorf("#%d (%s): %s", er.ErrorCode, er.SQLState, er.Message)
	}
	hs, err := DecodeHandshakeV10(hsPkt.Payload)
	if err != nil {
		c.logPkt(core.DirRX, peer, "HandshakeV10", err.Error(), hsPkt, KindHandshakeV10, DescribeOptions{}, true)
		return nil, 0, "", "", 0, false, err
	}
	c.logPkt(core.DirRX, peer, "HandshakeV10",
		fmt.Sprintf(core.Tr("收到 HandshakeV10 (%s, connID=%d)", "Received HandshakeV10 (%s, connID=%d)"), hs.ServerVersion, hs.ConnectionID),
		hsPkt, KindHandshakeV10, DescribeOptions{}, false)

	// Negotiate capabilities (never request CLIENT_SSL)
	wantCaps := CapLongPassword | CapFoundRows | CapLongFlag | CapProtocol41 | CapTransactions |
		CapSecureConnection | CapMultiResults | CapPSMultiResults | CapPluginAuth | CapPluginAuthLenEncClientData | CapDeprecateEOF
	if cfg.Database != "" {
		wantCaps |= CapConnectWithDB
	}
	caps := wantCaps & hs.CapabilityFlags
	if hs.CapabilityFlags&CapProtocol41 == 0 {
		return nil, 0, "", "", 0, false, errors.New(core.Tr("服务端不支持 CLIENT_PROTOCOL_41", "Server does not support CLIENT_PROTOCOL_41"))
	}
	depEOF = caps&CapDeprecateEOF != 0

	// 2. Send HandshakeResponse41 (redacted in logs!)
	authResp := ScrambleNativePassword(hs.AuthPluginData[:], cfg.Password)
	loginReq := HandshakeResponse41{
		CapabilityFlags: caps,
		MaxPacketSize:   MaxPacketPayload,
		CharacterSet:    byte(cfg.CharsetID),
		User:            cfg.User,
		AuthResponse:    authResp,
		Database:        cfg.Database,
		AuthPluginName:  DefaultAuthPlugin,
	}
	loginPkt, seq := MakePacket(hsPkt.SeqID+1, EncodeHandshakeResponse41(loginReq))
	if _, err = conn.Write(loginPkt.Raw); err != nil {
		return nil, 0, "", "", 0, false, err
	}
	c.txCount.Add(1)
	c.logPkt(core.DirTX, peer, "HandshakeResp41",
		fmt.Sprintf(core.Tr("发送登录请求 user=%s db=%s (密码响应已脱敏)", "Sent login user=%s db=%s (auth redacted)"), cfg.User, cfg.Database),
		loginPkt, KindHandshakeResponse41, DescribeOptions{}, false)

	// 3. Read Auth Result (OK, ERR, or AuthSwitchRequest 0xFE)
	for switches := 0; switches < 5; switches++ {
		apkt, rerr := ReadPacket(conn)
		if rerr != nil {
			return nil, 0, "", "", 0, false, rerr
		}
		c.rxCount.Add(1)
		if len(apkt.Payload) == 0 {
			return nil, 0, "", "", 0, false, errors.New(core.Tr("认证应答为空", "Empty auth reply packet"))
		}
		switch apkt.Payload[0] {
		case PktOK:
			okP, _ := DecodeOKPacket(apkt.Payload)
			c.logPkt(core.DirRX, peer, "OK", fmt.Sprintf(core.Tr("认证成功 (%s)", "Auth OK (%s)"), formatStatusFlags(okP.StatusFlags)), apkt, KindOK, DescribeOptions{}, false)
			_ = conn.SetDeadline(time.Time{})
			return conn, hs.ConnectionID, hs.ServerVersion, cfg.Database, okP.StatusFlags, depEOF, nil

		case PktERR:
			er, _ := DecodeERRPacket(apkt.Payload)
			c.logPkt(core.DirRX, peer, "ERR", fmt.Sprintf("ERR #%d: %s", er.ErrorCode, er.Message), apkt, KindERR, DescribeOptions{}, true)
			return nil, 0, "", "", 0, false, fmt.Errorf("#%d (%s): %s", er.ErrorCode, er.SQLState, er.Message)

		case PktEOF:
			sw, serr := DecodeAuthSwitchRequest(apkt.Payload)
			if serr != nil {
				c.logPkt(core.DirRX, peer, "AuthSwitchReq", serr.Error(), apkt, KindAuthSwitchRequest, DescribeOptions{}, true)
				return nil, 0, "", "", 0, false, serr
			}
			c.logPkt(core.DirRX, peer, "AuthSwitchReq",
				fmt.Sprintf(core.Tr("收到 AuthSwitchRequest -> %s", "Received AuthSwitchRequest -> %s"), sw.PluginName),
				apkt, KindAuthSwitchRequest, DescribeOptions{}, false)
			swResp := ScrambleNativePassword(sw.AuthData, cfg.Password)
			swPkt, nextSeq := MakePacket(apkt.SeqID+1, swResp)
			seq = nextSeq
			_ = seq
			if _, werr := conn.Write(swPkt.Raw); werr != nil {
				return nil, 0, "", "", 0, false, werr
			}
			c.txCount.Add(1)
			c.logPkt(core.DirTX, peer, "AuthSwitchResp",
				core.Tr("发送 AuthSwitchResponse (已脱敏)", "Sent AuthSwitchResponse (redacted)"),
				swPkt, KindAuthSwitchResponse, DescribeOptions{}, false)
			continue

		default:
			return nil, 0, "", "", 0, false, fmt.Errorf(core.Tr("未知认证应答字节: 0x%02X", "Unexpected auth reply byte: 0x%02X"), apkt.Payload[0])
		}
	}
	return nil, 0, "", "", 0, false, errors.New(core.Tr("AuthSwitchRequest 次数超限", "Too many AuthSwitchRequest rounds"))
}

// Start dials, completes MySQL v10 handshake, and launches background readLoop/reconnectLoop.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	conn, connID, ver, db, st, depEOF, err := c.dialAndAuth(cfg)
	if err != nil {
		c.errCount.Add(1)
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		peer := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接/登录 MySQL %s 失败: %v", "Failed to connect/login MySQL %s: %v"), peer, err), peer, true)
		c.emitStatus()
		return err
	}

	peer := conn.RemoteAddr().String()
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.conn = conn
	c.peer = peer
	c.connID = connID
	c.serverVer = ver
	c.database = db
	c.statusFlags = st
	c.deprecateEOF = depEOF
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接并登录 MySQL %s (connID=%d, db=%s)", "Connected and logged into MySQL %s (connID=%d, db=%s)"), peer, connID, db), peer, false)
	c.emitStatus()
	return nil
}

// Stop sends COM_QUIT gracefully, terminates background loops, and closes the socket.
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

	if conn != nil {
		qPkt, _ := MakePacket(0, []byte{ComQuit})
		_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = conn.Write(qPkt.Raw)
		c.txCount.Add(1)
		c.logPkt(core.DirTX, peer, "COM_QUIT", core.Tr("发送 COM_QUIT 断开会话", "Sent COM_QUIT"), qPkt, KindCommand, DescribeOptions{}, false)
	}
	if stopCh != nil {
		close(stopCh)
	}
	c.failPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("MySQL 客户端已停止", "MySQL client stopped"), peer, false)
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
		pkt, err := ReadPacket(conn)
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
			case ch <- pktEvent{pkt: pkt}:
			default:
			}
		} else {
			c.logPkt(core.DirRX, peer, "ASYNC",
				fmt.Sprintf(core.Tr("收到异步报文 (%d B)", "Received unsolicited packet (%d B)"), len(pkt.Payload)),
				pkt, KindAuto, DescribeOptions{}, false)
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
			conn, connID, ver, db, st, depEOF, err := c.dialAndAuth(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				if cfg.AutoReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重连 MySQL 失败: %v", "Reconnect MySQL failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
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
			c.connID = connID
			c.serverVer = ver
			c.database = db
			c.statusFlags = st
			c.deprecateEOF = depEOF
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, peer, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已重连并重新登录 MySQL %s (connID=%d)", "Reconnected and logged into MySQL %s (connID=%d)"), peer, connID), peer, false)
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
		case ch <- pktEvent{err: err}:
		default:
		}
	}
}

func (c *Client) beginExchange() (net.Conn, string, chan pktEvent, chan struct{}, time.Duration, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return nil, "", nil, nil, 0, errors.New(core.Tr("未连接 MySQL 服务端", "Not connected to MySQL server"))
	}
	if timeout < 500*time.Millisecond {
		timeout = 5 * time.Second
	}
	ch := make(chan pktEvent, 128)
	c.respMu.Lock()
	c.pendingCh = ch
	c.respMu.Unlock()
	return conn, peer, ch, stopCh, timeout, nil
}

func (c *Client) endExchange(ch chan pktEvent) {
	c.respMu.Lock()
	if c.pendingCh == ch {
		c.pendingCh = nil
	}
	c.respMu.Unlock()
}

func (c *Client) waitPacket(ch chan pktEvent, stopCh chan struct{}, timeout time.Duration) (Packet, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		return ev.pkt, ev.err
	case <-timer.C:
		c.errCount.Add(1)
		return Packet{}, fmt.Errorf(core.Tr("等待 MySQL 应答超时 (%s)", "Timed out waiting for MySQL response (%s)"), timeout)
	case <-stopCh:
		return Packet{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) sendCmdPacket(conn net.Conn, peer string, payload []byte, fc, sum string, opt DescribeOptions) error {
	pkt, _ := MakePacket(0, payload)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(pkt.Raw)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	c.txCount.Add(1)
	c.logPkt(core.DirTX, peer, fc, sum, pkt, KindCommand, opt, false)
	return nil
}

func (c *Client) setStatusFlags(st uint16) {
	c.mu.Lock()
	c.statusFlags = st
	c.mu.Unlock()
	c.emitStatus()
}

func (c *Client) readResultPackets(peer string, ch chan pktEvent, stopCh chan struct{}, timeout time.Duration, binaryRows bool, start time.Time) (ClientQueryResult, error) {
	res := ClientQueryResult{
		Columns:     []string{},
		ColumnTypes: []string{},
		Rows:        [][]string{},
	}
	c.mu.RLock()
	depEOF := c.deprecateEOF
	c.mu.RUnlock()

	first, err := c.waitPacket(ch, stopCh, timeout)
	if err != nil {
		return res, err
	}
	res.DurationMs = time.Since(start).Milliseconds()
	if len(first.Payload) == 0 {
		res.Error = "Empty response packet"
		return res, nil
	}

	switch first.Payload[0] {
	case PktOK:
		okP, derr := DecodeOKPacket(first.Payload)
		res.RawHex, _ = MaskPacketForLog(first, KindOK)
		res.Fields = DescribePacket(first, KindOK, DescribeOptions{})
		if derr != nil {
			res.Error = derr.Error()
			c.logPkt(core.DirRX, peer, "OK", derr.Error(), first, KindOK, DescribeOptions{}, true)
			return res, nil
		}
		res.AffectedRows = okP.AffectedRows
		res.LastInsertID = okP.LastInsertID
		res.StatusFlags = okP.StatusFlags
		res.StatusText = formatStatusFlags(okP.StatusFlags)
		res.InTrans = okP.StatusFlags&StatusInTrans != 0
		res.Info = okP.Info
		c.setStatusFlags(okP.StatusFlags)
		c.logPkt(core.DirRX, peer, "OK", fmt.Sprintf("OK (affected=%d, insertID=%d, %s)", okP.AffectedRows, okP.LastInsertID, res.StatusText), first, KindOK, DescribeOptions{}, false)
		return res, nil

	case PktERR:
		er, _ := DecodeERRPacket(first.Payload)
		res.RawHex, _ = MaskPacketForLog(first, KindERR)
		res.Fields = DescribePacket(first, KindERR, DescribeOptions{})
		res.ErrCode = er.ErrorCode
		res.SQLState = er.SQLState
		res.Error = fmt.Sprintf("#%d (%s): %s", er.ErrorCode, er.SQLState, er.Message)
		c.errCount.Add(1)
		c.logPkt(core.DirRX, peer, "ERR", res.Error, first, KindERR, DescribeOptions{}, true)
		return res, nil
	}

	// Resultset: column count
	colCount, _, _, derr := ReadLenEncInt(first.Payload)
	if derr != nil {
		res.Error = derr.Error()
		c.logPkt(core.DirRX, peer, "ColCount", derr.Error(), first, KindColCount, DescribeOptions{}, true)
		return res, nil
	}
	res.RawHex, _ = MaskPacketForLog(first, KindColCount)
	res.Fields = DescribePacket(first, KindColCount, DescribeOptions{})
	c.logPkt(core.DirRX, peer, "ColCount", fmt.Sprintf(core.Tr("结果集列数: %d", "Resultset columns: %d"), colCount), first, KindColCount, DescribeOptions{}, false)

	cols := make([]ColumnDef, 0, colCount)
	for i := uint64(0); i < colCount; i++ {
		cp, rerr := c.waitPacket(ch, stopCh, timeout)
		if rerr != nil {
			return res, rerr
		}
		cd, cdErr := DecodeColumnDef41(cp.Payload)
		if cdErr != nil {
			res.Error = cdErr.Error()
			c.logPkt(core.DirRX, peer, "ColDef41", cdErr.Error(), cp, KindColDef41, DescribeOptions{}, true)
			return res, nil
		}
		cols = append(cols, cd)
		res.Columns = append(res.Columns, cd.Name)
		res.ColumnTypes = append(res.ColumnTypes, cd.Friendly)
		c.logPkt(core.DirRX, peer, "ColDef41", fmt.Sprintf("Column %s (%s)", cd.Name, cd.Friendly), cp, KindColDef41, DescribeOptions{}, false)
	}

	if !depEOF {
		ep, rerr := c.waitPacket(ch, stopCh, timeout)
		if rerr != nil {
			return res, rerr
		}
		e, _ := DecodeEOFPacket(ep.Payload)
		c.setStatusFlags(e.StatusFlags)
		c.logPkt(core.DirRX, peer, "EOF", fmt.Sprintf("EOF (%s)", formatStatusFlags(e.StatusFlags)), ep, KindEOF, DescribeOptions{}, false)
	}

	for {
		rp, rerr := c.waitPacket(ch, stopCh, timeout)
		if rerr != nil {
			return res, rerr
		}
		if len(rp.Payload) > 0 && rp.Payload[0] == PktERR {
			er, _ := DecodeERRPacket(rp.Payload)
			res.ErrCode = er.ErrorCode
			res.SQLState = er.SQLState
			res.Error = fmt.Sprintf("#%d (%s): %s", er.ErrorCode, er.SQLState, er.Message)
			c.errCount.Add(1)
			c.logPkt(core.DirRX, peer, "ERR", res.Error, rp, KindERR, DescribeOptions{}, true)
			break
		}
		if IsTerminatorEOFOrOK(rp.Payload, depEOF) {
			if depEOF {
				okP, _ := DecodeOKPacket(rp.Payload)
				res.StatusFlags = okP.StatusFlags
				c.setStatusFlags(okP.StatusFlags)
				c.logPkt(core.DirRX, peer, "OK_EOF", fmt.Sprintf("OK(0xFE) %s", formatStatusFlags(okP.StatusFlags)), rp, KindOK, DescribeOptions{}, false)
			} else {
				e, _ := DecodeEOFPacket(rp.Payload)
				res.StatusFlags = e.StatusFlags
				c.setStatusFlags(e.StatusFlags)
				c.logPkt(core.DirRX, peer, "EOF", fmt.Sprintf("EOF (%s)", formatStatusFlags(e.StatusFlags)), rp, KindEOF, DescribeOptions{}, false)
			}
			res.StatusText = formatStatusFlags(res.StatusFlags)
			res.InTrans = res.StatusFlags&StatusInTrans != 0
			break
		}
		if binaryRows {
			vals, brErr := DecodeBinaryRow(rp.Payload, cols)
			if brErr != nil {
				res.Error = brErr.Error()
				c.logPkt(core.DirRX, peer, "BinaryRow", brErr.Error(), rp, KindBinaryRow, DescribeOptions{Cols: cols}, true)
				return res, nil
			}
			res.Rows = append(res.Rows, vals)
			c.logPkt(core.DirRX, peer, "BinaryRow", fmt.Sprintf("BinaryRow (%d cols)", len(vals)), rp, KindBinaryRow, DescribeOptions{Cols: cols}, false)
		} else {
			vals, trErr := DecodeTextRow(rp.Payload, len(cols))
			if trErr != nil {
				res.Error = trErr.Error()
				c.logPkt(core.DirRX, peer, "TextRow", trErr.Error(), rp, KindTextRow, DescribeOptions{Cols: cols}, true)
				return res, nil
			}
			res.Rows = append(res.Rows, vals)
			c.logPkt(core.DirRX, peer, "TextRow", fmt.Sprintf("TextRow (%d cols)", len(vals)), rp, KindTextRow, DescribeOptions{Cols: cols}, false)
		}
	}
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

// Ping sends COM_PING (0x0E).
func (c *Client) Ping() (ClientQueryResult, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	conn, peer, ch, stopCh, timeout, err := c.beginExchange()
	if err != nil {
		return ClientQueryResult{}, err
	}
	defer c.endExchange(ch)
	start := time.Now()
	if err := c.sendCmdPacket(conn, peer, []byte{ComPing}, "COM_PING", "COM_PING", DescribeOptions{}); err != nil {
		return ClientQueryResult{}, err
	}
	return c.readResultPackets(peer, ch, stopCh, timeout, false, start)
}

// InitDB sends COM_INIT_DB (0x02).
func (c *Client) InitDB(db string) (ClientQueryResult, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	conn, peer, ch, stopCh, timeout, err := c.beginExchange()
	if err != nil {
		return ClientQueryResult{}, err
	}
	defer c.endExchange(ch)
	start := time.Now()
	pl := append([]byte{ComInitDB}, db...)
	if err := c.sendCmdPacket(conn, peer, pl, "COM_INIT_DB", fmt.Sprintf("COM_INIT_DB: %s", db), DescribeOptions{}); err != nil {
		return ClientQueryResult{}, err
	}
	res, err := c.readResultPackets(peer, ch, stopCh, timeout, false, start)
	if err == nil && res.Error == "" {
		c.mu.Lock()
		c.database = db
		c.mu.Unlock()
		c.emitStatus()
	}
	return res, err
}

// Query sends COM_QUERY (0x03).
func (c *Client) Query(sqlText string) (ClientQueryResult, error) {
	if strings.TrimSpace(sqlText) == "" {
		return ClientQueryResult{}, errors.New(core.Tr("SQL 语句不能为空", "SQL statement cannot be empty"))
	}
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	conn, peer, ch, stopCh, timeout, err := c.beginExchange()
	if err != nil {
		return ClientQueryResult{}, err
	}
	defer c.endExchange(ch)
	start := time.Now()
	pl := append([]byte{ComQuery}, sqlText...)
	if err := c.sendCmdPacket(conn, peer, pl, "COM_QUERY", fmt.Sprintf("COM_QUERY: %s", previewText(sqlText, 120)), DescribeOptions{}); err != nil {
		return ClientQueryResult{}, err
	}
	res, err := c.readResultPackets(peer, ch, stopCh, timeout, false, start)
	if err == nil && res.Error == "" && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(sqlText)), "USE ") {
		parts := strings.Fields(strings.TrimSuffix(strings.TrimSpace(sqlText), ";"))
		if len(parts) >= 2 {
			c.mu.Lock()
			c.database = strings.ToLower(stripBackticks(parts[1]))
			c.mu.Unlock()
			c.emitStatus()
		}
	}
	return res, err
}

// Prepare sends COM_STMT_PREPARE (0x16).
func (c *Client) Prepare(sqlText string) (PrepareResult, error) {
	if strings.TrimSpace(sqlText) == "" {
		return PrepareResult{}, errors.New(core.Tr("SQL 语句不能为空", "SQL statement cannot be empty"))
	}
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	conn, peer, ch, stopCh, timeout, err := c.beginExchange()
	if err != nil {
		return PrepareResult{}, err
	}
	defer c.endExchange(ch)
	c.mu.RLock()
	depEOF := c.deprecateEOF
	c.mu.RUnlock()

	start := time.Now()
	pl := append([]byte{ComStmtPrepare}, sqlText...)
	if err := c.sendCmdPacket(conn, peer, pl, "COM_STMT_PREPARE", fmt.Sprintf("COM_STMT_PREPARE: %s", previewText(sqlText, 120)), DescribeOptions{}); err != nil {
		return PrepareResult{}, err
	}
	first, err := c.waitPacket(ch, stopCh, timeout)
	if err != nil {
		return PrepareResult{}, err
	}
	if len(first.Payload) > 0 && first.Payload[0] == PktERR {
		er, _ := DecodeERRPacket(first.Payload)
		c.errCount.Add(1)
		c.logPkt(core.DirRX, peer, "ERR", er.Message, first, KindERR, DescribeOptions{}, true)
		return PrepareResult{Error: fmt.Sprintf("#%d (%s): %s", er.ErrorCode, er.SQLState, er.Message), DurationMs: time.Since(start).Milliseconds()}, nil
	}
	okP, err := DecodeStmtPrepareOK(first.Payload)
	if err != nil {
		c.logPkt(core.DirRX, peer, "PREPARE_OK", err.Error(), first, KindStmtPrepareOK, DescribeOptions{}, true)
		return PrepareResult{}, err
	}
	c.logPkt(core.DirRX, peer, "PREPARE_OK", fmt.Sprintf("PREPARE_OK stmt=%d cols=%d params=%d", okP.StmtID, okP.NumColumns, okP.NumParams), first, KindStmtPrepareOK, DescribeOptions{}, false)

	if okP.NumParams > 0 {
		for i := uint16(0); i < okP.NumParams; i++ {
			pp, rerr := c.waitPacket(ch, stopCh, timeout)
			if rerr != nil {
				return PrepareResult{}, rerr
			}
			c.logPkt(core.DirRX, peer, "ParamDef", fmt.Sprintf("Param[%d]", i), pp, KindColDef41, DescribeOptions{}, false)
		}
		if !depEOF {
			ep, rerr := c.waitPacket(ch, stopCh, timeout)
			if rerr != nil {
				return PrepareResult{}, rerr
			}
			c.logPkt(core.DirRX, peer, "EOF", "EOF (after params)", ep, KindEOF, DescribeOptions{}, false)
		}
	}
	colNames := make([]string, 0, okP.NumColumns)
	if okP.NumColumns > 0 {
		for i := uint16(0); i < okP.NumColumns; i++ {
			cp, rerr := c.waitPacket(ch, stopCh, timeout)
			if rerr != nil {
				return PrepareResult{}, rerr
			}
			cd, _ := DecodeColumnDef41(cp.Payload)
			colNames = append(colNames, cd.Name)
			c.logPkt(core.DirRX, peer, "ColDef41", fmt.Sprintf("Column %s", cd.Name), cp, KindColDef41, DescribeOptions{}, false)
		}
		if !depEOF {
			ep, rerr := c.waitPacket(ch, stopCh, timeout)
			if rerr != nil {
				return PrepareResult{}, rerr
			}
			c.logPkt(core.DirRX, peer, "EOF", "EOF (after cols)", ep, KindEOF, DescribeOptions{}, false)
		}
	}
	return PrepareResult{
		StmtID:     okP.StmtID,
		NumParams:  okP.NumParams,
		NumColumns: okP.NumColumns,
		Columns:    colNames,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

func buildStmtParam(in StmtParamInput) StmtParam {
	switch strings.ToLower(strings.TrimSpace(in.Type)) {
	case "null":
		return StmtParam{Type: FieldTypeNULL, IsNull: true}
	case "int":
		n, _ := strconv.ParseInt(strings.TrimSpace(in.Value), 10, 64)
		return StmtParam{Type: FieldTypeLongLong, Value: n}
	case "float":
		f, _ := strconv.ParseFloat(strings.TrimSpace(in.Value), 64)
		return StmtParam{Type: FieldTypeDouble, Value: f}
	default:
		return StmtParam{Type: FieldTypeVarString, Value: in.Value}
	}
}

// ExecuteStmt sends COM_STMT_EXECUTE (0x17) and decodes OK/ERR or Binary Protocol Resultset.
func (c *Client) ExecuteStmt(stmtID uint32, inputs []StmtParamInput) (ClientQueryResult, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	conn, peer, ch, stopCh, timeout, err := c.beginExchange()
	if err != nil {
		return ClientQueryResult{}, err
	}
	defer c.endExchange(ch)

	params := make([]StmtParam, len(inputs))
	for i, in := range inputs {
		params[i] = buildStmtParam(in)
	}
	start := time.Now()
	pl := EncodeStmtExecute(stmtID, params)
	if err := c.sendCmdPacket(conn, peer, pl, "COM_STMT_EXECUTE", fmt.Sprintf("COM_STMT_EXECUTE stmt=%d (%d params)", stmtID, len(params)), DescribeOptions{ParamCount: len(params)}); err != nil {
		return ClientQueryResult{}, err
	}
	return c.readResultPackets(peer, ch, stopCh, timeout, true, start)
}

// CloseStmt sends COM_STMT_CLOSE (0x19), which has no response packet per MySQL spec.
func (c *Client) CloseStmt(stmtID uint32) error {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("未连接 MySQL 服务端", "Not connected to MySQL server"))
	}
	var pl [5]byte
	pl[0] = ComStmtClose
	binary.LittleEndian.PutUint32(pl[1:5], stmtID)
	return c.sendCmdPacket(conn, peer, pl[:], "COM_STMT_CLOSE", fmt.Sprintf("COM_STMT_CLOSE stmt=%d", stmtID), DescribeOptions{})
}

// SendRawHex writes raw MySQL frame bytes (optionally wrapped in a 4B header) and reads one reply if received.
func (c *Client) SendRawHex(hexStr string, wrapHeader bool, seqID byte) (ClientQueryResult, error) {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return ClientQueryResult{}, err
	}
	if len(raw) == 0 {
		return ClientQueryResult{}, errors.New(core.Tr("HEX 内容不能为空", "HEX payload cannot be empty"))
	}
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	conn, peer, ch, stopCh, _, err := c.beginExchange()
	if err != nil {
		return ClientQueryResult{}, err
	}
	defer c.endExchange(ch)

	start := time.Now()
	var wire []byte
	var logPkt Packet
	if wrapHeader {
		logPkt, _ = MakePacket(seqID, raw)
		wire = logPkt.Raw
	} else {
		wire = raw
		if len(raw) >= PacketHeaderLen {
			logPkt = Packet{SeqID: raw[3], Payload: raw[4:], Raw: raw, Chunks: 1}
		} else {
			logPkt = Packet{Payload: raw, Raw: raw, Chunks: 1}
		}
	}
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err = conn.Write(wire)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.markDisconnected(conn, err)
		return ClientQueryResult{}, err
	}
	c.txCount.Add(1)
	c.logPkt(core.DirTX, peer, "RAW", fmt.Sprintf("RAW (%d B)", len(wire)), logPkt, KindCommand, DescribeOptions{}, false)

	resp, rerr := c.waitPacket(ch, stopCh, 1500*time.Millisecond)
	if rerr != nil {
		return ClientQueryResult{DurationMs: time.Since(start).Milliseconds(), Info: rerr.Error()}, nil
	}
	kind := KindAuto
	if len(resp.Payload) > 0 && resp.Payload[0] == PktERR {
		kind = KindERR
	} else if len(resp.Payload) > 0 && resp.Payload[0] == PktOK {
		kind = KindOK
	}
	rawHex, _ := MaskPacketForLog(resp, kind)
	fields := DescribePacket(resp, kind, DescribeOptions{})
	c.logPkt(core.DirRX, peer, "RAW_REPLY", fmt.Sprintf("RAW_REPLY (%d B)", len(resp.Payload)), resp, kind, DescribeOptions{}, kind == KindERR)
	return ClientQueryResult{
		DurationMs: time.Since(start).Milliseconds(),
		RawHex:     rawHex,
		Fields:     fields,
	}, nil
}
