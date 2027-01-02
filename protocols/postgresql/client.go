package postgresql

import (
	"encoding/hex"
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

// ClientStatus exposes PostgreSQL v3 client runtime state.
type ClientStatus struct {
	State             string            `json:"state"`
	Connected         bool              `json:"connected"`
	Peer              string            `json:"peer"`
	Database          string            `json:"database"`
	UserName          string            `json:"userName"`
	ServerVersion     string            `json:"serverVersion"`
	AuthMethod        string            `json:"authMethod"`
	TxState           string            `json:"txState"`
	BackendPID        uint32            `json:"backendPid"`
	SSLReply          string            `json:"sslReply"`
	LastError         string            `json:"lastError"`
	Params            map[string]string `json:"params"`
	TXCount           uint64            `json:"txCount"`
	RXCount           uint64            `json:"rxCount"`
	ErrCount          uint64            `json:"errCount"`
	ReconnectAttempts uint64            `json:"reconnectAttempts"`
}

// ClientQueryResult is returned to the GUI for Simple/Extended queries and raw HEX frames.
type ClientQueryResult struct {
	Mode        string             `json:"mode"` // simple | extended | raw
	Columns     []string           `json:"columns"`
	ColumnTypes []string           `json:"columnTypes"`
	Rows        [][]string         `json:"rows"`
	Tag         string             `json:"tag"`
	TxState     string             `json:"txState"`
	Notices     []string           `json:"notices,omitempty"`
	Error       string             `json:"error,omitempty"`
	SQLState    string             `json:"sqlState,omitempty"`
	Suspended   bool               `json:"suspended,omitempty"`
	DurationMs  int64              `json:"durationMs"`
	RawHex      string             `json:"rawHex"`
	Fields      []core.FieldDetail `json:"fields,omitempty"`
}

// ExtendedParamInput describes a text or NULL parameter passed from UI/tests.
type ExtendedParamInput struct {
	Value  string `json:"value"`
	IsNull bool   `json:"isNull"`
	OID    uint32 `json:"oid,omitempty"`
}

type msgEvent struct {
	msg Message
	err error
}

// Client implements a managed PostgreSQL v3 plaintext TCP client with background
// idle-disconnect detection, automatic/manual reconnection, Simple & Extended Query,
// SSLRequest probe, and CancelRequest support.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	peer        string
	database    string
	serverVer   string
	authMethod  string
	txState     byte
	backendPID  uint32
	secretKey   []byte
	sslReply    string
	params      map[string]string
	state       string
	lastError   string
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup

	opMu      sync.Mutex
	respMu    sync.Mutex
	respCh    chan msgEvent
	writeMu   sync.Mutex

	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient constructs a stopped PostgreSQL v3 client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:    host,
		cfg:     DefaultClientConfig(),
		txState: TxIdle,
		params:  make(map[string]string),
		state:   core.ConnStateStopped,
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
	pc := make(map[string]string, len(c.params))
	for k, v := range c.params {
		pc[k] = v
	}
	tx := string(TxIdle)
	if c.txState != 0 {
		tx = string(c.txState)
	}
	return ClientStatus{
		State:             c.state,
		Connected:         c.conn != nil,
		Peer:              c.peer,
		Database:          c.database,
		UserName:          c.cfg.UserName,
		ServerVersion:     c.serverVer,
		AuthMethod:        c.authMethod,
		TxState:           tx,
		BackendPID:        c.backendPID,
		SSLReply:          c.sslReply,
		LastError:         c.lastError,
		Params:            pc,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("postgresql:client", c.Status())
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

func (c *Client) logMsg(dir core.Direction, peer, fc, sum string, msg Message, isFrontend, isErr bool) {
	if c.host == nil {
		return
	}
	rawHex, _ := MaskMessageForLog(msg, isFrontend)
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    rawHex,
		Fields:    DescribeMessage(msg, isFrontend),
		IsError:   isErr,
	})
}

func (c *Client) logStartup(dir core.Direction, peer, fc, sum string, sp StartupPacket, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    formatHexLimit(sp.Raw),
		Fields:    DescribeStartupPacket(sp),
		IsError:   isErr,
	})
}

func (c *Client) logSingleByte(dir core.Direction, peer, fc, sum string, b byte, reqKind string) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    fmt.Sprintf("%02X", b),
		Fields:    DescribeSingleByteReply(b, reqKind),
	})
}

type handshakeInfo struct {
	conn       net.Conn
	peer       string
	serverVer  string
	authMethod string
	txState    byte
	pid        uint32
	secretKey  []byte
	sslReply   string
	params     map[string]string
}

func (c *Client) dialAndHandshake(cfg ClientConfig) (handshakeInfo, error) {
	var hi handshakeInfo
	hi.params = make(map[string]string)
	hi.txState = TxIdle

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return hi, err
	}
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()
	peer := conn.RemoteAddr().String()
	hi.conn = conn
	hi.peer = peer
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Optional SSLRequest probe.
	if cfg.SendSSLProbe {
		sp := EncodeSSLRequest()
		if _, err = conn.Write(sp.Raw); err != nil {
			return hi, err
		}
		c.txCount.Add(1)
		c.logStartup(core.DirTX, peer, "SSLRequest",
			core.Tr("发送 SSLRequest 探测 (80877103)", "Sent SSLRequest probe (80877103)"), sp, false)
		var b [1]byte
		if _, err = io.ReadFull(conn, b[:]); err != nil {
			return hi, err
		}
		c.rxCount.Add(1)
		hi.sslReply = string(b[0])
		c.logSingleByte(core.DirRX, peer, "SSL_REPLY",
			fmt.Sprintf(core.Tr("收到 SSL 探测回复 %q", "Received SSL probe reply %q"), b[0]), b[0], "SSLRequest")
		if b[0] == 'S' {
			err = errors.New(core.Tr("服务端要求 SSL/TLS 加密，但当前客户端仅支持明文", "Server accepted SSL/TLS; client supports plaintext only"))
			return hi, err
		}
	}

	// Send StartupMessage.
	params := map[string]string{
		"user":             cfg.UserName,
		"database":         cfg.Database,
		"client_encoding":  "UTF8",
		"application_name": cfg.AppName,
	}
	startup := EncodeStartupMessage(params, "user", "database", "client_encoding", "application_name")
	if _, err = conn.Write(startup.Raw); err != nil {
		return hi, err
	}
	c.txCount.Add(1)
	c.logStartup(core.DirTX, peer, "StartupMessage",
		fmt.Sprintf(core.Tr("发送 StartupMessage v3.0 user=%s db=%s", "Sent StartupMessage v3.0 user=%s db=%s"), cfg.UserName, cfg.Database),
		startup, false)

	// Read Auth / ParameterStatus / BackendKeyData / ReadyForQuery loop.
	for {
		var m Message
		m, err = ReadMessage(conn)
		if err != nil {
			return hi, err
		}
		c.rxCount.Add(1)
		switch m.Type {
		case MsgAuth:
			code, salt, _, derr := DecodeAuthPayload(m.Payload)
			if derr != nil {
				err = derr
				return hi, err
			}
			c.logMsg(core.DirRX, peer, "Auth", authCodeName(code), m, false, false)
			switch code {
			case AuthOK:
				if hi.authMethod == "" {
					hi.authMethod = AuthModeTrust
				}
			case AuthCleartextPassword:
				hi.authMethod = AuthModeCleartext
				pwMsg := EncodePasswordMessage(cfg.Password)
				if _, err = conn.Write(pwMsg.Raw); err != nil {
					return hi, err
				}
				c.txCount.Add(1)
				c.logMsg(core.DirTX, peer, "PasswordMessage",
					core.Tr("发送明文 PasswordMessage（已脱敏）", "Sent cleartext PasswordMessage (redacted)"),
					pwMsg, true, false)
			case AuthMD5Password:
				hi.authMethod = AuthModeMD5
				digest := ComputeMD5Password(cfg.UserName, cfg.Password, salt)
				pwMsg := EncodePasswordMessage(digest)
				if _, err = conn.Write(pwMsg.Raw); err != nil {
					return hi, err
				}
				c.txCount.Add(1)
				c.logMsg(core.DirTX, peer, "PasswordMessage",
					core.Tr("发送 MD5 PasswordMessage（已脱敏）", "Sent MD5 PasswordMessage (redacted)"),
					pwMsg, true, false)
			default:
				err = fmt.Errorf(core.Tr("服务端要求未支持的认证方式: %s", "Server requested unsupported auth method: %s"), authCodeName(code))
				return hi, err
			}

		case MsgParamStatus:
			k, v, _ := DecodeParameterStatus(m.Payload)
			hi.params[k] = v
			if k == "server_version" {
				hi.serverVer = v
			}
			c.logMsg(core.DirRX, peer, "ParameterStatus", fmt.Sprintf("ParameterStatus %s=%s", k, v), m, false, false)

		case MsgBackendKeyData:
			pid, key, _ := DecodeBackendKeyData(m.Payload)
			hi.pid = pid
			hi.secretKey = key
			c.logMsg(core.DirRX, peer, "BackendKeyData", fmt.Sprintf("BackendKeyData PID=%d", pid), m, false, false)

		case MsgNoticeResponse:
			pe := DecodeErrorNotice(m.Payload)
			c.logMsg(core.DirRX, peer, "NOTICE", pe.Format(), m, false, false)

		case MsgErrorResponse:
			pe := DecodeErrorNotice(m.Payload)
			c.logMsg(core.DirRX, peer, "ERROR", pe.Format(), m, false, true)
			err = errors.New(pe.Format())
			return hi, err

		case MsgReadyForQuery:
			if len(m.Payload) > 0 {
				hi.txState = m.Payload[0]
			}
			c.logMsg(core.DirRX, peer, "ReadyForQuery",
				fmt.Sprintf("ReadyForQuery (%s)", txStatusDesc(hi.txState)), m, false, false)
			_ = conn.SetDeadline(time.Time{})
			return hi, nil

		default:
			c.logMsg(core.DirRX, peer, backendTypeName(m.Type),
				fmt.Sprintf("Startup msg %s", backendTypeName(m.Type)), m, false, false)
		}
	}
}

// Start dials, authenticates, and launches background read/reconnect loops.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	hi, err := c.dialAndHandshake(cfg)
	if err != nil {
		c.errCount.Add(1)
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		peer := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 PostgreSQL %s 失败: %v", "Failed to connect PostgreSQL %s: %v"), peer, err), peer, true)
		c.emitStatus()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	c.mu.Lock()
	c.conn = hi.conn
	c.peer = hi.peer
	c.database = cfg.Database
	c.serverVer = hi.serverVer
	c.authMethod = hi.authMethod
	c.txState = hi.txState
	c.backendPID = hi.pid
	c.secretKey = hi.secretKey
	c.sslReply = hi.sslReply
	c.params = hi.params
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(hi.conn, hi.peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 PostgreSQL %s (PID=%d, auth=%s, db=%s)", "Connected to PostgreSQL %s (PID=%d, auth=%s, db=%s)"), hi.peer, hi.pid, hi.authMethod, cfg.Database), hi.peer, false)
	c.emitStatus()
	return nil
}

// Stop sends Terminate ('X'), shuts down background loops, and closes the socket.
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
	c.failPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		term := EncodeTerminate()
		c.writeMu.Lock()
		_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = conn.Write(term.Raw)
		c.writeMu.Unlock()
		c.txCount.Add(1)
		c.logMsg(core.DirTX, peer, "Terminate", core.Tr("发送 Terminate ('X') 关闭连接", "Sent Terminate ('X')"), term, true, false)
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("PostgreSQL 客户端已停止", "PostgreSQL client stopped"), peer, false)
	c.emitStatus()
	return nil
}

// ReconnectNow drops the active socket and triggers immediate reconnect.
func (c *Client) ReconnectNow() error {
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
		m, err := ReadMessage(conn)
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
		ch := c.respCh
		c.respMu.Unlock()
		if ch != nil {
			select {
			case ch <- msgEvent{msg: m}:
			case <-stopCh:
				return
			}
		} else {
			c.logMsg(core.DirRX, peer, backendTypeName(m.Type),
				fmt.Sprintf(core.Tr("收到异步消息 %s", "Received async message %s"), backendTypeName(m.Type)), m, false, false)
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
			hi, err := c.dialAndHandshake(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				if cfg.AutoReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重连 PostgreSQL 失败: %v", "Reconnect PostgreSQL failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
				c.emitStatus()
				if !cfg.AutoReconnect {
					break
				}
				continue
			}

			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = hi.conn.Close()
				return
			}
			c.conn = hi.conn
			c.peer = hi.peer
			c.serverVer = hi.serverVer
			c.authMethod = hi.authMethod
			c.txState = hi.txState
			c.backendPID = hi.pid
			c.secretKey = hi.secretKey
			c.sslReply = hi.sslReply
			c.params = hi.params
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(hi.conn, hi.peer, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已重连 PostgreSQL %s (PID=%d)", "Reconnected to PostgreSQL %s (PID=%d)"), hi.peer, hi.pid), hi.peer, false)
			c.emitStatus()
			break
		}
	}
}

func (c *Client) failPending(err error) {
	c.respMu.Lock()
	ch := c.respCh
	c.respCh = nil
	c.respMu.Unlock()
	if ch != nil {
		select {
		case ch <- msgEvent{err: err}:
		default:
		}
	}
}

func (c *Client) beginResponseStream() chan msgEvent {
	ch := make(chan msgEvent, 128)
	c.respMu.Lock()
	c.respCh = ch
	c.respMu.Unlock()
	return ch
}

func (c *Client) endResponseStream() {
	c.respMu.Lock()
	c.respCh = nil
	c.respMu.Unlock()
}

func (c *Client) sendFrame(conn net.Conn, peer string, msg Message, fc, sum string) error {
	timeout := time.Duration(c.GetConfig().RequestTimeoutMs) * time.Millisecond
	if timeout < 500*time.Millisecond {
		timeout = 5 * time.Second
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(msg.Raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	c.txCount.Add(1)
	c.logMsg(core.DirTX, peer, fc, sum, msg, true, false)
	return nil
}

func (c *Client) collectUntilReady(ch chan msgEvent, peer, mode string, start time.Time, timeout time.Duration) (ClientQueryResult, error) {
	out := ClientQueryResult{
		Mode:        mode,
		Columns:     []string{},
		ColumnTypes: []string{},
		Rows:        [][]string{},
	}
	var cols []ColumnDesc
	var lastRaw []byte
	var lastFields []core.FieldDetail

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(timeout)

		select {
		case ev := <-ch:
			if ev.err != nil {
				return out, ev.err
			}
			m := ev.msg
			lastRaw = append(lastRaw, m.Raw...)
			lastFields = DescribeMessage(m, false)
			switch m.Type {
			case MsgRowDescription:
				var err error
				cols, err = DecodeRowDescription(m.Payload)
				out.Columns = make([]string, len(cols))
				out.ColumnTypes = make([]string, len(cols))
				for i, col := range cols {
					out.Columns[i] = col.Name
					out.ColumnTypes[i] = oidName(col.TypeOID)
				}
				c.logMsg(core.DirRX, peer, "RowDescription", fmt.Sprintf("RowDescription (%d cols)", len(cols)), m, false, err != nil)
			case MsgDataRow:
				cells, _ := DecodeDataRow(m.Payload)
				row := make([]string, len(cells))
				for i, cell := range cells {
					var col ColumnDesc
					if i < len(cols) {
						col = cols[i]
					}
					row[i] = formatDisplayValue(cell, col)
				}
				out.Rows = append(out.Rows, row)
				c.logMsg(core.DirRX, peer, "DataRow", fmt.Sprintf("DataRow (%d cols)", len(cells)), m, false, false)
			case MsgCommandComplete:
				tag, _, _ := DecodeCString(m.Payload)
				out.Tag = tag
				c.logMsg(core.DirRX, peer, "CommandComplete", "CommandComplete: "+tag, m, false, false)
			case MsgEmptyQuery:
				out.Tag = "EMPTY"
				c.logMsg(core.DirRX, peer, "EmptyQuery", "EmptyQueryResponse ('I')", m, false, false)
			case MsgParseComplete:
				c.logMsg(core.DirRX, peer, "ParseComplete", "ParseComplete ('1')", m, false, false)
			case MsgBindComplete:
				c.logMsg(core.DirRX, peer, "BindComplete", "BindComplete ('2')", m, false, false)
			case MsgCloseComplete:
				c.logMsg(core.DirRX, peer, "CloseComplete", "CloseComplete ('3')", m, false, false)
			case MsgNoData:
				c.logMsg(core.DirRX, peer, "NoData", "NoData ('n')", m, false, false)
			case MsgPortalSuspended:
				out.Suspended = true
				c.logMsg(core.DirRX, peer, "PortalSuspended", "PortalSuspended ('s')", m, false, false)
			case MsgParamDesc:
				oids, _ := DecodeParameterDescription(m.Payload)
				c.logMsg(core.DirRX, peer, "ParameterDescription", fmt.Sprintf("ParameterDescription (%d)", len(oids)), m, false, false)
			case MsgParamStatus:
				k, v, _ := DecodeParameterStatus(m.Payload)
				c.mu.Lock()
				c.params[k] = v
				c.mu.Unlock()
				c.logMsg(core.DirRX, peer, "ParameterStatus", fmt.Sprintf("ParameterStatus %s=%s", k, v), m, false, false)
			case MsgNoticeResponse:
				pe := DecodeErrorNotice(m.Payload)
				out.Notices = append(out.Notices, pe.Format())
				c.logMsg(core.DirRX, peer, "NOTICE", pe.Format(), m, false, false)
			case MsgErrorResponse:
				pe := DecodeErrorNotice(m.Payload)
				out.Error = pe.Format()
				out.SQLState = pe.Code
				c.errCount.Add(1)
				c.logMsg(core.DirRX, peer, "ERROR", pe.Format(), m, false, true)
			case MsgReadyForQuery:
				var st byte = TxIdle
				if len(m.Payload) > 0 {
					st = m.Payload[0]
				}
				c.mu.Lock()
				c.txState = st
				c.mu.Unlock()
				out.TxState = string(st)
				out.DurationMs = time.Since(start).Milliseconds()
				out.RawHex = formatHexLimit(lastRaw)
				out.Fields = lastFields
				c.logMsg(core.DirRX, peer, "ReadyForQuery", fmt.Sprintf("ReadyForQuery (%s)", txStatusDesc(st)), m, false, false)
				c.emitStatus()
				return out, nil
			default:
				c.logMsg(core.DirRX, peer, backendTypeName(m.Type), backendTypeName(m.Type), m, false, false)
			}
		case <-timer.C:
			return out, fmt.Errorf(core.Tr("等待 ReadyForQuery 超时 (%s)", "Timed out waiting for ReadyForQuery (%s)"), timeout)
		}
	}
}

// QuerySimple executes SQL using the Simple Query ('Q') message.
func (c *Client) QuerySimple(sqlText string) (ClientQueryResult, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return ClientQueryResult{}, errors.New(core.Tr("未连接 PostgreSQL 服务端", "Not connected to PostgreSQL server"))
	}
	ch := c.beginResponseStream()
	defer c.endResponseStream()

	start := time.Now()
	if err := c.sendFrame(conn, peer, EncodeQuery(sqlText), "Query", "Query: "+previewText(sqlText, 120)); err != nil {
		return ClientQueryResult{}, err
	}
	return c.collectUntilReady(ch, peer, "simple", start, timeout)
}

// QueryExtended executes a single SQL statement through Parse('P')/Bind('B')/Describe('D')/Execute('E')/Close('C')/Sync('S').
func (c *Client) QueryExtended(sqlText string, params []ExtendedParamInput, maxRows int32) (ClientQueryResult, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return ClientQueryResult{}, errors.New(core.Tr("未连接 PostgreSQL 服务端", "Not connected to PostgreSQL server"))
	}
	ch := c.beginResponseStream()
	defer c.endResponseStream()

	paramOIDs := make([]uint32, len(params))
	bindParams := make([]BindParam, len(params))
	for i, p := range params {
		paramOIDs[i] = p.OID
		if p.IsNull {
			bindParams[i] = BindParam{IsNull: true}
		} else {
			bindParams[i] = BindParam{Data: []byte(p.Value), Format: FormatText}
		}
	}

	start := time.Now()
	if err := c.sendFrame(conn, peer, EncodeParse("", sqlText, paramOIDs), "Parse", "Parse: "+previewText(sqlText, 100)); err != nil {
		return ClientQueryResult{}, err
	}
	if err := c.sendFrame(conn, peer, EncodeBind("", "", nil, bindParams, nil), "Bind", fmt.Sprintf("Bind (%d params)", len(bindParams))); err != nil {
		return ClientQueryResult{}, err
	}
	if err := c.sendFrame(conn, peer, EncodeDescribe('P', ""), "Describe", "Describe Portal <unnamed>"); err != nil {
		return ClientQueryResult{}, err
	}
	if err := c.sendFrame(conn, peer, EncodeExecute("", maxRows), "Execute", fmt.Sprintf("Execute maxRows=%d", maxRows)); err != nil {
		return ClientQueryResult{}, err
	}
	if err := c.sendFrame(conn, peer, EncodeClose('P', ""), "Close", "Close Portal <unnamed>"); err != nil {
		return ClientQueryResult{}, err
	}
	if err := c.sendFrame(conn, peer, EncodeSync(), "Sync", "Sync ('S')"); err != nil {
		return ClientQueryResult{}, err
	}
	return c.collectUntilReady(ch, peer, "extended", start, timeout)
}

// SSLProbe opens a short-lived TCP connection, sends SSLRequest (80877103), and returns the reply byte.
func (c *Client) SSLProbe() (string, error) {
	cfg := c.GetConfig()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	peer := conn.RemoteAddr().String()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	sp := EncodeSSLRequest()
	if _, err := conn.Write(sp.Raw); err != nil {
		return "", err
	}
	c.txCount.Add(1)
	c.logStartup(core.DirTX, peer, "SSLRequest",
		core.Tr("发送 SSLRequest 探测 (80877103)", "Sent SSLRequest probe (80877103)"), sp, false)
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return "", err
	}
	c.rxCount.Add(1)
	c.logSingleByte(core.DirRX, peer, "SSL_REPLY",
		fmt.Sprintf(core.Tr("收到 SSLRequest 回复 %q", "Received SSLRequest reply %q"), b[0]), b[0], "SSLRequest")
	c.mu.Lock()
	c.sslReply = string(b[0])
	c.mu.Unlock()
	c.emitStatus()
	return string(b[0]), nil
}

// CancelActiveQuery opens a separate TCP connection and sends CancelRequest for this session's PID/secretKey.
func (c *Client) CancelActiveQuery() error {
	c.mu.RLock()
	cfg := c.cfg
	pid := c.backendPID
	key := append([]byte(nil), c.secretKey...)
	c.mu.RUnlock()
	if pid == 0 {
		return errors.New(core.Tr("尚无有效 BackendKeyData PID", "No valid BackendKeyData PID yet"))
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	peer := conn.RemoteAddr().String()
	sp := EncodeCancelRequest(pid, key)
	if _, err := conn.Write(sp.Raw); err != nil {
		return err
	}
	c.txCount.Add(1)
	c.logStartup(core.DirTX, peer, "CancelRequest",
		fmt.Sprintf(core.Tr("发送 CancelRequest (PID=%d)", "Sent CancelRequest (PID=%d)"), pid), sp, false)
	return nil
}

// SendRawHex sends a raw PostgreSQL v3 typed message (1B type + 4B BE len + body) and waits for ReadyForQuery (unless Sync/Terminate).
func (c *Client) SendRawHex(hexStr string) (ClientQueryResult, error) {
	cleaned := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", "-", "", ":", "", "0x", "", "0X", "").Replace(strings.TrimSpace(hexStr))
	if cleaned == "" {
		return ClientQueryResult{}, errors.New(core.Tr("HEX 报文不能为空", "HEX payload cannot be empty"))
	}
	if len(cleaned)%2 != 0 {
		return ClientQueryResult{}, errors.New(core.Tr("HEX 字符串长度必须为偶数", "HEX string length must be even"))
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return ClientQueryResult{}, fmt.Errorf(core.Tr("解析 HEX 失败: %w", "Failed to parse HEX: %w"), err)
	}
	if len(raw) < 5 {
		return ClientQueryResult{}, errors.New(core.Tr("原始 PostgreSQL 消息至少需要 5 字节（1B 类型 + 4B 长度）", "Raw PostgreSQL message requires at least 5 bytes (1B type + 4B len)"))
	}
	msg := Message{Type: raw[0], Payload: raw[5:], Raw: raw}

	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return ClientQueryResult{}, errors.New(core.Tr("未连接 PostgreSQL 服务端", "Not connected to PostgreSQL server"))
	}
	ch := c.beginResponseStream()
	defer c.endResponseStream()

	start := time.Now()
	if err := c.sendFrame(conn, peer, msg, "RAW_PG", fmt.Sprintf("RAW %s (%d B)", frontendTypeName(msg.Type), len(raw))); err != nil {
		return ClientQueryResult{}, err
	}
	if msg.Type == MsgTerminate {
		return ClientQueryResult{Mode: "raw", Tag: "TERMINATE", DurationMs: time.Since(start).Milliseconds()}, nil
	}
	return c.collectUntilReady(ch, peer, "raw", start, timeout)
}
