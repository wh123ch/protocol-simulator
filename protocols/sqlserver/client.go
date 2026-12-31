package sqlserver

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientStatus exposes SQL Server TDS client runtime state.
type ClientStatus struct {
	State             string `json:"state"`
	Connected         bool   `json:"connected"`
	Peer              string `json:"peer"`
	SPID              uint16 `json:"spid"`
	Database          string `json:"database"`
	ServerVersion     string `json:"serverVersion"`
	PacketSize        int    `json:"packetSize"`
	UserName          string `json:"userName"`
	LastError         string `json:"lastError"`
	TXCount           uint64 `json:"txCount"`
	RXCount           uint64 `json:"rxCount"`
	ErrCount          uint64 `json:"errCount"`
	ReconnectAttempts uint64 `json:"reconnectAttempts"`
}

// ClientQueryResult is returned to the Vue UI for SQL_BATCH, RPC, and ATTENTION calls.
type ClientQueryResult struct {
	Columns      []string       `json:"columns"`
	ColumnTypes  []string       `json:"columnTypes"`
	Rows         [][]string     `json:"rows"`
	RowsAffected uint64         `json:"rowsAffected"`
	ReturnStatus *int32         `json:"returnStatus,omitempty"`
	Database     string         `json:"database,omitempty"`
	Infos        []string       `json:"infos,omitempty"`
	Error        string         `json:"error,omitempty"`
	ErrorNum     int32          `json:"errorNum,omitempty"`
	DoneStatus   string         `json:"doneStatus,omitempty"`
	DurationMs   int64          `json:"durationMs"`
	RawHex       string         `json:"rawHex"`
	Fields       []core.FieldDetail `json:"fields,omitempty"`
}

// RPCParamInput describes an RPC parameter submitted from the UI or tests.
type RPCParamInput struct {
	Name  string `json:"name"`
	Type  string `json:"type"` // nvarchar | varchar | int | bigint | float | bit | null
	Value string `json:"value"`
}

type tdsRespEvent struct {
	msg TDSMessage
	err error
}

// Client implements a managed MS-TDS 7.4 plain-TCP client with automatic
// PRELOGIN + LOGIN7 handshake, background idle-disconnect detection, and auto-reconnect.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	peer        string
	spid        uint16
	database    string
	serverVer   string
	packetSize  int
	state       string
	lastError   string
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup

	writeMu   sync.Mutex
	respMu    sync.Mutex
	pendingCh chan tdsRespEvent

	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient creates a stopped SQL Server TDS client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		cfg:        DefaultClientConfig(),
		packetSize: DefaultPacketSize,
		state:      core.ConnStateStopped,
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
		SPID:              c.spid,
		Database:          c.database,
		ServerVersion:     c.serverVer,
		PacketSize:        c.packetSize,
		UserName:          c.cfg.UserName,
		LastError:         c.lastError,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("sqlserver:client", c.Status())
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

func (c *Client) logTDS(dir core.Direction, peer, fc, sum string, msg TDSMessage, isPreloginReply, isErr bool) {
	if c.host == nil {
		return
	}
	rawHex, _ := MaskTDSMessageForLog(msg)
	fields := DescribeTDSMessage(msg, isPreloginReply)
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

func (c *Client) dialAndLogin(cfg ClientConfig) (conn net.Conn, spid uint16, db, srvVer string, pktSize int, err error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	conn, err = net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, 0, "", "", 0, err
	}
	peer := conn.RemoteAddr().String()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()

	// 1. PRELOGIN
	preOpts := defaultClientPrelogin(uint32(os.Getpid()))
	preMsg := makeTDSMessage(TypePrelogin, 0, cfg.PacketSize, encodePrelogin(preOpts))
	if _, err = conn.Write(preMsg.Raw); err != nil {
		return nil, 0, "", "", 0, err
	}
	c.txCount.Add(1)
	c.logTDS(core.DirTX, peer, "PRELOGIN",
		core.Tr("发送 PRELOGIN 协商 (ENCRYPT_NOT_SUP)", "Sent PRELOGIN negotiation (ENCRYPT_NOT_SUP)"),
		preMsg, false, false)

	preResp, err := readTDSMessage(conn)
	if err != nil {
		return nil, 0, "", "", 0, err
	}
	c.rxCount.Add(1)
	spid = preResp.Header.SPID
	respOpts, perr := decodePrelogin(preResp.Payload)
	encDesc := "UNKNOWN"
	if perr == nil && respOpts.HasEncryption {
		encDesc = encryptionName(respOpts.Encryption)
	}
	c.logTDS(core.DirRX, peer, "PRELOGIN_ACK",
		fmt.Sprintf(core.Tr("收到 PRELOGIN 应答 (enc=%s, SPID=%d)", "Received PRELOGIN reply (enc=%s, SPID=%d)"), encDesc, spid),
		preResp, true, perr != nil)
	if perr != nil {
		return nil, 0, "", "", 0, perr
	}
	if respOpts.HasEncryption && (respOpts.Encryption == EncryptOn || respOpts.Encryption == EncryptReq || respOpts.Encryption == EncryptStrict) {
		return nil, 0, "", "", 0, fmt.Errorf(core.Tr("服务端要求 TLS 加密 (%s)，当前客户端仅支持纯明文", "Server requires TLS encryption (%s); client supports plaintext only"), encDesc)
	}

	// 2. LOGIN7
	l := Login7{
		TDSVersion: TDSVer74,
		PacketSize: uint32(cfg.PacketSize),
		ClientPID:  uint32(os.Getpid()),
		HostName:   "protosim-client",
		UserName:   cfg.UserName,
		Password:   cfg.Password,
		AppName:    cfg.AppName,
		ServerName: cfg.Host,
		CltIntName: "protosim-tds",
		Language:   "us_english",
		Database:   cfg.Database,
	}
	loginMsg := makeTDSMessage(TypeLogin7, 0, cfg.PacketSize, encodeLogin7(l))
	if _, err = conn.Write(loginMsg.Raw); err != nil {
		return nil, 0, "", "", 0, err
	}
	c.txCount.Add(1)
	c.logTDS(core.DirTX, peer, "LOGIN7",
		fmt.Sprintf(core.Tr("发送 LOGIN7 user=%s db=%s (密码已脱敏)", "Sent LOGIN7 user=%s db=%s (password redacted)"), cfg.UserName, cfg.Database),
		loginMsg, false, false)

	loginResp, err := readTDSMessage(conn)
	if err != nil {
		return nil, 0, "", "", 0, err
	}
	c.rxCount.Add(1)
	ts, terr := parseTokenStream(loginResp.Payload)
	if terr != nil {
		c.logTDS(core.DirRX, peer, "LOGIN_REPLY", terr.Error(), loginResp, false, true)
		return nil, 0, "", "", 0, terr
	}
	if len(ts.Errors) > 0 {
		msgText := fmt.Sprintf("#%d: %s", ts.Errors[0].Number, ts.Errors[0].Message)
		c.logTDS(core.DirRX, peer, "LOGIN_FAIL", msgText, loginResp, false, true)
		return nil, 0, "", "", 0, errors.New(msgText)
	}
	if loginResp.Header.SPID != 0 {
		spid = loginResp.Header.SPID
	}
	db = cfg.Database
	pktSize = cfg.PacketSize
	for _, ec := range ts.EnvChanges {
		switch ec.Type {
		case EnvDatabase:
			if ec.NewValue != "" {
				db = ec.NewValue
			}
		case EnvPacketSize:
			if ps, err := strconv.Atoi(ec.NewValue); err == nil {
				pktSize = clampPacketSize(ps)
			}
		}
	}
	if ts.LoginAck != nil {
		srvVer = fmt.Sprintf("%s %d.%d", ts.LoginAck.ProgName, ts.LoginAck.ProgVer[0], ts.LoginAck.ProgVer[1])
	}
	c.logTDS(core.DirRX, peer, "LOGINACK",
		fmt.Sprintf(core.Tr("LOGIN7 成功: SPID=%d db=%s (%s)", "LOGIN7 OK: SPID=%d db=%s (%s)"), spid, db, srvVer),
		loginResp, false, false)

	_ = conn.SetDeadline(time.Time{})
	return conn, spid, db, srvVer, pktSize, nil
}

// Start dials, completes PRELOGIN + LOGIN7, and launches background read/reconnect loops.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	conn, spid, db, srvVer, pktSize, err := c.dialAndLogin(cfg)
	if err != nil {
		c.errCount.Add(1)
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		peer := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接/登录 SQL Server %s 失败: %v", "Failed to connect/login SQL Server %s: %v"), peer, err), peer, true)
		c.emitStatus()
		return err
	}

	peer := conn.RemoteAddr().String()
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.conn = conn
	c.peer = peer
	c.spid = spid
	c.database = db
	c.serverVer = srvVer
	c.packetSize = pktSize
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接并登录 SQL Server %s (SPID=%d, db=%s)", "Connected and logged into SQL Server %s (SPID=%d, db=%s)"), peer, spid, db), peer, false)
	c.emitStatus()
	return nil
}

// Stop terminates background loops and closes the active socket.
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
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("SQL Server TDS 客户端已停止", "SQL Server TDS client stopped"), peer, false)
	c.emitStatus()
	return nil
}

// ReconnectNow drops the active socket and triggers an immediate reconnect attempt.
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
		msg, err := readTDSMessage(conn)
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
		c.pendingCh = nil
		c.respMu.Unlock()
		if ch != nil {
			ch <- tdsRespEvent{msg: msg}
		} else {
			c.logTDS(core.DirRX, peer, packetTypeName(msg.Header.Type),
				fmt.Sprintf(core.Tr("收到异步报文 %s (%d B)", "Received unsolicited %s (%d B)"), packetTypeName(msg.Header.Type), len(msg.Payload)),
				msg, false, false)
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
			conn, spid, db, srvVer, pktSize, err := c.dialAndLogin(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				if cfg.AutoReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重连 SQL Server 失败: %v", "Reconnect SQL Server failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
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
			c.spid = spid
			c.database = db
			c.serverVer = srvVer
			c.packetSize = pktSize
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, peer, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已重连并重新登录 SQL Server %s (SPID=%d, db=%s)", "Reconnected and logged into SQL Server %s (SPID=%d, db=%s)"), peer, spid, db), peer, false)
			c.emitStatus()
			break
		}
	}
}

func (c *Client) clearPending(ch chan tdsRespEvent) {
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
		ch <- tdsRespEvent{err: err}
	}
}

func (c *Client) roundTrip(msg TDSMessage, fc, sum string) (TDSMessage, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return TDSMessage{}, errors.New(core.Tr("未连接 SQL Server 服务端", "Not connected to SQL Server"))
	}
	if timeout < 500*time.Millisecond {
		timeout = 5 * time.Second
	}

	ch := make(chan tdsRespEvent, 1)
	c.respMu.Lock()
	c.pendingCh = ch
	c.respMu.Unlock()

	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(msg.Raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		c.clearPending(ch)
		c.markDisconnected(conn, err)
		return TDSMessage{}, err
	}
	c.txCount.Add(1)
	c.logTDS(core.DirTX, peer, fc, sum, msg, false, false)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		return ev.msg, ev.err
	case <-timer.C:
		c.clearPending(ch)
		terr := fmt.Errorf(core.Tr("等待 TDS 应答超时 (%s)", "Timed out waiting for TDS reply (%s)"), timeout)
		c.errCount.Add(1)
		return TDSMessage{}, terr
	case <-stopCh:
		c.clearPending(ch)
		return TDSMessage{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) decodeResult(resp TDSMessage, peer string, start time.Time, label string) ClientQueryResult {
	dur := time.Since(start).Milliseconds()
	rawHex, _ := MaskTDSMessageForLog(resp)
	fields := DescribeTDSMessage(resp, false)
	out := ClientQueryResult{
		DurationMs: dur,
		RawHex:     rawHex,
		Fields:     fields,
		Columns:    []string{},
		ColumnTypes: []string{},
		Rows:       [][]string{},
	}
	ts, err := parseTokenStream(resp.Payload)
	if err != nil {
		out.Error = err.Error()
		c.errCount.Add(1)
		c.logTDS(core.DirRX, peer, "TDS_ERR", err.Error(), resp, false, true)
		return out
	}
	for _, ec := range ts.EnvChanges {
		if ec.Type == EnvDatabase && ec.NewValue != "" {
			c.mu.Lock()
			c.database = ec.NewValue
			c.mu.Unlock()
			out.Database = ec.NewValue
			c.emitStatus()
		}
	}
	for _, info := range ts.Infos {
		out.Infos = append(out.Infos, fmt.Sprintf("#%d: %s", info.Number, info.Message))
	}
	if ts.ReturnStatus != nil {
		out.ReturnStatus = ts.ReturnStatus
	}
	for _, col := range ts.Columns {
		out.Columns = append(out.Columns, col.Name)
		out.ColumnTypes = append(out.ColumnTypes, dataTypeName(col.TypeID))
	}
	for _, r := range ts.Rows {
		sr := make([]string, len(r))
		for i, v := range r {
			sr[i] = formatTokenValue(v)
		}
		out.Rows = append(out.Rows, sr)
	}
	if len(ts.Done) > 0 {
		last := ts.Done[len(ts.Done)-1]
		out.DoneStatus = doneStatusDesc(last.Status)
		out.RowsAffected = last.RowCount
	}
	if len(ts.Errors) > 0 {
		er := ts.Errors[0]
		out.ErrorNum = er.Number
		out.Error = fmt.Sprintf("#%d: %s", er.Number, er.Message)
		c.errCount.Add(1)
		c.logTDS(core.DirRX, peer, "ERROR", fmt.Sprintf("%s ERROR #%d: %s", label, er.Number, previewText(er.Message, 100)), resp, false, true)
		return out
	}
	c.logTDS(core.DirRX, peer, "TABULAR_RESULT",
		fmt.Sprintf("%s (%d rows, %s, %dms)", label, len(out.Rows), out.DoneStatus, dur),
		resp, false, false)
	return out
}

// Query executes a T-SQL batch over SQL_BATCH (0x01).
func (c *Client) Query(sqlText string) (ClientQueryResult, error) {
	if strings.TrimSpace(sqlText) == "" {
		return ClientQueryResult{}, errors.New(core.Tr("SQL 语句不能为空", "SQL statement cannot be empty"))
	}
	c.mu.RLock()
	spid := c.spid
	ps := c.packetSize
	peer := c.peer
	c.mu.RUnlock()

	start := time.Now()
	msg := makeTDSMessage(TypeSQLBatch, spid, ps, encodeSQLBatch(sqlText, 0))
	resp, err := c.roundTrip(msg, "SQL_BATCH", fmt.Sprintf("SQL_BATCH: %s", previewText(sqlText, 120)))
	if err != nil {
		return ClientQueryResult{}, err
	}
	return c.decodeResult(resp, peer, start, "SQL_BATCH"), nil
}

func buildRPCParam(in RPCParamInput) RPCParam {
	p := RPCParam{Name: strings.TrimSpace(in.Name)}
	typ := strings.ToLower(strings.TrimSpace(in.Type))
	switch typ {
	case "null":
		p.TypeID = TypeNVarChar
		p.MaxLen = 4000
		p.Collation = DefaultCollation
		p.IsNull = true
	case "int":
		p.TypeID = TypeIntN
		p.MaxLen = 4
		n, _ := strconv.ParseInt(strings.TrimSpace(in.Value), 10, 64)
		p.Value = n
	case "bigint":
		p.TypeID = TypeIntN
		p.MaxLen = 8
		n, _ := strconv.ParseInt(strings.TrimSpace(in.Value), 10, 64)
		p.Value = n
	case "float":
		p.TypeID = TypeFltN
		p.MaxLen = 8
		f, _ := strconv.ParseFloat(strings.TrimSpace(in.Value), 64)
		p.Value = f
	case "bit":
		p.TypeID = TypeBitN
		p.MaxLen = 1
		p.Value = asBool(in.Value)
	case "varchar":
		p.TypeID = TypeBigVarChar
		p.MaxLen = 4000
		p.Collation = DefaultCollation
		p.Value = in.Value
	default:
		p.TypeID = TypeNVarChar
		p.MaxLen = 4000
		p.Collation = DefaultCollation
		p.Value = in.Value
	}
	return p
}

// ExecRPC sends an RPC_REQUEST (0x03) such as sp_executesql or sp_reset_connection.
func (c *Client) ExecRPC(procName, sqlText string, params []RPCParamInput, useProcID bool) (ClientQueryResult, error) {
	c.mu.RLock()
	spid := c.spid
	ps := c.packetSize
	peer := c.peer
	c.mu.RUnlock()

	procName = strings.TrimSpace(procName)
	if procName == "" {
		procName = "sp_executesql"
	}
	var rpcParams []RPCParam
	var procID uint16
	useID := false
	if strings.EqualFold(procName, "sp_executesql") {
		useID = useProcID
		procID = ProcIDExecuteSQL
		if strings.TrimSpace(sqlText) != "" {
			rpcParams = append(rpcParams, RPCParam{
				Name:      "@statement",
				TypeID:    TypeNVarChar,
				MaxLen:    4000,
				Collation: DefaultCollation,
				Value:     sqlText,
			})
			if len(params) > 0 {
				var defs []string
				for _, ip := range params {
					nm := strings.TrimSpace(ip.Name)
					if nm == "" {
						continue
					}
					if !strings.HasPrefix(nm, "@") {
						nm = "@" + nm
					}
					t := strings.ToUpper(strings.TrimSpace(ip.Type))
					if t == "" || t == "NVARCHAR" {
						t = "NVARCHAR(400)"
					}
					defs = append(defs, nm+" "+t)
				}
				rpcParams = append(rpcParams, RPCParam{
					Name:      "@params",
					TypeID:    TypeNVarChar,
					MaxLen:    4000,
					Collation: DefaultCollation,
					Value:     strings.Join(defs, ", "),
				})
			}
		}
	}
	for _, ip := range params {
		if strings.TrimSpace(ip.Name) == "" {
			continue
		}
		rpcParams = append(rpcParams, buildRPCParam(ip))
	}

	start := time.Now()
	payload := encodeRPCRequest(procName, procID, useID, rpcParams, 0)
	msg := makeTDSMessage(TypeRPCRequest, spid, ps, payload)
	resp, err := c.roundTrip(msg, "RPC_REQUEST", fmt.Sprintf("RPC %s (%d params)", procName, len(rpcParams)))
	if err != nil {
		return ClientQueryResult{}, err
	}
	return c.decodeResult(resp, peer, start, "RPC "+procName), nil
}

// SendAttention sends an ATTENTION (0x06) packet (even if another request is delayed in-flight).
func (c *Client) SendAttention() (ClientQueryResult, error) {
	c.mu.RLock()
	conn := c.conn
	spid := c.spid
	peer := c.peer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return ClientQueryResult{}, errors.New(core.Tr("未连接 SQL Server 服务端", "Not connected to SQL Server"))
	}
	msg := makeTDSMessage(TypeAttention, spid, DefaultPacketSize, nil)

	c.respMu.Lock()
	existing := c.pendingCh
	var ownCh chan tdsRespEvent
	if existing == nil {
		ownCh = make(chan tdsRespEvent, 1)
		c.pendingCh = ownCh
	}
	c.respMu.Unlock()

	start := time.Now()
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(msg.Raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		if ownCh != nil {
			c.clearPending(ownCh)
		}
		c.markDisconnected(conn, err)
		return ClientQueryResult{}, err
	}
	c.txCount.Add(1)
	c.logTDS(core.DirTX, peer, "ATTENTION",
		fmt.Sprintf(core.Tr("发送 ATTENTION 取消信号 (SPID=%d)", "Sent ATTENTION cancel signal (SPID=%d)"), spid),
		msg, false, false)

	// If another request is already awaiting the server's DONE_ATTN, return immediately.
	if ownCh == nil {
		return ClientQueryResult{DoneStatus: "ATTENTION_SENT", DurationMs: time.Since(start).Milliseconds(), RawHex: core.FormatHexBytes(msg.Raw), Columns: []string{}, ColumnTypes: []string{}, Rows: [][]string{}}, nil
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ownCh:
		if ev.err != nil {
			return ClientQueryResult{}, ev.err
		}
		return c.decodeResult(ev.msg, peer, start, "ATTENTION"), nil
	case <-timer.C:
		c.clearPending(ownCh)
		return ClientQueryResult{}, errors.New(core.Tr("等待 DONE_ATTN 超时", "Timed out waiting for DONE_ATTN"))
	}
}

// SendRawHex transmits raw TDS HEX bytes (optionally wrapped with an 8B TDS header) and waits for reply.
func (c *Client) SendRawHex(hexStr string, pktType uint8, wrapHeader bool) (ClientQueryResult, error) {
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
	c.mu.RLock()
	spid := c.spid
	ps := c.packetSize
	peer := c.peer
	c.mu.RUnlock()

	var msg TDSMessage
	if wrapHeader {
		if pktType == 0 {
			pktType = TypeSQLBatch
		}
		msg = makeTDSMessage(pktType, spid, ps, raw)
	} else {
		if len(raw) < TDSHeaderLen {
			return ClientQueryResult{}, errors.New(core.Tr("原始 TDS 报文至少需要 8 字节包头", "Raw TDS frame requires at least an 8-byte header"))
		}
		h, herr := parseTDSHeader(raw[:TDSHeaderLen])
		if herr != nil {
			return ClientQueryResult{}, herr
		}
		msg = TDSMessage{Header: h, Payload: raw[TDSHeaderLen:], Raw: raw, PacketCount: 1}
	}

	start := time.Now()
	resp, err := c.roundTrip(msg, "RAW_TDS", fmt.Sprintf("RAW %s (%d B)", packetTypeName(msg.Header.Type), len(msg.Raw)))
	if err != nil {
		return ClientQueryResult{}, err
	}
	return c.decodeResult(resp, peer, start, "RAW_TDS"), nil
}
