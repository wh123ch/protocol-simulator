package modbustcp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientConfig configures the Modbus-TCP client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	DefaultUnitID       uint8  `json:"defaultUnitId"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	ResponseTimeoutMs   int    `json:"responseTimeoutMs"`
	Retries             int    `json:"retries"`
	MaxInFlight         int    `json:"maxInFlight"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	KeepAliveSec        int    `json:"keepAliveSec"`
}

// DefaultClientConfig returns spec-aligned client defaults.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		DefaultUnitID:       1,
		ConnectTimeoutMs:    5000,
		ResponseTimeoutMs:   2000,
		Retries:             1,
		MaxInFlight:         4,
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
		KeepAliveSec:        30,
	}
}

func (c *ClientConfig) normalize() {
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.ConnectTimeoutMs <= 0 {
		c.ConnectTimeoutMs = 5000
	}
	if c.ResponseTimeoutMs <= 0 {
		c.ResponseTimeoutMs = 2000
	}
	if c.Retries < 0 {
		c.Retries = 0
	}
	if c.Retries > 10 {
		c.Retries = 10
	}
	// Per TCP §4.4.1.2: NumberMaxOfClientTransaction is in 1..16.
	if c.MaxInFlight < 1 {
		c.MaxInFlight = 1
	}
	if c.MaxInFlight > 16 {
		c.MaxInFlight = 16
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 500
	}
	if c.KeepAliveSec <= 0 {
		c.KeepAliveSec = 30
	}
}

// RequestParams describes a structured Modbus-TCP request from the UI.
type RequestParams struct {
	UnitID       *uint8   `json:"unitId,omitempty"`
	FC           uint8    `json:"fc"`
	Address      uint16   `json:"address"`
	Quantity     uint16   `json:"quantity"`
	BoolValues   []bool   `json:"boolValues,omitempty"`
	RegValues    []uint16 `json:"regValues,omitempty"`
	AndMask      uint16   `json:"andMask,omitempty"`
	OrMask       uint16   `json:"orMask,omitempty"`
	WriteAddress uint16   `json:"writeAddress,omitempty"`
	ReadDevID    uint8    `json:"readDevIdCode,omitempty"`
	ObjectID     uint8    `json:"objectId,omitempty"`
}

// TransactionResult is returned for every completed manual or raw request.
type TransactionResult struct {
	TxID      uint16          `json:"txId"`
	UnitID    uint8           `json:"unitId"`
	LatencyMs float64         `json:"latencyMs"`
	Attempts  int             `json:"attempts"`
	ReqHex    string          `json:"reqHex"`
	RspHex    string          `json:"rspHex"`
	Response  *ParsedResponse `json:"response"`
}

// ClientStatus reports connection state and aggregate transaction counters.
type ClientStatus struct {
	State      string `json:"state"` // "stopped" | "connected" | "reconnecting" | "disconnected"
	RemoteAddr string `json:"remoteAddr"`
	LocalAddr  string `json:"localAddr,omitempty"`
	LastError  string `json:"lastError,omitempty"`
	TotalSent  uint64 `json:"totalSent"`
	TotalOK    uint64 `json:"totalOk"`
	TotalExc   uint64 `json:"totalExc"`
	TotalErr   uint64 `json:"totalErr"`
	Discarded  uint64 `json:"discarded"`
}

// PollTask defines a periodic read request managed by the client.
type PollTask struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	UnitID     uint8  `json:"unitId"`
	FC         uint8  `json:"fc"` // 1, 2, 3, 4
	Address    uint16 `json:"address"`
	Quantity   uint16 `json:"quantity"`
	IntervalMs int    `json:"intervalMs"`
}

// PollTaskState pairs configuration with live statistics.
type PollTaskState struct {
	PollTask
	OKCount       uint64   `json:"okCount"`
	ExcCount      uint64   `json:"excCount"`
	ErrCount      uint64   `json:"errCount"`
	LastLatencyMs float64  `json:"lastLatencyMs"`
	LastTime      string   `json:"lastTime,omitempty"`
	LastError     string   `json:"lastError,omitempty"`
	LastBits      []bool   `json:"lastBits,omitempty"`
	LastRegs      []uint16 `json:"lastRegs,omitempty"`
}

type pendingReply struct {
	adu ADU
	raw []byte
	err error
}

// Client implements a pipelined Modbus-TCP client per V1.0b TCP Guide §4.4.1.
type Client struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ClientConfig
	running    bool
	conn       net.Conn
	connState  string
	remoteAddr string
	localAddr  string
	lastErr    string
	writeMu    sync.Mutex
	stopCh     chan struct{}
	sem        chan struct{}
	nextTxID   uint16
	pending    map[uint16]chan pendingReply
	pendMu     sync.Mutex

	pollMu      sync.RWMutex
	pollTasks   []*PollTaskState
	pollsDirty  atomic.Bool
	statusDirty atomic.Bool

	totalSent atomic.Uint64
	totalOK   atomic.Uint64
	totalExc  atomic.Uint64
	totalErr  atomic.Uint64
	discarded atomic.Uint64

	wg sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	c := &Client{
		host:      host,
		cfg:       DefaultClientConfig(),
		connState: "stopped",
		pending:   make(map[uint16]chan pendingReply),
		pollTasks: []*PollTaskState{
			{
				PollTask: PollTask{
					ID:         "poll-hr-demo",
					Name:       core.Tr("保持寄存器巡检", "Holding Registers Poll"),
					Enabled:    false,
					UnitID:     1,
					FC:         FCReadHoldingRegisters,
					Address:    0,
					Quantity:   5,
					IntervalMs: 1000,
				},
			},
			{
				PollTask: PollTask{
					ID:         "poll-ir-demo",
					Name:       core.Tr("输入寄存器巡检", "Input Registers Poll"),
					Enabled:    false,
					UnitID:     1,
					FC:         FCReadInputRegisters,
					Address:    0,
					Quantity:   4,
					IntervalMs: 1500,
				},
			},
		},
	}
	return c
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
		State:      c.connState,
		RemoteAddr: c.remoteAddr,
		LocalAddr:  c.localAddr,
		LastError:  c.lastErr,
		TotalSent:  c.totalSent.Load(),
		TotalOK:    c.totalOK.Load(),
		TotalExc:   c.totalExc.Load(),
		TotalErr:   c.totalErr.Load(),
		Discarded:  c.discarded.Load(),
	}
}

func (c *Client) ClearStats() {
	c.totalSent.Store(0)
	c.totalOK.Store(0)
	c.totalExc.Store(0)
	c.totalErr.Store(0)
	c.discarded.Store(0)
	c.pollMu.Lock()
	for _, t := range c.pollTasks {
		t.OKCount = 0
		t.ExcCount = 0
		t.ErrCount = 0
		t.LastError = ""
		t.LastLatencyMs = 0
	}
	c.pollMu.Unlock()
	c.emitStatus()
	c.emitPolls()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("Modbus-TCP 客户端已在运行", "Modbus-TCP client is already running"))
	}
	c.cfg = cfg
	c.remoteAddr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	c.sem = make(chan struct{}, cfg.MaxInFlight)
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.mu.Unlock()

	conn, err := c.dial(cfg)
	if err != nil {
		c.mu.Lock()
		c.lastErr = err.Error()
		c.connState = "stopped"
		c.mu.Unlock()
		return err
	}

	c.mu.Lock()
	c.running = true
	c.conn = conn
	c.localAddr = conn.LocalAddr().String()
	c.connState = "connected"
	c.lastErr = ""
	c.mu.Unlock()

	c.logSys(fmt.Sprintf(core.Tr("已连接到服务端 %s (本地 %s)", "Connected to server %s (local %s)"), c.remoteAddr, conn.LocalAddr().String()), false)
	c.emitStatus()

	c.wg.Add(3)
	go c.connManagerLoop(conn, stopCh)
	go c.pollLoop(stopCh)
	go c.notifyLoop(stopCh)
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	close(c.stopCh)
	conn := c.conn
	c.conn = nil
	c.connState = "stopped"
	c.localAddr = ""
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.failAllPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	c.wg.Wait()
	c.logSys(core.Tr("Modbus-TCP 客户端已断开并停止", "Modbus-TCP client disconnected and stopped"), false)
	c.emitStatus()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	running := c.running
	conn := c.conn
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client is not running"))
	}
	if conn != nil {
		_ = conn.Close()
		return nil
	}
	return nil
}

func (c *Client) dial(cfg ClientConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	d := net.Dialer{
		Timeout:   time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond,
		KeepAlive: time.Duration(cfg.KeepAliveSec) * time.Second,
	}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(time.Duration(cfg.KeepAliveSec) * time.Second)
	}
	return conn, nil
}

func (c *Client) connManagerLoop(initial net.Conn, stopCh chan struct{}) {
	defer c.wg.Done()
	conn := initial

	for {
		c.readLoop(conn, stopCh)
		_ = conn.Close()
		c.failAllPending(errors.New(core.Tr("TCP 连接已断开", "TCP connection closed")))

		select {
		case <-stopCh:
			return
		default:
		}

		c.mu.Lock()
		c.conn = nil
		c.localAddr = ""
		if c.lastErr == "" {
			c.lastErr = core.Tr("服务端关闭连接", "Server closed connection")
		}
		auto := c.cfg.AutoReconnect
		cfg := c.cfg
		if auto {
			c.connState = "reconnecting"
		} else {
			c.connState = "disconnected"
		}
		c.mu.Unlock()
		c.emitStatus()
		c.logSys(fmt.Sprintf(core.Tr("与服务端 %s 的连接已断开", "Disconnected from server %s"), c.remoteAddr), true)

		if !auto {
			return
		}

		for {
			timer := time.NewTimer(time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond)
			select {
			case <-stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			next, err := c.dial(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastErr = err.Error()
				c.mu.Unlock()
				c.statusDirty.Store(true)
				c.logSys(fmt.Sprintf(core.Tr("重连失败: %v", "Reconnect failed: %v"), err), true)
				continue
			}
			conn = next
			c.mu.Lock()
			c.conn = conn
			c.localAddr = conn.LocalAddr().String()
			c.connState = "connected"
			c.lastErr = ""
			c.mu.Unlock()
			c.statusDirty.Store(true)
			c.logSys(fmt.Sprintf(core.Tr("重新连接成功: %s (本地 %s)", "Reconnected to %s (local %s)"), c.remoteAddr, conn.LocalAddr().String()), false)
			break
		}
	}
}

func (c *Client) readLoop(conn net.Conn, stopCh chan struct{}) {
	remote := conn.RemoteAddr().String()
	for {
		adu, raw, err := ReadADU(conn)
		if err != nil {
			if errors.Is(err, ErrUnexpectedProtocolID) {
				// Deliver negative confirmation if TID matches; otherwise discard.
				c.deliverOrDiscard(adu, raw, err, remote)
				continue
			}
			select {
			case <-stopCh:
				return
			default:
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				c.mu.Lock()
				c.lastErr = err.Error()
				c.mu.Unlock()
				c.logSys(fmt.Sprintf(core.Tr("接收错误: %v", "Receive error: %v"), err), true)
			}
			return
		}
		c.deliverOrDiscard(adu, raw, nil, remote)
	}
}

func (c *Client) deliverOrDiscard(adu ADU, raw []byte, readErr error, remote string) {
	tx := adu.TransactionID
	uid := adu.UnitID
	fc := ""
	if len(adu.PDU) > 0 {
		fc = fmt.Sprintf("%02X", adu.PDU[0])
	}

	c.pendMu.Lock()
	ch, ok := c.pending[tx]
	if ok {
		delete(c.pending, tx)
	}
	c.pendMu.Unlock()

	if !ok {
		// TCP §4.4.1.3: discard unmatched Transaction ID responses.
		c.discarded.Add(1)
		c.statusDirty.Store(true)
		c.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      remote,
			UnitID:    &uid,
			TxID:      &tx,
			FC:        fc,
			Summary:   core.Tr("无匹配的待决事务(TID)，按规范丢弃", "Unmatched pending transaction (TID); discarded per spec"),
			RawHex:    FormatHex(raw),
			Fields:    DescribeMBAPFields(raw),
			IsError:   true,
		})
		return
	}

	if readErr != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      remote,
			UnitID:    &uid,
			TxID:      &tx,
			FC:        fc,
			Summary:   readErr.Error(),
			RawHex:    FormatHex(raw),
			Fields:    DescribeMBAPFields(raw),
			IsError:   true,
		})
		ch <- pendingReply{adu: adu, raw: raw, err: readErr}
		return
	}

	summary, fields, isErr := DescribeADU(adu, false)
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      remote,
		UnitID:    &uid,
		TxID:      &tx,
		FC:        fc,
		Summary:   summary,
		RawHex:    FormatHex(raw),
		Fields:    fields,
		IsError:   isErr,
	})
	ch <- pendingReply{adu: adu, raw: raw}
}

func (c *Client) failAllPending(err error) {
	c.pendMu.Lock()
	for id, ch := range c.pending {
		delete(c.pending, id)
		ch <- pendingReply{err: err}
	}
	c.pendMu.Unlock()
}

func (c *Client) allocTxID(ch chan pendingReply) (uint16, error) {
	c.pendMu.Lock()
	defer c.pendMu.Unlock()
	for i := 0; i < 65536; i++ {
		c.nextTxID++
		id := c.nextTxID
		if _, exists := c.pending[id]; !exists {
			c.pending[id] = ch
			return id, nil
		}
	}
	return 0, errors.New(core.Tr("没有可用的事务 ID", "No available transaction ID"))
}

// SendRequest encodes a structured Modbus request and executes it with retry handling.
func (c *Client) SendRequest(req RequestParams) (*TransactionResult, error) {
	c.mu.RLock()
	unitID := c.cfg.DefaultUnitID
	c.mu.RUnlock()
	if req.UnitID != nil {
		unitID = *req.UnitID
	}

	var (
		pdu []byte
		err error
	)
	switch req.FC {
	case FCReadCoils, FCReadDiscreteInputs:
		pdu, err = BuildReadBitsReq(req.FC, req.Address, req.Quantity)
	case FCReadHoldingRegisters, FCReadInputRegisters:
		pdu, err = BuildReadRegsReq(req.FC, req.Address, req.Quantity)
	case FCWriteSingleCoil:
		on := len(req.BoolValues) > 0 && req.BoolValues[0]
		pdu = BuildWriteSingleCoilReq(req.Address, on)
	case FCWriteSingleRegister:
		if len(req.RegValues) == 0 {
			return nil, errors.New(core.Tr("请提供写入的寄存器值", "Please provide register values to write"))
		}
		pdu = BuildWriteSingleRegReq(req.Address, req.RegValues[0])
	case FCWriteMultipleCoils:
		pdu, err = BuildWriteMultiCoilsReq(req.Address, req.BoolValues)
	case FCWriteMultipleRegisters:
		pdu, err = BuildWriteMultiRegsReq(req.Address, req.RegValues)
	case FCMaskWriteRegister:
		pdu = BuildMaskWriteRegReq(req.Address, req.AndMask, req.OrMask)
	case FCReadWriteMultipleRegisters:
		pdu, err = BuildReadWriteMultiRegsReq(req.Address, req.Quantity, req.WriteAddress, req.RegValues)
	case FCReadFIFOQueue:
		pdu = BuildReadFIFOQueueReq(req.Address)
	case FCEncapsulatedInterface:
		code := req.ReadDevID
		if code == 0 {
			code = 0x01
		}
		pdu, err = BuildReadDeviceIDReq(code, req.ObjectID)
	default:
		return nil, fmt.Errorf(core.Tr("不支持的功能码: 0x%02X (测试未知功能码请使用“自定义 PDU”)", "Unsupported function code: 0x%02X (use Custom PDU to test unknown function codes)"), req.FC)
	}
	if err != nil {
		return nil, err
	}
	return c.SendPDU(unitID, pdu)
}

// SendRawPDU parses a hex PDU string and transmits it verbatim.
func (c *Client) SendRawPDU(unitID uint8, pduHex string) (*TransactionResult, error) {
	pdu, err := ParseHexString(pduHex)
	if err != nil {
		return nil, err
	}
	if len(pdu) == 0 || len(pdu) > MaxPDUSize {
		return nil, fmt.Errorf(core.Tr("PDU 长度非法 (%d 字节，允许 1..%d)", "Invalid PDU length (%d bytes, allowed 1..%d)"), len(pdu), MaxPDUSize)
	}
	return c.SendPDU(unitID, pdu)
}

// SendPDU sends a raw PDU with concurrency bounding, Transaction ID pairing, and retries.
func (c *Client) SendPDU(unitID uint8, pdu []byte) (*TransactionResult, error) {
	c.mu.RLock()
	running := c.running
	sem := c.sem
	stopCh := c.stopCh
	cfg := c.cfg
	c.mu.RUnlock()

	if !running {
		return nil, errors.New(core.Tr("客户端尚未连接，请先点击“启动”", "Client is not connected; click Start first"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ResponseTimeoutMs*(cfg.Retries+1)+cfg.ConnectTimeoutMs)*time.Millisecond)
	defer cancel()

	// Limit concurrent in-flight transactions (1..16).
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-stopCh:
		return nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
	case <-ctx.Done():
		return nil, errors.New(core.Tr("等待并发事务槽位超时", "Timed out waiting for concurrent transaction slot"))
	}

	maxAttempts := cfg.Retries + 1
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		res, err, retryable := c.sendOnce(unitID, pdu, cfg.ResponseTimeoutMs, stopCh)
		if err == nil {
			res.Attempts = attempt
			return res, nil
		}
		lastErr = err
		if !retryable || attempt == maxAttempts {
			break
		}
		c.logSys(fmt.Sprintf(core.Tr("事务重试 (%d/%d): %v", "Transaction retry (%d/%d): %v"), attempt, cfg.Retries, err), true)
	}
	c.totalErr.Add(1)
	c.statusDirty.Store(true)
	return nil, lastErr
}

func (c *Client) sendOnce(unitID uint8, pdu []byte, timeoutMs int, stopCh chan struct{}) (*TransactionResult, error, bool) {
	c.mu.RLock()
	conn := c.conn
	remote := c.remoteAddr
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("当前未连接到服务端", "Not connected to server")), false
	}

	replyCh := make(chan pendingReply, 1)
	txID, err := c.allocTxID(replyCh)
	if err != nil {
		return nil, err, false
	}
	cleanup := func() {
		c.pendMu.Lock()
		delete(c.pending, txID)
		c.pendMu.Unlock()
	}

	raw, err := EncodeADU(txID, unitID, pdu)
	if err != nil {
		cleanup()
		return nil, err, false
	}

	adu := ADU{
		TransactionID: txID,
		ProtocolID:    ProtocolID,
		Length:        uint16(1 + len(pdu)),
		UnitID:        unitID,
		PDU:           pdu,
	}
	summary, fields, isErr := DescribeADU(adu, true)
	tx := txID
	uid := unitID
	fc := fmt.Sprintf("%02X", pdu[0])

	start := time.Now()
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Duration(timeoutMs) * time.Millisecond))
	_, werr := conn.Write(raw)
	c.writeMu.Unlock()
	if werr != nil {
		cleanup()
		return nil, fmt.Errorf(core.Tr("发送失败: %w", "Send failed: %w"), werr), false
	}
	c.totalSent.Add(1)
	c.statusDirty.Store(true)
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      remote,
		UnitID:    &uid,
		TxID:      &tx,
		FC:        fc,
		Summary:   summary,
		RawHex:    FormatHex(raw),
		Fields:    fields,
		IsError:   isErr,
	})

	timer := time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)
	defer timer.Stop()

	select {
	case rep := <-replyCh:
		if rep.err != nil {
			return nil, rep.err, false
		}
		latency := float64(time.Since(start).Microseconds()) / 1000.0
		parsed, perr := ParseResponse(pdu, rep.adu.PDU)
		if perr != nil {
			return nil, fmt.Errorf(core.Tr("否定确认: %w", "Negative confirmation: %w"), perr), false
		}
		if parsed.IsException {
			c.totalExc.Add(1)
		} else {
			c.totalOK.Add(1)
		}
		c.statusDirty.Store(true)
		return &TransactionResult{
			TxID:      txID,
			UnitID:    unitID,
			LatencyMs: latency,
			ReqHex:    FormatHex(raw),
			RspHex:    FormatHex(rep.raw),
			Response:  parsed,
		}, nil, false
	case <-timer.C:
		cleanup()
		return nil, fmt.Errorf(core.Tr("等待应答超时 (%dms, TID=0x%04X)", "Response timeout (%dms, TID=0x%04X)"), timeoutMs, txID), true
	case <-stopCh:
		cleanup()
		return nil, errors.New(core.Tr("客户端已停止", "Client stopped")), false
	}
}

// --- Poll Task Management ---

func (c *Client) ListPollTasks() []PollTaskState {
	c.pollMu.RLock()
	defer c.pollMu.RUnlock()
	out := make([]PollTaskState, len(c.pollTasks))
	for i, t := range c.pollTasks {
		cp := *t
		cp.LastBits = append([]bool(nil), t.LastBits...)
		cp.LastRegs = append([]uint16(nil), t.LastRegs...)
		out[i] = cp
	}
	return out
}

func (c *Client) SetPollTasks(tasks []PollTask) error {
	for i := range tasks {
		if tasks[i].FC != FCReadCoils && tasks[i].FC != FCReadDiscreteInputs &&
			tasks[i].FC != FCReadHoldingRegisters && tasks[i].FC != FCReadInputRegisters {
			return fmt.Errorf(core.Tr("轮询任务 %q 功能码不支持: 0x%02X (仅支持 01/02/03/04)", "Poll task %q unsupported function code: 0x%02X (only 01/02/03/04 allowed)"), tasks[i].Name, tasks[i].FC)
		}
		if tasks[i].IntervalMs < 100 {
			tasks[i].IntervalMs = 100
		}
		if tasks[i].Quantity < 1 {
			tasks[i].Quantity = 1
		}
		if (tasks[i].FC == FCReadCoils || tasks[i].FC == FCReadDiscreteInputs) && tasks[i].Quantity > MaxReadBits {
			return fmt.Errorf(core.Tr("轮询任务 %q 数量超过上限 %d", "Poll task %q quantity exceeds limit %d"), tasks[i].Name, MaxReadBits)
		}
		if (tasks[i].FC == FCReadHoldingRegisters || tasks[i].FC == FCReadInputRegisters) && tasks[i].Quantity > MaxReadRegs {
			return fmt.Errorf(core.Tr("轮询任务 %q 数量超过上限 %d", "Poll task %q quantity exceeds limit %d"), tasks[i].Name, MaxReadRegs)
		}
	}

	c.pollMu.Lock()
	existing := make(map[string]*PollTaskState, len(c.pollTasks))
	for _, t := range c.pollTasks {
		existing[t.ID] = t
	}
	next := make([]*PollTaskState, 0, len(tasks))
	for _, cfg := range tasks {
		if old, ok := existing[cfg.ID]; ok {
			old.PollTask = cfg
			next = append(next, old)
		} else {
			next = append(next, &PollTaskState{PollTask: cfg})
		}
	}
	c.pollTasks = next
	c.pollMu.Unlock()
	c.emitPolls()
	return nil
}

func (c *Client) TogglePollTask(id string, enabled bool) bool {
	c.pollMu.Lock()
	found := false
	for _, t := range c.pollTasks {
		if t.ID == id {
			t.Enabled = enabled
			found = true
			break
		}
	}
	c.pollMu.Unlock()
	if found {
		c.emitPolls()
	}
	return found
}

func (c *Client) pollLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	lastRun := make(map[string]time.Time)
	inFlight := make(map[string]bool)
	var mu sync.Mutex

	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			connected := c.conn != nil
			c.mu.RUnlock()
			if !connected {
				continue
			}

			c.pollMu.RLock()
			tasks := make([]PollTask, 0, len(c.pollTasks))
			for _, t := range c.pollTasks {
				if t.Enabled {
					tasks = append(tasks, t.PollTask)
				}
			}
			c.pollMu.RUnlock()

			for _, task := range tasks {
				interval := time.Duration(task.IntervalMs) * time.Millisecond
				if interval < 100*time.Millisecond {
					interval = 100 * time.Millisecond
				}
				mu.Lock()
				busy := inFlight[task.ID]
				due := now.Sub(lastRun[task.ID]) >= interval
				if !busy && due {
					inFlight[task.ID] = true
					lastRun[task.ID] = now
				}
				mu.Unlock()
				if busy || !due {
					continue
				}

				c.wg.Add(1)
				go func(t PollTask) {
					defer c.wg.Done()
					defer func() {
						mu.Lock()
						inFlight[t.ID] = false
						mu.Unlock()
					}()
					uid := t.UnitID
					res, err := c.SendRequest(RequestParams{
						UnitID:   &uid,
						FC:       t.FC,
						Address:  t.Address,
						Quantity: t.Quantity,
					})
					c.pollMu.Lock()
					for _, st := range c.pollTasks {
						if st.ID != t.ID {
							continue
						}
						st.LastTime = time.Now().Format("15:04:05.000")
						if err != nil {
							st.ErrCount++
							st.LastError = err.Error()
						} else if res.Response.IsException {
							st.ExcCount++
							st.LastLatencyMs = res.LatencyMs
							st.LastError = fmt.Sprintf(core.Tr("异常 0x%02X: %s", "Exception 0x%02X: %s"), res.Response.ExceptionCode, res.Response.ExceptionName)
						} else {
							st.OKCount++
							st.LastLatencyMs = res.LatencyMs
							st.LastError = ""
							st.LastBits = res.Response.Bits
							st.LastRegs = res.Response.Registers
						}
						break
					}
					c.pollMu.Unlock()
					c.pollsDirty.Store(true)
				}(task)
			}
		}
	}
}

func (c *Client) notifyLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if c.statusDirty.Swap(false) {
				c.emitStatus()
			}
			if c.pollsDirty.Swap(false) {
				c.emitPolls()
			}
		}
	}
}

func (c *Client) emitStatus() {
	c.host.Emit("modbus:client_status", c.Status())
}

func (c *Client) emitPolls() {
	c.host.Emit("modbus:polls", c.ListPollTasks())
}

func (c *Client) logSys(msg string, isErr bool) {
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Summary:   msg,
		IsError:   isErr,
	})
}

// Helper for decoding register bytes in tests or diagnostics.
func RegistersToBytes(regs []uint16) []byte {
	out := make([]byte, len(regs)*2)
	for i, v := range regs {
		binary.BigEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}
