package s7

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

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Rack                int    `json:"rack"`
	Slot                int    `json:"slot"`
	ConnType            int    `json:"connType"` // 1=PG, 2=OP, 3=S7 Basic
	PDULength           int    `json:"pduLength"`
	MaxAmQCaller        int    `json:"maxAmqCaller"`
	MaxAmQCallee        int    `json:"maxAmqCallee"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Rack:                0,
		Slot:                2,
		ConnType:            1,
		PDULength:           480,
		MaxAmQCaller:        8,
		MaxAmQCallee:        8,
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.Rack < 0 || c.Rack > 7 {
		c.Rack = 0
	}
	if c.Slot < 0 || c.Slot > 31 {
		c.Slot = 2
	}
	if c.ConnType < 1 || c.ConnType > 3 {
		c.ConnType = 1
	}
	if c.PDULength < 240 {
		c.PDULength = 240
	} else if c.PDULength > 960 {
		c.PDULength = 960
	}
	if c.MaxAmQCaller <= 0 {
		c.MaxAmQCaller = 8
	}
	if c.MaxAmQCallee <= 0 {
		c.MaxAmQCallee = 8
	}
	if c.ConnectTimeoutMs <= 0 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs <= 0 {
		c.RequestTimeoutMs = 5000
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 3000
	}
}

type ClientStatus struct {
	State        string `json:"state"` // stopped, connected, reconnecting, disconnected
	RemoteAddr   string `json:"remoteAddr"`
	LocalAddr    string `json:"localAddr"`
	PDULength    uint16 `json:"pduLength"`
	MaxAmQCaller uint16 `json:"maxAmqCaller"`
	MaxAmQCallee uint16 `json:"maxAmqCallee"`
	LastError    string `json:"lastError"`
	Requests     uint64 `json:"requests"`
	Responses    uint64 `json:"responses"`
	Errors       uint64 `json:"errors"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Address    string `json:"address"`
	Count      uint16 `json:"count"`
	DataType   string `json:"dataType"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type pendingReq struct {
	ch chan S7PDU
}

type Client struct {
	host core.Host

	mu           sync.RWMutex
	cfg          ClientConfig
	running      bool
	conn         net.Conn
	state        string
	remoteAddr   string
	localAddr    string
	pduLength    uint16
	maxAmQCaller uint16
	maxAmQCallee uint16
	lastError    string

	writeMu sync.Mutex
	pendMu  sync.Mutex
	pending map[uint16]*pendingReq
	nextRef atomic.Uint32
	nextSeq atomic.Uint32

	pollsMu sync.RWMutex
	polls   []PollTask

	stopCh      chan struct{}
	reconnectCh chan struct{}
	wg          sync.WaitGroup

	requests  atomic.Uint64
	responses atomic.Uint64
	errCount  atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:    host,
		cfg:     DefaultClientConfig(),
		state:   "stopped",
		pending: make(map[uint16]*pendingReq),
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
		State:        c.state,
		RemoteAddr:   c.remoteAddr,
		LocalAddr:    c.localAddr,
		PDULength:    c.pduLength,
		MaxAmQCaller: c.maxAmQCaller,
		MaxAmQCallee: c.maxAmQCallee,
		LastError:    c.lastError,
		Requests:     c.requests.Load(),
		Responses:    c.responses.Load(),
		Errors:       c.errCount.Load(),
	}
}

func (c *Client) emitStatus() {
	c.host.Emit("s7:client_status", c.Status())
}

func (c *Client) ListPolls() []PollTask {
	c.pollsMu.RLock()
	defer c.pollsMu.RUnlock()
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	return out
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	cleaned := make([]PollTask, 0, len(tasks))
	for i, t := range tasks {
		if strings.TrimSpace(t.Address) == "" {
			continue
		}
		if t.ID == "" {
			t.ID = fmt.Sprintf("poll-%d", i+1)
		}
		if t.Count == 0 {
			t.Count = 1
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 1000
		}
		cleaned = append(cleaned, t)
	}
	c.pollsMu.Lock()
	c.polls = cleaned
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("S7 客户端已在运行中", "S7 client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.stopCh = make(chan struct{})
	c.reconnectCh = make(chan struct{}, 1)
	c.lastError = ""
	c.state = "reconnecting"
	c.mu.Unlock()

	if err := c.dialAndHandshake(); err != nil {
		c.mu.Lock()
		c.running = false
		c.state = "stopped"
		c.lastError = err.Error()
		close(c.stopCh)
		c.mu.Unlock()
		c.emitStatus()
		return err
	}

	c.wg.Add(2)
	go c.connManagerLoop()
	go c.pollLoop()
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
	c.state = "stopped"
	c.mu.Unlock()

	if conn != nil {
		// Graceful COTP DR before closing.
		dr := BuildTPKT(EncodeCOTPDR(0x0001, 0x0001, COTPDiscNormal))
		_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = conn.Write(dr)
		_ = conn.Close()
	}
	c.failAllPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	c.wg.Wait()
	c.emitStatus()
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "STOP",
		Summary:   core.Tr("S7comm 客户端已断开连接", "S7comm client disconnected"),
	})
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	running := c.running
	ch := c.reconnectCh
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client is not running"))
	}
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.state = "reconnecting"
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.failAllPending(errors.New(core.Tr("手动重连中", "Manual reconnect in progress")))
	select {
	case ch <- struct{}{}:
	default:
	}
	c.emitStatus()
	return nil
}

func (c *Client) failAllPending(err error) {
	c.pendMu.Lock()
	defer c.pendMu.Unlock()
	for k, p := range c.pending {
		close(p.ch)
		delete(c.pending, k)
	}
}

func (c *Client) dialAndHandshake() error {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		return fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}

	// Step 1: COTP CR -> CC
	srcTSAP := MakeTSAP(0x01, 0, 0)
	dstTSAP := MakeTSAP(byte(cfg.ConnType), cfg.Rack, cfg.Slot)
	cr := BuildTPKT(EncodeCOTPCR(0x0000, 0x0001, srcTSAP, dstTSAP, 0x0A))
	_ = conn.SetDeadline(time.Now().Add(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond))
	if _, err := conn.Write(cr); err != nil {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("发送 COTP CR 失败: %w", "Failed to send COTP CR: %w"), err)
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      addr,
		FC:        "COTP CR",
		Summary:   fmt.Sprintf(core.Tr("发送 COTP 连接请求 (Rack=%d, Slot=%d, DstTSAP=%s)", "Sent COTP Connect Request (Rack=%d, Slot=%d, DstTSAP=%s)"), cfg.Rack, cfg.Slot, FormatHex(dstTSAP)),
		RawHex:    FormatHex(cr),
		Fields:    DescribeTPKTFields(cr),
	})

	ccFrame, ccRaw, err := ReadTPKT(conn)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("等待 COTP CC 失败: %w", "Failed waiting for COTP CC: %w"), err)
	}
	cc, err := ParseCOTP(ccRaw)
	if err != nil || cc.Type != COTPCC {
		_ = conn.Close()
		if err != nil {
			return fmt.Errorf(core.Tr("COTP CC 解析失败: %w", "Failed to parse COTP CC: %w"), err)
		}
		return fmt.Errorf(core.Tr("COTP 握手被拒绝 (type=0x%02X reason=0x%02X)", "COTP handshake rejected (type=0x%02X reason=0x%02X)"), cc.Type, cc.Reason)
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      addr,
		FC:        "COTP CC",
		Summary:   fmt.Sprintf(core.Tr("收到 COTP 连接确认 (TPDU=0x%02X)", "Received COTP Connect Confirm (TPDU=0x%02X)"), cc.TPDUSize),
		RawHex:    FormatHex(ccFrame),
		Fields:    DescribeTPKTFields(ccFrame),
	})

	// Step 2: S7 Setup Communication (0xF0)
	ref := uint16(c.nextRef.Add(1))
	setupParams := EncodeSetupComm(SetupCommParams{
		MaxAmQCaller: uint16(cfg.MaxAmQCaller),
		MaxAmQCallee: uint16(cfg.MaxAmQCallee),
		PDULength:    uint16(cfg.PDULength),
	})
	setupS7 := EncodeS7PDU(ROSCTRJob, ref, 0, 0, setupParams, nil)
	setupFrame := BuildTPKT(EncodeCOTPDT(setupS7, true))
	if _, err := conn.Write(setupFrame); err != nil {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("发送 SetupComm 失败: %w", "Failed to send SetupComm: %w"), err)
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      addr,
		TxID:      &ref,
		FC:        "0xF0",
		Summary:   fmt.Sprintf(core.Tr("SetupComm 请求 (AmQ=%d/%d, PDU=%d)", "SetupComm request (AmQ=%d/%d, PDU=%d)"), cfg.MaxAmQCaller, cfg.MaxAmQCallee, cfg.PDULength),
		RawHex:    FormatHex(setupFrame),
		Fields:    DescribeTPKTFields(setupFrame),
	})

	respFrame, respCOTP, err := ReadTPKT(conn)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("等待 SetupComm 应答失败: %w", "Failed waiting for SetupComm response: %w"), err)
	}
	dt, err := ParseCOTP(respCOTP)
	if err != nil || dt.Type != COTPDT {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("SetupComm 响应 COTP 异常: %v", "SetupComm response COTP error: %v"), err)
	}
	respPDU, err := ParseS7PDU(dt.Data)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("SetupComm 响应 S7 解析失败: %w", "Failed to parse SetupComm S7 response: %w"), err)
	}
	if respPDU.Header.ErrClass != 0 || respPDU.Header.ErrCode != 0 {
		_ = conn.Close()
		code := uint16(respPDU.Header.ErrClass)<<8 | uint16(respPDU.Header.ErrCode)
		return fmt.Errorf(core.Tr("SetupComm 被拒绝: %s", "SetupComm rejected: %s"), ErrCodeName(code))
	}
	neg, err := ParseSetupComm(respPDU.Params)
	if err != nil {
		_ = conn.Close()
		return err
	}
	_ = conn.SetDeadline(time.Time{})

	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      addr,
		TxID:      &ref,
		FC:        "0xF0",
		Summary:   fmt.Sprintf(core.Tr("SetupComm 协商完成 (AmQ=%d/%d, PDU=%d)", "SetupComm negotiated (AmQ=%d/%d, PDU=%d)"), neg.MaxAmQCaller, neg.MaxAmQCallee, neg.PDULength),
		RawHex:    FormatHex(respFrame),
		Fields:    DescribeTPKTFields(respFrame),
	})

	c.mu.Lock()
	c.conn = conn
	c.remoteAddr = addr
	c.localAddr = conn.LocalAddr().String()
	c.pduLength = neg.PDULength
	c.maxAmQCaller = neg.MaxAmQCaller
	c.maxAmQCallee = neg.MaxAmQCallee
	c.state = "connected"
	c.lastError = ""
	c.mu.Unlock()
	c.emitStatus()

	c.wg.Add(1)
	go c.readLoop(conn, addr)
	return nil
}

func (c *Client) readLoop(conn net.Conn, peer string) {
	defer c.wg.Done()
	var reasmBuf []byte
	var discErr error

	for {
		frame, cotpRaw, err := ReadTPKT(conn)
		if err != nil {
			discErr = err
			break
		}
		cotp, err := ParseCOTP(cotpRaw)
		if err != nil {
			discErr = err
			break
		}
		if cotp.Type == COTPDR {
			discErr = fmt.Errorf(core.Tr("服务端发送 COTP DR 断开 (reason=0x%02X)", "Server sent COTP DR disconnect (reason=0x%02X)"), cotp.Reason)
			c.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				FC:        "COTP DR",
				Summary:   discErr.Error(),
				RawHex:    FormatHex(frame),
				Fields:    DescribeTPKTFields(frame),
			})
			break
		}
		if cotp.Type != COTPDT {
			continue
		}
		reasmBuf = append(reasmBuf, cotp.Data...)
		if !cotp.EOT {
			continue
		}
		s7Raw := reasmBuf
		reasmBuf = nil

		pdu, err := ParseS7PDU(s7Raw)
		if err != nil {
			c.errCount.Add(1)
			c.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				FC:        "S7 ERR",
				Summary:   fmt.Sprintf(core.Tr("解析响应 S7 PDU 失败: %v", "Failed to parse response S7 PDU: %v"), err),
				RawHex:    FormatHex(frame),
				IsError:   true,
				Fields:    DescribeTPKTFields(frame),
			})
			continue
		}
		c.responses.Add(1)
		ref := pdu.Header.PDURef
		code := uint16(pdu.Header.ErrClass)<<8 | uint16(pdu.Header.ErrCode)
		isErr := code != 0
		if isErr {
			c.errCount.Add(1)
		}
		c.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      peer,
			TxID:      &ref,
			FC:        c.describePDUFC(pdu),
			Summary:   c.describePDUSummary(pdu),
			RawHex:    FormatHex(frame),
			IsError:   isErr,
			Fields:    DescribeS7PDUFields(pdu),
		})

		c.pendMu.Lock()
		pr := c.pending[ref]
		delete(c.pending, ref)
		c.pendMu.Unlock()
		if pr != nil {
			pr.ch <- pdu
			close(pr.ch)
		}
	}

	_ = conn.Close()
	c.failAllPending(errors.New(core.Tr("连接已断开", "Connection closed")))

	c.mu.Lock()
	if c.conn != conn {
		c.mu.Unlock()
		return
	}
	c.conn = nil
	running := c.running
	autoRec := c.cfg.AutoReconnect
	if running {
		msg := fmt.Sprintf(core.Tr("与服务端 %s 的连接已断开", "Disconnected from server %s"), peer)
		if discErr != nil {
			msg = fmt.Sprintf(core.Tr("与服务端 %s 的连接已断开: %v", "Disconnected from server %s: %v"), peer, discErr)
		}
		c.lastError = msg
		if autoRec {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		c.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      peer,
			FC:        "DISC",
			Summary:   msg,
			IsError:   true,
		})
	}
	ch := c.reconnectCh
	c.mu.Unlock()
	c.emitStatus()
	if running && autoRec {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (c *Client) connManagerLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.stopCh:
			return
		case <-c.reconnectCh:
		}
		for {
			c.mu.RLock()
			running := c.running
			connected := c.conn != nil
			autoRec := c.cfg.AutoReconnect
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			// Wait a short beat or interval before retrying.
			timer := time.NewTimer(interval)
			select {
			case <-c.stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			c.mu.RLock()
			running = c.running
			connected = c.conn != nil
			autoRec = c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec {
				c.mu.Lock()
				c.state = "disconnected"
				c.mu.Unlock()
				c.emitStatus()
				break
			}
			if err := c.dialAndHandshake(); err != nil {
				c.mu.Lock()
				c.state = "reconnecting"
				c.lastError = err.Error()
				c.mu.Unlock()
				c.host.Log(core.FrameLog{
					Direction: core.DirSYS,
					FC:        "RECONN",
					Summary:   fmt.Sprintf(core.Tr("S7 重连失败: %v", "S7 reconnect failed: %v"), err),
					IsError:   true,
				})
				c.emitStatus()
				continue
			}
			c.host.Log(core.FrameLog{
				Direction: core.DirSYS,
				FC:        "RECONN",
				Summary:   core.Tr("S7 重新连接并完成握手", "S7 reconnected and completed handshake"),
			})
			break
		}
	}
}

func (c *Client) sendRequest(rosctr byte, fc, summary string, params, data []byte) (S7PDU, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.remoteAddr
	reqTimeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return S7PDU{}, errors.New(core.Tr("未连接至 S7 服务端", "Not connected to S7 server"))
	}

	ref := uint16(c.nextRef.Add(1))
	s7Raw := EncodeS7PDU(rosctr, ref, 0, 0, params, data)
	frame := BuildTPKT(EncodeCOTPDT(s7Raw, true))

	pr := &pendingReq{ch: make(chan S7PDU, 1)}
	c.pendMu.Lock()
	c.pending[ref] = pr
	c.pendMu.Unlock()

	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(frame)
	c.writeMu.Unlock()
	if err != nil {
		c.pendMu.Lock()
		delete(c.pending, ref)
		c.pendMu.Unlock()
		return S7PDU{}, fmt.Errorf(core.Tr("发送请求失败: %w", "Failed to send request: %w"), err)
	}
	c.requests.Add(1)
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		TxID:      &ref,
		FC:        fc,
		Summary:   summary,
		RawHex:    FormatHex(frame),
		Fields:    DescribeTPKTFields(frame),
	})

	timer := time.NewTimer(reqTimeout)
	defer timer.Stop()
	select {
	case resp, ok := <-pr.ch:
		if !ok {
			return S7PDU{}, errors.New(core.Tr("连接已断开，未收到应答", "Connection closed before receiving response"))
		}
		return resp, nil
	case <-timer.C:
		c.pendMu.Lock()
		delete(c.pending, ref)
		c.pendMu.Unlock()
		c.errCount.Add(1)
		return S7PDU{}, fmt.Errorf(core.Tr("等待应答超时 (%s)", "Response timeout (%s)"), reqTimeout)
	case <-c.stopCh:
		return S7PDU{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) ReadVar(addr string, count uint16, dataType string) (map[string]any, error) {
	if count == 0 {
		count = 1
	}
	it, inferredDT, err := ParseAddress(addr, count)
	if err != nil {
		return nil, err
	}
	if dataType == "" {
		dataType = inferredDT
	}
	params := make([]byte, 0, 14)
	params = append(params, FuncReadVar, 0x01)
	params = append(params, EncodeS7AnyItem(it)...)
	resp, err := c.sendRequest(ROSCTRJob, "0x04", fmt.Sprintf("Read Var %s (%s)", it.String(), dataType), params, nil)
	if err != nil {
		return nil, err
	}
	if code := uint16(resp.Header.ErrClass)<<8 | uint16(resp.Header.ErrCode); code != 0 {
		return nil, fmt.Errorf(core.Tr("S7 错误: %s", "S7 error: %s"), ErrCodeName(code))
	}
	items, err := ParseDataItems(resp.Data, 1)
	if err != nil {
		return nil, err
	}
	if items[0].RetCode != RetOK {
		return nil, fmt.Errorf(core.Tr("读取 %s 失败: %s", "Failed to read %s: %s"), addr, RetCodeName(items[0].RetCode))
	}
	raw := items[0].Data
	valStr := DecodeTypedValue(dataType, raw)
	return map[string]any{
		"address":  addr,
		"dataType": dataType,
		"retCode":  fmt.Sprintf("0x%02X", items[0].RetCode),
		"value":    valStr,
		"rawHex":   FormatHex(raw),
	}, nil
}

func (c *Client) WriteVar(addr, dataType, valStr string) (map[string]any, error) {
	it, inferredDT, err := ParseAddress(addr, 1)
	if err != nil {
		return nil, err
	}
	if dataType == "" {
		dataType = inferredDT
	}
	raw, err := EncodeTypedValue(dataType, valStr, it)
	if err != nil {
		return nil, err
	}
	if it.TSize == TSizeByte && len(raw) > 1 {
		it.Count = uint16(len(raw))
	}
	params := make([]byte, 0, 14)
	params = append(params, FuncWriteVar, 0x01)
	params = append(params, EncodeS7AnyItem(it)...)
	data := EncodeDataItemsWithPadding([]DataItem{{
		RetCode: RetReserved,
		TSize:   it.DataTSize(),
		Data:    raw,
	}}, []bool{it.TSize == TSizeBit && it.Count == 1})
	resp, err := c.sendRequest(ROSCTRJob, "0x05", fmt.Sprintf("Write Var %s = %s (%s)", it.String(), valStr, FormatHex(raw)), params, data)
	if err != nil {
		return nil, err
	}
	if code := uint16(resp.Header.ErrClass)<<8 | uint16(resp.Header.ErrCode); code != 0 {
		return nil, fmt.Errorf(core.Tr("S7 错误: %s", "S7 error: %s"), ErrCodeName(code))
	}
	if len(resp.Data) < 1 {
		return nil, errors.New(core.Tr("Write Var 应答缺少返回码", "Write Var response missing return code"))
	}
	rc := resp.Data[0]
	if rc != RetOK {
		return nil, fmt.Errorf(core.Tr("写入 %s 失败: %s", "Failed to write %s: %s"), addr, RetCodeName(rc))
	}
	return map[string]any{
		"address": addr,
		"retCode": fmt.Sprintf("0x%02X", rc),
		"status":  "Success",
	}, nil
}

func (c *Client) ReadSZL(szlID, szlIndex uint16) (map[string]any, error) {
	seq := byte(c.nextSeq.Add(1))
	params := EncodeUserdataParamReq(UDGroupCPU, UDSubReadSZL, seq)
	data := make([]byte, 8)
	data[0] = RetOK
	data[1] = DataTSizeOctet
	binary.BigEndian.PutUint16(data[2:4], 4)
	binary.BigEndian.PutUint16(data[4:6], szlID)
	binary.BigEndian.PutUint16(data[6:8], szlIndex)
	resp, err := c.sendRequest(ROSCTRUserdata, "SZL", fmt.Sprintf(core.Tr("读取 SZL ID=0x%04X Index=0x%04X", "Read SZL ID=0x%04X Index=0x%04X"), szlID, szlIndex), params, data)
	if err != nil {
		return nil, err
	}
	uh, err := ParseUserdataParam(resp.Params)
	if err != nil {
		return nil, err
	}
	if uh.ErrorCode != 0 {
		return nil, fmt.Errorf(core.Tr("SZL 错误: %s", "SZL error: %s"), ErrCodeName(uh.ErrorCode))
	}
	if len(resp.Data) < 12 || resp.Data[0] != RetOK {
		return nil, fmt.Errorf(core.Tr("SZL 数据异常 (ret=0x%02X len=%d)", "Invalid SZL data (ret=0x%02X len=%d)"), resp.Data[0], len(resp.Data))
	}
	payload := resp.Data[4:]
	rid := binary.BigEndian.Uint16(payload[0:2])
	ridx := binary.BigEndian.Uint16(payload[2:4])
	lenthdr := int(binary.BigEndian.Uint16(payload[4:6]))
	ndr := int(binary.BigEndian.Uint16(payload[6:8]))
	recs := payload[8:]
	decoded := make([]map[string]any, 0, ndr)
	for i := 0; i < ndr && (i+1)*lenthdr <= len(recs); i++ {
		rec := recs[i*lenthdr : (i+1)*lenthdr]
		switch rid {
		case SZLModuleID:
			if len(rec) >= 28 {
				decoded = append(decoded, map[string]any{
					"index": fmt.Sprintf("0x%04X", binary.BigEndian.Uint16(rec[0:2])),
					"name":  "OrderCode (MLFB)",
					"value": fmt.Sprintf("%s (BGTyp=0x%04X, HW=0x%04X, FW=0x%04X)", trimASCII(rec[2:22]), binary.BigEndian.Uint16(rec[22:24]), binary.BigEndian.Uint16(rec[24:26]), binary.BigEndian.Uint16(rec[26:28])),
				})
			}
		case SZLComponentID:
			if len(rec) >= 34 {
				idx := binary.BigEndian.Uint16(rec[0:2])
				label := fmt.Sprintf("Index 0x%04X", idx)
				switch idx {
				case 1:
					label = "PLC Name"
				case 2:
					label = "Module Name"
				case 3:
					label = "Plant ID"
				case 4:
					label = "Copyright"
				case 5:
					label = "Serial Number"
				case 7:
					label = "Module Type"
				}
				decoded = append(decoded, map[string]any{
					"index": fmt.Sprintf("0x%04X", idx),
					"name":  label,
					"value": trimASCII(rec[2:34]),
				})
			}
		case SZLCPUStatus:
			if len(rec) >= 20 {
				bzu := rec[3]
				stateText := fmt.Sprintf("0x%02X", bzu)
				switch bzu {
				case CPUStateRun:
					stateText = "RUN (0x08)"
				case CPUStateStopInternal, 0x01, 0x02, 0x04:
					stateText = fmt.Sprintf("STOP (0x%02X)", bzu)
				}
				decoded = append(decoded, map[string]any{
					"index": "0x0000",
					"name":  core.Tr("CPU 状态", "CPU State"),
					"value": stateText,
				})
			}
		default:
			decoded = append(decoded, map[string]any{
				"index": fmt.Sprintf("#%d", i+1),
				"name":  "RAW",
				"value": FormatHex(rec),
			})
		}
	}
	return map[string]any{
		"szlId":   fmt.Sprintf("0x%04X", rid),
		"index":   fmt.Sprintf("0x%04X", ridx),
		"lenthdr": lenthdr,
		"count":   ndr,
		"records": decoded,
		"rawHex":  FormatHex(payload),
	}, nil
}

func (c *Client) ReadClock() (map[string]any, error) {
	seq := byte(c.nextSeq.Add(1))
	params := EncodeUserdataParamReq(UDGroupTime, UDSubReadClock, seq)
	data := []byte{RetObjectNotExist, DataTSizeNull, 0x00, 0x00}
	resp, err := c.sendRequest(ROSCTRUserdata, "TIME RD", core.Tr("读取 PLC 时钟", "Read PLC clock"), params, data)
	if err != nil {
		return nil, err
	}
	uh, err := ParseUserdataParam(resp.Params)
	if err != nil {
		return nil, err
	}
	if uh.ErrorCode != 0 {
		return nil, fmt.Errorf(core.Tr("读取时钟失败: %s", "Failed to read clock: %s"), ErrCodeName(uh.ErrorCode))
	}
	if len(resp.Data) < 14 || resp.Data[0] != RetOK {
		return nil, fmt.Errorf(core.Tr("时钟应答无效 (ret=0x%02X len=%d)", "Invalid clock response (ret=0x%02X len=%d)"), resp.Data[0], len(resp.Data))
	}
	t, err := DecodeBCDTime10(resp.Data[4:14])
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"time":   t.Format("2006-01-02 15:04:05.000"),
		"rawHex": FormatHex(resp.Data[4:14]),
	}, nil
}

func (c *Client) SetClock(iso string) (map[string]any, error) {
	var t time.Time
	var err error
	if strings.TrimSpace(iso) == "" {
		t = time.Now()
	} else {
		t, err = time.ParseInLocation("2006-01-02 15:04:05", strings.TrimSpace(iso), time.Local)
		if err != nil {
			t, err = time.Parse(time.RFC3339, strings.TrimSpace(iso))
			if err != nil {
				return nil, fmt.Errorf(core.Tr("时间格式无效 (支持 2006-01-02 15:04:05 或 RFC3339): %w", "Invalid time format (supports 2006-01-02 15:04:05 or RFC3339): %w"), err)
			}
		}
	}
	seq := byte(c.nextSeq.Add(1))
	params := EncodeUserdataParamReq(UDGroupTime, UDSubSetClock, seq)
	data := EncodeDataItem(RetOK, DataTSizeOctet, EncodeBCDTime10(t), false)
	resp, err := c.sendRequest(ROSCTRUserdata, "TIME WR", fmt.Sprintf(core.Tr("设置 PLC 时钟: %s", "Set PLC clock: %s"), t.Format("2006-01-02 15:04:05")), params, data)
	if err != nil {
		return nil, err
	}
	uh, err := ParseUserdataParam(resp.Params)
	if err != nil {
		return nil, err
	}
	if uh.ErrorCode != 0 {
		return nil, fmt.Errorf(core.Tr("设置时钟失败: %s", "Failed to set clock: %s"), ErrCodeName(uh.ErrorCode))
	}
	return map[string]any{"ok": true, "time": t.Format("2006-01-02 15:04:05")}, nil
}

func (c *Client) PLCStop() (map[string]any, error) {
	resp, err := c.sendRequest(ROSCTRJob, "0x29", core.Tr("发送 PLC Stop 控制命令", "Send PLC Stop command"), EncodePLCStopParams(), nil)
	if err != nil {
		return nil, err
	}
	if code := uint16(resp.Header.ErrClass)<<8 | uint16(resp.Header.ErrCode); code != 0 {
		return nil, fmt.Errorf(core.Tr("PLC Stop 失败: %s", "PLC Stop failed: %s"), ErrCodeName(code))
	}
	return map[string]any{"ok": true, "cpuState": "STOP"}, nil
}

func (c *Client) PLCStart() (map[string]any, error) {
	resp, err := c.sendRequest(ROSCTRJob, "0x28", core.Tr("发送 PI-Service P_PROGRAM (暖启动 RUN)", "Send PI-Service P_PROGRAM (warm restart RUN)"), EncodePIStartParams(), nil)
	if err != nil {
		return nil, err
	}
	if code := uint16(resp.Header.ErrClass)<<8 | uint16(resp.Header.ErrCode); code != 0 {
		return nil, fmt.Errorf(core.Tr("PLC Start 失败: %s", "PLC Start failed: %s"), ErrCodeName(code))
	}
	return map[string]any{"ok": true, "cpuState": "RUN"}, nil
}

func (c *Client) SendRawTPKT(hexStr string) (map[string]any, error) {
	raw, err := ParseHex(hexStr)
	if err != nil {
		return nil, err
	}
	if len(raw) < TPKTMinLen {
		return nil, fmt.Errorf(core.Tr("原始 TPKT 报文长度不足 %d 字节", "Raw TPKT frame shorter than %d bytes"), TPKTMinLen)
	}
	c.mu.RLock()
	conn := c.conn
	peer := c.remoteAddr
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("未连接至 S7 服务端", "Not connected to S7 server"))
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write(raw)
	c.writeMu.Unlock()
	if err != nil {
		return nil, err
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        "RAW",
		Summary:   fmt.Sprintf(core.Tr("发送原始 TPKT 报文 (%d B)", "Sent raw TPKT frame (%d B)"), len(raw)),
		RawHex:    FormatHex(raw),
		Fields:    DescribeTPKTFields(raw),
	})
	return map[string]any{"ok": true, "sentBytes": len(raw)}, nil
}

func (c *Client) pollLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)

	for {
		select {
		case <-c.stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			connected := c.conn != nil
			c.mu.RUnlock()
			if !connected {
				continue
			}
			c.pollsMu.RLock()
			snapshot := make([]PollTask, len(c.polls))
			copy(snapshot, c.polls)
			c.pollsMu.RUnlock()

			var changed bool
			for idx, task := range snapshot {
				if !task.Enabled {
					continue
				}
				interval := time.Duration(task.IntervalMs) * time.Millisecond
				if last, ok := lastRun[task.ID]; ok && now.Sub(last) < interval {
					continue
				}
				lastRun[task.ID] = now
				res, err := c.ReadVar(task.Address, task.Count, task.DataType)
				c.pollsMu.Lock()
				if idx < len(c.polls) && c.polls[idx].ID == task.ID {
					c.polls[idx].UpdatedAt = now.Format("15:04:05.000")
					if err != nil {
						c.polls[idx].LastError = err.Error()
						c.polls[idx].LastValue = ""
					} else {
						c.polls[idx].LastError = ""
						c.polls[idx].LastValue = fmt.Sprintf("%v", res["value"])
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("s7:polls", c.ListPolls())
			}
		}
	}
}

func (c *Client) describePDUFC(pdu S7PDU) string {
	if pdu.Header.ROSCTR == ROSCTRUserdata {
		return "UD"
	}
	if len(pdu.Params) > 0 {
		return fmt.Sprintf("0x%02X", pdu.Params[0])
	}
	return fmt.Sprintf("R=0x%02X", pdu.Header.ROSCTR)
}

func (c *Client) describePDUSummary(pdu S7PDU) string {
	if code := uint16(pdu.Header.ErrClass)<<8 | uint16(pdu.Header.ErrCode); code != 0 {
		return fmt.Sprintf(core.Tr("S7 异常应答: %s", "S7 error response: %s"), ErrCodeName(code))
	}
	if pdu.Header.ROSCTR == ROSCTRUserdata {
		if uh, err := ParseUserdataParam(pdu.Params); err == nil {
			if uh.ErrorCode != 0 {
				return fmt.Sprintf(core.Tr("Userdata 异常: %s", "Userdata error: %s"), ErrCodeName(uh.ErrorCode))
			}
			return fmt.Sprintf(core.Tr("Userdata 应答 (group=0x%02X subfunc=0x%02X, %d B)", "Userdata resp (group=0x%02X subfunc=0x%02X, %d B)"), uh.Group, uh.Subfunc, len(pdu.Data))
		}
		return core.Tr("Userdata 应答", "Userdata resp")
	}
	if len(pdu.Params) > 0 {
		switch pdu.Params[0] {
		case FuncSetupComm:
			return core.Tr("SetupComm 应答", "SetupComm resp")
		case FuncReadVar:
			return fmt.Sprintf(core.Tr("Read Var 应答 (%d B)", "Read Var resp (%d B)"), len(pdu.Data))
		case FuncWriteVar:
			return fmt.Sprintf(core.Tr("Write Var 应答 (%s)", "Write Var resp (%s)"), FormatHex(pdu.Data))
		case FuncPLCStop:
			return core.Tr("PLC Stop 应答", "PLC Stop resp")
		case FuncPIService:
			return core.Tr("PI-Service 应答", "PI-Service resp")
		}
	}
	return fmt.Sprintf(core.Tr("S7 应答 (param=%d B, data=%d B)", "S7 resp (param=%d B, data=%d B)"), len(pdu.Params), len(pdu.Data))
}
