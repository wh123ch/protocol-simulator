package pcworx

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientStatus exposes connection and query metrics to the Vue UI.
type ClientStatus struct {
	State          string `json:"state"`
	Connected      bool   `json:"connected"`
	Peer           string `json:"peer"`
	LastError      string `json:"lastError"`
	SessionID      uint8  `json:"sessionId"`
	HandshakeDone  bool   `json:"handshakeDone"`
	LastQueryAt    string `json:"lastQueryAt"`
	LastInfoRawHex string `json:"lastInfoRawHex"`
	TxCount        uint64 `json:"txCount"`
	RxCount        uint64 `json:"rxCount"`
	QueryCount     uint64 `json:"queryCount"`
	ErrorCount     uint64 `json:"errorCount"`
}

// HandshakeResult reports the outcome of a full Init1 -> Init2 -> InfoRequest sequence.
type HandshakeResult struct {
	SessionID  uint8       `json:"sessionId"`
	Identity   PLCIdentity `json:"identity"`
	Init1RxHex string      `json:"init1RxHex"`
	Init2RxHex string      `json:"init2RxHex"`
	InfoRxHex  string      `json:"infoRxHex"`
	ElapsedMs  int64       `json:"elapsedMs"`
}

// ProbeResult reports the outcome of a raw HEX probe (no raw []byte fields).
type ProbeResult struct {
	TxHex          string             `json:"txHex"`
	RxHex          string             `json:"rxHex"`
	RxLength       int                `json:"rxLength"`
	Fields         []core.FieldDetail `json:"fields"`
	ParsedIdentity *PLCIdentity       `json:"parsedIdentity,omitempty"`
}

// Client manages a PCWorx TCP 1962 session using core.TCPReqRespClient.
type Client struct {
	host core.Host

	mu            sync.RWMutex
	cfg           ClientConfig
	mgr           *core.TCPReqRespClient
	sessionID     byte
	handshakeDone bool
	deviceInfo    PLCIdentity
	hasDeviceInfo bool
	lastQueryAt   string
	lastInfoHex   string
	keepStopCh    chan struct{}
	keepWG        sync.WaitGroup

	txCount    atomic.Uint64
	rxCount    atomic.Uint64
	queryCount atomic.Uint64
	errorCount atomic.Uint64
}

// NewClient constructs a stopped PCWorx client simulator.
func NewClient(host core.Host) *Client {
	return &Client{
		host: host,
		cfg:  DefaultClientConfig(),
	}
}

func (c *Client) logFrame(entry core.FrameLog) {
	if c.host != nil {
		c.host.Log(entry)
	}
}

func (c *Client) logSys(fc, peer, summary string, isErr bool) {
	c.logFrame(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("pcworx:client", c.SnapshotMap())
	}
}

// GetConfig returns a copy of ClientConfig.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) buildManager(cfg ClientConfig) *core.TCPReqRespClient {
	return core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    time.Duration(cfg.RequestTimeoutMs) * time.Millisecond,
		DialAndHandshake: func() (net.Conn, error) {
			return c.dialAndHandshake(cfg)
		},
		ReadFrame: ReadFrame,
		OnDisconnected: func(peer string, err error, willReconnect bool) {
			c.mu.Lock()
			c.handshakeDone = false
			c.mu.Unlock()
			msg := fmt.Sprintf(core.Tr("连接已断开 (%s): %v", "Connection lost (%s): %v"), peer, err)
			if willReconnect {
				msg = fmt.Sprintf(core.Tr("连接已断开 (%s)，将自动重连: %v", "Connection lost (%s), will auto-reconnect: %v"), peer, err)
			}
			c.logSys("DISCONNECT", peer, msg, true)
			c.emitSnapshot()
		},
		OnReconnectResult: func(peer string, err error) {
			if err != nil {
				c.errorCount.Add(1)
				c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("重连失败: %v", "Reconnect failed: %v"), err), true)
				c.emitSnapshot()
				return
			}
			c.mu.RLock()
			sid := c.sessionID
			qoc := c.cfg.QueryOnConnect
			c.mu.RUnlock()
			c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("已重新连接并完成 Init1/Init2 握手 (SID=0x%02X)", "Reconnected and completed Init1/Init2 handshake (SID=0x%02X)"), sid), false)
			c.emitSnapshot()
			if qoc {
				_, _ = c.QueryInfo()
			}
		},
		OnStateChange: func(state, lastError string) {
			c.emitSnapshot()
		},
	})
}

func (c *Client) dialAndHandshake(cfg ClientConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialer := net.Dialer{Timeout: time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond}
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to dial %s: %w"), addr, err)
	}
	peer := conn.RemoteAddr().String()
	reqTimeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond

	// Step 1: Init1
	init1 := EncodeInit1()
	_ = conn.SetDeadline(time.Now().Add(reqTimeout))
	if _, err := conn.Write(init1); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf(core.Tr("发送 Init1 失败: %w", "Failed to send Init1: %w"), err)
	}
	c.txCount.Add(1)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        "INIT1",
		Summary:   core.Tr("发送 Init1 初始化握手 (26 B)", "Sent Init1 handshake (26 B)"),
		RawHex:    core.FormatHexBytes(init1),
		Fields:    DescribeFrameFields(init1, false),
	})

	init1Resp, err := ReadFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf(core.Tr("读取 Init1Resp 失败: %w", "Failed to read Init1Resp: %w"), err)
	}
	c.rxCount.Add(1)
	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        "INIT1_RESP",
		Summary:   fmt.Sprintf(core.Tr("收到 Init1Resp (%d B)", "Received Init1Resp (%d B)"), len(init1Resp)),
		RawHex:    core.FormatHexBytes(init1Resp),
		Fields:    DescribeFrameFields(init1Resp, true),
	})

	sid, err := ParseInit1ResponseSID(init1Resp)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	// Step 2: Init2
	init2 := EncodeInit2(sid)
	_ = conn.SetDeadline(time.Now().Add(reqTimeout))
	if _, err := conn.Write(init2); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf(core.Tr("发送 Init2 失败: %w", "Failed to send Init2: %w"), err)
	}
	c.txCount.Add(1)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        "INIT2",
		Summary:   fmt.Sprintf(core.Tr("发送 Init2 握手 (SID=0x%02X, 22 B)", "Sent Init2 handshake (SID=0x%02X, 22 B)"), sid),
		RawHex:    core.FormatHexBytes(init2),
		Fields:    DescribeFrameFields(init2, false),
	})

	init2Resp, err := ReadFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf(core.Tr("读取 Init2Resp 失败: %w", "Failed to read Init2Resp: %w"), err)
	}
	c.rxCount.Add(1)
	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        "INIT2_RESP",
		Summary:   fmt.Sprintf(core.Tr("收到 Init2Resp (%d B)", "Received Init2Resp (%d B)"), len(init2Resp)),
		RawHex:    core.FormatHexBytes(init2Resp),
		Fields:    DescribeFrameFields(init2Resp, true),
	})

	_ = conn.SetDeadline(time.Time{})
	c.mu.Lock()
	c.sessionID = sid
	c.handshakeDone = true
	c.mu.Unlock()
	return conn, nil
}

// Start dials the server, executes Init1/Init2 handshake, starts idle-disconnect reader/reconnect loops,
// and optionally runs an initial InfoRequest query.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()

	c.mu.Lock()
	if c.mgr != nil {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	mgr := c.buildManager(cfg)
	c.mgr = mgr
	c.mu.Unlock()

	peer, err := mgr.Start()
	if err != nil {
		c.errorCount.Add(1)
		c.mu.Lock()
		c.mgr = nil
		c.mu.Unlock()
		c.logSys("ERROR", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), err.Error(), true)
		c.emitSnapshot()
		return err
	}

	keepStopCh := make(chan struct{})
	c.mu.Lock()
	sid := c.sessionID
	c.keepStopCh = keepStopCh
	c.keepWG.Add(1)
	go c.keepaliveLoop(keepStopCh)
	c.mu.Unlock()

	c.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("已建立 PCWorx 连接并完成握手 (SID=0x%02X)", "PCWorx connected and handshake completed (SID=0x%02X)"), sid), false)
	c.emitSnapshot()

	if cfg.QueryOnConnect {
		if _, qerr := c.QueryInfo(); qerr != nil {
			c.logSys("WARN", peer, fmt.Sprintf(core.Tr("连接后自动信息查询失败: %v", "Auto InfoQuery after connect failed: %v"), qerr), true)
		}
	}
	return nil
}

// Stop terminates keepalive, background reader, and reconnect loops promptly.
func (c *Client) Stop() error {
	c.mu.Lock()
	mgr := c.mgr
	keepStopCh := c.keepStopCh
	c.mgr = nil
	c.keepStopCh = nil
	c.handshakeDone = false
	c.mu.Unlock()

	if mgr == nil {
		return nil
	}
	_, _, _, peer := mgr.State()
	if keepStopCh != nil {
		close(keepStopCh)
	}
	mgr.Stop(nil)
	c.keepWG.Wait()
	c.logSys("STOP", peer, core.Tr("PCWorx 客户端已停止", "PCWorx client stopped"), false)
	c.emitSnapshot()
	return nil
}

// Reconnect drops the active socket and triggers an immediate reconnect + handshake.
func (c *Client) Reconnect() error {
	c.mu.RLock()
	mgr := c.mgr
	c.mu.RUnlock()
	if mgr == nil {
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	return mgr.Reconnect()
}

func (c *Client) keepaliveLoop(stopCh <-chan struct{}) {
	defer c.keepWG.Done()
	last := time.Now()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			interval := c.cfg.KeepaliveIntervalMs
			mgr := c.mgr
			c.mu.RUnlock()
			if interval <= 0 || mgr == nil {
				last = now
				continue
			}
			_, _, connected, _ := mgr.State()
			if !connected {
				last = now
				continue
			}
			if now.Sub(last) < time.Duration(interval)*time.Millisecond {
				continue
			}
			last = now
			// Reuse verified InfoRequest (0x01 0x06) rather than fabricating an undocumented keepalive opcode.
			_, _ = c.QueryInfo()
		}
	}
}

func (c *Client) roundTrip(tx []byte, fc, txSummary string) ([]byte, error) {
	c.mu.RLock()
	mgr := c.mgr
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if mgr == nil {
		return nil, errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	_, _, _, peer := mgr.State()
	resp, err := mgr.RoundTrip(tx, timeout, func(p string) {
		peer = p
		c.txCount.Add(1)
		c.logFrame(core.FrameLog{
			Direction: core.DirTX,
			Peer:      p,
			FC:        fc,
			Summary:   txSummary,
			RawHex:    core.FormatHexBytes(tx),
			Fields:    DescribeFrameFields(tx, false),
		})
	})
	if err != nil {
		c.errorCount.Add(1)
		return nil, err
	}
	c.rxCount.Add(1)
	rxFC := "RESP"
	rxSummary := fmt.Sprintf(core.Tr("收到响应 (%d B)", "Received response (%d B)"), len(resp))
	if len(resp) >= 2 {
		rxFC = ShortOp(resp[0], resp[1])
		rxSummary = fmt.Sprintf(core.Tr("收到 %s (%d B)", "Received %s (%d B)"), SubCmdName(resp[0], resp[1]), len(resp))
	}
	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        rxFC,
		Summary:   rxSummary,
		RawHex:    core.FormatHexBytes(resp),
		Fields:    DescribeFrameFields(resp, true),
	})
	return resp, nil
}

// QueryInfo sends the verified 14-byte InfoRequest (0x01 0x06) using the current SessionID.
func (c *Client) QueryInfo() (*PLCIdentity, error) {
	c.mu.RLock()
	sid := c.sessionID
	c.mu.RUnlock()
	tx := EncodeInfoRequest(sid)
	resp, err := c.roundTrip(tx, "INFO_REQ", fmt.Sprintf(core.Tr("发送 InfoRequest (SID=0x%02X, 14 B)", "Sent InfoRequest (SID=0x%02X, 14 B)"), sid))
	if err != nil {
		return nil, err
	}
	ident, err := ParseInfoResponse(resp)
	if err != nil {
		c.errorCount.Add(1)
		return nil, err
	}
	c.queryCount.Add(1)
	c.mu.Lock()
	c.deviceInfo = ident
	c.hasDeviceInfo = true
	c.lastQueryAt = time.Now().Format("15:04:05")
	c.lastInfoHex = core.FormatHexBytes(resp)
	c.mu.Unlock()
	c.emitSnapshot()
	return &ident, nil
}

// HandshakeAndQuery executes the full Init1 -> Init2 -> InfoRequest sequence over the active connection
// (mirroring pcworx-info.nse end-to-end).
func (c *Client) HandshakeAndQuery() (*HandshakeResult, error) {
	start := time.Now()
	init1 := EncodeInit1()
	init1Resp, err := c.roundTrip(init1, "INIT1", core.Tr("发送 Init1 初始化握手 (26 B)", "Sent Init1 handshake (26 B)"))
	if err != nil {
		return nil, err
	}
	sid, err := ParseInit1ResponseSID(init1Resp)
	if err != nil {
		c.errorCount.Add(1)
		return nil, err
	}
	init2 := EncodeInit2(sid)
	init2Resp, err := c.roundTrip(init2, "INIT2", fmt.Sprintf(core.Tr("发送 Init2 握手 (SID=0x%02X, 22 B)", "Sent Init2 handshake (SID=0x%02X, 22 B)"), sid))
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.sessionID = sid
	c.handshakeDone = true
	c.mu.Unlock()

	infoReq := EncodeInfoRequest(sid)
	infoResp, err := c.roundTrip(infoReq, "INFO_REQ", fmt.Sprintf(core.Tr("发送 InfoRequest (SID=0x%02X, 14 B)", "Sent InfoRequest (SID=0x%02X, 14 B)"), sid))
	if err != nil {
		return nil, err
	}
	ident, err := ParseInfoResponse(infoResp)
	if err != nil {
		c.errorCount.Add(1)
		return nil, err
	}
	c.queryCount.Add(1)
	c.mu.Lock()
	c.deviceInfo = ident
	c.hasDeviceInfo = true
	c.lastQueryAt = time.Now().Format("15:04:05")
	c.lastInfoHex = core.FormatHexBytes(infoResp)
	c.mu.Unlock()
	c.emitSnapshot()

	return &HandshakeResult{
		SessionID:  sid,
		Identity:   ident,
		Init1RxHex: core.FormatHexBytes(init1Resp),
		Init2RxHex: core.FormatHexBytes(init2Resp),
		InfoRxHex:  core.FormatHexBytes(infoResp),
		ElapsedMs:  time.Since(start).Milliseconds(),
	}, nil
}

// SendRawProbe transmits arbitrary hex bytes over the active connection for protocol probing.
func (c *Client) SendRawProbe(hexStr string, expectResponse bool) (*ProbeResult, error) {
	tx, err := core.ParseHexString(hexStr)
	if err != nil {
		return nil, err
	}
	if len(tx) == 0 {
		return nil, errors.New(core.Tr("HEX 探测报文不能为空", "HEX probe payload cannot be empty"))
	}
	c.mu.RLock()
	mgr := c.mgr
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if mgr == nil {
		return nil, errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	fc := "RAW_TX"
	if len(tx) >= 2 {
		fc = ShortOp(tx[0], tx[1])
	}
	if !expectResponse {
		err = mgr.SendOnly(tx, timeout, func(p string) {
			c.txCount.Add(1)
			c.logFrame(core.FrameLog{
				Direction: core.DirTX,
				Peer:      p,
				FC:        fc,
				Summary:   fmt.Sprintf(core.Tr("发送原始 HEX 探测 (%d B，不等待应答)", "Sent raw HEX probe (%d B, no wait)"), len(tx)),
				RawHex:    core.FormatHexBytes(tx),
				Fields:    DescribeFrameFields(tx, false),
			})
		})
		if err != nil {
			c.errorCount.Add(1)
			return nil, err
		}
		c.emitSnapshot()
		return &ProbeResult{
			TxHex:  core.FormatHexBytes(tx),
			Fields: DescribeFrameFields(tx, false),
		}, nil
	}

	rx, err := c.roundTrip(tx, fc, fmt.Sprintf(core.Tr("发送原始 HEX 探测 (%d B)", "Sent raw HEX probe (%d B)"), len(tx)))
	if err != nil {
		return nil, err
	}
	res := &ProbeResult{
		TxHex:    core.FormatHexBytes(tx),
		RxHex:    core.FormatHexBytes(rx),
		RxLength: len(rx),
		Fields:   DescribeFrameFields(rx, true),
	}
	if ident, perr := ParseInfoResponse(rx); perr == nil {
		res.ParsedIdentity = &ident
	}
	c.emitSnapshot()
	return res, nil
}

// SnapshotMap returns a JSON-safe client snapshot for the Vue frontend (no raw []byte).
func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	mgr := c.mgr
	cfg := c.cfg
	sid := c.sessionID
	hsDone := c.handshakeDone
	devInfo := c.deviceInfo
	hasInfo := c.hasDeviceInfo
	lastQueryAt := c.lastQueryAt
	lastInfoHex := c.lastInfoHex
	c.mu.RUnlock()

	state := core.ConnStateStopped
	lastErr := ""
	connected := false
	peer := ""
	if mgr != nil {
		state, lastErr, connected, peer = mgr.State()
	}

	var devPtr *PLCIdentity
	if hasInfo {
		cp := devInfo
		devPtr = &cp
	}

	return map[string]any{
		"config":     cfg,
		"deviceInfo": devPtr,
		"status": ClientStatus{
			State:          state,
			Connected:      connected,
			Peer:           peer,
			LastError:      lastErr,
			SessionID:      sid,
			HandshakeDone:  hsDone,
			LastQueryAt:    lastQueryAt,
			LastInfoRawHex: lastInfoHex,
			TxCount:        c.txCount.Load(),
			RxCount:        c.rxCount.Load(),
			QueryCount:     c.queryCount.Load(),
			ErrorCount:     c.errorCount.Load(),
		},
	}
}
