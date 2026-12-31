package proconos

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

const maxClientHistory = 100

// ClientStatus exposes connection state, counters, and decoded device info without raw []byte.
type ClientStatus struct {
	State          string     `json:"state"`
	Connected      bool       `json:"connected"`
	LastError      string     `json:"lastError"`
	Peer           string     `json:"peer"`
	LastQueryAt    string     `json:"lastQueryAt"`
	TotalTx        uint64     `json:"totalTx"`
	TotalRx        uint64     `json:"totalRx"`
	TotalErrors    uint64     `json:"totalErrors"`
	ReconnectCount uint64     `json:"reconnectCount"`
	HasDeviceInfo  bool       `json:"hasDeviceInfo"`
	HeaderHex      string     `json:"headerHex"`
	DeviceInfo     DeviceInfo `json:"deviceInfo"`
	LastReplyHex   string     `json:"lastReplyHex"`
}

type pendingReply struct {
	data []byte
	err  error
}

// Client implements a ProConOS TCP 20547 info-query client with background idle
// disconnect detection, automatic/manual reconnection, and raw HEX probing.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	peer        string
	state       string
	lastError   string
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup

	lastQueryAt   string
	hasDeviceInfo bool
	headerHex     string
	deviceInfo    DeviceInfo
	lastReplyHex  string
	history       []ProbeRecord

	ioMu       sync.Mutex
	respMu     sync.Mutex
	pendingCh  chan pendingReply
	expectInfo bool

	totalTx        atomic.Uint64
	totalRx        atomic.Uint64
	totalErrors    atomic.Uint64
	reconnectCount atomic.Uint64
}

// NewClient constructs a stopped ProConOS info-query client simulator.
func NewClient(host core.Host) *Client {
	return &Client{
		host:    host,
		cfg:     DefaultClientConfig(),
		state:   core.ConnStateStopped,
		history: []ProbeRecord{},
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
		c.host.Emit("proconos:client", c.SnapshotMap())
	}
}

func (c *Client) recordHistory(dir, peer, op string, raw []byte, summary string, isErr bool) {
	rec := ProbeRecord{
		Time:    time.Now().Format("15:04:05.000"),
		Dir:     dir,
		Peer:    peer,
		Op:      op,
		RawHex:  core.FormatHexBytes(limitBytes(raw, 96)),
		Summary: summary,
		IsError: isErr,
	}
	c.mu.Lock()
	c.history = append(c.history, rec)
	if len(c.history) > maxClientHistory {
		c.history = c.history[len(c.history)-maxClientHistory:]
	}
	c.mu.Unlock()
}

// ClearHistory empties the client probe history list.
func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.history = []ProbeRecord{}
	c.mu.Unlock()
	c.emitSnapshot()
}

// GetConfig returns a copy of ClientConfig.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) dial(cfg ClientConfig) (net.Conn, string, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, addr, fmt.Errorf(core.Tr("TCP 连接 %s 失败: %w", "TCP dial %s failed: %w"), addr, err)
	}
	return conn, conn.RemoteAddr().String(), nil
}

// Start dials the ProConOS TCP endpoint, launches background read & reconnect loops,
// and optionally executes an initial verified info query.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.lastError = ""
	c.mu.Unlock()

	conn, peer, err := c.dial(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", peer, err.Error(), true)
		c.emitSnapshot()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	c.mu.Lock()
	c.running = true
	c.conn = conn
	c.peer = peer
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("已连接 ProConOS 服务端 (%s)", "Connected to ProConOS server (%s)"), peer), false)
	c.emitSnapshot()

	if cfg.QueryOnConnect {
		if _, qerr := c.QueryInfo(); qerr != nil {
			c.logSys("ERROR", peer, core.Tr("连接后自动信息查询失败: ", "Initial info query failed: ")+qerr.Error(), true)
		}
	}
	return nil
}

// Stop terminates background loops, closes the active socket, and waits for goroutines to exit.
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
	c.stopCh = nil
	c.conn = nil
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
	c.logSys("STOP", peer, core.Tr("ProConOS 客户端已停止", "ProConOS client stopped"), false)
	c.emitSnapshot()
	return nil
}

// Reconnect drops the active connection (if any) and triggers an immediate reconnect attempt.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	conn := c.conn
	c.conn = nil
	c.state = core.ConnStateReconnecting
	c.lastError = ""
	rch := c.reconnectCh
	c.mu.Unlock()

	c.failPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	if conn != nil {
		_ = conn.Close()
	}
	c.emitSnapshot()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) failPending(err error) {
	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
	c.expectInfo = false
	c.respMu.Unlock()
	if ch != nil {
		ch <- pendingReply{err: err}
	}
}

func (c *Client) deliverPending(data []byte) bool {
	c.respMu.Lock()
	ch := c.pendingCh
	if ch != nil {
		c.pendingCh = nil
		c.expectInfo = false
	}
	c.respMu.Unlock()
	if ch == nil {
		return false
	}
	ch <- pendingReply{data: data}
	return true
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh <-chan struct{}) {
	defer sRecover()
	defer c.wg.Done()

	tmp := make([]byte, 2048)
	var buf []byte
	for {
		c.respMu.Lock()
		expecting := c.pendingCh != nil && c.expectInfo
		c.respMu.Unlock()

		// Use a short reassembly deadline only while buffering a partial 0xCC response so
		// truncated server responses (e.g. fault injection) surface promptly instead of stalling.
		if len(buf) > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		} else {
			_ = conn.SetReadDeadline(time.Time{})
		}

		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(buf) > 8192 {
				buf = buf[len(buf)-4096:]
			}
			if expecting && buf[0] == MagicByte {
				if _, derr := DecodeInfoResponse(buf); derr == nil {
					pkt := append([]byte(nil), buf...)
					buf = nil
					c.handleIncoming(peer, pkt)
					continue
				}
				// Incomplete 0xCC response; wait briefly for remaining bytes.
				continue
			}
			pkt := append([]byte(nil), buf...)
			buf = nil
			c.handleIncoming(peer, pkt)
		}

		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && len(buf) > 0 {
				pkt := append([]byte(nil), buf...)
				buf = nil
				c.handleIncoming(peer, pkt)
				continue
			}
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
	}
}

func sRecover() {
	_ = recover()
}

func (c *Client) handleIncoming(peer string, pkt []byte) {
	if c.deliverPending(pkt) {
		return
	}
	// Unsolicited data received when no request is in flight.
	c.totalRx.Add(1)
	decoded, derr := DecodeInfoResponse(pkt)
	summary := fmt.Sprintf(core.Tr("收到主动/未配对数据 (%d B)", "Received unsolicited data (%d B)"), len(pkt))
	var fields []core.FieldDetail
	if len(pkt) > 0 && pkt[0] == MagicByte {
		fields = DescribeInfoResponseFields(pkt, decoded, derr)
	} else {
		fields = DescribeUnknownFrameFields(pkt, core.Tr("未配对的原始数据", "Unsolicited raw bytes"))
	}
	c.recordHistory("RX", peer, "UNSOLICITED", pkt, summary, derr != nil)
	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        "UNSOLICITED",
		Summary:   summary,
		RawHex:    core.FormatHexBytes(limitBytes(pkt, 128)),
		Fields:    fields,
		IsError:   derr != nil,
	})
	c.emitSnapshot()
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn {
		c.mu.Unlock()
		return
	}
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

	_ = conn.Close()
	c.failPending(err)

	msg := fmt.Sprintf(core.Tr("连接已断开 (%s): %v", "Connection lost (%s): %v"), peer, err)
	if autoRec {
		msg = fmt.Sprintf(core.Tr("连接已断开 (%s)，将自动重连: %v", "Connection lost (%s), will auto-reconnect: %v"), peer, err)
	}
	c.logSys("DISCONNECT", peer, msg, true)
	c.emitSnapshot()

	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) reconnectLoop(stopCh <-chan struct{}, rch <-chan bool) {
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
			if !cfg.AutoReconnect && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.emitSnapshot()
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
			manual = false

			c.mu.RLock()
			running = c.running
			connected = c.conn != nil
			cfg = c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}

			conn, peer, err := c.dial(cfg)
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
				c.logSys("RECONNECT", cfg.Host, core.Tr("重连失败: ", "Reconnect failed: ")+err.Error(), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect {
					break
				}
				continue
			}

			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = conn.Close()
				return
			}
			c.conn = conn
			c.peer = peer
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, peer, stopCh)
			c.mu.Unlock()

			c.reconnectCount.Add(1)
			c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("已重新连接 ProConOS 服务端 (%s)", "Reconnected to ProConOS server (%s)"), peer), false)
			c.emitSnapshot()
			if cfg.QueryOnConnect {
				if _, qerr := c.QueryInfo(); qerr != nil {
					c.logSys("ERROR", peer, core.Tr("重连后自动信息查询失败: ", "Post-reconnect info query failed: ")+qerr.Error(), true)
				}
			}
			break
		}
	}
}

func (c *Client) exchange(tx []byte, expectInfo bool, op string, txFields []core.FieldDetail, txSummary string) ([]byte, string, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	stopCh := c.stopCh
	c.mu.RUnlock()
	if conn == nil {
		return nil, peer, errors.New(core.Tr("ProConOS 未连接", "ProConOS client not connected"))
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	ch := make(chan pendingReply, 1)
	c.respMu.Lock()
	c.pendingCh = ch
	c.expectInfo = expectInfo
	c.respMu.Unlock()

	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, werr := conn.Write(tx)
	_ = conn.SetWriteDeadline(time.Time{})
	if werr != nil {
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
			c.expectInfo = false
		}
		c.respMu.Unlock()
		c.totalErrors.Add(1)
		c.markDisconnected(conn, werr)
		return nil, peer, werr
	}

	c.totalTx.Add(1)
	c.recordHistory("TX", peer, op, tx, txSummary, false)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        op,
		Summary:   txSummary,
		RawHex:    core.FormatHexBytes(limitBytes(tx, 128)),
		Fields:    txFields,
	})

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rep := <-ch:
		return rep.data, peer, rep.err
	case <-timer.C:
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
			c.expectInfo = false
		}
		c.respMu.Unlock()
		c.totalErrors.Add(1)
		err := fmt.Errorf(core.Tr("等待应答超时 (%s)", "Timed out waiting for response (%s)"), timeout)
		c.mu.Lock()
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", peer, err.Error(), true)
		c.emitSnapshot()
		return nil, peer, err
	case <-stopCh:
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
			c.expectInfo = false
		}
		c.respMu.Unlock()
		return nil, peer, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// QueryInfo sends the verified 10-byte proconos-info.nse frame and decodes the 5-field response.
func (c *Client) QueryInfo() (*InfoResponse, error) {
	req := InfoRequestBytes()
	raw, peer, err := c.exchange(
		req,
		true,
		"INFO_QUERY",
		DescribeInfoRequestFields(req),
		core.Tr("发送设备信息查询 (proconos-info.nse 10 B)", "Sent device info query (proconos-info.nse 10 B)"),
	)
	if err != nil {
		return nil, err
	}

	c.totalRx.Add(1)
	resp, derr := DecodeInfoResponse(raw)
	rxSum := fmt.Sprintf(core.Tr("收到设备信息 (%d B): %s / %s", "Received device info (%d B): %s / %s"), len(raw), resp.Info.PLCType, resp.Info.ProjectName)
	if derr != nil {
		c.totalErrors.Add(1)
		rxSum = fmt.Sprintf(core.Tr("响应解析失败 (%d B): %s", "Response parse failed (%d B): %s"), len(raw), derr.Error())
	}
	c.recordHistory("RX", peer, "INFO_RESP", raw, rxSum, derr != nil)
	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        "INFO_RESP",
		Summary:   rxSum,
		RawHex:    core.FormatHexBytes(limitBytes(raw, 128)),
		Fields:    DescribeInfoResponseFields(raw, resp, derr),
		IsError:   derr != nil,
	})

	c.mu.Lock()
	c.lastQueryAt = time.Now().Format("15:04:05")
	c.lastReplyHex = core.FormatHexBytes(limitBytes(raw, 160))
	if derr == nil {
		c.hasDeviceInfo = true
		c.headerHex = resp.HeaderHex
		c.deviceInfo = resp.Info
		c.lastError = ""
	} else {
		c.lastError = derr.Error()
	}
	c.mu.Unlock()
	c.emitSnapshot()
	return resp, derr
}

// SendRawProbe transmits arbitrary user-supplied HEX bytes on the active TCP connection
// and decodes the reply if it matches the verified 0xCC info response layout.
func (c *Client) SendRawProbe(hexStr string) (string, error) {
	tx, err := core.ParseHexString(hexStr)
	if err != nil {
		return "", err
	}
	if len(tx) == 0 {
		return "", errors.New(core.Tr("HEX 载荷不能为空", "HEX payload cannot be empty"))
	}
	var fields []core.FieldDetail
	if IsInfoRequest(tx) {
		fields = DescribeInfoRequestFields(tx)
	} else {
		fields = DescribeUnknownFrameFields(tx, core.Tr("用户自定义原始 HEX 探测（未核实专有帧）", "User-supplied raw HEX probe (unverified frame)"))
	}
	raw, peer, err := c.exchange(
		tx,
		IsInfoRequest(tx),
		"RAW_PROBE",
		fields,
		fmt.Sprintf(core.Tr("发送原始 HEX 探测 (%d B)", "Sent raw HEX probe (%d B)"), len(tx)),
	)
	if err != nil {
		return "", err
	}

	c.totalRx.Add(1)
	var rxFields []core.FieldDetail
	var rxErr error
	rxSum := fmt.Sprintf(core.Tr("原始探测应答 (%d B)", "Raw probe reply (%d B)"), len(raw))
	if len(raw) > 0 && raw[0] == MagicByte {
		resp, derr := DecodeInfoResponse(raw)
		rxErr = derr
		rxFields = DescribeInfoResponseFields(raw, resp, derr)
		if derr == nil {
			rxSum = fmt.Sprintf(core.Tr("原始探测解析为设备信息 (%d B)", "Raw probe decoded as device info (%d B)"), len(raw))
			c.mu.Lock()
			c.hasDeviceInfo = true
			c.headerHex = resp.HeaderHex
			c.deviceInfo = resp.Info
			c.lastQueryAt = time.Now().Format("15:04:05")
			c.mu.Unlock()
		}
	} else {
		rxFields = DescribeUnknownFrameFields(raw, core.Tr("非 0xCC 原始响应字节", "Non-0xCC raw response bytes"))
	}
	replyHex := core.FormatHexBytes(limitBytes(raw, 160))
	c.recordHistory("RX", peer, "RAW_RESP", raw, rxSum, rxErr != nil)
	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        "RAW_RESP",
		Summary:   rxSum,
		RawHex:    replyHex,
		Fields:    rxFields,
		IsError:   rxErr != nil,
	})
	c.mu.Lock()
	c.lastReplyHex = replyHex
	c.mu.Unlock()
	c.emitSnapshot()
	return replyHex, nil
}

// SnapshotMap returns a JSON-safe client snapshot containing no raw []byte slices.
func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	st := ClientStatus{
		State:          c.state,
		Connected:      c.conn != nil,
		LastError:      c.lastError,
		Peer:           c.peer,
		LastQueryAt:    c.lastQueryAt,
		TotalTx:        c.totalTx.Load(),
		TotalRx:        c.totalRx.Load(),
		TotalErrors:    c.totalErrors.Load(),
		ReconnectCount: c.reconnectCount.Load(),
		HasDeviceInfo:  c.hasDeviceInfo,
		HeaderHex:      c.headerHex,
		DeviceInfo:     c.deviceInfo,
		LastReplyHex:   c.lastReplyHex,
	}
	hist := make([]ProbeRecord, len(c.history))
	copy(hist, c.history)
	c.mu.RUnlock()

	return map[string]any{
		"config":  cfg,
		"status":  st,
		"history": hist,
	}
}
