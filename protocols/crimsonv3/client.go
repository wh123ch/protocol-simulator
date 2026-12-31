package crimsonv3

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

// Client implements the publicly verified Red Lion Crimson V3 fingerprint client subset.
// Supports both managed persistent TCP connections (with idle disconnect detection and
// auto-reconnect) and optional NSE-style short connections (one TCP conn per probe).
type Client struct {
	host core.Host

	mu               sync.RWMutex
	cfg              ClientConfig
	tcp              *core.TCPReqRespClient
	lastManufacturer string
	lastModel        string
	lastProbeAt      string
	lastRawReplyHex  string
	history          []ProbeRecord

	totalTx        atomic.Uint64
	totalRx        atomic.Uint64
	totalErr       atomic.Uint64
	reconnectCount atomic.Uint64
	mfrOK          atomic.Uint64
	modelOK        atomic.Uint64
}

// NewClient constructs a stopped Crimson V3 client simulator.
func NewClient(host core.Host) *Client {
	return &Client{
		host:    host,
		cfg:     DefaultClientConfig(),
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
		c.host.Emit("crimson-v3:client", c.SnapshotMap())
	}
}

// GetConfig returns a copy of ClientConfig.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) dialTCP(cfg ClientConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialer := net.Dialer{Timeout: time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond}
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf(core.Tr("TCP 连接 %s 失败: %w", "TCP dial %s failed: %w"), addr, err)
	}
	return conn, nil
}

// Start connects to the remote Crimson V3 TCP endpoint and starts background read/reconnect loops.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.tcp != nil {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	mgr := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    time.Duration(cfg.RequestTimeoutMs) * time.Millisecond,
		DialAndHandshake: func() (net.Conn, error) {
			return c.dialTCP(cfg)
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) {
			return ReadFrame(conn, DefaultMaxFrameBytes)
		},
		OnDisconnected: func(peer string, err error, willReconnect bool) {
			c.totalErr.Add(1)
			msg := fmt.Sprintf(core.Tr("连接已断开: %v", "Connection disconnected: %v"), err)
			if willReconnect {
				msg += core.Tr("（将自动重连）", " (auto-reconnect scheduled)")
			}
			c.logSys("DISCONNECT", peer, msg, true)
			c.emitSnapshot()
		},
		OnReconnectResult: func(peer string, err error) {
			if err != nil {
				c.totalErr.Add(1)
				c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("重连失败: %v", "Reconnect failed: %v"), err), true)
			} else {
				c.reconnectCount.Add(1)
				c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("已重新连接 Crimson V3 服务端 %s", "Reconnected to Crimson V3 server %s"), peer), false)
			}
			c.emitSnapshot()
		},
		OnStateChange: func(_, _ string) {
			c.emitSnapshot()
		},
	})

	peer, err := mgr.Start()
	if err != nil {
		c.totalErr.Add(1)
		c.logSys("ERROR", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), err.Error(), true)
		c.emitSnapshot()
		return err
	}

	c.mu.Lock()
	c.tcp = mgr
	c.mu.Unlock()

	c.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("已连接 Crimson V3 服务端 %s（仅公开指纹子集）", "Connected to Crimson V3 server %s (verified fingerprint subset only)"), peer), false)
	c.emitSnapshot()
	return nil
}

// Stop closes the active connection and stops background reader/reconnect goroutines cleanly.
func (c *Client) Stop() error {
	c.mu.Lock()
	mgr := c.tcp
	c.tcp = nil
	c.mu.Unlock()
	if mgr == nil {
		return nil
	}
	_, _, _, peer := mgr.State()
	mgr.Stop(nil)
	c.logSys("STOP", peer, core.Tr("Crimson V3 客户端已停止", "Crimson V3 client stopped"), false)
	c.emitSnapshot()
	return nil
}

// Reconnect drops the active connection (if any) and triggers an immediate reconnect.
func (c *Client) Reconnect() error {
	c.mu.RLock()
	mgr := c.tcp
	c.mu.RUnlock()
	if mgr == nil {
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	return mgr.Reconnect()
}

// ClearHistory empties client probe history records.
func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.history = []ProbeRecord{}
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) recordHistory(rec ProbeRecord) {
	c.mu.Lock()
	c.history = append(c.history, rec)
	if len(c.history) > maxClientHistory {
		c.history = c.history[len(c.history)-maxClientHistory:]
	}
	c.mu.Unlock()
}

func (c *Client) resolveShortConn(override *bool) bool {
	if override != nil {
		return *override
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.NSEShortConn
}

func (c *Client) exchangeShortConn(reqBytes []byte, reqFrame *Frame) (peer string, resp []byte, err error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()

	conn, derr := c.dialTCP(cfg)
	if derr != nil {
		return net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), nil, derr
	}
	peer = conn.RemoteAddr().String()
	defer func() { _ = conn.Close() }()

	c.logSys("CONNECT", peer, core.Tr("NSE 短连接探测：已建立临时 TCP 连接", "NSE short-conn probe: temporary TCP connection opened"), false)

	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, werr := conn.Write(reqBytes)
	_ = conn.SetWriteDeadline(time.Time{})
	if werr != nil {
		return peer, nil, werr
	}
	c.totalTx.Add(1)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        reqFrame.Op,
		Summary:   fmt.Sprintf(core.Tr("发送 %s (%d B, 短连接)", "TX %s (%d B, short conn)"), OpDisplayName(reqFrame.Op), len(reqBytes)),
		RawHex:    core.FormatHexBytes(limitBytes(reqBytes, 64)),
		Fields:    DescribeProbeRequestFields(reqFrame),
	})

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	resp, rerr := ReadFrame(conn, DefaultMaxFrameBytes)
	_ = conn.SetReadDeadline(time.Time{})
	if rerr != nil {
		return peer, nil, rerr
	}
	return peer, resp, nil
}

func (c *Client) sendAndParse(rawReq []byte, expectedKind string, shortConn bool) (*ProbeRecord, error) {
	start := time.Now()
	reqFrame := DecodeProbeRequest(rawReq)
	if expectedKind == "" {
		expectedKind = reqFrame.Kind
	}

	var peer string
	var resp []byte
	var err error
	mode := "persistent"

	if shortConn {
		mode = "nse_short"
		peer, resp, err = c.exchangeShortConn(rawReq, reqFrame)
	} else {
		c.mu.RLock()
		mgr := c.tcp
		timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
		c.mu.RUnlock()
		if mgr == nil {
			return nil, errors.New(core.Tr("客户端未启动，请先连接或启用 NSE 短连接模式", "Client not started; connect first or enable NSE short-conn mode"))
		}
		_, _, _, peer = mgr.State()
		resp, err = mgr.RoundTrip(rawReq, timeout, func(p string) {
			peer = p
			c.totalTx.Add(1)
			c.logFrame(core.FrameLog{
				Direction: core.DirTX,
				Peer:      p,
				FC:        reqFrame.Op,
				Summary:   fmt.Sprintf(core.Tr("发送 %s (%d B)", "TX %s (%d B)"), OpDisplayName(reqFrame.Op), len(rawReq)),
				RawHex:    core.FormatHexBytes(limitBytes(rawReq, 64)),
				Fields:    DescribeProbeRequestFields(reqFrame),
			})
		})
	}

	rec := &ProbeRecord{
		Time:       start.Format("15:04:05.000"),
		Mode:       mode,
		Kind:       expectedKind,
		Peer:       peer,
		RequestHex: core.FormatHexBytes(limitBytes(rawReq, 64)),
		LatencyMs:  time.Since(start).Milliseconds(),
	}

	if err != nil {
		c.totalErr.Add(1)
		rec.OK = false
		rec.Error = err.Error()
		c.recordHistory(*rec)
		c.logSys("ERROR", peer, fmt.Sprintf(core.Tr("%s 探测失败: %v", "%s probe failed: %v"), OpDisplayName(reqFrame.Op), err), true)
		c.emitSnapshot()
		return rec, err
	}

	c.totalRx.Add(1)
	rf := DecodeProbeResponse(resp, expectedKind)
	respHex := core.FormatHexBytes(limitBytes(resp, 64))
	rec.ResponseHex = respHex
	rec.HeaderHex = core.FormatHexBytes(rf.Header4)
	rec.Value = rf.Value
	rec.OK = rf.IsValidResponse
	note := ""
	if !rf.IsValidResponse {
		rec.Error = core.Tr("响应帧结构不符合 6B 头 + 0x00 结尾规则", "Response does not match 6-byte header + trailing 0x00 rule")
		note = rec.Error
		c.totalErr.Add(1)
	} else {
		c.mu.Lock()
		nowStr := time.Now().Format("15:04:05")
		c.lastProbeAt = nowStr
		c.lastRawReplyHex = respHex
		switch expectedKind {
		case ProbeKindManufacturer:
			c.lastManufacturer = rf.Value
			c.mfrOK.Add(1)
		case ProbeKindModel:
			c.lastModel = rf.Value
			c.modelOK.Add(1)
		}
		c.mu.Unlock()
	}

	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        rf.Op,
		Summary:   fmt.Sprintf(core.Tr("收到 %s: %q (%d B)", "RX %s: %q (%d B)"), KindDisplayName(expectedKind), SanitizeDisplayString(rf.Value), len(resp)),
		RawHex:    respHex,
		Fields:    DescribeProbeResponseFields(rf, note),
		IsError:   !rf.IsValidResponse,
	})
	c.recordHistory(*rec)
	c.emitSnapshot()
	return rec, nil
}

// ProbeManufacturer executes the verified manufacturer probe (00 04 01 2B 1B 00).
func (c *Client) ProbeManufacturer(shortConn *bool) (*ProbeRecord, error) {
	return c.sendAndParse(ManufacturerProbeBytes(), ProbeKindManufacturer, c.resolveShortConn(shortConn))
}

// ProbeModel executes the verified model probe (00 04 01 2A 1A 00).
func (c *Client) ProbeModel(shortConn *bool) (*ProbeRecord, error) {
	return c.sendAndParse(ModelProbeBytes(), ProbeKindModel, c.resolveShortConn(shortConn))
}

// ProbeFingerprint executes both verified probes (Manufacturer then Model),
// replicating cr3-fingerprint.nse either over the persistent connection or
// using two separate short TCP connections.
func (c *Client) ProbeFingerprint(shortConn *bool) (*FingerprintResult, error) {
	useShort := c.resolveShortConn(shortConn)
	mode := "persistent"
	if useShort {
		mode = "nse_short"
	}
	res := &FingerprintResult{
		Mode:     mode,
		ProbedAt: time.Now().Format("15:04:05"),
		Errors:   []string{},
	}

	mfrRec, mfrErr := c.sendAndParse(ManufacturerProbeBytes(), ProbeKindManufacturer, useShort)
	if mfrErr != nil {
		res.Errors = append(res.Errors, "Manufacturer: "+mfrErr.Error())
	} else if mfrRec != nil {
		res.Manufacturer = mfrRec.Value
		res.ManufacturerHex = mfrRec.ResponseHex
		if !mfrRec.OK && mfrRec.Error != "" {
			res.Errors = append(res.Errors, "Manufacturer: "+mfrRec.Error)
		}
	}

	modelRec, modelErr := c.sendAndParse(ModelProbeBytes(), ProbeKindModel, useShort)
	if modelErr != nil {
		res.Errors = append(res.Errors, "Model: "+modelErr.Error())
	} else if modelRec != nil {
		res.Model = modelRec.Value
		res.ModelHex = modelRec.ResponseHex
		if !modelRec.OK && modelRec.Error != "" {
			res.Errors = append(res.Errors, "Model: "+modelRec.Error)
		}
	}

	summary := fmt.Sprintf(core.Tr("指纹探测完成 (%s): Manufacturer=%q, Model=%q", "Fingerprint probe done (%s): Manufacturer=%q, Model=%q"), mode, res.Manufacturer, res.Model)
	c.logSys("PROBE", c.currentPeer(), summary, len(res.Errors) > 0)
	c.emitSnapshot()
	if mfrErr != nil && modelErr != nil {
		return res, fmt.Errorf(core.Tr("厂商与型号探测均失败: %v / %v", "Both probes failed: %v / %v"), mfrErr, modelErr)
	}
	return res, nil
}

// SendRawHex sends an arbitrary user-supplied HEX frame for diagnostic probing.
func (c *Client) SendRawHex(hexStr string, shortConn *bool) (*ProbeRecord, error) {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New(core.Tr("HEX 报文不能为空", "HEX payload cannot be empty"))
	}
	reqFrame := DecodeProbeRequest(raw)
	kind := reqFrame.Kind
	if kind == ProbeKindUnknown {
		kind = "raw"
	}
	return c.sendAndParse(raw, kind, c.resolveShortConn(shortConn))
}

func (c *Client) currentPeer() string {
	c.mu.RLock()
	mgr := c.tcp
	cfg := c.cfg
	c.mu.RUnlock()
	if mgr != nil {
		_, _, _, peer := mgr.State()
		if peer != "" {
			return peer
		}
	}
	return net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
}

// SnapshotMap builds the JSON-safe client snapshot (no raw []byte fields).
func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	mgr := c.tcp
	cfg := c.cfg
	lastMfr := c.lastManufacturer
	lastModel := c.lastModel
	lastProbeAt := c.lastProbeAt
	lastRawReplyHex := c.lastRawReplyHex
	hist := make([]ProbeRecord, len(c.history))
	copy(hist, c.history)
	c.mu.RUnlock()

	state := core.ConnStateStopped
	lastErr := ""
	connected := false
	peer := ""
	if mgr != nil {
		state, lastErr, connected, peer = mgr.State()
	}

	st := ClientStatus{
		State:            state,
		Connected:        connected,
		LastError:        lastErr,
		Peer:             peer,
		LastManufacturer: lastMfr,
		LastModel:        lastModel,
		LastProbeAt:      lastProbeAt,
		LastRawReplyHex:  lastRawReplyHex,
		TotalTx:          c.totalTx.Load(),
		TotalRx:          c.totalRx.Load(),
		TotalErr:         c.totalErr.Load(),
		ReconnectCount:   c.reconnectCount.Load(),
		MfrOK:            c.mfrOK.Load(),
		ModelOK:          c.modelOK.Load(),
	}
	return map[string]any{
		"config":  cfg,
		"status":  st,
		"history": hist,
	}
}
