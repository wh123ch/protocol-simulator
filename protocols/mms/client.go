package mms

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientConfig configures the IEC 61850 MMS client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	ResponseTimeoutMs   int    `json:"responseTimeoutMs"`
	MaxPDUSize          int    `json:"maxPduSize"`
	MaxOutstanding      int    `json:"maxOutstanding"`
	TPDUSize            int    `json:"tpduSize"`
	CallingTSAP         string `json:"callingTsap"`
	CalledTSAP          string `json:"calledTsap"`
	CallingSSEL         string `json:"callingSsel"`
	CalledSSEL          string `json:"calledSsel"`
	CallingPSEL         string `json:"callingPsel"`
	CalledPSEL          string `json:"calledPsel"`
	CallingAPTitle      string `json:"callingApTitle"`
	CallingAEQual       int    `json:"callingAeQual"`
	CalledAPTitle       string `json:"calledApTitle"`
	CalledAEQual        int    `json:"calledAeQual"`
	AuthEnabled         bool   `json:"authEnabled"`
	AuthPassword        string `json:"authPassword"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	KeepAliveSec        int    `json:"keepAliveSec"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		ConnectTimeoutMs:    5000,
		ResponseTimeoutMs:   3000,
		MaxPDUSize:          65000,
		MaxOutstanding:      10,
		TPDUSize:            DefaultTPDUSize,
		CallingTSAP:         "00 01",
		CalledTSAP:          "00 01",
		CallingSSEL:         "00 01",
		CalledSSEL:          "00 01",
		CallingPSEL:         "00 00 00 01",
		CalledPSEL:          "00 00 00 01",
		CallingAPTitle:      "1.1.1.999.1",
		CallingAEQual:       12,
		CalledAPTitle:       "1.1.1.999.1",
		CalledAEQual:        12,
		AuthEnabled:         false,
		AuthPassword:        "",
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
		c.ResponseTimeoutMs = 3000
	}
	if c.MaxPDUSize < 512 {
		c.MaxPDUSize = 65000
	}
	if c.MaxOutstanding < 1 {
		c.MaxOutstanding = 1
	}
	if c.MaxOutstanding > 64 {
		c.MaxOutstanding = 64
	}
	if c.TPDUSize < MinTPDUSize || c.TPDUSize > MaxTPDUSize {
		c.TPDUSize = DefaultTPDUSize
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 500
	}
	if c.KeepAliveSec <= 0 {
		c.KeepAliveSec = 30
	}
}

func (c ClientConfig) toOSIParams() OSIParams {
	parseOr := func(hexStr string, fallback []byte) []byte {
		b, err := ParseHexString(hexStr)
		if err != nil {
			return fallback
		}
		return b
	}
	return OSIParams{
		CallingTSAP:    parseOr(c.CallingTSAP, []byte{0x00, 0x01}),
		CalledTSAP:     parseOr(c.CalledTSAP, []byte{0x00, 0x01}),
		CallingSSEL:    parseOr(c.CallingSSEL, []byte{0x00, 0x01}),
		CalledSSEL:     parseOr(c.CalledSSEL, []byte{0x00, 0x01}),
		CallingPSEL:    parseOr(c.CallingPSEL, []byte{0x00, 0x00, 0x00, 0x01}),
		CalledPSEL:     parseOr(c.CalledPSEL, []byte{0x00, 0x00, 0x00, 0x01}),
		CallingAPTitle: c.CallingAPTitle,
		CallingAEQual:  c.CallingAEQual,
		CalledAPTitle:  c.CalledAPTitle,
		CalledAEQual:   c.CalledAEQual,
		TPDUSize:       c.TPDUSize,
		AuthEnabled:    c.AuthEnabled,
		AuthPassword:   c.AuthPassword,
	}
}

// ClientStatus reports MMS association status and counters.
type ClientStatus struct {
	State      string `json:"state"` // "stopped" | "connected" | "reconnecting" | "disconnected"
	RemoteAddr string `json:"remoteAddr"`
	LocalAddr  string `json:"localAddr,omitempty"`
	TPDUSize   int    `json:"tpduSize"`
	MaxPDUSize int    `json:"maxPduSize"`
	LastError  string `json:"lastError,omitempty"`
	TotalSent  uint64 `json:"totalSent"`
	TotalOK    uint64 `json:"totalOk"`
	TotalErr   uint64 `json:"totalErr"`
	Reports    uint64 `json:"reports"`
}

// ReportRecord stores an unsolicited InformationReport pushed by the server.
type ReportRecord struct {
	ID      uint64         `json:"id"`
	Time    string         `json:"time"`
	Target  string         `json:"target"`
	Results []AccessResult `json:"results"`
	RawHex  string         `json:"rawHex"`
}

// PollTask defines a periodic MMS Read polling task.
type PollTask struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Enabled       bool    `json:"enabled"`
	IsListName    bool    `json:"isListName"`
	Scope         string  `json:"scope"` // "domain" | "vmd"
	DomainID      string  `json:"domainId"`
	ItemID        string  `json:"itemId"`
	IntervalMs    int     `json:"intervalMs"`
	OkCount       uint64  `json:"okCount"`
	ErrCount      uint64  `json:"errCount"`
	LastLatencyMs float64 `json:"lastLatencyMs"`
	LastValue     string  `json:"lastValue"`
	LastError     string  `json:"lastError"`
	LastAt        string  `json:"lastAt"`
}

type pendingMMS struct {
	raw []byte
	tlv TLV
	err error
}

// Client implements a full OSI-over-TCP IEC 61850 MMS client.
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
	tpduSize   int
	maxPDUSize int
	acseCtxID  uint8
	mmsCtxID   uint8
	writeMu    sync.Mutex
	stopCh     chan struct{}

	pendMu   sync.Mutex
	nextInv  uint32
	pending  map[uint32]chan pendingMMS

	rptMu      sync.Mutex
	nextRptID  uint64
	reports    []ReportRecord

	stagedMu      sync.Mutex
	stagedFiles   map[string]string
	stagedHandles map[int32]*stagedFileHandle
	nextFRSM      int32

	pollMu       sync.Mutex
	polls        []PollTask
	pollInFlight map[string]bool
	pollDirty    atomic.Bool

	totalSent atomic.Uint64
	totalOK   atomic.Uint64
	totalErr  atomic.Uint64
	totalRpt  atomic.Uint64
	wg        sync.WaitGroup
}

type stagedFileHandle struct {
	file    *os.File
	mmsName string
	size    uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:          host,
		cfg:           DefaultClientConfig(),
		connState:     "stopped",
		tpduSize:      DefaultTPDUSize,
		acseCtxID:     1,
		mmsCtxID:      3,
		pending:       make(map[uint32]chan pendingMMS),
		stagedFiles:   make(map[string]string),
		stagedHandles: make(map[int32]*stagedFileHandle),
		nextFRSM:      1,
		pollInFlight:  make(map[string]bool),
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
		State:      c.connState,
		RemoteAddr: c.remoteAddr,
		LocalAddr:  c.localAddr,
		TPDUSize:   c.tpduSize,
		MaxPDUSize: c.maxPDUSize,
		LastError:  c.lastErr,
		TotalSent:  c.totalSent.Load(),
		TotalOK:    c.totalOK.Load(),
		TotalErr:   c.totalErr.Load(),
		Reports:    c.totalRpt.Load(),
	}
}

func (c *Client) ListReports() []ReportRecord {
	c.rptMu.Lock()
	defer c.rptMu.Unlock()
	out := make([]ReportRecord, len(c.reports))
	copy(out, c.reports)
	return out
}

func (c *Client) ClearReports() {
	c.rptMu.Lock()
	c.reports = nil
	c.rptMu.Unlock()
	c.host.Emit("mms:reports", []ReportRecord{})
}

func (c *Client) ClearStats() {
	c.totalSent.Store(0)
	c.totalOK.Store(0)
	c.totalErr.Store(0)
	c.totalRpt.Store(0)
	c.emitStatus()
}

func (c *Client) ListPolls() []PollTask {
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	return out
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	c.pollMu.Lock()
	prev := make(map[string]PollTask, len(c.polls))
	for _, t := range c.polls {
		prev[t.ID] = t
	}
	next := make([]PollTask, 0, len(tasks))
	for i, t := range tasks {
		if t.ID == "" {
			t.ID = fmt.Sprintf("mms-poll-%d-%d", time.Now().UnixNano(), i)
		}
		if t.Scope == "" {
			if t.DomainID != "" {
				t.Scope = "domain"
			} else {
				t.Scope = "vmd"
			}
		}
		if t.IntervalMs < 100 {
			t.IntervalMs = 1000
		}
		if old, ok := prev[t.ID]; ok {
			t.OkCount = old.OkCount
			t.ErrCount = old.ErrCount
			t.LastLatencyMs = old.LastLatencyMs
			t.LastValue = old.LastValue
			t.LastError = old.LastError
			t.LastAt = old.LastAt
		}
		next = append(next, t)
	}
	c.polls = next
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	c.pollMu.Unlock()
	c.host.Emit("mms:polls", out)
	return out
}

func (c *Client) pollLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			if c.pollDirty.Swap(false) {
				c.host.Emit("mms:polls", c.ListPolls())
			}
			c.mu.RLock()
			connected := c.conn != nil
			c.mu.RUnlock()
			if !connected {
				continue
			}
			c.pollMu.Lock()
			tasks := append([]PollTask(nil), c.polls...)
			c.pollMu.Unlock()
			for _, task := range tasks {
				if !task.Enabled || task.ItemID == "" {
					continue
				}
				iv := time.Duration(task.IntervalMs) * time.Millisecond
				if iv < 100*time.Millisecond {
					iv = time.Second
				}
				if prev, ok := lastRun[task.ID]; ok && now.Sub(prev) < iv {
					continue
				}
				c.pollMu.Lock()
				if c.pollInFlight[task.ID] {
					c.pollMu.Unlock()
					continue
				}
				c.pollInFlight[task.ID] = true
				c.pollMu.Unlock()
				lastRun[task.ID] = now

				go func(tk PollTask) {
					defer func() {
						c.pollMu.Lock()
						delete(c.pollInFlight, tk.ID)
						c.pollMu.Unlock()
					}()
					on := ObjectName{Scope: tk.Scope, DomainID: tk.DomainID, ItemID: tk.ItemID}
					spec := VariableAccessSpec{Variables: []ObjectName{on}}
					if tk.IsListName {
						spec = VariableAccessSpec{IsListName: true, ListName: on}
					}
					res, err := c.Read(spec)
					at := time.Now().Format("15:04:05")
					c.pollMu.Lock()
					for i := range c.polls {
						if c.polls[i].ID != tk.ID {
							continue
						}
						c.polls[i].LastAt = at
						if err != nil {
							c.polls[i].ErrCount++
							c.polls[i].LastError = err.Error()
						} else {
							c.polls[i].OkCount++
							c.polls[i].LastError = ""
							if lat, ok := res["latencyMs"].(float64); ok {
								c.polls[i].LastLatencyMs = lat
							}
							if arr, ok := res["results"].([]AccessResult); ok {
								parts := make([]string, len(arr))
								for j, r := range arr {
									if r.OK && r.Value != nil {
										parts[j] = FormatDataValue(*r.Value)
									} else {
										parts[j] = "ERR:" + r.ErrorName
									}
								}
								c.polls[i].LastValue = strings.Join(parts, " | ")
							}
						}
						break
					}
					c.pollMu.Unlock()
					c.pollDirty.Store(true)
				}(task)
			}
		}
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("MMS 客户端已在运行", "MMS client is already running"))
	}
	c.cfg = cfg
	c.remoteAddr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.mu.Unlock()

	conn, tpdu, maxPDU, err := c.dialAndAssociate(cfg)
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
	c.tpduSize = tpdu
	c.maxPDUSize = maxPDU
	c.connState = "connected"
	c.lastErr = ""
	c.mu.Unlock()

	c.logSys(fmt.Sprintf(core.Tr("已建立 MMS 关联: %s (TPDU=%d, MaxPDU=%d)", "Established MMS association: %s (TPDU=%d, MaxPDU=%d)"), c.remoteAddr, tpdu, maxPDU), false)
	c.emitStatus()

	c.wg.Add(2)
	go c.connManagerLoop(conn, stopCh)
	go c.pollLoop(stopCh)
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
	tpdu := c.tpduSize
	acseCtx := c.acseCtxID
	mmsCtx := c.mmsCtxID
	c.mu.Unlock()

	if conn != nil {
		// Graceful best-effort MMS Conclude + ACSE RLRQ before closing socket.
		c.writeMu.Lock()
		_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		if frames, err := EncodeCOTPDataFrames(EncodeSessionDT(EncodePresData(mmsCtx, EncodeConcludeRequest())), tpdu); err == nil {
			for _, f := range frames {
				_, _ = conn.Write(f)
			}
		}
		if frames, err := EncodeCOTPDataFrames(EncodeSessionSimple(SPDUFinish, EncodePresData(acseCtx, EncodeRLRQ())), tpdu); err == nil {
			for _, f := range frames {
				_, _ = conn.Write(f)
			}
		}
		c.writeMu.Unlock()
		_ = conn.Close()
	}
	c.failAllPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	c.closeAllStagedHandles()
	c.wg.Wait()
	c.logSys(core.Tr("MMS 客户端已断开并停止", "MMS client disconnected and stopped"), false)
	c.emitStatus()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	conn := c.conn
	running := c.running
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	if conn != nil {
		_ = conn.Close()
	}
	return nil
}

func (c *Client) dialAndAssociate(cfg ClientConfig) (net.Conn, int, int, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	d := net.Dialer{
		Timeout:   time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond,
		KeepAlive: time.Duration(cfg.KeepAliveSec) * time.Second,
	}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, 0, 0, fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(time.Duration(cfg.KeepAliveSec) * time.Second)
	}
	cleanup := func(e error) (net.Conn, int, int, error) {
		_ = conn.Close()
		return nil, 0, 0, e
	}

	osi := cfg.toOSIParams()
	_ = conn.SetDeadline(time.Now().Add(time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond))

	// 1. COTP CR -> CC
	crFrame, err := EncodeCOTPConnect(COTPCodeCR, 0, 1, osi.TPDUSize, osi.CallingTSAP, osi.CalledTSAP)
	if err != nil {
		return cleanup(err)
	}
	if _, err := conn.Write(crFrame); err != nil {
		return cleanup(fmt.Errorf(core.Tr("发送 COTP CR 失败: %w", "Failed to send COTP CR: %w"), err))
	}
	crPkt, _ := ParseCOTP(crFrame[4:])
	crSum, crFields := DescribeCOTP(crFrame, crPkt)
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: addr, FC: "CR", Summary: crSum, RawHex: FormatHex(crFrame), Fields: crFields})

	cotpCCBytes, rawCC, err := ReadTPKT(conn)
	if err != nil {
		return cleanup(fmt.Errorf(core.Tr("接收 COTP CC 失败: %w", "Failed to receive COTP CC: %w"), err))
	}
	ccPkt, err := ParseCOTP(cotpCCBytes)
	if err != nil || ccPkt.Code != COTPCodeCC {
		return cleanup(fmt.Errorf(core.Tr("COTP CC 校验失败: %v", "COTP CC validation failed: %v"), err))
	}
	ccSum, ccFields := DescribeCOTP(rawCC, ccPkt)
	c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: addr, FC: "CC", Summary: ccSum, RawHex: FormatHex(rawCC), Fields: ccFields})
	negTPDU := ccPkt.TPDUSize
	if negTPDU < MinTPDUSize {
		negTPDU = DefaultTPDUSize
	}

	// 2. Session CN + Pres CP + ACSE AARQ + MMS Initiate-Request
	initReq := EncodeInitiatePDU(false, DefaultInitiateParams(cfg.MaxPDUSize))
	aarq := EncodeAARQ(osi, 3, initReq)
	cp := EncodePresCP(osi.CallingPSEL, osi.CalledPSEL, 1, 3, aarq)
	cn := EncodeSessionCN(osi.CallingSSEL, osi.CalledSSEL, cp)
	frames, err := EncodeCOTPDataFrames(cn, negTPDU)
	if err != nil {
		return cleanup(err)
	}
	for _, f := range frames {
		if _, err := conn.Write(f); err != nil {
			return cleanup(fmt.Errorf(core.Tr("发送 AARQ/Initiate 失败: %w", "Failed to send AARQ/Initiate: %w"), err))
		}
	}
	c.logMMS(core.DirTX, addr, initReq, "TPKT+COTP+Sess(CN)+Pres(CP)+ACSE(AARQ)+MMS")

	// Read reassembled Session AC response
	var reasm []byte
	for {
		cBytes, _, err := ReadTPKT(conn)
		if err != nil {
			return cleanup(fmt.Errorf(core.Tr("接收 AARE/Initiate 失败: %w", "Failed to receive AARE/Initiate: %w"), err))
		}
		p, err := ParseCOTP(cBytes)
		if err != nil || p.Code != COTPCodeDT {
			return cleanup(fmt.Errorf(core.Tr("等待 AARE 时收到异常 COTP 帧: %v", "Unexpected COTP frame while waiting for AARE: %v"), err))
		}
		reasm = append(reasm, p.Payload...)
		if p.EOT {
			break
		}
	}
	spdu, err := ParseSession(reasm)
	if err != nil || spdu.Code != SPDUAccept {
		return cleanup(fmt.Errorf(core.Tr("Session AC 校验失败: %v", "Session AC validation failed: %v"), err))
	}
	presInfo, err := ParsePresConnect(spdu.UserData)
	if err != nil {
		return cleanup(fmt.Errorf(core.Tr("Presentation CPA 解析失败: %w", "Presentation CPA decode failed: %w"), err))
	}
	acse, err := ParseACSE(presInfo.UserData)
	if err != nil || acse.Tag != ACSEAARE {
		return cleanup(fmt.Errorf(core.Tr("ACSE AARE 解析失败: %v", "ACSE AARE decode failed: %v"), err))
	}
	if acse.Result != 0 {
		c.logMMS(core.DirRX, addr, acse.MMSUserData, "TPKT+COTP+Sess(AC)+Pres(CPA)+ACSE(AARE-REJECT)+MMS")
		return cleanup(fmt.Errorf(core.Tr("服务端拒绝 MMS 关联 (ACSE result=%d，请检查密码或参数)", "Server rejected MMS association (ACSE result=%d; check password or parameters)"), acse.Result))
	}
	c.logMMS(core.DirRX, addr, acse.MMSUserData, "TPKT+COTP+Sess(AC)+Pres(CPA)+ACSE(AARE)+MMS")

	negMaxPDU := cfg.MaxPDUSize
	if tlv, _, err := DecodeTLV(acse.MMSUserData); err == nil && tlv.Match(ClassContext, PDUInitiateResponse) {
		p, _ := ParseInitiatePDU(tlv)
		if p.LocalDetail > 0 {
			negMaxPDU = int(p.LocalDetail)
		}
	}
	_ = conn.SetDeadline(time.Time{}) // clear handshake deadline
	return conn, negTPDU, negMaxPDU, nil
}

func (c *Client) connManagerLoop(initial net.Conn, stopCh chan struct{}) {
	defer c.wg.Done()
	conn := initial
	for {
		c.readLoop(conn, stopCh)
		_ = conn.Close()
		c.failAllPending(errors.New(core.Tr("MMS 连接已断开", "MMS connection closed")))

		select {
		case <-stopCh:
			return
		default:
		}

		c.mu.Lock()
		c.conn = nil
		c.localAddr = ""
		cfg := c.cfg
		if c.lastErr == "" {
			c.lastErr = core.Tr("服务端关闭关联", "Server closed association")
		}
		if cfg.AutoReconnect {
			c.connState = "reconnecting"
		} else {
			c.connState = "disconnected"
		}
		c.mu.Unlock()
		c.emitStatus()
		c.logSys(fmt.Sprintf(core.Tr("MMS 关联已断开: %s", "MMS association closed: %s"), c.remoteAddr), true)
		if !cfg.AutoReconnect {
			return
		}

		for {
			t := time.NewTimer(time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond)
			select {
			case <-stopCh:
				t.Stop()
				return
			case <-t.C:
			}
			next, tpdu, maxPDU, err := c.dialAndAssociate(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastErr = err.Error()
				c.mu.Unlock()
				c.emitStatus()
				c.logSys(fmt.Sprintf(core.Tr("MMS 重连失败: %v", "MMS reconnect failed: %v"), err), true)
				continue
			}
			conn = next
			c.mu.Lock()
			c.conn = conn
			c.localAddr = conn.LocalAddr().String()
			c.tpduSize = tpdu
			c.maxPDUSize = maxPDU
			c.connState = "connected"
			c.lastErr = ""
			c.mu.Unlock()
			c.emitStatus()
			c.logSys(core.Tr("MMS 重新关联成功", "MMS re-associated successfully"), false)
			break
		}
	}
}

func (c *Client) readLoop(conn net.Conn, stopCh chan struct{}) {
	var reasm []byte
	for {
		cBytes, _, err := ReadTPKT(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				c.mu.Lock()
				c.lastErr = err.Error()
				c.mu.Unlock()
			}
			return
		}
		pkt, err := ParseCOTP(cBytes)
		if err != nil {
			return
		}
		if pkt.Code == COTPCodeDR {
			return
		}
		if pkt.Code != COTPCodeDT {
			continue
		}
		reasm = append(reasm, pkt.Payload...)
		if !pkt.EOT {
			continue
		}
		spduBytes := reasm
		reasm = nil
		spdu, err := ParseSession(spduBytes)
		if err != nil {
			return
		}
		if spdu.Code == SPDUFinish || spdu.Code == SPDUAbort || spdu.Code == SPDUDisconnect {
			return
		}
		if spdu.Code != SPDUData {
			continue
		}
		_, mmsPDU, err := ParsePresData(spdu.UserData)
		if err != nil {
			continue
		}
		c.handleIncomingMMS(mmsPDU)
	}
}

func (c *Client) handleIncomingMMS(mmsPDU []byte) {
	c.logMMS(core.DirRX, c.remoteAddr, mmsPDU, "TPKT+COTP+Sess(DT)+Pres+MMS")
	tlv, _, err := DecodeTLV(mmsPDU)
	if err != nil {
		return
	}

	if tlv.Number == PDUUnconfirmed {
		ir, err := DecodeInformationReport(tlv)
		if err == nil {
			target := ir.Spec.ListName.String()
			if !ir.Spec.IsListName {
				if len(ir.Spec.Variables) > 0 {
					target = ir.Spec.Variables[0].String()
				}
			}
			c.rptMu.Lock()
			c.nextRptID++
			rec := ReportRecord{
				ID:      c.nextRptID,
				Time:    time.Now().Format("15:04:05.000"),
				Target:  target,
				Results: ir.Results,
				RawHex:  FormatHex(mmsPDU),
			}
			c.reports = append(c.reports, rec)
			if len(c.reports) > 200 {
				c.reports = c.reports[len(c.reports)-200:]
			}
			snap := append([]ReportRecord(nil), c.reports...)
			c.rptMu.Unlock()
			c.totalRpt.Add(1)
			c.host.Emit("mms:reports", snap)
			c.emitStatus()
		}
		return
	}

	if tlv.Number == PDUConfirmedRequest {
		c.handleIncomingRequest(tlv)
		return
	}

	var invID uint32
	switch tlv.Number {
	case PDUConfirmedResponse:
		dec, err := DecodeConfirmedPDU(tlv)
		if err != nil {
			return
		}
		invID = dec.InvokeID
	case PDUConfirmedError:
		de, err := DecodeConfirmedError(tlv)
		if err != nil {
			return
		}
		invID = de.InvokeID
	default:
		return
	}

	c.pendMu.Lock()
	ch, ok := c.pending[invID]
	if ok {
		delete(c.pending, invID)
	}
	c.pendMu.Unlock()
	if ok {
		ch <- pendingMMS{raw: mmsPDU, tlv: tlv}
	}
}

func (c *Client) failAllPending(err error) {
	c.pendMu.Lock()
	for id, ch := range c.pending {
		delete(c.pending, id)
		ch <- pendingMMS{err: err}
	}
	c.pendMu.Unlock()
}

func (c *Client) allocInvokeID(ch chan pendingMMS) uint32 {
	c.pendMu.Lock()
	defer c.pendMu.Unlock()
	c.nextInv++
	if c.nextInv == 0 {
		c.nextInv = 1
	}
	id := c.nextInv
	c.pending[id] = ch
	return id
}

func (c *Client) sendConfirmed(invokeID uint32, pdu []byte, ch chan pendingMMS) (pendingMMS, []byte, float64, error) {
	c.mu.RLock()
	timeoutMs := c.cfg.ResponseTimeoutMs
	c.mu.RUnlock()
	return c.sendConfirmedWithTimeout(invokeID, pdu, ch, time.Duration(timeoutMs)*time.Millisecond)
}

func (c *Client) sendConfirmedWithTimeout(invokeID uint32, pdu []byte, ch chan pendingMMS, timeout time.Duration) (pendingMMS, []byte, float64, error) {
	c.mu.RLock()
	conn := c.conn
	tpdu := c.tpduSize
	mmsCtx := c.mmsCtxID
	stopCh := c.stopCh
	c.mu.RUnlock()

	if conn == nil {
		c.pendMu.Lock()
		delete(c.pending, invokeID)
		c.pendMu.Unlock()
		return pendingMMS{}, nil, 0, errors.New(core.Tr("当前未建立 MMS 关联，请先点击“启动连接”", "No active MMS association; please start the connection first"))
	}

	frames, err := EncodeCOTPDataFrames(EncodeSessionDT(EncodePresData(mmsCtx, pdu)), tpdu)
	if err != nil {
		c.pendMu.Lock()
		delete(c.pending, invokeID)
		c.pendMu.Unlock()
		return pendingMMS{}, nil, 0, err
	}

	start := time.Now()
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	var werr error
	for _, f := range frames {
		if _, werr = conn.Write(f); werr != nil {
			break
		}
	}
	c.writeMu.Unlock()
	if werr != nil {
		c.pendMu.Lock()
		delete(c.pending, invokeID)
		c.pendMu.Unlock()
		c.totalErr.Add(1)
		c.emitStatus()
		return pendingMMS{}, nil, 0, fmt.Errorf(core.Tr("发送失败: %w", "Send failed: %w"), werr)
	}
	c.totalSent.Add(1)
	c.logMMS(core.DirTX, c.remoteAddr, pdu, "TPKT+COTP+Sess(DT)+Pres+MMS")

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rep := <-ch:
		lat := float64(time.Since(start).Microseconds()) / 1000.0
		if rep.err != nil {
			c.totalErr.Add(1)
			c.emitStatus()
			return rep, pdu, lat, rep.err
		}
		if rep.tlv.Number == PDUConfirmedError {
			c.totalErr.Add(1)
		} else {
			c.totalOK.Add(1)
		}
		c.emitStatus()
		return rep, pdu, lat, nil
	case <-timer.C:
		c.pendMu.Lock()
		delete(c.pending, invokeID)
		c.pendMu.Unlock()
		c.totalErr.Add(1)
		c.emitStatus()
		return pendingMMS{}, pdu, 0, fmt.Errorf(core.Tr("MMS 请求超时 (%dms, invokeID=%d)", "MMS request timed out (%dms, invokeID=%d)"), timeout.Milliseconds(), invokeID)
	case <-stopCh:
		c.pendMu.Lock()
		delete(c.pending, invokeID)
		c.pendMu.Unlock()
		return pendingMMS{}, pdu, 0, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) errFromReply(rep pendingMMS) error {
	de, _ := DecodeConfirmedError(rep.tlv)
	if de.ErrClass == ErrClassFile {
		return fmt.Errorf(core.Tr("MMS 文件服务错误 (%s): %s", "MMS file service error (%s): %s"), FileErrorName(de.ErrCode), de.Desc)
	}
	return fmt.Errorf("MMS Confirmed-Error (class=%d, code=%d): %s", de.ErrClass, de.ErrCode, de.Desc)
}

func (c *Client) sendMMSRaw(pdu []byte) error {
	c.mu.RLock()
	conn := c.conn
	tpdu := c.tpduSize
	mmsCtx := c.mmsCtxID
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("当前未建立 MMS 关联", "No active MMS association"))
	}
	frames, err := EncodeCOTPDataFrames(EncodeSessionDT(EncodePresData(mmsCtx, pdu)), tpdu)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	for _, f := range frames {
		if _, err = conn.Write(f); err != nil {
			break
		}
	}
	c.writeMu.Unlock()
	if err == nil {
		c.logMMS(core.DirTX, c.remoteAddr, pdu, "TPKT+COTP+Sess(DT)+Pres+MMS")
	}
	return err
}

func (c *Client) closeAllStagedHandles() {
	c.stagedMu.Lock()
	list := make([]*stagedFileHandle, 0, len(c.stagedHandles))
	for id, h := range c.stagedHandles {
		list = append(list, h)
		delete(c.stagedHandles, id)
	}
	c.stagedMu.Unlock()
	for _, h := range list {
		_ = h.file.Close()
	}
}

// handleIncomingRequest handles reverse fileOpen/fileRead/fileClose sent by the
// server during ObtainFile uploads. Only explicitly staged source files may be read.
func (c *Client) handleIncomingRequest(tlv TLV) {
	dec, err := DecodeConfirmedPDU(tlv)
	if err != nil {
		return
	}
	var rsp []byte
	switch dec.ServiceTag {
	case SvcFileOpen:
		reqName, initPos, err := DecodeFileOpenReq(dec.ServiceTLV)
		if err != nil {
			rsp = EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrFilenameSyntaxError, err.Error())
			break
		}
		normName, err := NormalizeMMSFileName(reqName)
		if err != nil {
			rsp = EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrFilenameSyntaxError, err.Error())
			break
		}
		c.stagedMu.Lock()
		localPath, ok := c.stagedFiles[normName]
		c.stagedMu.Unlock()
		if !ok {
			rsp = EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrFileAccessDenied, core.Tr("未授权读取本地文件: ", "Unauthorized local file read: ")+normName)
			break
		}
		info, err := os.Stat(localPath)
		if err != nil {
			rsp = EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrFileNonExistent, err.Error())
			break
		}
		size := uint64(info.Size())
		if initPos > size {
			rsp = EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrPositionInvalid, core.Tr("initialPosition 超出文件大小", "initialPosition exceeds file size"))
			break
		}
		f, err := os.Open(localPath)
		if err != nil {
			rsp = EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrFileAccessDenied, err.Error())
			break
		}
		if initPos > 0 {
			if _, err := f.Seek(int64(initPos), io.SeekStart); err != nil {
				_ = f.Close()
				rsp = EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrPositionInvalid, err.Error())
				break
			}
		}
		c.stagedMu.Lock()
		id := c.nextFRSM
		c.nextFRSM++
		if c.nextFRSM <= 0 {
			c.nextFRSM = 1
		}
		c.stagedHandles[id] = &stagedFileHandle{file: f, mmsName: normName, size: size}
		c.stagedMu.Unlock()
		rsp = EncodeFileOpenRsp(dec.InvokeID, id, FileAttributes{
			SizeOfFile:   size,
			LastModified: formatMMSLastModified(info.ModTime()),
		})

	case SvcFileRead:
		frsmID := int32(DecodeInt(dec.ServiceTLV.Value))
		c.mu.RLock()
		maxPDU := c.maxPDUSize
		c.mu.RUnlock()
		chunkSize := 4096
		if maxPDU > 512 && chunkSize > maxPDU-256 {
			chunkSize = maxPDU - 256
		}
		if chunkSize < 64 {
			chunkSize = 64
		}
		c.stagedMu.Lock()
		h, ok := c.stagedHandles[frsmID]
		if !ok {
			c.stagedMu.Unlock()
			rsp = EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrFileNonExistent, fmt.Sprintf(core.Tr("无效的 frsmID: %d", "Invalid frsmID: %d"), frsmID))
			break
		}
		buf := make([]byte, chunkSize)
		n, rerr := h.file.Read(buf)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			c.stagedMu.Unlock()
			rsp = EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrOther, rerr.Error())
			break
		}
		cur, serr := h.file.Seek(0, io.SeekCurrent)
		more := serr == nil && uint64(cur) < h.size && n > 0
		c.stagedMu.Unlock()
		rsp = EncodeFileReadRsp(dec.InvokeID, buf[:n], more)

	case SvcFileClose:
		frsmID := int32(DecodeInt(dec.ServiceTLV.Value))
		c.stagedMu.Lock()
		h, ok := c.stagedHandles[frsmID]
		if ok {
			delete(c.stagedHandles, frsmID)
		}
		c.stagedMu.Unlock()
		if !ok {
			rsp = EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrFileNonExistent, fmt.Sprintf(core.Tr("无效的 frsmID: %d", "Invalid frsmID: %d"), frsmID))
			break
		}
		_ = h.file.Close()
		rsp = EncodeFileCloseRsp(dec.InvokeID)

	default:
		rsp = EncodeConfirmedError(dec.InvokeID, ErrClassService, 0, fmt.Sprintf(core.Tr("客户端不支持反向服务 %d", "Client does not support reverse service %d"), dec.ServiceTag))
	}
	_ = c.sendMMSRaw(rsp)
}

// --- High-level MMS Client Services ---

func (c *Client) StatusService() (map[string]any, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, _, lat, err := c.sendConfirmed(id, EncodeStatusReq(id, false), ch)
	if err != nil {
		return nil, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, c.errFromReply(rep)
	}
	dec, _ := DecodeConfirmedPDU(rep.tlv)
	sub, _ := DecodeAllTLVs(dec.ServiceTLV.Value)
	var logical, physical int64
	for _, f := range sub {
		if f.Match(ClassContext, 0) {
			logical = DecodeInt(f.Value)
		} else if f.Match(ClassContext, 1) {
			physical = DecodeInt(f.Value)
		}
	}
	return map[string]any{"logicalStatus": logical, "physicalStatus": physical, "latencyMs": lat, "rawHex": FormatHex(rep.raw)}, nil
}

func (c *Client) Identify() (map[string]any, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, _, lat, err := c.sendConfirmed(id, EncodeIdentifyReq(id), ch)
	if err != nil {
		return nil, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, c.errFromReply(rep)
	}
	dec, _ := DecodeConfirmedPDU(rep.tlv)
	sub, _ := DecodeAllTLVs(dec.ServiceTLV.Value)
	info := IdentifyInfo{}
	for _, f := range sub {
		switch {
		case f.Match(ClassContext, 0):
			info.VendorName = string(f.Value)
		case f.Match(ClassContext, 1):
			info.ModelName = string(f.Value)
		case f.Match(ClassContext, 2):
			info.Revision = string(f.Value)
		}
	}
	return map[string]any{"identify": info, "latencyMs": lat, "rawHex": FormatHex(rep.raw)}, nil
}

func (c *Client) GetNameList(objClass int64, domainID, continueAfter string) ([]string, bool, float64, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, _, lat, err := c.sendConfirmed(id, EncodeGetNameListReq(id, objClass, domainID, continueAfter), ch)
	if err != nil {
		return nil, false, 0, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, false, lat, c.errFromReply(rep)
	}
	dec, _ := DecodeConfirmedPDU(rep.tlv)
	sub, _ := DecodeAllTLVs(dec.ServiceTLV.Value)
	names := []string{}
	more := false
	for _, f := range sub {
		if f.Match(ClassContext, 0) {
			ids, _ := DecodeAllTLVs(f.Value)
			for _, it := range ids {
				names = append(names, string(it.Value))
			}
		} else if f.Match(ClassContext, 1) {
			more = DecodeBool(f.Value)
		}
	}
	return names, more, lat, nil
}

func (c *Client) getAllNames(objClass int64, domainID string) ([]string, error) {
	var all []string
	cursor := ""
	for i := 0; i < 100; i++ {
		page, more, _, err := c.GetNameList(objClass, domainID, cursor)
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		if !more || len(page) == 0 {
			break
		}
		cursor = page[len(page)-1]
	}
	return all, nil
}

func (c *Client) BrowseModel() (map[string]any, error) {
	domains, err := c.getAllNames(ObjClassDomain, "")
	if err != nil {
		return nil, err
	}
	vmdVars, _ := c.getAllNames(ObjClassNamedVariable, "")
	vmdDS, _ := c.getAllNames(ObjClassNamedVariableList, "")
	domVars := make(map[string][]string, len(domains))
	domDS := make(map[string][]string, len(domains))
	for _, d := range domains {
		if vars, err := c.getAllNames(ObjClassNamedVariable, d); err == nil {
			domVars[d] = vars
		} else {
			domVars[d] = []string{}
		}
		if ds, err := c.getAllNames(ObjClassNamedVariableList, d); err == nil {
			domDS[d] = ds
		} else {
			domDS[d] = []string{}
		}
	}
	return map[string]any{
		"domains":   domains,
		"vmdVars":   vmdVars,
		"vmdDS":     vmdDS,
		"domVars":   domVars,
		"domDS":     domDS,
	}, nil
}

func (c *Client) Read(spec VariableAccessSpec) (map[string]any, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, req, lat, err := c.sendConfirmed(id, EncodeReadReq(id, false, spec), ch)
	if err != nil {
		return nil, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, c.errFromReply(rep)
	}
	dec, _ := DecodeConfirmedPDU(rep.tlv)
	sub, _ := DecodeAllTLVs(dec.ServiceTLV.Value)
	var results []AccessResult
	for _, f := range sub {
		if f.Match(ClassContext, 1) {
			results, err = DecodeAccessResults(f.Value)
			if err != nil {
				return nil, err
			}
		}
	}
	return map[string]any{
		"results":   results,
		"latencyMs": lat,
		"reqHex":    FormatHex(req),
		"rspHex":    FormatHex(rep.raw),
	}, nil
}

func (c *Client) Write(spec VariableAccessSpec, values []DataValue) (map[string]any, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	pdu, err := EncodeWriteReq(id, spec, values)
	if err != nil {
		c.pendMu.Lock()
		delete(c.pending, id)
		c.pendMu.Unlock()
		return nil, err
	}
	rep, req, lat, err := c.sendConfirmed(id, pdu, ch)
	if err != nil {
		return nil, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, c.errFromReply(rep)
	}
	dec, _ := DecodeConfirmedPDU(rep.tlv)
	sub, _ := DecodeAllTLVs(dec.ServiceTLV.Value)
	out := make([]WriteResult, 0, len(sub))
	for _, it := range sub {
		if it.Match(ClassContext, 1) {
			out = append(out, WriteResult{OK: true})
		} else if it.Match(ClassContext, 0) {
			code := DecodeInt(it.Value)
			out = append(out, WriteResult{OK: false, ErrorCode: code, ErrorName: DataAccessErrorName(code)})
		}
	}
	return map[string]any{
		"results":   out,
		"latencyMs": lat,
		"reqHex":    FormatHex(req),
		"rspHex":    FormatHex(rep.raw),
	}, nil
}

func (c *Client) GetVarAttrs(on ObjectName) (map[string]any, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, _, lat, err := c.sendConfirmed(id, EncodeGetVarAccessAttrsReq(id, on), ch)
	if err != nil {
		return nil, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, c.errFromReply(rep)
	}
	dec, _ := DecodeConfirmedPDU(rep.tlv)
	sub, _ := DecodeAllTLVs(dec.ServiceTLV.Value)
	deletable := false
	typeDesc := ""
	for _, f := range sub {
		if f.Match(ClassContext, 0) {
			deletable = DecodeBool(f.Value)
		} else if f.Match(ClassContext, 2) {
			if ts, _, err := DecodeTLV(f.Value); err == nil {
				typeDesc = DecodeTypeSpec(ts)
			}
		}
	}
	return map[string]any{"deletable": deletable, "typeSpec": typeDesc, "latencyMs": lat, "rawHex": FormatHex(rep.raw)}, nil
}

func (c *Client) DefineDataSet(listName ObjectName, members []ObjectName) (map[string]any, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, _, lat, err := c.sendConfirmed(id, EncodeDefineNamedVarListReq(id, listName, members), ch)
	if err != nil {
		return nil, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, c.errFromReply(rep)
	}
	return map[string]any{"ok": true, "latencyMs": lat, "rawHex": FormatHex(rep.raw)}, nil
}

func (c *Client) GetDataSetAttrs(listName ObjectName) (map[string]any, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, _, lat, err := c.sendConfirmed(id, EncodeGetNamedVarListAttrsReq(id, listName), ch)
	if err != nil {
		return nil, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, c.errFromReply(rep)
	}
	dec, _ := DecodeConfirmedPDU(rep.tlv)
	sub, _ := DecodeAllTLVs(dec.ServiceTLV.Value)
	deletable := false
	var members []ObjectName
	for _, f := range sub {
		if f.Match(ClassContext, 0) {
			deletable = DecodeBool(f.Value)
		} else if f.Match(ClassContext, 1) {
			items, _ := DecodeAllTLVs(f.Value)
			for _, it := range items {
				ef, _ := DecodeAllTLVs(it.Value)
				if len(ef) > 0 && ef[0].Match(ClassContext, 0) {
					if onTLV, _, err := DecodeTLV(ef[0].Value); err == nil {
						if on, err := DecodeObjectName(onTLV); err == nil {
							members = append(members, on)
						}
					}
				}
			}
		}
	}
	return map[string]any{"deletable": deletable, "members": members, "latencyMs": lat, "rawHex": FormatHex(rep.raw)}, nil
}

func (c *Client) DeleteDataSet(listName ObjectName) (map[string]any, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, _, lat, err := c.sendConfirmed(id, EncodeDeleteNamedVarListReq(id, []ObjectName{listName}), ch)
	if err != nil {
		return nil, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, c.errFromReply(rep)
	}
	dec, _ := DecodeConfirmedPDU(rep.tlv)
	sub, _ := DecodeAllTLVs(dec.ServiceTLV.Value)
	var matched, deleted uint64
	for _, f := range sub {
		if f.Match(ClassContext, 0) {
			matched = DecodeUint(f.Value)
		} else if f.Match(ClassContext, 1) {
			deleted = DecodeUint(f.Value)
		}
	}
	return map[string]any{"matched": matched, "deleted": deleted, "latencyMs": lat, "rawHex": FormatHex(rep.raw)}, nil
}

func (c *Client) SendRawMMS(hexPDU string) (map[string]any, error) {
	raw, err := ParseHexString(hexPDU)
	if err != nil {
		return nil, err
	}
	tlv, _, err := DecodeTLV(raw)
	if err != nil {
		return nil, fmt.Errorf(core.Tr("BER 校验失败: %w", "BER validation failed: %w"), err)
	}
	if tlv.Number == PDUConfirmedRequest {
		dec, err := DecodeConfirmedPDU(tlv)
		if err != nil {
			return nil, err
		}
		ch := make(chan pendingMMS, 1)
		c.pendMu.Lock()
		c.pending[dec.InvokeID] = ch
		c.pendMu.Unlock()
		rep, req, lat, err := c.sendConfirmed(dec.InvokeID, raw, ch)
		if err != nil {
			return nil, err
		}
		return map[string]any{"reqHex": FormatHex(req), "rspHex": FormatHex(rep.raw), "latencyMs": lat}, nil
	}
	// Fire-and-forget for non-confirmed raw PDUs.
	c.mu.RLock()
	conn := c.conn
	tpdu := c.tpduSize
	mmsCtx := c.mmsCtxID
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("当前未建立 MMS 关联", "No active MMS association"))
	}
	frames, err := EncodeCOTPDataFrames(EncodeSessionDT(EncodePresData(mmsCtx, raw)), tpdu)
	if err != nil {
		return nil, err
	}
	c.writeMu.Lock()
	for _, f := range frames {
		_, err = conn.Write(f)
		if err != nil {
			break
		}
	}
	c.writeMu.Unlock()
	if err != nil {
		return nil, err
	}
	c.logMMS(core.DirTX, c.remoteAddr, raw, "RAW MMS")
	return map[string]any{"reqHex": FormatHex(raw), "sent": true}, nil
}

// --- MMS File Services Client Operations ---

func (c *Client) FileDirectory(fileSpec, continueAfter string) ([]FileDirectoryEntry, bool, float64, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, _, lat, err := c.sendConfirmed(id, EncodeFileDirectoryReq(id, fileSpec, continueAfter), ch)
	if err != nil {
		return nil, false, 0, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, false, lat, c.errFromReply(rep)
	}
	dec, err := DecodeConfirmedPDU(rep.tlv)
	if err != nil {
		return nil, false, lat, err
	}
	entries, more, err := DecodeFileDirectoryRsp(dec.ServiceTLV)
	return entries, more, lat, err
}

func (c *Client) BrowseFiles(fileSpec string) ([]FileDirectoryEntry, error) {
	all := []FileDirectoryEntry{}
	cursor := ""
	for i := 0; i < 100; i++ {
		page, more, _, err := c.FileDirectory(fileSpec, cursor)
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		if !more || len(page) == 0 {
			break
		}
		cursor = page[len(page)-1].FileName
	}
	return all, nil
}

func (c *Client) DownloadFile(remoteName, localPath string) (map[string]any, error) {
	rName := strings.TrimSpace(remoteName)
	lPath := strings.TrimSpace(localPath)
	if rName == "" {
		return nil, errors.New(core.Tr("远端文件名不能为空", "Remote file name cannot be empty"))
	}
	if lPath == "" {
		return nil, errors.New(core.Tr("本地保存路径不能为空", "Local save path cannot be empty"))
	}
	start := time.Now()
	if err := os.MkdirAll(filepath.Dir(lPath), 0o755); err != nil {
		return nil, err
	}
	tmpPath := lPath + ".mms-tmp"
	f, err := os.Create(tmpPath)
	if err != nil {
		return nil, err
	}
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}

	// 1. FileOpen
	openCh := make(chan pendingMMS, 1)
	openID := c.allocInvokeID(openCh)
	openRep, _, _, err := c.sendConfirmed(openID, EncodeFileOpenReq(openID, rName, 0), openCh)
	if err != nil {
		cleanup()
		return nil, err
	}
	if openRep.tlv.Number == PDUConfirmedError {
		cleanup()
		return nil, c.errFromReply(openRep)
	}
	openDec, err := DecodeConfirmedPDU(openRep.tlv)
	if err != nil {
		cleanup()
		return nil, err
	}
	frsmID, attrs, err := DecodeFileOpenRsp(openDec.ServiceTLV)
	if err != nil {
		cleanup()
		return nil, err
	}

	closeRemote := func() {
		cCh := make(chan pendingMMS, 1)
		cID := c.allocInvokeID(cCh)
		_, _, _, _ = c.sendConfirmed(cID, EncodeFileCloseReq(cID, frsmID), cCh)
	}

	// 2. FileRead loop
	var totalBytes uint64
	chunks := 0
	for {
		rCh := make(chan pendingMMS, 1)
		rID := c.allocInvokeID(rCh)
		rRep, _, _, err := c.sendConfirmed(rID, EncodeFileReadReq(rID, frsmID), rCh)
		if err != nil {
			closeRemote()
			cleanup()
			return nil, err
		}
		if rRep.tlv.Number == PDUConfirmedError {
			closeRemote()
			cleanup()
			return nil, c.errFromReply(rRep)
		}
		rDec, err := DecodeConfirmedPDU(rRep.tlv)
		if err != nil {
			closeRemote()
			cleanup()
			return nil, err
		}
		data, more, err := DecodeFileReadRsp(rDec.ServiceTLV)
		if err != nil {
			closeRemote()
			cleanup()
			return nil, err
		}
		if len(data) > 0 {
			if _, werr := f.Write(data); werr != nil {
				closeRemote()
				cleanup()
				return nil, werr
			}
			totalBytes += uint64(len(data))
		}
		chunks++
		c.host.Emit("mms:file_progress", map[string]any{
			"direction": "download",
			"fileName":  rName,
			"bytes":     totalBytes,
			"total":     attrs.SizeOfFile,
			"done":      !more,
		})
		if !more {
			break
		}
	}

	// 3. FileClose
	closeRemote()
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := os.Rename(tmpPath, lPath); err != nil {
		_ = os.Remove(lPath)
		if err2 := os.Rename(tmpPath, lPath); err2 != nil {
			_ = os.Remove(tmpPath)
			return nil, err2
		}
	}
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	c.logSys(fmt.Sprintf(core.Tr("文件下载成功: %s → %s (%d 字节, %d 分片, %.1f ms)", "File downloaded: %s → %s (%d bytes, %d chunks, %.1f ms)"), rName, lPath, totalBytes, chunks, elapsed), false)
	return map[string]any{
		"remoteName": rName,
		"localPath":  lPath,
		"bytes":      totalBytes,
		"chunks":     chunks,
		"latencyMs":  elapsed,
	}, nil
}

func (c *Client) UploadFile(localPath, remoteDest string) (map[string]any, error) {
	lPath := strings.TrimSpace(localPath)
	if lPath == "" {
		return nil, errors.New(core.Tr("本地文件路径不能为空", "Local file path cannot be empty"))
	}
	info, err := os.Stat(lPath)
	if err != nil {
		return nil, fmt.Errorf(core.Tr("读取本地文件失败: %w", "Failed to read local file: %w"), err)
	}
	if info.IsDir() {
		return nil, errors.New(core.Tr("请选择文件而非目录", "Please select a file, not a directory"))
	}
	dstRaw := strings.TrimSpace(remoteDest)
	if dstRaw == "" {
		dstRaw = "/" + filepath.Base(lPath)
	}
	normDst, err := NormalizeMMSFileName(dstRaw)
	if err != nil {
		return nil, err
	}
	srcName := "/" + filepath.Base(lPath)
	normSrc, err := NormalizeMMSFileName(srcName)
	if err != nil {
		return nil, err
	}

	c.stagedMu.Lock()
	c.stagedFiles[normSrc] = lPath
	c.stagedMu.Unlock()
	defer func() {
		c.stagedMu.Lock()
		delete(c.stagedFiles, normSrc)
		for id, h := range c.stagedHandles {
			if h.mmsName == normSrc {
				_ = h.file.Close()
				delete(c.stagedHandles, id)
			}
		}
		c.stagedMu.Unlock()
	}()

	start := time.Now()
	c.mu.RLock()
	baseTimeout := time.Duration(c.cfg.ResponseTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	timeout := baseTimeout
	if timeout < 30*time.Second {
		timeout = 30 * time.Second
	}

	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, _, _, err := c.sendConfirmedWithTimeout(id, EncodeObtainFileReq(id, normSrc, normDst), ch, timeout)
	if err != nil {
		return nil, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, c.errFromReply(rep)
	}
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	c.logSys(fmt.Sprintf(core.Tr("文件上传成功 (ObtainFile): %s → %s (%d 字节, %.1f ms)", "File uploaded (ObtainFile): %s → %s (%d bytes, %.1f ms)"), lPath, normDst, info.Size(), elapsed), false)
	return map[string]any{
		"localPath":  lPath,
		"sourceFile": normSrc,
		"remoteName": normDst,
		"bytes":      uint64(info.Size()),
		"latencyMs":  elapsed,
	}, nil
}

func (c *Client) RenameFile(oldName, newName string) (map[string]any, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, _, lat, err := c.sendConfirmed(id, EncodeFileRenameReq(id, strings.TrimSpace(oldName), strings.TrimSpace(newName)), ch)
	if err != nil {
		return nil, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, c.errFromReply(rep)
	}
	return map[string]any{"ok": true, "latencyMs": lat}, nil
}

func (c *Client) DeleteFile(fileName string) (map[string]any, error) {
	ch := make(chan pendingMMS, 1)
	id := c.allocInvokeID(ch)
	rep, _, lat, err := c.sendConfirmed(id, EncodeFileDeleteReq(id, strings.TrimSpace(fileName)), ch)
	if err != nil {
		return nil, err
	}
	if rep.tlv.Number == PDUConfirmedError {
		return nil, c.errFromReply(rep)
	}
	return map[string]any{"ok": true, "latencyMs": lat}, nil
}

func (c *Client) emitStatus() {
	c.host.Emit("mms:client_status", c.Status())
}

func (c *Client) logMMS(dir core.Direction, peer string, mmsPDU []byte, layerNote string) {
	sum, invID, fc, fields, isErr := DescribeMMS(mmsPDU, layerNote)
	var tx *uint16
	if invID != nil {
		v := uint16(*invID)
		tx = &v
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		TxID:      tx,
		FC:        fc,
		Summary:   sum,
		RawHex:    FormatHex(mmsPDU),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logSys(msg string, isErr bool) {
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Summary:   msg,
		IsError:   isErr,
	})
}
