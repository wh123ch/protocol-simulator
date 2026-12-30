package iec104

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientConfig configures the IEC 60870-5-104 master / client.
type ClientConfig struct {
	Host                string    `json:"host"`
	Port                int       `json:"port"`
	CommonAddress       uint16    `json:"commonAddress"`
	T0                  int       `json:"t0"` // TCP connect timeout (s)
	T1                  int       `json:"t1"` // Send/test ACK timeout (s)
	T2                  int       `json:"t2"` // Idle S-frame ACK delay (s)
	T3                  int       `json:"t3"` // Idle TESTFR period (s)
	K                   int       `json:"k"`
	W                   int       `json:"w"`
	AppParams           AppParams `json:"appParams"`
	AutoStartDT         bool      `json:"autoStartDt"`
	AutoGI              bool      `json:"autoGi"`
	PeriodicGISec       int       `json:"periodicGiSec"`
	AutoReconnect       bool      `json:"autoReconnect"`
	ReconnectIntervalMs int       `json:"reconnectIntervalMs"`
	KeepAliveSec        int       `json:"keepAliveSec"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		CommonAddress:       1,
		T0:                  10,
		T1:                  15,
		T2:                  10,
		T3:                  20,
		K:                   12,
		W:                   8,
		AppParams:           DefaultAppParams(),
		AutoStartDT:         true,
		AutoGI:              false,
		PeriodicGISec:       0,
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
	if c.CommonAddress == 0 {
		c.CommonAddress = 1
	}
	if c.T0 < 1 {
		c.T0 = 10
	}
	if c.T1 < 1 {
		c.T1 = 15
	}
	if c.T2 < 1 {
		c.T2 = 10
	}
	if c.T2 >= c.T1 && c.T1 > 1 {
		c.T2 = c.T1 - 1
	}
	if c.T3 < 1 {
		c.T3 = 20
	}
	if c.K < 1 || c.K > 32767 {
		c.K = 12
	}
	if c.W < 1 || c.W > c.K {
		c.W = 8
		if c.W > c.K {
			c.W = c.K
		}
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 500
	}
	if c.KeepAliveSec <= 0 {
		c.KeepAliveSec = 30
	}
	c.AppParams = c.AppParams.normalized()
}

// ClientStatus reports IEC 104 master association status & counters.
type ClientStatus struct {
	State       string `json:"state"` // "stopped" | "connected" | "active" | "reconnecting" | "disconnected"
	DataActive  bool   `json:"dataActive"`
	RemoteAddr  string `json:"remoteAddr"`
	LocalAddr   string `json:"localAddr,omitempty"`
	SendSeq     int    `json:"sendSeq"`
	RecvSeq     int    `json:"recvSeq"`
	UnackedSent int    `json:"unackedSent"`
	LastError   string `json:"lastError,omitempty"`
	TotalTx     uint64 `json:"totalTx"`
	TotalRx     uint64 `json:"totalRx"`
	TotalEvents uint64 `json:"totalEvents"`
	TotalErrors uint64 `json:"totalErrors"`
}

// ClientPoint stores the latest value received from the outstation.
type ClientPoint struct {
	CA        uint16 `json:"ca"`
	IOA       uint32 `json:"ioa"`
	TypeID    uint8  `json:"typeId"`
	TypeName  string `json:"typeName"`
	ValueText string `json:"valueText"`
	Quality   uint8  `json:"quality"`
	COT       uint8  `json:"cot"`
	TimeText  string `json:"timeText,omitempty"`
	UpdatedAt string `json:"updatedAt"`
}

// EventRecord stores spontaneous updates, SOEs, and command confirmations.
type EventRecord struct {
	ID       uint64 `json:"id"`
	Time     string `json:"time"`
	TypeID   uint8  `json:"typeId"`
	TypeName string `json:"typeName"`
	CA       uint16 `json:"ca"`
	IOA      uint32 `json:"ioa"`
	COT      uint8  `json:"cot"`
	COTName  string `json:"cotName"`
	Negative bool   `json:"negative"`
	Detail   string `json:"detail"`
	TimeTag  string `json:"timeTag,omitempty"`
}

// PollTask defines a periodic IEC 104 master polling task.
type PollTask struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Enabled       bool    `json:"enabled"`
	Action        string  `json:"action"` // "gi" | "ci" | "read" | "clock" | "test" | "test_fr"
	CA            uint16  `json:"ca"`
	IOA           uint32  `json:"ioa"`
	IntervalMs    int     `json:"intervalMs"`
	OkCount       uint64  `json:"okCount"`
	ErrCount      uint64  `json:"errCount"`
	LastLatencyMs float64 `json:"lastLatencyMs"`
	LastValue     string  `json:"lastValue"`
	LastError     string  `json:"lastError"`
	LastAt        string  `json:"lastAt"`
}

// Client implements an IEC 60870-5-104 master / client.
type Client struct {
	host core.Host

	mu             sync.RWMutex
	cfg            ClientConfig
	running        bool
	conn           net.Conn
	connState      string
	dataActive     bool
	remoteAddr     string
	localAddr      string
	lastErr        string
	sendSeq        int
	recvSeq        int
	unackedSent    []sentEntry
	unackedRecv    int
	t2Deadline     time.Time
	nextT3         time.Time
	testFRDeadline time.Time
	pendingTestFR  int
	writeMu        sync.Mutex
	stopCh         chan struct{}

	ptMu      sync.Mutex
	points    map[pointKey]ClientPoint
	evtMu     sync.Mutex
	nextEvtID uint64
	events    []EventRecord

	fileMu sync.Mutex
	fileCh chan ASDU

	pollMu    sync.Mutex
	polls     []PollTask
	pollDirty atomic.Bool

	totalTx   atomic.Uint64
	totalRx   atomic.Uint64
	totalEvt  atomic.Uint64
	totalErr  atomic.Uint64
	ptDirty   atomic.Bool
	evtDirty  atomic.Bool
	stDirty   atomic.Bool
	wg        sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:      host,
		cfg:       DefaultClientConfig(),
		connState: "stopped",
		points:    make(map[pointKey]ClientPoint),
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
		State:       c.connState,
		DataActive:  c.dataActive,
		RemoteAddr:  c.remoteAddr,
		LocalAddr:   c.localAddr,
		SendSeq:     c.sendSeq,
		RecvSeq:     c.recvSeq,
		UnackedSent: len(c.unackedSent),
		LastError:   c.lastErr,
		TotalTx:     c.totalTx.Load(),
		TotalRx:     c.totalRx.Load(),
		TotalEvents: c.totalEvt.Load(),
		TotalErrors: c.totalErr.Load(),
	}
}

func (c *Client) ListPoints() []ClientPoint {
	c.ptMu.Lock()
	out := make([]ClientPoint, 0, len(c.points))
	for _, p := range c.points {
		out = append(out, p)
	}
	c.ptMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].CA != out[j].CA {
			return out[i].CA < out[j].CA
		}
		return out[i].IOA < out[j].IOA
	})
	return out
}

func (c *Client) ClearPoints() {
	c.ptMu.Lock()
	c.points = make(map[pointKey]ClientPoint)
	c.ptMu.Unlock()
	c.host.Emit("iec104:client_points", []ClientPoint{})
}

func (c *Client) ListEvents() []EventRecord {
	c.evtMu.Lock()
	defer c.evtMu.Unlock()
	out := make([]EventRecord, len(c.events))
	copy(out, c.events)
	return out
}

func (c *Client) ClearEvents() {
	c.evtMu.Lock()
	c.events = nil
	c.evtMu.Unlock()
	c.host.Emit("iec104:client_events", []EventRecord{})
}

func (c *Client) ClearStats() {
	c.totalTx.Store(0)
	c.totalRx.Store(0)
	c.totalEvt.Store(0)
	c.totalErr.Store(0)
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
			t.ID = fmt.Sprintf("104-poll-%d-%d", time.Now().UnixNano(), i)
		}
		if t.Action == "" {
			t.Action = "gi"
		}
		if t.CA == 0 {
			t.CA = 1
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 5000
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
	c.host.Emit("iec104:polls", out)
	return out
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("IEC 104 客户端已在运行", "IEC 104 client is already running"))
	}
	c.cfg = cfg
	c.remoteAddr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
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

	now := time.Now()
	c.mu.Lock()
	c.running = true
	c.conn = conn
	c.localAddr = conn.LocalAddr().String()
	c.connState = "connected"
	c.dataActive = false
	c.lastErr = ""
	c.sendSeq = 0
	c.recvSeq = 0
	c.unackedSent = nil
	c.unackedRecv = 0
	c.t2Deadline = time.Time{}
	c.nextT3 = now.Add(time.Duration(cfg.T3) * time.Second)
	c.testFRDeadline = time.Time{}
	c.pendingTestFR = 0
	c.mu.Unlock()

	c.logSys(fmt.Sprintf(core.Tr("已建立 IEC 104 TCP 连接: %s", "Established IEC 104 TCP connection: %s"), c.remoteAddr), false)
	c.emitStatus()

	c.wg.Add(2)
	go c.connManagerLoop(conn, stopCh)
	go c.notifyLoop(stopCh)

	if cfg.AutoStartDT {
		_ = c.StartDT()
	}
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
	active := c.dataActive
	c.conn = nil
	c.dataActive = false
	c.connState = "stopped"
	c.localAddr = ""
	c.mu.Unlock()

	if conn != nil {
		if active {
			c.writeMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
			_, _ = conn.Write(EncodeUFrame(UStopDTAct))
			c.writeMu.Unlock()
		}
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys(core.Tr("IEC 104 客户端已断开", "IEC 104 client disconnected"), false)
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

func (c *Client) dial(cfg ClientConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	d := net.Dialer{
		Timeout:   time.Duration(cfg.T0) * time.Second,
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
		connDone := make(chan struct{})
		var subWG sync.WaitGroup
		subWG.Add(1)
		go c.timerLoop(conn, connDone, stopCh, &subWG)

		c.readLoop(conn, stopCh)
		close(connDone)
		_ = conn.Close()
		subWG.Wait()

		select {
		case <-stopCh:
			return
		default:
		}

		c.mu.Lock()
		c.conn = nil
		c.dataActive = false
		c.localAddr = ""
		cfg := c.cfg
		if c.lastErr == "" {
			c.lastErr = core.Tr("服务端关闭连接", "Server closed connection")
		}
		if cfg.AutoReconnect {
			c.connState = "reconnecting"
		} else {
			c.connState = "disconnected"
		}
		c.mu.Unlock()
		c.emitStatus()
		c.logSys(fmt.Sprintf(core.Tr("IEC 104 连接已断开: %s", "IEC 104 connection closed: %s"), c.remoteAddr), true)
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
			next, err := c.dial(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastErr = err.Error()
				c.mu.Unlock()
				c.emitStatus()
				c.logSys(fmt.Sprintf(core.Tr("IEC 104 重连失败: %v", "IEC 104 reconnect failed: %v"), err), true)
				continue
			}
			conn = next
			now := time.Now()
			c.mu.Lock()
			c.conn = conn
			c.localAddr = conn.LocalAddr().String()
			c.connState = "connected"
			c.dataActive = false
			c.lastErr = ""
			c.sendSeq = 0
			c.recvSeq = 0
			c.unackedSent = nil
			c.unackedRecv = 0
			c.t2Deadline = time.Time{}
			c.nextT3 = now.Add(time.Duration(cfg.T3) * time.Second)
			c.testFRDeadline = time.Time{}
			c.pendingTestFR = 0
			c.mu.Unlock()
			c.emitStatus()
			c.logSys(core.Tr("IEC 104 重新连接成功", "IEC 104 reconnected successfully"), false)
			if cfg.AutoStartDT {
				_ = c.StartDT()
			}
			break
		}
	}
}

func (c *Client) readLoop(conn net.Conn, stopCh chan struct{}) {
	for {
		apdu, err := ReadAPDU(conn)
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
		cfg := c.GetConfig()
		now := time.Now()
		c.mu.Lock()
		c.lastActiveResetLocked(now, cfg.T3)
		c.mu.Unlock()
		c.totalRx.Add(1)
		c.stDirty.Store(true)
		c.logAPDU(core.DirRX, c.remoteAddr, apdu)

		switch apdu.Format {
		case FrameU:
			switch apdu.UFunc {
			case UStartDTCon:
				c.mu.Lock()
				c.dataActive = true
				c.connState = "active"
				c.mu.Unlock()
				c.emitStatus()
				if cfg.AutoGI {
					go func() {
						time.Sleep(100 * time.Millisecond)
						_, _ = c.GeneralInterrogation(cfg.CommonAddress, 20)
					}()
				}
			case UStopDTCon:
				c.mu.Lock()
				c.dataActive = false
				c.connState = "connected"
				c.mu.Unlock()
				c.emitStatus()
			case UTestFRAct:
				_ = c.sendU(UTestFRCon)
			case UTestFRCon:
				c.mu.Lock()
				c.testFRDeadline = time.Time{}
				c.pendingTestFR = 0
				c.mu.Unlock()
			}

		case FrameS:
			if !c.ackSent(apdu.RecvNo) {
				c.totalErr.Add(1)
				c.logSys(fmt.Sprintf(core.Tr("收到非法 S 帧确认 N(R)=%d", "Received invalid S-frame ACK N(R)=%d"), apdu.RecvNo), true)
				return
			}

		case FrameI:
			if !c.ackSent(apdu.RecvNo) {
				c.totalErr.Add(1)
				c.logSys(fmt.Sprintf(core.Tr("收到非法 I 帧 N(R)=%d", "Received invalid I-frame N(R)=%d"), apdu.RecvNo), true)
				return
			}
			c.mu.Lock()
			if apdu.SendNo != c.recvSeq {
				exp := c.recvSeq
				c.mu.Unlock()
				c.totalErr.Add(1)
				c.logSys(fmt.Sprintf(core.Tr("I 帧序号失步: 期望 %d, 收到 %d", "I-frame sequence mismatch: expected %d, got %d"), exp, apdu.SendNo), true)
				return
			}
			c.recvSeq = SeqNext(c.recvSeq)
			c.unackedRecv++
			needS := c.unackedRecv >= cfg.W
			if c.t2Deadline.IsZero() && !needS {
				c.t2Deadline = time.Now().Add(time.Duration(cfg.T2) * time.Second)
			}
			c.mu.Unlock()
			if needS {
				_ = c.sendS()
			}
			if len(apdu.ASDU) > 0 {
				c.handleIncomingASDU(apdu.ASDU, cfg.AppParams)
			}
		}
	}
}

func (c *Client) lastActiveResetLocked(now time.Time, t3 int) {
	c.nextT3 = now.Add(time.Duration(t3) * time.Second)
}

func (c *Client) timerLoop(conn net.Conn, connDone, stopCh chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	var lastGI time.Time
	for {
		select {
		case <-connDone:
			return
		case <-stopCh:
			return
		case now := <-ticker.C:
			cfg := c.GetConfig()
			var needS, needTest, closeConn, needGI bool
			var reason string
			c.mu.Lock()
			if !c.t2Deadline.IsZero() && now.After(c.t2Deadline) {
				needS = true
			}
			if !c.testFRDeadline.IsZero() && now.After(c.testFRDeadline) {
				closeConn = true
				reason = core.Tr("t1 超时: 未收到 TESTFR con", "t1 timeout: TESTFR con not received")
			} else if len(c.unackedSent) > 0 && now.Sub(c.unackedSent[0].sentAt) >= time.Duration(cfg.T1)*time.Second {
				closeConn = true
				reason = core.Tr("t1 超时: I 帧未收到确认", "t1 timeout: I-frame ACK not received")
			} else if now.After(c.nextT3) {
				if c.pendingTestFR >= 3 {
					closeConn = true
					reason = core.Tr("TESTFR 连续无响应", "TESTFR consecutive no response")
				} else {
					needTest = true
					c.nextT3 = now.Add(time.Duration(cfg.T3) * time.Second)
				}
			}
			if cfg.PeriodicGISec > 0 && c.dataActive && (lastGI.IsZero() || now.Sub(lastGI) >= time.Duration(cfg.PeriodicGISec)*time.Second) {
				needGI = true
				lastGI = now
			}
			c.mu.Unlock()
			if closeConn {
				c.logSys(reason, true)
				_ = conn.Close()
				return
			}
			if needS {
				_ = c.sendS()
			}
			if needTest {
				_ = c.TestFR()
			}
			if needGI {
				_, _ = c.GeneralInterrogation(cfg.CommonAddress, 20)
			}
		}
	}
}

func (c *Client) ackSent(nr int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.unackedSent) == 0 {
		return nr == c.sendSeq
	}
	oldestExpected := (c.unackedSent[0].ackSeq + SeqMod - 1) % SeqMod
	if !SeqAckValid(oldestExpected, c.sendSeq, nr) {
		return false
	}
	cut := 0
	for i, e := range c.unackedSent {
		if SeqDistance(oldestExpected, e.ackSeq) <= SeqDistance(oldestExpected, nr) {
			cut = i + 1
		} else {
			break
		}
	}
	if cut > 0 {
		c.unackedSent = append([]sentEntry(nil), c.unackedSent[cut:]...)
	}
	return true
}

func (c *Client) handleIncomingASDU(raw []byte, p AppParams) {
	asdu, err := DecodeASDU(raw, p)
	if err != nil {
		c.totalErr.Add(1)
		return
	}
	if asdu.TypeID >= F_FR_NA_1 && asdu.TypeID <= F_DR_TA_1 {
		c.fileMu.Lock()
		ch := c.fileCh
		c.fileMu.Unlock()
		if ch != nil {
			select {
			case ch <- asdu:
			default:
			}
			if !asdu.Negative && asdu.COT < 44 {
				return
			}
		}
		// Record idle file responses (e.g. QueryLog F_FR_NA_1) and negative confirmations into events.
		nowStr := time.Now().Format("15:04:05.000")
		c.evtMu.Lock()
		objs := asdu.Objects
		if len(objs) == 0 {
			objs = []InfoObject{{}}
		}
		for _, o := range objs {
			c.nextEvtID++
			c.events = append(c.events, EventRecord{
				ID:       c.nextEvtID,
				Time:     nowStr,
				TypeID:   asdu.TypeID,
				TypeName: asdu.TypeName,
				CA:       asdu.CA,
				IOA:      o.IOA,
				COT:      asdu.COT,
				COTName:  asdu.COTName,
				Negative: asdu.Negative,
				Detail:   formatObjectBrief(asdu.TypeID, o),
				TimeTag:  o.TimeText,
			})
		}
		if len(c.events) > 300 {
			c.events = c.events[len(c.events)-300:]
		}
		c.evtMu.Unlock()
		c.totalEvt.Add(uint64(len(objs)))
		c.evtDirty.Store(true)
		return
	}
	nowStr := time.Now().Format("15:04:05.000")
	isMonitor := false
	switch asdu.TypeID {
	case M_SP_NA_1, M_SP_TA_1, M_DP_NA_1, M_DP_TA_1, M_ST_NA_1, M_ST_TA_1, M_BO_NA_1, M_BO_TA_1,
		M_ME_NA_1, M_ME_TA_1, M_ME_NB_1, M_ME_TB_1, M_ME_NC_1, M_ME_TC_1, M_IT_NA_1, M_IT_TA_1,
		M_EP_TA_1, M_EP_TB_1, M_EP_TC_1, M_PS_NA_1, M_ME_ND_1,
		M_SP_TB_1, M_DP_TB_1, M_ST_TB_1, M_BO_TB_1, M_ME_TD_1, M_ME_TE_1, M_ME_TF_1, M_IT_TB_1,
		M_EP_TD_1, M_EP_TE_1, M_EP_TF_1:
		isMonitor = true
	}
	if isMonitor {
		c.ptMu.Lock()
		for _, o := range asdu.Objects {
			c.points[pointKey{ca: asdu.CA, ioa: o.IOA}] = ClientPoint{
				CA:        asdu.CA,
				IOA:       o.IOA,
				TypeID:    asdu.TypeID,
				TypeName:  asdu.TypeName,
				ValueText: formatObjectBrief(asdu.TypeID, o),
				Quality:   o.Quality,
				COT:       asdu.COT,
				TimeText:  o.TimeText,
				UpdatedAt: nowStr,
			}
		}
		c.ptMu.Unlock()
		c.ptDirty.Store(true)
	}

	// Record spontaneous updates, remote/local command feedback, SOEs, init-end, and command confirmations.
	if asdu.COT == COTSpontaneous || asdu.COT == COTReturnRemote || asdu.COT == COTReturnLocal ||
		asdu.COT == COTInitialized || asdu.COT == COTActivationCon ||
		asdu.COT == COTActTerm || asdu.COT == COTDeactCon || asdu.Negative || asdu.COT >= 44 {
		c.evtMu.Lock()
		objs := asdu.Objects
		if len(objs) == 0 {
			objs = []InfoObject{{}}
		}
		for _, o := range objs {
			c.nextEvtID++
			c.events = append(c.events, EventRecord{
				ID:       c.nextEvtID,
				Time:     nowStr,
				TypeID:   asdu.TypeID,
				TypeName: asdu.TypeName,
				CA:       asdu.CA,
				IOA:      o.IOA,
				COT:      asdu.COT,
				COTName:  asdu.COTName,
				Negative: asdu.Negative,
				Detail:   formatObjectBrief(asdu.TypeID, o),
				TimeTag:  o.TimeText,
			})
		}
		if len(c.events) > 300 {
			c.events = c.events[len(c.events)-300:]
		}
		c.evtMu.Unlock()
		c.totalEvt.Add(uint64(len(objs)))
		c.evtDirty.Store(true)
	}
}

func (c *Client) sendU(uFunc byte) error {
	c.mu.RLock()
	conn := c.conn
	t1 := c.cfg.T1
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("当前未建立 IEC 104 连接", "No active IEC 104 connection"))
	}
	raw := EncodeUFrame(uFunc)
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(raw)
	c.writeMu.Unlock()
	if err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.mu.Lock()
	if uFunc == UTestFRAct {
		c.testFRDeadline = time.Now().Add(time.Duration(t1) * time.Second)
		c.pendingTestFR++
	}
	c.mu.Unlock()
	c.totalTx.Add(1)
	c.stDirty.Store(true)
	if apdu, derr := DecodeAPDU(raw); derr == nil {
		c.logAPDU(core.DirTX, c.remoteAddr, apdu)
	}
	return nil
}

func (c *Client) sendS() error {
	c.mu.Lock()
	conn := c.conn
	if conn == nil || c.unackedRecv == 0 {
		c.mu.Unlock()
		return nil
	}
	raw := EncodeSFrame(c.recvSeq)
	c.unackedRecv = 0
	c.t2Deadline = time.Time{}
	c.mu.Unlock()
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(raw)
	c.writeMu.Unlock()
	if err != nil {
		return err
	}
	c.totalTx.Add(1)
	c.stDirty.Store(true)
	if apdu, derr := DecodeAPDU(raw); derr == nil {
		c.logAPDU(core.DirTX, c.remoteAddr, apdu)
	}
	return nil
}

func (c *Client) sendASDU(asdu ASDU) (map[string]any, error) {
	cfg := c.GetConfig()
	if asdu.CA == 0 {
		asdu.CA = cfg.CommonAddress
	}
	asdu.OA = cfg.AppParams.OA
	rawASDU, err := EncodeASDU(asdu, cfg.AppParams)
	if err != nil {
		return nil, err
	}
	c.mu.RLock()
	stopCh := c.stopCh
	c.mu.RUnlock()
	deadline := time.Now().Add(time.Duration(cfg.T1) * time.Second)
	var ns int
	var rawFrame []byte
	for {
		c.mu.Lock()
		conn := c.conn
		if conn == nil {
			c.mu.Unlock()
			return nil, errors.New(core.Tr("当前未建立 IEC 104 连接，请先点击“启动连接”", "No active IEC 104 connection; please start the connection first"))
		}
		if len(c.unackedSent) < cfg.K {
			ns = c.sendSeq
			nr := c.recvSeq
			rawFrame, err = EncodeIFrame(ns, nr, rawASDU)
			if err != nil {
				c.mu.Unlock()
				return nil, err
			}
			c.writeMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, werr := conn.Write(rawFrame)
			c.writeMu.Unlock()
			if werr != nil {
				c.mu.Unlock()
				c.totalErr.Add(1)
				return nil, werr
			}
			nextNS := SeqNext(ns)
			c.sendSeq = nextNS
			c.unackedSent = append(c.unackedSent, sentEntry{ackSeq: nextNS, sentAt: time.Now()})
			c.unackedRecv = 0
			c.t2Deadline = time.Time{}
			c.mu.Unlock()
			break
		}
		c.mu.Unlock()
		if time.Now().After(deadline) {
			return nil, fmt.Errorf(core.Tr("发送窗口已满 (k=%d)，等待子站确认超时", "Send window full (k=%d), timed out waiting for outstation ACK"), cfg.K)
		}
		select {
		case <-stopCh:
			return nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
		case <-time.After(15 * time.Millisecond):
		}
	}

	c.totalTx.Add(1)
	c.stDirty.Store(true)
	if apdu, derr := DecodeAPDU(rawFrame); derr == nil {
		c.logAPDU(core.DirTX, c.remoteAddr, apdu)
	}
	return map[string]any{"ok": true, "sendSeq": ns, "rawHex": FormatHex(rawFrame)}, nil
}

// --- High-level Master Commands ---

func (c *Client) StartDT() error { return c.sendU(UStartDTAct) }
func (c *Client) StopDT() error {
	_ = c.sendS()
	return c.sendU(UStopDTAct)
}
func (c *Client) TestFR() error  { return c.sendU(UTestFRAct) }

func (c *Client) GeneralInterrogation(ca uint16, qoi uint8) (map[string]any, error) {
	if qoi == 0 {
		qoi = 20
	}
	return c.sendASDU(ASDU{
		TypeID:  C_IC_NA_1,
		COT:     COTActivation,
		CA:      ca,
		Objects: []InfoObject{{IOA: 0, Qualifier: qoi}},
	})
}

func (c *Client) CounterInterrogation(ca uint16, qcc uint8) (map[string]any, error) {
	if qcc == 0 {
		qcc = 5
	}
	return c.sendASDU(ASDU{
		TypeID:  C_CI_NA_1,
		COT:     COTActivation,
		CA:      ca,
		Objects: []InfoObject{{IOA: 0, Qualifier: qcc}},
	})
}

func (c *Client) ClockSync(ca uint16, timeMs int64) (map[string]any, error) {
	if timeMs <= 0 {
		timeMs = time.Now().UnixMilli()
	}
	return c.sendASDU(ASDU{
		TypeID:  C_CS_NA_1,
		COT:     COTActivation,
		CA:      ca,
		Objects: []InfoObject{{IOA: 0, HasTime: true, TimeMs: timeMs}},
	})
}

func (c *Client) ReadPoint(ca uint16, ioa uint32) (map[string]any, error) {
	return c.sendASDU(ASDU{
		TypeID:  C_RD_NA_1,
		COT:     COTRequest,
		CA:      ca,
		Objects: []InfoObject{{IOA: ioa}},
	})
}

func (c *Client) TestCommand(ca uint16, tsc uint16) (map[string]any, error) {
	if tsc == 0 {
		tsc = 0x55AA
	}
	return c.sendASDU(ASDU{
		TypeID:  C_TS_NA_1,
		COT:     COTActivation,
		CA:      ca,
		Objects: []InfoObject{{IOA: 0, UintVal: uint32(tsc)}},
	})
}

func (c *Client) ResetProcess(ca uint16, qrp uint8) (map[string]any, error) {
	if qrp == 0 {
		qrp = 1
	}
	return c.sendASDU(ASDU{
		TypeID:  C_RP_NA_1,
		COT:     COTActivation,
		CA:      ca,
		Objects: []InfoObject{{IOA: 0, Qualifier: qrp}},
	})
}

func (c *Client) SendSingleCommand(ca uint16, ioa uint32, on, selectExec bool, qu uint8) (map[string]any, error) {
	return c.SendSingleCommandEx(ca, ioa, on, selectExec, qu, false)
}

func (c *Client) SendSingleCommandEx(ca uint16, ioa uint32, on, selectExec bool, qu uint8, withTime bool) (map[string]any, error) {
	tid := C_SC_NA_1
	obj := InfoObject{IOA: ioa, BoolVal: on, SelectExec: selectExec, Qualifier: qu}
	if withTime {
		tid = C_SC_TA_1
		obj.HasTime = true
		obj.TimeMs = time.Now().UnixMilli()
	}
	return c.sendASDU(ASDU{TypeID: tid, COT: COTActivation, CA: ca, Objects: []InfoObject{obj}})
}

func (c *Client) SendDoubleCommand(ca uint16, ioa uint32, dpi uint8, selectExec bool, qu uint8) (map[string]any, error) {
	return c.SendDoubleCommandEx(ca, ioa, dpi, selectExec, qu, false)
}

func (c *Client) SendDoubleCommandEx(ca uint16, ioa uint32, dpi uint8, selectExec bool, qu uint8, withTime bool) (map[string]any, error) {
	tid := C_DC_NA_1
	obj := InfoObject{IOA: ioa, DPI: dpi & 0x03, SelectExec: selectExec, Qualifier: qu}
	if withTime {
		tid = C_DC_TA_1
		obj.HasTime = true
		obj.TimeMs = time.Now().UnixMilli()
	}
	return c.sendASDU(ASDU{TypeID: tid, COT: COTActivation, CA: ca, Objects: []InfoObject{obj}})
}

func (c *Client) SendRegulatingStepCommand(ca uint16, ioa uint32, rcs uint8, selectExec bool, qu uint8, withTime bool) (map[string]any, error) {
	tid := C_RC_NA_1
	obj := InfoObject{IOA: ioa, DPI: rcs & 0x03, SelectExec: selectExec, Qualifier: qu}
	if withTime {
		tid = C_RC_TA_1
		obj.HasTime = true
		obj.TimeMs = time.Now().UnixMilli()
	}
	return c.sendASDU(ASDU{TypeID: tid, COT: COTActivation, CA: ca, Objects: []InfoObject{obj}})
}

func (c *Client) SendBitstringCommand(ca uint16, ioa uint32, val uint32, withTime bool) (map[string]any, error) {
	tid := C_BO_NA_1
	obj := InfoObject{IOA: ioa, UintVal: val}
	if withTime {
		tid = C_BO_TA_1
		obj.HasTime = true
		obj.TimeMs = time.Now().UnixMilli()
	}
	return c.sendASDU(ASDU{TypeID: tid, COT: COTActivation, CA: ca, Objects: []InfoObject{obj}})
}

func (c *Client) SendSetpoint(ca uint16, ioa uint32, typeID uint8, floatVal float32, intVal int32, selectExec bool, ql uint8) (map[string]any, error) {
	return c.SendSetpointEx(ca, ioa, typeID, floatVal, intVal, selectExec, ql, false)
}

func (c *Client) SendSetpointEx(ca uint16, ioa uint32, typeID uint8, floatVal float32, intVal int32, selectExec bool, ql uint8, withTime bool) (map[string]any, error) {
	if typeID == 0 {
		typeID = C_SE_NC_1
	}
	if withTime {
		switch typeID {
		case C_SE_NA_1:
			typeID = C_SE_TA_1
		case C_SE_NB_1:
			typeID = C_SE_TB_1
		case C_SE_NC_1:
			typeID = C_SE_TC_1
		}
	}
	obj := InfoObject{IOA: ioa, FloatVal: floatVal, IntVal: intVal, SelectExec: selectExec, Qualifier: ql}
	if typeID == C_SE_TA_1 || typeID == C_SE_TB_1 || typeID == C_SE_TC_1 {
		obj.HasTime = true
		obj.TimeMs = time.Now().UnixMilli()
	}
	return c.sendASDU(ASDU{TypeID: typeID, COT: COTActivation, CA: ca, Objects: []InfoObject{obj}})
}

func (c *Client) SendDeactivateCommand(ca uint16, ioa uint32, typeID uint8, on bool, dpi uint8, floatVal float32, intVal int32) (map[string]any, error) {
	if typeID == 0 {
		typeID = C_SC_NA_1
	}
	obj := InfoObject{IOA: ioa, BoolVal: on, DPI: dpi & 0x03, FloatVal: floatVal, IntVal: intVal, SelectExec: true}
	if typeID == C_SC_TA_1 || typeID == C_DC_TA_1 || typeID == C_RC_TA_1 || typeID == C_SE_TA_1 || typeID == C_SE_TB_1 || typeID == C_SE_TC_1 {
		obj.HasTime = true
		obj.TimeMs = time.Now().UnixMilli()
	}
	return c.sendASDU(ASDU{TypeID: typeID, COT: COTDeactivation, CA: ca, Objects: []InfoObject{obj}})
}

func (c *Client) TestCommandWithTime(ca uint16, tsc uint16, timeMs int64) (map[string]any, error) {
	if tsc == 0 {
		tsc = 0x55AA
	}
	if timeMs <= 0 {
		timeMs = time.Now().UnixMilli()
	}
	return c.sendASDU(ASDU{
		TypeID:  C_TS_TA_1,
		COT:     COTActivation,
		CA:      ca,
		Objects: []InfoObject{{IOA: 0, UintVal: uint32(tsc), HasTime: true, TimeMs: timeMs}},
	})
}

func (c *Client) SendDelayAcquisition(ca uint16, elapsedMs uint16) (map[string]any, error) {
	return c.sendASDU(ASDU{
		TypeID:  C_CD_NA_1,
		COT:     COTActivation,
		CA:      ca,
		Objects: []InfoObject{{IOA: 0, ElapsedMs: elapsedMs}},
	})
}

func (c *Client) SendParameter(ca uint16, ioa uint32, typeID uint8, floatVal float32, intVal int32, qpm uint8) (map[string]any, error) {
	if typeID != P_ME_NA_1 && typeID != P_ME_NB_1 && typeID != P_ME_NC_1 {
		typeID = P_ME_NC_1
	}
	return c.sendASDU(ASDU{
		TypeID:  typeID,
		COT:     COTActivation,
		CA:      ca,
		Objects: []InfoObject{{IOA: ioa, FloatVal: floatVal, IntVal: intVal, Qualifier: qpm}},
	})
}

func (c *Client) ActivateParameter(ca uint16, ioa uint32, qpa uint8, deact bool) (map[string]any, error) {
	cot := COTActivation
	if deact {
		cot = COTDeactivation
	}
	if qpa == 0 {
		qpa = 3
	}
	return c.sendASDU(ASDU{
		TypeID:  P_AC_NA_1,
		COT:     cot,
		CA:      ca,
		Objects: []InfoObject{{IOA: ioa, Qualifier: qpa}},
	})
}

func (c *Client) QueryLog(ca uint16, nof uint16, startMs, stopMs int64) (map[string]any, error) {
	if nof == 0 {
		return nil, errors.New(core.Tr("NOF 必须大于 0", "NOF must be greater than 0"))
	}
	now := time.Now()
	if startMs <= 0 {
		startMs = now.Add(-1 * time.Hour).UnixMilli()
	}
	if stopMs <= 0 {
		stopMs = now.UnixMilli()
	}
	return c.sendASDU(ASDU{
		TypeID:  F_SC_NB_1,
		COT:     COTRequest,
		CA:      ca,
		Objects: []InfoObject{{IOA: 0, NOF: nof, HasTime: true, TimeMs: startMs, StopTimeMs: stopMs}},
	})
}

func (c *Client) SendRawAPDU(hexStr string) (map[string]any, error) {
	raw, err := ParseHexString(hexStr)
	if err != nil {
		return nil, err
	}
	apdu, err := DecodeAPDU(raw)
	if err != nil {
		return nil, err
	}
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("当前未建立 IEC 104 连接", "No active IEC 104 connection"))
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write(apdu.Raw)
	c.writeMu.Unlock()
	if err != nil {
		return nil, err
	}
	c.totalTx.Add(1)
	c.logAPDU(core.DirTX, c.remoteAddr, apdu)
	return map[string]any{"ok": true, "rawHex": FormatHex(apdu.Raw)}, nil
}

// --- IEC 104 File Transfer Client Operations (TypeID 120..126, COT=13) ---

func (c *Client) beginFileSession() (chan ASDU, func(), error) {
	c.fileMu.Lock()
	defer c.fileMu.Unlock()
	if c.fileCh != nil {
		return nil, nil, errors.New(core.Tr("当前已有正在进行的文件传输操作", "A file transfer operation is already in progress"))
	}
	ch := make(chan ASDU, 256)
	c.fileCh = ch
	return ch, func() {
		c.fileMu.Lock()
		c.fileCh = nil
		c.fileMu.Unlock()
	}, nil
}

func (c *Client) waitFileASDU(ch chan ASDU, timeout time.Duration) (ASDU, error) {
	c.mu.RLock()
	stopCh := c.stopCh
	c.mu.RUnlock()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case a := <-ch:
		return a, nil
	case <-t.C:
		return ASDU{}, errors.New(core.Tr("等待子站文件传输响应超时", "Timed out waiting for outstation file transfer response"))
	case <-stopCh:
		return ASDU{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) BrowseFiles(ca uint16) ([]FileEntry, error) {
	ch, done, err := c.beginFileSession()
	if err != nil {
		return nil, err
	}
	defer done()
	if _, err := c.sendASDU(ASDU{
		TypeID:  F_SC_NA_1,
		COT:     COTRequest,
		CA:      ca,
		Objects: []InfoObject{{NOF: 0, NOS: 0, Qualifier: SCQDefault}},
	}); err != nil {
		return nil, err
	}
	out := []FileEntry{}
	for {
		a, err := c.waitFileASDU(ch, 10*time.Second)
		if err != nil {
			return nil, err
		}
		if a.TypeID != F_DR_TA_1 {
			continue
		}
		if len(a.Objects) == 0 {
			break
		}
		last := false
		for _, o := range a.Objects {
			out = append(out, FileEntry{
				NOF:          o.NOF,
				FileName:     fmt.Sprintf("NOF_%d", o.NOF),
				Size:         o.FileLen,
				ModifiedAt:   o.TimeText,
				ModifiedUnix: o.TimeMs,
			})
			if (o.Qualifier & SOFLFD) != 0 {
				last = true
			}
		}
		if last {
			break
		}
	}
	return out, nil
}

func (c *Client) DownloadFile(ca uint16, nof uint16, localPath string) (map[string]any, error) {
	if nof == 0 {
		return nil, errors.New(core.Tr("NOF 必须大于 0", "NOF must be greater than 0"))
	}
	if localPath == "" {
		return nil, errors.New(core.Tr("保存路径不能为空", "Save path cannot be empty"))
	}
	ch, done, err := c.beginFileSession()
	if err != nil {
		return nil, err
	}
	defer done()
	start := time.Now()

	// 1. SELECT_FILE
	if _, err := c.sendASDU(ASDU{
		TypeID:  F_SC_NA_1,
		COT:     COTFileTransfer,
		CA:      ca,
		Objects: []InfoObject{{NOF: nof, NOS: 0, Qualifier: SCQSelectFile}},
	}); err != nil {
		return nil, err
	}
	fr, err := c.waitFileASDU(ch, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if fr.TypeID != F_FR_NA_1 || len(fr.Objects) == 0 || (fr.Objects[0].Qualifier&0x80) != 0 {
		return nil, fmt.Errorf(core.Tr("子站拒绝文件选择 (NOF=%d)", "Outstation rejected file selection (NOF=%d)"), nof)
	}
	totalLen := fr.Objects[0].FileLen

	// 2. REQUEST_FILE
	if _, err := c.sendASDU(ASDU{
		TypeID:  F_SC_NA_1,
		COT:     COTFileTransfer,
		CA:      ca,
		Objects: []InfoObject{{NOF: nof, NOS: 0, Qualifier: SCQRequestFile}},
	}); err != nil {
		return nil, err
	}
	sr, err := c.waitFileASDU(ch, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if sr.TypeID != F_SR_NA_1 || len(sr.Objects) == 0 || (sr.Objects[0].Qualifier&0x80) != 0 {
		return nil, fmt.Errorf(core.Tr("子站节未就绪 (NOF=%d)", "Outstation section not ready (NOF=%d)"), nof)
	}
	nos := sr.Objects[0].NOS

	// 3. REQUEST_SECTION
	if _, err := c.sendASDU(ASDU{
		TypeID:  F_SC_NA_1,
		COT:     COTFileTransfer,
		CA:      ca,
		Objects: []InfoObject{{NOF: nof, NOS: nos, Qualifier: SCQRequestSection}},
	}); err != nil {
		return nil, err
	}

	// 4. Receive F_SG_NA_1* + F_LS_NA_1(section)
	buf := make([]byte, 0, min(totalLen, 65536))
	segments := 0
	for {
		a, err := c.waitFileASDU(ch, 15*time.Second)
		if err != nil {
			return nil, err
		}
		if a.TypeID == F_SG_NA_1 && len(a.Objects) > 0 {
			buf = append(buf, a.Objects[0].SegData...)
			segments++
			c.host.Emit("iec104:file_progress", map[string]any{
				"direction": "download",
				"nof":       nof,
				"bytes":     len(buf),
				"total":     totalLen,
			})
			continue
		}
		if a.TypeID == F_LS_NA_1 && len(a.Objects) > 0 {
			o := a.Objects[0]
			chs := fileChecksum(buf)
			if o.Checksum != chs || uint32(len(buf)) != totalLen {
				_, _ = c.sendASDU(ASDU{
					TypeID:  F_AF_NA_1,
					COT:     COTFileTransfer,
					CA:      ca,
					Objects: []InfoObject{{NOF: nof, NOS: nos, Qualifier: AFQAckSectionNeg}},
				})
				return nil, fmt.Errorf(core.Tr("校验失败 (len=%d/%d, chs=0x%02X/0x%02X)", "Checksum mismatch (len=%d/%d, chs=0x%02X/0x%02X)"), len(buf), totalLen, chs, o.Checksum)
			}
			// 5. ACK_SECTION_POS
			if _, err := c.sendASDU(ASDU{
				TypeID:  F_AF_NA_1,
				COT:     COTFileTransfer,
				CA:      ca,
				Objects: []InfoObject{{NOF: nof, NOS: nos, Qualifier: AFQAckSectionPos}},
			}); err != nil {
				return nil, err
			}
			break
		}
	}

	// 6. Receive F_LS_NA_1(file) -> send ACK_FILE_POS
	lsf, err := c.waitFileASDU(ch, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if lsf.TypeID != F_LS_NA_1 {
		return nil, fmt.Errorf(core.Tr("未收到文件结束帧 F_LS_NA_1，收到 T%d", "Expected file end frame F_LS_NA_1, got T%d"), lsf.TypeID)
	}
	if _, err := c.sendASDU(ASDU{
		TypeID:  F_AF_NA_1,
		COT:     COTFileTransfer,
		CA:      ca,
		Objects: []InfoObject{{NOF: nof, NOS: nos, Qualifier: AFQAckFilePos}},
	}); err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(localPath), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(localPath, buf, 0o644); err != nil {
		return nil, err
	}
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	c.logSys(fmt.Sprintf(core.Tr("IEC 104 文件下载成功: NOF=%d → %s (%d B, %d 段, %.1f ms)", "IEC 104 file downloaded: NOF=%d → %s (%d B, %d segs, %.1f ms)"), nof, localPath, len(buf), segments, elapsed), false)
	return map[string]any{"nof": nof, "localPath": localPath, "bytes": len(buf), "segments": segments, "latencyMs": elapsed}, nil
}

func (c *Client) UploadFile(ca uint16, nof uint16, localPath string) (map[string]any, error) {
	if nof == 0 {
		return nil, errors.New(core.Tr("NOF 必须大于 0 (1..65535)", "NOF must be greater than 0 (1..65535)"))
	}
	data, err := os.ReadFile(localPath)
	if err != nil {
		return nil, err
	}
	if len(data) > maxIEC104FileSize {
		return nil, fmt.Errorf(core.Tr("文件超出 16MB 上限: %d", "File exceeds 16MB limit: %d"), len(data))
	}
	ch, done, err := c.beginFileSession()
	if err != nil {
		return nil, err
	}
	defer done()
	start := time.Now()
	chs := fileChecksum(data)
	cfg := c.GetConfig()

	// 1. F_FR_NA_1
	if _, err := c.sendASDU(ASDU{
		TypeID:  F_FR_NA_1,
		COT:     COTFileTransfer,
		CA:      ca,
		Objects: []InfoObject{{NOF: nof, FileLen: uint32(len(data)), Qualifier: 0}},
	}); err != nil {
		return nil, err
	}
	r1, err := c.waitFileASDU(ch, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if r1.TypeID == F_AF_NA_1 {
		return nil, fmt.Errorf(core.Tr("子站拒绝接收文件 NOF=%d", "Outstation rejected file upload NOF=%d"), nof)
	}
	if r1.TypeID != F_SC_NA_1 || len(r1.Objects) == 0 || (r1.Objects[0].Qualifier&0x0F) != SCQRequestFile {
		return nil, fmt.Errorf(core.Tr("未收到子站 REQUEST_FILE，收到 T%d", "Expected REQUEST_FILE from outstation, got T%d"), r1.TypeID)
	}

	// 2. F_SR_NA_1
	if _, err := c.sendASDU(ASDU{
		TypeID:  F_SR_NA_1,
		COT:     COTFileTransfer,
		CA:      ca,
		Objects: []InfoObject{{NOF: nof, NOS: 1, FileLen: uint32(len(data)), Qualifier: 0}},
	}); err != nil {
		return nil, err
	}
	r2, err := c.waitFileASDU(ch, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if r2.TypeID != F_SC_NA_1 || len(r2.Objects) == 0 || (r2.Objects[0].Qualifier&0x0F) != SCQRequestSection {
		return nil, fmt.Errorf(core.Tr("未收到子站 REQUEST_SECTION，收到 T%d", "Expected REQUEST_SECTION from outstation, got T%d"), r2.TypeID)
	}

	// 3. Send F_SG_NA_1*
	maxSeg := maxFileSegmentDataLen(cfg.AppParams)
	segments := 0
	for off := 0; off < len(data); off += maxSeg {
		end := off + maxSeg
		if end > len(data) {
			end = len(data)
		}
		chunk := make([]byte, end-off)
		copy(chunk, data[off:end])
		if _, err := c.sendASDU(ASDU{
			TypeID:  F_SG_NA_1,
			COT:     COTFileTransfer,
			CA:      ca,
			Objects: []InfoObject{{NOF: nof, NOS: 1, SegData: chunk}},
		}); err != nil {
			return nil, err
		}
		segments++
		c.host.Emit("iec104:file_progress", map[string]any{
			"direction": "upload",
			"nof":       nof,
			"bytes":     end,
			"total":     len(data),
		})
	}

	// 4. F_LS_NA_1(section) -> ACK_SECTION_POS
	if _, err := c.sendASDU(ASDU{
		TypeID:  F_LS_NA_1,
		COT:     COTFileTransfer,
		CA:      ca,
		Objects: []InfoObject{{NOF: nof, NOS: 1, Qualifier: LSQSectionWithoutDeact, Checksum: chs}},
	}); err != nil {
		return nil, err
	}
	ackSec, err := c.waitFileASDU(ch, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if ackSec.TypeID != F_AF_NA_1 || len(ackSec.Objects) == 0 || (ackSec.Objects[0].Qualifier&0x0F) != AFQAckSectionPos {
		return nil, fmt.Errorf(core.Tr("子站节校验否定 (NOF=%d)", "Outstation section checksum NACK (NOF=%d)"), nof)
	}

	// 5. F_LS_NA_1(file) -> ACK_FILE_POS
	if _, err := c.sendASDU(ASDU{
		TypeID:  F_LS_NA_1,
		COT:     COTFileTransfer,
		CA:      ca,
		Objects: []InfoObject{{NOF: nof, NOS: 1, Qualifier: LSQFileWithoutDeact, Checksum: chs}},
	}); err != nil {
		return nil, err
	}
	ackFile, err := c.waitFileASDU(ch, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if ackFile.TypeID != F_AF_NA_1 || len(ackFile.Objects) == 0 || (ackFile.Objects[0].Qualifier&0x0F) != AFQAckFilePos {
		return nil, fmt.Errorf(core.Tr("子站文件确认否定 (NOF=%d)", "Outstation file confirm NACK (NOF=%d)"), nof)
	}

	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	c.logSys(fmt.Sprintf(core.Tr("IEC 104 文件上传成功: %s → NOF=%d (%d B, %d 段, %.1f ms)", "IEC 104 file uploaded: %s → NOF=%d (%d B, %d segs, %.1f ms)"), localPath, nof, len(data), segments, elapsed), false)
	return map[string]any{"nof": nof, "localPath": localPath, "bytes": len(data), "segments": segments, "latencyMs": elapsed}, nil
}

func (c *Client) DeleteFile(ca uint16, nof uint16) (map[string]any, error) {
	ch, done, err := c.beginFileSession()
	if err != nil {
		return nil, err
	}
	defer done()
	if _, err := c.sendASDU(ASDU{
		TypeID:  F_SC_NA_1,
		COT:     COTFileTransfer,
		CA:      ca,
		Objects: []InfoObject{{NOF: nof, NOS: 0, Qualifier: SCQDeleteFile}},
	}); err != nil {
		return nil, err
	}
	ack, err := c.waitFileASDU(ch, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if ack.TypeID != F_AF_NA_1 || len(ack.Objects) == 0 || (ack.Objects[0].Qualifier&0x0F) != AFQAckFilePos {
		return nil, fmt.Errorf(core.Tr("子站拒绝删除文件 NOF=%d", "Outstation rejected file deletion NOF=%d"), nof)
	}
	return map[string]any{"ok": true, "nof": nof}, nil
}

func (c *Client) notifyLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			if c.ptDirty.Swap(false) {
				c.host.Emit("iec104:client_points", c.ListPoints())
			}
			if c.evtDirty.Swap(false) {
				c.host.Emit("iec104:client_events", c.ListEvents())
			}
			if c.stDirty.Swap(false) {
				c.emitStatus()
			}
			if c.pollDirty.Swap(false) {
				c.host.Emit("iec104:polls", c.ListPolls())
			}
			c.mu.RLock()
			connected := c.conn != nil
			active := c.dataActive
			c.mu.RUnlock()
			if !connected {
				continue
			}
			c.pollMu.Lock()
			tasks := append([]PollTask(nil), c.polls...)
			c.pollMu.Unlock()
			for _, tk := range tasks {
				if !tk.Enabled {
					continue
				}
				if tk.Action != "test_fr" && !active {
					continue
				}
				iv := time.Duration(tk.IntervalMs) * time.Millisecond
				if iv < 200*time.Millisecond {
					iv = 5 * time.Second
				}
				if prev, ok := lastRun[tk.ID]; ok && now.Sub(prev) < iv {
					continue
				}
				lastRun[tk.ID] = now
				start := time.Now()
				var err error
				var note string
				switch tk.Action {
				case "gi":
					_, err = c.GeneralInterrogation(tk.CA, 20)
					note = fmt.Sprintf(core.Tr("总召已发送 (CA=%d, 当前点位=%d)", "GI sent (CA=%d, points=%d)"), tk.CA, len(c.ListPoints()))
				case "ci":
					_, err = c.CounterInterrogation(tk.CA, 5)
					note = fmt.Sprintf(core.Tr("计数量总召已发送 (CA=%d)", "CI sent (CA=%d)"), tk.CA)
				case "read":
					_, err = c.ReadPoint(tk.CA, tk.IOA)
					c.ptMu.Lock()
					if pt, ok := c.points[pointKey{ca: tk.CA, ioa: tk.IOA}]; ok {
						note = pt.ValueText
					} else {
						note = fmt.Sprintf(core.Tr("读点已发送 (CA=%d, IOA=%d)", "Read sent (CA=%d, IOA=%d)"), tk.CA, tk.IOA)
					}
					c.ptMu.Unlock()
				case "clock":
					_, err = c.ClockSync(tk.CA, time.Now().UnixMilli())
					note = core.Tr("对时已发送 ", "Clock sync sent ") + time.Now().Format("15:04:05")
				case "test":
					_, err = c.TestCommand(tk.CA, 0x55AA)
					note = fmt.Sprintf(core.Tr("测试命令已发送 (CA=%d)", "Test cmd sent (CA=%d)"), tk.CA)
				case "test_fr":
					err = c.TestFR()
					note = core.Tr("TESTFR 心跳已发送", "TESTFR heartbeat sent")
				}
				lat := float64(time.Since(start).Microseconds()) / 1000.0
				at := time.Now().Format("15:04:05")
				c.pollMu.Lock()
				for i := range c.polls {
					if c.polls[i].ID != tk.ID {
						continue
					}
					c.polls[i].LastAt = at
					c.polls[i].LastLatencyMs = lat
					if err != nil {
						c.polls[i].ErrCount++
						c.polls[i].LastError = err.Error()
					} else {
						c.polls[i].OkCount++
						c.polls[i].LastError = ""
						c.polls[i].LastValue = note
					}
					break
				}
				c.pollMu.Unlock()
				c.pollDirty.Store(true)
			}
		}
	}
}

func (c *Client) emitStatus() {
	c.host.Emit("iec104:client_status", c.Status())
}

func (c *Client) logAPDU(dir core.Direction, peer string, apdu APDU) {
	cfg := c.GetConfig()
	sum, tx, fc, fields, isErr := DescribeAPDU(apdu, cfg.AppParams)
	s := core.FrameLog{
		Direction: dir,
		Peer:      peer,
		TxID:      tx,
		FC:        fc,
		Summary:   sum,
		RawHex:    FormatHex(apdu.Raw),
		Fields:    fields,
		IsError:   isErr,
	}
	c.host.Log(s)
}

func (c *Client) logSys(msg string, isErr bool) {
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Summary:   msg,
		IsError:   isErr,
	})
}
