package dnp3

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientConfig configures the DNP3 Master TCP client.
type ClientConfig struct {
	Host                  string `json:"host"`
	Port                  int    `json:"port"`
	LocalAddr             uint16 `json:"localAddr"`  // Master link address (default 1)
	RemoteAddr            uint16 `json:"remoteAddr"` // Outstation link address (default 10)
	ConnectTimeoutMs      int    `json:"connectTimeoutMs"`
	TimeoutMs             int    `json:"timeoutMs"`
	AutoIntegrityOnConn   bool   `json:"autoIntegrityOnConn"`
	AutoEnableUnsolicited bool   `json:"autoEnableUnsolicited"`
	AutoClearRestart      bool   `json:"autoClearRestart"`
	AutoTimeSync          bool   `json:"autoTimeSync"`
	AutoReconnect         bool   `json:"autoReconnect"`
	ReconnectIntervalMs   int    `json:"reconnectIntervalMs"`
	KeepAliveSec          int    `json:"keepAliveSec"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                  "127.0.0.1",
		Port:                  DefaultPort,
		LocalAddr:             1,
		RemoteAddr:            10,
		ConnectTimeoutMs:      5000,
		TimeoutMs:             5000,
		AutoIntegrityOnConn:   true,
		AutoEnableUnsolicited: false,
		AutoClearRestart:      true,
		AutoTimeSync:          false,
		AutoReconnect:         true,
		ReconnectIntervalMs:   3000,
		KeepAliveSec:          30,
	}
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.TimeoutMs < 500 {
		c.TimeoutMs = 5000
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 3000
	}
	if c.KeepAliveSec <= 0 {
		c.KeepAliveSec = 30
	}
}

// ClientStatus describes live DNP3 master session state & counters.
type ClientStatus struct {
	State       string `json:"state"` // "stopped" | "connected" | "reconnecting" | "disconnected"
	RemoteAddr  string `json:"remoteAddr"`
	LocalAddr   string `json:"localAddr,omitempty"`
	IIN1        byte   `json:"iin1"`
	IIN2        byte   `json:"iin2"`
	IINText     string `json:"iinText"`
	LastError   string `json:"lastError,omitempty"`
	TotalTx     uint64 `json:"totalTx"`
	TotalRx     uint64 `json:"totalRx"`
	TotalEvents uint64 `json:"totalEvents"`
	TotalUnsol  uint64 `json:"totalUnsol"`
	TotalErrors uint64 `json:"totalErrors"`
}

// ClientPoint stores the latest decoded value for a point reported by the outstation.
type ClientPoint struct {
	Kind      string  `json:"kind"`
	Index     uint16  `json:"index"`
	Group     byte    `json:"group"`
	Variation byte    `json:"variation"`
	ValueText string  `json:"valueText"`
	Flags     byte    `json:"flags"`
	TimeText  string  `json:"timeText"`
	UpdatedAt string  `json:"updatedAt"`
	FloatVal  float64 `json:"floatVal"`
}

// EventRecord logs a received event / unsolicited response / control echo.
type EventRecord struct {
	ID       uint64 `json:"id"`
	Time     string `json:"time"`
	Source   string `json:"source"` // "RESPONSE" | "UNSOLICITED"
	GroupVar string `json:"groupVar"`
	Index    uint16 `json:"index"`
	Value    string `json:"value"`
	TimeTag  string `json:"timeTag"`
	IIN      string `json:"iin"`
}

// PollTask defines a periodic DNP3 master polling task.
type PollTask struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Enabled       bool    `json:"enabled"`
	Action        string  `json:"action"` // "integrity"|"class1"|"class2"|"class3"|"read_group"|"delay"|"link_status"
	Group         byte    `json:"group"`
	Variation     byte    `json:"variation"`
	Start         uint16  `json:"start"`
	Stop          uint16  `json:"stop"`
	IntervalMs    int     `json:"intervalMs"`
	OkCount       uint64  `json:"okCount"`
	ErrCount      uint64  `json:"errCount"`
	LastLatencyMs float64 `json:"lastLatencyMs"`
	LastValue     string  `json:"lastValue"`
	LastError     string  `json:"lastError"`
	LastAt        string  `json:"lastAt"`
}

type clientPointKey struct {
	kind  string
	index uint16
}

// Client implements an IEEE 1815-2012 DNP3 Master over TCP with persistent readLoop & AutoReconnect.
type Client struct {
	host core.Host

	reqMu   sync.Mutex // serializes master application request/response transactions
	writeMu sync.Mutex

	mu         sync.RWMutex
	cfg        ClientConfig
	running    bool
	conn       net.Conn
	state      string
	remoteAddr string
	localAddr  string
	lastErr    string
	iin1       byte
	iin2       byte
	transSeq   byte
	appSeq     byte
	assembler  TransportAssembler
	stopCh     chan struct{}

	pendMu    sync.Mutex
	pendSeq   byte
	pendResp  chan AppPDU
	pendLink  chan LinkFrame

	ptMu      sync.Mutex
	points    map[clientPointKey]ClientPoint
	evtMu     sync.Mutex
	nextEvtID uint64
	events    []EventRecord

	pollMu    sync.Mutex
	polls     []PollTask
	pollDirty atomic.Bool

	totalTx    atomic.Uint64
	totalRx    atomic.Uint64
	totalEvt   atomic.Uint64
	totalUnsol atomic.Uint64
	totalErr   atomic.Uint64
	ptDirty    atomic.Bool
	evtDirty   atomic.Bool
	stDirty    atomic.Bool
	wg         sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:   host,
		cfg:    DefaultClientConfig(),
		state:  "stopped",
		points: make(map[clientPointKey]ClientPoint),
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
		State:       c.state,
		RemoteAddr:  c.remoteAddr,
		LocalAddr:   c.localAddr,
		IIN1:        c.iin1,
		IIN2:        c.iin2,
		IINText:     DescribeIIN(c.iin1, c.iin2),
		LastError:   c.lastErr,
		TotalTx:     c.totalTx.Load(),
		TotalRx:     c.totalRx.Load(),
		TotalEvents: c.totalEvt.Load(),
		TotalUnsol:  c.totalUnsol.Load(),
		TotalErrors: c.totalErr.Load(),
	}
}

func (c *Client) ListPoints() []ClientPoint {
	c.ptMu.Lock()
	order := map[string]int{"bi": 0, "dbi": 1, "bo": 2, "counter": 3, "ai": 4, "ao": 5}
	out := make([]ClientPoint, 0, len(c.points))
	for _, p := range c.points {
		out = append(out, p)
	}
	c.ptMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		oi, oj := order[out[i].Kind], order[out[j].Kind]
		if oi != oj {
			return oi < oj
		}
		return out[i].Index < out[j].Index
	})
	return out
}

func (c *Client) ClearPoints() {
	c.ptMu.Lock()
	c.points = make(map[clientPointKey]ClientPoint)
	c.ptMu.Unlock()
	c.host.Emit("dnp3:client_points", []ClientPoint{})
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
	c.host.Emit("dnp3:client_events", []EventRecord{})
}

func (c *Client) ClearStats() {
	c.totalTx.Store(0)
	c.totalRx.Store(0)
	c.totalEvt.Store(0)
	c.totalUnsol.Store(0)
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
			t.ID = fmt.Sprintf("dnp3-poll-%d-%d", time.Now().UnixNano(), i)
		}
		if t.Action == "" {
			t.Action = "integrity"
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
	c.host.Emit("dnp3:polls", out)
	return out
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("DNP3 客户端已在运行", "DNP3 client is already running"))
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
		c.state = "stopped"
		c.mu.Unlock()
		c.emitStatus()
		return err
	}

	c.mu.Lock()
	c.running = true
	c.conn = conn
	c.localAddr = conn.LocalAddr().String()
	c.state = "connected"
	c.lastErr = ""
	c.transSeq = 0
	c.appSeq = 0
	c.assembler = TransportAssembler{}
	c.mu.Unlock()

	c.logSys(fmt.Sprintf(core.Tr("已建立 DNP3 TCP 连接: %s (主站=%d → 从站=%d)", "Established DNP3 TCP connection: %s (Master=%d → Outstation=%d)"), c.remoteAddr, cfg.LocalAddr, cfg.RemoteAddr), false)
	c.emitStatus()

	c.wg.Add(3)
	go c.connManagerLoop(conn, stopCh)
	go c.pollLoop(stopCh)
	go c.notifyLoop(stopCh)

	go c.runOnConnectTasks(cfg)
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
	c.localAddr = ""
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys(core.Tr("DNP3 客户端已断开", "DNP3 client disconnected"), false)
	c.emitStatus()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	running := c.running
	conn := c.conn
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	if conn != nil {
		_ = conn.Close()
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

func (c *Client) runOnConnectTasks(cfg ClientConfig) {
	time.Sleep(80 * time.Millisecond)
	c.mu.RLock()
	ok := c.running && c.state == "connected"
	c.mu.RUnlock()
	if !ok {
		return
	}
	if cfg.AutoIntegrityOnConn {
		_, _ = c.ReadIntegrity()
	}
	if cfg.AutoEnableUnsolicited {
		_, _ = c.SetUnsolicited(true, true, true, true)
	}
}

func (c *Client) connManagerLoop(initial net.Conn, stopCh chan struct{}) {
	defer c.wg.Done()
	conn := initial
	for {
		c.readLoop(conn, stopCh)
		_ = conn.Close()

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
		cfg := c.cfg
		if cfg.AutoReconnect {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		peer := c.remoteAddr
		c.mu.Unlock()
		c.emitStatus()
		c.logSys(fmt.Sprintf(core.Tr("与服务端 %s 的连接已断开", "Disconnected from server %s"), peer), true)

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
				c.logSys(fmt.Sprintf(core.Tr("DNP3 重连失败: %v", "DNP3 reconnect failed: %v"), err), true)
				continue
			}
			conn = next
			c.mu.Lock()
			c.conn = conn
			c.localAddr = conn.LocalAddr().String()
			c.state = "connected"
			c.lastErr = ""
			c.transSeq = 0
			c.appSeq = 0
			c.assembler = TransportAssembler{}
			c.mu.Unlock()
			c.emitStatus()
			c.logSys(core.Tr("DNP3 重新连接成功", "DNP3 reconnected successfully"), false)
			go c.runOnConnectTasks(cfg)
			break
		}
	}
}

func (c *Client) readLoop(conn net.Conn, stopCh chan struct{}) {
	for {
		frame, raw, err := ReadLinkFrame(conn)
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
				c.logSys(fmt.Sprintf(core.Tr("DNP3 链路接收错误: %v", "DNP3 link receive error: %v"), err), true)
			}
			return
		}
		c.totalRx.Add(1)
		c.stDirty.Store(true)
		c.logLink(core.DirRX, c.remoteAddr, frame, raw, false)

		if !frame.PRM {
			// Secondary link response (ACK / NACK / LINK_STATUS / NOT_SUPPORTED).
			c.pendMu.Lock()
			ch := c.pendLink
			c.pendLink = nil
			c.pendMu.Unlock()
			if ch != nil {
				select {
				case ch <- frame:
				default:
				}
			}
			continue
		}

		// Primary user data from outstation.
		if frame.FC == LinkPriConfirmedData {
			cfg := c.GetConfig()
			_ = c.sendLinkFrame(LinkFrame{Dir: true, PRM: false, FC: LinkSecACK, Dst: frame.Src, Src: cfg.LocalAddr})
		}
		if frame.FC != LinkPriConfirmedData && frame.FC != LinkPriUnconfirmedData {
			continue
		}
		c.mu.Lock()
		apduBytes, done, aerr := c.assembler.Push(frame.Data)
		c.mu.Unlock()
		if aerr != nil {
			c.totalErr.Add(1)
			c.logSys(core.Tr("传输层重组失败: ", "Transport reassembly failed: ")+aerr.Error(), true)
			continue
		}
		if !done {
			continue
		}
		pdu, perr := ParseAppPDU(apduBytes, true)
		if perr != nil {
			c.totalErr.Add(1)
			continue
		}
		c.handleIncomingAPDU(pdu)
	}
}

func (c *Client) handleIncomingAPDU(pdu AppPDU) {
	c.mu.Lock()
	c.iin1 = pdu.IIN1
	c.iin2 = pdu.IIN2
	cfg := c.cfg
	c.mu.Unlock()
	c.stDirty.Store(true)

	srcLabel := "RESPONSE"
	if pdu.FC == FCUNSOLICITED || pdu.UNS {
		srcLabel = "UNSOLICITED"
		c.totalUnsol.Add(1)
	}
	iinStr := DescribeIIN(pdu.IIN1, pdu.IIN2)
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      c.remoteAddr,
		FC:        srcLabel,
		Summary:   fmt.Sprintf("%s (SEQ=%d, IIN=%s, %dB)", srcLabel, pdu.SEQ, iinStr, len(pdu.Objects)),
		RawHex:    FormatHex(pdu.RawBytes),
		Fields:    DescribeAPDUFields(pdu.RawBytes, true),
		IsError:   pdu.IIN2&(IIN2NoFuncCode|IIN2ObjectUnknown|IIN2ParamError) != 0,
	})

	// Auto application-layer confirm when CON=1 (RFC/IEEE 1815 requirement for unsolicited / event responses).
	if pdu.CON {
		conf := EncodeAppRequest(pdu.SEQ, FCCONFIRM, false, nil)
		go func() {
			_ = c.sendAPDU(conf)
		}()
	}

	objs, _ := DecodeResponseObjects(pdu.Objects)
	if len(objs) > 0 {
		nowStr := time.Now().Format("15:04:05.000")
		c.ptMu.Lock()
		c.evtMu.Lock()
		for _, o := range objs {
			if o.Kind == "bi" || o.Kind == "dbi" || o.Kind == "bo" || o.Kind == "counter" || o.Kind == "ai" || o.Kind == "ao" {
				c.points[clientPointKey{kind: o.Kind, index: o.Index}] = ClientPoint{
					Kind:      o.Kind,
					Index:     o.Index,
					Group:     o.Group,
					Variation: o.Variation,
					ValueText: o.ValueText,
					Flags:     o.Flags,
					TimeText:  o.TimeText,
					UpdatedAt: nowStr,
					FloatVal:  o.FloatVal,
				}
			}
			if pdu.FC == FCUNSOLICITED || o.Group == 2 || o.Group == 4 || o.Group == 12 || o.Group == 22 || o.Group == 23 || o.Group == 32 || o.Group == 33 || o.Group == 41 {
				c.nextEvtID++
				c.events = append(c.events, EventRecord{
					ID:       c.nextEvtID,
					Time:     nowStr,
					Source:   srcLabel,
					GroupVar: GroupVarName(o.Group, o.Variation),
					Index:    o.Index,
					Value:    o.ValueText,
					TimeTag:  o.TimeText,
					IIN:      iinStr,
				})
				c.totalEvt.Add(1)
			}
		}
		if len(c.events) > 300 {
			c.events = c.events[len(c.events)-300:]
		}
		c.evtMu.Unlock()
		c.ptMu.Unlock()
		c.ptDirty.Store(true)
		c.evtDirty.Store(true)
	}

	if pdu.FC == FCRESPONSE {
		c.pendMu.Lock()
		ch := c.pendResp
		if ch != nil && pdu.SEQ == c.pendSeq {
			c.pendResp = nil
			c.pendMu.Unlock()
			ch <- pdu
		} else {
			c.pendMu.Unlock()
		}
	}

	// Optional automatic IIN follow-ups (outside readLoop blocking).
	if pdu.FC == FCRESPONSE {
		if cfg.AutoClearRestart && pdu.IIN1&IIN1DeviceRestart != 0 {
			go func() {
				time.Sleep(40 * time.Millisecond)
				_, _ = c.ClearRestart()
			}()
		}
		if cfg.AutoTimeSync && pdu.IIN1&IIN1NeedTime != 0 {
			go func() {
				time.Sleep(60 * time.Millisecond)
				_, _ = c.WriteTime(time.Now().UnixMilli())
			}()
		}
	}
}

func (c *Client) sendLinkFrame(f LinkFrame) error {
	c.mu.RLock()
	conn := c.conn
	peer := c.remoteAddr
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("当前未建立 DNP3 连接", "DNP3 connection is not established"))
	}
	raw, err := EncodeLinkFrame(f)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, werr := conn.Write(raw)
	c.writeMu.Unlock()
	if werr != nil {
		c.totalErr.Add(1)
		return werr
	}
	c.totalTx.Add(1)
	c.stDirty.Store(true)
	c.logLink(core.DirTX, peer, f, raw, false)
	return nil
}

func (c *Client) sendAPDU(apdu []byte) error {
	c.mu.Lock()
	cfg := c.cfg
	segs, nextSeq := SegmentTransport(apdu, c.transSeq)
	c.transSeq = nextSeq
	c.mu.Unlock()
	for _, seg := range segs {
		f := LinkFrame{
			Dir:  true,
			PRM:  true,
			FC:   LinkPriUnconfirmedData,
			Dst:  cfg.RemoteAddr,
			Src:  cfg.LocalAddr,
			Data: seg,
		}
		if err := c.sendLinkFrame(f); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) sendLinkAndWait(fc byte) (LinkFrame, error) {
	cfg := c.GetConfig()
	ch := make(chan LinkFrame, 1)
	c.pendMu.Lock()
	c.pendLink = ch
	c.pendMu.Unlock()
	defer func() {
		c.pendMu.Lock()
		if c.pendLink == ch {
			c.pendLink = nil
		}
		c.pendMu.Unlock()
	}()
	if err := c.sendLinkFrame(LinkFrame{Dir: true, PRM: true, FC: fc, Dst: cfg.RemoteAddr, Src: cfg.LocalAddr}); err != nil {
		return LinkFrame{}, err
	}
	select {
	case resp := <-ch:
		return resp, nil
	case <-time.After(time.Duration(cfg.TimeoutMs) * time.Millisecond):
		c.totalErr.Add(1)
		return LinkFrame{}, errors.New(core.Tr("等待链路应答超时", "Timed out waiting for link response"))
	}
}

func (c *Client) sendRequest(fc byte, objects []byte, expectResp bool) (map[string]any, error) {
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	cfg := c.GetConfig()
	c.mu.Lock()
	if c.conn == nil {
		c.mu.Unlock()
		return nil, errors.New(core.Tr("当前未建立 DNP3 连接，请先点击“启动连接”", "DNP3 connection is not established; click Connect first"))
	}
	seq := c.appSeq
	c.appSeq = (c.appSeq + 1) & AppCtrlSEQ
	c.mu.Unlock()

	apdu := EncodeAppRequest(seq, fc, false, objects)
	var ch chan AppPDU
	if expectResp {
		ch = make(chan AppPDU, 1)
		c.pendMu.Lock()
		c.pendSeq = seq
		c.pendResp = ch
		c.pendMu.Unlock()
		defer func() {
			c.pendMu.Lock()
			if c.pendResp == ch {
				c.pendResp = nil
			}
			c.pendMu.Unlock()
		}()
	}

	start := time.Now()
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      c.remoteAddr,
		FC:        AppFuncName(fc),
		Summary:   fmt.Sprintf("APDU %s (SEQ=%d, %dB)", AppFuncName(fc), seq, len(apdu)),
		RawHex:    FormatHex(apdu),
		Fields:    DescribeAPDUFields(apdu, false),
	})
	if err := c.sendAPDU(apdu); err != nil {
		return nil, err
	}
	if !expectResp {
		return map[string]any{"ok": true, "seq": seq, "reqHex": FormatHex(apdu)}, nil
	}

	select {
	case pdu := <-ch:
		lat := float64(time.Since(start).Microseconds()) / 1000.0
		objs, _ := DecodeResponseObjects(pdu.Objects)
		return map[string]any{
			"seq":       pdu.SEQ,
			"iin1":      pdu.IIN1,
			"iin2":      pdu.IIN2,
			"iinText":   DescribeIIN(pdu.IIN1, pdu.IIN2),
			"objects":   objs,
			"latencyMs": lat,
			"rspHex":    FormatHex(pdu.RawBytes),
		}, nil
	case <-time.After(time.Duration(cfg.TimeoutMs) * time.Millisecond):
		c.totalErr.Add(1)
		return nil, fmt.Errorf(core.Tr("等待 %s 应答超时", "Timed out waiting for %s response"), AppFuncName(fc))
	}
}

// --- High-level Master Commands ---

func (c *Client) LinkReset() (map[string]any, error) {
	f, err := c.sendLinkAndWait(LinkPriResetStates)
	if err != nil {
		return nil, err
	}
	return map[string]any{"fc": f.FC, "name": LinkFuncName(f.PRM, f.FC)}, nil
}

func (c *Client) LinkStatus() (map[string]any, error) {
	f, err := c.sendLinkAndWait(LinkPriReqLinkStatus)
	if err != nil {
		return nil, err
	}
	return map[string]any{"fc": f.FC, "name": LinkFuncName(f.PRM, f.FC)}, nil
}

func (c *Client) ReadClass(class int) (map[string]any, error) {
	if class < 0 || class > 3 {
		return nil, errors.New(core.Tr("Class 范围仅支持 0..3", "Class range only supports 0..3"))
	}
	hdr := EncodeObjHeader(60, byte(class+1), QualAllObjects, 0, 0, 0)
	return c.sendRequest(FCREAD, hdr, true)
}

func (c *Client) ReadIntegrity() (map[string]any, error) {
	var objs []byte
	objs = append(objs, EncodeObjHeader(60, 2, QualAllObjects, 0, 0, 0)...)
	objs = append(objs, EncodeObjHeader(60, 3, QualAllObjects, 0, 0, 0)...)
	objs = append(objs, EncodeObjHeader(60, 4, QualAllObjects, 0, 0, 0)...)
	objs = append(objs, EncodeObjHeader(60, 1, QualAllObjects, 0, 0, 0)...)
	return c.sendRequest(FCREAD, objs, true)
}

func (c *Client) ReadGroup(group, variation, qual byte, start, stop uint16) (map[string]any, error) {
	if qual == 0 && start == 0 && stop == 0 {
		qual = QualAllObjects
	}
	hdr := EncodeObjHeader(group, variation, qual, uint32(start), uint32(stop), uint32(stop-start+1))
	return c.sendRequest(FCREAD, hdr, true)
}

func (c *Client) OperateCROB(fc byte, index uint16, crob CROB) (map[string]any, error) {
	buf := EncodeObjHeader(12, 1, QualIdx16Cnt16, 0, 0, 1)
	buf = AppendIndex(buf, QualIdx16Cnt16, uint32(index))
	buf = append(buf, EncodeCROB(crob)...)
	return c.sendRequest(fc, buf, fc != FCDIRECTOPERATENR)
}

func (c *Client) SelectAndOperateCROB(index uint16, crob CROB) (map[string]any, error) {
	sel, err := c.OperateCROB(FCSELECT, index, crob)
	if err != nil {
		return nil, fmt.Errorf(core.Tr("SELECT 失败: %w", "SELECT failed: %w"), err)
	}
	op, err := c.OperateCROB(FCOPERATE, index, crob)
	if err != nil {
		return nil, fmt.Errorf(core.Tr("OPERATE 失败: %w", "OPERATE failed: %w"), err)
	}
	return map[string]any{"select": sel, "operate": op}, nil
}

func (c *Client) OperateAO(fc byte, index uint16, variation byte, intVal int32, floatVal float64) (map[string]any, error) {
	if variation < 1 || variation > 4 {
		variation = 3
	}
	buf := EncodeObjHeader(41, variation, QualIdx16Cnt16, 0, 0, 1)
	buf = AppendIndex(buf, QualIdx16Cnt16, uint32(index))
	buf = append(buf, EncodeAOB(AOCommand{Variation: variation, IntVal: intVal, FloatVal: floatVal})...)
	return c.sendRequest(fc, buf, fc != FCDIRECTOPERATENR)
}

func (c *Client) WriteTime(ms int64) (map[string]any, error) {
	buf := EncodeObjHeader(50, 1, QualCount8, 0, 0, 1)
	buf = append(buf, EncodeDNPTime(ms)...)
	return c.sendRequest(FCWRITE, buf, true)
}

func (c *Client) ClearRestart() (map[string]any, error) {
	// G80V1, qualifier 0x00, start=7, stop=7, value=0x00.
	buf := append(EncodeObjHeader(80, 1, QualStartStop8, 7, 7, 0), 0x00)
	return c.sendRequest(FCWRITE, buf, true)
}

func (c *Client) SetUnsolicited(enable, c1, c2, c3 bool) (map[string]any, error) {
	var buf []byte
	if c1 {
		buf = append(buf, EncodeObjHeader(60, 2, QualAllObjects, 0, 0, 0)...)
	}
	if c2 {
		buf = append(buf, EncodeObjHeader(60, 3, QualAllObjects, 0, 0, 0)...)
	}
	if c3 {
		buf = append(buf, EncodeObjHeader(60, 4, QualAllObjects, 0, 0, 0)...)
	}
	fc := FCDISABLEUNSOLICITED
	if enable {
		fc = FCENABLEUNSOLICITED
	}
	return c.sendRequest(fc, buf, true)
}

func (c *Client) AssignClass(group byte, class int) (map[string]any, error) {
	if class < 0 || class > 3 {
		return nil, errors.New(core.Tr("Class 仅支持 0..3", "Class only supports 0..3"))
	}
	var buf []byte
	buf = append(buf, EncodeObjHeader(60, byte(class+1), QualAllObjects, 0, 0, 0)...)
	buf = append(buf, EncodeObjHeader(group, 0, QualAllObjects, 0, 0, 0)...)
	return c.sendRequest(FCASSIGNCLASS, buf, true)
}

func (c *Client) Freeze(group byte, clearAfter bool) (map[string]any, error) {
	if group != 20 && group != 30 {
		return nil, errors.New(core.Tr("Freeze 仅支持 G20 (Counter) 或 G30 (AI)", "Freeze only supports G20 (Counter) or G30 (AI)"))
	}
	fc := FCIMMFREEZE
	if clearAfter {
		fc = FCFREEZECLEAR
	}
	return c.sendRequest(fc, EncodeObjHeader(group, 0, QualAllObjects, 0, 0, 0), true)
}

func (c *Client) DelayMeasure() (map[string]any, error) {
	return c.sendRequest(FCDELAYMEASURE, nil, true)
}

func (c *Client) Restart(cold bool) (map[string]any, error) {
	fc := FCWARMRESTART
	if cold {
		fc = FCCOLDRESTART
	}
	return c.sendRequest(fc, nil, true)
}

func (c *Client) SendRawAPDU(hexStr string) (map[string]any, error) {
	raw, err := ParseHex(hexStr)
	if err != nil {
		return nil, err
	}
	if len(raw) < 2 {
		return nil, errors.New(core.Tr("原始 APDU 至少需要 2 字节 (AC + FC)", "Raw APDU requires at least 2 bytes (AC + FC)"))
	}
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	if err := c.sendAPDU(raw); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "sentHex": FormatHex(raw)}, nil
}

func (c *Client) pollLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			if c.pollDirty.Swap(false) {
				c.host.Emit("dnp3:polls", c.ListPolls())
			}
			c.mu.RLock()
			connected := c.conn != nil && c.state == "connected"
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
				iv := time.Duration(tk.IntervalMs) * time.Millisecond
				if iv < 200*time.Millisecond {
					iv = 5 * time.Second
				}
				if prev, ok := lastRun[tk.ID]; ok && now.Sub(prev) < iv {
					continue
				}
				lastRun[tk.ID] = now
				start := time.Now()
				var val string
				var err error
				var res map[string]any
				switch strings.ToLower(tk.Action) {
				case "integrity":
					res, err = c.ReadIntegrity()
					if err == nil {
						objs, _ := res["objects"].([]DecodedObject)
						val = fmt.Sprintf(core.Tr("%d 点, IIN=%s", "%d pts, IIN=%s"), len(objs), res["iinText"])
					}
				case "class1":
					res, err = c.ReadClass(1)
					if err == nil {
						objs, _ := res["objects"].([]DecodedObject)
						val = fmt.Sprintf(core.Tr("Class1 %d 条, IIN=%s", "Class1 %d items, IIN=%s"), len(objs), res["iinText"])
					}
				case "class2":
					res, err = c.ReadClass(2)
					if err == nil {
						objs, _ := res["objects"].([]DecodedObject)
						val = fmt.Sprintf(core.Tr("Class2 %d 条, IIN=%s", "Class2 %d items, IIN=%s"), len(objs), res["iinText"])
					}
				case "class3":
					res, err = c.ReadClass(3)
					if err == nil {
						objs, _ := res["objects"].([]DecodedObject)
						val = fmt.Sprintf(core.Tr("Class3 %d 条, IIN=%s", "Class3 %d items, IIN=%s"), len(objs), res["iinText"])
					}
				case "read_group":
					q := QualAllObjects
					if tk.Stop >= tk.Start && (tk.Start > 0 || tk.Stop > 0) {
						q = QualStartStop16
					}
					res, err = c.ReadGroup(tk.Group, tk.Variation, q, tk.Start, tk.Stop)
					if err == nil {
						objs, _ := res["objects"].([]DecodedObject)
						parts := make([]string, 0, len(objs))
						for _, o := range objs {
							parts = append(parts, fmt.Sprintf("[%d]=%s", o.Index, o.ValueText))
						}
						val = strings.Join(parts, ", ")
						if val == "" {
							val = fmt.Sprintf(core.Tr("0 对象, IIN=%s", "0 objects, IIN=%s"), res["iinText"])
						}
					}
				case "delay":
					res, err = c.DelayMeasure()
					if err == nil {
						objs, _ := res["objects"].([]DecodedObject)
						if len(objs) > 0 {
							val = objs[0].ValueText
						} else {
							val = fmt.Sprintf("IIN=%s", res["iinText"])
						}
					}
				case "link_status":
					res, err = c.LinkStatus()
					if err == nil {
						val = fmt.Sprintf("%v", res["name"])
					}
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
						c.polls[i].LastValue = val
					}
					break
				}
				c.pollMu.Unlock()
				c.pollDirty.Store(true)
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
			if c.stDirty.Swap(false) {
				c.emitStatus()
			}
			if c.ptDirty.Swap(false) {
				c.host.Emit("dnp3:client_points", c.ListPoints())
			}
			if c.evtDirty.Swap(false) {
				c.host.Emit("dnp3:client_events", c.ListEvents())
			}
		}
	}
}

func (c *Client) emitStatus() {
	c.host.Emit("dnp3:client_status", c.Status())
}

func (c *Client) logLink(dir core.Direction, peer string, f LinkFrame, raw []byte, isErr bool) {
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fmt.Sprintf("L:%02X", f.FC),
		Summary:   fmt.Sprintf("Link %s (%d→%d, %dB)", LinkFuncName(f.PRM, f.FC), f.Src, f.Dst, len(f.Data)),
		RawHex:    FormatHex(raw),
		Fields:    DescribeLinkFields(f, raw),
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

// Keep unused imports clean (binary used via helpers).
var _ = binary.LittleEndian
