package beckhoffads

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type adsRespEvent struct {
	hdr     AMSHeader
	payload []byte
	frame   []byte
	err     error
}

// ClientStatus reports connection health and counters to the UI.
type ClientStatus struct {
	State          string `json:"state"`
	Connected      bool   `json:"connected"`
	Peer           string `json:"peer"`
	LastError      string `json:"lastError"`
	AdsState       string `json:"adsState"`
	DeviceState    uint16 `json:"deviceState"`
	DeviceName     string `json:"deviceName"`
	DeviceVersion  string `json:"deviceVersion"`
	Requests       uint64 `json:"requests"`
	Responses      uint64 `json:"responses"`
	Notifications  uint64 `json:"notifications"`
	Errors         uint64 `json:"errors"`
	CachedHandles  int    `json:"cachedHandles"`
	ActiveSubCount int    `json:"activeSubCount"`
}

// ClientSub describes an active DeviceNotification subscription on the client.
type ClientSub struct {
	Handle      uint32 `json:"handle"`
	Mode        string `json:"mode"` // symbol | address
	Target      string `json:"target"`
	IndexGroup  uint32 `json:"indexGroup"`
	IndexGrpHex string `json:"indexGroupHex"`
	IndexOffset uint32 `json:"indexOffset"`
	Length      uint32 `json:"length"`
	DataType    string `json:"dataType"`
	TransMode   uint32 `json:"transMode"`
	TransName   string `json:"transName"`
	CycleMs     uint32 `json:"cycleMs"`
	MaxDelayMs  uint32 `json:"maxDelayMs"`
	LastValue   string `json:"lastValue"`
	LastHex     string `json:"lastHex"`
	UpdatedAt   string `json:"updatedAt"`
	PushCount   uint64 `json:"pushCount"`
}

// NotificationEvent stores one received sample for display in the UI.
type NotificationEvent struct {
	Time      string `json:"time"`
	Handle    uint32 `json:"handle"`
	Target    string `json:"target"`
	DataType  string `json:"dataType"`
	Value     string `json:"value"`
	RawHex    string `json:"rawHex"`
	Timestamp string `json:"timestamp"`
}

// PollTask defines a periodic read task (runtime fields align with web/src/utils/polls.js).
type PollTask struct {
	ID            string `json:"id"`
	Enabled       bool   `json:"enabled"`
	Mode          string `json:"mode"` // symbol | address
	Symbol        string `json:"symbol"`
	IndexGroup    uint32 `json:"indexGroup"`
	IndexOffset   uint32 `json:"indexOffset"`
	Length        uint32 `json:"length"`
	DataType      string `json:"dataType"`
	IntervalMs    int    `json:"intervalMs"`
	LastValue     string `json:"lastValue"`
	LastError     string `json:"lastError"`
	UpdatedAt     string `json:"updatedAt"`
	OkCount       uint64 `json:"okCount"`
	ErrCount      uint64 `json:"errCount"`
	LastLatencyMs int64  `json:"lastLatencyMs"`
}

// ClientSymbolInfo represents one symbol fetched via 0xF00C/0xF00B.
type ClientSymbolInfo struct {
	Name        string `json:"name"`
	DataType    string `json:"dataType"`
	IndexGroup  uint32 `json:"indexGroup"`
	IndexGrpHex string `json:"indexGroupHex"`
	IndexOffset uint32 `json:"indexOffset"`
	Size        uint32 `json:"size"`
	Comment     string `json:"comment"`
	ReadOnly    bool   `json:"readOnly"`
}

// Client implements a full-duplex Beckhoff ADS TCP client supporting concurrent
// DeviceNotification pushes (Cmd 8), idle disconnect detection, and auto-reconnect.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	targetNetID NetID
	sourceNetID NetID
	running     bool
	conn        net.Conn
	peer        string
	state       string
	lastError   string
	adsState    string
	deviceState uint16
	devName     string
	devVersion  string

	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup
	writeMu     sync.Mutex

	pendingMu   sync.Mutex
	pending     map[uint32]chan adsRespEvent
	nextInvoke  atomic.Uint32

	handleMu   sync.Mutex
	symHandles map[string]uint32

	subMu       sync.RWMutex
	subs        map[uint32]*ClientSub
	notifEvents []NotificationEvent

	pollMu      sync.Mutex
	polls       []PollTask
	pollLastRun map[string]time.Time

	requests  atomic.Uint64
	responses atomic.Uint64
	notifs    atomic.Uint64
	errors    atomic.Uint64
}

func NewClient(host core.Host) *Client {
	cfg := DefaultClientConfig()
	cfg.normalize()
	return &Client{
		host:        host,
		cfg:         cfg,
		targetNetID: MustParseNetID(cfg.TargetNetID, NetID{127, 0, 0, 1, 1, 1}),
		sourceNetID: MustParseNetID(cfg.SourceNetID, NetID{127, 0, 0, 1, 1, 2}),
		state:       core.ConnStateStopped,
		pending:     make(map[uint32]chan adsRespEvent),
		symHandles:  make(map[string]uint32),
		subs:        make(map[uint32]*ClientSub),
		notifEvents: make([]NotificationEvent, 0, 64),
		polls:       make([]PollTask, 0),
		pollLastRun: make(map[string]time.Time),
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("Beckhoff ADS 客户端已在运行中", "Beckhoff ADS client is already running"))
	}
	c.cfg = cfg
	c.targetNetID = MustParseNetID(cfg.TargetNetID, NetID{127, 0, 0, 1, 1, 1})
	c.sourceNetID = MustParseNetID(cfg.SourceNetID, NetID{127, 0, 0, 1, 1, 2})
	c.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", addr, fmt.Sprintf(core.Tr("连接 ADS 服务端失败: %v", "Failed to connect to ADS server: %v"), err), true)
		c.emitStatus()
		return err
	}

	peer := conn.RemoteAddr().String()
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.conn = conn
	c.peer = peer
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(3)
	go c.readLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	go c.pollLoop(stopCh)
	c.mu.Unlock()

	c.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("已连接 Beckhoff ADS 服务端 (Target=%s:%d, Source=%s:%d)", "Connected to Beckhoff ADS server (Target=%s:%d, Source=%s:%d)"), cfg.TargetNetID, cfg.TargetPort, cfg.SourceNetID, cfg.SourcePort), false)
	c.emitStatus()
	return nil
}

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
	c.failAllPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()

	c.handleMu.Lock()
	c.symHandles = make(map[string]uint32)
	c.handleMu.Unlock()

	c.subMu.Lock()
	c.subs = make(map[uint32]*ClientSub)
	c.subMu.Unlock()

	c.logSys("STOP", peer, core.Tr("Beckhoff ADS 客户端已停止", "Beckhoff ADS client stopped"), false)
	c.emitStatus()
	return nil
}

func (c *Client) Reconnect() error {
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
	}
	c.failAllPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	c.clearSessionCaches()
	c.emitStatus()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) clearSessionCaches() {
	c.handleMu.Lock()
	c.symHandles = make(map[string]uint32)
	c.handleMu.Unlock()
	c.subMu.Lock()
	c.subs = make(map[uint32]*ClientSub)
	c.subMu.Unlock()
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		frame, err := ReadAMSTCPFrame(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		hdr, payload, perr := ParseAMSTCPFrame(frame)
		if perr != nil {
			c.errors.Add(1)
			c.logFrame(core.DirRX, peer, "ERR", perr.Error(), frame, true)
			continue
		}
		if hdr.CommandID == CmdDeviceNotification {
			c.handleNotificationFrame(peer, frame, payload)
			continue
		}
		c.responses.Add(1)
		isErr := hdr.ErrorCode != ErrNoError
		if len(payload) >= 4 && hdr.StateFlags&FlagResponse != 0 {
			if binary.LittleEndian.Uint32(payload[0:4]) != ErrNoError {
				isErr = true
			}
		}
		summary := fmt.Sprintf("%s Res=%s(0x%04X)", CmdName(hdr.CommandID), ErrorCodeName(hdr.ErrorCode), hdr.ErrorCode)
		if hdr.StateFlags&FlagResponse != 0 && len(payload) >= 4 {
			rc := binary.LittleEndian.Uint32(payload[0:4])
			summary = fmt.Sprintf("%s Result=%s(0x%04X)", CmdName(hdr.CommandID), ErrorCodeName(rc), rc)
		}
		c.logFrame(core.DirRX, peer, cmdFC(hdr.CommandID, hdr.StateFlags&FlagResponse != 0), summary, frame, isErr)

		c.pendingMu.Lock()
		ch, ok := c.pending[hdr.InvokeID]
		if ok {
			delete(c.pending, hdr.InvokeID)
		}
		c.pendingMu.Unlock()
		if ok {
			ch <- adsRespEvent{hdr: hdr, payload: payload, frame: frame}
		}
	}
}

func (c *Client) handleNotificationFrame(peer string, frame, payload []byte) {
	stamps, err := DecodeDeviceNotification(payload)
	if err != nil {
		c.errors.Add(1)
		c.logFrame(core.DirRX, peer, "DEVNOTE", err.Error(), frame, true)
		return
	}
	sampleCount := 0
	for _, st := range stamps {
		sampleCount += len(st.Samples)
	}
	c.notifs.Add(uint64(sampleCount))
	c.logFrame(core.DirRX, peer, "DEVNOTE", fmt.Sprintf("DeviceNotification (%d samples)", sampleCount), frame, false)

	nowStr := time.Now().Format("15:04:05.000")
	events := make([]NotificationEvent, 0, sampleCount)
	c.subMu.Lock()
	for _, st := range stamps {
		tsStr := FileTimeToTime(st.Timestamp).Format("15:04:05.000")
		for _, sm := range st.Samples {
			sub := c.subs[sm.Handle]
			target := fmt.Sprintf("H=0x%08X", sm.Handle)
			dt := "HEX"
			if sub != nil {
				target = sub.Target
				dt = sub.DataType
				sub.LastValue = DecodeTypedValue(dt, sm.Data)
				sub.LastHex = core.FormatHexBytes(sm.Data)
				sub.UpdatedAt = nowStr
				sub.PushCount++
			}
			val := DecodeTypedValue(dt, sm.Data)
			ev := NotificationEvent{
				Time:      nowStr,
				Handle:    sm.Handle,
				Target:    target,
				DataType:  dt,
				Value:     val,
				RawHex:    core.FormatHexBytes(sm.Data),
				Timestamp: tsStr,
			}
			events = append(events, ev)
			c.notifEvents = append(c.notifEvents, ev)
		}
	}
	if len(c.notifEvents) > 100 {
		c.notifEvents = append([]NotificationEvent(nil), c.notifEvents[len(c.notifEvents)-100:]...)
	}
	c.subMu.Unlock()

	if c.host != nil {
		c.host.Emit("beckhoff-ads:client_notification", map[string]any{
			"events":        events,
			"subscriptions": c.listSubs(),
			"notifications": c.notifs.Load(),
		})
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
	autoRec := c.cfg.AutoReconnect
	c.conn = nil
	c.lastError = err.Error()
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.failAllPending(err)
	c.clearSessionCaches()
	c.logSys("DISCONNECT", peer, fmt.Sprintf(core.Tr("连接已断开: %v", "Connection lost: %v"), err), true)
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
				t := time.NewTimer(interval)
				select {
				case <-stopCh:
					t.Stop()
					return
				case manual = <-rch:
					t.Stop()
				case <-t.C:
				}
			}
			first = false

			c.mu.RLock()
			running = c.running
			connected = c.conn != nil
			autoRec := c.cfg.AutoReconnect
			cfg = c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec && !manual {
				break
			}
			manual = false

			addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if c.cfg.AutoReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("ERROR", addr, fmt.Sprintf(core.Tr("重连失败: %v", "Reconnect failed: %v"), err), true)
				c.emitStatus()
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
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, peer, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("已成功重新连接至 %s", "Successfully reconnected to %s"), peer), false)
			c.emitStatus()
			break
		}
	}
}

func (c *Client) failAllPending(err error) {
	c.pendingMu.Lock()
	for id, ch := range c.pending {
		ch <- adsRespEvent{err: err}
		delete(c.pending, id)
	}
	c.pendingMu.Unlock()
}

func (c *Client) roundTrip(cmdID uint16, payload []byte, summary string) (AMSHeader, []byte, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	cfg := c.cfg
	tgtNet := c.targetNetID
	srcNet := c.sourceNetID
	stopCh := c.stopCh
	c.mu.RUnlock()
	if conn == nil {
		return AMSHeader{}, nil, errors.New(core.Tr("客户端未连接", "Client is not connected"))
	}
	invokeID := c.nextInvoke.Add(1)
	if invokeID == 0 {
		invokeID = c.nextInvoke.Add(1)
	}
	hdr := AMSHeader{
		TargetNetID: tgtNet,
		TargetPort:  cfg.TargetPort,
		SourceNetID: srcNet,
		SourcePort:  cfg.SourcePort,
		CommandID:   cmdID,
		StateFlags:  StateFlagsRequest,
		ErrorCode:   0,
		InvokeID:    invokeID,
	}
	frame := EncodeAMSTCPFrame(hdr, payload)
	ch := make(chan adsRespEvent, 1)
	c.pendingMu.Lock()
	c.pending[invokeID] = ch
	c.pendingMu.Unlock()

	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(frame)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		c.pendingMu.Lock()
		delete(c.pending, invokeID)
		c.pendingMu.Unlock()
		c.errors.Add(1)
		c.markDisconnected(conn, err)
		return AMSHeader{}, nil, err
	}
	c.requests.Add(1)
	c.logFrame(core.DirTX, peer, cmdFC(cmdID, false), summary, frame, false)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		if ev.err != nil {
			c.errors.Add(1)
			return AMSHeader{}, nil, ev.err
		}
		if ev.hdr.ErrorCode != ErrNoError {
			c.errors.Add(1)
			return ev.hdr, ev.payload, fmt.Errorf("AMS error 0x%04X (%s)", ev.hdr.ErrorCode, ErrorCodeName(ev.hdr.ErrorCode))
		}
		return ev.hdr, ev.payload, nil
	case <-timer.C:
		c.pendingMu.Lock()
		delete(c.pending, invokeID)
		c.pendingMu.Unlock()
		c.errors.Add(1)
		return AMSHeader{}, nil, fmt.Errorf(core.Tr("ADS 请求超时 (%s, Invoke=%d)", "ADS request timed out (%s, Invoke=%d)"), CmdName(cmdID), invokeID)
	case <-stopCh:
		c.pendingMu.Lock()
		delete(c.pending, invokeID)
		c.pendingMu.Unlock()
		return AMSHeader{}, nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) ReadDeviceInfo() (DeviceInfo, error) {
	_, payload, err := c.roundTrip(CmdReadDeviceInfo, nil, "ReadDeviceInfo")
	if err != nil {
		return DeviceInfo{}, err
	}
	info, err := DecodeReadDeviceInfoResp(payload)
	if err != nil {
		return DeviceInfo{}, err
	}
	if info.Result != ErrNoError {
		c.errors.Add(1)
		return info, fmt.Errorf("ADS error 0x%04X (%s)", info.Result, ErrorCodeName(info.Result))
	}
	c.mu.Lock()
	c.devName = info.DeviceName
	c.devVersion = fmt.Sprintf("%d.%d.%d", info.MajorVersion, info.MinorVersion, info.Build)
	c.mu.Unlock()
	c.emitStatus()
	return info, nil
}

func (c *Client) ReadState() (map[string]any, error) {
	_, payload, err := c.roundTrip(CmdReadState, nil, "ReadState")
	if err != nil {
		return nil, err
	}
	res, adsSt, devSt, err := DecodeReadStateResp(payload)
	if err != nil {
		return nil, err
	}
	if res != ErrNoError {
		c.errors.Add(1)
		return nil, fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	stName := StateName(adsSt)
	c.mu.Lock()
	c.adsState = stName
	c.deviceState = devSt
	c.mu.Unlock()
	c.emitStatus()
	return map[string]any{
		"result":      res,
		"adsState":    adsSt,
		"stateName":   stName,
		"deviceState": devSt,
	}, nil
}

func (c *Client) WriteControl(stateStr string, devState uint16) (map[string]any, error) {
	st, err := ParseADSState(stateStr)
	if err != nil {
		return nil, err
	}
	req := EncodeWriteControlReq(st, devState, nil)
	_, payload, err := c.roundTrip(CmdWriteControl, req, fmt.Sprintf("WriteControl %s(%d) Dev=%d", StateName(st), st, devState))
	if err != nil {
		return nil, err
	}
	res, err := DecodeResultResp(payload)
	if err != nil {
		return nil, err
	}
	if res != ErrNoError {
		c.errors.Add(1)
		return nil, fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	c.mu.Lock()
	c.adsState = StateName(st)
	c.deviceState = devState
	c.mu.Unlock()
	c.emitStatus()
	return map[string]any{"result": res, "adsState": st, "stateName": StateName(st), "deviceState": devState}, nil
}

func (c *Client) ReadAddress(ig, ioff, length uint32, dataType string) (map[string]any, error) {
	if length == 0 {
		length = DataTypeSize(dataType)
	}
	req := EncodeReadReq(ig, ioff, length)
	_, payload, err := c.roundTrip(CmdRead, req, fmt.Sprintf("Read 0x%04X:%d Len=%d", ig, ioff, length))
	if err != nil {
		return nil, err
	}
	res, data, err := DecodeDataResp(payload)
	if err != nil {
		return nil, err
	}
	if res != ErrNoError {
		c.errors.Add(1)
		return nil, fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	dt := NormalizeDataType(dataType)
	return map[string]any{
		"indexGroup":    ig,
		"indexGroupHex": fmt.Sprintf("0x%04X", ig),
		"indexOffset":   ioff,
		"length":        len(data),
		"dataType":      dt,
		"value":         DecodeTypedValue(dt, data),
		"rawHex":        core.FormatHexBytes(data),
	}, nil
}

func (c *Client) WriteAddress(ig, ioff uint32, dataType, value string, size uint32) (map[string]any, error) {
	raw, err := EncodeTypedValue(dataType, value, size)
	if err != nil {
		return nil, err
	}
	req := EncodeWriteReq(ig, ioff, raw)
	_, payload, err := c.roundTrip(CmdWrite, req, fmt.Sprintf("Write 0x%04X:%d Len=%d", ig, ioff, len(raw)))
	if err != nil {
		return nil, err
	}
	res, err := DecodeResultResp(payload)
	if err != nil {
		return nil, err
	}
	if res != ErrNoError {
		c.errors.Add(1)
		return nil, fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	return map[string]any{
		"result":        res,
		"indexGroupHex": fmt.Sprintf("0x%04X", ig),
		"indexOffset":   ioff,
		"writtenBytes":  len(raw),
		"rawHex":        core.FormatHexBytes(raw),
	}, nil
}

func (c *Client) GetSymbolHandle(name string) (uint32, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, errors.New(core.Tr("符号名不能为空", "Symbol name cannot be empty"))
	}
	key := strings.ToLower(name)
	c.handleMu.Lock()
	if h, ok := c.symHandles[key]; ok {
		c.handleMu.Unlock()
		return h, nil
	}
	c.handleMu.Unlock()

	req := EncodeReadWriteReq(GrpSymHndByName, 0, 4, []byte(name))
	_, payload, err := c.roundTrip(CmdReadWrite, req, fmt.Sprintf("GetSymHandle %q", name))
	if err != nil {
		return 0, err
	}
	res, data, err := DecodeDataResp(payload)
	if err != nil {
		return 0, err
	}
	if res != ErrNoError {
		c.errors.Add(1)
		return 0, fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	if len(data) < 4 {
		return 0, errors.New(core.Tr("符号句柄响应长度不足 4 字节", "Symbol handle response shorter than 4 bytes"))
	}
	h := binary.LittleEndian.Uint32(data[0:4])
	c.handleMu.Lock()
	c.symHandles[key] = h
	c.handleMu.Unlock()
	c.emitStatus()
	return h, nil
}

func (c *Client) ReleaseSymbolHandle(name string, handle uint32) error {
	if handle == 0 && name != "" {
		c.handleMu.Lock()
		handle = c.symHandles[strings.ToLower(strings.TrimSpace(name))]
		c.handleMu.Unlock()
	}
	if handle == 0 {
		return errors.New(core.Tr("无效的符号句柄", "Invalid symbol handle"))
	}
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], handle)
	req := EncodeWriteReq(GrpSymReleaseHnd, 0, buf[:])
	_, payload, err := c.roundTrip(CmdWrite, req, fmt.Sprintf("ReleaseSymHandle 0x%08X", handle))
	if err != nil {
		return err
	}
	res, err := DecodeResultResp(payload)
	if err != nil {
		return err
	}
	if res != ErrNoError {
		return fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	c.handleMu.Lock()
	for k, v := range c.symHandles {
		if v == handle {
			delete(c.symHandles, k)
		}
	}
	c.handleMu.Unlock()
	c.emitStatus()
	return nil
}

func (c *Client) ReadSymbol(name, dataType string, size uint32) (map[string]any, error) {
	h, err := c.GetSymbolHandle(name)
	if err != nil {
		return nil, err
	}
	if size == 0 {
		size = DataTypeSize(dataType)
	}
	req := EncodeReadReq(GrpSymValByHnd, h, size)
	_, payload, err := c.roundTrip(CmdRead, req, fmt.Sprintf("ReadSymbol %q (H=0x%08X Len=%d)", name, h, size))
	if err != nil {
		return nil, err
	}
	res, data, err := DecodeDataResp(payload)
	if err != nil {
		return nil, err
	}
	if res != ErrNoError {
		if res == ErrDeviceSymbolVerInvalid || res == ErrDeviceInvalidOffset {
			c.handleMu.Lock()
			delete(c.symHandles, strings.ToLower(strings.TrimSpace(name)))
			c.handleMu.Unlock()
		}
		return nil, fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	dt := NormalizeDataType(dataType)
	return map[string]any{
		"symbol":   name,
		"handle":   h,
		"dataType": dt,
		"value":    DecodeTypedValue(dt, data),
		"rawHex":   core.FormatHexBytes(data),
		"length":   len(data),
	}, nil
}

func (c *Client) WriteSymbol(name, dataType, value string, size uint32) (map[string]any, error) {
	h, err := c.GetSymbolHandle(name)
	if err != nil {
		return nil, err
	}
	raw, err := EncodeTypedValue(dataType, value, size)
	if err != nil {
		return nil, err
	}
	req := EncodeReadWriteReq(GrpSymValByHnd, h, 0, raw)
	_, payload, err := c.roundTrip(CmdReadWrite, req, fmt.Sprintf("WriteSymbol %q (H=0x%08X Len=%d)", name, h, len(raw)))
	if err != nil {
		return nil, err
	}
	res, _, err := DecodeDataResp(payload)
	if err != nil {
		return nil, err
	}
	if res != ErrNoError {
		return nil, fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	return map[string]any{
		"symbol":       name,
		"handle":       h,
		"writtenBytes": len(raw),
		"rawHex":       core.FormatHexBytes(raw),
	}, nil
}

func (c *Client) ListSymbols() ([]ClientSymbolInfo, error) {
	_, infoPayload, err := c.roundTrip(CmdRead, EncodeReadReq(GrpSymUploadInfo, 0, 8), "SymUploadInfo (0xF00C)")
	if err != nil {
		return nil, err
	}
	res, infoBytes, err := DecodeDataResp(infoPayload)
	if err != nil {
		return nil, err
	}
	if res != ErrNoError || len(infoBytes) < 8 {
		return nil, fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	nSym := binary.LittleEndian.Uint32(infoBytes[0:4])
	nSize := binary.LittleEndian.Uint32(infoBytes[4:8])
	if nSize == 0 || nSym == 0 {
		return []ClientSymbolInfo{}, nil
	}
	_, symPayload, err := c.roundTrip(CmdRead, EncodeReadReq(GrpSymUpload, 0, nSize), fmt.Sprintf("SymUpload (0xF00B, %d syms)", nSym))
	if err != nil {
		return nil, err
	}
	res, blob, err := DecodeDataResp(symPayload)
	if err != nil {
		return nil, err
	}
	if res != ErrNoError {
		return nil, fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	out := make([]ClientSymbolInfo, 0, min(int(nSym), 256))
	off := 0
	for i := uint32(0); i < nSym && off+30 <= len(blob); i++ {
		entryLen := int(binary.LittleEndian.Uint32(blob[off : off+4]))
		if entryLen < 30 || off+entryLen > len(blob) {
			break
		}
		ig := binary.LittleEndian.Uint32(blob[off+4 : off+8])
		ioff := binary.LittleEndian.Uint32(blob[off+8 : off+12])
		sz := binary.LittleEndian.Uint32(blob[off+12 : off+16])
		flags := binary.LittleEndian.Uint32(blob[off+20 : off+24])
		nameLen := int(binary.LittleEndian.Uint16(blob[off+24 : off+26]))
		typeLen := int(binary.LittleEndian.Uint16(blob[off+26 : off+28]))
		cmtLen := int(binary.LittleEndian.Uint16(blob[off+28 : off+30]))
		pos := off + 30
		if pos+nameLen > off+entryLen {
			break
		}
		name := string(blob[pos : pos+nameLen])
		pos += nameLen + 1
		var tname, cmt string
		if pos+typeLen <= off+entryLen {
			tname = string(blob[pos : pos+typeLen])
			pos += typeLen + 1
		}
		if pos+cmtLen <= off+entryLen {
			cmt = string(blob[pos : pos+cmtLen])
		}
		out = append(out, ClientSymbolInfo{
			Name:        name,
			DataType:    tname,
			IndexGroup:  ig,
			IndexGrpHex: fmt.Sprintf("0x%04X", ig),
			IndexOffset: ioff,
			Size:        sz,
			Comment:     cmt,
			ReadOnly:    flags&SymFlagReadOnly != 0,
		})
		off += entryLen
	}
	return out, nil
}

// SumUpReadItem describes one item in a batch SumUp Read (0xF080) request.
type SumUpReadItem struct {
	IndexGroup  uint32 `json:"indexGroup"`
	IndexOffset uint32 `json:"indexOffset"`
	Length      uint32 `json:"length"`
	DataType    string `json:"dataType"`
}

func (c *Client) SumUpRead(items []SumUpReadItem) ([]map[string]any, error) {
	if len(items) == 0 {
		return nil, errors.New(core.Tr("SumUp 列表不能为空", "SumUp item list cannot be empty"))
	}
	var wbuf bytes.Buffer
	for _, it := range items {
		ln := it.Length
		if ln == 0 {
			ln = DataTypeSize(it.DataType)
		}
		var b [12]byte
		binary.LittleEndian.PutUint32(b[0:4], it.IndexGroup)
		binary.LittleEndian.PutUint32(b[4:8], it.IndexOffset)
		binary.LittleEndian.PutUint32(b[8:12], ln)
		wbuf.Write(b[:])
	}
	totalRead := uint32(len(items) * 4)
	for _, it := range items {
		ln := it.Length
		if ln == 0 {
			ln = DataTypeSize(it.DataType)
		}
		totalRead += ln
	}
	req := EncodeReadWriteReq(GrpSumUpRead, uint32(len(items)), totalRead, wbuf.Bytes())
	_, payload, err := c.roundTrip(CmdReadWrite, req, fmt.Sprintf("SumUpRead (0xF080, count=%d)", len(items)))
	if err != nil {
		return nil, err
	}
	res, data, err := DecodeDataResp(payload)
	if err != nil {
		return nil, err
	}
	if res != ErrNoError {
		return nil, fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	if len(data) < len(items)*4 {
		return nil, errors.New(core.Tr("SumUpRead 响应过短", "SumUpRead response too short"))
	}
	dataOff := len(items) * 4
	out := make([]map[string]any, 0, len(items))
	for i, it := range items {
		ln := it.Length
		if ln == 0 {
			ln = DataTypeSize(it.DataType)
		}
		code := binary.LittleEndian.Uint32(data[i*4 : i*4+4])
		var slice []byte
		if dataOff+int(ln) <= len(data) {
			slice = data[dataOff : dataOff+int(ln)]
			dataOff += int(ln)
		}
		dt := NormalizeDataType(it.DataType)
		out = append(out, map[string]any{
			"indexGroupHex": fmt.Sprintf("0x%04X", it.IndexGroup),
			"indexOffset":   it.IndexOffset,
			"result":        code,
			"resultName":    ErrorCodeName(code),
			"value":         DecodeTypedValue(dt, slice),
			"rawHex":        core.FormatHexBytes(slice),
		})
	}
	return out, nil
}

type AddNotificationParams struct {
	Mode        string `json:"mode"` // symbol | address
	Symbol      string `json:"symbol"`
	IndexGroup  uint32 `json:"indexGroup"`
	IndexOffset uint32 `json:"indexOffset"`
	Length      uint32 `json:"length"`
	DataType    string `json:"dataType"`
	TransMode   uint32 `json:"transMode"`
	MaxDelayMs  uint32 `json:"maxDelayMs"`
	CycleMs     uint32 `json:"cycleMs"`
}

func (c *Client) AddNotification(p AddNotificationParams) (*ClientSub, error) {
	ig := p.IndexGroup
	ioff := p.IndexOffset
	dt := NormalizeDataType(p.DataType)
	ln := p.Length
	if ln == 0 {
		ln = DataTypeSize(dt)
	}
	target := fmt.Sprintf("0x%04X:%d", ig, ioff)
	mode := strings.ToLower(strings.TrimSpace(p.Mode))
	if mode == "symbol" || (p.Symbol != "" && ig == 0) {
		mode = "symbol"
		h, err := c.GetSymbolHandle(p.Symbol)
		if err != nil {
			return nil, err
		}
		ig = GrpSymValByHnd
		ioff = h
		target = strings.TrimSpace(p.Symbol)
	} else {
		mode = "address"
	}
	tm := p.TransMode
	if tm == 0 {
		tm = TransServerOnCha
	}
	cycleMs := p.CycleMs
	if cycleMs == 0 {
		cycleMs = 500
	}
	req := EncodeAddNotificationReq(ig, ioff, ln, tm, p.MaxDelayMs*10000, cycleMs*10000)
	_, payload, err := c.roundTrip(CmdAddDeviceNotification, req, fmt.Sprintf("AddNotification %s (%s, %dms)", target, TransModeName(tm), cycleMs))
	if err != nil {
		return nil, err
	}
	res, hdl, err := DecodeAddNotificationResp(payload)
	if err != nil {
		return nil, err
	}
	if res != ErrNoError {
		c.errors.Add(1)
		return nil, fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	sub := &ClientSub{
		Handle:      hdl,
		Mode:        mode,
		Target:      target,
		IndexGroup:  ig,
		IndexGrpHex: fmt.Sprintf("0x%04X", ig),
		IndexOffset: ioff,
		Length:      ln,
		DataType:    dt,
		TransMode:   tm,
		TransName:   TransModeName(tm),
		CycleMs:     cycleMs,
		MaxDelayMs:  p.MaxDelayMs,
	}
	c.subMu.Lock()
	c.subs[hdl] = sub
	c.subMu.Unlock()
	c.emitStatus()
	return sub, nil
}

func (c *Client) DeleteNotification(handle uint32) error {
	req := EncodeDelNotificationReq(handle)
	_, payload, err := c.roundTrip(CmdDelDeviceNotification, req, fmt.Sprintf("DeleteNotification H=0x%08X", handle))
	if err != nil {
		return err
	}
	res, err := DecodeResultResp(payload)
	if err != nil {
		return err
	}
	if res != ErrNoError {
		return fmt.Errorf("ADS error 0x%04X (%s)", res, ErrorCodeName(res))
	}
	c.subMu.Lock()
	delete(c.subs, handle)
	c.subMu.Unlock()
	c.emitStatus()
	return nil
}

func (c *Client) ClearNotifications() {
	c.subMu.Lock()
	c.notifEvents = make([]NotificationEvent, 0, 64)
	c.subMu.Unlock()
}

func (c *Client) SendRawHex(hexStr string) error {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("HEX 报文不能为空", "HEX frame cannot be empty"))
	}
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("客户端未连接", "Client is not connected"))
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err = conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	c.requests.Add(1)
	c.logFrame(core.DirTX, peer, "RAW", fmt.Sprintf(core.Tr("发送原始 AMS/TCP 帧 (%d B)", "Sent raw AMS/TCP frame (%d B)"), len(raw)), raw, false)
	return nil
}

func (c *Client) SetPolls(list []PollTask) []PollTask {
	out := make([]PollTask, 0, len(list))
	for i, p := range list {
		if strings.TrimSpace(p.ID) == "" {
			p.ID = fmt.Sprintf("poll-%d", i+1)
		}
		if p.Mode != "address" {
			p.Mode = "symbol"
		}
		p.DataType = NormalizeDataType(p.DataType)
		if p.Length == 0 {
			p.Length = DataTypeSize(p.DataType)
		}
		if p.IntervalMs < 200 {
			p.IntervalMs = 1000
		} else if p.IntervalMs > 60000 {
			p.IntervalMs = 60000
		}
		out = append(out, p)
	}
	c.pollMu.Lock()
	c.polls = out
	c.pollMu.Unlock()
	return c.ListPolls()
}

func (c *Client) ListPolls() []PollTask {
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	return out
}

func (c *Client) pollLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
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
			c.pollMu.Lock()
			tasks := make([]PollTask, len(c.polls))
			copy(tasks, c.polls)
			c.pollMu.Unlock()

			dirty := false
			for _, task := range tasks {
				if !task.Enabled {
					continue
				}
				interval := time.Duration(task.IntervalMs) * time.Millisecond
				if interval < 200*time.Millisecond {
					interval = 200 * time.Millisecond
				}
				c.pollMu.Lock()
				last := c.pollLastRun[task.ID]
				if !last.IsZero() && now.Sub(last) < interval {
					c.pollMu.Unlock()
					continue
				}
				c.pollLastRun[task.ID] = now
				c.pollMu.Unlock()

				start := time.Now()
				var res map[string]any
				var err error
				if task.Mode == "symbol" {
					res, err = c.ReadSymbol(task.Symbol, task.DataType, task.Length)
				} else {
					res, err = c.ReadAddress(task.IndexGroup, task.IndexOffset, task.Length, task.DataType)
				}
				latency := time.Since(start).Milliseconds()

				c.pollMu.Lock()
				for i := range c.polls {
					if c.polls[i].ID != task.ID {
						continue
					}
					c.polls[i].UpdatedAt = time.Now().Format("15:04:05")
					c.polls[i].LastLatencyMs = latency
					if err != nil {
						c.polls[i].LastError = err.Error()
						c.polls[i].ErrCount++
					} else {
						c.polls[i].LastError = ""
						c.polls[i].OkCount++
						if v, ok := res["value"].(string); ok {
							c.polls[i].LastValue = v
						}
					}
					dirty = true
					break
				}
				c.pollMu.Unlock()
			}
			if dirty && c.host != nil {
				c.host.Emit("beckhoff-ads:polls", c.ListPolls())
			}
		}
	}
}

func (c *Client) listSubs() []ClientSub {
	c.subMu.RLock()
	out := make([]ClientSub, 0, len(c.subs))
	for _, s := range c.subs {
		out = append(out, *s)
	}
	c.subMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Handle < out[j].Handle })
	return out
}

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	st := ClientStatus{
		State:         c.state,
		Connected:     c.conn != nil,
		Peer:          c.peer,
		LastError:     c.lastError,
		AdsState:      c.adsState,
		DeviceState:   c.deviceState,
		DeviceName:    c.devName,
		DeviceVersion: c.devVersion,
		Requests:      c.requests.Load(),
		Responses:     c.responses.Load(),
		Notifications: c.notifs.Load(),
		Errors:        c.errors.Load(),
	}
	c.mu.RUnlock()
	c.handleMu.Lock()
	st.CachedHandles = len(c.symHandles)
	c.handleMu.Unlock()
	c.subMu.RLock()
	st.ActiveSubCount = len(c.subs)
	c.subMu.RUnlock()
	return st
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	c.handleMu.Lock()
	handles := make([]map[string]any, 0, len(c.symHandles))
	for name, h := range c.symHandles {
		handles = append(handles, map[string]any{"symbol": name, "handle": h, "handleHex": fmt.Sprintf("0x%08X", h)})
	}
	c.handleMu.Unlock()
	sort.Slice(handles, func(i, j int) bool { return handles[i]["symbol"].(string) < handles[j]["symbol"].(string) })

	c.subMu.RLock()
	events := make([]NotificationEvent, len(c.notifEvents))
	copy(events, c.notifEvents)
	c.subMu.RUnlock()

	return map[string]any{
		"config":             cfg,
		"status":             c.Status(),
		"handles":            handles,
		"subscriptions":      c.listSubs(),
		"notificationEvents": events,
		"polls":              c.ListPolls(),
	}
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("beckhoff-ads:client_status", c.Status())
	}
}

func (c *Client) logSys(fc, peer, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, frame []byte, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    core.FormatHexBytes(frame),
		Fields:    DescribeFrameFields(frame),
		IsError:   isErr,
	})
}
