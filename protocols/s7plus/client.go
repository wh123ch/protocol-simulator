package s7plus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// PollTask defines a periodic symbolic GetMultiVariables read task.
type PollTask struct {
	ID            string `json:"id"`
	Enabled       bool   `json:"enabled"`
	Name          string `json:"name"`
	Area          string `json:"area"`
	DBNumber      int    `json:"dbNumber"`
	LID           uint32 `json:"lid"`
	IntervalMs    int    `json:"intervalMs"`
	LastValue     string `json:"lastValue"`
	LastError     string `json:"lastError"`
	UpdatedAt     string `json:"updatedAt"`
	OKCount       uint64 `json:"okCount"`
	ErrCount      uint64 `json:"errCount"`
	LastLatencyMs int64  `json:"lastLatencyMs"`
}

// ClientStatus reports live S7commPlus client connection & counters.
type ClientStatus struct {
	State          string `json:"state"`
	Connected      bool   `json:"connected"`
	Peer           string `json:"peer"`
	LastError      string `json:"lastError"`
	SessionID      uint32 `json:"sessionId"`
	SessionIDHex   string `json:"sessionIdHex"`
	PDUType        string `json:"pduType"`
	ActiveSubs     int    `json:"activeSubs"`
	ExploredCount  int    `json:"exploredCount"`
	Requests       uint64 `json:"requests"`
	Responses      uint64 `json:"responses"`
	Notifications  uint64 `json:"notifications"`
	Errors         uint64 `json:"errors"`
}

// ClientSubscription tracks a client-side subscription object.
type ClientSubscription struct {
	ID           uint32   `json:"id"`
	IDHex        string   `json:"idHex"`
	Name         string   `json:"name"`
	UpdateRateMs uint32   `json:"updateRateMs"`
	Tags         []string `json:"tags"`
	CreatedAt    string   `json:"createdAt"`
	PushCount    uint64   `json:"pushCount"`
}

// NotifEvent stores a received 0x33 Notification event.
type NotifEvent struct {
	Time        string             `json:"time"`
	SubscrObjID string             `json:"subscrObjId"`
	CreditTick  byte               `json:"creditTick"`
	SeqNum      uint32             `json:"seqNum"`
	Items       []NotificationItem `json:"items"`
}

// VarRequest identifies a symbolic variable for batch read/write.
type VarRequest struct {
	Name     string `json:"name"`
	Area     string `json:"area"`
	DBNumber int    `json:"dbNumber"`
	LID      uint32 `json:"lid"`
	DataType string `json:"dataType,omitempty"`
	Value    string `json:"value,omitempty"`
}

// VarResult holds one decoded variable result from GetMultiVariables.
type VarResult struct {
	Index    int    `json:"index"`
	Name     string `json:"name"`
	Area     string `json:"area"`
	DBNumber int    `json:"dbNumber"`
	LID      uint32 `json:"lid"`
	DataType string `json:"dataType"`
	Value    string `json:"value"`
	ErrCode  int16  `json:"errCode"`
	Error    string `json:"error,omitempty"`
}

// Client connects to an S7-1200/1500 S7commPlus (0x72) server over TCP 102.
// Dedicated readLoop handles both idle disconnect detection and unsolicited 0x33 Notifications.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	peer        string
	state       string
	lastError   string
	srcRef      uint16
	dstRef      uint16
	sessionID   uint32
	subContID   uint32
	reasmBuf    []byte
	explored    []ExploredTag
	tagCache    map[string]ExploredTag
	subs        map[uint32]*ClientSubscription
	notifEvents []NotifEvent
	polls       []PollTask
	pollStop    chan struct{}
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup

	ioMu      sync.Mutex
	respMu    sync.Mutex
	pending   map[uint16]chan respEvent
	seq       atomic.Uint32
	kaSeq     atomic.Uint32
	requests  atomic.Uint64
	responses atomic.Uint64
	notifs    atomic.Uint64
	errs      atomic.Uint64
}

type respEvent struct {
	frame Frame
	tpkt  []byte
	err   error
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:     host,
		cfg:      DefaultClientConfig(),
		state:    core.ConnStateStopped,
		srcRef:   0x0112,
		tagCache: make(map[string]ExploredTag),
		subs:     make(map[uint32]*ClientSubscription),
		pending:  make(map[uint16]chan respEvent),
		polls:    []PollTask{},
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

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:         c.state,
		Connected:     c.conn != nil,
		Peer:          c.peer,
		LastError:     c.lastError,
		SessionID:     c.sessionID,
		SessionIDHex:  fmt.Sprintf("0x%08X", c.sessionID),
		PDUType:       c.cfg.ProtocolVersion,
		ActiveSubs:    len(c.subs),
		ExploredCount: len(c.explored),
		Requests:      c.requests.Load(),
		Responses:     c.responses.Load(),
		Notifications: c.notifs.Load(),
		Errors:        c.errs.Load(),
	}
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("s7-plus:client_status", c.Status())
	}
}

func (c *Client) ListExplored() []ExploredTag {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ExploredTag, len(c.explored))
	copy(out, c.explored)
	return out
}

func (c *Client) ListSubs() []ClientSubscription {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ClientSubscription, 0, len(c.subs))
	for _, s := range c.subs {
		cp := *s
		cp.Tags = append([]string(nil), s.Tags...)
		out = append(out, cp)
	}
	return out
}

func (c *Client) ListNotifs() []NotifEvent {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]NotifEvent, len(c.notifEvents))
	copy(out, c.notifEvents)
	return out
}

func (c *Client) ClearNotifs() {
	c.mu.Lock()
	c.notifEvents = nil
	c.mu.Unlock()
}

func (c *Client) ListPolls() []PollTask {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	return out
}

func (c *Client) dataPDUType() byte {
	c.mu.RLock()
	ver := c.cfg.ProtocolVersion
	c.mu.RUnlock()
	if ver == "V1" {
		return PDUTypeConnect
	}
	return PDUTypeData
}

func (c *Client) nextSeq() uint16 {
	v := c.seq.Add(1)
	if uint16(v) == 0 {
		v = c.seq.Add(1)
	}
	return uint16(v)
}

func (c *Client) dialAndHandshake() (net.Conn, uint32, uint32, error) {
	c.mu.RLock()
	cfg := c.cfg
	srcRef := c.srcRef
	c.mu.RUnlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		return nil, 0, 0, fmt.Errorf(core.Tr("TCP 连接 %s 失败: %w", "TCP dial %s failed: %w"), addr, err)
	}
	peer := conn.RemoteAddr().String()
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond

	// Step 1: TPKT + COTP CR -> CC
	srcTSAP := ParseTSAPInput(cfg.SrcTSAP, DefaultSrcTSAPBytes)
	dstTSAP := ParseTSAPInput(cfg.DstTSAP, []byte(DefaultDstTSAPHMI))
	crTPDU := EncodeCOTPCR(srcRef, srcTSAP, dstTSAP, byte(cfg.TPDUSizeExp))
	crFrame := BuildTPKT(crTPDU)
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(crFrame); err != nil {
		_ = conn.Close()
		return nil, 0, 0, err
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        "COTP CR",
		Summary:   fmt.Sprintf(core.Tr("发送 COTP CR (SrcTSAP=%s DstTSAP=%s)", "Sent COTP CR (SrcTSAP=%s DstTSAP=%s)"), FormatTSAP(srcTSAP), FormatTSAP(dstTSAP)),
		RawHex:    core.FormatHexBytes(crFrame),
		Fields:    DescribeCOTPFields(crFrame, COTPPacket{Type: COTPCR, SrcRef: srcRef, SrcTSAP: srcTSAP, DstTSAP: dstTSAP, TPDUSize: byte(cfg.TPDUSizeExp)}),
	})

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	ccFrame, ccRaw, err := ReadTPKT(conn)
	if err != nil {
		_ = conn.Close()
		return nil, 0, 0, fmt.Errorf(core.Tr("等待 COTP CC 失败: %w", "Failed waiting for COTP CC: %w"), err)
	}
	cc, err := ParseCOTP(ccRaw)
	if err != nil || cc.Type != COTPCC {
		_ = conn.Close()
		return nil, 0, 0, fmt.Errorf(core.Tr("收到非法 COTP 响应 (type=0x%02X): %v", "Unexpected COTP response (type=0x%02X): %v"), cc.Type, err)
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        "COTP CC",
		Summary:   fmt.Sprintf(core.Tr("收到 COTP CC (TPDU=%dB)", "Received COTP CC (TPDU=%dB)"), tpduSizeFromExp(cc.TPDUSize)),
		RawHex:    core.FormatHexBytes(ccFrame),
		Fields:    DescribeCOTPFields(ccFrame, cc),
	})

	// Step 2: S7commPlus V1 CreateObject (0x04CA) session establishment
	seq := c.nextSeq()
	createRaw := EncodeCreateObjectSessionReq(seq, cfg.ClientName)
	createFrame := BuildTPKTDT(createRaw)
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(createFrame); err != nil {
		_ = conn.Close()
		return nil, 0, 0, err
	}
	c.requests.Add(1)
	cf, _ := ParseFrame(createRaw)
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		TxID:      &seq,
		FC:        "CreateObject",
		Summary:   fmt.Sprintf(core.Tr("发送 V1 CreateObject 建链请求 (Seq=%d)", "Sent V1 CreateObject session request (Seq=%d)"), seq),
		RawHex:    core.FormatHexBytes(createFrame),
		Fields:    DescribeS7PlusFields(createFrame, cf),
	})

	resFrame, resTPKT, err := readS7PlusComplete(conn, timeout)
	if err != nil {
		_ = conn.Close()
		return nil, 0, 0, fmt.Errorf(core.Tr("等待 CreateObject 响应失败: %w", "Failed waiting for CreateObject response: %w"), err)
	}
	c.responses.Add(1)
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		TxID:      &resFrame.SeqNum,
		FC:        "CreateObject",
		Summary:   fmt.Sprintf(core.Tr("收到 CreateObject 响应 (V%d, Seq=%d)", "Received CreateObject response (V%d, Seq=%d)"), resFrame.PDUType, resFrame.SeqNum),
		RawHex:    core.FormatHexBytes(resTPKT),
		IsError:   resFrame.IsV3Protected,
		Fields:    DescribeS7PlusFields(resTPKT, resFrame),
	})
	if resFrame.IsV3Protected {
		_ = conn.Close()
		return nil, 0, 0, errors.New(core.Tr(
			"对端返回 S7commPlus V3 (0x03 / DataFW1_5) 受保护帧：含西门子专有 Legitimation/OMS+ 加密完整性协议，本模拟器不支持伪造密钥交互",
			"Peer returned S7commPlus V3 (0x03 / DataFW1_5) protected frame: uses Siemens proprietary Legitimation/OMS+ encryption & integrity, unsupported without real credentials",
		))
	}
	ec, ids, err := DecodeCreateObjectRes(resFrame.Body)
	if err != nil || ec != ErrOK {
		_ = conn.Close()
		return nil, 0, 0, fmt.Errorf(core.Tr("CreateObject 会话建立失败 (code=%d): %v", "CreateObject session failed (code=%d): %v"), ec, err)
	}
	var sessID, subContID uint32
	if len(ids) >= 1 {
		sessID = ids[0]
	}
	if len(ids) >= 2 {
		subContID = ids[1]
	}
	c.mu.Lock()
	c.dstRef = cc.SrcRef
	c.mu.Unlock()
	_ = conn.SetDeadline(time.Time{})
	return conn, sessID, subContID, nil
}

func readS7PlusComplete(conn net.Conn, timeout time.Duration) (Frame, []byte, error) {
	var reasm []byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		tpkt, cotpRaw, err := ReadTPKT(conn)
		if err != nil {
			return Frame{}, nil, err
		}
		cotp, err := ParseCOTP(cotpRaw)
		if err != nil {
			return Frame{}, tpkt, err
		}
		if cotp.Type != COTPDT {
			return Frame{}, tpkt, fmt.Errorf(core.Tr("期望 COTP DT，收到 0x%02X", "Expected COTP DT, got 0x%02X"), cotp.Type)
		}
		reasm = append(reasm, cotp.Data...)
		if !cotp.EOT {
			if len(reasm) > 262144 {
				return Frame{}, tpkt, errors.New(core.Tr("COTP 分片过长", "COTP fragment too large"))
			}
			continue
		}
		f, perr := ParseFrame(reasm)
		return f, tpkt, perr
	}
}

// Start connects to the server, establishes an S7commPlus session, and starts background read/reconnect loops.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	conn, sessID, subContID, err := c.dialAndHandshake()
	if err != nil {
		c.errs.Add(1)
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), err.Error(), true)
		c.emitStatus()
		return err
	}

	peer := conn.RemoteAddr().String()
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.conn = conn
	c.peer = peer
	c.sessionID = sessID
	c.subContID = subContID
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("已建立 S7-PLUS 会话 SessionID=0x%08X (版本=%s)", "Established S7-PLUS session SessionID=0x%08X (version=%s)"), sessID, cfg.ProtocolVersion), false)
	c.emitStatus()
	return nil
}

// Stop terminates background loops, sends COTP DR politely, and closes the socket.
func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	conn := c.conn
	peer := c.peer
	srcRef := c.srcRef
	dstRef := c.dstRef
	stopCh := c.stopCh
	pollStop := c.pollStop
	c.conn = nil
	c.stopCh = nil
	c.pollStop = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.subs = make(map[uint32]*ClientSubscription)
	c.mu.Unlock()

	if pollStop != nil {
		close(pollStop)
	}
	if stopCh != nil {
		close(stopCh)
	}
	c.failAllPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = conn.Write(BuildTPKT(EncodeCOTPDR(dstRef, srcRef, COTPDiscNormal)))
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", peer, core.Tr("S7-PLUS 客户端已停止", "S7-PLUS client stopped"), false)
	c.emitStatus()
	return nil
}

// Reconnect drops the active connection and triggers an immediate reconnect attempt.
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
		c.failAllPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	}
	c.emitStatus()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) failAllPending(err error) {
	c.respMu.Lock()
	for seq, ch := range c.pending {
		ch <- respEvent{err: err}
		delete(c.pending, seq)
	}
	c.respMu.Unlock()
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
	c.emitStatus()
	if autoRec {
		c.logSys("DISCONNECT", peer, fmt.Sprintf(core.Tr("连接已断开 (%v)，将自动重连", "Disconnected (%v); will auto-reconnect"), err), true)
		select {
		case rch <- false:
		default:
		}
	} else {
		c.logSys("DISCONNECT", peer, fmt.Sprintf(core.Tr("连接已断开 (%v)", "Disconnected (%v)"), err), true)
	}
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		tpkt, cotpRaw, err := ReadTPKT(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		cotp, err := ParseCOTP(cotpRaw)
		if err != nil {
			c.errs.Add(1)
			continue
		}
		if cotp.Type == COTPDR {
			c.markDisconnected(conn, io.EOF)
			return
		}
		if cotp.Type != COTPDT {
			continue
		}
		c.reasmBuf = append(c.reasmBuf, cotp.Data...)
		if !cotp.EOT {
			if len(c.reasmBuf) > 262144 {
				c.reasmBuf = nil
				c.errs.Add(1)
			}
			continue
		}
		payload := c.reasmBuf
		c.reasmBuf = nil

		f, perr := ParseFrame(payload)
		if perr != nil {
			c.errs.Add(1)
			c.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				FC:        "0x72 ERR",
				Summary:   fmt.Sprintf(core.Tr("收到无法解析的 S7commPlus 帧: %v", "Unparseable S7commPlus frame: %v"), perr),
				RawHex:    core.FormatHexBytes(tpkt),
				IsError:   true,
				Fields:    []core.FieldDetail{{Name: "Error", Raw: fmt.Sprintf("%d B", len(payload)), Value: perr.Error()}},
			})
			continue
		}

		// Dispatch unsolicited Notification (0x33) immediately even while idle.
		if f.Opcode == OpcodeNotification {
			c.handleNotification(peer, tpkt, f)
			continue
		}

		// Route KeepAlive or Response to waiting caller.
		c.respMu.Lock()
		var ch chan respEvent
		if f.PDUType == PDUTypeKeepAlive {
			ch = c.pending[uint16(f.KeepAliveSeq)]
			delete(c.pending, uint16(f.KeepAliveSeq))
		} else if c2, ok := c.pending[f.SeqNum]; ok {
			ch = c2
			delete(c.pending, f.SeqNum)
		} else if len(c.pending) == 1 {
			for k, v := range c.pending {
				ch = v
				delete(c.pending, k)
				break
			}
		}
		c.respMu.Unlock()
		if ch != nil {
			ch <- respEvent{frame: f, tpkt: tpkt}
		}
	}
}

func (c *Client) handleNotification(peer string, tpkt []byte, f Frame) {
	c.notifs.Add(1)
	msg, err := DecodeNotificationBody(f.Body)
	if err != nil {
		c.errs.Add(1)
		return
	}
	ev := NotifEvent{
		Time:        time.Now().Format("15:04:05.000"),
		SubscrObjID: fmt.Sprintf("0x%08X", msg.SubscrObjID),
		CreditTick:  msg.CreditTick,
		SeqNum:      msg.SeqNum,
		Items:       msg.Items,
	}
	c.mu.Lock()
	if se, ok := c.subs[msg.SubscrObjID]; ok {
		se.PushCount++
	}
	c.notifEvents = append(c.notifEvents, ev)
	if len(c.notifEvents) > 100 {
		c.notifEvents = c.notifEvents[len(c.notifEvents)-100:]
	}
	subsSnap := make([]ClientSubscription, 0, len(c.subs))
	for _, s := range c.subs {
		cp := *s
		cp.Tags = append([]string(nil), s.Tags...)
		subsSnap = append(subsSnap, cp)
	}
	c.mu.Unlock()

	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        "Notification",
		Summary:   fmt.Sprintf(core.Tr("收到 Notification (0x33) ObjID=0x%08X Seq=%d (%d 项)", "Received Notification (0x33) ObjID=0x%08X Seq=%d (%d item(s))"), msg.SubscrObjID, msg.SeqNum, len(msg.Items)),
		RawHex:    core.FormatHexBytes(tpkt),
		Fields:    DescribeS7PlusFields(tpkt, f),
	})
	if c.host != nil {
		c.host.Emit("s7-plus:client_notification", map[string]any{
			"notifications": c.notifs.Load(),
			"subscriptions": subsSnap,
			"event":         ev,
		})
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
			autoRec := c.cfg.AutoReconnect
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			c.mu.RUnlock()
			if !running || connected {
				break
			}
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
			autoRec = c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.emitStatus()
				break
			}
			manual = false

			conn, sessID, subContID, err := c.dialAndHandshake()
			if err != nil {
				c.errs.Add(1)
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				peer := c.peer
				c.lastError = err.Error()
				if autoRec {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("自动重连失败: %v", "Reconnect failed: %v"), err), true)
				c.emitStatus()
				if !autoRec {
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
			c.sessionID = sessID
			c.subContID = subContID
			c.subs = make(map[uint32]*ClientSubscription)
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, peer, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("重连成功，新会话 SessionID=0x%08X", "Reconnected successfully; new SessionID=0x%08X"), sessID), false)
			c.emitStatus()
			break
		}
	}
}

func (c *Client) roundTrip(seq uint16, s7p []byte, fc, txSummary string) (Frame, []byte, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	stopCh := c.stopCh
	c.mu.RUnlock()
	if conn == nil {
		return Frame{}, nil, errors.New(core.Tr("连接未建立或已断开", "Connection not established or disconnected"))
	}

	ch := make(chan respEvent, 1)
	c.respMu.Lock()
	c.pending[seq] = ch
	c.respMu.Unlock()

	tpkt := BuildTPKTDT(s7p)
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(tpkt)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.respMu.Lock()
		delete(c.pending, seq)
		c.respMu.Unlock()
		c.markDisconnected(conn, err)
		return Frame{}, nil, err
	}
	c.requests.Add(1)
	tf, _ := ParseFrame(s7p)
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		TxID:      &seq,
		FC:        fc,
		Summary:   txSummary,
		RawHex:    core.FormatHexBytes(tpkt),
		Fields:    DescribeS7PlusFields(tpkt, tf),
	})

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		if ev.err != nil {
			c.errs.Add(1)
			return Frame{}, nil, ev.err
		}
		c.responses.Add(1)
		c.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      peer,
			TxID:      &ev.frame.SeqNum,
			FC:        fc,
			Summary:   fmt.Sprintf(core.Tr("收到 %s 响应 (V%d, Seq=%d)", "Received %s response (V%d, Seq=%d)"), fc, ev.frame.PDUType, ev.frame.SeqNum),
			RawHex:    core.FormatHexBytes(ev.tpkt),
			IsError:   ev.frame.IsV3Protected,
			Fields:    DescribeS7PlusFields(ev.tpkt, ev.frame),
		})
		if ev.frame.IsV3Protected {
			c.errs.Add(1)
			return ev.frame, ev.tpkt, errors.New(core.Tr(
				"收到 V3 (0x03 / DataFW1_5) 加密保护响应，已显式拒绝（不伪造密钥）",
				"Received V3 (0x03 / DataFW1_5) protected response; explicitly rejected (no fake keys)",
			))
		}
		return ev.frame, ev.tpkt, nil
	case <-timer.C:
		c.respMu.Lock()
		delete(c.pending, seq)
		c.respMu.Unlock()
		c.errs.Add(1)
		terr := fmt.Errorf(core.Tr("等待 %s 响应超时 (%s)", "Timed out waiting for %s response (%s)"), fc, timeout)
		c.markDisconnected(conn, terr)
		return Frame{}, nil, terr
	case <-stopCh:
		c.respMu.Lock()
		delete(c.pending, seq)
		c.respMu.Unlock()
		return Frame{}, nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) resolveAddr(vr VarRequest) (ItemAddress, string) {
	name := strings.TrimSpace(vr.Name)
	c.mu.RLock()
	cached, ok := c.tagCache[name]
	c.mu.RUnlock()
	if ok && vr.LID == 0 {
		return MakeSymbolicAddress(cached.Name, cached.Area, cached.DBNumber, cached.LID), cached.DataType
	}
	area := normalizeAreaName(vr.Area)
	dbNum := vr.DBNumber
	if area == "DB" && dbNum <= 0 {
		dbNum = 1
	}
	if name == "" {
		if area == "DB" {
			name = fmt.Sprintf("DB%d.LID%d", dbNum, vr.LID)
		} else {
			name = fmt.Sprintf("%s.LID%d", area, vr.LID)
		}
	}
	lid := vr.LID
	if lid == 0 {
		lid = 1
	}
	return MakeSymbolicAddress(name, area, dbNum, lid), vr.DataType
}

// Explore sends Explore (0x04BB) and updates the local symbolic tag cache.
func (c *Client) Explore(areaStr string) (map[string]any, error) {
	areaCode := ParseExploreAreaHex(areaStr)
	seq := c.nextSeq()
	c.mu.RLock()
	sessID := c.sessionID
	c.mu.RUnlock()
	raw := EncodeExploreReq(c.dataPDUType(), seq, sessID, areaCode)
	res, _, err := c.roundTrip(seq, raw, "Explore", fmt.Sprintf(core.Tr("浏览对象树 %s (Seq=%d)", "Explore %s (Seq=%d)"), DescribeExploreArea(areaCode), seq))
	if err != nil {
		return nil, err
	}
	ec, tags, objs, err := DecodeExploreRes(res.Body)
	if err != nil {
		return nil, err
	}
	if ec != ErrOK {
		return nil, fmt.Errorf(core.Tr("Explore 返回错误 %d (%s)", "Explore returned error %d (%s)"), ec, ErrorCodeName(ec))
	}
	c.mu.Lock()
	if areaCode == ExploreRootObj {
		c.explored = tags
		c.tagCache = make(map[string]ExploredTag, len(tags))
	}
	for _, t := range tags {
		c.tagCache[t.Name] = t
	}
	if areaCode != ExploreRootObj {
		merged := make([]ExploredTag, 0, len(c.tagCache))
		for _, t := range c.tagCache {
			merged = append(merged, t)
		}
		c.explored = merged
	}
	c.mu.Unlock()
	c.emitStatus()
	return map[string]any{
		"area":    DescribeExploreArea(areaCode),
		"objects": objs,
		"tags":    tags,
	}, nil
}

// GetMultiVariables batch-reads symbolic variables (0x054C).
func (c *Client) GetMultiVariables(items []VarRequest) ([]VarResult, error) {
	if len(items) == 0 {
		return nil, errors.New(core.Tr("请至少指定一个读取变量", "Please specify at least one variable to read"))
	}
	addrs := make([]ItemAddress, len(items))
	for i, it := range items {
		a, _ := c.resolveAddr(it)
		addrs[i] = a
	}
	seq := c.nextSeq()
	c.mu.RLock()
	sessID := c.sessionID
	c.mu.RUnlock()
	raw := EncodeGetMultiVarReq(c.dataPDUType(), seq, sessID, addrs)
	res, _, err := c.roundTrip(seq, raw, "GetMultiVariables", fmt.Sprintf(core.Tr("批量读取 %d 个变量 (Seq=%d)", "GetMultiVariables %d item(s) (Seq=%d)"), len(items), seq))
	if err != nil {
		return nil, err
	}
	ec, vals, itemErrs, err := DecodeGetMultiVarRes(res.Body)
	if err != nil {
		return nil, err
	}
	if ec < 0 && len(vals) == 0 && len(itemErrs) == 0 {
		return nil, fmt.Errorf(core.Tr("GetMultiVariables 返回错误 %d (%s)", "GetMultiVariables returned error %d (%s)"), ec, ErrorCodeName(ec))
	}
	vMap := make(map[uint32]Value, len(vals))
	for _, nv := range vals {
		vMap[nv.ItemNumber] = nv.Value
	}
	eMap := make(map[uint32]int16, len(itemErrs))
	for _, ie := range itemErrs {
		eMap[ie.ItemNumber] = ie.ErrorCode
	}
	results := make([]VarResult, len(items))
	for i, it := range items {
		idx := uint32(i + 1)
		vr := VarResult{
			Index:    i + 1,
			Name:     it.Name,
			Area:     it.Area,
			DBNumber: it.DBNumber,
			LID:      it.LID,
		}
		if v, ok := vMap[idx]; ok {
			vr.DataType = DataTypeName(v.DataType)
			vr.Value = v.String()
		} else if code, ok := eMap[idx]; ok {
			vr.ErrCode = code
			vr.Error = ErrorCodeName(code)
		} else if ec < 0 {
			vr.ErrCode = ec
			vr.Error = ErrorCodeName(ec)
		}
		results[i] = vr
	}
	return results, nil
}

// SetMultiVariables batch-writes symbolic variables (0x0542).
func (c *Client) SetMultiVariables(items []VarRequest) (map[string]any, error) {
	if len(items) == 0 {
		return nil, errors.New(core.Tr("请至少指定一个写入变量", "Please specify at least one variable to write"))
	}
	addrs := make([]ItemAddress, len(items))
	vals := make([]Value, len(items))
	for i, it := range items {
		a, cachedDT := c.resolveAddr(it)
		dt := it.DataType
		if dt == "" {
			dt = cachedDT
		}
		if dt == "" {
			dt = "DInt"
		}
		v, err := ParseTagValue(dt, it.Value)
		if err != nil {
			return nil, err
		}
		addrs[i] = a
		vals[i] = v
	}
	seq := c.nextSeq()
	c.mu.RLock()
	sessID := c.sessionID
	c.mu.RUnlock()
	raw := EncodeSetMultiVarReq(c.dataPDUType(), seq, sessID, addrs, vals)
	res, _, err := c.roundTrip(seq, raw, "SetMultiVariables", fmt.Sprintf(core.Tr("批量写入 %d 个变量 (Seq=%d)", "SetMultiVariables %d item(s) (Seq=%d)"), len(items), seq))
	if err != nil {
		return nil, err
	}
	ec, itemErrs, err := DecodeSetMultiVarRes(res.Body)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"errCode":    ec,
		"errText":    ErrorCodeName(ec),
		"itemErrors": itemErrs,
	}, nil
}

// SetVariable sends a single-object SetVariable (0x04F2) request.
func (c *Client) SetVariable(objID, aid uint32, dataType, valueStr string) (map[string]any, error) {
	v, err := ParseTagValue(dataType, valueStr)
	if err != nil {
		return nil, err
	}
	seq := c.nextSeq()
	c.mu.RLock()
	sessID := c.sessionID
	c.mu.RUnlock()
	raw := EncodeSetVariableReq(c.dataPDUType(), seq, sessID, objID, aid, v)
	res, _, err := c.roundTrip(seq, raw, "SetVariable", fmt.Sprintf(core.Tr("SetVariable ObjID=0x%08X AID=%d (Seq=%d)", "SetVariable ObjID=0x%08X AID=%d (Seq=%d)"), objID, aid, seq))
	if err != nil {
		return nil, err
	}
	ec, _, _, err := DecodeReturnValue(res.Body, 0)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"errCode": ec,
		"errText": ErrorCodeName(ec),
	}, nil
}

// GetLink sends GetLink (0x0524) and returns resolved Link IDs.
func (c *Client) GetLink(rid uint32) (map[string]any, error) {
	seq := c.nextSeq()
	c.mu.RLock()
	sessID := c.sessionID
	c.mu.RUnlock()
	raw := EncodeGetLinkReq(c.dataPDUType(), seq, sessID, rid)
	res, _, err := c.roundTrip(seq, raw, "GetLink", fmt.Sprintf(core.Tr("GetLink RID=%d (Seq=%d)", "GetLink RID=%d (Seq=%d)"), rid, seq))
	if err != nil {
		return nil, err
	}
	ec, ids, err := DecodeGetLinkRes(res.Body)
	if err != nil {
		return nil, err
	}
	hexIDs := make([]string, len(ids))
	for i, id := range ids {
		hexIDs[i] = fmt.Sprintf("0x%08X", id)
	}
	return map[string]any{
		"errCode": ec,
		"errText": ErrorCodeName(ec),
		"linkIds": hexIDs,
	}, nil
}

// BeginSequence sends BeginSequence (0x0556).
func (c *Client) BeginSequence() (map[string]any, error) {
	seq := c.nextSeq()
	c.mu.RLock()
	sessID := c.sessionID
	c.mu.RUnlock()
	raw := EncodeBeginSequenceReq(c.dataPDUType(), seq, sessID)
	res, _, err := c.roundTrip(seq, raw, "BeginSequence", fmt.Sprintf(core.Tr("BeginSequence (Seq=%d)", "BeginSequence (Seq=%d)"), seq))
	if err != nil {
		return nil, err
	}
	ec, _, off, err := DecodeReturnValue(res.Body, 0)
	if err != nil {
		return nil, err
	}
	var handle uint32
	if off+6 <= len(res.Body) {
		handle = binary.BigEndian.Uint32(res.Body[off+2 : off+6])
	}
	return map[string]any{"errCode": ec, "handle": fmt.Sprintf("0x%08X", handle)}, nil
}

// EndSequence sends EndSequence (0x0560).
func (c *Client) EndSequence() (map[string]any, error) {
	seq := c.nextSeq()
	c.mu.RLock()
	sessID := c.sessionID
	c.mu.RUnlock()
	raw := EncodeEndSequenceReq(c.dataPDUType(), seq, sessID)
	res, _, err := c.roundTrip(seq, raw, "EndSequence", fmt.Sprintf(core.Tr("EndSequence (Seq=%d)", "EndSequence (Seq=%d)"), seq))
	if err != nil {
		return nil, err
	}
	ec, _, _, err := DecodeReturnValue(res.Body, 0)
	if err != nil {
		return nil, err
	}
	return map[string]any{"errCode": ec, "errText": ErrorCodeName(ec)}, nil
}

// Subscribe creates an OMS+ Subscription object (0x04CA) for receiving 0x33 Notifications.
func (c *Client) Subscribe(name string, rateMs uint32, items []VarRequest) (*ClientSubscription, error) {
	if name == "" {
		name = fmt.Sprintf("Subscription_%d", time.Now().Unix()%100000)
	}
	if rateMs < 200 {
		rateMs = 1000
	}
	addrs := make([]ItemAddress, 0, len(items))
	tagNames := make([]string, 0, len(items))
	for _, it := range items {
		a, _ := c.resolveAddr(it)
		addrs = append(addrs, a)
		tagNames = append(tagNames, it.Name)
	}
	seq := c.nextSeq()
	c.mu.RLock()
	sessID := c.sessionID
	c.mu.RUnlock()
	raw := EncodeCreateSubscriptionReq(c.dataPDUType(), seq, sessID, name, rateMs, addrs)
	res, _, err := c.roundTrip(seq, raw, "CreateObject", fmt.Sprintf(core.Tr("创建订阅 %s (%dms, %d 项)", "Create subscription %s (%dms, %d item(s))"), name, rateMs, len(addrs)))
	if err != nil {
		return nil, err
	}
	ec, ids, err := DecodeCreateObjectRes(res.Body)
	if err != nil || ec != ErrOK || len(ids) == 0 {
		return nil, fmt.Errorf(core.Tr("创建订阅失败 (code=%d): %v", "Create subscription failed (code=%d): %v"), ec, err)
	}
	sub := &ClientSubscription{
		ID:           ids[0],
		IDHex:        fmt.Sprintf("0x%08X", ids[0]),
		Name:         name,
		UpdateRateMs: rateMs,
		Tags:         tagNames,
		CreatedAt:    time.Now().Format("15:04:05"),
	}
	c.mu.Lock()
	c.subs[sub.ID] = sub
	c.mu.Unlock()
	c.emitStatus()
	return sub, nil
}

// Unsubscribe sends DeleteObject (0x04D4) for a subscription ID.
func (c *Client) Unsubscribe(subID uint32) error {
	seq := c.nextSeq()
	c.mu.RLock()
	sessID := c.sessionID
	c.mu.RUnlock()
	raw := EncodeDeleteObjectReq(c.dataPDUType(), seq, sessID, subID)
	res, _, err := c.roundTrip(seq, raw, "DeleteObject", fmt.Sprintf(core.Tr("删除订阅 ObjID=0x%08X", "Delete subscription ObjID=0x%08X"), subID))
	if err != nil {
		return err
	}
	ec, _, _, err := DecodeReturnValue(res.Body, 0)
	if err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.subs, subID)
	c.mu.Unlock()
	c.emitStatus()
	if ec != ErrOK {
		return fmt.Errorf(core.Tr("DeleteObject 返回错误 %d (%s)", "DeleteObject returned error %d (%s)"), ec, ErrorCodeName(ec))
	}
	return nil
}

// SendKeepAlive transmits a 4-byte 0x72 0xFF <seq> 0x00 KeepAlive telegram.
func (c *Client) SendKeepAlive() error {
	kseq := byte(c.kaSeq.Add(1))
	raw := BuildKeepAlive(kseq)
	_, _, err := c.roundTrip(uint16(kseq), raw, "KeepAlive", fmt.Sprintf(core.Tr("发送 KeepAlive (seq=%d)", "Sent KeepAlive (seq=%d)"), kseq))
	return err
}

// SendRawHex sends either a raw 0x72 S7commPlus payload (auto-wrapped in TPKT+COTP DT)
// or a full 0x03 0x00 TPKT frame verbatim.
func (c *Client) SendRawHex(hexStr string) error {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) < 4 {
		return errors.New(core.Tr("原始报文至少需要 4 字节", "Raw frame must be at least 4 bytes"))
	}
	var tpkt []byte
	var f Frame
	if raw[0] == TPKTVersion && raw[1] == 0x00 && len(raw) >= 7 {
		tpkt = raw
		if len(raw) > 7 {
			f, _ = ParseFrame(raw[7:])
		}
	} else {
		tpkt = BuildTPKTDT(raw)
		f, _ = ParseFrame(raw)
	}
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("连接未建立或已断开", "Connection not established or disconnected"))
	}
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(tpkt); err != nil {
		return err
	}
	c.requests.Add(1)
	fields := DescribeS7PlusFields(tpkt, f)
	if f.PDUType == 0 && len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "Raw", Raw: fmt.Sprintf("%d B", len(tpkt)), Value: core.FormatHexBytes(tpkt[:minInt(len(tpkt), 16)])}}
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        "RAW_HEX",
		Summary:   fmt.Sprintf(core.Tr("发送原始 S7-PLUS 报文 (%d B)", "Sent raw S7-PLUS frame (%d B)"), len(tpkt)),
		RawHex:    core.FormatHexBytes(tpkt),
		Fields:    fields,
	})
	return nil
}

// SetPolls replaces the client's periodic GetMultiVariables poll tasks.
func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	cleaned := make([]PollTask, 0, len(tasks))
	for i, t := range tasks {
		if t.ID == "" {
			t.ID = fmt.Sprintf("poll-%d", i+1)
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 1000
		} else if t.IntervalMs > 60000 {
			t.IntervalMs = 60000
		}
		t.Area = normalizeAreaName(t.Area)
		if t.Area == "DB" && t.DBNumber <= 0 {
			t.DBNumber = 1
		}
		cleaned = append(cleaned, t)
	}
	c.mu.Lock()
	c.polls = cleaned
	if c.pollStop != nil {
		close(c.pollStop)
		c.pollStop = nil
	}
	hasEnabled := false
	for _, t := range cleaned {
		if t.Enabled {
			hasEnabled = true
			break
		}
	}
	if hasEnabled && c.running {
		ps := make(chan struct{})
		c.pollStop = ps
		c.wg.Add(1)
		go c.pollLoop(ps)
	}
	c.mu.Unlock()
	return c.ListPolls()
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
		case <-c.stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			connected := c.conn != nil
			tasks := make([]PollTask, len(c.polls))
			copy(tasks, c.polls)
			c.mu.RUnlock()
			if !connected {
				continue
			}
			updated := false
			for _, t := range tasks {
				if !t.Enabled {
					continue
				}
				interval := time.Duration(t.IntervalMs) * time.Millisecond
				if last, ok := lastRun[t.ID]; ok && now.Sub(last) < interval {
					continue
				}
				lastRun[t.ID] = now
				start := time.Now()
				res, err := c.GetMultiVariables([]VarRequest{{
					Name:     t.Name,
					Area:     t.Area,
					DBNumber: t.DBNumber,
					LID:      t.LID,
				}})
				lat := time.Since(start).Milliseconds()
				c.mu.Lock()
				for i := range c.polls {
					if c.polls[i].ID == t.ID {
						c.polls[i].UpdatedAt = time.Now().Format("15:04:05")
						c.polls[i].LastLatencyMs = lat
						if err != nil {
							c.polls[i].LastError = err.Error()
							c.polls[i].ErrCount++
						} else if len(res) > 0 && res[0].Error != "" {
							c.polls[i].LastError = res[0].Error
							c.polls[i].ErrCount++
						} else if len(res) > 0 {
							c.polls[i].LastValue = res[0].Value
							c.polls[i].LastError = ""
							c.polls[i].OKCount++
						}
						updated = true
						break
					}
				}
				c.mu.Unlock()
			}
			if updated && c.host != nil {
				c.host.Emit("s7-plus:polls", c.ListPolls())
			}
		}
	}
}
