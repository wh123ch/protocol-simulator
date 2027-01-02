package jtt809

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const maxInboxRecords = 200

type DownlinkInboxItem struct {
	Time          string `json:"time"`
	MsgID         string `json:"msgId"`
	SubType       string `json:"subType"`
	SubTypeName   string `json:"subTypeName"`
	ObjectType    byte   `json:"objectType"`
	ObjectID      string `json:"objectId"`
	InfoID        uint32 `json:"infoId"`
	SupervisionID uint32 `json:"supervisionId"`
	Plate         string `json:"plate"`
	Color         byte   `json:"color"`
	WarnType      uint16 `json:"warnType"`
	WarnTypeName  string `json:"warnTypeName"`
	Content       string `json:"content"`
	Peer          string `json:"peer"`
	Replied       bool   `json:"replied"`
}

// Client implements the JT/T 809 subordinate platform (下级平台) TCP client
// with persistent background readLoop (downlink inbox + instant idle disconnect
// detection) and configurable automatic/manual reconnect.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	peer        string
	state       string
	lastError   string
	loggedIn    bool
	verifyCode  uint32
	subLn       net.Listener
	subAddr     string
	subConns    map[net.Conn]struct{}
	inbox       []DownlinkInboxItem
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup

	writeMu   sync.Mutex
	waiterMu  sync.Mutex
	waiters   map[uint16]chan Frame
	msgSN     atomic.Uint32
	totalTx   atomic.Uint64
	totalRx   atomic.Uint64
	totalErr  atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:     host,
		cfg:      DefaultClientConfig(),
		state:    core.ConnStateStopped,
		subConns: make(map[net.Conn]struct{}),
		inbox:    make([]DownlinkInboxItem, 0, 32),
		waiters:  make(map[uint16]chan Frame),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{
		"state":       c.state,
		"lastError":   c.lastError,
		"connected":   c.conn != nil,
		"loggedIn":    c.loggedIn,
		"verifyCode":  c.verifyCode,
		"peer":        c.peer,
		"subLinkAddr": c.subAddr,
		"totalTx":     c.totalTx.Load(),
		"totalRx":     c.totalRx.Load(),
		"totalErr":    c.totalErr.Load(),
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	inbox := append([]DownlinkInboxItem(nil), c.inbox...)
	cfg := c.cfg
	c.mu.RUnlock()
	return map[string]any{
		"config": cfg,
		"status": c.Status(),
		"inbox":  inbox,
	}
}

func (c *Client) ClearInbox() {
	c.mu.Lock()
	c.inbox = c.inbox[:0]
	c.mu.Unlock()
	c.emitStatus()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("JT/T 809 客户端已在运行", "JT/T 809 client is already running"))
	}
	c.cfg = cfg
	c.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
	if err != nil {
		c.setState(core.ConnStateDisconnected, err.Error())
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 %s 失败: %v", "Failed to connect to %s: %v"), addr, err), true)
		return err
	}
	peer := conn.RemoteAddr().String()
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	var subLn net.Listener
	var subAddr string
	if cfg.EnableSubLink && cfg.DownLinkPort > 0 {
		if l, lerr := net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(cfg.DownLinkPort))); lerr == nil {
			subLn = l
			subAddr = l.Addr().String()
		} else {
			c.logSys("ERROR", fmt.Sprintf(core.Tr("监听从链路端口 %d 失败: %v", "Failed to listen sublink port %d: %v"), cfg.DownLinkPort, lerr), true)
		}
	}

	c.mu.Lock()
	c.conn = conn
	c.peer = peer
	c.running = true
	c.loggedIn = false
	c.verifyCode = 0
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.subLn = subLn
	c.subAddr = subAddr
	c.wg.Add(2)
	go c.readLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	if subLn != nil {
		c.wg.Add(1)
		go c.acceptSubLoop(subLn, stopCh)
	}
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接到 JT/T 809 上级平台 %s", "Connected to JT/T 809 superior platform %s"), peer), false)
	c.emitStatus()

	if cfg.AutoLogin {
		_, _ = c.Login()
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
	stopCh := c.stopCh
	conn := c.conn
	subLn := c.subLn
	c.conn = nil
	c.subLn = nil
	c.subAddr = ""
	c.stopCh = nil
	c.loggedIn = false
	c.verifyCode = 0
	c.state = core.ConnStateStopped
	c.lastError = ""
	subConns := make([]net.Conn, 0, len(c.subConns))
	for sc := range c.subConns {
		subConns = append(subConns, sc)
	}
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if subLn != nil {
		_ = subLn.Close()
	}
	for _, sc := range subConns {
		_ = sc.Close()
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.closeAllWaiters()
	c.wg.Wait()
	c.logSys("STOP", core.Tr("JT/T 809 客户端已断开并停止", "JT/T 809 client disconnected and stopped"), false)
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
	c.loggedIn = false
	c.verifyCode = 0
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.closeAllWaiters()
	c.emitStatus()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) acceptSubLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		sc, err := ln.Accept()
		if err != nil {
			return
		}
		c.mu.Lock()
		if !c.running {
			c.mu.Unlock()
			_ = sc.Close()
			return
		}
		c.subConns[sc] = struct{}{}
		c.wg.Add(1)
		c.mu.Unlock()
		peer := sc.RemoteAddr().String() + " [SUB]"
		c.logSys("SUBLINK", fmt.Sprintf(core.Tr("上级从链路已接入: %s", "Superior sublink accepted: %s"), peer), false)
		go c.serveSubConn(sc, peer, stopCh)
	}
}

func (c *Client) serveSubConn(sc net.Conn, peer string, stopCh <-chan struct{}) {
	defer func() {
		_ = sc.Close()
		c.mu.Lock()
		delete(c.subConns, sc)
		c.mu.Unlock()
		c.wg.Done()
	}()
	var dec StreamDecoder
	tmp := make([]byte, 4096)
	for {
		n, err := sc.Read(tmp)
		if n > 0 {
			for _, raw := range dec.Feed(tmp[:n]) {
				c.handleIncoming(sc, peer, raw, true)
			}
		}
		if err != nil {
			select {
			case <-stopCh:
			default:
				c.logSys("SUBLINK", fmt.Sprintf(core.Tr("上级从链路已断开: %s", "Superior sublink closed: %s"), peer), false)
			}
			return
		}
	}
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	var dec StreamDecoder
	tmp := make([]byte, 4096)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			for _, raw := range dec.Feed(tmp[:n]) {
				c.handleIncoming(conn, peer, raw, false)
			}
		}
		if err != nil {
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

func (c *Client) handleIncoming(conn net.Conn, peer string, raw []byte, fromSub bool) {
	cfg := c.GetConfig()
	opts := cfg.encryptOptions()
	sum, fields, redHex, isErr := DescribeFrame(raw, opts, cfg.is2019())
	f, derr := DecodeFrame(raw, opts, cfg.is2019())
	fc := "ERR"
	if f.HasHeader {
		fc = fmt.Sprintf("0x%04X", f.MsgID)
	}
	c.totalRx.Add(1)
	if isErr || derr != nil {
		c.totalErr.Add(1)
	}
	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    redHex,
		Fields:    fields,
		IsError:   isErr || derr != nil,
	})
	if derr != nil {
		c.emitStatus()
		return
	}

	// Deliver to any synchronous waiter for this MSG_ID.
	c.waiterMu.Lock()
	ch, waiting := c.waiters[f.MsgID]
	if waiting {
		delete(c.waiters, f.MsgID)
	}
	c.waiterMu.Unlock()
	if waiting {
		ch <- f
		return
	}

	// Handle asynchronous / downlink messages.
	switch f.MsgID {
	case MsgDownConnectReq:
		res := byte(0x00)
		if len(f.Body) >= 4 {
			gotVC := binary.BigEndian.Uint32(f.Body[0:4])
			c.mu.RLock()
			wantVC := c.verifyCode
			c.mu.RUnlock()
			if wantVC != 0 && gotVC != wantVC {
				res = 0x01
			}
		}
		_ = c.writeFrameTo(conn, peer, fromSub, MsgDownConnectRsp, []byte{res})

	case MsgDownLinkTestReq:
		_ = c.writeFrameTo(conn, peer, fromSub, MsgDownLinkTestRsp, nil)

	case MsgDownPlatformMsg:
		env, err := ParsePlatformEnvelope(f.Body)
		if err != nil {
			return
		}
		switch env.SubType {
		case SubDownPlatformPostQueryReq:
			q, err := ParsePostQueryReq(env.SubBody, f.Is2019)
			if err != nil {
				return
			}
			c.pushInbox(DownlinkInboxItem{
				Time:        time.Now().Format("15:04:05"),
				MsgID:       "0x9300",
				SubType:     "0x9301",
				SubTypeName: SubMsgName(SubDownPlatformPostQueryReq),
				ObjectType:  q.ObjectType,
				ObjectID:    q.ObjectID,
				InfoID:      q.InfoID,
				Content:     q.Content,
				Peer:        peer,
			})
		case SubDownPlatformInfoReq:
			q, err := ParsePlatformInfoReq(env.SubBody)
			if err != nil {
				return
			}
			c.pushInbox(DownlinkInboxItem{
				Time:        time.Now().Format("15:04:05"),
				MsgID:       "0x9300",
				SubType:     "0x9302",
				SubTypeName: SubMsgName(SubDownPlatformInfoReq),
				ObjectType:  q.ObjectType,
				ObjectID:    q.ObjectID,
				InfoID:      q.InfoID,
				Content:     q.Content,
				Peer:        peer,
			})
		}

	case MsgDownWarnMsg:
		env, err := ParseWarnEnvelope(f.Body, f.Is2019)
		if err != nil {
			return
		}
		switch env.SubType {
		case SubDownWarnUrgeTodoReq:
			u, err := ParseWarnUrgeReq(env.SubBody)
			if err != nil {
				return
			}
			c.pushInbox(DownlinkInboxItem{
				Time:          time.Now().Format("15:04:05"),
				MsgID:         "0x9400",
				SubType:       "0x9401",
				SubTypeName:   SubMsgName(SubDownWarnUrgeTodoReq),
				SupervisionID: u.SupervisionID,
				Plate:         env.VehicleNo,
				Color:         env.VehicleColor,
				WarnType:      u.WarnType,
				WarnTypeName:  WarnTypeName(u.WarnType),
				Content:       fmt.Sprintf("%s / %s", u.Supervisor, u.Tel),
				Peer:          peer,
			})
		case SubDownWarnInformTips:
			w, err := ParseWarnInformTips(env.SubBody, f.Is2019)
			if err != nil {
				return
			}
			plate := env.VehicleNo
			color := env.VehicleColor
			if plate == "" {
				plate = w.VehicleNo
				color = w.VehicleColor
			}
			c.pushInbox(DownlinkInboxItem{
				Time:         time.Now().Format("15:04:05"),
				MsgID:        "0x9400",
				SubType:      "0x9402",
				SubTypeName:  SubMsgName(SubDownWarnInformTips),
				Plate:        plate,
				Color:        color,
				WarnType:     w.WarnType,
				WarnTypeName: WarnTypeName(w.WarnType),
				Content:      w.Content,
				Peer:         peer,
			})
		}
	}
	c.emitStatus()
}

func (c *Client) pushInbox(item DownlinkInboxItem) {
	c.mu.Lock()
	c.inbox = append([]DownlinkInboxItem{item}, c.inbox...)
	if len(c.inbox) > maxInboxRecords {
		c.inbox = c.inbox[:maxInboxRecords]
	}
	c.mu.Unlock()
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn {
		c.mu.Unlock()
		return
	}
	peer := c.peer
	c.conn = nil
	c.loggedIn = false
	c.verifyCode = 0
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
	c.closeAllWaiters()
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与上级平台 %s 连接已断开: %v", "Disconnected from superior platform %s: %v"), peer, err), true)
	c.emitStatus()
	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) reconnectLoop(stopCh <-chan struct{}, rch chan bool) {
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

			c.mu.RLock()
			running = c.running
			connected = c.conn != nil
			cfg = c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !cfg.AutoReconnect && !manual {
				c.setState(core.ConnStateDisconnected, c.lastError)
				break
			}
			manual = false

			addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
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
				c.logSys("ERROR", fmt.Sprintf(core.Tr("自动重连 %s 失败: %v", "Reconnect to %s failed: %v"), addr, err), true)
				c.emitStatus()
				if !cfg.AutoReconnect {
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
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, peer, stopCh)
			c.mu.Unlock()
			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已自动重连到上级平台 %s", "Reconnected to superior platform %s"), peer), false)
			c.emitStatus()
			if cfg.AutoLogin {
				go func() { _, _ = c.Login() }()
			}
			break
		}
	}
}

func (c *Client) closeAllWaiters() {
	c.waiterMu.Lock()
	for k, ch := range c.waiters {
		close(ch)
		delete(c.waiters, k)
	}
	c.waiterMu.Unlock()
}

func (c *Client) sendRawFrame(msgID uint16, body []byte, expectRsp uint16) (Frame, string, string, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	cfg := c.cfg
	stopCh := c.stopCh
	c.mu.RUnlock()
	if conn == nil {
		return Frame{}, "", "", errors.New(core.Tr("请先建立 TCP 连接", "Please connect via TCP first"))
	}
	opts := cfg.encryptOptions()
	raw := EncodeFrame(msgID, c.msgSN.Add(1), cfg.CenterID, cfg.EncryptEnabled, cfg.EncryptKey, opts, cfg.is2019(), body)
	sum, fields, redHex, isErr := DescribeFrame(raw, opts, cfg.is2019())

	var waitCh chan Frame
	if expectRsp != 0 {
		waitCh = make(chan Frame, 1)
		c.waiterMu.Lock()
		c.waiters[expectRsp] = waitCh
		c.waiterMu.Unlock()
		defer func() {
			c.waiterMu.Lock()
			if cur, ok := c.waiters[expectRsp]; ok && cur == waitCh {
				delete(c.waiters, expectRsp)
			}
			c.waiterMu.Unlock()
		}()
	}

	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
	_, werr := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if werr != nil {
		c.markDisconnected(conn, werr)
		return Frame{}, redHex, "", werr
	}
	c.totalTx.Add(1)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        fmt.Sprintf("0x%04X", msgID),
		Summary:   sum,
		RawHex:    redHex,
		Fields:    fields,
		IsError:   isErr,
	})
	if expectRsp == 0 {
		c.emitStatus()
		return Frame{}, redHex, "", nil
	}

	timer := time.NewTimer(time.Duration(cfg.TimeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case rf, ok := <-waitCh:
		if !ok {
			return Frame{}, redHex, "", errors.New(core.Tr("等待应答时连接断开", "Connection closed while waiting for response"))
		}
		_, _, rspHex, _ := DescribeFrame(rf.Raw, opts, cfg.is2019())
		return rf, redHex, rspHex, nil
	case <-timer.C:
		return Frame{}, redHex, "", fmt.Errorf(core.Tr("等待 0x%04X 应答超时 (%dms)", "Timed out waiting for 0x%04X response (%dms)"), expectRsp, cfg.TimeoutMs)
	case <-stopCh:
		return Frame{}, redHex, "", errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) writeFrameTo(conn net.Conn, peer string, fromSub bool, msgID uint16, body []byte) error {
	cfg := c.GetConfig()
	opts := cfg.encryptOptions()
	raw := EncodeFrame(msgID, c.msgSN.Add(1), cfg.CenterID, cfg.EncryptEnabled, cfg.EncryptKey, opts, cfg.is2019(), body)
	if !fromSub {
		c.writeMu.Lock()
	}
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	if !fromSub {
		c.writeMu.Unlock()
	}
	if err != nil {
		return err
	}
	c.totalTx.Add(1)
	sum, fields, redHex, isErr := DescribeFrame(raw, opts, cfg.is2019())
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        fmt.Sprintf("0x%04X", msgID),
		Summary:   sum,
		RawHex:    redHex,
		Fields:    fields,
		IsError:   isErr,
	})
	return nil
}

func (c *Client) SendRawHex(hexStr string) (map[string]any, error) {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New(core.Tr("原始帧 HEX 不能为空", "Raw frame HEX cannot be empty"))
	}
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	cfg := c.cfg
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("请先建立 TCP 连接", "Please connect via TCP first"))
	}
	opts := cfg.encryptOptions()
	sum, fields, redHex, isErr := DescribeFrame(raw, opts, cfg.is2019())
	f, _ := DecodeFrame(raw, opts, cfg.is2019())
	fc := "RAW"
	if f.HasHeader {
		fc = fmt.Sprintf("0x%04X", f.MsgID)
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
	_, werr := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if werr != nil {
		c.markDisconnected(conn, werr)
		return nil, werr
	}
	c.totalTx.Add(1)
	c.logFrame(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: fc, Summary: sum, RawHex: redHex, Fields: fields, IsError: isErr})
	c.emitStatus()
	return map[string]any{"summary": sum, "reqHex": redHex}, nil
}

func (c *Client) Login() (map[string]any, error) {
	cfg := c.GetConfig()
	body := BuildUpConnectReq(cfg.UserID, cfg.Password, cfg.CenterID, cfg.DownLinkIP, uint16(cfg.DownLinkPort), cfg.is2019())
	rf, reqHex, rspHex, err := c.sendRawFrame(MsgUpConnectReq, body, MsgUpConnectRsp)
	if err != nil {
		return nil, err
	}
	if len(rf.Body) < 5 {
		return nil, errors.New(core.Tr("UP_CONNECT_RSP 响应体过短", "UP_CONNECT_RSP body too short"))
	}
	res := rf.Body[0]
	vc := binary.BigEndian.Uint32(rf.Body[1:5])
	if res != 0x00 {
		c.mu.Lock()
		c.loggedIn = false
		c.verifyCode = 0
		c.mu.Unlock()
		c.emitStatus()
		return map[string]any{"summary": ConnectResultName(res), "result": res, "reqHex": reqHex, "rspHex": rspHex},
			fmt.Errorf(core.Tr("主链路登录被拒绝: 0x%02X (%s)", "Main link login rejected: 0x%02X (%s)"), res, ConnectResultName(res))
	}
	c.mu.Lock()
	c.loggedIn = true
	c.verifyCode = vc
	c.mu.Unlock()
	c.emitStatus()
	return map[string]any{
		"summary":    fmt.Sprintf(core.Tr("登录成功 VerifyCode=%d", "Login OK VerifyCode=%d"), vc),
		"result":     res,
		"verifyCode": vc,
		"reqHex":     reqHex,
		"rspHex":     rspHex,
	}, nil
}

func (c *Client) Logout() (map[string]any, error) {
	cfg := c.GetConfig()
	body := BuildUpDisconnectReq(cfg.UserID, cfg.Password)
	_, reqHex, rspHex, err := c.sendRawFrame(MsgUpDisconnectReq, body, MsgUpDisconnectRsp)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.loggedIn = false
	c.verifyCode = 0
	c.mu.Unlock()
	c.emitStatus()
	return map[string]any{"summary": core.Tr("主链路已注销", "Main link logged out"), "reqHex": reqHex, "rspHex": rspHex}, nil
}

func (c *Client) LinkTest() (map[string]any, error) {
	_, reqHex, rspHex, err := c.sendRawFrame(MsgUpLinkTestReq, nil, MsgUpLinkTestRsp)
	if err != nil {
		return nil, err
	}
	return map[string]any{"summary": core.Tr("心跳应答正常", "Link keepalive OK"), "reqHex": reqHex, "rspHex": rspHex}, nil
}

func (c *Client) SendVehicleRegister(plate string, color byte, reg RegisterSub) (map[string]any, error) {
	cfg := c.GetConfig()
	if color == 0 {
		color = 0x02
	}
	sub := BuildRegisterSub(reg, cfg.is2019())
	body := BuildExgEnvelope(plate, color, SubUpExgRegister, sub, cfg.is2019())
	_, reqHex, _, err := c.sendRawFrame(MsgUpExgMsg, body, 0)
	if err != nil {
		return nil, err
	}
	return map[string]any{"summary": fmt.Sprintf(core.Tr("已上传车辆注册 %s", "Sent vehicle register %s"), plate), "reqHex": reqHex}, nil
}

func (c *Client) SendRealLocation(plate string, color byte, loc LocationData) (map[string]any, error) {
	cfg := c.GetConfig()
	if color == 0 {
		color = 0x02
	}
	sub := BuildLocationSub(loc, time.Now(), cfg.is2019())
	body := BuildExgEnvelope(plate, color, SubUpExgRealLocation, sub, cfg.is2019())
	_, reqHex, _, err := c.sendRawFrame(MsgUpExgMsg, body, 0)
	if err != nil {
		return nil, err
	}
	return map[string]any{"summary": fmt.Sprintf(core.Tr("已上报实时定位 %s (%.6f, %.6f)", "Sent real location %s (%.6f, %.6f)"), plate, loc.Lon, loc.Lat), "reqHex": reqHex}, nil
}

func (c *Client) SendHistoryLocation(plate string, color byte, loc LocationData, count int) (map[string]any, error) {
	cfg := c.GetConfig()
	if color == 0 {
		color = 0x02
	}
	if count < 1 {
		count = 1
	} else if count > 5 {
		count = 5
	}
	locs := make([]LocationData, count)
	for i := 0; i < count; i++ {
		l := loc
		l.Lon += float64(i) * 0.0005
		l.Lat += float64(i) * 0.0003
		l.Mileage += uint32(i)
		locs[i] = l
	}
	sub := BuildHistoryLocationSub(locs, time.Now().Add(-time.Duration(count)*time.Second), cfg.is2019())
	body := BuildExgEnvelope(plate, color, SubUpExgHistoryLocation, sub, cfg.is2019())
	_, reqHex, _, err := c.sendRawFrame(MsgUpExgMsg, body, 0)
	if err != nil {
		return nil, err
	}
	return map[string]any{"summary": fmt.Sprintf(core.Tr("已补报 %d 条定位 (%s)", "Sent %d history location(s) (%s)"), count, plate), "reqHex": reqHex}, nil
}

func (c *Client) SendExgControlAck(plate string, color byte, startup bool) (map[string]any, error) {
	cfg := c.GetConfig()
	if color == 0 {
		color = 0x02
	}
	subType := SubUpExgReturnEndAck
	if startup {
		subType = SubUpExgReturnStartupAck
	}
	var sub []byte
	if cfg.is2019() {
		sub = make([]byte, 10)
		srcType := uint16(0x9206)
		if startup {
			srcType = 0x9205
		}
		binary.BigEndian.PutUint16(sub[0:2], srcType)
		binary.BigEndian.PutUint32(sub[2:6], c.msgSN.Load())
	}
	body := BuildExgEnvelope(plate, color, subType, sub, cfg.is2019())
	_, reqHex, _, err := c.sendRawFrame(MsgUpExgMsg, body, 0)
	if err != nil {
		return nil, err
	}
	return map[string]any{"summary": fmt.Sprintf(core.Tr("已发送 %s", "Sent %s"), SubMsgName(subType)), "reqHex": reqHex}, nil
}

func (c *Client) SendWarnReport(plate string, color byte, warnSrc byte, warnType uint16, infoID uint32, content string) (map[string]any, error) {
	cfg := c.GetConfig()
	if color == 0 {
		color = 0x02
	}
	if warnSrc == 0 {
		warnSrc = 0x01
	}
	if warnType == 0 {
		warnType = 0x0001
	}
	if infoID == 0 {
		infoID = uint32(time.Now().Unix() & 0xFFFF)
	}
	sub := BuildWarnAdptInfo(warnSrc, warnType, time.Now(), plate, color, infoID, content, cfg.is2019())
	body := BuildWarnEnvelope(plate, color, SubUpWarnAdptInfo, sub, cfg.is2019())
	_, reqHex, _, err := c.sendRawFrame(MsgUpWarnMsg, body, 0)
	if err != nil {
		return nil, err
	}
	return map[string]any{"summary": fmt.Sprintf(core.Tr("已上报报警 %s (%s)", "Reported warning %s (%s)"), plate, WarnTypeName(warnType)), "reqHex": reqHex}, nil
}

func (c *Client) SendPostQueryAck(objectType byte, objectID string, infoID uint32, responder, tel, content string) (map[string]any, error) {
	cfg := c.GetConfig()
	if objectType == 0 {
		objectType = 0x01
	}
	sub := BuildPostQueryAck(objectType, objectID, infoID, responder, tel, content, cfg.is2019())
	body := BuildPlatformEnvelope(SubUpPlatformPostQueryAck, sub)
	_, reqHex, _, err := c.sendRawFrame(MsgUpPlatformMsg, body, 0)
	if err != nil {
		return nil, err
	}
	c.markInboxReplied("0x9301", infoID, 0)
	return map[string]any{"summary": fmt.Sprintf(core.Tr("已回复查岗 InfoID=%d", "Replied post query InfoID=%d"), infoID), "reqHex": reqHex}, nil
}

func (c *Client) SendWarnUrgeAck(plate string, color byte, supID uint32, result byte) (map[string]any, error) {
	cfg := c.GetConfig()
	if color == 0 {
		color = 0x02
	}
	sub := BuildWarnUrgeAck(supID, result)
	body := BuildWarnEnvelope(plate, color, SubUpWarnUrgeTodoAck, sub, cfg.is2019())
	_, reqHex, _, err := c.sendRawFrame(MsgUpWarnMsg, body, 0)
	if err != nil {
		return nil, err
	}
	c.markInboxReplied("0x9401", 0, supID)
	return map[string]any{"summary": fmt.Sprintf(core.Tr("已回复报警督办 SupID=%d", "Replied warn urge SupID=%d"), supID), "reqHex": reqHex}, nil
}

func (c *Client) markInboxReplied(subType string, infoID, supID uint32) {
	c.mu.Lock()
	for i := range c.inbox {
		if c.inbox[i].SubType != subType {
			continue
		}
		if (infoID != 0 && c.inbox[i].InfoID == infoID) || (supID != 0 && c.inbox[i].SupervisionID == supID) {
			c.inbox[i].Replied = true
			break
		}
	}
	c.mu.Unlock()
	c.emitStatus()
}

func (c *Client) setState(state, lastErr string) {
	c.mu.Lock()
	c.state = state
	c.lastError = lastErr
	c.mu.Unlock()
	c.emitStatus()
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("jtt809:client_status", c.SnapshotMap())
	}
}

func (c *Client) logFrame(l core.FrameLog) {
	if c.host != nil {
		if l.Time == "" {
			l.Time = time.Now().Format("15:04:05.000")
		}
		c.host.Log(l)
	}
}

func (c *Client) logSys(fc, msg string, isErr bool) {
	c.logFrame(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		FC:        fc,
		Summary:   msg,
		IsError:   isErr,
	})
}
