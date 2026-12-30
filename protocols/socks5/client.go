package socks5

import (
	"encoding/hex"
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

// Client implements an RFC 1928 / RFC 1929 SOCKS5 client with an idle-monitored
// control connection for instant disconnect detection & automatic reconnect,
// plus dedicated tunnel connections for CONNECT, BIND, UDP ASSOCIATE, and raw frames.
type Client struct {
	host core.Host

	mu             sync.RWMutex
	cfg            ClientConfig
	mgr            *core.TCPReqRespClient
	selectedMethod string
	history        []ActionRecord
	seq            atomic.Uint64

	activeMu      sync.Mutex
	activeClosers map[io.Closer]struct{}

	totalTx  atomic.Uint64
	totalRx  atomic.Uint64
	totalErr atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:          host,
		cfg:           DefaultClientConfig(),
		activeClosers: make(map[io.Closer]struct{}),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	mgr := c.mgr
	sel := c.selectedMethod
	c.mu.RUnlock()

	state := core.ConnStateStopped
	lastErr := ""
	connected := false
	peer := ""
	if mgr != nil {
		state, lastErr, connected, peer = mgr.State()
	}
	return map[string]any{
		"state":          state,
		"connected":      connected,
		"lastError":      lastErr,
		"peer":           peer,
		"selectedMethod": sel,
		"totalTx":        c.totalTx.Load(),
		"totalRx":        c.totalRx.Load(),
		"totalErr":       c.totalErr.Load(),
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	hist := append([]ActionRecord(nil), c.history...)
	c.mu.RUnlock()
	if hist == nil {
		hist = []ActionRecord{}
	}
	return map[string]any{
		"config":  c.GetConfig(),
		"status":  c.Status(),
		"history": hist,
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.mgr != nil {
		st, _, _, _ := c.mgr.State()
		if st != core.ConnStateStopped {
			c.mu.Unlock()
			return errors.New(core.Tr("SOCKS5 客户端已在运行", "SOCKS5 client is already running"))
		}
	}
	c.cfg = cfg
	c.selectedMethod = ""
	mgr := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    time.Duration(cfg.TimeoutMs) * time.Millisecond,
		DialAndHandshake: func() (net.Conn, error) {
			return c.dialAndHandshake(c.GetConfig(), true)
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) {
			// Idle control connection: EOF or reset signals server shutdown immediately.
			var buf [256]byte
			n, err := conn.Read(buf[:])
			if err != nil {
				return nil, err
			}
			return append([]byte(nil), buf[:n]...), nil
		},
		OnDisconnected: func(peer string, err error, willReconnect bool) {
			msg := fmt.Sprintf(core.Tr("SOCKS5 控制连接已断开 (%s): %v", "SOCKS5 control connection disconnected (%s): %v"), peer, err)
			if willReconnect {
				msg += core.Tr("，等待自动重连", "; waiting for auto-reconnect")
			}
			c.logSys("DISCONNECT", peer, msg, true)
			c.emitSnapshot()
		},
		OnReconnectResult: func(peer string, err error) {
			if err == nil {
				c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("SOCKS5 控制连接重连成功: %s", "SOCKS5 control connection reconnected: %s"), peer), false)
			} else {
				c.logSys("ERROR", peer, fmt.Sprintf(core.Tr("SOCKS5 控制连接重连失败: %v", "SOCKS5 control connection reconnect failed: %v"), err), true)
			}
			c.emitSnapshot()
		},
		OnStateChange: func(state, lastError string) {
			c.emitSnapshot()
		},
	})
	c.mgr = mgr
	c.mu.Unlock()

	peer, err := mgr.Start()
	if err != nil {
		c.totalErr.Add(1)
		c.logSys("ERROR", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), fmt.Sprintf(core.Tr("SOCKS5 连接失败: %v", "SOCKS5 connection failed: %v"), err), true)
		c.mu.Lock()
		c.mgr = nil
		c.mu.Unlock()
		c.emitSnapshot()
		return err
	}
	c.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("SOCKS5 控制连接已建立: %s (方法=%s)", "SOCKS5 control connection established: %s (method=%s)"), peer, c.Status()["selectedMethod"]), false)
	c.emitSnapshot()
	return nil
}

func (c *Client) Stop() error {
	c.closeActiveTunnels()
	c.mu.RLock()
	mgr := c.mgr
	c.mu.RUnlock()
	if mgr != nil {
		mgr.Stop(nil)
	}
	c.mu.Lock()
	c.mgr = nil
	c.selectedMethod = ""
	c.mu.Unlock()
	c.logSys("STOP", "", core.Tr("SOCKS5 客户端已停止", "SOCKS5 client stopped"), false)
	c.emitSnapshot()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	mgr := c.mgr
	c.mu.RUnlock()
	if mgr == nil {
		return errors.New(core.Tr("SOCKS5 客户端未启动", "SOCKS5 client is not started"))
	}
	return mgr.Reconnect()
}

func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.history = nil
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) trackCloser(cl io.Closer) {
	c.activeMu.Lock()
	c.activeClosers[cl] = struct{}{}
	c.activeMu.Unlock()
}

func (c *Client) untrackCloser(cl io.Closer) {
	c.activeMu.Lock()
	delete(c.activeClosers, cl)
	c.activeMu.Unlock()
}

func (c *Client) closeActiveTunnels() {
	c.activeMu.Lock()
	list := make([]io.Closer, 0, len(c.activeClosers))
	for cl := range c.activeClosers {
		list = append(list, cl)
	}
	c.activeClosers = make(map[io.Closer]struct{})
	c.activeMu.Unlock()
	for _, cl := range list {
		_ = cl.Close()
	}
}

func (c *Client) offeredMethods(cfg ClientConfig) []byte {
	switch cfg.AuthMethod {
	case "none":
		return []byte{MethodNoAuth}
	case "userpass":
		return []byte{MethodUserPass}
	default: // "auto"
		if cfg.Username != "" {
			return []byte{MethodNoAuth, MethodUserPass}
		}
		return []byte{MethodNoAuth}
	}
}

func (c *Client) dialAndHandshake(cfg ClientConfig, recordMethod bool) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	peer := conn.RemoteAddr().String()
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond

	methods := c.offeredMethods(cfg)
	greet, err := EncodeGreeting(methods)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(greet); err != nil {
		_ = conn.Close()
		return nil, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, greet, "greeting", false)

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	chosen, mRaw, err := ReadMethodChoice(conn)
	if len(mRaw) > 0 {
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, mRaw, "method", err != nil || chosen == MethodNoAccept)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if chosen == MethodNoAccept {
		_ = conn.Close()
		return nil, errors.New(core.Tr("服务端返回 0xFF: 无可接受的认证方法 (NO ACCEPTABLE METHODS)", "Server returned 0xFF: NO ACCEPTABLE METHODS"))
	}
	if chosen == MethodUserPass {
		authReq, err := EncodeAuthRequest(cfg.Username, cfg.Password)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(authReq); err != nil {
			_ = conn.Close()
			return nil, err
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, peer, authReq, "auth_req", false)

		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		st, aRaw, err := ReadAuthReply(conn)
		if len(aRaw) > 0 {
			c.totalRx.Add(1)
			c.logFrame(core.DirRX, peer, aRaw, "auth_rep", err != nil || st != AuthStatusSuccess)
		}
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if st != AuthStatusSuccess {
			_ = conn.Close()
			return nil, fmt.Errorf(core.Tr("RFC 1929 认证失败: STATUS=0x%02X", "RFC 1929 auth failed: STATUS=0x%02X"), st)
		}
	} else if chosen != MethodNoAuth {
		_ = conn.Close()
		return nil, fmt.Errorf(core.Tr("服务端选择了客户端不支持的认证方法 0x%02X (%s)", "Server selected unsupported auth method 0x%02X (%s)"), chosen, MethodName(chosen))
	}

	_ = conn.SetDeadline(time.Time{})
	if recordMethod {
		c.mu.Lock()
		c.selectedMethod = fmt.Sprintf("0x%02X (%s)", chosen, MethodName(chosen))
		c.mu.Unlock()
	}
	return conn, nil
}

// ConnectAndSendParams configures a CONNECT tunnel test on a dedicated socket.
type ConnectAndSendParams struct {
	TargetHost    string `json:"targetHost"`
	TargetPort    int    `json:"targetPort"`
	ATYP          string `json:"atyp"`          // "auto" | "ipv4" | "domain" | "ipv6"
	Payload       string `json:"payload"`       // text or hex
	PayloadFormat string `json:"payloadFormat"` // "text" | "hex"
	ReadReply     bool   `json:"readReply"`
	TimeoutMs     int    `json:"timeoutMs"`
}

func (c *Client) ConnectAndSend(p ConnectAndSendParams) (ActionRecord, error) {
	start := time.Now()
	cfg := c.GetConfig()
	if p.TargetHost == "" {
		p.TargetHost = cfg.DefaultTargetHost
	}
	if p.TargetPort <= 0 {
		p.TargetPort = cfg.DefaultTargetPort
	}
	if p.ATYP == "" {
		p.ATYP = cfg.DefaultATYP
	}
	timeout := time.Duration(p.TimeoutMs) * time.Millisecond
	if timeout < 200*time.Millisecond {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}

	rec := ActionRecord{
		ID:     fmt.Sprintf("a-%d", c.seq.Add(1)),
		Cmd:    "CONNECT",
		Target: net.JoinHostPort(p.TargetHost, strconv.Itoa(p.TargetPort)),
		Time:   time.Now().Format("15:04:05"),
	}

	addr, err := AddrFromHost(p.TargetHost, p.ATYP)
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		c.totalErr.Add(1)
		return rec, err
	}

	conn, err := c.dialAndHandshake(cfg, false)
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		c.totalErr.Add(1)
		return rec, err
	}
	c.trackCloser(conn)
	defer func() {
		_ = conn.Close()
		c.untrackCloser(conn)
	}()

	peer := conn.RemoteAddr().String()
	reqRaw, err := EncodeRequest(CmdConnect, addr, uint16(p.TargetPort))
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(reqRaw); err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, reqRaw, "request", false)

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	rep, repRaw, err := ReadReply(conn)
	if len(repRaw) > 0 {
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, repRaw, "reply", err != nil || rep.Rep != RepSucceeded)
	}
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		c.totalErr.Add(1)
		return rec, err
	}
	rec.RepCode = RepCodeText(rep.Rep)
	rec.BindAddr = rep.Addr.HostPort(rep.Port)
	if rep.Rep != RepSucceeded {
		err = fmt.Errorf(core.Tr("CONNECT 失败: %s", "CONNECT failed: %s"), RepCodeText(rep.Rep))
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		c.totalErr.Add(1)
		return rec, err
	}

	if p.Payload != "" {
		payload, perr := encodePayload(p.Payload, p.PayloadFormat)
		if perr != nil {
			rec.Error = perr.Error()
			rec.LatencyMs = msSince(start)
			c.recordAction(rec)
			return rec, perr
		}
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(payload); err != nil {
			rec.Error = err.Error()
			rec.LatencyMs = msSince(start)
			c.recordAction(rec)
			return rec, err
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, peer, payload, "data", false)

		if p.ReadReply {
			buf := make([]byte, 16*1024)
			_ = conn.SetReadDeadline(time.Now().Add(timeout))
			n, rerr := conn.Read(buf)
			if n > 0 {
				data := append([]byte(nil), buf[:n]...)
				c.totalRx.Add(1)
				c.logFrame(core.DirRX, peer, data, "data", false)
				if strings.EqualFold(p.PayloadFormat, "hex") {
					rec.Response = strings.ToUpper(hex.EncodeToString(data))
				} else {
					rec.Response = string(data)
				}
			}
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				rec.Error = rerr.Error()
				rec.LatencyMs = msSince(start)
				c.recordAction(rec)
				return rec, rerr
			}
		}
	}

	rec.Success = true
	rec.LatencyMs = msSince(start)
	c.recordAction(rec)
	return rec, nil
}

// BindRequestParams configures an RFC 1928 BIND two-reply test.
type BindRequestParams struct {
	ExpectedHost  string `json:"expectedHost"`
	ExpectedPort  int    `json:"expectedPort"`
	ATYP          string `json:"atyp"`
	TimeoutMs     int    `json:"timeoutMs"`
	SendPayload   string `json:"sendPayload"`
	TriggerTest   bool   `json:"triggerTest"` // self-dial BND.ADDR:BND.PORT to demonstrate 2nd reply
}

func (c *Client) BindRequest(p BindRequestParams) (ActionRecord, error) {
	start := time.Now()
	cfg := c.GetConfig()
	if p.ExpectedHost == "" {
		p.ExpectedHost = "0.0.0.0"
	}
	timeout := time.Duration(p.TimeoutMs) * time.Millisecond
	if timeout < 500*time.Millisecond {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}

	rec := ActionRecord{
		ID:     fmt.Sprintf("a-%d", c.seq.Add(1)),
		Cmd:    "BIND",
		Target: net.JoinHostPort(p.ExpectedHost, strconv.Itoa(p.ExpectedPort)),
		Time:   time.Now().Format("15:04:05"),
	}

	addr, err := AddrFromHost(p.ExpectedHost, p.ATYP)
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}
	conn, err := c.dialAndHandshake(cfg, false)
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}
	c.trackCloser(conn)
	defer func() {
		_ = conn.Close()
		c.untrackCloser(conn)
	}()

	peer := conn.RemoteAddr().String()
	reqRaw, err := EncodeRequest(CmdBind, addr, uint16(p.ExpectedPort))
	if err != nil {
		rec.Error = err.Error()
		c.recordAction(rec)
		return rec, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(reqRaw); err != nil {
		rec.Error = err.Error()
		c.recordAction(rec)
		return rec, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, reqRaw, "request", false)

	// 1st BIND reply: listening address/port.
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	rep1, r1Raw, err := ReadReply(conn)
	if len(r1Raw) > 0 {
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, r1Raw, "reply", err != nil || rep1.Rep != RepSucceeded)
	}
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}
	rec.RepCode = RepCodeText(rep1.Rep)
	rec.BindAddr = rep1.Addr.HostPort(rep1.Port)
	if rep1.Rep != RepSucceeded {
		err = fmt.Errorf(core.Tr("BIND 首次应答失败: %s", "BIND first reply failed: %s"), RepCodeText(rep1.Rep))
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}

	var peerDone chan string
	if p.TriggerTest {
		peerDone = make(chan string, 1)
		go func(target string) {
			tc, terr := net.DialTimeout("tcp", target, 3*time.Second)
			if terr != nil {
				peerDone <- ""
				return
			}
			defer tc.Close()
			msg := p.SendPayload
			if msg == "" {
				msg = "SOCKS5-BIND-OK"
			}
			_, _ = tc.Write([]byte(msg))
			buf := make([]byte, 4096)
			_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _ := tc.Read(buf)
			peerDone <- string(buf[:n])
		}(rec.BindAddr)
	}

	// 2nd BIND reply: incoming connecting peer address/port.
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	rep2, r2Raw, err := ReadReply(conn)
	if len(r2Raw) > 0 {
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, r2Raw, "reply", err != nil || rep2.Rep != RepSucceeded)
	}
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}
	rec.RepCode = RepCodeText(rep2.Rep)
	rec.BindAddr2 = rep2.Addr.HostPort(rep2.Port)
	if rep2.Rep != RepSucceeded {
		err = fmt.Errorf(core.Tr("BIND 二次应答失败: %s", "BIND second reply failed: %s"), RepCodeText(rep2.Rep))
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}

	if p.TriggerTest {
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := conn.Read(buf)
		if n > 0 {
			data := append([]byte(nil), buf[:n]...)
			c.totalRx.Add(1)
			c.logFrame(core.DirRX, peer, data, "data", false)
			rec.Response = string(data)
			_, _ = conn.Write(data)
			c.totalTx.Add(1)
			c.logFrame(core.DirTX, peer, data, "data", false)
		}
		<-peerDone
	}

	rec.Success = true
	rec.LatencyMs = msSince(start)
	c.recordAction(rec)
	return rec, nil
}

// UDPAssociateSendParams configures a UDP ASSOCIATE relay send test.
type UDPAssociateSendParams struct {
	TargetHost    string `json:"targetHost"`
	TargetPort    int    `json:"targetPort"`
	ATYP          string `json:"atyp"`
	Payload       string `json:"payload"`
	PayloadFormat string `json:"payloadFormat"`
	ExpectReply   bool   `json:"expectReply"`
	TimeoutMs     int    `json:"timeoutMs"`
}

func (c *Client) UDPAssociateSend(p UDPAssociateSendParams) (ActionRecord, error) {
	start := time.Now()
	cfg := c.GetConfig()
	if p.TargetHost == "" {
		p.TargetHost = cfg.DefaultTargetHost
	}
	if p.TargetPort <= 0 {
		p.TargetPort = cfg.DefaultTargetPort
	}
	if p.ATYP == "" {
		p.ATYP = cfg.DefaultATYP
	}
	timeout := time.Duration(p.TimeoutMs) * time.Millisecond
	if timeout < 200*time.Millisecond {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}

	rec := ActionRecord{
		ID:     fmt.Sprintf("a-%d", c.seq.Add(1)),
		Cmd:    "UDP_ASSOCIATE",
		Target: net.JoinHostPort(p.TargetHost, strconv.Itoa(p.TargetPort)),
		Time:   time.Now().Format("15:04:05"),
	}

	dstAddr, err := AddrFromHost(p.TargetHost, p.ATYP)
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}
	payload, err := encodePayload(p.Payload, p.PayloadFormat)
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}

	// TCP control connection holding the UDP association alive.
	ctrlConn, err := c.dialAndHandshake(cfg, false)
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}
	c.trackCloser(ctrlConn)
	defer func() {
		_ = ctrlConn.Close()
		c.untrackCloser(ctrlConn)
	}()

	peer := ctrlConn.RemoteAddr().String()
	reqRaw, err := EncodeRequest(CmdUDPAssociate, zeroAddr(), 0)
	if err != nil {
		rec.Error = err.Error()
		c.recordAction(rec)
		return rec, err
	}
	_ = ctrlConn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := ctrlConn.Write(reqRaw); err != nil {
		rec.Error = err.Error()
		c.recordAction(rec)
		return rec, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, reqRaw, "request", false)

	_ = ctrlConn.SetReadDeadline(time.Now().Add(timeout))
	rep, rRaw, err := ReadReply(ctrlConn)
	if len(rRaw) > 0 {
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, rRaw, "reply", err != nil || rep.Rep != RepSucceeded)
	}
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}
	rec.RepCode = RepCodeText(rep.Rep)
	relayHost := rep.Addr.String()
	if rep.Addr.IsUnspecified() {
		relayHost = cfg.Host
	}
	relayAddrStr := net.JoinHostPort(relayHost, strconv.Itoa(int(rep.Port)))
	rec.BindAddr = relayAddrStr
	if rep.Rep != RepSucceeded {
		err = fmt.Errorf(core.Tr("UDP ASSOCIATE 失败: %s", "UDP ASSOCIATE failed: %s"), RepCodeText(rep.Rep))
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}

	relayUDPAddr, err := net.ResolveUDPAddr("udp", relayAddrStr)
	if err != nil {
		rec.Error = err.Error()
		c.recordAction(rec)
		return rec, err
	}
	udpSock, err := net.DialUDP("udp", nil, relayUDPAddr)
	if err != nil {
		rec.Error = err.Error()
		c.recordAction(rec)
		return rec, err
	}
	c.trackCloser(udpSock)
	defer func() {
		_ = udpSock.Close()
		c.untrackCloser(udpSock)
	}()

	dgram, err := EncodeUDPDatagram(0x00, dstAddr, uint16(p.TargetPort), payload)
	if err != nil {
		rec.Error = err.Error()
		c.recordAction(rec)
		return rec, err
	}
	_ = udpSock.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := udpSock.Write(dgram); err != nil {
		rec.Error = err.Error()
		c.recordAction(rec)
		return rec, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, relayAddrStr, dgram, "udp", false)

	if p.ExpectReply {
		buf := make([]byte, 65535)
		_ = udpSock.SetReadDeadline(time.Now().Add(timeout))
		n, err := udpSock.Read(buf)
		if err != nil {
			rec.Error = err.Error()
			rec.LatencyMs = msSince(start)
			c.recordAction(rec)
			return rec, err
		}
		rawResp := append([]byte(nil), buf[:n]...)
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, relayAddrStr, rawResp, "udp", false)
		decoded, derr := DecodeUDPDatagram(rawResp)
		if derr != nil {
			rec.Error = derr.Error()
			rec.LatencyMs = msSince(start)
			c.recordAction(rec)
			return rec, derr
		}
		if strings.EqualFold(p.PayloadFormat, "hex") {
			rec.Response = strings.ToUpper(hex.EncodeToString(decoded.Data))
		} else {
			rec.Response = string(decoded.Data)
		}
	}

	rec.Success = true
	rec.LatencyMs = msSince(start)
	c.recordAction(rec)
	return rec, nil
}

// SendRawHex sends raw hex bytes on a fresh TCP connection to the SOCKS5 server.
func (c *Client) SendRawHex(hexStr string, expectReply bool, timeoutMs int) (ActionRecord, error) {
	start := time.Now()
	cfg := c.GetConfig()
	raw, err := ParseHexString(hexStr)
	rec := ActionRecord{
		ID:     fmt.Sprintf("a-%d", c.seq.Add(1)),
		Cmd:    "RAW",
		Target: net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		Time:   time.Now().Format("15:04:05"),
	}
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout < 200*time.Millisecond {
		timeout = 2 * time.Second
	}

	conn, err := net.DialTimeout("tcp", rec.Target, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		rec.Error = err.Error()
		rec.LatencyMs = msSince(start)
		c.recordAction(rec)
		return rec, err
	}
	c.trackCloser(conn)
	defer func() {
		_ = conn.Close()
		c.untrackCloser(conn)
	}()

	peer := conn.RemoteAddr().String()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(raw); err != nil {
		rec.Error = err.Error()
		c.recordAction(rec)
		return rec, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, raw, "raw", false)

	if expectReply {
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, rerr := conn.Read(buf)
		if n > 0 {
			resp := append([]byte(nil), buf[:n]...)
			c.totalRx.Add(1)
			c.logFrame(core.DirRX, peer, resp, "raw", false)
			rec.Response = strings.ToUpper(hex.EncodeToString(resp))
		} else if rerr != nil && !errors.Is(rerr, io.EOF) {
			rec.Error = rerr.Error()
			rec.LatencyMs = msSince(start)
			c.recordAction(rec)
			return rec, rerr
		}
	}

	rec.Success = true
	rec.LatencyMs = msSince(start)
	c.recordAction(rec)
	return rec, nil
}

func (c *Client) logFrame(dir core.Direction, peer string, raw []byte, stage string, forceErr bool) {
	if c.host == nil {
		return
	}
	sum, fc, fields, isErr := DescribeSOCKS5Packet(raw, stage)
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    RedactPacketHex(raw, stage),
		Fields:    fields,
		IsError:   isErr || forceErr,
	})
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

func (c *Client) recordAction(rec ActionRecord) {
	c.mu.Lock()
	c.history = append([]ActionRecord{rec}, c.history...)
	if len(c.history) > 100 {
		c.history = c.history[:100]
	}
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) emitSnapshot() {
	if c.host == nil {
		return
	}
	c.host.Emit("socks5:client", c.SnapshotMap())
}

func encodePayload(payload, format string) ([]byte, error) {
	if strings.EqualFold(format, "hex") {
		return ParseHexString(payload)
	}
	return []byte(payload), nil
}

func msSince(t time.Time) float64 {
	return float64(time.Since(t).Microseconds()) / 1000.0
}
