package dns

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const maxClientHistory = 100

// QueryParams specifies a single DNS query request from UI or API.
type QueryParams struct {
	Name            string `json:"name"`
	Type            string `json:"type"`
	Class           string `json:"class"`
	RD              *bool  `json:"rd,omitempty"`
	UseEDNS0        *bool  `json:"useEdns0,omitempty"`
	EDNSPayloadSize uint16 `json:"ednsPayloadSize,omitempty"`
}

// RRView is a JSON/Wails-safe view of a decoded DNS ResourceRecord (zero []byte fields).
type RRView struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Class   string `json:"class"`
	TTL     uint32 `json:"ttl"`
	Value   string `json:"value"`
	RawHex  string `json:"rawHex,omitempty"`
}

// QueryResult captures a decoded DNS response and metadata for UI display.
type QueryResult struct {
	ID           uint16   `json:"id"`
	Time         string   `json:"time"`
	Peer         string   `json:"peer"`
	Transport    string   `json:"transport"`
	FallbackUsed bool     `json:"fallbackUsed"`
	QName        string   `json:"qname"`
	QType        string   `json:"qtype"`
	QClass       string   `json:"qclass"`
	RCode        uint8    `json:"rcode"`
	RCodeName    string   `json:"rcodeName"`
	RCodeText    string   `json:"rcodeText"`
	AA           bool     `json:"aa"`
	TC           bool     `json:"tc"`
	RD           bool     `json:"rd"`
	RA           bool     `json:"ra"`
	AD           bool     `json:"ad"`
	CD           bool     `json:"cd"`
	EDNS         bool     `json:"edns"`
	EDNSPayload  uint16   `json:"ednsPayload"`
	Answers      []RRView `json:"answers"`
	Authority    []RRView `json:"authority"`
	Additional   []RRView `json:"additional"`
	LatencyMs    float64  `json:"latencyMs"`
	Error        string   `json:"error,omitempty"`
	RawHex       string   `json:"rawHex,omitempty"`
}

// ClientStatus exposes DNS client connection state and counters.
type ClientStatus struct {
	State       string `json:"state"`
	Connected   bool   `json:"connected"`
	Transport   string `json:"transport"`
	Peer        string `json:"peer"`
	LastError   string `json:"lastError"`
	PollRunning bool   `json:"pollRunning"`
	TotalTx     uint64 `json:"totalTx"`
	TotalRx     uint64 `json:"totalRx"`
	TotalErr    uint64 `json:"totalErr"`
}

// Client implements a DNS client supporting UDP (with optional TCP fallback on TC),
// persistent TCP, and DoT (RFC 7858 TLS) powered by core.TCPReqRespClient.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	state       string
	lastError   string
	peer        string
	tcpCli      *core.TCPReqRespClient
	activeUDP   *net.UDPConn
	pollStopCh  chan struct{}
	pollWg      sync.WaitGroup
	pollRunning bool
	latest      *QueryResult
	history     []QueryResult

	nextTxID   atomic.Uint32
	totalTx    atomic.Uint64
	totalRx    atomic.Uint64
	totalErr   atomic.Uint64
	lastEmitAt atomic.Int64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:  host,
		cfg:   DefaultClientConfig(),
		state: core.ConnStateStopped,
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	cfg := c.cfg
	tcpCli := c.tcpCli
	state := c.state
	lastErr := c.lastError
	peer := c.peer
	running := c.running
	pollRunning := c.pollRunning
	c.mu.RUnlock()

	connected := false
	if tcpCli != nil {
		st, le, conn, p := tcpCli.State()
		state = st
		if le != "" {
			lastErr = le
		}
		connected = conn
		if p != "" {
			peer = p
		}
	} else if cfg.Transport == "udp" && running {
		state = core.ConnStateConnected
		connected = true
	}
	return ClientStatus{
		State:       state,
		Connected:   connected,
		Transport:   cfg.Transport,
		Peer:        peer,
		LastError:   lastErr,
		PollRunning: pollRunning,
		TotalTx:     c.totalTx.Load(),
		TotalRx:     c.totalRx.Load(),
		TotalErr:    c.totalErr.Load(),
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("DNS 客户端已在运行", "DNS client is already running"))
	}
	c.cfg = cfg
	c.lastError = ""
	c.peer = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	c.mu.Unlock()

	if cfg.Transport == "udp" {
		c.mu.Lock()
		c.running = true
		c.state = core.ConnStateConnected
		c.mu.Unlock()
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("DNS UDP 客户端就绪，目标 udp://%s:%d", "DNS UDP client ready, target udp://%s:%d"), cfg.Host, cfg.Port), false)
		if cfg.PollEnabled {
			c.startPoll(cfg.PollIntervalMs)
		}
		c.emitStatus(true)
		return nil
	}

	// TCP or DoT via core.TCPReqRespClient (provides idle disconnect detection + auto/manual reconnect).
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	isDoT := cfg.Transport == "dot"
	tc := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)) * time.Millisecond,
		RequestTimeout:    timeout,
		DialAndHandshake: func() (net.Conn, error) {
			d := &net.Dialer{Timeout: timeout}
			if isDoT {
				return tls.DialWithDialer(d, "tcp", addr, &tls.Config{
					InsecureSkipVerify: cfg.InsecureSkipVerify,
					ServerName:         cfg.Host,
					MinVersion:         tls.VersionTLS12,
				})
			}
			return d.Dial("tcp", addr)
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) {
			return ReadTCPFrame(conn)
		},
		OnDisconnected: func(peer string, err error, willReconnect bool) {
			msg := fmt.Sprintf(core.Tr("DNS %s 连接已断开: %s (%v)", "DNS %s disconnected: %s (%v)"), strings.ToUpper(cfg.Transport), peer, err)
			if willReconnect {
				msg += core.Tr("，将自动重连", ", scheduling auto-reconnect")
			}
			c.logSys("DISCONNECT", msg, true)
			c.emitStatus(true)
		},
		OnReconnectResult: func(peer string, err error) {
			if err != nil {
				c.logSys("ERROR", fmt.Sprintf(core.Tr("DNS %s 重连失败: %v", "DNS %s reconnect failed: %v"), strings.ToUpper(cfg.Transport), err), true)
			} else {
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("DNS %s 重新连接成功: %s", "DNS %s reconnected successfully: %s"), strings.ToUpper(cfg.Transport), peer), false)
			}
			c.emitStatus(true)
		},
		OnStateChange: func(state, lastErr string) {
			c.mu.Lock()
			c.state = state
			c.lastError = lastErr
			c.mu.Unlock()
			c.emitStatus(false)
		},
	})

	peer, err := tc.Start()
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 DNS %s %s 失败: %v", "Failed to connect DNS %s %s: %v"), strings.ToUpper(cfg.Transport), addr, err), true)
		c.emitStatus(true)
		return err
	}

	c.mu.Lock()
	c.tcpCli = tc
	c.peer = peer
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 DNS %s 服务端: %s", "Connected to DNS %s server: %s"), strings.ToUpper(cfg.Transport), peer), false)
	if cfg.PollEnabled {
		c.startPoll(cfg.PollIntervalMs)
	}
	c.emitStatus(true)
	return nil
}

func (c *Client) Stop() error {
	c.stopPoll()
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	tc := c.tcpCli
	c.tcpCli = nil
	au := c.activeUDP
	c.activeUDP = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if au != nil {
		_ = au.Close()
	}
	if tc != nil {
		tc.Stop(nil)
	}
	c.logSys("STOP", core.Tr("DNS 客户端已停止", "DNS client stopped"), false)
	c.emitStatus(true)
	return nil
}

// Reconnect drops the active TCP/DoT connection and triggers an immediate retry.
func (c *Client) Reconnect() error {
	c.mu.RLock()
	cfg := c.cfg
	tc := c.tcpCli
	c.mu.RUnlock()
	if cfg.Transport == "udp" {
		return errors.New(core.Tr("UDP 模式无持久连接，无需重连", "UDP mode is connectionless; reconnect is not applicable"))
	}
	if tc == nil {
		return errors.New(core.Tr("DNS 客户端未启动", "DNS client not started"))
	}
	return tc.Reconnect()
}

func (c *Client) SetPoll(enabled bool, intervalMs int) {
	if intervalMs < 200 {
		intervalMs = 200
	} else if intervalMs > 3600000 {
		intervalMs = 3600000
	}
	c.mu.Lock()
	c.cfg.PollEnabled = enabled
	c.cfg.PollIntervalMs = intervalMs
	running := c.running
	c.mu.Unlock()

	c.stopPoll()
	if enabled && running {
		c.startPoll(intervalMs)
	}
	c.emitStatus(true)
}

func (c *Client) startPoll(intervalMs int) {
	c.mu.Lock()
	if !c.running || c.pollRunning {
		c.mu.Unlock()
		return
	}
	ch := make(chan struct{})
	c.pollStopCh = ch
	c.pollRunning = true
	c.pollWg.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.pollWg.Done()
		for {
			timer := time.NewTimer(time.Duration(intervalMs) * time.Millisecond)
			select {
			case <-ch:
				timer.Stop()
				return
			case <-timer.C:
			}
			cfg := c.GetConfig()
			_, _ = c.Query(QueryParams{Name: cfg.DefaultName, Type: cfg.DefaultType, Class: cfg.DefaultClass})
		}
	}()
}

func (c *Client) stopPoll() {
	c.mu.Lock()
	if !c.pollRunning {
		c.mu.Unlock()
		return
	}
	ch := c.pollStopCh
	c.pollStopCh = nil
	c.pollRunning = false
	c.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	c.pollWg.Wait()
}

func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.history = nil
	c.latest = nil
	c.mu.Unlock()
	c.emitStatus(true)
}

func (c *Client) allocTxID() uint16 {
	return uint16(c.nextTxID.Add(1) & 0xFFFF)
}

func (c *Client) Query(p QueryParams) (QueryResult, error) {
	cfg := c.GetConfig()
	c.mu.RLock()
	running := c.running
	tc := c.tcpCli
	c.mu.RUnlock()
	if !running {
		return QueryResult{}, errors.New(core.Tr("DNS 客户端未启动", "DNS client not started"))
	}

	qname := strings.TrimSpace(p.Name)
	if qname == "" {
		qname = cfg.DefaultName
	}
	qname = NormalizeDomainName(qname)
	qtypeStr := strings.TrimSpace(p.Type)
	if qtypeStr == "" {
		qtypeStr = cfg.DefaultType
	}
	qtype, err := ParseType(qtypeStr)
	if err != nil {
		return QueryResult{}, err
	}
	qclassStr := strings.TrimSpace(p.Class)
	if qclassStr == "" {
		qclassStr = cfg.DefaultClass
	}
	qclass, err := ParseClass(qclassStr)
	if err != nil {
		return QueryResult{}, err
	}
	rd := cfg.RecursionDesired
	if p.RD != nil {
		rd = *p.RD
	}
	useEDNS := cfg.UseEDNS0
	if p.UseEDNS0 != nil {
		useEDNS = *p.UseEDNS0
	}
	ednsSize := cfg.EDNSPayloadSize
	if p.EDNSPayloadSize >= MaxUDPPayloadStd {
		ednsSize = p.EDNSPayloadSize
	}

	txID := c.allocTxID()
	msg := &Message{
		Header: Header{
			ID:     txID,
			Opcode: OpcodeQuery,
			RD:     rd,
		},
		Questions: []Question{{Name: qname, Type: qtype, Class: qclass}},
	}
	if useEDNS {
		msg.Additional = []ResourceRecord{MakeOPT(ednsSize, false)}
	}
	reqBytes, err := EncodeMessage(msg, false)
	if err != nil {
		return QueryResult{}, err
	}

	res := QueryResult{
		ID:        txID,
		Time:      time.Now().Format("15:04:05.000"),
		Peer:      net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		Transport: strings.ToUpper(cfg.Transport),
		QName:     qname,
		QType:     TypeName(qtype),
		QClass:    ClassName(qclass),
		RD:        rd,
	}

	start := time.Now()
	var respPayload []byte
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond

	if cfg.Transport == "udp" {
		respPayload, err = c.exchangeUDP(res.Peer, reqBytes, timeout)
		if err != nil {
			res.Error = err.Error()
			res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
			c.record(res)
			return res, err
		}
		if respMsg, derr := DecodeMessage(respPayload); derr == nil && respMsg.Header.TC && cfg.AutoFallbackTCP {
			c.logSys("INFO", fmt.Sprintf(core.Tr("收到 TC=1 截断应答，自动回退 TCP 重试 (%s)", "Received TC=1 truncated reply; retrying over TCP (%s)"), res.Peer), false)
			tcpResp, terr := c.exchangeOneShotTCP(res.Peer, reqBytes, timeout)
			if terr == nil {
				respPayload = tcpResp
				res.FallbackUsed = true
				res.Transport = "UDP->TCP"
			}
		}
	} else {
		if tc == nil {
			err = errors.New(core.Tr("连接未建立或已断开", "Connection not established or disconnected"))
			res.Error = err.Error()
			c.record(res)
			return res, err
		}
		framed := make([]byte, 2+len(reqBytes))
		binary.BigEndian.PutUint16(framed[0:2], uint16(len(reqBytes)))
		copy(framed[2:], reqBytes)
		respFramed, rerr := tc.RoundTrip(framed, timeout, func(peer string) {
			c.totalTx.Add(1)
			c.logTCPFrame(core.DirTX, peer, framed)
		})
		if rerr != nil {
			c.totalErr.Add(1)
			res.Error = rerr.Error()
			res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
			c.record(res)
			return res, rerr
		}
		c.totalRx.Add(1)
		c.logTCPFrame(core.DirRX, res.Peer, respFramed)
		if len(respFramed) < 2 {
			err = errors.New(core.Tr("DNS/TCP 响应过短", "DNS/TCP response too short"))
			res.Error = err.Error()
			c.record(res)
			return res, err
		}
		respPayload = respFramed[2:]
	}

	res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
	lim := respPayload
	if len(lim) > 128 {
		lim = respPayload[:128]
	}
	res.RawHex = strings.ToUpper(hex.EncodeToString(lim))

	respMsg, derr := DecodeMessage(respPayload)
	if derr != nil {
		c.totalErr.Add(1)
		res.Error = derr.Error()
		c.record(res)
		return res, derr
	}
	res.ID = respMsg.Header.ID
	res.RCode = respMsg.Header.RCode
	res.RCodeName = RCodeName(respMsg.Header.RCode)
	res.RCodeText = RCodeText(respMsg.Header.RCode)
	res.AA = respMsg.Header.AA
	res.TC = respMsg.Header.TC
	res.RD = respMsg.Header.RD
	res.RA = respMsg.Header.RA
	res.AD = respMsg.Header.AD
	res.CD = respMsg.Header.CD
	if opt, idx := respMsg.FindOPT(); idx >= 0 {
		res.EDNS = true
		res.EDNSPayload = opt.Class
	}
	if respMsg.Header.ID != txID {
		res.Error = fmt.Sprintf(core.Tr("事务 ID 不匹配: 发送=0x%04X 收到=0x%04X", "Transaction ID mismatch: sent=0x%04X got=0x%04X"), txID, respMsg.Header.ID)
	}
	res.Answers = rrsToViews(respMsg.Answers)
	res.Authority = rrsToViews(respMsg.Authority)
	res.Additional = rrsToViews(respMsg.Additional)

	c.record(res)
	c.emitStatus(true)
	return res, nil
}

func (c *Client) exchangeUDP(addr string, reqBytes []byte, timeout time.Duration) ([]byte, error) {
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		c.totalErr.Add(1)
		return nil, err
	}
	c.mu.Lock()
	c.activeUDP = conn
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.activeUDP == conn {
			c.activeUDP = nil
		}
		c.mu.Unlock()
		_ = conn.Close()
	}()

	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(reqBytes); err != nil {
		c.totalErr.Add(1)
		return nil, err
	}
	c.totalTx.Add(1)
	c.logUDPFrame(core.DirTX, raddr.String(), reqBytes)

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		c.totalErr.Add(1)
		return nil, fmt.Errorf(core.Tr("等待 DNS UDP 应答超时/失败: %w", "Timed out / failed waiting for DNS UDP reply: %w"), err)
	}
	resp := append([]byte(nil), buf[:n]...)
	c.totalRx.Add(1)
	c.logUDPFrame(core.DirRX, raddr.String(), resp)
	return resp, nil
}

func (c *Client) exchangeOneShotTCP(addr string, reqBytes []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		c.totalErr.Add(1)
		return nil, err
	}
	defer conn.Close()

	framed := make([]byte, 2+len(reqBytes))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(reqBytes)))
	copy(framed[2:], reqBytes)
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(framed); err != nil {
		c.totalErr.Add(1)
		return nil, err
	}
	c.totalTx.Add(1)
	c.logTCPFrame(core.DirTX, addr, framed)

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	respFramed, err := ReadTCPFrame(conn)
	if err != nil {
		c.totalErr.Add(1)
		return nil, err
	}
	c.totalRx.Add(1)
	c.logTCPFrame(core.DirRX, addr, respFramed)
	return respFramed[2:], nil
}

// SendRawHex sends an arbitrary DNS packet hex string over the active transport.
func (c *Client) SendRawHex(hexStr string) error {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("HEX 报文不能为空", "HEX packet cannot be empty"))
	}
	cfg := c.GetConfig()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond

	if cfg.Transport == "udp" {
		_, err = c.exchangeUDP(addr, raw, timeout)
		c.emitStatus(true)
		return err
	}
	c.mu.RLock()
	tc := c.tcpCli
	c.mu.RUnlock()
	if tc == nil {
		return errors.New(core.Tr("连接未建立或已断开", "Connection not established or disconnected"))
	}
	framed := make([]byte, 2+len(raw))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(raw)))
	copy(framed[2:], raw)
	respFramed, err := tc.RoundTrip(framed, timeout, func(peer string) {
		c.totalTx.Add(1)
		c.logTCPFrame(core.DirTX, peer, framed)
	})
	if err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalRx.Add(1)
	c.logTCPFrame(core.DirRX, addr, respFramed)
	c.emitStatus(true)
	return nil
}

func rrsToViews(list []ResourceRecord) []RRView {
	out := make([]RRView, 0, len(list))
	for _, rr := range list {
		out = append(out, RRView{
			Name:  rr.Name,
			Type:  TypeName(rr.Type),
			Class: ClassName(rr.Class),
			TTL:   rr.TTL,
			Value: FormatRRValue(rr),
		})
	}
	return out
}

func (c *Client) record(res QueryResult) {
	c.mu.Lock()
	cp := res
	c.latest = &cp
	c.history = append([]QueryResult{cp}, c.history...)
	if len(c.history) > maxClientHistory {
		c.history = c.history[:maxClientHistory]
	}
	if res.Error != "" {
		c.lastError = res.Error
	}
	c.mu.Unlock()
}

func (c *Client) logUDPFrame(dir core.Direction, peer string, raw []byte) {
	sum, fc, fields, isErr := DescribeMessageFields(raw)
	if c.host == nil {
		return
	}
	lim := raw
	if len(lim) > 128 {
		lim = raw[:128]
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(hex.EncodeToString(lim)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logTCPFrame(dir core.Direction, peer string, framed []byte) {
	sum, fc, fields, isErr := DescribeTCPFrameFields(framed)
	if c.host == nil {
		return
	}
	lim := framed
	if len(lim) > 128 {
		lim = framed[:128]
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(hex.EncodeToString(lim)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      "dns-client",
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) SnapshotMap() map[string]any {
	st := c.Status()
	c.mu.RLock()
	cfg := c.cfg
	running := c.running
	var latest *QueryResult
	if c.latest != nil {
		cp := *c.latest
		latest = &cp
	}
	hist := make([]QueryResult, len(c.history))
	copy(hist, c.history)
	c.mu.RUnlock()
	return map[string]any{
		"running": running,
		"config":  cfg,
		"status":  st,
		"latest":  latest,
		"history": hist,
	}
}

func (c *Client) emitStatus(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-c.lastEmitAt.Load() < 80 {
		return
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("dns:client", c.SnapshotMap())
}
