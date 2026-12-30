package sip

import (
	"bufio"
	"crypto/tls"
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

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "udp" | "tcp" | "tls"
	Domain              string `json:"domain"`
	UserName            string `json:"userName"`
	Password            string `json:"password"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host: "127.0.0.1", Port: DefaultPort, Transport: "udp", Domain: "protosim.local",
		UserName: "1001", Password: "sip1001", RequestTimeoutMs: 5000, AutoReconnect: true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

type ClientStatus struct {
	State      string `json:"state"`
	RemoteAddr string `json:"remoteAddr"`
	Transport  string `json:"transport"`
	Registered bool   `json:"registered"`
	CallState  string `json:"callState"`
	CallID     string `json:"callId"`
	LastError  string `json:"lastError"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Target     string `json:"target"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type sipRxEvent struct {
	msg Message
	err error
}

type Client struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ClientConfig
	running   bool
	udpConn   *net.UDPConn
	tcpConn   net.Conn
	tcpReader *bufio.Reader
	state     string
	regOK     bool
	callState string
	callID    string
	callFrom  string
	callTo    string
	callURI   string
	callCSeq  int
	lastError string

	cseq        atomic.Int32
	ioMu        sync.Mutex
	writeMu     sync.Mutex
	rxCh        chan sipRxEvent
	reconnectCh chan bool
	pollsMu     sync.RWMutex
	polls       []PollTask
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped", callState: "idle"}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State: c.state, RemoteAddr: net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port)),
		Transport: strings.ToUpper(c.cfg.Transport), Registered: c.regOK,
		CallState: c.callState, CallID: c.callID, LastError: c.lastError,
	}
}

func (c *Client) ListPolls() []PollTask { c.pollsMu.RLock(); defer c.pollsMu.RUnlock(); return append([]PollTask(nil), c.polls...) }
func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	c.pollsMu.Lock()
	c.polls = append([]PollTask(nil), tasks...)
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func dialSIPStream(tr, addr string, timeout time.Duration) (net.Conn, *bufio.Reader, error) {
	if tr == "tls" {
		tc, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			return nil, nil, err
		}
		return tc, bufio.NewReader(tc), nil
	}
	tc, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, nil, err
	}
	return tc, bufio.NewReader(tc), nil
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	tr := strings.ToLower(cfg.Transport)
	if tr != "tcp" && tr != "tls" {
		tr = "udp"
	}
	cfg.Transport = tr
	if cfg.Domain == "" {
		cfg.Domain = "protosim.local"
	}
	if cfg.RequestTimeoutMs <= 0 {
		cfg.RequestTimeoutMs = 5000
	}
	cfg.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	var uconn *net.UDPConn
	var tconn net.Conn
	var r *bufio.Reader
	switch tr {
	case "tls", "tcp":
		tc, br, err := dialSIPStream(tr, addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
		if err != nil {
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 SIP/%s 服务端 %s 失败: %v", "Failed to connect to SIP/%s server %s: %v"), strings.ToUpper(tr), addr, err), IsError: true})
			return err
		}
		tconn = tc
		r = br
	default:
		ra, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("解析 SIP/UDP 地址 %s 失败: %v", "Failed to resolve SIP/UDP address %s: %v"), addr, err), IsError: true})
			return err
		}
		uc, err := net.DialUDP("udp", nil, ra)
		if err != nil {
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 SIP/UDP 服务端 %s 失败: %v", "Failed to connect to SIP/UDP server %s: %v"), addr, err), IsError: true})
			return err
		}
		uconn = uc
	}
	stopCh := make(chan struct{})
	var rxCh chan sipRxEvent
	var rch chan bool
	if tconn != nil {
		rxCh = make(chan sipRxEvent, 16)
		rch = make(chan bool, 1)
	}
	c.mu.Lock()
	c.cfg = cfg
	c.udpConn = uconn
	c.tcpConn = tconn
	c.tcpReader = r
	c.running = true
	c.state = core.ConnStateConnected
	c.callState = "idle"
	c.regOK = false
	c.lastError = ""
	c.stopCh = stopCh
	c.rxCh = rxCh
	c.reconnectCh = rch
	c.mu.Unlock()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("SIP 客户端已连接到 %s (%s)", "SIP client connected to %s (%s)"), addr, strings.ToUpper(tr))})
	c.host.Emit("sip:client_status", c.Status())
	if tconn != nil {
		c.wg.Add(3)
		go c.readStreamLoop(tconn, r, addr, stopCh, rxCh)
		go c.reconnectLoop(stopCh, rch)
	} else {
		c.wg.Add(1)
	}
	go c.pollLoop()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.cfg.Transport == "udp" || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("当前非运行中的 SIP TCP/TLS 会话", "No active SIP TCP/TLS session running"))
	}
	tc := c.tcpConn
	c.tcpConn = nil
	c.tcpReader = nil
	c.regOK = false
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()
	if tc != nil {
		_ = tc.Close()
	}
	c.host.Emit("sip:client_status", c.Status())
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) markStreamDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.tcpConn != conn || c.tcpConn == nil {
		c.mu.Unlock()
		return
	}
	old := c.tcpConn
	peer := net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
	c.tcpConn = nil
	c.tcpReader = nil
	c.regOK = false
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rxCh := c.rxCh
	rch := c.reconnectCh
	c.mu.Unlock()
	_ = old.Close()
	if rxCh != nil {
		select {
		case rxCh <- sipRxEvent{err: err}:
		default:
		}
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("与 SIP/%s 服务端 %s 的连接已断开: %v", "Disconnected from SIP/%s server %s: %v"), strings.ToUpper(c.GetConfig().Transport), peer, err), IsError: true})
	c.host.Emit("sip:client_status", c.Status())
	if autoRec && rch != nil {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) readStreamLoop(conn net.Conn, r *bufio.Reader, peer string, stopCh chan struct{}, rxCh chan sipRxEvent) {
	defer c.wg.Done()
	for {
		m, raw, err := readTCPMessage(r)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markStreamDisconnected(conn, err)
			return
		}
		if len(raw) == 0 {
			raw = m.Encode()
		}
		c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("%d", m.StatusCode), Summary: formatSummary(m), RawHex: formatHexBytes(raw), Fields: DescribeSIPFields(m), IsError: m.StatusCode >= 400})
		select {
		case rxCh <- sipRxEvent{msg: m}:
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
			running, connected, cfg := c.running, c.tcpConn != nil, c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !(manual && first) {
				interval := time.Duration(core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)) * time.Millisecond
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
			running, connected, cfg = c.running, c.tcpConn != nil, c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !cfg.AutoReconnect && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.host.Emit("sip:client_status", c.Status())
				break
			}
			manual = false
			addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			tc, br, err := dialSIPStream(cfg.Transport, addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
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
				c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "RECONNECT", Summary: fmt.Sprintf(core.Tr("重连 SIP/%s %s 失败: %v", "Failed to reconnect SIP/%s %s: %v"), strings.ToUpper(cfg.Transport), addr, err), IsError: true})
				c.host.Emit("sip:client_status", c.Status())
				if !cfg.AutoReconnect {
					break
				}
				continue
			}
			rxCh := make(chan sipRxEvent, 16)
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = tc.Close()
				return
			}
			c.tcpConn = tc
			c.tcpReader = br
			c.rxCh = rxCh
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readStreamLoop(tc, br, addr, stopCh, rxCh)
			c.mu.Unlock()
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "RECONNECT", Summary: fmt.Sprintf(core.Tr("重新连接 SIP/%s 成功: %s", "Reconnected SIP/%s: %s"), strings.ToUpper(cfg.Transport), addr)})
			c.host.Emit("sip:client_status", c.Status())
			break
		}
	}
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	close(c.stopCh)
	uc, tc := c.udpConn, c.tcpConn
	c.udpConn, c.tcpConn, c.tcpReader = nil, nil, nil
	c.state = "stopped"
	c.regOK = false
	c.callState = "idle"
	c.mu.Unlock()
	if uc != nil {
		_ = uc.Close()
	}
	if tc != nil {
		_ = tc.Close()
	}
	c.wg.Wait()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("SIP 客户端已断开并停止", "SIP client disconnected and stopped")})
	c.host.Emit("sip:client_status", c.Status())
	return nil
}

func (c *Client) baseRequest(method, uri, to, callID string, cseq int, body, contentType string) Message {
	c.mu.RLock()
	cfg := c.cfg
	local := "127.0.0.1:5060"
	if cfg.Transport == "udp" && c.udpConn != nil {
		local = c.udpConn.LocalAddr().String()
	} else if c.tcpConn != nil {
		local = c.tcpConn.LocalAddr().String()
	}
	c.mu.RUnlock()
	if to == "" {
		to = fmt.Sprintf("<%s>", uri)
	}
	m := Message{Method: method, URI: uri, Body: body}
	m.Add("Via", fmt.Sprintf("SIP/2.0/%s %s;branch=z9hG4bK%s", strings.ToUpper(cfg.Transport), local, randHex(6)))
	m.Set("Max-Forwards", "70")
	m.Set("From", fmt.Sprintf("<sip:%s@%s>;tag=%s", cfg.UserName, cfg.Domain, randHex(5)))
	m.Set("To", to)
	m.Set("Call-ID", callID)
	m.Set("CSeq", fmt.Sprintf("%d %s", cseq, method))
	m.Set("Contact", fmt.Sprintf("<sip:%s@%s>", cfg.UserName, local))
	m.Set("Supported", "100rel, timer")
	if contentType != "" {
		m.Set("Content-Type", contentType)
	}
	return m
}

func (c *Client) sendRaw(m Message) error {
	c.mu.RLock()
	uc, tc := c.udpConn, c.tcpConn
	c.mu.RUnlock()
	raw := m.Encode()
	var err error
	if tc != nil {
		c.writeMu.Lock()
		_ = tc.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err = tc.Write(raw)
		_ = tc.SetWriteDeadline(time.Time{})
		c.writeMu.Unlock()
		if err != nil {
			c.markStreamDisconnected(tc, err)
			return err
		}
	} else if uc != nil {
		_, err = uc.Write(raw)
	} else {
		return errors.New(core.Tr("SIP 客户端未连接", "SIP client is not connected"))
	}
	if err == nil {
		c.host.Log(core.FrameLog{Direction: core.DirTX, FC: m.Method, Summary: formatSummary(m), RawHex: formatHexBytes(raw), Fields: DescribeSIPFields(m)})
	}
	return err
}

func (c *Client) readOne(timeout time.Duration) (Message, error) {
	c.mu.RLock()
	uc, tc, rxCh, stopCh := c.udpConn, c.tcpConn, c.rxCh, c.stopCh
	c.mu.RUnlock()
	if tc != nil && rxCh != nil {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case ev := <-rxCh:
			return ev.msg, ev.err
		case <-timer.C:
			return Message{}, errors.New(core.Tr("SIP TCP/TLS 等待应答超时", "Timed out waiting for SIP TCP/TLS response"))
		case <-stopCh:
			return Message{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
		}
	}
	if uc != nil {
		_ = uc.SetReadDeadline(time.Now().Add(timeout))
		buf := make([]byte, 65535)
		n, err := uc.Read(buf)
		if err != nil {
			return Message{}, err
		}
		m, err := parseMessage(buf[:n])
		if err == nil {
			c.host.Log(core.FrameLog{Direction: core.DirRX, FC: fmt.Sprintf("%d", m.StatusCode), Summary: formatSummary(m), RawHex: formatHexBytes(buf[:n]), Fields: DescribeSIPFields(m), IsError: m.StatusCode >= 400})
		}
		return m, err
	}
	return Message{}, errors.New(core.Tr("SIP 客户端未连接", "SIP client is not connected"))
}

func (c *Client) transceiveFinal(m Message) (Message, []int, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if err := c.sendRaw(m); err != nil {
		return Message{}, nil, err
	}
	var prov []int
	for {
		resp, err := c.readOne(timeout)
		if err != nil {
			return Message{}, prov, err
		}
		if !resp.IsResponse {
			continue // ignore server-initiated NOTIFY during RPC wait
		}
		if resp.StatusCode < 200 {
			prov = append(prov, resp.StatusCode)
			// Auto-send RFC 3262 PRACK if 180/183 requires 100rel!
			if resp.StatusCode > 100 && strings.Contains(strings.ToLower(resp.Get("Require")), "100rel") && resp.Get("RSeq") != "" {
				prack := c.baseRequest("PRACK", m.URI, resp.Get("To"), m.Get("Call-ID"), int(c.cseq.Add(1)), "", "")
				prack.Set("From", m.Get("From"))
				prack.Set("RAck", fmt.Sprintf("%s %s", resp.Get("RSeq"), resp.Get("CSeq")))
				_ = c.sendRaw(prack)
			}
			continue
		}
		return resp, prov, nil
	}
}

func (c *Client) buildDigestHeader(chalHeader, method, uri string) string {
	c.mu.RLock()
	user, pass := c.cfg.UserName, c.cfg.Password
	c.mu.RUnlock()
	chal := parseAuthParams(chalHeader)
	realm, nonce, qop := chal["realm"], chal["nonce"], chal["qop"]
	if strings.Contains(qop, ",") {
		qop = "auth"
	}
	nc, cnonce := "00000001", randHex(4)
	dig := computeDigestResponse(user, realm, pass, method, uri, nonce, nc, cnonce, qop)
	hdr := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=MD5`, user, realm, nonce, uri, dig)
	if qop != "" {
		hdr += fmt.Sprintf(`, qop=%s, nc=%s, cnonce="%s"`, qop, nc, cnonce)
	}
	return hdr
}

func (c *Client) Register(expires int) (map[string]any, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if expires < 0 {
		expires = 3600
	}
	uri := "sip:" + cfg.Domain
	aor := fmt.Sprintf("<sip:%s@%s>", cfg.UserName, cfg.Domain)
	callID := randHex(8) + "@" + cfg.Domain
	req := c.baseRequest("REGISTER", uri, aor, callID, int(c.cseq.Add(1)), "", "")
	req.Set("Expires", strconv.Itoa(expires))
	resp, _, err := c.transceiveFinal(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 401 {
		req2 := c.baseRequest("REGISTER", uri, aor, callID, int(c.cseq.Add(1)), "", "")
		req2.Set("Expires", strconv.Itoa(expires))
		req2.Set("Authorization", c.buildDigestHeader(resp.Get("WWW-Authenticate"), "REGISTER", uri))
		resp, _, err = c.transceiveFinal(req2)
		if err != nil {
			return nil, err
		}
	}
	ok := resp.StatusCode == 200
	c.mu.Lock()
	c.regOK = ok && expires > 0
	c.mu.Unlock()
	c.host.Emit("sip:client_status", c.Status())
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason, "registered": ok && expires > 0}, nil
}

func (c *Client) Options(target string) (map[string]any, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if strings.TrimSpace(target) == "" {
		target = "sip:" + cfg.Domain
	}
	req := c.baseRequest("OPTIONS", target, "", randHex(8)+"@"+cfg.Domain, int(c.cseq.Add(1)), "", "")
	resp, _, err := c.transceiveFinal(req)
	if err != nil {
		return nil, err
	}
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason, "allow": resp.Get("Allow"), "supported": resp.Get("Supported")}, nil
}

func (c *Client) SendMessage(target, body string) (map[string]any, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if strings.TrimSpace(target) == "" {
		target = fmt.Sprintf("sip:1002@%s", cfg.Domain)
	}
	req := c.baseRequest("MESSAGE", target, "", randHex(8)+"@"+cfg.Domain, int(c.cseq.Add(1)), body, "text/plain")
	resp, _, err := c.transceiveFinal(req)
	if err != nil {
		return nil, err
	}
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason}, nil
}

func (c *Client) SendInfo(body string) (map[string]any, error) {
	c.mu.RLock()
	id, from, to, uri := c.callID, c.callFrom, c.callTo, c.callURI
	if uri == "" {
		uri = "sip:1002@" + c.cfg.Domain
	}
	if id == "" {
		id = randHex(8) + "@" + c.cfg.Domain
	}
	c.mu.RUnlock()
	req := c.baseRequest("INFO", uri, to, id, int(c.cseq.Add(1)), body, "application/dtmf-relay")
	if from != "" {
		req.Set("From", from)
	}
	resp, _, err := c.transceiveFinal(req)
	if err != nil {
		return nil, err
	}
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason}, nil
}

func (c *Client) Subscribe(event string, expires int) (map[string]any, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if event == "" {
		event = "presence"
	}
	uri := "sip:1002@" + cfg.Domain
	req := c.baseRequest("SUBSCRIBE", uri, "", randHex(8)+"@"+cfg.Domain, int(c.cseq.Add(1)), "", "")
	req.Set("Event", event)
	req.Set("Expires", strconv.Itoa(expires))
	resp, _, err := c.transceiveFinal(req)
	if err != nil {
		return nil, err
	}
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason}, nil
}

func (c *Client) Refer(referTo string) (map[string]any, error) {
	c.mu.RLock()
	id, from, to, uri := c.callID, c.callFrom, c.callTo, c.callURI
	if uri == "" {
		uri = "sip:1002@" + c.cfg.Domain
	}
	if id == "" {
		id = randHex(8) + "@" + c.cfg.Domain
	}
	c.mu.RUnlock()
	req := c.baseRequest("REFER", uri, to, id, int(c.cseq.Add(1)), "", "")
	if from != "" {
		req.Set("From", from)
	}
	req.Set("Refer-To", referTo)
	resp, _, err := c.transceiveFinal(req)
	if err != nil {
		return nil, err
	}
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason}, nil
}

func (c *Client) HoldOrResume(hold bool) (map[string]any, error) {
	c.mu.RLock()
	id, from, to, uri := c.callID, c.callFrom, c.callTo, c.callURI
	c.mu.RUnlock()
	if id == "" {
		return nil, errors.New(core.Tr("无活动通话", "No active call"))
	}
	dir := "sendrecv"
	if hold {
		dir = "sendonly"
	}
	cseq := int(c.cseq.Add(1))
	req := c.baseRequest("INVITE", uri, to, id, cseq, buildSDPWithDir("127.0.0.1", 40002, dir), "application/sdp")
	req.Set("From", from)
	resp, _, err := c.transceiveFinal(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 200 {
		ack := c.baseRequest("ACK", uri, resp.Get("To"), id, cseq, "", "")
		ack.Set("From", from)
		_ = c.sendRaw(ack)
	}
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason, "sdp": resp.Body}, nil
}

func (c *Client) Invite(target string) (map[string]any, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if strings.TrimSpace(target) == "" {
		target = fmt.Sprintf("sip:1002@%s", cfg.Domain)
	}
	callID := randHex(8) + "@" + cfg.Domain
	cseq := int(c.cseq.Add(1))
	req := c.baseRequest("INVITE", target, "", callID, cseq, buildSDP("127.0.0.1", 40002), "application/sdp")
	c.mu.Lock()
	c.callID, c.callFrom, c.callTo, c.callURI, c.callCSeq, c.callState = callID, req.Get("From"), req.Get("To"), target, cseq, "ringing"
	c.mu.Unlock()
	c.host.Emit("sip:client_status", c.Status())

	resp, prov, err := c.transceiveFinal(req)
	if err != nil {
		c.mu.Lock()
		c.callState = "idle"
		c.mu.Unlock()
		c.host.Emit("sip:client_status", c.Status())
		return nil, err
	}
	if resp.StatusCode == 407 {
		cseq2 := int(c.cseq.Add(1))
		req2 := c.baseRequest("INVITE", target, "", callID, cseq2, buildSDP("127.0.0.1", 40002), "application/sdp")
		req2.Set("From", req.Get("From"))
		req2.Set("Proxy-Authorization", c.buildDigestHeader(resp.Get("Proxy-Authenticate"), "INVITE", target))
		cseq = cseq2
		c.mu.Lock()
		c.callCSeq = cseq2
		c.mu.Unlock()
		resp, prov, err = c.transceiveFinal(req2)
		if err != nil {
			return nil, err
		}
	}
	if resp.StatusCode == 200 {
		ack := c.baseRequest("ACK", target, resp.Get("To"), callID, cseq, "", "")
		ack.Set("From", req.Get("From"))
		_ = c.sendRaw(ack)
		c.mu.Lock()
		c.callTo = resp.Get("To")
		c.callState = "established"
		c.mu.Unlock()
	} else {
		c.mu.Lock()
		c.callState = "idle"
		c.mu.Unlock()
	}
	c.host.Emit("sip:client_status", c.Status())
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason, "provisionals": prov, "callId": callID, "sdp": resp.Body}, nil
}

func (c *Client) Cancel() (map[string]any, error) {
	c.mu.RLock()
	id, from, to, uri, cseq := c.callID, c.callFrom, c.callTo, c.callURI, c.callCSeq
	c.mu.RUnlock()
	if id == "" {
		return nil, errors.New(core.Tr("无正在呼叫的事务", "No outgoing call transaction in progress"))
	}
	req := c.baseRequest("CANCEL", uri, to, id, cseq, "", "")
	req.Set("From", from)
	c.mu.Lock()
	c.callState = "idle"
	c.mu.Unlock()
	c.host.Emit("sip:client_status", c.Status())
	err := c.sendRaw(req)
	return map[string]any{"sent": err == nil}, err
}

func (c *Client) Bye() (map[string]any, error) {
	c.mu.RLock()
	id, from, to, uri := c.callID, c.callFrom, c.callTo, c.callURI
	c.mu.RUnlock()
	if id == "" {
		return nil, errors.New(core.Tr("无活动通话", "No active call"))
	}
	req := c.baseRequest("BYE", uri, to, id, int(c.cseq.Add(1)), "", "")
	req.Set("From", from)
	resp, _, err := c.transceiveFinal(req)
	c.mu.Lock()
	c.callState, c.callID = "idle", ""
	c.mu.Unlock()
	c.host.Emit("sip:client_status", c.Status())
	if err != nil {
		return nil, err
	}
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason}, nil
}

func (c *Client) pollLoop() {
	defer c.wg.Done()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	last := make(map[string]time.Time)
	for {
		select {
		case <-c.stopCh:
			return
		case now := <-t.C:
			c.pollsMu.RLock()
			snap := append([]PollTask(nil), c.polls...)
			c.pollsMu.RUnlock()
			changed := false
			for i, task := range snap {
				if !task.Enabled {
					continue
				}
				iv := task.IntervalMs
				if iv < 200 {
					iv = 2000
				}
				if l, ok := last[task.ID]; ok && now.Sub(l) < time.Duration(iv)*time.Millisecond {
					continue
				}
				last[task.ID] = now
				res, err := c.Options(task.Target)
				c.pollsMu.Lock()
				if i < len(c.polls) && c.polls[i].ID == task.ID {
					c.polls[i].UpdatedAt = now.Format("15:04:05.000")
					if err != nil {
						c.polls[i].LastError = err.Error()
						c.polls[i].LastValue = ""
					} else {
						c.polls[i].LastError = ""
						c.polls[i].LastValue = fmt.Sprintf("%v %v", res["statusCode"], res["reason"])
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("sip:polls", c.ListPolls())
			}
		}
	}
}
