package sip

import (
	"bufio"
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
	Host             string `json:"host"`
	Port             int    `json:"port"`
	Transport        string `json:"transport"` // "udp" | "tcp"
	Domain           string `json:"domain"`
	UserName         string `json:"userName"`
	Password         string `json:"password"`
	RequestTimeoutMs int    `json:"requestTimeoutMs"`
	AutoReconnect    bool   `json:"autoReconnect"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:             "127.0.0.1",
		Port:             DefaultPort,
		Transport:        "udp",
		Domain:           "protosim.local",
		UserName:         "1001",
		Password:         "sip1001",
		RequestTimeoutMs: 5000,
		AutoReconnect:    true,
	}
}

type ClientStatus struct {
	State      string `json:"state"`
	RemoteAddr string `json:"remoteAddr"`
	Transport  string `json:"transport"`
	Registered bool   `json:"registered"`
	CallState  string `json:"callState"` // "idle" | "ringing" | "established"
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

	cseq    atomic.Int32
	ioMu    sync.Mutex
	pollsMu sync.RWMutex
	polls   []PollTask
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped", callState: "idle"}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:      c.state,
		RemoteAddr: net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port)),
		Transport:  strings.ToUpper(c.cfg.Transport),
		Registered: c.regOK,
		CallState:  c.callState,
		CallID:     c.callID,
		LastError:  c.lastError,
	}
}

func (c *Client) ListPolls() []PollTask {
	c.pollsMu.RLock()
	defer c.pollsMu.RUnlock()
	return append([]PollTask(nil), c.polls...)
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	c.pollsMu.Lock()
	c.polls = append([]PollTask(nil), tasks...)
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.Transport != "tcp" {
		cfg.Transport = "udp"
	}
	if cfg.Domain == "" {
		cfg.Domain = "protosim.local"
	}
	if cfg.RequestTimeoutMs <= 0 {
		cfg.RequestTimeoutMs = 5000
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	var uconn *net.UDPConn
	var tconn net.Conn
	var tr *bufio.Reader
	if cfg.Transport == "tcp" {
		tc, err := net.DialTimeout("tcp", addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
		if err != nil {
			return err
		}
		tconn = tc
		tr = bufio.NewReader(tc)
	} else {
		ra, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		uc, err := net.DialUDP("udp", nil, ra)
		if err != nil {
			return err
		}
		uconn = uc
	}
	c.mu.Lock()
	c.cfg = cfg
	c.udpConn = uconn
	c.tcpConn = tconn
	c.tcpReader = tr
	c.running = true
	c.state = "connected"
	c.callState = "idle"
	c.regOK = false
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.mu.Unlock()
	c.host.Emit("sip:client_status", c.Status())
	c.wg.Add(1)
	go c.pollLoop()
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
	c.host.Emit("sip:client_status", c.Status())
	return nil
}

func (c *Client) baseRequest(method, uri, to, callID string, cseq int, body, contentType string) Message {
	c.mu.RLock()
	cfg := c.cfg
	local := "127.0.0.1:5060"
	if cfg.Transport == "udp" && c.udpConn != nil {
		local = c.udpConn.LocalAddr().String()
	} else if cfg.Transport == "tcp" && c.tcpConn != nil {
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
		_, err = tc.Write(raw)
	} else if uc != nil {
		_, err = uc.Write(raw)
	} else {
		return errors.New("SIP 客户端未启动")
	}
	if err == nil {
		c.host.Log(core.FrameLog{Direction: core.DirTX, FC: m.Method, Summary: formatSummary(m)})
	}
	return err
}

func (c *Client) readOne(timeout time.Duration) (Message, error) {
	c.mu.RLock()
	uc, tc, tr := c.udpConn, c.tcpConn, c.tcpReader
	c.mu.RUnlock()
	if tc != nil {
		_ = tc.SetReadDeadline(time.Now().Add(timeout))
		m, _, err := readTCPMessage(tr)
		if err == nil {
			c.host.Log(core.FrameLog{Direction: core.DirRX, FC: fmt.Sprintf("%d", m.StatusCode), Summary: formatSummary(m), IsError: m.StatusCode >= 400})
		}
		return m, err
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
			c.host.Log(core.FrameLog{Direction: core.DirRX, FC: fmt.Sprintf("%d", m.StatusCode), Summary: formatSummary(m), IsError: m.StatusCode >= 400})
		}
		return m, err
	}
	return Message{}, errors.New("SIP 客户端未启动")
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
		if resp.StatusCode < 200 {
			prov = append(prov, resp.StatusCode)
			continue
		}
		return resp, prov, nil
	}
}

func (c *Client) Register(expires int) (map[string]any, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if expires == 0 {
		// explicit 0 allowed for unregister; negative means default 3600
	} else if expires < 0 {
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
		chal := parseAuthParams(resp.Get("WWW-Authenticate"))
		realm := chal["realm"]
		nonce := chal["nonce"]
		qop := chal["qop"]
		if strings.Contains(qop, ",") {
			qop = "auth"
		}
		nc := "00000001"
		cnonce := randHex(4)
		dig := computeDigestResponse(cfg.UserName, realm, cfg.Password, "REGISTER", uri, nonce, nc, cnonce, qop)
		req2 := c.baseRequest("REGISTER", uri, aor, callID, int(c.cseq.Add(1)), "", "")
		req2.Set("Expires", strconv.Itoa(expires))
		authHdr := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=MD5`, cfg.UserName, realm, nonce, uri, dig)
		if qop != "" {
			authHdr += fmt.Sprintf(`, qop=%s, nc=%s, cnonce="%s"`, qop, nc, cnonce)
		}
		req2.Set("Authorization", authHdr)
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
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason, "allow": resp.Get("Allow")}, nil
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
	c.callID = callID
	c.callFrom = req.Get("From")
	c.callTo = req.Get("To")
	c.callURI = target
	c.callCSeq = cseq
	c.callState = "ringing"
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
		return nil, errors.New("无正在呼叫的事务")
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
		return nil, errors.New("无活动通话")
	}
	req := c.baseRequest("BYE", uri, to, id, int(c.cseq.Add(1)), "", "")
	req.Set("From", from)
	resp, _, err := c.transceiveFinal(req)
	c.mu.Lock()
	c.callState = "idle"
	c.callID = ""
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
