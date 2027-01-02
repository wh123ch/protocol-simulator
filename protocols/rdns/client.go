package rdns

import (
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
	"protosim/protocols/dns"
)

const maxClientHistory = 100

// RRView is a JSON/Wails-safe view of a decoded DNS resource record (zero []byte fields).
type RRView struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Class  string `json:"class"`
	TTL    uint32 `json:"ttl"`
	Value  string `json:"value"`
	IP     string `json:"ip,omitempty"`
}

// PTRResult captures one reverse DNS lookup result.
type PTRResult struct {
	ID           uint16   `json:"id"`
	Time         string   `json:"time"`
	Peer         string   `json:"peer"`
	Transport    string   `json:"transport"`
	FallbackUsed bool     `json:"fallbackUsed"`
	Input        string   `json:"input"`
	IP           string   `json:"ip"`
	Family       string   `json:"family"`
	ReverseName  string   `json:"reverseName"`
	QType        string   `json:"qtype"`
	RCode        uint8    `json:"rcode"`
	RCodeName    string   `json:"rcodeName"`
	RCodeText    string   `json:"rcodeText"`
	AA           bool     `json:"aa"`
	TC           bool     `json:"tc"`
	RD           bool     `json:"rd"`
	RA           bool     `json:"ra"`
	EDNS         bool     `json:"edns"`
	EDNSPayload  uint16   `json:"ednsPayload"`
	Delegated    bool     `json:"delegated"`
	CNAMEChain   []string `json:"cnameChain"`
	PTRTargets   []string `json:"ptrTargets"`
	Answers      []RRView `json:"answers"`
	Authority    []RRView `json:"authority"`
	Additional   []RRView `json:"additional"`
	LatencyMs    float64  `json:"latencyMs"`
	Error        string   `json:"error,omitempty"`
	RawHex       string   `json:"rawHex,omitempty"`
}

// FCrDNSCheck captures the forward lookup check for one PTR hostname.
type FCrDNSCheck struct {
	Hostname   string   `json:"hostname"`
	QueryType  string   `json:"queryType"`
	RCodeName  string   `json:"rcodeName"`
	ForwardIPs []string `json:"forwardIPs"`
	Matched    bool     `json:"matched"`
	LatencyMs  float64  `json:"latencyMs"`
	Error      string   `json:"error,omitempty"`
}

// FCrDNSResult captures the end-to-end Forward-Confirmed Reverse DNS verdict.
type FCrDNSResult struct {
	Time          string        `json:"time"`
	IP            string        `json:"ip"`
	Family        string        `json:"family"`
	ReverseName   string        `json:"reverseName"`
	PTRServer     string        `json:"ptrServer"`
	ForwardServer string        `json:"forwardServer"`
	ForwardType   string        `json:"forwardType"`
	Delegated     bool          `json:"delegated"`
	PTRTargets    []string      `json:"ptrTargets"`
	ForwardChecks []FCrDNSCheck `json:"forwardChecks"`
	Status        string        `json:"status"` // PASS | MISMATCH | NO_PTR | NO_FORWARD | ERROR
	StatusText    string        `json:"statusText"`
	Message       string        `json:"message"`
	LatencyMs     float64       `json:"latencyMs"`
}

// BatchScanResult summarizes a batch PTR scan over an IP range or CIDR.
type BatchScanResult struct {
	Spec      string      `json:"spec"`
	Time      string      `json:"time"`
	Total     int         `json:"total"`
	Found     int         `json:"found"`
	Delegated int         `json:"delegated"`
	NXDomain  int         `json:"nxdomain"`
	Errors    int         `json:"errors"`
	LatencyMs float64     `json:"latencyMs"`
	Items     []PTRResult `json:"items"`
}

// ClientStatus exposes rDNS client connection state and counters.
type ClientStatus struct {
	State     string `json:"state"`
	Connected bool   `json:"connected"`
	Transport string `json:"transport"`
	Peer      string `json:"peer"`
	LastError string `json:"lastError"`
	TotalTx   uint64 `json:"totalTx"`
	TotalRx   uint64 `json:"totalRx"`
	TotalErr  uint64 `json:"totalErr"`
}

// Client implements a standalone rDNS client supporting UDP (with optional TCP fallback on TC)
// and persistent TCP via core.TCPReqRespClient (idle disconnect detection + reconnect).
type Client struct {
	host core.Host

	mu            sync.RWMutex
	cfg           ClientConfig
	running       bool
	state         string
	lastError     string
	peer          string
	tcpCli        *core.TCPReqRespClient
	activeUDP     *net.UDPConn
	latestPTR     *PTRResult
	latestFCrDNS  *FCrDNSResult
	latestBatch   *BatchScanResult
	ptrHistory    []PTRResult
	fcrdnsHistory []FCrDNSResult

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
		State:     state,
		Connected: connected,
		Transport: cfg.Transport,
		Peer:      peer,
		LastError: lastErr,
		TotalTx:   c.totalTx.Load(),
		TotalRx:   c.totalRx.Load(),
		TotalErr:  c.totalErr.Load(),
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("rDNS 客户端已在运行", "rDNS client is already running"))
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
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("rDNS UDP 客户端就绪，目标 udp://%s:%d", "rDNS UDP client ready, target udp://%s:%d"), cfg.Host, cfg.Port), false)
		c.emitStatus(true)
		return nil
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	tc := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)) * time.Millisecond,
		RequestTimeout:    timeout,
		DialAndHandshake: func() (net.Conn, error) {
			d := &net.Dialer{Timeout: timeout}
			return d.Dial("tcp", addr)
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) {
			payload, err := dns.ReadTCPMessage(conn)
			if err != nil {
				return nil, err
			}
			return wrapTCPFrame(payload), nil
		},
		OnDisconnected: func(peer string, err error, willReconnect bool) {
			msg := fmt.Sprintf(core.Tr("rDNS TCP 连接已断开: %s (%v)", "rDNS TCP disconnected: %s (%v)"), peer, err)
			if willReconnect {
				msg += core.Tr("，将自动重连", ", scheduling auto-reconnect")
			}
			c.logSys("DISCONNECT", msg, true)
			c.emitStatus(true)
		},
		OnReconnectResult: func(peer string, err error) {
			if err != nil {
				c.logSys("ERROR", fmt.Sprintf(core.Tr("rDNS TCP 重连失败: %v", "rDNS TCP reconnect failed: %v"), err), true)
			} else {
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("rDNS TCP 重新连接成功: %s", "rDNS TCP reconnected successfully: %s"), peer), false)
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
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 rDNS TCP %s 失败: %v", "Failed to connect rDNS TCP %s: %v"), addr, err), true)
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

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 rDNS TCP 服务端: %s", "Connected to rDNS TCP server: %s"), peer), false)
	c.emitStatus(true)
	return nil
}

func (c *Client) Stop() error {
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
	c.logSys("STOP", core.Tr("rDNS 客户端已停止", "rDNS client stopped"), false)
	c.emitStatus(true)
	return nil
}

// Reconnect drops the active TCP connection and triggers an immediate reconnect.
func (c *Client) Reconnect() error {
	c.mu.RLock()
	cfg := c.cfg
	tc := c.tcpCli
	c.mu.RUnlock()
	if cfg.Transport == "udp" {
		return errors.New(core.Tr("UDP 模式无持久连接，无需重连", "UDP mode is connectionless; reconnect is not applicable"))
	}
	if tc == nil {
		return errors.New(core.Tr("rDNS 客户端未启动", "rDNS client not started"))
	}
	return tc.Reconnect()
}

func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.ptrHistory = nil
	c.fcrdnsHistory = nil
	c.latestPTR = nil
	c.latestFCrDNS = nil
	c.latestBatch = nil
	c.mu.Unlock()
	c.emitStatus(true)
}

func (c *Client) allocTxID() uint16 {
	return uint16(c.nextTxID.Add(1) & 0xFFFF)
}

func (c *Client) resolveInputToReverse(input string) (revName, ipStr, family string, err error) {
	raw := strings.TrimSpace(input)
	if raw == "" {
		raw = c.GetConfig().DefaultIP
	}
	if ip := net.ParseIP(raw); ip != nil {
		rev, fam, ferr := FormatReverseIP(raw)
		if ferr != nil {
			return "", "", "", ferr
		}
		if fam == "IPv4" {
			return rev, ip.To4().String(), fam, nil
		}
		return rev, ip.To16().String(), fam, nil
	}
	norm := dns.NormalizeDomainName(raw)
	if parsed, fam, _, ok := ParseReverseName(norm); ok {
		return norm, parsed, fam, nil
	}
	return norm, "", "", nil
}

func (c *Client) sendDNSQuery(targetAddr string, useActiveTCP bool, qname string, qtype uint16, cfg ClientConfig) (respMsg *dns.Message, rawPayload []byte, txID uint16, usedTransport string, fallback bool, latencyMs float64, err error) {
	txID = c.allocTxID()
	msg := &dns.Message{
		Header: dns.Header{
			ID:     txID,
			Opcode: dns.OpcodeQuery,
			RD:     cfg.RecursionDesired,
		},
		Questions: []dns.Question{{Name: qname, Type: qtype, Class: dns.ClassIN}},
	}
	if cfg.UseEDNS0 {
		msg.Additional = []dns.ResourceRecord{dns.MakeOPT(cfg.EDNSPayloadSize, false)}
	}
	reqBytes, err := dns.EncodeMessage(msg, false)
	if err != nil {
		return nil, nil, txID, strings.ToUpper(cfg.Transport), false, 0, err
	}

	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	start := time.Now()
	usedTransport = strings.ToUpper(cfg.Transport)

	if cfg.Transport == "udp" {
		rawPayload, err = c.exchangeUDP(targetAddr, reqBytes, timeout)
		if err != nil {
			return nil, nil, txID, usedTransport, false, float64(time.Since(start).Microseconds()) / 1000.0, err
		}
		if dm, derr := dns.DecodeMessage(rawPayload); derr == nil && dm.Header.TC && cfg.AutoFallbackTCP {
			c.logSys("INFO", fmt.Sprintf(core.Tr("收到 TC=1 截断应答，自动回退 TCP 重试 (%s)", "Received TC=1 truncated reply; retrying over TCP (%s)"), targetAddr), false)
			tcpResp, terr := c.exchangeOneShotTCP(targetAddr, reqBytes, timeout)
			if terr == nil {
				rawPayload = tcpResp
				fallback = true
				usedTransport = "UDP->TCP"
			}
		}
	} else if useActiveTCP {
		c.mu.RLock()
		tc := c.tcpCli
		c.mu.RUnlock()
		if tc == nil {
			return nil, nil, txID, usedTransport, false, 0, errors.New(core.Tr("连接未建立或已断开", "Connection not established or disconnected"))
		}
		framed := wrapTCPFrame(reqBytes)
		respFramed, rerr := tc.RoundTrip(framed, timeout, func(peer string) {
			c.totalTx.Add(1)
			c.logTCPFrame(core.DirTX, peer, framed)
		})
		if rerr != nil {
			c.totalErr.Add(1)
			return nil, nil, txID, usedTransport, false, float64(time.Since(start).Microseconds()) / 1000.0, rerr
		}
		c.totalRx.Add(1)
		c.logTCPFrame(core.DirRX, targetAddr, respFramed)
		if len(respFramed) < 2 {
			return nil, nil, txID, usedTransport, false, float64(time.Since(start).Microseconds()) / 1000.0, errors.New(core.Tr("rDNS TCP 响应过短", "rDNS TCP response too short"))
		}
		rawPayload = respFramed[2:]
	} else {
		rawPayload, err = c.exchangeOneShotTCP(targetAddr, reqBytes, timeout)
		if err != nil {
			return nil, nil, txID, usedTransport, false, float64(time.Since(start).Microseconds()) / 1000.0, err
		}
	}

	latencyMs = float64(time.Since(start).Microseconds()) / 1000.0
	respMsg, err = dns.DecodeMessage(rawPayload)
	if err != nil {
		c.totalErr.Add(1)
		return nil, rawPayload, txID, usedTransport, fallback, latencyMs, err
	}
	return respMsg, rawPayload, txID, usedTransport, fallback, latencyMs, nil
}

// LookupPTR accepts either an IPv4/IPv6 literal or a reverse domain name and queries PTR (or optional qtype).
func (c *Client) LookupPTR(input, qtypeStr string) (PTRResult, error) {
	cfg := c.GetConfig()
	c.mu.RLock()
	running := c.running
	c.mu.RUnlock()
	if !running {
		return PTRResult{}, errors.New(core.Tr("rDNS 客户端未启动", "rDNS client not started"))
	}

	revName, ipStr, family, err := c.resolveInputToReverse(input)
	if err != nil {
		return PTRResult{}, err
	}
	qtype := dns.TypePTR
	if strings.TrimSpace(qtypeStr) != "" {
		if parsed, perr := dns.ParseType(qtypeStr); perr == nil {
			qtype = parsed
		}
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	res := PTRResult{
		Time:        time.Now().Format("15:04:05.000"),
		Peer:        addr,
		Transport:   strings.ToUpper(cfg.Transport),
		Input:       strings.TrimSpace(input),
		IP:          ipStr,
		Family:      family,
		ReverseName: revName,
		QType:       dns.TypeName(qtype),
		RD:          cfg.RecursionDesired,
	}

	respMsg, rawPayload, txID, usedTransport, fallback, lat, qerr := c.sendDNSQuery(addr, cfg.Transport == "tcp", revName, qtype, cfg)
	res.ID = txID
	res.Transport = usedTransport
	res.FallbackUsed = fallback
	res.LatencyMs = lat
	if len(rawPayload) > 0 {
		lim := rawPayload
		if len(lim) > 128 {
			lim = rawPayload[:128]
		}
		res.RawHex = strings.ToUpper(hex.EncodeToString(lim))
	}
	if qerr != nil {
		res.Error = qerr.Error()
		c.recordPTR(res)
		c.emitStatus(true)
		return res, qerr
	}

	res.ID = respMsg.Header.ID
	res.RCode = respMsg.Header.RCode
	res.RCodeName = dns.RCodeName(respMsg.Header.RCode)
	res.RCodeText = dns.RCodeText(respMsg.Header.RCode)
	res.AA = respMsg.Header.AA
	res.TC = respMsg.Header.TC
	res.RD = respMsg.Header.RD
	res.RA = respMsg.Header.RA
	if opt, idx := respMsg.FindOPT(); idx >= 0 {
		res.EDNS = true
		res.EDNSPayload = opt.Class
	}
	if respMsg.Header.ID != txID {
		res.Error = fmt.Sprintf(core.Tr("事务 ID 不匹配: 发送=0x%04X 收到=0x%04X", "Transaction ID mismatch: sent=0x%04X got=0x%04X"), txID, respMsg.Header.ID)
	}
	for _, rr := range respMsg.Answers {
		switch rr.Type {
		case dns.TypePTR:
			res.PTRTargets = append(res.PTRTargets, rr.Target)
		case dns.TypeCNAME:
			res.CNAMEChain = append(res.CNAMEChain, rr.Target)
			if _, _, cls, ok := ParseReverseName(rr.Target); ok && cls {
				res.Delegated = true
			}
		}
	}
	if _, _, cls, ok := ParseReverseName(revName); ok && cls {
		res.Delegated = true
	}
	res.Answers = rrsToViews(respMsg.Answers)
	res.Authority = rrsToViews(respMsg.Authority)
	res.Additional = rrsToViews(respMsg.Additional)

	c.recordPTR(res)
	c.emitStatus(true)
	return res, nil
}

// BatchScan expands an IP range or CIDR and runs PTR lookups sequentially.
func (c *Client) BatchScan(spec string, maxCount int) (BatchScanResult, error) {
	if maxCount <= 0 || maxCount > MaxBatchScanCount {
		maxCount = MaxBatchScanCount
	}
	ips, err := ExpandIPRange(spec, maxCount)
	if err != nil {
		return BatchScanResult{}, err
	}
	start := time.Now()
	batch := BatchScanResult{
		Spec:  strings.TrimSpace(spec),
		Time:  time.Now().Format("15:04:05.000"),
		Total: len(ips),
		Items: make([]PTRResult, 0, len(ips)),
	}
	for _, ip := range ips {
		res, lerr := c.LookupPTR(ip, "PTR")
		if lerr != nil || res.Error != "" {
			batch.Errors++
		} else if len(res.PTRTargets) > 0 {
			batch.Found++
		} else if res.RCode == dns.RCodeNXDomain {
			batch.NXDomain++
		}
		if res.Delegated {
			batch.Delegated++
		}
		batch.Items = append(batch.Items, res)
	}
	batch.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
	c.mu.Lock()
	cp := batch
	c.latestBatch = &cp
	c.mu.Unlock()
	c.emitStatus(true)
	return batch, nil
}

// VerifyFCrDNS verifies Forward-Confirmed Reverse DNS: IP -> PTR -> A/AAAA == IP.
func (c *Client) VerifyFCrDNS(ipInput string) (FCrDNSResult, error) {
	cfg := c.GetConfig()
	c.mu.RLock()
	running := c.running
	c.mu.RUnlock()
	if !running {
		return FCrDNSResult{}, errors.New(core.Tr("rDNS 客户端未启动", "rDNS client not started"))
	}

	rawIP := strings.TrimSpace(ipInput)
	if rawIP == "" {
		rawIP = cfg.DefaultIP
	}
	parsedIP := net.ParseIP(rawIP)
	if parsedIP == nil {
		if p, _, _, ok := ParseReverseIP(rawIP); ok {
			rawIP = p
			parsedIP = net.ParseIP(rawIP)
		}
	}
	if parsedIP == nil {
		return FCrDNSResult{}, fmt.Errorf(core.Tr("FCrDNS 需要有效的 IP 地址: %s", "FCrDNS requires a valid IP address: %s"), ipInput)
	}

	revName, fam, err := FormatReverseIP(rawIP)
	if err != nil {
		return FCrDNSResult{}, err
	}
	canonIP := parsedIP.To16().String()
	fwdType := dns.TypeAAAA
	if fam == "IPv4" {
		canonIP = parsedIP.To4().String()
		fwdType = dns.TypeA
	}

	ptrAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	fwdHost := cfg.ForwardHost
	fwdPort := cfg.ForwardPort
	if fwdHost == "" {
		fwdHost = cfg.Host
	}
	if fwdPort == 0 {
		fwdPort = cfg.Port
	}
	fwdAddr := net.JoinHostPort(fwdHost, strconv.Itoa(fwdPort))
	sameServer := fwdAddr == ptrAddr

	start := time.Now()
	out := FCrDNSResult{
		Time:          time.Now().Format("15:04:05.000"),
		IP:            canonIP,
		Family:        fam,
		ReverseName:   revName,
		PTRServer:     ptrAddr,
		ForwardServer: fwdAddr,
		ForwardType:   dns.TypeName(fwdType),
	}

	ptrRes, ptrErr := c.LookupPTR(canonIP, "PTR")
	out.Delegated = ptrRes.Delegated
	out.PTRTargets = append([]string(nil), ptrRes.PTRTargets...)

	if ptrErr != nil || ptrRes.Error != "" {
		out.Status = FCrDNSError
		out.StatusText = FCrDNSStatusText(out.Status)
		if ptrErr != nil {
			out.Message = fmt.Sprintf(core.Tr("PTR 查询失败: %v", "PTR lookup failed: %v"), ptrErr)
		} else {
			out.Message = ptrRes.Error
		}
		out.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
		c.recordFCrDNS(out)
		c.emitStatus(true)
		return out, nil
	}

	if len(out.PTRTargets) == 0 {
		out.Status = FCrDNSNoPTR
		out.StatusText = FCrDNSStatusText(out.Status)
		out.Message = fmt.Sprintf(core.Tr("%s 未找到 PTR 记录 (%s)", "No PTR record found for %s (%s)"), canonIP, ptrRes.RCodeName)
		out.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
		c.recordFCrDNS(out)
		c.emitStatus(true)
		return out, nil
	}

	anyMatch := false
	anyForwardIP := false
	anyErr := false
	for _, host := range out.PTRTargets {
		chk := FCrDNSCheck{
			Hostname:  host,
			QueryType: dns.TypeName(fwdType),
		}
		respMsg, _, _, _, _, lat, ferr := c.sendDNSQuery(fwdAddr, cfg.Transport == "tcp" && sameServer, dns.NormalizeDomainName(host), fwdType, cfg)
		chk.LatencyMs = lat
		if ferr != nil {
			anyErr = true
			chk.Error = ferr.Error()
			out.ForwardChecks = append(out.ForwardChecks, chk)
			continue
		}
		chk.RCodeName = dns.RCodeName(respMsg.Header.RCode)
		for _, rr := range respMsg.Answers {
			if rr.Type == fwdType && rr.IP != "" {
				anyForwardIP = true
				chk.ForwardIPs = append(chk.ForwardIPs, rr.IP)
				if IPsEqual(rr.IP, canonIP) {
					chk.Matched = true
					anyMatch = true
				}
			}
		}
		out.ForwardChecks = append(out.ForwardChecks, chk)
	}

	switch {
	case anyMatch:
		out.Status = FCrDNSPass
		out.Message = fmt.Sprintf(core.Tr("%s -> %s -> %s 校验通过", "FCrDNS passed: %s -> %s -> %s"), canonIP, strings.Join(out.PTRTargets, ","), canonIP)
	case anyForwardIP:
		out.Status = FCrDNSMismatch
		out.Message = fmt.Sprintf(core.Tr("PTR 指向 %s，但正向 %s 解析结果与 %s 不一致", "PTR points to %s, but forward %s does not match %s"), strings.Join(out.PTRTargets, ","), dns.TypeName(fwdType), canonIP)
	case anyErr:
		out.Status = FCrDNSError
		out.Message = core.Tr("正向 A/AAAA 查询失败", "Forward A/AAAA lookup failed")
	default:
		out.Status = FCrDNSNoForward
		out.Message = fmt.Sprintf(core.Tr("PTR 指向 %s，但未找到正向 %s 记录", "PTR points to %s, but no forward %s record found"), strings.Join(out.PTRTargets, ","), dns.TypeName(fwdType))
	}
	out.StatusText = FCrDNSStatusText(out.Status)
	out.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
	c.recordFCrDNS(out)
	c.emitStatus(true)
	return out, nil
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
		return nil, fmt.Errorf(core.Tr("等待 rDNS UDP 应答超时/失败: %w", "Timed out / failed waiting for rDNS UDP reply: %w"), err)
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

	framed := wrapTCPFrame(reqBytes)
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if err := dns.WriteTCPMessage(conn, reqBytes); err != nil {
		c.totalErr.Add(1)
		return nil, err
	}
	c.totalTx.Add(1)
	c.logTCPFrame(core.DirTX, addr, framed)

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	respPayload, err := dns.ReadTCPMessage(conn)
	if err != nil {
		c.totalErr.Add(1)
		return nil, err
	}
	c.totalRx.Add(1)
	c.logTCPFrame(core.DirRX, addr, wrapTCPFrame(respPayload))
	return respPayload, nil
}

// SendRawHex sends an arbitrary DNS wire packet over the active transport.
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
	framed := wrapTCPFrame(raw)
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

func rrsToViews(list []dns.ResourceRecord) []RRView {
	out := make([]RRView, 0, len(list))
	for _, rr := range list {
		v := RRView{
			Name:  rr.Name,
			Type:  dns.TypeName(rr.Type),
			Class: dns.ClassName(rr.Class),
			TTL:   rr.TTL,
			Value: dns.FormatRRValue(rr),
		}
		if ipStr, _, _, ok := ParseReverseName(rr.Name); ok {
			v.IP = ipStr
		}
		out = append(out, v)
	}
	return out
}

func (c *Client) recordPTR(res PTRResult) {
	c.mu.Lock()
	cp := res
	c.latestPTR = &cp
	c.ptrHistory = append([]PTRResult{cp}, c.ptrHistory...)
	if len(c.ptrHistory) > maxClientHistory {
		c.ptrHistory = c.ptrHistory[:maxClientHistory]
	}
	if res.Error != "" {
		c.lastError = res.Error
	}
	c.mu.Unlock()
}

func (c *Client) recordFCrDNS(res FCrDNSResult) {
	c.mu.Lock()
	cp := res
	c.latestFCrDNS = &cp
	c.fcrdnsHistory = append([]FCrDNSResult{cp}, c.fcrdnsHistory...)
	if len(c.fcrdnsHistory) > maxClientHistory {
		c.fcrdnsHistory = c.fcrdnsHistory[:maxClientHistory]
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
		Peer:      "rdns-client",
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
	var latestPTR *PTRResult
	if c.latestPTR != nil {
		cp := *c.latestPTR
		latestPTR = &cp
	}
	var latestFCrDNS *FCrDNSResult
	if c.latestFCrDNS != nil {
		cp := *c.latestFCrDNS
		latestFCrDNS = &cp
	}
	var latestBatch *BatchScanResult
	if c.latestBatch != nil {
		cp := *c.latestBatch
		latestBatch = &cp
	}
	ptrHist := make([]PTRResult, len(c.ptrHistory))
	copy(ptrHist, c.ptrHistory)
	fcHist := make([]FCrDNSResult, len(c.fcrdnsHistory))
	copy(fcHist, c.fcrdnsHistory)
	c.mu.RUnlock()
	return map[string]any{
		"running":       running,
		"config":        cfg,
		"status":        st,
		"latestPTR":     latestPTR,
		"latestFCrDNS":  latestFCrDNS,
		"latestBatch":   latestBatch,
		"ptrHistory":    ptrHist,
		"fcrdnsHistory": fcHist,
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
	c.host.Emit("rdns:client", c.SnapshotMap())
}
