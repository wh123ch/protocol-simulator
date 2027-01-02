package netflow

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// Client implements a NetFlow v9 / IPFIX (UDP or TCP) / sFlow v5 Exporter / Router Probe.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	startedAt   time.Time
	state       string
	lastError   string
	udpConn     *net.UDPConn
	tcpConn     net.Conn
	peer        string
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup
	ioMu        sync.Mutex

	// Per-domain sequence counters and exporter template cache (for rich TX logging).
	nf9Seq       map[uint32]uint32
	ipfixSeq     map[uint32]uint32
	ipfixFlows   uint64
	nf9Flows     uint64
	nf9Pkts      uint64
	sflowDgSeq   map[string]uint32
	sflowFlowSeq map[uint32]uint32
	sflowCtrSeq  map[uint32]uint32
	txTmpls      map[string]TemplateDef

	// Periodic export state.
	pMu          sync.Mutex
	pRunning     bool
	pStopCh      chan struct{}
	pWg          sync.WaitGroup
	pSent        uint64
	pErrors      uint64
	pLastAt      string
	pLastErr     string

	txCount    atomic.Uint64
	txBytes    atomic.Uint64
	errCount   atomic.Uint64
	lastEmitAt atomic.Int64
}

// NewClient creates a stopped Exporter client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:         host,
		cfg:          DefaultClientConfig(),
		state:        core.ConnStateStopped,
		nf9Seq:       make(map[uint32]uint32),
		ipfixSeq:     make(map[uint32]uint32),
		sflowDgSeq:   make(map[string]uint32),
		sflowFlowSeq: make(map[uint32]uint32),
		sflowCtrSeq:  make(map[uint32]uint32),
		txTmpls:      make(map[string]TemplateDef),
	}
}

func (c *Client) targetAddr() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return net.JoinHostPort(c.cfg.Host, fmt.Sprintf("%d", c.cfg.Port))
}

func (c *Client) uptimeMs() uint32 {
	c.mu.RLock()
	st := c.startedAt
	c.mu.RUnlock()
	if st.IsZero() {
		return 1000
	}
	return uint32(time.Since(st).Milliseconds()) + 1000
}

// Start opens a UDP exporter socket or establishes an IPFIX TCP session with auto-reconnect.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.startedAt = time.Now()
	c.mu.Unlock()

	if cfg.Format == FormatIPFIX && cfg.Transport == TransportTCP {
		addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
		conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
		if err != nil {
			c.mu.Lock()
			c.state = core.ConnStateDisconnected
			c.lastError = err.Error()
			c.mu.Unlock()
			c.errCount.Add(1)
			c.logSys("ERROR", fmt.Sprintf(core.Tr("IPFIX TCP 连接 %s 失败: %v", "IPFIX TCP connect to %s failed: %v"), addr, err), true)
			c.emit(true)
			return err
		}
		stopCh := make(chan struct{})
		rch := make(chan bool, 1)
		c.mu.Lock()
		c.tcpConn = conn
		c.peer = conn.RemoteAddr().String()
		c.running = true
		c.state = core.ConnStateConnected
		c.lastError = ""
		c.stopCh = stopCh
		c.reconnectCh = rch
		c.wg.Add(2)
		go c.tcpReadLoop(conn, c.peer, stopCh)
		go c.tcpReconnectLoop(stopCh, rch)
		c.mu.Unlock()
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("IPFIX TCP 已连接至采集器 %s", "IPFIX TCP connected to collector %s"), c.peer), false)
		c.emit(true)
		return nil
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		c.errCount.Add(1)
		c.logSys("ERROR", core.Tr("创建 UDP 导出套接字失败: ", "Failed to open UDP exporter socket: ")+err.Error(), true)
		return err
	}
	peer := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	c.mu.Lock()
	c.udpConn = udpConn
	c.peer = peer
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.mu.Unlock()
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("导出器已就绪: %s -> udp://%s (单向无 ACK)", "Exporter ready: %s -> udp://%s (simplex no-ACK)"), strings.ToUpper(cfg.Format), peer), false)
	c.emit(true)
	return nil
}

// Stop stops periodic exporting, closes sockets, and waits for goroutines.
func (c *Client) Stop() error {
	_ = c.StopPeriodic()
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	uc := c.udpConn
	tc := c.tcpConn
	c.udpConn = nil
	c.tcpConn = nil
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if uc != nil {
		_ = uc.Close()
	}
	if tc != nil {
		_ = tc.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("遥测导出器已停止", "Telemetry exporter stopped"), false)
	c.emit(true)
	return nil
}

// Reconnect forces an immediate IPFIX TCP reconnect.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	if !(c.cfg.Format == FormatIPFIX && c.cfg.Transport == TransportTCP) {
		c.mu.Unlock()
		return errors.New(core.Tr("仅 IPFIX TCP 模式支持手动重连", "Manual reconnect is only supported in IPFIX TCP mode"))
	}
	tc := c.tcpConn
	c.tcpConn = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()
	if tc != nil {
		_ = tc.Close()
	}
	select {
	case rch <- true:
	default:
	}
	c.emit(true)
	return nil
}

func (c *Client) tcpReadLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 256)
	for {
		_, err := conn.Read(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markTCPDisconnected(conn, peer, err)
			return
		}
	}
}

func (c *Client) markTCPDisconnected(conn net.Conn, peer string, err error) {
	c.mu.Lock()
	if !c.running || c.tcpConn != conn || c.tcpConn == nil {
		c.mu.Unlock()
		return
	}
	old := c.tcpConn
	c.tcpConn = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	// RFC 7011 §8.1: TCP close implicitly withdraws all templates on that session.
	for k := range c.txTmpls {
		if strings.HasPrefix(k, "ipfix|") {
			delete(c.txTmpls, k)
		}
	}
	c.mu.Unlock()
	_ = old.Close()
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("IPFIX TCP 与 %s 断开: %v (autoReconnect=%v)", "IPFIX TCP disconnected from %s: %v (autoReconnect=%v)"), peer, err, autoRec), true)
	c.emit(true)
	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) tcpReconnectLoop(stopCh chan struct{}, rch chan bool) {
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
			connected := c.tcpConn != nil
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
			connected = c.tcpConn != nil
			autoRec := c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec && !manual {
				break
			}
			manual = false

			addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
			conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				if autoRec {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("ERROR", fmt.Sprintf(core.Tr("IPFIX TCP 重连 %s 失败: %v", "IPFIX TCP reconnect to %s failed: %v"), addr, err), true)
				c.emit(true)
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
			c.tcpConn = conn
			c.peer = peer
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.tcpReadLoop(conn, peer, stopCh)
			c.mu.Unlock()
			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("IPFIX TCP 已重连至 %s", "IPFIX TCP reconnected to %s"), peer), false)
			c.emit(true)
			break
		}
	}
}

func (c *Client) transmit(payload []byte, format string, env *DecodedFlowEnvelope, parseErr error) (string, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	uc := c.udpConn
	tc := c.tcpConn
	c.mu.RUnlock()
	if !running {
		return "", errors.New(core.Tr("导出器未启动", "Exporter is not running"))
	}
	target := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))

	if cfg.Format == FormatIPFIX && cfg.Transport == TransportTCP {
		if tc == nil {
			return "", errors.New(core.Tr("IPFIX TCP 未连接", "IPFIX TCP not connected"))
		}
		_ = tc.SetWriteDeadline(time.Now().Add(time.Duration(cfg.WriteTimeoutMs) * time.Millisecond))
		_, err := tc.Write(payload)
		_ = tc.SetWriteDeadline(time.Time{})
		if err != nil {
			c.errCount.Add(1)
			c.markTCPDisconnected(tc, target, err)
			return "", err
		}
	} else {
		if uc == nil {
			return "", errors.New(core.Tr("UDP 套接字未打开", "UDP socket not open"))
		}
		dst, err := net.ResolveUDPAddr("udp", target)
		if err != nil {
			c.errCount.Add(1)
			return "", err
		}
		_ = uc.SetWriteDeadline(time.Now().Add(time.Duration(cfg.WriteTimeoutMs) * time.Millisecond))
		_, err = uc.WriteToUDP(payload, dst)
		_ = uc.SetWriteDeadline(time.Time{})
		if err != nil {
			c.errCount.Add(1)
			c.logSys("ERROR", fmt.Sprintf(core.Tr("UDP 发送失败 (%s): %v", "UDP send failed (%s): %v"), target, err), true)
			return "", err
		}
	}

	c.txCount.Add(1)
	c.txBytes.Add(uint64(len(payload)))
	summary, fc, fields, isErr := DescribeEnvelopeFields(payload, env, format, parseErr)
	c.logFrame(core.DirTX, target, fc, summary, payload, fields, isErr)
	c.emit(false)
	return summary, nil
}

// SendNetFlow9 encodes and sends a NetFlow v9 export packet.
func (c *Client) SendNetFlow9(req NF9SendRequest) (string, error) {
	c.mu.Lock()
	srcID := req.SourceID
	if srcID == 0 {
		srcID = c.cfg.SourceID
	}
	if len(req.Flows) == 0 && req.IncludeData {
		req.Flows = []FlowSpec{defaultSampleFlow(req.IPv6, false)}
	}
	seq := c.nf9Seq[srcID] + req.SeqJump
	c.nf9Seq[srcID] = seq + 1
	c.nf9Pkts++
	c.nf9Flows += uint64(len(req.Flows))
	pktsExp := uint32(c.nf9Pkts)
	flowsExp := uint32(c.nf9Flows)
	uptime := uint32(time.Since(c.startedAt).Milliseconds()) + 1000
	if c.startedAt.IsZero() {
		uptime = 1000
	}
	if req.IncludeTemplate {
		tmpl := DefaultNF9Template(req.TemplateID, req.IPv6)
		c.txTmpls[fmt.Sprintf("nf9|%d|%d", srcID, tmpl.TemplateID)] = tmpl
	}
	if req.IncludeOptions {
		tid := req.TemplateID
		if tid < 256 {
			tid = 256
		}
		opt := DefaultNF9OptionsTemplate(tid + 4)
		c.txTmpls[fmt.Sprintf("nf9|%d|%d", srcID, opt.TemplateID)] = opt
	}
	tmplsCopy := make(map[string]TemplateDef, len(c.txTmpls))
	for k, v := range c.txTmpls {
		tmplsCopy[k] = v
	}
	c.mu.Unlock()

	raw := BuildNetFlow9Packet(srcID, seq, uptime, uint32(time.Now().Unix()), req, pktsExp, flowsExp)
	env, err := DecodeNetFlow9(raw, c.targetAddr(), func(tid uint16) (TemplateDef, bool) {
		td, ok := tmplsCopy[fmt.Sprintf("nf9|%d|%d", srcID, tid)]
		return td, ok
	})
	return c.transmit(raw, FormatNetFlow9, env, err)
}

// SendIPFIX encodes and sends an IPFIX message.
func (c *Client) SendIPFIX(req IPFIXSendRequest) (string, error) {
	c.mu.Lock()
	domID := req.ObsDomainID
	if domID == 0 {
		domID = c.cfg.ObsDomainID
	}
	if len(req.Flows) == 0 && req.IncludeData && !req.WithdrawOnly && !req.WithdrawAll {
		req.Flows = []FlowSpec{defaultSampleFlow(req.IPv6, req.EnterpriseIE)}
	}
	seq := c.ipfixSeq[domID] + req.SeqJump
	raw, dataRecs := BuildIPFIXMessage(domID, seq, uint32(time.Now().Unix()), req, c.ipfixFlows)
	// RFC 7011 §3.1: Sequence advances by Data Record count ONLY.
	c.ipfixSeq[domID] = seq + dataRecs
	c.ipfixFlows += uint64(len(req.Flows))
	if req.WithdrawAll {
		prefix := fmt.Sprintf("ipfix|%d|", domID)
		for k := range c.txTmpls {
			if strings.HasPrefix(k, prefix) {
				delete(c.txTmpls, k)
			}
		}
	} else if req.WithdrawOnly {
		delete(c.txTmpls, fmt.Sprintf("ipfix|%d|%d", domID, req.TemplateID))
	} else {
		if req.IncludeTemplate {
			tmpl := DefaultIPFIXTemplate(req.TemplateID, req.IPv6, req.EnterpriseIE, req.EnterprisePEN)
			c.txTmpls[fmt.Sprintf("ipfix|%d|%d", domID, tmpl.TemplateID)] = tmpl
		}
		if req.IncludeOptions {
			tid := req.TemplateID
			if tid < 256 {
				tid = 256
			}
			opt := DefaultIPFIXOptionsTemplate(tid + 4)
			c.txTmpls[fmt.Sprintf("ipfix|%d|%d", domID, opt.TemplateID)] = opt
		}
	}
	tmplsCopy := make(map[string]TemplateDef, len(c.txTmpls))
	for k, v := range c.txTmpls {
		tmplsCopy[k] = v
	}
	c.mu.Unlock()

	env, err := DecodeIPFIX(raw, c.targetAddr(), func(tid uint16) (TemplateDef, bool) {
		td, ok := tmplsCopy[fmt.Sprintf("ipfix|%d|%d", domID, tid)]
		return td, ok
	})
	return c.transmit(raw, FormatIPFIX, env, err)
}

// SendSFlow5 encodes and sends an sFlow v5 datagram.
func (c *Client) SendSFlow5(req SFlowSendRequest) (string, error) {
	c.mu.Lock()
	if req.AgentAddr == "" {
		req.AgentAddr = c.cfg.AgentAddr
	}
	if req.SubAgentID == 0 {
		req.SubAgentID = c.cfg.SubAgentID
	}
	if req.SamplingRate == 0 {
		req.SamplingRate = c.cfg.SamplingRate
	}
	if req.IfIndex == 0 {
		req.IfIndex = c.cfg.SourceIfIndex
	}
	if req.SrcIP == "" {
		req.SrcIP = "192.0.2.10"
	}
	if req.DstIP == "" {
		req.DstIP = "198.51.100.20"
	}
	if req.Protocol == 0 {
		req.Protocol = 6
	}
	if req.SrcPort == 0 {
		req.SrcPort = 54321
	}
	if req.DstPort == 0 {
		req.DstPort = 443
	}
	dgKey := fmt.Sprintf("%s|%d", req.AgentAddr, req.SubAgentID)
	dgSeq := c.sflowDgSeq[dgKey] + req.SeqJump
	c.sflowDgSeq[dgKey] = dgSeq + 1
	srcID := req.SourceID
	if srcID == 0 {
		srcID = req.IfIndex
	}
	var fSeq, cSeq uint32
	if req.IncludeFlow {
		c.sflowFlowSeq[srcID]++
		fSeq = c.sflowFlowSeq[srcID]
	}
	if req.IncludeCounter {
		c.sflowCtrSeq[srcID]++
		cSeq = c.sflowCtrSeq[srcID]
	}
	uptime := uint32(time.Since(c.startedAt).Milliseconds()) + 1000
	if c.startedAt.IsZero() {
		uptime = 1000
	}
	c.mu.Unlock()

	raw := BuildSFlow5Datagram(dgSeq, fSeq, cSeq, uptime, req)
	env, err := DecodeSFlow5(raw, c.targetAddr())
	return c.transmit(raw, FormatSFlow5, env, err)
}

// SendRawHex transmits arbitrary raw bytes parsed from hex string.
func (c *Client) SendRawHex(hexStr string) (string, error) {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return "", err
	}
	if len(raw) == 0 {
		return "", errors.New(core.Tr("HEX 报文不能为空", "HEX payload cannot be empty"))
	}
	c.mu.RLock()
	fmtHint := c.cfg.Format
	c.mu.RUnlock()

	var env *DecodedFlowEnvelope
	var derr error
	switch fmtHint {
	case FormatNetFlow9:
		env, derr = DecodeNetFlow9(raw, c.targetAddr(), nil)
	case FormatIPFIX:
		env, derr = DecodeIPFIX(raw, c.targetAddr(), nil)
	case FormatSFlow5:
		env, derr = DecodeSFlow5(raw, c.targetAddr())
	}
	return c.transmit(raw, fmtHint, env, derr)
}

// SendPreset executes one-click protocol test scenarios.
func (c *Client) SendPreset(preset string) (string, error) {
	switch preset {
	case "nf9_v4_flow":
		return c.SendNetFlow9(NF9SendRequest{TemplateID: 256, IncludeTemplate: true, IncludeData: true, Flows: []FlowSpec{defaultSampleFlow(false, false)}})
	case "nf9_v6_flow":
		return c.SendNetFlow9(NF9SendRequest{TemplateID: 257, IncludeTemplate: true, IncludeData: true, IPv6: true, Flows: []FlowSpec{defaultSampleFlow(true, false)}})
	case "nf9_options":
		return c.SendNetFlow9(NF9SendRequest{TemplateID: 256, IncludeOptions: true})
	case "nf9_missing_tmpl":
		return c.SendNetFlow9(NF9SendRequest{TemplateID: 399, IncludeTemplate: false, IncludeData: true, Flows: []FlowSpec{defaultSampleFlow(false, false)}})
	case "nf9_seq_gap":
		return c.SendNetFlow9(NF9SendRequest{TemplateID: 256, IncludeTemplate: true, IncludeData: true, SeqJump: 5, Flows: []FlowSpec{defaultSampleFlow(false, false)}})
	case "ipfix_std_flow":
		return c.SendIPFIX(IPFIXSendRequest{TemplateID: 256, IncludeTemplate: true, IncludeData: true, Flows: []FlowSpec{defaultSampleFlow(false, false)}})
	case "ipfix_enterprise_ie":
		return c.SendIPFIX(IPFIXSendRequest{TemplateID: 258, IncludeTemplate: true, IncludeData: true, EnterpriseIE: true, EnterprisePEN: DemoEnterprisePEN, Flows: []FlowSpec{defaultSampleFlow(false, true)}})
	case "ipfix_options":
		return c.SendIPFIX(IPFIXSendRequest{TemplateID: 256, IncludeOptions: true})
	case "ipfix_missing_tmpl":
		return c.SendIPFIX(IPFIXSendRequest{TemplateID: 400, IncludeTemplate: false, IncludeData: true, Flows: []FlowSpec{defaultSampleFlow(false, false)}})
	case "ipfix_withdraw":
		return c.SendIPFIX(IPFIXSendRequest{TemplateID: 256, WithdrawOnly: true})
	case "ipfix_seq_gap":
		return c.SendIPFIX(IPFIXSendRequest{TemplateID: 256, IncludeTemplate: true, IncludeData: true, SeqJump: 5, Flows: []FlowSpec{defaultSampleFlow(false, false)}})
	case "sflow_http_tcp":
		return c.SendSFlow5(SFlowSendRequest{IncludeFlow: true, Protocol: 6, SrcPort: 51234, DstPort: 443, TCPFlags: 0x18, VLAN: 100, FrameLength: 1420})
	case "sflow_dns_udp":
		return c.SendSFlow5(SFlowSendRequest{IncludeFlow: true, Protocol: 17, SrcPort: 53000, DstPort: 53, FrameLength: 98})
	case "sflow_if_counters":
		return c.SendSFlow5(SFlowSendRequest{IncludeCounter: true, IncludeProc: true, IfIndex: 1, InOctets: 987654321, OutOctets: 123456789, InUcastPkts: 52000, OutUcastPkts: 48000, InErrors: 2})
	case "sflow_combined":
		return c.SendSFlow5(SFlowSendRequest{IncludeFlow: true, IncludeCounter: true, IncludeProc: true, VLAN: 200, Protocol: 6, DstPort: 8080, TCPFlags: 0x02, InOctets: 10240000, OutOctets: 20480000, InUcastPkts: 8000, OutUcastPkts: 9500})
	case "sflow_seq_gap":
		return c.SendSFlow5(SFlowSendRequest{IncludeFlow: true, Protocol: 6, DstPort: 443, TCPFlags: 0x10, SeqJump: 5})
	default:
		return "", fmt.Errorf(core.Tr("未知预设场景: %s", "Unknown preset scenario: %s"), preset)
	}
}

func defaultSampleFlow(ipv6, enterprise bool) FlowSpec {
	f := FlowSpec{
		SrcIP:     "192.0.2.10",
		DstIP:     "198.51.100.20",
		SrcPort:   52400,
		DstPort:   443,
		Protocol:  6,
		Bytes:     64200,
		Packets:   48,
		InputIf:   1,
		OutputIf:  2,
		TCPFlags:  0x18,
		Direction: 0,
		SrcVLAN:   100,
		DstVLAN:   200,
		IPv6:      ipv6,
	}
	if ipv6 {
		f.SrcIP = "2001:db8::10"
		f.DstIP = "2001:db8::20"
	}
	if enterprise {
		f.AppName = "protosim-api"
		f.AppLatencyMs = 18
	}
	return f
}

// StartPeriodic launches periodic flow/counter export according to PeriodicConfig.
func (c *Client) StartPeriodic(pcfg PeriodicConfig) error {
	c.pMu.Lock()
	if c.pRunning {
		c.pMu.Unlock()
		return errors.New(core.Tr("周期发送已在运行", "Periodic export is already running"))
	}
	if pcfg.IntervalMs < 100 {
		pcfg.IntervalMs = 1000
	}
	if pcfg.TemplateRefreshEvery <= 0 {
		pcfg.TemplateRefreshEvery = 5
	}
	if pcfg.Format == "" {
		c.mu.RLock()
		pcfg.Format = c.cfg.Format
		c.mu.RUnlock()
	}
	stopCh := make(chan struct{})
	c.pStopCh = stopCh
	c.pRunning = true
	c.pSent = 0
	c.pErrors = 0
	c.pLastErr = ""
	c.pWg.Add(1)
	c.pMu.Unlock()

	go func() {
		defer c.pWg.Done()
		ticker := time.NewTicker(time.Duration(pcfg.IntervalMs) * time.Millisecond)
		defer ticker.Stop()
		var tick int
		var inOct, outOct uint64 = 1000000, 800000
		var inPkt, outPkt uint32 = 1200, 950
		rng := rand.New(rand.NewSource(time.Now().UnixNano()))
		for {
			tick++
			sendTmpl := tick == 1 || (pcfg.TemplateRefreshEvery > 0 && tick%pcfg.TemplateRefreshEvery == 0)
			fl := defaultSampleFlow(false, pcfg.EnterpriseIE)
			if pcfg.Randomize {
				fl.SrcIP = fmt.Sprintf("10.10.%d.%d", rng.Intn(4)+1, rng.Intn(200)+10)
				fl.DstPort = []uint16{80, 443, 53, 8080, 22}[rng.Intn(5)]
				fl.Bytes = uint64(1500 + rng.Intn(50000))
				fl.Packets = uint64(2 + rng.Intn(40))
				if fl.DstPort == 53 {
					fl.Protocol = 17
				}
			}
			var err error
			switch pcfg.Format {
			case FormatIPFIX:
				_, err = c.SendIPFIX(IPFIXSendRequest{
					TemplateID:      256,
					IncludeTemplate: sendTmpl,
					IncludeData:     true,
					EnterpriseIE:    pcfg.EnterpriseIE,
					Flows:           []FlowSpec{fl},
				})
			case FormatSFlow5:
				inOct += fl.Bytes
				outOct += fl.Bytes / 2
				inPkt += uint32(fl.Packets)
				outPkt += uint32(fl.Packets/2 + 1)
				_, err = c.SendSFlow5(SFlowSendRequest{
					IncludeFlow:    true,
					IncludeCounter: pcfg.IncludeCounter,
					IncludeProc:    pcfg.IncludeCounter,
					SrcIP:          fl.SrcIP,
					DstIP:          fl.DstIP,
					Protocol:       fl.Protocol,
					SrcPort:        fl.SrcPort,
					DstPort:        fl.DstPort,
					TCPFlags:       fl.TCPFlags,
					InOctets:       inOct,
					OutOctets:      outOct,
					InUcastPkts:    inPkt,
					OutUcastPkts:   outPkt,
				})
			default:
				_, err = c.SendNetFlow9(NF9SendRequest{
					TemplateID:      256,
					IncludeTemplate: sendTmpl,
					IncludeData:     true,
					Flows:           []FlowSpec{fl},
				})
			}

			c.pMu.Lock()
			if err != nil {
				c.pErrors++
				c.pLastErr = err.Error()
			} else {
				c.pSent++
				c.pLastAt = time.Now().Format("15:04:05")
			}
			c.pMu.Unlock()
			c.emit(false)

			if pcfg.MaxCount > 0 && tick >= pcfg.MaxCount {
				c.pMu.Lock()
				c.pRunning = false
				c.pMu.Unlock()
				c.emit(true)
				return
			}
			select {
			case <-stopCh:
				return
			case <-ticker.C:
			}
		}
	}()
	c.emit(true)
	return nil
}

// StopPeriodic stops the periodic telemetry exporter goroutine.
func (c *Client) StopPeriodic() error {
	c.pMu.Lock()
	if !c.pRunning {
		c.pMu.Unlock()
		return nil
	}
	c.pRunning = false
	ch := c.pStopCh
	c.pStopCh = nil
	c.pMu.Unlock()
	if ch != nil {
		close(ch)
	}
	c.pWg.Wait()
	c.emit(true)
	return nil
}

func (c *Client) ResetStats() {
	c.txCount.Store(0)
	c.txBytes.Store(0)
	c.errCount.Store(0)
	c.mu.Lock()
	c.nf9Seq = make(map[uint32]uint32)
	c.ipfixSeq = make(map[uint32]uint32)
	c.sflowDgSeq = make(map[string]uint32)
	c.sflowFlowSeq = make(map[uint32]uint32)
	c.sflowCtrSeq = make(map[uint32]uint32)
	c.mu.Unlock()
	c.emit(true)
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	hexPart := raw
	if len(hexPart) > 256 {
		hexPart = raw[:256]
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(hexPart)),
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
		Peer:      c.targetAddr(),
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	state := c.state
	lastErr := c.lastError
	running := c.running
	peer := c.peer
	nf9Seq := c.nf9Seq[cfg.SourceID]
	ipfixSeq := c.ipfixSeq[cfg.ObsDomainID]
	dgKey := fmt.Sprintf("%s|%d", cfg.AgentAddr, cfg.SubAgentID)
	sflowSeq := c.sflowDgSeq[dgKey]
	c.mu.RUnlock()

	c.pMu.Lock()
	per := map[string]any{
		"running":    c.pRunning,
		"sent":       c.pSent,
		"errors":     c.pErrors,
		"lastSentAt": c.pLastAt,
		"lastError":  c.pLastErr,
	}
	c.pMu.Unlock()

	return map[string]any{
		"config": cfg,
		"status": map[string]any{
			"state":     state,
			"connected": running && state == core.ConnStateConnected,
			"peer":      peer,
			"format":    cfg.Format,
			"transport": cfg.Transport,
			"lastError": lastErr,
			"txCount":   c.txCount.Load(),
			"txBytes":   c.txBytes.Load(),
			"errCount":  c.errCount.Load(),
			"nf9Seq":    nf9Seq,
			"ipfixSeq":  ipfixSeq,
			"sflowSeq":  sflowSeq,
		},
		"periodic": per,
	}
}

func (c *Client) emit(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-c.lastEmitAt.Load() < 200 {
		return
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("netflow:client", c.SnapshotMap())
}
