package gbt28181

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/rtp"
)

type clientMediaStream struct {
	info      ClientStreamInfo
	callID    string
	ssrcNum   uint32
	isTCP     bool
	tcpActive bool
	tcpLn     net.Listener
	udpConn   *net.UDPConn
	tcpConn   net.Conn
	ackCh     chan struct{}
	ackOnce   sync.Once
	stopCh    chan struct{}
	stopped   atomic.Bool
	mu        sync.Mutex
}

// Client implements a GB/T 28181-2016/2022 IPC/NVR device simulator.
type Client struct {
	host core.Host

	mu             sync.RWMutex
	cfg            ClientConfig
	running        bool
	state          string
	registered     bool
	lastError      string
	lastRegisterAt string
	lastKeepalive  string
	lastPTZ        string
	h264Source     string
	remoteAddr     string

	udpConn     *net.UDPConn
	tcpConn     net.Conn
	tcpWriteMu  sync.Mutex
	stopCh      chan struct{}
	reconnectCh chan bool

	pendMu  sync.Mutex
	pending map[string]chan Message

	streamsMu sync.Mutex
	streams   map[string]*clientMediaStream

	cseq         atomic.Int32
	keepSent     atomic.Uint64
	alarmsSent   atomic.Uint64
	ptzRecv      atomic.Uint64
	rtpPktsSent  atomic.Uint64
	psPacksSent  atomic.Uint64
	wg           sync.WaitGroup
}

// NewClient creates a stopped GB/T 28181 device client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		cfg:        DefaultClientConfig(),
		state:      core.ConnStateStopped,
		h264Source: "synth",
		pending:    make(map[string]chan Message),
		streams:    make(map[string]*clientMediaStream),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.cfg
	cp.Channels = append([]ChannelInfo(nil), c.cfg.Channels...)
	return cp
}

func (c *Client) UpdateChannels(channels []ChannelInfo) {
	c.mu.Lock()
	c.cfg.Channels = append([]ChannelInfo(nil), channels...)
	c.mu.Unlock()
	c.emitStatus()
}

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	st := ClientStatus{
		State:          c.state,
		Connected:      c.tcpConn != nil || c.udpConn != nil,
		Registered:     c.registered,
		RemoteAddr:     c.remoteAddr,
		Transport:      strings.ToUpper(c.cfg.Transport),
		DeviceID:       c.cfg.DeviceID,
		LastRegisterAt: c.lastRegisterAt,
		LastKeepalive:  c.lastKeepalive,
		LastPTZ:        c.lastPTZ,
		LastError:      c.lastError,
		H264Source:     c.h264Source,
		KeepalivesSent: c.keepSent.Load(),
		AlarmsSent:     c.alarmsSent.Load(),
		PTZReceived:    c.ptzRecv.Load(),
		RTPPacketsSent: c.rtpPktsSent.Load(),
		PSPacksSent:    c.psPacksSent.Load(),
	}
	c.mu.RUnlock()

	c.streamsMu.Lock()
	st.ActiveStreams = make([]ClientStreamInfo, 0, len(c.streams))
	for _, ms := range c.streams {
		ms.mu.Lock()
		st.ActiveStreams = append(st.ActiveStreams, ms.info)
		ms.mu.Unlock()
	}
	c.streamsMu.Unlock()
	return st
}

func (c *Client) SnapshotMap() map[string]any {
	return map[string]any{
		"config": c.GetConfig(),
		"status": c.Status(),
	}
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("gbt28181:client", c.SnapshotMap())
	}
}

func (c *Client) logSys(fc, peer, summary string, isErr bool) {
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			IsError:   isErr,
		})
	}
}

func (c *Client) logSIP(dir core.Direction, peer string, m Message, raw []byte, isErr bool) {
	if c.host == nil {
		return
	}
	fc := m.Method
	if m.IsResponse {
		fc = fmt.Sprintf("%d", m.StatusCode)
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   formatSIPSummary(m),
		RawHex:    core.FormatHexBytes(RedactRawSIP(raw)),
		Fields:    DescribeSIPFields(m),
		IsError:   isErr,
	})
}

func (c *Client) dialSIP(cfg ClientConfig) (net.Conn, *net.UDPConn, string, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	to := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	if cfg.Transport == "tcp" {
		tc, err := net.DialTimeout("tcp", addr, to)
		if err != nil {
			return nil, nil, addr, err
		}
		return tc, nil, addr, nil
	}
	ra, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, nil, addr, err
	}
	uc, err := net.DialUDP("udp", nil, ra)
	if err != nil {
		return nil, nil, addr, err
	}
	return nil, uc, addr, nil
}

// Start connects to the GB/T 28181 platform and launches background receive, keepalive, and reconnect loops.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	tc, uc, addr, err := c.dialSIP(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", addr, fmt.Sprintf(core.Tr("连接 GB/T 28181 平台 %s 失败: %v", "Failed to connect to GB/T 28181 platform %s: %v"), addr, err), true)
		return err
	}

	h264Kind := "synth"
	if cfg.H264FilePath != "" {
		if _, ferr := loadH264FileSource(cfg.H264FilePath); ferr == nil {
			h264Kind = "file"
		}
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	c.mu.Lock()
	c.cfg = cfg
	c.running = true
	c.state = core.ConnStateConnected
	c.registered = false
	c.lastError = ""
	c.remoteAddr = addr
	c.h264Source = h264Kind
	c.tcpConn = tc
	c.udpConn = uc
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.mu.Unlock()

	c.logSys("CONNECT", addr, fmt.Sprintf(core.Tr("GB/T 28181 设备已连接 %s (%s, DeviceID=%s)", "GB/T 28181 device connected %s (%s, DeviceID=%s)"), addr, strings.ToUpper(cfg.Transport), cfg.DeviceID), false)
	if tc != nil {
		c.wg.Add(2)
		go c.readTCPLoop(tc, addr, stopCh)
		go c.reconnectLoop(stopCh, rch)
	} else {
		c.wg.Add(1)
		go c.readUDPLoop(uc, addr, stopCh)
	}
	if cfg.KeepaliveIntervalSec > 0 {
		c.wg.Add(1)
		go c.keepaliveLoop(stopCh, time.Duration(cfg.KeepaliveIntervalSec)*time.Second)
	}
	if cfg.AutoRegister {
		if _, rerr := c.Register(cfg.Expires); rerr != nil {
			c.logSys("WARN", addr, core.Tr("初始注册未完成: ", "Initial REGISTER failed: ")+rerr.Error(), true)
		}
	}
	c.emitStatus()
	return nil
}

// Stop terminates all outgoing streams, loops, and sockets.
func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	c.stopCh = nil
	tc := c.tcpConn
	c.tcpConn = nil
	uc := c.udpConn
	c.udpConn = nil
	c.state = core.ConnStateStopped
	c.registered = false
	c.lastError = ""
	addr := c.remoteAddr
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.stopAllStreams()
	if tc != nil {
		_ = tc.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	c.failAllPending()
	c.wg.Wait()
	c.logSys("STOP", addr, core.Tr("GB/T 28181 设备已停止", "GB/T 28181 device stopped"), false)
	c.emitStatus()
	return nil
}

// Reconnect drops the active TCP socket and triggers an immediate retry.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.cfg.Transport != "tcp" || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("仅 TCP 运行模式支持手动重连", "Manual reconnect requires running TCP mode"))
	}
	tc := c.tcpConn
	c.tcpConn = nil
	c.registered = false
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	c.stopAllStreams()
	if tc != nil {
		_ = tc.Close()
	}
	c.failAllPending()
	select {
	case rch <- true:
	default:
	}
	c.emitStatus()
	return nil
}

func (c *Client) failAllPending() {
	c.pendMu.Lock()
	for k, ch := range c.pending {
		close(ch)
		delete(c.pending, k)
	}
	c.pendMu.Unlock()
}

func (c *Client) markTCPDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.tcpConn != conn || c.tcpConn == nil {
		c.mu.Unlock()
		return
	}
	c.tcpConn = nil
	c.registered = false
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	peer := c.remoteAddr
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = conn.Close()
	c.stopAllStreams()
	c.failAllPending()
	c.logSys("DISCONNECT", peer, fmt.Sprintf(core.Tr("TCP 链路已断开: %v", "TCP link disconnected: %v"), err), true)
	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
	c.emitStatus()
}

func (c *Client) readTCPLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	r := bufio.NewReader(conn)
	for {
		msg, raw, err := ReadTCPMessage(r)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markTCPDisconnected(conn, err)
			return
		}
		c.handleIncoming(msg, raw, peer)
	}
}

func (c *Client) readUDPLoop(conn *net.UDPConn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			return
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		msg, perr := ParseMessage(raw)
		if perr != nil {
			if c.host != nil {
				c.host.Log(core.FrameLog{
					Direction: core.DirRX,
					Peer:      peer,
					FC:        "BAD_SIP",
					Summary:   perr.Error(),
					RawHex:    core.FormatHexBytes(raw),
					Fields:    []core.FieldDetail{{Name: "Error", Raw: fmt.Sprintf("%d B", len(raw)), Value: perr.Error()}},
					IsError:   true,
				})
			}
			continue
		}
		c.handleIncoming(msg, raw, peer)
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
			connected := c.tcpConn != nil
			cfg := c.cfg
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

			tc, _, addr, err := c.dialSIP(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				c.mu.Unlock()
				c.logSys("RECONNECT", addr, fmt.Sprintf(core.Tr("重连失败: %v", "Reconnect failed: %v"), err), true)
				if !autoRec {
					break
				}
				continue
			}

			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = tc.Close()
				return
			}
			c.tcpConn = tc
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readTCPLoop(tc, addr, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", addr, fmt.Sprintf(core.Tr("TCP 已重连至 %s", "TCP reconnected to %s"), addr), false)
			c.emitStatus()
			if cfg.AutoRegister {
				go func(activeConn net.Conn) {
					select {
					case <-stopCh:
						return
					default:
					}
					c.mu.RLock()
					same := c.tcpConn == activeConn
					c.mu.RUnlock()
					if same {
						_, _ = c.Register(cfg.Expires)
					}
				}(tc)
			}
			break
		}
	}
}

func (c *Client) keepaliveLoop(stopCh chan struct{}, interval time.Duration) {
	defer c.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			c.mu.RLock()
			ok := c.running && (c.tcpConn != nil || c.udpConn != nil) && c.registered
			c.mu.RUnlock()
			if ok {
				_, _ = c.SendKeepalive()
			}
		}
	}
}

func (c *Client) sendRaw(raw []byte, logMsg *Message) error {
	c.mu.RLock()
	tc := c.tcpConn
	uc := c.udpConn
	peer := c.remoteAddr
	c.mu.RUnlock()

	var err error
	if tc != nil {
		c.tcpWriteMu.Lock()
		_ = tc.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err = tc.Write(raw)
		_ = tc.SetWriteDeadline(time.Time{})
		c.tcpWriteMu.Unlock()
		if err != nil {
			c.markTCPDisconnected(tc, err)
			return err
		}
	} else if uc != nil {
		_, err = uc.Write(raw)
		if err != nil {
			return err
		}
	} else {
		return errors.New(core.Tr("未连接到 GB/T 28181 平台", "Not connected to GB/T 28181 platform"))
	}

	if logMsg != nil {
		c.logSIP(core.DirTX, peer, *logMsg, raw, logMsg.IsResponse && logMsg.StatusCode >= 400)
	} else if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      peer,
			FC:        "RAW",
			Summary:   fmt.Sprintf(core.Tr("发送原始 SIP 报文 (%d B)", "Sent raw SIP frame (%d B)"), len(raw)),
			RawHex:    core.FormatHexBytes(RedactRawSIP(raw)),
			Fields:    []core.FieldDetail{{Name: "RawSIP", Raw: fmt.Sprintf("%d B", len(raw)), Value: string(RedactRawSIP(raw[:minInt(len(raw), 120)]))}},
		})
	}
	return nil
}

func (c *Client) sendRequestAndWait(msg Message, timeout time.Duration) (Message, error) {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	cseqNum, _ := cseqNumberAndMethod(msg.Get("CSeq"))
	key := msg.Get("Call-ID") + "|" + strconv.Itoa(cseqNum)
	ch := make(chan Message, 1)
	c.pendMu.Lock()
	c.pending[key] = ch
	c.pendMu.Unlock()
	defer func() {
		c.pendMu.Lock()
		delete(c.pending, key)
		c.pendMu.Unlock()
	}()

	if err := c.sendRaw(msg.Encode(), &msg); err != nil {
		return Message{}, err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp, ok := <-ch:
		if !ok {
			return Message{}, errors.New(core.Tr("连接已关闭", "Connection closed"))
		}
		return resp, nil
	case <-timer.C:
		return Message{}, fmt.Errorf(core.Tr("等待平台应答超时 (%s)", "Timed out waiting for platform response (%s)"), msg.Method)
	}
}

func (c *Client) localAddrStr() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.tcpConn != nil {
		return c.tcpConn.LocalAddr().String()
	}
	if c.udpConn != nil {
		return c.udpConn.LocalAddr().String()
	}
	return "127.0.0.1:0"
}

func (c *Client) newClientRequest(method, targetID, contentType, body string) Message {
	cfg := c.GetConfig()
	if targetID == "" {
		targetID = cfg.ServerID
	}
	tr := strings.ToUpper(cfg.Transport)
	local := c.localAddrStr()
	seq := c.cseq.Add(1)
	uri := fmt.Sprintf("sip:%s@%s", targetID, cfg.Realm)
	m := Message{Method: method, URI: uri, Body: body}
	m.Add("Via", fmt.Sprintf("SIP/2.0/%s %s;rport;branch=%s", tr, local, newBranch()))
	m.Add("From", fmt.Sprintf("<sip:%s@%s>;tag=%s", cfg.DeviceID, cfg.Realm, randHex(6)))
	m.Add("To", fmt.Sprintf("<sip:%s@%s>", targetID, cfg.Realm))
	m.Add("Call-ID", fmt.Sprintf("%s@%s", randHex(8), cfg.DeviceID))
	m.Add("CSeq", fmt.Sprintf("%d %s", seq, method))
	m.Add("Max-Forwards", "70")
	m.Add("User-Agent", "ProtoSim-GB28181-IPC/1.0")
	if contentType != "" {
		m.Add("Content-Type", contentType)
	}
	return m
}

// Register sends SIP REGISTER and automatically handles 401 MD5 Digest challenge.
func (c *Client) Register(expires int) (map[string]any, error) {
	cfg := c.GetConfig()
	if expires < 0 {
		expires = cfg.Expires
	}
	to := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	req := c.newClientRequest("REGISTER", cfg.ServerID, "", "")
	req.Add("Contact", fmt.Sprintf("<sip:%s@%s>", cfg.DeviceID, c.localAddrStr()))
	req.Add("Expires", strconv.Itoa(expires))

	resp, err := c.sendRequestAndWait(req, to)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 401 {
		params := ParseAuthParams(resp.Get("WWW-Authenticate"))
		realm := params["realm"]
		if realm == "" {
			realm = cfg.Realm
		}
		nonce := params["nonce"]
		qop := params["qop"]
		if strings.Contains(qop, "auth") {
			qop = "auth"
		} else {
			qop = ""
		}
		nc := "00000001"
		cnonce := randHex(8)
		digest := ComputeDigestResponse(cfg.DeviceID, realm, cfg.Password, "REGISTER", req.URI, nonce, nc, cnonce, qop)
		authHdr := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=MD5`,
			cfg.DeviceID, realm, nonce, req.URI, digest)
		if qop == "auth" {
			authHdr += fmt.Sprintf(`, qop=auth, nc=%s, cnonce="%s"`, nc, cnonce)
		}
		req2 := c.newClientRequest("REGISTER", cfg.ServerID, "", "")
		req2.Set("Call-ID", req.Get("Call-ID"))
		req2.Add("Contact", fmt.Sprintf("<sip:%s@%s>", cfg.DeviceID, c.localAddrStr()))
		req2.Add("Expires", strconv.Itoa(expires))
		req2.Add("Authorization", authHdr)
		resp, err = c.sendRequestAndWait(req2, to)
		if err != nil {
			return nil, err
		}
	}

	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	c.mu.Lock()
	if ok {
		c.registered = expires > 0
		c.lastRegisterAt = time.Now().Format("15:04:05")
		c.lastError = ""
	} else {
		c.lastError = fmt.Sprintf("REGISTER %d %s", resp.StatusCode, resp.Reason)
	}
	c.mu.Unlock()
	c.emitStatus()
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason, "registered": ok && expires > 0}, nil
}

func (c *Client) SendKeepalive() (int, error) {
	cfg := c.GetConfig()
	sn := int(c.cseq.Add(1))
	body := MarshalKeepalive(sn, cfg.DeviceID, "OK")
	req := c.newClientRequest("MESSAGE", cfg.ServerID, "Application/MANSCDP+xml", body)
	resp, err := c.sendRequestAndWait(req, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode < 300 {
		c.keepSent.Add(1)
		c.mu.Lock()
		c.lastKeepalive = time.Now().Format("15:04:05")
		c.mu.Unlock()
		c.emitStatus()
	}
	return resp.StatusCode, nil
}

func (c *Client) SendAlarm(channelID, priority, method, description string) (int, error) {
	cfg := c.GetConfig()
	if channelID == "" {
		channelID = cfg.DeviceID
	}
	if priority == "" {
		priority = "2"
	}
	if method == "" {
		method = "5"
	}
	if description == "" {
		description = "Motion detected"
	}
	sn := int(c.cseq.Add(1))
	body := MarshalAlarm(AlarmNotify{
		SN:               sn,
		DeviceID:         channelID,
		AlarmPriority:    priority,
		AlarmMethod:      method,
		AlarmTime:        time.Now().Format("2006-01-02T15:04:05"),
		AlarmDescription: description,
	})
	req := c.newClientRequest("MESSAGE", cfg.ServerID, "Application/MANSCDP+xml", body)
	resp, err := c.sendRequestAndWait(req, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode < 300 {
		c.alarmsSent.Add(1)
		c.emitStatus()
	}
	return resp.StatusCode, nil
}

func (c *Client) SendRawSIP(rawText string) error {
	if strings.TrimSpace(rawText) == "" {
		return errors.New(core.Tr("原始 SIP 报文不能为空", "Raw SIP text cannot be empty"))
	}
	// Normalize LF to CRLF for RFC 3261 wire correctness.
	norm := strings.ReplaceAll(rawText, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\n", "\r\n")
	if !strings.Contains(norm, "\r\n\r\n") {
		norm += "\r\n\r\n"
	}
	raw := []byte(norm)
	if m, err := ParseMessage(raw); err == nil {
		return c.sendRaw(raw, &m)
	}
	return c.sendRaw(raw, nil)
}

func (c *Client) handleIncoming(msg Message, raw []byte, peer string) {
	c.logSIP(core.DirRX, peer, msg, raw, msg.IsResponse && msg.StatusCode >= 400)
	if msg.IsResponse {
		cseqNum, _ := cseqNumberAndMethod(msg.Get("CSeq"))
		key := msg.Get("Call-ID") + "|" + strconv.Itoa(cseqNum)
		c.pendMu.Lock()
		ch, ok := c.pending[key]
		if ok {
			delete(c.pending, key)
		}
		c.pendMu.Unlock()
		if ok {
			select {
			case ch <- msg:
			default:
			}
		}
		return
	}

	switch msg.Method {
	case "MESSAGE":
		c.handleServerMANSCDP(msg)
	case "INVITE":
		c.handleServerInvite(msg)
	case "ACK":
		cid := msg.Get("Call-ID")
		c.streamsMu.Lock()
		ms := c.streams[cid]
		c.streamsMu.Unlock()
		if ms != nil {
			ms.ackOnce.Do(func() { close(ms.ackCh) })
		}
	case "BYE":
		cid := msg.Get("Call-ID")
		c.stopStream(cid)
		resp := buildResponse(msg, 200, "OK")
		_ = c.sendRaw(resp.Encode(), &resp)
		c.emitStatus()
	default:
		resp := buildResponse(msg, 200, "OK")
		_ = c.sendRaw(resp.Encode(), &resp)
	}
}

func (c *Client) handleServerMANSCDP(req Message) {
	cfg := c.GetConfig()
	var env manscdpEnvelope
	_ = xml.Unmarshal([]byte(req.Body), &env)
	cmdType := strings.TrimSpace(env.CmdType)

	switch cmdType {
	case "Catalog":
		resp := buildResponse(req, 200, "OK")
		_ = c.sendRaw(resp.Encode(), &resp)
		go func(sn int) {
			chs := cfg.Channels
			partSize := cfg.CatalogPartSize
			if partSize <= 0 || partSize >= len(chs) {
				body := MarshalCatalogResponse(sn, cfg.DeviceID, len(chs), chs)
				m := c.newClientRequest("MESSAGE", cfg.ServerID, "Application/MANSCDP+xml", body)
				_, _ = c.sendRequestAndWait(m, 3*time.Second)
				return
			}
			for i := 0; i < len(chs); i += partSize {
				end := i + partSize
				if end > len(chs) {
					end = len(chs)
				}
				body := MarshalCatalogResponse(sn, cfg.DeviceID, len(chs), chs[i:end])
				m := c.newClientRequest("MESSAGE", cfg.ServerID, "Application/MANSCDP+xml", body)
				_, _ = c.sendRequestAndWait(m, 3*time.Second)
			}
		}(env.SN)

	case "DeviceInfo":
		resp := buildResponse(req, 200, "OK")
		_ = c.sendRaw(resp.Encode(), &resp)
		go func(sn int) {
			body := MarshalDeviceInfoResponse(DeviceInfoResponse{
				SN:           sn,
				DeviceID:     cfg.DeviceID,
				DeviceName:   cfg.DeviceName,
				Manufacturer: cfg.Manufacturer,
				Model:        cfg.Model,
				Firmware:     cfg.Firmware,
				Channel:      len(cfg.Channels),
			})
			m := c.newClientRequest("MESSAGE", cfg.ServerID, "Application/MANSCDP+xml", body)
			_, _ = c.sendRequestAndWait(m, 3*time.Second)
		}(env.SN)

	case "DeviceStatus":
		resp := buildResponse(req, 200, "OK")
		_ = c.sendRaw(resp.Encode(), &resp)
		go func(sn int) {
			body := MarshalDeviceStatusResponse(DeviceStatusResponse{
				SN:         sn,
				DeviceID:   cfg.DeviceID,
				Online:     "ONLINE",
				Status:     "OK",
				Encode:     "ON",
				Record:     "OFF",
				DeviceTime: time.Now().Format("2006-01-02T15:04:05"),
			})
			m := c.newClientRequest("MESSAGE", cfg.ServerID, "Application/MANSCDP+xml", body)
			_, _ = c.sendRequestAndWait(m, 3*time.Second)
		}(env.SN)

	case "DeviceControl":
		ptz, err := ParsePTZCmd(env.PTZCmd)
		if err != nil {
			resp := buildResponse(req, 400, "Bad Request")
			_ = c.sendRaw(resp.Encode(), &resp)
			return
		}
		c.ptzRecv.Add(1)
		c.mu.Lock()
		c.lastPTZ = fmt.Sprintf("%s (%s)", ptz.Action, ptz.Hex)
		c.mu.Unlock()
		resp := buildResponse(req, 200, "OK")
		_ = c.sendRaw(resp.Encode(), &resp)
		c.emitStatus()
		go func(sn int, devID string) {
			body := MarshalSimpleResponse("DeviceControl", sn, devID, "OK")
			m := c.newClientRequest("MESSAGE", cfg.ServerID, "Application/MANSCDP+xml", body)
			_, _ = c.sendRequestAndWait(m, 3*time.Second)
		}(env.SN, env.DeviceID)

	default:
		resp := buildResponse(req, 200, "OK")
		_ = c.sendRaw(resp.Encode(), &resp)
	}
}

func (c *Client) handleServerInvite(req Message) {
	cfg := c.GetConfig()
	offer, err := ParseGBSDP(req.Body)
	if err != nil {
		resp := buildResponse(req, 400, "Bad SDP")
		_ = c.sendRaw(resp.Encode(), &resp)
		return
	}
	cid := req.Get("Call-ID")
	chID := extractSIPUser(req.URI)
	if chID == "" && len(cfg.Channels) > 0 {
		chID = cfg.Channels[0].DeviceID
	}

	c.stopStream(cid)

	ms := &clientMediaStream{
		callID:  cid,
		ssrcNum: offer.SSRCNumber(),
		isTCP:   offer.IsTCP(),
		ackCh:   make(chan struct{}),
		stopCh:  make(chan struct{}),
		info: ClientStreamInfo{
			CallID:     cid,
			ChannelID:  chID,
			SSRC:       offer.SSRC,
			Mode:       "udp",
			TargetAddr: net.JoinHostPort(offer.IP, strconv.Itoa(offer.Port)),
			StartedAt:  time.Now().Format("15:04:05"),
		},
	}

	localIP := "127.0.0.1"
	if h, _, serr := net.SplitHostPort(c.localAddrStr()); serr == nil && h != "" && h != "0.0.0.0" {
		localIP = h
	}
	ans := &GBSDP{
		OriginUser:  cfg.DeviceID,
		SessionName: offer.SessionName,
		IP:          localIP,
		Port:        offer.Port,
		Proto:       offer.Proto,
		Direction:   "sendonly",
		SSRC:        offer.SSRC,
		MediaSpec:   offer.MediaSpec,
	}

	if offer.IsTCP() {
		if offer.Setup == "active" {
			ln, lerr := net.Listen("tcp", "127.0.0.1:0")
			if lerr != nil {
				resp := buildResponse(req, 500, "Media Listen Failed")
				_ = c.sendRaw(resp.Encode(), &resp)
				return
			}
			ms.tcpLn = ln
			ms.tcpActive = true
			ms.info.Mode = "tcp-active"
			ans.Setup = "passive"
			ans.Connection = "new"
			ans.Port = ln.Addr().(*net.TCPAddr).Port
		} else {
			ms.info.Mode = "tcp-passive"
			ans.Setup = "active"
			ans.Connection = "new"
		}
	}

	resp := buildResponse(req, 200, "OK")
	resp.Add("Content-Type", "application/sdp")
	resp.Add("Contact", fmt.Sprintf("<sip:%s@%s>", cfg.DeviceID, c.localAddrStr()))
	resp.Body = ans.Marshal()

	c.streamsMu.Lock()
	c.streams[cid] = ms
	c.streamsMu.Unlock()

	if err := c.sendRaw(resp.Encode(), &resp); err != nil {
		c.stopStream(cid)
		return
	}

	c.mu.RLock()
	clientStop := c.stopCh
	c.mu.RUnlock()
	c.wg.Add(1)
	go c.runMediaStream(ms, offer, cfg, clientStop)
	c.emitStatus()
}

func (c *Client) runMediaStream(ms *clientMediaStream, offer *GBSDP, cfg ClientConfig, clientStop chan struct{}) {
	defer func() {
		c.streamsMu.Lock()
		if cur, ok := c.streams[ms.callID]; ok && cur == ms {
			delete(c.streams, ms.callID)
		}
		c.streamsMu.Unlock()
		c.closeClientStream(ms)
		c.emitStatus()
		c.wg.Done()
	}()

	// Wait briefly for ACK per RFC 3261 before transmitting media.
	ackTimer := time.NewTimer(3 * time.Second)
	select {
	case <-ms.ackCh:
		ackTimer.Stop()
	case <-ackTimer.C:
	case <-ms.stopCh:
		ackTimer.Stop()
		return
	case <-clientStop:
		ackTimer.Stop()
		return
	}

	var src h264Source
	if cfg.H264FilePath != "" {
		if fs, err := loadH264FileSource(cfg.H264FilePath); err == nil {
			src = fs
		}
	}
	if src == nil {
		src = newSynthH264Source(cfg.SynthWidth, cfg.SynthHeight, cfg.SynthFPS, cfg.SynthGOP)
	}
	ms.mu.Lock()
	ms.info.Source = src.Kind()
	ms.mu.Unlock()
	c.mu.Lock()
	c.h264Source = src.Kind()
	c.mu.Unlock()

	target := net.JoinHostPort(offer.IP, strconv.Itoa(offer.Port))
	var tc net.Conn
	var uc *net.UDPConn
	var err error

	if ms.isTCP {
		if ms.tcpActive && ms.tcpLn != nil {
			tc, err = ms.tcpLn.Accept()
		} else {
			tc, err = net.DialTimeout("tcp", target, 3*time.Second)
		}
		if err != nil {
			c.logSys("ERROR", target, core.Tr("建立 TCP/RTP 媒体连接失败: ", "Failed to open TCP/RTP media conn: ")+err.Error(), true)
			return
		}
		ms.mu.Lock()
		ms.tcpConn = tc
		ms.mu.Unlock()
	} else {
		ra, rerr := net.ResolveUDPAddr("udp", target)
		if rerr != nil {
			return
		}
		uc, err = net.DialUDP("udp", nil, ra)
		if err != nil {
			c.logSys("ERROR", target, core.Tr("建立 UDP/RTP 媒体套接字失败: ", "Failed to open UDP/RTP media socket: ")+err.Error(), true)
			return
		}
		ms.mu.Lock()
		ms.udpConn = uc
		ms.mu.Unlock()
	}

	fps := cfg.SynthFPS
	if fps <= 0 {
		fps = 10
	}
	frameInterval := time.Second / time.Duration(fps)
	ptsStep := uint64(90000 / fps)
	var pts uint64
	var seq uint16
	var psmVer uint8
	var pktCount uint64

	sendFrame := func() bool {
		annexB, isKey := src.NextFrame()
		if len(annexB) == 0 {
			return true
		}
		if isKey {
			psmVer = (psmVer + 1) & 0x1F
		}
		ps := MuxPSFrame(annexB, pts, isKey, psmVer)
		pts += ptsStep
		ms.mu.Lock()
		ms.info.PSPacks++
		ms.mu.Unlock()
		c.psPacksSent.Add(1)

		maxPayload := cfg.RTPPayloadMax
		if maxPayload <= 0 {
			maxPayload = 1400
		}
		for off := 0; off < len(ps); off += maxPayload {
			end := off + maxPayload
			if end > len(ps) {
				end = len(ps)
			}
			marker := end == len(ps)
			pkt := &rtp.Packet{
				Version:        rtp.Version,
				PayloadType:    PTPS,
				Marker:         marker,
				SequenceNumber: seq,
				Timestamp:      uint32(pts),
				SSRC:           ms.ssrcNum,
				Payload:        ps[off:end],
			}
			seq++
			rawRTP, eerr := pkt.Encode()
			if eerr != nil {
				return false
			}
			var werr error
			if tc != nil {
				_ = tc.SetWriteDeadline(time.Now().Add(2 * time.Second))
				werr = WriteRFC4571(tc, rawRTP)
			} else {
				_, werr = uc.Write(rawRTP)
			}
			if werr != nil {
				return false
			}
			pktCount++
			c.rtpPktsSent.Add(1)
			ms.mu.Lock()
			ms.info.RTPPackets++
			ms.info.BytesSent += uint64(len(rawRTP))
			ms.mu.Unlock()

			if pktCount == 1 || (isKey && off == 0) || pktCount%uint64(cfg.LogMediaEveryN) == 0 {
				if c.host != nil {
					var info *PSDemuxResult
					if off == 0 {
						d := DemuxPS(ps)
						info = &d
					}
					c.host.Log(core.FrameLog{
						Direction: core.DirTX,
						Peer:      target,
						FC:        "RTP/PS",
						Summary:   fmt.Sprintf("RTP/PS PT=%d seq=%d ts=%d M=%v (%d B)", pkt.PayloadType, pkt.SequenceNumber, pkt.Timestamp, pkt.Marker, len(pkt.Payload)),
						RawHex:    core.FormatHexBytes(rawRTP[:minInt(len(rawRTP), 48)]),
						Fields:    DescribeRTPPSFields(pkt, tc != nil, info),
					})
				}
			}
		}
		return true
	}

	// Send first keyframe immediately so short E2E tests receive PS/H.264 right away.
	if !sendFrame() {
		return
	}
	ticker := time.NewTicker(frameInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ms.stopCh:
			return
		case <-clientStop:
			return
		case <-ticker.C:
			if !sendFrame() {
				return
			}
		}
	}
}

func (c *Client) StopStream(callID string) error {
	if callID == "" {
		c.stopAllStreams()
		return nil
	}
	c.stopStream(callID)
	c.emitStatus()
	return nil
}

func (c *Client) stopStream(callID string) {
	c.streamsMu.Lock()
	ms, ok := c.streams[callID]
	if ok {
		delete(c.streams, callID)
	}
	c.streamsMu.Unlock()
	if ok {
		c.closeClientStream(ms)
	}
}

func (c *Client) stopAllStreams() {
	c.streamsMu.Lock()
	list := make([]*clientMediaStream, 0, len(c.streams))
	for k, ms := range c.streams {
		list = append(list, ms)
		delete(c.streams, k)
	}
	c.streamsMu.Unlock()
	for _, ms := range list {
		c.closeClientStream(ms)
	}
}

func (c *Client) closeClientStream(ms *clientMediaStream) {
	if ms == nil || !ms.stopped.CompareAndSwap(false, true) {
		return
	}
	close(ms.stopCh)
	ms.mu.Lock()
	ln := ms.tcpLn
	tc := ms.tcpConn
	uc := ms.udpConn
	ms.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if tc != nil {
		_ = tc.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
}

func unmarshalXML(data []byte, dst any) error {
	return xml.Unmarshal(data, dst)
}
