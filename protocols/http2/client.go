package http2

import (
	"crypto/tls"
	"encoding/base64"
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

type clientStream struct {
	id         uint32
	headers    []HeaderField
	body       []byte
	sendWin    int64
	recvWin    int64
	dataFrames int
	hdrFrames  int
	startAt    time.Time
	done       chan ResponseResult
	closed     bool
}

type pingWaiter struct {
	opaque [8]byte
	sentAt time.Time
	ch     chan time.Duration
}

type Client struct {
	host core.Host

	mu           sync.RWMutex
	cfg          ClientConfig
	running      bool
	conn         net.Conn
	peer         string
	alpn         string
	tlsVersion   string
	state        string
	lastError    string
	stopCh       chan struct{}
	reconnectCh  chan bool
	wg           sync.WaitGroup
	writeMu      sync.Mutex
	winCond      *sync.Cond
	connMu       sync.Mutex
	peerSet      PeerSettings
	localSet     PeerSettings
	hpackEnc     *HPACKEncoder
	hpackDec     *HPACKDecoder
	nextStreamID uint32
	streams      map[uint32]*clientStream
	connSendWin  int64
	connRecvWin  int64
	contSID      uint32
	contBuf      []byte
	contEndStr   bool
	pings        map[[8]byte]*pingWaiter
	lastResponse *ResponseResult

	txFrames atomic.Uint64
	rxFrames atomic.Uint64
	errCount atomic.Uint64
	pingSeq  atomic.Uint64
}

func NewClient(host core.Host) *Client {
	c := &Client{
		host:        host,
		cfg:         DefaultClientConfig(),
		state:       core.ConnStateStopped,
		peerSet:     DefaultPeerSettings(),
		streams:     make(map[uint32]*clientStream),
		pings:       make(map[[8]byte]*pingWaiter),
		connSendWin: DefaultInitialWindowSize,
		connRecvWin: DefaultInitialWindowSize,
	}
	c.winCond = sync.NewCond(&c.connMu)
	return c
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("HTTP/2 客户端已在运行", "HTTP/2 client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	rch := make(chan bool, 1)
	c.reconnectCh = rch
	c.mu.Unlock()

	conn, alpn, tlsVer, err := c.dialAndPreface(cfg)
	if err != nil {
		c.errCount.Add(1)
		c.setState(core.ConnStateDisconnected, err.Error())
		c.logSys("ERROR", core.Tr("HTTP/2 连接失败: ", "HTTP/2 connect failed: ")+err.Error(), true)
		c.mu.Lock()
		c.running = false
		c.stopCh = nil
		c.reconnectCh = nil
		c.mu.Unlock()
		return err
	}

	c.installConn(conn, alpn, tlsVer, cfg, stopCh)
	c.mu.Lock()
	c.wg.Add(1)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("HTTP/2 已连接: %s (%s)", "HTTP/2 connected: %s (%s)"), conn.RemoteAddr().String(), c.modeDesc(cfg, alpn)), false)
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
	c.conn = nil
	c.stopCh = nil
	c.reconnectCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		// Best-effort quick GOAWAY(NO_ERROR).
		c.writeMu.Lock()
		_ = conn.SetWriteDeadline(time.Now().Add(40 * time.Millisecond))
		raw := EncodeFrame(FrameGoAway, 0, 0, EncodeGoAwayPayload(0, ErrCodeNoError, []byte("client stop")))
		if _, err := conn.Write(raw); err == nil {
			c.logTx(conn.RemoteAddr().String(), raw, nil)
		}
		c.writeMu.Unlock()
		_ = conn.Close()
	}
	c.failAllWaiters(core.Tr("客户端已停止", "Client stopped"))
	c.wg.Wait()
	c.logSys("STOP", core.Tr("HTTP/2 客户端已停止", "HTTP/2 client stopped"), false)
	c.emitStatus()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil || c.reconnectCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	conn := c.conn
	c.conn = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.failAllWaiters(core.Tr("正在手动重连", "Manual reconnect in progress"))
	c.emitStatus()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) modeDesc(cfg ClientConfig, alpn string) string {
	if cfg.UseTLS {
		return fmt.Sprintf("h2 TLS ALPN=%s", alpn)
	}
	return "h2c Prior Knowledge"
}

func (c *Client) dialAndPreface(cfg ClientConfig) (net.Conn, string, string, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	if timeout < 1500*time.Millisecond {
		timeout = 1500 * time.Millisecond
	}
	rawConn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, "", "", err
	}
	conn := rawConn
	alpn := "h2c"
	tlsVer := ""
	if cfg.UseTLS {
		tcfg := &tls.Config{
			ServerName:         cfg.Host,
			InsecureSkipVerify: cfg.InsecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{ALPNProtocolH2},
		}
		tc := tls.Client(rawConn, tcfg)
		_ = tc.SetDeadline(time.Now().Add(timeout))
		if err := tc.Handshake(); err != nil {
			_ = rawConn.Close()
			return nil, "", "", fmt.Errorf(core.Tr("TLS 握手失败: %w", "TLS handshake failed: %w"), err)
		}
		_ = tc.SetDeadline(time.Time{})
		st := tc.ConnectionState()
		alpn = st.NegotiatedProtocol
		tlsVer = tlsVersionName(st.Version)
		if alpn != ALPNProtocolH2 {
			_ = tc.Close()
			return nil, "", "", fmt.Errorf(core.Tr("服务端 ALPN 未协商为 h2 (实际 %q)", "Server ALPN did not negotiate h2 (got %q)"), alpn)
		}
		conn = tc
	}

	peer := conn.RemoteAddr().String()
	// Send client connection preface (24B) + initial SETTINGS frame.
	preface := []byte(ClientPreface)
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(preface); err != nil {
		_ = conn.Close()
		return nil, "", "", err
	}
	sum, fc, fields, isErr := DescribeHTTP2Preface(preface)
	c.txFrames.Add(1)
	c.logFrame(core.DirTX, peer, fc, sum, preface, fields, isErr)

	settings := []Setting{
		{ID: SettingHeaderTableSize, Value: cfg.HeaderTableSize},
		{ID: SettingEnablePush, Value: 0},
		{ID: SettingInitialWindowSize, Value: cfg.InitialWindowSize},
		{ID: SettingMaxFrameSize, Value: cfg.MaxFrameSize},
	}
	sraw := EncodeFrame(FrameSettings, 0, 0, EncodeSettingsPayload(settings))
	if _, err := conn.Write(sraw); err != nil {
		_ = conn.Close()
		return nil, "", "", err
	}
	_ = conn.SetWriteDeadline(time.Time{})
	c.logTx(peer, sraw, nil)
	return conn, alpn, tlsVer, nil
}

func (c *Client) installConn(conn net.Conn, alpn, tlsVer string, cfg ClientConfig, stopCh chan struct{}) {
	peer := conn.RemoteAddr().String()
	c.connMu.Lock()
	c.peerSet = DefaultPeerSettings()
	c.localSet = PeerSettings{
		HeaderTableSize:      cfg.HeaderTableSize,
		EnablePush:           0,
		MaxConcurrentStreams: 100,
		InitialWindowSize:    cfg.InitialWindowSize,
		MaxFrameSize:         cfg.MaxFrameSize,
		MaxHeaderListSize:    65536,
	}
	c.hpackEnc = NewHPACKEncoder(DefaultHeaderTableSize, cfg.UseHuffman)
	c.hpackDec = NewHPACKDecoder(int(cfg.HeaderTableSize), 65536)
	c.nextStreamID = 1
	c.streams = make(map[uint32]*clientStream)
	c.pings = make(map[[8]byte]*pingWaiter)
	c.connSendWin = DefaultInitialWindowSize
	c.connRecvWin = int64(cfg.InitialWindowSize)
	c.contSID = 0
	c.contBuf = nil
	c.connMu.Unlock()

	c.mu.Lock()
	c.conn = conn
	c.peer = peer
	c.alpn = alpn
	c.tlsVersion = tlsVer
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.wg.Add(1)
	go c.readLoop(conn, peer, stopCh)
	c.mu.Unlock()
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		c.connMu.Lock()
		maxFS := c.localSet.MaxFrameSize
		c.connMu.Unlock()

		fr, raw, err := ReadFrame(conn, maxFS)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if len(raw) > 0 {
				c.logRx(peer, raw, nil, true)
			}
			c.markDisconnected(conn, err)
			return
		}
		if stop := c.handleFrame(conn, peer, fr, raw); stop {
			c.markDisconnected(conn, errors.New(core.Tr("对端已关闭连接 (GOAWAY/协议错误)", "Peer closed connection (GOAWAY/protocol error)")))
			return
		}
	}
}

func (c *Client) handleFrame(conn net.Conn, peer string, fr Frame, raw []byte) bool {
	hdr := fr.Header
	switch hdr.Type {
	case FrameSettings:
		settings, err := ParseSettingsPayload(hdr.Flags, fr.Payload)
		if err != nil {
			c.logRx(peer, raw, nil, true)
			return true
		}
		c.logRx(peer, raw, nil, false)
		if hdr.Flags&FlagAck != 0 {
			return false
		}
		c.connMu.Lock()
		oldWin := int64(c.peerSet.InitialWindowSize)
		for _, s := range settings {
			if s.ID == SettingHeaderTableSize {
				c.hpackEnc.SetMaxDynamicTableSize(int(s.Value))
			}
			_ = c.peerSet.Apply(s)
		}
		newWin := int64(c.peerSet.InitialWindowSize)
		if delta := newWin - oldWin; delta != 0 {
			for _, st := range c.streams {
				if !st.closed {
					st.sendWin += delta
				}
			}
			c.winCond.Broadcast()
		}
		c.connMu.Unlock()
		_ = c.writeFrame(conn, peer, EncodeFrame(FrameSettings, FlagAck, 0, nil), nil)
		c.emitStatus()
		return false

	case FramePing:
		if len(fr.Payload) != 8 {
			c.logRx(peer, raw, nil, true)
			return true
		}
		c.logRx(peer, raw, nil, false)
		var opaque [8]byte
		copy(opaque[:], fr.Payload)
		if hdr.Flags&FlagAck != 0 {
			c.connMu.Lock()
			if pw, ok := c.pings[opaque]; ok {
				delete(c.pings, opaque)
				c.connMu.Unlock()
				select {
				case pw.ch <- time.Since(pw.sentAt):
				default:
				}
			} else {
				c.connMu.Unlock()
			}
			return false
		}
		_ = c.writeFrame(conn, peer, EncodeFrame(FramePing, FlagAck, 0, EncodePingPayload(opaque)), nil)
		return false

	case FrameWindowUpdate:
		inc, err := ParseWindowUpdatePayload(fr.Payload)
		if err != nil {
			c.logRx(peer, raw, nil, true)
			return true
		}
		c.logRx(peer, raw, nil, inc == 0)
		if inc == 0 {
			return hdr.StreamID == 0
		}
		c.connMu.Lock()
		if hdr.StreamID == 0 {
			c.connSendWin += int64(inc)
		} else if st, ok := c.streams[hdr.StreamID]; ok {
			st.sendWin += int64(inc)
		}
		c.winCond.Broadcast()
		c.connMu.Unlock()
		return false

	case FrameRSTStream:
		code, err := ParseRSTStreamPayload(fr.Payload)
		c.logRx(peer, raw, nil, true)
		if err != nil {
			return false
		}
		c.connMu.Lock()
		st, ok := c.streams[hdr.StreamID]
		if ok {
			delete(c.streams, hdr.StreamID)
			st.closed = true
			c.winCond.Broadcast()
		}
		c.connMu.Unlock()
		if ok && st.done != nil {
			res := ResponseResult{
				StreamID:   st.id,
				DurationMs: time.Since(st.startAt).Milliseconds(),
				Error:      fmt.Sprintf(core.Tr("服务端复位流 RST_STREAM: %s", "Server reset stream RST_STREAM: %s"), ErrorCodeText(code)),
			}
			select {
			case st.done <- res:
			default:
			}
		}
		return false

	case FrameGoAway:
		lastID, code, debug, err := ParseGoAwayPayload(fr.Payload)
		c.logRx(peer, raw, nil, err != nil || code != ErrCodeNoError)
		msg := fmt.Sprintf(core.Tr("收到 GOAWAY: lastStream=%d err=%s debug=%s", "Received GOAWAY: lastStream=%d err=%s debug=%s"), lastID, ErrorCodeText(code), string(debug))
		c.mu.Lock()
		c.lastError = msg
		c.mu.Unlock()
		c.failAllWaiters(msg)
		return true

	case FrameHeaders:
		frag, _, _, err := DecodeHeadersPayload(hdr.Flags, fr.Payload)
		if err != nil {
			c.logRx(peer, raw, nil, true)
			return true
		}
		endStream := hdr.Flags&FlagEndStream != 0
		endHeaders := hdr.Flags&FlagEndHeaders != 0
		if !endHeaders {
			c.connMu.Lock()
			c.contSID = hdr.StreamID
			c.contBuf = append([]byte(nil), frag...)
			c.contEndStr = endStream
			if st, ok := c.streams[hdr.StreamID]; ok {
				st.hdrFrames++
			}
			c.connMu.Unlock()
			c.logRx(peer, raw, nil, false)
			return false
		}
		return c.completeHeaders(peer, hdr.StreamID, raw, frag, endStream, true)

	case FrameContinuation:
		c.connMu.Lock()
		if c.contSID == 0 || hdr.StreamID != c.contSID {
			c.connMu.Unlock()
			c.logRx(peer, raw, nil, true)
			return true
		}
		c.contBuf = append(c.contBuf, fr.Payload...)
		if st, ok := c.streams[hdr.StreamID]; ok {
			st.hdrFrames++
		}
		if hdr.Flags&FlagEndHeaders == 0 {
			c.connMu.Unlock()
			c.logRx(peer, raw, nil, false)
			return false
		}
		sid := c.contSID
		block := c.contBuf
		endStream := c.contEndStr
		c.contSID = 0
		c.contBuf = nil
		c.connMu.Unlock()
		return c.completeHeaders(peer, sid, raw, block, endStream, false)

	case FrameData:
		data, _, err := DecodeDataPayload(hdr.Flags, fr.Payload)
		if err != nil {
			c.logRx(peer, raw, nil, true)
			return true
		}
		c.logRx(peer, raw, nil, false)
		endStream := hdr.Flags&FlagEndStream != 0
		payloadLen := uint32(len(fr.Payload))

		c.connMu.Lock()
		st, ok := c.streams[hdr.StreamID]
		if ok {
			st.body = append(st.body, data...)
			st.dataFrames++
			st.recvWin -= int64(payloadLen)
			c.connRecvWin -= int64(payloadLen)
		}
		c.connMu.Unlock()

		// Replenish connection + stream flow-control windows promptly.
		if payloadLen > 0 {
			c.connMu.Lock()
			c.connRecvWin += int64(payloadLen)
			if ok && !endStream {
				st.recvWin += int64(payloadLen)
			}
			c.connMu.Unlock()
			_ = c.writeFrame(conn, peer, EncodeFrame(FrameWindowUpdate, 0, 0, EncodeWindowUpdatePayload(payloadLen)), nil)
			if ok && !endStream {
				_ = c.writeFrame(conn, peer, EncodeFrame(FrameWindowUpdate, 0, hdr.StreamID, EncodeWindowUpdatePayload(payloadLen)), nil)
			}
		}
		if endStream && ok {
			c.finishStream(hdr.StreamID)
		}
		return false

	default:
		c.logRx(peer, raw, nil, false)
		return false
	}
}

func (c *Client) completeHeaders(peer string, streamID uint32, raw []byte, block []byte, endStream bool, incHdr bool) bool {
	c.connMu.Lock()
	hdrs, err := c.hpackDec.Decode(block)
	if err != nil {
		c.connMu.Unlock()
		c.logRx(peer, raw, nil, true)
		return true
	}
	if st, ok := c.streams[streamID]; ok {
		if incHdr {
			st.hdrFrames++
		}
		// Skip interim 1xx informational headers for final status while preserving them.
		status := findHeader(hdrs, ":status")
		if len(status) == 3 && status[0] == '1' && !endStream {
			st.headers = append(st.headers, hdrs...)
		} else {
			st.headers = hdrs
		}
	}
	c.connMu.Unlock()
	c.logRx(peer, raw, hdrs, false)
	if endStream {
		c.finishStream(streamID)
	}
	return false
}

func (c *Client) finishStream(streamID uint32) {
	c.connMu.Lock()
	st, ok := c.streams[streamID]
	if !ok {
		c.connMu.Unlock()
		return
	}
	delete(c.streams, streamID)
	st.closed = true
	c.winCond.Broadcast()
	c.connMu.Unlock()

	kv := make([]HeaderKV, 0, len(st.headers))
	status := ""
	for _, h := range st.headers {
		if h.Name == ":status" {
			status = h.Value
			continue
		}
		kv = append(kv, HeaderKV{Key: h.Name, Value: h.Value})
	}
	res := ResponseResult{
		StreamID:   st.id,
		Status:     status,
		Headers:    kv,
		Body:       string(st.body),
		BodyLen:    len(st.body),
		DataFrames: st.dataFrames,
		HdrFrames:  st.hdrFrames,
		DurationMs: time.Since(st.startAt).Milliseconds(),
	}
	c.mu.Lock()
	cp := res
	c.lastResponse = &cp
	c.mu.Unlock()
	if st.done != nil {
		select {
		case st.done <- res:
		default:
		}
	}
	c.emitStatus()
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	peer := c.peer
	c.conn = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.failAllWaiters(err.Error())
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("连接已断开 (%s): %v (自动重连=%v)", "Disconnected (%s): %v (autoReconnect=%v)"), peer, err, autoRec), true)
	c.emitStatus()
	if autoRec && rch != nil {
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

			conn, alpn, tlsVer, err := c.dialAndPreface(cfg)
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
				c.logSys("RECONNECT", core.Tr("重连失败: ", "Reconnect failed: ")+err.Error(), true)
				c.emitStatus()
				if !cfg.AutoReconnect {
					break
				}
				continue
			}

			c.installConn(conn, alpn, tlsVer, cfg, stopCh)
			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已重新连接 HTTP/2 服务端: %s (%s)", "Reconnected to HTTP/2 server: %s (%s)"), conn.RemoteAddr().String(), c.modeDesc(cfg, alpn)), false)
			c.emitStatus()
			break
		}
	}
}

func (c *Client) failAllWaiters(reason string) {
	c.connMu.Lock()
	var streams []*clientStream
	for id, st := range c.streams {
		st.closed = true
		streams = append(streams, st)
		delete(c.streams, id)
	}
	var pings []*pingWaiter
	for k, pw := range c.pings {
		pings = append(pings, pw)
		delete(c.pings, k)
	}
	c.winCond.Broadcast()
	c.connMu.Unlock()

	for _, st := range streams {
		if st.done != nil {
			select {
			case st.done <- ResponseResult{StreamID: st.id, Error: reason}:
			default:
			}
		}
	}
	for _, pw := range pings {
		close(pw.ch)
	}
}

func (c *Client) activeConn() (net.Conn, string, ClientConfig, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.running || c.conn == nil {
		return nil, "", c.cfg, errors.New(core.Tr("HTTP/2 未连接", "HTTP/2 is not connected"))
	}
	return c.conn, c.peer, c.cfg, nil
}

func (c *Client) writeFrame(conn net.Conn, peer string, raw []byte, headers []HeaderField) error {
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		return err
	}
	c.logTx(peer, raw, headers)
	return nil
}

// DoRequest sends a single HTTP/2 request over a new odd stream ID and waits for the full response.
func (c *Client) DoRequest(spec RequestSpec) (ResponseResult, error) {
	conn, peer, cfg, err := c.activeConn()
	if err != nil {
		return ResponseResult{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = "GET"
	}
	path := strings.TrimSpace(spec.Path)
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") && path != "*" {
		path = "/" + path
	}
	scheme := "http"
	if cfg.UseTLS {
		scheme = "https"
	}
	authority := strings.TrimSpace(spec.Authority)
	if authority == "" {
		authority = strings.TrimSpace(cfg.Authority)
	}
	if authority == "" {
		authority = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	}

	var body []byte
	if spec.BodyBase64 != "" {
		body, err = base64.StdEncoding.DecodeString(spec.BodyBase64)
		if err != nil {
			return ResponseResult{}, fmt.Errorf(core.Tr("bodyBase64 解码失败: %w", "bodyBase64 decode failed: %w"), err)
		}
	} else if spec.Body != "" {
		body = []byte(spec.Body)
	}

	hdrs := []HeaderField{
		{Name: ":method", Value: method},
		{Name: ":scheme", Value: scheme},
		{Name: ":authority", Value: authority},
		{Name: ":path", Value: path},
	}
	hasCL := false
	for _, h := range spec.Headers {
		k := strings.ToLower(strings.TrimSpace(h.Key))
		if k == "" || strings.HasPrefix(k, ":") {
			continue
		}
		if k == "content-length" {
			hasCL = true
		}
		hdrs = append(hdrs, HeaderField{Name: k, Value: strings.TrimSpace(h.Value)})
	}
	if len(body) > 0 && !hasCL {
		hdrs = append(hdrs, HeaderField{Name: "content-length", Value: strconv.Itoa(len(body))})
	}
	endOnHeaders := len(body) == 0

	// Serialize HPACK encode + contiguous HEADERS/CONTINUATION write with writeMu.
	c.writeMu.Lock()
	c.connMu.Lock()
	sid := c.nextStreamID
	c.nextStreamID += 2
	st := &clientStream{
		id:      sid,
		sendWin: int64(c.peerSet.InitialWindowSize),
		recvWin: int64(c.localSet.InitialWindowSize),
		startAt: time.Now(),
		done:    make(chan ResponseResult, 1),
	}
	c.streams[sid] = st
	block := c.hpackEnc.Encode(hdrs)
	maxFS := c.peerSet.MaxFrameSize
	if spec.ForceHdrSplit > 0 && uint32(spec.ForceHdrSplit) < maxFS {
		maxFS = uint32(spec.ForceHdrSplit)
	}
	c.connMu.Unlock()

	hdrFrames := SplitHeaderBlockFrames(sid, block, maxFS, endOnHeaders)
	for i, f := range hdrFrames {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, werr := conn.Write(f)
		_ = conn.SetWriteDeadline(time.Time{})
		if werr != nil {
			c.writeMu.Unlock()
			c.markDisconnected(conn, werr)
			return ResponseResult{}, werr
		}
		var lh []HeaderField
		if i == 0 {
			lh = hdrs
		}
		c.logTx(peer, f, lh)
	}
	c.writeMu.Unlock()

	// Send DATA frames respecting flow control windows and peerMaxFrameSize.
	if !endOnHeaders {
		rem := body
		for len(rem) > 0 {
			c.connMu.Lock()
			for !st.closed && (c.connSendWin <= 0 || st.sendWin <= 0) {
				c.winCond.Wait()
			}
			if st.closed {
				c.connMu.Unlock()
				break
			}
			chunk := int64(len(rem))
			if m := int64(c.peerSet.MaxFrameSize); chunk > m {
				chunk = m
			}
			if chunk > c.connSendWin {
				chunk = c.connSendWin
			}
			if chunk > st.sendWin {
				chunk = st.sendWin
			}
			c.connSendWin -= chunk
			st.sendWin -= chunk
			c.connMu.Unlock()

			part := rem[:chunk]
			rem = rem[chunk:]
			flags := uint8(0)
			if len(rem) == 0 {
				flags = FlagEndStream
			}
			if err := c.writeFrame(conn, peer, EncodeFrame(FrameData, flags, sid, part), nil); err != nil {
				c.markDisconnected(conn, err)
				return ResponseResult{}, err
			}
		}
	}

	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-st.done:
		if res.Error != "" {
			return res, errors.New(res.Error)
		}
		return res, nil
	case <-timer.C:
		c.connMu.Lock()
		delete(c.streams, sid)
		st.closed = true
		c.connMu.Unlock()
		return ResponseResult{StreamID: sid, Error: core.Tr("等待 HTTP/2 响应超时", "Timed out waiting for HTTP/2 response")}, fmt.Errorf(core.Tr("流 #%d 等待响应超时 (%s)", "stream #%d timed out waiting for response (%s)"), sid, timeout)
	}
}

// BatchRequests runs multiple HTTP/2 requests concurrently multiplexed on the single connection.
func (c *Client) BatchRequests(specs []RequestSpec) ([]ResponseResult, error) {
	if _, _, _, err := c.activeConn(); err != nil {
		return nil, err
	}
	results := make([]ResponseResult, len(specs))
	var wg sync.WaitGroup
	var firstErr error
	var errMu sync.Mutex
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, req RequestSpec) {
			defer wg.Done()
			res, err := c.DoRequest(req)
			results[idx] = res
			if err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
			}
		}(i, sp)
	}
	wg.Wait()
	return results, firstErr
}

// SendPing sends an 8-byte PING frame and awaits its PING ACK RTT.
func (c *Client) SendPing(opaqueHex string) (int64, string, error) {
	conn, peer, cfg, err := c.activeConn()
	if err != nil {
		return 0, "", err
	}
	var opaque [8]byte
	cleaned := strings.ReplaceAll(strings.TrimSpace(opaqueHex), " ", "")
	if cleaned != "" {
		b, derr := hex.DecodeString(cleaned)
		if derr != nil {
			return 0, "", fmt.Errorf(core.Tr("opaqueHex 解析失败: %w", "opaqueHex parse failed: %w"), derr)
		}
		copy(opaque[:], b)
	} else {
		seq := c.pingSeq.Add(1)
		for i := 7; i >= 0; i-- {
			opaque[i] = byte(seq)
			seq >>= 8
		}
	}
	pw := &pingWaiter{opaque: opaque, sentAt: time.Now(), ch: make(chan time.Duration, 1)}
	c.connMu.Lock()
	c.pings[opaque] = pw
	c.connMu.Unlock()

	if err := c.writeFrame(conn, peer, EncodeFrame(FramePing, 0, 0, EncodePingPayload(opaque)), nil); err != nil {
		c.connMu.Lock()
		delete(c.pings, opaque)
		c.connMu.Unlock()
		return 0, "", err
	}
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	select {
	case rtt, ok := <-pw.ch:
		if !ok {
			return 0, "", errors.New(core.Tr("等待 PING ACK 时连接已断开", "Connection closed while waiting for PING ACK"))
		}
		return rtt.Milliseconds(), strings.ToUpper(hex.EncodeToString(opaque[:])), nil
	case <-time.After(timeout):
		c.connMu.Lock()
		delete(c.pings, opaque)
		c.connMu.Unlock()
		return 0, "", errors.New(core.Tr("等待 PING ACK 超时", "Timed out waiting for PING ACK"))
	}
}

func (c *Client) SendSettings(settings []Setting) error {
	conn, peer, _, err := c.activeConn()
	if err != nil {
		return err
	}
	c.connMu.Lock()
	for _, s := range settings {
		if s.ID == SettingHeaderTableSize {
			c.hpackDec.SetMaxDynamicTableSize(int(s.Value))
		}
		_ = c.localSet.Apply(s)
	}
	c.connMu.Unlock()
	return c.writeFrame(conn, peer, EncodeFrame(FrameSettings, 0, 0, EncodeSettingsPayload(settings)), nil)
}

func (c *Client) SendWindowUpdate(streamID, increment uint32) error {
	conn, peer, _, err := c.activeConn()
	if err != nil {
		return err
	}
	return c.writeFrame(conn, peer, EncodeFrame(FrameWindowUpdate, 0, streamID, EncodeWindowUpdatePayload(increment)), nil)
}

func (c *Client) SendRSTStream(streamID, errCode uint32) error {
	conn, peer, _, err := c.activeConn()
	if err != nil {
		return err
	}
	return c.writeFrame(conn, peer, EncodeFrame(FrameRSTStream, 0, streamID, EncodeRSTStreamPayload(errCode)), nil)
}

func (c *Client) SendGoAway(lastStreamID, errCode uint32, debug string) error {
	conn, peer, _, err := c.activeConn()
	if err != nil {
		return err
	}
	return c.writeFrame(conn, peer, EncodeFrame(FrameGoAway, 0, 0, EncodeGoAwayPayload(lastStreamID, errCode, []byte(debug))), nil)
}

func (c *Client) SendRawHex(hexStr string) error {
	conn, peer, _, err := c.activeConn()
	if err != nil {
		return err
	}
	cleaned := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "").Replace(hexStr)
	if cleaned == "" {
		return errors.New(core.Tr("原始帧 HEX 不能为空", "Raw frame HEX cannot be empty"))
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return fmt.Errorf(core.Tr("HEX 格式错误: %w", "Invalid HEX format: %w"), err)
	}
	return c.writeFrame(conn, peer, raw, nil)
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	state := c.state
	lastErr := c.lastError
	connected := c.conn != nil
	peer := c.peer
	alpn := c.alpn
	tlsVer := c.tlsVersion
	c.mu.RUnlock()

	c.connMu.Lock()
	peerSet := c.peerSet
	localSet := c.localSet
	connWin := c.connSendWin
	nextSID := c.nextStreamID
	c.connMu.Unlock()

	return map[string]any{
		"state":         state,
		"lastError":     lastErr,
		"connected":     connected,
		"peer":          peer,
		"alpn":          alpn,
		"tlsVersion":    tlsVer,
		"nextStreamId":  nextSID,
		"connWindow":    connWin,
		"peerSettings":  peerSet,
		"localSettings": localSet,
		"txFrames":      c.txFrames.Load(),
		"rxFrames":      c.rxFrames.Load(),
		"errors":        c.errCount.Load(),
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	lastResp := c.lastResponse
	c.mu.RUnlock()
	return map[string]any{
		"config":       c.GetConfig(),
		"status":       c.Status(),
		"lastResponse": lastResp,
	}
}

func (c *Client) setState(state, lastErr string) {
	c.mu.Lock()
	c.state = state
	c.lastError = lastErr
	c.mu.Unlock()
	c.emitStatus()
}

func (c *Client) logTx(peer string, raw []byte, headers []HeaderField) {
	sum, fc, fields, isErr := DescribeHTTP2FrameWithHeaders(raw, headers)
	c.txFrames.Add(1)
	if isErr {
		c.errCount.Add(1)
	}
	c.logFrame(core.DirTX, peer, fc, sum, raw, fields, isErr)
}

func (c *Client) logRx(peer string, raw []byte, headers []HeaderField, forceErr bool) {
	sum, fc, fields, isErr := DescribeHTTP2FrameWithHeaders(raw, headers)
	if forceErr {
		isErr = true
	}
	c.rxFrames.Add(1)
	if isErr {
		c.errCount.Add(1)
	}
	c.logFrame(core.DirRX, peer, fc, sum, raw, fields, isErr)
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      c.peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    formatHexCompact(raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) emitStatus() {
	if c.host == nil {
		return
	}
	c.host.Emit("http2:client", c.SnapshotMap())
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("0x%04X", v)
	}
}
