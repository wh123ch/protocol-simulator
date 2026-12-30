package quic

import (
	"context"
	"crypto/tls"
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

type streamWaiter struct {
	data []byte
	done chan struct{}
	once sync.Once
}

// Client implements a pure-Go RFC 9000/9001/9002 QUIC v1 UDP client.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        *net.UDPConn
	qc          *quicConn
	stopCh      chan struct{}
	wg          sync.WaitGroup
	lastError   string
	state       string // "stopped" | "connecting" | "connected" | "error"
	messages    []StreamMessageRecord
	waiters     map[uint64]*streamWaiter
	pathWaiters map[[8]byte]chan struct{}
	ackWaiters  map[uint64]chan struct{}

	totalTx    atomic.Uint64
	totalRx    atomic.Uint64
	totalErr   atomic.Uint64
	nextMsgSeq atomic.Uint64
	lastEmitAt atomic.Int64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:        host,
		cfg:         DefaultClientConfig(),
		state:       "stopped",
		waiters:     make(map[uint64]*streamWaiter),
		pathWaiters: make(map[[8]byte]chan struct{}),
		ackWaiters:  make(map[uint64]chan struct{}),
	}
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
		return errors.New(core.Tr("QUIC 客户端已在运行", "QUIC client is already running"))
	}
	c.cfg = cfg
	c.state = "connecting"
	c.lastError = ""
	c.waiters = make(map[uint64]*streamWaiter)
	c.pathWaiters = make(map[[8]byte]chan struct{})
	c.ackWaiters = make(map[uint64]chan struct{})
	c.mu.Unlock()

	srvAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		c.setErrState(err.Error())
		return err
	}
	network := "udp4"
	if srvAddr.IP != nil && srvAddr.IP.To4() == nil {
		network = "udp6"
	}
	udpConn, err := net.ListenUDP(network, &net.UDPAddr{Port: 0})
	if err != nil {
		c.setErrState(err.Error())
		c.logSys("ERROR", core.Tr("创建 QUIC 客户端 UDP 套接字失败: ", "Failed to create QUIC client UDP socket: ")+err.Error(), true)
		return err
	}

	localCID := randomBytes(8)
	origDCID := randomBytes(8)
	peerStr := srvAddr.String()

	hsCh := make(chan error, 1)
	var hsOnce sync.Once
	notifyHS := func(herr error) {
		hsOnce.Do(func() { hsCh <- herr })
	}

	tlsCfg := &tls.Config{
		ServerName:         cfg.ServerName,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		NextProtos:         splitALPNs(cfg.ALPN),
		MinVersion:         tls.VersionTLS13,
	}
	tp := TransportParams{
		MaxIdleTimeoutMs:            uint64(cfg.IdleTimeoutMs),
		MaxUDPPayloadSize:           1452,
		HasMaxUDPPayloadSize:        true,
		InitialMaxData:              16 * 1024 * 1024,
		InitialMaxStreamDataBidiLoc: 4 * 1024 * 1024,
		InitialMaxStreamDataBidiRem: 4 * 1024 * 1024,
		InitialMaxStreamDataUni:     1024 * 1024,
		InitialMaxStreamsBidi:       100,
		InitialMaxStreamsUni:        16,
		AckDelayExponent:            3,
		HasAckDelayExponent:         true,
		MaxAckDelayMs:               25,
		HasMaxAckDelay:              true,
		DisableActiveMigration:      true,
		ActiveConnIDLimit:           4,
		HasActiveConnIDLimit:        true,
	}

	cb := sessionCallbacks{
		onLogPacket: func(ev logPacketEvent) {
			if ev.dir == "TX" {
				c.totalTx.Add(1)
				c.logPacket(core.DirTX, peerStr, ev.raw, ev.enc, ev.suite, ev.pn, ev.kp, ev.frames, ev.errMsg)
			} else {
				c.totalRx.Add(1)
				if ev.errMsg != "" {
					c.totalErr.Add(1)
				}
				c.logPacket(core.DirRX, peerStr, ev.raw, ev.enc, ev.suite, ev.pn, ev.kp, ev.frames, ev.errMsg)
			}
		},
		onHandshake: func(suite uint16, alpn string, peerTP TransportParams) {
			c.mu.Lock()
			c.state = "connected"
			c.lastError = ""
			c.mu.Unlock()
			c.logSys("CONNECT", fmt.Sprintf(core.Tr("QUIC v1 握手成功: udp://%s (ALPN=%s, 套件=%s, maxData=%d)", "QUIC v1 handshake succeeded: udp://%s (ALPN=%s, suite=%s, maxData=%d)"),
				peerStr, alpn, CipherSuiteName(suite), peerTP.InitialMaxData), false)
			notifyHS(nil)
			c.emitStatus(true)
		},
		onStreamData: func(streamID uint64, data []byte, fin bool) {
			c.handleStreamData(streamID, data, fin)
		},
		onPathResponse: func(data [8]byte) {
			c.mu.Lock()
			ch, ok := c.pathWaiters[data]
			if ok {
				delete(c.pathWaiters, data)
			}
			c.mu.Unlock()
			if ok {
				close(ch)
			}
		},
		onAck1RTT: func(pn uint64) {
			c.mu.Lock()
			ch, ok := c.ackWaiters[pn]
			if ok {
				delete(c.ackWaiters, pn)
			}
			c.mu.Unlock()
			if ok {
				close(ch)
			}
		},
		onClosed: func(code uint64, reason string) {
			msg := fmt.Sprintf(core.Tr("连接已关闭: %s %s", "Connection closed: %s %s"), ErrorCodeText(code), reason)
			notifyHS(errors.New(msg))
			c.mu.Lock()
			c.state = "stopped"
			if code != ErrNoError {
				c.lastError = msg
			}
			c.mu.Unlock()
			c.logSys("DISCONNECT", msg, code != ErrNoError)
			c.emitStatus(true)
		},
	}

	qc, err := newQuicConn(
		false, udpConn, srvAddr, localCID, origDCID, origDCID,
		tlsCfg, tp, time.Duration(cfg.IdleTimeoutMs)*time.Millisecond, cb,
	)
	if err != nil {
		_ = udpConn.Close()
		c.setErrState(err.Error())
		return err
	}

	stopCh := make(chan struct{})
	c.mu.Lock()
	c.conn = udpConn
	c.qc = qc
	c.running = true
	c.stopCh = stopCh
	c.wg.Add(2)
	c.mu.Unlock()

	go c.recvLoop(udpConn, qc, stopCh)
	go c.timerLoop(qc, stopCh)

	if err := qc.startHandshake(context.Background()); err != nil {
		_ = c.Stop()
		c.setErrState(err.Error())
		return err
	}

	hsTimeout := time.Duration(cfg.HandshakeTimeoutMs) * time.Millisecond
	select {
	case herr := <-hsCh:
		if herr != nil {
			_ = c.Stop()
			c.setErrState(herr.Error())
			c.logSys("ERROR", core.Tr("QUIC 握手失败: ", "QUIC handshake failed: ")+herr.Error(), true)
			return herr
		}
		return nil
	case <-time.After(hsTimeout):
		_ = c.Stop()
		terr := fmt.Errorf(core.Tr("QUIC 握手超时 (%s)", "QUIC handshake timed out (%s)"), hsTimeout)
		c.setErrState(terr.Error())
		c.logSys("ERROR", terr.Error(), true)
		return terr
	}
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
	qc := c.qc
	c.conn = nil
	c.qc = nil
	c.state = "stopped"
	c.mu.Unlock()

	if qc != nil {
		qc.sendConnectionClose(ErrNoError, core.Tr("客户端主动断开", "Client initiated disconnect"))
		qc.closeLocal()
	}
	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("DISCONNECT", core.Tr("QUIC 会话已断开", "QUIC session disconnected"), false)
	c.logSys("STOP", core.Tr("QUIC 客户端已停止", "QUIC client stopped"), false)
	c.emitStatus(true)
	return nil
}

func (c *Client) recvLoop(conn *net.UDPConn, qc *quicConn, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		dg := append([]byte(nil), buf[:n]...)
		qc.handleDatagram(dg, time.Now())
	}
}

func (c *Client) timerLoop(qc *quicConn, stopCh <-chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			if qc.tickPTO(now) {
				return
			}
		}
	}
}

func (c *Client) handleStreamData(streamID uint64, data []byte, fin bool) {
	c.mu.Lock()
	w, ok := c.waiters[streamID]
	if ok {
		w.data = append(w.data, data...)
		if fin {
			delete(c.waiters, streamID)
			w.once.Do(func() { close(w.done) })
		}
	}
	c.mu.Unlock()
}

// SendStream opens/uses a client-initiated bidirectional stream (0, 4, 8, ...),
// sends payload with FIN, and waits for the server's response stream FIN.
func (c *Client) SendStream(payload []byte, explicitStreamID *uint64) (StreamMessageRecord, []byte, error) {
	c.mu.RLock()
	qc := c.qc
	cfg := c.cfg
	peer := ""
	if qc != nil && qc.peerAddr != nil {
		peer = qc.peerAddr.String()
	}
	c.mu.RUnlock()
	if qc == nil || qc.isClosed() {
		return StreamMessageRecord{}, nil, errors.New(core.Tr("QUIC 会话未连接", "QUIC session is not connected"))
	}
	var sid uint64
	if explicitStreamID != nil {
		sid = *explicitStreamID
	} else {
		sid = qc.nextClientStreamID()
	}
	w := &streamWaiter{done: make(chan struct{})}
	c.mu.Lock()
	c.waiters[sid] = w
	c.mu.Unlock()

	start := time.Now()
	if err := qc.queueStreamData(sid, payload, true); err != nil {
		c.mu.Lock()
		delete(c.waiters, sid)
		c.mu.Unlock()
		return StreamMessageRecord{}, nil, err
	}
	c.recordMessage(StreamMessageRecord{
		ID:        fmt.Sprintf("cmsg-%d", c.nextMsgSeq.Add(1)),
		Peer:      peer,
		StreamID:  sid,
		Direction: "OUT",
		Size:      len(payload),
		Preview:   previewText(payload),
		Time:      time.Now().Format("15:04:05"),
	})
	c.emitStatus(false)

	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	select {
	case <-w.done:
		rttMs := float64(time.Since(start).Microseconds()) / 1000.0
		c.mu.Lock()
		resp := append([]byte(nil), w.data...)
		c.mu.Unlock()
		rec := StreamMessageRecord{
			ID:        fmt.Sprintf("cmsg-%d", c.nextMsgSeq.Add(1)),
			Peer:      peer,
			StreamID:  sid,
			Direction: "IN",
			Size:      len(resp),
			Preview:   previewText(resp),
			RTTMs:     rttMs,
			Time:      time.Now().Format("15:04:05"),
		}
		c.recordMessage(rec)
		c.emitStatus(true)
		return rec, resp, nil
	case <-time.After(timeout):
		c.mu.Lock()
		delete(c.waiters, sid)
		c.mu.Unlock()
		return StreamMessageRecord{}, nil, fmt.Errorf(core.Tr("等待流 #%d 响应超时 (%s)", "Timed out waiting for stream #%d response (%s)"), sid, timeout)
	}
}

func (c *Client) Ping() (float64, error) {
	c.mu.RLock()
	qc := c.qc
	cfg := c.cfg
	c.mu.RUnlock()
	if qc == nil || qc.isClosed() {
		return 0, errors.New(core.Tr("QUIC 会话未连接", "QUIC session is not connected"))
	}
	// Reserve waiter before sending so ultra-fast loopback ACKs aren't missed.
	qc.mu.Lock()
	expectedPN := qc.spaces[EncApplication].nextPN
	qc.mu.Unlock()
	ch := make(chan struct{})
	c.mu.Lock()
	c.ackWaiters[expectedPN] = ch
	c.mu.Unlock()

	start := time.Now()
	pn, err := qc.sendPing()
	if err != nil {
		c.mu.Lock()
		delete(c.ackWaiters, expectedPN)
		c.mu.Unlock()
		return 0, err
	}
	if pn != expectedPN {
		c.mu.Lock()
		delete(c.ackWaiters, expectedPN)
		c.ackWaiters[pn] = ch
		c.mu.Unlock()
	}

	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	select {
	case <-ch:
		return float64(time.Since(start).Microseconds()) / 1000.0, nil
	case <-time.After(timeout):
		c.mu.Lock()
		delete(c.ackWaiters, pn)
		c.mu.Unlock()
		return 0, errors.New(core.Tr("等待 PING ACK 超时", "Timed out waiting for PING ACK"))
	}
}

func (c *Client) PathChallenge(dataHex string) (string, float64, error) {
	c.mu.RLock()
	qc := c.qc
	cfg := c.cfg
	c.mu.RUnlock()
	if qc == nil || qc.isClosed() {
		return "", 0, errors.New(core.Tr("QUIC 会话未连接", "QUIC session is not connected"))
	}
	var token [8]byte
	clean := strings.ReplaceAll(strings.TrimSpace(dataHex), " ", "")
	if clean == "" {
		copy(token[:], randomBytes(8))
	} else {
		b, err := hex.DecodeString(clean)
		if err != nil || len(b) != 8 {
			return "", 0, errors.New(core.Tr("PATH_CHALLENGE 数据必须为 8 字节 (16 位十六进制)", "PATH_CHALLENGE data must be 8 bytes (16 hex chars)"))
		}
		copy(token[:], b)
	}
	ch := make(chan struct{})
	c.mu.Lock()
	c.pathWaiters[token] = ch
	c.mu.Unlock()

	start := time.Now()
	if err := qc.sendPathChallenge(token); err != nil {
		c.mu.Lock()
		delete(c.pathWaiters, token)
		c.mu.Unlock()
		return "", 0, err
	}
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	select {
	case <-ch:
		return strings.ToUpper(hex.EncodeToString(token[:])), float64(time.Since(start).Microseconds()) / 1000.0, nil
	case <-time.After(timeout):
		c.mu.Lock()
		delete(c.pathWaiters, token)
		c.mu.Unlock()
		return "", 0, errors.New(core.Tr("等待 PATH_RESPONSE 超时", "Timed out waiting for PATH_RESPONSE"))
	}
}

func (c *Client) SendRawHex(hexStr string) error {
	c.mu.RLock()
	conn := c.conn
	qc := c.qc
	cfg := c.cfg
	c.mu.RUnlock()
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(hexStr), " ", ""), "0x", "")
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return err
	}
	srvAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	if qc != nil && qc.peerAddr != nil {
		srvAddr = qc.peerAddr
	}
	if conn == nil {
		tmp, lerr := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
		if lerr != nil {
			return lerr
		}
		defer tmp.Close()
		conn = tmp
	}
	if _, err := conn.WriteToUDP(raw, srvAddr); err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	c.logPacket(core.DirTX, srvAddr.String(), raw, "", 0, nil, false, nil, "")
	return nil
}

func (c *Client) recordMessage(m StreamMessageRecord) {
	c.mu.Lock()
	c.messages = append([]StreamMessageRecord{m}, c.messages...)
	if len(c.messages) > 100 {
		c.messages = c.messages[:100]
	}
	c.mu.Unlock()
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	state := c.state
	lastErr := c.lastError
	qc := c.qc
	msgs := append([]StreamMessageRecord(nil), c.messages...)
	c.mu.RUnlock()
	if msgs == nil {
		msgs = []StreamMessageRecord{}
	}
	var session *SessionRecord
	if qc != nil {
		sr := qc.snapshot("client")
		session = &sr
	}
	return map[string]any{
		"running":  running,
		"config":   cfg,
		"session":  session,
		"messages": msgs,
		"status": map[string]any{
			"state":     state,
			"connected": state == "connected",
			"lastError": lastErr,
			"totalTx":   c.totalTx.Load(),
			"totalRx":   c.totalRx.Load(),
			"totalErr":  c.totalErr.Load(),
		},
	}
}

func (c *Client) setErrState(msg string) {
	c.mu.Lock()
	c.state = "error"
	c.lastError = msg
	c.mu.Unlock()
	c.emitStatus(true)
}

func (c *Client) logPacket(dir core.Direction, peer string, raw []byte, enc string, suite uint16, pn *uint64, kp bool, frames []Frame, errMsg string) {
	sum, fc, fields, isErr := DescribeQUICPacketFull(raw, enc, suite, pn, kp, "", frames, errMsg)
	if c.host != nil {
		hexCap := raw
		if len(hexCap) > 128 {
			hexCap = raw[:128]
		}
		c.host.Log(core.FrameLog{
			Direction: dir,
			Peer:      peer,
			FC:        fc,
			Summary:   sum,
			RawHex:    strings.ToUpper(hex.EncodeToString(hexCap)),
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: "quic-client", FC: fc, Summary: summary, IsError: isErr})
}

func (c *Client) emitStatus(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-c.lastEmitAt.Load() < 60 {
		return
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("quic:client", c.SnapshotMap())
}
