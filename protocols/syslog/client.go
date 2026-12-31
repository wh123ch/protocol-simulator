package syslog

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type clientConn struct {
	conn       net.Conn
	transport  string
	remoteAddr string
	localAddr  string
	tlsVersion string
	tlsCipher  string
	serverSHA1 string
	serverSHA2 string
	writeMu    sync.Mutex
	closed     atomic.Bool
}

func (cc *clientConn) close() {
	if cc.closed.CompareAndSwap(false, true) {
		if tc, ok := cc.conn.(*tls.Conn); ok {
			_ = tc.SetWriteDeadline(time.Now().Add(40 * time.Millisecond))
		}
		_ = cc.conn.Close()
	}
}

func (cc *clientConn) writeBytes(b []byte, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cc.writeMu.Lock()
	defer cc.writeMu.Unlock()
	_ = cc.conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := cc.conn.Write(b)
	_ = cc.conn.SetWriteDeadline(time.Time{})
	return err
}

// ClientStatus describes live Syslog sender connection and counter state.
type ClientStatus struct {
	State          string `json:"state"` // "stopped" | "connected" | "reconnecting" | "disconnected"
	Connected      bool   `json:"connected"`
	Transport      string `json:"transport"`
	Framing        string `json:"framing"`
	RemoteAddr     string `json:"remoteAddr"`
	LocalAddr      string `json:"localAddr,omitempty"`
	TLSActive      bool   `json:"tlsActive"`
	TLSVersion     string `json:"tlsVersion,omitempty"`
	TLSCipher      string `json:"tlsCipher,omitempty"`
	ServerCertSHA1 string `json:"serverCertSha1,omitempty"`
	ServerCertSHA2 string `json:"serverCertSha256,omitempty"`
	LastError      string `json:"lastError,omitempty"`
	TxCount        uint64 `json:"txCount"`
	TxBytes        uint64 `json:"txBytes"`
	ErrCount       uint64 `json:"errCount"`
	QueueLen       int    `json:"queueLen"`
	QueueDropped   uint64 `json:"queueDropped"`
	FlushedCount   uint64 `json:"flushedCount"`
}

// PeriodicConfig configures periodic background Syslog transmission.
type PeriodicConfig struct {
	IntervalMs     int           `json:"intervalMs"`
	MaxCount       int           `json:"maxCount"` // 0 = unlimited
	RandomSeverity bool          `json:"randomSeverity"`
	Message        SyslogMessage `json:"message"`
}

// PeriodicStatus exposes live runtime state of the periodic sender without overwriting UI draft.
type PeriodicStatus struct {
	Running    bool   `json:"running"`
	Sent       uint64 `json:"sent"`
	Queued     uint64 `json:"queued"`
	Errors     uint64 `json:"errors"`
	LastSentAt string `json:"lastSentAt,omitempty"`
	LastError  string `json:"lastError,omitempty"`
}

// SendResult describes the outcome of sending a single Syslog message (honestly stating no ACK!).
type SendResult struct {
	Status  string `json:"status"` // "sent_udp" | "sent_stream" | "queued" | "dropped"
	Note    string `json:"note"`
	Bytes   int    `json:"bytes"`
	Framing string `json:"framing"`
	Preview string `json:"preview"`
}

// Client implements a simplex Syslog originator over UDP, TCP (RFC 6587), and TLS (RFC 5425),
// with background disconnect detection, auto-reconnect, and severity-aware offline queueing.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	sess        *clientConn
	state       string
	lastError   string
	stopCh      chan struct{}
	reconnectCh chan bool
	queue       []ClientQueueItem

	periodicMu      sync.Mutex
	periodicStopCh  chan struct{}
	periodicRunning bool
	periodicSent    atomic.Uint64
	periodicQueued  atomic.Uint64
	periodicErrs    atomic.Uint64
	periodicLastAt  atomic.Value
	periodicLastErr atomic.Value

	wg           sync.WaitGroup
	seq          atomic.Uint64
	nextQueueID  atomic.Uint64
	txCount      atomic.Uint64
	txBytes      atomic.Uint64
	errCount     atomic.Uint64
	queueDropped atomic.Uint64
	flushedCount atomic.Uint64
	lastEmitAt   atomic.Int64
}

// NewClient constructs a stopped Syslog Client.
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
	defer c.mu.RUnlock()
	st := ClientStatus{
		State:        c.state,
		Connected:    c.sess != nil && c.state == core.ConnStateConnected,
		Transport:    c.cfg.Transport,
		Framing:      c.cfg.Framing,
		LastError:    c.lastError,
		TxCount:      c.txCount.Load(),
		TxBytes:      c.txBytes.Load(),
		ErrCount:     c.errCount.Load(),
		QueueLen:     len(c.queue),
		QueueDropped: c.queueDropped.Load(),
		FlushedCount: c.flushedCount.Load(),
	}
	if c.sess != nil {
		st.RemoteAddr = c.sess.remoteAddr
		st.LocalAddr = c.sess.localAddr
		st.TLSActive = c.sess.transport == TransportTLS
		st.TLSVersion = c.sess.tlsVersion
		st.TLSCipher = c.sess.tlsCipher
		st.ServerCertSHA1 = c.sess.serverSHA1
		st.ServerCertSHA2 = c.sess.serverSHA2
	} else {
		st.RemoteAddr = net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
	}
	return st
}

func (c *Client) PeriodicState() PeriodicStatus {
	c.periodicMu.Lock()
	run := c.periodicRunning
	c.periodicMu.Unlock()
	lastAt, _ := c.periodicLastAt.Load().(string)
	lastErr, _ := c.periodicLastErr.Load().(string)
	return PeriodicStatus{
		Running:    run,
		Sent:       c.periodicSent.Load(),
		Queued:     c.periodicQueued.Load(),
		Errors:     c.periodicErrs.Load(),
		LastSentAt: lastAt,
		LastError:  lastErr,
	}
}

func (c *Client) ResetStats() {
	c.txCount.Store(0)
	c.txBytes.Store(0)
	c.errCount.Store(0)
	c.queueDropped.Store(0)
	c.flushedCount.Store(0)
	c.periodicSent.Store(0)
	c.periodicQueued.Store(0)
	c.periodicErrs.Store(0)
	c.emitSnapshot(true)
}

func (c *Client) ClearQueue() {
	c.mu.Lock()
	c.queue = nil
	c.mu.Unlock()
	c.emitSnapshot(true)
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	sess, err := c.dial(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.errCount.Add(1)
		c.logSys("ERROR", core.Tr("连接 Syslog 服务端失败: ", "Failed to connect to Syslog server: ")+err.Error(), true)
		c.emitSnapshot(true)
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	c.mu.Lock()
	c.sess = sess
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	if cfg.Transport != TransportUDP {
		c.wg.Add(2)
		go c.readLoop(sess, stopCh)
		go c.reconnectLoop(stopCh, rch)
	}
	c.mu.Unlock()

	if cfg.Transport == TransportUDP {
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("UDP 目标已就绪: %s（无连接单向发包，无应用层确认）", "UDP target ready: %s (connectionless simplex, no ACK)"), sess.remoteAddr), false)
	} else if cfg.Transport == TransportTLS {
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("TLS 已连接: %s (%s / %s, 强制 Octet-Counting)", "TLS connected: %s (%s / %s, mandatory Octet-Counting)"), sess.remoteAddr, sess.tlsVersion, sess.tlsCipher), false)
	} else {
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("TCP 已连接: %s (framing=%s, 单向无 ACK)", "TCP connected: %s (framing=%s, simplex no-ACK)"), sess.remoteAddr, cfg.Framing), false)
	}
	c.emitSnapshot(true)
	return nil
}

func (c *Client) Stop() error {
	_ = c.StopPeriodic()

	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	sess := c.sess
	c.sess = nil
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if sess != nil {
		sess.close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("Syslog 客户端已停止", "Syslog client stopped"), false)
	c.emitSnapshot(true)
	return nil
}

// Reconnect drops any active TCP/TLS socket and initiates immediate reconnection.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	if c.cfg.Transport == TransportUDP {
		c.mu.Unlock()
		return errors.New(core.Tr("UDP 为无连接传输，无需重连", "UDP is connectionless and does not require reconnect"))
	}
	sess := c.sess
	c.sess = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if sess != nil {
		sess.close()
	}
	c.emitSnapshot(true)
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) dial(cfg ClientConfig) (*clientConn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	if cfg.Transport == TransportUDP {
		conn, err := net.DialTimeout("udp", addr, timeout)
		if err != nil {
			return nil, err
		}
		return &clientConn{
			conn:       conn,
			transport:  TransportUDP,
			remoteAddr: conn.RemoteAddr().String(),
			localAddr:  conn.LocalAddr().String(),
		}, nil
	}
	if cfg.Transport == TransportTLS {
		dialer := &net.Dialer{Timeout: timeout}
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfg.SkipTLSVerify,
		}
		tConn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
		if err != nil {
			return nil, err
		}
		if raw, ok := tConn.NetConn().(*net.TCPConn); ok {
			_ = raw.SetNoDelay(true)
		}
		st := tConn.ConnectionState()
		var fp1, fp2 string
		if len(st.PeerCertificates) > 0 {
			fp1, fp2 = certFingerprints(st.PeerCertificates[0].Raw)
		}
		return &clientConn{
			conn:       tConn,
			transport:  TransportTLS,
			remoteAddr: tConn.RemoteAddr().String(),
			localAddr:  tConn.LocalAddr().String(),
			tlsVersion: tlsVersionName(st.Version),
			tlsCipher:  tls.CipherSuiteName(st.CipherSuite),
			serverSHA1: fp1,
			serverSHA2: fp2,
		}, nil
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &clientConn{
		conn:       conn,
		transport:  TransportTCP,
		remoteAddr: conn.RemoteAddr().String(),
		localAddr:  conn.LocalAddr().String(),
	}, nil
}

func (c *Client) readLoop(sess *clientConn, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, err := sess.conn.Read(buf)
		if n > 0 {
			// RFC 6587 §3.2 & RFC 5425 §6.3 forbid application-level bytes from receiver to sender.
			c.logSys("ERROR", fmt.Sprintf(core.Tr("收到非预期服务端字节 %dB（违反单向无 ACK 规范，已忽略）", "Received unexpected %d bytes from server (violates simplex no-ACK; ignored)"), n), true)
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(sess, err)
			return
		}
	}
}

func (c *Client) markDisconnected(sess *clientConn, err error) {
	c.mu.Lock()
	if !c.running || c.sess != sess || c.sess == nil {
		c.mu.Unlock()
		return
	}
	c.sess = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	sess.close()
	c.errCount.Add(1)
	if autoRec {
		c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("连接断开 (%s): %v，将在 %dms 后自动重连", "Disconnected (%s): %v; auto-reconnecting in %dms"), sess.remoteAddr, err, c.GetConfig().ReconnectIntervalMs), true)
		select {
		case rch <- false:
		default:
		}
	} else {
		c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("连接断开 (%s): %v", "Disconnected (%s): %v"), sess.remoteAddr, err), true)
	}
	c.emitSnapshot(true)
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
			connected := c.sess != nil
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
			connected = c.sess != nil
			cfg = c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !cfg.AutoReconnect && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.emitSnapshot(true)
				break
			}
			manual = false

			sess, err := c.dial(cfg)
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
				c.logSys("ERROR", core.Tr("重连失败: ", "Reconnect failed: ")+err.Error(), true)
				c.emitSnapshot(true)
				if !cfg.AutoReconnect {
					break
				}
				continue
			}

			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				sess.close()
				return
			}
			c.sess = sess
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(sess, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已重新连接: %s (%s)", "Reconnected: %s (%s)"), sess.remoteAddr, strings.ToUpper(cfg.Transport)), false)
			c.flushQueue(sess, cfg)
			c.emitSnapshot(true)
			break
		}
	}
}

// enqueueLocked inserts into bounded queue, evicting lowest severity (highest numeric value) first (RFC 5424 §8.6).
func (c *Client) enqueueLocked(item ClientQueueItem) bool {
	maxLen := c.cfg.QueueMaxSize
	if maxLen < 16 {
		maxLen = 256
	}
	if len(c.queue) < maxLen {
		c.queue = append(c.queue, item)
		return true
	}
	// Find oldest item with highest numeric Severity (lowest urgency).
	evictIdx := 0
	for i := 1; i < len(c.queue); i++ {
		if c.queue[i].Severity > c.queue[evictIdx].Severity {
			evictIdx = i
		}
	}
	if item.Severity <= c.queue[evictIdx].Severity {
		c.queue = append(c.queue[:evictIdx], c.queue[evictIdx+1:]...)
		c.queue = append(c.queue, item)
		c.queueDropped.Add(1)
		return true
	}
	// Incoming item is less severe than everything already queued.
	c.queueDropped.Add(1)
	return false
}

// flushQueue drains queued items after reconnect, prioritizing lower Severity numbers (more urgent first).
func (c *Client) flushQueue(sess *clientConn, cfg ClientConfig) {
	c.mu.Lock()
	if len(c.queue) == 0 {
		c.mu.Unlock()
		return
	}
	items := make([]ClientQueueItem, len(c.queue))
	copy(items, c.queue)
	c.queue = nil
	c.mu.Unlock()

	sort.SliceStable(items, func(i, j int) bool {
		return items[i].Severity < items[j].Severity
	})
	timeout := time.Duration(cfg.WriteTimeoutMs) * time.Millisecond
	for idx, it := range items {
		frame, usedFraming, err := EncodeFrame(it.payload, cfg.Transport, it.framing)
		if err != nil {
			continue
		}
		if werr := sess.writeBytes(frame, timeout); werr != nil {
			// Re-queue remaining items on write failure.
			c.mu.Lock()
			for _, rem := range items[idx:] {
				c.enqueueLocked(rem)
			}
			c.mu.Unlock()
			c.markDisconnected(sess, werr)
			return
		}
		c.txCount.Add(1)
		c.txBytes.Add(uint64(len(frame)))
		c.flushedCount.Add(1)
		c.logFrame(core.DirTX, sess.remoteAddr, it.payload, FrameMeta{
			Transport: cfg.Transport,
			Framing:   usedFraming,
			FaultNote: core.Tr("断线队列重连补发", "Flushed from offline queue after reconnect"),
		})
	}
}

func (c *Client) applyDefaultsToMsg(msg SyslogMessage) SyslogMessage {
	cfg := c.GetConfig()
	if msg.Format == "" {
		msg.Format = cfg.Format
	}
	if msg.Hostname == "" {
		msg.Hostname = cfg.Hostname
	}
	if msg.AppName == "" {
		msg.AppName = cfg.AppName
	}
	if msg.ProcID == "" {
		msg.ProcID = cfg.ProcID
	}
	if msg.MsgID == "" {
		msg.MsgID = cfg.MsgID
	}
	if msg.Tag == "" {
		msg.Tag = cfg.Tag
	}
	if msg.PID3164 == "" {
		msg.PID3164 = cfg.PID3164
	}
	if msg.SequenceID <= 0 {
		msg.SequenceID = NextSequence(c.seq.Add(1) - 1)
	}
	return msg
}

// SendMessage encodes and transmits one Syslog message (or queues it when disconnected on TCP/TLS).
func (c *Client) SendMessage(msg SyslogMessage) (SendResult, error) {
	msg = c.applyDefaultsToMsg(msg)
	payload, err := EncodeMessage(msg, time.Now())
	if err != nil {
		return SendResult{}, err
	}
	cfg := c.GetConfig()
	return c.sendPayload(payload, cfg.Framing, msg.Format, msg.Facility, msg.Severity, 0, 0)
}

func (c *Client) sendPayload(payload []byte, framing, format string, fac, sev, splitBytes, splitDelayMs int) (SendResult, error) {
	c.mu.RLock()
	running := c.running
	sess := c.sess
	cfg := c.cfg
	c.mu.RUnlock()

	if !running && cfg.Transport == TransportUDP {
		return SendResult{}, errors.New(core.Tr("客户端未启动，请先连接", "Client not started; please connect first"))
	}
	if !running {
		return SendResult{}, errors.New(core.Tr("客户端未启动，请先连接", "Client not started; please connect first"))
	}

	frame, usedFraming, err := EncodeFrame(payload, cfg.Transport, framing)
	if err != nil {
		return SendResult{}, err
	}

	meta := FrameMeta{
		Transport:   cfg.Transport,
		Framing:     usedFraming,
		OriginalLen: len(payload),
	}
	if strings.HasPrefix(usedFraming, "octet") || strings.HasPrefix(usedFraming, "tls-octet") {
		meta.FrameLenRaw = strconv.Itoa(len(payload))
		meta.FrameLenPrefix = len(payload)
	}
	if sess != nil && sess.transport == TransportTLS {
		meta.TLSVersion = sess.tlsVersion
		meta.TLSCipher = sess.tlsCipher
	}
	preview := string(payload)
	if len(preview) > 120 {
		preview = preview[:120] + "..."
	}

	// If disconnected on TCP/TLS, buffer into severity-prioritized offline queue.
	if sess == nil {
		c.mu.Lock()
		kept := c.enqueueLocked(ClientQueueItem{
			ID:       c.nextQueueID.Add(1),
			Time:     time.Now().Format("15:04:05"),
			Format:   format,
			Severity: sev,
			Facility: fac,
			Preview:  preview,
			BytesLen: len(payload),
			payload:  payload,
			framing:  framing,
		})
		c.mu.Unlock()
		c.emitSnapshot(true)
		if kept {
			return SendResult{
				Status:  "queued",
				Note:    core.Tr("当前断线，已加入优先发送队列（高危优先，重连后自动补发）", "Disconnected; queued with severity priority for flush on reconnect"),
				Bytes:   len(frame),
				Framing: usedFraming,
				Preview: preview,
			}, nil
		}
		return SendResult{
			Status:  "dropped",
			Note:    core.Tr("队列已满且严重度较低，已按 RFC 5424 §8.6 丢弃", "Queue full; lower-severity message dropped per RFC 5424 §8.6"),
			Bytes:   len(frame),
			Framing: usedFraming,
			Preview: preview,
		}, nil
	}

	timeout := time.Duration(cfg.WriteTimeoutMs) * time.Millisecond
	var werr error
	if splitBytes > 0 && splitBytes < len(frame) && cfg.Transport != TransportUDP {
		werr = sess.writeBytes(frame[:splitBytes], timeout)
		if werr == nil {
			if splitDelayMs > 0 {
				time.Sleep(time.Duration(splitDelayMs) * time.Millisecond)
			}
			werr = sess.writeBytes(frame[splitBytes:], timeout)
		}
	} else {
		werr = sess.writeBytes(frame, timeout)
	}
	if werr != nil {
		if cfg.Transport == TransportUDP {
			c.errCount.Add(1)
			c.logSys("ERROR", core.Tr("UDP 发送失败: ", "UDP send failed: ")+werr.Error(), true)
			c.emitSnapshot(true)
			return SendResult{}, werr
		}
		// Stream failure -> enqueue and trigger reconnect.
		c.mu.Lock()
		c.enqueueLocked(ClientQueueItem{
			ID:       c.nextQueueID.Add(1),
			Time:     time.Now().Format("15:04:05"),
			Format:   format,
			Severity: sev,
			Facility: fac,
			Preview:  preview,
			BytesLen: len(payload),
			payload:  payload,
			framing:  framing,
		})
		c.mu.Unlock()
		c.markDisconnected(sess, werr)
		return SendResult{
			Status:  "queued",
			Note:    core.Tr("写入失败，已入断线队列并触发重连", "Write failed; queued and triggered reconnect"),
			Bytes:   len(frame),
			Framing: usedFraming,
			Preview: preview,
		}, nil
	}

	c.txCount.Add(1)
	c.txBytes.Add(uint64(len(frame)))
	c.logFrame(core.DirTX, sess.remoteAddr, payload, meta)
	c.emitSnapshot(false)

	if cfg.Transport == TransportUDP {
		return SendResult{
			Status:  "sent_udp",
			Note:    core.Tr("已发出（UDP 无确认）", "Sent (UDP, no acknowledgment)"),
			Bytes:   len(frame),
			Framing: usedFraming,
			Preview: preview,
		}, nil
	}
	return SendResult{
		Status:  "sent_stream",
		Note:    core.Tr("已写入 TCP/TLS 传输层（无应用层 ACK）", "Written to TCP/TLS transport (no application-layer ACK)"),
		Bytes:   len(frame),
		Framing: usedFraming,
		Preview: preview,
	}, nil
}

// SendBatch sends a list of messages sequentially, optionally repeating and spacing by intervalMs (0ms tests TCP coalescing).
func (c *Client) SendBatch(msgs []SyslogMessage, repeatCount, intervalMs int) ([]SendResult, error) {
	if len(msgs) == 0 {
		return nil, errors.New(core.Tr("批量消息列表为空", "Batch message list is empty"))
	}
	if repeatCount <= 0 {
		repeatCount = 1
	} else if repeatCount > 200 {
		repeatCount = 200
	}
	if intervalMs < 0 {
		intervalMs = 0
	} else if intervalMs > 10000 {
		intervalMs = 10000
	}
	results := make([]SendResult, 0, len(msgs)*repeatCount)
	for r := 0; r < repeatCount; r++ {
		for _, m := range msgs {
			res, err := c.SendMessage(m)
			if err != nil {
				return results, err
			}
			results = append(results, res)
			if intervalMs > 0 {
				time.Sleep(time.Duration(intervalMs) * time.Millisecond)
			}
		}
	}
	c.emitSnapshot(true)
	return results, nil
}

// SendRaw transmits raw bytes/text with optional framing and optional half-packet split send.
func (c *Client) SendRaw(rawText string, useFraming bool, framingOverride string, splitBytes, splitDelayMs int) (SendResult, error) {
	cfg := c.GetConfig()
	payload := []byte(rawText)
	if !useFraming && cfg.Transport != TransportUDP {
		// Bypass framing wrapper directly to test malformed prefixes or TLS RFC 5425 violations.
		c.mu.RLock()
		running := c.running
		sess := c.sess
		c.mu.RUnlock()
		if !running || sess == nil {
			return SendResult{}, errors.New(core.Tr("原始直发需要处于已连接状态", "Raw unframed send requires an active connection"))
		}
		timeout := time.Duration(cfg.WriteTimeoutMs) * time.Millisecond
		var werr error
		if splitBytes > 0 && splitBytes < len(payload) {
			werr = sess.writeBytes(payload[:splitBytes], timeout)
			if werr == nil {
				if splitDelayMs > 0 {
					time.Sleep(time.Duration(splitDelayMs) * time.Millisecond)
				}
				werr = sess.writeBytes(payload[splitBytes:], timeout)
			}
		} else {
			werr = sess.writeBytes(payload, timeout)
		}
		if werr != nil {
			c.markDisconnected(sess, werr)
			return SendResult{}, werr
		}
		c.txCount.Add(1)
		c.txBytes.Add(uint64(len(payload)))
		c.logFrame(core.DirTX, sess.remoteAddr, payload, FrameMeta{
			Transport: cfg.Transport,
			Framing:   FramingInvalid,
			FaultNote: core.Tr("未分帧原始字节发送（测试用）", "Unframed raw send (test)"),
		})
		c.emitSnapshot(true)
		return SendResult{
			Status:  "sent_stream",
			Note:    core.Tr("已写入未分帧原始字节（无应用层 ACK）", "Written raw unframed bytes (no application-layer ACK)"),
			Bytes:   len(payload),
			Framing: "raw-unframed",
			Preview: previewStr(rawText, 120),
		}, nil
	}
	f := cfg.Framing
	if framingOverride != "" {
		f = framingOverride
	}
	return c.sendPayload(payload, f, FormatRaw, cfg.Facility, cfg.Severity, splitBytes, splitDelayMs)
}

// SendPreset builds and sends well-known RFC conformance / anomaly test frames.
func (c *Client) SendPreset(preset string) (SendResult, error) {
	now := time.Now()
	seq := NextSequence(c.seq.Add(1) - 1)
	cfg := c.GetConfig()
	ts := FormatRFC3339Timestamp(now)

	switch preset {
	case "bad_pri_00":
		raw := fmt.Sprintf("<00>1 %s %s %s - - - Leading zero PRI test (RFC 3164 §4.3.3)", ts, cfg.Hostname, cfg.AppName)
		return c.sendPayload([]byte(raw), cfg.Framing, FormatRaw, 0, 0, 0, 0)
	case "no_pri_raw":
		return c.sendPayload([]byte("Use the BFG! (missing PRI test)"), cfg.Framing, FormatRaw, 1, 5, 0, 0)
	case "oversize_480":
		return c.SendMessage(SyslogMessage{Format: FormatRFC5424, Facility: 16, Severity: 5, MsgID: "LEN480", Msg: strings.Repeat("A", 520), SequenceID: seq})
	case "oversize_1024":
		return c.SendMessage(SyslogMessage{Format: FormatRFC3164, Facility: 16, Severity: 5, Tag: "big3164", Msg: strings.Repeat("B", 1100), SequenceID: seq})
	case "oversize_2048":
		return c.SendMessage(SyslogMessage{Format: FormatRFC5424, Facility: 16, Severity: 4, MsgID: "LEN2K", Msg: strings.Repeat("C", 2200), SequenceID: seq})
	case "oversize_9000":
		return c.SendMessage(SyslogMessage{Format: FormatRFC5424, Facility: 16, Severity: 4, MsgID: "LEN9K", Msg: strings.Repeat("D", 9000), SequenceID: seq})
	case "sd_illegal_space":
		return c.SendMessage(SyslogMessage{
			Format:     FormatRFC5424,
			Facility:   20,
			Severity:   5,
			MsgID:      "SDSPC",
			RawSD:      `[exampleSDID@32473 iut="3"] [examplePriority@32473 class="high"]`,
			Msg:        "Space between SD elements test",
			SequenceID: seq,
		})
	case "sd_escape_test":
		return c.SendMessage(SyslogMessage{
			Format:     FormatRFC5424,
			Facility:   20,
			Severity:   5,
			MsgID:      "SDESC",
			RawSD:      `[exampleSDID@32473 escaped="a\"b\\c\]d" invalid="\q\x"]`,
			Msg:        "SD escape & invalid escape preserve test",
			SequenceID: seq,
		})
	case "utf8_no_bom":
		return c.SendMessage(SyslogMessage{
			Format:         FormatRFC5424,
			Facility:       16,
			Severity:       6,
			MsgID:          "NOBOM",
			IncludeUTF8BOM: false,
			Msg:            "中文消息未携带 UTF-8 BOM (unspecified-no-bom)",
			SequenceID:     seq,
		})
	case "utf8_with_bom":
		return c.SendMessage(SyslogMessage{
			Format:         FormatRFC5424,
			Facility:       16,
			Severity:       6,
			MsgID:          "BOMOK",
			IncludeUTF8BOM: true,
			Msg:            "中文消息已携带 UTF-8 BOM EF BB BF",
			SequenceID:     seq,
		})
	case "embedded_lf":
		return c.SendMessage(SyslogMessage{
			Format:     FormatRFC5424,
			Facility:   16,
			Severity:   4,
			MsgID:      "MULTILN",
			Msg:        "line1-embedded-LF\nline2-breaks-non-transparent",
			SequenceID: seq,
		})
	case "iana_all_sd":
		return c.SendMessage(SyslogMessage{
			Format:   FormatRFC5424,
			Facility: 4,
			Severity: 2,
			MsgID:    "IANA",
			SDElements: []SDElement{
				{ID: "timeQuality", Params: []SDParam{{Name: "tzKnown", Value: "1"}, {Name: "isSynced", Value: "1"}, {Name: "syncAccuracy", Value: "100"}}},
				{ID: "origin", Params: []SDParam{{Name: "ip", Value: "127.0.0.1"}, {Name: "software", Value: "ProtoSim"}, {Name: "swVersion", Value: "1.0"}}},
				{ID: "meta", Params: []SDParam{{Name: "sequenceId", Value: strconv.Itoa(seq)}, {Name: "sysUpTime", Value: "123456"}, {Name: "language", Value: "zh-CN"}}},
			},
			IncludeUTF8BOM: true,
			Msg:            "Full IANA SD-ID sample",
			SequenceID:     seq,
		})
	case "rfc5424_no_msg":
		return c.SendMessage(SyslogMessage{
			Format:   FormatRFC5424,
			Facility: 20,
			Severity: 5,
			MsgID:    "ID47",
			SDElements: []SDElement{
				{ID: "exampleSDID@32473", Params: []SDParam{{Name: "iut", Value: "3"}, {Name: "eventSource", Value: "Application"}, {Name: "eventID", Value: "1011"}}},
			},
			SequenceID: seq,
		})
	case "rfc3164_std":
		return c.SendMessage(SyslogMessage{
			Format:     FormatRFC3164,
			Facility:   4,
			Severity:   2,
			Hostname:   "mymachine",
			Tag:        "su",
			PID3164:    "1042",
			Msg:        "'su root' failed for lonvick on /dev/pts/8",
			SequenceID: seq,
		})
	default:
		return SendResult{}, fmt.Errorf(core.Tr("未知预设报文: %s", "Unknown preset: %s"), preset)
	}
}

// StartPeriodic launches a background periodic Syslog sender loop.
func (c *Client) StartPeriodic(pcfg PeriodicConfig) error {
	c.mu.RLock()
	running := c.running
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("请先连接/启动客户端", "Please connect/start client first"))
	}
	if pcfg.IntervalMs < 100 {
		pcfg.IntervalMs = 1000
	} else if pcfg.IntervalMs > 60000 {
		pcfg.IntervalMs = 60000
	}
	if pcfg.MaxCount < 0 {
		pcfg.MaxCount = 0
	}

	c.periodicMu.Lock()
	if c.periodicRunning {
		c.periodicMu.Unlock()
		return nil
	}
	stopCh := make(chan struct{})
	c.periodicStopCh = stopCh
	c.periodicRunning = true
	c.periodicSent.Store(0)
	c.periodicQueued.Store(0)
	c.periodicErrs.Store(0)
	c.periodicLastErr.Store("")
	c.periodicMu.Unlock()

	c.wg.Add(1)
	go func() {
		defer func() {
			c.periodicMu.Lock()
			c.periodicRunning = false
			c.periodicStopCh = nil
			c.periodicMu.Unlock()
			c.emitSnapshot(true)
			c.wg.Done()
		}()
		rng := rand.New(rand.NewSource(time.Now().UnixNano()))
		ticker := time.NewTicker(time.Duration(pcfg.IntervalMs) * time.Millisecond)
		defer ticker.Stop()

		sendOnce := func(idx int) bool {
			msg := pcfg.Message
			if pcfg.RandomSeverity {
				msg.Severity = rng.Intn(8)
			}
			msg.SequenceID = NextSequence(c.seq.Add(1) - 1)
			res, err := c.SendMessage(msg)
			if err != nil {
				c.periodicErrs.Add(1)
				c.periodicLastErr.Store(err.Error())
			} else if res.Status == "queued" {
				c.periodicQueued.Add(1)
				c.periodicLastAt.Store(time.Now().Format("15:04:05"))
			} else {
				c.periodicSent.Add(1)
				c.periodicLastAt.Store(time.Now().Format("15:04:05"))
			}
			c.emitSnapshot(false)
			return pcfg.MaxCount > 0 && idx >= pcfg.MaxCount
		}

		if sendOnce(1) {
			return
		}
		count := 1
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				count++
				if sendOnce(count) {
					return
				}
			}
		}
	}()
	c.emitSnapshot(true)
	return nil
}

// StopPeriodic stops the background periodic sender if running.
func (c *Client) StopPeriodic() error {
	c.periodicMu.Lock()
	ch := c.periodicStopCh
	c.periodicStopCh = nil
	c.periodicMu.Unlock()
	if ch != nil {
		close(ch)
	}
	return nil
}

// SnapshotMap builds the client state JSON snapshot.
func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	qCopy := make([]ClientQueueItem, len(c.queue))
	copy(qCopy, c.queue)
	c.mu.RUnlock()
	return map[string]any{
		"config":   c.GetConfig(),
		"status":   c.Status(),
		"queue":    qCopy,
		"periodic": c.PeriodicState(),
	}
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      c.Status().RemoteAddr,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer string, payload []byte, meta FrameMeta) {
	summary, fc, fields, _, isErr := DescribeSyslogFrame(payload, meta)
	if meta.FaultNote != "" {
		summary += " [" + meta.FaultNote + "]"
	}
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    fmtRawHex(payload),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) emitSnapshot(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force {
		last := c.lastEmitAt.Load()
		if now-last < 120 {
			return
		}
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("syslog:client", c.SnapshotMap())
}

// Silence unused import warning if io is referenced only in future extensions.
var _ = io.EOF
