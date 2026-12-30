package core

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// Standard connection state values shared across TCP/WebSocket protocol clients.
const (
	ConnStateStopped      = "stopped"
	ConnStateConnected    = "connected"
	ConnStateReconnecting = "reconnecting"
	ConnStateDisconnected = "disconnected"

	DefaultReconnectIntervalMs = 3000
	MinReconnectIntervalMs     = 500
	MaxReconnectIntervalMs     = 60000
)

// NormalizeReconnectIntervalMs clamps reconnect intervals into [500, 60000],
// falling back to DefaultReconnectIntervalMs (3000ms) when unset or too small.
func NormalizeReconnectIntervalMs(ms int) int {
	if ms < MinReconnectIntervalMs {
		return DefaultReconnectIntervalMs
	}
	if ms > MaxReconnectIntervalMs {
		return MaxReconnectIntervalMs
	}
	return ms
}

// TCPReqRespOptions configures a single-in-flight managed TCP client with
// persistent background reading (for instant idle disconnect detection) and
// automatic/manual reconnection.
type TCPReqRespOptions struct {
	AutoReconnect     bool
	ReconnectInterval time.Duration
	RequestTimeout    time.Duration

	// DialAndHandshake dials TCP and performs any synchronous protocol
	// handshake/authentication before the background readLoop owns conn.
	DialAndHandshake func() (net.Conn, error)

	// ReadFrame reads a single protocol frame from conn.
	// Any non-nil error triggers disconnect handling and reconnection.
	ReadFrame func(conn net.Conn) ([]byte, error)

	// OnDisconnected is invoked at most once per lost connection (even when idle).
	OnDisconnected func(peer string, err error, willReconnect bool)

	// OnReconnectResult is invoked after each reconnect attempt.
	// err == nil indicates reconnection and handshake succeeded.
	OnReconnectResult func(peer string, err error)

	// OnStateChange is invoked whenever state or lastError changes.
	OnStateChange func(state, lastError string)
}

type tcpRespEvent struct {
	data []byte
	err  error
}

// TCPReqRespClient manages a single-in-flight request/response TCP connection.
// A background readLoop owns all reads from the active net.Conn so server-side
// shutdowns are detected immediately even while the client is idle.
type TCPReqRespClient struct {
	opts TCPReqRespOptions

	mu          sync.RWMutex
	running     bool
	conn        net.Conn
	peer        string
	state       string
	lastError   string
	stopCh      chan struct{}
	reconnectCh chan bool // true = manual immediate retry, false = wait interval
	wg          sync.WaitGroup

	ioMu      sync.Mutex
	respMu    sync.Mutex
	pendingCh chan tcpRespEvent
}

// NewTCPReqRespClient creates a stopped managed client.
func NewTCPReqRespClient(opts TCPReqRespOptions) *TCPReqRespClient {
	if opts.ReconnectInterval < MinReconnectIntervalMs*time.Millisecond {
		opts.ReconnectInterval = DefaultReconnectIntervalMs * time.Millisecond
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 3 * time.Second
	}
	return &TCPReqRespClient{
		opts:  opts,
		state: ConnStateStopped,
	}
}

// Start performs initial DialAndHandshake synchronously and launches the
// background readLoop and reconnectLoop.
func (c *TCPReqRespClient) Start() (string, error) {
	c.mu.Lock()
	if c.running {
		peer := c.peer
		c.mu.Unlock()
		return peer, nil
	}
	c.mu.Unlock()

	conn, err := c.opts.DialAndHandshake()
	if err != nil {
		c.setState(ConnStateDisconnected, err.Error())
		return "", err
	}
	peer := conn.RemoteAddr().String()
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.conn = conn
	c.peer = peer
	c.running = true
	c.state = ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()
	if c.opts.OnStateChange != nil {
		c.opts.OnStateChange(ConnStateConnected, "")
	}
	return peer, nil
}

// State returns current state, lastError, connected flag, and peer address.
func (c *TCPReqRespClient) State() (state, lastErr string, connected bool, peer string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state, c.lastError, c.conn != nil, c.peer
}

// Stop terminates background loops, invokes optional gracefulClose with a short
// deadline, closes the socket, and waits for all goroutines to exit.
func (c *TCPReqRespClient) Stop(gracefulClose func(conn net.Conn)) {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return
	}
	c.running = false
	stopCh := c.stopCh
	conn := c.conn
	c.conn = nil
	c.stopCh = nil
	c.state = ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failPending(errors.New(Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		if gracefulClose != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			gracefulClose(conn)
		}
		_ = conn.Close()
	}
	c.wg.Wait()
	if c.opts.OnStateChange != nil {
		c.opts.OnStateChange(ConnStateStopped, "")
	}
}

// Reconnect drops the active socket (if any) and triggers an immediate retry.
func (c *TCPReqRespClient) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(Tr("客户端未启动", "Client not started"))
	}
	conn := c.conn
	c.conn = nil
	c.state = ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
		c.failPending(errors.New(Tr("正在手动重连", "Manual reconnect in progress")))
	}
	if c.opts.OnStateChange != nil {
		c.opts.OnStateChange(ConnStateReconnecting, "")
	}
	select {
	case rch <- true:
	default:
	}
	return nil
}

// RoundTrip sends tx over the active TCP connection and waits for the next
// frame decoded by readLoop. Writes are serialized via ioMu.
func (c *TCPReqRespClient) RoundTrip(tx []byte, timeout time.Duration, afterWrite func(peer string)) ([]byte, error) {
	if timeout <= 0 {
		timeout = c.opts.RequestTimeout
	}
	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(Tr("连接未建立或已断开", "Connection not established or disconnected"))
	}

	ch := make(chan tcpRespEvent, 1)
	c.respMu.Lock()
	c.pendingCh = ch
	c.respMu.Unlock()

	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(tx)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.clearPending(ch)
		c.markDisconnected(conn, err)
		return nil, err
	}
	if afterWrite != nil {
		afterWrite(peer)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		return ev.data, ev.err
	case <-timer.C:
		c.clearPending(ch)
		terr := fmt.Errorf(Tr("等待应答超时 (%s)", "Timed out waiting for response (%s)"), timeout)
		c.markDisconnected(conn, terr)
		return nil, terr
	case <-stopCh:
		c.clearPending(ch)
		return nil, errors.New(Tr("客户端已停止", "Client stopped"))
	}
}

// SendOnly writes tx over the active TCP connection without waiting for a response frame.
// Useful for protocol-defined one-way pushes (e.g. YKC 0x13 realtime monitoring).
func (c *TCPReqRespClient) SendOnly(tx []byte, timeout time.Duration, afterWrite func(peer string)) error {
	if timeout <= 0 {
		timeout = c.opts.RequestTimeout
	}
	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(Tr("连接未建立或已断开", "Connection not established or disconnected"))
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(tx)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	if afterWrite != nil {
		afterWrite(peer)
	}
	return nil
}

func (c *TCPReqRespClient) clearPending(ch chan tcpRespEvent) {
	c.respMu.Lock()
	if c.pendingCh == ch {
		c.pendingCh = nil
	}
	c.respMu.Unlock()
}

func (c *TCPReqRespClient) failPending(err error) {
	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
	c.respMu.Unlock()
	if ch != nil {
		ch <- tcpRespEvent{err: err}
	}
}

func (c *TCPReqRespClient) readLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		frame, err := c.opts.ReadFrame(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		c.respMu.Lock()
		ch := c.pendingCh
		c.pendingCh = nil
		c.respMu.Unlock()
		if ch != nil {
			ch <- tcpRespEvent{data: frame}
		}
	}
}

func (c *TCPReqRespClient) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	peer := c.peer
	c.conn = nil
	c.lastError = err.Error()
	autoRec := c.opts.AutoReconnect
	if autoRec {
		c.state = ConnStateReconnecting
	} else {
		c.state = ConnStateDisconnected
	}
	nextState := c.state
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.failPending(err)
	if c.opts.OnStateChange != nil {
		c.opts.OnStateChange(nextState, err.Error())
	}
	if c.opts.OnDisconnected != nil {
		c.opts.OnDisconnected(peer, err, autoRec)
	}
	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *TCPReqRespClient) reconnectLoop(stopCh chan struct{}, rch chan bool) {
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
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !(manual && first) {
				timer := time.NewTimer(c.opts.ReconnectInterval)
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
			autoRec := c.opts.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec && !manual {
				c.setState(ConnStateDisconnected, c.lastError)
				break
			}
			manual = false

			conn, err := c.opts.DialAndHandshake()
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				peer := c.peer
				c.lastError = err.Error()
				if autoRec {
					c.state = ConnStateReconnecting
				} else {
					c.state = ConnStateDisconnected
				}
				nextState := c.state
				c.mu.Unlock()
				if c.opts.OnStateChange != nil {
					c.opts.OnStateChange(nextState, err.Error())
				}
				if c.opts.OnReconnectResult != nil {
					c.opts.OnReconnectResult(peer, err)
				}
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
			c.conn = conn
			c.peer = peer
			c.state = ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, peer, stopCh)
			c.mu.Unlock()
			if c.opts.OnStateChange != nil {
				c.opts.OnStateChange(ConnStateConnected, "")
			}
			if c.opts.OnReconnectResult != nil {
				c.opts.OnReconnectResult(peer, nil)
			}
			break
		}
	}
}

func (c *TCPReqRespClient) setState(state, lastErr string) {
	c.mu.Lock()
	c.state = state
	c.lastError = lastErr
	c.mu.Unlock()
	if c.opts.OnStateChange != nil {
		c.opts.OnStateChange(state, lastErr)
	}
}
