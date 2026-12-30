package ldap

import (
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

type pendingLDAPReq struct {
	isSearch   bool
	isStartTLS bool
	entries    []SearchResultEntry
	refs       []string
	done       chan ldapRespEvent
	upgradeCh  chan net.Conn // used only when isStartTLS == true
}

type ldapRespEvent struct {
	msg     *LDAPMessage
	entries []SearchResultEntry
	refs    []string
	err     error
}

// ClientStatus describes the current LDAPv3 client session state.
type ClientStatus struct {
	State     string `json:"state"`
	Connected bool   `json:"connected"`
	IsTLS     bool   `json:"isTLS"`
	BoundDN   string `json:"boundDN"`
	Peer      string `json:"peer"`
	LastError string `json:"lastError"`
	TotalTx   uint64 `json:"totalTx"`
	TotalRx   uint64 `json:"totalRx"`
	TotalErr  uint64 `json:"totalErr"`
}

// SearchResultPayload is returned to the UI after a Search operation.
type SearchResultPayload struct {
	Entries           []SearchResultEntry `json:"entries"`
	Referrals         []string            `json:"referrals,omitempty"`
	ResultCode        int                 `json:"resultCode"`
	ResultText        string              `json:"resultText"`
	MatchedDN         string              `json:"matchedDN"`
	DiagnosticMessage string              `json:"diagnosticMessage"`
	LatencyMs         float64             `json:"latencyMs"`
}

// OpResultPayload is returned for Bind/Add/Modify/Delete/ModifyDN/Compare/Extended.
type OpResultPayload struct {
	MessageID         int    `json:"messageId"`
	ResultCode        int    `json:"resultCode"`
	ResultText        string `json:"resultText"`
	MatchedDN         string `json:"matchedDN"`
	DiagnosticMessage string `json:"diagnosticMessage"`
	ResponseName      string `json:"responseName,omitempty"`
	ResponseText      string `json:"responseText,omitempty"`
	ResponseHex       string `json:"responseHex,omitempty"`
	LatencyMs         float64 `json:"latencyMs"`
}

// Client is a persistent LDAPv3 TCP/LDAPS client with background readLoop,
// messageID correlation, StartTLS upgrade, idle disconnect detection, and auto-reconnect.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	baseConn    net.Conn
	isTLS       bool
	peer        string
	state       string
	lastError   string
	boundDN     string
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup

	ioMu      sync.Mutex
	wmu       sync.Mutex
	pendMu    sync.Mutex
	pending   map[int]*pendingLDAPReq
	nextID    atomic.Int32
	totalTx   atomic.Uint64
	totalRx   atomic.Uint64
	totalErr  atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:    host,
		cfg:     DefaultClientConfig(),
		state:   core.ConnStateStopped,
		pending: make(map[int]*pendingLDAPReq),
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
	return ClientStatus{
		State:     c.state,
		Connected: c.conn != nil,
		IsTLS:     c.isTLS,
		BoundDN:   c.boundDN,
		Peer:      c.peer,
		LastError: c.lastError,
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
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	conn, baseConn, isTLS, boundDN, err := c.dialAndInit(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", err.Error(), true)
		c.emitStatus()
		return err
	}

	peer := conn.RemoteAddr().String()
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.conn = conn
	c.baseConn = baseConn
	c.isTLS = isTLS
	c.boundDN = boundDN
	c.peer = peer
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	mode := "TCP"
	if isTLS {
		mode = "TLS"
	}
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接到 LDAP 服务端 %s (%s)", "Connected to LDAP server %s (%s)"), peer, mode), false)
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
	base := c.baseConn
	c.conn = nil
	c.baseConn = nil
	c.isTLS = false
	c.boundDN = ""
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failAllPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		// Graceful RFC 4511 §4.3 UnbindRequest best-effort.
		if ub, err := EncodeMessage(&LDAPMessage{MessageID: c.allocMsgID(), OpTag: OpUnbindRequest}); err == nil {
			if c.wmu.TryLock() {
				_ = conn.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
				if _, werr := conn.Write(ub); werr == nil {
					c.totalTx.Add(1)
					c.logFrame(core.DirTX, c.peer, ub)
				}
				c.wmu.Unlock()
			}
		}
		_ = conn.Close()
	}
	if base != nil && base != conn {
		_ = base.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("LDAP 客户端已停止", "LDAP client stopped"), false)
	c.emitStatus()
	return nil
}

// Reconnect drops the active connection and triggers an immediate reconnect attempt.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	conn := c.conn
	base := c.baseConn
	c.conn = nil
	c.baseConn = nil
	c.isTLS = false
	c.boundDN = ""
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	if base != nil && base != conn {
		_ = base.Close()
	}
	c.failAllPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	c.emitStatus()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) dialAndInit(cfg ClientConfig) (conn, baseConn net.Conn, isTLS bool, boundDN string, err error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	tlsCfg := &tls.Config{
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		ServerName:         cfg.Host,
		MinVersion:         tls.VersionTLS12,
	}

	if cfg.UseTLS {
		d := &net.Dialer{Timeout: timeout}
		tc, terr := tls.DialWithDialer(d, "tcp", addr, tlsCfg)
		if terr != nil {
			return nil, nil, false, "", fmt.Errorf(core.Tr("LDAPS 连接 %s 失败: %w", "LDAPS connect to %s failed: %w"), addr, terr)
		}
		conn, baseConn, isTLS = tc, tc, true
	} else {
		raw, derr := net.DialTimeout("tcp", addr, timeout)
		if derr != nil {
			return nil, nil, false, "", fmt.Errorf(core.Tr("LDAP TCP 连接 %s 失败: %w", "LDAP TCP connect to %s failed: %w"), addr, derr)
		}
		conn, baseConn = raw, raw
	}

	// Synchronous StartTLS during connect before readLoop starts.
	if cfg.UseStartTLS && !isTLS {
		id := c.allocMsgID()
		reqBytes, _ := EncodeMessage(&LDAPMessage{
			MessageID:   id,
			OpTag:       OpExtendedRequest,
			ExtendedReq: &ExtendedRequest{Name: OIDStartTLS},
		})
		if err := c.syncWriteAndLog(conn, addr, reqBytes, timeout); err != nil {
			_ = conn.Close()
			return nil, nil, false, "", err
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		respBytes, rerr := ReadLDAPMessage(conn)
		_ = conn.SetReadDeadline(time.Time{})
		if rerr != nil {
			_ = conn.Close()
			return nil, nil, false, "", fmt.Errorf(core.Tr("读取 StartTLS 应答失败: %w", "Failed to read StartTLS response: %w"), rerr)
		}
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, addr, respBytes)
		resp, perr := DecodeMessage(respBytes)
		if perr != nil || resp.ExtendedResp == nil || resp.ExtendedResp.ResultCode != ResultSuccess {
			_ = conn.Close()
			code := ResultOther
			if resp != nil && resp.ExtendedResp != nil {
				code = resp.ExtendedResp.ResultCode
			}
			return nil, nil, false, "", fmt.Errorf(core.Tr("StartTLS 被拒绝: %s", "StartTLS rejected: %s"), ResultCodeText(code))
		}
		tc := tls.Client(conn, tlsCfg)
		_ = tc.SetDeadline(time.Now().Add(timeout))
		if herr := tc.Handshake(); herr != nil {
			_ = tc.Close()
			return nil, nil, false, "", fmt.Errorf(core.Tr("StartTLS 握手失败: %w", "StartTLS handshake failed: %w"), herr)
		}
		_ = tc.SetDeadline(time.Time{})
		conn, isTLS = tc, true
	}

	// Optional synchronous initial Simple Bind (only if bindDN configured).
	if strings.TrimSpace(cfg.BindDN) != "" {
		id := c.allocMsgID()
		reqBytes, _ := EncodeMessage(&LDAPMessage{
			MessageID: id,
			OpTag:     OpBindRequest,
			BindReq: &BindRequest{
				Version:        LDAPVersion3,
				Name:           cfg.BindDN,
				AuthKind:       AuthSimple,
				SimplePassword: cfg.BindPassword,
			},
		})
		if err := c.syncWriteAndLog(conn, addr, reqBytes, timeout); err != nil {
			_ = conn.Close()
			return nil, nil, false, "", err
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		respBytes, rerr := ReadLDAPMessage(conn)
		_ = conn.SetReadDeadline(time.Time{})
		if rerr != nil {
			_ = conn.Close()
			return nil, nil, false, "", fmt.Errorf(core.Tr("读取 BindResponse 失败: %w", "Failed to read BindResponse: %w"), rerr)
		}
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, addr, respBytes)
		resp, perr := DecodeMessage(respBytes)
		if perr != nil || resp.BindResp == nil || resp.BindResp.ResultCode != ResultSuccess {
			_ = conn.Close()
			code := ResultOther
			if resp != nil && resp.BindResp != nil {
				code = resp.BindResp.ResultCode
			}
			return nil, nil, false, "", fmt.Errorf(core.Tr("初始 Bind 失败: %s", "Initial Bind failed: %s"), ResultCodeText(code))
		}
		boundDN = cfg.BindDN
	}

	return conn, baseConn, isTLS, boundDN, nil
}

func (c *Client) syncWriteAndLog(conn net.Conn, peer string, raw []byte, timeout time.Duration) error {
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		return err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, raw)
	return nil
}

func (c *Client) allocMsgID() int {
	v := c.nextID.Add(1)
	if v <= 0 || v > 2000000000 {
		c.nextID.Store(1)
		return 1
	}
	return int(v)
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	cur := conn
	for {
		raw, err := ReadLDAPMessage(cur)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(cur, err)
			return
		}
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, raw)

		msg, derr := DecodeMessage(raw)
		if derr != nil {
			c.totalErr.Add(1)
			continue
		}

		// Unsolicited Notification (RFC 4511 §4.4)
		if msg.MessageID == 0 {
			if msg.ExtendedResp != nil && msg.ExtendedResp.Name == OIDNoticeOfDisconnection {
				errText := fmt.Sprintf(core.Tr("服务端发送 NoticeOfDisconnection: %s %s", "Server sent NoticeOfDisconnection: %s %s"),
					ResultCodeText(msg.ExtendedResp.ResultCode), msg.ExtendedResp.DiagnosticMessage)
				c.markDisconnected(cur, errors.New(errText))
				return
			}
			continue
		}

		c.pendMu.Lock()
		req, ok := c.pending[msg.MessageID]
		if !ok {
			c.pendMu.Unlock()
			continue
		}
		switch msg.OpTag {
		case OpSearchResultEntry:
			if msg.SearchEntry != nil {
				req.entries = append(req.entries, *msg.SearchEntry)
			}
			c.pendMu.Unlock()
			continue
		case OpSearchResultReference:
			req.refs = append(req.refs, msg.SearchRef...)
			c.pendMu.Unlock()
			continue
		default:
			delete(c.pending, msg.MessageID)
			upgradeCh := req.upgradeCh
			ev := ldapRespEvent{msg: msg, entries: req.entries, refs: req.refs}
			c.pendMu.Unlock()
			req.done <- ev

			// If StartTLS succeeded, wait for caller to complete TLS handshake before reading next frame.
			if upgradeCh != nil && msg.OpTag == OpExtendedResponse && msg.ExtendedResp != nil && msg.ExtendedResp.ResultCode == ResultSuccess {
				select {
				case nextConn, ok := <-upgradeCh:
					if !ok || nextConn == nil {
						return
					}
					cur = nextConn
				case <-stopCh:
					return
				}
			}
		}
	}
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	oldBase := c.baseConn
	peer := c.peer
	c.conn = nil
	c.baseConn = nil
	c.isTLS = false
	c.boundDN = ""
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
	if oldBase != nil && oldBase != old {
		_ = oldBase.Close()
	}
	c.failAllPending(err)
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("连接已断开 (%s): %v", "Connection disconnected (%s): %v"), peer, err), true)
	c.emitStatus()
	if autoRec {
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
			interval := time.Duration(core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)) * time.Millisecond
			if !(manual && first) {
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
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.emitStatus()
				break
			}
			manual = false

			conn, base, isTLS, boundDN, err := c.dialAndInit(cfg)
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
				c.logSys("RECONNECT_FAIL", fmt.Sprintf(core.Tr("重连失败: %v", "Reconnect failed: %v"), err), true)
				c.emitStatus()
				if !cfg.AutoReconnect {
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
			c.baseConn = base
			c.isTLS = isTLS
			c.boundDN = boundDN
			c.peer = peer
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, peer, stopCh)
			c.mu.Unlock()
			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重新连接成功: %s", "Reconnected successfully: %s"), peer), false)
			c.emitStatus()
			break
		}
	}
}

func (c *Client) failAllPending(err error) {
	c.pendMu.Lock()
	list := make([]*pendingLDAPReq, 0, len(c.pending))
	for k, p := range c.pending {
		list = append(list, p)
		delete(c.pending, k)
	}
	c.pendMu.Unlock()
	for _, p := range list {
		if p.upgradeCh != nil {
			close(p.upgradeCh)
		}
		select {
		case p.done <- ldapRespEvent{err: err}:
		default:
		}
	}
}

func (c *Client) roundTrip(msg *LDAPMessage, isSearch, isStartTLS bool) (ldapRespEvent, *pendingLDAPReq, time.Duration, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return ldapRespEvent{}, nil, 0, errors.New(core.Tr("LDAP 连接未建立或已断开", "LDAP connection not established or disconnected"))
	}

	msg.MessageID = c.allocMsgID()
	raw, err := EncodeMessage(msg)
	if err != nil {
		return ldapRespEvent{}, nil, 0, err
	}

	pr := &pendingLDAPReq{
		isSearch:   isSearch,
		isStartTLS: isStartTLS,
		done:       make(chan ldapRespEvent, 1),
	}
	if isStartTLS {
		pr.upgradeCh = make(chan net.Conn, 1)
	}
	c.pendMu.Lock()
	c.pending[msg.MessageID] = pr
	c.pendMu.Unlock()

	start := time.Now()
	c.wmu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, werr := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.wmu.Unlock()
	if werr != nil {
		c.pendMu.Lock()
		delete(c.pending, msg.MessageID)
		c.pendMu.Unlock()
		c.markDisconnected(conn, werr)
		return ldapRespEvent{}, nil, 0, werr
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, raw)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-pr.done:
		return ev, pr, time.Since(start), ev.err
	case <-timer.C:
		c.pendMu.Lock()
		delete(c.pending, msg.MessageID)
		c.pendMu.Unlock()
		c.totalErr.Add(1)
		return ldapRespEvent{}, nil, time.Since(start), fmt.Errorf(core.Tr("等待 LDAP 应答超时 (%s)", "Timed out waiting for LDAP response (%s)"), timeout)
	case <-stopCh:
		return ldapRespEvent{}, nil, time.Since(start), errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) Bind(dn, password string, anonymous bool) (OpResultPayload, error) {
	if anonymous {
		dn, password = "", ""
	}
	ev, _, lat, err := c.roundTrip(&LDAPMessage{
		OpTag: OpBindRequest,
		BindReq: &BindRequest{
			Version:        LDAPVersion3,
			Name:           dn,
			AuthKind:       AuthSimple,
			SimplePassword: password,
		},
	}, false, false)
	if err != nil {
		return OpResultPayload{}, err
	}
	res := ev.msg.BindResp.LDAPResult
	if res.ResultCode == ResultSuccess {
		c.mu.Lock()
		c.boundDN = dn
		c.mu.Unlock()
	} else {
		c.totalErr.Add(1)
		c.mu.Lock()
		c.boundDN = ""
		c.mu.Unlock()
	}
	c.emitStatus()
	return OpResultPayload{
		MessageID:         ev.msg.MessageID,
		ResultCode:        res.ResultCode,
		ResultText:        ResultCodeText(res.ResultCode),
		MatchedDN:         res.MatchedDN,
		DiagnosticMessage: res.DiagnosticMessage,
		LatencyMs:         float64(lat.Microseconds()) / 1000.0,
	}, nil
}

func (c *Client) Search(baseDN string, scope int, filterStr string, attrs []string, sizeLimit, timeLimit int, typesOnly bool) (SearchResultPayload, error) {
	if strings.TrimSpace(filterStr) == "" {
		filterStr = "(objectClass=*)"
	}
	fl, err := ParseFilter(filterStr)
	if err != nil {
		return SearchResultPayload{}, fmt.Errorf(core.Tr("RFC 4515 过滤器语法错误: %w", "RFC 4515 filter syntax error: %w"), err)
	}
	ev, _, lat, err := c.roundTrip(&LDAPMessage{
		OpTag: OpSearchRequest,
		SearchReq: &SearchRequest{
			BaseObject:   baseDN,
			Scope:        scope,
			DerefAliases: DerefNever,
			SizeLimit:    sizeLimit,
			TimeLimit:    timeLimit,
			TypesOnly:    typesOnly,
			Filter:       fl,
			Attributes:   attrs,
		},
	}, true, false)
	if err != nil {
		return SearchResultPayload{}, err
	}
	res := derefResult(ev.msg.SearchDone)
	if !IsNonErrorResult(res.ResultCode) {
		c.totalErr.Add(1)
	}
	return SearchResultPayload{
		Entries:           ev.entries,
		Referrals:         ev.refs,
		ResultCode:        res.ResultCode,
		ResultText:        ResultCodeText(res.ResultCode),
		MatchedDN:         res.MatchedDN,
		DiagnosticMessage: res.DiagnosticMessage,
		LatencyMs:         float64(lat.Microseconds()) / 1000.0,
	}, nil
}

func (c *Client) Add(dn string, attrs []PartialAttribute) (OpResultPayload, error) {
	ev, _, lat, err := c.roundTrip(&LDAPMessage{
		OpTag:  OpAddRequest,
		AddReq: &AddRequest{Entry: dn, Attributes: attrs},
	}, false, false)
	if err != nil {
		return OpResultPayload{}, err
	}
	return toOpPayload(ev.msg.MessageID, derefResult(ev.msg.AddResp), lat, c), nil
}

func (c *Client) Modify(dn string, changes []ModifyChange) (OpResultPayload, error) {
	ev, _, lat, err := c.roundTrip(&LDAPMessage{
		OpTag:     OpModifyRequest,
		ModifyReq: &ModifyRequest{Object: dn, Changes: changes},
	}, false, false)
	if err != nil {
		return OpResultPayload{}, err
	}
	return toOpPayload(ev.msg.MessageID, derefResult(ev.msg.ModifyResp), lat, c), nil
}

func (c *Client) Delete(dn string) (OpResultPayload, error) {
	ev, _, lat, err := c.roundTrip(&LDAPMessage{
		OpTag: OpDelRequest,
		DelDN: dn,
	}, false, false)
	if err != nil {
		return OpResultPayload{}, err
	}
	return toOpPayload(ev.msg.MessageID, derefResult(ev.msg.DelResp), lat, c), nil
}

func (c *Client) ModifyDN(dn, newRDN string, deleteOldRDN bool, newSuperior string) (OpResultPayload, error) {
	req := &ModifyDNRequest{
		Entry:        dn,
		NewRDN:       newRDN,
		DeleteOldRDN: deleteOldRDN,
	}
	if strings.TrimSpace(newSuperior) != "" {
		req.HasSuperior = true
		req.NewSuperior = strings.TrimSpace(newSuperior)
	}
	ev, _, lat, err := c.roundTrip(&LDAPMessage{
		OpTag:    OpModifyDNRequest,
		ModDNReq: req,
	}, false, false)
	if err != nil {
		return OpResultPayload{}, err
	}
	return toOpPayload(ev.msg.MessageID, derefResult(ev.msg.ModDNResp), lat, c), nil
}

func (c *Client) Compare(dn, attr, value string) (OpResultPayload, error) {
	ev, _, lat, err := c.roundTrip(&LDAPMessage{
		OpTag:      OpCompareRequest,
		CompareReq: &CompareRequest{Entry: dn, AVA: AVA{Attr: attr, Value: value}},
	}, false, false)
	if err != nil {
		return OpResultPayload{}, err
	}
	return toOpPayload(ev.msg.MessageID, derefResult(ev.msg.CompareResp), lat, c), nil
}

func (c *Client) Extended(oid string, value []byte, hasValue bool) (OpResultPayload, error) {
	ev, _, lat, err := c.roundTrip(&LDAPMessage{
		OpTag:       OpExtendedRequest,
		ExtendedReq: &ExtendedRequest{Name: oid, Value: value, HasValue: hasValue},
	}, false, false)
	if err != nil {
		return OpResultPayload{}, err
	}
	er := ev.msg.ExtendedResp
	p := toOpPayload(ev.msg.MessageID, er.LDAPResult, lat, c)
	p.ResponseName = er.Name
	if er.HasValue {
		p.ResponseText = string(er.Value)
		p.ResponseHex = strings.ToUpper(hex.EncodeToString(er.Value))
	}
	return p, nil
}

func (c *Client) WhoAmI() (OpResultPayload, error) {
	return c.Extended(OIDWhoAmI, nil, false)
}

func (c *Client) StartTLS() (OpResultPayload, error) {
	c.mu.RLock()
	already := c.isTLS
	cfg := c.cfg
	base := c.baseConn
	c.mu.RUnlock()
	if already {
		return OpResultPayload{}, errors.New(core.Tr("当前连接已启用 TLS", "Current connection already has TLS enabled"))
	}

	ev, pr, lat, err := c.roundTrip(&LDAPMessage{
		OpTag:       OpExtendedRequest,
		ExtendedReq: &ExtendedRequest{Name: OIDStartTLS},
	}, false, true)
	if err != nil {
		return OpResultPayload{}, err
	}
	er := ev.msg.ExtendedResp
	p := toOpPayload(ev.msg.MessageID, er.LDAPResult, lat, c)
	p.ResponseName = er.Name
	if er.ResultCode != ResultSuccess {
		close(pr.upgradeCh)
		return p, nil
	}

	tlsCfg := &tls.Config{
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		ServerName:         cfg.Host,
		MinVersion:         tls.VersionTLS12,
	}
	tc := tls.Client(base, tlsCfg)
	_ = tc.SetDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
	if herr := tc.Handshake(); herr != nil {
		close(pr.upgradeCh)
		c.markDisconnected(base, herr)
		return p, fmt.Errorf(core.Tr("StartTLS 握手失败: %w", "StartTLS handshake failed: %w"), herr)
	}
	_ = tc.SetDeadline(time.Time{})

	c.mu.Lock()
	if !c.running || c.baseConn != base {
		c.mu.Unlock()
		_ = tc.Close()
		close(pr.upgradeCh)
		return p, errors.New(core.Tr("客户端已停止或连接已切换", "Client stopped or connection switched"))
	}
	c.conn = tc
	c.isTLS = true
	c.boundDN = ""
	c.mu.Unlock()

	// Resume readLoop on the upgraded TLS connection.
	select {
	case pr.upgradeCh <- tc:
	case <-c.stopCh:
	}
	close(pr.upgradeCh)
	c.logSys("STARTTLS", fmt.Sprintf(core.Tr("客户端会话已升级为 TLS (%s)", "Client session upgraded to TLS (%s)"), c.peer), false)
	c.emitStatus()
	return p, nil
}

func (c *Client) SendRawHex(hexStr string) error {
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(hexStr), " ", ""), "\n", "")
	if clean == "" {
		return errors.New(core.Tr("HEX 为空", "HEX is empty"))
	}
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return fmt.Errorf(core.Tr("HEX 格式错误: %w", "Invalid HEX format: %w"), err)
	}
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("连接未建立或已断开", "Connection not established or disconnected"))
	}
	c.wmu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, werr := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.wmu.Unlock()
	if werr != nil {
		c.markDisconnected(conn, werr)
		return werr
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, raw)
	return nil
}

func toOpPayload(mid int, res LDAPResult, lat time.Duration, c *Client) OpResultPayload {
	if !IsNonErrorResult(res.ResultCode) {
		c.totalErr.Add(1)
	}
	return OpResultPayload{
		MessageID:         mid,
		ResultCode:        res.ResultCode,
		ResultText:        ResultCodeText(res.ResultCode),
		MatchedDN:         res.MatchedDN,
		DiagnosticMessage: res.DiagnosticMessage,
		LatencyMs:         float64(lat.Microseconds()) / 1000.0,
	}
}

func (c *Client) logFrame(dir core.Direction, peer string, raw []byte) {
	summary, fc, fields, isErr := DescribeLDAPMessage(raw)
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: dir,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			RawHex:    RedactLDAPMessageHex(raw),
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      c.peer,
			FC:        fc,
			Summary:   summary,
			IsError:   isErr,
		})
	}
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("ldap:client", c.SnapshotMap())
	}
}

func (c *Client) SnapshotMap() map[string]any {
	return map[string]any{
		"config": c.GetConfig(),
		"status": c.Status(),
	}
}
