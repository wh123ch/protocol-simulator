package diameter

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientStatus exposes live Diameter client connection and peer state to the UI.
type ClientStatus struct {
	State             string `json:"state"`
	Connected         bool   `json:"connected"`
	Peer              string `json:"peer"`
	LocalAddr         string `json:"localAddr"`
	PeerState         string `json:"peerState"` // CLOSED | OPEN
	PeerOriginHost    string `json:"peerOriginHost"`
	PeerOriginRealm   string `json:"peerOriginRealm"`
	PeerProductName   string `json:"peerProductName"`
	ActiveSessionID   string `json:"activeSessionId"`
	LastCCReqNum      uint32 `json:"lastCcReqNum"`
	LastError         string `json:"lastError"`
	TXCount           uint64 `json:"txCount"`
	RXCount           uint64 `json:"rxCount"`
	ErrCount          uint64 `json:"errCount"`
	ReconnectAttempts uint64 `json:"reconnectAttempts"`
}

// TxRecord stores a JSON-safe summary of a Diameter request/answer exchange.
type TxRecord struct {
	Time       string    `json:"time"`
	Command    string    `json:"command"`
	AppID      uint32    `json:"appId"`
	HopByHopID string    `json:"hopByHopId"`
	EndToEndID string    `json:"endToEndId"`
	SessionID  string    `json:"sessionId,omitempty"`
	ResultCode uint32    `json:"resultCode,omitempty"`
	ResultName string    `json:"resultName,omitempty"`
	ErrorFlag  bool      `json:"errorFlag,omitempty"`
	LatencyMs  int64     `json:"latencyMs"`
	RawHex     string    `json:"rawHex"`
	AVPs       []AVPView `json:"avps"`
}

const maxClientHistory = 100

type pendingWaiter struct {
	ch chan Message
}

// Client is a pure-Go Diameter TCP client supporting auto/manual CER/CEA, DWR/DWA,
// AAR/AAA, CCR/CCA, STR/STA, DPR/DPA, server-initiated DWR/ASR/DPR handling,
// custom AVP builder, raw HEX, and instant idle disconnect detection + reconnect.
type Client struct {
	host core.Host

	mu                sync.RWMutex
	cfg               ClientConfig
	running           bool
	suppressReconnect bool
	conn              net.Conn
	peer              string
	localAddr         string
	state             string
	peerState         string
	peerOriginHost    string
	peerOriginRealm   string
	peerProductName   string
	activeSessionID   string
	lastCCReqNum      uint32
	lastError         string
	history           []TxRecord
	lastAVPs          []AVPView
	lastRawHex        string
	lastSummary       string
	stopCh            chan struct{}
	reconnectCh       chan bool
	connDone          chan struct{}
	wg                sync.WaitGroup

	writeMu   sync.Mutex
	pendingMu sync.Mutex
	pending   map[uint32]*pendingWaiter

	nextHBH  atomic.Uint32
	nextE2E  atomic.Uint32
	nextSess atomic.Uint64

	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient constructs a stopped Diameter client.
func NewClient(host core.Host) *Client {
	c := &Client{
		host:      host,
		cfg:       DefaultClientConfig(),
		state:     core.ConnStateStopped,
		peerState: "CLOSED",
		pending:   make(map[uint32]*pendingWaiter),
	}
	c.nextHBH.Store(1)
	c.nextE2E.Store(uint32((time.Now().Unix()&0xFFF)<<20) | 1)
	return c
}

// GetConfig returns a defensive copy of client configuration.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.cfg
	cp.AuthAppIDs = append([]uint32(nil), c.cfg.AuthAppIDs...)
	return cp
}

// Status returns current connection and peer state.
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:             c.state,
		Connected:         c.conn != nil,
		Peer:              c.peer,
		LocalAddr:         c.localAddr,
		PeerState:         c.peerState,
		PeerOriginHost:    c.peerOriginHost,
		PeerOriginRealm:   c.peerOriginRealm,
		PeerProductName:   c.peerProductName,
		ActiveSessionID:   c.activeSessionID,
		LastCCReqNum:      c.lastCCReqNum,
		LastError:         c.lastError,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

// SnapshotMap builds a JSON-safe snapshot for the UI (zero raw []byte).
func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	hist := make([]TxRecord, len(c.history))
	copy(hist, c.history)
	avps := make([]AVPView, len(c.lastAVPs))
	copy(avps, c.lastAVPs)
	lastHex := c.lastRawHex
	lastSum := c.lastSummary
	c.mu.RUnlock()

	return map[string]any{
		"config":      c.GetConfig(),
		"status":      c.Status(),
		"history":     hist,
		"lastAvps":    avps,
		"lastRawHex":  lastHex,
		"lastSummary": lastSum,
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("diameter:client", c.SnapshotMap())
	}
}

func (c *Client) logSys(fc, summary, peer string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary, rawHex string, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "Diameter.Frame", Raw: fc, Value: summary}}
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) nextSessionID(originHost string) string {
	hi := uint32(time.Now().Unix())
	lo := c.nextSess.Add(1)
	return fmt.Sprintf("%s;%d;%d", originHost, hi, lo)
}

func (c *Client) buildCER(cfg ClientConfig) Message {
	avps := []AVP{
		NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
		NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
	}
	if ipAVP, err := NewAddressAVP(AVPHostIPAddress, true, cfg.HostIP); err == nil {
		avps = append(avps, ipAVP)
	}
	avps = append(avps,
		NewUint32AVP(AVPVendorId, true, cfg.VendorID),
		NewStringAVP(AVPProductName, false, cfg.ProductName),
		NewUint32AVP(AVPInbandSecurityId, true, 0),
	)
	for _, app := range cfg.AuthAppIDs {
		avps = append(avps, NewUint32AVP(AVPAuthApplicationId, true, app))
	}
	return Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagRequest,
			CommandCode:   CmdCER,
			ApplicationID: AppIDCommon,
			HopByHopID:    c.nextHBH.Add(1),
			EndToEndID:    c.nextE2E.Add(1),
		},
		AVPs: avps,
	}
}

type dialResult struct {
	conn       net.Conn
	peerState  string
	peerOH     string
	peerOR     string
	peerProd   string
	ceaRecord  *TxRecord
	ceaAVPs    []AVPView
	ceaRawHex  string
	ceaSummary string
}

func (c *Client) dialAndMaybeCER(cfg ClientConfig) (dialResult, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		return dialResult{}, err
	}
	res := dialResult{conn: conn, peerState: "CLOSED"}
	if !cfg.AutoCER {
		return res, nil
	}
	peer := conn.RemoteAddr().String()
	cer := c.buildCER(cfg)
	raw, err := cer.Encode()
	if err != nil {
		_ = conn.Close()
		return dialResult{}, err
	}
	reqTimeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	t0 := time.Now()
	_ = conn.SetWriteDeadline(time.Now().Add(reqTimeout))
	if _, err := conn.Write(raw); err != nil {
		_ = conn.Close()
		return dialResult{}, err
	}
	c.txCount.Add(1)
	sum, fc, rhex, fields, _ := DescribeMessage(cer, raw)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)

	_ = conn.SetReadDeadline(time.Now().Add(reqTimeout))
	cea, ceaRaw, err := ReadMessage(conn, cfg.MaxMessageBytes)
	_ = conn.SetDeadline(time.Time{})
	if err != nil {
		_ = conn.Close()
		return dialResult{}, fmt.Errorf(core.Tr("等待 CEA 失败: %w", "Failed reading CEA: %w"), err)
	}
	c.rxCount.Add(1)
	rsum, rfc, rrhex, rfields, isErr := DescribeMessage(cea, ceaRaw)
	if isErr {
		c.errCount.Add(1)
	}
	c.logFrame(core.DirRX, peer, rfc, rsum, rrhex, rfields, isErr)
	rc, _ := cea.GetUint32(AVPResultCode)
	res.peerOH, _ = cea.GetString(AVPOriginHost)
	res.peerOR, _ = cea.GetString(AVPOriginRealm)
	res.peerProd, _ = cea.GetString(AVPProductName)
	if rc == ResultSuccess {
		res.peerState = "OPEN"
	} else {
		_ = conn.Close()
		return dialResult{}, fmt.Errorf(core.Tr("CEA 协商被拒绝: Result-Code=%d (%s)", "CEA rejected: Result-Code=%d (%s)"), rc, ResultCodeName(rc))
	}
	avpViews := BuildAVPViews(cea.AVPs)
	rec := TxRecord{
		Time:       time.Now().Format("15:04:05.000"),
		Command:    rfc,
		AppID:      cea.Header.ApplicationID,
		HopByHopID: fmt.Sprintf("0x%08X", cea.Header.HopByHopID),
		EndToEndID: fmt.Sprintf("0x%08X", cea.Header.EndToEndID),
		ResultCode: rc,
		ResultName: ResultCodeName(rc),
		ErrorFlag:  cea.IsError(),
		LatencyMs:  time.Since(t0).Milliseconds(),
		RawHex:     rrhex,
		AVPs:       avpViews,
	}
	res.ceaRecord = &rec
	res.ceaAVPs = avpViews
	res.ceaRawHex = rrhex
	res.ceaSummary = rsum
	return res, nil
}

// Start connects to the Diameter server (and optionally runs CER/CEA), then starts background loops.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.suppressReconnect = false
	c.mu.Unlock()

	res, err := c.dialAndMaybeCER(cfg)
	if err != nil {
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.peerState = "CLOSED"
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 Diameter 服务端失败: %v", "Diameter connect failed: %v"), err), addr, true)
		c.emitSnapshot()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	connDone := make(chan struct{})
	peer := res.conn.RemoteAddr().String()

	c.mu.Lock()
	c.conn = res.conn
	c.peer = peer
	c.localAddr = res.conn.LocalAddr().String()
	c.peerState = res.peerState
	c.peerOriginHost = res.peerOH
	c.peerOriginRealm = res.peerOR
	c.peerProductName = res.peerProd
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.connDone = connDone
	if res.ceaRecord != nil {
		c.pushHistoryLocked(*res.ceaRecord, res.ceaAVPs, res.ceaRawHex, res.ceaSummary)
	}
	c.wg.Add(2)
	go c.readLoop(res.conn, stopCh, connDone, cfg.MaxMessageBytes)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 Diameter 服务端 %s（对端=%s，状态=%s）", "Connected to Diameter server %s (peer=%s, state=%s)"), peer, res.peerOH, res.peerState), peer, false)
	c.emitSnapshot()
	return nil
}

// Stop sends best-effort DPR? No blocking wait; closes socket cleanly and waits for goroutines.
func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	connDone := c.connDone
	conn := c.conn
	peer := c.peer
	c.conn = nil
	c.stopCh = nil
	c.connDone = nil
	c.state = core.ConnStateStopped
	c.peerState = "CLOSED"
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if connDone != nil {
		select {
		case <-connDone:
		default:
			close(connDone)
		}
	}
	c.failAllPending()
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("Diameter 客户端已停止", "Diameter client stopped"), peer, false)
	c.emitSnapshot()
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
	connDone := c.connDone
	c.conn = nil
	c.connDone = nil
	c.suppressReconnect = false
	c.peerState = "CLOSED"
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if connDone != nil {
		select {
		case <-connDone:
		default:
			close(connDone)
		}
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.failAllPending()
	c.emitSnapshot()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) readLoop(conn net.Conn, stopCh, connDone chan struct{}, maxBytes int) {
	defer c.wg.Done()
	for {
		msg, raw, err := ReadMessage(conn, maxBytes)
		if err != nil {
			select {
			case <-stopCh:
				return
			case <-connDone:
				return
			default:
			}
			var ferr *FrameError
			if errors.As(err, &ferr) {
				c.mu.RLock()
				peer := c.peer
				c.mu.RUnlock()
				c.errCount.Add(1)
				sum, fc, rhex, fields, _ := DescribeRawError("FRAME_ERR", fmt.Sprintf(core.Tr("Diameter 帧错误: %s", "Diameter framing error: %s"), ferr.Message), ferr.Raw, ferr.Message)
				c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
			}
			c.markDisconnected(conn, err)
			return
		}

		c.rxCount.Add(1)
		c.mu.RLock()
		peer := c.peer
		c.mu.RUnlock()
		sum, fc, rhex, fields, isErr := DescribeMessage(msg, raw)
		if isErr {
			c.errCount.Add(1)
		}
		c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)

		if msg.IsRequest() {
			c.handleServerRequest(conn, msg)
			continue
		}

		// Deliver answer to waiting caller matched by HopByHopID.
		c.pendingMu.Lock()
		w, ok := c.pending[msg.Header.HopByHopID]
		if ok {
			delete(c.pending, msg.Header.HopByHopID)
		}
		c.pendingMu.Unlock()
		if ok {
			select {
			case w.ch <- msg:
			default:
			}
		} else {
			c.mu.Lock()
			rc, _ := msg.GetUint32(AVPResultCode)
			c.pushHistoryLocked(TxRecord{
				Time:       time.Now().Format("15:04:05.000"),
				Command:    fc,
				AppID:      msg.Header.ApplicationID,
				HopByHopID: fmt.Sprintf("0x%08X", msg.Header.HopByHopID),
				EndToEndID: fmt.Sprintf("0x%08X", msg.Header.EndToEndID),
				ResultCode: rc,
				ResultName: ResultCodeName(rc),
				ErrorFlag:  msg.IsError(),
				RawHex:     rhex,
				AVPs:       BuildAVPViews(msg.AVPs),
			}, BuildAVPViews(msg.AVPs), rhex, sum)
			c.mu.Unlock()
			c.emitSnapshot()
		}
	}
}

func (c *Client) handleServerRequest(conn net.Conn, msg Message) {
	cfg := c.GetConfig()
	switch msg.Header.CommandCode {
	case CmdDWR:
		dwa := Message{
			Header: Header{
				Version:       ProtocolVersion,
				Flags:         0,
				CommandCode:   CmdDWR,
				ApplicationID: AppIDCommon,
				HopByHopID:    msg.Header.HopByHopID,
				EndToEndID:    msg.Header.EndToEndID,
			},
			AVPs: []AVP{
				NewUint32AVP(AVPResultCode, true, ResultSuccess),
				NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
				NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
			},
		}
		_ = c.writeMsgOn(conn, dwa)

	case CmdASR:
		sid, _ := msg.GetString(AVPSessionId)
		rc := ResultUnknownSessionId
		c.mu.Lock()
		if sid != "" && c.activeSessionID == sid {
			c.activeSessionID = ""
			c.lastCCReqNum = 0
			rc = ResultSuccess
		} else if sid != "" {
			// Accept abort gracefully even if client tracked a different local session.
			rc = ResultSuccess
		}
		c.mu.Unlock()
		avps := make([]AVP, 0, 4)
		if sid != "" {
			avps = append(avps, NewStringAVP(AVPSessionId, true, sid))
		}
		avps = append(avps,
			NewUint32AVP(AVPResultCode, true, rc),
			NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
			NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
		)
		asa := Message{
			Header: Header{
				Version:       ProtocolVersion,
				Flags:         FlagProxiable,
				CommandCode:   CmdASR,
				ApplicationID: msg.Header.ApplicationID,
				HopByHopID:    msg.Header.HopByHopID,
				EndToEndID:    msg.Header.EndToEndID,
			},
			AVPs: avps,
		}
		_ = c.writeMsgOn(conn, asa)
		c.emitSnapshot()

	case CmdDPR:
		dpa := Message{
			Header: Header{
				Version:       ProtocolVersion,
				Flags:         0,
				CommandCode:   CmdDPR,
				ApplicationID: AppIDCommon,
				HopByHopID:    msg.Header.HopByHopID,
				EndToEndID:    msg.Header.EndToEndID,
			},
			AVPs: []AVP{
				NewUint32AVP(AVPResultCode, true, ResultSuccess),
				NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
				NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
			},
		}
		_ = c.writeMsgOn(conn, dpa)
		c.markDisconnected(conn, errors.New(core.Tr("对端发送 DPR 请求断开", "Peer sent DPR disconnect request")))
	}
}

func (c *Client) writeMsgOn(conn net.Conn, msg Message) error {
	raw, err := msg.Encode()
	if err != nil {
		return err
	}
	peer := conn.RemoteAddr().String()
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Duration(c.GetConfig().RequestTimeoutMs) * time.Millisecond))
	_, err = conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		return err
	}
	c.txCount.Add(1)
	sum, fc, rhex, fields, isErr := DescribeMessage(msg, raw)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, isErr)
	return nil
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	connDone := c.connDone
	peer := c.peer
	autoRec := c.cfg.AutoReconnect && !c.suppressReconnect
	c.conn = nil
	c.connDone = nil
	c.peerState = "CLOSED"
	c.lastError = err.Error()
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	if connDone != nil {
		select {
		case <-connDone:
		default:
			close(connDone)
		}
	}
	_ = old.Close()
	c.failAllPending()
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 Diameter 服务端连接已断开: %v", "Disconnected from Diameter server: %v"), err), peer, true)
	c.emitSnapshot()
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
			suppressed := c.suppressReconnect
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
			connected = c.conn != nil
			cfg = c.cfg
			suppressed = c.suppressReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if (!cfg.AutoReconnect || suppressed) && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.emitSnapshot()
				break
			}
			manual = false

			c.reconnectAttempts.Add(1)
			res, err := c.dialAndMaybeCER(cfg)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if cfg.AutoReconnect && !c.suppressReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("Diameter 重连失败: %v", "Diameter reconnect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect || suppressed {
					break
				}
				continue
			}

			connDone := make(chan struct{})
			peer := res.conn.RemoteAddr().String()
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = res.conn.Close()
				return
			}
			c.conn = res.conn
			c.peer = peer
			c.localAddr = res.conn.LocalAddr().String()
			c.peerState = res.peerState
			c.peerOriginHost = res.peerOH
			c.peerOriginRealm = res.peerOR
			c.peerProductName = res.peerProd
			c.connDone = connDone
			c.state = core.ConnStateConnected
			c.lastError = ""
			if res.ceaRecord != nil {
				c.pushHistoryLocked(*res.ceaRecord, res.ceaAVPs, res.ceaRawHex, res.ceaSummary)
			}
			c.wg.Add(1)
			go c.readLoop(res.conn, stopCh, connDone, cfg.MaxMessageBytes)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("Diameter 已自动重连至 %s（状态=%s）", "Diameter reconnected to %s (state=%s)"), peer, res.peerState), peer, false)
			c.emitSnapshot()
			break
		}
	}
}

func (c *Client) failAllPending() {
	c.pendingMu.Lock()
	for id, w := range c.pending {
		close(w.ch)
		delete(c.pending, id)
	}
	c.pendingMu.Unlock()
}

func (c *Client) pushHistoryLocked(rec TxRecord, avps []AVPView, rawHex, summary string) {
	c.history = append([]TxRecord{rec}, c.history...)
	if len(c.history) > maxClientHistory {
		c.history = c.history[:maxClientHistory]
	}
	c.lastAVPs = avps
	c.lastRawHex = rawHex
	c.lastSummary = summary
}

func (c *Client) roundTrip(msg Message) (TxRecord, error) {
	cfg := c.GetConfig()
	c.mu.RLock()
	conn := c.conn
	stopCh := c.stopCh
	c.mu.RUnlock()
	if conn == nil {
		return TxRecord{}, errors.New(core.Tr("Diameter 客户端未连接", "Diameter client is not connected"))
	}
	if msg.Header.HopByHopID == 0 {
		msg.Header.HopByHopID = c.nextHBH.Add(1)
	}
	if msg.Header.EndToEndID == 0 {
		msg.Header.EndToEndID = c.nextE2E.Add(1)
	}

	w := &pendingWaiter{ch: make(chan Message, 1)}
	c.pendingMu.Lock()
	c.pending[msg.Header.HopByHopID] = w
	c.pendingMu.Unlock()

	t0 := time.Now()
	if err := c.writeMsgOn(conn, msg); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, msg.Header.HopByHopID)
		c.pendingMu.Unlock()
		c.markDisconnected(conn, err)
		return TxRecord{}, err
	}

	timer := time.NewTimer(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case ans, ok := <-w.ch:
		if !ok {
			return TxRecord{}, errors.New(core.Tr("连接已断开，等待应答中止", "Connection closed while awaiting answer"))
		}
		raw, _ := ans.Encode()
		sum, fc, rhex, _, _ := DescribeMessage(ans, raw)
		rc, _ := ans.GetUint32(AVPResultCode)
		sid, _ := ans.GetString(AVPSessionId)
		avps := BuildAVPViews(ans.AVPs)
		rec := TxRecord{
			Time:       time.Now().Format("15:04:05.000"),
			Command:    fc,
			AppID:      ans.Header.ApplicationID,
			HopByHopID: fmt.Sprintf("0x%08X", ans.Header.HopByHopID),
			EndToEndID: fmt.Sprintf("0x%08X", ans.Header.EndToEndID),
			SessionID:  sid,
			ResultCode: rc,
			ResultName: ResultCodeName(rc),
			ErrorFlag:  ans.IsError(),
			LatencyMs:  time.Since(t0).Milliseconds(),
			RawHex:     rhex,
			AVPs:       avps,
		}
		c.mu.Lock()
		c.pushHistoryLocked(rec, avps, rhex, sum)
		c.mu.Unlock()
		c.emitSnapshot()
		return rec, nil
	case <-timer.C:
		c.pendingMu.Lock()
		delete(c.pending, msg.Header.HopByHopID)
		c.pendingMu.Unlock()
		c.errCount.Add(1)
		return TxRecord{}, fmt.Errorf(core.Tr("等待 Diameter 应答超时 (%dms)", "Timed out waiting for Diameter answer (%dms)"), cfg.RequestTimeoutMs)
	case <-stopCh:
		c.pendingMu.Lock()
		delete(c.pending, msg.Header.HopByHopID)
		c.pendingMu.Unlock()
		return TxRecord{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// --- Public command operations ---

func (c *Client) SendCER() (TxRecord, error) {
	cfg := c.GetConfig()
	rec, err := c.roundTrip(c.buildCER(cfg))
	if err == nil {
		c.mu.Lock()
		for _, a := range rec.AVPs {
			switch a.Code {
			case AVPOriginHost:
				c.peerOriginHost = a.Value
			case AVPOriginRealm:
				c.peerOriginRealm = a.Value
			case AVPProductName:
				c.peerProductName = a.Value
			}
		}
		if rec.ResultCode == ResultSuccess {
			c.peerState = "OPEN"
		}
		c.mu.Unlock()
		c.emitSnapshot()
	}
	return rec, err
}

func (c *Client) SendDWR() (TxRecord, error) {
	cfg := c.GetConfig()
	msg := Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagRequest,
			CommandCode:   CmdDWR,
			ApplicationID: AppIDCommon,
		},
		AVPs: []AVP{
			NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
			NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
		},
	}
	return c.roundTrip(msg)
}

func (c *Client) SendAAR(username, password, sessionID string, extra []AVPInput) (TxRecord, error) {
	cfg := c.GetConfig()
	if sessionID == "" {
		sessionID = c.nextSessionID(cfg.OriginHost)
	}
	avps := []AVP{
		NewStringAVP(AVPSessionId, true, sessionID),
		NewUint32AVP(AVPAuthApplicationId, true, AppIDNASREQ),
		NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
		NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
		NewStringAVP(AVPDestinationRealm, true, cfg.DestinationRealm),
		NewUint32AVP(AVPAuthRequestType, true, 3),
		NewStringAVP(AVPUserName, true, username),
		NewAVP(AVPUserPassword, AVPFlagMandatory, 0, []byte(password)),
	}
	if cfg.DestinationHost != "" {
		avps = append(avps, NewStringAVP(AVPDestinationHost, true, cfg.DestinationHost))
	}
	for _, in := range extra {
		a, err := BuildAVPFromInput(in)
		if err != nil {
			return TxRecord{}, err
		}
		avps = append(avps, a)
	}
	rec, err := c.roundTrip(Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagRequest | FlagProxiable,
			CommandCode:   CmdAAR,
			ApplicationID: AppIDNASREQ,
		},
		AVPs: avps,
	})
	if err == nil && rec.ResultCode == ResultSuccess {
		c.mu.Lock()
		c.activeSessionID = sessionID
		c.mu.Unlock()
		c.emitSnapshot()
	}
	return rec, err
}

func (c *Client) SendCCR(
	reqType, reqNum uint32,
	sessionID, userName, subID, serviceCtx string,
	reqOctets uint64, reqSec uint32,
	usedOctets uint64, usedSec uint32,
	termCause uint32,
	extra []AVPInput,
) (TxRecord, error) {
	cfg := c.GetConfig()
	if sessionID == "" {
		c.mu.RLock()
		sessionID = c.activeSessionID
		c.mu.RUnlock()
		if sessionID == "" || reqType == CCReqInitial || reqType == CCReqEvent {
			sessionID = c.nextSessionID(cfg.OriginHost)
		}
	}
	if serviceCtx == "" {
		serviceCtx = "data.gprs@example.com"
	}
	avps := []AVP{
		NewStringAVP(AVPSessionId, true, sessionID),
		NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
		NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
		NewStringAVP(AVPDestinationRealm, true, cfg.DestinationRealm),
		NewUint32AVP(AVPAuthApplicationId, true, AppIDCreditControl),
		NewStringAVP(AVPServiceContextId, true, serviceCtx),
		NewUint32AVP(AVPCCRequestType, true, reqType),
		NewUint32AVP(AVPCCRequestNumber, true, reqNum),
	}
	if cfg.DestinationHost != "" {
		avps = append(avps, NewStringAVP(AVPDestinationHost, true, cfg.DestinationHost))
	}
	if userName != "" {
		avps = append(avps, NewStringAVP(AVPUserName, true, userName))
	}
	if subID != "" {
		if subAVP, err := NewGroupedAVP(AVPSubscriptionId, true,
			NewUint32AVP(AVPSubscriptionIdType, true, SubTypeE164),
			NewStringAVP(AVPSubscriptionIdData, true, subID),
		); err == nil {
			avps = append(avps, subAVP)
		}
	}
	if reqOctets > 0 || reqSec > 0 {
		var rsuKids []AVP
		if reqOctets > 0 {
			rsuKids = append(rsuKids, NewUint64AVP(AVPCCTotalOctets, true, reqOctets))
		}
		if reqSec > 0 {
			rsuKids = append(rsuKids, NewUint32AVP(AVPCCTime, true, reqSec))
		}
		if rsu, err := NewGroupedAVP(AVPRequestedServiceUnit, true, rsuKids...); err == nil {
			avps = append(avps, rsu)
		}
	}
	if usedOctets > 0 || usedSec > 0 {
		var usuKids []AVP
		if usedOctets > 0 {
			usuKids = append(usuKids, NewUint64AVP(AVPCCTotalOctets, true, usedOctets))
		}
		if usedSec > 0 {
			usuKids = append(usuKids, NewUint32AVP(AVPCCTime, true, usedSec))
		}
		if usu, err := NewGroupedAVP(AVPUsedServiceUnit, true, usuKids...); err == nil {
			avps = append(avps, usu)
		}
	}
	if ccTypeNeedsTermCause(reqType, termCause) {
		avps = append(avps, NewUint32AVP(AVPTerminationCause, true, termCause))
	}
	for _, in := range extra {
		a, err := BuildAVPFromInput(in)
		if err != nil {
			return TxRecord{}, err
		}
		avps = append(avps, a)
	}
	rec, err := c.roundTrip(Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagRequest | FlagProxiable,
			CommandCode:   CmdCCR,
			ApplicationID: AppIDCreditControl,
		},
		AVPs: avps,
	})
	if err == nil {
		c.mu.Lock()
		if ccType := reqType; ccType == CCReqTermination {
			if c.activeSessionID == sessionID {
				c.activeSessionID = ""
				c.lastCCReqNum = 0
			}
		} else if rec.ResultCode == ResultSuccess && ccType != CCReqEvent {
			c.activeSessionID = sessionID
			c.lastCCReqNum = reqNum
		}
		c.mu.Unlock()
		c.emitSnapshot()
	}
	return rec, err
}

func ccTypeNeedsTermCause(reqType, termCause uint32) bool {
	return reqType == CCReqTermination && termCause > 0
}

func (c *Client) SendSTR(sessionID, userName string, termCause uint32) (TxRecord, error) {
	cfg := c.GetConfig()
	if sessionID == "" {
		c.mu.RLock()
		sessionID = c.activeSessionID
		c.mu.RUnlock()
	}
	if sessionID == "" {
		return TxRecord{}, errors.New(core.Tr("Session-Id 不能为空", "Session-Id cannot be empty"))
	}
	if termCause == 0 {
		termCause = TermLogout
	}
	avps := []AVP{
		NewStringAVP(AVPSessionId, true, sessionID),
		NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
		NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
		NewStringAVP(AVPDestinationRealm, true, cfg.DestinationRealm),
		NewUint32AVP(AVPAuthApplicationId, true, AppIDNASREQ),
		NewUint32AVP(AVPTerminationCause, true, termCause),
	}
	if userName != "" {
		avps = append(avps, NewStringAVP(AVPUserName, true, userName))
	}
	if cfg.DestinationHost != "" {
		avps = append(avps, NewStringAVP(AVPDestinationHost, true, cfg.DestinationHost))
	}
	rec, err := c.roundTrip(Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagRequest | FlagProxiable,
			CommandCode:   CmdSTR,
			ApplicationID: AppIDNASREQ,
		},
		AVPs: avps,
	})
	if err == nil && rec.ResultCode == ResultSuccess {
		c.mu.Lock()
		if c.activeSessionID == sessionID {
			c.activeSessionID = ""
			c.lastCCReqNum = 0
		}
		c.mu.Unlock()
		c.emitSnapshot()
	}
	return rec, err
}

func (c *Client) SendDPR(cause uint32) (TxRecord, error) {
	cfg := c.GetConfig()
	c.mu.Lock()
	c.suppressReconnect = true
	c.mu.Unlock()
	rec, err := c.roundTrip(Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagRequest,
			CommandCode:   CmdDPR,
			ApplicationID: AppIDCommon,
		},
		AVPs: []AVP{
			NewStringAVP(AVPOriginHost, true, cfg.OriginHost),
			NewStringAVP(AVPOriginRealm, true, cfg.OriginRealm),
			NewUint32AVP(AVPDisconnectCause, true, cause),
		},
	})
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn != nil {
		c.markDisconnected(conn, errors.New(core.Tr("已发送 DPR 优雅断开", "Gracefully disconnected via DPR")))
	}
	return rec, err
}

func (c *Client) SendCustom(cmdCode, appID uint32, proxiable bool, inputs []AVPInput) (TxRecord, error) {
	var flags uint8 = FlagRequest
	if proxiable {
		flags |= FlagProxiable
	}
	avps := make([]AVP, 0, len(inputs))
	for _, in := range inputs {
		a, err := BuildAVPFromInput(in)
		if err != nil {
			return TxRecord{}, err
		}
		avps = append(avps, a)
	}
	return c.roundTrip(Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         flags,
			CommandCode:   cmdCode,
			ApplicationID: appID,
		},
		AVPs: avps,
	})
}

func (c *Client) SendRawHex(hexStr string) error {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("HEX 报文不能为空", "HEX packet cannot be empty"))
	}
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("Diameter 客户端未连接", "Diameter client is not connected"))
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Duration(c.GetConfig().RequestTimeoutMs) * time.Millisecond))
	_, werr := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if werr != nil {
		c.markDisconnected(conn, werr)
		return werr
	}
	c.txCount.Add(1)
	if msg, decErr := DecodeMessage(raw); decErr == nil {
		sum, fc, rhex, fields, isErr := DescribeMessage(msg, raw)
		c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, isErr)
	} else {
		sum, fc, rhex, fields, _ := DescribeRawError("RAW_TX", core.Tr("发送原始 Diameter 报文", "Sent raw Diameter packet"), raw, decErr.Error())
		c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)
	}
	return nil
}

func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.history = nil
	c.lastAVPs = nil
	c.lastRawHex = ""
	c.lastSummary = ""
	c.mu.Unlock()
	c.emitSnapshot()
}
