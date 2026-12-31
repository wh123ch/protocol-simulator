package h323

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/rtp"
)

// ClientStatus holds the live status snapshot of the H.323 Calling Terminal client.
type ClientStatus struct {
	State          string  `json:"state"` // stopped | connected | reconnecting | disconnected
	Connected      bool    `json:"connected"`
	RemoteAddr     string  `json:"remoteAddr"`
	RASAddr        string  `json:"rasAddr"`
	LastError      string  `json:"lastError"`
	GKDiscovered   bool    `json:"gkDiscovered"`
	GKID           string  `json:"gkId"`
	Registered     bool    `json:"registered"`
	EndpointID     string  `json:"endpointId"`
	CallState      string  `json:"callState"` // idle | calling | proceeding | alerting | connected | h245_ready | released
	CallID         string  `json:"callId"`
	CRV            uint16  `json:"crv"`
	TargetAlias    string  `json:"targetAlias"`
	H245Addr       string  `json:"h245Addr"`
	H245Connected  bool    `json:"h245Connected"`
	MasterSlave    string  `json:"masterSlave"`
	Codec          string  `json:"codec"`
	LogicalChannel uint16  `json:"logicalChannel"`
	LastCause      uint8   `json:"lastCause"`
	RTPAddr        string  `json:"rtpAddr"`
	RTCPAddr       string  `json:"rtcpAddr"`
	RTPTxPkts      uint64  `json:"rtpTxPkts"`
	RTPRxPkts      uint64  `json:"rtpRxPkts"`
	RTCPSR         uint64  `json:"rtcpSr"`
	RTCPRR         uint64  `json:"rtcpRr"`
	JitterMs       float64 `json:"jitterMs"`
	LossPct        float64 `json:"lossPct"`
	TotalTx        uint64  `json:"totalTx"`
	TotalRx        uint64  `json:"totalRx"`
	ReconnectCount uint64  `json:"reconnectCount"`
}

// Client simulates an H.323 Calling Terminal (Q.931 TCP with autoReconnect +
// RAS UDP + on-demand H.245 TCP + optional core/rtp G.711 audio).
type Client struct {
	host core.Host

	mu             sync.RWMutex
	cfg            ClientConfig
	running        bool
	state          string
	lastError      string
	q931Conn       net.Conn
	q931WrMu       sync.Mutex
	h245Conn       net.Conn
	h245WrMu       sync.Mutex
	rasConn        *net.UDPConn
	rasMu          sync.Mutex
	stopCh         chan struct{}
	reconnectCh    chan bool
	wg             sync.WaitGroup

	gkDiscovered   bool
	gkID           string
	registered     bool
	endpointID     string
	callState      string
	callGUID       [16]byte
	confID         [16]byte
	crv            uint16
	h245Addr       string
	h245Connected  bool
	masterSlave    string
	codec          string
	logicalChannel uint16
	lastCause      uint8
	rtpSess        *rtpSession
	localStatusNum uint32

	rasSeq         atomic.Uint32
	crvSeq         atomic.Uint32
	totalTx        atomic.Uint64
	totalRx        atomic.Uint64
	reconnectCount atomic.Uint64
	emitMu         sync.Mutex
	lastEmit       time.Time
}

// NewClient constructs a stopped H.323 client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:      host,
		cfg:       DefaultClientConfig(),
		state:     core.ConnStateStopped,
		callState: "idle",
		codec:     CodecPCMU,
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
		State:          c.state,
		Connected:      c.q931Conn != nil,
		RemoteAddr:     net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port)),
		LastError:      c.lastError,
		GKDiscovered:   c.gkDiscovered,
		GKID:           c.gkID,
		Registered:     c.registered,
		EndpointID:     c.endpointID,
		CallState:      c.callState,
		CRV:            c.crv,
		TargetAlias:    c.cfg.TargetAlias,
		H245Addr:       c.h245Addr,
		H245Connected:  c.h245Connected,
		MasterSlave:    c.masterSlave,
		Codec:          c.codec,
		LogicalChannel: c.logicalChannel,
		LastCause:      c.lastCause,
		TotalTx:        c.totalTx.Load(),
		TotalRx:        c.totalRx.Load(),
		ReconnectCount: c.reconnectCount.Load(),
	}
	if c.callGUID != ([16]byte{}) {
		st.CallID = FormatGUID(c.callGUID)
	}
	if c.cfg.EnableRAS && c.cfg.RASPort > 0 {
		st.RASAddr = net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.RASPort))
	}
	if c.rtpSess != nil {
		st.RTPAddr = c.rtpSess.rtpAddr.String()
		st.RTCPAddr = c.rtpSess.rtcpAddr.String()
		st.RTPTxPkts = c.rtpSess.txPkts.Load()
		st.RTPRxPkts = c.rtpSess.rxPkts.Load()
		st.RTCPSR = c.rtpSess.rtcpSr.Load()
		st.RTCPRR = c.rtpSess.rtcpRr.Load()
		ts := c.rtpSess.tracker.PeekStats()
		st.JitterMs = ts.JitterMs
		st.LossPct = ts.LossPct
	}
	return st
}

func (c *Client) SnapshotMap() map[string]any {
	return map[string]any{
		"config": c.GetConfig(),
		"status": c.Status(),
	}
}

func (c *Client) logSys(fc, peer, summary string, isErr bool) {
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

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "H.323", Raw: fmt.Sprintf("%d B", len(raw)), Value: summary}}
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    core.FormatHexBytes(raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) emitStatus(force bool) {
	if c.host == nil {
		return
	}
	c.emitMu.Lock()
	now := time.Now()
	if !force && now.Sub(c.lastEmit) < 120*time.Millisecond {
		c.emitMu.Unlock()
		return
	}
	c.lastEmit = now
	c.emitMu.Unlock()
	c.host.Emit("h323:client", c.SnapshotMap())
}

// Start connects Q.931 TCP and optionally opens the RAS UDP socket.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.codec = cfg.PreferredCodec
	c.localStatusNum = uint32(2000 + time.Now().UnixNano()%50000)
	c.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		c.logSys("ERROR", addr, fmt.Sprintf(core.Tr("连接 H.323 Q.931 服务端 %s 失败: %v", "Failed to connect H.323 Q.931 server %s: %v"), addr, err), true)
		return err
	}

	var rasConn *net.UDPConn
	if cfg.EnableRAS && cfg.RASPort > 0 {
		ra, rerr := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.RASPort)))
		if rerr == nil {
			if uc, derr := net.DialUDP("udp", nil, ra); derr == nil {
				rasConn = uc
			}
		}
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	c.mu.Lock()
	c.running = true
	c.q931Conn = conn
	c.rasConn = rasConn
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.callState = "idle"
	c.mu.Unlock()

	c.logSys("CONNECT", addr, fmt.Sprintf(core.Tr("H.323 客户端已连接到 %s", "H.323 client connected to %s"), addr), false)
	c.emitStatus(true)

	c.wg.Add(2)
	go c.q931ReadLoop(conn, addr, stopCh)
	go c.reconnectLoop(stopCh, rch)
	return nil
}

// Stop shuts down Q.931, H.245, RAS, and RTP sessions cleanly.
func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	qConn := c.q931Conn
	hConn := c.h245Conn
	rConn := c.rasConn
	rs := c.rtpSess
	peer := net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
	c.q931Conn = nil
	c.h245Conn = nil
	c.rasConn = nil
	c.rtpSess = nil
	c.h245Connected = false
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.callState = "idle"
	c.registered = false
	c.gkDiscovered = false
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if rs != nil {
		rs.close()
	}
	if hConn != nil {
		_ = hConn.Close()
	}
	if qConn != nil {
		_ = qConn.Close()
	}
	if rConn != nil {
		_ = rConn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", peer, core.Tr("H.323 客户端已停止", "H.323 client stopped"), false)
	c.emitStatus(true)
	return nil
}

// Reconnect drops the active Q.931 connection and triggers immediate reconnect.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	old := c.q931Conn
	c.q931Conn = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	c.emitStatus(true)
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) ResetStats() {
	c.totalTx.Store(0)
	c.totalRx.Store(0)
	c.reconnectCount.Store(0)
	c.emitStatus(true)
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.q931Conn != conn || c.q931Conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.q931Conn
	c.q931Conn = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	peer := net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
	rch := c.reconnectCh
	c.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}
	if autoRec {
		c.logSys("DISCONNECT", peer, fmt.Sprintf(core.Tr("H.323 连接已断开 (%v)，将自动重连", "H.323 disconnected (%v); will auto-reconnect"), err), true)
		select {
		case rch <- false:
		default:
		}
	} else {
		c.logSys("DISCONNECT", peer, fmt.Sprintf(core.Tr("H.323 连接已断开: %v", "H.323 disconnected: %v"), err), true)
	}
	c.emitStatus(true)
}

func (c *Client) q931ReadLoop(conn net.Conn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		full, payload, err := ReadTPKT(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, io.EOF) {
				err = errors.New(core.Tr("服务端已关闭连接 (EOF)", "Server closed connection (EOF)"))
			}
			c.markDisconnected(conn, err)
			return
		}
		c.totalRx.Add(1)
		m, perr := ParseQ931(payload)
		if perr != nil {
			c.logFrame(core.DirRX, peer, "Q931:ERR",
				fmt.Sprintf(core.Tr("Q.931 解码失败: %v", "Q.931 decode error: %v"), perr),
				full, describeQ931Fields(len(full), nil), true)
			continue
		}
		c.logFrame(core.DirRX, peer, "Q931:"+Q931MessageName(m.MessageType),
			fmt.Sprintf("Q.931 %s (CRV=%d)", Q931MessageName(m.MessageType), m.CallRefValue),
			full, describeQ931Fields(len(full), m), m.MessageType == Q931MsgReleaseComplete && m.HasCause && m.CauseValue != CauseNormalClearing)
		c.handleIncomingQ931(m)
	}
}

func (c *Client) reconnectLoop(stopCh <-chan struct{}, rch <-chan bool) {
	defer c.wg.Done()
	for {
		select {
		case <-stopCh:
			return
		case manual := <-rch:
			c.mu.RLock()
			cfg := c.cfg
			running := c.running
			c.mu.RUnlock()
			if !running {
				return
			}
			if !manual {
				if !cfg.AutoReconnect {
					continue
				}
				t := time.NewTimer(time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond)
				select {
				case <-stopCh:
					t.Stop()
					return
				case <-t.C:
				}
			}
			addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				shouldRetry := c.running && c.cfg.AutoReconnect
				if shouldRetry {
					c.state = core.ConnStateReconnecting
				} else if c.running {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", addr, fmt.Sprintf(core.Tr("重连失败: %v", "Reconnect failed: %v"), err), true)
				c.emitStatus(true)
				if shouldRetry {
					go func() {
						select {
						case <-stopCh:
						case c.reconnectCh <- false:
						}
					}()
				}
				continue
			}
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = conn.Close()
				return
			}
			c.q931Conn = conn
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.mu.Unlock()
			c.reconnectCount.Add(1)
			c.logSys("RECONNECT", addr, fmt.Sprintf(core.Tr("已重新连接到 %s", "Reconnected to %s"), addr), false)
			c.emitStatus(true)
			c.wg.Add(1)
			go c.q931ReadLoop(conn, addr, stopCh)
		}
	}
}

func (c *Client) sendQ931(m *Q931Message) error {
	raw, err := EncodeQ931TPKT(m)
	if err != nil {
		return err
	}
	c.mu.RLock()
	conn := c.q931Conn
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("Q.931 连接未建立", "Q.931 connection not established"))
	}
	c.q931WrMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err = conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	peer := conn.RemoteAddr().String()
	c.q931WrMu.Unlock()
	if err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, "Q931:"+Q931MessageName(m.MessageType),
		fmt.Sprintf("Q.931 %s (CRV=%d)", Q931MessageName(m.MessageType), m.CallRefValue),
		raw, describeQ931Fields(len(raw), m), false)
	return nil
}

func (c *Client) handleIncomingQ931(m *Q931Message) {
	switch m.MessageType {
	case Q931MsgCallProceeding:
		c.mu.Lock()
		c.callState = "proceeding"
		c.mu.Unlock()
		c.emitStatus(true)
	case Q931MsgAlerting:
		c.mu.Lock()
		c.callState = "alerting"
		c.mu.Unlock()
		c.emitStatus(true)
	case Q931MsgConnect:
		var h245Addr string
		if m.UUIE != nil && m.UUIE.H245Address != nil {
			h245Addr = m.UUIE.H245Address.String()
		}
		c.mu.Lock()
		c.callState = "connected"
		c.h245Addr = h245Addr
		stopCh := c.stopCh
		c.mu.Unlock()
		c.emitStatus(true)
		if h245Addr != "" && stopCh != nil {
			c.wg.Add(1)
			go c.runH245Channel(h245Addr, stopCh)
		}
	case Q931MsgFacility:
		if m.UUIE != nil && m.UUIE.H245Address != nil {
			addr := m.UUIE.H245Address.String()
			c.mu.Lock()
			already := c.h245Connected
			c.h245Addr = addr
			stopCh := c.stopCh
			c.mu.Unlock()
			if !already && stopCh != nil {
				c.wg.Add(1)
				go c.runH245Channel(addr, stopCh)
			}
		}
	case Q931MsgReleaseComplete:
		c.mu.Lock()
		c.callState = "released"
		if m.HasCause {
			c.lastCause = m.CauseValue
		}
		hConn := c.h245Conn
		c.h245Conn = nil
		c.h245Connected = false
		c.logicalChannel = 0
		rs := c.rtpSess
		c.rtpSess = nil
		c.mu.Unlock()
		if rs != nil {
			rs.close()
		}
		if hConn != nil {
			_ = hConn.Close()
		}
		c.emitStatus(true)
	}
}

func (c *Client) sendH245(m *H245Message) error {
	raw, err := EncodeH245TPKT(m)
	if err != nil {
		return err
	}
	c.mu.RLock()
	conn := c.h245Conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("H.245 控制信道未建立", "H.245 control channel not established"))
	}
	c.h245WrMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err = conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	peer := conn.RemoteAddr().String()
	c.h245WrMu.Unlock()
	if err == nil {
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, peer, "H245:"+m.Kind,
			fmt.Sprintf("H.245 %s", m.Kind),
			raw, describeH245Fields(len(raw), m), false)
	}
	return err
}

func (c *Client) runH245Channel(addr string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	c.mu.RLock()
	cfg := c.cfg
	statusNum := c.localStatusNum
	c.mu.RUnlock()

	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
	if err != nil {
		c.logSys("ERROR", addr, fmt.Sprintf(core.Tr("连接 H.245 %s 失败: %v", "Failed to dial H.245 %s: %v"), addr, err), true)
		return
	}
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		_ = conn.Close()
		return
	}
	if c.h245Conn != nil {
		_ = c.h245Conn.Close()
	}
	c.h245Conn = conn
	c.h245Connected = true
	c.mu.Unlock()
	c.logSys("CONNECT", addr, fmt.Sprintf(core.Tr("H.245 控制信道已连接: %s", "H.245 control channel connected: %s"), addr), false)
	c.emitStatus(true)

	defer func() {
		c.mu.Lock()
		if c.h245Conn == conn {
			c.h245Conn = nil
			c.h245Connected = false
		}
		rs := c.rtpSess
		c.rtpSess = nil
		c.mu.Unlock()
		if rs != nil {
			rs.close()
		}
		_ = conn.Close()
		c.emitStatus(true)
	}()

	// Prepare local RTP/RTCP UDP ports if enabled.
	var localRTCP *TransportAddrIPv4
	var rs *rtpSession
	if cfg.EnableRTP {
		var rerr error
		rs, rerr = c.openClientRTPSession(cfg.PreferredCodec, stopCh)
		if rerr == nil {
			ta := TransportAddrIPv4{IP: net.IPv4(127, 0, 0, 1).To4(), Port: uint16(rs.rtcpAddr.Port)}
			localRTCP = &ta
		}
	}

	// Send TCS + MSD + OLC sequence.
	codecs := []string{CodecPCMU, CodecPCMA}
	if cfg.PreferredCodec == CodecPCMA {
		codecs = []string{CodecPCMA, CodecPCMU}
	}
	_ = c.sendH245(&H245Message{Kind: H245TCS, SeqNum: 1, Codecs: codecs, Frames: 20})
	_ = c.sendH245(&H245Message{Kind: H245MSD, TerminalType: 50, StatusNumber: statusNum})
	_ = c.sendH245(&H245Message{
		Kind:           H245OLC,
		ForwardLCN:     1,
		SessionID:      1,
		Codec:          cfg.PreferredCodec,
		Frames:         20,
		MediaControlCh: localRTCP,
	})

	for {
		full, payload, err := ReadTPKT(conn)
		if err != nil {
			return
		}
		c.totalRx.Add(1)
		m, perr := DecodeH245(payload)
		if perr != nil {
			c.logFrame(core.DirRX, addr, "H245:ERR",
				fmt.Sprintf(core.Tr("H.245 解码失败: %v", "H.245 decode error: %v"), perr),
				full, describeH245Fields(len(full), nil), true)
			continue
		}
		c.logFrame(core.DirRX, addr, "H245:"+m.Kind,
			fmt.Sprintf("H.245 %s", m.Kind),
			full, describeH245Fields(len(full), m), false)

		switch m.Kind {
		case H245TCS:
			_ = c.sendH245(&H245Message{Kind: H245TCSAck, SeqNum: m.SeqNum})
		case H245MSD:
			peerIs := "master"
			localIs := "slave"
			if m.TerminalType < 50 || (m.TerminalType == 50 && m.StatusNumber < statusNum) {
				peerIs = "slave"
				localIs = "master"
			}
			c.mu.Lock()
			c.masterSlave = localIs
			c.mu.Unlock()
			_ = c.sendH245(&H245Message{Kind: H245MSDAck, MasterSlaveIs: peerIs})
			c.emitStatus(false)
		case H245MSDAck:
			c.mu.Lock()
			c.masterSlave = m.MasterSlaveIs
			c.mu.Unlock()
			c.emitStatus(false)
		case H245OLCAck:
			c.mu.Lock()
			c.logicalChannel = m.ForwardLCN
			c.callState = "h245_ready"
			c.mu.Unlock()
			_ = c.sendH245(&H245Message{Kind: H245OLCConfirm, ForwardLCN: m.ForwardLCN})
			if rs != nil && m.MediaChannel != nil && m.MediaChannel.Port > 0 {
				dstRTP := &net.UDPAddr{IP: m.MediaChannel.IP, Port: int(m.MediaChannel.Port)}
				var dstRTCP *net.UDPAddr
				if m.MediaControlCh != nil && m.MediaControlCh.Port > 0 {
					dstRTCP = &net.UDPAddr{IP: m.MediaControlCh.IP, Port: int(m.MediaControlCh.Port)}
				}
				c.startClientRTPTraffic(rs, dstRTP, dstRTCP, stopCh)
			}
			c.emitStatus(true)
		case H245EndSession:
			return
		}
	}
}

func (c *Client) openClientRTPSession(codec string, stopCh <-chan struct{}) (*rtpSession, error) {
	rtpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	rtcpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = rtpConn.Close()
		return nil, err
	}
	pt := rtp.PTPCMU
	if codec == CodecPCMA {
		pt = rtp.PTPCMA
	}
	ssrc := uint32(0xC11E0001)
	rs := &rtpSession{
		rtpConn:  rtpConn,
		rtcpConn: rtcpConn,
		rtpAddr:  rtpConn.LocalAddr().(*net.UDPAddr),
		rtcpAddr: rtcpConn.LocalAddr().(*net.UDPAddr),
		ssrc:     ssrc,
		pt:       pt,
		codec:    codec,
		tracker:  rtp.NewSeqTracker(ssrc, rtp.ClockRateAudio),
		stopCh:   make(chan struct{}),
	}
	c.mu.Lock()
	if c.rtpSess != nil {
		c.rtpSess.close()
	}
	c.rtpSess = rs
	c.mu.Unlock()
	_ = stopCh
	return rs, nil
}

func (c *Client) startClientRTPTraffic(rs *rtpSession, dstRTP, dstRTCP *net.UDPAddr, stopCh <-chan struct{}) {
	rs.peerRTPMu.Lock()
	rs.peerRTP = dstRTP
	rs.peerRTCP = dstRTCP
	rs.peerRTPMu.Unlock()

	c.wg.Add(3)
	// RX loop
	go func() {
		defer c.wg.Done()
		buf := make([]byte, 2048)
		for {
			n, _, err := rs.rtpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt, perr := rtp.ParsePacket(buf[:n])
			if perr != nil {
				continue
			}
			rs.rxPkts.Add(1)
			rs.tracker.Update(pkt.SequenceNumber, pkt.Timestamp, time.Now(), len(pkt.Payload))
		}
	}()
	// TX 440Hz tone loop (160 B / 20 ms G.711)
	go func() {
		defer c.wg.Done()
		gen := rtp.NewToneGenerator(440, rs.pt)
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-rs.stopCh:
				return
			case <-stopCh:
				return
			case <-t.C:
				payload := gen.NextFrame(160)
				pkt := &rtp.Packet{
					Version:        rtp.Version,
					PayloadType:    rs.pt,
					SequenceNumber: uint16(rs.seq.Add(1)),
					Timestamp:      rs.ts.Add(160),
					SSRC:           rs.ssrc,
					Payload:        payload,
				}
				if raw, err := pkt.Encode(); err == nil {
					_, _ = rs.rtpConn.WriteToUDP(raw, dstRTP)
					rs.txPkts.Add(1)
					rs.txOctets.Add(uint64(len(payload)))
				}
			}
		}
	}()
	// RTCP SR/RR loop
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		buf := make([]byte, 1500)
		for {
			n, _, err := rs.rtcpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if pkts, perr := rtp.ParseCompound(buf[:n]); perr == nil {
				rs.rtcpRr.Add(1)
				for _, p := range pkts {
					if sr, ok := p.(*rtp.SenderReport); ok {
						rs.tracker.RecordSR(sr.NTPTime, time.Now())
					}
				}
				c.emitStatus(false)
			}
		}
	}()
	go func() {
		defer c.wg.Done()
		sendSR := func() {
			if dstRTCP == nil {
				return
			}
			rb := rs.tracker.MakeReportBlock(time.Now())
			sr := &rtp.SenderReport{
				SSRC:        rs.ssrc,
				NTPTime:     rtp.TimeToNTP(time.Now()),
				RTPTime:     rs.ts.Load(),
				PacketCount: uint32(rs.txPkts.Load()),
				OctetCount:  uint32(rs.txOctets.Load()),
				Reports:     []rtp.ReportBlock{rb},
			}
			sdes := &rtp.SourceDescription{
				Chunks: []rtp.SDESChunk{{Source: rs.ssrc, Items: []rtp.SDESItem{{Type: rtp.SDESCName, Text: "protosim-h323-cli"}}}},
			}
			if raw, err := rtp.MarshalCompound(sr, sdes); err == nil {
				_, _ = rs.rtcpConn.WriteToUDP(raw, dstRTCP)
				rs.rtcpSr.Add(1)
				st := rs.tracker.PeekStats()
				c.logFrame(core.DirTX, dstRTCP.String(), "RTCP:SR",
					fmt.Sprintf("RTCP SR (RTP TX=%d RX=%d)", rs.txPkts.Load(), rs.rxPkts.Load()),
					raw, describeRTPFields("SR + SDES", rs.ssrc, rs.pt, rs.txPkts.Load(), rs.rxPkts.Load(), st.JitterMs, st.LossPct), false)
			}
		}
		t := time.NewTicker(400 * time.Millisecond)
		defer t.Stop()
		sendSR()
		for {
			select {
			case <-rs.stopCh:
				return
			case <-stopCh:
				return
			case <-t.C:
				sendSR()
				c.emitStatus(false)
			}
		}
	}()
}

// ---- RAS Operations ----

func (c *Client) rasRoundTrip(req *RASMessage) (*RASMessage, error) {
	c.rasMu.Lock()
	defer c.rasMu.Unlock()

	c.mu.RLock()
	conn := c.rasConn
	cfg := c.cfg
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("RAS UDP 通道未启用", "RAS UDP channel not enabled"))
	}
	if req.RequestSeqNum == 0 {
		seq := uint16(c.rasSeq.Add(1))
		if seq == 0 {
			seq = 1
		}
		req.RequestSeqNum = seq
	}
	raw, err := EncodeRAS(req)
	if err != nil {
		return nil, err
	}
	peer := conn.RemoteAddr().String()
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, "RAS:"+req.Kind,
		fmt.Sprintf("H.225 RAS %s (seq=%d)", req.Kind, req.RequestSeqNum),
		raw, describeRASFields(req, len(raw)), false)

	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	n, err := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		c.logSys("ERROR", peer, fmt.Sprintf(core.Tr("等待 RAS %s 应答失败: %v", "Failed waiting for RAS %s reply: %v"), req.Kind, err), true)
		return nil, err
	}
	rx := append([]byte(nil), buf[:n]...)
	c.totalRx.Add(1)
	resp, err := DecodeRAS(rx)
	if err != nil {
		c.logFrame(core.DirRX, peer, "RAS:ERR",
			fmt.Sprintf(core.Tr("RAS 解码失败: %v", "RAS decode error: %v"), err),
			rx, describeRASFields(nil, len(rx)), true)
		return nil, err
	}
	isRej := resp.Kind == RASGRJ || resp.Kind == RASRRJ || resp.Kind == RASURJ || resp.Kind == RASARJ || resp.Kind == RASDRJ
	c.logFrame(core.DirRX, peer, "RAS:"+resp.Kind,
		fmt.Sprintf("H.225 RAS %s (seq=%d)", resp.Kind, resp.RequestSeqNum),
		rx, describeRASFields(resp, len(rx)), isRej)
	return resp, nil
}

func (c *Client) RASDiscover() (ClientStatus, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	localTA := TransportAddrIPv4{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 0}
	resp, err := c.rasRoundTrip(&RASMessage{
		Kind:         RASGRQ,
		ProtocolID:   H225ProtocolOID,
		GatekeeperID: cfg.GatekeeperID,
		RASAddress:   &localTA,
		Aliases:      []AliasAddr{makeAlias(cfg.LocalAlias)},
		EndpointInfo: EndpointInfo{IsTerminal: true, ProductID: "ProtoSim Client", VersionID: "1.0"},
	})
	if err != nil {
		return c.Status(), err
	}
	if resp.Kind == RASGCF {
		c.mu.Lock()
		c.gkDiscovered = true
		c.gkID = resp.GatekeeperID
		c.mu.Unlock()
	}
	c.emitStatus(true)
	return c.Status(), nil
}

func (c *Client) RASRegister() (ClientStatus, error) {
	c.mu.RLock()
	cfg := c.cfg
	rConn := c.rasConn
	c.mu.RUnlock()
	csTA := TransportAddrIPv4{IP: net.IPv4(127, 0, 0, 1).To4(), Port: uint16(cfg.Port)}
	rasPort := uint16(cfg.RASPort)
	if rConn != nil {
		if ua, ok := rConn.LocalAddr().(*net.UDPAddr); ok && ua.Port > 0 {
			rasPort = uint16(ua.Port)
		}
	}
	rasTA := TransportAddrIPv4{IP: net.IPv4(127, 0, 0, 1).To4(), Port: rasPort}
	resp, err := c.rasRoundTrip(&RASMessage{
		Kind:                RASRRQ,
		ProtocolID:          H225ProtocolOID,
		DiscoveryComplete:   true,
		CallSignalAddresses: []TransportAddrIPv4{csTA},
		RASAddresses:        []TransportAddrIPv4{rasTA},
		Aliases:             []AliasAddr{makeAlias(cfg.LocalAlias)},
		GatekeeperID:        cfg.GatekeeperID,
		TimeToLive:          300,
		EndpointInfo:        EndpointInfo{IsTerminal: true, ProductID: "ProtoSim Client", VersionID: "1.0"},
	})
	if err != nil {
		return c.Status(), err
	}
	if resp.Kind == RASRCF {
		c.mu.Lock()
		c.registered = true
		c.endpointID = resp.EndpointID
		c.gkID = resp.GatekeeperID
		c.mu.Unlock()
	} else {
		c.emitStatus(true)
		return c.Status(), fmt.Errorf(core.Tr("RAS 注册被拒 (%s, reason=%d)", "RAS registration rejected (%s, reason=%d)"), resp.Kind, resp.RejectReason)
	}
	c.emitStatus(true)
	return c.Status(), nil
}

func (c *Client) RASUnregister() (ClientStatus, error) {
	c.mu.RLock()
	cfg := c.cfg
	epID := c.endpointID
	c.mu.RUnlock()
	csTA := TransportAddrIPv4{IP: net.IPv4(127, 0, 0, 1).To4(), Port: uint16(cfg.Port)}
	resp, err := c.rasRoundTrip(&RASMessage{
		Kind:                RASURQ,
		CallSignalAddresses: []TransportAddrIPv4{csTA},
		Aliases:             []AliasAddr{makeAlias(cfg.LocalAlias)},
		EndpointID:          epID,
	})
	if err != nil {
		return c.Status(), err
	}
	if resp.Kind == RASUCF {
		c.mu.Lock()
		c.registered = false
		c.endpointID = ""
		c.mu.Unlock()
	}
	c.emitStatus(true)
	return c.Status(), nil
}

func (c *Client) RASAdmission(targetAlias string) (string, error) {
	c.mu.RLock()
	cfg := c.cfg
	epID := c.endpointID
	if epID == "" {
		epID = "EP-LOCAL"
	}
	crv := c.crv
	if crv == 0 {
		crv = uint16(c.crvSeq.Add(1)&0x7FFF) + 1
	}
	confID := c.confID
	if confID == ([16]byte{}) {
		confID = NewGUID()
	}
	guid := c.callGUID
	if guid == ([16]byte{}) {
		guid = NewGUID()
	}
	c.mu.RUnlock()
	if strings.TrimSpace(targetAlias) == "" {
		targetAlias = cfg.TargetAlias
	}
	resp, err := c.rasRoundTrip(&RASMessage{
		Kind:           RASARQ,
		CallType:       CallTypePointToPoint,
		CallModel:      CallModelDirect,
		EndpointID:     epID,
		DestAliases:    []AliasAddr{makeAlias(targetAlias)},
		SrcAliases:     []AliasAddr{makeAlias(cfg.LocalAlias)},
		BandWidth:      1280,
		CallRefValue:   crv,
		ConferenceID:   confID,
		CallIdentifier: guid,
		HasCallID:      true,
	})
	if err != nil {
		return "", err
	}
	if resp.Kind == RASARJ {
		return "", fmt.Errorf(core.Tr("RAS 准入被拒 (ARJ, reason=%d)", "RAS admission rejected (ARJ, reason=%d)"), resp.RejectReason)
	}
	if resp.DestCallSignalAddress != nil {
		return resp.DestCallSignalAddress.String(), nil
	}
	return "", nil
}

func (c *Client) RASDisengage() error {
	c.mu.RLock()
	epID := c.endpointID
	if epID == "" {
		epID = "EP-LOCAL"
	}
	confID := c.confID
	guid := c.callGUID
	crv := c.crv
	c.mu.RUnlock()
	_, err := c.rasRoundTrip(&RASMessage{
		Kind:            RASDRQ,
		EndpointID:      epID,
		ConferenceID:    confID,
		CallRefValue:    crv,
		DisengageReason: 1, // normalDrop
		CallIdentifier:  guid,
		HasCallID:       guid != ([16]byte{}),
	})
	return err
}

// ---- Call Control ----

func (c *Client) MakeCall(targetAlias string, withARQ bool) (ClientStatus, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if strings.TrimSpace(targetAlias) == "" {
		targetAlias = cfg.TargetAlias
	}
	crv := uint16((c.crvSeq.Add(1) % 30000) + 1)
	confID := NewGUID()
	callGUID := NewGUID()

	c.mu.Lock()
	c.crv = crv
	c.confID = confID
	c.callGUID = callGUID
	c.cfg.TargetAlias = targetAlias
	c.callState = "calling"
	c.masterSlave = ""
	c.logicalChannel = 0
	c.lastCause = 0
	c.mu.Unlock()

	if withARQ && c.rasConn != nil {
		if _, err := c.RASAdmission(targetAlias); err != nil {
			c.mu.Lock()
			c.callState = "idle"
			c.mu.Unlock()
			c.emitStatus(true)
			return c.Status(), err
		}
	}

	setup := &Q931Message{
		CallRefFlag:      false,
		CallRefValue:     crv,
		MessageType:      Q931MsgSetup,
		SendingComplete:  true,
		BearerCapability: DefaultBearerCapability(cfg.PreferredCodec),
		Display:          cfg.DisplayName,
		CallingParty:     cfg.LocalAlias,
		CalledParty:      targetAlias,
		UUIE: &H323UserInformation{
			BodyKind:       H225BodySetup,
			ProtocolID:     H225ProtocolOID,
			SourceAliases:  []AliasAddr{makeAlias(cfg.LocalAlias)},
			DestAliases:    []AliasAddr{makeAlias(targetAlias)},
			SourceInfo:     EndpointInfo{IsTerminal: true, ProductID: "ProtoSim Client", VersionID: "1.0"},
			ConferenceID:   confID,
			CallIdentifier: callGUID,
			HasCallID:      true,
			CallType:       CallTypePointToPoint,
			ConferenceGoal: 0, // create
		},
	}
	if err := c.sendQ931(setup); err != nil {
		c.mu.Lock()
		c.callState = "idle"
		c.mu.Unlock()
		c.emitStatus(true)
		return c.Status(), err
	}
	c.emitStatus(true)
	return c.Status(), nil
}

func (c *Client) Hangup(cause uint8) (ClientStatus, error) {
	if cause == 0 {
		cause = CauseNormalClearing
	}
	c.mu.Lock()
	crv := c.crv
	guid := c.callGUID
	lcn := c.logicalChannel
	hConn := c.h245Conn
	rs := c.rtpSess
	c.rtpSess = nil
	c.h245Connected = false
	c.logicalChannel = 0
	c.callState = "released"
	c.lastCause = cause
	c.mu.Unlock()

	if rs != nil {
		rs.close()
	}
	if hConn != nil {
		if lcn > 0 {
			_ = c.sendH245(&H245Message{Kind: H245CLC, ForwardLCN: lcn, CLCSource: "user"})
		}
		_ = c.sendH245(&H245Message{Kind: H245EndSession})
		_ = hConn.Close()
		c.mu.Lock()
		if c.h245Conn == hConn {
			c.h245Conn = nil
		}
		c.mu.Unlock()
	}
	if crv > 0 {
		rc := &Q931Message{
			CallRefFlag:  false,
			CallRefValue: crv,
			MessageType:  Q931MsgReleaseComplete,
			HasCause:     true,
			CauseValue:   cause,
			UUIE: &H323UserInformation{
				BodyKind:         H225BodyReleaseComplete,
				ProtocolID:       H225ProtocolOID,
				HasReleaseReason: true,
				ReleaseReason:    RCReasonUndefinedReason,
				CallIdentifier:   guid,
				HasCallID:        guid != ([16]byte{}),
			},
		}
		_ = c.sendQ931(rc)
	}
	c.emitStatus(true)
	return c.Status(), nil
}

func (c *Client) SendRawHex(hexStr string) error {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("HEX 内容不能为空", "HEX payload cannot be empty"))
	}
	c.mu.RLock()
	conn := c.q931Conn
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("Q.931 连接未建立", "Q.931 connection not established"))
	}
	c.q931WrMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err = conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	peer := conn.RemoteAddr().String()
	c.q931WrMu.Unlock()
	if err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	c.totalTx.Add(1)
	var fields []core.FieldDetail
	if m, perr := ParseQ931TPKT(raw); perr == nil {
		fields = describeQ931Fields(len(raw), m)
	} else {
		fields = []core.FieldDetail{{Name: "Raw HEX", Raw: fmt.Sprintf("%d B", len(raw)), Value: core.Tr("自定义 TPKT/Q.931 帧", "Custom TPKT/Q.931 frame")}}
	}
	c.logFrame(core.DirTX, peer, "RAW", fmt.Sprintf(core.Tr("发送原始帧 (%d B)", "Sent raw frame (%d B)"), len(raw)), raw, fields, false)
	return nil
}
