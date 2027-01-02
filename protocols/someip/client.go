package someip

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// DiscoveredOffer represents a service discovered via SOME/IP-SD OfferService.
type DiscoveredOffer struct {
	Key          string `json:"key"`
	ServiceID    uint16 `json:"serviceId"`
	ServiceName  string `json:"serviceName"`
	InstanceID   uint16 `json:"instanceId"`
	MajorVersion byte   `json:"majorVersion"`
	MinorVersion uint32 `json:"minorVersion"`
	TTL          uint32 `json:"ttl"`
	IP           string `json:"ip"`
	Port         uint16 `json:"port"`
	L4Proto      byte   `json:"l4Proto"`
	L4ProtoName  string `json:"l4ProtoName"`
	Peer         string `json:"peer"`
	LastSeen     string `json:"lastSeen"`
	Stopped      bool   `json:"stopped"`
}

// NotificationRecord stores a received SOME/IP NOTIFICATION push (no raw []byte).
type NotificationRecord struct {
	Time        string `json:"time"`
	ServiceID   uint16 `json:"serviceId"`
	ServiceName string `json:"serviceName"`
	EventID     uint16 `json:"eventId"`
	EventName   string `json:"eventName"`
	SessionID   uint16 `json:"sessionId"`
	Peer        string `json:"peer"`
	PayloadHex  string `json:"payloadHex"`
	Decoded     string `json:"decoded"`
}

// RPCResult summarizes the reply to an RPC call (no raw []byte).
type RPCResult struct {
	ServiceID        uint16 `json:"serviceId"`
	MethodID         uint16 `json:"methodId"`
	SessionID        uint16 `json:"sessionId"`
	InterfaceVersion byte   `json:"interfaceVersion"`
	MessageType      byte   `json:"messageType"`
	MessageTypeName  string `json:"messageTypeName"`
	ReturnCode       byte   `json:"returnCode"`
	ReturnCodeName   string `json:"returnCodeName"`
	ReturnCodeDesc   string `json:"returnCodeDesc"`
	PayloadHex       string `json:"payloadHex"`
	Decoded          string `json:"decoded"`
	NoResponse       bool   `json:"noResponse"`
	IsError          bool   `json:"isError"`
	LatencyMs        int64  `json:"latencyMs"`
}

// ClientSubscription tracks client-side SD eventgroup subscription state.
type ClientSubscription struct {
	Key          string `json:"key"`
	ServiceID    uint16 `json:"serviceId"`
	InstanceID   uint16 `json:"instanceId"`
	EventgroupID uint16 `json:"eventgroupId"`
	MajorVersion byte   `json:"majorVersion"`
	TTL          uint32 `json:"ttl"`
	Status       string `json:"status"` // "pending" | "acked" | "nacked" | "stopped"
	UpdatedAt    string `json:"updatedAt"`
}

type reqKey struct {
	serviceID uint16
	methodID  uint16
	clientID  uint16
	sessionID uint16
}

type rpcEvent struct {
	msg *Message
	err error
}

// Client implements a SOME/IP + SOME/IP-SD Service Consumer supporting both
// TCP (with background readLoop, idle disconnect detection, and auto-reconnect)
// and UDP modes.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	state       string
	lastError   string
	peer        string
	tcpConn     net.Conn
	udpConn     *net.UDPConn
	sdConn      *net.UDPConn // UDP SD helper socket in TCP mode
	remoteUDP   *net.UDPAddr
	remoteSD    *net.UDPAddr
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup
	writeMu     sync.Mutex
	sdWriteMu   sync.Mutex

	pendingMu sync.Mutex
	pending   map[reqKey]chan rpcEvent

	sessionSeq atomic.Uint32
	sdSeq      uint16
	sdReboot   bool

	offers        map[string]*DiscoveredOffer
	notifications []NotificationRecord
	subs          map[string]*ClientSubscription
	lastRPC       *RPCResult

	totalTx  atomic.Uint64
	totalRx  atomic.Uint64
	totalErr atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:     host,
		cfg:      DefaultClientConfig(),
		state:    core.ConnStateStopped,
		pending:  make(map[reqKey]chan rpcEvent),
		sdReboot: true,
		offers:   make(map[string]*DiscoveredOffer),
		subs:     make(map[string]*ClientSubscription),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	connected := (c.cfg.Transport == "tcp" && c.tcpConn != nil) || (c.cfg.Transport == "udp" && c.udpConn != nil)
	localAddr := ""
	sdAddr := ""
	if c.tcpConn != nil {
		localAddr = c.tcpConn.LocalAddr().String()
	} else if c.udpConn != nil {
		localAddr = c.udpConn.LocalAddr().String()
	}
	if c.sdConn != nil {
		sdAddr = c.sdConn.LocalAddr().String()
	} else if c.udpConn != nil {
		sdAddr = c.udpConn.LocalAddr().String()
	}
	return map[string]any{
		"state":              c.state,
		"connected":          connected,
		"lastError":          c.lastError,
		"peer":               c.peer,
		"transport":          c.cfg.Transport,
		"localAddr":          localAddr,
		"sdAddr":             sdAddr,
		"totalTx":            c.totalTx.Load(),
		"totalRx":            c.totalRx.Load(),
		"totalErr":           c.totalErr.Load(),
		"offersCount":        len(c.offers),
		"notifCount":         len(c.notifications),
		"subscriptionsCount": len(c.subs),
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("SOME/IP 客户端已在运行", "SOME/IP client is already running"))
	}
	c.cfg = cfg
	c.lastError = ""
	c.sdSeq = 0
	c.sdReboot = true
	c.offers = make(map[string]*DiscoveredOffer)
	c.notifications = nil
	c.subs = make(map[string]*ClientSubscription)
	c.lastRPC = nil
	targetAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	sdTargetAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.effectiveSDPort()))
	c.peer = targetAddr
	c.mu.Unlock()

	if cfg.Transport == "udp" {
		remote, err := net.ResolveUDPAddr("udp4", targetAddr)
		if err != nil {
			return err
		}
		remoteSD, err := net.ResolveUDPAddr("udp4", sdTargetAddr)
		if err != nil {
			return err
		}
		local, err := net.ResolveUDPAddr("udp4", fmt.Sprintf(":%d", cfg.LocalPort))
		if err != nil {
			return err
		}
		uc, err := net.ListenUDP("udp4", local)
		if err != nil {
			c.setState(core.ConnStateDisconnected, err.Error())
			c.logSys("ERROR", fmt.Sprintf(core.Tr("UDP 绑定本地端口失败: %v", "UDP bind local port failed: %v"), err), true)
			return err
		}
		stopCh := make(chan struct{})
		c.mu.Lock()
		c.udpConn = uc
		c.remoteUDP = remote
		c.remoteSD = remoteSD
		c.stopCh = stopCh
		c.running = true
		c.state = core.ConnStateConnected
		c.wg.Add(1)
		c.mu.Unlock()

		c.logSys("CONNECT", fmt.Sprintf(core.Tr("SOME/IP UDP 客户端已就绪 (local=%s -> %s)", "SOME/IP UDP client ready (local=%s -> %s)"), uc.LocalAddr().String(), targetAddr), false)
		go c.udpReadLoop(uc, stopCh, false)
		c.emitSnapshot()
		return nil
	}

	// TCP mode: dial synchronously first
	conn, err := net.DialTimeout("tcp", targetAddr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
	if err != nil {
		c.setState(core.ConnStateDisconnected, err.Error())
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 SOME/IP TCP 服务端 %s 失败: %v", "Failed to connect SOME/IP TCP server %s: %v"), targetAddr, err), true)
		return err
	}

	var sdConn *net.UDPConn
	var remoteSD *net.UDPAddr
	if cfg.SDEnabled {
		if rsd, rerr := net.ResolveUDPAddr("udp4", sdTargetAddr); rerr == nil {
			remoteSD = rsd
			if laddr, lerr := net.ResolveUDPAddr("udp4", fmt.Sprintf(":%d", cfg.LocalPort)); lerr == nil {
				if sc, serr := net.ListenUDP("udp4", laddr); serr == nil {
					sdConn = sc
				}
			}
		}
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	c.mu.Lock()
	c.tcpConn = conn
	c.sdConn = sdConn
	c.remoteSD = remoteSD
	c.peer = conn.RemoteAddr().String()
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	nGo := 2 // tcpReadLoop + reconnectLoop
	if sdConn != nil {
		nGo++
	}
	c.wg.Add(nGo)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 SOME/IP TCP 服务端: %s", "Connected to SOME/IP TCP server: %s"), c.peer), false)
	go c.tcpReadLoop(conn, c.peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	if sdConn != nil {
		go c.udpReadLoop(sdConn, stopCh, true)
	}
	c.emitSnapshot()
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
	tcpConn := c.tcpConn
	udpConn := c.udpConn
	sdConn := c.sdConn
	c.stopCh = nil
	c.tcpConn = nil
	c.udpConn = nil
	c.sdConn = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failAllPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if tcpConn != nil {
		_ = tcpConn.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	if sdConn != nil {
		_ = sdConn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("SOME/IP 客户端已停止", "SOME/IP client stopped"), false)
	c.emitSnapshot()
	return nil
}

// Reconnect drops the active TCP connection and triggers an immediate retry.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	if c.cfg.Transport != "tcp" {
		c.mu.Unlock()
		return errors.New(core.Tr("仅 TCP 模式支持手动重连", "Manual reconnect is only supported in TCP mode"))
	}
	conn := c.tcpConn
	c.tcpConn = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
		c.failAllPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	}
	c.emitSnapshot()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) tcpReadLoop(conn net.Conn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		msg, raw, err := ReadTCPMessage(conn, MaxLengthField)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		c.handleIncomingMessage(msg, raw, peer)
	}
}

func (c *Client) udpReadLoop(conn *net.UDPConn, stopCh <-chan struct{}, isSDOnly bool) {
	defer c.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			continue
		}
		dgram := append([]byte(nil), buf[:n]...)
		frames, err := SplitDatagramMessages(dgram)
		if err != nil {
			c.totalErr.Add(1)
			c.logFrame(core.DirRX, raddr.String(), nil, "BAD", err.Error(), dgram, true)
			continue
		}
		for _, raw := range frames {
			msg, merr := DecodeMessage(raw)
			if merr != nil {
				c.totalErr.Add(1)
				c.logFrame(core.DirRX, raddr.String(), nil, "BAD", merr.Error(), raw, true)
				continue
			}
			if isSDOnly && !IsSDHeader(msg.Header) && (msg.Header.MessageType&MsgTypeNoFlagsMask) != MsgTypeNotification {
				continue
			}
			c.handleIncomingMessage(msg, raw, raddr.String())
		}
	}
}

func (c *Client) handleIncomingMessage(msg *Message, raw []byte, peer string) {
	c.totalRx.Add(1)
	sid := msg.Header.SessionID
	isErr := (msg.Header.MessageType&MsgTypeNoFlagsMask) == MsgTypeError || msg.Header.ReturnCode != RetOK
	if isErr {
		c.totalErr.Add(1)
	}
	c.logFrame(core.DirRX, peer, &sid, fcLabelForMsg(msg), FormatMessageSummary(msg), raw, isErr)

	if IsSDHeader(msg.Header) {
		c.handleSDReply(msg, peer)
		c.emitSnapshot()
		return
	}

	baseType := msg.Header.MessageType & MsgTypeNoFlagsMask
	if baseType == MsgTypeNotification {
		c.recordNotification(msg, peer)
		c.emitSnapshot()
		return
	}

	// Match RPC RESPONSE / ERROR
	key := reqKey{
		serviceID: msg.Header.ServiceID,
		methodID:  msg.Header.MethodID,
		clientID:  msg.Header.ClientID,
		sessionID: msg.Header.SessionID,
	}
	c.pendingMu.Lock()
	ch, ok := c.pending[key]
	if ok {
		delete(c.pending, key)
	}
	c.pendingMu.Unlock()
	if ok {
		ch <- rpcEvent{msg: msg}
	}
}

func (c *Client) handleSDReply(msg *Message, peer string) {
	sd, err := DecodeSDMessage(msg)
	if err != nil {
		return
	}
	now := time.Now().Format("15:04:05")
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range sd.Entries {
		switch e.Type {
		case SDEntryOfferService:
			ip := ""
			port := uint16(0)
			proto := L4ProtoUDP
			if e.NumFirstOpt > 0 {
				idx := int(e.IndexFirstOpt)
				end := idx + int(e.NumFirstOpt)
				if end > len(sd.Options) {
					end = len(sd.Options)
				}
				for i := idx; i < end; i++ {
					opt := sd.Options[i]
					if opt.Type == SDOptionIPv4Endpoint || opt.Type == SDOptionIPv6Endpoint {
						ip = opt.IP
						port = opt.Port
						proto = opt.L4Proto
						if proto == L4ProtoTCP {
							break // prefer TCP if both advertised
						}
					}
				}
			}
			key := fmt.Sprintf("%04X|%04X|%s:%d", e.ServiceID, e.InstanceID, ip, port)
			c.offers[key] = &DiscoveredOffer{
				Key:          key,
				ServiceID:    e.ServiceID,
				ServiceName:  LookupServiceName(e.ServiceID),
				InstanceID:   e.InstanceID,
				MajorVersion: e.MajorVersion,
				MinorVersion: e.MinorVersion,
				TTL:          e.TTL,
				IP:           ip,
				Port:         port,
				L4Proto:      proto,
				L4ProtoName:  L4ProtoName(proto),
				Peer:         peer,
				LastSeen:     now,
				Stopped:      e.TTL == 0,
			}

		case SDEntrySubscribeAck:
			key := fmt.Sprintf("%04X|%04X|%04X", e.ServiceID, e.InstanceID, e.EventgroupID)
			st := "acked"
			if e.TTL == 0 {
				st = "nacked"
			}
			if sub, ok := c.subs[key]; ok {
				sub.Status = st
				sub.TTL = e.TTL
				sub.UpdatedAt = now
			} else {
				// Also try matching wildcard instance
				for _, s := range c.subs {
					if s.ServiceID == e.ServiceID && s.EventgroupID == e.EventgroupID {
						s.Status = st
						s.TTL = e.TTL
						s.UpdatedAt = now
					}
				}
			}
		}
	}
}

func (c *Client) recordNotification(msg *Message, peer string) {
	rec := NotificationRecord{
		Time:        time.Now().Format("15:04:05.000"),
		ServiceID:   msg.Header.ServiceID,
		ServiceName: LookupServiceName(msg.Header.ServiceID),
		EventID:     msg.Header.MethodID,
		EventName:   LookupMethodOrEventName(msg.Header.ServiceID, msg.Header.MethodID),
		SessionID:   msg.Header.SessionID,
		Peer:        peer,
		PayloadHex:  strings.ToUpper(hex.EncodeToString(msg.Payload)),
		Decoded:     DecodeDemoPayloadPreview(msg.Header.ServiceID, msg.Header.MethodID, msg.Header.MessageType, msg.Payload),
	}
	c.mu.Lock()
	c.notifications = append([]NotificationRecord{rec}, c.notifications...)
	if len(c.notifications) > 200 {
		c.notifications = c.notifications[:200]
	}
	c.mu.Unlock()
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.tcpConn != conn || c.tcpConn == nil {
		c.mu.Unlock()
		return
	}
	old := c.tcpConn
	peer := c.peer
	c.tcpConn = nil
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
	c.failAllPending(err)
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TCP 连接已断开 (%s): %v", "TCP connection lost (%s): %v"), peer, err), !autoRec)
	c.emitSnapshot()
	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) reconnectLoop(stopCh <-chan struct{}, rch <-chan bool) {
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
			connected = c.tcpConn != nil
			autoRec := c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec && !manual {
				c.setState(core.ConnStateDisconnected, c.lastError)
				break
			}
			manual = false

			targetAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			conn, err := net.DialTimeout("tcp", targetAddr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if autoRec {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重连 %s 失败: %v", "Reconnect to %s failed: %v"), targetAddr, err), true)
				c.emitSnapshot()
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

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已重新连接 SOME/IP 服务端: %s", "Reconnected to SOME/IP server: %s"), peer), false)
			c.emitSnapshot()
			break
		}
	}
}

func (c *Client) nextSessionID() uint16 {
	v := c.sessionSeq.Add(1)
	sid := uint16(v & 0xFFFF)
	if sid == 0 {
		sid = uint16(c.sessionSeq.Add(1) & 0xFFFF)
		if sid == 0 {
			sid = 1
		}
	}
	return sid
}

func (c *Client) nextSDSession() (uint16, byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sdSeq++
	if c.sdSeq == 0 {
		c.sdSeq = 1
		c.sdReboot = false
	}
	var flags byte = SDFlagUnicast
	if c.sdReboot {
		flags |= SDFlagReboot
	}
	return c.sdSeq, flags
}

func (c *Client) localEndpointForSD(preferTCP bool) (string, byte, uint16) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if preferTCP && c.tcpConn != nil {
		if ta, ok := c.tcpConn.LocalAddr().(*net.TCPAddr); ok {
			ip := ta.IP.String()
			if ip == "" || ip == "0.0.0.0" || ip == "::" {
				ip = "127.0.0.1"
			}
			return ip, L4ProtoTCP, uint16(ta.Port)
		}
	}
	if c.udpConn != nil {
		if ua, ok := c.udpConn.LocalAddr().(*net.UDPAddr); ok {
			ip := ua.IP.String()
			if ip == "" || ip == "0.0.0.0" || ip == "::" || ip == "[::]" {
				ip = "127.0.0.1"
			}
			return ip, L4ProtoUDP, uint16(ua.Port)
		}
	}
	if c.sdConn != nil {
		if ua, ok := c.sdConn.LocalAddr().(*net.UDPAddr); ok {
			ip := ua.IP.String()
			if ip == "" || ip == "0.0.0.0" || ip == "::" || ip == "[::]" {
				ip = "127.0.0.1"
			}
			return ip, L4ProtoUDP, uint16(ua.Port)
		}
	}
	return "127.0.0.1", L4ProtoUDP, 0
}

func (c *Client) writeSD(raw []byte, sid uint16, summary string) error {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	sdConn := c.sdConn
	udpConn := c.udpConn
	remoteSD := c.remoteSD
	tcpConn := c.tcpConn
	peer := c.peer
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	targetSD := remoteSD
	if cfg.SDMulticastEnabled && cfg.Host != "127.0.0.1" {
		if ma, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.SDMulticastGroup, strconv.Itoa(cfg.effectiveSDPort()))); err == nil {
			targetSD = ma
		}
	}
	// Prefer UDP socket for SD per AUTOSAR; fall back to TCP if SD UDP unavailable.
	var u *net.UDPConn
	if cfg.Transport == "udp" {
		u = udpConn
	} else if sdConn != nil {
		u = sdConn
	}
	if u != nil && targetSD != nil {
		c.sdWriteMu.Lock()
		_, err := u.WriteToUDP(raw, targetSD)
		c.sdWriteMu.Unlock()
		if err != nil {
			c.totalErr.Add(1)
			return err
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, targetSD.String(), &sid, "SD", summary, raw, false)
		return nil
	}
	if tcpConn != nil {
		c.writeMu.Lock()
		_ = tcpConn.SetWriteDeadline(time.Now().Add(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond))
		_, err := tcpConn.Write(raw)
		_ = tcpConn.SetWriteDeadline(time.Time{})
		c.writeMu.Unlock()
		if err != nil {
			c.totalErr.Add(1)
			c.markDisconnected(tcpConn, err)
			return err
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, peer, &sid, "SD", summary, raw, false)
		return nil
	}
	return errors.New(core.Tr("无可用 SD 传输通道", "No available SD transport socket"))
}

// FindService sends a SOME/IP-SD FindService entry.
func (c *Client) FindService(serviceID, instanceID uint16, majorVer byte, minorVer uint32) error {
	sid, flags := c.nextSDSession()
	ent := SDEntry{
		Type:         SDEntryFindService,
		ServiceID:    serviceID,
		InstanceID:   instanceID,
		MajorVersion: majorVer,
		TTL:          3,
		MinorVersion: minorVer,
	}
	raw, err := EncodeSDMessage(sid, SDMessage{Flags: flags, Entries: []SDEntry{ent}})
	if err != nil {
		return err
	}
	msg, _ := DecodeMessage(raw)
	return c.writeSD(raw, sid, FormatMessageSummary(msg))
}

// SubscribeEventgroup sends a SOME/IP-SD SubscribeEventgroup (or StopSubscribe when ttl==0).
func (c *Client) SubscribeEventgroup(serviceID, instanceID, eventgroupID uint16, majorVer byte, ttl uint32, useTCP bool) error {
	sid, flags := c.nextSDSession()
	var opts []SDOption
	ent := SDEntry{
		Type:         SDEntrySubscribeEventgroup,
		ServiceID:    serviceID,
		InstanceID:   instanceID,
		MajorVersion: majorVer,
		TTL:          ttl,
		EventgroupID: eventgroupID,
	}
	if ttl > 0 {
		ip, proto, port := c.localEndpointForSD(useTCP)
		opts = []SDOption{NewIPv4EndpointOption(ip, proto, port)}
		ent.IndexFirstOpt = 0
		ent.NumFirstOpt = 1
	}
	raw, err := EncodeSDMessage(sid, SDMessage{Flags: flags, Entries: []SDEntry{ent}, Options: opts})
	if err != nil {
		return err
	}
	msg, _ := DecodeMessage(raw)
	if err := c.writeSD(raw, sid, FormatMessageSummary(msg)); err != nil {
		return err
	}
	key := fmt.Sprintf("%04X|%04X|%04X", serviceID, instanceID, eventgroupID)
	c.mu.Lock()
	if ttl == 0 {
		delete(c.subs, key)
	} else {
		c.subs[key] = &ClientSubscription{
			Key:          key,
			ServiceID:    serviceID,
			InstanceID:   instanceID,
			EventgroupID: eventgroupID,
			MajorVersion: majorVer,
			TTL:          ttl,
			Status:       "pending",
			UpdatedAt:    time.Now().Format("15:04:05"),
		}
	}
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

// SendRequest sends an RPC REQUEST (0x00) or REQUEST_NO_RETURN (0x01).
func (c *Client) SendRequest(serviceID, methodID uint16, ifaceVer, msgType byte, payload []byte) (*RPCResult, error) {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	tcpConn := c.tcpConn
	udpConn := c.udpConn
	remoteUDP := c.remoteUDP
	peer := c.peer
	c.mu.RUnlock()
	if !running {
		return nil, errors.New(core.Tr("客户端未启动", "Client not started"))
	}

	sid := c.nextSessionID()
	msg := Message{
		Header: Header{
			ServiceID:        serviceID,
			MethodID:         methodID,
			ClientID:         cfg.ClientID,
			SessionID:        sid,
			ProtocolVersion:  SOMEIPProtoVer,
			InterfaceVersion: ifaceVer,
			MessageType:      msgType,
			ReturnCode:       RetOK,
		},
		Payload: payload,
	}
	raw := EncodeMessage(msg)
	sum := FormatMessageSummary(&msg)
	fc := fcLabelForMsg(&msg)
	expectResp := (msgType & MsgTypeNoFlagsMask) == MsgTypeRequest
	key := reqKey{serviceID: serviceID, methodID: methodID, clientID: cfg.ClientID, sessionID: sid}

	var ch chan rpcEvent
	if expectResp {
		ch = make(chan rpcEvent, 1)
		c.pendingMu.Lock()
		c.pending[key] = ch
		c.pendingMu.Unlock()
		defer func() {
			c.pendingMu.Lock()
			delete(c.pending, key)
			c.pendingMu.Unlock()
		}()
	}

	start := time.Now()
	if cfg.Transport == "tcp" {
		if tcpConn == nil {
			return nil, errors.New(core.Tr("TCP 连接已断开", "TCP connection is disconnected"))
		}
		c.writeMu.Lock()
		_ = tcpConn.SetWriteDeadline(time.Now().Add(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond))
		_, err := tcpConn.Write(raw)
		_ = tcpConn.SetWriteDeadline(time.Time{})
		c.writeMu.Unlock()
		if err != nil {
			c.totalErr.Add(1)
			c.markDisconnected(tcpConn, err)
			return nil, err
		}
	} else {
		if udpConn == nil || remoteUDP == nil {
			return nil, errors.New(core.Tr("UDP 套接字未就绪", "UDP socket not ready"))
		}
		if _, err := udpConn.WriteToUDP(raw, remoteUDP); err != nil {
			c.totalErr.Add(1)
			return nil, err
		}
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, &sid, fc, sum, raw, false)

	if !expectResp {
		res := &RPCResult{
			ServiceID:        serviceID,
			MethodID:         methodID,
			SessionID:        sid,
			InterfaceVersion: ifaceVer,
			MessageType:      msgType,
			MessageTypeName:  MessageTypeName(msgType),
			ReturnCode:       RetOK,
			ReturnCodeName:   ReturnCodeName(RetOK),
			ReturnCodeDesc:   ReturnCodeDesc(RetOK),
			NoResponse:       true,
			LatencyMs:        time.Since(start).Milliseconds(),
		}
		c.mu.Lock()
		c.lastRPC = res
		c.mu.Unlock()
		c.emitSnapshot()
		return res, nil
	}

	timer := time.NewTimer(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case ev := <-ch:
		if ev.err != nil {
			return nil, ev.err
		}
		rm := ev.msg
		res := &RPCResult{
			ServiceID:        rm.Header.ServiceID,
			MethodID:         rm.Header.MethodID,
			SessionID:        rm.Header.SessionID,
			InterfaceVersion: rm.Header.InterfaceVersion,
			MessageType:      rm.Header.MessageType,
			MessageTypeName:  MessageTypeName(rm.Header.MessageType),
			ReturnCode:       rm.Header.ReturnCode,
			ReturnCodeName:   ReturnCodeName(rm.Header.ReturnCode),
			ReturnCodeDesc:   ReturnCodeDesc(rm.Header.ReturnCode),
			PayloadHex:       strings.ToUpper(hex.EncodeToString(rm.Payload)),
			Decoded:          DecodeDemoPayloadPreview(rm.Header.ServiceID, rm.Header.MethodID, rm.Header.MessageType, rm.Payload),
			IsError:          (rm.Header.MessageType&MsgTypeNoFlagsMask) == MsgTypeError || rm.Header.ReturnCode != RetOK,
			LatencyMs:        time.Since(start).Milliseconds(),
		}
		c.mu.Lock()
		c.lastRPC = res
		c.mu.Unlock()
		c.emitSnapshot()
		return res, nil
	case <-timer.C:
		return nil, fmt.Errorf(core.Tr("等待 SOME/IP 应答超时 (%d ms)", "Timed out waiting for SOME/IP response (%d ms)"), cfg.RequestTimeoutMs)
	}
}

// SendRawHex transmits an arbitrary raw SOME/IP frame encoded in hexadecimal.
func (c *Client) SendRawHex(hexStr string) error {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("原始报文为空", "Raw frame is empty"))
	}
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	tcpConn := c.tcpConn
	udpConn := c.udpConn
	remoteUDP := c.remoteUDP
	peer := c.peer
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	if cfg.Transport == "tcp" {
		if tcpConn == nil {
			return errors.New(core.Tr("TCP 连接已断开", "TCP connection is disconnected"))
		}
		c.writeMu.Lock()
		_ = tcpConn.SetWriteDeadline(time.Now().Add(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond))
		_, err = tcpConn.Write(raw)
		_ = tcpConn.SetWriteDeadline(time.Time{})
		c.writeMu.Unlock()
		if err != nil {
			c.totalErr.Add(1)
			c.markDisconnected(tcpConn, err)
			return err
		}
	} else {
		if udpConn == nil || remoteUDP == nil {
			return errors.New(core.Tr("UDP 套接字未就绪", "UDP socket not ready"))
		}
		if _, err = udpConn.WriteToUDP(raw, remoteUDP); err != nil {
			c.totalErr.Add(1)
			return err
		}
	}
	c.totalTx.Add(1)
	var sid *uint16
	if len(raw) >= 12 {
		if h, herr := DecodeHeader(raw); herr == nil {
			s := h.SessionID
			sid = &s
		}
	}
	c.logFrame(core.DirTX, peer, sid, "RAW", fmt.Sprintf(core.Tr("自定义原始帧 (%d B)", "Custom raw frame (%d B)"), len(raw)), raw, false)
	return nil
}

func (c *Client) ClearNotifications() {
	c.mu.Lock()
	c.notifications = nil
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) ClearOffers() {
	c.mu.Lock()
	c.offers = make(map[string]*DiscoveredOffer)
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) failAllPending(err error) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	for k, ch := range c.pending {
		ch <- rpcEvent{err: err}
		delete(c.pending, k)
	}
}

func (c *Client) setState(state, lastErr string) {
	c.mu.Lock()
	c.state = state
	c.lastError = lastErr
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	offers := make([]DiscoveredOffer, 0, len(c.offers))
	for _, o := range c.offers {
		offers = append(offers, *o)
	}
	sort.Slice(offers, func(i, j int) bool { return offers[i].Key < offers[j].Key })
	subs := make([]ClientSubscription, 0, len(c.subs))
	for _, s := range c.subs {
		subs = append(subs, *s)
	}
	sort.Slice(subs, func(i, j int) bool { return subs[i].Key < subs[j].Key })
	notifs := append([]NotificationRecord(nil), c.notifications...)
	var lastRPC *RPCResult
	if c.lastRPC != nil {
		cp := *c.lastRPC
		lastRPC = &cp
	}
	cfg := c.cfg
	running := c.running
	c.mu.RUnlock()

	return map[string]any{
		"running":       running,
		"config":        cfg,
		"status":        c.Status(),
		"offers":        offers,
		"subscriptions": subs,
		"notifications": notifs,
		"lastRpc":       lastRPC,
		"services":      DefaultDemoServices(),
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("someip:client", c.SnapshotMap())
	}
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.mu.RLock()
	peer := c.peer
	c.mu.RUnlock()
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer string, sid *uint16, fc, summary string, raw []byte, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		TxID:      sid,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields:    DescribeSOMEIPFields(raw),
		IsError:   isErr,
	})
}
