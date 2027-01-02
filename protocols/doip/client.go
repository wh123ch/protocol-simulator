package doip

import (
	"crypto/tls"
	"encoding/binary"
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

// ClientStatus exposes JSON-safe connection & diagnostic state.
type ClientStatus struct {
	State         string `json:"state"` // stopped | connected | reconnecting | disconnected
	LastError     string `json:"lastError"`
	Connected     bool   `json:"connected"`
	Activated     bool   `json:"activated"`
	Peer          string `json:"peer"`
	UseTLS        bool   `json:"useTls"`
	ProtoVer      uint8  `json:"protoVer"`
	TesterAddr    string `json:"testerAddr"`
	TargetAddr    string `json:"targetAddr"`
	GatewayAddr   string `json:"gatewayAddr"`
	ActiveSession uint8  `json:"activeSession"`
	SecLevel      uint8  `json:"secLevel"`
	LastAckCode   string `json:"lastAckCode"`
	TxFrames      uint64 `json:"txFrames"`
	RxFrames      uint64 `json:"rxFrames"`
	Errors        uint64 `json:"errors"`
}

// DiscoveryItem represents one UDP Vehicle Announcement response (0x0004).
type DiscoveryItem struct {
	Peer          string `json:"peer"`
	VIN           string `json:"vin"`
	LogicalAddr   string `json:"logicalAddr"`
	EID           string `json:"eid"`
	GID           string `json:"gid"`
	FurtherAction uint8  `json:"furtherAction"`
	SyncStatus    uint8  `json:"syncStatus"`
}

// DiagResult represents the outcome of a UDS diagnostic request.
type DiagResult struct {
	TargetAddr string `json:"targetAddr"`
	AckCode    string `json:"ackCode"`
	Suppressed bool   `json:"suppressed"`
	Positive   bool   `json:"positive"`
	PendingCnt int    `json:"pendingCnt"`
	SIDHex     string `json:"sidHex"`
	NRCHex     string `json:"nrcHex"`
	NRCDesc    string `json:"nrcDesc"`
	RawUDSHex  string `json:"rawUdsHex"`
	Decoded    string `json:"decoded"`
}

// PollTask defines a periodic UDS DID read or TesterPresent task.
type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Kind       string `json:"kind"` // "did" | "tester_present"
	TargetAddr string `json:"targetAddr"`
	DID        string `json:"did"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

// Client implements an ISO 13400-2 / ISO 14229-1 DoIP/UDS Diagnostic Tester.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	peer        string
	state       string
	lastError   string
	activated   bool
	gatewayAddr string
	activeSess  uint8
	secLevel    uint8
	lastAck     string
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup

	writeMu sync.Mutex
	opMu    sync.Mutex

	waitMu    sync.Mutex
	raWait    chan DoIPFrame
	diagAckCh chan DoIPFrame
	diagResCh chan DoIPFrame
	nackCh    chan DoIPFrame

	pollsMu sync.RWMutex
	polls   []PollTask

	txFrames atomic.Uint64
	rxFrames atomic.Uint64
	errCount atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		cfg:        DefaultClientConfig(),
		state:      core.ConnStateStopped,
		activeSess: SessionDefault,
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
		State:         c.state,
		LastError:     c.lastError,
		Connected:     c.conn != nil,
		Activated:     c.activated,
		Peer:          c.peer,
		UseTLS:        c.cfg.UseTLS,
		ProtoVer:      c.cfg.ProtoVer,
		TesterAddr:    c.cfg.TesterAddr,
		TargetAddr:    c.cfg.TargetAddr,
		GatewayAddr:   c.gatewayAddr,
		ActiveSession: c.activeSess,
		SecLevel:      c.secLevel,
		LastAckCode:   c.lastAck,
		TxFrames:      c.txFrames.Load(),
		RxFrames:      c.rxFrames.Load(),
		Errors:        c.errCount.Load(),
	}
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("doip:client_status", c.Status())
	}
}

func (c *Client) logSys(peer, fc, summary string, isErr bool) {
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

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: dir,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			RawHex:    RedactDoIPRawHex(raw),
			Fields:    DescribeDoIPFields(raw),
			IsError:   isErr,
		})
	}
}

func (c *Client) ListPolls() []PollTask {
	c.pollsMu.RLock()
	defer c.pollsMu.RUnlock()
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	return out
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	cleaned := make([]PollTask, 0, len(tasks))
	for i, t := range tasks {
		if t.ID == "" {
			t.ID = fmt.Sprintf("dp-%d", i+1)
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 1000
		}
		if t.Kind == "" {
			t.Kind = "did"
		}
		cleaned = append(cleaned, t)
	}
	c.pollsMu.Lock()
	c.polls = cleaned
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("DoIP 客户端已在运行中", "DoIP client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.activated = false
	c.lastError = ""
	c.activeSess = SessionDefault
	c.secLevel = 0
	c.stopCh = make(chan struct{})
	c.reconnectCh = make(chan bool, 1)
	stopCh := c.stopCh
	rch := c.reconnectCh
	c.mu.Unlock()

	if cfg.Transport == "udp" {
		c.mu.Lock()
		c.state = core.ConnStateConnected
		c.peer = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		c.mu.Unlock()
		c.logSys(c.peer, "CONNECT", core.Tr("DoIP UDP 发现客户端已就绪", "DoIP UDP discovery client ready"), false)
		c.emitStatus()
		return nil
	}

	if err := c.dialAndStartLoop(); err != nil {
		c.mu.Lock()
		c.running = false
		c.state = core.ConnStateStopped
		c.lastError = err.Error()
		close(stopCh)
		c.stopCh = nil
		c.mu.Unlock()
		c.logSys(net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), "ERROR", err.Error(), true)
		c.emitStatus()
		return err
	}

	c.mu.Lock()
	c.wg.Add(2)
	c.mu.Unlock()
	go c.reconnectLoop(stopCh, rch)
	go c.pollLoop(stopCh)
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
	c.stopCh = nil
	conn := c.conn
	peer := c.peer
	c.conn = nil
	c.activated = false
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wakeAllWaiters()
	c.wg.Wait()
	c.logSys(peer, "STOP", core.Tr("DoIP/UDS 客户端已停止", "DoIP/UDS client stopped"), false)
	c.emitStatus()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.cfg.Transport == "udp" || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("TCP 客户端未启动", "TCP client is not started"))
	}
	conn := c.conn
	c.conn = nil
	c.activated = false
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.wakeAllWaiters()
	c.emitStatus()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) wakeAllWaiters() {
	c.waitMu.Lock()
	if c.raWait != nil {
		close(c.raWait)
		c.raWait = nil
	}
	if c.diagAckCh != nil {
		close(c.diagAckCh)
		c.diagAckCh = nil
	}
	if c.diagResCh != nil {
		close(c.diagResCh)
		c.diagResCh = nil
	}
	if c.nackCh != nil {
		close(c.nackCh)
		c.nackCh = nil
	}
	c.waitMu.Unlock()
}

func (c *Client) dialAndStartLoop() error {
	c.mu.RLock()
	cfg := c.cfg
	stopCh := c.stopCh
	c.mu.RUnlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialer := &net.Dialer{Timeout: time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond}
	var conn net.Conn
	var err error
	if cfg.UseTLS {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			InsecureSkipVerify: cfg.InsecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		c.errCount.Add(1)
		return fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}

	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		_ = conn.Close()
		return errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
	c.conn = conn
	c.peer = addr
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.activated = false
	c.wg.Add(1)
	c.mu.Unlock()

	c.logSys(addr, "CONNECT", fmt.Sprintf(core.Tr("已连接 DoIP 服务端 %s", "Connected to DoIP server %s"), addr), false)
	c.emitStatus()
	go c.readLoop(conn, addr, stopCh)

	if cfg.AutoActivate {
		if err := c.RoutingActivation(cfg.ActivationType); err != nil {
			_ = conn.Close()
			return err
		}
	}
	return nil
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	var discErr error
	for {
		frame, err := ReadDoIPFrame(conn, MaxDoIPPayloadLen, false)
		if err != nil {
			discErr = err
			break
		}
		c.rxFrames.Add(1)
		pt := frame.PayloadType
		isErr := pt == PayloadGenericNACK || pt == PayloadDiagMsgNegACK ||
			(pt == PayloadDiagMsg && len(frame.Payload) >= 5 && frame.Payload[4] == SIDNegResponse && (len(frame.Payload) < 7 || frame.Payload[6] != NRCResponsePending))

		c.logFrame(core.DirRX, peer, PayloadTypeShort(pt), fmt.Sprintf("%s (%d B)", PayloadTypeName(pt), len(frame.Payload)), frame.Raw, isErr)

		switch pt {
		case PayloadAliveCheckReq:
			// ISO 13400-2: automatically reply with Alive Check Response (0x0008)
			c.mu.RLock()
			ver := c.cfg.ProtoVer
			sa := parseUint16Hex(c.cfg.TesterAddr, 0x0E80)
			c.mu.RUnlock()
			resp := BuildAliveCheckRes(ver, sa)
			_ = c.writeRaw(conn, peer, "ALIVE_RES", fmt.Sprintf("SA=0x%04X", sa), resp)

		case PayloadRoutingActRes:
			c.waitMu.Lock()
			ch := c.raWait
			c.waitMu.Unlock()
			if ch != nil {
				select {
				case ch <- frame:
				default:
				}
			}

		case PayloadDiagMsgPosACK, PayloadDiagMsgNegACK:
			c.waitMu.Lock()
			ch := c.diagAckCh
			c.waitMu.Unlock()
			if ch != nil {
				select {
				case ch <- frame:
				default:
				}
			}

		case PayloadDiagMsg:
			c.waitMu.Lock()
			ch := c.diagResCh
			c.waitMu.Unlock()
			if ch != nil {
				select {
				case ch <- frame:
				default:
				}
			}

		case PayloadGenericNACK:
			c.waitMu.Lock()
			ch := c.nackCh
			c.waitMu.Unlock()
			if ch != nil {
				select {
				case ch <- frame:
				default:
				}
			}
		}
	}

	_ = conn.Close()
	c.mu.Lock()
	if c.conn != conn {
		c.mu.Unlock()
		return
	}
	c.conn = nil
	c.activated = false
	running := c.running
	autoRec := c.cfg.AutoReconnect
	if running {
		msg := fmt.Sprintf(core.Tr("与 DoIP 服务端 %s 的连接已断开", "Disconnected from DoIP server %s"), peer)
		if discErr != nil {
			msg = fmt.Sprintf(core.Tr("与 DoIP 服务端 %s 的连接已断开: %v", "Disconnected from DoIP server %s: %v"), peer, discErr)
		}
		c.lastError = msg
		if autoRec {
			c.state = core.ConnStateReconnecting
		} else {
			c.state = core.ConnStateDisconnected
		}
		c.logSys(peer, "DISC", msg, true)
	}
	rch := c.reconnectCh
	c.mu.Unlock()
	c.wakeAllWaiters()
	c.emitStatus()
	if running && autoRec {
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
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			autoRec := c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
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
			connected = c.conn != nil
			autoRec = c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.emitStatus()
				break
			}
			manual = false

			if err := c.dialAndStartLoop(); err != nil {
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
				c.logSys(c.peer, "RECONN", fmt.Sprintf(core.Tr("DoIP 重连失败: %v", "DoIP reconnect failed: %v"), err), true)
				c.emitStatus()
				if !autoRec {
					break
				}
				continue
			}
			c.logSys(c.peer, "RECONN", core.Tr("DoIP 重新连接成功", "DoIP reconnected successfully"), false)
			break
		}
	}
}

func (c *Client) writeRaw(conn net.Conn, peer, fc, summary string, wire []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(wire)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.errCount.Add(1)
		return err
	}
	c.txFrames.Add(1)
	c.logFrame(core.DirTX, peer, fc, summary, wire, false)
	return nil
}

// UDP Discovery (works without active TCP session)

func (c *Client) UDPDiscover(mode, host string, port int, timeoutMs int) ([]DiscoveryItem, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if host == "" {
		host = cfg.Host
	}
	if port <= 0 {
		port = cfg.Port
	}
	if timeoutMs <= 0 {
		timeoutMs = 1000
	}
	ver := uint8(ProtoVerDefault) // ISO 13400-2 default for VID requests
	var wire []byte
	var fc string
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "eid":
		b, err := ParseHexExact(host, 6)
		_ = err
		// Callers pass eidHex through UDPDiscoverWithFilter
		wire = BuildVehicleIDReq(ver)
		fc = "VID_REQ"
		_ = b
	default:
		wire = BuildVehicleIDReq(ver)
		fc = "VID_REQ"
	}
	return c.sendUDPDiscovery(host, port, fc, wire, timeoutMs)
}

func (c *Client) UDPDiscoverWithFilter(mode, filter, host string, port, timeoutMs int) ([]DiscoveryItem, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if host == "" {
		host = cfg.Host
	}
	if port <= 0 {
		port = cfg.Port
	}
	if timeoutMs <= 0 {
		timeoutMs = 1000
	}
	ver := uint8(ProtoVerDefault)
	var wire []byte
	var fc string
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "eid":
		b, err := ParseHexExact(filter, 6)
		if err != nil {
			return nil, err
		}
		var eid [6]byte
		copy(eid[:], b)
		wire = BuildVehicleIDReqEID(ver, eid)
		fc = "VID_EID"
	case "vin":
		wire = BuildVehicleIDReqVIN(ver, filter)
		fc = "VID_VIN"
	default:
		wire = BuildVehicleIDReq(ver)
		fc = "VID_REQ"
	}
	return c.sendUDPDiscovery(host, port, fc, wire, timeoutMs)
}

func (c *Client) sendUDPDiscovery(host string, port int, fc string, wire []byte, timeoutMs int) ([]DiscoveryItem, error) {
	targetAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer pc.Close()

	peer := "udp:" + targetAddr.String()
	if _, err := pc.WriteToUDP(wire, targetAddr); err != nil {
		return nil, err
	}
	c.txFrames.Add(1)
	c.logFrame(core.DirTX, peer, fc, fmt.Sprintf("UDP %s -> %s", fc, targetAddr.String()), wire, false)

	_ = pc.SetReadDeadline(time.Now().Add(time.Duration(timeoutMs) * time.Millisecond))
	buf := make([]byte, 2048)
	var results []DiscoveryItem
	for {
		n, remote, err := pc.ReadFromUDP(buf)
		if err != nil {
			break
		}
		raw := append([]byte(nil), buf[:n]...)
		c.rxFrames.Add(1)
		frame, derr := DecodeDoIPDatagram(raw, MaxDoIPPayloadLen)
		if derr != nil {
			c.errCount.Add(1)
			c.logFrame(core.DirRX, "udp:"+remote.String(), "ERR", derr.Error(), raw, true)
			continue
		}
		c.logFrame(core.DirRX, "udp:"+remote.String(), PayloadTypeShort(frame.PayloadType), PayloadTypeName(frame.PayloadType), raw, frame.PayloadType == PayloadGenericNACK)
		if frame.PayloadType == PayloadVehicleAnnounceRes && len(frame.Payload) >= 32 {
			item := DiscoveryItem{
				Peer:          remote.String(),
				VIN:           strings.TrimSpace(string(frame.Payload[0:17])),
				LogicalAddr:   fmt.Sprintf("%04X", binary.BigEndian.Uint16(frame.Payload[17:19])),
				EID:           core.FormatHexBytes(frame.Payload[19:25]),
				GID:           core.FormatHexBytes(frame.Payload[25:31]),
				FurtherAction: frame.Payload[31],
			}
			if len(frame.Payload) >= 33 {
				item.SyncStatus = frame.Payload[32]
			}
			results = append(results, item)
		}
	}
	return results, nil
}

func (c *Client) UDPEntityStatus(host string, port, timeoutMs int) (map[string]any, error) {
	wire := EncodeDoIPFrame(c.GetConfig().ProtoVer, PayloadEntityStatusReq, nil)
	frame, peer, err := c.udpQuery(host, port, timeoutMs, "STAT_REQ", wire)
	if err != nil {
		return nil, err
	}
	if frame.PayloadType != PayloadEntityStatusRes || len(frame.Payload) < 3 {
		return nil, fmt.Errorf(core.Tr("收到非预期应答 0x%04X", "Unexpected response 0x%04X"), frame.PayloadType)
	}
	var mds uint32
	if len(frame.Payload) >= 7 {
		mds = binary.BigEndian.Uint32(frame.Payload[3:7])
	}
	return map[string]any{
		"peer":           peer,
		"nodeType":       frame.Payload[0],
		"maxSockets":     frame.Payload[1],
		"currentSockets": frame.Payload[2],
		"maxDataSize":    mds,
	}, nil
}

func (c *Client) UDPPowerMode(host string, port, timeoutMs int) (map[string]any, error) {
	wire := EncodeDoIPFrame(c.GetConfig().ProtoVer, PayloadPowerModeReq, nil)
	frame, peer, err := c.udpQuery(host, port, timeoutMs, "PWR_REQ", wire)
	if err != nil {
		return nil, err
	}
	if frame.PayloadType != PayloadPowerModeRes || len(frame.Payload) < 1 {
		return nil, fmt.Errorf(core.Tr("收到非预期应答 0x%04X", "Unexpected response 0x%04X"), frame.PayloadType)
	}
	return map[string]any{
		"peer":      peer,
		"powerMode": frame.Payload[0],
	}, nil
}

func (c *Client) udpQuery(host string, port, timeoutMs int, fc string, wire []byte) (DoIPFrame, string, error) {
	cfg := c.GetConfig()
	if host == "" {
		host = cfg.Host
	}
	if port <= 0 {
		port = cfg.Port
	}
	if timeoutMs <= 0 {
		timeoutMs = 1500
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return DoIPFrame{}, "", err
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return DoIPFrame{}, "", err
	}
	defer pc.Close()
	peer := "udp:" + raddr.String()
	if _, err := pc.WriteToUDP(wire, raddr); err != nil {
		return DoIPFrame{}, "", err
	}
	c.txFrames.Add(1)
	c.logFrame(core.DirTX, peer, fc, fmt.Sprintf("UDP %s", fc), wire, false)
	_ = pc.SetReadDeadline(time.Now().Add(time.Duration(timeoutMs) * time.Millisecond))
	buf := make([]byte, 2048)
	n, remote, err := pc.ReadFromUDP(buf)
	if err != nil {
		return DoIPFrame{}, "", err
	}
	raw := append([]byte(nil), buf[:n]...)
	c.rxFrames.Add(1)
	frame, derr := DecodeDoIPDatagram(raw, MaxDoIPPayloadLen)
	if derr != nil {
		c.errCount.Add(1)
		c.logFrame(core.DirRX, "udp:"+remote.String(), "ERR", derr.Error(), raw, true)
		return DoIPFrame{}, "", derr
	}
	c.logFrame(core.DirRX, "udp:"+remote.String(), PayloadTypeShort(frame.PayloadType), PayloadTypeName(frame.PayloadType), raw, frame.PayloadType == PayloadGenericNACK)
	return frame, remote.String(), nil
}

// RoutingActivation sends 0x0005 and waits for 0x0006 response.
func (c *Client) RoutingActivation(actType uint8) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	cfg := c.cfg
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("TCP 未连接", "TCP not connected"))
	}
	sa := parseUint16Hex(cfg.TesterAddr, 0x0E80)
	raCh := make(chan DoIPFrame, 1)
	nackCh := make(chan DoIPFrame, 1)
	c.waitMu.Lock()
	c.raWait = raCh
	c.nackCh = nackCh
	c.waitMu.Unlock()
	defer func() {
		c.waitMu.Lock()
		c.raWait = nil
		c.nackCh = nil
		c.waitMu.Unlock()
	}()

	wire := BuildRoutingActReq(cfg.ProtoVer, sa, actType)
	if err := c.writeRaw(conn, peer, "RA_REQ", fmt.Sprintf(core.Tr("路由激活请求 SA=0x%04X type=0x%02X", "Routing Activation SA=0x%04X type=0x%02X"), sa, actType), wire); err != nil {
		return err
	}

	timer := time.NewTimer(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case resp, ok := <-raCh:
		if !ok {
			return errors.New(core.Tr("连接已断开", "Connection closed"))
		}
		if len(resp.Payload) < 5 {
			return errors.New(core.Tr("路由激活应答格式错误", "Invalid routing activation response"))
		}
		entityLA := binary.BigEndian.Uint16(resp.Payload[2:4])
		code := resp.Payload[4]
		if code != RoutingResActivated {
			c.errCount.Add(1)
			return fmt.Errorf(core.Tr("路由激活失败 code=0x%02X: %s", "Routing activation failed code=0x%02X: %s"), code, RoutingResDesc(code))
		}
		c.mu.Lock()
		c.activated = true
		c.gatewayAddr = fmt.Sprintf("%04X", entityLA)
		c.mu.Unlock()
		c.emitStatus()
		return nil

	case nack, ok := <-nackCh:
		if !ok {
			return errors.New(core.Tr("连接已断开", "Connection closed"))
		}
		var nc uint8
		if len(nack.Payload) > 0 {
			nc = nack.Payload[0]
		}
		c.errCount.Add(1)
		return fmt.Errorf(core.Tr("收到 DoIP Generic NACK 0x%02X: %s", "Received DoIP Generic NACK 0x%02X: %s"), nc, HeaderNACKDesc(nc))

	case <-timer.C:
		c.errCount.Add(1)
		return errors.New(core.Tr("等待路由激活应答超时", "Timed out waiting for routing activation response"))
	}
}

// SendUDS sends a UDS payload inside 0x8001, awaits 0x8002 ACK (or 0x8003 NACK),
// skips intermediate 0x7F reqSID 0x78 ResponsePending frames, and returns the final UDS response.
func (c *Client) SendUDS(targetAddrHex string, uds []byte, expectSuppressed bool) (DiagResult, error) {
	if len(uds) == 0 {
		return DiagResult{}, errors.New(core.Tr("UDS 报文不能为空", "UDS payload cannot be empty"))
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	cfg := c.cfg
	c.mu.RUnlock()
	if conn == nil {
		return DiagResult{}, errors.New(core.Tr("TCP 未连接", "TCP not connected"))
	}
	if targetAddrHex == "" {
		targetAddrHex = cfg.TargetAddr
	}
	sa := parseUint16Hex(cfg.TesterAddr, 0x0E80)
	ta := parseUint16Hex(targetAddrHex, 0x0E01)
	taHex := fmt.Sprintf("%04X", ta)

	ackCh := make(chan DoIPFrame, 4)
	resCh := make(chan DoIPFrame, 8)
	nackCh := make(chan DoIPFrame, 2)
	c.waitMu.Lock()
	c.diagAckCh = ackCh
	c.diagResCh = resCh
	c.nackCh = nackCh
	c.waitMu.Unlock()
	defer func() {
		c.waitMu.Lock()
		c.diagAckCh = nil
		c.diagResCh = nil
		c.nackCh = nil
		c.waitMu.Unlock()
	}()

	wire := BuildDiagMsg(cfg.ProtoVer, sa, ta, uds)
	if err := c.writeRaw(conn, peer, "DIAG", fmt.Sprintf("UDS %s SA=0x%04X -> TA=0x%04X", UDSSIDName(uds[0]), sa, ta), wire); err != nil {
		return DiagResult{}, err
	}

	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	deadline := time.Now().Add(timeout)
	res := DiagResult{TargetAddr: taHex}

	// Step 1: Wait for 0x8002 ACK or 0x8003 NACK
	ackTimer := time.NewTimer(time.Until(deadline))
	select {
	case ack, ok := <-ackCh:
		ackTimer.Stop()
		if !ok {
			return res, errors.New(core.Tr("连接已断开", "Connection closed"))
		}
		if ack.PayloadType == PayloadDiagMsgNegACK {
			var nc uint8
			if len(ack.Payload) >= 5 {
				nc = ack.Payload[4]
			}
			res.AckCode = fmt.Sprintf("0x%02X", nc)
			c.mu.Lock()
			c.lastAck = res.AckCode
			c.mu.Unlock()
			c.errCount.Add(1)
			c.emitStatus()
			return res, fmt.Errorf(core.Tr("诊断 NACK 0x%02X: %s", "Diagnostic NACK 0x%02X: %s"), nc, DiagNACKDesc(nc))
		}
		res.AckCode = "0x00"
		c.mu.Lock()
		c.lastAck = "0x00"
		c.mu.Unlock()
	case nack, ok := <-nackCh:
		ackTimer.Stop()
		if !ok {
			return res, errors.New(core.Tr("连接已断开", "Connection closed"))
		}
		var nc uint8
		if len(nack.Payload) > 0 {
			nc = nack.Payload[0]
		}
		c.errCount.Add(1)
		return res, fmt.Errorf(core.Tr("Generic NACK 0x%02X: %s", "Generic NACK 0x%02X: %s"), nc, HeaderNACKDesc(nc))
	case <-ackTimer.C:
		c.errCount.Add(1)
		return res, errors.New(core.Tr("等待诊断 ACK 超时", "Timed out waiting for Diagnostic ACK"))
	}

	// Step 2: Wait for final 0x8001 UDS response (or short window if suppressPosRsp)
	waitDur := time.Until(deadline)
	if expectSuppressed {
		waitDur = 200 * time.Millisecond
	}
	resTimer := time.NewTimer(waitDur)
	defer resTimer.Stop()
	for {
		select {
		case msg, ok := <-resCh:
			if !ok {
				return res, errors.New(core.Tr("连接已断开", "Connection closed"))
			}
			if len(msg.Payload) < 5 {
				continue
			}
			respUDS := msg.Payload[4:]
			// Skip 0x7F reqSID 0x78 ResponsePending
			if len(respUDS) >= 3 && respUDS[0] == SIDNegResponse && respUDS[2] == NRCResponsePending {
				res.PendingCnt++
				resTimer.Reset(timeout)
				continue
			}
			res.RawUDSHex = core.FormatHexBytes(respUDS)
			if respUDS[0] == SIDSecurityAccess+UDSPositiveOffset {
				res.RawUDSHex = fmt.Sprintf("%02X %02X [REDACTED %dB]", respUDS[0], respUDS[1], len(respUDS)-2)
			}
			res.SIDHex = fmt.Sprintf("0x%02X", respUDS[0])
			if respUDS[0] == SIDNegResponse && len(respUDS) >= 3 {
				res.Positive = false
				res.NRCHex = fmt.Sprintf("0x%02X", respUDS[2])
				res.NRCDesc = UDSNRCDesc(respUDS[2])
				res.Decoded = fmt.Sprintf("NRC 0x%02X: %s", respUDS[2], res.NRCDesc)
				c.errCount.Add(1)
			} else {
				res.Positive = true
				res.Decoded = decodeUDSSummary(respUDS)
				c.trackClientState(respUDS)
			}
			c.emitStatus()
			return res, nil

		case <-resTimer.C:
			if expectSuppressed {
				res.Suppressed = true
				res.Positive = true
				res.Decoded = core.Tr("已抑制肯定响应（仅收到 DoIP 0x8002 ACK）", "Positive response suppressed (DoIP 0x8002 ACK received)")
				c.trackClientState(uds)
				c.emitStatus()
				return res, nil
			}
			c.errCount.Add(1)
			return res, errors.New(core.Tr("等待 UDS 响应超时", "Timed out waiting for UDS response"))
		}
	}
}

func (c *Client) trackClientState(uds []byte) {
	if len(uds) < 2 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch uds[0] {
	case SIDSessionControl + UDSPositiveOffset, SIDSessionControl:
		c.activeSess = uds[1] & UDSSubFuncMask
		if c.activeSess == SessionDefault {
			c.secLevel = 0
		}
	case SIDECUReset + UDSPositiveOffset, SIDECUReset:
		c.activeSess = SessionDefault
		c.secLevel = 0
	case SIDSecurityAccess + UDSPositiveOffset:
		if uds[1]%2 == 0 {
			lvl := uds[1] / 2
			if lvl > c.secLevel {
				c.secLevel = lvl
			}
		}
	}
}

func decodeUDSSummary(uds []byte) string {
	if len(uds) == 0 {
		return ""
	}
	switch uds[0] {
	case SIDSessionControl + UDSPositiveOffset:
		if len(uds) >= 6 {
			p2 := binary.BigEndian.Uint16(uds[2:4])
			p2s := uint32(binary.BigEndian.Uint16(uds[4:6])) * 10
			return fmt.Sprintf("%s P2=%dms P2*=%dms", SessionName(uds[1]), p2, p2s)
		}
	case SIDReadDID + UDSPositiveOffset:
		if len(uds) > 3 {
			did := binary.BigEndian.Uint16(uds[1:3])
			return fmt.Sprintf("DID 0x%04X = %s", did, formatASCIIOrHex(uds[3:]))
		}
	case SIDReadDTC + UDSPositiveOffset:
		if len(uds) >= 6 && uds[1] == DTCSubCountByMask {
			return fmt.Sprintf("DTC Count = %d", binary.BigEndian.Uint16(uds[4:6]))
		}
		if len(uds) >= 3 && (uds[1] == DTCSubListByMask || uds[1] == DTCSubSupportedDTC) {
			return fmt.Sprintf("%d DTC(s) (availMask=0x%02X)", (len(uds)-3)/4, uds[2])
		}
	case SIDSecurityAccess + UDSPositiveOffset:
		if uds[1]%2 == 1 {
			return fmt.Sprintf("Seed received (%d B, redacted)", len(uds)-2)
		}
		return fmt.Sprintf("Security Level %d unlocked", uds[1]/2)
	}
	return fmt.Sprintf("%s OK (%s)", UDSSIDName(uds[0]), core.FormatHexBytes(uds))
}

// SendRawDoIP sends arbitrary raw DoIP frame HEX over the active TCP connection.
func (c *Client) SendRawDoIP(rawHex string) (map[string]any, error) {
	b, err := core.ParseHexString(rawHex)
	if err != nil {
		return nil, err
	}
	if len(b) < DoIPHeaderLen {
		return nil, errors.New(core.Tr("DoIP 帧长度不足 8 字节", "DoIP frame must be at least 8 bytes"))
	}
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("TCP 未连接", "TCP not connected"))
	}
	if err := c.writeRaw(conn, peer, "RAW_DOIP", fmt.Sprintf("RAW DoIP (%d B)", len(b)), b); err != nil {
		return nil, err
	}
	return map[string]any{"sentBytes": len(b)}, nil
}

// SecurityAccessUnlock runs 0x27 RequestSeed + ComputeSecurityKey + SendKey without exposing raw seed/key to UI logs.
func (c *Client) SecurityAccessUnlock(targetAddr string, level uint8) (DiagResult, error) {
	if level < 1 || level > 2 {
		return DiagResult{}, errors.New(core.Tr("仅支持安全级别 1 或 2", "Only security level 1 or 2 supported"))
	}
	seedSub := level*2 - 1
	keySub := level * 2

	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.RLock()
	conn, peer, cfg := c.conn, c.peer, c.cfg
	c.mu.RUnlock()
	if conn == nil {
		return DiagResult{}, errors.New(core.Tr("TCP 未连接", "TCP not connected"))
	}
	if targetAddr == "" {
		targetAddr = cfg.TargetAddr
	}
	sa := parseUint16Hex(cfg.TesterAddr, 0x0E80)
	ta := parseUint16Hex(targetAddr, 0x0E01)

	seedUDS, err := c.exchangeDiagRawLocked(conn, peer, cfg.ProtoVer, sa, ta, []byte{SIDSecurityAccess, seedSub}, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
	if err != nil {
		return DiagResult{}, err
	}
	if len(seedUDS) < 2 || seedUDS[0] != SIDSecurityAccess+UDSPositiveOffset {
		return c.toDiagResult(fmt.Sprintf("%04X", ta), seedUDS), nil
	}
	seed := seedUDS[2:]
	allZero := true
	for _, v := range seed {
		if v != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		c.mu.Lock()
		if level > c.secLevel {
			c.secLevel = level
		}
		c.mu.Unlock()
		c.emitStatus()
		return DiagResult{TargetAddr: fmt.Sprintf("%04X", ta), AckCode: "0x00", Positive: true, SIDHex: "0x67", Decoded: fmt.Sprintf(core.Tr("安全级别 %d 已处于解锁状态", "Security level %d already unlocked"), level)}, nil
	}
	key := ComputeSecurityKey(level, seed)
	keyReq := append([]byte{SIDSecurityAccess, keySub}, key...)
	keyResp, err := c.exchangeDiagRawLocked(conn, peer, cfg.ProtoVer, sa, ta, keyReq, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
	if err != nil {
		return DiagResult{}, err
	}
	res := c.toDiagResult(fmt.Sprintf("%04X", ta), keyResp)
	if res.Positive {
		c.mu.Lock()
		if level > c.secLevel {
			c.secLevel = level
		}
		c.mu.Unlock()
		c.emitStatus()
	}
	return res, nil
}

func (c *Client) exchangeDiagRawLocked(conn net.Conn, peer string, ver uint8, sa, ta uint16, uds []byte, timeout time.Duration) ([]byte, error) {
	ackCh := make(chan DoIPFrame, 4)
	resCh := make(chan DoIPFrame, 4)
	c.waitMu.Lock()
	c.diagAckCh = ackCh
	c.diagResCh = resCh
	c.waitMu.Unlock()
	defer func() {
		c.waitMu.Lock()
		c.diagAckCh = nil
		c.diagResCh = nil
		c.waitMu.Unlock()
	}()
	wire := BuildDiagMsg(ver, sa, ta, uds)
	if err := c.writeRaw(conn, peer, "DIAG", fmt.Sprintf("UDS %s SA=0x%04X -> TA=0x%04X", UDSSIDName(uds[0]), sa, ta), wire); err != nil {
		return nil, err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ack, ok := <-ackCh:
		if !ok {
			return nil, errors.New(core.Tr("连接已断开", "Connection closed"))
		}
		if ack.PayloadType == PayloadDiagMsgNegACK {
			var nc uint8
			if len(ack.Payload) >= 5 {
				nc = ack.Payload[4]
			}
			return nil, fmt.Errorf(core.Tr("诊断 NACK 0x%02X: %s", "Diagnostic NACK 0x%02X: %s"), nc, DiagNACKDesc(nc))
		}
	case <-timer.C:
		return nil, errors.New(core.Tr("等待诊断 ACK 超时", "Timed out waiting for Diagnostic ACK"))
	}
	for {
		select {
		case msg, ok := <-resCh:
			if !ok {
				return nil, errors.New(core.Tr("连接已断开", "Connection closed"))
			}
			if len(msg.Payload) < 5 {
				continue
			}
			r := msg.Payload[4:]
			if len(r) >= 3 && r[0] == SIDNegResponse && r[2] == NRCResponsePending {
				timer.Reset(timeout)
				continue
			}
			return r, nil
		case <-timer.C:
			return nil, errors.New(core.Tr("等待 UDS 响应超时", "Timed out waiting for UDS response"))
		}
	}
}

func (c *Client) toDiagResult(taHex string, resp []byte) DiagResult {
	res := DiagResult{
		TargetAddr: taHex,
		AckCode:    "0x00",
		RawUDSHex:  core.FormatHexBytes(resp),
	}
	if len(resp) == 0 {
		return res
	}
	if resp[0] == SIDSecurityAccess+UDSPositiveOffset {
		res.RawUDSHex = fmt.Sprintf("%02X %02X [REDACTED %dB]", resp[0], resp[1], len(resp)-2)
	}
	res.SIDHex = fmt.Sprintf("0x%02X", resp[0])
	if resp[0] == SIDNegResponse && len(resp) >= 3 {
		res.NRCHex = fmt.Sprintf("0x%02X", resp[2])
		res.NRCDesc = UDSNRCDesc(resp[2])
		res.Decoded = fmt.Sprintf("NRC 0x%02X: %s", resp[2], res.NRCDesc)
	} else {
		res.Positive = true
		res.Decoded = decodeUDSSummary(resp)
	}
	return res
}

func (c *Client) pollLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			act := c.activated && c.conn != nil
			c.mu.RUnlock()
			if !act {
				continue
			}
			c.pollsMu.RLock()
			tasks := append([]PollTask(nil), c.polls...)
			c.pollsMu.RUnlock()
			changed := false
			for _, t := range tasks {
				if !t.Enabled {
					continue
				}
				if prev, ok := lastRun[t.ID]; ok && now.Sub(prev) < time.Duration(t.IntervalMs)*time.Millisecond {
					continue
				}
				lastRun[t.ID] = now
				var res DiagResult
				var err error
				if t.Kind == "tester_present" {
					res, err = c.SendUDS(t.TargetAddr, []byte{SIDTesterPresent, 0x00}, false)
				} else {
					did := parseUint16Hex(t.DID, 0xF190)
					res, err = c.SendUDS(t.TargetAddr, []byte{SIDReadDID, byte(did >> 8), byte(did)}, false)
				}
				c.pollsMu.Lock()
				for i := range c.polls {
					if c.polls[i].ID == t.ID {
						c.polls[i].UpdatedAt = now.Format("15:04:05")
						if err != nil {
							c.polls[i].LastError = err.Error()
							c.polls[i].LastValue = ""
						} else if !res.Positive {
							c.polls[i].LastError = res.Decoded
							c.polls[i].LastValue = ""
						} else {
							c.polls[i].LastError = ""
							c.polls[i].LastValue = res.Decoded
						}
						changed = true
						break
					}
				}
				c.pollsMu.Unlock()
			}
			if changed && c.host != nil {
				c.host.Emit("doip:polls", c.ListPolls())
			}
		}
	}
}
