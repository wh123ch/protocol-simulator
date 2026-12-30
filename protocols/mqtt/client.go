package mqtt

import (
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

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	ProtocolVersion     string `json:"protocolVersion"` // "3.1.1" or "5.0"
	ClientID            string `json:"clientId"`
	CleanSession        bool   `json:"cleanSession"`
	SessionExpirySec    int    `json:"sessionExpirySec"`
	Username            string `json:"username"`
	Password            string `json:"password"`
	KeepAliveSec        int    `json:"keepAliveSec"`
	WillEnabled         bool   `json:"willEnabled"`
	WillTopic           string `json:"willTopic"`
	WillPayload         string `json:"willPayload"`
	WillQoS             int    `json:"willQoS"`
	WillRetain          bool   `json:"willRetain"`
	WillDelaySec        int    `json:"willDelaySec"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		ProtocolVersion:     "5.0",
		ClientID:            "protosim-mqtt-cli",
		CleanSession:        true,
		SessionExpirySec:    0,
		KeepAliveSec:        30,
		WillQoS:             1,
		ConnectTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.ProtocolVersion != "3.1.1" && c.ProtocolVersion != "5.0" {
		c.ProtocolVersion = "5.0"
	}
	if c.KeepAliveSec < 0 || c.KeepAliveSec > 65535 {
		c.KeepAliveSec = 30
	}
	if c.WillQoS < 0 || c.WillQoS > 2 {
		c.WillQoS = 1
	}
	if c.ConnectTimeoutMs <= 0 {
		c.ConnectTimeoutMs = 5000
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 3000
	}
}

type ClientStatus struct {
	State            string `json:"state"` // stopped, connected, reconnecting, disconnected
	RemoteAddr       string `json:"remoteAddr"`
	AssignedClientID string `json:"assignedClientId"`
	SessionPresent   bool   `json:"sessionPresent"`
	ProtocolVersion  string `json:"protocolVersion"`
	LastError        string `json:"lastError"`
	SentCount        uint64 `json:"sentCount"`
	RecvCount        uint64 `json:"recvCount"`
	PingCount        uint64 `json:"pingCount"`
}

type ClientSub struct {
	Filter            string `json:"filter"`
	QoS               byte   `json:"qos"`
	GrantedCode       string `json:"grantedCode"`
	NoLocal           bool   `json:"noLocal"`
	RetainAsPublished bool   `json:"retainAsPublished"`
	RetainHandling    byte   `json:"retainHandling"`
}

type ReceivedMessage struct {
	Time          string `json:"time"`
	Topic         string `json:"topic"`
	Payload       string `json:"payload"`
	QoS           byte   `json:"qos"`
	Retain        bool   `json:"retain"`
	ContentType   string `json:"contentType,omitempty"`
	ResponseTopic string `json:"responseTopic,omitempty"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Topic      string `json:"topic"`
	Payload    string `json:"payload"`
	QoS        int    `json:"qos"`
	Retain     bool   `json:"retain"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type clientInflight struct {
	pktID  uint16
	qos    byte
	state  string // puback, pubrec, pubcomp
	pub    PublishPacket
	sentAt time.Time
	done   chan byte
}

type Client struct {
	host core.Host

	mu               sync.RWMutex
	cfg              ClientConfig
	v5               bool
	running          bool
	conn             net.Conn
	state            string
	remoteAddr       string
	assignedClientID string
	sessionPresent   bool
	lastError        string
	keepAliveSec     int

	writeMu       sync.Mutex
	pendMu        sync.Mutex
	nextPktID     uint16
	inflight      map[uint16]*clientInflight
	pendingInQoS2 map[uint16]bool
	subAcks       map[uint16]chan []byte
	unsubAcks     map[uint16]chan []byte

	subs     map[string]ClientSub
	messages []ReceivedMessage
	pollsMu  sync.RWMutex
	polls    []PollTask

	stopCh      chan struct{}
	reconnectCh chan struct{}
	wg          sync.WaitGroup

	sentCount atomic.Uint64
	recvCount atomic.Uint64
	pingCount atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:          host,
		cfg:           DefaultClientConfig(),
		state:         "stopped",
		inflight:      make(map[uint16]*clientInflight),
		pendingInQoS2: make(map[uint16]bool),
		subAcks:       make(map[uint16]chan []byte),
		unsubAcks:     make(map[uint16]chan []byte),
		subs:          make(map[string]ClientSub),
	}
}

func (c *Client) allocPktID() uint16 {
	c.nextPktID++
	if c.nextPktID == 0 {
		c.nextPktID = 1
	}
	return c.nextPktID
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
		State:            c.state,
		RemoteAddr:       c.remoteAddr,
		AssignedClientID: c.assignedClientID,
		SessionPresent:   c.sessionPresent,
		ProtocolVersion:  c.cfg.ProtocolVersion,
		LastError:        c.lastError,
		SentCount:        c.sentCount.Load(),
		RecvCount:        c.recvCount.Load(),
		PingCount:        c.pingCount.Load(),
	}
}

func (c *Client) emitStatus() {
	c.host.Emit("mqtt:client_status", c.Status())
}

func (c *Client) ListSubs() []ClientSub {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ClientSub, 0, len(c.subs))
	for _, s := range c.subs {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Filter < out[j].Filter })
	return out
}

func (c *Client) ListMessages() []ReceivedMessage {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ReceivedMessage, len(c.messages))
	copy(out, c.messages)
	return out
}

func (c *Client) ClearMessages() {
	c.mu.Lock()
	c.messages = nil
	c.mu.Unlock()
	c.host.Emit("mqtt:messages", []ReceivedMessage{})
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
		if strings.TrimSpace(t.Topic) == "" {
			continue
		}
		if t.ID == "" {
			t.ID = fmt.Sprintf("mpoll-%d", i+1)
		}
		if t.QoS < 0 || t.QoS > 2 {
			t.QoS = 0
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 2000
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
		return errors.New(core.Tr("MQTT 客户端已在运行中", "MQTT client is already running"))
	}
	c.cfg = cfg
	c.v5 = cfg.ProtocolVersion == "5.0"
	c.running = true
	c.state = "reconnecting"
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.reconnectCh = make(chan struct{}, 1)
	c.mu.Unlock()

	if err := c.dialAndConnect(); err != nil {
		c.mu.Lock()
		c.running = false
		c.state = "stopped"
		c.lastError = err.Error()
		close(c.stopCh)
		c.mu.Unlock()
		c.emitStatus()
		return err
	}

	c.wg.Add(3)
	go c.connManagerLoop()
	go c.keepAliveLoop()
	go c.pollLoop()
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	close(c.stopCh)
	conn := c.conn
	v5 := c.v5
	c.conn = nil
	c.state = "stopped"
	c.mu.Unlock()

	if conn != nil {
		_ = c.writeRaw(conn, EncodeDisconnect(v5, RCSuccess, "Normal disconnect"), PktDISCONNECT, nil, core.Tr("发送正常 DISCONNECT", "Send normal DISCONNECT"), false)
		_ = conn.Close()
	}
	c.failAllPending()
	c.wg.Wait()
	c.emitStatus()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("MQTT 客户端已断开连接", "MQTT client disconnected")})
	return nil
}

func (c *Client) DisconnectWithWill() error {
	c.mu.Lock()
	conn := c.conn
	v5 := c.v5
	c.mu.Unlock()
	if conn == nil {
		return errors.New(core.Tr("未连接至 MQTT Broker", "Not connected to MQTT broker"))
	}
	if v5 {
		_ = c.writeRaw(conn, EncodeDisconnect(true, RCDisconnectWithWill, "Disconnect with will"), PktDISCONNECT, nil, core.Tr("发送 DISCONNECT(0x04 触发遗嘱)", "Send DISCONNECT (0x04 trigger will)"), false)
	}
	return conn.Close()
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	running := c.running
	ch := c.reconnectCh
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.state = "reconnecting"
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.failAllPending()
	select {
	case ch <- struct{}{}:
	default:
	}
	c.emitStatus()
	return nil
}

func (c *Client) failAllPending() {
	c.pendMu.Lock()
	defer c.pendMu.Unlock()
	for k, inf := range c.inflight {
		if inf.done != nil {
			close(inf.done)
		}
		delete(c.inflight, k)
	}
	for k, ch := range c.subAcks {
		close(ch)
		delete(c.subAcks, k)
	}
	for k, ch := range c.unsubAcks {
		close(ch)
		delete(c.unsubAcks, k)
	}
}

func (c *Client) writeRaw(conn net.Conn, raw []byte, pktType byte, pktID *uint16, summary string, hideHex bool) error {
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(raw)
	c.writeMu.Unlock()
	hexStr := ""
	if !hideHex {
		hexStr = FormatHex(raw)
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      conn.RemoteAddr().String(),
		TxID:      pktID,
		FC:        PacketTypeName(pktType),
		Summary:   summary,
		RawHex:    hexStr,
		Fields:    DescribePacketFields(raw, pktType, pktID, summary),
		IsError:   err != nil,
	})
	return err
}

func (c *Client) dialAndConnect() error {
	c.mu.RLock()
	cfg := c.cfg
	v5 := c.v5
	c.mu.RUnlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		return fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}

	level := ProtoLevel311
	if v5 {
		level = ProtoLevel50
	}
	cp := ConnectPacket{
		ProtocolName:  "MQTT",
		ProtocolLevel: level,
		CleanSession:  cfg.CleanSession,
		KeepAlive:     uint16(cfg.KeepAliveSec),
		ClientID:      cfg.ClientID,
		HasUsername:   cfg.Username != "",
		Username:      cfg.Username,
		HasPassword:   cfg.Password != "",
		Password:      cfg.Password,
		WillFlag:      cfg.WillEnabled && cfg.WillTopic != "",
		WillQoS:       byte(cfg.WillQoS),
		WillRetain:    cfg.WillRetain,
		WillTopic:     cfg.WillTopic,
		WillPayload:   []byte(cfg.WillPayload),
	}
	if v5 {
		if cfg.SessionExpirySec > 0 {
			cp.Props.HasSessionExpiry = true
			cp.Props.SessionExpiry = uint32(cfg.SessionExpirySec)
		}
		if cfg.WillEnabled && cfg.WillDelaySec > 0 {
			cp.WillProps.HasWillDelay = true
			cp.WillProps.WillDelayInterval = uint32(cfg.WillDelaySec)
		}
	}
	_ = conn.SetDeadline(time.Now().Add(time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond))
	rawConn := EncodeConnect(cp)
	if err := c.writeRaw(conn, rawConn, PktCONNECT, nil, fmt.Sprintf("CONNECT ClientID=%s (%s, Clean=%v, KA=%ds)", cfg.ClientID, cfg.ProtocolVersion, cfg.CleanSession, cfg.KeepAliveSec), cfg.Password != ""); err != nil {
		_ = conn.Close()
		return err
	}

	respPkt, err := ReadPacket(conn, 4*1024*1024)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("等待 CONNACK 失败: %w", "Failed waiting for CONNACK: %w"), err)
	}
	if respPkt.Type != PktCONNACK {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("收到非 CONNACK 响应: %s", "Received non-CONNACK response: %s"), PacketTypeName(respPkt.Type))
	}
	ack, err := ParseConnAck(v5, respPkt.Body)
	if err != nil {
		_ = conn.Close()
		return err
	}
	_ = conn.SetDeadline(time.Time{})

	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      addr,
		FC:        "CONNACK",
		Summary:   fmt.Sprintf("CONNACK %s (SessionPresent=%v)", ReasonCodeName(ack.ReasonCode, v5), ack.SessionPresent),
		RawHex:    FormatHex(respPkt.RawFrame),
		Fields:    DescribePacketFields(respPkt.RawFrame, PktCONNACK, nil, fmt.Sprintf("Reason=%s SessionPresent=%v", ReasonCodeName(ack.ReasonCode, v5), ack.SessionPresent)),
		IsError:   ack.ReasonCode != 0,
	})
	if ack.ReasonCode != 0 {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("Broker 拒绝连接: %s", "Broker refused connection: %s"), ReasonCodeName(ack.ReasonCode, v5))
	}

	assigned := cfg.ClientID
	if ack.Props.AssignedClientID != "" {
		assigned = ack.Props.AssignedClientID
	}
	ka := cfg.KeepAliveSec
	if ack.Props.HasServerKeepAlive {
		ka = int(ack.Props.ServerKeepAlive)
	}

	c.mu.Lock()
	c.conn = conn
	c.remoteAddr = addr
	c.assignedClientID = assigned
	c.sessionPresent = ack.SessionPresent
	c.keepAliveSec = ka
	c.state = "connected"
	c.lastError = ""
	c.mu.Unlock()
	c.emitStatus()

	c.wg.Add(1)
	go c.readLoop(conn, addr, v5)
	return nil
}

func (c *Client) readLoop(conn net.Conn, peer string, v5 bool) {
	defer c.wg.Done()
	var discErr error
	for {
		pkt, err := ReadPacket(conn, 4*1024*1024)
		if err != nil {
			discErr = err
			break
		}
		switch pkt.Type {
		case PktPINGRESP:
			c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "PINGRESP", Summary: core.Tr("心跳应答", "Heartbeat response"), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktPINGRESP, nil, core.Tr("心跳应答", "Heartbeat response"))})

		case PktDISCONNECT:
			rc, _, _ := ParseDisconnect(v5, pkt.Body)
			discErr = fmt.Errorf(core.Tr("Broker 断开: %s", "Broker disconnected: %s"), ReasonCodeName(rc, v5))
			c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "DISCONNECT", Summary: discErr.Error(), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktDISCONNECT, nil, discErr.Error()), IsError: rc != 0})
			goto DONE

		case PktPUBACK:
			id, rc, _, err := ParsePubAckLike(v5, pkt.Body)
			if err != nil {
				continue
			}
			c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, TxID: &id, FC: "PUBACK", Summary: fmt.Sprintf("PUBACK pktID=%d (%s)", id, ReasonCodeName(rc, v5)), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktPUBACK, &id, ReasonCodeName(rc, v5)), IsError: rc >= 0x80})
			c.pendMu.Lock()
			inf := c.inflight[id]
			delete(c.inflight, id)
			c.pendMu.Unlock()
			if inf != nil && inf.done != nil {
				inf.done <- rc
				close(inf.done)
			}

		case PktPUBREC:
			id, rc, _, err := ParsePubAckLike(v5, pkt.Body)
			if err != nil {
				continue
			}
			c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, TxID: &id, FC: "PUBREC", Summary: fmt.Sprintf("PUBREC pktID=%d (%s)", id, ReasonCodeName(rc, v5)), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktPUBREC, &id, ReasonCodeName(rc, v5)), IsError: rc >= 0x80})
			if rc >= 0x80 {
				c.pendMu.Lock()
				inf := c.inflight[id]
				delete(c.inflight, id)
				c.pendMu.Unlock()
				if inf != nil && inf.done != nil {
					inf.done <- rc
					close(inf.done)
				}
				continue
			}
			c.pendMu.Lock()
			if inf, ok := c.inflight[id]; ok {
				inf.state = "pubcomp"
			}
			c.pendMu.Unlock()
			_ = c.writeRaw(conn, EncodePubAckLike(PktPUBREL, v5, id, RCSuccess, ""), PktPUBREL, &id, fmt.Sprintf("PUBREL pktID=%d", id), false)

		case PktPUBREL:
			id, _, _, err := ParsePubAckLike(v5, pkt.Body)
			if err != nil {
				continue
			}
			c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, TxID: &id, FC: "PUBREL", Summary: fmt.Sprintf("PUBREL pktID=%d", id), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktPUBREL, &id, fmt.Sprintf("PUBREL pktID=%d", id))})
			c.pendMu.Lock()
			delete(c.pendingInQoS2, id)
			c.pendMu.Unlock()
			_ = c.writeRaw(conn, EncodePubAckLike(PktPUBCOMP, v5, id, RCSuccess, ""), PktPUBCOMP, &id, fmt.Sprintf("PUBCOMP pktID=%d", id), false)

		case PktPUBCOMP:
			id, rc, _, err := ParsePubAckLike(v5, pkt.Body)
			if err != nil {
				continue
			}
			c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, TxID: &id, FC: "PUBCOMP", Summary: fmt.Sprintf("PUBCOMP pktID=%d (%s)", id, ReasonCodeName(rc, v5)), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktPUBCOMP, &id, ReasonCodeName(rc, v5)), IsError: rc >= 0x80})
			c.pendMu.Lock()
			inf := c.inflight[id]
			delete(c.inflight, id)
			c.pendMu.Unlock()
			if inf != nil && inf.done != nil {
				inf.done <- rc
				close(inf.done)
			}

		case PktSUBACK:
			id, codes, err := ParseSubAck(v5, pkt.Body)
			if err != nil {
				continue
			}
			c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, TxID: &id, FC: "SUBACK", Summary: fmt.Sprintf("SUBACK pktID=%d codes=%s", id, FormatHex(codes)), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktSUBACK, &id, "codes="+FormatHex(codes))})
			c.pendMu.Lock()
			ch := c.subAcks[id]
			delete(c.subAcks, id)
			c.pendMu.Unlock()
			if ch != nil {
				ch <- codes
				close(ch)
			}

		case PktUNSUBACK:
			id, codes, err := ParseUnsubAck(v5, pkt.Body)
			if err != nil {
				continue
			}
			c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, TxID: &id, FC: "UNSUBACK", Summary: fmt.Sprintf("UNSUBACK pktID=%d", id), RawHex: FormatHex(pkt.RawFrame), Fields: DescribePacketFields(pkt.RawFrame, PktUNSUBACK, &id, fmt.Sprintf("UNSUBACK pktID=%d", id))})
			c.pendMu.Lock()
			ch := c.unsubAcks[id]
			delete(c.unsubAcks, id)
			c.pendMu.Unlock()
			if ch != nil {
				ch <- codes
				close(ch)
			}

		case PktPUBLISH:
			pub, err := ParsePublish(v5, pkt.Flags, pkt.Body)
			if err != nil {
				continue
			}
			var idPtr *uint16
			if pub.QoS > 0 {
				id := pub.PacketID
				idPtr = &id
			}
			c.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				TxID:      idPtr,
				FC:        "PUBLISH",
				Summary:   fmt.Sprintf("topic=%s qos=%d retain=%v len=%d", pub.Topic, pub.QoS, pub.Retain, len(pub.Payload)),
				RawHex:    FormatHex(pkt.RawFrame),
				Fields:    DescribePacketFields(pkt.RawFrame, PktPUBLISH, idPtr, fmt.Sprintf("topic=%s qos=%d retain=%v len=%d", pub.Topic, pub.QoS, pub.Retain, len(pub.Payload))),
			})
			deliver := true
			if pub.QoS == 1 {
				_ = c.writeRaw(conn, EncodePubAckLike(PktPUBACK, v5, pub.PacketID, RCSuccess, ""), PktPUBACK, idPtr, fmt.Sprintf("PUBACK pktID=%d", pub.PacketID), false)
			} else if pub.QoS == 2 {
				c.pendMu.Lock()
				if c.pendingInQoS2[pub.PacketID] {
					deliver = false
				} else {
					c.pendingInQoS2[pub.PacketID] = true
				}
				c.pendMu.Unlock()
				_ = c.writeRaw(conn, EncodePubAckLike(PktPUBREC, v5, pub.PacketID, RCSuccess, ""), PktPUBREC, idPtr, fmt.Sprintf("PUBREC pktID=%d", pub.PacketID), false)
			}
			if deliver {
				c.recvCount.Add(1)
				msg := ReceivedMessage{
					Time:          time.Now().Format("15:04:05.000"),
					Topic:         pub.Topic,
					Payload:       string(pub.Payload),
					QoS:           pub.QoS,
					Retain:        pub.Retain,
					ContentType:   pub.Props.ContentType,
					ResponseTopic: pub.Props.ResponseTopic,
				}
				c.mu.Lock()
				c.messages = append([]ReceivedMessage{msg}, c.messages...)
				if len(c.messages) > 200 {
					c.messages = c.messages[:200]
				}
				c.mu.Unlock()
				c.host.Emit("mqtt:messages", c.ListMessages())
			}
		}
	}

DONE:
	_ = conn.Close()
	c.failAllPending()
	c.mu.Lock()
	if c.conn != conn {
		c.mu.Unlock()
		return
	}
	c.conn = nil
	running := c.running
	autoRec := c.cfg.AutoReconnect
	if running {
		msg := fmt.Sprintf(core.Tr("与 MQTT Broker %s 的连接已断开", "Disconnected from MQTT broker %s"), peer)
		if discErr != nil {
			msg = fmt.Sprintf(core.Tr("与 MQTT Broker %s 的连接已断开: %v", "Disconnected from MQTT broker %s: %v"), peer, discErr)
		}
		c.lastError = msg
		if autoRec {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "DISC", Summary: msg, IsError: true})
	}
	ch := c.reconnectCh
	c.mu.Unlock()
	c.emitStatus()
	if running && autoRec {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (c *Client) connManagerLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.stopCh:
			return
		case <-c.reconnectCh:
		}
		for {
			c.mu.RLock()
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			c.mu.RUnlock()
			t := time.NewTimer(interval)
			select {
			case <-c.stopCh:
				t.Stop()
				return
			case <-t.C:
			}
			c.mu.RLock()
			running := c.running
			connected := c.conn != nil
			autoRec := c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec {
				c.mu.Lock()
				c.state = "disconnected"
				c.mu.Unlock()
				c.emitStatus()
				break
			}
			if err := c.dialAndConnect(); err != nil {
				c.mu.Lock()
				c.state = "reconnecting"
				c.lastError = err.Error()
				c.mu.Unlock()
				c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "RECONN", Summary: fmt.Sprintf(core.Tr("MQTT 重连失败: %v", "MQTT reconnect failed: %v"), err), IsError: true})
				c.emitStatus()
				continue
			}
			c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "RECONN", Summary: core.Tr("MQTT 重新连接成功", "MQTT reconnected successfully")})
			break
		}
	}
}

func (c *Client) keepAliveLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	lastPing := time.Now()
	for {
		select {
		case <-c.stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			conn := c.conn
			ka := c.keepAliveSec
			c.mu.RUnlock()
			if conn == nil || ka <= 0 {
				continue
			}
			interval := time.Duration(ka/2) * time.Second
			if interval < 2*time.Second {
				interval = 2 * time.Second
			}
			if now.Sub(lastPing) >= interval {
				lastPing = now
				_ = c.SendPing()
			}
		}
	}
}

func (c *Client) SendPing() error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("未连接至 MQTT Broker", "Not connected to MQTT broker"))
	}
	c.pingCount.Add(1)
	return c.writeRaw(conn, EncodePingReq(), PktPINGREQ, nil, core.Tr("发送心跳 PINGREQ", "Send heartbeat PINGREQ"), false)
}

func (c *Client) Publish(topic string, payload []byte, qos byte, retain bool, contentType, responseTopic string) (map[string]any, error) {
	if err := ValidateTopicName(topic); err != nil {
		return nil, err
	}
	c.mu.RLock()
	conn := c.conn
	v5 := c.v5
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("未连接至 MQTT Broker", "Not connected to MQTT broker"))
	}
	if qos > 2 {
		qos = 2
	}
	pub := PublishPacket{
		Topic:   topic,
		Payload: payload,
		QoS:     qos,
		Retain:  retain,
		Props: Properties{
			ContentType:   contentType,
			ResponseTopic: responseTopic,
		},
	}
	var idPtr *uint16
	var done chan byte
	if qos > 0 {
		c.pendMu.Lock()
		id := c.allocPktID()
		pub.PacketID = id
		done = make(chan byte, 1)
		c.inflight[id] = &clientInflight{pktID: id, qos: qos, state: "puback", pub: pub, sentAt: time.Now(), done: done}
		c.pendMu.Unlock()
		idPtr = &id
	}
	c.sentCount.Add(1)
	if err := c.writeRaw(conn, EncodePublish(v5, pub), PktPUBLISH, idPtr, fmt.Sprintf("topic=%s qos=%d retain=%v len=%d", topic, qos, retain, len(payload)), false); err != nil {
		if idPtr != nil {
			c.pendMu.Lock()
			delete(c.inflight, *idPtr)
			c.pendMu.Unlock()
		}
		return nil, err
	}
	if qos == 0 {
		return map[string]any{"ok": true, "qos": 0}, nil
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case rc, ok := <-done:
		if !ok {
			return nil, errors.New(core.Tr("等待确认时连接断开", "Connection closed while waiting for acknowledgment"))
		}
		return map[string]any{"ok": rc < 0x80, "qos": qos, "reasonCode": ReasonCodeName(rc, v5)}, nil
	case <-timer.C:
		c.pendMu.Lock()
		delete(c.inflight, *idPtr)
		c.pendMu.Unlock()
		return nil, errors.New(core.Tr("等待 QoS 确认超时", "Timed out waiting for QoS acknowledgment"))
	}
}

func (c *Client) Subscribe(filter string, qos byte, noLocal, rap bool, retainHandling byte) (map[string]any, error) {
	if err := ValidateTopicFilter(filter, true, true); err != nil {
		return nil, err
	}
	c.mu.RLock()
	conn := c.conn
	v5 := c.v5
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("未连接至 MQTT Broker", "Not connected to MQTT broker"))
	}
	c.pendMu.Lock()
	id := c.allocPktID()
	ch := make(chan []byte, 1)
	c.subAcks[id] = ch
	c.pendMu.Unlock()
	raw := EncodeSubscribe(v5, SubscribePacket{
		PacketID: id,
		Items: []SubItem{{
			Filter:            filter,
			QoS:               qos,
			NoLocal:           noLocal,
			RetainAsPublished: rap,
			RetainHandling:    retainHandling,
		}},
	})
	if err := c.writeRaw(conn, raw, PktSUBSCRIBE, &id, fmt.Sprintf(core.Tr("订阅 %s (QoS=%d)", "Subscribe %s (QoS=%d)"), filter, qos), false); err != nil {
		c.pendMu.Lock()
		delete(c.subAcks, id)
		c.pendMu.Unlock()
		return nil, err
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case codes, ok := <-ch:
		if !ok || len(codes) == 0 {
			return nil, errors.New(core.Tr("未收到 SUBACK", "SUBACK not received"))
		}
		rc := codes[0]
		if rc >= 0x80 {
			return nil, fmt.Errorf(core.Tr("订阅被拒绝: %s", "Subscription rejected: %s"), ReasonCodeName(rc, v5))
		}
		c.mu.Lock()
		c.subs[filter] = ClientSub{
			Filter:            filter,
			QoS:               rc,
			GrantedCode:       ReasonCodeName(rc, v5),
			NoLocal:           noLocal,
			RetainAsPublished: rap,
			RetainHandling:    retainHandling,
		}
		c.mu.Unlock()
		c.host.Emit("mqtt:subs", c.ListSubs())
		return map[string]any{"ok": true, "granted": ReasonCodeName(rc, v5)}, nil
	case <-timer.C:
		c.pendMu.Lock()
		delete(c.subAcks, id)
		c.pendMu.Unlock()
		return nil, errors.New(core.Tr("等待 SUBACK 超时", "Timed out waiting for SUBACK"))
	}
}

func (c *Client) Unsubscribe(filter string) (map[string]any, error) {
	c.mu.RLock()
	conn := c.conn
	v5 := c.v5
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("未连接至 MQTT Broker", "Not connected to MQTT broker"))
	}
	c.pendMu.Lock()
	id := c.allocPktID()
	ch := make(chan []byte, 1)
	c.unsubAcks[id] = ch
	c.pendMu.Unlock()
	if err := c.writeRaw(conn, EncodeUnsubscribe(v5, id, []string{filter}), PktUNSUBSCRIBE, &id, fmt.Sprintf(core.Tr("取消订阅 %s", "Unsubscribe %s"), filter), false); err != nil {
		return nil, err
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case _, ok := <-ch:
		if !ok {
			return nil, errors.New(core.Tr("未收到 UNSUBACK", "UNSUBACK not received"))
		}
		c.mu.Lock()
		delete(c.subs, filter)
		c.mu.Unlock()
		c.host.Emit("mqtt:subs", c.ListSubs())
		return map[string]any{"ok": true}, nil
	case <-timer.C:
		c.pendMu.Lock()
		delete(c.unsubAcks, id)
		c.pendMu.Unlock()
		return nil, errors.New(core.Tr("等待 UNSUBACK 超时", "Timed out waiting for UNSUBACK"))
	}
}

func (c *Client) pollLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-c.stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			connected := c.conn != nil
			c.mu.RUnlock()
			if !connected {
				continue
			}
			c.pollsMu.RLock()
			snap := make([]PollTask, len(c.polls))
			copy(snap, c.polls)
			c.pollsMu.RUnlock()
			changed := false
			for idx, task := range snap {
				if !task.Enabled {
					continue
				}
				if last, ok := lastRun[task.ID]; ok && now.Sub(last) < time.Duration(task.IntervalMs)*time.Millisecond {
					continue
				}
				lastRun[task.ID] = now
				res, err := c.Publish(task.Topic, []byte(task.Payload), byte(task.QoS), task.Retain, "", "")
				c.pollsMu.Lock()
				if idx < len(c.polls) && c.polls[idx].ID == task.ID {
					c.polls[idx].UpdatedAt = now.Format("15:04:05.000")
					if err != nil {
						c.polls[idx].LastError = err.Error()
						c.polls[idx].LastValue = ""
					} else {
						c.polls[idx].LastError = ""
						c.polls[idx].LastValue = fmt.Sprintf("OK (qos=%d) %v", task.QoS, res["reasonCode"])
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("mqtt:polls", c.ListPolls())
			}
		}
	}
}
