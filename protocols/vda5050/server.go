package vda5050

import (
	"encoding/hex"
	"encoding/json"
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

type subEntry struct {
	filter string
	qos    byte
}

type retainedMsg struct {
	topic     string
	payload   []byte
	qos       byte
	updatedAt string
}

type brokerClient struct {
	id              string
	conn            net.Conn
	remoteAddr      string
	clientID        string
	username        string
	keepAlive       uint16
	cleanSession    bool
	hasWill         bool
	willTopic       string
	willPayload     []byte
	willQoS         byte
	willRetain      bool
	connected       bool // CONNECT succeeded
	cleanDisconnect bool
	kickedForDup    bool
	subs            []subEntry
	agvKeys         map[string]bool
	mu              sync.Mutex
	writeMu         sync.Mutex
	nextPktID       atomic.Uint32
}

func (bc *brokerClient) writePacket(raw []byte) error {
	bc.writeMu.Lock()
	defer bc.writeMu.Unlock()
	_ = bc.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := bc.conn.Write(raw)
	_ = bc.conn.SetWriteDeadline(time.Time{})
	return err
}

func (bc *brokerClient) allocPktID() uint16 {
	v := bc.nextPktID.Add(1)
	id := uint16(v % 65535)
	if id == 0 {
		id = 1
	}
	return id
}

type fleetAGV struct {
	key             string
	iface           string
	majorVersion    string
	manufacturer    string
	serialNumber    string
	version         string
	clientID        string
	remoteAddr      string
	connectionState string
	lastSeen        string
	state           *StateMsg
	visualization   *VisualizationMsg
	factsheet       *FactsheetMsg
	lastOrder       *OrderMsg
	trail           []TrailPoint
}

// Server is an embedded MQTT 3.1.1 Broker + VDA 5050 v2.x Master Control.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu           sync.RWMutex
	cfg          ServerConfig
	running      bool
	ln           net.Listener
	listenAddr   string
	stopCh       chan struct{}
	clients      map[*brokerClient]bool
	byClientID   map[string]*brokerClient
	retained     map[string]retainedMsg
	agvs         map[string]*fleetAGV
	orderHistory []OrderRecord
	topicSeq     map[string]uint32
	connSeq      atomic.Uint64
	orderCount   atomic.Uint64
	actionCount  atomic.Uint64
	stateCount   atomic.Uint64
	lwtCount     atomic.Uint64
	wg           sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		cfg:        cfg,
		clients:    make(map[*brokerClient]bool),
		byClientID: make(map[string]*brokerClient),
		retained:   make(map[string]retainedMsg),
		agvs:       make(map[string]*fleetAGV),
		topicSeq:   make(map[string]uint32),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	cfg := s.cfg
	cfg.Users = append([]UserAccount(nil), s.cfg.Users...)
	s.mu.RUnlock()
	cfg.Governance = s.gov.GetConfig()
	return cfg
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.gov.SetConfig(cfg.Governance)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	g = core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(g)
	s.mu.Lock()
	s.cfg.Governance = g
	s.mu.Unlock()
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.orderCount.Store(0)
	s.actionCount.Store(0)
	s.stateCount.Store(0)
	s.lwtCount.Store(0)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("VDA 5050 监听 %s 失败: %w", "Failed to listen VDA 5050 on %s: %w"), addr, err)
	}
	ch := make(chan struct{})
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = ch
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln, ch)
	s.mu.Unlock()

	s.logSys("START", "", fmt.Sprintf(core.Tr("VDA 5050 内置 Broker+调度系统 已监听 TCP %s (%s/%s)", "VDA 5050 embedded Broker+MasterControl listening on TCP %s (%s/%s)"), s.listenAddr, s.cfg.InterfaceName, s.cfg.MajorVersion), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.ln
	ch := s.stopCh
	s.ln = nil
	s.stopCh = nil
	s.listenAddr = ""
	cs := make([]*brokerClient, 0, len(s.clients))
	for c := range s.clients {
		cs = append(cs, c)
	}
	s.clients = make(map[*brokerClient]bool)
	s.byClientID = make(map[string]*brokerClient)
	s.mu.Unlock()

	if ch != nil {
		close(ch)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range cs {
		_ = c.conn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", "", core.Tr("VDA 5050 服务端已停止", "VDA 5050 server stopped"), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				s.mu.RLock()
				running := s.running
				s.mu.RUnlock()
				if !running {
					return
				}
				continue
			}
		}
		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			_ = conn.Close()
			s.logSys("REJECT", remote, reason, true)
			continue
		}
		cid := fmt.Sprintf("vda-%d", s.connSeq.Add(1))
		bc := &brokerClient{
			id:         cid,
			conn:       conn,
			remoteAddr: remote,
			agvKeys:    make(map[string]bool),
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.clients[bc] = true
		s.gov.RegisterConn(cid, remote, "CONNECTING", func() { _ = conn.Close() })
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serveClient(bc, stopCh)
	}
}

func (s *Server) sleepInterruptible(d time.Duration, stopCh chan struct{}) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stopCh:
		return false
	case <-t.C:
		return true
	}
}

func (s *Server) checkInboundFault(op, target string, stopCh chan struct{}) (drop bool, errOutcome *core.FaultOutcome) {
	if d := s.gov.ResponseDelay(); d > 0 {
		if !s.sleepInterruptible(d, stopCh) {
			return true, nil
		}
	}
	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		return true, nil
	}
	if out, ok := s.gov.MatchFault(op, target); ok {
		switch out.Action {
		case core.FaultDelay:
			if !s.sleepInterruptible(out.Delay, stopCh) {
				return true, nil
			}
			return false, nil
		case core.FaultDrop:
			s.gov.IncDropped()
			return true, nil
		default:
			return false, &out
		}
	}
	return false, nil
}

func (s *Server) serveClient(bc *brokerClient, stopCh chan struct{}) {
	defer s.wg.Done()
	peer := bc.remoteAddr
	s.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("VDA 5050 客户端已连接: %s", "VDA 5050 client connected: %s"), peer), false)

	defer func() {
		s.mu.Lock()
		delete(s.clients, bc)
		if bc.clientID != "" && s.byClientID[bc.clientID] == bc {
			delete(s.byClientID, bc.clientID)
		}
		stillRunning := s.running
		s.mu.Unlock()

		s.gov.UnregisterConn(bc.id)
		_ = bc.conn.Close()

		// Fire MQTT Last Will on unexpected disconnect while server is running.
		if stillRunning && bc.connected && !bc.cleanDisconnect && !bc.kickedForDup && bc.hasWill && bc.willTopic != "" {
			s.lwtCount.Add(1)
			s.logSys("LWT", peer, fmt.Sprintf(core.Tr("客户端 %s 异常断开，触发遗嘱主题 %s", "Client %s dropped unexpectedly; publishing LWT %s"), bc.clientID, bc.willTopic), true)
			s.publishBrokerMessage(bc.willTopic, bc.willPayload, bc.willQoS, bc.willRetain, true)
			s.ingestVDA5050(bc, bc.willTopic, bc.willPayload)
		}
		s.logSys("DISCONNECT", peer, fmt.Sprintf(core.Tr("VDA 5050 客户端已断开: %s (%s)", "VDA 5050 client disconnected: %s (%s)"), peer, bc.clientID), false)
		s.emitSnapshot()
	}()

	for {
		if bc.keepAlive > 0 {
			timeout := time.Duration(bc.keepAlive) * 1500 * time.Millisecond
			if timeout < 1500*time.Millisecond {
				timeout = 1500 * time.Millisecond
			}
			_ = bc.conn.SetReadDeadline(time.Now().Add(timeout))
		} else {
			_ = bc.conn.SetReadDeadline(time.Time{})
		}

		hdr, body, raw, err := ReadPacket(bc.conn, maxMQTTPacketBytes)
		if err != nil {
			return
		}
		s.gov.IncRx(len(raw))
		s.gov.TouchConn(bc.id, len(raw), 0, false)

		ptype := hdr & 0xF0
		switch ptype {
		case 0x10: // CONNECT
			safeRaw := RedactConnectRaw(hdr, body)
			fields := DescribeMQTTFields(hdr, body)
			cp, derr := DecodeConnect(body)
			if derr != nil {
				s.gov.IncError()
				s.logRaw(core.DirRX, peer, "CONNECT", derr.Error(), safeRaw, fields, true)
				ack := EncodeConnack(false, 0x01)
				_ = bc.writePacket(ack)
				s.logRaw(core.DirTX, peer, "CONNACK", ConnackCodeText(0x01), ack, DescribeMQTTFields(ack[0], ack[2:]), true)
				return
			}
			sum := fmt.Sprintf("CONNECT clientId=%s keepAlive=%ds will=%t user=%s", cp.ClientID, cp.KeepAlive, cp.WillFlag, cp.Username)
			s.logRaw(core.DirRX, peer, "CONNECT", sum, safeRaw, fields, false)

			drop, fault := s.checkInboundFault("CONNECT", cp.ClientID+" "+peer, stopCh)
			if drop {
				return
			}
			if fault != nil {
				switch fault.Action {
				case core.FaultDisconnect:
					return
				case core.FaultErrorCode:
					rc := byte(0x05)
					if n, perr := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(fault.ErrorCode), "0x"), 16, 8); perr == nil && n > 0 {
						rc = byte(n)
					} else if n, perr := strconv.Atoi(fault.ErrorCode); perr == nil && n > 0 && n <= 5 {
						rc = byte(n)
					}
					ack := EncodeConnack(false, rc)
					_ = bc.writePacket(ack)
					s.gov.IncTx(len(ack))
					s.logRaw(core.DirTX, peer, "CONNACK", core.Tr("注入拒绝: ", "Injected reject: ")+ConnackCodeText(rc), ack, DescribeMQTTFields(ack[0], ack[2:]), true)
					return
				}
			}

			// Auth check (never log password!).
			if !s.authenticate(cp.Username, cp.Password) {
				s.gov.IncError()
				ack := EncodeConnack(false, 0x04)
				_ = bc.writePacket(ack)
				s.gov.IncTx(len(ack))
				s.gov.TouchConn(bc.id, 0, len(ack), true)
				s.logRaw(core.DirTX, peer, "CONNACK", ConnackCodeText(0x04), ack, DescribeMQTTFields(ack[0], ack[2:]), true)
				return
			}

			bc.clientID = cp.ClientID
			bc.username = cp.Username
			bc.keepAlive = cp.KeepAlive
			bc.cleanSession = cp.CleanSession
			bc.hasWill = cp.WillFlag
			bc.willTopic = cp.WillTopic
			bc.willPayload = cp.WillMessage
			bc.willQoS = cp.WillQoS
			bc.willRetain = cp.WillRetain
			bc.connected = true

			var old *brokerClient
			s.mu.Lock()
			if prev, exists := s.byClientID[bc.clientID]; exists && prev != bc {
				old = prev
				old.kickedForDup = true
			}
			s.byClientID[bc.clientID] = bc
			s.mu.Unlock()
			if old != nil {
				_ = old.conn.Close()
			}
			s.gov.SetConnIdentity(bc.id, bc.clientID)

			ack := EncodeConnack(false, 0x00)
			if err := bc.writePacket(ack); err != nil {
				return
			}
			s.gov.IncTx(len(ack))
			s.gov.TouchConn(bc.id, 0, len(ack), false)
			s.logRaw(core.DirTX, peer, "CONNACK", ConnackCodeText(0x00), ack, DescribeMQTTFields(ack[0], ack[2:]), false)
			s.emitSnapshot()

		case 0x30: // PUBLISH
			topic, payload, qos, retain, _, pktID, derr := DecodePublish(hdr, body)
			if derr != nil {
				s.gov.IncError()
				s.logRaw(core.DirRX, peer, "PUBLISH", derr.Error(), raw, DescribeMQTTFields(hdr, body), true)
				continue
			}
			fields := DescribeVDA5050PublishFields(hdr, body, topic, qos, retain, pktID, payload)
			ti, terr := ParseTopic(topic)
			subLabel := "PUBLISH"
			if terr == nil {
				subLabel = "PUB/" + ti.Subtopic
			}
			isErr := false
			if len(payload) > 0 && !json.Valid(payload) {
				isErr = true
			}
			s.logRaw(core.DirRX, topic, subLabel, fmt.Sprintf("%s (QoS=%d, retain=%t, %d B)", topic, qos, retain, len(payload)), raw, fields, isErr)
			s.gov.SetLastSummary(fmt.Sprintf("RX %s (%d B)", topic, len(payload)))

			faultOp := "PUBLISH"
			if terr == nil {
				faultOp = ti.Subtopic
			}
			drop, fault := s.checkInboundFault(faultOp, bc.clientID+" "+topic+" "+peer, stopCh)
			if drop {
				continue
			}
			if fault != nil && fault.Action == core.FaultDisconnect {
				return
			}

			// Handle QoS acks cleanly.
			if qos == 1 && pktID != nil {
				ack := EncodePacketID(pktPUBACK, *pktID)
				if err := bc.writePacket(ack); err == nil {
					s.gov.IncTx(len(ack))
					s.gov.TouchConn(bc.id, 0, len(ack), false)
					s.logRaw(core.DirTX, peer, "PUBACK", fmt.Sprintf("PUBACK id=%d", *pktID), ack, DescribeMQTTFields(ack[0], ack[2:]), false)
				}
			} else if qos == 2 && pktID != nil {
				rec := EncodePacketID(pktPUBREC, *pktID)
				if err := bc.writePacket(rec); err == nil {
					s.gov.IncTx(len(rec))
					s.gov.TouchConn(bc.id, 0, len(rec), false)
					s.logRaw(core.DirTX, peer, "PUBREC", fmt.Sprintf("PUBREC id=%d", *pktID), rec, DescribeMQTTFields(rec[0], rec[2:]), false)
				}
			}

			s.publishBrokerMessage(topic, payload, qos, retain, false)
			s.ingestVDA5050(bc, topic, payload)

		case 0x60: // PUBREL (QoS 2)
			id, err := DecodePacketID(body)
			if err == nil {
				s.logRaw(core.DirRX, peer, "PUBREL", fmt.Sprintf("PUBREL id=%d", id), raw, DescribeMQTTFields(hdr, body), false)
				comp := EncodePacketID(pktPUBCOMP, id)
				if werr := bc.writePacket(comp); werr == nil {
					s.gov.IncTx(len(comp))
					s.logRaw(core.DirTX, peer, "PUBCOMP", fmt.Sprintf("PUBCOMP id=%d", id), comp, DescribeMQTTFields(comp[0], comp[2:]), false)
				}
			}

		case 0x40, 0x50, 0x70: // PUBACK, PUBREC, PUBCOMP
			s.logRaw(core.DirRX, peer, PacketTypeName(hdr), fmt.Sprintf("%s (%d B)", PacketTypeName(hdr), len(raw)), raw, DescribeMQTTFields(hdr, body), false)
			if hdr&0xF0 == 0x50 {
				if id, err := DecodePacketID(body); err == nil {
					rel := EncodePacketID(pktPUBREL, id)
					if werr := bc.writePacket(rel); werr == nil {
						s.gov.IncTx(len(rel))
						s.logRaw(core.DirTX, peer, "PUBREL", fmt.Sprintf("PUBREL id=%d", id), rel, DescribeMQTTFields(rel[0], rel[2:]), false)
					}
				}
			}

		case 0x80: // SUBSCRIBE
			pktID, filters, derr := DecodeSubscribe(body)
			if derr != nil {
				s.gov.IncError()
				s.logRaw(core.DirRX, peer, "SUBSCRIBE", derr.Error(), raw, DescribeMQTTFields(hdr, body), true)
				continue
			}
			fNames := make([]string, 0, len(filters))
			for _, f := range filters {
				fNames = append(fNames, f.Filter)
			}
			s.logRaw(core.DirRX, peer, "SUBSCRIBE", fmt.Sprintf("SUBSCRIBE %s", strings.Join(fNames, ", ")), raw, DescribeMQTTFields(hdr, body), false)

			drop, fault := s.checkInboundFault("SUBSCRIBE", bc.clientID+" "+peer, stopCh)
			if drop {
				continue
			}
			if fault != nil && fault.Action == core.FaultDisconnect {
				return
			}

			codes := make([]byte, 0, len(filters))
			bc.mu.Lock()
			for _, f := range filters {
				if f.QoS > 2 {
					codes = append(codes, 0x80)
					continue
				}
				updated := false
				for i := range bc.subs {
					if bc.subs[i].filter == f.Filter {
						bc.subs[i].qos = f.QoS
						updated = true
						break
					}
				}
				if !updated {
					bc.subs = append(bc.subs, subEntry{filter: f.Filter, qos: f.QoS})
				}
				codes = append(codes, f.QoS)
			}
			bc.mu.Unlock()

			suback := EncodeSuback(pktID, codes)
			if err := bc.writePacket(suback); err == nil {
				s.gov.IncTx(len(suback))
				s.gov.TouchConn(bc.id, 0, len(suback), false)
				s.logRaw(core.DirTX, peer, "SUBACK", fmt.Sprintf("SUBACK id=%d (%d topics)", pktID, len(codes)), suback, DescribeMQTTFields(suback[0], bodySlice(suback)), false)
			}

			// Deliver matching retained messages per MQTT 3.1.1 §3.3.1.3.
			s.deliverRetained(bc, filters)

		case 0xA0: // UNSUBSCRIBE
			pktID, filters, derr := DecodeUnsubscribe(body)
			if derr != nil {
				s.gov.IncError()
				s.logRaw(core.DirRX, peer, "UNSUBSCRIBE", derr.Error(), raw, DescribeMQTTFields(hdr, body), true)
				continue
			}
			s.logRaw(core.DirRX, peer, "UNSUBSCRIBE", fmt.Sprintf("UNSUBSCRIBE %s", strings.Join(filters, ", ")), raw, DescribeMQTTFields(hdr, body), false)
			bc.mu.Lock()
			keep := bc.subs[:0]
			for _, sub := range bc.subs {
				rm := false
				for _, f := range filters {
					if sub.filter == f {
						rm = true
						break
					}
				}
				if !rm {
					keep = append(keep, sub)
				}
			}
			bc.subs = keep
			bc.mu.Unlock()
			unsuback := EncodePacketID(pktUNSUBACK, pktID)
			if err := bc.writePacket(unsuback); err == nil {
				s.gov.IncTx(len(unsuback))
				s.logRaw(core.DirTX, peer, "UNSUBACK", fmt.Sprintf("UNSUBACK id=%d", pktID), unsuback, DescribeMQTTFields(unsuback[0], unsuback[2:]), false)
			}

		case 0xC0: // PINGREQ
			s.logRaw(core.DirRX, peer, "PINGREQ", "MQTT PINGREQ", raw, DescribeMQTTFields(hdr, body), false)
			drop, fault := s.checkInboundFault("PINGREQ", bc.clientID+" "+peer, stopCh)
			if drop {
				continue
			}
			if fault != nil && fault.Action == core.FaultDisconnect {
				return
			}
			pr := []byte{pktPINGRESP, 0x00}
			if err := bc.writePacket(pr); err == nil {
				s.gov.IncTx(len(pr))
				s.gov.TouchConn(bc.id, 0, len(pr), false)
				s.logRaw(core.DirTX, peer, "PINGRESP", "MQTT PINGRESP", pr, DescribeMQTTFields(pr[0], nil), false)
			}

		case 0xE0: // DISCONNECT
			s.logRaw(core.DirRX, peer, "DISCONNECT", "MQTT DISCONNECT", raw, DescribeMQTTFields(hdr, body), false)
			bc.cleanDisconnect = true
			bc.hasWill = false
			return

		default:
			s.gov.IncError()
			s.logRaw(core.DirRX, peer, PacketTypeName(hdr), fmt.Sprintf(core.Tr("未处理的 MQTT 控制包 0x%02X", "Unhandled MQTT control packet 0x%02X"), hdr), raw, DescribeMQTTFields(hdr, body), true)
		}
	}
}

func (s *Server) authenticate(user, pass string) bool {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	if cfg.AllowAnonymous {
		return true
	}
	for _, u := range cfg.Users {
		if u.Username == user && u.Password == pass {
			return true
		}
	}
	return false
}

func (s *Server) deliverRetained(bc *brokerClient, filters []SubFilter) {
	s.mu.RLock()
	var matched []retainedMsg
	for _, rm := range s.retained {
		for _, f := range filters {
			if TopicMatch(f.Filter, rm.topic) {
				matched = append(matched, rm)
				break
			}
		}
	}
	s.mu.RUnlock()
	for _, rm := range matched {
		pkt := EncodePublish(rm.topic, rm.payload, 0, true, false, 0)
		if err := bc.writePacket(pkt); err == nil {
			s.gov.IncTx(len(pkt))
			s.gov.TouchConn(bc.id, 0, len(pkt), false)
			s.logRaw(core.DirTX, rm.topic, "PUBLISH(R)", fmt.Sprintf("%s (retained, %d B)", rm.topic, len(rm.payload)), pkt, DescribeVDA5050PublishFields(pkt[0], bodySlice(pkt), rm.topic, 0, true, nil, rm.payload), false)
		}
	}
}

func (s *Server) publishBrokerMessage(topic string, payload []byte, qos byte, retain bool, fromBroker bool) {
	now := time.Now().Format("15:04:05")
	s.mu.Lock()
	if retain {
		if len(payload) == 0 {
			delete(s.retained, topic)
		} else {
			cp := make([]byte, len(payload))
			copy(cp, payload)
			s.retained[topic] = retainedMsg{topic: topic, payload: cp, qos: qos, updatedAt: now}
		}
	}
	var targets []*brokerClient
	for c := range s.clients {
		c.mu.Lock()
		for _, sub := range c.subs {
			if TopicMatch(sub.filter, topic) {
				targets = append(targets, c)
				break
			}
		}
		c.mu.Unlock()
	}
	s.mu.Unlock()

	for _, c := range targets {
		outQoS := byte(0)
		var pid uint16
		if qos > 0 && fromBroker {
			outQoS = 1
			pid = c.allocPktID()
		}
		pkt := EncodePublish(topic, payload, outQoS, retain && fromBroker, false, pid)
		if err := c.writePacket(pkt); err == nil {
			s.gov.IncTx(len(pkt))
			s.gov.TouchConn(c.id, 0, len(pkt), false)
			if fromBroker {
				s.logRaw(core.DirTX, topic, "PUBLISH(LWT)", fmt.Sprintf("%s -> %s (%d B)", topic, c.clientID, len(payload)), pkt, DescribeVDA5050PublishFields(pkt[0], bodySlice(pkt), topic, outQoS, retain, optionalUint16(outQoS, pid), payload), false)
			}
		}
	}
}

func optionalUint16(qos byte, id uint16) *uint16 {
	if qos == 0 {
		return nil
	}
	v := id
	return &v
}

func (s *Server) ingestVDA5050(bc *brokerClient, topic string, payload []byte) {
	ti, err := ParseTopic(topic)
	if err != nil {
		return
	}
	key := ti.Manufacturer + "/" + ti.SerialNumber
	now := time.Now().Format("15:04:05")

	s.mu.Lock()
	agv, ok := s.agvs[key]
	if !ok {
		agv = &fleetAGV{
			key:             key,
			iface:           ti.InterfaceName,
			majorVersion:    ti.MajorVersion,
			manufacturer:    ti.Manufacturer,
			serialNumber:    ti.SerialNumber,
			connectionState: ConnOnline,
		}
		s.agvs[key] = agv
	}
	agv.lastSeen = now
	if bc != nil && ti.Subtopic != TopicConnection {
		agv.clientID = bc.clientID
		agv.remoteAddr = bc.remoteAddr
		bc.agvKeys[key] = true
	} else if bc != nil {
		agv.clientID = bc.clientID
		agv.remoteAddr = bc.remoteAddr
	}

	switch ti.Subtopic {
	case TopicConnection:
		var m ConnectionMsg
		if json.Unmarshal(payload, &m) == nil && m.ConnectionState != "" {
			agv.version = m.Version
			agv.connectionState = m.ConnectionState
			if bc != nil {
				s.gov.SetConnIdentity(bc.id, fmt.Sprintf("%s [%s]", agv.serialNumber, m.ConnectionState))
			}
		}
	case TopicState:
		var m StateMsg
		if json.Unmarshal(payload, &m) == nil {
			agv.version = m.Version
			agv.state = &m
			s.stateCount.Add(1)
			if m.AGVPosition != nil {
				appendTrail(agv, m.AGVPosition.X, m.AGVPosition.Y)
			}
			if bc != nil {
				s.gov.SetConnIdentity(bc.id, fmt.Sprintf("%s [%.0f%%]", agv.serialNumber, m.BatteryState.BatteryCharge))
			}
		}
	case TopicVisualization:
		var m VisualizationMsg
		if json.Unmarshal(payload, &m) == nil {
			if m.Version != "" {
				agv.version = m.Version
			}
			agv.visualization = &m
			if m.AGVPosition != nil {
				appendTrail(agv, m.AGVPosition.X, m.AGVPosition.Y)
			}
		}
	case TopicFactsheet:
		var m FactsheetMsg
		if json.Unmarshal(payload, &m) == nil {
			agv.version = m.Version
			agv.factsheet = &m
		}
	}
	s.mu.Unlock()
	s.emitSnapshot()
}

func appendTrail(agv *fleetAGV, x, y float64) {
	if n := len(agv.trail); n > 0 {
		last := agv.trail[n-1]
		if last.X == x && last.Y == y {
			return
		}
	}
	agv.trail = append(agv.trail, TrailPoint{X: x, Y: y})
	if len(agv.trail) > 120 {
		agv.trail = agv.trail[len(agv.trail)-120:]
	}
}

func (s *Server) nextHeaderID(topic string) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.topicSeq[topic] + 1
	s.topicSeq[topic] = id
	return id
}

func (s *Server) dispatchMasterPublish(topic, faultOp, agvKey string, payload []byte, qos byte, retain bool, summary string) error {
	s.mu.RLock()
	running := s.running
	stopCh := s.stopCh
	s.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("VDA 5050 服务端未启动", "VDA 5050 server is not running"))
	}

	if d := s.gov.ResponseDelay(); d > 0 && stopCh != nil {
		if !s.sleepInterruptible(d, stopCh) {
			return errors.New(core.Tr("服务端正在停止", "Server is stopping"))
		}
	}
	if s.gov.IsOpDisabled(faultOp) {
		s.gov.IncDropped()
		s.logSys("DISABLED", topic, fmt.Sprintf(core.Tr("指令 %s 已被禁用，已丢弃", "Operation %s is disabled; dropped"), faultOp), true)
		return fmt.Errorf(core.Tr("指令 %s 已被禁用", "Operation %s is disabled"), faultOp)
	}

	outPayload := payload
	var faultAction string
	if out, ok := s.gov.MatchFault(faultOp, agvKey+" "+topic); ok {
		faultAction = out.Action
		switch out.Action {
		case core.FaultDelay:
			if stopCh != nil && !s.sleepInterruptible(out.Delay, stopCh) {
				return errors.New(core.Tr("服务端正在停止", "Server is stopping"))
			}
		case core.FaultDrop:
			s.gov.IncDropped()
			pkt := EncodePublish(topic, payload, qos, retain, false, 0)
			s.logRaw(core.DirTX, topic, "DROP/"+faultOp, core.Tr("故障注入丢包: ", "Fault injected drop: ")+summary, pkt, DescribeVDA5050PublishFields(pkt[0], bodySlice(pkt), topic, qos, retain, nil, payload), true)
			return nil
		case core.FaultErrorCode:
			outPayload = []byte(`{"headerId":0,"corrupted":`)
		}
	}

	// Collect matching subscribers.
	s.mu.RLock()
	var targets []*brokerClient
	for c := range s.clients {
		c.mu.Lock()
		for _, sub := range c.subs {
			if TopicMatch(sub.filter, topic) {
				targets = append(targets, c)
				break
			}
		}
		c.mu.Unlock()
	}
	s.mu.RUnlock()

	if faultAction == core.FaultDisconnect {
		for _, c := range targets {
			_ = c.conn.Close()
		}
		s.logSys("FAULT", topic, core.Tr("故障注入断开目标 AGV 连接", "Fault injected disconnect on target AGV"), true)
		return nil
	}

	var logPkt []byte
	for _, c := range targets {
		var pid uint16
		if qos > 0 {
			pid = c.allocPktID()
		}
		pkt := EncodePublish(topic, outPayload, qos, retain, false, pid)
		if faultAction == core.FaultTruncate {
			pkt = core.ApplyFrameFault(core.FaultTruncate, pkt)
		}
		logPkt = pkt
		if err := c.writePacket(pkt); err == nil {
			s.gov.IncTx(len(pkt))
			s.gov.TouchConn(c.id, 0, len(pkt), faultAction != "")
		}
	}
	if len(logPkt) == 0 {
		logPkt = EncodePublish(topic, outPayload, qos, retain, false, 0)
		if faultAction == core.FaultTruncate {
			logPkt = core.ApplyFrameFault(core.FaultTruncate, logPkt)
		}
		s.gov.IncTx(len(logPkt))
	}

	isErr := faultAction == core.FaultErrorCode || faultAction == core.FaultTruncate
	label := "PUB/" + faultOp
	if faultAction != "" {
		label = "FAULT/" + faultOp
	}
	s.logRaw(core.DirTX, topic, label, summary, logPkt, DescribeVDA5050PublishFields(logPkt[0], bodySlice(logPkt), topic, qos, retain, nil, outPayload), isErr)
	s.gov.SetLastSummary(fmt.Sprintf("TX %s", summary))
	return nil
}

func bodySlice(raw []byte) []byte {
	if len(raw) <= 2 {
		return nil
	}
	pos := 1
	for pos < len(raw) && pos <= 4 {
		b := raw[pos]
		pos++
		if b&0x80 == 0 {
			break
		}
	}
	if pos >= len(raw) {
		return nil
	}
	return raw[pos:]
}

func (s *Server) recordHistory(rec OrderRecord) {
	s.mu.Lock()
	s.orderHistory = append([]OrderRecord{rec}, s.orderHistory...)
	if len(s.orderHistory) > 100 {
		s.orderHistory = s.orderHistory[:100]
	}
	s.mu.Unlock()
}

// SendOrder validates and dispatches a VDA 5050 order to a target AGV.
func (s *Server) SendOrder(req SendOrderReq) (OrderMsg, error) {
	cfg := s.GetConfig()
	iface := req.InterfaceName
	if iface == "" {
		iface = cfg.InterfaceName
	}
	major := req.MajorVersion
	if major == "" {
		major = cfg.MajorVersion
	}
	mfr := strings.TrimSpace(req.Manufacturer)
	sn := strings.TrimSpace(req.SerialNumber)
	if mfr == "" || sn == "" {
		return OrderMsg{}, errors.New(core.Tr("缺少目标 AGV 的 manufacturer 或 serialNumber", "Missing target AGV manufacturer or serialNumber"))
	}
	orderID := strings.TrimSpace(req.OrderID)
	if orderID == "" {
		orderID = fmt.Sprintf("ORD-%d", time.Now().Unix()%100000)
	}
	nodes := req.Nodes
	for i := range nodes {
		if nodes[i].Actions == nil {
			nodes[i].Actions = []Action{}
		}
	}
	edges := req.Edges
	for i := range edges {
		if edges[i].Actions == nil {
			edges[i].Actions = []Action{}
		}
	}

	topic := BuildTopic(iface, major, mfr, sn, TopicOrder)
	msg := OrderMsg{
		Header: Header{
			HeaderID:     s.nextHeaderID(topic),
			Timestamp:    FormatTimestamp(time.Now()),
			Version:      cfg.Version,
			Manufacturer: mfr,
			SerialNumber: sn,
		},
		OrderID:       orderID,
		OrderUpdateID: req.OrderUpdateID,
		ZoneSetID:     req.ZoneSetID,
		Nodes:         nodes,
		Edges:         edges,
	}
	if err := ValidateOrder(msg); err != nil {
		return OrderMsg{}, err
	}
	payload, err := json.Marshal(msg)
	if err != nil {
		return OrderMsg{}, err
	}
	agvKey := mfr + "/" + sn
	sum := fmt.Sprintf("order %s (upd=%d, nodes=%d, edges=%d) -> %s", msg.OrderID, msg.OrderUpdateID, len(msg.Nodes), len(msg.Edges), agvKey)
	if err := s.dispatchMasterPublish(topic, TopicOrder, agvKey, payload, 0, false, sum); err != nil {
		return OrderMsg{}, err
	}
	s.orderCount.Add(1)
	s.mu.Lock()
	if agv, ok := s.agvs[agvKey]; ok {
		cp := msg
		agv.lastOrder = &cp
	}
	s.mu.Unlock()
	s.recordHistory(OrderRecord{
		Time:          time.Now().Format("15:04:05"),
		AGVKey:        agvKey,
		Topic:         topic,
		Kind:          TopicOrder,
		OrderID:       msg.OrderID,
		OrderUpdateID: msg.OrderUpdateID,
		Summary:       sum,
		PayloadJSON:   string(payload),
	})
	s.emitSnapshot()
	return msg, nil
}

// SendInstantAction validates and dispatches an instantAction message to a target AGV.
func (s *Server) SendInstantAction(req SendInstantActionReq) (InstantActionsMsg, error) {
	cfg := s.GetConfig()
	iface := req.InterfaceName
	if iface == "" {
		iface = cfg.InterfaceName
	}
	major := req.MajorVersion
	if major == "" {
		major = cfg.MajorVersion
	}
	mfr := strings.TrimSpace(req.Manufacturer)
	sn := strings.TrimSpace(req.SerialNumber)
	if mfr == "" || sn == "" {
		return InstantActionsMsg{}, errors.New(core.Tr("缺少目标 AGV 的 manufacturer 或 serialNumber", "Missing target AGV manufacturer or serialNumber"))
	}
	actionType := strings.TrimSpace(req.ActionType)
	if actionType == "" {
		return InstantActionsMsg{}, errors.New(core.Tr("缺少 actionType", "Missing actionType"))
	}
	actionID := strings.TrimSpace(req.ActionID)
	if actionID == "" {
		actionID = fmt.Sprintf("act-%s-%d", actionType, time.Now().UnixMilli()%100000)
	}
	bt := strings.TrimSpace(req.BlockingType)
	if bt == "" {
		bt = BlockNone
	}
	topic := BuildTopic(iface, major, mfr, sn, TopicInstantActions)
	msg := InstantActionsMsg{
		Header: Header{
			HeaderID:     s.nextHeaderID(topic),
			Timestamp:    FormatTimestamp(time.Now()),
			Version:      cfg.Version,
			Manufacturer: mfr,
			SerialNumber: sn,
		},
		Actions: []Action{{
			ActionID:          actionID,
			ActionType:        actionType,
			ActionDescription: req.ActionDesc,
			BlockingType:      bt,
			ActionParameters:  req.ActionParameters,
		}},
	}
	if err := ValidateInstantActions(msg); err != nil {
		return InstantActionsMsg{}, err
	}
	payload, err := json.Marshal(msg)
	if err != nil {
		return InstantActionsMsg{}, err
	}
	agvKey := mfr + "/" + sn
	sum := fmt.Sprintf("instantAction %s (id=%s) -> %s", actionType, actionID, agvKey)
	if err := s.dispatchMasterPublish(topic, TopicInstantActions, agvKey, payload, 0, false, sum); err != nil {
		return InstantActionsMsg{}, err
	}
	s.actionCount.Add(1)
	s.recordHistory(OrderRecord{
		Time:        time.Now().Format("15:04:05"),
		AGVKey:      agvKey,
		Topic:       topic,
		Kind:        TopicInstantActions,
		Summary:     sum,
		PayloadJSON: string(payload),
	})
	s.emitSnapshot()
	return msg, nil
}

// SendRawPublish broadcasts an arbitrary payload to a topic from the broker.
func (s *Server) SendRawPublish(topic, payload string, qos byte, retain bool) error {
	if strings.TrimSpace(topic) == "" {
		return errors.New(core.Tr("主题不能为空", "Topic cannot be empty"))
	}
	if qos > 1 {
		qos = 1
	}
	return s.dispatchMasterPublish(topic, "PUBLISH", topic, []byte(payload), qos, retain, fmt.Sprintf("raw %s (%d B)", topic, len(payload)))
}

func (s *Server) RemoveAGV(key string) {
	s.mu.Lock()
	delete(s.agvs, key)
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) SnapshotMap() map[string]any {
	govStats, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	agvList := make([]FleetAGVView, 0, len(s.agvs))
	onlineCount := 0
	brokenCount := 0
	for _, a := range s.agvs {
		if a.connectionState == ConnOnline {
			onlineCount++
		} else if a.connectionState == ConnBroken {
			brokenCount++
		}
		trail := append([]TrailPoint(nil), a.trail...)
		if trail == nil {
			trail = []TrailPoint{}
		}
		agvList = append(agvList, FleetAGVView{
			Key:             a.key,
			InterfaceName:   a.iface,
			MajorVersion:    a.majorVersion,
			Manufacturer:    a.manufacturer,
			SerialNumber:    a.serialNumber,
			Version:         a.version,
			ClientID:        a.clientID,
			RemoteAddr:      a.remoteAddr,
			ConnectionState: a.connectionState,
			LastSeen:        a.lastSeen,
			State:           a.state,
			Visualization:   a.visualization,
			Factsheet:       a.factsheet,
			LastOrder:       a.lastOrder,
			Trail:           trail,
		})
	}
	sort.Slice(agvList, func(i, j int) bool { return agvList[i].Key < agvList[j].Key })

	retList := make([]RetainedView, 0, len(s.retained))
	for _, rm := range s.retained {
		retList = append(retList, RetainedView{
			Topic:     rm.topic,
			Payload:   string(rm.payload),
			QoS:       rm.qos,
			UpdatedAt: rm.updatedAt,
		})
	}
	sort.Slice(retList, func(i, j int) bool { return retList[i].Topic < retList[j].Topic })

	hist := append([]OrderRecord(nil), s.orderHistory...)
	if hist == nil {
		hist = []OrderRecord{}
	}
	listenAddr := s.listenAddr
	running := s.running
	s.mu.RUnlock()

	return map[string]any{
		"running":    running,
		"listenAddr": listenAddr,
		"config":     s.GetConfig(),
		"stats": map[string]any{
			"startedAt":     govStats.StartedAt,
			"uptimeSec":     govStats.UptimeSec,
			"activeConns":   govStats.ActiveConns,
			"totalRx":       govStats.TotalRx,
			"totalTx":       govStats.TotalTx,
			"rxBytes":       govStats.RxBytes,
			"txBytes":       govStats.TxBytes,
			"totalErrors":   govStats.TotalErrors,
			"droppedFrames": govStats.DroppedFrames,
			"rejectedConns": govStats.RejectedConns,
			"faultHits":     govStats.FaultHits,
			"lastSummary":   govStats.LastSummary,
			"agvCount":      len(agvList),
			"onlineCount":   onlineCount,
			"brokenCount":   brokenCount,
			"ordersSent":    s.orderCount.Load(),
			"actionsSent":   s.actionCount.Load(),
			"statesRecv":    s.stateCount.Load(),
			"lwtFired":      s.lwtCount.Load(),
			"retainedCount": len(retList),
		},
		"conns":    conns,
		"agvs":     agvList,
		"retained": retList,
		"history":  hist,
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("vda5050:server", s.SnapshotMap())
	}
}

func (s *Server) logRaw(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if s.host == nil {
		return
	}
	hx := ""
	if len(raw) > 0 {
		hx = strings.ToUpper(hex.EncodeToString(raw))
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    hx,
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logSys(fc, peer, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}
