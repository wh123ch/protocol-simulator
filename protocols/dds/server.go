package dds

import (
	"encoding/binary"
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

type TopicConfig struct {
	Name        string    `json:"name"`
	TypeName    string    `json:"typeName"`
	WriterIdx   uint32    `json:"writerIdx"`
	QoS         QoSPolicy `json:"qos"`
	SampleValue string    `json:"sampleValue"`
	NumericVal  float64   `json:"numericVal"`
}

type ServerConfig struct {
	Host            string                `json:"host"`
	Port            int                   `json:"port"`
	Transport       string                `json:"transport"` // Always "udp" per OMG DDSI-RTPS v2.5
	DomainID        int                   `json:"domainId"`
	ParticipantID   int                   `json:"participantId"`
	MulticastGroup  string                `json:"multicastGroup"`
	EnableMulticast bool                  `json:"enableMulticast"`
	LeaseSec        int                   `json:"leaseSec"`
	SPDPIntervalMs  int                   `json:"spdpIntervalMs"`
	HBIntervalMs    int                   `json:"hbIntervalMs"`
	Topics          []TopicConfig         `json:"topics"`
	Governance      core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Transport:       "udp",
		DomainID:        DefaultDomainID,
		ParticipantID:   0,
		MulticastGroup:  DefaultMulticastIP,
		EnableMulticast: true,
		LeaseSec:        20,
		SPDPIntervalMs:  3000,
		HBIntervalMs:    2000,
		Topics: []TopicConfig{
			{
				Name:        "sensors/temperature",
				TypeName:    "TemperatureMsg",
				WriterIdx:   1,
				QoS:         QoSPolicy{Reliability: "RELIABLE", Durability: "TRANSIENT_LOCAL", HistoryKind: "KEEP_LAST", HistoryDepth: 10, Liveliness: "AUTOMATIC", Ownership: "SHARED", DeadlineMs: 5000},
				SampleValue: `{"unit":"C","val":24.5}`,
				NumericVal:  24.5,
			},
			{
				Name:        "sensors/pressure",
				TypeName:    "PressureMsg",
				WriterIdx:   2,
				QoS:         QoSPolicy{Reliability: "RELIABLE", Durability: "VOLATILE", HistoryKind: "KEEP_LAST", HistoryDepth: 10, Liveliness: "AUTOMATIC", Ownership: "SHARED", DeadlineMs: 5000},
				SampleValue: `{"unit":"kPa","val":101.3}`,
				NumericVal:  101.3,
			},
			{
				Name:        "motor/status",
				TypeName:    "MotorStatus",
				WriterIdx:   3,
				QoS:         QoSPolicy{Reliability: "BEST_EFFORT", Durability: "VOLATILE", HistoryKind: "KEEP_LAST", HistoryDepth: 5, Liveliness: "AUTOMATIC", Ownership: "SHARED", DeadlineMs: 2000},
				SampleValue: `{"rpm":1450,"ok":true}`,
				NumericVal:  1450,
			},
			{
				Name:        "alarm/event",
				TypeName:    "AlarmEvent",
				WriterIdx:   4,
				QoS:         QoSPolicy{Reliability: "RELIABLE", Durability: "TRANSIENT_LOCAL", HistoryKind: "KEEP_ALL", HistoryDepth: 50, Liveliness: "AUTOMATIC", Ownership: "SHARED", DeadlineMs: 10000},
				SampleValue: `{"level":"INFO","msg":"系统运行正常"}`,
			},
		},
		Governance: core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "udp"
	if c.DomainID < 0 || c.DomainID > 232 {
		c.DomainID = 0
	}
	if c.ParticipantID < 0 || c.ParticipantID > 119 {
		c.ParticipantID = 0
	}
	if strings.TrimSpace(c.MulticastGroup) == "" {
		c.MulticastGroup = DefaultMulticastIP
	}
	if c.LeaseSec < 3 {
		c.LeaseSec = 20
	}
	if c.SPDPIntervalMs < 500 {
		c.SPDPIntervalMs = 3000
	}
	if c.HBIntervalMs < 500 {
		c.HBIntervalMs = 2000
	}
	if len(c.Topics) == 0 {
		c.Topics = DefaultServerConfig().Topics
	}
	for i := range c.Topics {
		if c.Topics[i].WriterIdx == 0 {
			c.Topics[i].WriterIdx = uint32(i + 1)
		}
		if c.Topics[i].QoS.HistoryDepth <= 0 {
			c.Topics[i].QoS.HistoryDepth = 10
		}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

type cachedSample struct {
	sn       uint64
	payload  []byte
	disposed bool
	ts       time.Time
}

type topicState struct {
	cfg     TopicConfig
	nextSN  uint64
	hbCount uint32
	cache   []cachedSample
}

type PeerParticipant struct {
	GuidPrefix string `json:"guidPrefix"`
	Addr       string `json:"addr"`
	Version    string `json:"version"`
	VendorID   string `json:"vendorId"`
	LeaseSec   int    `json:"leaseSec"`
	LastSeen   string `json:"lastSeen"`
	lastTs     time.Time
	udpAddr    *net.UDPAddr
}

type DiscoveredEndpoint struct {
	Kind       string    `json:"kind"` // reader | writer
	GUID       string    `json:"guid"`
	Topic      string    `json:"topic"`
	TypeName   string    `json:"typeName"`
	QoS        QoSPolicy `json:"qos"`
	Compat     string    `json:"compat"`
	Addr       string    `json:"addr"`
	LastSeen   string    `json:"lastSeen"`
	guidPrefix [12]byte
	entityID   [4]byte
	udpAddr    *net.UDPAddr
}

type SampleRecord struct {
	Time     string `json:"time"`
	Dir      string `json:"dir"`
	Topic    string `json:"topic"`
	SN       uint64 `json:"sn"`
	Peer     string `json:"peer"`
	Status   string `json:"status"`
	Payload  string `json:"payload"`
}

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu        sync.RWMutex
	cfg       ServerConfig
	prefix    [12]byte
	running   bool
	conn      *net.UDPConn
	mconn     *net.UDPConn
	stopCh    chan struct{}
	wg        sync.WaitGroup
	topics    map[string]*topicState
	peers     map[string]*PeerParticipant
	endpoints map[string]*DiscoveredEndpoint
	samples   []SampleRecord
	badMagic  atomic.Uint64
	qosErrors atomic.Uint64
	retrans   atomic.Uint64
	spdpSeq   uint64
	sedpSeq   uint64
	simTick   uint64
	simCur    map[string]float64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:      host,
		gov:       core.NewServerGov(cfg.Governance),
		cfg:       cfg,
		prefix:    NewGuidPrefix(byte(cfg.ParticipantID)),
		topics:    make(map[string]*topicState),
		peers:     make(map[string]*PeerParticipant),
		endpoints: make(map[string]*DiscoveredEndpoint),
		simCur:    make(map[string]float64),
	}
	s.initTopicsLocked(cfg.Topics)
	return s
}

func (s *Server) initTopicsLocked(list []TopicConfig) {
	next := make(map[string]*topicState, len(list))
	for _, tc := range list {
		if old, ok := s.topics[tc.Name]; ok {
			old.cfg = tc
			next[tc.Name] = old
		} else {
			ts := &topicState{cfg: tc, nextSN: 1}
			// Seed initial sample for TRANSIENT_LOCAL topics so late joiners get data immediately.
			if strings.EqualFold(tc.QoS.Durability, "TRANSIENT_LOCAL") {
				ts.cache = append(ts.cache, cachedSample{
					sn:      1,
					payload: WrapCDRPayload([]byte(tc.SampleValue)),
					ts:      time.Now(),
				})
				ts.nextSN = 2
			}
			next[tc.Name] = ts
		}
	}
	s.topics = next
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.cfg
	out.Governance = s.gov.GetConfig()
	out.Topics = append([]TopicConfig(nil), s.cfg.Topics...)
	return out
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
	}
	s.cfg = cfg
	s.initTopicsLocked(cfg.Topics)
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("DDS 服务端已在运行", "DDS server is already running"))
	}
	s.cfg = cfg
	s.prefix = NewGuidPrefix(byte(cfg.ParticipantID))
	s.gov.SetConfig(cfg.Governance)
	s.initTopicsLocked(cfg.Topics)
	s.peers = make(map[string]*PeerParticipant)
	s.endpoints = make(map[string]*DiscoveredEndpoint)

	addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	uaddr, err := net.ResolveUDPAddr("udp4", addrStr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	conn, err := net.ListenUDP("udp4", uaddr)
	if err != nil {
		s.mu.Unlock()
		s.logSys("ERROR", fmt.Sprintf(core.Tr("UDP 监听 %s 失败: %v", "UDP listen on %s failed: %v"), addrStr, err), true)
		return err
	}
	s.conn = conn
	s.running = true
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.gov.MarkStarted()

	var mconn *net.UDPConn
	var mcastWarn string
	if cfg.EnableMulticast && cfg.Host != "127.0.0.1" {
		maddr, merr := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.MulticastGroup, strconv.Itoa(cfg.Port)))
		if merr == nil {
			if mc, lerr := net.ListenMulticastUDP("udp4", nil, maddr); lerr == nil {
				mconn = mc
				s.mconn = mc
			} else {
				mcastWarn = fmt.Sprintf(core.Tr("加入组播 %s:%d 失败（已降级单播）: %v", "Failed to join multicast %s:%d (fallback to unicast): %v"), cfg.MulticastGroup, cfg.Port, lerr)
			}
		}
	}
	s.wg.Add(2)
	if mconn != nil {
		s.wg.Add(1)
	}
	s.mu.Unlock()

	if mcastWarn != "" {
		s.logSys("WARN", mcastWarn, false)
	}

	s.logSys("START", fmt.Sprintf(core.Tr("DDS/RTPS 2.5 服务启动，监听 udp://%s (Domain=%d Participant=%d)", "DDS/RTPS 2.5 server started, listening on udp://%s (Domain=%d Participant=%d)"), conn.LocalAddr().String(), cfg.DomainID, cfg.ParticipantID), false)
	go s.readLoop(conn, stopCh)
	if mconn != nil {
		go s.readLoop(mconn, stopCh)
	}
	go s.housekeepLoop(stopCh)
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
	stopCh := s.stopCh
	conn := s.conn
	mconn := s.mconn
	s.conn, s.mconn = nil, nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if mconn != nil {
		_ = mconn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("DDS/RTPS 服务已停止", "DDS/RTPS server stopped"), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.conn != nil {
		return "udp://" + s.conn.LocalAddr().String()
	}
	return fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.badMagic.Store(0)
	s.qosErrors.Store(0)
	s.retrans.Store(0)
	s.emitSnapshot()
}

func (s *Server) readLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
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
		raw := append([]byte(nil), buf[:n]...)
		s.handleDatagram(raw, raddr)
	}
}

func (s *Server) handleDatagram(raw []byte, raddr *net.UDPAddr) {
	peer := raddr.String()
	msg, err := DecodeMessage(raw)
	if err != nil {
		s.badMagic.Add(1)
		s.gov.IncError()
		s.gov.TouchPeer(peer, len(raw), 0, true)
		s.logFrame(core.DirRX, peer, "BAD", err.Error(), raw, true)
		return
	}
	if msg.Header.GuidPrefix == s.prefix {
		return // ignore own multicast echo
	}
	s.gov.IncRx(len(raw))
	s.gov.TouchPeer(peer, len(raw), 0, false)
	s.logFrame(core.DirRX, peer, "RTPS", msgSummary(msg), raw, false)

	for _, sm := range msg.Submessages {
		opKey := subOpKey(sm.ID)
		if s.gov.IsOpDisabled(opKey) {
			s.gov.IncDropped()
			s.logSys("DISABLED", fmt.Sprintf(core.Tr("子消息 %s 已被禁用，已忽略", "Submessage %s is disabled, ignored"), opKey), true)
			continue
		}
		if delay := s.gov.ResponseDelay(); delay > 0 {
			time.Sleep(delay)
		}
		fo, hit := s.gov.MatchFault(opKey, peer)
		if hit {
			s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常注入规则 %s: op=%s action=%s", "Fault rule %s matched: op=%s action=%s"), fo.RuleID, opKey, fo.Action), true)
			switch fo.Action {
			case core.FaultDelay:
				time.Sleep(fo.Delay)
			case core.FaultDrop:
				s.gov.IncDropped()
				continue
			case core.FaultErrorCode:
				gap := EncodeMessage(s.prefix, MakeGap(EntityIDUnknown, UserWriterEntityID(1), 1, nil))
				s.sendTo(raddr, gap, "GAP-FAULT", core.Tr("异常注入: 发送 GAP", "Fault injection: sent GAP"), true)
				continue
			}
		}
		s.handleSubmessage(msg.Header, sm, raddr, fo)
	}
}

func subOpKey(id byte) string {
	switch id {
	case SubData:
		return "DATA"
	case SubHeartbeat:
		return "HEARTBEAT"
	case SubAckNack:
		return "ACKNACK"
	case SubGap:
		return "GAP"
	case SubInfoTS:
		return "INFO_TS"
	case SubInfoDST:
		return "INFO_DST"
	default:
		return fmt.Sprintf("0x%02X", id)
	}
}

func (s *Server) handleSubmessage(hdr Header, sm Submessage, raddr *net.UDPAddr, fo core.FaultOutcome) {
	switch sm.ID {
	case SubData:
		if len(sm.Body) < 20 {
			return
		}
		var rid, wid [4]byte
		copy(rid[:], sm.Body[4:8])
		copy(wid[:], sm.Body[8:12])
		sn := decodeSN(sm.Body[12:20])
		octInline := int(binary.LittleEndian.Uint16(sm.Body[2:4]))
		off := 4 + octInline
		if off > len(sm.Body) {
			off = 20
		}
		var statusInfo uint32
		if sm.Flags&FlagQos != 0 && off < len(sm.Body) {
			if ps, _, used, err := parseParameterListEnd(sm.Body[off:]); err == nil {
				for _, p := range ps {
					if p.ID == PIDStatusInfo && len(p.Val) >= 4 {
						statusInfo = binary.BigEndian.Uint32(p.Val[0:4])
					}
				}
				off += used
			}
		}
		payload := []byte(nil)
		if off < len(sm.Body) {
			payload = sm.Body[off:]
		}
		switch wid {
		case EntityIDSPDPWriter:
			s.handleSPDP(hdr, payload, raddr, fo)
		case EntityIDSEDPPubW:
			s.handleSEDP("writer", hdr, payload, raddr, fo)
		case EntityIDSEDPSubW:
			s.handleSEDP("reader", hdr, payload, raddr, fo)
		default:
			s.handleUserData(hdr, wid, sn, statusInfo, payload, raddr)
		}

	case SubAckNack:
		if len(sm.Body) < 20 {
			return
		}
		var rid, wid [4]byte
		copy(rid[:], sm.Body[0:4])
		copy(wid[:], sm.Body[4:8])
		sns, _, err := decodeSNSet(sm.Body[8:])
		if err != nil {
			return
		}
		s.handleAckNack(wid, rid, sns, raddr, fo)
	}
}

func (s *Server) handleSPDP(hdr Header, payload []byte, raddr *net.UDPAddr, fo core.FaultOutcome) {
	ps, _, err := parseParameterList(payload)
	if err != nil {
		return
	}
	lease := 20
	for _, p := range ps {
		if p.ID == PIDParticipantLeaseDur && len(p.Val) >= 4 {
			lease = int(binary.LittleEndian.Uint32(p.Val[0:4]))
		}
	}
	pfxHex := strings.ToUpper(hex.EncodeToString(hdr.GuidPrefix[:]))
	s.mu.Lock()
	_, existed := s.peers[pfxHex]
	s.peers[pfxHex] = &PeerParticipant{
		GuidPrefix: pfxHex,
		Addr:       raddr.String(),
		Version:    fmt.Sprintf("%d.%d", hdr.Major, hdr.Minor),
		VendorID:   fmt.Sprintf("0x%02X%02X", hdr.VendorID[0], hdr.VendorID[1]),
		LeaseSec:   lease,
		LastSeen:   time.Now().Format("15:04:05"),
		lastTs:     time.Now(),
		udpAddr:    raddr,
	}
	s.mu.Unlock()
	s.gov.SetPeerIdentity(raddr.String(), "Guid="+pfxHex[:8])
	if !existed {
		s.logSys("DISCOVER", fmt.Sprintf(core.Tr("SPDP 发现远程参与者 %s (%s)", "SPDP discovered remote participant %s (%s)"), pfxHex[:12], raddr.String()), false)
	}
	// Reply with our SPDP + SEDP publication announcements
	s.sendSPDPTo(raddr, fo)
	s.sendAllSEDPTo(raddr, fo)
	s.emitSnapshot()
}

func (s *Server) handleSEDP(kind string, hdr Header, payload []byte, raddr *net.UDPAddr, fo core.FaultOutcome) {
	ps, _, err := parseParameterList(payload)
	if err != nil {
		return
	}
	ep := &DiscoveredEndpoint{
		Kind:       kind,
		QoS:        DefaultQoS(),
		Addr:       raddr.String(),
		LastSeen:   time.Now().Format("15:04:05"),
		guidPrefix: hdr.GuidPrefix,
		udpAddr:    raddr,
	}
	for _, p := range ps {
		switch p.ID {
		case PIDEndpointGUID:
			if len(p.Val) >= 16 {
				copy(ep.guidPrefix[:], p.Val[0:12])
				copy(ep.entityID[:], p.Val[12:16])
			}
		case PIDTopicName:
			ep.Topic = decodeCDRString(p.Val)
		case PIDTypeName:
			ep.TypeName = decodeCDRString(p.Val)
		case PIDReliability:
			if len(p.Val) >= 4 && binary.LittleEndian.Uint32(p.Val[0:4]) == ReliabilityBestEffort {
				ep.QoS.Reliability = "BEST_EFFORT"
			} else {
				ep.QoS.Reliability = "RELIABLE"
			}
		case PIDDurability:
			if len(p.Val) >= 4 {
				ep.QoS.Durability = map[uint32]string{0: "VOLATILE", 1: "TRANSIENT_LOCAL", 2: "TRANSIENT", 3: "PERSISTENT"}[binary.LittleEndian.Uint32(p.Val[0:4])]
			}
		case PIDHistory:
			if len(p.Val) >= 8 {
				if binary.LittleEndian.Uint32(p.Val[0:4]) == HistoryKeepAll {
					ep.QoS.HistoryKind = "KEEP_ALL"
				} else {
					ep.QoS.HistoryKind = "KEEP_LAST"
				}
				ep.QoS.HistoryDepth = int(binary.LittleEndian.Uint32(p.Val[4:8]))
			}
		case PIDOwnership:
			if len(p.Val) >= 4 && binary.LittleEndian.Uint32(p.Val[0:4]) == OwnershipExclusive {
				ep.QoS.Ownership = "EXCLUSIVE"
			} else {
				ep.QoS.Ownership = "SHARED"
			}
		case PIDPartition:
			if len(p.Val) >= 8 {
				ep.QoS.Partition = decodeCDRString(p.Val[4:])
			}
		}
	}
	ep.GUID = FormatGUID(ep.guidPrefix, ep.entityID)
	ep.Compat = "MATCHED"

	var replayFrames [][]byte
	var qosWarn string
	s.mu.Lock()
	if kind == "reader" {
		if ts, ok := s.topics[ep.Topic]; ok {
			okCompat, reason := CheckQoSCompatible(ts.cfg.QoS, ep.QoS)
			ep.Compat = reason
			if !okCompat {
				s.qosErrors.Add(1)
				qosWarn = fmt.Sprintf(core.Tr("主题 %s 订阅端 QoS 不兼容: %s", "Topic %s subscriber QoS incompatible: %s"), ep.Topic, reason)
			} else if strings.EqualFold(ts.cfg.QoS.Durability, "TRANSIENT_LOCAL") && len(ts.cache) > 0 {
				wid := UserWriterEntityID(ts.cfg.WriterIdx)
				for _, cs := range ts.cache {
					var iq []byte
					if cs.disposed {
						iq = MakeStatusInlineQoS(StatusInfoDisposed)
					}
					replayFrames = append(replayFrames, EncodeMessage(s.prefix, MakeInfoTS(cs.ts), MakeData(ep.entityID, wid, cs.sn, iq, cs.payload, false)))
				}
				if strings.EqualFold(ts.cfg.QoS.Reliability, "RELIABLE") {
					ts.hbCount++
					first := ts.cache[0].sn
					last := ts.cache[len(ts.cache)-1].sn
					replayFrames = append(replayFrames, EncodeMessage(s.prefix, MakeHeartbeat(ep.entityID, wid, first, last, ts.hbCount, false, false)))
				}
			}
		}
	}
	s.endpoints[ep.GUID] = ep
	s.mu.Unlock()

	if qosWarn != "" {
		s.logSys("QOS", qosWarn, true)
	}

	for _, f := range replayFrames {
		s.sendToWithFault(raddr, f, "DATA", fmt.Sprintf(core.Tr("TRANSIENT_LOCAL 重放 %s", "TRANSIENT_LOCAL replay %s"), ep.Topic), fo)
	}
	s.emitSnapshot()
}

func (s *Server) handleUserData(hdr Header, wid [4]byte, sn uint64, statusInfo uint32, payload []byte, raddr *net.UDPAddr) {
	s.mu.Lock()
	topic := fmt.Sprintf("writer:%X", wid)
	for _, ep := range s.endpoints {
		if ep.guidPrefix == hdr.GuidPrefix && ep.entityID == wid && ep.Topic != "" {
			topic = ep.Topic
			break
		}
	}
	status := "ALIVE"
	if statusInfo&StatusInfoDisposed != 0 {
		status = "DISPOSED"
	} else if statusInfo&StatusInfoUnregistered != 0 {
		status = "UNREGISTERED"
	}
	txt := UnwrapCDRPayload(payload)
	s.samples = append([]SampleRecord{{
		Time:    time.Now().Format("15:04:05.000"),
		Dir:     "RX",
		Topic:   topic,
		SN:      uint64(sn),
		Peer:    raddr.String(),
		Status:  status,
		Payload: txt,
	}}, s.samples...)
	if len(s.samples) > 150 {
		s.samples = s.samples[:150]
	}
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) handleAckNack(wid, rid [4]byte, sns SequenceNumberSet, raddr *net.UDPAddr, fo core.FaultOutcome) {
	if len(sns.Missing) == 0 {
		return
	}
	s.mu.RLock()
	var target *topicState
	for _, ts := range s.topics {
		if UserWriterEntityID(ts.cfg.WriterIdx) == wid {
			target = ts
			break
		}
	}
	if target == nil {
		s.mu.RUnlock()
		return
	}
	var frames [][]byte
	for _, missSN := range sns.Missing {
		found := false
		for _, cs := range target.cache {
			if cs.sn == missSN {
				var iq []byte
				if cs.disposed {
					iq = MakeStatusInlineQoS(StatusInfoDisposed)
				}
				frames = append(frames, EncodeMessage(s.prefix, MakeInfoTS(cs.ts), MakeData(rid, wid, cs.sn, iq, cs.payload, false)))
				s.retrans.Add(1)
				found = true
				break
			}
		}
		if !found {
			frames = append(frames, EncodeMessage(s.prefix, MakeGap(rid, wid, missSN, nil)))
		}
	}
	s.mu.RUnlock()
	for _, f := range frames {
		s.sendToWithFault(raddr, f, "RETRANS", fmt.Sprintf(core.Tr("ACKNACK 重传/GAP %X", "ACKNACK retransmit/GAP %X"), wid), fo)
	}
}

func (s *Server) sendSPDPTo(raddr *net.UDPAddr, fo core.FaultOutcome) {
	s.mu.Lock()
	s.spdpSeq++
	sn := s.spdpSeq
	cfg := s.cfg
	pfx := s.prefix
	s.mu.Unlock()
	localIP := "127.0.0.1"
	if cfg.Host != "0.0.0.0" && cfg.Host != "" {
		localIP = cfg.Host
	}
	pm := ComputePorts(cfg.DomainID, cfg.ParticipantID)
	payload := BuildSPDPDataPayload(pfx, localIP, cfg.Port, pm.UserUnicast, cfg.MulticastGroup, int32(cfg.Port), int32(cfg.LeaseSec))
	raw := EncodeMessage(pfx, MakeInfoTS(time.Now()), MakeData(EntityIDSPDPReader, EntityIDSPDPWriter, sn, nil, payload, false))
	s.sendToWithFault(raddr, raw, "SPDP", fmt.Sprintf("SPDP DATA(p) SN=%d", sn), fo)
}

func (s *Server) sendAllSEDPTo(raddr *net.UDPAddr, fo core.FaultOutcome) {
	s.mu.Lock()
	cfg := s.cfg
	pfx := s.prefix
	var list []TopicConfig
	for _, tc := range cfg.Topics {
		list = append(list, tc)
	}
	s.mu.Unlock()
	localIP := "127.0.0.1"
	if cfg.Host != "0.0.0.0" && cfg.Host != "" {
		localIP = cfg.Host
	}
	for _, tc := range list {
		s.mu.Lock()
		s.sedpSeq++
		sn := s.sedpSeq
		s.mu.Unlock()
		p := BuildSEDPDataPayload(pfx, UserWriterEntityID(tc.WriterIdx), tc.Name, tc.TypeName, tc.QoS, localIP, cfg.Port)
		raw := EncodeMessage(pfx, MakeInfoTS(time.Now()), MakeData(EntityIDSEDPPubR, EntityIDSEDPPubW, sn, nil, p, false))
		s.sendToWithFault(raddr, raw, "SEDP", fmt.Sprintf("SEDP DATA(w) %s", tc.Name), fo)
	}
}

// PublishSample appends a sample to topic's history cache and transmits RTPS DATA (+ HEARTBEAT for RELIABLE).
func (s *Server) PublishSample(topicName, payload string, dispose bool) error {
	s.mu.Lock()
	ts, ok := s.topics[topicName]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到主题 %q", "Topic %q not found"), topicName)
	}
	sn := ts.nextSN
	ts.nextSN++
	ts.cfg.SampleValue = payload
	now := time.Now()
	cdr := WrapCDRPayload([]byte(payload))
	ts.cache = append(ts.cache, cachedSample{sn: sn, payload: cdr, disposed: dispose, ts: now})
	if strings.EqualFold(ts.cfg.QoS.HistoryKind, "KEEP_LAST") && ts.cfg.QoS.HistoryDepth > 0 && len(ts.cache) > ts.cfg.QoS.HistoryDepth {
		ts.cache = ts.cache[len(ts.cache)-ts.cfg.QoS.HistoryDepth:]
	}
	firstSN := ts.cache[0].sn
	wid := UserWriterEntityID(ts.cfg.WriterIdx)
	reliable := strings.EqualFold(ts.cfg.QoS.Reliability, "RELIABLE")
	if reliable {
		ts.hbCount++
	}
	hbCnt := ts.hbCount
	pfx := s.prefix
	var targets []*net.UDPAddr
	for _, pp := range s.peers {
		if pp.udpAddr != nil {
			targets = append(targets, pp.udpAddr)
		}
	}
	status := "ALIVE"
	var iq []byte
	if dispose {
		status = "DISPOSED"
		iq = MakeStatusInlineQoS(StatusInfoDisposed)
	}
	s.samples = append([]SampleRecord{{
		Time:    now.Format("15:04:05.000"),
		Dir:     "TX",
		Topic:   topicName,
		SN:      sn,
		Peer:    fmt.Sprintf("%d peer(s)", len(targets)),
		Status:  status,
		Payload: payload,
	}}, s.samples...)
	if len(s.samples) > 150 {
		s.samples = s.samples[:150]
	}
	s.mu.Unlock()

	subs := []Submessage{MakeInfoTS(now), MakeData(EntityIDUnknown, wid, sn, iq, cdr, false)}
	if reliable {
		subs = append(subs, MakeHeartbeat(EntityIDUnknown, wid, firstSN, sn, hbCnt, false, false))
	}
	raw := EncodeMessage(pfx, subs...)
	for _, addr := range targets {
		s.sendTo(addr, raw, "DATA", fmt.Sprintf("DATA %s SN=%d", topicName, sn), false)
	}
	s.emitSnapshot()
	return nil
}

func (s *Server) sendTo(raddr *net.UDPAddr, raw []byte, fc, summary string, isErr bool) {
	s.mu.RLock()
	conn := s.conn
	s.mu.RUnlock()
	if conn == nil || raddr == nil {
		return
	}
	_, err := conn.WriteToUDP(raw, raddr)
	if err != nil {
		return
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchPeer(raddr.String(), 0, len(raw), isErr)
	s.logFrame(core.DirTX, raddr.String(), fc, summary, raw, isErr)
}

func (s *Server) sendToWithFault(raddr *net.UDPAddr, raw []byte, fc, summary string, fo core.FaultOutcome) {
	if fo.Action == core.FaultCorruptChecksum || fo.Action == core.FaultTruncate {
		corrupted := core.ApplyFrameFault(fo.Action, raw, 0)
		s.sendTo(raddr, corrupted, fc+"-FAULT", fmt.Sprintf(core.Tr("异常注入(%s): %s", "Fault injection(%s): %s"), fo.Action, summary), true)
		return
	}
	s.sendTo(raddr, raw, fc, summary, false)
}

func (s *Server) housekeepLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	tk := time.NewTicker(250 * time.Millisecond)
	defer tk.Stop()
	lastSim := make(map[string]time.Time)
	lastHB := time.Now()
	for {
		select {
		case <-stopCh:
			return
		case <-tk.C:
			now := time.Now()
			// Expire stale participants
			s.mu.Lock()
			var expired []string
			for k, p := range s.peers {
				if now.Sub(p.lastTs) > time.Duration(p.LeaseSec)*time.Second {
					expired = append(expired, k)
					delete(s.peers, k)
				}
			}
			hbInt := time.Duration(s.cfg.HBIntervalMs) * time.Millisecond
			doHB := now.Sub(lastHB) >= hbInt && len(s.peers) > 0
			if doHB {
				lastHB = now
			}
			var hbBatch []struct {
				addr *net.UDPAddr
				raw  []byte
			}
			if doHB {
				for _, ts := range s.topics {
					if !strings.EqualFold(ts.cfg.QoS.Reliability, "RELIABLE") || len(ts.cache) == 0 {
						continue
					}
					ts.hbCount++
					raw := EncodeMessage(s.prefix, MakeHeartbeat(EntityIDUnknown, UserWriterEntityID(ts.cfg.WriterIdx), ts.cache[0].sn, ts.cache[len(ts.cache)-1].sn, ts.hbCount, true, true))
					for _, pp := range s.peers {
						if pp.udpAddr != nil {
							hbBatch = append(hbBatch, struct {
								addr *net.UDPAddr
								raw  []byte
							}{pp.udpAddr, raw})
						}
					}
				}
			}
			s.mu.Unlock()
			for _, k := range expired {
				s.logSys("LEAVE", fmt.Sprintf(core.Tr("参与者 %s 租约超时离线", "Participant %s lease expired, offline"), k[:12]), false)
			}
			for _, hb := range hbBatch {
				s.sendTo(hb.addr, hb.raw, "HEARTBEAT", core.Tr("周期 HEARTBEAT", "Periodic HEARTBEAT"), false)
			}

			// Run governance simRules
			rules := s.gov.GetConfig().SimRules
			for _, r := range rules {
				if !r.Enabled || r.Target == "" {
					continue
				}
				if prev, ok := lastSim[r.ID]; ok && now.Sub(prev) < time.Duration(r.IntervalMs)*time.Millisecond {
					continue
				}
				lastSim[r.ID] = now
				s.mu.Lock()
				s.simTick++
				cur := s.simCur[r.Target]
				next := core.EvalSimValue(r, cur, s.simTick)
				s.simCur[r.Target] = next
				payload := fmt.Sprintf(`{"val":%.2f,"ts":%d}`, next, now.UnixMilli())
				if ts, ok := s.topics[r.Target]; ok {
					ts.cfg.NumericVal = next
					ts.cfg.SampleValue = payload
				}
				s.mu.Unlock()
				if r.AutoPush {
					_ = s.PublishSample(r.Target, payload, false)
				}
			}
		}
	}
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(true)
	s.mu.RLock()
	peers := make([]PeerParticipant, 0, len(s.peers))
	for _, p := range s.peers {
		peers = append(peers, *p)
	}
	eps := make([]DiscoveredEndpoint, 0, len(s.endpoints))
	for _, e := range s.endpoints {
		eps = append(eps, *e)
	}
	samples := append([]SampleRecord(nil), s.samples...)
	cfg := s.cfg
	pm := ComputePorts(cfg.DomainID, cfg.ParticipantID)
	s.mu.RUnlock()
	statsMap := map[string]any{
		"startedAt":     st.StartedAt,
		"uptimeSec":     st.UptimeSec,
		"activeConns":   len(peers),
		"totalRx":       st.TotalRx,
		"totalTx":       st.TotalTx,
		"rxBytes":       st.RxBytes,
		"txBytes":       st.TxBytes,
		"totalErrors":   st.TotalErrors,
		"droppedFrames": st.DroppedFrames,
		"rejectedConns": st.RejectedConns,
		"faultHits":     st.FaultHits,
		"lastSummary":   st.LastSummary,
		"badMagic":      s.badMagic.Load(),
		"qosErrors":     s.qosErrors.Load(),
		"retransCount":  s.retrans.Load(),
	}
	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"portMap":    pm,
		"guidPrefix": strings.ToUpper(hex.EncodeToString(s.prefix[:])),
		"stats":      statsMap,
		"conns":      conns,
		"peers":      peers,
		"endpoints":  eps,
		"samples":    samples,
		"config":     s.GetConfig(),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("dds:data", s.SnapshotMap())
	}
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: s.ListenAddr(), FC: fc, Summary: summary, IsError: isErr})
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	s.gov.SetLastSummary(summary)
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields:    DescribeRTPSFields(raw),
		IsError:   isErr,
	})
}
