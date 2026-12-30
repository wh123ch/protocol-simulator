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

type ClientConfig struct {
	Host            string    `json:"host"`
	Port            int       `json:"port"`
	Transport       string    `json:"transport"` // Always "udp"
	LocalPort       int       `json:"localPort"` // 0 = ephemeral
	DomainID        int       `json:"domainId"`
	ParticipantID   int       `json:"participantId"`
	MulticastGroup  string    `json:"multicastGroup"`
	EnableMulticast bool      `json:"enableMulticast"`
	LeaseSec        int       `json:"leaseSec"`
	DefaultTopic    string    `json:"defaultTopic"`
	DefaultType     string    `json:"defaultType"`
	DefaultQoS      QoSPolicy `json:"defaultQoS"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:            "127.0.0.1",
		Port:            DefaultPort,
		Transport:       "udp",
		LocalPort:       0,
		DomainID:        DefaultDomainID,
		ParticipantID:   1,
		MulticastGroup:  DefaultMulticastIP,
		EnableMulticast: false,
		LeaseSec:        20,
		DefaultTopic:    "sensors/temperature",
		DefaultType:     "TemperatureMsg",
		DefaultQoS:      DefaultQoS(),
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "udp"
	if c.LocalPort < 0 || c.LocalPort > 65535 {
		c.LocalPort = 0
	}
	if c.DomainID < 0 || c.DomainID > 232 {
		c.DomainID = 0
	}
	if c.ParticipantID < 0 || c.ParticipantID > 119 {
		c.ParticipantID = 1
	}
	if strings.TrimSpace(c.MulticastGroup) == "" {
		c.MulticastGroup = DefaultMulticastIP
	}
	if c.LeaseSec < 3 {
		c.LeaseSec = 20
	}
	if strings.TrimSpace(c.DefaultTopic) == "" {
		c.DefaultTopic = "sensors/temperature"
	}
	if strings.TrimSpace(c.DefaultType) == "" {
		c.DefaultType = "TemperatureMsg"
	}
	if c.DefaultQoS.Reliability == "" {
		c.DefaultQoS = DefaultQoS()
	}
}

type writerTrack struct {
	highestSN uint64
	seen      map[uint64]bool
	skipped   map[uint64]bool
	ackCount  uint32
}

type Client struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ClientConfig
	prefix    [12]byte
	running   bool
	conn      *net.UDPConn
	remote    *net.UDPAddr
	stopCh    chan struct{}
	wg        sync.WaitGroup
	lastError string

	peers     map[string]*PeerParticipant
	endpoints map[string]*DiscoveredEndpoint
	samples   []SampleRecord
	subs      map[string]QoSPolicy
	trackers  map[string]*writerTrack
	spdpSeq   uint64
	sedpSeq   uint64
	pubSeq    uint64

	totalTx  atomic.Uint64
	totalRx  atomic.Uint64
	totalErr atomic.Uint64
}

func NewClient(host core.Host) *Client {
	cfg := DefaultClientConfig()
	return &Client{
		host:      host,
		cfg:       cfg,
		prefix:    NewGuidPrefix(byte(cfg.ParticipantID)),
		peers:     make(map[string]*PeerParticipant),
		endpoints: make(map[string]*DiscoveredEndpoint),
		subs:      make(map[string]QoSPolicy),
		trackers:  make(map[string]*writerTrack),
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("DDS 客户端已在运行", "DDS client is already running"))
	}
	c.cfg = cfg
	c.prefix = NewGuidPrefix(byte(cfg.ParticipantID))
	c.peers = make(map[string]*PeerParticipant)
	c.endpoints = make(map[string]*DiscoveredEndpoint)
	c.trackers = make(map[string]*writerTrack)
	c.subs = map[string]QoSPolicy{cfg.DefaultTopic: cfg.DefaultQoS}
	c.lastError = ""

	remote, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		c.mu.Unlock()
		return err
	}
	localAddr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf(":%d", cfg.LocalPort))
	if err != nil {
		c.mu.Unlock()
		return err
	}
	conn, err := net.ListenUDP("udp4", localAddr)
	if err != nil {
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("绑定本地 UDP 端口失败: %v", "Failed to bind local UDP port: %v"), err), true)
		return err
	}
	c.conn = conn
	c.remote = remote
	c.running = true
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.wg.Add(1)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("DDS/RTPS 对等端已启动 (local=%s → target=udp://%s)", "DDS/RTPS peer started (local=%s → target=udp://%s)"), conn.LocalAddr().String(), remote.String()), false)
	go c.readLoop(conn, stopCh)

	// Announce SPDP and default SEDP subscription immediately.
	_ = c.AnnounceSPDP()
	_ = c.SubscribeTopic(cfg.DefaultTopic, cfg.DefaultType, cfg.DefaultQoS)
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
	conn := c.conn
	c.conn = nil
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("DDS/RTPS 客户端已停止", "DDS/RTPS client stopped"), false)
	c.emitSnapshot()
	return nil
}

func (c *Client) readLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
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
		raw := append([]byte(nil), buf[:n]...)
		c.handleDatagram(raw, raddr)
	}
}

func (c *Client) handleDatagram(raw []byte, raddr *net.UDPAddr) {
	peer := raddr.String()
	msg, err := DecodeMessage(raw)
	if err != nil {
		c.totalErr.Add(1)
		c.logFrame(core.DirRX, peer, "BAD", err.Error(), raw)
		return
	}
	c.totalRx.Add(1)
	c.logFrame(core.DirRX, peer, "RTPS", msgSummary(msg), raw)

	for _, sm := range msg.Submessages {
		switch sm.ID {
		case SubData:
			if len(sm.Body) < 20 {
				continue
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
				c.handleSPDP(msg.Header, payload, raddr)
			case EntityIDSEDPPubW:
				c.handleSEDP("writer", msg.Header, payload, raddr)
			case EntityIDSEDPSubW:
				c.handleSEDP("reader", msg.Header, payload, raddr)
			default:
				c.handleUserData(msg.Header, wid, sn, statusInfo, payload, raddr)
			}

		case SubHeartbeat:
			if len(sm.Body) < 28 {
				continue
			}
			var wid [4]byte
			copy(wid[:], sm.Body[4:8])
			firstSN := decodeSN(sm.Body[8:16])
			lastSN := decodeSN(sm.Body[16:24])
			c.handleHeartbeat(wid, firstSN, lastSN, raddr)

		case SubGap:
			if len(sm.Body) < 28 {
				continue
			}
			var wid [4]byte
			copy(wid[:], sm.Body[4:8])
			gs := decodeSN(sm.Body[8:16])
			sns, _, _ := decodeSNSet(sm.Body[16:])
			k := hex.EncodeToString(wid[:])
			c.mu.Lock()
			tr := c.getTrackerLocked(k)
			tr.skipped[gs] = true
			for _, x := range sns.Missing {
				tr.skipped[x] = true
			}
			c.mu.Unlock()
		}
	}
	c.emitSnapshot()
}

func (c *Client) getTrackerLocked(key string) *writerTrack {
	tr, ok := c.trackers[key]
	if !ok {
		tr = &writerTrack{seen: make(map[uint64]bool), skipped: make(map[uint64]bool)}
		c.trackers[key] = tr
	}
	return tr
}

func (c *Client) handleSPDP(hdr Header, payload []byte, raddr *net.UDPAddr) {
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
	c.mu.Lock()
	c.peers[pfxHex] = &PeerParticipant{
		GuidPrefix: pfxHex,
		Addr:       raddr.String(),
		Version:    fmt.Sprintf("%d.%d", hdr.Major, hdr.Minor),
		VendorID:   fmt.Sprintf("0x%02X%02X", hdr.VendorID[0], hdr.VendorID[1]),
		LeaseSec:   lease,
		LastSeen:   time.Now().Format("15:04:05"),
		lastTs:     time.Now(),
		udpAddr:    raddr,
	}
	c.mu.Unlock()
}

func (c *Client) handleSEDP(kind string, hdr Header, payload []byte, raddr *net.UDPAddr) {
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
	ep.Compat = "DISCOVERED"
	c.mu.Lock()
	if kind == "writer" {
		if req, ok := c.subs[ep.Topic]; ok {
			_, msg := CheckQoSCompatible(ep.QoS, req)
			ep.Compat = msg
		}
	}
	c.endpoints[ep.GUID] = ep
	c.mu.Unlock()
}

func (c *Client) handleUserData(hdr Header, wid [4]byte, sn uint64, statusInfo uint32, payload []byte, raddr *net.UDPAddr) {
	k := hex.EncodeToString(wid[:])
	c.mu.Lock()
	tr := c.getTrackerLocked(k)
	tr.seen[uint64(sn)] = true
	if uint64(sn) > tr.highestSN {
		tr.highestSN = uint64(sn)
	}
	topic := fmt.Sprintf("writer:%X", wid)
	for _, ep := range c.endpoints {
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
	c.samples = append([]SampleRecord{{
		Time:    time.Now().Format("15:04:05.000"),
		Dir:     "RX",
		Topic:   topic,
		SN:      uint64(sn),
		Peer:    raddr.String(),
		Status:  status,
		Payload: UnwrapCDRPayload(payload),
	}}, c.samples...)
	if len(c.samples) > 200 {
		c.samples = c.samples[:200]
	}
	c.mu.Unlock()
}

func (c *Client) handleHeartbeat(wid [4]byte, firstSN, lastSN uint64, raddr *net.UDPAddr) {
	k := hex.EncodeToString(wid[:])
	c.mu.Lock()
	tr := c.getTrackerLocked(k)
	var missing []uint64
	if firstSN > 0 && lastSN >= firstSN {
		for sn := firstSN; sn <= lastSN && len(missing) < 64; sn++ {
			if !tr.seen[sn] && !tr.skipped[sn] {
				missing = append(missing, sn)
			}
		}
	}
	base := lastSN + 1
	if len(missing) > 0 {
		base = missing[0]
	}
	tr.ackCount++
	cnt := tr.ackCount
	pfx := c.prefix
	c.mu.Unlock()

	raw := EncodeMessage(pfx, MakeAckNack(UserReaderEntityID(1), wid, base, missing, cnt, len(missing) == 0))
	c.sendRawTo(raddr, raw, "ACKNACK", fmt.Sprintf("ACKNACK base=%d miss=%d", base, len(missing)))
}

func (c *Client) AnnounceSPDP() error {
	c.mu.Lock()
	c.spdpSeq++
	sn := c.spdpSeq
	cfg := c.cfg
	pfx := c.prefix
	remote := c.remote
	conn := c.conn
	c.mu.Unlock()
	if conn == nil || remote == nil {
		return errors.New(core.Tr("DDS 客户端未启动", "DDS client is not started"))
	}
	localPort := 0
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		localPort = ua.Port
	}
	payload := BuildSPDPDataPayload(pfx, "127.0.0.1", localPort, localPort, cfg.MulticastGroup, int32(cfg.Port), int32(cfg.LeaseSec))
	raw := EncodeMessage(pfx, MakeInfoTS(time.Now()), MakeData(EntityIDSPDPReader, EntityIDSPDPWriter, sn, nil, payload, false))
	return c.sendRawTo(remote, raw, "SPDP", fmt.Sprintf("SPDP DATA(p) SN=%d", sn))
}

func (c *Client) SubscribeTopic(topic, typeName string, q QoSPolicy) error {
	c.mu.Lock()
	c.sedpSeq++
	sn := c.sedpSeq
	c.subs[topic] = q
	pfx := c.prefix
	remote := c.remote
	conn := c.conn
	c.mu.Unlock()
	if conn == nil || remote == nil {
		return errors.New(core.Tr("DDS 客户端未启动", "DDS client is not started"))
	}
	localPort := 0
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		localPort = ua.Port
	}
	payload := BuildSEDPDataPayload(pfx, UserReaderEntityID(1), topic, typeName, q, "127.0.0.1", localPort)
	raw := EncodeMessage(pfx, MakeInfoTS(time.Now()), MakeData(EntityIDSEDPSubR, EntityIDSEDPSubW, sn, nil, payload, false))
	return c.sendRawTo(remote, raw, "SEDP", fmt.Sprintf("SEDP DATA(r) %s", topic))
}

func (c *Client) SendAckNack(writerIdx uint32, base uint64, missing []uint64) error {
	c.mu.RLock()
	pfx := c.prefix
	remote := c.remote
	c.mu.RUnlock()
	raw := EncodeMessage(pfx, MakeAckNack(UserReaderEntityID(1), UserWriterEntityID(writerIdx), base, missing, 1, len(missing) == 0))
	return c.sendRawTo(remote, raw, "ACKNACK", fmt.Sprintf(core.Tr("手动 ACKNACK base=%d miss=%v", "Manual ACKNACK base=%d miss=%v"), base, missing))
}

func (c *Client) PublishSample(topic, payload string, dispose bool) error {
	c.mu.Lock()
	c.pubSeq++
	sn := c.pubSeq
	pfx := c.prefix
	remote := c.remote
	c.mu.Unlock()
	var iq []byte
	status := "ALIVE"
	if dispose {
		iq = MakeStatusInlineQoS(StatusInfoDisposed)
		status = "DISPOSED"
	}
	cdr := WrapCDRPayload([]byte(payload))
	raw := EncodeMessage(pfx, MakeInfoTS(time.Now()), MakeData(EntityIDUnknown, UserWriterEntityID(99), sn, iq, cdr, false))
	if err := c.sendRawTo(remote, raw, "DATA", fmt.Sprintf("DATA %s SN=%d (%s)", topic, sn, status)); err != nil {
		return err
	}
	c.mu.Lock()
	c.samples = append([]SampleRecord{{
		Time:    time.Now().Format("15:04:05.000"),
		Dir:     "TX",
		Topic:   topic,
		SN:      sn,
		Peer:    remote.String(),
		Status:  status,
		Payload: payload,
	}}, c.samples...)
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

func (c *Client) SendRawHex(hexStr string) error {
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(hexStr), " ", ""), "\n", "")
	clean = strings.TrimPrefix(strings.TrimPrefix(clean, "0x"), "0X")
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return fmt.Errorf(core.Tr("十六进制解析失败: %w", "Failed to parse hex: %w"), err)
	}
	c.mu.RLock()
	remote := c.remote
	c.mu.RUnlock()
	return c.sendRawTo(remote, raw, "RAW", fmt.Sprintf(core.Tr("自定义 RTPS 帧 (%d B)", "Custom RTPS frame (%d B)"), len(raw)))
}

func (c *Client) sendRawTo(raddr *net.UDPAddr, raw []byte, fc, summary string) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil || raddr == nil {
		return errors.New(core.Tr("DDS 客户端未启动", "DDS client is not started"))
	}
	if _, err := conn.WriteToUDP(raw, raddr); err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, raddr.String(), fc, summary, raw)
	return nil
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	peers := make([]PeerParticipant, 0, len(c.peers))
	for _, p := range c.peers {
		peers = append(peers, *p)
	}
	eps := make([]DiscoveredEndpoint, 0, len(c.endpoints))
	for _, e := range c.endpoints {
		eps = append(eps, *e)
	}
	samples := append([]SampleRecord(nil), c.samples...)
	cfg := c.cfg
	running := c.running
	lastErr := c.lastError
	pm := ComputePorts(cfg.DomainID, cfg.ParticipantID)
	c.mu.RUnlock()
	return map[string]any{
		"running":    running,
		"config":     cfg,
		"portMap":    pm,
		"guidPrefix": strings.ToUpper(hex.EncodeToString(c.prefix[:])),
		"status": map[string]any{
			"state":     cond(running, "active", "stopped"),
			"lastError": lastErr,
			"totalTx":   c.totalTx.Load(),
			"totalRx":   c.totalRx.Load(),
			"totalErr":  c.totalErr.Load(),
		},
		"peers":     peers,
		"endpoints": eps,
		"samples":   samples,
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("dds:client", c.SnapshotMap())
	}
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: fmt.Sprintf("%s:%d", c.cfg.Host, c.cfg.Port), FC: fc, Summary: summary, IsError: isErr})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields:    DescribeRTPSFields(raw),
		IsError:   fc == "BAD",
	})
}
