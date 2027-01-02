package mdns

import (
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
	"protosim/protocols/dns"
)

const maxTrackedPeers = 64

// QueryLogEntry represents a recent query handled by the mDNS responder.
type QueryLogEntry struct {
	Time      string  `json:"time"`
	Peer      string  `json:"peer"`
	QName     string  `json:"qname"`
	QType     string  `json:"qtype"`
	QU        bool    `json:"qu"`
	ReplyMode string  `json:"replyMode"`
	Answers   int     `json:"answers"`
	Addl      int     `json:"additional"`
	LatencyMs float64 `json:"latencyMs"`
	Note      string  `json:"note,omitempty"`
}

// Server implements a pure-Go mDNS Responder (RFC 6762) / DNS-SD publisher (RFC 6763)
// reusing protosim/protocols/dns wire codec with zero modifications to protocols/dns.
type Server struct {
	host  core.Host
	gov   *core.ServerGov
	store *RecordStore

	mu          sync.RWMutex
	cfg         ServerConfig
	running     bool
	conn        *net.UDPConn
	mcastAddr   *net.UDPAddr
	peers       map[string]*net.UDPAddr
	queries     []QueryLogEntry
	stopCh      chan struct{}
	wg          sync.WaitGroup
	lastEmitAt  atomic.Int64

	quReqs       atomic.Uint64
	qmReqs       atomic.Uint64
	legacyReqs   atomic.Uint64
	enumHits     atomic.Uint64
	announces    atomic.Uint64
	goodbyes     atomic.Uint64
	ignoredCnt   atomic.Uint64
	badPackets   atomic.Uint64
	kaSuppressed atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:  host,
		gov:   core.NewServerGov(cfg.Governance),
		store: NewRecordStore(cfg.Services, cfg.CustomRecords),
		cfg:   cfg,
		peers: make(map[string]*net.UDPAddr),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Services, cp.CustomRecords = s.store.Export()
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.store.Load(cfg.Services, cfg.CustomRecords)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.MulticastEnabled = s.cfg.MulticastEnabled
		cfg.MulticastAddr = s.cfg.MulticastAddr
		cfg.MulticastInterface = s.cfg.MulticastInterface
	}
	s.cfg = cfg
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
	s.emitData(true)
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
		if s.cfg.MulticastEnabled && s.mcastAddr != nil {
			return fmt.Sprintf("udp://%s (mcast %s)", s.conn.LocalAddr().String(), s.mcastAddr.String())
		}
		return "udp://" + s.conn.LocalAddr().String()
	}
	if s.cfg.MulticastEnabled {
		return fmt.Sprintf("udp://%s:%d (mcast %s:%d)", s.cfg.Host, s.cfg.Port, s.cfg.MulticastAddr, s.cfg.Port)
	}
	return fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.quReqs.Store(0)
	s.qmReqs.Store(0)
	s.legacyReqs.Store(0)
	s.enumHits.Store(0)
	s.announces.Store(0)
	s.goodbyes.Store(0)
	s.ignoredCnt.Store(0)
	s.badPackets.Store(0)
	s.kaSuppressed.Store(0)
	s.emitData(true)
}

func (s *Server) ClearQueries() {
	s.mu.Lock()
	s.queries = nil
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("mDNS 服务端已在运行", "mDNS server is already running"))
	}
	s.mu.Unlock()

	var (
		conn      *net.UDPConn
		mcastAddr *net.UDPAddr
		err       error
	)

	if cfg.MulticastEnabled {
		maddr, rerr := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.MulticastAddr, strconv.Itoa(cfg.Port)))
		if rerr != nil {
			return fmt.Errorf(core.Tr("解析组播地址失败: %w", "Resolve multicast address failed: %w"), rerr)
		}
		var ifi *net.Interface
		if cfg.MulticastInterface != "" {
			ifi, rerr = net.InterfaceByName(cfg.MulticastInterface)
			if rerr != nil {
				return fmt.Errorf(core.Tr("未找到组播网卡 %s: %w", "Multicast interface %s not found: %w"), cfg.MulticastInterface, rerr)
			}
		}
		conn, err = net.ListenMulticastUDP("udp4", ifi, maddr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("加入 mDNS 组播 %s 失败: %v（如需本地回环测试请关闭 multicastEnabled）",
				"Failed to join mDNS multicast %s: %v (disable multicastEnabled for loopback testing)"), maddr.String(), err)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		_ = conn.SetReadBuffer(ReadBufferSize)
		mcastAddr = maddr
	} else {
		addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		uaddr, rerr := net.ResolveUDPAddr("udp", addrStr)
		if rerr != nil {
			return rerr
		}
		conn, err = net.ListenUDP("udp", uaddr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("mDNS UDP 监听 %s 失败: %v", "mDNS UDP listen on %s failed: %v"), addrStr, err)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
	}

	s.store.Load(cfg.Services, cfg.CustomRecords)
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()

	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg = cfg
	s.conn = conn
	s.mcastAddr = mcastAddr
	s.peers = make(map[string]*net.UDPAddr)
	s.stopCh = stopCh
	s.running = true
	s.wg.Add(1)
	go s.serveUDP(conn, stopCh)
	if cfg.AnnounceIntervalSec > 0 {
		s.wg.Add(1)
		go s.announceLoop(stopCh, time.Duration(cfg.AnnounceIntervalSec)*time.Second)
	}
	s.mu.Unlock()

	modeDesc := core.Tr("单播回环", "unicast loopback")
	if cfg.MulticastEnabled {
		modeDesc = fmt.Sprintf(core.Tr("组播 %s", "multicast %s"), mcastAddr.String())
	}
	s.logSys("START", fmt.Sprintf(core.Tr("mDNS 应答器启动: %s [%s] (服务=%d, 自定义=%d)",
		"mDNS responder started: %s [%s] (services=%d, custom=%d)"),
		s.ListenAddr(), modeDesc, len(cfg.Services), len(cfg.CustomRecords)), false)

	if cfg.AnnounceOnStart {
		_, _ = s.SendAnnounce("")
	}
	s.emitData(true)
	return nil
}

func (s *Server) Stop() error {
	s.mu.RLock()
	running := s.running
	goodbye := s.cfg.GoodbyeOnStop
	s.mu.RUnlock()
	if !running {
		return nil
	}

	// Send Goodbye (TTL=0) before closing the socket (RFC 6762 §10.1), bounded by a short deadline.
	if goodbye {
		_, _ = s.SendGoodbye("")
	}

	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	conn := s.conn
	s.conn = nil
	s.mcastAddr = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("mDNS 应答器已停止", "mDNS responder stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) announceLoop(stopCh <-chan struct{}, interval time.Duration) {
	defer s.wg.Done()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-t.C:
			_, _ = s.SendAnnounce("")
		}
	}
}

func (s *Server) rememberPeer(addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	key := addr.String()
	cp := &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.peers[key]; !ok && len(s.peers) >= maxTrackedPeers {
		for k := range s.peers {
			delete(s.peers, k)
			break
		}
	}
	s.peers[key] = cp
}

func (s *Server) collectBroadcastTargets() []*net.UDPAddr {
	s.mu.RLock()
	cfg := s.cfg
	mcast := s.mcastAddr
	peers := make([]*net.UDPAddr, 0, len(s.peers))
	for _, a := range s.peers {
		peers = append(peers, a)
	}
	s.mu.RUnlock()

	seen := make(map[string]bool)
	var out []*net.UDPAddr
	add := func(a *net.UDPAddr) {
		if a == nil {
			return
		}
		k := a.String()
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, a)
	}
	if cfg.MulticastEnabled && mcast != nil {
		add(mcast)
	}
	if cfg.AnnounceTarget != "" {
		for _, tok := range strings.FieldsFunc(cfg.AnnounceTarget, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\n'
		}) {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if !strings.Contains(tok, ":") {
				tok = net.JoinHostPort(tok, strconv.Itoa(cfg.Port))
			}
			if ua, err := net.ResolveUDPAddr("udp", tok); err == nil {
				add(ua)
			}
		}
	}
	if !cfg.MulticastEnabled {
		for _, p := range peers {
			add(p)
		}
	}
	return out
}

// SendAnnounce broadcasts an unsolicited mDNS Announcement (QR=1, AA=1, ID=0) for all enabled
// services (or a single service when serviceID != "").
func (s *Server) SendAnnounce(serviceID string) (int, error) {
	return s.sendUnsolicited(serviceID, false)
}

// SendGoodbye broadcasts an mDNS Goodbye (TTL=0) packet (RFC 6762 §10.1) for all enabled
// services (or a single service when serviceID != "").
func (s *Server) SendGoodbye(serviceID string) (int, error) {
	return s.sendUnsolicited(serviceID, true)
}

// SendGoodbyeForService sends a Goodbye (TTL=0) for a deleted/disabled ServiceRecord snapshot.
func (s *Server) SendGoodbyeForService(svc ServiceRecord) (int, error) {
	s.mu.RLock()
	conn := s.conn
	cfg := s.cfg
	s.mu.RUnlock()
	if conn == nil {
		return 0, nil
	}
	rrs := BuildServiceRRs(svc, cfg.CacheFlushUnique, true)
	return s.sendUnsolicitedRRs(conn, rrs, true)
}

func (s *Server) sendUnsolicited(serviceID string, zeroTTL bool) (int, error) {
	s.mu.RLock()
	conn := s.conn
	cfg := s.cfg
	s.mu.RUnlock()
	if conn == nil {
		return 0, errors.New(core.Tr("mDNS 服务端未运行", "mDNS server is not running"))
	}
	var answers, additional []dns.ResourceRecord
	if strings.TrimSpace(serviceID) != "" {
		svc, ok := s.store.GetService(serviceID)
		if !ok {
			return 0, fmt.Errorf(core.Tr("未找到服务 %s", "Service %s not found"), serviceID)
		}
		answers = BuildServiceRRs(svc, cfg.CacheFlushUnique, zeroTTL)
	} else {
		answers, additional = s.store.BuildAnnouncement(cfg.CacheFlushUnique, zeroTTL)
	}
	if len(answers) == 0 {
		return 0, nil
	}
	return s.sendUnsolicitedRRs(conn, append(answers, additional...), zeroTTL)
}

func (s *Server) sendUnsolicitedRRs(conn *net.UDPConn, answers []dns.ResourceRecord, zeroTTL bool) (int, error) {
	targets := s.collectBroadcastTargets()
	if len(targets) == 0 {
		// In loopback mode before any client connects there may be no target peer yet; record SYS log.
		if zeroTTL {
			s.logSys("GOODBYE", core.Tr("Goodbye (TTL=0) 已生成，当前无组播或活跃对端", "Goodbye (TTL=0) prepared; no multicast or active peers"), false)
		} else {
			s.logSys("ANNOUNCE", core.Tr("Announce 已生成，当前无组播或活跃对端", "Announce prepared; no multicast or active peers"), false)
		}
		return 0, nil
	}

	hdr := dns.Header{
		ID: 0, // RFC 6762 §18.1
		QR: true,
		AA: true, // RFC 6762 §18.4
	}
	chunks, err := EncodeResponseChunks(hdr, nil, answers, nil, MaxUDPPayload)
	if err != nil {
		return 0, err
	}
	mode := "ANNOUNCE"
	if zeroTTL {
		mode = "GOODBYE"
	}
	sent := 0
	for _, dst := range targets {
		for _, pkt := range chunks {
			_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			if _, werr := conn.WriteToUDP(pkt, dst); werr != nil {
				s.logSys("ERROR", fmt.Sprintf(core.Tr("发送 %s 到 %s 失败: %v", "Failed to send %s to %s: %v"), mode, dst.String(), werr), true)
				continue
			}
			_ = conn.SetWriteDeadline(time.Time{})
			sent++
			s.gov.IncTx(len(pkt))
			s.gov.TouchPeer(dst.String(), 0, len(pkt), false)
			s.logFrame(core.DirTX, dst.String(), pkt, mode)
		}
	}
	if sent > 0 {
		if zeroTTL {
			s.goodbyes.Add(uint64(sent))
			s.logSys("GOODBYE", fmt.Sprintf(core.Tr("已发送 %d 个 Goodbye (TTL=0) 报文，共 %d 条记录", "Sent %d Goodbye (TTL=0) packets covering %d records"), sent, len(answers)), false)
		} else {
			s.announces.Add(uint64(sent))
			s.logSys("ANNOUNCE", fmt.Sprintf(core.Tr("已发送 %d 个主动通告 Announce 报文，共 %d 条记录", "Sent %d Announce packets covering %d records"), sent, len(answers)), false)
		}
		s.emitData(true)
	}
	return sent, nil
}

func (s *Server) serveUDP(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, ReadBufferSize)
	for {
		n, peerAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		s.handlePacket(conn, peerAddr, pkt, stopCh)
	}
}

func (s *Server) sleepInterruptible(d time.Duration, stopCh <-chan struct{}) bool {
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

func (s *Server) handlePacket(conn *net.UDPConn, peerAddr *net.UDPAddr, pkt []byte, stopCh <-chan struct{}) {
	start := time.Now()
	peer := peerAddr.String()
	s.rememberPeer(peerAddr)
	s.gov.IncRx(len(pkt))
	s.gov.TouchPeer(peer, len(pkt), 0, false)

	s.logFrame(core.DirRX, peer, pkt, "")

	msg, err := dns.DecodeMessage(pkt)
	if err != nil {
		s.badPackets.Add(1)
		s.gov.IncError()
		s.gov.TouchPeer(peer, 0, 0, true)
		s.emitData(false)
		return
	}

	// Ignore responses from peers/self (avoid multicast echo loops).
	if msg.Header.QR {
		s.ignoredCnt.Add(1)
		return
	}
	// RFC 6762 §18.3 / §18.11: non-zero OPCODE or RCODE MUST be silently ignored.
	if msg.Header.Opcode != dns.OpcodeQuery || msg.Header.RCode != dns.RCodeNoError {
		s.ignoredCnt.Add(1)
		s.gov.IncDropped()
		return
	}
	if len(msg.Questions) == 0 {
		s.ignoredCnt.Add(1)
		return
	}

	s.mu.RLock()
	cfg := s.cfg
	mcastAddr := s.mcastAddr
	s.mu.RUnlock()

	hasQU := false
	for _, q := range msg.Questions {
		if HasTopBit(q.Class) {
			hasQU = true
			break
		}
	}
	firstQ := msg.Questions[0]
	qName := dns.NormalizeDomainName(firstQ.Name)
	qType := dns.TypeName(firstQ.Type)
	isLegacy := cfg.MulticastEnabled && peerAddr.Port != cfg.Port

	replyMode := "QM-loopback"
	dstAddr := peerAddr
	legacyMaxTTL := uint32(0)
	respID := uint16(0) // RFC 6762 §18.1

	switch {
	case isLegacy:
		replyMode = "LEGACY"
		dstAddr = peerAddr
		legacyMaxTTL = LegacyMaxTTL
		respID = msg.Header.ID
		s.legacyReqs.Add(1)
	case hasQU:
		replyMode = "QU"
		dstAddr = peerAddr
		s.quReqs.Add(1)
	case cfg.MulticastEnabled && mcastAddr != nil:
		replyMode = "QM"
		dstAddr = mcastAddr
		s.qmReqs.Add(1)
	default:
		replyMode = "QM-loopback"
		dstAddr = peerAddr
		s.qmReqs.Add(1)
	}

	if strings.EqualFold(qName, MetaServicesQuery) {
		s.enumHits.Add(1)
	}
	s.gov.SetPeerIdentity(peer, fmt.Sprintf("%s %s", qType, qName))

	// Resolve without KA suppression first to count KA drops accurately.
	rawAns, _, primaryOp, disabledHit := s.store.ResolveQuery(msg, cfg.CacheFlushUnique, false, legacyMaxTTL, s.gov.IsOpDisabled)
	answers, additional, _, _ := s.store.ResolveQuery(msg, cfg.CacheFlushUnique, cfg.KnownAnswerSuppress, legacyMaxTTL, s.gov.IsOpDisabled)
	if len(rawAns) > len(answers) {
		s.kaSuppressed.Add(uint64(len(rawAns) - len(answers)))
	}

	// Global response delay from ServerGov.
	if delay := s.gov.ResponseDelay(); delay > 0 {
		if !s.sleepInterruptible(delay, stopCh) {
			return
		}
	}

	// Fault injection evaluation.
	var fault *core.FaultOutcome
	targetKey := qName + " " + peer
	if fo, ok := s.gov.MatchFault(primaryOp, targetKey); ok {
		fault = &fo
	} else if qType != primaryOp {
		if fo, ok := s.gov.MatchFault(qType, targetKey); ok {
			fault = &fo
		}
	}

	if fault != nil {
		switch fault.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.recordQuery(peer, qName, qType, hasQU, replyMode, 0, 0, start, "FAULT:drop")
			s.emitData(true)
			return
		case core.FaultDelay:
			if !s.sleepInterruptible(fault.Delay, stopCh) {
				return
			}
		case core.FaultErrorCode:
			rc, ok := dns.ParseRCode(fault.ErrorCode)
			if !ok {
				rc = dns.RCodeServFail
			}
			hdr := dns.Header{ID: respID, QR: true, AA: true, RCode: rc}
			resp := &dns.Message{Header: hdr, Questions: msg.Questions}
			raw, encErr := dns.EncodeMessage(resp, true)
			if encErr == nil {
				s.sendRawReply(conn, dstAddr, raw, replyMode)
				s.gov.IncError()
				s.recordQuery(peer, qName, qType, hasQU, replyMode, 0, 0, start, "FAULT:"+dns.RCodeName(rc))
				s.emitData(true)
			}
			return
		}
	}

	if disabledHit && len(answers) == 0 {
		s.gov.IncDropped()
		s.recordQuery(peer, qName, qType, hasQU, replyMode, 0, 0, start, "DISABLED")
		s.emitData(false)
		return
	}

	// RFC 6762 §6: Do NOT send NXDOMAIN for unknown .local. names (unless fault injected).
	if len(answers) == 0 {
		s.recordQuery(peer, qName, qType, hasQU, replyMode, 0, 0, start, core.Tr("无匹配记录(不回NXDOMAIN)", "No match (silent per RFC 6762)"))
		s.emitData(false)
		return
	}

	hdr := dns.Header{
		ID:    respID,
		QR:    true,
		AA:    true, // RFC 6762 §18.4
		RCode: dns.RCodeNoError,
	}
	var respQuestions []dns.Question
	if isLegacy {
		respQuestions = msg.Questions // RFC 6762 §6.7: echo questions in legacy unicast replies
	}
	chunks, err := EncodeResponseChunks(hdr, respQuestions, answers, additional, MaxUDPPayload)
	if err != nil {
		s.badPackets.Add(1)
		s.gov.IncError()
		return
	}

	note := ""
	for i, pktOut := range chunks {
		if fault != nil && i == 0 {
			switch fault.Action {
			case core.FaultCorruptChecksum:
				// mDNS over UDP has no trailing checksum; corrupt header flags & body bytes so decoders reject/flag it.
				pktOut = core.ApplyFrameFault(core.FaultCorruptChecksum, pktOut, 2, 3)
				note = "FAULT:corrupt"
			case core.FaultTruncate:
				pktOut = core.ApplyFrameFault(core.FaultTruncate, pktOut)
				note = "FAULT:truncate"
			}
		}
		s.sendRawReply(conn, dstAddr, pktOut, replyMode)
	}
	s.recordQuery(peer, qName, qType, hasQU, replyMode, len(answers), len(additional), start, note)
	s.emitData(false)
}

func (s *Server) sendRawReply(conn *net.UDPConn, dst *net.UDPAddr, pkt []byte, replyMode string) {
	_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := conn.WriteToUDP(pkt, dst); err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})
	s.gov.IncTx(len(pkt))
	s.gov.TouchPeer(dst.String(), 0, len(pkt), false)
	s.logFrame(core.DirTX, dst.String(), pkt, replyMode)
}

func (s *Server) recordQuery(peer, qname, qtype string, qu bool, replyMode string, ans, addl int, start time.Time, note string) {
	entry := QueryLogEntry{
		Time:      time.Now().Format("15:04:05.000"),
		Peer:      peer,
		QName:     qname,
		QType:     qtype,
		QU:        qu,
		ReplyMode: replyMode,
		Answers:   ans,
		Addl:      addl,
		LatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
		Note:      note,
	}
	s.mu.Lock()
	s.queries = append([]QueryLogEntry{entry}, s.queries...)
	if len(s.queries) > 100 {
		s.queries = s.queries[:100]
	}
	s.mu.Unlock()
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte, mode string) {
	summary, fc, fields, isErr := DescribeMessageFieldsWithMode(raw, mode)
	s.gov.SetLastSummary(summary)
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		Peer:      s.ListenAddr(),
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

// SnapshotMap builds a Wails/JSON-safe snapshot of server state (zero []byte fields).
func (s *Server) SnapshotMap() map[string]any {
	cfg := s.GetConfig()
	govStats, conns := s.gov.Snapshot(true)
	statsMap := map[string]any{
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
		"quReqs":        s.quReqs.Load(),
		"qmReqs":        s.qmReqs.Load(),
		"legacyReqs":    s.legacyReqs.Load(),
		"enumHits":      s.enumHits.Load(),
		"announces":     s.announces.Load(),
		"goodbyes":      s.goodbyes.Load(),
		"ignored":       s.ignoredCnt.Load(),
		"badPackets":    s.badPackets.Load(),
		"kaSuppressed":  s.kaSuppressed.Load(),
	}
	s.mu.RLock()
	queries := append([]QueryLogEntry(nil), s.queries...)
	s.mu.RUnlock()
	if queries == nil {
		queries = []QueryLogEntry{}
	}
	records := s.store.ExportRecordViews(cfg.CacheFlushUnique)
	if records == nil {
		records = []RecordView{}
	}
	return map[string]any{
		"running":       s.IsRunning(),
		"listenAddr":    s.ListenAddr(),
		"config":        cfg,
		"services":      cfg.Services,
		"customRecords": cfg.CustomRecords,
		"records":       records,
		"queries":       queries,
		"conns":         conns,
		"stats":         statsMap,
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force {
		prev := s.lastEmitAt.Load()
		if now-prev < 200 {
			return
		}
		if !s.lastEmitAt.CompareAndSwap(prev, now) {
			return
		}
	} else {
		s.lastEmitAt.Store(now)
	}
	s.host.Emit("mdns:data", s.SnapshotMap())
}
