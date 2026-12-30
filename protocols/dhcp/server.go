package dhcp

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

type Reservation struct {
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
}

type ServerConfig struct {
	Host          string                `json:"host"`
	Port          int                   `json:"port"`
	Transport     string                `json:"transport"` // Always "udp" per RFC 2131 §4.1
	ServerID      string                `json:"serverId"`
	PoolStart     string                `json:"poolStart"`
	PoolEnd       string                `json:"poolEnd"`
	SubnetMask    string                `json:"subnetMask"`
	Gateway       string                `json:"gateway"`
	DNSServers    string                `json:"dnsServers"`
	DomainName    string                `json:"domainName"`
	NTPServers    string                `json:"ntpServers"`
	LeaseSec      int                   `json:"leaseSec"`
	T1Sec         int                   `json:"t1Sec"`
	T2Sec         int                   `json:"t2Sec"`
	NextServer    string                `json:"nextServer"`
	BootFile      string                `json:"bootFile"`
	Authoritative bool                  `json:"authoritative"`
	EnableL2      bool                  `json:"enableL2"`
	L2Adapter     string                `json:"l2Adapter"`
	L2MAC         string                `json:"l2Mac"`
	ExcludedIPs   []string              `json:"excludedIps"`
	Reservations  []Reservation         `json:"reservations"`
	Governance    core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:          "0.0.0.0",
		Port:          DefaultPort,
		Transport:     "udp",
		ServerID:      "192.168.100.1",
		PoolStart:     "192.168.100.100",
		PoolEnd:       "192.168.100.200",
		SubnetMask:    "255.255.255.0",
		Gateway:       "192.168.100.1",
		DNSServers:    "192.168.100.1, 223.5.5.5",
		DomainName:    "local.lan",
		NTPServers:    "192.168.100.1",
		LeaseSec:      3600,
		T1Sec:         1800,
		T2Sec:         3150,
		NextServer:    "0.0.0.0",
		BootFile:      "",
		Authoritative: true,
		ExcludedIPs:   []string{},
		Reservations:  []Reservation{},
		Governance:    core.DefaultGovernanceConfig(),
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
	if net.ParseIP(strings.TrimSpace(c.ServerID)).To4() == nil {
		c.ServerID = "192.168.100.1"
	}
	if net.ParseIP(strings.TrimSpace(c.PoolStart)).To4() == nil {
		c.PoolStart = "192.168.100.100"
	}
	if net.ParseIP(strings.TrimSpace(c.PoolEnd)).To4() == nil {
		c.PoolEnd = "192.168.100.200"
	}
	if net.ParseIP(strings.TrimSpace(c.SubnetMask)).To4() == nil {
		c.SubnetMask = "255.255.255.0"
	}
	if c.LeaseSec < 10 {
		c.LeaseSec = 3600
	}
	if c.T1Sec <= 0 || c.T1Sec >= c.LeaseSec {
		c.T1Sec = c.LeaseSec / 2
	}
	if c.T2Sec <= c.T1Sec || c.T2Sec >= c.LeaseSec {
		c.T2Sec = (c.LeaseSec * 7) / 8
	}
	if c.ExcludedIPs == nil {
		c.ExcludedIPs = []string{}
	}
	if c.Reservations == nil {
		c.Reservations = []Reservation{}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

type LeaseEntry struct {
	IP           string    `json:"ip"`
	MAC          string    `json:"mac"`
	ClientKey    string    `json:"clientKey"`
	Hostname     string    `json:"hostname"`
	VendorClass  string    `json:"vendorClass"`
	State        string    `json:"state"` // OFFERED | BOUND | DECLINED | RELEASED | EXPIRED
	XID          string    `json:"xid"`
	LeaseSec     int       `json:"leaseSec"`
	StartTime    string    `json:"startTime"`
	ExpiresAt    string    `json:"expiresAt"`
	RemainingSec int64     `json:"remainingSec"`
	exp          time.Time
}

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu        sync.RWMutex
	cfg       ServerConfig
	running   bool
	conn      *net.UDPConn
	l2        core.L2Handle
	l2SrcMAC  [6]byte
	stopCh    chan struct{}
	wg        sync.WaitGroup
	leases    map[string]*LeaseEntry // keyed by IP string
	clientIP  map[string]string      // ClientKey -> last IP
	badFrames atomic.Uint64
	nakCount  atomic.Uint64
	declines  atomic.Uint64
	exhausted atomic.Uint64
	sendHook  func(dst *net.UDPAddr, raw []byte) error
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		cfg:      cfg,
		leases:   make(map[string]*LeaseEntry),
		clientIP: make(map[string]string),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.cfg
	out.Governance = s.gov.GetConfig()
	out.ExcludedIPs = append([]string(nil), s.cfg.ExcludedIPs...)
	out.Reservations = append([]Reservation(nil), s.cfg.Reservations...)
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
	if _, _, err := validatePool(cfg.PoolStart, cfg.PoolEnd); err != nil {
		return err
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("DHCP 服务端已在运行", "DHCP server is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.conn = nil
	s.l2 = nil
	s.l2SrcMAC = [6]byte{}
	s.mu.Unlock()

	var l2LogFC, l2LogMsg string
	var l2LogErr bool
	if cfg.EnableL2 && strings.TrimSpace(cfg.L2Adapter) != "" {
		bpf := fmt.Sprintf("udp and port %d", cfg.Port)
		lh, lerr := core.OpenL2(cfg.L2Adapter, 1600, true, 50, bpf)
		if lerr != nil {
			l2LogFC = "WARN"
			l2LogMsg = fmt.Sprintf(core.Tr("开启 Npcap L2 全双工通道失败，回退为 UDP 模式: %v", "Failed to open Npcap L2 full-duplex channel, falling back to UDP: %v"), lerr)
			l2LogErr = true
		} else {
			var srcMAC [6]byte
			if m, merr := core.ParseMAC(cfg.L2MAC); merr == nil {
				srcMAC = m
			} else if adapters, aerr := core.ListNetworkAdapters(); aerr == nil {
				for _, a := range adapters {
					if strings.EqualFold(a.Name, cfg.L2Adapter) {
						if am, amerr := core.ParseMAC(a.MAC); amerr == nil {
							srcMAC = am
						}
						break
					}
				}
			}
			s.mu.Lock()
			s.l2 = lh
			s.l2SrcMAC = srcMAC
			s.running = true
			s.gov.MarkStarted()
			s.wg.Add(2)
			s.mu.Unlock()

			s.logSys("L2", fmt.Sprintf(core.Tr("已开启 Npcap L2 全双工通道 (%s, SrcMAC=%s, BPF=%q)；收请求与单播/广播(B=1/NAK)应答均经该网卡直发，不受多网卡路由与防火墙影响", "Npcap L2 full-duplex channel opened (%s, SrcMAC=%s, BPF=%q); requests and unicast/broadcast (B=1/NAK) replies bypass multi-NIC routing and firewall"), cfg.L2Adapter, core.FormatMAC(srcMAC), bpf), false)
			s.logSys("START", fmt.Sprintf(core.Tr("DHCPv4 服务启动，监听 l2://%s (udp/%d, Pool=%s~%s, ServerID=%s)", "DHCPv4 server started on l2://%s (udp/%d, Pool=%s~%s, ServerID=%s)"), cfg.L2Adapter, cfg.Port, cfg.PoolStart, cfg.PoolEnd, cfg.ServerID), false)
			go s.readLoopL2(lh, cfg.Port, srcMAC, stopCh)
			go s.expireLoop(stopCh)
			s.emitSnapshot()
			return nil
		}
	}

	addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	uaddr, err := net.ResolveUDPAddr("udp4", addrStr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp4", uaddr)
	if err != nil {
		if l2LogMsg != "" {
			s.logSys(l2LogFC, l2LogMsg, l2LogErr)
		}
		s.logSys("ERROR", fmt.Sprintf(core.Tr("UDP 监听 %s 失败: %v", "UDP listen on %s failed: %v"), addrStr, err), true)
		return err
	}
	if berr := enableBroadcast(conn); berr != nil {
		_ = conn.Close()
		if l2LogMsg != "" {
			s.logSys(l2LogFC, l2LogMsg, l2LogErr)
		}
		s.logSys("ERROR", fmt.Sprintf(core.Tr("启用 UDP SO_BROADCAST 失败: %v", "Failed to enable UDP SO_BROADCAST: %v"), berr), true)
		return berr
	}
	s.mu.Lock()
	s.conn = conn
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(2)
	s.mu.Unlock()

	if l2LogMsg != "" {
		s.logSys(l2LogFC, l2LogMsg, l2LogErr)
	}
	s.logSys("START", fmt.Sprintf(core.Tr("DHCPv4 服务启动，监听 udp://%s (Pool=%s~%s, ServerID=%s)", "DHCPv4 server started on udp://%s (Pool=%s~%s, ServerID=%s)"), conn.LocalAddr().String(), cfg.PoolStart, cfg.PoolEnd, cfg.ServerID), false)
	go s.readLoop(conn, stopCh)
	go s.expireLoop(stopCh)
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
	s.conn = nil
	l2 := s.l2
	s.l2 = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if l2 != nil {
		_ = l2.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("DHCPv4 服务已停止", "DHCPv4 server stopped"), false)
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
	if s.l2 != nil && s.conn == nil {
		return fmt.Sprintf("l2://%s (udp/%d)", s.cfg.L2Adapter, s.cfg.Port)
	}
	if s.conn != nil {
		return "udp://" + s.conn.LocalAddr().String()
	}
	return fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.badFrames.Store(0)
	s.nakCount.Store(0)
	s.declines.Store(0)
	s.exhausted.Store(0)
	s.emitSnapshot()
}

func (s *Server) ReleaseLease(ipStr string) {
	s.mu.Lock()
	if l, ok := s.leases[ipStr]; ok {
		l.State = "RELEASED"
		l.exp = time.Time{}
		l.RemainingSec = 0
	}
	s.mu.Unlock()
	s.logSys("RELEASE", fmt.Sprintf(core.Tr("管理员释放租约 %s", "Admin released lease %s"), ipStr), false)
	s.emitSnapshot()
}

func (s *Server) MarkDeclined(ipStr string) {
	s.mu.Lock()
	if l, ok := s.leases[ipStr]; ok {
		l.State = "DECLINED"
		l.exp = time.Time{}
		l.RemainingSec = 0
	} else {
		s.leases[ipStr] = &LeaseEntry{IP: ipStr, State: "DECLINED", StartTime: time.Now().Format("15:04:05")}
	}
	s.mu.Unlock()
	s.declines.Add(1)
	s.logSys("DECLINE", fmt.Sprintf(core.Tr("管理员将 IP %s 标记为冲突隔离 (DECLINED)", "Admin marked IP %s as conflicted (DECLINED)"), ipStr), true)
	s.emitSnapshot()
}

func (s *Server) ClearLeases() {
	s.mu.Lock()
	s.leases = make(map[string]*LeaseEntry)
	s.clientIP = make(map[string]string)
	s.mu.Unlock()
	s.logSys("CLEAR", core.Tr("已清空全部租约记录", "Cleared all lease records"), false)
	s.emitSnapshot()
}

type srvL2Meta struct {
	active bool
	srcMAC [6]byte
	dstMAC [6]byte
	srcIP  net.IP
	dstIP  net.IP
	sp     uint16
	dp     uint16
}

func (s *Server) readLoopL2(lh core.L2Handle, listenPort int, srcMAC [6]byte, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		raw, err := lh.ReadPacket()
		if err != nil {
			return
		}
		if len(raw) == 0 {
			continue
		}
		ef, srcIP, dstIP, sp, dp, dhcpRaw, ok := parseIPv4UDPDHCP(raw, listenPort)
		if !ok || len(dhcpRaw) < MinPacketLen || dhcpRaw[0] != OpBootRequest {
			continue
		}
		// Accept broadcasts and unicasts addressed to this adapter's MAC (or all if MAC unknown).
		if ef.Dst != core.BroadcastMAC && srcMAC != ([6]byte{}) && ef.Dst != srcMAC {
			continue
		}
		meta := srvL2Meta{
			active: true,
			srcMAC: ef.Src,
			dstMAC: ef.Dst,
			srcIP:  srcIP,
			dstIP:  dstIP,
			sp:     sp,
			dp:     dp,
		}
		s.handlePacketWithMeta(append([]byte(nil), dhcpRaw...), &net.UDPAddr{IP: srcIP, Port: int(sp)}, meta)
	}
}

func (s *Server) readLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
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
		s.handlePacket(raw, raddr)
	}
}

func (s *Server) expireLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	tk := time.NewTicker(1 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-tk.C:
			now := time.Now()
			changed := false
			s.mu.Lock()
			for _, l := range s.leases {
				if (l.State == "BOUND" || l.State == "OFFERED") && !l.exp.IsZero() && now.After(l.exp) {
					l.State = "EXPIRED"
					l.RemainingSec = 0
					changed = true
				}
			}
			s.mu.Unlock()
			if changed {
				s.emitSnapshot()
			}
		}
	}
}

func (s *Server) handlePacket(raw []byte, raddr *net.UDPAddr) {
	s.handlePacketWithMeta(raw, raddr, srvL2Meta{})
}

func (s *Server) handlePacketWithMeta(raw []byte, raddr *net.UDPAddr, rxMeta srvL2Meta) {
	peer := ""
	if raddr != nil {
		peer = raddr.String()
	}
	if rxMeta.active {
		peer = fmt.Sprintf("%s (L2 %s)", peer, core.FormatMAC(rxMeta.srcMAC))
	}
	var extra []core.FieldDetail
	if rxMeta.active {
		extra = []core.FieldDetail{
			{Name: "Ethernet L2", Raw: fmt.Sprintf("%s → %s", core.FormatMAC(rxMeta.srcMAC), core.FormatMAC(rxMeta.dstMAC)), Value: "EtherType=0x0800 (Npcap L2)"},
			{Name: "IPv4 L3", Raw: fmt.Sprintf("%s → %s", rxMeta.srcIP, rxMeta.dstIP), Value: "Proto=17 (UDP)"},
			{Name: "UDP L4", Raw: fmt.Sprintf("%d → %d", rxMeta.sp, rxMeta.dp), Value: fmt.Sprintf("%d B", len(raw))},
		}
	}
	pkt, err := Decode(raw)
	if err != nil {
		s.badFrames.Add(1)
		s.gov.IncError()
		s.gov.TouchPeer(peer, len(raw), 0, true)
		s.logFrameFields(core.DirRX, peer, "BAD", err.Error(), raw, append(extra, DescribeDHCPFields(raw)...), true)
		return
	}
	s.gov.IncRx(len(raw))
	s.gov.TouchPeer(peer, len(raw), 0, false)
	s.gov.SetPeerIdentity(peer, strings.ToUpper(pkt.MAC().String()))

	msgType := pkt.GetMsgType()
	opKey := MsgTypeShort(msgType)
	s.logFrameFields(core.DirRX, peer, opKey, fmt.Sprintf("%s XID=0x%08X MAC=%s Host=%s", opKey, pkt.XID, strings.ToUpper(pkt.MAC().String()), pkt.GetString(OptHostName)), raw, append(extra, DescribeDHCPFields(raw)...), false)

	if pkt.Op != OpBootRequest {
		s.gov.IncError()
		s.logSys("ERROR", fmt.Sprintf(core.Tr("方向违规: 收到非 BOOTREQUEST 报文 (op=%d)", "Direction violation: received non-BOOTREQUEST packet (op=%d)"), pkt.Op), true)
		return
	}
	if s.gov.IsOpDisabled(opKey) {
		s.gov.IncDropped()
		s.logSys("DISABLED", fmt.Sprintf(core.Tr("消息类型 %s 已被禁用，已忽略", "Message type %s is disabled, ignored"), opKey), true)
		return
	}
	if delay := s.gov.ResponseDelay(); delay > 0 {
		time.Sleep(delay)
	}
	fo, hit := s.gov.MatchFault(opKey, strings.ToUpper(pkt.MAC().String()))
	if hit {
		s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常注入规则 %s: op=%s action=%s", "Fault injection rule %s matched: op=%s action=%s"), fo.RuleID, opKey, fo.Action), true)
		switch fo.Action {
		case core.FaultDelay:
			time.Sleep(fo.Delay)
		case core.FaultDrop:
			s.gov.IncDropped()
			return
		case core.FaultErrorCode:
			msg := fo.ErrorCode
			if msg == "" {
				msg = "fault-injected NAK"
			}
			nak := s.buildNAK(pkt, msg)
			s.sendReplyWithMeta(pkt, raddr, rxMeta, nak, "NAK-FAULT", core.Tr("异常注入: ", "Fault injection: ")+msg, true, fo)
			return
		}
	}

	switch msgType {
	case MsgDiscover:
		s.handleDiscover(pkt, raddr, rxMeta, fo)
	case MsgRequest:
		s.handleRequest(pkt, raddr, rxMeta, fo)
	case MsgDecline:
		s.handleDecline(pkt)
	case MsgRelease:
		s.handleRelease(pkt)
	case MsgInform:
		s.handleInform(pkt, raddr, rxMeta, fo)
	default:
		s.gov.IncError()
		s.logSys("ERROR", fmt.Sprintf(core.Tr("未支持的 DHCP 消息类型 Option 53=%d", "Unsupported DHCP message type Option 53=%d"), msgType), true)
	}
}

func (s *Server) isExcludedOrReservedLocked(ipStr, mac string) bool {
	for _, ex := range s.cfg.ExcludedIPs {
		if strings.TrimSpace(ex) == ipStr {
			return true
		}
	}
	for _, res := range s.cfg.Reservations {
		if strings.TrimSpace(res.IP) == ipStr && !strings.EqualFold(strings.TrimSpace(res.MAC), mac) {
			return true
		}
	}
	return false
}

func (s *Server) findReservationLocked(mac string) (string, bool) {
	for _, res := range s.cfg.Reservations {
		if strings.EqualFold(strings.TrimSpace(res.MAC), mac) && net.ParseIP(strings.TrimSpace(res.IP)).To4() != nil {
			return strings.TrimSpace(res.IP), true
		}
	}
	return "", false
}

func (s *Server) inPoolLocked(ip net.IP) bool {
	su, eu, err := validatePool(s.cfg.PoolStart, s.cfg.PoolEnd)
	if err != nil {
		return false
	}
	u := ipToU32(ip)
	return u >= su && u <= eu
}

// allocateIPLocked implements RFC 2131 §4.3.1 allocation priority.
func (s *Server) allocateIPLocked(pkt *Packet) (string, error) {
	ck := pkt.ClientKey()
	mac := strings.ToUpper(pkt.MAC().String())

	// 0. Static reservation
	if rip, ok := s.findReservationLocked(mac); ok {
		if l, exists := s.leases[rip]; !exists || l.State != "DECLINED" {
			return rip, nil
		}
	}
	// 1. Existing active/offered binding for this client
	if prev, ok := s.clientIP[ck]; ok {
		if l, exists := s.leases[prev]; exists && l.ClientKey == ck && l.State != "DECLINED" && !s.isExcludedOrReservedLocked(prev, mac) {
			return prev, nil
		}
	}
	// 2. Requested IP (Option 50) if valid & free
	if req := pkt.GetIP(OptRequestedIP); req != nil && s.inPoolLocked(req) {
		rs := req.String()
		if !s.isExcludedOrReservedLocked(rs, mac) {
			if l, exists := s.leases[rs]; !exists || l.State == "RELEASED" || l.State == "EXPIRED" || l.ClientKey == ck {
				return rs, nil
			}
		}
	}
	// 3. First available address in pool
	su, eu, err := validatePool(s.cfg.PoolStart, s.cfg.PoolEnd)
	if err != nil {
		return "", err
	}
	for u := su; u <= eu; u++ {
		cand := u32ToIP(u).String()
		if s.isExcludedOrReservedLocked(cand, mac) {
			continue
		}
		if l, exists := s.leases[cand]; !exists || l.State == "RELEASED" || l.State == "EXPIRED" {
			return cand, nil
		}
	}
	return "", errors.New(core.Tr("DHCP 地址池已耗尽", "DHCP IP pool exhausted"))
}

func (s *Server) handleDiscover(pkt *Packet, raddr *net.UDPAddr, rxMeta srvL2Meta, fo core.FaultOutcome) {
	s.mu.Lock()
	ipStr, err := s.allocateIPLocked(pkt)
	if err != nil {
		s.exhausted.Add(1)
		s.mu.Unlock()
		s.logSys("EXHAUSTED", fmt.Sprintf(core.Tr("DISCOVER 分配失败 (MAC=%s): %v", "DISCOVER allocation failed (MAC=%s): %v"), strings.ToUpper(pkt.MAC().String()), err), true)
		return
	}
	now := time.Now()
	leaseSec := s.effectiveLeaseLocked(pkt)
	exp := now.Add(time.Duration(leaseSec) * time.Second)
	if prev, ok := s.leases[ipStr]; !ok || prev.State != "BOUND" {
		exp = now.Add(60 * time.Second) // temporary offer hold
	}
	s.leases[ipStr] = &LeaseEntry{
		IP:          ipStr,
		MAC:         strings.ToUpper(pkt.MAC().String()),
		ClientKey:   pkt.ClientKey(),
		Hostname:    pkt.GetString(OptHostName),
		VendorClass: pkt.GetString(OptVendorClassID),
		State:       "OFFERED",
		XID:         fmt.Sprintf("0x%08X", pkt.XID),
		LeaseSec:    leaseSec,
		StartTime:   now.Format("15:04:05"),
		ExpiresAt:   exp.Format("15:04:05"),
		exp:         exp,
	}
	s.clientIP[pkt.ClientKey()] = ipStr
	offer := s.buildOfferOrAckLocked(pkt, MsgOffer, net.ParseIP(ipStr).To4(), true, uint32(leaseSec))
	s.mu.Unlock()

	s.logSys("OFFER", fmt.Sprintf(core.Tr("向 %s 提供候选地址 %s (XID=0x%08X)", "Offering %s to %s (XID=0x%08X)"), strings.ToUpper(pkt.MAC().String()), ipStr, pkt.XID), false)
	s.sendReplyWithMeta(pkt, raddr, rxMeta, offer, "OFFER", fmt.Sprintf("OFFER %s → %s", ipStr, strings.ToUpper(pkt.MAC().String())), false, fo)
	s.emitSnapshot()
}

func (s *Server) handleRequest(pkt *Packet, raddr *net.UDPAddr, rxMeta srvL2Meta, fo core.FaultOutcome) {
	srvID := pkt.GetIP(OptServerID)
	reqIP := pkt.GetIP(OptRequestedIP)
	ck := pkt.ClientKey()
	mac := strings.ToUpper(pkt.MAC().String())

	s.mu.Lock()
	mySrvID := net.ParseIP(s.cfg.ServerID).To4()
	// SELECTING state: server identifier present -> ignore if not addressed to us!
	if srvID != nil {
		if !srvID.Equal(mySrvID) {
			// Release any pending offer we made to this client since another server was selected.
			if prev, ok := s.clientIP[ck]; ok {
				if l, ex := s.leases[prev]; ex && l.State == "OFFERED" && l.ClientKey == ck {
					l.State = "RELEASED"
				}
			}
			s.mu.Unlock()
			return
		}
		if reqIP == nil || isZeroIP(reqIP) {
			nak := s.buildNAKLocked(pkt, core.Tr("缺少 Option 50 Requested IP", "Missing Option 50 Requested IP"))
			s.mu.Unlock()
			s.sendReplyWithMeta(pkt, raddr, rxMeta, nak, "NAK", core.Tr("NAK: 缺少 Requested IP", "NAK: missing Requested IP"), true, fo)
			return
		}
	}

	var targetIP net.IP
	mode := "SELECTING"
	if srvID != nil {
		targetIP = reqIP
	} else if reqIP != nil && !isZeroIP(reqIP) {
		mode = "INIT-REBOOT"
		targetIP = reqIP
	} else if !isZeroIP(pkt.CIAddr) {
		mode = "RENEW/REBIND"
		targetIP = pkt.CIAddr
	} else {
		nak := s.buildNAKLocked(pkt, core.Tr("非法 DHCPREQUEST (无 ciaddr 且无 Option 50)", "Invalid DHCPREQUEST (no ciaddr and no Option 50)"))
		s.mu.Unlock()
		s.sendReplyWithMeta(pkt, raddr, rxMeta, nak, "NAK", core.Tr("NAK: 无效请求参数", "NAK: invalid request parameters"), true, fo)
		return
	}

	mask := net.ParseIP(s.cfg.SubnetMask).To4()
	if !sameSubnet(targetIP, mySrvID, mask) || (!s.inPoolLocked(targetIP) && !isReservedFor(s.cfg.Reservations, mac, targetIP.String())) {
		if mode == "INIT-REBOOT" && !s.cfg.Authoritative {
			s.mu.Unlock()
			return // RFC 2131 §4.3.2: non-authoritative silent ignore on unknown INIT-REBOOT
		}
		nak := s.buildNAKLocked(pkt, fmt.Sprintf(core.Tr("请求地址 %s 不在当前子网或地址池中", "Requested IP %s is not in current subnet or pool"), targetIP.String()))
		s.mu.Unlock()
		s.logSys("NAK", fmt.Sprintf(core.Tr("拒绝 %s (%s): 地址 %s 不在有效池", "Rejected %s (%s): IP %s not in active pool"), mac, mode, targetIP.String()), true)
		s.sendReplyWithMeta(pkt, raddr, rxMeta, nak, "NAK", fmt.Sprintf("NAK %s (%s)", targetIP.String(), mode), true, fo)
		s.emitSnapshot()
		return
	}

	ipStr := targetIP.String()
	if l, exists := s.leases[ipStr]; exists && l.State == "DECLINED" {
		nak := s.buildNAKLocked(pkt, fmt.Sprintf(core.Tr("地址 %s 已被标记冲突 (DECLINED)", "IP %s is marked conflicted (DECLINED)"), ipStr))
		s.mu.Unlock()
		s.sendReplyWithMeta(pkt, raddr, rxMeta, nak, "NAK", core.Tr("NAK: 地址冲突隔离", "NAK: IP quarantined (conflict)"), true, fo)
		return
	}
	if l, exists := s.leases[ipStr]; exists && l.State == "BOUND" && l.ClientKey != ck {
		nak := s.buildNAKLocked(pkt, fmt.Sprintf(core.Tr("地址 %s 已被其他客户端占用", "IP %s is already leased to another client"), ipStr))
		s.mu.Unlock()
		s.sendReplyWithMeta(pkt, raddr, rxMeta, nak, "NAK", core.Tr("NAK: 地址已被占用", "NAK: IP already in use"), true, fo)
		return
	}

	now := time.Now()
	leaseSec := s.effectiveLeaseLocked(pkt)
	exp := now.Add(time.Duration(leaseSec) * time.Second)
	s.leases[ipStr] = &LeaseEntry{
		IP:           ipStr,
		MAC:          mac,
		ClientKey:    ck,
		Hostname:     pkt.GetString(OptHostName),
		VendorClass:  pkt.GetString(OptVendorClassID),
		State:        "BOUND",
		XID:          fmt.Sprintf("0x%08X", pkt.XID),
		LeaseSec:     leaseSec,
		StartTime:    now.Format("15:04:05"),
		ExpiresAt:    exp.Format("15:04:05"),
		RemainingSec: int64(leaseSec),
		exp:          exp,
	}
	s.clientIP[ck] = ipStr
	ack := s.buildOfferOrAckLocked(pkt, MsgAck, targetIP, true, uint32(leaseSec))
	s.mu.Unlock()

	s.logSys("LEASE", fmt.Sprintf(core.Tr("已分配/续租 %s → %s (%s, 租期 %ds)", "Leased/renewed %s → %s (%s, lease %ds)"), ipStr, mac, mode, leaseSec), false)
	s.sendReplyWithMeta(pkt, raddr, rxMeta, ack, "ACK", fmt.Sprintf("ACK %s (%s) lease=%ds", ipStr, mode, leaseSec), false, fo)
	s.emitSnapshot()
}

func isReservedFor(list []Reservation, mac, ip string) bool {
	for _, r := range list {
		if strings.EqualFold(strings.TrimSpace(r.MAC), mac) && strings.TrimSpace(r.IP) == ip {
			return true
		}
	}
	return false
}

func (s *Server) handleDecline(pkt *Packet) {
	ip := pkt.GetIP(OptRequestedIP)
	if ip == nil {
		return
	}
	ipStr := ip.String()
	s.mu.Lock()
	if l, ok := s.leases[ipStr]; ok {
		l.State = "DECLINED"
		l.exp = time.Time{}
		l.RemainingSec = 0
	} else {
		s.leases[ipStr] = &LeaseEntry{IP: ipStr, MAC: strings.ToUpper(pkt.MAC().String()), State: "DECLINED", StartTime: time.Now().Format("15:04:05")}
	}
	s.mu.Unlock()
	s.declines.Add(1)
	s.logSys("DECLINE", fmt.Sprintf(core.Tr("收到 DHCPDECLINE，已将 %s 标记为冲突不可用 (%s)", "Received DHCPDECLINE, marked %s unavailable due to conflict (%s)"), ipStr, pkt.GetString(OptMessage)), true)
	s.emitSnapshot()
}

func (s *Server) handleRelease(pkt *Packet) {
	ip := pkt.CIAddr
	if isZeroIP(ip) {
		return
	}
	ipStr := ip.String()
	ck := pkt.ClientKey()
	s.mu.Lock()
	if l, ok := s.leases[ipStr]; ok && l.ClientKey == ck {
		l.State = "RELEASED"
		l.exp = time.Time{}
		l.RemainingSec = 0
	}
	s.mu.Unlock()
	s.logSys("RELEASE", fmt.Sprintf(core.Tr("客户端 %s 已释放租约 %s", "Client %s released lease %s"), strings.ToUpper(pkt.MAC().String()), ipStr), false)
	s.emitSnapshot()
}

func (s *Server) effectiveLeaseLocked(req *Packet) int {
	// Per RFC 2131 §4.3.1: honor client-requested Option 51 if acceptable (10s .. configured max).
	if reqLease, ok := req.GetU32(OptLeaseTime); ok && reqLease >= 10 && int(reqLease) <= s.cfg.LeaseSec {
		return int(reqLease)
	}
	return s.cfg.LeaseSec
}

func (s *Server) handleInform(pkt *Packet, raddr *net.UDPAddr, rxMeta srvL2Meta, fo core.FaultOutcome) {
	s.mu.RLock()
	// Per RFC 2131 §4.3.5: ACK to DHCPINFORM MUST NOT include lease time and yiaddr MUST be 0.0.0.0!
	ack := s.buildOfferOrAckLocked(pkt, MsgAck, net.IPv4zero, false, 0)
	s.mu.RUnlock()
	s.sendReplyWithMeta(pkt, raddr, rxMeta, ack, "ACK", fmt.Sprintf(core.Tr("ACK (INFORM 响应，无租期) → %s", "ACK (INFORM reply, no lease) → %s"), pkt.CIAddr.String()), false, fo)
}

func (s *Server) buildOfferOrAckLocked(req *Packet, msgType byte, yiaddr net.IP, includeLease bool, leaseSec uint32) *Packet {
	resp := &Packet{
		Op:     OpBootReply,
		HType:  req.HType,
		HLen:   req.HLen,
		XID:    req.XID,
		Flags:  req.Flags,
		CIAddr: req.CIAddr,
		YIAddr: yiaddr,
		SIAddr: net.ParseIP(s.cfg.NextServer).To4(),
		GIAddr: req.GIAddr,
		CHAddr: req.CHAddr,
		SName:  "",
		File:   s.cfg.BootFile,
	}
	if msgType == MsgOffer {
		resp.CIAddr = net.IPv4zero // Table 3: OFFER ciaddr is 0
	}
	// Mandatory options per RFC 2131 Table 3
	resp.AddOption(OptMsgType, []byte{msgType})
	resp.AddIP(OptServerID, net.ParseIP(s.cfg.ServerID))
	if includeLease {
		if leaseSec == 0 {
			leaseSec = uint32(s.cfg.LeaseSec)
		}
		t1 := uint32(s.cfg.T1Sec)
		t2 := uint32(s.cfg.T2Sec)
		if t1 == 0 || t1 >= leaseSec {
			t1 = leaseSec / 2
		}
		if t2 <= t1 || t2 >= leaseSec {
			t2 = (leaseSec * 7) / 8
		}
		resp.AddU32(OptLeaseTime, leaseSec)
		resp.AddU32(OptRenewalTimeT1, t1)
		resp.AddU32(OptRebindingTimeT2, t2)
	}
	// Standard options honored per PRL (or common defaults if PRL absent)
	prl := req.GetPRL()
	want := func(code byte) bool {
		if len(prl) == 0 {
			return true
		}
		for _, c := range prl {
			if c == code {
				return true
			}
		}
		return false
	}
	mask := net.ParseIP(s.cfg.SubnetMask).To4()
	if want(OptSubnetMask) && mask != nil {
		resp.AddIP(OptSubnetMask, mask)
	}
	if want(OptRouter) {
		if gws := parseIPList(s.cfg.Gateway); len(gws) > 0 {
			resp.AddIPs(OptRouter, gws)
		}
	}
	if want(OptDNS) {
		if dns := parseIPList(s.cfg.DNSServers); len(dns) > 0 {
			resp.AddIPs(OptDNS, dns)
		}
	}
	if want(OptDomainName) && strings.TrimSpace(s.cfg.DomainName) != "" {
		resp.AddOption(OptDomainName, []byte(strings.TrimSpace(s.cfg.DomainName)))
	}
	if want(OptBroadcastAddr) && !isZeroIP(yiaddr) && mask != nil {
		resp.AddIP(OptBroadcastAddr, calcBroadcast(yiaddr, mask))
	}
	if want(OptNTPServers) {
		if ntps := parseIPList(s.cfg.NTPServers); len(ntps) > 0 {
			resp.AddIPs(OptNTPServers, ntps)
		}
	}
	return resp
}

func (s *Server) buildNAK(req *Packet, reason string) *Packet {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.buildNAKLocked(req, reason)
}

func (s *Server) buildNAKLocked(req *Packet, reason string) *Packet {
	s.nakCount.Add(1)
	// Per RFC 2131 Table 3: NAK MUST set ciaddr/yiaddr/siaddr=0, MUST NOT carry 50/51/55/57.
	flags := req.Flags
	if !isZeroIP(req.GIAddr) {
		// RFC 2131 §4.3.2: MUST set broadcast bit in DHCPNAK when relayed via giaddr.
		flags |= FlagBroadcast
	}
	resp := &Packet{
		Op:     OpBootReply,
		HType:  req.HType,
		HLen:   req.HLen,
		XID:    req.XID,
		Flags:  flags,
		CIAddr: net.IPv4zero,
		YIAddr: net.IPv4zero,
		SIAddr: net.IPv4zero,
		GIAddr: req.GIAddr,
		CHAddr: req.CHAddr,
	}
	resp.AddOption(OptMsgType, []byte{MsgNak})
	resp.AddIP(OptServerID, net.ParseIP(s.cfg.ServerID))
	if reason != "" {
		resp.AddOption(OptMessage, []byte(reason))
	}
	return resp
}

// serverReplyAddr computes the destination UDP address strictly per RFC 2131 §4.1.
func serverReplyAddr(req, resp *Packet) *net.UDPAddr {
	if !isZeroIP(req.GIAddr) {
		return &net.UDPAddr{IP: req.GIAddr.To4(), Port: DefaultPort}
	}
	if resp.GetMsgType() == MsgNak {
		return &net.UDPAddr{IP: net.IPv4bcast, Port: DefaultClientPort}
	}
	if !isZeroIP(req.CIAddr) {
		return &net.UDPAddr{IP: req.CIAddr.To4(), Port: DefaultClientPort}
	}
	// When B=1 (broadcast flag set), MUST broadcast to 255.255.255.255:68.
	// When B=0 and raw L2 unicast to unassigned yiaddr/chaddr is unavailable on
	// user-space UDP sockets, RFC 2131 §4.1 (p.25) explicitly permits broadcasting.
	return &net.UDPAddr{IP: net.IPv4bcast, Port: DefaultClientPort}
}

func (s *Server) sendReply(req *Packet, raddr *net.UDPAddr, resp *Packet, fc, summary string, isErr bool, fo core.FaultOutcome) {
	s.sendReplyWithMeta(req, raddr, srvL2Meta{}, resp, fc, summary, isErr, fo)
}

func (s *Server) sendReplyWithMeta(req *Packet, _ *net.UDPAddr, rxMeta srvL2Meta, resp *Packet, fc, summary string, isErr bool, fo core.FaultOutcome) {
	raw := resp.Encode()
	if fo.Action == core.FaultCorruptChecksum || fo.Action == core.FaultTruncate {
		raw = core.ApplyFrameFault(fo.Action, raw, 236) // corrupt magic cookie byte 0
		fc = fc + "-FAULT"
		summary = fmt.Sprintf(core.Tr("异常注入(%s): %s", "Fault injection(%s): %s"), fo.Action, summary)
		isErr = true
	}
	dst := serverReplyAddr(req, resp)
	s.mu.RLock()
	hook := s.sendHook
	conn := s.conn
	l2 := s.l2
	srcMAC := s.l2SrcMAC
	srcPort := s.cfg.Port
	serverID := net.ParseIP(s.cfg.ServerID).To4()
	s.mu.RUnlock()
	if srcPort <= 0 || srcPort > 65535 {
		srcPort = DefaultPort
	}

	// RFC 2131 §4.1: When Npcap L2 is active, transmit ALL replies directly on the selected
	// adapter so neither multi-NIC/TUN broadcast routing nor Firewall can misroute/drop them.
	peerLabel := dst.String()
	var txFields []core.FieldDetail
	sentL2 := false
	if hook == nil && l2 != nil && serverID != nil {
		var dstMAC [6]byte
		var dstIP net.IP
		var dstPort uint16
		var modeTag string
		switch {
		case !isZeroIP(req.GIAddr):
			// Relayed reply -> unicast to relay agent giaddr:srcPort (preserve relay L2 MAC).
			dstIP = req.GIAddr.To4()
			dstPort = uint16(srcPort)
			if rxMeta.active {
				dstMAC = rxMeta.srcMAC
			} else {
				dstMAC = core.BroadcastMAC
			}
			modeTag = core.Tr("L2中继", "L2 Relay")
		case resp.GetMsgType() == MsgNak:
			// Direct DHCPNAK -> MUST broadcast 255.255.255.255:68 on the bound adapter.
			dstIP = net.IPv4bcast.To4()
			dstPort = DefaultClientPort
			dstMAC = core.BroadcastMAC
			modeTag = core.Tr("L2广播", "L2 Bcast")
		case !isZeroIP(req.CIAddr):
			// RENEWING / REBINDING / INFORM -> unicast ciaddr:68.
			dstIP = req.CIAddr.To4()
			dstPort = DefaultClientPort
			if rxMeta.active {
				dstMAC = rxMeta.srcMAC
			} else {
				copy(dstMAC[:], req.CHAddr[0:6])
			}
			modeTag = core.Tr("L2单播", "L2 Unicast")
		case (req.Flags & FlagBroadcast) != 0:
			// B=1 -> MUST broadcast 255.255.255.255:68 on the bound adapter.
			dstIP = net.IPv4bcast.To4()
			dstPort = DefaultClientPort
			dstMAC = core.BroadcastMAC
			modeTag = core.Tr("L2广播", "L2 Bcast")
		case !isZeroIP(resp.YIAddr):
			// B=0, giaddr=0, ciaddr=0 -> L2 unicast directly to client chaddr / yiaddr:68.
			dstIP = resp.YIAddr.To4()
			dstPort = DefaultClientPort
			copy(dstMAC[:], req.CHAddr[0:6])
			modeTag = core.Tr("L2单播", "L2 Unicast")
		default:
			dstIP = net.IPv4bcast.To4()
			dstPort = DefaultClientPort
			dstMAC = core.BroadcastMAC
			modeTag = core.Tr("L2广播", "L2 Bcast")
		}
		ethFrame, berr := core.BuildEthIPv4UDPFrame(dstMAC, srcMAC, serverID, dstIP, uint16(srcPort), dstPort, raw)
		if berr != nil {
			s.gov.IncError()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("构造 L2 应答帧失败: %v", "Failed to build L2 reply frame: %v"), berr), true)
			return
		}
		if serr := l2.SendPacket(ethFrame); serr == nil {
			sentL2 = true
			peerLabel = fmt.Sprintf("%s:%d (%s %s)", dstIP, dstPort, modeTag, core.FormatMAC(dstMAC))
			summary = fmt.Sprintf("[%s] %s", modeTag, summary)
			txFields = []core.FieldDetail{
				{Name: "Ethernet L2", Raw: fmt.Sprintf("%s → %s", core.FormatMAC(srcMAC), core.FormatMAC(dstMAC)), Value: "EtherType=0x0800 (Npcap L2)"},
				{Name: "IPv4 L3", Raw: fmt.Sprintf("%s → %s", serverID, dstIP), Value: "Proto=17 (UDP)"},
				{Name: "UDP L4", Raw: fmt.Sprintf("%d → %d", srcPort, dstPort), Value: fmt.Sprintf("%d B", len(raw))},
			}
		} else {
			if conn == nil {
				s.gov.IncError()
				s.logSys("ERROR", fmt.Sprintf(core.Tr("L2 发送失败: %v", "L2 send failed: %v"), serr), true)
				return
			}
			s.logSys("WARN", fmt.Sprintf(core.Tr("L2 发送失败，回退 UDP: %v", "L2 send failed, falling back to UDP: %v"), serr), true)
		}
	}

	if !sentL2 {
		if hook != nil {
			if err := hook(dst, raw); err != nil {
				s.gov.IncError()
				s.logSys("ERROR", fmt.Sprintf(core.Tr("发送应答到 %s 失败: %v", "Failed to send reply to %s: %v"), dst.String(), err), true)
				return
			}
		} else {
			if conn == nil {
				return
			}
			if _, err := conn.WriteToUDP(raw, dst); err != nil {
				s.gov.IncError()
				s.logSys("ERROR", fmt.Sprintf(core.Tr("发送应答到 %s 失败: %v", "Failed to send reply to %s: %v"), dst.String(), err), true)
				return
			}
		}
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchPeer(peerLabel, 0, len(raw), isErr)
	s.logFrameFields(core.DirTX, peerLabel, fc, summary, raw, append(txFields, DescribeDHCPFields(raw)...), isErr)
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(true)
	now := time.Now()
	s.mu.RLock()
	leases := make([]LeaseEntry, 0, len(s.leases))
	boundCnt := 0
	for _, l := range s.leases {
		cp := *l
		if (cp.State == "BOUND" || cp.State == "OFFERED") && !cp.exp.IsZero() {
			rem := int64(cp.exp.Sub(now).Seconds())
			if rem < 0 {
				rem = 0
			}
			cp.RemainingSec = rem
		}
		if cp.State == "BOUND" {
			boundCnt++
		}
		leases = append(leases, cp)
	}
	s.mu.RUnlock()
	sort.Slice(leases, func(i, j int) bool { return ipToU32(net.ParseIP(leases[i].IP)) < ipToU32(net.ParseIP(leases[j].IP)) })
	statsMap := map[string]any{
		"startedAt":     st.StartedAt,
		"uptimeSec":     st.UptimeSec,
		"activeConns":   boundCnt,
		"totalRx":       st.TotalRx,
		"totalTx":       st.TotalTx,
		"rxBytes":       st.RxBytes,
		"txBytes":       st.TxBytes,
		"totalErrors":   st.TotalErrors,
		"droppedFrames": st.DroppedFrames,
		"rejectedConns": st.RejectedConns,
		"faultHits":     st.FaultHits,
		"lastSummary":   st.LastSummary,
		"badFrames":     s.badFrames.Load(),
		"nakCount":      s.nakCount.Load(),
		"declines":      s.declines.Load(),
		"exhausted":     s.exhausted.Load(),
		"boundLeases":   boundCnt,
	}
	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"stats":      statsMap,
		"conns":      conns,
		"leases":     leases,
		"config":     s.GetConfig(),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("dhcp:data", s.SnapshotMap())
	}
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: s.ListenAddr(), FC: fc, Summary: summary, IsError: isErr})
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	s.logFrameFields(dir, peer, fc, summary, raw, DescribeDHCPFields(raw), isErr)
}

func (s *Server) logFrameFields(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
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
		Fields:    fields,
		IsError:   isErr,
	})
}
