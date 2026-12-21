package knxnetip

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

type tunnelSession struct {
	ChannelID  uint8
	CtrlAddr   *net.UDPAddr
	DataAddr   *net.UDPAddr
	TunnelAddr uint16
	TxSeq      uint8
	RxSeq      uint8
	LastSeen   time.Time
}

type ServerStats struct {
	ActiveTunnels uint64 `json:"activeTunnels"`
	SearchCount   uint64 `json:"searchCount"`
	TunnelReqs    uint64 `json:"tunnelReqs"`
	RoutingInds   uint64 `json:"routingInds"`
	GroupWrites   uint64 `json:"groupWrites"`
	GroupReads    uint64 `json:"groupReads"`
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	points     map[uint16]*GroupPoint
	pointOrder []uint16
	sessions   map[uint8]*tunnelSession
	nextCh     uint8
	stats      ServerStats

	conn       *net.UDPConn
	mconn      *net.UDPConn
	listenAddr string
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:     host,
		points:   make(map[uint16]*GroupPoint),
		sessions: make(map[uint8]*tunnelSession),
		nextCh:   1,
	}
	s.ApplyConfig(DefaultServerConfig())
	return s
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.Host == "" {
		cfg.Host = "0.0.0.0"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.MaxTunnels <= 0 {
		cfg.MaxTunnels = 8
	}
	if cfg.PhysicalAddress == "" {
		cfg.PhysicalAddress = "1.1.0"
	}
	if cfg.TunnelBaseAddr == "" {
		cfg.TunnelBaseAddr = "1.1.240"
	}
	if cfg.MulticastGroup == "" {
		cfg.MulticastGroup = DefaultMulticast
	}
	s.cfg = cfg
	s.points = make(map[uint16]*GroupPoint)
	s.pointOrder = nil
	for _, p := range cfg.Points {
		ga, err := ParseGroupAddr(p.Address)
		if err != nil {
			continue
		}
		cp := p
		s.points[ga] = &cp
		s.pointOrder = append(s.pointOrder, ga)
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Points = make([]GroupPoint, 0, len(s.pointOrder))
	for _, ga := range s.pointOrder {
		if p, ok := s.points[ga]; ok {
			cp.Points = append(cp.Points, *p)
		}
	}
	return cp
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) ListPoints() []GroupPoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]GroupPoint, 0, len(s.pointOrder))
	for _, ga := range s.pointOrder {
		if p, ok := s.points[ga]; ok {
			out = append(out, *p)
		}
	}
	return out
}

func (s *Server) ListSessions() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]map[string]any, 0, len(s.sessions))
	for _, sess := range s.sessions {
		out = append(out, map[string]any{
			"channelId":  sess.ChannelID,
			"ctrlAddr":   sess.CtrlAddr.String(),
			"dataAddr":   sess.DataAddr.String(),
			"tunnelAddr": FormatIndividualAddr(sess.TunnelAddr),
			"txSeq":      sess.TxSeq,
			"rxSeq":      sess.RxSeq,
		})
	}
	return out
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.stats
	st.ActiveTunnels = uint64(len(s.sessions))
	return st
}

func (s *Server) UpdatePoint(addrStr, value string) error {
	ga, err := ParseGroupAddr(addrStr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	pt, ok := s.points[ga]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("组地址不存在: %s", addrStr)
	}
	pt.Value = value
	dpt := pt.DPT
	s.mu.Unlock()

	if compact, data, err := EncodeDPT(dpt, value); err == nil {
		phys, _ := ParseIndividualAddr(s.cfg.PhysicalAddress)
		cemi := EncodeCEMI(CEMILData{MsgCode: CEMILDataInd, SrcAddr: phys, DstAddr: ga, APCI: APCIGroupValueWrite, Compact: compact, Data: data})
		s.broadcastIndication(0, cemi)
	}
	s.emitPoints()
	return nil
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.conn != nil {
		s.mu.Unlock()
		return nil
	}
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.Port))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.conn = conn
	s.listenAddr = conn.LocalAddr().String()
	s.stopCh = make(chan struct{})
	s.sessions = make(map[uint8]*tunnelSession)
	s.mu.Unlock()

	if s.cfg.EnableMulticast {
		maddr, merr := net.ResolveUDPAddr("udp4", fmt.Sprintf("%s:%d", s.cfg.MulticastGroup, s.cfg.Port))
		if merr == nil {
			if mc, jerr := net.ListenMulticastUDP("udp4", nil, maddr); jerr == nil {
				s.mu.Lock()
				s.mconn = mc
				s.mu.Unlock()
				s.wg.Add(1)
				go s.readLoop(mc, s.stopCh)
			}
		}
	}

	s.logSys("START", fmt.Sprintf("KNXnet/IP 服务端已监听 UDP %s (%s)", s.listenAddr, s.cfg.PhysicalAddress))
	s.wg.Add(2)
	go s.readLoop(conn, s.stopCh)
	go s.expireLoop(s.stopCh)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	conn := s.conn
	mconn := s.mconn
	ch := s.stopCh
	s.conn = nil
	s.mconn = nil
	s.listenAddr = ""
	s.sessions = make(map[uint8]*tunnelSession)
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if mconn != nil {
		_ = mconn.Close()
	}
	s.wg.Wait()
	s.logSys("STOP", "KNXnet/IP 服务端已停止")
	return nil
}

func (s *Server) readLoop(conn *net.UDPConn, stopCh chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				continue
			}
		}
		pkt := append([]byte(nil), buf[:n]...)
		s.handlePacket(remote, pkt)
	}
}

func (s *Server) expireLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-t.C:
			var expired []string
			s.mu.Lock()
			for id, sess := range s.sessions {
				if time.Since(sess.LastSeen) > 120*time.Second {
					expired = append(expired, fmt.Sprintf("ChannelID=%d (%s)", id, sess.CtrlAddr))
					delete(s.sessions, id)
				}
			}
			s.mu.Unlock()
			for _, desc := range expired {
				s.logSys("DISCONNECT", "KNXnet/IP Tunnel 心跳超时断开: "+desc)
			}
		}
	}
}

func (s *Server) serverHPAI() HPAI {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ip := net.ParseIP("127.0.0.1")
	port := uint16(s.cfg.Port)
	if s.conn != nil {
		if ua, ok := s.conn.LocalAddr().(*net.UDPAddr); ok {
			if ua.IP != nil && !ua.IP.IsUnspecified() {
				ip = ua.IP
			}
			port = uint16(ua.Port)
		}
	}
	return HPAI{Proto: 0x01, IP: ip, Port: port}
}

func (s *Server) handlePacket(remote *net.UDPAddr, raw []byte) {
	fc, sum := DescribeFrame(raw)
	s.logFrame(core.DirRX, remote.String(), fc, sum, raw, false)

	svc, body, err := DecodeFrame(raw)
	if err != nil {
		return
	}
	switch svc {
	case SvcSearchReq:
		s.mu.Lock()
		s.stats.SearchCount++
		phys, _ := ParseIndividualAddr(s.cfg.PhysicalAddress)
		name := s.cfg.DeviceName
		s.mu.Unlock()
		var resp []byte
		resp = append(resp, EncodeHPAI(s.serverHPAI())...)
		resp = append(resp, BuildDIBDeviceInfo(phys, name)...)
		resp = append(resp, BuildDIBSuppSvcFamilies()...)
		replyTo := remote
		if hp, _, herr := DecodeHPAI(body); herr == nil && hp.Port > 0 && hp.IP != nil && !hp.IP.IsUnspecified() {
			replyTo = &net.UDPAddr{IP: hp.IP, Port: int(hp.Port)}
		}
		s.sendRaw(replyTo, EncodeFrame(SvcSearchRes, resp))

	case SvcDescriptionReq:
		s.mu.RLock()
		phys, _ := ParseIndividualAddr(s.cfg.PhysicalAddress)
		name := s.cfg.DeviceName
		s.mu.RUnlock()
		var resp []byte
		resp = append(resp, BuildDIBDeviceInfo(phys, name)...)
		resp = append(resp, BuildDIBSuppSvcFamilies()...)
		s.sendRaw(remote, EncodeFrame(SvcDescriptionRes, resp))

	case SvcConnectReq:
		ctrlHP, n1, err := DecodeHPAI(body)
		if err != nil || len(body) < n1+8 {
			s.sendRaw(remote, EncodeFrame(SvcConnectRes, []byte{0, ErrConnectionOption}))
			return
		}
		dataHP, n2, err := DecodeHPAI(body[n1:])
		if err != nil || len(body) < n1+n2+2 {
			s.sendRaw(remote, EncodeFrame(SvcConnectRes, []byte{0, ErrConnectionOption}))
			return
		}
		cri := body[n1+n2:]
		if len(cri) < 4 || cri[1] != ConnTypeTunnel {
			s.sendRaw(remote, EncodeFrame(SvcConnectRes, []byte{0, ErrConnectionType}))
			return
		}
		if cri[2] != LayerLink && cri[2] != LayerBusmon {
			s.sendRaw(remote, EncodeFrame(SvcConnectRes, []byte{0, ErrTunnellingLayer}))
			return
		}
		ctrlAddr := remote
		if ctrlHP.Port > 0 && ctrlHP.IP != nil && !ctrlHP.IP.IsUnspecified() {
			ctrlAddr = &net.UDPAddr{IP: ctrlHP.IP, Port: int(ctrlHP.Port)}
		}
		dataAddr := remote
		if dataHP.Port > 0 && dataHP.IP != nil && !dataHP.IP.IsUnspecified() {
			dataAddr = &net.UDPAddr{IP: dataHP.IP, Port: int(dataHP.Port)}
		}

		s.mu.Lock()
		if len(s.sessions) >= s.cfg.MaxTunnels {
			s.mu.Unlock()
			s.sendRaw(ctrlAddr, EncodeFrame(SvcConnectRes, []byte{0, ErrNoMoreConnections}))
			return
		}
		ch := s.nextCh
		s.nextCh++
		if s.nextCh == 0 {
			s.nextCh = 1
		}
		base, _ := ParseIndividualAddr(s.cfg.TunnelBaseAddr)
		tAddr := base + uint16(ch-1)
		s.sessions[ch] = &tunnelSession{
			ChannelID:  ch,
			CtrlAddr:   ctrlAddr,
			DataAddr:   dataAddr,
			TunnelAddr: tAddr,
			LastSeen:   time.Now(),
		}
		s.mu.Unlock()

		var resp []byte
		resp = append(resp, ch, ErrNoError)
		resp = append(resp, EncodeHPAI(s.serverHPAI())...)
		resp = append(resp, 0x04, ConnTypeTunnel, byte(tAddr>>8), byte(tAddr)) // CRD
		s.sendRaw(ctrlAddr, EncodeFrame(SvcConnectRes, resp))
		s.logSys("CONNECT", fmt.Sprintf("KNXnet/IP Tunnel 客户端已连接: %s (ChannelID=%d %s)", ctrlAddr, ch, FormatIndividualAddr(tAddr)))

	case SvcConnectionStateReq:
		if len(body) < 1 {
			return
		}
		ch := body[0]
		s.mu.Lock()
		sess, ok := s.sessions[ch]
		if ok {
			sess.LastSeen = time.Now()
		}
		s.mu.Unlock()
		st := ErrNoError
		if !ok {
			st = ErrConnectionID
		}
		s.sendRaw(remote, EncodeFrame(SvcConnectionStateRes, []byte{ch, st}))

	case SvcDisconnectReq:
		if len(body) < 1 {
			return
		}
		ch := body[0]
		s.mu.Lock()
		_, ok := s.sessions[ch]
		delete(s.sessions, ch)
		s.mu.Unlock()
		st := ErrNoError
		if !ok {
			st = ErrConnectionID
		}
		s.sendRaw(remote, EncodeFrame(SvcDisconnectRes, []byte{ch, st}))
		if ok {
			s.logSys("DISCONNECT", fmt.Sprintf("KNXnet/IP Tunnel 客户端已断开: %s (ChannelID=%d)", remote, ch))
		}

	case SvcTunnellingReq:
		if len(body) < 4 || body[0] != 0x04 {
			return
		}
		ch, seq := body[1], body[2]
		s.mu.Lock()
		sess, ok := s.sessions[ch]
		if !ok {
			s.mu.Unlock()
			s.sendRaw(remote, EncodeFrame(SvcTunnellingAck, []byte{0x04, ch, seq, ErrConnectionID}))
			return
		}
		sess.LastSeen = time.Now()
		sess.RxSeq = seq + 1
		dataAddr := sess.DataAddr
		s.stats.TunnelReqs++
		s.mu.Unlock()

		// 1. Always ACK the tunneling request first (KNXnet/IP spec)
		s.sendRaw(dataAddr, EncodeFrame(SvcTunnellingAck, []byte{0x04, ch, seq, ErrNoError}))

		cemiRaw := body[4:]
		c, cerr := DecodeCEMI(cemiRaw)
		if cerr != nil {
			return
		}
		// 2. Echo L_Data.con back to the sender tunnel
		if c.MsgCode == CEMILDataReq {
			con := c
			con.MsgCode = CEMILDataCon
			s.sendTunnelTo(ch, EncodeCEMI(con))
		}
		// 3. Process APCI against group address database & forward L_Data.ind
		s.processCEMI(ch, c)

	case SvcRoutingInd:
		s.mu.Lock()
		s.stats.RoutingInds++
		s.mu.Unlock()
		c, cerr := DecodeCEMI(body)
		if cerr != nil {
			return
		}
		s.processCEMI(0, c)

	case 0x0310: // DEVICE_CONFIGURATION_REQUEST (KNX 03_08_03)
		if len(body) >= 4 && body[0] == 0x04 {
			ch, seq := body[1], body[2]
			s.sendRaw(remote, EncodeFrame(0x0311, []byte{0x04, ch, seq, ErrNoError}))
			if cemi, ok := HandleDeviceMgmtPropRead(body[4:]); ok {
				s.sendRaw(remote, EncodeFrame(0x0310, append([]byte{0x04, ch, seq, 0x00}, cemi...)))
			}
		}

	case SvcSearchReqExt:
		phys, _ := ParseIndividualAddr(s.cfg.PhysicalAddress)
		var resp []byte
		resp = append(resp, EncodeHPAI(s.serverHPAI())...)
		resp = append(resp, BuildDIBDeviceInfo(phys, s.cfg.DeviceName)...)
		resp = append(resp, BuildDIBSuppSvcFamilies()...)
		s.sendRaw(remote, EncodeFrame(SvcSearchResExt, resp))
	}
}

func (s *Server) processCEMI(originCh uint8, c CEMILData) {
	if !c.IsGroup() {
		return
	}
	s.mu.RLock()
	phys, _ := ParseIndividualAddr(s.cfg.PhysicalAddress)
	pt, exists := s.points[c.DstAddr]
	var ptCopy GroupPoint
	if exists {
		ptCopy = *pt
	}
	s.mu.RUnlock()

	switch c.APCI {
	case APCIGroupValueWrite:
		if exists && ptCopy.Writable {
			val := DecodeDPT(ptCopy.DPT, c.Compact, c.Data)
			s.mu.Lock()
			s.points[c.DstAddr].Value = val
			s.stats.GroupWrites++
			s.mu.Unlock()
			s.emitPoints()
		}
		ind := c
		ind.MsgCode = CEMILDataInd
		s.broadcastIndication(originCh, EncodeCEMI(ind))

	case APCIGroupValueRead:
		s.mu.Lock()
		s.stats.GroupReads++
		s.mu.Unlock()
		if exists {
			if compact, data, err := EncodeDPT(ptCopy.DPT, ptCopy.Value); err == nil {
				resp := EncodeCEMI(CEMILData{
					MsgCode: CEMILDataInd,
					SrcAddr: phys,
					DstAddr: c.DstAddr,
					APCI:    APCIGroupValueResponse,
					Compact: compact,
					Data:    data,
				})
				if originCh > 0 {
					s.sendTunnelTo(originCh, resp)
				} else {
					s.broadcastIndication(0, resp)
				}
			}
		}
	}
}

func (s *Server) sendTunnelTo(ch uint8, cemi []byte) {
	s.mu.Lock()
	sess, ok := s.sessions[ch]
	if !ok {
		s.mu.Unlock()
		return
	}
	seq := sess.TxSeq
	sess.TxSeq++
	dst := sess.DataAddr
	s.mu.Unlock()

	body := append([]byte{0x04, ch, seq, 0x00}, cemi...)
	s.sendRaw(dst, EncodeFrame(SvcTunnellingReq, body))
}

func (s *Server) broadcastIndication(skipCh uint8, cemi []byte) {
	s.mu.RLock()
	var chs []uint8
	for id := range s.sessions {
		if id != skipCh {
			chs = append(chs, id)
		}
	}
	s.mu.RUnlock()
	for _, id := range chs {
		s.sendTunnelTo(id, cemi)
	}
}

func (s *Server) sendRaw(dst *net.UDPAddr, pkt []byte) {
	s.mu.RLock()
	conn := s.conn
	s.mu.RUnlock()
	if conn == nil || dst == nil {
		return
	}
	_, _ = conn.WriteToUDP(pkt, dst)
	fc, sum := DescribeFrame(pkt)
	s.logFrame(core.DirTX, dst.String(), fc, sum, pkt, false)
}

func (s *Server) emitPoints() {
	if s.host != nil {
		s.host.Emit("knx:points", s.ListPoints())
	}
}

func (s *Server) logSys(fc, msg string) {
	s.logFrame(core.DirSYS, "", fc, msg, nil, false)
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	if s.host == nil {
		return
	}
	var hx string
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
		Fields:    DescribeFields(raw),
		IsError:   isErr,
	})
}
