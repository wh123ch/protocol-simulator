package trdp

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

type MDLogEntry struct {
	Time      string `json:"time"`
	Transport string `json:"transport"`
	MsgType   string `json:"msgType"`
	ComID     uint32 `json:"comId"`
	SessionID string `json:"sessionId"`
	SourceURI string `json:"sourceUri"`
	Text      string `json:"text"`
	Confirmed bool   `json:"confirmed"`
	TimedOut  bool   `json:"timedOut"`
}

type ServerStats struct {
	ComIDs    int    `json:"comIds"`
	PDPackets uint64 `json:"pdPackets"`
	PDPublish uint64 `json:"pdPublish"`
	MDPackets uint64 `json:"mdPackets"`
	Confirms  uint64 `json:"confirms"`
	SDTErrors uint64 `json:"sdtErrors"`
	FCSErrors uint64 `json:"fcsErrors"`
}

type Server struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ServerConfig
	running   bool
	pdConn    *net.UDPConn
	mcConns   []*net.UDPConn
	mdUDP      *net.UDPConn
	mdTCP      net.Listener
	mdTCPConns map[net.Conn]bool
	pdAddr     string
	mdAddr    string
	comIDs    map[uint32]*ComIDEntry
	mdLog     []MDLogEntry
	pendingMc map[[16]byte]chan struct{}
	sscMap    map[uint32]uint32
	stopCh    chan struct{}

	seqPD     atomic.Uint32
	seqMD     atomic.Uint32
	pdPackets atomic.Uint64
	pdPub     atomic.Uint64
	mdPackets atomic.Uint64
	confirms  atomic.Uint64
	sdtErrors atomic.Uint64
	fcsErrors atomic.Uint64
	wg        sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:      host,
		cfg:       DefaultServerConfig(),
		comIDs:    make(map[uint32]*ComIDEntry),
		pendingMc:  make(map[[16]byte]chan struct{}),
		sscMap:     make(map[uint32]uint32),
		mdTCPConns: make(map[net.Conn]bool),
	}
	s.loadComIDsLocked(s.cfg)
	return s
}

func (s *Server) loadComIDsLocked(cfg ServerConfig) {
	s.comIDs = make(map[uint32]*ComIDEntry, len(cfg.ComIDs))
	for _, c := range cfg.ComIDs {
		cp := c
		cp.Fields = append([]DatasetField(nil), c.Fields...)
		s.comIDs[cp.ComID] = &cp
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.MulticastGroups = append([]string(nil), s.cfg.MulticastGroups...)
	cp.ComIDs = make([]ComIDEntry, len(s.cfg.ComIDs))
	for i, c := range s.cfg.ComIDs {
		cp.ComIDs[i] = c
		cp.ComIDs[i].Fields = append([]DatasetField(nil), c.Fields...)
	}
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.loadComIDsLocked(cfg)
	s.mu.Unlock()
}

func (s *Server) PDListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.pdAddr }
func (s *Server) MDListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.mdAddr }

func (s *Server) ListComIDs() []ComIDEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ComIDEntry, 0, len(s.comIDs))
	for _, c := range s.comIDs {
		cp := *c
		cp.Fields = append([]DatasetField(nil), c.Fields...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ComID < out[j].ComID })
	return out
}

func (s *Server) ListMDLog() []MDLogEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]MDLogEntry(nil), s.mdLog...)
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	n := len(s.comIDs)
	s.mu.RUnlock()
	return ServerStats{
		ComIDs: n, PDPackets: s.pdPackets.Load(), PDPublish: s.pdPub.Load(),
		MDPackets: s.mdPackets.Load(), Confirms: s.confirms.Load(),
		SDTErrors: s.sdtErrors.Load(), FCSErrors: s.fcsErrors.Load(),
	}
}

func (s *Server) UpdateComID(comID uint32, dataHex, text string) error {
	if _, err := parseHexBytes(dataHex); err != nil {
		return err
	}
	s.mu.Lock()
	c, ok := s.comIDs[comID]
	if !ok {
		c = &ComIDEntry{ComID: comID, Name: fmt.Sprintf("ComID %d", comID), Kind: "PD", ReplyComID: comID}
		s.comIDs[comID] = c
	}
	c.DataHex = strings.ToUpper(strings.TrimSpace(dataHex))
	c.Text = text
	s.mu.Unlock()
	s.host.Emit("trdp:comids", s.ListComIDs())
	return nil
}

func (s *Server) buildComIDPayloadLocked(c *ComIDEntry) []byte {
	var ds []byte
	if len(c.Fields) > 0 {
		if b, err := MarshalDataset(c.Fields); err == nil {
			ds = b
		}
	}
	if len(ds) == 0 && strings.TrimSpace(c.DataHex) != "" {
		ds, _ = parseHexBytes(c.DataHex)
	}
	if len(ds) == 0 && c.Text != "" {
		ds = []byte(c.Text)
	}
	if c.EnableSDTv2 {
		s.sscMap[c.ComID]++
		sid := MakeSDTv2SID(c.SMI, parseUUID16(s.cfg.CSTUUIDHex), c.STC)
		ds = AppendSDTv2(ds, s.sscMap[c.ComID], sid)
	}
	return ds
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("TRDP 服务端已在运行中", "TRDP server is already running"))
	}
	s.cfg = cfg
	s.loadComIDsLocked(cfg)
	s.pdAddr = ""
	s.mdAddr = ""
	useUDP := cfg.Transport != "tcp"
	useTCP := cfg.Transport != "udp"

	var pdConn *net.UDPConn
	var mdUDP *net.UDPConn
	var mdTCP net.Listener
	actualPDPort := cfg.PDPort
	actualMDPort := cfg.MDPort
	if useUDP {
		pdAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.PDPort)))
		if err != nil {
			s.mu.Unlock()
			return err
		}
		pc, err := net.ListenUDP("udp", pdAddr)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		pdConn = pc
		actualPDPort = pc.LocalAddr().(*net.UDPAddr).Port
		mdAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.MDPort)))
		if err != nil {
			_ = pc.Close()
			s.mu.Unlock()
			return err
		}
		mu, err := net.ListenUDP("udp", mdAddr)
		if err != nil {
			_ = pc.Close()
			s.mu.Unlock()
			return err
		}
		mdUDP = mu
		actualMDPort = mu.LocalAddr().(*net.UDPAddr).Port
		s.pdConn = pdConn
		s.mdUDP = mdUDP
		s.pdAddr = pdConn.LocalAddr().String()
		s.mdAddr = mdUDP.LocalAddr().String()
	}
	if useTCP {
		mt, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(actualMDPort)))
		if err != nil {
			if pdConn != nil {
				_ = pdConn.Close()
				s.pdConn = nil
			}
			if mdUDP != nil {
				_ = mdUDP.Close()
				s.mdUDP = nil
			}
			s.mu.Unlock()
			return err
		}
		mdTCP = mt
		s.mdTCP = mt
		if s.mdAddr == "" {
			s.mdAddr = mt.Addr().String()
		}
	}
	s.stopCh = make(chan struct{})
	s.mcConns = nil
	if useUDP {
		for _, grp := range cfg.MulticastGroups {
			if strings.TrimSpace(grp) == "" {
				continue
			}
			if ma, merr := net.ResolveUDPAddr("udp4", net.JoinHostPort(grp, strconv.Itoa(actualPDPort))); merr == nil {
				if mc, lerr := net.ListenMulticastUDP("udp4", nil, ma); lerr == nil {
					s.mcConns = append(s.mcConns, mc)
					s.wg.Add(1)
					go s.servePD(mc)
				}
			}
		}
	}
	s.running = true
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf(core.Tr("TRDP 服务端已启动 (%s): PD %s | MD %s", "TRDP server started (%s): PD %s | MD %s"), strings.ToUpper(cfg.Transport), s.pdAddr, s.mdAddr)})
	if pdConn != nil {
		s.wg.Add(1)
		go s.servePD(pdConn)
	}
	if mdUDP != nil {
		s.wg.Add(1)
		go s.serveMDUDP(mdUDP)
	}
	if mdTCP != nil {
		s.wg.Add(1)
		go s.serveMDTCP(mdTCP)
	}
	s.wg.Add(1)
	go s.autoPublishLoop()
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	close(s.stopCh)
	pc, mu, mt := s.pdConn, s.mdUDP, s.mdTCP
	mcs := s.mcConns
	s.pdConn, s.mdUDP, s.mdTCP, s.mcConns = nil, nil, nil, nil
	active := make([]net.Conn, 0, len(s.mdTCPConns))
	for c := range s.mdTCPConns {
		active = append(active, c)
	}
	s.mdTCPConns = make(map[net.Conn]bool)
	s.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
	for _, mc := range mcs {
		_ = mc.Close()
	}
	if mu != nil {
		_ = mu.Close()
	}
	if mt != nil {
		_ = mt.Close()
	}
	for _, c := range active {
		_ = c.Close()
	}
	s.wg.Wait()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("TRDP 服务端已停止", "TRDP server stopped")})
	return nil
}

func (s *Server) autoPublishLoop() {
	defer s.wg.Done()
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	last := make(map[uint32]time.Time)
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-t.C:
			s.mu.Lock()
			conn := s.pdConn
			etb, op := s.cfg.EtbTopoCnt, s.cfg.OpTrnTopoCnt
			for _, c := range s.comIDs {
				if c.Kind != "PD" || !c.AutoPublish || strings.TrimSpace(c.TargetAddr) == "" {
					continue
				}
				cy := c.CycleMs
				if cy < 100 {
					cy = 500
				}
				if l, ok := last[c.ComID]; ok && now.Sub(l) < time.Duration(cy)*time.Millisecond {
					continue
				}
				last[c.ComID] = now
				dst, err := net.ResolveUDPAddr("udp", c.TargetAddr)
				if err != nil || conn == nil {
					continue
				}
				ds := s.buildComIDPayloadLocked(c)
				raw := encodePD(PDPacket{SeqCounter: s.seqPD.Add(1), MsgType: MsgPd, ComID: c.ComID, EtbTopoCnt: etb, OpTrnTopoCnt: op, Dataset: ds})
				if _, err := conn.WriteToUDP(raw, dst); err == nil {
					s.pdPub.Add(1)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *Server) servePD(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		p, err := decodePD(raw)
		if err != nil {
			s.fcsErrors.Add(1)
			s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: "PD-ERR", Summary: err.Error(), RawHex: formatHex(raw), Fields: DescribePDFields(raw), IsError: true})
			continue
		}
		s.pdPackets.Add(1)
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: p.MsgType, Summary: fmt.Sprintf("PD %s ComID=%d seq=%d len=%d", p.MsgType, p.ComID, p.SeqCounter, len(p.Dataset)), RawHex: formatHex(raw), Fields: DescribePDFields(raw)})

		// Optional strict topology check (IEC 61375-2-3).
		s.mu.RLock()
		strictTopo := s.cfg.StrictTopoCheck
		etb, op := s.cfg.EtbTopoCnt, s.cfg.OpTrnTopoCnt
		s.mu.RUnlock()
		if strictTopo && ((p.EtbTopoCnt != 0 && p.EtbTopoCnt != etb) || (p.OpTrnTopoCnt != 0 && p.OpTrnTopoCnt != op)) {
			if p.MsgType == MsgPr {
				resp := encodePD(PDPacket{SeqCounter: s.seqPD.Add(1), MsgType: MsgPe, ComID: p.ComID, EtbTopoCnt: etb, OpTrnTopoCnt: op})
				_, _ = conn.WriteToUDP(resp, remote)
			}
			continue
		}

		switch p.MsgType {
		case MsgPd:
			s.mu.Lock()
			c, ok := s.comIDs[p.ComID]
			if !ok {
				c = &ComIDEntry{ComID: p.ComID, Name: fmt.Sprintf("PD %d", p.ComID), Kind: "PD", ReplyComID: p.ComID}
				s.comIDs[p.ComID] = c
			}
			data := p.Dataset
			if c.EnableSDTv2 {
				sid := MakeSDTv2SID(c.SMI, parseUUID16(s.cfg.CSTUUIDHex), c.STC)
				inner, ssc, vok := VerifySDTv2(data, sid)
				if !vok {
					s.sdtErrors.Add(1)
					s.mu.Unlock()
					s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: "SDT-ERR", Summary: fmt.Sprintf(core.Tr("PD ComID=%d SDTv2 SC-32 校验失败", "PD ComID=%d SDTv2 SC-32 verification failed"), p.ComID), RawHex: formatHex(raw), Fields: DescribePDFields(raw), IsError: true})
					continue
				}
				s.sscMap[p.ComID] = ssc
				data = inner
			}
			c.DataHex = formatHex(data)
			if len(c.Fields) > 0 {
				if parsed, uerr := UnmarshalDataset(c.Fields, data); uerr == nil {
					c.Fields = parsed
				}
			}
			s.mu.Unlock()
			s.host.Emit("trdp:comids", s.ListComIDs())

		case MsgPr:
			targetID := p.ReplyComID
			if targetID == 0 {
				targetID = p.ComID
			}
			s.mu.Lock()
			c, ok := s.comIDs[targetID]
			if !ok {
				c, ok = s.comIDs[p.ComID]
			}
			var ds []byte
			if ok {
				ds = s.buildComIDPayloadLocked(c)
			}
			s.mu.Unlock()
			mt := MsgPp
			if !ok {
				mt = MsgPe
			}
			resp := encodePD(PDPacket{
				SeqCounter:   s.seqPD.Add(1),
				MsgType:      mt,
				ComID:        targetID,
				EtbTopoCnt:   etb,
				OpTrnTopoCnt: op,
				Dataset:      ds,
			})
			_, _ = conn.WriteToUDP(resp, remote)
			s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: remote.String(), FC: mt, Summary: fmt.Sprintf("PD %s ComID=%d len=%d", mt, targetID, len(ds)), RawHex: formatHex(resp), Fields: DescribePDFields(resp), IsError: mt == MsgPe})
		}
	}
}

func (s *Server) serveMDUDP(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		m, err := decodeMD(raw)
		if err != nil {
			s.fcsErrors.Add(1)
			continue
		}
		s.handleMD("UDP", remote.String(), m, func(resp MDPacket) {
			out := encodeMD(resp)
			_, _ = conn.WriteToUDP(out, remote)
			s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "udp:" + remote.String(), FC: resp.MsgType, Summary: fmt.Sprintf("MD %s ComID=%d status=%d", resp.MsgType, resp.ComID, resp.ReplyStatus), RawHex: formatHex(out), Fields: DescribeMDFields(resp), IsError: resp.MsgType == MsgMe})
		})
	}
}

func (s *Server) serveMDTCP(ln net.Listener) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		if s.mdTCPConns == nil {
			s.mdTCPConns = make(map[net.Conn]bool)
		}
		s.mdTCPConns[c] = true
		s.wg.Add(1)
		s.mu.Unlock()
		go func(conn net.Conn) {
			defer s.wg.Done()
			peer := conn.RemoteAddr().String()
			s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: "tcp:" + peer, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("TRDP MD/TCP 客户端已连接: %s", "TRDP MD/TCP client connected: %s"), peer)})
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				delete(s.mdTCPConns, conn)
				s.mu.Unlock()
				s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: "tcp:" + peer, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("TRDP MD/TCP 客户端已断开: %s", "TRDP MD/TCP client disconnected: %s"), peer)})
			}()
			for {
				m, _, err := readTCPMD(conn)
				if err != nil {
					return
				}
				s.handleMD("TCP", conn.RemoteAddr().String(), m, func(resp MDPacket) {
					out := encodeMD(resp)
					_, _ = conn.Write(out)
					s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "tcp:" + conn.RemoteAddr().String(), FC: resp.MsgType, Summary: fmt.Sprintf("MD %s ComID=%d status=%d", resp.MsgType, resp.ComID, resp.ReplyStatus), RawHex: formatHex(out), Fields: DescribeMDFields(resp), IsError: resp.MsgType == MsgMe})
				})
			}
		}(c)
	}
}

func (s *Server) handleMD(transport, remote string, m MDPacket, send func(MDPacket)) {
	s.mdPackets.Add(1)
	sidHex := strings.ToUpper(hex.EncodeToString(m.SessionID[:4]))
	s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: strings.ToLower(transport) + ":" + remote, FC: m.MsgType, Summary: fmt.Sprintf("MD %s ComID=%d sid=%s len=%d", m.MsgType, m.ComID, sidHex, len(m.Dataset)), RawHex: formatHex(encodeMD(m)), Fields: DescribeMDFields(m)})

	if m.MsgType == MsgMc {
		s.confirms.Add(1)
		s.mu.Lock()
		if ch := s.pendingMc[m.SessionID]; ch != nil {
			close(ch)
			delete(s.pendingMc, m.SessionID)
		}
		for i := range s.mdLog {
			if s.mdLog[i].SessionID == sidHex && !s.mdLog[i].Confirmed {
				s.mdLog[i].Confirmed = true
				break
			}
		}
		s.mu.Unlock()
		s.host.Emit("trdp:mdlog", s.ListMDLog())
		return
	}

	s.mu.Lock()
	strictTopo := s.cfg.StrictTopoCheck
	etb, op := s.cfg.EtbTopoCnt, s.cfg.OpTrnTopoCnt
	requireConfirm := s.cfg.MDRequireConfirm
	confirmTO := time.Duration(s.cfg.ConfirmTimeoutMs) * time.Millisecond
	srcURI := s.cfg.SourceURI
	if strictTopo && ((m.EtbTopoCnt != 0 && m.EtbTopoCnt != etb) || (m.OpTrnTopoCnt != 0 && m.OpTrnTopoCnt != op)) {
		s.mu.Unlock()
		if m.MsgType == MsgMr {
			send(MDPacket{SeqCounter: s.seqMD.Add(1), MsgType: MsgMe, ComID: m.ComID, EtbTopoCnt: etb, OpTrnTopoCnt: op, ReplyStatus: ReplyBadTopo, SessionID: m.SessionID, SourceURI: srcURI, DestURI: m.SourceURI})
		}
		return
	}

	entry := MDLogEntry{
		Time: time.Now().Format("15:04:05.000"), Transport: transport, MsgType: m.MsgType,
		ComID: m.ComID, SessionID: sidHex, SourceURI: m.SourceURI, Text: string(m.Dataset),
	}
	s.mdLog = append([]MDLogEntry{entry}, s.mdLog...)
	if len(s.mdLog) > 100 {
		s.mdLog = s.mdLog[:100]
	}
	c, ok := s.comIDs[m.ComID]
	var replyDS []byte
	if ok {
		if c.Text != "" {
			replyDS = []byte(c.Text)
		} else {
			replyDS = s.buildComIDPayloadLocked(c)
		}
	} else {
		replyDS = []byte(fmt.Sprintf(`{"ok":true,"comId":%d,"echo":%q}`, m.ComID, string(m.Dataset)))
	}
	s.mu.Unlock()
	s.host.Emit("trdp:mdlog", s.ListMDLog())

	if m.MsgType == MsgMr {
		mt := MsgMp
		var waitCh chan struct{}
		if requireConfirm {
			mt = MsgMq
			waitCh = make(chan struct{})
			s.mu.Lock()
			s.pendingMc[m.SessionID] = waitCh
			s.mu.Unlock()
		}
		send(MDPacket{
			SeqCounter: s.seqMD.Add(1), MsgType: mt, ComID: m.ComID,
			EtbTopoCnt: etb, OpTrnTopoCnt: op, ReplyStatus: ReplyOK,
			SessionID: m.SessionID, SourceURI: srcURI, DestURI: m.SourceURI, Dataset: replyDS,
		})
		if waitCh != nil {
			s.wg.Add(1)
			go func(sid [16]byte, sidStr string) {
				defer s.wg.Done()
				t := time.NewTimer(confirmTO)
				defer t.Stop()
				select {
				case <-waitCh:
				case <-s.stopCh:
				case <-t.C:
					s.mu.Lock()
					delete(s.pendingMc, sid)
					for i := range s.mdLog {
						if s.mdLog[i].SessionID == sidStr && !s.mdLog[i].Confirmed {
							s.mdLog[i].TimedOut = true
							break
						}
					}
					s.mu.Unlock()
					s.host.Emit("trdp:mdlog", s.ListMDLog())
				}
			}(m.SessionID, sidHex)
		}
	}
}
