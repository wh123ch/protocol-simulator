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
}

type ServerStats struct {
	ComIDs    int    `json:"comIds"`
	PDPackets uint64 `json:"pdPackets"`
	MDPackets uint64 `json:"mdPackets"`
	Confirms  uint64 `json:"confirms"`
	FCSErrors uint64 `json:"fcsErrors"`
}

type Server struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ServerConfig
	running   bool
	pdConn    *net.UDPConn
	mdUDP     *net.UDPConn
	mdTCP     net.Listener
	pdAddr    string
	mdAddr    string
	comIDs    map[uint32]*ComIDEntry
	mdLog     []MDLogEntry
	pendingMc map[[16]byte]int // sessionId -> index in mdLog

	seqPD     atomic.Uint32
	seqMD     atomic.Uint32
	pdPackets atomic.Uint64
	mdPackets atomic.Uint64
	confirms  atomic.Uint64
	fcsErrors atomic.Uint64
	wg        sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:      host,
		cfg:       DefaultServerConfig(),
		comIDs:    make(map[uint32]*ComIDEntry),
		pendingMc: make(map[[16]byte]int),
	}
	s.loadComIDsLocked(s.cfg)
	return s
}

func (s *Server) loadComIDsLocked(cfg ServerConfig) {
	s.comIDs = make(map[uint32]*ComIDEntry, len(cfg.ComIDs))
	for _, c := range cfg.ComIDs {
		cp := c
		s.comIDs[cp.ComID] = &cp
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.ComIDs = append([]ComIDEntry(nil), s.cfg.ComIDs...)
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
		out = append(out, *c)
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
		ComIDs:    n,
		PDPackets: s.pdPackets.Load(),
		MDPackets: s.mdPackets.Load(),
		Confirms:  s.confirms.Load(),
		FCSErrors: s.fcsErrors.Load(),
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

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("TRDP 服务端已在运行中")
	}
	s.cfg = cfg
	s.loadComIDsLocked(cfg)

	pdAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.PDPort)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	pdConn, err := net.ListenUDP("udp", pdAddr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	mdAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.MDPort)))
	if err != nil {
		_ = pdConn.Close()
		s.mu.Unlock()
		return err
	}
	mdUDP, err := net.ListenUDP("udp", mdAddr)
	if err != nil {
		_ = pdConn.Close()
		s.mu.Unlock()
		return err
	}
	actualMDPort := mdUDP.LocalAddr().(*net.UDPAddr).Port
	mdTCP, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(actualMDPort)))
	if err != nil {
		_ = pdConn.Close()
		_ = mdUDP.Close()
		s.mu.Unlock()
		return err
	}
	s.pdConn = pdConn
	s.mdUDP = mdUDP
	s.mdTCP = mdTCP
	s.pdAddr = pdConn.LocalAddr().String()
	s.mdAddr = mdUDP.LocalAddr().String()
	s.running = true
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf("TRDP 服务端已启动: PD UDP %s | MD UDP+TCP %s", s.pdAddr, s.mdAddr)})
	s.wg.Add(3)
	go s.servePD(pdConn)
	go s.serveMDUDP(mdUDP)
	go s.serveMDTCP(mdTCP)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	pc, mu, mt := s.pdConn, s.mdUDP, s.mdTCP
	s.pdConn, s.mdUDP, s.mdTCP = nil, nil, nil
	s.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
	if mu != nil {
		_ = mu.Close()
	}
	if mt != nil {
		_ = mt.Close()
	}
	s.wg.Wait()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: "TRDP 服务端已停止"})
	return nil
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
			s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: "PD-ERR", Summary: err.Error(), RawHex: formatHex(raw), IsError: true})
			continue
		}
		s.pdPackets.Add(1)
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: p.MsgType, Summary: fmt.Sprintf("PD %s ComID=%d seq=%d len=%d", p.MsgType, p.ComID, p.SeqCounter, len(p.Dataset)), RawHex: formatHex(raw)})

		switch p.MsgType {
		case MsgPd:
			s.mu.Lock()
			c, ok := s.comIDs[p.ComID]
			if !ok {
				c = &ComIDEntry{ComID: p.ComID, Name: fmt.Sprintf("PD %d", p.ComID), Kind: "PD", ReplyComID: p.ComID}
				s.comIDs[p.ComID] = c
			}
			c.DataHex = formatHex(p.Dataset)
			s.mu.Unlock()
			s.host.Emit("trdp:comids", s.ListComIDs())

		case MsgPr:
			targetID := p.ReplyComID
			if targetID == 0 {
				targetID = p.ComID
			}
			s.mu.RLock()
			c, ok := s.comIDs[targetID]
			if !ok {
				c, ok = s.comIDs[p.ComID]
			}
			etb, op := s.cfg.EtbTopoCnt, s.cfg.OpTrnTopoCnt
			var ds []byte
			if ok {
				ds, _ = parseHexBytes(c.DataHex)
				if len(ds) == 0 && c.Text != "" {
					ds = []byte(c.Text)
				}
			}
			s.mu.RUnlock()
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
			s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: remote.String(), FC: mt, Summary: fmt.Sprintf("PD %s ComID=%d len=%d", mt, targetID, len(ds)), RawHex: formatHex(resp), IsError: mt == MsgPe})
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
			s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: "MD-ERR", Summary: err.Error(), IsError: true})
			continue
		}
		s.handleMD("UDP", remote.String(), m, func(resp MDPacket) {
			out := encodeMD(resp)
			_, _ = conn.WriteToUDP(out, remote)
			s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "udp:" + remote.String(), FC: resp.MsgType, Summary: fmt.Sprintf("MD %s ComID=%d", resp.MsgType, resp.ComID), RawHex: formatHex(out)})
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
		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			defer func() { _ = conn.Close() }()
			for {
				m, _, err := readTCPMD(conn)
				if err != nil {
					if !strings.Contains(err.Error(), "EOF") && !strings.Contains(err.Error(), "closed") {
						s.fcsErrors.Add(1)
					}
					return
				}
				s.handleMD("TCP", conn.RemoteAddr().String(), m, func(resp MDPacket) {
					out := encodeMD(resp)
					_, _ = conn.Write(out)
					s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "tcp:" + conn.RemoteAddr().String(), FC: resp.MsgType, Summary: fmt.Sprintf("MD %s ComID=%d", resp.MsgType, resp.ComID), RawHex: formatHex(out)})
				})
			}
		}(c)
	}
}

func (s *Server) handleMD(transport, remote string, m MDPacket, send func(MDPacket)) {
	s.mdPackets.Add(1)
	sidHex := strings.ToUpper(hex.EncodeToString(m.SessionID[:4]))
	s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: strings.ToLower(transport) + ":" + remote, FC: m.MsgType, Summary: fmt.Sprintf("MD %s ComID=%d sid=%s len=%d", m.MsgType, m.ComID, sidHex, len(m.Dataset))})

	if m.MsgType == MsgMc {
		s.confirms.Add(1)
		s.mu.Lock()
		for i := range s.mdLog {
			if s.mdLog[i].SessionID == sidHex && !s.mdLog[i].Confirmed {
				s.mdLog[i].Confirmed = true
				break
			}
		}
		delete(s.pendingMc, m.SessionID)
		s.mu.Unlock()
		s.host.Emit("trdp:mdlog", s.ListMDLog())
		return
	}

	s.mu.Lock()
	entry := MDLogEntry{
		Time: time.Now().Format("15:04:05.000"), Transport: transport, MsgType: m.MsgType,
		ComID: m.ComID, SessionID: sidHex, SourceURI: m.SourceURI, Text: string(m.Dataset),
	}
	s.mdLog = append([]MDLogEntry{entry}, s.mdLog...)
	if len(s.mdLog) > 100 {
		s.mdLog = s.mdLog[:100]
	}
	requireConfirm := s.cfg.MDRequireConfirm
	srcURI := s.cfg.SourceURI
	etb, op := s.cfg.EtbTopoCnt, s.cfg.OpTrnTopoCnt
	c, ok := s.comIDs[m.ComID]
	var replyDS []byte
	if ok {
		if c.Text != "" {
			replyDS = []byte(c.Text)
		} else {
			replyDS, _ = parseHexBytes(c.DataHex)
		}
	} else {
		replyDS = []byte(fmt.Sprintf(`{"ok":true,"comId":%d,"echo":%q}`, m.ComID, string(m.Dataset)))
	}
	s.mu.Unlock()
	s.host.Emit("trdp:mdlog", s.ListMDLog())

	if m.MsgType == MsgMr {
		mt := MsgMp
		if requireConfirm {
			mt = MsgMq
			s.mu.Lock()
			s.pendingMc[m.SessionID] = 0
			s.mu.Unlock()
		}
		send(MDPacket{
			SeqCounter:   s.seqMD.Add(1),
			MsgType:      mt,
			ComID:        m.ComID,
			EtbTopoCnt:   etb,
			OpTrnTopoCnt: op,
			ReplyStatus:  0,
			SessionID:    m.SessionID,
			SourceURI:    srcURI,
			DestURI:      m.SourceURI,
			Dataset:      replyDS,
		})
	}
}
