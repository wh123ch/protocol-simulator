package ipsec

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

type Server struct {
	host core.Host
	gov  *core.ServerGov
	sadb *SADB

	mu           sync.RWMutex
	cfg          ServerConfig
	running      bool
	udpIKE       *net.UDPConn
	udpNATT      *net.UDPConn
	tcpLn        net.Listener
	tcpConns     map[net.Conn]struct{}
	sasBySPIi    map[[8]byte]*ikeSA
	sasBySPIr    map[[8]byte]*ikeSA
	v1ByCookies  map[[16]byte]*ikeSA
	cookieSecret []byte
	stopCh       chan struct{}
	wg           sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:         host,
		gov:          core.NewServerGov(cfg.Governance),
		sadb:         NewSADB(),
		cfg:          cfg,
		tcpConns:     make(map[net.Conn]struct{}),
		sasBySPIi:    make(map[[8]byte]*ikeSA),
		sasBySPIr:    make(map[[8]byte]*ikeSA),
		v1ByCookies:  make(map[[16]byte]*ikeSA),
		cookieSecret: RandBytes(32),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.cfg
	out.Governance = s.gov.GetConfig()
	out.Profiles = append([]TunnelProfile(nil), s.cfg.Profiles...)
	return out
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.NATTPort = s.cfg.NATTPort
		cfg.Transport = s.cfg.Transport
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

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.tcpLn != nil {
		return "tcp://" + s.tcpLn.Addr().String() + " (RFC 9329 IKETCP)"
	}
	if s.udpIKE != nil {
		if s.udpNATT != nil {
			return fmt.Sprintf("udp://%s + %d", s.udpIKE.LocalAddr().String(), s.cfg.NATTPort)
		}
		return "udp://" + s.udpIKE.LocalAddr().String()
	}
	if s.cfg.Transport == "tcp" {
		return fmt.Sprintf("tcp://%s:%d", s.cfg.Host, s.cfg.Port)
	}
	return fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("IPsec 服务端已在运行", "IPsec server is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.udpIKE = nil
	s.udpNATT = nil
	s.tcpLn = nil
	s.mu.Unlock()

	if cfg.Transport == "tcp" {
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			s.logSys("ERROR", fmt.Sprintf(core.Tr("TCP 监听 %s 失败: %v", "TCP listen on %s failed: %v"), addr, err), true)
			return err
		}
		s.mu.Lock()
		s.tcpLn = ln
		s.running = true
		s.gov.MarkStarted()
		s.wg.Add(1)
		s.mu.Unlock()

		s.logSys("START", fmt.Sprintf(core.Tr("IPsec 服务启动 (RFC 9329 TCP/IKETCP): %s, 配置对端=%d", "IPsec server started (RFC 9329 TCP/IKETCP): %s, peers=%d"), ln.Addr().String(), len(cfg.Profiles)), false)
		go s.acceptTCP(ln, stopCh)
		s.emitSnapshot()
		return nil
	}

	ikeAddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	ikeConn, err := net.ListenUDP("udp4", ikeAddr)
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("UDP IKE 监听 %s 失败: %v", "UDP IKE listen on %s failed: %v"), ikeAddr.String(), err), true)
		return err
	}
	var nattConn *net.UDPConn
	if cfg.NATTPort > 0 && cfg.NATTPort != cfg.Port {
		nattAddr, rerr := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.NATTPort)))
		if rerr == nil {
			if nc, lerr := net.ListenUDP("udp4", nattAddr); lerr == nil {
				nattConn = nc
			} else {
				s.logSys("WARN", fmt.Sprintf(core.Tr("NAT-T UDP %d 监听失败（将仅使用 %d）: %v", "NAT-T UDP %d listen failed (using %d only): %v"), cfg.NATTPort, cfg.Port, lerr), true)
			}
		}
	}

	s.mu.Lock()
	s.udpIKE = ikeConn
	s.udpNATT = nattConn
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	if nattConn != nil {
		s.wg.Add(1)
	}
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("IPsec 服务启动: %s, NAT-T=%v, 配置对端=%d", "IPsec server started: %s, NAT-T=%v, peers=%d"), ikeConn.LocalAddr().String(), nattConn != nil, len(cfg.Profiles)), false)
	go s.readUDP(ikeConn, false, stopCh)
	if nattConn != nil {
		go s.readUDP(nattConn, true, stopCh)
	}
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
	ikeConn := s.udpIKE
	nattConn := s.udpNATT
	ln := s.tcpLn
	s.udpIKE = nil
	s.udpNATT = nil
	s.tcpLn = nil
	conns := make([]net.Conn, 0, len(s.tcpConns))
	for c := range s.tcpConns {
		conns = append(conns, c)
	}
	s.tcpConns = make(map[net.Conn]struct{})
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ikeConn != nil {
		_ = ikeConn.Close()
	}
	if nattConn != nil {
		_ = nattConn.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("IPsec 服务已停止", "IPsec server stopped"), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) readUDP(conn *net.UDPConn, is4500 bool, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		raw := append([]byte(nil), buf[:n]...)
		if is4500 {
			kind, body := Demux4500(raw)
			if kind == KindKeepalive {
				s.logFrame(core.DirRX, raddr.String(), "KEEPALIVE", "RFC 3948 NAT-Keepalive (0xFF)", raw, false)
				continue
			}
			if kind == KindESP {
				s.handleESP(body, raddr, conn, nil)
				continue
			}
			if kind == KindIKE {
				s.handleIKE(body, raw, raddr, conn, nil, true)
				continue
			}
		} else {
			s.handleIKE(raw, raw, raddr, conn, nil, false)
		}
	}
}

func (s *Server) acceptTCP(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		peer := c.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			_ = c.Close()
			s.logSys("REJECT", reason, true)
			continue
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.tcpConns[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(peer, peer, "IKETCP", func() { _ = c.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("IPsec TCP 连接已建立: %s (等待 RFC 9329 IKETCP)", "IPsec TCP connection established: %s (waiting for RFC 9329 IKETCP)"), peer), false)
		go s.serveTCP(c, stopCh)
	}
}

func (s *Server) serveTCP(c net.Conn, stopCh <-chan struct{}) {
	peer := c.RemoteAddr().String()
	defer func() {
		s.mu.Lock()
		delete(s.tcpConns, c)
		s.mu.Unlock()
		_ = c.Close()
		s.gov.UnregisterConn(peer)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("IPsec TCP 连接已断开: %s", "IPsec TCP connection disconnected: %s"), peer), false)
		s.wg.Done()
	}()

	if err := ReadAndVerifyTCPMagic(c); err != nil {
		s.gov.IncError()
		s.logSys("ERROR", fmt.Sprintf("[%s] %v", peer, err), true)
		return
	}
	s.logFrame(core.DirRX, peer, "IKETCP", core.Tr(`收到 RFC 9329 流前缀 "IKETCP" (不回显)`, `Received RFC 9329 stream prefix "IKETCP" (no echo)`), []byte(TCPMagicText), false)

	raddr, _ := c.RemoteAddr().(*net.TCPAddr)
	uaddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: DefaultTCPPort}
	if raddr != nil {
		uaddr = &net.UDPAddr{IP: raddr.IP, Port: raddr.Port}
	}

	for {
		select {
		case <-stopCh:
			return
		default:
		}
		kind, payload, rawFrame, err := ReadTCPFrame(c)
		if err != nil {
			return
		}
		switch kind {
		case KindEmpty:
			s.logFrame(core.DirRX, peer, "TCP-EMPTY", core.Tr("RFC 9329 Length=2 空帧忽略", "RFC 9329 Length=2 empty frame ignored"), rawFrame, false)
		case KindKeepalive:
			s.logFrame(core.DirRX, peer, "KEEPALIVE", core.Tr("RFC 9329 Keepalive (忽略)", "RFC 9329 keepalive (ignored)"), rawFrame, false)
		case KindESP:
			s.handleESP(payload, uaddr, nil, c)
		case KindIKE:
			s.handleIKE(payload, rawFrame, uaddr, nil, c, true)
		}
	}
}

func (s *Server) sendIKE(sa *ikeSA, ike []byte, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, useMarker bool, fc, summary string) {
	if tconn != nil {
		frame, err := EncodeTCPFrame(KindIKE, ike)
		if err != nil {
			s.gov.IncError()
			return
		}
		if _, err := tconn.Write(frame); err != nil {
			s.gov.IncError()
			return
		}
		s.gov.IncTx(len(frame))
		s.logFrame(core.DirTX, tconn.RemoteAddr().String(), fc, summary, frame, false)
		return
	}
	if uconn == nil || peer == nil {
		return
	}
	wire := ike
	if useMarker {
		wire = WrapNonESPMarker(ike)
	}
	if _, err := uconn.WriteToUDP(wire, peer); err != nil {
		s.gov.IncError()
		return
	}
	s.gov.IncTx(len(wire))
	s.logFrame(core.DirTX, peer.String(), fc, summary, wire, false)
}

func (s *Server) sendIKEFragments(sa *ikeSA, unenc []V2Payload, inner []V2Payload, h V2Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, useMarker bool, fc, summary string) {
	encKey, intKey := sa.myV2SK()
	maxFrag := 0
	if sa.fragSupported && tconn == nil {
		maxFrag = sa.profile.FragSize
	}
	msgs, err := SealV2MaybeFragmented(h, unenc, inner, sa.encr, encKey, sa.integ, intKey, maxFrag > 0, maxFrag)
	if err != nil {
		s.gov.IncError()
		s.logSys("ERROR", core.Tr("封装 IKEv2 SK/SKF 失败: ", "Failed to seal IKEv2 SK/SKF: ")+err.Error(), true)
		return
	}
	for i, m := range msgs {
		tag := summary
		if len(msgs) > 1 {
			tag = fmt.Sprintf("%s [Frag %d/%d]", summary, i+1, len(msgs))
		}
		s.sendIKE(sa, m, peer, uconn, tconn, useMarker, fc, tag)
	}
}

func (s *Server) handleIKE(ike []byte, rawLog []byte, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	peerStr := peer.String()
	s.gov.IncRx(len(rawLog))
	s.gov.TouchPeer(peerStr, len(rawLog), 0, false)
	if len(ike) < HeaderLen {
		s.gov.IncError()
		s.logFrame(core.DirRX, peerStr, "BAD", core.Tr("IKE 报文不足 28B", "IKE packet shorter than 28B"), rawLog, true)
		return
	}
	ver := ike[17] >> 4
	if ver == 2 {
		h, err := DecodeV2Header(ike)
		if err != nil {
			s.gov.IncError()
			s.logFrame(core.DirRX, peerStr, "BAD", err.Error(), rawLog, true)
			return
		}
		fc := V2ExchangeName(h.ExchType)
		s.logFrame(core.DirRX, peerStr, fc, fmt.Sprintf("%s MID=%d (%dB)", fc, h.MsgID, len(ike)), rawLog, false)
		if s.gov.IsOpDisabled(fc) {
			s.gov.IncDropped()
			return
		}
		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		if fo, hit := s.gov.MatchFault(fc, peerStr); hit {
			if fo.Action == core.FaultDrop {
				s.gov.IncDropped()
				return
			}
			if fo.Action == core.FaultDelay {
				time.Sleep(fo.Delay)
			}
		}
		s.dispatchV2(ike, h, peer, uconn, tconn, is4500)
		return
	}
	if ver == 1 {
		h, err := DecodeV1Header(ike)
		if err != nil {
			s.gov.IncError()
			s.logFrame(core.DirRX, peerStr, "BAD", err.Error(), rawLog, true)
			return
		}
		fc := V1ExchangeName(h.ExchType)
		s.logFrame(core.DirRX, peerStr, fc, fmt.Sprintf("%s MID=0x%08X (%dB)", fc, h.MsgID, len(ike)), rawLog, false)
		if s.gov.IsOpDisabled(fc) {
			s.gov.IncDropped()
			return
		}
		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		if fo, hit := s.gov.MatchFault(fc, peerStr); hit {
			if fo.Action == core.FaultDrop {
				s.gov.IncDropped()
				return
			}
			if fo.Action == core.FaultDelay {
				time.Sleep(fo.Delay)
			}
		}
		s.dispatchV1(ike, h, peer, uconn, tconn, is4500)
		return
	}
	// Major version > 2 -> INVALID_MAJOR_VERSION (5)
	s.gov.IncError()
	s.logFrame(core.DirRX, peerStr, "BAD", fmt.Sprintf(core.Tr("不支持的 IKE 主版本 %d", "Unsupported IKE major version %d"), ver), rawLog, true)
}

func (s *Server) handleESP(esp []byte, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn) {
	if len(esp) < 8 {
		return
	}
	spi := binary.BigEndian.Uint32(esp[0:4])
	seqLow := binary.BigEndian.Uint32(esp[4:8])
	s.gov.IncRx(len(esp))
	s.logFrame(core.DirRX, peer.String(), "ESP", fmt.Sprintf("ESP SPI=0x%08X Seq=%d (%dB)", spi, seqLow, len(esp)), esp, false)
	s.mu.RLock()
	var child *ChildSA
	for _, sa := range s.sasBySPIr {
		if c, ok := sa.children[spi]; ok {
			child = c
			break
		}
	}
	s.mu.RUnlock()
	if child == nil {
		s.gov.IncError()
		s.logSys("WARN", fmt.Sprintf(core.Tr("未知入向 ESP SPI=0x%08X", "Unknown inbound ESP SPI=0x%08X"), spi), true)
		return
	}
	fullSeq, ok := child.InReplay.Check(seqLow)
	if !ok {
		child.ReplayDrops++
		s.logSys("REPLAY", fmt.Sprintf(core.Tr("ESP SPI=0x%08X Seq=%d 命中防重放丢弃", "ESP SPI=0x%08X Seq=%d dropped by anti-replay"), spi, seqLow), true)
		return
	}
	_, nh, _, err := DecapsulateESP(esp, fullSeq, child.ESN, child.Encr, child.EncKeyIn, child.Integ, child.IntKeyIn)
	if err != nil {
		s.gov.IncError()
		s.logSys("ERROR", fmt.Sprintf(core.Tr("ESP 解密/验签失败 SPI=0x%08X: %v", "ESP decrypt/verify failed SPI=0x%08X: %v"), spi, err), true)
		return
	}
	child.InReplay.Commit(fullSeq)
	child.RxPackets++
	child.RxBytes += uint64(len(esp))
	if nh == IPProtoNone {
		return // RFC 4303 §2.6 TFC dummy packet
	}
	s.emitSnapshot()
}

// --- IKEv2 Responder State Machine ---

func (s *Server) makeCookie(ip net.IP, spii [8]byte, ni []byte, includePort bool, port int) []byte {
	m := hmac.New(sha256.New, s.cookieSecret)
	m.Write(spii[:])
	m.Write(ni)
	m.Write(ip.To16())
	if includePort {
		var pb [2]byte
		binary.BigEndian.PutUint16(pb[:], uint16(port))
		m.Write(pb[:])
	}
	sum := m.Sum(nil)
	return append([]byte{0x01}, sum[:16]...) // 17B cookie
}

func (s *Server) findMatchingProfile(ver string, peerIP net.IP, remoteID string) (TunnelProfile, bool) {
	s.mu.RLock()
	profiles := append([]TunnelProfile(nil), s.cfg.Profiles...)
	s.mu.RUnlock()
	for _, p := range profiles {
		if !p.Enabled || p.IKEVersion != ver {
			continue
		}
		if p.RemoteHost != "" {
			if pip := net.ParseIP(strings.TrimSpace(p.RemoteHost)); pip != nil && !pip.Equal(peerIP) {
				continue
			}
		}
		if remoteID != "" && p.RemoteID != "" && !strings.EqualFold(p.RemoteID, remoteID) {
			continue
		}
		return p, true
	}
	// Fallback: any enabled matching version if remoteID omitted (IKE_SA_INIT stage).
	if remoteID == "" {
		for _, p := range profiles {
			if p.Enabled && p.IKEVersion == ver {
				return p, true
			}
		}
	}
	return TunnelProfile{}, false
}

func (s *Server) dispatchV2(raw []byte, h V2Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	switch h.ExchType {
	case V2ExchIKESAInit:
		s.handleV2Init(raw, h, peer, uconn, tconn, is4500)
	case V2ExchIntermediate:
		s.handleV2Intermediate(raw, h, peer, uconn, tconn, is4500)
	case V2ExchIKEAuth:
		s.handleV2Auth(raw, h, peer, uconn, tconn, is4500)
	case V2ExchCreateChildSA:
		s.handleV2CreateChild(raw, h, peer, uconn, tconn, is4500)
	case V2ExchFollowupKE:
		s.handleV2FollowupKE(raw, h, peer, uconn, tconn, is4500)
	case V2ExchInformational:
		s.handleV2Informational(raw, h, peer, uconn, tconn, is4500)
	default:
		s.logSys("WARN", fmt.Sprintf(core.Tr("未知 IKEv2 交换类型: %d", "Unknown IKEv2 exchange type: %d"), h.ExchType), true)
	}
}

func (s *Server) sendV2InitError(h V2Header, nType uint16, nData []byte, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	respH := V2Header{SPIi: h.SPIi, SPIr: [8]byte{}, ExchType: V2ExchIKESAInit, Flags: V2FlagResponse, MsgID: h.MsgID}
	msg := EncodeV2Message(respH, []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: nType, Data: nData})}})
	s.sendIKE(nil, msg, peer, uconn, tconn, is4500, "IKE_SA_INIT", "Notify "+NotifyName(nType, false))
}

func (s *Server) handleV2Init(raw []byte, h V2Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	msg, err := DecodeV2Message(raw)
	if err != nil {
		s.sendV2InitError(h, NInvalidSyntax, nil, peer, uconn, tconn, is4500)
		return
	}
	niP, okNi := msg.Find(V2PayloadNonce)
	saP, okSA := msg.Find(V2PayloadSA)
	keP, okKE := msg.Find(V2PayloadKE)
	if !okNi || !okSA || !okKE {
		s.sendV2InitError(h, NInvalidSyntax, nil, peer, uconn, tconn, is4500)
		return
	}

	s.mu.RLock()
	cfg := s.cfg
	halfOpen := 0
	for _, sa := range s.sasBySPIr {
		if sa.state != "ESTABLISHED" {
			halfOpen++
		}
	}
	s.mu.RUnlock()

	// RFC 7296 §2.6 / RFC 8019 §7.1: COOKIE (+ optional PUZZLE) check before heavy DH!
	needCookie := cfg.EnableCookie || halfOpen >= cfg.HalfOpenLimit
	needPuzzle := cfg.EnablePuzzle
	expectedCookie := s.makeCookie(peer.IP, h.SPIi, niP.Data, false, 0)
	var clientCookie []byte
	for _, np := range msg.FindAll(V2PayloadNotify) {
		if n, nerr := DecodeV2Notify(np.Data); nerr == nil && n.Type == NCookie {
			clientCookie = n.Data
		}
	}
	var puzzleSolved bool
	if needCookie || needPuzzle {
		if len(clientCookie) == 0 || !ctEqual(clientCookie, expectedCookie) {
			respNotifies := []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NCookie, Data: expectedCookie})}}
			if needPuzzle {
				// RFC 8019 §8.1: 3B data = PRF(2B BE) | Difficulty(1B)
				var pd [3]byte
				binary.BigEndian.PutUint16(pd[0:2], PRFHMACSHA256)
				pd[2] = byte(cfg.PuzzleDifficulty)
				respNotifies = append(respNotifies, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NPuzzle, Data: pd[:]})})
			}
			respH := V2Header{SPIi: h.SPIi, ExchType: V2ExchIKESAInit, Flags: V2FlagResponse, MsgID: 0}
			s.sendIKE(nil, EncodeV2Message(respH, respNotifies), peer, uconn, tconn, is4500, "IKE_SA_INIT", core.Tr("COOKIE/PUZZLE 质询", "COOKIE/PUZZLE challenge"))
			return
		}
		if needPuzzle {
			psP, hasPS := msg.Find(V2PayloadPS)
			prf256, _ := LookupPRFByID(PRFHMACSHA256)
			if !hasPS || !VerifyPuzzle(prf256, clientCookie, psP.Data, cfg.PuzzleDifficulty) {
				s.logSys("DROP", fmt.Sprintf(core.Tr("RFC 8019 Puzzle 校验失败 (%s)，静默丢弃", "RFC 8019 puzzle check failed (%s), silently dropped"), peer), true)
				return
			}
			puzzleSolved = true
		}
	}

	props, err := DecodeV2SA(saP.Data)
	if err != nil {
		s.sendV2InitError(h, NInvalidSyntax, nil, peer, uconn, tconn, is4500)
		return
	}
	prof, ok := s.findMatchingProfile("ikev2", peer.IP, "")
	if !ok {
		s.sendV2InitError(h, NNoProposalChosen, nil, peer, uconn, tconn, is4500)
		return
	}
	spir := AllocIKESPI()
	chosen, err := selectV2IKEProposal(props, prof, nil)
	if err != nil {
		s.sendV2InitError(h, NNoProposalChosen, nil, peer, uconn, tconn, is4500)
		return
	}
	keMethod, keData, err := DecodeV2KE(keP.Data)
	if err != nil {
		s.sendV2InitError(h, NInvalidSyntax, nil, peer, uconn, tconn, is4500)
		return
	}
	if keMethod != chosen.KE.ID {
		var gb [2]byte
		binary.BigEndian.PutUint16(gb[:], chosen.KE.ID)
		s.sendV2InitError(h, NInvalidKEPayload, gb[:], peer, uconn, tconn, is4500)
		return
	}
	keResp, gir, err := KERespond(chosen.KE.ID, keData)
	if err != nil {
		s.sendV2InitError(h, NInvalidSyntax, nil, peer, uconn, tconn, is4500)
		return
	}
	nr := RandBytes(32)
	keys, err := DeriveIKEv2Keys(chosen.PRF, chosen.Encr, chosen.Integ, niP.Data, nr, gir, h.SPIi, spir)
	if err != nil {
		s.sendV2InitError(h, NNoProposalChosen, nil, peer, uconn, tconn, is4500)
		return
	}

	sa := newIKESA(fmt.Sprintf("v2-%X", spir[:4]), prof, false, condStr(tconn != nil, "tcp", "udp"), peer.IP, peer.Port)
	sa.spii, sa.spir = h.SPIi, spir
	sa.encr, sa.prf, sa.integ, sa.keSpec, sa.addKE1 = chosen.Encr, chosen.PRF, chosen.Integ, chosen.KE, chosen.AddKE1
	sa.ni, sa.nr = append([]byte(nil), niP.Data...), nr
	sa.keysV2 = keys
	sa.realMsg1 = append([]byte(nil), raw...)
	sa.tcpConn = tconn
	sa.puzzleSolved = puzzleSolved
	sa.state = "INIT_DONE"
	sa.localIP = localIPForConn(uconn, tconn)
	sa.localPort = localPortForConn(uconn, tconn)

	var peerFrag, peerInterm, peerPPK, peerNatD bool
	for _, np := range msg.FindAll(V2PayloadNotify) {
		n, nerr := DecodeV2Notify(np.Data)
		if nerr != nil {
			continue
		}
		switch n.Type {
		case NIKEv2FragmentationSupported:
			peerFrag = true
		case NIntermediateExchSupported:
			peerInterm = true
		case NUsePPK:
			peerPPK = true
		case NNATDetectionSourceIP:
			peerNatD = true
			expect := ComputeV2NATD(h.SPIi, h.SPIr, peer.IP, peer.Port)
			if !ctEqual(n.Data, expect) {
				sa.natThere = true
				sa.natDetected = true
			}
		case NNATDetectionDestinationIP:
			expect := ComputeV2NATD(h.SPIi, h.SPIr, sa.localIP, sa.localPort)
			if !ctEqual(n.Data, expect) {
				sa.natHere = true
				sa.natDetected = true
			}
		case NSignatureHashAlgorithms:
			// RFC 7427: ignored cleanly in PSK-only mode.
		}
	}
	sa.fragSupported = peerFrag && prof.EnableFrag
	sa.usePPKPeer = peerPPK

	if chosen.AddKE1.ID != 0 && !peerInterm {
		s.sendV2InitError(h, NNoProposalChosen, nil, peer, uconn, tconn, is4500)
		return
	}

	respPayloads := []V2Payload{
		{Type: V2PayloadSA, Data: EncodeV2SA([]V2Proposal{chosen.Proposal})},
		{Type: V2PayloadKE, Data: EncodeV2KE(chosen.KE.ID, keResp)},
		{Type: V2PayloadNonce, Data: nr},
	}
	if peerNatD {
		respPayloads = append(respPayloads,
			V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NNATDetectionSourceIP, Data: ComputeV2NATD(h.SPIi, spir, sa.localIP, sa.localPort)})},
			V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NNATDetectionDestinationIP, Data: ComputeV2NATD(h.SPIi, spir, peer.IP, peer.Port)})},
		)
	}
	if sa.fragSupported {
		respPayloads = append(respPayloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NIKEv2FragmentationSupported})})
	}
	if chosen.AddKE1.ID != 0 && peerInterm {
		respPayloads = append(respPayloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NIntermediateExchSupported})})
	}
	if peerPPK && prof.EnablePPK {
		respPayloads = append(respPayloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NUsePPK})})
	}
	respH := V2Header{SPIi: h.SPIi, SPIr: spir, ExchType: V2ExchIKESAInit, Flags: V2FlagResponse, MsgID: 0}
	respBytes := EncodeV2Message(respH, respPayloads)
	sa.realMsg2 = respBytes

	s.mu.Lock()
	s.sasBySPIi[h.SPIi] = sa
	s.sasBySPIr[spir] = sa
	s.mu.Unlock()

	s.sendIKE(sa, respBytes, peer, uconn, tconn, is4500, "IKE_SA_INIT", fmt.Sprintf(core.Tr("SA 选定 %s/%s/%s", "SA selected %s/%s/%s"), chosen.Encr.Name, chosen.PRF.Name, chosen.KE.Name))
}

func (s *Server) lookupV2SA(h V2Header) *ikeSA {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if sa, ok := s.sasBySPIr[h.SPIr]; ok && sa.spii == h.SPIi {
		return sa
	}
	return s.sasBySPIi[h.SPIi]
}

func (s *Server) openOrReassembleV2(sa *ikeSA, raw []byte, h V2Header) (inner []V2Payload, unenc []V2Payload, ready bool, err error) {
	encKey, intKey := sa.peerV2SK()
	firstNP, plain, un, isFrag, fNum, fTotal, oerr := OpenV2Encrypted(raw, sa.encr, encKey, sa.integ, intKey)
	if oerr != nil {
		return nil, nil, false, oerr
	}
	if !isFrag {
		ps, perr := DecodeV2Payloads(firstNP, plain)
		return ps, un, true, perr
	}
	// RFC 7383 reassembly
	sa.mu.Lock()
	defer sa.mu.Unlock()
	fb, ok := sa.frags[h.MsgID]
	if !ok || fTotal > fb.total {
		fb = &fragBuffer{total: fTotal, received: make(map[uint16][]byte)}
		sa.frags[h.MsgID] = fb
	}
	if fTotal < fb.total {
		return nil, nil, false, nil // silently discard older smaller TotalFrags
	}
	if _, dup := fb.received[fNum]; dup {
		return nil, nil, false, nil
	}
	fb.plainLen += len(plain)
	if fb.plainLen > 65536 {
		delete(sa.frags, h.MsgID)
		return nil, nil, false, errors.New(core.Tr("RFC 7383 分片重组超过 64KB 上限", "RFC 7383 fragment reassembly exceeds 64KB limit"))
	}
	fb.received[fNum] = plain
	if fNum == 1 {
		fb.firstNP = firstNP
		fb.unenc = un
	}
	if uint16(len(fb.received)) < fb.total {
		return nil, nil, false, nil
	}
	var full []byte
	for i := uint16(1); i <= fb.total; i++ {
		full = append(full, fb.received[i]...)
	}
	first := fb.firstNP
	unOut := fb.unenc
	delete(sa.frags, h.MsgID)
	ps, perr := DecodeV2Payloads(first, full)
	return ps, unOut, true, perr
}

func (s *Server) handleV2Intermediate(raw []byte, h V2Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	sa := s.lookupV2SA(h)
	if sa == nil || sa.addKE1.ID == 0 {
		return
	}
	inner, _, ready, err := s.openOrReassembleV2(sa, raw, h)
	if err != nil || !ready {
		return
	}
	var keP *V2Payload
	for i := range inner {
		if inner[i].Type == V2PayloadKE {
			keP = &inner[i]
			break
		}
	}
	if keP == nil {
		return
	}
	method, keData, err := DecodeV2KE(keP.Data)
	if err != nil || method != sa.addKE1.ID {
		return
	}
	// RFC 9242 §3.3.2: accumulate IntAuth_i BEFORE updating keys for next round.
	firstI, bodyI := EncodeV2Payloads(inner)
	hdrI := EncodeV2Header(V2Header{SPIi: h.SPIi, SPIr: h.SPIr, NextPayload: firstI, MjVer: 2, ExchType: V2ExchIntermediate, Flags: h.Flags, MsgID: h.MsgID, Length: uint32(HeaderLen + len(bodyI))})
	intAuthI, err := UpdateIntAuth(sa.prf, sa.keysV2.SKpi, sa.intAuthI, append(hdrI, bodyI...))
	if err != nil {
		return
	}
	respKE, skN, err := KERespond(method, keData)
	if err != nil {
		return
	}
	respInner := []V2Payload{{Type: V2PayloadKE, Data: EncodeV2KE(method, respKE)}}
	respH := V2Header{SPIi: h.SPIi, SPIr: h.SPIr, ExchType: V2ExchIntermediate, Flags: V2FlagResponse, MsgID: h.MsgID}
	// Encrypt response using CURRENT keys BEFORE advancing.
	s.sendIKEFragments(sa, nil, respInner, respH, peer, uconn, tconn, is4500 || sa.using4500, "IKE_INTERMEDIATE", fmt.Sprintf(core.Tr("ADDKE1 %s 完成", "ADDKE1 %s complete"), sa.addKE1.Name))

	firstR, bodyR := EncodeV2Payloads(respInner)
	hdrR := EncodeV2Header(V2Header{SPIi: h.SPIi, SPIr: h.SPIr, NextPayload: firstR, MjVer: 2, ExchType: V2ExchIntermediate, Flags: V2FlagResponse, MsgID: h.MsgID, Length: uint32(HeaderLen + len(bodyR))})
	intAuthR, _ := UpdateIntAuth(sa.prf, sa.keysV2.SKpr, sa.intAuthR, append(hdrR, bodyR...))

	newKeys, err := AdvanceIKEv2IntermediateKeys(sa.prf, sa.encr, sa.integ, sa.keysV2.SKd, skN, sa.ni, sa.nr, sa.spii, sa.spir)
	if err != nil {
		return
	}
	sa.mu.Lock()
	sa.intAuthI = intAuthI
	sa.intAuthR = intAuthR
	sa.keysV2 = newKeys
	sa.addKE1Shared = skN
	sa.state = "INTERMEDIATE"
	sa.mu.Unlock()
}

func (s *Server) handleV2Auth(raw []byte, h V2Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	sa := s.lookupV2SA(h)
	if sa == nil {
		return
	}
	if is4500 {
		sa.using4500 = true
	}
	inner, _, ready, err := s.openOrReassembleV2(sa, raw, h)
	if err != nil {
		s.gov.IncError()
		s.logSys("ERROR", fmt.Sprintf(core.Tr("IKE_AUTH SK 解密失败: %v", "IKE_AUTH SK decryption failed: %v"), err), true)
		return
	}
	if !ready {
		return
	}
	var idiP, idrP, authP, saP, tsiP, tsrP *V2Payload
	var useTransport, mobikeSupp bool
	var ppkIDData, noPPKAuth []byte
	for i := range inner {
		p := &inner[i]
		switch p.Type {
		case V2PayloadIDi:
			idiP = p
		case V2PayloadIDr:
			idrP = p
		case V2PayloadAUTH:
			authP = p
		case V2PayloadSA:
			saP = p
		case V2PayloadTSi:
			tsiP = p
		case V2PayloadTSr:
			tsrP = p
		case V2PayloadNotify:
			if n, nerr := DecodeV2Notify(p.Data); nerr == nil {
				switch n.Type {
				case NUseTransportMode:
					useTransport = true
				case NMOBIKESupported:
					mobikeSupp = true
				case NPPKIdentity:
					ppkIDData = n.Data
				case NNoPPKAuth:
					noPPKAuth = n.Data
				}
			}
		}
	}
	if idiP == nil || authP == nil {
		s.sendIKEFragments(sa, nil, []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NInvalidSyntax})}},
			V2Header{SPIi: h.SPIi, SPIr: h.SPIr, ExchType: V2ExchIKEAuth, Flags: V2FlagResponse, MsgID: h.MsgID},
			peer, uconn, tconn, is4500 || sa.using4500, "IKE_AUTH", "INVALID_SYNTAX")
		return
	}
	idi, err := DecodeV2ID(idiP.Data)
	if err != nil {
		return
	}
	remoteIDStr := FormatV2ID(idi)
	if prof, ok := s.findMatchingProfile("ikev2", peer.IP, remoteIDStr); ok {
		sa.profile = prof
	}
	authObj, err := DecodeV2Auth(authP.Data)
	if err != nil || authObj.Method != AuthPSK {
		s.sendIKEFragments(sa, nil, []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NAuthenticationFailed})}},
			V2Header{SPIi: h.SPIi, SPIr: h.SPIr, ExchType: V2ExchIKEAuth, Flags: V2FlagResponse, MsgID: h.MsgID},
			peer, uconn, tconn, is4500 || sa.using4500, "IKE_AUTH", core.Tr("AUTHENTICATION_FAILED (仅支持 PSK)", "AUTHENTICATION_FAILED (PSK only)"))
		return
	}

	var intAuth []byte
	if len(sa.intAuthI) > 0 || len(sa.intAuthR) > 0 {
		var mb [4]byte
		binary.BigEndian.PutUint32(mb[:], h.MsgID)
		intAuth = append(append(append([]byte(nil), sa.intAuthI...), sa.intAuthR...), mb[:]...)
	}

	// RFC 8784 PPK negotiation check (compatibility: PPK_ID_FIXED = 2).
	usePPK := false
	if sa.usePPKPeer && sa.profile.EnablePPK && sa.profile.PPK != "" && len(ppkIDData) > 1 {
		idType := ppkIDData[0]
		idVal := string(ppkIDData[1:])
		if idType == PPKIDFixed && (sa.profile.PPKID == "" || sa.profile.PPKID == idVal) {
			usePPK = true
		}
	}
	if sa.profile.PPKRequired && !usePPK {
		s.sendIKEFragments(sa, nil, []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NAuthenticationFailed})}},
			V2Header{SPIi: h.SPIi, SPIr: h.SPIr, ExchType: V2ExchIKEAuth, Flags: V2FlagResponse, MsgID: h.MsgID},
			peer, uconn, tconn, is4500 || sa.using4500, "IKE_AUTH", core.Tr("AUTHENTICATION_FAILED (缺少 PPK)", "AUTHENTICATION_FAILED (missing PPK)"))
		return
	}

	authKeys := *sa.keysV2
	if usePPK {
		if err := ApplyPPK(sa.prf, &authKeys, []byte(sa.profile.PPK)); err != nil {
			usePPK = false
		}
	}
	wantAuth, err := ComputeV2AuthPSK(sa.prf, []byte(sa.profile.PSK), sa.realMsg1, sa.nr, authKeys.SKpi, idi.Body(), intAuth)
	if err != nil || !ctEqual(wantAuth, authObj.Data) {
		if usePPK && len(noPPKAuth) > 0 {
			fallbackAuth, _ := ComputeV2AuthPSK(sa.prf, []byte(sa.profile.PSK), sa.realMsg1, sa.nr, sa.keysV2.SKpi, idi.Body(), intAuth)
			if ctEqual(fallbackAuth, noPPKAuth) {
				usePPK = false
				authKeys = *sa.keysV2
			} else {
				s.sendIKEFragments(sa, nil, []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NAuthenticationFailed})}},
					V2Header{SPIi: h.SPIi, SPIr: h.SPIr, ExchType: V2ExchIKEAuth, Flags: V2FlagResponse, MsgID: h.MsgID},
					peer, uconn, tconn, is4500 || sa.using4500, "IKE_AUTH", "AUTHENTICATION_FAILED")
				return
			}
		} else {
			s.sendIKEFragments(sa, nil, []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NAuthenticationFailed})}},
				V2Header{SPIi: h.SPIi, SPIr: h.SPIr, ExchType: V2ExchIKEAuth, Flags: V2FlagResponse, MsgID: h.MsgID},
				peer, uconn, tconn, is4500 || sa.using4500, "IKE_AUTH", core.Tr("AUTHENTICATION_FAILED (PSK 不匹配)", "AUTHENTICATION_FAILED (PSK mismatch)"))
			return
		}
	}

	if usePPK {
		sa.ppkActive = true
		sa.keysV2 = &authKeys
	}
	idr := ParseV2IDString(sa.profile.LocalID)
	if idrP != nil && sa.profile.LocalID == "" {
		if d, derr := DecodeV2ID(idrP.Data); derr == nil {
			idr = d
		}
	}
	respAuth, err := ComputeV2AuthPSK(sa.prf, []byte(sa.profile.PSK), sa.realMsg2, sa.ni, sa.keysV2.SKpr, idr.Body(), intAuth)
	if err != nil {
		return
	}

	respPayloads := []V2Payload{
		{Type: V2PayloadIDr, Data: EncodeV2ID(idr)},
		{Type: V2PayloadAUTH, Data: EncodeV2Auth(AuthPSK, respAuth)},
	}
	if usePPK {
		// RFC 8784 §3: responder sends EMPTY PPK_IDENTITY notification.
		respPayloads = append(respPayloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NPPKIdentity})})
	}
	if mobikeSupp && sa.profile.EnableMobike {
		sa.mobikeSupp = true
		respPayloads = append(respPayloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NMOBIKESupported})})
	}

	// Negotiate initial Child SA (if SA, TSi, TSr present).
	if saP != nil && tsiP != nil && tsrP != nil {
		cProps, perr := DecodeV2SA(saP.Data)
		reqTSi, terr1 := DecodeV2TS(tsiP.Data)
		reqTSr, terr2 := DecodeV2TS(tsrP.Data)
		if perr == nil && terr1 == nil && terr2 == nil {
			inSPI := s.sadb.AllocSPI()
			chosenC, cerr := selectV2ChildProposal(cProps, sa.profile, inSPI, false)
			if cerr != nil {
				s.sadb.ReleaseSPI(inSPI)
				respPayloads = append(respPayloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NNoProposalChosen})})
			} else {
				// Note: responder's local TS matches initiator's TSr, remote matches TSi.
				nLocal := NarrowTS(reqTSr, []V2TrafficSelector{ParseCIDRToV2TS(sa.profile.LocalTS)})
				nRemote := NarrowTS(reqTSi, []V2TrafficSelector{ParseCIDRToV2TS(sa.profile.RemoteTS)})
				if len(nLocal) == 0 || len(nRemote) == 0 {
					// Keep wildcard if policy is broad; otherwise TS_UNACCEPTABLE.
					if sa.profile.LocalTS == "0.0.0.0/0" || sa.profile.RemoteTS == "0.0.0.0/0" {
						nLocal, nRemote = reqTSr, reqTSi
					} else {
						s.sadb.ReleaseSPI(inSPI)
						respPayloads = append(respPayloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NTSUnacceptable})})
						goto sendResp
					}
				}
				var outSPI uint32
				for _, pr := range cProps {
					if pr.Num == chosenC.Proposal.Num && len(pr.SPI) == 4 {
						outSPI = binary.BigEndian.Uint32(pr.SPI)
					}
				}
				encI, intI, encR, intR, kerr := DeriveV2ChildKeys(sa.prf, sa.keysV2.SKd, nil, sa.ni, sa.nr, nil, chosenC.Encr, chosenC.Integ)
				if kerr == nil {
					mode := "tunnel"
					if useTransport && sa.profile.Mode == "transport" {
						mode = "transport"
						respPayloads = append(respPayloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NUseTransportMode})})
					}
					now := time.Now()
					// Responder receives initiator-encrypted (I) and sends responder-encrypted (R).
					child := &ChildSA{
						ID:        fmt.Sprintf("ch-%08X", inSPI),
						ProfileID: sa.profile.ID,
						Proto:     ProtoESP,
						Mode:      mode,
						InSPI:     inSPI,
						OutSPI:    outSPI,
						Encr:      chosenC.Encr,
						Integ:     chosenC.Integ,
						ESN:       chosenC.ESN,
						LocalTS:   nLocal,
						RemoteTS:  nRemote,
						EncKeyIn:  encI,
						IntKeyIn:  intI,
						EncKeyOut: encR,
						IntKeyOut: intR,
						InReplay:  NewReplayWindow(chosenC.ESN, 64),
						CreatedAt: now,
						ExpiresAt: now.Add(time.Duration(sa.profile.ChildLifetimeS) * time.Second),
					}
					sa.children[inSPI] = child
					respPayloads = append(respPayloads,
						V2Payload{Type: V2PayloadSA, Data: EncodeV2SA([]V2Proposal{chosenC.Proposal})},
						V2Payload{Type: V2PayloadTSi, Data: EncodeV2TS(nRemote)},
						V2Payload{Type: V2PayloadTSr, Data: EncodeV2TS(nLocal)},
					)
				}
			}
		}
	}

sendResp:
	now := time.Now()
	sa.state = "ESTABLISHED"
	sa.establishedAt = now
	sa.expiresAt = now.Add(time.Duration(sa.ikeLifetimeS) * time.Second)
	sa.lastActivity = now
	respH := V2Header{SPIi: h.SPIi, SPIr: h.SPIr, ExchType: V2ExchIKEAuth, Flags: V2FlagResponse, MsgID: h.MsgID}
	s.sendIKEFragments(sa, nil, respPayloads, respH, peer, uconn, tconn, is4500 || sa.using4500, "IKE_AUTH", fmt.Sprintf(core.Tr("对端 %s 认证成功 (PPK=%v MOBIKE=%v)", "Peer %s authenticated (PPK=%v MOBIKE=%v)"), remoteIDStr, sa.ppkActive, sa.mobikeSupp))
	s.gov.SetPeerIdentity(peer.String(), remoteIDStr)
	if tconn != nil {
		s.gov.SetConnIdentity(tconn.RemoteAddr().String(), remoteIDStr)
	}
	s.logSys("CONNECT", fmt.Sprintf(core.Tr("IKEv2 SA 建立成功: %s (ID=%s, %s, Child=%d)", "IKEv2 SA established: %s (ID=%s, %s, Child=%d)"), sa.id, remoteIDStr, sa.encr.Name, len(sa.children)), false)
	s.emitSnapshot()
}

func (s *Server) handleV2CreateChild(raw []byte, h V2Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	sa := s.lookupV2SA(h)
	if sa == nil || sa.state != "ESTABLISHED" {
		return
	}
	inner, _, ready, err := s.openOrReassembleV2(sa, raw, h)
	if err != nil || !ready {
		return
	}
	var saP, niP, keP, tsiP, tsrP *V2Payload
	var useTransport bool
	for i := range inner {
		p := &inner[i]
		switch p.Type {
		case V2PayloadSA:
			saP = p
		case V2PayloadNonce:
			niP = p
		case V2PayloadKE:
			keP = p
		case V2PayloadTSi:
			tsiP = p
		case V2PayloadTSr:
			tsrP = p
		case V2PayloadNotify:
			if n, nerr := DecodeV2Notify(p.Data); nerr == nil && n.Type == NUseTransportMode {
				useTransport = true
			}
		}
	}
	if saP == nil || niP == nil {
		return
	}
	props, err := DecodeV2SA(saP.Data)
	if err != nil || len(props) == 0 {
		return
	}
	nr := RandBytes(32)
	respH := V2Header{SPIi: h.SPIi, SPIr: h.SPIr, ExchType: V2ExchCreateChildSA, Flags: sa.v2HeaderFlags(true), MsgID: h.MsgID}

	// Case 1: Rekey IKE SA (ProtoIKE, no TS).
	if props[0].ProtoID == ProtoIKE && tsiP == nil {
		if keP == nil || len(props[0].SPI) != 8 {
			s.sendIKEFragments(sa, nil, []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NInvalidSyntax})}}, respH, peer, uconn, tconn, is4500 || sa.using4500, "CREATE_CHILD_SA", core.Tr("Rekey IKE 缺少 KE/SPI", "Rekey IKE missing KE/SPI"))
			return
		}
		var newSPIi [8]byte
		copy(newSPIi[:], props[0].SPI)
		newSPIr := AllocIKESPI()
		chosen, err := selectV2IKEProposal(props, sa.profile, newSPIr[:])
		if err != nil {
			s.sendIKEFragments(sa, nil, []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NNoProposalChosen})}}, respH, peer, uconn, tconn, is4500 || sa.using4500, "CREATE_CHILD_SA", "NO_PROPOSAL_CHOSEN")
			return
		}
		m, keData, _ := DecodeV2KE(keP.Data)
		if m != chosen.KE.ID {
			var gb [2]byte
			binary.BigEndian.PutUint16(gb[:], chosen.KE.ID)
			s.sendIKEFragments(sa, nil, []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NInvalidKEPayload, Data: gb[:]})}}, respH, peer, uconn, tconn, is4500 || sa.using4500, "CREATE_CHILD_SA", "INVALID_KE_PAYLOAD")
			return
		}
		keResp, gir, err := KERespond(m, keData)
		if err != nil {
			return
		}
		newKeys, err := RekeyIKEv2Keys(sa.prf, chosen.PRF, chosen.Encr, chosen.Integ, sa.keysV2.SKd, gir, niP.Data, nr, newSPIi, newSPIr, sa.profile.StrongSwanRekey)
		if err != nil {
			return
		}
		newSA := newIKESA(fmt.Sprintf("v2-%X", newSPIr[:4]), sa.profile, false, sa.transport, peer.IP, peer.Port)
		newSA.spii, newSA.spir = newSPIi, newSPIr
		newSA.encr, newSA.prf, newSA.integ, newSA.keSpec = chosen.Encr, chosen.PRF, chosen.Integ, chosen.KE
		newSA.keysV2 = newKeys
		newSA.state = "ESTABLISHED"
		newSA.establishedAt = time.Now()
		newSA.expiresAt = newSA.establishedAt.Add(time.Duration(sa.ikeLifetimeS) * time.Second)
		newSA.using4500 = sa.using4500
		newSA.fragSupported = sa.fragSupported
		newSA.mobikeSupp = sa.mobikeSupp
		newSA.children = sa.children
		sa.children = make(map[uint32]*ChildSA)
		s.mu.Lock()
		s.sasBySPIi[newSPIi] = newSA
		s.sasBySPIr[newSPIr] = newSA
		s.mu.Unlock()
		respPayloads := []V2Payload{
			{Type: V2PayloadSA, Data: EncodeV2SA([]V2Proposal{chosen.Proposal})},
			{Type: V2PayloadNonce, Data: nr},
			{Type: V2PayloadKE, Data: EncodeV2KE(m, keResp)},
		}
		s.sendIKEFragments(sa, nil, respPayloads, respH, peer, uconn, tconn, is4500 || sa.using4500, "CREATE_CHILD_SA", fmt.Sprintf(core.Tr("IKE SA Rekey 完成 -> %s", "IKE SA Rekey complete -> %s"), newSA.id))
		s.emitSnapshot()
		return
	}

	// Case 2: New or Rekey Child SA (ESP).
	inSPI := s.sadb.AllocSPI()
	chosenC, err := selectV2ChildProposal(props, sa.profile, inSPI, keP != nil)
	if err != nil {
		s.sadb.ReleaseSPI(inSPI)
		s.sendIKEFragments(sa, nil, []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NNoProposalChosen})}}, respH, peer, uconn, tconn, is4500 || sa.using4500, "CREATE_CHILD_SA", "NO_PROPOSAL_CHOSEN")
		return
	}
	var girPFS, keResp []byte
	if keP != nil && chosenC.PFS.ID != 0 {
		m, kd, kerr := DecodeV2KE(keP.Data)
		if kerr == nil && m == chosenC.PFS.ID {
			keResp, girPFS, err = KERespond(m, kd)
			if err != nil {
				s.sadb.ReleaseSPI(inSPI)
				return
			}
		}
	}
	var outSPI uint32
	for _, pr := range props {
		if pr.Num == chosenC.Proposal.Num && len(pr.SPI) == 4 {
			outSPI = binary.BigEndian.Uint32(pr.SPI)
		}
	}
	encI, intI, encR, intR, err := DeriveV2ChildKeys(sa.prf, sa.keysV2.SKd, girPFS, niP.Data, nr, nil, chosenC.Encr, chosenC.Integ)
	if err != nil {
		s.sadb.ReleaseSPI(inSPI)
		return
	}
	mode := "tunnel"
	respPayloads := []V2Payload{
		{Type: V2PayloadSA, Data: EncodeV2SA([]V2Proposal{chosenC.Proposal})},
		{Type: V2PayloadNonce, Data: nr},
	}
	if len(keResp) > 0 {
		respPayloads = append(respPayloads, V2Payload{Type: V2PayloadKE, Data: EncodeV2KE(chosenC.PFS.ID, keResp)})
	}
	if useTransport && sa.profile.Mode == "transport" {
		mode = "transport"
		respPayloads = append(respPayloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NUseTransportMode})})
	}
	var nLocal, nRemote []V2TrafficSelector
	if tsiP != nil && tsrP != nil {
		nRemote, _ = DecodeV2TS(tsiP.Data)
		nLocal, _ = DecodeV2TS(tsrP.Data)
		respPayloads = append(respPayloads,
			V2Payload{Type: V2PayloadTSi, Data: EncodeV2TS(nRemote)},
			V2Payload{Type: V2PayloadTSr, Data: EncodeV2TS(nLocal)},
		)
	}
	now := time.Now()
	child := &ChildSA{
		ID: fmt.Sprintf("ch-%08X", inSPI), ProfileID: sa.profile.ID, Proto: ProtoESP, Mode: mode,
		InSPI: inSPI, OutSPI: outSPI, Encr: chosenC.Encr, Integ: chosenC.Integ, ESN: chosenC.ESN,
		LocalTS: nLocal, RemoteTS: nRemote, EncKeyIn: encI, IntKeyIn: intI, EncKeyOut: encR, IntKeyOut: intR,
		InReplay: NewReplayWindow(chosenC.ESN, 64), CreatedAt: now, ExpiresAt: now.Add(time.Duration(sa.profile.ChildLifetimeS) * time.Second),
	}
	sa.children[inSPI] = child
	s.sendIKEFragments(sa, nil, respPayloads, respH, peer, uconn, tconn, is4500 || sa.using4500, "CREATE_CHILD_SA", fmt.Sprintf(core.Tr("Child SA 协商/Rekey 完成 SPI=0x%08X", "Child SA negotiated/rekeyed SPI=0x%08X"), inSPI))
	s.emitSnapshot()
}

func (s *Server) handleV2FollowupKE(raw []byte, h V2Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	sa := s.lookupV2SA(h)
	if sa == nil {
		return
	}
	respH := V2Header{SPIi: h.SPIi, SPIr: h.SPIr, ExchType: V2ExchFollowupKE, Flags: sa.v2HeaderFlags(true), MsgID: h.MsgID}
	s.sendIKEFragments(sa, nil, []V2Payload{{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NStateNotFound})}}, respH, peer, uconn, tconn, is4500 || sa.using4500, "IKE_FOLLOWUP_KE", "STATE_NOT_FOUND (RFC 9370)")
}

func (s *Server) handleV2Informational(raw []byte, h V2Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	sa := s.lookupV2SA(h)
	if sa == nil {
		return
	}
	inner, _, ready, err := s.openOrReassembleV2(sa, raw, h)
	if err != nil || !ready {
		return
	}
	sa.lastActivity = time.Now()
	var respPayloads []V2Payload
	summary := core.Tr("DPD 活性应答", "DPD liveness reply")
	delIKE := false
	for _, p := range inner {
		switch p.Type {
		case V2PayloadDelete:
			d, derr := DecodeV2Delete(p.Data)
			if derr != nil {
				continue
			}
			if d.ProtoID == ProtoIKE {
				delIKE = true
				summary = core.Tr("删除 IKE SA", "Delete IKE SA")
			} else if d.ProtoID == ProtoESP {
				var ackSPIs [][]byte
				for _, sb := range d.SPIs {
					if len(sb) == 4 {
						peerSPI := binary.BigEndian.Uint32(sb)
						for k, c := range sa.children {
							if c.OutSPI == peerSPI {
								var b [4]byte
								binary.BigEndian.PutUint32(b[:], c.InSPI)
								ackSPIs = append(ackSPIs, b[:])
								s.sadb.ReleaseSPI(c.InSPI)
								delete(sa.children, k)
							}
						}
					}
				}
				if len(ackSPIs) > 0 {
					respPayloads = append(respPayloads, V2Payload{Type: V2PayloadDelete, Data: EncodeV2Delete(V2Delete{ProtoID: ProtoESP, SPIs: ackSPIs})})
				}
				summary = fmt.Sprintf(core.Tr("删除 ESP Child SA (%d 条)", "Delete ESP Child SA (%d)"), len(ackSPIs))
			}
		case V2PayloadNotify:
			n, nerr := DecodeV2Notify(p.Data)
			if nerr != nil {
				continue
			}
			switch n.Type {
			case NUpdateSAAddresses:
				// RFC 4555 §3.5: update peer IP/port.
				sa.peerIP, sa.peerPort = peer.IP, peer.Port
				summary = fmt.Sprintf(core.Tr("MOBIKE 地址更新 → %s", "MOBIKE address update → %s"), peer.String())
			case NCookie2:
				// RFC 4555 §3.7: echo COOKIE2 verbatim.
				respPayloads = append(respPayloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NCookie2, Data: n.Data})})
			}
		}
	}
	respH := V2Header{SPIi: h.SPIi, SPIr: h.SPIr, ExchType: V2ExchInformational, Flags: sa.v2HeaderFlags(true), MsgID: h.MsgID}
	s.sendIKEFragments(sa, nil, respPayloads, respH, peer, uconn, tconn, is4500 || sa.using4500, "INFORMATIONAL", summary)
	if delIKE {
		s.mu.Lock()
		delete(s.sasBySPIi, sa.spii)
		delete(s.sasBySPIr, sa.spir)
		s.mu.Unlock()
		sa.state = "DELETED"
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("IKEv2 SA 已删除: %s", "IKEv2 SA deleted: %s"), sa.id), false)
	}
	s.emitSnapshot()
}

// --- IKEv1 Responder State Machine (Main Mode + Quick Mode + NAT-T + DPD) ---

func v1CookieKey(i, r [8]byte) [16]byte {
	var k [16]byte
	copy(k[0:8], i[:])
	copy(k[8:16], r[:])
	return k
}

func (s *Server) dispatchV1(raw []byte, h V1Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	switch h.ExchType {
	case V1ExchIdentityProt:
		s.handleV1MainMode(raw, h, peer, uconn, tconn, is4500)
	case V1ExchQuickMode:
		s.handleV1QuickMode(raw, h, peer, uconn, tconn, is4500)
	case V1ExchInformational:
		s.handleV1Informational(raw, h, peer, uconn, tconn, is4500)
	}
}

func (s *Server) handleV1MainMode(raw []byte, h V1Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	zeroR := h.CKYR == ([8]byte{})
	if zeroR {
		// Msg 1: SA [, VID...]
		msg, err := DecodeV1Message(raw)
		if err != nil {
			return
		}
		saP, ok := msg.Find(V1PayloadSA)
		if !ok {
			return
		}
		saObj, err := DecodeV1SA(saP.Data)
		if err != nil {
			return
		}
		prof, ok := s.findMatchingProfile("ikev1", peer.IP, "")
		if !ok {
			s.logSys("WARN", core.Tr("IKEv1 未找到匹配的对端策略", "No matching IKEv1 peer profile found"), true)
			return
		}
		chosen, err := selectV1P1SA(saObj, prof)
		if err != nil {
			s.logSys("WARN", err.Error(), true)
			return
		}
		ckyr := AllocIKESPI()
		sa := newIKESA(fmt.Sprintf("v1-%X", ckyr[:4]), prof, false, condStr(tconn != nil, "tcp", "udp"), peer.IP, peer.Port)
		sa.spii, sa.spir = h.CKYI, ckyr
		sa.encr, sa.prf, sa.p1Group, sa.ikeLifetimeS = chosen.Encr, chosen.PRF, chosen.Group, int(chosen.Life)
		sa.keSpec, _ = LookupKEByID(chosen.Group)
		sa.saiBody = append([]byte(nil), saP.Data...)
		sa.tcpConn = tconn
		sa.localIP = localIPForConn(uconn, tconn)
		sa.localPort = localPortForConn(uconn, tconn)

		var respPs []V1Payload
		respPs = append(respPs, V1Payload{Type: V1PayloadSA, Data: EncodeV1SA(chosen.SA)})
		for _, vp := range msg.FindAll(V1PayloadVID) {
			if hex.EncodeToString(vp.Data) == hex.EncodeToString(VIDRFC3947) {
				sa.natDetected = false
				respPs = append(respPs, V1Payload{Type: V1PayloadVID, Data: VIDRFC3947})
			} else if hex.EncodeToString(vp.Data) == hex.EncodeToString(VIDDPD) {
				sa.dpdSupported = true
				respPs = append(respPs, V1Payload{Type: V1PayloadVID, Data: VIDDPD})
			}
		}
		s.mu.Lock()
		s.v1ByCookies[v1CookieKey(h.CKYI, ckyr)] = sa
		s.mu.Unlock()
		resp := EncodeV1Message(V1Header{CKYI: h.CKYI, CKYR: ckyr, ExchType: V1ExchIdentityProt}, respPs)
		s.sendIKE(sa, resp, peer, uconn, tconn, is4500, "MainMode", fmt.Sprintf(core.Tr("MM Msg2 选定 %s/%s/DH%d", "MM Msg2 selected %s/%s/DH%d"), chosen.Encr.Name, chosen.PRF.Name, chosen.Group))
		return
	}

	s.mu.RLock()
	sa := s.v1ByCookies[v1CookieKey(h.CKYI, h.CKYR)]
	s.mu.RUnlock()
	if sa == nil {
		return
	}
	if h.Flags&V1FlagEncryption == 0 {
		// Msg 3: KE, Ni [, NAT-D(dst), NAT-D(src)]
		msg, err := DecodeV1Message(raw)
		if err != nil {
			return
		}
		keP, okKE := msg.Find(V1PayloadKE)
		niP, okNi := msg.Find(V1PayloadNonce)
		if !okKE || !okNi {
			return
		}
		gxr, gxy, err := KERespond(sa.p1Group, keP.Data)
		if err != nil {
			return
		}
		nr := RandBytes(24)
		keys, err := DeriveV1PSKKeys(sa.prf, sa.encr, []byte(sa.profile.PSK), niP.Data, nr, gxy, keP.Data, gxr, sa.spii, sa.spir)
		if err != nil {
			return
		}
		sa.gxi, sa.gxr, sa.gxy = append([]byte(nil), keP.Data...), gxr, gxy
		sa.ni, sa.nr = append([]byte(nil), niP.Data...), nr
		sa.keysV1 = keys
		sa.p1IV = append([]byte(nil), keys.InitIV...)

		natDs := msg.FindAll(V1PayloadNATD)
		respPs := []V1Payload{
			{Type: V1PayloadKE, Data: gxr},
			{Type: V1PayloadNonce, Data: nr},
		}
		if len(natDs) >= 2 {
			// RFC 3947 §3.2: first NAT-D is remote/dst (me), second is src (peer).
			wantMe := ComputeV1NATD(sa.prf, sa.spii, sa.spir, sa.localIP, sa.localPort)
			wantPeer := ComputeV1NATD(sa.prf, sa.spii, sa.spir, peer.IP, peer.Port)
			if !ctEqual(natDs[0].Data, wantMe) {
				sa.natHere = true
				sa.natDetected = true
			}
			if !ctEqual(natDs[1].Data, wantPeer) {
				sa.natThere = true
				sa.natDetected = true
			}
			respPs = append(respPs,
				V1Payload{Type: V1PayloadNATD, Data: wantPeer},
				V1Payload{Type: V1PayloadNATD, Data: wantMe},
			)
		}
		resp := EncodeV1Message(V1Header{CKYI: h.CKYI, CKYR: h.CKYR, ExchType: V1ExchIdentityProt}, respPs)
		s.sendIKE(sa, resp, peer, uconn, tconn, is4500, "MainMode", "MM Msg4 KE+Nr+NAT-D")
		return
	}

	// Msg 5 (encrypted): IDii, HASH_I
	msg, nextIV, err := OpenV1Encrypted(raw, sa.encr, sa.keysV1.Ka, sa.p1IV)
	if err != nil {
		s.gov.IncError()
		s.logSys("ERROR", core.Tr("IKEv1 MM Msg5 解密失败: ", "IKEv1 MM Msg5 decryption failed: ")+err.Error(), true)
		return
	}
	idP, okID := msg.Find(V1PayloadID)
	hashP, okH := msg.Find(V1PayloadHASH)
	if !okID || !okH {
		return
	}
	wantI, err := ComputeV1HashI(sa.prf, sa.keysV1.SKEYID, sa.gxi, sa.gxr, sa.spii, sa.spir, sa.saiBody, idP.Data)
	if err != nil || !ctEqual(wantI, hashP.Data) {
		s.logSys("ERROR", core.Tr("IKEv1 MM Msg5 HASH_I 验证失败 (PSK 不匹配)", "IKEv1 MM Msg5 HASH_I verification failed (PSK mismatch)"), true)
		return
	}
	// Commit IV ONLY after authentication succeeds (RFC 2409 §10).
	sa.p1IV = nextIV
	if is4500 {
		sa.using4500 = true
		sa.peerIP, sa.peerPort = peer.IP, peer.Port
	}
	idr := ParseCIDRToV1ID(sa.profile.LocalID, 0, 0)
	if ip := net.ParseIP(sa.profile.LocalID); ip == nil {
		idr = V1ID{Type: IDFQDN, Data: []byte(sa.profile.LocalID)}
		if strings.Contains(sa.profile.LocalID, "@") {
			idr.Type = IDRFC822Addr
		}
	}
	idirBody := idr.Body()
	hashR, err := ComputeV1HashR(sa.prf, sa.keysV1.SKEYID, sa.gxi, sa.gxr, sa.spii, sa.spir, sa.saiBody, idirBody)
	if err != nil {
		return
	}
	wire6, lastBlock, err := SealV1Encrypted(
		V1Header{CKYI: h.CKYI, CKYR: h.CKYR, ExchType: V1ExchIdentityProt},
		[]V1Payload{{Type: V1PayloadID, Data: idirBody}, {Type: V1PayloadHASH, Data: hashR}},
		sa.encr, sa.keysV1.Ka, sa.p1IV,
	)
	if err != nil {
		return
	}
	sa.p1IV = lastBlock
	sa.p1LastBlock = lastBlock
	sa.state = "ESTABLISHED"
	sa.establishedAt = time.Now()
	sa.expiresAt = sa.establishedAt.Add(time.Duration(sa.ikeLifetimeS) * time.Second)
	s.sendIKE(sa, wire6, peer, uconn, tconn, is4500 || sa.using4500, "MainMode", core.Tr("MM Msg6 IDir+HASH_R (Phase1 建立)", "MM Msg6 IDir+HASH_R (Phase 1 established)"))
	s.logSys("CONNECT", fmt.Sprintf(core.Tr("IKEv1 Main Mode 完成: %s (%s/%s)", "IKEv1 Main Mode complete: %s (%s/%s)"), sa.id, sa.encr.Name, sa.prf.Name), false)
	s.emitSnapshot()
}

func (s *Server) handleV1QuickMode(raw []byte, h V1Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	s.mu.RLock()
	sa := s.v1ByCookies[v1CookieKey(h.CKYI, h.CKYR)]
	s.mu.RUnlock()
	if sa == nil || sa.keysV1 == nil || len(sa.p1LastBlock) == 0 {
		return
	}
	qm, exists := sa.qms[h.MsgID]
	if !exists {
		// QM Msg 1: HASH(1), SA, Ni [, KE] [, IDci, IDcr]
		iv := DeriveV1Phase2IV(sa.prf, sa.p1LastBlock, h.MsgID, sa.encr.BlockSize)
		msg, nextIV, err := OpenV1Encrypted(raw, sa.encr, sa.keysV1.Ka, iv)
		if err != nil {
			return
		}
		if len(msg.Payloads) < 3 || msg.Payloads[0].Type != V1PayloadHASH {
			return
		}
		afterHash, err := RawAfterFirstPayload(msg.Header.NextPayload, msg.Payloads)
		if err != nil {
			return
		}
		wantH1, err := ComputeV1QMHash1(sa.prf, sa.keysV1.SKEYIDa, h.MsgID, afterHash)
		if err != nil || !ctEqual(wantH1, msg.Payloads[0].Data) {
			s.logSys("ERROR", core.Tr("IKEv1 QM Msg1 HASH(1) 校验失败", "IKEv1 QM Msg1 HASH(1) verification failed"), true)
			return
		}
		saP, okSA := msg.Find(V1PayloadSA)
		niP, okNi := msg.Find(V1PayloadNonce)
		if !okSA || !okNi {
			return
		}
		saObj, err := DecodeV1SA(saP.Data)
		if err != nil {
			return
		}
		inSPI := s.sadb.AllocSPI()
		chosen, err := selectV1P2SA(saObj, sa.profile, inSPI)
		if err != nil {
			s.sadb.ReleaseSPI(inSPI)
			s.logSys("WARN", err.Error(), true)
			return
		}
		var outSPI uint32
		if len(saObj.Proposals[0].SPI) == 4 {
			outSPI = binary.BigEndian.Uint32(saObj.Proposals[0].SPI)
		}
		var gqm, keResp []byte
		if keP, okKE := msg.Find(V1PayloadKE); okKE && chosen.PFS != 0 {
			keResp, gqm, err = KERespond(chosen.PFS, keP.Data)
			if err != nil {
				s.sadb.ReleaseSPI(inSPI)
				return
			}
		}
		nr := RandBytes(24)
		var respAfter []V1Payload
		respAfter = append(respAfter,
			V1Payload{Type: V1PayloadSA, Data: EncodeV1SA(chosen.SA)},
			V1Payload{Type: V1PayloadNonce, Data: nr},
		)
		if len(keResp) > 0 {
			respAfter = append(respAfter, V1Payload{Type: V1PayloadKE, Data: keResp})
		}
		ids := msg.FindAll(V1PayloadID)
		var tsLocal, tsRemote []V2TrafficSelector
		if len(ids) >= 2 {
			respAfter = append(respAfter, ids[0], ids[1])
			if d0, e0 := DecodeV1ID(ids[0].Data); e0 == nil {
				tsRemote = []V2TrafficSelector{V1IDToV2TS(d0)}
			}
			if d1, e1 := DecodeV1ID(ids[1].Data); e1 == nil {
				tsLocal = []V2TrafficSelector{V1IDToV2TS(d1)}
			}
		}
		_, afterBytes := EncodeV1Payloads(respAfter)
		h2, err := ComputeV1QMHash2(sa.prf, sa.keysV1.SKEYIDa, h.MsgID, niP.Data, afterBytes)
		if err != nil {
			s.sadb.ReleaseSPI(inSPI)
			return
		}
		msg2Ps := append([]V1Payload{{Type: V1PayloadHASH, Data: h2}}, respAfter...)
		wire2, nextIV2, err := SealV1Encrypted(
			V1Header{CKYI: h.CKYI, CKYR: h.CKYR, ExchType: V1ExchQuickMode, MsgID: h.MsgID},
			msg2Ps, sa.encr, sa.keysV1.Ka, nextIV,
		)
		if err != nil {
			s.sadb.ReleaseSPI(inSPI)
			return
		}
		sa.qms[h.MsgID] = &ikeV1QMState{
			mid: h.MsgID, iv: nextIV2, ni: append([]byte(nil), niP.Data...), nr: nr,
			inSPI: inSPI, outSPI: outSPI, gqm: gqm, chosen: chosen,
		}
		// Pre-install inbound/outbound keys upon Msg 3 verify.
		_ = tsLocal
		_ = tsRemote
		s.sendIKE(sa, wire2, peer, uconn, tconn, is4500 || sa.using4500, "QuickMode", fmt.Sprintf("QM Msg2 SPI=0x%08X", inSPI))
		return
	}

	// QM Msg 3: HASH(3)
	msg, _, err := OpenV1Encrypted(raw, sa.encr, sa.keysV1.Ka, qm.iv)
	if err != nil {
		return
	}
	hP, ok := msg.Find(V1PayloadHASH)
	if !ok {
		return
	}
	wantH3, err := ComputeV1QMHash3(sa.prf, sa.keysV1.SKEYIDa, h.MsgID, qm.ni, qm.nr)
	if err != nil || !ctEqual(wantH3, hP.Data) {
		s.logSys("ERROR", core.Tr("IKEv1 QM Msg3 HASH(3) 校验失败", "IKEv1 QM Msg3 HASH(3) verification failed"), true)
		return
	}
	// Derive directional KEYMAT: spi_r (inSPI) = initiator->responder (our inbound); spi_i (outSPI) = our outbound.
	encI, intI, err := DeriveV1QuickKeymat(sa.prf, sa.keysV1.SKEYIDd, qm.gqm, ProtoESP, qm.inSPI, qm.ni, qm.nr, qm.chosen.Encr, qm.chosen.Integ)
	if err != nil {
		return
	}
	encR, intR, err := DeriveV1QuickKeymat(sa.prf, sa.keysV1.SKEYIDd, qm.gqm, ProtoESP, qm.outSPI, qm.ni, qm.nr, qm.chosen.Encr, qm.chosen.Integ)
	if err != nil {
		return
	}
	now := time.Now()
	child := &ChildSA{
		ID: fmt.Sprintf("ch-%08X", qm.inSPI), ProfileID: sa.profile.ID, Proto: ProtoESP, Mode: qm.chosen.Mode,
		InSPI: qm.inSPI, OutSPI: qm.outSPI, Encr: qm.chosen.Encr, Integ: qm.chosen.Integ, ESN: false,
		LocalTS: []V2TrafficSelector{ParseCIDRToV2TS(sa.profile.LocalTS)}, RemoteTS: []V2TrafficSelector{ParseCIDRToV2TS(sa.profile.RemoteTS)},
		EncKeyIn: encI, IntKeyIn: intI, EncKeyOut: encR, IntKeyOut: intR,
		InReplay: NewReplayWindow(false, 64), CreatedAt: now, ExpiresAt: now.Add(time.Duration(qm.chosen.Life) * time.Second),
	}
	sa.children[qm.inSPI] = child
	delete(sa.qms, h.MsgID)
	s.logSys("CONNECT", fmt.Sprintf(core.Tr("IKEv1 Quick Mode 完成: %s SPI=0x%08X (%s/%s)", "IKEv1 Quick Mode complete: %s SPI=0x%08X (%s/%s)"), sa.id, qm.inSPI, qm.chosen.Mode, qm.chosen.Encr.Name), false)
	s.emitSnapshot()
}

func (s *Server) handleV1Informational(raw []byte, h V1Header, peer *net.UDPAddr, uconn *net.UDPConn, tconn net.Conn, is4500 bool) {
	s.mu.RLock()
	sa := s.v1ByCookies[v1CookieKey(h.CKYI, h.CKYR)]
	s.mu.RUnlock()
	if sa == nil || sa.keysV1 == nil || len(sa.p1LastBlock) == 0 || h.Flags&V1FlagEncryption == 0 {
		return
	}
	iv := DeriveV1Phase2IV(sa.prf, sa.p1LastBlock, h.MsgID, sa.encr.BlockSize)
	msg, _, err := OpenV1Encrypted(raw, sa.encr, sa.keysV1.Ka, iv)
	if err != nil || len(msg.Payloads) < 2 || msg.Payloads[0].Type != V1PayloadHASH {
		return
	}
	after, err := RawAfterFirstPayload(msg.Header.NextPayload, msg.Payloads)
	if err != nil {
		return
	}
	wantH, err := ComputeV1QMHash1(sa.prf, sa.keysV1.SKEYIDa, h.MsgID, after)
	if err != nil || !ctEqual(wantH, msg.Payloads[0].Data) {
		return
	}
	for _, p := range msg.Payloads[1:] {
		if p.Type == V1PayloadN {
			if n, nerr := DecodeV1Notify(p.Data); nerr == nil && n.Type == V1NRUThere {
				// RFC 3706 DPD reply
				ackN := V1Payload{Type: V1PayloadN, Data: EncodeV1Notify(V1Notify{DOI: V1DOIIPsec, ProtoID: ProtoIKE, Type: V1NRUThereAck, SPI: n.SPI, Data: n.Data})}
				_, ab := EncodeV1Payloads([]V1Payload{ackN})
				newMID := binary.BigEndian.Uint32(RandBytes(4))
				if newMID == 0 {
					newMID = 1
				}
				ah, _ := ComputeV1QMHash1(sa.prf, sa.keysV1.SKEYIDa, newMID, ab)
				ivAck := DeriveV1Phase2IV(sa.prf, sa.p1LastBlock, newMID, sa.encr.BlockSize)
				wire, _, _ := SealV1Encrypted(V1Header{CKYI: h.CKYI, CKYR: h.CKYR, ExchType: V1ExchInformational, MsgID: newMID},
					[]V1Payload{{Type: V1PayloadHASH, Data: ah}, ackN}, sa.encr, sa.keysV1.Ka, ivAck)
				s.sendIKE(sa, wire, peer, uconn, tconn, is4500 || sa.using4500, "Informational", "DPD R-U-THERE-ACK")
			}
		} else if p.Type == V1PayloadD {
			if d, derr := DecodeV1Delete(p.Data); derr == nil {
				if d.ProtoID == ProtoIKE {
					s.mu.Lock()
					delete(s.v1ByCookies, v1CookieKey(h.CKYI, h.CKYR))
					s.mu.Unlock()
					sa.state = "DELETED"
					s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("IKEv1 SA 已删除: %s", "IKEv1 SA deleted: %s"), sa.id), false)
					s.emitSnapshot()
				}
			}
		}
	}
}

func (s *Server) DeleteSA(id string) {
	s.mu.Lock()
	for k, sa := range s.sasBySPIr {
		if sa.id == id {
			delete(s.sasBySPIi, sa.spii)
			delete(s.sasBySPIr, k)
			sa.state = "DELETED"
		}
	}
	for k, sa := range s.v1ByCookies {
		if sa.id == id {
			delete(s.v1ByCookies, k)
			sa.state = "DELETED"
		}
	}
	s.mu.Unlock()
	s.logSys("DELETE", fmt.Sprintf(core.Tr("管理员删除 SA %s", "Admin deleted SA %s"), id), false)
	s.emitSnapshot()
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.emitSnapshot()
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(s.cfg.Transport != "tcp")
	s.mu.RLock()
	seen := make(map[string]bool)
	var sas []IKESAView
	for _, sa := range s.sasBySPIr {
		if !seen[sa.id] {
			seen[sa.id] = true
			sas = append(sas, sa.viewLocked())
		}
	}
	for _, sa := range s.v1ByCookies {
		if !seen[sa.id] {
			seen[sa.id] = true
			sas = append(sas, sa.viewLocked())
		}
	}
	s.mu.RUnlock()
	sort.Slice(sas, func(i, j int) bool { return sas[i].ID < sas[j].ID })
	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"config":     s.GetConfig(),
		"stats":      st,
		"conns":      conns,
		"sas":        sas,
		"algorithms": map[string]any{
			"encr":  AllEncrNames(),
			"prf":   AllPRFNames(),
			"integ": AllIntegNames(),
			"ke":    AllKENames(),
		},
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("ipsec:data", s.SnapshotMap())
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
		Fields:    DescribeIPsecFields(raw),
		IsError:   isErr,
	})
}

func localIPForConn(uconn *net.UDPConn, tconn net.Conn) net.IP {
	if tconn != nil {
		if ta, ok := tconn.LocalAddr().(*net.TCPAddr); ok && !ta.IP.IsUnspecified() {
			return ta.IP
		}
	}
	if uconn != nil {
		if ua, ok := uconn.LocalAddr().(*net.UDPAddr); ok && !ua.IP.IsUnspecified() {
			return ua.IP
		}
	}
	return net.IPv4(127, 0, 0, 1).To4()
}

func localPortForConn(uconn *net.UDPConn, tconn net.Conn) int {
	if tconn != nil {
		if ta, ok := tconn.LocalAddr().(*net.TCPAddr); ok {
			return ta.Port
		}
	}
	if uconn != nil {
		if ua, ok := uconn.LocalAddr().(*net.UDPAddr); ok {
			return ua.Port
		}
	}
	return DefaultIKEPort
}

func condStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
