package rtsp

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/rtp"
)

const (
	sessionStateInit      = "Init"
	sessionStateReady     = "Ready"
	sessionStatePlaying   = "Playing"
	sessionStateRecording = "Recording"
)

type nonceEntry struct {
	created time.Time
	usedNC  map[string]bool
}

type serverTrack struct {
	trackID    string // e.g. "trackID=1"
	media      string // "video" | "audio"
	pt         uint8
	clockRate  uint32
	isTCP      bool
	rtpCh      uint8
	rtcpCh     uint8
	ssrc       uint32
	seq        uint16
	rtpTS      uint32
	pktCount   uint32
	octetCount uint32
	lastSRNTP  uint64
	lastSRTime time.Time

	// UDP resources (even RTP + odd RTCP)
	serverRTPPort  int
	serverRTCPPort int
	clientRTPAddr  *net.UDPAddr
	clientRTCPAddr *net.UDPAddr
	rtpConn        *net.UDPConn
	rtcpConn       *net.UDPConn

	tracker   *rtp.SeqTracker
	txPackets atomic.Uint64
	rxPackets atomic.Uint64
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	rttMs     float64
	lastCName string
	lastRTCP  string
	mu        sync.Mutex
}

func (tr *serverTrack) closeUDP() {
	tr.mu.Lock()
	rc, rcc := tr.rtpConn, tr.rtcpConn
	tr.rtpConn, tr.rtcpConn = nil, nil
	tr.mu.Unlock()
	if rc != nil {
		_ = rc.Close()
	}
	if rcc != nil {
		_ = rcc.Close()
	}
}

type serverConn struct {
	id      string
	conn    net.Conn
	isTLS   bool
	peer    string
	writeMu sync.Mutex
	mu      sync.Mutex
	// channel -> (session, track) for TCP interleaved uplink (RECORD) and RTCP RR/SDES/BYE
	interleaved map[uint8]struct {
		sess  *serverSession
		track *serverTrack
		rtcp  bool
	}
	sessions map[string]*serverSession
}

func (sc *serverConn) writeBytes(b []byte) error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	_ = sc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := sc.conn.Write(b)
	_ = sc.conn.SetWriteDeadline(time.Time{})
	return err
}

func (sc *serverConn) bindChannel(ch uint8, sess *serverSession, tr *serverTrack, isRTCP bool) {
	sc.mu.Lock()
	sc.interleaved[ch] = struct {
		sess  *serverSession
		track *serverTrack
		rtcp  bool
	}{sess: sess, track: tr, rtcp: isRTCP}
	sc.mu.Unlock()
}

type serverSession struct {
	id           string
	conn         *serverConn
	remoteAddr   string
	path         string
	mode         string // "PLAY" | "RECORD"
	state        string // Init | Ready | Playing | Recording
	timeoutSec   int
	lastActivity time.Time
	createdAt    time.Time
	isTCP        bool
	isTLS        bool
	tracks       map[string]*serverTrack // trackID -> track
	trackOrder   []string
	playStopCh   chan struct{}
	playing      bool
	bytesWindow  uint64
	framesWindow uint64
	windowStart  time.Time
	bitrateKbps  float64
	fps          float64
	lastCName    string
	lastRTCP     string
	mu           sync.Mutex
}

type liveStream struct {
	path      string
	sdp       *rtp.SessionDescription
	sdpRaw    string
	publisher *serverSession
	subs      map[string]*serverSession
	updatedAt time.Time
}

// Server implements an RTSP 1.0 / RTSPS server with dual TCP-interleaved & UDP
// transports, Basic/Digest auth, ANNOUNCE+RECORD relay, and pure-Go H.264/G.711 fallback.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	tcpLn      net.Listener
	tlsLn      net.Listener
	listenAddr string
	tlsAddr    string
	certPath   string
	stopCh     chan struct{}

	conns    map[string]*serverConn
	sessions map[string]*serverSession
	streams  map[string]*liveStream
	nonces   map[string]*nonceEntry
	udpUsed  map[int]bool

	connSeq    atomic.Uint64
	totalTxRTP atomic.Uint64
	totalRxRTP atomic.Uint64
	totalRTCP  atomic.Uint64
	authChals  atomic.Uint64
	relayCount atomic.Uint64
	rngMu      sync.Mutex
	rng        *rand.Rand
	wg         sync.WaitGroup
}

// NewServer creates a new RTSP server instance.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		cfg:      cfg,
		conns:    make(map[string]*serverConn),
		sessions: make(map[string]*serverSession),
		streams:  make(map[string]*liveStream),
		nonces:   make(map[string]*nonceEntry),
		udpUsed:  make(map[int]bool),
		rng:      rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]AuthUser(nil), s.cfg.Users...)
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.gov.SetConfig(cfg.Governance)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	s.gov.SetConfig(g)
	s.mu.Lock()
	s.cfg.Governance = s.gov.GetConfig()
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string    { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) TLSListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.tlsAddr }
func (s *Server) CertPath() string      { s.mu.RLock(); defer s.mu.RUnlock(); return s.certPath }

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.totalTxRTP.Store(0)
	s.totalRxRTP.Store(0)
	s.totalRTCP.Store(0)
	s.authChals.Store(0)
	s.relayCount.Store(0)
}

func (s *Server) logSys(fc, peer, summary string, isErr bool) {
	if s.host != nil {
		s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: fc, Summary: summary, IsError: isErr})
	}
}

func (s *Server) logRTSP(dir core.Direction, peer string, m Message, isErr bool) {
	if s.host == nil {
		return
	}
	red := RedactMessage(m)
	raw := red.Encode()
	fc := m.Method
	if m.IsResponse {
		fc = strconv.Itoa(m.StatusCode)
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   FormatSummary(red),
		RawHex:    hexPreview(raw, 64),
		Fields:    DescribeRTSPMessage(m),
		IsError:   isErr,
	})
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("RTSP 服务端已在运行中", "RTSP server is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	certDir := ""
	if s.host != nil && s.host.ConfigDir() != "" {
		certDir = filepath.Join(s.host.ConfigDir(), CertsDirName)
	}

	var primaryLn net.Listener
	var tlsLn net.Listener
	var certPath string
	listenAddr := ""
	tlsAddr := ""

	if cfg.Transport == "tls" {
		tcfg, cp, err := loadOrCreateServerTLS(certDir, cfg.CertFile, cfg.KeyFile, cfg.Host)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		ln, err := tls.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), tcfg)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		tlsLn = ln
		tlsAddr = ln.Addr().String()
		listenAddr = tlsAddr
		certPath = cp
	} else {
		ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
		if err != nil {
			s.mu.Unlock()
			return err
		}
		primaryLn = ln
		listenAddr = ln.Addr().String()
		if cfg.TLSEnabled {
			tcfg, cp, err := loadOrCreateServerTLS(certDir, cfg.CertFile, cfg.KeyFile, cfg.Host)
			if err != nil {
				_ = ln.Close()
				s.mu.Unlock()
				return err
			}
			sln, err := tls.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.TLSPort)), tcfg)
			if err != nil {
				_ = ln.Close()
				s.mu.Unlock()
				return err
			}
			tlsLn = sln
			tlsAddr = sln.Addr().String()
			certPath = cp
		}
	}

	s.tcpLn = primaryLn
	s.tlsLn = tlsLn
	s.listenAddr = listenAddr
	s.tlsAddr = tlsAddr
	s.certPath = certPath
	s.stopCh = make(chan struct{})
	s.running = true
	s.gov.MarkStarted()

	if primaryLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(primaryLn, false)
	}
	if tlsLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(tlsLn, true)
	}
	s.wg.Add(1)
	go s.janitorLoop(s.stopCh)
	s.mu.Unlock()

	s.logSys("START", listenAddr, fmt.Sprintf(core.Tr("RTSP 服务端已启动 (%s): %s | RTSPS: %s", "RTSP server started (%s): %s | RTSPS: %s"), strings.ToUpper(cfg.Transport), listenAddr, tlsAddr), false)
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
	tcpLn, tlsLn := s.tcpLn, s.tlsLn
	s.tcpLn, s.tlsLn = nil, nil
	stopCh := s.stopCh
	s.stopCh = nil

	conns := make([]*serverConn, 0, len(s.conns))
	for _, sc := range s.conns {
		conns = append(conns, sc)
	}
	s.conns = make(map[string]*serverConn)

	sessions := make([]*serverSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.sessions = make(map[string]*serverSession)
	s.streams = make(map[string]*liveStream)
	s.udpUsed = make(map[int]bool)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if tlsLn != nil {
		_ = tlsLn.Close()
	}
	for _, sess := range sessions {
		s.stopSessionMedia(sess, false)
	}
	for _, sc := range conns {
		_ = sc.conn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", "", core.Tr("RTSP 服务端已停止", "RTSP server stopped"), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) RedirectSession(sessionID, location string) error {
	if strings.TrimSpace(location) == "" {
		return errors.New(core.Tr("REDIRECT 目标地址不能为空", "REDIRECT location cannot be empty"))
	}
	s.mu.Lock()
	sess, ok := s.sessions[sessionID]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf(core.Tr("未找到会话 %s", "Session %s not found"), sessionID)
	}
	req := Message{Method: MethodRedirect, URI: location}
	req.Set("CSeq", "1")
	req.Set("Session", sessionID)
	req.Set("Location", location)
	err := sess.conn.writeBytes(req.Encode())
	s.logRTSP(core.DirTX, sess.remoteAddr, req, err != nil)
	s.destroySession(sess)
	return err
}

func (s *Server) janitorLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	tk := time.NewTicker(1 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-tk.C:
			var expired []*serverSession
			s.mu.Lock()
			for _, sess := range s.sessions {
				sess.mu.Lock()
				if sess.timeoutSec > 0 && now.Sub(sess.lastActivity) > time.Duration(sess.timeoutSec)*time.Second {
					expired = append(expired, sess)
				}
				sess.mu.Unlock()
			}
			s.mu.Unlock()
			for _, sess := range expired {
				s.destroySession(sess)
			}
			// Emit throttled UI snapshot updates
			s.emitSnapshot()
		}
	}
}

func (s *Server) acceptLoop(ln net.Listener, isTLS bool) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			s.logSys("REJECT", remote, reason, true)
			_ = conn.Close()
			continue
		}
		id := fmt.Sprintf("rtsp-%d", s.connSeq.Add(1))
		sc := &serverConn{
			id:     id,
			conn:   conn,
			isTLS:  isTLS,
			peer:   remote,
			interleaved: make(map[uint8]struct {
				sess  *serverSession
				track *serverTrack
				rtcp  bool
			}),
			sessions: make(map[string]*serverSession),
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[id] = sc
		s.gov.RegisterConn(id, remote, func() string {
			if isTLS {
				return "RTSPS"
			}
			return "RTSP"
		}(), func() { _ = conn.Close() })
		s.wg.Add(1)
		go s.serveConn(sc)
		s.mu.Unlock()
	}
}

func (s *Server) serveConn(sc *serverConn) {
	defer s.wg.Done()
	label := "TCP"
	if sc.isTLS {
		label = "TLS"
	}
	s.logSys("CONNECT", sc.peer, fmt.Sprintf(core.Tr("RTSP/%s 客户端已连接: %s", "RTSP/%s client connected: %s"), label, sc.peer), false)
	defer func() {
		_ = sc.conn.Close()
		s.mu.Lock()
		delete(s.conns, sc.id)
		var owned []*serverSession
		for _, sess := range sc.sessions {
			owned = append(owned, sess)
		}
		s.mu.Unlock()
		for _, sess := range owned {
			s.destroySession(sess)
		}
		s.gov.UnregisterConn(sc.id)
		s.logSys("DISCONNECT", sc.peer, fmt.Sprintf(core.Tr("RTSP/%s 客户端已断开: %s", "RTSP/%s client disconnected: %s"), label, sc.peer), false)
		s.emitSnapshot()
	}()

	br := bufio.NewReader(sc.conn)
	for {
		item, err := ReadStreamItem(br)
		if err != nil {
			return
		}
		if item.IsInterleaved {
			s.gov.IncRx(len(item.Raw))
			s.gov.TouchConn(sc.id, len(item.Raw), 0, false)
			s.handleInterleaved(sc, item.Channel, item.Data)
			continue
		}
		s.gov.IncRx(len(item.Raw))
		s.gov.TouchConn(sc.id, len(item.Raw), 0, false)
		if item.Msg.IsResponse {
			continue
		}
		s.handleRequest(sc, item.Msg)
	}
}

func (s *Server) handleInterleaved(sc *serverConn, ch uint8, data []byte) {
	sc.mu.Lock()
	binding, ok := sc.interleaved[ch]
	sc.mu.Unlock()
	if !ok {
		return
	}
	binding.sess.mu.Lock()
	binding.sess.lastActivity = time.Now()
	binding.sess.mu.Unlock()

	if binding.rtcp {
		s.handleIncomingRTCP(binding.sess, binding.track, data, sc.peer, true, ch)
		return
	}
	s.handleIncomingRTP(binding.sess, binding.track, data, sc.peer, true, ch)
}

func (s *Server) handleIncomingRTCP(sess *serverSession, tr *serverTrack, data []byte, peer string, interleaved bool, ch uint8) {
	s.totalRTCP.Add(1)
	summ, fields, isErr := DescribeRTCPCompound(data)
	if interleaved {
		var isH264 bool
		isH264 = tr.media == "video"
		summ, _, fields, isErr = DescribeInterleaved(ch, data, true, isH264)
	}
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirRX, Peer: peer, FC: "RTCP",
			Summary: summ, RawHex: hexPreview(data, 64), Fields: fields, IsError: isErr,
		})
	}
	pkts, err := rtp.ParseCompound(data)
	if err != nil {
		return
	}
	now := time.Now()
	for _, p := range pkts {
		switch x := p.(type) {
		case *rtp.SenderReport:
			tr.tracker.RecordSR(x.NTPTime, now)
			for _, rb := range x.Reports {
				if rtt, ok := rtp.ComputeRTT(now, rb.LSR, rb.DLSR); ok {
					tr.mu.Lock()
					tr.rttMs = float64(rtt.Microseconds()) / 1000.0
					tr.mu.Unlock()
				}
			}
		case *rtp.ReceiverReport:
			for _, rb := range x.Reports {
				if rtt, ok := rtp.ComputeRTT(now, rb.LSR, rb.DLSR); ok {
					tr.mu.Lock()
					tr.rttMs = float64(rtt.Microseconds()) / 1000.0
					tr.mu.Unlock()
				}
			}
		case *rtp.SourceDescription:
			for _, c := range x.Chunks {
				for _, it := range c.Items {
					if it.Type == rtp.SDESCName && it.Text != "" {
						tr.mu.Lock()
						tr.lastCName = it.Text
						tr.mu.Unlock()
						sess.mu.Lock()
						sess.lastCName = it.Text
						sess.mu.Unlock()
					}
				}
			}
		}
	}
	sess.mu.Lock()
	sess.lastRTCP = summ
	sess.mu.Unlock()
}

func (s *Server) handleIncomingRTP(pub *serverSession, tr *serverTrack, data []byte, peer string, interleaved bool, ch uint8) {
	pkt, err := rtp.ParsePacket(data)
	if err != nil {
		s.gov.IncError()
		return
	}
	tr.tracker.Update(pkt.SequenceNumber, pkt.Timestamp, time.Now(), len(pkt.Payload))
	n := tr.rxPackets.Add(1)
	tr.rxBytes.Add(uint64(len(pkt.Payload)))
	s.totalRxRTP.Add(1)

	isKeyStart := false
	isH264 := tr.media == "video"
	if isH264 && len(pkt.Payload) > 0 {
		nt := pkt.Payload[0] & 0x1F
		if nt == rtp.NALSPS || nt == rtp.NALPPS || nt == rtp.NALSTAPA || nt == rtp.NALIDR {
			isKeyStart = true
		} else if nt == rtp.NALFUA && len(pkt.Payload) >= 2 && pkt.Payload[1]&0x80 != 0 {
			isKeyStart = true
		}
	}
	if s.host != nil && (isKeyStart || n == 1 || n%50 == 0) {
		var summ, fc string
		var fields []core.FieldDetail
		var isErr bool
		if interleaved {
			summ, fc, fields, isErr = DescribeInterleaved(ch, data, false, isH264)
		} else {
			fc = "RTP"
			fields = DescribeRTPPacket(pkt, isH264)
			summ = fmt.Sprintf("RTP %s seq=%d ts=%d (%dB)", tr.trackID, pkt.SequenceNumber, pkt.Timestamp, len(pkt.Payload))
		}
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fc, Summary: summ, RawHex: hexPreview(data, 48), Fields: fields, IsError: isErr})
	}

	// Relay packet to all subscribers playing pub.path.
	s.mu.RLock()
	st := s.streams[pub.path]
	var subs []*serverSession
	if st != nil {
		for _, sub := range st.subs {
			subs = append(subs, sub)
		}
	}
	s.mu.RUnlock()

	for _, sub := range subs {
		sub.mu.Lock()
		playing := sub.state == sessionStatePlaying
		dstTrack := sub.tracks[tr.trackID]
		sub.mu.Unlock()
		if !playing || dstTrack == nil {
			continue
		}
		dstTrack.mu.Lock()
		dstTrack.pktCount++
		dstTrack.octetCount += uint32(len(pkt.Payload))
		dstTrack.rtpTS = pkt.Timestamp
		dstTrack.mu.Unlock()
		if err := s.sendRTPPacketToTrack(sub, dstTrack, data, pkt.Payload, isH264, pkt.SequenceNumber, pkt.Timestamp, pkt.Marker); err == nil {
			s.relayCount.Add(1)
		}
	}
}

func makeResponse(req Message, code int, reason string) Message {
	r := Message{
		IsResponse: true,
		Version:    Version10,
		StatusCode: code,
		Reason:     reason,
	}
	if cs := req.Get("CSeq"); cs != "" {
		r.Set("CSeq", cs)
	}
	r.Set("Server", "ProtoSim-RTSP/1.0")
	return r
}

func (s *Server) sendResp(sc *serverConn, resp Message) {
	if delay := s.gov.ResponseDelay(); delay > 0 {
		time.Sleep(delay)
	}
	raw := resp.Encode()
	err := sc.writeBytes(raw)
	isErr := resp.StatusCode >= 400 || err != nil
	if isErr {
		s.gov.IncError()
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sc.id, 0, len(raw), isErr)
	s.logRTSP(core.DirTX, sc.peer, resp, isErr)
}

func (s *Server) handleRequest(sc *serverConn, req Message) {
	s.logRTSP(core.DirRX, sc.peer, req, false)

	// RFC 7826 Appendix H: RTSP 2.0 is NOT backward-compatible with RTSP 1.0 -> return 505!
	if req.Version != Version10 {
		s.sendResp(sc, makeResponse(req, 505, "RTSP Version Not Supported"))
		return
	}

	if !supportedMethods[req.Method] {
		s.sendResp(sc, makeResponse(req, 501, "Not Implemented"))
		return
	}

	// RFC 2326 §12.37: timeout= parameter MUST NOT appear in client requests.
	if rawSess := req.Get("Session"); rawSess != "" {
		if _, _, hasTO := ParseSessionHeader(rawSess); hasTO {
			s.sendResp(sc, makeResponse(req, 400, "Bad Request"))
			return
		}
	}

	// Check governance disabled ops & fault injection rules.
	if s.gov.IsOpDisabled(req.Method) {
		s.sendResp(sc, makeResponse(req, 405, "Method Not Allowed"))
		return
	}
	if fo, ok := s.gov.MatchFault(req.Method, req.URI); ok {
		if fo.Delay > 0 {
			time.Sleep(fo.Delay)
		}
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			return
		case core.FaultDisconnect:
			_ = sc.conn.Close()
			return
		case core.FaultTruncate:
			okMsg := makeResponse(req, 200, "OK")
			raw := okMsg.Encode()
			_ = sc.writeBytes(core.ApplyFrameFault(core.FaultTruncate, raw))
			return
		case core.FaultCorruptChecksum:
			okMsg := makeResponse(req, 200, "OK")
			raw := okMsg.Encode()
			_ = sc.writeBytes(core.ApplyFrameFault(core.FaultCorruptChecksum, raw))
			return
		case core.FaultErrorCode:
			code, err := strconv.Atoi(fo.ErrorCode)
			if err != nil || code < 400 || code > 599 {
				code = 500
			}
			s.sendResp(sc, makeResponse(req, code, reasonPhrase(code)))
			return
		}
	}

	// Authentication (applied on all methods except OPTIONS for ffplay/VLC compatibility).
	s.mu.RLock()
	authMode := s.cfg.AuthMode
	realm := s.cfg.Realm
	s.mu.RUnlock()
	if req.Method != MethodOptions && authMode != AuthNone {
		if !s.checkAuth(req, authMode, realm) {
			s.authChals.Add(1)
			resp := makeResponse(req, 401, "Unauthorized")
			if authMode == AuthBasic {
				resp.Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, realm))
			} else {
				nonce := randHex(12)
				s.mu.Lock()
				s.nonces[nonce] = &nonceEntry{created: time.Now(), usedNC: make(map[string]bool)}
				s.mu.Unlock()
				resp.Set("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=MD5, qop="auth"`, realm, nonce))
			}
			s.sendResp(sc, resp)
			return
		}
	}

	switch req.Method {
	case MethodOptions:
		resp := makeResponse(req, 200, "OK")
		resp.Set("Public", DefaultPublicMethods)
		s.sendResp(sc, resp)

	case MethodDescribe:
		streamPath, _ := ParseStreamAndTrack(req.URI)
		sdpObj := s.resolveSDP(sc, streamPath)
		body := sdpObj.Marshal()
		resp := makeResponse(req, 200, "OK")
		// RFC 2326 C.1.1 / RFC 7826 D.1.1: always emit trailing slash on Content-Base!
		base := s.buildBaseURL(sc, streamPath)
		resp.Set("Content-Base", base)
		resp.Set("Content-Type", "application/sdp")
		resp.Body = body
		s.sendResp(sc, resp)

	case MethodAnnounce:
		s.mu.RLock()
		allowRec := s.cfg.AllowRecord
		s.mu.RUnlock()
		if !allowRec {
			resp := makeResponse(req, 405, "Method Not Allowed")
			resp.Set("Allow", "OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN, GET_PARAMETER, SET_PARAMETER")
			s.sendResp(sc, resp)
			return
		}
		sd, err := rtp.ValidateSDP(req.Body)
		if err != nil {
			s.sendResp(sc, makeResponse(req, 400, "Bad Request"))
			return
		}
		streamPath, _ := ParseStreamAndTrack(req.URI)
		s.mu.Lock()
		st, ok := s.streams[streamPath]
		if !ok {
			st = &liveStream{path: streamPath, subs: make(map[string]*serverSession)}
			s.streams[streamPath] = st
		}
		st.sdp = sd
		st.sdpRaw = req.Body
		st.updatedAt = time.Now()
		s.mu.Unlock()
		s.sendResp(sc, makeResponse(req, 200, "OK"))
		s.emitSnapshot()

	case MethodSetup:
		s.handleSetup(sc, req)

	case MethodPlay:
		s.handlePlay(sc, req)

	case MethodRecord:
		s.handleRecord(sc, req)

	case MethodPause:
		sess := s.lookupSession(req)
		if sess == nil {
			s.sendResp(sc, makeResponse(req, 454, "Session Not Found"))
			return
		}
		sess.mu.Lock()
		if sess.state != sessionStatePlaying && sess.state != sessionStateRecording {
			sess.mu.Unlock()
			resp := makeResponse(req, 455, "Method Not Valid in This State")
			resp.Set("Allow", "SETUP, PLAY, RECORD, TEARDOWN")
			s.sendResp(sc, resp)
			return
		}
		sess.state = sessionStateReady
		sess.lastActivity = time.Now()
		sess.mu.Unlock()
		s.stopSessionMedia(sess, false)
		resp := makeResponse(req, 200, "OK")
		resp.Set("Session", FormatSessionHeader(sess.id, sess.timeoutSec))
		s.sendResp(sc, resp)
		s.emitSnapshot()

	case MethodTeardown:
		sess := s.lookupSession(req)
		if sess == nil {
			s.sendResp(sc, makeResponse(req, 454, "Session Not Found"))
			return
		}
		resp := makeResponse(req, 200, "OK")
		resp.Set("Session", sess.id)
		s.sendResp(sc, resp)
		s.destroySession(sess)
		s.emitSnapshot()

	case MethodGetParameter:
		sess := s.lookupSession(req)
		if req.Get("Session") != "" && sess == nil {
			s.sendResp(sc, makeResponse(req, 454, "Session Not Found"))
			return
		}
		resp := makeResponse(req, 200, "OK")
		if sess != nil {
			sess.mu.Lock()
			sess.lastActivity = time.Now()
			resp.Set("Session", FormatSessionHeader(sess.id, sess.timeoutSec))
			sess.mu.Unlock()
			if strings.Contains(strings.ToLower(req.Get("Content-Type")), "text/parameters") && strings.TrimSpace(req.Body) != "" {
				var lines []string
				for _, line := range strings.Split(req.Body, "\n") {
					k := strings.TrimSpace(line)
					switch strings.ToLower(k) {
					case "packets_received":
						var rx uint64
						for _, tr := range sess.tracks {
							rx += tr.rxPackets.Load()
						}
						lines = append(lines, fmt.Sprintf("packets_received: %d", rx))
					case "fps":
						lines = append(lines, fmt.Sprintf("fps: %.1f", sess.fps))
					case "bitrate":
						lines = append(lines, fmt.Sprintf("bitrate: %.1f", sess.bitrateKbps))
					case "jitter":
						var jms float64
						for _, tr := range sess.tracks {
							if ms := tr.tracker.PeekStats().JitterMs; ms > jms {
								jms = ms
							}
						}
						lines = append(lines, fmt.Sprintf("jitter: %.2f", jms))
					}
				}
				if len(lines) > 0 {
					resp.Set("Content-Type", "text/parameters")
					resp.Body = strings.Join(lines, "\r\n") + "\r\n"
				}
			}
		}
		s.sendResp(sc, resp)

	case MethodSetParameter:
		if strings.Contains(strings.ToLower(req.Body), "server_version:") || strings.Contains(strings.ToLower(req.Body), "readonly:") {
			s.sendResp(sc, makeResponse(req, 458, "Parameter Is Read-Only"))
			return
		}
		resp := makeResponse(req, 200, "OK")
		if sess := s.lookupSession(req); sess != nil {
			sess.mu.Lock()
			sess.lastActivity = time.Now()
			resp.Set("Session", FormatSessionHeader(sess.id, sess.timeoutSec))
			sess.mu.Unlock()
		}
		s.sendResp(sc, resp)

	case MethodRedirect:
		s.sendResp(sc, makeResponse(req, 405, "Method Not Allowed"))
	}
}

func (s *Server) handleSetup(sc *serverConn, req Message) {
	streamPath, trackID := ParseStreamAndTrack(req.URI)
	sdpObj := s.resolveSDP(sc, streamPath)
	if trackID == "" {
		if len(sdpObj.Media) > 1 {
			// RFC 2326 §14.3 / 459: SETUP against aggregate URL when presentation has multiple tracks.
			s.sendResp(sc, makeResponse(req, 459, "Aggregate Operation Not Allowed"))
			return
		}
		if len(sdpObj.Media) == 1 {
			trackID = sdpObj.Media[0].Control()
			if trackID == "" {
				trackID = "trackID=1"
			}
		} else {
			trackID = "trackID=1"
		}
	}

	// Find matching media description
	var matchedMD *rtp.MediaDescription
	for i, md := range sdpObj.Media {
		ctrl := md.Control()
		if ctrl == trackID || strings.HasSuffix(ctrl, "/"+trackID) || (trackID == fmt.Sprintf("trackID=%d", i+1)) {
			matchedMD = md
			break
		}
	}
	if matchedMD == nil {
		s.sendResp(sc, makeResponse(req, 404, "Not Found"))
		return
	}

	// Parse Transport candidates
	cands := ParseTransport(req.Get("Transport"))
	if len(cands) == 0 {
		s.sendResp(sc, makeResponse(req, 461, "Unsupported Transport"))
		return
	}

	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	var chosen *TransportSpec
	for i := range cands {
		c := &cands[i]
		if c.Multicast {
			continue // unicast only in MVP
		}
		if strings.EqualFold(c.Mode, "RECORD") && !cfg.AllowRecord {
			continue
		}
		if c.IsTCP() && cfg.AllowTCPInterleaved {
			chosen = c
			break
		}
		if c.IsUDP() && cfg.AllowUDP {
			chosen = c
			break
		}
	}
	if chosen == nil {
		s.sendResp(sc, makeResponse(req, 461, "Unsupported Transport"))
		return
	}

	mode := "PLAY"
	if strings.EqualFold(chosen.Mode, "RECORD") {
		mode = "RECORD"
	}

	// Retrieve or create session
	var sess *serverSession
	if rawSess := req.Get("Session"); rawSess != "" {
		sess = s.lookupSession(req)
		if sess == nil {
			s.sendResp(sc, makeResponse(req, 454, "Session Not Found"))
			return
		}
		sess.mu.Lock()
		if sess.mode != mode {
			sess.mu.Unlock()
			s.sendResp(sc, makeResponse(req, 455, "Method Not Valid in This State"))
			return
		}
		sess.lastActivity = time.Now()
		sess.mu.Unlock()
	} else {
		now := time.Now()
		sess = &serverSession{
			id:           GenerateSessionID(),
			conn:         sc,
			remoteAddr:   sc.peer,
			path:         streamPath,
			mode:         mode,
			state:        sessionStateReady,
			timeoutSec:   cfg.SessionTimeoutSec,
			lastActivity: now,
			createdAt:    now,
			windowStart:  now,
			isTCP:        chosen.IsTCP(),
			isTLS:        sc.isTLS,
			tracks:       make(map[string]*serverTrack),
		}
		s.mu.Lock()
		s.sessions[sess.id] = sess
		s.mu.Unlock()
		sc.mu.Lock()
		sc.sessions[sess.id] = sess
		sc.mu.Unlock()
	}

	pt := rtp.PTH264
	if p, ok := matchedMD.FirstPayloadType(); ok {
		pt = p
	}
	clock := rtp.ClockRateVideo
	if matchedMD.Media == "audio" {
		clock = rtp.ClockRateAudio
	}
	ssrc := randUint32()
	if ssrc == 0 {
		ssrc = 0x10203040
	}
	tr := &serverTrack{
		trackID:   trackID,
		media:     matchedMD.Media,
		pt:        pt,
		clockRate: clock,
		isTCP:     chosen.IsTCP(),
		ssrc:      ssrc,
		seq:       randUint16(),
		rtpTS:     randUint32(),
		tracker:   rtp.NewSeqTracker(ssrc, clock),
	}

	var respTransport TransportSpec
	respTransport.Proto = chosen.Proto
	respTransport.Unicast = true
	respTransport.SSRC = ssrc
	respTransport.HasSSRC = true
	if mode == "RECORD" {
		respTransport.Mode = "RECORD"
	}

	if chosen.IsTCP() {
		rtpCh := uint8(0)
		rtcpCh := uint8(1)
		if chosen.HasInterleaved {
			rtpCh = chosen.InterleavedRTP
			rtcpCh = chosen.InterleavedRTCP
		} else {
			base := uint8(len(sess.tracks) * 2)
			rtpCh = base
			rtcpCh = base + 1
		}
		tr.rtpCh = rtpCh
		tr.rtcpCh = rtcpCh
		respTransport.HasInterleaved = true
		respTransport.InterleavedRTP = rtpCh
		respTransport.InterleavedRTCP = rtcpCh
		sc.bindChannel(rtpCh, sess, tr, false)
		sc.bindChannel(rtcpCh, sess, tr, true)
	} else {
		// Allocate even/odd UDP port pair
		rtpConn, rtcpConn, rtpPort, rtcpPort, err := s.allocUDPPortPair(cfg.Host, cfg.UDPPortStart, cfg.UDPPortEnd)
		if err != nil {
			s.sendResp(sc, makeResponse(req, 453, "Not Enough Bandwidth"))
			return
		}
		tr.rtpConn = rtpConn
		tr.rtcpConn = rtcpConn
		tr.serverRTPPort = rtpPort
		tr.serverRTCPPort = rtcpPort
		respTransport.HasServerPort = true
		respTransport.ServerRTP = rtpPort
		respTransport.ServerRTCP = rtcpPort
		if chosen.HasClientPort {
			respTransport.HasClientPort = true
			respTransport.ClientRTP = chosen.ClientRTP
			respTransport.ClientRTCP = chosen.ClientRTCP
			clientHost, _, _ := net.SplitHostPort(sc.peer)
			if clientHost == "" {
				clientHost = "127.0.0.1"
			}
			// RFC 2326 §12.39/§16: do not let unauthenticated clients redirect UDP to third-party IPs.
			tr.clientRTPAddr = &net.UDPAddr{IP: net.ParseIP(clientHost), Port: chosen.ClientRTP}
			tr.clientRTCPAddr = &net.UDPAddr{IP: net.ParseIP(clientHost), Port: chosen.ClientRTCP}
		}
		s.wg.Add(1)
		go s.readTrackUDP(sess, tr, rtcpConn, true)
		if mode == "RECORD" {
			s.wg.Add(1)
			go s.readTrackUDP(sess, tr, rtpConn, false)
		}
	}

	sess.mu.Lock()
	if old, exists := sess.tracks[trackID]; exists {
		s.releaseTrackUDP(old)
	} else {
		sess.trackOrder = append(sess.trackOrder, trackID)
	}
	sess.tracks[trackID] = tr
	sess.state = sessionStateReady
	sess.mu.Unlock()

	resp := makeResponse(req, 200, "OK")
	resp.Set("Session", FormatSessionHeader(sess.id, sess.timeoutSec))
	resp.Set("Transport", respTransport.Format())
	s.sendResp(sc, resp)
	s.emitSnapshot()
}

func (s *Server) handlePlay(sc *serverConn, req Message) {
	sess := s.lookupSession(req)
	if sess == nil {
		s.sendResp(sc, makeResponse(req, 454, "Session Not Found"))
		return
	}
	sess.mu.Lock()
	if sess.mode == "RECORD" {
		sess.mu.Unlock()
		resp := makeResponse(req, 405, "Method Not Allowed")
		resp.Set("Allow", "SETUP, RECORD, PAUSE, TEARDOWN")
		s.sendResp(sc, resp)
		return
	}
	if len(sess.tracks) == 0 || sess.state == sessionStateInit {
		sess.mu.Unlock()
		resp := makeResponse(req, 455, "Method Not Valid in This State")
		resp.Set("Allow", "SETUP, TEARDOWN")
		s.sendResp(sc, resp)
		return
	}
	rng := req.Get("Range")
	if !ValidateRange(rng) {
		sess.mu.Unlock()
		s.sendResp(sc, makeResponse(req, 457, "Invalid Range"))
		return
	}
	if rng == "" {
		rng = "npt=0-"
	}

	baseURL := s.buildBaseURL(sc, sess.path)
	var rtpInfo []RTPInfoEntry
	for _, tid := range sess.trackOrder {
		tr := sess.tracks[tid]
		tr.mu.Lock()
		rtpInfo = append(rtpInfo, RTPInfoEntry{
			URL:     baseURL + tid,
			Seq:     tr.seq,
			RTPTime: tr.rtpTS,
		})
		tr.mu.Unlock()
	}
	sess.lastActivity = time.Now()
	sess.mu.Unlock()

	// Stop any previous sender if PLAY is re-issued (immediate replace per ffplay/VLC).
	s.stopSessionMedia(sess, false)

	stopCh := make(chan struct{})
	sess.mu.Lock()
	sess.state = sessionStatePlaying
	sess.playStopCh = stopCh
	sess.playing = true
	sess.mu.Unlock()

	// Register as subscriber for live relay if a publisher exists or arrives later.
	s.mu.Lock()
	st, ok := s.streams[sess.path]
	if !ok {
		st = &liveStream{path: sess.path, subs: make(map[string]*serverSession), updatedAt: time.Now()}
		s.streams[sess.path] = st
	}
	st.subs[sess.id] = sess
	hasPublisher := st.publisher != nil
	s.mu.Unlock()

	resp := makeResponse(req, 200, "OK")
	resp.Set("Session", FormatSessionHeader(sess.id, sess.timeoutSec))
	resp.Set("Range", rng)
	resp.Set("RTP-Info", FormatRTPInfo(rtpInfo))
	s.sendResp(sc, resp)

	s.wg.Add(1)
	go s.runPlayLoop(sess, stopCh, hasPublisher)
	s.emitSnapshot()
}

func (s *Server) handleRecord(sc *serverConn, req Message) {
	sess := s.lookupSession(req)
	if sess == nil {
		s.sendResp(sc, makeResponse(req, 454, "Session Not Found"))
		return
	}
	sess.mu.Lock()
	if sess.mode != "RECORD" {
		sess.mu.Unlock()
		resp := makeResponse(req, 405, "Method Not Allowed")
		resp.Set("Allow", "SETUP, PLAY, PAUSE, TEARDOWN")
		s.sendResp(sc, resp)
		return
	}
	if len(sess.tracks) == 0 {
		sess.mu.Unlock()
		s.sendResp(sc, makeResponse(req, 455, "Method Not Valid in This State"))
		return
	}
	sess.state = sessionStateRecording
	sess.lastActivity = time.Now()
	sess.mu.Unlock()

	s.mu.Lock()
	st, ok := s.streams[sess.path]
	if !ok {
		st = &liveStream{path: sess.path, subs: make(map[string]*serverSession)}
		s.streams[sess.path] = st
	}
	st.publisher = sess
	st.updatedAt = time.Now()
	s.mu.Unlock()

	resp := makeResponse(req, 200, "OK")
	resp.Set("Session", FormatSessionHeader(sess.id, sess.timeoutSec))
	s.sendResp(sc, resp)
	s.emitSnapshot()
}

func (s *Server) runPlayLoop(sess *serverSession, stopCh chan struct{}, initiallyRelay bool) {
	defer s.wg.Done()
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	videoGen := NewSynthVideoGenerator(cfg.SynthWidth, cfg.SynthHeight, cfg.SynthFPS, cfg.SynthGOP)
	audioPT := rtp.PTPCMU
	if cfg.AudioCodec == AudioCodecPCMA {
		audioPT = rtp.PTPCMA
	}
	audioGen := rtp.NewToneGenerator(float64(cfg.AudioToneHz), audioPT)

	var videoTrack, audioTrack *serverTrack
	sess.mu.Lock()
	for _, tr := range sess.tracks {
		if tr.media == "video" {
			videoTrack = tr
		} else if tr.media == "audio" {
			audioTrack = tr
		}
	}
	sess.mu.Unlock()

	frameInterval := time.Duration(1000/cfg.SynthFPS) * time.Millisecond
	if frameInterval < 33*time.Millisecond {
		frameInterval = 33 * time.Millisecond
	}
	videoStep := uint32(90000 / cfg.SynthFPS)
	videoTk := time.NewTicker(frameInterval)
	defer videoTk.Stop()
	audioTk := time.NewTicker(20 * time.Millisecond)
	defer audioTk.Stop()
	rtcpTk := time.NewTicker(time.Duration(cfg.RTCPIntervalMs) * time.Millisecond)
	defer rtcpTk.Stop()

	// Send initial video keyframe immediately when in synth fallback mode so players decode fast.
	if !initiallyRelay && videoTrack != nil {
		s.emitSynthVideoFrame(sess, videoTrack, videoGen, cfg.MTU, cfg.PacketizationMode, videoStep)
	}
	_ = initiallyRelay

	for {
		select {
		case <-stopCh:
			return
		case <-videoTk.C:
			if videoTrack == nil || s.streamHasPublisher(sess.path) {
				continue
			}
			s.emitSynthVideoFrame(sess, videoTrack, videoGen, cfg.MTU, cfg.PacketizationMode, videoStep)
		case <-audioTk.C:
			if audioTrack == nil || cfg.AudioCodec == AudioCodecNone || s.streamHasPublisher(sess.path) {
				continue
			}
			payload := audioGen.NextFrame(160)
			audioTrack.mu.Lock()
			seq := audioTrack.seq
			ts := audioTrack.rtpTS
			audioTrack.seq++
			audioTrack.rtpTS += 160
			audioTrack.pktCount++
			audioTrack.octetCount += uint32(len(payload))
			pkt := &rtp.Packet{
				Version:        2,
				Marker:         audioTrack.pktCount == 1,
				PayloadType:    audioTrack.pt,
				SequenceNumber: seq,
				Timestamp:      ts,
				SSRC:           audioTrack.ssrc,
				Payload:        payload,
			}
			audioTrack.mu.Unlock()
			raw, err := pkt.Encode()
			if err == nil {
				_ = s.sendRTPPacketToTrack(sess, audioTrack, raw, payload, false, seq, ts, pkt.Marker)
			}
		case now := <-rtcpTk.C:
			s.mu.RLock()
			disableRTCP := s.cfg.MediaFault.DisableRTCP
			s.mu.RUnlock()
			if disableRTCP {
				continue
			}
			sess.mu.Lock()
			tracks := make([]*serverTrack, 0, len(sess.tracks))
			for _, tr := range sess.tracks {
				tracks = append(tracks, tr)
			}
			sess.mu.Unlock()
			for _, tr := range tracks {
				s.sendServerRTCP(sess, tr, now)
			}
		}
	}
}

func (s *Server) emitSynthVideoFrame(sess *serverSession, tr *serverTrack, vg *SynthVideoGenerator, mtu, mode int, tsStep uint32) {
	nalus, isKey := vg.NextAccessUnit()
	slices, err := rtp.PacketizeH264(nalus, mtu, mode, true)
	if err != nil {
		return
	}
	s.mu.RLock()
	fault := s.cfg.MediaFault
	s.mu.RUnlock()

	tr.mu.Lock()
	ts := tr.rtpTS
	tr.rtpTS += tsStep
	tr.mu.Unlock()

	for idx, sl := range slices {
		if fault.DropFUAMid && len(slices) > 2 && idx == len(slices)/2 {
			// Inject single middle FU-A drop to verify client discard behavior.
			tr.mu.Lock()
			tr.seq++
			tr.mu.Unlock()
			s.gov.IncDropped()
			continue
		}
		if fault.DropPct > 0 && s.randPct() < fault.DropPct {
			tr.mu.Lock()
			tr.seq++
			tr.mu.Unlock()
			s.gov.IncDropped()
			continue
		}
		if fault.JitterMs > 0 {
			s.rngMu.Lock()
			d := s.rng.Intn(fault.JitterMs + 1)
			s.rngMu.Unlock()
			if d > 0 {
				time.Sleep(time.Duration(d) * time.Millisecond)
			}
		}
		tr.mu.Lock()
		seq := tr.seq
		tr.seq++
		ssrc := tr.ssrc
		pt := tr.pt
		if fault.CorruptSSRC {
			ssrc ^= 0x00FF00FF
		}
		if fault.CorruptPT {
			pt = 72 // RFC 3551 reserved colliding with SR
		}
		tr.pktCount++
		tr.octetCount += uint32(len(sl.Data))
		tr.mu.Unlock()

		pkt := &rtp.Packet{
			Version:        2,
			Marker:         sl.Marker,
			PayloadType:    pt,
			SequenceNumber: seq,
			Timestamp:      ts,
			SSRC:           ssrc,
			Payload:        sl.Data,
		}
		raw, err := pkt.Encode()
		if err != nil {
			continue
		}
		_ = s.sendRTPPacketToTrack(sess, tr, raw, sl.Data, true, seq, ts, sl.Marker)
		if fault.DupPct > 0 && s.randPct() < fault.DupPct {
			_ = s.sendRTPPacketToTrack(sess, tr, raw, sl.Data, true, seq, ts, sl.Marker)
		}
		if isKey && idx == 0 {
			sess.mu.Lock()
			sess.framesWindow++
			sess.mu.Unlock()
		}
	}
	if !isKey {
		sess.mu.Lock()
		sess.framesWindow++
		sess.mu.Unlock()
	}
}

func (s *Server) sendRTPPacketToTrack(sess *serverSession, tr *serverTrack, raw, payload []byte, isH264 bool, seq uint16, ts uint32, marker bool) error {
	var err error
	if tr.isTCP {
		frame, ferr := EncodeInterleaved(tr.rtpCh, raw)
		if ferr != nil {
			return ferr
		}
		err = sess.conn.writeBytes(frame)
	} else if tr.rtpConn != nil && tr.clientRTPAddr != nil {
		_, err = tr.rtpConn.WriteToUDP(raw, tr.clientRTPAddr)
	} else {
		return nil
	}
	if err != nil {
		return err
	}
	n := tr.txPackets.Add(1)
	tr.txBytes.Add(uint64(len(payload)))
	s.totalTxRTP.Add(1)
	s.gov.IncTx(len(raw))

	now := time.Now()
	sess.mu.Lock()
	sess.bytesWindow += uint64(len(raw))
	elapsed := now.Sub(sess.windowStart).Seconds()
	if elapsed >= 1.0 {
		sess.bitrateKbps = float64(sess.bytesWindow*8) / 1000.0 / elapsed
		sess.fps = float64(sess.framesWindow) / elapsed
		sess.bytesWindow = 0
		sess.framesWindow = 0
		sess.windowStart = now
	}
	sess.mu.Unlock()

	logIt := n == 1 || n%50 == 0
	if !logIt && isH264 && len(payload) > 0 {
		nt := payload[0] & 0x1F
		if nt == rtp.NALSPS || nt == rtp.NALPPS || nt == rtp.NALSTAPA || nt == rtp.NALIDR {
			logIt = true
		} else if nt == rtp.NALFUA && len(payload) >= 2 && payload[1]&0x80 != 0 {
			logIt = true
		}
	}
	if logIt && s.host != nil {
		var summ, fc string
		var fields []core.FieldDetail
		var isErr bool
		if tr.isTCP {
			summ, fc, fields, isErr = DescribeInterleaved(tr.rtpCh, raw, false, isH264)
		} else {
			pkt, perr := rtp.ParsePacket(raw)
			if perr == nil {
				fields = DescribeRTPPacket(pkt, isH264)
			}
			fc = "RTP"
			summ = fmt.Sprintf("RTP %s seq=%d ts=%d M=%t (%dB)", tr.trackID, seq, ts, marker, len(payload))
		}
		s.host.Log(core.FrameLog{
			Direction: core.DirTX, Peer: sess.remoteAddr, FC: fc,
			Summary: summ, RawHex: hexPreview(raw, 48), Fields: fields, IsError: isErr,
		})
	}
	return nil
}

func (s *Server) sendServerRTCP(sess *serverSession, tr *serverTrack, now time.Time) {
	tr.mu.Lock()
	ntp := rtp.TimeToNTP(now)
	tr.lastSRNTP = ntp
	tr.lastSRTime = now
	sr := &rtp.SenderReport{
		SSRC:        tr.ssrc,
		NTPTime:     ntp,
		RTPTime:     tr.rtpTS,
		PacketCount: tr.pktCount,
		OctetCount:  tr.octetCount,
	}
	sdes := &rtp.SourceDescription{
		Chunks: []rtp.SDESChunk{
			{
				Source: tr.ssrc,
				Items: []rtp.SDESItem{
					{Type: rtp.SDESCName, Text: "protosim@rtsp-server"},
					{Type: rtp.SDESTool, Text: "ProtoSim-RTSP/1.0"},
				},
			},
		},
	}
	tr.mu.Unlock()

	compound, err := rtp.MarshalCompound(sr, sdes)
	if err != nil {
		return
	}
	s.sendRTCPBytes(sess, tr, compound)
}

func (s *Server) sendServerBYE(sess *serverSession, tr *serverTrack) {
	tr.mu.Lock()
	if tr.pktCount == 0 {
		tr.mu.Unlock()
		return // RFC 3550 §6.3.7: do not send BYE if never sent RTP/RTCP
	}
	ssrc := tr.ssrc
	tr.mu.Unlock()
	rr := &rtp.ReceiverReport{SSRC: ssrc}
	bye := &rtp.Goodbye{Sources: []uint32{ssrc}, Reason: "TEARDOWN"}
	compound, err := rtp.MarshalCompound(rr, bye)
	if err == nil {
		s.sendRTCPBytes(sess, tr, compound)
	}
}

func (s *Server) sendRTCPBytes(sess *serverSession, tr *serverTrack, compound []byte) {
	var err error
	if tr.isTCP {
		frame, ferr := EncodeInterleaved(tr.rtcpCh, compound)
		if ferr != nil {
			return
		}
		err = sess.conn.writeBytes(frame)
	} else if tr.rtcpConn != nil && tr.clientRTCPAddr != nil {
		_, err = tr.rtcpConn.WriteToUDP(compound, tr.clientRTCPAddr)
	} else {
		return
	}
	if err != nil {
		return
	}
	s.totalRTCP.Add(1)
	summ, fields, isErr := DescribeRTCPCompound(compound)
	if tr.isTCP {
		summ, _, fields, isErr = DescribeInterleaved(tr.rtcpCh, compound, true, tr.media == "video")
	}
	sess.mu.Lock()
	sess.lastRTCP = summ
	sess.mu.Unlock()
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirTX, Peer: sess.remoteAddr, FC: "RTCP",
			Summary: summ, RawHex: hexPreview(compound, 64), Fields: fields, IsError: isErr,
		})
	}
}

func (s *Server) readTrackUDP(sess *serverSession, tr *serverTrack, conn *net.UDPConn, isRTCP bool) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		if isRTCP {
			s.handleIncomingRTCP(sess, tr, raw, remote.String(), false, 0)
		} else {
			s.handleIncomingRTP(sess, tr, raw, remote.String(), false, 0)
		}
	}
}

func (s *Server) allocUDPPortPair(host string, start, end int) (*net.UDPConn, *net.UDPConn, int, int, error) {
	bindHost := host
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	if start%2 != 0 {
		start++
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for p := start; p+1 <= end; p += 2 {
		if s.udpUsed[p] || s.udpUsed[p+1] {
			continue
		}
		c1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(bindHost), Port: p})
		if err != nil {
			continue
		}
		c2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(bindHost), Port: p + 1})
		if err != nil {
			_ = c1.Close()
			continue
		}
		s.udpUsed[p] = true
		s.udpUsed[p+1] = true
		return c1, c2, p, p + 1, nil
	}
	return nil, nil, 0, 0, errors.New(core.Tr("UDP 偶奇端口池已耗尽", "UDP even/odd port pool exhausted"))
}

func (s *Server) releaseTrackUDP(tr *serverTrack) {
	tr.closeUDP()
	if tr.serverRTPPort > 0 {
		s.mu.Lock()
		delete(s.udpUsed, tr.serverRTPPort)
		delete(s.udpUsed, tr.serverRTCPPort)
		s.mu.Unlock()
	}
}

func (s *Server) stopSessionMedia(sess *serverSession, sendBye bool) {
	sess.mu.Lock()
	ch := sess.playStopCh
	sess.playStopCh = nil
	sess.playing = false
	tracks := make([]*serverTrack, 0, len(sess.tracks))
	for _, tr := range sess.tracks {
		tracks = append(tracks, tr)
	}
	sess.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if sendBye {
		for _, tr := range tracks {
			s.sendServerBYE(sess, tr)
		}
	}
}

func (s *Server) destroySession(sess *serverSession) {
	s.stopSessionMedia(sess, true)
	s.mu.Lock()
	delete(s.sessions, sess.id)
	if st, ok := s.streams[sess.path]; ok {
		delete(st.subs, sess.id)
		if st.publisher == sess {
			st.publisher = nil
		}
		if st.publisher == nil && len(st.subs) == 0 && st.sdpRaw == "" {
			delete(s.streams, sess.path)
		}
	}
	s.mu.Unlock()

	sess.conn.mu.Lock()
	delete(sess.conn.sessions, sess.id)
	for ch, b := range sess.conn.interleaved {
		if b.sess == sess {
			delete(sess.conn.interleaved, ch)
		}
	}
	sess.conn.mu.Unlock()

	sess.mu.Lock()
	tracks := make([]*serverTrack, 0, len(sess.tracks))
	for _, tr := range sess.tracks {
		tracks = append(tracks, tr)
	}
	sess.tracks = make(map[string]*serverTrack)
	sess.mu.Unlock()
	for _, tr := range tracks {
		s.releaseTrackUDP(tr)
	}
}

func (s *Server) lookupSession(req Message) *serverSession {
	id, _, _ := ParseSessionHeader(req.Get("Session"))
	if id == "" {
		return nil
	}
	s.mu.RLock()
	sess := s.sessions[id]
	s.mu.RUnlock()
	return sess
}

func (s *Server) streamHasPublisher(path string) bool {
	s.mu.RLock()
	st := s.streams[path]
	has := st != nil && st.publisher != nil
	s.mu.RUnlock()
	return has
}

func (s *Server) resolveSDP(sc *serverConn, streamPath string) *rtp.SessionDescription {
	s.mu.RLock()
	st := s.streams[streamPath]
	cfg := s.cfg
	var pubSDP *rtp.SessionDescription
	if st != nil && st.sdp != nil {
		pubSDP = st.sdp
	}
	s.mu.RUnlock()
	if pubSDP != nil {
		return pubSDP
	}
	vg := NewSynthVideoGenerator(cfg.SynthWidth, cfg.SynthHeight, cfg.SynthFPS, cfg.SynthGOP)
	host := cfg.Host
	if host == "" || host == "0.0.0.0" {
		if local, _, err := net.SplitHostPort(sc.conn.LocalAddr().String()); err == nil {
			host = local
		}
	}
	return BuildSynthSDP(host, "ProtoSim RTSP "+streamPath, vg, cfg.PacketizationMode, cfg.AudioCodec)
}

func (s *Server) buildBaseURL(sc *serverConn, streamPath string) string {
	scheme := "rtsp"
	if sc.isTLS {
		scheme = "rtsps"
	}
	addr := sc.conn.LocalAddr().String()
	p := strings.TrimRight(streamPath, "/")
	if p == "" {
		return fmt.Sprintf("%s://%s/", scheme, addr)
	}
	return fmt.Sprintf("%s://%s%s/", scheme, addr, p)
}

func (s *Server) checkAuth(req Message, mode, realm string) bool {
	auth := req.Get("Authorization")
	if auth == "" {
		return false
	}
	s.mu.RLock()
	users := make(map[string]string, len(s.cfg.Users))
	for _, u := range s.cfg.Users {
		users[u.UserName] = u.Password
	}
	ttl := time.Duration(s.cfg.NonceTTLSec) * time.Second
	s.mu.RUnlock()

	if mode == AuthBasic {
		u, p, ok := ParseBasicHeader(auth)
		if !ok {
			return false
		}
		pw, exists := users[u]
		return exists && pw == p
	}

	scheme, params := ParseAuthParams(auth)
	if scheme != "digest" {
		return false
	}
	user := params["username"]
	pass, ok := users[user]
	if !ok {
		return false
	}
	nonce := params["nonce"]
	if nonce == "" {
		return false
	}
	if params["realm"] != "" && params["realm"] != realm {
		return false
	}
	s.mu.Lock()
	ne, exists := s.nonces[nonce]
	if !exists || time.Since(ne.created) > ttl {
		delete(s.nonces, nonce)
		s.mu.Unlock()
		return false
	}
	qop := params["qop"]
	nc := params["nc"]
	if qop != "" && nc != "" {
		if ne.usedNC[nc] {
			s.mu.Unlock()
			return false // replay rejected
		}
		ne.usedNC[nc] = true
	}
	s.mu.Unlock()

	uri := params["uri"]
	if uri == "" {
		uri = req.URI
	}
	expect := ComputeDigestResponse(user, realm, pass, req.Method, uri, nonce, nc, params["cnonce"], qop)
	return strings.EqualFold(expect, params["response"])
}

func (s *Server) randPct() int {
	s.rngMu.Lock()
	defer s.rngMu.Unlock()
	return s.rng.Intn(100)
}

func reasonPhrase(code int) string {
	switch code {
	case 200:
		return "OK"
	case 201:
		return "Created"
	case 250:
		return "Low on Storage Space"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Method Not Allowed"
	case 451:
		return "Parameter Not Understood"
	case 453:
		return "Not Enough Bandwidth"
	case 454:
		return "Session Not Found"
	case 455:
		return "Method Not Valid in This State"
	case 457:
		return "Invalid Range"
	case 458:
		return "Parameter Is Read-Only"
	case 459:
		return "Aggregate Operation Not Allowed"
	case 460:
		return "Only Aggregate Operation Allowed"
	case 461:
		return "Unsupported Transport"
	case 500:
		return "Internal Server Error"
	case 501:
		return "Not Implemented"
	case 503:
		return "Service Unavailable"
	case 505:
		return "RTSP Version Not Supported"
	default:
		return "Error"
	}
}

// SnapshotMap returns full server state for UI polling / events.
func (s *Server) SnapshotMap() map[string]any {
	gStats, conns := s.gov.Snapshot(false)
	now := time.Now()
	s.mu.RLock()
	sessions := make([]SessionView, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sess.mu.Lock()
		var txP, rxP, txB, rxB uint64
		var lossPct, jitterMs, rttMs float64
		var cumLost int32
		var trackNames []string
		for _, tid := range sess.trackOrder {
			if tr := sess.tracks[tid]; tr != nil {
				txP += tr.txPackets.Load()
				rxP += tr.rxPackets.Load()
				txB += tr.txBytes.Load()
				rxB += tr.rxBytes.Load()
				ps := tr.tracker.PeekStats()
				if ps.LossPct > lossPct {
					lossPct = ps.LossPct
				}
				if ps.JitterMs > jitterMs {
					jitterMs = ps.JitterMs
				}
				if ps.CumulativeLost > cumLost {
					cumLost = ps.CumulativeLost
				}
				tr.mu.Lock()
				if tr.rttMs > rttMs {
					rttMs = tr.rttMs
				}
				label := tid
				if tr.isTCP {
					label += fmt.Sprintf("(ch%d-%d)", tr.rtpCh, tr.rtcpCh)
				} else {
					label += fmt.Sprintf("(:%d-%d)", tr.serverRTPPort, tr.serverRTCPPort)
				}
				tr.mu.Unlock()
				trackNames = append(trackNames, label)
			}
		}
		rem := sess.timeoutSec - int(now.Sub(sess.lastActivity).Seconds())
		if rem < 0 {
			rem = 0
		}
		trLabel := "UDP"
		if sess.isTCP {
			trLabel = "TCP-Interleaved"
		}
		sessions = append(sessions, SessionView{
			ID:           sess.id,
			RemoteAddr:   sess.remoteAddr,
			State:        sess.state,
			Mode:         sess.mode,
			Transport:    trLabel,
			Path:         sess.path,
			Tracks:       strings.Join(trackNames, ", "),
			TLS:          sess.isTLS,
			TimeoutSec:   sess.timeoutSec,
			RemainingSec: rem,
			LastActivity: sess.lastActivity.Format("15:04:05"),
			TxPackets:    txP,
			RxPackets:    rxP,
			TxBytes:      txB,
			RxBytes:      rxB,
			BitrateKbps:  sess.bitrateKbps,
			FPS:          sess.fps,
			LossPct:      lossPct,
			CumLost:      cumLost,
			JitterMs:     jitterMs,
			RTTMs:        rttMs,
			LastCName:    sess.lastCName,
			LastRTCPSumm: sess.lastRTCP,
		})
		sess.mu.Unlock()
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })

	streams := make([]StreamView, 0, len(s.streams)+1)
	seenLive := false
	for _, st := range s.streams {
		if st.path == "/live" {
			seenLive = true
		}
		src := "synth"
		pubAddr := "builtin"
		if st.publisher != nil {
			src = "publisher"
			pubAddr = st.publisher.remoteAddr
		}
		var tracks []string
		if st.sdp != nil {
			for _, md := range st.sdp.Media {
				tracks = append(tracks, rtp.FormatMediaSummary(md))
			}
		} else {
			tracks = append(tracks, "H264/90000", s.cfg.AudioCodec+"/8000")
		}
		streams = append(streams, StreamView{
			Path:        st.path,
			Source:      src,
			Publisher:   pubAddr,
			Subscribers: len(st.subs),
			Tracks:      strings.Join(tracks, ", "),
			UpdatedAt:   st.updatedAt.Format("15:04:05"),
		})
	}
	if !seenLive {
		streams = append([]StreamView{{
			Path:        "/live",
			Source:      "synth",
			Publisher:   "builtin",
			Subscribers: 0,
			Tracks:      fmt.Sprintf("H264/90000, %s/8000", s.cfg.AudioCodec),
			UpdatedAt:   now.Format("15:04:05"),
		}}, streams...)
	}
	sort.Slice(streams, func(i, j int) bool { return streams[i].Path < streams[j].Path })

	cfg := s.cfg
	cfg.Users = append([]AuthUser(nil), s.cfg.Users...)
	cfg.Governance = s.gov.GetConfig()
	listenAddr, tlsAddr, certPath := s.listenAddr, s.tlsAddr, s.certPath
	s.mu.RUnlock()

	return map[string]any{
		"config":     cfg,
		"listenAddr": listenAddr,
		"tlsAddr":    tlsAddr,
		"certPath":   certPath,
		"conns":      conns,
		"sessions":   sessions,
		"streams":    streams,
		"stats": map[string]any{
			"startedAt":     gStats.StartedAt,
			"uptimeSec":     gStats.UptimeSec,
			"activeConns":   gStats.ActiveConns,
			"totalRx":       gStats.TotalRx,
			"totalTx":       gStats.TotalTx,
			"rxBytes":       gStats.RxBytes,
			"txBytes":       gStats.TxBytes,
			"totalErrors":   gStats.TotalErrors,
			"droppedFrames": gStats.DroppedFrames,
			"rejectedConns": gStats.RejectedConns,
			"faultHits":     gStats.FaultHits,
			"lastSummary":   gStats.LastSummary,
			"sessions":      len(sessions),
			"streams":       len(streams),
			"txRtp":         s.totalTxRTP.Load(),
			"rxRtp":         s.totalRxRTP.Load(),
			"rtcpPackets":   s.totalRTCP.Load(),
			"authChals":     s.authChals.Load(),
			"relayedRtp":    s.relayCount.Load(),
		},
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("rtsp:data", s.SnapshotMap())
	}
}
