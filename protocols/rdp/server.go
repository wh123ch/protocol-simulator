package rdp

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const maxInputFeed = 100

type serverSession struct {
	id          string
	rawConn     net.Conn
	conn        net.Conn // initially rawConn, upgraded to *tls.Conn after Stage 2
	peer        string
	connectedAt time.Time

	writeMu sync.Mutex
	closeCh chan struct{}
	once    sync.Once

	mu               sync.RWMutex
	stage            string
	selectedProtocol uint32
	clientName       string
	userName         string
	width            int
	height           int
	bpp              int
	userID           uint16
	shareID          uint32
	fastPathOut      bool
	fastPathIn       bool
	suppressOutput   bool
	channels         []ChannelDef
	joinedChannels   []uint16
	lastSentSeq      uint64
	needFull         bool
	active           bool

	framesSent  atomic.Uint64
	tilesSent   atomic.Uint64
	keyEvents   atomic.Uint64
	mouseEvents atomic.Uint64

	wakeCh chan struct{}
}

func (ss *serverSession) close() {
	ss.once.Do(func() {
		close(ss.closeCh)
		if ss.conn != nil {
			_ = ss.conn.Close()
		}
		if ss.rawConn != nil && ss.rawConn != ss.conn {
			_ = ss.rawConn.Close()
		}
	})
}

func (ss *serverSession) wake(forceFull bool) {
	if forceFull {
		ss.mu.Lock()
		ss.needFull = true
		ss.mu.Unlock()
	}
	select {
	case ss.wakeCh <- struct{}{}:
	default:
	}
}

func (ss *serverSession) setStage(stage string) {
	ss.mu.Lock()
	ss.stage = stage
	ss.mu.Unlock()
}

func (ss *serverSession) writeFrame(frame []byte) error {
	ss.writeMu.Lock()
	defer ss.writeMu.Unlock()
	_ = ss.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := ss.conn.Write(frame)
	_ = ss.conn.SetWriteDeadline(time.Time{})
	return err
}

// Server implements an MS-RDPBCGR server simulator (TLS PROTOCOL_SSL + Uncompressed 32bpp Bitmap).
type Server struct {
	host core.Host
	gov  *core.ServerGov
	fb   *SimFramebuffer

	mu       sync.RWMutex
	cfg      ServerConfig
	certDir  string
	tlsCert  tls.Certificate
	certInfo CertInfo
	running  bool
	ln       net.Listener
	rawConns map[net.Conn]struct{}
	sessions map[string]*serverSession
	stopCh   chan struct{}
	wg       sync.WaitGroup
	seq      atomic.Uint64
	lastEmit atomic.Int64

	inputMu   sync.Mutex
	inputFeed []InputEventRecord

	totalConns    atomic.Uint64
	activeOKCount atomic.Uint64
	negFailCount  atomic.Uint64
	authFailCount atomic.Uint64
	framesSent    atomic.Uint64
	tilesSent     atomic.Uint64
	keyEvents     atomic.Uint64
	mouseEvents   atomic.Uint64
	rngMu         sync.Mutex
	rng           *rand.Rand
}

// NewServer constructs a stopped RDP server simulator.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	var certDir string
	if host != nil {
		certDir = CertDir(host.ConfigDir())
	}
	s := &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		fb:       NewSimFramebuffer(cfg.Width, cfg.Height, cfg.Scenario, cfg.DesktopTitle),
		cfg:      cfg,
		certDir:  certDir,
		rawConns: make(map[net.Conn]struct{}),
		sessions: make(map[string]*serverSession),
		rng:      rand.New(rand.NewSource(time.Now().UnixNano())),
	}
	return s
}

func (s *Server) ensureCertLocked() error {
	if s.tlsCert.Leaf != nil && s.certInfo.Valid {
		return nil
	}
	cert, info, err := EnsureServerCert(s.certDir)
	s.certInfo = info
	if err != nil {
		return err
	}
	s.tlsCert = cert
	return nil
}

// GetConfig returns a defensive copy of the server configuration.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.StaticChannels = append([]string(nil), s.cfg.StaticChannels...)
	cp.Governance = s.gov.GetConfig()
	return cp
}

// ApplyConfig updates server config live (host/port/transport locked while running).
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.Transport = "tcp"
	}
	s.cfg = cfg
	s.mu.Unlock()

	s.fb.SetScenario(cfg.Scenario)
	s.fb.SetTitle(cfg.DesktopTitle)
	resized := s.fb.Resize(cfg.Width, cfg.Height)
	s.wakeAll(resized)
	s.emitData(true)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	g = core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(g)
	s.mu.Lock()
	s.cfg.Governance = g
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) RegenerateCert() (CertInfo, error) {
	cert, info, err := RegenerateServerCert(s.certDir)
	s.mu.Lock()
	s.certInfo = info
	if err == nil {
		s.tlsCert = cert
	}
	s.mu.Unlock()
	if err == nil {
		s.logSys("TLS_CERT", core.Tr("已重新生成 RDP 自签 ECDSA P-256 证书: ", "Regenerated RDP self-signed ECDSA P-256 cert: ")+info.FingerprintSHA256, false)
	}
	s.emitData(true)
	return info, err
}

func (s *Server) ImportCert(certPEM, keyPEM string) (CertInfo, error) {
	cert, info, err := ImportServerCertPEM(s.certDir, certPEM, keyPEM)
	s.mu.Lock()
	s.certInfo = info
	if err == nil {
		s.tlsCert = cert
	}
	s.mu.Unlock()
	if err == nil {
		s.logSys("TLS_CERT", core.Tr("已导入自定义 PEM 证书: ", "Imported custom PEM cert: ")+info.FingerprintSHA256, false)
	}
	s.emitData(true)
	return info, err
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("RDP 服务端已在运行", "RDP server is already running"))
	}
	if err := s.ensureCertLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("监听 %s 失败: %w", "Failed to listen on %s: %w"), addr, err)
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()
	s.fb.SetScenario(cfg.Scenario)
	s.fb.SetTitle(cfg.DesktopTitle)
	s.fb.Resize(cfg.Width, cfg.Height)
	s.ln = ln
	s.running = true
	stopCh := make(chan struct{})
	s.stopCh = stopCh
	s.rawConns = make(map[net.Conn]struct{})
	s.sessions = make(map[string]*serverSession)
	s.wg.Add(2)
	go s.acceptLoop(ln, stopCh)
	go s.renderLoop(stopCh)
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("RDP 服务端已启动，监听 %s (TLS PROTOCOL_SSL, %dx%d@32bpp)", "RDP server started on %s (TLS PROTOCOL_SSL, %dx%d@32bpp)"),
		ln.Addr().String(), cfg.Width, cfg.Height), false)
	s.emitData(true)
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
	s.ln = nil
	stopCh := s.stopCh
	s.stopCh = nil

	conns := make([]net.Conn, 0, len(s.rawConns))
	for c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[net.Conn]struct{})

	sess := make([]*serverSession, 0, len(s.sessions))
	for _, ss := range s.sessions {
		sess = append(sess, ss)
	}
	s.sessions = make(map[string]*serverSession)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, ss := range sess {
		ss.close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("RDP 服务端已停止", "RDP server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.totalConns.Store(0)
	s.activeOKCount.Store(0)
	s.negFailCount.Store(0)
	s.authFailCount.Store(0)
	s.framesSent.Store(0)
	s.tilesSent.Store(0)
	s.keyEvents.Store(0)
	s.mouseEvents.Store(0)
	s.inputMu.Lock()
	s.inputFeed = nil
	s.inputMu.Unlock()
	s.emitData(true)
}

func (s *Server) SetScene(scene string) {
	s.mu.Lock()
	s.cfg.Scenario = normScenario(scene)
	s.mu.Unlock()
	s.fb.SetScenario(scene)
	s.wakeAll(true)
	s.emitData(true)
}

func (s *Server) SetResolution(w, h int) {
	if w < 200 || w > MaxFBWidth || h < 200 || h > MaxFBHeight {
		return
	}
	s.mu.Lock()
	s.cfg.Width = w
	s.cfg.Height = h
	s.mu.Unlock()
	s.fb.Resize(w, h)
	s.wakeAll(true)
	s.emitData(true)
}

func (s *Server) ForceFullUpdate() {
	s.fb.Tick()
	s.wakeAll(true)
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	s.mu.RLock()
	ss := s.sessions[id]
	s.mu.RUnlock()
	if ss != nil {
		ss.mu.RLock()
		active, sid, uid := ss.active, ss.shareID, ss.userID
		ss.mu.RUnlock()
		if active {
			s.sendSetErrorInfo(ss, sid, uid, ErrInfoRPCInitiatedDisconnect)
			_ = ss.writeFrame(EncodeDisconnectProviderUltimatum(MCSReasonUserRequested))
		}
		ss.close()
		return nil
	}
	return s.gov.DisconnectConn(id)
}

func (s *Server) DisconnectAll() {
	s.mu.RLock()
	list := make([]string, 0, len(s.sessions))
	for id := range s.sessions {
		list = append(list, id)
	}
	s.mu.RUnlock()
	for _, id := range list {
		_ = s.DisconnectConn(id)
	}
}

func (s *Server) GetFrameSnapshot(lastSeq uint64) FrameSnapshot {
	return s.fb.GetPNGSnapshot(lastSeq)
}

func (s *Server) wakeAll(forceFull bool) {
	s.mu.RLock()
	for _, ss := range s.sessions {
		ss.wake(forceFull)
	}
	s.mu.RUnlock()
}

func (s *Server) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if !running {
				return
			}
			continue
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.rawConns[c] = struct{}{}
		s.mu.Unlock()

		peer := c.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			s.logSysPeer(peer, "REJECT", reason, true)
			s.untrackRawConn(c)
			_ = c.Close()
			continue
		}
		s.totalConns.Add(1)
		s.wg.Add(1)
		go s.handleConn(c, stopCh)
	}
}

func (s *Server) untrackRawConn(c net.Conn) {
	s.mu.Lock()
	delete(s.rawConns, c)
	s.mu.Unlock()
}

func (s *Server) renderLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		cfg := s.GetConfig()
		interval := time.Second / time.Duration(max(1, cfg.TargetFPS))
		timer := time.NewTimer(interval)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
		s.mu.RLock()
		nSess := len(s.sessions)
		s.mu.RUnlock()
		s.fb.UpdateStats(nSess, s.framesSent.Load(), s.tilesSent.Load())
		s.fb.Tick()
		if nSess > 0 {
			s.wakeAll(false)
		}
	}
}

func (s *Server) handleConn(raw net.Conn, stopCh chan struct{}) {
	defer s.wg.Done()
	peer := raw.RemoteAddr().String()
	sid := fmt.Sprintf("rdp-%d", s.seq.Add(1))

	ss := &serverSession{
		id:          sid,
		rawConn:     raw,
		conn:        raw,
		peer:        peer,
		connectedAt: time.Now(),
		stage:       "Stage 1 (X.224)",
		bpp:         32,
		closeCh:     make(chan struct{}),
		wakeCh:      make(chan struct{}, 1),
	}
	s.mu.Lock()
	s.sessions[sid] = ss
	s.mu.Unlock()
	s.gov.RegisterConn(sid, peer, ss.stage, ss.close)
	s.logSysPeer(peer, "CONNECT", core.Tr("客户端 TCP 已接入，等待 Stage 1 X.224 CR", "Client TCP connected; awaiting Stage 1 X.224 CR"), false)
	s.emitData(true)

	defer func() {
		ss.close()
		s.untrackRawConn(raw)
		s.mu.Lock()
		delete(s.sessions, sid)
		s.mu.Unlock()
		s.gov.UnregisterConn(sid)
		s.logSysPeer(peer, "DISCONNECT", core.Tr("客户端连接已断开", "Client connection closed"), false)
		s.emitData(true)
	}()

	cfg := s.GetConfig()

	// === Stage 1: TPKT + X.224 CR / CC + RDP_NEG_* ===
	_ = ss.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	kind, frame, err := ReadFrame(ss.conn)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			s.logSysPeer(peer, "ERROR", core.Tr("读取 Stage 1 X.224 CR 失败: ", "Failed reading Stage 1 X.224 CR: ")+err.Error(), true)
		}
		return
	}
	if kind != FrameTPKT {
		s.logSysPeer(peer, "ERROR", core.Tr("Stage 1 收到非 TPKT 帧", "Stage 1 received non-TPKT frame"), true)
		return
	}
	cr, err := ParseX224CR(frame)
	s.recordRX(sid, peer, "X224_CR", core.Tr("Stage 1 连接请求 (X.224 CR)", "Stage 1 Connection Request (X.224 CR)"), frame, FieldsTPKTX224CR(frame, cr), err != nil)
	if err != nil {
		s.gov.IncError()
		return
	}

	// Check fault injection or NLA-only rejection
	var failCode uint32
	var failNote string
	switch {
	case cfg.FaultNegFailureCode > 0:
		failCode = cfg.FaultNegFailureCode
		failNote = NegFailureCodeString(failCode)
	case cfg.RequireNLA:
		failCode = NegFailHybridRequired
		failNote = NegFailureCodeString(failCode)
	case !cr.HasNegReq || cr.RequestedProtocols&ProtocolSSL == 0:
		if cr.RequestedProtocols&(ProtocolHybrid|ProtocolHybridEx) != 0 {
			failCode = NegFailSSLWithUserAuthReq
			failNote = core.Tr("客户端仅请求 NLA/CredSSP，未允许 PROTOCOL_SSL；请关闭 NLA 或使用 /sec:tls",
				"Client requested NLA/CredSSP only without PROTOCOL_SSL; disable NLA or use /sec:tls")
		} else {
			failCode = NegFailSSLRequired
			failNote = core.Tr("本模拟器仅支持 TLS (PROTOCOL_SSL=0x01)，已拒绝 Standard RDP Security",
				"Simulator supports TLS (PROTOCOL_SSL=0x01) only; Standard RDP Security rejected")
		}
	}
	if failCode != 0 {
		s.negFailCount.Add(1)
		ccFrame := BuildX224CCFailure(cr.SrcRef, 0x1234, failCode)
		cc, _ := ParseX224CC(ccFrame)
		_ = ss.writeFrame(ccFrame)
		s.recordTX(sid, peer, "X224_FAIL", "RDP_NEG_FAILURE: "+failNote, ccFrame, FieldsTPKTX224CC(ccFrame, cc), true)
		return
	}

	ss.selectedProtocol = ProtocolSSL
	ccFrame := BuildX224CC(cr.SrcRef, 0x1234, NegRspExtendedClientData, ProtocolSSL)
	cc, _ := ParseX224CC(ccFrame)
	if err := ss.writeFrame(ccFrame); err != nil {
		return
	}
	s.recordTX(sid, peer, "X224_CC", core.Tr("Stage 1 协商选定 PROTOCOL_SSL (TLS)", "Stage 1 selected PROTOCOL_SSL (TLS)"), ccFrame, FieldsTPKTX224CC(ccFrame, cc), false)

	// === Stage 2: TLS 1.2+ Upgrade ===
	ss.setStage("Stage 2 (TLS)")
	s.gov.SetConnIdentity(sid, "TLS")
	s.mu.RLock()
	cert := s.tlsCert
	s.mu.RUnlock()
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	tlsConn := tls.Server(raw, tlsCfg)
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		s.logSysPeer(peer, "ERROR", core.Tr("Stage 2 TLS 握手失败: ", "Stage 2 TLS handshake failed: ")+err.Error(), true)
		return
	}
	_ = raw.SetDeadline(time.Time{})
	ss.conn = tlsConn
	cs := tlsConn.ConnectionState()
	s.logSysPeer(peer, "TLS_OK", fmt.Sprintf(core.Tr("Stage 2 TLS 握手成功 (ver=0x%04X)", "Stage 2 TLS handshake complete (ver=0x%04X)"), cs.Version), false)

	// === Stage 3: MCS Connect-Initial / Response + GCC ===
	ss.setStage("Stage 3 (MCS/GCC)")
	s.gov.SetConnIdentity(sid, "MCS/GCC")
	_ = ss.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	kind, frame, err = ReadFrame(ss.conn)
	if err != nil || kind != FrameTPKT {
		s.logSysPeer(peer, "ERROR", core.Tr("Stage 3 读取 MCS Connect-Initial 失败", "Stage 3 failed reading MCS Connect-Initial"), true)
		return
	}
	ci, err := ParseMCSConnectInitial(frame)
	s.recordRX(sid, peer, "MCS_CI", core.Tr("Stage 3 MCS Connect-Initial + GCC Req", "Stage 3 MCS Connect-Initial + GCC Req"), frame, FieldsMCSConnectInitial(frame, ci), err != nil)
	if err != nil {
		s.gov.IncError()
		return
	}

	// Validate CS_CORE.serverSelectedProtocol (offset 212) unless bypassed by fault toggle
	if ci.GCC.HasServerSelectedProto && ci.GCC.ServerSelectedProtocol != ss.selectedProtocol && !cfg.FaultBadServerSelectedProto {
		errMsg := fmt.Sprintf(core.Tr("CS_CORE.serverSelectedProtocol 不匹配: 期望 0x%X 实收 0x%X", "CS_CORE.serverSelectedProtocol mismatch: expected 0x%X got 0x%X"),
			ss.selectedProtocol, ci.GCC.ServerSelectedProtocol)
		s.logSysPeer(peer, "ERROR", errMsg, true)
		s.gov.IncError()
		return
	}

	fbW, fbH := s.fb.Size()
	ss.mu.Lock()
	ss.clientName = ci.GCC.ClientName
	ss.width = fbW
	ss.height = fbH
	ss.mu.Unlock()

	// Allocate static virtual channels starting at 1004
	var chanIDs []uint16
	var allocated []ChannelDef
	nextCh := MCSBaseStaticChanID
	for _, reqCh := range ci.GCC.Channels {
		allocated = append(allocated, ChannelDef{Name: reqCh.Name, Options: reqCh.Options, ChannelID: nextCh})
		chanIDs = append(chanIDs, nextCh)
		nextCh++
	}
	if nextCh == MCSBaseStaticChanID {
		// keep empty or match client
	}
	ss.mu.Lock()
	ss.channels = allocated
	ss.mu.Unlock()

	gccSrv := GCCServerData{
		Version:                  RDPVersion5Plus,
		ClientRequestedProtocols: cr.RequestedProtocols,
		EarlyCapabilityFlags:     0,
		MCSChannelID:             MCSGlobalChannelID,
		ChannelIDs:               chanIDs,
		Channels:                 allocated,
	}
	gccRspBytes := EncodeGCCConferenceCreateResponse(gccSrv, cfg.FaultOmitSCNetPadding)
	crFrame := EncodeMCSConnectResponse(gccRspBytes)
	parsedCR, _ := ParseMCSConnectResponse(crFrame)
	if parsedCR != nil && parsedCR.GCC != nil {
		parsedCR.GCC.Channels = allocated
	}
	if err := ss.writeFrame(crFrame); err != nil {
		return
	}
	s.recordTX(sid, peer, "MCS_CR", core.Tr("Stage 3 MCS Connect-Response + GCC Rsp", "Stage 3 MCS Connect-Response + GCC Rsp"), crFrame, FieldsMCSConnectResponse(crFrame, parsedCR), false)

	// === Stage 4: ErectDomain, AttachUser, ChannelJoin ===
	ss.setStage("Stage 4 (Channels)")
	s.gov.SetConnIdentity(sid, "Channels")
	assignedUserID := nextCh
	ss.mu.Lock()
	ss.userID = assignedUserID
	ss.shareID = 0x10000 + uint32(assignedUserID)
	ss.mu.Unlock()

	var stage5FirstFrame []byte
	for {
		_ = ss.conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		kind, frame, err = ReadFrame(ss.conn)
		if err != nil || kind != FrameTPKT {
			return
		}
		mp, err := ParseMCSDomainPDU(frame)
		if err != nil {
			s.recordRX(sid, peer, "MCS_ERR", err.Error(), frame, FieldsGenericRaw("MCS", frame), true)
			return
		}
		if mp.Type == MCSPDU_SendDataRequest {
			// Client moved to Stage 5 (Client Info PDU)
			stage5FirstFrame = frame
			break
		}
		s.recordRX(sid, peer, mcsPDUTypeName(mp.Type), "Stage 4 "+mcsPDUTypeName(mp.Type), frame, FieldsMCSDomainPDU(frame, mp), false)
		switch mp.Type {
		case MCSPDU_ErectDomainRequest:
			// no response
		case MCSPDU_AttachUserRequest:
			auFrame := EncodeAttachUserConfirm(0, assignedUserID)
			auParsed, _ := ParseMCSDomainPDU(auFrame)
			if err := ss.writeFrame(auFrame); err != nil {
				return
			}
			s.recordTX(sid, peer, "AttachUserConfirm", fmt.Sprintf("Stage 4 AttachUserConfirm userId=%d", assignedUserID), auFrame, FieldsMCSDomainPDU(auFrame, auParsed), false)
		case MCSPDU_ChannelJoinRequest:
			ss.mu.Lock()
			ss.joinedChannels = append(ss.joinedChannels, mp.ChannelID)
			ss.mu.Unlock()
			cjFrame := EncodeChannelJoinConfirm(0, assignedUserID, mp.ChannelID, mp.ChannelID)
			cjParsed, _ := ParseMCSDomainPDU(cjFrame)
			if err := ss.writeFrame(cjFrame); err != nil {
				return
			}
			s.recordTX(sid, peer, "ChannelJoinConfirm", fmt.Sprintf("Stage 4 ChannelJoinConfirm ch=%d", mp.ChannelID), cjFrame, FieldsMCSDomainPDU(cjFrame, cjParsed), false)
		case MCSPDU_DisconnectProviderUltimatum:
			return
		}
	}

	// === Stage 5: Client Info PDU + Licensing Error Message ===
	ss.setStage("Stage 5 (Info/License)")
	s.gov.SetConnIdentity(sid, "Info/License")
	if stage5FirstFrame == nil {
		var err error
		kind, stage5FirstFrame, err = ReadFrame(ss.conn)
		if err != nil || kind != FrameTPKT {
			return
		}
	}
	mpInfo, err := ParseMCSDomainPDU(stage5FirstFrame)
	if err != nil || mpInfo.Type != MCSPDU_SendDataRequest {
		s.recordRX(sid, peer, "INFO_ERR", core.Tr("期望 Client Info SendDataRequest", "Expected Client Info SendDataRequest"), stage5FirstFrame, FieldsGenericRaw("Stage 5", stage5FirstFrame), true)
		return
	}
	info, err := ParseClientInfoPDU(mpInfo.UserData, true)
	// CRITICAL: redact raw hex bytes of Client Info PDU so plaintext password NEVER hits logs!
	redactedHex := hexPreview(stage5FirstFrame, 16) + " [CLIENT_INFO_REDACTED]"
	s.recordRXRaw(sid, peer, "CLIENT_INFO", core.Tr("Stage 5 Client Info PDU (密码已脱敏)", "Stage 5 Client Info PDU (password redacted)"), redactedHex, FieldsClientInfoPDU(stage5FirstFrame, mpInfo, info), err != nil)
	if err != nil {
		s.gov.IncError()
		return
	}
	ss.mu.Lock()
	ss.userName = info.UserName
	ss.mu.Unlock()

	if cfg.RequireAuth && (info.UserName != cfg.Username || info.Password != cfg.Password) {
		s.authFailCount.Add(1)
		s.logSysPeer(peer, "AUTH_FAIL", fmt.Sprintf(core.Tr("账号或密码校验失败: user=%s", "Credential verification failed: user=%s"), info.UserName), true)
		s.sendSetErrorInfo(ss, ss.shareID, assignedUserID, ErrInfoServerDeniedConnection)
		_ = ss.writeFrame(EncodeDisconnectProviderUltimatum(MCSReasonUserRequested))
		return
	}

	licCode := LicenseErrValidClient
	if cfg.FaultBadLicenseCode != 0 {
		licCode = cfg.FaultBadLicenseCode
	}
	licUserData := BuildLicenseErrorPDU(licCode, LicenseStateNoTransition, !cfg.FaultSkipSecHeader)
	licFrame := EncodeSendDataIndication(assignedUserID, MCSGlobalChannelID, licUserData)
	licParsed, _ := ParseLicenseErrorPDU(licUserData)
	licMCS, _ := ParseMCSDomainPDU(licFrame)
	if err := ss.writeFrame(licFrame); err != nil {
		return
	}
	s.recordTX(sid, peer, "LICENSE_OK", core.Tr("Stage 5 License Error (STATUS_VALID_CLIENT 免授权放行)", "Stage 5 License Error (STATUS_VALID_CLIENT)"), licFrame, FieldsLicenseErrorPDU(licFrame, licMCS, licParsed), licCode != LicenseErrValidClient)

	// === Stage 6: Capabilities Exchange (NO TS_SECURITY_HEADER!) ===
	ss.setStage("Stage 6 (Capabilities)")
	s.gov.SetConnIdentity(sid, "Capabilities")
	srvFPOut := cfg.FastPathOutput && !cfg.FaultDisableFastPath
	srvCaps := BuildServerCapabilities(CapsConfig{
		Width:          uint16(fbW),
		Height:         uint16(fbH),
		BPP:            32,
		FastPathOutput: srvFPOut,
		FastPathInput:  true,
		NodeID:         MCSOriginatorID,
	})
	daUserData := EncodeDemandActivePDU(ss.shareID, assignedUserID, "RDP", srvCaps)
	daFrame := EncodeSendDataIndication(assignedUserID, MCSGlobalChannelID, daUserData)
	daSC, _ := ParseShareControl(daUserData)
	daParsed, _ := ParseDemandActivePDU(daSC.Payload)
	if err := ss.writeFrame(daFrame); err != nil {
		return
	}
	s.recordTX(sid, peer, "DEMAND_ACTIVE", fmt.Sprintf(core.Tr("Stage 6 Demand Active (%d 项能力集)", "Stage 6 Demand Active (%d caps)"), len(srvCaps)), daFrame, FieldsDemandActivePDU(daFrame, daSC, daParsed), false)

	// Wait for Confirm Active PDU
	var caParsed *ConfirmActivePDU
	for {
		_ = ss.conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		kind, frame, err = ReadFrame(ss.conn)
		if err != nil || kind != FrameTPKT {
			return
		}
		mp, err := ParseMCSDomainPDU(frame)
		if err != nil || mp.Type == MCSPDU_DisconnectProviderUltimatum {
			return
		}
		if mp.Type != MCSPDU_SendDataRequest {
			continue
		}
		sc, err := ParseShareControl(mp.UserData)
		if err != nil {
			continue
		}
		if sc.IsFlowControl {
			continue
		}
		if sc.PDUType == PDUTypeConfirmActive {
			caParsed, err = ParseConfirmActivePDU(sc.Payload)
			s.recordRX(sid, peer, "CONFIRM_ACTIVE", fmt.Sprintf(core.Tr("Stage 6 Confirm Active (%d 项能力集)", "Stage 6 Confirm Active (%d caps)"), safeCapLen(caParsed)), frame, FieldsConfirmActivePDU(frame, sc, caParsed), err != nil)
			if err != nil {
				return
			}
			break
		}
	}
	cliFPOut := HasFastPathOutput(caParsed.Caps)
	ss.mu.Lock()
	ss.fastPathOut = srvFPOut && cliFPOut
	ss.fastPathIn = HasFastPathInput(caParsed.Caps)
	ss.mu.Unlock()

	// === Stage 7: Connection Finalization ===
	ss.setStage("Stage 7 (Finalization)")
	s.gov.SetConnIdentity(sid, "Finalization")
	gotFontList := false
	for !gotFontList {
		_ = ss.conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		kind, frame, err = ReadFrame(ss.conn)
		if err != nil {
			return
		}
		if kind != FrameTPKT {
			continue
		}
		mp, err := ParseMCSDomainPDU(frame)
		if err != nil || mp.Type == MCSPDU_DisconnectProviderUltimatum {
			return
		}
		if mp.Type != MCSPDU_SendDataRequest {
			continue
		}
		sc, err := ParseShareControl(mp.UserData)
		if err != nil || sc.IsFlowControl || sc.PDUType != PDUTypeData {
			continue
		}
		sd, err := ParseShareDataHeader(sc.Payload)
		if err != nil {
			continue
		}
		s.recordRX(sid, peer, shareDataTypeName(sd.PDUType2), "Stage 7 "+shareDataTypeName(sd.PDUType2), frame, FieldsShareDataPDU(frame, sc, sd), false)
		if sd.PDUType2 == PDUType2FontList {
			gotFontList = true
		}
	}

	// Send Synchronize, Control Cooperate, Control Grant, Font Map
	finalSteps := []struct {
		pduType2 byte
		payload  []byte
		label    string
	}{
		{PDUType2Synchronize, EncodeSynchronizePayload(assignedUserID), "Stage 7 Synchronize"},
		{PDUType2Control, EncodeControlPayload(CtrlCooperate, 0, 0), "Stage 7 Control Cooperate"},
		{PDUType2Control, EncodeControlPayload(CtrlGrantControl, assignedUserID, uint32(MCSOriginatorID)), "Stage 7 Control Granted"},
		{PDUType2FontMap, EncodeFontMapPayload(), "Stage 7 Font Map"},
	}
	for _, st := range finalSteps {
		ud := EncodeShareDataPDU(ss.shareID, assignedUserID, st.pduType2, st.payload)
		fr := EncodeSendDataIndication(assignedUserID, MCSGlobalChannelID, ud)
		sc, _ := ParseShareControl(ud)
		sd, _ := ParseShareDataHeader(sc.Payload)
		if err := ss.writeFrame(fr); err != nil {
			return
		}
		s.recordTX(sid, peer, shareDataTypeName(st.pduType2), st.label, fr, FieldsShareDataPDU(fr, sc, sd), false)
	}

	// === Stage 8: Active Session ===
	_ = ss.conn.SetReadDeadline(time.Time{})
	ss.mu.Lock()
	ss.stage = "Stage 8 (ACTIVE)"
	ss.active = true
	ss.needFull = true
	ss.mu.Unlock()
	s.activeOKCount.Add(1)
	s.gov.SetConnIdentity(sid, fmt.Sprintf("ACTIVE · %s", safeUser(ss.userName, ss.clientName)))
	s.logSysPeer(peer, "ACTIVE", fmt.Sprintf(core.Tr("会话已进入 ACTIVE 态 (fastPathOut=%v, user=%s)", "Session ACTIVE (fastPathOut=%v, user=%s)"), ss.fastPathOut, ss.userName), false)
	s.emitData(true)

	if cfg.FaultIdleTimeoutDisconnect {
		s.sendSetErrorInfo(ss, ss.shareID, assignedUserID, ErrInfoIdleTimeout)
		_ = ss.writeFrame(EncodeDisconnectProviderUltimatum(MCSReasonUserRequested))
		return
	}

	// Optional malformed TPKT length fault test
	if cfg.FaultCorruptTPKTLen {
		bad := []byte{0x03, 0x00, 0x00, 0x02, 0x00}
		_ = ss.writeFrame(bad)
		s.recordTX(sid, peer, "FAULT_TPKT", core.Tr("异常注入：畸形 TPKT 长度", "Fault injected: malformed TPKT length"), bad, FieldsGenericRaw("Malformed TPKT", bad), true)
	}

	// Push loop goroutine
	var pushWG sync.WaitGroup
	pushWG.Add(1)
	go func() {
		defer pushWG.Done()
		s.sessionPushLoop(ss, stopCh)
	}()
	defer func() {
		ss.close()
		pushWG.Wait()
	}()

	// Read loop (Slow-Path & Fast-Path input / control)
	for {
		idleSec := s.GetConfig().IdleTimeoutSec
		if idleSec > 0 {
			_ = ss.conn.SetReadDeadline(time.Now().Add(time.Duration(idleSec) * time.Second))
		} else {
			_ = ss.conn.SetReadDeadline(time.Time{})
		}
		kind, frame, err := ReadFrame(ss.conn)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && idleSec > 0 {
				s.sendSetErrorInfo(ss, ss.shareID, assignedUserID, ErrInfoIdleTimeout)
				_ = ss.writeFrame(EncodeDisconnectProviderUltimatum(MCSReasonUserRequested))
			}
			return
		}
		switch kind {
		case FrameFastPath:
			evs, pduLen, lenBytes, perr := ParseFastPathInputPDU(frame)
			s.recordRX(sid, peer, "FP_INPUT", fmt.Sprintf(core.Tr("Fast-Path 输入 (%d 事件)", "Fast-Path Input (%d events)"), len(evs)), frame, FieldsFastPathInputPDU(frame, pduLen, lenBytes, evs), perr != nil)
			if perr == nil {
				s.applyInputEvents(ss, "Fast-Path", evs)
			}
		case FrameTPKT:
			mp, merr := ParseMCSDomainPDU(frame)
			if merr != nil {
				s.recordRX(sid, peer, "MCS_ERR", merr.Error(), frame, FieldsGenericRaw("MCS", frame), true)
				continue
			}
			if mp.Type == MCSPDU_DisconnectProviderUltimatum {
				s.recordRX(sid, peer, "MCS_DISC", "DisconnectProviderUltimatum", frame, FieldsMCSDomainPDU(frame, mp), false)
				return
			}
			if mp.Type != MCSPDU_SendDataRequest {
				continue
			}
			if mp.ChannelID != MCSGlobalChannelID {
				// Static virtual channel placeholder traffic (cliprdr/rdpdr): log and ignore
				s.recordRX(sid, peer, "SVC_DATA", fmt.Sprintf("SVC ch=%d (%dB)", mp.ChannelID, len(mp.UserData)), frame, FieldsMCSDomainPDU(frame, mp), false)
				continue
			}
			sc, serr := ParseShareControl(mp.UserData)
			if serr != nil || sc.IsFlowControl {
				continue
			}
			if sc.PDUType != PDUTypeData {
				continue
			}
			sd, derr := ParseShareDataHeader(sc.Payload)
			if derr != nil {
				continue
			}
			s.recordRX(sid, peer, shareDataTypeName(sd.PDUType2), "Slow-Path "+shareDataTypeName(sd.PDUType2), frame, FieldsShareDataPDU(frame, sc, sd), false)
			switch sd.PDUType2 {
			case PDUType2Input:
				if evs, ierr := ParseSlowPathInputPayload(sd.Payload); ierr == nil {
					s.applyInputEvents(ss, "Slow-Path", evs)
				}
			case PDUType2RefreshRect:
				ss.wake(true)
			case PDUType2SuppressOutput:
				if len(sd.Payload) >= 1 {
					ss.mu.Lock()
					ss.suppressOutput = sd.Payload[0] == 0
					ss.mu.Unlock()
				}
			case PDUType2ShutdownRequest:
				s.sendSetErrorInfo(ss, ss.shareID, assignedUserID, ErrInfoLogoffByUser)
				_ = ss.writeFrame(EncodeDisconnectProviderUltimatum(MCSReasonUserRequested))
				return
			}
		}
	}
}

func (s *Server) sessionPushLoop(ss *serverSession, stopCh chan struct{}) {
	// Immediate initial full frame
	s.pushFramebufferTo(ss)
	for {
		select {
		case <-stopCh:
			return
		case <-ss.closeCh:
			return
		case <-ss.wakeCh:
			s.pushFramebufferTo(ss)
		}
	}
}

func (s *Server) pushFramebufferTo(ss *serverSession) {
	ss.mu.RLock()
	suppressed := ss.suppressOutput
	lastSeq := ss.lastSentSeq
	needFull := ss.needFull
	fpOut := ss.fastPathOut
	shareID := ss.shareID
	userID := ss.userID
	ss.mu.RUnlock()
	if suppressed {
		return
	}

	curSeq := s.fb.Seq()
	if !needFull && curSeq == lastSeq {
		return
	}

	cfg := s.GetConfig()
	if delay := s.gov.ResponseDelay(); delay > 0 {
		select {
		case <-time.After(delay):
		case <-ss.closeCh:
			return
		}
	}

	// Governance fault injection on BITMAP push
	if fo, hit := s.gov.MatchFault("BITMAP", ss.peer); hit {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSysPeer(ss.peer, "FAULT", core.Tr("故障注入：丢弃 Bitmap 更新", "Fault injected: dropped Bitmap update"), true)
			return
		case core.FaultDisconnect:
			s.sendSetErrorInfo(ss, shareID, userID, ErrInfoRPCInitiatedDisconnect)
			_ = ss.writeFrame(EncodeDisconnectProviderUltimatum(MCSReasonUserRequested))
			ss.close()
			return
		case core.FaultErrorCode:
			code := ErrInfoRPCInitiatedDisconnect
			if parsed, err := strconv.ParseUint(strings.TrimPrefix(fo.ErrorCode, "0x"), 16, 32); err == nil && parsed > 0 {
				code = uint32(parsed)
			}
			s.sendSetErrorInfo(ss, shareID, userID, code)
			return
		case core.FaultDelay:
			if fo.Delay > 0 {
				select {
				case <-time.After(fo.Delay):
				case <-ss.closeCh:
					return
				}
			}
		}
	}

	rgba, w, h, seq := s.fb.SnapshotCopy()
	tiles := SplitRectIntoTiles(Rect{0, 0, w, h}, w, h)
	if len(tiles) == 0 {
		return
	}

	useFP := fpOut && cfg.FastPathOutput && !cfg.FaultDisableFastPath
	var sentTiles int
	var sampleFrame []byte
	for _, t := range tiles {
		if cfg.FaultDropTilePct > 0 {
			s.rngMu.Lock()
			roll := s.rng.Intn(100)
			s.rngMu.Unlock()
			if roll < cfg.FaultDropTilePct {
				s.gov.IncDropped()
				continue
			}
		}
		rect := EncodeRGBA32ToTileBGRX(rgba, w, h, t.X, t.Y, t.W, t.H)
		var frame []byte
		if useFP {
			frame = BuildFastPathBitmapPDU(rect)
		} else {
			frame = BuildSlowPathBitmapPDU(userID, shareID, userID, rect)
		}
		if err := ss.writeFrame(frame); err != nil {
			ss.close()
			return
		}
		sentTiles++
		if sampleFrame == nil {
			sampleFrame = frame
		}
	}

	ss.mu.Lock()
	ss.lastSentSeq = seq
	ss.needFull = false
	ss.mu.Unlock()
	ss.framesSent.Add(1)
	ss.tilesSent.Add(uint64(sentTiles))
	s.framesSent.Add(1)
	s.tilesSent.Add(uint64(sentTiles))

	if sampleFrame != nil {
		if useFP {
			upd, _ := ParseFastPathOutputPDU(sampleFrame)
			s.recordTX(ss.id, ss.peer, "FP_BITMAP",
				fmt.Sprintf(core.Tr("Fast-Path Bitmap 更新: %dx%d (%d 片, 样本 %dB)", "Fast-Path Bitmap update: %dx%d (%d tiles, sample %dB)"), w, h, sentTiles, len(sampleFrame)),
				sampleFrame, FieldsFastPathOutputPDU(sampleFrame, upd), false)
		} else {
			mp, _ := ParseMCSDomainPDU(sampleFrame)
			sc, _ := ParseShareControl(mp.UserData)
			sd, _ := ParseShareDataHeader(sc.Payload)
			s.recordTX(ss.id, ss.peer, "SP_BITMAP",
				fmt.Sprintf(core.Tr("Slow-Path Bitmap 更新: %dx%d (%d 片, 样本 %dB)", "Slow-Path Bitmap update: %dx%d (%d tiles, sample %dB)"), w, h, sentTiles, len(sampleFrame)),
				sampleFrame, FieldsShareDataPDU(sampleFrame, sc, sd), false)
		}
	}
	s.emitData(false)
}

func (s *Server) applyInputEvents(ss *serverSession, path string, evs []InputEvent) {
	now := time.Now().Format("15:04:05")
	changed := false
	for _, ev := range evs {
		rec := InputEventRecord{Time: now, Peer: ss.peer, Path: path, Kind: ev.Kind}
		switch ev.Kind {
		case "scancode":
			ss.keyEvents.Add(1)
			s.keyEvents.Add(1)
			isDown := ev.Flags&KbdFlagRelease == 0
			lbl := fmt.Sprintf("SC=0x%02X(%s)", ev.KeyCode, map[bool]string{true: "DN", false: "UP"}[isDown])
			rec.Detail = lbl
			s.fb.ApplyKey(lbl, scancodeToASCII(byte(ev.KeyCode)), isDown)
			changed = true
		case "unicode":
			ss.keyEvents.Add(1)
			s.keyEvents.Add(1)
			isDown := ev.Flags&KbdFlagRelease == 0
			lbl := fmt.Sprintf("U+%04X(%s)", ev.Unicode, map[bool]string{true: "DN", false: "UP"}[isDown])
			rec.Detail = lbl
			s.fb.ApplyKey(lbl, rune(ev.Unicode), isDown)
			changed = true
		case "mouse", "mousex":
			ss.mouseEvents.Add(1)
			s.mouseEvents.Add(1)
			lbl := mouseFlagsLabel(ev.Flags)
			rec.Detail = fmt.Sprintf("(%d,%d) %s", ev.X, ev.Y, lbl)
			s.fb.ApplyMouse(int(ev.X), int(ev.Y), ev.Flags, lbl)
			changed = true
		case "sync":
			rec.Detail = fmt.Sprintf("toggle=0x%X", ev.ToggleFlags)
		default:
			rec.Detail = ev.Kind
		}
		s.inputMu.Lock()
		s.inputFeed = append(s.inputFeed, rec)
		if len(s.inputFeed) > maxInputFeed {
			s.inputFeed = s.inputFeed[len(s.inputFeed)-maxInputFeed:]
		}
		s.inputMu.Unlock()
	}
	if changed {
		ss.wake(false)
		s.emitData(false)
	}
}

func (s *Server) sendSetErrorInfo(ss *serverSession, shareID uint32, userID uint16, code uint32) {
	ud := EncodeShareDataPDU(shareID, userID, PDUType2SetErrorInfo, EncodeSetErrorInfoPayload(code))
	fr := EncodeSendDataIndication(userID, MCSGlobalChannelID, ud)
	sc, _ := ParseShareControl(ud)
	sd, _ := ParseShareDataHeader(sc.Payload)
	_ = ss.writeFrame(fr)
	s.recordTX(ss.id, ss.peer, "SET_ERR_INFO", ErrInfoString(code), fr, FieldsShareDataPDU(fr, sc, sd), code != ErrInfoLogoffByUser)
}

func (s *Server) recordRX(sid, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	s.recordRXRaw(sid, peer, fc, summary, core.FormatHexBytes(raw), fields, isErr)
}

func (s *Server) recordRXRaw(sid, peer, fc, summary, rawHex string, fields []core.FieldDetail, isErr bool) {
	if len(fields) == 0 {
		fields = []core.FieldDetail{f(fc, "-", summary)}
	}
	s.gov.IncRx(len(rawHex) / 3)
	s.gov.TouchConn(sid, len(rawHex)/3, 0, isErr)
	s.gov.SetLastSummary(summary)
	if isErr {
		s.gov.IncError()
	}
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			RawHex:    truncateHex(rawHex, 256),
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (s *Server) recordTX(sid, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if len(fields) == 0 {
		fields = FieldsGenericRaw(fc, raw)
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sid, 0, len(raw), isErr)
	s.gov.SetLastSummary(summary)
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			RawHex:    truncateHex(core.FormatHexBytes(raw), 256),
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	s.logSysPeer("", fc, summary, isErr)
}

func (s *Server) logSysPeer(peer, fc, summary string, isErr bool) {
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			IsError:   isErr,
		})
	}
}

func (s *Server) SnapshotMap() map[string]any {
	s.mu.RLock()
	cfg := s.cfg
	cfg.StaticChannels = append([]string(nil), s.cfg.StaticChannels...)
	cfg.Governance = s.gov.GetConfig()
	running := s.running
	certInfo := s.certInfo
	listenAddr := ""
	if s.ln != nil {
		listenAddr = s.ln.Addr().String()
	}
	sessions := make([]SessionView, 0, len(s.sessions))
	for _, ss := range s.sessions {
		ss.mu.RLock()
		joined := append([]uint16(nil), ss.joinedChannels...)
		sessions = append(sessions, SessionView{
			ID:               ss.id,
			RemoteAddr:       ss.peer,
			Stage:            ss.stage,
			SecurityProtocol: ProtocolFlagsString(ss.selectedProtocol),
			ClientName:       ss.clientName,
			UserName:         ss.userName,
			Resolution:       fmt.Sprintf("%dx%d", ss.width, ss.height),
			BPP:              ss.bpp,
			FastPathOut:      ss.fastPathOut,
			JoinedChannels:   joined,
			FramesSent:       ss.framesSent.Load(),
			TilesSent:        ss.tilesSent.Load(),
			KeyEvents:        ss.keyEvents.Load(),
			MouseEvents:      ss.mouseEvents.Load(),
			ConnectedAt:      ss.connectedAt.Format("15:04:05"),
			DurationSec:      int64(time.Since(ss.connectedAt).Seconds()),
		})
		ss.mu.RUnlock()
	}
	s.mu.RUnlock()

	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })
	govStats, conns := s.gov.Snapshot(false)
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
		"totalConns":    s.totalConns.Load(),
		"activeOkCount": s.activeOKCount.Load(),
		"negFailCount":  s.negFailCount.Load(),
		"authFailCount": s.authFailCount.Load(),
		"framesSent":    s.framesSent.Load(),
		"tilesSent":     s.tilesSent.Load(),
		"keyEvents":     s.keyEvents.Load(),
		"mouseEvents":   s.mouseEvents.Load(),
	}

	s.inputMu.Lock()
	feed := append([]InputEventRecord(nil), s.inputFeed...)
	s.inputMu.Unlock()
	fbW, fbH := s.fb.Size()

	return map[string]any{
		"running":    running,
		"listenAddr": listenAddr,
		"config":     cfg,
		"cert":       certInfo,
		"stats":      statsMap,
		"conns":      conns,
		"sessions":   sessions,
		"inputFeed":  feed,
		"fbWidth":    fbW,
		"fbHeight":   fbH,
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmit.Load() < 200 {
		return
	}
	s.lastEmit.Store(now)
	s.host.Emit("rdp:data", s.SnapshotMap())
}

func truncateHex(s string, maxChars int) string {
	if len(s) <= maxChars {
		return s
	}
	return s[:maxChars] + "..."
}

func safeCapLen(ca *ConfirmActivePDU) int {
	if ca == nil {
		return 0
	}
	return len(ca.Caps)
}

func safeUser(user, client string) string {
	if user != "" {
		return user
	}
	if client != "" {
		return client
	}
	return "anon"
}

func mouseFlagsLabel(fl uint16) string {
	var parts []string
	if fl&PtrFlagDown != 0 {
		parts = append(parts, "DOWN")
	}
	if fl&PtrFlagButton1 != 0 {
		parts = append(parts, "LBTN")
	}
	if fl&PtrFlagButton2 != 0 {
		parts = append(parts, "RBTN")
	}
	if fl&PtrFlagButton3 != 0 {
		parts = append(parts, "MBTN")
	}
	if fl&PtrFlagWheel != 0 {
		parts = append(parts, "WHEEL")
	}
	if fl&PtrFlagMove != 0 {
		parts = append(parts, "MOVE")
	}
	if len(parts) == 0 {
		return "UP"
	}
	return strings.Join(parts, "|")
}

// scancodeToASCII maps common US PC XT set-1 scancodes for test desktop echo.
func scancodeToASCII(sc byte) rune {
	tbl := map[byte]rune{
		0x02: '1', 0x03: '2', 0x04: '3', 0x05: '4', 0x06: '5', 0x07: '6', 0x08: '7', 0x09: '8', 0x0A: '9', 0x0B: '0',
		0x0C: '-', 0x0D: '=', 0x10: 'Q', 0x11: 'W', 0x12: 'E', 0x13: 'R', 0x14: 'T', 0x15: 'Y', 0x16: 'U', 0x17: 'I',
		0x18: 'O', 0x19: 'P', 0x1E: 'A', 0x1F: 'S', 0x20: 'D', 0x21: 'F', 0x22: 'G', 0x23: 'H', 0x24: 'J', 0x25: 'K',
		0x26: 'L', 0x2C: 'Z', 0x2D: 'X', 0x2E: 'C', 0x2F: 'V', 0x30: 'B', 0x31: 'N', 0x32: 'M', 0x39: ' ',
	}
	return tbl[sc]
}
