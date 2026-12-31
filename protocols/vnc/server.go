package vnc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type fbReq struct {
	active      bool
	incremental bool
	x, y, w, h  uint16
}

type serverSession struct {
	id          string
	conn        net.Conn
	peer        string
	connectedAt time.Time
	protoMinor  int
	secType     byte
	shared      bool
	initialized bool

	writeMu sync.Mutex
	closeCh chan struct{}
	once    sync.Once

	stateMu        sync.Mutex
	pf             PixelFormat
	encodings      []int32
	preferredEnc   int32
	hasDesktopSize bool
	hasCursor      bool
	sentCursor     bool
	needColorMap   bool
	everRequested  bool
	needFull       bool
	lastSentSeq    uint64
	lastResVer     uint64
	pendingReq     fbReq
	prevRGBA       []byte
	prevW, prevH   int
	framesSent     atomic.Uint64
	rectsSent      atomic.Uint64
	keyEvents      atomic.Uint64
	ptrEvents      atomic.Uint64

	wakeCh chan struct{}
	zrle   *ZRLEEncoder
}

func (ss *serverSession) close() {
	ss.once.Do(func() {
		close(ss.closeCh)
		_ = ss.conn.Close()
	})
}

func (ss *serverSession) wake() {
	select {
	case ss.wakeCh <- struct{}{}:
	default:
	}
}

// Server implements an RFC 6143 (RFB 3.3/3.7/3.8) TCP server with a simulated
// dynamic RGBA framebuffer, governance controls, and fault injection.
type Server struct {
	host core.Host
	gov  *core.ServerGov
	fb   *SimFramebuffer

	mu       sync.RWMutex
	cfg      ServerConfig
	running  bool
	ln       net.Listener
	rawConns map[net.Conn]struct{}
	sessions map[string]*serverSession
	stopCh   chan struct{}
	wg       sync.WaitGroup
	seq      atomic.Uint64
	lastEmit atomic.Int64

	// Aggregate VNC stats
	authOKCnt   atomic.Uint64
	authFailCnt atomic.Uint64
	framesSent  atomic.Uint64
	rectsSent   atomic.Uint64
	keyCnt      atomic.Uint64
	ptrCnt      atomic.Uint64
	cutCnt      atomic.Uint64
	bellCnt     atomic.Uint64
	rawEquivB   atomic.Uint64
	wirePixB    atomic.Uint64

	encRawRects      atomic.Uint64
	encRawBytes      atomic.Uint64
	encCopyRects     atomic.Uint64
	encCopyBytes     atomic.Uint64
	encRRERects      atomic.Uint64
	encRREBytes      atomic.Uint64
	encHexRects      atomic.Uint64
	encHexBytes      atomic.Uint64
	encZRLERects     atomic.Uint64
	encZRLEBytes     atomic.Uint64
	encDesktopRects  atomic.Uint64
	encCursorRects   atomic.Uint64
}

// NewServer constructs a stopped VNC server.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		fb:       NewSimFramebuffer(cfg.Width, cfg.Height, cfg.Scenario),
		cfg:      cfg,
		rawConns: make(map[net.Conn]struct{}),
		sessions: make(map[string]*serverSession),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	return cp
}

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
	if s.fb.Resize(cfg.Width, cfg.Height) {
		s.wakeAllSessions(true)
	} else {
		s.wakeAllSessions(false)
	}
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
	if s.ln != nil {
		return "tcp://" + s.ln.Addr().String()
	}
	return fmt.Sprintf("tcp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("VNC 服务端已在运行", "VNC server is already running"))
	}
	s.mu.Unlock()

	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("VNC TCP 监听 %s:%d 失败: %v", "VNC TCP listen on %s:%d failed: %v"), cfg.Host, cfg.Port, err), true)
		return err
	}

	s.fb.SetScenario(cfg.Scenario)
	s.fb.Resize(cfg.Width, cfg.Height)

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.ln = ln
	s.running = true
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.gov.MarkStarted()
	s.wg.Add(2) // acceptLoop + animLoop
	s.mu.Unlock()

	authDesc := core.Tr("None", "None")
	if cfg.AllowNone && cfg.AllowVNCAuth {
		authDesc = "None / VNC Auth"
	} else if cfg.AllowVNCAuth {
		authDesc = "VNC Auth"
	}
	s.logSys("START", fmt.Sprintf(core.Tr("VNC 服务启动: tcp://%s (RFB %s, %s, %dx%d %s)", "VNC server started: tcp://%s (RFB %s, %s, %dx%d %s)"),
		ln.Addr().String(), cfg.MaxVersion, authDesc, cfg.Width, cfg.Height, cfg.Scenario), false)

	go s.acceptLoop(ln, stopCh)
	go s.animLoop(stopCh)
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
	stopCh := s.stopCh
	ln := s.ln
	s.ln = nil

	conns := make([]net.Conn, 0, len(s.rawConns))
	for c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[net.Conn]struct{})

	sessList := make([]*serverSession, 0, len(s.sessions))
	for _, ss := range s.sessions {
		sessList = append(sessList, ss)
	}
	s.sessions = make(map[string]*serverSession)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, ss := range sessList {
		ss.close()
	}
	for _, c := range conns {
		_ = c.Close()
	}

	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("VNC 服务已停止", "VNC server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.authOKCnt.Store(0)
	s.authFailCnt.Store(0)
	s.framesSent.Store(0)
	s.rectsSent.Store(0)
	s.keyCnt.Store(0)
	s.ptrCnt.Store(0)
	s.cutCnt.Store(0)
	s.bellCnt.Store(0)
	s.rawEquivB.Store(0)
	s.wirePixB.Store(0)
	s.encRawRects.Store(0)
	s.encRawBytes.Store(0)
	s.encCopyRects.Store(0)
	s.encCopyBytes.Store(0)
	s.encRRERects.Store(0)
	s.encRREBytes.Store(0)
	s.encHexRects.Store(0)
	s.encHexBytes.Store(0)
	s.encZRLERects.Store(0)
	s.encZRLEBytes.Store(0)
	s.encDesktopRects.Store(0)
	s.encCursorRects.Store(0)
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) DisconnectAll() int {
	s.mu.RLock()
	list := make([]*serverSession, 0, len(s.sessions))
	for _, ss := range s.sessions {
		list = append(list, ss)
	}
	s.mu.RUnlock()
	for _, ss := range list {
		ss.close()
	}
	return len(list)
}

func (s *Server) SendBellAll() int {
	raw := EncodeBell()
	list := s.activeSessions()
	sent := 0
	for _, ss := range list {
		if err := s.writeLogged(ss, raw, "s2c_bell", false); err == nil {
			sent++
			s.bellCnt.Add(1)
		}
	}
	s.emitData(true)
	return sent
}

func (s *Server) SendCutTextAll(text string) int {
	raw := EncodeCutText(MsgS2CServerCutText, text)
	list := s.activeSessions()
	sent := 0
	for _, ss := range list {
		if err := s.writeLogged(ss, raw, "s2c_cut", false); err == nil {
			sent++
			s.cutCnt.Add(1)
		}
	}
	s.emitData(true)
	return sent
}

func (s *Server) SetScene(scene string) {
	s.mu.Lock()
	s.cfg.Scenario = normScenario(scene)
	s.mu.Unlock()
	s.fb.SetScenario(scene)
	s.wakeAllSessions(true)
	s.emitData(true)
}

func (s *Server) SetResolution(w, h int) bool {
	if w < 64 || h < 64 || w > MaxFBWidth || h > MaxFBHeight {
		return false
	}
	s.mu.Lock()
	s.cfg.Width = w
	s.cfg.Height = h
	s.mu.Unlock()
	changed := s.fb.Resize(w, h)
	if changed {
		s.logSys("RESIZE", fmt.Sprintf(core.Tr("帧缓冲分辨率切换为 %dx%d（已通知活动客户端 DesktopSize -223）", "Framebuffer resized to %dx%d (notifying active clients via DesktopSize -223)"), w, h), false)
		s.wakeAllSessions(true)
	}
	s.emitData(true)
	return changed
}

func (s *Server) ForceFullUpdate() {
	s.fb.ForceDirty()
	s.wakeAllSessions(true)
	s.emitData(true)
}

func (s *Server) GetFrameSnapshot(lastSeq uint64) FrameSnapshot {
	return s.fb.SnapshotPNG(lastSeq)
}

func (s *Server) activeSessions() []*serverSession {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*serverSession, 0, len(s.sessions))
	for _, ss := range s.sessions {
		out = append(out, ss)
	}
	return out
}

func (s *Server) wakeAllSessions(forceFull bool) {
	for _, ss := range s.activeSessions() {
		if forceFull {
			ss.stateMu.Lock()
			ss.needFull = true
			ss.stateMu.Unlock()
		}
		ss.wake()
	}
}

func (s *Server) animLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		cfg := s.GetConfig()
		fps := cfg.TargetFPS
		if fps < 1 {
			fps = 4
		}
		interval := time.Duration(1000/fps) * time.Millisecond
		t := time.NewTimer(interval)
		select {
		case <-stopCh:
			t.Stop()
			return
		case <-t.C:
		}
		list := s.activeSessions()
		s.fb.SetStatusInfo(len(list), s.framesSent.Load(), s.primaryEncLabel(list))
		if s.fb.Step() {
			for _, ss := range list {
				ss.wake()
			}
		}
	}
}

func (s *Server) primaryEncLabel(list []*serverSession) string {
	if len(list) == 0 {
		return "ZRLE"
	}
	list[0].stateMu.Lock()
	enc := list[0].preferredEnc
	list[0].stateMu.Unlock()
	return EncodingName(enc)
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}

		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			s.logSys("REJECT", reason, true)
			_ = conn.Close()
			continue
		}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.rawConns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		connID := fmt.Sprintf("vnc-%d", s.seq.Add(1))
		s.gov.RegisterConn(connID, remote, core.Tr("握手中", "Handshaking"), func() { _ = conn.Close() })
		go s.handleConn(connID, conn, stopCh)
	}
}

func (s *Server) unregisterConn(conn net.Conn) {
	s.mu.Lock()
	delete(s.rawConns, conn)
	s.mu.Unlock()
}

func (s *Server) handleConn(connID string, conn net.Conn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	peer := conn.RemoteAddr().String()
	_, _, _, _, initResVer, _ := s.fb.CopyRGBA()
	ss := &serverSession{
		id:           connID,
		conn:         conn,
		peer:         peer,
		connectedAt:  time.Now(),
		pf:           DefaultPixelFormat(),
		preferredEnc: EncRaw,
		lastResVer:   initResVer,
		needFull:     true,
		closeCh:      make(chan struct{}),
		wakeCh:       make(chan struct{}, 1),
		zrle:         NewZRLEEncoder(),
	}

	s.logSys("CONNECT", fmt.Sprintf(core.Tr("VNC 客户端已连接: %s (id=%s)", "VNC client connected: %s (id=%s)"), peer, connID), false)
	s.emitData(false)

	defer func() {
		ss.close()
		s.mu.Lock()
		delete(s.sessions, connID)
		delete(s.rawConns, conn)
		s.mu.Unlock()
		s.gov.UnregisterConn(connID)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("VNC 客户端已断开: %s (id=%s)", "VNC client disconnected: %s (id=%s)"), peer, connID), false)
		s.emitData(false)
	}()

	cfg := s.GetConfig()
	if !s.runHandshake(ss, cfg) {
		return
	}

	// Register initialized session (and enforce exclusive-flag if requested).
	if !ss.shared && cfg.ExclusiveDisconnectOthers {
		others := s.activeSessions()
		for _, o := range others {
			if o.id != ss.id {
				s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("独占模式 (shared=0) 断开旧客户端: %s (id=%s)", "Exclusive mode (shared=0) disconnecting peer: %s (id=%s)"), o.peer, o.id), false)
				o.close()
			}
		}
	}

	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.sessions[connID] = ss
	s.wg.Add(1)
	s.mu.Unlock()

	s.gov.SetConnIdentity(connID, fmt.Sprintf("RFB 3.%d · %s", ss.protoMinor, shortSecName(ss.secType)))
	s.emitData(true)

	go s.fbWriterLoop(ss, stopCh)

	// Main C2S message loop.
	var typeBuf [1]byte
	for {
		cfg = s.GetConfig()
		if cfg.IdleTimeoutSec > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		} else {
			_ = conn.SetReadDeadline(time.Time{})
		}
		if _, err := io.ReadFull(conn, typeBuf[:]); err != nil {
			if !errors.Is(err, io.EOF) {
				select {
				case <-stopCh:
				case <-ss.closeCh:
				default:
					s.gov.IncError()
				}
			}
			return
		}
		msgType := typeBuf[0]
		raw, err := ReadFullC2SMsg(conn, msgType)
		stage := c2sStage(msgType)
		if len(raw) > 0 {
			s.gov.IncRx(len(raw))
			s.gov.TouchConn(connID, len(raw), 0, err != nil)
			s.logFrame(core.DirRX, peer, raw, stage, DecodeCtx{BPP: ss.pf.BytesPerPixel(), Depth: int(ss.pf.Depth), ProtoMinor: ss.protoMinor}, err != nil)
		}
		if err != nil {
			s.gov.IncError()
			return
		}
		s.handleC2S(ss, msgType, raw)
	}
}

func (s *Server) runHandshake(ss *serverSession, cfg ServerConfig) bool {
	// 1. Send server ProtocolVersion
	srvVer := []byte(FormatVersion(3, cfg.maxMinor()))
	if err := s.writeLogged(ss, srvVer, "server_ver", false); err != nil {
		return false
	}

	// 2. Read client ProtocolVersion
	_ = ss.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	cliVer, vRaw, quirk, err := ReadVersion(ss.conn)
	if len(vRaw) > 0 {
		s.gov.IncRx(len(vRaw))
		s.gov.TouchConn(ss.id, len(vRaw), 0, err != nil)
		s.logFrame(core.DirRX, ss.peer, vRaw, "client_ver", DecodeCtx{}, err != nil)
	}
	if err != nil {
		if !errors.Is(err, io.EOF) {
			s.gov.IncError()
		}
		return false
	}
	if quirk {
		s.logSys("WARN", core.Tr("检测到早期 gtk-vnc 握手终止符 0x00 quirk，已兼容放行", "Tolerated legacy gtk-vnc 0x00 version terminator quirk"), false)
	}
	effMinor := EffectiveMinor(cliVer.Minor)
	if effMinor > cfg.maxMinor() {
		effMinor = cfg.maxMinor()
	}
	ss.protoMinor = effMinor

	// 3. Security negotiation
	if cfg.FaultEmptySecurity {
		if effMinor >= 7 {
			_ = s.writeLogged(ss, EncodeSecurityOffer(nil, cfg.FaultEmptySecReason), "security_offer", true)
		} else {
			_ = s.writeLogged(ss, EncodeSecurityOffer33(0, cfg.FaultEmptySecReason), "security_offer_33", true)
		}
		s.gov.IncError()
		return false
	}

	var allowed []byte
	if cfg.AllowNone {
		allowed = append(allowed, SecNone)
	}
	if cfg.AllowVNCAuth {
		allowed = append(allowed, SecVNCAuth)
	}
	if len(allowed) == 0 {
		allowed = []byte{SecNone}
	}

	var chosen byte
	if effMinor >= 7 {
		if err := s.writeLogged(ss, EncodeSecurityOffer(allowed, ""), "security_offer", false); err != nil {
			return false
		}
		var sel [1]byte
		if _, err := io.ReadFull(ss.conn, sel[:]); err != nil {
			return false
		}
		s.gov.IncRx(1)
		s.gov.TouchConn(ss.id, 1, 0, false)
		s.logFrame(core.DirRX, ss.peer, sel[:], "security_select", DecodeCtx{ProtoMinor: effMinor}, false)
		ok := false
		for _, t := range allowed {
			if t == sel[0] {
				ok = true
				break
			}
		}
		if !ok {
			s.gov.IncError()
			if effMinor >= 8 {
				_ = s.writeLogged(ss, EncodeSecurityResult(SecResultFailed, true, "Unsupported security type"), "security_result", true)
			}
			return false
		}
		chosen = sel[0]
	} else {
		// RFB 3.3: server unilaterally chooses security type (U32 BE).
		chosen = allowed[0]
		if err := s.writeLogged(ss, EncodeSecurityOffer33(uint32(chosen), ""), "security_offer_33", false); err != nil {
			return false
		}
	}
	ss.secType = chosen

	// 4. Auth exchange + version-accurate SecurityResult handling
	switch chosen {
	case SecVNCAuth:
		ch, err := GenerateVNCChallenge()
		if err != nil {
			s.gov.IncError()
			return false
		}
		if err := s.writeLogged(ss, ch[:], "auth_challenge", false); err != nil {
			return false
		}
		var resp [VNCAuthChallengeLen]byte
		if _, err := io.ReadFull(ss.conn, resp[:]); err != nil {
			return false
		}
		s.gov.IncRx(len(resp))
		s.gov.TouchConn(ss.id, len(resp), 0, false)
		s.logFrame(core.DirRX, ss.peer, resp[:], "auth_response", DecodeCtx{ProtoMinor: effMinor}, false)

		ok := VerifyVNCResponse(cfg.Password, ch, resp) && !cfg.FaultForceAuthFail
		if !ok {
			s.authFailCnt.Add(1)
			s.gov.IncError()
			incReason := effMinor >= 8 && !cfg.FaultForceAuthFailNoReason
			_ = s.writeLogged(ss, EncodeSecurityResult(SecResultFailed, incReason, "Authentication failed"), "security_result", true)
			return false
		}
		s.authOKCnt.Add(1)
		if err := s.writeLogged(ss, EncodeSecurityResult(SecResultOK, false, ""), "security_result", false); err != nil {
			return false
		}
	case SecNone:
		if cfg.FaultForceAuthFail && effMinor >= 8 {
			s.authFailCnt.Add(1)
			s.gov.IncError()
			_ = s.writeLogged(ss, EncodeSecurityResult(SecResultFailed, !cfg.FaultForceAuthFailNoReason, "Authentication failed"), "security_result", true)
			return false
		}
		s.authOKCnt.Add(1)
		// RFC 6143 Appendix A: ONLY 3.8 sends SecurityResult=0 for None.
		if effMinor >= 8 {
			if err := s.writeLogged(ss, EncodeSecurityResult(SecResultOK, false, ""), "security_result", false); err != nil {
				return false
			}
		}
	}

	// 5. ClientInit (1 byte shared-flag)
	var ci [1]byte
	if _, err := io.ReadFull(ss.conn, ci[:]); err != nil {
		return false
	}
	ss.shared = ci[0] != 0
	s.gov.IncRx(1)
	s.gov.TouchConn(ss.id, 1, 0, false)
	s.logFrame(core.DirRX, ss.peer, ci[:], "client_init", DecodeCtx{ProtoMinor: effMinor}, false)

	// 6. ServerInit
	w, h := s.fb.Size()
	pf := DefaultPixelFormat()
	initMsg := EncodeServerInit(ServerInitMsg{
		Width:       uint16(w),
		Height:      uint16(h),
		PixelFormat: pf,
		DesktopName: cfg.DesktopName,
	})
	if err := s.writeLogged(ss, initMsg, "server_init", false); err != nil {
		return false
	}
	ss.stateMu.Lock()
	ss.pf = pf
	ss.initialized = true
	ss.stateMu.Unlock()
	_ = ss.conn.SetReadDeadline(time.Time{})
	return true
}

func (s *Server) handleC2S(ss *serverSession, msgType byte, raw []byte) {
	switch msgType {
	case MsgC2SSetPixelFormat:
		if len(raw) < 20 {
			return
		}
		pf, err := DecodePixelFormat(raw[4:20])
		if err != nil || pf.Validate() != nil {
			s.gov.IncError()
			return
		}
		ss.stateMu.Lock()
		ss.pf = pf
		if !pf.TrueColor {
			ss.needColorMap = true
		} else {
			ss.needColorMap = false
		}
		ss.needFull = true
		ss.stateMu.Unlock()
		s.emitData(false)

	case MsgC2SSetEncodings:
		encs, err := ParseSetEncodings(raw)
		if err != nil {
			s.gov.IncError()
			return
		}
		hasDS := false
		hasCur := false
		for _, e := range encs {
			if e == EncDesktopSize {
				hasDS = true
			} else if e == EncCursor {
				hasCur = true
			}
		}
		cfg := s.GetConfig()
		pref := s.pickPreferredEnc(encs, cfg)
		ss.stateMu.Lock()
		ss.encodings = encs
		ss.preferredEnc = pref
		ss.hasDesktopSize = hasDS
		ss.hasCursor = hasCur
		ss.stateMu.Unlock()
		s.emitData(false)

	case MsgC2SFramebufferUpdateRequest:
		if len(raw) < 10 {
			return
		}
		inc := raw[1] != 0
		x := binary.BigEndian.Uint16(raw[2:4])
		y := binary.BigEndian.Uint16(raw[4:6])
		w := binary.BigEndian.Uint16(raw[6:8])
		h := binary.BigEndian.Uint16(raw[8:10])
		ss.stateMu.Lock()
		ss.everRequested = true
		if !inc {
			ss.needFull = true
		}
		ss.pendingReq = fbReq{active: true, incremental: inc, x: x, y: y, w: w, h: h}
		ss.stateMu.Unlock()
		ss.wake()

	case MsgC2SKeyEvent:
		if len(raw) < 8 {
			return
		}
		down := raw[1] != 0
		ks := binary.BigEndian.Uint32(raw[4:8])
		ss.keyEvents.Add(1)
		s.keyCnt.Add(1)
		s.fb.ApplyKey(down, ks)
		s.wakeAllSessions(false)

	case MsgC2SPointerEvent:
		if len(raw) < 6 {
			return
		}
		mask := raw[1]
		x := int(binary.BigEndian.Uint16(raw[2:4]))
		y := int(binary.BigEndian.Uint16(raw[4:6]))
		ss.ptrEvents.Add(1)
		s.ptrCnt.Add(1)
		s.fb.ApplyPointer(mask, x, y)
		s.wakeAllSessions(false)

	case MsgC2SClientCutText:
		if len(raw) < 8 {
			return
		}
		ln := int(binary.BigEndian.Uint32(raw[4:8]))
		if 8+ln > len(raw) {
			ln = len(raw) - 8
		}
		s.cutCnt.Add(1)
		s.fb.ApplyCutText(string(raw[8 : 8+ln]))
		s.wakeAllSessions(false)
	}
}

func (s *Server) pickPreferredEnc(clientEncs []int32, cfg ServerConfig) int32 {
	if cfg.FaultForceRawOnly {
		return EncRaw
	}
	for _, e := range clientEncs {
		switch e {
		case EncZRLE:
			if cfg.AllowZRLE {
				return EncZRLE
			}
		case EncHextile:
			if cfg.AllowHextile {
				return EncHextile
			}
		case EncRRE:
			if cfg.AllowRRE {
				return EncRRE
			}
		case EncRaw:
			if cfg.AllowRaw {
				return EncRaw
			}
		}
	}
	return EncRaw
}

func (s *Server) allowCopyRectFor(ss *serverSession, cfg ServerConfig) bool {
	if !cfg.AllowCopyRect || cfg.FaultForceRawOnly {
		return false
	}
	ss.stateMu.Lock()
	defer ss.stateMu.Unlock()
	for _, e := range ss.encodings {
		if e == EncCopyRect {
			return true
		}
	}
	return false
}

func (s *Server) fbWriterLoop(ss *serverSession, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		select {
		case <-stopCh:
			return
		case <-ss.closeCh:
			return
		case <-ss.wakeCh:
		}
		if err := s.trySendFramebufferUpdate(ss, stopCh); err != nil {
			ss.close()
			return
		}
	}
}

func (s *Server) trySendFramebufferUpdate(ss *serverSession, stopCh <-chan struct{}) error {
	cfg := s.GetConfig()
	if s.gov.IsOpDisabled("FB_UPD") {
		s.gov.IncDropped()
		return nil
	}

	ss.stateMu.Lock()
	req := ss.pendingReq
	if !req.active {
		ss.stateMu.Unlock()
		return nil
	}
	pf := ss.pf
	enc := s.pickPreferredEnc(ss.encodings, cfg)
	ss.preferredEnc = enc
	needCM := ss.needColorMap
	everReq := ss.everRequested
	hasDS := ss.hasDesktopSize
	hasCur := ss.hasCursor
	sentCur := ss.sentCursor
	lastSeq := ss.lastSentSeq
	lastResVer := ss.lastResVer
	needFull := ss.needFull
	ss.stateMu.Unlock()

	if d := s.gov.ResponseDelay(); d > 0 {
		if !sleepStop(d, stopCh) {
			return errors.New("stopped")
		}
	}

	if fo, hit := s.gov.MatchFault("FB_UPD", ss.peer); hit {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			ss.stateMu.Lock()
			ss.pendingReq.active = false
			ss.stateMu.Unlock()
			return nil
		case core.FaultDisconnect:
			return errors.New("fault disconnect")
		case core.FaultDelay:
			if !sleepStop(fo.Delay, stopCh) {
				return errors.New("stopped")
			}
		}
	}

	// RFC 6143 §7.6.2: send colourmap only after first FBUpdateRequest.
	if needCM && everReq && !pf.TrueColor {
		cmRaw := EncodeSetColourMapEntries(0, DefaultColorMap216())
		if err := s.writeLogged(ss, cmRaw, "s2c_cmap", false); err != nil {
			return err
		}
		ss.stateMu.Lock()
		ss.needColorMap = false
		ss.stateMu.Unlock()
	}

	pix, w, h, curSeq, curResVer, _ := s.fb.CopyRGBA()

	// DesktopSize pseudo-encoding (-223): only send when dimensions actually changed.
	if curResVer != lastResVer {
		if cfg.AllowDesktopSize && hasDS {
			hdr := EncodeFBUpdateHeader(1)
			rh := EncodeRectHeader(0, 0, uint16(w), uint16(h), EncDesktopSize)
			frame := append(hdr[:], rh[:]...)
			metas := []RectMeta{{X: 0, Y: 0, W: uint16(w), H: uint16(h), Enc: EncDesktopSize, Detail: fmt.Sprintf("NewSize=%dx%d", w, h), Bytes: 12}}
			if err := s.writeFBFrame(ss, frame, metas); err != nil {
				return err
			}
			s.encDesktopRects.Add(1)
			ss.stateMu.Lock()
			ss.pendingReq.active = false
			ss.lastResVer = curResVer
			ss.needFull = true
			ss.prevRGBA = nil
			ss.stateMu.Unlock()
			s.emitData(false)
			return nil
		}
		ss.stateMu.Lock()
		ss.lastResVer = curResVer
		ss.needFull = true
		ss.prevRGBA = nil
		ss.stateMu.Unlock()
		needFull = true
	}

	// For incremental requests, wait until pixels actually changed.
	if req.incremental && !needFull && curSeq == lastSeq {
		return nil
	}

	rx, ry, rw, rh := ClampRect(int(req.x), int(req.y), int(req.w), int(req.h), w, h)
	if !needFull && req.incremental {
		ss.stateMu.Lock()
		prev := ss.prevRGBA
		pw, ph := ss.prevW, ss.prevH
		ss.stateMu.Unlock()
		if len(prev) == len(pix) && pw == w && ph == h {
			if dr, changed := diffRGBA(prev, pix, w, h); changed {
				dx, dy, dw, dh := ClampRect(dr.X, dr.Y, dr.W, dr.H, w, h)
				// Intersect with requested rect
				ix0 := maxInt(rx, dx)
				iy0 := maxInt(ry, dy)
				ix1 := minInt(rx+rw, dx+dw)
				iy1 := minInt(ry+rh, dy+dh)
				if ix1 <= ix0 || iy1 <= iy0 {
					return nil
				}
				rx, ry, rw, rh = ix0, iy0, ix1-ix0, iy1-iy0
			} else {
				return nil
			}
		}
	}

	type encRect struct {
		x, y, w, h uint16
		enc        int32
		payload    []byte
		detail     string
	}
	var rects []encRect

	if cfg.FaultOutOfBoundsRect {
		// Intentionally emit an out-of-bounds rectangle header to exercise client robustness.
		var raw16 [4 * 4 * 4]byte
		rects = append(rects, encRect{
			x: uint16(w + 20), y: uint16(h + 20), w: 4, h: 4,
			enc: EncRaw, payload: raw16[:4*4*pf.BytesPerPixel()],
			detail: "fault:out-of-bounds",
		})
	} else if rw > 0 && rh > 0 {
		payload, usedEnc, detail, err := s.encodeRect(ss, pix, w, rx, ry, rw, rh, pf, enc, cfg)
		if err != nil {
			s.gov.IncError()
			return err
		}
		rects = append(rects, encRect{
			x: uint16(rx), y: uint16(ry), w: uint16(rw), h: uint16(rh),
			enc: usedEnc, payload: payload, detail: detail,
		})
		s.recordEncStat(usedEnc, len(payload)+12)
		s.rawEquivB.Add(uint64(rw * rh * pf.BytesPerPixel()))
		s.wirePixB.Add(uint64(len(payload)))
	}

	if cfg.AllowCursor && hasCur && !sentCur {
		hx, hy, cw, ch, cpay := EncodeDefaultCursor(pf)
		rects = append(rects, encRect{
			x: hx, y: hy, w: cw, h: ch,
			enc: EncCursor, payload: cpay,
			detail: fmt.Sprintf("Hotspot=(%d,%d)", hx, hy),
		})
		s.encCursorRects.Add(1)
		ss.stateMu.Lock()
		ss.sentCursor = true
		ss.stateMu.Unlock()
	}

	if len(rects) == 0 {
		return nil
	}

	hdr := EncodeFBUpdateHeader(uint16(len(rects)))
	totalLen := 4
	for _, rc := range rects {
		totalLen += 12 + len(rc.payload)
	}
	frame := make([]byte, 0, totalLen)
	frame = append(frame, hdr[:]...)
	metas := make([]RectMeta, 0, len(rects))
	for _, rc := range rects {
		rhdr := EncodeRectHeader(rc.x, rc.y, rc.w, rc.h, rc.enc)
		frame = append(frame, rhdr[:]...)
		frame = append(frame, rc.payload...)
		metas = append(metas, RectMeta{
			X: rc.x, Y: rc.y, W: rc.w, H: rc.h,
			Enc: rc.enc, Detail: rc.detail, Bytes: 12 + len(rc.payload),
		})
	}

	if err := s.writeFBFrame(ss, frame, metas); err != nil {
		return err
	}

	s.framesSent.Add(1)
	s.rectsSent.Add(uint64(len(rects)))
	ss.framesSent.Add(1)
	ss.rectsSent.Add(uint64(len(rects)))

	ss.stateMu.Lock()
	ss.pendingReq.active = false
	ss.needFull = false
	ss.lastSentSeq = curSeq
	ss.lastResVer = curResVer
	ss.prevRGBA = pix
	ss.prevW, ss.prevH = w, h
	ss.stateMu.Unlock()

	s.emitData(false)
	return nil
}

func (s *Server) encodeRect(ss *serverSession, pix []byte, srcW, rx, ry, rw, rh int, pf PixelFormat, enc int32, cfg ServerConfig) ([]byte, int32, string, error) {
	switch enc {
	case EncZRLE:
		pay, err := ss.zrle.Encode(pix, srcW, rx, ry, rw, rh, pf)
		if err != nil {
			return nil, EncZRLE, "", err
		}
		if cfg.FaultCorruptZRLE && len(pay) > 8 {
			pay[6] ^= 0xFF
			pay[7] ^= 0xAA
		}
		return pay, EncZRLE, fmt.Sprintf("zlib=%dB cp=%dB", len(pay)-4, pf.BytesPerCPixel()), nil
	case EncHextile:
		pay := EncodeHextile(pix, srcW, rx, ry, rw, rh, pf)
		tx := (rw + 15) / 16
		ty := (rh + 15) / 16
		return pay, EncHextile, fmt.Sprintf("tiles=%d", tx*ty), nil
	case EncRRE:
		pay := EncodeRRE(pix, srcW, rx, ry, rw, rh, pf)
		nSub := uint32(0)
		if len(pay) >= 4 {
			nSub = binary.BigEndian.Uint32(pay[:4])
		}
		return pay, EncRRE, fmt.Sprintf("subrects=%d", nSub), nil
	default:
		pay := EncodeRaw(pix, srcW, rx, ry, rw, rh, pf)
		return pay, EncRaw, fmt.Sprintf("raw=%dB", len(pay)), nil
	}
}

func (s *Server) recordEncStat(enc int32, wireBytes int) {
	switch enc {
	case EncRaw:
		s.encRawRects.Add(1)
		s.encRawBytes.Add(uint64(wireBytes))
	case EncCopyRect:
		s.encCopyRects.Add(1)
		s.encCopyBytes.Add(uint64(wireBytes))
	case EncRRE:
		s.encRRERects.Add(1)
		s.encRREBytes.Add(uint64(wireBytes))
	case EncHextile:
		s.encHexRects.Add(1)
		s.encHexBytes.Add(uint64(wireBytes))
	case EncZRLE:
		s.encZRLERects.Add(1)
		s.encZRLEBytes.Add(uint64(wireBytes))
	}
}

func (s *Server) writeLogged(ss *serverSession, raw []byte, stage string, forceErr bool) error {
	ss.writeMu.Lock()
	_ = ss.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	err := WriteAll(ss.conn, raw)
	_ = ss.conn.SetWriteDeadline(time.Time{})
	ss.writeMu.Unlock()
	if err != nil {
		s.gov.IncError()
		return err
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(ss.id, 0, len(raw), forceErr)
	s.logFrame(core.DirTX, ss.peer, raw, stage, DecodeCtx{BPP: ss.pf.BytesPerPixel(), Depth: int(ss.pf.Depth), ProtoMinor: ss.protoMinor}, forceErr)
	return nil
}

func (s *Server) writeFBFrame(ss *serverSession, frame []byte, metas []RectMeta) error {
	ss.writeMu.Lock()
	_ = ss.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	err := WriteAll(ss.conn, frame)
	_ = ss.conn.SetWriteDeadline(time.Time{})
	ss.writeMu.Unlock()
	if err != nil {
		s.gov.IncError()
		return err
	}
	s.gov.IncTx(len(frame))
	s.gov.TouchConn(ss.id, 0, len(frame), false)
	sum, fc, fields, isErr := DescribeFBUpdateFromMeta(metas, len(frame))
	s.gov.SetLastSummary(sum)
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      ss.peer,
			FC:        fc,
			Summary:   sum,
			RawHex:    RedactPacketHex(frame, "s2c_fb_upd"),
			Fields:    fields,
			IsError:   isErr,
		})
	}
	return nil
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte, stage string, ctx DecodeCtx, forceErr bool) {
	sum, fc, fields, isErr := DescribeVNCPacket(raw, stage, ctx)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    RedactPacketHex(raw, stage),
		Fields:    fields,
		IsError:   isErr || forceErr,
	})
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      s.ListenAddr(),
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	sessViews := make([]ClientSessionView, 0, len(s.sessions))
	for _, ss := range s.sessions {
		ss.stateMu.Lock()
		pfLabel := ss.pf.ShortLabel()
		encName := EncodingName(ss.preferredEnc)
		ss.stateMu.Unlock()
		sessViews = append(sessViews, ClientSessionView{
			ID:           ss.id,
			RemoteAddr:   ss.peer,
			ProtoVersion: fmt.Sprintf("3.%d", ss.protoMinor),
			SecurityType: shortSecName(ss.secType),
			Shared:       ss.shared,
			PixelFormat:  pfLabel,
			PreferredEnc: encName,
			FramesSent:   ss.framesSent.Load(),
			RectsSent:    ss.rectsSent.Load(),
			KeyEvents:    ss.keyEvents.Load(),
			PtrEvents:    ss.ptrEvents.Load(),
			ConnectedAt:  ss.connectedAt.Format("15:04:05"),
			DurationSec:  int64(time.Since(ss.connectedAt).Seconds()),
		})
	}
	s.mu.RUnlock()
	sort.Slice(sessViews, func(i, j int) bool { return sessViews[i].ID < sessViews[j].ID })

	w, h := s.fb.Size()
	rawEq := s.rawEquivB.Load()
	wireB := s.wirePixB.Load()
	ratio := 1.0
	if wireB > 0 && rawEq > 0 {
		ratio = float64(rawEq) / float64(wireB)
	}
	encStats := []EncodingStat{
		{Name: "ZRLE", Rects: s.encZRLERects.Load(), Bytes: s.encZRLEBytes.Load()},
		{Name: "Hextile", Rects: s.encHexRects.Load(), Bytes: s.encHexBytes.Load()},
		{Name: "CopyRect", Rects: s.encCopyRects.Load(), Bytes: s.encCopyBytes.Load()},
		{Name: "RRE", Rects: s.encRRERects.Load(), Bytes: s.encRREBytes.Load()},
		{Name: "Raw", Rects: s.encRawRects.Load(), Bytes: s.encRawBytes.Load()},
		{Name: "DesktopSize", Rects: s.encDesktopRects.Load(), Bytes: s.encDesktopRects.Load() * 12},
		{Name: "Cursor", Rects: s.encCursorRects.Load(), Bytes: 0},
	}

	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"config":     s.GetConfig(),
		"conns":      conns,
		"sessions":   sessViews,
		"fbWidth":    w,
		"fbHeight":   h,
		"encStats":   encStats,
		"stats": map[string]any{
			"startedAt":     st.StartedAt,
			"uptimeSec":     st.UptimeSec,
			"activeConns":   st.ActiveConns,
			"totalRx":       st.TotalRx,
			"totalTx":       st.TotalTx,
			"rxBytes":       st.RxBytes,
			"txBytes":       st.TxBytes,
			"totalErrors":   st.TotalErrors,
			"droppedFrames": st.DroppedFrames,
			"rejectedConns": st.RejectedConns,
			"faultHits":     st.FaultHits,
			"lastSummary":   st.LastSummary,
			"authOkCount":   s.authOKCnt.Load(),
			"authFailCount": s.authFailCnt.Load(),
			"framesSent":    s.framesSent.Load(),
			"rectsSent":     s.rectsSent.Load(),
			"keyEvents":     s.keyCnt.Load(),
			"ptrEvents":     s.ptrCnt.Load(),
			"cutTextEvents": s.cutCnt.Load(),
			"bellCount":     s.bellCnt.Load(),
			"compRatio":     ratio,
		},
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
	s.host.Emit("vnc:data", s.SnapshotMap())
}

func c2sStage(msgType byte) string {
	switch msgType {
	case MsgC2SSetPixelFormat:
		return "c2s_set_pf"
	case MsgC2SSetEncodings:
		return "c2s_set_enc"
	case MsgC2SFramebufferUpdateRequest:
		return "c2s_fb_req"
	case MsgC2SKeyEvent:
		return "c2s_key"
	case MsgC2SPointerEvent:
		return "c2s_ptr"
	case MsgC2SClientCutText:
		return "c2s_cut"
	default:
		return "ext"
	}
}

func shortSecName(t byte) string {
	switch t {
	case SecNone:
		return "None"
	case SecVNCAuth:
		return "VNCAuth"
	default:
		return fmt.Sprintf("Type(%d)", t)
	}
}

func sleepStop(d time.Duration, stopCh <-chan struct{}) bool {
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

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
