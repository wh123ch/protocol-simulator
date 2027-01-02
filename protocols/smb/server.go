package smb

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type smbOpenHandle struct {
	fid           FileID
	treeID        uint32
	shareName     string
	shareRoot     string
	relPath       string
	fullPath      string
	isDir         bool
	isIPC         bool
	readOnly      bool
	deleteOnClose bool
	file          *os.File
	dirListed     bool
	dirCursor     int
	dirPattern    string
}

type smbTree struct {
	treeID    uint32
	shareName string
	rootDir   string
	readOnly  bool
	isIPC     bool
}

type smbSession struct {
	sessionID uint64
	remote    string
	user      string
	domain    string
	isGuest   bool
	isNull    bool
	authed    bool
	ntlm      *ntlmServer
	trees     map[uint32]*smbTree
	handles   map[FileID]*smbOpenHandle
}

type smbConnState struct {
	connID      string
	conn        net.Conn
	remote      string
	writeMu     sync.Mutex
	mu          sync.Mutex
	dialect     uint16
	negotiated  bool
	pendingAuth map[uint64]*smbSession
	sessions    map[uint64]*smbSession
}

func (cs *smbConnState) closeAllLocked() {
	for _, sess := range cs.sessions {
		closeSessionHandles(sess)
	}
	cs.sessions = make(map[uint64]*smbSession)
	cs.pendingAuth = make(map[uint64]*smbSession)
}

func closeSessionHandles(sess *smbSession) {
	for _, h := range sess.handles {
		if h.file != nil {
			_ = h.file.Close()
			h.file = nil
		}
		if h.deleteOnClose && !h.isIPC && h.relPath != "" && !h.readOnly {
			_ = os.Remove(h.fullPath)
		}
	}
	sess.handles = make(map[FileID]*smbOpenHandle)
	sess.trees = make(map[uint32]*smbTree)
}

// Server implements a plaintext SMB 2.0.2–3.1.1 (MS-SMB2) file server.
type Server struct {
	host       core.Host
	gov        *core.ServerGov
	serverGUID [16]byte

	mu          sync.RWMutex
	cfg         ServerConfig
	running     bool
	ln          net.Listener
	rawConns    map[string]net.Conn
	connStates  map[string]*smbConnState
	stopCh      chan struct{}
	wg          sync.WaitGroup
	nextConnSeq atomic.Uint64
	nextSessID  atomic.Uint64
	nextTreeID  atomic.Uint32
	nextFileID  atomic.Uint64
	lastEmitAt  atomic.Int64

	totalCmds atomic.Uint64
	errCount  atomic.Uint64
	authOK    atomic.Uint64
	authFail  atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		cfg:        cfg,
		rawConns:   make(map[string]net.Conn),
		connStates: make(map[string]*smbConnState),
	}
	_, _ = rand.Read(s.serverGUID[:])
	return s
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Shares = append([]ShareConfig(nil), s.cfg.Shares...)
	cp.Users = append([]UserConfig(nil), s.cfg.Users...)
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
	}
	s.cfg = cfg
	s.mu.Unlock()
	for _, sh := range cfg.Shares {
		if sh.Path != "" {
			_ = os.MkdirAll(sh.Path, 0o755)
		}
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
		return errors.New(core.Tr("SMB2/3 服务端已在运行", "SMB2/3 server is already running"))
	}
	s.mu.Unlock()

	for _, sh := range cfg.Shares {
		if sh.Path != "" {
			_ = EnsureDemoFiles(sh.Path)
		}
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("SMB2/3 监听 %s 失败: %v", "SMB2/3 listen on %s failed: %v"), addr, err), true)
		return err
	}

	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.ln = ln
	s.rawConns = make(map[string]net.Conn)
	s.connStates = make(map[string]*smbConnState)
	s.stopCh = stopCh
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln, stopCh)
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("SMB2/3 服务启动: %s (最高方言=%s, Guest=%v, 共享数=%d, 纯明文无加密/签名强制)", "SMB2/3 server started: %s (maxDialect=%s, guest=%v, shares=%d, plaintext)"),
		s.ListenAddr(), cfg.MaxDialect, cfg.AllowGuest, len(cfg.Shares)), false)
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
	for _, c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[string]net.Conn)
	s.connStates = make(map[string]*smbConnState)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("SMB2/3 服务已停止", "SMB2/3 server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.totalCmds.Store(0)
	s.errCount.Store(0)
	s.authOK.Store(0)
	s.authFail.Store(0)
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		remote := c.RemoteAddr().String()
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		allowed, reason := s.gov.CheckTCPAccept(remote)
		if !allowed {
			s.mu.Unlock()
			_ = c.Close()
			s.logSys("CONNECT", core.Tr("拒绝连接: ", "Connection rejected: ")+reason, true)
			s.emitData(false)
			continue
		}
		connID := fmt.Sprintf("smb-%d", s.nextConnSeq.Add(1))
		cs := &smbConnState{
			connID:      connID,
			conn:        c,
			remote:      remote,
			pendingAuth: make(map[uint64]*smbSession),
			sessions:    make(map[uint64]*smbSession),
		}
		s.rawConns[connID] = c
		s.connStates[connID] = cs
		s.gov.RegisterConn(connID, remote, "SMB2/3 (未协商)", func() { _ = c.Close() })
		s.wg.Add(1)
		s.mu.Unlock()

		s.logSys("CONNECT", fmt.Sprintf(core.Tr("TCP 客户端已连接: %s", "TCP client connected: %s"), remote), false)
		s.emitData(false)
		go s.serveConn(cs, stopCh)
	}
}

func (s *Server) serveConn(cs *smbConnState, stopCh <-chan struct{}) {
	defer func() {
		cs.mu.Lock()
		cs.closeAllLocked()
		cs.mu.Unlock()

		s.mu.Lock()
		delete(s.rawConns, cs.connID)
		delete(s.connStates, cs.connID)
		s.mu.Unlock()

		s.gov.UnregisterConn(cs.connID)
		_ = cs.conn.Close()
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TCP 客户端已断开: %s", "TCP client disconnected: %s"), cs.remote), false)
		s.emitData(false)
		s.wg.Done()
	}()

	for {
		payload, rawFramed, err := ReadNetBIOS(cs.conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				if errors.Is(err, io.EOF) {
					return
				}
				// Log framing errors if socket wasn't simply closed cleanly.
				if len(rawFramed) > 0 {
					s.gov.IncError()
					s.logFrame(core.DirRX, cs.remote, rawFramed)
				}
				return
			}
		}

		s.gov.IncRx(len(rawFramed))
		s.gov.TouchConn(cs.connID, len(rawFramed), 0, false)
		s.logFrame(core.DirRX, cs.remote, rawFramed)

		parts, splitErr := SplitCompound(payload)
		if splitErr != nil {
			s.gov.IncError()
			s.errCount.Add(1)
			continue
		}

		var responses [][]byte
		var lastSID uint64
		var lastTID uint32
		var lastFID FileID
		var shouldClose bool
		var mutateAction string

		for _, reqPkt := range parts {
			hdr, derr := DecodeHeader(reqPkt)
			if derr != nil {
				s.gov.IncError()
				s.errCount.Add(1)
				continue
			}
			s.totalCmds.Add(1)

			// Inherit SessionID/TreeID in related compound operations (MS-SMB2 §3.3.5.2.7).
			if hdr.IsRelated() {
				if hdr.SessionID == 0 {
					hdr.SessionID = lastSID
				}
				if hdr.TreeID == 0 {
					hdr.TreeID = lastTID
				}
			}

			cmdName := CommandName(hdr.Command)
			targetHint := s.extractTargetHint(cs, hdr, reqPkt[SMB2HeaderSize:])

			// Global response delay.
			if gd := s.gov.ResponseDelay(); gd > 0 {
				if !sleepInterruptible(gd, stopCh) {
					return
				}
			}

			// Disabled op check.
			if s.gov.IsOpDisabled(cmdName) {
				s.errCount.Add(1)
				responses = append(responses, s.errPkt(hdr, StatusNotSupported))
				continue
			}

			// Fault injection evaluation.
			if fault, hit := s.gov.MatchFault(cmdName, targetHint); hit {
				switch fault.Action {
				case core.FaultDrop:
					s.gov.IncDropped()
					continue
				case core.FaultDisconnect:
					shouldClose = true
					continue
				case core.FaultDelay:
					if !sleepInterruptible(fault.Delay, stopCh) {
						return
					}
				case core.FaultErrorCode:
					code := parseNTStatusOverride(fault.ErrorCode)
					s.errCount.Add(1)
					responses = append(responses, s.errPkt(hdr, code))
					continue
				case core.FaultCorruptChecksum, core.FaultTruncate:
					mutateAction = fault.Action
				}
			}

			respPkt, newSID, newTID, newFID := s.dispatchCommand(cs, hdr, reqPkt, lastFID)
			if respPkt != nil {
				responses = append(responses, respPkt)
			}
			if newSID != 0 {
				lastSID = newSID
			} else if hdr.SessionID != 0 {
				lastSID = hdr.SessionID
			}
			if newTID != 0 {
				lastTID = newTID
			} else if hdr.TreeID != 0 {
				lastTID = hdr.TreeID
			}
			if newFID != (FileID{}) {
				lastFID = newFID
			}
		}

		if len(responses) > 0 {
			framed := FrameNetBIOS(JoinCompound(responses))
			if mutateAction != "" {
				framed = core.ApplyFrameFault(mutateAction, framed)
			}
			cs.writeMu.Lock()
			_ = cs.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, werr := cs.conn.Write(framed)
			cs.writeMu.Unlock()
			if werr != nil {
				s.gov.IncError()
				return
			}
			s.gov.IncTx(len(framed))
			s.gov.TouchConn(cs.connID, 0, len(framed), false)
			s.logFrame(core.DirTX, cs.remote, framed)
		}
		if shouldClose {
			return
		}
	}
}

func (s *Server) extractTargetHint(cs *smbConnState, hdr Header, body []byte) string {
	if hdr.Command == CmdCreate && len(body) >= 48 {
		no := int(binary.LittleEndian.Uint16(body[44:46])) - SMB2HeaderSize
		nl := int(binary.LittleEndian.Uint16(body[46:48]))
		if no >= 0 && nl > 0 && no+nl <= len(body) {
			return decodeUTF16LE(body[no : no+nl])
		}
	}
	if hdr.Command == CmdTreeConnect && len(body) >= 8 {
		po := int(binary.LittleEndian.Uint16(body[4:6])) - SMB2HeaderSize
		pl := int(binary.LittleEndian.Uint16(body[6:8]))
		if po >= 0 && pl > 0 && po+pl <= len(body) {
			return decodeUTF16LE(body[po : po+pl])
		}
	}
	return cs.remote
}

func parseNTStatusOverride(raw string) uint32 {
	r := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(raw, "0x"), "0X"))
	if r == "" {
		return StatusAccessDenied
	}
	v, err := strconv.ParseUint(r, 16, 32)
	if err != nil {
		return StatusAccessDenied
	}
	return uint32(v)
}

func (s *Server) errPkt(reqHdr Header, status uint32) []byte {
	rh := Header{
		CreditCharge: maxU16(reqHdr.CreditCharge, 1),
		Status:       status,
		Command:      reqHdr.Command,
		Credits:      maxU16(reqHdr.Credits, 1),
		Flags:        FlagServerToRedir,
		MessageID:    reqHdr.MessageID,
		TreeID:       reqHdr.TreeID,
		SessionID:    reqHdr.SessionID,
	}
	if reqHdr.IsRelated() {
		rh.Flags |= FlagRelatedOps
	}
	return BuildPacket(rh, ErrorResponseBody())
}

func (s *Server) okPkt(reqHdr Header, status uint32, body []byte) []byte {
	rh := Header{
		CreditCharge: maxU16(reqHdr.CreditCharge, 1),
		Status:       status,
		Command:      reqHdr.Command,
		Credits:      maxU16(reqHdr.Credits, 32),
		Flags:        FlagServerToRedir,
		MessageID:    reqHdr.MessageID,
		TreeID:       reqHdr.TreeID,
		SessionID:    reqHdr.SessionID,
	}
	if reqHdr.IsRelated() {
		rh.Flags |= FlagRelatedOps
	}
	return BuildPacket(rh, body)
}

func (s *Server) dispatchCommand(cs *smbConnState, hdr Header, reqPkt []byte, prevFID FileID) ([]byte, uint64, uint32, FileID) {
	body := reqPkt[SMB2HeaderSize:]
	cfg := s.GetConfig()

	switch hdr.Command {
	case CmdNegotiate:
		return s.handleNegotiate(cs, cfg, hdr, reqPkt, body), 0, 0, FileID{}
	case CmdSessionSetup:
		pkt, sid := s.handleSessionSetup(cs, cfg, hdr, reqPkt, body)
		return pkt, sid, 0, FileID{}
	case CmdLogoff:
		return s.handleLogoff(cs, hdr), 0, 0, FileID{}
	case CmdTreeConnect:
		pkt, tid := s.handleTreeConnect(cs, cfg, hdr, reqPkt, body)
		return pkt, 0, tid, FileID{}
	case CmdTreeDisconnect:
		return s.handleTreeDisconnect(cs, hdr), 0, 0, FileID{}
	case CmdCreate:
		pkt, fid := s.handleCreate(cs, hdr, reqPkt, body)
		return pkt, 0, 0, fid
	case CmdClose:
		return s.handleClose(cs, hdr, body, prevFID), 0, 0, FileID{}
	case CmdFlush:
		return s.handleFlush(cs, hdr, body, prevFID), 0, 0, FileID{}
	case CmdRead:
		return s.handleRead(cs, cfg, hdr, body, prevFID), 0, 0, FileID{}
	case CmdWrite:
		return s.handleWrite(cs, cfg, hdr, reqPkt, body, prevFID), 0, 0, FileID{}
	case CmdEcho:
		return s.okPkt(hdr, StatusSuccess, EncodeLogoffOrEchoBody()), 0, 0, FileID{}
	case CmdQueryDirectory:
		return s.handleQueryDirectory(cs, hdr, reqPkt, body, prevFID), 0, 0, FileID{}
	case CmdQueryInfo:
		return s.handleQueryInfo(cs, hdr, body, prevFID), 0, 0, FileID{}
	case CmdSetInfo:
		return s.handleSetInfo(cs, hdr, reqPkt, body, prevFID), 0, 0, FileID{}
	case CmdCancel:
		// No response sent for SMB2 CANCEL.
		return nil, 0, 0, FileID{}
	default:
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusNotSupported), 0, 0, FileID{}
	}
}

func (s *Server) handleNegotiate(cs *smbConnState, cfg ServerConfig, hdr Header, reqPkt, body []byte) []byte {
	if len(body) < 36 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter)
	}
	cnt := int(binary.LittleEndian.Uint16(body[2:4]))
	if cnt <= 0 || 36+cnt*2 > len(body) {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter)
	}
	allowed := cfg.allowedDialects()
	allowedMap := make(map[uint16]bool, len(allowed))
	for _, d := range allowed {
		allowedMap[d] = true
	}
	var chosen uint16
	for i := 0; i < cnt; i++ {
		d := binary.LittleEndian.Uint16(body[36+i*2 : 38+i*2])
		if allowedMap[d] && d > chosen {
			chosen = d
		}
	}
	if chosen == 0 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusNotSupported)
	}

	var respCtxs []NegotiateContext
	if chosen == Dialect311 {
		var salt [32]byte
		_, _ = rand.Read(salt[:])
		respCtxs = append(respCtxs, EncodePreauthContext(salt[:]))
	}

	caps := CapLargeMTU
	secMode := SecModeSigningEnabled
	cs.mu.Lock()
	cs.dialect = chosen
	cs.negotiated = true
	cs.mu.Unlock()
	s.gov.SetConnIdentity(cs.connID, fmt.Sprintf("%s (未认证)", DialectName(chosen)))

	respBody := EncodeNegotiateResp(chosen, secMode, s.serverGUID, caps, uint32(cfg.MaxReadWrite), spnegoNegHints(), respCtxs)
	return s.okPkt(hdr, StatusSuccess, respBody)
}

func (s *Server) handleSessionSetup(cs *smbConnState, cfg ServerConfig, hdr Header, reqPkt, body []byte) ([]byte, uint64) {
	if len(body) < 24 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter), 0
	}
	secOff := int(binary.LittleEndian.Uint16(body[12:14]))
	secLen := int(binary.LittleEndian.Uint16(body[14:16]))
	var secBlob []byte
	if secLen > 0 {
		if secOff < SMB2HeaderSize || secOff+secLen > len(reqPkt) {
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusInvalidParameter), 0
		}
		secBlob = reqPkt[secOff : secOff+secLen]
	}

	// Empty token -> Guest/anonymous if allowed.
	if len(secBlob) == 0 {
		if !cfg.AllowGuest {
			s.authFail.Add(1)
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusLogonFailure), 0
		}
		sid := s.nextSessID.Add(1)
		sess := &smbSession{
			sessionID: sid,
			remote:    cs.remote,
			user:      "Guest",
			domain:    cfg.Domain,
			isGuest:   true,
			authed:    true,
			trees:     make(map[uint32]*smbTree),
			handles:   make(map[FileID]*smbOpenHandle),
		}
		cs.mu.Lock()
		cs.sessions[sid] = sess
		dialect := cs.dialect
		cs.mu.Unlock()
		s.authOK.Add(1)
		s.gov.SetConnIdentity(cs.connID, fmt.Sprintf("%s | Guest", DialectName(dialect)))
		rh := hdr
		rh.SessionID = sid
		return s.okPkt(rh, StatusSuccess, EncodeSessionSetupResp(SessionFlagIsGuest, nil)), sid
	}

	ntlmTok, _, wrapped := extractNTLMToken(secBlob)
	if len(ntlmTok) < 12 {
		// Client sent bare SPNEGO NegTokenInit without mechToken? Treat as Guest if enabled.
		if cfg.AllowGuest {
			sid := s.nextSessID.Add(1)
			sess := &smbSession{
				sessionID: sid,
				remote:    cs.remote,
				user:      "Guest",
				domain:    cfg.Domain,
				isGuest:   true,
				authed:    true,
				trees:     make(map[uint32]*smbTree),
				handles:   make(map[FileID]*smbOpenHandle),
			}
			cs.mu.Lock()
			cs.sessions[sid] = sess
			dialect := cs.dialect
			cs.mu.Unlock()
			s.authOK.Add(1)
			s.gov.SetConnIdentity(cs.connID, fmt.Sprintf("%s | Guest", DialectName(dialect)))
			rh := hdr
			rh.SessionID = sid
			return s.okPkt(rh, StatusSuccess, EncodeSessionSetupResp(SessionFlagIsGuest, nil)), sid
		}
		s.authFail.Add(1)
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusLogonFailure), 0
	}

	msgType := binary.LittleEndian.Uint32(ntlmTok[8:12])
	switch msgType {
	case ntlmTypeNegotiate:
		sid := hdr.SessionID
		if sid == 0 {
			sid = s.nextSessID.Add(1)
		}
		ns := &ntlmServer{targetName: cfg.Domain, computer: cfg.ServerName}
		cmsg, err := ns.buildChallenge(ntlmTok)
		if err != nil {
			s.authFail.Add(1)
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusLogonFailure), 0
		}
		sess := &smbSession{
			sessionID: sid,
			remote:    cs.remote,
			ntlm:      ns,
			trees:     make(map[uint32]*smbTree),
			handles:   make(map[FileID]*smbOpenHandle),
		}
		cs.mu.Lock()
		cs.pendingAuth[sid] = sess
		cs.mu.Unlock()
		respBlob := cmsg
		if wrapped {
			respBlob = spnegoWrapResp(spnegoAcceptIncomplete, true, cmsg)
		}
		rh := hdr
		rh.SessionID = sid
		return s.okPkt(rh, StatusMoreProcessingRequired, EncodeSessionSetupResp(0, respBlob)), sid

	case ntlmTypeAuthenticate:
		sid := hdr.SessionID
		cs.mu.Lock()
		sess := cs.pendingAuth[sid]
		delete(cs.pendingAuth, sid)
		dialect := cs.dialect
		cs.mu.Unlock()
		if sess == nil || sess.ntlm == nil {
			s.authFail.Add(1)
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusLogonFailure), 0
		}

		res, err := sess.ntlm.authenticate(ntlmTok, func(user string) (string, bool) {
			for _, u := range cfg.Users {
				if u.Enabled && strings.EqualFold(u.Username, user) {
					return u.Password, true
				}
			}
			return "", false
		})
		if err != nil {
			s.authFail.Add(1)
			s.errCount.Add(1)
			rej := spnegoWrapResp(spnegoReject, false, nil)
			if !wrapped {
				rej = nil
			}
			return s.okPkt(hdr, StatusLogonFailure, EncodeSessionSetupResp(0, rej)), 0
		}

		var sflags uint16
		if res.IsAnonymous {
			if !cfg.AllowGuest {
				s.authFail.Add(1)
				s.errCount.Add(1)
				return s.errPkt(hdr, StatusLogonFailure), 0
			}
			sflags = SessionFlagIsNull
			sess.user = "Anonymous"
			sess.isNull = true
		} else {
			sess.user = res.Username
			sess.domain = res.Domain
		}
		sess.authed = true
		sess.ntlm = nil
		cs.mu.Lock()
		cs.sessions[sid] = sess
		cs.mu.Unlock()
		s.authOK.Add(1)
		s.gov.SetConnIdentity(cs.connID, fmt.Sprintf("%s | %s", DialectName(dialect), sess.user))

		var okBlob []byte
		if wrapped {
			okBlob = spnegoWrapResp(spnegoAcceptCompleted, false, nil)
		}
		rh := hdr
		rh.SessionID = sid
		return s.okPkt(rh, StatusSuccess, EncodeSessionSetupResp(sflags, okBlob)), sid

	default:
		s.authFail.Add(1)
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusLogonFailure), 0
	}
}

func (s *Server) getSession(cs *smbConnState, sid uint64) *smbSession {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	sess := cs.sessions[sid]
	if sess != nil && sess.authed {
		return sess
	}
	return nil
}

func (s *Server) handleLogoff(cs *smbConnState, hdr Header) []byte {
	cs.mu.Lock()
	sess := cs.sessions[hdr.SessionID]
	delete(cs.sessions, hdr.SessionID)
	cs.mu.Unlock()
	if sess != nil {
		closeSessionHandles(sess)
	}
	return s.okPkt(hdr, StatusSuccess, EncodeLogoffOrEchoBody())
}

func (s *Server) handleTreeConnect(cs *smbConnState, cfg ServerConfig, hdr Header, reqPkt, body []byte) ([]byte, uint32) {
	sess := s.getSession(cs, hdr.SessionID)
	if sess == nil {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusUserSessionDeleted), 0
	}
	if len(body) < 8 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter), 0
	}
	po := int(binary.LittleEndian.Uint16(body[4:6]))
	pl := int(binary.LittleEndian.Uint16(body[6:8]))
	if po < SMB2HeaderSize || pl == 0 || po+pl > len(reqPkt) {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusBadNetworkName), 0
	}
	unc := decodeUTF16LE(reqPkt[po : po+pl])
	name := extractShareName(unc)
	if strings.EqualFold(name, "IPC$") {
		tid := s.nextTreeID.Add(1)
		cs.mu.Lock()
		sess.trees[tid] = &smbTree{treeID: tid, shareName: "IPC$", isIPC: true, readOnly: true}
		cs.mu.Unlock()
		rh := hdr
		rh.TreeID = tid
		return s.okPkt(rh, StatusSuccess, EncodeTreeConnectResp(ShareTypePipe, 0, 0, AccessMaximalPipe)), tid
	}

	var matched *ShareConfig
	for i := range cfg.Shares {
		if strings.EqualFold(cfg.Shares[i].Name, name) {
			matched = &cfg.Shares[i]
			break
		}
	}
	if matched == nil {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusBadNetworkName), 0
	}
	_ = os.MkdirAll(matched.Path, 0o755)
	tid := s.nextTreeID.Add(1)
	cs.mu.Lock()
	sess.trees[tid] = &smbTree{
		treeID:    tid,
		shareName: matched.Name,
		rootDir:   matched.Path,
		readOnly:  matched.ReadOnly,
	}
	cs.mu.Unlock()
	access := AccessMaximalDisk
	if matched.ReadOnly {
		access = AccessMaximalRead
	}
	rh := hdr
	rh.TreeID = tid
	return s.okPkt(rh, StatusSuccess, EncodeTreeConnectResp(ShareTypeDisk, 0, 0, access)), tid
}

func (s *Server) handleTreeDisconnect(cs *smbConnState, hdr Header) []byte {
	sess := s.getSession(cs, hdr.SessionID)
	if sess == nil {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusUserSessionDeleted)
	}
	cs.mu.Lock()
	delete(sess.trees, hdr.TreeID)
	for fid, h := range sess.handles {
		if h.treeID == hdr.TreeID {
			if h.file != nil {
				_ = h.file.Close()
			}
			delete(sess.handles, fid)
		}
	}
	cs.mu.Unlock()
	return s.okPkt(hdr, StatusSuccess, EncodeLogoffOrEchoBody())
}

func (s *Server) handleCreate(cs *smbConnState, hdr Header, reqPkt, body []byte) ([]byte, FileID) {
	sess := s.getSession(cs, hdr.SessionID)
	if sess == nil {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusUserSessionDeleted), FileID{}
	}
	cs.mu.Lock()
	tree := sess.trees[hdr.TreeID]
	cs.mu.Unlock()
	if tree == nil {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusNetworkNameDeleted), FileID{}
	}
	if len(body) < 56 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter), FileID{}
	}
	desiredAccess := binary.LittleEndian.Uint32(body[24:28])
	disposition := binary.LittleEndian.Uint32(body[36:40])
	options := binary.LittleEndian.Uint32(body[40:44])
	nameOff := int(binary.LittleEndian.Uint16(body[44:46]))
	nameLen := int(binary.LittleEndian.Uint16(body[46:48]))
	rawName := ""
	if nameLen > 0 {
		if nameOff < SMB2HeaderSize || nameOff+nameLen > len(reqPkt) {
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusObjectNameInvalid), FileID{}
		}
		rawName = decodeUTF16LE(reqPkt[nameOff : nameOff+nameLen])
	}

	if tree.isIPC {
		fid := FileID{Persistent: s.nextFileID.Add(1), Volatile: uint64(hdr.TreeID)}
		cs.mu.Lock()
		sess.handles[fid] = &smbOpenHandle{fid: fid, treeID: tree.treeID, shareName: "IPC$", relPath: rawName, isIPC: true}
		cs.mu.Unlock()
		now := time.Now()
		return s.okPkt(hdr, StatusSuccess, EncodeCreateResp(CreateActionOpened, now, now, now, now, 0, 0, FileAttrNormal, fid)), fid
	}

	rel, fullPath, err := safeJoin(tree.rootDir, rawName)
	if err != nil {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusObjectNameInvalid), FileID{}
	}

	wantWrite := disposition == FileCreate || disposition == FileSupersede || disposition == FileOverwrite || disposition == FileOverwriteIf ||
		disposition == FileOpenIf || desiredAccess&(AccessWriteData|AccessAppendData|AccessDelete|AccessGenericWrite|AccessGenericAll) != 0 ||
		options&CreateOptDeleteOnClose != 0
	if tree.readOnly && wantWrite {
		// Opening existing file with FileOpen and read-only access succeeds; explicit mutations fail.
		if disposition != FileOpen || options&CreateOptDeleteOnClose != 0 {
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusAccessDenied), FileID{}
		}
	}

	wantDir := options&CreateOptDirectoryFile != 0
	wantNonDir := options&CreateOptNonDirectoryFile != 0
	fi, statErr := os.Stat(fullPath)
	exists := statErr == nil
	action := CreateActionOpened

	if wantDir {
		if exists {
			if !fi.IsDir() {
				s.errCount.Add(1)
				return s.errPkt(hdr, StatusNotADirectory), FileID{}
			}
			if disposition == FileCreate {
				s.errCount.Add(1)
				return s.errPkt(hdr, StatusObjectNameCollision), FileID{}
			}
		} else {
			if disposition == FileOpen || disposition == FileOverwrite {
				s.errCount.Add(1)
				return s.errPkt(hdr, StatusObjectNameNotFound), FileID{}
			}
			if tree.readOnly {
				s.errCount.Add(1)
				return s.errPkt(hdr, StatusAccessDenied), FileID{}
			}
			if err := os.Mkdir(fullPath, 0o755); err != nil {
				s.errCount.Add(1)
				return s.errPkt(hdr, mapOSError(err)), FileID{}
			}
			action = CreateActionCreated
			fi, _ = os.Stat(fullPath)
		}
	} else {
		if exists && fi.IsDir() {
			if wantNonDir {
				s.errCount.Add(1)
				return s.errPkt(hdr, StatusFileIsADirectory), FileID{}
			}
			// Opening a directory without CreateOptDirectoryFile (common for listing share root).
			wantDir = true
		} else {
			switch disposition {
			case FileOpen:
				if !exists {
					s.errCount.Add(1)
					return s.errPkt(hdr, mapOSError(statErr)), FileID{}
				}
			case FileCreate:
				if exists {
					s.errCount.Add(1)
					return s.errPkt(hdr, StatusObjectNameCollision), FileID{}
				}
				if tree.readOnly {
					s.errCount.Add(1)
					return s.errPkt(hdr, StatusAccessDenied), FileID{}
				}
				f, cerr := os.OpenFile(fullPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o644)
				if cerr != nil {
					s.errCount.Add(1)
					return s.errPkt(hdr, mapOSError(cerr)), FileID{}
				}
				_ = f.Close()
				action = CreateActionCreated
			case FileOpenIf:
				if !exists {
					if tree.readOnly {
						s.errCount.Add(1)
						return s.errPkt(hdr, StatusAccessDenied), FileID{}
					}
					f, cerr := os.OpenFile(fullPath, os.O_CREATE|os.O_RDWR, 0o644)
					if cerr != nil {
						s.errCount.Add(1)
						return s.errPkt(hdr, mapOSError(cerr)), FileID{}
					}
					_ = f.Close()
					action = CreateActionCreated
				}
			case FileOverwrite:
				if !exists {
					s.errCount.Add(1)
					return s.errPkt(hdr, StatusObjectNameNotFound), FileID{}
				}
				if tree.readOnly {
					s.errCount.Add(1)
					return s.errPkt(hdr, StatusAccessDenied), FileID{}
				}
				if err := os.Truncate(fullPath, 0); err != nil {
					s.errCount.Add(1)
					return s.errPkt(hdr, mapOSError(err)), FileID{}
				}
				action = CreateActionOverwritten
			case FileSupersede, FileOverwriteIf:
				if tree.readOnly {
					s.errCount.Add(1)
					return s.errPkt(hdr, StatusAccessDenied), FileID{}
				}
				f, cerr := os.OpenFile(fullPath, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o644)
				if cerr != nil {
					s.errCount.Add(1)
					return s.errPkt(hdr, mapOSError(cerr)), FileID{}
				}
				_ = f.Close()
				if exists {
					if disposition == FileSupersede {
						action = CreateActionSuperseded
					} else {
						action = CreateActionOverwritten
					}
				} else {
					action = CreateActionCreated
				}
			default:
				s.errCount.Add(1)
				return s.errPkt(hdr, StatusInvalidParameter), FileID{}
			}
			fi, statErr = os.Stat(fullPath)
			if statErr != nil {
				s.errCount.Add(1)
				return s.errPkt(hdr, mapOSError(statErr)), FileID{}
			}
		}
	}

	var f *os.File
	if !wantDir {
		flags := os.O_RDONLY
		if !tree.readOnly {
			flags = os.O_RDWR
		}
		var oerr error
		f, oerr = os.OpenFile(fullPath, flags, 0o644)
		if oerr != nil && !tree.readOnly {
			f, oerr = os.OpenFile(fullPath, os.O_RDONLY, 0o644)
		}
		if oerr != nil {
			s.errCount.Add(1)
			return s.errPkt(hdr, mapOSError(oerr)), FileID{}
		}
	}

	fid := FileID{Persistent: s.nextFileID.Add(1), Volatile: uint64(hdr.TreeID)}
	h := &smbOpenHandle{
		fid:           fid,
		treeID:        tree.treeID,
		shareName:     tree.shareName,
		shareRoot:     tree.rootDir,
		relPath:       rel,
		fullPath:      fullPath,
		isDir:         wantDir,
		readOnly:      tree.readOnly,
		deleteOnClose: options&CreateOptDeleteOnClose != 0,
		file:          f,
	}
	cs.mu.Lock()
	sess.handles[fid] = h
	cs.mu.Unlock()

	mt := fi.ModTime()
	sz := uint64(0)
	if !wantDir && fi.Size() > 0 {
		sz = uint64(fi.Size())
	}
	return s.okPkt(hdr, StatusSuccess, EncodeCreateResp(action, mt, mt, mt, mt, allocSizeFor(sz), sz, fileInfoToAttrs(fi), fid)), fid
}

func (s *Server) lookupHandle(cs *smbConnState, hdr Header, rawFID []byte, prevFID FileID) (*smbSession, *smbOpenHandle, uint32) {
	sess := s.getSession(cs, hdr.SessionID)
	if sess == nil {
		return nil, nil, StatusUserSessionDeleted
	}
	fid := DecodeFileID(rawFID)
	if hdr.IsRelated() && fid.IsSentinel() {
		fid = prevFID
	}
	cs.mu.Lock()
	h := sess.handles[fid]
	cs.mu.Unlock()
	if h == nil {
		return sess, nil, StatusFileClosed
	}
	return sess, h, StatusSuccess
}

func (s *Server) handleClose(cs *smbConnState, hdr Header, body []byte, prevFID FileID) []byte {
	if len(body) < 24 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter)
	}
	sess, h, st := s.lookupHandle(cs, hdr, body[8:24], prevFID)
	if st != StatusSuccess {
		s.errCount.Add(1)
		return s.errPkt(hdr, st)
	}
	flags := binary.LittleEndian.Uint16(body[2:4])
	var mt time.Time
	var sz uint64
	var attrs uint32
	if !h.isIPC {
		if fi, err := os.Stat(h.fullPath); err == nil {
			mt = fi.ModTime()
			if !fi.IsDir() && fi.Size() > 0 {
				sz = uint64(fi.Size())
			}
			attrs = fileInfoToAttrs(fi)
		}
	}
	cs.mu.Lock()
	delete(sess.handles, h.fid)
	cs.mu.Unlock()
	if h.file != nil {
		_ = h.file.Close()
		h.file = nil
	}
	if h.deleteOnClose && !h.isIPC && !h.readOnly && h.relPath != "" {
		if err := os.Remove(h.fullPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.errCount.Add(1)
			return s.errPkt(hdr, mapOSError(err))
		}
		s.emitData(true)
	}
	return s.okPkt(hdr, StatusSuccess, EncodeCloseResp(flags, mt, mt, mt, mt, allocSizeFor(sz), sz, attrs))
}

func (s *Server) handleFlush(cs *smbConnState, hdr Header, body []byte, prevFID FileID) []byte {
	if len(body) < 24 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter)
	}
	_, h, st := s.lookupHandle(cs, hdr, body[8:24], prevFID)
	if st != StatusSuccess {
		s.errCount.Add(1)
		return s.errPkt(hdr, st)
	}
	if h.file != nil {
		_ = h.file.Sync()
	}
	return s.okPkt(hdr, StatusSuccess, EncodeLogoffOrEchoBody())
}

func (s *Server) handleRead(cs *smbConnState, cfg ServerConfig, hdr Header, body []byte, prevFID FileID) []byte {
	if len(body) < 32 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter)
	}
	_, h, st := s.lookupHandle(cs, hdr, body[16:32], prevFID)
	if st != StatusSuccess {
		s.errCount.Add(1)
		return s.errPkt(hdr, st)
	}
	if h.isDir {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusFileIsADirectory)
	}
	if h.file == nil {
		return s.errPkt(hdr, StatusEndOfFile)
	}
	reqLen := binary.LittleEndian.Uint32(body[4:8])
	offset := binary.LittleEndian.Uint64(body[8:16])
	if reqLen > uint32(cfg.MaxReadWrite) {
		reqLen = uint32(cfg.MaxReadWrite)
	}
	buf := make([]byte, reqLen)
	n, err := h.file.ReadAt(buf, int64(offset))
	if n == 0 && err != nil {
		if errors.Is(err, io.EOF) {
			return s.errPkt(hdr, StatusEndOfFile)
		}
		s.errCount.Add(1)
		return s.errPkt(hdr, mapOSError(err))
	}
	return s.okPkt(hdr, StatusSuccess, EncodeReadResp(buf[:n]))
}

func (s *Server) handleWrite(cs *smbConnState, cfg ServerConfig, hdr Header, reqPkt, body []byte, prevFID FileID) []byte {
	if len(body) < 48 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter)
	}
	_, h, st := s.lookupHandle(cs, hdr, body[16:32], prevFID)
	if st != StatusSuccess {
		s.errCount.Add(1)
		return s.errPkt(hdr, st)
	}
	if h.readOnly {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusAccessDenied)
	}
	if h.isDir || h.file == nil {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusFileIsADirectory)
	}
	dataOff := int(binary.LittleEndian.Uint16(body[2:4]))
	dataLen := int(binary.LittleEndian.Uint32(body[4:8]))
	fileOff := binary.LittleEndian.Uint64(body[8:16])
	if dataOff < SMB2HeaderSize || dataOff+dataLen > len(reqPkt) || dataLen > cfg.MaxReadWrite*4 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter)
	}
	n, err := h.file.WriteAt(reqPkt[dataOff:dataOff+dataLen], int64(fileOff))
	if err != nil {
		s.errCount.Add(1)
		return s.errPkt(hdr, mapOSError(err))
	}
	s.emitData(false)
	return s.okPkt(hdr, StatusSuccess, EncodeWriteResp(uint32(n)))
}

func (s *Server) handleQueryDirectory(cs *smbConnState, hdr Header, reqPkt, body []byte, prevFID FileID) []byte {
	if len(body) < 32 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter)
	}
	_, h, st := s.lookupHandle(cs, hdr, body[8:24], prevFID)
	if st != StatusSuccess {
		s.errCount.Add(1)
		return s.errPkt(hdr, st)
	}
	if !h.isDir {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusNotADirectory)
	}
	infoClass := body[2]
	flags := body[3]
	patOff := int(binary.LittleEndian.Uint16(body[24:26]))
	patLen := int(binary.LittleEndian.Uint16(body[26:28]))
	maxOut := binary.LittleEndian.Uint32(body[28:32])
	pattern := "*"
	if patLen > 0 && patOff >= SMB2HeaderSize && patOff+patLen <= len(reqPkt) {
		pattern = decodeUTF16LE(reqPkt[patOff : patOff+patLen])
	}

	if flags&(QDFlagRestartScans|QDFlagReopen) != 0 || !h.dirListed {
		h.dirCursor = 0
		h.dirPattern = pattern
		h.dirListed = true
	} else if pattern != "" && pattern != h.dirPattern {
		pattern = h.dirPattern
	}

	dirEntries, err := os.ReadDir(h.fullPath)
	if err != nil {
		s.errCount.Add(1)
		return s.errPkt(hdr, mapOSError(err))
	}
	sort.Slice(dirEntries, func(i, j int) bool { return strings.ToLower(dirEntries[i].Name()) < strings.ToLower(dirEntries[j].Name()) })

	var matched []DirEntry
	for _, de := range dirEntries {
		if !matchSMBWildcard(pattern, de.Name()) {
			continue
		}
		fi, ierr := de.Info()
		if ierr != nil {
			continue
		}
		rel := de.Name()
		if h.relPath != "" {
			rel = h.relPath + "/" + de.Name()
		}
		sz := uint64(0)
		if !de.IsDir() && fi.Size() > 0 {
			sz = uint64(fi.Size())
		}
		matched = append(matched, DirEntry{
			Name:    de.Name(),
			IsDir:   de.IsDir(),
			Size:    sz,
			FileID:  stableFileID64(rel),
			ModTime: fi.ModTime(),
			Attrs:   fileInfoToAttrs(fi),
		})
	}

	if h.dirCursor >= len(matched) {
		return s.errPkt(hdr, StatusNoMoreFiles)
	}
	batch := matched[h.dirCursor:]
	if flags&QDFlagReturnSingleEntry != 0 && len(batch) > 1 {
		batch = batch[:1]
	}
	buf := EncodeDirEntries(batch, infoClass, maxOut)
	// Advance cursor by how many entries actually fit.
	decoded := DecodeDirEntries(buf, infoClass)
	if len(decoded) == 0 {
		h.dirCursor = len(matched)
		return s.errPkt(hdr, StatusNoMoreFiles)
	}
	h.dirCursor += len(decoded)
	return s.okPkt(hdr, StatusSuccess, EncodeQueryDirResp(buf))
}

func (s *Server) handleQueryInfo(cs *smbConnState, hdr Header, body []byte, prevFID FileID) []byte {
	if len(body) < 40 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter)
	}
	_, h, st := s.lookupHandle(cs, hdr, body[24:40], prevFID)
	if st != StatusSuccess {
		s.errCount.Add(1)
		return s.errPkt(hdr, st)
	}
	infoType := body[2]
	infoClass := body[3]

	switch infoType {
	case InfoTypeFile:
		fi, err := os.Stat(h.fullPath)
		if err != nil {
			s.errCount.Add(1)
			return s.errPkt(hdr, mapOSError(err))
		}
		mt := fi.ModTime()
		sz := uint64(0)
		if !fi.IsDir() && fi.Size() > 0 {
			sz = uint64(fi.Size())
		}
		alloc := allocSizeFor(sz)
		attrs := fileInfoToAttrs(fi)
		switch infoClass {
		case FileBasicInformation:
			return s.okPkt(hdr, StatusSuccess, EncodeQueryInfoResp(EncodeFileBasicInfo(mt, mt, mt, mt, attrs)))
		case FileStandardInformation:
			return s.okPkt(hdr, StatusSuccess, EncodeQueryInfoResp(EncodeFileStandardInfo(alloc, sz, 1, h.deleteOnClose, fi.IsDir())))
		case FileInternalInformation:
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], stableFileID64(h.relPath))
			return s.okPkt(hdr, StatusSuccess, EncodeQueryInfoResp(b[:]))
		case FileNetworkOpenInformation:
			b := make([]byte, 56)
			binary.LittleEndian.PutUint64(b[0:8], uint64(timeToFiletime(mt)))
			binary.LittleEndian.PutUint64(b[8:16], uint64(timeToFiletime(mt)))
			binary.LittleEndian.PutUint64(b[16:24], uint64(timeToFiletime(mt)))
			binary.LittleEndian.PutUint64(b[24:32], uint64(timeToFiletime(mt)))
			binary.LittleEndian.PutUint64(b[32:40], alloc)
			binary.LittleEndian.PutUint64(b[40:48], sz)
			binary.LittleEndian.PutUint32(b[48:52], attrs)
			return s.okPkt(hdr, StatusSuccess, EncodeQueryInfoResp(b))
		case FileAllInformation:
			var out []byte
			out = append(out, EncodeFileBasicInfo(mt, mt, mt, mt, attrs)...)
			out = append(out, EncodeFileStandardInfo(alloc, sz, 1, h.deleteOnClose, fi.IsDir())...)
			var extra [32]byte // internal(8)+ea(4)+access(4)+pos(8)+mode(4)+align(4)
			binary.LittleEndian.PutUint64(extra[0:8], stableFileID64(h.relPath))
			out = append(out, extra[:]...)
			nb := encodeUTF16LE("\\" + strings.ReplaceAll(h.relPath, "/", "\\"))
			var nl [4]byte
			binary.LittleEndian.PutUint32(nl[:], uint32(len(nb)))
			out = append(out, nl[:]...)
			out = append(out, nb...)
			return s.okPkt(hdr, StatusSuccess, EncodeQueryInfoResp(out))
		default:
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusInvalidParameter)
		}

	case InfoTypeFileSystem:
		switch infoClass {
		case FileFsVolumeInformation:
			return s.okPkt(hdr, StatusSuccess, EncodeQueryInfoResp(EncodeFileFsVolumeInfo(h.shareName, 0x534D4232)))
		case FileFsSizeInformation:
			return s.okPkt(hdr, StatusSuccess, EncodeQueryInfoResp(EncodeFileFsSizeInfo(262144, 131072, 8, 512)))
		case FileFsFullSizeInformation:
			return s.okPkt(hdr, StatusSuccess, EncodeQueryInfoResp(EncodeFileFsFullSizeInfo(262144, 131072, 131072, 8, 512)))
		case FileFsDeviceInformation:
			return s.okPkt(hdr, StatusSuccess, EncodeQueryInfoResp(EncodeFileFsDeviceInfo()))
		case FileFsAttributeInformation:
			return s.okPkt(hdr, StatusSuccess, EncodeQueryInfoResp(EncodeFileFsAttributeInfo("NTFS")))
		default:
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusInvalidParameter)
		}
	default:
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusNotSupported)
	}
}

func (s *Server) handleSetInfo(cs *smbConnState, hdr Header, reqPkt, body []byte, prevFID FileID) []byte {
	if len(body) < 32 {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter)
	}
	_, h, st := s.lookupHandle(cs, hdr, body[16:32], prevFID)
	if st != StatusSuccess {
		s.errCount.Add(1)
		return s.errPkt(hdr, st)
	}
	if h.readOnly {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusAccessDenied)
	}
	infoType := body[2]
	infoClass := body[3]
	bufLen := int(binary.LittleEndian.Uint32(body[4:8]))
	bufOff := int(binary.LittleEndian.Uint16(body[8:10]))
	if bufOff < SMB2HeaderSize || bufOff+bufLen > len(reqPkt) {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusInvalidParameter)
	}
	data := reqPkt[bufOff : bufOff+bufLen]
	if infoType != InfoTypeFile {
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusNotSupported)
	}

	switch infoClass {
	case FileDispositionInformation:
		if len(data) < 1 {
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusInvalidParameter)
		}
		h.deleteOnClose = data[0] != 0
		return s.okPkt(hdr, StatusSuccess, EncodeSetInfoResp())

	case FileRenameInformation:
		if len(data) < 20 {
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusInvalidParameter)
		}
		replace := data[0] != 0
		nl := int(binary.LittleEndian.Uint32(data[16:20]))
		if 20+nl > len(data) {
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusInvalidParameter)
		}
		newRaw := decodeUTF16LE(data[20 : 20+nl])
		newRel, newFull, err := safeJoin(h.shareRoot, newRaw)
		if err != nil || newRel == "" {
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusObjectNameInvalid)
		}
		if !replace {
			if _, serr := os.Stat(newFull); serr == nil {
				s.errCount.Add(1)
				return s.errPkt(hdr, StatusObjectNameCollision)
			}
		}
		// Close open file before renaming on Windows so os.Rename succeeds reliably.
		wasOpen := h.file != nil
		if h.file != nil {
			_ = h.file.Close()
			h.file = nil
		}
		if err := os.Rename(h.fullPath, newFull); err != nil {
			if wasOpen {
				h.file, _ = os.OpenFile(h.fullPath, os.O_RDWR, 0o644)
			}
			s.errCount.Add(1)
			return s.errPkt(hdr, mapOSError(err))
		}
		h.relPath = newRel
		h.fullPath = newFull
		if wasOpen {
			h.file, _ = os.OpenFile(newFull, os.O_RDWR, 0o644)
		}
		s.emitData(true)
		return s.okPkt(hdr, StatusSuccess, EncodeSetInfoResp())

	case FileEndOfFileInformation:
		if len(data) < 8 || h.file == nil {
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusInvalidParameter)
		}
		newSize := int64(binary.LittleEndian.Uint64(data[0:8]))
		if newSize < 0 {
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusInvalidParameter)
		}
		if err := h.file.Truncate(newSize); err != nil {
			s.errCount.Add(1)
			return s.errPkt(hdr, mapOSError(err))
		}
		s.emitData(false)
		return s.okPkt(hdr, StatusSuccess, EncodeSetInfoResp())

	case FileBasicInformation:
		if len(data) < 32 {
			s.errCount.Add(1)
			return s.errPkt(hdr, StatusInvalidParameter)
		}
		atime := filetimeToTime(int64(binary.LittleEndian.Uint64(data[8:16])))
		mtime := filetimeToTime(int64(binary.LittleEndian.Uint64(data[16:24])))
		if !atime.IsZero() || !mtime.IsZero() {
			if atime.IsZero() {
				atime = mtime
			}
			if mtime.IsZero() {
				mtime = atime
			}
			_ = os.Chtimes(h.fullPath, atime, mtime)
		}
		return s.okPkt(hdr, StatusSuccess, EncodeSetInfoResp())

	default:
		s.errCount.Add(1)
		return s.errPkt(hdr, StatusNotSupported)
	}
}

func mapOSError(err error) uint32 {
	if err == nil {
		return StatusSuccess
	}
	if errors.Is(err, os.ErrNotExist) {
		return StatusObjectNameNotFound
	}
	if errors.Is(err, os.ErrExist) {
		return StatusObjectNameCollision
	}
	if errors.Is(err, os.ErrPermission) {
		return StatusAccessDenied
	}
	return StatusObjectNameNotFound
}

func maxU16(a, b uint16) uint16 {
	if a > b {
		return a
	}
	return b
}

func sleepInterruptible(d time.Duration, stopCh <-chan struct{}) bool {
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

// ==================== Server File Management ====================

func (s *Server) findShare(name string) (ShareConfig, error) {
	cfg := s.GetConfig()
	for _, sh := range cfg.Shares {
		if strings.EqualFold(sh.Name, name) {
			return sh, nil
		}
	}
	if name == "" && len(cfg.Shares) > 0 {
		return cfg.Shares[0], nil
	}
	return ShareConfig{}, fmt.Errorf(core.Tr("未找到共享 %q", "share %q not found"), name)
}

func (s *Server) ImportFile(shareName, localPath, subdir string) error {
	sh, err := s.findShare(shareName)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(localPath)
	if err != nil {
		return err
	}
	base := filepath.Base(localPath)
	targetRel := base
	if strings.TrimSpace(subdir) != "" {
		targetRel = strings.Trim(subdir, "/\\") + "/" + base
	}
	_, dst, err := safeJoin(sh.Path, targetRel)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return err
	}
	s.emitData(true)
	return nil
}

func (s *Server) CreateDir(shareName, relPath string) error {
	sh, err := s.findShare(shareName)
	if err != nil {
		return err
	}
	rel, dst, err := safeJoin(sh.Path, relPath)
	if err != nil || rel == "" {
		return errors.New(core.Tr("无效的目录路径", "invalid directory path"))
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	s.emitData(true)
	return nil
}

func (s *Server) DeleteFile(shareName, relPath string) error {
	sh, err := s.findShare(shareName)
	if err != nil {
		return err
	}
	rel, dst, err := safeJoin(sh.Path, relPath)
	if err != nil || rel == "" {
		return errors.New(core.Tr("禁止删除共享根目录", "deleting share root directory is forbidden"))
	}
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	s.emitData(true)
	return nil
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte) {
	sum, fc, fields, isErr, redacted := DescribeSMB2Packet(raw)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	lim := redacted
	if len(lim) > 128 {
		lim = redacted[:128]
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(hex.EncodeToString(lim)),
		Fields:    fields,
		IsError:   isErr,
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
	cfg := s.GetConfig()
	st, conns := s.gov.Snapshot(false)
	var files []FileItem
	for _, sh := range cfg.Shares {
		files = append(files, listShareFiles(sh.Name, sh.Path)...)
	}
	if files == nil {
		files = []FileItem{}
	}
	users := make([]UserView, 0, len(cfg.Users))
	for _, u := range cfg.Users {
		users = append(users, UserView{
			Username: u.Username,
			Domain:   u.Domain,
			Enabled:  u.Enabled,
			HasPass:  u.Password != "",
		})
	}
	var sessions []SessionView
	s.mu.RLock()
	for _, cs := range s.connStates {
		cs.mu.Lock()
		for _, sess := range cs.sessions {
			at := "NTLMv2"
			if sess.isGuest {
				at = "Guest"
			} else if sess.isNull {
				at = "Anonymous"
			}
			sessions = append(sessions, SessionView{
				SessionID: fmt.Sprintf("0x%X", sess.sessionID),
				Remote:    sess.remote,
				User:      sess.user,
				Domain:    sess.domain,
				AuthType:  at,
				Dialect:   DialectName(cs.dialect),
				Trees:     len(sess.trees),
				Handles:   len(sess.handles),
			})
		}
		cs.mu.Unlock()
	}
	s.mu.RUnlock()
	if sessions == nil {
		sessions = []SessionView{}
	}
	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"files":      files,
		"users":      users,
		"sessions":   sessions,
		"conns":      conns,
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
			"totalCmds":     s.totalCmds.Load(),
			"errCount":      s.errCount.Load(),
			"authOK":        s.authOK.Load(),
			"authFail":      s.authFail.Load(),
		},
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmitAt.Load() < 200 {
		return
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("smb:data", s.SnapshotMap())
}
