package imap

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/mail"
)

// ServerStats extends core.ServerGovStats with IMAP-specific counters.
type ServerStats struct {
	core.ServerGovStats
	LoginOK     uint64 `json:"loginOk"`
	LoginFail   uint64 `json:"loginFail"`
	ActiveIdle  int64  `json:"activeIdle"`
	Fetched     uint64 `json:"fetched"`
	Appended    uint64 `json:"appended"`
	Expunged    uint64 `json:"expunged"`
	TLSRejected uint64 `json:"tlsRejected"`
}

// Server is a plain-TCP RFC 3501 + RFC 2177 (IDLE) IMAP4rev1 server simulator.
// It deliberately does NOT advertise or implement STARTTLS / TLS / IMAPS (993),
// and keeps LOGINDISABLED unset so plaintext LOGIN works for simulator testing.
type Server struct {
	host  core.Host
	store *mail.Store
	gov   *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string
	conns      map[string]net.Conn
	stopCh     chan struct{}
	nextConnID atomic.Uint64
	wg         sync.WaitGroup

	subMu         sync.Mutex
	subscriptions map[string]map[string]bool // user -> folder -> subscribed

	loginOK     atomic.Uint64
	loginFail   atomic.Uint64
	activeIdle  atomic.Int64
	fetched     atomic.Uint64
	appended    atomic.Uint64
	expunged    atomic.Uint64
	tlsRejected atomic.Uint64
}

// NewServer constructs an IMAP4rev1 server backed by store (defaults to mail.DefaultStore()).
func NewServer(host core.Host, store *mail.Store) *Server {
	if store == nil {
		store = mail.DefaultStore()
	}
	cfg := DefaultServerConfig()
	return &Server{
		host:          host,
		store:         store,
		gov:           core.NewServerGov(cfg.Governance),
		cfg:           cfg,
		conns:         make(map[string]net.Conn),
		subscriptions: make(map[string]map[string]bool),
	}
}

// Store returns the underlying mailbox store.
func (s *Server) Store() *mail.Store { return s.store }

// GetConfig returns a defensive copy of the active server configuration.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]UserConfig(nil), s.cfg.Users...)
	cp.Governance = s.gov.GetConfig()
	return cp
}

// ApplyConfig updates server settings live and upserts configured users into store.
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	for _, u := range cfg.Users {
		if strings.TrimSpace(u.Email) != "" && strings.Contains(u.Email, "@") {
			_ = s.store.UpsertAccount(u.Email, u.Password, u.DisplayName, u.Enabled, u.QuotaBytes)
		}
	}
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

// SyncUsersFromStore copies current store account configs into cfg.Users for persistence.
func (s *Server) SyncUsersFromStore() {
	accs := s.store.ExportAccountsConfig()
	users := make([]UserConfig, 0, len(accs))
	for _, a := range accs {
		users = append(users, UserConfig{
			Email:       a.Email,
			Password:    a.Password,
			DisplayName: a.DisplayName,
			Enabled:     a.Enabled,
			QuotaBytes:  a.QuotaBytes,
		})
	}
	s.mu.Lock()
	s.cfg.Users = users
	s.mu.Unlock()
}

// ApplyGovernance updates governance & fault rules live.
func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
}

// ResetStats clears governance and IMAP-specific counters.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.loginOK.Store(0)
	s.loginFail.Store(0)
	s.fetched.Store(0)
	s.appended.Store(0)
	s.expunged.Store(0)
	s.tlsRejected.Store(0)
}

// DisconnectConn forcefully closes an active client connection by ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// Start begins listening on plain TCP.
func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("启动 IMAP 监听失败 (%s): %w", "Failed to listen IMAP (%s): %w"), addr, err)
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.running = true
	s.stopCh = make(chan struct{})
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln)
	listenAddr := s.listenAddr
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("IMAP 服务端已启动，监听 %s（纯明文 TCP，无 TLS/STARTTLS）", "IMAP server started on %s (plain TCP, no TLS/STARTTLS)"), listenAddr), "", false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active client connections cleanly (<2s).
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
	conns := make([]net.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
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
	s.logSys("STOP", core.Tr("IMAP 服务端已停止", "IMAP server stopped"), "", false)
	s.emitSnapshot()
	return nil
}

// SnapshotMap builds a JSON-safe snapshot map for get_snapshot and imap:data events.
func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	listen := s.listenAddr
	running := s.running
	s.mu.RUnlock()

	return map[string]any{
		"running":    running,
		"listenAddr": listen,
		"config":     s.GetConfig(),
		"stats": ServerStats{
			ServerGovStats: gst,
			LoginOK:        s.loginOK.Load(),
			LoginFail:      s.loginFail.Load(),
			ActiveIdle:     s.activeIdle.Load(),
			Fetched:        s.fetched.Load(),
			Appended:       s.appended.Load(),
			Expunged:       s.expunged.Load(),
			TLSRejected:    s.tlsRejected.Load(),
		},
		"conns":      conns,
		"accounts":   s.store.ListAccounts(),
		"storeStats": s.store.Stats(),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("imap:data", s.SnapshotMap())
	}
}

func (s *Server) logSys(fc, summary, peer string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary, rawHex string, fields []core.FieldDetail, isErr bool) {
	if s.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "IMAP.Frame", Raw: fc, Value: summary}}
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			if !s.running {
				s.mu.Unlock()
				return
			}
			s.mu.Unlock()
			continue
		}
		peer := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			_, _ = conn.Write([]byte("* BYE Connection rejected\r\n"))
			_ = conn.Close()
			s.logSys("REJECT", reason, peer, true)
			continue
		}

		id := fmt.Sprintf("imap-%d", s.nextConnID.Add(1))
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[id] = conn
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, core.Tr("未认证", "Not Authenticated"), func() { _ = conn.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), peer, id), peer, false)

		s.wg.Add(1)
		go s.handleConn(id, conn, peer)
	}
}

type imapSession struct {
	id             string
	conn           net.Conn
	br             *bufio.Reader
	writeMu        sync.Mutex
	peer           string
	peerIP         string
	state          string
	user           string
	selectedFolder string
	readOnly       bool
	uidValidity    uint32
	recentUIDs     map[uint32]bool
	lastExists     int
}

func (sess *imapSession) updateIdentity(s *Server) {
	if sess.user == "" {
		s.gov.SetConnIdentity(sess.id, sess.state)
		return
	}
	if sess.selectedFolder != "" {
		mode := "RW"
		if sess.readOnly {
			mode = "RO"
		}
		s.gov.SetConnIdentity(sess.id, fmt.Sprintf("%s [%s %s]", sess.user, sess.selectedFolder, mode))
		return
	}
	s.gov.SetConnIdentity(sess.id, sess.user+" [Auth]")
}

func (s *Server) writeLine(sess *imapSession, line string) error {
	disp := strings.TrimRight(line, "\r\n")
	wire := disp + "\r\n"
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := sess.conn.Write([]byte(wire))
	sess.writeMu.Unlock()
	if err != nil {
		return err
	}
	sum, fc, rhex, fields, isErr := DescribeResponse(disp)
	s.gov.IncTx(len(wire))
	s.gov.TouchConn(sess.id, 0, len(wire), isErr)
	s.gov.SetLastSummary(sum)
	if isErr {
		s.gov.IncError()
	}
	s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, isErr)
	return nil
}

// writeFetchLine sends a potentially multi-line FETCH response containing {N}\r\n literals,
// logging a compact summary line (without dumping binary bodies into logs).
func (s *Server) writeFetchLine(sess *imapSession, seq uint32, bodyWire, bodySummary string) error {
	wire := fmt.Sprintf("* %d FETCH (%s)\r\n", seq, bodyWire)
	disp := fmt.Sprintf("* %d FETCH (%s)", seq, bodySummary)
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_, err := sess.conn.Write([]byte(wire))
	sess.writeMu.Unlock()
	if err != nil {
		return err
	}
	sum, fc, rhex, fields, isErr := DescribeResponse(disp)
	s.gov.IncTx(len(wire))
	s.gov.TouchConn(sess.id, 0, len(wire), isErr)
	s.gov.SetLastSummary(sum)
	s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, isErr)
	return nil
}

func (s *Server) writeTagged(sess *imapSession, tag, status, code, msg string) error {
	if code != "" {
		return s.writeLine(sess, fmt.Sprintf("%s %s [%s] %s", tag, status, code, msg))
	}
	return s.writeLine(sess, fmt.Sprintf("%s %s %s", tag, status, msg))
}

func (s *Server) writeContinue(sess *imapSession, msg string) error {
	return s.writeLine(sess, "+ "+msg)
}

func (s *Server) writeRawFault(sess *imapSession, raw string) error {
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := sess.conn.Write([]byte(raw))
	sess.writeMu.Unlock()
	if err != nil {
		return err
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sess.id, 0, len(raw), true)
	s.gov.IncError()
	s.logFrame(core.DirTX, sess.peer, "FAULT", core.Tr("异常注入：截断应答", "Fault injection: truncated reply"), TextToHex(raw), []core.FieldDetail{
		{Name: "IMAP.Fault", Raw: core.FaultTruncate, Value: raw},
	}, true)
	return nil
}

func (s *Server) handleConn(id string, conn net.Conn, peer string) {
	defer s.wg.Done()
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, id)
		s.mu.Unlock()
		s.gov.UnregisterConn(id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), peer, id), peer, false)
	}()

	hostIP, _, err := net.SplitHostPort(peer)
	if err != nil {
		hostIP = peer
	}
	sess := &imapSession{
		id:         id,
		conn:       conn,
		br:         bufio.NewReaderSize(conn, 16384),
		peer:       peer,
		peerIP:     hostIP,
		state:      StateNotAuthenticated,
		recentUIDs: make(map[uint32]bool),
	}

	cfg := s.GetConfig()
	if err := s.writeLine(sess, fmt.Sprintf("* OK [CAPABILITY %s] %s", CapabilityList, cfg.Greeting)); err != nil {
		return
	}

	for {
		cfg = s.GetConfig()
		_ = conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		tag, cmd, args, rawLog, wireBytes, err := ReadCommand(
			sess.br,
			func() error { return s.writeContinue(sess, "Ready for literal data") },
			cfg.MaxLiteralBytes,
		)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				_ = s.writeLine(sess, "* BYE Autologout; idle for too long")
				return
			}
			if tag == "" {
				tag = "*"
			}
			s.gov.IncError()
			_ = s.writeTagged(sess, tag, "BAD", "", err.Error())
			continue
		}
		if wireBytes > 0 {
			s.gov.IncRx(wireBytes)
			s.gov.TouchConn(id, wireBytes, 0, false)
		}
		if tag == "" && cmd == "" {
			_ = s.writeLine(sess, "* BAD Empty command line")
			continue
		}

		sum, fc, rhex, fields, cmdErr := DescribeCommand(tag, cmd, rawLog, args)
		s.logFrame(core.DirRX, peer, fc, sum, rhex, fields, cmdErr)
		s.gov.SetLastSummary(sum)

		// Apply global delay, disabled ops, and fault injection.
		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		if cmd != "" && s.gov.IsOpDisabled(cmd) {
			_ = s.writeTagged(sess, tag, "NO", "", "Command disabled by simulator policy")
			continue
		}
		if outcome, hit := s.gov.MatchFault(cmd, s.faultTarget(sess, args)); hit {
			if s.applyFault(sess, tag, outcome) {
				if outcome.Action == core.FaultDisconnect {
					return
				}
				continue
			}
		}

		switch cmd {
		case "CAPABILITY":
			_ = s.writeLine(sess, "* CAPABILITY "+CapabilityList)
			_ = s.writeTagged(sess, tag, "OK", "", "CAPABILITY completed")

		case "NOOP":
			if sess.state == StateSelected {
				s.syncSelectedUpdates(sess)
			}
			_ = s.writeTagged(sess, tag, "OK", "", "NOOP completed")

		case "LOGOUT":
			sess.state = StateLogout
			_ = s.writeLine(sess, "* BYE IMAP4rev1 Server logging out")
			_ = s.writeTagged(sess, tag, "OK", "", "LOGOUT completed")
			return

		case "STARTTLS":
			s.tlsRejected.Add(1)
			_ = s.writeTagged(sess, tag, "NO", "", "STARTTLS not supported (TLS disabled)")

		case "LOGIN":
			s.handleLogin(sess, tag, args, cfg)

		case "AUTHENTICATE":
			s.handleAuthenticate(sess, tag, args, cfg)

		case "SELECT":
			if !s.requireAuth(sess, tag) {
				continue
			}
			s.handleSelect(sess, tag, args, false)

		case "EXAMINE":
			if !s.requireAuth(sess, tag) {
				continue
			}
			s.handleSelect(sess, tag, args, true)

		case "CREATE":
			if !s.requireAuth(sess, tag) {
				continue
			}
			s.handleCreate(sess, tag, args)

		case "DELETE":
			if !s.requireAuth(sess, tag) {
				continue
			}
			s.handleDelete(sess, tag, args)

		case "RENAME":
			if !s.requireAuth(sess, tag) {
				continue
			}
			s.handleRename(sess, tag, args)

		case "SUBSCRIBE":
			if !s.requireAuth(sess, tag) {
				continue
			}
			s.handleSubscribe(sess, tag, args, true)

		case "UNSUBSCRIBE":
			if !s.requireAuth(sess, tag) {
				continue
			}
			s.handleSubscribe(sess, tag, args, false)

		case "LIST":
			if !s.requireAuth(sess, tag) {
				continue
			}
			s.handleList(sess, tag, args, false)

		case "LSUB":
			if !s.requireAuth(sess, tag) {
				continue
			}
			s.handleList(sess, tag, args, true)

		case "STATUS":
			if !s.requireAuth(sess, tag) {
				continue
			}
			s.handleStatus(sess, tag, args)

		case "APPEND":
			if !s.requireAuth(sess, tag) {
				continue
			}
			s.handleAppend(sess, tag, args)

		case "IDLE":
			if !s.requireAuth(sess, tag) {
				continue
			}
			if err := s.handleIdle(sess, tag, cfg); err != nil {
				return
			}

		case "CHECK":
			if !s.requireSelected(sess, tag) {
				continue
			}
			_ = s.writeTagged(sess, tag, "OK", "", "CHECK completed")

		case "CLOSE":
			if !s.requireSelected(sess, tag) {
				continue
			}
			if !sess.readOnly {
				_, uids, err := s.store.Expunge(sess.user, sess.selectedFolder)
				if err == nil && len(uids) > 0 {
					s.expunged.Add(uint64(len(uids)))
				}
			}
			sess.selectedFolder = ""
			sess.readOnly = false
			sess.state = StateAuthenticated
			sess.recentUIDs = make(map[uint32]bool)
			sess.updateIdentity(s)
			_ = s.writeTagged(sess, tag, "OK", "", "CLOSE completed")

		case "EXPUNGE":
			if !s.requireSelected(sess, tag) {
				continue
			}
			s.handleExpunge(sess, tag)

		case "SEARCH":
			if !s.requireSelected(sess, tag) {
				continue
			}
			s.handleSearch(sess, tag, args, false)

		case "FETCH":
			if !s.requireSelected(sess, tag) {
				continue
			}
			s.handleFetch(sess, tag, args, false)

		case "STORE":
			if !s.requireSelected(sess, tag) {
				continue
			}
			s.handleStore(sess, tag, args, false)

		case "COPY":
			if !s.requireSelected(sess, tag) {
				continue
			}
			s.handleCopyOrMove(sess, tag, args, false, false)

		case "MOVE":
			if !s.requireSelected(sess, tag) {
				continue
			}
			s.handleCopyOrMove(sess, tag, args, false, true)

		case "UID":
			if !s.requireSelected(sess, tag) {
				continue
			}
			s.handleUID(sess, tag, args)

		default:
			_ = s.writeTagged(sess, tag, "BAD", "", fmt.Sprintf("Command unrecognized: %s", cmd))
		}
	}
}

func (s *Server) faultTarget(sess *imapSession, args []Token) string {
	parts := []string{sess.peerIP}
	if sess.user != "" {
		parts = append(parts, sess.user)
	}
	if sess.selectedFolder != "" {
		parts = append(parts, sess.selectedFolder)
	}
	if len(args) > 0 {
		parts = append(parts, args[0].Str)
	}
	return strings.Join(parts, " ")
}

func (s *Server) applyFault(sess *imapSession, tag string, outcome core.FaultOutcome) bool {
	if outcome.Delay > 0 {
		time.Sleep(outcome.Delay)
	}
	switch outcome.Action {
	case core.FaultDelay:
		return false
	case core.FaultDrop:
		s.gov.IncDropped()
		s.logSys("FAULT_DROP", fmt.Sprintf(core.Tr("异常注入：丢弃响应 (%s)", "Fault injection: dropped reply (%s)"), outcome.RuleID), sess.peer, true)
		return true
	case core.FaultDisconnect:
		s.gov.IncDropped()
		s.logSys("FAULT_DISC", fmt.Sprintf(core.Tr("异常注入：强制断开 (%s)", "Fault injection: disconnected (%s)"), outcome.RuleID), sess.peer, true)
		_ = sess.conn.Close()
		return true
	case core.FaultTruncate:
		raw := fmt.Sprintf("%s OK completed\r\n", tag)
		_ = s.writeRawFault(sess, string(core.ApplyFrameFault(core.FaultTruncate, []byte(raw))))
		return true
	case core.FaultErrorCode:
		st := strings.ToUpper(strings.TrimSpace(outcome.ErrorCode))
		if st != "NO" && st != "BAD" {
			st = "NO"
		}
		note := outcome.Note
		if note == "" {
			note = "Fault injected by simulator"
		}
		_ = s.writeTagged(sess, tag, st, "", note)
		return true
	default:
		return false
	}
}

func (s *Server) requireAuth(sess *imapSession, tag string) bool {
	if sess.state == StateNotAuthenticated {
		_ = s.writeTagged(sess, tag, "NO", "", "Command requires authentication")
		return false
	}
	return true
}

func (s *Server) requireSelected(sess *imapSession, tag string) bool {
	if sess.state != StateSelected || sess.selectedFolder == "" {
		_ = s.writeTagged(sess, tag, "NO", "", "No mailbox selected")
		return false
	}
	return true
}

func (s *Server) decodeFolderArg(raw string) (string, error) {
	dec, err := DecodeModifiedUTF7(raw)
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(dec)
	if strings.EqualFold(trimmed, mail.FolderINBOX) {
		return mail.FolderINBOX, nil
	}
	return trimmed, nil
}

func (s *Server) handleLogin(sess *imapSession, tag string, args []Token, cfg ServerConfig) {
	if !cfg.AllowPlainLogin {
		s.loginFail.Add(1)
		_ = s.writeTagged(sess, tag, "NO", "LOGINDISABLED", "LOGIN is disabled by server configuration")
		return
	}
	if len(args) != 2 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: LOGIN username password")
		return
	}
	canonical, ok := s.store.Authenticate(args[0].Str, args[1].Str)
	if !ok {
		s.loginFail.Add(1)
		_ = s.writeTagged(sess, tag, "NO", "AUTHENTICATIONFAILED", "Invalid username or password")
		s.emitSnapshot()
		return
	}
	sess.user = canonical
	sess.state = StateAuthenticated
	sess.selectedFolder = ""
	sess.readOnly = false
	sess.updateIdentity(s)
	s.loginOK.Add(1)
	s.ensureDefaultSubscriptions(canonical)
	_ = s.writeTagged(sess, tag, "OK", "CAPABILITY "+CapabilityList, "LOGIN completed")
	s.emitSnapshot()
}

func (s *Server) handleAuthenticate(sess *imapSession, tag string, args []Token, cfg ServerConfig) {
	if len(args) < 1 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: AUTHENTICATE mechanism")
		return
	}
	mech := strings.ToUpper(args[0].Str)
	if mech != "PLAIN" {
		_ = s.writeTagged(sess, tag, "NO", "", "Unsupported authentication mechanism")
		return
	}
	if !cfg.AllowPlainLogin {
		s.loginFail.Add(1)
		_ = s.writeTagged(sess, tag, "NO", "", "Plaintext authentication disabled")
		return
	}
	if err := s.writeContinue(sess, ""); err != nil {
		return
	}
	line, w, err := readBoundedLine(sess.br, MaxLineLen)
	if err != nil {
		s.loginFail.Add(1)
		_ = s.writeTagged(sess, tag, "BAD", "", "Authentication exchange failed")
		return
	}
	s.gov.IncRx(w)
	s.gov.TouchConn(sess.id, w, 0, false)
	isCancel := strings.TrimSpace(line) == "*"
	sum, fc, rhex, fields, _ := DescribeAuthContinuation(isCancel)
	s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, false)
	if isCancel {
		s.loginFail.Add(1)
		_ = s.writeTagged(sess, tag, "BAD", "", "Authentication exchange cancelled")
		return
	}
	_, authcid, pass, derr := DecodeAuthPlain(line)
	if derr != nil {
		s.loginFail.Add(1)
		_ = s.writeTagged(sess, tag, "BAD", "", derr.Error())
		return
	}
	canonical, ok := s.store.Authenticate(authcid, pass)
	if !ok {
		s.loginFail.Add(1)
		_ = s.writeTagged(sess, tag, "NO", "AUTHENTICATIONFAILED", "Invalid authentication credentials")
		s.emitSnapshot()
		return
	}
	sess.user = canonical
	sess.state = StateAuthenticated
	sess.selectedFolder = ""
	sess.readOnly = false
	sess.updateIdentity(s)
	s.loginOK.Add(1)
	s.ensureDefaultSubscriptions(canonical)
	_ = s.writeTagged(sess, tag, "OK", "CAPABILITY "+CapabilityList, "AUTHENTICATE completed")
	s.emitSnapshot()
}

func (s *Server) handleSelect(sess *imapSession, tag string, args []Token, examine bool) {
	if len(args) != 1 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: SELECT/EXAMINE mailbox")
		return
	}
	folder, err := s.decodeFolderArg(args[0].Str)
	if err != nil {
		sess.selectedFolder = ""
		sess.state = StateAuthenticated
		sess.updateIdentity(s)
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	fi, ok := s.store.GetFolder(sess.user, folder)
	if !ok {
		// RFC 3501 §6.3.1: failed SELECT/EXAMINE deselects current mailbox.
		sess.selectedFolder = ""
		sess.readOnly = false
		sess.state = StateAuthenticated
		sess.recentUIDs = make(map[uint32]bool)
		sess.updateIdentity(s)
		_ = s.writeTagged(sess, tag, "NO", "NONEXISTENT", "Mailbox does not exist")
		return
	}

	msgs, _ := s.store.List(sess.user, fi.Name)
	firstUnseen := uint32(0)
	recentUIDs := make(map[uint32]bool)
	for _, m := range msgs {
		if firstUnseen == 0 && !hasFlagIn(m.Flags, mail.FlagSeen) {
			firstUnseen = m.Seq
		}
		if m.Recent {
			recentUIDs[m.UID] = true
		}
	}

	ro := examine || fi.ReadOnly
	if !ro {
		// Claim \Recent flags for this SELECT session (EXAMINE must NOT clear \Recent).
		s.store.ClearRecent(sess.user, fi.Name)
	}

	sess.selectedFolder = fi.Name
	sess.readOnly = ro
	sess.uidValidity = fi.UIDValidity
	sess.recentUIDs = recentUIDs
	sess.lastExists = fi.Exists
	sess.state = StateSelected
	sess.updateIdentity(s)

	_ = s.writeLine(sess, "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)")
	_ = s.writeLine(sess, fmt.Sprintf("* %d EXISTS", fi.Exists))
	_ = s.writeLine(sess, fmt.Sprintf("* %d RECENT", len(recentUIDs)))
	if firstUnseen > 0 {
		_ = s.writeLine(sess, fmt.Sprintf("* OK [UNSEEN %d] Message %d is first unseen", firstUnseen, firstUnseen))
	}
	_ = s.writeLine(sess, fmt.Sprintf("* OK [UIDVALIDITY %d] UIDs valid", fi.UIDValidity))
	_ = s.writeLine(sess, fmt.Sprintf("* OK [UIDNEXT %d] Predicted next UID", fi.UIDNext))
	if ro {
		_ = s.writeLine(sess, "* OK [PERMANENTFLAGS ()] No permanent flags permitted")
		cmdName := "SELECT"
		if examine {
			cmdName = "EXAMINE"
		}
		_ = s.writeTagged(sess, tag, "OK", "READ-ONLY", cmdName+" completed")
	} else {
		_ = s.writeLine(sess, "* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] Limited")
		_ = s.writeTagged(sess, tag, "OK", "READ-WRITE", "SELECT completed")
	}
}

func (s *Server) handleCreate(sess *imapSession, tag string, args []Token) {
	if len(args) != 1 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: CREATE mailbox")
		return
	}
	folder, err := s.decodeFolderArg(args[0].Str)
	if err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	folder = strings.TrimSuffix(folder, "/")
	if _, err := s.store.CreateFolder(sess.user, folder); err != nil {
		_ = s.writeTagged(sess, tag, "NO", "ALREADYEXISTS", err.Error())
		return
	}
	_ = s.writeTagged(sess, tag, "OK", "", "CREATE completed")
	s.emitSnapshot()
}

func (s *Server) handleDelete(sess *imapSession, tag string, args []Token) {
	if len(args) != 1 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: DELETE mailbox")
		return
	}
	folder, err := s.decodeFolderArg(args[0].Str)
	if err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	if err := s.store.DeleteFolder(sess.user, folder); err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	if strings.EqualFold(sess.selectedFolder, folder) {
		sess.selectedFolder = ""
		sess.state = StateAuthenticated
		sess.updateIdentity(s)
	}
	_ = s.writeTagged(sess, tag, "OK", "", "DELETE completed")
	s.emitSnapshot()
}

func (s *Server) handleRename(sess *imapSession, tag string, args []Token) {
	if len(args) != 2 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: RENAME oldname newname")
		return
	}
	oldName, err := s.decodeFolderArg(args[0].Str)
	if err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	newName, err := s.decodeFolderArg(args[1].Str)
	if err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	if err := s.store.RenameFolder(sess.user, oldName, newName); err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	if strings.EqualFold(sess.selectedFolder, oldName) {
		sess.selectedFolder = newName
		sess.updateIdentity(s)
	}
	_ = s.writeTagged(sess, tag, "OK", "", "RENAME completed")
	s.emitSnapshot()
}

func (s *Server) ensureDefaultSubscriptions(user string) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	if _, ok := s.subscriptions[user]; !ok {
		s.subscriptions[user] = map[string]bool{
			mail.FolderINBOX:  true,
			mail.FolderSent:   true,
			mail.FolderDrafts: true,
			mail.FolderTrash:  true,
		}
	}
}

func (s *Server) handleSubscribe(sess *imapSession, tag string, args []Token, add bool) {
	if len(args) != 1 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: SUBSCRIBE/UNSUBSCRIBE mailbox")
		return
	}
	folder, err := s.decodeFolderArg(args[0].Str)
	if err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	s.ensureDefaultSubscriptions(sess.user)
	s.subMu.Lock()
	if add {
		s.subscriptions[sess.user][folder] = true
	} else {
		delete(s.subscriptions[sess.user], folder)
	}
	s.subMu.Unlock()
	cmdName := "SUBSCRIBE"
	if !add {
		cmdName = "UNSUBSCRIBE"
	}
	_ = s.writeTagged(sess, tag, "OK", "", cmdName+" completed")
}

func (s *Server) handleList(sess *imapSession, tag string, args []Token, lsub bool) {
	if len(args) != 2 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: LIST/LSUB reference mailbox")
		return
	}
	ref, err := DecodeModifiedUTF7(args[0].Str)
	if err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	pat, err := DecodeModifiedUTF7(args[1].Str)
	if err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	cmdName := "LIST"
	if lsub {
		cmdName = "LSUB"
	}
	if pat == "" {
		_ = s.writeLine(sess, fmt.Sprintf(`* %s (\Noselect) "/" ""`, cmdName))
		_ = s.writeTagged(sess, tag, "OK", "", cmdName+" completed")
		return
	}

	fullPat := pat
	if ref != "" {
		if strings.HasSuffix(ref, "/") || strings.HasPrefix(pat, "/") {
			fullPat = ref + pat
		} else {
			fullPat = ref + "/" + pat
		}
	}

	folders, ferr := s.store.ListFolders(sess.user)
	if ferr != nil {
		_ = s.writeTagged(sess, tag, "NO", "", ferr.Error())
		return
	}

	folderMap := make(map[string]mail.FolderInfo, len(folders))
	var names []string
	if lsub {
		s.ensureDefaultSubscriptions(sess.user)
		s.subMu.Lock()
		for name := range s.subscriptions[sess.user] {
			names = append(names, name)
		}
		s.subMu.Unlock()
		sort.Strings(names)
		for _, f := range folders {
			folderMap[f.Name] = f
		}
	} else {
		for _, f := range folders {
			names = append(names, f.Name)
			folderMap[f.Name] = f
		}
	}

	emitted := make(map[string]bool)
	hasChild := func(prefix string) bool {
		p := prefix + "/"
		for _, n := range names {
			if strings.HasPrefix(n, p) {
				return true
			}
		}
		return false
	}

	for _, name := range names {
		if MatchListPattern(fullPat, name, "/") {
			if emitted[name] {
				continue
			}
			emitted[name] = true
			var attrs []string
			if fi, exists := folderMap[name]; exists {
				if fi.SpecialUse != "" {
					attrs = append(attrs, fi.SpecialUse)
				}
			}
			if hasChild(name) {
				attrs = append(attrs, `\HasChildren`)
			} else {
				attrs = append(attrs, `\HasNoChildren`)
			}
			_ = s.writeLine(sess, fmt.Sprintf(`* %s (%s) "/" %s`, cmdName, strings.Join(attrs, " "), FormatMailboxName(name)))
			continue
		}
		// RFC 3501 §6.3.8 / §6.3.9: emit virtual \Noselect parent folders matching "%" wildcard.
		if strings.ContainsRune(fullPat, '%') && strings.ContainsRune(name, '/') {
			parts := strings.Split(name, "/")
			for i := 1; i < len(parts); i++ {
				parent := strings.Join(parts[:i], "/")
				if emitted[parent] {
					continue
				}
				if MatchListPattern(fullPat, parent, "/") {
					emitted[parent] = true
					_ = s.writeLine(sess, fmt.Sprintf(`* %s (\Noselect \HasChildren) "/" %s`, cmdName, FormatMailboxName(parent)))
				}
			}
		}
	}
	_ = s.writeTagged(sess, tag, "OK", "", cmdName+" completed")
}

func (s *Server) handleStatus(sess *imapSession, tag string, args []Token) {
	if len(args) != 2 || args[1].Kind != TokenList || len(args[1].List) == 0 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: STATUS mailbox (items)")
		return
	}
	folder, err := s.decodeFolderArg(args[0].Str)
	if err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	fi, ok := s.store.GetFolder(sess.user, folder)
	if !ok {
		_ = s.writeTagged(sess, tag, "NO", "NONEXISTENT", "Mailbox does not exist")
		return
	}
	var pairs []string
	for _, item := range args[1].List {
		switch strings.ToUpper(item.Str) {
		case "MESSAGES":
			pairs = append(pairs, fmt.Sprintf("MESSAGES %d", fi.Exists))
		case "RECENT":
			pairs = append(pairs, fmt.Sprintf("RECENT %d", fi.Recent))
		case "UIDNEXT":
			pairs = append(pairs, fmt.Sprintf("UIDNEXT %d", fi.UIDNext))
		case "UIDVALIDITY":
			pairs = append(pairs, fmt.Sprintf("UIDVALIDITY %d", fi.UIDValidity))
		case "UNSEEN":
			pairs = append(pairs, fmt.Sprintf("UNSEEN %d", fi.Unseen))
		default:
			_ = s.writeTagged(sess, tag, "BAD", "", fmt.Sprintf("Invalid STATUS item: %s", item.Str))
			return
		}
	}
	_ = s.writeLine(sess, fmt.Sprintf("* STATUS %s (%s)", FormatMailboxName(fi.Name), strings.Join(pairs, " ")))
	_ = s.writeTagged(sess, tag, "OK", "", "STATUS completed")
}

func (s *Server) handleAppend(sess *imapSession, tag string, args []Token) {
	if len(args) < 2 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: APPEND mailbox [(flags)] [date-time] literal")
		return
	}
	folder, err := s.decodeFolderArg(args[0].Str)
	if err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	fi, ok := s.store.GetFolder(sess.user, folder)
	if !ok {
		_ = s.writeTagged(sess, tag, "NO", "TRYCREATE", "Destination mailbox does not exist")
		return
	}
	idx := 1
	var flags []string
	if idx < len(args) && args[idx].Kind == TokenList {
		for _, fl := range args[idx].List {
			if fl.Str != "" {
				flags = append(flags, fl.Str)
			}
		}
		idx++
	}
	var internalDate time.Time
	if idx < len(args)-1 && (args[idx].Kind == TokenQuoted || args[idx].Kind == TokenAtom) {
		if t, perr := ParseIMAPDate(args[idx].Str); perr == nil {
			internalDate = t
		}
		idx++
	}
	if idx >= len(args) {
		_ = s.writeTagged(sess, tag, "BAD", "", "APPEND missing message literal")
		return
	}
	rawMsg := args[idx].Str
	sum, aerr := s.store.Append(sess.user, fi.Name, rawMsg, flags, internalDate)
	if aerr != nil {
		_ = s.writeTagged(sess, tag, "NO", "", aerr.Error())
		return
	}
	s.appended.Add(1)
	if strings.EqualFold(sess.selectedFolder, fi.Name) {
		sess.recentUIDs[sum.UID] = true
		updatedFI, _ := s.store.GetFolder(sess.user, fi.Name)
		sess.lastExists = updatedFI.Exists
		_ = s.writeLine(sess, fmt.Sprintf("* %d EXISTS", updatedFI.Exists))
		_ = s.writeLine(sess, fmt.Sprintf("* %d RECENT", len(sess.recentUIDs)))
	}
	_ = s.writeTagged(sess, tag, "OK", fmt.Sprintf("APPENDUID %d %d", fi.UIDValidity, sum.UID), "APPEND completed")
	s.emitSnapshot()
}

func (s *Server) syncSelectedUpdates(sess *imapSession) {
	if sess.selectedFolder == "" {
		return
	}
	fi, ok := s.store.GetFolder(sess.user, sess.selectedFolder)
	if !ok {
		return
	}
	if fi.Exists > sess.lastExists {
		sess.lastExists = fi.Exists
		_ = s.writeLine(sess, fmt.Sprintf("* %d EXISTS", fi.Exists))
	}
}

func (s *Server) handleIdle(sess *imapSession, tag string, cfg ServerConfig) error {
	// Subscribe BEFORE sending "+ idling" so no concurrent Deliver event is missed!
	evCh, cancel := s.store.Subscribe(sess.user, sess.selectedFolder)
	defer cancel()

	s.activeIdle.Add(1)
	defer s.activeIdle.Add(-1)

	if err := s.writeContinue(sess, "idling"); err != nil {
		return err
	}

	type lineRes struct {
		line string
		w    int
		err  error
	}
	doneCh := make(chan lineRes, 1)
	go func() {
		_ = sess.conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.MaxIdleWaitSec) * time.Second))
		line, w, err := readBoundedLine(sess.br, MaxLineLen)
		doneCh <- lineRes{line: line, w: w, err: err}
	}()

	var stopCh <-chan struct{}
	s.mu.RLock()
	stopCh = s.stopCh
	s.mu.RUnlock()

	for {
		select {
		case res := <-doneCh:
			if res.err != nil {
				var ne net.Error
				if errors.As(res.err, &ne) && ne.Timeout() {
					_ = s.writeLine(sess, "* BYE IDLE timeout")
				}
				return res.err
			}
			s.gov.IncRx(res.w)
			s.gov.TouchConn(sess.id, res.w, 0, false)
			if strings.EqualFold(strings.TrimSpace(res.line), "DONE") {
				sum, fc, rhex, fields, _ := DescribeDone()
				s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, false)
				// Drain any already-buffered events before completing IDLE.
				s.drainIdleEvents(sess, evCh)
				return s.writeTagged(sess, tag, "OK", "", "IDLE terminated")
			}
			sum, fc, rhex, fields, _ := DescribeCommand("*", "IDLE_CONT", res.line, nil)
			s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, true)
			return s.writeTagged(sess, tag, "BAD", "", "Expected DONE to terminate IDLE")

		case ev, ok := <-evCh:
			if !ok {
				continue
			}
			if err := s.pushIdleEvent(sess, ev); err != nil {
				_ = sess.conn.Close()
				<-doneCh
				return err
			}

		case <-stopCh:
			_ = sess.conn.Close()
			<-doneCh
			return net.ErrClosed
		}
	}
}

func (s *Server) drainIdleEvents(sess *imapSession, evCh <-chan mail.Event) {
	for {
		select {
		case ev, ok := <-evCh:
			if !ok {
				return
			}
			_ = s.pushIdleEvent(sess, ev)
		default:
			return
		}
	}
}

func (s *Server) pushIdleEvent(sess *imapSession, ev mail.Event) error {
	if sess.selectedFolder == "" || !strings.EqualFold(ev.Folder, sess.selectedFolder) {
		return nil
	}
	switch ev.Type {
	case mail.EventAppend:
		if ev.UID > 0 {
			sess.recentUIDs[ev.UID] = true
		}
		if ev.Exists > sess.lastExists {
			sess.lastExists = ev.Exists
		}
		if err := s.writeLine(sess, fmt.Sprintf("* %d EXISTS", ev.Exists)); err != nil {
			return err
		}
		recent := ev.Recent
		if recent < len(sess.recentUIDs) {
			recent = len(sess.recentUIDs)
		}
		return s.writeLine(sess, fmt.Sprintf("* %d RECENT", recent))

	case mail.EventExpunge:
		if ev.UID > 0 {
			delete(sess.recentUIDs, ev.UID)
		}
		if ev.Exists >= 0 && ev.Exists < sess.lastExists {
			sess.lastExists = ev.Exists
		}
		// Never emit a shrinking EXISTS; only EXPUNGE decrements mailbox size (RFC 3501 §5.2).
		if ev.Seq > 0 {
			return s.writeLine(sess, fmt.Sprintf("* %d EXPUNGE", ev.Seq))
		}
		return nil

	case mail.EventFlags:
		seq := ev.Seq
		if seq == 0 && ev.UID > 0 {
			if mv, err := s.store.GetByUID(sess.user, sess.selectedFolder, ev.UID); err == nil {
				seq = mv.Seq
			}
		}
		if seq > 0 {
			return s.writeLine(sess, fmt.Sprintf("* %d FETCH (FLAGS %s)", seq, formatFlagsList(ev.Flags)))
		}
		return nil
	default:
		return nil
	}
}

func (s *Server) handleExpunge(sess *imapSession, tag string) {
	if sess.readOnly {
		_ = s.writeTagged(sess, tag, "NO", "READ-ONLY", "Mailbox is read-only")
		return
	}
	seqs, uids, err := s.store.Expunge(sess.user, sess.selectedFolder)
	if err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	for i, seq := range seqs {
		delete(sess.recentUIDs, uids[i])
		_ = s.writeLine(sess, fmt.Sprintf("* %d EXPUNGE", seq))
	}
	if len(uids) > 0 {
		s.expunged.Add(uint64(len(uids)))
	}
	if fi, ok := s.store.GetFolder(sess.user, sess.selectedFolder); ok {
		sess.lastExists = fi.Exists
	}
	_ = s.writeTagged(sess, tag, "OK", "", "EXPUNGE completed")
	s.emitSnapshot()
}

func (s *Server) handleUID(sess *imapSession, tag string, args []Token) {
	if len(args) < 2 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: UID command arguments...")
		return
	}
	sub := strings.ToUpper(args[0].Str)
	rest := args[1:]
	switch sub {
	case "SEARCH":
		s.handleSearch(sess, tag, rest, true)
	case "FETCH":
		s.handleFetch(sess, tag, rest, true)
	case "STORE":
		s.handleStore(sess, tag, rest, true)
	case "COPY":
		s.handleCopyOrMove(sess, tag, rest, true, false)
	case "MOVE":
		s.handleCopyOrMove(sess, tag, rest, true, true)
	default:
		_ = s.writeTagged(sess, tag, "BAD", "", fmt.Sprintf("Unsupported UID command: %s", sub))
	}
}

func (s *Server) resolveSet(sess *imapSession, expr string, useUID bool) ([]mail.MessageSummary, error) {
	ranges, err := ParseSequenceSet(expr)
	if err != nil {
		return nil, err
	}
	all, err := s.store.List(sess.user, sess.selectedFolder)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, nil
	}
	maxVal := uint32(len(all))
	if useUID {
		maxVal = all[len(all)-1].UID
	}
	var matched []mail.MessageSummary
	for _, m := range all {
		id := m.Seq
		if useUID {
			id = m.UID
		}
		if MatchSequenceSet(ranges, id, maxVal) {
			matched = append(matched, m)
		}
	}
	return matched, nil
}

func (s *Server) handleSearch(sess *imapSession, tag string, args []Token, useUID bool) {
	matcher, charset, err := parseSearchCriteria(args)
	if err != nil {
		_ = s.writeTagged(sess, tag, "BAD", "", err.Error())
		return
	}
	if charset != "" && charset != "UTF-8" && charset != "US-ASCII" && charset != "ASCII" {
		_ = s.writeTagged(sess, tag, "NO", "BADCHARSET (UTF-8 US-ASCII)", "Unsupported charset: "+charset)
		return
	}
	list, lerr := s.store.List(sess.user, sess.selectedFolder)
	if lerr != nil {
		_ = s.writeTagged(sess, tag, "NO", "", lerr.Error())
		return
	}
	maxSeq := uint32(len(list))
	maxUID := uint32(0)
	if len(list) > 0 {
		maxUID = list[len(list)-1].UID
	}

	var hits []string
	for _, sum := range list {
		mv, gerr := s.store.GetByUID(sess.user, sess.selectedFolder, sum.UID)
		if gerr != nil {
			continue
		}
		ctx := &searchContext{
			seq:      sum.Seq,
			maxSeq:   maxSeq,
			maxUID:   maxUID,
			mv:       mv,
			isRecent: sum.Recent || sess.recentUIDs[sum.UID],
			bodyLow:  strings.ToLower(mv.TextBody + "\n" + mv.HTMLBody + "\n" + extractBodyBlock(mv.Raw)),
			rawLow:   strings.ToLower(mv.Raw),
		}
		if matcher(ctx) {
			if useUID {
				hits = append(hits, strconv.FormatUint(uint64(sum.UID), 10))
			} else {
				hits = append(hits, strconv.FormatUint(uint64(sum.Seq), 10))
			}
		}
	}
	if len(hits) > 0 {
		_ = s.writeLine(sess, "* SEARCH "+strings.Join(hits, " "))
	} else {
		_ = s.writeLine(sess, "* SEARCH")
	}
	_ = s.writeTagged(sess, tag, "OK", "", "SEARCH completed")
}

func (s *Server) handleFetch(sess *imapSession, tag string, args []Token, useUID bool) {
	if len(args) != 2 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: FETCH sequence-set (items)")
		return
	}
	items, err := parseFetchItems(args[1])
	if err != nil {
		_ = s.writeTagged(sess, tag, "BAD", "", err.Error())
		return
	}
	targets, err := s.resolveSet(sess, args[0].Str, useUID)
	if err != nil {
		_ = s.writeTagged(sess, tag, "BAD", "", err.Error())
		return
	}

	// RFC 3501 §6.4.8: UID FETCH MUST implicitly include UID.
	hasUID := false
	setsSeen := false
	hasFlags := false
	for _, it := range items {
		switch it.kind {
		case fetchUID:
			hasUID = true
		case fetchFlags:
			hasFlags = true
		case fetchRFC822, fetchRFC822Text:
			setsSeen = true
		case fetchBodySection:
			if !it.peek {
				setsSeen = true
			}
		}
	}
	if useUID && !hasUID {
		items = append([]fetchItem{{kind: fetchUID}}, items...)
	}

	for _, sum := range targets {
		mv, gerr := s.store.GetByUID(sess.user, sess.selectedFolder, sum.UID)
		if gerr != nil {
			continue
		}
		flags := append([]string(nil), mv.Flags...)
		needEmitFlags := false
		if setsSeen && !sess.readOnly && !hasFlagIn(flags, mail.FlagSeen) {
			if updated, serr := s.store.SetFlags(sess.user, sess.selectedFolder, sum.UID, "add", []string{mail.FlagSeen}); serr == nil {
				flags = updated
				if !hasFlags {
					needEmitFlags = true
				}
			}
		}
		root := mv.RootPart
		if root == nil {
			root, _ = mail.ParseMIMEParts(mv.Raw)
		}

		var wireParts []string
		var sumParts []string
		for _, it := range items {
			k, v := renderFetchItemValue(mv, root, it, flags)
			wireParts = append(wireParts, k+" "+v)
			if strings.Contains(v, "\r\n") && strings.HasPrefix(v, "{") {
				endBr := strings.IndexByte(v, '}')
				sumParts = append(sumParts, k+" "+v[:endBr+1])
			} else {
				sumParts = append(sumParts, k+" "+v)
			}
		}
		if needEmitFlags {
			fv := formatFlagsList(flags)
			wireParts = append(wireParts, "FLAGS "+fv)
			sumParts = append(sumParts, "FLAGS "+fv)
		}
		if err := s.writeFetchLine(sess, sum.Seq, strings.Join(wireParts, " "), strings.Join(sumParts, " ")); err != nil {
			return
		}
		s.fetched.Add(1)
	}
	cmdName := "FETCH"
	if useUID {
		cmdName = "UID FETCH"
	}
	_ = s.writeTagged(sess, tag, "OK", "", cmdName+" completed")
}

func (s *Server) handleStore(sess *imapSession, tag string, args []Token, useUID bool) {
	if len(args) < 3 {
		_ = s.writeTagged(sess, tag, "BAD", "", "Syntax: STORE sequence-set item flags")
		return
	}
	if sess.readOnly {
		_ = s.writeTagged(sess, tag, "NO", "READ-ONLY", "Mailbox is read-only")
		return
	}
	itemRaw := strings.ToUpper(args[1].Str)
	silent := strings.HasSuffix(itemRaw, ".SILENT")
	baseItem := strings.TrimSuffix(itemRaw, ".SILENT")
	var mode string
	switch baseItem {
	case "FLAGS":
		mode = "replace"
	case "+FLAGS":
		mode = "add"
	case "-FLAGS":
		mode = "remove"
	default:
		_ = s.writeTagged(sess, tag, "BAD", "", fmt.Sprintf("Unsupported STORE item: %s", args[1].Str))
		return
	}

	var flags []string
	if args[2].Kind == TokenList {
		for _, fl := range args[2].List {
			if fl.Str != "" {
				flags = append(flags, fl.Str)
			}
		}
	} else {
		for i := 2; i < len(args); i++ {
			if args[i].Str != "" {
				flags = append(flags, args[i].Str)
			}
		}
	}

	targets, err := s.resolveSet(sess, args[0].Str, useUID)
	if err != nil {
		_ = s.writeTagged(sess, tag, "BAD", "", err.Error())
		return
	}
	for _, sum := range targets {
		updated, serr := s.store.SetFlags(sess.user, sess.selectedFolder, sum.UID, mode, flags)
		if serr != nil {
			continue
		}
		if !silent {
			if useUID {
				_ = s.writeLine(sess, fmt.Sprintf("* %d FETCH (UID %d FLAGS %s)", sum.Seq, sum.UID, formatFlagsList(updated)))
			} else {
				_ = s.writeLine(sess, fmt.Sprintf("* %d FETCH (FLAGS %s)", sum.Seq, formatFlagsList(updated)))
			}
		}
	}
	cmdName := "STORE"
	if useUID {
		cmdName = "UID STORE"
	}
	_ = s.writeTagged(sess, tag, "OK", "", cmdName+" completed")
	s.emitSnapshot()
}

func (s *Server) handleCopyOrMove(sess *imapSession, tag string, args []Token, useUID, move bool) {
	cmdName := "COPY"
	if move {
		cmdName = "MOVE"
	}
	if len(args) != 2 {
		_ = s.writeTagged(sess, tag, "BAD", "", fmt.Sprintf("Syntax: %s sequence-set mailbox", cmdName))
		return
	}
	dst, err := s.decodeFolderArg(args[1].Str)
	if err != nil {
		_ = s.writeTagged(sess, tag, "NO", "", err.Error())
		return
	}
	dstFI, ok := s.store.GetFolder(sess.user, dst)
	if !ok {
		_ = s.writeTagged(sess, tag, "NO", "TRYCREATE", "Destination mailbox does not exist")
		return
	}
	targets, err := s.resolveSet(sess, args[0].Str, useUID)
	if err != nil {
		_ = s.writeTagged(sess, tag, "BAD", "", err.Error())
		return
	}
	uids := make([]uint32, len(targets))
	for i, m := range targets {
		uids[i] = m.UID
	}
	var newUIDs []uint32
	if len(uids) > 0 {
		if move {
			if sess.readOnly {
				_ = s.writeTagged(sess, tag, "NO", "READ-ONLY", "Source mailbox is read-only")
				return
			}
			newUIDs, err = s.store.Move(sess.user, sess.selectedFolder, dstFI.Name, uids)
		} else {
			newUIDs, err = s.store.Copy(sess.user, sess.selectedFolder, dstFI.Name, uids)
		}
		if err != nil {
			_ = s.writeTagged(sess, tag, "NO", "", err.Error())
			return
		}
	}
	if move && len(targets) > 0 {
		// Emit EXPUNGE in descending sequence order so sequence numbers stay consistent.
		for i := len(targets) - 1; i >= 0; i-- {
			delete(sess.recentUIDs, targets[i].UID)
			_ = s.writeLine(sess, fmt.Sprintf("* %d EXPUNGE", targets[i].Seq))
		}
		if fi, fok := s.store.GetFolder(sess.user, sess.selectedFolder); fok {
			sess.lastExists = fi.Exists
		}
	}
	code := ""
	if len(uids) > 0 && len(newUIDs) > 0 {
		code = fmt.Sprintf("COPYUID %d %s %s", dstFI.UIDValidity, joinUint32s(uids), joinUint32s(newUIDs))
	}
	_ = s.writeTagged(sess, tag, "OK", code, cmdName+" completed")
	s.emitSnapshot()
}

func joinUint32s(vals []uint32) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = strconv.FormatUint(uint64(v), 10)
	}
	return strings.Join(parts, ",")
}
