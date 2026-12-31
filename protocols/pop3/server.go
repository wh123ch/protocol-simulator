package pop3

import (
	"bufio"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/mail"
)

// ServerStats extends core.ServerGovStats with POP3-specific counters.
type ServerStats struct {
	core.ServerGovStats
	AuthOK        uint64 `json:"authOk"`
	AuthFail      uint64 `json:"authFail"`
	APOPAuthOK    uint64 `json:"apopAuthOk"`
	RetrCount     uint64 `json:"retrCount"`
	TopCount      uint64 `json:"topCount"`
	DeleMarked    uint64 `json:"deleMarked"`
	DeleCommitted uint64 `json:"deleCommitted"`
	RetrBytes     uint64 `json:"retrBytes"`
	LockConflicts uint64 `json:"lockConflicts"`
	TLSRejected   uint64 `json:"tlsRejected"`
}

// Server is a plain-TCP RFC 1939 / RFC 2449 POP3 server simulator.
// It deliberately does NOT advertise or implement STLS / TLS / POP3S (995).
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
	nextConnID atomic.Uint64
	wg         sync.WaitGroup

	lockMu      sync.Mutex
	lockedDrops map[string]string // canonicalEmail -> sessionID

	authOK        atomic.Uint64
	authFail      atomic.Uint64
	apopAuthOK    atomic.Uint64
	retrCount     atomic.Uint64
	topCount      atomic.Uint64
	deleMarked    atomic.Uint64
	deleCommitted atomic.Uint64
	retrBytes     atomic.Uint64
	lockConflicts atomic.Uint64
	tlsRejected   atomic.Uint64
}

// NewServer constructs a POP3 server backed by store (defaults to mail.DefaultStore()).
func NewServer(host core.Host, store *mail.Store) *Server {
	if store == nil {
		store = mail.DefaultStore()
	}
	cfg := DefaultServerConfig()
	return &Server{
		host:        host,
		store:       store,
		gov:         core.NewServerGov(cfg.Governance),
		cfg:         cfg,
		conns:       make(map[string]net.Conn),
		lockedDrops: make(map[string]string),
	}
}

// Store returns the underlying shared mailbox store.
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

// ResetStats clears governance and POP3-specific counters.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.authOK.Store(0)
	s.authFail.Store(0)
	s.apopAuthOK.Store(0)
	s.retrCount.Store(0)
	s.topCount.Store(0)
	s.deleMarked.Store(0)
	s.deleCommitted.Store(0)
	s.retrBytes.Store(0)
	s.lockConflicts.Store(0)
	s.tlsRejected.Store(0)
}

// DisconnectConn forcefully closes an active client connection by ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// LockedMaildrops returns sorted canonical emails currently locked by active sessions.
func (s *Server) LockedMaildrops() []string {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	out := make([]string, 0, len(s.lockedDrops))
	for email := range s.lockedDrops {
		out = append(out, email)
	}
	sort.Strings(out)
	return out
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
		return fmt.Errorf(core.Tr("启动 POP3 监听失败 (%s): %w", "Failed to listen POP3 (%s): %w"), addr, err)
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln)
	listenAddr := s.listenAddr
	dom := s.cfg.Domain
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("POP3 服务端已启动，监听 %s（域名=%s，纯明文无 TLS）", "POP3 server started on %s (domain=%s, plain TCP no TLS)"), listenAddr, dom), "", false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active connections cleanly (<2s).
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.ln
	s.ln = nil
	conns := make([]net.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("POP3 服务端已停止", "POP3 server stopped"), "", false)
	s.emitSnapshot()
	return nil
}

// SnapshotMap builds a JSON-safe snapshot map for get_snapshot and pop3:data events.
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
			AuthOK:         s.authOK.Load(),
			AuthFail:       s.authFail.Load(),
			APOPAuthOK:     s.apopAuthOK.Load(),
			RetrCount:      s.retrCount.Load(),
			TopCount:       s.topCount.Load(),
			DeleMarked:     s.deleMarked.Load(),
			DeleCommitted:  s.deleCommitted.Load(),
			RetrBytes:      s.retrBytes.Load(),
			LockConflicts:  s.lockConflicts.Load(),
			TLSRejected:    s.tlsRejected.Load(),
		},
		"conns":       conns,
		"lockedDrops": s.LockedMaildrops(),
		"accounts":    s.store.ListAccounts(),
		"storeStats":  s.store.Stats(),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("pop3:data", s.SnapshotMap())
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
		fields = []core.FieldDetail{{Name: "POP3.Frame", Raw: fc, Value: summary}}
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
			_, _ = conn.Write([]byte("-ERR [SYS/TEMP] Service unavailable\r\n"))
			_ = conn.Close()
			s.logSys("REJECT", reason, peer, true)
			continue
		}

		seq := s.nextConnID.Add(1)
		id := fmt.Sprintf("pop3-%d", seq)
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[id] = conn
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, core.Tr("认证态 (AUTHORIZATION)", "AUTHORIZATION"), func() { _ = conn.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), peer, id), peer, false)

		s.wg.Add(1)
		go s.handleConn(id, seq, conn, peer)
	}
}

type maildropMsg struct {
	seq     int
	uid     uint32
	uidl    string
	raw     string
	size    int
	deleted bool
}

type pop3Session struct {
	id            string
	conn          net.Conn
	br            *bufio.Reader
	peer          string
	peerIP        string
	state         string
	apopTimestamp string
	pendingUser   string
	authUser      string
	authMethod    string
	msgs          []maildropMsg
}

func (sess *pop3Session) nonDeletedStats() (count, totalSize int) {
	for _, m := range sess.msgs {
		if !m.deleted {
			count++
			totalSize += m.size
		}
	}
	return count, totalSize
}

func (sess *pop3Session) lookupMsg(arg string) (int, *maildropMsg, string) {
	numStr := strings.TrimSpace(arg)
	if numStr == "" {
		return -1, nil, "Missing message number"
	}
	n, err := strconv.Atoi(numStr)
	if err != nil || n < 1 || n > len(sess.msgs) {
		return -1, nil, fmt.Sprintf("no such message, only %d messages in maildrop", len(sess.msgs))
	}
	m := &sess.msgs[n-1]
	if m.deleted {
		return n - 1, m, fmt.Sprintf("message %d already deleted", n)
	}
	return n - 1, m, ""
}

func (s *Server) acquireMaildropLock(email, sessID string) bool {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	if owner, busy := s.lockedDrops[email]; busy && owner != sessID {
		return false
	}
	s.lockedDrops[email] = sessID
	return true
}

func (s *Server) releaseMaildropLock(email, sessID string) {
	if email == "" {
		return
	}
	s.lockMu.Lock()
	if owner, ok := s.lockedDrops[email]; ok && owner == sessID {
		delete(s.lockedDrops, email)
	}
	s.lockMu.Unlock()
}

func (s *Server) loadMaildropSnapshot(email string) ([]maildropMsg, error) {
	fi, ok := s.store.GetFolder(email, mail.FolderINBOX)
	if !ok {
		return nil, errors.New("INBOX not found")
	}
	summaries, err := s.store.List(email, mail.FolderINBOX)
	if err != nil {
		return nil, err
	}
	items := make([]maildropMsg, 0, len(summaries))
	for i, sum := range summaries {
		raw, gerr := s.store.GetRawByUID(email, mail.FolderINBOX, sum.UID)
		if gerr != nil {
			continue
		}
		norm := EnsureTrailingCRLF(raw)
		items = append(items, maildropMsg{
			seq:  i + 1,
			uid:  sum.UID,
			uidl: FormatUIDL(fi.UIDValidity, sum.UID),
			raw:  norm,
			size: len(norm),
		})
	}
	return items, nil
}

func (s *Server) lookupAccountSecret(identity string) (canonicalEmail string, secret string, enabled bool, found bool) {
	norm := mail.NormalizeAddress(identity)
	if norm == "" {
		return "", "", false, false
	}
	accs := s.store.ExportAccountsConfig()
	for _, a := range accs {
		if strings.EqualFold(a.Email, norm) {
			return a.Email, a.Password, a.Enabled, true
		}
	}
	if !strings.Contains(norm, "@") {
		var matches []mail.Account
		for _, a := range accs {
			if strings.EqualFold(a.Username, norm) {
				matches = append(matches, a)
			}
		}
		if len(matches) > 0 {
			sort.Slice(matches, func(i, j int) bool { return matches[i].Email < matches[j].Email })
			m := matches[0]
			return m.Email, m.Password, m.Enabled, true
		}
	}
	return "", "", false, false
}

func (s *Server) sendSingleLine(sess *pop3Session, ok bool, text string, cmdHint string) error {
	prefix := "+OK"
	if !ok {
		prefix = "-ERR"
	}
	firstLine := prefix
	if text != "" {
		firstLine = prefix + " " + text
	}
	raw := firstLine + "\r\n"
	_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := sess.conn.Write([]byte(raw)); err != nil {
		return err
	}
	sum, fc, rhex, fields, isErr := DescribeReply(ok, firstLine, nil, raw, cmdHint)
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sess.id, 0, len(raw), isErr)
	s.gov.SetLastSummary(sum)
	if isErr {
		s.gov.IncError()
	}
	s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, isErr)
	return nil
}

func (s *Server) sendMultiLine(sess *pop3Session, headerText string, payload string, bodyLinesForLog []string, cmdHint string) error {
	firstLine := "+OK"
	if headerText != "" {
		firstLine = "+OK " + headerText
	}
	var sb strings.Builder
	sb.WriteString(firstLine)
	sb.WriteString("\r\n")
	if payload != "" {
		stuffed := mail.DotStuff(payload)
		if !strings.HasSuffix(stuffed, "\r\n") {
			stuffed += "\r\n"
		}
		sb.WriteString(stuffed)
	}
	sb.WriteString(".\r\n")
	wire := sb.String()

	_ = sess.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := sess.conn.Write([]byte(wire)); err != nil {
		return err
	}

	logLines := bodyLinesForLog
	if logLines == nil && payload != "" {
		logLines = strings.Split(strings.TrimSuffix(mail.EnsureCRLF(payload), "\r\n"), "\r\n")
	}
	sum, fc, rhex, fields, isErr := DescribeReply(true, firstLine, logLines, wire, cmdHint)
	s.gov.IncTx(len(wire))
	s.gov.TouchConn(sess.id, 0, len(wire), isErr)
	s.gov.SetLastSummary(sum)
	s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, isErr)
	return nil
}

func (s *Server) sendRawFault(sess *pop3Session, raw string) error {
	_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := sess.conn.Write([]byte(raw)); err != nil {
		return err
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sess.id, 0, len(raw), true)
	s.gov.IncError()
	s.logFrame(core.DirTX, sess.peer, "FAULT", core.Tr("异常注入：截断应答", "Fault injection: truncated reply"), TextToHex(raw), []core.FieldDetail{
		{Name: "POP3.Fault", Raw: core.FaultTruncate, Value: raw},
	}, true)
	return nil
}

func (s *Server) readBoundedLine(br *bufio.Reader, maxLen int) (string, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err != nil {
			return "", err
		}
		buf = append(buf, chunk...)
		if len(buf) > maxLen {
			for isPrefix {
				_, isPrefix, err = br.ReadLine()
				if err != nil {
					break
				}
			}
			return string(buf), errors.New("line too long")
		}
		if !isPrefix {
			return string(buf), nil
		}
	}
}

func (s *Server) handleConn(id string, seq uint64, conn net.Conn, peer string) {
	var sess *pop3Session
	defer s.wg.Done()
	defer func() {
		if sess != nil && sess.authUser != "" {
			// RFC 1939 §6: abnormal disconnect MUST NOT commit DELE; only release lock.
			s.releaseMaildropLock(sess.authUser, id)
		}
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, id)
		s.mu.Unlock()
		s.gov.UnregisterConn(id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), peer, id), peer, false)
		s.emitSnapshot()
	}()

	hostIP, _, splitErr := net.SplitHostPort(peer)
	if splitErr != nil {
		hostIP = peer
	}
	cfg := s.GetConfig()
	apopTS := ""
	greet := cfg.Greeting
	if cfg.EnableAPOP {
		apopTS = fmt.Sprintf("<%d.%d.%d@%s>", os.Getpid(), time.Now().UnixNano(), seq, cfg.Domain)
		greet = greet + " " + apopTS
	}
	sess = &pop3Session{
		id:            id,
		conn:          conn,
		br:            bufio.NewReaderSize(conn, 8192),
		peer:          peer,
		peerIP:        hostIP,
		state:         StateAuthorization,
		apopTimestamp: apopTS,
	}

	if err := s.sendSingleLine(sess, true, greet, ""); err != nil {
		return
	}

	for {
		cfg = s.GetConfig()
		_ = conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		line, err := s.readBoundedLine(sess.br, MaxCmdLineLen)
		if err != nil {
			if err.Error() == "line too long" {
				s.gov.IncError()
				_ = s.sendSingleLine(sess, false, "Command line too long", "")
				continue
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}

		s.gov.IncRx(len(line) + 2)
		s.gov.TouchConn(id, len(line)+2, 0, false)
		cmd, arg := ParseCommand(line)
		sum, fc, rhex, fields, cmdErr := DescribeCommand(line)
		s.logFrame(core.DirRX, peer, fc, sum, rhex, fields, cmdErr)
		s.gov.SetLastSummary(sum)

		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		if cmd != "" && s.gov.IsOpDisabled(cmd) {
			_ = s.sendSingleLine(sess, false, "Command disabled by policy", cmd)
			continue
		}
		if outcome, hit := s.gov.MatchFault(cmd, s.faultTarget(sess, arg)); hit {
			if s.applyFault(sess, cmd, outcome) {
				if outcome.Action == core.FaultDisconnect {
					return
				}
				continue
			}
		}

		switch cmd {
		case "CAPA":
			// RFC 2449 §5: valid in AUTHORIZATION and TRANSACTION; NEVER advertise STLS!
			caps := make([]string, 0, 5)
			if cfg.EnableTop {
				caps = append(caps, "TOP")
			}
			if cfg.AllowUserPass {
				caps = append(caps, "USER")
			}
			caps = append(caps, "UIDL", "RESP-CODES", "IMPLEMENTATION "+ImplementationTag)
			if err := s.sendMultiLine(sess, "Capability list follows", strings.Join(caps, "\r\n")+"\r\n", caps, "CAPA"); err != nil {
				return
			}

		case "STLS":
			// Explicitly reject STLS in every state (no TLS/POP3S).
			s.tlsRejected.Add(1)
			_ = s.sendSingleLine(sess, false, "STLS not supported (TLS disabled)", "STLS")

		case "QUIT":
			s.handleQuit(sess)
			return

		case "USER":
			if sess.state != StateAuthorization {
				_ = s.sendSingleLine(sess, false, "Command not permitted in "+sess.state+" state", "USER")
				continue
			}
			if !cfg.AllowUserPass {
				s.authFail.Add(1)
				_ = s.sendSingleLine(sess, false, "USER/PASS authentication disabled", "USER")
				continue
			}
			user := strings.TrimSpace(arg)
			if user == "" {
				s.authFail.Add(1)
				sess.pendingUser = ""
				_ = s.sendSingleLine(sess, false, "Syntax: USER name", "USER")
				continue
			}
			if _, _, enabled, found := s.lookupAccountSecret(user); !found || !enabled {
				s.authFail.Add(1)
				sess.pendingUser = ""
				_ = s.sendSingleLine(sess, false, fmt.Sprintf("never heard of mailbox %s", user), "USER")
				continue
			}
			sess.pendingUser = user
			_ = s.sendSingleLine(sess, true, fmt.Sprintf("user %s accepted", user), "USER")

		case "PASS":
			if sess.state != StateAuthorization {
				_ = s.sendSingleLine(sess, false, "Command not permitted in "+sess.state+" state", "PASS")
				continue
			}
			if !cfg.AllowUserPass {
				s.authFail.Add(1)
				_ = s.sendSingleLine(sess, false, "USER/PASS authentication disabled", "PASS")
				continue
			}
			if sess.pendingUser == "" {
				s.authFail.Add(1)
				_ = s.sendSingleLine(sess, false, "Send USER command first", "PASS")
				continue
			}
			user := sess.pendingUser
			sess.pendingUser = "" // RFC 1939 §7: PASS only immediately follows a successful USER
			if arg == "" {
				s.authFail.Add(1)
				_ = s.sendSingleLine(sess, false, "Syntax: PASS password", "PASS")
				continue
			}
			canonical, ok := s.store.Authenticate(user, arg)
			if !ok {
				s.authFail.Add(1)
				_ = s.sendSingleLine(sess, false, "[AUTH] invalid password", "PASS")
				continue
			}
			s.enterTransaction(sess, canonical, "USER/PASS", "PASS")

		case "APOP":
			if sess.state != StateAuthorization {
				_ = s.sendSingleLine(sess, false, "Command not permitted in "+sess.state+" state", "APOP")
				continue
			}
			if !cfg.EnableAPOP || sess.apopTimestamp == "" {
				s.authFail.Add(1)
				_ = s.sendSingleLine(sess, false, "APOP authentication disabled", "APOP")
				continue
			}
			parts := strings.Fields(arg)
			if len(parts) != 2 {
				s.authFail.Add(1)
				_ = s.sendSingleLine(sess, false, "Syntax: APOP name digest", "APOP")
				continue
			}
			name, digest := parts[0], parts[1]
			canonical, secret, enabled, found := s.lookupAccountSecret(name)
			if !found || !enabled {
				s.authFail.Add(1)
				_ = s.sendSingleLine(sess, false, "[AUTH] permission denied", "APOP")
				continue
			}
			expected := ComputeAPOPDigest(sess.apopTimestamp, secret)
			if len(digest) != len(expected) || subtle.ConstantTimeCompare([]byte(digest), []byte(expected)) != 1 {
				s.authFail.Add(1)
				_ = s.sendSingleLine(sess, false, "[AUTH] permission denied", "APOP")
				continue
			}
			s.apopAuthOK.Add(1)
			s.enterTransaction(sess, canonical, "APOP", "APOP")

		case "STAT":
			if sess.state != StateTransaction {
				_ = s.sendSingleLine(sess, false, "Command only valid in TRANSACTION state", "STAT")
				continue
			}
			cnt, sz := sess.nonDeletedStats()
			_ = s.sendSingleLine(sess, true, fmt.Sprintf("%d %d", cnt, sz), "STAT")

		case "LIST":
			if sess.state != StateTransaction {
				_ = s.sendSingleLine(sess, false, "Command only valid in TRANSACTION state", "LIST")
				continue
			}
			if strings.TrimSpace(arg) != "" {
				_, m, emsg := sess.lookupMsg(arg)
				if emsg != "" {
					_ = s.sendSingleLine(sess, false, emsg, "LIST")
					continue
				}
				_ = s.sendSingleLine(sess, true, fmt.Sprintf("%d %d", m.seq, m.size), "LIST")
				continue
			}
			cnt, sz := sess.nonDeletedStats()
			lines := make([]string, 0, cnt)
			for _, m := range sess.msgs {
				if !m.deleted {
					lines = append(lines, fmt.Sprintf("%d %d", m.seq, m.size))
				}
			}
			payload := ""
			if len(lines) > 0 {
				payload = strings.Join(lines, "\r\n") + "\r\n"
			}
			if err := s.sendMultiLine(sess, fmt.Sprintf("%d messages (%d octets)", cnt, sz), payload, lines, "LIST"); err != nil {
				return
			}

		case "UIDL":
			if sess.state != StateTransaction {
				_ = s.sendSingleLine(sess, false, "Command only valid in TRANSACTION state", "UIDL")
				continue
			}
			if strings.TrimSpace(arg) != "" {
				_, m, emsg := sess.lookupMsg(arg)
				if emsg != "" {
					_ = s.sendSingleLine(sess, false, emsg, "UIDL")
					continue
				}
				_ = s.sendSingleLine(sess, true, fmt.Sprintf("%d %s", m.seq, m.uidl), "UIDL")
				continue
			}
			lines := make([]string, 0, len(sess.msgs))
			for _, m := range sess.msgs {
				if !m.deleted {
					lines = append(lines, fmt.Sprintf("%d %s", m.seq, m.uidl))
				}
			}
			payload := ""
			if len(lines) > 0 {
				payload = strings.Join(lines, "\r\n") + "\r\n"
			}
			if err := s.sendMultiLine(sess, "unique-id listing follows", payload, lines, "UIDL"); err != nil {
				return
			}

		case "RETR":
			if sess.state != StateTransaction {
				_ = s.sendSingleLine(sess, false, "Command only valid in TRANSACTION state", "RETR")
				continue
			}
			_, m, emsg := sess.lookupMsg(arg)
			if emsg != "" {
				_ = s.sendSingleLine(sess, false, emsg, "RETR")
				continue
			}
			s.retrCount.Add(1)
			s.retrBytes.Add(uint64(m.size))
			if err := s.sendMultiLine(sess, fmt.Sprintf("%d octets", m.size), m.raw, nil, "RETR"); err != nil {
				return
			}

		case "TOP":
			if sess.state != StateTransaction {
				_ = s.sendSingleLine(sess, false, "Command only valid in TRANSACTION state", "TOP")
				continue
			}
			if !cfg.EnableTop {
				_ = s.sendSingleLine(sess, false, "TOP command disabled", "TOP")
				continue
			}
			parts := strings.Fields(arg)
			if len(parts) != 2 {
				_ = s.sendSingleLine(sess, false, "Syntax: TOP msg lines", "TOP")
				continue
			}
			_, m, emsg := sess.lookupMsg(parts[0])
			if emsg != "" {
				_ = s.sendSingleLine(sess, false, emsg, "TOP")
				continue
			}
			nLines, nerr := strconv.Atoi(parts[1])
			if nerr != nil || nLines < 0 {
				_ = s.sendSingleLine(sess, false, "Line count must be a non-negative integer", "TOP")
				continue
			}
			s.topCount.Add(1)
			payload := BuildTopPayload(m.raw, nLines)
			if err := s.sendMultiLine(sess, "top of message follows", payload, nil, "TOP"); err != nil {
				return
			}

		case "DELE":
			if sess.state != StateTransaction {
				_ = s.sendSingleLine(sess, false, "Command only valid in TRANSACTION state", "DELE")
				continue
			}
			_, m, emsg := sess.lookupMsg(arg)
			if emsg != "" {
				_ = s.sendSingleLine(sess, false, emsg, "DELE")
				continue
			}
			m.deleted = true
			s.deleMarked.Add(1)
			_ = s.sendSingleLine(sess, true, fmt.Sprintf("message %d deleted", m.seq), "DELE")

		case "RSET":
			if sess.state != StateTransaction {
				_ = s.sendSingleLine(sess, false, "Command only valid in TRANSACTION state", "RSET")
				continue
			}
			for i := range sess.msgs {
				sess.msgs[i].deleted = false
			}
			cnt, sz := sess.nonDeletedStats()
			_ = s.sendSingleLine(sess, true, fmt.Sprintf("maildrop has %d messages (%d octets)", cnt, sz), "RSET")

		case "NOOP":
			if sess.state != StateTransaction {
				_ = s.sendSingleLine(sess, false, "Command only valid in TRANSACTION state", "NOOP")
				continue
			}
			_ = s.sendSingleLine(sess, true, "", "NOOP")

		case "":
			_ = s.sendSingleLine(sess, false, "Syntax error: empty command", "")

		default:
			_ = s.sendSingleLine(sess, false, "Command not recognized or not implemented", cmd)
		}
	}
}

func (s *Server) enterTransaction(sess *pop3Session, canonical, method, cmdHint string) {
	if !s.acquireMaildropLock(canonical, sess.id) {
		s.lockConflicts.Add(1)
		s.authFail.Add(1)
		_ = s.sendSingleLine(sess, false, "[IN-USE] Maildrop already locked", cmdHint)
		return
	}
	msgs, err := s.loadMaildropSnapshot(canonical)
	if err != nil {
		s.releaseMaildropLock(canonical, sess.id)
		s.authFail.Add(1)
		_ = s.sendSingleLine(sess, false, "[SYS/TEMP] Unable to open maildrop", cmdHint)
		return
	}
	sess.authUser = canonical
	sess.authMethod = method
	sess.state = StateTransaction
	sess.msgs = msgs
	s.authOK.Add(1)
	s.gov.SetConnIdentity(sess.id, fmt.Sprintf("%s (%s)", canonical, method))
	cnt, sz := sess.nonDeletedStats()
	_ = s.sendSingleLine(sess, true, fmt.Sprintf("maildrop has %d messages (%d octets)", cnt, sz), cmdHint)
	s.emitSnapshot()
}

func (s *Server) handleQuit(sess *pop3Session) {
	if sess.state != StateTransaction {
		_ = s.sendSingleLine(sess, true, "POP3 server signing off", "QUIT")
		return
	}
	// RFC 1939 §6: Enter UPDATE state ONLY upon QUIT from TRANSACTION state.
	sess.state = StateUpdate
	var deleted, failed, left int
	for _, m := range sess.msgs {
		if !m.deleted {
			left++
			continue
		}
		if err := s.store.DeleteByUID(sess.authUser, mail.FolderINBOX, m.uid); err != nil {
			failed++
			continue
		}
		deleted++
		s.deleCommitted.Add(1)
	}
	if failed > 0 {
		_ = s.sendSingleLine(sess, false, "some deleted messages not removed", "QUIT")
	} else if left == 0 {
		_ = s.sendSingleLine(sess, true, "POP3 server signing off (maildrop empty)", "QUIT")
	} else {
		_ = s.sendSingleLine(sess, true, fmt.Sprintf("POP3 server signing off (%d messages left)", left), "QUIT")
	}
	if deleted > 0 {
		s.emitSnapshot()
	}
}

func (s *Server) faultTarget(sess *pop3Session, arg string) string {
	if sess.authUser != "" {
		return sess.peerIP + " " + sess.authUser + " " + arg
	}
	return sess.peerIP + " " + arg
}

func (s *Server) applyFault(sess *pop3Session, cmd string, outcome core.FaultOutcome) bool {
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
		raw := "+OK POP3 response\r\n"
		_ = s.sendRawFault(sess, string(core.ApplyFrameFault(core.FaultTruncate, []byte(raw))))
		return true
	case core.FaultErrorCode:
		code := strings.TrimSpace(outcome.ErrorCode)
		note := strings.TrimSpace(outcome.Note)
		if note == "" {
			note = "Fault injected by simulator"
		}
		var msg string
		switch {
		case strings.HasPrefix(strings.ToUpper(code), "-ERR"):
			rest := strings.TrimSpace(code[4:])
			if rest != "" {
				msg = rest + " " + note
			} else {
				msg = note
			}
		case code != "":
			msg = code + " " + note
		default:
			msg = note
		}
		_ = s.sendSingleLine(sess, false, msg, cmd)
		return true
	default:
		return false
	}
}
