package smtp

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/mail"
)

const maxDeliveryRecords = 200

// ServerStats extends core.ServerGovStats with SMTP-specific counters.
type ServerStats struct {
	core.ServerGovStats
	AuthOK       uint64 `json:"authOk"`
	AuthFail     uint64 `json:"authFail"`
	Delivered    uint64 `json:"delivered"`
	RejectedRcpt uint64 `json:"rejectedRcpt"`
	DataBytes    uint64 `json:"dataBytes"`
	TLSRejected  uint64 `json:"tlsRejected"`
}

// Server is a plain-TCP RFC 5321/5322/4954/4616 SMTP server simulator.
// It deliberately does NOT advertise or implement STARTTLS / TLS / SMTPS.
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
	deliveries []DeliveryRecord
	nextConnID atomic.Uint64
	wg         sync.WaitGroup

	authOK       atomic.Uint64
	authFail     atomic.Uint64
	delivered    atomic.Uint64
	rejectedRcpt atomic.Uint64
	dataBytes    atomic.Uint64
	tlsRejected  atomic.Uint64
}

// NewServer constructs an SMTP server backed by store (defaults to mail.DefaultStore()).
func NewServer(host core.Host, store *mail.Store) *Server {
	if store == nil {
		store = mail.DefaultStore()
	}
	cfg := DefaultServerConfig()
	return &Server{
		host:  host,
		store: store,
		gov:   core.NewServerGov(cfg.Governance),
		cfg:   cfg,
		conns: make(map[string]net.Conn),
	}
}

// Store returns the underlying mailbox store.
func (s *Server) Store() *mail.Store { return s.store }

// GetConfig returns a defensive copy of the active server configuration.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.RelayDomains = append([]string(nil), s.cfg.RelayDomains...)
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

// ResetStats clears governance and SMTP-specific counters.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.authOK.Store(0)
	s.authFail.Store(0)
	s.delivered.Store(0)
	s.rejectedRcpt.Store(0)
	s.dataBytes.Store(0)
	s.tlsRejected.Store(0)
}

// DisconnectConn forcefully closes an active client connection by ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// ClearDeliveries empties the recent delivery transaction log.
func (s *Server) ClearDeliveries() {
	s.mu.Lock()
	s.deliveries = nil
	s.mu.Unlock()
	s.emitSnapshot()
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
		return fmt.Errorf(core.Tr("启动 SMTP 监听失败 (%s): %w", "Failed to listen SMTP (%s): %w"), addr, err)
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

	s.logSys("START", fmt.Sprintf(core.Tr("SMTP 服务端已启动，监听 %s（域名=%s，纯明文无 TLS）", "SMTP server started on %s (domain=%s, plain TCP no TLS)"), listenAddr, dom), "", false)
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
	s.logSys("STOP", core.Tr("SMTP 服务端已停止", "SMTP server stopped"), "", false)
	s.emitSnapshot()
	return nil
}

// SnapshotMap builds a JSON-safe snapshot map for get_snapshot and smtp:data events.
func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	listen := s.listenAddr
	running := s.running
	deliv := make([]DeliveryRecord, len(s.deliveries))
	copy(deliv, s.deliveries)
	s.mu.RUnlock()

	return map[string]any{
		"running":    running,
		"listenAddr": listen,
		"config":     s.GetConfig(),
		"stats": ServerStats{
			ServerGovStats: gst,
			AuthOK:         s.authOK.Load(),
			AuthFail:       s.authFail.Load(),
			Delivered:      s.delivered.Load(),
			RejectedRcpt:   s.rejectedRcpt.Load(),
			DataBytes:      s.dataBytes.Load(),
			TLSRejected:    s.tlsRejected.Load(),
		},
		"conns":      conns,
		"deliveries": deliv,
		"accounts":   s.store.ListAccounts(),
		"storeStats": s.store.Stats(),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("smtp:data", s.SnapshotMap())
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
		fields = []core.FieldDetail{{Name: "SMTP.Frame", Raw: fc, Value: summary}}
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
			_, _ = conn.Write([]byte("421 4.3.2 Service unavailable\r\n"))
			_ = conn.Close()
			s.logSys("REJECT", reason, peer, true)
			continue
		}

		id := fmt.Sprintf("smtp-%d", s.nextConnID.Add(1))
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[id] = conn
		s.mu.Unlock()

		closeFn := func() { _ = conn.Close() }
		s.gov.RegisterConn(id, peer, core.Tr("未认证", "Unauthenticated"), closeFn)
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), peer, id), peer, false)

		s.wg.Add(1)
		go s.handleConn(id, conn, peer)
	}
}

type smtpSession struct {
	id           string
	conn         net.Conn
	br           *bufio.Reader
	peer         string
	peerIP       string
	heloSeen     bool
	heloDomain   string
	usedEHLO     bool
	authDone     bool
	authUser     string
	mailFrom     string
	mailFromNull bool
	inMailTx     bool
	rcptTo       []string
	declaredSize int
}

func (sess *smtpSession) resetTx() {
	sess.mailFrom = ""
	sess.mailFromNull = false
	sess.inMailTx = false
	sess.rcptTo = nil
	sess.declaredSize = 0
}

func (s *Server) sendReply(sess *smtpSession, code int, lines []string) error {
	var sb strings.Builder
	for i, text := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		sb.WriteString(strconv.Itoa(code))
		sb.WriteString(sep)
		sb.WriteString(text)
		sb.WriteString("\r\n")
	}
	raw := sb.String()
	replyLines := make([]string, len(lines))
	for i, text := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		replyLines[i] = fmt.Sprintf("%d%s%s", code, sep, text)
	}
	_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := sess.conn.Write([]byte(raw))
	if err != nil {
		return err
	}
	sum, fc, rhex, fields, isErr := DescribeReply(code, replyLines, raw)
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sess.id, 0, len(raw), isErr)
	s.gov.SetLastSummary(sum)
	if isErr {
		s.gov.IncError()
	}
	s.logFrame(core.DirTX, sess.peer, fc, sum, rhex, fields, isErr)
	return nil
}

func (s *Server) sendRawFault(sess *smtpSession, raw string) error {
	_ = sess.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := sess.conn.Write([]byte(raw))
	if err != nil {
		return err
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sess.id, 0, len(raw), true)
	s.gov.IncError()
	s.logFrame(core.DirTX, sess.peer, "FAULT", core.Tr("异常注入：截断应答", "Fault injection: truncated reply"), TextToHex(raw), []core.FieldDetail{
		{Name: "SMTP.Fault", Raw: core.FaultTruncate, Value: raw},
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
			// Drain remainder of line if truncated.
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

	hostIP, _, splitErr := net.SplitHostPort(peer)
	if splitErr != nil {
		hostIP = peer
	}
	sess := &smtpSession{
		id:     id,
		conn:   conn,
		br:     bufio.NewReaderSize(conn, 16384),
		peer:   peer,
		peerIP: hostIP,
	}

	cfg := s.GetConfig()
	if err := s.sendReply(sess, 220, []string{fmt.Sprintf("%s %s", cfg.Domain, cfg.Greeting)}); err != nil {
		return
	}

	for {
		cfg = s.GetConfig()
		_ = conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		line, err := s.readBoundedLine(sess.br, MaxAuthLineLen)
		if err != nil {
			if err.Error() == "line too long" {
				s.gov.IncError()
				_ = s.sendReply(sess, 500, []string{"5.5.6 Line too long"})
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
		sum, fc, rhex, fields, cmdErr := DescribeCommand(line, AuthStageNone)
		s.logFrame(core.DirRX, peer, fc, sum, rhex, fields, cmdErr)
		s.gov.SetLastSummary(sum)

		// Apply global delay and disabled op / fault injection.
		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		if cmd != "" && s.gov.IsOpDisabled(cmd) {
			_ = s.sendReply(sess, 502, []string{"5.5.1 Command disabled by policy"})
			continue
		}
		if outcome, hit := s.gov.MatchFault(cmd, s.faultTarget(sess, arg)); hit {
			if s.applyFault(sess, outcome) {
				if outcome.Action == core.FaultDisconnect {
					return
				}
				continue
			}
		}

		switch cmd {
		case "EHLO":
			if strings.TrimSpace(arg) == "" {
				_ = s.sendReply(sess, 501, []string{"Syntax: EHLO hostname"})
				continue
			}
			sess.resetTx()
			sess.heloSeen = true
			sess.usedEHLO = true
			sess.heloDomain = strings.TrimSpace(arg)
			// Explicitly NO STARTTLS advertisement!
			caps := []string{
				fmt.Sprintf("%s Hello %s", cfg.Domain, sess.heloDomain),
				fmt.Sprintf("SIZE %d", cfg.MaxMessageSize),
				"8BITMIME",
				"PIPELINING",
				"AUTH PLAIN LOGIN",
			}
			_ = s.sendReply(sess, 250, caps)

		case "HELO":
			if strings.TrimSpace(arg) == "" {
				_ = s.sendReply(sess, 501, []string{"Syntax: HELO hostname"})
				continue
			}
			sess.resetTx()
			sess.heloSeen = true
			sess.usedEHLO = false
			sess.heloDomain = strings.TrimSpace(arg)
			_ = s.sendReply(sess, 250, []string{fmt.Sprintf("%s Hello %s", cfg.Domain, sess.heloDomain)})

		case "STARTTLS":
			s.tlsRejected.Add(1)
			_ = s.sendReply(sess, 502, []string{"5.5.1 Command not implemented (TLS disabled)"})

		case "AUTH":
			s.handleAuth(sess, arg)

		case "MAIL":
			if cfg.RequireAuth && !sess.authDone {
				_ = s.sendReply(sess, 530, []string{"5.7.0 Authentication required"})
				continue
			}
			if !sess.heloSeen {
				_ = s.sendReply(sess, 503, []string{"5.5.1 Error: send HELO/EHLO first"})
				continue
			}
			if sess.inMailTx {
				_ = s.sendReply(sess, 503, []string{"5.5.1 Error: nested MAIL command"})
				continue
			}
			addr, params, isNull, perr := ParseEnvelopePath(arg, "FROM:")
			if perr != nil {
				_ = s.sendReply(sess, 501, []string{"5.5.4 " + perr.Error()})
				continue
			}
			if !isNull && !strings.Contains(addr, "@") && !strings.EqualFold(addr, "postmaster") {
				_ = s.sendReply(sess, 501, []string{"5.1.7 Bad sender address syntax"})
				continue
			}
			if szStr, ok := params["SIZE"]; ok {
				sz, err := strconv.Atoi(szStr)
				if err != nil || sz < 0 {
					_ = s.sendReply(sess, 501, []string{"5.5.4 Invalid SIZE parameter"})
					continue
				}
				if sz > cfg.MaxMessageSize {
					_ = s.sendReply(sess, 552, []string{fmt.Sprintf("5.3.4 Message size exceeds fixed limit (%d)", cfg.MaxMessageSize)})
					continue
				}
				sess.declaredSize = sz
			}
			if bodyVal, ok := params["BODY"]; ok {
				bu := strings.ToUpper(bodyVal)
				if bu != "7BIT" && bu != "8BITMIME" {
					_ = s.sendReply(sess, 555, []string{"5.5.4 Unsupported BODY parameter"})
					continue
				}
			}
			sess.mailFrom = addr
			sess.mailFromNull = isNull
			sess.inMailTx = true
			sess.rcptTo = nil
			_ = s.sendReply(sess, 250, []string{"2.1.0 Ok"})

		case "RCPT":
			if cfg.RequireAuth && !sess.authDone {
				_ = s.sendReply(sess, 530, []string{"5.7.0 Authentication required"})
				continue
			}
			if !sess.inMailTx {
				_ = s.sendReply(sess, 503, []string{"5.5.1 Error: need MAIL command"})
				continue
			}
			if len(sess.rcptTo) >= cfg.MaxRecipients {
				s.rejectedRcpt.Add(1)
				_ = s.sendReply(sess, 452, []string{"4.5.3 Too many recipients"})
				continue
			}
			addr, _, isNull, perr := ParseEnvelopePath(arg, "TO:")
			if perr != nil || isNull {
				s.rejectedRcpt.Add(1)
				_ = s.sendReply(sess, 501, []string{"5.1.3 Bad recipient address syntax"})
				continue
			}
			// RFC 5321 §4.5.1: accept Postmaster case-insensitively (even without domain).
			if strings.EqualFold(addr, "postmaster") || strings.EqualFold(mail.LocalPartOf(addr), "postmaster") {
				if s.store.HasAccount("admin@" + cfg.Domain) {
					addr = "admin@" + cfg.Domain
				} else if !strings.Contains(addr, "@") {
					addr = "postmaster@" + cfg.Domain
				}
			}
			if !strings.Contains(addr, "@") {
				s.rejectedRcpt.Add(1)
				_ = s.sendReply(sess, 553, []string{"5.1.3 Recipient address must include domain"})
				continue
			}
			dom := mail.DomainOf(addr)
			localDom := s.isLocalOrRelayDomain(cfg, dom)
			if !localDom && !cfg.AllowRelay {
				s.rejectedRcpt.Add(1)
				_ = s.sendReply(sess, 550, []string{"5.7.1 Relaying denied"})
				continue
			}
			if localDom && !cfg.AutoCreateMailbox && !s.store.HasAccount(addr) {
				s.rejectedRcpt.Add(1)
				_ = s.sendReply(sess, 550, []string{fmt.Sprintf("5.1.1 <%s>: User unknown", addr)})
				continue
			}
			sess.rcptTo = append(sess.rcptTo, addr)
			_ = s.sendReply(sess, 250, []string{"2.1.5 Ok"})

		case "DATA":
			if cfg.RequireAuth && !sess.authDone {
				_ = s.sendReply(sess, 530, []string{"5.7.0 Authentication required"})
				continue
			}
			if !sess.inMailTx || len(sess.rcptTo) == 0 {
				_ = s.sendReply(sess, 503, []string{"5.5.1 Error: need RCPT command"})
				continue
			}
			if strings.TrimSpace(arg) != "" {
				_ = s.sendReply(sess, 501, []string{"5.5.4 DATA accepts no arguments"})
				continue
			}
			if err := s.handleData(sess, cfg); err != nil {
				return
			}

		case "RSET":
			if strings.TrimSpace(arg) != "" {
				_ = s.sendReply(sess, 501, []string{"5.5.4 RSET accepts no arguments"})
				continue
			}
			sess.resetTx()
			_ = s.sendReply(sess, 250, []string{"2.0.0 Ok"})

		case "NOOP":
			_ = s.sendReply(sess, 250, []string{"2.0.0 Ok"})

		case "VRFY":
			q := strings.TrimSpace(arg)
			if q == "" {
				_ = s.sendReply(sess, 501, []string{"5.5.4 Syntax: VRFY address"})
				continue
			}
			target := mail.NormalizeAddress(q)
			if strings.EqualFold(target, "postmaster") {
				target = "admin@" + cfg.Domain
			}
			if av, ok := s.store.GetAccount(target); ok && av.Enabled {
				if av.DisplayName != "" {
					_ = s.sendReply(sess, 250, []string{fmt.Sprintf("2.1.5 %s <%s>", av.DisplayName, av.Email)})
				} else {
					_ = s.sendReply(sess, 250, []string{fmt.Sprintf("2.1.5 <%s>", av.Email)})
				}
			} else {
				_ = s.sendReply(sess, 550, []string{fmt.Sprintf("5.1.1 <%s>: User unknown", q)})
			}

		case "EXPN":
			q := strings.ToLower(strings.TrimSpace(arg))
			if q == "" {
				_ = s.sendReply(sess, 501, []string{"5.5.4 Syntax: EXPN list"})
				continue
			}
			if q == "all" || q == "all@"+cfg.Domain {
				accs := s.store.ListAccounts()
				lines := make([]string, 0, len(accs))
				for _, a := range accs {
					if a.Enabled {
						lines = append(lines, fmt.Sprintf("%s <%s>", a.DisplayName, a.Email))
					}
				}
				if len(lines) == 0 {
					_ = s.sendReply(sess, 550, []string{"5.1.1 Mailing list is empty"})
				} else {
					_ = s.sendReply(sess, 250, lines)
				}
			} else {
				_ = s.sendReply(sess, 550, []string{fmt.Sprintf("5.1.1 List %s not found", arg)})
			}

		case "HELP":
			_ = s.sendReply(sess, 214, []string{
				"Commands supported (plain TCP, TLS/STARTTLS disabled):",
				"HELO EHLO AUTH(PLAIN/LOGIN) MAIL RCPT DATA",
				"RSET NOOP VRFY EXPN HELP QUIT",
				"End of HELP info",
			})

		case "QUIT":
			_ = s.sendReply(sess, 221, []string{"2.0.0 Bye"})
			return

		case "":
			_ = s.sendReply(sess, 500, []string{"5.5.2 Error: bad syntax"})

		default:
			_ = s.sendReply(sess, 500, []string{"5.5.2 Error: command not recognized"})
		}
	}
}

func (s *Server) faultTarget(sess *smtpSession, arg string) string {
	if sess.authUser != "" {
		return sess.peerIP + " " + sess.authUser + " " + arg
	}
	return sess.peerIP + " " + arg
}

func (s *Server) applyFault(sess *smtpSession, outcome core.FaultOutcome) bool {
	if outcome.Delay > 0 {
		time.Sleep(outcome.Delay)
	}
	switch outcome.Action {
	case core.FaultDelay:
		return false // Proceed normally after sleeping.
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
		raw := "250 2.0.0 Ok\r\n"
		_ = s.sendRawFault(sess, string(core.ApplyFrameFault(core.FaultTruncate, []byte(raw))))
		return true
	case core.FaultErrorCode:
		code := 450
		if parsed, err := strconv.Atoi(strings.TrimSpace(outcome.ErrorCode)); err == nil && parsed >= 400 && parsed <= 599 {
			code = parsed
		}
		note := outcome.Note
		if note == "" {
			note = "Fault injected by simulator"
		}
		_ = s.sendReply(sess, code, []string{note})
		return true
	default:
		return false
	}
}

func (s *Server) handleAuth(sess *smtpSession, arg string) {
	if sess.authDone {
		_ = s.sendReply(sess, 503, []string{"5.5.1 Already authenticated"})
		return
	}
	if sess.inMailTx {
		_ = s.sendReply(sess, 503, []string{"5.5.1 AUTH not permitted during mail transaction"})
		return
	}
	parts := strings.Fields(arg)
	if len(parts) == 0 {
		_ = s.sendReply(sess, 501, []string{"5.5.4 Syntax: AUTH mechanism [initial-response]"})
		return
	}
	mech := strings.ToUpper(parts[0])
	switch mech {
	case "PLAIN":
		var b64 string
		if len(parts) >= 2 {
			b64 = parts[1]
		} else {
			if err := s.sendReply(sess, 334, []string{""}); err != nil {
				return
			}
			line, err := s.readBoundedLine(sess.br, MaxAuthLineLen)
			if err != nil {
				s.authFail.Add(1)
				_ = s.sendReply(sess, 500, []string{"5.5.6 Authentication exchange failed"})
				return
			}
			s.gov.IncRx(len(line) + 2)
			s.gov.TouchConn(sess.id, len(line)+2, 0, false)
			sum, fc, rhex, fields, _ := DescribeCommand(line, AuthStagePlainData)
			s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, false)
			b64 = strings.TrimSpace(line)
			if b64 == "*" {
				s.authFail.Add(1)
				_ = s.sendReply(sess, 501, []string{"5.7.0 Authentication canceled"})
				return
			}
		}
		_, authcid, password, err := DecodeAuthPlain(b64)
		if err != nil {
			s.authFail.Add(1)
			_ = s.sendReply(sess, 501, []string{"5.5.2 " + err.Error()})
			return
		}
		canonical, ok := s.store.Authenticate(authcid, password)
		if !ok {
			s.authFail.Add(1)
			_ = s.sendReply(sess, 535, []string{"5.7.8 Authentication credentials invalid"})
			return
		}
		sess.authDone = true
		sess.authUser = canonical
		s.authOK.Add(1)
		s.gov.SetConnIdentity(sess.id, canonical+" (PLAIN)")
		_ = s.sendReply(sess, 235, []string{"2.7.0 Authentication successful"})

	case "LOGIN":
		var userB64 string
		if len(parts) >= 2 {
			userB64 = parts[1]
		} else {
			if err := s.sendReply(sess, 334, []string{base64.StdEncoding.EncodeToString([]byte("Username:"))}); err != nil {
				return
			}
			line, err := s.readBoundedLine(sess.br, MaxAuthLineLen)
			if err != nil {
				s.authFail.Add(1)
				_ = s.sendReply(sess, 500, []string{"5.5.6 Authentication exchange failed"})
				return
			}
			s.gov.IncRx(len(line) + 2)
			s.gov.TouchConn(sess.id, len(line)+2, 0, false)
			sum, fc, rhex, fields, _ := DescribeCommand(line, AuthStageLoginUser)
			s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, false)
			userB64 = strings.TrimSpace(line)
			if userB64 == "*" {
				s.authFail.Add(1)
				_ = s.sendReply(sess, 501, []string{"5.7.0 Authentication canceled"})
				return
			}
		}
		userRaw, err := strictBase64Decode(userB64)
		if err != nil {
			s.authFail.Add(1)
			_ = s.sendReply(sess, 501, []string{"5.5.2 Invalid Base64 username"})
			return
		}
		if err := s.sendReply(sess, 334, []string{base64.StdEncoding.EncodeToString([]byte("Password:"))}); err != nil {
			return
		}
		passLine, err := s.readBoundedLine(sess.br, MaxAuthLineLen)
		if err != nil {
			s.authFail.Add(1)
			_ = s.sendReply(sess, 500, []string{"5.5.6 Authentication exchange failed"})
			return
		}
		s.gov.IncRx(len(passLine) + 2)
		s.gov.TouchConn(sess.id, len(passLine)+2, 0, false)
		sum, fc, rhex, fields, _ := DescribeCommand(passLine, AuthStageLoginPass)
		s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, false)
		passB64 := strings.TrimSpace(passLine)
		if passB64 == "*" {
			s.authFail.Add(1)
			_ = s.sendReply(sess, 501, []string{"5.7.0 Authentication canceled"})
			return
		}
		passRaw, err := strictBase64Decode(passB64)
		if err != nil {
			s.authFail.Add(1)
			_ = s.sendReply(sess, 501, []string{"5.5.2 Invalid Base64 password"})
			return
		}
		canonical, ok := s.store.Authenticate(string(userRaw), string(passRaw))
		if !ok {
			s.authFail.Add(1)
			_ = s.sendReply(sess, 535, []string{"5.7.8 Authentication credentials invalid"})
			return
		}
		sess.authDone = true
		sess.authUser = canonical
		s.authOK.Add(1)
		s.gov.SetConnIdentity(sess.id, canonical+" (LOGIN)")
		_ = s.sendReply(sess, 235, []string{"2.7.0 Authentication successful"})

	default:
		_ = s.sendReply(sess, 504, []string{"5.5.4 Unrecognized authentication type"})
	}
}

func (s *Server) handleData(sess *smtpSession, cfg ServerConfig) error {
	if err := s.sendReply(sess, 354, []string{"End data with <CR><LF>.<CR><LF>"}); err != nil {
		return err
	}

	var rawLines []string
	var wireBytes int
	tooBig := false

	for {
		_ = sess.conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		line, err := s.readBoundedLine(sess.br, 1024*1024)
		if err != nil {
			sess.resetTx()
			return err
		}
		wireBytes += len(line) + 2
		if line == "." {
			break
		}
		if wireBytes > cfg.MaxMessageSize {
			tooBig = true
			continue // keep draining until terminating "."
		}
		rawLines = append(rawLines, line)
	}

	s.gov.IncRx(wireBytes)
	s.gov.TouchConn(sess.id, wireBytes, 0, tooBig)

	if tooBig {
		s.gov.IncError()
		sess.resetTx()
		return s.sendReply(sess, 552, []string{"5.3.4 Message size exceeds fixed maximum message size"})
	}

	joined := strings.Join(rawLines, "\r\n")
	if len(rawLines) > 0 {
		joined += "\r\n"
	}
	unstuffed := mail.DotUnstuff(joined)
	sum, fc, rhex, fields, _ := DescribeDataBlock(unstuffed, wireBytes, true)
	s.logFrame(core.DirRX, sess.peer, fc, sum, rhex, fields, false)
	s.dataBytes.Add(uint64(len(unstuffed)))

	queueID := newQueueID()
	protoTag := "SMTP"
	if sess.usedEHLO {
		protoTag = "ESMTP"
	}
	if sess.authDone {
		protoTag = "ESMTPA"
	}
	traceFrom := sess.mailFrom
	if sess.mailFromNull {
		traceFrom = ""
	}
	rcptFor := ""
	if len(sess.rcptTo) == 1 {
		rcptFor = sess.rcptTo[0]
	}
	traceHeaders := fmt.Sprintf("Return-Path: <%s>\r\n%s\r\n", traceFrom, mail.FormatReceivedHeader(sess.heloDomain, sess.peerIP, cfg.Domain, protoTag, queueID, rcptFor, time.Now()))
	storedRaw := traceHeaders + unstuffed

	// Deliver to local mailboxes (auto-create when configured).
	delivered, rejected, derr := s.store.Deliver(traceFrom, sess.rcptTo, storedRaw, cfg.AutoCreateMailbox)
	if derr != nil && len(delivered) == 0 {
		s.recordDelivery(DeliveryRecord{
			ID:         queueID,
			Time:       time.Now().Format("15:04:05"),
			Peer:       sess.peer,
			AuthUser:   sess.authUser,
			From:       traceFrom,
			Recipients: append([]string(nil), sess.rcptTo...),
			Rejected:   rejected,
			Subject:    extractSubjectSafe(unstuffed),
			Size:       len(unstuffed),
			Status:     "rejected",
			Note:       derr.Error(),
		})
		sess.resetTx()
		s.emitSnapshot()
		return s.sendReply(sess, 550, []string{"5.1.1 Mailbox unavailable"})
	}

	// Optional copy into sender's Sent folder if sender exists in store.
	if cfg.SaveToSent {
		senderAcct := sess.authUser
		if senderAcct == "" {
			senderAcct = traceFrom
		}
		if senderAcct != "" && s.store.HasAccount(senderAcct) {
			_, _ = s.store.Append(senderAcct, mail.FolderSent, storedRaw, []string{mail.FlagSeen}, time.Now())
		}
	}

	s.delivered.Add(uint64(len(delivered)))
	status := "delivered"
	if len(rejected) > 0 {
		status = "partial"
	}
	s.recordDelivery(DeliveryRecord{
		ID:         queueID,
		Time:       time.Now().Format("15:04:05"),
		Peer:       sess.peer,
		AuthUser:   sess.authUser,
		From:       traceFrom,
		Recipients: append([]string(nil), sess.rcptTo...),
		Delivered:  delivered,
		Rejected:   rejected,
		Subject:    extractSubjectSafe(unstuffed),
		Size:       len(unstuffed),
		Status:     status,
	})
	sess.resetTx()
	s.emitSnapshot()
	return s.sendReply(sess, 250, []string{fmt.Sprintf("2.0.0 Ok: queued as %s", queueID)})
}

func (s *Server) isLocalOrRelayDomain(cfg ServerConfig, dom string) bool {
	low := strings.ToLower(strings.TrimSpace(dom))
	if low == "" || low == cfg.Domain {
		return true
	}
	for _, rd := range cfg.RelayDomains {
		if rd == "*" || strings.EqualFold(rd, low) {
			return true
		}
	}
	return false
}

func (s *Server) recordDelivery(rec DeliveryRecord) {
	s.mu.Lock()
	s.deliveries = append([]DeliveryRecord{rec}, s.deliveries...)
	if len(s.deliveries) > maxDeliveryRecords {
		s.deliveries = s.deliveries[:maxDeliveryRecords]
	}
	s.mu.Unlock()
}

func extractSubjectSafe(raw string) string {
	pm, err := mail.ParseMessage(raw)
	if err != nil || pm == nil {
		return ""
	}
	return pm.Subject
}

func newQueueID() string {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("Q%X", time.Now().UnixNano())
	}
	return strings.ToUpper(hex.EncodeToString(b))
}
