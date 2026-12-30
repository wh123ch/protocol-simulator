package telnet

import (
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
)

// ConnInfo reports live session metadata for a connected Telnet client.
type ConnInfo struct {
	ID          uint64 `json:"id"`
	RemoteAddr  string `json:"remoteAddr"`
	Username    string `json:"username"`
	LoggedIn    bool   `json:"loggedIn"`
	TermType    string `json:"termType"`
	Cols        uint16 `json:"cols"`
	Rows        uint16 `json:"rows"`
	Echo        bool   `json:"echo"`
	SGA         bool   `json:"sga"`
	ConnectedAt string `json:"connectedAt"`
	LastActive  string `json:"lastActive"`
	Commands    uint64 `json:"commands"`
	BytesSent   uint64 `json:"bytesSent"`
	BytesRecv   uint64 `json:"bytesRecv"`
}

// ServerStats aggregates Telnet server counters.
type ServerStats struct {
	ActiveConns   int    `json:"activeConns"`
	LoggedInConns int    `json:"loggedInConns"`
	TotalCommands uint64 `json:"totalCommands"`
	TotalNegs     uint64 `json:"totalNegs"`
	RejectedConns uint64 `json:"rejectedConns"`
	BytesSent     uint64 `json:"bytesSent"`
	BytesRecv     uint64 `json:"bytesRecv"`
}

type authStage int

const (
	authWaitUser authStage = iota
	authWaitPass
	authDone
)

type session struct {
	id         uint64
	conn       net.Conn
	remoteAddr string
	connected  time.Time
	writeMu    sync.Mutex

	mu          sync.Mutex
	stage       authStage
	pendingUser string
	username    string
	role        string
	termType    string
	cols        uint16
	rows        uint16
	localOpt    [256]bool // options we are performing (WILL)
	remoteOpt   [256]bool // options peer is performing (DO)
	lineBuf     []byte
	lastActive  time.Time
	commands    uint64
	bytesSent   uint64
	bytesRecv   uint64
	parser      Parser
}

func (sess *session) info() ConnInfo {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return ConnInfo{
		ID:          sess.id,
		RemoteAddr:  sess.remoteAddr,
		Username:    sess.username,
		LoggedIn:    sess.stage == authDone,
		TermType:    sess.termType,
		Cols:        sess.cols,
		Rows:        sess.rows,
		Echo:        sess.localOpt[OptEcho],
		SGA:         sess.localOpt[OptSGA],
		ConnectedAt: sess.connected.Format("15:04:05"),
		LastActive:  sess.lastActive.Format("15:04:05"),
		Commands:    sess.commands,
		BytesSent:   sess.bytesSent,
		BytesRecv:   sess.bytesRecv,
	}
}

// Server implements a simulated Telnet CLI device server (never runs host OS commands).
type Server struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ServerConfig
	running     bool
	startedAt   time.Time
	listener    net.Listener
	listenAddr  string
	stopCh      chan struct{}
	nextID      uint64
	sessions    map[uint64]*session
	whitelistIP []net.IP
	whitelistNM []*net.IPNet

	totalCmd  atomic.Uint64
	totalNeg  atomic.Uint64
	rejected  atomic.Uint64
	bytesSent atomic.Uint64
	bytesRecv atomic.Uint64
	connDirty atomic.Bool
	wg        sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:     host,
		cfg:      cfg,
		sessions: make(map[uint64]*session),
	}
	s.ApplyConfig(cfg)
	return s
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.IPWhitelist = append([]string(nil), s.cfg.IPWhitelist...)
	cp.Users = append([]UserAccount(nil), s.cfg.Users...)
	cp.Commands = append([]CommandRule(nil), s.cfg.Commands...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	var ips []net.IP
	var nms []*net.IPNet
	for _, entry := range cfg.IPWhitelist {
		if ip := net.ParseIP(entry); ip != nil {
			ips = append(ips, ip)
			continue
		}
		if _, nm, err := net.ParseCIDR(entry); err == nil {
			nms = append(nms, nm)
		}
	}
	s.mu.Lock()
	s.cfg = cfg
	s.whitelistIP = ips
	s.whitelistNM = nms
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) ListConns() []ConnInfo {
	s.mu.RLock()
	out := make([]ConnInfo, 0, len(s.sessions))
	for _, sess := range s.sessions {
		out = append(out, sess.info())
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	active := len(s.sessions)
	logged := 0
	for _, sess := range s.sessions {
		sess.mu.Lock()
		if sess.stage == authDone {
			logged++
		}
		sess.mu.Unlock()
	}
	s.mu.RUnlock()
	return ServerStats{
		ActiveConns:   active,
		LoggedInConns: logged,
		TotalCommands: s.totalCmd.Load(),
		TotalNegs:     s.totalNeg.Load(),
		RejectedConns: s.rejected.Load(),
		BytesSent:     s.bytesSent.Load(),
		BytesRecv:     s.bytesRecv.Load(),
	}
}

func (s *Server) DisconnectConn(id uint64) bool {
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	_ = sess.conn.Close()
	return true
}

func (s *Server) Broadcast(msg string) int {
	s.mu.RLock()
	list := make([]*session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		list = append(list, sess)
	}
	s.mu.RUnlock()
	sent := 0
	for _, sess := range list {
		if err := s.sendText(sess, "\r\n"+msg+"\r\n"+s.promptFor(sess)); err == nil {
			sent++
		}
	}
	return sent
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("Telnet 服务端已在运行", "Telnet server is already running"))
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("监听 %s 失败: %w", "Failed to listen on %s: %w"), addr, err)
	}
	s.listener = ln
	s.listenAddr = ln.Addr().String()
	s.startedAt = time.Now()
	s.stopCh = make(chan struct{})
	s.running = true
	s.totalCmd.Store(0)
	s.totalNeg.Store(0)
	s.rejected.Store(0)
	s.bytesSent.Store(0)
	s.bytesRecv.Store(0)
	stopCh := s.stopCh
	s.mu.Unlock()

	s.logSys(fmt.Sprintf(core.Tr("Telnet 服务端启动，监听 %s (模拟设备: %s)", "Telnet server started, listening on %s (device: %s)"), s.listenAddr, cfg.Hostname), false)
	s.wg.Add(2)
	go s.acceptLoop(ln, stopCh)
	go s.notifyLoop(stopCh)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.listener
	s.listener = nil
	close(s.stopCh)
	list := make([]*session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		list = append(list, sess)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, sess := range list {
		_ = sess.conn.Close()
	}
	s.wg.Wait()
	s.logSys(core.Tr("Telnet 服务端已停止", "Telnet server stopped"), false)
	s.emitConns()
	return nil
}

func (s *Server) isIPAllowed(remoteAddr string) bool {
	s.mu.RLock()
	enabled := s.cfg.IPWhitelistEnabled
	ips := s.whitelistIP
	nms := s.whitelistNM
	s.mu.RUnlock()
	if !enabled {
		return true
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, a := range ips {
		if a.Equal(ip) {
			return true
		}
	}
	for _, nm := range nms {
		if nm.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.mu.Lock()
			s.running = false
			s.mu.Unlock()
			s.host.NotifyStopped(core.Tr("Telnet 监听异常: ", "Telnet listener error: ") + err.Error())
			return
		}
		remote := conn.RemoteAddr().String()
		if !s.isIPAllowed(remote) {
			s.rejected.Add(1)
			s.logSys(core.Tr("拒绝未授权 IP: ", "Rejected unauthorized IP: ")+remote, true)
			_, _ = conn.Write([]byte("Access denied.\r\n"))
			_ = conn.Close()
			continue
		}
		cfg := s.GetConfig()
		s.mu.Lock()
		if len(s.sessions) >= cfg.MaxConnections {
			s.mu.Unlock()
			s.rejected.Add(1)
			s.logSys(fmt.Sprintf(core.Tr("连接数达上限(%d)，拒绝 %s", "Max connections (%d) reached, rejected %s"), cfg.MaxConnections, remote), true)
			_, _ = conn.Write([]byte("Too many connections.\r\n"))
			_ = conn.Close()
			continue
		}
		s.nextID++
		now := time.Now()
		stage := authWaitUser
		username := ""
		role := ""
		if !cfg.RequireAuth {
			stage = authDone
			username = "anonymous"
			role = "admin"
		}
		sess := &session{
			id:         s.nextID,
			conn:       conn,
			remoteAddr: remote,
			connected:  now,
			lastActive: now,
			stage:      stage,
			username:   username,
			role:       role,
		}
		s.sessions[sess.id] = sess
		s.mu.Unlock()

		s.logSys(fmt.Sprintf(core.Tr("Telnet 客户端已连接: %s (ID=%d)", "Telnet client connected: %s (ID=%d)"), remote, sess.id), false)
		s.connDirty.Store(true)
		s.wg.Add(1)
		go s.serveSession(sess)
	}
}

func (s *Server) serveSession(sess *session) {
	defer func() {
		_ = sess.conn.Close()
		s.mu.Lock()
		delete(s.sessions, sess.id)
		s.mu.Unlock()
		s.connDirty.Store(true)
		s.logSys(fmt.Sprintf(core.Tr("Telnet 客户端已断开: %s (ID=%d)", "Telnet client disconnected: %s (ID=%d)"), sess.remoteAddr, sess.id), false)
		s.wg.Done()
	}()

	cfg := s.GetConfig()
	// Initiate RFC 855/857/858/1073/1091 option negotiation.
	if cfg.EchoEnabled {
		sess.mu.Lock()
		sess.localOpt[OptEcho] = true
		sess.mu.Unlock()
		_ = s.sendRaw(sess, EncodeNeg(CmdWILL, OptEcho), "IAC WILL ECHO")
	}
	if cfg.SGAEnabled {
		sess.mu.Lock()
		sess.localOpt[OptSGA] = true
		sess.mu.Unlock()
		_ = s.sendRaw(sess, EncodeNeg(CmdWILL, OptSGA), "IAC WILL SGA")
	}
	if cfg.RequestNAWS {
		_ = s.sendRaw(sess, EncodeNeg(CmdDO, OptNAWS), "IAC DO NAWS")
	}
	if cfg.RequestTTYPE {
		_ = s.sendRaw(sess, EncodeNeg(CmdDO, OptTTYPE), "IAC DO TTYPE")
	}

	if cfg.Banner != "" {
		_ = s.sendText(sess, cfg.Banner+"\r\n")
	}
	_ = s.sendText(sess, s.promptFor(sess))

	buf := make([]byte, 2048)
	for {
		cfg = s.GetConfig()
		_ = sess.conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		n, err := sess.conn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				_ = s.sendText(sess, "\r\nSession idle timeout.\r\n")
			}
			return
		}
		if n == 0 {
			continue
		}
		s.bytesRecv.Add(uint64(n))
		sess.mu.Lock()
		sess.bytesRecv += uint64(n)
		sess.lastActive = time.Now()
		events := sess.parser.Feed(buf[:n])
		sess.mu.Unlock()
		s.connDirty.Store(true)

		for _, ev := range events {
			switch ev.Type {
			case EventNeg:
				s.handleNeg(sess, ev.Cmd, ev.Option, ev.RawBytes)
			case EventSubneg:
				s.handleSubneg(sess, ev.Option, ev.Data, ev.RawBytes)
			case EventCmd:
				if quit := s.handleCmd(sess, ev.Cmd, ev.RawBytes); quit {
					return
				}
			case EventData:
				if quit := s.handleData(sess, ev.Data, cfg); quit {
					return
				}
			}
		}
	}
}

func (s *Server) handleNeg(sess *session, cmd, opt byte, raw []byte) {
	s.totalNeg.Add(1)
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		FC:        CmdName(cmd),
		Summary:   fmt.Sprintf("IAC %s %s", CmdName(cmd), OptName(opt)),
		RawHex:    FormatHex(raw),
		Fields:    DescribeNegFields(cmd, opt, raw),
	})
	sess.mu.Lock()
	var reply []byte
	var label string
	switch cmd {
	case CmdDO:
		accept := opt == OptEcho || opt == OptSGA || opt == OptBinary
		if accept {
			if !sess.localOpt[opt] {
				sess.localOpt[opt] = true
				reply = EncodeNeg(CmdWILL, opt)
				label = fmt.Sprintf("IAC WILL %s", OptName(opt))
			}
		} else {
			if sess.localOpt[opt] {
				sess.localOpt[opt] = false
			}
			reply = EncodeNeg(CmdWONT, opt)
			label = fmt.Sprintf("IAC WONT %s", OptName(opt))
		}
	case CmdDONT:
		if sess.localOpt[opt] {
			sess.localOpt[opt] = false
			reply = EncodeNeg(CmdWONT, opt)
			label = fmt.Sprintf("IAC WONT %s", OptName(opt))
		}
	case CmdWILL:
		accept := opt == OptNAWS || opt == OptTTYPE || opt == OptSGA || opt == OptBinary
		if accept {
			if !sess.remoteOpt[opt] {
				sess.remoteOpt[opt] = true
				reply = EncodeNeg(CmdDO, opt)
				label = fmt.Sprintf("IAC DO %s", OptName(opt))
				if opt == OptTTYPE {
					sess.mu.Unlock()
					_ = s.sendRaw(sess, reply, label)
					_ = s.sendRaw(sess, EncodeTTYPESend(), "IAC SB TTYPE SEND IAC SE")
					return
				}
			}
		} else {
			reply = EncodeNeg(CmdDONT, opt)
			label = fmt.Sprintf("IAC DONT %s", OptName(opt))
		}
	case CmdWONT:
		if sess.remoteOpt[opt] {
			sess.remoteOpt[opt] = false
			reply = EncodeNeg(CmdDONT, opt)
			label = fmt.Sprintf("IAC DONT %s", OptName(opt))
		}
	}
	sess.mu.Unlock()
	if reply != nil {
		_ = s.sendRaw(sess, reply, label)
	}
}

func (s *Server) handleSubneg(sess *session, opt byte, payload, raw []byte) {
	s.totalNeg.Add(1)
	switch opt {
	case OptNAWS:
		if cols, rows, err := DecodeNAWS(payload); err == nil {
			sess.mu.Lock()
			sess.cols = cols
			sess.rows = rows
			sess.mu.Unlock()
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sess.remoteAddr,
				FC:        "NAWS",
				Summary:   fmt.Sprintf("IAC SB NAWS %dx%d IAC SE", cols, rows),
				RawHex:    FormatHex(raw),
				Fields:    DescribeSubnegFields(opt, payload, raw),
			})
			s.connDirty.Store(true)
		}
	case OptTTYPE:
		if q, name, err := DecodeTTYPE(payload); err == nil && q == TTYPEIs {
			sess.mu.Lock()
			sess.termType = name
			sess.mu.Unlock()
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sess.remoteAddr,
				FC:        "TTYPE",
				Summary:   fmt.Sprintf("IAC SB TTYPE IS %s IAC SE", name),
				RawHex:    FormatHex(raw),
				Fields:    DescribeSubnegFields(opt, payload, raw),
			})
			s.connDirty.Store(true)
		}
	default:
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      sess.remoteAddr,
			FC:        "SB",
			Summary:   fmt.Sprintf("IAC SB %s (%dB) IAC SE", OptName(opt), len(payload)),
			RawHex:    FormatHex(raw),
			Fields:    DescribeSubnegFields(opt, payload, raw),
		})
	}
}

func (s *Server) handleCmd(sess *session, cmd byte, raw []byte) bool {
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		FC:        CmdName(cmd),
		Summary:   fmt.Sprintf("IAC %s", CmdName(cmd)),
		RawHex:    FormatHex(raw),
		Fields:    DescribeCmdFields(cmd, raw),
	})
	switch cmd {
	case CmdAYT:
		_ = s.sendText(sess, "\r\n[Yes, ProtocolSim Telnet Server is alive]\r\n"+s.promptFor(sess))
	case CmdIP, CmdBRK:
		sess.mu.Lock()
		sess.lineBuf = sess.lineBuf[:0]
		sess.mu.Unlock()
		_ = s.sendText(sess, "^C\r\n"+s.promptFor(sess))
	case CmdEC:
		sess.mu.Lock()
		if len(sess.lineBuf) > 0 {
			sess.lineBuf = sess.lineBuf[:len(sess.lineBuf)-1]
		}
		sess.mu.Unlock()
	case CmdEL:
		sess.mu.Lock()
		sess.lineBuf = sess.lineBuf[:0]
		sess.mu.Unlock()
	case CmdNOP, CmdDM, CmdGA, CmdAO:
		// Recognized and ignored gracefully.
	}
	return false
}

func (s *Server) handleData(sess *session, data []byte, cfg ServerConfig) bool {
	sess.mu.Lock()
	echo := sess.localOpt[OptEcho] && sess.stage != authWaitPass
	stage := sess.stage
	sess.mu.Unlock()

	if stage == authWaitPass {
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      sess.remoteAddr,
			FC:        "DATA",
			Summary:   core.Tr("****** (密码输入已脱敏)", "****** (password input redacted)"),
			Fields:    DescribeDataFields(nil, true),
		})
	} else {
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      sess.remoteAddr,
			FC:        "DATA",
			Summary:   SanitizePrintable(data),
			RawHex:    FormatHex(data),
			Fields:    DescribeDataFields(data, false),
		})
	}

	for _, b := range data {
		switch b {
		case '\x08', '\x7f': // Backspace / DEL
			sess.mu.Lock()
			had := len(sess.lineBuf) > 0
			if had {
				sess.lineBuf = sess.lineBuf[:len(sess.lineBuf)-1]
			}
			sess.mu.Unlock()
			if had && echo {
				_ = s.sendBytesQuiet(sess, []byte("\b \b"))
			}
		case '\r':
			// Commit line on CR; skip immediate LF if CRLF.
			sess.mu.Lock()
			line := string(sess.lineBuf)
			sess.lineBuf = sess.lineBuf[:0]
			sess.mu.Unlock()
			if echo || stage == authWaitPass {
				_ = s.sendBytesQuiet(sess, []byte("\r\n"))
			}
			if quit := s.processLine(sess, line, cfg); quit {
				return true
			}
		case '\n':
			// Support bare LF clients too.
			sess.mu.Lock()
			hasData := len(sess.lineBuf) > 0
			line := string(sess.lineBuf)
			sess.lineBuf = sess.lineBuf[:0]
			sess.mu.Unlock()
			if hasData {
				if echo || stage == authWaitPass {
					_ = s.sendBytesQuiet(sess, []byte("\r\n"))
				}
				if quit := s.processLine(sess, line, cfg); quit {
					return true
				}
			}
		default:
			if b >= 32 || b == '\t' {
				sess.mu.Lock()
				if len(sess.lineBuf) < 2048 {
					sess.lineBuf = append(sess.lineBuf, b)
				}
				sess.mu.Unlock()
				if echo {
					_ = s.sendBytesQuiet(sess, []byte{b})
				}
			}
		}
	}
	return false
}

func (s *Server) processLine(sess *session, rawLine string, cfg ServerConfig) bool {
	line := strings.TrimSpace(rawLine)
	sess.mu.Lock()
	stage := sess.stage
	sess.mu.Unlock()

	if stage == authWaitUser {
		if line == "" {
			_ = s.sendText(sess, s.promptFor(sess))
			return false
		}
		sess.mu.Lock()
		sess.pendingUser = line
		sess.stage = authWaitPass
		sess.mu.Unlock()
		_ = s.sendText(sess, "Password: ")
		return false
	}

	if stage == authWaitPass {
		sess.mu.Lock()
		user := sess.pendingUser
		sess.mu.Unlock()
		role, ok := s.authenticate(user, rawLine, cfg)
		if !ok {
			sess.mu.Lock()
			sess.pendingUser = ""
			sess.stage = authWaitUser
			sess.mu.Unlock()
			_ = s.sendText(sess, "Login incorrect.\r\n"+s.promptFor(sess))
			return false
		}
		sess.mu.Lock()
		sess.username = user
		sess.role = role
		sess.stage = authDone
		sess.mu.Unlock()
		s.connDirty.Store(true)
		_ = s.sendText(sess, fmt.Sprintf("Welcome, %s (%s).\r\n%s", user, role, s.promptFor(sess)))
		return false
	}

	if line == "" {
		_ = s.sendText(sess, s.promptFor(sess))
		return false
	}

	sess.mu.Lock()
	sess.commands++
	sess.mu.Unlock()
	s.totalCmd.Add(1)
	s.connDirty.Store(true)

	lower := strings.ToLower(line)
	if lower == "exit" || lower == "quit" || lower == "logout" {
		_ = s.sendText(sess, "Bye.\r\n")
		return true
	}
	if lower == "clear" {
		_ = s.sendText(sess, "\x1b[2J\x1b[H"+s.promptFor(sess))
		return false
	}
	out := s.execSimulatedCommand(sess, line, cfg)
	if out != "" {
		_ = s.sendText(sess, out+"\r\n")
	}
	_ = s.sendText(sess, s.promptFor(sess))
	return false
}

func (s *Server) authenticate(user, pass string, cfg ServerConfig) (string, bool) {
	for _, u := range cfg.Users {
		if !u.Enabled {
			continue
		}
		if u.Username == user && u.Password == pass {
			return u.Role, true
		}
	}
	return "", false
}

func (s *Server) execSimulatedCommand(sess *session, line string, cfg ServerConfig) string {
	lower := strings.ToLower(strings.TrimSpace(line))
	// Custom rules take precedence so users can override or extend commands.
	for _, rule := range cfg.Commands {
		if !rule.Enabled || rule.Command == "" {
			continue
		}
		rc := strings.ToLower(rule.Command)
		if (rule.MatchMode == "exact" && lower == rc) || (rule.MatchMode == "prefix" && strings.HasPrefix(lower, rc)) {
			return strings.ReplaceAll(strings.ReplaceAll(rule.Response, "\r\n", "\n"), "\n", "\r\n")
		}
	}

	parts := strings.Fields(line)
	cmd := strings.ToLower(parts[0])
	switch cmd {
	case "help", "?":
		var custom []string
		for _, r := range cfg.Commands {
			if r.Enabled && r.Command != "" {
				custom = append(custom, r.Command)
			}
		}
		msg := "Built-in commands (simulated CLI, host OS is never executed):\r\n" +
			"  help / ?             Show available commands\r\n" +
			"  show version         Show simulated firmware version\r\n" +
			"  show status          Show session, options, NAWS/TTYPE, uptime\r\n" +
			"  show interfaces      Show simulated network interfaces\r\n" +
			"  show config          Show active server config summary\r\n" +
			"  whoami               Show current logged-in user and role\r\n" +
			"  hostname             Show device hostname\r\n" +
			"  date                 Show server timestamp\r\n" +
			"  uptime               Show server running duration\r\n" +
			"  echo <text>          Echo text back\r\n" +
			"  ping <host>          Simulated ICMP ping reply\r\n" +
			"  clear                Clear terminal screen\r\n" +
			"  exit / quit / logout Close session"
		if len(custom) > 0 {
			msg += "\r\nCustom rules: " + strings.Join(custom, ", ")
		}
		return msg

	case "show":
		sub := ""
		if len(parts) > 1 {
			sub = strings.ToLower(parts[1])
		}
		switch sub {
		case "version":
			return fmt.Sprintf("%s Firmware v2.4.0-sim (ProtocolSim Telnet RFC 854/855/1073/1091)", cfg.Hostname)
		case "status":
			info := sess.info()
			st := s.Stats()
			return fmt.Sprintf("Device: %s | Uptime: %s\r\nSessions: %d (logged in: %d) | Commands: %d\r\nClient: %s | User: %s | Term: %s | Window: %dx%d | ECHO=%v SGA=%v",
				cfg.Hostname, time.Since(s.startedAt).Round(time.Second),
				st.ActiveConns, st.LoggedInConns, st.TotalCommands,
				info.RemoteAddr, info.Username, info.TermType, info.Cols, info.Rows, info.Echo, info.SGA)
		case "interfaces":
			return "Interface  IP Address        Status  Link\r\n" +
				"eth0       192.168.10.10/24  UP      1000Mbps-FD\r\n" +
				"eth1       10.10.0.10/24     UP      100Mbps-FD\r\n" +
				"lo         127.0.0.1/8       UP      LOOPBACK"
		case "config":
			return fmt.Sprintf("hostname %s\r\nlisten %s:%d\r\nauth %v | echo %v | sga %v | naws %v | ttype %v\r\nmax-connections %d | idle-timeout %ds",
				cfg.Hostname, cfg.Host, cfg.Port, cfg.RequireAuth, cfg.EchoEnabled, cfg.SGAEnabled, cfg.RequestNAWS, cfg.RequestTTYPE, cfg.MaxConnections, cfg.IdleTimeoutSec)
		default:
			return "Usage: show <version|status|interfaces|config>"
		}

	case "whoami":
		sess.mu.Lock()
		u, r := sess.username, sess.role
		sess.mu.Unlock()
		return fmt.Sprintf("%s (%s)", u, r)

	case "hostname":
		return cfg.Hostname

	case "date":
		return time.Now().Format("2006-01-02 15:04:05 MST")

	case "uptime":
		return fmt.Sprintf("up %s", time.Since(s.startedAt).Round(time.Second))

	case "echo":
		return strings.TrimSpace(line[len(parts[0]):])

	case "ping":
		target := "127.0.0.1"
		if len(parts) > 1 {
			target = parts[1]
		}
		return fmt.Sprintf("PING %s (simulated):\r\n  Reply from %s: bytes=32 time=1ms TTL=64\r\n  Reply from %s: bytes=32 time=1ms TTL=64\r\nPackets: Sent = 2, Received = 2, Lost = 0 (0%% loss)",
			target, target, target)

	default:
		return fmt.Sprintf("%% Unknown command: %q. Type 'help' for help.", parts[0])
	}
}

func (s *Server) promptFor(sess *session) string {
	cfg := s.GetConfig()
	sess.mu.Lock()
	stage := sess.stage
	sess.mu.Unlock()
	switch stage {
	case authWaitUser:
		return "login: "
	case authWaitPass:
		return "Password: "
	default:
		return cfg.Hostname + cfg.Prompt + " "
	}
}

func (s *Server) sendText(sess *session, text string) error {
	raw := ToNVTBytes(text)
	return s.sendRaw(sess, raw, SanitizePrintable([]byte(text)))
}

func (s *Server) sendBytesQuiet(sess *session, raw []byte) error {
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	n, err := sess.conn.Write(raw)
	sess.writeMu.Unlock()
	if n > 0 {
		s.bytesSent.Add(uint64(n))
		sess.mu.Lock()
		sess.bytesSent += uint64(n)
		sess.mu.Unlock()
	}
	return err
}

func (s *Server) sendRaw(sess *session, raw []byte, summary string) error {
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	n, err := sess.conn.Write(raw)
	sess.writeMu.Unlock()
	if n > 0 {
		s.bytesSent.Add(uint64(n))
		sess.mu.Lock()
		sess.bytesSent += uint64(n)
		sess.mu.Unlock()
		s.connDirty.Store(true)
	}
	if err == nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      sess.remoteAddr,
			FC:        "TX",
			Summary:   summary,
			RawHex:    FormatHex(raw),
			Fields:    DescribeWireFields(raw, false),
		})
	}
	return err
}

func (s *Server) notifyLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if s.connDirty.Swap(false) {
				s.emitConns()
			}
		}
	}
}

func (s *Server) emitConns() {
	s.host.Emit("telnet:conns", map[string]any{
		"conns": s.ListConns(),
		"stats": s.Stats(),
	})
}

func (s *Server) logSys(msg string, isErr bool) {
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Summary:   msg,
		IsError:   isErr,
	})
}

// Keep io import explicit.
var _ = io.EOF
