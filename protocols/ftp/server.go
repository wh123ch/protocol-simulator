package ftp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ConnInfo describes an active FTP client session on the server.
type ConnInfo struct {
	ID           uint64 `json:"id"`
	RemoteAddr   string `json:"remoteAddr"`
	Username     string `json:"username"`
	LoggedIn     bool   `json:"loggedIn"`
	CWD          string `json:"cwd"`
	TransferType string `json:"transferType"`
	DataMode     string `json:"dataMode"`
	ConnectedAt  string `json:"connectedAt"`
	LastActive   string `json:"lastActive"`
	Commands     uint64 `json:"commands"`
	BytesSent    uint64 `json:"bytesSent"`
	BytesRecv    uint64 `json:"bytesRecv"`
}

// ServerStats tracks aggregate FTP server metrics.
type ServerStats struct {
	ActiveConns   int    `json:"activeConns"`
	LoggedInConns int    `json:"loggedInConns"`
	TotalCommands uint64 `json:"totalCommands"`
	TotalUploads  uint64 `json:"totalUploads"`
	TotalDownloads uint64 `json:"totalDownloads"`
	TotalErrors   uint64 `json:"totalErrors"`
	RejectedConns uint64 `json:"rejectedConns"`
	BytesSent     uint64 `json:"bytesSent"`
	BytesRecv     uint64 `json:"bytesRecv"`
}

type ftpSession struct {
	id         uint64
	conn       net.Conn
	remoteAddr string
	connected  time.Time
	writeMu    sync.Mutex

	mu           sync.Mutex
	pendingUser  string
	username     string
	homeDir      string
	loggedIn     bool
	canRead      bool
	canWrite     bool
	canDelete    bool
	cwd          string
	transferType string // "A" | "I"
	utf8On       bool
	epsvAll      bool
	rnfrPath     string
	restOffset   int64
	dataMode     string // "none" | "pasv" | "epsv" | "port" | "eprt"
	pasvLn       net.Listener
	portAddr     string
	activeCancel context.CancelFunc
	lastActive   time.Time
	commands     uint64
	bytesSent    uint64
	bytesRecv    uint64
}

func (sess *ftpSession) info() ConnInfo {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return ConnInfo{
		ID:           sess.id,
		RemoteAddr:   sess.remoteAddr,
		Username:     sess.username,
		LoggedIn:     sess.loggedIn,
		CWD:          sess.cwd,
		TransferType: sess.transferType,
		DataMode:     sess.dataMode,
		ConnectedAt:  sess.connected.Format("15:04:05"),
		LastActive:   sess.lastActive.Format("15:04:05"),
		Commands:     sess.commands,
		BytesSent:    sess.bytesSent,
		BytesRecv:    sess.bytesRecv,
	}
}

func (sess *ftpSession) closeDataSetupLocked() {
	if sess.pasvLn != nil {
		_ = sess.pasvLn.Close()
		sess.pasvLn = nil
	}
	sess.portAddr = ""
	sess.dataMode = "none"
}

func (sess *ftpSession) reply(s *Server, code int, text string) error {
	line := fmt.Sprintf("%d %s\r\n", code, text)
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := sess.conn.Write([]byte(line))
	sess.writeMu.Unlock()
	s.logReply(sess.remoteAddr, code, []string{fmt.Sprintf("%d %s", code, text)}, line, code >= 400)
	return err
}

func (sess *ftpSession) replyMulti(s *Server, code int, header string, body []string, footer string) error {
	var buf strings.Builder
	lines := make([]string, 0, len(body)+2)
	h := fmt.Sprintf("%d-%s", code, header)
	buf.WriteString(h + "\r\n")
	lines = append(lines, h)
	for _, bl := range body {
		buf.WriteString(bl + "\r\n")
		lines = append(lines, bl)
	}
	f := fmt.Sprintf("%d %s", code, footer)
	buf.WriteString(f + "\r\n")
	lines = append(lines, f)
	raw := buf.String()
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := sess.conn.Write([]byte(raw))
	sess.writeMu.Unlock()
	s.logReply(sess.remoteAddr, code, lines, raw, code >= 400)
	return err
}

// Server implements an RFC 959/2389/2428/2640/3659 FTP server.
type Server struct {
	host core.Host
	vfs  *VFS

	mu          sync.RWMutex
	cfg         ServerConfig
	whitelistIP []net.IP
	whitelistNM []*net.IPNet
	running     bool
	listener    net.Listener
	listenAddr  string
	stopCh      chan struct{}
	sessions    map[uint64]*ftpSession
	nextID      uint64
	pasvNext    int

	totalCmd   atomic.Uint64
	totalUL    atomic.Uint64
	totalDL    atomic.Uint64
	totalErr   atomic.Uint64
	rejected   atomic.Uint64
	bytesSent  atomic.Uint64
	bytesRecv  atomic.Uint64
	connsDirty atomic.Bool
	filesDirty atomic.Bool
	wg         sync.WaitGroup
}

func NewServer(host core.Host, vfs *VFS) *Server {
	s := &Server{
		host:     host,
		vfs:      vfs,
		sessions: make(map[uint64]*ftpSession),
	}
	s.ApplyConfig(DefaultServerConfig())
	return s
}

func (s *Server) VFS() *VFS { return s.vfs }

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.IPWhitelist = append([]string(nil), s.cfg.IPWhitelist...)
	cp.Users = append([]UserAccount(nil), s.cfg.Users...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	var ips []net.IP
	var nets []*net.IPNet
	for _, entry := range cfg.IPWhitelist {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if _, cidr, err := net.ParseCIDR(e); err == nil {
			nets = append(nets, cidr)
		} else if ip := net.ParseIP(e); ip != nil {
			ips = append(ips, ip)
		}
	}
	s.mu.Lock()
	s.cfg = cfg
	s.whitelistIP = ips
	s.whitelistNM = nets
	if s.pasvNext < cfg.PassivePortMin || s.pasvNext > cfg.PassivePortMax {
		s.pasvNext = cfg.PassivePortMin
	}
	s.mu.Unlock()
	if strings.TrimSpace(cfg.RootDir) != "" {
		if err := s.vfs.SetRootDir(cfg.RootDir); err != nil {
			s.logSys(core.Tr("设置 FTP 根目录失败: ", "Failed to set FTP root directory: ")+err.Error(), true)
		}
	}
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	active := len(s.sessions)
	logged := 0
	for _, sess := range s.sessions {
		sess.mu.Lock()
		if sess.loggedIn {
			logged++
		}
		sess.mu.Unlock()
	}
	s.mu.RUnlock()
	return ServerStats{
		ActiveConns:    active,
		LoggedInConns:  logged,
		TotalCommands:  s.totalCmd.Load(),
		TotalUploads:   s.totalUL.Load(),
		TotalDownloads: s.totalDL.Load(),
		TotalErrors:    s.totalErr.Load(),
		RejectedConns:  s.rejected.Load(),
		BytesSent:      s.bytesSent.Load(),
		BytesRecv:      s.bytesRecv.Load(),
	}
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

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("FTP 服务端已在运行", "FTP server is already running"))
	}
	if s.vfs.RootDir() == "" {
		s.mu.Unlock()
		return errors.New(core.Tr("FTP 根目录未设置", "FTP root directory is not set"))
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("监听 %s 失败: %w", "Failed to listen on %s: %w"), addr, err)
	}
	s.listener = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = make(chan struct{})
	s.running = true
	s.totalCmd.Store(0)
	s.totalUL.Store(0)
	s.totalDL.Store(0)
	s.totalErr.Store(0)
	s.rejected.Store(0)
	s.bytesSent.Store(0)
	s.bytesRecv.Store(0)
	stopCh := s.stopCh
	s.mu.Unlock()

	s.logSys(fmt.Sprintf(core.Tr("FTP 服务端启动，监听 %s (根目录: %s)", "FTP server started, listening on %s (root: %s)"), s.listenAddr, s.vfs.RootDir()), false)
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
	list := make([]*ftpSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		list = append(list, sess)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, sess := range list {
		sess.mu.Lock()
		if sess.activeCancel != nil {
			sess.activeCancel()
		}
		sess.closeDataSetupLocked()
		sess.mu.Unlock()
		_ = sess.conn.Close()
	}
	s.wg.Wait()
	s.logSys(core.Tr("FTP 服务端已停止", "FTP server stopped"), false)
	s.emitConns()
	return nil
}

func (s *Server) isIPAllowed(remoteAddr string) bool {
	s.mu.RLock()
	enabled := s.cfg.IPWhitelistEnabled
	ips := s.whitelistIP
	nets := s.whitelistNM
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
	for _, cidr := range nets {
		if cidr.Contains(ip) {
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
			s.host.NotifyStopped(core.Tr("FTP 监听异常: ", "FTP listener error: ") + err.Error())
			return
		}
		remote := conn.RemoteAddr().String()
		if !s.isIPAllowed(remote) {
			s.rejected.Add(1)
			s.logSys(core.Tr("拒绝未授权 IP: ", "Rejected unauthorized IP: ")+remote, true)
			_, _ = conn.Write([]byte("421 Access denied.\r\n"))
			_ = conn.Close()
			continue
		}
		cfg := s.GetConfig()
		s.mu.Lock()
		if len(s.sessions) >= cfg.MaxConnections {
			s.mu.Unlock()
			s.rejected.Add(1)
			s.logSys(fmt.Sprintf(core.Tr("连接数达上限(%d)，拒绝 %s", "Max connections (%d) reached, rejected %s"), cfg.MaxConnections, remote), true)
			_, _ = conn.Write([]byte("421 Too many connections, try again later.\r\n"))
			_ = conn.Close()
			continue
		}
		s.nextID++
		now := time.Now()
		sess := &ftpSession{
			id:           s.nextID,
			conn:         conn,
			remoteAddr:   remote,
			connected:    now,
			lastActive:   now,
			cwd:          "/",
			transferType: "A", // RFC 959 §5.1 default TYPE is ASCII Non-print
			utf8On:       true,
			dataMode:     "none",
		}
		s.sessions[sess.id] = sess
		s.mu.Unlock()

		s.logSys(fmt.Sprintf(core.Tr("FTP 客户端已连接: %s (ID=%d)", "FTP client connected: %s (ID=%d)"), remote, sess.id), false)
		s.connsDirty.Store(true)
		s.wg.Add(1)
		go s.serveSession(sess)
	}
}

func (s *Server) serveSession(sess *ftpSession) {
	defer func() {
		sess.mu.Lock()
		if sess.activeCancel != nil {
			sess.activeCancel()
		}
		sess.closeDataSetupLocked()
		sess.mu.Unlock()
		_ = sess.conn.Close()
		s.mu.Lock()
		delete(s.sessions, sess.id)
		s.mu.Unlock()
		s.connsDirty.Store(true)
		s.logSys(fmt.Sprintf(core.Tr("FTP 客户端已断开: %s (ID=%d)", "FTP client disconnected: %s (ID=%d)"), sess.remoteAddr, sess.id), false)
		s.wg.Done()
	}()

	cfg := s.GetConfig()
	if err := sess.reply(s, 220, cfg.WelcomeMessage); err != nil {
		return
	}

	br := bufio.NewReaderSize(sess.conn, 4096)
	for {
		cfg = s.GetConfig()
		_ = sess.conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		line, err := br.ReadString('\n')
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				_ = sess.reply(s, 421, "Idle timeout, closing control connection.")
			}
			return
		}
		if len(line) > 4096 {
			s.totalErr.Add(1)
			_ = sess.reply(s, 500, "Command line too long.")
			continue
		}
		cmd, arg := ParseCommand(line)
		if cmd == "" {
			continue
		}
		now := time.Now()
		sess.mu.Lock()
		sess.lastActive = now
		sess.commands++
		sess.mu.Unlock()
		s.totalCmd.Add(1)
		s.connsDirty.Store(true)
		s.logCmd(sess.remoteAddr, cmd, arg, line)

		quit := s.dispatchCommand(sess, cmd, arg, cfg)
		if quit {
			return
		}
	}
}

func (s *Server) authenticate(user, pass string, cfg ServerConfig) (home string, canR, canW, canD bool, ok bool) {
	lu := strings.ToLower(user)
	if (lu == "anonymous" || lu == "ftp") && cfg.AllowAnonymous {
		return "/", true, cfg.AnonymousWrite, cfg.AnonymousWrite, true
	}
	for _, u := range cfg.Users {
		if !u.Enabled {
			continue
		}
		if u.Username == user && u.Password == pass {
			return u.HomeDir, u.CanRead, u.CanWrite, u.CanDelete, true
		}
	}
	return "", false, false, false, false
}

func (s *Server) listenPassive(network string) (net.Listener, error) {
	cfg := s.GetConfig()
	if network == "" {
		network = "tcp"
	}
	if cfg.PassivePortMin <= 0 || cfg.PassivePortMax <= 0 {
		return net.Listen(network, ":0")
	}
	span := cfg.PassivePortMax - cfg.PassivePortMin + 1
	s.mu.Lock()
	start := s.pasvNext
	if start < cfg.PassivePortMin || start > cfg.PassivePortMax {
		start = cfg.PassivePortMin
	}
	s.pasvNext = cfg.PassivePortMin + ((start - cfg.PassivePortMin + 1) % span)
	s.mu.Unlock()

	for i := 0; i < span; i++ {
		port := cfg.PassivePortMin + ((start - cfg.PassivePortMin + i) % span)
		if ln, err := net.Listen(network, fmt.Sprintf(":%d", port)); err == nil {
			return ln, nil
		}
	}
	// Fallback to OS ephemeral port if configured range is exhausted.
	return net.Listen(network, ":0")
}

func (s *Server) passiveIPv4(sess *ftpSession, cfg ServerConfig) net.IP {
	if cfg.PassiveHost != "" {
		if ip := net.ParseIP(cfg.PassiveHost); ip != nil && ip.To4() != nil {
			return ip.To4()
		}
	}
	if ta, ok := sess.conn.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil {
		if v4 := ta.IP.To4(); v4 != nil && !v4.IsUnspecified() {
			return v4
		}
	}
	return net.IPv4(127, 0, 0, 1)
}

func (s *Server) openDataConn(sess *ftpSession, cfg ServerConfig) (net.Conn, error) {
	sess.mu.Lock()
	mode := sess.dataMode
	ln := sess.pasvLn
	portAddr := sess.portAddr
	sess.pasvLn = nil
	sess.portAddr = ""
	sess.dataMode = "none"
	sess.mu.Unlock()

	timeout := time.Duration(cfg.DataTimeoutSec) * time.Second
	switch mode {
	case "pasv", "epsv":
		if ln == nil {
			return nil, errors.New(core.Tr("被动监听端口未就绪", "Passive listener is not ready"))
		}
		defer ln.Close()
		if tl, ok := ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Now().Add(timeout))
		}
		return ln.Accept()
	case "port", "eprt":
		if portAddr == "" {
			return nil, errors.New(core.Tr("主动模式地址未设置", "Active mode address is not set"))
		}
		return net.DialTimeout("tcp", portAddr, timeout)
	default:
		return nil, errors.New(core.Tr("请先发送 EPSV / PASV / EPRT / PORT 建立数据通道", "Send EPSV / PASV / EPRT / PORT first to establish a data channel"))
	}
}

func (s *Server) dispatchCommand(sess *ftpSession, cmd, arg string, cfg ServerConfig) bool {
	// Commands permitted before authentication (RFC 959 / 2389).
	switch cmd {
	case "USER":
		if arg == "" {
			s.totalErr.Add(1)
			_ = sess.reply(s, 501, "Syntax error: missing username.")
			return false
		}
		sess.mu.Lock()
		sess.pendingUser = arg
		sess.loggedIn = false
		sess.username = ""
		sess.mu.Unlock()
		_ = sess.reply(s, 331, fmt.Sprintf("Password required for %s.", arg))
		return false

	case "PASS":
		sess.mu.Lock()
		user := sess.pendingUser
		sess.mu.Unlock()
		if user == "" {
			s.totalErr.Add(1)
			_ = sess.reply(s, 503, "Login with USER first.")
			return false
		}
		home, r, w, d, ok := s.authenticate(user, arg, cfg)
		if !ok {
			s.totalErr.Add(1)
			sess.mu.Lock()
			sess.pendingUser = ""
			sess.mu.Unlock()
			_ = sess.reply(s, 530, "Login incorrect.")
			return false
		}
		sess.mu.Lock()
		sess.username = user
		sess.homeDir = home
		sess.cwd = home
		sess.canRead = r
		sess.canWrite = w
		sess.canDelete = d
		sess.loggedIn = true
		sess.pendingUser = ""
		sess.mu.Unlock()
		s.connsDirty.Store(true)
		_ = sess.reply(s, 230, fmt.Sprintf("User %s logged in.", user))
		return false

	case "ACCT":
		_ = sess.reply(s, 202, "Account command superfluous at this site.")
		return false

	case "QUIT":
		_ = sess.reply(s, 221, "Goodbye.")
		return true

	case "REIN":
		sess.mu.Lock()
		sess.closeDataSetupLocked()
		sess.pendingUser = ""
		sess.username = ""
		sess.loggedIn = false
		sess.cwd = "/"
		sess.transferType = "A"
		sess.epsvAll = false
		sess.rnfrPath = ""
		sess.restOffset = 0
		sess.mu.Unlock()
		_ = sess.reply(s, 220, "Service ready for new user.")
		return false

	case "NOOP":
		_ = sess.reply(s, 200, "NOOP okay.")
		return false

	case "SYST":
		_ = sess.reply(s, 215, "UNIX Type: L8")
		return false

	case "HELP":
		_ = sess.reply(s, 214, "Supported: USER PASS QUIT REIN NOOP SYST STAT FEAT OPTS TYPE MODE STRU PASV EPSV PORT EPRT PWD CWD CDUP MKD RMD DELE RNFR RNTO LIST NLST MLSD MLST RETR STOR APPE STOU SIZE MDTM REST ABOR ALLO")
		return false

	case "FEAT":
		if arg != "" {
			s.totalErr.Add(1)
			_ = sess.reply(s, 501, "FEAT takes no parameters.")
			return false
		}
		// RFC 2389 §3.2: each feature line begins with a single space; FEAT itself is omitted.
		features := []string{
			" EPRT",
			" EPSV",
			" UTF8",
			" SIZE",
			" MDTM",
			" REST STREAM",
			" MLST type*;size*;modify*;perm*;",
			" TVFS",
			" APPE",
			" STOU",
		}
		_ = sess.replyMulti(s, 211, "Extensions supported:", features, "End")
		return false

	case "OPTS":
		parts := strings.Fields(strings.ToUpper(arg))
		if len(parts) == 0 {
			s.totalErr.Add(1)
			_ = sess.reply(s, 501, "Syntax error in OPTS.")
			return false
		}
		switch parts[0] {
		case "UTF8":
			if len(parts) >= 2 && (parts[1] == "ON" || parts[1] == "OFF") {
				sess.mu.Lock()
				sess.utf8On = parts[1] == "ON"
				sess.mu.Unlock()
				_ = sess.reply(s, 200, fmt.Sprintf("UTF8 set to %s.", parts[1]))
				return false
			}
			_ = sess.reply(s, 200, "UTF8 mode enabled.")
			return false
		case "MLST":
			_ = sess.reply(s, 200, "MLST OPTS accepted (type;size;modify;perm).")
			return false
		default:
			s.totalErr.Add(1)
			_ = sess.reply(s, 501, "Option not understood.")
			return false
		}

	case "ABOR":
		sess.mu.Lock()
		cancel := sess.activeCancel
		sess.closeDataSetupLocked()
		sess.mu.Unlock()
		if cancel != nil {
			cancel()
			_ = sess.reply(s, 426, "Transfer aborted.")
		}
		_ = sess.reply(s, 226, "Abort successful.")
		return false
	}

	// All remaining commands require authentication.
	sess.mu.Lock()
	logged := sess.loggedIn
	userHome := sess.homeDir
	cwd := sess.cwd
	canRead, canWrite, canDelete := sess.canRead, sess.canWrite, sess.canDelete
	tType := sess.transferType
	epsvAll := sess.epsvAll
	sess.mu.Unlock()

	if !logged {
		s.totalErr.Add(1)
		_ = sess.reply(s, 530, "Not logged in.")
		return false
	}

	switch cmd {
	case "STAT":
		if arg == "" {
			st := s.Stats()
			_ = sess.replyMulti(s, 211, "ProtocolSim FTP Server status:", []string{
				fmt.Sprintf(" Connected to %s as %s", sess.remoteAddr, sess.username),
				fmt.Sprintf(" TYPE: %s; MODE: Stream; STRU: File; CWD: %s", tType, cwd),
				fmt.Sprintf(" Active sessions: %d; Uploads: %d; Downloads: %d", st.ActiveConns, st.TotalUploads, st.TotalDownloads),
			}, "End of status")
			return false
		}
		if !canRead {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Permission denied.")
			return false
		}
		virt, osPath, err := s.vfs.Resolve(cwd, userHome, arg)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, err.Error())
			return false
		}
		info, err := os.Stat(osPath)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "File or directory not found.")
			return false
		}
		if info.IsDir() {
			list, lerr := s.vfs.ListVirtual(virt, osPath, canRead, canWrite, canDelete)
			if lerr != nil {
				_ = sess.reply(s, 450, lerr.Error())
				return false
			}
			body := make([]string, 0, len(list))
			for _, e := range list {
				body = append(body, " "+FormatMLSTLine(e, e.Name))
			}
			_ = sess.replyMulti(s, 212, "Status of "+virt+":", body, "End of status")
			return false
		}
		e := BuildEntry(info.Name(), virt, info, canRead, canWrite, canDelete)
		_ = sess.replyMulti(s, 213, "Status of "+virt+":", []string{" " + FormatMLSTLine(e, e.Name)}, "End of status")

	case "TYPE":
		p := strings.Fields(strings.ToUpper(arg))
		if len(p) == 0 {
			s.totalErr.Add(1)
			_ = sess.reply(s, 501, "Missing TYPE parameter.")
			return false
		}
		switch {
		case p[0] == "I" || (p[0] == "L" && len(p) >= 2 && p[1] == "8"):
			sess.mu.Lock()
			sess.transferType = "I"
			sess.mu.Unlock()
			_ = sess.reply(s, 200, "Type set to I (Binary).")
		case p[0] == "A" && (len(p) == 1 || p[1] == "N"):
			sess.mu.Lock()
			sess.transferType = "A"
			sess.mu.Unlock()
			_ = sess.reply(s, 200, "Type set to A (ASCII).")
		default:
			s.totalErr.Add(1)
			_ = sess.reply(s, 504, "TYPE parameter not implemented.")
		}

	case "MODE":
		if strings.EqualFold(strings.TrimSpace(arg), "S") {
			_ = sess.reply(s, 200, "Mode set to S (Stream).")
		} else {
			s.totalErr.Add(1)
			_ = sess.reply(s, 504, "Only Stream mode (S) is supported.")
		}

	case "STRU":
		if strings.EqualFold(strings.TrimSpace(arg), "F") {
			_ = sess.reply(s, 200, "Structure set to F (File).")
		} else {
			s.totalErr.Add(1)
			_ = sess.reply(s, 504, "Only File structure (F) is supported.")
		}

	case "ALLO":
		_ = sess.reply(s, 202, "No storage allocation necessary.")

	case "PASV":
		if epsvAll {
			s.totalErr.Add(1)
			_ = sess.reply(s, 503, "PASV disallowed after EPSV ALL.")
			return false
		}
		ln, err := s.listenPassive("tcp4")
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 425, "Can't open passive listener.")
			return false
		}
		ta := ln.Addr().(*net.TCPAddr)
		ip := s.passiveIPv4(sess, cfg)
		formatted, _ := FormatPORT(ip, ta.Port)
		sess.mu.Lock()
		sess.closeDataSetupLocked()
		sess.pasvLn = ln
		sess.dataMode = "pasv"
		sess.mu.Unlock()
		_ = sess.reply(s, 227, fmt.Sprintf("Entering Passive Mode (%s).", formatted))

	case "EPSV":
		trim := strings.TrimSpace(strings.ToUpper(arg))
		if trim == "ALL" {
			sess.mu.Lock()
			sess.epsvAll = true
			sess.mu.Unlock()
			_ = sess.reply(s, 200, "EPSV ALL command successful.")
			return false
		}
		netType := "tcp"
		if trim == "1" {
			netType = "tcp4"
		} else if trim == "2" {
			netType = "tcp6"
		} else if trim != "" {
			s.totalErr.Add(1)
			_ = sess.reply(s, 522, "Network protocol not supported, use (1,2)")
			return false
		}
		ln, err := s.listenPassive(netType)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 425, "Can't open extended passive listener.")
			return false
		}
		ta := ln.Addr().(*net.TCPAddr)
		sess.mu.Lock()
		sess.closeDataSetupLocked()
		sess.pasvLn = ln
		sess.dataMode = "epsv"
		sess.mu.Unlock()
		_ = sess.reply(s, 229, fmt.Sprintf("Entering Extended Passive Mode (|||%d|)", ta.Port))

	case "PORT":
		if epsvAll {
			s.totalErr.Add(1)
			_ = sess.reply(s, 503, "PORT disallowed after EPSV ALL.")
			return false
		}
		host, port, err := ParsePORT(arg)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 501, err.Error())
			return false
		}
		sess.mu.Lock()
		sess.closeDataSetupLocked()
		sess.portAddr = net.JoinHostPort(host, strconv.Itoa(port))
		sess.dataMode = "port"
		sess.mu.Unlock()
		_ = sess.reply(s, 200, "PORT command successful.")

	case "EPRT":
		if epsvAll {
			s.totalErr.Add(1)
			_ = sess.reply(s, 503, "EPRT disallowed after EPSV ALL.")
			return false
		}
		proto, host, port, err := ParseEPRT(arg)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 501, err.Error())
			return false
		}
		if proto != 1 && proto != 2 {
			s.totalErr.Add(1)
			_ = sess.reply(s, 522, "Network protocol not supported, use (1,2)")
			return false
		}
		sess.mu.Lock()
		sess.closeDataSetupLocked()
		sess.portAddr = net.JoinHostPort(host, strconv.Itoa(port))
		sess.dataMode = "eprt"
		sess.mu.Unlock()
		_ = sess.reply(s, 200, "EPRT command successful.")

	case "PWD", "XPWD":
		escaped := strings.ReplaceAll(cwd, `"`, `""`)
		_ = sess.reply(s, 257, fmt.Sprintf(`"%s" is current directory.`, escaped))

	case "CWD", "XCWD":
		virt, osPath, err := s.vfs.Resolve(cwd, userHome, arg)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, err.Error())
			return false
		}
		info, err := os.Stat(osPath)
		if err != nil || !info.IsDir() {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Directory not found.")
			return false
		}
		sess.mu.Lock()
		sess.cwd = virt
		sess.mu.Unlock()
		s.connsDirty.Store(true)
		_ = sess.reply(s, 250, fmt.Sprintf(`Directory changed to "%s".`, virt))

	case "CDUP", "XCUP":
		parent := path.Dir(cwd)
		if parent == "." || parent == "" {
			parent = "/"
		}
		virt, osPath, err := s.vfs.Resolve(cwd, userHome, parent)
		if err != nil {
			virt = userHome
			_, osPath, _ = s.vfs.Resolve("/", userHome, userHome)
		}
		if info, serr := os.Stat(osPath); serr == nil && info.IsDir() {
			sess.mu.Lock()
			sess.cwd = virt
			sess.mu.Unlock()
		}
		s.connsDirty.Store(true)
		_ = sess.reply(s, 250, fmt.Sprintf(`Directory changed to "%s".`, virt))

	case "MKD", "XMKD":
		if !canWrite {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Permission denied.")
			return false
		}
		if arg == "" {
			s.totalErr.Add(1)
			_ = sess.reply(s, 501, "Missing directory name.")
			return false
		}
		virt, osPath, err := s.vfs.Resolve(cwd, userHome, arg)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, err.Error())
			return false
		}
		if err := os.MkdirAll(osPath, 0o755); err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Failed to create directory: "+err.Error())
			return false
		}
		s.filesDirty.Store(true)
		_ = sess.reply(s, 257, fmt.Sprintf(`"%s" created.`, virt))

	case "RMD", "XRMD":
		if !canDelete {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Permission denied.")
			return false
		}
		virt, osPath, err := s.vfs.Resolve(cwd, userHome, arg)
		if err != nil || virt == "/" {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Cannot remove directory.")
			return false
		}
		info, serr := os.Stat(osPath)
		if serr != nil || !info.IsDir() {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Directory not found.")
			return false
		}
		if err := os.Remove(osPath); err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Directory not empty or remove failed.")
			return false
		}
		s.filesDirty.Store(true)
		_ = sess.reply(s, 250, "Directory removed.")

	case "DELE":
		if !canDelete {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Permission denied.")
			return false
		}
		_, osPath, err := s.vfs.Resolve(cwd, userHome, arg)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, err.Error())
			return false
		}
		info, serr := os.Stat(osPath)
		if serr != nil || info.IsDir() {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "File not found.")
			return false
		}
		if err := os.Remove(osPath); err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Delete failed: "+err.Error())
			return false
		}
		s.filesDirty.Store(true)
		_ = sess.reply(s, 250, "File deleted.")

	case "RNFR":
		if !canWrite || !canDelete {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Permission denied.")
			return false
		}
		_, osPath, err := s.vfs.Resolve(cwd, userHome, arg)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, err.Error())
			return false
		}
		if _, serr := os.Stat(osPath); serr != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Source not found.")
			return false
		}
		sess.mu.Lock()
		sess.rnfrPath = osPath
		sess.mu.Unlock()
		_ = sess.reply(s, 350, "File exists, ready for destination name.")

	case "RNTO":
		sess.mu.Lock()
		src := sess.rnfrPath
		sess.rnfrPath = ""
		sess.mu.Unlock()
		if src == "" {
			s.totalErr.Add(1)
			_ = sess.reply(s, 503, "RNFR required first.")
			return false
		}
		_, dst, err := s.vfs.Resolve(cwd, userHome, arg)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 553, err.Error())
			return false
		}
		if err := os.Rename(src, dst); err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Rename failed: "+err.Error())
			return false
		}
		s.filesDirty.Store(true)
		_ = sess.reply(s, 250, "Rename successful.")

	case "REST":
		off, err := strconv.ParseInt(strings.TrimSpace(arg), 10, 64)
		if err != nil || off < 0 {
			s.totalErr.Add(1)
			_ = sess.reply(s, 501, "Invalid REST offset.")
			return false
		}
		sess.mu.Lock()
		sess.restOffset = off
		sess.mu.Unlock()
		_ = sess.reply(s, 350, fmt.Sprintf("Restarting at %d. Send STORE or RETRIEVE.", off))

	case "SIZE":
		if !canRead {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Permission denied.")
			return false
		}
		_, osPath, err := s.vfs.Resolve(cwd, userHome, arg)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, err.Error())
			return false
		}
		sz, err := CalcTransferSize(osPath, tType == "A")
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, err.Error())
			return false
		}
		_ = sess.reply(s, 213, strconv.FormatInt(sz, 10))

	case "MDTM":
		if !canRead {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Permission denied.")
			return false
		}
		_, osPath, err := s.vfs.Resolve(cwd, userHome, arg)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, err.Error())
			return false
		}
		info, err := os.Stat(osPath)
		if err != nil || info.IsDir() {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "File not available.")
			return false
		}
		_ = sess.reply(s, 213, info.ModTime().UTC().Format("20060102150405"))

	case "MLST":
		if !canRead {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Permission denied.")
			return false
		}
		target := arg
		if target == "" {
			target = cwd
		}
		virt, osPath, err := s.vfs.Resolve(cwd, userHome, target)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, err.Error())
			return false
		}
		info, err := os.Stat(osPath)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Not found.")
			return false
		}
		e := BuildEntry(info.Name(), virt, info, canRead, canWrite, canDelete)
		_ = sess.replyMulti(s, 250, "Listing "+virt, []string{" " + FormatMLSTLine(e, virt)}, "End")

	case "LIST", "NLST", "MLSD":
		if !canRead {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Permission denied.")
			return false
		}
		target := arg
		// Strip common Unix ls flags such as "-la" / "-a" for LIST compatibility.
		if cmd == "LIST" && strings.HasPrefix(target, "-") {
			if idx := strings.IndexByte(target, ' '); idx >= 0 {
				target = strings.TrimSpace(target[idx+1:])
			} else {
				target = ""
			}
		}
		virt, osPath, err := s.vfs.Resolve(cwd, userHome, target)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, err.Error())
			return false
		}
		info, err := os.Stat(osPath)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Path not found.")
			return false
		}
		var entries []FileEntry
		if info.IsDir() {
			entries, err = s.vfs.ListVirtual(virt, osPath, canRead, canWrite, canDelete)
			if err != nil {
				s.totalErr.Add(1)
				_ = sess.reply(s, 450, err.Error())
				return false
			}
		} else {
			entries = []FileEntry{BuildEntry(info.Name(), virt, info, canRead, canWrite, canDelete)}
		}
		var payload string
		switch cmd {
		case "NLST":
			var b strings.Builder
			for _, e := range entries {
				b.WriteString(e.Name + "\r\n")
			}
			payload = b.String()
		case "MLSD":
			var b strings.Builder
			if info.IsDir() {
				ce := BuildEntry(virt, virt, info, canRead, canWrite, canDelete)
				b.WriteString(strings.Replace(FormatMLSTLine(ce, virt), "type=dir;", "type=cdir;", 1) + "\r\n")
				if virt != "/" {
					parent := path.Dir(virt)
					if _, pOS, perr := s.vfs.Resolve("/", userHome, parent); perr == nil {
						if pi, serr := os.Stat(pOS); serr == nil {
							pe := BuildEntry("..", parent, pi, canRead, canWrite, canDelete)
							b.WriteString(strings.Replace(FormatMLSTLine(pe, ".."), "type=dir;", "type=pdir;", 1) + "\r\n")
						}
					}
				}
			}
			for _, e := range entries {
				b.WriteString(FormatMLSTLine(e, e.Name) + "\r\n")
			}
			payload = b.String()
		default:
			payload = FormatUnixLIST(entries)
		}
		_ = sess.reply(s, 150, fmt.Sprintf("Opening data connection for %s.", cmd))
		dc, derr := s.openDataConn(sess, cfg)
		if derr != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 425, "Can't open data connection: "+derr.Error())
			return false
		}
		_ = dc.SetWriteDeadline(time.Now().Add(time.Duration(cfg.DataTimeoutSec) * time.Second))
		n, werr := io.WriteString(dc, payload)
		_ = dc.Close()
		if werr != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 426, "Data transfer failed.")
			return false
		}
		sess.mu.Lock()
		sess.bytesSent += uint64(n)
		sess.mu.Unlock()
		s.bytesSent.Add(uint64(n))
		_ = sess.reply(s, 226, "Transfer complete.")

	case "RETR":
		if !canRead {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Permission denied.")
			return false
		}
		sess.mu.Lock()
		offset := sess.restOffset
		sess.restOffset = 0
		sess.mu.Unlock()
		_, osPath, err := s.vfs.Resolve(cwd, userHome, arg)
		if err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, err.Error())
			return false
		}
		info, err := os.Stat(osPath)
		if err != nil || info.IsDir() {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "File not found.")
			return false
		}
		var reader io.Reader
		var closer io.Closer
		if tType == "A" {
			raw, rerr := os.ReadFile(osPath)
			if rerr != nil {
				_ = sess.reply(s, 450, rerr.Error())
				return false
			}
			nvt := ToNVTASCII(raw)
			if offset > int64(len(nvt)) {
				s.totalErr.Add(1)
				_ = sess.reply(s, 550, "REST offset exceeds file size.")
				return false
			}
			reader = bytes.NewReader(nvt[offset:])
		} else {
			if offset > info.Size() {
				s.totalErr.Add(1)
				_ = sess.reply(s, 550, "REST offset exceeds file size.")
				return false
			}
			f, oerr := os.Open(osPath)
			if oerr != nil {
				_ = sess.reply(s, 450, oerr.Error())
				return false
			}
			closer = f
			if offset > 0 {
				if _, serr := f.Seek(offset, io.SeekStart); serr != nil {
					_ = f.Close()
					_ = sess.reply(s, 451, serr.Error())
					return false
				}
			}
			reader = f
		}
		ctx, cancel := context.WithCancel(context.Background())
		sess.mu.Lock()
		sess.activeCancel = cancel
		sess.mu.Unlock()
		defer func() {
			cancel()
			sess.mu.Lock()
			sess.activeCancel = nil
			sess.mu.Unlock()
			if closer != nil {
				_ = closer.Close()
			}
		}()

		_ = sess.reply(s, 150, fmt.Sprintf("Opening %s mode data connection for %s.", map[string]string{"A": "ASCII", "I": "BINARY"}[tType], arg))
		dc, derr := s.openDataConn(sess, cfg)
		if derr != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 425, "Can't open data connection: "+derr.Error())
			return false
		}
		sent, cerr := copyWithContext(ctx, dc, reader)
		_ = dc.Close()
		if cerr != nil {
			if errors.Is(cerr, context.Canceled) {
				return false // ABOR already sent 426 + 226
			}
			s.totalErr.Add(1)
			_ = sess.reply(s, 426, "Connection closed; transfer aborted.")
			return false
		}
		sess.mu.Lock()
		sess.bytesSent += uint64(sent)
		sess.mu.Unlock()
		s.bytesSent.Add(uint64(sent))
		s.totalDL.Add(1)
		_ = sess.reply(s, 226, fmt.Sprintf("Transfer complete (%d bytes).", sent))

	case "STOR", "APPE", "STOU":
		if !canWrite {
			s.totalErr.Add(1)
			_ = sess.reply(s, 550, "Permission denied.")
			return false
		}
		sess.mu.Lock()
		offset := sess.restOffset
		sess.restOffset = 0
		sess.mu.Unlock()

		var virt, osPath string
		var err error
		if cmd == "STOU" {
			_, dirOS, derr := s.vfs.Resolve(cwd, userHome, cwd)
			if derr != nil {
				s.totalErr.Add(1)
				_ = sess.reply(s, 550, derr.Error())
				return false
			}
			uniq, uerr := UniqueName(dirOS)
			if uerr != nil {
				s.totalErr.Add(1)
				_ = sess.reply(s, 451, uerr.Error())
				return false
			}
			virt = NormalizeVirtual(cwd, uniq)
			osPath = filepath.Join(dirOS, uniq)
		} else {
			if arg == "" {
				s.totalErr.Add(1)
				_ = sess.reply(s, 501, "Missing filename.")
				return false
			}
			virt, osPath, err = s.vfs.Resolve(cwd, userHome, arg)
			if err != nil {
				s.totalErr.Add(1)
				_ = sess.reply(s, 553, err.Error())
				return false
			}
		}
		if err := os.MkdirAll(filepath.Dir(osPath), 0o755); err != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 451, err.Error())
			return false
		}
		flags := os.O_CREATE | os.O_WRONLY
		if cmd == "APPE" && offset == 0 {
			flags |= os.O_APPEND
		} else if offset == 0 {
			flags |= os.O_TRUNC
		}
		f, oerr := os.OpenFile(osPath, flags, 0o644)
		if oerr != nil {
			s.totalErr.Add(1)
			_ = sess.reply(s, 450, oerr.Error())
			return false
		}
		if offset > 0 {
			if _, serr := f.Seek(offset, io.SeekStart); serr != nil {
				_ = f.Close()
				_ = sess.reply(s, 451, serr.Error())
				return false
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		sess.mu.Lock()
		sess.activeCancel = cancel
		sess.mu.Unlock()
		defer func() {
			cancel()
			sess.mu.Lock()
			sess.activeCancel = nil
			sess.mu.Unlock()
		}()

		if cmd == "STOU" {
			_ = sess.reply(s, 150, "FILE: "+path.Base(virt))
		} else {
			_ = sess.reply(s, 150, "Ok to send data.")
		}
		dc, derr := s.openDataConn(sess, cfg)
		if derr != nil {
			_ = f.Close()
			s.totalErr.Add(1)
			_ = sess.reply(s, 425, "Can't open data connection: "+derr.Error())
			return false
		}
		var recv int64
		var cerr error
		if tType == "A" {
			var raw bytes.Buffer
			recv, cerr = copyWithContext(ctx, &raw, dc)
			if cerr == nil {
				_, cerr = f.Write(FromNVTASCII(raw.Bytes()))
			}
		} else {
			recv, cerr = copyWithContext(ctx, f, dc)
		}
		_ = dc.Close()
		_ = f.Close()
		if cerr != nil {
			if errors.Is(cerr, context.Canceled) {
				return false
			}
			s.totalErr.Add(1)
			_ = sess.reply(s, 426, "Transfer aborted: "+cerr.Error())
			return false
		}
		sess.mu.Lock()
		sess.bytesRecv += uint64(recv)
		sess.mu.Unlock()
		s.bytesRecv.Add(uint64(recv))
		s.totalUL.Add(1)
		s.filesDirty.Store(true)
		_ = sess.reply(s, 226, fmt.Sprintf("Transfer complete (%d bytes).", recv))

	default:
		s.totalErr.Add(1)
		_ = sess.reply(s, 502, fmt.Sprintf("Command %s not implemented.", cmd))
	}
	return false
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		default:
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			wn, werr := dst.Write(buf[:n])
			total += int64(wn)
			if werr != nil {
				return total, werr
			}
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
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
			if s.connsDirty.Swap(false) {
				s.emitConns()
			}
			if s.filesDirty.Swap(false) {
				s.emitFiles("/")
			}
		}
	}
}

func (s *Server) emitConns() {
	s.host.Emit("ftp:conns", map[string]any{
		"conns": s.ListConns(),
		"stats": s.Stats(),
	})
}

func (s *Server) emitFiles(virtDir string) {
	if _, osPath, err := s.vfs.Resolve("/", "/", virtDir); err == nil {
		if list, lerr := s.vfs.ListVirtual(virtDir, osPath, true, true, true); lerr == nil {
			s.host.Emit("ftp:files", map[string]any{
				"dir":     s.vfs.RootDir(),
				"virtDir": virtDir,
				"files":   list,
			})
		}
	}
}

func (s *Server) logCmd(peer, cmd, arg, raw string) {
	masked := MaskCommandArg(cmd, arg)
	summary := cmd
	if masked != "" {
		summary += " " + masked
	}
	rawMasked := raw
	if cmd == "PASS" {
		rawMasked = "PASS ******\r\n"
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        cmd,
		Summary:   summary,
		RawHex:    TextToHex(rawMasked),
		Fields: []core.FieldDetail{
			{Name: "Command", Raw: cmd, Value: cmd},
			{Name: "Argument", Raw: masked, Value: masked},
		},
	})
}

func (s *Server) logReply(peer string, code int, lines []string, raw string, isErr bool) {
	sum := lines[0]
	if len(lines) > 1 {
		sum = fmt.Sprintf(core.Tr("%s ... (%d 行)", "%s ... (%d lines)"), lines[0], len(lines))
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        strconv.Itoa(code),
		Summary:   sum,
		RawHex:    TextToHex(raw),
		Fields: []core.FieldDetail{
			{Name: "Code", Raw: strconv.Itoa(code), Value: lines[len(lines)-1]},
		},
		IsError: isErr,
	})
}

func (s *Server) logSys(msg string, isErr bool) {
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Summary:   msg,
		IsError:   isErr,
	})
}
