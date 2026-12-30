package nfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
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

type Server struct {
	host    core.Host
	gov     *core.ServerGov
	handles *handleTable

	mu          sync.RWMutex
	cfg         ServerConfig
	running     bool
	tcpLn       net.Listener
	udpConn     *net.UDPConn
	pmapTcpLn   net.Listener
	pmapUdpConn *net.UDPConn
	tcpPort     int
	udpPort     int
	rawConns    map[string]net.Conn
	mounts      []MountRecord
	exclVerfs   map[string][NFS3CreateVerfSize]byte
	writeVerf   [NFS3WriteVerfSize]byte
	cookieVerf  [NFS3CookieVerfSize]byte
	stopCh      chan struct{}

	wg          sync.WaitGroup
	nextConnSeq atomic.Uint64
	lastEmitAt  atomic.Int64

	nfsCalls   atomic.Uint64
	mountCalls atomic.Uint64
	pmapCalls  atomic.Uint64
	errReplies atomic.Uint64
	badPackets atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:      host,
		gov:       core.NewServerGov(cfg.Governance),
		handles:   newHandleTable(),
		cfg:       cfg,
		rawConns:  make(map[string]net.Conn),
		exclVerfs: make(map[string][NFS3CreateVerfSize]byte),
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
		cfg.Transport = s.cfg.Transport
		cfg.PortmapPort = s.cfg.PortmapPort
	}
	s.cfg = cfg
	s.mu.Unlock()
	if cfg.RootDir != "" {
		_ = os.MkdirAll(cfg.RootDir, 0o755)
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
	var parts []string
	if s.tcpLn != nil {
		parts = append(parts, "tcp://"+s.tcpLn.Addr().String())
	}
	if s.udpConn != nil {
		parts = append(parts, "udp://"+s.udpConn.LocalAddr().String())
	}
	if s.pmapTcpLn != nil {
		parts = append(parts, "pmap-tcp://"+s.pmapTcpLn.Addr().String())
	}
	if s.pmapUdpConn != nil {
		parts = append(parts, "pmap-udp://"+s.pmapUdpConn.LocalAddr().String())
	}
	if len(parts) > 0 {
		return strings.Join(parts, " + ")
	}
	return fmt.Sprintf("%s://%s:%d", s.cfg.Transport, s.cfg.Host, s.cfg.Port)
}

func (s *Server) EnsureDemoFiles(dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) > 0 {
		return
	}
	_ = os.WriteFile(filepath.Join(dir, "README.txt"),
		[]byte("ProtoSim NFSv3 Server (RFC 1813 / 5531 / 4506 / 1833)\nExport: /export\nDefault Port: 2049 (TCP/UDP)\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "hello.txt"),
		[]byte("Hello from ProtoSim NFSv3!\nUse READ / WRITE / COMMIT / READDIRPLUS to inspect this export.\n"), 0o644)
	sub := filepath.Join(dir, "subdir")
	if err := os.MkdirAll(sub, 0o755); err == nil {
		_ = os.WriteFile(filepath.Join(sub, "info.txt"),
			[]byte("Nested subdirectory sample file for LOOKUP and READDIRPLUS verification.\n"), 0o644)
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("NFS 服务端已在运行", "NFS server is already running"))
	}
	s.mu.Unlock()

	if cfg.RootDir != "" {
		s.EnsureDemoFiles(cfg.RootDir)
	}

	var tcpLn, pmapTcpLn net.Listener
	var udpConn, pmapUdpConn *net.UDPConn
	var tcpPort, udpPort int
	cleanup := func() {
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
		if udpConn != nil {
			_ = udpConn.Close()
		}
		if pmapTcpLn != nil {
			_ = pmapTcpLn.Close()
		}
		if pmapUdpConn != nil {
			_ = pmapUdpConn.Close()
		}
	}

	addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if cfg.usesTCP() {
		ln, err := net.Listen("tcp", addrStr)
		if err != nil {
			s.logSys("ERROR", fmt.Sprintf(core.Tr("NFS TCP 监听 %s 失败: %v", "NFS TCP listen on %s failed: %v"), addrStr, err), true)
			return err
		}
		tcpLn = ln
		if ta, ok := ln.Addr().(*net.TCPAddr); ok {
			tcpPort = ta.Port
		}
	}
	if cfg.usesUDP() {
		uaddr, err := net.ResolveUDPAddr("udp", addrStr)
		if err != nil {
			cleanup()
			return err
		}
		uc, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			cleanup()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("NFS UDP 监听 %s 失败: %v", "NFS UDP listen on %s failed: %v"), addrStr, err), true)
			return err
		}
		udpConn = uc
		if ua, ok := uc.LocalAddr().(*net.UDPAddr); ok {
			udpPort = ua.Port
		}
	}
	if cfg.PortmapPort > 0 && cfg.PortmapPort != cfg.Port {
		pAddrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.PortmapPort))
		if cfg.usesTCP() {
			ln, err := net.Listen("tcp", pAddrStr)
			if err != nil {
				cleanup()
				s.logSys("ERROR", fmt.Sprintf(core.Tr("Portmap TCP 监听 %s 失败: %v", "Portmap TCP listen on %s failed: %v"), pAddrStr, err), true)
				return err
			}
			pmapTcpLn = ln
		}
		if cfg.usesUDP() {
			uaddr, err := net.ResolveUDPAddr("udp", pAddrStr)
			if err != nil {
				cleanup()
				return err
			}
			uc, err := net.ListenUDP("udp", uaddr)
			if err != nil {
				cleanup()
				s.logSys("ERROR", fmt.Sprintf(core.Tr("Portmap UDP 监听 %s 失败: %v", "Portmap UDP listen on %s failed: %v"), pAddrStr, err), true)
				return err
			}
			pmapUdpConn = uc
		}
	}

	s.handles.reset()
	s.indexHandles(cfg.RootDir)

	nowNs := uint64(time.Now().UnixNano())
	var wv [NFS3WriteVerfSize]byte
	var cv [NFS3CookieVerfSize]byte
	binary.BigEndian.PutUint64(wv[:], nowNs)
	binary.BigEndian.PutUint64(cv[:], nowNs^0x4E465333434B5631)

	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.tcpLn = tcpLn
	s.udpConn = udpConn
	s.pmapTcpLn = pmapTcpLn
	s.pmapUdpConn = pmapUdpConn
	s.tcpPort = tcpPort
	s.udpPort = udpPort
	s.rawConns = make(map[string]net.Conn)
	s.mounts = nil
	s.exclVerfs = make(map[string][NFS3CreateVerfSize]byte)
	s.writeVerf = wv
	s.cookieVerf = cv
	s.stopCh = stopCh
	s.running = true
	s.gov.MarkStarted()

	if tcpLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(tcpLn, stopCh, false)
	}
	if udpConn != nil {
		s.wg.Add(1)
		go s.serveUDP(udpConn, stopCh, false)
	}
	if pmapTcpLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(pmapTcpLn, stopCh, true)
	}
	if pmapUdpConn != nil {
		s.wg.Add(1)
		go s.serveUDP(pmapUdpConn, stopCh, true)
	}
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("NFSv3 服务启动: %s (导出=%s, 目录=%s, 只读=%v, AUTH_NONE=%v, AUTH_SYS=%v)", "NFSv3 server started: %s (export=%s, root=%s, readOnly=%v, AUTH_NONE=%v, AUTH_SYS=%v)"),
		s.ListenAddr(), cfg.ExportPath, cfg.RootDir, cfg.ReadOnly, cfg.AllowAuthNone, cfg.AllowAuthSys), false)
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
	tcpLn := s.tcpLn
	udpConn := s.udpConn
	pmapTcpLn := s.pmapTcpLn
	pmapUdpConn := s.pmapUdpConn
	s.tcpLn = nil
	s.udpConn = nil
	s.pmapTcpLn = nil
	s.pmapUdpConn = nil
	conns := make([]net.Conn, 0, len(s.rawConns))
	for _, c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[string]net.Conn)
	s.mounts = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	if pmapTcpLn != nil {
		_ = pmapTcpLn.Close()
	}
	if pmapUdpConn != nil {
		_ = pmapUdpConn.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("NFSv3 服务已停止", "NFSv3 server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.nfsCalls.Store(0)
	s.mountCalls.Store(0)
	s.pmapCalls.Store(0)
	s.errReplies.Store(0)
	s.badPackets.Store(0)
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}, pmapOnly bool) {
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
		connID := fmt.Sprintf("tcp-%d", s.nextConnSeq.Add(1))
		s.rawConns[connID] = c
		s.gov.RegisterConn(connID, remote, "ONC RPC v2", func() { _ = c.Close() })
		s.wg.Add(1)
		s.mu.Unlock()

		role := "NFSv3/Mount/Portmap"
		if pmapOnly {
			role = "Portmap v2"
		}
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("TCP 客户端已连接: %s (%s)", "TCP client connected: %s (%s)"), remote, role), false)
		s.emitData(false)
		go s.serveTCPConn(connID, c, stopCh, pmapOnly)
	}
}

func (s *Server) serveTCPConn(connID string, c net.Conn, stopCh <-chan struct{}, pmapOnly bool) {
	remote := c.RemoteAddr().String()
	defer func() {
		s.mu.Lock()
		delete(s.rawConns, connID)
		s.mu.Unlock()
		s.gov.UnregisterConn(connID)
		_ = c.Close()
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TCP 客户端已断开: %s", "TCP client disconnected: %s"), remote), false)
		s.emitData(false)
		s.wg.Done()
	}()

	var writeMu sync.Mutex
	sendReply := func(msg []byte, prog, vers, proc uint32, mutate string) {
		framed := FrameRecord(msg)
		if mutate != "" {
			framed = core.ApplyFrameFault(mutate, framed)
		}
		writeMu.Lock()
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err := c.Write(framed)
		writeMu.Unlock()
		if err != nil {
			s.gov.IncError()
			return
		}
		s.gov.IncTx(len(framed))
		s.gov.TouchConn(connID, 0, len(framed), false)
		s.logReply(core.DirTX, remote, framed, true, prog, vers, proc)
	}
	closeFn := func() { _ = c.Close() }

	for {
		payload, rawFramed, err := ReadRecord(c)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		s.handleRPC(payload, rawFramed, remote, connID, true, pmapOnly, stopCh, sendReply, closeFn)
	}
}

func (s *Server) serveUDP(conn *net.UDPConn, stopCh <-chan struct{}, pmapOnly bool) {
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
		remote := raddr.String()
		sendReply := func(msg []byte, prog, vers, proc uint32, mutate string) {
			out := msg
			if mutate != "" {
				out = core.ApplyFrameFault(mutate, out)
			}
			_, werr := conn.WriteToUDP(out, raddr)
			if werr != nil {
				s.gov.IncError()
				return
			}
			s.gov.IncTx(len(out))
			s.gov.TouchPeer(remote, 0, len(out), false)
			s.logReply(core.DirTX, remote, out, false, prog, vers, proc)
		}
		s.handleRPC(raw, raw, remote, "", false, pmapOnly, stopCh, sendReply, nil)
	}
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

func (s *Server) handleRPC(
	payload, rawForLog []byte,
	remote, connID string,
	isTCP, pmapOnly bool,
	stopCh <-chan struct{},
	sendReply func(msg []byte, prog, vers, proc uint32, mutate string),
	closeConn func(),
) {
	s.gov.IncRx(len(rawForLog))
	if connID != "" {
		s.gov.TouchConn(connID, len(rawForLog), 0, false)
	} else {
		s.gov.TouchPeer(remote, len(rawForLog), 0, false)
	}
	s.logFrame(core.DirRX, remote, rawForLog, isTCP)

	xid, mtype, err := PeekMsgType(payload)
	if err != nil || mtype != MsgCall {
		s.badPackets.Add(1)
		s.gov.IncError()
		return
	}

	call, err := DecodeCall(payload)
	if err != nil {
		s.badPackets.Add(1)
		s.gov.IncError()
		s.errReplies.Add(1)
		sendReply(EncodeAcceptedReply(xid, AcceptGarbageArgs, OpaqueAuth{Flavor: AuthNone}, nil), 0, 0, 0, "")
		return
	}
	if call.RPCVers != RPCVersion {
		s.errReplies.Add(1)
		sendReply(EncodeRPCMismatchReply(call.XID, RPCVersion, RPCVersion), call.Prog, call.Vers, call.Proc, "")
		return
	}

	if pmapOnly && call.Prog != ProgPortmap {
		s.errReplies.Add(1)
		sendReply(EncodeAcceptedReply(call.XID, AcceptProgUnavail, OpaqueAuth{Flavor: AuthNone}, nil), call.Prog, call.Vers, call.Proc, "")
		return
	}

	cfg := s.GetConfig()
	// RFC 5531 §12.1 / RFC 1813 §3.3.0: procedure 0 (NULL) requires no auth.
	callerHost := remote
	if h, _, serr := net.SplitHostPort(remote); serr == nil {
		callerHost = h
	}
	if call.Proc != 0 {
		switch call.Cred.Flavor {
		case AuthNone:
			if !cfg.AllowAuthNone {
				s.errReplies.Add(1)
				sendReply(EncodeAuthErrorReply(call.XID, AuthTooWeak), call.Prog, call.Vers, call.Proc, "")
				return
			}
		case AuthSys:
			if !cfg.AllowAuthSys {
				s.errReplies.Add(1)
				sendReply(EncodeAuthErrorReply(call.XID, AuthTooWeak), call.Prog, call.Vers, call.Proc, "")
				return
			}
			ap, aerr := DecodeAuthSys(call.Cred.Body)
			if aerr != nil {
				s.errReplies.Add(1)
				sendReply(EncodeAuthErrorReply(call.XID, AuthBadCred), call.Prog, call.Vers, call.Proc, "")
				return
			}
			if strings.TrimSpace(ap.MachineName) != "" {
				callerHost = ap.MachineName
			}
			ident := fmt.Sprintf("AUTH_SYS uid=%d gid=%d (%s)", ap.UID, ap.GID, callerHost)
			if connID != "" {
				s.gov.SetConnIdentity(connID, ident)
			} else {
				s.gov.SetPeerIdentity(remote, ident)
			}
		default:
			s.errReplies.Add(1)
			sendReply(EncodeAuthErrorReply(call.XID, AuthTooWeak), call.Prog, call.Vers, call.Proc, "")
			return
		}
	}

	opKey := OpKey(call.Prog, call.Proc)
	if s.gov.IsOpDisabled(opKey) {
		s.gov.IncDropped()
		s.errReplies.Add(1)
		switch call.Prog {
		case ProgNFS:
			if call.Proc != NFS3ProcNull {
				e := NewXDREncoder()
				e.WriteUint32(NFS3ErrAcces)
				s.appendFailTail(call.Proc, e)
				sendReply(EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, e.Bytes()), call.Prog, call.Vers, call.Proc, "")
				return
			}
		case ProgMount:
			if call.Proc == MountProcMnt {
				e := NewXDREncoder()
				e.WriteUint32(Mnt3ErrAcces)
				sendReply(EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, e.Bytes()), call.Prog, call.Vers, call.Proc, "")
				return
			}
		}
		sendReply(EncodeAcceptedReply(call.XID, AcceptProcUnavail, OpaqueAuth{Flavor: AuthNone}, nil), call.Prog, call.Vers, call.Proc, "")
		return
	}

	if !sleepInterruptible(s.gov.ResponseDelay(), stopCh) {
		return
	}

	target := s.extractTargetHint(call)
	var mutate string
	if fo, hit := s.gov.MatchFault(opKey, target); hit {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			return
		case core.FaultDelay:
			if !sleepInterruptible(fo.Delay, stopCh) {
				return
			}
		case core.FaultDisconnect:
			if closeConn != nil {
				closeConn()
			}
			return
		case core.FaultErrorCode:
			code := parseFaultCode(fo.ErrorCode, NFS3ErrIO)
			s.errReplies.Add(1)
			switch call.Prog {
			case ProgNFS:
				if call.Proc != NFS3ProcNull {
					e := NewXDREncoder()
					e.WriteUint32(code)
					s.appendFailTail(call.Proc, e)
					sendReply(EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, e.Bytes()), call.Prog, call.Vers, call.Proc, "")
					return
				}
			case ProgMount:
				if call.Proc == MountProcMnt {
					e := NewXDREncoder()
					e.WriteUint32(code)
					sendReply(EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, e.Bytes()), call.Prog, call.Vers, call.Proc, "")
					return
				}
			}
			sendReply(EncodeAcceptedReply(call.XID, AcceptSystemErr, OpaqueAuth{Flavor: AuthNone}, nil), call.Prog, call.Vers, call.Proc, "")
			return
		case core.FaultCorruptChecksum, core.FaultTruncate:
			mutate = fo.Action
		}
	}

	var replyMsg []byte
	switch call.Prog {
	case ProgPortmap:
		s.pmapCalls.Add(1)
		replyMsg = s.dispatchPortmap(call, cfg)
	case ProgMount:
		s.mountCalls.Add(1)
		replyMsg = s.dispatchMount(call, cfg, remote, callerHost)
	case ProgNFS:
		s.nfsCalls.Add(1)
		replyMsg = s.dispatchNFS(call, cfg)
	default:
		s.errReplies.Add(1)
		replyMsg = EncodeAcceptedReply(call.XID, AcceptProgUnavail, OpaqueAuth{Flavor: AuthNone}, nil)
	}
	sendReply(replyMsg, call.Prog, call.Vers, call.Proc, mutate)
	s.emitData(false)
}

func (s *Server) appendFailTail(proc uint32, e *XDREncoder) {
	switch proc {
	case NFS3ProcGetAttr:
		// GETATTR3resfail is void
	case NFS3ProcSetAttr, NFS3ProcWrite, NFS3ProcCreate, NFS3ProcMkdir, NFS3ProcRemove, NFS3ProcRmdir, NFS3ProcCommit:
		writeWCCData(e, nil, nil)
	case NFS3ProcRename:
		writeWCCData(e, nil, nil)
		writeWCCData(e, nil, nil)
	default:
		writePostOpAttr(e, nil)
	}
}

func (s *Server) extractTargetHint(call RPCCall) string {
	d := NewXDRDecoder(call.Args)
	switch call.Prog {
	case ProgMount:
		if call.Proc == MountProcMnt || call.Proc == MountProcUmnt {
			if p, err := d.ReadString(MntPathLen); err == nil {
				return p
			}
		}
	case ProgNFS:
		if call.Proc == NFS3ProcLookup || call.Proc == NFS3ProcCreate || call.Proc == NFS3ProcMkdir || call.Proc == NFS3ProcRemove || call.Proc == NFS3ProcRmdir {
			if _, name, err := readDirOpArgs3(d); err == nil {
				return name
			}
		}
		if fh, err := d.ReadOpaque(NFS3FHSize); err == nil {
			if rel, st := s.handles.resolve(fh); st == NFS3OK {
				return rel
			}
		}
	}
	return ""
}

func parseFaultCode(raw string, def uint32) uint32 {
	t := strings.TrimSpace(raw)
	if t == "" {
		return def
	}
	if strings.HasPrefix(strings.ToLower(t), "0x") {
		if v, err := strconv.ParseUint(t[2:], 16, 32); err == nil {
			return uint32(v)
		}
	}
	if v, err := strconv.ParseUint(t, 10, 32); err == nil {
		return uint32(v)
	}
	return def
}

func (s *Server) dispatchPortmap(call RPCCall, _ ServerConfig) []byte {
	if call.Vers != VersPortmapV2 {
		s.errReplies.Add(1)
		return EncodeProgMismatchReply(call.XID, VersPortmapV2, VersPortmapV2)
	}
	s.mu.RLock()
	tcpPort := s.tcpPort
	udpPort := s.udpPort
	pmapPort := s.cfg.PortmapPort
	s.mu.RUnlock()

	switch call.Proc {
	case PmapProcNull:
		return EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, nil)
	case PmapProcGetPort:
		d := NewXDRDecoder(call.Args)
		prog, e1 := d.ReadUint32()
		vers, e2 := d.ReadUint32()
		prot, e3 := d.ReadUint32()
		_, e4 := d.ReadUint32() // port field ignored per RFC 1833 §3.2
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
			s.errReplies.Add(1)
			return EncodeAcceptedReply(call.XID, AcceptGarbageArgs, OpaqueAuth{Flavor: AuthNone}, nil)
		}
		var outPort uint32
		matchesProg := (prog == ProgNFS && vers == VersNFS3) ||
			(prog == ProgMount && vers == VersMount3) ||
			(prog == ProgPortmap && vers == VersPortmapV2)
		if matchesProg {
			if prog == ProgPortmap && pmapPort > 0 {
				outPort = uint32(pmapPort)
			} else if prot == IPProtoTCP && tcpPort > 0 {
				outPort = uint32(tcpPort)
			} else if prot == IPProtoUDP && udpPort > 0 {
				outPort = uint32(udpPort)
			}
		}
		e := NewXDREncoder()
		e.WriteUint32(outPort)
		return EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, e.Bytes())
	case PmapProcDump:
		type mp struct{ prog, vers, prot, port uint32 }
		var list []mp
		if tcpPort > 0 {
			pPort := uint32(tcpPort)
			if pmapPort > 0 {
				pPort = uint32(pmapPort)
			}
			list = append(list,
				mp{ProgPortmap, VersPortmapV2, IPProtoTCP, pPort},
				mp{ProgNFS, VersNFS3, IPProtoTCP, uint32(tcpPort)},
				mp{ProgMount, VersMount3, IPProtoTCP, uint32(tcpPort)},
			)
		}
		if udpPort > 0 {
			pPort := uint32(udpPort)
			if pmapPort > 0 {
				pPort = uint32(pmapPort)
			}
			list = append(list,
				mp{ProgPortmap, VersPortmapV2, IPProtoUDP, pPort},
				mp{ProgNFS, VersNFS3, IPProtoUDP, uint32(udpPort)},
				mp{ProgMount, VersMount3, IPProtoUDP, uint32(udpPort)},
			)
		}
		e := NewXDREncoder()
		for _, item := range list {
			e.WriteBool(true)
			e.WriteUint32(item.prog)
			e.WriteUint32(item.vers)
			e.WriteUint32(item.prot)
			e.WriteUint32(item.port)
		}
		e.WriteBool(false)
		return EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, e.Bytes())
	default:
		s.errReplies.Add(1)
		return EncodeAcceptedReply(call.XID, AcceptProcUnavail, OpaqueAuth{Flavor: AuthNone}, nil)
	}
}

func normalizeExportArg(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "/") {
		return s
	}
	if len(s) > 1 {
		s = strings.TrimRight(s, "/")
	}
	return s
}

func (s *Server) dispatchMount(call RPCCall, cfg ServerConfig, peer, callerHost string) []byte {
	if call.Vers != VersMount3 {
		s.errReplies.Add(1)
		return EncodeProgMismatchReply(call.XID, VersMount3, VersMount3)
	}
	switch call.Proc {
	case MountProcNull:
		return EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, nil)
	case MountProcMnt:
		d := NewXDRDecoder(call.Args)
		dirpath, err := d.ReadString(MntPathLen)
		if err != nil {
			s.errReplies.Add(1)
			return EncodeAcceptedReply(call.XID, AcceptGarbageArgs, OpaqueAuth{Flavor: AuthNone}, nil)
		}
		norm := normalizeExportArg(dirpath)
		if norm != cfg.ExportPath {
			s.errReplies.Add(1)
			e := NewXDREncoder()
			e.WriteUint32(Mnt3ErrNoEnt)
			return EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, e.Bytes())
		}
		fh := s.handles.root()
		var flavors []uint32
		if cfg.AllowAuthSys {
			flavors = append(flavors, AuthSys)
		}
		if cfg.AllowAuthNone {
			flavors = append(flavors, AuthNone)
		}
		s.mu.Lock()
		rec := MountRecord{
			Hostname:  callerHost,
			DirPath:   cfg.ExportPath,
			Peer:      peer,
			MountedAt: time.Now().Format("15:04:05"),
		}
		found := false
		for i := range s.mounts {
			if s.mounts[i].Hostname == callerHost && s.mounts[i].DirPath == cfg.ExportPath {
				s.mounts[i] = rec
				found = true
				break
			}
		}
		if !found {
			s.mounts = append(s.mounts, rec)
		}
		s.mu.Unlock()

		e := NewXDREncoder()
		e.WriteUint32(Mnt3OK)
		e.WriteOpaque(fh)
		e.WriteUint32(uint32(len(flavors)))
		for _, fl := range flavors {
			e.WriteUint32(fl)
		}
		return EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, e.Bytes())

	case MountProcDump:
		s.mu.RLock()
		list := append([]MountRecord(nil), s.mounts...)
		s.mu.RUnlock()
		e := NewXDREncoder()
		for _, m := range list {
			e.WriteBool(true)
			e.WriteString(m.Hostname)
			e.WriteString(m.DirPath)
		}
		e.WriteBool(false)
		return EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, e.Bytes())

	case MountProcUmnt:
		d := NewXDRDecoder(call.Args)
		dirpath, err := d.ReadString(MntPathLen)
		if err != nil {
			s.errReplies.Add(1)
			return EncodeAcceptedReply(call.XID, AcceptGarbageArgs, OpaqueAuth{Flavor: AuthNone}, nil)
		}
		norm := normalizeExportArg(dirpath)
		s.mu.Lock()
		kept := s.mounts[:0]
		for _, m := range s.mounts {
			if (m.Hostname == callerHost || m.Peer == peer) && m.DirPath == norm {
				continue
			}
			kept = append(kept, m)
		}
		s.mounts = kept
		s.mu.Unlock()
		return EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, nil)

	case MountProcUmntAll:
		s.mu.Lock()
		kept := s.mounts[:0]
		for _, m := range s.mounts {
			if m.Hostname == callerHost || m.Peer == peer {
				continue
			}
			kept = append(kept, m)
		}
		s.mounts = kept
		s.mu.Unlock()
		return EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, nil)

	case MountProcExport:
		e := NewXDREncoder()
		e.WriteBool(true)
		e.WriteString(cfg.ExportPath)
		e.WriteBool(true)
		e.WriteString("*")
		e.WriteBool(false) // end groups
		e.WriteBool(false) // end exports
		return EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, e.Bytes())

	default:
		s.errReplies.Add(1)
		return EncodeAcceptedReply(call.XID, AcceptProcUnavail, OpaqueAuth{Flavor: AuthNone}, nil)
	}
}

func (s *Server) statRel(cfg ServerConfig, rel string) (*fattr3, uint32) {
	full, err := safeJoin(cfg.RootDir, rel)
	if err != nil {
		return nil, NFS3ErrAcces
	}
	fi, err := os.Stat(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, NFS3ErrNoEnt
		}
		return nil, NFS3ErrIO
	}
	a := statToFAttr(fi, rel, cfg.ReadOnly)
	return &a, NFS3OK
}

func (s *Server) osErrToNFS(err error) uint32 {
	if err == nil {
		return NFS3OK
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return NFS3ErrNoEnt
	case errors.Is(err, os.ErrExist):
		return NFS3ErrExist
	case errors.Is(err, os.ErrPermission):
		return NFS3ErrAcces
	default:
		return NFS3ErrIO
	}
}

func (s *Server) dispatchNFS(call RPCCall, cfg ServerConfig) []byte {
	if call.Vers != VersNFS3 {
		s.errReplies.Add(1)
		return EncodeProgMismatchReply(call.XID, VersNFS3, VersNFS3)
	}
	okReply := func(res []byte) []byte {
		return EncodeAcceptedReply(call.XID, AcceptSuccess, OpaqueAuth{Flavor: AuthNone}, res)
	}
	garbage := func() []byte {
		s.errReplies.Add(1)
		return EncodeAcceptedReply(call.XID, AcceptGarbageArgs, OpaqueAuth{Flavor: AuthNone}, nil)
	}
	nfsErr := func(stat uint32, tail func(*XDREncoder)) []byte {
		s.errReplies.Add(1)
		e := NewXDREncoder()
		e.WriteUint32(stat)
		if tail != nil {
			tail(e)
		}
		return okReply(e.Bytes())
	}

	d := NewXDRDecoder(call.Args)

	switch call.Proc {
	case NFS3ProcNull:
		return okReply(nil)

	case NFS3ProcGetAttr:
		fh, err := d.ReadOpaque(NFS3FHSize)
		if err != nil {
			return garbage()
		}
		rel, st := s.handles.resolve(fh)
		if st != NFS3OK {
			return nfsErr(st, nil)
		}
		attr, st := s.statRel(cfg, rel)
		if st != NFS3OK {
			return nfsErr(st, nil)
		}
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writeFAttr3(e, *attr)
		return okReply(e.Bytes())

	case NFS3ProcSetAttr:
		fh, err := d.ReadOpaque(NFS3FHSize)
		if err != nil {
			return garbage()
		}
		sa, err := readSAttr3(d)
		if err != nil {
			return garbage()
		}
		guardCheck, err := d.ReadBool()
		if err != nil {
			return garbage()
		}
		var guardCTime nfstime3
		if guardCheck {
			if guardCTime, err = readNFSTime(d); err != nil {
				return garbage()
			}
		}
		rel, st := s.handles.resolve(fh)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeAttr, st := s.statRel(cfg, rel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeWCC := fattrToWCC(beforeAttr)
		if cfg.ReadOnly {
			return nfsErr(NFS3ErrROFS, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
		}
		if guardCheck && (guardCTime.Seconds != beforeAttr.CTime.Seconds || guardCTime.NSeconds != beforeAttr.CTime.NSeconds) {
			return nfsErr(NFS3ErrNotSync, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
		}
		full, jerr := safeJoin(cfg.RootDir, rel)
		if jerr != nil {
			return nfsErr(NFS3ErrAcces, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
		}
		if sa.SetSize {
			if beforeAttr.Type != NF3Reg {
				return nfsErr(NFS3ErrInval, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
			}
			if err := os.Truncate(full, int64(sa.Size)); err != nil {
				return nfsErr(s.osErrToNFS(err), func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
			}
		}
		if sa.SetMode {
			_ = os.Chmod(full, os.FileMode(sa.Mode&0o777))
		}
		if sa.ATimeHow != TimeDontChange || sa.MTimeHow != TimeDontChange {
			now := time.Now()
			at := time.Unix(int64(beforeAttr.ATime.Seconds), int64(beforeAttr.ATime.NSeconds))
			mt := time.Unix(int64(beforeAttr.MTime.Seconds), int64(beforeAttr.MTime.NSeconds))
			if sa.ATimeHow == TimeSetToServerTime {
				at = now
			} else if sa.ATimeHow == TimeSetToClientTime {
				at = time.Unix(int64(sa.ATime.Seconds), int64(sa.ATime.NSeconds))
			}
			if sa.MTimeHow == TimeSetToServerTime {
				mt = now
			} else if sa.MTimeHow == TimeSetToClientTime {
				mt = time.Unix(int64(sa.MTime.Seconds), int64(sa.MTime.NSeconds))
			}
			_ = os.Chtimes(full, at, mt)
		}
		afterAttr, _ := s.statRel(cfg, rel)
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writeWCCData(e, beforeWCC, afterAttr)
		return okReply(e.Bytes())

	case NFS3ProcLookup:
		dirFH, name, err := readDirOpArgs3(d)
		if err != nil {
			return garbage()
		}
		dirRel, st := s.handles.resolve(dirFH)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		dirAttr, st := s.statRel(cfg, dirRel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		if dirAttr.Type != NF3Dir {
			return nfsErr(NFS3ErrNotDir, func(e *XDREncoder) { writePostOpAttr(e, dirAttr) })
		}
		if nst := validateName(name); nst != NFS3OK {
			return nfsErr(nst, func(e *XDREncoder) { writePostOpAttr(e, dirAttr) })
		}
		var targetRel string
		switch name {
		case ".":
			targetRel = dirRel
		case "..":
			if dirRel == "" {
				targetRel = "" // Clamp at export root
			} else {
				targetRel = normalizeRelPath(path.Dir(dirRel))
			}
		default:
			targetRel = normalizeRelPath(path.Join(dirRel, name))
		}
		objAttr, st := s.statRel(cfg, targetRel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, dirAttr) })
		}
		objFH := s.handles.getOrCreate(targetRel)
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		e.WriteOpaque(objFH)
		writePostOpAttr(e, objAttr)
		writePostOpAttr(e, dirAttr)
		return okReply(e.Bytes())

	case NFS3ProcAccess:
		fh, err := d.ReadOpaque(NFS3FHSize)
		if err != nil {
			return garbage()
		}
		want, err := d.ReadUint32()
		if err != nil {
			return garbage()
		}
		rel, st := s.handles.resolve(fh)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		attr, st := s.statRel(cfg, rel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		granted := want
		if cfg.ReadOnly {
			granted &^= (Access3Modify | Access3Extend | Access3Delete)
		}
		if attr.Type == NF3Dir {
			granted &^= Access3Execute
		} else {
			granted &^= Access3Lookup
		}
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writePostOpAttr(e, attr)
		e.WriteUint32(granted)
		return okReply(e.Bytes())

	case NFS3ProcReadLink:
		fh, err := d.ReadOpaque(NFS3FHSize)
		if err != nil {
			return garbage()
		}
		rel, st := s.handles.resolve(fh)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		attr, st := s.statRel(cfg, rel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		// RFC 1813 §3.3.5: non-symlink objects MUST return NFS3ERR_INVAL.
		return nfsErr(NFS3ErrInval, func(e *XDREncoder) { writePostOpAttr(e, attr) })

	case NFS3ProcRead:
		fh, err := d.ReadOpaque(NFS3FHSize)
		if err != nil {
			return garbage()
		}
		offset, err := d.ReadUint64()
		if err != nil {
			return garbage()
		}
		count, err := d.ReadUint32()
		if err != nil {
			return garbage()
		}
		rel, st := s.handles.resolve(fh)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		attr, st := s.statRel(cfg, rel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		if attr.Type != NF3Reg {
			return nfsErr(NFS3ErrInval, func(e *XDREncoder) { writePostOpAttr(e, attr) })
		}
		full, jerr := safeJoin(cfg.RootDir, rel)
		if jerr != nil {
			return nfsErr(NFS3ErrAcces, func(e *XDREncoder) { writePostOpAttr(e, attr) })
		}
		if int(count) > cfg.MaxReadWriteSize {
			count = uint32(cfg.MaxReadWriteSize)
		}
		var data []byte
		eof := offset >= attr.Size
		if !eof && count > 0 {
			f, oerr := os.Open(full)
			if oerr != nil {
				return nfsErr(s.osErrToNFS(oerr), func(e *XDREncoder) { writePostOpAttr(e, attr) })
			}
			buf := make([]byte, count)
			n, rerr := f.ReadAt(buf, int64(offset))
			_ = f.Close()
			if rerr != nil && n == 0 && offset < attr.Size {
				return nfsErr(NFS3ErrIO, func(e *XDREncoder) { writePostOpAttr(e, attr) })
			}
			data = buf[:n]
			eof = offset+uint64(n) >= attr.Size
		}
		afterAttr, _ := s.statRel(cfg, rel)
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writePostOpAttr(e, afterAttr)
		e.WriteUint32(uint32(len(data)))
		e.WriteBool(eof)
		e.WriteOpaque(data)
		return okReply(e.Bytes())

	case NFS3ProcWrite:
		fh, err := d.ReadOpaque(NFS3FHSize)
		if err != nil {
			return garbage()
		}
		offset, err := d.ReadUint64()
		if err != nil {
			return garbage()
		}
		count, err := d.ReadUint32()
		if err != nil {
			return garbage()
		}
		stable, err := d.ReadUint32()
		if err != nil {
			return garbage()
		}
		data, err := d.ReadOpaque(xdrMaxOpaque)
		if err != nil {
			return garbage()
		}
		rel, st := s.handles.resolve(fh)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeAttr, st := s.statRel(cfg, rel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeWCC := fattrToWCC(beforeAttr)
		if cfg.ReadOnly {
			return nfsErr(NFS3ErrROFS, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
		}
		if beforeAttr.Type != NF3Reg {
			return nfsErr(NFS3ErrInval, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
		}
		if stable > FileSyncHow {
			return nfsErr(NFS3ErrInval, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
		}
		toWrite := data
		if uint64(count) < uint64(len(toWrite)) {
			toWrite = toWrite[:count]
		}
		if len(toWrite) > cfg.MaxReadWriteSize {
			toWrite = toWrite[:cfg.MaxReadWriteSize]
		}
		full, jerr := safeJoin(cfg.RootDir, rel)
		if jerr != nil {
			return nfsErr(NFS3ErrAcces, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
		}
		written := 0
		committed := stable
		if len(toWrite) > 0 {
			f, oerr := os.OpenFile(full, os.O_WRONLY, 0)
			if oerr != nil {
				return nfsErr(s.osErrToNFS(oerr), func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
			}
			n, werr := f.WriteAt(toWrite, int64(offset))
			if werr != nil {
				_ = f.Close()
				return nfsErr(NFS3ErrIO, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
			}
			written = n
			if stable == DataSyncHow || stable == FileSyncHow {
				_ = f.Sync()
			}
			_ = f.Close()
		} else if stable == UnstableHow {
			committed = UnstableHow
		}
		afterAttr, _ := s.statRel(cfg, rel)
		s.mu.RLock()
		wv := s.writeVerf
		s.mu.RUnlock()
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writeWCCData(e, beforeWCC, afterAttr)
		e.WriteUint32(uint32(written))
		e.WriteUint32(committed)
		e.WriteFixedOpaque(wv[:])
		return okReply(e.Bytes())

	case NFS3ProcCreate:
		dirFH, name, err := readDirOpArgs3(d)
		if err != nil {
			return garbage()
		}
		mode, err := d.ReadUint32()
		if err != nil {
			return garbage()
		}
		var sa sattr3
		var exclVerf [NFS3CreateVerfSize]byte
		switch mode {
		case CreateUnchecked, CreateGuarded:
			if sa, err = readSAttr3(d); err != nil {
				return garbage()
			}
		case CreateExclusive:
			vb, verr := d.ReadFixedOpaque(NFS3CreateVerfSize)
			if verr != nil {
				return garbage()
			}
			copy(exclVerf[:], vb)
		default:
			return garbage()
		}
		dirRel, st := s.handles.resolve(dirFH)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeDir, st := s.statRel(cfg, dirRel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeWCC := fattrToWCC(beforeDir)
		if cfg.ReadOnly {
			return nfsErr(NFS3ErrROFS, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if beforeDir.Type != NF3Dir {
			return nfsErr(NFS3ErrNotDir, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if nst := validateName(name); nst != NFS3OK {
			return nfsErr(nst, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if name == "." || name == ".." {
			return nfsErr(NFS3ErrExist, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		fileRel := normalizeRelPath(path.Join(dirRel, name))
		full, jerr := safeJoin(cfg.RootDir, fileRel)
		if jerr != nil {
			return nfsErr(NFS3ErrAcces, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		_, statErr := os.Stat(full)
		exists := statErr == nil
		if exists {
			switch mode {
			case CreateGuarded:
				return nfsErr(NFS3ErrExist, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
			case CreateExclusive:
				s.mu.RLock()
				prev, ok := s.exclVerfs[fileRel]
				s.mu.RUnlock()
				if !ok || prev != exclVerf {
					return nfsErr(NFS3ErrExist, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
				}
			case CreateUnchecked:
				if sa.SetSize {
					_ = os.Truncate(full, int64(sa.Size))
				}
			}
		} else {
			f, oerr := os.OpenFile(full, os.O_CREATE|os.O_RDWR, 0o644)
			if oerr != nil {
				return nfsErr(s.osErrToNFS(oerr), func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
			}
			_ = f.Close()
			if mode == CreateExclusive {
				s.mu.Lock()
				s.exclVerfs[fileRel] = exclVerf
				s.mu.Unlock()
			} else if sa.SetMode {
				_ = os.Chmod(full, os.FileMode(sa.Mode&0o777))
			}
		}
		objFH := s.handles.getOrCreate(fileRel)
		objAttr, _ := s.statRel(cfg, fileRel)
		afterDir, _ := s.statRel(cfg, dirRel)
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writePostOpFH3(e, objFH)
		writePostOpAttr(e, objAttr)
		writeWCCData(e, beforeWCC, afterDir)
		return okReply(e.Bytes())

	case NFS3ProcMkdir:
		dirFH, name, err := readDirOpArgs3(d)
		if err != nil {
			return garbage()
		}
		sa, err := readSAttr3(d)
		if err != nil {
			return garbage()
		}
		dirRel, st := s.handles.resolve(dirFH)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeDir, st := s.statRel(cfg, dirRel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeWCC := fattrToWCC(beforeDir)
		if cfg.ReadOnly {
			return nfsErr(NFS3ErrROFS, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if beforeDir.Type != NF3Dir {
			return nfsErr(NFS3ErrNotDir, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if nst := validateName(name); nst != NFS3OK {
			return nfsErr(nst, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if name == "." || name == ".." {
			return nfsErr(NFS3ErrExist, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		subRel := normalizeRelPath(path.Join(dirRel, name))
		full, jerr := safeJoin(cfg.RootDir, subRel)
		if jerr != nil {
			return nfsErr(NFS3ErrAcces, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		perm := os.FileMode(0o755)
		if sa.SetMode {
			perm = os.FileMode(sa.Mode & 0o777)
		}
		if merr := os.Mkdir(full, perm); merr != nil {
			return nfsErr(s.osErrToNFS(merr), func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		subFH := s.handles.getOrCreate(subRel)
		subAttr, _ := s.statRel(cfg, subRel)
		afterDir, _ := s.statRel(cfg, dirRel)
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writePostOpFH3(e, subFH)
		writePostOpAttr(e, subAttr)
		writeWCCData(e, beforeWCC, afterDir)
		return okReply(e.Bytes())

	case NFS3ProcSymlink, NFS3ProcMknod, NFS3ProcLink:
		if cfg.ReadOnly {
			return nfsErr(NFS3ErrROFS, func(e *XDREncoder) {
				if call.Proc == NFS3ProcLink {
					writePostOpAttr(e, nil)
				}
				writeWCCData(e, nil, nil)
			})
		}
		return nfsErr(NFS3ErrNotSupp, func(e *XDREncoder) {
			if call.Proc == NFS3ProcLink {
				writePostOpAttr(e, nil)
			}
			writeWCCData(e, nil, nil)
		})

	case NFS3ProcRemove:
		dirFH, name, err := readDirOpArgs3(d)
		if err != nil {
			return garbage()
		}
		dirRel, st := s.handles.resolve(dirFH)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeDir, st := s.statRel(cfg, dirRel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeWCC := fattrToWCC(beforeDir)
		if cfg.ReadOnly {
			return nfsErr(NFS3ErrROFS, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if beforeDir.Type != NF3Dir {
			return nfsErr(NFS3ErrNotDir, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if nst := validateName(name); nst != NFS3OK {
			return nfsErr(nst, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		fileRel := normalizeRelPath(path.Join(dirRel, name))
		full, jerr := safeJoin(cfg.RootDir, fileRel)
		if jerr != nil {
			return nfsErr(NFS3ErrAcces, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		fi, serr := os.Stat(full)
		if serr != nil {
			return nfsErr(s.osErrToNFS(serr), func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if fi.IsDir() {
			return nfsErr(NFS3ErrIsDir, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if rerr := os.Remove(full); rerr != nil {
			return nfsErr(s.osErrToNFS(rerr), func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		s.handles.remove(fileRel)
		s.mu.Lock()
		delete(s.exclVerfs, fileRel)
		s.mu.Unlock()
		afterDir, _ := s.statRel(cfg, dirRel)
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writeWCCData(e, beforeWCC, afterDir)
		return okReply(e.Bytes())

	case NFS3ProcRmdir:
		dirFH, name, err := readDirOpArgs3(d)
		if err != nil {
			return garbage()
		}
		dirRel, st := s.handles.resolve(dirFH)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeDir, st := s.statRel(cfg, dirRel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeWCC := fattrToWCC(beforeDir)
		if cfg.ReadOnly {
			return nfsErr(NFS3ErrROFS, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if beforeDir.Type != NF3Dir {
			return nfsErr(NFS3ErrNotDir, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if nst := validateName(name); nst != NFS3OK {
			return nfsErr(nst, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if name == "." {
			return nfsErr(NFS3ErrInval, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if name == ".." {
			return nfsErr(NFS3ErrExist, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		subRel := normalizeRelPath(path.Join(dirRel, name))
		full, jerr := safeJoin(cfg.RootDir, subRel)
		if jerr != nil {
			return nfsErr(NFS3ErrAcces, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		fi, serr := os.Stat(full)
		if serr != nil {
			return nfsErr(s.osErrToNFS(serr), func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if !fi.IsDir() {
			return nfsErr(NFS3ErrNotDir, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		children, derr := os.ReadDir(full)
		if derr != nil {
			return nfsErr(s.osErrToNFS(derr), func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if len(children) > 0 {
			return nfsErr(NFS3ErrNotEmpty, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		if rerr := os.Remove(full); rerr != nil {
			return nfsErr(s.osErrToNFS(rerr), func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeDir) })
		}
		s.handles.remove(subRel)
		afterDir, _ := s.statRel(cfg, dirRel)
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writeWCCData(e, beforeWCC, afterDir)
		return okReply(e.Bytes())

	case NFS3ProcRename:
		fromFH, fromName, err := readDirOpArgs3(d)
		if err != nil {
			return garbage()
		}
		toFH, toName, err := readDirOpArgs3(d)
		if err != nil {
			return garbage()
		}
		fromDirRel, st1 := s.handles.resolve(fromFH)
		toDirRel, st2 := s.handles.resolve(toFH)
		if st1 != NFS3OK || st2 != NFS3OK {
			st := st1
			if st == NFS3OK {
				st = st2
			}
			return nfsErr(st, func(e *XDREncoder) {
				writeWCCData(e, nil, nil)
				writeWCCData(e, nil, nil)
			})
		}
		fromDirBefore, _ := s.statRel(cfg, fromDirRel)
		toDirBefore, _ := s.statRel(cfg, toDirRel)
		fwcc := fattrToWCC(fromDirBefore)
		twcc := fattrToWCC(toDirBefore)
		fail := func(code uint32) []byte {
			return nfsErr(code, func(e *XDREncoder) {
				writeWCCData(e, fwcc, fromDirBefore)
				writeWCCData(e, twcc, toDirBefore)
			})
		}
		if cfg.ReadOnly {
			return fail(NFS3ErrROFS)
		}
		if nst := validateName(fromName); nst != NFS3OK {
			return fail(nst)
		}
		if nst := validateName(toName); nst != NFS3OK {
			return fail(nst)
		}
		if fromName == "." || fromName == ".." || toName == "." || toName == ".." {
			return fail(NFS3ErrInval)
		}
		fromRel := normalizeRelPath(path.Join(fromDirRel, fromName))
		toRel := normalizeRelPath(path.Join(toDirRel, toName))
		fromFull, e1 := safeJoin(cfg.RootDir, fromRel)
		toFull, e2 := safeJoin(cfg.RootDir, toRel)
		if e1 != nil || e2 != nil {
			return fail(NFS3ErrAcces)
		}
		if _, serr := os.Stat(fromFull); serr != nil {
			return fail(s.osErrToNFS(serr))
		}
		if rerr := os.Rename(fromFull, toFull); rerr != nil {
			return fail(s.osErrToNFS(rerr))
		}
		s.handles.rename(fromRel, toRel)
		s.mu.Lock()
		if v, ok := s.exclVerfs[fromRel]; ok {
			delete(s.exclVerfs, fromRel)
			s.exclVerfs[toRel] = v
		}
		s.mu.Unlock()
		fromDirAfter, _ := s.statRel(cfg, fromDirRel)
		toDirAfter, _ := s.statRel(cfg, toDirRel)
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writeWCCData(e, fwcc, fromDirAfter)
		writeWCCData(e, twcc, toDirAfter)
		return okReply(e.Bytes())

	case NFS3ProcReadDir, NFS3ProcReadDirPlus:
		isPlus := call.Proc == NFS3ProcReadDirPlus
		dirFH, err := d.ReadOpaque(NFS3FHSize)
		if err != nil {
			return garbage()
		}
		cookie, err := d.ReadUint64()
		if err != nil {
			return garbage()
		}
		cvBytes, err := d.ReadFixedOpaque(NFS3CookieVerfSize)
		if err != nil {
			return garbage()
		}
		var maxBytes uint32
		if isPlus {
			if _, err = d.ReadUint32(); err != nil { // dircount
				return garbage()
			}
			if maxBytes, err = d.ReadUint32(); err != nil { // maxcount
				return garbage()
			}
		} else {
			if maxBytes, err = d.ReadUint32(); err != nil { // count
				return garbage()
			}
		}
		dirRel, st := s.handles.resolve(dirFH)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		dirAttr, st := s.statRel(cfg, dirRel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		if dirAttr.Type != NF3Dir {
			return nfsErr(NFS3ErrNotDir, func(e *XDREncoder) { writePostOpAttr(e, dirAttr) })
		}
		s.mu.RLock()
		cv := s.cookieVerf
		s.mu.RUnlock()
		if cookie != 0 && !bytes.Equal(cvBytes, cv[:]) {
			return nfsErr(NFS3ErrBadCookie, func(e *XDREncoder) { writePostOpAttr(e, dirAttr) })
		}
		fullDir, jerr := safeJoin(cfg.RootDir, dirRel)
		if jerr != nil {
			return nfsErr(NFS3ErrAcces, func(e *XDREncoder) { writePostOpAttr(e, dirAttr) })
		}
		rawEntries, derr := os.ReadDir(fullDir)
		if derr != nil {
			return nfsErr(s.osErrToNFS(derr), func(e *XDREncoder) { writePostOpAttr(e, dirAttr) })
		}
		sort.Slice(rawEntries, func(i, j int) bool { return rawEntries[i].Name() < rawEntries[j].Name() })
		type dent struct {
			name   string
			rel    string
			cookie uint64
		}
		all := make([]dent, 0, len(rawEntries)+2)
		parentRel := ""
		if dirRel != "" {
			parentRel = normalizeRelPath(path.Dir(dirRel))
		}
		all = append(all,
			dent{name: ".", rel: dirRel, cookie: 1},
			dent{name: "..", rel: parentRel, cookie: 2},
		)
		for i, de := range rawEntries {
			all = append(all, dent{
				name:   de.Name(),
				rel:    normalizeRelPath(path.Join(dirRel, de.Name())),
				cookie: uint64(i + 3),
			})
		}

		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writePostOpAttr(e, dirAttr)
		e.WriteFixedOpaque(cv[:])

		budget := int(maxBytes)
		if budget < 256 {
			budget = 256
		}
		emitted := 0
		eof := true
		for _, item := range all {
			if item.cookie <= cookie {
				continue
			}
			sub := NewXDREncoder()
			sub.WriteBool(true)
			sub.WriteUint64(fileIDForPath(item.rel))
			sub.WriteString(item.name)
			sub.WriteUint64(item.cookie)
			if isPlus {
				attr, ast := s.statRel(cfg, item.rel)
				if ast == NFS3OK {
					writePostOpAttr(sub, attr)
					writePostOpFH3(sub, s.handles.getOrCreate(item.rel))
				} else {
					writePostOpAttr(sub, nil)
					writePostOpFH3(sub, nil)
				}
			}
			if emitted > 0 && e.Len()+sub.Len()+16 > budget {
				eof = false
				break
			}
			e.WriteRaw(sub.Bytes())
			emitted++
		}
		e.WriteBool(false) // end entries
		e.WriteBool(eof)
		return okReply(e.Bytes())

	case NFS3ProcFSStat:
		fh, err := d.ReadOpaque(NFS3FHSize)
		if err != nil {
			return garbage()
		}
		rel, st := s.handles.resolve(fh)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		attr, st := s.statRel(cfg, rel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		var usedBytes, fileCount uint64
		_ = filepath.WalkDir(cfg.RootDir, func(_ string, de os.DirEntry, werr error) error {
			if werr != nil {
				return nil
			}
			fileCount++
			if !de.IsDir() {
				if fi, ierr := de.Info(); ierr == nil && fi.Size() > 0 {
					usedBytes += uint64(fi.Size())
				}
			}
			return nil
		})
		const tenGiB uint64 = 10 * 1024 * 1024 * 1024
		totalBytes := usedBytes + tenGiB
		freeBytes := totalBytes - usedBytes
		const totalFiles uint64 = 1_000_000
		freeFiles := uint64(0)
		if totalFiles > fileCount {
			freeFiles = totalFiles - fileCount
		}
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writePostOpAttr(e, attr)
		e.WriteUint64(totalBytes)
		e.WriteUint64(freeBytes)
		e.WriteUint64(freeBytes)
		e.WriteUint64(totalFiles)
		e.WriteUint64(freeFiles)
		e.WriteUint64(freeFiles)
		e.WriteUint32(0) // invarsec
		return okReply(e.Bytes())

	case NFS3ProcFSInfo:
		fh, err := d.ReadOpaque(NFS3FHSize)
		if err != nil {
			return garbage()
		}
		rel, st := s.handles.resolve(fh)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		attr, st := s.statRel(cfg, rel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		rw := uint32(cfg.MaxReadWriteSize)
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writePostOpAttr(e, attr)
		e.WriteUint32(rw)                // rtmax
		e.WriteUint32(rw)                // rtpref
		e.WriteUint32(4096)              // rtmult
		e.WriteUint32(rw)                // wtmax
		e.WriteUint32(rw)                // wtpref
		e.WriteUint32(4096)              // wtmult
		e.WriteUint32(8192)              // dtpref
		e.WriteUint64(1 << 40)           // maxfilesize (1 TiB)
		e.WriteUint32(0)                 // time_delta.seconds
		e.WriteUint32(1_000_000)         // time_delta.nseconds (1ms)
		e.WriteUint32(FSF3Homogeneous | FSF3CanSetTime)
		return okReply(e.Bytes())

	case NFS3ProcPathConf:
		fh, err := d.ReadOpaque(NFS3FHSize)
		if err != nil {
			return garbage()
		}
		rel, st := s.handles.resolve(fh)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		attr, st := s.statRel(cfg, rel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writePostOpAttr(e, nil) })
		}
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writePostOpAttr(e, attr)
		e.WriteUint32(1024)       // linkmax
		e.WriteUint32(MntNameLen) // name_max
		e.WriteBool(true)         // no_trunc
		e.WriteBool(false)        // chown_restricted
		e.WriteBool(false)        // case_insensitive
		e.WriteBool(true)         // case_preserving
		return okReply(e.Bytes())

	case NFS3ProcCommit:
		fh, err := d.ReadOpaque(NFS3FHSize)
		if err != nil {
			return garbage()
		}
		if _, err = d.ReadUint64(); err != nil { // offset
			return garbage()
		}
		if _, err = d.ReadUint32(); err != nil { // count
			return garbage()
		}
		rel, st := s.handles.resolve(fh)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeAttr, st := s.statRel(cfg, rel)
		if st != NFS3OK {
			return nfsErr(st, func(e *XDREncoder) { writeWCCData(e, nil, nil) })
		}
		beforeWCC := fattrToWCC(beforeAttr)
		if cfg.ReadOnly {
			return nfsErr(NFS3ErrROFS, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
		}
		if beforeAttr.Type != NF3Reg {
			return nfsErr(NFS3ErrInval, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
		}
		full, jerr := safeJoin(cfg.RootDir, rel)
		if jerr != nil {
			return nfsErr(NFS3ErrAcces, func(e *XDREncoder) { writeWCCData(e, beforeWCC, beforeAttr) })
		}
		if f, oerr := os.OpenFile(full, os.O_RDWR, 0); oerr == nil {
			_ = f.Sync()
			_ = f.Close()
		}
		afterAttr, _ := s.statRel(cfg, rel)
		s.mu.RLock()
		wv := s.writeVerf
		s.mu.RUnlock()
		e := NewXDREncoder()
		e.WriteUint32(NFS3OK)
		writeWCCData(e, beforeWCC, afterAttr)
		e.WriteFixedOpaque(wv[:])
		return okReply(e.Bytes())

	default:
		s.errReplies.Add(1)
		return EncodeAcceptedReply(call.XID, AcceptProcUnavail, OpaqueAuth{Flavor: AuthNone}, nil)
	}
}

func (s *Server) indexHandles(rootDir string) {
	if strings.TrimSpace(rootDir) == "" {
		return
	}
	_ = filepath.WalkDir(rootDir, func(full string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(rootDir, full)
		if rerr != nil {
			return nil
		}
		s.handles.getOrCreate(filepath.ToSlash(rel))
		return nil
	})
}

func (s *Server) ListFiles() ([]FileItem, error) {
	root := s.GetConfig().RootDir
	if strings.TrimSpace(root) == "" {
		return []FileItem{}, nil
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	var out []FileItem
	_ = filepath.WalkDir(root, func(full string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(root, full)
		if rerr != nil || rel == "." {
			return nil
		}
		relSlash := normalizeRelPath(filepath.ToSlash(rel))
		fi, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		fh := s.handles.getOrCreate(relSlash)
		out = append(out, FileItem{
			Path:       relSlash,
			IsDir:      d.IsDir(),
			Size:       fi.Size(),
			ModifiedAt: fi.ModTime().Format("2006-01-02 15:04:05"),
			FHandleHex: fhToHex(fh),
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (s *Server) ImportFile(localPath, subdir string) (FileItem, error) {
	root := s.GetConfig().RootDir
	if strings.TrimSpace(root) == "" {
		return FileItem{}, errors.New(core.Tr("未配置 NFS 导出目录", "NFS export directory is not configured"))
	}
	data, err := os.ReadFile(localPath)
	if err != nil {
		return FileItem{}, err
	}
	base := filepath.Base(localPath)
	rel := normalizeRelPath(path.Join(normalizeRelPath(subdir), base))
	dst, err := safeJoin(root, rel)
	if err != nil {
		return FileItem{}, err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return FileItem{}, err
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return FileItem{}, err
	}
	fh := s.handles.getOrCreate(rel)
	s.emitData(true)
	return FileItem{
		Path:       rel,
		IsDir:      false,
		Size:       int64(len(data)),
		ModifiedAt: time.Now().Format("2006-01-02 15:04:05"),
		FHandleHex: fhToHex(fh),
	}, nil
}

func (s *Server) DeleteFile(relPath string) error {
	rel := normalizeRelPath(relPath)
	if rel == "" {
		return errors.New(core.Tr("禁止删除导出根目录", "deleting the export root directory is forbidden"))
	}
	full, err := safeJoin(s.GetConfig().RootDir, rel)
	if err != nil {
		return err
	}
	if err := os.Remove(full); err != nil {
		return err
	}
	s.handles.remove(rel)
	s.mu.Lock()
	delete(s.exclVerfs, rel)
	s.mu.Unlock()
	s.emitData(true)
	return nil
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte, isTCP bool) {
	sum, fc, fields, isErr := DescribeRPCPacket(raw, isTCP)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	lim := raw
	if len(lim) > 128 {
		lim = raw[:128]
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(fmt.Sprintf("%x", lim)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logReply(dir core.Direction, peer string, raw []byte, isTCP bool, prog, vers, proc uint32) {
	sum, fc, fields, isErr := DescribeRPCReply(raw, isTCP, prog, vers, proc)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	lim := raw
	if len(lim) > 128 {
		lim = raw[:128]
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(fmt.Sprintf("%x", lim)),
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
	st, conns := s.gov.Snapshot(cfg.usesUDP())
	files, _ := s.ListFiles()
	if files == nil {
		files = []FileItem{}
	}
	s.mu.RLock()
	mounts := append([]MountRecord(nil), s.mounts...)
	s.mu.RUnlock()
	if mounts == nil {
		mounts = []MountRecord{}
	}
	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"files":      files,
		"mounts":     mounts,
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
			"nfsCalls":      s.nfsCalls.Load(),
			"mountCalls":    s.mountCalls.Load(),
			"pmapCalls":     s.pmapCalls.Load(),
			"errReplies":    s.errReplies.Load(),
			"badPackets":    s.badPackets.Load(),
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
	s.host.Emit("nfs:data", s.SnapshotMap())
}
