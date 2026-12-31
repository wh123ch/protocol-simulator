package crimsonv3

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const maxServerHistory = 100

// Server simulates the publicly verified Red Lion Crimson V3 fingerprint subset over TCP.
// Unknown/undocumented commands are logged and ignored without fabricating proprietary replies.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string
	conns      map[string]net.Conn
	connSeq    uint64
	stopCh     chan struct{}
	wg         sync.WaitGroup
	history    []ProbeRecord

	mfrQueries     atomic.Uint64
	modelQueries   atomic.Uint64
	unknownQueries atomic.Uint64
}

// NewServer creates a stopped Crimson V3 server simulator.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:    host,
		gov:     core.NewServerGov(cfg.Governance),
		cfg:     cfg,
		conns:   make(map[string]net.Conn),
		history: []ProbeRecord{},
	}
}

func (s *Server) logFrame(entry core.FrameLog) {
	if s.host != nil {
		s.host.Log(entry)
	}
}

func (s *Server) logSys(fc, peer, summary string, isErr bool) {
	s.logFrame(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("crimson-v3:data", s.SnapshotMap())
	}
}

// GetConfig returns a defensive copy of ServerConfig.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	cfg.Governance = s.gov.GetConfig()
	return cfg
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
	s.emitSnapshot()
}

// ApplyIdentity updates the simulated Manufacturer and Model strings live.
func (s *Server) ApplyIdentity(manufacturer, model string) {
	s.mu.Lock()
	cfg := s.cfg
	if manufacturer != "" {
		cfg.Manufacturer = manufacturer
	}
	if model != "" {
		cfg.Model = model
	}
	cfg.normalize()
	s.cfg.Manufacturer = cfg.Manufacturer
	s.cfg.Model = cfg.Model
	s.mu.Unlock()
	s.logSys("CONFIG", s.ListenAddr(), fmt.Sprintf(core.Tr("已更新模拟设备标识: Manufacturer=%q, Model=%q", "Updated simulated HMI identity: Manufacturer=%q, Model=%q"), cfg.Manufacturer, cfg.Model), false)
	s.emitSnapshot()
}

// ApplyGovernance updates core.ServerGov settings live (waveform SimRules disabled).
func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	g = core.NormalizeGovernanceConfig(g)
	g.SimRules = []core.SimRule{}
	s.gov.SetConfig(g)
	s.mu.Lock()
	s.cfg.Governance = s.gov.GetConfig()
	s.mu.Unlock()
	s.emitSnapshot()
}

// ResetStats clears runtime counters and query history.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.mfrQueries.Store(0)
	s.modelQueries.Store(0)
	s.unknownQueries.Store(0)
	s.mu.Lock()
	s.history = []ProbeRecord{}
	s.mu.Unlock()
	s.emitSnapshot()
}

// DisconnectConn closes an active client connection by ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// DisconnectAll closes all currently active TCP connections.
func (s *Server) DisconnectAll() {
	s.mu.RLock()
	conns := make([]net.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.RUnlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// ListenAddr returns the active TCP listener address when running.
func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

// Start opens the TCP listener and begins accepting fingerprint probes.
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("Crimson V3 服务端已在运行中", "Crimson V3 server is already running"))
	}
	s.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf(core.Tr("监听 %s 失败: %w", "Failed to listen on %s: %w"), addr, err)
	}

	stopCh := make(chan struct{})
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()

	s.mu.Lock()
	s.cfg = cfg
	s.running = true
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.conns = make(map[string]net.Conn)
	s.stopCh = stopCh
	s.wg.Add(1)
	go s.acceptLoop(ln, stopCh)
	laddr := s.listenAddr
	s.mu.Unlock()

	s.logSys("START", laddr, fmt.Sprintf(core.Tr("Crimson V3 指纹子集服务端已启动: %s (Manufacturer=%q, Model=%q)", "Crimson V3 fingerprint subset server started: %s (Manufacturer=%q, Model=%q)"), laddr, cfg.Manufacturer, cfg.Model), false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active connections promptly (<2s).
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	ln := s.ln
	laddr := s.listenAddr
	s.stopCh = nil
	s.ln = nil
	s.listenAddr = ""
	conns := make([]net.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = make(map[string]net.Conn)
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
	s.logSys("STOP", laddr, fmt.Sprintf(core.Tr("Crimson V3 服务端已停止 (%s)", "Crimson V3 server stopped (%s)"), laddr), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			stillRunning := s.running
			s.mu.Unlock()
			if !stillRunning {
				return
			}
			select {
			case <-stopCh:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			s.logSys("ERROR", ln.Addr().String(), fmt.Sprintf(core.Tr("Accept 异常: %v", "Accept error: %v"), err), true)
			return
		}

		remote := conn.RemoteAddr().String()
		allowed, reason := s.gov.CheckTCPAccept(remote)
		if !allowed {
			s.logSys("REJECT", remote, reason, true)
			_ = conn.Close()
			s.emitSnapshot()
			continue
		}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.connSeq++
		id := fmt.Sprintf("CR3-%d", s.connSeq)
		s.conns[id] = conn
		s.wg.Add(1)
		s.mu.Unlock()

		c := conn
		s.gov.RegisterConn(id, remote, "TCP", func() { _ = c.Close() })
		s.logSys("CONNECT", remote, fmt.Sprintf(core.Tr("客户端已连接 (%s)", "Client connected (%s)"), id), false)
		s.emitSnapshot()
		go s.handleConn(id, conn, remote, stopCh)
	}
}

func (s *Server) sleepWithStop(d time.Duration, stopCh <-chan struct{}) bool {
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

func (s *Server) recordHistory(rec ProbeRecord) {
	s.mu.Lock()
	s.history = append(s.history, rec)
	if len(s.history) > maxServerHistory {
		s.history = s.history[len(s.history)-maxServerHistory:]
	}
	s.mu.Unlock()
}

func (s *Server) handleConn(id string, conn net.Conn, remote string, stopCh <-chan struct{}) {
	defer s.wg.Done()
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, id)
		s.mu.Unlock()
		s.gov.UnregisterConn(id)
		s.logSys("DISCONNECT", remote, fmt.Sprintf(core.Tr("客户端已断开 (%s)", "Client disconnected (%s)"), id), false)
		s.emitSnapshot()
	}()

	for {
		s.mu.RLock()
		maxBytes := s.cfg.MaxFrameBytes
		s.mu.RUnlock()

		raw, err := ReadFrame(conn, maxBytes)
		if err != nil {
			s.mu.Lock()
			stillRunning := s.running
			s.mu.Unlock()
			if !stillRunning || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-stopCh:
				return
			default:
			}
			s.gov.IncError()
			s.gov.TouchConn(id, 0, 0, true)
			s.logSys("ERROR", remote, fmt.Sprintf(core.Tr("读取探测帧失败: %v", "Failed to read probe frame: %v"), err), true)
			return
		}

		if !s.processProbe(id, conn, remote, raw, maxBytes, stopCh) {
			return
		}
	}
}

func (s *Server) processProbe(id string, conn net.Conn, remote string, raw []byte, maxBytes int, stopCh <-chan struct{}) bool {
	start := time.Now()
	req := DecodeProbeRequest(raw)
	s.gov.IncRx(len(raw))
	s.gov.TouchConn(id, len(raw), 0, req.Kind == ProbeKindUnknown)
	s.gov.SetConnIdentity(id, req.Op)
	s.gov.SetLastSummary(fmt.Sprintf("%s (%d B)", req.Op, len(raw)))

	isUnknown := req.Kind == ProbeKindUnknown
	s.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      remote,
		FC:        req.Op,
		Summary:   fmt.Sprintf(core.Tr("收到 %s (%d B)", "Received %s (%d B)"), OpDisplayName(req.Op), len(raw)),
		RawHex:    core.FormatHexBytes(limitBytes(raw, 64)),
		Fields:    DescribeProbeRequestFields(req),
		IsError:   isUnknown,
	})

	if isUnknown {
		s.unknownQueries.Add(1)
		s.gov.IncError()
		msg := core.Tr("未公开/未知命令，已按诚信边界静默忽略（不伪造专有应答）", "Undocumented/unknown command ignored honestly (no fabricated proprietary reply)")
		s.logSys("UNSUPPORTED", remote, msg, true)
		s.recordHistory(ProbeRecord{
			Time:       start.Format("15:04:05.000"),
			Mode:       "tcp",
			Kind:       req.Kind,
			Peer:       remote,
			RequestHex: core.FormatHexBytes(limitBytes(raw, 64)),
			HeaderHex:  core.FormatHexBytes(req.Header4),
			OK:         false,
			Error:      msg,
			LatencyMs:  time.Since(start).Milliseconds(),
		})
		s.emitSnapshot()
		return true
	}

	if req.Kind == ProbeKindManufacturer {
		s.mfrQueries.Add(1)
	} else if req.Kind == ProbeKindModel {
		s.modelQueries.Add(1)
	}

	if s.gov.IsOpDisabled(req.Op) {
		s.gov.IncDropped()
		s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("操作 %s 已被禁用，已丢弃", "Operation %s is disabled and dropped"), req.Op), true)
		s.emitSnapshot()
		return true
	}

	if !s.sleepWithStop(s.gov.ResponseDelay(), stopCh) {
		return false
	}

	truncate := false
	if fo, hit := s.gov.MatchFault(req.Op, remote); hit {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [丢弃] %s (规则 %s)", "Fault injected [drop] %s (rule %s)"), req.Op, fo.RuleID), true)
			s.recordHistory(ProbeRecord{
				Time:       start.Format("15:04:05.000"),
				Mode:       "tcp",
				Kind:       req.Kind,
				Peer:       remote,
				RequestHex: core.FormatHexBytes(raw),
				HeaderHex:  core.FormatHexBytes(req.Header4),
				OK:         false,
				Error:      core.Tr("已命中丢包规则", "Dropped by fault rule"),
				LatencyMs:  time.Since(start).Milliseconds(),
			})
			s.emitSnapshot()
			return true
		case core.FaultDisconnect:
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [断开] %s (规则 %s)", "Fault injected [disconnect] %s (rule %s)"), req.Op, fo.RuleID), true)
			return false
		case core.FaultDelay:
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [延时 %s] %s (规则 %s)", "Fault injected [delay %s] %s (rule %s)"), fo.Delay, req.Op, fo.RuleID), true)
			if !s.sleepWithStop(fo.Delay, stopCh) {
				return false
			}
		case core.FaultTruncate:
			truncate = true
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [截断] %s (规则 %s)", "Fault injected [truncate] %s (rule %s)"), req.Op, fo.RuleID), true)
		case core.FaultCorruptChecksum, core.FaultErrorCode:
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("提示: cr3-fingerprint.nse 未定义校验和/错误码，未伪造动作 %s (规则 %s)", "Note: cr3-fingerprint.nse defines no checksum/error code; skipped action %s (rule %s)"), fo.Action, fo.RuleID), true)
		}
	}

	s.mu.RLock()
	val := s.cfg.Manufacturer
	if req.Kind == ProbeKindModel {
		val = s.cfg.Model
	}
	s.mu.RUnlock()

	reply, err := EncodeFingerprintResponse(req.Body, val, maxBytes)
	if err != nil {
		s.gov.IncError()
		s.gov.TouchConn(id, 0, 0, true)
		s.logSys("ERROR", remote, fmt.Sprintf(core.Tr("构造应答失败: %v", "Failed to encode response: %v"), err), true)
		s.emitSnapshot()
		return true
	}

	note := ""
	isErr := false
	sendBytes := reply
	if truncate {
		sendBytes = core.ApplyFrameFault(core.FaultTruncate, reply)
		note = fmt.Sprintf(core.Tr("已注入截断 (%d/%d B) 并关闭连接", "Truncated (%d/%d B) and closing connection"), len(sendBytes), len(reply))
		isErr = true
	}

	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, werr := conn.Write(sendBytes)
	_ = conn.SetWriteDeadline(time.Time{})
	if werr != nil {
		s.gov.IncError()
		s.gov.TouchConn(id, 0, 0, true)
		return false
	}

	s.gov.IncTx(len(sendBytes))
	s.gov.TouchConn(id, 0, len(sendBytes), isErr)
	rf := DecodeProbeResponse(sendBytes, req.Kind)
	s.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      remote,
		FC:        req.Op,
		Summary:   fmt.Sprintf(core.Tr("应答 %s: %q (%d B)", "Reply %s: %q (%d B)"), KindDisplayName(req.Kind), SanitizeDisplayString(val), len(sendBytes)),
		RawHex:    core.FormatHexBytes(limitBytes(sendBytes, 64)),
		Fields:    DescribeProbeResponseFields(rf, note),
		IsError:   isErr,
	})
	s.recordHistory(ProbeRecord{
		Time:        start.Format("15:04:05.000"),
		Mode:        "tcp",
		Kind:        req.Kind,
		Peer:        remote,
		RequestHex:  core.FormatHexBytes(raw),
		ResponseHex: core.FormatHexBytes(limitBytes(sendBytes, 64)),
		HeaderHex:   core.FormatHexBytes(rf.Header4),
		Value:       val,
		OK:          !truncate,
		Error:       note,
		LatencyMs:   time.Since(start).Milliseconds(),
	})
	s.emitSnapshot()
	if truncate {
		return false
	}
	return true
}

// SnapshotMap builds the JSON-safe UI snapshot (contains no raw []byte fields).
func (s *Server) SnapshotMap() map[string]any {
	gStats, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	running := s.running
	laddr := s.listenAddr
	hist := make([]ProbeRecord, len(s.history))
	copy(hist, s.history)
	s.mu.RUnlock()

	stats := ServerStats{
		ServerGovStats: gStats,
		MfrQueries:     s.mfrQueries.Load(),
		ModelQueries:   s.modelQueries.Load(),
		UnknownQueries: s.unknownQueries.Load(),
	}
	return map[string]any{
		"running":    running,
		"listenAddr": laddr,
		"config":     cfg,
		"stats":      stats,
		"conns":      conns,
		"history":    hist,
	}
}
