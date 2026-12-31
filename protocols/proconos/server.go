package proconos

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

// ServerStats merges core.ServerGovStats with ProConOS-specific counters.
type ServerStats struct {
	core.ServerGovStats
	InfoQueries   uint64 `json:"infoQueries"`
	InfoReplies   uint64 `json:"infoReplies"`
	UnknownFrames uint64 `json:"unknownFrames"`
}

// Server simulates the publicly verified ProConOS TCP 20547 info-query responder.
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

	infoQueries   atomic.Uint64
	infoReplies   atomic.Uint64
	unknownFrames atomic.Uint64
}

// NewServer creates a stopped ProConOS server simulator.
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
		s.host.Emit("proconos:data", s.SnapshotMap())
	}
}

func (s *Server) recordHistory(dir, peer, op string, raw []byte, summary string, isErr bool) {
	rec := ProbeRecord{
		Time:    time.Now().Format("15:04:05.000"),
		Dir:     dir,
		Peer:    peer,
		Op:      op,
		RawHex:  core.FormatHexBytes(limitBytes(raw, 96)),
		Summary: summary,
		IsError: isErr,
	}
	s.mu.Lock()
	s.history = append(s.history, rec)
	if len(s.history) > maxServerHistory {
		s.history = s.history[len(s.history)-maxServerHistory:]
	}
	s.mu.Unlock()
}

// GetConfig returns a defensive copy of ServerConfig.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	cfg.Governance = s.gov.GetConfig()
	return cfg
}

// ApplyConfig updates response fields and governance live (host/port/transport locked while running).
func (s *Server) ApplyConfig(cfg ServerConfig) error {
	if err := cfg.validate(); err != nil {
		return err
	}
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
	return nil
}

// ApplyGovernance updates core.ServerGov settings live.
func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	s.gov.SetConfig(g)
	s.mu.Lock()
	s.cfg.Governance = s.gov.GetConfig()
	s.mu.Unlock()
	s.emitSnapshot()
}

// ResetStats clears runtime counters and probe history.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.infoQueries.Store(0)
	s.infoReplies.Store(0)
	s.unknownFrames.Store(0)
	s.mu.Lock()
	s.history = []ProbeRecord{}
	s.mu.Unlock()
	s.emitSnapshot()
}

// DisconnectConn closes an active client TCP connection by governance ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// Start opens the TCP listener and begins accepting ProConOS info queries.
func (s *Server) Start(cfg ServerConfig) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	cfg.normalize()

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("ProConOS 服务端已在运行中", "ProConOS server is already running"))
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("监听 %s 失败: %w", "Failed to listen on %s: %w"), addr, err)
	}
	stopCh := make(chan struct{})
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()
	s.cfg = cfg
	s.running = true
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.conns = make(map[string]net.Conn)
	s.stopCh = stopCh
	s.wg.Add(1)
	go s.acceptLoop(ln, stopCh)
	lAddr := s.listenAddr
	s.mu.Unlock()

	s.logSys("START", lAddr, fmt.Sprintf(core.Tr("ProConOS 服务端已启动，监听 %s (仅公开核实信息查询子集)", "ProConOS server started on %s (verified info-query subset only)"), lAddr), false)
	s.emitSnapshot()
	return nil
}

// Stop closes the listener and all active client sockets promptly (<2s).
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	ln := s.ln
	lAddr := s.listenAddr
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
	s.logSys("STOP", lAddr, fmt.Sprintf(core.Tr("ProConOS 服务端已停止 (%s)", "ProConOS server stopped (%s)"), lAddr), false)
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
			return
		}

		remote := conn.RemoteAddr().String()
		allowed, reason := s.gov.CheckTCPAccept(remote)
		if !allowed {
			s.logSys("REJECT", remote, reason, true)
			_ = conn.Close()
			continue
		}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.connSeq++
		id := fmt.Sprintf("P-%d", s.connSeq)
		s.conns[id] = conn
		s.wg.Add(1)
		s.mu.Unlock()

		c := conn
		s.gov.RegisterConn(id, remote, "TCP/20547", func() { _ = c.Close() })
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

	tmp := make([]byte, 1024)
	var pending []byte
	for {
		if len(pending) > 0 && IsInfoRequestPrefix(pending) {
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		} else {
			_ = conn.SetReadDeadline(time.Time{})
		}

		n, err := conn.Read(tmp)
		if n > 0 {
			pending = append(pending, tmp[:n]...)
			if len(pending) > 4096 {
				pending = pending[len(pending)-1024:]
			}
			for len(pending) > 0 {
				if len(pending) >= InfoRequestLen && IsInfoRequest(pending[:InfoRequestLen]) {
					req := append([]byte(nil), pending[:InfoRequestLen]...)
					pending = pending[InfoRequestLen:]
					if !s.handleInfoQuery(id, conn, remote, req, stopCh) {
						return
					}
					continue
				}
				if IsInfoRequestPrefix(pending) {
					// Wait briefly for the remaining bytes of a fragmented 10-byte query.
					break
				}
				raw := append([]byte(nil), pending...)
				pending = nil
				s.handleUnknown(id, remote, raw)
			}
		}

		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && len(pending) > 0 {
				raw := append([]byte(nil), pending...)
				pending = nil
				s.handleUnknown(id, remote, raw)
				continue
			}
			if !errors.Is(err, io.EOF) {
				s.mu.RLock()
				running := s.running
				s.mu.RUnlock()
				if running {
					// Keep disconnect handling silent beyond the deferred DISCONNECT event.
				}
			}
			return
		}
	}
}

func (s *Server) handleUnknown(id, remote string, raw []byte) {
	s.gov.IncRx(len(raw))
	s.gov.IncError()
	s.gov.TouchConn(id, len(raw), 0, true)
	s.unknownFrames.Add(1)
	note := core.Tr(
		"未核实/不支持的专有帧，不发送伪造应答（仅实现 proconos-info.nse 10 B 查询帧）",
		"Unverified/unsupported proprietary frame; no fabricated reply sent (only proconos-info.nse 10 B query is implemented)",
	)
	summary := fmt.Sprintf(core.Tr("收到未知帧 (%d B)，已忽略", "Received unknown frame (%d B), ignored"), len(raw))
	s.gov.SetLastSummary("UNKNOWN " + strconv.Itoa(len(raw)) + "B")
	s.recordHistory("RX", remote, "UNKNOWN", raw, summary, true)
	s.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      remote,
		FC:        "UNKNOWN",
		Summary:   summary,
		RawHex:    core.FormatHexBytes(limitBytes(raw, 96)),
		Fields:    DescribeUnknownFrameFields(raw, note),
		IsError:   true,
	})
	s.emitSnapshot()
}

func (s *Server) handleInfoQuery(id string, conn net.Conn, remote string, req []byte, stopCh <-chan struct{}) bool {
	s.gov.IncRx(len(req))
	s.gov.TouchConn(id, len(req), 0, false)
	s.infoQueries.Add(1)
	s.gov.SetLastSummary("INFO_QUERY (0xCC)")

	reqSum := core.Tr("收到设备信息查询 (proconos-info.nse)", "Received device info query (proconos-info.nse)")
	s.recordHistory("RX", remote, "INFO_QUERY", req, reqSum, false)
	s.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      remote,
		FC:        "INFO_QUERY",
		Summary:   reqSum,
		RawHex:    core.FormatHexBytes(req),
		Fields:    DescribeInfoRequestFields(req),
	})

	if s.gov.IsOpDisabled("INFO_QUERY") {
		s.gov.IncDropped()
		s.logSys("FAULT", remote, core.Tr("INFO_QUERY 已被禁用，已丢弃", "INFO_QUERY is disabled and dropped"), true)
		s.emitSnapshot()
		return true
	}

	if !s.sleepWithStop(s.gov.ResponseDelay(), stopCh) {
		return false
	}

	truncate := false
	if fo, hit := s.gov.MatchFault("INFO_QUERY", remote); hit {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [丢弃] INFO_QUERY (规则 %s)", "Fault injected [drop] INFO_QUERY (rule %s)"), fo.RuleID), true)
			s.emitSnapshot()
			return true
		case core.FaultDisconnect:
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [断开] INFO_QUERY (规则 %s)", "Fault injected [disconnect] INFO_QUERY (rule %s)"), fo.RuleID), true)
			return false
		case core.FaultDelay:
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [延时 %s] INFO_QUERY (规则 %s)", "Fault injected [delay %s] INFO_QUERY (rule %s)"), fo.Delay, fo.RuleID), true)
			if !s.sleepWithStop(fo.Delay, stopCh) {
				return false
			}
		case core.FaultTruncate:
			truncate = true
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [截断] INFO_QUERY (规则 %s)", "Fault injected [truncate] INFO_QUERY (rule %s)"), fo.RuleID), true)
		default:
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("规则 %s 动作 %s 不适用于 ProConOS 信息子集（无已核实校验和/错误码字段），保持原响应", "Rule %s action %s is not applicable to ProConOS info subset (no verified checksum/error code); keeping response unchanged"), fo.RuleID, fo.Action), true)
		}
	}

	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	hdr, _ := ParseHeaderHex(cfg.HeaderHex)
	reply := EncodeInfoResponse(cfg.DeviceInfo, hdr)
	if truncate {
		reply = core.ApplyFrameFault(core.FaultTruncate, reply)
	}

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(reply)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		s.gov.IncError()
		s.gov.TouchConn(id, 0, 0, true)
		return false
	}

	s.gov.IncTx(len(reply))
	s.gov.TouchConn(id, 0, len(reply), false)
	s.infoReplies.Add(1)
	decoded, perr := DecodeInfoResponse(reply)
	txSum := fmt.Sprintf(core.Tr("应答设备信息 (%d B): %s / %s", "Replied device info (%d B): %s / %s"), len(reply), cfg.DeviceInfo.PLCType, cfg.DeviceInfo.ProjectName)
	if truncate {
		txSum = fmt.Sprintf(core.Tr("已发送截断设备信息响应 (%d B)", "Sent truncated device info response (%d B)"), len(reply))
	}
	s.recordHistory("TX", remote, "INFO_RESP", reply, txSum, truncate)
	s.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      remote,
		FC:        "INFO_RESP",
		Summary:   txSum,
		RawHex:    core.FormatHexBytes(limitBytes(reply, 128)),
		Fields:    DescribeInfoResponseFields(reply, decoded, perr),
		IsError:   truncate,
	})
	s.emitSnapshot()
	return true
}

// SnapshotMap returns a JSON-safe snapshot containing no raw []byte slices.
func (s *Server) SnapshotMap() map[string]any {
	base, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	running := s.running
	lAddr := s.listenAddr
	cfg := s.cfg
	hist := make([]ProbeRecord, len(s.history))
	copy(hist, s.history)
	s.mu.RUnlock()
	cfg.Governance = s.gov.GetConfig()

	return map[string]any{
		"running":    running,
		"listenAddr": lAddr,
		"config":     cfg,
		"stats": ServerStats{
			ServerGovStats: base,
			InfoQueries:    s.infoQueries.Load(),
			InfoReplies:    s.infoReplies.Load(),
			UnknownFrames:  s.unknownFrames.Load(),
		},
		"conns":   conns,
		"history": hist,
	}
}
