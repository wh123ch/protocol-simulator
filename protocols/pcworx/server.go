package pcworx

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ServerStats merges core.ServerGovStats with PCWorx protocol counters.
type ServerStats struct {
	core.ServerGovStats
	Init1Count      uint64 `json:"init1Count"`
	Init2Count      uint64 `json:"init2Count"`
	InfoQueryCount  uint64 `json:"infoQueryCount"`
	UnknownCmdCount uint64 `json:"unknownCmdCount"`
	LastSessionID   uint8  `json:"lastSessionId"`
	LastClientName  string `json:"lastClientName"`
}

// Server simulates the publicly verified PCWorx (TCP 1962) handshake and device info query subset.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu             sync.RWMutex
	cfg            ServerConfig
	running        bool
	ln             net.Listener
	listenAddr     string
	conns          map[string]net.Conn
	connSeq        uint64
	nextSID        byte
	lastSID        byte
	lastClientName string
	stopCh         chan struct{}
	wg             sync.WaitGroup

	init1Count      atomic.Uint64
	init2Count      atomic.Uint64
	infoQueryCount  atomic.Uint64
	unknownCmdCount atomic.Uint64
}

// NewServer constructs a stopped PCWorx server simulator.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:    host,
		gov:     core.NewServerGov(cfg.Governance),
		cfg:     cfg,
		conns:   make(map[string]net.Conn),
		nextSID: 1,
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
		s.host.Emit("pcworx:data", s.SnapshotMap())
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

// ApplyConfig updates server config live (host/port take effect on next Start).
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.emitSnapshot()
}

// UpdateIdentity updates the simulated PLC identity returned by subsequent InfoResponse frames.
func (s *Server) UpdateIdentity(id PLCIdentity) {
	id.normalize()
	s.mu.Lock()
	s.cfg.Identity = id
	s.mu.Unlock()
	s.logSys("CONFIG", s.ListenAddr(), fmt.Sprintf(
		core.Tr("已更新模拟 PLC 身份：%s / %s / FW %s (%s %s)", "Updated simulated PLC identity: %s / %s / FW %s (%s %s)"),
		id.PLCType, id.ModelNumber, id.FirmwareVersion, id.FirmwareDate, id.FirmwareTime,
	), false)
	s.emitSnapshot()
}

// ApplyGovernance updates core.ServerGov settings live.
func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	s.gov.SetConfig(g)
	s.mu.Lock()
	s.cfg.Governance = s.gov.GetConfig()
	s.mu.Unlock()
	s.emitSnapshot()
}

// ResetStats clears runtime counters.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.init1Count.Store(0)
	s.init2Count.Store(0)
	s.infoQueryCount.Store(0)
	s.unknownCmdCount.Store(0)
	s.mu.Lock()
	s.lastSID = 0
	s.lastClientName = ""
	s.mu.Unlock()
	s.emitSnapshot()
}

// DisconnectConn closes a tracked client TCP connection by governance ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// ListenAddr returns the bound TCP address while running.
func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) allocSID() byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	sid := s.nextSID
	if sid == 0 {
		sid = 1
	}
	s.nextSID = sid + 1
	if s.nextSID == 0 {
		s.nextSID = 1
	}
	s.lastSID = sid
	return sid
}

// Start opens the TCP listener (default :1962) and begins serving PCWorx clients.
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("PCWorx 服务端已在运行中", "PCWorx server is already running"))
	}
	s.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf(core.Tr("监听 TCP %s 失败: %w", "Failed to listen on TCP %s: %w"), addr, err)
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
	bound := s.listenAddr
	s.mu.Unlock()

	s.logSys("START", bound, fmt.Sprintf(
		core.Tr("PCWorx 服务端已启动：%s（仅公开核实子集：Init1/Init2/InfoQuery；%s）", "PCWorx server started: %s (verified subset only: Init1/Init2/InfoQuery; %s)"),
		bound, cfg.Identity.PLCType,
	), false)
	s.emitSnapshot()
	return nil
}

// Stop marks the server stopped under lock, closes the listener and all active connections, and waits (<2s).
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	ln := s.ln
	addr := s.listenAddr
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
	s.logSys("STOP", addr, fmt.Sprintf(core.Tr("PCWorx 服务端已停止 (%s)", "PCWorx server stopped (%s)"), addr), false)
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
		s.gov.RegisterConn(id, remote, core.Tr("未握手", "No Handshake"), func() { _ = c.Close() })
		s.logSys("CONNECT", remote, fmt.Sprintf(core.Tr("客户端已连接 (%s)", "Client connected (%s)"), id), false)
		go s.handleConn(id, conn, remote, stopCh)
		s.emitSnapshot()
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

	var assignedSID byte
	tmp := make([]byte, 1024)
	var stream []byte
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			stream = append(stream, tmp[:n]...)
			if len(stream) > 16384 {
				stream = stream[len(stream)-4096:]
			}
			for {
				frame, consumed := ExtractFrame(stream, MarkerRequest)
				if consumed == 0 {
					break
				}
				if consumed == 1 && frame == nil {
					stream = append([]byte(nil), stream[1:]...)
					continue
				}
				stream = append([]byte(nil), stream[consumed:]...)
				if !s.processFrame(id, conn, remote, frame, &assignedSID, stopCh) {
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) processFrame(id string, conn net.Conn, remote string, f *Frame, assignedSID *byte, stopCh <-chan struct{}) bool {
	op := ShortOp(f.Marker, f.SubCmd)
	s.gov.IncRx(len(f.Raw))
	s.gov.TouchConn(id, len(f.Raw), 0, false)
	s.gov.SetLastSummary(fmt.Sprintf("%s (0x%02X, %d B)", op, f.SubCmd, len(f.Raw)))

	s.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      remote,
		FC:        op,
		Summary:   fmt.Sprintf(core.Tr("收到 %s (%d B)", "Received %s (%d B)"), SubCmdName(f.Marker, f.SubCmd), len(f.Raw)),
		RawHex:    core.FormatHexBytes(f.Raw),
		Fields:    DescribeFrameFields(f.Raw, false),
	})

	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("操作 %s 已被禁用，已丢弃", "Operation %s is disabled and dropped"), op), true)
		s.emitSnapshot()
		return true
	}

	if !s.sleepWithStop(s.gov.ResponseDelay(), stopCh) {
		return false
	}

	var faultAction string
	if fo, hit := s.gov.MatchFault(op, remote); hit {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [丢弃] %s (规则 %s)", "Fault injected [drop] %s (rule %s)"), op, fo.RuleID), true)
			s.emitSnapshot()
			return true
		case core.FaultDisconnect:
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [断开] %s (规则 %s)", "Fault injected [disconnect] %s (rule %s)"), op, fo.RuleID), true)
			return false
		case core.FaultDelay:
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [延时 %s] %s (规则 %s)", "Fault injected [delay %s] %s (rule %s)"), fo.Delay, op, fo.RuleID), true)
			if !s.sleepWithStop(fo.Delay, stopCh) {
				return false
			}
		case core.FaultTruncate:
			faultAction = core.FaultTruncate
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [截断] %s (规则 %s)", "Fault injected [truncate] %s (rule %s)"), op, fo.RuleID), true)
		case core.FaultCorruptChecksum, core.FaultErrorCode:
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("PCWorx 公开子集无已核实校验和或协议错误码，已忽略规则 %s (%s)", "PCWorx public subset has no verified checksum or error code; skipped rule %s (%s)"), fo.RuleID, fo.Action), true)
		}
	}

	var reply []byte
	var respSummary string
	switch f.SubCmd {
	case SubCmdInit1:
		sid := s.allocSID()
		*assignedSID = sid
		clientName := ParseInit1ClientName(f.Raw)
		if clientName == "" {
			clientName = DefaultClientName
		}
		s.mu.Lock()
		s.lastClientName = clientName
		s.mu.Unlock()
		s.init1Count.Add(1)
		s.gov.SetConnIdentity(id, fmt.Sprintf("SID=0x%02X (%s)", sid, clientName))
		s.gov.SetConnExtra(id, "Init1")
		reply = EncodeInit1Response(f.Seq, sid)
		respSummary = fmt.Sprintf(core.Tr("应答 Init1Resp，分配 SessionID=0x%02X (%d)", "Sent Init1Resp, assigned SessionID=0x%02X (%d)"), sid, sid)

	case SubCmdInit2:
		reqSID := byte(0)
		if len(f.Raw) > OffsetReqSID {
			reqSID = f.Raw[OffsetReqSID]
		}
		s.init2Count.Add(1)
		if *assignedSID != 0 && reqSID != *assignedSID {
			s.logSys("WARN", remote, fmt.Sprintf(core.Tr("Init2 SessionID 不一致（请求 0x%02X，会话 0x%02X），兼容应答", "Init2 SessionID mismatch (req 0x%02X, session 0x%02X); replying tolerantly"), reqSID, *assignedSID), true)
		}
		if reqSID == 0 && *assignedSID != 0 {
			reqSID = *assignedSID
		}
		s.gov.SetConnExtra(id, "Init2")
		reply = EncodeInit2Response(f.Seq, reqSID)
		respSummary = fmt.Sprintf(core.Tr("应答 Init2Resp (SID=0x%02X)", "Sent Init2Resp (SID=0x%02X)"), reqSID)

	case SubCmdInfoRequest:
		reqSID := byte(0)
		if len(f.Raw) > OffsetReqSID {
			reqSID = f.Raw[OffsetReqSID]
		}
		s.infoQueryCount.Add(1)
		if *assignedSID != 0 && reqSID != *assignedSID {
			s.logSys("WARN", remote, fmt.Sprintf(core.Tr("InfoRequest SessionID 不一致（请求 0x%02X，会话 0x%02X），兼容应答", "InfoRequest SessionID mismatch (req 0x%02X, session 0x%02X); replying tolerantly"), reqSID, *assignedSID), true)
		}
		if reqSID == 0 && *assignedSID != 0 {
			reqSID = *assignedSID
		}
		s.mu.RLock()
		ident := s.cfg.Identity
		s.mu.RUnlock()
		s.gov.SetConnExtra(id, "InfoQuery")
		reply = EncodeInfoResponse(f.Seq, reqSID, ident)
		respSummary = fmt.Sprintf(core.Tr("应答 InfoResponse：%s / %s / FW %s", "Sent InfoResponse: %s / %s / FW %s"), ident.PLCType, ident.ModelNumber, ident.FirmwareVersion)

	default:
		s.unknownCmdCount.Add(1)
		s.gov.IncError()
		s.gov.TouchConn(id, 0, 0, true)
		s.logSys("UNSUPPORTED", remote, fmt.Sprintf(
			core.Tr("收到未公开/不支持的子命令 0x%02X（不伪造专有业务应答）", "Received undocumented/unsupported sub-command 0x%02X (no fabricated response)"),
			f.SubCmd,
		), true)
		s.emitSnapshot()
		return true
	}

	if faultAction == core.FaultTruncate {
		reply = core.ApplyFrameFault(core.FaultTruncate, reply)
	}
	if _, err := conn.Write(reply); err != nil {
		s.gov.IncError()
		s.gov.TouchConn(id, 0, 0, true)
		return false
	}
	s.gov.IncTx(len(reply))
	s.gov.TouchConn(id, 0, len(reply), false)
	respOp := ShortOp(MarkerResponse, f.SubCmd)
	s.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      remote,
		FC:        respOp,
		Summary:   respSummary,
		RawHex:    core.FormatHexBytes(reply),
		Fields:    DescribeFrameFields(reply, true),
	})
	s.emitSnapshot()
	return true
}

// SnapshotMap returns a JSON-safe snapshot of runtime stats, connections, and config (no raw []byte).
func (s *Server) SnapshotMap() map[string]any {
	govStats, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	cfg := s.cfg
	running := s.running
	addr := s.listenAddr
	lastSID := s.lastSID
	lastClient := s.lastClientName
	s.mu.RUnlock()
	cfg.Governance = s.gov.GetConfig()

	return map[string]any{
		"running":    running,
		"listenAddr": addr,
		"config":     cfg,
		"conns":      conns,
		"stats": ServerStats{
			ServerGovStats:  govStats,
			Init1Count:      s.init1Count.Load(),
			Init2Count:      s.init2Count.Load(),
			InfoQueryCount:  s.infoQueryCount.Load(),
			UnknownCmdCount: s.unknownCmdCount.Load(),
			LastSessionID:   lastSID,
			LastClientName:  lastClient,
		},
	}
}
