package moxanport

import (
	"encoding/binary"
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

const maxRecentData = 100

// ServerStats holds protocol-specific counters merged with core.ServerGovStats.
type ServerStats struct {
	core.ServerGovStats
	CmdConns   int    `json:"cmdConns"`
	DataConns  int    `json:"dataConns"`
	AsppCmds   uint64 `json:"asppCmds"`
	PollingTx  uint64 `json:"pollingTx"`
	AliveRx    uint64 `json:"aliveRx"`
	NotifyTx   uint64 `json:"notifyTx"`
	DataRxMsg  uint64 `json:"dataRxMsg"`
	DataTxMsg  uint64 `json:"dataTxMsg"`
	BridgeOpen bool   `json:"bridgeOpen"`
}

// Server simulates a Moxa NPort RealCOM serial device server (Data TCP + ASPP Command TCP).
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu             sync.RWMutex
	cfg            ServerConfig
	running        bool
	dataLn         net.Listener
	cmdLn          net.Listener
	dataListenAddr string
	cmdListenAddr  string
	dataConns      map[string]net.Conn
	cmdConns       map[string]net.Conn
	connSeq        uint64
	pollSeq        uint32
	stopCh         chan struct{}
	wg             sync.WaitGroup

	// Virtual serial state
	line          LineParams
	modem         ModemLines
	notifyEnabled bool
	breakActive   bool
	xoffPaused    bool
	iqueueBytes   uint16
	oqueueBytes   uint16
	lastAliveAt   string
	recentData    []DataMessageRecord

	// Optional real serial bridge
	serialPort io.ReadWriteCloser
	serialErr  string

	asppCmds  atomic.Uint64
	pollingTx atomic.Uint64
	aliveRx   atomic.Uint64
	notifyTx  atomic.Uint64
	dataRxMsg atomic.Uint64
	dataTxMsg atomic.Uint64
}

// NewServer constructs a stopped Moxa NPort server simulator.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:          host,
		gov:           core.NewServerGov(cfg.Governance),
		cfg:           cfg,
		line:          cfg.InitLine,
		modem:         cfg.InitModem,
		notifyEnabled: cfg.NotifyEnabled,
		dataConns:     make(map[string]net.Conn),
		cmdConns:      make(map[string]net.Conn),
		recentData:    []DataMessageRecord{},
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
		s.host.Emit("moxa-nport:data", s.SnapshotMap())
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

// ApplyConfig updates server config live (ports and bridgeSerial apply on next Start).
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	wasRunning := s.running
	s.cfg = cfg
	s.notifyEnabled = cfg.NotifyEnabled
	if !wasRunning {
		s.line = cfg.InitLine
		s.modem = cfg.InitModem
	}
	s.mu.Unlock()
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

// ResetStats clears runtime counters and recent data history.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.asppCmds.Store(0)
	s.pollingTx.Store(0)
	s.aliveRx.Store(0)
	s.notifyTx.Store(0)
	s.dataRxMsg.Store(0)
	s.dataTxMsg.Store(0)
	s.mu.Lock()
	s.recentData = []DataMessageRecord{}
	s.mu.Unlock()
	s.emitSnapshot()
}

// DisconnectConn closes an active Data or Command connection by governance ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// ListenAddr returns combined Data/Command listener addresses when running.
func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.dataListenAddr == "" {
		return ""
	}
	return fmt.Sprintf("%s (cmd:%s)", s.dataListenAddr, s.cmdListenAddr)
}

// Start opens Data and Command TCP listeners (and optional local serial bridge).
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	cmdPort, err := EffectiveCmdPort(cfg.Port, cfg.CmdPort)
	if err != nil {
		return err
	}

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("Moxa NPort 服务端已在运行中", "Moxa NPort server is already running"))
	}
	s.mu.Unlock()

	dataAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	cmdAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cmdPort))

	dataLn, err := net.Listen("tcp", dataAddr)
	if err != nil {
		return fmt.Errorf(core.Tr("监听 Data 端口 %s 失败: %w", "Failed to listen on Data port %s: %w"), dataAddr, err)
	}
	cmdLn, err := net.Listen("tcp", cmdAddr)
	if err != nil {
		_ = dataLn.Close()
		return fmt.Errorf(core.Tr("监听 Command 端口 %s 失败: %w", "Failed to listen on Command port %s: %w"), cmdAddr, err)
	}

	var sport io.ReadWriteCloser
	var serialErr string
	if cfg.BridgeSerial {
		sp, serr := core.OpenSerial(cfg.Serial)
		if serr != nil {
			_ = cmdLn.Close()
			_ = dataLn.Close()
			return serr
		}
		sport = sp
	}

	stopCh := make(chan struct{})
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()

	s.mu.Lock()
	s.cfg = cfg
	s.running = true
	s.dataLn = dataLn
	s.cmdLn = cmdLn
	s.dataListenAddr = dataLn.Addr().String()
	s.cmdListenAddr = cmdLn.Addr().String()
	s.dataConns = make(map[string]net.Conn)
	s.cmdConns = make(map[string]net.Conn)
	s.stopCh = stopCh
	s.line = cfg.InitLine
	s.modem = cfg.InitModem
	s.notifyEnabled = cfg.NotifyEnabled
	s.breakActive = false
	s.xoffPaused = false
	s.iqueueBytes = 0
	s.oqueueBytes = 0
	s.lastAliveAt = ""
	s.serialPort = sport
	s.serialErr = serialErr
	s.wg.Add(3)
	go s.acceptLoop(dataLn, true, stopCh)
	go s.acceptLoop(cmdLn, false, stopCh)
	go s.pollingLoop(stopCh)
	if sport != nil {
		s.wg.Add(1)
		go s.serialReadLoop(sport, stopCh)
	}
	dAddr := s.dataListenAddr
	cAddr := s.cmdListenAddr
	s.mu.Unlock()

	s.logSys("START", dAddr, fmt.Sprintf(core.Tr("Moxa NPort 服务端已启动：Data=%s, Cmd=%s, 模式=%s", "Moxa NPort server started: Data=%s, Cmd=%s, mode=%s"), dAddr, cAddr, cfg.DataMode), false)
	s.emitSnapshot()
	return nil
}

// Stop closes both listeners, all active Data/Command connections, and any serial bridge promptly (<2s).
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	dataLn := s.dataLn
	cmdLn := s.cmdLn
	sport := s.serialPort
	dAddr := s.dataListenAddr
	cAddr := s.cmdListenAddr
	s.stopCh = nil
	s.dataLn = nil
	s.cmdLn = nil
	s.serialPort = nil
	s.dataListenAddr = ""
	s.cmdListenAddr = ""

	conns := make([]net.Conn, 0, len(s.dataConns)+len(s.cmdConns))
	for _, c := range s.dataConns {
		conns = append(conns, c)
	}
	for _, c := range s.cmdConns {
		conns = append(conns, c)
	}
	s.dataConns = make(map[string]net.Conn)
	s.cmdConns = make(map[string]net.Conn)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if dataLn != nil {
		_ = dataLn.Close()
	}
	if cmdLn != nil {
		_ = cmdLn.Close()
	}
	if sport != nil {
		_ = sport.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", dAddr, fmt.Sprintf(core.Tr("Moxa NPort 服务端已停止 (Data=%s, Cmd=%s)", "Moxa NPort server stopped (Data=%s, Cmd=%s)"), dAddr, cAddr), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, isData bool, stopCh <-chan struct{}) {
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
		prefix := "C"
		ident := "CMD (ASPP)"
		if isData {
			prefix = "D"
			ident = "DATA"
		}
		id := fmt.Sprintf("%s-%d", prefix, s.connSeq)
		if isData {
			s.dataConns[id] = conn
		} else {
			s.cmdConns[id] = conn
		}
		s.wg.Add(1)
		s.mu.Unlock()

		c := conn
		s.gov.RegisterConn(id, remote, ident, func() { _ = c.Close() })
		if isData {
			s.logSys("CONNECT", remote, fmt.Sprintf(core.Tr("Data 通道已连接 (%s)", "Data channel connected (%s)"), id), false)
			go s.handleDataConn(id, conn, remote, stopCh)
		} else {
			s.logSys("CONNECT", remote, fmt.Sprintf(core.Tr("Command 通道已连接 (%s)", "Command channel connected (%s)"), id), false)
			go s.handleCmdConn(id, conn, remote, stopCh)
		}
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

func (s *Server) recordData(dir, peer string, data []byte) {
	rec := DataMessageRecord{
		Time:   time.Now().Format("15:04:05.000"),
		Dir:    dir,
		Peer:   peer,
		Length: len(data),
		RawHex: core.FormatHexBytes(limitBytes(data, 64)),
		Text:   SanitizeText(limitBytes(data, 128)),
	}
	s.mu.Lock()
	s.recentData = append(s.recentData, rec)
	if len(s.recentData) > maxRecentData {
		s.recentData = s.recentData[len(s.recentData)-maxRecentData:]
	}
	s.mu.Unlock()
}

func (s *Server) handleDataConn(id string, conn net.Conn, remote string, stopCh <-chan struct{}) {
	defer s.wg.Done()
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.dataConns, id)
		s.mu.Unlock()
		s.gov.UnregisterConn(id)
		s.logSys("DISCONNECT", remote, fmt.Sprintf(core.Tr("Data 通道已断开 (%s)", "Data channel disconnected (%s)"), id), false)
		s.emitSnapshot()
	}()

	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			s.gov.IncRx(n)
			s.gov.TouchConn(id, n, 0, false)
			s.dataRxMsg.Add(1)
			s.gov.SetLastSummary(fmt.Sprintf("DATA RX %d B", n))

			s.mu.RLock()
			mode := s.cfg.DataMode
			tplFmt := s.cfg.TemplateFormat
			tplPayload := s.cfg.TemplatePayload
			sport := s.serialPort
			s.mu.RUnlock()

			s.recordData("RX", remote, chunk)
			s.logFrame(core.FrameLog{
				Direction: core.DirRX,
				Peer:      remote,
				FC:        "DATA",
				Summary:   fmt.Sprintf(core.Tr("串口数据接收 (%d B): %s", "Serial data RX (%d B): %s"), n, SanitizeText(limitBytes(chunk, 48))),
				RawHex:    core.FormatHexBytes(limitBytes(chunk, 64)),
				Fields:    DescribeDataFields(chunk, mode),
			})

			if !s.sleepWithStop(s.gov.ResponseDelay(), stopCh) {
				return
			}
			if fo, hit := s.gov.MatchFault("DATA", remote); hit {
				switch fo.Action {
				case core.FaultDrop:
					s.gov.IncDropped()
					s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [丢弃] DATA (规则 %s)", "Fault injected [drop] DATA (rule %s)"), fo.RuleID), true)
					s.emitSnapshot()
					continue
				case core.FaultDisconnect:
					s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [断开] DATA (规则 %s)", "Fault injected [disconnect] DATA (rule %s)"), fo.RuleID), true)
					return
				case core.FaultDelay:
					s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [延时 %s] DATA (规则 %s)", "Fault injected [delay %s] DATA (rule %s)"), fo.Delay, fo.RuleID), true)
					if !s.sleepWithStop(fo.Delay, stopCh) {
						return
					}
				}
			}

			if sport != nil {
				s.mu.Lock()
				s.oqueueBytes = uint16(minInt(65535, int(s.oqueueBytes)+len(chunk)))
				s.mu.Unlock()
				if _, werr := sport.Write(chunk); werr != nil {
					s.gov.IncError()
					s.gov.TouchConn(id, 0, 0, true)
					s.logSys("ERROR", remote, fmt.Sprintf(core.Tr("转发至物理串口失败: %v", "Failed to forward to physical serial port: %v"), werr), true)
				} else {
					s.mu.Lock()
					if int(s.oqueueBytes) >= len(chunk) {
						s.oqueueBytes -= uint16(len(chunk))
					} else {
						s.oqueueBytes = 0
					}
					s.mu.Unlock()
				}
				s.emitSnapshot()
				continue
			}

			var reply []byte
			var modeNote string
			switch mode {
			case "echo":
				reply = chunk
				modeNote = core.Tr("虚拟回显 (echo)", "Virtual echo")
			case "template":
				if tplFmt == "hex" {
					parsed, perr := core.ParseHexString(tplPayload)
					if perr != nil {
						s.gov.IncError()
						s.logSys("ERROR", remote, fmt.Sprintf(core.Tr("模板 HEX 解析失败: %v", "Failed to parse template HEX: %v"), perr), true)
					} else {
						reply = parsed
					}
				} else {
					reply = []byte(tplPayload)
				}
				modeNote = core.Tr("自定义模板应答 (template)", "Custom template reply")
			case "sink":
				s.mu.Lock()
				s.iqueueBytes = uint16(minInt(65535, int(s.iqueueBytes)+len(chunk)))
				s.mu.Unlock()
				s.emitSnapshot()
				continue
			}

			if len(reply) > 0 {
				if fo, hit := s.gov.MatchFault("DATA_TX", remote); hit && fo.Action == core.FaultTruncate {
					reply = core.ApplyFrameFault(fo.Action, reply)
					s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [截断] DATA_TX (规则 %s)", "Fault injected [truncate] DATA_TX (rule %s)"), fo.RuleID), true)
				}
				if _, werr := conn.Write(reply); werr != nil {
					s.gov.IncError()
					s.gov.TouchConn(id, 0, 0, true)
					return
				}
				s.gov.IncTx(len(reply))
				s.gov.TouchConn(id, 0, len(reply), false)
				s.dataTxMsg.Add(1)
				s.recordData("TX", remote, reply)
				s.logFrame(core.FrameLog{
					Direction: core.DirTX,
					Peer:      remote,
					FC:        "DATA",
					Summary:   fmt.Sprintf(core.Tr("串口数据发送 (%d B): %s", "Serial data TX (%d B): %s"), len(reply), SanitizeText(limitBytes(reply, 48))),
					RawHex:    core.FormatHexBytes(limitBytes(reply, 64)),
					Fields:    DescribeDataFields(reply, modeNote),
				})
			}
			s.emitSnapshot()
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) handleCmdConn(id string, conn net.Conn, remote string, stopCh <-chan struct{}) {
	defer s.wg.Done()
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.cmdConns, id)
		s.mu.Unlock()
		s.gov.UnregisterConn(id)
		s.logSys("DISCONNECT", remote, fmt.Sprintf(core.Tr("Command 通道已断开 (%s)", "Command channel disconnected (%s)"), id), false)
		s.emitSnapshot()
	}()

	tmp := make([]byte, 1024)
	var stream []byte
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			stream = append(stream, tmp[:n]...)
			if len(stream) > 8192 {
				stream = stream[len(stream)-4096:]
			}
			for {
				frame, consumed := ExtractRequestFrame(stream)
				if consumed == 0 {
					break
				}
				stream = append([]byte(nil), stream[consumed:]...)
				if !s.processASPPRequest(id, conn, remote, frame, stopCh) {
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) processASPPRequest(id string, conn net.Conn, remote string, f *ASPPFrame, stopCh <-chan struct{}) bool {
	op := CmdShortOp(f.Cmd)
	s.gov.IncRx(len(f.Raw))
	s.gov.TouchConn(id, len(f.Raw), 0, false)
	s.asppCmds.Add(1)
	s.gov.SetLastSummary(fmt.Sprintf("%s (0x%02X)", op, f.Cmd))

	s.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      remote,
		FC:        op,
		Summary:   fmt.Sprintf(core.Tr("收到 %s (0x%02X)", "Received %s (0x%02X)"), CmdName(f.Cmd), f.Cmd),
		RawHex:    core.FormatHexBytes(f.Raw),
		Fields:    DescribeRequestFields(f),
	})

	if f.Cmd == CmdAlive {
		s.aliveRx.Add(1)
		s.mu.Lock()
		s.lastAliveAt = time.Now().Format("15:04:05")
		s.mu.Unlock()
		s.emitSnapshot()
		return true
	}

	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("命令 %s 已被禁用，已丢弃", "Command %s is disabled and dropped"), op), true)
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
		case core.FaultTruncate, core.FaultCorruptChecksum:
			faultAction = fo.Action
			s.logSys("FAULT", remote, fmt.Sprintf(core.Tr("故障注入 [%s] %s (规则 %s)", "Fault injected [%s] %s (rule %s)"), fo.Action, op, fo.RuleID), true)
		}
	}

	reply := s.buildASPPReply(f)
	if len(reply) == 0 {
		s.emitSnapshot()
		return true
	}
	if faultAction != "" {
		reply = core.ApplyFrameFault(faultAction, reply)
	}
	if _, err := conn.Write(reply); err != nil {
		s.gov.IncError()
		s.gov.TouchConn(id, 0, 0, true)
		return false
	}
	s.gov.IncTx(len(reply))
	s.gov.TouchConn(id, 0, len(reply), false)
	rf := &ASPPFrame{Cmd: reply[0], Raw: reply}
	if len(reply) > 1 {
		rf.Payload = reply[1:]
	}
	s.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      remote,
		FC:        op,
		Summary:   fmt.Sprintf(core.Tr("应答 %s (0x%02X)", "Reply %s (0x%02X)"), CmdName(reply[0]), reply[0]),
		RawHex:    core.FormatHexBytes(reply),
		Fields:    DescribeResponseFields(rf),
	})
	s.emitSnapshot()
	return true
}

func (s *Server) buildASPPReply(f *ASPPFrame) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	p := f.Payload
	switch f.Cmd {
	case CmdPortInit:
		if len(p) >= 8 {
			baudIdx := p[0]
			if baudIdx != 0xFF {
				rate, ok := IndexToBaudRate(baudIdx)
				if !ok {
					return EncodePortInitInvalidBaudReply()
				}
				s.line.BaudRate = rate
			}
			db, par, sb := DecodeMode(p[1])
			s.line.DataBits = db
			s.line.Parity = par
			s.line.StopBits = sb
			s.line.DTR = p[2] != 0
			s.line.RTS = p[3] != 0
			s.line.HWCTS = p[4] != 0
			s.line.HWDSR = p[5] != 0
			s.line.IXON = p[6] != 0
			s.line.IXOFF = p[7] != 0
		}
		return EncodePortInitReply(s.modem)

	case CmdIOCTL:
		if len(p) >= 2 {
			if rate, ok := IndexToBaudRate(p[0]); ok {
				s.line.BaudRate = rate
			}
			db, par, sb := DecodeMode(p[1])
			s.line.DataBits = db
			s.line.Parity = par
			s.line.StopBits = sb
		}
		return EncodeOKReply(CmdIOCTL)

	case CmdFlowCtrl:
		if len(p) >= 4 {
			s.line.HWCTS = p[0] != 0
			s.line.HWDSR = p[1] != 0
			s.line.IXON = p[2] != 0
			s.line.IXOFF = p[3] != 0
		}
		return EncodeOKReply(CmdFlowCtrl)

	case CmdLineCtrl:
		if len(p) >= 2 {
			s.line.DTR = p[0] != 0
			s.line.RTS = p[1] != 0
		}
		return EncodeOKReply(CmdLineCtrl)

	case CmdLStatus:
		return EncodeLStatusReply(s.modem)

	case CmdFlush:
		if len(p) >= 1 {
			switch p[0] {
			case FlushRX:
				s.iqueueBytes = 0
			case FlushTX:
				s.oqueueBytes = 0
			case FlushAll:
				s.iqueueBytes = 0
				s.oqueueBytes = 0
			}
		} else {
			s.iqueueBytes = 0
			s.oqueueBytes = 0
		}
		return EncodeOKReply(CmdFlush)

	case CmdIQueue:
		return EncodeQueueReply(CmdIQueue, s.iqueueBytes)

	case CmdOQueue:
		return EncodeQueueReply(CmdOQueue, s.oqueueBytes)

	case CmdWaitOQueue:
		return EncodeQueueReply(CmdWaitOQueue, s.oqueueBytes)

	case CmdSetBaud:
		if len(p) >= 4 {
			baud := binary.LittleEndian.Uint32(p[0:4])
			if baud > 0 && baud <= 4000000 {
				s.line.BaudRate = int(baud)
			}
		}
		return EncodeOKReply(CmdSetBaud)

	case CmdXonXoff:
		if len(p) >= 2 {
			s.line.XonChar = p[0]
			s.line.XoffChar = p[1]
		}
		return EncodeOKReply(CmdXonXoff)

	case CmdPortReset:
		s.line = DefaultLineParams()
		s.breakActive = false
		s.xoffPaused = false
		s.iqueueBytes = 0
		s.oqueueBytes = 0
		return EncodeOKReply(CmdPortReset)

	case CmdStartBreak:
		s.breakActive = true
		return EncodeOKReply(CmdStartBreak)

	case CmdStopBreak:
		s.breakActive = false
		return EncodeOKReply(CmdStopBreak)

	case CmdStartNotify:
		s.notifyEnabled = true
		return EncodeOKReply(CmdStartNotify)

	case CmdStopNotify:
		s.notifyEnabled = false
		return EncodeOKReply(CmdStopNotify)

	case CmdPolling:
		seq := byte(0)
		if len(p) >= 1 {
			seq = p[0]
		}
		return EncodeAlive(seq)

	case CmdHost:
		return EncodeOKReply(CmdHost)

	case CmdResentTime:
		return EncodeOKReply(CmdResentTime)

	case CmdTxFIFO:
		if len(p) >= 1 && p[0] > 0 {
			s.line.TxFIFO = p[0]
		}
		return EncodeOKReply(CmdTxFIFO)

	case CmdSetXon:
		s.xoffPaused = false
		return EncodeOKReply(CmdSetXon)

	case CmdSetXoff:
		s.xoffPaused = true
		return EncodeOKReply(CmdSetXoff)

	default:
		return EncodeOKReply(f.Cmd)
	}
}

func (s *Server) pollingLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	last := time.Now()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			s.mu.RLock()
			interval := s.cfg.PollingIntervalMs
			hasCmd := len(s.cmdConns) > 0
			s.mu.RUnlock()
			if interval <= 0 || !hasCmd {
				last = now
				continue
			}
			if now.Sub(last) < time.Duration(interval)*time.Millisecond {
				continue
			}
			last = now
			s.SendPolling()
		}
	}
}

// SendPolling pushes an ASPP_CMD_POLLING frame to all connected Command clients.
func (s *Server) SendPolling() int {
	seq := byte(atomic.AddUint32(&s.pollSeq, 1))
	pkt := EncodePolling(seq)
	sent := s.broadcastCmd(pkt, "POLLING", fmt.Sprintf(core.Tr("发送心跳探测 POLLING (seq=%d)", "Sent POLLING keepalive (seq=%d)"), seq))
	if sent > 0 {
		s.pollingTx.Add(uint64(sent))
		s.emitSnapshot()
	}
	return sent
}

// SetLineStatus updates DSR/CTS/DCD/RI and pushes ASPP_CMD_NOTIFY (MSR_CHG) if notify is enabled.
func (s *Server) SetLineStatus(m ModemLines) int {
	s.mu.Lock()
	s.modem = m
	notify := s.notifyEnabled
	s.mu.Unlock()
	sent := 0
	if notify {
		pkt := EncodeNotify(NotifyMSRChange, m, 0x00)
		sent = s.broadcastCmd(pkt, "NOTIFY", fmt.Sprintf(core.Tr("推送线路状态变化 MSR=%s", "Pushed MSR change notify: %s"), DescribeMSR(pkt[2])))
		if sent > 0 {
			s.notifyTx.Add(uint64(sent))
		}
	}
	s.emitSnapshot()
	return sent
}

// PushNotify sends a custom ASPP_CMD_NOTIFY event mask to all connected Command clients.
func (s *Server) PushNotify(eventMask byte, lsr byte) int {
	s.mu.RLock()
	m := s.modem
	s.mu.RUnlock()
	pkt := EncodeNotify(eventMask, m, lsr)
	sent := s.broadcastCmd(pkt, "NOTIFY", fmt.Sprintf(core.Tr("推送异步通知事件 %s", "Pushed async notify event %s"), DescribeNotifyEvents(eventMask)))
	if sent > 0 {
		s.notifyTx.Add(uint64(sent))
	}
	s.emitSnapshot()
	return sent
}

func (s *Server) broadcastCmd(pkt []byte, fc, summary string) int {
	s.mu.RLock()
	type item struct {
		id   string
		conn net.Conn
	}
	targets := make([]item, 0, len(s.cmdConns))
	for id, c := range s.cmdConns {
		targets = append(targets, item{id: id, conn: c})
	}
	s.mu.RUnlock()

	f := &ASPPFrame{Cmd: pkt[0], Payload: pkt[1:], Raw: pkt}
	sent := 0
	for _, t := range targets {
		remote := t.conn.RemoteAddr().String()
		if _, err := t.conn.Write(pkt); err != nil {
			s.gov.IncError()
			s.gov.TouchConn(t.id, 0, 0, true)
			continue
		}
		s.gov.IncTx(len(pkt))
		s.gov.TouchConn(t.id, 0, len(pkt), false)
		s.logFrame(core.FrameLog{
			Direction: core.DirTX,
			Peer:      remote,
			FC:        fc,
			Summary:   summary,
			RawHex:    core.FormatHexBytes(pkt),
			Fields:    DescribeResponseFields(f),
		})
		sent++
	}
	return sent
}

// SendData pushes arbitrary serial bytes to all connected Data TCP clients (or physical serial bridge).
func (s *Server) SendData(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, errors.New(core.Tr("发送数据不能为空", "Data payload cannot be empty"))
	}
	sent := s.broadcastData(data, core.Tr("服务端手动下发", "Server manual push"))
	s.emitSnapshot()
	return sent, nil
}

func (s *Server) broadcastData(data []byte, note string) int {
	s.mu.RLock()
	type item struct {
		id   string
		conn net.Conn
	}
	targets := make([]item, 0, len(s.dataConns))
	for id, c := range s.dataConns {
		targets = append(targets, item{id: id, conn: c})
	}
	s.mu.RUnlock()

	sent := 0
	for _, t := range targets {
		remote := t.conn.RemoteAddr().String()
		if _, err := t.conn.Write(data); err != nil {
			s.gov.IncError()
			s.gov.TouchConn(t.id, 0, 0, true)
			continue
		}
		s.gov.IncTx(len(data))
		s.gov.TouchConn(t.id, 0, len(data), false)
		s.dataTxMsg.Add(1)
		s.recordData("TX", remote, data)
		s.logFrame(core.FrameLog{
			Direction: core.DirTX,
			Peer:      remote,
			FC:        "DATA",
			Summary:   fmt.Sprintf(core.Tr("串口数据发送 (%d B): %s", "Serial data TX (%d B): %s"), len(data), SanitizeText(limitBytes(data, 48))),
			RawHex:    core.FormatHexBytes(limitBytes(data, 64)),
			Fields:    DescribeDataFields(data, note),
		})
		sent++
	}
	return sent
}

func (s *Server) serialReadLoop(port io.ReadWriteCloser, stopCh <-chan struct{}) {
	defer s.wg.Done()
	tmp := make([]byte, 512)
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		n, err := port.Read(tmp)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, tmp[:n])
			s.broadcastData(chunk, core.Tr("物理串口桥接转发", "Bridged from physical serial port"))
			s.emitSnapshot()
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.mu.Lock()
			s.serialErr = err.Error()
			s.mu.Unlock()
			s.logSys("ERROR", "SERIAL", fmt.Sprintf(core.Tr("物理串口读取失败: %v", "Physical serial read failed: %v"), err), true)
			return
		}
	}
}

// SnapshotMap returns a JSON-safe runtime snapshot without raw []byte slices.
func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	running := s.running
	dataAddr := s.dataListenAddr
	cmdAddr := s.cmdListenAddr
	cmdCount := len(s.cmdConns)
	dataCount := len(s.dataConns)
	line := s.line
	modem := s.modem
	notifyEnabled := s.notifyEnabled
	breakActive := s.breakActive
	xoffPaused := s.xoffPaused
	iq := s.iqueueBytes
	oq := s.oqueueBytes
	lastAlive := s.lastAliveAt
	bridgeOpen := s.serialPort != nil
	serialErr := s.serialErr
	recent := make([]DataMessageRecord, len(s.recentData))
	copy(recent, s.recentData)
	s.mu.RUnlock()

	listenCombined := ""
	if dataAddr != "" {
		listenCombined = fmt.Sprintf("%s (cmd:%s)", dataAddr, cmdAddr)
	}
	return map[string]any{
		"running":        running,
		"config":         cfg,
		"listenAddr":     listenCombined,
		"dataListenAddr": dataAddr,
		"cmdListenAddr":  cmdAddr,
		"conns":          conns,
		"stats": ServerStats{
			ServerGovStats: gst,
			CmdConns:       cmdCount,
			DataConns:      dataCount,
			AsppCmds:       s.asppCmds.Load(),
			PollingTx:      s.pollingTx.Load(),
			AliveRx:        s.aliveRx.Load(),
			NotifyTx:       s.notifyTx.Load(),
			DataRxMsg:      s.dataRxMsg.Load(),
			DataTxMsg:      s.dataTxMsg.Load(),
			BridgeOpen:     bridgeOpen,
		},
		"line":          line,
		"modem":         modem,
		"notifyEnabled": notifyEnabled,
		"breakActive":   breakActive,
		"xoffPaused":    xoffPaused,
		"iqueueBytes":   iq,
		"oqueueBytes":   oq,
		"lastAliveAt":   lastAlive,
		"serialErr":     serialErr,
		"recentData":    recent,
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
