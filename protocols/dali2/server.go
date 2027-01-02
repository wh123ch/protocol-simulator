package dali2

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type twiceState struct {
	data []byte
	at   time.Time
}

// Server simulates a DALI-2 bus with virtual IEC 62386-102 luminaires and a
// minimal IEC 62386-103 control device, reachable via TCP gateway framing or
// Serial ASCII HEX gateway lines.
type Server struct {
	host       core.Host
	gov        *core.ServerGov
	openSerial func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu           sync.RWMutex
	cfg          ServerConfig
	luminaires   []LuminaireState
	device       ControlDeviceState
	running      bool
	ln           net.Listener
	serialPort   io.ReadWriteCloser
	conns        map[string]net.Conn
	stopCh       chan struct{}
	wg           sync.WaitGroup
	connSeq      atomic.Uint64
	searchAddr   uint32
	initUntil    time.Time
	initialised  map[string]bool // luminaire ID -> initialised flag
	twiceByPeer  map[string]twiceState
	simTick      uint64
	simLastRun   map[string]time.Time
	rngMu        sync.Mutex
	rng          *rand.Rand
	lastEmitAt   atomic.Int64
	cmdCount     atomic.Uint64
	queryCount   atomic.Uint64
	collisionCnt atomic.Uint64
	twiceDropCnt atomic.Uint64
	csErrCnt     atomic.Uint64
}

// NewServer constructs a DALI-2 bus server with default pre-seeded luminaires.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:        host,
		gov:         core.NewServerGov(cfg.Governance),
		openSerial:  core.OpenSerial,
		cfg:         cfg,
		luminaires:  DefaultLuminaires(),
		device:      DefaultControlDevice(),
		conns:       make(map[string]net.Conn),
		initialised: make(map[string]bool),
		twiceByPeer: make(map[string]twiceState),
		simLastRun:  make(map[string]time.Time),
		rng:         rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyFileConfig(fc ServerFileConfig) {
	fc.normalize()
	s.gov.SetConfig(fc.Server.Governance)
	s.mu.Lock()
	cfg := fc.Server
	if s.running {
		cfg.Transport = s.cfg.Transport
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.SerialConfig = s.cfg.SerialConfig
	}
	s.cfg = cfg
	s.luminaires = cloneLuminaires(fc.Luminaires)
	s.device = fc.Device
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ExportFileConfig() ServerFileConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	return ServerFileConfig{
		Version:    1,
		Server:     cfg,
		Luminaires: cloneLuminaires(s.luminaires),
		Device:     s.device,
	}
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.cmdCount.Store(0)
	s.queryCount.Store(0)
	s.collisionCnt.Store(0)
	s.twiceDropCnt.Store(0)
	s.csErrCnt.Store(0)
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cfg.Transport == TransportSerial {
		return fmt.Sprintf("serial://%s (%s)", s.cfg.PortName, core.FormatSerialSummary(s.cfg.SerialConfig))
	}
	if s.ln != nil {
		return fmt.Sprintf("tcp://%s", s.ln.Addr().String())
	}
	return fmt.Sprintf("tcp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("DALI-2 服务端已在运行", "DALI-2 server is already running"))
	}
	openFn := s.openSerial
	s.mu.Unlock()

	s.gov.SetConfig(cfg.Governance)
	stopCh := make(chan struct{})

	if cfg.Transport == TransportSerial {
		port, err := openFn(cfg.SerialConfig)
		if err != nil {
			s.logSys("ERROR", err.Error(), true)
			return err
		}
		s.mu.Lock()
		s.cfg = cfg
		s.running = true
		s.serialPort = port
		s.stopCh = stopCh
		s.twiceByPeer = make(map[string]twiceState)
		s.wg.Add(2)
		go s.serialLoop(port, stopCh)
		go s.simLoop(stopCh)
		s.mu.Unlock()

		s.gov.MarkStarted()
		s.logSys("START", fmt.Sprintf(core.Tr("DALI-2 总线串口网关已启动: %s (%s, 严格发两次=%v)", "DALI-2 bus serial gateway started: %s (%s, strictSendTwice=%v)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.StrictSendTwice), false)
		s.emitData(true)
		return nil
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		msg := fmt.Sprintf(core.Tr("监听 %s 失败: %v", "Failed to listen on %s: %v"), addr, err)
		s.logSys("ERROR", msg, true)
		return errors.New(msg)
	}
	s.mu.Lock()
	s.cfg = cfg
	s.running = true
	s.ln = ln
	s.stopCh = stopCh
	s.twiceByPeer = make(map[string]twiceState)
	s.wg.Add(2)
	go s.acceptLoop(ln, stopCh)
	go s.simLoop(stopCh)
	s.mu.Unlock()

	s.gov.MarkStarted()
	s.logSys("START", fmt.Sprintf(core.Tr("DALI-2 总线 TCP 网关已监听: %s (严格发两次=%v, 窗口=%dms)", "DALI-2 bus TCP gateway listening: %s (strictSendTwice=%v, window=%dms)"), ln.Addr().String(), cfg.StrictSendTwice, cfg.SendTwiceWindowMs), false)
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
	ln := s.ln
	port := s.serialPort
	s.stopCh = nil
	s.ln = nil
	s.serialPort = nil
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
	if port != nil {
		_ = port.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("DALI-2 总线服务端已停止", "DALI-2 bus server stopped"), false)
	if s.host != nil {
		s.host.NotifyStopped(core.Tr("DALI-2 服务端已停止", "DALI-2 server stopped"))
	}
	s.emitData(true)
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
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
		ok, reason := s.gov.CheckTCPAccept(remote)
		if !ok {
			s.logSys("REJECT", reason, true)
			_ = conn.Close()
			continue
		}
		id := fmt.Sprintf("dali-%d", s.connSeq.Add(1))
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[id] = conn
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, remote, core.Tr("DALI-2 主站", "DALI-2 Master"), func() {
			_ = conn.Close()
		})
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), remote, id), false)
		s.emitData(true)
		go s.handleTCPConn(id, conn, stopCh)
	}
}

func (s *Server) handleTCPConn(id string, conn net.Conn, stopCh <-chan struct{}) {
	remote := conn.RemoteAddr().String()
	defer func() {
		s.mu.Lock()
		delete(s.conns, id)
		delete(s.twiceByPeer, id)
		s.mu.Unlock()
		s.gov.UnregisterConn(id)
		_ = conn.Close()
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), remote, id), false)
		s.emitData(true)
		s.wg.Done()
	}()

	var buf []byte
	tmp := make([]byte, 256)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(buf) > 4096 {
				buf = buf[len(buf)-1024:]
			}
			for len(buf) > 0 {
				raw, consumed, ferr, needMore := ExtractTCPFrame(buf)
				if needMore {
					break
				}
				buf = buf[consumed:]
				if len(raw) == 0 {
					continue
				}
				if ferr != nil {
					s.csErrCnt.Add(1)
					s.gov.IncRx(len(raw))
					s.gov.IncError()
					s.gov.TouchConn(id, len(raw), 0, true)
					f, _ := DecodeTCPFrame(raw)
					s.logFrame(core.DirRX, remote, "BAD_XOR", FrameSummary(f, 0), raw, DescribeFrameFields(f, 0, ferr), true)
					continue
				}
				f, err := DecodeTCPFrame(raw)
				if err != nil {
					s.csErrCnt.Add(1)
					s.gov.IncRx(len(raw))
					s.gov.IncError()
					s.gov.TouchConn(id, len(raw), 0, true)
					s.logFrame(core.DirRX, remote, "BAD_FRAME", err.Error(), raw, DescribeFrameFields(f, 0, err), true)
					continue
				}
				s.gov.IncRx(len(raw))
				s.gov.TouchConn(id, len(raw), 0, false)
				closeConn := s.processFrame(id, remote, f, stopCh, func(resp Frame, rawOut []byte) error {
					if err := writeAll(conn, rawOut); err != nil {
						return err
					}
					s.gov.IncTx(len(rawOut))
					s.gov.TouchConn(id, 0, len(rawOut), false)
					return nil
				}, EncodeTCPFrame)
				if closeConn {
					return
				}
			}
		}
		if err != nil {
			return
		}
		select {
		case <-stopCh:
			return
		default:
		}
	}
}

func (s *Server) serialLoop(port io.ReadWriteCloser, stopCh <-chan struct{}) {
	defer s.wg.Done()
	peer := "serial://" + s.GetConfig().PortName
	sr := core.NewSerialFrameReader(port)
	defer sr.Close()

	for {
		lineBytes, err := sr.ReadFrame(stopCh, 0, func(buf []byte) ([]byte, int) {
			raw, consumed, ferr, needMore := ExtractSerialLine(buf)
			if needMore {
				return nil, 0
			}
			if ferr != nil {
				s.csErrCnt.Add(1)
				s.gov.IncRx(len(raw))
				s.gov.IncError()
				f := Frame{Raw: raw}
				s.logFrame(core.DirRX, peer, "BAD_LINE", ferr.Error(), raw, DescribeFrameFields(f, 0, ferr), true)
				return nil, consumed
			}
			return raw, consumed
		})
		if err != nil {
			return
		}
		f, derr := DecodeSerialLine(string(lineBytes))
		if derr != nil {
			s.csErrCnt.Add(1)
			s.gov.IncRx(len(lineBytes))
			s.gov.IncError()
			s.logFrame(core.DirRX, peer, "BAD_LINE", derr.Error(), lineBytes, DescribeFrameFields(f, 0, derr), true)
			continue
		}
		s.gov.IncRx(len(lineBytes))
		_ = s.processFrame("serial", peer, f, stopCh, func(resp Frame, rawOut []byte) error {
			if err := writeAll(port, rawOut); err != nil {
				return err
			}
			s.gov.IncTx(len(rawOut))
			return nil
		}, EncodeSerialLine)
	}
}

func (s *Server) processFrame(
	peerKey, peerAddr string,
	f Frame,
	stopCh <-chan struct{},
	writeFn func(Frame, []byte) error,
	encodeFn func(Frame) ([]byte, error),
) (disconnect bool) {
	fc, target, queryOp := frameMetaForGov(f)
	summary := FrameSummary(f, queryOp)
	s.gov.SetLastSummary(summary)
	s.logFrame(core.DirRX, peerAddr, fc, summary, f.Raw, DescribeFrameFields(f, 0, nil), false)

	// Check disabled ops.
	if s.gov.IsOpDisabled(fc) {
		s.gov.IncDropped()
		s.logSys("DROP", fmt.Sprintf(core.Tr("指令 %s 已被禁用，已丢弃", "Op %s disabled; dropped"), fc), true)
		return false
	}

	// Check fault rules.
	if out, matched := s.gov.MatchFault(fc, target); matched {
		switch out.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入 drop 命中 (%s/%s)", "Fault drop matched (%s/%s)"), fc, target), true)
			return false
		case core.FaultDisconnect:
			s.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入 disconnect 命中 (%s/%s)", "Fault disconnect matched (%s/%s)"), fc, target), true)
			return true
		case core.FaultDelay:
			sleepCancelable(out.Delay, stopCh)
		case core.FaultErrorCode:
			code := parseFaultByte(out.ErrorCode, 0xFF)
			resp := NewBackwardFrame(code)
			rawOut, err := encodeFn(resp)
			if err == nil {
				resp.Raw = rawOut
				_ = writeFn(resp, rawOut)
				s.logFrame(core.DirTX, peerAddr, "FAULT_ERR", FrameSummary(resp, queryOp), rawOut, DescribeFrameFields(resp, queryOp, errors.New(core.Tr("故障注入错误码", "Injected error code"))), true)
			}
			return false
		case core.FaultCorruptChecksum, core.FaultTruncate:
			// Execute normal response lookup then corrupt the wire bytes.
			resp, hasResp := s.execFrame(peerKey, f)
			if !hasResp {
				return false
			}
			rawOut, err := encodeFn(resp)
			if err != nil {
				return false
			}
			mut := rawOut
			if out.Action == core.FaultCorruptChecksum {
				if isSerialBytes(rawOut) {
					mut = []byte("ZZ\r\n")
				} else {
					mut = core.ApplyFrameFault(core.FaultCorruptChecksum, rawOut)
				}
			} else {
				mut = core.ApplyFrameFault(core.FaultTruncate, rawOut)
			}
			resp.Raw = mut
			_ = writeFn(resp, mut)
			s.logFrame(core.DirTX, peerAddr, "FAULT_"+strings.ToUpper(out.Action), core.Tr("故障注入变异应答", "Fault-mutated response"), mut, DescribeFrameFields(resp, queryOp, errors.New(out.Action)), true)
			return false
		}
	}

	resp, hasResp := s.execFrame(peerKey, f)
	if !hasResp {
		s.emitData(false)
		return false
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		sleepCancelable(d, stopCh)
	}

	rawOut, err := encodeFn(resp)
	if err != nil {
		s.gov.IncError()
		return false
	}
	resp.Raw = rawOut
	if err := writeFn(resp, rawOut); err != nil {
		return true
	}
	if resp.IsCollision() {
		s.collisionCnt.Add(1)
	}
	respFC := "RESP"
	if resp.IsSilence() {
		respFC = "NO"
	} else if resp.IsCollision() {
		respFC = "COLL"
	}
	s.logFrame(core.DirTX, peerAddr, respFC, FrameSummary(resp, queryOp), rawOut, DescribeFrameFields(resp, queryOp, nil), false)
	s.emitData(false)
	return false
}

func (s *Server) checkSendTwice(peerKey string, f Frame, needTwice bool) bool {
	if !needTwice {
		s.mu.Lock()
		delete(s.twiceByPeer, peerKey)
		s.mu.Unlock()
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.StrictSendTwice {
		delete(s.twiceByPeer, peerKey)
		return true
	}
	win := time.Duration(s.cfg.SendTwiceWindowMs) * time.Millisecond
	now := time.Now()
	prev, ok := s.twiceByPeer[peerKey]
	if ok && bytes.Equal(prev.data, f.Data) && now.Sub(prev.at) <= win {
		delete(s.twiceByPeer, peerKey)
		return true
	}
	s.twiceByPeer[peerKey] = twiceState{
		data: append([]byte(nil), f.Data...),
		at:   now,
	}
	s.twiceDropCnt.Add(1)
	return false
}

func (s *Server) execFrame(peerKey string, f Frame) (Frame, bool) {
	if f.IsForward16() {
		d := DecodeGear16(f.Data[0], f.Data[1])
		if d.IsQuery {
			s.queryCount.Add(1)
		} else {
			s.cmdCount.Add(1)
		}
		if !s.checkSendTwice(peerKey, f, d.SendTwice) {
			s.logSys("SEND_TWICE", fmt.Sprintf(core.Tr("已收到第 1 帧 %s，等待 %dms 内第 2 帧确认", "Received 1st %s frame; awaiting 2nd frame within %dms"), d.OpName, s.GetConfig().SendTwiceWindowMs), false)
			return Frame{}, false
		}
		if d.IsSpecial {
			return s.execSpecial16(f.Data[0], f.Data[1])
		}
		return s.execGear16(d)
	}
	if f.IsForward24() {
		d := DecodeDevice24(f.Data[0], f.Data[1], f.Data[2])
		if d.IsQuery {
			s.queryCount.Add(1)
		} else {
			s.cmdCount.Add(1)
		}
		if !s.checkSendTwice(peerKey, f, d.SendTwice) {
			s.logSys("SEND_TWICE", fmt.Sprintf(core.Tr("已收到第 1 帧 Part103 %s，等待第 2 帧确认", "Received 1st Part103 %s frame; awaiting 2nd frame"), d.OpName), false)
			return Frame{}, false
		}
		return s.execDevice24(d)
	}
	return Frame{}, false
}

func (s *Server) matchingLuminaireIdxsLocked(d DecodedGear16) []int {
	var idxs []int
	for i := range s.luminaires {
		l := &s.luminaires[i]
		switch d.AddrKind {
		case GearAddrShort:
			if l.ShortAddr == d.AddrValue {
				idxs = append(idxs, i)
			}
		case GearAddrGroup:
			if l.hasGroup(d.AddrValue) {
				idxs = append(idxs, i)
			}
		case GearAddrUnaddressed:
			if l.ShortAddr < 0 || l.ShortAddr > 63 {
				idxs = append(idxs, i)
			}
		case GearAddrBroadcast:
			idxs = append(idxs, i)
		}
	}
	return idxs
}

func (s *Server) execGear16(d DecodedGear16) (Frame, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idxs := s.matchingLuminaireIdxsLocked(d)

	if d.IsDAPC {
		for _, idx := range idxs {
			applyDAPC(&s.luminaires[idx], d.DataByte)
		}
		return Frame{}, false
	}

	op := d.DataByte
	if d.IsQuery {
		if len(idxs) == 0 {
			return NewSilenceFrame(), true
		}
		var yesReplies int
		var firstVal byte
		var hasVal bool
		for _, idx := range idxs {
			val, ok := queryLuminaire(&s.luminaires[idx], op)
			if !ok {
				continue
			}
			yesReplies++
			if !hasVal {
				firstVal = val
				hasVal = true
			}
		}
		if yesReplies == 0 {
			return NewSilenceFrame(), true
		}
		if yesReplies > 1 {
			return NewCollisionFrame(), true
		}
		return NewBackwardFrame(firstVal), true
	}

	for _, idx := range idxs {
		applyStandardCmd(&s.luminaires[idx], op)
	}
	return Frame{}, false
}

func applyDAPC(l *LuminaireState, level byte) {
	if level == DALIMask {
		return
	}
	l.PowerFailure = false
	l.ResetState = false
	l.LimitError = false
	if level == 0 {
		l.ActualLevel = 0
		l.LampOn = false
		return
	}
	target := level
	if target < l.MinLevel {
		target = l.MinLevel
		l.LimitError = true
	} else if target > l.MaxLevel {
		target = l.MaxLevel
		l.LimitError = true
	}
	l.ActualLevel = target
	l.LastActiveLevel = target
	l.LampOn = !l.LampFailure
}

func applyStandardCmd(l *LuminaireState, op byte) {
	switch {
	case op == CmdOff:
		l.PowerFailure = false
		l.ResetState = false
		l.ActualLevel = 0
		l.LampOn = false
	case op == CmdUp:
		if l.LampOn && l.ActualLevel < l.MaxLevel {
			next := int(l.ActualLevel) + 10
			if next > int(l.MaxLevel) {
				next = int(l.MaxLevel)
			}
			l.ActualLevel = uint8(next)
			l.LastActiveLevel = l.ActualLevel
		}
	case op == CmdDown:
		if l.LampOn && l.ActualLevel > l.MinLevel {
			next := int(l.ActualLevel) - 10
			if next < int(l.MinLevel) {
				next = int(l.MinLevel)
			}
			l.ActualLevel = uint8(next)
			l.LastActiveLevel = l.ActualLevel
		}
	case op == CmdStepUp:
		if l.LampOn && l.ActualLevel < l.MaxLevel {
			l.ActualLevel++
			l.LastActiveLevel = l.ActualLevel
		}
	case op == CmdStepDown:
		if l.LampOn && l.ActualLevel > l.MinLevel {
			l.ActualLevel--
			l.LastActiveLevel = l.ActualLevel
		}
	case op == CmdRecallMaxLevel:
		l.PowerFailure = false
		l.ResetState = false
		l.ActualLevel = l.MaxLevel
		l.LastActiveLevel = l.MaxLevel
		l.LampOn = !l.LampFailure
	case op == CmdRecallMinLevel:
		l.PowerFailure = false
		l.ResetState = false
		l.ActualLevel = l.MinLevel
		l.LastActiveLevel = l.MinLevel
		l.LampOn = !l.LampFailure
	case op == CmdStepDownAndOff:
		l.PowerFailure = false
		if l.ActualLevel <= l.MinLevel {
			l.ActualLevel = 0
			l.LampOn = false
		} else {
			l.ActualLevel--
			l.LastActiveLevel = l.ActualLevel
		}
	case op == CmdOnAndStepUp:
		l.PowerFailure = false
		if !l.LampOn || l.ActualLevel == 0 {
			l.ActualLevel = l.MinLevel
			l.LampOn = !l.LampFailure
		} else if l.ActualLevel < l.MaxLevel {
			l.ActualLevel++
		}
		l.LastActiveLevel = l.ActualLevel
	case op == CmdGoToLastActiveLevel:
		applyDAPC(l, l.LastActiveLevel)
	case op == CmdContinuousUp:
		if l.LampOn {
			l.ActualLevel = l.MaxLevel
			l.LastActiveLevel = l.MaxLevel
		}
	case op == CmdContinuousDown:
		if l.LampOn {
			l.ActualLevel = l.MinLevel
			l.LastActiveLevel = l.MinLevel
		}
	case op >= CmdGoToSceneBase && op <= CmdGoToSceneBase+15:
		n := int(op & 0x0F)
		if n < len(l.Scenes) && l.Scenes[n] != int(DALIMask) {
			applyDAPC(l, uint8(l.Scenes[n]))
		}
	case op == CmdReset:
		l.MaxLevel = 254
		l.MinLevel = l.PhysicalMin
		l.PowerOnLevel = 254
		l.SystemFailureLevel = 254
		l.FadeTime = 0
		l.FadeRate = 7
		l.OperatingMode = 0
		l.Groups = nil
		for i := range l.Scenes {
			l.Scenes[i] = int(DALIMask)
		}
		l.ActualLevel = 254
		l.LastActiveLevel = 254
		l.LampOn = !l.LampFailure
		l.LimitError = false
		l.ResetState = true
		l.PowerFailure = false
	case op == CmdStoreActualLevelInDTR0:
		l.DTR0 = l.ActualLevel
	case op == CmdSavePersistentVars:
		// Persistent variables are already stored in memory/JSON config.
	case op == CmdSetOperatingMode:
		l.OperatingMode = l.DTR0
	case op == CmdIdentifyDevice:
		l.Identifying = true
	case op == CmdSetMaxLevel:
		v := l.DTR0
		if v == 0 || v > 254 {
			v = 254
		}
		if v < l.MinLevel {
			v = l.MinLevel
		}
		l.MaxLevel = v
		if l.ActualLevel > l.MaxLevel {
			l.ActualLevel = l.MaxLevel
		}
	case op == CmdSetMinLevel:
		v := l.DTR0
		if v < l.PhysicalMin {
			v = l.PhysicalMin
		}
		if v > l.MaxLevel {
			v = l.MaxLevel
		}
		l.MinLevel = v
		if l.ActualLevel > 0 && l.ActualLevel < l.MinLevel {
			l.ActualLevel = l.MinLevel
		}
	case op == CmdSetSystemFailureLevel:
		if l.DTR0 <= 254 {
			l.SystemFailureLevel = l.DTR0
		}
	case op == CmdSetPowerOnLevel:
		if l.DTR0 <= 254 {
			l.PowerOnLevel = l.DTR0
		}
	case op == CmdSetFadeTime:
		if l.DTR0 <= 15 {
			l.FadeTime = l.DTR0
		}
	case op == CmdSetFadeRate:
		if l.DTR0 >= 1 && l.DTR0 <= 15 {
			l.FadeRate = l.DTR0
		}
	case op >= CmdSetSceneBase && op <= CmdSetSceneBase+15:
		n := int(op & 0x0F)
		if n < len(l.Scenes) {
			l.Scenes[n] = int(l.DTR0)
		}
	case op >= CmdRemoveFromSceneBase && op <= CmdRemoveFromSceneBase+15:
		n := int(op & 0x0F)
		if n < len(l.Scenes) {
			l.Scenes[n] = int(DALIMask)
		}
	case op >= CmdAddToGroupBase && op <= CmdAddToGroupBase+15:
		l.addGroup(int(op & 0x0F))
	case op >= CmdRemoveFromGroupBase && op <= CmdRemoveFromGroupBase+15:
		l.removeGroup(int(op & 0x0F))
	case op == CmdSetShortAddress:
		if l.DTR0 == DALIMask {
			l.ShortAddr = -1
		} else if l.DTR0&0x81 == 0x01 {
			l.ShortAddr = int(l.DTR0 >> 1)
		}
	case op == CmdEnableWriteMemory:
		l.WriteEnabled = true
	}
}

func queryLuminaire(l *LuminaireState, op byte) (byte, bool) {
	switch {
	case op == CmdQueryStatus:
		return l.statusByte(), true
	case op == CmdQueryControlGearPresent:
		return DALIYes, true
	case op == CmdQueryLampFailure:
		if l.LampFailure {
			return DALIYes, true
		}
		return 0, false
	case op == CmdQueryLampPowerOn:
		if l.LampOn && l.ActualLevel > 0 {
			return DALIYes, true
		}
		return 0, false
	case op == CmdQueryLimitError:
		if l.LimitError {
			return DALIYes, true
		}
		return 0, false
	case op == CmdQueryResetState:
		if l.ResetState {
			return DALIYes, true
		}
		return 0, false
	case op == CmdQueryMissingShortAddress:
		if l.ShortAddr < 0 || l.ShortAddr > 63 {
			return DALIYes, true
		}
		return 0, false
	case op == CmdQueryVersionNumber:
		return 2, true // IEC 62386-102 ed.2 (DALI-2)
	case op == CmdQueryContentDTR0:
		return l.DTR0, true
	case op == CmdQueryDeviceType:
		return l.DeviceType, true
	case op == CmdQueryPhysicalMinimum:
		return l.PhysicalMin, true
	case op == CmdQueryPowerFailure:
		if l.PowerFailure {
			return DALIYes, true
		}
		return 0, false
	case op == CmdQueryContentDTR1:
		return l.DTR1, true
	case op == CmdQueryContentDTR2:
		return l.DTR2, true
	case op == CmdQueryOperatingMode:
		return l.OperatingMode, true
	case op == CmdQueryLightSourceType:
		return 6, true // LED
	case op == CmdQueryActualLevel:
		if l.LampFailure {
			return DALIMask, true
		}
		return l.ActualLevel, true
	case op == CmdQueryMaxLevel:
		return l.MaxLevel, true
	case op == CmdQueryMinLevel:
		return l.MinLevel, true
	case op == CmdQueryPowerOnLevel:
		return l.PowerOnLevel, true
	case op == CmdQuerySystemFailureLevel:
		return l.SystemFailureLevel, true
	case op == CmdQueryFadeTimeFadeRate:
		return (l.FadeTime << 4) | (l.FadeRate & 0x0F), true
	case op == CmdQueryMfgSpecificMode:
		if l.OperatingMode >= 0x80 {
			return DALIYes, true
		}
		return 0, false
	case op == CmdQueryControlGearFailure:
		if l.BallastFailure {
			return DALIYes, true
		}
		return 0, false
	case op >= CmdQuerySceneLevelBase && op <= CmdQuerySceneLevelBase+15:
		n := int(op & 0x0F)
		if n < len(l.Scenes) {
			return byte(l.Scenes[n]), true
		}
		return DALIMask, true
	case op == CmdQueryGroups0To7:
		return l.groupsMask(0), true
	case op == CmdQueryGroups8To15:
		return l.groupsMask(8), true
	case op == CmdQueryRandomAddrH:
		return byte((l.RandomAddr >> 16) & 0xFF), true
	case op == CmdQueryRandomAddrM:
		return byte((l.RandomAddr >> 8) & 0xFF), true
	case op == CmdQueryRandomAddrL:
		return byte(l.RandomAddr & 0xFF), true
	case op == CmdReadMemoryLocation:
		addr := l.DTR0
		if l.DTR0 < 0xFF {
			l.DTR0++
		}
		if l.DTR1 == 0 {
			switch addr {
			case 0x00:
				return 0x1A, true
			case 0x16:
				return 2, true // Part 102 version
			}
		}
		return 0, false
	default:
		return 0, false
	}
}

func (s *Server) execSpecial16(op, param byte) (Frame, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inInit := !s.initUntil.IsZero() && time.Now().Before(s.initUntil)

	switch op {
	case SpecialTerminate:
		s.initUntil = time.Time{}
		s.initialised = make(map[string]bool)
		for i := range s.luminaires {
			s.luminaires[i].Withdrawn = false
			s.luminaires[i].Identifying = false
		}
		return Frame{}, false

	case SpecialDTR0:
		for i := range s.luminaires {
			s.luminaires[i].DTR0 = param
		}
		s.device.DTR0 = param
		return Frame{}, false

	case SpecialDTR1:
		for i := range s.luminaires {
			s.luminaires[i].DTR1 = param
		}
		s.device.DTR1 = param
		return Frame{}, false

	case SpecialDTR2:
		for i := range s.luminaires {
			s.luminaires[i].DTR2 = param
		}
		s.device.DTR2 = param
		return Frame{}, false

	case SpecialInitialise:
		s.initUntil = time.Now().Add(15 * time.Minute)
		s.initialised = make(map[string]bool)
		for i := range s.luminaires {
			l := &s.luminaires[i]
			l.Withdrawn = false
			match := false
			switch param {
			case 0x00:
				match = true
			case 0xFF:
				match = l.ShortAddr < 0 || l.ShortAddr > 63
			default:
				if param&0x81 == 0x01 && l.ShortAddr == int(param>>1) {
					match = true
				}
			}
			if match {
				s.initialised[l.ID] = true
			}
		}
		return Frame{}, false

	case SpecialRandomise:
		if !inInit {
			return Frame{}, false
		}
		used := make(map[uint32]bool)
		s.rngMu.Lock()
		for i := range s.luminaires {
			l := &s.luminaires[i]
			if !s.initialised[l.ID] {
				continue
			}
			for {
				cand := uint32(s.rng.Intn(0xFFFFFF + 1))
				if !used[cand] {
					used[cand] = true
					l.RandomAddr = cand
					l.Withdrawn = false
					break
				}
			}
		}
		s.rngMu.Unlock()
		return Frame{}, false

	case SpecialSearchAddrH:
		s.searchAddr = (s.searchAddr & 0x00FFFF) | (uint32(param) << 16)
		return Frame{}, false

	case SpecialSearchAddrM:
		s.searchAddr = (s.searchAddr & 0xFF00FF) | (uint32(param) << 8)
		return Frame{}, false

	case SpecialSearchAddrL:
		s.searchAddr = (s.searchAddr & 0xFFFF00) | uint32(param)
		return Frame{}, false

	case SpecialCompare:
		if !inInit {
			return NewSilenceFrame(), true
		}
		hits := 0
		for i := range s.luminaires {
			l := &s.luminaires[i]
			if s.initialised[l.ID] && !l.Withdrawn && (l.RandomAddr&0xFFFFFF) <= s.searchAddr {
				hits++
			}
		}
		if hits == 0 {
			return NewSilenceFrame(), true
		}
		if hits > 1 {
			return NewCollisionFrame(), true
		}
		return NewBackwardFrame(DALIYes), true

	case SpecialWithdraw:
		if !inInit {
			return Frame{}, false
		}
		for i := range s.luminaires {
			l := &s.luminaires[i]
			if s.initialised[l.ID] && (l.RandomAddr&0xFFFFFF) == s.searchAddr {
				l.Withdrawn = true
			}
		}
		return Frame{}, false

	case SpecialProgramShortAddr:
		if !inInit {
			return Frame{}, false
		}
		for i := range s.luminaires {
			l := &s.luminaires[i]
			if s.initialised[l.ID] && !l.Withdrawn && (l.RandomAddr&0xFFFFFF) == s.searchAddr {
				if param == DALIMask {
					l.ShortAddr = -1
				} else if param&0x81 == 0x01 {
					l.ShortAddr = int(param >> 1)
				}
			}
		}
		return Frame{}, false

	case SpecialVerifyShortAddr:
		if param&0x81 != 0x01 {
			return NewSilenceFrame(), true
		}
		want := int(param >> 1)
		hits := 0
		for i := range s.luminaires {
			if s.luminaires[i].ShortAddr == want {
				hits++
			}
		}
		if hits == 0 {
			return NewSilenceFrame(), true
		}
		if hits > 1 {
			return NewCollisionFrame(), true
		}
		return NewBackwardFrame(DALIYes), true

	case SpecialQueryShortAddr:
		if !inInit {
			return NewSilenceFrame(), true
		}
		hits := 0
		var ans byte = DALIMask
		for i := range s.luminaires {
			l := &s.luminaires[i]
			if s.initialised[l.ID] && !l.Withdrawn && (l.RandomAddr&0xFFFFFF) == s.searchAddr {
				hits++
				if l.ShortAddr >= 0 && l.ShortAddr <= 63 {
					ans = byte(l.ShortAddr<<1) | 1
				} else {
					ans = DALIMask
				}
			}
		}
		if hits == 0 {
			return NewSilenceFrame(), true
		}
		if hits > 1 {
			return NewCollisionFrame(), true
		}
		return NewBackwardFrame(ans), true

	case SpecialWriteMemoryLoc:
		return NewSilenceFrame(), true

	default:
		return Frame{}, false
	}
}

func (s *Server) execDevice24(d DecodedDevice24) (Frame, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !d.IsCommand {
		return Frame{}, false
	}
	match := d.AddrKind == "broadcast" ||
		(d.AddrKind == "short" && s.device.ShortAddr == d.AddrValue) ||
		(d.AddrKind == "unaddressed" && s.device.ShortAddr < 0)
	if !match {
		if d.IsQuery {
			return NewSilenceFrame(), true
		}
		return Frame{}, false
	}
	if d.InstanceByte != DevInstDevice {
		if d.IsQuery {
			return NewSilenceFrame(), true
		}
		return Frame{}, false
	}
	switch d.Opcode {
	case DevCmdReset:
		s.device.ResetState = true
		s.device.PowerCycleSeen = false
		return Frame{}, false
	case DevCmdResetPowerCycleSeen:
		s.device.PowerCycleSeen = false
		return Frame{}, false
	case DevCmdSetShortAddress:
		if s.device.DTR0 == DALIMask {
			s.device.ShortAddr = -1
		} else if s.device.DTR0 < 64 {
			s.device.ShortAddr = int(s.device.DTR0)
		}
		return Frame{}, false
	case DevCmdQueryDeviceStatus:
		return NewBackwardFrame(s.device.statusByte()), true
	case DevCmdQueryAppCtrlError:
		if s.device.AppCtrlError {
			return NewBackwardFrame(DALIMask), true
		}
		return NewSilenceFrame(), true
	case DevCmdQueryInputDeviceError:
		if s.device.InputError {
			return NewBackwardFrame(DALIMask), true
		}
		return NewSilenceFrame(), true
	case DevCmdQueryMissingShortAddr:
		if s.device.ShortAddr < 0 {
			return NewBackwardFrame(DALIYes), true
		}
		return NewSilenceFrame(), true
	case DevCmdQueryVersionNumber:
		return NewBackwardFrame(s.device.Version), true
	case DevCmdQueryNumberOfInstances:
		return NewBackwardFrame(s.device.NumberOfInstances), true
	case DevCmdQueryContentDTR0:
		return NewBackwardFrame(s.device.DTR0), true
	case DevCmdQueryContentDTR1:
		return NewBackwardFrame(s.device.DTR1), true
	case DevCmdQueryContentDTR2:
		return NewBackwardFrame(s.device.DTR2), true
	case DevCmdQueryRandomAddrH:
		return NewBackwardFrame(byte((s.device.RandomAddr >> 16) & 0xFF)), true
	case DevCmdQueryRandomAddrM:
		return NewBackwardFrame(byte((s.device.RandomAddr >> 8) & 0xFF)), true
	case DevCmdQueryRandomAddrL:
		return NewBackwardFrame(byte(s.device.RandomAddr & 0xFF)), true
	default:
		if d.IsQuery {
			return NewSilenceFrame(), true
		}
		return Frame{}, false
	}
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			rules := s.gov.GetConfig().SimRules
			if len(rules) == 0 {
				continue
			}
			changed := false
			s.mu.Lock()
			s.simTick++
			tick := s.simTick
			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				last := s.simLastRun[r.ID]
				if !last.IsZero() && now.Sub(last) < time.Duration(r.IntervalMs)*time.Millisecond {
					continue
				}
				s.simLastRun[r.ID] = now
				tgt := strings.TrimSpace(r.Target)
				if strings.HasPrefix(strings.ToLower(tgt), "fail:") {
					key := strings.TrimPrefix(strings.ToLower(tgt), "fail:")
					if idx := s.findLuminaireLocked(key); idx >= 0 {
						cur := 0.0
						if s.luminaires[idx].LampFailure {
							cur = 1.0
						}
						nv := core.EvalSimValue(r, cur, tick)
						s.luminaires[idx].LampFailure = nv >= 0.5
						s.luminaires[idx].LampOn = s.luminaires[idx].ActualLevel > 0 && !s.luminaires[idx].LampFailure
						changed = true
					}
					continue
				}
				if idx := s.findLuminaireLocked(tgt); idx >= 0 {
					l := &s.luminaires[idx]
					nv := core.EvalSimValue(r, float64(l.ActualLevel), tick)
					if nv < 0 {
						nv = 0
					} else if nv > 254 {
						nv = 254
					}
					l.ActualLevel = uint8(nv + 0.5)
					l.LampOn = l.ActualLevel > 0 && !l.LampFailure
					changed = true
				}
			}
			s.mu.Unlock()
			if changed {
				s.emitData(false)
			}
		}
	}
}

func (s *Server) findLuminaireLocked(key string) int {
	for i := range s.luminaires {
		if strings.EqualFold(s.luminaires[i].ID, key) || strconv.Itoa(s.luminaires[i].ShortAddr) == key {
			return i
		}
	}
	return -1
}

// --- Direct GUI / management mutation helpers ---

func (s *Server) UpsertLuminaire(l LuminaireState) {
	l.normalize()
	s.mu.Lock()
	idx := -1
	for i := range s.luminaires {
		if s.luminaires[i].ID == l.ID {
			idx = i
			break
		}
	}
	if idx >= 0 {
		s.luminaires[idx] = l
	} else {
		s.luminaires = append(s.luminaires, l)
	}
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) DeleteLuminaire(id string) {
	s.mu.Lock()
	out := s.luminaires[:0]
	for _, l := range s.luminaires {
		if l.ID != id {
			out = append(out, l)
		}
	}
	s.luminaires = append([]LuminaireState(nil), out...)
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) SetLuminaireLevel(id string, level int) {
	if level < 0 {
		level = 0
	} else if level > 254 {
		level = 254
	}
	s.mu.Lock()
	if idx := s.findLuminaireLocked(id); idx >= 0 {
		l := &s.luminaires[idx]
		l.ActualLevel = uint8(level)
		if level > 0 {
			l.LastActiveLevel = uint8(level)
		}
		l.LampOn = l.ActualLevel > 0 && !l.LampFailure
	}
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ToggleLampFailure(id string, failed bool) {
	s.mu.Lock()
	if idx := s.findLuminaireLocked(id); idx >= 0 {
		s.luminaires[idx].LampFailure = failed
		s.luminaires[idx].LampOn = s.luminaires[idx].ActualLevel > 0 && !failed
	}
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) SetLuminaireGroup(id string, group int, member bool) {
	s.mu.Lock()
	if idx := s.findLuminaireLocked(id); idx >= 0 {
		if member {
			s.luminaires[idx].addGroup(group)
		} else {
			s.luminaires[idx].removeGroup(group)
		}
	}
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) SetLuminaireScene(id string, scene int, level int) {
	if scene < 0 || scene >= MaxScenes {
		return
	}
	if level < 0 {
		level = 0
	} else if level > 255 {
		level = 255
	}
	s.mu.Lock()
	if idx := s.findLuminaireLocked(id); idx >= 0 {
		s.luminaires[idx].Scenes[scene] = level
	}
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) RandomiseAllAddresses() {
	s.mu.Lock()
	used := make(map[uint32]bool)
	s.rngMu.Lock()
	for i := range s.luminaires {
		for {
			v := uint32(s.rng.Intn(0xFFFFFF + 1))
			if !used[v] {
				used[v] = true
				s.luminaires[i].RandomAddr = v
				break
			}
		}
	}
	s.rngMu.Unlock()
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	views := make([]LuminaireView, len(s.luminaires))
	for i, l := range s.luminaires {
		views[i] = l.toView()
	}
	dev := s.device
	running := s.running
	inInit := !s.initUntil.IsZero() && time.Now().Before(s.initUntil)
	searchAddrHex := fmt.Sprintf("0x%06X", s.searchAddr&0xFFFFFF)
	s.mu.RUnlock()

	return map[string]any{
		"running":      running,
		"listenAddr":   s.ListenAddr(),
		"config":       cfg,
		"luminaires":   views,
		"device":       dev,
		"conns":        conns,
		"initMode":     inInit,
		"searchAddr":   searchAddrHex,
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
			"cmdCount":      s.cmdCount.Load(),
			"queryCount":    s.queryCount.Load(),
			"collisionCnt":  s.collisionCnt.Load(),
			"twiceDropCnt":  s.twiceDropCnt.Load(),
			"csErrCnt":      s.csErrCnt.Load(),
		},
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmitAt.Load() < 80 {
		return
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("dali2:server_data", s.SnapshotMap())
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		Peer:      s.ListenAddr(),
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if s.host == nil {
		return
	}
	rawHex := core.FormatHexBytes(raw)
	if isSerialBytes(raw) {
		rawHex = strings.TrimSpace(string(raw))
	}
	s.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func frameMetaForGov(f Frame) (fc, target string, queryOp byte) {
	if f.IsForward16() {
		d := DecodeGear16(f.Data[0], f.Data[1])
		fc = d.FC
		if d.IsSpecial {
			queryOp = f.Data[0]
			target = fmt.Sprintf("0x%02X", f.Data[1])
		} else {
			queryOp = f.Data[1]
			switch d.AddrKind {
			case GearAddrShort:
				target = strconv.Itoa(d.AddrValue)
			case GearAddrGroup:
				target = fmt.Sprintf("G%d", d.AddrValue)
			case GearAddrBroadcast:
				target = "BC"
			case GearAddrUnaddressed:
				target = "UNADDR"
			}
		}
		return fc, target, queryOp
	}
	if f.IsForward24() {
		d := DecodeDevice24(f.Data[0], f.Data[1], f.Data[2])
		return d.FC, strconv.Itoa(d.AddrValue), f.Data[2]
	}
	return "RAW", "", 0
}

func parseFaultByte(s string, def byte) byte {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if v, err := strconv.ParseUint(s[2:], 16, 8); err == nil {
			return byte(v)
		}
	}
	if v, err := strconv.ParseUint(s, 10, 8); err == nil {
		return byte(v)
	}
	if v, err := strconv.ParseUint(s, 16, 8); err == nil {
		return byte(v)
	}
	return def
}

func isSerialBytes(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	return raw[0] != TCPFrameSync && (raw[len(raw)-1] == '\n' || raw[len(raw)-1] == '\r')
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func sleepCancelable(d time.Duration, stopCh <-chan struct{}) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stopCh:
	case <-t.C:
	}
}
