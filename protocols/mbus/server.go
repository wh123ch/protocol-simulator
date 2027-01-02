package mbus

import (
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
)

type slaveLinkState struct {
	selected bool
	hasFCB   bool
	lastFCB  bool
	lastResp []byte
}

// Server simulates one or more wired M-Bus slave meters over serial or transparent TCP.
type Server struct {
	host       core.Host
	gov        *core.ServerGov
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu         sync.RWMutex
	cfg        ServerConfig
	meters     []MeterConfig
	linkState  map[string]*slaveLinkState // keyed by meter.ID
	running    bool
	ln         net.Listener
	serialPort io.ReadWriteCloser
	conns      map[string]net.Conn
	stopCh     chan struct{}
	wg         sync.WaitGroup
	simVals    map[string]float64
	simTick    uint64

	broadcastCnt    atomic.Uint64
	addrMismatchCnt atomic.Uint64
	csErrCnt        atomic.Uint64
	collisionCnt    atomic.Uint64
	lastEmitAt      atomic.Int64
}

// NewServer constructs an M-Bus slave server initialized with default Heat & Water meters.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		openStream: core.OpenSerial,
		cfg:        cfg,
		meters:     DefaultMeters(),
		linkState:  make(map[string]*slaveLinkState),
		conns:      make(map[string]net.Conn),
		simVals:    make(map[string]float64),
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
	s.meters = cloneMeters(fc.Meters)
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ExportFileConfig() ServerFileConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	return ServerFileConfig{
		Version: 1,
		Server:  cfg,
		Meters:  cloneMeters(s.meters),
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

func (s *Server) UpsertMeter(m MeterConfig) {
	s.mu.Lock()
	normalizeMeter(&m, len(s.meters))
	found := false
	for i := range s.meters {
		if s.meters[i].ID == m.ID {
			s.meters[i] = m
			found = true
			break
		}
	}
	if !found {
		s.meters = append(s.meters, m)
	}
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) DeleteMeter(id string) {
	s.mu.Lock()
	out := s.meters[:0]
	for _, m := range s.meters {
		if m.ID != id {
			out = append(out, m)
		}
	}
	s.meters = out
	delete(s.linkState, id)
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.broadcastCnt.Store(0)
	s.addrMismatchCnt.Store(0)
	s.csErrCnt.Store(0)
	s.collisionCnt.Store(0)
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cfg.Transport == TransportSerial {
		return fmt.Sprintf("serial://%s (%s, %d meters)", s.cfg.PortName, core.FormatSerialSummary(s.cfg.SerialConfig), len(s.meters))
	}
	if s.ln != nil {
		return fmt.Sprintf("tcp://%s (M-Bus FT1.2/TCP, %d meters)", s.ln.Addr().String(), len(s.meters))
	}
	return fmt.Sprintf("tcp://%s:%d (M-Bus FT1.2/TCP, %d meters)", s.cfg.Host, s.cfg.Port, len(s.meters))
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("M-Bus 服务端已在运行", "M-Bus server is already running"))
	}
	openFn := s.openStream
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
		s.linkState = make(map[string]*slaveLinkState)
		s.wg.Add(2)
		go s.serialLoop(port, stopCh)
		go s.simLoop(stopCh)
		s.mu.Unlock()

		s.gov.MarkStarted()
		s.logSys("START", fmt.Sprintf(core.Tr("M-Bus 从站串口已启动: %s (%s, %d 块表计)", "M-Bus slave serial started: %s (%s, %d meters)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), s.meterCount()), false)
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
	s.linkState = make(map[string]*slaveLinkState)
	s.wg.Add(2)
	go s.acceptLoop(ln, stopCh)
	go s.simLoop(stopCh)
	s.mu.Unlock()

	s.gov.MarkStarted()
	s.logSys("START", fmt.Sprintf(core.Tr("M-Bus 从站 TCP 网关已监听: %s (FT 1.2/TCP, %d 块表计)", "M-Bus slave TCP gateway listening: %s (FT 1.2/TCP, %d meters)"), ln.Addr().String(), s.meterCount()), false)
	s.emitData(true)
	return nil
}

func (s *Server) meterCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.meters)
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
	s.logSys("STOP", core.Tr("M-Bus 从站服务端已停止", "M-Bus slave server stopped"), false)
	if s.host != nil {
		s.host.NotifyStopped(core.Tr("M-Bus 服务端已停止", "M-Bus server stopped"))
	}
	s.emitData(true)
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if !running {
				return
			}
			select {
			case <-stopCh:
				return
			default:
			}
			s.logSys("ERROR", fmt.Sprintf(core.Tr("接收连接异常: %v", "Accept error: %v"), err), true)
			continue
		}
		if ok, reason := s.gov.CheckTCPAccept(conn.RemoteAddr().String()); !ok {
			s.logSys("REJECT", fmt.Sprintf(core.Tr("拒绝主站连接 %s: %s", "Rejected master %s: %s"), conn.RemoteAddr().String(), reason), true)
			_ = conn.Close()
			continue
		}
		connID := fmt.Sprintf("tcp-%s-%d", conn.RemoteAddr().String(), time.Now().UnixNano())
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[connID] = conn
		s.mu.Unlock()

		s.gov.RegisterConn(connID, conn.RemoteAddr().String(), "M-Bus FT1.2/TCP", func() {
			_ = conn.Close()
		})
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("主站已连接: %s", "Master connected: %s"), conn.RemoteAddr().String()), false)
		s.emitData(true)

		s.wg.Add(1)
		go s.handleConn(connID, conn, stopCh)
	}
}

func (s *Server) handleConn(connID string, conn net.Conn, stopCh <-chan struct{}) {
	var writeMu sync.Mutex
	peer := conn.RemoteAddr().String()
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, connID)
		s.mu.Unlock()
		s.gov.UnregisterConn(connID)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("主站已断开: %s", "Master disconnected: %s"), peer), false)
		s.emitData(true)
		s.wg.Done()
	}()

	send := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, err := conn.Write(b)
		_ = conn.SetWriteDeadline(time.Time{})
		return err
	}
	closeFn := func() { _ = conn.Close() }

	tmp := make([]byte, 512)
	var buf []byte
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			for len(buf) > 0 {
				raw, consumed, ferr, needMore := ExtractFrame(buf)
				if needMore {
					break
				}
				buf = buf[consumed:]
				if ferr != nil {
					if errors.Is(ferr, ErrFrameChecksum) || errors.Is(ferr, ErrFrameStop) {
						s.csErrCnt.Add(1)
						s.gov.IncRx(len(raw))
						s.gov.IncError()
						s.gov.TouchConn(connID, len(raw), 0, true)
						s.logFrame(core.DirRX, peer, raw)
					}
					continue
				}
				s.processIncomingFrame(connID, peer, raw, send, closeFn)
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) serialLoop(port io.ReadWriteCloser, stopCh <-chan struct{}) {
	defer s.wg.Done()
	sr := core.NewSerialFrameReader(port)
	defer sr.Close()

	var writeMu sync.Mutex
	s.mu.RLock()
	peer := "serial://" + s.cfg.PortName
	s.mu.RUnlock()

	send := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err := port.Write(b)
		return err
	}
	closeFn := func() { _ = port.Close() }

	for {
		var frameErr error
		raw, err := sr.ReadFrame(stopCh, 0, func(buf []byte) ([]byte, int) {
			fr, consumed, ferr, needMore := ExtractFrame(buf)
			if needMore {
				return nil, 0
			}
			frameErr = ferr
			if ferr != nil {
				if errors.Is(ferr, ErrFrameChecksum) || errors.Is(ferr, ErrFrameStop) {
					return fr, consumed
				}
				// Noise byte: advance past it without losing trailing valid frames.
				return nil, consumed
			}
			return fr, consumed
		})
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.logSys("ERROR", fmt.Sprintf(core.Tr("串口读取异常: %v", "Serial read error: %v"), err), true)
			return
		}
		if frameErr != nil {
			s.csErrCnt.Add(1)
			s.gov.IncRx(len(raw))
			s.gov.IncError()
			s.logFrame(core.DirRX, peer, raw)
			continue
		}
		s.processIncomingFrame("", peer, raw, send, closeFn)
	}
}

func (s *Server) processIncomingFrame(connID, peer string, raw []byte, send func([]byte) error, closeFn func()) {
	f, err := DecodeFrame(raw)
	if err != nil {
		s.csErrCnt.Add(1)
		s.gov.IncRx(len(raw))
		s.gov.IncError()
		if connID != "" {
			s.gov.TouchConn(connID, len(raw), 0, true)
		}
		s.logFrame(core.DirRX, peer, raw)
		return
	}
	s.gov.IncRx(len(raw))
	if connID != "" {
		s.gov.TouchConn(connID, len(raw), 0, false)
	}
	s.logFrame(core.DirRX, peer, raw)

	if f.Kind == FrameACK || !f.IsMaster() {
		return
	}

	op := CFieldOp(f.Control)
	ciOp := ""
	if f.Kind == FrameControl || f.Kind == FrameLong {
		ciOp = fmt.Sprintf("CI%02X", f.CI)
	}
	if s.gov.IsOpDisabled(op) || (ciOp != "" && s.gov.IsOpDisabled(ciOp)) {
		s.gov.IncDropped()
		s.emitData(false)
		return
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}

	target := fmt.Sprintf("%d", f.Address)
	var fault *core.FaultOutcome
	if ciOp != "" {
		if fo, ok := s.gov.MatchFault(ciOp, target); ok {
			fault = &fo
		}
	}
	if fault == nil {
		if fo, ok := s.gov.MatchFault(op, target); ok {
			fault = &fo
		}
	}
	if fault != nil {
		switch fault.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.emitData(false)
			return
		case core.FaultDisconnect:
			s.logSys("FAULT", core.Tr("故障注入: 主动断开连接", "Fault injection: force disconnect"), true)
			closeFn()
			return
		case core.FaultDelay:
			if fault.Delay > 0 {
				time.Sleep(fault.Delay)
			}
		case core.FaultErrorCode:
			code := parseErrCode(fault.ErrorCode)
			resp, rerr := EncodeLongFrame(MakeSecondaryCtrl(false, false), f.Address, CIErrorGeneral, []byte{code})
			if rerr == nil {
				s.sendResponse(connID, peer, resp, send)
			}
			return
		}
	}

	resp := s.handleMasterFrame(f)
	if len(resp) == 0 {
		s.emitData(false)
		return
	}
	if fault != nil {
		if fault.Action == core.FaultCorruptChecksum && len(resp) >= 2 {
			resp = core.ApplyFrameFault(fault.Action, resp, len(resp)-2)
		} else if fault.Action == core.FaultTruncate && len(resp) > 1 {
			resp = core.ApplyFrameFault(fault.Action, resp)
		}
	}
	s.sendResponse(connID, peer, resp, send)
}

func (s *Server) sendResponse(connID, peer string, resp []byte, send func([]byte) error) {
	if err := send(resp); err != nil {
		s.gov.IncError()
		if connID != "" {
			s.gov.TouchConn(connID, 0, 0, true)
		}
		return
	}
	s.gov.IncTx(len(resp))
	if connID != "" {
		s.gov.TouchConn(connID, 0, len(resp), false)
	}
	s.logFrame(core.DirTX, peer, resp)
	s.emitData(false)
}

func parseErrCode(s string) byte {
	t := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(s), "0x"))
	if t == "" {
		return ErrCodeAppBusy
	}
	v, err := strconv.ParseUint(t, 16, 8)
	if err != nil {
		v, err = strconv.ParseUint(t, 10, 8)
		if err != nil {
			return ErrCodeAppBusy
		}
	}
	return byte(v)
}

func (s *Server) stateOfLocked(id string) *slaveLinkState {
	st, ok := s.linkState[id]
	if !ok {
		st = &slaveLinkState{}
		s.linkState[id] = st
	}
	return st
}

// handleMasterFrame routes a master M-Bus frame to the addressed slave(s).
func (s *Server) handleMasterFrame(f Frame) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	op := CFieldOp(f.Control)
	addr := f.Address

	// Secondary address selection (SND_UD to A=0xFD with CI=0x52/0x56).
	if op == "SND_UD" && (f.CI == CISelectSlave || f.CI == CISelectMSB) {
		if len(f.Data) != 8 {
			resp, _ := EncodeLongFrame(MakeSecondaryCtrl(false, false), addr, CIErrorGeneral, []byte{ErrCodePrematureEnd})
			return resp
		}
		var matched []int
		for i := range s.meters {
			st := s.stateOfLocked(s.meters[i].ID)
			idb, err := BuildSecondaryBytes(s.meters[i].ID, s.meters[i].Manufacturer, s.meters[i].Version, s.meters[i].Medium)
			if err == nil && MatchesSecondaryMask(idb, f.Data) {
				st.selected = true
				matched = append(matched, i)
			} else {
				st.selected = false
			}
		}
		if len(matched) == 1 {
			return EncodeACK()
		}
		if len(matched) > 1 {
			s.collisionCnt.Add(1)
			return append([]byte(nil), SimulatedCollisionBytes...)
		}
		s.addrMismatchCnt.Add(1)
		return nil
	}

	// Broadcast handling.
	isBroadcastNoReply := addr == AddrBroadcastNoReply
	isBroadcastReply := addr == AddrBroadcastReply
	if isBroadcastNoReply || isBroadcastReply {
		s.broadcastCnt.Add(1)
		if op == "SND_NKE" {
			for i := range s.meters {
				st := s.stateOfLocked(s.meters[i].ID)
				st.selected = false
				st.hasFCB = false
				st.lastResp = nil
			}
			if isBroadcastReply && len(s.meters) == 1 {
				return EncodeACK()
			}
			if isBroadcastReply && len(s.meters) > 1 {
				s.collisionCnt.Add(1)
				return append([]byte(nil), SimulatedCollisionBytes...)
			}
			return nil
		}
		if isBroadcastNoReply {
			if op == "SND_UD" && f.CI == CIAppReset {
				for i := range s.meters {
					s.meters[i].AccessNo = 0
					st := s.stateOfLocked(s.meters[i].ID)
					st.hasFCB = false
					st.lastResp = nil
				}
			}
			return nil
		}
		// Broadcast with reply (0xFE): collision if >1 meter.
		if len(s.meters) == 0 {
			return nil
		}
		if len(s.meters) > 1 {
			s.collisionCnt.Add(1)
			return append([]byte(nil), SimulatedCollisionBytes...)
		}
		return s.dispatchToMeterLocked(0, f)
	}

	// Secondary addressed operation (A=0xFD).
	if addr == AddrSecondary {
		if op == "SND_NKE" {
			anySel := false
			for i := range s.meters {
				st := s.stateOfLocked(s.meters[i].ID)
				if st.selected {
					anySel = true
					st.selected = false
					st.hasFCB = false
					st.lastResp = nil
				}
			}
			if anySel {
				return EncodeACK()
			}
			return nil
		}
		var sel []int
		for i := range s.meters {
			if s.stateOfLocked(s.meters[i].ID).selected {
				sel = append(sel, i)
			}
		}
		if len(sel) == 0 {
			s.addrMismatchCnt.Add(1)
			return nil
		}
		if len(sel) > 1 {
			s.collisionCnt.Add(1)
			return append([]byte(nil), SimulatedCollisionBytes...)
		}
		return s.dispatchToMeterLocked(sel[0], f)
	}

	// Primary addressed operation (0..250).
	var found []int
	for i := range s.meters {
		if s.meters[i].PrimaryAddr == addr {
			found = append(found, i)
		}
	}
	if len(found) == 0 {
		s.addrMismatchCnt.Add(1)
		return nil
	}
	if len(found) > 1 {
		s.collisionCnt.Add(1)
		return append([]byte(nil), SimulatedCollisionBytes...)
	}
	return s.dispatchToMeterLocked(found[0], f)
}

func (s *Server) dispatchToMeterLocked(idx int, f Frame) []byte {
	m := &s.meters[idx]
	st := s.stateOfLocked(m.ID)
	op := CFieldOp(f.Control)

	switch op {
	case "SND_NKE":
		st.hasFCB = false
		st.lastResp = nil
		st.selected = false
		return EncodeACK()

	case "REQ_UD2":
		if f.FCV() && st.hasFCB && f.FCB() == st.lastFCB && len(st.lastResp) > 0 {
			return append([]byte(nil), st.lastResp...)
		}
		if f.FCV() {
			st.hasFCB = true
			st.lastFCB = f.FCB()
		}
		m.AccessNo++
		resp, err := BuildVariableResponse(*m, m.Status != 0, false, time.Now())
		if err != nil {
			resp, _ = EncodeLongFrame(MakeSecondaryCtrl(false, false), m.PrimaryAddr, CIErrorGeneral, []byte{ErrCodeUnspecified})
		}
		st.lastResp = append([]byte(nil), resp...)
		return resp

	case "REQ_UD1":
		if f.FCV() && st.hasFCB && f.FCB() == st.lastFCB && len(st.lastResp) > 0 {
			return append([]byte(nil), st.lastResp...)
		}
		if f.FCV() {
			st.hasFCB = true
			st.lastFCB = f.FCB()
		}
		resp, _ := EncodeLongFrame(MakeSecondaryCtrl(m.Status != 0, false), m.PrimaryAddr, CIStatusAlarm, []byte{m.Status})
		st.lastResp = append([]byte(nil), resp...)
		return resp

	case "SND_UD":
		if f.FCV() {
			st.hasFCB = true
			st.lastFCB = f.FCB()
		}
		switch f.CI {
		case CIDataSend, CIDataSendMSB:
			if newAddr, ok := ParseSetPrimaryPayload(f.Data); ok {
				if newAddr > MaxPrimaryAddr {
					resp, _ := EncodeLongFrame(MakeSecondaryCtrl(false, false), m.PrimaryAddr, CIErrorGeneral, []byte{ErrCodeUnspecified})
					return resp
				}
				m.PrimaryAddr = newAddr
				return EncodeACK()
			}
			return EncodeACK()

		case CIAppReset:
			m.AccessNo = 0
			m.Status = 0
			st.hasFCB = false
			st.lastResp = nil
			return EncodeACK()

		case CISyncAction:
			return EncodeACK()

		default:
			if baud, ok := BaudFromCI(f.CI); ok {
				_ = baud
				return EncodeACK()
			}
			resp, _ := EncodeLongFrame(MakeSecondaryCtrl(false, false), m.PrimaryAddr, CIErrorGeneral, []byte{ErrCodeUnimplemented})
			return resp
		}

	default:
		resp, _ := EncodeLongFrame(MakeSecondaryCtrl(false, false), m.PrimaryAddr, CIErrorGeneral, []byte{ErrCodeUnspecified})
		return resp
	}
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)

	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			govCfg := s.gov.GetConfig()
			if len(govCfg.SimRules) == 0 {
				continue
			}
			s.mu.Lock()
			changed := false
			for _, rule := range govCfg.SimRules {
				if !rule.Enabled {
					continue
				}
				intv := time.Duration(rule.IntervalMs) * time.Millisecond
				if lt, ok := lastRun[rule.ID]; ok && now.Sub(lt) < intv {
					continue
				}
				lastRun[rule.ID] = now
				s.simTick++
				for i := range s.meters {
					m := &s.meters[i]
					for j := range m.Records {
						r := &m.Records[j]
						if r.DIF&DIFDataMask == 0xD || (r.VIF&VIFMask) == 0x6C || (r.VIF&VIFMask) == 0x6D {
							continue
						}
						if matchSimTarget(rule.Target, m.PrimaryAddr, r) {
							key := fmt.Sprintf("%d:%s", m.PrimaryAddr, r.ID)
							cur := s.simVals[key]
							if cur == 0 {
								cur = r.Value
							}
							next := core.EvalSimValue(rule, cur, s.simTick)
							s.simVals[key] = next
							r.Value = next
							changed = true
						}
					}
				}
			}
			s.mu.Unlock()
			if changed {
				s.emitData(false)
			}
		}
	}
}

func matchSimTarget(pattern string, primary uint8, r *MeterRecordConfig) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" || p == "*" {
		return true
	}
	candidates := []string{
		fmt.Sprintf("%d:%s", primary, r.ID),
		fmt.Sprintf("%d:%02x", primary, r.VIF),
		fmt.Sprintf("%d:0x%02x", primary, r.VIF),
		r.ID,
		r.Name,
	}
	for _, c := range candidates {
		if strings.ToLower(strings.TrimSpace(c)) == p {
			return true
		}
	}
	return false
}

// SnapshotMap returns a JSON-safe snapshot of server configuration, meters, connections, and stats.
func (s *Server) SnapshotMap() map[string]any {
	s.mu.RLock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	meters := make([]map[string]any, 0, len(s.meters))
	for _, m := range s.meters {
		st := s.linkState[m.ID]
		selected := st != nil && st.selected
		meters = append(meters, map[string]any{
			"id":           m.ID,
			"primaryAddr":  m.PrimaryAddr,
			"manufacturer": m.Manufacturer,
			"version":      m.Version,
			"medium":       m.Medium,
			"mediumName":   MediumName(m.Medium),
			"accessNo":     m.AccessNo,
			"status":       m.Status,
			"name":         m.Name,
			"secondaryHex": m.SecondaryHex(),
			"selected":     selected,
			"records":      append([]MeterRecordConfig(nil), m.Records...),
		})
	}
	running := s.running
	s.mu.RUnlock()

	gs, conns := s.gov.Snapshot(false)
	stats := map[string]any{
		"startedAt":       gs.StartedAt,
		"uptimeSec":       gs.UptimeSec,
		"activeConns":     gs.ActiveConns,
		"totalRx":         gs.TotalRx,
		"totalTx":         gs.TotalTx,
		"rxBytes":         gs.RxBytes,
		"txBytes":         gs.TxBytes,
		"totalErrors":     gs.TotalErrors,
		"droppedFrames":   gs.DroppedFrames,
		"rejectedConns":   gs.RejectedConns,
		"faultHits":       gs.FaultHits,
		"lastSummary":     gs.LastSummary,
		"broadcastCount":  s.broadcastCnt.Load(),
		"addrMismatchCnt": s.addrMismatchCnt.Load(),
		"csErrCount":      s.csErrCnt.Load(),
		"collisionCount":  s.collisionCnt.Load(),
	}
	return map[string]any{
		"running":    running,
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"stats":      stats,
		"conns":      conns,
		"meters":     meters,
	}
}

func (s *Server) logSys(fc, msg string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        fc,
		Summary:   msg,
		IsError:   isErr,
	})
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte) {
	sum, fc, fields, isErr := DescribeFrame(raw)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    core.FormatHexBytes(raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmitAt.Load() < 150 {
		return
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("mbus:data", s.SnapshotMap())
}
