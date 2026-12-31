package iec103

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type distTxState struct {
	active  bool
	fan     uint16
	recIdx  int
	chCursor int
}

type Server struct {
	host       core.Host
	gov        *core.ServerGov
	openSerial func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu              sync.RWMutex
	cfg             ServerConfig
	signals         []SignalEntry
	measGroups      []MeasGroupEntry
	generics        []GenericEntry
	disturbances    []DisturbanceRecord
	running         bool
	ln              net.Listener
	serialPort      io.ReadWriteCloser
	conns           map[string]net.Conn
	stopCh          chan struct{}
	wg              sync.WaitGroup
	expectedFCB     bool
	linkUp          bool
	firstReset      bool
	lastResp        []byte
	class1          [][]byte
	class2          [][]byte
	measCursor      int
	clockOffset     time.Duration
	clockSynced     bool
	lastSync        string
	pendingGenWrite []GenericDataSet
	dist            distTxState
	simVals         map[string]float64
	simTick         uint64

	broadcastCnt    atomic.Uint64
	addrMismatchCnt atomic.Uint64
	csErrCnt        atomic.Uint64
	spontCnt        atomic.Uint64
	lastEmitAt      atomic.Int64
	rngMu           sync.Mutex
	rng             *rand.Rand
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:         host,
		gov:          core.NewServerGov(cfg.Governance),
		openSerial:   core.OpenSerial,
		cfg:          cfg,
		signals:      DefaultSignals(),
		measGroups:   DefaultMeasGroups(),
		generics:     DefaultGenericEntries(),
		disturbances: DefaultDisturbances(),
		conns:        make(map[string]net.Conn),
		firstReset:   true,
		simVals:      make(map[string]float64),
		rng:          rand.New(rand.NewSource(time.Now().UnixNano())),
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
		cfg.Transport = s.cfg.Transport
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.SerialConfig = s.cfg.SerialConfig
	}
	s.cfg = cfg
	s.mu.Unlock()
	s.emitData(true)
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
	s.signals = cloneSignals(fc.Signals)
	s.measGroups = cloneMeasGroups(fc.MeasGroups)
	s.generics = cloneGenerics(fc.Generics)
	s.disturbances = cloneDisturbances(fc.Disturbances)
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ExportFileConfig() ServerFileConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	return ServerFileConfig{
		Version:      1,
		Server:       cfg,
		Signals:      cloneSignals(s.signals),
		MeasGroups:   cloneMeasGroups(s.measGroups),
		Generics:     cloneGenerics(s.generics),
		Disturbances: cloneDisturbances(s.disturbances),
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
	s.broadcastCnt.Store(0)
	s.addrMismatchCnt.Store(0)
	s.csErrCnt.Store(0)
	s.spontCnt.Store(0)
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
		return fmt.Sprintf("serial://%s (%s, A=%d)", s.cfg.PortName, core.FormatSerialSummary(s.cfg.SerialConfig), s.cfg.LinkAddr)
	}
	if s.ln != nil {
		return fmt.Sprintf("tcp://%s (FT1.2/TCP, A=%d)", s.ln.Addr().String(), s.cfg.LinkAddr)
	}
	return fmt.Sprintf("tcp://%s:%d (FT1.2/TCP, A=%d)", s.cfg.Host, s.cfg.Port, s.cfg.LinkAddr)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("IEC103 服务端已在运行", "IEC103 server is already running"))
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
		s.expectedFCB = true
		s.linkUp = false
		s.firstReset = true
		s.lastResp = nil
		s.class1 = nil
		s.class2 = nil
		s.pendingGenWrite = nil
		s.dist = distTxState{}
		s.wg.Add(2)
		go s.serialLoop(port, stopCh)
		go s.simLoop(stopCh)
		s.mu.Unlock()

		s.gov.MarkStarted()
		s.logSys("START", fmt.Sprintf(core.Tr("IEC103 保护装置串口已启动: %s (%s, A=%d, FUN=%d)", "IEC103 relay serial started: %s (%s, A=%d, FUN=%d)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.LinkAddr, cfg.MainFun), false)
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
	s.expectedFCB = true
	s.linkUp = false
	s.firstReset = true
	s.lastResp = nil
	s.class1 = nil
	s.class2 = nil
	s.pendingGenWrite = nil
	s.dist = distTxState{}
	s.wg.Add(2)
	go s.acceptLoop(ln, stopCh)
	go s.simLoop(stopCh)
	s.mu.Unlock()

	s.gov.MarkStarted()
	s.logSys("START", fmt.Sprintf(core.Tr("IEC103 保护装置 TCP 已监听: %s (FT 1.2 over TCP, A=%d, FUN=%d)", "IEC103 relay TCP listening: %s (FT 1.2 over TCP, A=%d, FUN=%d)"), ln.Addr().String(), cfg.LinkAddr, cfg.MainFun), false)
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
	s.linkUp = false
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
	s.logSys("STOP", core.Tr("IEC103 保护装置服务端已停止", "IEC103 relay server stopped"), false)
	if s.host != nil {
		s.host.NotifyStopped(core.Tr("IEC103 服务端已停止", "IEC103 server stopped"))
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

		s.gov.RegisterConn(connID, conn.RemoteAddr().String(), "FT1.2/TCP", func() {
			_ = conn.Close()
		})
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("监控主站已连接: %s", "Master connected: %s"), conn.RemoteAddr().String()), false)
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
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("监控主站已断开: %s", "Master disconnected: %s"), peer), false)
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
				raw, consumed, ferr, needMore := ExtractFT12Frame(buf)
				if needMore {
					break
				}
				buf = buf[consumed:]
				if ferr != nil {
					if errors.Is(ferr, ErrFT12Checksum) || errors.Is(ferr, ErrFT12Stop) {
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

	tmp := make([]byte, 512)
	var buf []byte
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		n, err := port.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			for len(buf) > 0 {
				raw, consumed, ferr, needMore := ExtractFT12Frame(buf)
				if needMore {
					break
				}
				buf = buf[consumed:]
				if ferr != nil {
					if errors.Is(ferr, ErrFT12Checksum) || errors.Is(ferr, ErrFT12Stop) {
						s.csErrCnt.Add(1)
						s.gov.IncRx(len(raw))
						s.gov.IncError()
						s.logFrame(core.DirRX, peer, raw)
					}
					continue
				}
				s.processIncomingFrame("", peer, raw, send, closeFn)
			}
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.logSys("ERROR", fmt.Sprintf(core.Tr("串口读取异常: %v", "Serial read error: %v"), err), true)
			return
		}
	}
}

func (s *Server) processIncomingFrame(connID, peer string, raw []byte, send func([]byte) error, closeFn func()) {
	f, err := DecodeFT12Frame(raw)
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

	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	if f.Kind == FT12KindSingleChar {
		return
	}
	isBroadcast := f.LinkAddr == BroadcastLinkAddr
	if !isBroadcast && f.LinkAddr != cfg.LinkAddr {
		s.addrMismatchCnt.Add(1)
		s.emitData(false)
		return
	}
	if !f.PRM {
		return
	}

	op := fmt.Sprintf("FC%d", f.FC)
	var asduType uint8
	if f.Kind == FT12KindVariable && len(f.ASDU) >= ASDUHeaderSize {
		asduType = f.ASDU[0]
		op = fmt.Sprintf("T%d", asduType)
	}
	target := fmt.Sprintf("%d", f.LinkAddr)
	if s.gov.IsOpDisabled(fmt.Sprintf("FC%d", f.FC)) || (asduType > 0 && s.gov.IsOpDisabled(op)) {
		s.gov.IncDropped()
		s.emitData(false)
		return
	}

	// Global response delay + fault rule check
	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	var fault *core.FaultOutcome
	if fo, ok := s.gov.MatchFault(op, target); ok {
		fault = &fo
	} else if asduType > 0 {
		if fo, ok := s.gov.MatchFault(fmt.Sprintf("FC%d", f.FC), target); ok {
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
			if f.FC == FCUserDataConfirmed && asduType > 0 {
				s.handleForcedError(connID, peer, f, asduType, fault.ErrorCode, send)
				return
			}
		}
	}

	resp := s.handlePrimaryFrame(f, isBroadcast, fault)
	if len(resp) == 0 {
		s.emitData(false)
		return
	}
	if fault != nil {
		if fault.Action == core.FaultCorruptChecksum && len(resp) >= 2 {
			resp = core.ApplyFrameFault(fault.Action, resp, len(resp)-2)
		} else if fault.Action == core.FaultTruncate && len(resp) > 2 {
			resp = core.ApplyFrameFault(fault.Action, resp)
		}
	}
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

func (s *Server) handleForcedError(connID, peer string, f FT12Frame, asduType uint8, errCode string, send func([]byte) error) {
	s.mu.Lock()
	if f.FCVOrDFC {
		s.expectedFCB = !s.expectedFCB
	}
	cfg := s.cfg
	var rii uint8
	if a, err := DecodeASDU(f.ASDU, nil); err == nil {
		switch b := a.Body.(type) {
		case GeneralCommandBody:
			rii = b.RII
			s.enqueueClass1Locked(NewASDU(CauseCommandNack, cfg.CommonAddress, a.FUN, a.INF, TimeTaggedBody{DPI: b.DCO, Time: s.nowLocked(), SIN: rii}))
		case GenericCommandBody:
			rii = b.RII
			s.enqueueClass1Locked(NewASDU(CauseGenericReadInvalid, cfg.CommonAddress, FunGeneric, a.INF, GenericDataBody{RII: rii}))
		case GenericDataBody:
			rii = b.RII
			s.enqueueClass1Locked(NewASDU(CauseGenericWriteNack, cfg.CommonAddress, FunGeneric, a.INF, GenericDataBody{RII: rii}))
		default:
			_ = errCode
		}
	}
	resp := EncodeFixedFrame(MakeCtrlSecondary(len(s.class1) > 0, false, FCACK), cfg.LinkAddr)
	s.lastResp = append([]byte(nil), resp...)
	s.mu.Unlock()
	if err := send(resp); err == nil {
		s.gov.IncTx(len(resp))
		if connID != "" {
			s.gov.TouchConn(connID, 0, len(resp), false)
		}
		s.logFrame(core.DirTX, peer, resp)
	}
	s.emitData(false)
}

func (s *Server) handlePrimaryFrame(f FT12Frame, isBroadcast bool, _ *core.FaultOutcome) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.cfg

	if isBroadcast || f.FC == FCUserDataNoReply {
		s.broadcastCnt.Add(1)
		if f.Kind == FT12KindVariable && len(f.ASDU) >= ASDUHeaderSize {
			s.handleUserDataLocked(f.ASDU, true)
		}
		return nil
	}

	switch f.FC {
	case FCResetRemoteLink:
		s.class1 = nil
		s.class2 = nil
		s.pendingGenWrite = nil
		s.dist = distTxState{}
		s.expectedFCB = true
		s.linkUp = true
		s.lastResp = nil
		sw := pad4(cfg.Software)
		idBody := NewIdentificationBody(cfg.COL, cfg.Vendor, sw)
		s.enqueueClass1Locked(NewASDU(CauseResetCU, cfg.CommonAddress, cfg.MainFun, InfResetCU, idBody))
		if s.firstReset {
			s.firstReset = false
			s.enqueueClass1Locked(NewASDU(CausePowerOn, cfg.CommonAddress, cfg.MainFun, InfPowerOn, idBody))
		}
		resp := EncodeFixedFrame(MakeCtrlSecondary(len(s.class1) > 0, false, FCACK), cfg.LinkAddr)
		s.lastResp = append([]byte(nil), resp...)
		return resp

	case FCResetFCB:
		s.expectedFCB = true
		s.lastResp = nil
		sw := pad4(cfg.Software)
		idBody := NewIdentificationBody(cfg.COL, cfg.Vendor, sw)
		s.prependClass1Locked(NewASDU(CauseResetFCB, cfg.CommonAddress, cfg.MainFun, InfResetFCB, idBody))
		resp := EncodeFixedFrame(MakeCtrlSecondary(len(s.class1) > 0, false, FCACK), cfg.LinkAddr)
		s.lastResp = append([]byte(nil), resp...)
		return resp

	case FCRequestLinkStatus:
		return EncodeFixedFrame(MakeCtrlSecondary(len(s.class1) > 0, false, FCStatusOfLink), cfg.LinkAddr)

	case FCUserDataConfirmed:
		if f.FCVOrDFC && f.FCBOrACD != s.expectedFCB && len(s.lastResp) > 0 {
			return append([]byte(nil), s.lastResp...)
		}
		if f.FCVOrDFC {
			s.expectedFCB = !s.expectedFCB
		}
		if f.Kind == FT12KindVariable && len(f.ASDU) >= ASDUHeaderSize {
			s.handleUserDataLocked(f.ASDU, false)
		}
		acd := len(s.class1) > 0
		var resp []byte
		if !acd && cfg.UseSingleCharAck {
			resp = EncodeSingleCharACK()
		} else {
			resp = EncodeFixedFrame(MakeCtrlSecondary(acd, false, FCACK), cfg.LinkAddr)
		}
		s.lastResp = append([]byte(nil), resp...)
		return resp

	case FCRequestClass1:
		if f.FCVOrDFC && f.FCBOrACD != s.expectedFCB && len(s.lastResp) > 0 {
			return append([]byte(nil), s.lastResp...)
		}
		if f.FCVOrDFC {
			s.expectedFCB = !s.expectedFCB
		}
		if len(s.class1) == 0 {
			var resp []byte
			if cfg.UseSingleCharAck {
				resp = EncodeSingleCharACK()
			} else {
				resp = EncodeFixedFrame(MakeCtrlSecondary(false, false, FCRespNoData), cfg.LinkAddr)
			}
			s.lastResp = append([]byte(nil), resp...)
			return resp
		}
		asdu := s.class1[0]
		s.class1 = s.class1[1:]
		acd := len(s.class1) > 0
		resp, err := EncodeVarFrame(MakeCtrlSecondary(acd, false, FCRespUserData), cfg.LinkAddr, asdu)
		if err != nil {
			resp = EncodeFixedFrame(MakeCtrlSecondary(acd, false, FCRespNoData), cfg.LinkAddr)
		}
		s.lastResp = append([]byte(nil), resp...)
		return resp

	case FCRequestClass2:
		if f.FCVOrDFC && f.FCBOrACD != s.expectedFCB && len(s.lastResp) > 0 {
			return append([]byte(nil), s.lastResp...)
		}
		if f.FCVOrDFC {
			s.expectedFCB = !s.expectedFCB
		}
		var asdu []byte
		if len(s.class2) > 0 {
			asdu = s.class2[0]
			s.class2 = s.class2[1:]
		} else if len(s.measGroups) > 0 {
			mg := s.measGroups[s.measCursor%len(s.measGroups)]
			s.measCursor++
			asdu = encodeMeasGroupASDU(cfg.CommonAddress, mg)
		}
		acd := len(s.class1) > 0
		if len(asdu) == 0 {
			var resp []byte
			if !acd && cfg.UseSingleCharAck {
				resp = EncodeSingleCharACK()
			} else {
				resp = EncodeFixedFrame(MakeCtrlSecondary(acd, false, FCRespNoData), cfg.LinkAddr)
			}
			s.lastResp = append([]byte(nil), resp...)
			return resp
		}
		resp, err := EncodeVarFrame(MakeCtrlSecondary(acd, false, FCRespUserData), cfg.LinkAddr, asdu)
		if err != nil {
			resp = EncodeFixedFrame(MakeCtrlSecondary(acd, false, FCRespNoData), cfg.LinkAddr)
		}
		s.lastResp = append([]byte(nil), resp...)
		return resp

	default:
		if f.FCVOrDFC {
			s.expectedFCB = !s.expectedFCB
		}
		resp := EncodeFixedFrame(MakeCtrlSecondary(len(s.class1) > 0, false, FCNotImplemented), cfg.LinkAddr)
		s.lastResp = append([]byte(nil), resp...)
		return resp
	}
}

func (s *Server) handleUserDataLocked(rawASDU []byte, broadcast bool) {
	a, err := DecodeASDU(rawASDU, time.Local)
	if err != nil {
		return
	}
	if a.CA != s.cfg.CommonAddress && a.CA != CAGlobal {
		return
	}
	ca := s.cfg.CommonAddress

	switch b := a.Body.(type) {
	case TimeSyncBody:
		now := time.Now()
		if b.Time.Invalid || b.Time.Time.IsZero() || b.Time.Time.Year() < 1970 || b.Time.Time.Year() > 2069 {
			if !broadcast {
				ts := s.nowLocked()
				ts.Invalid = true
				s.enqueueClass1Locked(NewASDU(CauseTimeSync, ca, FunGlobal, InfTimeSync, TimeSyncBody{Time: ts}))
			}
			return
		}
		s.clockOffset = b.Time.Time.Sub(now)
		s.clockSynced = true
		s.lastSync = b.Time.Time.Format("2006-01-02 15:04:05.000")
		if !broadcast {
			s.enqueueClass1Locked(NewASDU(CauseTimeSync, ca, FunGlobal, InfTimeSync, TimeSyncBody{Time: s.nowLocked()}))
		}

	case GIInitBody:
		// Abort any previously queued GI cycle messages (IEC 103 §7.4.3).
		s.dropPendingGILocked()
		now := s.nowLocked()
		for _, sig := range s.signals {
			if !sig.InGI {
				continue
			}
			if sig.TypeID == TypeRelTimeTagged {
				s.enqueueClass1Locked(NewASDU(CauseGI, ca, sig.FUN, sig.INF, RelTimeTaggedBody{
					DPI: sig.DPI, RET: sig.RET, FAN: sig.FAN, Time: now, SIN: b.SCN,
				}))
			} else {
				s.enqueueClass1Locked(NewASDU(CauseGI, ca, sig.FUN, sig.INF, TimeTaggedBody{
					DPI: sig.DPI, Time: now, SIN: b.SCN,
				}))
			}
		}
		s.enqueueClass1Locked(NewASDU(CauseGITermination, ca, FunGlobal, InfGIEnd, GITerminationBody{SCN: b.SCN}))
		if s.cfg.SendDistListOnGI && len(s.disturbances) > 0 {
			s.enqueueDistListLocked(ca)
		}

	case GeneralCommandBody:
		now := s.nowLocked()
		if !CommandAllowed(a.FUN, a.INF, b.DCO) {
			s.enqueueClass1Locked(NewASDU(CauseCommandNack, ca, a.FUN, a.INF, TimeTaggedBody{DPI: b.DCO, Time: now, SIN: b.RII}))
			return
		}
		// Handle LED reset or characteristic group switch.
		if a.INF == InfLEDReset && b.DCO == DPIOn {
			s.enqueueClass1Locked(NewASDU(CauseCommandAck, ca, a.FUN, a.INF, TimeTaggedBody{DPI: b.DCO, Time: now, SIN: b.RII}))
			for i := range s.signals {
				if s.signals[i].TypeID == TypeRelTimeTagged && s.signals[i].DPI == DPIOn {
					s.signals[i].DPI = DPIOff
					s.enqueueClass1Locked(NewASDU(CauseRemoteOperation, ca, s.signals[i].FUN, s.signals[i].INF, TimeTaggedBody{DPI: DPIOff, Time: now, SIN: 0}))
				}
			}
			return
		}
		idx := -1
		for i := range s.signals {
			if s.signals[i].FUN == a.FUN && s.signals[i].INF == a.INF && s.signals[i].Writable {
				idx = i
				break
			}
		}
		if idx < 0 {
			s.enqueueClass1Locked(NewASDU(CauseCommandNack, ca, a.FUN, a.INF, TimeTaggedBody{DPI: b.DCO, Time: now, SIN: b.RII}))
			return
		}
		old := s.signals[idx].DPI
		s.signals[idx].DPI = b.DCO
		s.enqueueClass1Locked(NewASDU(CauseCommandAck, ca, a.FUN, a.INF, TimeTaggedBody{DPI: b.DCO, Time: now, SIN: b.RII}))
		if a.INF >= InfChar1 && a.INF <= InfChar4 && b.DCO == DPIOn {
			for i := range s.signals {
				if s.signals[i].FUN == a.FUN && s.signals[i].INF >= InfChar1 && s.signals[i].INF <= InfChar4 && i != idx {
					s.signals[i].DPI = DPIOff
				}
			}
		}
		if old != b.DCO {
			s.enqueueClass1Locked(NewASDU(CauseRemoteOperation, ca, a.FUN, a.INF, TimeTaggedBody{DPI: b.DCO, Time: now, SIN: 0}))
		}

	case GenericCommandBody:
		s.handleGenericCommandLocked(ca, a.INF, b)

	case GenericDataBody:
		s.handleGenericWriteLocked(ca, a.INF, b)

	case DisturbanceOrderBody:
		if b.Ack {
			s.handleDisturbanceAckLocked(ca, b)
		} else {
			s.handleDisturbanceOrderLocked(ca, b)
		}
	}
}

func (s *Server) handleGenericCommandLocked(ca, inf uint8, cmd GenericCommandBody) {
	switch inf {
	case InfReadHeadings:
		var sets []GenericDataSet
		for _, g := range s.generics {
			if g.Entry == 0 {
				sets = append(sets, GenericDataSet{GIN: GIN{Group: g.Group, Entry: 0}, KOD: KODDescription, Value: GenericASCII(g.Name)})
			}
		}
		if len(sets) == 0 {
			s.enqueueClass1Locked(NewASDU(CauseGenericReadInvalid, ca, FunGeneric, InfReadHeadings, GenericDataBody{RII: cmd.RII, Sets: []GenericDataSet{{GIN: GIN{}, KOD: KODNone, Value: GenericReply(GRCNotExist)}}}))
			return
		}
		s.enqueuePackedGenericLocked(CauseGenericReadValid, ca, InfReadHeadings, cmd.RII, sets)

	case InfReadGroup:
		if len(cmd.Items) == 0 {
			s.enqueueClass1Locked(NewASDU(CauseGenericReadInvalid, ca, FunGeneric, InfReadGroup, GenericDataBody{RII: cmd.RII}))
			return
		}
		grp := cmd.Items[0].GIN.Group
		kod := cmd.Items[0].KOD
		if kod == KODNone {
			kod = KODActualValue
		}
		var sets []GenericDataSet
		for _, g := range s.generics {
			if g.Group == grp && g.Entry > 0 {
				sets = append(sets, GenericDataSet{GIN: GIN{Group: g.Group, Entry: g.Entry}, KOD: kod, Value: genericEntryValue(g, kod)})
			}
		}
		if len(sets) == 0 {
			s.enqueueClass1Locked(NewASDU(CauseGenericReadInvalid, ca, FunGeneric, InfReadGroup, GenericDataBody{RII: cmd.RII, Sets: []GenericDataSet{{GIN: GIN{Group: grp}, KOD: kod, Value: GenericReply(GRCNotExist)}}}))
			return
		}
		s.enqueuePackedGenericLocked(CauseGenericReadValid, ca, InfReadGroup, cmd.RII, sets)

	case InfReadDirectory:
		if len(cmd.Items) == 0 {
			s.enqueueClass1Locked(NewASDU(CauseGenericReadInvalid, ca, FunGeneric, InfReadDirectory, GenericDataBody{RII: cmd.RII}))
			return
		}
		gin := cmd.Items[0].GIN
		e, ok := s.findGenericLocked(gin)
		if !ok {
			s.enqueueClass1Locked(NewASDU(CauseGenericReadInvalid, ca, FunGeneric, InfReadDirectory, GenericDataBody{RII: cmd.RII, Sets: []GenericDataSet{{GIN: gin, KOD: KODNone, Value: GenericReply(GRCInvalidGIN)}}}))
			return
		}
		elems := []GenericDescElem{
			{KOD: KODDescription, Value: GenericASCII(e.Name)},
			{KOD: KODActualValue, Value: genericEntryValue(e, KODActualValue)},
			{KOD: KODReadOnly, Value: GenericUint(1, uint64(boolInt(!e.Writable)))},
		}
		if e.Unit != "" {
			elems = append(elems, GenericDescElem{KOD: KODDimension, Value: GenericASCII(e.Unit)})
		}
		if frames, err := PackGenericIdent(CauseGenericReadValid, ca, FunGeneric, InfReadDirectory, cmd.RII, gin, elems); err == nil {
			for _, fr := range frames {
				s.enqueueClass1Locked(fr)
			}
		}

	case InfReadEntry:
		var sets []GenericDataSet
		valid := true
		for _, it := range cmd.Items {
			kod := it.KOD
			if kod == KODNone {
				kod = KODActualValue
			}
			e, ok := s.findGenericLocked(it.GIN)
			if !ok {
				valid = false
				sets = append(sets, GenericDataSet{GIN: it.GIN, KOD: kod, Value: GenericReply(GRCInvalidGIN)})
				continue
			}
			sets = append(sets, GenericDataSet{GIN: it.GIN, KOD: kod, Value: genericEntryValue(e, kod)})
		}
		cot := CauseGenericReadValid
		if !valid {
			cot = CauseGenericReadInvalid
		}
		s.enqueuePackedGenericLocked(cot, ca, InfReadEntry, cmd.RII, sets)

	case InfGenericGI:
		var sets []GenericDataSet
		for _, g := range s.generics {
			if g.Entry > 0 {
				sets = append(sets, GenericDataSet{GIN: GIN{Group: g.Group, Entry: g.Entry}, KOD: KODActualValue, Value: genericEntryValue(g, KODActualValue)})
			}
		}
		s.enqueuePackedGenericLocked(CauseGI, ca, InfReadEntry, cmd.RII, sets)
		s.enqueueClass1Locked(NewASDU(CauseGITermination, ca, FunGeneric, InfGenericGI, GenericDataBody{RII: cmd.RII}))

	default:
		s.enqueueClass1Locked(NewASDU(CauseGenericReadInvalid, ca, FunGeneric, inf, GenericDataBody{RII: cmd.RII}))
	}
}

func (s *Server) handleGenericWriteLocked(ca, inf uint8, body GenericDataBody) {
	switch inf {
	case InfWriteAbort:
		s.pendingGenWrite = nil
		s.enqueueClass1Locked(NewASDU(CauseGenericWriteAck, ca, FunGeneric, InfWriteAbort, GenericDataBody{RII: body.RII}))
		return
	case InfWriteEntry:
		s.pendingGenWrite = append(s.pendingGenWrite, body.Sets...)
		return
	}
	sets := append(append([]GenericDataSet(nil), s.pendingGenWrite...), body.Sets...)
	s.pendingGenWrite = nil

	var replies []GenericDataSet
	allOK := true
	for _, st := range sets {
		idx := -1
		for i := range s.generics {
			if s.generics[i].Group == st.GIN.Group && s.generics[i].Entry == st.GIN.Entry {
				idx = i
				break
			}
		}
		if idx < 0 {
			allOK = false
			replies = append(replies, GenericDataSet{GIN: st.GIN, KOD: st.KOD, Value: GenericReply(GRCInvalidGIN)})
			continue
		}
		ge := &s.generics[idx]
		if !ge.Writable {
			allOK = false
			replies = append(replies, GenericDataSet{GIN: st.GIN, KOD: st.KOD, Value: GenericReply(GRCReadOnly)})
			continue
		}
		newStr, numVal, isNum := formatWriteValue(st.Value, ge.DataType)
		if isNum && (ge.Max > ge.Min) && (numVal < ge.Min || numVal > ge.Max) {
			allOK = false
			replies = append(replies, GenericDataSet{GIN: st.GIN, KOD: st.KOD, Value: GenericReply(GRCOutOfRange)})
			continue
		}
		ge.Value = newStr
		replies = append(replies, GenericDataSet{GIN: st.GIN, KOD: st.KOD, Value: GenericReply(GRCAck)})
	}
	cot := CauseGenericWriteAck
	respInf := inf
	if !allOK {
		cot = CauseGenericWriteNack
	} else if inf == InfWriteConfirm {
		cot = CauseGenericWriteConf
		respInf = InfWriteConfirm
	}
	s.enqueuePackedGenericLocked(cot, ca, respInf, body.RII, replies)
}

func (s *Server) handleDisturbanceOrderLocked(ca uint8, ord DisturbanceOrderBody) {
	fun := s.cfg.MainFun
	switch ord.TOO {
	case TOORequestList:
		s.enqueueDistListLocked(ca)

	case TOOSelectFault:
		idx := -1
		for i := range s.disturbances {
			if s.disturbances[i].FAN == ord.FAN {
				idx = i
				break
			}
		}
		if idx < 0 {
			s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{TOO: TOOEndDataAbortProt, TOV: ord.TOV, FAN: ord.FAN, ACC: ACCGlobal}))
			return
		}
		rec := s.disturbances[idx]
		s.dist = distTxState{active: true, fan: rec.FAN, recIdx: idx, chCursor: 0}
		t0, _ := time.Parse(time.RFC3339, rec.StartTime)
		if t0.IsZero() {
			t0 = s.nowLocked().Time
		}
		var noe uint16
		for _, ch := range rec.Channels {
			if uint16(len(ch.Values)) > noe {
				noe = uint16(len(ch.Values))
			}
		}
		tov := rec.TOV
		if tov == 0 {
			tov = TOVInstantaneous
		}
		s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, DisturbanceReadyBody{
			TOV: tov, FAN: rec.FAN, NOF: rec.NOF, NOC: uint8(len(rec.Channels)), NOE: noe, INT: rec.Interval, Time: Timestamp{Time: t0},
		}))

	case TOORequestData:
		if !s.dist.active || s.dist.fan != ord.FAN {
			s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{TOO: TOOEndDataAbortProt, TOV: ord.TOV, FAN: ord.FAN, ACC: ACCGlobal}))
			return
		}
		s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, TagsReadyBody{FAN: ord.FAN}))

	case TOORequestTags:
		if !s.dist.active || s.dist.fan != ord.FAN {
			s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{TOO: TOOEndTagsAbortProt, TOV: ord.TOV, FAN: ord.FAN, ACC: ACCGlobal}))
			return
		}
		rec := s.disturbances[s.dist.recIdx]
		// Group tags by TAP preserving order.
		type tapGroup struct {
			tap  uint16
			tags []DistTag
		}
		var groups []tapGroup
		for _, tg := range rec.Tags {
			if len(groups) == 0 || groups[len(groups)-1].tap != tg.TAP || len(groups[len(groups)-1].tags) >= MaxTagsPerASDU {
				groups = append(groups, tapGroup{tap: tg.TAP})
			}
			groups[len(groups)-1].tags = append(groups[len(groups)-1].tags, DistTag{FUN: tg.FUN, INF: tg.INF, DPI: tg.DPI})
		}
		for _, g := range groups {
			s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, TagsBody{FAN: rec.FAN, TAP: g.tap, Tags: g.tags}))
		}
		s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{TOO: TOOEndTags, TOV: rec.TOV, FAN: rec.FAN, ACC: ACCGlobal}))

	case TOORequestChannel:
		if !s.dist.active || s.dist.fan != ord.FAN {
			s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{TOO: TOOEndChannelAbortPrt, TOV: ord.TOV, FAN: ord.FAN, ACC: ord.ACC}))
			return
		}
		rec := s.disturbances[s.dist.recIdx]
		chIdx := -1
		for i := range rec.Channels {
			if rec.Channels[i].ACC == ord.ACC {
				chIdx = i
				break
			}
		}
		if chIdx < 0 {
			s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{TOO: TOOEndChannelAbortPrt, TOV: rec.TOV, FAN: ord.FAN, ACC: ord.ACC}))
			return
		}
		ch := rec.Channels[chIdx]
		for off := 0; off < len(ch.Values); off += MaxValuesPerASDU {
			end := off + MaxValuesPerASDU
			if end > len(ch.Values) {
				end = len(ch.Values)
			}
			s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, DisturbanceValuesBody{
				TOV: rec.TOV, FAN: rec.FAN, ACC: ch.ACC, NFE: uint16(off), Values: append([]int16(nil), ch.Values[off:end]...),
			}))
		}
		s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{TOO: TOOEndChannel, TOV: rec.TOV, FAN: rec.FAN, ACC: ch.ACC}))

	case TOOAbortData:
		s.dist = distTxState{}
		s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{TOO: TOOEndDataAbortCtrl, TOV: ord.TOV, FAN: ord.FAN, ACC: ACCGlobal}))
		s.enqueueDistListLocked(ca)

	case TOOAbortTags:
		s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{TOO: TOOEndTagsAbortCtrl, TOV: ord.TOV, FAN: ord.FAN, ACC: ACCGlobal}))

	case TOOAbortChannel:
		s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{TOO: TOOEndChannelAbortCtl, TOV: ord.TOV, FAN: ord.FAN, ACC: ord.ACC}))

	default:
		s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{TOO: TOOEndDataAbortProt, TOV: ord.TOV, FAN: ord.FAN, ACC: ord.ACC}))
	}
}

func (s *Server) handleDisturbanceAckLocked(ca uint8, ack DisturbanceOrderBody) {
	if !s.dist.active || s.dist.fan != ack.FAN {
		return
	}
	rec := s.disturbances[s.dist.recIdx]
	fun := s.cfg.MainFun
	switch ack.TOO {
	case TOOTagsOK, TOOTagsFailed:
		s.dist.chCursor = 0
		s.offerNextChannelLocked(ca, fun, rec)
	case TOOChannelOK, TOOChannelFailed:
		s.dist.chCursor++
		s.offerNextChannelLocked(ca, fun, rec)
	case TOODataOK, TOODataFailed:
		s.dist = distTxState{}
		s.enqueueDistListLocked(ca)
	}
}

func (s *Server) offerNextChannelLocked(ca, fun uint8, rec DisturbanceRecord) {
	if s.dist.chCursor < len(rec.Channels) {
		ch := rec.Channels[s.dist.chCursor]
		s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, ChannelReadyBody{
			TOV: rec.TOV, FAN: rec.FAN, ACC: ch.ACC, RPV: ch.RPV, RSV: ch.RSV, RFA: ch.RFA,
		}))
		return
	}
	s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, fun, 0, EndOfTransmissionBody{
		TOO: TOOEndData, TOV: rec.TOV, FAN: rec.FAN, ACC: ACCGlobal,
	}))
}

func (s *Server) enqueueDistListLocked(ca uint8) {
	n := len(s.disturbances)
	if n > MaxDisturbances {
		n = MaxDisturbances
	}
	faults := make([]RecordedFault, 0, n)
	for i := 0; i < n; i++ {
		rec := s.disturbances[i]
		t0, _ := time.Parse(time.RFC3339, rec.StartTime)
		if t0.IsZero() {
			t0 = s.nowLocked().Time
		}
		faults = append(faults, RecordedFault{FAN: rec.FAN, SOF: rec.SOF, Time: Timestamp{Time: t0}})
	}
	s.enqueueClass1Locked(NewASDU(CauseDisturbanceData, ca, s.cfg.MainFun, 0, DisturbanceListBody{Faults: faults}))
}

// TriggerEvent updates a signal (or creates a spontaneous SOE event) and queues
// ASDU 1 or ASDU 2 into Class 1 (ACD=1) waiting for the master's FC=10 poll.
func (s *Server) TriggerEvent(fun, inf, dpi uint8, ret, fan uint16, useRelTime bool) {
	s.mu.Lock()
	ca := s.cfg.CommonAddress
	found := false
	for i := range s.signals {
		if s.signals[i].FUN == fun && s.signals[i].INF == inf {
			s.signals[i].DPI = dpi
			if useRelTime {
				s.signals[i].RET = ret
				s.signals[i].FAN = fan
			}
			found = true
			break
		}
	}
	if !found {
		s.signals = append(s.signals, SignalEntry{
			FUN: fun, INF: inf, Name: InfName(fun, inf), NameEn: InfName(fun, inf),
			TypeID: map[bool]uint8{true: TypeRelTimeTagged, false: TypeTimeTagged}[useRelTime],
			DPI: dpi, InGI: true, RET: ret, FAN: fan,
		})
	}
	now := s.nowLocked()
	if useRelTime {
		s.enqueueClass1Locked(NewASDU(CauseSpontaneous, ca, fun, inf, RelTimeTaggedBody{DPI: dpi, RET: ret, FAN: fan, Time: now, SIN: 0}))
	} else {
		s.enqueueClass1Locked(NewASDU(CauseSpontaneous, ca, fun, inf, TimeTaggedBody{DPI: dpi, Time: now, SIN: 0}))
	}
	s.mu.Unlock()
	s.spontCnt.Add(1)
	s.emitData(true)
}

func (s *Server) UpsertSignal(sig SignalEntry) {
	s.mu.Lock()
	if sig.TypeID != TypeRelTimeTagged {
		sig.TypeID = TypeTimeTagged
	}
	if sig.DPI != DPIOff && sig.DPI != DPIOn {
		sig.DPI = DPIOff
	}
	for i := range s.signals {
		if s.signals[i].FUN == sig.FUN && s.signals[i].INF == sig.INF {
			s.signals[i] = sig
			s.mu.Unlock()
			s.emitData(true)
			return
		}
	}
	s.signals = append(s.signals, sig)
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) DeleteSignal(fun, inf uint8) {
	s.mu.Lock()
	out := s.signals[:0]
	for _, sg := range s.signals {
		if !(sg.FUN == fun && sg.INF == inf) {
			out = append(out, sg)
		}
	}
	s.signals = out
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) UpdateMeasGroup(mg MeasGroupEntry) {
	s.mu.Lock()
	for i := range s.measGroups {
		if s.measGroups[i].TypeID == mg.TypeID && s.measGroups[i].FUN == mg.FUN && s.measGroups[i].INF == mg.INF {
			s.measGroups[i] = mg
			s.mu.Unlock()
			s.emitData(true)
			return
		}
	}
	s.measGroups = append(s.measGroups, mg)
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) UpsertGeneric(ge GenericEntry) {
	s.mu.Lock()
	for i := range s.generics {
		if s.generics[i].Group == ge.Group && s.generics[i].Entry == ge.Entry {
			s.generics[i] = ge
			s.mu.Unlock()
			s.emitData(true)
			return
		}
	}
	s.generics = append(s.generics, ge)
	sort.Slice(s.generics, func(i, j int) bool {
		if s.generics[i].Group != s.generics[j].Group {
			return s.generics[i].Group < s.generics[j].Group
		}
		return s.generics[i].Entry < s.generics[j].Entry
	})
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) DeleteGeneric(group, entry uint8) {
	s.mu.Lock()
	out := s.generics[:0]
	for _, g := range s.generics {
		if !(g.Group == group && g.Entry == entry) {
			out = append(out, g)
		}
	}
	s.generics = out
	s.mu.Unlock()
	s.emitData(true)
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
			rules := s.gov.GetConfig().SimRules
			if len(rules) == 0 {
				continue
			}
			changed := false
			s.mu.Lock()
			for _, r := range rules {
				if !r.Enabled || r.Target == "" {
					continue
				}
				interval := time.Duration(r.IntervalMs) * time.Millisecond
				if interval < 200*time.Millisecond {
					interval = time.Second
				}
				if prev, ok := lastRun[r.ID]; ok && now.Sub(prev) < interval {
					continue
				}
				lastRun[r.ID] = now
				val := s.stepSimValLocked(r)
				if s.applySimTargetLocked(r.Target, val) {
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

func (s *Server) stepSimValLocked(r core.SimRule) float64 {
	s.simTick++
	cur, ok := s.simVals[r.ID]
	if !ok {
		cur = r.Min
	}
	span := r.Max - r.Min
	switch r.Mode {
	case "sine":
		mid := (r.Min + r.Max) / 2
		amp := span / 2
		cur = mid + amp*math.Sin(float64(s.simTick)*0.35)
	case "ramp":
		cur += r.Step
		if cur > r.Max {
			cur = r.Min
		} else if cur < r.Min {
			cur = r.Max
		}
	case "random":
		s.rngMu.Lock()
		cur = r.Min + s.rng.Float64()*span
		s.rngMu.Unlock()
	case "toggle":
		if cur == r.Min {
			cur = r.Max
		} else {
			cur = r.Min
		}
	}
	s.simVals[r.ID] = cur
	return cur
}

func (s *Server) applySimTargetLocked(target string, val float64) bool {
	tgt := strings.TrimSpace(target)
	for i := range s.measGroups {
		mg := &s.measGroups[i]
		for j, lbl := range mg.Labels {
			if strings.EqualFold(lbl, tgt) || fmt.Sprintf("ASDU%d:%d", mg.TypeID, j) == strings.ToUpper(tgt) {
				if val < -1.0 {
					val = -1.0
				} else if val > 1.0 {
					val = 1.0
				}
				if j < len(mg.Values) {
					mg.Values[j] = val
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) nowLocked() Timestamp {
	ts := Timestamp{Time: time.Now().Add(s.clockOffset)}
	if !s.clockSynced {
		ts.Invalid = true
	}
	return ts
}

func (s *Server) enqueueClass1Locked(a *ASDU) {
	raw, err := a.Encode(time.Local)
	if err != nil {
		return
	}
	const maxQ = 512
	if len(s.class1) >= maxQ {
		s.class1 = s.class1[1:]
	}
	s.class1 = append(s.class1, raw)
}

func (s *Server) prependClass1Locked(a *ASDU) {
	raw, err := a.Encode(time.Local)
	if err != nil {
		return
	}
	s.class1 = append([][]byte{raw}, s.class1...)
}

func (s *Server) dropPendingGILocked() {
	kept := s.class1[:0]
	for _, raw := range s.class1 {
		if len(raw) >= 3 && (raw[2] == CauseGI || raw[2] == CauseGITermination) {
			continue
		}
		kept = append(kept, raw)
	}
	s.class1 = kept
}

func (s *Server) enqueuePackedGenericLocked(cot, ca, inf, rii uint8, sets []GenericDataSet) {
	frames, err := PackGenericData(cot, ca, FunGeneric, inf, rii, sets)
	if err != nil {
		return
	}
	for _, fr := range frames {
		s.enqueueClass1Locked(fr)
	}
}

func (s *Server) findGenericLocked(gin GIN) (GenericEntry, bool) {
	for _, g := range s.generics {
		if g.Group == gin.Group && g.Entry == gin.Entry {
			return g, true
		}
	}
	return GenericEntry{}, false
}

func encodeMeasGroupASDU(ca uint8, mg MeasGroupEntry) []byte {
	vals := make([]MEA, 0, len(mg.Values))
	for _, v := range mg.Values {
		vals = append(vals, MEAFromFloat(v))
	}
	if len(vals) == 0 {
		return nil
	}
	a := NewASDU(CauseCyclic, ca, mg.FUN, mg.INF, MeasurandsBody{
		Set2:   mg.TypeID == TypeMeasurands2,
		Values: vals,
	})
	raw, err := a.Encode(time.Local)
	if err != nil {
		return nil
	}
	return raw
}

func genericEntryValue(e GenericEntry, kod uint8) GenericValue {
	switch kod {
	case KODDescription:
		return GenericASCII(e.Name)
	case KODDimension:
		if e.Unit == "" {
			return GenericASCII("-")
		}
		return GenericASCII(e.Unit)
	case KODReadOnly:
		return GenericUint(1, uint64(boolInt(!e.Writable)))
	case KODRange:
		return GenericASCII(fmt.Sprintf("%.2f..%.2f", e.Min, e.Max))
	}
	switch strings.ToLower(e.DataType) {
	case "float32":
		v, _ := strconv.ParseFloat(e.Value, 32)
		return GenericFloat32(float32(v))
	case "uint16":
		v, _ := strconv.ParseUint(e.Value, 10, 16)
		return GenericUint(2, v)
	case "uint8":
		v, _ := strconv.ParseUint(e.Value, 10, 8)
		return GenericUint(1, v)
	case "int32":
		v, _ := strconv.ParseInt(e.Value, 10, 32)
		return GenericInt(4, v)
	default:
		return GenericASCII(e.Value)
	}
}

func formatWriteValue(v GenericValue, targetType string) (str string, num float64, isNum bool) {
	switch v.GDD.Type {
	case DataFloat32, DataFloat64:
		if v.GDD.Type == DataFloat32 && len(v.Data) >= 4 {
			f := float64(math.Float32frombits(uint32(v.Data[0]) | uint32(v.Data[1])<<8 | uint32(v.Data[2])<<16 | uint32(v.Data[3])<<24))
			return fmt.Sprintf("%.3f", f), f, true
		}
		if v.GDD.Type == DataFloat64 && len(v.Data) >= 8 {
			var u uint64
			for i := 7; i >= 0; i-- {
				u = u<<8 | uint64(v.Data[i])
			}
			f := math.Float64frombits(u)
			return fmt.Sprintf("%.3f", f), f, true
		}
	case DataUint, DataInt, DataIndex, DataTextNumber:
		str = FormatGenericValue(v)
		f, err := strconv.ParseFloat(str, 64)
		return str, f, err == nil
	}
	s := FormatGenericValue(v)
	if strings.EqualFold(targetType, "float32") || strings.HasPrefix(strings.ToLower(targetType), "uint") || strings.HasPrefix(strings.ToLower(targetType), "int") {
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return s, f, true
		}
	}
	return s, 0, false
}

func pad4(s string) [4]byte {
	var out [4]byte
	for i := range out {
		out[i] = ' '
		if i < len(s) {
			out[i] = s[i]
		}
	}
	return out
}

func (s *Server) SnapshotMap() map[string]any {
	s.mu.RLock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	sigs := cloneSignals(s.signals)
	mgs := cloneMeasGroups(s.measGroups)
	gens := cloneGenerics(s.generics)
	dists := make([]map[string]any, 0, len(s.disturbances))
	for _, d := range s.disturbances {
		var noe int
		for _, ch := range d.Channels {
			if len(ch.Values) > noe {
				noe = len(ch.Values)
			}
		}
		dists = append(dists, map[string]any{
			"fan":        d.FAN,
			"nof":        d.NOF,
			"sof":        d.SOF,
			"sofText":    formatSOF(d.SOF),
			"intervalUs": d.Interval,
			"startTime":  d.StartTime,
			"channels":   len(d.Channels),
			"samples":    noe,
			"tags":       len(d.Tags),
		})
	}
	linkUp := s.linkUp
	c1Len := len(s.class1)
	c2Len := len(s.class2)
	lastSync := s.lastSync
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
		"spontCount":      s.spontCnt.Load(),
		"class1Queue":     c1Len,
		"class2Queue":     c2Len,
		"linkUp":          linkUp,
		"lastClockSync":   lastSync,
	}
	return map[string]any{
		"running":      running,
		"listenAddr":   s.ListenAddr(),
		"config":       cfg,
		"stats":        stats,
		"conns":        conns,
		"signals":      sigs,
		"measGroups":   mgs,
		"generics":     gens,
		"disturbances": dists,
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
	sum, fc, fields, isErr := DescribeFT12Frame(raw)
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
	s.host.Emit("iec103:data", s.SnapshotMap())
}

func cloneSignals(in []SignalEntry) []SignalEntry {
	out := make([]SignalEntry, len(in))
	copy(out, in)
	return out
}

func cloneMeasGroups(in []MeasGroupEntry) []MeasGroupEntry {
	out := make([]MeasGroupEntry, len(in))
	for i, m := range in {
		m.Labels = append([]string(nil), m.Labels...)
		m.Values = append([]float64(nil), m.Values...)
		m.Units = append([]string(nil), m.Units...)
		out[i] = m
	}
	return out
}

func cloneGenerics(in []GenericEntry) []GenericEntry {
	out := make([]GenericEntry, len(in))
	copy(out, in)
	return out
}

func cloneDisturbances(in []DisturbanceRecord) []DisturbanceRecord {
	out := make([]DisturbanceRecord, len(in))
	for i, d := range in {
		d.Tags = append([]DisturbanceTagChange(nil), d.Tags...)
		d.Channels = make([]DisturbanceChannel, len(in[i].Channels))
		for j, ch := range in[i].Channels {
			ch.Values = append([]int16(nil), ch.Values...)
			d.Channels[j] = ch
		}
		out[i] = d
	}
	return out
}
