package iec102

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// Server implements an IEC 60870-5-102 (DL/T 719-2000) Substation Energy RTU.
type Server struct {
	host       core.Host
	gov        *core.ServerGov
	openSerial func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu          sync.RWMutex
	cfg         ServerConfig
	channels    []CounterChannel
	history     []HistoryRecord
	soes        []SOERecord
	running     bool
	ln          net.Listener
	serialPort  io.ReadWriteCloser
	serialRdr   *core.SerialFrameReader
	conns       map[string]net.Conn
	stopCh      chan struct{}
	wg          sync.WaitGroup
	expectedFCB bool
	linkUp      bool
	lastResp    []byte
	class1      [][]byte
	class2      [][]byte
	clockOffset time.Duration
	lastSync    string
	simVals     map[string]float64
	simTick     uint64

	broadcastCnt    atomic.Uint64
	addrMismatchCnt atomic.Uint64
	csErrCnt        atomic.Uint64
	soePushCnt      atomic.Uint64
	lastEmitAt      atomic.Int64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	chs := DefaultChannels()
	return &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		openSerial: core.OpenSerial,
		cfg:        cfg,
		channels:   chs,
		history:    DefaultHistory(chs),
		soes:       DefaultSOEs(),
		conns:      make(map[string]net.Conn),
		simVals:    make(map[string]float64),
	}
}

func (s *Server) SetOpenSerial(fn func(core.SerialConfig) (io.ReadWriteCloser, error)) {
	s.mu.Lock()
	if fn == nil {
		s.openSerial = core.OpenSerial
	} else {
		s.openSerial = fn
	}
	s.mu.Unlock()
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
	s.channels = cloneChannels(fc.Channels)
	s.history = cloneHistory(fc.History)
	s.soes = cloneSOEs(fc.SOEs)
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ExportFileConfig() ServerFileConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	return ServerFileConfig{
		Version:  1,
		Server:   cfg,
		Channels: cloneChannels(s.channels),
		History:  cloneHistory(s.history),
		SOEs:     cloneSOEs(s.soes),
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
	s.soePushCnt.Store(0)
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

func (s *Server) UpsertChannel(ch CounterChannel) {
	if ch.Scale <= 0 {
		ch.Scale = 0.01
	}
	if ch.Unit == "" {
		ch.Unit = "kWh"
	}
	s.mu.Lock()
	found := false
	for i := range s.channels {
		if s.channels[i].IOA == ch.IOA {
			s.channels[i] = ch
			found = true
			break
		}
	}
	if !found {
		s.channels = append(s.channels, ch)
		sort.Slice(s.channels, func(i, j int) bool { return s.channels[i].IOA < s.channels[j].IOA })
	}
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) DeleteChannel(ioa uint8) {
	s.mu.Lock()
	out := make([]CounterChannel, 0, len(s.channels))
	for _, ch := range s.channels {
		if ch.IOA != ioa {
			out = append(out, ch)
		}
	}
	s.channels = out
	s.mu.Unlock()
	s.emitData(true)
}

// FreezeHistoryPeriod captures the current channel counters into new operational
// and accounting history records.
func (s *Server) FreezeHistoryPeriod() {
	s.mu.Lock()
	now := s.nowTimeLocked().Truncate(time.Minute)
	opPts := make([]HistoryPoint, len(s.channels))
	accPts := make([]HistoryPoint, len(s.channels))
	for i, ch := range s.channels {
		opPts[i] = HistoryPoint{IOA: ch.IOA, Value: ch.Value, Quality: ch.Quality}
		accPts[i] = HistoryPoint{IOA: ch.IOA, Value: ch.Value + 100000, Quality: ch.Quality}
	}
	s.history = append(s.history,
		HistoryRecord{RAD: RecordPeriod1, Family: "operational", Timestamp: now.Format(time.RFC3339), Points: opPts},
		HistoryRecord{RAD: RecordAccountingPeriod, Family: "accounting", Timestamp: now.Format(time.RFC3339), Points: accPts},
	)
	if len(s.history) > 200 {
		s.history = s.history[len(s.history)-200:]
	}
	s.mu.Unlock()
	s.emitData(true)
}

// TriggerSOE adds a single-point event to the RTU archive and queues an M_SP_TA_2 (1)
// spontaneous frame in Class 1 so ACD=1 is signalled to the master station.
func (s *Server) TriggerSOE(spa uint8, name string, on bool, qualifier uint8) {
	if qualifier > 127 {
		qualifier = 0
	}
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf(core.Tr("单点事件 SPA=%d", "Single-point event SPA=%d"), spa)
	}
	s.mu.Lock()
	now := s.nowTimeLocked()
	rec := SOERecord{
		SPA:       spa,
		Name:      name,
		On:        on,
		Qualifier: qualifier,
		Timestamp: now.Format(time.RFC3339Nano),
	}
	s.soes = append(s.soes, rec)
	if len(s.soes) > 200 {
		s.soes = s.soes[len(s.soes)-200:]
	}
	asdu := NewASDU(CauseSpontaneous, s.cfg.CommonAddress, RecordAllSingle, SinglePointsBody{
		Points: []SinglePointItem{{
			Addr:      spa,
			On:        on,
			Qualifier: qualifier,
			Time:      CP56FromTime(now, time.Local),
		}},
	})
	s.enqueueClass1Locked(asdu)
	s.mu.Unlock()
	s.soePushCnt.Add(1)
	s.emitData(true)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("IEC102 服务端已在运行", "IEC102 server is already running"))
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
		rdr := core.NewSerialFrameReader(port)
		s.mu.Lock()
		s.cfg = cfg
		s.running = true
		s.serialPort = port
		s.serialRdr = rdr
		s.stopCh = stopCh
		s.expectedFCB = true
		s.linkUp = false
		s.lastResp = nil
		s.class1 = nil
		s.class2 = nil
		s.wg.Add(2)
		go s.serialLoop(port, rdr, stopCh)
		go s.simLoop(stopCh)
		s.mu.Unlock()

		s.gov.MarkStarted()
		s.logSys("START", fmt.Sprintf(core.Tr("IEC102 电能量采集终端串口已启动: %s (%s, A=%d, CA=%d)", "IEC102 energy RTU serial started: %s (%s, A=%d, CA=%d)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.LinkAddr, cfg.CommonAddress), false)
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
	s.lastResp = nil
	s.class1 = nil
	s.class2 = nil
	s.wg.Add(2)
	go s.acceptLoop(ln, stopCh)
	go s.simLoop(stopCh)
	s.mu.Unlock()

	s.gov.MarkStarted()
	s.logSys("START", fmt.Sprintf(core.Tr("IEC102 电能量采集终端 TCP 已监听: %s (FT 1.2 over TCP, A=%d, CA=%d)", "IEC102 energy RTU TCP listening: %s (FT 1.2 over TCP, A=%d, CA=%d)"), ln.Addr().String(), cfg.LinkAddr, cfg.CommonAddress), false)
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
	rdr := s.serialRdr
	s.stopCh = nil
	s.ln = nil
	s.serialPort = nil
	s.serialRdr = nil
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
	if rdr != nil {
		rdr.Close()
	}
	if port != nil {
		_ = port.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("IEC102 电能量采集终端服务端已停止", "IEC102 energy RTU server stopped"), false)
	if s.host != nil {
		s.host.NotifyStopped(core.Tr("IEC102 服务端已停止", "IEC102 server stopped"))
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

func (s *Server) serialLoop(port io.ReadWriteCloser, rdr *core.SerialFrameReader, stopCh <-chan struct{}) {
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

	for {
		select {
		case <-stopCh:
			return
		default:
		}
		raw, err := rdr.ReadFrame(stopCh, 0, func(buf []byte) ([]byte, int) {
			fr, consumed, ferr, needMore := ExtractFT12Frame(buf)
			if needMore {
				return nil, 0
			}
			if ferr != nil {
				if errors.Is(ferr, ErrFT12Checksum) || errors.Is(ferr, ErrFT12Stop) {
					s.csErrCnt.Add(1)
					s.gov.IncRx(len(fr))
					s.gov.IncError()
					s.logFrame(core.DirRX, peer, fr)
				}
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
		if len(raw) > 0 {
			s.processIncomingFrame("", peer, raw, send, closeFn)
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
				s.handleForcedError(connID, peer, f, fault.ErrorCode, send)
				return
			}
		}
	}

	resp := s.handlePrimaryFrame(f, isBroadcast)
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

func (s *Server) handleForcedError(connID, peer string, f FT12Frame, errCode string, send func([]byte) error) {
	s.mu.Lock()
	if f.FCVOrDFC {
		s.expectedFCB = !s.expectedFCB
	}
	cfg := s.cfg
	cot := uint8(CauseActivationCon | CauseNegativeBit)
	if n, err := strconv.Atoi(strings.TrimSpace(errCode)); err == nil && n > 0 && n <= 255 {
		cot = uint8(n)
	}
	if a, err := DecodeASDU(f.ASDU); err == nil {
		s.enqueueClass1Locked(NewASDU(cot, a.CommonAddr, a.RAD, a.Body))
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

func (s *Server) handlePrimaryFrame(f FT12Frame, isBroadcast bool) []byte {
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
		s.expectedFCB = true
		s.linkUp = true
		s.lastResp = nil
		if cfg.SendEndOfInit {
			s.enqueueClass1Locked(NewASDU(CauseInitialized, cfg.CommonAddress, RecordDefault, EndOfInitBody{
				IOA: 0,
				COI: COIRemoteReset,
			}))
		}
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
		} else if len(s.channels) > 0 {
			asdu = s.encodeCurrentTotalsLocked(RecordPeriod1, FamilyOperational)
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
	a, err := DecodeASDU(rawASDU)
	if err != nil {
		return
	}
	ca := s.cfg.CommonAddress
	if a.CommonAddr != ca && a.CommonAddr != 0xFFFF {
		if !broadcast {
			s.enqueueClass1Locked(NewASDU(CauseUnknownRecordAddr, a.CommonAddr, a.RAD, a.Body))
		}
		return
	}

	switch b := a.Body.(type) {
	case TimeSyncBody:
		if broadcast {
			if !b.Time.Invalid {
				if t, ok := b.Time.ToTime(time.Local); ok {
					s.clockOffset = t.Sub(time.Now())
					s.lastSync = t.Format("2006-01-02 15:04:05.000")
				}
			}
			return
		}
		if b.Time.Invalid {
			s.enqueueClass1Locked(NewASDU(CauseActivationCon|CauseNegativeBit, ca, a.RAD, TimeSyncBody{Time: CP56FromTime(s.nowTimeLocked(), time.Local)}))
			return
		}
		if t, ok := b.Time.ToTime(time.Local); ok {
			s.clockOffset = t.Sub(time.Now())
			s.lastSync = t.Format("2006-01-02 15:04:05.000")
			s.enqueueClass1Locked(NewASDU(CauseActivationCon, ca, a.RAD, TimeSyncBody{Time: CP56FromTime(s.nowTimeLocked(), time.Local)}))
		} else {
			s.enqueueClass1Locked(NewASDU(CauseActivationCon|CauseNegativeBit, ca, a.RAD, TimeSyncBody{Time: CP56FromTime(s.nowTimeLocked(), time.Local)}))
		}

	case ReadBody:
		if broadcast {
			return
		}
		s.handleReadLocked(ca, a, b)

	default:
		if !broadcast {
			s.enqueueClass1Locked(NewASDU(CauseUnknownType, ca, a.RAD, RawBody{Data: rawASDU[ASDUHeaderSize:]}))
		}
	}
}

func (s *Server) handleReadLocked(ca uint16, req *ASDU, rb ReadBody) {
	switch rb.TypeID {
	case TypeReadProduct:
		std := (s.cfg.StdYear << 4) | (s.cfg.StdMonth & 0x0F)
		s.enqueueClass1Locked(NewASDU(CauseRequest, ca, req.RAD, ProductSpecBody{
			Standard:     std,
			Manufacturer: s.cfg.Manufacturer,
			Product:      s.cfg.ProductID,
		}))

	case TypeReadTime:
		s.enqueueClass1Locked(NewASDU(CauseRequest, ca, req.RAD, SystemTimeBody{
			Time: CP56FromTime(s.nowTimeLocked(), time.Local),
		}))

	case TypeReadSinglePoints, TypeReadSingleRange:
		s.handleReadSinglePointsLocked(ca, req, rb)

	default:
		fam := FamilyOfType(rb.TypeID)
		if fam == FamilyNone {
			s.enqueueClass1Locked(NewASDU(CauseUnknownType, ca, req.RAD, rb))
			return
		}
		s.handleReadTotalsLocked(ca, req, rb, fam)
	}
}

func (s *Server) handleReadSinglePointsLocked(ca uint16, req *ASDU, rb ReadBody) {
	var matched []SinglePointItem
	var hasFrom, hasTo bool
	var fromT, toT time.Time
	if rb.TypeID == TypeReadSingleRange {
		if !rb.From.IsZero() && !rb.From.Invalid {
			fromT, hasFrom = rb.From.ToTime(time.Local)
		}
		if !rb.To.IsZero() && !rb.To.Invalid {
			toT, hasTo = rb.To.ToTime(time.Local)
			if hasTo {
				// Make end minute inclusive through 59.999s
				toT = toT.Add(time.Minute - time.Millisecond)
			}
		}
	}
	for _, rec := range s.soes {
		ts, ok := parseRecordTime(rec.Timestamp)
		if !ok {
			ts = s.nowTimeLocked()
		}
		if hasFrom && ts.Before(fromT) {
			continue
		}
		if hasTo && ts.After(toT) {
			continue
		}
		matched = append(matched, SinglePointItem{
			Addr:      rec.SPA,
			On:        rec.On,
			Qualifier: rec.Qualifier,
			Time:      CP56FromTime(ts, time.Local),
		})
	}
	if len(matched) == 0 {
		s.enqueueClass1Locked(NewASDU(CauseNoRecord, ca, req.RAD, rb))
		return
	}
	// Confirmation (COT=7)
	s.enqueueClass1Locked(NewASDU(CauseActivationCon, ca, req.RAD, rb))
	// Split SinglePoints into <=252B ASDUs: (252 - 6) / 9 = 27 per frame
	const maxPerFrame = (MaxASDUSize - ASDUHeaderSize) / 9
	for i := 0; i < len(matched); i += maxPerFrame {
		end := i + maxPerFrame
		if end > len(matched) {
			end = len(matched)
		}
		s.enqueueClass1Locked(NewASDU(CauseRequest, ca, req.RAD, SinglePointsBody{Points: matched[i:end]}))
	}
	// Termination (COT=10)
	s.enqueueClass1Locked(NewASDU(CauseActivationTerm, ca, req.RAD, rb))
}

func (s *Server) handleReadTotalsLocked(ca uint16, req *ASDU, rb ReadBody, fam TotalsFamily) {
	isAccounting := fam == FamilyAccounting || fam == FamilyResetAccounting
	sel := ReadSelectionOfType(rb.TypeID)

	// Filter history by family and RAD (RAD=0 acts as default wildcard for requested family).
	var pool []HistoryRecord
	for _, hr := range s.history {
		if req.RAD != RecordDefault && req.RAD != hr.RAD {
			continue
		}
		if isAccounting && hr.Family != "accounting" && req.RAD == RecordDefault {
			continue
		}
		if !isAccounting && hr.Family != "operational" && req.RAD == RecordDefault {
			continue
		}
		pool = append(pool, hr)
	}
	if len(pool) == 0 && req.RAD != RecordDefault && req.RAD != RecordAccountingPeriod && req.RAD != RecordPeriod1 {
		s.enqueueClass1Locked(NewASDU(CauseUnknownRecordAddr, ca, req.RAD, rb))
		return
	}
	if len(pool) == 0 {
		// Fall back to live channel snapshot if history matching that family was cleared.
		if len(s.channels) == 0 {
			s.enqueueClass1Locked(NewASDU(CauseNoPeriod, ca, req.RAD, rb))
			return
		}
		pts := make([]HistoryPoint, len(s.channels))
		for i, ch := range s.channels {
			v := ch.Value
			if isAccounting {
				v += 100000
			}
			pts[i] = HistoryPoint{IOA: ch.IOA, Value: v, Quality: ch.Quality}
		}
		pool = []HistoryRecord{{
			RAD:       req.RAD,
			Family:    map[bool]string{true: "accounting", false: "operational"}[isAccounting],
			Timestamp: s.nowTimeLocked().Format(time.RFC3339),
			Points:    pts,
		}}
	}

	sort.Slice(pool, func(i, j int) bool {
		ti, _ := parseRecordTime(pool[i].Timestamp)
		tj, _ := parseRecordTime(pool[j].Timestamp)
		return ti.Before(tj)
	})

	// Select integration period(s).
	var selected []HistoryRecord
	switch sel {
	case SelectOldest, SelectOldestRange:
		selected = pool[:1]
	case SelectPeriod, SelectPeriodRange:
		if rb.From.IsZero() || rb.From.Invalid {
			selected = pool[len(pool)-1:]
		} else {
			wantT, ok := rb.From.ToTime(time.Local)
			if !ok {
				s.enqueueClass1Locked(NewASDU(CauseNoPeriod, ca, req.RAD, rb))
				return
			}
			for _, hr := range pool {
				ts, tok := parseRecordTime(hr.Timestamp)
				if tok && ts.Truncate(time.Minute).Equal(wantT.Truncate(time.Minute)) {
					selected = append(selected, hr)
				}
			}
		}
	case SelectTimeRange:
		var hasFrom, hasTo bool
		var fromT, toT time.Time
		if !rb.From.IsZero() && !rb.From.Invalid {
			fromT, hasFrom = rb.From.ToTime(time.Local)
		}
		if !rb.To.IsZero() && !rb.To.Invalid {
			toT, hasTo = rb.To.ToTime(time.Local)
		}
		for _, hr := range pool {
			ts, tok := parseRecordTime(hr.Timestamp)
			if !tok {
				continue
			}
			tm := ts.Truncate(time.Minute)
			if hasFrom && tm.Before(fromT.Truncate(time.Minute)) {
				continue
			}
			if hasTo && tm.After(toT.Truncate(time.Minute)) {
				continue
			}
			selected = append(selected, hr)
		}
	}

	if len(selected) == 0 {
		s.enqueueClass1Locked(NewASDU(CauseNoPeriod, ca, req.RAD, rb))
		return
	}

	useRange := sel == SelectOldestRange || sel == SelectPeriodRange || sel == SelectTimeRange
	firstIOA, lastIOA := uint8(0), uint8(255)
	if useRange && (rb.First > 0 || rb.Last > 0) {
		firstIOA, lastIOA = rb.First, rb.Last
		if lastIOA < firstIOA {
			s.enqueueClass1Locked(NewASDU(CauseNoObject, ca, req.RAD, rb))
			return
		}
	}

	outType := TotalsTypeForFamily(fam, s.cfg.CounterWidth)
	w, _ := CounterWidthOfType(outType)
	itemSize := w + 2
	maxPerFrame := (MaxASDUSize - ASDUHeaderSize - SizeCP40) / itemSize
	if maxPerFrame < 1 {
		maxPerFrame = 1
	}

	// Build candidate frames first to distinguish empty object range (COT=17).
	var frames []*ASDU
	for _, hr := range selected {
		ts, ok := parseRecordTime(hr.Timestamp)
		if !ok {
			ts = s.nowTimeLocked()
		}
		cp40 := CP40FromTime(ts, time.Local)
		var items []IntegratedTotalItem
		for _, pt := range hr.Points {
			if pt.IOA < firstIOA || pt.IOA > lastIOA {
				continue
			}
			val := pt.Value
			if w < 4 {
				mask := uint32((1 << uint(8*w)) - 1)
				val &= mask
			}
			items = append(items, IntegratedTotalItem{
				Addr:    pt.IOA,
				Value:   val,
				Quality: pt.Quality,
			})
		}
		if len(items) == 0 {
			continue
		}
		for i := 0; i < len(items); i += maxPerFrame {
			end := i + maxPerFrame
			if end > len(items) {
				end = len(items)
			}
			frames = append(frames, NewASDU(CauseRequest, ca, req.RAD, IntegratedTotalsBody{
				TypeID: outType,
				Totals: items[i:end],
				Time:   cp40,
			}))
		}
	}

	if len(frames) == 0 {
		s.enqueueClass1Locked(NewASDU(CauseNoObject, ca, req.RAD, rb))
		return
	}

	// DL/T 719 multi-frame response sequence queued in Class 1 with ACD=1 until termination:
	// ActCon (COT=7) -> N x Data (COT=5) -> ActTerm (COT=10)
	s.enqueueClass1Locked(NewASDU(CauseActivationCon, ca, req.RAD, rb))
	for _, fr := range frames {
		s.enqueueClass1Locked(fr)
	}
	s.enqueueClass1Locked(NewASDU(CauseActivationTerm, ca, req.RAD, rb))
}

func (s *Server) encodeCurrentTotalsLocked(rad uint8, fam TotalsFamily) []byte {
	if len(s.channels) == 0 {
		return nil
	}
	outType := TotalsTypeForFamily(fam, s.cfg.CounterWidth)
	w, _ := CounterWidthOfType(outType)
	maxItems := (MaxASDUSize - ASDUHeaderSize - SizeCP40) / (w + 2)
	items := make([]IntegratedTotalItem, 0, len(s.channels))
	for _, ch := range s.channels {
		if len(items) >= maxItems {
			break
		}
		val := ch.Value
		if w < 4 {
			val &= uint32((1 << uint(8*w)) - 1)
		}
		items = append(items, IntegratedTotalItem{Addr: ch.IOA, Value: val, Quality: ch.Quality})
	}
	b, err := NewASDU(CauseRequest, s.cfg.CommonAddress, rad, IntegratedTotalsBody{
		TypeID: outType,
		Totals: items,
		Time:   CP40FromTime(s.nowTimeLocked(), time.Local),
	}).Encode()
	if err != nil {
		return nil
	}
	return b
}

func (s *Server) enqueueClass1Locked(a *ASDU) {
	raw, err := a.Encode()
	if err != nil {
		return
	}
	s.class1 = append(s.class1, raw)
	if len(s.class1) > 512 {
		s.class1 = s.class1[len(s.class1)-512:]
	}
}

func (s *Server) nowTimeLocked() time.Time {
	return time.Now().Add(s.clockOffset)
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			s.stepSim()
		}
	}
}

func (s *Server) stepSim() {
	gc := s.gov.GetConfig()
	if len(gc.SimRules) == 0 {
		return
	}
	s.mu.Lock()
	s.simTick++
	tick := s.simTick
	changed := false
	for _, r := range gc.SimRules {
		if !r.Enabled {
			continue
		}
		ticks := uint64(r.IntervalMs / 200)
		if ticks < 1 {
			ticks = 1
		}
		if tick%ticks != 0 {
			continue
		}
		key := strings.TrimSpace(r.Target)
		if key == "" {
			continue
		}
		cur := s.simVals[key]
		next := core.EvalSimValue(r, cur, tick)
		s.simVals[key] = next
		val := uint32(math.Max(0, math.Round(next)))
		for i := range s.channels {
			if fmt.Sprintf("%d", s.channels[i].IOA) == key || strings.EqualFold(s.channels[i].Name, key) || strings.EqualFold(s.channels[i].NameEn, key) {
				s.channels[i].Value = val
				changed = true
				break
			}
		}
	}
	s.mu.Unlock()
	if changed {
		s.emitData(false)
	}
}

func (s *Server) SnapshotMap() map[string]any {
	s.mu.RLock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	chs := cloneChannels(s.channels)
	hist := cloneHistory(s.history)
	soes := cloneSOEs(s.soes)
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
		"soePushCount":    s.soePushCnt.Load(),
		"class1Queue":     c1Len,
		"class2Queue":     c2Len,
		"linkUp":          linkUp,
		"lastClockSync":   lastSync,
	}
	return map[string]any{
		"running":    running,
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"stats":      stats,
		"conns":      conns,
		"channels":   chs,
		"history":    hist,
		"soes":       soes,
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
	s.host.Emit("iec102:data", s.SnapshotMap())
}

func cloneChannels(in []CounterChannel) []CounterChannel {
	out := make([]CounterChannel, len(in))
	copy(out, in)
	return out
}

func cloneHistory(in []HistoryRecord) []HistoryRecord {
	out := make([]HistoryRecord, len(in))
	for i, hr := range in {
		hr.Points = append([]HistoryPoint(nil), hr.Points...)
		out[i] = hr
	}
	return out
}

func cloneSOEs(in []SOERecord) []SOERecord {
	out := make([]SOERecord, len(in))
	copy(out, in)
	return out
}
