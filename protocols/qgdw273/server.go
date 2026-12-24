package qgdw273

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type stagedWrite struct {
	devAddr byte
	items   []GenericItem
}

type serverConn struct {
	id         string
	conn       net.Conn
	peer       string
	sendMu     sync.Mutex
	mu         sync.Mutex
	dataActive bool
	vs         uint16
	vr         uint16
	ackSeq     uint16
	unackedRx  int
	staged     *stagedWrite
	cancelOp   atomic.Bool
	lastRx     time.Time
	lastAck    time.Time
	stopCh     chan struct{}
	closed     atomic.Bool
}

func (sc *serverConn) close() {
	if sc.closed.CompareAndSwap(false, true) {
		close(sc.stopCh)
		_ = sc.conn.Close()
	}
}

// Server implements a Q/GDW 273-2009 Appendix A substation TCP server.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu        sync.RWMutex
	cfg       ServerConfig
	filesDir  string
	running   bool
	ln        net.Listener
	conns     map[string]*serverConn
	connSeq   atomic.Uint64
	history   []HistoryRecord
	clockOff  time.Duration
	lastSync  time.Time
	simTick   uint64
	simCur    map[string]float64
	crcErrors atomic.Uint64
	addrMiss  atomic.Uint64

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:    host,
		gov:     core.NewServerGov(cfg.Governance),
		cfg:     cfg,
		conns:   make(map[string]*serverConn),
		history: defaultHistoryRecords(),
		simCur:  make(map[string]float64),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneServerConfig(s.cfg, s.gov.GetConfig())
}

func cloneServerConfig(c ServerConfig, g core.GovernanceConfig) ServerConfig {
	out := c
	out.Governance = g
	if b, err := json.Marshal(c.Devices); err == nil {
		_ = json.Unmarshal(b, &out.Devices)
	}
	if b, err := json.Marshal(c.SubstationGroups); err == nil {
		_ = json.Unmarshal(b, &out.SubstationGroups)
	}
	return out
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	// Keep running listen host/port untouched if active.
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
	}
	s.cfg = cfg
	s.filesDir = s.resolveFilesDirLocked(cfg.FileStoreDir)
	s.mu.Unlock()
	_ = ensureSampleFiles(s.FilesDir())
	s.emitSnapshot()
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) resolveFilesDirLocked(cfgDir string) string {
	if d := strings.TrimSpace(cfgDir); d != "" {
		return d
	}
	if s.host != nil && s.host.ConfigDir() != "" {
		return filepath.Join(s.host.ConfigDir(), DefaultFilesDirName)
	}
	return filepath.Join(".", "protocolSim", DefaultFilesDirName)
}

func (s *Server) FilesDir() string {
	s.mu.RLock()
	d := s.filesDir
	if d == "" {
		d = s.resolveFilesDirLocked(s.cfg.FileStoreDir)
	}
	s.mu.RUnlock()
	return d
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("QGDW273 服务端已在运行")
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.filesDir = s.resolveFilesDirLocked(cfg.FileStoreDir)
	filesDir := s.filesDir
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		s.logSys("ERROR", fmt.Sprintf("监听 %s 失败: %v", addr, err), true)
		return err
	}
	s.ln = ln
	s.running = true
	s.stopCh = make(chan struct{})
	s.conns = make(map[string]*serverConn)
	s.gov.MarkStarted()
	s.wg.Add(2)
	s.mu.Unlock()

	if err := ensureSampleFiles(filesDir); err != nil {
		s.logSys("ERROR", "初始化示例录波/归档文件失败: "+err.Error(), true)
	}
	s.logSys("START", fmt.Sprintf("QGDW273 子站服务启动，监听 tcp://%s", ln.Addr().String()), false)
	go s.acceptLoop(ln)
	go s.simLoop(s.stopCh)
	s.emitSnapshot()
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.ln
	s.ln = nil
	stopCh := s.stopCh
	conns := make([]*serverConn, 0, len(s.conns))
	for _, sc := range s.conns {
		conns = append(conns, sc)
	}
	s.conns = make(map[string]*serverConn)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, sc := range conns {
		sc.close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", "QGDW273 子站服务已停止", false)
	s.emitSnapshot()
	return nil
}

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ln != nil {
		return "tcp://" + s.ln.Addr().String()
	}
	return fmt.Sprintf("tcp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.crcErrors.Store(0)
	s.addrMiss.Store(0)
	s.emitSnapshot()
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) acceptLoop(ln net.Listener) {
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
			time.Sleep(30 * time.Millisecond)
			continue
		}
		peer := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			_ = conn.Close()
			s.logSys("REJECT", reason, true)
			s.emitSnapshot()
			continue
		}
		id := fmt.Sprintf("q273-%d", s.connSeq.Add(1))
		sc := &serverConn{
			id:      id,
			conn:    conn,
			peer:    peer,
			lastRx:  time.Now(),
			lastAck: time.Now(),
			stopCh:  make(chan struct{}),
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[id] = sc
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, "未激活 (待 STARTDT)", sc.close)
		s.logSys("CONNECT", fmt.Sprintf("主站已连接: %s (id=%s)", peer, id), false)
		s.emitSnapshot()
		go s.handleConn(sc)
	}
}

func (s *Server) handleConn(sc *serverConn) {
	defer func() {
		sc.close()
		s.mu.Lock()
		delete(s.conns, sc.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(sc.id)
		s.logSys("DISCONNECT", fmt.Sprintf("主站已断开: %s (id=%s)", sc.peer, sc.id), false)
		s.emitSnapshot()
		s.wg.Done()
	}()

	go s.connTimerLoop(sc)

	for {
		raw, err := ReadAPDU(sc.conn)
		if err != nil {
			if !sc.closed.Load() && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.crcErrors.Add(1)
				s.gov.IncError()
				s.gov.TouchConn(sc.id, 0, 0, true)
				s.logSys("ERROR", fmt.Sprintf("来自 %s 的帧错误: %v", sc.peer, err), true)
			}
			return
		}
		sc.mu.Lock()
		sc.lastRx = time.Now()
		sc.mu.Unlock()

		apdu, err := DecodeAPDU(raw)
		if err != nil {
			s.crcErrors.Add(1)
			s.gov.IncError()
			s.gov.TouchConn(sc.id, len(raw), 0, true)
			s.logFrame(core.DirRX, sc.peer, "BAD", err.Error(), raw, true)
			continue
		}
		s.gov.IncRx(len(raw))
		s.gov.TouchConn(sc.id, len(raw), 0, false)
		s.handleAPDU(sc, apdu)
	}
}

func (s *Server) connTimerLoop(sc *serverConn) {
	tk := time.NewTicker(500 * time.Millisecond)
	defer tk.Stop()
	for {
		select {
		case <-sc.stopCh:
			return
		case <-tk.C:
			s.mu.RLock()
			t2 := time.Duration(s.cfg.T2) * time.Second
			t3 := time.Duration(s.cfg.T3) * time.Second
			s.mu.RUnlock()

			now := time.Now()
			sc.mu.Lock()
			needS := sc.unackedRx > 0 && now.Sub(sc.lastAck) >= t2
			vr := sc.vr
			if needS {
				sc.unackedRx = 0
				sc.ackSeq = vr
				sc.lastAck = now
			}
			needTest := now.Sub(sc.lastRx) >= t3
			if needTest {
				sc.lastRx = now
			}
			sc.mu.Unlock()

			if needS {
				_ = s.sendRaw(sc, EncodeSFrame(vr), "S-ACK", fmt.Sprintf("S 帧延时确认 N(R)=%d", vr), false)
			}
			if needTest {
				_ = s.sendRaw(sc, EncodeUFrame(UTestFRAct), "U-TESTFR", "TESTFR act (空闲心跳)", false)
			}
		}
	}
}

func (s *Server) handleAPDU(sc *serverConn, apdu APDU) {
	switch apdu.Kind {
	case FrameU:
		s.logFrame(core.DirRX, sc.peer, "U", UCtrlLabel(apdu.UCtl), apdu.Raw, false)
		switch apdu.UCtl {
		case UStartDTAct:
			sc.mu.Lock()
			sc.dataActive = true
			sc.mu.Unlock()
			s.gov.SetConnIdentity(sc.id, "已激活 (STARTDT)")
			_ = s.sendRaw(sc, EncodeUFrame(UStartDTCon), "U", UCtrlLabel(UStartDTCon), false)
			s.emitSnapshot()
		case UStopDTAct:
			sc.mu.Lock()
			sc.dataActive = false
			sc.mu.Unlock()
			s.gov.SetConnIdentity(sc.id, "已停止传输 (STOPDT)")
			_ = s.sendRaw(sc, EncodeUFrame(UStopDTCon), "U", UCtrlLabel(UStopDTCon), false)
			s.emitSnapshot()
		case UTestFRAct:
			_ = s.sendRaw(sc, EncodeUFrame(UTestFRCon), "U", UCtrlLabel(UTestFRCon), false)
		case UTestFRCon:
			// keep-alive acknowledged
		}
		return
	case FrameS:
		s.logFrame(core.DirRX, sc.peer, "S", fmt.Sprintf("S 帧确认 N(R)=%d", apdu.NR), apdu.Raw, false)
		return
	case FrameI:
		s.logFrame(core.DirRX, sc.peer, fmt.Sprintf("ASDU%d", asduTypeOf(apdu.ASDU)), asduSummary(apdu.ASDU), apdu.Raw, false)
		sc.mu.Lock()
		sc.vr = (apdu.NS + 1) & 0x7FFF
		sc.unackedRx++
		w := s.cfg.W
		needS := sc.unackedRx >= w
		vr := sc.vr
		if needS {
			sc.unackedRx = 0
			sc.ackSeq = vr
			sc.lastAck = time.Now()
		}
		sc.mu.Unlock()

		if len(apdu.ASDU) < 5 {
			s.gov.IncError()
			return
		}
		if apdu.ASDU[2] == COTCancel {
			sc.cancelOp.Store(true)
			s.logSys("CANCEL", fmt.Sprintf("收到取消操作命令 (ASDU%d, COT=0xFC)", apdu.ASDU[0]), false)
			s.sendImmediateS(sc)
			return
		}
		sc.cancelOp.Store(false)

		if needS {
			_ = s.sendRaw(sc, EncodeSFrame(vr), "S-ACK", fmt.Sprintf("S 帧确认 N(R)=%d", vr), false)
		}
		s.handleASDU(sc, apdu.ASDU)
	}
}

func asduTypeOf(asdu []byte) byte {
	if len(asdu) == 0 {
		return 0
	}
	return asdu[0]
}

func (s *Server) sendImmediateS(sc *serverConn) {
	sc.mu.Lock()
	vr := sc.vr
	if sc.unackedRx == 0 {
		sc.mu.Unlock()
		return
	}
	sc.unackedRx = 0
	sc.ackSeq = vr
	sc.lastAck = time.Now()
	sc.mu.Unlock()
	_ = s.sendRaw(sc, EncodeSFrame(vr), "S-ACK", fmt.Sprintf("S 帧确认 N(R)=%d", vr), false)
}

func (s *Server) applyFaultOrDelay(sc *serverConn, opKey, target string) (core.FaultOutcome, bool, bool) {
	if delay := s.gov.ResponseDelay(); delay > 0 {
		if !sleepStop(sc.stopCh, delay) {
			return core.FaultOutcome{}, false, true
		}
	}
	if fo, hit := s.gov.MatchFault(opKey, target); hit {
		s.logSys("FAULT", fmt.Sprintf("命中异常注入规则 %s: op=%s target=%s action=%s", fo.RuleID, opKey, target, fo.Action), true)
		switch fo.Action {
		case core.FaultDelay:
			if fo.Delay > 0 {
				sleepStop(sc.stopCh, fo.Delay)
			}
			return fo, true, false
		case core.FaultDrop:
			s.gov.IncDropped()
			return fo, true, true
		case core.FaultDisconnect:
			sc.close()
			return fo, true, true
		default:
			return fo, true, false
		}
	}
	return core.FaultOutcome{}, false, false
}

func sleepStop(stopCh <-chan struct{}, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-stopCh:
		return false
	case <-tm.C:
		return true
	}
}

func (s *Server) handleASDU(sc *serverConn, asdu []byte) {
	typ, cot := asdu[0], asdu[2]
	addr := DecodeASDUAddr(asdu[3], asdu[4])
	opKey := fmt.Sprintf("ASDU%d", typ)
	target := fmt.Sprintf("dev:%d", addr.DevAddr)

	if s.gov.IsOpDisabled(opKey) {
		s.gov.IncError()
		s.sendIFrame(sc, BuildNoDataASDU10(addr, safeByte(asdu, 7), 0, 0, 0), true)
		s.logSys("DISABLED", fmt.Sprintf("命令 %s 已被禁用，已回复 COT=43", opKey), true)
		return
	}

	fo, hit, stop := s.applyFaultOrDelay(sc, opKey, target)
	if stop {
		return
	}
	if hit && fo.Action == core.FaultErrorCode {
		errCot := COTGenWriteNeg
		if parsed, err := strconv.ParseUint(strings.TrimSpace(fo.ErrorCode), 0, 8); err == nil {
			errCot = byte(parsed)
		}
		lo, hi := addr.Encode()
		errASDU := []byte{TypASDU10, 0x81, errCot, lo, hi, FUNGeneric, INFReadGroupAll, safeByte(asdu, 7), 1, 0, 0, 0, DTFailCode, 1, 1, 2}
		s.sendIFrame(sc, errASDU, true)
		return
	}

	// Enforce strict directionality (monitor-only ASDUs are illegal from master).
	if isMonitorOnlyType(typ) {
		s.gov.IncError()
		s.logSys("ERROR", fmt.Sprintf("方向违规: 主站下发了仅允许子站上送的 %s", TypeLabel(typ)), true)
		s.sendIFrame(sc, BuildNoDataASDU10(addr, safeByte(asdu, 7), 0, 0, 0), true)
		return
	}

	switch typ {
	case TypASDU6: // Broadcast time sync (Table A.17)
		if len(asdu) >= 14 {
			t, inv, _ := DecodeCP56Time2a(asdu[7:14])
			if !inv && !t.IsZero() {
				s.mu.Lock()
				s.clockOff = time.Until(t)
				s.lastSync = t
				s.mu.Unlock()
				s.logSys("TIMESYNC", fmt.Sprintf("已接受主站对时: %s", t.Format("2006-01-02 15:04:05.000")), false)
			}
		}
		s.sendImmediateS(sc)
		_ = cot

	case TypASDU7: // General Interrogation (Table A.37)
		if len(asdu) < 8 {
			return
		}
		scn := asdu[7]
		s.handleGI(sc, addr, scn, fo)

	case TypASDU21: // Generic Read (Tables A.7-A.32)
		s.handleGenericRead(sc, addr, asdu, fo)

	case TypASDU10: // Generic Write (Tables A.33-A.36)
		s.handleGenericWrite(sc, addr, asdu, fo)

	case TypASDU15: // Summon disturbance file list (Table A.42)
		if len(asdu) < 22 {
			return
		}
		inf, rii := asdu[6], asdu[7]
		st, _, _ := DecodeCP56Time2a(asdu[8:15])
		et, _, _ := DecodeCP56Time2a(asdu[15:22])
		entries := listDistEntries(s.FilesDir(), inf, st, et)
		for _, f := range BuildASDU16Frames(inf, rii, st, et, entries) {
			if sc.cancelOp.Load() {
				return
			}
			s.sendIFrameWithFault(sc, f, fo)
		}

	case TypASDU13: // Summon disturbance file (Table A.44)
		if len(asdu) < 80 {
			return
		}
		inf, rii := asdu[6], asdu[7]
		name := getFixedStr(asdu[8:72])
		startPos := binary.LittleEndian.Uint32(asdu[72:76])
		bundle, err := loadDistBundle(s.FilesDir(), name)
		if err != nil {
			s.gov.IncError()
			s.logSys("ERROR", "召唤录波文件失败: "+err.Error(), true)
			s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, 0, 0, 0), true)
			return
		}
		for _, f := range BuildASDU14Frames(inf, rii, bundle, startPos) {
			if sc.cancelOp.Load() {
				return
			}
			s.sendIFrameWithFault(sc, f, fo)
		}

	case TypASDU101: // Summon general file list (Table A.47)
		if len(asdu) < 122 {
			return
		}
		rii := asdu[7]
		st, _, _ := DecodeCP56Time2a(asdu[8:15])
		et, _, _ := DecodeCP56Time2a(asdu[15:22])
		pat := getFixedStr(asdu[22:122])
		entries := listGenEntries(s.FilesDir(), pat, st, et)
		for _, f := range BuildASDU102Frames(rii, st, et, entries) {
			if sc.cancelOp.Load() {
				return
			}
			s.sendIFrameWithFault(sc, f, fo)
		}

	case TypASDU103: // Summon general file (Table A.50)
		if len(asdu) < 112 {
			return
		}
		rii := asdu[7]
		name := getFixedStr(asdu[8:108])
		startPos := binary.LittleEndian.Uint32(asdu[108:112])
		bundle, err := loadGenBundle(s.FilesDir(), name)
		if err != nil {
			s.gov.IncError()
			s.logSys("ERROR", "召唤一般文件失败: "+err.Error(), true)
			s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, 0, 0, 0), true)
			return
		}
		for _, f := range BuildASDU104Frames(rii, bundle, startPos) {
			if sc.cancelOp.Load() {
				return
			}
			s.sendIFrameWithFault(sc, f, fo)
		}

	case TypASDU17: // Summon fault history (Table A.53)
		if len(asdu) < 22 {
			return
		}
		inf, evType := asdu[6], asdu[7]
		st, _, _ := DecodeCP56Time2a(asdu[8:15])
		et, _, _ := DecodeCP56Time2a(asdu[15:22])
		recs := s.filterHistory(addr.DevAddr, evType, st, et)
		for _, f := range BuildASDU18Frames(addr, inf, st, et, recs) {
			if sc.cancelOp.Load() {
				return
			}
			s.sendIFrameWithFault(sc, f, fo)
		}

	default:
		s.gov.IncError()
		s.sendIFrame(sc, BuildNoDataASDU10(addr, safeByte(asdu, 7), 0, 0, 0), true)
	}
}

func safeByte(b []byte, idx int) byte {
	if idx >= 0 && idx < len(b) {
		return b[idx]
	}
	return 0
}

func (s *Server) handleGI(sc *serverConn, addr ASDUAddr, scn byte, fo core.FaultOutcome) {
	s.mu.RLock()
	devices := s.cfg.Devices
	strict := s.cfg.StrictDevAddr
	var items []DPIItem
	if addr.DevAddr == 0 {
		// Substation GI: return communication status (FUN=253) and run status (FUN=251) of all devices.
		for _, d := range devices {
			commDPI := byte(1)
			if d.CommOnline {
				commDPI = 2
			}
			runDPI := byte(1)
			if d.RunStatus == 1 {
				runDPI = 2
			}
			items = append(items,
				DPIItem{FUN: FUNCommStatus, INF: d.DevAddr, DPI: commDPI},
				DPIItem{FUN: FUNRunStatus, INF: d.DevAddr, DPI: runDPI},
			)
		}
	} else {
		found := false
		for _, d := range devices {
			if d.DevAddr == addr.DevAddr {
				found = true
				for _, pt := range d.StatusPoints {
					items = append(items, DPIItem{FUN: pt.FUN, INF: pt.INF, DPI: pt.DPI})
				}
				break
			}
		}
		if !found && strict {
			s.addrMiss.Add(1)
			s.mu.RUnlock()
			s.sendIFrame(sc, BuildNoDataASDU10(addr, scn, 0, 0, 0), true)
			return
		}
	}
	s.mu.RUnlock()

	for _, f := range BuildASDU42Frames(addr, items, scn) {
		if sc.cancelOp.Load() {
			return
		}
		s.sendIFrameWithFault(sc, f, fo)
	}
	s.sendIFrame(sc, BuildASDU8(addr.DevAddr, scn), false)
}

func (s *Server) findGroups(devAddr byte) ([]GenericGroupModel, bool) {
	if devAddr == 0 {
		return s.cfg.SubstationGroups, true
	}
	for _, d := range s.cfg.Devices {
		if d.DevAddr == devAddr {
			return d.Groups, true
		}
	}
	return nil, false
}

func (s *Server) handleGenericRead(sc *serverConn, addr ASDUAddr, asdu []byte, fo core.FaultOutcome) {
	if len(asdu) < 9 {
		return
	}
	inf, rii := asdu[6], asdu[7]
	var group, entry, kod byte
	if len(asdu) >= 12 {
		group, entry, kod = asdu[9], asdu[10], asdu[11]
	}

	s.mu.RLock()
	groups, ok := s.findGroups(addr.DevAddr)
	if !ok {
		s.addrMiss.Add(1)
		s.mu.RUnlock()
		s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, group, entry, kod), true)
		return
	}

	switch inf {
	case INFReadGroupDirs: // F0: all group titles
		var items []GenericItem
		for _, g := range groups {
			items = append(items, GenericItem{
				Group:    g.Group,
				Entry:    0,
				KOD:      KODDesc,
				DataType: DTOs8ASCII,
				DataSize: byte(len(g.Title)),
				DataNum:  1,
				GID:      []byte(g.Title),
			})
		}
		s.mu.RUnlock()
		for _, f := range buildASDU10Frames(addr, COTGenRead, inf, rii, items) {
			s.sendIFrameWithFault(sc, f, fo)
		}

	case INFReadGroupAll: // F1: all entries of a group
		grp := findGroup(groups, group)
		if grp == nil {
			s.mu.RUnlock()
			s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, group, entry, kod), true)
			return
		}
		// Per A.7.16, soft strap & fault qty groups have no attribute structure (KOD=0x67).
		if kod == KODAttr && (strings.Contains(grp.Title, "软压板") || strings.Contains(grp.Title, "故障量")) {
			s.mu.RUnlock()
			s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, group, entry, kod), false)
			return
		}
		var items []GenericItem
		for _, e := range grp.Items {
			switch kod {
			case KODDesc:
				items = append(items, encodeEntryDescItem(group, e))
			case KODAttr:
				if it, has := encodeEntryAttrItem(group, e); has {
					items = append(items, it)
				}
			case KODActual, KODDBActual:
				items = append(items, encodeEntryValueItem(group, e, KODActual))
			default:
				s.mu.RUnlock()
				s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, group, entry, kod), true)
				return
			}
		}
		s.mu.RUnlock()
		if len(items) == 0 {
			s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, group, entry, kod), false)
			return
		}
		for _, f := range buildASDU10Frames(addr, COTGenRead, inf, rii, items) {
			s.sendIFrameWithFault(sc, f, fo)
		}

	case INFReadEntryDir: // F3: ASDU11 directory of one entry
		grp := findGroup(groups, group)
		ent := findEntry(grp, entry)
		if ent == nil {
			s.mu.RUnlock()
			s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, group, entry, kod), true)
			return
		}
		items := []GenericItem{encodeEntryValueItem(group, *ent, KODActual)}
		if attr, has := encodeEntryAttrItem(group, *ent); has {
			items = append(items, attr)
		}
		items = append(items, encodeEntryDescItem(group, *ent))
		s.mu.RUnlock()
		s.sendIFrameWithFault(sc, BuildASDU11(addr, rii, group, entry, items), fo)

	case INFReadEntryOne: // F4: single entry value/attr/desc
		grp := findGroup(groups, group)
		ent := findEntry(grp, entry)
		if ent == nil {
			s.mu.RUnlock()
			s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, group, entry, kod), true)
			return
		}
		var it GenericItem
		switch kod {
		case KODDesc:
			it = encodeEntryDescItem(group, *ent)
		case KODAttr:
			var has bool
			it, has = encodeEntryAttrItem(group, *ent)
			if !has {
				s.mu.RUnlock()
				s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, group, entry, kod), false)
				return
			}
		case KODActual, KODDBActual:
			it = encodeEntryValueItem(group, *ent, KODActual)
		default:
			s.mu.RUnlock()
			s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, group, entry, kod), true)
			return
		}
		s.mu.RUnlock()
		for _, f := range buildASDU10Frames(addr, COTGenRead, inf, rii, []GenericItem{it}) {
			s.sendIFrameWithFault(sc, f, fo)
		}

	default:
		s.mu.RUnlock()
		s.sendIFrame(sc, BuildNoDataASDU10(addr, rii, group, entry, kod), true)
	}
}

func findGroup(groups []GenericGroupModel, g byte) *GenericGroupModel {
	for i := range groups {
		if groups[i].Group == g {
			return &groups[i]
		}
	}
	return nil
}

func findEntry(grp *GenericGroupModel, e byte) *GenericEntryModel {
	if grp == nil {
		return nil
	}
	for i := range grp.Items {
		if grp.Items[i].Entry == e {
			return &grp.Items[i]
		}
	}
	return nil
}

func (s *Server) handleGenericWrite(sc *serverConn, addr ASDUAddr, asdu []byte, fo core.FaultOutcome) {
	if len(asdu) < 9 {
		return
	}
	inf := asdu[6]
	rii, _, _, items, err := parseASDU10Items(asdu)
	if err != nil {
		s.gov.IncError()
		s.sendIFrame(sc, buildWriteReply(addr, COTGenWriteNeg, inf, rii, nil), true)
		return
	}
	s.mu.RLock()
	allowed := s.cfg.AllowRemoteWrite
	s.mu.RUnlock()
	if !allowed {
		s.logSys("DENY", "远方修改定值/切区/压板当前处于关闭状态，已回复 COT=41 否定确认", true)
		s.sendIFrame(sc, buildWriteReply(addr, COTGenWriteNeg, inf, rii, items), true)
		return
	}

	switch inf {
	case INFWritePrepare: // F9: stage writes, confirm with COT=44 (0x2C)
		if len(items) == 0 {
			s.sendIFrame(sc, buildWriteReply(addr, COTGenWriteNeg, inf, rii, nil), true)
			return
		}
		// Validate target entries exist.
		s.mu.RLock()
		groups, ok := s.findGroups(addr.DevAddr)
		valid := ok
		if valid {
			for _, it := range items {
				if findEntry(findGroup(groups, it.Group), it.Entry) == nil {
					valid = false
					break
				}
			}
		}
		s.mu.RUnlock()
		if !valid {
			s.addrMiss.Add(1)
			s.sendIFrame(sc, buildWriteReply(addr, COTGenWriteNeg, inf, rii, items), true)
			return
		}
		sc.mu.Lock()
		sc.staged = &stagedWrite{devAddr: addr.DevAddr, items: items}
		sc.mu.Unlock()
		s.sendIFrameWithFault(sc, buildWriteReply(addr, COTGenWriteCon, inf, rii, items), fo)

	case INFWriteExecute: // FA: apply staged writes, confirm with COT=40 (0x28)
		sc.mu.Lock()
		st := sc.staged
		sc.staged = nil
		sc.mu.Unlock()
		if st == nil || st.devAddr != addr.DevAddr {
			s.sendIFrame(sc, buildWriteReply(addr, COTGenWriteNeg, inf, rii, nil), true)
			return
		}
		s.mu.Lock()
		groups, ok := s.findGroups(st.devAddr)
		if ok {
			for _, it := range st.items {
				grp := findGroup(groups, it.Group)
				ent := findEntry(grp, it.Entry)
				if ent == nil {
					continue
				}
				applyGenericWriteValue(ent, it)
				// Sync activeGroup when zone entry updated.
				if ent.AttrKind == "zone" {
					for i := range s.cfg.Devices {
						if s.cfg.Devices[i].DevAddr == st.devAddr {
							s.cfg.Devices[i].ActiveGroup = byte(ent.UintVal)
						}
					}
				}
			}
		}
		s.mu.Unlock()
		s.sendIFrameWithFault(sc, buildWriteReply(addr, COTGenWriteCmd, inf, rii, nil), fo)
		// Emit setting-change alert (FUN=252) per A.3.3.2(3).
		s.broadcastASDU(BuildASDU1(addr, s.spontCOT(addr.DevAddr), FUNSettingChg, addr.DevAddr, 2, s.now(), time.Now(), 0))
		s.emitSnapshot()

	default:
		s.sendIFrame(sc, buildWriteReply(addr, COTGenWriteNeg, inf, rii, nil), true)
	}
}

func buildWriteReply(addr ASDUAddr, cot, inf, rii byte, items []GenericItem) []byte {
	return buildASDU10Frames(addr, cot, inf, rii, items)[0]
}

func applyGenericWriteValue(ent *GenericEntryModel, it GenericItem) {
	switch it.DataType {
	case DTR3223:
		if f, ok := it.Value.(float32); ok {
			ent.FloatVal = float64(f)
			ent.ValueKind = "float"
		}
	case DTUI:
		if u, ok := it.Value.(uint32); ok {
			ent.UintVal = u
		}
	case DTOs8ASCII:
		if s, ok := it.Value.(string); ok {
			ent.StrVal = s
			ent.ValueKind = "string"
		}
	}
}

func (s *Server) filterHistory(devAddr, evType byte, start, end time.Time) []HistoryRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []HistoryRecord
	for _, r := range s.history {
		if devAddr != 0 && devAddr != 0xFF && r.DevAddr != devAddr {
			continue
		}
		if evType != 0xFF && evType != 0 && r.FaultType != evType {
			continue
		}
		if !start.IsZero() && r.RecvTime.Before(start) {
			continue
		}
		if !end.IsZero() && r.RecvTime.After(end) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (s *Server) now() time.Time {
	s.mu.RLock()
	off := s.clockOff
	s.mu.RUnlock()
	return time.Now().Add(off)
}

func (s *Server) spontCOT(devAddr byte) byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.cfg.Devices {
		if d.DevAddr == devAddr && d.RunStatus == 3 {
			return COTTestMode // A.3.3.2(4): 检修状态置 COT=0x07
		}
	}
	return COTSpontaneous
}

func (s *Server) sendIFrame(sc *serverConn, asdu []byte, isErr bool) {
	sc.mu.Lock()
	ns, nr := sc.vs, sc.vr
	sc.vs = (sc.vs + 1) & 0x7FFF
	sc.unackedRx = 0
	sc.ackSeq = nr
	sc.lastAck = time.Now()
	sc.mu.Unlock()
	raw, err := EncodeIFrame(ns, nr, asdu)
	if err != nil {
		s.logSys("ERROR", "编码 I 帧失败: "+err.Error(), true)
		return
	}
	_ = s.sendRaw(sc, raw, fmt.Sprintf("ASDU%d", asduTypeOf(asdu)), asduSummary(asdu), isErr)
}

func (s *Server) sendIFrameWithFault(sc *serverConn, asdu []byte, fo core.FaultOutcome) {
	if fo.Action == core.FaultCorruptChecksum || fo.Action == core.FaultTruncate {
		sc.mu.Lock()
		ns, nr := sc.vs, sc.vr
		sc.vs = (sc.vs + 1) & 0x7FFF
		sc.mu.Unlock()
		raw, err := EncodeIFrame(ns, nr, asdu)
		if err != nil {
			return
		}
		// Corrupt length high-byte reserved bit (index 2) or truncate frame.
		corrupted := core.ApplyFrameFault(fo.Action, raw, 2)
		_ = s.sendRaw(sc, corrupted, fmt.Sprintf("ASDU%d-FAULT", asduTypeOf(asdu)), fmt.Sprintf("异常注入(%s): %s", fo.Action, asduSummary(asdu)), true)
		return
	}
	s.sendIFrame(sc, asdu, false)
}

func (s *Server) sendRaw(sc *serverConn, raw []byte, fc, summary string, isErr bool) error {
	sc.sendMu.Lock()
	defer sc.sendMu.Unlock()
	_ = sc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := sc.conn.Write(raw)
	if err != nil {
		return err
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(sc.id, 0, len(raw), isErr)
	s.logFrame(core.DirTX, sc.peer, fc, summary, raw, isErr)
	return nil
}

func (s *Server) broadcastASDU(asdu []byte) {
	s.mu.RLock()
	conns := make([]*serverConn, 0, len(s.conns))
	for _, sc := range s.conns {
		sc.mu.Lock()
		active := sc.dataActive
		sc.mu.Unlock()
		if active {
			conns = append(conns, sc)
		}
	}
	s.mu.RUnlock()
	for _, sc := range conns {
		s.sendIFrame(sc, asdu, false)
	}
}

// PushEvent emits spontaneous monitor frames (ASDU1/2/4/10/12/105).
func (s *Server) PushEvent(kind string, params json.RawMessage) error {
	var p struct {
		DevAddr  byte    `json:"devAddr"`
		FUN      byte    `json:"fun"`
		INF      byte    `json:"inf"`
		DPI      byte    `json:"dpi"`
		RETMs    uint16  `json:"retMs"`
		FAN      uint16  `json:"fan"`
		SCL      float32 `json:"scl"`
		FPT      byte    `json:"fpt"`
		JPT      byte    `json:"jpt"`
		FileName     string  `json:"fileName"`
		WaveFileName string  `json:"waveFileName"`
		BayName      string  `json:"bayName"`
		Group    byte    `json:"group"`
		Entry    byte    `json:"entry"`
		Value    float32 `json:"value"`
	}
	_ = json.Unmarshal(params, &p)
	if p.DevAddr == 0 && kind != "asdu105" && kind != "config_change" {
		p.DevAddr = 1
	}
	if p.DPI == 0 {
		p.DPI = 2
	}
	now := s.now()
	cot := s.spontCOT(p.DevAddr)
	switch strings.ToLower(kind) {
	case "config_change":
		s.broadcastASDU(BuildASDU1(ASDUAddr{DevAddr: 0}, COTSpontaneous, FUNSubstation, INFConfigChange, 2, now, time.Now(), 0))
	case "asdu1":
		if p.FUN == 0 {
			p.FUN = 178
		}
		if p.INF == 0 {
			p.INF = 3
		}
		s.broadcastASDU(BuildASDU1(ASDUAddr{DevAddr: p.DevAddr}, cot, p.FUN, p.INF, p.DPI, now, time.Now(), 0))
		s.appendHistory(HistoryRecord{DevAddr: p.DevAddr, FaultType: 3, FUN: p.FUN, INF: p.INF, DPI: p.DPI, FaultTime: now, RecvTime: time.Now()})
	case "asdu2":
		if p.FUN == 0 {
			p.FUN = 178
		}
		if p.INF == 0 {
			p.INF = 104
		}
		if p.FAN == 0 {
			p.FAN = uint16(100 + len(s.history))
		}
		s.broadcastASDU(BuildASDU2(ASDUAddr{DevAddr: p.DevAddr}, cot, p.FUN, p.INF, p.DPI, p.RETMs, p.FAN, now, time.Now(), 0))
		s.appendHistory(HistoryRecord{DevAddr: p.DevAddr, FaultType: 1, FUN: p.FUN, INF: p.INF, DPI: p.DPI, RETMs: p.RETMs, FAN: p.FAN, FaultTime: now, RecvTime: time.Now(), FaultQties: []HistoryFaultQty{{Group: 15, Item: 1, Value: 12.64}}})
	case "asdu4":
		if p.FUN == 0 {
			p.FUN = 178
		}
		if p.SCL == 0 {
			p.SCL = 12.64
		}
		s.broadcastASDU(BuildASDU4(ASDUAddr{DevAddr: p.DevAddr}, cot, p.FUN, p.INF, p.SCL, p.RETMs, p.FAN, now, 0))
	case "asdu10_fault":
		if p.Group == 0 {
			p.Group = 15
		}
		if p.Entry == 0 {
			p.Entry = 1
		}
		if p.Value == 0 {
			p.Value = 18.75
		}
		et := EncodeCP56Time2a(now)
		rt := EncodeCP56Time2a(time.Now())
		tPair := append(et[:], rt[:]...)
		items := []GenericItem{
			{Group: p.Group, Entry: 0, KOD: KODActual, DataType: DTBinTime, DataSize: 14, DataNum: 1, GID: tPair},
			{Group: p.Group, Entry: p.Entry, KOD: KODActual, DataType: DTR3223, DataSize: 4, DataNum: 1, GID: encodeF32(p.Value)},
		}
		for _, f := range buildASDU10Frames(ASDUAddr{DevAddr: p.DevAddr}, cot, INFReadGroupAll, 0, items) {
			s.broadcastASDU(f)
		}
	case "asdu12":
		if p.FPT == 0 {
			p.FPT = 0x89 // A相接地故障
		}
		if p.JPT == 0 {
			p.JPT = 0x81 // A相跳闸
		}
		if p.SCL == 0 {
			p.SCL = 12.64
		}
		if p.WaveFileName == "" {
			p.WaveFileName = "20260416143025123"
		}
		if p.BayName == "" {
			p.BayName = "大乙一线"
		}
		var phasors [24]float32
		phasors[0], phasors[1] = 18.75, -72.5
		s.broadcastASDU(BuildASDU12(DisturbanceReport{
			DevAddr: p.DevAddr, FUN: 178, INF: 104, FPT: p.FPT, JPT: p.JPT,
			SCL: p.SCL, RecloseDPI: 2, RecloseTimeMs: 620, Phasors: phasors,
			FaultTime: now, WaveFileName: p.WaveFileName, BayName: p.BayName, RecvTime: time.Now(),
		}, cot))
	case "asdu105":
		fn := p.FileName
		if fn == "" {
			fn = "fault_report_01.txt"
		}
		s.broadcastASDU(BuildASDU105([]string{fn}, now))
	default:
		return fmt.Errorf("未知上送事件类型: %s", kind)
	}
	return nil
}

func (s *Server) appendHistory(r HistoryRecord) {
	s.mu.Lock()
	s.history = append(s.history, r)
	if len(s.history) > 200 {
		s.history = s.history[len(s.history)-200:]
	}
	s.mu.Unlock()
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	tk := time.NewTicker(200 * time.Millisecond)
	defer tk.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case <-tk.C:
			rules := s.gov.GetConfig().SimRules
			if len(rules) == 0 {
				continue
			}
			now := time.Now()
			s.mu.Lock()
			s.simTick++
			tick := s.simTick
			var autoPushASDUs [][]byte
			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				if prev, ok := lastRun[r.ID]; ok && now.Sub(prev) < time.Duration(r.IntervalMs)*time.Millisecond {
					continue
				}
				lastRun[r.ID] = now
				dev, grp, ent, ok := parseSimTarget(r.Target)
				if !ok {
					continue
				}
				cur := s.simCur[r.Target]
				next := core.EvalSimValue(r, cur, tick)
				s.simCur[r.Target] = next
				for di := range s.cfg.Devices {
					if s.cfg.Devices[di].DevAddr != dev {
						continue
					}
					d := &s.cfg.Devices[di]
					if grp == 0 {
						// Status point target: dev:0:entryIndex
						idx := int(ent)
						if idx >= 0 && idx < len(d.StatusPoints) {
							dpi := byte(1)
							if next > (r.Min+r.Max)/2 {
								dpi = 2
							}
							if d.StatusPoints[idx].DPI != dpi {
								d.StatusPoints[idx].DPI = dpi
								if r.AutoPush {
									cot := COTSpontaneous
									if d.RunStatus == 3 {
										cot = COTTestMode
									}
									autoPushASDUs = append(autoPushASDUs, BuildASDU1(ASDUAddr{DevAddr: dev}, cot, d.StatusPoints[idx].FUN, d.StatusPoints[idx].INF, dpi, now, now, 0))
								}
							}
						}
						continue
					}
					if g := findGroup(d.Groups, grp); g != nil {
						if e := findEntry(g, ent); e != nil {
							e.FloatVal = next
							if r.AutoPush {
								autoPushASDUs = append(autoPushASDUs, buildASDU10Frames(ASDUAddr{DevAddr: dev}, COTSpontaneous, INFReadGroupAll, 0, []GenericItem{encodeEntryValueItem(grp, *e, KODActual)})...)
							}
						}
					}
				}
			}
			s.mu.Unlock()
			for _, a := range autoPushASDUs {
				s.broadcastASDU(a)
			}
			if len(autoPushASDUs) > 0 {
				s.emitSnapshot()
			}
		}
	}
}

func parseSimTarget(t string) (dev, grp, ent byte, ok bool) {
	parts := strings.Split(strings.TrimSpace(t), ":")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	a, e1 := strconv.Atoi(parts[0])
	b, e2 := strconv.Atoi(parts[1])
	c, e3 := strconv.Atoi(parts[2])
	if e1 != nil || e2 != nil || e3 != nil || a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 {
		return 0, 0, 0, false
	}
	return byte(a), byte(b), byte(c), true
}

func (s *Server) ListStoredFiles() []FileInfo {
	base := s.FilesDir()
	var out []FileInfo
	for _, cat := range []string{"disturbance", "general"} {
		dir := filepath.Join(base, cat)
		des, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, de := range des {
			if de.IsDir() {
				continue
			}
			info, err := de.Info()
			if err != nil {
				continue
			}
			out = append(out, FileInfo{
				Category: cat,
				Name:     de.Name(),
				Size:     info.Size(),
				ModTime:  info.ModTime().Format("2006-01-02 15:04:05"),
			})
		}
	}
	return out
}

func (s *Server) ImportStoredFile(category, srcPath string) error {
	if category != "disturbance" && category != "general" {
		return fmt.Errorf("无效分类: %s", category)
	}
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	dstDir := filepath.Join(s.FilesDir(), category)
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	name := filepath.Base(srcPath)
	dst, err := resolveSafePath(dstDir, name)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o644)
}

func (s *Server) DeleteStoredFile(category, name string) error {
	if category != "disturbance" && category != "general" {
		return fmt.Errorf("无效分类: %s", category)
	}
	dst, err := resolveSafePath(filepath.Join(s.FilesDir(), category), name)
	if err != nil {
		return err
	}
	return os.Remove(dst)
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	lastSync := ""
	if !s.lastSync.IsZero() {
		lastSync = s.lastSync.Format("2006-01-02 15:04:05.000")
	}
	filesDir := s.filesDir
	s.mu.RUnlock()
	statsMap := map[string]any{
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
		"crcErrors":     s.crcErrors.Load(),
		"addrMismatch":  s.addrMiss.Load(),
		"lastSync":      lastSync,
	}
	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"stats":      statsMap,
		"conns":      conns,
		"config":     s.GetConfig(),
		"filesDir":   filesDir,
		"files":      s.ListStoredFiles(),
		"history":    s.filterHistory(0, 0xFF, time.Time{}, time.Time{}),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("qgdw273:data", s.SnapshotMap())
	}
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

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	s.gov.SetLastSummary(summary)
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields:    DescribeAPDUFields(raw),
		IsError:   isErr,
	})
}

// unused guard for context package if extended later.
var _ = context.Background
