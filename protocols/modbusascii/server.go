package modbusascii

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/protocols/modbustcp"
)

// ServerStats exposes both core.ServerGov aggregate stats and Modbus Serial Line V1.02 diagnostic counters.
type ServerStats struct {
	core.ServerGovStats
	BusMessages        uint64 `json:"busMessages"`
	BusCommErrors      uint64 `json:"busCommErrors"`
	BusExceptions      uint64 `json:"busExceptions"`
	SlaveMessages      uint64 `json:"slaveMessages"`
	SlaveNoResponse    uint64 `json:"slaveNoResponse"`
	Responses          uint64 `json:"responses"`
	EventCounter       uint64 `json:"eventCounter"`
	BroadcastCount     uint64 `json:"broadcastCount"`
	AddrMismatchCount  uint64 `json:"addrMismatchCount"`
	LRCErrCount        uint64 `json:"lrcErrCount"`
	FrameTimeoutCount  uint64 `json:"frameTimeoutCount"`
	PortName           string `json:"portName"`
	LineSpec           string `json:"lineSpec"`
	InterCharTimeoutMs int    `json:"interCharTimeoutMs"`
}

// Server implements a pure serial Modbus-ASCII slave (no TCP passthrough).
type Server struct {
	host       core.Host
	store      *modbustcp.DataStore
	gov        *core.ServerGov
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu       sync.RWMutex
	cfg      ServerConfig
	running  bool
	starting bool
	port     io.ReadWriteCloser
	reader   *asciiStreamReader
	stopCh   chan struct{}
	wg       sync.WaitGroup

	busMsgs       atomic.Uint64
	busCommErr    atomic.Uint64
	busExc        atomic.Uint64
	slaveMsgs     atomic.Uint64
	noResp        atomic.Uint64
	responses     atomic.Uint64
	eventCnt      atomic.Uint64
	broadcastCnt  atomic.Uint64
	addrMismatch  atomic.Uint64
	lrcErrCnt     atomic.Uint64
	timeoutErrCnt atomic.Uint64

	dataDirty  atomic.Bool
	statsDirty atomic.Bool
}

func NewServer(host core.Host, store *modbustcp.DataStore) *Server {
	if store == nil {
		store = modbustcp.NewDataStore()
	}
	cfg := DefaultServerConfig()
	return &Server{
		host:       host,
		store:      store,
		gov:        core.NewServerGov(cfg.Governance),
		cfg:        cfg,
		openStream: core.OpenSerial,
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
	s.cfg = cfg
	reader := s.reader
	s.mu.Unlock()
	if reader != nil {
		reader.setInterCharTimeout(time.Duration(cfg.InterCharTimeoutMs) * time.Millisecond)
	}
	s.statsDirty.Store(true)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
	s.statsDirty.Store(true)
}

func (s *Server) ClearCounters() {
	s.busMsgs.Store(0)
	s.busCommErr.Store(0)
	s.busExc.Store(0)
	s.slaveMsgs.Store(0)
	s.noResp.Store(0)
	s.responses.Store(0)
	s.eventCnt.Store(0)
	s.broadcastCnt.Store(0)
	s.addrMismatch.Store(0)
	s.lrcErrCnt.Store(0)
	s.timeoutErrCnt.Store(0)
	s.gov.ResetStats()
	s.emitStats()
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	if cfg.PortName == "" {
		return fmt.Sprintf(core.Tr("serial://未选择 (%s)", "serial://unselected (%s)"), core.FormatSerialSummary(cfg.SerialConfig))
	}
	return fmt.Sprintf(core.Tr("serial://%s (%s, 字符超时=%dms)", "serial://%s (%s, inter-char=%dms)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.InterCharTimeoutMs)
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	gs, _ := s.gov.Snapshot(false)
	return ServerStats{
		ServerGovStats:     gs,
		BusMessages:        s.busMsgs.Load(),
		BusCommErrors:      s.busCommErr.Load(),
		BusExceptions:      s.busExc.Load(),
		SlaveMessages:      s.slaveMsgs.Load(),
		SlaveNoResponse:    s.noResp.Load(),
		Responses:          s.responses.Load(),
		EventCounter:       s.eventCnt.Load(),
		BroadcastCount:     s.broadcastCnt.Load(),
		AddrMismatchCount:  s.addrMismatch.Load(),
		LRCErrCount:        s.lrcErrCnt.Load(),
		FrameTimeoutCount:  s.timeoutErrCnt.Load(),
		PortName:           cfg.PortName,
		LineSpec:           core.FormatSerialSummary(cfg.SerialConfig),
		InterCharTimeoutMs: cfg.InterCharTimeoutMs,
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
		return err
	}
	s.mu.Lock()
	if s.running || s.starting {
		s.mu.Unlock()
		return errors.New(core.Tr("Modbus-ASCII 服务端已在运行中", "Modbus-ASCII server is already running"))
	}
	s.starting = true
	opener := s.openStream
	s.mu.Unlock()

	port, err := opener(cfg.SerialConfig)
	if err != nil {
		s.mu.Lock()
		s.starting = false
		s.mu.Unlock()
		s.logSys("ERROR", err.Error(), true)
		return err
	}
	stopCh := make(chan struct{})
	reader := newASCIIStreamReader(port, time.Duration(cfg.InterCharTimeoutMs)*time.Millisecond)
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()

	s.mu.Lock()
	if s.running {
		s.starting = false
		s.mu.Unlock()
		reader.close()
		_ = port.Close()
		return errors.New(core.Tr("Modbus-ASCII 服务端已在运行中", "Modbus-ASCII server is already running"))
	}
	s.cfg = cfg
	s.port = port
	s.reader = reader
	s.running = true
	s.starting = false
	s.stopCh = stopCh
	s.wg.Add(3)
	go s.serveLoop(port, reader, stopCh, cfg)
	go s.simLoop(stopCh)
	go s.notifyLoop(stopCh)
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("Modbus-ASCII 服务端已打开串口 %s (%s, 字符超时=%dms)", "Modbus-ASCII server opened serial port %s (%s, inter-char=%dms)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.InterCharTimeoutMs), false)
	s.emitStats()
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
	port := s.port
	reader := s.reader
	s.stopCh = nil
	s.port = nil
	s.reader = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if reader != nil {
		reader.close()
	}
	if port != nil {
		_ = port.Close()
	}
	if reader != nil {
		select {
		case <-reader.doneCh:
		case <-time.After(500 * time.Millisecond):
		}
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("Modbus-ASCII 服务端已关闭串口并停止", "Modbus-ASCII server closed serial port and stopped"), false)
	s.emitStats()
	return nil
}

func isWriteFC(fc byte) bool {
	switch fc {
	case modbustcp.FCWriteSingleCoil, modbustcp.FCWriteSingleRegister,
		modbustcp.FCWriteMultipleCoils, modbustcp.FCWriteMultipleRegisters,
		modbustcp.FCMaskWriteRegister, modbustcp.FCReadWriteMultipleRegisters:
		return true
	default:
		return false
	}
}

func parseFaultErrorCode(s string) byte {
	s = strings.TrimSpace(s)
	if s == "" {
		return modbustcp.ExcServerDeviceFailure
	}
	base := 10
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
		base = 16
	}
	v, err := strconv.ParseUint(s, base, 8)
	if err != nil || v == 0 {
		return modbustcp.ExcServerDeviceFailure
	}
	return byte(v)
}

func disabledFCSet(ops []string) map[byte]bool {
	out := make(map[byte]bool, len(ops))
	for _, op := range ops {
		s := strings.TrimSpace(strings.ToUpper(op))
		if s == "" || s == "*" {
			continue
		}
		if strings.HasPrefix(s, "0X") {
			if v, err := strconv.ParseUint(s[2:], 16, 8); err == nil {
				out[byte(v)] = true
			}
			continue
		}
		if v, err := strconv.ParseUint(s, 10, 8); err == nil {
			out[byte(v)] = true
		} else if v, err := strconv.ParseUint(s, 16, 8); err == nil {
			out[byte(v)] = true
		}
	}
	return out
}

func sleepOrStop(d time.Duration, stopCh <-chan struct{}) bool {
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

func (s *Server) serveLoop(port io.ReadWriteCloser, reader *asciiStreamReader, stopCh <-chan struct{}, initialCfg ServerConfig) {
	defer s.wg.Done()
	defer reader.close()
	peer := initialCfg.PortName

	for {
		raw, err := reader.readFrame(stopCh, 0)
		if errors.Is(err, errInterCharTimeout) {
			s.busCommErr.Add(1)
			s.timeoutErrCnt.Add(1)
			s.gov.IncRx(len(raw))
			s.gov.IncError()
			sum, fields, _ := DescribeASCIIFrame(raw, true)
			sum = core.Tr("[字符超时] ", "[Inter-Char Timeout] ") + sum
			s.gov.SetLastSummary(sum)
			s.statsDirty.Store(true)
			s.logFrame(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				FC:        "TIMEOUT",
				Summary:   sum,
				RawHex:    modbustcp.FormatHex(raw),
				Fields:    fields,
				IsError:   true,
			})
			continue
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.logSys("ERROR", fmt.Sprintf(core.Tr("串口 %s 读取异常: %v", "Serial port %s read error: %v"), peer, err), true)
			return
		}
		if len(raw) == 0 {
			continue
		}

		s.mu.RLock()
		curCfg := s.cfg
		s.mu.RUnlock()

		s.busMsgs.Add(1)
		s.gov.IncRx(len(raw))
		s.statsDirty.Store(true)

		sum, fields, _ := DescribeASCIIFrame(raw, true)
		frame, derr := DecodeASCIIFrame(raw, curCfg.StrictUppercaseRx)
		if derr != nil {
			errFC := DecodeErrFC(raw, curCfg.StrictUppercaseRx)
			s.busCommErr.Add(1)
			if errFC == "LRCERR" {
				s.lrcErrCnt.Add(1)
			}
			s.gov.IncError()
			s.gov.SetLastSummary(sum)
			s.statsDirty.Store(true)
			s.logFrame(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				FC:        errFC,
				Summary:   sum,
				RawHex:    modbustcp.FormatHex(raw),
				Fields:    fields,
				IsError:   true,
			})
			continue
		}

		unit := frame.SlaveAddr
		fc := frame.PDU[0]
		s.gov.SetLastSummary(sum)
		s.logFrame(core.FrameLog{
			Direction: core.DirRX,
			Peer:      peer,
			UnitID:    &unit,
			FC:        fmt.Sprintf("0x%02X", fc),
			Summary:   sum,
			RawHex:    modbustcp.FormatHex(raw),
			Fields:    fields,
		})

		// Reserved addresses (248-255) are silently ignored per Serial Line V1.02 §2.2.
		if unit >= 248 {
			s.addrMismatch.Add(1)
			s.gov.IncDropped()
			s.statsDirty.Store(true)
			continue
		}

		disabled := disabledFCSet(s.gov.GetConfig().DisabledOps)

		// Broadcast address 0: write-only across all slaves, never send a reply.
		if unit == 0 {
			s.broadcastCnt.Add(1)
			if !curCfg.BroadcastEnabled {
				s.gov.IncDropped()
				s.statsDirty.Store(true)
				continue
			}
			s.handleBroadcast(frame.PDU, disabled)
			s.noResp.Add(1)
			s.statsDirty.Store(true)
			continue
		}

		slave, ok := s.store.Get(unit)
		if !ok {
			if !curCfg.AnySlaveID {
				s.addrMismatch.Add(1)
				s.gov.IncDropped()
				s.statsDirty.Store(true)
				continue
			}
			slave = s.store.FallbackSlave()
		}
		s.slaveMsgs.Add(1)
		s.statsDirty.Store(true)

		if !sleepOrStop(s.gov.ResponseDelay(), stopCh) {
			return
		}

		fcHex := fmt.Sprintf("0x%02X", fc)
		var injectedExc *modbustcp.ModbusError
		faultAction := ""
		if outcome, matched := s.gov.MatchFault(fcHex, strconv.Itoa(int(unit))); matched {
			faultAction = outcome.Action
			switch outcome.Action {
			case core.FaultDrop, core.FaultDisconnect:
				s.noResp.Add(1)
				s.gov.IncDropped()
				s.statsDirty.Store(true)
				s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入(%s): 从站=%d FC=%s 静默丢弃(不应答)", "Fault injection (%s): slave=%d FC=%s silently dropped (no response)"), outcome.RuleID, unit, fcHex), true)
				continue
			case core.FaultDelay:
				s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入(%s): 从站=%d FC=%s 延时 %v", "Fault injection (%s): slave=%d FC=%s delayed %v"), outcome.RuleID, unit, fcHex, outcome.Delay), false)
				if !sleepOrStop(outcome.Delay, stopCh) {
					return
				}
			case core.FaultErrorCode:
				code := parseFaultErrorCode(outcome.ErrorCode)
				injectedExc = &modbustcp.ModbusError{FC: fc, Code: code}
				s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入(%s): 从站=%d FC=%s 返回异常码 0x%02X", "Fault injection (%s): slave=%d FC=%s returning exception 0x%02X"), outcome.RuleID, unit, fcHex, code), true)
			case core.FaultCorruptChecksum, core.FaultTruncate:
				s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入(%s): 从站=%d FC=%s 执行 %s", "Fault injection (%s): slave=%d FC=%s applying %s"), outcome.RuleID, unit, fcHex, outcome.Action), true)
			}
		}

		var rspPDU []byte
		var mErr *modbustcp.ModbusError
		if injectedExc != nil {
			mErr = injectedExc
		} else {
			rspPDU, mErr = s.executePDU(unit, frame.PDU, slave, disabled, curCfg.ExceptionStatus)
		}
		if mErr != nil {
			s.busExc.Add(1)
			s.gov.IncError()
			rspPDU = mErr.ExceptionPDU()
		} else {
			s.eventCnt.Add(1)
			if isWriteFC(fc) {
				s.dataDirty.Store(true)
			}
		}
		s.statsDirty.Store(true)

		rspFrame, eerr := EncodeASCIIFrame(unit, rspPDU)
		if eerr != nil {
			continue
		}
		switch faultAction {
		case core.FaultCorruptChecksum:
			rspFrame = CorruptASCIILRC(rspFrame)
		case core.FaultTruncate:
			rspFrame = core.ApplyFrameFault(core.FaultTruncate, rspFrame)
		}

		if _, werr := port.Write(rspFrame); werr != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.logSys("ERROR", fmt.Sprintf(core.Tr("串口 %s 写入应答失败: %v", "Serial port %s response write failed: %v"), peer, werr), true)
			return
		}
		s.responses.Add(1)
		s.gov.IncTx(len(rspFrame))
		s.statsDirty.Store(true)
		rsum, rfields, risErr := DescribeASCIIFrame(rspFrame, false)
		if faultAction == core.FaultCorruptChecksum || faultAction == core.FaultTruncate {
			risErr = true
		}
		s.gov.SetLastSummary(rsum)
		s.logFrame(core.FrameLog{
			Direction: core.DirTX,
			Peer:      peer,
			UnitID:    &unit,
			FC:        fmt.Sprintf("0x%02X", rspPDU[0]),
			Summary:   rsum,
			RawHex:    modbustcp.FormatHex(rspFrame),
			Fields:    rfields,
			IsError:   risErr,
		})
	}
}

func (s *Server) handleBroadcast(pdu []byte, disabled map[byte]bool) {
	if len(pdu) == 0 {
		return
	}
	fc := pdu[0]
	if disabled[fc] {
		return
	}
	switch fc {
	case modbustcp.FCWriteSingleCoil, modbustcp.FCWriteSingleRegister,
		modbustcp.FCWriteMultipleCoils, modbustcp.FCWriteMultipleRegisters,
		modbustcp.FCMaskWriteRegister:
		changed := false
		for _, id := range s.store.ListIDs() {
			if sd, ok := s.store.Get(id); ok {
				if _, err := modbustcp.HandlePDU(pdu, sd, disabled); err == nil {
					changed = true
				}
			}
		}
		if changed {
			s.dataDirty.Store(true)
			s.eventCnt.Add(1)
		}
	case FCDiagnostics:
		if len(pdu) == 5 && binary.BigEndian.Uint16(pdu[1:3]) == DiagClearCounters {
			s.ClearCounters()
		}
	}
}

func (s *Server) executePDU(unit uint8, pdu []byte, slave *modbustcp.SlaveData, disabled map[byte]bool, excStatus uint8) ([]byte, *modbustcp.ModbusError) {
	if len(pdu) == 0 {
		return nil, &modbustcp.ModbusError{FC: 0x00, Code: modbustcp.ExcIllegalFunction}
	}
	fc := pdu[0]
	if disabled[fc] {
		return nil, &modbustcp.ModbusError{FC: fc, Code: modbustcp.ExcIllegalFunction}
	}
	switch fc {
	case FCReadExceptionStatus:
		if len(pdu) != 1 {
			return nil, &modbustcp.ModbusError{FC: fc, Code: modbustcp.ExcIllegalDataValue}
		}
		return []byte{fc, excStatus}, nil
	case FCDiagnostics:
		return s.handleDiagnostics(pdu)
	case FCGetCommEventCounter:
		if len(pdu) != 1 {
			return nil, &modbustcp.ModbusError{FC: fc, Code: modbustcp.ExcIllegalDataValue}
		}
		out := make([]byte, 5)
		out[0] = fc
		binary.BigEndian.PutUint16(out[1:3], 0x0000) // not busy
		binary.BigEndian.PutUint16(out[3:5], uint16(s.eventCnt.Load()))
		return out, nil
	case FCReportServerID:
		if len(pdu) != 1 {
			return nil, &modbustcp.ModbusError{FC: fc, Code: modbustcp.ExcIllegalDataValue}
		}
		info := []byte("ProtoSim Modbus-ASCII")
		out := make([]byte, 4+len(info))
		out[0] = fc
		out[1] = byte(2 + len(info))
		out[2] = unit
		out[3] = 0xFF // Run indicator ON
		copy(out[4:], info)
		return out, nil
	default:
		return modbustcp.HandlePDU(pdu, slave, disabled)
	}
}

func (s *Server) handleDiagnostics(pdu []byte) ([]byte, *modbustcp.ModbusError) {
	if len(pdu) != 5 {
		return nil, &modbustcp.ModbusError{FC: FCDiagnostics, Code: modbustcp.ExcIllegalDataValue}
	}
	sub := binary.BigEndian.Uint16(pdu[1:3])
	var val uint16
	switch sub {
	case DiagReturnQueryData:
		return append([]byte(nil), pdu...), nil
	case DiagClearCounters:
		s.ClearCounters()
		return append([]byte(nil), pdu...), nil
	case DiagBusMessageCount:
		val = uint16(s.busMsgs.Load())
	case DiagBusCommErrorCount:
		val = uint16(s.busCommErr.Load())
	case DiagBusExceptionCount:
		val = uint16(s.busExc.Load())
	case DiagSlaveMessageCount:
		val = uint16(s.slaveMsgs.Load())
	case DiagSlaveNoResponseCount:
		val = uint16(s.noResp.Load())
	default:
		return nil, &modbustcp.ModbusError{FC: FCDiagnostics, Code: modbustcp.ExcIllegalFunction}
	}
	out := make([]byte, 5)
	out[0] = FCDiagnostics
	binary.BigEndian.PutUint16(out[1:3], sub)
	binary.BigEndian.PutUint16(out[3:5], val)
	return out, nil
}

// parseSimTarget parses targets such as "1:input_registers:0", "1:hr:5", "holding_registers:2", or "20".
func parseSimTarget(target string) (unit uint8, table modbustcp.TableType, addr uint16, ok bool) {
	t := strings.TrimSpace(target)
	if t == "" {
		return 0, "", 0, false
	}
	normTable := func(s string) (modbustcp.TableType, bool) {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "coils", "coil", "c", "0x":
			return modbustcp.TableCoils, true
		case "discrete_inputs", "discrete", "di", "1x":
			return modbustcp.TableDiscreteInputs, true
		case "holding_registers", "holding", "hr", "4x":
			return modbustcp.TableHoldingRegs, true
		case "input_registers", "input", "ir", "3x":
			return modbustcp.TableInputRegs, true
		default:
			return "", false
		}
	}
	parts := strings.Split(t, ":")
	switch len(parts) {
	case 1:
		a, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 16)
		if err != nil {
			return 0, "", 0, false
		}
		return 1, modbustcp.TableInputRegs, uint16(a), true
	case 2:
		tb, tok := normTable(parts[0])
		a, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 16)
		if !tok || err != nil {
			return 0, "", 0, false
		}
		return 1, tb, uint16(a), true
	case 3:
		u, err1 := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 8)
		tb, tok := normTable(parts[1])
		a, err2 := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 16)
		if err1 != nil || u == 0 || u > 247 || !tok || err2 != nil {
			return 0, "", 0, false
		}
		return uint8(u), tb, uint16(a), true
	default:
		return 0, "", 0, false
	}
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	type simEntry struct {
		tick uint64
		last time.Time
	}
	states := make(map[string]*simEntry)

	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			rules := s.gov.GetConfig().SimRules
			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				unit, table, addr, ok := parseSimTarget(r.Target)
				if !ok {
					continue
				}
				iv := r.IntervalMs
				if iv < 200 {
					iv = 1000
				}
				st, exists := states[r.ID]
				if !exists {
					st = &simEntry{tick: 0, last: now}
					states[r.ID] = st
				}
				if now.Sub(st.last) < time.Duration(iv)*time.Millisecond {
					continue
				}
				st.last = now
				st.tick++

				slave := s.store.GetOrCreate(unit)
				cur := float64(slave.GetCellDirect(table, addr))
				val := core.EvalSimValue(r, cur, st.tick)
				if modbustcp.IsBitTable(table) {
					var bit uint16
					if val > (r.Min+r.Max)/2 || (r.Min == r.Max && val != 0) {
						bit = 1
					}
					slave.SetCellDirect(table, addr, bit)
				} else {
					iv := int(val + 0.5)
					if iv < 0 {
						iv = 0
					}
					if iv > 65535 {
						iv = 65535
					}
					slave.SetCellDirect(table, addr, uint16(iv))
				}
				s.dataDirty.Store(true)
			}
		}
	}
}

func (s *Server) notifyLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if s.dataDirty.Swap(false) {
				s.emitData()
			}
			if s.statsDirty.Swap(false) {
				s.emitStats()
			}
		}
	}
}

func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("modbus-ascii:data", map[string]any{"ts": time.Now().UnixMilli()})
	}
}

func (s *Server) emitStats() {
	if s.host != nil {
		s.host.Emit("modbus-ascii:stats", s.Stats())
	}
}

func (s *Server) logFrame(entry core.FrameLog) {
	if s.host != nil {
		s.host.Log(entry)
	}
}

func (s *Server) logSys(fc, msg string, isErr bool) {
	s.logFrame(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		FC:        fc,
		Summary:   msg,
		IsError:   isErr,
	})
}
