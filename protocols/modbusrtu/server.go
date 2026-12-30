package modbusrtu

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/protocols/modbustcp"
)

// ServerStats tracks Modbus Serial Line V1.02 diagnostic counters.
type ServerStats struct {
	BusMessages     uint64 `json:"busMessages"`
	BusCommErrors   uint64 `json:"busCommErrors"`
	BusExceptions   uint64 `json:"busExceptions"`
	SlaveMessages   uint64 `json:"slaveMessages"`
	SlaveNoResponse uint64 `json:"slaveNoResponse"`
	Responses       uint64 `json:"responses"`
	EventCounter    uint64 `json:"eventCounter"`
	PortName        string `json:"portName"`
	LineSpec        string `json:"lineSpec"`
}

type simState struct {
	tick int
	last time.Time
}

// Values in [0, 1000] representing 0.5*(1 + sin(2*pi*i/32)).
var sineTable32 = [32]int{
	500, 598, 691, 778, 854, 916, 962, 990,
	1000, 990, 962, 916, 854, 778, 691, 598,
	500, 402, 309, 222, 146, 84, 38, 10,
	0, 10, 38, 84, 146, 222, 309, 402,
}

// Server implements a real serial Modbus-RTU slave (no TCP passthrough).
type Server struct {
	host       core.Host
	store      *modbustcp.DataStore
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error) // overridable for io.Pipe tests

	mu       sync.RWMutex
	cfg      ServerConfig
	running  bool
	starting bool
	port     io.ReadWriteCloser
	reader   *rtuStreamReader
	stopCh   chan struct{}
	wg       sync.WaitGroup

	busMsgs    atomic.Uint64
	busCommErr atomic.Uint64
	busExc     atomic.Uint64
	slaveMsgs  atomic.Uint64
	noResp     atomic.Uint64
	responses  atomic.Uint64
	eventCnt   atomic.Uint64

	dataDirty  atomic.Bool
	statsDirty atomic.Bool
}

func NewServer(host core.Host, store *modbustcp.DataStore) *Server {
	if store == nil {
		store = modbustcp.NewDataStore()
	}
	return &Server{
		host:       host,
		store:      store,
		cfg:        DefaultServerConfig(),
		openStream: core.OpenSerial,
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.DisabledFCs = append([]int(nil), s.cfg.DisabledFCs...)
	cp.FaultRules = append([]modbustcp.FaultRule(nil), s.cfg.FaultRules...)
	cp.SimRules = append([]modbustcp.SimRule(nil), s.cfg.SimRules...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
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
	s.emitStats()
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	return ServerStats{
		BusMessages:     s.busMsgs.Load(),
		BusCommErrors:   s.busCommErr.Load(),
		BusExceptions:   s.busExc.Load(),
		SlaveMessages:   s.slaveMsgs.Load(),
		SlaveNoResponse: s.noResp.Load(),
		Responses:       s.responses.Load(),
		EventCounter:    s.eventCnt.Load(),
		PortName:        cfg.PortName,
		LineSpec:        core.FormatSerialSummary(cfg.SerialConfig),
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
		return errors.New(core.Tr("Modbus-RTU 服务端已在运行中", "Modbus-RTU server is already running"))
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
	reader := newRTUStreamReader(port, EffectiveFrameGap(cfg.SerialConfig))
	s.mu.Lock()
	if s.running {
		s.starting = false
		s.mu.Unlock()
		reader.close()
		_ = port.Close()
		return errors.New(core.Tr("Modbus-RTU 服务端已在运行中", "Modbus-RTU server is already running"))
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

	s.logSys("START", fmt.Sprintf(core.Tr("Modbus-RTU 服务端已打开串口 %s (%s, t3.5=%.2fms)", "Modbus-RTU server opened serial port %s (%s, t3.5=%.2fms)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), float64(SpecFrameGap(cfg.SerialConfig).Microseconds())/1000.0), false)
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
	s.logSys("STOP", core.Tr("Modbus-RTU 服务端已关闭串口并停止", "Modbus-RTU server closed serial port and stopped"), false)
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

func (s *Server) serveLoop(port io.ReadWriteCloser, reader *rtuStreamReader, stopCh <-chan struct{}, cfg ServerConfig) {
	defer s.wg.Done()
	defer reader.close()
	peer := cfg.PortName

	for {
		raw, err := reader.readFrame(stopCh, 0)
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
		s.busMsgs.Add(1)
		s.statsDirty.Store(true)

		sum, fields, _ := DescribeRTUFrame(raw, true)
		frame, derr := DecodeRTUFrame(raw)
		if derr != nil {
			s.busCommErr.Add(1)
			s.statsDirty.Store(true)
			s.logFrame(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				FC:        DecodeErrFC(raw),
				Summary:   sum,
				RawHex:    modbustcp.FormatHex(raw),
				Fields:    fields,
				IsError:   true,
			})
			continue
		}

		unit := frame.SlaveAddr
		fc := frame.PDU[0]
		s.logFrame(core.FrameLog{
			Direction: core.DirRX,
			Peer:      peer,
			UnitID:    &unit,
			FC:        fmt.Sprintf("0x%02X", fc),
			Summary:   sum,
			RawHex:    modbustcp.FormatHex(raw),
			Fields:    fields,
		})

		// Reserved addresses (248-255) are silently ignored per Serial Line V1.02.
		if unit >= 248 {
			continue
		}

		s.mu.RLock()
		curCfg := s.cfg
		s.mu.RUnlock()

		disabled := make(map[byte]bool, len(curCfg.DisabledFCs))
		for _, v := range curCfg.DisabledFCs {
			disabled[byte(v)] = true
		}

		// Broadcast address 0: write-only across all slaves, never send a reply.
		if unit == 0 {
			if !curCfg.BroadcastEnabled {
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
				continue
			}
			slave = s.store.FallbackSlave()
		}
		s.slaveMsgs.Add(1)
		s.statsDirty.Store(true)

		if curCfg.ResponseDelayMs > 0 {
			t := time.NewTimer(time.Duration(curCfg.ResponseDelayMs) * time.Millisecond)
			select {
			case <-stopCh:
				t.Stop()
				return
			case <-t.C:
			}
		}

		// Check fault injection rules before executing PDU.
		var injectedExc *modbustcp.ModbusError
		dropped := false
		for _, rule := range curCfg.FaultRules {
			if !rule.Enabled {
				continue
			}
			if rule.UnitID >= 0 && rule.UnitID != int(unit) {
				continue
			}
			if rule.FC != 0 && rule.FC != fc {
				continue
			}
			if rule.Mode == "no_response" {
				s.noResp.Add(1)
				s.statsDirty.Store(true)
				s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入: 对从站=%d FC=0x%02X 静默丢弃(不应答)", "Fault injection: silently dropped slave=%d FC=0x%02X (no response)"), unit, fc), true)
				dropped = true
				break
			}
			if rule.Mode == "exception" {
				code := rule.ExceptionCode
				if code == 0 {
					code = modbustcp.ExcServerDeviceFailure
				}
				injectedExc = &modbustcp.ModbusError{FC: fc, Code: code}
				break
			}
		}
		if dropped {
			continue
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
			rspPDU = mErr.ExceptionPDU()
		} else {
			s.eventCnt.Add(1)
			if isWriteFC(fc) {
				s.dataDirty.Store(true)
			}
		}
		s.statsDirty.Store(true)

		rspFrame, eerr := EncodeRTUFrame(unit, rspPDU)
		if eerr != nil {
			continue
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
		s.statsDirty.Store(true)
		rsum, rfields, risErr := DescribeRTUFrame(rspFrame, false)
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
		info := []byte("ProtoSim Modbus-RTU")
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
	val := uint16(0)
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

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	states := make(map[string]*simState)
	seed := uint32(time.Now().UnixNano())
	randNext := func() uint32 {
		seed = seed*1664525 + 1013904223
		return seed
	}

	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			s.mu.RLock()
			rules := append([]modbustcp.SimRule(nil), s.cfg.SimRules...)
			s.mu.RUnlock()

			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				interval := r.IntervalMs
				if interval < 100 {
					interval = 1000
				}
				st, ok := states[r.ID]
				if !ok {
					st = &simState{tick: 0, last: now}
					states[r.ID] = st
				}
				if now.Sub(st.last) < time.Duration(interval)*time.Millisecond {
					continue
				}
				st.last = now
				st.tick++

				slave := s.store.GetOrCreate(r.UnitID)
				if modbustcp.IsBitTable(r.Table) {
					cur := slave.GetCellDirect(r.Table, r.Address)
					var next uint16
					switch r.Mode {
					case "random":
						next = uint16(randNext() & 1)
					default:
						if cur == 0 {
							next = 1
						}
					}
					slave.SetCellDirect(r.Table, r.Address, next)
				} else {
					lo, hi := r.Min, r.Max
					if hi < lo {
						lo, hi = hi, lo
					}
					span := hi - lo
					step := r.Step
					if step == 0 {
						step = 1
					}
					var val int
					switch r.Mode {
					case "random":
						if span == 0 {
							val = lo
						} else {
							val = lo + int(randNext()%uint32(span+1))
						}
					case "sine":
						val = lo + (span*sineTable32[st.tick%32])/1000
					default: // ramp
						cur := int(slave.GetCellDirect(r.Table, r.Address))
						val = cur + step
						if val > hi || val < lo {
							val = lo
						}
					}
					if val < 0 {
						val = 0
					}
					if val > 65535 {
						val = 65535
					}
					slave.SetCellDirect(r.Table, r.Address, uint16(val))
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
		s.host.Emit("modbusrtu:data", map[string]any{"ts": time.Now().UnixMilli()})
	}
}

func (s *Server) emitStats() {
	if s.host != nil {
		s.host.Emit("modbusrtu:stats", s.Stats())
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
