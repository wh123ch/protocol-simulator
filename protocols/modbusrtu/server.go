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

// Server implements a real serial Modbus-RTU slave (no TCP passthrough).
type Server struct {
	host       core.Host
	store      *modbustcp.DataStore
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error) // overridable for io.Pipe tests

	mu      sync.RWMutex
	cfg     ServerConfig
	running bool
	port    io.ReadWriteCloser
	stopCh  chan struct{}
	wg      sync.WaitGroup

	busMsgs    atomic.Uint64
	busCommErr atomic.Uint64
	busExc     atomic.Uint64
	slaveMsgs  atomic.Uint64
	noResp     atomic.Uint64
	responses  atomic.Uint64
	eventCnt   atomic.Uint64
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
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

func (s *Server) ClearCounters() {
	s.busMsgs.Store(0)
	s.busCommErr.Store(0)
	s.busExc.Store(0)
	s.slaveMsgs.Store(0)
	s.noResp.Store(0)
	s.responses.Store(0)
	s.eventCnt.Store(0)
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
	if s.running {
		s.mu.Unlock()
		return errors.New("Modbus-RTU 服务端已在运行中")
	}
	opener := s.openStream
	s.mu.Unlock()

	port, err := opener(cfg.SerialConfig)
	if err != nil {
		s.logSys("ERROR", err.Error(), true)
		return err
	}
	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg = cfg
	s.port = port
	s.running = true
	s.stopCh = stopCh
	s.wg.Add(1)
	go s.serveLoop(port, stopCh, cfg)
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf("Modbus-RTU 服务端已打开串口 %s (%s, t3.5=%.2fms)", cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), float64(SpecFrameGap(cfg.SerialConfig).Microseconds())/1000.0), false)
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
	s.stopCh = nil
	s.port = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if port != nil {
		_ = port.Close()
	}
	s.wg.Wait()
	s.logSys("STOP", "Modbus-RTU 服务端已关闭串口并停止", false)
	return nil
}

func (s *Server) serveLoop(port io.ReadWriteCloser, stopCh <-chan struct{}, cfg ServerConfig) {
	defer s.wg.Done()
	reader := newRTUStreamReader(port, EffectiveFrameGap(cfg.SerialConfig))
	peer := cfg.PortName

	for {
		raw, err := reader.readFrame(stopCh, 0)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.logSys("ERROR", fmt.Sprintf("串口 %s 读取异常: %v", peer, err), true)
			return
		}
		if len(raw) == 0 {
			continue
		}
		s.busMsgs.Add(1)

		sum, fields, _ := DescribeRTUFrame(raw, true)
		frame, derr := DecodeRTUFrame(raw)
		if derr != nil {
			s.busCommErr.Add(1)
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				FC:        "CRCERR",
				Summary:   sum,
				RawHex:    modbustcp.FormatHex(raw),
				Fields:    fields,
				IsError:   true,
			})
			continue
		}

		unit := frame.SlaveAddr
		fc := frame.PDU[0]
		s.host.Log(core.FrameLog{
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

		// Broadcast address 0: write-only across all slaves, never send a reply!
		if unit == 0 {
			if !curCfg.BroadcastEnabled {
				continue
			}
			s.handleBroadcast(frame.PDU, disabled)
			s.noResp.Add(1)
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

		if curCfg.ResponseDelayMs > 0 {
			t := time.NewTimer(time.Duration(curCfg.ResponseDelayMs) * time.Millisecond)
			select {
			case <-stopCh:
				t.Stop()
				return
			case <-t.C:
			}
		}

		rspPDU, mErr := s.executePDU(unit, frame.PDU, slave, disabled, curCfg.ExceptionStatus)
		if mErr != nil {
			s.busExc.Add(1)
			rspPDU = mErr.ExceptionPDU()
		} else {
			s.eventCnt.Add(1)
		}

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
			s.logSys("ERROR", fmt.Sprintf("串口 %s 写入应答失败: %v", peer, werr), true)
			return
		}
		s.responses.Add(1)
		rsum, rfields, risErr := DescribeRTUFrame(rspFrame, false)
		s.host.Log(core.FrameLog{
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
	switch fc {
	case modbustcp.FCWriteSingleCoil, modbustcp.FCWriteSingleRegister,
		modbustcp.FCWriteMultipleCoils, modbustcp.FCWriteMultipleRegisters,
		modbustcp.FCMaskWriteRegister:
		for _, id := range s.store.ListIDs() {
			if sd, ok := s.store.Get(id); ok {
				_, _ = modbustcp.HandlePDU(pdu, sd, disabled)
			}
		}
		s.eventCnt.Add(1)
	case FCDiagnostics:
		if len(pdu) >= 3 && binary.BigEndian.Uint16(pdu[1:3]) == DiagClearCounters {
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

func (s *Server) logSys(fc, msg string, isErr bool) {
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Time:      time.Now().Format("15:04:05.000"),
			Direction: core.DirSYS,
			FC:        fc,
			Summary:   msg,
			IsError:   isErr,
		})
	}
}
