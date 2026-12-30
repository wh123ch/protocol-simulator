package can

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	bus        *BusTransport
	channelOn  bool
	listenOnly bool
	listenAddr string
	errFrames  uint64
	ctrlCount  uint64
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host: host,
		gov:  core.NewServerGov(cfg.Governance),
		cfg:  cfg,
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	cp.Rules = append([]ReplyRule(nil), s.cfg.Rules...)
	cp.CyclicFrames = append([]CyclicFrame(nil), s.cfg.CyclicFrames...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.mu.Lock()
	s.errFrames = 0
	s.ctrlCount = 0
	s.mu.Unlock()
}

func (s *Server) SnapshotMap() map[string]any {
	gst, _ := s.gov.Snapshot(false)
	s.mu.RLock()
	la := s.listenAddr
	chOn := s.channelOn
	lo := s.listenOnly
	ef := s.errFrames
	cc := s.ctrlCount
	bps := s.cfg.CanBitrate
	s.mu.RUnlock()
	return map[string]any{
		"config":     s.GetConfig(),
		"listenAddr": la,
		"channelOn":  chOn,
		"listenOnly": lo,
		"canBitrate": bps,
		"stats": map[string]any{
			"startedAt":     gst.StartedAt,
			"uptimeSec":     gst.UptimeSec,
			"activeConns":   gst.ActiveConns,
			"totalRx":       gst.TotalRx,
			"totalTx":       gst.TotalTx,
			"rxBytes":       gst.RxBytes,
			"txBytes":       gst.TxBytes,
			"totalErrors":   gst.TotalErrors,
			"droppedFrames": gst.DroppedFrames,
			"rejectedConns": gst.RejectedConns,
			"faultHits":     gst.FaultHits,
			"lastSummary":   gst.LastSummary,
			"errFrames":     ef,
			"ctrlCount":     cc,
		},
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	port, err := core.OpenSerial(cfg.SerialConfig)
	if err != nil {
		return err
	}
	return s.StartWithIO(cfg, port)
}

// StartWithIO attaches the server to an already opened serial port or io.Pipe (used in tests).
func (s *Server) StartWithIO(cfg ServerConfig, rwc io.ReadWriteCloser) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		_ = rwc.Close()
		return errors.New(core.Tr("CAN 服务端已在运行", "CAN server is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.channelOn = true
	s.listenOnly = cfg.ListenOnly
	s.listenAddr = fmt.Sprintf("%s (%s, CAN %dk)", cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.CanBitrate/1000)
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.bus = NewBusTransport(rwc, s.onFrame, s.onCtrl, s.onErr)
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	s.mu.Unlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "START",
		Summary:   fmt.Sprintf(core.Tr("CAN SLCAN 服务端已启动: %s", "CAN SLCAN server started: %s"), s.listenAddr),
	})
	go s.cyclicLoop(stopCh)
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
	bus := s.bus
	s.bus = nil
	s.channelOn = false
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if bus != nil {
		_ = bus.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("CAN SLCAN 服务端已停止", "CAN SLCAN server stopped")})
	return nil
}

func (s *Server) InjectFrame(f Frame) error {
	s.mu.RLock()
	bus := s.bus
	s.mu.RUnlock()
	if bus == nil {
		return errors.New(core.Tr("CAN 服务端未启动", "CAN server is not started"))
	}
	line, err := bus.SendFrame(f)
	if err != nil {
		return err
	}
	s.gov.IncTx(len(line))
	fc := "DATA"
	if f.IsErr {
		fc = "ERR"
	} else if f.IsRTR {
		fc = "RTR"
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirTX,
		FC:        fc,
		Summary:   FrameSummary(f),
		RawHex:    strings.TrimRight(line, "\r"),
		Fields:    DescribeFrameFields(f, line),
		IsError:   f.IsErr,
	})
	return nil
}

func (s *Server) onErr(rawLine string, err error) {
	s.gov.IncError()
	s.mu.Lock()
	s.errFrames++
	s.mu.Unlock()
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		FC:        "BAD",
		Summary:   err.Error(),
		RawHex:    strings.TrimRight(rawLine, "\r\a"),
		Fields:    []core.FieldDetail{{Name: "SLCAN Error", Raw: strings.TrimRight(rawLine, "\r\a"), Value: err.Error()}},
		IsError:   true,
	})
}

func (s *Server) onCtrl(rawLine string, ctrl string) {
	s.gov.IncRx(len(rawLine))
	s.mu.Lock()
	s.ctrlCount++
	switch ctrl[0] {
	case 'O':
		s.channelOn = true
		s.listenOnly = false
	case 'L':
		s.channelOn = true
		s.listenOnly = true
	case 'C':
		s.channelOn = false
	case 'S':
		if bps, ok := ParseBitrateCode(ctrl); ok {
			s.cfg.CanBitrate = bps
		}
	}
	bus := s.bus
	s.mu.Unlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		FC:        "CTRL:" + ctrl[:1],
		Summary:   fmt.Sprintf(core.Tr("SLCAN 控制命令 %s", "SLCAN control command %s"), ctrl),
		RawHex:    strings.TrimRight(rawLine, "\r"),
		Fields:    DescribeSLCANFields(rawLine),
	})
	if bus != nil {
		// Reply CR ACK per Lawicel convention (slcan)
		_ = bus.SendRaw("\r")
	}
}

func (s *Server) onFrame(rawLine string, f Frame) {
	s.gov.IncRx(len(rawLine))
	op := fmt.Sprintf("0x%03X", f.ID)
	if f.IsExt {
		op = fmt.Sprintf("0x%08X", f.ID)
	}
	if f.IsRTR {
		op = "RTR"
	} else if f.IsErr {
		op = "ERR"
	}
	sum := FrameSummary(f)
	s.gov.SetLastSummary(sum)
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		FC:        op,
		Summary:   sum,
		RawHex:    strings.TrimRight(rawLine, "\r"),
		Fields:    DescribeFrameFields(f, rawLine),
		IsError:   f.IsErr,
	})
	if f.IsErr {
		return
	}
	s.mu.RLock()
	lo := s.listenOnly
	rules := append([]ReplyRule(nil), s.cfg.Rules...)
	bus := s.bus
	s.mu.RUnlock()
	if lo || bus == nil {
		return
	}

	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		return
	}
	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	if fo, hit := s.gov.MatchFault(op, ""); hit {
		s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "FAULT", Summary: fmt.Sprintf(core.Tr("命中故障规则 %s: %s", "Fault rule hit %s: %s"), fo.RuleID, fo.Action), IsError: true})
		if fo.Action == core.FaultDrop {
			s.gov.IncDropped()
			return
		}
		if fo.Action == core.FaultDelay {
			time.Sleep(fo.Delay)
		}
		if fo.Action == core.FaultErrorCode {
			_ = s.InjectFrame(Frame{IsErr: true, ErrStr: "a"})
			return
		}
	}

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if r.MatchID != f.ID || r.IsExt != f.IsExt || r.MatchRTR != f.IsRTR {
			continue
		}
		data, _ := ParseHexBytes(r.DataHex)
		if len(data) > 8 {
			data = data[:8]
		}
		rf := Frame{ID: r.ReplyID, IsExt: r.ReplyExt, DLC: byte(len(data)), Data: data}
		_ = s.InjectFrame(rf)
	}
}

func (s *Server) cyclicLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	last := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			s.mu.RLock()
			lo := s.listenOnly
			cyc := append([]CyclicFrame(nil), s.cfg.CyclicFrames...)
			s.mu.RUnlock()
			if lo {
				continue
			}
			for _, cf := range cyc {
				if !cf.Enabled {
					continue
				}
				iv := cf.IntervalMs
				if iv < 50 {
					iv = 1000
				}
				if l, ok := last[cf.ID]; ok && now.Sub(l) < time.Duration(iv)*time.Millisecond {
					continue
				}
				last[cf.ID] = now
				data, _ := ParseHexBytes(cf.DataHex)
				if len(data) > 8 {
					data = data[:8]
				}
				_ = s.InjectFrame(Frame{ID: cf.CanID, IsExt: cf.IsExt, DLC: byte(len(data)), Data: data})
			}
		}
	}
}
