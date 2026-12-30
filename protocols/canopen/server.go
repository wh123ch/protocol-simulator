package canopen

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"protosim/core"
	"protosim/protocols/can"
)

type NodeView struct {
	NodeID      byte   `json:"nodeId"`
	Name        string `json:"name"`
	NMTState    string `json:"nmtState"`
	InputHex    string `json:"inputHex"`
	OutputHex   string `json:"outputHex"`
	ErrorReg    string `json:"errorReg"`
	EmcyCount   int    `json:"emcyCount"`
	LSSSelected bool   `json:"lssSelected"`
}

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	bus        *can.BusTransport
	listenAddr string
	nodes      []*coNode
	simTick    uint64
	simCur     map[byte]float64
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:   host,
		gov:    core.NewServerGov(cfg.Governance),
		cfg:    cfg,
		simCur: make(map[byte]float64),
	}
	s.rebuildNodesLocked()
	return s
}

func (s *Server) rebuildNodesLocked() {
	s.nodes = make([]*coNode, 0, len(s.cfg.Nodes))
	for _, nc := range s.cfg.Nodes {
		s.nodes = append(s.nodes, newCONode(nc))
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	cp.Nodes = append([]NodeConfig(nil), s.cfg.Nodes...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cfg
	if !s.running {
		s.rebuildNodesLocked()
	}
	s.mu.Unlock()
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
}

func (s *Server) ResetStats() { s.gov.ResetStats() }

func (s *Server) ListNodes() []NodeView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]NodeView, len(s.nodes))
	for i, n := range s.nodes {
		inH, outH, er := "", "", "0x00"
		if e := n.od[odKey(0x6000, 1)]; e != nil {
			inH = e.Hex
		}
		if e := n.od[odKey(0x6200, 1)]; e != nil {
			outH = e.Hex
		}
		if e := n.od[odKey(0x1001, 0)]; e != nil && len(e.Data) > 0 {
			er = fmt.Sprintf("0x%02X", e.Data[0])
		}
		out[i] = NodeView{
			NodeID: n.cfg.NodeID, Name: n.cfg.Name, NMTState: NMTStateText(n.nmtState),
			InputHex: inH, OutputHex: outH, ErrorReg: er, EmcyCount: len(n.emcyHistory), LSSSelected: n.lssSelected,
		}
	}
	return out
}

func (s *Server) SnapshotMap() map[string]any {
	gst, _ := s.gov.Snapshot(false)
	s.mu.RLock()
	la := s.listenAddr
	s.mu.RUnlock()
	return map[string]any{
		"config":     s.GetConfig(),
		"listenAddr": la,
		"nodes":      s.ListNodes(),
		"stats":      gst,
	}
}

func (s *Server) EmitEMCY(nodeID byte, errCode uint16, errReg byte, infoCode uint32) error {
	s.mu.Lock()
	var frame *can.Frame
	for _, n := range s.nodes {
		if n.cfg.NodeID == nodeID {
			f := n.emcyFrame(errCode, errReg, infoCode)
			frame = &f
			break
		}
	}
	bus := s.bus
	s.mu.Unlock()
	if frame == nil {
		return fmt.Errorf(core.Tr("未找到 Node-ID=%d", "Node-ID=%d not found"), nodeID)
	}
	if bus == nil {
		return errors.New(core.Tr("CANopen 服务端未启动", "CANopen server is not started"))
	}
	s.sendFrame(*frame, "EMCY")
	return nil
}

func (s *Server) UpdateNodeInput(nodeID byte, val uint16) error {
	s.mu.Lock()
	found := false
	for _, n := range s.nodes {
		if n.cfg.NodeID == nodeID {
			b := make([]byte, 2)
			binary.LittleEndian.PutUint16(b, val)
			if e := n.od[odKey(0x6000, 1)]; e != nil {
				e.Data = b
				e.Hex = formatHex(b)
			}
			found = true
			break
		}
	}
	s.mu.Unlock()
	if !found {
		return fmt.Errorf(core.Tr("未找到 Node-ID=%d", "Node-ID=%d not found"), nodeID)
	}
	s.host.Emit("co:nodes", s.ListNodes())
	return nil
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	port, err := core.OpenSerial(cfg.SerialConfig)
	if err != nil {
		return err
	}
	return s.StartWithIO(cfg, port)
}

func (s *Server) StartWithIO(cfg ServerConfig, rwc io.ReadWriteCloser) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		_ = rwc.Close()
		return errors.New(core.Tr("CANopen 服务端已在运行", "CANopen server is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.rebuildNodesLocked()
	s.listenAddr = fmt.Sprintf(core.Tr("%s (%s, CAN %dk, %d 节点)", "%s (%s, CAN %dk, %d nodes)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.CanBitrate/1000, len(s.nodes))
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.bus = can.NewBusTransport(rwc, s.onFrame, nil, s.onErr)
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: core.Tr("CANopen 服务端已启动: ", "CANopen server started: ") + s.listenAddr})
	go s.hbSimLoop(stopCh)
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
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if bus != nil {
		_ = bus.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("CANopen 服务端已停止", "CANopen server stopped")})
	return nil
}

func (s *Server) sendFrame(f can.Frame, fc string) {
	s.mu.RLock()
	bus := s.bus
	s.mu.RUnlock()
	if bus == nil {
		return
	}
	line, err := bus.SendFrame(f)
	if err != nil {
		return
	}
	s.gov.IncTx(len(line))
	s.host.Log(core.FrameLog{
		Direction: core.DirTX, FC: fc,
		Summary: can.FrameSummary(f),
		RawHex:  strings.TrimRight(line, "\r"),
		Fields:  DescribeFrameFields(f, strings.TrimRight(line, "\r")),
	})
}

func (s *Server) onErr(rawLine string, err error) {
	s.gov.IncError()
	s.host.Log(core.FrameLog{
		Direction: core.DirRX, FC: "BAD", Summary: err.Error(),
		RawHex: strings.TrimRight(rawLine, "\r\a"), Fields: []core.FieldDetail{{Name: "SLCAN Error", Raw: rawLine, Value: err.Error()}}, IsError: true,
	})
}

func (s *Server) onFrame(rawLine string, f can.Frame) {
	s.gov.IncRx(len(rawLine))
	op := fmt.Sprintf("0x%03X", f.ID)
	s.gov.SetLastSummary(can.FrameSummary(f))
	s.host.Log(core.FrameLog{
		Direction: core.DirRX, FC: op,
		Summary: can.FrameSummary(f),
		RawHex:  strings.TrimRight(rawLine, "\r"),
		Fields:  DescribeFrameFields(f, strings.TrimRight(rawLine, "\r")),
		IsError: f.IsErr,
	})

	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		return
	}
	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	if fo, hit := s.gov.MatchFault(op, ""); hit && fo.Action == core.FaultDrop {
		s.gov.IncDropped()
		return
	}

	var replies []can.Frame
	s.mu.Lock()
	for _, n := range s.nodes {
		replies = append(replies, n.handleFrame(f)...)
	}
	s.mu.Unlock()
	s.host.Emit("co:nodes", s.ListNodes())

	for _, rf := range replies {
		s.sendFrame(rf, fmt.Sprintf("0x%03X", rf.ID))
	}
}

func (s *Server) hbSimLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	// Emit Boot-up frames asynchronously per CiA 301 so Start() never blocks on unbuffered pipes/ports.
	s.mu.RLock()
	boots := make([]can.Frame, 0, len(s.nodes))
	for _, n := range s.nodes {
		boots = append(boots, n.bootupFrame())
	}
	s.mu.RUnlock()
	for _, bf := range boots {
		select {
		case <-stopCh:
			return
		default:
			s.sendFrame(bf, "BOOTUP")
		}
	}
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	var lastSim time.Time
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			var hbs []can.Frame
			rules := s.gov.GetConfig().SimRules
			changed := false
			s.mu.Lock()
			for _, n := range s.nodes {
				if n.cfg.HeartbeatMs >= 100 && now.Sub(n.lastHB) >= time.Duration(n.cfg.HeartbeatMs)*time.Millisecond {
					n.lastHB = now
					hbs = append(hbs, n.hbFrame())
				}
			}
			if len(rules) > 0 && rules[0].Enabled && now.Sub(lastSim) >= time.Duration(rules[0].IntervalMs)*time.Millisecond {
				lastSim = now
				s.simTick++
				for _, n := range s.nodes {
					next := core.EvalSimValue(rules[0], s.simCur[n.cfg.NodeID], s.simTick)
					s.simCur[n.cfg.NodeID] = next
					b := make([]byte, 2)
					binary.LittleEndian.PutUint16(b, uint16(int(next)&0xFFFF))
					if e := n.od[odKey(0x6000, 1)]; e != nil {
						e.Data = b
						e.Hex = formatHex(b)
					}
					changed = true
				}
			}
			s.mu.Unlock()
			for _, hf := range hbs {
				s.sendFrame(hf, "HB")
			}
			if changed {
				s.host.Emit("co:nodes", s.ListNodes())
			}
		}
	}
}
