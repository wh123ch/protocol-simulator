package profibus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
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
	rwc        io.ReadWriteCloser
	listenAddr string
	masterAdd  byte
	b0, b1, b2 byte
	freezeMode bool
	syncMode   bool
	frozenIn   []byte
	syncedOut  []byte
	inputBuf   []byte
	outputBuf  []byte
	cfgExpect  []byte
	inSize     int
	outSize    int
	fcsErrors  uint64
	broadcasts uint64
	addrMiss   uint64
	simTick    uint64
	simCur     float64
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:      host,
		gov:       core.NewServerGov(cfg.Governance),
		cfg:       cfg,
		masterAdd: 0xFF,
		b1:        DiagB1PrmReq | DiagB1Always1,
	}
	s.applySlaveBuffersLocked()
	return s
}

func (s *Server) applySlaveBuffersLocked() {
	cfgB, err := parseHex(s.cfg.CfgHex)
	if err != nil || len(cfgB) == 0 {
		cfgB = []byte{0x31}
	}
	s.cfgExpect = cfgB
	inS, outS, err := CalcChkCfgSizes(cfgB)
	if err == nil {
		s.inSize, s.outSize = inS, outS
	}
	inB, _ := parseHex(s.cfg.InputHex)
	outB, _ := parseHex(s.cfg.OutputHex)
	s.inputBuf = make([]byte, max(len(inB), s.inSize))
	copy(s.inputBuf, inB)
	s.outputBuf = make([]byte, max(len(outB), s.outSize))
	copy(s.outputBuf, outB)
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
	s.applySlaveBuffersLocked()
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
	s.fcsErrors = 0
	s.broadcasts = 0
	s.addrMiss = 0
	s.mu.Unlock()
}

func (s *Server) UpdateInput(inputHex string) error {
	b, err := parseHex(inputHex)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg.InputHex = formatHex(b)
	s.inputBuf = make([]byte, max(len(b), s.inSize))
	copy(s.inputBuf, b)
	s.mu.Unlock()
	return nil
}

func (s *Server) SetDiagFlag(flag string, on bool) {
	s.mu.Lock()
	switch flag {
	case "ext":
		if on {
			s.b0 |= DiagB0ExtDiag
		} else {
			s.b0 &^= DiagB0ExtDiag
		}
	case "prm_fault":
		if on {
			s.b0 |= DiagB0PrmFault
		} else {
			s.b0 &^= DiagB0PrmFault
		}
	case "cfg_fault":
		if on {
			s.b0 |= DiagB0CfgFault
		} else {
			s.b0 &^= DiagB0CfgFault
		}
	case "reset_prm":
		s.masterAdd = 0xFF
		s.b0 &^= (DiagB0MasterLock | DiagB0CfgFault | DiagB0PrmFault)
		s.b1 |= DiagB1PrmReq | DiagB1Always1
	}
	s.mu.Unlock()
}

func (s *Server) SnapshotMap() map[string]any {
	gst, _ := s.gov.Snapshot(false)
	s.mu.RLock()
	la := s.listenAddr
	inHex := formatHex(s.inputBuf)
	outHex := formatHex(s.outputBuf)
	diag := SlaveDiag{B0: s.b0, B1: s.b1 | DiagB1Always1, B2: s.b2, MasterAdd: s.masterAdd, IdentNumber: s.cfg.IdentNumber}
	fcs := s.fcsErrors
	bc := s.broadcasts
	am := s.addrMiss
	s.mu.RUnlock()
	return map[string]any{
		"config":     s.GetConfig(),
		"listenAddr": la,
		"slave": map[string]any{
			"slaveAddr":   s.GetConfig().SlaveAddr,
			"identNumber": fmt.Sprintf("0x%04X", diag.IdentNumber),
			"masterAdd":   diag.MasterAdd,
			"b0":          fmt.Sprintf("0x%02X", diag.B0),
			"b1":          fmt.Sprintf("0x%02X", diag.B1),
			"readyDX":     diag.IsReadyDataEx(),
			"inputHex":    inHex,
			"outputHex":   outHex,
			"inSize":      s.inSize,
			"outSize":     s.outSize,
		},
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
			"fcsErrors":     fcs,
			"broadcasts":    bc,
			"addrMismatch":  am,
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

func (s *Server) StartWithIO(cfg ServerConfig, rwc io.ReadWriteCloser) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		_ = rwc.Close()
		return errors.New(core.Tr("PROFIBUS 从站已在运行", "PROFIBUS slave is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.applySlaveBuffersLocked()
	s.masterAdd = 0xFF
	s.b0 = 0
	s.b1 = DiagB1PrmReq | DiagB1Always1
	s.rwc = rwc
	s.listenAddr = fmt.Sprintf(core.Tr("%s (%s, 站址 %d)", "%s (%s, Addr %d)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.SlaveAddr)
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(2)
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf(core.Tr("PROFIBUS DP-V0 从站已启动: %s", "PROFIBUS DP-V0 slave started: %s"), s.listenAddr)})
	go s.readLoop(rwc, stopCh)
	go s.simLoop(stopCh)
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
	rwc := s.rwc
	s.rwc = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if rwc != nil {
		_ = rwc.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("PROFIBUS DP-V0 从站已停止", "PROFIBUS DP-V0 slave stopped")})
	return nil
}

func (s *Server) readLoop(rwc io.ReadWriteCloser, stopCh <-chan struct{}) {
	defer s.wg.Done()
	var acc []byte
	buf := make([]byte, 256)
	for {
		n, err := rwc.Read(buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			for len(acc) > 0 {
				f, consumed, needMore, ferr := ExtractFDLFrame(acc)
				if needMore {
					if consumed > 0 {
						acc = acc[consumed:]
					}
					break
				}
				raw := append([]byte(nil), acc[:consumed]...)
				acc = acc[consumed:]
				if ferr != nil {
					s.gov.IncError()
					s.mu.Lock()
					s.fcsErrors++
					s.mu.Unlock()
					s.host.Log(core.FrameLog{
						Direction: core.DirRX, FC: "BAD", Summary: ferr.Error(),
						RawHex: formatHex(raw), Fields: []core.FieldDetail{{Name: "FDL Error", Raw: formatHex(raw), Value: ferr.Error()}}, IsError: true,
					})
					continue
				}
				if resp := s.handleFrame(f, raw); len(resp) > 0 {
					_, _ = rwc.Write(resp)
				}
			}
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, io.EOF) {
				return
			}
			continue
		}
	}
}

func (s *Server) handleFrame(f FDLFrame, raw []byte) []byte {
	s.gov.IncRx(len(raw))
	s.mu.Lock()
	myAddr := s.cfg.SlaveAddr
	s.mu.Unlock()

	if f.DA == AddrMCast {
		s.mu.Lock()
		s.broadcasts++
		s.mu.Unlock()
	} else if f.DA != myAddr {
		s.mu.Lock()
		s.addrMiss++
		s.mu.Unlock()
		return nil
	}

	op := fcSummary(f.FC)
	if f.HasDSAP() {
		op = sapName(f.DSAP())
	} else if f.SD == SD2 && !f.HasDSAP() && !f.HasSSAP() {
		op = "Data_Exchange"
	}
	s.gov.SetLastSummary(fmt.Sprintf("%s DA=%d SA=%d", op, f.DA, f.SA))
	s.host.Log(core.FrameLog{
		Direction: core.DirRX, Peer: fmt.Sprintf("Master#%d", f.SA), FC: op,
		Summary: fmt.Sprintf("PROFIBUS %s DA=%d SA=%d", op, f.DA, f.SA),
		RawHex:  formatHex(raw), Fields: DescribeFDLFields(raw),
	})

	if f.FC&FCReq == 0 || f.SD == SC || f.SD == SD4 {
		return nil
	}
	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		return nil
	}
	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	var fo core.FaultOutcome
	if matched, hit := s.gov.MatchFault(op, ""); hit {
		fo = matched
		s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "FAULT", Summary: fmt.Sprintf(core.Tr("命中故障规则 %s: %s", "Fault rule hit %s: %s"), fo.RuleID, fo.Action), IsError: true})
		if fo.Action == core.FaultDrop {
			s.gov.IncDropped()
			return nil
		}
		if fo.Action == core.FaultDelay {
			time.Sleep(fo.Delay)
		}
	}

	var resp []byte
	var respOp string
	s.mu.Lock()
	switch {
	case f.SD == SD1 && f.FC&FCReqMask == FCFDLStat:
		resp, _ = EncodeFDL(FDLFrame{SD: SD1, DA: f.SA, SA: myAddr, FC: FCSlave | FCOK})
		respOp = "FDL_Stat_Con"

	case f.HasDSAP() && f.DSAP() == DSAP_GLOBAL_CONTROL && len(f.DU) >= 2:
		cmd, grp := f.DU[0], f.DU[1]
		if grp == 0 || (grp&s.cfg.GroupIdent) != 0 {
			if cmd&GCClearData != 0 {
				for i := range s.outputBuf {
					s.outputBuf[i] = 0
				}
			}
			if cmd&GCFreeze != 0 {
				s.freezeMode = true
				s.b1 |= DiagB1FreezeMode
				s.frozenIn = append([]byte(nil), s.inputBuf...)
			}
			if cmd&GCUnfreeze != 0 {
				s.freezeMode = false
				s.b1 &^= DiagB1FreezeMode
				s.frozenIn = nil
			}
			if cmd&GCSync != 0 {
				s.syncMode = true
				s.b1 |= DiagB1SyncMode
				s.syncedOut = append([]byte(nil), s.outputBuf...)
			}
			if cmd&GCUnsync != 0 {
				s.syncMode = false
				s.b1 &^= DiagB1SyncMode
				s.syncedOut = nil
			}
		}
		// Global_Control is unacknowledged SDN broadcast.

	case f.HasDSAP() && f.DSAP() == DSAP_SLAVE_DIAG:
		ext, _ := parseHex(s.cfg.ExtDiagHex)
		d := SlaveDiag{B0: s.b0, B1: s.b1 | DiagB1Always1, B2: s.b2, MasterAdd: s.masterAdd, IdentNumber: s.cfg.IdentNumber}
		if s.b0&DiagB0ExtDiag != 0 {
			d.ExtDiag = ext
		}
		resp, _ = EncodeFDL(FDLFrame{
			SD: SD2, DA: f.SA, SA: myAddr, FC: FCSlave | FCDL,
			DAE: []byte{f.SSAP()}, SAE: []byte{DSAP_SLAVE_DIAG}, DU: EncodeSlaveDiag(d),
		})
		respOp = "Slave_Diag_Con"

	case f.HasDSAP() && f.DSAP() == DSAP_SET_PRM:
		p, err := DecodeSetPrm(f.DU)
		if err != nil || p.IdentNumber != s.cfg.IdentNumber {
			s.b0 |= DiagB0PrmFault
		} else {
			s.b0 &^= DiagB0PrmFault
			s.b1 &^= DiagB1PrmReq
			if p.StationStatus&PrmLockReq != 0 {
				s.masterAdd = f.SA
				s.b0 |= DiagB0MasterLock
			} else if p.StationStatus&PrmUnlockReq != 0 {
				s.masterAdd = 0xFF
				s.b0 &^= DiagB0MasterLock
			}
			if p.StationStatus&PrmWdOn != 0 {
				s.b1 |= DiagB1WdOn
			} else {
				s.b1 &^= DiagB1WdOn
			}
			s.cfg.GroupIdent = p.GroupIdent
		}
		resp = []byte{SC}
		respOp = "SC(0xE5)"

	case f.HasDSAP() && f.DSAP() == DSAP_CHK_CFG:
		inS, outS, err := CalcChkCfgSizes(f.DU)
		if err != nil {
			s.b0 |= DiagB0CfgFault
		} else {
			s.b0 &^= DiagB0CfgFault
			s.inSize, s.outSize = inS, outS
			s.cfgExpect = append([]byte(nil), f.DU...)
			s.cfg.CfgHex = formatHex(f.DU)
			if len(s.inputBuf) < inS {
				tmp := make([]byte, inS)
				copy(tmp, s.inputBuf)
				s.inputBuf = tmp
			}
			if len(s.outputBuf) < outS {
				tmp := make([]byte, outS)
				copy(tmp, s.outputBuf)
				s.outputBuf = tmp
			}
		}
		resp = []byte{SC}
		respOp = "SC(0xE5)"

	case f.HasDSAP() && f.DSAP() == DSAP_GET_CFG:
		resp, _ = EncodeFDL(FDLFrame{
			SD: SD2, DA: f.SA, SA: myAddr, FC: FCSlave | FCDL,
			DAE: []byte{f.SSAP()}, SAE: []byte{DSAP_GET_CFG}, DU: append([]byte(nil), s.cfgExpect...),
		})
		respOp = "Get_Cfg_Con"

	case !f.HasDSAP() && !f.HasSSAP():
		// Data_Exchange
		if len(f.DU) > 0 {
			if s.syncMode {
				s.syncedOut = append([]byte(nil), f.DU...)
			} else {
				s.outputBuf = append([]byte(nil), f.DU...)
				s.cfg.OutputHex = formatHex(f.DU)
			}
		}
		if s.inSize == 0 {
			resp = []byte{SC}
			respOp = "SC(0xE5)"
		} else {
			inPay := s.inputBuf
			if s.freezeMode && len(s.frozenIn) > 0 {
				inPay = s.frozenIn
			}
			if len(inPay) > s.inSize {
				inPay = inPay[:s.inSize]
			}
			resFC := FCSlave | FCDL
			if s.b0&(DiagB0ExtDiag|DiagB0PrmFault|DiagB0CfgFault) != 0 {
				resFC = FCSlave | FCDH // signal Master to re-poll Slave_Diag!
			}
			resp, _ = EncodeFDL(FDLFrame{SD: SD2, DA: f.SA, SA: myAddr, FC: resFC, DU: inPay})
			respOp = "Data_Exchange_Res"
		}
	default:
		resp, _ = EncodeFDL(FDLFrame{SD: SD1, DA: f.SA, SA: myAddr, FC: FCSlave | FCRS})
		respOp = "FDL_RS"
	}
	s.mu.Unlock()

	if len(resp) > 0 {
		if fo.Action == core.FaultCorruptChecksum || fo.Action == core.FaultTruncate {
			resp = core.ApplyFrameFault(fo.Action, resp)
		}
		s.gov.IncTx(len(resp))
		s.host.Log(core.FrameLog{
			Direction: core.DirTX, Peer: fmt.Sprintf("Master#%d", f.SA), FC: respOp,
			Summary: fmt.Sprintf(core.Tr("PROFIBUS 应答 %s (%dB)", "PROFIBUS reply %s (%dB)"), respOp, len(resp)),
			RawHex:  formatHex(resp), Fields: DescribeFDLFields(resp),
		})
	}
	return resp
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			rules := s.gov.GetConfig().SimRules
			if len(rules) == 0 {
				continue
			}
			r := rules[0]
			if !r.Enabled {
				continue
			}
			if !last.IsZero() && now.Sub(last) < time.Duration(r.IntervalMs)*time.Millisecond {
				continue
			}
			last = now
			s.mu.Lock()
			s.simTick++
			s.simCur = core.EvalSimValue(r, s.simCur, s.simTick)
			if len(s.inputBuf) < 2 {
				s.inputBuf = make([]byte, 2)
			}
			binary.BigEndian.PutUint16(s.inputBuf[0:2], uint16(int(s.simCur)&0xFFFF))
			s.cfg.InputHex = formatHex(s.inputBuf)
			s.mu.Unlock()
		}
	}
}
