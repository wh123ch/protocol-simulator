package iec101

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/protocols/iec104"
)

type Server struct {
	host       core.Host
	store      *iec104.PointStore
	fileStore  *iec104.FileStore
	gov        *core.ServerGov
	openSerial func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu            sync.RWMutex
	cfg           ServerConfig
	running       bool
	port          io.ReadWriteCloser
	stopCh        chan struct{}
	wg            sync.WaitGroup
	expectedFCB   bool
	txFCB         bool
	linkUp        bool
	lastResp      []byte // cached response for FCB duplicate retry (unbalanced)
	class1        [][]byte
	class2        [][]byte
	waitingBalAck bool
	balLastSent   []byte
	balSentAt     time.Time
	balOrigAt     time.Time
	balRetry      int
	pendingSBO    map[string]time.Time
	lastSync      string
	writeMu       sync.Mutex
	simVals       map[string]float64
	simTick       uint64

	broadcastCnt    atomic.Uint64
	addrMismatchCnt atomic.Uint64
	csErrCnt        atomic.Uint64
	spontCnt        atomic.Uint64
	lastEmitAt      atomic.Int64
}

func NewServer(host core.Host, store *iec104.PointStore) *Server {
	if store == nil {
		store = iec104.NewPointStore()
	}
	cfg := DefaultServerConfig()
	return &Server{
		host:       host,
		store:      store,
		fileStore:  iec104.NewFileStore(""),
		gov:        core.NewServerGov(cfg.Governance),
		openSerial: core.OpenSerial,
		cfg:        cfg,
		pendingSBO: make(map[string]time.Time),
		simVals:    make(map[string]float64),
	}
}

func (s *Server) FileStore() *iec104.FileStore { return s.fileStore }
func (s *Server) PointStore() *iec104.PointStore { return s.store }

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
		cfg.SerialConfig = s.cfg.SerialConfig
		cfg.LinkMode = s.cfg.LinkMode
		cfg.LinkAddrLen = s.cfg.LinkAddrLen
	}
	s.cfg = cfg
	s.mu.Unlock()
	if strings.TrimSpace(cfg.FileDir) != "" {
		if err := s.fileStore.SetRootDir(cfg.FileDir); err != nil {
			s.logSys("ERROR", core.Tr("设置 IEC101 文件目录失败: ", "Failed to set IEC101 file directory: ")+err.Error(), true)
		}
	}
	s.emitData(true)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fmt.Sprintf("serial://%s (%s, %s, addrLen=%d, addr=%d)",
		s.cfg.PortName, core.FormatSerialSummary(s.cfg.SerialConfig), s.cfg.LinkMode, s.cfg.LinkAddrLen, s.cfg.LinkAddr)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("IEC101 服务端已在运行", "IEC101 server is already running"))
	}
	openFn := s.openSerial
	s.mu.Unlock()

	p, err := openFn(cfg.SerialConfig)
	if err != nil {
		s.logSys("ERROR", err.Error(), true)
		return err
	}

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.port = p
	s.running = true
	s.expectedFCB = true
	s.txFCB = true
	s.linkUp = false
	s.lastResp = nil
	s.class1 = nil
	s.class2 = nil
	s.waitingBalAck = false
	s.balLastSent = nil
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.gov.MarkStarted()
	s.wg.Add(2)
	s.mu.Unlock()

	if strings.TrimSpace(cfg.FileDir) != "" {
		_ = s.fileStore.SetRootDir(cfg.FileDir)
		_ = s.fileStore.EnsureDemoFiles()
	}

	s.logSys("START", fmt.Sprintf(core.Tr("IEC101 串口服务启动: %s (%s, %s, 链路地址=%d/%dB, COT=%dB CA=%dB IOA=%dB)", "IEC101 serial server started: %s (%s, %s, link addr=%d/%dB, COT=%dB CA=%dB IOA=%dB)"),
		cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.LinkMode,
		cfg.LinkAddr, cfg.LinkAddrLen, cfg.AppParams.SizeCOT, cfg.AppParams.SizeCA, cfg.AppParams.SizeIOA), false)

	go s.readLoop(p, stopCh)
	go s.workLoop(stopCh)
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
	p := s.port
	s.port = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if p != nil {
		_ = p.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("IEC101 串口服务已停止", "IEC101 serial server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.broadcastCnt.Store(0)
	s.addrMismatchCnt.Store(0)
	s.csErrCnt.Store(0)
	s.spontCnt.Store(0)
	s.emitData(true)
}

func (s *Server) readLoop(p io.ReadWriteCloser, stopCh <-chan struct{}) {
	defer s.wg.Done()
	s.mu.RLock()
	addrLen := s.cfg.LinkAddrLen
	s.mu.RUnlock()
	parser := NewFT12StreamParser(addrLen)
	buf := make([]byte, 512)
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		n, err := p.Read(buf)
		if n > 0 {
			frames, bads := parser.Feed(buf[:n])
			for _, b := range bads {
				s.gov.IncRx(len(b.Raw))
				s.gov.IncError()
				s.csErrCnt.Add(1)
				s.logRaw(core.DirRX, b.Raw, "ERR", b.Err, true)
			}
			for _, f := range frames {
				s.handleFrame(f)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return
			}
			select {
			case <-stopCh:
				return
			default:
				// go.bug.st/serial returns (0, nil) on timeout, ignore transient read errors unless closed
				time.Sleep(5 * time.Millisecond)
			}
		}
	}
}

func (s *Server) workLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	simTick := time.NewTicker(500 * time.Millisecond)
	defer simTick.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-tick.C:
			s.stepBalancedPrimary()
		case <-simTick.C:
			s.stepSimRules()
		}
	}
}

func (s *Server) stepSimRules() {
	gcfg := s.gov.GetConfig()
	if len(gcfg.SimRules) == 0 {
		return
	}
	s.simTick++
	t := s.simTick
	now := time.Now()
	s.mu.RLock()
	ca := s.cfg.CommonAddress
	s.mu.RUnlock()

	for _, r := range gcfg.SimRules {
		if !r.Enabled || strings.TrimSpace(r.Target) == "" {
			continue
		}
		var ioa uint32
		if _, err := fmt.Sscanf(strings.TrimSpace(r.Target), "%d", &ioa); err != nil {
			continue
		}
		if _, ok := s.store.Get(ca, ioa); !ok {
			continue
		}
		s.mu.Lock()
		cur := s.simVals[r.Target]
		next := core.EvalSimValue(r, cur, t)
		s.simVals[r.Target] = next
		s.mu.Unlock()

		updated, ok := s.store.UpdateValue(ca, ioa, func(p *iec104.PointEntry) {
			switch p.Kind {
			case "sp":
				p.BoolVal = next > (r.Min+r.Max)/2
			case "dp":
				if next > (r.Min+r.Max)/2 {
					p.DPI = 2
				} else {
					p.DPI = 1
				}
			case "me_nva", "me_short":
				p.FloatVal = float32(next)
			case "me_sva", "it":
				p.IntVal = int32(next)
			case "st":
				p.StepVal = int8(next)
			}
			p.UpdatedAt = now.Format("15:04:05")
		})
		if ok && r.AutoPush {
			s.PushSpontaneous(updated.CA, updated.IOA)
		}
	}
	s.emitData(false)
}

func (s *Server) PushSpontaneous(ca uint16, ioa uint32) bool {
	pt, ok := s.store.Get(ca, ioa)
	if !ok {
		return false
	}
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	tid := s.monitorTypeID(pt, true)
	obj := s.toInfoObject(pt, true)
	raw, err := iec104.EncodeASDU(iec104.ASDU{
		TypeID:  tid,
		COT:     iec104.COTSpontaneous,
		OA:      cfg.AppParams.OA,
		CA:      pt.CA,
		Objects: []iec104.InfoObject{obj},
	}, cfg.AppParams)
	if err != nil {
		return false
	}
	s.spontCnt.Add(1)
	s.enqueueClass1(raw)
	s.emitData(true)
	return true
}

func (s *Server) enqueueClass1(asdu []byte) {
	s.mu.Lock()
	if len(s.class1) >= 256 {
		s.class1 = s.class1[1:]
	}
	s.class1 = append(s.class1, asdu)
	s.mu.Unlock()
}

func (s *Server) enqueueClass2(asdu []byte) {
	s.mu.Lock()
	if len(s.class2) >= 256 {
		s.class2 = s.class2[1:]
	}
	s.class2 = append(s.class2, asdu)
	s.mu.Unlock()
}

func (s *Server) stepBalancedPrimary() {
	s.mu.Lock()
	if !s.running || s.cfg.LinkMode != LinkModeBalanced || !s.linkUp {
		s.mu.Unlock()
		return
	}
	now := time.Now()
	if s.waitingBalAck {
		if now.Sub(s.balOrigAt) > time.Duration(s.cfg.RepeatTimeoutMs)*time.Millisecond {
			s.waitingBalAck = false
			s.balLastSent = nil
			s.mu.Unlock()
			return
		}
		if now.Sub(s.balSentAt) > time.Duration(s.cfg.AckTimeoutMs)*time.Millisecond && len(s.balLastSent) > 0 {
			retry := append([]byte(nil), s.balLastSent...)
			s.balSentAt = now
			s.balRetry++
			s.mu.Unlock()
			s.writeFrame(retry, fmt.Sprintf(core.Tr("平衡重发 #%d", "Balanced retry #%d"), s.balRetry))
			return
		}
		s.mu.Unlock()
		return
	}
	var asdu []byte
	if len(s.class1) > 0 {
		asdu = s.class1[0]
		s.class1 = s.class1[1:]
	} else if len(s.class2) > 0 {
		asdu = s.class2[0]
		s.class2 = s.class2[1:]
	} else {
		s.mu.Unlock()
		return
	}
	fcb := s.txFCB
	s.txFCB = !s.txFCB
	ctrl := MakeCtrlPrimary(false, fcb, true, FCUserDataConfirmed) // server DIR=0
	frame, err := EncodeVarFrame(ctrl, s.cfg.RemoteLinkAddr, s.cfg.LinkAddrLen, asdu)
	if err != nil {
		s.mu.Unlock()
		return
	}
	s.waitingBalAck = true
	s.balLastSent = frame
	s.balSentAt = now
	s.balOrigAt = now
	s.balRetry = 0
	s.mu.Unlock()
	s.writeFrame(frame, "")
}

func (s *Server) handleFrame(f FT12Frame) {
	s.gov.IncRx(len(f.Raw))
	sum, fc, fields, isErr := DescribeFT12Frame(f.Raw, s.cfg.LinkAddrLen, s.cfg.AppParams)
	s.gov.SetLastSummary(sum)
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      s.cfg.PortName,
			FC:        fc,
			Summary:   sum,
			RawHex:    iec104.FormatHex(f.Raw),
			Fields:    fields,
			IsError:   isErr,
		})
	}

	s.mu.Lock()
	cfg := s.cfg
	// Handle secondary response when we are in balanced mode acting as primary
	if !f.PRM && cfg.LinkMode == LinkModeBalanced {
		if f.Kind == FT12KindSingleChar || f.FC == FCACK || f.FC == FCNACK {
			s.waitingBalAck = false
			s.balLastSent = nil
		}
		s.mu.Unlock()
		return
	}
	if !f.PRM {
		s.mu.Unlock()
		return
	}

	isBcast := IsBroadcastLinkAddr(f.LinkAddr, cfg.LinkAddrLen)
	if isBcast {
		s.broadcastCnt.Add(1)
		if f.FC != FCUserDataNoReply {
			s.gov.IncError()
			s.mu.Unlock()
			s.logSys("WARN", fmt.Sprintf(core.Tr("广播帧仅允许 FC=4 (无回答)，忽略 FC=%d", "Broadcast only allows FC=4 (no reply); ignoring FC=%d"), f.FC), true)
			return
		}
	} else if cfg.LinkAddrLen > 0 && f.LinkAddr != cfg.LinkAddr {
		s.addrMismatchCnt.Add(1)
		s.mu.Unlock()
		return
	}

	fcOp := fmt.Sprintf("FC%d", f.FC)
	if s.gov.IsOpDisabled(fcOp) {
		s.gov.IncDropped()
		s.mu.Unlock()
		return
	}
	if f.Kind == FT12KindVariable && len(f.ASDU) > 0 {
		tOp := fmt.Sprintf("T%d", f.ASDU[0])
		if s.gov.IsOpDisabled(tOp) {
			s.gov.IncDropped()
			s.mu.Unlock()
			return
		}
	}
	s.mu.Unlock()

	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	faultOp := fcOp
	if f.Kind == FT12KindVariable && len(f.ASDU) > 0 {
		faultOp = fmt.Sprintf("T%d", f.ASDU[0])
	}
	if fo, hit := s.gov.MatchFault(faultOp, fmt.Sprintf("%d", f.LinkAddr)); hit {
		if fo.Action == core.FaultDrop {
			s.gov.IncDropped()
			return
		}
		if fo.Action == core.FaultDelay {
			time.Sleep(fo.Delay)
		}
		if fo.Action == core.FaultCorruptChecksum || fo.Action == core.FaultTruncate {
			s.sendAckOrFixed(cfg, FCACK, false, false, fo.Action)
			return
		}
	}

	switch f.FC {
	case FCRequestLinkStatus: // FC=9
		if f.FCVOrDFC {
			s.gov.IncError()
			return
		}
		s.mu.RLock()
		acd := len(s.class1) > 0 && cfg.LinkMode == LinkModeUnbalanced
		s.mu.RUnlock()
		s.sendAckOrFixed(cfg, FCStatusOfLink, acd, false, "")

	case FCResetRemoteLink: // FC=0
		if f.FCVOrDFC || f.FCBOrACD {
			s.gov.IncError()
			return
		}
		s.mu.Lock()
		s.expectedFCB = true
		s.txFCB = true
		s.linkUp = true
		s.lastResp = nil
		s.waitingBalAck = false
		s.mu.Unlock()
		s.sendAckOrFixed(cfg, FCACK, false, false, "")
		if cfg.SendInitEnd {
			ei, err := iec104.EncodeASDU(iec104.ASDU{
				TypeID:  iec104.M_EI_NA_1,
				COT:     iec104.COTInitialized,
				OA:      cfg.AppParams.OA,
				CA:      cfg.CommonAddress,
				Objects: []iec104.InfoObject{{IOA: 0, Qualifier: 0}},
			}, cfg.AppParams)
			if err == nil {
				s.enqueueClass1(ei)
			}
		}
		s.logSys("LINK", core.Tr("收到复位远方链路 (FC=0)，链路已就绪并重置 FCB", "Received reset remote link (FC=0); link ready and FCB reset"), false)
		s.emitData(true)

	case FCResetFCB: // FC=7
		if f.FCVOrDFC || f.FCBOrACD {
			s.gov.IncError()
			return
		}
		s.mu.Lock()
		s.expectedFCB = true
		s.lastResp = nil
		s.mu.Unlock()
		s.sendAckOrFixed(cfg, FCACK, false, false, "")

	case FCTestLink: // FC=2
		if f.FCVOrDFC && !s.checkFCB(f.FCBOrACD) {
			s.sendAckOrFixed(cfg, FCACK, false, false, "")
			return
		}
		s.sendAckOrFixed(cfg, FCACK, false, false, "")

	case FCRequestClass1: // FC=10 (Unbalanced)
		s.handlePollClass(cfg, f, true)

	case FCRequestClass2: // FC=11 (Unbalanced)
		s.handlePollClass(cfg, f, false)

	case FCUserDataConfirmed: // FC=3
		fresh := true
		if f.FCVOrDFC {
			fresh = s.checkFCB(f.FCBOrACD)
		}
		if fresh && len(f.ASDU) > 0 {
			s.handleASDU(cfg, f.ASDU, isBcast)
		}
		s.mu.RLock()
		acd := len(s.class1) > 0 && cfg.LinkMode == LinkModeUnbalanced
		s.mu.RUnlock()
		s.sendAckOrFixed(cfg, FCACK, acd, false, "")

	case FCUserDataNoReply: // FC=4
		if f.FCVOrDFC {
			s.gov.IncError()
			return
		}
		if len(f.ASDU) > 0 {
			s.handleASDU(cfg, f.ASDU, isBcast)
		}

	default:
		s.sendAckOrFixed(cfg, FCNotImplemented, false, false, "")
	}
}

func (s *Server) checkFCB(fcb bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fcb != s.expectedFCB {
		return false
	}
	s.expectedFCB = !s.expectedFCB
	return true
}

func (s *Server) handlePollClass(cfg ServerConfig, f FT12Frame, class1 bool) {
	if f.FCVOrDFC && !s.checkFCB(f.FCBOrACD) {
		// Duplicate FCB: retransmit cached frame per IEC 60870-5-2 / lib60870
		s.mu.RLock()
		cached := append([]byte(nil), s.lastResp...)
		s.mu.RUnlock()
		if len(cached) > 0 {
			s.writeFrame(cached, core.Tr("FCB 重发上次响应", "FCB retransmit last response"))
			return
		}
		s.sendAckOrFixed(cfg, FCRespNoData, false, false, "")
		return
	}

	s.mu.Lock()
	var asdu []byte
	if class1 {
		if len(s.class1) > 0 {
			asdu = s.class1[0]
			s.class1 = s.class1[1:]
		}
	} else {
		if len(s.class2) > 0 {
			asdu = s.class2[0]
			s.class2 = s.class2[1:]
		}
	}
	acd := len(s.class1) > 0
	s.mu.Unlock()

	if len(asdu) == 0 {
		s.mu.Lock()
		s.lastResp = nil
		s.mu.Unlock()
		s.sendAckOrFixed(cfg, FCRespNoData, acd, false, "")
		return
	}
	ctrl := MakeCtrlSecondary(false, acd, false, FCRespUserData)
	frame, err := EncodeVarFrame(ctrl, cfg.LinkAddr, cfg.LinkAddrLen, asdu)
	if err != nil {
		s.gov.IncError()
		return
	}
	s.mu.Lock()
	s.lastResp = frame
	s.mu.Unlock()
	s.writeFrame(frame, "")
}

func (s *Server) sendAckOrFixed(cfg ServerConfig, fc byte, acd, dfc bool, faultAction string) {
	var frame []byte
	var err error
	if cfg.UseSingleCharAck && !acd && !dfc && (fc == FCACK || fc == FCRespNoData) && faultAction == "" {
		frame = EncodeSingleCharACK()
	} else {
		ctrl := MakeCtrlSecondary(false, acd, dfc, fc)
		frame, err = EncodeFixedFrame(ctrl, cfg.LinkAddr, cfg.LinkAddrLen)
		if err != nil {
			s.gov.IncError()
			return
		}
	}
	if faultAction == core.FaultCorruptChecksum || faultAction == core.FaultTruncate {
		frame = core.ApplyFrameFault(faultAction, frame, len(frame)-2)
	}
	s.writeFrame(frame, "")
}

func (s *Server) writeFrame(raw []byte, note string) {
	s.mu.RLock()
	p := s.port
	addrLen := s.cfg.LinkAddrLen
	ap := s.cfg.AppParams
	portName := s.cfg.PortName
	s.mu.RUnlock()
	if p == nil || len(raw) == 0 {
		return
	}
	s.writeMu.Lock()
	_, err := p.Write(raw)
	s.writeMu.Unlock()
	if err != nil {
		s.gov.IncError()
		s.logSys("ERROR", core.Tr("串口发送失败: ", "Serial write failed: ")+err.Error(), true)
		return
	}
	s.gov.IncTx(len(raw))
	sum, fc, fields, isErr := DescribeFT12Frame(raw, addrLen, ap)
	if note != "" {
		sum = note + " | " + sum
	}
	s.gov.SetLastSummary(sum)
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      portName,
			FC:        fc,
			Summary:   sum,
			RawHex:    iec104.FormatHex(raw),
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (s *Server) logRaw(dir core.Direction, raw []byte, fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      s.cfg.PortName,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields: []core.FieldDetail{
			{Name: "FT1.2.Raw", Raw: iec104.FormatHex(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "FT1.2.Error", Raw: fc, Value: summary},
		},
		IsError: isErr,
	})
}

func (s *Server) isCAAllowed(ca uint16, cfg ServerConfig) bool {
	if cfg.AppParams.SizeCA == 1 && ca == 0xFF {
		return true
	}
	if ca == 0xFFFF {
		return true
	}
	if !cfg.StrictCA {
		return true
	}
	return ca == cfg.CommonAddress || s.store.HasCA(ca)
}

func (s *Server) monitorTypeID(pt iec104.PointEntry, withTime bool) uint8 {
	s.mu.RLock()
	useCP24 := s.cfg.UseCP24Time
	s.mu.RUnlock()
	if withTime && useCP24 {
		switch pt.Kind {
		case "sp":
			return iec104.M_SP_TA_1
		case "dp":
			return iec104.M_DP_TA_1
		case "st":
			return iec104.M_ST_TA_1
		case "bo":
			return iec104.M_BO_TA_1
		case "me_nva":
			return iec104.M_ME_TA_1
		case "me_sva":
			return iec104.M_ME_TB_1
		case "me_short":
			return iec104.M_ME_TC_1
		case "it":
			return iec104.M_IT_TA_1
		case "ep_event":
			return iec104.M_EP_TA_1
		case "ep_start":
			return iec104.M_EP_TB_1
		case "ep_output":
			return iec104.M_EP_TC_1
		}
	}
	if withTime {
		switch pt.Kind {
		case "sp":
			return iec104.M_SP_TB_1
		case "dp":
			return iec104.M_DP_TB_1
		case "st":
			return iec104.M_ST_TB_1
		case "bo":
			return iec104.M_BO_TB_1
		case "ps":
			return iec104.M_PS_NA_1
		case "me_nva":
			return iec104.M_ME_TD_1
		case "me_sva":
			return iec104.M_ME_TE_1
		case "me_short":
			return iec104.M_ME_TF_1
		case "it":
			return iec104.M_IT_TB_1
		case "ep_event":
			return iec104.M_EP_TD_1
		case "ep_start":
			return iec104.M_EP_TE_1
		case "ep_output":
			return iec104.M_EP_TF_1
		}
	}
	switch pt.Kind {
	case "sp":
		return iec104.M_SP_NA_1
	case "dp":
		return iec104.M_DP_NA_1
	case "st":
		return iec104.M_ST_NA_1
	case "bo":
		return iec104.M_BO_NA_1
	case "ps":
		return iec104.M_PS_NA_1
	case "me_nva":
		if pt.DefaultTypeID == iec104.M_ME_ND_1 {
			return iec104.M_ME_ND_1
		}
		return iec104.M_ME_NA_1
	case "me_sva":
		return iec104.M_ME_NB_1
	case "me_short":
		return iec104.M_ME_NC_1
	case "it":
		return iec104.M_IT_NA_1
	case "ep_event":
		return iec104.M_EP_TD_1
	case "ep_start":
		return iec104.M_EP_TE_1
	case "ep_output":
		return iec104.M_EP_TF_1
	default:
		return iec104.M_ME_NC_1
	}
}

func (s *Server) toInfoObject(pt iec104.PointEntry, withTime bool) iec104.InfoObject {
	now := time.Now()
	o := iec104.InfoObject{
		IOA:       pt.IOA,
		BoolVal:   pt.BoolVal,
		DPI:       pt.DPI,
		StepVal:   pt.StepVal,
		IntVal:    pt.IntVal,
		FloatVal:  pt.FloatVal,
		UintVal:   pt.UintVal,
		CDn:       pt.CDn,
		ElapsedMs: pt.ElapsedMs,
		Qualifier: pt.Qualifier,
		Quality:   pt.Quality,
	}
	if pt.Kind == "it" && o.Qualifier == 0 {
		o.Qualifier = pt.Quality
	}
	if withTime {
		o.HasTime = true
		o.TimeMs = now.UnixMilli()
		o.TimeText = now.Format("2006-01-02 15:04:05.000")
	}
	return o
}

func (s *Server) enqueueASDU(a iec104.ASDU, class1 bool, cfg ServerConfig) {
	if a.OA == 0 {
		a.OA = cfg.AppParams.OA
	}
	raw, err := iec104.EncodeASDU(a, cfg.AppParams)
	if err != nil {
		s.gov.IncError()
		return
	}
	if class1 {
		s.enqueueClass1(raw)
	} else {
		s.enqueueClass2(raw)
	}
}

func (s *Server) handleASDU(cfg ServerConfig, raw []byte, isBroadcast bool) {
	a, err := iec104.DecodeASDU(raw, cfg.AppParams)
	if err != nil {
		s.gov.IncError()
		return
	}
	if !s.isCAAllowed(a.CA, cfg) {
		if !isBroadcast {
			a.COT = iec104.COTUnknownCA
			a.Negative = true
			s.enqueueASDU(a, true, cfg)
		}
		return
	}
	replyCA := a.CA
	if (cfg.AppParams.SizeCA == 1 && replyCA == 0xFF) || replyCA == 0xFFFF {
		replyCA = cfg.CommonAddress
	}

	switch a.TypeID {
	case iec104.C_IC_NA_1: // 100 General / Group Interrogation
		if len(a.Objects) == 0 {
			return
		}
		qoi := a.Objects[0].Qualifier
		if !isBroadcast {
			s.enqueueASDU(iec104.ASDU{
				TypeID: iec104.C_IC_NA_1, COT: iec104.COTActivationCon, CA: replyCA,
				Objects: []iec104.InfoObject{{IOA: 0, Qualifier: qoi}},
			}, true, cfg)
		}
		pts := s.store.ListByCA(replyCA)
		grp := make(map[uint8][]iec104.InfoObject)
		cot := uint8(iec104.COTInterrogated)
		if qoi >= 21 && qoi <= 36 {
			cot = qoi
		}
		for _, pt := range pts {
			if pt.Kind == "it" || pt.Kind == "ep_event" || pt.Kind == "ep_start" || pt.Kind == "ep_output" {
				continue
			}
			if qoi >= 21 && qoi <= 36 && pt.Group != qoi-20 {
				continue
			}
			tid := s.monitorTypeID(pt, cfg.UseTimeTagOnGI)
			grp[tid] = append(grp[tid], s.toInfoObject(pt, cfg.UseTimeTagOnGI))
		}
		for tid, objs := range grp {
			packed, err := iec104.PackASDUs(tid, cot, replyCA, cfg.AppParams, objs)
			if err == nil {
				for _, b := range packed {
					s.enqueueClass1(b)
				}
			}
		}
		if !isBroadcast {
			s.enqueueASDU(iec104.ASDU{
				TypeID: iec104.C_IC_NA_1, COT: iec104.COTActTerm, CA: replyCA,
				Objects: []iec104.InfoObject{{IOA: 0, Qualifier: qoi}},
			}, true, cfg)
		}

	case iec104.C_CI_NA_1: // 101 Counter Interrogation
		if len(a.Objects) == 0 {
			return
		}
		qcc := a.Objects[0].Qualifier
		rqt := qcc & 0x3F
		s.enqueueASDU(iec104.ASDU{
			TypeID: iec104.C_CI_NA_1, COT: iec104.COTActivationCon, CA: replyCA,
			Objects: []iec104.InfoObject{{IOA: 0, Qualifier: qcc}},
		}, true, cfg)
		cot := uint8(iec104.COTCounterGI)
		if rqt >= 1 && rqt <= 4 {
			cot = 37 + rqt
		}
		grp := make(map[uint8][]iec104.InfoObject)
		for _, pt := range s.store.ListByCA(replyCA) {
			if pt.Kind != "it" {
				continue
			}
			if rqt >= 1 && rqt <= 4 && pt.Group != rqt {
				continue
			}
			tid := s.monitorTypeID(pt, cfg.UseTimeTagOnGI)
			grp[tid] = append(grp[tid], s.toInfoObject(pt, cfg.UseTimeTagOnGI))
		}
		for tid, objs := range grp {
			packed, err := iec104.PackASDUs(tid, cot, replyCA, cfg.AppParams, objs)
			if err == nil {
				for _, b := range packed {
					s.enqueueClass1(b)
				}
			}
		}
		s.enqueueASDU(iec104.ASDU{
			TypeID: iec104.C_CI_NA_1, COT: iec104.COTActTerm, CA: replyCA,
			Objects: []iec104.InfoObject{{IOA: 0, Qualifier: qcc}},
		}, true, cfg)

	case iec104.C_RD_NA_1: // 102 Read
		if len(a.Objects) == 0 {
			return
		}
		ioa := a.Objects[0].IOA
		pt, ok := s.store.Get(replyCA, ioa)
		if !ok {
			s.enqueueASDU(iec104.ASDU{
				TypeID: iec104.C_RD_NA_1, COT: iec104.COTUnknownIOA, Negative: true, CA: replyCA,
				Objects: []iec104.InfoObject{{IOA: ioa}},
			}, true, cfg)
			return
		}
		s.enqueueASDU(iec104.ASDU{
			TypeID: s.monitorTypeID(pt, cfg.UseTimeTagOnGI), COT: iec104.COTRequest, CA: replyCA,
			Objects: []iec104.InfoObject{s.toInfoObject(pt, cfg.UseTimeTagOnGI)},
		}, true, cfg)

	case iec104.C_CS_NA_1: // 103 Clock Sync
		if len(a.Objects) == 0 {
			return
		}
		s.mu.Lock()
		s.lastSync = a.Objects[0].TimeText
		s.mu.Unlock()
		if !isBroadcast {
			s.enqueueASDU(iec104.ASDU{
				TypeID: iec104.C_CS_NA_1, COT: iec104.COTActivationCon, CA: replyCA,
				Objects: []iec104.InfoObject{a.Objects[0]},
			}, true, cfg)
		}

	case iec104.C_TS_NA_1: // 104 Test Command (standard IEC 101!)
		if len(a.Objects) == 0 {
			return
		}
		s.enqueueASDU(iec104.ASDU{
			TypeID: iec104.C_TS_NA_1, COT: iec104.COTActivationCon, CA: replyCA,
			Objects: []iec104.InfoObject{a.Objects[0]},
		}, true, cfg)

	case iec104.C_RP_NA_1: // 105 Reset Process
		if len(a.Objects) == 0 {
			return
		}
		s.enqueueASDU(iec104.ASDU{
			TypeID: iec104.C_RP_NA_1, COT: iec104.COTActivationCon, CA: replyCA,
			Objects: []iec104.InfoObject{a.Objects[0]},
		}, true, cfg)
		if cfg.SendInitEnd {
			s.enqueueASDU(iec104.ASDU{
				TypeID: iec104.M_EI_NA_1, COT: iec104.COTInitialized, CA: replyCA,
				Objects: []iec104.InfoObject{{IOA: 0, Qualifier: 2}},
			}, true, cfg)
		}

	case iec104.C_CD_NA_1: // 106 Delay Acquisition Command (standard IEC 101!)
		if len(a.Objects) == 0 {
			return
		}
		s.enqueueASDU(iec104.ASDU{
			TypeID: iec104.C_CD_NA_1, COT: iec104.COTActivationCon, CA: replyCA,
			Objects: []iec104.InfoObject{a.Objects[0]},
		}, true, cfg)

	case iec104.C_SC_NA_1, iec104.C_DC_NA_1, iec104.C_RC_NA_1,
		iec104.C_SE_NA_1, iec104.C_SE_NB_1, iec104.C_SE_NC_1, iec104.C_BO_NA_1:
		s.handleControl(cfg, replyCA, a)

	case iec104.P_ME_NA_1, iec104.P_ME_NB_1, iec104.P_ME_NC_1, iec104.P_AC_NA_1:
		s.enqueueASDU(iec104.ASDU{
			TypeID: a.TypeID, COT: iec104.COTActivationCon, CA: replyCA,
			Objects: a.Objects,
		}, true, cfg)

	case iec104.F_SC_NA_1:
		s.handleFileSelectOrCall(cfg, replyCA, a)

	case iec104.F_AF_NA_1:
		// File/Section ACK from master — accepted
		if len(a.Objects) > 0 {
			s.logSys("FILE", fmt.Sprintf(core.Tr("收到文件确认 F_AF_NA_1 (NOF=%d)", "Received file ACK F_AF_NA_1 (NOF=%d)"), a.Objects[0].NOF), false)
		}

	default:
		if !isBroadcast {
			s.enqueueASDU(iec104.ASDU{
				TypeID: a.TypeID, COT: iec104.COTUnknownTypeID, Negative: true, CA: replyCA,
				Objects: a.Objects,
			}, true, cfg)
		}
	}
	s.emitData(false)
}

func (s *Server) handleControl(cfg ServerConfig, ca uint16, a iec104.ASDU) {
	if len(a.Objects) == 0 {
		return
	}
	obj := a.Objects[0]
	pt, ok := s.store.Get(ca, obj.IOA)
	if !ok {
		s.enqueueASDU(iec104.ASDU{
			TypeID: a.TypeID, COT: iec104.COTUnknownIOA, Negative: true, CA: ca,
			Objects: []iec104.InfoObject{obj},
		}, true, cfg)
		return
	}
	if !pt.Writable {
		s.enqueueASDU(iec104.ASDU{
			TypeID: a.TypeID, COT: iec104.COTActivationCon, Negative: true, CA: ca,
			Objects: []iec104.InfoObject{obj},
		}, true, cfg)
		return
	}
	sboKey := fmt.Sprintf("%d:%d:%d", a.TypeID, ca, obj.IOA)
	if a.COT == iec104.COTDeactivation {
		s.mu.Lock()
		delete(s.pendingSBO, sboKey)
		s.mu.Unlock()
		s.enqueueASDU(iec104.ASDU{
			TypeID: a.TypeID, COT: iec104.COTDeactCon, CA: ca,
			Objects: []iec104.InfoObject{obj},
		}, true, cfg)
		return
	}
	if obj.SelectExec {
		s.mu.Lock()
		s.pendingSBO[sboKey] = time.Now().Add(30 * time.Second)
		s.mu.Unlock()
		s.enqueueASDU(iec104.ASDU{
			TypeID: a.TypeID, COT: iec104.COTActivationCon, CA: ca,
			Objects: []iec104.InfoObject{obj},
		}, true, cfg)
		return
	}
	s.mu.Lock()
	delete(s.pendingSBO, sboKey)
	s.mu.Unlock()

	updated, _ := s.store.UpdateValue(ca, obj.IOA, func(p *iec104.PointEntry) {
		switch a.TypeID {
		case iec104.C_SC_NA_1:
			p.BoolVal = obj.BoolVal
		case iec104.C_DC_NA_1:
			p.DPI = obj.DPI
		case iec104.C_RC_NA_1:
			if obj.DPI == 2 {
				p.StepVal++
			} else if obj.DPI == 1 {
				p.StepVal--
			}
		case iec104.C_SE_NA_1, iec104.C_SE_NC_1:
			p.FloatVal = obj.FloatVal
		case iec104.C_SE_NB_1:
			p.IntVal = obj.IntVal
		case iec104.C_BO_NA_1:
			p.UintVal = obj.UintVal
		}
		p.UpdatedAt = time.Now().Format("15:04:05")
	})

	s.enqueueASDU(iec104.ASDU{
		TypeID: a.TypeID, COT: iec104.COTActivationCon, CA: ca,
		Objects: []iec104.InfoObject{obj},
	}, true, cfg)
	// Spontaneous monitor update (COT=3)
	s.enqueueASDU(iec104.ASDU{
		TypeID: s.monitorTypeID(updated, true), COT: iec104.COTSpontaneous, CA: ca,
		Objects: []iec104.InfoObject{s.toInfoObject(updated, true)},
	}, true, cfg)
	s.enqueueASDU(iec104.ASDU{
		TypeID: a.TypeID, COT: iec104.COTActTerm, CA: ca,
		Objects: []iec104.InfoObject{obj},
	}, true, cfg)
	s.spontCnt.Add(1)
}

func (s *Server) handleFileSelectOrCall(cfg ServerConfig, ca uint16, a iec104.ASDU) {
	if len(a.Objects) == 0 {
		return
	}
	obj := a.Objects[0]
	switch obj.Qualifier {
	case iec104.SCQDefault: // Call Directory -> F_DR_TA_1
		entries, err := s.fileStore.List()
		if err != nil || len(entries) == 0 {
			s.enqueueASDU(iec104.ASDU{
				TypeID: iec104.F_DR_TA_1, COT: iec104.COTFileTransfer, CA: ca,
				Objects: []iec104.InfoObject{{IOA: 0, NOF: 0, Qualifier: iec104.SOFFA, TimeMs: time.Now().UnixMilli()}},
			}, true, cfg)
			return
		}
		for i, e := range entries {
			sof := byte(0)
			if i == len(entries)-1 {
				sof = iec104.SOFFA
			}
			s.enqueueASDU(iec104.ASDU{
				TypeID: iec104.F_DR_TA_1, COT: iec104.COTFileTransfer, CA: ca,
				Objects: []iec104.InfoObject{{
					IOA: 0, NOF: e.NOF, FileLen: e.Size, Qualifier: sof,
					HasTime: true, TimeMs: e.ModifiedUnix,
				}},
			}, true, cfg)
		}

	case iec104.SCQSelectFile, iec104.SCQRequestFile, iec104.SCQRequestSection:
		data, entry, err := s.fileStore.ReadBytes(obj.NOF)
		if err != nil {
			s.enqueueASDU(iec104.ASDU{
				TypeID: iec104.F_FR_NA_1, COT: iec104.COTFileTransfer, Negative: true, CA: ca,
				Objects: []iec104.InfoObject{{IOA: 0, NOF: obj.NOF, FileLen: 0, Qualifier: 0x80}},
			}, true, cfg)
			return
		}
		s.enqueueASDU(iec104.ASDU{
			TypeID: iec104.F_FR_NA_1, COT: iec104.COTFileTransfer, CA: ca,
			Objects: []iec104.InfoObject{{IOA: 0, NOF: entry.NOF, FileLen: entry.Size, Qualifier: 0}},
		}, true, cfg)
		if obj.Qualifier == iec104.SCQSelectFile {
			return
		}
		// Stream single section (NOS=1)
		s.enqueueASDU(iec104.ASDU{
			TypeID: iec104.F_SR_NA_1, COT: iec104.COTFileTransfer, CA: ca,
			Objects: []iec104.InfoObject{{IOA: 0, NOF: entry.NOF, NOS: 1, FileLen: entry.Size, Qualifier: 0}},
		}, true, cfg)
		maxSeg := 249 - (2 + cfg.AppParams.SizeCOT + cfg.AppParams.SizeCA) - cfg.AppParams.SizeIOA - 4
		if maxSeg < 32 {
			maxSeg = 32
		}
		var sum byte
		for _, b := range data {
			sum += b
		}
		for off := 0; off < len(data); off += maxSeg {
			end := off + maxSeg
			if end > len(data) {
				end = len(data)
			}
			seg := append([]byte(nil), data[off:end]...)
			s.enqueueASDU(iec104.ASDU{
				TypeID: iec104.F_SG_NA_1, COT: iec104.COTFileTransfer, CA: ca,
				Objects: []iec104.InfoObject{{IOA: 0, NOF: entry.NOF, NOS: 1, SegData: seg}},
			}, true, cfg)
		}
		s.enqueueASDU(iec104.ASDU{
			TypeID: iec104.F_LS_NA_1, COT: iec104.COTFileTransfer, CA: ca,
			Objects: []iec104.InfoObject{{IOA: 0, NOF: entry.NOF, NOS: 1, Qualifier: iec104.LSQSectionWithoutDeact, Checksum: sum}},
		}, true, cfg)
		s.enqueueASDU(iec104.ASDU{
			TypeID: iec104.F_LS_NA_1, COT: iec104.COTFileTransfer, CA: ca,
			Objects: []iec104.InfoObject{{IOA: 0, NOF: entry.NOF, NOS: 1, Qualifier: iec104.LSQFileWithoutDeact, Checksum: sum}},
		}, true, cfg)

	case iec104.SCQDeleteFile:
		if !cfg.AllowFileWrite {
			s.enqueueASDU(iec104.ASDU{
				TypeID: iec104.F_AF_NA_1, COT: iec104.COTFileTransfer, Negative: true, CA: ca,
				Objects: []iec104.InfoObject{{IOA: 0, NOF: obj.NOF, NOS: 0, Qualifier: iec104.AFQAckFileNeg}},
			}, true, cfg)
			return
		}
		err := s.fileStore.Delete(obj.NOF)
		afq := iec104.AFQAckFilePos
		neg := false
		if err != nil {
			afq = iec104.AFQAckFileNeg
			neg = true
		}
		s.enqueueASDU(iec104.ASDU{
			TypeID: iec104.F_AF_NA_1, COT: iec104.COTFileTransfer, Negative: neg, CA: ca,
			Objects: []iec104.InfoObject{{IOA: 0, NOF: obj.NOF, NOS: 0, Qualifier: afq}},
		}, true, cfg)
	}
}

func (s *Server) SnapshotMap() map[string]any {
	st, _ := s.gov.Snapshot(false)
	s.mu.RLock()
	c1, c2 := len(s.class1), len(s.class2)
	linkUp := s.linkUp
	lastSync := s.lastSync
	s.mu.RUnlock()
	files, _ := s.fileStore.List()
	if files == nil {
		files = []iec104.FileEntry{}
	}
	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"config":     s.GetConfig(),
		"points":     s.store.Snapshot(),
		"files":      files,
		"stats": map[string]any{
			"startedAt":       st.StartedAt,
			"uptimeSec":       st.UptimeSec,
			"totalRx":         st.TotalRx,
			"totalTx":         st.TotalTx,
			"rxBytes":         st.RxBytes,
			"txBytes":         st.TxBytes,
			"totalErrors":     st.TotalErrors,
			"droppedFrames":   st.DroppedFrames,
			"faultHits":       st.FaultHits,
			"lastSummary":     st.LastSummary,
			"broadcastCount":  s.broadcastCnt.Load(),
			"addrMismatchCnt": s.addrMismatchCnt.Load(),
			"csErrCount":      s.csErrCnt.Load(),
			"spontCount":      s.spontCnt.Load(),
			"class1Queue":     c1,
			"class2Queue":     c2,
			"linkUp":          linkUp,
			"lastClockSync":   lastSync,
		},
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force {
		prev := s.lastEmitAt.Load()
		if now-prev < 200 {
			return
		}
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("iec101:data", s.SnapshotMap())
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      s.cfg.PortName,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}
