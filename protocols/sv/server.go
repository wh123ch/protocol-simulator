package sv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ServerStateView summarizes live MU publishing metrics for the GUI (zero raw []byte).
type ServerStateView struct {
	Running        bool             `json:"running"`
	Transport      string           `json:"transport"`
	ListenAddr     string           `json:"listenAddr"`
	SmpCnt         uint16           `json:"smpCnt"`
	SampleRateHz   int              `json:"sampleRateHz"`
	FrameRateHz    int              `json:"frameRateHz"`
	ActualFPS      float64          `json:"actualFps"`
	QualityHex     string           `json:"qualityHex"`
	QualityText    string           `json:"qualityText"`
	SmpSynch       uint8            `json:"smpSynch"`
	Simulated      bool             `json:"simulated"`
	PublishedASDUs uint64           `json:"publishedAsdus"`
	SubscriberCnt  int              `json:"subscriberCount"`
	Channels       []ChannelMetrics `json:"channels"`
}

// Server implements an IEC 61850-9-2LE SV Publisher (Merging Unit).
type Server struct {
	host   core.Host
	gov    *core.ServerGov
	openL2 func(adapter string) (core.L2Handle, error)

	mu            sync.RWMutex
	cfg           ServerConfig
	running       bool
	l2            core.L2Handle
	l2SrcMAC      [6]byte
	l2DstMAC      [6]byte
	udpConn       *net.UDPConn
	udpFixedPeer  *net.UDPAddr
	udpPeers      map[string]*net.UDPAddr
	listenAddr    string
	stopCh        chan struct{}
	smpCnt        uint16
	pendingJump   int
	lastSamples   [ChannelCount]ChannelSample
	publishedASDU atomic.Uint64
	frameSeq      atomic.Uint64
	fpsWindowStart time.Time
	fpsWindowCnt   uint64
	actualFPS      float64
	wg            sync.WaitGroup
}

func defaultOpenL2(adapter string) (core.L2Handle, error) {
	// Include VLAN-tagged 0x88BA frames in BPF filter.
	return core.OpenL2(adapter, 1600, true, 50, "ether proto 0x88ba or (vlan and ether proto 0x88ba)")
}

// NewServer creates a stopped SV Publisher instance.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		openL2:   defaultOpenL2,
		cfg:      cfg,
		udpPeers: make(map[string]*net.UDPAddr),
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
	if dst, err := core.ParseMAC(cfg.DstMAC); err == nil {
		s.l2DstMAC = dst
	}
	if s.cfg.Transport == TransportUDPSim && strings.TrimSpace(cfg.UDPTarget) != "" {
		if ua, err := net.ResolveUDPAddr("udp4", strings.TrimSpace(cfg.UDPTarget)); err == nil {
			s.udpFixedPeer = ua
		} else {
			s.udpFixedPeer = nil
		}
	} else {
		s.udpFixedPeer = nil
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

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.publishedASDU.Store(0)
	s.frameSeq.Store(0)
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

// InjectSmpCntJump schedules a one-shot smpCnt discontinuity jump on the next frame.
func (s *Server) InjectSmpCntJump(delta int) {
	if delta == 0 {
		delta = 5
	}
	s.mu.Lock()
	s.pendingJump += delta
	s.mu.Unlock()
	s.logSys("FAULT", fmt.Sprintf(core.Tr("已注入一次 smpCnt 跳变 (+%d)", "Scheduled one-shot smpCnt jump (+%d)"), delta), false)
}

// SetQualityAndWaveform updates live MU waveform & quality flags without restarting the stream.
func (s *Server) SetQualityAndWaveform(q QualityConfig, w WaveformConfig, smpSynch int, simBit bool, forceSynch0 bool) {
	s.mu.Lock()
	s.cfg.Quality = q
	if strings.TrimSpace(s.cfg.Quality.Validity) == "" {
		s.cfg.Quality.Validity = "good"
	}
	s.cfg.Waveform = w
	if smpSynch >= 0 && smpSynch <= 255 {
		s.cfg.SmpSynch = smpSynch
	}
	s.cfg.SimulatedBit = simBit
	s.cfg.ForceSmpSynch0 = forceSynch0
	s.mu.Unlock()
}

func (s *Server) StateView() ServerStateView {
	s.mu.RLock()
	cfg := s.cfg
	running := s.running
	addr := s.listenAddr
	sc := s.smpCnt
	last := s.lastSamples
	fps := s.actualFPS
	subCnt := len(s.udpPeers)
	if s.udpFixedPeer != nil {
		subCnt++
	}
	s.mu.RUnlock()

	q := cfg.Quality.Bitfield()
	synch := uint8(cfg.SmpSynch)
	if cfg.ForceSmpSynch0 {
		synch = SmpSynchNone
	}
	chs := make([]ChannelMetrics, ChannelCount)
	for i := 0; i < ChannelCount; i++ {
		unit := "V"
		if IsCurrentChannel(i) {
			unit = "A"
		}
		chs[i] = ChannelMetrics{
			Index:    i,
			Name:     ChannelNames[i],
			Unit:     unit,
			Latest:   round3(RawToEng(i, last[i].Raw)),
			Raw:      last[i].Raw,
			Quality:  last[i].Quality,
			QualText: QualityFlagsText(last[i].Quality),
			Abnormal: last[i].Quality != 0,
		}
	}
	return ServerStateView{
		Running:        running,
		Transport:      cfg.Transport,
		ListenAddr:     addr,
		SmpCnt:         sc,
		SampleRateHz:   cfg.sampleRateHz(),
		FrameRateHz:    cfg.FrameRateHz,
		ActualFPS:      round2(fps),
		QualityHex:     fmt.Sprintf("0x%08X", q),
		QualityText:    QualityFlagsText(q),
		SmpSynch:       synch,
		Simulated:      cfg.SimulatedBit,
		PublishedASDUs: s.publishedASDU.Load(),
		SubscriberCnt:  subCnt,
		Channels:       chs,
	}
}

func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(true)
	return map[string]any{
		"config":     s.GetConfig(),
		"listenAddr": s.ListenAddr(),
		"state":      s.StateView(),
		"stats":      gst,
		"conns":      conns,
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("SV 发布端已在运行", "SV publisher is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.smpCnt = 0
	s.pendingJump = 0
	s.udpPeers = make(map[string]*net.UDPAddr)
	s.fpsWindowStart = time.Now()
	s.fpsWindowCnt = 0
	s.actualFPS = 0
	s.publishedASDU.Store(0)
	s.frameSeq.Store(0)
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh

	dstMAC, err := core.ParseMAC(cfg.DstMAC)
	if err != nil {
		dstMAC = DefaultDstMAC
	}
	s.l2DstMAC = dstMAC

	var l2Handle core.L2Handle
	var udpConn *net.UDPConn
	var listenAddr string

	if cfg.Transport == TransportL2 {
		opener := s.openL2
		if opener == nil {
			opener = defaultOpenL2
		}
		lh, lerr := opener(cfg.L2Adapter)
		if lerr != nil {
			s.mu.Unlock()
			return lerr
		}
		l2Handle = lh
		srcMAC := DefaultSrcMAC
		if m, merr := core.ParseMAC(cfg.L2MAC); merr == nil {
			srcMAC = m
		}
		s.l2SrcMAC = srcMAC
		vlanInfo := ""
		if cfg.UseVLAN {
			vlanInfo = fmt.Sprintf(", VLAN=%d/P%d", cfg.VLANID, cfg.VLANPrio)
		}
		listenAddr = fmt.Sprintf("l2://%s -> %s (0x88BA, APPID=%s%s)", core.FormatMAC(srcMAC), core.FormatMAC(dstMAC), appIDHex(cfg.APPID), vlanInfo)
	} else {
		addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.UDPPort))
		ua, uerr := net.ResolveUDPAddr("udp4", addrStr)
		if uerr != nil {
			s.mu.Unlock()
			return uerr
		}
		uc, lerr := net.ListenUDP("udp4", ua)
		if lerr != nil {
			s.mu.Unlock()
			return lerr
		}
		udpConn = uc
		if strings.TrimSpace(cfg.UDPTarget) != "" {
			if tp, terr := net.ResolveUDPAddr("udp4", strings.TrimSpace(cfg.UDPTarget)); terr == nil {
				s.udpFixedPeer = tp
			}
		} else {
			s.udpFixedPeer = nil
		}
		listenAddr = fmt.Sprintf("udp-sim://%s (APPID=%s)", uc.LocalAddr().String(), appIDHex(cfg.APPID))
	}

	s.l2 = l2Handle
	s.udpConn = udpConn
	s.listenAddr = listenAddr
	s.running = true
	s.gov.MarkStarted()

	s.wg.Add(1)
	if udpConn != nil {
		s.wg.Add(1)
	}
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("SV 发布端已启动 (%s, %dHz/%d点, %dfps, noASDU=%d)", "SV publisher started (%s, %dHz/%dspc, %dfps, noASDU=%d)"),
		listenAddr, cfg.FrequencyHz, cfg.SamplesPerCycle, cfg.FrameRateHz, cfg.NoASDU), false)
	s.emitState()

	if udpConn != nil {
		go s.udpReadLoop(udpConn, stopCh)
	}
	go s.publishLoop(stopCh)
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
	lh := s.l2
	uc := s.udpConn
	s.l2 = nil
	s.udpConn = nil
	s.stopCh = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if lh != nil {
		_ = lh.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("SV 发布端已停止", "SV publisher stopped"), false)
	s.emitState()
	return nil
}

func (s *Server) udpReadLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 512)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		if n <= 0 {
			continue
		}
		raw := append([]byte(nil), buf[:n]...)
		peer := remote.String()
		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)

		if string(raw) == udpSimSubMagic {
			s.mu.Lock()
			s.udpPeers[peer] = remote
			s.mu.Unlock()
			s.gov.SetPeerIdentity(peer, "SV Subscriber (UDP-Sim)")
			s.logFrame(core.DirRX, peer, "SUB", core.Tr("UDP-Sim 订阅注册", "UDP-Sim subscriber registered"), raw, DescribeSVFrameFields(raw, false), false)
		} else if string(raw) == udpSimUnsubMagic {
			s.mu.Lock()
			delete(s.udpPeers, peer)
			s.mu.Unlock()
			s.logFrame(core.DirRX, peer, "UNSUB", core.Tr("UDP-Sim 取消订阅", "UDP-Sim subscriber unregistered"), raw, DescribeSVFrameFields(raw, false), false)
		} else {
			s.gov.IncError()
			s.logFrame(core.DirRX, peer, "RX", core.Tr("收到非预期 UDP-Sim 报文", "Unexpected UDP-Sim packet"), raw, DescribeSVFrameFields(raw, false), true)
		}
	}
}

func (s *Server) publishLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	s.mu.RLock()
	fps := s.cfg.FrameRateHz
	s.mu.RUnlock()
	if fps <= 0 {
		fps = 50
	}
	interval := time.Second / time.Duration(fps)
	if interval < 250*time.Microsecond {
		interval = 250 * time.Microsecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	emitTicker := time.NewTicker(200 * time.Millisecond)
	defer emitTicker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-emitTicker.C:
			s.emitState()
		case <-ticker.C:
			s.mu.RLock()
			wantFPS := s.cfg.FrameRateHz
			s.mu.RUnlock()
			if wantFPS > 0 && wantFPS != fps {
				fps = wantFPS
				iv := time.Second / time.Duration(fps)
				if iv < 250*time.Microsecond {
					iv = 250 * time.Microsecond
				}
				ticker.Reset(iv)
			}
			s.publishOneFrame(stopCh)
		}
	}
}

func (s *Server) publishOneFrame(stopCh <-chan struct{}) {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	cfg := s.cfg
	lh := s.l2
	uc := s.udpConn
	srcMAC := s.l2SrcMAC
	dstMAC := s.l2DstMAC
	fixedPeer := s.udpFixedPeer
	var targets []*net.UDPAddr
	if uc != nil {
		if fixedPeer != nil {
			targets = append(targets, fixedPeer)
		}
		for _, ua := range s.udpPeers {
			targets = append(targets, ua)
		}
	}
	if s.pendingJump != 0 {
		limit := cfg.smpCntLimit()
		s.smpCnt = uint16((int(s.smpCnt) + s.pendingJump) % int(limit))
		s.pendingJump = 0
	}
	startSmpCnt := s.smpCnt
	limit := cfg.smpCntLimit()
	q := cfg.Quality.Bitfield()
	synch := uint8(cfg.SmpSynch)
	if cfg.ForceSmpSynch0 {
		synch = SmpSynchNone
	}

	asdus := make([]ASDU, cfg.NoASDU)
	now := time.Now().UTC()
	var lastChs [ChannelCount]ChannelSample
	for i := 0; i < cfg.NoASDU; i++ {
		sc := uint16((int(startSmpCnt) + i) % int(limit))
		chs := ComputePhsMeas1Sample(cfg.Waveform, cfg.FrequencyHz, cfg.SamplesPerCycle, sc, q)
		lastChs = chs
		asdus[i] = ASDU{
			SvID:        cfg.SvID,
			HasDatSet:   cfg.IncludeDatSet && cfg.DatSet != "",
			DatSet:      cfg.DatSet,
			SmpCnt:      sc,
			ConfRev:     cfg.ConfRev,
			HasRefrTm:   cfg.IncludeRefrTm,
			RefrTm:      now,
			HasSmpSynch: true,
			SmpSynch:    synch,
			HasSmpRate:  cfg.IncludeSmpRate,
			SmpRate:     uint16(cfg.SamplesPerCycle),
			SeqData:     EncodePhsMeas1(chs),
			HasSmpMod:   cfg.IncludeSmpMod,
			SmpMod:      uint16(cfg.SmpMod),
		}
	}
	s.smpCnt = uint16((int(startSmpCnt) + cfg.NoASDU) % int(limit))
	s.lastSamples = lastChs
	s.fpsWindowCnt++
	elapsed := time.Since(s.fpsWindowStart).Seconds()
	if elapsed >= 0.5 {
		s.actualFPS = float64(s.fpsWindowCnt) / elapsed
		s.fpsWindowCnt = 0
		s.fpsWindowStart = time.Now()
	}
	s.mu.Unlock()

	if s.gov.IsOpDisabled("SV_PUBLISH") {
		s.gov.IncDropped()
		return
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		timer := time.NewTimer(d)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	var fo core.FaultOutcome
	faultHit := false
	if matched, hit := s.gov.MatchFault("SV_PUBLISH", cfg.SvID); hit {
		fo = matched
		faultHit = true
		switch fo.Action {
		case core.FaultDelay:
			timer := time.NewTimer(fo.Delay)
			select {
			case <-stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf(core.Tr("命中故障规则 %s: drop (smpCnt=%d)", "Fault rule hit %s: drop (smpCnt=%d)"), fo.RuleID, startSmpCnt), true)
			return
		case core.FaultErrorCode:
			code := strings.ToLower(strings.TrimSpace(fo.ErrorCode))
			switch code {
			case "smpcnt_jump", "jump":
				for i := range asdus {
					asdus[i].SmpCnt = uint16((int(asdus[i].SmpCnt) + 5) % int(limit))
				}
				s.mu.Lock()
				s.smpCnt = uint16((int(s.smpCnt) + 5) % int(limit))
				s.mu.Unlock()
			case "smpsynch0", "synch":
				for i := range asdus {
					asdus[i].SmpSynch = SmpSynchNone
				}
			default:
				// Treat error_code as forced smpSynch=0 + Quality Invalid injection.
				for i := range asdus {
					asdus[i].SmpSynch = SmpSynchNone
					if len(asdus[i].SeqData) == PhsMeas1Size {
						for c := 0; c < ChannelCount; c++ {
							off := c*8 + 4
							binary.BigEndian.PutUint32(asdus[i].SeqData[off:off+4], QualValidityInvalid)
						}
					}
				}
			}
		}
	}

	var res1 uint16
	if cfg.SimulatedBit {
		res1 |= Reserve1SimulatedBit
	}
	sav := SavPdu{NoASDU: uint16(len(asdus)), ASDUs: asdus}
	ethFrame, pdu, err := EncodeEthSVFrame(dstMAC, srcMAC, cfg.UseVLAN, uint8(cfg.VLANPrio), uint16(cfg.VLANID), uint16(cfg.APPID), res1, 0, sav)
	if err != nil {
		s.gov.IncError()
		s.logSys("ERROR", err.Error(), true)
		return
	}

	if faultHit && fo.Action == core.FaultCorruptChecksum {
		ethHdrLen := 14
		if cfg.UseVLAN {
			ethHdrLen = 18
		}
		// Flip the savPdu ASN.1 BER tag (0x60 -> 0x9F) so subscribers deterministically detect corruption.
		ethFrame = core.ApplyFrameFault(fo.Action, ethFrame, ethHdrLen+SVHeaderLen)
		pdu = core.ApplyFrameFault(fo.Action, pdu, SVHeaderLen)
	} else if faultHit && fo.Action == core.FaultTruncate {
		ethFrame = core.ApplyFrameFault(fo.Action, ethFrame)
		pdu = core.ApplyFrameFault(fo.Action, pdu)
	}

	seq := s.frameSeq.Add(1)
	shouldLog := faultHit || cfg.LogSampleEveryN <= 1 || seq == 1 || seq%uint64(cfg.LogSampleEveryN) == 0
	isErr := faultHit || q != 0 || synch == SmpSynchNone

	if lh != nil {
		if err := lh.SendPacket(ethFrame); err != nil {
			s.gov.IncError()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("L2 发送失败: %v", "L2 send failed: %v"), err), true)
			return
		}
		peer := core.FormatMAC(dstMAC)
		s.gov.IncTx(len(ethFrame))
		s.gov.TouchPeer(peer, 0, len(ethFrame), isErr)
		s.publishedASDU.Add(uint64(len(asdus)))
		summary := fmt.Sprintf("SV %s smpCnt=%d noASDU=%d synch=%d", cfg.SvID, startSmpCnt, len(asdus), asdus[0].SmpSynch)
		s.gov.SetLastSummary(summary)
		if shouldLog {
			s.logFrame(core.DirTX, peer, "SV", summary, ethFrame, DescribeSVFrameFields(ethFrame, true), isErr)
		}
		return
	}

	if uc != nil {
		if len(targets) == 0 {
			return
		}
		for _, taddr := range targets {
			if _, err := uc.WriteToUDP(pdu, taddr); err != nil {
				s.gov.IncError()
				continue
			}
			peer := taddr.String()
			s.gov.IncTx(len(pdu))
			s.gov.TouchPeer(peer, 0, len(pdu), isErr)
		}
		s.publishedASDU.Add(uint64(len(asdus)))
		summary := fmt.Sprintf("SV(UDP-Sim) %s smpCnt=%d noASDU=%d synch=%d", cfg.SvID, startSmpCnt, len(asdus), asdus[0].SmpSynch)
		s.gov.SetLastSummary(summary)
		if shouldLog {
			s.logFrame(core.DirTX, targets[0].String(), "SV", summary, pdu, DescribeSVFrameFields(pdu, false), isErr)
		}
	}
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    core.FormatHexBytes(raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) emitState() {
	if s.host == nil {
		return
	}
	s.host.Emit("sv:server_state", s.StateView())
}
