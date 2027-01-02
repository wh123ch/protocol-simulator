package nmea

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type Server struct {
	host       core.Host
	gov        *core.ServerGov
	openSerial func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu         sync.RWMutex
	cfg        ServerConfig
	gps        GPSState
	sats       []SatInfo
	vessels    []AISVessel
	running    bool
	ln         net.Listener
	udpConn    *net.UDPConn
	udpPeers   map[string]*net.UDPAddr
	serialPort io.ReadWriteCloser
	conns      map[string]net.Conn
	stopCh     chan struct{}
	wg         sync.WaitGroup
	seqID      int
	tickCount  uint64
	lastTickAt time.Time
	rxReasm    *AISReassembler

	checksumErrCnt atomic.Uint64
	txSentences    atomic.Uint64
	aisSentences   atomic.Uint64
	lastEmitAt     atomic.Int64
	connSeq        atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:       host,
		gov:        core.NewServerGov(cfg.Governance),
		openSerial: core.OpenSerial,
		cfg:        cfg,
		gps:        DefaultGPSState(),
		sats:       DefaultSatellites(),
		vessels:    DefaultAISVessels(),
		udpPeers:   make(map[string]*net.UDPAddr),
		conns:      make(map[string]net.Conn),
		rxReasm:    NewAISReassembler(),
	}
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
	s.gps = fc.GPS
	s.sats = append([]SatInfo(nil), fc.Satellites...)
	s.vessels = cloneVessels(fc.Vessels)
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ExportFileConfig() ServerFileConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	return ServerFileConfig{
		Version:    1,
		Server:     cfg,
		GPS:        s.gps,
		Satellites: append([]SatInfo(nil), s.sats...),
		Vessels:    cloneVessels(s.vessels),
	}
}

func (s *Server) UpdateGPS(g GPSState) {
	g.normalize()
	s.mu.Lock()
	s.gps = g
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) UpsertVessel(v AISVessel) {
	v.normalize()
	s.mu.Lock()
	found := false
	for i := range s.vessels {
		if s.vessels[i].MMSI == v.MMSI {
			s.vessels[i] = v
			found = true
			break
		}
	}
	if !found {
		s.vessels = append(s.vessels, v)
	}
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) DeleteVessel(mmsi uint32) {
	s.mu.Lock()
	out := s.vessels[:0]
	for _, v := range s.vessels {
		if v.MMSI != mmsi {
			out = append(out, v)
		}
	}
	s.vessels = append([]AISVessel(nil), out...)
	s.mu.Unlock()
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

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.checksumErrCnt.Store(0)
	s.txSentences.Store(0)
	s.aisSentences.Store(0)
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
	switch s.cfg.Transport {
	case TransportSerial:
		return fmt.Sprintf("serial://%s (%s)", s.cfg.PortName, core.FormatSerialSummary(s.cfg.SerialConfig))
	case TransportUDP:
		if s.udpConn != nil {
			return "udp://" + s.udpConn.LocalAddr().String()
		}
		return fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.Port)
	default:
		if s.ln != nil {
			return "tcp://" + s.ln.Addr().String()
		}
		return fmt.Sprintf("tcp://%s:%d", s.cfg.Host, s.cfg.Port)
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("NMEA/AIS 服务端已在运行", "NMEA/AIS server is already running"))
	}
	openFn := s.openSerial
	s.mu.Unlock()

	s.gov.SetConfig(cfg.Governance)
	s.rxReasm.Reset()
	stopCh := make(chan struct{})

	switch cfg.Transport {
	case TransportSerial:
		port, err := openFn(cfg.SerialConfig)
		if err != nil {
			s.logSys("ERROR", err.Error(), true)
			return err
		}
		s.mu.Lock()
		s.cfg = cfg
		s.running = true
		s.serialPort = port
		s.stopCh = stopCh
		s.lastTickAt = time.Now()
		s.wg.Add(2)
		go s.serialReadLoop(port, stopCh)
		go s.broadcastLoop(stopCh)
		s.mu.Unlock()

		s.gov.MarkStarted()
		s.logSys("START", fmt.Sprintf(core.Tr("NMEA/AIS 串口发射机已启动: %s (%s)", "NMEA/AIS serial transmitter started: %s (%s)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
		s.emitData(true)
		return nil

	case TransportUDP:
		addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		uaddr, err := net.ResolveUDPAddr("udp", addrStr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("解析 UDP 地址 %s 失败: %v", "Failed to resolve UDP address %s: %v"), addrStr, err)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		uc, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("监听 UDP %s 失败: %v", "Failed to listen UDP on %s: %v"), addrStr, err)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		s.mu.Lock()
		s.cfg = cfg
		s.running = true
		s.udpConn = uc
		s.udpPeers = make(map[string]*net.UDPAddr)
		s.stopCh = stopCh
		s.lastTickAt = time.Now()
		s.wg.Add(2)
		go s.udpReadLoop(uc, stopCh)
		go s.broadcastLoop(stopCh)
		s.mu.Unlock()

		s.gov.MarkStarted()
		s.logSys("START", fmt.Sprintf(core.Tr("NMEA/AIS UDP 发射机已监听: %s", "NMEA/AIS UDP transmitter listening: %s"), uc.LocalAddr().String()), false)
		s.emitData(true)
		return nil

	default:
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("监听 TCP %s 失败: %v", "Failed to listen TCP on %s: %v"), addr, err)
			s.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		s.mu.Lock()
		s.cfg = cfg
		s.running = true
		s.ln = ln
		s.stopCh = stopCh
		s.lastTickAt = time.Now()
		s.wg.Add(2)
		go s.acceptLoop(ln, stopCh)
		go s.broadcastLoop(stopCh)
		s.mu.Unlock()

		s.gov.MarkStarted()
		s.logSys("START", fmt.Sprintf(core.Tr("NMEA/AIS TCP 发射机已监听: %s", "NMEA/AIS TCP transmitter listening: %s"), ln.Addr().String()), false)
		s.emitData(true)
		return nil
	}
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
	uc := s.udpConn
	port := s.serialPort
	s.stopCh = nil
	s.ln = nil
	s.udpConn = nil
	s.serialPort = nil
	conns := make([]net.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = make(map[string]net.Conn)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	if port != nil {
		_ = port.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("NMEA/AIS 服务端已停止", "NMEA/AIS server stopped"), false)
	if s.host != nil {
		s.host.NotifyStopped(core.Tr("NMEA/AIS 服务端已停止", "NMEA/AIS server stopped"))
	}
	s.emitData(true)
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			return
		}
		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			s.logSys("REJECT", reason, true)
			_ = conn.Close()
			continue
		}
		id := fmt.Sprintf("c-%d", s.connSeq.Add(1))
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[id] = conn
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, remote, core.Tr("NMEA/AIS 接收端", "NMEA/AIS Receiver"), func() { _ = conn.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), remote, id), false)
		s.emitData(true)
		go s.handleTCPConn(id, conn, remote, stopCh)
	}
}

func (s *Server) handleTCPConn(id string, conn net.Conn, remote string, stopCh chan struct{}) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, id)
		s.mu.Unlock()
		s.gov.UnregisterConn(id)
		_ = conn.Close()
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), remote, id), false)
		s.emitData(true)
		s.wg.Done()
	}()

	var acc []byte
	tmp := make([]byte, 1024)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			acc = append(acc, tmp[:n]...)
			for len(acc) > 0 {
				sent, drop := ExtractSentence(acc)
				if drop > 0 {
					if drop >= len(acc) {
						acc = nil
					} else {
						acc = append([]byte(nil), acc[drop:]...)
					}
				}
				if len(sent) > 0 {
					s.handleIncomingSentence(remote, id, sent)
					continue
				}
				if drop == 0 {
					break
				}
			}
		}
		if err != nil {
			return
		}
		select {
		case <-stopCh:
			return
		default:
		}
	}
}

func (s *Server) udpReadLoop(uc *net.UDPConn, stopCh chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, raddr, err := uc.ReadFromUDP(buf)
		if n > 0 && raddr != nil {
			peer := raddr.String()
			s.mu.Lock()
			if len(s.udpPeers) < 128 {
				s.udpPeers[peer] = raddr
			}
			s.mu.Unlock()
			acc := append([]byte(nil), buf[:n]...)
			for len(acc) > 0 {
				sent, drop := ExtractSentence(acc)
				if drop > 0 {
					if drop >= len(acc) {
						acc = nil
					} else {
						acc = append([]byte(nil), acc[drop:]...)
					}
				}
				if len(sent) > 0 {
					s.handleIncomingSentence(peer, "", sent)
					continue
				}
				if drop == 0 {
					break
				}
			}
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			return
		}
	}
}

func (s *Server) serialReadLoop(port io.ReadWriteCloser, stopCh chan struct{}) {
	defer s.wg.Done()
	peer := "serial://" + s.GetConfig().PortName
	var acc []byte
	tmp := make([]byte, 512)
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		n, err := port.Read(tmp)
		if n > 0 {
			acc = append(acc, tmp[:n]...)
			for len(acc) > 0 {
				sent, drop := ExtractSentence(acc)
				if drop > 0 {
					if drop >= len(acc) {
						acc = nil
					} else {
						acc = append([]byte(nil), acc[drop:]...)
					}
				}
				if len(sent) > 0 {
					s.handleIncomingSentence(peer, "", sent)
					continue
				}
				if drop == 0 {
					break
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
			return
		}
	}
}

func (s *Server) handleIncomingSentence(peer, connID string, raw []byte) {
	parsed, perr := ParseSentence(raw)
	var aisMsg *AISMessage
	reasmNote := ""
	if parsed != nil && perr == nil && (parsed.Type == "VDM" || parsed.Type == "VDO") {
		msg, _, note, aerr := s.rxReasm.Push(parsed)
		aisMsg = msg
		reasmNote = note
		if aerr != nil {
			perr = aerr
		}
	}
	summary, fc, fields, isErr := DescribeSentenceFields(raw, parsed, aisMsg, reasmNote, perr)
	s.gov.IncRx(len(raw))
	if isErr {
		s.gov.IncError()
		if parsed != nil && parsed.HasChecksum && !parsed.ChecksumOK {
			s.checksumErrCnt.Add(1)
		}
	}
	if connID != "" {
		s.gov.TouchConn(connID, len(raw), 0, isErr)
	} else {
		s.gov.TouchPeer(peer, len(raw), 0, isErr)
	}
	s.gov.SetLastSummary(summary)
	s.logFrame(core.DirRX, peer, fc, summary, raw, fields, isErr)
	s.emitData(false)
}

func (s *Server) broadcastLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		s.mu.RLock()
		intervalMs := s.cfg.IntervalMs
		auto := s.cfg.AutoBroadcast
		s.mu.RUnlock()
		if intervalMs < 200 {
			intervalMs = 1000
		}
		timer := time.NewTimer(time.Duration(intervalMs) * time.Millisecond)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
		if !auto {
			continue
		}
		s.broadcastTick(stopCh)
	}
}

func (s *Server) broadcastTick(stopCh <-chan struct{}) {
	now := time.Now()
	s.mu.Lock()
	dt := now.Sub(s.lastTickAt).Seconds()
	if dt <= 0 || dt > 10 {
		dt = float64(s.cfg.IntervalMs) / 1000.0
	}
	s.lastTickAt = now
	s.tickCount++
	tick := s.tickCount
	staticEvery := uint64(s.cfg.StaticEveryTicks)
	if staticEvery == 0 {
		staticEvery = 3
	}
	emitAIS := s.cfg.EmitAIS
	if s.gps.SimulateMotion {
		s.gps.Lat, s.gps.Lon = advanceLatLon(s.gps.Lat, s.gps.Lon, s.gps.SOG, s.gps.COG, dt)
	}
	gps := s.gps
	sats := append([]SatInfo(nil), s.sats...)
	for i := range s.vessels {
		if s.vessels[i].Enabled && s.vessels[i].SimulateMotion {
			s.vessels[i].Lat, s.vessels[i].Lon = advanceLatLon(s.vessels[i].Lat, s.vessels[i].Lon, s.vessels[i].SOG, s.vessels[i].COG, dt)
		}
	}
	vessels := cloneVessels(s.vessels)
	s.mu.Unlock()

	for _, sent := range BuildGPSBurst(gps, sats, now) {
		if !s.emitSentence(sent, nil, stopCh) {
			return
		}
	}
	if emitAIS {
		includeStatic := tick%staticEvery == 0 || tick == 1
		sec := uint8(now.UTC().Second())
		for _, v := range vessels {
			if !v.Enabled {
				continue
			}
			mode := "pos"
			if includeStatic {
				mode = "both"
			}
			if !s.sendVesselMessages(v, mode, sec, stopCh) {
				return
			}
		}
	}
	s.emitData(false)
}

func (s *Server) sendVesselMessages(v AISVessel, mode string, sec uint8, stopCh <-chan struct{}) bool {
	s.mu.Lock()
	s.seqID = (s.seqID + 1) % 10
	seq := s.seqID
	s.mu.Unlock()

	msgName := "VDM"
	if v.OwnShip {
		msgName = "VDO"
	}
	ch := v.Channel
	if ch == "" {
		ch = "A"
	}
	wantPos := mode == "" || mode == "pos" || mode == "both"
	wantStatic := mode == "static" || mode == "both"

	emitGroup := func(bits []byte, bl int, info AISMessage) bool {
		info.OwnShip = v.OwnShip
		info.Channel = ch
		info.BitLen = bl
		info.Supported = true
		for _, sent := range BuildAISSentences("AI", msgName, ch, seq, bits, bl) {
			if !s.emitSentence(sent, &info, stopCh) {
				return false
			}
		}
		return true
	}

	if v.Class == "B" {
		if wantPos {
			info := AISMessage{
				Type: 18, MMSI: v.MMSI, SOG: v.SOG, HasSOG: true, Accuracy: v.Accuracy,
				Lon: v.Lon, HasLon: true, Lat: v.Lat, HasLat: true, COG: v.COG, HasCOG: true,
				Heading: v.Heading, HasHeading: v.Heading >= 0 && v.Heading <= 359, Second: sec, CSUnit: true,
			}
			bits, bl := EncodeAISPosB(info)
			if !emitGroup(bits, bl, info) {
				return false
			}
		}
		if wantStatic {
			infoA := AISMessage{Type: 24, MMSI: v.MMSI, PartNo: 0, VesselName: v.Name}
			bitsA, blA := EncodeAISStatic24A(infoA)
			if !emitGroup(bitsA, blA, infoA) {
				return false
			}
			infoB := AISMessage{
				Type: 24, MMSI: v.MMSI, PartNo: 1, ShipType: v.ShipType, VendorID: v.VendorID,
				Model: v.Model, Serial: v.Serial, Callsign: v.Callsign,
				ToBow: v.ToBow, ToStern: v.ToStern, ToPort: v.ToPort, ToStarboard: v.ToStarboard,
			}
			if isAuxiliaryCraftMMSI(v.MMSI) {
				infoB.MothershipMMSI = 412000001
			}
			bitsB, blB := EncodeAISStatic24B(infoB)
			if !emitGroup(bitsB, blB, infoB) {
				return false
			}
		}
		return true
	}

	if wantPos {
		info := AISMessage{
			Type: 1, MMSI: v.MMSI, NavStatus: v.NavStatus, ROT: v.ROT, HasROT: true,
			SOG: v.SOG, HasSOG: true, Accuracy: v.Accuracy, Lon: v.Lon, HasLon: true, Lat: v.Lat, HasLat: true,
			COG: v.COG, HasCOG: true, Heading: v.Heading, HasHeading: v.Heading >= 0 && v.Heading <= 359, Second: sec,
		}
		bits, bl := EncodeAISPosA(info)
		if !emitGroup(bits, bl, info) {
			return false
		}
	}
	if wantStatic {
		info := AISMessage{
			Type: 5, MMSI: v.MMSI, IMO: v.IMO, Callsign: v.Callsign, VesselName: v.Name,
			ShipType: v.ShipType, ToBow: v.ToBow, ToStern: v.ToStern, ToPort: v.ToPort, ToStarboard: v.ToStarboard,
			EPFD: 1, Draught: v.Draught, Destination: v.Dest,
		}
		bits, bl := EncodeAISStatic5(info)
		if !emitGroup(bits, bl, info) {
			return false
		}
	}
	return true
}

// SendGPSBurst manually transmits one full set of enabled NMEA 0183 sentences.
func (s *Server) SendGPSBurst() error {
	if !s.IsRunning() {
		return errors.New(core.Tr("服务端未启动", "Server is not running"))
	}
	s.mu.RLock()
	gps := s.gps
	sats := append([]SatInfo(nil), s.sats...)
	stopCh := s.stopCh
	s.mu.RUnlock()

	now := time.Now()
	for _, sent := range BuildGPSBurst(gps, sats, now) {
		if !s.emitSentence(sent, nil, stopCh) {
			break
		}
	}
	s.emitData(true)
	return nil
}

// SendSingleSentence transmits a single NMEA sentence type (GGA/RMC/GSA/GSV/VTG/GLL/ZDA/HDT).
func (s *Server) SendSingleSentence(kind string) error {
	if !s.IsRunning() {
		return errors.New(core.Tr("服务端未启动", "Server is not running"))
	}
	k := strings.ToUpper(strings.TrimSpace(kind))
	s.mu.RLock()
	gps := s.gps
	sats := append([]SatInfo(nil), s.sats...)
	stopCh := s.stopCh
	s.mu.RUnlock()

	// Force-enable only requested kind
	g := gps
	g.EmitGGA, g.EmitRMC, g.EmitGSA, g.EmitGSV = false, false, false, false
	g.EmitVTG, g.EmitGLL, g.EmitZDA, g.EmitHDT = false, false, false, false
	switch k {
	case "GGA":
		g.EmitGGA = true
	case "RMC":
		g.EmitRMC = true
	case "GSA":
		g.EmitGSA = true
	case "GSV":
		g.EmitGSV = true
	case "VTG":
		g.EmitVTG = true
	case "GLL":
		g.EmitGLL = true
	case "ZDA":
		g.EmitZDA = true
	case "HDT":
		g.EmitHDT = true
	default:
		return fmt.Errorf(core.Tr("不支持的 NMEA 语句类型: %s", "Unsupported NMEA sentence type: %s"), kind)
	}
	for _, sent := range BuildGPSBurst(g, sats, time.Now()) {
		s.emitSentence(sent, nil, stopCh)
	}
	s.emitData(true)
	return nil
}

// SendAISVessel manually transmits AIS messages for a specific MMSI (or all enabled if mmsi==0).
func (s *Server) SendAISVessel(mmsi uint32, mode string) error {
	if !s.IsRunning() {
		return errors.New(core.Tr("服务端未启动", "Server is not running"))
	}
	s.mu.RLock()
	vessels := cloneVessels(s.vessels)
	stopCh := s.stopCh
	s.mu.RUnlock()
	sec := uint8(time.Now().UTC().Second())
	sentAny := false
	for _, v := range vessels {
		if mmsi != 0 && v.MMSI != mmsi {
			continue
		}
		if mmsi == 0 && !v.Enabled {
			continue
		}
		s.sendVesselMessages(v, mode, sec, stopCh)
		sentAny = true
	}
	if !sentAny {
		return fmt.Errorf(core.Tr("未找到 MMSI=%09d 的虚拟船舶", "Vessel MMSI=%09d not found"), mmsi)
	}
	s.emitData(true)
	return nil
}

// SendRawSentence injects a custom sentence (optionally computing XOR checksum).
func (s *Server) SendRawSentence(raw string, autoChecksum bool) error {
	if !s.IsRunning() {
		return errors.New(core.Tr("服务端未启动", "Server is not running"))
	}
	line := EnsureChecksum(raw, autoChecksum)
	if line == "" {
		return errors.New(core.Tr("语句不能为空", "Sentence cannot be empty"))
	}
	s.mu.RLock()
	stopCh := s.stopCh
	s.mu.RUnlock()
	s.emitSentence(line, nil, stopCh)
	s.emitData(true)
	return nil
}

func (s *Server) emitSentence(sentence string, aisMsg *AISMessage, stopCh <-chan struct{}) bool {
	if stopCh != nil {
		select {
		case <-stopCh:
			return false
		default:
		}
	}
	wire := []byte(sentence)
	parsed, perr := ParseSentence(wire)
	op := "RAW"
	target := ""
	if parsed != nil && parsed.Type != "" {
		op = parsed.Type
	}
	if aisMsg != nil {
		target = fmt.Sprintf("%09d", aisMsg.MMSI)
	}

	if s.gov.IsOpDisabled(op) || (aisMsg != nil && s.gov.IsOpDisabled(fmt.Sprintf("AIS%d", aisMsg.Type))) {
		s.gov.IncDropped()
		return true
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		if !sleepStoppable(d, stopCh) {
			return false
		}
	}

	// Evaluate fault rules against op (e.g. GGA/RMC/VDM) or specific AIS type (AIS1/AIS5/AIS18/AIS24)
	outcome, matched := s.gov.MatchFault(op, target)
	if !matched && aisMsg != nil {
		outcome, matched = s.gov.MatchFault(fmt.Sprintf("AIS%d", aisMsg.Type), target)
	}
	if matched {
		switch outcome.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入丢弃 %s (%s)", "Fault injected drop %s (%s)"), op, outcome.Note), true)
			return true
		case core.FaultDelay:
			if !sleepStoppable(outcome.Delay, stopCh) {
				return false
			}
		case core.FaultCorruptChecksum:
			wire = corruptNMEAChecksum(wire)
			parsed, perr = ParseSentence(wire)
		case core.FaultTruncate:
			wire = core.ApplyFrameFault(core.FaultTruncate, wire)
			parsed, perr = ParseSentence(wire)
		case core.FaultDisconnect:
			s.mu.RLock()
			conns := make([]net.Conn, 0, len(s.conns))
			for _, c := range s.conns {
				conns = append(conns, c)
			}
			s.mu.RUnlock()
			for _, c := range conns {
				_ = c.Close()
			}
			s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入断开连接 %s", "Fault injected disconnect %s"), op), true)
			return true
		}
	}

	peer := s.writeToTargets(wire)
	summary, fc, fields, isErr := DescribeSentenceFields(wire, parsed, aisMsg, "", perr)
	s.gov.IncTx(len(wire))
	s.txSentences.Add(1)
	if parsed != nil && (parsed.Type == "VDM" || parsed.Type == "VDO") {
		s.aisSentences.Add(1)
	}
	if isErr {
		s.gov.IncError()
	}
	s.gov.SetLastSummary(summary)
	s.logFrame(core.DirTX, peer, fc, summary, wire, fields, isErr)
	return true
}

func (s *Server) writeToTargets(wire []byte) string {
	s.mu.RLock()
	tr := s.cfg.Transport
	port := s.serialPort
	portName := s.cfg.PortName
	uc := s.udpConn
	targetAddrStr := s.cfg.UDPTargetAddr
	udpPeers := make([]*net.UDPAddr, 0, len(s.udpPeers))
	for _, a := range s.udpPeers {
		udpPeers = append(udpPeers, a)
	}
	type connEntry struct {
		id   string
		conn net.Conn
	}
	conns := make([]connEntry, 0, len(s.conns))
	for id, c := range s.conns {
		conns = append(conns, connEntry{id: id, conn: c})
	}
	s.mu.RUnlock()

	switch tr {
	case TransportSerial:
		if port != nil {
			_, _ = port.Write(wire)
		}
		return "serial://" + portName

	case TransportUDP:
		if uc != nil {
			sent := 0
			last := ""
			if targetAddrStr != "" {
				if ua, err := net.ResolveUDPAddr("udp", targetAddrStr); err == nil {
					_, _ = uc.WriteToUDP(wire, ua)
					s.gov.TouchPeer(ua.String(), 0, len(wire), false)
					last = ua.String()
					sent++
				}
			}
			for _, ua := range udpPeers {
				if ua.String() == targetAddrStr {
					continue
				}
				_, _ = uc.WriteToUDP(wire, ua)
				s.gov.TouchPeer(ua.String(), 0, len(wire), false)
				last = ua.String()
				sent++
			}
			if sent == 1 {
				return last
			}
			return fmt.Sprintf("udp://%d-peers", sent)
		}
		return "udp://"

	default:
		for _, ce := range conns {
			_ = ce.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, err := ce.conn.Write(wire)
			_ = ce.conn.SetWriteDeadline(time.Time{})
			s.gov.TouchConn(ce.id, 0, len(wire), err != nil)
		}
		if len(conns) == 1 {
			return conns[0].conn.RemoteAddr().String()
		}
		return fmt.Sprintf("tcp://%d-clients", len(conns))
	}
}

func corruptNMEAChecksum(raw []byte) []byte {
	out := append([]byte(nil), raw...)
	if idx := strings.LastIndexByte(string(out), '*'); idx >= 0 && idx+2 < len(out) {
		if out[idx+2] == '0' {
			out[idx+2] = 'F'
		} else {
			out[idx+2] = '0'
		}
		return out
	}
	return core.ApplyFrameFault(core.FaultCorruptChecksum, out)
}

func advanceLatLon(lat, lon, sogKt, cogDeg, dtSec float64) (float64, float64) {
	if sogKt <= 0 || dtSec <= 0 {
		return lat, lon
	}
	distNm := sogKt * (dtSec / 3600.0)
	rad := cogDeg * math.Pi / 180.0
	dLat := (distNm * math.Cos(rad)) / 60.0
	cosLat := math.Cos(lat * math.Pi / 180.0)
	if math.Abs(cosLat) < 0.05 {
		cosLat = 0.05
	}
	dLon := (distNm * math.Sin(rad)) / (60.0 * cosLat)
	newLat := lat + dLat
	newLon := lon + dLon
	if newLat > 89.9 {
		newLat = 89.9
	} else if newLat < -89.9 {
		newLat = -89.9
	}
	for newLon > 180 {
		newLon -= 360
	}
	for newLon < -180 {
		newLon += 360
	}
	return newLat, newLon
}

func sleepStoppable(d time.Duration, stopCh <-chan struct{}) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	if stopCh == nil {
		<-t.C
		return true
	}
	select {
	case <-stopCh:
		return false
	case <-t.C:
		return true
	}
}

func (s *Server) logSys(fc, msg string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      "server",
		FC:        fc,
		Summary:   msg,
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

func (s *Server) SnapshotMap() map[string]any {
	s.mu.RLock()
	cfg := s.cfg
	cfg.Governance = s.gov.GetConfig()
	gps := s.gps
	sats := append([]SatInfo(nil), s.sats...)
	vessels := cloneVessels(s.vessels)
	running := s.running
	tr := cfg.Transport
	s.mu.RUnlock()

	st, conns := s.gov.Snapshot(tr == TransportUDP)
	return map[string]any{
		"running":    running,
		"listenAddr": s.ListenAddr(),
		"config":     cfg,
		"gps":        gps,
		"satellites": sats,
		"vessels":    vessels,
		"stats": map[string]any{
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
			"checksumErr":   s.checksumErrCnt.Load(),
			"txSentences":   s.txSentences.Load(),
			"aisSentences":  s.aisSentences.Load(),
		},
		"conns": conns,
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force {
		last := s.lastEmitAt.Load()
		if now-last < 150 {
			return
		}
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("nmea:data", s.SnapshotMap())
}
