package ethercat

import (
	"encoding/binary"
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

type SlaveView struct {
	Position     int    `json:"position"`
	Name         string `json:"name"`
	StationAddr  uint16 `json:"stationAddr"`
	State        string `json:"state"`
	ALStatusCode string `json:"alStatusCode"`
	HasDC        bool   `json:"hasDC"`
	InputHex     string `json:"inputHex"`
	OutputHex    string `json:"outputHex"`
	EoEIP        string `json:"eoeIp"`
	MbxPending   int    `json:"mbxPending"`
}

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	udpConn    *net.UDPConn
	tcpLn      net.Listener
	l2         core.L2Handle
	l2SrcMAC   [6]byte
	rawConns   map[string]net.Conn
	stopCh     chan struct{}
	listenAddr string
	slaves     []*escSlave
	fileDir    string
	connSeq    atomic.Uint64
	simTick    uint64
	simCur     map[string]float64
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	fileDir := ""
	if host != nil && host.ConfigDir() != "" {
		fileDir = filepath.Join(host.ConfigDir(), DefaultFilesDirName)
	}
	s := &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		cfg:      cfg,
		rawConns: make(map[string]net.Conn),
		fileDir:  fileDir,
		simCur:   make(map[string]float64),
	}
	s.seedFiles()
	s.rebuildSlavesLocked()
	return s
}

func (s *Server) seedFiles() {
	if s.fileDir == "" {
		return
	}
	_ = os.MkdirAll(s.fileDir, 0o755)
	sample := filepath.Join(s.fileDir, "README.txt")
	if _, err := os.Stat(sample); errors.Is(err, os.ErrNotExist) {
		_ = os.WriteFile(sample, []byte("ProtoSim EtherCAT FoE sample file.\n"), 0o644)
	}
	fw := filepath.Join(s.fileDir, "firmware.bin")
	if _, err := os.Stat(fw); errors.Is(err, os.ErrNotExist) {
		_ = os.WriteFile(fw, []byte("ECAT-FW-v1.4.0-DEMO-PAYLOAD-0123456789ABCDEF"), 0o644)
	}
}

func (s *Server) rebuildSlavesLocked() {
	s.slaves = make([]*escSlave, 0, len(s.cfg.Slaves))
	for i, sc := range s.cfg.Slaves {
		sc.Position = i
		s.slaves = append(s.slaves, newESCSlave(sc, s.fileDir))
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	cp.Slaves = append([]SlaveConfig(nil), s.cfg.Slaves...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	s.cfg = cfg
	if cfg.FileDir != "" {
		s.fileDir = cfg.FileDir
		s.seedFiles()
	}
	if !s.running {
		s.rebuildSlavesLocked()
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

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) ListSlaves() []SlaveView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SlaveView, len(s.slaves))
	for i, sl := range s.slaves {
		out[i] = SlaveView{
			Position:     i,
			Name:         sl.cfg.Name,
			StationAddr:  sl.stationAddr(),
			State:        stateName(sl.alStatus()),
			ALStatusCode: alStatusCodeText(sl.alStatusCode()),
			HasDC:        sl.cfg.HasDC,
			InputHex:     sl.cfg.InputHex,
			OutputHex:    sl.cfg.OutputHex,
			EoEIP:        fmt.Sprintf("%d.%d.%d.%d", sl.eoe.IP[0], sl.eoe.IP[1], sl.eoe.IP[2], sl.eoe.IP[3]),
			MbxPending:   len(sl.mbxOut),
		}
	}
	return out
}

func (s *Server) UpdateSlaveInput(pos int, inputHex string) error {
	b, err := parseHexBytes(inputHex)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if pos < 0 || pos >= len(s.slaves) {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("从站索引 %d 越界", "Slave index %d out of range"), pos)
	}
	sl := s.slaves[pos]
	sl.cfg.InputHex = formatHex(b)
	copy(sl.mem[PDOSM3Addr:], b)
	sl.putODBytes(0x6000, 1, "AI/DI Input Value", 0x0006, false, pad2(b))
	s.mu.Unlock()
	s.host.Emit("ecat:slaves", s.ListSlaves())
	return nil
}

func (s *Server) SnapshotMap() map[string]any {
	gst, conns := s.gov.Snapshot(true)
	return map[string]any{
		"config":     s.GetConfig(),
		"listenAddr": s.ListenAddr(),
		"slaves":     s.ListSlaves(),
		"stats":      gst,
		"conns":      conns,
	}
}

func (s *Server) DisconnectConn(id string) error { return s.gov.DisconnectConn(id) }

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("EtherCAT 服务端已在运行", "EtherCAT server is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	if cfg.FileDir != "" {
		s.fileDir = cfg.FileDir
		s.seedFiles()
	}
	s.rebuildSlavesLocked()
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh

	addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	var addrs []string
	var udpConn *net.UDPConn
	var tcpLn net.Listener
	var l2Handle core.L2Handle

	if cfg.Transport == "l2" {
		lh, err := core.OpenL2(cfg.L2Adapter, 1600, true, 50, "ether proto 0x88a4")
		if err != nil {
			s.mu.Unlock()
			return err
		}
		l2Handle = lh
		if m, merr := core.ParseMAC(cfg.L2MAC); merr == nil {
			s.l2SrcMAC = m
		} else {
			s.l2SrcMAC = [6]byte{0x02, 0xEC, 0xA7, 0x00, 0x00, 0x01}
		}
		addrs = append(addrs, fmt.Sprintf("l2://%s (0x88A4)", core.FormatMAC(s.l2SrcMAC)))
	}
	if cfg.Transport == "udp" || cfg.Transport == "both" {
		ua, err := net.ResolveUDPAddr("udp", addrStr)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		uc, err := net.ListenUDP("udp", ua)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		udpConn = uc
		addrs = append(addrs, "udp://"+uc.LocalAddr().String())
	}
	if cfg.Transport == "tcp" || cfg.Transport == "both" {
		ln, err := net.Listen("tcp", addrStr)
		if err != nil {
			if udpConn != nil {
				_ = udpConn.Close()
			}
			s.mu.Unlock()
			return err
		}
		tcpLn = ln
		addrs = append(addrs, "tcp://"+ln.Addr().String())
	}
	s.udpConn = udpConn
	s.tcpLn = tcpLn
	s.l2 = l2Handle
	s.listenAddr = strings.Join(addrs, " | ")
	s.running = true
	s.gov.MarkStarted()
	s.wg.Add(1)
	if udpConn != nil {
		s.wg.Add(1)
	}
	if tcpLn != nil {
		s.wg.Add(1)
	}
	if l2Handle != nil {
		s.wg.Add(1)
	}
	s.mu.Unlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "START",
		Summary:   fmt.Sprintf(core.Tr("EtherCAT 服务端已启动 (%s, %d 个级联虚拟从站)", "EtherCAT server started (%s, %d cascaded virtual slaves)"), s.listenAddr, len(s.slaves)),
	})
	if udpConn != nil {
		go s.serveUDP(udpConn, stopCh)
	}
	if tcpLn != nil {
		go s.acceptTCP(tcpLn, stopCh)
	}
	if l2Handle != nil {
		go s.serveL2(l2Handle, stopCh)
	}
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
	uc, ln, lh := s.udpConn, s.tcpLn, s.l2
	s.udpConn, s.tcpLn, s.l2 = nil, nil, nil
	conns := make([]net.Conn, 0, len(s.rawConns))
	for _, c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[string]net.Conn)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if uc != nil {
		_ = uc.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if lh != nil {
		_ = lh.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("EtherCAT 服务端已停止", "EtherCAT server stopped")})
	return nil
}

func (s *Server) serveL2(lh core.L2Handle, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		raw, err := lh.ReadPacket()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		if len(raw) == 0 {
			continue
		}
		eth, derr := core.DecodeEthFrame(raw)
		if derr != nil || eth.EtherType != core.EtherTypeEtherCAT || len(eth.Payload) < 2 {
			continue
		}
		// Skip already-circulated responses (prevents self-capture echo loops even on 1 NIC).
		if f, ferr := DecodeFrame(eth.Payload); ferr == nil && len(f.Datagrams) > 0 && f.Datagrams[0].Circulating {
			continue
		}
		peer := core.FormatMAC(eth.Src)
		out, ok := s.handleRawFrame(peer, eth.Payload, false, "")
		if ok && len(out) > 0 {
			s.mu.RLock()
			srcMAC := s.l2SrcMAC
			s.mu.RUnlock()
			respFrame := core.EncodeEthFrame(eth.Src, srcMAC, core.EtherTypeEtherCAT, out)
			_ = lh.SendPacket(respFrame)
		}
	}
}

func (s *Server) serveUDP(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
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
		raw := append([]byte(nil), buf[:n]...)
		peer := remote.String()
		out, ok := s.handleRawFrame(peer, raw, false, "")
		if ok && len(out) > 0 {
			_, _ = conn.WriteToUDP(out, remote)
		}
	}
}

func (s *Server) acceptTCP(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		peer := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "REJECT", Summary: reason, IsError: true})
			_ = conn.Close()
			continue
		}
		cid := fmt.Sprintf("ecat-%d", s.connSeq.Add(1))
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.rawConns[cid] = conn
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(cid, peer, "EtherCAT Master", func() { _ = conn.Close() })
		s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("EtherCAT TCP 客户端已连接: %s", "EtherCAT TCP client connected: %s"), peer)})
		go s.serveTCPConn(cid, conn, stopCh)
	}
}

func (s *Server) serveTCPConn(cid string, conn net.Conn, stopCh <-chan struct{}) {
	defer func() {
		s.mu.Lock()
		delete(s.rawConns, cid)
		s.mu.Unlock()
		s.gov.UnregisterConn(cid)
		_ = conn.Close()
		s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: conn.RemoteAddr().String(), FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("EtherCAT TCP 客户端已断开: %s", "EtherCAT TCP client disconnected: %s"), conn.RemoteAddr().String())})
		s.wg.Done()
	}()
	peer := conn.RemoteAddr().String()
	hdrBuf := make([]byte, 2)
	for {
		if _, err := io.ReadFull(conn, hdrBuf); err != nil {
			return
		}
		length := int(binary.LittleEndian.Uint16(hdrBuf) & ECATLenMask)
		raw := make([]byte, 2+length)
		copy(raw[0:2], hdrBuf)
		if length > 0 {
			if _, err := io.ReadFull(conn, raw[2:]); err != nil {
				return
			}
		}
		out, ok := s.handleRawFrame(peer, raw, true, cid)
		if !ok {
			select {
			case <-stopCh:
				return
			default:
			}
			continue
		}
		if len(out) > 0 {
			if _, err := conn.Write(out); err != nil {
				return
			}
		}
	}
}

func (s *Server) handleRawFrame(peer string, raw []byte, isTCP bool, cid string) ([]byte, bool) {
	s.gov.IncRx(len(raw))
	if isTCP {
		s.gov.TouchConn(cid, len(raw), 0, false)
	} else {
		s.gov.TouchPeer(peer, len(raw), 0, false)
	}

	frame, err := DecodeFrame(raw)
	if err != nil {
		s.gov.IncError()
		s.host.Log(core.FrameLog{
			Direction: core.DirRX, Peer: peer, FC: "BAD", Summary: err.Error(),
			RawHex: formatHex(raw), Fields: []core.FieldDetail{{Name: "Error", Raw: formatHex(raw), Value: err.Error()}}, IsError: true,
		})
		return nil, false
	}

	op := cmdName(frame.Datagrams[0].Cmd)
	s.gov.SetLastSummary(fmt.Sprintf("%s (%d dgs)", op, len(frame.Datagrams)))
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        op,
		Summary:   fmt.Sprintf("EtherCAT %s dgs=%d len=%dB", op, len(frame.Datagrams), len(raw)),
		RawHex:    formatHex(raw),
		Fields:    DescribeFrameFields(raw),
	})

	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "DISABLED", Summary: fmt.Sprintf(core.Tr("命令 %s 已禁用", "Command %s is disabled"), op), IsError: true})
		return nil, false
	}
	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}
	var fo core.FaultOutcome
	if matched, hit := s.gov.MatchFault(op, peer); hit {
		fo = matched
		s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "FAULT", Summary: fmt.Sprintf(core.Tr("命中故障规则 %s: %s", "Fault rule hit %s: %s"), fo.RuleID, fo.Action), IsError: true})
		switch fo.Action {
		case core.FaultDelay:
			time.Sleep(fo.Delay)
		case core.FaultDrop:
			s.gov.IncDropped()
			return nil, false
		case core.FaultDisconnect:
			if isTCP {
				_ = s.gov.DisconnectConn(cid)
			}
			return nil, false
		}
	}

	// Process every datagram sequentially across cascaded virtual ESC slaves.
	s.mu.Lock()
	for i := range frame.Datagrams {
		s.processDatagramLocked(&frame.Datagrams[i])
	}
	s.mu.Unlock()
	s.host.Emit("ecat:slaves", s.ListSlaves())

	if fo.Action == core.FaultErrorCode {
		// Force WKC=0 to simulate slave non-response/error
		for i := range frame.Datagrams {
			frame.Datagrams[i].WKC = 0
		}
	}
	out, err := EncodeFrame(frame)
	if err != nil {
		return nil, false
	}
	if fo.Action == core.FaultCorruptChecksum || fo.Action == core.FaultTruncate {
		out = core.ApplyFrameFault(fo.Action, out)
	}
	s.gov.IncTx(len(out))
	if isTCP {
		s.gov.TouchConn(cid, 0, len(out), fo.Action == core.FaultErrorCode)
	} else {
		s.gov.TouchPeer(peer, 0, len(out), fo.Action == core.FaultErrorCode)
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        op,
		Summary:   fmt.Sprintf(core.Tr("EtherCAT %s 应答 WKC=%d", "EtherCAT %s reply WKC=%d"), op, frame.Datagrams[0].WKC),
		RawHex:    formatHex(out),
		Fields:    DescribeFrameFields(out),
		IsError:   fo.Action == core.FaultErrorCode,
	})
	return out, true
}

func (s *Server) processDatagramLocked(dg *Datagram) {
	dg.WKC = 0
	dg.Circulating = true
	lad := (uint32(dg.ADO) << 16) | uint32(dg.ADP)
	rmwCaptured := false

	for _, sl := range s.slaves {
		switch dg.Cmd {
		case CmdNOP:
		case CmdAPRD:
			if dg.ADP == 0 {
				copy(dg.Data, sl.readPhysical(dg.ADO, len(dg.Data)))
				dg.WKC++
			}
			dg.ADP++
		case CmdAPWR:
			if dg.ADP == 0 {
				sl.writePhysical(dg.ADO, dg.Data)
				dg.WKC++
			}
			dg.ADP++
		case CmdAPRW:
			if dg.ADP == 0 {
				orig := append([]byte(nil), dg.Data...)
				copy(dg.Data, sl.readPhysical(dg.ADO, len(dg.Data)))
				sl.writePhysical(dg.ADO, orig)
				dg.WKC += 3
			}
			dg.ADP++
		case CmdFPRD:
			if sl.stationAddr() == dg.ADP {
				copy(dg.Data, sl.readPhysical(dg.ADO, len(dg.Data)))
				dg.WKC++
			}
		case CmdFPWR:
			if sl.stationAddr() == dg.ADP {
				sl.writePhysical(dg.ADO, dg.Data)
				dg.WKC++
			}
		case CmdFPRW:
			if sl.stationAddr() == dg.ADP {
				orig := append([]byte(nil), dg.Data...)
				copy(dg.Data, sl.readPhysical(dg.ADO, len(dg.Data)))
				sl.writePhysical(dg.ADO, orig)
				dg.WKC += 3
			}
		case CmdBRD:
			b := sl.readPhysical(dg.ADO, len(dg.Data))
			for j := range dg.Data {
				dg.Data[j] |= b[j]
			}
			dg.WKC++
		case CmdBWR:
			sl.writePhysical(dg.ADO, dg.Data)
			dg.WKC++
		case CmdBRW:
			orig := append([]byte(nil), dg.Data...)
			b := sl.readPhysical(dg.ADO, len(dg.Data))
			for j := range dg.Data {
				dg.Data[j] |= b[j]
			}
			sl.writePhysical(dg.ADO, orig)
			dg.WKC += 3
		case CmdLRD, CmdLWR, CmdLRW:
			dg.WKC += sl.processLogical(dg.Cmd, lad, dg.Data)
		case CmdARMW:
			if !rmwCaptured && dg.ADP == 0 {
				copy(dg.Data, sl.readPhysical(dg.ADO, len(dg.Data)))
				rmwCaptured = true
				dg.WKC++
			} else if rmwCaptured {
				sl.writePhysical(dg.ADO, dg.Data)
				dg.WKC++
			}
			dg.ADP++
		case CmdFRMW:
			if !rmwCaptured && sl.stationAddr() == dg.ADP {
				copy(dg.Data, sl.readPhysical(dg.ADO, len(dg.Data)))
				rmwCaptured = true
				dg.WKC++
			} else if rmwCaptured {
				sl.writePhysical(dg.ADO, dg.Data)
				dg.WKC++
			}
		}
	}
}

func (s *Server) simLoop(stopCh <-chan struct{}) {
	defer s.wg.Done()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	last := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			rules := s.gov.GetConfig().SimRules
			if len(rules) == 0 {
				continue
			}
			changed := false
			s.mu.Lock()
			s.simTick++
			tick := s.simTick
			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				if l, ok := last[r.ID]; ok && now.Sub(l) < time.Duration(r.IntervalMs)*time.Millisecond {
					continue
				}
				last[r.ID] = now
				for i, sl := range s.slaves {
					key := fmt.Sprintf("%d", i)
					if r.Target == "" || r.Target == "*" || r.Target == key || strings.EqualFold(r.Target, sl.cfg.Name) {
						next := core.EvalSimValue(r, s.simCur[key], tick)
						s.simCur[key] = next
						inBytes, _ := parseHexBytes(sl.cfg.InputHex)
						if len(inBytes) < 2 {
							inBytes = make([]byte, 2)
						}
						binary.LittleEndian.PutUint16(inBytes[0:2], uint16(int(next)&0xFFFF))
						sl.cfg.InputHex = formatHex(inBytes)
						copy(sl.mem[PDOSM3Addr:], inBytes)
						sl.putODBytes(0x6000, 1, "AI/DI Input Value", 0x0006, false, pad2(inBytes))
						changed = true
					}
				}
			}
			s.mu.Unlock()
			if changed {
				s.host.Emit("ecat:slaves", s.ListSlaves())
			}
		}
	}
}
