package doip

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type ecuRuntime struct {
	addr         uint16
	addrHex      string
	name         string
	session      uint8
	secLevel     uint8
	pendingSeed  map[uint8][]byte
	dtcSettingOn bool
	lastActivity time.Time
	dids         map[uint16]*didRuntime
	didOrder     []uint16
	dtcs         []*dtcRuntime
	dlActive     bool
	dlAddr       uint64
	dlSize       uint64
	dlNextBSC    uint8
	dlBuf        []byte
	routines     map[uint16]string
}

type didRuntime struct {
	did      uint16
	didHex   string
	name     string
	encoding string
	raw      []byte
	writable bool
	minSess  uint8
	secLevel uint8
}

type dtcRuntime struct {
	code        [3]byte
	codeHex     string
	label       string
	description string
	status      uint8
	snapDID     uint16
	snapVal     []byte
}

type serverConn struct {
	id         string
	conn       net.Conn
	remote     string
	activated  bool
	sa         uint16
	actType    uint8
	writeMu    sync.Mutex
	aliveChMu  sync.Mutex
	aliveWait  chan uint16
	createdAt  time.Time
}

func (sc *serverConn) sendFrame(wire []byte) error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	_ = sc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := sc.conn.Write(wire)
	_ = sc.conn.SetWriteDeadline(time.Time{})
	return err
}

// ECUSnapshot is a JSON-safe snapshot of one virtual ECU (zero raw []byte fields).
type ECUSnapshot struct {
	LogicalAddr  string      `json:"logicalAddr"`
	Name         string      `json:"name"`
	Session      uint8       `json:"session"`
	SessionName  string      `json:"sessionName"`
	SecLevel     uint8       `json:"secLevel"`
	DTCSettingOn bool        `json:"dtcSettingOn"`
	DLActive     bool        `json:"dlActive"`
	DLBytes      int         `json:"dlBytes"`
	DIDs         []DIDConfig `json:"dids"`
	DTCs         []DTCConfig `json:"dtcs"`
}

// SessionSnapshot is a JSON-safe snapshot of an active TCP connection.
type SessionSnapshot struct {
	ID         string `json:"id"`
	RemoteAddr string `json:"remoteAddr"`
	Activated  bool   `json:"activated"`
	SourceAddr string `json:"sourceAddr"`
	ActType    uint8  `json:"actType"`
	CreatedAt  string `json:"createdAt"`
}

// ServerExtraStats holds DoIP/UDS protocol-specific counters.
type ServerExtraStats struct {
	UDPDiscCount  uint64 `json:"udpDiscCount"`
	DiagCount     uint64 `json:"diagCount"`
	PosACKCount   uint64 `json:"posAckCount"`
	NegACKCount   uint64 `json:"negAckCount"`
	NRCCount      uint64 `json:"nrcCount"`
	AliveChecks   uint64 `json:"aliveChecks"`
	RoutedSockets int    `json:"routedSockets"`
}

// Server implements an ISO 13400-2 DoIP Gateway + multi-ECU ISO 14229-1 UDS server.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	udpConn    *net.UDPConn
	listenAddr string
	udpAddr    string
	certPath   string

	ecus       map[uint16]*ecuRuntime
	ecuOrder   []uint16
	rawConns   map[*serverConn]struct{}
	saConns    map[uint16]*serverConn
	nextConnID atomic.Uint64
	stopCh     chan struct{}
	wg         sync.WaitGroup
	lastEmitAt atomic.Int64

	udpDiscCount atomic.Uint64
	diagCount    atomic.Uint64
	posAckCount  atomic.Uint64
	negAckCount  atomic.Uint64
	nrcCount     atomic.Uint64
	aliveChecks  atomic.Uint64
	simTick      atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		cfg:      cfg,
		ecus:     make(map[uint16]*ecuRuntime),
		rawConns: make(map[*serverConn]struct{}),
		saConns:  make(map[uint16]*serverConn),
	}
	s.rebuildECUsLocked(cfg)
	return s
}

func encodeDIDBytes(cfg DIDConfig) []byte {
	switch strings.ToLower(strings.TrimSpace(cfg.Encoding)) {
	case "hex":
		b, err := core.ParseHexString(cfg.Value)
		if err != nil {
			return []byte(cfg.Value)
		}
		return b
	case "uint16":
		v, _ := strconv.ParseUint(strings.TrimSpace(cfg.Value), 0, 16)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(v))
		return b[:]
	default:
		return []byte(cfg.Value)
	}
}

func formatDIDValue(d *didRuntime) string {
	switch strings.ToLower(d.encoding) {
	case "hex":
		return core.FormatHexBytes(d.raw)
	case "uint16":
		if len(d.raw) >= 2 {
			return strconv.FormatUint(uint64(binary.BigEndian.Uint16(d.raw[:2])), 10)
		}
		return "0"
	default:
		return string(d.raw)
	}
}

func (s *Server) rebuildECUsLocked(cfg ServerConfig) {
	s.ecus = make(map[uint16]*ecuRuntime, len(cfg.ECUs))
	s.ecuOrder = s.ecuOrder[:0]
	for _, ec := range cfg.ECUs {
		addr := parseUint16Hex(ec.LogicalAddr, 0x0E01)
		rt := &ecuRuntime{
			addr:         addr,
			addrHex:      fmt.Sprintf("%04X", addr),
			name:         ec.Name,
			session:      SessionDefault,
			secLevel:     0,
			pendingSeed:  make(map[uint8][]byte),
			dtcSettingOn: true,
			lastActivity: time.Now(),
			dids:         make(map[uint16]*didRuntime, len(ec.DIDs)),
			routines:     make(map[uint16]string),
		}
		for _, dc := range ec.DIDs {
			did := parseUint16Hex(dc.DID, 0)
			if did == 0 {
				continue
			}
			enc := strings.ToLower(strings.TrimSpace(dc.Encoding))
			if enc == "" {
				enc = "ascii"
			}
			rt.dids[did] = &didRuntime{
				did:      did,
				didHex:   fmt.Sprintf("%04X", did),
				name:     dc.Name,
				encoding: enc,
				raw:      encodeDIDBytes(dc),
				writable: dc.Writable,
				minSess:  dc.MinSess,
				secLevel: dc.SecLevel,
			}
			rt.didOrder = append(rt.didOrder, did)
		}
		for _, tc := range ec.DTCs {
			b, err := ParseHexExact(tc.Code, 3)
			if err != nil {
				continue
			}
			var code [3]byte
			copy(code[:], b)
			sv, _ := core.ParseHexString(tc.SnapshotVal)
			rt.dtcs = append(rt.dtcs, &dtcRuntime{
				code:        code,
				codeHex:     FormatDTC3(b),
				label:       tc.Label,
				description: tc.Description,
				status:      tc.Status,
				snapDID:     parseUint16Hex(tc.SnapshotDID, 0x0100),
				snapVal:     sv,
			})
		}
		s.ecus[addr] = rt
		s.ecuOrder = append(s.ecuOrder, addr)
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	cp.ECUs = make([]ECUConfig, len(s.cfg.ECUs))
	for i, ec := range s.cfg.ECUs {
		ecCopy := ec
		ecCopy.DIDs = append([]DIDConfig(nil), ec.DIDs...)
		ecCopy.DTCs = append([]DTCConfig(nil), ec.DTCs...)
		cp.ECUs[i] = ecCopy
	}
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.Transport = s.cfg.Transport
		cfg.UseTLS = s.cfg.UseTLS
	}
	s.cfg = cfg
	s.rebuildECUsLocked(cfg)
	s.mu.Unlock()
	s.emitSnapshot(true)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
	s.emitSnapshot(true)
}

func (s *Server) SetDID(ecuAddrHex, didHex, value string) error {
	addr := parseUint16Hex(ecuAddrHex, 0)
	did := parseUint16Hex(didHex, 0)
	s.mu.Lock()
	ecu, ok := s.ecus[addr]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到 ECU 0x%04X", "ECU 0x%04X not found"), addr)
	}
	d, ok := ecu.dids[did]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("ECU 0x%04X 未找到 DID 0x%04X", "DID 0x%04X not found on ECU 0x%04X"), did, addr)
	}
	d.raw = encodeDIDBytes(DIDConfig{Encoding: d.encoding, Value: value})
	// Keep config copy synced
	for i := range s.cfg.ECUs {
		if parseUint16Hex(s.cfg.ECUs[i].LogicalAddr, 0) == addr {
			for j := range s.cfg.ECUs[i].DIDs {
				if parseUint16Hex(s.cfg.ECUs[i].DIDs[j].DID, 0) == did {
					s.cfg.ECUs[i].DIDs[j].Value = value
				}
			}
		}
	}
	s.mu.Unlock()
	s.emitSnapshot(true)
	return nil
}

func (s *Server) UpsertECU(ec ECUConfig) error {
	ec.LogicalAddr = strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(ec.LogicalAddr), "0x"))
	if ec.LogicalAddr == "" {
		return errors.New(core.Tr("逻辑地址不能为空", "Logical address cannot be empty"))
	}
	s.mu.Lock()
	replaced := false
	for i := range s.cfg.ECUs {
		if strings.EqualFold(s.cfg.ECUs[i].LogicalAddr, ec.LogicalAddr) {
			s.cfg.ECUs[i] = ec
			replaced = true
			break
		}
	}
	if !replaced {
		s.cfg.ECUs = append(s.cfg.ECUs, ec)
	}
	s.rebuildECUsLocked(s.cfg)
	s.mu.Unlock()
	s.emitSnapshot(true)
	return nil
}

func (s *Server) AddOrUpdateDTC(ecuAddrHex string, dtc DTCConfig) error {
	addr := parseUint16Hex(ecuAddrHex, 0)
	b, err := ParseHexExact(dtc.Code, 3)
	if err != nil {
		return err
	}
	var code [3]byte
	copy(code[:], b)
	dtc.Code = FormatDTC3(b)
	sv, _ := core.ParseHexString(dtc.SnapshotVal)
	s.mu.Lock()
	ecu, ok := s.ecus[addr]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到 ECU 0x%04X", "ECU 0x%04X not found"), addr)
	}
	found := false
	for _, existing := range ecu.dtcs {
		if existing.code == code {
			existing.label = dtc.Label
			existing.description = dtc.Description
			existing.status = dtc.Status
			existing.snapDID = parseUint16Hex(dtc.SnapshotDID, 0x0100)
			existing.snapVal = sv
			found = true
			break
		}
	}
	if !found {
		ecu.dtcs = append(ecu.dtcs, &dtcRuntime{
			code:        code,
			codeHex:     dtc.Code,
			label:       dtc.Label,
			description: dtc.Description,
			status:      dtc.Status,
			snapDID:     parseUint16Hex(dtc.SnapshotDID, 0x0100),
			snapVal:     sv,
		})
	}
	s.mu.Unlock()
	s.emitSnapshot(true)
	return nil
}

func (s *Server) ClearECUDTCs(ecuAddrHex string) error {
	addr := parseUint16Hex(ecuAddrHex, 0)
	s.mu.Lock()
	ecu, ok := s.ecus[addr]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到 ECU 0x%04X", "ECU 0x%04X not found"), addr)
	}
	ecu.dtcs = nil
	s.mu.Unlock()
	s.emitSnapshot(true)
	return nil
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) UDPListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.udpAddr
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.udpDiscCount.Store(0)
	s.diagCount.Store(0)
	s.posAckCount.Store(0)
	s.negAckCount.Store(0)
	s.nrcCount.Store(0)
	s.aliveChecks.Store(0)
	s.emitSnapshot(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) SendAliveCheckAll() int {
	s.mu.RLock()
	protoVer := s.cfg.ProtoVer
	conns := make([]*serverConn, 0, len(s.rawConns))
	for sc := range s.rawConns {
		if sc.activated {
			conns = append(conns, sc)
		}
	}
	s.mu.RUnlock()
	sent := 0
	for _, sc := range conns {
		wire := BuildAliveCheckReq(protoVer)
		if err := sc.sendFrame(wire); err == nil {
			sent++
			s.aliveChecks.Add(1)
			s.gov.IncTx(len(wire))
			s.gov.TouchConn(sc.id, 0, len(wire), false)
			s.logFrame(core.DirTX, sc.remote, "ALIVE_REQ", core.Tr("主动发送存活检查请求 (0x0007)", "Sent Alive Check Request (0x0007)"), wire, false)
		}
	}
	return sent
}

func (s *Server) ListECUs() []ECUSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ECUSnapshot, 0, len(s.ecuOrder))
	for _, addr := range s.ecuOrder {
		rt := s.ecus[addr]
		dids := make([]DIDConfig, 0, len(rt.didOrder))
		for _, did := range rt.didOrder {
			d := rt.dids[did]
			dids = append(dids, DIDConfig{
				DID:      d.didHex,
				Name:     d.name,
				Value:    formatDIDValue(d),
				Encoding: d.encoding,
				Writable: d.writable,
				MinSess:  d.minSess,
				SecLevel: d.secLevel,
			})
		}
		dtcs := make([]DTCConfig, 0, len(rt.dtcs))
		for _, tc := range rt.dtcs {
			dtcs = append(dtcs, DTCConfig{
				Code:        tc.codeHex,
				Label:       tc.label,
				Description: tc.description,
				Status:      tc.status,
				SnapshotDID: fmt.Sprintf("%04X", tc.snapDID),
				SnapshotVal: core.FormatHexBytes(tc.snapVal),
			})
		}
		out = append(out, ECUSnapshot{
			LogicalAddr:  rt.addrHex,
			Name:         rt.name,
			Session:      rt.session,
			SessionName:  SessionName(rt.session),
			SecLevel:     rt.secLevel,
			DTCSettingOn: rt.dtcSettingOn,
			DLActive:     rt.dlActive,
			DLBytes:      len(rt.dlBuf),
			DIDs:         dids,
			DTCs:         dtcs,
		})
	}
	return out
}

func (s *Server) ListSessions() []SessionSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SessionSnapshot, 0, len(s.rawConns))
	for sc := range s.rawConns {
		saHex := ""
		if sc.activated {
			saHex = fmt.Sprintf("0x%04X", sc.sa)
		}
		out = append(out, SessionSnapshot{
			ID:         sc.id,
			RemoteAddr: sc.remote,
			Activated:  sc.activated,
			SourceAddr: saHex,
			ActType:    sc.actType,
			CreatedAt:  sc.createdAt.Format("15:04:05"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) SnapshotMap() map[string]any {
	s.mu.RLock()
	cfg := s.cfg
	listenAddr := s.listenAddr
	udpAddr := s.udpAddr
	certPath := s.certPath
	running := s.running
	routed := len(s.saConns)
	s.mu.RUnlock()

	govStats, conns := s.gov.Snapshot(cfg.Transport != "tcp")
	return map[string]any{
		"running":    running,
		"config":     s.GetConfig(),
		"listenAddr": listenAddr,
		"udpAddr":    udpAddr,
		"certPath":   certPath,
		"stats":      govStats,
		"extraStats": ServerExtraStats{
			UDPDiscCount:  s.udpDiscCount.Load(),
			DiagCount:     s.diagCount.Load(),
			PosACKCount:   s.posAckCount.Load(),
			NegACKCount:   s.negAckCount.Load(),
			NRCCount:      s.nrcCount.Load(),
			AliveChecks:   s.aliveChecks.Load(),
			RoutedSockets: routed,
		},
		"conns":    conns,
		"sessions": s.ListSessions(),
		"ecus":     s.ListECUs(),
	}
}

func (s *Server) emitSnapshot(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	last := s.lastEmitAt.Load()
	if !force && now-last < 150 {
		return
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("doip:ecus", s.ListECUs())
	s.host.Emit("doip:sessions", s.ListSessions())
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			FC:        fc,
			Summary:   summary,
			IsError:   isErr,
		})
	}
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	s.gov.SetLastSummary(summary)
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: dir,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			RawHex:    RedactDoIPRawHex(raw),
			Fields:    DescribeDoIPFields(raw),
			IsError:   isErr,
		})
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("DoIP 服务端已在运行中", "DoIP server is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.rebuildECUsLocked(cfg)
	s.listenAddr = ""
	s.udpAddr = ""
	s.certPath = ""

	useTCP := cfg.Transport != "udp"
	useUDP := cfg.Transport != "tcp"
	actualPort := cfg.Port

	var ln net.Listener
	if useTCP {
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		if cfg.UseTLS {
			cert, cpath, err := EnsureTLSCert(cfg.CertDir)
			if err != nil {
				s.mu.Unlock()
				return fmt.Errorf(core.Tr("生成/加载 TLS 证书失败: %w", "Failed to load/generate TLS cert: %w"), err)
			}
			s.certPath = cpath
			tcfg := &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			}
			l, err := tls.Listen("tcp", addr, tcfg)
			if err != nil {
				s.mu.Unlock()
				return fmt.Errorf(core.Tr("监听 TLS %s 失败: %w", "Failed to listen TLS on %s: %w"), addr, err)
			}
			ln = l
		} else {
			l, err := net.Listen("tcp", addr)
			if err != nil {
				s.mu.Unlock()
				return fmt.Errorf(core.Tr("监听 TCP %s 失败: %w", "Failed to listen TCP on %s: %w"), addr, err)
			}
			ln = l
		}
		s.ln = ln
		s.listenAddr = ln.Addr().String()
		actualPort = ln.Addr().(*net.TCPAddr).Port
	}

	var uc *net.UDPConn
	if useUDP {
		uaddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(actualPort)))
		if err != nil {
			if ln != nil {
				_ = ln.Close()
				s.ln = nil
			}
			s.mu.Unlock()
			return err
		}
		l, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			if !useTCP {
				s.mu.Unlock()
				return fmt.Errorf(core.Tr("监听 UDP %s 失败: %w", "Failed to listen UDP on %s: %w"), uaddr.String(), err)
			}
			// Non-fatal in "both" mode when only UDP discovery port is busy; log warning after unlock.
		} else {
			uc = l
			s.udpConn = l
			s.udpAddr = l.LocalAddr().String()
			if s.listenAddr == "" {
				s.listenAddr = s.udpAddr
			}
		}
	}

	s.running = true
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.gov.MarkStarted()

	if ln != nil {
		s.wg.Add(1)
		go s.acceptLoop(ln)
	}
	if uc != nil {
		s.wg.Add(1)
		go s.udpLoop(uc)
	}
	s.wg.Add(1)
	go s.maintenanceLoop(stopCh)

	listenStr := s.listenAddr
	udpStr := s.udpAddr
	s.mu.Unlock()

	tlsLabel := ""
	if cfg.UseTLS {
		tlsLabel = " [TLS v0x03]"
	}
	s.logSys("START", fmt.Sprintf(core.Tr("DoIP/UDS 服务端已启动 (%s%s): TCP=%s UDP=%s VIN=%s GW=0x%s", "DoIP/UDS server started (%s%s): TCP=%s UDP=%s VIN=%s GW=0x%s"), strings.ToUpper(cfg.Transport), tlsLabel, listenStr, udpStr, cfg.VIN, cfg.GatewayAddr), false)
	s.emitSnapshot(true)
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
	s.stopCh = nil
	ln := s.ln
	s.ln = nil
	uc := s.udpConn
	s.udpConn = nil
	conns := make([]*serverConn, 0, len(s.rawConns))
	for sc := range s.rawConns {
		conns = append(conns, sc)
	}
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
	for _, sc := range conns {
		_ = sc.conn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.emitSnapshot(true)
	s.logSys("STOP", core.Tr("DoIP/UDS 服务端已停止", "DoIP/UDS server stopped"), false)
	return nil
}

func (s *Server) maintenanceLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			tick := s.simTick.Add(1)
			now := time.Now()
			changed := false
			s.mu.Lock()
			s3 := time.Duration(s.cfg.S3TimeoutMs) * time.Millisecond
			for _, ecu := range s.ecus {
				if ecu.session != SessionDefault && now.Sub(ecu.lastActivity) > s3 {
					ecu.session = SessionDefault
					ecu.secLevel = 0
					ecu.pendingSeed = make(map[uint8][]byte)
					ecu.dtcSettingOn = true
					ecu.dlActive = false
					ecu.dlBuf = nil
					changed = true
				}
			}
			// Apply Governance SimRules targeting "<ecuAddr>:<didHex>" or "<didHex>"
			govCfg := s.gov.GetConfig()
			for _, sr := range govCfg.SimRules {
				if !sr.Enabled || sr.Target == "" {
					continue
				}
				if tick%uint64(max(1, sr.IntervalMs/250)) != 0 {
					continue
				}
				ecuPart, didPart := "", sr.Target
				if idx := strings.IndexByte(sr.Target, ':'); idx >= 0 {
					ecuPart = sr.Target[:idx]
					didPart = sr.Target[idx+1:]
				}
				did := parseUint16Hex(didPart, 0)
				if did == 0 {
					continue
				}
				for _, ecu := range s.ecus {
					if ecuPart != "" && !strings.EqualFold(ecu.addrHex, strings.TrimPrefix(strings.ToUpper(ecuPart), "0X")) {
						continue
					}
					d, ok := ecu.dids[did]
					if !ok || d.encoding != "uint16" {
						continue
					}
					var cur float64
					if len(d.raw) >= 2 {
						cur = float64(binary.BigEndian.Uint16(d.raw[:2]))
					}
					next := core.EvalSimValue(sr, cur, tick)
					if next < 0 {
						next = 0
					} else if next > 65535 {
						next = 65535
					}
					binary.BigEndian.PutUint16(d.raw[:2], uint16(next))
					changed = true
				}
			}
			s.mu.Unlock()
			if changed {
				s.emitSnapshot(false)
			}
		}
	}
}

func (s *Server) udpLoop(uc *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remote, err := uc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		peer := "udp:" + remote.String()
		raw := append([]byte(nil), buf[:n]...)
		s.gov.IncRx(n)
		s.gov.TouchPeer(peer, n, 0, false)

		frame, derr := DecodeDoIPDatagram(raw, MaxDoIPPayloadLen)
		if derr != nil {
			s.gov.IncError()
			code := HeaderNACKInvalidLength
			if he, ok := derr.(*HeaderErr); ok {
				code = he.Code
			}
			s.logFrame(core.DirRX, peer, "ERR", derr.Error(), raw, true)
			s.mu.RLock()
			ver := s.cfg.ProtoVer
			s.mu.RUnlock()
			nack := BuildGenericNACK(ver, code)
			_, _ = uc.WriteToUDP(nack, remote)
			s.gov.IncTx(len(nack))
			s.gov.TouchPeer(peer, 0, len(nack), true)
			s.logFrame(core.DirTX, peer, "GEN_NACK", fmt.Sprintf("Generic NACK 0x%02X: %s", code, HeaderNACKDesc(code)), nack, true)
			continue
		}

		s.udpDiscCount.Add(1)
		s.logFrame(core.DirRX, peer, PayloadTypeShort(frame.PayloadType), fmt.Sprintf("UDP %s (%d B)", PayloadTypeName(frame.PayloadType), n), raw, false)

		if s.gov.IsOpDisabled(fmt.Sprintf("0x%04X", frame.PayloadType)) {
			s.gov.IncDropped()
			continue
		}
		if fo, hit := s.gov.MatchFault(fmt.Sprintf("0x%04X", frame.PayloadType), remote.IP.String()); hit {
			if fo.Delay > 0 {
				time.Sleep(fo.Delay)
			}
			if fo.Action == core.FaultDrop {
				s.gov.IncDropped()
				continue
			}
		}

		s.mu.RLock()
		cfg := s.cfg
		curConns := uint8(len(s.saConns))
		s.mu.RUnlock()

		eidBytes, _ := ParseHexExact(cfg.EID, 6)
		gidBytes, _ := ParseHexExact(cfg.GID, 6)
		var eid, gid [6]byte
		copy(eid[:], eidBytes)
		copy(gid[:], gidBytes)
		gwLA := parseUint16Hex(cfg.GatewayAddr, 0x0E00)

		var reply []byte
		switch frame.PayloadType {
		case PayloadVehicleIDReq:
			reply = BuildVehicleAnnounce(cfg.ProtoVer, cfg.VIN, gwLA, eid, gid, cfg.FurtherAction, cfg.SyncStatus)

		case PayloadVehicleIDReqEID:
			if len(frame.Payload) != 6 {
				reply = BuildGenericNACK(cfg.ProtoVer, HeaderNACKInvalidLength)
			} else if strings.EqualFold(core.FormatHexBytes(frame.Payload), core.FormatHexBytes(eid[:])) {
				reply = BuildVehicleAnnounce(cfg.ProtoVer, cfg.VIN, gwLA, eid, gid, cfg.FurtherAction, cfg.SyncStatus)
			} else {
				continue // ISO 13400-2: ignore non-matching EID
			}

		case PayloadVehicleIDReqVIN:
			if len(frame.Payload) != 17 {
				reply = BuildGenericNACK(cfg.ProtoVer, HeaderNACKInvalidLength)
			} else if strings.EqualFold(strings.TrimSpace(string(frame.Payload)), strings.TrimSpace(cfg.VIN)) {
				reply = BuildVehicleAnnounce(cfg.ProtoVer, cfg.VIN, gwLA, eid, gid, cfg.FurtherAction, cfg.SyncStatus)
			} else {
				continue // ISO 13400-2: ignore non-matching VIN
			}

		case PayloadEntityStatusReq:
			reply = BuildEntityStatusRes(cfg.ProtoVer, cfg.NodeType, cfg.MaxSockets, curConns, cfg.MaxDataSize)

		case PayloadPowerModeReq:
			reply = BuildPowerModeRes(cfg.ProtoVer, cfg.PowerMode)

		default:
			s.gov.IncError()
			reply = BuildGenericNACK(cfg.ProtoVer, HeaderNACKUnknownPayload)
		}

		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		_, _ = uc.WriteToUDP(reply, remote)
		s.gov.IncTx(len(reply))
		isErr := binary.BigEndian.Uint16(reply[2:4]) == PayloadGenericNACK
		s.gov.TouchPeer(peer, 0, len(reply), isErr)
		s.logFrame(core.DirTX, peer, PayloadTypeShort(binary.BigEndian.Uint16(reply[2:4])), fmt.Sprintf("UDP %s (%d B)", PayloadTypeName(binary.BigEndian.Uint16(reply[2:4])), len(reply)), reply, isErr)
	}
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			s.logSys("REJECT", reason, true)
			_ = conn.Close()
			continue
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		id := fmt.Sprintf("doip-%d", s.nextConnID.Add(1))
		sc := &serverConn{
			id:        id,
			conn:      conn,
			remote:    remote,
			createdAt: time.Now(),
		}
		s.rawConns[sc] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, remote, core.Tr("未激活路由", "Unactivated"), func() { _ = conn.Close() })
		go s.handleConn(sc)
	}
}

func (s *Server) handleConn(sc *serverConn) {
	defer s.wg.Done()
	s.logSys("CONNECT", fmt.Sprintf(core.Tr("DoIP 客户端已连接: %s", "DoIP client connected: %s"), sc.remote), false)
	s.emitSnapshot(true)

	defer func() {
		_ = sc.conn.Close()
		s.mu.Lock()
		delete(s.rawConns, sc)
		if sc.activated && s.saConns[sc.sa] == sc {
			delete(s.saConns, sc.sa)
		}
		s.mu.Unlock()
		s.gov.UnregisterConn(sc.id)
		s.emitSnapshot(true)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("DoIP 客户端已断开: %s", "DoIP client disconnected: %s"), sc.remote), false)
	}()

	for {
		s.mu.RLock()
		maxData := s.cfg.MaxDataSize + 16
		protoVer := s.cfg.ProtoVer
		s.mu.RUnlock()

		frame, err := ReadDoIPFrame(sc.conn, maxData, false)
		if err != nil {
			if he, ok := err.(*HeaderErr); ok {
				s.gov.IncRx(len(he.Raw))
				s.gov.IncError()
				s.gov.TouchConn(sc.id, len(he.Raw), 0, true)
				s.logFrame(core.DirRX, sc.remote, "ERR", he.Msg, he.Raw, true)
				nack := BuildGenericNACK(protoVer, he.Code)
				_ = sc.sendFrame(nack)
				s.gov.IncTx(len(nack))
				s.gov.TouchConn(sc.id, 0, len(nack), true)
				s.logFrame(core.DirTX, sc.remote, "GEN_NACK", fmt.Sprintf("Generic NACK 0x%02X: %s", he.Code, HeaderNACKDesc(he.Code)), nack, true)
				if he.Code == HeaderNACKIncorrectPattern {
					return // ISO 13400-2: close TCP socket on pattern error
				}
				continue
			}
			if !errors.Is(err, io.EOF) {
				s.mu.RLock()
				running := s.running
				s.mu.RUnlock()
				if running {
					_ = err
				}
			}
			return
		}

		s.gov.IncRx(len(frame.Raw))
		s.gov.TouchConn(sc.id, len(frame.Raw), 0, false)
		ptShort := PayloadTypeShort(frame.PayloadType)
		s.logFrame(core.DirRX, sc.remote, ptShort, fmt.Sprintf("%s (%d B)", PayloadTypeName(frame.PayloadType), len(frame.Payload)), frame.Raw, false)

		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		if s.gov.IsOpDisabled(fmt.Sprintf("0x%04X", frame.PayloadType)) {
			s.gov.IncDropped()
			continue
		}
		if fo, hit := s.gov.MatchFault(fmt.Sprintf("0x%04X", frame.PayloadType), sc.remote); hit {
			if fo.Delay > 0 {
				time.Sleep(fo.Delay)
			}
			switch fo.Action {
			case core.FaultDrop:
				s.gov.IncDropped()
				continue
			case core.FaultDisconnect:
				return
			}
		}

		switch frame.PayloadType {
		case PayloadRoutingActReq:
			if !s.handleRoutingActivation(sc, frame) {
				return
			}
		case PayloadAliveCheckRes:
			if len(frame.Payload) >= 2 {
				sa := binary.BigEndian.Uint16(frame.Payload[0:2])
				sc.aliveChMu.Lock()
				ch := sc.aliveWait
				sc.aliveChMu.Unlock()
				if ch != nil {
					select {
					case ch <- sa:
					default:
					}
				}
			}
		case PayloadDiagMsg:
			if !s.handleDiagMsg(sc, frame) {
				return
			}
		default:
			s.gov.IncError()
			nack := BuildGenericNACK(protoVer, HeaderNACKUnknownPayload)
			_ = sc.sendFrame(nack)
			s.gov.IncTx(len(nack))
			s.gov.TouchConn(sc.id, 0, len(nack), true)
			s.logFrame(core.DirTX, sc.remote, "GEN_NACK", fmt.Sprintf("Generic NACK 0x%02X: %s", HeaderNACKUnknownPayload, HeaderNACKDesc(HeaderNACKUnknownPayload)), nack, true)
		}
	}
}

func (s *Server) sendWithFaults(sc *serverConn, op, target, fc, summary string, wire []byte, isErr bool) bool {
	if fo, hit := s.gov.MatchFault(op, target); hit {
		if fo.Delay > 0 {
			time.Sleep(fo.Delay)
		}
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			return true
		case core.FaultDisconnect:
			return false
		case core.FaultCorruptChecksum:
			wire = core.ApplyFrameFault(core.FaultCorruptChecksum, wire, 1) // corrupt invVer
			isErr = true
		case core.FaultTruncate:
			wire = core.ApplyFrameFault(core.FaultTruncate, wire)
			isErr = true
		}
	}
	if err := sc.sendFrame(wire); err != nil {
		return false
	}
	s.gov.IncTx(len(wire))
	s.gov.TouchConn(sc.id, 0, len(wire), isErr)
	s.logFrame(core.DirTX, sc.remote, fc, summary, wire, isErr)
	return true
}

func (s *Server) handleRoutingActivation(sc *serverConn, frame DoIPFrame) bool {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	gwLA := parseUint16Hex(cfg.GatewayAddr, 0x0E00)

	if len(frame.Payload) < 7 {
		nack := BuildGenericNACK(cfg.ProtoVer, HeaderNACKInvalidLength)
		return s.sendWithFaults(sc, "0x0005", sc.remote, "GEN_NACK", HeaderNACKDesc(HeaderNACKInvalidLength), nack, true)
	}
	sa := binary.BigEndian.Uint16(frame.Payload[0:2])
	actType := frame.Payload[2]

	// Check activation type
	if actType != RoutingActDefault && !(actType == RoutingActWWHOBD && cfg.AllowWWHOBD) {
		res := BuildRoutingActRes(cfg.ProtoVer, sa, gwLA, RoutingResUnsupportedTyp)
		return s.sendWithFaults(sc, "0x0005", sc.remote, "RA_RES", fmt.Sprintf("SA=0x%04X %s", sa, RoutingResDesc(RoutingResUnsupportedTyp)), res, true)
	}
	// Check optional known SA allowlist
	if cfg.RequireKnownSA && strings.TrimSpace(cfg.AllowedSAs) != "" {
		allowed := false
		for _, tok := range strings.Split(cfg.AllowedSAs, ",") {
			if parseUint16Hex(tok, 0xFFFF) == sa {
				allowed = true
				break
			}
		}
		if !allowed {
			res := BuildRoutingActRes(cfg.ProtoVer, sa, gwLA, RoutingResUnknownSA)
			return s.sendWithFaults(sc, "0x0005", sc.remote, "RA_RES", fmt.Sprintf("SA=0x%04X %s", sa, RoutingResDesc(RoutingResUnknownSA)), res, true)
		}
	}
	if sc.activated && sc.sa != sa {
		res := BuildRoutingActRes(cfg.ProtoVer, sa, gwLA, RoutingResDifferentSA)
		return s.sendWithFaults(sc, "0x0005", sc.remote, "RA_RES", fmt.Sprintf("SA=0x%04X %s", sa, RoutingResDesc(RoutingResDifferentSA)), res, true)
	}

	// Duplicate SA check with ISO 13400-2 Alive Check (0x0007 -> 0x0008)
	s.mu.RLock()
	existing := s.saConns[sa]
	s.mu.RUnlock()
	if existing != nil && existing != sc {
		ch := make(chan uint16, 1)
		existing.aliveChMu.Lock()
		existing.aliveWait = ch
		existing.aliveChMu.Unlock()
		req := BuildAliveCheckReq(cfg.ProtoVer)
		alive := false
		if err := existing.sendFrame(req); err == nil {
			s.aliveChecks.Add(1)
			s.gov.IncTx(len(req))
			s.gov.TouchConn(existing.id, 0, len(req), false)
			s.logFrame(core.DirTX, existing.remote, "ALIVE_REQ", fmt.Sprintf(core.Tr("重复 SA=0x%04X，发送存活检查 (0x0007)", "Duplicate SA=0x%04X, sending Alive Check (0x0007)"), sa), req, false)
			timer := time.NewTimer(300 * time.Millisecond)
			select {
			case respSA := <-ch:
				if respSA == sa {
					alive = true
				}
			case <-timer.C:
			}
			timer.Stop()
		}
		existing.aliveChMu.Lock()
		existing.aliveWait = nil
		existing.aliveChMu.Unlock()
		if alive {
			res := BuildRoutingActRes(cfg.ProtoVer, sa, gwLA, RoutingResSAAlreadyReg)
			return s.sendWithFaults(sc, "0x0005", sc.remote, "RA_RES", fmt.Sprintf("SA=0x%04X %s", sa, RoutingResDesc(RoutingResSAAlreadyReg)), res, true)
		}
		_ = existing.conn.Close()
		s.mu.Lock()
		if s.saConns[sa] == existing {
			delete(s.saConns, sa)
		}
		s.mu.Unlock()
	}

	s.mu.Lock()
	if !sc.activated && len(s.saConns) >= int(cfg.MaxSockets) {
		s.mu.Unlock()
		res := BuildRoutingActRes(cfg.ProtoVer, sa, gwLA, RoutingResNoFreeSocket)
		return s.sendWithFaults(sc, "0x0005", sc.remote, "RA_RES", fmt.Sprintf("SA=0x%04X %s", sa, RoutingResDesc(RoutingResNoFreeSocket)), res, true)
	}
	sc.activated = true
	sc.sa = sa
	sc.actType = actType
	s.saConns[sa] = sc
	s.mu.Unlock()

	s.gov.SetConnIdentity(sc.id, fmt.Sprintf("SA=0x%04X (type=0x%02X)", sa, actType))
	s.emitSnapshot(true)
	res := BuildRoutingActRes(cfg.ProtoVer, sa, gwLA, RoutingResActivated)
	return s.sendWithFaults(sc, "0x0005", fmt.Sprintf("0x%04X", sa), "RA_RES", fmt.Sprintf(core.Tr("SA=0x%04X 路由激活成功 (0x10)", "SA=0x%04X routing activated (0x10)"), sa), res, false)
}

func (s *Server) handleDiagMsg(sc *serverConn, frame DoIPFrame) bool {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	gwLA := parseUint16Hex(cfg.GatewayAddr, 0x0E00)

	if len(frame.Payload) < 5 {
		s.gov.IncError()
		nack := BuildGenericNACK(cfg.ProtoVer, HeaderNACKInvalidLength)
		return s.sendWithFaults(sc, "0x8001", sc.remote, "GEN_NACK", HeaderNACKDesc(HeaderNACKInvalidLength), nack, true)
	}
	sa := binary.BigEndian.Uint16(frame.Payload[0:2])
	ta := binary.BigEndian.Uint16(frame.Payload[2:4])
	uds := frame.Payload[4:]

	if !sc.activated || sa != sc.sa {
		s.negAckCount.Add(1)
		s.gov.IncError()
		nack := BuildDiagNACK(cfg.ProtoVer, gwLA, sa, DiagNACKInvalidSA)
		return s.sendWithFaults(sc, "0x8001", fmt.Sprintf("0x%04X", ta), "DIAG_NACK", fmt.Sprintf("SA=0x%04X %s", sa, DiagNACKDesc(DiagNACKInvalidSA)), nack, true)
	}
	if uint32(len(uds)) > cfg.MaxDataSize {
		s.negAckCount.Add(1)
		s.gov.IncError()
		nack := BuildDiagNACK(cfg.ProtoVer, gwLA, sa, DiagNACKTooLarge)
		return s.sendWithFaults(sc, "0x8001", fmt.Sprintf("0x%04X", ta), "DIAG_NACK", fmt.Sprintf("TA=0x%04X %s", ta, DiagNACKDesc(DiagNACKTooLarge)), nack, true)
	}

	s.mu.RLock()
	_, ecuOK := s.ecus[ta]
	s.mu.RUnlock()
	if !ecuOK {
		s.negAckCount.Add(1)
		s.gov.IncError()
		nack := BuildDiagNACK(cfg.ProtoVer, gwLA, sa, DiagNACKUnknownTA)
		return s.sendWithFaults(sc, "0x8001", fmt.Sprintf("0x%04X", ta), "DIAG_NACK", fmt.Sprintf("TA=0x%04X %s", ta, DiagNACKDesc(DiagNACKUnknownTA)), nack, true)
	}

	// Send Positive Diagnostic ACK (0x8002) first per ISO 13400-2
	s.diagCount.Add(1)
	s.posAckCount.Add(1)
	ack := BuildDiagACK(cfg.ProtoVer, ta, sa, DiagACKConfirm)
	if err := sc.sendFrame(ack); err != nil {
		return false
	}
	s.gov.IncTx(len(ack))
	s.gov.TouchConn(sc.id, 0, len(ack), false)
	s.logFrame(core.DirTX, sc.remote, "DIAG_ACK", fmt.Sprintf("DIAG ACK TA=0x%04X -> SA=0x%04X", ta, sa), ack, false)

	sid := uds[0]
	sidKey := fmt.Sprintf("0x%02X", sid)
	taKey := fmt.Sprintf("0x%04X", ta)

	// Check disabledOps & fault injection for UDS SID
	if s.gov.IsOpDisabled(sidKey) {
		resp := BuildUDSNegResp(sid, NRCServiceNotSupported)
		s.nrcCount.Add(1)
		s.gov.IncError()
		wire := BuildDiagMsg(cfg.ProtoVer, ta, sa, resp)
		return s.sendWithFaults(sc, sidKey, taKey, "DIAG", fmt.Sprintf("UDS 0x7F %s NRC=0x11", UDSSIDName(sid)), wire, true)
	}

	if fo, hit := s.gov.MatchFault(sidKey, taKey); hit {
		if fo.Delay > 0 {
			time.Sleep(fo.Delay)
		}
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			return true
		case core.FaultDisconnect:
			return false
		case core.FaultErrorCode:
			nrc := parseFaultCodeByte(fo.ErrorCode, NRCConditionsNotCorr)
			if nrc == NRCResponsePending {
				pend := BuildDiagMsg(cfg.ProtoVer, ta, sa, BuildUDSNegResp(sid, NRCResponsePending))
				if err := sc.sendFrame(pend); err != nil {
					return false
				}
				s.gov.IncTx(len(pend))
				s.gov.TouchConn(sc.id, 0, len(pend), false)
				s.logFrame(core.DirTX, sc.remote, "DIAG", fmt.Sprintf("UDS 0x7F 0x%02X NRC=0x78 (ResponsePending)", sid), pend, false)
				time.Sleep(80 * time.Millisecond)
			} else {
				s.nrcCount.Add(1)
				s.gov.IncError()
				wire := BuildDiagMsg(cfg.ProtoVer, ta, sa, BuildUDSNegResp(sid, nrc))
				if err := sc.sendFrame(wire); err != nil {
					return false
				}
				s.gov.IncTx(len(wire))
				s.gov.TouchConn(sc.id, 0, len(wire), true)
				s.logFrame(core.DirTX, sc.remote, "DIAG", fmt.Sprintf("UDS [Fault] 0x7F 0x%02X NRC=0x%02X %s", sid, nrc, UDSNRCDesc(nrc)), wire, true)
				return true
			}
		case core.FaultCorruptChecksum, core.FaultTruncate:
			resp, _ := s.execUDS(ta, uds)
			if len(resp) > 0 {
				wire := BuildDiagMsg(cfg.ProtoVer, ta, sa, resp)
				if fo.Action == core.FaultCorruptChecksum {
					wire = core.ApplyFrameFault(core.FaultCorruptChecksum, wire, 1)
				} else {
					wire = core.ApplyFrameFault(core.FaultTruncate, wire)
				}
				if err := sc.sendFrame(wire); err != nil {
					return false
				}
				s.gov.IncTx(len(wire))
				s.gov.TouchConn(sc.id, 0, len(wire), true)
				s.logFrame(core.DirTX, sc.remote, "DIAG", fmt.Sprintf("UDS [Fault:%s] TA=0x%04X", fo.Action, ta), wire, true)
			}
			return true
		}
	}

	resp, isErr := s.execUDS(ta, uds)
	s.emitSnapshot(false)
	if len(resp) == 0 {
		return true // suppressPosRspMsgIndicationBit set and response was positive
	}
	if isErr {
		s.nrcCount.Add(1)
		s.gov.IncError()
	}
	wire := BuildDiagMsg(cfg.ProtoVer, ta, sa, resp)
	summary := fmt.Sprintf("UDS %s TA=0x%04X -> SA=0x%04X", UDSSIDName(resp[0]), ta, sa)
	if isErr && len(resp) >= 3 {
		summary = fmt.Sprintf("UDS 0x7F 0x%02X NRC=0x%02X %s", resp[1], resp[2], UDSNRCDesc(resp[2]))
	}
	if err := sc.sendFrame(wire); err != nil {
		return false
	}
	s.gov.IncTx(len(wire))
	s.gov.TouchConn(sc.id, 0, len(wire), isErr)
	s.logFrame(core.DirTX, sc.remote, "DIAG", summary, wire, isErr)
	return true
}

func parseFaultCodeByte(s string, fallback uint8) uint8 {
	cleaned := strings.TrimSpace(s)
	if cleaned == "" {
		return fallback
	}
	v, err := strconv.ParseUint(cleaned, 0, 8)
	if err != nil {
		v, err = strconv.ParseUint(cleaned, 16, 8)
		if err != nil {
			return fallback
		}
	}
	return uint8(v)
}

func (s *Server) execUDS(ta uint16, req []byte) ([]byte, bool) {
	sid := req[0]
	rest := req[1:]

	s.mu.Lock()
	defer s.mu.Unlock()
	ecu, ok := s.ecus[ta]
	if !ok {
		return BuildUDSNegResp(sid, NRCRequestOutOfRange), true
	}
	// Check S3 expiry right before executing
	if ecu.session != SessionDefault && time.Since(ecu.lastActivity) > time.Duration(s.cfg.S3TimeoutMs)*time.Millisecond {
		ecu.session = SessionDefault
		ecu.secLevel = 0
		ecu.pendingSeed = make(map[uint8][]byte)
		ecu.dtcSettingOn = true
		ecu.dlActive = false
		ecu.dlBuf = nil
	}
	ecu.lastActivity = time.Now()
	p2 := s.cfg.P2ServerMs
	p2Star := s.cfg.P2StarServerMs / 10

	switch sid {
	case SIDSessionControl: // 0x10
		if len(rest) != 1 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		suppress := (rest[0] & UDSSuppressPosRspMask) != 0
		sub := rest[0] & UDSSubFuncMask
		if sub != SessionDefault && sub != SessionProgramming && sub != SessionExtended {
			return BuildUDSNegResp(sid, NRCSubFuncNotSupported), true
		}
		if sub == SessionDefault || sub != ecu.session {
			ecu.secLevel = 0
			ecu.pendingSeed = make(map[uint8][]byte)
			ecu.dlActive = false
			ecu.dlBuf = nil
			if sub == SessionDefault {
				ecu.dtcSettingOn = true
			}
		}
		ecu.session = sub
		if suppress {
			return nil, false
		}
		out := make([]byte, 6)
		out[0] = SIDSessionControl + UDSPositiveOffset
		out[1] = sub
		binary.BigEndian.PutUint16(out[2:4], p2)
		binary.BigEndian.PutUint16(out[4:6], p2Star)
		return out, false

	case SIDECUReset: // 0x11
		if len(rest) != 1 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		suppress := (rest[0] & UDSSuppressPosRspMask) != 0
		sub := rest[0] & UDSSubFuncMask
		if sub != ResetHard && sub != ResetKeyOffOn && sub != ResetSoft {
			return BuildUDSNegResp(sid, NRCSubFuncNotSupported), true
		}
		ecu.session = SessionDefault
		ecu.secLevel = 0
		ecu.pendingSeed = make(map[uint8][]byte)
		ecu.dtcSettingOn = true
		ecu.dlActive = false
		ecu.dlBuf = nil
		if suppress {
			return nil, false
		}
		return []byte{SIDECUReset + UDSPositiveOffset, sub}, false

	case SIDClearDTC: // 0x14
		if len(rest) != 3 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		group := uint32(rest[0])<<16 | uint32(rest[1])<<8 | uint32(rest[2])
		if group != 0xFFFFFF && group != 0xFFFF33 && group != 0xFFFFD0 && group != 0xFFFFFE {
			return BuildUDSNegResp(sid, NRCRequestOutOfRange), true
		}
		ecu.dtcs = nil
		return []byte{SIDClearDTC + UDSPositiveOffset}, false

	case SIDReadDTC: // 0x19
		if len(rest) < 1 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		sub := rest[0] & UDSSubFuncMask
		switch sub {
		case DTCSubCountByMask: // 0x01
			if len(rest) != 2 {
				return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
			}
			mask := rest[1]
			var count uint16
			for _, tc := range ecu.dtcs {
				if (tc.status & mask) != 0 {
					count++
				}
			}
			return []byte{SIDReadDTC + UDSPositiveOffset, DTCSubCountByMask, 0xFF, 0x01, byte(count >> 8), byte(count)}, false

		case DTCSubListByMask: // 0x02
			if len(rest) != 2 {
				return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
			}
			mask := rest[1]
			out := []byte{SIDReadDTC + UDSPositiveOffset, DTCSubListByMask, 0xFF}
			for _, tc := range ecu.dtcs {
				if (tc.status & mask) != 0 {
					out = append(out, tc.code[0], tc.code[1], tc.code[2], tc.status)
				}
			}
			return out, false

		case DTCSubSnapshotByDTC: // 0x04
			if len(rest) != 5 {
				return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
			}
			var target [3]byte
			copy(target[:], rest[1:4])
			recNo := rest[4]
			if recNo == 0 {
				recNo = 1
			}
			for _, tc := range ecu.dtcs {
				if tc.code == target {
					out := []byte{SIDReadDTC + UDSPositiveOffset, DTCSubSnapshotByDTC, tc.code[0], tc.code[1], tc.code[2], tc.status, recNo, 0x01, byte(tc.snapDID >> 8), byte(tc.snapDID)}
					out = append(out, tc.snapVal...)
					return out, false
				}
			}
			return BuildUDSNegResp(sid, NRCRequestOutOfRange), true

		case DTCSubSupportedDTC: // 0x0A
			if len(rest) != 1 {
				return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
			}
			out := []byte{SIDReadDTC + UDSPositiveOffset, DTCSubSupportedDTC, 0xFF}
			for _, tc := range ecu.dtcs {
				out = append(out, tc.code[0], tc.code[1], tc.code[2], tc.status)
			}
			return out, false

		default:
			return BuildUDSNegResp(sid, NRCSubFuncNotSupported), true
		}

	case SIDReadDID: // 0x22
		if len(rest) < 2 || len(rest)%2 != 0 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		out := []byte{SIDReadDID + UDSPositiveOffset}
		for i := 0; i < len(rest); i += 2 {
			did := binary.BigEndian.Uint16(rest[i : i+2])
			d, exists := ecu.dids[did]
			if !exists {
				return BuildUDSNegResp(sid, NRCRequestOutOfRange), true
			}
			out = append(out, rest[i], rest[i+1])
			out = append(out, d.raw...)
		}
		return out, false

	case SIDSecurityAccess: // 0x27
		if ecu.session == SessionDefault {
			return BuildUDSNegResp(sid, NRCServiceNotInSession), true
		}
		if len(rest) < 1 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		sub := rest[0]
		if sub == 0x01 || sub == 0x03 {
			if len(rest) != 1 {
				return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
			}
			level := (sub + 1) / 2
			if ecu.secLevel >= level {
				return []byte{SIDSecurityAccess + UDSPositiveOffset, sub, 0, 0, 0, 0}, false
			}
			seed := make([]byte, 4)
			_, _ = rand.Read(seed)
			if seed[0] == 0 && seed[1] == 0 && seed[2] == 0 && seed[3] == 0 {
				seed[3] = 0x5A
			}
			ecu.pendingSeed[level] = seed
			out := []byte{SIDSecurityAccess + UDSPositiveOffset, sub}
			return append(out, seed...), false
		}
		if sub == 0x02 || sub == 0x04 {
			level := sub / 2
			if len(rest) != 5 {
				return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
			}
			seed, hasSeed := ecu.pendingSeed[level]
			if !hasSeed {
				return BuildUDSNegResp(sid, NRCRequestSeqError), true
			}
			expected := ComputeSecurityKey(level, seed)
			got := rest[1:5]
			match := true
			for i := 0; i < 4; i++ {
				if expected[i] != got[i] {
					match = false
					break
				}
			}
			if !match {
				return BuildUDSNegResp(sid, NRCInvalidKey), true
			}
			delete(ecu.pendingSeed, level)
			if level > ecu.secLevel {
				ecu.secLevel = level
			}
			return []byte{SIDSecurityAccess + UDSPositiveOffset, sub}, false
		}
		return BuildUDSNegResp(sid, NRCSubFuncNotSupported), true

	case SIDWriteDID: // 0x2E
		if len(rest) < 3 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		did := binary.BigEndian.Uint16(rest[0:2])
		d, exists := ecu.dids[did]
		if !exists {
			return BuildUDSNegResp(sid, NRCRequestOutOfRange), true
		}
		if !d.writable {
			return BuildUDSNegResp(sid, NRCRequestOutOfRange), true
		}
		if d.minSess == SessionProgramming && ecu.session != SessionProgramming {
			return BuildUDSNegResp(sid, NRCServiceNotInSession), true
		}
		if d.minSess == SessionExtended && ecu.session == SessionDefault {
			return BuildUDSNegResp(sid, NRCServiceNotInSession), true
		}
		if ecu.secLevel < d.secLevel {
			return BuildUDSNegResp(sid, NRCSecurityDenied), true
		}
		d.raw = append([]byte(nil), rest[2:]...)
		return []byte{SIDWriteDID + UDSPositiveOffset, rest[0], rest[1]}, false

	case SIDRoutineControl: // 0x31
		if len(rest) < 3 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		sub := rest[0] & UDSSubFuncMask
		rid := binary.BigEndian.Uint16(rest[1:3])
		if sub != RoutineStart && sub != RoutineStop && sub != RoutineResults {
			return BuildUDSNegResp(sid, NRCSubFuncNotSupported), true
		}
		if rid != 0x0201 && rid != 0xFF00 && rid != 0xFF01 {
			return BuildUDSNegResp(sid, NRCRequestOutOfRange), true
		}
		if (rid == 0xFF00 || rid == 0xFF01) && ecu.session == SessionDefault {
			return BuildUDSNegResp(sid, NRCServiceNotInSession), true
		}
		if (rid == 0xFF00 || rid == 0xFF01) && ecu.secLevel < 1 {
			return BuildUDSNegResp(sid, NRCSecurityDenied), true
		}
		switch sub {
		case RoutineStart:
			ecu.routines[rid] = "running"
			return []byte{SIDRoutineControl + UDSPositiveOffset, sub, rest[1], rest[2], 0x00}, false
		case RoutineStop:
			ecu.routines[rid] = "stopped"
			return []byte{SIDRoutineControl + UDSPositiveOffset, sub, rest[1], rest[2], 0x01}, false
		case RoutineResults:
			res := byte(0x02) // completed OK
			if ecu.routines[rid] == "running" {
				res = 0x01
			}
			return []byte{SIDRoutineControl + UDSPositiveOffset, sub, rest[1], rest[2], res}, false
		default:
			return BuildUDSNegResp(sid, NRCSubFuncNotSupported), true
		}

	case SIDRequestDownload: // 0x34
		if ecu.session != SessionProgramming {
			return BuildUDSNegResp(sid, NRCServiceNotInSession), true
		}
		if ecu.secLevel < 1 {
			return BuildUDSNegResp(sid, NRCSecurityDenied), true
		}
		if len(rest) < 4 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		addrLen := int(rest[1] & 0x0F)
		sizeLen := int((rest[1] >> 4) & 0x0F)
		if addrLen == 0 || sizeLen == 0 || addrLen > 8 || sizeLen > 8 || len(rest) != 2+addrLen+sizeLen {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		var memAddr, memSize uint64
		for _, b := range rest[2 : 2+addrLen] {
			memAddr = (memAddr << 8) | uint64(b)
		}
		for _, b := range rest[2+addrLen : 2+addrLen+sizeLen] {
			memSize = (memSize << 8) | uint64(b)
		}
		if memSize == 0 || memSize > 1024*1024 {
			return BuildUDSNegResp(sid, NRCRequestOutOfRange), true
		}
		ecu.dlActive = true
		ecu.dlAddr = memAddr
		ecu.dlSize = memSize
		ecu.dlNextBSC = 1
		ecu.dlBuf = make([]byte, 0, memSize)
		// MaxNumberOfBlockLength = 0x0102 (258 bytes: SID+BSC+256 data)
		return []byte{SIDRequestDownload + UDSPositiveOffset, 0x20, 0x01, 0x02}, false

	case SIDTransferData: // 0x36
		if ecu.session != SessionProgramming {
			return BuildUDSNegResp(sid, NRCServiceNotInSession), true
		}
		if !ecu.dlActive {
			return BuildUDSNegResp(sid, NRCRequestSeqError), true
		}
		if len(rest) < 2 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		bsc := rest[0]
		if bsc != ecu.dlNextBSC {
			return BuildUDSNegResp(sid, NRCWrongBlockSeq), true
		}
		ecu.dlBuf = append(ecu.dlBuf, rest[1:]...)
		ecu.dlNextBSC++
		return []byte{SIDTransferData + UDSPositiveOffset, bsc}, false

	case SIDTransferExit: // 0x37
		if ecu.session != SessionProgramming {
			return BuildUDSNegResp(sid, NRCServiceNotInSession), true
		}
		if !ecu.dlActive {
			return BuildUDSNegResp(sid, NRCRequestSeqError), true
		}
		total := uint32(len(ecu.dlBuf))
		ecu.dlActive = false
		return []byte{SIDTransferExit + UDSPositiveOffset, byte(total >> 8), byte(total)}, false

	case SIDTesterPresent: // 0x3E
		if len(rest) != 1 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		suppress := (rest[0] & UDSSuppressPosRspMask) != 0
		sub := rest[0] & UDSSubFuncMask
		if sub != 0x00 {
			return BuildUDSNegResp(sid, NRCSubFuncNotSupported), true
		}
		if suppress {
			return nil, false
		}
		return []byte{SIDTesterPresent + UDSPositiveOffset, 0x00}, false

	case SIDControlDTC: // 0x85
		if ecu.session == SessionDefault {
			return BuildUDSNegResp(sid, NRCServiceNotInSession), true
		}
		if len(rest) < 1 {
			return BuildUDSNegResp(sid, NRCInvalidLengthFormat), true
		}
		suppress := (rest[0] & UDSSuppressPosRspMask) != 0
		sub := rest[0] & UDSSubFuncMask
		if sub != DTCSettingOn && sub != DTCSettingOff {
			return BuildUDSNegResp(sid, NRCSubFuncNotSupported), true
		}
		ecu.dtcSettingOn = (sub == DTCSettingOn)
		if suppress {
			return nil, false
		}
		return []byte{SIDControlDTC + UDSPositiveOffset, sub}, false

	default:
		return BuildUDSNegResp(sid, NRCServiceNotSupported), true
	}
}
