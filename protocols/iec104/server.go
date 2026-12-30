package iec104

import (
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

// SimRule periodically updates a station point to simulate live process data.
type SimRule struct {
	ID         string  `json:"id"`
	Enabled    bool    `json:"enabled"`
	CA         uint16  `json:"ca"`
	IOA        uint32  `json:"ioa"`
	Mode       string  `json:"mode"` // "sine" | "ramp" | "random" | "toggle"
	Min        float64 `json:"min"`
	Max        float64 `json:"max"`
	Step       float64 `json:"step"`
	IntervalMs int     `json:"intervalMs"`
	AutoPush   bool    `json:"autoPush"` // Push spontaneous SOE/COS frame on change
}

// ServerConfig configures the IEC 60870-5-104 server (slave / outstation).
type ServerConfig struct {
	Host               string    `json:"host"`
	Port               int       `json:"port"`
	CommonAddress      uint16    `json:"commonAddress"` // Default CA for EndOfInit & manual push
	StrictCA           bool      `json:"strictCa"`      // Reject unknown CA with COT=46
	MaxConnections     int       `json:"maxConnections"`
	K                  int       `json:"k"`
	W                  int       `json:"w"`
	T1                 int       `json:"t1"`
	T2                 int       `json:"t2"`
	T3                 int       `json:"t3"`
	SendInitEnd        bool      `json:"sendInitEnd"`       // Emit M_EI_NA_1 after STARTDT con
	UseTimeTagOnGI     bool      `json:"useTimeTagOnGi"`    // Non-standard override: emit CP56 tags during GI
	AllowIEC101Legacy  bool      `json:"allowIec101Legacy"` // Allow IEC 101-only CP24 / T104 / T106 types (default false per IEC 104)
	AppParams          AppParams `json:"appParams"`
	IPWhitelistEnabled bool      `json:"ipWhitelistEnabled"`
	IPWhitelist        []string  `json:"ipWhitelist"`
	ResponseDelayMs    int       `json:"responseDelayMs"`
	KeepAliveSec       int       `json:"keepAliveSec"`
	FileStoreDir       string                `json:"fileStoreDir"`
	AllowFileWrite     bool                  `json:"allowFileWrite"`
	SimRules           []SimRule             `json:"simRules"`
	Governance         core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		CommonAddress:      1,
		StrictCA:           true,
		MaxConnections:     16,
		K:                  12,
		W:                  8,
		T1:                 15,
		T2:                 10,
		T3:                 20,
		SendInitEnd:        true,
		UseTimeTagOnGI:     false,
		AppParams:          DefaultAppParams(),
		IPWhitelistEnabled: false,
		IPWhitelist:        []string{"127.0.0.1", "::1"},
		ResponseDelayMs:    0,
		KeepAliveSec:       30,
		FileStoreDir:       "",
		AllowFileWrite:     true,
		SimRules:           []SimRule{},
		Governance:         core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.CommonAddress == 0 {
		c.CommonAddress = 1
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 16
	}
	if c.K < 1 || c.K > 32767 {
		c.K = 12
	}
	if c.W < 1 || c.W > c.K {
		c.W = 8
		if c.W > c.K {
			c.W = c.K
		}
	}
	if c.T1 < 1 {
		c.T1 = 15
	}
	if c.T2 < 1 {
		c.T2 = 10
	}
	if c.T2 >= c.T1 && c.T1 > 1 {
		c.T2 = c.T1 - 1
	}
	if c.T3 < 1 {
		c.T3 = 20
	}
	if c.KeepAliveSec <= 0 {
		c.KeepAliveSec = 30
	}
	if c.ResponseDelayMs < 0 {
		c.ResponseDelayMs = 0
	}
	c.AppParams = c.AppParams.normalized()
	if c.IPWhitelist == nil {
		c.IPWhitelist = []string{}
	}
	if c.SimRules == nil {
		c.SimRules = []SimRule{}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ConnInfo describes an active IEC 104 client connection on the server.
type ConnInfo struct {
	ID          uint64 `json:"id"`
	RemoteAddr  string `json:"remoteAddr"`
	DataActive  bool   `json:"dataActive"`
	SendSeq     int    `json:"sendSeq"`
	RecvSeq     int    `json:"recvSeq"`
	UnackedSent int    `json:"unackedSent"`
	ConnectedAt string `json:"connectedAt"`
	LastActive  string `json:"lastActive"`
	RxFrames    uint64 `json:"rxFrames"`
	TxFrames    uint64 `json:"txFrames"`
	Errors      uint64 `json:"errors"`
}

// ServerStats tracks IEC 104 server metrics.
type ServerStats struct {
	StartedAt     string `json:"startedAt"`
	UptimeSec     int64  `json:"uptimeSec"`
	ActiveConns   int    `json:"activeConns"`
	DataActiveCnt int    `json:"dataActiveCnt"`
	TotalRx       uint64 `json:"totalRx"`
	TotalTx       uint64 `json:"totalTx"`
	RxBytes       uint64 `json:"rxBytes"`
	TxBytes       uint64 `json:"txBytes"`
	TotalSpont    uint64 `json:"totalSpont"`
	TotalErrors   uint64 `json:"totalErrors"`
	DroppedFrames uint64 `json:"droppedFrames"`
	RejectedConns uint64 `json:"rejectedConns"`
	FaultHits     uint64 `json:"faultHits"`
	LastSummary   string `json:"lastSummary,omitempty"`
	LastClockSync string `json:"lastClockSync,omitempty"`
}

type sentEntry struct {
	ackSeq int
	sentAt time.Time
}

type sboKey struct {
	ca  uint16
	ioa uint32
}

type sboEntry struct {
	typeID  uint8
	expires time.Time
}

type paramKey struct {
	ca  uint16
	ioa uint32
	kpa uint8
}

// ParamEntry tracks loaded/activated measured-value parameters (P_ME_* + P_AC_NA_1).
type ParamEntry struct {
	CA        uint16  `json:"ca"`
	IOA       uint32  `json:"ioa"`
	TypeID    uint8   `json:"typeId"`
	TypeName  string  `json:"typeName"`
	KPA       uint8   `json:"kpa"`
	QPM       uint8   `json:"qpm"`
	FloatVal  float32 `json:"floatVal"`
	IntVal    int32   `json:"intVal"`
	Active    bool    `json:"active"`
	QPA       uint8   `json:"qpa"`
	UpdatedAt string  `json:"updatedAt"`
}

type serverFileDL struct {
	nof  uint16
	data []byte
	chs  uint8
}

type serverFileUL struct {
	nof         uint16
	expectedLen uint32
	buf         []byte
}

type srvConn struct {
	id         uint64
	conn       net.Conn
	remoteAddr string
	connected  time.Time
	doneCh     chan struct{}
	asduCh     chan []byte

	writeMu sync.Mutex

	mu              sync.Mutex
	dataActive      bool
	unconfirmedStop bool
	sendSeq         int
	recvSeq         int
	unackedSent     []sentEntry
	unackedRecv     int
	t2Deadline      time.Time
	nextT3          time.Time
	testFRDeadline  time.Time
	pendingTestFR   int
	lastActive      time.Time
	selected        map[sboKey]sboEntry
	dlFile          *serverFileDL
	ulFile          *serverFileUL
	rxFrames        uint64
	txFrames        uint64
	errCount        uint64
}

func (sc *srvConn) info() ConnInfo {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return ConnInfo{
		ID:          sc.id,
		RemoteAddr:  sc.remoteAddr,
		DataActive:  sc.dataActive,
		SendSeq:     sc.sendSeq,
		RecvSeq:     sc.recvSeq,
		UnackedSent: len(sc.unackedSent),
		ConnectedAt: sc.connected.Format("15:04:05"),
		LastActive:  sc.lastActive.Format("15:04:05"),
		RxFrames:    sc.rxFrames,
		TxFrames:    sc.txFrames,
		Errors:      sc.errCount,
	}
}

func (sc *srvConn) writeRaw(raw []byte) error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	_ = sc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := sc.conn.Write(raw)
	return err
}

func (sc *srvConn) ackSent(nr int) bool {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if len(sc.unackedSent) == 0 {
		return nr == sc.sendSeq
	}
	oldestExpected := (sc.unackedSent[0].ackSeq + SeqMod - 1) % SeqMod
	if !SeqAckValid(oldestExpected, sc.sendSeq, nr) {
		return false
	}
	cut := 0
	for i, e := range sc.unackedSent {
		if SeqDistance(oldestExpected, e.ackSeq) <= SeqDistance(oldestExpected, nr) {
			cut = i + 1
		} else {
			break
		}
	}
	if cut > 0 {
		remaining := append([]sentEntry(nil), sc.unackedSent[cut:]...)
		sc.unackedSent = remaining
	}
	return true
}

func (sc *srvConn) sendU(s *Server, uFunc byte) error {
	raw := EncodeUFrame(uFunc)
	if err := sc.writeRaw(raw); err != nil {
		return err
	}
	sc.mu.Lock()
	sc.txFrames++
	sc.lastActive = time.Now()
	if uFunc == UTestFRAct {
		cfg := s.GetConfig()
		sc.testFRDeadline = time.Now().Add(time.Duration(cfg.T1) * time.Second)
		sc.pendingTestFR++
	}
	sc.mu.Unlock()
	s.totalTx.Add(1)
	s.txBytes.Add(uint64(len(raw)))
	s.gov.IncTx(len(raw))
	s.connsDirty.Store(true)
	if apdu, err := DecodeAPDU(raw); err == nil {
		s.logAPDU(core.DirTX, sc.remoteAddr, apdu)
	}
	return nil
}

func (sc *srvConn) sendS(s *Server) error {
	sc.mu.Lock()
	if sc.unackedRecv == 0 {
		sc.mu.Unlock()
		return nil
	}
	nr := sc.recvSeq
	raw := EncodeSFrame(nr)
	sc.unackedRecv = 0
	sc.t2Deadline = time.Time{}
	sc.mu.Unlock()

	if err := sc.writeRaw(raw); err != nil {
		return err
	}
	sc.mu.Lock()
	sc.txFrames++
	sc.lastActive = time.Now()
	sc.mu.Unlock()
	s.totalTx.Add(1)
	s.txBytes.Add(uint64(len(raw)))
	s.gov.IncTx(len(raw))
	s.connsDirty.Store(true)
	if apdu, err := DecodeAPDU(raw); err == nil {
		s.logAPDU(core.DirTX, sc.remoteAddr, apdu)
	}
	return nil
}

func (sc *srvConn) sendI(s *Server, asdu []byte, stopCh chan struct{}) error {
	cfg := s.GetConfig()
	deadline := time.Now().Add(time.Duration(cfg.T1) * time.Second)
	for {
		sc.mu.Lock()
		full := len(sc.unackedSent) >= cfg.K
		if !full {
			ns := sc.sendSeq
			nr := sc.recvSeq
			raw, err := EncodeIFrame(ns, nr, asdu)
			if err != nil {
				sc.mu.Unlock()
				return err
			}
			// Reserve slot before releasing mutex so sequence numbers stay strictly ordered.
			sc.writeMu.Lock()
			_ = sc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, werr := sc.conn.Write(raw)
			sc.writeMu.Unlock()
			if werr != nil {
				sc.mu.Unlock()
				return werr
			}
			nextNS := SeqNext(ns)
			sc.sendSeq = nextNS
			sc.unackedSent = append(sc.unackedSent, sentEntry{ackSeq: nextNS, sentAt: time.Now()})
			sc.unackedRecv = 0
			sc.t2Deadline = time.Time{}
			sc.txFrames++
			sc.lastActive = time.Now()
			sc.mu.Unlock()

			s.totalTx.Add(1)
			s.txBytes.Add(uint64(len(raw)))
			s.gov.IncTx(len(raw))
			s.connsDirty.Store(true)
			if apdu, derr := DecodeAPDU(raw); derr == nil {
				s.logAPDU(core.DirTX, sc.remoteAddr, apdu)
			}
			return nil
		}
		sc.mu.Unlock()

		if time.Now().After(deadline) {
			return fmt.Errorf(core.Tr("发送窗口已满 (k=%d)，等待确认超时", "Send window full (k=%d), timed out waiting for ACK"), cfg.K)
		}
		select {
		case <-sc.doneCh:
			return errors.New(core.Tr("连接已断开", "Connection closed"))
		case <-stopCh:
			return errors.New(core.Tr("服务端已停止", "Server stopped"))
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Server implements an IEC 60870-5-104 slave / outstation TCP server.
type Server struct {
	host      core.Host
	store     *PointStore
	fileStore *FileStore
	gov       *core.ServerGov

	mu          sync.RWMutex
	cfg         ServerConfig
	whitelistIP []net.IP
	whitelistNM []*net.IPNet
	running     bool
	listener    net.Listener
	listenAddr  string
	stopCh      chan struct{}
	conns       map[uint64]*srvConn
	params      map[paramKey]ParamEntry
	nextConnID  uint64
	lastSync    string
	startedAt   time.Time

	totalRx       atomic.Uint64
	totalTx       atomic.Uint64
	rxBytes       atomic.Uint64
	txBytes       atomic.Uint64
	totalSpont    atomic.Uint64
	totalErr      atomic.Uint64
	droppedFrames atomic.Uint64
	rejected      atomic.Uint64
	dataDirty     atomic.Bool
	connsDirty    atomic.Bool
	filesDirty    atomic.Bool
	paramsDirty   atomic.Bool
	wg            sync.WaitGroup
}

func NewServer(host core.Host, store *PointStore) *Server {
	s := &Server{
		host:      host,
		store:     store,
		fileStore: NewFileStore(""),
		gov:       core.NewServerGov(core.DefaultGovernanceConfig()),
		conns:     make(map[uint64]*srvConn),
		params:    make(map[paramKey]ParamEntry),
	}
	s.ApplyConfig(DefaultServerConfig())
	return s
}

func (s *Server) ListParams() []ParamEntry {
	s.mu.RLock()
	out := make([]ParamEntry, 0, len(s.params))
	for _, p := range s.params {
		out = append(out, p)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].CA != out[j].CA {
			return out[i].CA < out[j].CA
		}
		if out[i].IOA != out[j].IOA {
			return out[i].IOA < out[j].IOA
		}
		return out[i].KPA < out[j].KPA
	})
	return out
}

func isBroadcastCA(ca uint16, p AppParams) bool {
	if p.normalized().SizeCA == 1 {
		return ca == 0xFF
	}
	return ca == 0xFFFF
}

func (s *Server) FileStore() *FileStore {
	return s.fileStore
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.IPWhitelist = append([]string(nil), s.cfg.IPWhitelist...)
	cp.SimRules = append([]SimRule(nil), s.cfg.SimRules...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	var ips []net.IP
	var nets []*net.IPNet
	for _, entry := range cfg.IPWhitelist {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if _, cidr, err := net.ParseCIDR(e); err == nil {
			nets = append(nets, cidr)
		} else if ip := net.ParseIP(e); ip != nil {
			ips = append(ips, ip)
		}
	}
	s.mu.Lock()
	s.cfg = cfg
	s.whitelistIP = ips
	s.whitelistNM = nets
	s.mu.Unlock()
	if s.gov != nil {
		s.gov.SetConfig(cfg.Governance)
	}
	if strings.TrimSpace(cfg.FileStoreDir) != "" {
		if err := s.fileStore.SetRootDir(cfg.FileStoreDir); err != nil {
			s.logSys(core.Tr("设置 IEC 104 文件目录失败: ", "Failed to set IEC 104 file directory: ")+err.Error(), true)
		}
	}
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) ResetStats() {
	s.totalRx.Store(0)
	s.totalTx.Store(0)
	s.rxBytes.Store(0)
	s.txBytes.Store(0)
	s.totalSpont.Store(0)
	s.totalErr.Store(0)
	s.droppedFrames.Store(0)
	s.rejected.Store(0)
	if s.gov != nil {
		s.gov.ResetStats()
	}
	s.mu.RLock()
	for _, sc := range s.conns {
		sc.mu.Lock()
		sc.rxFrames = 0
		sc.txFrames = 0
		sc.errCount = 0
		sc.mu.Unlock()
	}
	s.mu.RUnlock()
	s.connsDirty.Store(true)
	s.emitConns()
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	active := len(s.conns)
	da := 0
	for _, sc := range s.conns {
		sc.mu.Lock()
		if sc.dataActive {
			da++
		}
		sc.mu.Unlock()
	}
	lastSync := s.lastSync
	startedAt := s.startedAt
	s.mu.RUnlock()
	var gs core.ServerGovStats
	if s.gov != nil {
		gs, _ = s.gov.Snapshot(false)
	}
	startedStr := ""
	var uptime int64
	if !startedAt.IsZero() {
		startedStr = startedAt.Format("15:04:05")
		uptime = int64(time.Since(startedAt).Seconds())
		if uptime < 0 {
			uptime = 0
		}
	}
	return ServerStats{
		StartedAt:     startedStr,
		UptimeSec:     uptime,
		ActiveConns:   active,
		DataActiveCnt: da,
		TotalRx:       s.totalRx.Load(),
		TotalTx:       s.totalTx.Load(),
		RxBytes:       s.rxBytes.Load(),
		TxBytes:       s.txBytes.Load(),
		TotalSpont:    s.totalSpont.Load(),
		TotalErrors:   s.totalErr.Load(),
		DroppedFrames: s.droppedFrames.Load(),
		RejectedConns: s.rejected.Load(),
		FaultHits:     gs.FaultHits,
		LastSummary:   gs.LastSummary,
		LastClockSync: lastSync,
	}
}

func (s *Server) ListConns() []ConnInfo {
	s.mu.RLock()
	out := make([]ConnInfo, 0, len(s.conns))
	for _, sc := range s.conns {
		out = append(out, sc.info())
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) DisconnectConn(id uint64) bool {
	s.mu.RLock()
	sc, ok := s.conns[id]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	_ = sc.conn.Close()
	return true
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("IEC 104 服务端已在运行", "IEC 104 server is already running"))
	}
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("监听 %s 失败: %w", "Failed to listen on %s: %w"), addr, err)
	}
	s.listener = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = make(chan struct{})
	s.running = true
	s.startedAt = time.Now()
	s.totalRx.Store(0)
	s.totalTx.Store(0)
	s.rxBytes.Store(0)
	s.txBytes.Store(0)
	s.totalSpont.Store(0)
	s.totalErr.Store(0)
	s.droppedFrames.Store(0)
	s.rejected.Store(0)
	if s.gov != nil {
		s.gov.ResetStats()
		s.gov.MarkStarted()
	}
	stopCh := s.stopCh
	s.mu.Unlock()

	s.logSys(fmt.Sprintf(core.Tr("IEC 104 服务端启动，监听 %s (CA=%d, k=%d, w=%d)", "IEC 104 server started, listening on %s (CA=%d, k=%d, w=%d)"), s.listenAddr, cfg.CommonAddress, cfg.K, cfg.W), false)
	s.wg.Add(3)
	go s.acceptLoop(ln, stopCh)
	go s.simLoop(stopCh)
	go s.notifyLoop(stopCh)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.listener
	s.listener = nil
	close(s.stopCh)
	conns := make([]*srvConn, 0, len(s.conns))
	for _, sc := range s.conns {
		conns = append(conns, sc)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, sc := range conns {
		_ = sc.conn.Close()
	}
	s.wg.Wait()
	s.mu.Lock()
	s.startedAt = time.Time{}
	s.mu.Unlock()
	if s.gov != nil {
		s.gov.MarkStopped()
	}
	s.logSys(core.Tr("IEC 104 服务端已停止", "IEC 104 server stopped"), false)
	s.emitConns()
	return nil
}

// PushPointSpontaneous sends a spontaneous (COT=3) I-frame for a point to all STARTDT-active clients.
func (s *Server) PushPointSpontaneous(ca uint16, ioa uint32, withTime bool) (int, error) {
	mode := "none"
	if withTime {
		mode = "cp56"
	}
	return s.PushPointWithMode(ca, ioa, mode)
}

// PushPointWithMode sends a spontaneous (COT=3) I-frame using timestamp mode "none" | "cp24" | "cp56" | "nd".
func (s *Server) PushPointWithMode(ca uint16, ioa uint32, mode string) (int, error) {
	p, ok := s.store.Get(ca, ioa)
	if !ok {
		return 0, fmt.Errorf(core.Tr("点位 CA=%d IOA=%d 不存在", "Point CA=%d IOA=%d not found"), ca, ioa)
	}
	cfg := s.GetConfig()
	if mode == "cp24" && !cfg.AllowIEC101Legacy {
		return 0, errors.New(core.Tr("IEC 60870-5-104 规范禁止 CP24Time2a 短时标；如需测试请在服务配置中开启“兼容 IEC 101 遗留类型”", "IEC 60870-5-104 forbids CP24Time2a short timestamps; enable \"Allow IEC 101 legacy types\" in server config to test"))
	}
	rawASDU, err := EncodeASDU(ASDU{
		TypeID:  p.monitorTypeIDForMode(mode),
		COT:     COTSpontaneous,
		OA:      cfg.AppParams.OA,
		CA:      p.CA,
		Objects: []InfoObject{p.toInfoObjectForMode(mode)},
	}, cfg.AppParams)
	if err != nil {
		return 0, err
	}
	return s.broadcastASDU(rawASDU, true), nil
}

// PushCustomASDU encodes and broadcasts a user-constructed ASDU (monitor/protection/init) to all active clients.
func (s *Server) PushCustomASDU(ca uint16, typeID uint8, cot uint8, obj InfoObject) (int, error) {
	cfg := s.GetConfig()
	if ca == 0 {
		ca = cfg.CommonAddress
	}
	if cot == 0 {
		if typeID == M_EI_NA_1 {
			cot = COTInitialized
		} else {
			cot = COTSpontaneous
		}
	}
	if obj.HasTime && obj.TimeMs <= 0 {
		obj.TimeMs = time.Now().UnixMilli()
	}
	if !cfg.AllowIEC101Legacy && typeIDTimeMode(typeID) == "cp24" {
		return 0, fmt.Errorf(core.Tr("IEC 60870-5-104 规范禁止 T%d (CP24Time2a)；如需测试请在服务配置中开启“兼容 IEC 101 遗留类型”", "IEC 60870-5-104 forbids T%d (CP24Time2a); enable \"Allow IEC 101 legacy types\" in server config to test"), typeID)
	}
	rawASDU, err := EncodeASDU(ASDU{
		TypeID:  typeID,
		COT:     cot,
		OA:      cfg.AppParams.OA,
		CA:      ca,
		Objects: []InfoObject{obj},
	}, cfg.AppParams)
	if err != nil {
		return 0, err
	}
	return s.broadcastASDU(rawASDU, cot == COTSpontaneous), nil
}

func (s *Server) broadcastASDU(rawASDU []byte, countSpont bool) int {
	s.mu.RLock()
	stopCh := s.stopCh
	targets := make([]*srvConn, 0, len(s.conns))
	for _, sc := range s.conns {
		sc.mu.Lock()
		active := sc.dataActive
		sc.mu.Unlock()
		if active {
			targets = append(targets, sc)
		}
	}
	s.mu.RUnlock()

	sent := 0
	for _, sc := range targets {
		if err := sc.sendI(s, rawASDU, stopCh); err != nil {
			s.logSys(fmt.Sprintf(core.Tr("突发上送失败 (%s): %v", "Spontaneous push failed (%s): %v"), sc.remoteAddr, err), true)
			continue
		}
		if countSpont {
			s.totalSpont.Add(1)
		}
		sent++
	}
	return sent
}

func (s *Server) isIPAllowed(remoteAddr string) bool {
	s.mu.RLock()
	enabled := s.cfg.IPWhitelistEnabled
	ips := s.whitelistIP
	nets := s.whitelistNM
	s.mu.RUnlock()
	if !enabled {
		return true
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, a := range ips {
		if a.Equal(ip) {
			return true
		}
	}
	for _, cidr := range nets {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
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
			s.mu.Lock()
			s.running = false
			s.mu.Unlock()
			s.host.NotifyStopped(core.Tr("监听异常: ", "Listener error: ") + err.Error())
			return
		}
		remote := conn.RemoteAddr().String()
		if !s.isIPAllowed(remote) {
			s.rejected.Add(1)
			s.logSys(fmt.Sprintf(core.Tr("拒绝未授权 IP: %s", "Rejected unauthorized IP: %s"), remote), true)
			_ = conn.Close()
			continue
		}
		cfg := s.GetConfig()
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(time.Duration(cfg.KeepAliveSec) * time.Second)
		}

		now := time.Now()
		var evicted *srvConn
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		if len(s.conns) >= cfg.MaxConnections {
			for _, ex := range s.conns {
				ex.mu.Lock()
				last := ex.lastActive
				ex.mu.Unlock()
				if evicted == nil {
					evicted = ex
					continue
				}
				evicted.mu.Lock()
				evLast := evicted.lastActive
				evicted.mu.Unlock()
				if last.Before(evLast) {
					evicted = ex
				}
			}
			if evicted != nil {
				delete(s.conns, evicted.id)
			}
		}
		s.nextConnID++
		sc := &srvConn{
			id:         s.nextConnID,
			conn:       conn,
			remoteAddr: remote,
			connected:  now,
			lastActive: now,
			doneCh:     make(chan struct{}),
			asduCh:     make(chan []byte, 64),
			nextT3:     now.Add(time.Duration(cfg.T3) * time.Second),
			selected:   make(map[sboKey]sboEntry),
		}
		s.conns[sc.id] = sc
		s.mu.Unlock()

		if evicted != nil {
			s.logSys(fmt.Sprintf(core.Tr("连接数达上限(%d)，关闭最老连接: %s", "Max connections (%d) reached, closing oldest: %s"), cfg.MaxConnections, evicted.remoteAddr), false)
			_ = evicted.conn.Close()
		}
		s.logSys(fmt.Sprintf(core.Tr("主站 TCP 已连接: %s (ID=%d)", "Master TCP connected: %s (ID=%d)"), remote, sc.id), false)
		s.connsDirty.Store(true)

		s.wg.Add(1)
		go s.serveConn(sc, stopCh)
	}
}

func (s *Server) serveConn(sc *srvConn, stopCh chan struct{}) {
	var innerWG sync.WaitGroup
	innerWG.Add(2)
	go s.timerLoop(sc, stopCh, &innerWG)
	go s.asduWorker(sc, stopCh, &innerWG)

	defer func() {
		close(sc.doneCh)
		_ = sc.conn.Close()
		innerWG.Wait()
		s.mu.Lock()
		if cur, ok := s.conns[sc.id]; ok && cur == sc {
			delete(s.conns, sc.id)
		}
		s.mu.Unlock()
		s.connsDirty.Store(true)
		s.logSys(fmt.Sprintf(core.Tr("主站已断开: %s (ID=%d)", "Master disconnected: %s (ID=%d)"), sc.remoteAddr, sc.id), false)
		s.wg.Done()
	}()

	for {
		apdu, err := ReadAPDU(sc.conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.logSys(fmt.Sprintf(core.Tr("读取错误 (%s): %v", "Read error (%s): %v"), sc.remoteAddr, err), true)
			}
			return
		}
		cfg := s.GetConfig()
		now := time.Now()
		sc.mu.Lock()
		sc.rxFrames++
		sc.lastActive = now
		sc.nextT3 = now.Add(time.Duration(cfg.T3) * time.Second)
		sc.mu.Unlock()
		s.totalRx.Add(1)
		s.rxBytes.Add(uint64(len(apdu.Raw)))
		if s.gov != nil {
			s.gov.IncRx(len(apdu.Raw))
		}
		s.connsDirty.Store(true)
		s.logAPDU(core.DirRX, sc.remoteAddr, apdu)

		switch apdu.Format {
		case FrameU:
			switch apdu.UFunc {
			case UStartDTAct:
				sc.mu.Lock()
				wasActive := sc.dataActive
				sc.dataActive = true
				sc.unconfirmedStop = false
				sc.mu.Unlock()
				if err := sc.sendU(s, UStartDTCon); err != nil {
					return
				}
				if !wasActive && cfg.SendInitEnd {
					ei, _ := EncodeASDU(ASDU{
						TypeID:  M_EI_NA_1,
						COT:     COTInitialized,
						OA:      cfg.AppParams.OA,
						CA:      cfg.CommonAddress,
						Objects: []InfoObject{{IOA: 0, Qualifier: 0}},
					}, cfg.AppParams)
					_ = sc.sendI(s, ei, stopCh)
				}

			case UStopDTAct:
				_ = sc.sendS(s)
				sc.mu.Lock()
				sc.dataActive = false
				hasUnacked := len(sc.unackedSent) > 0
				sc.unconfirmedStop = hasUnacked
				sc.mu.Unlock()
				if !hasUnacked {
					if err := sc.sendU(s, UStopDTCon); err != nil {
						return
					}
				}

			case UTestFRAct:
				if err := sc.sendU(s, UTestFRCon); err != nil {
					return
				}

			case UTestFRCon:
				sc.mu.Lock()
				sc.testFRDeadline = time.Time{}
				sc.pendingTestFR = 0
				sc.mu.Unlock()
			}

		case FrameS:
			if !sc.ackSent(apdu.RecvNo) {
				s.totalErr.Add(1)
				sc.mu.Lock()
				sc.errCount++
				sc.mu.Unlock()
				s.logSys(fmt.Sprintf(core.Tr("S 帧确认序号非法 N(R)=%d (%s)", "Invalid S-frame ACK N(R)=%d (%s)"), apdu.RecvNo, sc.remoteAddr), true)
				return
			}
			sc.mu.Lock()
			sendStopCon := false
			if sc.unconfirmedStop && len(sc.unackedSent) == 0 {
				sc.unconfirmedStop = false
				sendStopCon = true
			} else if !sc.dataActive && !sc.unconfirmedStop {
				sc.errCount++
				sc.mu.Unlock()
				s.totalErr.Add(1)
				s.logSys(fmt.Sprintf(core.Tr("未激活状态收到 S 帧，断开连接 (%s)", "Received S-frame while inactive; closing connection (%s)"), sc.remoteAddr), true)
				return
			}
			sc.mu.Unlock()
			if sendStopCon {
				if err := sc.sendU(s, UStopDTCon); err != nil {
					return
				}
			}

		case FrameI:
			sc.mu.Lock()
			active := sc.dataActive
			sc.mu.Unlock()
			if !active {
				s.totalErr.Add(1)
				sc.mu.Lock()
				sc.errCount++
				sc.mu.Unlock()
				s.logSys(fmt.Sprintf(core.Tr("未激活(STOPPED)状态收到 I 帧，按 IEC 104 规范断开 (%s)", "Received I-frame in STOPPED state; closing per IEC 104 (%s)"), sc.remoteAddr), true)
				return
			}
			if !sc.ackSent(apdu.RecvNo) {
				s.totalErr.Add(1)
				sc.mu.Lock()
				sc.errCount++
				sc.mu.Unlock()
				s.logSys(fmt.Sprintf(core.Tr("I 帧 N(R)=%d 非法 (%s)", "Invalid I-frame N(R)=%d (%s)"), apdu.RecvNo, sc.remoteAddr), true)
				return
			}
			sc.mu.Lock()
			expected := sc.recvSeq
			if apdu.SendNo != expected {
				sc.errCount++
				sc.mu.Unlock()
				s.totalErr.Add(1)
				s.logSys(fmt.Sprintf(core.Tr("I 帧序号失步: 期望 N(S)=%d, 收到 %d (%s)", "I-frame sequence mismatch: expected N(S)=%d, got %d (%s)"), expected, apdu.SendNo, sc.remoteAddr), true)
				return
			}
			sc.recvSeq = SeqNext(expected)
			sc.unackedRecv++
			needAck := sc.unackedRecv >= cfg.W
			if sc.t2Deadline.IsZero() && !needAck {
				sc.t2Deadline = time.Now().Add(time.Duration(cfg.T2) * time.Second)
			}
			sc.mu.Unlock()
			if needAck {
				_ = sc.sendS(s)
			}
			if len(apdu.ASDU) > 0 {
				select {
				case sc.asduCh <- apdu.ASDU:
				case <-sc.doneCh:
					return
				case <-stopCh:
					return
				}
			}
		}
	}
}

func (s *Server) timerLoop(sc *srvConn, stopCh chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-sc.doneCh:
			return
		case <-stopCh:
			return
		case now := <-ticker.C:
			cfg := s.GetConfig()
			var needS, needTest, closeConn bool
			var reason string
			sc.mu.Lock()
			if !sc.t2Deadline.IsZero() && now.After(sc.t2Deadline) {
				needS = true
			}
			if !sc.testFRDeadline.IsZero() && now.After(sc.testFRDeadline) {
				closeConn = true
				reason = core.Tr("t1 超时: 未收到 TESTFR con", "t1 timeout: TESTFR con not received")
			} else if len(sc.unackedSent) > 0 && now.Sub(sc.unackedSent[0].sentAt) >= time.Duration(cfg.T1)*time.Second {
				closeConn = true
				reason = core.Tr("t1 超时: I 帧未收到确认", "t1 timeout: I-frame ACK not received")
			} else if now.After(sc.nextT3) {
				if sc.pendingTestFR >= 3 {
					closeConn = true
					reason = core.Tr("TESTFR 连续无响应", "TESTFR consecutive no response")
				} else {
					needTest = true
					sc.nextT3 = now.Add(time.Duration(cfg.T3) * time.Second)
				}
			}
			sc.mu.Unlock()
			if closeConn {
				s.logSys(fmt.Sprintf("%s (%s)", reason, sc.remoteAddr), true)
				_ = sc.conn.Close()
				return
			}
			if needS {
				_ = sc.sendS(s)
			}
			if needTest {
				if err := sc.sendU(s, UTestFRAct); err != nil {
					return
				}
			}
		}
	}
}

func (s *Server) asduWorker(sc *srvConn, stopCh chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	for {
		select {
		case <-sc.doneCh:
			return
		case <-stopCh:
			return
		case raw := <-sc.asduCh:
			cfg := s.GetConfig()
			delayMs := cfg.ResponseDelayMs
			if delayMs <= 0 {
				delayMs = cfg.Governance.ResponseDelayMs
			}
			if delayMs > 0 {
				t := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
				select {
				case <-t.C:
				case <-sc.doneCh:
					t.Stop()
					return
				case <-stopCh:
					t.Stop()
					return
				}
			}
			s.handleASDU(sc, raw, cfg, stopCh)
		}
	}
}

func (s *Server) handleASDU(sc *srvConn, raw []byte, cfg ServerConfig, stopCh chan struct{}) {
	asdu, err := DecodeASDU(raw, cfg.AppParams)
	if err != nil {
		s.totalErr.Add(1)
		s.logSys(fmt.Sprintf(core.Tr("ASDU 解析失败: %v", "ASDU decode failed: %v"), err), true)
		return
	}
	sendConfirm := func(cot uint8, neg bool, obj InfoObject) {
		b, e := EncodeASDU(ASDU{
			TypeID:   asdu.TypeID,
			COT:      cot,
			Negative: neg,
			OA:       asdu.OA,
			CA:       asdu.CA,
			Objects:  []InfoObject{obj},
		}, cfg.AppParams)
		if e == nil {
			_ = sc.sendI(s, b, stopCh)
		}
	}
	var firstObj InfoObject
	if len(asdu.Objects) > 0 {
		firstObj = asdu.Objects[0]
	}

	if s.gov != nil {
		opT := fmt.Sprintf("T%d", asdu.TypeID)
		opN := fmt.Sprintf("%d", asdu.TypeID)
		targetKey := fmt.Sprintf("%d:%d", asdu.CA, firstObj.IOA)
		if s.gov.IsOpDisabled(opT) || s.gov.IsOpDisabled(opN) {
			s.droppedFrames.Add(1)
			s.totalErr.Add(1)
			s.gov.IncDropped()
			s.logSys(fmt.Sprintf(core.Tr("已禁用 TypeID %s，返回否定确认 COT=44 (%s)", "TypeID %s is disabled; returning negative confirm COT=44 (%s)"), opT, sc.remoteAddr), true)
			sendConfirm(COTUnknownTypeID, true, firstObj)
			return
		}
		fault, matched := s.gov.MatchFault(opT, targetKey)
		if !matched {
			fault, matched = s.gov.MatchFault(opN, targetKey)
		}
		if matched {
			switch fault.Action {
			case core.FaultDrop:
				s.droppedFrames.Add(1)
				s.gov.IncDropped()
				s.logSys(fmt.Sprintf(core.Tr("异常注入[静默丢包] 命中 %s %s (%s)", "Fault injection [drop] hit %s %s (%s)"), opT, targetKey, sc.remoteAddr), true)
				return
			case core.FaultDelay:
				if fault.Delay > 0 {
					t := time.NewTimer(fault.Delay)
					select {
					case <-t.C:
					case <-sc.doneCh:
						t.Stop()
						return
					case <-stopCh:
						t.Stop()
						return
					}
				}
			case core.FaultDisconnect:
				s.droppedFrames.Add(1)
				s.gov.IncDropped()
				s.logSys(fmt.Sprintf(core.Tr("异常注入[断开连接] 命中 %s %s (%s)", "Fault injection [disconnect] hit %s %s (%s)"), opT, targetKey, sc.remoteAddr), true)
				_ = sc.conn.Close()
				return
			case core.FaultErrorCode:
				cot := uint8(COTUnknownIOA)
				if v, perr := strconv.ParseUint(strings.TrimSpace(fault.ErrorCode), 0, 8); perr == nil && v > 0 && v < 64 {
					cot = uint8(v)
				}
				s.totalErr.Add(1)
				s.logSys(fmt.Sprintf(core.Tr("异常注入[返回错误码] 命中 %s -> COT=%d 否定确认 (%s)", "Fault injection [error_code] hit %s -> COT=%d negative confirm (%s)"), opT, cot, sc.remoteAddr), true)
				sendConfirm(cot, true, firstObj)
				return
			case core.FaultCorruptChecksum, core.FaultTruncate:
				b, e := EncodeASDU(ASDU{
					TypeID:   asdu.TypeID,
					COT:      COTActivationCon,
					Negative: false,
					OA:       asdu.OA,
					CA:       asdu.CA,
					Objects:  []InfoObject{firstObj},
				}, cfg.AppParams)
				if e == nil {
					sc.mu.Lock()
					ns, nr := sc.sendSeq, sc.recvSeq
					sc.mu.Unlock()
					if rawFrame, ferr := EncodeIFrame(ns, nr, b); ferr == nil {
						mut := core.ApplyFrameFault(fault.Action, rawFrame)
						_ = sc.writeRaw(mut)
						s.totalTx.Add(1)
						s.txBytes.Add(uint64(len(mut)))
						s.gov.IncTx(len(mut))
						s.logSys(fmt.Sprintf(core.Tr("异常注入[%s] 命中 %s (%s)", "Fault injection [%s] hit %s (%s)"), fault.Action, opT, sc.remoteAddr), true)
						return
					}
				}
			}
		}
	}

	bcast := isBroadcastCA(asdu.CA, cfg.AppParams)
	if cfg.StrictCA && !bcast && !s.store.HasCA(asdu.CA) && asdu.CA != cfg.CommonAddress {
		s.totalErr.Add(1)
		sendConfirm(COTUnknownCA, true, firstObj)
		return
	}

	requireIOAZero := func() bool {
		if firstObj.IOA != 0 {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownIOA, true, firstObj)
			return false
		}
		return true
	}
	rejectBroadcast := func() bool {
		if bcast {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownCA, true, firstObj)
			return true
		}
		return false
	}

	switch asdu.TypeID {
	case C_IC_NA_1:
		if asdu.COT != COTActivation && asdu.COT != COTDeactivation {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownCOT, true, firstObj)
			return
		}
		if !requireIOAZero() {
			return
		}
		if asdu.COT == COTDeactivation {
			sendConfirm(COTDeactCon, false, firstObj)
			return
		}
		qoi := firstObj.Qualifier
		if qoi < 20 || qoi > 36 {
			s.totalErr.Add(1)
			sendConfirm(COTActivationCon, true, firstObj)
			return
		}
		sendConfirm(COTActivationCon, false, InfoObject{IOA: 0, Qualifier: qoi})
		pts := s.store.ListByCA(asdu.CA)
		groups := make(map[uint8][]InfoObject)
		var order []uint8
		for _, p := range pts {
			if !p.isGIEligible() {
				continue // counters answered by C_CI_NA_1; protection events are SOE-only
			}
			if qoi >= 21 && p.Group != qoi-20 {
				continue
			}
			// Per IEC 60870-5-104 Interoperability pp. 10-11, station/group GI (COT=20..36)
			// must only transmit non-time-tagged types (T1,3,5,7,9,11,13,20,21) unless non-standard override is enabled.
			mode := "none"
			if p.DefaultTypeID == M_ME_ND_1 {
				mode = "nd"
			}
			if cfg.UseTimeTagOnGI {
				mode = "cp56"
			}
			tid := p.monitorTypeIDForMode(mode)
			if _, ok := groups[tid]; !ok {
				order = append(order, tid)
			}
			groups[tid] = append(groups[tid], p.toInfoObjectForMode(mode))
		}
		for _, tid := range order {
			frames, perr := PackASDUs(tid, qoi, asdu.CA, cfg.AppParams, groups[tid])
			if perr != nil {
				continue
			}
			for _, f := range frames {
				if err := sc.sendI(s, f, stopCh); err != nil {
					return
				}
			}
		}
		sendConfirm(COTActTerm, false, InfoObject{IOA: 0, Qualifier: qoi})

	case C_CI_NA_1:
		if asdu.COT != COTActivation && asdu.COT != COTDeactivation {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownCOT, true, firstObj)
			return
		}
		if !requireIOAZero() {
			return
		}
		if asdu.COT == COTDeactivation {
			sendConfirm(COTDeactCon, false, firstObj)
			return
		}
		rqt := firstObj.Qualifier & 0x3F
		frz := (firstObj.Qualifier >> 6) & 0x03
		if rqt < 1 || rqt > 5 {
			s.totalErr.Add(1)
			sendConfirm(COTActivationCon, true, firstObj)
			return
		}
		respCOT := uint8(COTCounterGI) // rqt==5
		if rqt <= 4 {
			respCOT = uint8(37 + rqt) // 38..41
		}
		sendConfirm(COTActivationCon, false, firstObj)
		pts := s.store.ListByCA(asdu.CA)
		groups := make(map[uint8][]InfoObject)
		var order []uint8
		var resetKeys []pointKey
		for _, p := range pts {
			if p.Kind != "it" {
				continue
			}
			if rqt <= 4 && p.Group != rqt {
				continue
			}
			if frz != 3 { // frz==3 is reset-only
				mode := "default"
				if cfg.UseTimeTagOnGI {
					mode = "cp56"
				} else if !cfg.AllowIEC101Legacy && p.DefaultTypeID == M_IT_TA_1 {
					mode = "none"
				}
				tid := p.monitorTypeIDForMode(mode)
				if _, ok := groups[tid]; !ok {
					order = append(order, tid)
				}
				groups[tid] = append(groups[tid], p.toInfoObjectForMode(mode))
			}
			if frz == 2 || frz == 3 {
				resetKeys = append(resetKeys, pointKey{ca: p.CA, ioa: p.IOA})
			}
		}
		for _, tid := range order {
			frames, _ := PackASDUs(tid, respCOT, asdu.CA, cfg.AppParams, groups[tid])
			for _, f := range frames {
				if err := sc.sendI(s, f, stopCh); err != nil {
					return
				}
			}
		}
		if len(resetKeys) > 0 {
			for _, rk := range resetKeys {
				s.store.UpdateValue(rk.ca, rk.ioa, func(pt *PointEntry) {
					pt.IntVal = 0
				})
			}
			s.dataDirty.Store(true)
		}
		sendConfirm(COTActTerm, false, firstObj)

	case C_CS_NA_1:
		if asdu.COT != COTActivation {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownCOT, true, firstObj)
			return
		}
		if !requireIOAZero() {
			return
		}
		if firstObj.HasTime {
			s.mu.Lock()
			s.lastSync = firstObj.TimeText
			s.mu.Unlock()
			s.connsDirty.Store(true)
			s.logSys(fmt.Sprintf(core.Tr("收到时钟同步: %s (%s)", "Received clock sync: %s (%s)"), firstObj.TimeText, sc.remoteAddr), false)
		}
		sendConfirm(COTActivationCon, false, firstObj)

	case C_RD_NA_1:
		if rejectBroadcast() {
			return
		}
		if asdu.COT != COTRequest {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownCOT, true, firstObj)
			return
		}
		p, ok := s.store.Get(asdu.CA, firstObj.IOA)
		if !ok {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownIOA, true, firstObj)
			return
		}
		// Per IEC 60870-5-104 Interoperability pp. 10-11, counters (M_IT_*) and protection events (M_EP_*)
		// do not permit COT=5 (read request).
		if !p.isGIEligible() {
			s.totalErr.Add(1)
			sendConfirm(COTActivationCon, true, firstObj)
			return
		}
		mode := "none"
		if p.DefaultTypeID == M_ME_ND_1 {
			mode = "nd"
		}
		b, err := EncodeASDU(ASDU{
			TypeID:  p.monitorTypeIDForMode(mode),
			COT:     COTRequest,
			OA:      asdu.OA,
			CA:      p.CA,
			Objects: []InfoObject{p.toInfoObjectForMode(mode)},
		}, cfg.AppParams)
		if err == nil {
			_ = sc.sendI(s, b, stopCh)
		}

	case C_TS_NA_1:
		if !cfg.AllowIEC101Legacy {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownTypeID, true, firstObj)
			return
		}
		if rejectBroadcast() {
			return
		}
		if asdu.COT != COTActivation {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownCOT, true, firstObj)
			return
		}
		if !requireIOAZero() {
			return
		}
		sendConfirm(COTActivationCon, false, firstObj)

	case C_TS_TA_1:
		if rejectBroadcast() {
			return
		}
		if asdu.COT != COTActivation {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownCOT, true, firstObj)
			return
		}
		if !requireIOAZero() {
			return
		}
		sendConfirm(COTActivationCon, false, firstObj)

	case C_RP_NA_1:
		if asdu.COT != COTActivation {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownCOT, true, firstObj)
			return
		}
		if !requireIOAZero() {
			return
		}
		if firstObj.Qualifier != 1 && firstObj.Qualifier != 2 {
			s.totalErr.Add(1)
			sendConfirm(COTActivationCon, true, firstObj)
			return
		}
		sendConfirm(COTActivationCon, false, firstObj)
		s.logSys(fmt.Sprintf(core.Tr("收到复位进程命令 QRP=%d (%s)", "Received reset process command QRP=%d (%s)"), firstObj.Qualifier, sc.remoteAddr), false)

	case C_SC_NA_1, C_SC_TA_1, C_DC_NA_1, C_DC_TA_1, C_RC_NA_1, C_RC_TA_1,
		C_SE_NA_1, C_SE_TA_1, C_SE_NB_1, C_SE_TB_1, C_SE_NC_1, C_SE_TC_1,
		C_BO_NA_1, C_BO_TA_1:
		if rejectBroadcast() {
			return
		}
		s.handleControl(sc, asdu, firstObj, cfg, stopCh)

	case C_CD_NA_1:
		if !cfg.AllowIEC101Legacy {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownTypeID, true, firstObj)
			return
		}
		if rejectBroadcast() {
			return
		}
		if asdu.COT != COTActivation && asdu.COT != COTSpontaneous {
			s.totalErr.Add(1)
			sendConfirm(COTUnknownCOT, true, firstObj)
			return
		}
		if !requireIOAZero() {
			return
		}
		if asdu.COT == COTActivation {
			sendConfirm(COTActivationCon, false, firstObj)
		}

	case P_ME_NA_1, P_ME_NB_1, P_ME_NC_1, P_AC_NA_1:
		if rejectBroadcast() {
			return
		}
		s.handleParamASDU(sc, asdu, firstObj, cfg, stopCh)

	case F_SC_NA_1, F_SC_NB_1, F_AF_NA_1, F_FR_NA_1, F_SR_NA_1, F_SG_NA_1, F_LS_NA_1:
		if rejectBroadcast() {
			return
		}
		s.handleFileASDU(sc, asdu, firstObj, cfg, stopCh)

	default:
		s.totalErr.Add(1)
		sendConfirm(COTUnknownTypeID, true, firstObj)
	}
}

func (s *Server) handleParamASDU(sc *srvConn, asdu ASDU, obj InfoObject, cfg ServerConfig, stopCh chan struct{}) {
	reply := func(cot uint8, neg bool, o InfoObject) {
		b, e := EncodeASDU(ASDU{
			TypeID:   asdu.TypeID,
			COT:      cot,
			Negative: neg,
			OA:       asdu.OA,
			CA:       asdu.CA,
			Objects:  []InfoObject{o},
		}, cfg.AppParams)
		if e == nil {
			_ = sc.sendI(s, b, stopCh)
		}
	}
	now := time.Now().Format("15:04:05")
	switch asdu.TypeID {
	case P_ME_NA_1, P_ME_NB_1, P_ME_NC_1:
		if asdu.COT != COTActivation {
			s.totalErr.Add(1)
			reply(COTUnknownCOT, true, obj)
			return
		}
		pt, ok := s.store.Get(asdu.CA, obj.IOA)
		if !ok {
			s.totalErr.Add(1)
			reply(COTUnknownIOA, true, obj)
			return
		}
		expectedKind := map[uint8]string{
			P_ME_NA_1: "me_nva",
			P_ME_NB_1: "me_sva",
			P_ME_NC_1: "me_short",
		}[asdu.TypeID]
		if pt.Kind != expectedKind {
			s.totalErr.Add(1)
			reply(COTActivationCon, true, obj)
			return
		}
		kpa := obj.Qualifier & 0x3F
		s.mu.Lock()
		s.params[paramKey{ca: asdu.CA, ioa: obj.IOA, kpa: kpa}] = ParamEntry{
			CA:        asdu.CA,
			IOA:       obj.IOA,
			TypeID:    asdu.TypeID,
			TypeName:  TypeIDName(asdu.TypeID),
			KPA:       kpa,
			QPM:       obj.Qualifier,
			FloatVal:  obj.FloatVal,
			IntVal:    obj.IntVal,
			Active:    (obj.Qualifier & 0x80) == 0, // POP=0 means in operation
			UpdatedAt: now,
		}
		s.mu.Unlock()
		s.paramsDirty.Store(true)
		echo := obj
		echo.Qualifier &^= 0x40 // clear LPC in confirmation
		reply(COTActivationCon, false, echo)

	case P_AC_NA_1:
		if asdu.COT != COTActivation && asdu.COT != COTDeactivation {
			s.totalErr.Add(1)
			reply(COTUnknownCOT, true, obj)
			return
		}
		qpa := obj.Qualifier
		if qpa < 1 || qpa > 3 {
			s.totalErr.Add(1)
			reply(COTActivationCon, true, obj)
			return
		}
		active := asdu.COT == COTActivation
		cnt := 0
		s.mu.Lock()
		for k, pe := range s.params {
			if pe.CA != asdu.CA {
				continue
			}
			if obj.IOA != 0 && pe.IOA != obj.IOA {
				continue
			}
			pe.Active = active
			pe.QPA = qpa
			pe.UpdatedAt = now
			s.params[k] = pe
			cnt++
		}
		s.mu.Unlock()
		s.paramsDirty.Store(true)
		if asdu.COT == COTDeactivation {
			s.logSys(fmt.Sprintf(core.Tr("收到参数停止激活 P_AC_NA_1 QPA=%d 影响=%d 项 (%s)", "Received parameter deactivation P_AC_NA_1 QPA=%d affected=%d (%s)"), qpa, cnt, sc.remoteAddr), false)
			reply(COTDeactCon, false, obj)
			return
		}
		s.logSys(fmt.Sprintf(core.Tr("收到参数激活 P_AC_NA_1 QPA=%d 影响=%d 项 (%s)", "Received parameter activation P_AC_NA_1 QPA=%d affected=%d (%s)"), qpa, cnt, sc.remoteAddr), false)
		reply(COTActivationCon, false, obj)
	}
}

func (s *Server) handleFileASDU(sc *srvConn, asdu ASDU, obj InfoObject, cfg ServerConfig, stopCh chan struct{}) {
	sendFile := func(typeID, cot uint8, o InfoObject) {
		b, err := EncodeASDU(ASDU{
			TypeID:  typeID,
			COT:     cot,
			OA:      asdu.OA,
			CA:      asdu.CA,
			Objects: []InfoObject{o},
		}, cfg.AppParams)
		if err == nil {
			_ = sc.sendI(s, b, stopCh)
		}
	}

	switch asdu.TypeID {
	case F_SC_NB_1:
		if asdu.COT != COTRequest {
			s.totalErr.Add(1)
			raw, _ := EncodeASDU(ASDU{TypeID: F_SC_NB_1, COT: COTUnknownCOT, Negative: true, OA: asdu.OA, CA: asdu.CA, Objects: []InfoObject{obj}}, cfg.AppParams)
			_ = sc.sendI(s, raw, stopCh)
			return
		}
		if obj.IOA != 0 {
			s.totalErr.Add(1)
			raw, _ := EncodeASDU(ASDU{TypeID: F_SC_NB_1, COT: COTUnknownIOA, Negative: true, OA: asdu.OA, CA: asdu.CA, Objects: []InfoObject{obj}}, cfg.AppParams)
			_ = sc.sendI(s, raw, stopCh)
			return
		}
		data, _, err := s.fileStore.ReadBytes(obj.NOF)
		if err != nil {
			s.totalErr.Add(1)
			sendFile(F_FR_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, FileLen: 0, Qualifier: 0x80})
			return
		}
		sc.mu.Lock()
		sc.dlFile = &serverFileDL{nof: obj.NOF, data: data, chs: fileChecksum(data)}
		sc.mu.Unlock()
		sendFile(F_FR_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, FileLen: uint32(len(data)), Qualifier: 0})

	case F_SC_NA_1:
		scq := obj.Qualifier & 0x0F
		// Call Directory requires COT=5 (or NOF=0 & SCQ=0).
		if asdu.COT == COTRequest || (obj.NOF == 0 && scq == SCQDefault) {
			if asdu.COT != COTRequest && asdu.COT != COTFileTransfer {
				s.totalErr.Add(1)
				raw, _ := EncodeASDU(ASDU{TypeID: F_SC_NA_1, COT: COTUnknownCOT, Negative: true, OA: asdu.OA, CA: asdu.CA, Objects: []InfoObject{obj}}, cfg.AppParams)
				_ = sc.sendI(s, raw, stopCh)
				return
			}
			list, err := s.fileStore.List()
			if err != nil {
				s.logSys(core.Tr("读取文件目录失败: ", "Failed to read file directory: ")+err.Error(), true)
				return
			}
			if len(list) == 0 {
				raw, _ := EncodeASDU(ASDU{
					TypeID: F_DR_TA_1,
					COT:    COTRequest,
					OA:     asdu.OA,
					CA:     asdu.CA,
				}, cfg.AppParams)
				_ = sc.sendI(s, raw, stopCh)
				return
			}
			objs := make([]InfoObject, 0, len(list))
			for i, f := range list {
				sof := byte(0)
				if i == len(list)-1 {
					sof |= SOFLFD
				}
				objs = append(objs, InfoObject{
					IOA:       0,
					NOF:       f.NOF,
					FileLen:   f.Size,
					Qualifier: sof,
					HasTime:   true,
					TimeMs:    f.ModifiedUnix,
				})
			}
			frames, _ := PackASDUs(F_DR_TA_1, COTRequest, asdu.CA, cfg.AppParams, objs)
			for _, fr := range frames {
				if err := sc.sendI(s, fr, stopCh); err != nil {
					return
				}
			}
			return
		}

		switch scq {
		case SCQSelectFile:
			data, _, err := s.fileStore.ReadBytes(obj.NOF)
			if err != nil {
				s.totalErr.Add(1)
				sendFile(F_FR_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, FileLen: 0, Qualifier: 0x80})
				return
			}
			sc.mu.Lock()
			sc.dlFile = &serverFileDL{nof: obj.NOF, data: data, chs: fileChecksum(data)}
			sc.mu.Unlock()
			sendFile(F_FR_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, FileLen: uint32(len(data)), Qualifier: 0})

		case SCQRequestFile:
			sc.mu.Lock()
			dl := sc.dlFile
			sc.mu.Unlock()
			if dl == nil || dl.nof != obj.NOF {
				data, _, err := s.fileStore.ReadBytes(obj.NOF)
				if err != nil {
					s.totalErr.Add(1)
					sendFile(F_SR_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, NOS: 1, Qualifier: 0x80})
					return
				}
				dl = &serverFileDL{nof: obj.NOF, data: data, chs: fileChecksum(data)}
				sc.mu.Lock()
				sc.dlFile = dl
				sc.mu.Unlock()
			}
			sendFile(F_SR_NA_1, COTFileTransfer, InfoObject{NOF: dl.nof, NOS: 1, FileLen: uint32(len(dl.data)), Qualifier: 0})

		case SCQRequestSection:
			sc.mu.Lock()
			dl := sc.dlFile
			sc.mu.Unlock()
			if dl == nil || dl.nof != obj.NOF {
				s.totalErr.Add(1)
				sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, NOS: obj.NOS, Qualifier: AFQAckSectionNeg})
				return
			}
			maxSeg := maxFileSegmentDataLen(cfg.AppParams)
			for off := 0; off < len(dl.data); off += maxSeg {
				end := off + maxSeg
				if end > len(dl.data) {
					end = len(dl.data)
				}
				chunk := make([]byte, end-off)
				copy(chunk, dl.data[off:end])
				raw, err := EncodeASDU(ASDU{
					TypeID:  F_SG_NA_1,
					COT:     COTFileTransfer,
					OA:      asdu.OA,
					CA:      asdu.CA,
					Objects: []InfoObject{{NOF: dl.nof, NOS: 1, SegData: chunk}},
				}, cfg.AppParams)
				if err != nil {
					return
				}
				if err := sc.sendI(s, raw, stopCh); err != nil {
					return
				}
			}
			sendFile(F_LS_NA_1, COTFileTransfer, InfoObject{NOF: dl.nof, NOS: 1, Qualifier: LSQSectionWithoutDeact, Checksum: dl.chs})

		case SCQDeactivateFile, SCQDeactivateSection:
			sc.mu.Lock()
			sc.dlFile = nil
			sc.ulFile = nil
			sc.mu.Unlock()

		case SCQDeleteFile:
			if !cfg.AllowFileWrite {
				s.totalErr.Add(1)
				sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, NOS: 0, Qualifier: AFQAckFileNeg})
				return
			}
			if err := s.fileStore.Delete(obj.NOF); err != nil {
				s.totalErr.Add(1)
				sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, NOS: 0, Qualifier: AFQAckFileNeg})
				return
			}
			s.filesDirty.Store(true)
			s.logSys(fmt.Sprintf(core.Tr("收到删除文件 NOF=%d (%s)", "Received delete file NOF=%d (%s)"), obj.NOF, sc.remoteAddr), false)
			sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, NOS: 0, Qualifier: AFQAckFilePos})
		}

	case F_AF_NA_1:
		afq := obj.Qualifier & 0x0F
		sc.mu.Lock()
		dl := sc.dlFile
		sc.mu.Unlock()
		switch afq {
		case AFQAckSectionPos:
			if dl != nil && dl.nof == obj.NOF {
				sendFile(F_LS_NA_1, COTFileTransfer, InfoObject{NOF: dl.nof, NOS: 1, Qualifier: LSQFileWithoutDeact, Checksum: dl.chs})
			}
		case AFQAckFilePos:
			if dl != nil && dl.nof == obj.NOF {
				s.logSys(fmt.Sprintf(core.Tr("文件下发完成: NOF=%d (%d B, %s)", "File download sent: NOF=%d (%d B, %s)"), dl.nof, len(dl.data), sc.remoteAddr), false)
				sc.mu.Lock()
				sc.dlFile = nil
				sc.mu.Unlock()
			}
		case AFQAckFileNeg, AFQAckSectionNeg:
			sc.mu.Lock()
			sc.dlFile = nil
			sc.mu.Unlock()
		}

	// Control-direction upload (Client -> Server) reusing TypeIDs 120..125.
	case F_FR_NA_1:
		if !cfg.AllowFileWrite || obj.FileLen > maxIEC104FileSize || obj.NOF == 0 {
			s.totalErr.Add(1)
			sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, NOS: 0, Qualifier: AFQAckFileNeg})
			return
		}
		sc.mu.Lock()
		sc.ulFile = &serverFileUL{nof: obj.NOF, expectedLen: obj.FileLen, buf: make([]byte, 0, min(obj.FileLen, 65536))}
		sc.mu.Unlock()
		sendFile(F_SC_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, NOS: 0, Qualifier: SCQRequestFile})

	case F_SR_NA_1:
		sc.mu.Lock()
		ul := sc.ulFile
		if ul != nil && ul.nof == obj.NOF {
			ul.buf = ul.buf[:0]
		}
		sc.mu.Unlock()
		if ul == nil || ul.nof != obj.NOF {
			s.totalErr.Add(1)
			sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, NOS: obj.NOS, Qualifier: AFQAckSectionNeg})
			return
		}
		sendFile(F_SC_NA_1, COTFileTransfer, InfoObject{NOF: ul.nof, NOS: obj.NOS, Qualifier: SCQRequestSection})

	case F_SG_NA_1:
		sc.mu.Lock()
		ul := sc.ulFile
		if ul != nil && ul.nof == obj.NOF && len(ul.buf)+len(obj.SegData) <= maxIEC104FileSize {
			ul.buf = append(ul.buf, obj.SegData...)
		}
		sc.mu.Unlock()

	case F_LS_NA_1:
		sc.mu.Lock()
		ul := sc.ulFile
		sc.mu.Unlock()
		if ul == nil || ul.nof != obj.NOF {
			s.totalErr.Add(1)
			sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: obj.NOF, NOS: obj.NOS, Qualifier: AFQAckFileNeg})
			return
		}
		chsOK := fileChecksum(ul.buf) == obj.Checksum && uint32(len(ul.buf)) == ul.expectedLen
		switch obj.Qualifier {
		case LSQSectionWithoutDeact:
			if !chsOK {
				s.totalErr.Add(1)
				sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: ul.nof, NOS: obj.NOS, Qualifier: AFQAckSectionNeg})
				return
			}
			sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: ul.nof, NOS: obj.NOS, Qualifier: AFQAckSectionPos})
		case LSQFileWithoutDeact:
			sc.mu.Lock()
			sc.ulFile = nil
			sc.mu.Unlock()
			if !chsOK {
				s.totalErr.Add(1)
				sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: ul.nof, NOS: obj.NOS, Qualifier: AFQAckFileNeg})
				return
			}
			if err := s.fileStore.SaveBytes(ul.nof, "", ul.buf); err != nil {
				s.totalErr.Add(1)
				sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: ul.nof, NOS: obj.NOS, Qualifier: AFQAckFileNeg})
				return
			}
			s.filesDirty.Store(true)
			s.logSys(fmt.Sprintf(core.Tr("文件接收完成: NOF=%d (%d B, %s)", "File upload received: NOF=%d (%d B, %s)"), ul.nof, len(ul.buf), sc.remoteAddr), false)
			sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: ul.nof, NOS: obj.NOS, Qualifier: AFQAckFilePos})
		default:
			sc.mu.Lock()
			sc.ulFile = nil
			sc.mu.Unlock()
			sendFile(F_AF_NA_1, COTFileTransfer, InfoObject{NOF: ul.nof, NOS: obj.NOS, Qualifier: AFQAckFileNeg})
		}
	}
}

func (s *Server) handleControl(sc *srvConn, asdu ASDU, obj InfoObject, cfg ServerConfig, stopCh chan struct{}) {
	reply := func(cot uint8, neg bool) {
		b, e := EncodeASDU(ASDU{
			TypeID:   asdu.TypeID,
			COT:      cot,
			Negative: neg,
			OA:       asdu.OA,
			CA:       asdu.CA,
			Objects:  []InfoObject{obj},
		}, cfg.AppParams)
		if e == nil {
			_ = sc.sendI(s, b, stopCh)
		}
	}
	// C_BO_NA_1 / C_BO_TA_1 do not allow COT=8/9 per IEC 60870-5-104 Interoperability p. 11.
	isBitstringCmd := asdu.TypeID == C_BO_NA_1 || asdu.TypeID == C_BO_TA_1
	if asdu.COT != COTActivation && (isBitstringCmd || asdu.COT != COTDeactivation) {
		s.totalErr.Add(1)
		reply(COTUnknownCOT, true)
		return
	}
	p, ok := s.store.Get(asdu.CA, obj.IOA)
	if !ok {
		s.totalErr.Add(1)
		reply(COTUnknownIOA, true)
		return
	}
	if !p.Writable {
		s.totalErr.Add(1)
		reply(COTActivationCon, true)
		return
	}
	expectedKind := map[uint8]string{
		C_SC_NA_1: "sp", C_SC_TA_1: "sp",
		C_DC_NA_1: "dp", C_DC_TA_1: "dp",
		C_RC_NA_1: "st", C_RC_TA_1: "st",
		C_BO_NA_1: "bo", C_BO_TA_1: "bo",
		C_SE_NA_1: "me_nva", C_SE_TA_1: "me_nva",
		C_SE_NB_1: "me_sva", C_SE_TB_1: "me_sva",
		C_SE_NC_1: "me_short", C_SE_TC_1: "me_short",
	}[asdu.TypeID]
	if p.Kind != expectedKind {
		s.totalErr.Add(1)
		reply(COTActivationCon, true)
		return
	}

	key := sboKey{ca: asdu.CA, ioa: obj.IOA}
	// Deactivation cancels pending selection.
	if asdu.COT == COTDeactivation {
		sc.mu.Lock()
		delete(sc.selected, key)
		sc.mu.Unlock()
		reply(COTDeactCon, false)
		return
	}
	// Validate DCS/RCS values (0 and 3 are not permitted per IEC 60870-5-101 7.2.6.16/17).
	if (asdu.TypeID == C_DC_NA_1 || asdu.TypeID == C_DC_TA_1 || asdu.TypeID == C_RC_NA_1 || asdu.TypeID == C_RC_TA_1) &&
		(obj.DPI != 1 && obj.DPI != 2) {
		s.totalErr.Add(1)
		reply(COTActivationCon, true)
		return
	}
	// Select phase (S/E = 1); C_BO_* has no S/E bit and executes directly.
	if obj.SelectExec && asdu.TypeID != C_BO_NA_1 && asdu.TypeID != C_BO_TA_1 {
		sc.mu.Lock()
		sc.selected[key] = sboEntry{typeID: asdu.TypeID, expires: time.Now().Add(30 * time.Second)}
		sc.mu.Unlock()
		reply(COTActivationCon, false)
		return
	}

	// Execute phase (S/E = 0): if selected, ensure matching command type and clear selection.
	sc.mu.Lock()
	if sel, hasSel := sc.selected[key]; hasSel {
		delete(sc.selected, key)
		if time.Now().Before(sel.expires) && sel.typeID != asdu.TypeID {
			sc.mu.Unlock()
			s.totalErr.Add(1)
			reply(COTActivationCon, true)
			return
		}
	}
	sc.mu.Unlock()

	updated, ok := s.store.UpdateValue(asdu.CA, obj.IOA, func(pt *PointEntry) {
		switch asdu.TypeID {
		case C_SC_NA_1, C_SC_TA_1:
			pt.BoolVal = obj.BoolVal
		case C_DC_NA_1, C_DC_TA_1:
			pt.DPI = obj.DPI
		case C_RC_NA_1, C_RC_TA_1:
			if pt.Kind == "st" {
				if obj.DPI == 1 && pt.StepVal > -64 {
					pt.StepVal--
				} else if obj.DPI == 2 && pt.StepVal < 63 {
					pt.StepVal++
				}
			} else {
				pt.DPI = obj.DPI
			}
		case C_SE_NA_1, C_SE_TA_1:
			pt.FloatVal = obj.FloatVal
		case C_SE_NB_1, C_SE_TB_1:
			pt.IntVal = obj.IntVal
		case C_SE_NC_1, C_SE_TC_1:
			pt.FloatVal = obj.FloatVal
		case C_BO_NA_1, C_BO_TA_1:
			pt.UintVal = obj.UintVal
		}
	})
	if !ok {
		reply(COTUnknownIOA, true)
		return
	}
	s.dataDirty.Store(true)
	reply(COTActivationCon, false)

	// Emit feedback monitor update: COT=11 (return info caused by remote cmd) for M_SP/M_DP/M_ST,
	// COT=3 (spontaneous) for M_BO/M_ME per IEC 60870-5-104 Interoperability pp. 10-11.
	fbCOT := COTSpontaneous
	if updated.Kind == "sp" || updated.Kind == "dp" || updated.Kind == "st" {
		fbCOT = COTReturnRemote
	}
	if spont, err := EncodeASDU(ASDU{
		TypeID:  updated.monitorTypeID(true),
		COT:     fbCOT,
		OA:      cfg.AppParams.OA,
		CA:      updated.CA,
		Objects: []InfoObject{updated.toInfoObject(true)},
	}, cfg.AppParams); err == nil {
		_ = sc.sendI(s, spont, stopCh)
		s.totalSpont.Add(1)
	}
	reply(COTActTerm, false)
}

var simSine32 = [32]float64{
	0.500, 0.598, 0.691, 0.778, 0.854, 0.916, 0.962, 0.990,
	1.000, 0.990, 0.962, 0.916, 0.854, 0.778, 0.691, 0.598,
	0.500, 0.402, 0.309, 0.222, 0.146, 0.084, 0.038, 0.010,
	0.000, 0.010, 0.038, 0.084, 0.146, 0.222, 0.309, 0.402,
}

func (s *Server) simLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	last := make(map[string]time.Time)
	ticks := make(map[string]int)
	seed := uint32(time.Now().UnixNano())
	randF := func() float64 {
		seed = seed*1664525 + 1013904223
		return float64(seed) / float64(^uint32(0))
	}
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			cfg := s.GetConfig()
			for _, r := range cfg.SimRules {
				if !r.Enabled {
					continue
				}
				iv := r.IntervalMs
				if iv < 200 {
					iv = 1000
				}
				if prev, ok := last[r.ID]; ok && now.Sub(prev) < time.Duration(iv)*time.Millisecond {
					continue
				}
				last[r.ID] = now
				ticks[r.ID]++
				lo, hi := r.Min, r.Max
				if hi < lo {
					lo, hi = hi, lo
				}
				step := r.Step
				if step == 0 {
					step = 1
				}
				updated, ok := s.store.UpdateValue(r.CA, r.IOA, func(p *PointEntry) {
					switch p.Kind {
					case "sp":
						if r.Mode == "random" {
							p.BoolVal = randF() >= 0.5
						} else {
							p.BoolVal = !p.BoolVal
						}
					case "dp":
						if p.DPI == 1 {
							p.DPI = 2
						} else {
							p.DPI = 1
						}
					case "st":
						next := int(p.StepVal) + int(step)
						if r.Mode == "random" {
							next = int(lo + randF()*(hi-lo))
						} else if r.Mode == "sine" {
							next = int(lo + (hi-lo)*simSine32[ticks[r.ID]%32])
						} else if next > int(hi) || next < int(lo) {
							next = int(lo)
						}
						if next < -64 {
							next = -64
						}
						if next > 63 {
							next = 63
						}
						p.StepVal = int8(next)
					case "bo":
						if r.Mode == "random" {
							p.UintVal = uint32(randF() * float64(^uint32(0)))
						} else {
							p.UintVal = (p.UintVal << 1) | (p.UintVal >> 31)
						}
					case "ps":
						old := uint16(p.UintVal)
						next := old ^ 0x0001
						p.UintVal = uint32(next)
						p.CDn = old ^ next
					case "me_sva", "it":
						switch r.Mode {
						case "random":
							p.IntVal = int32(lo + randF()*(hi-lo))
						case "sine":
							p.IntVal = int32(lo + (hi-lo)*simSine32[ticks[r.ID]%32])
						default:
							next := float64(p.IntVal) + step
							if next > hi || next < lo {
								next = lo
							}
							p.IntVal = int32(next)
						}
					case "me_nva", "me_short":
						switch r.Mode {
						case "random":
							p.FloatVal = float32(int((lo+randF()*(hi-lo))*100)) / 100
						case "sine":
							p.FloatVal = float32(int((lo+(hi-lo)*simSine32[ticks[r.ID]%32])*100)) / 100
						default:
							next := float64(p.FloatVal) + step
							if next > hi || next < lo {
								next = lo
							}
							p.FloatVal = float32(int(next*100)) / 100
						}
					}
				})
				if !ok {
					continue
				}
				s.dataDirty.Store(true)
				if r.AutoPush {
					_, _ = s.PushPointSpontaneous(updated.CA, updated.IOA, true)
				}
			}
		}
	}
}

func (s *Server) notifyLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if s.dataDirty.Swap(false) {
				s.host.Emit("iec104:points", s.store.Snapshot())
			}
			if s.connsDirty.Swap(false) {
				s.emitConns()
			}
			if s.filesDirty.Swap(false) {
				if list, err := s.fileStore.List(); err == nil {
					s.host.Emit("iec104:files", map[string]any{
						"dir":   s.fileStore.RootDir(),
						"files": list,
					})
				}
			}
			if s.paramsDirty.Swap(false) {
				s.host.Emit("iec104:params", s.ListParams())
			}
		}
	}
}

func (s *Server) emitConns() {
	s.host.Emit("iec104:conns", map[string]any{
		"conns": s.ListConns(),
		"stats": s.Stats(),
	})
}

func (s *Server) logAPDU(dir core.Direction, peer string, apdu APDU) {
	cfg := s.GetConfig()
	sum, tx, fc, fields, isErr := DescribeAPDU(apdu, cfg.AppParams)
	if s.gov != nil {
		s.gov.SetLastSummary(sum)
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		TxID:      tx,
		FC:        fc,
		Summary:   sum,
		RawHex:    FormatHex(apdu.Raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logSys(msg string, isErr bool) {
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Summary:   msg,
		IsError:   isErr,
	})
}
