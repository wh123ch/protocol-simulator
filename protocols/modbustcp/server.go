package modbustcp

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

// FaultRule injects a simulated exception or silent drop for testing clients.
type FaultRule struct {
	ID            string `json:"id"`
	Enabled       bool   `json:"enabled"`
	UnitID        int    `json:"unitId"` // -1 means any Unit ID
	FC            uint8  `json:"fc"`     // 0 means any FC
	Mode          string `json:"mode"`   // "exception" | "no_response"
	ExceptionCode uint8  `json:"exceptionCode"`
}

// SimRule periodically mutates a data cell to simulate live industrial signals.
type SimRule struct {
	ID         string    `json:"id"`
	Enabled    bool      `json:"enabled"`
	UnitID     uint8     `json:"unitId"`
	Table      TableType `json:"table"`
	Address    uint16    `json:"address"`
	Mode       string    `json:"mode"` // "ramp" | "sine" | "random" | "toggle"
	Min        int       `json:"min"`
	Max        int       `json:"max"`
	Step       int       `json:"step"`
	IntervalMs int       `json:"intervalMs"`
}

// ServerConfig configures the Modbus-TCP server.
type ServerConfig struct {
	Host               string      `json:"host"`
	Port               int         `json:"port"`
	AnyUnitID          bool        `json:"anyUnitId"`
	UnknownUnitPolicy  string      `json:"unknownUnitPolicy"` // "exception_0b" | "ignore"
	MaxConnections     int         `json:"maxConnections"`
	MaxTransactions    int         `json:"maxTransactions"`
	IPWhitelistEnabled bool        `json:"ipWhitelistEnabled"`
	IPWhitelist        []string    `json:"ipWhitelist"`
	ResponseDelayMs    int         `json:"responseDelayMs"`
	DisabledFCs        []int       `json:"disabledFcs"`
	KeepAliveSec       int         `json:"keepAliveSec"`
	FaultRules         []FaultRule `json:"faultRules"`
	SimRules           []SimRule   `json:"simRules"`
}

// DefaultServerConfig returns spec-aligned defaults.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		AnyUnitID:          true,
		UnknownUnitPolicy:  "exception_0b",
		MaxConnections:     16,
		MaxTransactions:    16,
		IPWhitelistEnabled: false,
		IPWhitelist:        []string{"127.0.0.1", "::1"},
		ResponseDelayMs:    0,
		DisabledFCs:        []int{},
		KeepAliveSec:       30,
		FaultRules:         []FaultRule{},
		SimRules:           []SimRule{},
	}
}

func (c *ServerConfig) normalize() {
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 16
	}
	if c.MaxTransactions <= 0 || c.MaxTransactions > 64 {
		c.MaxTransactions = 16
	}
	if c.UnknownUnitPolicy != "ignore" && c.UnknownUnitPolicy != "exception_0b" {
		c.UnknownUnitPolicy = "exception_0b"
	}
	if c.KeepAliveSec <= 0 {
		c.KeepAliveSec = 30
	}
	if c.ResponseDelayMs < 0 {
		c.ResponseDelayMs = 0
	}
}

// ConnInfo describes an active client TCP connection.
type ConnInfo struct {
	ID         uint64 `json:"id"`
	RemoteAddr string `json:"remoteAddr"`
	LocalAddr  string `json:"localAddr"`
	Connected  string `json:"connectedAt"`
	LastActive string `json:"lastActive"`
	Requests   uint64 `json:"requests"`
	Exceptions uint64 `json:"exceptions"`
}

// ServerStats tracks runtime server counters.
type ServerStats struct {
	ActiveConns     int    `json:"activeConns"`
	TotalRequests   uint64 `json:"totalRequests"`
	TotalResponses  uint64 `json:"totalResponses"`
	TotalExceptions uint64 `json:"totalExceptions"`
	DroppedFrames   uint64 `json:"droppedFrames"`
	RejectedConns   uint64 `json:"rejectedConns"`
}

type clientConn struct {
	id         uint64
	conn       net.Conn
	remoteAddr string
	localAddr  string
	connected  time.Time
	writeMu    sync.Mutex

	mu         sync.Mutex
	lastActive time.Time
	requests   uint64
	exceptions uint64
}

func (cc *clientConn) writeFrame(raw []byte) error {
	cc.writeMu.Lock()
	defer cc.writeMu.Unlock()
	_ = cc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := cc.conn.Write(raw)
	return err
}

func (cc *clientConn) info() ConnInfo {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return ConnInfo{
		ID:         cc.id,
		RemoteAddr: cc.remoteAddr,
		LocalAddr:  cc.localAddr,
		Connected:  cc.connected.Format("15:04:05"),
		LastActive: cc.lastActive.Format("15:04:05"),
		Requests:   cc.requests,
		Exceptions: cc.exceptions,
	}
}

type simState struct {
	tick int
	last time.Time
}

// Server implements a concurrent Modbus-TCP server aligned with V1.0b TCP Guide & V1.1b3 AP Spec.
type Server struct {
	host  core.Host
	store *DataStore

	mu          sync.RWMutex
	cfg         ServerConfig
	disabledFCs map[byte]bool
	whitelistIP []net.IP
	whitelistNM []*net.IPNet
	running     bool
	listener    net.Listener
	stopCh      chan struct{}
	conns       map[uint64]*clientConn
	nextConnID  uint64
	activeTx    atomic.Int64
	listenAddr  string

	statsTotalReq   atomic.Uint64
	statsTotalRsp   atomic.Uint64
	statsTotalExc   atomic.Uint64
	statsDropped    atomic.Uint64
	statsRejected   atomic.Uint64
	dataDirty       atomic.Bool
	connsDirty      atomic.Bool
	wg              sync.WaitGroup
}

func NewServer(host core.Host, store *DataStore) *Server {
	s := &Server{
		host:  host,
		store: store,
		conns: make(map[uint64]*clientConn),
	}
	s.ApplyConfig(DefaultServerConfig())
	return s
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.DisabledFCs = append([]int(nil), s.cfg.DisabledFCs...)
	cp.IPWhitelist = append([]string(nil), s.cfg.IPWhitelist...)
	cp.FaultRules = append([]FaultRule(nil), s.cfg.FaultRules...)
	cp.SimRules = append([]SimRule(nil), s.cfg.SimRules...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	disabled := make(map[byte]bool, len(cfg.DisabledFCs))
	for _, fc := range cfg.DisabledFCs {
		if fc >= 0 && fc <= 255 {
			disabled[byte(fc)] = true
		}
	}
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
	s.disabledFCs = disabled
	s.whitelistIP = ips
	s.whitelistNM = nets
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	active := len(s.conns)
	s.mu.RUnlock()
	return ServerStats{
		ActiveConns:     active,
		TotalRequests:   s.statsTotalReq.Load(),
		TotalResponses:  s.statsTotalRsp.Load(),
		TotalExceptions: s.statsTotalExc.Load(),
		DroppedFrames:   s.statsDropped.Load(),
		RejectedConns:   s.statsRejected.Load(),
	}
}

func (s *Server) ListConns() []ConnInfo {
	s.mu.RLock()
	out := make([]ConnInfo, 0, len(s.conns))
	for _, cc := range s.conns {
		out = append(out, cc.info())
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) DisconnectConn(id uint64) bool {
	s.mu.RLock()
	cc, ok := s.conns[id]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	_ = cc.conn.Close()
	return true
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("Modbus-TCP 服务端已在运行", "Modbus-TCP server is already running"))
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
	s.statsTotalReq.Store(0)
	s.statsTotalRsp.Store(0)
	s.statsTotalExc.Store(0)
	s.statsDropped.Store(0)
	s.statsRejected.Store(0)
	stopCh := s.stopCh
	s.mu.Unlock()

	s.logSys(fmt.Sprintf(core.Tr("Modbus-TCP 服务端启动，监听 %s", "Modbus-TCP server started, listening on %s"), s.listenAddr), false)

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
	conns := make([]*clientConn, 0, len(s.conns))
	for _, cc := range s.conns {
		conns = append(conns, cc)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, cc := range conns {
		_ = cc.conn.Close()
	}
	s.wg.Wait()
	s.logSys(core.Tr("Modbus-TCP 服务端已停止", "Modbus-TCP server stopped"), false)
	s.emitConns()
	return nil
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
	for _, allowed := range ips {
		if allowed.Equal(ip) {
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
			s.host.NotifyStopped(core.Tr("监听异常: ", "Listen error: ") + err.Error())
			return
		}

		remote := conn.RemoteAddr().String()
		if !s.isIPAllowed(remote) {
			s.statsRejected.Add(1)
			s.logSys(fmt.Sprintf(core.Tr("拒绝未授权 IP 连接: %s (IP 白名单)", "Rejected unauthorized IP connection: %s (IP allowlist)"), remote), true)
			_ = conn.Close()
			continue
		}

		s.mu.RLock()
		ka := s.cfg.KeepAliveSec
		maxConns := s.cfg.MaxConnections
		s.mu.RUnlock()

		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(time.Duration(ka) * time.Second)
		}

		now := time.Now()
		var evicted *clientConn
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		// Per TCP §4.2.1.1: close oldest unused connection when limit exceeded.
		if len(s.conns) >= maxConns {
			for _, existing := range s.conns {
				existing.mu.Lock()
				last := existing.lastActive
				existing.mu.Unlock()
				if evicted == nil {
					evicted = existing
					continue
				}
				evicted.mu.Lock()
				evLast := evicted.lastActive
				evicted.mu.Unlock()
				if last.Before(evLast) {
					evicted = existing
				}
			}
			if evicted != nil {
				delete(s.conns, evicted.id)
			}
		}
		s.nextConnID++
		cc := &clientConn{
			id:         s.nextConnID,
			conn:       conn,
			remoteAddr: remote,
			localAddr:  conn.LocalAddr().String(),
			connected:  now,
			lastActive: now,
		}
		s.conns[cc.id] = cc
		s.mu.Unlock()

		if evicted != nil {
			s.logSys(fmt.Sprintf(core.Tr("连接数已达上限(%d)，关闭最久未活动连接: %s", "Max connections (%d) reached; closing idle connection: %s"), maxConns, evicted.remoteAddr), false)
			_ = evicted.conn.Close()
		}

		s.logSys(fmt.Sprintf(core.Tr("客户端已连接: %s (ID=%d)", "Client connected: %s (ID=%d)"), remote, cc.id), false)
		s.connsDirty.Store(true)

		s.wg.Add(1)
		go s.serveConn(cc, stopCh)
	}
}

func (s *Server) serveConn(cc *clientConn, stopCh chan struct{}) {
	var reqWG sync.WaitGroup
	defer func() {
		reqWG.Wait()
		_ = cc.conn.Close()
		s.mu.Lock()
		if cur, ok := s.conns[cc.id]; ok && cur == cc {
			delete(s.conns, cc.id)
		}
		s.mu.Unlock()
		s.connsDirty.Store(true)
		s.logSys(fmt.Sprintf(core.Tr("客户端已断开: %s (ID=%d)", "Client disconnected: %s (ID=%d)"), cc.remoteAddr, cc.id), false)
		s.wg.Done()
	}()

	for {
		adu, raw, err := ReadADU(cc.conn)
		if err != nil {
			if errors.Is(err, ErrUnexpectedProtocolID) {
				// TCP §4.4.2.2: discard frame without responding.
				s.statsDropped.Add(1)
				tx := adu.TransactionID
				uid := adu.UnitID
				s.host.Log(core.FrameLog{
					Direction: core.DirRX,
					Peer:      cc.remoteAddr,
					UnitID:    &uid,
					TxID:      &tx,
					Summary:   core.Tr("非 Modbus 协议 (ProtocolID≠0)，按规范丢弃且不应答", "Non-Modbus protocol (ProtocolID≠0); discarded per spec without reply"),
					RawHex:    FormatHex(raw),
					Fields:    DescribeMBAPFields(raw),
					IsError:   true,
				})
				continue
			}
			if errors.Is(err, ErrInvalidMBAPLength) {
				s.statsDropped.Add(1)
				s.host.Log(core.FrameLog{
					Direction: core.DirRX,
					Peer:      cc.remoteAddr,
					Summary:   err.Error() + core.Tr("，关闭连接", ", closing connection"),
					RawHex:    FormatHex(raw),
					Fields:    DescribeMBAPFields(raw),
					IsError:   true,
				})
				return
			}
			select {
			case <-stopCh:
				return
			default:
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.logSys(fmt.Sprintf(core.Tr("读取错误 (%s): %v", "Read error (%s): %v"), cc.remoteAddr, err), true)
			}
			return
		}

		now := time.Now()
		cc.mu.Lock()
		cc.lastActive = now
		cc.requests++
		cc.mu.Unlock()
		s.statsTotalReq.Add(1)
		s.connsDirty.Store(true)

		tx := adu.TransactionID
		uid := adu.UnitID
		fc := ""
		if len(adu.PDU) > 0 {
			fc = fmt.Sprintf("%02X", adu.PDU[0])
		}
		summary, fields, isErr := DescribeADU(adu, true)
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      cc.remoteAddr,
			UnitID:    &uid,
			TxID:      &tx,
			FC:        fc,
			Summary:   summary,
			RawHex:    FormatHex(raw),
			Fields:    fields,
			IsError:   isErr,
		})

		reqWG.Add(1)
		go func(req ADU) {
			defer reqWG.Done()
			s.processRequest(cc, req, stopCh)
		}(adu)
	}
}

func (s *Server) processRequest(cc *clientConn, adu ADU, stopCh chan struct{}) {
	s.mu.RLock()
	cfg := s.cfg
	disabled := s.disabledFCs
	s.mu.RUnlock()

	curTx := s.activeTx.Add(1)
	defer s.activeTx.Add(-1)

	reqFC := byte(0)
	if len(adu.PDU) > 0 {
		reqFC = adu.PDU[0]
	}

	if int(curTx) > cfg.MaxTransactions {
		s.sendException(cc, adu, &ModbusError{FC: reqFC, Code: ExcServerDeviceBusy})
		return
	}

	// Optional response delay for timeout testing.
	if cfg.ResponseDelayMs > 0 {
		timer := time.NewTimer(time.Duration(cfg.ResponseDelayMs) * time.Millisecond)
		select {
		case <-timer.C:
		case <-stopCh:
			timer.Stop()
			return
		}
	}

	// Check fault injection rules.
	for _, rule := range cfg.FaultRules {
		if !rule.Enabled {
			continue
		}
		if rule.UnitID >= 0 && rule.UnitID != int(adu.UnitID) {
			continue
		}
		if rule.FC != 0 && rule.FC != reqFC {
			continue
		}
		if rule.Mode == "no_response" {
			s.statsDropped.Add(1)
			s.logSys(fmt.Sprintf(core.Tr("异常注入: 对 FC=0x%02X Unit=%d 静默丢弃(不应答)", "Fault injection: silently dropped FC=0x%02X Unit=%d (no response)"), reqFC, adu.UnitID), true)
			return
		}
		if rule.Mode == "exception" {
			code := rule.ExceptionCode
			if code == 0 {
				code = ExcServerDeviceFailure
			}
			s.sendException(cc, adu, &ModbusError{FC: reqFC, Code: code})
			return
		}
	}

	// Unit ID routing.
	var slave *SlaveData
	if cfg.AnyUnitID {
		var ok bool
		slave, ok = s.store.Get(adu.UnitID)
		if !ok {
			slave = s.store.FallbackSlave()
		}
	} else {
		var ok bool
		slave, ok = s.store.Get(adu.UnitID)
		if !ok {
			if cfg.UnknownUnitPolicy == "ignore" {
				s.statsDropped.Add(1)
				s.logSys(fmt.Sprintf(core.Tr("未配置的 UnitID=%d，按策略忽略且不应答", "Unconfigured UnitID=%d; ignored per policy without reply"), adu.UnitID), false)
				return
			}
			s.sendException(cc, adu, &ModbusError{FC: reqFC, Code: ExcGatewayTargetNoResponse})
			return
		}
	}

	rspPDU, mbErr := HandlePDU(adu.PDU, slave, disabled)
	if mbErr != nil {
		s.sendException(cc, adu, mbErr)
		return
	}

	// Mark data dirty for write operations so UI table refreshes promptly.
	switch reqFC {
	case FCWriteSingleCoil, FCWriteSingleRegister, FCWriteMultipleCoils, FCWriteMultipleRegisters, FCMaskWriteRegister, FCReadWriteMultipleRegisters:
		s.dataDirty.Store(true)
	}

	s.sendPDU(cc, adu.TransactionID, adu.UnitID, rspPDU, false)
}

func (s *Server) sendException(cc *clientConn, req ADU, mbErr *ModbusError) {
	cc.mu.Lock()
	cc.exceptions++
	cc.mu.Unlock()
	s.statsTotalExc.Add(1)
	s.connsDirty.Store(true)
	s.sendPDU(cc, req.TransactionID, req.UnitID, mbErr.ExceptionPDU(), true)
}

func (s *Server) sendPDU(cc *clientConn, txID uint16, unitID uint8, pdu []byte, isExc bool) {
	raw, err := EncodeADU(txID, unitID, pdu)
	if err != nil {
		s.logSys(core.Tr("编码应答失败: ", "Failed to encode response: ")+err.Error(), true)
		return
	}
	if err := cc.writeFrame(raw); err != nil {
		s.logSys(fmt.Sprintf(core.Tr("发送应答失败 (%s): %v", "Failed to send response (%s): %v"), cc.remoteAddr, err), true)
		return
	}
	s.statsTotalRsp.Add(1)
	adu := ADU{
		TransactionID: txID,
		ProtocolID:    ProtocolID,
		Length:        uint16(1 + len(pdu)),
		UnitID:        unitID,
		PDU:           pdu,
	}
	summary, fields, isErr := DescribeADU(adu, false)
	tx := txID
	uid := unitID
	fc := ""
	if len(pdu) > 0 {
		fc = fmt.Sprintf("%02X", pdu[0])
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      cc.remoteAddr,
		UnitID:    &uid,
		TxID:      &tx,
		FC:        fc,
		Summary:   summary,
		RawHex:    FormatHex(raw),
		Fields:    fields,
		IsError:   isErr || isExc,
	})
}

func (s *Server) simLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	states := make(map[string]*simState)
	seed := uint32(time.Now().UnixNano())
	randNext := func() uint32 {
		seed = seed*1664525 + 1013904223
		return seed
	}

	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			s.mu.RLock()
			rules := append([]SimRule(nil), s.cfg.SimRules...)
			s.mu.RUnlock()

			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				interval := r.IntervalMs
				if interval < 100 {
					interval = 1000
				}
				st, ok := states[r.ID]
				if !ok {
					st = &simState{tick: 0, last: now}
					states[r.ID] = st
				}
				if now.Sub(st.last) < time.Duration(interval)*time.Millisecond {
					continue
				}
				st.last = now
				st.tick++

				slave := s.store.GetOrCreate(r.UnitID)
				if IsBitTable(r.Table) {
					cur := slave.GetCellDirect(r.Table, r.Address)
					var next uint16
					switch r.Mode {
					case "random":
						next = uint16(randNext() & 1)
					default:
						if cur == 0 {
							next = 1
						}
					}
					slave.SetCellDirect(r.Table, r.Address, next)
				} else {
					lo, hi := r.Min, r.Max
					if hi < lo {
						lo, hi = hi, lo
					}
					span := hi - lo
					step := r.Step
					if step == 0 {
						step = 1
					}
					var val int
					switch r.Mode {
					case "random":
						if span == 0 {
							val = lo
						} else {
							val = lo + int(randNext()%uint32(span+1))
						}
					case "sine":
						// Simple triangle/sine approximation without pulling math? math is tiny! Wait, let's use pseudo-wave with integer ops or just import math.
						// Actually triangle wave works well; wait, let's keep it exact sine? We'll use a smooth lookup table of 32 points!
						val = lo + (span*sineTable32[st.tick%32])/1000
					default: // ramp
						cur := int(slave.GetCellDirect(r.Table, r.Address))
						val = cur + step
						if val > hi || val < lo {
							val = lo
						}
					}
					if val < 0 {
						val = 0
					}
					if val > 65535 {
						val = 65535
					}
					slave.SetCellDirect(r.Table, r.Address, uint16(val))
				}
				s.dataDirty.Store(true)
			}
		}
	}
}

// Values in [0, 1000] representing 0.5*(1 + sin(2*pi*i/32)).
var sineTable32 = [32]int{
	500, 598, 691, 778, 854, 916, 962, 990,
	1000, 990, 962, 916, 854, 778, 691, 598,
	500, 402, 309, 222, 146, 84, 38, 10,
	0, 10, 38, 84, 146, 222, 309, 402,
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
				s.host.Emit("modbus:data", map[string]any{"ts": time.Now().UnixMilli()})
			}
			if s.connsDirty.Swap(false) {
				s.emitConns()
			}
		}
	}
}

func (s *Server) emitConns() {
	s.host.Emit("modbus:conns", map[string]any{
		"conns": s.ListConns(),
		"stats": s.Stats(),
	})
}

func (s *Server) logSys(msg string, isErr bool) {
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Summary:   msg,
		IsError:   isErr,
	})
}
