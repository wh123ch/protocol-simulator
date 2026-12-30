package mms

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// SimRule periodically updates a VMD variable to simulate live telemetry/status.
type SimRule struct {
	ID         string  `json:"id"`
	Enabled    bool    `json:"enabled"`
	Domain     string  `json:"domain"`
	Name       string  `json:"name"`
	Mode       string  `json:"mode"` // "sine" | "ramp" | "random" | "toggle"
	Min        float64 `json:"min"`
	Max        float64 `json:"max"`
	Step       float64 `json:"step"`
	IntervalMs int     `json:"intervalMs"`
}

// ReportRule periodically pushes an unsolicited MMS InformationReport for a DataSet.
type ReportRule struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Domain     string `json:"domain"`
	DataSet    string `json:"dataset"`
	IntervalMs int    `json:"intervalMs"`
}

// ServerConfig configures the IEC 61850 MMS server.
type ServerConfig struct {
	Host               string       `json:"host"`
	Port               int          `json:"port"`
	MaxConnections     int          `json:"maxConnections"`
	MaxPDUSize         int          `json:"maxPduSize"`
	MaxOutstanding     int          `json:"maxOutstanding"`
	TPDUSize           int          `json:"tpduSize"`
	LocalTSAP          string       `json:"localTsap"`
	LocalSSEL          string       `json:"localSsel"`
	LocalPSEL          string       `json:"localPsel"`
	AuthEnabled        bool         `json:"authEnabled"`
	AuthPassword       string       `json:"authPassword"`
	IPWhitelistEnabled bool         `json:"ipWhitelistEnabled"`
	IPWhitelist        []string     `json:"ipWhitelist"`
	ResponseDelayMs    int          `json:"responseDelayMs"`
	KeepAliveSec       int          `json:"keepAliveSec"`
	GetNameListPage    int          `json:"getNameListPage"`
	FileStoreDir       string       `json:"fileStoreDir"`
	FileChunkSize      int          `json:"fileChunkSize"`
	AllowFileWrite     bool         `json:"allowFileWrite"`
	SimRules           []SimRule    `json:"simRules"`
	ReportRules        []ReportRule `json:"reportRules"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		MaxConnections:     16,
		MaxPDUSize:         65000,
		MaxOutstanding:     10,
		TPDUSize:           DefaultTPDUSize,
		LocalTSAP:          "00 01",
		LocalSSEL:          "00 01",
		LocalPSEL:          "00 00 00 01",
		AuthEnabled:        false,
		AuthPassword:       "",
		IPWhitelistEnabled: false,
		IPWhitelist:        []string{"127.0.0.1", "::1"},
		ResponseDelayMs:    0,
		KeepAliveSec:       30,
		GetNameListPage:    50,
		FileStoreDir:       "",
		FileChunkSize:      4096,
		AllowFileWrite:     true,
		SimRules:           []SimRule{},
		ReportRules:        []ReportRule{},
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
	if c.MaxPDUSize < 512 {
		c.MaxPDUSize = 65000
	}
	if c.MaxOutstanding <= 0 || c.MaxOutstanding > 64 {
		c.MaxOutstanding = 10
	}
	if c.TPDUSize < MinTPDUSize || c.TPDUSize > MaxTPDUSize {
		c.TPDUSize = DefaultTPDUSize
	}
	if c.KeepAliveSec <= 0 {
		c.KeepAliveSec = 30
	}
	if c.ResponseDelayMs < 0 {
		c.ResponseDelayMs = 0
	}
	if c.GetNameListPage <= 0 {
		c.GetNameListPage = 50
	}
	if c.FileChunkSize <= 0 {
		c.FileChunkSize = 4096
	}
	if c.FileChunkSize < 256 {
		c.FileChunkSize = 256
	}
	if c.FileChunkSize > 32768 {
		c.FileChunkSize = 32768
	}
	if c.SimRules == nil {
		c.SimRules = []SimRule{}
	}
	if c.ReportRules == nil {
		c.ReportRules = []ReportRule{}
	}
	if c.IPWhitelist == nil {
		c.IPWhitelist = []string{}
	}
}

// ConnInfo describes a connected MMS client session.
type ConnInfo struct {
	ID         uint64 `json:"id"`
	RemoteAddr string `json:"remoteAddr"`
	State      string `json:"state"` // "tcp" | "cotp" | "associated"
	Connected  string `json:"connectedAt"`
	LastActive string `json:"lastActive"`
	TPDUSize   int    `json:"tpduSize"`
	Requests   uint64 `json:"requests"`
	Reports    uint64 `json:"reports"`
	Errors     uint64 `json:"errors"`
}

// ServerStats tracks MMS server counters.
type ServerStats struct {
	ActiveConns     int    `json:"activeConns"`
	AssociatedConns int    `json:"associatedConns"`
	TotalRequests   uint64 `json:"totalRequests"`
	TotalResponses  uint64 `json:"totalResponses"`
	TotalReports    uint64 `json:"totalReports"`
	TotalErrors     uint64 `json:"totalErrors"`
	RejectedConns   uint64 `json:"rejectedConns"`
}

type mmsServerConn struct {
	id         uint64
	conn       net.Conn
	remoteAddr string
	connected  time.Time
	writeMu    sync.Mutex
	doneCh     chan struct{}

	pendMu  sync.Mutex
	nextInv uint32
	pending map[uint32]chan pendingMMS

	mu         sync.Mutex
	state      string
	lastActive time.Time
	tpduSize   int
	maxPDUSize int
	remoteRef  uint16
	localRef   uint16
	acseCtxID  uint8
	mmsCtxID   uint8
	calledSSEL []byte
	calledPSEL []byte
	openFRSM   map[int32]struct{}
	requests   uint64
	reports    uint64
	errors     uint64
}

func (sc *mmsServerConn) writeFrames(frames [][]byte) error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	_ = sc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	for _, f := range frames {
		if _, err := sc.conn.Write(f); err != nil {
			return err
		}
	}
	return nil
}

func (sc *mmsServerConn) sendSessionData(presPayload []byte) error {
	sc.mu.Lock()
	tpdu := sc.tpduSize
	sc.mu.Unlock()
	frames, err := EncodeCOTPDataFrames(EncodeSessionDT(presPayload), tpdu)
	if err != nil {
		return err
	}
	return sc.writeFrames(frames)
}

func (sc *mmsServerConn) sendMMSData(mmsPDU []byte) error {
	sc.mu.Lock()
	ctxID := sc.mmsCtxID
	sc.mu.Unlock()
	return sc.sendSessionData(EncodePresData(ctxID, mmsPDU))
}

func (sc *mmsServerConn) trackFRSM(id int32) {
	sc.mu.Lock()
	if sc.openFRSM == nil {
		sc.openFRSM = make(map[int32]struct{})
	}
	sc.openFRSM[id] = struct{}{}
	sc.mu.Unlock()
}

func (sc *mmsServerConn) untrackFRSM(id int32) {
	sc.mu.Lock()
	delete(sc.openFRSM, id)
	sc.mu.Unlock()
}

func (sc *mmsServerConn) drainFRSM() []int32 {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	out := make([]int32, 0, len(sc.openFRSM))
	for id := range sc.openFRSM {
		out = append(out, id)
		delete(sc.openFRSM, id)
	}
	return out
}

func (sc *mmsServerConn) failAllPending(err error) {
	sc.pendMu.Lock()
	for id, ch := range sc.pending {
		delete(sc.pending, id)
		ch <- pendingMMS{err: err}
	}
	sc.pendMu.Unlock()
}

func (sc *mmsServerConn) allocInvokeID(ch chan pendingMMS) uint32 {
	sc.pendMu.Lock()
	defer sc.pendMu.Unlock()
	sc.nextInv++
	if sc.nextInv == 0 {
		sc.nextInv = 1
	}
	id := sc.nextInv
	sc.pending[id] = ch
	return id
}

func (sc *mmsServerConn) sendConfirmedReq(s *Server, invokeID uint32, pdu []byte, ch chan pendingMMS, timeout time.Duration, stopCh chan struct{}) (pendingMMS, error) {
	if err := sc.sendMMSData(pdu); err != nil {
		sc.pendMu.Lock()
		delete(sc.pending, invokeID)
		sc.pendMu.Unlock()
		return pendingMMS{}, err
	}
	s.logMMS(core.DirTX, sc.remoteAddr, pdu, "TPKT+COTP+Sess(DT)+Pres+MMS")

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rep := <-ch:
		if rep.err != nil {
			return rep, rep.err
		}
		return rep, nil
	case <-timer.C:
		sc.pendMu.Lock()
		delete(sc.pending, invokeID)
		sc.pendMu.Unlock()
		return pendingMMS{}, fmt.Errorf(core.Tr("等待客户端文件服务响应超时 (invokeID=%d)", "Timed out waiting for client file service response (invokeID=%d)"), invokeID)
	case <-sc.doneCh:
		sc.pendMu.Lock()
		delete(sc.pending, invokeID)
		sc.pendMu.Unlock()
		return pendingMMS{}, errors.New(core.Tr("客户端连接已断开", "Client connection closed"))
	case <-stopCh:
		sc.pendMu.Lock()
		delete(sc.pending, invokeID)
		sc.pendMu.Unlock()
		return pendingMMS{}, errors.New(core.Tr("服务端已停止", "Server stopped"))
	}
}

func (sc *mmsServerConn) info() ConnInfo {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return ConnInfo{
		ID:         sc.id,
		RemoteAddr: sc.remoteAddr,
		State:      sc.state,
		Connected:  sc.connected.Format("15:04:05"),
		LastActive: sc.lastActive.Format("15:04:05"),
		TPDUSize:   sc.tpduSize,
		Requests:   sc.requests,
		Reports:    sc.reports,
		Errors:     sc.errors,
	}
}

// Server implements a full OSI-over-TCP IEC 61850 MMS server.
type Server struct {
	host      core.Host
	store     *VMDStore
	fileStore *FileStore

	mu          sync.RWMutex
	cfg         ServerConfig
	whitelistIP []net.IP
	whitelistNM []*net.IPNet
	running     bool
	listener    net.Listener
	listenAddr  string
	stopCh      chan struct{}
	conns       map[uint64]*mmsServerConn
	nextConnID  uint64

	totalReq   atomic.Uint64
	totalRsp   atomic.Uint64
	totalRpt   atomic.Uint64
	totalErr   atomic.Uint64
	rejected   atomic.Uint64
	dataDirty  atomic.Bool
	connsDirty atomic.Bool
	filesDirty atomic.Bool
	wg         sync.WaitGroup
}

func NewServer(host core.Host, store *VMDStore) *Server {
	s := &Server{
		host:      host,
		store:     store,
		fileStore: NewFileStore(""),
		conns:     make(map[uint64]*mmsServerConn),
	}
	s.ApplyConfig(DefaultServerConfig())
	return s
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
	cp.ReportRules = append([]ReportRule(nil), s.cfg.ReportRules...)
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
	if strings.TrimSpace(cfg.FileStoreDir) != "" {
		if err := s.fileStore.SetRootDir(cfg.FileStoreDir); err != nil {
			s.logSys(core.Tr("设置 MMS 文件目录失败: ", "Failed to set MMS file directory: ")+err.Error(), true)
		}
	}
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	active := len(s.conns)
	assoc := 0
	for _, sc := range s.conns {
		sc.mu.Lock()
		if sc.state == "associated" {
			assoc++
		}
		sc.mu.Unlock()
	}
	s.mu.RUnlock()
	return ServerStats{
		ActiveConns:     active,
		AssociatedConns: assoc,
		TotalRequests:   s.totalReq.Load(),
		TotalResponses:  s.totalRsp.Load(),
		TotalReports:    s.totalRpt.Load(),
		TotalErrors:     s.totalErr.Load(),
		RejectedConns:   s.rejected.Load(),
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
		return errors.New(core.Tr("MMS 服务端已在运行", "MMS server is already running"))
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
	s.totalReq.Store(0)
	s.totalRsp.Store(0)
	s.totalRpt.Store(0)
	s.totalErr.Store(0)
	s.rejected.Store(0)
	stopCh := s.stopCh
	s.mu.Unlock()

	s.logSys(fmt.Sprintf(core.Tr("MMS 服务端启动，监听 %s", "MMS server started, listening on %s"), s.listenAddr), false)
	s.wg.Add(4)
	go s.acceptLoop(ln, stopCh)
	go s.simLoop(stopCh)
	go s.reportLoop(stopCh)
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
	conns := make([]*mmsServerConn, 0, len(s.conns))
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
	s.fileStore.CloseAll()
	s.logSys(core.Tr("MMS 服务端已停止", "MMS server stopped"), false)
	s.emitConns()
	return nil
}

func (s *Server) PushDataSetReport(domain, dataset string) (int, error) {
	dsName := ObjectName{Scope: "vmd", ItemID: dataset}
	if domain != "" {
		dsName = ObjectName{Scope: "domain", DomainID: domain, ItemID: dataset}
	}
	spec := VariableAccessSpec{IsListName: true, ListName: dsName}
	results, _, found := s.store.ReadSpec(spec)
	if !found {
		return 0, fmt.Errorf(core.Tr("数据集 %s 不存在", "DataSet %s not found"), dsName.String())
	}
	pdu, err := EncodeUnconfirmedInfoReport(EncodeVarAccessSpec(spec), results)
	if err != nil {
		return 0, err
	}

	s.mu.RLock()
	targets := make([]*mmsServerConn, 0, len(s.conns))
	for _, sc := range s.conns {
		sc.mu.Lock()
		assoc := sc.state == "associated"
		sc.mu.Unlock()
		if assoc {
			targets = append(targets, sc)
		}
	}
	s.mu.RUnlock()

	sent := 0
	for _, sc := range targets {
		if err := sc.sendMMSData(pdu); err != nil {
			s.logSys(fmt.Sprintf(core.Tr("推送报告失败 (%s): %v", "Failed to push report (%s): %v"), sc.remoteAddr, err), true)
			continue
		}
		sc.mu.Lock()
		sc.reports++
		sc.mu.Unlock()
		s.totalRpt.Add(1)
		s.connsDirty.Store(true)
		s.logMMS(core.DirTX, sc.remoteAddr, pdu, "TPKT+COTP+Sess+Pres+MMS")
		sent++
	}
	return sent, nil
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

		s.mu.RLock()
		ka := s.cfg.KeepAliveSec
		maxConns := s.cfg.MaxConnections
		tpdu := s.cfg.TPDUSize
		s.mu.RUnlock()

		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(time.Duration(ka) * time.Second)
		}

		now := time.Now()
		var evicted *mmsServerConn
		s.mu.Lock()
		if len(s.conns) >= maxConns {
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
		sc := &mmsServerConn{
			id:         s.nextConnID,
			conn:       conn,
			remoteAddr: remote,
			connected:  now,
			lastActive: now,
			doneCh:     make(chan struct{}),
			pending:    make(map[uint32]chan pendingMMS),
			openFRSM:   make(map[int32]struct{}),
			state:      "tcp",
			tpduSize:   tpdu,
			maxPDUSize: s.cfg.MaxPDUSize,
			localRef:   uint16(s.nextConnID),
			acseCtxID:  1,
			mmsCtxID:   3,
			calledSSEL: []byte{0x00, 0x01},
			calledPSEL: []byte{0x00, 0x00, 0x00, 0x01},
		}
		s.conns[sc.id] = sc
		s.mu.Unlock()

		if evicted != nil {
			s.logSys(fmt.Sprintf(core.Tr("连接数达上限(%d)，关闭最老连接: %s", "Max connections (%d) reached, closing oldest: %s"), maxConns, evicted.remoteAddr), false)
			_ = evicted.conn.Close()
		}
		s.logSys(fmt.Sprintf(core.Tr("客户端 TCP 已连接: %s (ID=%d)", "Client TCP connected: %s (ID=%d)"), remote, sc.id), false)
		s.connsDirty.Store(true)

		s.wg.Add(1)
		go s.serveConn(sc, stopCh)
	}
}

func (s *Server) serveConn(sc *mmsServerConn, stopCh chan struct{}) {
	defer func() {
		close(sc.doneCh)
		sc.failAllPending(errors.New(core.Tr("客户端连接已断开", "Client connection closed")))
		for _, id := range sc.drainFRSM() {
			_, _ = s.fileStore.Close(id)
		}
		_ = sc.conn.Close()
		s.mu.Lock()
		if cur, ok := s.conns[sc.id]; ok && cur == sc {
			delete(s.conns, sc.id)
		}
		s.mu.Unlock()
		s.connsDirty.Store(true)
		s.logSys(fmt.Sprintf(core.Tr("客户端已断开: %s (ID=%d)", "Client disconnected: %s (ID=%d)"), sc.remoteAddr, sc.id), false)
		s.wg.Done()
	}()

	var reasm []byte
	for {
		cotpBytes, rawTPKT, err := ReadTPKT(sc.conn)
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
		pkt, err := ParseCOTP(cotpBytes)
		if err != nil {
			s.logSys(fmt.Sprintf(core.Tr("COTP 解析失败 (%s): %v", "COTP decode failed (%s): %v"), sc.remoteAddr, err), true)
			return
		}
		sc.mu.Lock()
		sc.lastActive = time.Now()
		sc.mu.Unlock()

		switch pkt.Code {
		case COTPCodeCR:
			sum, fields := DescribeCOTP(rawTPKT, pkt)
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sc.remoteAddr,
				FC:        "CR",
				Summary:   sum,
				RawHex:    FormatHex(rawTPKT),
				Fields:    fields,
			})
			s.mu.RLock()
			cfg := s.cfg
			s.mu.RUnlock()
			negTPDU := pkt.TPDUSize
			if cfg.TPDUSize < negTPDU {
				negTPDU = cfg.TPDUSize
			}
			localTSAP, _ := ParseHexString(cfg.LocalTSAP)
			if len(pkt.CalledSel) > 0 {
				localTSAP = pkt.CalledSel
			}
			sc.mu.Lock()
			sc.remoteRef = pkt.SrcRef
			sc.tpduSize = negTPDU
			sc.state = "cotp"
			sc.mu.Unlock()
			ccFrame, err := EncodeCOTPConnect(COTPCodeCC, pkt.SrcRef, sc.localRef, negTPDU, pkt.CallingSel, localTSAP)
			if err != nil {
				return
			}
			if err := sc.writeFrames([][]byte{ccFrame}); err != nil {
				return
			}
			ccPkt, _ := ParseCOTP(ccFrame[4:])
			ccSum, ccFields := DescribeCOTP(ccFrame, ccPkt)
			s.host.Log(core.FrameLog{
				Direction: core.DirTX,
				Peer:      sc.remoteAddr,
				FC:        "CC",
				Summary:   ccSum,
				RawHex:    FormatHex(ccFrame),
				Fields:    ccFields,
			})
			s.connsDirty.Store(true)

		case COTPCodeDR:
			sum, fields := DescribeCOTP(rawTPKT, pkt)
			s.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      sc.remoteAddr,
				FC:        "DR",
				Summary:   sum,
				RawHex:    FormatHex(rawTPKT),
				Fields:    fields,
			})
			return

		case COTPCodeDT:
			reasm = append(reasm, pkt.Payload...)
			if len(reasm) > 1024*1024 {
				s.logSys(core.Tr("COTP 重组缓冲区超出 1MB，断开连接", "COTP reassembly buffer exceeded 1MB; disconnecting"), true)
				return
			}
			if !pkt.EOT {
				continue
			}
			spduBytes := reasm
			reasm = nil
			if !s.handleSession(sc, spduBytes, stopCh) {
				return
			}
		}
	}
}

func (s *Server) handleSession(sc *mmsServerConn, data []byte, stopCh chan struct{}) bool {
	spdu, err := ParseSession(data)
	if err != nil {
		s.logSys(fmt.Sprintf(core.Tr("Session 解析失败 (%s): %v", "Session decode failed (%s): %v"), sc.remoteAddr, err), true)
		return false
	}

	switch spdu.Code {
	case SPDUConnect:
		presInfo, err := ParsePresConnect(spdu.UserData)
		if err != nil {
			s.logSys(fmt.Sprintf(core.Tr("Presentation CP 解析失败: %v", "Presentation CP decode failed: %v"), err), true)
			return false
		}
		acse, err := ParseACSE(presInfo.UserData)
		if err != nil || acse.Tag != ACSEAARQ {
			s.logSys(fmt.Sprintf(core.Tr("ACSE AARQ 解析失败: %v", "ACSE AARQ decode failed: %v"), err), true)
			return false
		}
		s.logMMS(core.DirRX, sc.remoteAddr, acse.MMSUserData, "TPKT+COTP+Sess(CN)+Pres(CP)+ACSE(AARQ)+MMS")

		s.mu.RLock()
		cfg := s.cfg
		s.mu.RUnlock()

		// Optional password auth check.
		if cfg.AuthEnabled {
			if !acse.HasAuth || !bytes.Equal(acse.AuthMechOID, oidAuthPassBytes) || acse.Password != cfg.AuthPassword {
				s.logSys(fmt.Sprintf(core.Tr("ACSE 密码认证失败 (%s)", "ACSE password authentication failed (%s)"), sc.remoteAddr), true)
				errPDU := EncodeContext(PDUInitiateError, true, EncodeContext(0, true, EncodeContext(ErrClassAppRef, false, EncodeInt(0))))
				aare := EncodeAARE(1, 1, presInfo.MMSCtxID, errPDU)
				cpa := EncodePresCPA(presInfo.CalledPSEL, presInfo.ACSECtxID, aare)
				ac := EncodeSessionAC(spdu.CalledSSEL, cpa)
				frames, _ := EncodeCOTPDataFrames(ac, sc.tpduSize)
				_ = sc.writeFrames(frames)
				return false
			}
		}

		// Parse Initiate-Request and negotiate parameters.
		initReq := DefaultInitiateParams(cfg.MaxPDUSize)
		if tlv, _, err := DecodeTLV(acse.MMSUserData); err == nil && tlv.Match(ClassContext, PDUInitiateRequest) {
			initReq, _ = ParseInitiatePDU(tlv)
		}
		neg := DefaultInitiateParams(cfg.MaxPDUSize)
		if initReq.LocalDetail > 0 && initReq.LocalDetail < neg.LocalDetail {
			neg.LocalDetail = initReq.LocalDetail
		}
		if initReq.MaxOutstandingCall > 0 && initReq.MaxOutstandingCall < neg.MaxOutstandingCall {
			neg.MaxOutstandingCall = initReq.MaxOutstandingCall
		}
		if int64(cfg.MaxOutstanding) < neg.MaxOutstandingCall {
			neg.MaxOutstandingCall = int64(cfg.MaxOutstanding)
		}
		neg.MaxOutstandingCalled = neg.MaxOutstandingCall
		initRsp := EncodeInitiatePDU(true, neg)

		sc.mu.Lock()
		sc.acseCtxID = presInfo.ACSECtxID
		sc.mmsCtxID = presInfo.MMSCtxID
		sc.calledSSEL = spdu.CalledSSEL
		sc.calledPSEL = presInfo.CalledPSEL
		sc.maxPDUSize = int(neg.LocalDetail)
		sc.state = "associated"
		tpdu := sc.tpduSize
		sc.mu.Unlock()

		aare := EncodeAARE(0, 0, presInfo.MMSCtxID, initRsp)
		cpa := EncodePresCPA(presInfo.CalledPSEL, presInfo.ACSECtxID, aare)
		ac := EncodeSessionAC(spdu.CalledSSEL, cpa)
		frames, err := EncodeCOTPDataFrames(ac, tpdu)
		if err != nil {
			return false
		}
		if err := sc.writeFrames(frames); err != nil {
			return false
		}
		s.logMMS(core.DirTX, sc.remoteAddr, initRsp, "TPKT+COTP+Sess(AC)+Pres(CPA)+ACSE(AARE)+MMS")
		s.connsDirty.Store(true)
		return true

	case SPDUFinish:
		rlre := EncodeRLRE()
		pres := EncodePresData(sc.acseCtxID, rlre)
		dn := EncodeSessionSimple(SPDUDisconnect, pres)
		frames, _ := EncodeCOTPDataFrames(dn, sc.tpduSize)
		_ = sc.writeFrames(frames)
		s.logSys(fmt.Sprintf(core.Tr("ACSE RLRQ/RLRE 正常释放关联 (%s)", "ACSE RLRQ/RLRE released association (%s)"), sc.remoteAddr), false)
		return false

	case SPDUAbort:
		s.logSys(fmt.Sprintf(core.Tr("收到 Session ABORT (%s)", "Received Session ABORT (%s)"), sc.remoteAddr), true)
		return false

	case SPDUData:
		ctxID, payload, err := ParsePresData(spdu.UserData)
		if err != nil {
			s.logSys(fmt.Sprintf(core.Tr("Presentation Data 解析失败: %v", "Presentation Data decode failed: %v"), err), true)
			return false
		}
		if ctxID == sc.acseCtxID {
			acse, err := ParseACSE(payload)
			if err == nil && acse.Tag == ACSERLRQ {
				_ = sc.sendSessionData(EncodePresData(sc.acseCtxID, EncodeRLRE()))
				s.logSys(fmt.Sprintf(core.Tr("ACSE RLRQ/RLRE 释放 (%s)", "ACSE RLRQ/RLRE released (%s)"), sc.remoteAddr), false)
			}
			return false
		}
		return s.handleMMSPDU(sc, payload, stopCh)
	}
	return true
}

func (s *Server) handleMMSPDU(sc *mmsServerConn, mmsPDU []byte, stopCh chan struct{}) bool {
	s.logMMS(core.DirRX, sc.remoteAddr, mmsPDU, "TPKT+COTP+Sess(DT)+Pres+MMS")
	sc.mu.Lock()
	sc.requests++
	sc.mu.Unlock()
	s.totalReq.Add(1)
	s.connsDirty.Store(true)

	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	if cfg.ResponseDelayMs > 0 {
		timer := time.NewTimer(time.Duration(cfg.ResponseDelayMs) * time.Millisecond)
		select {
		case <-timer.C:
		case <-stopCh:
			timer.Stop()
			return false
		}
	}

	tlv, _, err := DecodeTLV(mmsPDU)
	if err != nil {
		s.totalErr.Add(1)
		return false
	}

	if tlv.Number == PDUConcludeRequest {
		rsp := EncodeConcludeResponse()
		_ = sc.sendMMSData(rsp)
		s.totalRsp.Add(1)
		s.logMMS(core.DirTX, sc.remoteAddr, rsp, "TPKT+COTP+Sess(DT)+Pres+MMS")
		return true
	}

	if tlv.Number == PDUConfirmedResponse || tlv.Number == PDUConfirmedError {
		var invID uint32
		if tlv.Number == PDUConfirmedResponse {
			dec, derr := DecodeConfirmedPDU(tlv)
			if derr != nil {
				return true
			}
			invID = dec.InvokeID
		} else {
			de, derr := DecodeConfirmedError(tlv)
			if derr != nil {
				return true
			}
			invID = de.InvokeID
		}
		sc.pendMu.Lock()
		ch, ok := sc.pending[invID]
		if ok {
			delete(sc.pending, invID)
		}
		sc.pendMu.Unlock()
		if ok {
			ch <- pendingMMS{raw: mmsPDU, tlv: tlv}
		}
		return true
	}

	if tlv.Number != PDUConfirmedRequest {
		s.logSys(fmt.Sprintf(core.Tr("未处理的 MMS PDU 类型 [%d]", "Unhandled MMS PDU type [%d]"), tlv.Number), true)
		return true
	}

	dec, err := DecodeConfirmedPDU(tlv)
	if err != nil {
		s.totalErr.Add(1)
		return true
	}

	// ObtainFile initiates reverse fileOpen/fileRead/fileClose requests on this
	// association, so it MUST run in a goroutine to keep serveConn reading replies.
	if dec.ServiceTag == SvcObtainFile {
		s.wg.Add(1)
		go s.handleObtainFile(sc, dec, cfg, stopCh)
		return true
	}

	var rsp []byte
	isErr := false
	switch dec.ServiceTag {
	case SvcStatus:
		rsp = EncodeStatusRsp(dec.InvokeID, 0, 0)

	case SvcIdentify:
		id := s.store.Identify()
		rsp = EncodeIdentifyRsp(dec.InvokeID, id.VendorName, id.ModelName, id.Revision)

	case SvcGetNameList:
		rsp = s.handleGetNameList(dec, cfg.GetNameListPage)

	case SvcRead:
		rsp, isErr = s.handleRead(dec)

	case SvcWrite:
		rsp, isErr = s.handleWrite(dec)

	case SvcGetVariableAccessAttributes:
		rsp, isErr = s.handleGetVarAttrs(dec)

	case SvcDefineNamedVariableList:
		rsp, isErr = s.handleDefineDataSet(dec)

	case SvcGetNamedVariableListAttributes:
		rsp, isErr = s.handleGetDataSetAttrs(dec)

	case SvcDeleteNamedVariableList:
		rsp, isErr = s.handleDeleteDataSet(dec)

	case SvcFileDirectory:
		rsp, isErr = s.handleFileDirectory(dec)

	case SvcFileOpen:
		rsp, isErr = s.handleFileOpen(sc, dec)

	case SvcFileRead:
		rsp, isErr = s.handleFileRead(sc, dec, cfg)

	case SvcFileClose:
		rsp, isErr = s.handleFileClose(sc, dec)

	case SvcFileRename:
		rsp, isErr = s.handleFileRename(dec, cfg)

	case SvcFileDelete:
		rsp, isErr = s.handleFileDelete(dec, cfg)

	default:
		isErr = true
		rsp = EncodeConfirmedError(dec.InvokeID, ErrClassService, 0, fmt.Sprintf("unsupported service %d", dec.ServiceTag))
	}

	if isErr {
		sc.mu.Lock()
		sc.errors++
		sc.mu.Unlock()
		s.totalErr.Add(1)
	}
	if err := sc.sendMMSData(rsp); err != nil {
		s.logSys(fmt.Sprintf(core.Tr("发送 MMS 应答失败 (%s): %v", "Failed to send MMS response (%s): %v"), sc.remoteAddr, err), true)
		return false
	}
	s.totalRsp.Add(1)
	s.logMMS(core.DirTX, sc.remoteAddr, rsp, "TPKT+COTP+Sess(DT)+Pres+MMS")
	return true
}

func (s *Server) handleGetNameList(dec DecodedConfirmed, pageSize int) []byte {
	sub, err := DecodeAllTLVs(dec.ServiceTLV.Value)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, err.Error())
	}
	var objClass int64
	var domainID string
	var continueAfter string
	for _, f := range sub {
		switch {
		case f.Match(ClassContext, 0):
			if c, _, err := DecodeTLV(f.Value); err == nil {
				objClass = DecodeInt(c.Value)
			}
		case f.Match(ClassContext, 1):
			if sc, _, err := DecodeTLV(f.Value); err == nil && sc.Number == 1 {
				domainID = string(sc.Value)
			}
		case f.Match(ClassContext, 2):
			continueAfter = string(f.Value)
		}
	}
	names, more := s.store.GetNameList(objClass, domainID, continueAfter, pageSize)
	return EncodeGetNameListRsp(dec.InvokeID, names, more)
}

func (s *Server) handleRead(dec DecodedConfirmed) ([]byte, bool) {
	sub, err := DecodeAllTLVs(dec.ServiceTLV.Value)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, err.Error()), true
	}
	specWithResult := false
	var spec VariableAccessSpec
	hasSpec := false
	for _, f := range sub {
		if f.Match(ClassContext, 0) {
			specWithResult = DecodeBool(f.Value)
		} else if f.Match(ClassContext, 1) {
			vasTLV, _, err := DecodeTLV(f.Value)
			if err != nil {
				return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, err.Error()), true
			}
			spec, err = DecodeVarAccessSpec(vasTLV)
			if err != nil {
				return EncodeConfirmedError(dec.InvokeID, ErrClassDefinition, 1, err.Error()), true
			}
			hasSpec = true
		}
	}
	if !hasSpec {
		return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, "missing variableAccessSpecification"), true
	}
	results, _, _ := s.store.ReadSpec(spec)
	var optSpec *VariableAccessSpec
	if specWithResult {
		optSpec = &spec
	}
	rsp, err := EncodeReadRsp(dec.InvokeID, optSpec, results)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassResource, 0, err.Error()), true
	}
	return rsp, false
}

func (s *Server) handleWrite(dec DecodedConfirmed) ([]byte, bool) {
	sub, err := DecodeAllTLVs(dec.ServiceTLV.Value)
	if err != nil || len(sub) < 2 {
		return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, "invalid Write request"), true
	}
	spec, err := DecodeVarAccessSpec(sub[0])
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassDefinition, 1, err.Error()), true
	}
	dataTLVs, err := DecodeAllTLVs(sub[1].Value)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, err.Error()), true
	}
	vals := make([]DataValue, 0, len(dataTLVs))
	for _, dt := range dataTLVs {
		dv, err := DecodeData(dt)
		if err != nil {
			return EncodeConfirmedError(dec.InvokeID, ErrClassDefinition, 3, err.Error()), true
		}
		vals = append(vals, dv)
	}
	results, changed := s.store.WriteSpec(spec, vals)
	if changed {
		s.dataDirty.Store(true)
	}
	return EncodeWriteRsp(dec.InvokeID, results), false
}

func (s *Server) handleGetVarAttrs(dec DecodedConfirmed) ([]byte, bool) {
	sub, err := DecodeAllTLVs(dec.ServiceTLV.Value)
	if err != nil || len(sub) == 0 {
		return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, "invalid request"), true
	}
	onTLV, _, err := DecodeTLV(sub[0].Value)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, err.Error()), true
	}
	on, err := DecodeObjectName(onTLV)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassDefinition, 1, err.Error()), true
	}
	v, ok := s.store.GetVarAttrs(on)
	if !ok {
		return EncodeConfirmedError(dec.InvokeID, ErrClassAccess, DAEObjectNonExistent, "variable not found"), true
	}
	return EncodeGetVarAccessAttrsRsp(dec.InvokeID, false, v.Value), false
}

func (s *Server) handleDefineDataSet(dec DecodedConfirmed) ([]byte, bool) {
	sub, err := DecodeAllTLVs(dec.ServiceTLV.Value)
	if err != nil || len(sub) < 2 {
		return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, "invalid DefineNamedVariableList"), true
	}
	listName, err := DecodeObjectName(sub[0])
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassDefinition, 1, err.Error()), true
	}
	items, err := DecodeAllTLVs(sub[1].Value)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, err.Error()), true
	}
	var members []ObjectName
	for _, it := range items {
		fields, err := DecodeAllTLVs(it.Value)
		if err != nil || len(fields) == 0 {
			continue
		}
		if fields[0].Match(ClassContext, 0) {
			onTLV, _, err := DecodeTLV(fields[0].Value)
			if err == nil {
				if on, err := DecodeObjectName(onTLV); err == nil {
					members = append(members, on)
				}
			}
		}
	}
	entry := DataSetEntry{
		Domain:    listName.DomainID,
		Name:      listName.ItemID,
		Deletable: true,
		Members:   members,
	}
	if listName.Scope == "vmd" {
		entry.Domain = ""
	}
	if err := s.store.DefineDataSet(entry); err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassDefinition, 5, err.Error()), true
	}
	s.dataDirty.Store(true)
	return EncodeDefineNamedVarListRsp(dec.InvokeID), false
}

func (s *Server) handleGetDataSetAttrs(dec DecodedConfirmed) ([]byte, bool) {
	onTLV, _, err := DecodeTLV(dec.ServiceTLV.Value)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, err.Error()), true
	}
	on, err := DecodeObjectName(onTLV)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassDefinition, 1, err.Error()), true
	}
	ds, ok := s.store.GetDataSet(on)
	if !ok {
		return EncodeConfirmedError(dec.InvokeID, ErrClassAccess, DAEObjectNonExistent, "dataset not found"), true
	}
	return EncodeGetNamedVarListAttrsRsp(dec.InvokeID, ds.Deletable, ds.Members), false
}

func (s *Server) handleDeleteDataSet(dec DecodedConfirmed) ([]byte, bool) {
	sub, err := DecodeAllTLVs(dec.ServiceTLV.Value)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassService, 1, err.Error()), true
	}
	var names []ObjectName
	for _, f := range sub {
		if f.Match(ClassContext, 1) {
			items, _ := DecodeAllTLVs(f.Value)
			for _, it := range items {
				if on, err := DecodeObjectName(it); err == nil {
					names = append(names, on)
				}
			}
		}
	}
	matched, deleted := s.store.DeleteDataSets(names)
	if deleted > 0 {
		s.dataDirty.Store(true)
	}
	return EncodeDeleteNamedVarListRsp(dec.InvokeID, matched, deleted), false
}

// --- File Services Handlers (mms.asn [46], [72]-[77]) ---

func (s *Server) handleFileDirectory(dec DecodedConfirmed) ([]byte, bool) {
	fileSpec, continueAfter, err := DecodeFileDirectoryReq(dec.ServiceTLV)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrFilenameSyntaxError, err.Error()), true
	}
	entries, more, err := s.fileStore.List(fileSpec, continueAfter, 50)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrOther, err.Error()), true
	}
	return EncodeFileDirectoryRsp(dec.InvokeID, entries, more), false
}

func (s *Server) handleFileOpen(sc *mmsServerConn, dec DecodedConfirmed) ([]byte, bool) {
	fileName, initialPos, err := DecodeFileOpenReq(dec.ServiceTLV)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrFilenameSyntaxError, err.Error()), true
	}
	frsmID, attrs, code, msg := s.fileStore.Open(fileName, initialPos)
	if code >= 0 {
		return EncodeConfirmedError(dec.InvokeID, ErrClassFile, code, msg), true
	}
	sc.trackFRSM(frsmID)
	return EncodeFileOpenRsp(dec.InvokeID, frsmID, attrs), false
}

func (s *Server) handleFileRead(sc *mmsServerConn, dec DecodedConfirmed, cfg ServerConfig) ([]byte, bool) {
	frsmID := int32(DecodeInt(dec.ServiceTLV.Value))
	chunk := cfg.FileChunkSize
	if chunk <= 0 {
		chunk = 4096
	}
	sc.mu.Lock()
	maxPDU := sc.maxPDUSize
	sc.mu.Unlock()
	if maxPDU > 512 && chunk > maxPDU-256 {
		chunk = maxPDU - 256
	}
	data, more, code, msg := s.fileStore.Read(frsmID, chunk)
	if code >= 0 {
		return EncodeConfirmedError(dec.InvokeID, ErrClassFile, code, msg), true
	}
	return EncodeFileReadRsp(dec.InvokeID, data, more), false
}

func (s *Server) handleFileClose(sc *mmsServerConn, dec DecodedConfirmed) ([]byte, bool) {
	frsmID := int32(DecodeInt(dec.ServiceTLV.Value))
	code, msg := s.fileStore.Close(frsmID)
	sc.untrackFRSM(frsmID)
	if code >= 0 {
		return EncodeConfirmedError(dec.InvokeID, ErrClassFile, code, msg), true
	}
	return EncodeFileCloseRsp(dec.InvokeID), false
}

func (s *Server) handleFileRename(dec DecodedConfirmed, cfg ServerConfig) ([]byte, bool) {
	if !cfg.AllowFileWrite {
		return EncodeConfirmedErrorWithInfo(dec.InvokeID, ErrClassFile, FileErrFileAccessDenied, core.Tr("服务端已禁止写入/修改文件", "Server forbids writing/modifying files"), EncodeContext(9, false, EncodeInt(1))), true
	}
	oldName, newName, err := DecodeFileRenameReq(dec.ServiceTLV)
	if err != nil {
		return EncodeConfirmedErrorWithInfo(dec.InvokeID, ErrClassFile, FileErrFilenameSyntaxError, err.Error(), EncodeContext(9, false, EncodeInt(0))), true
	}
	code, side, msg := s.fileStore.Rename(oldName, newName)
	if code >= 0 {
		return EncodeConfirmedErrorWithInfo(dec.InvokeID, ErrClassFile, code, msg, EncodeContext(9, false, EncodeInt(side))), true
	}
	s.filesDirty.Store(true)
	return EncodeFileRenameRsp(dec.InvokeID), false
}

func (s *Server) handleFileDelete(dec DecodedConfirmed, cfg ServerConfig) ([]byte, bool) {
	if !cfg.AllowFileWrite {
		return EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrFileAccessDenied, core.Tr("服务端已禁止删除文件", "Server forbids deleting files")), true
	}
	name, err := DecodeFileNameContent(dec.ServiceTLV.Value)
	if err != nil {
		return EncodeConfirmedError(dec.InvokeID, ErrClassFile, FileErrFilenameSyntaxError, err.Error()), true
	}
	code, msg := s.fileStore.Delete(name)
	if code >= 0 {
		return EncodeConfirmedError(dec.InvokeID, ErrClassFile, code, msg), true
	}
	s.filesDirty.Store(true)
	return EncodeFileDeleteRsp(dec.InvokeID), false
}

func (s *Server) handleObtainFile(sc *mmsServerConn, dec DecodedConfirmed, cfg ServerConfig, stopCh chan struct{}) {
	defer s.wg.Done()
	sendErr := func(errCode int64, side int64, msg string) {
		sc.mu.Lock()
		sc.errors++
		sc.mu.Unlock()
		s.totalErr.Add(1)
		rsp := EncodeConfirmedErrorWithInfo(dec.InvokeID, ErrClassFile, errCode, msg, EncodeContext(0, false, EncodeInt(side)))
		if err := sc.sendMMSData(rsp); err == nil {
			s.totalRsp.Add(1)
			s.logMMS(core.DirTX, sc.remoteAddr, rsp, "TPKT+COTP+Sess(DT)+Pres+MMS")
		}
	}

	if !cfg.AllowFileWrite {
		sendErr(FileErrFileAccessDenied, 1, core.Tr("服务端已禁止上传/写入文件", "Server forbids uploading/writing files"))
		return
	}
	hasSrcServer, srcFile, dstFile, err := DecodeObtainFileReq(dec.ServiceTLV)
	if err != nil {
		sendErr(FileErrFilenameSyntaxError, 0, err.Error())
		return
	}
	if hasSrcServer {
		sendErr(FileErrOther, 0, core.Tr("暂不支持第三方 sourceFileServer，请留空以从当前客户端拉取", "Third-party sourceFileServer not supported; leave empty to pull from current client"))
		return
	}
	if strings.TrimSpace(srcFile) == "" {
		sendErr(FileErrFilenameSyntaxError, 0, core.Tr("sourceFile 不能为空", "sourceFile cannot be empty"))
		return
	}
	if strings.TrimSpace(dstFile) == "" {
		dstFile = srcFile
	}

	tmpPath, finalPath, normDst, fcode, fmsg := s.fileStore.CreateTempTarget(dstFile)
	if fcode >= 0 {
		sendErr(fcode, 1, fmsg)
		return
	}
	tmpFile, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		_ = os.Remove(tmpPath)
		sendErr(FileErrInsufficientSpace, 1, err.Error())
		return
	}
	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	// 1. Reverse FileOpen -> client
	openCh := make(chan pendingMMS, 1)
	openID := sc.allocInvokeID(openCh)
	openRep, err := sc.sendConfirmedReq(s, openID, EncodeFileOpenReq(openID, srcFile, 0), openCh, 10*time.Second, stopCh)
	if err != nil {
		cleanupTmp()
		sendErr(FileErrOther, 0, core.Tr("向客户端发起 FileOpen 失败: ", "Failed to initiate FileOpen to client: ")+err.Error())
		return
	}
	if openRep.tlv.Number == PDUConfirmedError {
		de, _ := DecodeConfirmedError(openRep.tlv)
		cleanupTmp()
		sendErr(FileErrFileNonExistent, 0, core.Tr("客户端 FileOpen 返回错误: ", "Client FileOpen returned error: ")+de.Desc)
		return
	}
	openDec, err := DecodeConfirmedPDU(openRep.tlv)
	if err != nil || openDec.ServiceTag != SvcFileOpen {
		cleanupTmp()
		sendErr(FileErrOther, 0, core.Tr("客户端 FileOpen 应答格式无效", "Invalid client FileOpen response format"))
		return
	}
	frsmID, _, err := DecodeFileOpenRsp(openDec.ServiceTLV)
	if err != nil {
		cleanupTmp()
		sendErr(FileErrOther, 0, core.Tr("解析 FileOpen 应答失败: ", "Failed to decode FileOpen response: ")+err.Error())
		return
	}

	closeRemote := func() {
		cCh := make(chan pendingMMS, 1)
		cID := sc.allocInvokeID(cCh)
		_, _ = sc.sendConfirmedReq(s, cID, EncodeFileCloseReq(cID, frsmID), cCh, 5*time.Second, stopCh)
	}

	// 2. Reverse FileRead loop
	var totalBytes int64
	for {
		rCh := make(chan pendingMMS, 1)
		rID := sc.allocInvokeID(rCh)
		rRep, err := sc.sendConfirmedReq(s, rID, EncodeFileReadReq(rID, frsmID), rCh, 10*time.Second, stopCh)
		if err != nil {
			closeRemote()
			cleanupTmp()
			sendErr(FileErrOther, 0, core.Tr("FileRead 失败: ", "FileRead failed: ")+err.Error())
			return
		}
		if rRep.tlv.Number == PDUConfirmedError {
			de, _ := DecodeConfirmedError(rRep.tlv)
			closeRemote()
			cleanupTmp()
			sendErr(FileErrOther, 0, core.Tr("客户端 FileRead 返回错误: ", "Client FileRead returned error: ")+de.Desc)
			return
		}
		rDec, err := DecodeConfirmedPDU(rRep.tlv)
		if err != nil || rDec.ServiceTag != SvcFileRead {
			closeRemote()
			cleanupTmp()
			sendErr(FileErrOther, 0, core.Tr("客户端 FileRead 应答格式无效", "Invalid client FileRead response format"))
			return
		}
		chunk, more, err := DecodeFileReadRsp(rDec.ServiceTLV)
		if err != nil {
			closeRemote()
			cleanupTmp()
			sendErr(FileErrOther, 0, core.Tr("解析 FileRead 应答失败: ", "Failed to decode FileRead response: ")+err.Error())
			return
		}
		totalBytes += int64(len(chunk))
		if totalBytes > maxMMSFileSizeBytes {
			closeRemote()
			cleanupTmp()
			sendErr(FileErrInsufficientSpace, 1, core.Tr("文件超过 256MB 大小限制", "File exceeds 256MB size limit"))
			return
		}
		if len(chunk) > 0 {
			if _, werr := tmpFile.Write(chunk); werr != nil {
				closeRemote()
				cleanupTmp()
				sendErr(FileErrInsufficientSpace, 1, werr.Error())
				return
			}
		}
		if !more {
			break
		}
	}

	// 3. Reverse FileClose
	closeRemote()
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		sendErr(FileErrInsufficientSpace, 1, err.Error())
		return
	}
	if code, msg := s.fileStore.CommitTempTarget(tmpPath, finalPath); code >= 0 {
		sendErr(code, 1, msg)
		return
	}

	s.logSys(fmt.Sprintf(core.Tr("ObtainFile 接收成功: %s ← %s (%d 字节, %s)", "ObtainFile received: %s ← %s (%d bytes, %s)"), normDst, srcFile, totalBytes, sc.remoteAddr), false)
	s.filesDirty.Store(true)
	rsp := EncodeObtainFileRsp(dec.InvokeID)
	if err := sc.sendMMSData(rsp); err == nil {
		s.totalRsp.Add(1)
		s.logMMS(core.DirTX, sc.remoteAddr, rsp, "TPKT+COTP+Sess(DT)+Pres+MMS")
	}
}

// --- Simulation, Periodic Reporting & Event Loops ---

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
			s.mu.RLock()
			rules := append([]SimRule(nil), s.cfg.SimRules...)
			s.mu.RUnlock()

			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				iv := r.IntervalMs
				if iv < 100 {
					iv = 1000
				}
				if prev, ok := last[r.ID]; ok && now.Sub(prev) < time.Duration(iv)*time.Millisecond {
					continue
				}
				last[r.ID] = now
				ticks[r.ID]++

				v, ok := s.store.GetVariableDirect(r.Domain, r.Name)
				if !ok {
					continue
				}
				val := v.Value
				lo, hi := r.Min, r.Max
				if hi < lo {
					lo, hi = hi, lo
				}
				step := r.Step
				if step == 0 {
					step = 1
				}
				switch val.Type {
				case "boolean":
					if r.Mode == "random" {
						val.BoolVal = randF() >= 0.5
					} else {
						val.BoolVal = !val.BoolVal
					}
				case "integer", "bcd":
					switch r.Mode {
					case "random":
						val.IntVal = int64(lo + randF()*(hi-lo))
					case "sine":
						val.IntVal = int64(lo + (hi-lo)*simSine32[ticks[r.ID]%32])
					default:
						next := float64(val.IntVal) + step
						if next > hi || next < lo {
							next = lo
						}
						val.IntVal = int64(next)
					}
				case "unsigned":
					switch r.Mode {
					case "random":
						val.UintVal = uint64(max(0, lo+randF()*(hi-lo)))
					case "sine":
						val.UintVal = uint64(max(0, lo+(hi-lo)*simSine32[ticks[r.ID]%32]))
					default:
						next := float64(val.UintVal) + step
						if next > hi || next < lo {
							next = lo
						}
						val.UintVal = uint64(max(0, next))
					}
				case "float32", "float64":
					switch r.Mode {
					case "random":
						val.FloatVal = float64(int((lo+randF()*(hi-lo))*100)) / 100
					case "sine":
						val.FloatVal = float64(int((lo+(hi-lo)*simSine32[ticks[r.ID]%32])*100)) / 100
					default:
						next := val.FloatVal + step
						if next > hi || next < lo {
							next = lo
						}
						val.FloatVal = float64(int(next*100)) / 100
					}
				case "bit-string":
					if val.StrVal == "01" {
						val.StrVal = "10"
					} else {
						val.StrVal = "01"
					}
				case "utc-time":
					val.StrVal = now.UTC().Format("2006-01-02T15:04:05.000Z")
				}
				s.store.SetVariableValueDirect(r.Domain, r.Name, val)
				s.dataDirty.Store(true)
			}
		}
	}
}

func (s *Server) reportLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	last := make(map[string]time.Time)

	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			s.mu.RLock()
			rules := append([]ReportRule(nil), s.cfg.ReportRules...)
			s.mu.RUnlock()

			for _, r := range rules {
				if !r.Enabled || r.DataSet == "" {
					continue
				}
				iv := r.IntervalMs
				if iv < 200 {
					iv = 2000
				}
				if prev, ok := last[r.ID]; ok && now.Sub(prev) < time.Duration(iv)*time.Millisecond {
					continue
				}
				last[r.ID] = now
				_, _ = s.PushDataSetReport(r.Domain, r.DataSet)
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
				s.host.Emit("mms:data", map[string]any{"ts": time.Now().UnixMilli()})
			}
			if s.connsDirty.Swap(false) {
				s.emitConns()
			}
			if s.filesDirty.Swap(false) {
				if entries, _, err := s.fileStore.List("", "", 500); err == nil {
					s.host.Emit("mms:files", map[string]any{
						"dir":   s.fileStore.RootDir(),
						"files": entries,
					})
				}
			}
		}
	}
}

func (s *Server) emitConns() {
	s.host.Emit("mms:conns", map[string]any{
		"conns": s.ListConns(),
		"stats": s.Stats(),
	})
}

func (s *Server) logMMS(dir core.Direction, peer string, mmsPDU []byte, layerNote string) {
	sum, invID, fc, fields, isErr := DescribeMMS(mmsPDU, layerNote)
	var tx *uint16
	if invID != nil {
		v := uint16(*invID)
		tx = &v
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		TxID:      tx,
		FC:        fc,
		Summary:   sum,
		RawHex:    FormatHex(mmsPDU),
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
