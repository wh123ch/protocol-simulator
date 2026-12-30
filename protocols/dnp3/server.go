package dnp3

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ConnInfo describes an active master TCP session connected to the DNP3 outstation.
type ConnInfo struct {
	ID          uint64 `json:"id"`
	RemoteAddr  string `json:"remoteAddr"`
	MasterAddr  uint16 `json:"masterAddr"`
	ConnectedAt string `json:"connectedAt"`
	LastActive  string `json:"lastActive"`
	RxFrames    uint64 `json:"rxFrames"`
	TxFrames    uint64 `json:"txFrames"`
	UnsolSent   uint64 `json:"unsolSent"`
	Errors      uint64 `json:"errors"`
}

// ServerStats reports aggregate outstation metrics.
type ServerStats struct {
	ActiveConns   int    `json:"activeConns"`
	TotalRx       uint64 `json:"totalRx"`
	TotalTx       uint64 `json:"totalTx"`
	TotalUnsol    uint64 `json:"totalUnsol"`
	TotalErrors   uint64 `json:"totalErrors"`
	RejectedConns uint64 `json:"rejectedConns"`
	Class1Events  int    `json:"class1Events"`
	Class2Events  int    `json:"class2Events"`
	Class3Events  int    `json:"class3Events"`
	EventOverflow bool   `json:"eventOverflow"`
	UnsolEnabled  bool   `json:"unsolEnabled"`
	DeviceRestart bool   `json:"deviceRestart"`
	NeedTime      bool   `json:"needTime"`
	TimeOffsetMs  int64  `json:"timeOffsetMs"`
}

type pendingSBO struct {
	kind      string // "bo" | "ao"
	index     uint16
	crob      CROB
	aob       AOCommand
	expiresAt time.Time
}

type serverSession struct {
	id         uint64
	conn       net.Conn
	remoteAddr string
	connected  time.Time
	writeMu    sync.Mutex

	mu             sync.Mutex
	masterAddr     uint16
	transSeq       byte
	unsolSeq       byte
	unsolEnabled   [4]bool // index 1..3
	pendingUnsol   map[uint64]bool
	pendingUnsolSq byte
	awaitUnsolCon  bool
	assembler      TransportAssembler
	lastActive     time.Time
	rxFrames       uint64
	txFrames       uint64
	unsolSent      uint64
	errCount       uint64
}

func (sess *serverSession) info() ConnInfo {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return ConnInfo{
		ID:          sess.id,
		RemoteAddr:  sess.remoteAddr,
		MasterAddr:  sess.masterAddr,
		ConnectedAt: sess.connected.Format("15:04:05"),
		LastActive:  sess.lastActive.Format("15:04:05"),
		RxFrames:    sess.rxFrames,
		TxFrames:    sess.txFrames,
		UnsolSent:   sess.unsolSent,
		Errors:      sess.errCount,
	}
}

// Server implements an IEEE 1815-2012 DNP3 outstation over TCP.
type Server struct {
	host  core.Host
	store *PointStore

	mu            sync.RWMutex
	cfg           ServerConfig
	running       bool
	listener      net.Listener
	listenAddr    string
	stopCh        chan struct{}
	nextID        uint64
	sessions      map[uint64]*serverSession
	whitelistIP   []net.IP
	whitelistNM   []*net.IPNet
	deviceRestart bool
	needTime      bool
	timeOffsetMs  int64
	recordedTime  int64
	pendingSBOs   map[string]pendingSBO

	totalRx    atomic.Uint64
	totalTx    atomic.Uint64
	totalUnsol atomic.Uint64
	totalErr   atomic.Uint64
	rejected   atomic.Uint64
	ptDirty    atomic.Bool
	connDirty  atomic.Bool
	wg         sync.WaitGroup
}

func NewServer(host core.Host, store *PointStore) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:          host,
		store:         store,
		cfg:           cfg,
		sessions:      make(map[uint64]*serverSession),
		pendingSBOs:   make(map[string]pendingSBO),
		deviceRestart: true,
		needTime:      true,
	}
	s.ApplyConfig(cfg)
	return s
}

func (s *Server) Store() *PointStore { return s.store }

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
	var nms []*net.IPNet
	for _, entry := range cfg.IPWhitelist {
		if ip := net.ParseIP(entry); ip != nil {
			ips = append(ips, ip)
			continue
		}
		if _, nm, err := net.ParseCIDR(entry); err == nil {
			nms = append(nms, nm)
		}
	}
	s.mu.Lock()
	s.cfg = cfg
	s.whitelistIP = ips
	s.whitelistNM = nms
	s.mu.Unlock()
	s.store.SetMaxEvents(cfg.MaxEventBuffer)
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) ListConns() []ConnInfo {
	s.mu.RLock()
	out := make([]ConnInfo, 0, len(s.sessions))
	for _, sess := range s.sessions {
		out = append(out, sess.info())
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) Stats() ServerStats {
	c1, c2, c3, ov := s.store.EventCounts()
	s.mu.RLock()
	active := len(s.sessions)
	unsolOn := s.cfg.UnsolicitedEnabled
	for _, sess := range s.sessions {
		sess.mu.Lock()
		if sess.unsolEnabled[1] || sess.unsolEnabled[2] || sess.unsolEnabled[3] {
			unsolOn = true
		}
		sess.mu.Unlock()
	}
	dr := s.deviceRestart
	nt := s.needTime
	toff := s.timeOffsetMs
	s.mu.RUnlock()
	return ServerStats{
		ActiveConns:   active,
		TotalRx:       s.totalRx.Load(),
		TotalTx:       s.totalTx.Load(),
		TotalUnsol:    s.totalUnsol.Load(),
		TotalErrors:   s.totalErr.Load(),
		RejectedConns: s.rejected.Load(),
		Class1Events:  c1,
		Class2Events:  c2,
		Class3Events:  c3,
		EventOverflow: ov,
		UnsolEnabled:  unsolOn,
		DeviceRestart: dr,
		NeedTime:      nt,
		TimeOffsetMs:  toff,
	}
}

func (s *Server) DisconnectConn(id uint64) bool {
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	_ = sess.conn.Close()
	return true
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("DNP3 服务端已在运行", "DNP3 server is already running"))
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
	s.deviceRestart = true
	s.needTime = true
	s.pendingSBOs = make(map[string]pendingSBO)
	s.totalRx.Store(0)
	s.totalTx.Store(0)
	s.totalUnsol.Store(0)
	s.totalErr.Store(0)
	s.rejected.Store(0)
	stopCh := s.stopCh
	s.mu.Unlock()

	s.logSys(fmt.Sprintf(core.Tr("DNP3 Outstation 启动，监听 %s (站址=%d)", "DNP3 Outstation started, listening on %s (Addr=%d)"), s.listenAddr, cfg.LocalAddr), false)
	s.wg.Add(4)
	go s.acceptLoop(ln, stopCh)
	go s.unsolLoop(stopCh)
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
	list := make([]*serverSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		list = append(list, sess)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, sess := range list {
		_ = sess.conn.Close()
	}
	s.wg.Wait()
	s.logSys(core.Tr("DNP3 Outstation 已停止", "DNP3 Outstation stopped"), false)
	s.emitConns()
	return nil
}

func (s *Server) isIPAllowed(remoteAddr string) bool {
	s.mu.RLock()
	enabled := s.cfg.IPWhitelistEnabled
	ips := s.whitelistIP
	nms := s.whitelistNM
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
	for _, nm := range nms {
		if nm.Contains(ip) {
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
			s.host.NotifyStopped(core.Tr("DNP3 监听异常: ", "DNP3 listen error: ") + err.Error())
			return
		}
		remote := conn.RemoteAddr().String()
		if !s.isIPAllowed(remote) {
			s.rejected.Add(1)
			s.logSys(core.Tr("拒绝未授权 IP: ", "Rejected unauthorized IP: ")+remote, true)
			_ = conn.Close()
			continue
		}
		cfg := s.GetConfig()
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		if len(s.sessions) >= cfg.MaxConnections {
			s.mu.Unlock()
			s.rejected.Add(1)
			s.logSys(fmt.Sprintf(core.Tr("连接数达上限(%d)，拒绝 %s", "Max connections (%d) reached, rejecting %s"), cfg.MaxConnections, remote), true)
			_ = conn.Close()
			continue
		}
		s.nextID++
		now := time.Now()
		sess := &serverSession{
			id:         s.nextID,
			conn:       conn,
			remoteAddr: remote,
			connected:  now,
			lastActive: now,
			masterAddr: cfg.MasterAddr,
		}
		if cfg.UnsolicitedEnabled {
			sess.unsolEnabled[1] = true
			sess.unsolEnabled[2] = true
			sess.unsolEnabled[3] = true
		}
		s.sessions[sess.id] = sess
		s.wg.Add(1)
		s.mu.Unlock()

		s.logSys(fmt.Sprintf(core.Tr("DNP3 主站已连接: %s (ID=%d)", "DNP3 master connected: %s (ID=%d)"), remote, sess.id), false)
		s.connDirty.Store(true)
		go s.serveSession(sess)
	}
}

func (s *Server) serveSession(sess *serverSession) {
	defer func() {
		_ = sess.conn.Close()
		s.mu.Lock()
		delete(s.sessions, sess.id)
		s.mu.Unlock()
		s.connDirty.Store(true)
		s.logSys(fmt.Sprintf(core.Tr("DNP3 主站已断开: %s (ID=%d)", "DNP3 master disconnected: %s (ID=%d)"), sess.remoteAddr, sess.id), false)
		s.wg.Done()
	}()

	for {
		frame, raw, err := ReadLinkFrame(sess.conn)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.totalErr.Add(1)
				sess.mu.Lock()
				sess.errCount++
				sess.mu.Unlock()
				s.logSys(fmt.Sprintf(core.Tr("DNP3 链路帧错误 (%s): %v", "DNP3 link frame error (%s): %v"), sess.remoteAddr, err), true)
			}
			return
		}
		cfg := s.GetConfig()
		s.totalRx.Add(1)
		sess.mu.Lock()
		sess.lastActive = time.Now()
		sess.rxFrames++
		sess.masterAddr = frame.Src
		sess.mu.Unlock()
		s.connDirty.Store(true)

		s.logLink(core.DirRX, sess.remoteAddr, frame, raw, false)

		if cfg.StrictAddr && frame.Dst != cfg.LocalAddr && frame.Dst != BroadcastAddr {
			continue
		}
		if cfg.MasterAddr != 0 && frame.Src != cfg.MasterAddr {
			continue
		}
		if !frame.PRM {
			continue
		}
		isBroadcast := frame.Dst == BroadcastAddr

		switch frame.FC {
		case LinkPriResetStates, LinkPriTestStates:
			_ = s.sendLinkFrame(sess, LinkFrame{Dir: false, PRM: false, FC: LinkSecACK, Dst: frame.Src, Src: cfg.LocalAddr})
		case LinkPriReqLinkStatus:
			_ = s.sendLinkFrame(sess, LinkFrame{Dir: false, PRM: false, FC: LinkSecLinkStatus, Dst: frame.Src, Src: cfg.LocalAddr})
		case LinkPriConfirmedData:
			_ = s.sendLinkFrame(sess, LinkFrame{Dir: false, PRM: false, FC: LinkSecACK, Dst: frame.Src, Src: cfg.LocalAddr})
			s.handleUserData(sess, frame.Src, frame.Data, isBroadcast, cfg)
		case LinkPriUnconfirmedData:
			s.handleUserData(sess, frame.Src, frame.Data, isBroadcast, cfg)
		default:
			_ = s.sendLinkFrame(sess, LinkFrame{Dir: false, PRM: false, FC: LinkSecNotSupported, Dst: frame.Src, Src: cfg.LocalAddr})
		}
	}
}

func (s *Server) sendLinkFrame(sess *serverSession, f LinkFrame) error {
	raw, err := EncodeLinkFrame(f)
	if err != nil {
		return err
	}
	sess.writeMu.Lock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, werr := sess.conn.Write(raw)
	sess.writeMu.Unlock()
	if werr != nil {
		return werr
	}
	s.totalTx.Add(1)
	sess.mu.Lock()
	sess.txFrames++
	sess.mu.Unlock()
	s.connDirty.Store(true)
	s.logLink(core.DirTX, sess.remoteAddr, f, raw, false)
	return nil
}

func (s *Server) sendAPDU(sess *serverSession, dst uint16, src uint16, apdu []byte) error {
	sess.mu.Lock()
	segs, nextSeq := SegmentTransport(apdu, sess.transSeq)
	sess.transSeq = nextSeq
	sess.mu.Unlock()
	for _, seg := range segs {
		f := LinkFrame{
			Dir:  false,
			PRM:  true,
			FC:   LinkPriUnconfirmedData,
			Dst:  dst,
			Src:  src,
			Data: seg,
		}
		if err := s.sendLinkFrame(sess, f); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleUserData(sess *serverSession, masterAddr uint16, seg []byte, isBroadcast bool, cfg ServerConfig) {
	sess.mu.Lock()
	apduBytes, done, err := sess.assembler.Push(seg)
	sess.mu.Unlock()
	if err != nil {
		s.totalErr.Add(1)
		s.logSys(core.Tr("传输层重组失败: ", "Transport reassembly failed: ")+err.Error(), true)
		return
	}
	if !done {
		return
	}
	req, err := ParseAppPDU(apduBytes, false)
	if err != nil {
		s.totalErr.Add(1)
		s.logSys(core.Tr("应用层解析失败: ", "Application layer parse failed: ")+err.Error(), true)
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      sess.remoteAddr,
		FC:        AppFuncName(req.FC),
		Summary:   fmt.Sprintf("APDU %s (SEQ=%d, %dB)", AppFuncName(req.FC), req.SEQ, len(apduBytes)),
		RawHex:    FormatHex(apduBytes),
		Fields:    DescribeAPDUFields(apduBytes, false),
	})

	if cfg.ResponseDelayMs > 0 {
		time.Sleep(time.Duration(cfg.ResponseDelayMs) * time.Millisecond)
	}

	var iin2 byte
	var rspObjs []byte
	needCon := false
	noReply := false

	switch req.FC {
	case FCCONFIRM:
		sess.mu.Lock()
		if sess.awaitUnsolCon && req.SEQ == sess.pendingUnsolSq {
			ackSet := sess.pendingUnsol
			sess.pendingUnsol = nil
			sess.awaitUnsolCon = false
			sess.mu.Unlock()
			s.store.AckEvents(ackSet)
			s.connDirty.Store(true)
			return
		}
		sess.mu.Unlock()
		return

	case FCREAD:
		rspObjs, iin2, needCon = s.handleRead(req.Objects)

	case FCWRITE:
		iin2 = s.handleWrite(req.Objects)

	case FCSELECT:
		rspObjs, iin2 = s.handleControl(req.FC, req.Objects, cfg)

	case FCOPERATE:
		rspObjs, iin2 = s.handleControl(req.FC, req.Objects, cfg)

	case FCDIRECTOPERATE:
		rspObjs, iin2 = s.handleControl(req.FC, req.Objects, cfg)

	case FCDIRECTOPERATENR:
		_, _ = s.handleControl(req.FC, req.Objects, cfg)
		noReply = true

	case FCIMMFREEZE, FCFREEZECLEAR:
		iin2 = s.handleFreeze(req.Objects, req.FC == FCFREEZECLEAR)

	case FCIMMFREEZENR, FCFREEZECLEARNR:
		_ = s.handleFreeze(req.Objects, req.FC == FCFREEZECLEARNR)
		noReply = true

	case FCCOLDRESTART:
		s.mu.Lock()
		s.deviceRestart = true
		s.mu.Unlock()
		rspObjs = append(EncodeObjHeader(52, 2, QualCount8, 0, 0, 1), 0xF4, 0x01) // 500ms

	case FCWARMRESTART:
		rspObjs = append(EncodeObjHeader(52, 2, QualCount8, 0, 0, 1), 0x64, 0x00) // 100ms

	case FCENABLEUNSOLICITED:
		iin2 = s.handleSetUnsol(sess, req.Objects, true)

	case FCDISABLEUNSOLICITED:
		iin2 = s.handleSetUnsol(sess, req.Objects, false)

	case FCASSIGNCLASS:
		iin2 = s.handleAssignClass(req.Objects)

	case FCDELAYMEASURE:
		rspObjs = append(EncodeObjHeader(52, 2, QualCount8, 0, 0, 1), 0x05, 0x00) // 5ms

	case FCRECORDCURRENTTIME:
		s.mu.Lock()
		s.recordedTime = time.Now().UnixMilli() + s.timeOffsetMs
		s.mu.Unlock()

	default:
		iin2 |= IIN2NoFuncCode
	}

	if noReply || isBroadcast {
		return
	}
	iin1, extraIIN2 := s.buildIIN(isBroadcast)
	iin2 |= extraIIN2
	rsp := EncodeAppResponse(req.SEQ, FCRESPONSE, needCon, false, iin1, iin2, rspObjs)
	s.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      sess.remoteAddr,
		FC:        "RESPONSE",
		Summary:   fmt.Sprintf("RESPONSE (SEQ=%d, IIN=%s, %dB)", req.SEQ, DescribeIIN(iin1, iin2), len(rspObjs)),
		RawHex:    FormatHex(rsp),
		Fields:    DescribeAPDUFields(rsp, true),
		IsError:   iin2&(IIN2NoFuncCode|IIN2ObjectUnknown|IIN2ParamError) != 0,
	})
	_ = s.sendAPDU(sess, masterAddr, cfg.LocalAddr, rsp)
}

func (s *Server) buildIIN(isBroadcast bool) (iin1, iin2 byte) {
	evFlags, ov := s.store.PeekClassFlags()
	iin1 |= evFlags
	if ov {
		iin2 |= IIN2EventOverflow
	}
	s.mu.RLock()
	if isBroadcast {
		iin1 |= IIN1Broadcast
	}
	if s.deviceRestart {
		iin1 |= IIN1DeviceRestart
	}
	if s.needTime {
		iin1 |= IIN1NeedTime
	}
	s.mu.RUnlock()
	return iin1, iin2
}

func (s *Server) handleRead(data []byte) (rsp []byte, iin2 byte, needCon bool) {
	off := 0
	for off < len(data) {
		g, v, q, start, stop, count, next, err := ReadObjRange(data, off)
		if err != nil {
			return rsp, iin2 | IIN2ParamError, needCon
		}
		off = next
		switch g {
		case 60: // Class 0/1/2/3
			switch v {
			case 1: // Class 0 Integrity static scan (preserve per-point default StaticVar)
				for _, kind := range []string{"bi", "dbi", "bo", "counter", "ai", "ao"} {
					pts := s.store.ListByKind(kind)
					g := staticGroupForKind(kind)
					rsp = append(rsp, encodeStaticPointsByVar(g, 0, pts)...)
				}
			case 2, 3, 4: // Class 1, 2, 3 events
				class := int(v - 1)
				maxN := 0
				if q == QualCount8 || q == QualCount16 {
					maxN = int(count)
				}
				evs := s.store.PopEvents(class, maxN)
				if len(evs) > 0 {
					rsp = append(rsp, EncodeEventList(evs, 0, 0)...)
				}
			default:
				iin2 |= IIN2ObjectUnknown
			}

		case 1, 3, 10, 20, 21, 30, 31, 40: // Static groups
			kind := groupToKind(g)
			pts := s.store.ListByKind(kind)
			selected := filterPoints(pts, q, start, stop, count)
			if len(selected) > 0 {
				block := encodeStaticPointsByVar(g, v, selected)
				if block == nil {
					iin2 |= IIN2ObjectUnknown
				} else {
					rsp = append(rsp, block...)
				}
			}

		case 2, 4, 22, 23, 32, 33: // Explicit event group read
			kind := groupToKind(g)
			frozen := g == 23 || g == 33
			maxN := 0
			if q == QualCount8 || q == QualCount16 {
				maxN = int(count)
			}
			allEvs := s.store.PopEvents(0, 0)
			var matched []EventItem
			var unmatched []EventItem
			for _, ev := range allEvs {
				if ev.Kind == kind && ev.Frozen == frozen && (maxN == 0 || len(matched) < maxN) {
					matched = append(matched, ev)
				} else {
					unmatched = append(unmatched, ev)
				}
			}
			if len(unmatched) > 0 {
				s.store.mu.Lock()
				for _, ev := range unmatched {
					s.store.enqueueEventLocked(ev)
				}
				s.store.mu.Unlock()
			}
			if len(matched) > 0 {
				rsp = append(rsp, EncodeEventList(matched, g, v)...)
			}

		case 50:
			if v == 1 || v == 3 {
				s.mu.RLock()
				ts := time.Now().UnixMilli() + s.timeOffsetMs
				if v == 3 && s.recordedTime > 0 {
					ts = s.recordedTime
				}
				s.mu.RUnlock()
				rsp = append(rsp, EncodeObjHeader(50, v, QualCount8, 0, 0, 1)...)
				rsp = append(rsp, EncodeDNPTime(ts)...)
			} else {
				iin2 |= IIN2ObjectUnknown
			}

		default:
			iin2 |= IIN2ObjectUnknown
		}
	}
	return rsp, iin2, needCon
}

func encodeStaticPointsByVar(g, requestedVar byte, pts []PointDef) []byte {
	if len(pts) == 0 {
		return nil
	}
	if requestedVar != 0 || g == 21 || g == 31 {
		return EncodeStaticGroup(g, requestedVar, pts)
	}
	var out []byte
	for i := 0; i < len(pts); {
		v := pts[i].StaticVar
		j := i + 1
		for j < len(pts) && pts[j].StaticVar == v {
			j++
		}
		block := EncodeStaticGroup(g, v, pts[i:j])
		if block == nil {
			return nil
		}
		out = append(out, block...)
		i = j
	}
	return out
}

func filterPoints(pts []PointDef, q byte, start, stop, count uint32) []PointDef {
	if q == QualAllObjects {
		return pts
	}
	if q == QualCount8 || q == QualCount16 {
		if int(count) >= len(pts) {
			return pts
		}
		return pts[:count]
	}
	var out []PointDef
	for _, p := range pts {
		if uint32(p.Index) >= start && uint32(p.Index) <= stop {
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) handleWrite(data []byte) byte {
	var iin2 byte
	off := 0
	for off < len(data) {
		g, v, q, start, stop, count, next, err := ReadObjRange(data, off)
		if err != nil {
			return iin2 | IIN2ParamError
		}
		off = next
		switch {
		case g == 50 && v == 1:
			if q == QualCount8 && count >= 1 && off+6 <= len(data) {
				ts := DecodeDNPTime(data[off : off+6])
				off += 6
				s.mu.Lock()
				s.timeOffsetMs = ts - time.Now().UnixMilli()
				s.needTime = false
				s.mu.Unlock()
			} else {
				return iin2 | IIN2ParamError
			}
		case g == 80 && v == 1:
			// Packed 1-bit internal indication flags.
			n := int(stop - start + 1)
			nBytes := (n + 7) / 8
			if off+nBytes > len(data) {
				return iin2 | IIN2ParamError
			}
			for i := 0; i < n; i++ {
				idx := start + uint32(i)
				bit := (data[off+i/8] & (1 << uint(i%8))) != 0
				if idx == 7 && !bit {
					s.mu.Lock()
					s.deviceRestart = false
					s.mu.Unlock()
				} else if idx != 7 {
					iin2 |= IIN2ParamError
				}
			}
			off += nBytes
		default:
			return iin2 | IIN2ObjectUnknown
		}
	}
	return iin2
}

func (s *Server) handleControl(fc byte, data []byte, cfg ServerConfig) (rsp []byte, iin2 byte) {
	off := 0
	now := time.Now()
	for off < len(data) {
		g, v, q, _, _, count, next, err := ReadObjRange(data, off)
		if err != nil {
			return rsp, iin2 | IIN2ParamError
		}
		off = next
		idxSz := PrefixIndexSize(q)
		if idxSz == 0 {
			return rsp, iin2 | IIN2ParamError
		}
		switch {
		case g == 12 && v == 1:
			hdr := EncodeObjHeader(12, 1, q, 0, 0, count)
			rsp = append(rsp, hdr...)
			for i := uint32(0); i < count; i++ {
				idx, noff, ierr := ReadIndex(data, off, q)
				if ierr != nil || noff+11 > len(data) {
					return rsp, iin2 | IIN2ParamError
				}
				crob, _ := DecodeCROB(data[noff : noff+11])
				off = noff + 11
				status := s.execCROB(fc, uint16(idx), crob, now, cfg)
				crob.Status = status
				rsp = AppendIndex(rsp, q, idx)
				rsp = append(rsp, EncodeCROB(crob)...)
			}
		case g == 41 && v >= 1 && v <= 4:
			hdr := EncodeObjHeader(41, v, q, 0, 0, count)
			rsp = append(rsp, hdr...)
			for i := uint32(0); i < count; i++ {
				idx, noff, ierr := ReadIndex(data, off, q)
				if ierr != nil {
					return rsp, iin2 | IIN2ParamError
				}
				aob, consumed, aerr := DecodeAOB(v, data[noff:])
				if aerr != nil {
					return rsp, iin2 | IIN2ParamError
				}
				off = noff + consumed
				status := s.execAO(fc, uint16(idx), aob, now, cfg)
				aob.Status = status
				rsp = AppendIndex(rsp, q, idx)
				rsp = append(rsp, EncodeAOB(aob)...)
			}
		default:
			return rsp, iin2 | IIN2ObjectUnknown
		}
	}
	return rsp, iin2
}

func (s *Server) execCROB(fc byte, idx uint16, crob CROB, now time.Time, cfg ServerConfig) byte {
	p, exists := s.store.Get("bo", idx)
	if !exists {
		return CtrlNotSupported
	}
	key := fmt.Sprintf("bo:%d", idx)
	switch fc {
	case FCSELECT:
		s.mu.Lock()
		s.pendingSBOs[key] = pendingSBO{kind: "bo", index: idx, crob: crob, expiresAt: now.Add(time.Duration(cfg.SBOTimeoutMs) * time.Millisecond)}
		s.mu.Unlock()
		return CtrlSuccess
	case FCOPERATE:
		s.mu.Lock()
		sel, ok := s.pendingSBOs[key]
		delete(s.pendingSBOs, key)
		s.mu.Unlock()
		if !ok {
			return CtrlNoSelect
		}
		if now.After(sel.expiresAt) {
			return CtrlTimeout
		}
		if sel.crob.Code != crob.Code || sel.crob.Count != crob.Count || sel.crob.OnTime != crob.OnTime || sel.crob.OffTime != crob.OffTime {
			return CtrlFormatError
		}
	}
	// Apply command to Binary Output point.
	op := crob.Code & 0x0F
	tcc := crob.Code & CROBTCCMask
	switch {
	case tcc == CROBTCCClose || op == CROBOpLatchOn || op == CROBOpPulseOn:
		p.BoolVal = true
	case tcc == CROBTCCTrip || op == CROBOpLatchOff || op == CROBOpPulseOff:
		p.BoolVal = false
	default:
		return CtrlNotSupported
	}
	p.TimeMs = now.UnixMilli()
	s.store.Upsert(p, false)
	s.ptDirty.Store(true)
	return CtrlSuccess
}

func (s *Server) execAO(fc byte, idx uint16, aob AOCommand, now time.Time, cfg ServerConfig) byte {
	p, exists := s.store.Get("ao", idx)
	if !exists {
		return CtrlNotSupported
	}
	key := fmt.Sprintf("ao:%d", idx)
	switch fc {
	case FCSELECT:
		s.mu.Lock()
		s.pendingSBOs[key] = pendingSBO{kind: "ao", index: idx, aob: aob, expiresAt: now.Add(time.Duration(cfg.SBOTimeoutMs) * time.Millisecond)}
		s.mu.Unlock()
		return CtrlSuccess
	case FCOPERATE:
		s.mu.Lock()
		sel, ok := s.pendingSBOs[key]
		delete(s.pendingSBOs, key)
		s.mu.Unlock()
		if !ok {
			return CtrlNoSelect
		}
		if now.After(sel.expiresAt) {
			return CtrlTimeout
		}
		if sel.aob.Variation != aob.Variation || math.Abs(sel.aob.FloatVal-aob.FloatVal) > 1e-6 {
			return CtrlFormatError
		}
	}
	p.FloatVal = aob.FloatVal
	p.TimeMs = now.UnixMilli()
	s.store.Upsert(p, false)
	s.ptDirty.Store(true)
	return CtrlSuccess
}

func (s *Server) handleFreeze(data []byte, clearAfter bool) byte {
	off := 0
	for off < len(data) {
		g, _, q, start, stop, _, next, err := ReadObjRange(data, off)
		if err != nil {
			return IIN2ParamError
		}
		off = next
		var kind string
		switch g {
		case 20:
			kind = "counter"
		case 30:
			kind = "ai"
		default:
			return IIN2ObjectUnknown
		}
		var idxs []uint16
		if q != QualAllObjects {
			for i := start; i <= stop; i++ {
				idxs = append(idxs, uint16(i))
			}
		}
		s.store.Freeze(kind, idxs, clearAfter)
		s.ptDirty.Store(true)
	}
	return 0
}

func (s *Server) handleSetUnsol(sess *serverSession, data []byte, enable bool) byte {
	off := 0
	for off < len(data) {
		g, v, _, _, _, _, next, err := ReadObjRange(data, off)
		if err != nil {
			return IIN2ParamError
		}
		off = next
		if g == 60 && (v == 2 || v == 3 || v == 4) {
			sess.mu.Lock()
			sess.unsolEnabled[v-1] = enable
			sess.mu.Unlock()
		} else {
			return IIN2ObjectUnknown
		}
	}
	return 0
}

func (s *Server) handleAssignClass(data []byte) byte {
	off := 0
	pendingClass := -1
	for off < len(data) {
		g, v, q, start, stop, _, next, err := ReadObjRange(data, off)
		if err != nil {
			return IIN2ParamError
		}
		off = next
		if g == 60 && v >= 1 && v <= 4 {
			pendingClass = int(v - 1)
			continue
		}
		kind := groupToKind(g)
		if kind == "" || pendingClass < 0 {
			return IIN2ParamError
		}
		s.store.AssignClass(kind, q == QualAllObjects, uint16(start), uint16(stop), pendingClass)
		s.ptDirty.Store(true)
	}
	return 0
}

func (s *Server) unsolLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			cfg := s.GetConfig()
			s.mu.RLock()
			list := make([]*serverSession, 0, len(s.sessions))
			for _, sess := range s.sessions {
				list = append(list, sess)
			}
			s.mu.RUnlock()

			for _, sess := range list {
				sess.mu.Lock()
				busy := sess.awaitUnsolCon
				en1, en2, en3 := sess.unsolEnabled[1], sess.unsolEnabled[2], sess.unsolEnabled[3]
				master := sess.masterAddr
				sess.mu.Unlock()
				if busy || (!en1 && !en2 && !en3) {
					continue
				}
				var items []EventItem
				en := [4]bool{false, en1, en2, en3}
				for cl := 1; cl <= 3; cl++ {
					if en[cl] {
						items = append(items, s.store.PeekEvents(cl, 20-len(items))...)
					}
					if len(items) >= 20 {
						break
					}
				}
				if len(items) == 0 {
					continue
				}
				body := EncodeEventList(items, 0, 0)
				if len(body) == 0 {
					continue
				}
				iin1, iin2 := s.buildIIN(false)
				sess.mu.Lock()
				sq := sess.unsolSeq
				sess.unsolSeq = (sess.unsolSeq + 1) & AppCtrlSEQ
				seqSet := make(map[uint64]bool, len(items))
				for _, it := range items {
					seqSet[it.Seq] = true
				}
				sess.pendingUnsol = seqSet
				sess.pendingUnsolSq = sq
				sess.awaitUnsolCon = true
				sess.unsolSent++
				sess.mu.Unlock()

				pdu := EncodeAppResponse(sq, FCUNSOLICITED, true, true, iin1, iin2, body)
				s.totalUnsol.Add(1)
				s.host.Log(core.FrameLog{
					Direction: core.DirTX,
					Peer:      sess.remoteAddr,
					FC:        "UNSOLICITED",
					Summary:   fmt.Sprintf(core.Tr("UNSOLICITED_RESPONSE (SEQ=%d, %d 条事件)", "UNSOLICITED_RESPONSE (SEQ=%d, %d events)"), sq, len(items)),
					RawHex:    FormatHex(pdu),
					Fields:    DescribeAPDUFields(pdu, true),
				})
				_ = s.sendAPDU(sess, master, cfg.LocalAddr, pdu)
			}
		}
	}
}

func (s *Server) simLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	phase := 0.0
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			cfg := s.GetConfig()
			phase += 0.25
			for _, rule := range cfg.SimRules {
				if !rule.Enabled {
					continue
				}
				iv := time.Duration(rule.IntervalMs) * time.Millisecond
				if iv < 200*time.Millisecond {
					iv = 2 * time.Second
				}
				if prev, ok := lastRun[rule.ID]; ok && now.Sub(prev) < iv {
					continue
				}
				lastRun[rule.ID] = now
				p, ok := s.store.Get(rule.Kind, rule.Index)
				if !ok {
					continue
				}
				switch p.Kind {
				case "bi":
					p.BoolVal = !p.BoolVal
				case "dbi":
					if p.DbiVal == 1 {
						p.DbiVal = 2
					} else {
						p.DbiVal = 1
					}
				case "counter":
					step := uint32(rule.Step)
					if step == 0 {
						step = 1
					}
					p.UintVal += step
				case "ai":
					switch rule.Mode {
					case "sine":
						mid := (rule.Min + rule.Max) / 2
						amp := (rule.Max - rule.Min) / 2
						p.FloatVal = mid + amp*math.Sin(phase)
					case "ramp":
						p.FloatVal += rule.Step
						if p.FloatVal > rule.Max {
							p.FloatVal = rule.Min
						}
					case "random":
						p.FloatVal = rule.Min + rand.Float64()*(rule.Max-rule.Min)
					}
				default:
					continue
				}
				p.TimeMs = now.UnixMilli()
				s.store.Upsert(p, true)
				s.ptDirty.Store(true)
			}
		}
	}
}

func (s *Server) notifyLoop(stopCh chan struct{}) {
	defer s.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if s.ptDirty.Swap(false) {
				s.host.Emit("dnp3:points", s.store.ListPoints())
			}
			if s.connDirty.Swap(false) {
				s.emitConns()
			}
		}
	}
}

func (s *Server) emitConns() {
	s.host.Emit("dnp3:conns", map[string]any{
		"conns": s.ListConns(),
		"stats": s.Stats(),
	})
}

func (s *Server) logLink(dir core.Direction, peer string, f LinkFrame, raw []byte, isErr bool) {
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fmt.Sprintf("L:%02X", f.FC),
		Summary:   fmt.Sprintf("Link %s (%d→%d, %dB)", LinkFuncName(f.PRM, f.FC), f.Src, f.Dst, len(f.Data)),
		RawHex:    FormatHex(raw),
		Fields:    DescribeLinkFields(f, raw),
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
