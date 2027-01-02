package jtt809

import (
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

const maxServerRecords = 200

type VehicleRecord struct {
	Key        string  `json:"key"`
	Plate      string  `json:"plate"`
	Color      byte    `json:"color"`
	ColorName  string  `json:"colorName"`
	PlatformID string  `json:"platformId"`
	ProducerID string  `json:"producerId"`
	Model      string  `json:"model"`
	TerminalID string  `json:"terminalId"`
	IMEI       string  `json:"imei"`
	SIM        string  `json:"sim"`
	Registered bool    `json:"registered"`
	Lon        float64 `json:"lon"`
	Lat        float64 `json:"lat"`
	Speed1     uint16  `json:"speed1"`
	Speed2     uint16  `json:"speed2"`
	Mileage    uint32  `json:"mileage"`
	Direction  uint16  `json:"direction"`
	Altitude   uint16  `json:"altitude"`
	State      uint32  `json:"state"`
	Alarm      uint32  `json:"alarm"`
	LocTime    string  `json:"locTime"`
	LocCount   uint64  `json:"locCount"`
	WarnCount  uint64  `json:"warnCount"`
	Peer       string  `json:"peer"`
	LastSeen   string  `json:"lastSeen"`
}

type LocationRecord struct {
	Time      string  `json:"time"`
	Plate     string  `json:"plate"`
	Color     byte    `json:"color"`
	ColorName string  `json:"colorName"`
	Kind      string  `json:"kind"` // real | history
	Lon       float64 `json:"lon"`
	Lat       float64 `json:"lat"`
	Speed1    uint16  `json:"speed1"`
	Speed2    uint16  `json:"speed2"`
	Mileage   uint32  `json:"mileage"`
	Direction uint16  `json:"direction"`
	Altitude  uint16  `json:"altitude"`
	State     uint32  `json:"state"`
	Alarm     uint32  `json:"alarm"`
	LocTime   string  `json:"locTime"`
	Peer      string  `json:"peer"`
}

type WarningRecord struct {
	Time          string `json:"time"`
	Plate         string `json:"plate"`
	Color         byte   `json:"color"`
	ColorName     string `json:"colorName"`
	WarnSrc       byte   `json:"warnSrc"`
	WarnSrcName   string `json:"warnSrcName"`
	WarnType      uint16 `json:"warnType"`
	WarnTypeName  string `json:"warnTypeName"`
	WarnTime      string `json:"warnTime"`
	InfoID        uint32 `json:"infoId"`
	Content       string `json:"content"`
	SupervisionID uint32 `json:"supervisionId"`
	Result        byte   `json:"result"`
	ResultName    string `json:"resultName"`
	Peer          string `json:"peer"`
}

type DownlinkRecord struct {
	Time          string `json:"time"`
	MsgID         string `json:"msgId"`
	SubType       string `json:"subType"`
	SubTypeName   string `json:"subTypeName"`
	Target        string `json:"target"`
	InfoID        uint32 `json:"infoId"`
	SupervisionID uint32 `json:"supervisionId"`
	Content       string `json:"content"`
	Status        string `json:"status"` // sent | acked
	AckContent    string `json:"ackContent"`
	Peer          string `json:"peer"`
}

type connState struct {
	id           string
	conn         net.Conn
	peer         string
	writeMu      sync.Mutex
	subConn      net.Conn
	subWriteMu   sync.Mutex
	loggedIn     bool
	subConnected bool
	userID       uint32
	centerID     uint32
	verifyCode   uint32
	downLinkIP   string
	downLinkPort uint16
	is2019       bool
}

func (c *connState) writeMain(raw []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := c.conn.Write(raw)
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

func (c *connState) writeSub(raw []byte) error {
	c.subWriteMu.Lock()
	defer c.subWriteMu.Unlock()
	if c.subConn == nil {
		return errors.New(core.Tr("从链路未连接", "Subordinate link not connected"))
	}
	_ = c.subConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := c.subConn.Write(raw)
	_ = c.subConn.SetWriteDeadline(time.Time{})
	return err
}

func (c *connState) closeAll() {
	_ = c.conn.Close()
	c.subWriteMu.Lock()
	if c.subConn != nil {
		_ = c.subConn.Close()
		c.subConn = nil
	}
	c.subWriteMu.Unlock()
}

// Server implements the JT/T 809 superior platform (上级平台) TCP server.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu          sync.RWMutex
	cfg         ServerConfig
	running     bool
	ln          net.Listener
	listenAddr  string
	stopCh      chan struct{}
	rawConns    map[net.Conn]*connState
	conns       map[string]*connState
	connSeq     uint64
	vehicles    map[string]*VehicleRecord
	locations   []LocationRecord
	warnings    []WarningRecord
	downlinks   []DownlinkRecord
	wg          sync.WaitGroup
	msgSN       atomic.Uint32
	verifySeq   atomic.Uint32
	infoSeq     atomic.Uint32
	supSeq      atomic.Uint32
	loginOKCnt  atomic.Uint64
	loginErrCnt atomic.Uint64
	locCnt      atomic.Uint64
	warnCnt     atomic.Uint64
	downCnt     atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:      host,
		gov:       core.NewServerGov(cfg.Governance),
		cfg:       cfg,
		rawConns:  make(map[net.Conn]*connState),
		conns:     make(map[string]*connState),
		vehicles:  make(map[string]*VehicleRecord),
		locations: make([]LocationRecord, 0, 64),
		warnings:  make([]WarningRecord, 0, 64),
		downlinks: make([]DownlinkRecord, 0, 64),
	}
	s.verifySeq.Store(100000)
	s.infoSeq.Store(1000)
	s.supSeq.Store(5000)
	return s
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	cfg.Governance = s.gov.GetConfig()
	return cfg
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.gov.SetConfig(cfg.Governance)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.loginOKCnt.Store(0)
	s.loginErrCnt.Store(0)
	s.locCnt.Store(0)
	s.warnCnt.Store(0)
	s.downCnt.Store(0)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) ClearRecords() {
	s.mu.Lock()
	s.vehicles = make(map[string]*VehicleRecord)
	s.locations = s.locations[:0]
	s.warnings = s.warnings[:0]
	s.downlinks = s.downlinks[:0]
	s.mu.Unlock()
	s.emitData()
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("JT/T 809 服务端已在运行", "JT/T 809 server is already running"))
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = make(chan struct{})
	s.running = true
	stopCh := s.stopCh
	listenStr := s.listenAddr
	s.gov.MarkStarted()
	s.wg.Add(1)
	go s.acceptLoop(ln, stopCh)
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("JT/T 809 上级平台启动，监听 TCP %s (%s)", "JT/T 809 superior platform started on TCP %s (%s)"), listenStr, cfg.Version), false)
	s.emitData()
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.ln
	s.ln = nil
	if s.stopCh != nil {
		close(s.stopCh)
	}
	conns := make([]*connState, 0, len(s.rawConns))
	for _, cs := range s.rawConns {
		conns = append(conns, cs)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, cs := range conns {
		cs.closeAll()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("JT/T 809 上级平台已停止", "JT/T 809 superior platform stopped"), false)
	s.emitData()
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if running {
				s.logSys("ERROR", core.Tr("Accept 异常: ", "Accept error: ")+err.Error(), true)
			}
			return
		}
		peer := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			_ = conn.Close()
			s.logSys("REJECT", reason, true)
			continue
		}
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.connSeq++
		id := fmt.Sprintf("c-%d", s.connSeq)
		cs := &connState{
			id:     id,
			conn:   conn,
			peer:   peer,
			is2019: s.cfg.is2019(),
		}
		s.rawConns[conn] = cs
		s.conns[id] = cs
		s.wg.Add(1)
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, core.Tr("未登录", "Not logged in"), func() { cs.closeAll() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("下级平台已连接: %s", "Subordinate platform connected: %s"), peer), false)
		s.emitData()
		go s.serveConn(cs)
	}
}

func (s *Server) serveConn(cs *connState) {
	defer func() {
		cs.closeAll()
		s.mu.Lock()
		delete(s.rawConns, cs.conn)
		delete(s.conns, cs.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(cs.id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("下级平台已断开: %s", "Subordinate platform disconnected: %s"), cs.peer), false)
		s.emitData()
		s.wg.Done()
	}()

	var dec StreamDecoder
	tmp := make([]byte, 4096)
	for {
		n, err := cs.conn.Read(tmp)
		if n > 0 {
			frames := dec.Feed(tmp[:n])
			for _, raw := range frames {
				if !s.handleRawFrame(cs, raw, false) {
					return
				}
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				// Normal shutdown or socket reset handled cleanly in defer
			}
			return
		}
	}
}

func (s *Server) serveSubConn(cs *connState, subConn net.Conn, subPeer string) {
	defer func() {
		_ = subConn.Close()
		cs.subWriteMu.Lock()
		if cs.subConn == subConn {
			cs.subConn = nil
		}
		cs.subWriteMu.Unlock()
		s.mu.Lock()
		cs.subConnected = false
		s.mu.Unlock()
		s.logSys("SUBLINK", fmt.Sprintf(core.Tr("从链路已断开: %s", "Subordinate link closed: %s"), subPeer), false)
		s.wg.Done()
	}()
	var dec StreamDecoder
	tmp := make([]byte, 4096)
	for {
		n, err := subConn.Read(tmp)
		if n > 0 {
			for _, raw := range dec.Feed(tmp[:n]) {
				if !s.handleRawFrame(cs, raw, true) {
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) handleRawFrame(cs *connState, raw []byte, fromSub bool) bool {
	cfg := s.GetConfig()
	opts := cfg.encryptOptions()
	sum, fields, redHex, isErr := DescribeFrame(raw, opts, cfg.is2019())
	f, derr := DecodeFrame(raw, opts, cfg.is2019())
	fc := "ERR"
	if f.HasHeader {
		fc = fmt.Sprintf("0x%04X", f.MsgID)
	}
	peer := cs.peer
	if fromSub {
		peer = cs.peer + " [SUB]"
	}
	s.gov.IncRx(len(raw))
	s.gov.SetLastSummary(sum)
	s.gov.TouchConn(cs.id, len(raw), 0, isErr || derr != nil)
	s.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    redHex,
		Fields:    fields,
		IsError:   isErr || derr != nil,
	})
	if derr != nil {
		s.gov.IncError()
		s.emitData()
		return true
	}

	if f.HasHeader {
		cs.is2019 = f.Is2019
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}

	opKey := fmt.Sprintf("0x%04X", f.MsgID)
	if s.gov.IsOpDisabled(opKey) {
		s.gov.IncDropped()
		s.logSys("FAULT", fmt.Sprintf(core.Tr("已禁用指令 %s，静默丢弃", "Disabled op %s; silently dropped"), opKey), true)
		return true
	}

	target := extractHostIP(cs.peer)
	if f.MsgID == MsgUpExgMsg {
		if env, err := ParseExgEnvelope(f.Body); err == nil && env.VehicleNo != "" {
			target = env.VehicleNo
		}
	}
	fault, hasFault := s.gov.MatchFault(opKey, target)
	if hasFault {
		if fault.Delay > 0 {
			time.Sleep(fault.Delay)
		}
		switch fault.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常规则 %s: drop %s", "Fault rule %s hit: drop %s"), fault.RuleID, opKey), true)
			return true
		case core.FaultDisconnect:
			s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常规则 %s: disconnect %s", "Fault rule %s hit: disconnect %s"), fault.RuleID, cs.peer), true)
			return false
		}
	}

	rspID, rspBody, autoDown := s.processMessage(cs, cfg, f, hasFault, fault)
	if rspID != 0 {
		centerID := f.CenterID
		if centerID == 0 {
			centerID = cfg.CenterID
		}
		rspRaw := EncodeFrame(rspID, s.msgSN.Add(1), centerID, cfg.EncryptEnabled, cfg.EncryptKey, opts, f.Is2019, rspBody)
		if hasFault && (fault.Action == core.FaultCorruptChecksum || fault.Action == core.FaultTruncate) {
			if fault.Action == core.FaultCorruptChecksum {
				// Corrupt the 2 CRC bytes immediately before trailing 0x5D.
				n := len(rspRaw)
				rspRaw = core.ApplyFrameFault(fault.Action, rspRaw, n-3, n-2)
			} else {
				rspRaw = core.ApplyFrameFault(fault.Action, rspRaw)
			}
			s.logSys("FAULT", fmt.Sprintf(core.Tr("命中异常规则 %s: %s %s", "Fault rule %s hit: %s %s"), fault.RuleID, fault.Action, opKey), true)
		}
		var werr error
		if fromSub {
			werr = cs.writeSub(rspRaw)
		} else {
			werr = cs.writeMain(rspRaw)
		}
		if werr != nil {
			return false
		}
		s.gov.IncTx(len(rspRaw))
		s.gov.TouchConn(cs.id, 0, len(rspRaw), false)
		rsum, rfields, rhex, risErr := DescribeFrame(rspRaw, opts, f.Is2019)
		s.logFrame(core.FrameLog{
			Direction: core.DirTX,
			Peer:      peer,
			FC:        fmt.Sprintf("0x%04X", rspID),
			Summary:   rsum,
			RawHex:    rhex,
			Fields:    rfields,
			IsError:   risErr,
		})
	}
	if autoDown {
		go s.initiateDownConnect(cs, cfg)
	}
	s.emitData()
	return true
}

func (s *Server) processMessage(cs *connState, cfg ServerConfig, f Frame, hasFault bool, fault core.FaultOutcome) (uint16, []byte, bool) {
	switch f.MsgID {
	case MsgUpConnectReq:
		req, err := ParseUpConnectReq(f.Body, f.Is2019)
		if err != nil {
			s.loginErrCnt.Add(1)
			return MsgUpConnectRsp, BuildUpConnectRsp(0x06, 0), false
		}
		res := byte(0x00)
		if hasFault && fault.Action == core.FaultErrorCode && fault.ErrorCode != "" {
			res = byte(parseFaultCode(fault.ErrorCode, 0x06))
		} else {
			peerIP := extractHostIP(cs.peer)
			switch {
			case cfg.ValidateIP && strings.TrimSpace(cfg.AllowedLoginIP) != "" && peerIP != strings.TrimSpace(cfg.AllowedLoginIP):
				res = 0x01
			case cfg.CenterID != 0 && f.CenterID != cfg.CenterID:
				res = 0x02
			case f.Is2019 && cfg.CenterID != 0 && req.CenterID != 0 && req.CenterID != cfg.CenterID:
				res = 0x02
			case cfg.UserID != 0 && req.UserID != cfg.UserID:
				res = 0x03
			case cfg.Password != "" && req.Password != cfg.Password:
				res = 0x04
			}
		}
		if res != 0x00 {
			s.loginErrCnt.Add(1)
			s.gov.IncError()
			return MsgUpConnectRsp, BuildUpConnectRsp(res, 0), false
		}
		vc := s.verifySeq.Add(1)
		s.mu.Lock()
		cs.loggedIn = true
		cs.userID = req.UserID
		cs.centerID = f.CenterID
		cs.verifyCode = vc
		cs.downLinkIP = req.DownLinkIP
		cs.downLinkPort = req.DownLinkPort
		s.mu.Unlock()
		s.loginOKCnt.Add(1)
		s.gov.SetConnIdentity(cs.id, fmt.Sprintf("UID=%d CID=%d VC=%d", req.UserID, f.CenterID, vc))
		return MsgUpConnectRsp, BuildUpConnectRsp(0x00, vc), cfg.AutoDownConnect

	case MsgUpDisconnectReq:
		s.mu.Lock()
		cs.loggedIn = false
		s.mu.Unlock()
		s.gov.SetConnIdentity(cs.id, core.Tr("已注销", "Logged out"))
		return MsgUpDisconnectRsp, nil, false

	case MsgUpLinkTestReq:
		return MsgUpLinkTestRsp, nil, false

	case MsgUpDisconnectInform:
		s.logSys("INFORM", core.Tr("收到主链路断开通知 UP_DISCONNECT_INFORM", "Received UP_DISCONNECT_INFORM"), false)
		return 0, nil, false

	case MsgUpCloseLinkInform:
		s.logSys("INFORM", core.Tr("收到主动关闭链路通知 UP_CLOSELINK_INFORM", "Received UP_CLOSELINK_INFORM"), false)
		return 0, nil, false

	case MsgDownConnectRsp:
		if len(f.Body) >= 1 {
			ok := f.Body[0] == 0x00
			s.mu.Lock()
			cs.subConnected = ok
			s.mu.Unlock()
			s.logSys("SUBLINK", fmt.Sprintf(core.Tr("从链路连接应答: 0x%02X (%s)", "DOWN_CONNECT_RSP: 0x%02X (%s)"), f.Body[0], DownConnectResultName(f.Body[0])), !ok)
		}
		return 0, nil, false

	case MsgDownLinkTestRsp:
		return 0, nil, false

	case MsgUpExgMsg:
		s.handleExgMsg(cs, f)
		return 0, nil, false

	case MsgUpPlatformMsg:
		s.handlePlatformMsg(f)
		return 0, nil, false

	case MsgUpWarnMsg:
		s.handleWarnMsg(cs, f)
		return 0, nil, false
	}
	return 0, nil, false
}

func (s *Server) handleExgMsg(cs *connState, f Frame) {
	env, err := ParseExgEnvelope(f.Body)
	if err != nil {
		s.gov.IncError()
		return
	}
	key := fmt.Sprintf("%s#%d", env.VehicleNo, env.VehicleColor)
	now := time.Now().Format("15:04:05")
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.vehicles[key]
	if !ok {
		v = &VehicleRecord{
			Key:       key,
			Plate:     env.VehicleNo,
			Color:     env.VehicleColor,
			ColorName: VehicleColorName(env.VehicleColor),
		}
		s.vehicles[key] = v
	}
	v.Peer = cs.peer
	v.LastSeen = now

	switch env.SubType {
	case SubUpExgRegister:
		reg, err := ParseRegisterSub(env.SubBody, f.Is2019)
		if err != nil {
			s.gov.IncError()
			return
		}
		v.PlatformID = reg.PlatformID
		v.ProducerID = reg.ProducerID
		v.Model = reg.Model
		v.TerminalID = reg.TerminalID
		v.IMEI = reg.IMEI
		v.SIM = reg.SIM
		v.Registered = true

	case SubUpExgRealLocation:
		loc, err := ParseLocationSub(env.SubBody, f.Is2019)
		if err != nil {
			s.gov.IncError()
			return
		}
		applyLocationToVehicle(v, loc)
		s.appendLocationLocked(LocationRecord{
			Time: now, Plate: env.VehicleNo, Color: env.VehicleColor, ColorName: v.ColorName,
			Kind: "real", Lon: loc.Lon, Lat: loc.Lat, Speed1: loc.Speed1, Speed2: loc.Speed2,
			Mileage: loc.Mileage, Direction: loc.Direction, Altitude: loc.Altitude,
			State: loc.State, Alarm: loc.Alarm, LocTime: loc.TimeStr, Peer: cs.peer,
		})
		s.locCnt.Add(1)

	case SubUpExgHistoryLocation:
		locs, err := ParseHistoryLocationSub(env.SubBody, f.Is2019)
		if err != nil {
			s.gov.IncError()
			return
		}
		for _, loc := range locs {
			applyLocationToVehicle(v, loc)
			s.appendLocationLocked(LocationRecord{
				Time: now, Plate: env.VehicleNo, Color: env.VehicleColor, ColorName: v.ColorName,
				Kind: "history", Lon: loc.Lon, Lat: loc.Lat, Speed1: loc.Speed1, Speed2: loc.Speed2,
				Mileage: loc.Mileage, Direction: loc.Direction, Altitude: loc.Altitude,
				State: loc.State, Alarm: loc.Alarm, LocTime: loc.TimeStr, Peer: cs.peer,
			})
			s.locCnt.Add(1)
		}
	}
}

func applyLocationToVehicle(v *VehicleRecord, loc LocationData) {
	v.Lon = loc.Lon
	v.Lat = loc.Lat
	v.Speed1 = loc.Speed1
	v.Speed2 = loc.Speed2
	v.Mileage = loc.Mileage
	v.Direction = loc.Direction
	v.Altitude = loc.Altitude
	v.State = loc.State
	v.Alarm = loc.Alarm
	v.LocTime = loc.TimeStr
	v.LocCount++
}

func (s *Server) handlePlatformMsg(f Frame) {
	env, err := ParsePlatformEnvelope(f.Body)
	if err != nil {
		s.gov.IncError()
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch env.SubType {
	case SubUpPlatformPostQueryAck:
		ack, err := ParsePostQueryAck(env.SubBody, f.Is2019)
		if err != nil {
			s.gov.IncError()
			return
		}
		for i := range s.downlinks {
			if s.downlinks[i].SubType == "0x9301" && (ack.InfoID == 0 || s.downlinks[i].InfoID == ack.InfoID || s.downlinks[i].Status == "sent") {
				s.downlinks[i].Status = "acked"
				s.downlinks[i].AckContent = ack.Content
				if ack.InfoID != 0 && s.downlinks[i].InfoID == ack.InfoID {
					break
				}
			}
		}
	case SubUpPlatformInfoAck:
		var infoID uint32
		if !f.Is2019 && len(env.SubBody) >= 4 {
			infoID = binary.BigEndian.Uint32(env.SubBody[0:4])
		}
		for i := range s.downlinks {
			if s.downlinks[i].SubType == "0x9302" && (infoID == 0 || s.downlinks[i].InfoID == infoID) {
				s.downlinks[i].Status = "acked"
				s.downlinks[i].AckContent = core.Tr("已确认接收", "Acknowledged")
				break
			}
		}
	}
}

func (s *Server) handleWarnMsg(cs *connState, f Frame) {
	env, err := ParseWarnEnvelope(f.Body, f.Is2019)
	if err != nil {
		s.gov.IncError()
		return
	}
	now := time.Now().Format("15:04:05")
	s.mu.Lock()
	defer s.mu.Unlock()
	switch env.SubType {
	case SubUpWarnAdptInfo:
		w, err := ParseWarnAdptInfo(env.SubBody, f.Is2019)
		if err != nil {
			s.gov.IncError()
			return
		}
		plate := env.VehicleNo
		color := env.VehicleColor
		if plate == "" {
			plate = w.VehicleNo
			color = w.VehicleColor
		}
		if plate != "" {
			key := fmt.Sprintf("%s#%d", plate, color)
			if v, ok := s.vehicles[key]; ok {
				v.WarnCount++
				v.LastSeen = now
			}
		}
		s.appendWarningLocked(WarningRecord{
			Time: now, Plate: plate, Color: color, ColorName: VehicleColorName(color),
			WarnSrc: w.WarnSrc, WarnSrcName: WarnSrcName(w.WarnSrc),
			WarnType: w.WarnType, WarnTypeName: WarnTypeName(w.WarnType),
			WarnTime: w.WarnTime, InfoID: w.InfoID, Content: w.Content, Peer: cs.peer,
		})
		s.warnCnt.Add(1)

	case SubUpWarnUrgeTodoAck:
		a, err := ParseWarnUrgeAck(env.SubBody)
		if err != nil {
			s.gov.IncError()
			return
		}
		for i := range s.downlinks {
			if s.downlinks[i].SubType == "0x9401" && s.downlinks[i].SupervisionID == a.SupervisionID {
				s.downlinks[i].Status = "acked"
				s.downlinks[i].AckContent = UrgeResultName(a.Result)
				break
			}
		}
		for i := range s.warnings {
			if s.warnings[i].SupervisionID == a.SupervisionID {
				s.warnings[i].Result = a.Result
				s.warnings[i].ResultName = UrgeResultName(a.Result)
			}
		}
	}
}

func (s *Server) appendLocationLocked(r LocationRecord) {
	s.locations = append([]LocationRecord{r}, s.locations...)
	if len(s.locations) > maxServerRecords {
		s.locations = s.locations[:maxServerRecords]
	}
}

func (s *Server) appendWarningLocked(r WarningRecord) {
	s.warnings = append([]WarningRecord{r}, s.warnings...)
	if len(s.warnings) > maxServerRecords {
		s.warnings = s.warnings[:maxServerRecords]
	}
}

func (s *Server) appendDownlinkLocked(r DownlinkRecord) {
	s.downlinks = append([]DownlinkRecord{r}, s.downlinks...)
	if len(s.downlinks) > maxServerRecords {
		s.downlinks = s.downlinks[:maxServerRecords]
	}
}

func (s *Server) pickTargetConn(connID string) (*connState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if connID != "" {
		cs, ok := s.conns[connID]
		if !ok {
			return nil, fmt.Errorf(core.Tr("未找到连接 %s", "Connection %s not found"), connID)
		}
		return cs, nil
	}
	var fallback *connState
	for _, cs := range s.conns {
		if cs.loggedIn {
			return cs, nil
		}
		fallback = cs
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, errors.New(core.Tr("当前没有在线的下级平台连接", "No active subordinate platform connection"))
}

func (s *Server) sendDownlink(cs *connState, cfg ServerConfig, msgID uint16, body []byte) (string, error) {
	opts := cfg.encryptOptions()
	centerID := cs.centerID
	if centerID == 0 {
		centerID = cfg.CenterID
	}
	raw := EncodeFrame(msgID, s.msgSN.Add(1), centerID, cfg.EncryptEnabled, cfg.EncryptKey, opts, cs.is2019, body)
	useSub := false
	if cfg.EnableSubLink {
		cs.subWriteMu.Lock()
		useSub = cs.subConn != nil
		cs.subWriteMu.Unlock()
	}
	peer := cs.peer
	var err error
	if useSub {
		peer = cs.peer + " [SUB]"
		err = cs.writeSub(raw)
	} else {
		err = cs.writeMain(raw)
	}
	if err != nil {
		return "", err
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchConn(cs.id, 0, len(raw), false)
	s.downCnt.Add(1)
	sum, fields, redHex, isErr := DescribeFrame(raw, opts, cs.is2019)
	s.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        fmt.Sprintf("0x%04X", msgID),
		Summary:   sum,
		RawHex:    redHex,
		Fields:    fields,
		IsError:   isErr,
	})
	return peer, nil
}

func (s *Server) initiateDownConnect(cs *connState, cfg ServerConfig) {
	if cfg.EnableSubLink && cs.downLinkIP != "" && cs.downLinkPort > 0 {
		addr := net.JoinHostPort(cs.downLinkIP, strconv.Itoa(int(cs.downLinkPort)))
		conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.DownLinkTimeoutMs)*time.Millisecond)
		if err != nil {
			s.logSys("SUBLINK", fmt.Sprintf(core.Tr("连接从链路 %s 失败: %v", "Failed to dial sublink %s: %v"), addr, err), true)
			return
		}
		cs.subWriteMu.Lock()
		cs.subConn = conn
		cs.subWriteMu.Unlock()
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.wg.Add(1)
		s.mu.Unlock()
		s.logSys("SUBLINK", fmt.Sprintf(core.Tr("从链路已建立: %s", "Subordinate link established: %s"), addr), false)
		go s.serveSubConn(cs, conn, addr)
	}
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body[0:4], cs.verifyCode)
	_, _ = s.sendDownlink(cs, cfg, MsgDownConnectReq, body)
}

func (s *Server) SendDownLinkTest(connID string) error {
	cs, err := s.pickTargetConn(connID)
	if err != nil {
		return err
	}
	_, err = s.sendDownlink(cs, s.GetConfig(), MsgDownLinkTestReq, nil)
	return err
}

func (s *Server) SendPostQuery(connID string, objectType byte, objectID string, answerTime byte, infoID uint32, content string) (DownlinkRecord, error) {
	cs, err := s.pickTargetConn(connID)
	if err != nil {
		return DownlinkRecord{}, err
	}
	if infoID == 0 {
		infoID = s.infoSeq.Add(1)
	}
	if objectType == 0 {
		objectType = 0x01
	}
	if answerTime == 0 {
		answerTime = 60
	}
	subBody := BuildPostQueryReq(objectType, objectID, answerTime, infoID, content, cs.is2019)
	body := BuildPlatformEnvelope(SubDownPlatformPostQueryReq, subBody)
	peer, err := s.sendDownlink(cs, s.GetConfig(), MsgDownPlatformMsg, body)
	if err != nil {
		return DownlinkRecord{}, err
	}
	rec := DownlinkRecord{
		Time:        time.Now().Format("15:04:05"),
		MsgID:       "0x9300",
		SubType:     "0x9301",
		SubTypeName: SubMsgName(SubDownPlatformPostQueryReq),
		Target:      fmt.Sprintf("%s %s", ObjectTypeName(objectType), objectID),
		InfoID:      infoID,
		Content:     content,
		Status:      "sent",
		Peer:        peer,
	}
	s.mu.Lock()
	s.appendDownlinkLocked(rec)
	s.mu.Unlock()
	s.emitData()
	return rec, nil
}

func (s *Server) SendPlatformInfo(connID string, objectType byte, objectID string, infoID uint32, content string) (DownlinkRecord, error) {
	cs, err := s.pickTargetConn(connID)
	if err != nil {
		return DownlinkRecord{}, err
	}
	if infoID == 0 {
		infoID = s.infoSeq.Add(1)
	}
	if objectType == 0 {
		objectType = 0x01
	}
	subBody := BuildPlatformInfoReq(objectType, objectID, infoID, content)
	body := BuildPlatformEnvelope(SubDownPlatformInfoReq, subBody)
	peer, err := s.sendDownlink(cs, s.GetConfig(), MsgDownPlatformMsg, body)
	if err != nil {
		return DownlinkRecord{}, err
	}
	rec := DownlinkRecord{
		Time:        time.Now().Format("15:04:05"),
		MsgID:       "0x9300",
		SubType:     "0x9302",
		SubTypeName: SubMsgName(SubDownPlatformInfoReq),
		Target:      fmt.Sprintf("%s %s", ObjectTypeName(objectType), objectID),
		InfoID:      infoID,
		Content:     content,
		Status:      "sent",
		Peer:        peer,
	}
	s.mu.Lock()
	s.appendDownlinkLocked(rec)
	s.mu.Unlock()
	s.emitData()
	return rec, nil
}

func (s *Server) SendWarnUrge(connID, plate string, color byte, warnSrc byte, warnType uint16, supID uint32, level byte, supervisor, tel, email string) (DownlinkRecord, error) {
	cs, err := s.pickTargetConn(connID)
	if err != nil {
		return DownlinkRecord{}, err
	}
	if supID == 0 {
		supID = s.supSeq.Add(1)
	}
	if warnSrc == 0 {
		warnSrc = 0x03
	}
	if warnType == 0 {
		warnType = 0x0001
	}
	if color == 0 {
		color = 0x02
	}
	subBody := BuildWarnUrgeReq(warnSrc, warnType, time.Now(), supID, time.Now().Add(time.Hour), level, supervisor, tel, email)
	body := BuildWarnEnvelope(plate, color, SubDownWarnUrgeTodoReq, subBody, cs.is2019)
	peer, err := s.sendDownlink(cs, s.GetConfig(), MsgDownWarnMsg, body)
	if err != nil {
		return DownlinkRecord{}, err
	}
	rec := DownlinkRecord{
		Time:          time.Now().Format("15:04:05"),
		MsgID:         "0x9400",
		SubType:       "0x9401",
		SubTypeName:   SubMsgName(SubDownWarnUrgeTodoReq),
		Target:        fmt.Sprintf("%s (%s)", plate, WarnTypeName(warnType)),
		SupervisionID: supID,
		Content:       fmt.Sprintf("%s / %s", supervisor, tel),
		Status:        "sent",
		Peer:          peer,
	}
	s.mu.Lock()
	s.appendDownlinkLocked(rec)
	s.mu.Unlock()
	s.emitData()
	return rec, nil
}

func (s *Server) SendWarnTips(connID, plate string, color byte, warnSrc byte, warnType uint16, content string) (DownlinkRecord, error) {
	cs, err := s.pickTargetConn(connID)
	if err != nil {
		return DownlinkRecord{}, err
	}
	if warnSrc == 0 {
		warnSrc = 0x03
	}
	if warnType == 0 {
		warnType = 0x0001
	}
	if color == 0 {
		color = 0x02
	}
	subBody := BuildWarnInformTips(warnSrc, warnType, time.Now(), plate, color, content, cs.is2019)
	body := BuildWarnEnvelope(plate, color, SubDownWarnInformTips, subBody, cs.is2019)
	peer, err := s.sendDownlink(cs, s.GetConfig(), MsgDownWarnMsg, body)
	if err != nil {
		return DownlinkRecord{}, err
	}
	rec := DownlinkRecord{
		Time:        time.Now().Format("15:04:05"),
		MsgID:       "0x9400",
		SubType:     "0x9402",
		SubTypeName: SubMsgName(SubDownWarnInformTips),
		Target:      fmt.Sprintf("%s (%s)", plate, WarnTypeName(warnType)),
		Content:     content,
		Status:      "sent",
		Peer:        peer,
	}
	s.mu.Lock()
	s.appendDownlinkLocked(rec)
	s.mu.Unlock()
	s.emitData()
	return rec, nil
}

func (s *Server) SnapshotMap() map[string]any {
	st, connList := s.gov.Snapshot(false)
	s.mu.RLock()
	vehicles := make([]VehicleRecord, 0, len(s.vehicles))
	for _, v := range s.vehicles {
		vehicles = append(vehicles, *v)
	}
	locs := append([]LocationRecord(nil), s.locations...)
	warns := append([]WarningRecord(nil), s.warnings...)
	dls := append([]DownlinkRecord(nil), s.downlinks...)
	listenAddr := s.listenAddr
	running := s.running
	s.mu.RUnlock()
	sort.Slice(vehicles, func(i, j int) bool { return vehicles[i].Key < vehicles[j].Key })

	statsMap := map[string]any{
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
		"loginOk":       s.loginOKCnt.Load(),
		"loginErr":      s.loginErrCnt.Load(),
		"locCount":      s.locCnt.Load(),
		"warnCount":     s.warnCnt.Load(),
		"downCount":     s.downCnt.Load(),
		"vehicleCount":  len(vehicles),
	}
	return map[string]any{
		"running":    running,
		"listenAddr": listenAddr,
		"config":     s.GetConfig(),
		"stats":      statsMap,
		"conns":      connList,
		"vehicles":   vehicles,
		"locations":  locs,
		"warnings":   warns,
		"downlinks":  dls,
	}
}

func (s *Server) emitData() {
	if s.host != nil {
		s.host.Emit("jtt809:data", s.SnapshotMap())
	}
}

func (s *Server) logFrame(l core.FrameLog) {
	if s.host != nil {
		if l.Time == "" {
			l.Time = time.Now().Format("15:04:05.000")
		}
		s.host.Log(l)
	}
}

func (s *Server) logSys(fc, msg string, isErr bool) {
	s.logFrame(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		FC:        fc,
		Summary:   msg,
		IsError:   isErr,
	})
}

func extractHostIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return strings.TrimSpace(host)
}

func parseFaultCode(s string, fallback uint32) uint32 {
	t := strings.TrimSpace(strings.ToLower(s))
	if t == "" {
		return fallback
	}
	if strings.HasPrefix(t, "0x") {
		if v, err := strconv.ParseUint(t[2:], 16, 32); err == nil {
			return uint32(v)
		}
		return fallback
	}
	if v, err := strconv.ParseUint(t, 10, 32); err == nil {
		return uint32(v)
	}
	return fallback
}
