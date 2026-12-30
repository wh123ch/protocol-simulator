package snmp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type ServerStats struct {
	OIDCount   int    `json:"oidCount"`
	Requests   uint64 `json:"requests"`
	GetOps     uint64 `json:"getOps"`
	SetOps     uint64 `json:"setOps"`
	TrapsSent  uint64 `json:"trapsSent"`
	AuthErrors uint64 `json:"authErrors"`
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	conn       *net.UDPConn
	tcpLn      net.Listener
	tcpConns   map[net.Conn]bool
	listenAddr string
	tcpAddr    string
	startedAt  time.Time
	engineID   []byte

	oids  map[string]*MIBObject
	users map[string]*USMUser
	views map[string]*VACMView

	requests   atomic.Uint64
	getOps     atomic.Uint64
	setOps     atomic.Uint64
	trapsSent  atomic.Uint64
	authErrors atomic.Uint64
	nextReqID  atomic.Int32
	nextMsgID  atomic.Int32
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:      host,
		cfg:       DefaultServerConfig(),
		startedAt: time.Now(),
		oids:      make(map[string]*MIBObject),
		users:     make(map[string]*USMUser),
		views:     make(map[string]*VACMView),
		tcpConns:  make(map[net.Conn]bool),
	}
	s.loadStateLocked(s.cfg)
	return s
}

func (s *Server) loadStateLocked(cfg ServerConfig) {
	s.engineID = parseEngineID(cfg.EngineIDHex)
	s.oids = make(map[string]*MIBObject, len(cfg.OIDs))
	for _, o := range cfg.OIDs {
		cp := o
		cp.OID = strings.TrimPrefix(strings.TrimSpace(cp.OID), ".")
		s.oids[cp.OID] = &cp
	}
	s.users = make(map[string]*USMUser, len(cfg.Users))
	for _, u := range cfg.Users {
		cp := u
		s.users[cp.UserName] = &cp
	}
	s.views = make(map[string]*VACMView, len(cfg.Views))
	for _, v := range cfg.Views {
		cp := v
		cp.Included = append([]string(nil), v.Included...)
		cp.Excluded = append([]string(nil), v.Excluded...)
		s.views[cp.Name] = &cp
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]USMUser(nil), s.cfg.Users...)
	cp.Views = append([]VACMView(nil), s.cfg.Views...)
	cp.OIDs = append([]MIBObject(nil), s.cfg.OIDs...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.loadStateLocked(cfg)
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string    { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) TCPListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.tcpAddr }

func (s *Server) sortedOIDsLocked() []*MIBObject {
	out := make([]*MIBObject, 0, len(s.oids))
	for _, o := range s.oids {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return compareOID(out[i].OID, out[j].OID) < 0 })
	return out
}

func (s *Server) ListOIDs() []MIBObject {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ptrs := s.sortedOIDsLocked()
	out := make([]MIBObject, len(ptrs))
	for i, o := range ptrs {
		cp := *o
		if cp.OID == OIDSysUpTime {
			cp.Value = strconv.FormatUint(s.upTimeTicksLocked(), 10)
		}
		out[i] = cp
	}
	return out
}

func (s *Server) upTimeTicksLocked() uint64 {
	return uint64(time.Since(s.startedAt).Milliseconds() / 10)
}

func (s *Server) engineTimeLocked() uint32 {
	return uint32(time.Since(s.startedAt).Seconds())
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	n := len(s.oids)
	s.mu.RUnlock()
	return ServerStats{
		OIDCount: n, Requests: s.requests.Load(), GetOps: s.getOps.Load(),
		SetOps: s.setOps.Load(), TrapsSent: s.trapsSent.Load(), AuthErrors: s.authErrors.Load(),
	}
}

func (s *Server) UpdateOID(oid, value string) error {
	oid = strings.TrimPrefix(strings.TrimSpace(oid), ".")
	s.mu.Lock()
	obj, ok := s.oids[oid]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("OID %s 不存在", "OID %s does not exist"), oid)
	}
	if _, _, err := encodeTypedValue(obj.Type, value); err != nil {
		s.mu.Unlock()
		return err
	}
	obj.Value = value
	s.mu.Unlock()
	s.host.Emit("snmp:oids", s.ListOIDs())
	return nil
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("SNMP 服务端已在运行中", "SNMP server is already running"))
	}
	s.cfg = cfg
	s.loadStateLocked(cfg)
	s.startedAt = time.Now()
	s.listenAddr = ""
	s.tcpAddr = ""
	useUDP := cfg.Transport != "tcp"
	useTCP := cfg.Transport == "tcp" || cfg.Transport == "both" || cfg.EnableTCP
	actualPort := cfg.Port
	var conn *net.UDPConn
	if useUDP {
		addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
		if err != nil {
			s.mu.Unlock()
			return err
		}
		uc, err := net.ListenUDP("udp", addr)
		if err != nil {
			s.mu.Unlock()
			return err
		}
		conn = uc
		s.conn = uc
		s.listenAddr = uc.LocalAddr().String()
		actualPort = uc.LocalAddr().(*net.UDPAddr).Port
	}
	if useTCP {
		tl, terr := net.Listen("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(actualPort)))
		if terr != nil {
			if !useUDP {
				s.mu.Unlock()
				return terr
			}
		} else {
			s.tcpLn = tl
			s.tcpAddr = tl.Addr().String()
			if s.listenAddr == "" {
				s.listenAddr = s.tcpAddr
			}
			s.wg.Add(1)
			go s.serveTCP(tl)
		}
	}
	s.running = true
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf(core.Tr("SNMP Agent 已启动 (%s): UDP %s | TCP %s (EngineID=%s)", "SNMP Agent started (%s): UDP %s | TCP %s (EngineID=%s)"), strings.ToUpper(cfg.Transport), s.listenAddr, s.tcpAddr, strings.ToUpper(hex.EncodeToString(s.engineID)))})
	if conn != nil {
		s.wg.Add(1)
		go s.serveUDP(conn)
	}
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	conn, tl := s.conn, s.tcpLn
	s.conn, s.tcpLn = nil, nil
	active := make([]net.Conn, 0, len(s.tcpConns))
	for c := range s.tcpConns {
		active = append(active, c)
	}
	s.tcpConns = make(map[net.Conn]bool)
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if tl != nil {
		_ = tl.Close()
	}
	for _, c := range active {
		_ = c.Close()
	}
	s.wg.Wait()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("SNMP Agent 已停止", "SNMP Agent stopped")})
	return nil
}

func (s *Server) lookupUser(name string) *USMUser {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[name]
	if !ok {
		return nil
	}
	cp := *u
	return &cp
}

func (s *Server) serveUDP(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		if out := s.processPacket(remote.String(), raw); len(out) > 0 {
			_, _ = conn.WriteToUDP(out, remote)
		}
	}
}

func (s *Server) serveTCP(ln net.Listener) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			peer := conn.RemoteAddr().String()
			s.mu.Lock()
			if s.tcpConns == nil {
				s.tcpConns = make(map[net.Conn]bool)
			}
			s.tcpConns[conn] = true
			s.mu.Unlock()
			s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: "tcp:" + peer, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("SNMP/TCP 客户端已连接: %s", "SNMP/TCP client connected: %s"), peer)})
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				delete(s.tcpConns, conn)
				s.mu.Unlock()
				s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: "tcp:" + peer, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("SNMP/TCP 客户端已断开: %s", "SNMP/TCP client disconnected: %s"), peer)})
			}()
			for {
				raw, err := readBERPacket(conn)
				if err != nil {
					return
				}
				if out := s.processPacket("tcp:"+conn.RemoteAddr().String(), raw); len(out) > 0 {
					_, _ = conn.Write(out)
				}
			}
		}(c)
	}
}

func (s *Server) processPacket(peer string, raw []byte) []byte {
	s.requests.Add(1)
	msg, usmErrOID, err := decodeMessage(raw, s.lookupUser)
	if err != nil {
		s.authErrors.Add(1)
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "ERR", Summary: fmt.Sprintf(core.Tr("SNMP 解码/鉴权失败: %v", "SNMP decode/auth failed: %v"), err), RawHex: formatHex(raw), Fields: DescribeRawFields(raw, err), IsError: true})
		if usmErrOID != "" {
			return s.buildUSMReport(msg, usmErrOID)
		}
		return nil
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirRX, Peer: peer, FC: pduName(msg.PDU.Type),
		Summary: fmt.Sprintf("v%s %s reqId=%d vbs=%d", versionLabel(msg.Version), pduName(msg.PDU.Type), msg.PDU.RequestID, len(msg.PDU.VarBinds)),
		RawHex:  formatHex(raw),
		Fields:  DescribeMessageFields(msg, raw),
	})
	resp, user := s.handleMessage(msg)
	if resp == nil {
		return nil
	}
	out, err := encodeMessage(*resp, user)
	if err != nil {
		s.authErrors.Add(1)
		return nil
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirTX, Peer: peer, FC: pduName(resp.PDU.Type),
		Summary: fmt.Sprintf("v%s %s reqId=%d err=%s vbs=%d", versionLabel(resp.Version), pduName(resp.PDU.Type), resp.PDU.RequestID, errorStatusName(resp.PDU.ErrorStatus), len(resp.PDU.VarBinds)),
		RawHex:  formatHex(out),
		Fields:  DescribeMessageFields(*resp, out),
		IsError: resp.PDU.ErrorStatus != ErrNoError || resp.PDU.Type == PduReport,
	})
	return out
}

func versionLabel(v int64) string {
	switch v {
	case Version1:
		return "1"
	case Version2c:
		return "2c"
	case Version3:
		return "3"
	default:
		return strconv.FormatInt(v, 10)
	}
}

func (s *Server) buildUSMReport(req Message, errOID string) []byte {
	s.mu.RLock()
	engID := append([]byte(nil), s.engineID...)
	boots := s.cfg.EngineBoots
	engTime := s.engineTimeLocked()
	s.mu.RUnlock()
	cntTLV := encodeUnsignedInt(TagCounter32, s.authErrors.Load())
	in, _, _ := decodeTLV(cntTLV, 0)
	rep := Message{
		Version: Version3, MsgID: req.MsgID, MsgMaxSize: 65507, MsgFlags: 0x00,
		USM:       USMParams{EngineID: engID, EngineBoots: boots, EngineTime: engTime, UserName: req.USM.UserName},
		CtxEngine: engID,
		PDU:       PDU{Type: PduReport, RequestID: req.PDU.RequestID, VarBinds: []VarBind{{OID: errOID, Tag: TagCounter32, Value: in.Value}}},
	}
	out, _ := encodeMessage(rep, nil)
	return out
}

func (s *Server) handleMessage(req Message) (*Message, *USMUser) {
	var canWrite bool
	var user *USMUser
	var readView, writeView *VACMView

	if req.Version == Version1 || req.Version == Version2c {
		s.mu.RLock()
		rc, wc := s.cfg.ReadCommunity, s.cfg.WriteCommunity
		s.mu.RUnlock()
		if req.Community == wc && wc != "" {
			canWrite = true
		} else if req.Community != rc {
			s.authErrors.Add(1)
			return nil, nil
		}
	} else {
		s.mu.RLock()
		engID := append([]byte(nil), s.engineID...)
		boots := s.cfg.EngineBoots
		engTime := s.engineTimeLocked()
		enforceTW := s.cfg.EnforceTimeWindow
		s.mu.RUnlock()
		// RFC 3414 §4 Engine Discovery
		if !bytes.Equal(req.USM.EngineID, engID) {
			rep := Message{
				Version: Version3, MsgID: req.MsgID, MsgMaxSize: 65507, MsgFlags: 0x00,
				USM:       USMParams{EngineID: engID, EngineBoots: boots, EngineTime: engTime},
				CtxEngine: engID,
				PDU:       PDU{Type: PduReport, RequestID: req.PDU.RequestID, VarBinds: []VarBind{{OID: OIDStatsUnknownEngineIDs, Tag: TagCounter32, Value: []byte{1}}}},
			}
			return &rep, nil
		}
		// RFC 3414 §3.2.7 Time Window Check (±150s & snmpEngineBoots match)
		if enforceTW && (req.MsgFlags&0x01) != 0 {
			diff := int64(req.USM.EngineTime) - int64(engTime)
			if diff < 0 {
				diff = -diff
			}
			if req.USM.EngineBoots != boots || diff > 150 {
				s.authErrors.Add(1)
				rep := Message{
					Version: Version3, MsgID: req.MsgID, MsgMaxSize: 65507, MsgFlags: 0x00,
					USM:       USMParams{EngineID: engID, EngineBoots: boots, EngineTime: engTime, UserName: req.USM.UserName},
					CtxEngine: engID,
					PDU:       PDU{Type: PduReport, RequestID: req.PDU.RequestID, VarBinds: []VarBind{{OID: OIDStatsNotInTimeWindows, Tag: TagCounter32, Value: []byte{1}}}},
				}
				return &rep, nil
			}
		}
		if req.USM.UserName != "" {
			user = s.lookupUser(req.USM.UserName)
			if user == nil {
				s.authErrors.Add(1)
				return nil, nil
			}
			canWrite = user.Writable
			s.mu.RLock()
			if user.ReadView != "" {
				readView = s.views[user.ReadView]
			}
			if user.WriteView != "" {
				writeView = s.views[user.WriteView]
			}
			s.mu.RUnlock()
		}
	}

	respPDU := PDU{Type: PduResponse, RequestID: req.PDU.RequestID}
	switch req.PDU.Type {
	case PduGetRequest:
		s.getOps.Add(1)
		s.mu.RLock()
		for i, vb := range req.PDU.VarBinds {
			oid := strings.TrimPrefix(vb.OID, ".")
			if !isOIDInView(oid, readView) {
				if req.Version == Version1 {
					respPDU.ErrorStatus = ErrNoSuchName
					respPDU.ErrorIndex = int64(i + 1)
					respPDU.VarBinds = req.PDU.VarBinds
					break
				}
				respPDU.VarBinds = append(respPDU.VarBinds, VarBind{OID: oid, Tag: TagNoSuchObject})
				continue
			}
			obj, ok := s.oids[oid]
			if !ok {
				if req.Version == Version1 {
					respPDU.ErrorStatus = ErrNoSuchName
					respPDU.ErrorIndex = int64(i + 1)
					respPDU.VarBinds = req.PDU.VarBinds
					break
				}
				respPDU.VarBinds = append(respPDU.VarBinds, VarBind{OID: oid, Tag: TagNoSuchInstance})
				continue
			}
			respPDU.VarBinds = append(respPDU.VarBinds, s.makeVarBindLocked(obj))
		}
		s.mu.RUnlock()

	case PduGetNextRequest:
		s.getOps.Add(1)
		s.mu.RLock()
		sorted := s.sortedOIDsLocked()
		for i, vb := range req.PDU.VarBinds {
			next := findNextOIDInView(sorted, strings.TrimPrefix(vb.OID, "."), readView)
			if next == nil {
				if req.Version == Version1 {
					respPDU.ErrorStatus = ErrNoSuchName
					respPDU.ErrorIndex = int64(i + 1)
					respPDU.VarBinds = req.PDU.VarBinds
					break
				}
				respPDU.VarBinds = append(respPDU.VarBinds, VarBind{OID: vb.OID, Tag: TagEndOfMibView})
				continue
			}
			respPDU.VarBinds = append(respPDU.VarBinds, s.makeVarBindLocked(next))
		}
		s.mu.RUnlock()

	case PduGetBulkRequest:
		s.getOps.Add(1)
		nonRep := int(req.PDU.ErrorStatus)
		maxRep := int(req.PDU.ErrorIndex)
		if nonRep < 0 {
			nonRep = 0
		}
		if nonRep > len(req.PDU.VarBinds) {
			nonRep = len(req.PDU.VarBinds)
		}
		if maxRep < 0 {
			maxRep = 0
		}
		if maxRep > 50 {
			maxRep = 50
		}
		s.mu.RLock()
		sorted := s.sortedOIDsLocked()
		for i := 0; i < nonRep; i++ {
			vb := req.PDU.VarBinds[i]
			next := findNextOIDInView(sorted, strings.TrimPrefix(vb.OID, "."), readView)
			if next == nil {
				respPDU.VarBinds = append(respPDU.VarBinds, VarBind{OID: vb.OID, Tag: TagEndOfMibView})
			} else {
				respPDU.VarBinds = append(respPDU.VarBinds, s.makeVarBindLocked(next))
			}
		}
		cursors := make([]string, len(req.PDU.VarBinds)-nonRep)
		for i := range cursors {
			cursors[i] = strings.TrimPrefix(req.PDU.VarBinds[nonRep+i].OID, ".")
		}
		for r := 0; r < maxRep; r++ {
			for j := range cursors {
				next := findNextOIDInView(sorted, cursors[j], readView)
				if next == nil {
					respPDU.VarBinds = append(respPDU.VarBinds, VarBind{OID: cursors[j], Tag: TagEndOfMibView})
				} else {
					cursors[j] = next.OID
					respPDU.VarBinds = append(respPDU.VarBinds, s.makeVarBindLocked(next))
				}
			}
		}
		s.mu.RUnlock()

	case PduSetRequest:
		s.setOps.Add(1)
		if !canWrite {
			if req.Version == Version1 {
				respPDU.ErrorStatus = ErrReadOnly
			} else {
				respPDU.ErrorStatus = ErrAuthorizationErr
			}
			respPDU.ErrorIndex = 1
			respPDU.VarBinds = req.PDU.VarBinds
			break
		}
		// RFC 3416 §4.2.5 Two-phase atomic validation + commit (rollback on any failure!).
		s.mu.Lock()
		for i, vb := range req.PDU.VarBinds {
			oid := strings.TrimPrefix(vb.OID, ".")
			if !isOIDInView(oid, writeView) {
				respPDU.ErrorStatus = ErrNoAccess
				if req.Version == Version1 {
					respPDU.ErrorStatus = ErrReadOnly
				}
				respPDU.ErrorIndex = int64(i + 1)
				break
			}
			obj, ok := s.oids[oid]
			if !ok {
				respPDU.ErrorStatus = ErrNotWritable
				if req.Version == Version1 {
					respPDU.ErrorStatus = ErrNoSuchName
				}
				respPDU.ErrorIndex = int64(i + 1)
				break
			}
			if !obj.Writable {
				respPDU.ErrorStatus = ErrNotWritable
				if req.Version == Version1 {
					respPDU.ErrorStatus = ErrReadOnly
				}
				respPDU.ErrorIndex = int64(i + 1)
				break
			}
			expTag, _, _ := encodeTypedValue(obj.Type, obj.Value)
			if expTag != vb.Tag {
				respPDU.ErrorStatus = ErrWrongType
				if req.Version == Version1 {
					respPDU.ErrorStatus = ErrBadValue
				}
				respPDU.ErrorIndex = int64(i + 1)
				break
			}
		}
		if respPDU.ErrorStatus == ErrNoError {
			for _, vb := range req.PDU.VarBinds {
				oid := strings.TrimPrefix(vb.OID, ".")
				obj := s.oids[oid]
				obj.Value = formatVarBindValue(vb.Tag, vb.Value)
				obj.Type = tagToTypeName(vb.Tag)
			}
			s.mu.Unlock()
			s.host.Emit("snmp:oids", s.ListOIDs())
		} else {
			s.mu.Unlock()
		}
		respPDU.VarBinds = req.PDU.VarBinds

	default:
		return nil, nil
	}

	resp := Message{Version: req.Version, Community: req.Community, PDU: respPDU}
	if req.Version == Version3 {
		s.mu.RLock()
		engID := append([]byte(nil), s.engineID...)
		boots := s.cfg.EngineBoots
		engTime := s.engineTimeLocked()
		s.mu.RUnlock()
		resp.MsgID = req.MsgID
		resp.MsgMaxSize = 65507
		resp.MsgFlags = req.MsgFlags & 0x03
		resp.USM = USMParams{EngineID: engID, EngineBoots: boots, EngineTime: engTime, UserName: req.USM.UserName}
		resp.CtxEngine = engID
		resp.CtxName = req.CtxName
	}
	return &resp, user
}

func (s *Server) makeVarBindLocked(obj *MIBObject) VarBind {
	val := obj.Value
	if obj.OID == OIDSysUpTime {
		val = strconv.FormatUint(s.upTimeTicksLocked(), 10)
	}
	tag, tlv, err := encodeTypedValue(obj.Type, val)
	if err != nil {
		return VarBind{OID: obj.OID, Tag: TagOctetString, Value: []byte(val)}
	}
	inner, _, derr := decodeTLV(tlv, 0)
	if derr != nil {
		return VarBind{OID: obj.OID, Tag: tag, Value: []byte(val)}
	}
	return VarBind{OID: obj.OID, Tag: tag, Value: inner.Value}
}

func findNextOIDInView(sorted []*MIBObject, after string, view *VACMView) *MIBObject {
	for _, o := range sorted {
		if compareOID(o.OID, after) > 0 && isOIDInView(o.OID, view) {
			return o
		}
	}
	return nil
}

// SendTrapV1 sends an RFC 1157 Trap-PDU (0xA4).
func (s *Server) SendTrapV1(target, enterprise string, genericTrap, specificTrap int64, oid, value string) error {
	s.mu.RLock()
	if strings.TrimSpace(target) == "" {
		target = s.cfg.TrapTarget
	}
	comm := s.cfg.ReadCommunity
	upTicks := uint32(s.upTimeTicksLocked())
	s.mu.RUnlock()
	if strings.TrimSpace(enterprise) == "" {
		enterprise = "1.3.6.1.4.1.99999"
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, strconv.Itoa(DefaultTrapPort))
	}
	var vbs []VarBind
	if strings.TrimSpace(oid) != "" {
		vbs = append(vbs, VarBind{OID: strings.TrimPrefix(oid, "."), Tag: TagOctetString, Value: []byte(value)})
	}
	msg := Message{
		Version:   Version1,
		Community: comm,
		PDU: PDU{
			Type:     PduTrapV1,
			TrapV1:   &TrapV1Fields{Enterprise: enterprise, AgentAddr: "127.0.0.1", GenericTrap: genericTrap, SpecificTrap: specificTrap, TimeStamp: upTicks},
			VarBinds: vbs,
		},
	}
	raw, err := encodeMessage(msg, nil)
	if err != nil {
		return err
	}
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write(raw)
	if err == nil {
		s.trapsSent.Add(1)
		s.host.Log(core.FrameLog{
			Direction: core.DirTX, Peer: target, FC: "TrapV1",
			Summary: fmt.Sprintf("v1 Trap enterprise=%s generic=%d specific=%d", enterprise, genericTrap, specificTrap),
			RawHex:  formatHex(raw),
			Fields: []core.FieldDetail{
				{Name: "Version", Raw: "0", Value: "SNMPv1 Trap"},
				{Name: "Enterprise", Raw: enterprise, Value: "Enterprise OID"},
				{Name: "GenericTrap", Raw: fmt.Sprintf("%d", genericTrap), Value: core.Tr("通用 Trap 码", "Generic Trap code")},
				{Name: "SpecificTrap", Raw: fmt.Sprintf("%d", specificTrap), Value: core.Tr("私有 Trap 码", "Specific Trap code")},
			},
		})
	}
	return err
}

// SendTrapOrInform sends SNMPv2c Trap/Inform (and optional SNMPv3 authPriv if userName != "").
func (s *Server) SendTrapOrInform(target, trapOID, oid, value string, inform bool) (bool, error) {
	return s.SendTrapOrInformV3(target, trapOID, oid, value, inform, "")
}

func (s *Server) SendTrapOrInformV3(target, trapOID, oid, value string, inform bool, v3User string) (bool, error) {
	s.mu.RLock()
	if strings.TrimSpace(target) == "" {
		target = s.cfg.TrapTarget
	}
	comm := s.cfg.ReadCommunity
	upTicks := s.upTimeTicksLocked()
	engID := append([]byte(nil), s.engineID...)
	boots := s.cfg.EngineBoots
	engTime := s.engineTimeLocked()
	s.mu.RUnlock()
	if strings.TrimSpace(trapOID) == "" {
		trapOID = "1.3.6.1.4.1.99999.0.1"
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, strconv.Itoa(DefaultTrapPort))
	}
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return false, err
	}
	_, upTLV, _ := encodeTypedValue("TIMETICKS", strconv.FormatUint(upTicks, 10))
	upIn, _, _ := decodeTLV(upTLV, 0)
	_, trapTLV, err := encodeTypedValue("OID", trapOID)
	if err != nil {
		return false, err
	}
	trapIn, _, _ := decodeTLV(trapTLV, 0)
	vbs := []VarBind{
		{OID: OIDSysUpTime, Tag: TagTimeTicks, Value: upIn.Value},
		{OID: OIDSnmpTrapOID, Tag: TagOID, Value: trapIn.Value},
	}
	if strings.TrimSpace(oid) != "" {
		vbs = append(vbs, VarBind{OID: strings.TrimPrefix(oid, "."), Tag: TagOctetString, Value: []byte(value)})
	}
	pduType := PduTrapV2
	if inform {
		pduType = PduInformRequest
	}
	var msg Message
	var user *USMUser
	if v3User != "" {
		user = s.lookupUser(v3User)
		if user == nil {
			return false, fmt.Errorf(core.Tr("USM 用户不存在: %s", "USM user does not exist: %s"), v3User)
		}
		var flags byte
		if strings.ToUpper(user.AuthProto) != "NONE" && user.AuthProto != "" {
			flags |= 0x01
		}
		if strings.ToUpper(user.PrivProto) != "NONE" && user.PrivProto != "" {
			flags |= 0x03
		}
		msg = Message{
			Version: Version3, MsgID: s.nextMsgID.Add(1), MsgMaxSize: 65507, MsgFlags: flags,
			USM:       USMParams{EngineID: engID, EngineBoots: boots, EngineTime: engTime, UserName: user.UserName},
			CtxEngine: engID,
			PDU:       PDU{Type: pduType, RequestID: s.nextReqID.Add(1), VarBinds: vbs},
		}
	} else {
		msg = Message{Version: Version2c, Community: comm, PDU: PDU{Type: pduType, RequestID: s.nextReqID.Add(1), VarBinds: vbs}}
	}
	raw, err := encodeMessage(msg, user)
	if err != nil {
		return false, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write(raw); err != nil {
		return false, err
	}
	s.trapsSent.Add(1)
	s.host.Log(core.FrameLog{
		Direction: core.DirTX, Peer: target, FC: pduName(pduType),
		Summary: fmt.Sprintf(core.Tr("发送 %s trapOID=%s v3=%s", "Sent %s trapOID=%s v3=%s"), pduName(pduType), trapOID, v3User),
		RawHex:  formatHex(raw),
		Fields: []core.FieldDetail{
			{Name: "PDUType", Raw: fmt.Sprintf("0x%02X", pduType), Value: pduName(pduType)},
			{Name: "TrapOID", Raw: trapOID, Value: "snmpTrapOID.0"},
			{Name: "Object", Raw: oid, Value: value},
			{Name: "USM.User", Raw: v3User, Value: fmt.Sprintf(core.Tr("总长 %d 字节", "Total length %d bytes"), len(raw))},
		},
	})
	if !inform {
		return false, nil
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return false, fmt.Errorf(core.Tr("等待 Inform 确认超时: %w", "Timed out waiting for Inform confirmation: %w"), err)
	}
	resp, _, err := decodeMessage(buf[:n], s.lookupUser)
	if err != nil || resp.PDU.Type != PduResponse {
		return false, errors.New(core.Tr("Inform 确认应答格式非法", "Invalid Inform confirmation response format"))
	}
	return true, nil
}
