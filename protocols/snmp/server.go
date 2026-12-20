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
	listenAddr string
	startedAt  time.Time
	engineID   []byte

	oids  map[string]*MIBObject
	users map[string]*USMUser

	requests   atomic.Uint64
	getOps     atomic.Uint64
	setOps     atomic.Uint64
	trapsSent  atomic.Uint64
	authErrors atomic.Uint64
	nextReqID  atomic.Int32
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:      host,
		cfg:       DefaultServerConfig(),
		startedAt: time.Now(),
		oids:      make(map[string]*MIBObject),
		users:     make(map[string]*USMUser),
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
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]USMUser(nil), s.cfg.Users...)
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

func (s *Server) ListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }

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

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	n := len(s.oids)
	s.mu.RUnlock()
	return ServerStats{
		OIDCount:   n,
		Requests:   s.requests.Load(),
		GetOps:     s.getOps.Load(),
		SetOps:     s.setOps.Load(),
		TrapsSent:  s.trapsSent.Load(),
		AuthErrors: s.authErrors.Load(),
	}
}

func (s *Server) UpdateOID(oid, value string) error {
	oid = strings.TrimPrefix(strings.TrimSpace(oid), ".")
	s.mu.Lock()
	obj, ok := s.oids[oid]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("OID %s 不存在", oid)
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
		return errors.New("SNMP 服务端已在运行中")
	}
	s.cfg = cfg
	s.loadStateLocked(cfg)
	s.startedAt = time.Now()
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.conn = conn
	s.listenAddr = conn.LocalAddr().String()
	s.running = true
	s.mu.Unlock()

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf("SNMP Agent 已启动，监听 UDP %s (EngineID=%s)", s.listenAddr, strings.ToUpper(hex.EncodeToString(s.engineID)))})
	s.wg.Add(1)
	go s.serveLoop(conn)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	conn := s.conn
	s.conn = nil
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	s.wg.Wait()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: "SNMP Agent 已停止"})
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

func (s *Server) serveLoop(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		s.requests.Add(1)

		msg, usmErrOID, err := decodeMessage(raw, s.lookupUser)
		if err != nil {
			s.authErrors.Add(1)
			s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: "ERR", Summary: fmt.Sprintf("SNMP 解码/鉴权失败: %v", err), RawHex: formatHex(raw), IsError: true})
			if usmErrOID != "" {
				s.sendUSMReport(conn, remote, msg, usmErrOID)
			}
			continue
		}

		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      remote.String(),
			FC:        pduName(msg.PDU.Type),
			Summary:   fmt.Sprintf("v%s %s reqId=%d vbs=%d", versionLabel(msg.Version), pduName(msg.PDU.Type), msg.PDU.RequestID, len(msg.PDU.VarBinds)),
			RawHex:    formatHex(raw),
		})

		resp, user := s.handleMessage(msg)
		if resp == nil {
			continue
		}
		out, err := encodeMessage(*resp, user)
		if err != nil {
			s.authErrors.Add(1)
			continue
		}
		_, _ = conn.WriteToUDP(out, remote)
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      remote.String(),
			FC:        pduName(resp.PDU.Type),
			Summary:   fmt.Sprintf("v%s %s reqId=%d err=%s vbs=%d", versionLabel(resp.Version), pduName(resp.PDU.Type), resp.PDU.RequestID, errorStatusName(resp.PDU.ErrorStatus), len(resp.PDU.VarBinds)),
			RawHex:    formatHex(out),
			IsError:   resp.PDU.ErrorStatus != ErrNoError || resp.PDU.Type == PduReport,
		})
	}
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

func (s *Server) sendUSMReport(conn *net.UDPConn, remote *net.UDPAddr, req Message, errOID string) {
	s.mu.RLock()
	engID := append([]byte(nil), s.engineID...)
	engTime := uint32(time.Since(s.startedAt).Seconds())
	s.mu.RUnlock()
	rep := Message{
		Version:    Version3,
		MsgID:      req.MsgID,
		MsgMaxSize: 65507,
		MsgFlags:   0x00,
		USM:        USMParams{EngineID: engID, EngineBoots: 1, EngineTime: engTime, UserName: req.USM.UserName},
		CtxEngine:  engID,
		PDU: PDU{
			Type:      PduReport,
			RequestID: req.PDU.RequestID,
			VarBinds:  []VarBind{{OID: errOID, Tag: TagCounter32, Value: encodeUnsignedInt(TagCounter32, s.authErrors.Load())[2:]}},
		},
	}
	if out, err := encodeMessage(rep, nil); err == nil {
		_, _ = conn.WriteToUDP(out, remote)
	}
}

func (s *Server) handleMessage(req Message) (*Message, *USMUser) {
	var canWrite bool
	var user *USMUser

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
		engTime := uint32(time.Since(s.startedAt).Seconds())
		s.mu.RUnlock()
		// RFC 3414 §4 Engine Discovery: empty or wrong EngineID triggers Report.
		if !bytes.Equal(req.USM.EngineID, engID) {
			rep := Message{
				Version:    Version3,
				MsgID:      req.MsgID,
				MsgMaxSize: 65507,
				MsgFlags:   0x00,
				USM:        USMParams{EngineID: engID, EngineBoots: 1, EngineTime: engTime},
				CtxEngine:  engID,
				PDU: PDU{
					Type:      PduReport,
					RequestID: req.PDU.RequestID,
					VarBinds:  []VarBind{{OID: OIDStatsUnknownEngineIDs, Tag: TagCounter32, Value: []byte{1}}},
				},
			}
			return &rep, nil
		}
		if req.USM.UserName != "" {
			user = s.lookupUser(req.USM.UserName)
			if user == nil {
				s.authErrors.Add(1)
				return nil, nil
			}
			canWrite = user.Writable
		}
	}

	respPDU := PDU{Type: PduResponse, RequestID: req.PDU.RequestID}
	switch req.PDU.Type {
	case PduGetRequest:
		s.getOps.Add(1)
		s.mu.RLock()
		for i, vb := range req.PDU.VarBinds {
			obj, ok := s.oids[strings.TrimPrefix(vb.OID, ".")]
			if !ok {
				if req.Version == Version1 {
					respPDU.ErrorStatus = ErrNoSuchName
					respPDU.ErrorIndex = int64(i + 1)
					respPDU.VarBinds = req.PDU.VarBinds
					break
				}
				respPDU.VarBinds = append(respPDU.VarBinds, VarBind{OID: vb.OID, Tag: TagNoSuchInstance})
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
			next := findNextOID(sorted, strings.TrimPrefix(vb.OID, "."))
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
			next := findNextOID(sorted, strings.TrimPrefix(vb.OID, "."))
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
				next := findNextOID(sorted, cursors[j])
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
		s.mu.Lock()
		changed := false
		for i, vb := range req.PDU.VarBinds {
			oid := strings.TrimPrefix(vb.OID, ".")
			obj, ok := s.oids[oid]
			if !ok {
				respPDU.ErrorStatus = ErrNoSuchName
				if req.Version != Version1 {
					respPDU.ErrorStatus = ErrNotWritable
				}
				respPDU.ErrorIndex = int64(i + 1)
				break
			}
			if !obj.Writable {
				respPDU.ErrorStatus = ErrReadOnly
				if req.Version != Version1 {
					respPDU.ErrorStatus = ErrNotWritable
				}
				respPDU.ErrorIndex = int64(i + 1)
				break
			}
			obj.Value = formatVarBindValue(vb.Tag, vb.Value)
			obj.Type = tagToTypeName(vb.Tag)
			changed = true
			respPDU.VarBinds = append(respPDU.VarBinds, vb)
		}
		s.mu.Unlock()
		if changed {
			s.host.Emit("snmp:oids", s.ListOIDs())
		}
		if respPDU.ErrorStatus != ErrNoError {
			respPDU.VarBinds = req.PDU.VarBinds
		}

	default:
		return nil, nil
	}

	resp := Message{
		Version:   req.Version,
		Community: req.Community,
		PDU:       respPDU,
	}
	if req.Version == Version3 {
		s.mu.RLock()
		engID := append([]byte(nil), s.engineID...)
		engTime := uint32(time.Since(s.startedAt).Seconds())
		s.mu.RUnlock()
		resp.MsgID = req.MsgID
		resp.MsgMaxSize = 65507
		resp.MsgFlags = req.MsgFlags & 0x03
		resp.USM = USMParams{EngineID: engID, EngineBoots: 1, EngineTime: engTime, UserName: req.USM.UserName}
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
	// Extract raw value part from TLV
	inner, _, derr := decodeTLV(tlv, 0)
	if derr != nil {
		return VarBind{OID: obj.OID, Tag: tag, Value: []byte(val)}
	}
	return VarBind{OID: obj.OID, Tag: tag, Value: inner.Value}
}

func findNextOID(sorted []*MIBObject, after string) *MIBObject {
	for _, o := range sorted {
		if compareOID(o.OID, after) > 0 {
			return o
		}
	}
	return nil
}

// SendTrapOrInform sends an SNMPv2-Trap (0xA7) or InformRequest (0xA6) to target host:port.
func (s *Server) SendTrapOrInform(target, trapOID, oid, value string, inform bool) (bool, error) {
	s.mu.RLock()
	if strings.TrimSpace(target) == "" {
		target = s.cfg.TrapTarget
	}
	comm := s.cfg.ReadCommunity
	upTicks := s.upTimeTicksLocked()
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
	msg := Message{
		Version:   Version2c,
		Community: comm,
		PDU:       PDU{Type: pduType, RequestID: s.nextReqID.Add(1), VarBinds: vbs},
	}
	raw, err := encodeMessage(msg, nil)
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
	s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: target, FC: pduName(pduType), Summary: fmt.Sprintf("发送 %s trapOID=%s", pduName(pduType), trapOID), RawHex: formatHex(raw)})
	if !inform {
		return false, nil
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return false, fmt.Errorf("等待 Inform 确认超时: %w", err)
	}
	resp, _, err := decodeMessage(buf[:n], nil)
	if err != nil || resp.PDU.Type != PduResponse {
		return false, errors.New("Inform 确认应答格式非法")
	}
	return true, nil
}
