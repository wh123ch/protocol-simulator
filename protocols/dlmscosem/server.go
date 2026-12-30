package dlmscosem

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

type ServerStats struct {
	Clients   uint64 `json:"clients"`
	AssocOK   uint64 `json:"assocOk"`
	GetCount  uint64 `json:"getCount"`
	SetCount  uint64 `json:"setCount"`
	ActCount  uint64 `json:"actCount"`
	ErrCount  uint64 `json:"errCount"`
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	objects    map[string]*COSEMObject
	objOrder   []string
	stats      ServerStats
	activeCnt  uint64
	conns      map[net.Conn]bool
	ln         net.Listener
	listenAddr string
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{host: host, objects: make(map[string]*COSEMObject), conns: make(map[net.Conn]bool)}
	s.ApplyConfig(DefaultServerConfig())
	return s
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.Host == "" {
		cfg.Host = "0.0.0.0"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.ServerWPort == 0 {
		cfg.ServerWPort = 1
	}
	if cfg.MaxPDUSize < 128 {
		cfg.MaxPDUSize = 1024
	}
	s.cfg = cfg
	s.objects = make(map[string]*COSEMObject)
	s.objOrder = nil
	for _, o := range cfg.Objects {
		cp := o
		s.objects[o.OBIS] = &cp
		s.objOrder = append(s.objOrder, o.OBIS)
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Objects = make([]COSEMObject, 0, len(s.objOrder))
	for _, k := range s.objOrder {
		if o, ok := s.objects[k]; ok {
			cp.Objects = append(cp.Objects, *o)
		}
	}
	return cp
}

func (s *Server) ListenAddr() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }

func (s *Server) ListObjects() []COSEMObject {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]COSEMObject, 0, len(s.objOrder))
	for _, k := range s.objOrder {
		if o, ok := s.objects[k]; ok {
			out = append(out, *o)
		}
	}
	return out
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.stats
	st.Clients = s.activeCnt
	return st
}

func (s *Server) UpdateObject(obis string, val COSEMValue) error {
	s.mu.Lock()
	o, ok := s.objects[obis]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("OBIS 不存在: %s", "OBIS does not exist: %s"), obis)
	}
	o.Value = val
	s.mu.Unlock()
	if s.host != nil {
		s.host.Emit("dlms:objects", s.ListObjects())
	}
	return nil
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.ln != nil {
		s.mu.Unlock()
		return nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.Port))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = make(chan struct{})
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("DLMS/COSEM 服务端已监听 TCP %s", "DLMS/COSEM server listening on TCP %s"), s.listenAddr))
	s.wg.Add(1)
	go s.acceptLoop(ln, s.stopCh)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	ln := s.ln
	ch := s.stopCh
	s.ln = nil
	s.stopCh = nil
	s.listenAddr = ""
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.conns = make(map[net.Conn]bool)
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range active {
		_ = c.Close()
	}
	s.wg.Wait()
	s.logSys("STOP", core.Tr("DLMS/COSEM 服务端已停止", "DLMS/COSEM server stopped"))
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
				continue
			}
		}
		s.wg.Add(1)
		go s.serveConn(conn)
	}
}

func (s *Server) serveConn(conn net.Conn) {
	defer s.wg.Done()
	peer := conn.RemoteAddr().String()
	s.mu.Lock()
	if s.conns == nil {
		s.conns = make(map[net.Conn]bool)
	}
	s.conns[conn] = true
	s.activeCnt++
	s.mu.Unlock()
	s.logFrame(core.DirSYS, peer, "CONNECT", fmt.Sprintf(core.Tr("DLMS/COSEM 客户端已连接: %s", "DLMS/COSEM client connected: %s"), peer), nil, false)
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		if s.activeCnt > 0 {
			s.activeCnt--
		}
		s.mu.Unlock()
		s.logFrame(core.DirSYS, peer, "DISCONNECT", fmt.Sprintf(core.Tr("DLMS/COSEM 客户端已断开: %s", "DLMS/COSEM client disconnected: %s"), peer), nil, false)
	}()
	associated := false
	for {
		wf, err := ReadWrapper(conn)
		if err != nil {
			return
		}
		fc, sum := DescribeAPDU(wf.Payload)
		s.logFrame(core.DirRX, peer, fc, sum, wf.Payload, false)

		if len(wf.Payload) == 0 {
			continue
		}
		var resp []byte
		switch wf.Payload[0] {
		case TagAARQ:
			s.mu.RLock()
			pwd := s.cfg.Password
			maxPDU := s.cfg.MaxPDUSize
			s.mu.RUnlock()
			ok := true
			if pwd != "" {
				ok = ParseAARQPassword(wf.Payload) == pwd
			}
			associated = ok
			if ok {
				s.mu.Lock()
				s.stats.AssocOK++
				s.mu.Unlock()
			}
			resp = BuildAARE(ok, maxPDU)

		case TagRLRQ:
			associated = false
			resp = berTLV(TagRLRE, berTLV(0x80, []byte{0x00}))

		case TagGetRequest:
			if !associated {
				resp = []byte{TagExceptionResponse, 0x01, 0x02}
				break
			}
			resp = s.handleGet(wf.Payload)

		case TagSetRequest:
			if !associated {
				resp = []byte{TagExceptionResponse, 0x01, 0x02}
				break
			}
			resp = s.handleSet(wf.Payload)

		case TagActionRequest:
			if !associated {
				resp = []byte{TagExceptionResponse, 0x01, 0x02}
				break
			}
			resp = s.handleAction(wf.Payload)

		default:
			resp = []byte{TagExceptionResponse, 0x01, 0x02}
		}
		out := EncodeWrapper(wf.DstWPort, wf.SrcWPort, resp)
		_, _ = conn.Write(out)
		rfc, rsum := DescribeAPDU(resp)
		s.logFrame(core.DirTX, peer, rfc, rsum, resp, rfc == "EXC")
	}
}

func (s *Server) handleGet(p []byte) []byte {
	if len(p) >= 4 && p[1] == 0x03 {
		return s.HandleGetWithList(p)
	}
	if len(p) < 13 || p[1] != 0x01 {
		return []byte{TagGetResponse, 0x01, 0, 0x01, ResObjectIncompat}
	}
	invoke := p[2]
	var ob [6]byte
	copy(ob[:], p[5:11])
	obis := FormatOBIS(ob)
	attr := p[11]

	s.mu.RLock()
	o, ok := s.objects[obis]
	var cp COSEMObject
	if ok {
		cp = *o
	}
	s.mu.RUnlock()
	if !ok {
		s.mu.Lock()
		s.stats.ErrCount++
		s.mu.Unlock()
		return []byte{TagGetResponse, 0x01, invoke, 0x01, ResObjectUndefined}
	}
	s.mu.Lock()
	s.stats.GetCount++
	s.mu.Unlock()

	var encoded []byte
	switch attr {
	case 1: // logical_name
		encoded = append([]byte{DTypeOctetString, 6}, ob[:]...)
	case 2: // value
		val := cp.Value
		if cp.ClassID == 8 && obis == "0.0.1.0.0.255" {
			val = COSEMValue{Type: "string", Val: time.Now().Format("2006-01-02 15:04:05")}
		}
		encoded, _ = EncodeCOSEMData(val)
	case 3: // scaler_unit for Register
		if cp.ClassID == 3 {
			encoded = []byte{DTypeStructure, 2, DTypeInt8, byte(cp.Scaler), DTypeEnum, 30}
		} else {
			return []byte{TagGetResponse, 0x01, invoke, 0x01, ResObjectUndefined}
		}
	default:
		return []byte{TagGetResponse, 0x01, invoke, 0x01, ResObjectUndefined}
	}
	return append([]byte{TagGetResponse, 0x01, invoke, 0x00}, encoded...)
}

func (s *Server) handleSet(p []byte) []byte {
	if len(p) < 14 || p[1] != 0x01 {
		return []byte{TagSetResponse, 0x01, 0, ResObjectIncompat}
	}
	invoke := p[2]
	var ob [6]byte
	copy(ob[:], p[5:11])
	obis := FormatOBIS(ob)
	val, _, err := DecodeCOSEMData(p[13:])
	if err != nil {
		return []byte{TagSetResponse, 0x01, invoke, ResTypeUnmatched}
	}
	s.mu.Lock()
	o, ok := s.objects[obis]
	if !ok {
		s.mu.Unlock()
		return []byte{TagSetResponse, 0x01, invoke, ResObjectUndefined}
	}
	if !o.Writable {
		s.mu.Unlock()
		return []byte{TagSetResponse, 0x01, invoke, ResReadWriteDenied}
	}
	o.Value = val
	s.stats.SetCount++
	s.mu.Unlock()
	if s.host != nil {
		s.host.Emit("dlms:objects", s.ListObjects())
	}
	return []byte{TagSetResponse, 0x01, invoke, ResSuccess}
}

func (s *Server) handleAction(p []byte) []byte {
	if len(p) < 13 || p[1] != 0x01 {
		return []byte{TagActionResponse, 0x01, 0, ResObjectIncompat, 0x00}
	}
	invoke := p[2]
	cls := binary.BigEndian.Uint16(p[3:5])
	var ob [6]byte
	copy(ob[:], p[5:11])
	obis := FormatOBIS(ob)
	method := p[11]
	s.mu.Lock()
	o, ok := s.objects[obis]
	if !ok {
		s.mu.Unlock()
		return []byte{TagActionResponse, 0x01, invoke, ResObjectUndefined, 0x00}
	}
	if cls == 70 && obis == "0.0.96.3.10.255" {
		if method == 1 {
			o.Value = COSEMValue{Type: "bool", Val: "false"} // remote_disconnect
		} else if method == 2 {
			o.Value = COSEMValue{Type: "bool", Val: "true"} // remote_reconnect
		}
	}
	s.stats.ActCount++
	s.mu.Unlock()
	if s.host != nil {
		s.host.Emit("dlms:objects", s.ListObjects())
	}
	return []byte{TagActionResponse, 0x01, invoke, ResSuccess, 0x00}
}

func (s *Server) logSys(fc, msg string) { s.logFrame(core.DirSYS, "", fc, msg, nil, false) }

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	if s.host == nil {
		return
	}
	var hx string
	if len(raw) > 0 {
		hx = strings.ToUpper(hex.EncodeToString(raw))
	}
	s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: summary, RawHex: hx, Fields: DescribeFields(raw), IsError: isErr})
}
