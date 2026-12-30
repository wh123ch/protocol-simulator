package hartip

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

type ServerStats struct {
	Sessions uint64 `json:"sessions"`
	Commands uint64 `json:"commands"`
	KeepAliv uint64 `json:"keepAliv"`
	Errors   uint64 `json:"errors"`
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	stats      ServerStats
	tcpLn      net.Listener
	tlsLn      net.Listener
	conns      map[net.Conn]bool
	udpConn    *net.UDPConn
	udpSess    map[string]bool
	listenAddr string
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	s := &Server{host: host, cfg: DefaultServerConfig(), conns: make(map[net.Conn]bool), udpSess: make(map[string]bool)}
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
	if cfg.Transport != "udp" {
		cfg.Transport = "tcp"
	}
	s.cfg = cfg
}

func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ListenAddr() string      { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) Stats() ServerStats      { s.mu.RLock(); defer s.mu.RUnlock(); return s.stats }

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.tcpLn != nil || s.udpConn != nil {
		s.mu.Unlock()
		return nil
	}
	if s.stopCh == nil {
		s.stopCh = make(chan struct{})
	}
	s.udpSess = make(map[string]bool)
	s.mu.Unlock()

	addr := fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.Port)
	if s.cfg.Transport == "udp" {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		uc, err := net.ListenUDP("udp", ua)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.udpConn = uc
		s.listenAddr = uc.LocalAddr().String()
		s.mu.Unlock()
		s.logSys("START", fmt.Sprintf(core.Tr("HART-IP 服务端已监听 UDP %s", "HART-IP server listening on UDP %s"), s.listenAddr))
		s.wg.Add(1)
		go s.udpLoop(uc, s.stopCh)
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.tcpLn = ln
	s.listenAddr = ln.Addr().String()
	s.mu.Unlock()
	s.logSys("START", fmt.Sprintf(core.Tr("HART-IP 服务端已监听 TCP %s", "HART-IP server listening on TCP %s"), s.listenAddr))
	s.wg.Add(1)
	go s.acceptLoop(ln, s.stopCh)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	ln := s.tcpLn
	tln := s.tlsLn
	uc := s.udpConn
	ch := s.stopCh
	s.tcpLn = nil
	s.tlsLn = nil
	s.udpConn = nil
	s.stopCh = nil
	s.listenAddr = ""
	var cs []net.Conn
	for c := range s.conns {
		cs = append(cs, c)
	}
	s.conns = make(map[net.Conn]bool)
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if tln != nil {
		_ = tln.Close()
	}
	for _, c := range cs {
		_ = c.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	s.wg.Wait()
	s.logSys("STOP", core.Tr("HART-IP 服务端已停止", "HART-IP server stopped"))
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				continue
			}
		}
		s.wg.Add(1)
		go s.serveTCP(c)
	}
}

func (s *Server) serveTCP(conn net.Conn) {
	defer s.wg.Done()
	peer := conn.RemoteAddr().String()
	s.mu.Lock()
	if s.conns == nil {
		s.conns = make(map[net.Conn]bool)
	}
	s.conns[conn] = true
	s.mu.Unlock()
	s.logSys("CONNECT", fmt.Sprintf(core.Tr("HART-IP TCP 客户端已连接: %s", "HART-IP TCP client connected: %s"), peer))
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("HART-IP TCP 客户端已断开: %s", "HART-IP TCP client disconnected: %s"), peer))
	}()
	hasSess := false
	for {
		f, err := ReadFrame(conn)
		if err != nil {
			return
		}
		fc, sum := DescribeFrame(f)
		s.logFrame(core.DirRX, peer, fc, sum, EncodeFrame(f), false)
		resp, nextSess := s.processFrame(f, hasSess)
		hasSess = nextSess
		raw := EncodeFrame(resp)
		_, _ = conn.Write(raw)
		rfc, rsum := DescribeFrame(resp)
		s.logFrame(core.DirTX, peer, rfc, rsum, raw, resp.Status != 0)
	}
}

func (s *Server) udpLoop(conn *net.UDPConn, stopCh chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				continue
			}
		}
		f, err := DecodeFrameBytes(buf[:n])
		if err != nil {
			continue
		}
		peer := remote.String()
		fc, sum := DescribeFrame(f)
		s.logFrame(core.DirRX, peer, fc, sum, buf[:n], false)
		s.mu.RLock()
		has := s.udpSess[peer]
		s.mu.RUnlock()
		resp, next := s.processFrame(f, has)
		s.mu.Lock()
		if next {
			s.udpSess[peer] = true
		} else {
			delete(s.udpSess, peer)
		}
		s.mu.Unlock()
		raw := EncodeFrame(resp)
		_, _ = conn.WriteToUDP(raw, remote)
		rfc, rsum := DescribeFrame(resp)
		s.logFrame(core.DirTX, peer, rfc, rsum, raw, resp.Status != 0)
	}
}

func (s *Server) processFrame(f Frame, hasSess bool) (Frame, bool) {
	if f.Version != Version1 {
		s.mu.Lock()
		s.stats.Errors++
		s.mu.Unlock()
		return Frame{Version: Version1, MsgType: MsgTypeNAK, MsgID: f.MsgID, Status: StatusInvalidVersion, SeqNum: f.SeqNum}, hasSess
	}
	switch f.MsgID {
	case MsgIDSessionInitiate:
		s.mu.Lock()
		s.stats.Sessions++
		s.mu.Unlock()
		payload := []byte{1, 0, 0, 0x75, 0x30} // primary master, 30000ms inactivity timeout
		if len(f.Payload) >= 5 {
			payload = append([]byte(nil), f.Payload[:5]...)
		}
		return Frame{Version: Version1, MsgType: MsgTypeResponse, MsgID: MsgIDSessionInitiate, Status: StatusOK, SeqNum: f.SeqNum, Payload: payload}, true
	case MsgIDSessionClose:
		return Frame{Version: Version1, MsgType: MsgTypeResponse, MsgID: MsgIDSessionClose, Status: StatusOK, SeqNum: f.SeqNum}, false
	case MsgIDKeepAlive:
		if !hasSess {
			return Frame{Version: Version1, MsgType: MsgTypeNAK, MsgID: MsgIDKeepAlive, Status: StatusSessionNotEstab, SeqNum: f.SeqNum}, false
		}
		s.mu.Lock()
		s.stats.KeepAliv++
		s.mu.Unlock()
		return Frame{Version: Version1, MsgType: MsgTypeResponse, MsgID: MsgIDKeepAlive, Status: StatusOK, SeqNum: f.SeqNum}, true
	case MsgIDPassThrough, MsgIDDirectPDU:
		if !hasSess {
			return Frame{Version: Version1, MsgType: MsgTypeNAK, MsgID: f.MsgID, Status: StatusSessionNotEstab, SeqNum: f.SeqNum}, false
		}
		hp, err := DecodeHARTPDU(f.Payload)
		if err != nil {
			s.mu.Lock()
			s.stats.Errors++
			s.mu.Unlock()
			return Frame{Version: Version1, MsgType: MsgTypeNAK, MsgID: f.MsgID, Status: 0x06, SeqNum: f.SeqNum}, true
		}
		respData := s.execHARTCmd(hp.Command, hp.Data)
		respDelim := byte(0x06) // short frame slave->master
		if hp.Delimiter&0x80 != 0 {
			respDelim = 0x86 // long frame slave->master
		}
		respPDU := EncodeHARTPDU(HARTPDU{Delimiter: respDelim, Addr: hp.Addr, Command: hp.Command, Data: respData})
		return Frame{Version: Version1, MsgType: MsgTypeResponse, MsgID: f.MsgID, Status: StatusOK, SeqNum: f.SeqNum, Payload: respPDU}, true
	case MsgIDReadAuditLog:
		s.mu.RLock()
		sessions := s.stats.Sessions
		s.mu.RUnlock()
		return BuildAuditLogResponse(f.SeqNum, sessions), hasSess
	default:
		return Frame{Version: Version1, MsgType: MsgTypeNAK, MsgID: f.MsgID, Status: StatusUnsupportedMsgID, SeqNum: f.SeqNum}, hasSess
	}
}

func (s *Server) execHARTCmd(cmd byte, req []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.Commands++
	c := &s.cfg
	devStatus := byte(0x00)
	if c.WriteProtect {
		devStatus |= 0x08
	}
	hdr := func(respCode byte) []byte { return []byte{respCode, devStatus} }

	switch cmd {
	case 0: // Read Unique Identifier (Rev 7)
		d := append(hdr(0),
			0xFE, c.ManufacturerID, c.DeviceType, 5, 7, 1, 1, 1, 0,
			byte(c.DeviceID>>16), byte(c.DeviceID>>8), byte(c.DeviceID),
			5, 0, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		)
		return d
	case 1: // Read PV
		return putFloat32(append(hdr(0), c.PVUnit), c.PV)
	case 2: // Read Loop Current & % Range
		pct := float32(0)
		if c.UpperRange != c.LowerRange {
			pct = (c.PV - c.LowerRange) / (c.UpperRange - c.LowerRange) * 100
		}
		return putFloat32(putFloat32(hdr(0), c.LoopCurrentMA), pct)
	case 3: // Read Dynamic Vars + Loop Current
		d := putFloat32(hdr(0), c.LoopCurrentMA)
		d = putFloat32(append(d, c.PVUnit), c.PV)
		d = putFloat32(append(d, c.SVUnit), c.SV)
		d = putFloat32(append(d, c.TVUnit), c.TV)
		d = putFloat32(append(d, c.QVUnit), c.QV)
		return d
	case 6: // Write Polling Address
		if c.WriteProtect {
			return hdr(7)
		}
		if len(req) < 1 {
			return hdr(5)
		}
		c.PollingAddr = req[0] & 0x3F
		return append(hdr(0), c.PollingAddr, 0)
	case 9: // Read Device Variables with Status
		d := append(hdr(0), 0x00)
		d = putFloat32(append(d, 0, 0, c.PVUnit), c.PV)
		d = append(d, 0xC0) // Good status
		return d
	case 12: // Read Message
		return append(hdr(0), PackASCII(c.Message, 24)...)
	case 13: // Read Tag, Descriptor, Date
		d := append(hdr(0), PackASCII(c.Tag, 6)...)
		d = append(d, PackASCII(c.Descriptor, 12)...)
		d = append(d, 21, 12, 126) // DD, MM, YY(1900+126=2026)
		return d
	case 14: // Read PV Transducer Info
		d := append(hdr(0), byte(c.DeviceID>>16), byte(c.DeviceID>>8), byte(c.DeviceID), c.PVUnit)
		d = putFloat32(d, c.UpperRange)
		d = putFloat32(d, c.LowerRange)
		return putFloat32(d, 1.0)
	case 16: // Read Final Assembly
		return append(hdr(0), byte(c.FinalAssembly>>16), byte(c.FinalAssembly>>8), byte(c.FinalAssembly))
	case 17: // Write Message
		if c.WriteProtect {
			return hdr(7)
		}
		if len(req) < 24 {
			return hdr(5)
		}
		c.Message = UnpackASCII(req[:24])
		return append(hdr(0), PackASCII(c.Message, 24)...)
	case 18: // Write Tag, Descriptor, Date
		if c.WriteProtect {
			return hdr(7)
		}
		if len(req) < 21 {
			return hdr(5)
		}
		c.Tag = UnpackASCII(req[0:6])
		c.Descriptor = UnpackASCII(req[6:18])
		return append(hdr(0), req[:21]...)
	case 33: // Read Device Variables
		d := hdr(0)
		d = putFloat32(append(d, 0, c.PVUnit), c.PV)
		d = putFloat32(append(d, 1, c.SVUnit), c.SV)
		d = putFloat32(append(d, 2, c.TVUnit), c.TV)
		d = putFloat32(append(d, 3, c.QVUnit), c.QV)
		return d
	case 48: // Read Additional Device Status
		return append(hdr(0), c.AdditionalState, 0, 0, 0, 0, 0, 0, 0, 0)
	default:
		if out, ok := s.execExtendedCommandLocked(cmd, req); ok {
			return out
		}
		return hdr(64) // Command not implemented
	}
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
