package secsgem

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

type ServerStats struct {
	Selected     bool   `json:"selected"`
	Online       bool   `json:"online"`
	Messages     uint64 `json:"messages"`
	EventsSent   uint64 `json:"eventsSent"`
	AlarmsSent   uint64 `json:"alarmsSent"`
	LastHostCmd  string `json:"lastHostCmd"`
	LastTerminal string `json:"lastTerminal"`
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	stats      ServerStats
	ext        *GEMExtensionStore
	ln         net.Listener
	listenAddr string
	activeConn net.Conn
	conns      map[net.Conn]bool
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{host: host, cfg: DefaultServerConfig(), ext: NewGEMExtensionStore(), conns: make(map[net.Conn]bool)}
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
	if cfg.MDLN == "" {
		cfg.MDLN = "PROTOSIM-EQP"
	}
	if cfg.SoftRev == "" {
		cfg.SoftRev = "1.0.0"
	}
	s.cfg = cfg
}

func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ListenAddr() string      { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) Stats() ServerStats      { s.mu.RLock(); defer s.mu.RUnlock(); return s.stats }

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.ln != nil {
		s.mu.Unlock()
		return nil
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.stopCh = make(chan struct{})
	s.mu.Unlock()
	s.logSys("START", fmt.Sprintf(core.Tr("SECS/GEM HSMS 设备端已监听 TCP %s (SessionID=%d)", "SECS/GEM HSMS equipment listening on TCP %s (SessionID=%d)"), s.listenAddr, s.cfg.SessionID))
	s.wg.Add(1)
	go s.acceptLoop(ln, s.stopCh)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	ln := s.ln
	ch := s.stopCh
	s.ln = nil
	s.activeConn = nil
	s.stopCh = nil
	s.listenAddr = ""
	s.stats.Selected = false
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.conns = make(map[net.Conn]bool)
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	for _, c := range active {
		_ = c.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	s.wg.Wait()
	s.logSys("STOP", core.Tr("SECS/GEM 服务端已停止", "SECS/GEM server stopped"))
	return nil
}

func (s *Server) SendEvent(ceid uint32) error {
	s.mu.Lock()
	conn := s.activeConn
	sid := s.cfg.SessionID
	if conn == nil || !s.stats.Selected {
		s.mu.Unlock()
		return errors.New(core.Tr("当前无 SELECTED 主机连接", "No SELECTED host connection"))
	}
	s.stats.EventsSent++
	s.mu.Unlock()
	body := EncodeItem(L(U4(1), U4(ceid), L()))
	m := HSMSMessage{SessionID: sid, HeaderByte2: 0x80 | 6, HeaderByte3: 11, SystemBytes: uint32(time.Now().UnixNano()), Body: body}
	return s.writeMsg(conn, m)
}

func (s *Server) SendAlarm(alid uint32, text string, set bool) error {
	s.mu.Lock()
	conn := s.activeConn
	sid := s.cfg.SessionID
	if conn == nil || !s.stats.Selected {
		s.mu.Unlock()
		return errors.New(core.Tr("当前无 SELECTED 主机连接", "No SELECTED host connection"))
	}
	s.stats.AlarmsSent++
	s.mu.Unlock()
	alcd := byte(0x00)
	if set {
		alcd = 0x80
	}
	body := EncodeItem(L(B(alcd), U4(alid), A(text)))
	m := HSMSMessage{SessionID: sid, HeaderByte2: 0x80 | 5, HeaderByte3: 1, SystemBytes: uint32(time.Now().UnixNano()), Body: body}
	return s.writeMsg(conn, m)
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
	s.activeConn = conn
	s.mu.Unlock()
	s.logFrame(core.DirSYS, peer, "CONNECT", fmt.Sprintf(core.Tr("SECS/GEM HSMS 客户端已连接: %s", "SECS/GEM HSMS client connected: %s"), peer), nil, false)
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		if s.activeConn == conn {
			s.activeConn = nil
			s.stats.Selected = false
			s.stats.Online = false
		}
		s.mu.Unlock()
		s.logFrame(core.DirSYS, peer, "DISCONNECT", fmt.Sprintf(core.Tr("SECS/GEM HSMS 客户端已断开: %s", "SECS/GEM HSMS client disconnected: %s"), peer), nil, false)
	}()

	selected := false
	for {
		m, err := ReadHSMS(conn)
		if err != nil {
			return
		}
		fc, sum := DescribeHSMS(m)
		s.logFrame(core.DirRX, peer, fc, sum, EncodeHSMS(m), false)

		switch m.SType {
		case STypeSelectReq:
			status := byte(0) // communication established
			if selected {
				status = 1 // already active
			}
			selected = true
			s.mu.Lock()
			s.stats.Selected = true
			s.mu.Unlock()
			_ = s.writeMsg(conn, HSMSMessage{SessionID: m.SessionID, HeaderByte3: status, SType: STypeSelectRsp, SystemBytes: m.SystemBytes})
		case STypeLinktestReq:
			_ = s.writeMsg(conn, HSMSMessage{SessionID: 0xFFFF, SType: STypeLinktestRsp, SystemBytes: m.SystemBytes})
		case STypeDeselectReq:
			st := byte(0)
			if !selected {
				st = 1 // not established
			}
			selected = false
			s.mu.Lock()
			s.stats.Selected = false
			s.stats.Online = false
			s.mu.Unlock()
			_ = s.writeMsg(conn, HSMSMessage{SessionID: m.SessionID, HeaderByte3: st, SType: STypeDeselectRsp, SystemBytes: m.SystemBytes})
		case STypeSeparateReq:
			return
		case STypeData:
			if !selected {
				_ = s.writeMsg(conn, HSMSMessage{SessionID: m.SessionID, HeaderByte2: m.SType, HeaderByte3: 3, SType: STypeRejectReq, SystemBytes: m.SystemBytes})
				continue
			}
			s.mu.Lock()
			s.stats.Messages++
			s.mu.Unlock()
			if m.WBit() && m.Function()%2 == 1 {
				respBody := s.handleData(m.Stream(), m.Function(), m.Body)
				_ = s.writeMsg(conn, HSMSMessage{SessionID: m.SessionID, HeaderByte2: m.Stream(), HeaderByte3: m.Function() + 1, SystemBytes: m.SystemBytes, Body: respBody})
			}
		}
	}
}

func (s *Server) handleData(stream, fn byte, body []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case stream == 1 && fn == 1: // Are You There
		return EncodeItem(L(A(s.cfg.MDLN), A(s.cfg.SoftRev)))
	case stream == 1 && fn == 13: // Establish Comm
		s.stats.Online = true
		return EncodeItem(L(B(0), L(A(s.cfg.MDLN), A(s.cfg.SoftRev))))
	case stream == 1 && fn == 15: // Offline
		s.stats.Online = false
		return EncodeItem(B(0))
	case stream == 1 && fn == 17: // Online
		s.stats.Online = true
		return EncodeItem(B(0))
	case stream == 1 && fn == 3: // Selected Equipment Status Request
		var want []uint32
		if len(body) > 0 {
			if it, _, err := DecodeItem(body); err == nil && it.Type == "L" {
				for _, c := range it.Items {
					id, _ := strconv.ParseUint(c.Value, 10, 32)
					want = append(want, uint32(id))
				}
			}
		}
		var vals []Item
		if len(want) == 0 {
			for _, sv := range s.cfg.SVIDs {
				vals = append(vals, Item{Type: sv.Type, Value: sv.Value})
			}
		} else {
			for _, id := range want {
				found := Item{Type: "L"}
				for _, sv := range s.cfg.SVIDs {
					if sv.SVID == id {
						found = Item{Type: sv.Type, Value: sv.Value}
						break
					}
				}
				vals = append(vals, found)
			}
		}
		return EncodeItem(L(vals...))
	case stream == 1 && fn == 11: // Status Variable Namelist
		var list []Item
		for _, sv := range s.cfg.SVIDs {
			list = append(list, L(U4(sv.SVID), A(sv.Name), A(sv.Units)))
		}
		return EncodeItem(L(list...))
	case stream == 2 && fn == 13: // EC Request
		var vals []Item
		for _, ec := range s.cfg.ECIDs {
			vals = append(vals, Item{Type: ec.Type, Value: ec.Value})
		}
		return EncodeItem(L(vals...))
	case stream == 2 && fn == 15: // New EC Send
		if len(body) > 0 {
			if it, _, err := DecodeItem(body); err == nil && it.Type == "L" {
				for _, pair := range it.Items {
					if len(pair.Items) >= 2 {
						id, _ := strconv.ParseUint(pair.Items[0].Value, 10, 32)
						for i := range s.cfg.ECIDs {
							if s.cfg.ECIDs[i].ECID == uint32(id) {
								s.cfg.ECIDs[i].Value = pair.Items[1].Value
							}
						}
					}
				}
			}
		}
		return EncodeItem(B(0)) // EAC = 0 OK
	case stream == 2 && fn == 17: // Date & Time
		return EncodeItem(A(time.Now().Format("2006010215040500")))
	case stream == 2 && fn == 31: // Set Date & Time
		return EncodeItem(B(0))
	case stream == 2 && fn == 41: // Host Command Send
		if len(body) > 0 {
			if it, _, err := DecodeItem(body); err == nil && it.Type == "L" && len(it.Items) >= 1 {
				s.stats.LastHostCmd = it.Items[0].Value
			}
		}
		return EncodeItem(L(B(0), L())) // HCACK=0 OK
	case stream == 10 && fn == 3: // Terminal Display
		if len(body) > 0 {
			if it, _, err := DecodeItem(body); err == nil && it.Type == "L" && len(it.Items) >= 2 {
				s.stats.LastTerminal = it.Items[1].Value
			}
		}
		return EncodeItem(B(0))
	default:
		if s.ext != nil {
			if out, ok := s.ext.HandleExtendedSF(stream, fn, body); ok {
				return out
			}
		}
		return nil
	}
}

func (s *Server) writeMsg(conn net.Conn, m HSMSMessage) error {
	raw := EncodeHSMS(m)
	_, err := conn.Write(raw)
	fc, sum := DescribeHSMS(m)
	s.logFrame(core.DirTX, conn.RemoteAddr().String(), fc, sum, raw, err != nil)
	return err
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
	var fds []core.FieldDetail
	if len(raw) >= 14 {
		fds = DescribeFields(HSMSMessage{
			SessionID: uint16(raw[4])<<8 | uint16(raw[5]), HeaderByte2: raw[6], HeaderByte3: raw[7],
			PType: raw[8], SType: raw[9], Body: raw[14:],
		})
	}
	s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: summary, RawHex: hx, Fields: fds, IsError: isErr})
}
