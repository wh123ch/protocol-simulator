package enip

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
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

type ServerStats struct {
	ActiveSessions int    `json:"activeSessions"`
	ActiveCIPConns int    `json:"activeCipConns"`
	Requests       uint64 `json:"requests"`
	ReadCount      uint64 `json:"readCount"`
	WriteCount     uint64 `json:"writeCount"`
	UDPDiscCount   uint64 `json:"udpDiscCount"`
	UDPIOCount     uint64 `json:"udpIoCount"`
	Errors         uint64 `json:"errors"`
}

type SessionSnapshot struct {
	Handle     string `json:"handle"`
	RemoteAddr string `json:"remoteAddr"`
	Requests   uint64 `json:"requests"`
	CreatedAt  string `json:"createdAt"`
}

type TagSnapshot struct {
	Name     string `json:"name"`
	DataType string `json:"dataType"`
	Value    string `json:"value"`
	Writable bool   `json:"writable"`
}

type tagEntry struct {
	name     string
	typeCode uint16
	raw      []byte
	writable bool
}

type enipSession struct {
	handle    uint32
	conn      net.Conn
	remote    string
	requests  uint64
	createdAt time.Time
}

type cipConn struct {
	otConnID uint32
	toConnID uint32
	serial   uint16
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln          net.Listener
	udpDiscConn *net.UDPConn
	udpConn     *net.UDPConn
	listenAddr  string
	discAddr    string

	tags        map[string]*tagEntry
	assemblyIn  []byte
	assemblyOut []byte
	sessions    map[uint32]*enipSession
	rawConns    map[net.Conn]bool
	cipConns    map[uint32]*cipConn

	nextSess   atomic.Uint32
	nextConnID atomic.Uint32
	stopCh     chan struct{}
	wg         sync.WaitGroup

	requests     atomic.Uint64
	readCount    atomic.Uint64
	writeCount   atomic.Uint64
	udpDiscCount atomic.Uint64
	udpIOCount   atomic.Uint64
	errCount     atomic.Uint64
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:     host,
		cfg:      DefaultServerConfig(),
		tags:     make(map[string]*tagEntry),
		sessions: make(map[uint32]*enipSession),
		rawConns: make(map[net.Conn]bool),
		cipConns: make(map[uint32]*cipConn),
	}
	s.initDataLocked(s.cfg)
	return s
}

func (s *Server) initDataLocked(cfg ServerConfig) {
	s.assemblyIn = make([]byte, cfg.AssemblyInSize)
	s.assemblyOut = make([]byte, cfg.AssemblyOutSize)
	s.tags = make(map[string]*tagEntry, len(cfg.Tags))
	for _, tc := range cfg.Tags {
		raw, code, err := EncodeCIPValue(tc.DataType, tc.Value)
		if err != nil {
			continue
		}
		s.tags[tc.Name] = &tagEntry{name: tc.Name, typeCode: code, raw: raw, writable: tc.Writable}
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Tags = append([]TagConfig(nil), s.cfg.Tags...)
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	if !s.running {
		s.initDataLocked(cfg)
	} else {
		for _, tc := range cfg.Tags {
			if _, ok := s.tags[tc.Name]; !ok {
				if raw, code, err := EncodeCIPValue(tc.DataType, tc.Value); err == nil {
					s.tags[tc.Name] = &tagEntry{name: tc.Name, typeCode: code, raw: raw, writable: tc.Writable}
				}
			}
		}
	}
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	ns, nc := len(s.sessions), len(s.cipConns)
	s.mu.RUnlock()
	return ServerStats{
		ActiveSessions: ns,
		ActiveCIPConns: nc,
		Requests:       s.requests.Load(),
		ReadCount:      s.readCount.Load(),
		WriteCount:     s.writeCount.Load(),
		UDPDiscCount:   s.udpDiscCount.Load(),
		UDPIOCount:     s.udpIOCount.Load(),
		Errors:         s.errCount.Load(),
	}
}

func (s *Server) ListSessions() []SessionSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SessionSnapshot, 0, len(s.sessions))
	for _, sess := range s.sessions {
		out = append(out, SessionSnapshot{
			Handle:     fmt.Sprintf("0x%08X", sess.handle),
			RemoteAddr: sess.remote,
			Requests:   sess.requests,
			CreatedAt:  sess.createdAt.Format("15:04:05"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Handle < out[j].Handle })
	return out
}

func (s *Server) ListTags() []TagSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]TagSnapshot, 0, len(s.tags))
	for _, t := range s.tags {
		out = append(out, TagSnapshot{
			Name:     t.name,
			DataType: CIPTypeName(t.typeCode),
			Value:    DecodeCIPValue(t.typeCode, t.raw),
			Writable: t.writable,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Server) SetTagValue(name, dataType, val string) error {
	raw, code, err := EncodeCIPValue(dataType, val)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.tags[name] = &tagEntry{name: name, typeCode: code, raw: raw, writable: true}
	s.mu.Unlock()
	s.host.Emit("enip:tags", s.ListTags())
	return nil
}

func (s *Server) AssemblySnapshot() (inHex, outHex string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return FormatHex(s.assemblyIn), FormatHex(s.assemblyOut)
}

func (s *Server) SetAssemblyInHex(h string) error {
	cleaned := strings.NewReplacer(" ", "", ":", "", "-", "", "\t", "").Replace(strings.TrimSpace(h))
	var b []byte
	if cleaned != "" {
		if len(cleaned)%2 != 0 {
			return errors.New(core.Tr("十六进制长度必须为偶数", "Hex string length must be even"))
		}
		var err error
		b, err = hex.DecodeString(cleaned)
		if err != nil {
			return err
		}
	}
	s.mu.Lock()
	if len(b) > len(s.assemblyIn) {
		s.assemblyIn = make([]byte, len(b))
	} else {
		for i := range s.assemblyIn {
			s.assemblyIn[i] = 0
		}
	}
	copy(s.assemblyIn, b)
	s.mu.Unlock()
	s.host.Emit("enip:assembly", map[string]string{"inHex": FormatHex(s.assemblyIn), "outHex": FormatHex(s.assemblyOut)})
	return nil
}

func (s *Server) DiscListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.discAddr
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("ENIP 服务端已在运行中", "ENIP server is already running"))
	}
	s.cfg = cfg
	s.initDataLocked(cfg)
	s.listenAddr = ""
	s.discAddr = ""
	useTCP := cfg.Transport != "udp"
	useUDP := cfg.Transport != "tcp"
	actualPort := cfg.Port
	var ln net.Listener
	if useTCP {
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		l, err := net.Listen("tcp", addr)
		if err != nil {
			s.mu.Unlock()
			return fmt.Errorf(core.Tr("监听 %s 失败: %w", "Failed to listen on %s: %w"), addr, err)
		}
		ln = l
		s.ln = l
		s.listenAddr = l.Addr().String()
		actualPort = l.Addr().(*net.TCPAddr).Port
	}
	s.running = true
	s.stopCh = make(chan struct{})
	s.mu.Unlock()

	if useUDP {
		// UDP 44818 discovery listener (ODVA Vol 2 §2-4: ListIdentity / ListServices / ListInterfaces).
		if discAddr, derr := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(actualPort))); derr == nil {
			if dc, lerr := net.ListenUDP("udp", discAddr); lerr == nil {
				s.mu.Lock()
				s.udpDiscConn = dc
				s.discAddr = dc.LocalAddr().String()
				if s.listenAddr == "" {
					s.listenAddr = s.discAddr
				}
				s.mu.Unlock()
				s.wg.Add(1)
				go s.udpDiscLoop(dc)
			}
		} else if !useTCP {
			return derr
		}

		// Optional UDP 2222 implicit I/O socket (non-fatal if busy).
		if udpAddr, uerr := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.IOPort))); uerr == nil {
			if uc, lerr := net.ListenUDP("udp", udpAddr); lerr == nil {
				s.mu.Lock()
				s.udpConn = uc
				s.mu.Unlock()
				s.wg.Add(1)
				go s.udpIOLoop(uc)
			}
		}
	}

	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "START", Summary: fmt.Sprintf(core.Tr("EtherNet/IP 服务端已启动 (%s): TCP %s | UDP发现 %s | UDP I/O %s (Product=%s)", "EtherNet/IP server started (%s): TCP %s | UDP Disc %s | UDP I/O %s (Product=%s)"), strings.ToUpper(cfg.Transport), s.listenAddr, s.DiscListenAddr(), s.IOListenAddr(), cfg.ProductName)})
	if ln != nil {
		s.wg.Add(1)
		go s.acceptLoop(ln)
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
	close(s.stopCh)
	ln := s.ln
	s.ln = nil
	dc := s.udpDiscConn
	s.udpDiscConn = nil
	s.discAddr = ""
	uc := s.udpConn
	s.udpConn = nil
	conns := make([]net.Conn, 0, len(s.sessions)+len(s.rawConns))
	for _, sess := range s.sessions {
		conns = append(conns, sess.conn)
	}
	for c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[net.Conn]bool)
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	if dc != nil {
		_ = dc.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.host.Emit("enip:sessions", s.ListSessions())
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("EtherNet/IP 服务端已停止", "EtherNet/IP server stopped")})
	return nil
}

func (s *Server) IOListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.udpConn != nil {
		return s.udpConn.LocalAddr().String()
	}
	return ""
}

func (s *Server) encodeServicesCPF() []byte {
	d := make([]byte, 20)
	binary.LittleEndian.PutUint16(d[0:2], 1)
	binary.LittleEndian.PutUint16(d[2:4], 0x0120)
	copy(d[4:], []byte("Communications"))
	return EncodeCPF([]CPFItem{{TypeID: CPFListServicesResp, Data: d}})
}

func (s *Server) udpDiscLoop(dc *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, remote, err := dc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt, err := ReadEncap(bytes.NewReader(buf[:n]))
		if err != nil {
			continue
		}
		var replyData []byte
		switch pkt.Command {
		case CmdListIdentity:
			replyData = s.encodeIdentityCPF()
		case CmdListServices:
			replyData = s.encodeServicesCPF()
		case CmdListInterfaces:
			replyData = EncodeCPF(nil)
		default:
			// ODVA Vol 2 §2-4: session/connected commands are TCP-only; ignore on UDP.
			continue
		}
		s.udpDiscCount.Add(1)
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: "udp:" + remote.String(), FC: CmdName(pkt.Command), Summary: fmt.Sprintf(core.Tr("UDP %s 发现请求 (%d B)", "UDP %s discovery request (%d B)"), CmdName(pkt.Command), n), RawHex: FormatHex(buf[:n]), Fields: DescribeEncapFields(buf[:n])})
		wire := BuildEncap(pkt.Command, 0, EncapOK, pkt.Context, replyData)
		_, _ = dc.WriteToUDP(wire, remote)
		s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "udp:" + remote.String(), FC: CmdName(pkt.Command), Summary: fmt.Sprintf(core.Tr("UDP %s 应答 (%d B)", "UDP %s reply (%d B)"), CmdName(pkt.Command), len(wire)), RawHex: FormatHex(wire), Fields: DescribeEncapFields(wire)})
	}
}

func (s *Server) udpIOLoop(uc *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	var seqOut atomic.Uint32
	for {
		n, remote, err := uc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if items, err := DecodeCPF(buf[:n]); err == nil && len(items) >= 2 && items[0].TypeID == CPFSeqAddress {
			// Class 1 Implicit I/O (O->T -> T->O).
			var connID uint32
			if len(items[0].Data) >= 4 {
				connID = binary.LittleEndian.Uint32(items[0].Data[:4])
			}
			inData := items[1].Data
			if len(inData) > 2 {
				inData = inData[2:] // skip 16-bit sequence count
			}
			s.mu.Lock()
			if len(inData) > len(s.assemblyOut) {
				s.assemblyOut = make([]byte, len(inData))
			}
			copy(s.assemblyOut, inData)
			toBuf := append([]byte(nil), s.assemblyIn...)
			outSnap := append([]byte(nil), s.assemblyOut...)
			s.mu.Unlock()
			s.udpIOCount.Add(1)
			s.host.Emit("enip:assembly", map[string]string{"inHex": FormatHex(toBuf), "outHex": FormatHex(outSnap)})

			seqAddr := make([]byte, 8)
			binary.LittleEndian.PutUint32(seqAddr[0:4], connID)
			binary.LittleEndian.PutUint32(seqAddr[4:8], seqOut.Add(1))
			toData := make([]byte, 2+len(toBuf))
			binary.LittleEndian.PutUint16(toData[0:2], uint16(seqOut.Load()))
			copy(toData[2:], toBuf)
			reply := EncodeCPF([]CPFItem{
				{TypeID: CPFSeqAddress, Data: seqAddr},
				{TypeID: CPFConnData, Data: toData},
			})
			_, _ = uc.WriteToUDP(reply, remote)
			s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: "IO-UDP", Summary: fmt.Sprintf(core.Tr("Class1 隐式 I/O O->T conn=0x%08X %dB", "Class1 Implicit I/O O->T conn=0x%08X %dB"), connID, len(inData)), RawHex: FormatHex(buf[:n]), Fields: DescribeIOUDPFields(buf[:n], connID, "O->T")})
			s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: remote.String(), FC: "IO-UDP", Summary: fmt.Sprintf(core.Tr("Class1 隐式 I/O T->O conn=0x%08X %dB", "Class1 Implicit I/O T->O conn=0x%08X %dB"), connID, len(toBuf)), RawHex: FormatHex(reply), Fields: DescribeIOUDPFields(reply, connID, "T->O")})
		}
	}
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
			}
			return
		}
		s.wg.Add(1)
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer s.wg.Done()
	remote := conn.RemoteAddr().String()
	s.mu.Lock()
	if s.rawConns == nil {
		s.rawConns = make(map[net.Conn]bool)
	}
	s.rawConns[conn] = true
	s.mu.Unlock()
	s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: remote, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("EtherNet/IP 客户端已连接: %s", "EtherNet/IP client connected: %s"), remote)})
	var myHandle uint32
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.rawConns, conn)
		if myHandle != 0 {
			delete(s.sessions, myHandle)
		}
		s.mu.Unlock()
		if myHandle != 0 {
			s.host.Emit("enip:sessions", s.ListSessions())
		}
		s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: remote, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("EtherNet/IP 客户端已断开: %s", "EtherNet/IP client disconnected: %s"), remote)})
	}()

	for {
		pkt, err := ReadEncap(conn)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				select {
				case <-s.stopCh:
					return
				default:
				}
			}
			return
		}
		s.requests.Add(1)
		s.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote, FC: CmdName(pkt.Command), Summary: fmt.Sprintf("%s sess=0x%08X len=%d", CmdName(pkt.Command), pkt.Session, len(pkt.Data)), RawHex: FormatHex(pkt.Raw), Fields: DescribeEncapFields(pkt.Raw)})

		switch pkt.Command {
		case CmdListServices:
			s.writeReply(conn, remote, CmdListServices, pkt.Session, EncapOK, pkt.Context, s.encodeServicesCPF())

		case CmdListIdentity:
			s.writeReply(conn, remote, CmdListIdentity, pkt.Session, EncapOK, pkt.Context, s.encodeIdentityCPF())

		case CmdListInterfaces:
			s.writeReply(conn, remote, CmdListInterfaces, pkt.Session, EncapOK, pkt.Context, EncodeCPF(nil))

		case CmdRegisterSession:
			if len(pkt.Data) < 4 || binary.LittleEndian.Uint16(pkt.Data[0:2]) != 1 {
				s.errCount.Add(1)
				s.writeReply(conn, remote, CmdRegisterSession, 0, EncapErrBadProto, pkt.Context, pkt.Data)
				return
			}
			h := s.nextSess.Add(1)
			myHandle = h
			s.mu.Lock()
			s.sessions[h] = &enipSession{handle: h, conn: conn, remote: remote, createdAt: time.Now()}
			s.mu.Unlock()
			s.host.Emit("enip:sessions", s.ListSessions())
			respData := make([]byte, 4)
			binary.LittleEndian.PutUint16(respData[0:2], 1)
			s.writeReply(conn, remote, CmdRegisterSession, h, EncapOK, pkt.Context, respData)

		case CmdUnRegisterSession:
			return

		case CmdSendRRData, CmdSendUnitData:
			s.mu.Lock()
			sess := s.sessions[pkt.Session]
			if sess != nil {
				sess.requests++
			}
			s.mu.Unlock()
			if sess == nil {
				s.errCount.Add(1)
				s.writeReply(conn, remote, pkt.Command, pkt.Session, EncapErrBadSession, pkt.Context, nil)
				continue
			}
			if len(pkt.Data) < 6 {
				s.errCount.Add(1)
				s.writeReply(conn, remote, pkt.Command, pkt.Session, EncapErrBadLen, pkt.Context, nil)
				continue
			}
			items, err := DecodeCPF(pkt.Data[6:])
			if err != nil || len(items) < 2 {
				s.errCount.Add(1)
				s.writeReply(conn, remote, pkt.Command, pkt.Session, EncapErrInvalidData, pkt.Context, nil)
				continue
			}
			if pkt.Command == CmdSendRRData {
				cipResp := s.handleCIP(items[1].Data)
				s.writeReply(conn, remote, CmdSendRRData, pkt.Session, EncapOK, pkt.Context, EncodeSendRRData(0, cipResp))
			} else {
				connID := uint32(0)
				if len(items[0].Data) >= 4 {
					connID = binary.LittleEndian.Uint32(items[0].Data[:4])
				}
				var seq uint16
				cipReq := items[1].Data
				if len(cipReq) >= 2 {
					seq = binary.LittleEndian.Uint16(cipReq[:2])
					cipReq = cipReq[2:]
				}
				cipResp := s.handleCIP(cipReq)
				s.writeReply(conn, remote, CmdSendUnitData, pkt.Session, EncapOK, pkt.Context, EncodeSendUnitData(connID, seq, cipResp))
			}

		default:
			s.errCount.Add(1)
			s.writeReply(conn, remote, pkt.Command, pkt.Session, EncapErrInvalidCmd, pkt.Context, nil)
		}
	}
}

func (s *Server) writeReply(conn net.Conn, peer string, cmd uint16, sess, status uint32, ctx [8]byte, data []byte) {
	wire := BuildEncap(cmd, sess, status, ctx, data)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(wire)
	s.host.Log(core.FrameLog{Direction: core.DirTX, Peer: peer, FC: CmdName(cmd), Summary: fmt.Sprintf(core.Tr("%s 应答 status=0x%04X len=%d", "%s reply status=0x%04X len=%d"), CmdName(cmd), status, len(data)), RawHex: FormatHex(wire), Fields: DescribeEncapFields(wire), IsError: status != EncapOK})
}

func (s *Server) encodeIdentityCPF() []byte {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	name := cfg.ProductName
	out := make([]byte, 34+len(name)+1)
	binary.LittleEndian.PutUint16(out[0:2], 1)                 // Encap Version
	binary.BigEndian.PutUint16(out[2:4], 2)                    // AF_INET
	binary.BigEndian.PutUint16(out[4:6], uint16(cfg.Port))     // Port BE
	copy(out[6:10], []byte{127, 0, 0, 1})                      // Addr
	binary.LittleEndian.PutUint16(out[18:20], cfg.VendorID)
	binary.LittleEndian.PutUint16(out[20:22], cfg.DeviceType)
	binary.LittleEndian.PutUint16(out[22:24], cfg.ProductCode)
	out[24] = cfg.MajorRev
	out[25] = cfg.MinorRev
	binary.LittleEndian.PutUint16(out[26:28], 0x0004) // Status: Owned/Configured
	binary.LittleEndian.PutUint32(out[28:32], cfg.SerialNumber)
	out[32] = byte(len(name))
	copy(out[33:], []byte(name))
	out[33+len(name)] = 0x03 // Operational state
	return EncodeCPF([]CPFItem{{TypeID: CPFCIPIdentity, Data: out}})
}

func (s *Server) handleCIP(req []byte) []byte {
	if len(req) < 2 {
		s.errCount.Add(1)
		return BuildCIPReply(0, CIPPathSegErr, nil)
	}
	svc := req[0]
	pathBytesLen := int(req[1]) * 2
	if 2+pathBytesLen > len(req) {
		s.errCount.Add(1)
		return BuildCIPReply(svc, CIPPathSegErr, nil)
	}
	epath := ParseEPATH(req[2 : 2+pathBytesLen])
	data := req[2+pathBytesLen:]

	switch svc {
	case SvcGetAttrAll:
		if epath.ClassID == ClassIdentity {
			s.mu.RLock()
			cfg := s.cfg
			s.mu.RUnlock()
			out := make([]byte, 15+len(cfg.ProductName))
			binary.LittleEndian.PutUint16(out[0:2], cfg.VendorID)
			binary.LittleEndian.PutUint16(out[2:4], cfg.DeviceType)
			binary.LittleEndian.PutUint16(out[4:6], cfg.ProductCode)
			out[6] = cfg.MajorRev
			out[7] = cfg.MinorRev
			binary.LittleEndian.PutUint16(out[8:10], 0x0004)
			binary.LittleEndian.PutUint32(out[10:14], cfg.SerialNumber)
			out[14] = byte(len(cfg.ProductName))
			copy(out[15:], []byte(cfg.ProductName))
			return BuildCIPReply(svc, CIPOK, out)
		}
		if epath.ClassID == ClassAssembly {
			s.mu.RLock()
			buf := append([]byte(nil), s.assemblyIn...)
			s.mu.RUnlock()
			return BuildCIPReply(svc, CIPOK, buf)
		}
		if epath.ClassID == ClassTCPIP {
			// Minimal ODVA Vol 2 §5-3 TCP/IP Interface Object Get_Attributes_All
			out := make([]byte, 36)
			binary.LittleEndian.PutUint32(out[0:4], 1) // Status: configured
			binary.LittleEndian.PutUint32(out[4:8], 0) // Capability
			binary.LittleEndian.PutUint32(out[8:12], 0)
			copy(out[12:16], []byte{127, 0, 0, 1}) // IP
			copy(out[16:20], []byte{255, 255, 255, 0})
			return BuildCIPReply(svc, CIPOK, out)
		}
		if epath.ClassID == ClassEthLink {
			out := make([]byte, 16)
			binary.LittleEndian.PutUint32(out[0:4], 1000) // Speed Mbps
			binary.LittleEndian.PutUint32(out[4:8], 0x03) // Link active + full duplex
			copy(out[8:14], []byte{0x02, 0x00, 0x45, 0x4E, 0x49, 0x50})
			return BuildCIPReply(svc, CIPOK, out)
		}
		return BuildCIPReply(svc, CIPPathUnknown, nil)

	case SvcReset:
		if epath.ClassID == ClassIdentity {
			s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "RESET", Summary: core.Tr("收到 CIP Identity Reset (0x05)", "Received CIP Identity Reset (0x05)")})
			return BuildCIPReply(svc, CIPOK, nil)
		}
		return BuildCIPReply(svc, CIPServiceNotSup, nil)

	case SvcMultiService:
		// ODVA Vol 1 Appendix A-4.10 Multiple_Service_Packet (0x0A)
		if len(data) < 2 {
			return BuildCIPReply(svc, CIPInvalidAttrVal, nil)
		}
		cnt := int(binary.LittleEndian.Uint16(data[0:2]))
		if 2+cnt*2 > len(data) {
			return BuildCIPReply(svc, CIPInvalidAttrVal, nil)
		}
		var replies [][]byte
		for i := 0; i < cnt; i++ {
			off := int(binary.LittleEndian.Uint16(data[2+i*2 : 4+i*2]))
			end := len(data)
			if i+1 < cnt {
				end = int(binary.LittleEndian.Uint16(data[4+i*2 : 6+i*2]))
			}
			if off > len(data) || end > len(data) || end < off {
				replies = append(replies, BuildCIPReply(0, CIPInvalidAttrVal, nil))
				continue
			}
			replies = append(replies, s.handleCIP(data[off:end]))
		}
		hdrSize := 2 + cnt*2
		var out []byte
		out = make([]byte, hdrSize)
		binary.LittleEndian.PutUint16(out[0:2], uint16(cnt))
		cur := hdrSize
		for i, r := range replies {
			binary.LittleEndian.PutUint16(out[2+i*2:4+i*2], uint16(cur))
			cur += len(r)
		}
		for _, r := range replies {
			out = append(out, r...)
		}
		return BuildCIPReply(svc, CIPOK, out)

	case SvcGetInstAttrList:
		// Logix Symbol Object (0x6B) tag browsing (0x55)!
		if epath.ClassID != ClassSymbol {
			return BuildCIPReply(svc, CIPPathUnknown, nil)
		}
		s.mu.RLock()
		names := make([]string, 0, len(s.tags))
		for k := range s.tags {
			names = append(names, k)
		}
		sort.Strings(names)
		var out []byte
		for idx, name := range names {
			t := s.tags[name]
			instID := uint32(idx + 1)
			rec := make([]byte, 4+2+len(name)+2)
			binary.LittleEndian.PutUint32(rec[0:4], instID)
			binary.LittleEndian.PutUint16(rec[4:6], uint16(len(name)))
			copy(rec[6:6+len(name)], []byte(name))
			binary.LittleEndian.PutUint16(rec[6+len(name):8+len(name)], t.typeCode)
			out = append(out, rec...)
		}
		s.mu.RUnlock()
		return BuildCIPReply(svc, CIPOK, out)

	case SvcGetAttrSingle:
		if epath.ClassID == ClassIdentity {
			s.mu.RLock()
			cfg := s.cfg
			s.mu.RUnlock()
			switch epath.AttrID {
			case 1:
				b := make([]byte, 2)
				binary.LittleEndian.PutUint16(b, cfg.VendorID)
				return BuildCIPReply(svc, CIPOK, b)
			case 7:
				return BuildCIPReply(svc, CIPOK, append([]byte{byte(len(cfg.ProductName))}, []byte(cfg.ProductName)...))
			default:
				return BuildCIPReply(svc, CIPAttrNotSupported, nil)
			}
		}
		if epath.ClassID == ClassAssembly && epath.AttrID == 3 {
			s.mu.RLock()
			buf := append([]byte(nil), s.assemblyIn...)
			s.mu.RUnlock()
			return BuildCIPReply(svc, CIPOK, buf)
		}
		return BuildCIPReply(svc, CIPPathUnknown, nil)

	case SvcSetAttrSingle:
		if epath.ClassID == ClassAssembly && epath.AttrID == 3 {
			s.mu.Lock()
			copy(s.assemblyOut, data)
			s.mu.Unlock()
			return BuildCIPReply(svc, CIPOK, nil)
		}
		return BuildCIPReply(svc, CIPAttrNotSettable, nil)

	case SvcReadTag:
		s.readCount.Add(1)
		s.mu.RLock()
		t, ok := s.tags[epath.TagName]
		s.mu.RUnlock()
		if !ok {
			s.errCount.Add(1)
			return BuildCIPReply(svc, CIPPathUnknown, nil)
		}
		out := make([]byte, 2+len(t.raw))
		binary.LittleEndian.PutUint16(out[0:2], t.typeCode)
		copy(out[2:], t.raw)
		return BuildCIPReply(svc, CIPOK, out)

	case SvcWriteTag:
		s.writeCount.Add(1)
		if len(data) < 4 {
			s.errCount.Add(1)
			return BuildCIPReply(svc, CIPInvalidAttrVal, nil)
		}
		typeCode := binary.LittleEndian.Uint16(data[0:2])
		// elemCount := binary.LittleEndian.Uint16(data[2:4])
		valBytes := data[4:]
		s.mu.Lock()
		t, ok := s.tags[epath.TagName]
		if !ok {
			s.mu.Unlock()
			s.errCount.Add(1)
			return BuildCIPReply(svc, CIPPathUnknown, nil)
		}
		if !t.writable {
			s.mu.Unlock()
			s.errCount.Add(1)
			return BuildCIPReply(svc, CIPAttrNotSettable, nil)
		}
		t.typeCode = typeCode
		t.raw = append([]byte(nil), valBytes...)
		s.mu.Unlock()
		s.host.Emit("enip:tags", s.ListTags())
		return BuildCIPReply(svc, CIPOK, nil)

	case SvcForwardOpen, SvcLargeFwdOpen:
		otID := 0x10000000 + s.nextConnID.Add(1)
		toID := 0x20000000 + s.nextConnID.Add(1)
		s.mu.Lock()
		s.cipConns[otID] = &cipConn{otConnID: otID, toConnID: toID, serial: 1}
		s.mu.Unlock()
		out := make([]byte, 26)
		binary.LittleEndian.PutUint32(out[0:4], otID)
		binary.LittleEndian.PutUint32(out[4:8], toID)
		binary.LittleEndian.PutUint16(out[8:10], 1)
		binary.LittleEndian.PutUint16(out[10:12], s.cfg.VendorID)
		binary.LittleEndian.PutUint32(out[12:16], s.cfg.SerialNumber)
		binary.LittleEndian.PutUint32(out[16:20], 100000)
		binary.LittleEndian.PutUint32(out[20:24], 100000)
		return BuildCIPReply(svc, CIPOK, out)

	case SvcWriteTagFrag:
		s.writeCount.Add(1)
		if len(data) < 8 {
			return BuildCIPReply(svc, CIPInvalidAttrVal, nil)
		}
		typeCode := binary.LittleEndian.Uint16(data[0:2])
		offset := int(binary.LittleEndian.Uint32(data[4:8]))
		chunk := data[8:]
		s.mu.Lock()
		t, ok := s.tags[epath.TagName]
		if !ok {
			s.mu.Unlock()
			return BuildCIPReply(svc, CIPPathUnknown, nil)
		}
		if !t.writable {
			s.mu.Unlock()
			return BuildCIPReply(svc, CIPAttrNotSettable, nil)
		}
		t.typeCode = typeCode
		if offset+len(chunk) > len(t.raw) {
			grown := make([]byte, offset+len(chunk))
			copy(grown, t.raw)
			t.raw = grown
		}
		copy(t.raw[offset:], chunk)
		s.mu.Unlock()
		s.host.Emit("enip:tags", s.ListTags())
		return BuildCIPReply(svc, CIPOK, nil)

	case SvcForwardClose:
		s.mu.Lock()
		for k := range s.cipConns {
			delete(s.cipConns, k)
			break
		}
		s.mu.Unlock()
		out := make([]byte, 10)
		binary.LittleEndian.PutUint16(out[0:2], 1)
		binary.LittleEndian.PutUint16(out[2:4], s.cfg.VendorID)
		binary.LittleEndian.PutUint32(out[4:8], s.cfg.SerialNumber)
		return BuildCIPReply(svc, CIPOK, out)

	case SvcUnconnSend:
		// 0x52 is Read_Tag_Fragmented on Symbolic tag paths, Unconnected_Send on Class 0x06 Connection Manager!
		if epath.TagName != "" {
			s.readCount.Add(1)
			offset := 0
			if len(data) >= 6 {
				offset = int(binary.LittleEndian.Uint32(data[2:6]))
			}
			s.mu.RLock()
			t, ok := s.tags[epath.TagName]
			s.mu.RUnlock()
			if !ok {
				return BuildCIPReply(svc, CIPPathUnknown, nil)
			}
			if offset > len(t.raw) {
				return BuildCIPReply(svc, CIPInvalidAttrVal, nil)
			}
			const maxFrag = 64
			end := offset + maxFrag
			status := CIPOK
			if end < len(t.raw) {
				status = CIPPartialTransfer
			} else {
				end = len(t.raw)
			}
			out := make([]byte, 2+(end-offset))
			binary.LittleEndian.PutUint16(out[0:2], t.typeCode)
			copy(out[2:], t.raw[offset:end])
			return BuildCIPReply(svc, status, out)
		}
		if len(data) > 6 {
			msgLen := int(binary.LittleEndian.Uint16(data[2:4]))
			if 4+msgLen <= len(data) {
				return s.handleCIP(data[4 : 4+msgLen])
			}
		}
		return BuildCIPReply(svc, CIPInvalidAttrVal, nil)

	default:
		s.errCount.Add(1)
		return BuildCIPReply(svc, CIPServiceNotSup, nil)
	}
}
