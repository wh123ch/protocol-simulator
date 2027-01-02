package dns

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type serverConn struct {
	id     uint64
	govID  string
	remote string
	conn   net.Conn
	isDoT  bool
	wmu    sync.Mutex
}

func (sc *serverConn) close() {
	if sc.conn != nil {
		_ = sc.conn.Close()
	}
}

// Server implements an authoritative multi-transport DNS server (UDP / TCP / optional DoT).
type Server struct {
	host  core.Host
	gov   *core.ServerGov
	store *ZoneStore

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	udpConn    *net.UDPConn
	tcpLn      net.Listener
	dotLn      net.Listener
	certPath   string
	rawConns   map[uint64]*serverConn
	stopCh     chan struct{}
	wg         sync.WaitGroup
	nextConnID atomic.Uint64
	lastEmitAt atomic.Int64

	udpReqs     atomic.Uint64
	tcpReqs     atomic.Uint64
	dotReqs     atomic.Uint64
	nxdomainCnt atomic.Uint64
	nodataCnt   atomic.Uint64
	refusedCnt  atomic.Uint64
	servfailCnt atomic.Uint64
	truncCnt    atomic.Uint64
	ednsCnt     atomic.Uint64
	badPackets  atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		store:    NewZoneStore(cfg.Zones, cfg.Records),
		cfg:      cfg,
		rawConns: make(map[uint64]*serverConn),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Zones, cp.Records = s.store.Export()
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.store.Load(cfg.Zones, cfg.Records)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.Transport = s.cfg.Transport
		cfg.EnableDoT = s.cfg.EnableDoT
		cfg.DoTPort = s.cfg.DoTPort
	}
	s.cfg = cfg
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var parts []string
	if s.udpConn != nil {
		parts = append(parts, "udp://"+s.udpConn.LocalAddr().String())
	}
	if s.tcpLn != nil {
		parts = append(parts, "tcp://"+s.tcpLn.Addr().String())
	}
	if s.dotLn != nil {
		parts = append(parts, "tls://"+s.dotLn.Addr().String())
	}
	if len(parts) > 0 {
		return strings.Join(parts, " | ")
	}
	return fmt.Sprintf("%s://%s:%d", s.cfg.Transport, s.cfg.Host, s.cfg.Port)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.udpReqs.Store(0)
	s.tcpReqs.Store(0)
	s.dotReqs.Store(0)
	s.nxdomainCnt.Store(0)
	s.nodataCnt.Store(0)
	s.refusedCnt.Store(0)
	s.servfailCnt.Store(0)
	s.truncCnt.Store(0)
	s.ednsCnt.Store(0)
	s.badPackets.Store(0)
	s.emitData(true)
}

func (s *Server) ClearQueries() {
	s.store.ClearQueryLogs()
	s.emitData(true)
}

func (s *Server) DisconnectConn(govID string) error {
	return s.gov.DisconnectConn(govID)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("DNS 服务端已在运行", "DNS server is already running"))
	}
	s.mu.Unlock()

	var udpConn *net.UDPConn
	var tcpLn net.Listener
	var dotLn net.Listener
	var certPath string
	cleanup := func() {
		if udpConn != nil {
			_ = udpConn.Close()
		}
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
		if dotLn != nil {
			_ = dotLn.Close()
		}
	}

	addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if cfg.usesUDP() {
		uaddr, err := net.ResolveUDPAddr("udp", addrStr)
		if err != nil {
			return err
		}
		uc, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			s.logSys("ERROR", fmt.Sprintf(core.Tr("DNS UDP 监听 %s 失败: %v", "DNS UDP listen on %s failed: %v"), addrStr, err), true)
			return err
		}
		udpConn = uc
	}
	if cfg.usesTCP() {
		ln, err := net.Listen("tcp", addrStr)
		if err != nil {
			cleanup()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("DNS TCP 监听 %s 失败: %v", "DNS TCP listen on %s failed: %v"), addrStr, err), true)
			return err
		}
		tcpLn = ln
	}
	if cfg.EnableDoT && cfg.DoTPort > 0 {
		certDir := ""
		if s.host != nil && s.host.ConfigDir() != "" {
			certDir = filepath.Join(s.host.ConfigDir(), CertsDirName)
		}
		tlsCfg, cp, err := loadOrCreateServerTLS(certDir, cfg.CertFile, cfg.KeyFile, cfg.Host)
		if err != nil {
			cleanup()
			s.logSys("ERROR", core.Tr("准备 DNS DoT 证书失败: ", "Failed to prepare DNS DoT TLS certificate: ")+err.Error(), true)
			return err
		}
		dotAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.DoTPort))
		dl, derr := tls.Listen("tcp", dotAddr, tlsCfg)
		if derr != nil {
			cleanup()
			s.logSys("ERROR", fmt.Sprintf(core.Tr("DNS DoT 监听 %s 失败: %v", "DNS DoT listen on %s failed: %v"), dotAddr, derr), true)
			return derr
		}
		dotLn = dl
		certPath = cp
	}

	s.store.Load(cfg.Zones, cfg.Records)
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()

	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg = cfg
	s.udpConn = udpConn
	s.tcpLn = tcpLn
	s.dotLn = dotLn
	s.certPath = certPath
	s.rawConns = make(map[uint64]*serverConn)
	s.stopCh = stopCh
	s.running = true
	if udpConn != nil {
		s.wg.Add(1)
		go s.serveUDP(udpConn, stopCh)
	}
	if tcpLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(tcpLn, false, stopCh)
	}
	if dotLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(dotLn, true, stopCh)
	}
	s.mu.Unlock()

	summary := fmt.Sprintf(core.Tr("DNS 服务启动: %s (权威=%v, 区域=%d, 记录=%d", "DNS server started: %s (AA=%v, zones=%d, records=%d"),
		s.ListenAddr(), cfg.Authoritative, len(cfg.Zones), len(cfg.Records))
	if certPath != "" {
		summary += ", DoT cert=" + certPath
	}
	summary += ")"
	s.logSys("START", summary, false)
	s.emitData(true)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	udpConn := s.udpConn
	tcpLn := s.tcpLn
	dotLn := s.dotLn
	s.udpConn = nil
	s.tcpLn = nil
	s.dotLn = nil
	conns := make([]*serverConn, 0, len(s.rawConns))
	for _, sc := range s.rawConns {
		conns = append(conns, sc)
	}
	s.rawConns = make(map[uint64]*serverConn)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if dotLn != nil {
		_ = dotLn.Close()
	}
	for _, sc := range conns {
		sc.close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("DNS 服务已停止", "DNS server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) serveUDP(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		raw := append([]byte(nil), buf[:n]...)
		peer := raddr.String()
		s.udpReqs.Add(1)
		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)
		s.logUDPFrame(core.DirRX, peer, raw)

		respBytes, drop, _ := s.processQuery(raw, peer, "UDP", "", stopCh)
		if drop || len(respBytes) == 0 {
			continue
		}
		if _, werr := conn.WriteToUDP(respBytes, raddr); werr != nil {
			s.gov.IncError()
			continue
		}
		s.gov.IncTx(len(respBytes))
		s.gov.TouchPeer(peer, 0, len(respBytes), false)
		s.logUDPFrame(core.DirTX, peer, respBytes)
		s.emitData(false)
	}
}

func (s *Server) acceptLoop(ln net.Listener, isDoT bool, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		remote := c.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			_ = c.Close()
			s.logSys("REJECT", reason, true)
			s.emitData(false)
			continue
		}

		id := s.nextConnID.Add(1)
		govID := fmt.Sprintf("dns-%d", id)
		sc := &serverConn{
			id:     id,
			govID:  govID,
			remote: remote,
			conn:   c,
			isDoT:  isDoT,
		}

		// Check s.running under lock before inserting into s.rawConns and calling wg.Add(1).
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.rawConns[id] = sc
		s.wg.Add(1)
		s.mu.Unlock()

		label := "TCP"
		if isDoT {
			label = "DoT(TLS)"
		}
		s.gov.RegisterConn(govID, remote, "DNS/"+label, sc.close)
		s.gov.SetConnExtra(govID, label)
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), remote, label), false)
		s.emitData(false)
		go s.serveConn(sc, stopCh)
	}
}

func (s *Server) serveConn(sc *serverConn, stopCh <-chan struct{}) {
	transport := "TCP"
	if sc.isDoT {
		transport = "DoT"
	}
	defer func() {
		sc.close()
		s.mu.Lock()
		delete(s.rawConns, sc.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(sc.govID)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), sc.remote, transport), false)
		s.emitData(false)
		s.wg.Done()
	}()

	for {
		framed, err := ReadTCPFrame(sc.conn)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				select {
				case <-stopCh:
				default:
					if !strings.Contains(err.Error(), "forcibly closed") && !strings.Contains(err.Error(), "reset by peer") {
						s.badPackets.Add(1)
						s.gov.IncError()
					}
				}
			}
			return
		}
		if sc.isDoT {
			s.dotReqs.Add(1)
		} else {
			s.tcpReqs.Add(1)
		}
		s.gov.IncRx(len(framed))
		s.gov.TouchConn(sc.govID, len(framed), 0, false)
		s.logTCPFrame(core.DirRX, sc.remote, framed)

		payload := framed[2:]
		respPayload, drop, closeConn := s.processQuery(payload, sc.remote, transport, sc.govID, stopCh)
		if closeConn {
			return
		}
		if drop || len(respPayload) == 0 {
			continue
		}
		// Sentinel: fault disconnect returns drop=true; normal reply writes framed TCP message.
		respFramed := make([]byte, 2+len(respPayload))
		binary.BigEndian.PutUint16(respFramed[0:2], uint16(len(respPayload)))
		copy(respFramed[2:], respPayload)
		sc.wmu.Lock()
		_ = sc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, werr := sc.conn.Write(respFramed)
		_ = sc.conn.SetWriteDeadline(time.Time{})
		sc.wmu.Unlock()
		if werr != nil {
			s.gov.IncError()
			return
		}
		s.gov.IncTx(len(respFramed))
		s.gov.TouchConn(sc.govID, 0, len(respFramed), false)
		s.logTCPFrame(core.DirTX, sc.remote, respFramed)
		s.emitData(false)
	}
}

func (s *Server) processQuery(raw []byte, peer, transport, govID string, stopCh <-chan struct{}) (respBytes []byte, drop, closeConn bool) {
	start := time.Now()
	cfg := s.GetConfig()
	isUDP := transport == "UDP"

	if len(raw) < HeaderSize {
		s.badPackets.Add(1)
		s.gov.IncError()
		if govID != "" {
			s.gov.TouchConn(govID, 0, 0, true)
		} else {
			s.gov.TouchPeer(peer, 0, 0, true)
		}
		return nil, true, false
	}

	hdr, _ := DecodeHeader(raw)
	if hdr.QR {
		// Ignore response packets sent to server port.
		s.gov.IncDropped()
		return nil, true, false
	}

	reqMsg, derr := DecodeMessage(raw)
	if derr != nil {
		s.badPackets.Add(1)
		s.gov.IncError()
		if govID != "" {
			s.gov.TouchConn(govID, 0, 0, true)
		} else {
			s.gov.TouchPeer(peer, 0, 0, true)
		}
		formErr := &Message{
			Header: Header{
				ID:    hdr.ID,
				QR:    true,
				RD:    hdr.RD,
				RA:    cfg.RecursionAvailable,
				RCode: RCodeFormErr,
			},
		}
		out, _ := EncodeMessage(formErr, false)
		s.store.AddQueryLog(QueryLogEntry{
			Time:      time.Now().Format("15:04:05.000"),
			Peer:      peer,
			Transport: transport,
			ID:        hdr.ID,
			QName:     "(malformed)",
			QType:     "ERR",
			RCode:     RCodeName(RCodeFormErr),
			LatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
		})
		return out, false, false
	}

	// Determine op key & target for governance.
	opKey := OpcodeName(reqMsg.Header.Opcode)
	qname := ""
	qtype := ""
	var reqOPT *ResourceRecord
	if opt, idx := reqMsg.FindOPT(); idx >= 0 {
		reqOPT = opt
		s.ednsCnt.Add(1)
	}
	if len(reqMsg.Questions) > 0 {
		q := reqMsg.Questions[0]
		qname = q.Name
		qtype = TypeName(q.Type)
		if reqMsg.Header.Opcode == OpcodeQuery {
			opKey = qtype
		}
	}
	if govID == "" && qtype != "" {
		s.gov.SetPeerIdentity(peer, fmt.Sprintf("DNS %s", qtype))
	}

	if s.gov.IsOpDisabled(opKey) || s.gov.IsOpDisabled(OpcodeName(reqMsg.Header.Opcode)) {
		s.gov.IncDropped()
		s.refusedCnt.Add(1)
		resp := s.buildErrorReply(reqMsg, cfg, RCodeRefused, reqOPT != nil)
		out, _ := EncodeMessage(resp, true)
		s.recordQuery(start, peer, transport, hdr.ID, qname, qtype, RCodeRefused, 0, false, reqOPT != nil)
		return out, false, false
	}

	if !sleepCancelable(s.gov.ResponseDelay(), stopCh) {
		return nil, true, false
	}

	faultTarget := qname
	if faultTarget == "" {
		faultTarget = peer
	}
	var fo core.FaultOutcome
	var hasFault bool
	if fo, hasFault = s.gov.MatchFault(opKey, faultTarget); !hasFault && qname != "" {
		fo, hasFault = s.gov.MatchFault(opKey, peer)
	}
	if hasFault {
		switch fo.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			return nil, true, false
		case core.FaultDelay:
			if !sleepCancelable(fo.Delay, stopCh) {
				return nil, true, false
			}
		case core.FaultDisconnect:
			if govID != "" {
				return nil, true, true
			}
			return nil, true, false
		case core.FaultErrorCode:
			rc := RCodeServFail
			if parsed, ok := ParseRCode(fo.ErrorCode); ok {
				rc = parsed
			}
			s.countRCode(rc, 0)
			resp := s.buildErrorReply(reqMsg, cfg, rc, reqOPT != nil)
			out, _ := EncodeMessage(resp, true)
			s.recordQuery(start, peer, transport, hdr.ID, qname, qtype, rc, 0, false, reqOPT != nil)
			return out, false, false
		case core.FaultTruncate:
			resp := s.buildNormalReply(reqMsg, cfg, reqOPT)
			resp.Header.TC = true
			resp.Answers = nil
			resp.Authority = nil
			if reqOPT != nil {
				resp.Additional = []ResourceRecord{MakeOPT(cfg.MaxUDPPayload, reqOPT.DO)}
			} else {
				resp.Additional = nil
			}
			s.truncCnt.Add(1)
			out, _ := EncodeMessage(resp, true)
			s.recordQuery(start, peer, transport, hdr.ID, qname, qtype, resp.Header.RCode, 0, true, reqOPT != nil)
			return out, false, false
		case core.FaultCorruptChecksum:
			resp := s.buildNormalReply(reqMsg, cfg, reqOPT)
			out, _ := EncodeMessage(resp, true)
			// Flip byte 1 (TXID) to simulate corrupted header / transaction ID mismatch.
			bad := core.ApplyFrameFault(core.FaultCorruptChecksum, out, 1)
			s.recordQuery(start, peer, transport, hdr.ID, qname, qtype, resp.Header.RCode, len(resp.Answers), resp.Header.TC, reqOPT != nil)
			return bad, false, false
		}
	}

	if reqMsg.Header.Opcode != OpcodeQuery {
		resp := s.buildErrorReply(reqMsg, cfg, RCodeNotImp, reqOPT != nil)
		out, _ := EncodeMessage(resp, true)
		s.recordQuery(start, peer, transport, hdr.ID, qname, qtype, RCodeNotImp, 0, false, reqOPT != nil)
		return out, false, false
	}

	resp := s.buildNormalReply(reqMsg, cfg, reqOPT)
	s.countRCode(resp.Header.RCode, len(resp.Answers))

	var out []byte
	if isUDP {
		maxPayload := int(cfg.MaxUDPPayload)
		if reqOPT != nil {
			clientMax := int(reqOPT.Class)
			if clientMax < MaxUDPPayloadStd {
				clientMax = MaxUDPPayloadStd
			}
			if clientMax > MaxEDNSPayload {
				clientMax = MaxEDNSPayload
			}
			if clientMax > maxPayload {
				maxPayload = clientMax
			}
		}
		if cfg.ForceTruncate {
			resp.Header.TC = true
			resp.Answers = nil
			resp.Authority = nil
			if reqOPT != nil {
				resp.Additional = []ResourceRecord{MakeOPT(cfg.MaxUDPPayload, reqOPT.DO)}
			} else {
				resp.Additional = nil
			}
			out, _ = EncodeMessage(resp, true)
		} else {
			out, resp = TruncateUDPResponse(resp, maxPayload)
		}
		if resp.Header.TC {
			s.truncCnt.Add(1)
		}
	} else {
		out, _ = EncodeMessage(resp, true)
	}
	s.recordQuery(start, peer, transport, hdr.ID, qname, qtype, resp.Header.RCode, len(resp.Answers), resp.Header.TC, reqOPT != nil)
	return out, false, false
}

func (s *Server) buildErrorReply(req *Message, cfg ServerConfig, rc uint8, includeOPT bool) *Message {
	resp := &Message{
		Header: Header{
			ID:    req.Header.ID,
			QR:    true,
			Opcode: req.Header.Opcode,
			AA:    cfg.Authoritative,
			RD:    req.Header.RD,
			RA:    cfg.RecursionAvailable,
			RCode: rc,
		},
		Questions: append([]Question(nil), req.Questions...),
	}
	if includeOPT {
		resp.Additional = []ResourceRecord{MakeOPT(cfg.MaxUDPPayload, false)}
	}
	return resp
}

func (s *Server) buildNormalReply(req *Message, cfg ServerConfig, reqOPT *ResourceRecord) *Message {
	resp := &Message{
		Header: Header{
			ID:     req.Header.ID,
			QR:     true,
			Opcode: req.Header.Opcode,
			RD:     req.Header.RD,
			RA:     cfg.RecursionAvailable,
			RCode:  RCodeNoError,
		},
		Questions: append([]Question(nil), req.Questions...),
	}
	outsideRC := cfg.defaultOutsideRCode()
	for _, q := range req.Questions {
		rc, aa, ans, auth, add := s.store.Resolve(q, cfg.Authoritative, cfg.DefaultTTL, outsideRC)
		resp.Header.RCode = rc
		if aa {
			resp.Header.AA = true
		}
		resp.Answers = append(resp.Answers, ans...)
		resp.Authority = append(resp.Authority, auth...)
		resp.Additional = append(resp.Additional, add...)
	}
	if reqOPT != nil {
		resp.Additional = append(resp.Additional, MakeOPT(cfg.MaxUDPPayload, reqOPT.DO))
	}
	return resp
}

func (s *Server) countRCode(rc uint8, answers int) {
	switch rc {
	case RCodeNXDomain:
		s.nxdomainCnt.Add(1)
	case RCodeRefused:
		s.refusedCnt.Add(1)
	case RCodeServFail:
		s.servfailCnt.Add(1)
	case RCodeNoError:
		if answers == 0 {
			s.nodataCnt.Add(1)
		}
	}
}

func (s *Server) recordQuery(start time.Time, peer, transport string, id uint16, qname, qtype string, rc uint8, answers int, tc, edns bool) {
	s.store.AddQueryLog(QueryLogEntry{
		Time:      time.Now().Format("15:04:05.000"),
		Peer:      peer,
		Transport: transport,
		ID:        id,
		QName:     qname,
		QType:     qtype,
		RCode:     RCodeName(rc),
		Answers:   answers,
		Truncated: tc,
		EDNS:      edns,
		LatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
	})
}

func (s *Server) logUDPFrame(dir core.Direction, peer string, raw []byte) {
	sum, fc, fields, isErr := DescribeMessageFields(raw)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	lim := raw
	if len(lim) > 128 {
		lim = raw[:128]
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(hex.EncodeToString(lim)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logTCPFrame(dir core.Direction, peer string, framed []byte) {
	sum, fc, fields, isErr := DescribeTCPFrameFields(framed)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	lim := framed
	if len(lim) > 128 {
		lim = framed[:128]
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(hex.EncodeToString(lim)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      s.ListenAddr(),
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) SnapshotMap() map[string]any {
	cfg := s.GetConfig()
	includeUDPPeers := cfg.usesUDP()
	st, conns := s.gov.Snapshot(includeUDPPeers)
	s.mu.RLock()
	certPath := s.certPath
	running := s.running
	s.mu.RUnlock()
	return map[string]any{
		"running":    running,
		"listenAddr": s.ListenAddr(),
		"certPath":   certPath,
		"config":     cfg,
		"zones":      cfg.Zones,
		"records":    cfg.Records,
		"queries":    s.store.QueryLogs(),
		"conns":      conns,
		"stats": map[string]any{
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
			"udpReqs":       s.udpReqs.Load(),
			"tcpReqs":       s.tcpReqs.Load(),
			"dotReqs":       s.dotReqs.Load(),
			"nxdomain":      s.nxdomainCnt.Load(),
			"nodata":        s.nodataCnt.Load(),
			"refused":       s.refusedCnt.Load(),
			"servfail":      s.servfailCnt.Load(),
			"truncated":     s.truncCnt.Load(),
			"edns":          s.ednsCnt.Load(),
			"badPackets":    s.badPackets.Load(),
		},
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmitAt.Load() < 150 {
		return
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("dns:data", s.SnapshotMap())
}

func sleepCancelable(d time.Duration, stopCh <-chan struct{}) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stopCh:
		return false
	case <-t.C:
		return true
	}
}
