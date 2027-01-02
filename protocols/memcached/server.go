package memcached

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ServerStats extends core.ServerGovStats with Memcached-specific counters.
type ServerStats struct {
	core.ServerGovStats
	StoreStats
	ASCIIReqs  uint64 `json:"asciiReqs"`
	BinaryReqs uint64 `json:"binaryReqs"`
	UDPReqs    uint64 `json:"udpReqs"`
}

// Server is a dual-transport (TCP + UDP) Memcached server simulator that
// auto-detects ASCII and Binary wire protocols on the same port.
type Server struct {
	host  core.Host
	store *Store
	gov   *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	tcpLn      net.Listener
	udpConn    net.PacketConn
	listenAddr string
	rawConns   map[string]net.Conn
	nextConnID atomic.Uint64
	wg         sync.WaitGroup

	totalConns atomic.Uint64
	asciiReqs  atomic.Uint64
	binaryReqs atomic.Uint64
	udpReqs    atomic.Uint64
}

// NewServer constructs a Memcached server instance.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	st := NewStore(cfg.MaxValueBytes, cfg.MaxItems)
	if cfg.SeedDemo {
		st.SeedDemo()
	}
	return &Server{
		host:     host,
		store:    st,
		gov:      core.NewServerGov(cfg.Governance),
		cfg:      cfg,
		rawConns: make(map[string]net.Conn),
	}
}

// Store returns the underlying in-memory KV store.
func (s *Server) Store() *Store { return s.store }

// GetConfig returns a defensive copy of ServerConfig.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	return cp
}

// ApplyConfig updates server limits and governance live.
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.store.SetLimits(cfg.MaxValueBytes, cfg.MaxItems)
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

// ApplyGovernance updates governance & fault rules live.
func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	norm := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(norm)
	s.mu.Lock()
	s.cfg.Governance = norm
	s.mu.Unlock()
}

// ResetStats clears governance and Memcached-specific counters.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.store.ResetCounters()
	s.totalConns.Store(0)
	s.asciiReqs.Store(0)
	s.binaryReqs.Store(0)
	s.udpReqs.Store(0)
}

// DisconnectConn forcefully closes an active TCP connection by ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// Start begins listening on TCP, UDP, or both according to cfg.Transport.
func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	eff := s.cfg
	addr := net.JoinHostPort(eff.Host, strconv.Itoa(eff.Port))
	var tcpLn net.Listener
	var udpConn net.PacketConn
	var err error
	var parts []string

	if eff.Transport == TransportTCP || eff.Transport == TransportBoth {
		tcpLn, err = net.Listen("tcp", addr)
		if err != nil {
			s.mu.Unlock()
			return fmt.Errorf(core.Tr("启动 Memcached TCP 监听失败 (%s): %w", "Failed to listen Memcached TCP (%s): %w"), addr, err)
		}
		parts = append(parts, "tcp://"+tcpLn.Addr().String())
	}
	if eff.Transport == TransportUDP || eff.Transport == TransportBoth {
		udpAddr := addr
		if tcpLn != nil && eff.Port == 0 {
			udpAddr = tcpLn.Addr().String()
		}
		udpConn, err = net.ListenPacket("udp", udpAddr)
		if err != nil {
			if tcpLn != nil {
				_ = tcpLn.Close()
			}
			s.mu.Unlock()
			return fmt.Errorf(core.Tr("启动 Memcached UDP 监听失败 (%s): %w", "Failed to listen Memcached UDP (%s): %w"), udpAddr, err)
		}
		parts = append(parts, "udp://"+udpConn.LocalAddr().String())
	}

	s.tcpLn = tcpLn
	s.udpConn = udpConn
	s.listenAddr = strings.Join(parts, " | ")
	s.running = true
	s.gov.MarkStarted()

	if tcpLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(tcpLn)
	}
	if udpConn != nil {
		s.wg.Add(1)
		go s.udpLoop(udpConn)
	}
	listenDesc := s.listenAddr
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("Memcached 服务端已启动: %s（传输=%s，自动识别 ASCII/Binary）", "Memcached server started: %s (transport=%s, auto ASCII/Binary)"), listenDesc, eff.Transport), "", false)
	s.emitSnapshot()
	return nil
}

// Stop closes listeners, UDP socket, and all active rawConns cleanly (<2s).
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	tcpLn := s.tcpLn
	udpConn := s.udpConn
	s.tcpLn = nil
	s.udpConn = nil
	conns := make([]net.Conn, 0, len(s.rawConns))
	for _, c := range s.rawConns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("Memcached 服务端已停止", "Memcached server stopped"), "", false)
	s.emitSnapshot()
	return nil
}

// SnapshotMap builds a JSON-safe snapshot map for UI polling and events.
func (s *Server) SnapshotMap() map[string]any {
	s.mu.RLock()
	running := s.running
	listen := s.listenAddr
	trans := s.cfg.Transport
	s.mu.RUnlock()
	includeUDP := trans == TransportUDP || trans == TransportBoth
	gst, conns := s.gov.Snapshot(includeUDP)
	sst := s.store.Stats()
	return map[string]any{
		"running":    running,
		"listenAddr": listen,
		"config":     s.GetConfig(),
		"stats": ServerStats{
			ServerGovStats: gst,
			StoreStats:     sst,
			ASCIIReqs:      s.asciiReqs.Load(),
			BinaryReqs:     s.binaryReqs.Load(),
			UDPReqs:        s.udpReqs.Load(),
		},
		"conns":   conns,
		"entries": s.store.ListEntries(""),
	}
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("memcached:data", s.SnapshotMap())
	}
}

func (s *Server) logSys(fc, summary, peer string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary, rawHex string, fields []core.FieldDetail, isErr bool) {
	if s.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "Memcached.Frame", Raw: fc, Value: summary}}
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			if !s.running {
				s.mu.Unlock()
				return
			}
			s.mu.Unlock()
			continue
		}
		peer := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			_, _ = conn.Write([]byte("SERVER_ERROR " + reason + "\r\n"))
			_ = conn.Close()
			s.logSys("REJECT", reason, peer, true)
			continue
		}

		seq := s.nextConnID.Add(1)
		id := fmt.Sprintf("mc-%d", seq)
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.rawConns[id] = conn
		s.mu.Unlock()

		s.totalConns.Add(1)
		s.gov.RegisterConn(id, peer, core.Tr("TCP 自动检测", "TCP auto-detect"), func() { _ = conn.Close() })
		s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), peer, id), peer, false)

		s.wg.Add(1)
		go s.handleTCPConn(id, conn, peer)
	}
}

type respSink struct {
	writeRaw func(data []byte) error
	connID   string
	peer     string
	udpHdr   *UDPHeader // non-nil for UDP
}

func (s *Server) handleTCPConn(id string, conn net.Conn, peer string) {
	defer s.wg.Done()
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.rawConns, id)
		s.mu.Unlock()
		s.gov.UnregisterConn(id)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), peer, id), peer, false)
		s.emitSnapshot()
	}()

	br := bufio.NewReaderSize(conn, 16384)
	sink := &respSink{
		connID: id,
		peer:   peer,
		writeRaw: func(data []byte) error {
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			_, err := conn.Write(data)
			return err
		},
	}

	for {
		cfg := s.GetConfig()
		_ = conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		first, err := br.Peek(1)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}

		if first[0] == MagicReq {
			s.gov.SetConnIdentity(id, "TCP / Binary")
			closeConn, perr := s.handleTCPBinary(br, sink, cfg)
			if perr != nil || closeConn {
				return
			}
		} else {
			s.gov.SetConnIdentity(id, "TCP / ASCII")
			closeConn, perr := s.handleTCPASCII(br, sink, cfg)
			if perr != nil || closeConn {
				return
			}
		}
	}
}

func (s *Server) handleTCPBinary(br *bufio.Reader, sink *respSink, cfg ServerConfig) (closeConn bool, err error) {
	maxBody := cfg.MaxValueBytes + MaxKeyLen + 256
	pkt, raw, rerr := ReadBinPacket(br, maxBody)
	if rerr != nil {
		if errors.Is(rerr, io.EOF) || errors.Is(rerr, net.ErrClosed) {
			return true, rerr
		}
		s.gov.IncRx(len(raw))
		s.gov.IncError()
		s.gov.TouchConn(sink.connID, len(raw), 0, true)
		sum, fc, rhex, fields, _ := DescribeBinPacket(nil, raw, nil, rerr.Error())
		s.logFrame(core.DirRX, sink.peer, fc, sum, rhex, fields, true)
		resp := BinPacket{Magic: MagicRes, Opcode: 0, Status: StatusEinval, Value: []byte(rerr.Error())}
		if len(raw) >= 2 {
			resp.Opcode = raw[1]
		}
		if len(raw) >= 16 {
			resp.Opaque = binary.BigEndian.Uint32(raw[12:16])
		}
		_ = s.sendBinPacket(sink, resp, cfg, false)
		return true, rerr
	}
	return s.processBinPacket(pkt, raw, sink, cfg)
}

func (s *Server) handleTCPASCII(br *bufio.Reader, sink *respSink, cfg ServerConfig) (closeConn bool, err error) {
	line, lineRaw, rerr := ReadBoundedLine(br, MaxCmdLineLen)
	if rerr != nil {
		if errors.Is(rerr, io.EOF) || errors.Is(rerr, net.ErrClosed) {
			return true, rerr
		}
		s.gov.IncRx(len(lineRaw))
		s.gov.IncError()
		s.gov.TouchConn(sink.connID, len(lineRaw), 0, true)
		sum, fc, rhex, fields, _ := DescribeASCIIRequest(string(lineRaw), nil, nil, lineRaw)
		s.logFrame(core.DirRX, sink.peer, fc, sum, rhex, fields, true)
		_ = s.sendASCII(sink, []byte("CLIENT_ERROR "+rerr.Error()+"\r\n"), "CLIENT_ERROR", cfg, true)
		return false, nil
	}

	parts := strings.Fields(line)
	var payload []byte
	wire := append([]byte(nil), lineRaw...)
	var badChunk bool

	if len(parts) > 0 && IsASCIIStorageCmd(parts[0]) && len(parts) >= 5 {
		if n, perr := strconv.Atoi(parts[4]); perr == nil && n >= 0 {
			if n > cfg.MaxValueBytes+1024*1024 {
				// Guard against absurd length allocations; return server error and drop conn.
				s.gov.IncRx(len(wire))
				s.gov.IncError()
				sum, fc, rhex, fields, _ := DescribeASCIIRequest(line, nil, nil, wire)
				s.logFrame(core.DirRX, sink.peer, fc, sum, rhex, fields, true)
				_ = s.sendASCII(sink, []byte("SERVER_ERROR object too large for cache\r\n"), "SERVER_ERROR", cfg, true)
				return true, errors.New("oversized payload")
			}
			buf := make([]byte, n+2)
			if _, derr := io.ReadFull(br, buf); derr != nil {
				s.gov.IncRx(len(wire))
				s.gov.IncError()
				sum, fc, rhex, fields, _ := DescribeASCIIRequest(line, nil, nil, wire)
				s.logFrame(core.DirRX, sink.peer, fc, sum, rhex, fields, true)
				return true, derr
			}
			wire = append(wire, buf...)
			payload = buf[:n]
			if buf[n] != '\r' || buf[n+1] != '\n' {
				badChunk = true
			}
		}
	}
	return s.processASCIICommand(line, payload, wire, badChunk, sink, cfg)
}

func (s *Server) udpLoop(pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			s.mu.Lock()
			if !s.running {
				s.mu.Unlock()
				return
			}
			s.mu.Unlock()
			continue
		}
		peer := addr.String()
		dgram := append([]byte(nil), buf[:n]...)
		cfg := s.GetConfig()
		s.udpReqs.Add(1)

		hdr, body, derr := DecodeUDPHeader(dgram)
		if derr != nil {
			s.gov.IncRx(len(dgram))
			s.gov.IncError()
			s.gov.TouchPeer(peer, len(dgram), 0, true)
			sum, fc, rhex, fields := DescribeMalformedUDP(dgram, derr.Error())
			s.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
			continue
		}
		if hdr.Total == 0 || hdr.Seq >= hdr.Total {
			reason := fmt.Sprintf(core.Tr("非法分片序号 seq=%d total=%d", "Invalid fragment seq=%d total=%d"), hdr.Seq, hdr.Total)
			s.gov.IncRx(len(dgram))
			s.gov.IncError()
			s.gov.TouchPeer(peer, len(dgram), 0, true)
			sum, fc, rhex, fields := DescribeMalformedUDP(dgram, reason)
			s.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
			continue
		}

		hdrCopy := hdr
		sink := &respSink{
			peer:   peer,
			udpHdr: &hdrCopy,
			writeRaw: func(respPayload []byte) error {
				pkts := SplitUDPDatagrams(hdrCopy.ReqID, respPayload, cfg.UDPMaxDatagramBytes)
				for _, p := range pkts {
					_ = pc.SetWriteDeadline(time.Now().Add(5 * time.Second))
					if _, werr := pc.WriteTo(p, addr); werr != nil {
						return werr
					}
				}
				return nil
			},
		}

		if len(body) == 0 {
			s.gov.IncRx(len(dgram))
			s.gov.IncError()
			s.gov.TouchPeer(peer, len(dgram), 0, true)
			sum, fc, rhex, fields := DescribeMalformedUDP(dgram, core.Tr("UDP 载荷为空", "Empty UDP payload"))
			s.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
			continue
		}

		if body[0] == MagicReq {
			s.gov.SetPeerIdentity(peer, "UDP / Binary")
			br := bufio.NewReader(bytes.NewReader(body))
			pkt, praw, perr := ReadBinPacket(br, cfg.MaxValueBytes+MaxKeyLen+256)
			if perr != nil {
				s.gov.IncRx(len(dgram))
				s.gov.IncError()
				s.gov.TouchPeer(peer, len(dgram), 0, true)
				sum, fc, rhex, fields, _ := DescribeBinPacket(nil, praw, &hdrCopy, perr.Error())
				s.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
				resp := BinPacket{Magic: MagicRes, Status: StatusEinval, Value: []byte(perr.Error())}
				if len(praw) >= 2 {
					resp.Opcode = praw[1]
				}
				if len(praw) >= 16 {
					resp.Opaque = binary.BigEndian.Uint32(praw[12:16])
				}
				_ = s.sendBinPacket(sink, resp, cfg, false)
				continue
			}
			_, _ = s.processBinPacket(pkt, praw, sink, cfg)
		} else {
			s.gov.SetPeerIdentity(peer, "UDP / ASCII")
			br := bufio.NewReader(bytes.NewReader(body))
			// Handle one or more commands packed inside the single UDP datagram.
			for {
				if _, perr := br.Peek(1); perr != nil {
					break
				}
				line, lraw, lerr := ReadBoundedLine(br, MaxCmdLineLen)
				if lerr != nil {
					if len(lraw) > 0 {
						s.gov.IncRx(len(lraw))
						s.gov.IncError()
						s.gov.TouchPeer(peer, len(lraw), 0, true)
						sum, fc, rhex, fields, _ := DescribeASCIIRequest(string(lraw), nil, &hdrCopy, lraw)
						s.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
						_ = s.sendASCII(sink, []byte("CLIENT_ERROR "+lerr.Error()+"\r\n"), "CLIENT_ERROR", cfg, true)
					}
					break
				}
				parts := strings.Fields(line)
				var payload []byte
				wire := append([]byte(nil), lraw...)
				var badChunk bool
				if len(parts) > 0 && IsASCIIStorageCmd(parts[0]) && len(parts) >= 5 {
					if sz, perr := strconv.Atoi(parts[4]); perr == nil && sz >= 0 {
						chunk := make([]byte, sz+2)
						if _, derr := io.ReadFull(br, chunk); derr != nil {
							s.gov.IncRx(len(wire))
							s.gov.IncError()
							sum, fc, rhex, fields, _ := DescribeASCIIRequest(line, nil, &hdrCopy, wire)
							s.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
							_ = s.sendASCII(sink, []byte("CLIENT_ERROR bad data chunk\r\n"), "CLIENT_ERROR", cfg, true)
							break
						}
						wire = append(wire, chunk...)
						payload = chunk[:sz]
						if chunk[sz] != '\r' || chunk[sz+1] != '\n' {
							badChunk = true
						}
					}
				}
				_, _ = s.processASCIICommand(line, payload, wire, badChunk, sink, cfg)
			}
		}
	}
}

func (s *Server) processASCIICommand(line string, payload []byte, wire []byte, badChunk bool, sink *respSink, cfg ServerConfig) (closeConn bool, err error) {
	s.asciiReqs.Add(1)
	s.gov.IncRx(len(wire))
	if sink.udpHdr != nil {
		s.gov.TouchPeer(sink.peer, len(wire), 0, false)
	} else {
		s.gov.TouchConn(sink.connID, len(wire), 0, false)
	}

	sum, fc, rhex, fields, reqErr := DescribeASCIIRequest(line, payload, sink.udpHdr, wire)
	s.logFrame(core.DirRX, sink.peer, fc, sum, rhex, fields, reqErr)
	s.gov.SetLastSummary(sum)

	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}

	parts := strings.Fields(line)
	if len(parts) == 0 {
		return false, s.sendASCII(sink, []byte("ERROR\r\n"), "ERROR", cfg, true)
	}
	cmd := parts[0]
	target := sink.peer
	if len(parts) >= 2 {
		target = parts[1]
	}

	if s.gov.IsOpDisabled(cmd) {
		return false, s.sendASCII(sink, []byte("SERVER_ERROR command disabled by policy\r\n"), "SERVER_ERROR", cfg, true)
	}
	if outcome, hit := s.gov.MatchFault(cmd, target); hit {
		if outcome.Delay > 0 {
			time.Sleep(outcome.Delay)
		}
		switch outcome.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入：静默丢弃 %s (%s)", "Fault injection: dropped %s (%s)"), cmd, target), sink.peer, true)
			return false, nil
		case core.FaultDisconnect:
			if sink.udpHdr == nil {
				s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入：断开连接 %s", "Fault injection: disconnect %s"), sink.peer), sink.peer, true)
				return true, errors.New("fault disconnect")
			}
		case core.FaultErrorCode:
			msg := strings.TrimSpace(outcome.ErrorCode)
			if msg == "" {
				msg = "SERVER_ERROR fault injected"
			} else if !strings.HasPrefix(msg, "ERROR") && !strings.HasPrefix(msg, "CLIENT_ERROR") && !strings.HasPrefix(msg, "SERVER_ERROR") && msg != "NOT_STORED" && msg != "EXISTS" && msg != "NOT_FOUND" {
				msg = "SERVER_ERROR " + msg
			}
			return false, s.sendASCII(sink, []byte(msg+"\r\n"), "FAULT", cfg, true)
		case core.FaultTruncate, core.FaultCorruptChecksum:
			raw := []byte("STORED\r\n")
			if cmd == "get" || cmd == "gets" {
				raw = []byte("VALUE fault 0 5\r\nhello\r\nEND\r\n")
			} else if cmd == "version" {
				raw = []byte("VERSION " + cfg.VersionString + "\r\n")
			}
			mut := core.ApplyFrameFault(outcome.Action, raw)
			return false, s.sendASCII(sink, mut, "FAULT", cfg, true)
		}
	}

	if badChunk {
		s.gov.IncError()
		return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad data chunk\r\n"), "CLIENT_ERROR", cfg, true)
	}

	switch cmd {
	case "set", "add", "replace", "append", "prepend":
		if len(parts) < 5 || len(parts) > 6 {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		key := parts[1]
		if kerr := ValidateASCIIKey(key); kerr != nil {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR "+kerr.Error()+"\r\n"), "CLIENT_ERROR", cfg, true)
		}
		flags64, ferr := strconv.ParseUint(parts[2], 10, 32)
		exptime, eerr := strconv.ParseInt(parts[3], 10, 64)
		byteLen, berr := strconv.Atoi(parts[4])
		if ferr != nil || eerr != nil || berr != nil || byteLen < 0 {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		noreply := len(parts) == 6 && parts[5] == "noreply"
		if len(parts) == 6 && !noreply {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		var st uint16
		switch cmd {
		case "set":
			_, st = s.store.Set(key, payload, uint32(flags64), exptime, 0)
		case "add":
			_, st = s.store.Add(key, payload, uint32(flags64), exptime)
		case "replace":
			_, st = s.store.Replace(key, payload, uint32(flags64), exptime, 0)
		case "append":
			_, st = s.store.Append(key, payload, 0)
		case "prepend":
			_, st = s.store.Prepend(key, payload, 0)
		}
		if noreply {
			return false, nil
		}
		if st == StatusE2Big {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("SERVER_ERROR object too large for cache\r\n"), cmd, cfg, true)
		}
		if st == StatusSuccess {
			return false, s.sendASCII(sink, []byte("STORED\r\n"), cmd, cfg, false)
		}
		return false, s.sendASCII(sink, []byte("NOT_STORED\r\n"), cmd, cfg, false)

	case "cas":
		if len(parts) < 6 || len(parts) > 7 {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		key := parts[1]
		if kerr := ValidateASCIIKey(key); kerr != nil {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR "+kerr.Error()+"\r\n"), "CLIENT_ERROR", cfg, true)
		}
		flags64, ferr := strconv.ParseUint(parts[2], 10, 32)
		exptime, eerr := strconv.ParseInt(parts[3], 10, 64)
		byteLen, berr := strconv.Atoi(parts[4])
		casTok, cerr := strconv.ParseUint(parts[5], 10, 64)
		if ferr != nil || eerr != nil || berr != nil || cerr != nil || byteLen < 0 {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		noreply := len(parts) == 7 && parts[6] == "noreply"
		if len(parts) == 7 && !noreply {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		_, st := s.store.CAS(key, payload, uint32(flags64), exptime, casTok)
		if noreply {
			return false, nil
		}
		switch st {
		case StatusSuccess:
			return false, s.sendASCII(sink, []byte("STORED\r\n"), cmd, cfg, false)
		case StatusKeyEexists:
			return false, s.sendASCII(sink, []byte("EXISTS\r\n"), cmd, cfg, false)
		case StatusE2Big:
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("SERVER_ERROR object too large for cache\r\n"), cmd, cfg, true)
		default:
			return false, s.sendASCII(sink, []byte("NOT_FOUND\r\n"), cmd, cfg, false)
		}

	case "get", "gets":
		if len(parts) < 2 {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("ERROR\r\n"), "ERROR", cfg, true)
		}
		withCAS := cmd == "gets"
		var sb bytes.Buffer
		for _, key := range parts[1:] {
			if res, ok := s.store.Get(key); ok {
				if withCAS {
					fmt.Fprintf(&sb, "VALUE %s %d %d %d\r\n", res.Key, res.Flags, len(res.Value), res.CAS)
				} else {
					fmt.Fprintf(&sb, "VALUE %s %d %d\r\n", res.Key, res.Flags, len(res.Value))
				}
				sb.Write(res.Value)
				sb.WriteString("\r\n")
			}
		}
		sb.WriteString("END\r\n")
		return false, s.sendASCII(sink, sb.Bytes(), cmd, cfg, false)

	case "gat", "gats":
		if len(parts) < 3 {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		exptime, eerr := strconv.ParseInt(parts[1], 10, 64)
		if eerr != nil {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR invalid exptime argument\r\n"), "CLIENT_ERROR", cfg, true)
		}
		withCAS := cmd == "gats"
		var sb bytes.Buffer
		for _, key := range parts[2:] {
			if res, ok := s.store.GetAndTouch(key, exptime); ok {
				if withCAS {
					fmt.Fprintf(&sb, "VALUE %s %d %d %d\r\n", res.Key, res.Flags, len(res.Value), res.CAS)
				} else {
					fmt.Fprintf(&sb, "VALUE %s %d %d\r\n", res.Key, res.Flags, len(res.Value))
				}
				sb.Write(res.Value)
				sb.WriteString("\r\n")
			}
		}
		sb.WriteString("END\r\n")
		return false, s.sendASCII(sink, sb.Bytes(), cmd, cfg, false)

	case "delete":
		if len(parts) < 2 || len(parts) > 3 {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		noreply := len(parts) == 3 && parts[2] == "noreply"
		if len(parts) == 3 && !noreply {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		st := s.store.Delete(parts[1], 0)
		if noreply {
			return false, nil
		}
		if st == StatusSuccess {
			return false, s.sendASCII(sink, []byte("DELETED\r\n"), cmd, cfg, false)
		}
		return false, s.sendASCII(sink, []byte("NOT_FOUND\r\n"), cmd, cfg, false)

	case "incr", "decr":
		if len(parts) < 3 || len(parts) > 4 {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		delta, derr := ParseUint64Strict(parts[2])
		if derr != nil {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR invalid numeric delta argument\r\n"), "CLIENT_ERROR", cfg, true)
		}
		noreply := len(parts) == 4 && parts[3] == "noreply"
		if len(parts) == 4 && !noreply {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		nv, _, st := s.store.IncrDecr(parts[1], delta, cmd == "incr", false, 0, BinIncrNoCreateExp, 0)
		if noreply {
			return false, nil
		}
		switch st {
		case StatusSuccess:
			return false, s.sendASCII(sink, []byte(strconv.FormatUint(nv, 10)+"\r\n"), cmd, cfg, false)
		case StatusDeltaBadVal:
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR cannot increment or decrement non-numeric value\r\n"), cmd, cfg, true)
		default:
			return false, s.sendASCII(sink, []byte("NOT_FOUND\r\n"), cmd, cfg, false)
		}

	case "touch":
		if len(parts) < 3 || len(parts) > 4 {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		exptime, eerr := strconv.ParseInt(parts[2], 10, 64)
		if eerr != nil {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR invalid exptime argument\r\n"), "CLIENT_ERROR", cfg, true)
		}
		noreply := len(parts) == 4 && parts[3] == "noreply"
		if len(parts) == 4 && !noreply {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
		}
		_, st := s.store.Touch(parts[1], exptime)
		if noreply {
			return false, nil
		}
		if st == StatusSuccess {
			return false, s.sendASCII(sink, []byte("TOUCHED\r\n"), cmd, cfg, false)
		}
		return false, s.sendASCII(sink, []byte("NOT_FOUND\r\n"), cmd, cfg, false)

	case "stats":
		section := ""
		if len(parts) >= 2 {
			section = parts[1]
		}
		gst, _ := s.gov.Snapshot(false)
		pairs := s.store.StatPairs(section, cfg, gst.ActiveConns, s.totalConns.Load(), gst.RejectedConns, gst.RxBytes, gst.TxBytes)
		var sb bytes.Buffer
		for _, p := range pairs {
			fmt.Fprintf(&sb, "STAT %s %s\r\n", p.Name, p.Value)
		}
		sb.WriteString("END\r\n")
		return false, s.sendASCII(sink, sb.Bytes(), cmd, cfg, false)

	case "flush_all":
		if !cfg.AllowFlush {
			s.gov.IncError()
			return false, s.sendASCII(sink, []byte("SERVER_ERROR flush_all disabled\r\n"), cmd, cfg, true)
		}
		var delay int64
		noreply := false
		for i := 1; i < len(parts); i++ {
			if parts[i] == "noreply" {
				noreply = true
				continue
			}
			v, perr := strconv.ParseInt(parts[i], 10, 64)
			if perr != nil {
				s.gov.IncError()
				return false, s.sendASCII(sink, []byte("CLIENT_ERROR bad command line format\r\n"), "CLIENT_ERROR", cfg, true)
			}
			delay = v
		}
		s.store.FlushAll(delay)
		if noreply {
			return false, nil
		}
		return false, s.sendASCII(sink, []byte("OK\r\n"), cmd, cfg, false)

	case "version":
		return false, s.sendASCII(sink, []byte("VERSION "+cfg.VersionString+"\r\n"), cmd, cfg, false)

	case "quit":
		return true, nil

	default:
		s.gov.IncError()
		return false, s.sendASCII(sink, []byte("ERROR\r\n"), "ERROR", cfg, true)
	}
}

func (s *Server) processBinPacket(pkt BinPacket, raw []byte, sink *respSink, cfg ServerConfig) (closeConn bool, err error) {
	s.binaryReqs.Add(1)
	s.gov.IncRx(len(raw))
	if sink.udpHdr != nil {
		s.gov.TouchPeer(sink.peer, len(raw), 0, false)
	} else {
		s.gov.TouchConn(sink.connID, len(raw), 0, false)
	}

	sum, fc, rhex, fields, reqErr := DescribeBinPacket(&pkt, raw, sink.udpHdr, "")
	s.logFrame(core.DirRX, sink.peer, fc, sum, rhex, fields, reqErr)
	s.gov.SetLastSummary(sum)

	if d := s.gov.ResponseDelay(); d > 0 {
		time.Sleep(d)
	}

	govOp := OpcodeToGovOp(pkt.Opcode)
	target := sink.peer
	if len(pkt.Key) > 0 {
		target = string(pkt.Key)
	}
	resHdr := func(status uint16) BinPacket {
		return BinPacket{
			Magic:    MagicRes,
			Opcode:   pkt.Opcode,
			DataType: DataTypeRawBytes,
			Status:   status,
			Opaque:   pkt.Opaque,
		}
	}

	if s.gov.IsOpDisabled(govOp) {
		r := resHdr(StatusNotSupported)
		r.Value = []byte("command disabled by policy")
		return false, s.sendBinPacket(sink, r, cfg, true)
	}
	if outcome, hit := s.gov.MatchFault(govOp, target); hit {
		if outcome.Delay > 0 {
			time.Sleep(outcome.Delay)
		}
		switch outcome.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入：静默丢弃 Binary %s (%s)", "Fault injection: dropped Binary %s (%s)"), OpcodeName(pkt.Opcode), target), sink.peer, true)
			return false, nil
		case core.FaultDisconnect:
			if sink.udpHdr == nil {
				s.logSys("FAULT", fmt.Sprintf(core.Tr("异常注入：断开连接 %s", "Fault injection: disconnect %s"), sink.peer), sink.peer, true)
				return true, errors.New("fault disconnect")
			}
		case core.FaultErrorCode:
			code, ok := ParseStatusCode(outcome.ErrorCode)
			if !ok {
				code = StatusTemporaryFailure
			}
			r := resHdr(code)
			r.Value = []byte(StatusName(code))
			return false, s.sendBinPacket(sink, r, cfg, true)
		case core.FaultTruncate, core.FaultCorruptChecksum:
			sample := resHdr(StatusSuccess)
			sample.Value = []byte("fault")
			mut := core.ApplyFrameFault(outcome.Action, sample.Encode(), 0, 6, 7)
			if err := sink.writeRaw(mut); err != nil {
				return true, err
			}
			s.gov.IncTx(len(mut))
			s.gov.IncError()
			fsum, ffc, frhex, ffields, _ := DescribeBinPacket(nil, mut, sink.udpHdr, core.Tr("异常注入：损坏/截断 Binary 应答", "Fault injection: corrupted/truncated Binary response"))
			s.logFrame(core.DirTX, sink.peer, ffc, fsum, frhex, ffields, true)
			return false, nil
		}
	}

	quiet := IsQuietOpcode(pkt.Opcode)

	switch pkt.Opcode {
	case OpGet, OpGetQ, OpGetK, OpGetKQ:
		if len(pkt.Extras) != 0 || len(pkt.Value) != 0 {
			r := resHdr(StatusEinval)
			r.Value = []byte("Invalid arguments")
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		if kerr := ValidateBinKey(pkt.Key); kerr != nil {
			r := resHdr(StatusEinval)
			r.Value = []byte(kerr.Error())
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		res, ok := s.store.Get(string(pkt.Key))
		if !ok {
			if quiet {
				return false, nil
			}
			r := resHdr(StatusKeyEnoent)
			r.Value = []byte("Not found")
			return false, s.sendBinPacket(sink, r, cfg, false)
		}
		r := resHdr(StatusSuccess)
		r.CAS = res.CAS
		r.Extras = make([]byte, 4)
		binary.BigEndian.PutUint32(r.Extras, res.Flags)
		if pkt.Opcode == OpGetK || pkt.Opcode == OpGetKQ {
			r.Key = []byte(res.Key)
		}
		r.Value = res.Value
		return false, s.sendBinPacket(sink, r, cfg, false)

	case OpSet, OpSetQ, OpAdd, OpAddQ, OpReplace, OpReplaceQ:
		if len(pkt.Extras) != 8 {
			r := resHdr(StatusEinval)
			r.Value = []byte("Expected 8-byte extras")
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		if kerr := ValidateBinKey(pkt.Key); kerr != nil {
			r := resHdr(StatusEinval)
			r.Value = []byte(kerr.Error())
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		flags := binary.BigEndian.Uint32(pkt.Extras[0:4])
		exp := int64(binary.BigEndian.Uint32(pkt.Extras[4:8]))
		var cas uint64
		var st uint16
		switch pkt.Opcode {
		case OpSet, OpSetQ:
			cas, st = s.store.Set(string(pkt.Key), pkt.Value, flags, exp, pkt.CAS)
		case OpAdd, OpAddQ:
			cas, st = s.store.Add(string(pkt.Key), pkt.Value, flags, exp)
		case OpReplace, OpReplaceQ:
			cas, st = s.store.Replace(string(pkt.Key), pkt.Value, flags, exp, pkt.CAS)
		}
		if st == StatusSuccess {
			if quiet {
				return false, nil
			}
			r := resHdr(StatusSuccess)
			r.CAS = cas
			return false, s.sendBinPacket(sink, r, cfg, false)
		}
		r := resHdr(st)
		r.Value = []byte(StatusName(st))
		return false, s.sendBinPacket(sink, r, cfg, st == StatusE2Big)

	case OpAppend, OpAppendQ, OpPrepend, OpPrependQ:
		if len(pkt.Extras) != 0 {
			r := resHdr(StatusEinval)
			r.Value = []byte("Expected no extras")
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		if kerr := ValidateBinKey(pkt.Key); kerr != nil {
			r := resHdr(StatusEinval)
			r.Value = []byte(kerr.Error())
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		var cas uint64
		var st uint16
		if pkt.Opcode == OpAppend || pkt.Opcode == OpAppendQ {
			cas, st = s.store.Append(string(pkt.Key), pkt.Value, pkt.CAS)
		} else {
			cas, st = s.store.Prepend(string(pkt.Key), pkt.Value, pkt.CAS)
		}
		if st == StatusSuccess {
			if quiet {
				return false, nil
			}
			r := resHdr(StatusSuccess)
			r.CAS = cas
			return false, s.sendBinPacket(sink, r, cfg, false)
		}
		r := resHdr(st)
		r.Value = []byte(StatusName(st))
		return false, s.sendBinPacket(sink, r, cfg, st == StatusE2Big)

	case OpDelete, OpDeleteQ:
		if len(pkt.Extras) != 0 || len(pkt.Value) != 0 {
			r := resHdr(StatusEinval)
			r.Value = []byte("Invalid arguments")
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		if kerr := ValidateBinKey(pkt.Key); kerr != nil {
			r := resHdr(StatusEinval)
			r.Value = []byte(kerr.Error())
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		st := s.store.Delete(string(pkt.Key), pkt.CAS)
		if st == StatusSuccess {
			if quiet {
				return false, nil
			}
			return false, s.sendBinPacket(sink, resHdr(StatusSuccess), cfg, false)
		}
		r := resHdr(st)
		r.Value = []byte(StatusName(st))
		return false, s.sendBinPacket(sink, r, cfg, false)

	case OpIncrement, OpIncrementQ, OpDecrement, OpDecrementQ:
		if len(pkt.Extras) != 20 || len(pkt.Value) != 0 {
			r := resHdr(StatusEinval)
			r.Value = []byte("Expected 20-byte extras")
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		if kerr := ValidateBinKey(pkt.Key); kerr != nil {
			r := resHdr(StatusEinval)
			r.Value = []byte(kerr.Error())
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		delta := binary.BigEndian.Uint64(pkt.Extras[0:8])
		initial := binary.BigEndian.Uint64(pkt.Extras[8:16])
		exp := binary.BigEndian.Uint32(pkt.Extras[16:20])
		isIncr := pkt.Opcode == OpIncrement || pkt.Opcode == OpIncrementQ
		nv, cas, st := s.store.IncrDecr(string(pkt.Key), delta, isIncr, exp != BinIncrNoCreateExp, initial, exp, pkt.CAS)
		if st == StatusSuccess {
			if quiet {
				return false, nil
			}
			r := resHdr(StatusSuccess)
			r.CAS = cas
			r.Value = make([]byte, 8)
			binary.BigEndian.PutUint64(r.Value, nv)
			return false, s.sendBinPacket(sink, r, cfg, false)
		}
		r := resHdr(st)
		r.Value = []byte(StatusName(st))
		return false, s.sendBinPacket(sink, r, cfg, st == StatusDeltaBadVal)

	case OpTouch:
		if len(pkt.Extras) != 4 || len(pkt.Value) != 0 {
			r := resHdr(StatusEinval)
			r.Value = []byte("Expected 4-byte extras")
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		if kerr := ValidateBinKey(pkt.Key); kerr != nil {
			r := resHdr(StatusEinval)
			r.Value = []byte(kerr.Error())
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		exp := int64(binary.BigEndian.Uint32(pkt.Extras[0:4]))
		cas, st := s.store.Touch(string(pkt.Key), exp)
		r := resHdr(st)
		if st == StatusSuccess {
			r.CAS = cas
		} else {
			r.Value = []byte(StatusName(st))
		}
		return false, s.sendBinPacket(sink, r, cfg, false)

	case OpGAT, OpGATQ, OpGATK, OpGATKQ:
		if len(pkt.Extras) != 4 || len(pkt.Value) != 0 {
			r := resHdr(StatusEinval)
			r.Value = []byte("Expected 4-byte extras")
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		if kerr := ValidateBinKey(pkt.Key); kerr != nil {
			r := resHdr(StatusEinval)
			r.Value = []byte(kerr.Error())
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		exp := int64(binary.BigEndian.Uint32(pkt.Extras[0:4]))
		res, ok := s.store.GetAndTouch(string(pkt.Key), exp)
		if !ok {
			if quiet {
				return false, nil
			}
			r := resHdr(StatusKeyEnoent)
			r.Value = []byte("Not found")
			return false, s.sendBinPacket(sink, r, cfg, false)
		}
		r := resHdr(StatusSuccess)
		r.CAS = res.CAS
		r.Extras = make([]byte, 4)
		binary.BigEndian.PutUint32(r.Extras, res.Flags)
		if pkt.Opcode == OpGATK || pkt.Opcode == OpGATKQ {
			r.Key = []byte(res.Key)
		}
		r.Value = res.Value
		return false, s.sendBinPacket(sink, r, cfg, false)

	case OpFlush, OpFlushQ:
		if !cfg.AllowFlush {
			r := resHdr(StatusNotSupported)
			r.Value = []byte("flush disabled")
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		if len(pkt.Extras) != 0 && len(pkt.Extras) != 4 {
			r := resHdr(StatusEinval)
			r.Value = []byte("Expected 0 or 4-byte extras")
			return false, s.sendBinPacket(sink, r, cfg, true)
		}
		var delay int64
		if len(pkt.Extras) == 4 {
			delay = int64(binary.BigEndian.Uint32(pkt.Extras[0:4]))
		}
		s.store.FlushAll(delay)
		if quiet {
			return false, nil
		}
		return false, s.sendBinPacket(sink, resHdr(StatusSuccess), cfg, false)

	case OpNoop:
		return false, s.sendBinPacket(sink, resHdr(StatusSuccess), cfg, false)

	case OpVersion:
		r := resHdr(StatusSuccess)
		r.Value = []byte(cfg.VersionString)
		return false, s.sendBinPacket(sink, r, cfg, false)

	case OpStat:
		gst, _ := s.gov.Snapshot(false)
		pairs := s.store.StatPairs(string(pkt.Key), cfg, gst.ActiveConns, s.totalConns.Load(), gst.RejectedConns, gst.RxBytes, gst.TxBytes)
		var buf bytes.Buffer
		pkts := make([]BinPacket, 0, len(pairs)+1)
		for _, p := range pairs {
			sp := resHdr(StatusSuccess)
			sp.Key = []byte(p.Name)
			sp.Value = []byte(p.Value)
			pkts = append(pkts, sp)
			buf.Write(sp.Encode())
		}
		end := resHdr(StatusSuccess)
		pkts = append(pkts, end)
		buf.Write(end.Encode())
		rawAll := buf.Bytes()
		if err := sink.writeRaw(rawAll); err != nil {
			return true, err
		}
		s.gov.IncTx(len(rawAll))
		if sink.udpHdr != nil {
			s.gov.TouchPeer(sink.peer, 0, len(rawAll), false)
		} else {
			s.gov.TouchConn(sink.connID, 0, len(rawAll), false)
		}
		ssum, sfc, srhex, sfields, _ := DescribeBinStatMulti(pkts, rawAll, sink.txUDPHdr(len(rawAll), cfg))
		s.logFrame(core.DirTX, sink.peer, sfc, ssum, srhex, sfields, false)
		return false, nil

	case OpQuit:
		_ = s.sendBinPacket(sink, resHdr(StatusSuccess), cfg, false)
		return true, nil

	case OpQuitQ:
		return true, nil

	default:
		r := resHdr(StatusUnknownCommand)
		r.Value = []byte("Unknown command")
		return false, s.sendBinPacket(sink, r, cfg, true)
	}
}

func (s *Server) sendASCII(sink *respSink, data []byte, cmdHint string, cfg ServerConfig, isErr bool) error {
	if err := sink.writeRaw(data); err != nil {
		return err
	}
	s.gov.IncTx(len(data))
	if sink.udpHdr != nil {
		s.gov.TouchPeer(sink.peer, 0, len(data), isErr)
	} else {
		s.gov.TouchConn(sink.connID, 0, len(data), isErr)
	}
	if isErr {
		s.gov.IncError()
	}
	sum, fc, rhex, fields, ferr := DescribeASCIIResponse(data, cmdHint, sink.txUDPHdr(len(data), cfg))
	s.logFrame(core.DirTX, sink.peer, fc, sum, rhex, fields, isErr || ferr)
	return nil
}

func (s *Server) sendBinPacket(sink *respSink, pkt BinPacket, cfg ServerConfig, isErr bool) error {
	raw := pkt.Encode()
	if err := sink.writeRaw(raw); err != nil {
		return err
	}
	s.gov.IncTx(len(raw))
	if sink.udpHdr != nil {
		s.gov.TouchPeer(sink.peer, 0, len(raw), isErr || pkt.Status != StatusSuccess)
	} else {
		s.gov.TouchConn(sink.connID, 0, len(raw), isErr || pkt.Status != StatusSuccess)
	}
	if isErr {
		s.gov.IncError()
	}
	sum, fc, rhex, fields, ferr := DescribeBinPacket(&pkt, raw, sink.txUDPHdr(len(raw), cfg), "")
	s.logFrame(core.DirTX, sink.peer, fc, sum, rhex, fields, isErr || ferr)
	return nil
}

func (sink *respSink) txUDPHdr(payloadLen int, cfg ServerConfig) *UDPHeader {
	if sink.udpHdr == nil {
		return nil
	}
	maxDgram := cfg.UDPMaxDatagramBytes
	if maxDgram < UDPHeaderSize+64 {
		maxDgram = DefaultUDPDatagramSize
	}
	chunkCap := maxDgram - UDPHeaderSize
	total := 1
	if payloadLen > 0 {
		total = (payloadLen + chunkCap - 1) / chunkCap
	}
	h := UDPHeader{ReqID: sink.udpHdr.ReqID, Seq: 0, Total: uint16(total), Reserved: 0}
	return &h
}
