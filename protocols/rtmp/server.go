package rtmp

import (
	"crypto/tls"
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

type mediaItem struct {
	typeID    uint8
	timestamp uint32
	isKey     bool
	isSeq     bool
	isMeta    bool
	payload   []byte
	csid      uint32
	streamID  uint32
}

type streamEntry struct {
	id         string
	key        string
	app        string
	streamName string
	createdAt  time.Time

	mu          sync.Mutex
	publisher   *serverSession
	subscribers map[string]*serverSession
	metaPayload []byte // stripped of @setDataFrame
	avcSeq      []byte
	aacSeq      []byte
	gop         []mediaItem // starts at latest IDR keyframe
	width       int
	height      int
	fps         float64

	isSynth   bool
	synthStop chan struct{}

	videoPackets atomic.Uint64
	audioPackets atomic.Uint64
	keyframes    atomic.Uint64
	bytesIn      atomic.Uint64
}

type serverSession struct {
	id          string
	govID       string
	conn        net.Conn
	remote      string
	isTLS       bool
	connectedAt time.Time

	cr      *ChunkReader
	cw      *ChunkWriter
	writeMu sync.Mutex

	stateMu        sync.Mutex
	role           string // "handshake" | "idle" | "publisher" | "subscriber"
	app            string
	streamKey      string
	streamName     string
	streamID       uint32
	nextStreamID   uint32
	peerWindowAck  uint32
	peerBandwidth  uint32
	bufferMs       uint32
	wantAudio      bool
	wantVideo      bool
	lastPingTS     uint32
	lastPingSentAt time.Time
	rttMs          int64
	rxFrames       atomic.Uint64
	txFrames       atomic.Uint64
	droppedVid     atomic.Uint64

	subCh      chan mediaItem
	subStarted atomic.Bool
	baseTSInit bool
	baseTS     uint32

	closeCh chan struct{}
	once    sync.Once
}

func (ss *serverSession) close() {
	ss.once.Do(func() {
		close(ss.closeCh)
		_ = ss.conn.Close()
	})
}

func (ss *serverSession) getRole() string {
	ss.stateMu.Lock()
	defer ss.stateMu.Unlock()
	return ss.role
}

func (ss *serverSession) setRole(role string) {
	ss.stateMu.Lock()
	ss.role = role
	ss.stateMu.Unlock()
}

func (ss *serverSession) chunkSizes() (uint32, uint32) {
	in := ss.cr.ChunkSize()
	ss.writeMu.Lock()
	out := ss.cw.ChunkSize()
	ss.writeMu.Unlock()
	return in, out
}

// Server implements an Adobe RTMP 1.0 + RTMPS server with live pub/sub relay,
// OBS/FFmpeg compatibility, pure-Go H.264 synth fallback, governance, and fault injection.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	tlsLn      net.Listener
	tlsCfg     *tls.Config
	certPath   string
	listenAddr string
	rtmpsAddr  string
	rawConns   map[net.Conn]struct{}
	sessions   map[string]*serverSession
	streams    map[string]*streamEntry
	stopCh     chan struct{}
	wg         sync.WaitGroup
	connSeq    atomic.Uint64
	streamSeq  atomic.Uint64
	lastEmit   atomic.Int64

	videoTags   atomic.Uint64
	audioTags   atomic.Uint64
	keyframes   atomic.Uint64
	keyRejects  atomic.Uint64
	hsRejects   atomic.Uint64
}

// NewServer creates a stopped RTMP server instance.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		cfg:      cfg,
		rawConns: make(map[net.Conn]struct{}),
		sessions: make(map[string]*serverSession),
		streams:  make(map[string]*streamEntry),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.Transport = s.cfg.Transport
		cfg.TLSEnabled = s.cfg.TLSEnabled
		cfg.TLSPort = s.cfg.TLSPort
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
	if s.listenAddr != "" {
		if s.rtmpsAddr != "" {
			return s.listenAddr + " | " + s.rtmpsAddr
		}
		return s.listenAddr
	}
	scheme := "rtmp"
	if s.cfg.Transport == "tls" {
		scheme = "rtmps"
	}
	return fmt.Sprintf("%s://%s:%d", scheme, s.cfg.Host, s.cfg.Port)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("RTMP 服务端已在运行", "RTMP server is already running"))
	}
	s.mu.Unlock()

	needTLS := cfg.Transport == "tls" || (cfg.TLSEnabled && cfg.TLSPort > 0)
	var tlsCfg *tls.Config
	var certPath string
	if needTLS {
		certDir := ""
		if s.host != nil && s.host.ConfigDir() != "" {
			certDir = strings.TrimSpace(s.host.ConfigDir()) + "/" + CertsDirName
		}
		tc, cp, err := loadOrCreateServerTLS(certDir, cfg.CertFile, cfg.KeyFile, cfg.Host)
		if err != nil {
			s.logSys("ERROR", "", core.Tr("准备 RTMPS 证书失败: ", "Failed to prepare RTMPS certificate: ")+err.Error(), true)
			return err
		}
		tlsCfg, certPath = tc, cp
	}

	var ln, tlsLn net.Listener
	var listenAddr, rtmpsAddr string
	var err error
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if cfg.Transport == "tls" {
		ln, err = tls.Listen("tcp", addr, tlsCfg)
		if err != nil {
			s.logSys("ERROR", "", fmt.Sprintf(core.Tr("RTMPS 监听 %s 失败: %v", "RTMPS listen on %s failed: %v"), addr, err), true)
			return err
		}
		listenAddr = "rtmps://" + ln.Addr().String()
	} else {
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			s.logSys("ERROR", "", fmt.Sprintf(core.Tr("RTMP TCP 监听 %s 失败: %v", "RTMP TCP listen on %s failed: %v"), addr, err), true)
			return err
		}
		listenAddr = "rtmp://" + ln.Addr().String()
		if cfg.TLSEnabled && cfg.TLSPort > 0 {
			laddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.TLSPort))
			tlsLn, err = tls.Listen("tcp", laddr, tlsCfg)
			if err != nil {
				_ = ln.Close()
				s.logSys("ERROR", "", fmt.Sprintf(core.Tr("RTMPS 辅监听 %s 失败: %v", "RTMPS secondary listen on %s failed: %v"), laddr, err), true)
				return err
			}
			rtmpsAddr = "rtmps://" + tlsLn.Addr().String()
		}
	}

	stopCh := make(chan struct{})
	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.gov.MarkStarted()
	s.ln = ln
	s.tlsLn = tlsLn
	s.tlsCfg = tlsCfg
	s.certPath = certPath
	s.listenAddr = listenAddr
	s.rtmpsAddr = rtmpsAddr
	s.rawConns = make(map[net.Conn]struct{})
	s.sessions = make(map[string]*serverSession)
	s.streams = make(map[string]*streamEntry)
	s.stopCh = stopCh
	s.running = true
	s.wg.Add(1)
	go s.acceptLoop(ln, cfg.Transport == "tls", stopCh)
	if tlsLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(tlsLn, true, stopCh)
	}
	s.mu.Unlock()

	msg := fmt.Sprintf(core.Tr("RTMP 服务启动: %s (Chunk=%dB, 无推流=%s, 重复推流=%s)", "RTMP server started: %s (Chunk=%dB, noStream=%s, dupPub=%s)"),
		s.ListenAddr(), cfg.ChunkSize, cfg.NoStreamPolicy, cfg.DuplicatePublishPolicy)
	if certPath != "" {
		msg += " cert=" + certPath
	}
	s.logSys("START", "", msg, false)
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
	ln := s.ln
	tlsLn := s.tlsLn
	s.ln = nil
	s.tlsLn = nil
	s.listenAddr = ""
	s.rtmpsAddr = ""

	conns := make([]net.Conn, 0, len(s.rawConns))
	for c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[net.Conn]struct{})

	sessList := make([]*serverSession, 0, len(s.sessions))
	for _, ss := range s.sessions {
		sessList = append(sessList, ss)
	}
	s.sessions = make(map[string]*serverSession)

	streamList := make([]*streamEntry, 0, len(s.streams))
	for _, st := range s.streams {
		streamList = append(streamList, st)
	}
	s.streams = make(map[string]*streamEntry)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if tlsLn != nil {
		_ = tlsLn.Close()
	}
	for _, st := range streamList {
		st.mu.Lock()
		if st.synthStop != nil {
			close(st.synthStop)
			st.synthStop = nil
		}
		st.mu.Unlock()
	}
	for _, ss := range sessList {
		ss.close()
	}
	for _, c := range conns {
		_ = c.Close()
	}

	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", "", core.Tr("RTMP 服务已停止", "RTMP server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.videoTags.Store(0)
	s.audioTags.Store(0)
	s.keyframes.Store(0)
	s.keyRejects.Store(0)
	s.hsRejects.Store(0)
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) DisconnectAll() int {
	s.mu.RLock()
	list := make([]*serverSession, 0, len(s.sessions))
	for _, ss := range s.sessions {
		list = append(list, ss)
	}
	s.mu.RUnlock()
	for _, ss := range list {
		ss.close()
	}
	return len(list)
}

func (s *Server) SendPingSession(id string) error {
	s.mu.RLock()
	ss, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf(core.Tr("未找到会话 %s", "Session %s not found"), id)
	}
	ts := localEpochMs()
	ss.stateMu.Lock()
	ss.lastPingTS = ts
	ss.lastPingSentAt = time.Now()
	ss.stateMu.Unlock()
	return s.writeMsg(ss, CSIDControl, 0, MsgUserControl, 0, BuildPingRequest(ts))
}

func (s *Server) SendStreamEOF(idOrKey string) (int, error) {
	s.mu.RLock()
	var st *streamEntry
	if exact, ok := s.streams[idOrKey]; ok {
		st = exact
	} else {
		for _, cand := range s.streams {
			if cand.id == idOrKey || redactAppStream(cand.key, true) == idOrKey {
				st = cand
				break
			}
		}
	}
	s.mu.RUnlock()
	if st == nil {
		return 0, fmt.Errorf(core.Tr("未找到流 %s", "Stream %s not found"), idOrKey)
	}
	st.mu.Lock()
	subs := make([]*serverSession, 0, len(st.subscribers))
	for _, sub := range st.subscribers {
		subs = append(subs, sub)
	}
	st.mu.Unlock()
	for _, sub := range subs {
		sub.stateMu.Lock()
		sid := sub.streamID
		sub.stateMu.Unlock()
		_ = s.writeMsg(sub, CSIDControl, 0, MsgUserControl, 0, BuildStreamEOF(sid))
	}
	return len(subs), nil
}

func (s *Server) acceptLoop(ln net.Listener, isTLS bool, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}

		remote := conn.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
			s.logSys("REJECT", remote, reason, true)
			_ = conn.Close()
			continue
		}

		// Lock and re-check s.running before tracking conn & incrementing wg.
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.rawConns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		connID := fmt.Sprintf("rtmp-%d", s.connSeq.Add(1))
		go s.handleConn(connID, conn, isTLS, stopCh)
	}
}

func (s *Server) handleConn(connID string, conn net.Conn, isTLS bool, stopCh <-chan struct{}) {
	defer s.wg.Done()
	remote := conn.RemoteAddr().String()
	ss := &serverSession{
		id:            connID,
		govID:         connID,
		conn:          conn,
		remote:        remote,
		isTLS:         isTLS,
		connectedAt:   time.Now(),
		cr:            NewChunkReader(conn),
		cw:            NewChunkWriter(conn),
		role:          "handshake",
		nextStreamID:  1,
		peerWindowAck: 2500000,
		wantAudio:     true,
		wantVideo:     true,
		subCh:         make(chan mediaItem, 192),
		closeCh:       make(chan struct{}),
	}

	s.mu.Lock()
	s.sessions[connID] = ss
	s.mu.Unlock()
	s.gov.RegisterConn(connID, remote, core.Tr("握手中", "Handshaking"), func() { ss.close() })

	scheme := "RTMP"
	if isTLS {
		scheme = "RTMPS"
	}
	s.logSys("CONNECT", remote, fmt.Sprintf(core.Tr("%s 客户端已连接: %s (id=%s)", "%s client connected: %s (id=%s)"), scheme, remote, connID), false)
	s.emitData(false)

	defer func() {
		ss.close()
		s.detachSession(ss)
		s.mu.Lock()
		delete(s.sessions, connID)
		delete(s.rawConns, conn)
		s.mu.Unlock()
		s.gov.UnregisterConn(connID)
		s.logSys("DISCONNECT", remote, fmt.Sprintf(core.Tr("%s 客户端已断开: %s (id=%s)", "%s client disconnected: %s (id=%s)"), scheme, remote, connID), false)
		s.emitData(false)
	}()

	cfg := s.GetConfig()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	_, err := ServerHandshake(conn, cfg.VerifyHandshakeEcho, func(dir core.Direction, info HandshakeInfo, rawPreview []byte, isErr bool) {
		sum, fc, fields := DescribeHandshake(info)
		if dir == core.DirRX {
			s.gov.IncRx(len(rawPreview))
			s.gov.TouchConn(ss.govID, len(rawPreview), 0, isErr)
			ss.rxFrames.Add(1)
		} else {
			s.gov.IncTx(len(rawPreview))
			s.gov.TouchConn(ss.govID, 0, len(rawPreview), isErr)
			ss.txFrames.Add(1)
		}
		if isErr {
			s.gov.IncError()
		}
		s.gov.SetLastSummary(sum)
		if s.host != nil {
			s.host.Log(core.FrameLog{
				Direction: dir,
				Peer:      remote,
				FC:        fc,
				Summary:   sum,
				RawHex:    hexPreview(rawPreview, 24),
				Fields:    fields,
				IsError:   isErr,
			})
		}
	})
	if err != nil {
		s.hsRejects.Add(1)
		s.logSys("ERROR", remote, err.Error(), true)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	ss.setRole("idle")
	s.gov.SetConnIdentity(ss.govID, core.Tr("已握手", "Idle"))

	// Optional Ping keepalive loop
	if cfg.PingIntervalSec > 0 {
		s.wg.Add(1)
		go s.pingLoop(ss, time.Duration(cfg.PingIntervalSec)*time.Second, stopCh)
	}

	// Main chunk read loop
	for {
		curCfg := s.GetConfig()
		if curCfg.IdleTimeoutSec > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(time.Duration(curCfg.IdleTimeoutSec) * time.Second))
		}
		msg, err := ss.cr.ReadMessage()
		if err != nil {
			select {
			case <-stopCh:
			case <-ss.closeCh:
			default:
				if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
					s.gov.IncError()
					s.logSys("ERROR", remote, fmt.Sprintf(core.Tr("读取 RTMP 消息失败: %v", "Failed to read RTMP message: %v"), err), true)
				}
			}
			return
		}

		// Apply inbound control state mutations immediately before further reads.
		s.logMsg(core.DirRX, remote, ss, msg, curCfg.MaskStreamKey, false)
		s.handleMessage(ss, msg, curCfg, stopCh)

		// Send Window Ack if threshold crossed.
		ss.stateMu.Lock()
		winAck := ss.peerWindowAck
		ss.stateMu.Unlock()
		if seq, need := ss.cr.ShouldAck(winAck); need {
			_ = s.writeMsg(ss, CSIDControl, 0, MsgAck, 0, BuildAck(seq))
		}
	}
}

func (s *Server) pingLoop(ss *serverSession, interval time.Duration, stopCh <-chan struct{}) {
	defer s.wg.Done()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ss.closeCh:
			return
		case <-t.C:
			ts := localEpochMs()
			ss.stateMu.Lock()
			ss.lastPingTS = ts
			ss.lastPingSentAt = time.Now()
			ss.stateMu.Unlock()
			if err := s.writeMsg(ss, CSIDControl, 0, MsgUserControl, 0, BuildPingRequest(ts)); err != nil {
				return
			}
		}
	}
}

func (s *Server) subWriteLoop(ss *serverSession, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		select {
		case <-stopCh:
			return
		case <-ss.closeCh:
			return
		case item := <-ss.subCh:
			ss.stateMu.Lock()
			sid := ss.streamID
			wantA := ss.wantAudio
			wantV := ss.wantVideo
			ss.stateMu.Unlock()

			if item.typeID == MsgAudio && !wantA {
				continue
			}
			if item.typeID == MsgVideo && !wantV {
				continue
			}
			ts := item.timestamp
			if !item.isSeq && !item.isMeta {
				ss.stateMu.Lock()
				if !ss.baseTSInit {
					ss.baseTS = item.timestamp
					ss.baseTSInit = true
				}
				ts = item.timestamp - ss.baseTS
				ss.stateMu.Unlock()
			} else {
				ts = 0
			}
			csid := item.csid
			if csid == 0 {
				switch item.typeID {
				case MsgVideo:
					csid = CSIDVideo
				case MsgAudio:
					csid = CSIDAudio
				case MsgAMF0Data:
					csid = CSIDData
				default:
					csid = CSIDCommand
				}
			}
			if item.streamID != 0 {
				sid = item.streamID
			}
			if err := s.writeMsg(ss, csid, ts, item.typeID, sid, item.payload); err != nil {
				ss.close()
				return
			}
		}
	}
}

func (s *Server) ensureSubWriter(ss *serverSession, stopCh <-chan struct{}) {
	if ss.subStarted.CompareAndSwap(false, true) {
		s.wg.Add(1)
		go s.subWriteLoop(ss, stopCh)
	}
}

func (s *Server) enqueueSub(ss *serverSession, item mediaItem) {
	select {
	case ss.subCh <- item:
		return
	default:
	}
	// Backpressure: drop non-keyframe video frames so publisher never stalls.
	if item.typeID == MsgVideo && !item.isKey && !item.isSeq {
		ss.droppedVid.Add(1)
		s.gov.IncDropped()
		return
	}
	// For keyframes/audio/metadata, evict one oldest item and retry once.
	select {
	case <-ss.subCh:
		ss.droppedVid.Add(1)
		s.gov.IncDropped()
	default:
	}
	select {
	case ss.subCh <- item:
	default:
		ss.droppedVid.Add(1)
		s.gov.IncDropped()
	}
}

func (s *Server) handleMessage(ss *serverSession, msg *Message, cfg ServerConfig, stopCh <-chan struct{}) {
	switch msg.TypeID {
	case MsgSetChunkSize:
		if len(msg.Payload) >= 4 {
			sz := binary.BigEndian.Uint32(msg.Payload[:4]) & MaxChunkSize
			if err := ss.cr.SetChunkSize(sz); err != nil {
				s.gov.IncError()
				s.logSys("ERROR", ss.remote, err.Error(), true)
			}
		}
	case MsgAbort:
		if len(msg.Payload) >= 4 {
			ss.cr.Abort(binary.BigEndian.Uint32(msg.Payload[:4]))
		}
	case MsgAck:
		// Tracked in logs; no action needed.
	case MsgUserControl:
		if len(msg.Payload) >= 2 {
			ev := binary.BigEndian.Uint16(msg.Payload[:2])
			switch ev {
			case UCMSetBufferLength:
				if len(msg.Payload) >= 10 {
					ms := binary.BigEndian.Uint32(msg.Payload[6:10])
					ss.stateMu.Lock()
					ss.bufferMs = ms
					ss.stateMu.Unlock()
				}
			case UCMPingResponse:
				if len(msg.Payload) >= 6 {
					ts := binary.BigEndian.Uint32(msg.Payload[2:6])
					ss.stateMu.Lock()
					if ts == ss.lastPingTS && !ss.lastPingSentAt.IsZero() {
						ss.rttMs = time.Since(ss.lastPingSentAt).Milliseconds()
					}
					ss.stateMu.Unlock()
				}
			}
		}
	case MsgWindowAckSize:
		if len(msg.Payload) >= 4 {
			sz := binary.BigEndian.Uint32(msg.Payload[:4])
			ss.stateMu.Lock()
			ss.peerWindowAck = sz
			ss.stateMu.Unlock()
		}
	case MsgSetPeerBandwidth:
		if len(msg.Payload) >= 5 {
			sz := binary.BigEndian.Uint32(msg.Payload[:4])
			ss.stateMu.Lock()
			ss.peerBandwidth = sz
			ss.stateMu.Unlock()
		}
	case MsgAMF0Cmd, MsgAMF3Cmd:
		var vals []any
		var err error
		if msg.TypeID == MsgAMF3Cmd {
			vals, _, err = UnwrapAMF3Payload(msg.Payload)
		} else {
			vals, err = DecodeAMF0Values(msg.Payload)
		}
		if err != nil || len(vals) == 0 {
			s.gov.IncError()
			return
		}
		s.handleCommand(ss, msg.StreamID, vals, cfg, stopCh)
	case MsgAMF0Data, MsgAMF3Data:
		s.handleData(ss, msg)
	case MsgVideo:
		s.videoTags.Add(1)
		s.handleMedia(ss, msg)
	case MsgAudio:
		s.audioTags.Add(1)
		s.handleMedia(ss, msg)
	case MsgAggregate:
		subs, err := ParseAggregate(msg.Payload, msg.StreamID)
		if err != nil {
			s.gov.IncError()
			return
		}
		for _, sub := range subs {
			switch sub.TypeID {
			case MsgVideo:
				s.videoTags.Add(1)
				s.handleMedia(ss, sub)
			case MsgAudio:
				s.audioTags.Add(1)
				s.handleMedia(ss, sub)
			case MsgAMF0Data:
				s.handleData(ss, sub)
			}
		}
	}
}

func (s *Server) applyCmdDelayAndFault(ss *serverSession, op, target string, stopCh <-chan struct{}) (fault core.FaultOutcome, hit bool, abort bool) {
	if d := s.gov.ResponseDelay(); d > 0 {
		if !sleepStop2(d, stopCh, ss.closeCh) {
			return core.FaultOutcome{}, false, true
		}
	}
	if s.gov.IsOpDisabled(op) {
		s.gov.IncDropped()
		return core.FaultOutcome{Action: core.FaultDrop}, true, false
	}
	if fo, ok := s.gov.MatchFault(op, target); ok {
		switch fo.Action {
		case core.FaultDelay:
			if fo.Delay > 0 && !sleepStop2(fo.Delay, stopCh, ss.closeCh) {
				return fo, true, true
			}
			return fo, false, false
		case core.FaultDisconnect:
			ss.close()
			return fo, true, true
		default:
			return fo, true, false
		}
	}
	return core.FaultOutcome{}, false, false
}

func (s *Server) handleCommand(ss *serverSession, streamID uint32, vals []any, cfg ServerConfig, stopCh <-chan struct{}) {
	cmdName, _ := vals[0].(string)
	txID := 0.0
	if len(vals) >= 2 {
		if n, ok := vals[1].(float64); ok {
			txID = n
		}
	}

	switch cmdName {
	case "connect":
		app := "live"
		if len(vals) >= 3 {
			if obj, ok := vals[2].(AMFObject); ok {
				if a := strings.Trim(obj.GetString("app"), "/"); a != "" {
					app = a
				}
			}
		}
		ss.stateMu.Lock()
		ss.app = app
		ss.stateMu.Unlock()

		fo, hit, abort := s.applyCmdDelayAndFault(ss, "CONNECT", app, stopCh)
		if abort {
			return
		}
		if hit {
			if fo.Action == core.FaultDrop {
				return
			}
			if fo.Action == core.FaultErrorCode {
				code := fo.ErrorCode
				if code == "" {
					code = "NetConnection.Connect.Rejected"
				}
				s.sendError(ss, txID, 0, code, "Rejected by fault rule")
				ss.close()
				return
			}
			if fo.Action == core.FaultTruncate {
				_ = s.writeRawTruncated(ss, CSIDCommand, 0, MsgAMF0Cmd, 0, []byte{AMF0String, 0x00, 0x07, '_', 'r', 'e', 's'})
				return
			}
		}
		for _, rej := range splitListTokens(cfg.ConnectRejectApps) {
			if strings.EqualFold(rej, app) {
				s.sendError(ss, txID, 0, "NetConnection.Connect.Rejected", fmt.Sprintf("App %q is rejected", app))
				ss.close()
				return
			}
		}

		_ = s.writeMsg(ss, CSIDControl, 0, MsgWindowAckSize, 0, BuildWindowAckSize(cfg.WindowAckSize))
		_ = s.writeMsg(ss, CSIDControl, 0, MsgSetPeerBandwidth, 0, BuildSetPeerBandwidth(cfg.PeerBandwidth, BandwidthDynamic))
		_ = s.writeMsg(ss, CSIDControl, 0, MsgSetChunkSize, 0, BuildSetChunkSize(cfg.ChunkSize))
		ss.writeMu.Lock()
		_ = ss.cw.SetChunkSize(cfg.ChunkSize)
		ss.writeMu.Unlock()
		_ = s.writeMsg(ss, CSIDControl, 0, MsgUserControl, 0, BuildStreamBegin(0))

		props := AMFObject{
			{Key: "fmsVer", Value: "FMS/3,0,1,123"},
			{Key: "capabilities", Value: float64(31)},
			{Key: "mode", Value: float64(1)},
		}
		info := AMFObject{
			{Key: "level", Value: "status"},
			{Key: "code", Value: "NetConnection.Connect.Success"},
			{Key: "description", Value: "Connection succeeded."},
			// Always negotiate AMF0 even if client requested objectEncoding=3.
			{Key: "objectEncoding", Value: float64(0)},
		}
		s.sendAMF0Cmd(ss, CSIDCommand, 0, "_result", txID, props, info)

	case "releaseStream":
		sn := ""
		if len(vals) >= 4 {
			sn, _ = vals[3].(string)
		}
		if sn != "" && cfg.DuplicatePublishPolicy == DupKickOld {
			key := s.makeStreamKey(ss, sn)
			s.kickExistingPublisher(key, ss.id)
		}
		if txID != 0 {
			s.sendAMF0Cmd(ss, CSIDCommand, 0, "_result", txID, nil, nil)
		}

	case "FCPublish":
		sn := ""
		if len(vals) >= 4 {
			sn, _ = vals[3].(string)
		}
		if txID != 0 {
			s.sendAMF0Cmd(ss, CSIDCommand, 0, "_result", txID, nil, nil)
		}
		masked := RedactStreamKey(sn, cfg.MaskStreamKey)
		s.sendAMF0Cmd(ss, CSIDCommand, 0, "onFCPublish", 0, nil, AMFObject{
			{Key: "code", Value: "NetStream.Publish.Start"},
			{Key: "description", Value: "Started publishing stream " + masked},
		})

	case "FCUnpublish":
		sn := ""
		if len(vals) >= 4 {
			sn, _ = vals[3].(string)
		}
		if sn != "" {
			key := s.makeStreamKey(ss, sn)
			s.stopPublisherByKey(key, ss)
		}
		if txID != 0 {
			s.sendAMF0Cmd(ss, CSIDCommand, 0, "_result", txID, nil, nil)
		}

	case "createStream":
		fo, hit, abort := s.applyCmdDelayAndFault(ss, "CREATE_STREAM", ss.remote, stopCh)
		if abort {
			return
		}
		if hit && fo.Action == core.FaultDrop {
			return
		}
		if hit && fo.Action == core.FaultErrorCode {
			s.sendError(ss, txID, 0, fo.ErrorCode, "createStream fault")
			return
		}
		ss.stateMu.Lock()
		sid := ss.nextStreamID
		ss.nextStreamID++
		ss.streamID = sid
		ss.stateMu.Unlock()
		s.sendAMF0Cmd(ss, CSIDCommand, 0, "_result", txID, nil, float64(sid))

	case "publish":
		sn := ""
		if len(vals) >= 4 {
			sn, _ = vals[3].(string)
		}
		key := s.makeStreamKey(ss, sn)
		fo, hit, abort := s.applyCmdDelayAndFault(ss, "PUBLISH", sn, stopCh)
		if abort {
			return
		}
		if hit {
			if fo.Action == core.FaultDrop {
				return
			}
			if fo.Action == core.FaultErrorCode {
				code := fo.ErrorCode
				if code == "" {
					code = "NetStream.Publish.BadName"
				}
				s.sendOnStatus(ss, streamID, "error", code, "Publish denied by fault rule")
				return
			}
		}
		if !s.isStreamKeyAllowed(cfg, sn) {
			s.keyRejects.Add(1)
			s.sendOnStatus(ss, streamID, "error", "NetStream.Publish.BadName", "Stream key not allowed")
			return
		}

		st, err := s.getOrCreateStream(ss, sn, cfg)
		if err != nil {
			s.sendOnStatus(ss, streamID, "error", "NetStream.Publish.BadName", err.Error())
			return
		}

		var kicked *serverSession
		st.mu.Lock()
		if st.publisher != nil && st.publisher != ss {
			if cfg.DuplicatePublishPolicy == DupReject {
				st.mu.Unlock()
				s.sendOnStatus(ss, streamID, "error", "NetStream.Publish.BadName", "Stream is already being published.")
				return
			}
			kicked = st.publisher
		}
		// Stop fallback synth generator if active on this stream.
		if st.synthStop != nil {
			close(st.synthStop)
			st.synthStop = nil
			st.isSynth = false
		}
		st.publisher = ss
		st.metaPayload = nil
		st.avcSeq = nil
		st.aacSeq = nil
		st.gop = nil
		st.mu.Unlock()

		if kicked != nil {
			kicked.stateMu.Lock()
			ksid := kicked.streamID
			kicked.stateMu.Unlock()
			s.sendOnStatus(kicked, ksid, "status", "NetStream.Publish.UnpublishNotify", "Replaced by new publisher")
			kicked.close()
		}

		ss.stateMu.Lock()
		ss.role = "publisher"
		ss.streamKey = key
		ss.streamName = sn
		ss.streamID = streamID
		ss.stateMu.Unlock()
		s.gov.SetConnIdentity(ss.govID, "PUB "+redactAppStream(key, cfg.MaskStreamKey))

		// CRITICAL per RTMP §7.2.2.6 & OBS/FFmpeg: respond with onStatus(NetStream.Publish.Start), NEVER _result!
		_ = s.writeMsg(ss, CSIDControl, 0, MsgUserControl, 0, BuildStreamBegin(streamID))
		s.sendOnStatus(ss, streamID, "status", "NetStream.Publish.Start", "Publishing started.")
		s.emitData(true)

	case "play":
		sn := ""
		if len(vals) >= 4 {
			sn, _ = vals[3].(string)
		}
		start := -2.0
		reset := true
		if len(vals) >= 5 {
			if v, ok := vals[4].(float64); ok {
				start = v
			}
		}
		if len(vals) >= 7 {
			if b, ok := vals[6].(bool); ok {
				reset = b
			}
		}
		fo, hit, abort := s.applyCmdDelayAndFault(ss, "PLAY", sn, stopCh)
		if abort {
			return
		}
		if hit {
			if fo.Action == core.FaultDrop {
				return
			}
			if fo.Action == core.FaultErrorCode {
				code := fo.ErrorCode
				if code == "" {
					code = "NetStream.Play.StreamNotFound"
				}
				s.sendOnStatus(ss, streamID, "error", code, "Play denied by fault rule")
				return
			}
		}

		key := s.makeStreamKey(ss, sn)
		s.mu.RLock()
		existing, exists := s.streams[key]
		s.mu.RUnlock()

		hasLive := false
		if exists {
			existing.mu.Lock()
			hasLive = existing.publisher != nil
			existing.mu.Unlock()
		}

		if !hasLive && (cfg.NoStreamPolicy == NoStreamNotFound || start == -1) {
			s.sendOnStatus(ss, streamID, "error", "NetStream.Play.StreamNotFound", "Stream not found.")
			return
		}

		st, err := s.getOrCreateStream(ss, sn, cfg)
		if err != nil {
			s.sendOnStatus(ss, streamID, "error", "NetStream.Play.Failed", err.Error())
			return
		}

		st.mu.Lock()
		if len(st.subscribers) >= cfg.MaxSubscribersPerStream {
			st.mu.Unlock()
			s.sendOnStatus(ss, streamID, "error", "NetStream.Play.Failed", "Max subscribers reached.")
			return
		}

		ss.stateMu.Lock()
		ss.role = "subscriber"
		ss.streamKey = key
		ss.streamName = sn
		ss.streamID = streamID
		ss.baseTSInit = false
		ss.baseTS = 0
		ss.stateMu.Unlock()
		s.gov.SetConnIdentity(ss.govID, "PLAY "+redactAppStream(key, cfg.MaskStreamKey))

		_ = s.writeMsg(ss, CSIDControl, 0, MsgUserControl, 0, BuildStreamBegin(streamID))
		if reset {
			s.sendOnStatus(ss, streamID, "status", "NetStream.Play.Reset", "Resetting stream.")
		}
		s.sendOnStatus(ss, streamID, "status", "NetStream.Play.Start", "Started playing stream.")

		s.ensureSubWriter(ss, stopCh)
		if len(st.metaPayload) > 0 {
			s.enqueueSub(ss, mediaItem{typeID: MsgAMF0Data, isMeta: true, csid: CSIDData, streamID: streamID, payload: append([]byte(nil), st.metaPayload...)})
		}
		if len(st.avcSeq) > 0 {
			s.enqueueSub(ss, mediaItem{typeID: MsgVideo, isSeq: true, isKey: true, csid: CSIDVideo, streamID: streamID, payload: append([]byte(nil), st.avcSeq...)})
		}
		if len(st.aacSeq) > 0 {
			s.enqueueSub(ss, mediaItem{typeID: MsgAudio, isSeq: true, csid: CSIDAudio, streamID: streamID, payload: append([]byte(nil), st.aacSeq...)})
		}
		for _, g := range st.gop {
			cp := g
			cp.streamID = streamID
			s.enqueueSub(ss, cp)
		}
		st.subscribers[ss.id] = ss

		startSynth := st.publisher == nil && !st.isSynth && cfg.NoStreamPolicy == NoStreamSynth
		if startSynth {
			st.isSynth = true
			ch := make(chan struct{})
			st.synthStop = ch
			s.wg.Add(1)
			go s.runSynthStream(st, cfg, ch, stopCh)
		}
		st.mu.Unlock()
		s.emitData(true)

	case "closeStream":
		s.detachSession(ss)
		ss.setRole("idle")

	case "deleteStream":
		// Per RTMP §7.2.2.3: deleteStream has NO response.
		s.detachSession(ss)
		ss.setRole("idle")

	case "receiveAudio":
		if len(vals) >= 4 {
			if b, ok := vals[3].(bool); ok {
				ss.stateMu.Lock()
				ss.wantAudio = b
				ss.stateMu.Unlock()
			}
		}

	case "receiveVideo":
		if len(vals) >= 4 {
			if b, ok := vals[3].(bool); ok {
				ss.stateMu.Lock()
				ss.wantVideo = b
				ss.stateMu.Unlock()
			}
		}

	case "getStreamLength":
		if txID != 0 {
			s.sendAMF0Cmd(ss, CSIDCommand, 0, "_result", txID, nil, float64(0))
		}

	case "_checkbw", "call":
		if txID != 0 {
			s.sendAMF0Cmd(ss, CSIDCommand, 0, "_result", txID, nil, nil)
		}

	case "seek", "pause", "play2":
		s.sendOnStatus(ss, streamID, "warning", "NetStream.Seek.Failed", "Live relay simulator does not support VOD seek/pause/play2.")
	}
}

func (s *Server) handleData(ss *serverSession, msg *Message) {
	ss.stateMu.Lock()
	key := ss.streamKey
	role := ss.role
	ss.stateMu.Unlock()
	if role != "publisher" || key == "" {
		return
	}
	var vals []any
	var err error
	if msg.TypeID == MsgAMF3Data {
		vals, _, err = UnwrapAMF3Payload(msg.Payload)
	} else {
		vals, err = DecodeAMF0Values(msg.Payload)
	}
	if err != nil || len(vals) == 0 {
		return
	}
	// Strip "@setDataFrame" before caching and forwarding!
	evName, clean, stripped := StripSetDataFrame(vals)
	outPayload := msg.Payload
	if stripped || msg.TypeID == MsgAMF3Data {
		enc, eerr := EncodeAMF0Values(clean...)
		if eerr != nil {
			return
		}
		outPayload = enc
	}

	s.mu.RLock()
	st := s.streams[key]
	s.mu.RUnlock()
	if st == nil {
		return
	}

	st.mu.Lock()
	if strings.EqualFold(evName, "onMetaData") {
		st.metaPayload = append([]byte(nil), outPayload...)
		if len(clean) >= 2 {
			switch m := clean[1].(type) {
			case AMFECMAArray:
				if w, ok := m.GetFloat("width"); ok {
					st.width = int(w)
				}
				if h, ok := m.GetFloat("height"); ok {
					st.height = int(h)
				}
				if f, ok := m.GetFloat("framerate"); ok {
					st.fps = f
				}
			case AMFObject:
				if w, ok := m.GetFloat("width"); ok {
					st.width = int(w)
				}
				if h, ok := m.GetFloat("height"); ok {
					st.height = int(h)
				}
				if f, ok := m.GetFloat("framerate"); ok {
					st.fps = f
				}
			}
		}
	}
	subs := make([]*serverSession, 0, len(st.subscribers))
	for _, sub := range st.subscribers {
		subs = append(subs, sub)
	}
	st.mu.Unlock()

	item := mediaItem{typeID: MsgAMF0Data, isMeta: true, csid: CSIDData, payload: outPayload}
	for _, sub := range subs {
		s.enqueueSub(sub, item)
	}
}

func (s *Server) handleMedia(ss *serverSession, msg *Message) {
	ss.stateMu.Lock()
	key := ss.streamKey
	role := ss.role
	ss.stateMu.Unlock()
	if role != "publisher" || key == "" {
		return
	}
	s.mu.RLock()
	st := s.streams[key]
	s.mu.RUnlock()
	if st == nil {
		return
	}

	payloadCopy := append([]byte(nil), msg.Payload...)
	item := mediaItem{
		typeID:    msg.TypeID,
		timestamp: msg.Timestamp,
		payload:   payloadCopy,
	}

	st.bytesIn.Add(uint64(len(payloadCopy)))
	if msg.TypeID == MsgVideo {
		st.videoPackets.Add(1)
		item.csid = CSIDVideo
		vi, err := ParseVideoTag(payloadCopy)
		if err == nil && !vi.IsExHeader && vi.CodecID == VideoCodecAVC {
			if vi.AVCPacketType == AVCPacketSeqHeader {
				item.isSeq = true
				item.isKey = true
			} else if vi.FrameType == VideoFrameKey {
				item.isKey = true
				st.keyframes.Add(1)
				s.keyframes.Add(1)
			}
		}
	} else if msg.TypeID == MsgAudio {
		st.audioPackets.Add(1)
		item.csid = CSIDAudio
		ai, err := ParseAudioTag(payloadCopy)
		if err == nil && !ai.IsExHeader && ai.SoundFormat == AudioFormatAAC && ai.AACPacketType == AACPacketSeqHeader {
			item.isSeq = true
		}
	}

	st.mu.Lock()
	if msg.TypeID == MsgVideo && item.isSeq {
		st.avcSeq = payloadCopy
	} else if msg.TypeID == MsgAudio && item.isSeq {
		st.aacSeq = payloadCopy
	} else if msg.TypeID == MsgVideo && item.isKey {
		st.gop = []mediaItem{item}
	} else if len(st.gop) > 0 && len(st.gop) < 120 {
		st.gop = append(st.gop, item)
	}
	subs := make([]*serverSession, 0, len(st.subscribers))
	for _, sub := range st.subscribers {
		subs = append(subs, sub)
	}
	st.mu.Unlock()

	for _, sub := range subs {
		s.enqueueSub(sub, item)
	}
}

func (s *Server) runSynthStream(st *streamEntry, cfg ServerConfig, synthStop <-chan struct{}, stopCh <-chan struct{}) {
	defer s.wg.Done()
	gen := NewSynthVideoGenerator(cfg.SynthWidth, cfg.SynthHeight, cfg.SynthFPS, cfg.SynthGOP, cfg.SynthAudioMode)
	metaBytes, _ := EncodeAMF0Values("onMetaData", gen.MetaData())
	avcSeq := gen.AVCSeqHeader()
	aacSeq := gen.AACSeqHeader()

	st.mu.Lock()
	st.width = gen.Width
	st.height = gen.Height
	st.fps = float64(gen.FPS)
	st.metaPayload = metaBytes
	st.avcSeq = avcSeq
	st.aacSeq = aacSeq
	subs := make([]*serverSession, 0, len(st.subscribers))
	for _, sub := range st.subscribers {
		subs = append(subs, sub)
	}
	st.mu.Unlock()

	for _, sub := range subs {
		if len(metaBytes) > 0 {
			s.enqueueSub(sub, mediaItem{typeID: MsgAMF0Data, isMeta: true, csid: CSIDData, payload: metaBytes})
		}
		s.enqueueSub(sub, mediaItem{typeID: MsgVideo, isSeq: true, isKey: true, csid: CSIDVideo, payload: avcSeq})
		if len(aacSeq) > 0 {
			s.enqueueSub(sub, mediaItem{typeID: MsgAudio, isSeq: true, csid: CSIDAudio, payload: aacSeq})
		}
	}

	frameDur := time.Duration(1000/gen.FPS) * time.Millisecond
	ticker := time.NewTicker(frameDur)
	defer ticker.Stop()

	aacDurMs := 1024.0 * 1000.0 / 44100.0
	var nextAudioMs float64
	var vts uint32

	for {
		select {
		case <-stopCh:
			return
		case <-synthStop:
			return
		case <-ticker.C:
			st.mu.Lock()
			if len(st.subscribers) == 0 {
				st.isSynth = false
				st.synthStop = nil
				st.mu.Unlock()
				return
			}
			subs := make([]*serverSession, 0, len(st.subscribers))
			for _, sub := range st.subscribers {
				subs = append(subs, sub)
			}
			st.mu.Unlock()

			if gen.AudioMode == AudioModeAACSilence {
				for nextAudioMs <= float64(vts) {
					ap := gen.AudioFramePayload()
					if len(ap) > 0 {
						item := mediaItem{typeID: MsgAudio, timestamp: uint32(nextAudioMs), csid: CSIDAudio, payload: ap}
						st.audioPackets.Add(1)
						st.bytesIn.Add(uint64(len(ap)))
						s.audioTags.Add(1)
						for _, sub := range subs {
							s.enqueueSub(sub, item)
						}
					}
					nextAudioMs += aacDurMs
				}
			}

			vp, isKey, _ := gen.NextVideoFrame()
			item := mediaItem{typeID: MsgVideo, timestamp: vts, isKey: isKey, csid: CSIDVideo, payload: vp}
			st.videoPackets.Add(1)
			st.bytesIn.Add(uint64(len(vp)))
			s.videoTags.Add(1)
			if isKey {
				st.keyframes.Add(1)
				s.keyframes.Add(1)
			}
			st.mu.Lock()
			if isKey {
				st.gop = []mediaItem{item}
			} else if len(st.gop) < 120 {
				st.gop = append(st.gop, item)
			}
			st.mu.Unlock()

			for _, sub := range subs {
				s.enqueueSub(sub, item)
			}
			vts += uint32(1000 / gen.FPS)
		}
	}
}

func (s *Server) makeStreamKey(ss *serverSession, streamName string) string {
	ss.stateMu.Lock()
	app := ss.app
	ss.stateMu.Unlock()
	if app == "" {
		app = "live"
	}
	base := streamName
	if q := strings.IndexByte(base, '?'); q >= 0 {
		base = base[:q]
	}
	return app + "/" + base
}

func (s *Server) isStreamKeyAllowed(cfg ServerConfig, sn string) bool {
	tokens := splitListTokens(cfg.StreamKeyAllowList)
	if len(tokens) == 0 {
		return true
	}
	base := sn
	if q := strings.IndexByte(base, '?'); q >= 0 {
		base = base[:q]
	}
	for _, tok := range tokens {
		if tok == sn || tok == base || tok == "*" {
			return true
		}
	}
	return false
}

func (s *Server) getOrCreateStream(ss *serverSession, sn string, cfg ServerConfig) (*streamEntry, error) {
	ss.stateMu.Lock()
	app := ss.app
	ss.stateMu.Unlock()
	if app == "" {
		app = "live"
	}
	base := sn
	if q := strings.IndexByte(base, '?'); q >= 0 {
		base = base[:q]
	}
	key := app + "/" + base

	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.streams[key]; ok {
		return st, nil
	}
	if len(s.streams) >= cfg.MaxStreams {
		return nil, errors.New(core.Tr("已达最大活跃流数量限制", "Max active streams limit reached"))
	}
	st := &streamEntry{
		id:          fmt.Sprintf("st-%d", s.streamSeq.Add(1)),
		key:         key,
		app:         app,
		streamName:  base,
		createdAt:   time.Now(),
		subscribers: make(map[string]*serverSession),
	}
	s.streams[key] = st
	return st, nil
}

func (s *Server) kickExistingPublisher(key, callerID string) {
	s.mu.RLock()
	st := s.streams[key]
	s.mu.RUnlock()
	if st == nil {
		return
	}
	st.mu.Lock()
	pub := st.publisher
	if pub != nil && pub.id != callerID {
		st.publisher = nil
	} else {
		pub = nil
	}
	st.mu.Unlock()
	if pub != nil {
		pub.stateMu.Lock()
		sid := pub.streamID
		pub.stateMu.Unlock()
		s.sendOnStatus(pub, sid, "status", "NetStream.Publish.UnpublishNotify", "Released by releaseStream")
		pub.close()
	}
}

func (s *Server) stopPublisherByKey(key string, ss *serverSession) {
	s.mu.RLock()
	st := s.streams[key]
	s.mu.RUnlock()
	if st == nil {
		return
	}
	st.mu.Lock()
	if st.publisher != ss {
		st.mu.Unlock()
		return
	}
	st.publisher = nil
	subs := make([]*serverSession, 0, len(st.subscribers))
	for _, sub := range st.subscribers {
		subs = append(subs, sub)
	}
	st.mu.Unlock()

	for _, sub := range subs {
		sub.stateMu.Lock()
		sid := sub.streamID
		sub.stateMu.Unlock()
		s.sendOnStatus(sub, sid, "status", "NetStream.Play.UnpublishNotify", "Publisher stopped.")
		_ = s.writeMsg(sub, CSIDControl, 0, MsgUserControl, 0, BuildStreamEOF(sid))
	}
}

func (s *Server) detachSession(ss *serverSession) {
	ss.stateMu.Lock()
	key := ss.streamKey
	role := ss.role
	ss.streamKey = ""
	ss.stateMu.Unlock()
	if key == "" {
		return
	}
	s.mu.RLock()
	st := s.streams[key]
	s.mu.RUnlock()
	if st == nil {
		return
	}
	var subsToNotify []*serverSession
	removeStream := false
	st.mu.Lock()
	if role == "publisher" && st.publisher == ss {
		st.publisher = nil
		for _, sub := range st.subscribers {
			subsToNotify = append(subsToNotify, sub)
		}
	}
	if _, ok := st.subscribers[ss.id]; ok {
		delete(st.subscribers, ss.id)
	}
	if st.publisher == nil && len(st.subscribers) == 0 {
		if st.synthStop != nil {
			close(st.synthStop)
			st.synthStop = nil
			st.isSynth = false
		}
		removeStream = true
	}
	st.mu.Unlock()

	for _, sub := range subsToNotify {
		sub.stateMu.Lock()
		sid := sub.streamID
		sub.stateMu.Unlock()
		s.sendOnStatus(sub, sid, "status", "NetStream.Play.UnpublishNotify", "Publisher disconnected.")
		_ = s.writeMsg(sub, CSIDControl, 0, MsgUserControl, 0, BuildStreamEOF(sid))
	}
	if removeStream {
		s.mu.Lock()
		if cur, ok := s.streams[key]; ok && cur == st {
			delete(s.streams, key)
		}
		s.mu.Unlock()
	}
}

func (s *Server) sendAMF0Cmd(ss *serverSession, csid, streamID uint32, args ...any) {
	payload, err := EncodeAMF0Values(args...)
	if err != nil {
		return
	}
	_ = s.writeMsg(ss, csid, 0, MsgAMF0Cmd, streamID, payload)
}

func (s *Server) sendOnStatus(ss *serverSession, streamID uint32, level, code, desc string) {
	info := AMFObject{
		{Key: "level", Value: level},
		{Key: "code", Value: code},
		{Key: "description", Value: desc},
	}
	s.sendAMF0Cmd(ss, CSIDCommand, streamID, "onStatus", float64(0), nil, info)
}

func (s *Server) sendError(ss *serverSession, txID float64, streamID uint32, code, desc string) {
	info := AMFObject{
		{Key: "level", Value: "error"},
		{Key: "code", Value: code},
		{Key: "description", Value: desc},
	}
	s.sendAMF0Cmd(ss, CSIDCommand, streamID, "_error", txID, nil, info)
}

func (s *Server) writeRawTruncated(ss *serverSession, csid, ts uint32, msgType uint8, streamID uint32, payload []byte) error {
	ss.writeMu.Lock()
	defer ss.writeMu.Unlock()
	_ = ss.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err := ss.conn.Write(payload)
	if err == nil {
		s.gov.IncTx(len(payload))
		s.gov.TouchConn(ss.govID, 0, len(payload), true)
	}
	return err
}

func (s *Server) writeMsg(ss *serverSession, csid, ts uint32, msgType uint8, streamID uint32, payload []byte) error {
	ss.writeMu.Lock()
	_ = ss.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	hdr, _, err := ss.cw.WriteMessage(csid, ts, msgType, streamID, payload)
	ss.writeMu.Unlock()
	if err != nil {
		return err
	}
	msg := &Message{
		CSID:      csid,
		Timestamp: ts,
		MsgLen:    uint32(len(payload)),
		TypeID:    msgType,
		StreamID:  streamID,
		Payload:   payload,
		Header:    hdr,
	}
	cfg := s.GetConfig()
	s.logMsg(core.DirTX, ss.remote, ss, msg, cfg.MaskStreamKey, false)
	return nil
}

func (s *Server) logMsg(dir core.Direction, peer string, ss *serverSession, msg *Message, maskKey bool, forceErr bool) {
	sum, fc, fields, rawHex, isErr := DescribeMessage(msg, maskKey)
	if forceErr {
		isErr = true
	}
	wireLen := int(msg.MsgLen) + len(msg.Header.RawHeader)
	if dir == core.DirRX {
		s.gov.IncRx(wireLen)
		s.gov.TouchConn(ss.govID, wireLen, 0, isErr)
		ss.rxFrames.Add(1)
	} else {
		s.gov.IncTx(wireLen)
		s.gov.TouchConn(ss.govID, 0, wireLen, isErr)
		ss.txFrames.Add(1)
	}
	if isErr {
		s.gov.IncError()
	}
	s.gov.SetLastSummary(sum)
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: dir,
			Peer:      peer,
			FC:        fc,
			Summary:   sum,
			RawHex:    rawHex,
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (s *Server) logSys(fc, peer, summary string, isErr bool) {
	if s.host != nil {
		s.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			IsError:   isErr,
		})
	}
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(false)
	cfg := s.GetConfig()

	s.mu.RLock()
	certPath := s.certPath
	running := s.running
	sessList := make([]SessionView, 0, len(s.sessions))
	var pubCount, subCount int
	for _, ss := range s.sessions {
		in, out := ss.chunkSizes()
		ss.stateMu.Lock()
		role := ss.role
		skey := ss.streamKey
		rtt := ss.rttMs
		ss.stateMu.Unlock()
		if role == "publisher" {
			pubCount++
		} else if role == "subscriber" {
			subCount++
		}
		sessList = append(sessList, SessionView{
			ID:          ss.id,
			RemoteAddr:  ss.remote,
			TLS:         ss.isTLS,
			Role:        role,
			StreamKey:   redactAppStream(skey, cfg.MaskStreamKey),
			ChunkIn:     in,
			ChunkOut:    out,
			RxFrames:    ss.rxFrames.Load(),
			TxFrames:    ss.txFrames.Load(),
			DroppedVid:  ss.droppedVid.Load(),
			RTTMs:       rtt,
			ConnectedAt: ss.connectedAt.Format("15:04:05"),
		})
	}
	streamList := make([]StreamView, 0, len(s.streams))
	synthCount := 0
	for _, se := range s.streams {
		se.mu.Lock()
		src := "waiting"
		pubAddr := ""
		if se.publisher != nil {
			src = "publisher"
			pubAddr = se.publisher.remote
		} else if se.isSynth {
			src = "synth"
			synthCount++
		}
		res := ""
		if se.width > 0 && se.height > 0 {
			res = fmt.Sprintf("%dx%d", se.width, se.height)
			if se.fps > 0 {
				res += fmt.Sprintf(" @ %.0ffps", se.fps)
			}
		}
		sv := StreamView{
			ID:            se.id,
			Key:           redactAppStream(se.key, cfg.MaskStreamKey),
			App:           se.app,
			StreamName:    RedactStreamKey(se.streamName, cfg.MaskStreamKey),
			Source:        src,
			PublisherAddr: pubAddr,
			Subscribers:   len(se.subscribers),
			HasAVCSeq:     len(se.avcSeq) > 0,
			HasAACSeq:     len(se.aacSeq) > 0,
			HasMeta:       len(se.metaPayload) > 0,
			GOPFrames:     len(se.gop),
			VideoPackets:  se.videoPackets.Load(),
			AudioPackets:  se.audioPackets.Load(),
			Keyframes:     se.keyframes.Load(),
			BytesIn:       se.bytesIn.Load(),
			Resolution:    res,
			UptimeSec:     int64(time.Since(se.createdAt).Seconds()),
		}
		se.mu.Unlock()
		streamList = append(streamList, sv)
	}
	s.mu.RUnlock()

	sort.Slice(sessList, func(i, j int) bool { return sessList[i].ID < sessList[j].ID })
	sort.Slice(streamList, func(i, j int) bool { return streamList[i].Key < streamList[j].Key })

	return map[string]any{
		"running":    running,
		"config":     cfg,
		"listenAddr": s.ListenAddr(),
		"certPath":   certPath,
		"conns":      conns,
		"sessions":   sessList,
		"streams":    streamList,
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
			"activeStreams": len(streamList),
			"publishers":    pubCount,
			"subscribers":   subCount,
			"synthStreams":  synthCount,
			"videoTags":     s.videoTags.Load(),
			"audioTags":     s.audioTags.Load(),
			"keyframes":     s.keyframes.Load(),
			"keyRejects":    s.keyRejects.Load(),
			"hsRejects":     s.hsRejects.Load(),
		},
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmit.Load() < 200 {
		return
	}
	s.lastEmit.Store(now)
	s.host.Emit("rtmp:data", s.SnapshotMap())
}

func sleepStop2(d time.Duration, stopA, stopB <-chan struct{}) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stopA:
		return false
	case <-stopB:
		return false
	case <-t.C:
		return true
	}
}
