package http2

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const maxServerStreamsHistory = 200

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu          sync.RWMutex
	cfg         ServerConfig
	running     bool
	ln          net.Listener
	listenAddr  string
	certPath    string
	tlsCfg      *tls.Config
	rawConns    map[net.Conn]struct{}
	streams     []StreamRecord
	items       map[string]StoreItem
	nextItemSeq atomic.Uint64
	nextConnSeq atomic.Uint64
	stopCh      chan struct{}
	wg          sync.WaitGroup
	lastEmitAt  atomic.Int64

	// Protocol-specific counters.
	activeStreams atomic.Int64
	totalStreams  atomic.Uint64
	pingCount     atomic.Uint64
	rstCount      atomic.Uint64
	goawayCount   atomic.Uint64
	winUpdateCnt  atomic.Uint64
	contCount     atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	s := &Server{
		host:     host,
		gov:      core.NewServerGov(cfg.Governance),
		cfg:      cfg,
		rawConns: make(map[net.Conn]struct{}),
		items:    make(map[string]StoreItem),
	}
	s.seedItems()
	return s
}

func (s *Server) seedItems() {
	now := time.Now().Format("2006-01-02 15:04:05")
	s.items["1"] = StoreItem{ID: "1", Name: "Sensor-A", Value: "24.5 C", UpdatedAt: now}
	s.items["2"] = StoreItem{ID: "2", Name: "Pump-B", Value: "ON", UpdatedAt: now}
	s.nextItemSeq.Store(2)
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	cp.Routes = make([]RouteRule, len(s.cfg.Routes))
	for i, r := range s.cfg.Routes {
		rc := r
		rc.Headers = append([]HeaderKV(nil), r.Headers...)
		cp.Routes[i] = rc
	}
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
		cfg.UseTLS = s.cfg.UseTLS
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

func (s *Server) UpsertRoute(r RouteRule) {
	s.mu.Lock()
	if strings.TrimSpace(r.ID) == "" {
		r.ID = fmt.Sprintf("rt-%d", time.Now().UnixNano()%1000000)
	}
	found := false
	for i := range s.cfg.Routes {
		if s.cfg.Routes[i].ID == r.ID {
			s.cfg.Routes[i] = r
			found = true
			break
		}
	}
	if !found {
		s.cfg.Routes = append(s.cfg.Routes, r)
	}
	s.cfg.normalize()
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) DeleteRoute(id string) {
	s.mu.Lock()
	out := s.cfg.Routes[:0]
	for _, r := range s.cfg.Routes {
		if r.ID != id {
			out = append(out, r)
		}
	}
	s.cfg.Routes = out
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.listenAddr != "" {
		return s.listenAddr
	}
	scheme := "h2c"
	if s.cfg.UseTLS {
		scheme = "h2"
	}
	return fmt.Sprintf("%s://%s:%d", scheme, s.cfg.Host, s.cfg.Port)
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.totalStreams.Store(0)
	s.pingCount.Store(0)
	s.rstCount.Store(0)
	s.goawayCount.Store(0)
	s.winUpdateCnt.Store(0)
	s.contCount.Store(0)
	s.mu.Lock()
	s.streams = nil
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("HTTP/2 服务端已在运行", "HTTP/2 server is already running"))
	}
	s.mu.Unlock()

	var tlsCfg *tls.Config
	var certPath string
	if cfg.UseTLS {
		cdir := cfg.CertDir
		if cdir == "" && s.host != nil && s.host.ConfigDir() != "" {
			cdir = filepath.Join(s.host.ConfigDir(), DefaultCertsDirName)
		}
		var err error
		tlsCfg, certPath, err = EnsureServerTLSConfig(cdir)
		if err != nil {
			s.logSys("ERROR", core.Tr("准备 TLS 证书失败: ", "Failed to prepare TLS certificate: ")+err.Error(), true)
			return err
		}
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("HTTP/2 监听 %s 失败: %v", "HTTP/2 listen on %s failed: %v"), addr, err), true)
		return fmt.Errorf(core.Tr("监听 %s 失败: %w", "failed to listen on %s: %w"), addr, err)
	}

	scheme := "h2c"
	if cfg.UseTLS {
		scheme = "h2"
	}
	listenURL := fmt.Sprintf("%s://%s", scheme, ln.Addr().String())
	stopCh := make(chan struct{})

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.ln = ln
	s.listenAddr = listenURL
	s.tlsCfg = tlsCfg
	s.certPath = certPath
	s.running = true
	s.stopCh = stopCh
	s.gov.MarkStarted()
	s.wg.Add(1)
	s.mu.Unlock()

	modeDesc := core.Tr("h2c 先验知识明文", "h2c prior knowledge cleartext")
	if cfg.UseTLS {
		modeDesc = fmt.Sprintf("h2 TLS (ALPN=h2, cert=%s)", certPath)
	}
	s.logSys("START", fmt.Sprintf(core.Tr("HTTP/2 服务启动: %s (%s, MaxStreams=%d, InitWin=%d, MaxFrame=%d)", "HTTP/2 server started: %s (%s, MaxStreams=%d, InitWin=%d, MaxFrame=%d)"),
		listenURL, modeDesc, cfg.MaxConcurrentStreams, cfg.InitialWindowSize, cfg.MaxFrameSize), false)
	go s.acceptLoop(ln, tlsCfg, stopCh)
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
	s.ln = nil
	s.listenAddr = ""
	conns := make([]net.Conn, 0, len(s.rawConns))
	for c := range s.rawConns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}

	// Best-effort fast GOAWAY(NO_ERROR) on active connections, then close immediately.
	if len(conns) > 0 {
		goawayFrame := EncodeFrame(FrameGoAway, 0, 0, EncodeGoAwayPayload(0, ErrCodeNoError, []byte("server stop")))
		var gwg sync.WaitGroup
		for _, c := range conns {
			gwg.Add(1)
			go func(conn net.Conn) {
				defer gwg.Done()
				_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
				_, _ = conn.Write(goawayFrame)
				_ = conn.Close()
			}(c)
		}
		gwg.Wait()
	}

	s.wg.Wait()
	s.gov.MarkStopped()
	s.activeStreams.Store(0)
	s.logSys("STOP", core.Tr("HTTP/2 服务已停止", "HTTP/2 server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, tlsCfg *tls.Config, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		raw, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			s.mu.RLock()
			running := s.running
			s.mu.RUnlock()
			if !running {
				return
			}
			continue
		}

		peer := raw.RemoteAddr().String()
		if ok, reason := s.gov.CheckTCPAccept(peer); !ok {
			s.logSys("REJECT", reason, true)
			_ = raw.Close()
			continue
		}

		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = raw.Close()
			return
		}
		conn := raw
		if tlsCfg != nil {
			conn = tls.Server(raw, tlsCfg)
		}
		s.rawConns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		go s.handleConn(conn, raw, peer, tlsCfg != nil, stopCh)
	}
}

type serverStream struct {
	id         uint32
	state      string // open | half-closed (remote) | half-closed (local) | closed
	headers    []HeaderField
	body       []byte
	sendWin    int64
	recvWin    int64
	hdrDone    bool
	reqDone    bool
	reset      bool
	method     string
	path       string
	authority  string
	scheme     string
	status     string
	rxBytes    int
	txBytes    int
	errText    string
}

type serverConn struct {
	srv         *Server
	id          string
	peer        string
	conn        net.Conn
	cfg         ServerConfig
	stopCh      <-chan struct{}
	writeMu     sync.Mutex
	mu          sync.Mutex
	winCond     *sync.Cond
	peerSet     PeerSettings
	localSet    PeerSettings
	hpackDec    *HPACKDecoder
	hpackEnc    *HPACKEncoder
	streams     map[uint32]*serverStream
	lastPeerSID uint32
	connSendWin int64
	connRecvWin int64
	contSID     uint32 // non-zero while expecting CONTINUATION
	contBuf     []byte
	contEndStr  bool
	contHdrRaw  []byte
	closed      bool
	draining    bool
	reqWG       sync.WaitGroup
}

func (s *Server) handleConn(conn net.Conn, rawTCP net.Conn, peer string, isTLS bool, stopCh <-chan struct{}) {
	defer s.wg.Done()
	connID := fmt.Sprintf("h2-%d", s.nextConnSeq.Add(1))
	sc := &serverConn{
		srv:         s,
		id:          connID,
		peer:        peer,
		conn:        conn,
		cfg:         s.GetConfig(),
		stopCh:      stopCh,
		peerSet:     DefaultPeerSettings(),
		streams:     make(map[uint32]*serverStream),
		connSendWin: DefaultInitialWindowSize,
		connRecvWin: DefaultInitialWindowSize,
	}
	sc.winCond = sync.NewCond(&sc.mu)
	sc.localSet = PeerSettings{
		HeaderTableSize:      sc.cfg.HeaderTableSize,
		EnablePush:           0,
		MaxConcurrentStreams: sc.cfg.MaxConcurrentStreams,
		InitialWindowSize:    sc.cfg.InitialWindowSize,
		MaxFrameSize:         sc.cfg.MaxFrameSize,
		MaxHeaderListSize:    sc.cfg.MaxHeaderListSize,
	}
	sc.connRecvWin = int64(sc.cfg.InitialWindowSize)
	sc.hpackDec = NewHPACKDecoder(int(sc.cfg.HeaderTableSize), int(sc.cfg.MaxHeaderListSize))
	sc.hpackEnc = NewHPACKEncoder(DefaultHeaderTableSize, sc.cfg.EnableHuffman)

	s.gov.RegisterConn(connID, peer, mapModeLabel(isTLS), func() {
		sc.closeNow()
	})
	s.logSys("CONNECT", fmt.Sprintf(core.Tr("客户端已连接: %s (%s)", "Client connected: %s (%s)"), peer, connID), false)
	s.emitData(true)

	defer func() {
		sc.markClosed()
		_ = conn.Close()
		_ = rawTCP.Close()
		sc.reqWG.Wait()
		s.mu.Lock()
		delete(s.rawConns, conn)
		activeRem := 0
		sc.mu.Lock()
		for _, st := range sc.streams {
			if st.state != "closed" {
				activeRem++
			}
		}
		sc.mu.Unlock()
		s.mu.Unlock()
		if activeRem > 0 {
			s.activeStreams.Add(-int64(activeRem))
		}
		s.gov.UnregisterConn(connID)
		s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("客户端已断开: %s (%s)", "Client disconnected: %s (%s)"), peer, connID), false)
		s.emitData(true)
	}()

	if isTLS {
		tc := conn.(*tls.Conn)
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err != nil {
			s.logSys("ERROR", fmt.Sprintf(core.Tr("TLS 握手失败 (%s): %v", "TLS handshake failed (%s): %v"), peer, err), true)
			return
		}
		_ = tc.SetDeadline(time.Time{})
		alpn := tc.ConnectionState().NegotiatedProtocol
		s.gov.SetConnIdentity(connID, fmt.Sprintf("TLS h2 (ALPN=%s)", alpn))
		if alpn != ALPNProtocolH2 {
			s.logSys("ERROR", fmt.Sprintf(core.Tr("TLS ALPN 协商非 h2 (%s): %q", "TLS ALPN did not negotiate h2 (%s): %q"), peer, alpn), true)
			return
		}
	}

	// Read & validate RFC 9113 §3.4 client connection preface (24B).
	preface, err := ReadClientPreface(conn)
	if len(preface) > 0 {
		sum, fc, fields, isErr := DescribeHTTP2Preface(preface)
		s.gov.IncRx(len(preface))
		s.gov.TouchConn(connID, len(preface), 0, isErr)
		s.logFrame(core.DirRX, peer, fc, sum, preface, fields, isErr)
	}
	if err != nil {
		if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			s.logSys("ERROR", fmt.Sprintf(core.Tr("读取客户端前言失败 (%s): %v", "Failed to read client preface (%s): %v"), peer, err), true)
		}
		return
	}

	// Send server connection preface SETTINGS frame immediately.
	srvSettings := []Setting{
		{ID: SettingHeaderTableSize, Value: sc.localSet.HeaderTableSize},
		{ID: SettingEnablePush, Value: 0}, // RFC 9113 §6.5.2: server must not send 1
		{ID: SettingMaxConcurrentStreams, Value: sc.localSet.MaxConcurrentStreams},
		{ID: SettingInitialWindowSize, Value: sc.localSet.InitialWindowSize},
		{ID: SettingMaxFrameSize, Value: sc.localSet.MaxFrameSize},
		{ID: SettingMaxHeaderListSize, Value: sc.localSet.MaxHeaderListSize},
	}
	if err := sc.writeRawFrame(EncodeFrame(FrameSettings, 0, 0, EncodeSettingsPayload(srvSettings)), nil); err != nil {
		return
	}

	// Main frame loop.
	for {
		fr, raw, err := ReadFrame(conn, sc.localSet.MaxFrameSize)
		if err != nil {
			if len(raw) > 0 {
				sum, fc, fields, _ := DescribeHTTP2Frame(raw)
				s.gov.IncRx(len(raw))
				s.gov.IncError()
				s.gov.TouchConn(connID, len(raw), 0, true)
				s.logFrame(core.DirRX, peer, fc, sum, raw, fields, true)
				if strings.Contains(err.Error(), "FRAME_SIZE_ERROR") {
					sc.sendGoAway(ErrCodeFrameSizeError, err.Error())
				}
			}
			return
		}

		// RFC 9113 §4.3: Enforce strict CONTINUATION adjacency.
		if sc.contSID != 0 && (fr.Header.Type != FrameContinuation || fr.Header.StreamID != sc.contSID) {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeProtocolError, core.Tr("字段块未结束前收到非连续帧", "Non-CONTINUATION frame received before header block ended"))
			return
		}

		if stop := sc.dispatchFrame(fr, raw); stop {
			return
		}
	}
}

func mapModeLabel(isTLS bool) string {
	if isTLS {
		return core.Tr("TLS h2 (握手前)", "TLS h2 (pre-handshake)")
	}
	return "h2c Prior Knowledge"
}

func (sc *serverConn) markClosed() {
	sc.mu.Lock()
	sc.closed = true
	sc.winCond.Broadcast()
	sc.mu.Unlock()
}

func (sc *serverConn) closeNow() {
	sc.markClosed()
	_ = sc.conn.Close()
}

func (sc *serverConn) isClosed() bool {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.closed
}

func (sc *serverConn) logRx(raw []byte, headers []HeaderField, forceErr bool) {
	sum, fc, fields, isErr := DescribeHTTP2FrameWithHeaders(raw, headers)
	if forceErr {
		isErr = true
	}
	sc.srv.gov.IncRx(len(raw))
	if isErr {
		sc.srv.gov.IncError()
	}
	sc.srv.gov.TouchConn(sc.id, len(raw), 0, isErr)
	sc.srv.gov.SetLastSummary("RX " + sum)
	sc.srv.logFrame(core.DirRX, sc.peer, fc, sum, raw, fields, isErr)
}

func (sc *serverConn) writeRawFrame(raw []byte, headers []HeaderField) error {
	sc.writeMu.Lock()
	_ = sc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := sc.conn.Write(raw)
	_ = sc.conn.SetWriteDeadline(time.Time{})
	sc.writeMu.Unlock()
	if err != nil {
		return err
	}
	sum, fc, fields, isErr := DescribeHTTP2FrameWithHeaders(raw, headers)
	sc.srv.gov.IncTx(len(raw))
	sc.srv.gov.TouchConn(sc.id, 0, len(raw), isErr)
	sc.srv.gov.SetLastSummary("TX " + sum)
	sc.srv.logFrame(core.DirTX, sc.peer, fc, sum, raw, fields, isErr)
	return nil
}

func (sc *serverConn) sendGoAway(errCode uint32, debug string) {
	sc.srv.goawayCount.Add(1)
	sc.mu.Lock()
	last := sc.lastPeerSID
	sc.draining = true
	sc.mu.Unlock()
	f := EncodeFrame(FrameGoAway, 0, 0, EncodeGoAwayPayload(last, errCode, []byte(debug)))
	_ = sc.writeRawFrame(f, nil)
}

func (sc *serverConn) sendRSTStream(streamID, errCode uint32) {
	sc.srv.rstCount.Add(1)
	sc.mu.Lock()
	if st, ok := sc.streams[streamID]; ok {
		if st.state != "closed" {
			sc.srv.activeStreams.Add(-1)
		}
		st.state = "closed"
		st.reset = true
		st.errText = ErrorCodeText(errCode)
		sc.srv.recordStream(sc.id, sc.peer, st)
	}
	sc.winCond.Broadcast()
	sc.mu.Unlock()
	_ = sc.writeRawFrame(EncodeFrame(FrameRSTStream, 0, streamID, EncodeRSTStreamPayload(errCode)), nil)
}

func (sc *serverConn) dispatchFrame(fr Frame, raw []byte) (stop bool) {
	hdr := fr.Header
	switch hdr.Type {
	case FrameSettings:
		if hdr.StreamID != 0 {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeProtocolError, "SETTINGS streamId != 0")
			return true
		}
		settings, err := ParseSettingsPayload(hdr.Flags, fr.Payload)
		if err != nil {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeFrameSizeError, err.Error())
			return true
		}
		sc.logRx(raw, nil, false)
		if hdr.Flags&FlagAck != 0 {
			return false
		}
		sc.mu.Lock()
		oldWin := int64(sc.peerSet.InitialWindowSize)
		for _, st := range settings {
			if st.ID == SettingHeaderTableSize {
				sc.hpackEnc.SetMaxDynamicTableSize(int(st.Value))
			}
			if aerr := sc.peerSet.Apply(st); aerr != nil {
				sc.mu.Unlock()
				code := ErrCodeProtocolError
				if strings.Contains(aerr.Error(), "WINDOW_SIZE") {
					code = ErrCodeFlowControlError
				}
				sc.sendGoAway(code, aerr.Error())
				return true
			}
		}
		newWin := int64(sc.peerSet.InitialWindowSize)
		if delta := newWin - oldWin; delta != 0 {
			for _, st := range sc.streams {
				if st.state == "open" || st.state == "half-closed (remote)" {
					st.sendWin += delta
					if st.sendWin > MaxWindowSize {
						sc.mu.Unlock()
						sc.sendGoAway(ErrCodeFlowControlError, "stream send window overflow")
						return true
					}
				}
			}
			sc.winCond.Broadcast()
		}
		sc.mu.Unlock()
		_ = sc.writeRawFrame(EncodeFrame(FrameSettings, FlagAck, 0, nil), nil)
		return false

	case FramePing:
		if hdr.StreamID != 0 {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeProtocolError, "PING streamId != 0")
			return true
		}
		if len(fr.Payload) != 8 {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeFrameSizeError, "PING len != 8")
			return true
		}
		sc.srv.pingCount.Add(1)
		sc.logRx(raw, nil, false)
		if hdr.Flags&FlagAck == 0 {
			var opaque [8]byte
			copy(opaque[:], fr.Payload)
			_ = sc.writeRawFrame(EncodeFrame(FramePing, FlagAck, 0, EncodePingPayload(opaque)), nil)
		}
		return false

	case FrameWindowUpdate:
		inc, err := ParseWindowUpdatePayload(fr.Payload)
		if err != nil {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeFrameSizeError, err.Error())
			return true
		}
		sc.srv.winUpdateCnt.Add(1)
		sc.logRx(raw, nil, inc == 0)
		if inc == 0 {
			if hdr.StreamID == 0 {
				sc.sendGoAway(ErrCodeProtocolError, "connection WINDOW_UPDATE increment 0")
				return true
			}
			sc.sendRSTStream(hdr.StreamID, ErrCodeProtocolError)
			return false
		}
		sc.mu.Lock()
		if hdr.StreamID == 0 {
			sc.connSendWin += int64(inc)
			if sc.connSendWin > MaxWindowSize {
				sc.mu.Unlock()
				sc.sendGoAway(ErrCodeFlowControlError, "connection window overflow")
				return true
			}
		} else if st, ok := sc.streams[hdr.StreamID]; ok {
			st.sendWin += int64(inc)
			if st.sendWin > MaxWindowSize {
				sc.mu.Unlock()
				sc.sendRSTStream(hdr.StreamID, ErrCodeFlowControlError)
				return false
			}
		}
		sc.winCond.Broadcast()
		sc.mu.Unlock()
		return false

	case FramePriority:
		if hdr.StreamID == 0 {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeProtocolError, "PRIORITY streamId == 0")
			return true
		}
		if _, err := ParsePriorityPayload(fr.Payload); err != nil {
			sc.logRx(raw, nil, true)
			sc.sendRSTStream(hdr.StreamID, ErrCodeFrameSizeError)
			return false
		}
		sc.logRx(raw, nil, false)
		return false

	case FrameRSTStream:
		if hdr.StreamID == 0 {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeProtocolError, "RST_STREAM streamId == 0")
			return true
		}
		code, err := ParseRSTStreamPayload(fr.Payload)
		if err != nil {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeFrameSizeError, err.Error())
			return true
		}
		sc.srv.rstCount.Add(1)
		sc.logRx(raw, nil, false)
		sc.mu.Lock()
		st, ok := sc.streams[hdr.StreamID]
		if !ok {
			if hdr.StreamID > sc.lastPeerSID {
				sc.mu.Unlock()
				sc.sendGoAway(ErrCodeProtocolError, "RST_STREAM on idle stream")
				return true
			}
		} else {
			if st.state != "closed" {
				sc.srv.activeStreams.Add(-1)
			}
			st.state = "closed"
			st.reset = true
			st.errText = ErrorCodeText(code)
			sc.srv.recordStream(sc.id, sc.peer, st)
			sc.winCond.Broadcast()
		}
		sc.mu.Unlock()
		return false

	case FrameGoAway:
		if hdr.StreamID != 0 {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeProtocolError, "GOAWAY streamId != 0")
			return true
		}
		_, _, _, err := ParseGoAwayPayload(fr.Payload)
		if err != nil {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeFrameSizeError, err.Error())
			return true
		}
		sc.srv.goawayCount.Add(1)
		sc.logRx(raw, nil, false)
		return true

	case FramePushPromise:
		sc.logRx(raw, nil, true)
		sc.sendGoAway(ErrCodeProtocolError, core.Tr("客户端禁止发送 PUSH_PROMISE (RFC 9113 §8.4)", "Client is forbidden from sending PUSH_PROMISE (RFC 9113 §8.4)"))
		return true

	case FrameHeaders:
		if hdr.StreamID == 0 || hdr.StreamID%2 == 0 {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeProtocolError, core.Tr("非法客户端 HEADERS 流 ID", "Invalid client HEADERS stream ID"))
			return true
		}
		frag, _, _, err := DecodeHeadersPayload(hdr.Flags, fr.Payload)
		if err != nil {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeProtocolError, err.Error())
			return true
		}
		endStream := hdr.Flags&FlagEndStream != 0
		endHeaders := hdr.Flags&FlagEndHeaders != 0

		if !endHeaders {
			sc.contSID = hdr.StreamID
			sc.contBuf = append([]byte(nil), frag...)
			sc.contEndStr = endStream
			sc.contHdrRaw = append([]byte(nil), raw...)
			sc.logRx(raw, nil, false)
			return false
		}
		return sc.processCompleteHeaders(hdr.StreamID, raw, frag, endStream)

	case FrameContinuation:
		sc.srv.contCount.Add(1)
		if sc.contSID == 0 || hdr.StreamID != sc.contSID {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeProtocolError, core.Tr("非预期的 CONTINUATION 帧", "Unexpected CONTINUATION frame"))
			return true
		}
		sc.contBuf = append(sc.contBuf, fr.Payload...)
		if hdr.Flags&FlagEndHeaders == 0 {
			sc.logRx(raw, nil, false)
			return false
		}
		sid := sc.contSID
		block := sc.contBuf
		endStream := sc.contEndStr
		sc.contSID = 0
		sc.contBuf = nil
		sc.contHdrRaw = nil
		return sc.processCompleteHeaders(sid, raw, block, endStream)

	case FrameData:
		if hdr.StreamID == 0 {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeProtocolError, "DATA streamId == 0")
			return true
		}
		data, _, err := DecodeDataPayload(hdr.Flags, fr.Payload)
		if err != nil {
			sc.logRx(raw, nil, true)
			sc.sendGoAway(ErrCodeProtocolError, err.Error())
			return true
		}
		sc.logRx(raw, nil, false)
		endStream := hdr.Flags&FlagEndStream != 0
		payloadLen := uint32(len(fr.Payload))

		sc.mu.Lock()
		st, ok := sc.streams[hdr.StreamID]
		if !ok || (st.state != "open" && st.state != "half-closed (local)") {
			sc.mu.Unlock()
			sc.sendRSTStream(hdr.StreamID, ErrCodeStreamClosed)
			return false
		}
		if payloadLen > 0 {
			sc.connRecvWin -= int64(payloadLen)
			st.recvWin -= int64(payloadLen)
		}
		st.body = append(st.body, data...)
		st.rxBytes += len(data)
		dispatch := false
		if endStream {
			if st.state == "open" {
				st.state = "half-closed (remote)"
			}
			st.reqDone = true
			dispatch = true
		}
		sc.srv.recordStream(sc.id, sc.peer, st)
		sc.mu.Unlock()

		// Replenish connection + stream flow-control windows promptly.
		if payloadLen > 0 {
			sc.mu.Lock()
			sc.connRecvWin += int64(payloadLen)
			if st.state == "open" {
				st.recvWin += int64(payloadLen)
			}
			sc.mu.Unlock()
			_ = sc.writeRawFrame(EncodeFrame(FrameWindowUpdate, 0, 0, EncodeWindowUpdatePayload(payloadLen)), nil)
			if !endStream {
				_ = sc.writeRawFrame(EncodeFrame(FrameWindowUpdate, 0, hdr.StreamID, EncodeWindowUpdatePayload(payloadLen)), nil)
			}
		}
		if dispatch {
			sc.launchRequest(st)
		}
		return false

	default:
		// RFC 9113 §5.5: ignore unknown extension frames outside field blocks.
		sc.logRx(raw, nil, false)
		return false
	}
}

func (sc *serverConn) processCompleteHeaders(streamID uint32, raw []byte, block []byte, endStream bool) bool {
	headers, err := sc.hpackDec.Decode(block)
	if err != nil {
		sc.logRx(raw, nil, true)
		sc.sendGoAway(ErrCodeCompressionError, err.Error())
		return true
	}
	sc.logRx(raw, headers, false)

	sc.mu.Lock()
	st, exists := sc.streams[streamID]
	if !exists {
		if streamID <= sc.lastPeerSID {
			sc.mu.Unlock()
			sc.sendGoAway(ErrCodeProtocolError, core.Tr("流 ID 未严格递增", "Stream ID not strictly increasing"))
			return true
		}
		if sc.draining {
			sc.mu.Unlock()
			sc.sendRSTStream(streamID, ErrCodeRefusedStream)
			return false
		}
		if err := ValidateHeaderFields(headers, true); err != nil {
			sc.mu.Unlock()
			sc.sendRSTStream(streamID, ErrCodeProtocolError)
			return false
		}
		if sc.localSet.MaxConcurrentStreams > 0 && uint32(sc.srv.activeStreams.Load()) >= sc.localSet.MaxConcurrentStreams {
			sc.mu.Unlock()
			sc.sendRSTStream(streamID, ErrCodeRefusedStream)
			return false
		}
		sc.lastPeerSID = streamID
		st = &serverStream{
			id:        streamID,
			state:     "open",
			headers:   headers,
			sendWin:   int64(sc.peerSet.InitialWindowSize),
			recvWin:   int64(sc.localSet.InitialWindowSize),
			hdrDone:   true,
			method:    findHeader(headers, ":method"),
			path:      findHeader(headers, ":path"),
			authority: findHeader(headers, ":authority"),
			scheme:    findHeader(headers, ":scheme"),
		}
		if endStream {
			st.state = "half-closed (remote)"
			st.reqDone = true
		}
		sc.streams[streamID] = st
		sc.srv.activeStreams.Add(1)
		sc.srv.totalStreams.Add(1)
		sc.srv.recordStream(sc.id, sc.peer, st)
		sc.mu.Unlock()
		if endStream {
			sc.launchRequest(st)
		}
		return false
	}

	// Trailing headers on an already-open stream.
	if endStream {
		st.state = "half-closed (remote)"
		st.reqDone = true
		sc.srv.recordStream(sc.id, sc.peer, st)
		sc.mu.Unlock()
		sc.launchRequest(st)
		return false
	}
	sc.mu.Unlock()
	sc.sendRSTStream(streamID, ErrCodeProtocolError)
	return false
}

func (sc *serverConn) launchRequest(st *serverStream) {
	sc.reqWG.Add(1)
	go func() {
		defer sc.reqWG.Done()
		sc.handleRequest(st)
	}()
}

func (sc *serverConn) handleRequest(st *serverStream) {
	if sc.isClosed() || st.reset {
		return
	}
	method := strings.ToUpper(st.method)
	pathOnly := st.path
	if idx := strings.IndexByte(pathOnly, '?'); idx >= 0 {
		pathOnly = pathOnly[:idx]
	}

	// Governance: disabled ops.
	if sc.srv.gov.IsOpDisabled(method) {
		sc.sendRSTStream(st.id, ErrCodeRefusedStream)
		return
	}
	// Governance: global delay.
	if d := sc.srv.gov.ResponseDelay(); d > 0 {
		select {
		case <-time.After(d):
		case <-sc.stopCh:
			return
		}
	}
	// Governance: fault injection rules.
	if fo, hit := sc.srv.gov.MatchFault(method, pathOnly); hit {
		sc.srv.emitData(true)
		switch fo.Action {
		case core.FaultDrop:
			sc.srv.gov.IncDropped()
			sc.srv.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入 drop: sid=%d %s %s", "Fault injection drop: sid=%d %s %s"), st.id, method, pathOnly), true)
			return
		case core.FaultDelay:
			select {
			case <-time.After(fo.Delay):
			case <-sc.stopCh:
				return
			}
		case core.FaultErrorCode:
			code := parseErrorCode(fo.ErrorCode, ErrCodeRefusedStream)
			sc.srv.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入 RST_STREAM %s: sid=%d %s %s", "Fault injection RST_STREAM %s: sid=%d %s %s"), ErrorCodeText(code), st.id, method, pathOnly), true)
			sc.sendRSTStream(st.id, code)
			return
		case core.FaultDisconnect:
			code := parseErrorCode(fo.ErrorCode, ErrCodeInternalError)
			sc.srv.logSys("FAULT", fmt.Sprintf(core.Tr("故障注入 GOAWAY %s: %s %s", "Fault injection GOAWAY %s: %s %s"), ErrorCodeText(code), method, pathOnly), true)
			sc.sendGoAway(code, "fault injection disconnect")
			sc.closeNow()
			return
		case core.FaultTruncate:
			hdrs := []HeaderField{{Name: ":status", Value: "200"}, {Name: "content-type", Value: "text/plain"}}
			sc.mu.Lock()
			blk := sc.hpackEnc.Encode(hdrs)
			sc.mu.Unlock()
			raw := EncodeFrame(FrameHeaders, FlagEndHeaders|FlagEndStream, st.id, blk)
			trunc := core.ApplyFrameFault(core.FaultTruncate, raw)
			_ = sc.writeRawFrame(trunc, nil)
			sc.closeNow()
			return
		case core.FaultCorruptChecksum:
			hdrs := []HeaderField{{Name: ":status", Value: "200"}, {Name: "content-type", Value: "text/plain"}}
			sc.mu.Lock()
			blk := sc.hpackEnc.Encode(hdrs)
			sc.mu.Unlock()
			raw := EncodeFrame(FrameHeaders, FlagEndHeaders|FlagEndStream, st.id, blk)
			corrupt := core.ApplyFrameFault(core.FaultCorruptChecksum, raw)
			_ = sc.writeRawFrame(corrupt, nil)
			return
		}
	}

	statusCode, respHeaders, body := sc.srv.routeRequest(method, st.path, pathOnly, st.headers, st.body, sc.localSet)
	if sc.isClosed() || st.reset {
		return
	}
	sc.sendResponse(st, statusCode, respHeaders, body, method == "HEAD")
}

func (sc *serverConn) sendResponse(st *serverStream, statusCode int, extraHeaders []HeaderKV, body []byte, isHead bool) {
	statusStr := strconv.Itoa(statusCode)
	hdrs := make([]HeaderField, 0, len(extraHeaders)+4)
	hdrs = append(hdrs, HeaderField{Name: ":status", Value: statusStr})
	hdrs = append(hdrs, HeaderField{Name: "server", Value: "ProtoSim-HTTP/2"})
	hasCL := false
	for _, h := range extraHeaders {
		k := strings.ToLower(strings.TrimSpace(h.Key))
		if k == "" || strings.HasPrefix(k, ":") {
			continue
		}
		if k == "content-length" {
			hasCL = true
		}
		hdrs = append(hdrs, HeaderField{Name: k, Value: h.Value})
	}
	if !hasCL && !isHead {
		hdrs = append(hdrs, HeaderField{Name: "content-length", Value: strconv.Itoa(len(body))})
	}
	sendBody := body
	if isHead {
		sendBody = nil
	}
	endOnHeaders := len(sendBody) == 0

	// Serialize HPACK encode + HEADERS/CONTINUATION frame emission under writeMu so
	// dynamic table updates arrive on the wire in exact encoding order and header blocks
	// remain strictly contiguous (RFC 9113 §4.3).
	sc.writeMu.Lock()
	sc.mu.Lock()
	if sc.closed || st.reset {
		sc.mu.Unlock()
		sc.writeMu.Unlock()
		return
	}
	block := sc.hpackEnc.Encode(hdrs)
	maxFS := sc.peerSet.MaxFrameSize
	st.status = statusStr
	sc.mu.Unlock()

	hdrFrames := SplitHeaderBlockFrames(st.id, block, maxFS, endOnHeaders)
	for i, f := range hdrFrames {
		_ = sc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, werr := sc.conn.Write(f)
		_ = sc.conn.SetWriteDeadline(time.Time{})
		if werr != nil {
			sc.writeMu.Unlock()
			return
		}
		if i > 0 {
			sc.srv.contCount.Add(1)
		}
		var logHdrs []HeaderField
		if i == 0 {
			logHdrs = hdrs
		}
		sum, fc, fields, isErr := DescribeHTTP2FrameWithHeaders(f, logHdrs)
		sc.srv.gov.IncTx(len(f))
		sc.srv.gov.TouchConn(sc.id, 0, len(f), isErr)
		sc.srv.gov.SetLastSummary("TX " + sum)
		sc.srv.logFrame(core.DirTX, sc.peer, fc, sum, f, fields, isErr)
	}
	sc.writeMu.Unlock()

	if !endOnHeaders {
		rem := sendBody
		for len(rem) > 0 {
			sc.mu.Lock()
			for !sc.closed && !st.reset && (sc.connSendWin <= 0 || st.sendWin <= 0) {
				sc.winCond.Wait()
			}
			if sc.closed || st.reset {
				sc.mu.Unlock()
				return
			}
			chunk := int64(len(rem))
			if m := int64(sc.peerSet.MaxFrameSize); chunk > m {
				chunk = m
			}
			if chunk > sc.connSendWin {
				chunk = sc.connSendWin
			}
			if chunk > st.sendWin {
				chunk = st.sendWin
			}
			sc.connSendWin -= chunk
			st.sendWin -= chunk
			sc.mu.Unlock()

			part := rem[:chunk]
			rem = rem[chunk:]
			flags := uint8(0)
			if len(rem) == 0 {
				flags = FlagEndStream
			}
			if err := sc.writeRawFrame(EncodeFrame(FrameData, flags, st.id, part), nil); err != nil {
				return
			}
			sc.mu.Lock()
			st.txBytes += len(part)
			sc.mu.Unlock()
		}
	}

	sc.mu.Lock()
	if st.state != "closed" {
		sc.srv.activeStreams.Add(-1)
	}
	st.state = "closed"
	st.status = statusStr
	sc.srv.recordStream(sc.id, sc.peer, st)
	sc.mu.Unlock()
	sc.srv.emitData(false)
}

func (s *Server) routeRequest(method, rawPath, pathOnly string, reqHdrs []HeaderField, body []byte, localSet PeerSettings) (int, []HeaderKV, []byte) {
	cfg := s.GetConfig()

	// 1. Configurable custom routes.
	for _, r := range cfg.Routes {
		if !r.Enabled {
			continue
		}
		if r.Method != "*" && r.Method != method {
			continue
		}
		if matchRoutePath(r.Path, pathOnly) {
			if r.DelayMs > 0 {
				time.Sleep(time.Duration(r.DelayMs) * time.Millisecond)
			}
			hdrs := append([]HeaderKV{{Key: "content-type", Value: r.ContentType}}, r.Headers...)
			return r.StatusCode, hdrs, []byte(r.Body)
		}
	}

	// 2. Built-in routes.
	switch {
	case pathOnly == "/" || pathOnly == "/index.html":
		payload, _ := json.MarshalIndent(map[string]any{
			"service":  "ProtoSim HTTP/2 Server",
			"protocol": "HTTP/2 (RFC 9113 / HPACK RFC 7541)",
			"mode":     ternary(cfg.UseTLS, "h2 (TLS+ALPN)", "h2c (Prior Knowledge)"),
			"routes":   []string{"/", "/api/status", "/api/echo", "/api/items", "/api/hello"},
		}, "", "  ")
		return 200, []HeaderKV{{Key: "content-type", Value: "application/json; charset=utf-8"}}, payload

	case pathOnly == "/api/status":
		st, _ := s.gov.Snapshot(false)
		payload, _ := json.MarshalIndent(map[string]any{
			"stats":         st,
			"activeStreams": s.activeStreams.Load(),
			"totalStreams":  s.totalStreams.Load(),
			"settings":      localSet,
			"useTls":        cfg.UseTLS,
		}, "", "  ")
		return 200, []HeaderKV{{Key: "content-type", Value: "application/json; charset=utf-8"}}, payload

	case pathOnly == "/api/echo":
		hdrMap := make(map[string]string, len(reqHdrs))
		for _, h := range reqHdrs {
			hdrMap[h.Name] = h.Value
		}
		payload, _ := json.MarshalIndent(map[string]any{
			"method":  method,
			"path":    rawPath,
			"headers": hdrMap,
			"body":    string(body),
			"bodyLen": len(body),
		}, "", "  ")
		return 200, []HeaderKV{{Key: "content-type", Value: "application/json; charset=utf-8"}}, payload

	case pathOnly == "/api/items" || strings.HasPrefix(pathOnly, "/api/items/"):
		return s.handleItems(method, pathOnly, body)
	}

	// 3. Optional static file directory.
	if strings.TrimSpace(cfg.StaticDir) != "" && (method == "GET" || method == "HEAD") {
		if data, ct, ok := readStaticFile(cfg.StaticDir, pathOnly); ok {
			return 200, []HeaderKV{{Key: "content-type", Value: ct}}, data
		}
	}

	payload, _ := json.Marshal(map[string]any{"error": "Not Found", "path": rawPath})
	return 404, []HeaderKV{{Key: "content-type", Value: "application/json; charset=utf-8"}}, payload
}

func (s *Server) handleItems(method, pathOnly string, body []byte) (int, []HeaderKV, []byte) {
	jsonHdr := []HeaderKV{{Key: "content-type", Value: "application/json; charset=utf-8"}}
	id := ""
	if strings.HasPrefix(pathOnly, "/api/items/") {
		id = strings.TrimPrefix(pathOnly, "/api/items/")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	switch method {
	case "GET", "HEAD":
		if id != "" {
			it, ok := s.items[id]
			if !ok {
				b, _ := json.Marshal(map[string]string{"error": "item not found"})
				return 404, jsonHdr, b
			}
			b, _ := json.Marshal(it)
			return 200, jsonHdr, b
		}
		list := make([]StoreItem, 0, len(s.items))
		for _, it := range s.items {
			list = append(list, it)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
		b, _ := json.Marshal(list)
		return 200, jsonHdr, b

	case "POST":
		var in StoreItem
		_ = json.Unmarshal(body, &in)
		if in.ID == "" {
			in.ID = strconv.FormatUint(s.nextItemSeq.Add(1), 10)
		}
		if in.Name == "" {
			in.Name = "Item-" + in.ID
		}
		in.UpdatedAt = time.Now().Format("2006-01-02 15:04:05")
		s.items[in.ID] = in
		b, _ := json.Marshal(in)
		return 201, jsonHdr, b

	case "PUT":
		if id == "" {
			b, _ := json.Marshal(map[string]string{"error": "missing item id"})
			return 400, jsonHdr, b
		}
		var in StoreItem
		_ = json.Unmarshal(body, &in)
		in.ID = id
		in.UpdatedAt = time.Now().Format("2006-01-02 15:04:05")
		s.items[id] = in
		b, _ := json.Marshal(in)
		return 200, jsonHdr, b

	case "DELETE":
		if id == "" {
			b, _ := json.Marshal(map[string]string{"error": "missing item id"})
			return 400, jsonHdr, b
		}
		delete(s.items, id)
		b, _ := json.Marshal(map[string]any{"deleted": id})
		return 200, jsonHdr, b

	default:
		b, _ := json.Marshal(map[string]string{"error": "method not allowed"})
		return 405, jsonHdr, b
	}
}

func matchRoutePath(pattern, path string) bool {
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(path, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == path
}

func readStaticFile(root, urlPath string) ([]byte, string, bool) {
	rel := strings.TrimPrefix(strings.ReplaceAll(urlPath, "\\", "/"), "/")
	if rel == "" {
		rel = "index.html"
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." || strings.ContainsRune(seg, 0) {
			return nil, "", false
		}
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, "", false
	}
	target, err := filepath.Abs(filepath.Join(absRoot, filepath.FromSlash(rel)))
	if err != nil {
		return nil, "", false
	}
	r, err := filepath.Rel(absRoot, target)
	if err != nil || strings.HasPrefix(r, "..") {
		return nil, "", false
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return nil, "", false
	}
	ct := mime.TypeByExtension(filepath.Ext(target))
	if ct == "" {
		ct = "application/octet-stream"
	}
	return data, ct, true
}

func parseErrorCode(s string, fallback uint32) uint32 {
	t := strings.TrimSpace(strings.ToUpper(s))
	if t == "" {
		return fallback
	}
	switch t {
	case "NO_ERROR":
		return ErrCodeNoError
	case "PROTOCOL_ERROR":
		return ErrCodeProtocolError
	case "INTERNAL_ERROR":
		return ErrCodeInternalError
	case "FLOW_CONTROL_ERROR":
		return ErrCodeFlowControlError
	case "SETTINGS_TIMEOUT":
		return ErrCodeSettingsTimeout
	case "STREAM_CLOSED":
		return ErrCodeStreamClosed
	case "FRAME_SIZE_ERROR":
		return ErrCodeFrameSizeError
	case "REFUSED_STREAM":
		return ErrCodeRefusedStream
	case "CANCEL":
		return ErrCodeCancel
	case "COMPRESSION_ERROR":
		return ErrCodeCompressionError
	case "CONNECT_ERROR":
		return ErrCodeConnectError
	case "ENHANCE_YOUR_CALM":
		return ErrCodeEnhanceYourCalm
	case "INADEQUATE_SECURITY":
		return ErrCodeInadequateSecurity
	case "HTTP_1_1_REQUIRED":
		return ErrCodeHTTP11Required
	}
	if strings.HasPrefix(t, "0X") {
		if v, err := strconv.ParseUint(t[2:], 16, 32); err == nil {
			return uint32(v)
		}
	}
	if v, err := strconv.ParseUint(t, 10, 32); err == nil {
		return uint32(v)
	}
	return fallback
}

func (s *Server) recordStream(connID, peer string, st *serverStream) {
	rec := StreamRecord{
		ConnID:    connID,
		Peer:      peer,
		StreamID:  st.id,
		State:     st.state,
		Method:    st.method,
		Path:      st.path,
		Status:    st.status,
		RxBytes:   st.rxBytes,
		TxBytes:   st.txBytes,
		Error:     st.errText,
		UpdatedAt: time.Now().Format("15:04:05.000"),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.streams {
		if s.streams[i].ConnID == connID && s.streams[i].StreamID == st.id {
			s.streams[i] = rec
			return
		}
	}
	s.streams = append([]StreamRecord{rec}, s.streams...)
	if len(s.streams) > maxServerStreamsHistory {
		s.streams = s.streams[:maxServerStreamsHistory]
	}
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(false)
	s.mu.RLock()
	streams := make([]StreamRecord, len(s.streams))
	copy(streams, s.streams)
	items := make([]StoreItem, 0, len(s.items))
	for _, it := range s.items {
		items = append(items, it)
	}
	listenAddr := s.ListenAddr()
	certPath := s.certPath
	running := s.running
	s.mu.RUnlock()
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })

	stats := map[string]any{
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
		"activeStreams": s.activeStreams.Load(),
		"totalStreams":  s.totalStreams.Load(),
		"pingCount":     s.pingCount.Load(),
		"rstCount":      s.rstCount.Load(),
		"goawayCount":   s.goawayCount.Load(),
		"winUpdateCnt":  s.winUpdateCnt.Load(),
		"contCount":     s.contCount.Load(),
	}
	return map[string]any{
		"running":    running,
		"listenAddr": listenAddr,
		"certPath":   certPath,
		"config":     s.GetConfig(),
		"stats":      stats,
		"conns":      conns,
		"streams":    streams,
		"items":      items,
	}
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

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    formatHexCompact(raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force {
		prev := s.lastEmitAt.Load()
		if now-prev < 120 {
			return
		}
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("http2:data", s.SnapshotMap())
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
