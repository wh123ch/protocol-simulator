package onvif

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type trackedHTTPConn struct {
	id     string
	remote string
	conn   net.Conn
	isTLS  bool
	closed atomic.Bool
}

type pullSubscription struct {
	id         string
	createdAt  time.Time
	termTime   time.Time
	queue      []EventItem
	pulled     uint64
	notifyCh   chan struct{}
}

// Server simulates an ONVIF Profile S/T IPC/NVR device over HTTP/HTTPS + optional WS-Discovery UDP 3702.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	listenAddr string
	tlsAddr    string
	certPath   string
	ln         net.Listener
	tlsLn      net.Listener
	httpSrv    *http.Server
	tlsSrv     *http.Server
	disc       discoveryResponder
	conns      map[net.Conn]*trackedHTTPConn
	connSeq    atomic.Uint64
	stopCh     chan struct{}
	wg         sync.WaitGroup

	// Security nonce replay cache.
	nonceMu    sync.Mutex
	nonceCache map[string]time.Time

	// Simulated PTZ state & presets.
	ptzMu        sync.RWMutex
	ptz          PTZStateView
	ptzStopAt    time.Time
	presets      []PresetView
	presetSeq    int

	// Simulated PullPoint events & subscriptions.
	evMu      sync.Mutex
	subSeq    uint64
	evSeq     uint64
	subs      map[string]*pullSubscription
	recentEvs []EventItem

	// Runtime counters.
	soapReqs        atomic.Uint64
	soapFaults      atomic.Uint64
	authFails       atomic.Uint64
	snapshots       atomic.Uint64
	eventsGenerated atomic.Uint64
}

// NewServer constructs a stopped ONVIF simulator server.
func NewServer(host core.Host) *Server {
	def := DefaultServerConfig()
	s := &Server{
		host:       host,
		gov:        core.NewServerGov(def.Governance),
		cfg:        def,
		conns:      make(map[net.Conn]*trackedHTTPConn),
		nonceCache: make(map[string]time.Time),
		subs:       make(map[string]*pullSubscription),
		ptz: PTZStateView{
			Pan:        0,
			Tilt:       0,
			Zoom:       0,
			MoveStatus: "IDLE",
			UtcTime:    time.Now().UTC().Format(time.RFC3339),
		},
		presets: []PresetView{
			{Token: "Preset_1", Name: "Home", Pan: 0, Tilt: 0, Zoom: 0},
			{Token: "Preset_2", Name: "Door", Pan: -0.45, Tilt: 0.15, Zoom: 0.35},
			{Token: "Preset_3", Name: "Gate", Pan: 0.60, Tilt: -0.10, Zoom: 0.60},
		},
		presetSeq: 3,
	}
	return s
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Users = append([]AuthUser(nil), s.cfg.Users...)
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.gov.SetConfig(cfg.Governance)
	s.emitSnapshot()
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	ng := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(ng)
	s.mu.Lock()
	s.cfg.Governance = ng
	s.mu.Unlock()
	s.emitSnapshot()
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.soapReqs.Store(0)
	s.soapFaults.Store(0)
	s.authFails.Store(0)
	s.snapshots.Store(0)
	s.eventsGenerated.Store(0)
	s.emitSnapshot()
}

func (s *Server) DisconnectConn(id string) error {
	err := s.gov.DisconnectConn(id)
	s.emitSnapshot()
	return err
}

func (s *Server) logFrame(entry core.FrameLog) {
	if s.host != nil {
		s.host.Log(entry)
	}
}

func (s *Server) logSys(fc, peer, summary string, isErr bool) {
	s.logFrame(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) emitSnapshot() {
	if s.host != nil {
		s.host.Emit("onvif:data", s.SnapshotMap())
	}
}

// Start binds HTTP (or HTTPS) listener, optional secondary HTTPS listener, and optional WS-Discovery UDP socket.
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("ONVIF 服务端已在运行中", "ONVIF server is already running"))
	}
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.conns = make(map[net.Conn]*trackedHTTPConn)
	s.stopCh = make(chan struct{})
	s.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	certDir := ""
	if s.host != nil && s.host.ConfigDir() != "" {
		certDir = filepath.Join(s.host.ConfigDir(), CertsDirName)
	}

	var ln net.Listener
	var tlsLn net.Listener
	var certPath string
	var err error

	if cfg.Transport == TransportHTTPS {
		tcfg, cp, terr := loadOrCreateServerTLS(certDir, cfg.CertFile, cfg.KeyFile, cfg.Host)
		if terr != nil {
			return terr
		}
		certPath = cp
		ln, err = tls.Listen("tcp", addr, tcfg)
		if err != nil {
			return fmt.Errorf(core.Tr("ONVIF HTTPS 监听失败 (%s): %w", "ONVIF HTTPS listen failed (%s): %w"), addr, err)
		}
	} else {
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf(core.Tr("ONVIF HTTP 监听失败 (%s): %w", "ONVIF HTTP listen failed (%s): %w"), addr, err)
		}
		if cfg.TLSEnabled && cfg.TLSPort > 0 && cfg.TLSPort != cfg.Port {
			tcfg, cp, terr := loadOrCreateServerTLS(certDir, cfg.CertFile, cfg.KeyFile, cfg.Host)
			if terr != nil {
				_ = ln.Close()
				return terr
			}
			certPath = cp
			taddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.TLSPort))
			tlsLn, err = tls.Listen("tcp", taddr, tcfg)
			if err != nil {
				_ = ln.Close()
				return fmt.Errorf(core.Tr("ONVIF 副 HTTPS 监听失败 (%s): %w", "ONVIF secondary HTTPS listen failed (%s): %w"), taddr, err)
			}
		}
	}

	primarySrv := s.newHTTPServer(cfg.Transport == TransportHTTPS)
	var secondarySrv *http.Server
	if tlsLn != nil {
		secondarySrv = s.newHTTPServer(true)
	}

	s.mu.Lock()
	s.running = true
	s.ln = ln
	s.tlsLn = tlsLn
	s.httpSrv = primarySrv
	s.tlsSrv = secondarySrv
	s.listenAddr = ln.Addr().String()
	s.tlsAddr = ""
	if tlsLn != nil {
		s.tlsAddr = tlsLn.Addr().String()
	} else if cfg.Transport == TransportHTTPS {
		s.tlsAddr = ln.Addr().String()
	}
	s.certPath = certPath
	s.gov.MarkStarted()
	s.mu.Unlock()

	if cfg.EnableDiscovery {
		xaddrFn := func(peerIP string) string {
			return s.deviceServiceXAddr(peerIP, cfg)
		}
		if derr := s.disc.start(cfg, xaddrFn, s.logFrame, &s.wg); derr != nil {
			s.logSys("WSD:ERR", "", derr.Error(), true)
		}
	}

	s.wg.Add(2)
	go s.serveHTTP(primarySrv, ln)
	go s.backgroundLoop()
	if secondarySrv != nil && tlsLn != nil {
		s.wg.Add(1)
		go s.serveHTTP(secondarySrv, tlsLn)
	}

	scheme := strings.ToUpper(cfg.Transport)
	s.logSys("START", s.listenAddr, fmt.Sprintf(core.Tr("ONVIF 服务端已启动 (%s %s)", "ONVIF server started (%s %s)"), scheme, s.listenAddr), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) serveHTTP(srv *http.Server, ln net.Listener) {
	defer s.wg.Done()
	err := srv.Serve(ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		s.logSys("ERR", ln.Addr().String(), err.Error(), true)
	}
}

func (s *Server) newHTTPServer(isTLS bool) *http.Server {
	return &http.Server{
		Handler:           http.HandlerFunc(s.handleHTTP),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ConnState: func(c net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				remote := c.RemoteAddr().String()
				if ok, reason := s.gov.CheckTCPAccept(remote); !ok {
					s.logSys("REJECT", remote, reason, true)
					_ = c.Close()
					return
				}
				id := fmt.Sprintf("onvif-%d", s.connSeq.Add(1))
				tc := &trackedHTTPConn{id: id, remote: remote, conn: c, isTLS: isTLS}
				s.mu.Lock()
				if !s.running {
					s.mu.Unlock()
					_ = c.Close()
					return
				}
				s.conns[c] = tc
				s.mu.Unlock()
				label := "HTTP/SOAP"
				if isTLS {
					label = "HTTPS/SOAP"
				}
				s.gov.RegisterConn(id, remote, label, func() { _ = c.Close() })
				s.logSys("CONNECT", remote, fmt.Sprintf(core.Tr("客户端已连接 %s (%s)", "Client connected %s (%s)"), remote, label), false)
				s.emitSnapshot()
			case http.StateClosed, http.StateHijacked:
				s.markConnClosed(c)
			}
		},
	}
}

func (s *Server) markConnClosed(c net.Conn) {
	s.mu.Lock()
	tc, ok := s.conns[c]
	if ok {
		delete(s.conns, c)
	}
	s.mu.Unlock()
	if !ok {
		return
	}
	s.gov.UnregisterConn(tc.id)
	if tc.closed.CompareAndSwap(false, true) {
		s.logSys("DISCONNECT", tc.remote, fmt.Sprintf(core.Tr("客户端已断开 %s", "Client disconnected %s"), tc.remote), false)
		s.emitSnapshot()
	}
}

// Stop closes HTTP/HTTPS listeners, discovery UDP socket, and every tracked connection cleanly within <2s.
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	cfg := s.cfg
	ln, tlsLn := s.ln, s.tlsLn
	httpSrv, tlsSrv := s.httpSrv, s.tlsSrv
	stopCh := s.stopCh
	s.ln, s.tlsLn = nil, nil
	s.httpSrv, s.tlsSrv = nil, nil
	s.stopCh = nil
	toClose := make([]*trackedHTTPConn, 0, len(s.conns))
	for _, tc := range s.conns {
		toClose = append(toClose, tc)
	}
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	s.disc.stop(cfg, s.logFrame)
	if ln != nil {
		_ = ln.Close()
	}
	if tlsLn != nil {
		_ = tlsLn.Close()
	}
	for _, tc := range toClose {
		_ = tc.conn.Close()
		s.markConnClosed(tc.conn)
	}
	if httpSrv != nil {
		_ = httpSrv.Close()
	}
	if tlsSrv != nil {
		_ = tlsSrv.Close()
	}
	// Wake any PullMessages waiters immediately.
	s.evMu.Lock()
	for _, sub := range s.subs {
		select {
		case sub.notifyCh <- struct{}{}:
		default:
		}
	}
	s.evMu.Unlock()

	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", "", core.Tr("ONVIF 服务端已停止", "ONVIF server stopped"), false)
	s.emitSnapshot()
	return nil
}

func (s *Server) backgroundLoop() {
	defer s.wg.Done()
	ptzTick := time.NewTicker(100 * time.Millisecond)
	defer ptzTick.Stop()
	lastEv := time.Now()
	s.mu.RLock()
	stopCh := s.stopCh
	s.mu.RUnlock()
	for {
		select {
		case <-stopCh:
			return
		case now := <-ptzTick.C:
			s.stepPTZ(now)
			s.mu.RLock()
			intervalMs := s.cfg.EventIntervalMs
			s.mu.RUnlock()
			if intervalMs > 0 && now.Sub(lastEv) >= time.Duration(intervalMs)*time.Millisecond {
				lastEv = now
				s.evMu.Lock()
				hasSubs := len(s.subs) > 0
				s.evMu.Unlock()
				if hasSubs {
					s.EnqueueEvent("tns1:RuleEngine/CellMotionDetector/Motion", "VideoSource_1", now.Unix()%2 == 0, "Simulated motion detector tick")
				}
			}
		}
	}
}

func clampUnit(v, minV, maxV float64) float64 {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return math.Round(v*1000) / 1000
}

func (s *Server) stepPTZ(now time.Time) {
	s.ptzMu.Lock()
	defer s.ptzMu.Unlock()
	if s.ptz.MoveStatus != "MOVING" {
		return
	}
	if !s.ptzStopAt.IsZero() && now.After(s.ptzStopAt) {
		s.ptz.PanVel, s.ptz.TiltVel, s.ptz.ZoomVel = 0, 0, 0
		s.ptz.MoveStatus = "IDLE"
		s.ptzStopAt = time.Time{}
		s.ptz.UtcTime = now.UTC().Format(time.RFC3339)
		return
	}
	s.ptz.Pan = clampUnit(s.ptz.Pan+s.ptz.PanVel*0.1, -1, 1)
	s.ptz.Tilt = clampUnit(s.ptz.Tilt+s.ptz.TiltVel*0.1, -1, 1)
	s.ptz.Zoom = clampUnit(s.ptz.Zoom+s.ptz.ZoomVel*0.1, 0, 1)
	s.ptz.UtcTime = now.UTC().Format(time.RFC3339)
}

// EnqueueEvent appends an event to recent history and all active PullPoint subscriptions.
func (s *Server) EnqueueEvent(topic, source string, state bool, detail string) EventItem {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	s.evSeq++
	ev := EventItem{
		ID:      fmt.Sprintf("ev-%d", s.evSeq),
		UtcTime: time.Now().UTC().Format(time.RFC3339),
		Topic:   topic,
		Source:  source,
		State:   state,
		Detail:  detail,
	}
	s.eventsGenerated.Add(1)
	s.recentEvs = append(s.recentEvs, ev)
	if len(s.recentEvs) > 100 {
		s.recentEvs = s.recentEvs[len(s.recentEvs)-100:]
	}
	for _, sub := range s.subs {
		sub.queue = append(sub.queue, ev)
		if len(sub.queue) > 200 {
			sub.queue = sub.queue[len(sub.queue)-200:]
		}
		select {
		case sub.notifyCh <- struct{}{}:
		default:
		}
	}
	return ev
}

// SetPTZDirect updates simulated PTZ position directly (from server UI controls).
func (s *Server) SetPTZDirect(pan, tilt, zoom float64) PTZStateView {
	s.ptzMu.Lock()
	defer s.ptzMu.Unlock()
	s.ptz.Pan = clampUnit(pan, -1, 1)
	s.ptz.Tilt = clampUnit(tilt, -1, 1)
	s.ptz.Zoom = clampUnit(zoom, 0, 1)
	s.ptz.PanVel, s.ptz.TiltVel, s.ptz.ZoomVel = 0, 0, 0
	s.ptz.MoveStatus = "IDLE"
	s.ptz.UtcTime = time.Now().UTC().Format(time.RFC3339)
	return s.ptz
}

func (s *Server) SnapshotPreviewDataURL(profile string) string {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	s.ptzMu.RLock()
	ptz := s.ptz
	s.ptzMu.RUnlock()
	w, h := 320, 240
	if profile == "Profile_2" {
		w, h = 240, 180
	}
	pngBytes := GenerateSnapshotPNG(w, h, cfg.DeviceName, ptz.Pan, ptz.Tilt, ptz.Zoom, time.Now())
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes)
}

func (s *Server) deviceServiceXAddr(_ string, cfg ServerConfig) string {
	scheme := "http"
	port := cfg.Port
	if cfg.Transport == TransportHTTPS {
		scheme = "https"
	}
	host := cfg.Host
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	s.mu.RLock()
	la := s.listenAddr
	s.mu.RUnlock()
	if h, p, err := net.SplitHostPort(la); err == nil {
		if pn, perr := strconv.Atoi(p); perr == nil && pn > 0 {
			port = pn
		}
		if h != "" && h != "0.0.0.0" && h != "::" {
			host = h
		}
	}
	return fmt.Sprintf("%s://%s:%d%s", scheme, host, port, DeviceServicePath)
}

func (s *Server) baseURLForRequest(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		s.mu.RLock()
		host = s.listenAddr
		s.mu.RUnlock()
	}
	return scheme + "://" + host
}

func (s *Server) rtspBaseHost(r *http.Request, cfg ServerConfig) string {
	if cfg.RTSPHost != "" {
		return cfg.RTSPHost
	}
	h := r.Host
	if hp, _, err := net.SplitHostPort(r.Host); err == nil && hp != "" {
		h = hp
	}
	if h == "" || h == "0.0.0.0" || h == "::" {
		h = "127.0.0.1"
	}
	return h
}

func (s *Server) buildProfiles(r *http.Request, cfg ServerConfig) []ProfileView {
	base := s.baseURLForRequest(r)
	rh := s.rtspBaseHost(r, cfg)
	subW := cfg.VideoWidth / 2
	subH := cfg.VideoHeight / 2
	if subW < 320 {
		subW = 320
	}
	if subH < 180 {
		subH = 180
	}
	return []ProfileView{
		{
			Token:       "Profile_1",
			Name:        "MainStream",
			Encoding:    "H264",
			Width:       cfg.VideoWidth,
			Height:      cfg.VideoHeight,
			FPS:         cfg.VideoFPS,
			BitrateKbps: cfg.VideoBitrateKbps,
			StreamURI:   fmt.Sprintf("rtsp://%s:%d%s", rh, cfg.RTSPPort, cfg.RTSPPath),
			SnapshotURI: fmt.Sprintf("%s%s?profile=Profile_1", base, SnapshotPath),
		},
		{
			Token:       "Profile_2",
			Name:        "SubStream",
			Encoding:    "H264",
			Width:       subW,
			Height:      subH,
			FPS:         15,
			BitrateKbps: 512,
			StreamURI:   fmt.Sprintf("rtsp://%s:%d%s", rh, cfg.RTSPPort, cfg.SubRTSPPath),
			SnapshotURI: fmt.Sprintf("%s%s?profile=Profile_2", base, SnapshotPath),
		},
	}
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimRight(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}
	if path == SnapshotPath {
		s.handleSnapshot(w, r)
		return
	}
	service := ""
	subID := ""
	switch {
	case path == DeviceServicePath || path == "/onvif/Device":
		service = "Device"
	case path == MediaServicePath || path == "/onvif/Media":
		service = "Media"
	case path == PTZServicePath || path == "/onvif/PTZ":
		service = "PTZ"
	case path == EventServicePath || path == "/onvif/Events":
		service = "Events"
	case strings.HasPrefix(path, "/onvif/events/pullpoint/"):
		service = "Events"
		subID = strings.TrimPrefix(path, "/onvif/events/pullpoint/")
	default:
		http.NotFound(w, r)
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		s.writeSOAP(w, r, service, "Error", http.StatusBadRequest, BuildSOAPFault("s:Sender", "ter:InvalidArgVal", err.Error(), ""))
		return
	}
	_ = r.Body.Close()
	s.gov.IncRx(len(bodyBytes))
	s.soapReqs.Add(1)

	parsed, perr := ParseSOAPEnvelope(bodyBytes)
	hdrAction := ExtractHTTPAction(r.Header.Get("Content-Type"), r.Header.Get("SOAPAction"))
	if perr != nil {
		s.gov.IncError()
		s.soapFaults.Add(1)
		s.logFrame(core.FrameLog{
			Direction: core.DirRX,
			Peer:      r.RemoteAddr,
			FC:        "SOAP:INVALID",
			Summary:   fmt.Sprintf("%s XML parse error: %v", service, perr),
			RawHex:    formatRawHex(bodyBytes, 256),
			Fields:    DescribeSOAPFields(service, r.Method+" "+r.URL.RequestURI(), r.Header.Get("Content-Type"), 0, nil),
			IsError:   true,
		})
		s.writeSOAP(w, r, service, "Fault", http.StatusBadRequest, BuildSOAPFault("s:Sender", "ter:InvalidArgVal", "Malformed SOAP XML: "+perr.Error(), ""))
		return
	}
	if parsed.HeaderAction != "" {
		hdrAction = parsed.HeaderAction
	}
	action := NormalizeAction(parsed.BodyAction, hdrAction)
	s.gov.SetLastSummary(service + ":" + action)

	s.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      r.RemoteAddr,
		FC:        service + ":" + action,
		Summary:   fmt.Sprintf("%s %s ← %s", service, action, r.RemoteAddr),
		RawHex:    formatRawHex(bodyBytes, 256),
		Fields:    DescribeSOAPFields(service, r.Method+" "+r.URL.RequestURI(), r.Header.Get("Content-Type"), 0, parsed),
	})

	// Governance global delay.
	if d := s.gov.ResponseDelay(); d > 0 {
		s.sleepInterruptible(d)
	}
	// Disabled operations.
	if s.gov.IsOpDisabled(action) {
		s.soapFaults.Add(1)
		s.writeSOAP(w, r, service, action, http.StatusBadRequest, BuildSOAPFault("s:Receiver", "ter:ActionNotSupported", "Operation disabled by server governance: "+action, ""))
		return
	}
	// Fault injection rules.
	if outcome, hit := s.gov.MatchFault(action, r.RemoteAddr); hit {
		switch outcome.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logSys("FAULT:DROP", r.RemoteAddr, fmt.Sprintf(core.Tr("故障注入丢弃响应: %s", "Fault rule dropped response: %s"), action), true)
			s.hijackAndClose(w)
			return
		case core.FaultDisconnect:
			s.logSys("FAULT:DISC", r.RemoteAddr, fmt.Sprintf(core.Tr("故障注入断开连接: %s", "Fault rule disconnected: %s"), action), true)
			s.hijackAndClose(w)
			return
		case core.FaultDelay:
			if outcome.Delay > 0 {
				s.sleepInterruptible(outcome.Delay)
			}
		case core.FaultErrorCode:
			sub := outcome.ErrorCode
			if sub == "" {
				sub = "ter:OperationProhibited"
			}
			s.soapFaults.Add(1)
			s.writeSOAP(w, r, service, action, http.StatusBadRequest, BuildSOAPFault("s:Receiver", sub, "Fault injected for "+action, ""))
			return
		case core.FaultCorruptChecksum:
			bad := []byte("<s:Envelope><s:Body><corrupt")
			s.writeSOAP(w, r, service, action, http.StatusOK, bad)
			return
		case core.FaultTruncate:
			resp := BuildSOAPResponse(action, parsed.MessageID, fmt.Sprintf("<%sResponse/>", action))
			half := core.ApplyFrameFault(core.FaultTruncate, resp)
			s.writeTruncated(w, half)
			return
		}
	}

	// WS-Security check (GetSystemDateAndTime optionally bypasses per ONVIF Core Spec).
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	if cfg.AuthEnabled && !(action == "GetSystemDateAndTime" && cfg.AllowUnauthDateTime) {
		s.nonceMu.Lock()
		ok, reason := VerifyUsernameToken(parsed.WSSE, cfg.Users, time.Duration(cfg.ClockSkewSec)*time.Second, cfg.NonceReplayCheck, s.nonceCache, time.Now())
		s.nonceMu.Unlock()
		if !ok {
			s.authFails.Add(1)
			s.soapFaults.Add(1)
			s.gov.IncError()
			s.writeSOAP(w, r, service, action, http.StatusBadRequest, BuildSOAPFault("s:Sender", "ter:NotAuthorized", reason, ""))
			return
		}
	}

	statusCode, respXML := s.dispatchAction(r, service, action, subID, parsed, cfg)
	if statusCode >= 400 {
		s.soapFaults.Add(1)
		s.gov.IncError()
	}
	s.writeSOAP(w, r, service, action, statusCode, respXML)
}

func (s *Server) sleepInterruptible(d time.Duration) {
	s.mu.RLock()
	stopCh := s.stopCh
	s.mu.RUnlock()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-stopCh:
	}
}

func (s *Server) hijackAndClose(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if c, _, err := hj.Hijack(); err == nil {
			_ = c.Close()
			return
		}
	}
	w.WriteHeader(http.StatusInternalServerError)
}

func (s *Server) writeTruncated(w http.ResponseWriter, raw []byte) {
	if hj, ok := w.(http.Hijacker); ok {
		if c, buf, err := hj.Hijack(); err == nil {
			_, _ = buf.WriteString(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\n\r\n", len(raw)*2))
			_, _ = buf.Write(raw)
			_ = buf.Flush()
			_ = c.Close()
			return
		}
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) writeSOAP(w http.ResponseWriter, r *http.Request, service, action string, statusCode int, body []byte) {
	ct := "application/soap+xml; charset=utf-8"
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(statusCode)
	_, _ = w.Write(body)
	s.gov.IncTx(len(body))
	parsed, _ := ParseSOAPEnvelope(body)
	isErr := statusCode >= 400 || (parsed != nil && parsed.Fault != nil)
	s.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      r.RemoteAddr,
		FC:        service + ":" + action,
		Summary:   fmt.Sprintf("%s %s → %d (%d B)", service, action, statusCode, len(body)),
		RawHex:    formatRawHex(body, 256),
		Fields:    DescribeSOAPFields(service, fmt.Sprintf("HTTP/1.1 %d %s", statusCode, http.StatusText(statusCode)), ct, statusCode, parsed),
		IsError:   isErr,
	})
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	profile := r.URL.Query().Get("profile")
	if profile == "" {
		profile = "Profile_1"
	}
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	s.ptzMu.RLock()
	ptz := s.ptz
	s.ptzMu.RUnlock()

	s.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      r.RemoteAddr,
		FC:        "Snapshot:GET",
		Summary:   fmt.Sprintf("GET %s ← %s", r.URL.RequestURI(), r.RemoteAddr),
		Fields:    DescribeSnapshotFields(r.Method, r.URL.RequestURI(), 0, "", 0),
	})

	width, height := 320, 240
	if profile == "Profile_2" {
		width, height = 240, 180
	}
	pngBytes := GenerateSnapshotPNG(width, height, cfg.DeviceName, ptz.Pan, ptz.Tilt, ptz.Zoom, time.Now())
	s.snapshots.Add(1)
	s.gov.IncTx(len(pngBytes))
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(pngBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pngBytes)
	s.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      r.RemoteAddr,
		FC:        "Snapshot:PNG",
		Summary:   fmt.Sprintf("Snapshot 200 image/png (%d B, %s)", len(pngBytes), profile),
		RawHex:    formatRawHex(pngBytes[:minInt(24, len(pngBytes))], 24),
		Fields:    DescribeSnapshotFields(r.Method, r.URL.RequestURI(), http.StatusOK, "image/png", len(pngBytes)),
	})
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (s *Server) dispatchAction(r *http.Request, service, action, subID string, req *ParsedSOAP, cfg ServerConfig) (int, []byte) {
	base := s.baseURLForRequest(r)
	bn := req.BodyNode
	switch action {
	// ---- DeviceMgmt ----
	case "GetSystemDateAndTime":
		now := time.Now().UTC()
		loc := time.Now()
		body := fmt.Sprintf(
			`<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime>`+
				`<tt:DateTimeType>NTP</tt:DateTimeType><tt:DaylightSavings>false</tt:DaylightSavings>`+
				`<tt:TimeZone><tt:TZ>UTC0</tt:TZ></tt:TimeZone>`+
				`<tt:UTCDateTime><tt:Time><tt:Hour>%d</tt:Hour><tt:Minute>%d</tt:Minute><tt:Second>%d</tt:Second></tt:Time>`+
				`<tt:Date><tt:Year>%d</tt:Year><tt:Month>%d</tt:Month><tt:Day>%d</tt:Day></tt:Date></tt:UTCDateTime>`+
				`<tt:LocalDateTime><tt:Time><tt:Hour>%d</tt:Hour><tt:Minute>%d</tt:Minute><tt:Second>%d</tt:Second></tt:Time>`+
				`<tt:Date><tt:Year>%d</tt:Year><tt:Month>%d</tt:Month><tt:Day>%d</tt:Day></tt:Date></tt:LocalDateTime>`+
				`</tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>`,
			now.Hour(), now.Minute(), now.Second(), now.Year(), int(now.Month()), now.Day(),
			loc.Hour(), loc.Minute(), loc.Second(), loc.Year(), int(loc.Month()), loc.Day(),
		)
		return http.StatusOK, BuildSOAPResponse(ActionGetSystemDateAndTime, req.MessageID, body)

	case "GetDeviceInformation":
		body := fmt.Sprintf(
			`<tds:GetDeviceInformationResponse>`+
				`<tds:Manufacturer>%s</tds:Manufacturer><tds:Model>%s</tds:Model>`+
				`<tds:FirmwareVersion>%s</tds:FirmwareVersion><tds:SerialNumber>%s</tds:SerialNumber>`+
				`<tds:HardwareId>%s</tds:HardwareId>`+
				`</tds:GetDeviceInformationResponse>`,
			xmlEscape(cfg.Manufacturer), xmlEscape(cfg.Model),
			xmlEscape(cfg.FirmwareVersion), xmlEscape(cfg.SerialNumber), xmlEscape(cfg.HardwareID),
		)
		return http.StatusOK, BuildSOAPResponse(ActionGetDeviceInformation, req.MessageID, body)

	case "GetCapabilities":
		cat := "All"
		if bn != nil && bn.ChildText("Category") != "" {
			cat = bn.ChildText("Category")
		}
		var sb strings.Builder
		sb.WriteString(`<tds:GetCapabilitiesResponse><tds:Capabilities>`)
		if cat == "All" || cat == "Device" {
			sb.WriteString(fmt.Sprintf(`<tt:Device><tt:XAddr>%s%s</tt:XAddr><tt:System><tt:DiscoveryResolve>false</tt:DiscoveryResolve><tt:DiscoveryBye>true</tt:DiscoveryBye><tt:SupportedVersions><tt:Major>2</tt:Major><tt:Minor>6</tt:Minor></tt:SupportedVersions></tt:System></tt:Device>`, base, DeviceServicePath))
		}
		if cat == "All" || cat == "Events" {
			sb.WriteString(fmt.Sprintf(`<tt:Events><tt:XAddr>%s%s</tt:XAddr><tt:WSSubscriptionPolicySupport>false</tt:WSSubscriptionPolicySupport><tt:WSPullPointSupport>true</tt:WSPullPointSupport><tt:WSPausableSubscriptionManagerInterfaceSupport>false</tt:WSPausableSubscriptionManagerInterfaceSupport></tt:Events>`, base, EventServicePath))
		}
		if cat == "All" || cat == "Media" {
			sb.WriteString(fmt.Sprintf(`<tt:Media><tt:XAddr>%s%s</tt:XAddr><tt:StreamingCapabilities><tt:RTPMulticast>false</tt:RTPMulticast><tt:RTP_TCP>true</tt:RTP_TCP><tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP></tt:StreamingCapabilities></tt:Media>`, base, MediaServicePath))
		}
		if cat == "All" || cat == "PTZ" {
			sb.WriteString(fmt.Sprintf(`<tt:PTZ><tt:XAddr>%s%s</tt:XAddr></tt:PTZ>`, base, PTZServicePath))
		}
		sb.WriteString(`</tds:Capabilities></tds:GetCapabilitiesResponse>`)
		return http.StatusOK, BuildSOAPResponse(ActionGetCapabilities, req.MessageID, sb.String())

	case "GetServices":
		body := fmt.Sprintf(
			`<tds:GetServicesResponse>`+
				`<tds:Service><tds:Namespace>%s</tds:Namespace><tds:XAddr>%s%s</tds:XAddr><tds:Version><tt:Major>26</tt:Major><tt:Minor>12</tt:Minor></tds:Version></tds:Service>`+
				`<tds:Service><tds:Namespace>%s</tds:Namespace><tds:XAddr>%s%s</tds:XAddr><tds:Version><tt:Major>26</tt:Major><tt:Minor>12</tt:Minor></tds:Version></tds:Service>`+
				`<tds:Service><tds:Namespace>%s</tds:Namespace><tds:XAddr>%s%s</tds:XAddr><tds:Version><tt:Major>26</tt:Major><tt:Minor>12</tt:Minor></tds:Version></tds:Service>`+
				`<tds:Service><tds:Namespace>%s</tds:Namespace><tds:XAddr>%s%s</tds:XAddr><tds:Version><tt:Major>26</tt:Major><tt:Minor>12</tt:Minor></tds:Version></tds:Service>`+
				`</tds:GetServicesResponse>`,
			NSTDS, base, DeviceServicePath,
			NSTRT, base, MediaServicePath,
			NSTPTZ, base, PTZServicePath,
			NSTEV, base, EventServicePath,
		)
		return http.StatusOK, BuildSOAPResponse(ActionGetServices, req.MessageID, body)

	case "GetNetworkInterfaces":
		ip := s.rtspBaseHost(r, cfg)
		body := fmt.Sprintf(
			`<tds:GetNetworkInterfacesResponse><tds:NetworkInterfaces token="eth0">`+
				`<tt:Enabled>true</tt:Enabled>`+
				`<tt:Info><tt:Name>eth0</tt:Name><tt:HwAddress>02:50:53:49:4D:01</tt:HwAddress><tt:MTU>1500</tt:MTU></tt:Info>`+
				`<tt:Link><tt:AdminSettings><tt:AutoNegotiation>true</tt:AutoNegotiation><tt:Speed>1000</tt:Speed><tt:Duplex>Full</tt:Duplex></tt:AdminSettings>`+
				`<tt:OperSettings><tt:AutoNegotiation>true</tt:AutoNegotiation><tt:Speed>1000</tt:Speed><tt:Duplex>Full</tt:Duplex></tt:OperSettings><tt:InterfaceType>0</tt:InterfaceType></tt:Link>`+
				`<tt:IPv4><tt:Enabled>true</tt:Enabled><tt:Config><tt:Manual><tt:Address>%s</tt:Address><tt:PrefixLength>24</tt:PrefixLength></tt:Manual><tt:DHCP>false</tt:DHCP></tt:Config></tt:IPv4>`+
				`</tds:NetworkInterfaces></tds:GetNetworkInterfacesResponse>`,
			xmlEscape(ip),
		)
		return http.StatusOK, BuildSOAPResponse(ActionGetNetworkInterfaces, req.MessageID, body)

	case "SystemReboot":
		s.EnqueueEvent("tns1:Device/Trigger/Reboot", "System", true, "Simulated SystemReboot requested")
		s.logSys("REBOOT", r.RemoteAddr, core.Tr("收到 SystemReboot（已模拟触发重启事件，保持监听）", "Received SystemReboot (simulated event queued, listener kept alive)"), false)
		body := `<tds:SystemRebootResponse><tds:Message>Rebooting in 2 seconds (simulated).</tds:Message></tds:SystemRebootResponse>`
		return http.StatusOK, BuildSOAPResponse(ActionSystemReboot, req.MessageID, body)

	// ---- Media ----
	case "GetProfiles":
		profs := s.buildProfiles(r, cfg)
		var sb strings.Builder
		sb.WriteString(`<trt:GetProfilesResponse>`)
		for _, p := range profs {
			sb.WriteString(fmt.Sprintf(
				`<trt:Profiles token="%s" fixed="true"><tt:Name>%s</tt:Name>`+
					`<tt:VideoSourceConfiguration token="VSC_1"><tt:Name>VideoSourceCfg</tt:Name><tt:UseCount>2</tt:UseCount><tt:SourceToken>VideoSource_1</tt:SourceToken><tt:Bounds x="0" y="0" width="%d" height="%d"/></tt:VideoSourceConfiguration>`+
					`<tt:VideoEncoderConfiguration token="VEC_%s"><tt:Name>%sEncoder</tt:Name><tt:UseCount>1</tt:UseCount><tt:Encoding>%s</tt:Encoding>`+
					`<tt:Resolution><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height></tt:Resolution><tt:Quality>5</tt:Quality>`+
					`<tt:RateControl><tt:FrameRateLimit>%d</tt:FrameRateLimit><tt:EncodingInterval>1</tt:EncodingInterval><tt:BitrateLimit>%d</tt:BitrateLimit></tt:RateControl>`+
					`<tt:H264><tt:GovLength>%d</tt:GovLength><tt:H264Profile>Baseline</tt:H264Profile></tt:H264>`+
					`<tt:Multicast><tt:Address><tt:Type>IPv4</tt:Type><tt:IPv4Address>0.0.0.0</tt:IPv4Address></tt:Address><tt:Port>0</tt:Port><tt:TTL>0</tt:TTL><tt:AutoStart>false</tt:AutoStart></tt:Multicast>`+
					`<tt:SessionTimeout>PT60S</tt:SessionTimeout></tt:VideoEncoderConfiguration>`+
					`<tt:PTZConfiguration token="PTZCfg_1"><tt:Name>PTZCfg</tt:Name><tt:UseCount>2</tt:UseCount><tt:NodeToken>PTZNode_1</tt:NodeToken></tt:PTZConfiguration>`+
					`</trt:Profiles>`,
				xmlEscape(p.Token), xmlEscape(p.Name), cfg.VideoWidth, cfg.VideoHeight,
				xmlEscape(p.Token), xmlEscape(p.Name), xmlEscape(p.Encoding),
				p.Width, p.Height, p.FPS, p.BitrateKbps, p.FPS,
			))
		}
		sb.WriteString(`</trt:GetProfilesResponse>`)
		return http.StatusOK, BuildSOAPResponse(ActionGetProfiles, req.MessageID, sb.String())

	case "GetVideoSources":
		body := fmt.Sprintf(
			`<trt:GetVideoSourcesResponse><trt:VideoSources token="VideoSource_1">`+
				`<tt:Framerate>%d</tt:Framerate><tt:Resolution><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height></tt:Resolution>`+
				`</trt:VideoSources></trt:GetVideoSourcesResponse>`,
			cfg.VideoFPS, cfg.VideoWidth, cfg.VideoHeight,
		)
		return http.StatusOK, BuildSOAPResponse(ActionGetVideoSources, req.MessageID, body)

	case "GetVideoEncoderConfigurations":
		profs := s.buildProfiles(r, cfg)
		var sb strings.Builder
		sb.WriteString(`<trt:GetVideoEncoderConfigurationsResponse>`)
		for _, p := range profs {
			sb.WriteString(fmt.Sprintf(
				`<trt:Configurations token="VEC_%s"><tt:Name>%sEncoder</tt:Name><tt:UseCount>1</tt:UseCount><tt:Encoding>%s</tt:Encoding>`+
					`<tt:Resolution><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height></tt:Resolution><tt:Quality>5</tt:Quality>`+
					`<tt:RateControl><tt:FrameRateLimit>%d</tt:FrameRateLimit><tt:EncodingInterval>1</tt:EncodingInterval><tt:BitrateLimit>%d</tt:BitrateLimit></tt:RateControl>`+
					`<tt:H264><tt:GovLength>%d</tt:GovLength><tt:H264Profile>Baseline</tt:H264Profile></tt:H264>`+
					`<tt:Multicast><tt:Address><tt:Type>IPv4</tt:Type><tt:IPv4Address>0.0.0.0</tt:IPv4Address></tt:Address><tt:Port>0</tt:Port><tt:TTL>0</tt:TTL><tt:AutoStart>false</tt:AutoStart></tt:Multicast>`+
					`<tt:SessionTimeout>PT60S</tt:SessionTimeout></trt:Configurations>`,
				xmlEscape(p.Token), xmlEscape(p.Name), xmlEscape(p.Encoding),
				p.Width, p.Height, p.FPS, p.BitrateKbps, p.FPS,
			))
		}
		sb.WriteString(`</trt:GetVideoEncoderConfigurationsResponse>`)
		return http.StatusOK, BuildSOAPResponse(ActionGetVideoEncoderConfigurations, req.MessageID, sb.String())

	case "GetStreamUri":
		tok := "Profile_1"
		if bn != nil && bn.ChildText("ProfileToken") != "" {
			tok = bn.ChildText("ProfileToken")
		}
		profs := s.buildProfiles(r, cfg)
		uri := profs[0].StreamURI
		for _, p := range profs {
			if p.Token == tok {
				uri = p.StreamURI
				break
			}
		}
		body := fmt.Sprintf(
			`<trt:GetStreamUriResponse><trt:MediaUri>`+
				`<tt:Uri>%s</tt:Uri><tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>`+
				`<tt:InvalidAfterReboot>false</tt:InvalidAfterReboot><tt:Timeout>PT0S</tt:Timeout>`+
				`</trt:MediaUri></trt:GetStreamUriResponse>`,
			xmlEscape(uri),
		)
		return http.StatusOK, BuildSOAPResponse(ActionGetStreamUri, req.MessageID, body)

	case "GetSnapshotUri":
		tok := "Profile_1"
		if bn != nil && bn.ChildText("ProfileToken") != "" {
			tok = bn.ChildText("ProfileToken")
		}
		uri := fmt.Sprintf("%s%s?profile=%s", base, SnapshotPath, tok)
		body := fmt.Sprintf(
			`<trt:GetSnapshotUriResponse><trt:MediaUri>`+
				`<tt:Uri>%s</tt:Uri><tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>`+
				`<tt:InvalidAfterReboot>false</tt:InvalidAfterReboot><tt:Timeout>PT0S</tt:Timeout>`+
				`</trt:MediaUri></trt:GetSnapshotUriResponse>`,
			xmlEscape(uri),
		)
		return http.StatusOK, BuildSOAPResponse(ActionGetSnapshotUri, req.MessageID, body)

	// ---- PTZ ----
	case "GetStatus":
		s.ptzMu.RLock()
		st := s.ptz
		s.ptzMu.RUnlock()
		body := fmt.Sprintf(
			`<tptz:GetStatusResponse><tptz:PTZStatus>`+
				`<tt:Position><tt:PanTilt x="%.3f" y="%.3f" space="http://www.onvif.org/ver10/tptz/PanTiltSpaces/PositionGenericSpace"/>`+
				`<tt:Zoom x="%.3f" space="http://www.onvif.org/ver10/tptz/ZoomSpaces/PositionGenericSpace"/></tt:Position>`+
				`<tt:MoveStatus><tt:PanTilt>%s</tt:PanTilt><tt:Zoom>%s</tt:Zoom></tt:MoveStatus>`+
				`<tt:UtcTime>%s</tt:UtcTime>`+
				`</tptz:PTZStatus></tptz:GetStatusResponse>`,
			st.Pan, st.Tilt, st.Zoom, st.MoveStatus, st.MoveStatus, time.Now().UTC().Format(time.RFC3339),
		)
		return http.StatusOK, BuildSOAPResponse(ActionPTZGetStatus, req.MessageID, body)

	case "ContinuousMove":
		var pv, tv, zv float64
		if bn != nil {
			if vel := bn.Child("Velocity"); vel != nil {
				if pt := vel.Child("PanTilt"); pt != nil {
					pv, _ = strconv.ParseFloat(pt.Attr("x"), 64)
					tv, _ = strconv.ParseFloat(pt.Attr("y"), 64)
				}
				if z := vel.Child("Zoom"); z != nil {
					zv, _ = strconv.ParseFloat(z.Attr("x"), 64)
				}
			}
		}
		dur := 0 * time.Second
		if bn != nil && bn.ChildText("Timeout") != "" {
			dur = ParseISODuration(bn.ChildText("Timeout"), 5*time.Second)
		}
		s.ptzMu.Lock()
		s.ptz.PanVel = clampUnit(pv, -1, 1)
		s.ptz.TiltVel = clampUnit(tv, -1, 1)
		s.ptz.ZoomVel = clampUnit(zv, -1, 1)
		if pv != 0 || tv != 0 || zv != 0 {
			s.ptz.MoveStatus = "MOVING"
			if dur > 0 {
				s.ptzStopAt = time.Now().Add(dur)
			} else {
				s.ptzStopAt = time.Time{}
			}
		} else {
			s.ptz.MoveStatus = "IDLE"
			s.ptzStopAt = time.Time{}
		}
		s.ptz.UtcTime = time.Now().UTC().Format(time.RFC3339)
		s.ptzMu.Unlock()
		return http.StatusOK, BuildSOAPResponse(ActionPTZContinuousMove, req.MessageID, `<tptz:ContinuousMoveResponse/>`)

	case "RelativeMove":
		var dx, dy, dz float64
		if bn != nil {
			if tr := bn.Child("Translation"); tr != nil {
				if pt := tr.Child("PanTilt"); pt != nil {
					dx, _ = strconv.ParseFloat(pt.Attr("x"), 64)
					dy, _ = strconv.ParseFloat(pt.Attr("y"), 64)
				}
				if z := tr.Child("Zoom"); z != nil {
					dz, _ = strconv.ParseFloat(z.Attr("x"), 64)
				}
			}
		}
		s.ptzMu.Lock()
		s.ptz.Pan = clampUnit(s.ptz.Pan+dx, -1, 1)
		s.ptz.Tilt = clampUnit(s.ptz.Tilt+dy, -1, 1)
		s.ptz.Zoom = clampUnit(s.ptz.Zoom+dz, 0, 1)
		s.ptz.MoveStatus = "IDLE"
		s.ptz.UtcTime = time.Now().UTC().Format(time.RFC3339)
		s.ptzMu.Unlock()
		return http.StatusOK, BuildSOAPResponse(ActionPTZRelativeMove, req.MessageID, `<tptz:RelativeMoveResponse/>`)

	case "Stop":
		stopPT, stopZ := true, true
		if bn != nil {
			if v := bn.ChildText("PanTilt"); v != "" {
				stopPT = strings.EqualFold(v, "true") || v == "1"
			}
			if v := bn.ChildText("Zoom"); v != "" {
				stopZ = strings.EqualFold(v, "true") || v == "1"
			}
		}
		s.ptzMu.Lock()
		if stopPT {
			s.ptz.PanVel, s.ptz.TiltVel = 0, 0
		}
		if stopZ {
			s.ptz.ZoomVel = 0
		}
		if s.ptz.PanVel == 0 && s.ptz.TiltVel == 0 && s.ptz.ZoomVel == 0 {
			s.ptz.MoveStatus = "IDLE"
			s.ptzStopAt = time.Time{}
		}
		s.ptz.UtcTime = time.Now().UTC().Format(time.RFC3339)
		s.ptzMu.Unlock()
		return http.StatusOK, BuildSOAPResponse(ActionPTZStop, req.MessageID, `<tptz:StopResponse/>`)

	case "GetPresets":
		s.ptzMu.RLock()
		list := append([]PresetView(nil), s.presets...)
		s.ptzMu.RUnlock()
		var sb strings.Builder
		sb.WriteString(`<tptz:GetPresetsResponse>`)
		for _, p := range list {
			sb.WriteString(fmt.Sprintf(
				`<tptz:Preset token="%s"><tt:Name>%s</tt:Name>`+
					`<tt:PTZPosition><tt:PanTilt x="%.3f" y="%.3f"/><tt:Zoom x="%.3f"/></tt:PTZPosition></tptz:Preset>`,
				xmlEscape(p.Token), xmlEscape(p.Name), p.Pan, p.Tilt, p.Zoom,
			))
		}
		sb.WriteString(`</tptz:GetPresetsResponse>`)
		return http.StatusOK, BuildSOAPResponse(ActionPTZGetPresets, req.MessageID, sb.String())

	case "SetPreset":
		name := ""
		tok := ""
		if bn != nil {
			name = bn.ChildText("PresetName")
			tok = bn.ChildText("PresetToken")
		}
		s.ptzMu.Lock()
		if tok == "" {
			s.presetSeq++
			tok = fmt.Sprintf("Preset_%d", s.presetSeq)
		}
		if name == "" {
			name = tok
		}
		pv := PresetView{Token: tok, Name: name, Pan: s.ptz.Pan, Tilt: s.ptz.Tilt, Zoom: s.ptz.Zoom}
		found := false
		for i := range s.presets {
			if s.presets[i].Token == tok {
				s.presets[i] = pv
				found = true
				break
			}
		}
		if !found {
			s.presets = append(s.presets, pv)
		}
		s.ptzMu.Unlock()
		return http.StatusOK, BuildSOAPResponse(ActionPTZSetPreset, req.MessageID, fmt.Sprintf(`<tptz:SetPresetResponse><tptz:PresetToken>%s</tptz:PresetToken></tptz:SetPresetResponse>`, xmlEscape(tok)))

	case "GotoPreset":
		tok := ""
		if bn != nil {
			tok = bn.ChildText("PresetToken")
		}
		s.ptzMu.Lock()
		found := false
		for _, p := range s.presets {
			if p.Token == tok {
				s.ptz.Pan, s.ptz.Tilt, s.ptz.Zoom = p.Pan, p.Tilt, p.Zoom
				s.ptz.PanVel, s.ptz.TiltVel, s.ptz.ZoomVel = 0, 0, 0
				s.ptz.MoveStatus = "IDLE"
				s.ptz.UtcTime = time.Now().UTC().Format(time.RFC3339)
				found = true
				break
			}
		}
		s.ptzMu.Unlock()
		if !found {
			return http.StatusBadRequest, BuildSOAPFault("s:Sender", "ter:InvalidArgVal", "Unknown PresetToken: "+tok, "")
		}
		return http.StatusOK, BuildSOAPResponse(ActionPTZGotoPreset, req.MessageID, `<tptz:GotoPresetResponse/>`)

	// ---- Events ----
	case "GetEventProperties":
		body := `<tev:GetEventPropertiesResponse>` +
			`<tev:TopicNamespaceLocation>http://www.onvif.org/onvif/ver10/topics/topicns.xml</tev:TopicNamespaceLocation>` +
			`<wsnt:FixedTopicSet>true</wsnt:FixedTopicSet>` +
			`<wstop:TopicSet><tns1:RuleEngine xmlns:tns1="http://www.onvif.org/ver10/topics"><tns1:CellMotionDetector><tns1:Motion wstop:topic="true"/></tns1:CellMotionDetector></tns1:RuleEngine></wstop:TopicSet>` +
			`<wsnt:TopicExpressionDialect>http://docs.oasis-open.org/wsn/t-1/TopicExpression/Concrete</wsnt:TopicExpressionDialect>` +
			`<wsnt:TopicExpressionDialect>http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet</wsnt:TopicExpressionDialect>` +
			`<tev:MessageContentFilterDialect>http://www.onvif.org/ver10/tev/messageContentFilter/ItemFilter</tev:MessageContentFilterDialect>` +
			`</tev:GetEventPropertiesResponse>`
		return http.StatusOK, BuildSOAPResponse(ActionGetEventProperties, req.MessageID, body)

	case "CreatePullPointSubscription":
		now := time.Now().UTC()
		termDur := 60 * time.Second
		if bn != nil && bn.ChildText("InitialTerminationTime") != "" {
			termDur = ParseISODuration(bn.ChildText("InitialTerminationTime"), 60*time.Second)
		}
		if termDur < 10*time.Second {
			termDur = 60 * time.Second
		}
		s.evMu.Lock()
		s.subSeq++
		id := fmt.Sprintf("sub-%d", s.subSeq)
		seed := make([]EventItem, 0, 2)
		if len(s.recentEvs) > 0 {
			n := len(s.recentEvs)
			if n > 5 {
				seed = append(seed, s.recentEvs[n-5:]...)
			} else {
				seed = append(seed, s.recentEvs...)
			}
		} else {
			s.evSeq++
			seed = append(seed, EventItem{
				ID:      fmt.Sprintf("ev-%d", s.evSeq),
				UtcTime: now.Format(time.RFC3339),
				Topic:   "tns1:RuleEngine/CellMotionDetector/Motion",
				Source:  "VideoSource_1",
				State:   true,
				Detail:  "Initial PullPoint motion event",
			})
		}
		sub := &pullSubscription{
			id:        id,
			createdAt: now,
			termTime:  now.Add(termDur),
			queue:     seed,
			notifyCh:  make(chan struct{}, 1),
		}
		s.subs[id] = sub
		s.evMu.Unlock()
		subAddr := fmt.Sprintf("%s/onvif/events/pullpoint/%s", base, id)
		body := fmt.Sprintf(
			`<tev:CreatePullPointSubscriptionResponse>`+
				`<tev:SubscriptionReference><wsa:Address>%s</wsa:Address></tev:SubscriptionReference>`+
				`<wsnt:CurrentTime>%s</wsnt:CurrentTime><wsnt:TerminationTime>%s</wsnt:TerminationTime>`+
				`</tev:CreatePullPointSubscriptionResponse>`,
			xmlEscape(subAddr), now.Format(time.RFC3339), sub.termTime.Format(time.RFC3339),
		)
		return http.StatusOK, BuildSOAPResponse(ActionCreatePullPointSubscription, req.MessageID, body)

	case "PullMessages":
		limit := 10
		wait := 1 * time.Second
		if bn != nil {
			if ml, err := strconv.Atoi(bn.ChildText("MessageLimit")); err == nil && ml > 0 {
				limit = ml
			}
			if tStr := bn.ChildText("Timeout"); tStr != "" {
				wait = ParseISODuration(tStr, 1*time.Second)
			}
		}
		if wait > 3*time.Second {
			wait = 3 * time.Second
		}
		s.evMu.Lock()
		sub := s.findOrLatestSubLocked(subID)
		var drained []EventItem
		if sub != nil && len(sub.queue) > 0 {
			n := minInt(limit, len(sub.queue))
			drained = append(drained, sub.queue[:n]...)
			sub.queue = sub.queue[n:]
			sub.pulled += uint64(len(drained))
		}
		var notifyCh chan struct{}
		if sub != nil {
			notifyCh = sub.notifyCh
		}
		s.evMu.Unlock()

		if len(drained) == 0 && wait > 0 && notifyCh != nil {
			s.mu.RLock()
			stopCh := s.stopCh
			s.mu.RUnlock()
			t := time.NewTimer(wait)
			select {
			case <-notifyCh:
			case <-t.C:
			case <-stopCh:
			}
			t.Stop()
			s.evMu.Lock()
			if sub != nil && len(sub.queue) > 0 {
				n := minInt(limit, len(sub.queue))
				drained = append(drained, sub.queue[:n]...)
				sub.queue = sub.queue[n:]
				sub.pulled += uint64(len(drained))
			}
			s.evMu.Unlock()
		}

		now := time.Now().UTC()
		term := now.Add(60 * time.Second)
		if sub != nil {
			s.evMu.Lock()
			sub.termTime = term
			s.evMu.Unlock()
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf(`<tev:PullMessagesResponse><tev:CurrentTime>%s</tev:CurrentTime><tev:TerminationTime>%s</tev:TerminationTime>`,
			now.Format(time.RFC3339), term.Format(time.RFC3339)))
		for _, ev := range drained {
			sb.WriteString(fmt.Sprintf(
				`<wsnt:NotificationMessage>`+
					`<wsnt:Topic Dialect="http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet">%s</wsnt:Topic>`+
					`<wsnt:Message><tt:Message UtcTime="%s" PropertyOperation="Changed">`+
					`<tt:Source><tt:SimpleItem Name="VideoSourceConfigurationToken" Value="%s"/></tt:Source>`+
					`<tt:Data><tt:SimpleItem Name="IsMotion" Value="%t"/></tt:Data>`+
					`</tt:Message></wsnt:Message></wsnt:NotificationMessage>`,
				xmlEscape(ev.Topic), xmlEscape(ev.UtcTime), xmlEscape(ev.Source), ev.State,
			))
		}
		sb.WriteString(`</tev:PullMessagesResponse>`)
		return http.StatusOK, BuildSOAPResponse(ActionPullMessages, req.MessageID, sb.String())

	default:
		return http.StatusBadRequest, BuildSOAPFault("s:Receiver", "ter:ActionNotSupported", "Unsupported ONVIF action: "+action, "")
	}
}

func (s *Server) findOrLatestSubLocked(subID string) *pullSubscription {
	if subID != "" {
		if sub, ok := s.subs[subID]; ok {
			return sub
		}
	}
	var latest *pullSubscription
	for _, sub := range s.subs {
		if latest == nil || sub.createdAt.After(latest.createdAt) {
			latest = sub
		}
	}
	return latest
}

// SnapshotMap returns a JSON-safe server snapshot for UI rendering and polling.
func (s *Server) SnapshotMap() map[string]any {
	s.mu.RLock()
	running := s.running
	listenAddr := s.listenAddr
	tlsAddr := s.tlsAddr
	certPath := s.certPath
	cfg := s.cfg
	cfg.Users = append([]AuthUser(nil), s.cfg.Users...)
	s.mu.RUnlock()
	cfg.Governance = s.gov.GetConfig()

	gst, conns := s.gov.Snapshot(false)
	stats := map[string]any{
		"startedAt":       gst.StartedAt,
		"uptimeSec":       gst.UptimeSec,
		"activeConns":     gst.ActiveConns,
		"totalRx":         gst.TotalRx,
		"totalTx":         gst.TotalTx,
		"rxBytes":         gst.RxBytes,
		"txBytes":         gst.TxBytes,
		"totalErrors":     gst.TotalErrors,
		"droppedFrames":   gst.DroppedFrames,
		"rejectedConns":   gst.RejectedConns,
		"faultHits":       gst.FaultHits,
		"lastSummary":     gst.LastSummary,
		"soapReqs":        s.soapReqs.Load(),
		"soapFaults":      s.soapFaults.Load(),
		"authFails":       s.authFails.Load(),
		"snapshots":       s.snapshots.Load(),
		"eventsGenerated": s.eventsGenerated.Load(),
	}

	s.ptzMu.RLock()
	ptz := s.ptz
	presets := append([]PresetView(nil), s.presets...)
	s.ptzMu.RUnlock()

	s.evMu.Lock()
	subs := make([]SubscriptionView, 0, len(s.subs))
	for _, sub := range s.subs {
		subs = append(subs, SubscriptionView{
			ID:              sub.id,
			Address:         fmt.Sprintf("/onvif/events/pullpoint/%s", sub.id),
			CreatedAt:       sub.createdAt.Format("15:04:05"),
			TerminationTime: sub.termTime.Format("15:04:05"),
			Pending:         len(sub.queue),
			Pulled:          sub.pulled,
		})
	}
	evs := append([]EventItem(nil), s.recentEvs...)
	s.evMu.Unlock()
	sort.Slice(subs, func(i, j int) bool { return subs[i].ID < subs[j].ID })
	stats["subscriptions"] = len(subs)

	return map[string]any{
		"running":       running,
		"listenAddr":    listenAddr,
		"tlsAddr":       tlsAddr,
		"discoveryAddr": s.disc.listenAddr(),
		"certPath":      certPath,
		"config":        cfg,
		"stats":         stats,
		"conns":         conns,
		"ptz":           ptz,
		"presets":       presets,
		"events":        evs,
		"subscriptions": subs,
	}
}
