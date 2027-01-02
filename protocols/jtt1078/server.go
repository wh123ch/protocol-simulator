package jtt1078

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/rtp"
)

const (
	maxRecordedH264Bytes = 8 << 20    // 8 MB cap
	maxRecordedPCMSamps  = 8000 * 60  // 60 s @ 8 kHz cap
)

type tcpClientConn struct {
	id         string
	conn       net.Conn
	peer       string
	subscribed bool
	writeMu    sync.Mutex
	mu         sync.RWMutex
}

func (tc *tcpClientConn) writeBytes(b []byte) error {
	tc.writeMu.Lock()
	defer tc.writeMu.Unlock()
	_ = tc.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := tc.conn.Write(b)
	_ = tc.conn.SetWriteDeadline(time.Time{})
	return err
}

func (tc *tcpClientConn) isSubscribed() bool {
	tc.mu.RLock()
	defer tc.mu.RUnlock()
	return tc.subscribed
}

func (tc *tcpClientConn) setSubscribed(v bool) {
	tc.mu.Lock()
	tc.subscribed = v
	tc.mu.Unlock()
}

// StreamView is a JSON-safe snapshot of an active (SIM, Channel) stream (zero raw []byte).
type StreamView struct {
	Key                string  `json:"key"`
	SIM                string  `json:"sim"`
	Channel            uint8   `json:"channel"`
	Transport          string  `json:"transport"`
	RemoteAddr         string  `json:"remoteAddr"`
	VideoPT            uint8   `json:"videoPt"`
	VideoPTName        string  `json:"videoPtName"`
	AudioPT            uint8   `json:"audioPt"`
	AudioPTName        string  `json:"audioPtName"`
	Packets            uint64  `json:"packets"`
	Bytes              uint64  `json:"bytes"`
	IFrames            uint64  `json:"iFrames"`
	PFrames            uint64  `json:"pFrames"`
	BFrames            uint64  `json:"bFrames"`
	AudioFrames        uint64  `json:"audioFrames"`
	TransparentFrames  uint64  `json:"transparentFrames"`
	SubpkgReassembled  uint64  `json:"subpkgReassembled"`
	IncompleteDropped  uint64  `json:"incompleteDropped"`
	OrphanFragments    uint64  `json:"orphanFragments"`
	SeqGaps            uint64  `json:"seqGaps"`
	LastSeq            uint16  `json:"lastSeq"`
	LastTimestamp      uint64  `json:"lastTimestamp"`
	LastIFrameInterval uint16  `json:"lastIFrameInterval"`
	LastFrameInterval  uint16  `json:"lastFrameInterval"`
	FPS                float64 `json:"fps"`
	BitrateKbps        float64 `json:"bitrateKbps"`
	LossPct            float64 `json:"lossPct"`
	FirstSeen          string  `json:"firstSeen"`
	LastSeen           string  `json:"lastSeen"`
	LastFramePreview   string  `json:"lastFramePreview"`
}

type streamState struct {
	view          StreamView
	firstTime     time.Time
	lastTime      time.Time
	windowStart   time.Time
	windowBytes   uint64
	windowFrames  uint64
	hasLastSeq    bool
	expectedPkts  uint64
	receivedPkts  uint64
}

// Server implements a JT/T 1078-2016 stream media server supporting TCP, UDP, or both.
type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu        sync.RWMutex
	cfg       ServerConfig
	running   bool
	tcpLn     net.Listener
	udpConn   *net.UDPConn
	tcpAddr   string
	udpAddr   string
	stopCh    chan struct{}
	rawConns  map[string]*tcpClientConn
	connSeq   uint64
	lastUDP   *net.UDPAddr
	wg        sync.WaitGroup

	streamMu     sync.Mutex
	streams      map[string]*streamState
	reassembler  *Reassembler
	recordedH264 []byte
	recordedPCM  []int16
	synthVideo   *SynthVideoGenerator
	synthTone    *rtp.ToneGenerator
	synthSeq     uint16
	synthTS      uint64
	lastIFrameTS uint64
	lastVideoTS  uint64

	rxMediaSeq   atomic.Uint64
	txMediaSeq   atomic.Uint64
	rxNoisePkts  atomic.Uint64
	relayedPkts  atomic.Uint64
	lastEmitUnix atomic.Int64
	logSeq       atomic.Uint64
}

// NewServer creates a new stopped JT/T 1078 media server.
func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:        host,
		gov:         core.NewServerGov(cfg.Governance),
		cfg:         cfg,
		rawConns:    make(map[string]*tcpClientConn),
		streams:     make(map[string]*streamState),
		reassembler: NewReassembler(),
		synthVideo:  NewSynthVideoGenerator(cfg.SynthWidth, cfg.SynthHeight, cfg.SynthFPS, cfg.SynthGOP),
		synthTone:   rtp.NewToneGenerator(float64(cfg.AudioToneHz), ptToRTPPT(cfg.AudioPT)),
	}
}

func ptToRTPPT(pt uint8) uint8 {
	if pt == PTG711U {
		return rtp.PTPCMU
	}
	return rtp.PTPCMA
}

// GetConfig returns a copy of the current ServerConfig.
func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	cfg.Governance = s.gov.GetConfig()
	return cfg
}

// ApplyConfig normalizes and updates ServerConfig (live fields take effect immediately).
func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	s.gov.SetConfig(cfg.Governance)
	s.streamMu.Lock()
	s.synthVideo = NewSynthVideoGenerator(cfg.SynthWidth, cfg.SynthHeight, cfg.SynthFPS, cfg.SynthGOP)
	s.synthTone = rtp.NewToneGenerator(float64(cfg.AudioToneHz), ptToRTPPT(cfg.AudioPT))
	s.streamMu.Unlock()
}

// ApplyGovernance updates only the ServerGov settings.
func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	ng := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(ng)
	s.mu.Lock()
	s.cfg.Governance = ng
	s.mu.Unlock()
}

func (s *Server) isRunning() bool {
	s.mu.RLock()
	r := s.running
	s.mu.RUnlock()
	return r
}

// Start binds TCP and/or UDP listeners according to cfg.Transport.
func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.ApplyConfig(cfg)

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("JT/T 1078 服务端已在运行", "JT/T 1078 server already running"))
	}
	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	var tcpLn net.Listener
	var udpConn *net.UDPConn
	var err error

	if cfg.Transport == TransportTCP || cfg.Transport == TransportBoth {
		tcpLn, err = net.Listen("tcp", addr)
		if err != nil {
			s.mu.Unlock()
			return fmt.Errorf(core.Tr("监听 TCP %s 失败: %w", "Failed to listen TCP %s: %w"), addr, err)
		}
	}
	if cfg.Transport == TransportUDP || cfg.Transport == TransportBoth {
		udpAddr, rerr := net.ResolveUDPAddr("udp", addr)
		if rerr != nil {
			if tcpLn != nil {
				_ = tcpLn.Close()
			}
			s.mu.Unlock()
			return fmt.Errorf(core.Tr("解析 UDP %s 失败: %w", "Failed to resolve UDP %s: %w"), addr, rerr)
		}
		udpConn, err = net.ListenUDP("udp", udpAddr)
		if err != nil {
			if tcpLn != nil {
				_ = tcpLn.Close()
			}
			s.mu.Unlock()
			return fmt.Errorf(core.Tr("监听 UDP %s 失败: %w", "Failed to listen UDP %s: %w"), addr, err)
		}
	}

	stopCh := make(chan struct{})
	s.running = true
	s.tcpLn = tcpLn
	s.udpConn = udpConn
	if tcpLn != nil {
		s.tcpAddr = tcpLn.Addr().String()
	} else {
		s.tcpAddr = ""
	}
	if udpConn != nil {
		s.udpAddr = udpConn.LocalAddr().String()
	} else {
		s.udpAddr = ""
	}
	s.stopCh = stopCh
	s.rawConns = make(map[string]*tcpClientConn)
	if tcpLn != nil {
		s.wg.Add(1)
		go s.acceptLoop(tcpLn, stopCh)
	}
	if udpConn != nil {
		s.wg.Add(1)
		go s.udpLoop(udpConn, stopCh)
	}
	tcpAddr, udpAddr := s.tcpAddr, s.udpAddr
	s.mu.Unlock()

	s.gov.MarkStarted()
	summary := fmt.Sprintf(core.Tr("JT/T 1078 服务端已启动 (%s)", "JT/T 1078 server started (%s)"), s.formatListenAddr(tcpAddr, udpAddr))
	s.logSys("START", "", summary, false)
	s.emitSnapshot(true)
	return nil
}

func (s *Server) formatListenAddr(tcpAddr, udpAddr string) string {
	var parts []string
	if tcpAddr != "" {
		parts = append(parts, "TCP "+tcpAddr)
	}
	if udpAddr != "" {
		parts = append(parts, "UDP "+udpAddr)
	}
	return strings.Join(parts, " / ")
}

// Stop shuts down listeners, closes all tracked TCP connections, and waits for goroutines (<2s).
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	tcpLn := s.tcpLn
	udpConn := s.udpConn
	s.stopCh = nil
	s.tcpLn = nil
	s.udpConn = nil
	conns := make([]*tcpClientConn, 0, len(s.rawConns))
	for _, c := range s.rawConns {
		conns = append(conns, c)
	}
	s.rawConns = make(map[string]*tcpClientConn)
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	for _, c := range conns {
		_ = c.conn.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", "", core.Tr("JT/T 1078 服务端已停止", "JT/T 1078 server stopped"), false)
	s.emitSnapshot(true)
	return nil
}

// ResetStats clears counters, stream stats, and recorded buffers while preserving live connections.
func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.rxMediaSeq.Store(0)
	s.txMediaSeq.Store(0)
	s.rxNoisePkts.Store(0)
	s.relayedPkts.Store(0)
	s.streamMu.Lock()
	clear(s.streams)
	s.reassembler.Reset()
	s.recordedH264 = nil
	s.recordedPCM = nil
	s.streamMu.Unlock()
	s.emitSnapshot(true)
}

// ClearStreams drops cached stream entries and reassembly buffers.
func (s *Server) ClearStreams() {
	s.streamMu.Lock()
	clear(s.streams)
	s.reassembler.Reset()
	s.recordedH264 = nil
	s.recordedPCM = nil
	s.streamMu.Unlock()
	s.emitSnapshot(true)
}

// DisconnectConn closes a tracked TCP connection by ID.
func (s *Server) DisconnectConn(id string) error {
	return s.gov.DisconnectConn(id)
}

// SetConnRelay enables or disables forwarding received packets to a connected TCP peer.
func (s *Server) SetConnRelay(id string, enabled bool) error {
	s.mu.RLock()
	tc, ok := s.rawConns[id]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf(core.Tr("未找到 TCP 连接 %s", "TCP connection %s not found"), id)
	}
	tc.setSubscribed(enabled)
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) || !s.isRunning() {
				return
			}
			s.logSys("ERROR", "", fmt.Sprintf(core.Tr("TCP Accept 异常: %v", "TCP accept error: %v"), err), true)
			return
		}
		peer := conn.RemoteAddr().String()
		allowed, reason := s.gov.CheckTCPAccept(peer)
		if !allowed {
			_ = conn.Close()
			s.logSys("REJECT", peer, reason, true)
			s.emitSnapshot(false)
			continue
		}

		// Double-check running state under s.mu before registering to avoid Stop() wg.Wait() race.
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.connSeq++
		id := fmt.Sprintf("tcp-%d", s.connSeq)
		tc := &tcpClientConn{id: id, conn: conn, peer: peer}
		s.rawConns[id] = tc
		s.wg.Add(1)
		go s.handleTCPConn(tc, stopCh)
		s.mu.Unlock()

		s.gov.RegisterConn(id, peer, core.Tr("未推送", "Idle"), func() { _ = conn.Close() })
		s.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("TCP 终端已连接 (%s)", "TCP terminal connected (%s)"), id), false)
		s.emitSnapshot(true)
	}
}

func (s *Server) handleTCPConn(tc *tcpClientConn, stopCh <-chan struct{}) {
	defer func() {
		_ = tc.conn.Close()
		s.mu.Lock()
		delete(s.rawConns, tc.id)
		s.mu.Unlock()
		s.gov.UnregisterConn(tc.id)
		s.logSys("DISCONNECT", tc.peer, fmt.Sprintf(core.Tr("TCP 终端已断开 (%s)", "TCP terminal disconnected (%s)"), tc.id), false)
		s.emitSnapshot(true)
		s.wg.Done()
	}()

	for {
		cfg := s.GetConfig()
		pkt, noise, err := ReadPacket(tc.conn, cfg.MaxBodyLen)
		if len(noise) > 0 {
			s.rxNoisePkts.Add(1)
			s.gov.IncError()
			s.gov.TouchConn(tc.id, len(noise), 0, true)
			s.logFrame(core.DirRX, tc.peer, "NOISE",
				fmt.Sprintf(core.Tr("丢弃非 01cd 同步噪声 %dB", "Dropped non-01cd sync noise %dB"), len(noise)),
				noise,
				DescribeRawOrErrorFields(noise, core.Tr("非 0x30316364 同步前导噪声字节", "Non-0x30316364 leading sync noise")),
				true, true)
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || !s.isRunning() {
				return
			}
			if errors.Is(err, ErrBadDataType) || errors.Is(err, ErrBodyTooLarge) {
				s.gov.IncError()
				s.gov.TouchConn(tc.id, len(pkt.Raw), 0, true)
				s.logFrame(core.DirRX, tc.peer, "ERR",
					fmt.Sprintf(core.Tr("非法包头: %v", "Invalid header: %v"), err),
					pkt.Raw,
					DescribeRawOrErrorFields(pkt.Raw, err.Error()),
					true, true)
				continue
			}
			return
		}
		if !s.processPacket(pkt, tc.peer, TransportTCP, tc, nil, stopCh) {
			return
		}
	}
}

func (s *Server) udpLoop(pc *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, raddr, err := pc.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) || !s.isRunning() {
				return
			}
			s.logSys("ERROR", "", fmt.Sprintf(core.Tr("UDP 读取异常: %v", "UDP read error: %v"), err), true)
			continue
		}
		if n <= 0 {
			continue
		}
		peer := raddr.String()
		s.mu.Lock()
		s.lastUDP = raddr
		s.mu.Unlock()

		cfg := s.GetConfig()
		rem := make([]byte, n)
		copy(rem, buf[:n])
		for len(rem) > 0 {
			idx := bytes.Index(rem, MagicBytes[:])
			if idx < 0 {
				s.rxNoisePkts.Add(1)
				s.gov.IncError()
				s.gov.TouchPeer(peer, len(rem), 0, true)
				s.logFrame(core.DirRX, peer, "NOISE",
					fmt.Sprintf(core.Tr("UDP 数据报缺少 01cd 帧头 (%dB)", "UDP datagram missing 01cd header (%dB)"), len(rem)),
					rem,
					DescribeRawOrErrorFields(rem, core.Tr("缺少 JT/T 1078 固定魔数 0x30316364", "Missing JT/T 1078 magic 0x30316364")),
					true, true)
				break
			}
			if idx > 0 {
				noise := rem[:idx]
				s.rxNoisePkts.Add(1)
				s.gov.IncError()
				s.gov.TouchPeer(peer, len(noise), 0, true)
				s.logFrame(core.DirRX, peer, "NOISE",
					fmt.Sprintf(core.Tr("UDP 跳过前导噪声 %dB", "UDP skipped leading noise %dB"), len(noise)),
					noise,
					DescribeRawOrErrorFields(noise, core.Tr("前导噪声字节", "Leading noise bytes")),
					true, true)
				rem = rem[idx:]
			}
			pkt, next, derr := Decode(rem, cfg.MaxBodyLen)
			if derr != nil {
				s.gov.IncError()
				s.gov.TouchPeer(peer, len(rem), 0, true)
				s.logFrame(core.DirRX, peer, "ERR",
					fmt.Sprintf(core.Tr("UDP 报文解码失败: %v", "UDP decode failed: %v"), derr),
					rem,
					DescribeRawOrErrorFields(rem, derr.Error()),
					true, true)
				break
			}
			s.processPacket(pkt, peer, TransportUDP, nil, raddr, stopCh)
			rem = next
		}
	}
}

func (s *Server) sleepInterruptible(d time.Duration, stopCh <-chan struct{}) bool {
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

// processPacket handles governance, reassembly, recording, logging, and optional relay/echo.
// Returns false if the caller should close the TCP connection (e.g. disconnect fault injection).
func (s *Server) processPacket(
	pkt Packet,
	peer string,
	transport string,
	tc *tcpClientConn,
	udpPeer *net.UDPAddr,
	stopCh <-chan struct{},
) bool {
	cfg := s.GetConfig()
	key := StreamKey(pkt.SIM, pkt.Channel)
	op := DataTypeOp(pkt.DataType)
	ptStr := fmt.Sprintf("%d", pkt.PT)
	seqN := s.rxMediaSeq.Add(1)
	rawLen := len(pkt.Raw)
	if rawLen == 0 {
		rawLen = HeaderLen(pkt.DataType) + len(pkt.Body)
	}

	s.gov.IncRx(rawLen)
	if tc != nil {
		s.gov.TouchConn(tc.id, rawLen, 0, false)
		s.gov.SetConnIdentity(tc.id, fmt.Sprintf("%s / CH%d", NormalizeSIM(pkt.SIM), pkt.Channel))
	} else {
		s.gov.TouchPeer(peer, rawLen, 0, false)
		s.gov.SetPeerIdentity(peer, fmt.Sprintf("%s / CH%d", NormalizeSIM(pkt.SIM), pkt.Channel))
	}

	if d := s.gov.ResponseDelay(); d > 0 {
		if !s.sleepInterruptible(d, stopCh) {
			return false
		}
	}

	fc := fmt.Sprintf("%s/%s", op, PTName(pkt.PT))
	summary := fmt.Sprintf(
		core.Tr("%s CH%d %s[%s] Seq=%d Len=%dB M=%d", "%s CH%d %s[%s] Seq=%d Len=%dB M=%d"),
		NormalizeSIM(pkt.SIM), pkt.Channel, DataTypeName(pkt.DataType), SubpkgName(pkt.SubpkgFlag), pkt.Seq, len(pkt.Body), pkt.M,
	)

	// Disabled op check.
	if s.gov.IsOpDisabled(op) || s.gov.IsOpDisabled(ptStr) {
		s.gov.IncDropped()
		s.gov.IncError()
		s.logFrame(core.DirRX, peer, fc,
			summary+core.Tr(" [已禁用-丢弃]", " [disabled-dropped]"),
			pkt.Raw, DescribePacketFields(pkt, pkt.Raw), true, true)
		s.emitSnapshot(false)
		return true
	}

	// Fault injection check.
	faultAction := ""
	if outcome, hit := s.gov.MatchFault(op, key); hit {
		faultAction = outcome.Action
		switch outcome.Action {
		case core.FaultDrop:
			s.gov.IncDropped()
			s.logFrame(core.DirRX, peer, fc,
				summary+core.Tr(" [故障注入: 丢包]", " [fault: drop]"),
				pkt.Raw, DescribePacketFields(pkt, pkt.Raw), true, true)
			s.logSys("FAULT", peer, fmt.Sprintf(core.Tr("命中丢包规则 %s (%s %s)", "Fault drop rule %s (%s %s)"), outcome.RuleID, op, key), true)
			s.emitSnapshot(false)
			return true
		case core.FaultDelay:
			if !s.sleepInterruptible(outcome.Delay, stopCh) {
				return false
			}
			s.logSys("FAULT", peer, fmt.Sprintf(core.Tr("命中延时规则 %s (%dms)", "Fault delay rule %s (%dms)"), outcome.RuleID, outcome.Delay.Milliseconds()), false)
		case core.FaultDisconnect:
			s.logFrame(core.DirRX, peer, fc,
				summary+core.Tr(" [故障注入: 断开]", " [fault: disconnect]"),
				pkt.Raw, DescribePacketFields(pkt, pkt.Raw), true, true)
			s.logSys("FAULT", peer, fmt.Sprintf(core.Tr("命中断开规则 %s (%s)", "Fault disconnect rule %s (%s)"), outcome.RuleID, key), true)
			s.emitSnapshot(false)
			return false
		case core.FaultErrorCode:
			s.gov.IncError()
			code := outcome.ErrorCode
			if code == "" {
				code = "ERR"
			}
			s.logFrame(core.DirRX, peer, fc,
				fmt.Sprintf(core.Tr("%s [故障注入错误码: %s]", "%s [fault error: %s]"), summary, code),
				pkt.Raw, DescribePacketFields(pkt, pkt.Raw), true, true)
			s.logSys("FAULT", peer, fmt.Sprintf(core.Tr("命中错误码规则 %s (%s)", "Fault error rule %s (%s)"), outcome.RuleID, code), true)
			s.emitSnapshot(false)
			return true
		case core.FaultCorruptChecksum, core.FaultTruncate:
			s.logSys("FAULT", peer, fmt.Sprintf(core.Tr("命中报文篡改规则 %s (%s)", "Fault mutate rule %s (%s)"), outcome.RuleID, outcome.Action), true)
		}
	}

	// Reassemble & track stream stats.
	now := time.Now()
	s.streamMu.Lock()
	st, ok := s.streams[key]
	if !ok {
		st = &streamState{
			view: StreamView{
				Key:         key,
				SIM:         NormalizeSIM(pkt.SIM),
				Channel:     pkt.Channel,
				Transport:   transport,
				RemoteAddr:  peer,
				FirstSeen:   now.Format("15:04:05"),
			},
			firstTime:   now,
			windowStart: now,
		}
		s.streams[key] = st
	}
	prevSeq := st.view.LastSeq
	st.view.Transport = transport
	st.view.RemoteAddr = peer
	st.view.LastSeen = now.Format("15:04:05")
	st.view.Packets++
	st.view.Bytes += uint64(rawLen)
	st.view.LastSeq = pkt.Seq
	if pkt.DataType != DataTypeTransparent {
		st.view.LastTimestamp = pkt.Timestamp
	}
	if IsVideoDataType(pkt.DataType) {
		st.view.VideoPT = pkt.PT
		st.view.VideoPTName = PTName(pkt.PT)
		st.view.LastIFrameInterval = pkt.LastIFrameInterval
		st.view.LastFrameInterval = pkt.LastFrameInterval
	} else if pkt.DataType == DataTypeAudio {
		st.view.AudioPT = pkt.PT
		st.view.AudioPTName = PTName(pkt.PT)
	}
	st.view.LastFramePreview = formatHexTruncated(pkt.Body, 24)
	st.lastTime = now
	st.windowBytes += uint64(rawLen)

	// Sequence gap / loss calculation.
	st.receivedPkts++
	if st.hasLastSeq {
		expected := uint16(prevSeq + 1)
		diff := uint16(pkt.Seq - expected)
		// Count small forward jumps as lost packets; ignore large jumps/resets.
		if diff > 0 && diff < 1000 {
			st.view.SeqGaps += uint64(diff)
			st.expectedPkts += uint64(diff)
		}
	}
	st.expectedPkts++
	st.hasLastSeq = true
	if st.expectedPkts > 0 {
		lost := st.view.SeqGaps
		denom := st.receivedPkts + lost
		if denom > 0 {
			st.view.LossPct = float64(lost) * 100.0 / float64(denom)
		}
	}

	rr := s.reassembler.Push(pkt)
	if rr.DroppedIncomplete {
		st.view.IncompleteDropped++
	}
	if rr.OrphanFragment {
		st.view.OrphanFragments++
	}
	if rr.Complete {
		if rr.FragmentCount > 1 {
			st.view.SubpkgReassembled++
		}
		switch pkt.DataType {
		case DataTypeVideoI:
			st.view.IFrames++
			st.windowFrames++
			s.appendRecordedH264(rr.Frame)
		case DataTypeVideoP:
			st.view.PFrames++
			st.windowFrames++
			s.appendRecordedH264(rr.Frame)
		case DataTypeVideoB:
			st.view.BFrames++
			st.windowFrames++
			s.appendRecordedH264(rr.Frame)
		case DataTypeAudio:
			st.view.AudioFrames++
			s.appendRecordedAudio(pkt.PT, rr.Frame)
		case DataTypeTransparent:
			st.view.TransparentFrames++
		}
	}
	elapsed := now.Sub(st.windowStart).Seconds()
	if elapsed >= 0.5 {
		st.view.BitrateKbps = (float64(st.windowBytes) * 8.0 / 1000.0) / elapsed
		st.view.FPS = float64(st.windowFrames) / elapsed
		st.windowStart = now
		st.windowBytes = 0
		st.windowFrames = 0
	} else if st.view.FPS == 0 && st.windowFrames > 0 {
		tot := now.Sub(st.firstTime).Seconds()
		if tot > 0.05 {
			st.view.FPS = float64(st.windowFrames) / tot
			st.view.BitrateKbps = (float64(st.view.Bytes) * 8.0 / 1000.0) / tot
		}
	}
	s.streamMu.Unlock()

	forceLog := seqN == 1 || pkt.DataType == DataTypeTransparent || rr.DroppedIncomplete || rr.OrphanFragment || faultAction != ""
	shouldLog := forceLog || (cfg.LogMediaEveryN <= 1) || (seqN%uint64(cfg.LogMediaEveryN) == 0)
	if shouldLog {
		s.logFrame(core.DirRX, peer, fc, summary, pkt.Raw, DescribePacketFields(pkt, pkt.Raw), rr.DroppedIncomplete || rr.OrphanFragment, false)
	}
	s.gov.SetLastSummary(summary)

	// Optional relay / echo back to subscribers or sender.
	if cfg.EnableRelay {
		outBytes := pkt.Raw
		isMutated := false
		if faultAction == core.FaultCorruptChecksum {
			outBytes = core.ApplyFrameFault(core.FaultCorruptChecksum, outBytes, 0)
			isMutated = true
		} else if faultAction == core.FaultTruncate {
			outBytes = core.ApplyFrameFault(core.FaultTruncate, outBytes)
			isMutated = true
		}

		if cfg.RelayEcho {
			if tc != nil {
				if werr := tc.writeBytes(outBytes); werr == nil {
					s.gov.IncTx(len(outBytes))
					s.gov.TouchConn(tc.id, 0, len(outBytes), false)
					s.relayedPkts.Add(1)
					s.logRelayTX(tc.peer, fc, summary+core.Tr(" [回显]", " [echo]"), pkt, outBytes, isMutated)
				}
			} else if udpPeer != nil {
				s.mu.RLock()
				uc := s.udpConn
				s.mu.RUnlock()
				if uc != nil {
					if _, werr := uc.WriteToUDP(outBytes, udpPeer); werr == nil {
						s.gov.IncTx(len(outBytes))
						s.gov.TouchPeer(peer, 0, len(outBytes), false)
						s.relayedPkts.Add(1)
						s.logRelayTX(peer, fc, summary+core.Tr(" [回显]", " [echo]"), pkt, outBytes, isMutated)
					}
				}
			}
		}

		// Relay to other subscribed TCP connections.
		s.mu.RLock()
		var targets []*tcpClientConn
		for _, c := range s.rawConns {
			if tc != nil && c.id == tc.id {
				continue
			}
			if c.isSubscribed() {
				targets = append(targets, c)
			}
		}
		s.mu.RUnlock()
		for _, tgt := range targets {
			if werr := tgt.writeBytes(outBytes); werr == nil {
				s.gov.IncTx(len(outBytes))
				s.gov.TouchConn(tgt.id, 0, len(outBytes), false)
				s.relayedPkts.Add(1)
				s.logRelayTX(tgt.peer, fc, summary+core.Tr(" [转发]", " [relay]"), pkt, outBytes, isMutated)
			}
		}
	}

	s.emitSnapshot(false)
	return true
}

func (s *Server) logRelayTX(peer, fc, summary string, pkt Packet, raw []byte, mutated bool) {
	n := s.txMediaSeq.Add(1)
	cfg := s.GetConfig()
	if !mutated && n > 1 && cfg.LogMediaEveryN > 1 && n%uint64(cfg.LogMediaEveryN) != 0 {
		return
	}
	var fields []core.FieldDetail
	if mutated {
		fields = DescribeRawOrErrorFields(raw, core.Tr("故障注入篡改/截断后发出的报文", "Fault-mutated/truncated outbound packet"))
	} else {
		fields = DescribePacketFields(pkt, raw)
	}
	s.logFrame(core.DirTX, peer, fc, summary, raw, fields, mutated, true)
}

func (s *Server) appendRecordedH264(frame []byte) {
	if len(frame) == 0 || len(s.recordedH264) >= maxRecordedH264Bytes {
		return
	}
	remain := maxRecordedH264Bytes - len(s.recordedH264)
	if len(frame) > remain {
		frame = frame[:remain]
	}
	s.recordedH264 = append(s.recordedH264, frame...)
}

func (s *Server) appendRecordedAudio(pt uint8, frame []byte) {
	if len(frame) == 0 || len(s.recordedPCM) >= maxRecordedPCMSamps {
		return
	}
	var pcm []int16
	switch pt {
	case PTG711A:
		pcm = rtp.DecodePCMA(frame)
	case PTG711U:
		pcm = rtp.DecodePCMU(frame)
	default:
		return
	}
	remain := maxRecordedPCMSamps - len(s.recordedPCM)
	if len(pcm) > remain {
		pcm = pcm[:remain]
	}
	s.recordedPCM = append(s.recordedPCM, pcm...)
}

// PushSynth sends one synthetic frame (kind: "video" | "audio" | "transparent") from the server
// to all active TCP connections (or the latest UDP peer if no TCP connections exist).
func (s *Server) PushSynth(kind, sim string, channel uint8, transparentHex string) (int, error) {
	if !s.isRunning() {
		return 0, errors.New(core.Tr("服务端未启动", "Server not running"))
	}
	cfg := s.GetConfig()
	if channel == 0 {
		channel = 1
	}
	sim = NormalizeSIM(sim)
	var body []byte
	var pt, dt uint8
	var lastIInt, lastFInt uint16

	s.streamMu.Lock()
	s.synthTS += 40
	ts := s.synthTS
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "audio":
		pt = cfg.AudioPT
		dt = DataTypeAudio
		body = s.synthTone.NextFrame(160)
	case "transparent":
		pt = 0
		dt = DataTypeTransparent
		b, err := core.ParseHexString(transparentHex)
		if err != nil || len(b) == 0 {
			b = []byte("PROTO-SIM-1078")
		}
		body = b
	default: // video
		var isKey bool
		body, isKey = s.synthVideo.NextAnnexBFrame()
		pt = PTH264
		if isKey {
			dt = DataTypeVideoI
			lastIInt = uint16(ts - s.lastIFrameTS)
			s.lastIFrameTS = ts
		} else {
			dt = DataTypeVideoP
			lastIInt = uint16(ts - s.lastIFrameTS)
		}
		if s.lastVideoTS > 0 {
			lastFInt = uint16(ts - s.lastVideoTS)
		}
		s.lastVideoTS = ts
	}
	pkts, nextSeq, err := SplitSubpackages(sim, channel, pt, dt, ts, lastIInt, lastFInt, body, s.synthSeq, cfg.MaxBodyLen)
	if err == nil {
		s.synthSeq = nextSeq
	}
	s.streamMu.Unlock()
	if err != nil {
		return 0, err
	}

	s.mu.RLock()
	conns := make([]*tcpClientConn, 0, len(s.rawConns))
	for _, c := range s.rawConns {
		conns = append(conns, c)
	}
	uc := s.udpConn
	lastUDP := s.lastUDP
	s.mu.RUnlock()

	if len(conns) == 0 && (uc == nil || lastUDP == nil) {
		return 0, errors.New(core.Tr("当前无在线 TCP 终端或已知 UDP 对端", "No connected TCP terminal or known UDP peer"))
	}

	sent := 0
	for _, p := range pkts {
		fc := fmt.Sprintf("%s/%s", DataTypeOp(p.DataType), PTName(p.PT))
		sum := fmt.Sprintf(core.Tr("服务端推送 %s CH%d %s[%s] Seq=%d Len=%dB", "Server push %s CH%d %s[%s] Seq=%d Len=%dB"),
			p.SIM, p.Channel, DataTypeName(p.DataType), SubpkgName(p.SubpkgFlag), p.Seq, len(p.Body))
		if len(conns) > 0 {
			for _, tc := range conns {
				if werr := tc.writeBytes(p.Raw); werr == nil {
					s.gov.IncTx(len(p.Raw))
					s.gov.TouchConn(tc.id, 0, len(p.Raw), false)
					s.logFrame(core.DirTX, tc.peer, fc, sum, p.Raw, DescribePacketFields(p, p.Raw), false, true)
					sent++
				}
			}
		} else if uc != nil && lastUDP != nil {
			if _, werr := uc.WriteToUDP(p.Raw, lastUDP); werr == nil {
				s.gov.IncTx(len(p.Raw))
				s.gov.TouchPeer(lastUDP.String(), 0, len(p.Raw), false)
				s.logFrame(core.DirTX, lastUDP.String(), fc, sum, p.Raw, DescribePacketFields(p, p.Raw), false, true)
				sent++
			}
		}
	}
	s.emitSnapshot(true)
	return sent, nil
}

// ExportH264 writes captured Annex-B video frames to path.
func (s *Server) ExportH264(path string) (int, error) {
	if strings.TrimSpace(path) == "" {
		return 0, errors.New(core.Tr("导出路径不能为空", "Export path cannot be empty"))
	}
	s.streamMu.Lock()
	data := append([]byte(nil), s.recordedH264...)
	s.streamMu.Unlock()
	if len(data) == 0 {
		return 0, errors.New(core.Tr("尚未录到 H.264 视频帧", "No H.264 video frames recorded yet"))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return 0, err
	}
	s.logSys("EXPORT", "", fmt.Sprintf(core.Tr("已导出 H.264 文件: %s (%dB)", "Exported H.264 file: %s (%dB)"), path, len(data)), false)
	return len(data), nil
}

// ExportWAV writes decoded 8 kHz mono 16-bit PCM audio samples to path.
func (s *Server) ExportWAV(path string) (int, error) {
	if strings.TrimSpace(path) == "" {
		return 0, errors.New(core.Tr("导出路径不能为空", "Export path cannot be empty"))
	}
	s.streamMu.Lock()
	pcm := append([]int16(nil), s.recordedPCM...)
	s.streamMu.Unlock()
	if len(pcm) == 0 {
		return 0, errors.New(core.Tr("尚未录到 G.711 音频帧", "No G.711 audio frames recorded yet"))
	}
	wav := rtp.BuildWAV(pcm, 8000)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	if err := os.WriteFile(path, wav, 0o644); err != nil {
		return 0, err
	}
	s.logSys("EXPORT", "", fmt.Sprintf(core.Tr("已导出 WAV 文件: %s (%dB)", "Exported WAV file: %s (%dB)"), path, len(wav)), false)
	return len(wav), nil
}

// SnapshotMap builds a JSON-safe server snapshot (no raw []byte fields).
func (s *Server) SnapshotMap() map[string]any {
	cfg := s.GetConfig()
	s.mu.RLock()
	running := s.running
	tcpAddr := s.tcpAddr
	udpAddr := s.udpAddr
	s.mu.RUnlock()

	includeUDP := cfg.Transport == TransportUDP || cfg.Transport == TransportBoth
	govStats, conns := s.gov.Snapshot(includeUDP)

	s.streamMu.Lock()
	streams := make([]StreamView, 0, len(s.streams))
	var totI, totP, totB, totA, totT, totSub, totDrop, totGaps uint64
	for _, st := range s.streams {
		streams = append(streams, st.view)
		totI += st.view.IFrames
		totP += st.view.PFrames
		totB += st.view.BFrames
		totA += st.view.AudioFrames
		totT += st.view.TransparentFrames
		totSub += st.view.SubpkgReassembled
		totDrop += st.view.IncompleteDropped
		totGaps += st.view.SeqGaps
	}
	recH264B := len(s.recordedH264)
	recPCMSmp := len(s.recordedPCM)
	s.streamMu.Unlock()

	sort.Slice(streams, func(i, j int) bool {
		return streams[i].Key < streams[j].Key
	})

	stats := map[string]any{
		"startedAt":         govStats.StartedAt,
		"uptimeSec":         govStats.UptimeSec,
		"activeConns":       govStats.ActiveConns,
		"totalRx":           govStats.TotalRx,
		"totalTx":           govStats.TotalTx,
		"rxBytes":           govStats.RxBytes,
		"txBytes":           govStats.TxBytes,
		"totalErrors":       govStats.TotalErrors,
		"droppedFrames":     govStats.DroppedFrames,
		"rejectedConns":     govStats.RejectedConns,
		"faultHits":         govStats.FaultHits,
		"lastSummary":       govStats.LastSummary,
		"streams":           len(streams),
		"iFrames":           totI,
		"pFrames":           totP,
		"bFrames":           totB,
		"audioFrames":       totA,
		"transparentFrames": totT,
		"subpkgReassembled": totSub,
		"incompleteDropped": totDrop,
		"seqGaps":           totGaps,
		"noisePkts":         s.rxNoisePkts.Load(),
		"relayedPkts":       s.relayedPkts.Load(),
		"recordedH264B":     recH264B,
		"recordedWavSmp":    recPCMSmp,
	}

	return map[string]any{
		"running":    running,
		"listenAddr": s.formatListenAddr(tcpAddr, udpAddr),
		"config":     cfg,
		"governance": cfg.Governance,
		"stats":      stats,
		"conns":      conns,
		"streams":    streams,
	}
}

func (s *Server) emitSnapshot(force bool) {
	if s.host == nil {
		return
	}
	nowMs := time.Now().UnixMilli()
	if !force {
		prev := s.lastEmitUnix.Load()
		if nowMs-prev < 200 {
			return
		}
		if !s.lastEmitUnix.CompareAndSwap(prev, nowMs) {
			return
		}
	} else {
		s.lastEmitUnix.Store(nowMs)
	}
	s.host.Emit("jtt1078:data", s.SnapshotMap())
}

func (s *Server) logSys(fc, peer, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{
		ID:        s.logSeq.Add(1),
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (s *Server) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool, _ bool) {
	if s.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = DescribeRawOrErrorFields(raw, summary)
	}
	s.host.Log(core.FrameLog{
		ID:        s.logSeq.Add(1),
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    formatHexTruncated(raw, 96),
		Fields:    fields,
		IsError:   isErr,
	})
}
