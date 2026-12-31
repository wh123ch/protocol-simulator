package rtsp

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/rtp"
)

const (
	maxRecordedH264Bytes = 8 << 20 // 8 MB Annex-B cap
	maxRecordedPCMSamps  = 8000 * 60
)

type clientTrack struct {
	trackID    string
	controlURL string
	media      string // "video" | "audio"
	pt         uint8
	clockRate  uint32
	isTCP      bool
	rtpCh      uint8
	rtcpCh     uint8
	ssrc       uint32
	seq        uint16
	rtpTS      uint32
	pktCount   uint32
	octetCount uint32

	localRTPConn   *net.UDPConn
	localRTCPConn  *net.UDPConn
	localRTPPort   int
	localRTCPPort  int
	serverRTPAddr  *net.UDPAddr
	serverRTCPAddr *net.UDPAddr

	tracker *rtp.SeqTracker
	dep     *rtp.H264Depacketizer
	rxPkts  atomic.Uint64
	txPkts  atomic.Uint64
	rxBytes atomic.Uint64
	rttMs   float64
	mu      sync.Mutex
}

func (tr *clientTrack) closeUDP() {
	tr.mu.Lock()
	c1, c2 := tr.localRTPConn, tr.localRTCPConn
	tr.localRTPConn, tr.localRTCPConn = nil, nil
	tr.mu.Unlock()
	if c1 != nil {
		_ = c1.Close()
	}
	if c2 != nil {
		_ = c2.Close()
	}
}

type rtspRxEvent struct {
	msg Message
	err error
}

// Client implements an RTSP 1.0 / RTSPS client supporting play (pull),
// publish (ANNOUNCE + SETUP mode=RECORD + RECORD), TCP interleaved & UDP,
// Basic/Digest auth, RTCP RR/SR/SDES/BYE, auto-reconnect, and .h264/.wav export.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	state       string // stopped | connected | reconnecting | disconnected
	rtspState   string // Init | Ready | Playing | Recording
	sessionID   string
	timeoutSec  int
	baseURL     string
	lastError   string
	lastRTCP    string
	lastCName   string
	serverSDP   string
	tracks      []*clientTrack
	chMap       map[uint8]struct{ tr *clientTrack; rtcp bool }
	stopCh      chan struct{}
	sessionCh   chan struct{}
	reconnectCh chan bool
	rxCh        chan rtspRxEvent
	history     []ActionRecord

	recMu      sync.Mutex
	h264Buf    []byte
	spsPPSInit bool
	pcmBuf     []int16
	frameCount uint64
	byteWindow uint64
	winStart   time.Time
	fps        float64
	kbps       float64

	cseq      atomic.Int32
	totalTx   atomic.Uint64
	totalRx   atomic.Uint64
	totalErr  atomic.Uint64
	reconnCnt atomic.Uint64
	histSeq   atomic.Uint64
	ioMu      sync.Mutex
	writeMu   sync.Mutex
	wg        sync.WaitGroup
}

// NewClient constructs a stopped RTSP client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:      host,
		cfg:       DefaultClientConfig(),
		state:     core.ConnStateStopped,
		rtspState: sessionStateInit,
		chMap:     make(map[uint8]struct{ tr *clientTrack; rtcp bool }),
	}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) recordEvent(ev, detail string, isErr bool) {
	rec := ActionRecord{
		ID:      fmt.Sprintf("ev-%d", c.histSeq.Add(1)),
		Time:    time.Now().Format("15:04:05"),
		Event:   ev,
		Detail:  detail,
		IsError: isErr,
	}
	c.mu.Lock()
	c.history = append([]ActionRecord{rec}, c.history...)
	if len(c.history) > 100 {
		c.history = c.history[:100]
	}
	c.mu.Unlock()
}

func (c *Client) logSys(fc, peer, summary string, isErr bool) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: fc, Summary: summary, IsError: isErr})
	}
}

func (c *Client) logRTSP(dir core.Direction, peer string, m Message, isErr bool) {
	if c.host == nil {
		return
	}
	red := RedactMessage(m)
	raw := red.Encode()
	fc := m.Method
	if m.IsResponse {
		fc = strconv.Itoa(m.StatusCode)
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   FormatSummary(red),
		RawHex:    hexPreview(raw, 64),
		Fields:    DescribeRTSPMessage(m),
		IsError:   isErr,
	})
}

func (c *Client) targetURL(cfg ClientConfig) string {
	scheme := "rtsp"
	if cfg.Transport == "tls" {
		scheme = "rtsps"
	}
	return fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), cfg.Path)
}

func dialRTSP(cfg ClientConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	if cfg.Transport == "tls" {
		return tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", addr, &tls.Config{
			InsecureSkipVerify: cfg.InsecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		})
	}
	return net.DialTimeout("tcp", addr, timeout)
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("RTSP 客户端已在运行中", "RTSP client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.state = core.ConnStateReconnecting
	c.rtspState = sessionStateInit
	c.lastError = ""
	c.sessionID = ""
	c.winStart = time.Now()
	c.stopCh = make(chan struct{})
	c.reconnectCh = make(chan bool, 1)
	stopCh := c.stopCh
	rch := c.reconnectCh
	c.mu.Unlock()

	if err := c.connectAndStartSession(stopCh); err != nil {
		c.mu.Lock()
		c.lastError = err.Error()
		c.state = core.ConnStateDisconnected
		c.mu.Unlock()
		c.logSys("ERROR", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), fmt.Sprintf(core.Tr("RTSP 连接或握手失败: %v", "RTSP connect/setup failed: %v"), err), true)
		c.recordEvent("ERROR", err.Error(), true)
		c.emitSnapshot()
		if !cfg.AutoReconnect {
			return err
		}
		// Keep client running with reconnect loop armed if autoReconnect=true.
		c.wg.Add(1)
		go c.reconnectLoop(stopCh, rch)
		select {
		case rch <- false:
		default:
		}
		return nil
	}
	c.wg.Add(1)
	go c.reconnectLoop(stopCh, rch)
	return nil
}

func (c *Client) connectAndStartSession(stopCh chan struct{}) error {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	peer := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := dialRTSP(cfg)
	if err != nil {
		return err
	}
	rxCh := make(chan rtspRxEvent, 32)
	sessCh := make(chan struct{})

	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		_ = conn.Close()
		return errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
	c.conn = conn
	c.rxCh = rxCh
	c.sessionCh = sessCh
	c.chMap = make(map[uint8]struct{ tr *clientTrack; rtcp bool })
	c.tracks = nil
	c.sessionID = ""
	c.rtspState = sessionStateInit
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.baseURL = c.targetURL(cfg)
	c.winStart = time.Now()
	c.wg.Add(1)
	go c.readStreamLoop(conn, bufio.NewReader(conn), peer, stopCh, rxCh)
	c.mu.Unlock()

	c.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("RTSP 客户端已连接 %s (%s)", "RTSP client connected to %s (%s)"), peer, strings.ToUpper(cfg.Transport)), false)
	c.recordEvent("CONNECT", fmt.Sprintf("%s (%s/%s)", peer, strings.ToUpper(cfg.Transport), cfg.Mode), false)

	var setupErr error
	if cfg.Mode == ModePublish {
		setupErr = c.startPublishFlow(cfg, sessCh)
	} else {
		setupErr = c.startPlayFlow(cfg, sessCh)
	}
	if setupErr != nil {
		c.closeActiveConn(conn, sessCh)
		return setupErr
	}
	c.emitSnapshot()
	return nil
}

func (c *Client) startPlayFlow(cfg ClientConfig, sessCh chan struct{}) error {
	baseURI := c.targetURL(cfg)
	// 1. OPTIONS
	if _, err := c.doRequestWithAuth(MethodOptions, baseURI, nil, ""); err != nil {
		return err
	}
	// 2. DESCRIBE
	resp, err := c.doRequestWithAuth(MethodDescribe, baseURI, []Header{{Name: "Accept", Value: "application/sdp"}}, "")
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf(core.Tr("DESCRIBE 失败: %d %s", "DESCRIBE failed: %d %s"), resp.StatusCode, resp.Reason)
	}
	sdpObj, err := rtp.ParseSDP(resp.Body)
	if err != nil {
		return err
	}
	contentBase := resp.Get("Content-Base")
	if contentBase == "" {
		contentBase = resp.Get("Content-Location")
	}
	if contentBase == "" {
		contentBase = baseURI
	}
	c.mu.Lock()
	c.serverSDP = resp.Body
	c.baseURL = contentBase
	c.mu.Unlock()

	// Seed recorded H.264 stream with SDP sprop-parameter-sets (SPS/PPS).
	c.recMu.Lock()
	c.h264Buf = nil
	c.pcmBuf = nil
	c.spsPPSInit = false
	for _, md := range sdpObj.Media {
		if md.Media == "video" {
			if pt, ok := md.FirstPayloadType(); ok {
				sets := md.SpropParameterSets(int(pt))
				if len(sets) > 0 {
					c.h264Buf = append(c.h264Buf, rtp.JoinAnnexB(sets...)...)
					c.spsPPSInit = true
				}
			}
		}
	}
	c.recMu.Unlock()

	// 3. SETUP each track (video + audio)
	var tracks []*clientTrack
	chIdx := uint8(0)
	for i, md := range sdpObj.Media {
		if md.Media != "video" && md.Media != "audio" {
			continue
		}
		pt, ok := md.FirstPayloadType()
		if !ok {
			continue
		}
		ctrl := md.Control()
		if ctrl == "" {
			ctrl = fmt.Sprintf("trackID=%d", i+1)
		}
		ctrlURL := rtp.ResolveControlURL(contentBase, ctrl)
		clock := rtp.ClockRateVideo
		if md.Media == "audio" {
			clock = rtp.ClockRateAudio
		}
		tr := &clientTrack{
			trackID:    ctrl,
			controlURL: ctrlURL,
			media:      md.Media,
			pt:         pt,
			clockRate:  clock,
			isTCP:      cfg.MediaTransport == "tcp",
			tracker:    rtp.NewSeqTracker(0, clock),
		}
		if md.Media == "video" {
			tr.dep = rtp.NewH264Depacketizer()
		}

		var ts TransportSpec
		if tr.isTCP {
			tr.rtpCh = chIdx
			tr.rtcpCh = chIdx + 1
			chIdx += 2
			ts = TransportSpec{
				Proto: "RTP/AVP/TCP", Unicast: true,
				HasInterleaved: true, InterleavedRTP: tr.rtpCh, InterleavedRTCP: tr.rtcpCh,
			}
			c.mu.Lock()
			c.chMap[tr.rtpCh] = struct{ tr *clientTrack; rtcp bool }{tr: tr, rtcp: false}
			c.chMap[tr.rtcpCh] = struct{ tr *clientTrack; rtcp bool }{tr: tr, rtcp: true}
			c.mu.Unlock()
		} else {
			c1, c2, p1, p2, aerr := allocClientUDPPortPair()
			if aerr != nil {
				for _, prev := range tracks {
					prev.closeUDP()
				}
				return aerr
			}
			tr.localRTPConn = c1
			tr.localRTCPConn = c2
			tr.localRTPPort = p1
			tr.localRTCPPort = p2
			ts = TransportSpec{
				Proto: "RTP/AVP", Unicast: true,
				HasClientPort: true, ClientRTP: p1, ClientRTCP: p2,
			}
		}

		hdrs := []Header{{Name: "Transport", Value: ts.Format()}}
		c.mu.RLock()
		sid := c.sessionID
		c.mu.RUnlock()
		if sid != "" {
			hdrs = append(hdrs, Header{Name: "Session", Value: sid})
		}
		sresp, err := c.doRequestWithAuth(MethodSetup, ctrlURL, hdrs, "")
		if err != nil {
			tr.closeUDP()
			for _, prev := range tracks {
				prev.closeUDP()
			}
			return err
		}
		if sresp.StatusCode != 200 {
			tr.closeUDP()
			for _, prev := range tracks {
				prev.closeUDP()
			}
			return fmt.Errorf(core.Tr("SETUP 失败: %d %s", "SETUP failed: %d %s"), sresp.StatusCode, sresp.Reason)
		}
		if ns, to, _ := ParseSessionHeader(sresp.Get("Session")); ns != "" {
			c.mu.Lock()
			c.sessionID = ns
			if to > 0 {
				c.timeoutSec = to
			}
			c.rtspState = sessionStateReady
			c.mu.Unlock()
		}
		if sel := ParseTransport(sresp.Get("Transport")); len(sel) > 0 {
			if sel[0].HasSSRC {
				tr.ssrc = sel[0].SSRC
				tr.tracker = rtp.NewSeqTracker(sel[0].SSRC, clock)
			}
			if sel[0].HasServerPort {
				ip := net.ParseIP(cfg.Host)
				if ip == nil {
					if addrs, aerr := net.LookupIP(cfg.Host); aerr == nil && len(addrs) > 0 {
						ip = addrs[0]
					}
				}
				tr.serverRTPAddr = &net.UDPAddr{IP: ip, Port: sel[0].ServerRTP}
				tr.serverRTCPAddr = &net.UDPAddr{IP: ip, Port: sel[0].ServerRTCP}
			}
			if sel[0].IsTCP() && sel[0].HasInterleaved {
				tr.isTCP = true
				tr.rtpCh = sel[0].InterleavedRTP
				tr.rtcpCh = sel[0].InterleavedRTCP
				c.mu.Lock()
				c.chMap[tr.rtpCh] = struct{ tr *clientTrack; rtcp bool }{tr: tr, rtcp: false}
				c.chMap[tr.rtcpCh] = struct{ tr *clientTrack; rtcp bool }{tr: tr, rtcp: true}
				c.mu.Unlock()
			}
		}
		if !tr.isTCP {
			c.wg.Add(2)
			go c.readUDPTrack(tr, tr.localRTPConn, false, sessCh)
			go c.readUDPTrack(tr, tr.localRTCPConn, true, sessCh)
		}
		tracks = append(tracks, tr)
	}
	if len(tracks) == 0 {
		return errors.New(core.Tr("SDP 未包含可用音视频轨道", "SDP contains no usable audio/video tracks"))
	}
	c.mu.Lock()
	c.tracks = tracks
	c.mu.Unlock()

	// 4. PLAY
	c.mu.RLock()
	sid := c.sessionID
	c.mu.RUnlock()
	playResp, err := c.doRequestWithAuth(MethodPlay, contentBase, []Header{
		{Name: "Session", Value: sid},
		{Name: "Range", Value: cfg.RangeStart},
	}, "")
	if err != nil {
		return err
	}
	if playResp.StatusCode != 200 {
		return fmt.Errorf(core.Tr("PLAY 失败: %d %s", "PLAY failed: %d %s"), playResp.StatusCode, playResp.Reason)
	}
	c.mu.Lock()
	c.rtspState = sessionStatePlaying
	c.mu.Unlock()
	c.recordEvent("PLAY", fmt.Sprintf("Session=%s Tracks=%d", sid, len(tracks)), false)

	// Start periodic RTCP RR + SDES(CNAME) and optional GET_PARAMETER keepalive
	c.wg.Add(1)
	go c.clientBackgroundLoop(sessCh, false)
	return nil
}

func (c *Client) startPublishFlow(cfg ClientConfig, sessCh chan struct{}) error {
	baseURI := c.targetURL(cfg)
	vg := NewSynthVideoGenerator(cfg.SynthWidth, cfg.SynthHeight, cfg.SynthFPS, cfg.SynthGOP)
	sdpObj := BuildSynthSDP(cfg.Host, "ProtoSim Publish "+cfg.Path, vg, cfg.PacketizationMode, cfg.AudioCodec)
	sdpBody := sdpObj.Marshal()

	// 1. ANNOUNCE
	annResp, err := c.doRequestWithAuth(MethodAnnounce, baseURI, []Header{
		{Name: "Content-Type", Value: "application/sdp"},
	}, sdpBody)
	if err != nil {
		return err
	}
	if annResp.StatusCode != 200 {
		return fmt.Errorf(core.Tr("ANNOUNCE 失败: %d %s", "ANNOUNCE failed: %d %s"), annResp.StatusCode, annResp.Reason)
	}
	c.mu.Lock()
	c.serverSDP = sdpBody
	c.baseURL = strings.TrimRight(baseURI, "/") + "/"
	c.mu.Unlock()

	// 2. SETUP each track with mode="RECORD"
	var tracks []*clientTrack
	chIdx := uint8(0)
	for i, md := range sdpObj.Media {
		ctrl := md.Control()
		if ctrl == "" {
			ctrl = fmt.Sprintf("trackID=%d", i+1)
		}
		ctrlURL := strings.TrimRight(baseURI, "/") + "/" + ctrl
		pt, _ := md.FirstPayloadType()
		clock := rtp.ClockRateVideo
		if md.Media == "audio" {
			clock = rtp.ClockRateAudio
		}
		ssrc := randUint32()
		tr := &clientTrack{
			trackID: ctrl, controlURL: ctrlURL, media: md.Media, pt: pt,
			clockRate: clock, isTCP: cfg.MediaTransport == "tcp",
			ssrc: ssrc, seq: randUint16(), rtpTS: randUint32(),
			tracker: rtp.NewSeqTracker(ssrc, clock),
		}
		var ts TransportSpec
		if tr.isTCP {
			tr.rtpCh = chIdx
			tr.rtcpCh = chIdx + 1
			chIdx += 2
			ts = TransportSpec{
				Proto: "RTP/AVP/TCP", Unicast: true, Mode: "RECORD",
				HasInterleaved: true, InterleavedRTP: tr.rtpCh, InterleavedRTCP: tr.rtcpCh,
			}
			c.mu.Lock()
			c.chMap[tr.rtpCh] = struct{ tr *clientTrack; rtcp bool }{tr: tr, rtcp: false}
			c.chMap[tr.rtcpCh] = struct{ tr *clientTrack; rtcp bool }{tr: tr, rtcp: true}
			c.mu.Unlock()
		} else {
			c1, c2, p1, p2, aerr := allocClientUDPPortPair()
			if aerr != nil {
				for _, prev := range tracks {
					prev.closeUDP()
				}
				return aerr
			}
			tr.localRTPConn = c1
			tr.localRTCPConn = c2
			tr.localRTPPort = p1
			tr.localRTCPPort = p2
			ts = TransportSpec{
				Proto: "RTP/AVP", Unicast: true, Mode: "RECORD",
				HasClientPort: true, ClientRTP: p1, ClientRTCP: p2,
			}
		}
		hdrs := []Header{{Name: "Transport", Value: ts.Format()}}
		c.mu.RLock()
		sid := c.sessionID
		c.mu.RUnlock()
		if sid != "" {
			hdrs = append(hdrs, Header{Name: "Session", Value: sid})
		}
		sresp, err := c.doRequestWithAuth(MethodSetup, ctrlURL, hdrs, "")
		if err != nil {
			tr.closeUDP()
			for _, prev := range tracks {
				prev.closeUDP()
			}
			return err
		}
		if sresp.StatusCode != 200 {
			tr.closeUDP()
			for _, prev := range tracks {
				prev.closeUDP()
			}
			return fmt.Errorf(core.Tr("SETUP(RECORD) 失败: %d %s", "SETUP(RECORD) failed: %d %s"), sresp.StatusCode, sresp.Reason)
		}
		if ns, to, _ := ParseSessionHeader(sresp.Get("Session")); ns != "" {
			c.mu.Lock()
			c.sessionID = ns
			if to > 0 {
				c.timeoutSec = to
			}
			c.rtspState = sessionStateReady
			c.mu.Unlock()
		}
		if sel := ParseTransport(sresp.Get("Transport")); len(sel) > 0 {
			if sel[0].HasServerPort {
				ip := net.ParseIP(cfg.Host)
				if ip == nil {
					if addrs, aerr := net.LookupIP(cfg.Host); aerr == nil && len(addrs) > 0 {
						ip = addrs[0]
					}
				}
				tr.serverRTPAddr = &net.UDPAddr{IP: ip, Port: sel[0].ServerRTP}
				tr.serverRTCPAddr = &net.UDPAddr{IP: ip, Port: sel[0].ServerRTCP}
			}
		}
		if !tr.isTCP {
			c.wg.Add(1)
			go c.readUDPTrack(tr, tr.localRTCPConn, true, sessCh)
		}
		tracks = append(tracks, tr)
	}
	c.mu.Lock()
	c.tracks = tracks
	c.mu.Unlock()

	// 3. RECORD
	c.mu.RLock()
	sid := c.sessionID
	c.mu.RUnlock()
	recResp, err := c.doRequestWithAuth(MethodRecord, baseURI, []Header{{Name: "Session", Value: sid}}, "")
	if err != nil {
		return err
	}
	if recResp.StatusCode != 200 {
		return fmt.Errorf(core.Tr("RECORD 失败: %d %s", "RECORD failed: %d %s"), recResp.StatusCode, recResp.Reason)
	}
	c.mu.Lock()
	c.rtspState = sessionStateRecording
	c.mu.Unlock()
	c.recordEvent("RECORD", fmt.Sprintf("Session=%s Tracks=%d", sid, len(tracks)), false)

	c.wg.Add(1)
	go c.clientPublishLoop(sessCh, vg)
	c.wg.Add(1)
	go c.clientBackgroundLoop(sessCh, true)
	return nil
}

func (c *Client) clientPublishLoop(sessCh chan struct{}, vg *SynthVideoGenerator) {
	defer c.wg.Done()
	c.mu.RLock()
	cfg := c.cfg
	tracks := append([]*clientTrack(nil), c.tracks...)
	c.mu.RUnlock()

	var videoTrack, audioTrack *clientTrack
	for _, tr := range tracks {
		if tr.media == "video" {
			videoTrack = tr
		} else if tr.media == "audio" {
			audioTrack = tr
		}
	}
	audioPT := rtp.PTPCMU
	if cfg.AudioCodec == AudioCodecPCMA {
		audioPT = rtp.PTPCMA
	}
	tone := rtp.NewToneGenerator(float64(cfg.AudioToneHz), audioPT)

	interval := time.Duration(1000/cfg.SynthFPS) * time.Millisecond
	if interval < 33*time.Millisecond {
		interval = 33 * time.Millisecond
	}
	step := uint32(90000 / cfg.SynthFPS)
	vtk := time.NewTicker(interval)
	defer vtk.Stop()
	atk := time.NewTicker(20 * time.Millisecond)
	defer atk.Stop()

	sendFrame := func(tr *clientTrack, raw, payload []byte, isH264 bool, seq uint16, ts uint32, m bool) {
		var err error
		if tr.isTCP {
			frame, ferr := EncodeInterleaved(tr.rtpCh, raw)
			if ferr != nil {
				return
			}
			err = c.writeBytes(frame)
		} else if tr.localRTPConn != nil && tr.serverRTPAddr != nil {
			_, err = tr.localRTPConn.WriteToUDP(raw, tr.serverRTPAddr)
		}
		if err != nil {
			return
		}
		n := tr.txPkts.Add(1)
		c.totalTx.Add(1)
		if n == 1 || n%50 == 0 || (isH264 && len(payload) > 0 && ((payload[0]&0x1F) == rtp.NALSTAPA || (payload[0]&0x1F) == rtp.NALIDR)) {
			var summ, fc string
			var fields []core.FieldDetail
			if tr.isTCP {
				summ, fc, fields, _ = DescribeInterleaved(tr.rtpCh, raw, false, isH264)
			} else {
				fc = "RTP"
				if p, perr := rtp.ParsePacket(raw); perr == nil {
					fields = DescribeRTPPacket(p, isH264)
				}
				summ = fmt.Sprintf("RTP %s seq=%d ts=%d M=%t (%dB)", tr.trackID, seq, ts, m, len(payload))
			}
			if c.host != nil {
				c.host.Log(core.FrameLog{Direction: core.DirTX, FC: fc, Summary: summ, RawHex: hexPreview(raw, 48), Fields: fields})
			}
		}
	}

	for {
		select {
		case <-sessCh:
			return
		case <-vtk.C:
			if videoTrack == nil {
				continue
			}
			nalus, _ := vg.NextAccessUnit()
			slices, err := rtp.PacketizeH264(nalus, cfg.MTU, cfg.PacketizationMode, true)
			if err != nil {
				continue
			}
			videoTrack.mu.Lock()
			ts := videoTrack.rtpTS
			videoTrack.rtpTS += step
			videoTrack.mu.Unlock()
			for _, sl := range slices {
				videoTrack.mu.Lock()
				seq := videoTrack.seq
				videoTrack.seq++
				videoTrack.pktCount++
				videoTrack.octetCount += uint32(len(sl.Data))
				ssrc, pt := videoTrack.ssrc, videoTrack.pt
				videoTrack.mu.Unlock()
				pkt := &rtp.Packet{Version: 2, Marker: sl.Marker, PayloadType: pt, SequenceNumber: seq, Timestamp: ts, SSRC: ssrc, Payload: sl.Data}
				if raw, err := pkt.Encode(); err == nil {
					sendFrame(videoTrack, raw, sl.Data, true, seq, ts, sl.Marker)
				}
			}
		case <-atk.C:
			if audioTrack == nil || cfg.AudioCodec == AudioCodecNone {
				continue
			}
			payload := tone.NextFrame(160)
			audioTrack.mu.Lock()
			seq := audioTrack.seq
			ts := audioTrack.rtpTS
			audioTrack.seq++
			audioTrack.rtpTS += 160
			audioTrack.pktCount++
			audioTrack.octetCount += uint32(len(payload))
			ssrc, pt := audioTrack.ssrc, audioTrack.pt
			audioTrack.mu.Unlock()
			pkt := &rtp.Packet{Version: 2, Marker: false, PayloadType: pt, SequenceNumber: seq, Timestamp: ts, SSRC: ssrc, Payload: payload}
			if raw, err := pkt.Encode(); err == nil {
				sendFrame(audioTrack, raw, payload, false, seq, ts, false)
			}
		}
	}
}

func (c *Client) clientBackgroundLoop(sessCh chan struct{}, isPublisher bool) {
	defer c.wg.Done()
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()

	rtcpTk := time.NewTicker(time.Duration(cfg.RTCPIntervalMs) * time.Millisecond)
	defer rtcpTk.Stop()
	var kaC <-chan time.Time
	var kaTk *time.Ticker
	if cfg.KeepaliveSec > 0 {
		kaTk = time.NewTicker(time.Duration(cfg.KeepaliveSec) * time.Second)
		defer kaTk.Stop()
		kaC = kaTk.C
	}

	for {
		select {
		case <-sessCh:
			return
		case now := <-rtcpTk.C:
			c.mu.RLock()
			tracks := append([]*clientTrack(nil), c.tracks...)
			c.mu.RUnlock()
			for _, tr := range tracks {
				c.sendClientRTCP(tr, now, isPublisher)
			}
			c.emitSnapshot()
		case <-kaC:
			c.mu.RLock()
			sid := c.sessionID
			base := c.baseURL
			st := c.rtspState
			c.mu.RUnlock()
			if sid != "" && (st == sessionStatePlaying || st == sessionStateRecording) {
				_, _ = c.doRequestWithAuth(MethodGetParameter, base, []Header{{Name: "Session", Value: sid}}, "")
			}
		}
	}
}

func (c *Client) sendClientRTCP(tr *clientTrack, now time.Time, isPublisher bool) {
	var first rtp.RTCPPacket
	ssrc := tr.ssrc
	if ssrc == 0 {
		ssrc = 0x55667788
	}
	if isPublisher {
		tr.mu.Lock()
		first = &rtp.SenderReport{
			SSRC:        ssrc,
			NTPTime:     rtp.TimeToNTP(now),
			RTPTime:     tr.rtpTS,
			PacketCount: tr.pktCount,
			OctetCount:  tr.octetCount,
		}
		tr.mu.Unlock()
	} else {
		rb := tr.tracker.MakeReportBlock(now)
		first = &rtp.ReceiverReport{
			SSRC:    ssrc ^ 0xA5A5A5A5,
			Reports: []rtp.ReportBlock{rb},
		}
	}
	sdes := &rtp.SourceDescription{
		Chunks: []rtp.SDESChunk{
			{
				Source: ssrc,
				Items: []rtp.SDESItem{
					{Type: rtp.SDESCName, Text: "protosim@rtsp-client"},
					{Type: rtp.SDESTool, Text: "ProtoSim-RTSP/1.0"},
				},
			},
		},
	}
	compound, err := rtp.MarshalCompound(first, sdes)
	if err != nil {
		return
	}
	c.writeRTCPToTrack(tr, compound)
}

func (c *Client) sendClientBYE(tr *clientTrack) {
	ssrc := tr.ssrc
	if ssrc == 0 {
		ssrc = 0x55667788
	}
	rr := &rtp.ReceiverReport{SSRC: ssrc}
	bye := &rtp.Goodbye{Sources: []uint32{ssrc}, Reason: "Client Stop"}
	compound, err := rtp.MarshalCompound(rr, bye)
	if err == nil {
		c.writeRTCPToTrack(tr, compound)
	}
}

func (c *Client) writeRTCPToTrack(tr *clientTrack, compound []byte) {
	var err error
	if tr.isTCP {
		frame, ferr := EncodeInterleaved(tr.rtcpCh, compound)
		if ferr != nil {
			return
		}
		err = c.writeBytes(frame)
	} else if tr.localRTCPConn != nil && tr.serverRTCPAddr != nil {
		_, err = tr.localRTCPConn.WriteToUDP(compound, tr.serverRTCPAddr)
	} else {
		return
	}
	if err != nil {
		return
	}
	c.totalTx.Add(1)
	summ, fields, isErr := DescribeRTCPCompound(compound)
	if tr.isTCP {
		summ, _, fields, isErr = DescribeInterleaved(tr.rtcpCh, compound, true, tr.media == "video")
	}
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirTX, FC: "RTCP",
			Summary: summ, RawHex: hexPreview(compound, 64), Fields: fields, IsError: isErr,
		})
	}
}

func (c *Client) readUDPTrack(tr *clientTrack, conn *net.UDPConn, isRTCP bool, sessCh chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		if isRTCP {
			c.handleIncomingRTCP(tr, raw, remote.String(), false, 0)
		} else {
			c.handleIncomingRTP(tr, raw, remote.String(), false, 0)
		}
		select {
		case <-sessCh:
			return
		default:
		}
	}
}

func (c *Client) readStreamLoop(conn net.Conn, br *bufio.Reader, peer string, stopCh chan struct{}, rxCh chan rtspRxEvent) {
	defer c.wg.Done()
	for {
		item, err := ReadStreamItem(br)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		if item.IsInterleaved {
			c.mu.RLock()
			b, ok := c.chMap[item.Channel]
			c.mu.RUnlock()
			if ok {
				if b.rtcp {
					c.handleIncomingRTCP(b.tr, item.Data, peer, true, item.Channel)
				} else {
					c.handleIncomingRTP(b.tr, item.Data, peer, true, item.Channel)
				}
			}
			continue
		}
		c.totalRx.Add(1)
		c.logRTSP(core.DirRX, peer, item.Msg, item.Msg.IsResponse && item.Msg.StatusCode >= 400)
		if !item.Msg.IsResponse && item.Msg.Method == MethodRedirect {
			loc := item.Msg.Get("Location")
			c.recordEvent("REDIRECT", loc, false)
			// Respond 200 OK to server-initiated REDIRECT and close session cleanly.
			okResp := makeResponse(item.Msg, 200, "OK")
			_ = c.writeBytes(okResp.Encode())
			c.markDisconnected(conn, fmt.Errorf(core.Tr("收到服务端 REDIRECT -> %s", "Received server REDIRECT -> %s"), loc))
			return
		}
		select {
		case rxCh <- rtspRxEvent{msg: item.Msg}:
		default:
		}
	}
}

func (c *Client) handleIncomingRTCP(tr *clientTrack, raw []byte, peer string, interleaved bool, ch uint8) {
	c.totalRx.Add(1)
	summ, fields, isErr := DescribeRTCPCompound(raw)
	if interleaved {
		summ, _, fields, isErr = DescribeInterleaved(ch, raw, true, tr.media == "video")
	}
	if c.host != nil {
		c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: "RTCP", Summary: summ, RawHex: hexPreview(raw, 64), Fields: fields, IsError: isErr})
	}
	pkts, err := rtp.ParseCompound(raw)
	if err != nil {
		return
	}
	now := time.Now()
	for _, p := range pkts {
		switch x := p.(type) {
		case *rtp.SenderReport:
			tr.tracker.RecordSR(x.NTPTime, now)
			for _, rb := range x.Reports {
				if rtt, ok := rtp.ComputeRTT(now, rb.LSR, rb.DLSR); ok {
					tr.mu.Lock()
					tr.rttMs = float64(rtt.Microseconds()) / 1000.0
					tr.mu.Unlock()
				}
			}
		case *rtp.ReceiverReport:
			for _, rb := range x.Reports {
				if rtt, ok := rtp.ComputeRTT(now, rb.LSR, rb.DLSR); ok {
					tr.mu.Lock()
					tr.rttMs = float64(rtt.Microseconds()) / 1000.0
					tr.mu.Unlock()
				}
			}
		case *rtp.SourceDescription:
			for _, chObj := range x.Chunks {
				for _, it := range chObj.Items {
					if it.Type == rtp.SDESCName && it.Text != "" {
						c.mu.Lock()
						c.lastCName = it.Text
						c.mu.Unlock()
					}
				}
			}
		}
	}
	c.mu.Lock()
	c.lastRTCP = summ
	c.mu.Unlock()
}

func (c *Client) handleIncomingRTP(tr *clientTrack, raw []byte, peer string, interleaved bool, ch uint8) {
	pkt, err := rtp.ParsePacket(raw)
	if err != nil {
		c.totalErr.Add(1)
		return
	}
	tr.tracker.Update(pkt.SequenceNumber, pkt.Timestamp, time.Now(), len(pkt.Payload))
	n := tr.rxPkts.Add(1)
	tr.rxBytes.Add(uint64(len(pkt.Payload)))
	c.totalRx.Add(1)

	isH264 := tr.media == "video"
	isKeyLog := false
	if isH264 && tr.dep != nil {
		nalus, dropped, derr := tr.dep.Push(pkt.SequenceNumber, pkt.Payload)
		if derr != nil || dropped {
			c.totalErr.Add(1)
			isKeyLog = true
		}
		if len(nalus) > 0 {
			annex := rtp.JoinAnnexB(nalus...)
			c.recMu.Lock()
			if len(c.h264Buf)+len(annex) <= maxRecordedH264Bytes {
				c.h264Buf = append(c.h264Buf, annex...)
			}
			for _, u := range nalus {
				nt := u[0] & 0x1F
				if nt == rtp.NALIDR || nt == rtp.NALNonIDR {
					c.frameCount++
				}
				if nt == rtp.NALIDR || nt == rtp.NALSPS || nt == rtp.NALPPS {
					isKeyLog = true
				}
			}
			c.recMu.Unlock()
		}
	} else if tr.media == "audio" {
		var pcm []int16
		if pkt.PayloadType == rtp.PTPCMA {
			pcm = rtp.DecodePCMA(pkt.Payload)
		} else {
			pcm = rtp.DecodePCMU(pkt.Payload)
		}
		c.recMu.Lock()
		if len(c.pcmBuf)+len(pcm) <= maxRecordedPCMSamps {
			c.pcmBuf = append(c.pcmBuf, pcm...)
		}
		c.recMu.Unlock()
	}

	now := time.Now()
	c.recMu.Lock()
	c.byteWindow += uint64(len(raw))
	elapsed := now.Sub(c.winStart).Seconds()
	if elapsed >= 1.0 {
		c.kbps = float64(c.byteWindow*8) / 1000.0 / elapsed
		c.fps = float64(c.frameCount) / elapsed
		c.byteWindow = 0
		c.frameCount = 0
		c.winStart = now
	}
	c.recMu.Unlock()

	if c.host != nil && (isKeyLog || n == 1 || n%50 == 0) {
		var summ, fc string
		var fields []core.FieldDetail
		var isErr bool
		if interleaved {
			summ, fc, fields, isErr = DescribeInterleaved(ch, raw, false, isH264)
		} else {
			fc = "RTP"
			fields = DescribeRTPPacket(pkt, isH264)
			summ = fmt.Sprintf("RTP %s seq=%d ts=%d M=%t (%dB)", tr.trackID, pkt.SequenceNumber, pkt.Timestamp, pkt.Marker, len(pkt.Payload))
		}
		c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: fc, Summary: summ, RawHex: hexPreview(raw, 48), Fields: fields, IsError: isErr})
	}
}

func (c *Client) writeBytes(b []byte) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("RTSP 客户端未连接", "RTSP client is not connected"))
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(b)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		c.markDisconnected(conn, err)
	}
	return err
}

func (c *Client) doRequestWithAuth(method, uri string, hdrs []Header, body string) (Message, error) {
	resp, err := c.doRequest(method, uri, hdrs, body)
	if err != nil {
		return Message{}, err
	}
	if resp.StatusCode != 401 {
		return resp, nil
	}
	chal := resp.Get("WWW-Authenticate")
	c.mu.RLock()
	user, pass := c.cfg.UserName, c.cfg.Password
	c.mu.RUnlock()
	if chal == "" || user == "" {
		return resp, nil
	}
	authHdr := BuildAuthHeader(user, pass, chal, method, uri)
	hdrs2 := append(append([]Header(nil), hdrs...), Header{Name: "Authorization", Value: authHdr})
	return c.doRequest(method, uri, hdrs2, body)
}

func (c *Client) doRequest(method, uri string, hdrs []Header, body string) (Message, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	rxCh := c.rxCh
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	peer := net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
	c.mu.RUnlock()

	// Drain any stale buffered response before issuing request.
	for rxCh != nil {
		select {
		case <-rxCh:
		default:
			goto drained
		}
	}
drained:
	req := Message{Method: method, URI: uri, Version: Version10, Body: body}
	req.Set("CSeq", strconv.Itoa(int(c.cseq.Add(1))))
	req.Set("User-Agent", "ProtoSim-RTSP/1.0")
	for _, h := range hdrs {
		req.Set(h.Name, h.Value)
	}
	raw := req.Encode()
	if err := c.writeBytes(raw); err != nil {
		return Message{}, err
	}
	c.totalTx.Add(1)
	c.logRTSP(core.DirTX, peer, req, false)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-rxCh:
		if ev.err != nil {
			return Message{}, ev.err
		}
		return ev.msg, nil
	case <-timer.C:
		c.totalErr.Add(1)
		return Message{}, errors.New(core.Tr("等待 RTSP 响应超时", "Timed out waiting for RTSP response"))
	case <-stopCh:
		return Message{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) closeActiveConn(conn net.Conn, sessCh chan struct{}) {
	if sessCh != nil {
		select {
		case <-sessCh:
		default:
			close(sessCh)
		}
	}
	c.mu.Lock()
	tracks := append([]*clientTrack(nil), c.tracks...)
	c.tracks = nil
	c.chMap = make(map[uint8]struct{ tr *clientTrack; rtcp bool })
	c.mu.Unlock()
	for _, tr := range tracks {
		tr.closeUDP()
	}
	if conn != nil {
		_ = conn.Close()
	}
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	sessCh := c.sessionCh
	rxCh := c.rxCh
	rch := c.reconnectCh
	autoRec := c.cfg.AutoReconnect
	peer := net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
	c.conn = nil
	c.sessionCh = nil
	c.rtspState = sessionStateInit
	c.lastError = err.Error()
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	c.mu.Unlock()

	if rxCh != nil {
		select {
		case rxCh <- rtspRxEvent{err: err}:
		default:
		}
	}
	c.closeActiveConn(old, sessCh)
	c.logSys("DISCONNECT", peer, fmt.Sprintf(core.Tr("与 RTSP 服务端 %s 的连接已断开: %v", "Disconnected from RTSP server %s: %v"), peer, err), true)
	c.recordEvent("DISCONNECT", err.Error(), true)
	c.emitSnapshot()
	if autoRec && rch != nil {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) reconnectLoop(stopCh chan struct{}, rch chan bool) {
	defer c.wg.Done()
	for {
		var manual bool
		select {
		case <-stopCh:
			return
		case manual = <-rch:
		}
		first := true
		for {
			c.mu.RLock()
			running, connected, cfg := c.running, c.conn != nil, c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !(manual && first) {
				interval := time.Duration(core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)) * time.Millisecond
				t := time.NewTimer(interval)
				select {
				case <-stopCh:
					t.Stop()
					return
				case manual = <-rch:
					t.Stop()
				case <-t.C:
				}
			}
			first = false
			c.mu.RLock()
			running, connected, cfg = c.running, c.conn != nil, c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !cfg.AutoReconnect && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.emitSnapshot()
				break
			}
			manual = false
			c.reconnCnt.Add(1)
			peer := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			if err := c.connectAndStartSession(stopCh); err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if cfg.AutoReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("重连 RTSP %s 失败: %v", "Failed to reconnect RTSP %s: %v"), peer, err), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect {
					break
				}
				continue
			}
			c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("重新连接 RTSP 成功: %s", "Reconnected to RTSP %s"), peer), false)
			c.emitSnapshot()
			break
		}
	}
}

// Reconnect forces an immediate disconnect and reconnect cycle.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("RTSP 客户端未启动", "RTSP client is not running"))
	}
	old := c.conn
	sessCh := c.sessionCh
	c.conn = nil
	c.sessionCh = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()
	c.closeActiveConn(old, sessCh)
	c.emitSnapshot()
	select {
	case rch <- true:
	default:
	}
	return nil
}

// Pause sends RTSP PAUSE for the active session.
func (c *Client) Pause() (map[string]any, error) {
	c.mu.RLock()
	sid, base := c.sessionID, c.baseURL
	c.mu.RUnlock()
	if sid == "" {
		return nil, errors.New(core.Tr("无活跃 RTSP 会话", "No active RTSP session"))
	}
	resp, err := c.doRequestWithAuth(MethodPause, base, []Header{{Name: "Session", Value: sid}}, "")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 200 {
		c.mu.Lock()
		c.rtspState = sessionStateReady
		c.mu.Unlock()
		c.recordEvent("PAUSE", sid, false)
	}
	c.emitSnapshot()
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason}, nil
}

// Play sends RTSP PLAY (resume or seek with optional Range).
func (c *Client) Play(rangeHdr string) (map[string]any, error) {
	c.mu.RLock()
	sid, base, defRange := c.sessionID, c.baseURL, c.cfg.RangeStart
	c.mu.RUnlock()
	if sid == "" {
		return nil, errors.New(core.Tr("无活跃 RTSP 会话", "No active RTSP session"))
	}
	if strings.TrimSpace(rangeHdr) == "" {
		rangeHdr = defRange
	}
	resp, err := c.doRequestWithAuth(MethodPlay, base, []Header{
		{Name: "Session", Value: sid},
		{Name: "Range", Value: rangeHdr},
	}, "")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 200 {
		c.mu.Lock()
		c.rtspState = sessionStatePlaying
		c.mu.Unlock()
		c.recordEvent("PLAY", fmt.Sprintf("Range=%s", rangeHdr), false)
	}
	c.emitSnapshot()
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason, "rtpInfo": resp.Get("RTP-Info")}, nil
}

// GetParameter sends GET_PARAMETER (keepalive / query stats).
func (c *Client) GetParameter(body string) (map[string]any, error) {
	c.mu.RLock()
	sid, base := c.sessionID, c.baseURL
	c.mu.RUnlock()
	var hdrs []Header
	if sid != "" {
		hdrs = append(hdrs, Header{Name: "Session", Value: sid})
	}
	if strings.TrimSpace(body) != "" {
		hdrs = append(hdrs, Header{Name: "Content-Type", Value: "text/parameters"})
	}
	resp, err := c.doRequestWithAuth(MethodGetParameter, base, hdrs, body)
	if err != nil {
		return nil, err
	}
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason, "body": resp.Body}, nil
}

// SetParameter sends SET_PARAMETER.
func (c *Client) SetParameter(body string) (map[string]any, error) {
	c.mu.RLock()
	sid, base := c.sessionID, c.baseURL
	c.mu.RUnlock()
	var hdrs []Header
	if sid != "" {
		hdrs = append(hdrs, Header{Name: "Session", Value: sid})
	}
	if strings.TrimSpace(body) != "" {
		hdrs = append(hdrs, Header{Name: "Content-Type", Value: "text/parameters"})
	}
	resp, err := c.doRequestWithAuth(MethodSetParameter, base, hdrs, body)
	if err != nil {
		return nil, err
	}
	return map[string]any{"statusCode": resp.StatusCode, "reason": resp.Reason}, nil
}

// ExportH264 writes the depacketized Annex-B H.264 buffer to path for external ffplay/VLC verification.
func (c *Client) ExportH264(path string) (int, error) {
	c.recMu.Lock()
	data := append([]byte(nil), c.h264Buf...)
	c.recMu.Unlock()
	if len(data) == 0 {
		return 0, errors.New(core.Tr("尚未录制到 H.264 视频数据", "No H.264 video data recorded yet"))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return 0, err
	}
	return len(data), nil
}

// ExportWAV writes decoded 8 kHz G.711 PCM samples as a standard RIFF/WAVE file.
func (c *Client) ExportWAV(path string) (int, error) {
	c.recMu.Lock()
	pcm := append([]int16(nil), c.pcmBuf...)
	c.recMu.Unlock()
	if len(pcm) == 0 {
		return 0, errors.New(core.Tr("尚未录制到 G.711 音频数据", "No G.711 audio data recorded yet"))
	}
	wav := rtp.BuildWAV(pcm, int(rtp.ClockRateAudio))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	if err := os.WriteFile(path, wav, 0o644); err != nil {
		return 0, err
	}
	return len(wav), nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	sid := c.sessionID
	base := c.baseURL
	conn := c.conn
	sessCh := c.sessionCh
	stopCh := c.stopCh
	tracks := append([]*clientTrack(nil), c.tracks...)
	c.running = false
	c.state = core.ConnStateStopped
	c.rtspState = sessionStateInit
	c.sessionID = ""
	c.conn = nil
	c.sessionCh = nil
	c.stopCh = nil
	c.mu.Unlock()

	if conn != nil {
		for _, tr := range tracks {
			c.sendClientBYE(tr)
		}
		if sid != "" {
			req := Message{Method: MethodTeardown, URI: base, Version: Version10}
			req.Set("CSeq", strconv.Itoa(int(c.cseq.Add(1))))
			req.Set("Session", sid)
			c.writeMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
			_, _ = conn.Write(req.Encode())
			c.writeMu.Unlock()
		}
	}
	if stopCh != nil {
		close(stopCh)
	}
	c.closeActiveConn(conn, sessCh)
	c.wg.Wait()
	c.logSys("STOP", "", core.Tr("RTSP 客户端已断开并停止", "RTSP client disconnected and stopped"), false)
	c.emitSnapshot()
	return nil
}

func allocClientUDPPortPair() (*net.UDPConn, *net.UDPConn, int, int, error) {
	for i := 0; i < 64; i++ {
		c0, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
		if err != nil {
			return nil, nil, 0, 0, err
		}
		p := c0.LocalAddr().(*net.UDPAddr).Port
		if p%2 == 0 {
			c1, err := net.ListenUDP("udp", &net.UDPAddr{Port: p + 1})
			if err == nil {
				return c0, c1, p, p + 1, nil
			}
			_ = c0.Close()
			continue
		}
		_ = c0.Close()
		if p > 1024 {
			ev := p - 1
			cEven, err := net.ListenUDP("udp", &net.UDPAddr{Port: ev})
			if err == nil {
				cOdd, err2 := net.ListenUDP("udp", &net.UDPAddr{Port: ev + 1})
				if err2 == nil {
					return cEven, cOdd, ev, ev + 1, nil
				}
				_ = cEven.Close()
			}
		}
	}
	return nil, nil, 0, 0, errors.New(core.Tr("无法分配客户端偶奇 UDP 端口对", "Unable to allocate client even/odd UDP port pair"))
}

// SnapshotMap returns full client state for UI polling / events.
func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	state := c.state
	rtspState := c.rtspState
	sid := c.sessionID
	lastErr := c.lastError
	lastRTCP := c.lastRTCP
	lastCName := c.lastCName
	sdpRaw := c.serverSDP
	hist := append([]ActionRecord(nil), c.history...)
	var depStats rtp.H264DepacketizerStats
	var vRx, aRx, vTx, aTx uint64
	var lossPct, jitterMs, rttMs float64
	var cumLost int32
	for _, tr := range c.tracks {
		if tr.media == "video" {
			vRx += tr.rxPkts.Load()
			vTx += tr.txPkts.Load()
			if tr.dep != nil {
				depStats = tr.dep.Stats()
			}
		} else {
			aRx += tr.rxPkts.Load()
			aTx += tr.txPkts.Load()
		}
		ps := tr.tracker.PeekStats()
		if ps.LossPct > lossPct {
			lossPct = ps.LossPct
		}
		if ps.JitterMs > jitterMs {
			jitterMs = ps.JitterMs
		}
		if ps.CumulativeLost > cumLost {
			cumLost = ps.CumulativeLost
		}
		tr.mu.Lock()
		if tr.rttMs > rttMs {
			rttMs = tr.rttMs
		}
		tr.mu.Unlock()
	}
	c.mu.RUnlock()

	c.recMu.Lock()
	h264Bytes := len(c.h264Buf)
	pcmSamples := len(c.pcmBuf)
	fps, kbps := c.fps, c.kbps
	c.recMu.Unlock()

	return map[string]any{
		"config": cfg,
		"status": map[string]any{
			"state":          state,
			"connected":      state == core.ConnStateConnected,
			"rtspState":      rtspState,
			"sessionId":      sid,
			"peer":           net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
			"lastError":      lastErr,
			"lastRtcp":       lastRTCP,
			"lastCName":      lastCName,
			"serverSdp":      sdpRaw,
			"videoRxPkts":    vRx,
			"audioRxPkts":    aRx,
			"videoTxPkts":    vTx,
			"audioTxPkts":    aTx,
			"fps":            fps,
			"bitrateKbps":    kbps,
			"lossPct":        lossPct,
			"cumLost":        cumLost,
			"jitterMs":       jitterMs,
			"rttMs":          rttMs,
			"spsCount":       depStats.SPSCount,
			"ppsCount":       depStats.PPSCount,
			"idrFrames":      depStats.IDRFrames,
			"pFrames":        depStats.PFrames,
			"fuasCompleted":  depStats.FUAsCompleted,
			"fuasDropped":    depStats.FUAsDropped,
			"invalidSE":      depStats.InvalidSE,
			"recordedH264B":  h264Bytes,
			"recordedWavSmp": pcmSamples,
			"totalTx":        c.totalTx.Load(),
			"totalRx":        c.totalRx.Load(),
			"totalErr":       c.totalErr.Load(),
			"reconnectCount": c.reconnCnt.Load(),
		},
		"history": hist,
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("rtsp:client", c.SnapshotMap())
	}
}
