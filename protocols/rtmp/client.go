package rtmp

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type errNoReconnect struct {
	err error
}

func (e errNoReconnect) Error() string { return e.err.Error() }
func (e errNoReconnect) Unwrap() error { return e.err }

// Client implements an RTMP 1.0 / RTMPS client supporting both play (subscriber)
// and publish (pushing pure-Go synthesized H.264 I_PCM + P_Skip stream) modes,
// background disconnect detection, and configurable auto-reconnect.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	cr          *ChunkReader
	cw          *ChunkWriter
	peer        string
	state       string
	lastError   string
	authPaused  bool
	streamID    uint32
	peerWinAck  uint32
	stopCh      chan struct{}
	reconnectCh chan bool // true = manual immediate retry
	connStopCh  chan struct{}
	wg          sync.WaitGroup
	writeMu     sync.Mutex

	// Media telemetry
	videoPackets atomic.Uint64
	audioPackets atomic.Uint64
	keyframes    atomic.Uint64
	totalTx      atomic.Uint64
	totalRx      atomic.Uint64
	totalErr     atomic.Uint64
	reconnCnt    atomic.Uint64
	bytesMedia   atomic.Uint64

	statMu           sync.Mutex
	lastStatusCode   string
	lastStatusDesc   string
	width            int
	height           int
	videoCodec       string
	audioCodec       string
	lastTSMs         uint32
	lastVideoTS      uint32
	lastAudioTS      uint32
	framesSinceKF    uint64
	lastGOP          uint64
	rateWinStart     time.Time
	rateWinFrames    uint64
	rateWinBytes     uint64
	fps              float64
	bitrateKbps      float64
	metaSummary      string
	lastPingTS       uint32
	lastPingSentAt   time.Time
	rttMs            int64
	history          []ActionRecord
	histSeq          atomic.Uint64
	lastEmit         atomic.Int64
}

// NewClient constructs a stopped RTMP client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:         host,
		cfg:          DefaultClientConfig(),
		state:        core.ConnStateStopped,
		peerWinAck:   2500000,
		rateWinStart: time.Now(),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) ResetStats() {
	c.videoPackets.Store(0)
	c.audioPackets.Store(0)
	c.keyframes.Store(0)
	c.totalTx.Store(0)
	c.totalRx.Store(0)
	c.totalErr.Store(0)
	c.bytesMedia.Store(0)
	c.statMu.Lock()
	c.framesSinceKF = 0
	c.lastGOP = 0
	c.fps = 0
	c.bitrateKbps = 0
	c.rateWinStart = time.Now()
	c.rateWinFrames = 0
	c.rateWinBytes = 0
	c.statMu.Unlock()
	c.emitSnapshot(true)
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("RTMP 客户端已在运行", "RTMP client is already running"))
	}
	c.cfg = cfg
	c.authPaused = false
	c.lastError = ""
	c.state = core.ConnStateDisconnected
	c.mu.Unlock()

	conn, cr, cw, streamID, err := c.dialAndStartSession(cfg)
	if err != nil {
		c.totalErr.Add(1)
		var nr errNoReconnect
		c.mu.Lock()
		c.lastError = err.Error()
		c.state = core.ConnStateDisconnected
		c.authPaused = errors.As(err, &nr)
		c.mu.Unlock()
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		c.logSys("ERROR", addr, fmt.Sprintf(core.Tr("RTMP 连接失败: %v", "RTMP connection failed: %v"), err), true)
		c.recordAction("ERROR", err.Error(), true)
		c.emitSnapshot(true)
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	connStopCh := make(chan struct{})

	c.mu.Lock()
	c.running = true
	c.conn = conn
	c.cr = cr
	c.cw = cw
	c.peer = conn.RemoteAddr().String()
	c.streamID = streamID
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.authPaused = false
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.connStopCh = connStopCh
	c.wg.Add(2)
	if cfg.Mode == ModePublish {
		c.wg.Add(1)
	}
	c.mu.Unlock()

	c.statMu.Lock()
	c.rateWinStart = time.Now()
	c.rateWinFrames = 0
	c.rateWinBytes = 0
	c.statMu.Unlock()

	maskedKey := RedactStreamKey(cfg.StreamKey, cfg.MaskStreamKey)
	c.logSys("CONNECT", conn.RemoteAddr().String(), fmt.Sprintf(core.Tr("RTMP 已连接: %s (%s %s/%s)", "RTMP connected: %s (%s %s/%s)"),
		conn.RemoteAddr().String(), cfg.Mode, cfg.App, maskedKey), false)
	c.recordAction("CONNECT", fmt.Sprintf("%s %s/%s", cfg.Mode, cfg.App, maskedKey), false)

	go c.readLoop(conn, cr, conn.RemoteAddr().String(), stopCh, connStopCh)
	go c.reconnectLoop(stopCh, rch)
	if cfg.Mode == ModePublish {
		go c.publishLoop(cfg, connStopCh, stopCh)
	}
	c.emitSnapshot(true)
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	connStopCh := c.connStopCh
	conn := c.conn
	cw := c.cw
	cfg := c.cfg
	sid := c.streamID
	c.conn = nil
	c.stopCh = nil
	c.connStopCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if conn != nil && cfg.Mode == ModePublish {
		c.writeMu.Lock()
		_ = conn.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
		if cw != nil {
			if p, err := EncodeAMF0Values("FCUnpublish", float64(0), nil, cfg.StreamKey); err == nil {
				_, _, _ = cw.WriteMessage(CSIDCommand, 0, MsgAMF0Cmd, 0, p)
			}
			if p, err := EncodeAMF0Values("closeStream", float64(0), nil); err == nil {
				_, _, _ = cw.WriteMessage(CSIDCommand, 0, MsgAMF0Cmd, sid, p)
			}
			if p, err := EncodeAMF0Values("deleteStream", float64(0), nil, float64(sid)); err == nil {
				_, _, _ = cw.WriteMessage(CSIDCommand, 0, MsgAMF0Cmd, 0, p)
			}
		}
		c.writeMu.Unlock()
	}

	if connStopCh != nil {
		close(connStopCh)
	}
	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", "", core.Tr("RTMP 客户端已停止", "RTMP client stopped"), false)
	c.emitSnapshot(true)
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("RTMP 客户端未启动", "RTMP client is not started"))
	}
	conn := c.conn
	connStopCh := c.connStopCh
	c.conn = nil
	c.connStopCh = nil
	c.authPaused = false
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if connStopCh != nil {
		close(connStopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.emitSnapshot(true)
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) SendPing() error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("客户端未连接", "Client not connected"))
	}
	ts := localEpochMs()
	c.statMu.Lock()
	c.lastPingTS = ts
	c.lastPingSentAt = time.Now()
	c.statMu.Unlock()
	return c.writeMsg(CSIDControl, 0, MsgUserControl, 0, BuildPingRequest(ts))
}

func (c *Client) SendBufferLength(ms uint32) error {
	c.mu.RLock()
	conn := c.conn
	sid := c.streamID
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("客户端未连接", "Client not connected"))
	}
	return c.writeMsg(CSIDControl, 0, MsgUserControl, 0, BuildSetBufferLength(sid, ms))
}

func (c *Client) SetReceiveAV(audio, video bool) error {
	c.mu.RLock()
	conn := c.conn
	sid := c.streamID
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("客户端未连接", "Client not connected"))
	}
	pa, err := EncodeAMF0Values("receiveAudio", float64(0), nil, audio)
	if err != nil {
		return err
	}
	if err := c.writeMsg(CSIDCommand, 0, MsgAMF0Cmd, sid, pa); err != nil {
		return err
	}
	pv, err := EncodeAMF0Values("receiveVideo", float64(0), nil, video)
	if err != nil {
		return err
	}
	return c.writeMsg(CSIDCommand, 0, MsgAMF0Cmd, sid, pv)
}

func (c *Client) dialAndStartSession(cfg ClientConfig) (net.Conn, *ChunkReader, *ChunkWriter, uint32, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialer := &net.Dialer{Timeout: time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond}
	var conn net.Conn
	var err error
	if cfg.Transport == "tls" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			InsecureSkipVerify: cfg.InsecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return nil, nil, nil, 0, err
	}

	peer := conn.RemoteAddr().String()
	_ = conn.SetDeadline(time.Now().Add(time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond))

	_, err = ClientHandshake(conn, false, func(dir core.Direction, info HandshakeInfo, rawPreview []byte, isErr bool) {
		sum, fc, fields := DescribeHandshake(info)
		if dir == core.DirTX {
			c.totalTx.Add(1)
		} else {
			c.totalRx.Add(1)
		}
		c.logRaw(dir, peer, fc, sum, hexPreview(rawPreview, 24), fields, isErr)
	})
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, 0, err
	}

	cr := NewChunkReader(conn)
	cw := NewChunkWriter(conn)
	scheme := "rtmp"
	if cfg.Transport == "tls" {
		scheme = "rtmps"
	}
	tcURL := fmt.Sprintf("%s://%s:%d/%s", scheme, cfg.Host, cfg.Port, cfg.App)

	writeOne := func(csid, ts uint32, msgType uint8, sid uint32, payload []byte) error {
		hdr, _, werr := cw.WriteMessage(csid, ts, msgType, sid, payload)
		if werr != nil {
			return werr
		}
		msg := &Message{CSID: csid, Timestamp: ts, MsgLen: uint32(len(payload)), TypeID: msgType, StreamID: sid, Payload: payload, Header: hdr}
		c.logMsg(core.DirTX, peer, msg, cfg.MaskStreamKey, false)
		return nil
	}

	// Send optional client SetChunkSize
	if cfg.ChunkSize > DefaultChunkSize {
		if err := writeOne(CSIDControl, 0, MsgSetChunkSize, 0, BuildSetChunkSize(cfg.ChunkSize)); err != nil {
			_ = conn.Close()
			return nil, nil, nil, 0, err
		}
		_ = cw.SetChunkSize(cfg.ChunkSize)
	}

	// 1. connect
	cmdObj := AMFObject{
		{Key: "app", Value: cfg.App},
		{Key: "flashVer", Value: "FMLE/3.0 (compatible; ProtoSim)"},
		{Key: "tcUrl", Value: tcURL},
		{Key: "fpad", Value: false},
		{Key: "audioCodecs", Value: float64(0x0400)}, // AAC
		{Key: "videoCodecs", Value: float64(0x0080)}, // H.264
		{Key: "videoFunction", Value: float64(1)},
		{Key: "objectEncoding", Value: float64(0)},
	}
	connPayload, err := EncodeAMF0Values("connect", float64(1), cmdObj)
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, 0, err
	}
	if err := writeOne(CSIDCommand, 0, MsgAMF0Cmd, 0, connPayload); err != nil {
		_ = conn.Close()
		return nil, nil, nil, 0, err
	}

	if err := c.waitCmdResult(cr, cw, peer, cfg, 1, writeOne); err != nil {
		_ = conn.Close()
		return nil, nil, nil, 0, err
	}

	// 2. createStream
	csPayload, _ := EncodeAMF0Values("createStream", float64(2), nil)
	if err := writeOne(CSIDCommand, 0, MsgAMF0Cmd, 0, csPayload); err != nil {
		_ = conn.Close()
		return nil, nil, nil, 0, err
	}
	streamID, err := c.waitCreateStream(cr, cw, peer, cfg, 2, writeOne)
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, 0, err
	}

	if cfg.Mode == ModePublish {
		// OBS/FFmpeg compatible FMLE sequence
		relPayload, _ := EncodeAMF0Values("releaseStream", float64(3), nil, cfg.StreamKey)
		_ = writeOne(CSIDCommand, 0, MsgAMF0Cmd, 0, relPayload)
		fcPayload, _ := EncodeAMF0Values("FCPublish", float64(4), nil, cfg.StreamKey)
		_ = writeOne(CSIDCommand, 0, MsgAMF0Cmd, 0, fcPayload)
		pubPayload, _ := EncodeAMF0Values("publish", float64(0), nil, cfg.StreamKey, "live")
		if err := writeOne(CSIDCommand, 0, MsgAMF0Cmd, streamID, pubPayload); err != nil {
			_ = conn.Close()
			return nil, nil, nil, 0, err
		}
		if err := c.waitPublishStart(cr, cw, peer, cfg, writeOne); err != nil {
			_ = conn.Close()
			return nil, nil, nil, 0, err
		}
	} else {
		_ = writeOne(CSIDControl, 0, MsgUserControl, 0, BuildSetBufferLength(streamID, cfg.BufferLengthMs))
		playPayload, _ := EncodeAMF0Values("play", float64(0), nil, cfg.StreamKey, float64(-2), float64(-1), true)
		if err := writeOne(CSIDCommand, 0, MsgAMF0Cmd, streamID, playPayload); err != nil {
			_ = conn.Close()
			return nil, nil, nil, 0, err
		}
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, cr, cw, streamID, nil
}

func (c *Client) handleControlInline(msg *Message, cr *ChunkReader, writeOne func(uint32, uint32, uint8, uint32, []byte) error) {
	switch msg.TypeID {
	case MsgSetChunkSize:
		if len(msg.Payload) >= 4 {
			_ = cr.SetChunkSize(binary.BigEndian.Uint32(msg.Payload[:4]) & MaxChunkSize)
		}
	case MsgAbort:
		if len(msg.Payload) >= 4 {
			cr.Abort(binary.BigEndian.Uint32(msg.Payload[:4]))
		}
	case MsgWindowAckSize:
		if len(msg.Payload) >= 4 {
			c.mu.Lock()
			c.peerWinAck = binary.BigEndian.Uint32(msg.Payload[:4])
			c.mu.Unlock()
		}
	case MsgUserControl:
		if len(msg.Payload) >= 6 && binary.BigEndian.Uint16(msg.Payload[:2]) == UCMPingRequest {
			ts := binary.BigEndian.Uint32(msg.Payload[2:6])
			_ = writeOne(CSIDControl, 0, MsgUserControl, 0, BuildPingResponse(ts))
		}
	}
}

func (c *Client) waitCmdResult(cr *ChunkReader, cw *ChunkWriter, peer string, cfg ClientConfig, expectTx float64, writeOne func(uint32, uint32, uint8, uint32, []byte) error) error {
	for i := 0; i < 64; i++ {
		msg, err := cr.ReadMessage()
		if err != nil {
			return err
		}
		c.logMsg(core.DirRX, peer, msg, cfg.MaskStreamKey, false)
		c.handleControlInline(msg, cr, writeOne)
		if msg.TypeID != MsgAMF0Cmd {
			continue
		}
		vals, err := DecodeAMF0Values(msg.Payload)
		if err != nil || len(vals) < 2 {
			continue
		}
		name, _ := vals[0].(string)
		tx, _ := vals[1].(float64)
		if tx != expectTx {
			continue
		}
		if name == "_error" {
			code, desc := extractStatusInfo(vals)
			c.setStatus(code, desc)
			return errNoReconnect{err: fmt.Errorf(core.Tr("connect 被拒绝: %s (%s)", "connect rejected: %s (%s)"), code, desc)}
		}
		if name == "_result" {
			code, desc := extractStatusInfo(vals)
			c.setStatus(code, desc)
			return nil
		}
	}
	return errors.New(core.Tr("等待 connect _result 超时", "Timed out waiting for connect _result"))
}

func (c *Client) waitCreateStream(cr *ChunkReader, cw *ChunkWriter, peer string, cfg ClientConfig, expectTx float64, writeOne func(uint32, uint32, uint8, uint32, []byte) error) (uint32, error) {
	for i := 0; i < 64; i++ {
		msg, err := cr.ReadMessage()
		if err != nil {
			return 0, err
		}
		c.logMsg(core.DirRX, peer, msg, cfg.MaskStreamKey, false)
		c.handleControlInline(msg, cr, writeOne)
		if msg.TypeID != MsgAMF0Cmd {
			continue
		}
		vals, err := DecodeAMF0Values(msg.Payload)
		if err != nil || len(vals) < 4 {
			continue
		}
		name, _ := vals[0].(string)
		tx, _ := vals[1].(float64)
		if tx != expectTx {
			continue
		}
		if name == "_error" {
			return 0, errors.New(core.Tr("createStream 被拒绝", "createStream rejected"))
		}
		if name == "_result" {
			if sid, ok := vals[3].(float64); ok && sid >= 1 {
				return uint32(sid), nil
			}
			return 1, nil
		}
	}
	return 0, errors.New(core.Tr("等待 createStream _result 超时", "Timed out waiting for createStream _result"))
}

func (c *Client) waitPublishStart(cr *ChunkReader, cw *ChunkWriter, peer string, cfg ClientConfig, writeOne func(uint32, uint32, uint8, uint32, []byte) error) error {
	for i := 0; i < 64; i++ {
		msg, err := cr.ReadMessage()
		if err != nil {
			return err
		}
		c.logMsg(core.DirRX, peer, msg, cfg.MaskStreamKey, false)
		c.handleControlInline(msg, cr, writeOne)
		if msg.TypeID != MsgAMF0Cmd {
			continue
		}
		vals, err := DecodeAMF0Values(msg.Payload)
		if err != nil || len(vals) == 0 {
			continue
		}
		name, _ := vals[0].(string)
		if name != "onStatus" {
			continue
		}
		code, desc := extractStatusInfo(vals)
		c.setStatus(code, desc)
		if code == "NetStream.Publish.Start" {
			return nil
		}
		if strings.Contains(code, "BadName") || strings.Contains(code, "Failed") || strings.Contains(code, "Rejected") {
			return errNoReconnect{err: fmt.Errorf(core.Tr("publish 被拒绝: %s (%s)", "publish rejected: %s (%s)"), code, desc)}
		}
	}
	return errors.New(core.Tr("等待 onStatus(NetStream.Publish.Start) 超时", "Timed out waiting for onStatus(NetStream.Publish.Start)"))
}

func (c *Client) publishLoop(cfg ClientConfig, connStopCh, stopCh <-chan struct{}) {
	defer c.wg.Done()
	c.mu.RLock()
	sid := c.streamID
	c.mu.RUnlock()

	gen := NewSynthVideoGenerator(cfg.SynthWidth, cfg.SynthHeight, cfg.SynthFPS, cfg.SynthGOP, cfg.SynthAudioMode)
	metaBytes, err := EncodeAMF0Values("@setDataFrame", "onMetaData", gen.MetaData())
	if err == nil {
		if err := c.writeMsg(CSIDData, 0, MsgAMF0Data, sid, metaBytes); err != nil {
			return
		}
	}
	if err := c.writeMsg(CSIDVideo, 0, MsgVideo, sid, gen.AVCSeqHeader()); err != nil {
		return
	}
	if aacSeq := gen.AACSeqHeader(); len(aacSeq) > 0 {
		if err := c.writeMsg(CSIDAudio, 0, MsgAudio, sid, aacSeq); err != nil {
			return
		}
	}

	c.statMu.Lock()
	c.width = gen.Width
	c.height = gen.Height
	c.videoCodec = "H.264/AVC (I_PCM+P_Skip)"
	if cfg.SynthAudioMode == AudioModeAACSilence {
		c.audioCodec = "AAC-LC 44.1kHz Stereo"
	} else {
		c.audioCodec = "None"
	}
	c.statMu.Unlock()

	ticker := time.NewTicker(time.Duration(1000/gen.FPS) * time.Millisecond)
	defer ticker.Stop()

	aacDurMs := 1024.0 * 1000.0 / 44100.0
	var nextAudioMs float64
	var vts uint32

	for {
		select {
		case <-stopCh:
			return
		case <-connStopCh:
			return
		case <-ticker.C:
			if gen.AudioMode == AudioModeAACSilence {
				for nextAudioMs <= float64(vts) {
					ap := gen.AudioFramePayload()
					if err := c.writeMsg(CSIDAudio, uint32(nextAudioMs), MsgAudio, sid, ap); err != nil {
						return
					}
					c.audioPackets.Add(1)
					c.bytesMedia.Add(uint64(len(ap)))
					c.recordRate(len(ap), false, uint32(nextAudioMs), false)
					nextAudioMs += aacDurMs
				}
			}
			vp, isKey, _ := gen.NextVideoFrame()
			if err := c.writeMsg(CSIDVideo, vts, MsgVideo, sid, vp); err != nil {
				return
			}
			c.videoPackets.Add(1)
			if isKey {
				c.keyframes.Add(1)
			}
			c.bytesMedia.Add(uint64(len(vp)))
			c.recordRate(len(vp), true, vts, isKey)
			vts += uint32(1000 / gen.FPS)
			c.emitSnapshot(false)
		}
	}
}

func (c *Client) readLoop(conn net.Conn, cr *ChunkReader, peer string, stopCh <-chan struct{}, connStopCh chan struct{}) {
	defer c.wg.Done()
	var discErr error
	for {
		msg, err := cr.ReadMessage()
		if err != nil {
			discErr = err
			break
		}
		cfg := c.GetConfig()
		c.logMsg(core.DirRX, peer, msg, cfg.MaskStreamKey, false)

		switch msg.TypeID {
		case MsgSetChunkSize:
			if len(msg.Payload) >= 4 {
				_ = cr.SetChunkSize(binary.BigEndian.Uint32(msg.Payload[:4]) & MaxChunkSize)
			}
		case MsgAbort:
			if len(msg.Payload) >= 4 {
				cr.Abort(binary.BigEndian.Uint32(msg.Payload[:4]))
			}
		case MsgWindowAckSize:
			if len(msg.Payload) >= 4 {
				c.mu.Lock()
				c.peerWinAck = binary.BigEndian.Uint32(msg.Payload[:4])
				c.mu.Unlock()
			}
		case MsgUserControl:
			if len(msg.Payload) >= 2 {
				ev := binary.BigEndian.Uint16(msg.Payload[:2])
				if ev == UCMPingRequest && len(msg.Payload) >= 6 {
					ts := binary.BigEndian.Uint32(msg.Payload[2:6])
					_ = c.writeMsg(CSIDControl, 0, MsgUserControl, 0, BuildPingResponse(ts))
				} else if ev == UCMPingResponse && len(msg.Payload) >= 6 {
					ts := binary.BigEndian.Uint32(msg.Payload[2:6])
					c.statMu.Lock()
					if ts == c.lastPingTS && !c.lastPingSentAt.IsZero() {
						c.rttMs = time.Since(c.lastPingSentAt).Milliseconds()
					}
					c.statMu.Unlock()
				} else if ev == UCMStreamEOF {
					c.recordAction("StreamEOF", core.Tr("收到服务端 StreamEOF", "Received server StreamEOF"), false)
				}
			}
		case MsgAMF0Data, MsgAMF3Data:
			var vals []any
			if msg.TypeID == MsgAMF3Data {
				vals, _, _ = UnwrapAMF3Payload(msg.Payload)
			} else {
				vals, _ = DecodeAMF0Values(msg.Payload)
			}
			_, clean, _ := StripSetDataFrame(vals)
			if len(clean) >= 2 {
				c.captureMeta(clean[1])
			}
		case MsgAMF0Cmd, MsgAMF3Cmd:
			var vals []any
			if msg.TypeID == MsgAMF3Cmd {
				vals, _, _ = UnwrapAMF3Payload(msg.Payload)
			} else {
				vals, _ = DecodeAMF0Values(msg.Payload)
			}
			if len(vals) > 0 {
				if name, _ := vals[0].(string); name == "onStatus" {
					code, desc := extractStatusInfo(vals)
					c.setStatus(code, desc)
					c.recordAction("onStatus", code+" "+desc, strings.Contains(code, "NotFound") || strings.Contains(code, "Failed"))
				}
			}
		case MsgVideo:
			c.videoPackets.Add(1)
			c.bytesMedia.Add(uint64(len(msg.Payload)))
			vi, err := ParseVideoTag(msg.Payload)
			isKey := false
			if err == nil {
				c.statMu.Lock()
				c.videoCodec = videoCodecName(vi.CodecID)
				c.statMu.Unlock()
				if !vi.IsExHeader && vi.CodecID == VideoCodecAVC && vi.AVCPacketType == AVCPacketNALU && vi.FrameType == VideoFrameKey {
					isKey = true
					c.keyframes.Add(1)
				}
			}
			c.recordRate(len(msg.Payload), true, msg.Timestamp, isKey)
		case MsgAudio:
			c.audioPackets.Add(1)
			c.bytesMedia.Add(uint64(len(msg.Payload)))
			ai, err := ParseAudioTag(msg.Payload)
			if err == nil {
				c.statMu.Lock()
				c.audioCodec = audioFormatName(ai.SoundFormat)
				c.statMu.Unlock()
			}
			c.recordRate(len(msg.Payload), false, msg.Timestamp, false)
		}

		c.mu.RLock()
		winAck := c.peerWinAck
		c.mu.RUnlock()
		if seq, need := cr.ShouldAck(winAck); need {
			_ = c.writeMsg(CSIDControl, 0, MsgAck, 0, BuildAck(seq))
		}
		c.emitSnapshot(false)
	}

	select {
	case <-stopCh:
		return
	default:
	}

	c.mu.Lock()
	if c.conn == conn {
		c.conn = nil
		if c.connStopCh == connStopCh {
			close(connStopCh)
			c.connStopCh = nil
		}
		c.state = core.ConnStateDisconnected
		if discErr != nil {
			c.lastError = discErr.Error()
		}
	}
	willReconn := c.running && c.cfg.AutoReconnect && !c.authPaused
	if willReconn {
		c.state = core.ConnStateReconnecting
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = conn.Close()
	c.logSys("DISCONNECT", peer, fmt.Sprintf(core.Tr("RTMP 连接已断开: %v", "RTMP connection lost: %v"), discErr), true)
	c.recordAction("DISCONNECT", fmt.Sprintf("%v", discErr), true)
	c.emitSnapshot(true)

	if willReconn {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) reconnectLoop(stopCh <-chan struct{}, rch chan bool) {
	defer c.wg.Done()
	for {
		var immediate bool
		select {
		case <-stopCh:
			return
		case immediate = <-rch:
		}
		if !immediate {
			c.mu.RLock()
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			auto := c.cfg.AutoReconnect && !c.authPaused && c.running
			c.mu.RUnlock()
			if !auto {
				continue
			}
			t := time.NewTimer(interval)
			select {
			case <-stopCh:
				t.Stop()
				return
			case <-t.C:
			}
		}

		c.mu.RLock()
		cfg := c.cfg
		running := c.running
		alreadyConn := c.conn != nil
		c.mu.RUnlock()
		if !running || alreadyConn {
			continue
		}

		c.mu.Lock()
		c.state = core.ConnStateReconnecting
		c.mu.Unlock()
		c.emitSnapshot(true)

		conn, cr, cw, streamID, err := c.dialAndStartSession(cfg)
		if err != nil {
			c.totalErr.Add(1)
			var nr errNoReconnect
			c.mu.Lock()
			c.lastError = err.Error()
			c.authPaused = errors.As(err, &nr)
			c.state = core.ConnStateDisconnected
			keepTrying := c.running && c.cfg.AutoReconnect && !c.authPaused
			if keepTrying {
				c.state = core.ConnStateReconnecting
			}
			c.mu.Unlock()
			c.logSys("RECONNECT", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
				fmt.Sprintf(core.Tr("RTMP 重连失败: %v", "RTMP reconnect failed: %v"), err), true)
			c.emitSnapshot(true)
			if keepTrying {
				select {
				case rch <- false:
				default:
				}
			}
			continue
		}

		c.reconnCnt.Add(1)
		connStopCh := make(chan struct{})
		c.mu.Lock()
		if !c.running {
			c.mu.Unlock()
			_ = conn.Close()
			return
		}
		c.conn = conn
		c.cr = cr
		c.cw = cw
		c.peer = conn.RemoteAddr().String()
		c.streamID = streamID
		c.connStopCh = connStopCh
		c.state = core.ConnStateConnected
		c.lastError = ""
		c.authPaused = false
		c.wg.Add(1)
		if cfg.Mode == ModePublish {
			c.wg.Add(1)
		}
		c.mu.Unlock()

		c.logSys("RECONNECT", conn.RemoteAddr().String(), core.Tr("RTMP 重连成功", "RTMP reconnected successfully"), false)
		c.recordAction("RECONNECT", conn.RemoteAddr().String(), false)
		go c.readLoop(conn, cr, conn.RemoteAddr().String(), stopCh, connStopCh)
		if cfg.Mode == ModePublish {
			go c.publishLoop(cfg, connStopCh, stopCh)
		}
		c.emitSnapshot(true)
	}
}

func (c *Client) writeMsg(csid, ts uint32, msgType uint8, sid uint32, payload []byte) error {
	c.mu.RLock()
	conn := c.conn
	cw := c.cw
	peer := c.peer
	mask := c.cfg.MaskStreamKey
	c.mu.RUnlock()
	if conn == nil || cw == nil {
		return errors.New(core.Tr("未连接", "Not connected"))
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	hdr, _, err := cw.WriteMessage(csid, ts, msgType, sid, payload)
	c.writeMu.Unlock()
	if err != nil {
		return err
	}
	msg := &Message{CSID: csid, Timestamp: ts, MsgLen: uint32(len(payload)), TypeID: msgType, StreamID: sid, Payload: payload, Header: hdr}
	c.logMsg(core.DirTX, peer, msg, mask, false)
	return nil
}

func (c *Client) recordRate(nBytes int, isVideo bool, ts uint32, isKey bool) {
	c.statMu.Lock()
	c.lastTSMs = ts
	if isVideo {
		c.lastVideoTS = ts
		c.rateWinFrames++
		if isKey {
			if c.framesSinceKF > 0 {
				c.lastGOP = c.framesSinceKF
			}
			c.framesSinceKF = 1
		} else {
			c.framesSinceKF++
		}
	} else {
		c.lastAudioTS = ts
	}
	c.rateWinBytes += uint64(nBytes)
	elapsed := time.Since(c.rateWinStart).Seconds()
	if elapsed >= 0.5 {
		c.fps = float64(c.rateWinFrames) / elapsed
		c.bitrateKbps = float64(c.rateWinBytes*8) / elapsed / 1000.0
		c.rateWinStart = time.Now()
		c.rateWinFrames = 0
		c.rateWinBytes = 0
	}
	c.statMu.Unlock()
}

func (c *Client) captureMeta(v any) {
	var get func(string) (any, bool)
	switch obj := v.(type) {
	case AMFECMAArray:
		get = obj.Get
	case AMFObject:
		get = obj.Get
	default:
		return
	}
	var parts []string
	c.statMu.Lock()
	if w, ok := get("width"); ok {
		if wf, ok := w.(float64); ok {
			c.width = int(wf)
			parts = append(parts, fmt.Sprintf("w=%d", c.width))
		}
	}
	if h, ok := get("height"); ok {
		if hf, ok := h.(float64); ok {
			c.height = int(hf)
			parts = append(parts, fmt.Sprintf("h=%d", c.height))
		}
	}
	if f, ok := get("framerate"); ok {
		parts = append(parts, "fps="+FormatAMF0Short(f))
	}
	if vc, ok := get("videocodecid"); ok {
		parts = append(parts, "vc="+FormatAMF0Short(vc))
	}
	if ac, ok := get("audiocodecid"); ok {
		parts = append(parts, "ac="+FormatAMF0Short(ac))
	}
	c.metaSummary = strings.Join(parts, ", ")
	c.statMu.Unlock()
}

func (c *Client) setStatus(code, desc string) {
	c.statMu.Lock()
	c.lastStatusCode = code
	c.lastStatusDesc = desc
	c.statMu.Unlock()
}

func (c *Client) recordAction(ev, detail string, isErr bool) {
	rec := ActionRecord{
		ID:      fmt.Sprintf("a-%d", c.histSeq.Add(1)),
		Time:    time.Now().Format("15:04:05"),
		Event:   ev,
		Detail:  detail,
		IsError: isErr,
	}
	c.statMu.Lock()
	c.history = append([]ActionRecord{rec}, c.history...)
	if len(c.history) > 80 {
		c.history = c.history[:80]
	}
	c.statMu.Unlock()
}

func (c *Client) logMsg(dir core.Direction, peer string, msg *Message, maskKey bool, forceErr bool) {
	sum, fc, fields, rawHex, isErr := DescribeMessage(msg, maskKey)
	if forceErr {
		isErr = true
	}
	if dir == core.DirTX {
		c.totalTx.Add(1)
	} else {
		c.totalRx.Add(1)
	}
	if isErr {
		c.totalErr.Add(1)
	}
	c.logRaw(dir, peer, fc, sum, rawHex, fields, isErr)
}

func (c *Client) logRaw(dir core.Direction, peer, fc, sum, rawHex string, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logSys(fc, peer, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	state := c.state
	lastErr := c.lastError
	connected := c.conn != nil
	peer := c.peer
	authPaused := c.authPaused
	sid := c.streamID
	cfg := c.cfg
	var chunkIn, chunkOut uint32 = DefaultChunkSize, DefaultChunkSize
	if c.cr != nil {
		chunkIn = c.cr.ChunkSize()
	}
	if c.cw != nil {
		chunkOut = c.cw.ChunkSize()
	}
	c.mu.RUnlock()

	c.statMu.Lock()
	hist := append([]ActionRecord(nil), c.history...)
	if hist == nil {
		hist = []ActionRecord{}
	}
	avDrift := int32(c.lastVideoTS - c.lastAudioTS)
	if c.lastAudioTS == 0 {
		avDrift = 0
	}
	status := map[string]any{
		"state":          state,
		"connected":      connected,
		"lastError":      lastErr,
		"authPaused":     authPaused,
		"peer":           peer,
		"streamId":       sid,
		"chunkIn":        chunkIn,
		"chunkOut":       chunkOut,
		"videoPackets":   c.videoPackets.Load(),
		"audioPackets":   c.audioPackets.Load(),
		"keyframes":      c.keyframes.Load(),
		"lastGop":        c.lastGOP,
		"fps":            c.fps,
		"bitrateKbps":    c.bitrateKbps,
		"width":          c.width,
		"height":         c.height,
		"videoCodec":     c.videoCodec,
		"audioCodec":     c.audioCodec,
		"lastTimestamp":  c.lastTSMs,
		"avDriftMs":      avDrift,
		"rttMs":          c.rttMs,
		"lastStatusCode": c.lastStatusCode,
		"lastStatusDesc": c.lastStatusDesc,
		"metaSummary":    c.metaSummary,
		"totalTx":        c.totalTx.Load(),
		"totalRx":        c.totalRx.Load(),
		"totalErr":       c.totalErr.Load(),
		"bytesMedia":     c.bytesMedia.Load(),
		"reconnectCount": c.reconnCnt.Load(),
	}
	c.statMu.Unlock()

	return map[string]any{
		"config":  cfg,
		"status":  status,
		"history": hist,
	}
}

func (c *Client) emitSnapshot(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-c.lastEmit.Load() < 200 {
		return
	}
	c.lastEmit.Store(now)
	c.host.Emit("rtmp:client", c.SnapshotMap())
}

func extractStatusInfo(vals []any) (code, desc string) {
	if len(vals) >= 4 {
		if obj, ok := vals[3].(AMFObject); ok {
			return obj.GetString("code"), obj.GetString("description")
		}
	}
	return "", ""
}
