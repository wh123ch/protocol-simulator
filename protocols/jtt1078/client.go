package jtt1078

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/rtp"
)

// ClientStatus describes the live status of the JT/T 1078 vehicle terminal client (no raw []byte).
type ClientStatus struct {
	State             string `json:"state"` // stopped | connected | reconnecting | disconnected
	Connected         bool   `json:"connected"`
	Pushing           bool   `json:"pushing"`
	Peer              string `json:"peer"`
	Transport         string `json:"transport"`
	LastError         string `json:"lastError"`
	H264Source        string `json:"h264Source"` // "file" | "synth"
	Seq               uint16 `json:"seq"`
	TxPackets         uint64 `json:"txPackets"`
	RxPackets         uint64 `json:"rxPackets"`
	TxBytes           uint64 `json:"txBytes"`
	RxBytes           uint64 `json:"rxBytes"`
	VideoFrames       uint64 `json:"videoFrames"`
	IFrames           uint64 `json:"iFrames"`
	PFrames           uint64 `json:"pFrames"`
	AudioFrames       uint64 `json:"audioFrames"`
	TransparentFrames uint64 `json:"transparentFrames"`
	SubpkgSent        uint64 `json:"subpkgSent"`
	ReconnectCount    uint64 `json:"reconnectCount"`
	TotalErrors       uint64 `json:"totalErrors"`
	LastRxSummary     string `json:"lastRxSummary"`
}

// Client implements a JT/T 1078-2016 vehicle terminal streaming client (TCP or UDP).
// In TCP mode, a background readLoop continuously monitors the connection so idle
// server shutdowns are detected immediately and auto-reconnected.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	udpConn     *net.UDPConn
	peer        string
	state       string
	lastError   string
	stopCh      chan struct{}
	reconnectCh chan bool
	pushStopCh  chan struct{}
	pushing     bool
	wg          sync.WaitGroup
	pushWg      sync.WaitGroup
	writeMu     sync.Mutex

	mediaMu      sync.Mutex
	videoSrc     *AnnexBFrameSource
	toneGen      *rtp.ToneGenerator
	seq          uint16
	ts           uint64
	lastIFrameTS uint64
	lastVideoTS  uint64

	txPackets      atomic.Uint64
	rxPackets      atomic.Uint64
	txBytes        atomic.Uint64
	rxBytes        atomic.Uint64
	videoFrames    atomic.Uint64
	iFrames        atomic.Uint64
	pFrames        atomic.Uint64
	audioFrames    atomic.Uint64
	transpFrames   atomic.Uint64
	subpkgSent     atomic.Uint64
	reconnectCount atomic.Uint64
	totalErrors    atomic.Uint64
	lastRxSummary  atomic.Value
	txLogSeq       atomic.Uint64
	rxLogSeq       atomic.Uint64
	lastEmitUnix   atomic.Int64
	logSeq         atomic.Uint64
}

// NewClient constructs a stopped JT/T 1078 vehicle terminal client.
func NewClient(host core.Host) *Client {
	cfg := DefaultClientConfig()
	return &Client{
		host:     host,
		cfg:      cfg,
		state:    core.ConnStateStopped,
		videoSrc: NewAnnexBFrameSource("", cfg.SynthWidth, cfg.SynthHeight, cfg.SynthFPS, cfg.SynthGOP),
		toneGen:  rtp.NewToneGenerator(float64(cfg.AudioToneHz), ptToRTPPT(cfg.AudioPT)),
	}
}

// GetConfig returns a copy of the active ClientConfig.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// Start connects via TCP (with background readLoop + auto-reconnect) or opens a UDP socket.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("JT/T 1078 客户端已在运行", "JT/T 1078 client already running"))
	}
	c.cfg = cfg
	c.mediaMu.Lock()
	c.videoSrc = NewAnnexBFrameSource(cfg.H264FilePath, cfg.SynthWidth, cfg.SynthHeight, cfg.SynthFPS, cfg.SynthGOP)
	c.toneGen = rtp.NewToneGenerator(float64(cfg.AudioToneHz), ptToRTPPT(cfg.AudioPT))
	h264Src := c.videoSrc.Source()
	c.mediaMu.Unlock()

	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	stopCh := make(chan struct{})

	if cfg.Transport == TransportUDP {
		raddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			c.state = core.ConnStateDisconnected
			c.lastError = err.Error()
			c.mu.Unlock()
			c.logSys("ERROR", addr, fmt.Sprintf(core.Tr("UDP 地址解析失败: %v", "UDP resolve failed: %v"), err), true)
			return err
		}
		uc, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			c.state = core.ConnStateDisconnected
			c.lastError = err.Error()
			c.mu.Unlock()
			c.logSys("ERROR", addr, fmt.Sprintf(core.Tr("UDP 套接字打开失败: %v", "UDP socket open failed: %v"), err), true)
			return err
		}
		c.udpConn = uc
		c.conn = uc
		c.peer = raddr.String()
		c.running = true
		c.state = core.ConnStateConnected
		c.lastError = ""
		c.stopCh = stopCh
		c.wg.Add(1)
		go c.readLoopUDP(uc, raddr.String(), stopCh)
		c.mu.Unlock()

		c.logSys("CONNECT", raddr.String(), fmt.Sprintf(core.Tr("UDP 推流就绪 (%s, 视频源=%s)", "UDP push ready (%s, video=%s)"), raddr.String(), h264Src), false)
		if cfg.AutoPush {
			_ = c.StartPush()
		}
		c.emitSnapshot(true)
		return nil
	}

	// TCP mode.
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.totalErrors.Add(1)
		c.logSys("ERROR", addr, fmt.Sprintf(core.Tr("TCP 连接 %s 失败: %v", "TCP connect %s failed: %v"), addr, err), true)
		return err
	}
	peer := conn.RemoteAddr().String()
	rch := make(chan bool, 1)
	c.conn = conn
	c.udpConn = nil
	c.peer = peer
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoopTCP(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("已连接 JT/T 1078 服务端 %s (视频源=%s)", "Connected to JT/T 1078 server %s (video=%s)"), peer, h264Src), false)
	if cfg.AutoPush {
		_ = c.StartPush()
	}
	c.emitSnapshot(true)
	return nil
}

// Stop halts push loops, closes the active socket, and waits for all goroutines cleanly.
func (c *Client) Stop() error {
	c.StopPush()

	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	conn := c.conn
	c.stopCh = nil
	c.conn = nil
	c.udpConn = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", "", core.Tr("JT/T 1078 客户端已停止", "JT/T 1078 client stopped"), false)
	c.emitSnapshot(true)
	return nil
}

// Reconnect forces an immediate reconnect in TCP mode.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	if c.cfg.Transport == TransportUDP {
		c.mu.Unlock()
		return errors.New(core.Tr("UDP 模式无需重连", "UDP mode does not require reconnect"))
	}
	conn := c.conn
	c.conn = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	if rch != nil {
		select {
		case rch <- true:
		default:
		}
	}
	c.emitSnapshot(true)
	return nil
}

// Status returns the current ClientStatus snapshot.
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	cfg := c.cfg
	state := c.state
	connected := c.conn != nil
	pushing := c.pushing
	peer := c.peer
	lastErr := c.lastError
	c.mu.RUnlock()

	c.mediaMu.Lock()
	seq := c.seq
	src := c.videoSrc.Source()
	c.mediaMu.Unlock()

	lrx, _ := c.lastRxSummary.Load().(string)
	return ClientStatus{
		State:             state,
		Connected:         connected,
		Pushing:           pushing,
		Peer:              peer,
		Transport:         cfg.Transport,
		LastError:         lastErr,
		H264Source:        src,
		Seq:               seq,
		TxPackets:         c.txPackets.Load(),
		RxPackets:         c.rxPackets.Load(),
		TxBytes:           c.txBytes.Load(),
		RxBytes:           c.rxBytes.Load(),
		VideoFrames:       c.videoFrames.Load(),
		IFrames:           c.iFrames.Load(),
		PFrames:           c.pFrames.Load(),
		AudioFrames:       c.audioFrames.Load(),
		TransparentFrames: c.transpFrames.Load(),
		SubpkgSent:        c.subpkgSent.Load(),
		ReconnectCount:    c.reconnectCount.Load(),
		TotalErrors:       c.totalErrors.Load(),
		LastRxSummary:     lrx,
	}
}

// ResetStats zeroes client counters.
func (c *Client) ResetStats() {
	c.txPackets.Store(0)
	c.rxPackets.Store(0)
	c.txBytes.Store(0)
	c.rxBytes.Store(0)
	c.videoFrames.Store(0)
	c.iFrames.Store(0)
	c.pFrames.Store(0)
	c.audioFrames.Store(0)
	c.transpFrames.Store(0)
	c.subpkgSent.Store(0)
	c.reconnectCount.Store(0)
	c.totalErrors.Store(0)
	c.lastRxSummary.Store("")
	c.txLogSeq.Store(0)
	c.rxLogSeq.Store(0)
	c.emitSnapshot(true)
}

func (c *Client) readLoopTCP(conn net.Conn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		cfg := c.GetConfig()
		pkt, noise, err := ReadPacket(conn, cfg.MaxBodyLen)
		if len(noise) > 0 {
			c.totalErrors.Add(1)
			c.rxBytes.Add(uint64(len(noise)))
			c.logFrame(core.DirRX, peer, "NOISE",
				fmt.Sprintf(core.Tr("接收非 01cd 噪声 %dB", "Received non-01cd noise %dB"), len(noise)),
				noise,
				DescribeRawOrErrorFields(noise, core.Tr("非 0x30316364 同步字节", "Non-0x30316364 sync bytes")),
				true)
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, ErrBadDataType) || errors.Is(err, ErrBodyTooLarge) {
				c.totalErrors.Add(1)
				c.logFrame(core.DirRX, peer, "ERR",
					fmt.Sprintf(core.Tr("接收非法包头: %v", "Received invalid header: %v"), err),
					pkt.Raw,
					DescribeRawOrErrorFields(pkt.Raw, err.Error()),
					true)
				continue
			}
			c.markDisconnected(conn, err)
			return
		}
		c.handleIncomingPacket(pkt, peer)
	}
}

func (c *Client) readLoopUDP(uc *net.UDPConn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, err := uc.Read(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n <= 0 {
			continue
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		cfg := c.GetConfig()
		pkt, _, derr := Decode(data, cfg.MaxBodyLen)
		if derr != nil {
			c.totalErrors.Add(1)
			c.rxBytes.Add(uint64(len(data)))
			c.logFrame(core.DirRX, peer, "ERR",
				fmt.Sprintf(core.Tr("UDP 回传解码失败: %v", "UDP inbound decode failed: %v"), derr),
				data, DescribeRawOrErrorFields(data, derr.Error()), true)
			continue
		}
		c.handleIncomingPacket(pkt, peer)
	}
}

func (c *Client) handleIncomingPacket(pkt Packet, peer string) {
	c.rxPackets.Add(1)
	c.rxBytes.Add(uint64(len(pkt.Raw)))
	sum := fmt.Sprintf(core.Tr("收到回传/中继 %s CH%d %s[%s] Seq=%d Len=%dB", "Received relay/echo %s CH%d %s[%s] Seq=%d Len=%dB"),
		NormalizeSIM(pkt.SIM), pkt.Channel, DataTypeName(pkt.DataType), SubpkgName(pkt.SubpkgFlag), pkt.Seq, len(pkt.Body))
	c.lastRxSummary.Store(sum)
	n := c.rxLogSeq.Add(1)
	cfg := c.GetConfig()
	if n == 1 || pkt.DataType == DataTypeTransparent || cfg.LogMediaEveryN <= 1 || n%uint64(cfg.LogMediaEveryN) == 0 {
		fc := fmt.Sprintf("%s/%s", DataTypeOp(pkt.DataType), PTName(pkt.PT))
		c.logFrame(core.DirRX, peer, fc, sum, pkt.Raw, DescribePacketFields(pkt, pkt.Raw), false)
	}
	c.emitSnapshot(false)
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	peer := c.peer
	autoRec := c.cfg.AutoReconnect
	c.conn = nil
	c.lastError = err.Error()
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.logSys("DISCONNECT", peer,
		fmt.Sprintf(core.Tr("与服务端连接断开 (%v)", "Disconnected from server (%v)"), err),
		true)
	if autoRec && rch != nil {
		select {
		case rch <- false:
		default:
		}
	}
	c.emitSnapshot(true)
}

func (c *Client) reconnectLoop(stopCh <-chan struct{}, rch chan bool) {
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
			running := c.running
			connected := c.conn != nil
			cfg := c.cfg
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
			running = c.running
			connected = c.conn != nil
			cfg = c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !cfg.AutoReconnect && !manual {
				c.mu.Lock()
				if c.running && c.conn == nil {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				break
			}
			manual = false

			addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
			timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
			conn, err := net.DialTimeout("tcp", addr, timeout)
			if err != nil {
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
				c.totalErrors.Add(1)
				c.logSys("RECONNECT", addr, fmt.Sprintf(core.Tr("重连失败: %v", "Reconnect failed: %v"), err), true)
				if !cfg.AutoReconnect {
					break
				}
				continue
			}
			peer := conn.RemoteAddr().String()
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = conn.Close()
				return
			}
			c.conn = conn
			c.peer = peer
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoopTCP(conn, peer, stopCh)
			c.mu.Unlock()

			c.reconnectCount.Add(1)
			c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("已成功重连 %s", "Reconnected successfully to %s"), peer), false)
			c.emitSnapshot(true)
			break
		}
	}
}

func (c *Client) writeRaw(raw []byte) (string, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	isUDP := c.cfg.Transport == TransportUDP
	c.mu.RUnlock()
	if conn == nil {
		return "", errors.New(core.Tr("尚未连接服务端", "Not connected to server"))
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.totalErrors.Add(1)
		if !isUDP {
			c.markDisconnected(conn, err)
		}
		return peer, err
	}
	return peer, nil
}

func (c *Client) sendPackets(pkts []Packet) (int, error) {
	cfg := c.GetConfig()
	sent := 0
	for _, p := range pkts {
		peer, err := c.writeRaw(p.Raw)
		if err != nil {
			return sent, err
		}
		sent++
		c.txPackets.Add(1)
		c.txBytes.Add(uint64(len(p.Raw)))
		if p.SubpkgFlag != SubpkgAtomic {
			c.subpkgSent.Add(1)
		}
		n := c.txLogSeq.Add(1)
		if n == 1 || p.DataType == DataTypeTransparent || cfg.LogMediaEveryN <= 1 || n%uint64(cfg.LogMediaEveryN) == 0 {
			fc := fmt.Sprintf("%s/%s", DataTypeOp(p.DataType), PTName(p.PT))
			sum := fmt.Sprintf(core.Tr("推送 %s CH%d %s[%s] Seq=%d Len=%dB M=%d", "Push %s CH%d %s[%s] Seq=%d Len=%dB M=%d"),
				p.SIM, p.Channel, DataTypeName(p.DataType), SubpkgName(p.SubpkgFlag), p.Seq, len(p.Body), p.M)
			c.logFrame(core.DirTX, peer, fc, sum, p.Raw, DescribePacketFields(p, p.Raw), false)
		}
	}
	c.emitSnapshot(false)
	return sent, nil
}

// PushVideoFrame sends one video frame (file-backed or synthetic H.264), auto-fragmented <= MaxBodyLen.
func (c *Client) PushVideoFrame() (int, error) {
	cfg := c.GetConfig()
	c.mediaMu.Lock()
	data, isKey := c.videoSrc.Next()
	stepMs := uint64(1000 / cfg.SynthFPS)
	if stepMs == 0 {
		stepMs = 100
	}
	c.ts += stepMs
	ts := c.ts
	var dt uint8
	var lastIInt, lastFInt uint16
	if isKey {
		dt = DataTypeVideoI
		lastIInt = uint16(ts - c.lastIFrameTS)
		c.lastIFrameTS = ts
	} else {
		dt = DataTypeVideoP
		lastIInt = uint16(ts - c.lastIFrameTS)
	}
	if c.lastVideoTS > 0 {
		lastFInt = uint16(ts - c.lastVideoTS)
	}
	c.lastVideoTS = ts
	pkts, nextSeq, err := SplitSubpackages(cfg.SIM, cfg.Channel, cfg.VideoPT, dt, ts, lastIInt, lastFInt, data, c.seq, cfg.MaxBodyLen)
	if err == nil {
		c.seq = nextSeq
	}
	c.mediaMu.Unlock()
	if err != nil {
		return 0, err
	}
	sent, err := c.sendPackets(pkts)
	if err == nil {
		c.videoFrames.Add(1)
		if isKey {
			c.iFrames.Add(1)
		} else {
			c.pFrames.Add(1)
		}
	}
	return sent, err
}

// PushAudioFrame sends one 20 ms G.711 PCMA/PCMU frame (160 B).
func (c *Client) PushAudioFrame() (int, error) {
	cfg := c.GetConfig()
	c.mediaMu.Lock()
	c.ts += 20
	ts := c.ts
	body := c.toneGen.NextFrame(160)
	pkts, nextSeq, err := SplitSubpackages(cfg.SIM, cfg.Channel, cfg.AudioPT, DataTypeAudio, ts, 0, 0, body, c.seq, cfg.MaxBodyLen)
	if err == nil {
		c.seq = nextSeq
	}
	c.mediaMu.Unlock()
	if err != nil {
		return 0, err
	}
	sent, err := c.sendPackets(pkts)
	if err == nil {
		c.audioFrames.Add(1)
	}
	return sent, err
}

// PushTransparent sends a transparent data frame (DataType 0x04, 18B header, no Timestamp/Intervals).
func (c *Client) PushTransparent(hexOrText string) (int, error) {
	cfg := c.GetConfig()
	src := strings.TrimSpace(hexOrText)
	if src == "" {
		src = cfg.TransparentHex
	}
	body, err := core.ParseHexString(src)
	if err != nil || len(body) == 0 {
		body = []byte(src)
	}
	if len(body) == 0 {
		body = []byte{0x01, 0x02, 0x03, 0x04}
	}
	c.mediaMu.Lock()
	pkts, nextSeq, err := SplitSubpackages(cfg.SIM, cfg.Channel, 0, DataTypeTransparent, 0, 0, 0, body, c.seq, cfg.MaxBodyLen)
	if err == nil {
		c.seq = nextSeq
	}
	c.mediaMu.Unlock()
	if err != nil {
		return 0, err
	}
	sent, err := c.sendPackets(pkts)
	if err == nil {
		c.transpFrames.Add(1)
	}
	return sent, err
}

// SendRawHex transmits arbitrary raw hex bytes and always logs non-empty Fields.
func (c *Client) SendRawHex(hexStr string) (int, error) {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return 0, err
	}
	if len(raw) == 0 {
		return 0, errors.New(core.Tr("HEX 内容不能为空", "HEX payload cannot be empty"))
	}
	peer, err := c.writeRaw(raw)
	if err != nil {
		return 0, err
	}
	c.txPackets.Add(1)
	c.txBytes.Add(uint64(len(raw)))
	if pkt, _, derr := Decode(raw, MaxBodyLen); derr == nil {
		c.logFrame(core.DirTX, peer, "RAW/"+DataTypeOp(pkt.DataType),
			fmt.Sprintf(core.Tr("发送原始 JT/T 1078 报文 (%dB)", "Sent raw JT/T 1078 packet (%dB)"), len(raw)),
			raw, DescribePacketFields(pkt, raw), false)
	} else {
		c.logFrame(core.DirTX, peer, "RAW",
			fmt.Sprintf(core.Tr("发送原始字节 (%dB): %v", "Sent raw bytes (%dB): %v"), len(raw), derr),
			raw, DescribeRawOrErrorFields(raw, core.Tr("自定义原始 HEX 发送", "Custom raw HEX transmission")), false)
	}
	c.emitSnapshot(true)
	return len(raw), nil
}

// StartPush starts the periodic push loop for video/audio/transparent streams.
func (c *Client) StartPush() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("请先连接服务端", "Connect to server first"))
	}
	if c.pushing {
		c.mu.Unlock()
		return nil
	}
	ps := make(chan struct{})
	c.pushStopCh = ps
	c.pushing = true
	c.pushWg.Add(1)
	go c.pushLoop(ps)
	c.mu.Unlock()
	c.logSys("PUSH", "", core.Tr("已开始周期推流", "Periodic push started"), false)
	c.emitSnapshot(true)
	return nil
}

// StopPush stops the periodic push loop and waits for it to exit.
func (c *Client) StopPush() {
	c.mu.Lock()
	if !c.pushing {
		c.mu.Unlock()
		return
	}
	c.pushing = false
	ps := c.pushStopCh
	c.pushStopCh = nil
	c.mu.Unlock()
	if ps != nil {
		close(ps)
	}
	c.pushWg.Wait()
	c.logSys("PUSH", "", core.Tr("已停止周期推流", "Periodic push stopped"), false)
	c.emitSnapshot(true)
}

func (c *Client) pushLoop(pushStopCh <-chan struct{}) {
	defer c.pushWg.Done()
	cfg := c.GetConfig()
	vidInterval := time.Second / time.Duration(cfg.SynthFPS)
	if vidInterval < 33*time.Millisecond {
		vidInterval = 33 * time.Millisecond
	}
	vidTicker := time.NewTicker(vidInterval)
	audTicker := time.NewTicker(40 * time.Millisecond)
	trTicker := time.NewTicker(2 * time.Second)
	defer vidTicker.Stop()
	defer audTicker.Stop()
	defer trTicker.Stop()

	for {
		select {
		case <-pushStopCh:
			return
		case <-vidTicker.C:
			cur := c.GetConfig()
			if cur.PushVideo {
				_, _ = c.PushVideoFrame()
			}
		case <-audTicker.C:
			cur := c.GetConfig()
			if cur.PushAudio {
				_, _ = c.PushAudioFrame()
			}
		case <-trTicker.C:
			cur := c.GetConfig()
			if cur.PushTransparent {
				_, _ = c.PushTransparent(cur.TransparentHex)
			}
		}
	}
}

// SnapshotMap builds a JSON-safe client snapshot (zero raw []byte).
func (c *Client) SnapshotMap() map[string]any {
	return map[string]any{
		"config": c.GetConfig(),
		"status": c.Status(),
	}
}

func (c *Client) emitSnapshot(force bool) {
	if c.host == nil {
		return
	}
	nowMs := time.Now().UnixMilli()
	if !force {
		prev := c.lastEmitUnix.Load()
		if nowMs-prev < 200 {
			return
		}
		if !c.lastEmitUnix.CompareAndSwap(prev, nowMs) {
			return
		}
	} else {
		c.lastEmitUnix.Store(nowMs)
	}
	c.host.Emit("jtt1078:client", c.SnapshotMap())
}

func (c *Client) logSys(fc, peer, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		ID:        c.logSeq.Add(1),
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = DescribeRawOrErrorFields(raw, summary)
	}
	c.host.Log(core.FrameLog{
		ID:        c.logSeq.Add(1),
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
