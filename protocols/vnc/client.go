package vnc

import (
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

// errNoReconnect signals an authentication or incompatible-security error where
// automatic reconnection should pause so bad credentials don't spam the server.
type errNoReconnect struct {
	err error
}

func (e errNoReconnect) Error() string { return e.err.Error() }
func (e errNoReconnect) Unwrap() error { return e.err }

// Client implements an RFC 6143 (RFB 3.3/3.7/3.8) client with background read
// monitoring, automatic reconnect (paused on auth failure), real pixel decoding
// into an RGBA canvas buffer, and full interactive input support.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	peer        string
	state       string
	lastError   string
	authPaused  bool
	stopCh      chan struct{}
	reconnectCh chan bool // true = manual immediate retry
	wg          sync.WaitGroup

	writeMu sync.Mutex

	// Active RFB session state
	protoMinor      int
	selectedSecType byte
	desktopName     string
	pf              PixelFormat
	cmap            []ColorMapEntry
	zrle            *ZRLEDecoder

	// Decoded framebuffer state
	fbMu         sync.Mutex
	fbW          int
	fbH          int
	fbRGBA       []byte
	fbSeq        uint64
	fbDirty      Rect
	fbUpdatedAt  string
	cachedPNGSeq uint64
	cachedPNGURL string

	// Optional remote cursor (-239)
	curW, curH   int
	curHotX      int
	curHotY      int
	curRGBA      []byte

	// In-flight FramebufferUpdateRequest tracking (for SetPixelFormat ordering rule)
	reqMu       sync.Mutex
	inFlightReq bool
	reqDoneCh   chan struct{}

	// Clipboard / Bell / History
	serverClip string
	lastBellAt string
	history    []ActionRecord
	histSeq    atomic.Uint64
	lastEmit   atomic.Int64

	totalTx   atomic.Uint64
	totalRx   atomic.Uint64
	totalErr  atomic.Uint64
	framesRx  atomic.Uint64
	rectsRx   atomic.Uint64
	bellCount atomic.Uint64
	reconnCnt atomic.Uint64
}

// NewClient creates a stopped VNC client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:  host,
		cfg:   DefaultClientConfig(),
		state: core.ConnStateStopped,
		pf:    DefaultPixelFormat(),
		cmap:  DefaultColorMap216(),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.cfg
	cp.Encodings = append([]int32(nil), c.cfg.Encodings...)
	return cp
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("VNC 客户端已在运行", "VNC client is already running"))
	}
	c.cfg = cfg
	c.authPaused = false
	c.lastError = ""
	c.state = core.ConnStateDisconnected
	c.mu.Unlock()

	conn, info, err := c.dialAndHandshake(cfg)
	if err != nil {
		c.totalErr.Add(1)
		var nr errNoReconnect
		c.mu.Lock()
		c.lastError = err.Error()
		c.state = core.ConnStateDisconnected
		c.authPaused = errors.As(err, &nr)
		c.mu.Unlock()
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		c.logSys("ERROR", addr, fmt.Sprintf(core.Tr("VNC 连接失败: %v", "VNC connection failed: %v"), err), true)
		c.emitSnapshot(true)
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.running = true
	c.conn = conn
	c.peer = conn.RemoteAddr().String()
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.authPaused = false
	c.protoMinor = info.minor
	c.selectedSecType = info.secType
	c.desktopName = info.init.DesktopName
	c.pf = info.init.PixelFormat
	c.zrle = NewZRLEDecoder()
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(3)
	c.mu.Unlock()

	c.initFramebuffer(int(info.init.Width), int(info.init.Height))
	c.logSys("CONNECT", conn.RemoteAddr().String(), fmt.Sprintf(core.Tr("VNC 已连接: %s (RFB 3.%d, %s, %dx%d %s)", "VNC connected: %s (RFB 3.%d, %s, %dx%d %s)"),
		conn.RemoteAddr().String(), info.minor, shortSecName(info.secType), info.init.Width, info.init.Height, info.init.DesktopName), false)

	go c.readLoop(conn, conn.RemoteAddr().String(), stopCh)
	go c.reconnectLoop(stopCh, rch)

	// Send initial SetPixelFormat + SetEncodings + full FramebufferUpdateRequest
	// before starting periodic incremental requests.
	c.sendInitialSetup(conn, cfg)
	go c.autoRequestLoop(stopCh)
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
	conn := c.conn
	zrle := c.zrle
	c.conn = nil
	c.zrle = nil
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.signalReqDone()
	c.wg.Wait()
	if zrle != nil {
		zrle.Close()
	}
	c.logSys("STOP", "", core.Tr("VNC 客户端已停止", "VNC client stopped"), false)
	c.emitSnapshot(true)
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("VNC 客户端未启动", "VNC client is not started"))
	}
	conn := c.conn
	c.conn = nil
	c.authPaused = false
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.signalReqDone()
	c.emitSnapshot(true)
	select {
	case rch <- true:
	default:
	}
	return nil
}

type handshakeResult struct {
	minor   int
	secType byte
	init    ServerInitMsg
}

func (c *Client) dialAndHandshake(cfg ClientConfig) (net.Conn, handshakeResult, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		return nil, handshakeResult{}, err
	}
	peer := conn.RemoteAddr().String()
	_ = conn.SetDeadline(time.Now().Add(time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond))

	// 1. Read server ProtocolVersion
	srvVer, vRaw, quirk, err := ReadVersion(conn)
	if len(vRaw) > 0 {
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, vRaw, "server_ver", DecodeCtx{}, err != nil)
	}
	if err != nil {
		_ = conn.Close()
		return nil, handshakeResult{}, err
	}
	if quirk {
		c.logSys("WARN", peer, core.Tr("服务端版本串终止符为 0x00 (非标准 0x0A)", "Server version terminator is 0x00 (non-standard 0x0A)"), false)
	}

	cliMinor := EffectiveMinor(srvVer.Minor)
	switch cfg.VersionMode {
	case "3.3":
		cliMinor = 3
	case "3.7":
		if cliMinor >= 7 {
			cliMinor = 7
		}
	case "3.8":
		if cliMinor >= 8 {
			cliMinor = 8
		}
	}
	verBytes := []byte(FormatVersion(3, cliMinor))
	if err := WriteAll(conn, verBytes); err != nil {
		_ = conn.Close()
		return nil, handshakeResult{}, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, verBytes, "client_ver", DecodeCtx{ProtoMinor: cliMinor}, false)

	// 2. Security negotiation
	var selected byte
	if cliMinor >= 7 {
		var cntBuf [1]byte
		if _, err := io.ReadFull(conn, cntBuf[:]); err != nil {
			_ = conn.Close()
			return nil, handshakeResult{}, err
		}
		cnt := int(cntBuf[0])
		if cnt == 0 {
			reason, rRaw, _ := ReadReason(conn)
			offerRaw := append([]byte{0}, rRaw...)
			c.totalRx.Add(1)
			c.logFrame(core.DirRX, peer, offerRaw, "security_offer", DecodeCtx{ProtoMinor: cliMinor}, true)
			_ = conn.Close()
			return nil, handshakeResult{}, errNoReconnect{fmt.Errorf(core.Tr("服务端拒绝安全协商: %s", "Server rejected security negotiation: %s"), reason)}
		}
		types := make([]byte, cnt)
		if _, err := io.ReadFull(conn, types); err != nil {
			_ = conn.Close()
			return nil, handshakeResult{}, err
		}
		offerRaw := append([]byte{cntBuf[0]}, types...)
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, offerRaw, "security_offer", DecodeCtx{ProtoMinor: cliMinor}, false)

		sel, selErr := pickClientSecurityType(types, cfg)
		if selErr != nil {
			_ = conn.Close()
			return nil, handshakeResult{}, errNoReconnect{selErr}
		}
		selected = sel
		if err := WriteAll(conn, []byte{selected}); err != nil {
			_ = conn.Close()
			return nil, handshakeResult{}, err
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, peer, []byte{selected}, "security_select", DecodeCtx{ProtoMinor: cliMinor}, false)
	} else {
		// RFB 3.3: server sends U32 security type
		var tb [4]byte
		if _, err := io.ReadFull(conn, tb[:]); err != nil {
			_ = conn.Close()
			return nil, handshakeResult{}, err
		}
		st := binary.BigEndian.Uint32(tb[:])
		if st == 0 {
			reason, rRaw, _ := ReadReason(conn)
			c.totalRx.Add(1)
			c.logFrame(core.DirRX, peer, append(tb[:], rRaw...), "security_offer_33", DecodeCtx{ProtoMinor: 3}, true)
			_ = conn.Close()
			return nil, handshakeResult{}, errNoReconnect{fmt.Errorf(core.Tr("RFB 3.3 握手拒绝: %s", "RFB 3.3 handshake rejected: %s"), reason)}
		}
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, tb[:], "security_offer_33", DecodeCtx{ProtoMinor: 3}, st != 1 && st != 2)
		if st != uint32(SecNone) && st != uint32(SecVNCAuth) {
			_ = conn.Close()
			return nil, handshakeResult{}, errNoReconnect{fmt.Errorf(core.Tr("不支持的 RFB 3.3 安全类型: %s", "Unsupported RFB 3.3 security type: %s"), SecurityTypeName(byte(st)))}
		}
		selected = byte(st)
	}

	// 3. Authentication & SecurityResult
	switch selected {
	case SecVNCAuth:
		var ch [VNCAuthChallengeLen]byte
		if _, err := io.ReadFull(conn, ch[:]); err != nil {
			_ = conn.Close()
			return nil, handshakeResult{}, err
		}
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, ch[:], "auth_challenge", DecodeCtx{ProtoMinor: cliMinor}, false)

		resp, err := EncryptVNCChallenge(cfg.Password, ch)
		if err != nil {
			_ = conn.Close()
			return nil, handshakeResult{}, errNoReconnect{err}
		}
		if err := WriteAll(conn, resp[:]); err != nil {
			_ = conn.Close()
			return nil, handshakeResult{}, err
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, peer, resp[:], "auth_response", DecodeCtx{ProtoMinor: cliMinor}, false)

		if err := c.readSecurityResult(conn, peer, cliMinor); err != nil {
			_ = conn.Close()
			return nil, handshakeResult{}, err
		}
	case SecNone:
		// RFC 6143 Appendix A: ONLY 3.8 sends SecurityResult for None.
		if cliMinor >= 8 {
			if err := c.readSecurityResult(conn, peer, cliMinor); err != nil {
				_ = conn.Close()
				return nil, handshakeResult{}, err
			}
		}
	}

	// 4. ClientInit
	sharedByte := byte(0)
	if cfg.Shared {
		sharedByte = 1
	}
	if err := WriteAll(conn, []byte{sharedByte}); err != nil {
		_ = conn.Close()
		return nil, handshakeResult{}, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, []byte{sharedByte}, "client_init", DecodeCtx{ProtoMinor: cliMinor}, false)

	// 5. ServerInit
	sInit, siRaw, err := ReadServerInit(conn)
	if len(siRaw) > 0 {
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, siRaw, "server_init", DecodeCtx{ProtoMinor: cliMinor}, err != nil)
	}
	if err != nil {
		_ = conn.Close()
		return nil, handshakeResult{}, err
	}
	if sInit.Width == 0 || sInit.Height == 0 || int(sInit.Width) > MaxFBWidth || int(sInit.Height) > MaxFBHeight {
		_ = conn.Close()
		return nil, handshakeResult{}, fmt.Errorf(core.Tr("无效的远端帧缓冲尺寸: %dx%d", "Invalid remote framebuffer size: %dx%d"), sInit.Width, sInit.Height)
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, handshakeResult{minor: cliMinor, secType: selected, init: sInit}, nil
}

func (c *Client) readSecurityResult(conn net.Conn, peer string, cliMinor int) error {
	var rb [4]byte
	if _, err := io.ReadFull(conn, rb[:]); err != nil {
		return err
	}
	code := binary.BigEndian.Uint32(rb[:])
	if code == SecResultOK {
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, rb[:], "security_result", DecodeCtx{ProtoMinor: cliMinor}, false)
		return nil
	}
	reason := ""
	raw := rb[:]
	if cliMinor >= 8 {
		rstr, rRaw, _ := ReadReason(conn)
		reason = rstr
		raw = append(append([]byte(nil), rb[:]...), rRaw...)
	}
	c.totalRx.Add(1)
	c.logFrame(core.DirRX, peer, raw, "security_result", DecodeCtx{ProtoMinor: cliMinor}, true)
	if reason != "" {
		return errNoReconnect{fmt.Errorf(core.Tr("VNC 认证失败 (code=%d): %s — 已暂停自动重连", "VNC auth failed (code=%d): %s — auto-reconnect paused"), code, reason)}
	}
	return errNoReconnect{fmt.Errorf(core.Tr("VNC 认证失败 (code=%d) — 已暂停自动重连", "VNC auth failed (code=%d) — auto-reconnect paused"), code)}
}

func pickClientSecurityType(offered []byte, cfg ClientConfig) (byte, error) {
	has := func(t byte) bool {
		for _, v := range offered {
			if v == t {
				return true
			}
		}
		return false
	}
	switch cfg.AuthMode {
	case "none":
		if has(SecNone) {
			return SecNone, nil
		}
	case "vnc":
		if has(SecVNCAuth) {
			return SecVNCAuth, nil
		}
	default: // "auto"
		if cfg.Password != "" && has(SecVNCAuth) {
			return SecVNCAuth, nil
		}
		if has(SecNone) {
			return SecNone, nil
		}
		if has(SecVNCAuth) {
			return SecVNCAuth, nil
		}
	}
	// Report clear unsupported message when Tight / VeNCrypt or others are offered.
	var names []string
	for _, t := range offered {
		names = append(names, fmt.Sprintf("%d=%s", t, SecurityTypeName(t)))
	}
	return 0, fmt.Errorf(core.Tr("无兼容的安全类型，服务端通告: [%s]（当前仅支持 1=None / 2=VNC Auth）", "No compatible security type offered: [%s] (only 1=None / 2=VNC Auth supported)"), strings.Join(names, ", "))
}

func (c *Client) sendInitialSetup(conn net.Conn, cfg ClientConfig) {
	pf := PixelFormatFromPreset(cfg.PixelFormatPreset)
	_ = c.writeLoggedOn(conn, EncodeSetPixelFormat(pf), "c2s_set_pf")
	c.mu.Lock()
	c.pf = pf
	if !pf.TrueColor {
		c.cmap = DefaultColorMap216()
	}
	c.mu.Unlock()
	_ = c.writeLoggedOn(conn, EncodeSetEncodings(cfg.Encodings), "c2s_set_enc")
	c.fbMu.Lock()
	w, h := uint16(c.fbW), uint16(c.fbH)
	c.fbMu.Unlock()
	c.markReqInFlight()
	if err := c.writeLoggedOn(conn, EncodeFBUpdateRequest(false, 0, 0, w, h), "c2s_fb_req"); err != nil {
		c.signalReqDone()
	}
}

func (c *Client) autoRequestLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		cfg := c.GetConfig()
		fps := cfg.RequestFPS
		if fps < 1 {
			fps = 4
		}
		t := time.NewTimer(time.Duration(1000/fps) * time.Millisecond)
		select {
		case <-stopCh:
			t.Stop()
			return
		case <-t.C:
		}
		cfg = c.GetConfig()
		if !cfg.AutoRequest {
			continue
		}
		c.mu.RLock()
		conn := c.conn
		c.mu.RUnlock()
		if conn == nil {
			continue
		}
		c.reqMu.Lock()
		busy := c.inFlightReq
		c.reqMu.Unlock()
		if busy {
			continue
		}
		c.fbMu.Lock()
		w, h := uint16(c.fbW), uint16(c.fbH)
		c.fbMu.Unlock()
		if w == 0 || h == 0 {
			continue
		}
		c.markReqInFlight()
		if err := c.writeLoggedOn(conn, EncodeFBUpdateRequest(true, 0, 0, w, h), "c2s_fb_req"); err != nil {
			c.signalReqDone()
		}
	}
}

func (c *Client) markReqInFlight() {
	c.reqMu.Lock()
	c.inFlightReq = true
	if c.reqDoneCh == nil {
		c.reqDoneCh = make(chan struct{})
	}
	c.reqMu.Unlock()
}

func (c *Client) signalReqDone() {
	c.reqMu.Lock()
	c.inFlightReq = false
	if c.reqDoneCh != nil {
		close(c.reqDoneCh)
		c.reqDoneCh = nil
	}
	c.reqMu.Unlock()
}

func (c *Client) waitReqIdle(maxWait time.Duration) {
	c.reqMu.Lock()
	if !c.inFlightReq || c.reqDoneCh == nil {
		c.reqMu.Unlock()
		return
	}
	ch := c.reqDoneCh
	c.reqMu.Unlock()
	t := time.NewTimer(maxWait)
	defer t.Stop()
	select {
	case <-ch:
	case <-t.C:
	}
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	var typeBuf [1]byte
	for {
		if _, err := io.ReadFull(conn, typeBuf[:]); err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err, false)
			return
		}
		msgType := typeBuf[0]
		if err := c.handleS2C(conn, peer, msgType); err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err, false)
			return
		}
	}
}

func (c *Client) handleS2C(conn net.Conn, peer string, msgType byte) error {
	switch msgType {
	case MsgS2CFramebufferUpdate:
		return c.readFBUpdate(conn, peer)
	case MsgS2CSetColourMapEntries:
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return err
		}
		first := int(binary.BigEndian.Uint16(hdr[1:3]))
		cnt := int(binary.BigEndian.Uint16(hdr[3:5]))
		if cnt > MaxColorMapColors {
			return fmt.Errorf(core.Tr("SetColourMapEntries 数量超限: %d", "SetColourMapEntries count too large: %d"), cnt)
		}
		body := make([]byte, cnt*6)
		if len(body) > 0 {
			if _, err := io.ReadFull(conn, body); err != nil {
				return err
			}
		}
		c.mu.Lock()
		for i := 0; i < cnt; i++ {
			idx := first + i
			if idx >= len(c.cmap) {
				next := make([]ColorMapEntry, idx+1)
				copy(next, c.cmap)
				c.cmap = next
			}
			o := i * 6
			c.cmap[idx] = ColorMapEntry{
				R: binary.BigEndian.Uint16(body[o : o+2]),
				G: binary.BigEndian.Uint16(body[o+2 : o+4]),
				B: binary.BigEndian.Uint16(body[o+4 : o+6]),
			}
		}
		c.mu.Unlock()
		full := append([]byte{msgType}, hdr[:]...)
		full = append(full, body...)
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, full, "s2c_cmap", c.decodeCtx(), false)
		return nil

	case MsgS2CBell:
		c.bellCount.Add(1)
		c.mu.Lock()
		c.lastBellAt = time.Now().Format("15:04:05")
		c.mu.Unlock()
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, []byte{msgType}, "s2c_bell", c.decodeCtx(), false)
		c.addHistory("Bell", core.Tr("收到服务端振铃提示", "Received server bell"), true, "")
		c.emitSnapshot(true)
		return nil

	case MsgS2CServerCutText:
		var hdr [7]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return err
		}
		ln := binary.BigEndian.Uint32(hdr[3:7])
		if ln > MaxCutTextLen {
			return fmt.Errorf(core.Tr("ServerCutText 长度超限: %dB", "ServerCutText too large: %dB"), ln)
		}
		body := make([]byte, int(ln))
		if ln > 0 {
			if _, err := io.ReadFull(conn, body); err != nil {
				return err
			}
		}
		c.mu.Lock()
		c.serverClip = string(body)
		c.mu.Unlock()
		full := append([]byte{msgType}, hdr[:]...)
		full = append(full, body...)
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, full, "s2c_cut", c.decodeCtx(), false)
		c.addHistory("ServerCutText", fmtTextPreview(body, 64), true, "")
		c.emitSnapshot(true)
		return nil

	default:
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, peer, []byte{msgType}, "ext", c.decodeCtx(), true)
		return fmt.Errorf(core.Tr("收到不支持的 S2C 消息类型: %d", "Unsupported S2C message type: %d"), msgType)
	}
}

func (c *Client) readFBUpdate(conn net.Conn, peer string) error {
	var hdr [3]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	numRects := int(binary.BigEndian.Uint16(hdr[1:3]))
	if numRects > MaxRects {
		return fmt.Errorf(core.Tr("FramebufferUpdate 矩形数超限: %d", "FramebufferUpdate rect count too large: %d"), numRects)
	}

	c.mu.RLock()
	pf := c.pf
	cmap := append([]ColorMapEntry(nil), c.cmap...)
	zrle := c.zrle
	c.mu.RUnlock()

	var metas []RectMeta
	totalBytes := 4
	var sample []byte
	sample = append(sample, MsgS2CFramebufferUpdate, hdr[0], hdr[1], hdr[2])
	needFullRefresh := false

	for i := 0; i < numRects; i++ {
		var rh [12]byte
		if _, err := io.ReadFull(conn, rh[:]); err != nil {
			return err
		}
		if len(sample) < 24 {
			sample = append(sample, rh[:]...)
		}
		x := int(binary.BigEndian.Uint16(rh[0:2]))
		y := int(binary.BigEndian.Uint16(rh[2:4]))
		w := int(binary.BigEndian.Uint16(rh[4:6]))
		h := int(binary.BigEndian.Uint16(rh[6:8]))
		enc := int32(binary.BigEndian.Uint32(rh[8:12]))

		detail := ""
		rectWire := 12

		switch enc {
		case EncDesktopSize:
			if w > 0 && h > 0 && w <= MaxFBWidth && h <= MaxFBHeight {
				c.resizeFramebufferPreserve(w, h)
				needFullRefresh = true
				detail = fmt.Sprintf("NewSize=%dx%d", w, h)
			}
		case EncCursor:
			rgba, err := DecodeCursor(conn, w, h, pf, cmap)
			if err != nil {
				return err
			}
			maskLen := ((w + 7) / 8) * h
			rectWire += w*h*pf.BytesPerPixel() + maskLen
			c.fbMu.Lock()
			c.curW, c.curH, c.curHotX, c.curHotY = w, h, x, y
			c.curRGBA = rgba
			c.fbMu.Unlock()
			detail = fmt.Sprintf("Hotspot=(%d,%d)", x, y)
		case EncRaw:
			c.fbMu.Lock()
			need, _, err := DecodeRaw(conn, x, y, w, h, c.fbW, c.fbH, pf, cmap, c.fbRGBA)
			if err == nil {
				c.markDirtyLocked(x, y, w, h)
			}
			c.fbMu.Unlock()
			if err != nil {
				return err
			}
			rectWire += need
			detail = fmt.Sprintf("raw=%dB", need)
		case EncCopyRect:
			c.fbMu.Lock()
			sx, sy, _, err := DecodeCopyRect(conn, x, y, w, h, c.fbW, c.fbH, c.fbRGBA)
			if err == nil {
				c.markDirtyLocked(x, y, w, h)
			}
			c.fbMu.Unlock()
			if err != nil {
				return err
			}
			rectWire += 4
			detail = fmt.Sprintf("src=(%d,%d)", sx, sy)
		case EncRRE:
			c.fbMu.Lock()
			nSub, err := DecodeRRE(conn, x, y, w, h, c.fbW, c.fbH, pf, cmap, c.fbRGBA)
			if err == nil {
				c.markDirtyLocked(x, y, w, h)
			}
			c.fbMu.Unlock()
			if err != nil {
				return err
			}
			rectWire += 4 + pf.BytesPerPixel() + int(nSub)*(pf.BytesPerPixel()+8)
			detail = fmt.Sprintf("subrects=%d", nSub)
		case EncHextile:
			c.fbMu.Lock()
			tiles, err := DecodeHextile(conn, x, y, w, h, c.fbW, c.fbH, pf, cmap, c.fbRGBA)
			if err == nil {
				c.markDirtyLocked(x, y, w, h)
			}
			c.fbMu.Unlock()
			if err != nil {
				return err
			}
			detail = fmt.Sprintf("tiles=%d", tiles)
		case EncZRLE:
			if zrle == nil {
				return errors.New(core.Tr("ZRLE 解码器未初始化", "ZRLE decoder not initialized"))
			}
			c.fbMu.Lock()
			_, zlen, err := zrle.Decode(conn, x, y, w, h, c.fbW, c.fbH, pf, cmap, c.fbRGBA)
			if err == nil {
				c.markDirtyLocked(x, y, w, h)
			}
			c.fbMu.Unlock()
			if err != nil {
				return err
			}
			rectWire += 4 + int(zlen)
			detail = fmt.Sprintf("zlib=%dB", zlen)
		default:
			return fmt.Errorf(core.Tr("收到不支持的编码类型: %d (%s)", "Unsupported encoding received: %d (%s)"), enc, EncodingName(enc))
		}
		totalBytes += rectWire
		metas = append(metas, RectMeta{X: uint16(x), Y: uint16(y), W: uint16(w), H: uint16(h), Enc: enc, Detail: detail, Bytes: rectWire})
	}

	c.framesRx.Add(1)
	c.rectsRx.Add(uint64(numRects))
	c.totalRx.Add(1)
	sum, fc, fields, isErr := DescribeFBUpdateFromMeta(metas, totalBytes)
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      peer,
			FC:        fc,
			Summary:   sum,
			RawHex:    RedactPacketHex(sample, "s2c_fb_upd"),
			Fields:    fields,
			IsError:   isErr,
		})
	}
	c.signalReqDone()
	if needFullRefresh {
		c.fbMu.Lock()
		nw, nh := uint16(c.fbW), uint16(c.fbH)
		c.fbMu.Unlock()
		c.markReqInFlight()
		if err := c.writeLoggedOn(conn, EncodeFBUpdateRequest(false, 0, 0, nw, nh), "c2s_fb_req"); err != nil {
			c.signalReqDone()
		}
	}
	c.emitSnapshot(false)
	return nil
}

func (c *Client) initFramebuffer(w, h int) {
	c.fbMu.Lock()
	defer c.fbMu.Unlock()
	c.fbW, c.fbH = w, h
	c.fbRGBA = make([]byte, w*h*4)
	for i := 3; i < len(c.fbRGBA); i += 4 {
		c.fbRGBA[i] = 255
	}
	c.fbSeq++
	c.fbDirty = Rect{0, 0, w, h}
	c.fbUpdatedAt = time.Now().Format("15:04:05")
}

func (c *Client) resizeFramebufferPreserve(newW, newH int) {
	c.fbMu.Lock()
	defer c.fbMu.Unlock()
	if newW == c.fbW && newH == c.fbH {
		return
	}
	next := make([]byte, newW*newH*4)
	for i := 3; i < len(next); i += 4 {
		next[i] = 255
	}
	copyW := minInt(c.fbW, newW)
	copyH := minInt(c.fbH, newH)
	for y := 0; y < copyH; y++ {
		copy(next[y*newW*4:y*newW*4+copyW*4], c.fbRGBA[y*c.fbW*4:y*c.fbW*4+copyW*4])
	}
	c.fbW, c.fbH = newW, newH
	c.fbRGBA = next
	c.fbSeq++
	c.fbDirty = Rect{0, 0, newW, newH}
	c.fbUpdatedAt = time.Now().Format("15:04:05")
}

func (c *Client) markDirtyLocked(x, y, w, h int) {
	cx, cy, cw, ch := ClampRect(x, y, w, h, c.fbW, c.fbH)
	if cw == 0 || ch == 0 {
		return
	}
	c.fbSeq++
	c.fbDirty = Rect{cx, cy, cw, ch}
	c.fbUpdatedAt = time.Now().Format("15:04:05")
}

// GetFrameSnapshot renders the client's decoded RGBA buffer (plus remote cursor
// overlay when present) as a PNG DataURL snapshot.
func (c *Client) GetFrameSnapshot(lastSeq uint64) FrameSnapshot {
	c.fbMu.Lock()
	defer c.fbMu.Unlock()
	if c.fbW == 0 || c.fbH == 0 || len(c.fbRGBA) == 0 {
		return FrameSnapshot{Format: "png_data_url", Changed: false}
	}
	if c.fbSeq == lastSeq && c.cachedPNGSeq == c.fbSeq && c.cachedPNGURL != "" {
		return FrameSnapshot{
			Seq:       c.fbSeq,
			Width:     c.fbW,
			Height:    c.fbH,
			Changed:   false,
			Format:    "png_data_url",
			UpdatedAt: c.fbUpdatedAt,
		}
	}
	if c.cachedPNGSeq != c.fbSeq || c.cachedPNGURL == "" {
		c.cachedPNGURL = encodeRGBAToPNGDataURL(c.fbRGBA, c.fbW, c.fbH)
		c.cachedPNGSeq = c.fbSeq
	}
	return FrameSnapshot{
		Seq:       c.fbSeq,
		Width:     c.fbW,
		Height:    c.fbH,
		Changed:   true,
		Format:    "png_data_url",
		Data:      c.cachedPNGURL,
		DirtyX:    c.fbDirty.X,
		DirtyY:    c.fbDirty.Y,
		DirtyW:    c.fbDirty.W,
		DirtyH:    c.fbDirty.H,
		UpdatedAt: c.fbUpdatedAt,
	}
}

func (c *Client) markDisconnected(conn net.Conn, err error, noReconnect bool) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	oldZrle := c.zrle
	peer := c.peer
	c.conn = nil
	c.zrle = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect && !noReconnect && !c.authPaused
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
		if noReconnect {
			c.authPaused = true
		}
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	if oldZrle != nil {
		oldZrle.Close()
	}
	c.signalReqDone()

	msg := fmt.Sprintf(core.Tr("VNC 连接已断开 (%s): %v", "VNC disconnected (%s): %v"), peer, err)
	if autoRec {
		msg += core.Tr("，等待自动重连", "; waiting for auto-reconnect")
	}
	c.logSys("DISCONNECT", peer, msg, true)
	c.emitSnapshot(true)

	if autoRec {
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
			running := c.running
			connected := c.conn != nil
			autoRec := c.cfg.AutoReconnect && !c.authPaused
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			cfg := c.cfg
			peer := c.peer
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !(manual && first) {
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
			autoRec = c.cfg.AutoReconnect && !c.authPaused
			cfg = c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec && !manual {
				break
			}
			manual = false

			conn, info, err := c.dialAndHandshake(cfg)
			if err != nil {
				var nr errNoReconnect
				pause := errors.As(err, &nr)
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if pause {
					c.authPaused = true
					c.state = core.ConnStateDisconnected
				} else if autoRec {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.totalErr.Add(1)
				c.logSys("ERROR", peer, fmt.Sprintf(core.Tr("VNC 重连失败: %v", "VNC reconnect failed: %v"), err), true)
				c.emitSnapshot(true)
				if pause || !autoRec {
					break
				}
				continue
			}

			newPeer := conn.RemoteAddr().String()
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = conn.Close()
				return
			}
			c.conn = conn
			c.peer = newPeer
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.authPaused = false
			c.protoMinor = info.minor
			c.selectedSecType = info.secType
			c.desktopName = info.init.DesktopName
			c.pf = info.init.PixelFormat
			c.zrle = NewZRLEDecoder()
			c.wg.Add(1)
			go c.readLoop(conn, newPeer, stopCh)
			c.mu.Unlock()

			c.initFramebuffer(int(info.init.Width), int(info.init.Height))
			c.reconnCnt.Add(1)
			c.logSys("RECONNECT", newPeer, fmt.Sprintf(core.Tr("VNC 重连成功: %s (已重发 SetPixelFormat/SetEncodings/全量请求)", "VNC reconnected: %s (resent SetPixelFormat/SetEncodings/full request)"), newPeer), false)
			c.sendInitialSetup(conn, cfg)
			c.emitSnapshot(true)
			break
		}
	}
}

// Interactive client commands.

func (c *Client) RequestUpdate(incremental bool, x, y, w, h uint16) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("VNC 未连接", "VNC not connected"))
	}
	if w == 0 || h == 0 {
		c.fbMu.Lock()
		w, h = uint16(c.fbW), uint16(c.fbH)
		c.fbMu.Unlock()
	}
	c.markReqInFlight()
	if err := c.writeLoggedOn(conn, EncodeFBUpdateRequest(incremental, x, y, w, h), "c2s_fb_req"); err != nil {
		c.signalReqDone()
		return err
	}
	return nil
}

func (c *Client) SendKey(down bool, keysym uint32) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("VNC 未连接", "VNC not connected"))
	}
	if err := c.writeLoggedOn(conn, EncodeKeyEvent(down, keysym), "c2s_key"); err != nil {
		return err
	}
	c.addHistory("KeyEvent", fmt.Sprintf("%s %s (0x%04X)", boolLabel(down, "DOWN", "UP"), KeysymName(keysym), keysym), true, "")
	return nil
}

func (c *Client) SendPointer(mask uint8, x, y uint16) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("VNC 未连接", "VNC not connected"))
	}
	return c.writeLoggedOn(conn, EncodePointerEvent(mask, x, y), "c2s_ptr")
}

func (c *Client) SendCutText(text string) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("VNC 未连接", "VNC not connected"))
	}
	if err := c.writeLoggedOn(conn, EncodeCutText(MsgC2SClientCutText, text), "c2s_cut"); err != nil {
		return err
	}
	c.addHistory("ClientCutText", fmtTextPreview([]byte(text), 64), true, "")
	return nil
}

// SetPixelFormat waits briefly for any in-flight FramebufferUpdate per rfbproto.rst,
// then sends SetPixelFormat and requests a full framebuffer refresh.
func (c *Client) SetPixelFormat(preset string) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	pf := PixelFormatFromPreset(preset)
	c.mu.Lock()
	c.cfg.PixelFormatPreset = preset
	c.mu.Unlock()
	if conn == nil {
		return nil
	}
	c.waitReqIdle(800 * time.Millisecond)
	if err := c.writeLoggedOn(conn, EncodeSetPixelFormat(pf), "c2s_set_pf"); err != nil {
		return err
	}
	c.mu.Lock()
	c.pf = pf
	if !pf.TrueColor {
		c.cmap = DefaultColorMap216()
	}
	c.mu.Unlock()
	c.addHistory("SetPixelFormat", pf.ShortLabel(), true, "")
	return c.RequestUpdate(false, 0, 0, 0, 0)
}

func (c *Client) SetEncodings(encs []int32) error {
	if len(encs) == 0 {
		return errors.New(core.Tr("编码列表不能为空", "Encodings list cannot be empty"))
	}
	c.mu.Lock()
	c.cfg.Encodings = append([]int32(nil), encs...)
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return nil
	}
	if err := c.writeLoggedOn(conn, EncodeSetEncodings(encs), "c2s_set_enc"); err != nil {
		return err
	}
	c.addHistory("SetEncodings", fmt.Sprintf("%d items", len(encs)), true, "")
	return c.RequestUpdate(false, 0, 0, 0, 0)
}

func (c *Client) SetAutoRequest(enabled bool, fps int) {
	c.mu.Lock()
	c.cfg.AutoRequest = enabled
	if fps >= 1 && fps <= 15 {
		c.cfg.RequestFPS = fps
	}
	c.mu.Unlock()
	c.emitSnapshot(true)
}

func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.history = nil
	c.mu.Unlock()
	c.emitSnapshot(true)
}

func (c *Client) writeLoggedOn(conn net.Conn, raw []byte, stage string) error {
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	err := WriteAll(conn, raw)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		c.markDisconnected(conn, err, false)
		return err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, conn.RemoteAddr().String(), raw, stage, c.decodeCtx(), false)
	return nil
}

func (c *Client) decodeCtx() DecodeCtx {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return DecodeCtx{
		BPP:        c.pf.BytesPerPixel(),
		Depth:      int(c.pf.Depth),
		ProtoMinor: c.protoMinor,
	}
}

func (c *Client) addHistory(op, detail string, ok bool, errStr string) {
	rec := ActionRecord{
		ID:      fmt.Sprintf("a-%d", c.histSeq.Add(1)),
		Time:    time.Now().Format("15:04:05"),
		Op:      op,
		Detail:  detail,
		Success: ok,
		Error:   errStr,
	}
	c.mu.Lock()
	c.history = append([]ActionRecord{rec}, c.history...)
	if len(c.history) > 100 {
		c.history = c.history[:100]
	}
	c.mu.Unlock()
}

func (c *Client) logFrame(dir core.Direction, peer string, raw []byte, stage string, ctx DecodeCtx, forceErr bool) {
	sum, fc, fields, isErr := DescribeVNCPacket(raw, stage, ctx)
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    RedactPacketHex(raw, stage),
		Fields:    fields,
		IsError:   isErr || forceErr,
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
	minor := c.protoMinor
	sec := shortSecName(c.selectedSecType)
	if c.selectedSecType == 0 {
		sec = ""
	}
	desktop := c.desktopName
	pfLabel := c.pf.ShortLabel()
	clip := c.serverClip
	bellAt := c.lastBellAt
	authPaused := c.authPaused
	hist := append([]ActionRecord(nil), c.history...)
	c.mu.RUnlock()
	if hist == nil {
		hist = []ActionRecord{}
	}

	c.fbMu.Lock()
	fbW, fbH, fbSeq := c.fbW, c.fbH, c.fbSeq
	c.fbMu.Unlock()

	return map[string]any{
		"config":  c.GetConfig(),
		"history": hist,
		"status": map[string]any{
			"state":           state,
			"connected":       connected,
			"lastError":       lastErr,
			"authPaused":      authPaused,
			"peer":            peer,
			"protoVersion":    fmt.Sprintf("3.%d", minor),
			"securityType":    sec,
			"desktopName":     desktop,
			"pixelFormat":     pfLabel,
			"fbWidth":         fbW,
			"fbHeight":        fbH,
			"fbSeq":           fbSeq,
			"serverClipboard": clip,
			"lastBellAt":      bellAt,
			"totalTx":         c.totalTx.Load(),
			"totalRx":         c.totalRx.Load(),
			"totalErr":        c.totalErr.Load(),
			"framesRx":        c.framesRx.Load(),
			"rectsRx":         c.rectsRx.Load(),
			"bellCount":       c.bellCount.Load(),
			"reconnectCount":  c.reconnCnt.Load(),
		},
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
	c.host.Emit("vnc:client", c.SnapshotMap())
}
