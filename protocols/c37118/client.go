package c37118

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type frameWaiter struct {
	ch chan []byte
}

// Client implements an IEEE C37.118.2-2011 PDC client over TCP or UDP.
type Client struct {
	host core.Host

	mu            sync.RWMutex
	cfg           ClientConfig
	running       bool
	state         string // core.ConnState*
	lastError     string
	peer          string
	tcpConn       net.Conn
	udpConn       *net.UDPConn
	udpTarget     *net.UDPAddr
	stopCh        chan struct{}
	reconnectCh   chan bool
	wg            sync.WaitGroup
	writeMu       sync.Mutex
	waitMu        sync.Mutex
	waiters       map[uint8]*frameWaiter
	streaming     bool
	cfg1          *ConfigFrame
	cfg2          *ConfigFrame
	cfg3          *ConfigFrame
	activeCFG     *ConfigFrame
	headerText    string
	latestData    []LivePMUView
	lastRawHex    string
	lastFrameType string
	lastUpdatedAt string
	lastCmdResult map[string]any

	txFrames   atomic.Uint64
	rxFrames   atomic.Uint64
	dataFrames atomic.Uint64
	crcErrors  atomic.Uint64
	dataLogSeq atomic.Uint64
	lastEmitAt atomic.Int64
}

// NewClient creates a stopped IEEE C37.118.2 PDC client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:    host,
		cfg:     DefaultClientConfig(),
		state:   core.ConnStateStopped,
		waiters: make(map[uint8]*frameWaiter),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// Status returns connection and stream telemetry (including state and lastError).
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var cfgCount uint16
	if c.activeCFG != nil && len(c.activeCFG.PMUs) > 0 {
		cfgCount = c.activeCFG.PMUs[0].CfgCount
	}
	return map[string]any{
		"state":         c.state,
		"connected":     c.state == core.ConnStateConnected,
		"lastError":     c.lastError,
		"peer":          c.peer,
		"transport":     c.cfg.Transport,
		"streaming":     c.streaming,
		"cfgLoaded":     c.activeCFG != nil,
		"cfgCount":      cfgCount,
		"txFrames":      c.txFrames.Load(),
		"rxFrames":      c.rxFrames.Load(),
		"dataFrames":    c.dataFrames.Load(),
		"crcErrors":     c.crcErrors.Load(),
		"lastFrameType": c.lastFrameType,
		"lastUpdatedAt": c.lastUpdatedAt,
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("IEEE C37.118 客户端已在运行", "IEEE C37.118 client is already running"))
	}
	c.cfg = cfg
	c.dataLogSeq.Store(0)
	c.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	if cfg.Transport == TransportUDP {
		raddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("解析 UDP 地址 %s 失败: %v", "Failed to resolve UDP %s: %v"), addr, err)
			c.setState(core.ConnStateDisconnected, msg)
			c.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		uc, err := net.ListenUDP("udp", &net.UDPAddr{})
		if err != nil {
			msg := fmt.Sprintf(core.Tr("创建 UDP 套接字失败: %v", "Failed to open UDP socket: %v"), err)
			c.setState(core.ConnStateDisconnected, msg)
			c.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		peer := raddr.String()
		c.mu.Lock()
		c.running = true
		c.udpConn = uc
		c.udpTarget = raddr
		c.peer = peer
		c.stopCh = stopCh
		c.reconnectCh = rch
		c.streaming = cfg.AutoStartStream
		c.wg.Add(1)
		go c.udpReadLoop(uc, stopCh)
		c.mu.Unlock()

		c.setState(core.ConnStateConnected, "")
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("IEEE C37.118 PDC UDP 通道就绪: %s", "IEEE C37.118 PDC UDP ready: %s"), peer), false)
		c.maybeAutoInit(cfg)
		c.emitData(true)
		return nil
	}

	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
	if err != nil {
		msg := fmt.Sprintf(core.Tr("连接 %s 失败: %v", "Failed to connect to %s: %v"), addr, err)
		c.setState(core.ConnStateDisconnected, msg)
		c.logSys("ERROR", msg, true)
		return errors.New(msg)
	}
	peer := conn.RemoteAddr().String()
	c.mu.Lock()
	c.running = true
	c.tcpConn = conn
	c.peer = peer
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.streaming = cfg.AutoStartStream
	c.wg.Add(2)
	go c.tcpReadLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.setState(core.ConnStateConnected, "")
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("IEEE C37.118 PDC 已连接 TCP: %s", "IEEE C37.118 PDC connected TCP: %s"), peer), false)
	c.maybeAutoInit(cfg)
	c.emitData(true)
	return nil
}

func (c *Client) maybeAutoInit(cfg ClientConfig) {
	if !cfg.AutoRequestCfg2 && !cfg.AutoStartStream {
		return
	}
	go func() {
		if cfg.AutoRequestCfg2 {
			_, _ = c.RequestCFG2()
		}
		if cfg.AutoStartStream {
			_ = c.StartData()
		}
	}()
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	conn := c.tcpConn
	uc := c.udpConn
	c.stopCh = nil
	c.tcpConn = nil
	c.udpConn = nil
	c.streaming = false
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failWaiters()
	if conn != nil {
		_ = conn.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	c.wg.Wait()
	c.setState(core.ConnStateStopped, "")
	c.logSys("STOP", core.Tr("IEEE C37.118 PDC 客户端已停止", "IEEE C37.118 PDC client stopped"), false)
	if c.host != nil {
		c.host.NotifyStopped(core.Tr("IEEE C37.118 客户端已停止", "IEEE C37.118 client stopped"))
	}
	c.emitData(true)
	return nil
}

// Reconnect drops the active TCP socket and triggers an immediate reconnect attempt.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	if c.cfg.Transport == TransportUDP {
		c.mu.Unlock()
		return errors.New(core.Tr("UDP 模式无长连接，不支持重连", "UDP mode is connectionless; reconnect not applicable"))
	}
	conn := c.tcpConn
	c.tcpConn = nil
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.failWaiters()
	c.setState(core.ConnStateReconnecting, "")
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) tcpReadLoop(conn net.Conn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		raw, skipped, err := ReadTCPFrame(conn)
		if len(skipped) > 0 {
			c.crcErrors.Add(1)
			c.rxFrames.Add(1)
			c.logFrame(core.DirRX, peer, skipped, false, true)
		}
		if err != nil {
			if errors.Is(err, ErrBadCRC) || errors.Is(err, ErrBadFrameSize) {
				c.crcErrors.Add(1)
				c.rxFrames.Add(1)
				c.logFrame(core.DirRX, peer, raw, false, true)
				continue
			}
			select {
			case <-stopCh:
				return
			default:
			}
			c.onTCPConnLost(conn, peer, err)
			return
		}
		c.handleIncomingFrame(peer, raw)
	}
}

func (c *Client) udpReadLoop(uc *net.UDPConn, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, addr, err := uc.ReadFromUDP(buf)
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
		raw := append([]byte(nil), buf[:n]...)
		c.handleIncomingFrame(addr.String(), raw)
	}
}

func (c *Client) handleIncomingFrame(peer string, raw []byte) {
	c.rxFrames.Add(1)
	h, _, err := VerifyFrame(raw)
	if err != nil {
		c.crcErrors.Add(1)
		c.mu.Lock()
		c.lastRawHex = core.FormatHexBytes(raw)
		c.lastFrameType = "ERR"
		c.lastUpdatedAt = formatTimeShort(time.Now())
		c.mu.Unlock()
		c.logFrame(core.DirRX, peer, raw, false, true)
		c.emitData(false)
		return
	}

	ftShort := FrameTypeShort(h.FrameType)
	c.mu.Lock()
	c.lastRawHex = core.FormatHexBytes(raw)
	c.lastFrameType = ftShort
	c.lastUpdatedAt = formatTimeShort(time.Now())
	c.mu.Unlock()

	switch h.FrameType {
	case FrameTypeCFG1:
		if cf, derr := DecodeConfig12(raw); derr == nil {
			c.mu.Lock()
			c.cfg1 = cf
			c.mu.Unlock()
		}
		c.logFrame(core.DirRX, peer, raw, false, false)
		c.deliverWaiter(FrameTypeCFG1, raw)
		c.emitData(true)

	case FrameTypeCFG2:
		if cf, derr := DecodeConfig12(raw); derr == nil {
			c.mu.Lock()
			c.cfg2 = cf
			c.activeCFG = cf
			c.mu.Unlock()
		}
		c.logFrame(core.DirRX, peer, raw, false, false)
		c.deliverWaiter(FrameTypeCFG2, raw)
		c.emitData(true)

	case FrameTypeCFG3:
		if cf, derr := DecodeConfig3(raw); derr == nil {
			c.mu.Lock()
			c.cfg3 = cf
			if c.activeCFG == nil {
				c.activeCFG = cf
			}
			c.mu.Unlock()
		}
		c.logFrame(core.DirRX, peer, raw, false, false)
		c.deliverWaiter(FrameTypeCFG3, raw)
		c.emitData(true)

	case FrameTypeHeader:
		if _, txt, derr := DecodeHeaderFrame(raw); derr == nil {
			c.mu.Lock()
			c.headerText = txt
			c.mu.Unlock()
		}
		c.logFrame(core.DirRX, peer, raw, false, false)
		c.deliverWaiter(FrameTypeHeader, raw)
		c.emitData(true)

	case FrameTypeData:
		c.dataFrames.Add(1)
		c.mu.RLock()
		cf := c.activeCFG
		c.mu.RUnlock()
		hasErrFlag := false
		if cf != nil {
			if df, derr := DecodeDataFrame(raw, cf); derr == nil {
				views := buildLiveViews(df, cf)
				for _, v := range views {
					if v.IsError {
						hasErrFlag = true
					}
				}
				c.mu.Lock()
				c.latestData = views
				c.mu.Unlock()
			} else {
				hasErrFlag = true
			}
		}
		c.logFrame(core.DirRX, peer, raw, true, hasErrFlag)
		c.deliverWaiter(FrameTypeData, raw)
		c.emitData(false)

	default:
		c.logFrame(core.DirRX, peer, raw, false, false)
		c.emitData(false)
	}
}

func buildLiveViews(df *DataFrame, cf *ConfigFrame) []LivePMUView {
	ts := SOCFracToTime(df.Header.SOC, df.Header.FracSec, cf.TimeBase)
	tsText := formatTimeShort(ts)
	out := make([]LivePMUView, 0, len(df.Blocks))
	for i, blk := range df.Blocks {
		pmu := cf.PMUs[i]
		isErr := (blk.Stat&StatDataErrMask) != 0 || (blk.Stat&StatPMUSyncBit) != 0
		v := LivePMUView{
			StationName: pmu.StationName,
			IDCode:      pmu.IDCode,
			FNomHz:      pmu.FNomHz,
			Stat:        blk.Stat,
			StatHex:     fmt.Sprintf("0x%04X", blk.Stat),
			StatText:    formatStatFlags(blk.Stat),
			IsError:     isErr,
			FreqHz:      blk.FreqHz,
			DFreqHzS:    blk.DFreqHzS,
			Timestamp:   tsText,
			Phasors:     make([]LivePhasorView, len(blk.Phasors)),
			Analogs:     make([]LiveAnalogView, len(blk.Analogs)),
			Digitals:    make([]LiveDigitalView, len(blk.Digitals)),
		}
		for j, ph := range blk.Phasors {
			u := "V"
			if pmu.Phasors[j].IsCurrent {
				u = "A"
			}
			v.Phasors[j] = LivePhasorView{
				Name:     pmu.Phasors[j].Name,
				Unit:     u,
				Mag:      ph.Mag,
				AngleDeg: normalizeAngleDeg(ph.AngleRad * 180.0 / math.Pi),
				Real:     ph.Real,
				Imag:     ph.Imag,
				Absent:   ph.Absent,
			}
		}
		for j, an := range blk.Analogs {
			v.Analogs[j] = LiveAnalogView{Name: pmu.Analogs[j].Name, Value: an}
		}
		for j, dw := range blk.Digitals {
			v.Digitals[j] = LiveDigitalView{
				Index:  j,
				RawHex: fmt.Sprintf("0x%04X", dw),
				Binary: fmt.Sprintf("%016b", dw),
				Value:  dw,
			}
		}
		out = append(out, v)
	}
	return out
}

func (c *Client) onTCPConnLost(conn net.Conn, peer string, err error) {
	c.mu.Lock()
	if !c.running || c.tcpConn != conn {
		c.mu.Unlock()
		return
	}
	c.tcpConn = nil
	c.streaming = false
	auto := c.cfg.AutoReconnect
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = conn.Close()
	c.failWaiters()
	if auto {
		c.setState(core.ConnStateReconnecting, err.Error())
		c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TCP 连接断开 (%s): %v，准备自动重连", "TCP disconnected (%s): %v, scheduling auto-reconnect"), peer, err), true)
		select {
		case rch <- false:
		default:
		}
	} else {
		c.setState(core.ConnStateDisconnected, err.Error())
		c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TCP 连接断开 (%s): %v", "TCP disconnected (%s): %v"), peer, err), true)
	}
}

func (c *Client) reconnectLoop(stopCh <-chan struct{}, rch <-chan bool) {
	defer c.wg.Done()
	for {
		var immediate bool
		select {
		case <-stopCh:
			return
		case immediate = <-rch:
		}
		c.mu.RLock()
		cfg := c.cfg
		running := c.running
		c.mu.RUnlock()
		if !running {
			return
		}
		interval := time.Duration(core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)) * time.Millisecond
		if !immediate {
			timer := time.NewTimer(interval)
			select {
			case <-stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
		}

		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
		if err != nil {
			c.setState(core.ConnStateReconnecting, err.Error())
			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重连 %s 失败: %v", "Reconnect to %s failed: %v"), addr, err), true)
			if cfg.AutoReconnect {
				select {
				case c.reconnectCh <- false:
				default:
				}
			}
			continue
		}

		c.mu.Lock()
		if !c.running {
			c.mu.Unlock()
			_ = conn.Close()
			return
		}
		if c.tcpConn != nil {
			_ = c.tcpConn.Close()
		}
		peer := conn.RemoteAddr().String()
		c.tcpConn = conn
		c.peer = peer
		c.wg.Add(1)
		go c.tcpReadLoop(conn, peer, stopCh)
		c.mu.Unlock()

		c.setState(core.ConnStateConnected, "")
		c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已成功重新连接 %s", "Reconnected successfully to %s"), peer), false)
		c.maybeAutoInit(cfg)
		c.emitData(true)
	}
}

func (c *Client) sendRaw(raw []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.RLock()
	conn := c.tcpConn
	uc := c.udpConn
	target := c.udpTarget
	peer := c.peer
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	c.mu.RUnlock()

	if conn != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		_, err := conn.Write(raw)
		_ = conn.SetWriteDeadline(time.Time{})
		if err != nil {
			return err
		}
		c.txFrames.Add(1)
		c.logFrame(core.DirTX, peer, raw, false, false)
		return nil
	}
	if uc != nil && target != nil {
		if _, err := uc.WriteToUDP(raw, target); err != nil {
			return err
		}
		c.txFrames.Add(1)
		c.logFrame(core.DirTX, peer, raw, false, false)
		return nil
	}
	return errors.New(core.Tr("连接未建立或已断开", "Connection not established or disconnected"))
}

func (c *Client) registerWaiter(frameType uint8) *frameWaiter {
	w := &frameWaiter{ch: make(chan []byte, 1)}
	c.waitMu.Lock()
	c.waiters[frameType] = w
	c.waitMu.Unlock()
	return w
}

func (c *Client) clearWaiter(frameType uint8, w *frameWaiter) {
	c.waitMu.Lock()
	if c.waiters[frameType] == w {
		delete(c.waiters, frameType)
	}
	c.waitMu.Unlock()
}

func (c *Client) deliverWaiter(frameType uint8, raw []byte) {
	c.waitMu.Lock()
	w := c.waiters[frameType]
	if w != nil {
		delete(c.waiters, frameType)
	}
	c.waitMu.Unlock()
	if w != nil {
		select {
		case w.ch <- raw:
		default:
		}
	}
}

func (c *Client) failWaiters() {
	c.waitMu.Lock()
	ws := c.waiters
	c.waiters = make(map[uint8]*frameWaiter)
	c.waitMu.Unlock()
	for _, w := range ws {
		close(w.ch)
	}
}

// SendCommand transmits a CMD frame (optionally with extended data bytes).
func (c *Client) SendCommand(cmd uint16, extData []byte) error {
	c.mu.RLock()
	id := c.cfg.IDCode
	c.mu.RUnlock()
	soc, frac := TimeToSOCFrac(time.Now().UTC(), DefaultTimeBase)
	raw, err := EncodeCommandFrame(id, soc, 0x00, frac, cmd, extData)
	if err != nil {
		return err
	}
	if err := c.sendRaw(raw); err != nil {
		return err
	}
	if cmd == CmdDataOn {
		c.mu.Lock()
		c.streaming = true
		c.mu.Unlock()
		c.setLastCmdResult(core.Tr("已发送开启数据流命令 (CMD 2)", "Sent Turn ON data stream (CMD 2)"))
	} else if cmd == CmdDataOff {
		c.mu.Lock()
		c.streaming = false
		c.mu.Unlock()
		c.setLastCmdResult(core.Tr("已发送关闭数据流命令 (CMD 1)", "Sent Turn OFF data stream (CMD 1)"))
	}
	c.emitData(true)
	return nil
}

func (c *Client) requestAndWait(cmd uint16, expectType uint8) ([]byte, error) {
	c.mu.RLock()
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	stopCh := c.stopCh
	c.mu.RUnlock()

	w := c.registerWaiter(expectType)
	defer c.clearWaiter(expectType, w)

	if err := c.SendCommand(cmd, nil); err != nil {
		return nil, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case raw, ok := <-w.ch:
		if !ok {
			return nil, errors.New(core.Tr("等待响应时连接已断开", "Connection closed while waiting for response"))
		}
		return raw, nil
	case <-timer.C:
		return nil, fmt.Errorf(core.Tr("等待 %s 响应超时 (%s)", "Timed out waiting for %s response (%s)"), FrameTypeShort(expectType), timeout)
	case <-stopCh:
		return nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) StartData() error { return c.SendCommand(CmdDataOn, nil) }
func (c *Client) StopData() error  { return c.SendCommand(CmdDataOff, nil) }

func (c *Client) RequestHDR() (string, error) {
	raw, err := c.requestAndWait(CmdSendHDR, FrameTypeHeader)
	if err != nil {
		return "", err
	}
	_, txt, err := DecodeHeaderFrame(raw)
	if err == nil {
		c.setLastCmdResult(core.Tr("已收到 HDR 帧: ", "Received HDR: ") + txt)
		c.emitData(true)
	}
	return txt, err
}

func (c *Client) RequestCFG1() (*ConfigFrame, error) {
	raw, err := c.requestAndWait(CmdSendCFG1, FrameTypeCFG1)
	if err != nil {
		return nil, err
	}
	cf, err := DecodeConfig12(raw)
	if err == nil {
		c.setLastCmdResult(fmt.Sprintf(core.Tr("已收到 CFG-1 (PMU=%d, Rate=%d fps)", "Received CFG-1 (PMUs=%d, Rate=%d fps)"), len(cf.PMUs), cf.DataRate))
		c.emitData(true)
	}
	return cf, err
}

func (c *Client) RequestCFG2() (*ConfigFrame, error) {
	raw, err := c.requestAndWait(CmdSendCFG2, FrameTypeCFG2)
	if err != nil {
		return nil, err
	}
	cf, err := DecodeConfig12(raw)
	if err == nil {
		c.setLastCmdResult(fmt.Sprintf(core.Tr("已解析 CFG-2 (PMU=%d, Rate=%d fps)", "Parsed CFG-2 (PMUs=%d, Rate=%d fps)"), len(cf.PMUs), cf.DataRate))
		c.emitData(true)
	}
	return cf, err
}

func (c *Client) RequestCFG3() (*ConfigFrame, error) {
	raw, err := c.requestAndWait(CmdSendCFG3, FrameTypeCFG3)
	if err != nil {
		return nil, err
	}
	cf, err := DecodeConfig3(raw)
	if err == nil {
		c.setLastCmdResult(fmt.Sprintf(core.Tr("已解析 CFG-3 (PMU=%d, Rate=%d fps)", "Parsed CFG-3 (PMUs=%d, Rate=%d fps)"), len(cf.PMUs), cf.DataRate))
		c.emitData(true)
	}
	return cf, err
}

func (c *Client) SendRawHex(hexStr string) error {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("原始帧不能为空", "Raw frame cannot be empty"))
	}
	if err := c.sendRaw(raw); err != nil {
		return err
	}
	c.setLastCmdResult(fmt.Sprintf(core.Tr("已发送 %d 字节原始帧", "Sent %d-byte raw frame"), len(raw)))
	c.emitData(true)
	return nil
}

func (c *Client) ClearData() {
	c.mu.Lock()
	c.latestData = nil
	c.lastRawHex = ""
	c.mu.Unlock()
	c.emitData(true)
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	hdr := c.headerText
	cfg1V := BuildConfigFrameView(c.cfg1)
	cfg2V := BuildConfigFrameView(c.cfg2)
	cfg3V := BuildConfigFrameView(c.cfg3)
	live := append([]LivePMUView(nil), c.latestData...)
	rawHex := c.lastRawHex
	lastCmd := c.lastCmdResult
	c.mu.RUnlock()

	return map[string]any{
		"config":        cfg,
		"status":        c.Status(),
		"headerText":    hdr,
		"cfg1View":      cfg1V,
		"cfg2View":      cfg2V,
		"cfg3View":      cfg3V,
		"liveData":      live,
		"lastRawHex":    rawHex,
		"lastCmdResult": lastCmd,
	}
}

func (c *Client) setLastCmdResult(msg string) {
	c.mu.Lock()
	c.lastCmdResult = map[string]any{"summary": msg, "updatedAt": formatTimeShort(time.Now())}
	c.mu.Unlock()
}

func (c *Client) setState(state, lastErr string) {
	c.mu.Lock()
	c.state = state
	c.lastError = lastErr
	c.mu.Unlock()
	if c.host != nil {
		c.host.Emit("c37118:client_status", c.Status())
	}
}

func (c *Client) logSys(fc, msg string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        fc,
		Summary:   msg,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer string, raw []byte, isNormalData bool, forceErr bool) {
	c.mu.RLock()
	everyN := c.cfg.LogDataEveryN
	cf := c.activeCFG
	c.mu.RUnlock()
	if isNormalData && !forceErr && everyN > 1 {
		seq := c.dataLogSeq.Add(1)
		if (seq-1)%uint64(everyN) != 0 {
			return
		}
	}
	sum, fc, fields, isErr := DescribeFrame(raw, cf)
	if forceErr {
		isErr = true
	}
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    core.FormatHexBytes(raw),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) emitData(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-c.lastEmitAt.Load() < 150 {
		return
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("c37118:client_data", c.SnapshotMap())
	c.host.Emit("c37118:client_status", c.Status())
}

// Keep io imported for sentinel clarity.
var _ = io.EOF
