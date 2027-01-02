package mbus

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// MeterSummary represents a discovered or read M-Bus slave meter on the client side.
type MeterSummary struct {
	PrimaryAddr  uint8        `json:"primaryAddr"`
	ID           string       `json:"id"`
	Manufacturer string       `json:"manufacturer"`
	Version      uint8        `json:"version"`
	Medium       uint8        `json:"medium"`
	MediumName   string       `json:"mediumName"`
	AccessNo     uint8        `json:"accessNo"`
	Status       uint8        `json:"status"`
	SecondaryHex string       `json:"secondaryHex"`
	MoreFollow   bool         `json:"moreFollow"`
	UpdatedAt    string       `json:"updatedAt"`
	Records      []DataRecord `json:"records"`
}

// PollTask configures a periodic client polling item.
type PollTask struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	Kind       string `json:"kind"` // "req_ud2" | "req_ud1" | "snd_nke" | "select_and_read"
	Addr       uint8  `json:"addr"`
	Mask       string `json:"mask,omitempty"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
	OkCount    uint64 `json:"okCount"`
	ErrCount   uint64 `json:"errCount"`
	LatencyMs  int64  `json:"latencyMs"`
	lastRun    time.Time
}

type rxEvent struct {
	raw []byte
	err error
}

// Client implements a dual-mode (serial / TCP) M-Bus master simulator.
type Client struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu            sync.RWMutex
	cfg           ClientConfig
	running       bool
	state         string // core.ConnState*
	lastError     string
	peer          string
	tcpConn       net.Conn
	serialPort    io.ReadWriteCloser
	stopCh        chan struct{}
	reconnectCh   chan bool
	wg            sync.WaitGroup
	writeMu       sync.Mutex
	txMu          sync.Mutex
	respMu        sync.Mutex
	pendingCh     chan rxEvent
	expectColl    bool
	txFCB         bool
	selectedMask  string
	lastMeter     *MeterSummary
	discovered    []MeterSummary
	polls         []PollTask
	lastCmdResult map[string]any

	totalTx    atomic.Uint64
	totalRx    atomic.Uint64
	totalErr   atomic.Uint64
	lastEmitAt atomic.Int64
}

// NewClient creates a stopped M-Bus master client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		openStream: core.OpenSerial,
		cfg:        DefaultClientConfig(),
		state:      core.ConnStateStopped,
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// Status returns the current connection state map (including state & lastError).
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{
		"state":        c.state,
		"connected":    c.state == core.ConnStateConnected,
		"lastError":    c.lastError,
		"peer":         c.peer,
		"transport":    c.cfg.Transport,
		"selectedMask": c.selectedMask,
		"totalTx":      c.totalTx.Load(),
		"totalRx":      c.totalRx.Load(),
		"totalErr":     c.totalErr.Load(),
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("M-Bus 客户端已在运行", "M-Bus client is already running"))
	}
	openFn := c.openStream
	c.cfg = cfg
	c.mu.Unlock()

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	if cfg.Transport == TransportSerial {
		port, err := openFn(cfg.SerialConfig)
		if err != nil {
			c.setState(core.ConnStateDisconnected, err.Error())
			c.logSys("ERROR", err.Error(), true)
			return err
		}
		peer := "serial://" + cfg.PortName
		c.mu.Lock()
		c.running = true
		c.serialPort = port
		c.peer = peer
		c.stopCh = stopCh
		c.reconnectCh = rch
		c.txFCB = true
		c.selectedMask = ""
		c.wg.Add(2)
		go c.serialReadLoop(port, peer, stopCh)
		go c.pollLoop(stopCh)
		c.mu.Unlock()

		c.setState(core.ConnStateConnected, "")
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("M-Bus 串口已打开: %s (%s)", "M-Bus serial opened: %s (%s)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
		c.emitData(true)
		return nil
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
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
	c.txFCB = true
	c.selectedMask = ""
	c.wg.Add(3)
	go c.tcpReadLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	go c.pollLoop(stopCh)
	c.mu.Unlock()

	c.setState(core.ConnStateConnected, "")
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("M-Bus 主站已连接 TCP 网关: %s", "M-Bus master connected TCP gateway: %s"), peer), false)
	c.emitData(true)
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
	conn := c.tcpConn
	port := c.serialPort
	c.stopCh = nil
	c.tcpConn = nil
	c.serialPort = nil
	c.selectedMask = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		_ = conn.Close()
	}
	if port != nil {
		_ = port.Close()
	}
	c.wg.Wait()
	c.setState(core.ConnStateStopped, "")
	c.logSys("STOP", core.Tr("M-Bus 主站客户端已停止", "M-Bus master client stopped"), false)
	if c.host != nil {
		c.host.NotifyStopped(core.Tr("M-Bus 客户端已停止", "M-Bus client stopped"))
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
	if c.cfg.Transport == TransportSerial {
		c.mu.Unlock()
		return errors.New(core.Tr("串口模式不支持 TCP 重连，请停止后重新打开", "Serial mode does not support TCP reconnect; stop and reopen instead"))
	}
	conn := c.tcpConn
	c.tcpConn = nil
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.failPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	c.setState(core.ConnStateReconnecting, "")
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) tcpReadLoop(conn net.Conn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	tmp := make([]byte, 512)
	var buf []byte
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			buf = c.consumeStreamBuf(peer, buf)
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.onTCPConnLost(conn, peer, err)
			return
		}
	}
}

func (c *Client) serialReadLoop(port io.ReadWriteCloser, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	sr := core.NewSerialFrameReader(port)
	defer sr.Close()

	for {
		var frameErr error
		raw, err := sr.ReadFrame(stopCh, 0, func(buf []byte) ([]byte, int) {
			if len(buf) >= 2 && bytes.Equal(buf[:2], SimulatedCollisionBytes) {
				frameErr = ErrCollision
				return append([]byte(nil), SimulatedCollisionBytes...), 2
			}
			fr, consumed, ferr, needMore := ExtractFrame(buf)
			if needMore {
				return nil, 0
			}
			frameErr = ferr
			return fr, consumed
		})
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.setState(core.ConnStateDisconnected, err.Error())
			c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("串口连接断开: %v", "Serial disconnected: %v"), err), true)
			c.failPending(err)
			return
		}
		c.handleRX(peer, raw, frameErr)
	}
}

func (c *Client) consumeStreamBuf(peer string, buf []byte) []byte {
	for len(buf) > 0 {
		if len(buf) >= 2 && bytes.Equal(buf[:2], SimulatedCollisionBytes) {
			c.handleRX(peer, append([]byte(nil), SimulatedCollisionBytes...), ErrCollision)
			buf = buf[2:]
			continue
		}
		raw, consumed, ferr, needMore := ExtractFrame(buf)
		if needMore {
			break
		}
		buf = buf[consumed:]
		c.handleRX(peer, raw, ferr)
	}
	return buf
}

func (c *Client) handleRX(peer string, raw []byte, ferr error) {
	c.totalRx.Add(1)
	c.logFrame(core.DirRX, peer, raw)
	if ferr != nil {
		c.totalErr.Add(1)
		c.respMu.Lock()
		expectColl := c.expectColl
		ch := c.pendingCh
		if ch != nil && (errors.Is(ferr, ErrCollision) || (expectColl && errors.Is(ferr, ErrFrameHeader)) || errors.Is(ferr, ErrFrameChecksum)) {
			c.pendingCh = nil
			c.expectColl = false
			c.respMu.Unlock()
			outErr := ferr
			if expectColl && errors.Is(ferr, ErrFrameHeader) {
				outErr = ErrCollision
			}
			ch <- rxEvent{raw: raw, err: outErr}
			return
		}
		c.respMu.Unlock()
		return
	}

	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
	c.expectColl = false
	c.respMu.Unlock()
	if ch != nil {
		ch <- rxEvent{raw: raw}
	}
}

func (c *Client) onTCPConnLost(conn net.Conn, peer string, err error) {
	c.mu.Lock()
	if !c.running || c.tcpConn != conn {
		c.mu.Unlock()
		return
	}
	c.tcpConn = nil
	auto := c.cfg.AutoReconnect
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = conn.Close()
	c.failPending(err)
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
		conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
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
		c.txFCB = true
		c.wg.Add(1)
		go c.tcpReadLoop(conn, peer, stopCh)
		c.mu.Unlock()

		c.setState(core.ConnStateConnected, "")
		c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已成功重新连接 %s", "Reconnected successfully to %s"), peer), false)
		c.emitData(true)
	}
}

func (c *Client) writeRaw(b []byte) (string, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.RLock()
	conn := c.tcpConn
	port := c.serialPort
	peer := c.peer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		_, err := conn.Write(b)
		_ = conn.SetWriteDeadline(time.Time{})
		return peer, err
	}
	if port != nil {
		_, err := port.Write(b)
		return peer, err
	}
	return peer, errors.New(core.Tr("连接未建立或已断开", "Connection not established or disconnected"))
}

func (c *Client) sendAndWaitLocked(raw []byte, timeout time.Duration, expectReply, expectCollision bool) ([]byte, error) {
	c.mu.RLock()
	if timeout <= 0 {
		timeout = time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	}
	stopCh := c.stopCh
	c.mu.RUnlock()

	var ch chan rxEvent
	if expectReply {
		ch = make(chan rxEvent, 1)
		c.respMu.Lock()
		c.pendingCh = ch
		c.expectColl = expectCollision
		c.respMu.Unlock()
	}

	peer, err := c.writeRaw(raw)
	if err != nil {
		if expectReply {
			c.clearPending(ch)
		}
		c.totalErr.Add(1)
		return nil, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, raw)
	if !expectReply {
		return nil, nil
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		if ev.err != nil {
			return ev.raw, ev.err
		}
		return ev.raw, nil
	case <-timer.C:
		c.clearPending(ch)
		return nil, fmt.Errorf("%w (%s)", ErrNoResponse, timeout)
	case <-stopCh:
		c.clearPending(ch)
		return nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) clearPending(ch chan rxEvent) {
	c.respMu.Lock()
	if c.pendingCh == ch {
		c.pendingCh = nil
		c.expectColl = false
	}
	c.respMu.Unlock()
}

func (c *Client) failPending(err error) {
	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
	c.expectColl = false
	c.respMu.Unlock()
	if ch != nil {
		select {
		case ch <- rxEvent{err: err}:
		default:
		}
	}
}

func (c *Client) nextFCB() bool {
	c.mu.Lock()
	v := c.txFCB
	c.txFCB = !c.txFCB
	c.mu.Unlock()
	return v
}

// --- Public M-Bus master operations ---

// SndNKE sends a link initialization short frame (C=0x40) to addr.
func (c *Client) SndNKE(addr uint8) error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.sndNKELocked(addr, 0)
}

func (c *Client) sndNKELocked(addr uint8, timeout time.Duration) error {
	raw := EncodeShortFrame(CtrlSNDNKE, addr)
	expectReply := addr != AddrBroadcastNoReply
	resp, err := c.sendAndWaitLocked(raw, timeout, expectReply, addr == AddrBroadcastReply)
	if !expectReply {
		return err
	}
	if err != nil {
		return err
	}
	f, derr := DecodeFrame(resp)
	if derr != nil || f.Kind != FrameACK {
		return errors.New(core.Tr("SND_NKE 未收到 0xE5 ACK", "SND_NKE expected 0xE5 ACK"))
	}
	c.mu.Lock()
	c.txFCB = true
	if addr == AddrSecondary {
		c.selectedMask = ""
	}
	c.mu.Unlock()
	return nil
}

// ReqUD2 sends REQ_UD2 to addr and decodes the RSP_UD meter response.
func (c *Client) ReqUD2(addr uint8) (*MeterSummary, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.reqUD2Locked(addr, 0)
}

func (c *Client) reqUD2Locked(addr uint8, timeout time.Duration) (*MeterSummary, error) {
	raw := EncodeShortFrame(MakePrimaryCtrl(0x4B, c.nextFCB(), true), addr)
	resp, err := c.sendAndWaitLocked(raw, timeout, true, addr == AddrBroadcastReply)
	if err != nil {
		return nil, err
	}
	f, derr := DecodeFrame(resp)
	if derr != nil {
		return nil, derr
	}
	if f.CI == CIErrorGeneral && len(f.Data) > 0 {
		return nil, errors.New(ErrorCodeName(f.Data[0]))
	}
	if f.CI != CIRespVariable && f.CI != CIRespVarMSB && f.CI != CIRespVarNoHdr {
		return nil, fmt.Errorf(core.Tr("收到非可变数据响应 CI=0x%02X (%s)", "Unexpected response CI=0x%02X (%s)"), f.CI, CIName(f.CI))
	}
	ms := &MeterSummary{
		PrimaryAddr: f.Address,
		UpdatedAt:   time.Now().Format("15:04:05.000"),
	}
	offset := 0
	if f.CI != CIRespVarNoHdr {
		hdr, herr := DecodeVariableHeader(f.Data)
		if herr != nil {
			return nil, herr
		}
		ms.ID = hdr.IDString()
		ms.Manufacturer = hdr.ManufacturerCode()
		ms.Version = hdr.Version
		ms.Medium = hdr.Medium
		ms.MediumName = MediumName(hdr.Medium)
		ms.AccessNo = hdr.AccessNo
		ms.Status = hdr.Status
		ms.SecondaryHex = hdr.SecondaryAddress()
		offset = VarHeaderLen
	}
	recs, more, rerr := DecodeDataRecords(f.Data[offset:])
	if rerr != nil {
		return nil, rerr
	}
	ms.Records = recs
	ms.MoreFollow = more
	c.recordMeter(ms)
	return ms, nil
}

// ReqUD1 sends REQ_UD1 (Class 1 / alarm status) to addr.
func (c *Client) ReqUD1(addr uint8) (uint8, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.reqUD1Locked(addr, 0)
}

func (c *Client) reqUD1Locked(addr uint8, timeout time.Duration) (uint8, error) {
	raw := EncodeShortFrame(MakePrimaryCtrl(0x4A, c.nextFCB(), true), addr)
	resp, err := c.sendAndWaitLocked(raw, timeout, true, addr == AddrBroadcastReply)
	if err != nil {
		return 0, err
	}
	f, derr := DecodeFrame(resp)
	if derr != nil {
		return 0, derr
	}
	if f.Kind == FrameACK {
		return 0, nil
	}
	if f.CI == CIErrorGeneral && len(f.Data) > 0 {
		return 0, errors.New(ErrorCodeName(f.Data[0]))
	}
	if f.CI == CIStatusAlarm && len(f.Data) > 0 {
		return f.Data[0], nil
	}
	return 0, nil
}

// SelectSecondary sends SND_UD (A=0xFD, CI=0x52, mask) and returns "single", "none", or "collision".
func (c *Client) SelectSecondary(mask string) (string, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.selectSecondaryLocked(mask, 0)
}

func (c *Client) selectSecondaryLocked(mask string, timeout time.Duration) (string, error) {
	mb, err := ParseSecondaryMask(mask)
	if err != nil {
		return "", err
	}
	raw, err := EncodeLongFrame(MakePrimaryCtrl(0x43, true, true), AddrSecondary, CISelectSlave, mb[:])
	if err != nil {
		return "", err
	}
	resp, err := c.sendAndWaitLocked(raw, timeout, true, true)
	if err != nil {
		if errors.Is(err, ErrCollision) {
			return "collision", ErrCollision
		}
		if errors.Is(err, ErrNoResponse) {
			return "none", nil
		}
		return "", err
	}
	f, derr := DecodeFrame(resp)
	if derr != nil || f.Kind != FrameACK {
		return "collision", ErrCollision
	}
	canon := FormatSecondaryMask(mb[:])
	c.mu.Lock()
	c.selectedMask = canon
	c.mu.Unlock()
	c.emitData(true)
	return "single", nil
}

// SetPrimaryAddress sends SND_UD CI=0x51 [0x01, 0x7A, newAddr] to oldAddr.
func (c *Client) SetPrimaryAddress(oldAddr, newAddr uint8) error {
	payload, err := EncodeSetPrimaryPayload(newAddr)
	if err != nil {
		return err
	}
	raw, err := EncodeLongFrame(MakePrimaryCtrl(0x43, c.nextFCB(), true), oldAddr, CIDataSend, payload)
	if err != nil {
		return err
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	expectReply := oldAddr != AddrBroadcastNoReply
	resp, err := c.sendAndWaitLocked(raw, 0, expectReply, oldAddr == AddrBroadcastReply)
	if !expectReply || err != nil {
		return err
	}
	f, derr := DecodeFrame(resp)
	if derr != nil {
		return derr
	}
	if f.CI == CIErrorGeneral && len(f.Data) > 0 {
		return errors.New(ErrorCodeName(f.Data[0]))
	}
	if f.Kind != FrameACK {
		return errors.New(core.Tr("修改主地址未收到 0xE5 ACK", "Set primary address did not receive 0xE5 ACK"))
	}
	return nil
}

// AppReset sends SND_UD CI=0x50 with an optional subcode byte.
func (c *Client) AppReset(addr, subcode uint8) error {
	raw, err := EncodeLongFrame(MakePrimaryCtrl(0x43, c.nextFCB(), true), addr, CIAppReset, []byte{subcode})
	if err != nil {
		return err
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	expectReply := addr != AddrBroadcastNoReply
	resp, err := c.sendAndWaitLocked(raw, 0, expectReply, addr == AddrBroadcastReply)
	if !expectReply || err != nil {
		return err
	}
	f, derr := DecodeFrame(resp)
	if derr != nil || f.Kind != FrameACK {
		return errors.New(core.Tr("应用复位未收到 0xE5 ACK", "Application reset did not receive 0xE5 ACK"))
	}
	return nil
}

// ScanPrimary probes primary addresses in [startAddr..endAddr] using REQ_UD2.
func (c *Client) ScanPrimary(startAddr, endAddr uint8) ([]MeterSummary, error) {
	if endAddr > MaxPrimaryAddr {
		endAddr = MaxPrimaryAddr
	}
	if startAddr > endAddr {
		startAddr, endAddr = endAddr, startAddr
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()

	perTimeout := 250 * time.Millisecond
	var found []MeterSummary
	for a := int(startAddr); a <= int(endAddr); a++ {
		if ms, err := c.reqUD2Locked(uint8(a), perTimeout); err == nil && ms != nil {
			found = append(found, *ms)
		}
	}
	c.emitData(true)
	return found, nil
}

// SendRawHex sends an arbitrary raw HEX frame over the active link.
func (c *Client) SendRawHex(hexStr string) error {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("原始帧不能为空", "Raw frame cannot be empty"))
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	_, err = c.sendAndWaitLocked(raw, 0, true, false)
	return err
}

func (c *Client) recordMeter(ms *MeterSummary) {
	c.mu.Lock()
	c.lastMeter = ms
	replaced := false
	for i := range c.discovered {
		if c.discovered[i].SecondaryHex != "" && c.discovered[i].SecondaryHex == ms.SecondaryHex {
			c.discovered[i] = *ms
			replaced = true
			break
		}
		if c.discovered[i].PrimaryAddr == ms.PrimaryAddr && ms.SecondaryHex == "" {
			c.discovered[i] = *ms
			replaced = true
			break
		}
	}
	if !replaced {
		c.discovered = append(c.discovered, *ms)
	}
	c.mu.Unlock()
	c.emitData(false)
}

func (c *Client) SetPolls(raw json.RawMessage) error {
	var list []PollTask
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	for i := range list {
		if list[i].ID == "" {
			list[i].ID = fmt.Sprintf("p-%d", i+1)
		}
		if list[i].IntervalMs < 200 {
			list[i].IntervalMs = 2000
		}
	}
	c.mu.Lock()
	c.polls = list
	c.mu.Unlock()
	c.emitPolls()
	return nil
}

func (c *Client) pollLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			connected := c.state == core.ConnStateConnected
			polls := append([]PollTask(nil), c.polls...)
			c.mu.RUnlock()
			if !connected || len(polls) == 0 {
				continue
			}
			for _, pt := range polls {
				if !pt.Enabled {
					continue
				}
				dur := time.Duration(pt.IntervalMs) * time.Millisecond
				if !pt.lastRun.IsZero() && now.Sub(pt.lastRun) < dur {
					continue
				}
				if !c.txMu.TryLock() {
					break
				}
				t0 := time.Now()
				var val string
				var err error
				switch pt.Kind {
				case "snd_nke":
					err = c.sndNKELocked(pt.Addr, 0)
					if err == nil {
						val = "ACK (0xE5)"
					}
				case "req_ud1":
					st, e := c.reqUD1Locked(pt.Addr, 0)
					err = e
					if e == nil {
						val = fmt.Sprintf("Status=0x%02X", st)
					}
				case "select_and_read":
					res, e := c.selectSecondaryLocked(pt.Mask, 0)
					err = e
					if e == nil && res == "single" {
						ms, e2 := c.reqUD2Locked(AddrSecondary, 0)
						err = e2
						if e2 == nil && ms != nil {
							val = fmt.Sprintf("%s %d rec", ms.ID, len(ms.Records))
						}
					} else if e == nil {
						err = ErrNoResponse
					}
				default: // req_ud2
					ms, e := c.reqUD2Locked(pt.Addr, 0)
					err = e
					if e == nil && ms != nil {
						val = fmt.Sprintf("%s %s %d rec", ms.ID, ms.Manufacturer, len(ms.Records))
					}
				}
				c.txMu.Unlock()
				c.recordPollResult(pt.ID, now, val, err, time.Since(t0).Milliseconds())
			}
		}
	}
}

func (c *Client) recordPollResult(id string, at time.Time, val string, err error, lat int64) {
	c.mu.Lock()
	for i := range c.polls {
		if c.polls[i].ID == id {
			c.polls[i].lastRun = at
			c.polls[i].UpdatedAt = at.Format("15:04:05")
			c.polls[i].LatencyMs = lat
			if err != nil {
				c.polls[i].ErrCount++
				c.polls[i].LastError = err.Error()
			} else {
				c.polls[i].OkCount++
				c.polls[i].LastValue = val
				c.polls[i].LastError = ""
			}
			break
		}
	}
	c.mu.Unlock()
	c.emitPolls()
}

func (c *Client) setLastCmdResult(msg string) {
	c.mu.Lock()
	c.lastCmdResult = map[string]any{"summary": msg, "updatedAt": time.Now().Format("15:04:05.000")}
	c.mu.Unlock()
}

func (c *Client) setState(state, lastErr string) {
	c.mu.Lock()
	c.state = state
	c.lastError = lastErr
	c.mu.Unlock()
	if c.host != nil {
		c.host.Emit("mbus:client_status", c.Status())
	}
}

// SnapshotMap returns a JSON-safe client snapshot for the Vue UI.
func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	var last *MeterSummary
	if c.lastMeter != nil {
		cp := *c.lastMeter
		cp.Records = append([]DataRecord(nil), c.lastMeter.Records...)
		last = &cp
	}
	disc := make([]MeterSummary, len(c.discovered))
	for i, d := range c.discovered {
		d.Records = append([]DataRecord(nil), d.Records...)
		disc[i] = d
	}
	polls := append([]PollTask(nil), c.polls...)
	lastRes := c.lastCmdResult
	c.mu.RUnlock()

	return map[string]any{
		"config":        cfg,
		"status":        c.Status(),
		"lastMeter":     last,
		"discovered":    disc,
		"polls":         polls,
		"lastCmdResult": lastRes,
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

func (c *Client) logFrame(dir core.Direction, peer string, raw []byte) {
	sum, fc, fields, isErr := DescribeFrame(raw)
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
	c.host.Emit("mbus:client_data", c.SnapshotMap())
	c.host.Emit("mbus:client_status", c.Status())
}

func (c *Client) emitPolls() {
	if c.host == nil {
		return
	}
	c.mu.RLock()
	list := append([]PollTask(nil), c.polls...)
	c.mu.RUnlock()
	c.host.Emit("mbus:polls", list)
}
