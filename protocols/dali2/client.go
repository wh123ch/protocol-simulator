package dali2

import (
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

// DiscoveredLuminaire caches the latest queried info for a short address on the client.
type DiscoveredLuminaire struct {
	ShortAddr   int    `json:"shortAddr"`
	Present     bool   `json:"present"`
	ActualLevel int    `json:"actualLevel"`
	MaxLevel    int    `json:"maxLevel"`
	MinLevel    int    `json:"minLevel"`
	StatusHex   string `json:"statusHex"`
	StatusText  string `json:"statusText"`
	LampOn      bool   `json:"lampOn"`
	LampFailure bool   `json:"lampFailure"`
	Groups0To7  uint8  `json:"groups0To7"`
	Groups8To15 uint8  `json:"groups8To15"`
	RandomHex   string `json:"randomHex"`
	UpdatedAt   string `json:"updatedAt"`
}

// CommissionResultEntry summarizes a luminaire found/addressed during commissioning.
type CommissionResultEntry struct {
	RandomAddrHex string `json:"randomAddrHex"`
	OldShortAddr  int    `json:"oldShortAddr"`
	NewShortAddr  int    `json:"newShortAddr"`
	Steps         int    `json:"steps"`
}

type rxEvent struct {
	frame Frame
	err   error
}

// Client simulates a DALI-2 Master / Application Controller over TCP or Serial gateway.
type Client struct {
	host       core.Host
	openSerial func(core.SerialConfig) (io.ReadWriteCloser, error)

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
	pendingOp     byte
	luminaires    map[int]DiscoveredLuminaire
	commissionLog []CommissionResultEntry
	lastResult    map[string]any

	totalTx    atomic.Uint64
	totalRx    atomic.Uint64
	totalErr   atomic.Uint64
	lastEmitAt atomic.Int64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		openSerial: core.OpenSerial,
		cfg:        DefaultClientConfig(),
		state:      core.ConnStateStopped,
		luminaires: make(map[int]DiscoveredLuminaire),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("DALI-2 客户端已在运行", "DALI-2 client is already running"))
	}
	openFn := c.openSerial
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
		c.wg.Add(1)
		go c.serialReadLoop(port, peer, stopCh)
		c.mu.Unlock()

		c.setState(core.ConnStateConnected, "")
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("DALI-2 串口网关已打开: %s (%s)", "DALI-2 serial gateway opened: %s (%s)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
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
	c.wg.Add(2)
	go c.tcpReadLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.setState(core.ConnStateConnected, "")
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("DALI-2 主站已连接 TCP 网关: %s", "DALI-2 master connected to TCP gateway: %s"), peer), false)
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
	c.logSys("STOP", core.Tr("DALI-2 主站客户端已停止", "DALI-2 master client stopped"), false)
	if c.host != nil {
		c.host.NotifyStopped(core.Tr("DALI-2 客户端已停止", "DALI-2 client stopped"))
	}
	c.emitData(true)
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.cfg.Transport != TransportTCP || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("仅 TCP 运行模式支持手动重连", "Manual reconnect is only available while TCP client is running"))
	}
	conn := c.tcpConn
	c.tcpConn = nil
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
		c.failPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	}
	c.setState(core.ConnStateReconnecting, "")
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{
		"state":     c.state,
		"lastError": c.lastError,
		"connected": c.tcpConn != nil || c.serialPort != nil,
		"peer":      c.peer,
		"transport": c.cfg.Transport,
		"totalTx":   c.totalTx.Load(),
		"totalRx":   c.totalRx.Load(),
		"totalErr":  c.totalErr.Load(),
	}
}

func (c *Client) tcpReadLoop(conn net.Conn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	var buf []byte
	tmp := make([]byte, 256)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			for len(buf) > 0 {
				raw, consumed, ferr, needMore := ExtractTCPFrame(buf)
				if needMore {
					break
				}
				buf = buf[consumed:]
				if len(raw) == 0 {
					continue
				}
				f, _ := DecodeTCPFrame(raw)
				c.handleIncoming(peer, f, raw, ferr)
			}
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markTCPDisconnected(conn, err)
			return
		}
	}
}

func (c *Client) serialReadLoop(port io.ReadWriteCloser, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	sr := core.NewSerialFrameReader(port)
	defer sr.Close()

	for {
		lineBytes, err := sr.ReadFrame(stopCh, 0, func(buf []byte) ([]byte, int) {
			raw, consumed, ferr, needMore := ExtractSerialLine(buf)
			if needMore {
				return nil, 0
			}
			if ferr != nil {
				c.totalErr.Add(1)
				f := Frame{Raw: raw}
				c.logFrame(core.DirRX, peer, "BAD_LINE", ferr.Error(), raw, DescribeFrameFields(f, 0, ferr), true)
				c.deliverPending(rxEvent{frame: f, err: ferr})
				return nil, consumed
			}
			return raw, consumed
		})
		if err != nil {
			return
		}
		f, derr := DecodeSerialLine(string(lineBytes))
		c.handleIncoming(peer, f, lineBytes, derr)
	}
}

func (c *Client) handleIncoming(peer string, f Frame, raw []byte, ferr error) {
	c.totalRx.Add(1)
	c.respMu.Lock()
	qop := c.pendingOp
	c.respMu.Unlock()

	if ferr != nil {
		c.totalErr.Add(1)
		c.logFrame(core.DirRX, peer, "BAD_FRAME", ferr.Error(), raw, DescribeFrameFields(f, qop, ferr), true)
		c.deliverPending(rxEvent{frame: f, err: ferr})
		return
	}
	fc := "RESP"
	if f.IsSilence() {
		fc = "NO"
	} else if f.IsCollision() {
		fc = "COLL"
	}
	c.logFrame(core.DirRX, peer, fc, FrameSummary(f, qop), raw, DescribeFrameFields(f, qop, nil), false)
	c.deliverPending(rxEvent{frame: f})
}

func (c *Client) deliverPending(ev rxEvent) {
	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
	c.respMu.Unlock()
	if ch != nil {
		ch <- ev
	}
}

func (c *Client) failPending(err error) {
	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
	c.respMu.Unlock()
	if ch != nil {
		ch <- rxEvent{err: err}
	}
}

func (c *Client) markTCPDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.tcpConn != conn || c.tcpConn == nil {
		c.mu.Unlock()
		return
	}
	old := c.tcpConn
	peer := c.peer
	c.tcpConn = nil
	autoRec := c.cfg.AutoReconnect
	nextState := core.ConnStateDisconnected
	if autoRec {
		nextState = core.ConnStateReconnecting
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.failPending(err)
	c.setState(nextState, err.Error())
	if autoRec {
		c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TCP 连接已断开 (%s): %v，准备自动重连", "TCP disconnected (%s): %v; auto-reconnecting"), peer, err), true)
		select {
		case rch <- false:
		default:
		}
	} else {
		c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TCP 连接已断开 (%s): %v", "TCP disconnected (%s): %v"), peer, err), true)
	}
	c.emitData(true)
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
			connected := c.tcpConn != nil
			cfg := c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !(manual && first) {
				timer := time.NewTimer(time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond)
				select {
				case <-stopCh:
					timer.Stop()
					return
				case manual = <-rch:
					timer.Stop()
				case <-timer.C:
				}
			}
			first = false

			c.mu.RLock()
			running = c.running
			connected = c.tcpConn != nil
			autoRec := c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected || (!autoRec && !manual) {
				break
			}
			manual = false

			addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
			if err != nil {
				c.setState(core.ConnStateReconnecting, err.Error())
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重连 %s 失败: %v", "Reconnect to %s failed: %v"), addr, err), true)
				continue
			}
			peer := conn.RemoteAddr().String()
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = conn.Close()
				return
			}
			c.tcpConn = conn
			c.peer = peer
			c.wg.Add(1)
			go c.tcpReadLoop(conn, peer, stopCh)
			c.mu.Unlock()

			c.setState(core.ConnStateConnected, "")
			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已成功重新连接至 %s", "Reconnected successfully to %s"), peer), false)
			c.emitData(true)
			break
		}
	}
}

func (c *Client) sendWireFrame(f Frame) error {
	c.mu.RLock()
	cfg := c.cfg
	conn := c.tcpConn
	port := c.serialPort
	peer := c.peer
	c.mu.RUnlock()

	var raw []byte
	var err error
	if cfg.Transport == TransportSerial {
		if port == nil {
			return errors.New(core.Tr("串口未打开", "Serial port not open"))
		}
		raw, err = EncodeSerialLine(f)
	} else {
		if conn == nil {
			return errors.New(core.Tr("TCP 连接未建立或已断开", "TCP connection not established or disconnected"))
		}
		raw, err = EncodeTCPFrame(f)
	}
	if err != nil {
		return err
	}
	f.Raw = raw

	c.writeMu.Lock()
	var werr error
	if cfg.Transport == TransportSerial {
		werr = writeAll(port, raw)
	} else {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond))
		werr = writeAll(conn, raw)
		_ = conn.SetWriteDeadline(time.Time{})
	}
	c.writeMu.Unlock()
	if werr != nil {
		c.totalErr.Add(1)
		if conn != nil {
			c.markTCPDisconnected(conn, werr)
		}
		return werr
	}
	c.totalTx.Add(1)
	fc, _, qop := frameMetaForGov(f)
	c.logFrame(core.DirTX, peer, fc, FrameSummary(f, qop), raw, DescribeFrameFields(f, qop, nil), false)
	return nil
}

// SendFrame transmits a frame without waiting for a backward reply.
// If sendTwice is true, sends the identical frame twice back-to-back within 5ms.
func (c *Client) SendFrame(f Frame, sendTwice bool) error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if err := c.sendWireFrame(f); err != nil {
		return err
	}
	if sendTwice {
		time.Sleep(5 * time.Millisecond)
		if err := c.sendWireFrame(f); err != nil {
			return err
		}
	}
	return nil
}

// QueryFrame transmits a forward frame expecting an 8-bit backward reply (or NO/COLL marker).
func (c *Client) QueryFrame(f Frame) (Frame, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()

	c.mu.RLock()
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	stopCh := c.stopCh
	c.mu.RUnlock()

	_, _, qop := frameMetaForGov(f)
	ch := make(chan rxEvent, 1)
	c.respMu.Lock()
	c.pendingCh = ch
	c.pendingOp = qop
	c.respMu.Unlock()

	if err := c.sendWireFrame(f); err != nil {
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
		}
		c.respMu.Unlock()
		return Frame{}, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		return ev.frame, ev.err
	case <-timer.C:
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
		}
		c.respMu.Unlock()
		c.totalErr.Add(1)
		return Frame{}, fmt.Errorf(core.Tr("等待 DALI-2 后向应答超时 (%s)", "Timed out waiting for DALI-2 backward reply (%s)"), timeout)
	case <-stopCh:
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
		}
		c.respMu.Unlock()
		return Frame{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// --- High-level DALI-2 Master operations ---

func (c *Client) DirectArc(addrKind string, addr int, level uint8) error {
	f, err := EncodeDAPC(addrKind, addr, level)
	if err != nil {
		return err
	}
	if err := c.SendFrame(f, false); err != nil {
		c.setLastResult(core.Tr("DAPC 发送失败", "DAPC failed"), err)
		return err
	}
	c.setLastResult(fmt.Sprintf("DAPC %s(%d) -> %d", addrKind, addr, level), nil)
	return nil
}

func (c *Client) SendGearCommand(addrKind string, addr int, opcode byte, useDTR0 bool, dtr0 uint8, forceSendTwice *bool) error {
	if useDTR0 {
		if err := c.SendFrame(EncodeSpecialCmd(SpecialDTR0, dtr0), false); err != nil {
			return err
		}
	}
	f, err := EncodeGearCmd(addrKind, addr, opcode)
	if err != nil {
		return err
	}
	d := DecodeGear16(f.Data[0], f.Data[1])
	sendTwice := d.SendTwice
	if forceSendTwice != nil {
		sendTwice = *forceSendTwice
	}
	if err := c.SendFrame(f, sendTwice); err != nil {
		c.setLastResult(d.OpName, err)
		return err
	}
	c.setLastResult(fmt.Sprintf("%s -> %s (2x=%v)", d.OpName, FormatGearAddr(d), sendTwice), nil)
	return nil
}

func (c *Client) SendSpecialCommand(opcode, param byte, forceSendTwice *bool) (Frame, error) {
	f := EncodeSpecialCmd(opcode, param)
	d := DecodeGear16(f.Data[0], f.Data[1])
	if d.IsQuery {
		resp, err := c.QueryFrame(f)
		if err != nil {
			c.setLastResult(d.OpName, err)
			return Frame{}, err
		}
		c.setLastResult(fmt.Sprintf("%s: %s", d.OpName, FrameSummary(resp, opcode)), nil)
		return resp, nil
	}
	sendTwice := d.SendTwice
	if forceSendTwice != nil {
		sendTwice = *forceSendTwice
	}
	if err := c.SendFrame(f, sendTwice); err != nil {
		c.setLastResult(d.OpName, err)
		return Frame{}, err
	}
	c.setLastResult(fmt.Sprintf("%s(0x%02X) (2x=%v)", d.OpName, param, sendTwice), nil)
	return Frame{}, nil
}

func (c *Client) QueryGear(addrKind string, addr int, opcode byte) (Frame, string, error) {
	f, err := EncodeGearCmd(addrKind, addr, opcode)
	if err != nil {
		return Frame{}, "", err
	}
	resp, err := c.QueryFrame(f)
	if err != nil {
		c.setLastResult(fmt.Sprintf("Query 0x%02X", opcode), err)
		return Frame{}, "", err
	}
	var desc string
	switch {
	case resp.IsSilence():
		desc = core.Tr("NO (无应答)", "NO (silence)")
	case resp.IsCollision():
		desc = core.Tr("YES (多机碰撞)", "YES (collision)")
	case len(resp.Data) == 1:
		desc = formatBackwardMeaning(resp.Data[0], opcode)
	}
	if strings.EqualFold(addrKind, "short") || addrKind == "" {
		c.updateDiscovered(addr, opcode, resp)
	}
	c.setLastResult(fmt.Sprintf("Query 0x%02X (%s %d): %s", opcode, addrKind, addr, desc), nil)
	c.emitData(true)
	return resp, desc, nil
}

func (c *Client) updateDiscovered(addr int, opcode byte, resp Frame) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.luminaires[addr]
	if !ok {
		ent = DiscoveredLuminaire{ShortAddr: addr}
	}
	ent.UpdatedAt = time.Now().Format("15:04:05")
	if resp.IsSilence() {
		switch opcode {
		case CmdQueryControlGearPresent:
			ent.Present = false
		case CmdQueryLampFailure:
			ent.LampFailure = false
		case CmdQueryLampPowerOn:
			ent.LampOn = false
		}
		c.luminaires[addr] = ent
		return
	}
	if len(resp.Data) != 1 {
		return
	}
	v := resp.Data[0]
	ent.Present = true
	switch opcode {
	case CmdQueryStatus:
		ent.StatusHex = fmt.Sprintf("0x%02X", v)
		ent.StatusText = FormatStatusBitmap(v)
		ent.LampOn = v&StatusLampPowerOn != 0
		ent.LampFailure = v&StatusLampFailure != 0
	case CmdQueryActualLevel:
		if v != DALIMask {
			ent.ActualLevel = int(v)
			ent.LampOn = v > 0
		}
	case CmdQueryMaxLevel:
		ent.MaxLevel = int(v)
	case CmdQueryMinLevel:
		ent.MinLevel = int(v)
	case CmdQueryLampFailure:
		ent.LampFailure = v == DALIYes
	case CmdQueryLampPowerOn:
		ent.LampOn = v == DALIYes
	case CmdQueryGroups0To7:
		ent.Groups0To7 = v
	case CmdQueryGroups8To15:
		ent.Groups8To15 = v
	}
	c.luminaires[addr] = ent
}

// ScanBus queries short addresses 0..maxAddr for presence and key registers.
func (c *Client) ScanBus(maxAddr int) ([]DiscoveredLuminaire, error) {
	if maxAddr < 0 || maxAddr > 63 {
		maxAddr = 15
	}
	var found []DiscoveredLuminaire
	for a := 0; a <= maxAddr; a++ {
		resp, _, err := c.QueryGear("short", a, CmdQueryControlGearPresent)
		if err != nil {
			return nil, err
		}
		if resp.IsSilence() {
			c.mu.Lock()
			delete(c.luminaires, a)
			c.mu.Unlock()
			continue
		}
		for _, q := range []byte{CmdQueryStatus, CmdQueryActualLevel, CmdQueryMaxLevel, CmdQueryMinLevel, CmdQueryGroups0To7, CmdQueryGroups8To15} {
			_, _, _ = c.QueryGear("short", a, q)
		}
		c.mu.RLock()
		ent := c.luminaires[a]
		c.mu.RUnlock()
		found = append(found, ent)
	}
	c.setLastResult(fmt.Sprintf(core.Tr("总线扫描完成 (0..%d)，发现 %d 台灯具", "Bus scan complete (0..%d), found %d luminaire(s)"), maxAddr, len(found)), nil)
	c.emitData(true)
	return found, nil
}

// Commission runs the full IEC 62386-102 24-bit random address binary search commissioning flow.
func (c *Client) Commission(unaddressedOnly bool, randomise bool, startShortAddr int) ([]CommissionResultEntry, error) {
	if startShortAddr < 0 || startShortAddr > 63 {
		startShortAddr = 0
	}
	initParam := byte(0x00)
	if unaddressedOnly {
		initParam = 0xFF
	}
	if _, err := c.SendSpecialCommand(SpecialInitialise, initParam, boolPtr(true)); err != nil {
		return nil, err
	}
	if randomise {
		if _, err := c.SendSpecialCommand(SpecialRandomise, 0x00, boolPtr(true)); err != nil {
			return nil, err
		}
	}

	var results []CommissionResultEntry
	nextAddr := startShortAddr
	var lastH, lastM, lastL int = -1, -1, -1

	setSearch := func(addr uint32) error {
		h := int((addr >> 16) & 0xFF)
		m := int((addr >> 8) & 0xFF)
		l := int(addr & 0xFF)
		if h != lastH {
			if _, err := c.SendSpecialCommand(SpecialSearchAddrH, byte(h), boolPtr(false)); err != nil {
				return err
			}
			lastH = h
		}
		if m != lastM {
			if _, err := c.SendSpecialCommand(SpecialSearchAddrM, byte(m), boolPtr(false)); err != nil {
				return err
			}
			lastM = m
		}
		if l != lastL {
			if _, err := c.SendSpecialCommand(SpecialSearchAddrL, byte(l), boolPtr(false)); err != nil {
				return err
			}
			lastL = l
		}
		return nil
	}

	for iter := 0; iter < MaxLuminaires && nextAddr < MaxLuminaires; iter++ {
		if err := setSearch(0xFFFFFF); err != nil {
			return results, err
		}
		topResp, err := c.QueryFrame(EncodeSpecialCmd(SpecialCompare, 0x00))
		if err != nil {
			return results, err
		}
		if topResp.IsSilence() {
			break
		}

		var lo, hi uint32 = 0, 0xFFFFFF
		steps := 0
		for lo < hi {
			mid := lo + (hi-lo)/2
			if err := setSearch(mid); err != nil {
				return results, err
			}
			r, err := c.QueryFrame(EncodeSpecialCmd(SpecialCompare, 0x00))
			if err != nil {
				return results, err
			}
			steps++
			if r.IsSilence() {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		if err := setSearch(lo); err != nil {
			return results, err
		}

		oldAddr := -1
		qr, err := c.QueryFrame(EncodeSpecialCmd(SpecialQueryShortAddr, 0x00))
		if err == nil && !qr.IsSilence() && len(qr.Data) == 1 && qr.Data[0] != DALIMask && qr.Data[0]&0x81 == 0x01 {
			oldAddr = int(qr.Data[0] >> 1)
		}

		prog := byte(nextAddr<<1) | 1
		if _, err := c.SendSpecialCommand(SpecialProgramShortAddr, prog, boolPtr(false)); err != nil {
			return results, err
		}
		if _, err := c.SendSpecialCommand(SpecialWithdraw, 0x00, boolPtr(false)); err != nil {
			return results, err
		}
		results = append(results, CommissionResultEntry{
			RandomAddrHex: fmt.Sprintf("0x%06X", lo),
			OldShortAddr:  oldAddr,
			NewShortAddr:  nextAddr,
			Steps:         steps,
		})
		nextAddr++
	}

	_, _ = c.SendSpecialCommand(SpecialTerminate, 0x00, boolPtr(false))
	c.mu.Lock()
	c.commissionLog = results
	c.mu.Unlock()
	c.setLastResult(fmt.Sprintf(core.Tr("二分搜索编址完成，共分配 %d 台驱动器", "Commissioning complete, assigned %d gear(s)"), len(results)), nil)
	c.emitData(true)
	return results, nil
}

// SendDevice24 sends a 24-bit IEC 62386-103 control device frame.
func (c *Client) SendDevice24(addrKind string, addr int, instanceByte, opcode byte, isQuery bool, forceSendTwice *bool) (Frame, string, error) {
	f, err := EncodeDeviceCmd(addrKind, addr, instanceByte, opcode)
	if err != nil {
		return Frame{}, "", err
	}
	d := DecodeDevice24(f.Data[0], f.Data[1], f.Data[2])
	if isQuery || d.IsQuery {
		resp, err := c.QueryFrame(f)
		if err != nil {
			c.setLastResult("Part103 "+d.OpName, err)
			return Frame{}, "", err
		}
		desc := FrameSummary(resp, 0)
		c.setLastResult(fmt.Sprintf("Part103 %s: %s", d.OpName, desc), nil)
		return resp, desc, nil
	}
	st := d.SendTwice
	if forceSendTwice != nil {
		st = *forceSendTwice
	}
	if err := c.SendFrame(f, st); err != nil {
		return Frame{}, "", err
	}
	c.setLastResult(fmt.Sprintf("Part103 %s (2x=%v)", d.OpName, st), nil)
	return Frame{}, core.Tr("已发送", "Sent"), nil
}

func (c *Client) SendRaw(hexStr string, expectReply bool) (Frame, string, error) {
	f, err := ParseRawDALIFrame(hexStr)
	if err != nil {
		return Frame{}, "", err
	}
	if expectReply {
		resp, err := c.QueryFrame(f)
		if err != nil {
			return Frame{}, "", err
		}
		rawHex := core.FormatHexBytes(resp.Data)
		if resp.IsSilence() {
			rawHex = "NO"
		} else if resp.IsCollision() {
			rawHex = "COLL"
		}
		c.setLastResult(fmt.Sprintf("RAW -> %s", FrameSummary(resp, 0)), nil)
		return resp, rawHex, nil
	}
	if err := c.SendFrame(f, false); err != nil {
		return Frame{}, "", err
	}
	c.setLastResult(core.Tr("原始帧已发送", "Raw frame sent"), nil)
	return Frame{}, "", nil
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	lums := make([]DiscoveredLuminaire, 0, len(c.luminaires))
	for _, v := range c.luminaires {
		lums = append(lums, v)
	}
	comm := append([]CommissionResultEntry(nil), c.commissionLog...)
	lastRes := c.lastResult
	c.mu.RUnlock()

	sort.Slice(lums, func(i, j int) bool { return lums[i].ShortAddr < lums[j].ShortAddr })
	return map[string]any{
		"status":        c.Status(),
		"config":        cfg,
		"luminaires":    lums,
		"commissionLog": comm,
		"lastResult":    lastRes,
	}
}

func (c *Client) setState(state, lastErr string) {
	c.mu.Lock()
	c.state = state
	c.lastError = lastErr
	c.mu.Unlock()
	if c.host != nil {
		c.host.Emit("dali2:client_status", c.Status())
	}
}

func (c *Client) setLastResult(summary string, err error) {
	m := map[string]any{
		"summary": summary,
		"ok":      err == nil,
		"time":    time.Now().Format("15:04:05"),
	}
	if err != nil {
		m["error"] = err.Error()
	}
	c.mu.Lock()
	c.lastResult = m
	c.mu.Unlock()
}

func (c *Client) emitData(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-c.lastEmitAt.Load() < 80 {
		return
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("dali2:client_data", c.SnapshotMap())
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.mu.RLock()
	peer := c.peer
	c.mu.RUnlock()
	c.host.Log(core.FrameLog{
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
	rawHex := core.FormatHexBytes(raw)
	if isSerialBytes(raw) {
		rawHex = strings.TrimSpace(string(raw))
	}
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func boolPtr(v bool) *bool { return &v }
