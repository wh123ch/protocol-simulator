package iec102

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type ClientCounterRecord struct {
	Key       string `json:"key"`
	RAD       uint8  `json:"rad"`
	TypeID    uint8  `json:"typeId"`
	IOA       uint8  `json:"ioa"`
	Value     uint32 `json:"value"`
	Quality   uint8  `json:"quality"`
	Flags     string `json:"flags"`
	Signed    bool   `json:"signed"`
	Signature uint8  `json:"signature"`
	TimeText  string `json:"timeText"`
	UpdatedAt string `json:"updatedAt"`
}

type ClientSOERecord struct {
	SPA       uint8  `json:"spa"`
	On        bool   `json:"on"`
	Qualifier uint8  `json:"qualifier"`
	COT       uint8  `json:"cot"`
	TimeText  string `json:"timeText"`
	UpdatedAt string `json:"updatedAt"`
}

type PollTask struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	Kind          string `json:"kind"` // "class1" | "class2" | "totals_op" | "totals_acc" | "time" | "product" | "soe" | "link_status"
	RAD           uint8  `json:"rad"`
	FirstIOA      uint8  `json:"firstIoa"`
	LastIOA       uint8  `json:"lastIoa"`
	IntervalMs    int    `json:"intervalMs"`
	LastValue     string `json:"lastValue"`
	LastError     string `json:"lastError"`
	UpdatedAt     string `json:"updatedAt"`
	OkCount       uint64 `json:"okCount"`
	ErrCount      uint64 `json:"errCount"`
	LastLatencyMs int64  `json:"lastLatencyMs"`
	lastRun       time.Time
}

type rxEvent struct {
	frame FT12Frame
	err   error
}

// Client implements an IEC 60870-5-102 (DL/T 719-2000) Master Station.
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
	serialRdr     *core.SerialFrameReader
	stopCh        chan struct{}
	reconnectCh   chan bool
	wg            sync.WaitGroup
	writeMu       sync.Mutex
	txMu          sync.Mutex
	respMu        sync.Mutex
	pendingCh     chan rxEvent
	linkReady     bool
	txFCB         bool
	acdPending    bool
	dfcActive     bool
	productSpec   map[string]any
	systemTime    string
	counters      map[string]ClientCounterRecord
	historyRows   []ClientCounterRecord
	soes          []ClientSOERecord
	events        []string
	polls         []PollTask
	lastCmdResult map[string]any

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
		counters:   make(map[string]ClientCounterRecord),
	}
}

func (c *Client) SetOpenSerial(fn func(core.SerialConfig) (io.ReadWriteCloser, error)) {
	c.mu.Lock()
	if fn == nil {
		c.openSerial = core.OpenSerial
	} else {
		c.openSerial = fn
	}
	c.mu.Unlock()
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{
		"state":       c.state,
		"connected":   c.state == core.ConnStateConnected,
		"linkReady":   c.linkReady,
		"acdPending":  c.acdPending,
		"dfcActive":   c.dfcActive,
		"lastError":   c.lastError,
		"peer":        c.peer,
		"transport":   c.cfg.Transport,
		"systemTime":  c.systemTime,
		"totalTx":     c.totalTx.Load(),
		"totalRx":     c.totalRx.Load(),
		"totalErr":    c.totalErr.Load(),
	}
}

func (c *Client) setState(st, errMsg string) {
	c.mu.Lock()
	c.state = st
	c.lastError = errMsg
	c.mu.Unlock()
	if c.host != nil {
		c.host.Emit("iec102:client_status", c.Status())
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("IEC102 客户端已在运行", "IEC102 client is already running"))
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
		rdr := core.NewSerialFrameReader(port)
		peer := "serial://" + cfg.PortName
		c.mu.Lock()
		c.running = true
		c.serialPort = port
		c.serialRdr = rdr
		c.peer = peer
		c.stopCh = stopCh
		c.reconnectCh = rch
		c.linkReady = false
		c.txFCB = true
		c.acdPending = false
		c.dfcActive = false
		c.wg.Add(2)
		go c.serialReadLoop(rdr, peer, stopCh)
		go c.bgLoop(stopCh)
		c.mu.Unlock()

		c.setState(core.ConnStateConnected, "")
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("IEC102 串口已打开: %s (%s, A=%d, CA=%d)", "IEC102 serial opened: %s (%s, A=%d, CA=%d)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.LinkAddr, cfg.CommonAddress), false)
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
	c.linkReady = false
	c.txFCB = true
	c.acdPending = false
	c.dfcActive = false
	c.wg.Add(3)
	go c.tcpReadLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	go c.bgLoop(stopCh)
	c.mu.Unlock()

	c.setState(core.ConnStateConnected, "")
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("IEC102 主站已连接 TCP: %s (FT 1.2 over TCP, A=%d, CA=%d)", "IEC102 master connected TCP: %s (FT 1.2 over TCP, A=%d, CA=%d)"), peer, cfg.LinkAddr, cfg.CommonAddress), false)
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
	rdr := c.serialRdr
	c.stopCh = nil
	c.tcpConn = nil
	c.serialPort = nil
	c.serialRdr = nil
	c.linkReady = false
	c.acdPending = false
	c.dfcActive = false
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		_ = conn.Close()
	}
	if rdr != nil {
		rdr.Close()
	}
	if port != nil {
		_ = port.Close()
	}
	c.wg.Wait()
	c.setState(core.ConnStateStopped, "")
	c.logSys("STOP", core.Tr("IEC102 主站客户端已停止", "IEC102 master client stopped"), false)
	if c.host != nil {
		c.host.NotifyStopped(core.Tr("IEC102 客户端已停止", "IEC102 client stopped"))
	}
	c.emitData(true)
	return nil
}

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
	c.linkReady = false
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
			for len(buf) > 0 {
				raw, consumed, ferr, needMore := ExtractFT12Frame(buf)
				if needMore {
					break
				}
				buf = buf[consumed:]
				if ferr != nil {
					if errors.Is(ferr, ErrFT12Checksum) || errors.Is(ferr, ErrFT12Stop) {
						c.totalErr.Add(1)
						c.logFrame(core.DirRX, peer, raw)
					}
					continue
				}
				c.handleRX(peer, raw)
			}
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

func (c *Client) serialReadLoop(rdr *core.SerialFrameReader, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		raw, err := rdr.ReadFrame(stopCh, 0, func(buf []byte) ([]byte, int) {
			fr, consumed, ferr, needMore := ExtractFT12Frame(buf)
			if needMore {
				return nil, 0
			}
			if ferr != nil {
				if errors.Is(ferr, ErrFT12Checksum) || errors.Is(ferr, ErrFT12Stop) {
					c.totalErr.Add(1)
					c.logFrame(core.DirRX, peer, fr)
				}
				return nil, consumed
			}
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
		if len(raw) > 0 {
			c.handleRX(peer, raw)
		}
	}
}

func (c *Client) onTCPConnLost(conn net.Conn, peer string, err error) {
	c.mu.Lock()
	if !c.running || c.tcpConn != conn {
		c.mu.Unlock()
		return
	}
	c.tcpConn = nil
	c.linkReady = false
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

func (c *Client) handleRX(peer string, raw []byte) {
	c.totalRx.Add(1)
	c.logFrame(core.DirRX, peer, raw)
	f, err := DecodeFT12Frame(raw)
	if err != nil {
		c.totalErr.Add(1)
		return
	}
	if f.Kind != FT12KindSingleChar && !f.PRM {
		c.mu.Lock()
		c.acdPending = f.FCBOrACD
		c.dfcActive = f.FCVOrDFC
		c.mu.Unlock()
	}
	if f.Kind == FT12KindVariable && len(f.ASDU) >= ASDUHeaderSize {
		if a, aerr := DecodeASDU(f.ASDU); aerr == nil {
			c.ingestASDU(a)
		}
	}
	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
	c.respMu.Unlock()
	if ch != nil {
		ch <- rxEvent{frame: f}
	}
	c.emitData(false)
}

func (c *Client) ingestASDU(a *ASDU) {
	nowStr := time.Now().Format("15:04:05.000")
	c.mu.Lock()
	defer c.mu.Unlock()

	switch b := a.Body.(type) {
	case IntegratedTotalsBody:
		tStr := b.Time.String()
		for _, it := range b.Totals {
			rec := ClientCounterRecord{
				Key:       fmt.Sprintf("R%d:T%d:I%d", a.RAD, a.TypeID, it.Addr),
				RAD:       a.RAD,
				TypeID:    a.TypeID,
				IOA:       it.Addr,
				Value:     it.Value,
				Quality:   it.Quality,
				Flags:     FormatQualityFlags(it.Quality),
				Signed:    b.Signed,
				Signature: it.Signature,
				TimeText:  tStr,
				UpdatedAt: nowStr,
			}
			c.counters[rec.Key] = rec
			c.historyRows = append(c.historyRows, rec)
		}
		if len(c.historyRows) > 300 {
			c.historyRows = c.historyRows[len(c.historyRows)-300:]
		}
		c.appendEventLocked(fmt.Sprintf("%s ASDU%d RAD=%d N=%d @%s", nowStr, a.TypeID, a.RAD, len(b.Totals), tStr))

	case SinglePointsBody:
		for _, pt := range b.Points {
			c.soes = append(c.soes, ClientSOERecord{
				SPA:       pt.Addr,
				On:        pt.On,
				Qualifier: pt.Qualifier,
				COT:       a.COT,
				TimeText:  pt.Time.String(),
				UpdatedAt: nowStr,
			})
		}
		if len(c.soes) > 200 {
			c.soes = c.soes[len(c.soes)-200:]
		}
		c.appendEventLocked(fmt.Sprintf("%s M_SP_TA_2 N=%d COT=%d", nowStr, len(b.Points), a.COT&0x3F))

	case EndOfInitBody:
		c.appendEventLocked(fmt.Sprintf("%s M_EI_NA_2 (70) %s", nowStr, formatCOI(b.COI)))

	case ProductSpecBody:
		yr := 2000 + int(b.Standard>>4)
		mo := int(b.Standard & 0x0F)
		c.productSpec = map[string]any{
			"standard":     fmt.Sprintf("%04d-%02d", yr, mo),
			"manufacturer": b.Manufacturer,
			"productId":    b.Product,
			"updatedAt":    nowStr,
		}
		c.appendEventLocked(fmt.Sprintf("%s P_MP_NA_2 (71) Std=%04d-%02d Mfg=%d Prod=%d", nowStr, yr, mo, b.Manufacturer, b.Product))

	case SystemTimeBody:
		c.systemTime = b.Time.String()
		c.appendEventLocked(fmt.Sprintf("%s M_TI_TA_2 (72) %s", nowStr, b.Time.String()))

	case TimeSyncBody:
		c.systemTime = b.Time.String()
		c.appendEventLocked(fmt.Sprintf("%s C_SYN_TA_2 (128) COT=%s %s", nowStr, COTName(a.COT), b.Time.String()))
	}
}

func (c *Client) appendEventLocked(line string) {
	c.events = append(c.events, line)
	if len(c.events) > 200 {
		c.events = c.events[len(c.events)-200:]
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

func (c *Client) sendAndWaitLocked(raw []byte, expectReply bool) (FT12Frame, error) {
	c.mu.RLock()
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	stopCh := c.stopCh
	c.mu.RUnlock()

	var ch chan rxEvent
	if expectReply {
		ch = make(chan rxEvent, 1)
		c.respMu.Lock()
		c.pendingCh = ch
		c.respMu.Unlock()
	}

	peer, err := c.writeRaw(raw)
	if err != nil {
		if expectReply {
			c.clearPending(ch)
		}
		c.totalErr.Add(1)
		return FT12Frame{}, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, raw)
	if !expectReply {
		return FT12Frame{}, nil
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		if ev.err != nil {
			c.totalErr.Add(1)
		}
		return ev.frame, ev.err
	case <-timer.C:
		c.clearPending(ch)
		c.totalErr.Add(1)
		return FT12Frame{}, fmt.Errorf(core.Tr("等待 IEC102 应答超时 (%s)", "Timed out waiting for IEC102 response (%s)"), timeout)
	case <-stopCh:
		c.clearPending(ch)
		return FT12Frame{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) clearPending(ch chan rxEvent) {
	c.respMu.Lock()
	if c.pendingCh == ch {
		c.pendingCh = nil
	}
	c.respMu.Unlock()
}

func (c *Client) failPending(err error) {
	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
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

func (c *Client) addrs() (uint16, uint16) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.LinkAddr, c.cfg.CommonAddress
}

// --- Public primary operations (serialized via txMu) ---

func (c *Client) RequestLinkStatus() (FT12Frame, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	a, _ := c.addrs()
	return c.sendAndWaitLocked(EncodeFixedFrame(MakeCtrlPrimary(false, false, FCRequestLinkStatus), a), true)
}

func (c *Client) ResetLink() error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.resetLinkLocked()
}

func (c *Client) resetLinkLocked() error {
	a, _ := c.addrs()
	resp, err := c.sendAndWaitLocked(EncodeFixedFrame(MakeCtrlPrimary(false, false, FCResetRemoteLink), a), true)
	if err != nil {
		return err
	}
	if resp.Kind == FT12KindSingleChar || resp.FC == FCACK {
		c.mu.Lock()
		c.txFCB = true
		c.linkReady = true
		c.mu.Unlock()
		return nil
	}
	return fmt.Errorf(core.Tr("复位远方链路失败: FC=%d", "Reset remote link failed: FC=%d"), resp.FC)
}

func (c *Client) InitLink() error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	a, _ := c.addrs()
	if _, err := c.sendAndWaitLocked(EncodeFixedFrame(MakeCtrlPrimary(false, false, FCRequestLinkStatus), a), true); err != nil {
		return err
	}
	if err := c.resetLinkLocked(); err != nil {
		return err
	}
	_, _ = c.drainClass1Locked(8)
	return nil
}

func (c *Client) PollClass1() (FT12Frame, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.pollClass1Locked()
}

func (c *Client) pollClass1Locked() (FT12Frame, error) {
	a, _ := c.addrs()
	return c.sendAndWaitLocked(EncodeFixedFrame(MakeCtrlPrimary(c.nextFCB(), true, FCRequestClass1), a), true)
}

func (c *Client) PollClass2() (FT12Frame, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	a, _ := c.addrs()
	return c.sendAndWaitLocked(EncodeFixedFrame(MakeCtrlPrimary(c.nextFCB(), true, FCRequestClass2), a), true)
}

func (c *Client) DrainClass1(maxFrames int) ([]*ASDU, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.drainClass1Locked(maxFrames)
}

func (c *Client) drainClass1Locked(maxFrames int) ([]*ASDU, error) {
	if maxFrames <= 0 {
		maxFrames = 64
	}
	var out []*ASDU
	for i := 0; i < maxFrames; i++ {
		fr, err := c.pollClass1Locked()
		if err != nil {
			return out, err
		}
		if fr.Kind == FT12KindSingleChar || fr.FC == FCRespNoData {
			c.mu.Lock()
			c.acdPending = false
			c.mu.Unlock()
			break
		}
		if fr.Kind == FT12KindVariable && len(fr.ASDU) >= ASDUHeaderSize {
			if a, aerr := DecodeASDU(fr.ASDU); aerr == nil {
				out = append(out, a)
			}
		}
		if !fr.FCBOrACD {
			break
		}
	}
	return out, nil
}

func (c *Client) sendASDULocked(a *ASDU, broadcast bool) (FT12Frame, error) {
	linkAddr, _ := c.addrs()
	fc := FCUserDataConfirmed
	fcv := true
	fcb := c.nextFCB()
	if broadcast {
		linkAddr = BroadcastLinkAddr
		fc = FCUserDataNoReply
		fcv = false
		fcb = false
	}
	asduRaw, err := a.Encode()
	if err != nil {
		return FT12Frame{}, err
	}
	raw, err := EncodeVarFrame(MakeCtrlPrimary(fcb, fcv, fc), linkAddr, asduRaw)
	if err != nil {
		return FT12Frame{}, err
	}
	return c.sendAndWaitLocked(raw, !broadcast)
}

func (c *Client) ReadProductSpec() (ProductSpecBody, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	_, ca := c.addrs()
	resp, err := c.sendASDULocked(NewASDU(CauseRequest, ca, RecordDefault, ReadBody{TypeID: TypeReadProduct}), false)
	if err != nil {
		return ProductSpecBody{}, err
	}
	if resp.Kind == FT12KindVariable && len(resp.ASDU) >= ASDUHeaderSize {
		if a, err := DecodeASDU(resp.ASDU); err == nil {
			if p, ok := a.Body.(ProductSpecBody); ok {
				return p, nil
			}
		}
	}
	asdus, err := c.drainClass1Locked(8)
	if err != nil {
		return ProductSpecBody{}, err
	}
	for _, a := range asdus {
		if p, ok := a.Body.(ProductSpecBody); ok {
			return p, nil
		}
		if IsCOTRefusal(a.COT) {
			return ProductSpecBody{}, fmt.Errorf(core.Tr("终端拒绝读产品规范: %s", "RTU refused product spec: %s"), COTName(a.COT))
		}
	}
	return ProductSpecBody{}, errors.New(core.Tr("未收到 P_MP_NA_2 (71) 应答", "Did not receive P_MP_NA_2 (71) reply"))
}

func (c *Client) ReadTime() (CP56Time2b, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	_, ca := c.addrs()
	if _, err := c.sendASDULocked(NewASDU(CauseRequest, ca, RecordDefault, ReadBody{TypeID: TypeReadTime}), false); err != nil {
		return CP56Time2b{}, err
	}
	asdus, err := c.drainClass1Locked(8)
	if err != nil {
		return CP56Time2b{}, err
	}
	for _, a := range asdus {
		if st, ok := a.Body.(SystemTimeBody); ok {
			return st.Time, nil
		}
		if IsCOTRefusal(a.COT) {
			return CP56Time2b{}, fmt.Errorf(core.Tr("终端拒绝读时间: %s", "RTU refused time read: %s"), COTName(a.COT))
		}
	}
	return CP56Time2b{}, errors.New(core.Tr("未收到 M_TI_TA_2 (72) 应答", "Did not receive M_TI_TA_2 (72) reply"))
}

func (c *Client) TimeSync(t time.Time, broadcast bool) error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if t.IsZero() {
		t = time.Now()
	}
	_, ca := c.addrs()
	if broadcast {
		ca = 0xFFFF
	}
	_, err := c.sendASDULocked(NewASDU(CauseActivation, ca, RecordDefault, TimeSyncBody{Time: CP56FromTime(t, time.Local)}), broadcast)
	if err != nil || broadcast {
		return err
	}
	asdus, err := c.drainClass1Locked(8)
	if err != nil {
		return err
	}
	for _, a := range asdus {
		if a.TypeID == TypeTimeSync {
			if IsCOTRefusal(a.COT) {
				return fmt.Errorf(core.Tr("时间同步被拒绝: %s", "Time sync refused: %s"), COTName(a.COT))
			}
			return nil
		}
	}
	return errors.New(core.Tr("未收到 C_SYN_TA_2 (128) 确认", "Did not receive C_SYN_TA_2 (128) confirmation"))
}

func (c *Client) ReadSinglePoints(rad uint8) ([]SinglePointItem, error) {
	return c.readSP(TypeReadSinglePoints, rad, CP40Time2a{}, CP40Time2a{})
}

func (c *Client) ReadSinglePointsRange(rad uint8, from, to CP40Time2a) ([]SinglePointItem, error) {
	return c.readSP(TypeReadSingleRange, rad, from, to)
}

func (c *Client) readSP(typeID, rad uint8, from, to CP40Time2a) ([]SinglePointItem, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if rad == 0 {
		rad = RecordAllSingle
	}
	_, ca := c.addrs()
	req := NewASDU(CauseActivation, ca, rad, ReadBody{TypeID: typeID, From: from, To: to})
	if _, err := c.sendASDULocked(req, false); err != nil {
		return nil, err
	}
	asdus, err := c.drainClass1Locked(64)
	if err != nil {
		return nil, err
	}
	var pts []SinglePointItem
	for _, a := range asdus {
		if sp, ok := a.Body.(SinglePointsBody); ok {
			pts = append(pts, sp.Points...)
		} else if IsCOTRefusal(a.COT) {
			return pts, fmt.Errorf(core.Tr("读单点记录被拒绝: %s", "Read single points refused: %s"), COTName(a.COT))
		}
	}
	return pts, nil
}

// ReadTotals executes any C_CI_* command (104..123) and drains multi-frame ACD=1 responses.
func (c *Client) ReadTotals(typeID, rad, firstIOA, lastIOA uint8, from, to CP40Time2a) ([]IntegratedTotalsBody, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if FamilyOfType(typeID) == FamilyNone {
		return nil, fmt.Errorf(core.Tr("不支持的累计量读命令 TypeID=%d", "Unsupported totals read command TypeID=%d"), typeID)
	}
	_, ca := c.addrs()
	req := NewASDU(CauseActivation, ca, rad, ReadBody{
		TypeID: typeID,
		First:  firstIOA,
		Last:   lastIOA,
		From:   from,
		To:     to,
	})
	if _, err := c.sendASDULocked(req, false); err != nil {
		return nil, err
	}
	asdus, err := c.drainClass1Locked(128)
	if err != nil {
		return nil, err
	}
	var out []IntegratedTotalsBody
	for _, a := range asdus {
		if b, ok := a.Body.(IntegratedTotalsBody); ok {
			out = append(out, b)
		} else if IsCOTRefusal(a.COT) {
			return out, fmt.Errorf(core.Tr("读累计量被拒绝: %s", "Read totals refused: %s"), COTName(a.COT))
		}
	}
	return out, nil
}

func (c *Client) SendRawHex(hexStr string) error {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("HEX 报文不能为空", "HEX payload cannot be empty"))
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	_, err = c.sendAndWaitLocked(raw, true)
	return err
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
		} else if list[i].IntervalMs > 60000 {
			list[i].IntervalMs = 60000
		}
	}
	c.mu.Lock()
	c.polls = list
	c.mu.Unlock()
	c.emitPolls()
	return nil
}

func (c *Client) bgLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			c.runDuePolls()
		}
	}
}

func (c *Client) runDuePolls() {
	c.mu.RLock()
	if c.state != core.ConnStateConnected {
		c.mu.RUnlock()
		return
	}
	due := make([]int, 0)
	now := time.Now()
	for i, p := range c.polls {
		if !p.Enabled {
			continue
		}
		if now.Sub(p.lastRun) >= time.Duration(p.IntervalMs)*time.Millisecond {
			due = append(due, i)
		}
	}
	c.mu.RUnlock()
	if len(due) == 0 {
		return
	}

	changed := false
	for _, idx := range due {
		c.mu.RLock()
		if idx >= len(c.polls) {
			c.mu.RUnlock()
			continue
		}
		task := c.polls[idx]
		c.mu.RUnlock()

		start := time.Now()
		var val string
		var err error
		switch task.Kind {
		case "class1":
			var asdus []*ASDU
			asdus, err = c.DrainClass1(16)
			val = fmt.Sprintf(core.Tr("收到 %d 帧", "%d frame(s)"), len(asdus))
		case "class2":
			var fr FT12Frame
			fr, err = c.PollClass2()
			if err == nil {
				val = fmt.Sprintf("FC=%d ACD=%d", fr.FC, boolInt(fr.FCBOrACD))
			}
		case "totals_op":
			rad := task.RAD
			if rad == 0 {
				rad = RecordPeriod1
			}
			var list []IntegratedTotalsBody
			list, err = c.ReadTotals(TypeReadOpTimeRange, rad, task.FirstIOA, task.LastIOA, CP40Time2a{}, CP40Time2a{})
			val = fmt.Sprintf(core.Tr("%d 时段", "%d period(s)"), len(list))
		case "totals_acc":
			rad := task.RAD
			if rad == 0 {
				rad = RecordAccountingPeriod
			}
			var list []IntegratedTotalsBody
			list, err = c.ReadTotals(TypeReadAccTimeRange, rad, task.FirstIOA, task.LastIOA, CP40Time2a{}, CP40Time2a{})
			val = fmt.Sprintf(core.Tr("%d 时段", "%d period(s)"), len(list))
		case "time":
			var tm CP56Time2b
			tm, err = c.ReadTime()
			val = tm.String()
		case "product":
			var p ProductSpecBody
			p, err = c.ReadProductSpec()
			val = fmt.Sprintf("Mfg=%d Prod=%d", p.Manufacturer, p.Product)
		case "soe":
			var pts []SinglePointItem
			pts, err = c.ReadSinglePoints(RecordAllSingle)
			val = fmt.Sprintf(core.Tr("%d 条 SOE", "%d SOE"), len(pts))
		case "link_status":
			var fr FT12Frame
			fr, err = c.RequestLinkStatus()
			val = fmt.Sprintf("FC=%d ACD=%d", fr.FC, boolInt(fr.FCBOrACD))
		default:
			var fr FT12Frame
			fr, err = c.PollClass2()
			if err == nil {
				val = fmt.Sprintf("FC=%d", fr.FC)
			}
		}
		lat := time.Since(start).Milliseconds()

		c.mu.Lock()
		if idx < len(c.polls) {
			t := &c.polls[idx]
			t.lastRun = time.Now()
			t.UpdatedAt = t.lastRun.Format("15:04:05")
			t.LastLatencyMs = lat
			if err != nil {
				t.ErrCount++
				t.LastError = err.Error()
			} else {
				t.OkCount++
				t.LastError = ""
				t.LastValue = val
			}
			changed = true
		}
		c.mu.Unlock()
	}
	if changed {
		c.emitPolls()
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	cnts := make([]ClientCounterRecord, 0, len(c.counters))
	for _, r := range c.counters {
		cnts = append(cnts, r)
	}
	sort.Slice(cnts, func(i, j int) bool {
		if cnts[i].RAD != cnts[j].RAD {
			return cnts[i].RAD < cnts[j].RAD
		}
		if cnts[i].IOA != cnts[j].IOA {
			return cnts[i].IOA < cnts[j].IOA
		}
		return cnts[i].TypeID < cnts[j].TypeID
	})
	hist := append([]ClientCounterRecord(nil), c.historyRows...)
	soes := append([]ClientSOERecord(nil), c.soes...)
	evts := append([]string(nil), c.events...)
	polls := append([]PollTask(nil), c.polls...)
	var prod map[string]any
	if c.productSpec != nil {
		prod = make(map[string]any, len(c.productSpec))
		for k, v := range c.productSpec {
			prod[k] = v
		}
	}
	lastRes := c.lastCmdResult
	c.mu.RUnlock()

	return map[string]any{
		"config":        cfg,
		"status":        c.Status(),
		"productSpec":   prod,
		"counters":      cnts,
		"historyRows":   hist,
		"soes":          soes,
		"events":        evts,
		"polls":         polls,
		"lastCmdResult": lastRes,
	}
}

func (c *Client) setLastCmdResult(msg string) {
	c.mu.Lock()
	c.lastCmdResult = map[string]any{
		"summary":   msg,
		"updatedAt": time.Now().Format("15:04:05.000"),
	}
	c.mu.Unlock()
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
	sum, fc, fields, isErr := DescribeFT12Frame(raw)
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
	c.host.Emit("iec102:client_data", c.SnapshotMap())
	c.host.Emit("iec102:client_status", c.Status())
}

func (c *Client) emitPolls() {
	if c.host == nil {
		return
	}
	c.mu.RLock()
	list := append([]PollTask(nil), c.polls...)
	c.mu.RUnlock()
	c.host.Emit("iec102:polls", list)
}
