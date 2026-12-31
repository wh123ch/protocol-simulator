package iec103

import (
	"encoding/json"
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

type ClientSignalRecord struct {
	Key       string `json:"key"`
	FUN       uint8  `json:"fun"`
	INF       uint8  `json:"inf"`
	Name      string `json:"name"`
	DPI       uint8  `json:"dpi"`
	DPIText   string `json:"dpiText"`
	COT       uint8  `json:"cot"`
	RET       uint16 `json:"ret"`
	FAN       uint16 `json:"fan"`
	TimeText  string `json:"timeText"`
	UpdatedAt string `json:"updatedAt"`
}

type ClientMeasRecord struct {
	Key       string  `json:"key"`
	TypeID    uint8   `json:"typeId"`
	FUN       uint8   `json:"fun"`
	INF       uint8   `json:"inf"`
	Index     int     `json:"index"`
	Label     string  `json:"label"`
	Raw       int16   `json:"raw"`
	Value     float64 `json:"value"`
	Overflow  bool    `json:"overflow"`
	Error     bool    `json:"error"`
	UpdatedAt string  `json:"updatedAt"`
}

type ClientGenericRecord struct {
	Key       string `json:"key"`
	Group     uint8  `json:"group"`
	Entry     uint8  `json:"entry"`
	KOD       uint8  `json:"kod"`
	KODName   string `json:"kodName"`
	DataType  uint8  `json:"dataType"`
	Value     string `json:"value"`
	UpdatedAt string `json:"updatedAt"`
}

type ClientDistRecord struct {
	FAN     uint16 `json:"fan"`
	SOF     uint8  `json:"sof"`
	SOFText string `json:"sofText"`
	Time    string `json:"time"`
}

type DownloadedChannel struct {
	ACC    uint8   `json:"acc"`
	Name   string  `json:"name"`
	RPV    float32 `json:"rpv"`
	RSV    float32 `json:"rsv"`
	RFA    float32 `json:"rfa"`
	Values []int16 `json:"values"`
}

type DownloadedDisturbance struct {
	FAN        uint16                 `json:"fan"`
	NOF        uint16                 `json:"nof"`
	TOV        uint8                  `json:"tov"`
	NOC        uint8                  `json:"noc"`
	NOE        uint16                 `json:"noe"`
	IntervalUs uint16                 `json:"intervalUs"`
	StartTime  string                 `json:"startTime"`
	Tags       []DisturbanceTagChange `json:"tags"`
	Channels   []DownloadedChannel    `json:"channels"`
	OK         bool                   `json:"ok"`
	FetchedAt  string                 `json:"fetchedAt"`
}

type PollTask struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	Kind       string `json:"kind"` // "class1" | "class2" | "gi" | "clock" | "dist_list" | "link_status"
	SCN        uint8  `json:"scn"`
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
	frame FT12Frame
	err   error
}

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
	linkReady     bool
	txFCB         bool
	acdPending    bool
	dfcActive     bool
	scnSeq        uint8
	riiSeq        uint8
	ident         map[string]any
	signals       map[string]ClientSignalRecord
	meas          map[string]ClientMeasRecord
	generics      map[string]ClientGenericRecord
	distList      []ClientDistRecord
	lastDist      *DownloadedDisturbance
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
		signals:    make(map[string]ClientSignalRecord),
		meas:       make(map[string]ClientMeasRecord),
		generics:   make(map[string]ClientGenericRecord),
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
		return errors.New(core.Tr("IEC103 客户端已在运行", "IEC103 client is already running"))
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
		c.linkReady = false
		c.txFCB = true
		c.acdPending = false
		c.dfcActive = false
		c.wg.Add(2)
		go c.serialReadLoop(port, peer, stopCh)
		go c.bgLoop(stopCh)
		c.mu.Unlock()

		c.setState(core.ConnStateConnected, "")
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("IEC103 串口已打开: %s (%s, A=%d)", "IEC103 serial opened: %s (%s, A=%d)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.LinkAddr), false)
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
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("IEC103 主站已连接 TCP: %s (FT 1.2 over TCP, A=%d)", "IEC103 master connected TCP: %s (FT 1.2 over TCP, A=%d)"), peer, cfg.LinkAddr), false)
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
	if port != nil {
		_ = port.Close()
	}
	c.wg.Wait()
	c.setState(core.ConnStateStopped, "")
	c.logSys("STOP", core.Tr("IEC103 监控主站客户端已停止", "IEC103 master client stopped"), false)
	if c.host != nil {
		c.host.NotifyStopped(core.Tr("IEC103 客户端已停止", "IEC103 client stopped"))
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

func (c *Client) serialReadLoop(port io.ReadWriteCloser, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	tmp := make([]byte, 512)
	var buf []byte
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		n, err := port.Read(tmp)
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
			c.setState(core.ConnStateDisconnected, err.Error())
			c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("串口连接断开: %v", "Serial disconnected: %v"), err), true)
			c.failPending(err)
			return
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
		if a, aerr := DecodeASDU(f.ASDU, time.Local); aerr == nil {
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
	case IdentificationBody:
		c.ident = map[string]any{
			"col":      b.COL,
			"vendor":   strings.TrimSpace(string(b.ASCII[:])),
			"software": strings.TrimSpace(string(b.Software[:])),
			"fun":      a.FUN,
			"cot":      a.COT,
			"updated":  nowStr,
		}
		c.appendEventLocked(fmt.Sprintf("%s ASDU5 %s COL=%d %s/%s", nowStr, COTName(a.COT), b.COL, strings.TrimSpace(string(b.ASCII[:])), strings.TrimSpace(string(b.Software[:]))))

	case TimeTaggedBody:
		key := fmt.Sprintf("%d:%d", a.FUN, a.INF)
		c.signals[key] = ClientSignalRecord{
			Key: key, FUN: a.FUN, INF: a.INF, Name: InfName(a.FUN, a.INF),
			DPI: b.DPI, DPIText: DPIName(b.DPI), COT: a.COT, TimeText: FormatCP32(b.Time), UpdatedAt: nowStr,
		}
		c.appendEventLocked(fmt.Sprintf("%s ASDU1 FUN=%d INF=%d (%s) %s COT=%d", nowStr, a.FUN, a.INF, InfName(a.FUN, a.INF), DPIName(b.DPI), a.COT))

	case RelTimeTaggedBody:
		key := fmt.Sprintf("%d:%d", a.FUN, a.INF)
		c.signals[key] = ClientSignalRecord{
			Key: key, FUN: a.FUN, INF: a.INF, Name: InfName(a.FUN, a.INF),
			DPI: b.DPI, DPIText: DPIName(b.DPI), COT: a.COT, RET: b.RET, FAN: b.FAN, TimeText: FormatCP32(b.Time), UpdatedAt: nowStr,
		}
		c.appendEventLocked(fmt.Sprintf("%s ASDU2 FUN=%d INF=%d (%s) %s RET=%dms FAN=%d", nowStr, a.FUN, a.INF, InfName(a.FUN, a.INF), DPIName(b.DPI), b.RET, b.FAN))

	case MeasurandsBody:
		labels3 := []string{"I", "V", "P", "Q"}
		labels9 := []string{"IL1", "IL2", "IL3", "VL1E", "VL2E", "VL3E", "P", "Q", "f"}
		for i, v := range b.Values {
			lbl := fmt.Sprintf("M%d", i+1)
			if !b.Set2 && a.INF == InfMeasurandsIVPQ && i < len(labels3) {
				lbl = labels3[i]
			} else if b.Set2 && i < len(labels9) {
				lbl = labels9[i]
			}
			key := fmt.Sprintf("T%d:%d:%d:%d", a.TypeID, a.FUN, a.INF, i)
			c.meas[key] = ClientMeasRecord{
				Key: key, TypeID: a.TypeID, FUN: a.FUN, INF: a.INF, Index: i, Label: lbl,
				Raw: v.Raw, Value: v.Float(), Overflow: v.Overflow, Error: v.Error, UpdatedAt: nowStr,
			}
		}

	case TimeSyncBody:
		c.appendEventLocked(fmt.Sprintf("%s ASDU6 TimeSync %s", nowStr, FormatCP56(b.Time)))

	case GITerminationBody:
		c.appendEventLocked(fmt.Sprintf("%s ASDU8 GI Termination SCN=%d", nowStr, b.SCN))

	case GenericDataBody:
		for _, s := range b.Sets {
			key := fmt.Sprintf("%02X%02X:%d", s.GIN.Group, s.GIN.Entry, s.KOD)
			c.generics[key] = ClientGenericRecord{
				Key: key, Group: s.GIN.Group, Entry: s.GIN.Entry, KOD: s.KOD,
				KODName: KODName(s.KOD), DataType: s.Value.GDD.Type, Value: FormatGenericValue(s.Value), UpdatedAt: nowStr,
			}
		}

	case GenericIdentBody:
		for _, e := range b.Elements {
			key := fmt.Sprintf("%02X%02X:%d", b.GIN.Group, b.GIN.Entry, e.KOD)
			c.generics[key] = ClientGenericRecord{
				Key: key, Group: b.GIN.Group, Entry: b.GIN.Entry, KOD: e.KOD,
				KODName: KODName(e.KOD), DataType: e.Value.GDD.Type, Value: FormatGenericValue(e.Value), UpdatedAt: nowStr,
			}
		}

	case DisturbanceListBody:
		list := make([]ClientDistRecord, 0, len(b.Faults))
		for _, f := range b.Faults {
			list = append(list, ClientDistRecord{
				FAN: f.FAN, SOF: f.SOF, SOFText: formatSOF(f.SOF), Time: FormatCP56(f.Time),
			})
		}
		c.distList = list
		c.appendEventLocked(fmt.Sprintf("%s ASDU23 DisturbanceList count=%d", nowStr, len(list)))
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
		return FT12Frame{}, fmt.Errorf(core.Tr("等待 IEC103 应答超时 (%s)", "Timed out waiting for IEC103 response (%s)"), timeout)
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

func (c *Client) nextRII() uint8 {
	c.mu.Lock()
	c.riiSeq++
	if c.riiSeq == 0 {
		c.riiSeq = 1
	}
	v := c.riiSeq
	c.mu.Unlock()
	return v
}

func (c *Client) nextSCN() uint8 {
	c.mu.Lock()
	c.scnSeq++
	if c.scnSeq == 0 {
		c.scnSeq = 1
	}
	v := c.scnSeq
	c.mu.Unlock()
	return v
}

func (c *Client) linkAddr() (uint8, uint8) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.LinkAddr, c.cfg.CommonAddress
}

// --- Public primary operations (serialized via txMu) ---

func (c *Client) ResetLink() error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.resetLinkLocked()
}

func (c *Client) resetLinkLocked() error {
	addr, _ := c.linkAddr()
	raw := EncodeFixedFrame(MakeCtrlPrimary(false, false, FCResetRemoteLink), addr)
	resp, err := c.sendAndWaitLocked(raw, true)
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
	return fmt.Errorf(core.Tr("复位链路失败: FC=%d", "Reset link failed: FC=%d"), resp.FC)
}

func (c *Client) ResetFCB() error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	addr, _ := c.linkAddr()
	raw := EncodeFixedFrame(MakeCtrlPrimary(false, false, FCResetFCB), addr)
	resp, err := c.sendAndWaitLocked(raw, true)
	if err != nil {
		return err
	}
	if resp.Kind == FT12KindSingleChar || resp.FC == FCACK {
		c.mu.Lock()
		c.txFCB = true
		c.mu.Unlock()
		return nil
	}
	return fmt.Errorf(core.Tr("复位 FCB 失败: FC=%d", "Reset FCB failed: FC=%d"), resp.FC)
}

func (c *Client) RequestLinkStatus() (FT12Frame, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	addr, _ := c.linkAddr()
	raw := EncodeFixedFrame(MakeCtrlPrimary(false, false, FCRequestLinkStatus), addr)
	return c.sendAndWaitLocked(raw, true)
}

func (c *Client) InitLink() error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	addr, _ := c.linkAddr()
	if _, err := c.sendAndWaitLocked(EncodeFixedFrame(MakeCtrlPrimary(false, false, FCRequestLinkStatus), addr), true); err != nil {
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
	addr, _ := c.linkAddr()
	raw := EncodeFixedFrame(MakeCtrlPrimary(c.nextFCB(), true, FCRequestClass1), addr)
	return c.sendAndWaitLocked(raw, true)
}

func (c *Client) PollClass2() (FT12Frame, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	addr, _ := c.linkAddr()
	raw := EncodeFixedFrame(MakeCtrlPrimary(c.nextFCB(), true, FCRequestClass2), addr)
	return c.sendAndWaitLocked(raw, true)
}

func (c *Client) DrainClass1(maxFrames int) (int, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.drainClass1Locked(maxFrames)
}

func (c *Client) drainClass1Locked(maxFrames int) (int, error) {
	if maxFrames <= 0 {
		maxFrames = 32
	}
	count := 0
	for i := 0; i < maxFrames; i++ {
		fr, err := c.pollClass1Locked()
		if err != nil {
			return count, err
		}
		if fr.Kind == FT12KindSingleChar || fr.FC == FCRespNoData {
			break
		}
		count++
		if !fr.FCBOrACD {
			break
		}
	}
	return count, nil
}

func (c *Client) sendASDULocked(a *ASDU, broadcast bool) error {
	addr, _ := c.linkAddr()
	rawASDU, err := a.Encode(time.Local)
	if err != nil {
		return err
	}
	if broadcast {
		frame, err := EncodeVarFrame(MakeCtrlPrimary(false, false, FCUserDataNoReply), BroadcastLinkAddr, rawASDU)
		if err != nil {
			return err
		}
		_, err = c.sendAndWaitLocked(frame, false)
		return err
	}
	frame, err := EncodeVarFrame(MakeCtrlPrimary(c.nextFCB(), true, FCUserDataConfirmed), addr, rawASDU)
	if err != nil {
		return err
	}
	resp, err := c.sendAndWaitLocked(frame, true)
	if err != nil {
		return err
	}
	if resp.Kind != FT12KindSingleChar && resp.FC == FCNACK {
		return errors.New(core.Tr("子站拒绝报文 (FC=1 NACK/DFC=1)", "Relay rejected frame (FC=1 NACK/DFC=1)"))
	}
	return nil
}

func (c *Client) ClockSync(broadcast bool) error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	_, ca := c.linkAddr()
	if broadcast {
		ca = CAGlobal
	}
	a := NewASDU(CauseTimeSync, ca, FunGlobal, InfTimeSync, TimeSyncBody{Time: NowTimestamp()})
	if err := c.sendASDULocked(a, broadcast); err != nil {
		return err
	}
	if !broadcast {
		_, _ = c.drainClass1Locked(4)
	}
	return nil
}

func (c *Client) GeneralInterrogation(scn uint8) (int, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if scn == 0 {
		scn = c.nextSCN()
	}
	_, ca := c.linkAddr()
	a := NewASDU(CauseGI, ca, FunGlobal, InfGIEnd, GIInitBody{SCN: scn})
	if err := c.sendASDULocked(a, false); err != nil {
		return 0, err
	}
	received := 0
	for i := 0; i < 128; i++ {
		fr, err := c.pollClass1Locked()
		if err != nil {
			return received, err
		}
		if fr.Kind == FT12KindSingleChar || fr.FC == FCRespNoData {
			break
		}
		received++
		if fr.Kind == FT12KindVariable && len(fr.ASDU) >= ASDUHeaderSize {
			if ra, aerr := DecodeASDU(fr.ASDU, time.Local); aerr == nil {
				if ra.TypeID == TypeGITermination && !fr.FCBOrACD {
					break
				}
			}
		}
		if !fr.FCBOrACD {
			break
		}
	}
	return received, nil
}

func (c *Client) GeneralCommand(fun, inf, dco uint8) (string, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if !CommandAllowed(fun, inf, dco) {
		return "", fmt.Errorf(core.Tr("一般命令参数不合法 (FUN=%d INF=%d DCO=%d)", "Invalid general command (FUN=%d INF=%d DCO=%d)"), fun, inf, dco)
	}
	_, ca := c.linkAddr()
	rii := c.nextRII()
	a := NewASDU(CauseCommandAck, ca, fun, inf, GeneralCommandBody{DCO: dco, RII: rii})
	if err := c.sendASDULocked(a, false); err != nil {
		return "", err
	}
	msg := core.Tr("已发送一般命令", "General command sent")
	for i := 0; i < 6; i++ {
		fr, err := c.pollClass1Locked()
		if err != nil {
			return msg, err
		}
		if fr.Kind == FT12KindSingleChar || fr.FC == FCRespNoData {
			break
		}
		if fr.Kind == FT12KindVariable && len(fr.ASDU) >= ASDUHeaderSize {
			if ra, aerr := DecodeASDU(fr.ASDU, time.Local); aerr == nil {
				if ra.COT == CauseCommandNack {
					return "", fmt.Errorf(core.Tr("保护装置否定确认一般命令 (FUN=%d INF=%d)", "Relay rejected general command (FUN=%d INF=%d)"), fun, inf)
				}
				if ra.COT == CauseCommandAck {
					msg = fmt.Sprintf(core.Tr("一般命令肯定确认 FUN=%d INF=%d DCO=%s RII=%d", "Command ACK FUN=%d INF=%d DCO=%s RII=%d"), fun, inf, DPIName(dco), rii)
				}
			}
		}
		if !fr.FCBOrACD {
			break
		}
	}
	return msg, nil
}

func (c *Client) GenericRead(inf, group, entry, kod uint8) (int, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	_, ca := c.linkAddr()
	rii := c.nextRII()
	cot := CauseGenericReadValid
	var items []GenericItem
	switch inf {
	case InfReadHeadings:
		items = nil
	case InfGenericGI:
		cot = CauseGI
		items = nil
	default:
		items = []GenericItem{{GIN: GIN{Group: group, Entry: entry}, KOD: kod}}
	}
	a := NewASDU(cot, ca, FunGeneric, inf, GenericCommandBody{RII: rii, Items: items})
	if err := c.sendASDULocked(a, false); err != nil {
		return 0, err
	}
	return c.drainClass1Locked(64)
}

func (c *Client) GenericWrite(inf, group, entry uint8, dataType, valueStr string, confirmOnly bool) (string, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	_, ca := c.linkAddr()
	rii := c.nextRII()
	if inf == 0 {
		if confirmOnly {
			inf = InfWriteConfirm
		} else {
			inf = InfWriteExecute
		}
	}
	gv, err := buildGenericValue(dataType, valueStr)
	if err != nil {
		return "", err
	}
	a := NewASDU(CauseGenericWriteAck, ca, FunGeneric, inf, GenericDataBody{
		RII:  rii,
		Sets: []GenericDataSet{{GIN: GIN{Group: group, Entry: entry}, KOD: KODActualValue, Value: gv}},
	})
	if err := c.sendASDULocked(a, false); err != nil {
		return "", err
	}
	msg := core.Tr("已发送通用分类写", "Generic write sent")
	for i := 0; i < 8; i++ {
		fr, err := c.pollClass1Locked()
		if err != nil {
			return msg, err
		}
		if fr.Kind == FT12KindSingleChar || fr.FC == FCRespNoData {
			break
		}
		if fr.Kind == FT12KindVariable && len(fr.ASDU) >= ASDUHeaderSize {
			if ra, aerr := DecodeASDU(fr.ASDU, time.Local); aerr == nil {
				if ra.COT == CauseGenericWriteNack {
					return "", errors.New(core.Tr("通用分类写被装置否定 (COT=41)", "Generic write rejected (COT=41)"))
				}
				if ra.COT == CauseGenericWriteAck || ra.COT == CauseGenericWriteConf {
					msg = fmt.Sprintf(core.Tr("通用分类写成功 %02X%02XH=%s (COT=%d)", "Generic write OK %02X%02XH=%s (COT=%d)"), group, entry, valueStr, ra.COT)
				}
			}
		}
		if !fr.FCBOrACD {
			break
		}
	}
	return msg, nil
}

func buildGenericValue(dataType, val string) (GenericValue, error) {
	switch strings.ToLower(strings.TrimSpace(dataType)) {
	case "float32":
		f, err := strconv.ParseFloat(strings.TrimSpace(val), 32)
		if err != nil {
			return GenericValue{}, err
		}
		return GenericFloat32(float32(f)), nil
	case "uint16":
		u, err := strconv.ParseUint(strings.TrimSpace(val), 10, 16)
		if err != nil {
			return GenericValue{}, err
		}
		return GenericUint(2, u), nil
	case "uint8":
		u, err := strconv.ParseUint(strings.TrimSpace(val), 10, 8)
		if err != nil {
			return GenericValue{}, err
		}
		return GenericUint(1, u), nil
	case "int32":
		v, err := strconv.ParseInt(strings.TrimSpace(val), 10, 32)
		if err != nil {
			return GenericValue{}, err
		}
		return GenericInt(4, v), nil
	default:
		return GenericASCII(val), nil
	}
}

func (c *Client) FetchDisturbanceList() ([]ClientDistRecord, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	_, ca := c.linkAddr()
	ord := NewASDU(CauseDisturbanceData, ca, FunDistance, 0, DisturbanceOrderBody{TOO: TOORequestList, TOV: TOVInstantaneous})
	if err := c.sendASDULocked(ord, false); err != nil {
		return nil, err
	}
	_, err := c.drainClass1Locked(8)
	c.mu.RLock()
	out := append([]ClientDistRecord(nil), c.distList...)
	c.mu.RUnlock()
	return out, err
}

// DownloadDisturbance executes the full IEC 60870-5-103 §7.4.7 disturbance transfer
// handshake (ASDU 24 -> 26 -> 24 -> 28 -> 24 -> 29/31 -> 25 -> 27 -> 24 -> 30/31 -> 25 -> 31 -> 25 -> 23).
func (c *Client) DownloadDisturbance(fun uint8, fan uint16) (*DownloadedDisturbance, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if fun == 0 {
		fun = FunDistance
	}
	_, ca := c.linkAddr()
	sendOrd := func(ack bool, too, tov, acc uint8) error {
		return c.sendASDULocked(NewASDU(CauseDisturbanceData, ca, fun, 0, DisturbanceOrderBody{
			Ack: ack, TOO: too, TOV: tov, FAN: fan, ACC: acc,
		}), false)
	}
	nextASDU := func() (*ASDU, bool, error) {
		for i := 0; i < 6; i++ {
			fr, err := c.pollClass1Locked()
			if err != nil {
				return nil, false, err
			}
			if fr.Kind == FT12KindSingleChar || fr.FC == FCRespNoData {
				return nil, false, nil
			}
			if fr.Kind == FT12KindVariable && len(fr.ASDU) >= ASDUHeaderSize {
				a, err := DecodeASDU(fr.ASDU, time.Local)
				if err != nil {
					continue
				}
				return a, true, nil
			}
		}
		return nil, false, nil
	}

	// 1. Select fault
	if err := sendOrd(false, TOOSelectFault, TOVInstantaneous, ACCGlobal); err != nil {
		return nil, err
	}
	dl := &DownloadedDisturbance{FAN: fan, TOV: TOVInstantaneous, FetchedAt: time.Now().Format("15:04:05.000")}
	chMap := make(map[uint8]*DownloadedChannel)
	var chOrder []uint8
	curCh := uint8(0)
	tov := TOVInstantaneous

	for step := 0; step < 512; step++ {
		a, ok, err := nextASDU()
		if err != nil {
			return dl, err
		}
		if !ok {
			break
		}
		switch b := a.Body.(type) {
		case DisturbanceReadyBody:
			tov = b.TOV
			dl.TOV = b.TOV
			dl.NOF = b.NOF
			dl.NOC = b.NOC
			dl.NOE = b.NOE
			dl.IntervalUs = b.INT
			dl.StartTime = FormatCP32(b.Time)
			if err := sendOrd(false, TOORequestData, tov, ACCGlobal); err != nil {
				return dl, err
			}

		case TagsReadyBody:
			if err := sendOrd(false, TOORequestTags, tov, ACCGlobal); err != nil {
				return dl, err
			}

		case TagsBody:
			for _, tg := range b.Tags {
				dl.Tags = append(dl.Tags, DisturbanceTagChange{TAP: b.TAP, FUN: tg.FUN, INF: tg.INF, DPI: tg.DPI})
			}

		case ChannelReadyBody:
			curCh = b.ACC
			chMap[b.ACC] = &DownloadedChannel{ACC: b.ACC, Name: ACCName(b.ACC), RPV: b.RPV, RSV: b.RSV, RFA: b.RFA}
			chOrder = append(chOrder, b.ACC)
			if err := sendOrd(false, TOORequestChannel, tov, b.ACC); err != nil {
				return dl, err
			}

		case DisturbanceValuesBody:
			ch := chMap[b.ACC]
			if ch == nil {
				ch = &DownloadedChannel{ACC: b.ACC, Name: ACCName(b.ACC)}
				chMap[b.ACC] = ch
				chOrder = append(chOrder, b.ACC)
			}
			need := int(b.NFE) + len(b.Values)
			if need > len(ch.Values) {
				grown := make([]int16, need)
				copy(grown, ch.Values)
				ch.Values = grown
			}
			copy(ch.Values[b.NFE:], b.Values)

		case EndOfTransmissionBody:
			switch b.TOO {
			case TOOEndTags:
				if err := sendOrd(true, TOOTagsOK, tov, ACCGlobal); err != nil {
					return dl, err
				}
			case TOOEndTagsAbortProt, TOOEndTagsAbortCtrl:
				_ = sendOrd(true, TOOTagsFailed, tov, ACCGlobal)
			case TOOEndChannel:
				if err := sendOrd(true, TOOChannelOK, tov, curCh); err != nil {
					return dl, err
				}
			case TOOEndChannelAbortPrt, TOOEndChannelAbortCtl:
				_ = sendOrd(true, TOOChannelFailed, tov, curCh)
			case TOOEndData:
				if err := sendOrd(true, TOODataOK, tov, ACCGlobal); err != nil {
					return dl, err
				}
				for _, acc := range chOrder {
					dl.Channels = append(dl.Channels, *chMap[acc])
				}
				dl.OK = len(dl.Channels) == int(dl.NOC) && dl.NOC > 0
				_, _ = c.drainClass1Locked(2)
				c.mu.Lock()
				c.lastDist = dl
				c.appendEventLocked(fmt.Sprintf("%s Disturbance FAN=%d downloaded (%d ch, %d pts, ok=%v)", dl.FetchedAt, dl.FAN, len(dl.Channels), dl.NOE, dl.OK))
				c.mu.Unlock()
				c.emitData(true)
				return dl, nil
			case TOOEndDataAbortProt, TOOEndDataAbortCtrl:
				_ = sendOrd(true, TOODataFailed, tov, ACCGlobal)
				return dl, fmt.Errorf(core.Tr("扰动传输被中止 (TOO=%d)", "Disturbance transfer aborted (TOO=%d)"), b.TOO)
			}
		}
	}
	return dl, errors.New(core.Tr("扰动传输未收到结束帧", "Disturbance transfer ended without ASDU 31"))
}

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
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	var lastAutoPoll time.Time

	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			connected := c.state == core.ConnStateConnected
			autoPoll := c.cfg.AutoPoll
			interval := time.Duration(c.cfg.PollIntervalMs) * time.Millisecond
			acd := c.acdPending
			polls := append([]PollTask(nil), c.polls...)
			c.mu.RUnlock()
			if !connected {
				continue
			}

			// Optional automatic Class 1/2 polling (OFF by default to prevent colliding with manual cmds & idle reconnect tests).
			if autoPoll && now.Sub(lastAutoPoll) >= interval {
				if c.txMu.TryLock() {
					lastAutoPoll = now
					if acd {
						_, _ = c.pollClass1Locked()
					} else {
						addr, _ := c.linkAddr()
						_, _ = c.sendAndWaitLocked(EncodeFixedFrame(MakeCtrlPrimary(c.nextFCB(), true, FCRequestClass2), addr), true)
					}
					c.txMu.Unlock()
				}
			}

			// Execute enabled periodic poll tasks if link lock is free.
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
				case "class1":
					fr, e := c.pollClass1Locked()
					err = e
					if e == nil {
						val = fmt.Sprintf("FC=%d", fr.FC)
					}
				case "class2":
					addr, _ := c.linkAddr()
					fr, e := c.sendAndWaitLocked(EncodeFixedFrame(MakeCtrlPrimary(c.nextFCB(), true, FCRequestClass2), addr), true)
					err = e
					if e == nil {
						val = fmt.Sprintf("FC=%d", fr.FC)
					}
				case "link_status":
					addr, _ := c.linkAddr()
					fr, e := c.sendAndWaitLocked(EncodeFixedFrame(MakeCtrlPrimary(false, false, FCRequestLinkStatus), addr), true)
					err = e
					if e == nil {
						val = fmt.Sprintf("FC=%d ACD=%d", fr.FC, boolInt(fr.FCBOrACD))
					}
				case "clock":
					_, ca := c.linkAddr()
					err = c.sendASDULocked(NewASDU(CauseTimeSync, ca, FunGlobal, InfTimeSync, TimeSyncBody{Time: NowTimestamp()}), false)
					if err == nil {
						_, _ = c.drainClass1Locked(2)
						val = "OK"
					}
				case "dist_list":
					_, ca := c.linkAddr()
					err = c.sendASDULocked(NewASDU(CauseDisturbanceData, ca, FunDistance, 0, DisturbanceOrderBody{TOO: TOORequestList, TOV: TOVInstantaneous}), false)
					if err == nil {
						n, e := c.drainClass1Locked(4)
						err = e
						val = fmt.Sprintf("%d", n)
					}
				default: // gi
					scn := pt.SCN
					if scn == 0 {
						scn = c.nextSCN()
					}
					_, ca := c.linkAddr()
					err = c.sendASDULocked(NewASDU(CauseGI, ca, FunGlobal, InfGIEnd, GIInitBody{SCN: scn}), false)
					if err == nil {
						n, e := c.drainClass1Locked(64)
						err = e
						val = fmt.Sprintf("%d ASDUs", n)
					}
				}
				c.txMu.Unlock()
				lat := time.Since(t0).Milliseconds()
				c.recordPollResult(pt.ID, now, val, err, lat)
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

func (c *Client) setState(state, lastErr string) {
	c.mu.Lock()
	c.state = state
	c.lastError = lastErr
	c.mu.Unlock()
	if c.host != nil {
		c.host.Emit("iec103:client_status", c.statusMap())
	}
}

func (c *Client) statusMap() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{
		"state":      c.state,
		"connected":  c.state == core.ConnStateConnected,
		"linkReady":  c.linkReady,
		"acdPending": c.acdPending,
		"dfcActive":  c.dfcActive,
		"lastError":  c.lastError,
		"peer":       c.peer,
		"transport":  c.cfg.Transport,
		"totalTx":    c.totalTx.Load(),
		"totalRx":    c.totalRx.Load(),
		"totalErr":   c.totalErr.Load(),
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	sigs := make([]ClientSignalRecord, 0, len(c.signals))
	for _, s := range c.signals {
		sigs = append(sigs, s)
	}
	sort.Slice(sigs, func(i, j int) bool {
		if sigs[i].FUN != sigs[j].FUN {
			return sigs[i].FUN < sigs[j].FUN
		}
		return sigs[i].INF < sigs[j].INF
	})
	meas := make([]ClientMeasRecord, 0, len(c.meas))
	for _, m := range c.meas {
		meas = append(meas, m)
	}
	sort.Slice(meas, func(i, j int) bool { return meas[i].Key < meas[j].Key })
	gens := make([]ClientGenericRecord, 0, len(c.generics))
	for _, g := range c.generics {
		gens = append(gens, g)
	}
	sort.Slice(gens, func(i, j int) bool { return gens[i].Key < gens[j].Key })
	dlist := append([]ClientDistRecord(nil), c.distList...)
	evts := append([]string(nil), c.events...)
	polls := append([]PollTask(nil), c.polls...)
	var ident map[string]any
	if c.ident != nil {
		ident = make(map[string]any, len(c.ident))
		for k, v := range c.ident {
			ident[k] = v
		}
	}
	lastDist := c.lastDist
	lastRes := c.lastCmdResult
	c.mu.RUnlock()

	return map[string]any{
		"config":         cfg,
		"status":         c.statusMap(),
		"identification": ident,
		"signals":        sigs,
		"measurands":     meas,
		"generics":       gens,
		"distList":       dlist,
		"lastDist":       lastDist,
		"events":         evts,
		"polls":          polls,
		"lastCmdResult":  lastRes,
	}
}

func (c *Client) setLastCmdResult(msg string, extra map[string]any) {
	m := map[string]any{"summary": msg, "updatedAt": time.Now().Format("15:04:05.000")}
	for k, v := range extra {
		m[k] = v
	}
	c.mu.Lock()
	c.lastCmdResult = m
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
	c.host.Emit("iec103:client_data", c.SnapshotMap())
	c.host.Emit("iec103:client_status", c.statusMap())
}

func (c *Client) emitPolls() {
	if c.host == nil {
		return
	}
	c.mu.RLock()
	list := append([]PollTask(nil), c.polls...)
	c.mu.RUnlock()
	c.host.Emit("iec103:polls", list)
}
