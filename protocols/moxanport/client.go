package moxanport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientStatus summarizes dual-channel RealCOM runtime status exposed to the UI.
type ClientStatus struct {
	State           string `json:"state"`
	Connected       bool   `json:"connected"`
	LastError       string `json:"lastError"`
	DataPeer        string `json:"dataPeer"`
	CmdPeer         string `json:"cmdPeer"`
	LastAliveAt     string `json:"lastAliveAt"`
	LastNotify      string `json:"lastNotify"`
	LastOQueue      uint16 `json:"lastOQueue"`
	LastIQueue      uint16 `json:"lastIQueue"`
	TotalCmdTx      uint64 `json:"totalCmdTx"`
	TotalCmdRx      uint64 `json:"totalCmdRx"`
	TotalDataTx     uint64 `json:"totalDataTx"`
	TotalDataRx     uint64 `json:"totalDataRx"`
	DataRxBytes     uint64 `json:"dataRxBytes"`
	DataTxBytes     uint64 `json:"dataTxBytes"`
	PollingRx       uint64 `json:"pollingRx"`
	AliveTx         uint64 `json:"aliveTx"`
	NotifyRx        uint64 `json:"notifyRx"`
	BreakActive     bool   `json:"breakActive"`
	NotifyEnabled   bool   `json:"notifyEnabled"`
}

type pendingResp struct {
	frame *ASPPFrame
	err   error
}

// Client manages paired Command + Data TCP connections to a Moxa NPort RealCOM server.
type Client struct {
	host core.Host

	mu            sync.RWMutex
	cfg           ClientConfig
	running       bool
	state         string
	lastError     string
	cmdConn       net.Conn
	dataConn      net.Conn
	cmdPeer       string
	dataPeer      string
	stopCh        chan struct{}
	reconnectCh   chan bool
	wg            sync.WaitGroup

	line          LineParams
	modem         ModemLines
	lastAliveAt   string
	lastNotify    string
	lastOQueue    uint16
	lastIQueue    uint16
	breakActive   bool
	notifyEnabled bool
	recentData    []DataMessageRecord

	cmdMu     sync.Mutex
	respMu    sync.Mutex
	pendingCh chan pendingResp
	expectCmd byte
	expectAny bool

	aliveSeq    uint32
	totalCmdTx  atomic.Uint64
	totalCmdRx  atomic.Uint64
	totalDataTx atomic.Uint64
	totalDataRx atomic.Uint64
	dataRxBytes atomic.Uint64
	dataTxBytes atomic.Uint64
	pollingRx   atomic.Uint64
	aliveTx     atomic.Uint64
	notifyRx    atomic.Uint64
}

// NewClient creates a stopped Moxa NPort RealCOM client.
func NewClient(host core.Host) *Client {
	cfg := DefaultClientConfig()
	return &Client{
		host:          host,
		cfg:           cfg,
		state:         core.ConnStateStopped,
		line:          cfg.Line,
		notifyEnabled: true,
		recentData:    []DataMessageRecord{},
	}
}

func (c *Client) logFrame(entry core.FrameLog) {
	if c.host != nil {
		c.host.Log(entry)
	}
}

func (c *Client) logSys(fc, peer, summary string, isErr bool) {
	c.logFrame(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("moxa-nport:client", c.SnapshotMap())
	}
}

// GetConfig returns a copy of ClientConfig.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) dialPair(cfg ClientConfig) (cmdConn, dataConn net.Conn, cmdAddr, dataAddr string, err error) {
	cmdPort, err := EffectiveCmdPort(cfg.Port, cfg.CmdPort)
	if err != nil {
		return nil, nil, "", "", err
	}
	cmdAddr = net.JoinHostPort(cfg.Host, strconv.Itoa(cmdPort))
	dataAddr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialer := net.Dialer{Timeout: time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond}

	// Match npreal2d.c:2573-2596 connection order: Command socket first, Data socket second.
	cmdConn, err = dialer.Dial("tcp", cmdAddr)
	if err != nil {
		return nil, nil, cmdAddr, dataAddr, fmt.Errorf(core.Tr("连接 Command 端口 %s 失败: %w", "Failed to dial Command port %s: %w"), cmdAddr, err)
	}
	dataConn, err = dialer.Dial("tcp", dataAddr)
	if err != nil {
		_ = cmdConn.Close()
		return nil, nil, cmdAddr, dataAddr, fmt.Errorf(core.Tr("连接 Data 端口 %s 失败: %w", "Failed to dial Data port %s: %w"), dataAddr, err)
	}
	return cmdConn, dataConn, cmdConn.RemoteAddr().String(), dataConn.RemoteAddr().String(), nil
}

// Start establishes dual Command + Data TCP connections and starts background reader/alive/reconnect loops.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.line = cfg.Line
	c.mu.Unlock()

	cmdConn, dataConn, cmdPeer, dataPeer, err := c.dialPair(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", cfg.Host, err.Error(), true)
		c.emitSnapshot()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.running = true
	c.cmdConn = cmdConn
	c.dataConn = dataConn
	c.cmdPeer = cmdPeer
	c.dataPeer = dataPeer
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(4)
	go c.cmdReadLoop(cmdConn, dataConn, cmdPeer, stopCh)
	go c.dataReadLoop(cmdConn, dataConn, dataPeer, stopCh)
	go c.aliveLoop(stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf("%s / %s", dataPeer, cmdPeer), fmt.Sprintf(core.Tr("已建立 RealCOM 双通道连接 (Data=%s, Cmd=%s)", "RealCOM dual-channel connected (Data=%s, Cmd=%s)"), dataPeer, cmdPeer), false)
	c.emitSnapshot()

	if cfg.InitOnConnect {
		if err := c.PortInit(cfg.Line); err != nil {
			c.logSys("ERROR", cmdPeer, fmt.Sprintf(core.Tr("连接后初始化串口参数失败: %v", "Initial PORT_INIT failed: %v"), err), true)
		}
	}
	return nil
}

// Stop closes both channels and waits for all background goroutines to exit cleanly.
func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	cmdConn := c.cmdConn
	dataConn := c.dataConn
	cmdPeer := c.cmdPeer
	dataPeer := c.dataPeer
	c.stopCh = nil
	c.cmdConn = nil
	c.dataConn = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if cmdConn != nil {
		_ = cmdConn.Close()
	}
	if dataConn != nil {
		_ = dataConn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", fmt.Sprintf("%s / %s", dataPeer, cmdPeer), core.Tr("Moxa NPort 客户端已停止", "Moxa NPort client stopped"), false)
	c.emitSnapshot()
	return nil
}

// Reconnect drops active connections and immediately retries dialing both channels.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	cmdConn := c.cmdConn
	dataConn := c.dataConn
	c.cmdConn = nil
	c.dataConn = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	c.failPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	if cmdConn != nil {
		_ = cmdConn.Close()
	}
	if dataConn != nil {
		_ = dataConn.Close()
	}
	c.emitSnapshot()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) failPending(err error) {
	c.respMu.Lock()
	ch := c.pendingCh
	c.pendingCh = nil
	c.expectCmd = 0
	c.expectAny = false
	c.respMu.Unlock()
	if ch != nil {
		ch <- pendingResp{err: err}
	}
}

func (c *Client) markDisconnected(cmdConn, dataConn net.Conn, peer string, err error) {
	c.mu.Lock()
	if !c.running || c.cmdConn != cmdConn {
		c.mu.Unlock()
		return
	}
	c.cmdConn = nil
	c.dataConn = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	if cmdConn != nil {
		_ = cmdConn.Close()
	}
	if dataConn != nil {
		_ = dataConn.Close()
	}
	c.failPending(err)

	msg := fmt.Sprintf(core.Tr("连接已断开 (%s): %v", "Connection lost (%s): %v"), peer, err)
	if autoRec {
		msg = fmt.Sprintf(core.Tr("连接已断开 (%s)，将自动重连: %v", "Connection lost (%s), will auto-reconnect: %v"), peer, err)
	}
	c.logSys("DISCONNECT", peer, msg, true)
	c.emitSnapshot()

	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) cmdReadLoop(cmdConn, dataConn net.Conn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	tmp := make([]byte, 1024)
	var stream []byte
	for {
		n, err := cmdConn.Read(tmp)
		if n > 0 {
			stream = append(stream, tmp[:n]...)
			if len(stream) > 8192 {
				stream = stream[len(stream)-4096:]
			}
			for {
				f, consumed := ExtractResponseFrame(stream)
				if consumed == 0 {
					break
				}
				stream = append([]byte(nil), stream[consumed:]...)
				c.handleCmdFrame(cmdConn, peer, f)
			}
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(cmdConn, dataConn, peer, err)
			return
		}
	}
}

func (c *Client) handleCmdFrame(cmdConn net.Conn, peer string, f *ASPPFrame) {
	c.totalCmdRx.Add(1)
	op := CmdShortOp(f.Cmd)
	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        op,
		Summary:   fmt.Sprintf(core.Tr("收到 %s (0x%02X)", "Received %s (0x%02X)"), CmdName(f.Cmd), f.Cmd),
		RawHex:    core.FormatHexBytes(f.Raw),
		Fields:    DescribeResponseFields(f),
	})

	switch f.Cmd {
	case CmdPolling:
		c.pollingRx.Add(1)
		seq := byte(0)
		if len(f.Raw) >= 3 {
			seq = f.Raw[2]
		}
		// Match npreal2d.c:2203-2214: reply ASPP_CMD_ALIVE immediately echoing seq.
		ack := EncodeAlive(seq)
		if _, err := cmdConn.Write(ack); err == nil {
			c.aliveTx.Add(1)
			c.totalCmdTx.Add(1)
			c.mu.Lock()
			c.lastAliveAt = time.Now().Format("15:04:05")
			c.mu.Unlock()
			af := &ASPPFrame{Cmd: CmdAlive, Payload: ack[1:], Raw: ack}
			c.logFrame(core.FrameLog{
				Direction: core.DirTX,
				Peer:      peer,
				FC:        "ALIVE",
				Summary:   fmt.Sprintf(core.Tr("回复心跳 ALIVE (seq=%d)", "Replied ALIVE keepalive (seq=%d)"), seq),
				RawHex:    core.FormatHexBytes(ack),
				Fields:    DescribeRequestFields(af),
			})
		}
		c.emitSnapshot()
		// Also fulfill explicit polling probe waiter if any.
	case CmdNotify:
		c.notifyRx.Add(1)
		if len(f.Raw) >= 4 {
			evMask := f.Raw[1]
			msr := f.Raw[2]
			c.mu.Lock()
			if evMask&NotifyMSRChange != 0 {
				dsr, cts, dcd, ri := DecodeMSR(msr)
				c.modem = ModemLines{DSR: dsr, CTS: cts, DCD: dcd, RI: ri}
			}
			c.lastNotify = fmt.Sprintf("%s (%s)", time.Now().Format("15:04:05"), DescribeNotifyEvents(evMask))
			c.mu.Unlock()
		}
		c.emitSnapshot()
		return
	case CmdPortInit, CmdLStatus:
		if len(f.Raw) >= 5 && !(f.Raw[2] == 0xFF && f.Raw[3] == 0xFF && f.Raw[4] == 0xFF) {
			c.mu.Lock()
			c.modem = ModemLines{
				DSR: f.Raw[2] != 0,
				CTS: f.Raw[3] != 0,
				DCD: f.Raw[4] != 0,
				RI:  c.modem.RI,
			}
			c.mu.Unlock()
		}
	case CmdOQueue, CmdWaitOQueue:
		if len(f.Raw) >= 4 {
			val := binary.LittleEndian.Uint16(f.Raw[2:4])
			c.mu.Lock()
			c.lastOQueue = val
			c.mu.Unlock()
		}
	case CmdIQueue:
		if len(f.Raw) >= 4 {
			val := binary.LittleEndian.Uint16(f.Raw[2:4])
			c.mu.Lock()
			c.lastIQueue = val
			c.mu.Unlock()
		}
	case CmdAlive:
		c.mu.Lock()
		c.lastAliveAt = time.Now().Format("15:04:05")
		c.mu.Unlock()
	}

	c.respMu.Lock()
	var ch chan pendingResp
	if c.pendingCh != nil && (c.expectAny || c.expectCmd == f.Cmd) {
		ch = c.pendingCh
		c.pendingCh = nil
		c.expectCmd = 0
		c.expectAny = false
	}
	c.respMu.Unlock()
	if ch != nil {
		ch <- pendingResp{frame: f}
	}
	c.emitSnapshot()
}

func (c *Client) dataReadLoop(cmdConn, dataConn net.Conn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, err := dataConn.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			c.totalDataRx.Add(1)
			c.dataRxBytes.Add(uint64(n))
			c.recordData("RX", peer, chunk)
			c.logFrame(core.FrameLog{
				Direction: core.DirRX,
				Peer:      peer,
				FC:        "DATA",
				Summary:   fmt.Sprintf(core.Tr("串口数据接收 (%d B): %s", "Serial data RX (%d B): %s"), n, SanitizeText(limitBytes(chunk, 48))),
				RawHex:    core.FormatHexBytes(limitBytes(chunk, 64)),
				Fields:    DescribeDataFields(chunk, core.Tr("透明串口数据", "Transparent serial data")),
			})
			c.emitSnapshot()
		}
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(cmdConn, dataConn, peer, err)
			return
		}
	}
}

func (c *Client) aliveLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	last := time.Now()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			interval := c.cfg.AliveIntervalMs
			connected := c.cmdConn != nil
			c.mu.RUnlock()
			if interval <= 0 || !connected {
				last = now
				continue
			}
			if now.Sub(last) < time.Duration(interval)*time.Millisecond {
				continue
			}
			last = now
			_ = c.SendAlive()
		}
	}
}

func (c *Client) reconnectLoop(stopCh <-chan struct{}, rch <-chan bool) {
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
			connected := c.cmdConn != nil
			interval := c.cfg.ReconnectIntervalMs
			autoRec := c.cfg.AutoReconnect
			cfg := c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !(manual && first) {
				timer := time.NewTimer(time.Duration(interval) * time.Millisecond)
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
			connected = c.cmdConn != nil
			autoRec = c.cfg.AutoReconnect
			cfg = c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.emitSnapshot()
				break
			}
			manual = false

			cmdConn, dataConn, cmdPeer, dataPeer, err := c.dialPair(cfg)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if autoRec {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", cfg.Host, fmt.Sprintf(core.Tr("重连失败: %v", "Reconnect failed: %v"), err), true)
				c.emitSnapshot()
				if !autoRec {
					break
				}
				continue
			}

			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = cmdConn.Close()
				_ = dataConn.Close()
				return
			}
			c.cmdConn = cmdConn
			c.dataConn = dataConn
			c.cmdPeer = cmdPeer
			c.dataPeer = dataPeer
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(2)
			go c.cmdReadLoop(cmdConn, dataConn, cmdPeer, stopCh)
			go c.dataReadLoop(cmdConn, dataConn, dataPeer, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf("%s / %s", dataPeer, cmdPeer), fmt.Sprintf(core.Tr("已重新连接 RealCOM 双通道 (Data=%s, Cmd=%s)", "Reconnected RealCOM dual-channel (Data=%s, Cmd=%s)"), dataPeer, cmdPeer), false)
			c.emitSnapshot()
			if cfg.InitOnConnect {
				_ = c.PortInit(cfg.Line)
			}
			break
		}
	}
}

func (c *Client) recordData(dir, peer string, data []byte) {
	rec := DataMessageRecord{
		Time:   time.Now().Format("15:04:05.000"),
		Dir:    dir,
		Peer:   peer,
		Length: len(data),
		RawHex: core.FormatHexBytes(limitBytes(data, 64)),
		Text:   SanitizeText(limitBytes(data, 128)),
	}
	c.mu.Lock()
	c.recentData = append(c.recentData, rec)
	if len(c.recentData) > maxRecentData {
		c.recentData = c.recentData[len(c.recentData)-maxRecentData:]
	}
	c.mu.Unlock()
}

// ClearDataLog clears the client's recent Data channel message buffer.
func (c *Client) ClearDataLog() {
	c.mu.Lock()
	c.recentData = []DataMessageRecord{}
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) sendCmdRoundTrip(tx []byte, expectCmd byte, expectAny bool) (*ASPPFrame, error) {
	c.cmdMu.Lock()
	defer c.cmdMu.Unlock()

	c.mu.RLock()
	cmdConn := c.cmdConn
	dataConn := c.dataConn
	peer := c.cmdPeer
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	stopCh := c.stopCh
	c.mu.RUnlock()
	if cmdConn == nil {
		return nil, errors.New(core.Tr("Command 通道未连接", "Command channel is not connected"))
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	ch := make(chan pendingResp, 1)
	c.respMu.Lock()
	c.pendingCh = ch
	c.expectCmd = expectCmd
	c.expectAny = expectAny
	c.respMu.Unlock()

	_ = cmdConn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := cmdConn.Write(tx)
	_ = cmdConn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
		}
		c.respMu.Unlock()
		c.markDisconnected(cmdConn, dataConn, peer, err)
		return nil, err
	}

	c.totalCmdTx.Add(1)
	reqFrame, _ := ExtractRequestFrame(tx)
	if reqFrame == nil {
		reqFrame = &ASPPFrame{Cmd: tx[0], Raw: tx}
		if len(tx) > 1 {
			reqFrame.Payload = tx[1:]
		}
	}
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        CmdShortOp(tx[0]),
		Summary:   fmt.Sprintf(core.Tr("发送 %s (0x%02X)", "Sent %s (0x%02X)"), CmdName(tx[0]), tx[0]),
		RawHex:    core.FormatHexBytes(tx),
		Fields:    DescribeRequestFields(reqFrame),
	})

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp := <-ch:
		return resp.frame, resp.err
	case <-timer.C:
		c.respMu.Lock()
		if c.pendingCh == ch {
			c.pendingCh = nil
		}
		c.respMu.Unlock()
		return nil, fmt.Errorf(core.Tr("等待 ASPP 应答超时 (%s)", "Timed out waiting for ASPP response (%s)"), timeout)
	case <-stopCh:
		return nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// SendAlive transmits a one-way ASPP_CMD_ALIVE heartbeat frame on the Command channel.
func (c *Client) SendAlive() error {
	c.mu.RLock()
	cmdConn := c.cmdConn
	peer := c.cmdPeer
	c.mu.RUnlock()
	if cmdConn == nil {
		return errors.New(core.Tr("Command 通道未连接", "Command channel is not connected"))
	}
	seq := byte(atomic.AddUint32(&c.aliveSeq, 1))
	pkt := EncodeAlive(seq)
	if _, err := cmdConn.Write(pkt); err != nil {
		return err
	}
	c.aliveTx.Add(1)
	c.totalCmdTx.Add(1)
	c.mu.Lock()
	c.lastAliveAt = time.Now().Format("15:04:05")
	c.mu.Unlock()
	f := &ASPPFrame{Cmd: CmdAlive, Payload: pkt[1:], Raw: pkt}
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        "ALIVE",
		Summary:   fmt.Sprintf(core.Tr("发送心跳 ALIVE (seq=%d)", "Sent ALIVE keepalive (seq=%d)"), seq),
		RawHex:    core.FormatHexBytes(pkt),
		Fields:    DescribeRequestFields(f),
	})
	c.emitSnapshot()
	return nil
}

// SendPolling sends an ASPP_CMD_POLLING probe and waits for ASPP_CMD_ALIVE.
func (c *Client) SendPolling() (*ASPPFrame, error) {
	seq := byte(atomic.AddUint32(&c.aliveSeq, 1))
	return c.sendCmdRoundTrip(EncodePolling(seq), CmdAlive, false)
}

// PortInit applies full serial parameters via ASPP_CMD_PORT_INIT (+ optional SETBAUD / XONXOFF).
func (c *Client) PortInit(line LineParams) error {
	if line.BaudRate <= 0 {
		line.BaudRate = 9600
	}
	if line.DataBits < 5 || line.DataBits > 8 {
		line.DataBits = 8
	}
	if line.Parity == "" {
		line.Parity = "N"
	}
	if line.StopBits == "" {
		line.StopBits = "1"
	}
	if line.XonChar == 0 {
		line.XonChar = 0x11
	}
	if line.XoffChar == 0 {
		line.XoffChar = 0x13
	}
	resp, err := c.sendCmdRoundTrip(EncodePortInitReq(line), CmdPortInit, false)
	if err != nil {
		return err
	}
	if len(resp.Raw) >= 5 && resp.Raw[2] == 0xFF && resp.Raw[3] == 0xFF && resp.Raw[4] == 0xFF {
		return fmt.Errorf(core.Tr("服务端拒绝波特率 %d", "Server rejected baud rate %d"), line.BaudRate)
	}
	c.mu.Lock()
	c.line = line
	c.mu.Unlock()

	if BaudRateToIndex(line.BaudRate) == 0xFF {
		if _, err := c.sendCmdRoundTrip(EncodeSetBaudReq(uint32(line.BaudRate)), CmdSetBaud, false); err != nil {
			return err
		}
	}
	if line.IXON || line.IXOFF {
		if _, err := c.sendCmdRoundTrip(EncodeXonXoffReq(line.XonChar, line.XoffChar), CmdXonXoff, false); err != nil {
			return err
		}
	}
	c.emitSnapshot()
	return nil
}

// SetBaud sends ASPP_CMD_SETBAUD with an explicit uint32 baud rate.
func (c *Client) SetBaud(baud uint32) error {
	if baud == 0 {
		return errors.New(core.Tr("波特率必须大于 0", "Baud rate must be positive"))
	}
	if _, err := c.sendCmdRoundTrip(EncodeSetBaudReq(baud), CmdSetBaud, false); err != nil {
		return err
	}
	c.mu.Lock()
	c.line.BaudRate = int(baud)
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

// SetLineCtrl toggles DTR and RTS via ASPP_CMD_LINECTRL.
func (c *Client) SetLineCtrl(dtr, rts bool) error {
	if _, err := c.sendCmdRoundTrip(EncodeLineCtrlReq(dtr, rts), CmdLineCtrl, false); err != nil {
		return err
	}
	c.mu.Lock()
	c.line.DTR = dtr
	c.line.RTS = rts
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

// SetFlowCtrl updates flow control via ASPP_CMD_FLOWCTRL.
func (c *Client) SetFlowCtrl(hwCTS, hwDSR, ixon, ixoff bool) error {
	if _, err := c.sendCmdRoundTrip(EncodeFlowCtrlReq(hwCTS, hwDSR, ixon, ixoff), CmdFlowCtrl, false); err != nil {
		return err
	}
	c.mu.Lock()
	c.line.HWCTS = hwCTS
	c.line.HWDSR = hwDSR
	c.line.IXON = ixon
	c.line.IXOFF = ixoff
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

// SendBreak asserts START_BREAK, waits durationMs (capped to 5000ms), then sends STOP_BREAK.
func (c *Client) SendBreak(durationMs int) error {
	if durationMs <= 0 {
		durationMs = 250
	} else if durationMs > 5000 {
		durationMs = 5000
	}
	if _, err := c.sendCmdRoundTrip(EncodeTLVRequest(CmdStartBreak, nil), CmdStartBreak, false); err != nil {
		return err
	}
	c.mu.Lock()
	c.breakActive = true
	stopCh := c.stopCh
	c.mu.Unlock()
	c.emitSnapshot()

	timer := time.NewTimer(time.Duration(durationMs) * time.Millisecond)
	select {
	case <-timer.C:
	case <-stopCh:
		timer.Stop()
		return errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
	if _, err := c.sendCmdRoundTrip(EncodeTLVRequest(CmdStopBreak, nil), CmdStopBreak, false); err != nil {
		return err
	}
	c.mu.Lock()
	c.breakActive = false
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

// Flush clears RX/TX/ALL buffers via ASPP_CMD_FLUSH.
func (c *Client) Flush(mode byte) error {
	_, err := c.sendCmdRoundTrip(EncodeFlushReq(mode), CmdFlush, false)
	return err
}

// QueryLStatus sends ASPP_CMD_LSTATUS and returns the updated ModemLines.
func (c *Client) QueryLStatus() (ModemLines, error) {
	if _, err := c.sendCmdRoundTrip(EncodeLStatusReq(), CmdLStatus, false); err != nil {
		return ModemLines{}, err
	}
	c.mu.RLock()
	m := c.modem
	c.mu.RUnlock()
	return m, nil
}

// QueryOQueue sends ASPP_CMD_OQUEUE and returns queued TX bytes.
func (c *Client) QueryOQueue() (uint16, error) {
	if _, err := c.sendCmdRoundTrip(EncodeTLVRequest(CmdOQueue, nil), CmdOQueue, false); err != nil {
		return 0, err
	}
	c.mu.RLock()
	v := c.lastOQueue
	c.mu.RUnlock()
	return v, nil
}

// QueryIQueue sends ASPP_CMD_IQUEUE and returns queued RX bytes.
func (c *Client) QueryIQueue() (uint16, error) {
	if _, err := c.sendCmdRoundTrip(EncodeTLVRequest(CmdIQueue, nil), CmdIQueue, false); err != nil {
		return 0, err
	}
	c.mu.RLock()
	v := c.lastIQueue
	c.mu.RUnlock()
	return v, nil
}

// WaitOQueue sends ASPP_CMD_WAIT_OQUEUE and returns queued TX bytes.
func (c *Client) WaitOQueue(timeoutMs uint32) (uint16, error) {
	if timeoutMs < 100 {
		timeoutMs = 100
	}
	if _, err := c.sendCmdRoundTrip(EncodeWaitOQueueReq(timeoutMs), CmdWaitOQueue, false); err != nil {
		return 0, err
	}
	c.mu.RLock()
	v := c.lastOQueue
	c.mu.RUnlock()
	return v, nil
}

// SetNotify enables or disables async ASPP_CMD_NOTIFY push on the server.
func (c *Client) SetNotify(enabled bool) error {
	cmd := CmdStopNotify
	if enabled {
		cmd = CmdStartNotify
	}
	if _, err := c.sendCmdRoundTrip(EncodeTLVRequest(cmd, nil), cmd, false); err != nil {
		return err
	}
	c.mu.Lock()
	c.notifyEnabled = enabled
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

// SetXonXoff sends ASPP_CMD_SETXON or ASPP_CMD_SETXOFF.
func (c *Client) SetXonXoff(xon bool) error {
	cmd := CmdSetXoff
	if xon {
		cmd = CmdSetXon
	}
	_, err := c.sendCmdRoundTrip(EncodeTLVRequest(cmd, nil), cmd, false)
	return err
}

// SendRawCmd transmits raw ASPP bytes on the Command channel and waits for any response frame.
func (c *Client) SendRawCmd(hexStr string) (*ASPPFrame, error) {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New(core.Tr("原始控制报文不能为空", "Raw command frame cannot be empty"))
	}
	return c.sendCmdRoundTrip(raw, 0, true)
}

// SendData writes HEX or text bytes to the transparent Data TCP channel.
func (c *Client) SendData(payload, format string, appendCRLF bool) (int, error) {
	var data []byte
	if format == "hex" {
		b, err := core.ParseHexString(payload)
		if err != nil {
			return 0, err
		}
		data = b
	} else {
		s := payload
		if appendCRLF {
			s += "\r\n"
		}
		data = []byte(s)
	}
	if len(data) == 0 {
		return 0, errors.New(core.Tr("发送数据不能为空", "Data payload cannot be empty"))
	}

	c.mu.RLock()
	dataConn := c.dataConn
	cmdConn := c.cmdConn
	peer := c.dataPeer
	c.mu.RUnlock()
	if dataConn == nil {
		return 0, errors.New(core.Tr("Data 通道未连接", "Data channel is not connected"))
	}
	if _, err := dataConn.Write(data); err != nil {
		c.markDisconnected(cmdConn, dataConn, peer, err)
		return 0, err
	}
	c.totalDataTx.Add(1)
	c.dataTxBytes.Add(uint64(len(data)))
	c.recordData("TX", peer, data)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      peer,
		FC:        "DATA",
		Summary:   fmt.Sprintf(core.Tr("串口数据发送 (%d B): %s", "Serial data TX (%d B): %s"), len(data), SanitizeText(limitBytes(data, 48))),
		RawHex:    core.FormatHexBytes(limitBytes(data, 64)),
		Fields:    DescribeDataFields(data, format),
	})
	c.emitSnapshot()
	return len(data), nil
}

// SnapshotMap returns a JSON-safe runtime snapshot without raw []byte slices.
func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	state := c.state
	lastErr := c.lastError
	connected := c.cmdConn != nil && c.dataConn != nil
	dataPeer := c.dataPeer
	cmdPeer := c.cmdPeer
	line := c.line
	modem := c.modem
	lastAlive := c.lastAliveAt
	lastNotify := c.lastNotify
	lastOQ := c.lastOQueue
	lastIQ := c.lastIQueue
	brk := c.breakActive
	notifyEn := c.notifyEnabled
	recent := make([]DataMessageRecord, len(c.recentData))
	copy(recent, c.recentData)
	c.mu.RUnlock()

	return map[string]any{
		"config": cfg,
		"status": ClientStatus{
			State:         state,
			Connected:     connected,
			LastError:     lastErr,
			DataPeer:      dataPeer,
			CmdPeer:       cmdPeer,
			LastAliveAt:   lastAlive,
			LastNotify:    lastNotify,
			LastOQueue:    lastOQ,
			LastIQueue:    lastIQ,
			TotalCmdTx:    c.totalCmdTx.Load(),
			TotalCmdRx:    c.totalCmdRx.Load(),
			TotalDataTx:   c.totalDataTx.Load(),
			TotalDataRx:   c.totalDataRx.Load(),
			DataRxBytes:   c.dataRxBytes.Load(),
			DataTxBytes:   c.dataTxBytes.Load(),
			PollingRx:     c.pollingRx.Load(),
			AliveTx:       c.aliveTx.Load(),
			NotifyRx:      c.notifyRx.Load(),
			BreakActive:   brk,
			NotifyEnabled: notifyEn,
		},
		"line":       line,
		"modem":      modem,
		"recentData": recent,
	}
}
