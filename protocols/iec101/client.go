package iec101

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/protocols/iec104"
)

type PointRecord struct {
	Key       string `json:"key"`
	CA        uint16 `json:"ca"`
	IOA       uint32 `json:"ioa"`
	TypeID    uint8  `json:"typeId"`
	TypeName  string `json:"typeName"`
	Value     string `json:"value"`
	Quality   uint8  `json:"quality"`
	TimeText  string `json:"timeText"`
	COT       uint8  `json:"cot"`
	UpdatedAt string `json:"updatedAt"`
}

type PollTask struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	Kind       string `json:"kind"` // "gi" | "ci" | "read" | "clock" | "test104" | "class1" | "class2"
	CA         uint16 `json:"ca"`
	IOA        uint32 `json:"ioa"`
	QOI        uint8  `json:"qoi"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
	OkCount    uint64 `json:"okCount"`
	ErrCount   uint64 `json:"errCount"`
	LatencyMs  int64  `json:"latencyMs"`
	lastRun    time.Time
}

type pendingOp struct {
	done chan FT12Frame
}

type fileDLState struct {
	active bool
	nof    uint16
	size   uint32
	data   []byte
	done   chan error
}

type Client struct {
	host       core.Host
	openSerial func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu            sync.RWMutex
	cfg           ClientConfig
	running       bool
	port          io.ReadWriteCloser
	stopCh        chan struct{}
	wg            sync.WaitGroup
	writeMu       sync.Mutex
	linkState     string // "stopped" | "idle" | "linking" | "ready" | "error"
	linkReady     bool
	txFCB         bool
	expectedFCB   bool
	acdPending    bool
	lastError     string
	points        map[string]PointRecord
	events        []string
	files         []iec104.FileEntry
	fileDirCh     chan []iec104.FileEntry
	dlState       *fileDLState
	polls         []PollTask
	inFlightMu    sync.Mutex
	txMu          sync.Mutex // serializes primary transactions; bgLoop uses TryLock to yield to user commands
	pending       *pendingOp
	lastTxFrame   []byte
	lastEmitAt    atomic.Int64
	totalTx       atomic.Uint64
	totalRx       atomic.Uint64
	totalErr      atomic.Uint64
	totalEvents   atomic.Uint64
	lastCmdResult map[string]any
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		openSerial: core.OpenSerial,
		cfg:        DefaultClientConfig(),
		linkState:  "stopped",
		points:     make(map[string]PointRecord),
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
		return errors.New(core.Tr("IEC101 客户端已在运行", "IEC101 client is already running"))
	}
	openFn := c.openSerial
	c.mu.Unlock()

	p, err := openFn(cfg.SerialConfig)
	if err != nil {
		c.mu.Lock()
		c.lastError = err.Error()
		c.linkState = "error"
		c.mu.Unlock()
		c.logSys("ERROR", err.Error(), true)
		c.emitStatus()
		return err
	}

	c.mu.Lock()
	c.cfg = cfg
	c.port = p
	c.running = true
	c.linkReady = false
	c.linkState = "idle"
	c.txFCB = true
	c.expectedFCB = true
	c.acdPending = false
	c.lastError = ""
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.wg.Add(2)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("IEC101 串口已打开: %s (%s, %s, 目标链路地址=%d/%dB)", "IEC101 serial port opened: %s (%s, %s, target link addr=%d/%dB)"),
		cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.LinkMode, cfg.LinkAddr, cfg.LinkAddrLen), false)
	c.emitStatus()

	go c.readLoop(p, stopCh)
	go c.bgLoop(stopCh)

	if cfg.AutoInitLink {
		go func() {
			if err := c.InitLink(); err != nil {
				c.logSys("ERROR", core.Tr("自动建链失败: ", "Auto link init failed: ")+err.Error(), true)
				return
			}
			if cfg.AutoGI {
				_ = c.GeneralInterrogation(cfg.CommonAddress, 20)
			}
		}()
	}
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	c.linkReady = false
	c.linkState = "stopped"
	stopCh := c.stopCh
	p := c.port
	c.port = nil
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if p != nil {
		_ = p.Close()
	}
	c.inFlightMu.Lock()
	if c.pending != nil {
		close(c.pending.done)
		c.pending = nil
	}
	c.inFlightMu.Unlock()
	c.wg.Wait()
	c.logSys("STOP", core.Tr("IEC101 串口客户端已停止", "IEC101 serial client stopped"), false)
	c.emitStatus()
	return nil
}

func (c *Client) readLoop(p io.ReadWriteCloser, stopCh <-chan struct{}) {
	defer c.wg.Done()
	c.mu.RLock()
	addrLen := c.cfg.LinkAddrLen
	c.mu.RUnlock()
	parser := NewFT12StreamParser(addrLen)
	buf := make([]byte, 512)
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		n, err := p.Read(buf)
		if n > 0 {
			frames, bads := parser.Feed(buf[:n])
			for _, b := range bads {
				c.totalRx.Add(1)
				c.totalErr.Add(1)
				c.logRaw(core.DirRX, b.Raw, "ERR", b.Err, true)
			}
			for _, f := range frames {
				c.handleFrame(f)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return
			}
			select {
			case <-stopCh:
				return
			default:
				time.Sleep(5 * time.Millisecond)
			}
		}
	}
}

func (c *Client) bgLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	tk := time.NewTicker(80 * time.Millisecond)
	defer tk.Stop()
	lastC2 := time.Now()
	for {
		select {
		case <-stopCh:
			return
		case now := <-tk.C:
			c.mu.RLock()
			cfg := c.cfg
			ready := c.linkReady
			acd := c.acdPending
			c.mu.RUnlock()
			if !ready {
				continue
			}
			// Drain Class 1 immediately whenever ACD=1 in unbalanced mode (yields if a user command owns txMu)
			if cfg.LinkMode == LinkModeUnbalanced && acd {
				_, err := c.pollClassIfIdle(true)
				if err != nil {
					c.mu.Lock()
					c.acdPending = false
					c.mu.Unlock()
				}
				continue
			}
			if cfg.LinkMode == LinkModeUnbalanced && cfg.PollIntervalMs > 0 && now.Sub(lastC2) >= time.Duration(cfg.PollIntervalMs)*time.Millisecond {
				if tried, _ := c.pollClassIfIdle(false); tried {
					// Reset interval AFTER poll completes so timeouts don't cause back-to-back 80ms starvation.
					lastC2 = time.Now()
				}
			}
			c.stepPolls(now)
		}
	}
}

func (c *Client) handleFrame(f FT12Frame) {
	c.totalRx.Add(1)
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()

	sum, fc, fields, isErr := DescribeFT12Frame(f.Raw, cfg.LinkAddrLen, cfg.AppParams)
	if isErr {
		c.totalErr.Add(1)
	}
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      cfg.PortName,
			FC:        fc,
			Summary:   sum,
			RawHex:    iec104.FormatHex(f.Raw),
			Fields:    fields,
			IsError:   isErr,
		})
	}

	// Balanced mode: server may initiate PRM=1 frames (FC=3 spontaneous data, FC=9, FC=0, FC=2)
	if f.PRM && cfg.LinkMode == LinkModeBalanced {
		switch f.FC {
		case FCRequestLinkStatus:
			ctrl := MakeCtrlSecondary(true, false, false, FCStatusOfLink) // client DIR=1
			if raw, err := EncodeFixedFrame(ctrl, cfg.OwnLinkAddr, cfg.LinkAddrLen); err == nil {
				_ = c.writeRaw(raw)
			}
		case FCResetRemoteLink, FCTestLink, FCUserDataConfirmed:
			if f.FC == FCResetRemoteLink {
				c.mu.Lock()
				c.expectedFCB = true
				c.mu.Unlock()
			}
			if f.FC == FCUserDataConfirmed && len(f.ASDU) > 0 {
				fresh := true
				if f.FCVOrDFC {
					c.mu.Lock()
					if f.FCBOrACD == c.expectedFCB {
						c.expectedFCB = !c.expectedFCB
					} else {
						fresh = false
					}
					c.mu.Unlock()
				}
				if fresh {
					c.handleASDU(f.ASDU)
				}
			}
			if cfg.UseSingleCharAck {
				_ = c.writeRaw(EncodeSingleCharACK())
			} else {
				ctrl := MakeCtrlSecondary(true, false, false, FCACK)
				if raw, err := EncodeFixedFrame(ctrl, cfg.OwnLinkAddr, cfg.LinkAddrLen); err == nil {
					_ = c.writeRaw(raw)
				}
			}
		case FCUserDataNoReply:
			if len(f.ASDU) > 0 {
				c.handleASDU(f.ASDU)
			}
		}
		return
	}

	if f.PRM {
		// Ignore echoed or foreign primary frames in unbalanced mode so they cannot
		// spoof a secondary reply or pollute acdPending with the master's FCB bit.
		return
	}

	// Secondary response to our primary request
	if f.Kind == FT12KindFixed || f.Kind == FT12KindVariable {
		c.mu.Lock()
		c.acdPending = f.FCBOrACD
		c.mu.Unlock()
	} else {
		c.mu.Lock()
		c.acdPending = false
		c.mu.Unlock()
	}
	if f.Kind == FT12KindVariable && len(f.ASDU) > 0 {
		c.handleASDU(f.ASDU)
	}
	c.inFlightMu.Lock()
	p := c.pending
	c.pending = nil
	c.inFlightMu.Unlock()
	if p != nil {
		select {
		case p.done <- f:
		default:
		}
	}
	c.emitStatus()
}

func (c *Client) sendPrimaryLocked(frame []byte) (FT12Frame, error) {
	c.mu.RLock()
	if !c.running || c.port == nil {
		c.mu.RUnlock()
		return FT12Frame{}, errors.New(core.Tr("IEC101 串口未打开", "IEC101 serial port not open"))
	}
	ackDur := time.Duration(c.cfg.AckTimeoutMs) * time.Millisecond
	repDur := time.Duration(c.cfg.RepeatTimeoutMs) * time.Millisecond
	c.mu.RUnlock()

	c.inFlightMu.Lock()
	po := &pendingOp{done: make(chan FT12Frame, 1)}
	c.pending = po
	c.inFlightMu.Unlock()

	orig := time.Now()
	for {
		if err := c.writeRaw(frame); err != nil {
			c.inFlightMu.Lock()
			if c.pending == po {
				c.pending = nil
			}
			c.inFlightMu.Unlock()
			return FT12Frame{}, err
		}
		timer := time.NewTimer(ackDur)
		select {
		case resp, ok := <-po.done:
			timer.Stop()
			if !ok {
				return FT12Frame{}, errors.New(core.Tr("串口已关闭", "Serial port closed"))
			}
			return resp, nil
		case <-timer.C:
			if time.Since(orig) >= repDur {
				c.inFlightMu.Lock()
				if c.pending == po {
					c.pending = nil
				}
				c.inFlightMu.Unlock()
				return FT12Frame{}, fmt.Errorf(core.Tr("等待链路响应超时 (%dms)", "Timed out waiting for link response (%dms)"), repDur.Milliseconds())
			}
		}
	}
}

func (c *Client) sendPrimaryAndWait(frame []byte) (FT12Frame, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.sendPrimaryLocked(frame)
}

func (c *Client) writeRaw(raw []byte) error {
	c.mu.RLock()
	p := c.port
	cfg := c.cfg
	c.mu.RUnlock()
	if p == nil {
		return errors.New(core.Tr("串口未打开", "Serial port not open"))
	}
	c.writeMu.Lock()
	_, err := p.Write(raw)
	c.writeMu.Unlock()
	if err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	sum, fc, fields, isErr := DescribeFT12Frame(raw, cfg.LinkAddrLen, cfg.AppParams)
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      cfg.PortName,
			FC:        fc,
			Summary:   sum,
			RawHex:    iec104.FormatHex(raw),
			Fields:    fields,
			IsError:   isErr,
		})
	}
	return nil
}

func (c *Client) logRaw(dir core.Direction, raw []byte, fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      c.cfg.PortName,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields: []core.FieldDetail{
			{Name: "FT1.2.Raw", Raw: iec104.FormatHex(raw), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(raw))},
			{Name: "FT1.2.Error", Raw: fc, Value: summary},
		},
		IsError: isErr,
	})
}

func (c *Client) nextFCB() bool {
	c.mu.Lock()
	f := c.txFCB
	c.txFCB = !c.txFCB
	c.mu.Unlock()
	return f
}

func (c *Client) RequestLinkStatus() (FT12Frame, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	ctrl := MakeCtrlPrimary(cfg.LinkMode == LinkModeBalanced, false, false, FCRequestLinkStatus)
	raw, err := EncodeFixedFrame(ctrl, cfg.LinkAddr, cfg.LinkAddrLen)
	if err != nil {
		return FT12Frame{}, err
	}
	return c.sendPrimaryAndWait(raw)
}

func (c *Client) ResetLink() error {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	ctrl := MakeCtrlPrimary(cfg.LinkMode == LinkModeBalanced, false, false, FCResetRemoteLink)
	raw, err := EncodeFixedFrame(ctrl, cfg.LinkAddr, cfg.LinkAddrLen)
	if err != nil {
		return err
	}
	resp, err := c.sendPrimaryAndWait(raw)
	if err != nil {
		c.mu.Lock()
		c.linkState = "error"
		c.lastError = err.Error()
		c.mu.Unlock()
		c.emitStatus()
		return err
	}
	if resp.Kind != FT12KindSingleChar && resp.FC != FCACK {
		return fmt.Errorf(core.Tr("复位远方链路被拒绝: FC=%d", "Reset remote link rejected: FC=%d"), resp.FC)
	}
	c.mu.Lock()
	c.txFCB = true
	c.expectedFCB = true
	c.linkReady = true
	c.linkState = "ready"
	c.lastError = ""
	c.mu.Unlock()
	c.logSys("LINK", core.Tr("链路复位成功，进入就绪态 (FCB=1)", "Link reset succeeded; ready (FCB=1)"), false)
	c.emitStatus()
	return nil
}

func (c *Client) InitLink() error {
	c.mu.Lock()
	c.linkState = "linking"
	c.mu.Unlock()
	c.emitStatus()
	if _, err := c.RequestLinkStatus(); err != nil {
		c.mu.Lock()
		c.linkState = "error"
		c.lastError = err.Error()
		c.mu.Unlock()
		c.emitStatus()
		return err
	}
	return c.ResetLink()
}

func (c *Client) TestLink() error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	ctrl := MakeCtrlPrimary(cfg.LinkMode == LinkModeBalanced, c.nextFCB(), true, FCTestLink)
	raw, err := EncodeFixedFrame(ctrl, cfg.LinkAddr, cfg.LinkAddrLen)
	if err != nil {
		return err
	}
	_, err = c.sendPrimaryLocked(raw)
	return err
}

func (c *Client) pollClassLocked(class1 bool) (FT12Frame, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	fc := FCRequestClass2
	if class1 {
		fc = FCRequestClass1
	}
	ctrl := MakeCtrlPrimary(false, c.nextFCB(), true, fc)
	raw, err := EncodeFixedFrame(ctrl, cfg.LinkAddr, cfg.LinkAddrLen)
	if err != nil {
		return FT12Frame{}, err
	}
	return c.sendPrimaryLocked(raw)
}

func (c *Client) pollClass(class1 bool) (FT12Frame, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.pollClassLocked(class1)
}

func (c *Client) pollClassIfIdle(class1 bool) (bool, error) {
	if !c.txMu.TryLock() {
		return false, nil
	}
	defer c.txMu.Unlock()
	_, err := c.pollClassLocked(class1)
	return true, err
}

func (c *Client) PollClass1() error {
	_, err := c.pollClass(true)
	return err
}

func (c *Client) PollClass2() error {
	_, err := c.pollClass(false)
	return err
}

func (c *Client) SendASDU(a iec104.ASDU, confirmed bool, broadcast bool) error {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if a.OA == 0 {
		a.OA = cfg.AppParams.OA
	}
	rawASDU, err := iec104.EncodeASDU(a, cfg.AppParams)
	if err != nil {
		return err
	}
	addr := cfg.LinkAddr
	if broadcast {
		addr = BroadcastLinkAddr(cfg.LinkAddrLen)
		confirmed = false
	}
	if !confirmed {
		ctrl := MakeCtrlPrimary(cfg.LinkMode == LinkModeBalanced, false, false, FCUserDataNoReply)
		frame, err := EncodeVarFrame(ctrl, addr, cfg.LinkAddrLen, rawASDU)
		if err != nil {
			return err
		}
		return c.writeRaw(frame)
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	ctrl := MakeCtrlPrimary(cfg.LinkMode == LinkModeBalanced, c.nextFCB(), true, FCUserDataConfirmed)
	frame, err := EncodeVarFrame(ctrl, addr, cfg.LinkAddrLen, rawASDU)
	if err != nil {
		return err
	}
	_, err = c.sendPrimaryLocked(frame)
	if err == nil && cfg.LinkMode == LinkModeUnbalanced {
		// Opportunistically drain Class 1 responses right away when ACD=1
		for i := 0; i < 8; i++ {
			c.mu.RLock()
			acd := c.acdPending
			c.mu.RUnlock()
			if !acd {
				break
			}
			if _, perr := c.pollClassLocked(true); perr != nil {
				break
			}
		}
	}
	return err
}

func (c *Client) GeneralInterrogation(ca uint16, qoi uint8) error {
	if qoi == 0 {
		qoi = 20
	}
	return c.SendASDU(iec104.ASDU{
		TypeID: iec104.C_IC_NA_1, COT: iec104.COTActivation, CA: ca,
		Objects: []iec104.InfoObject{{IOA: 0, Qualifier: qoi}},
	}, true, false)
}

func (c *Client) BroadcastGeneralInterrogation(qoi uint8) error {
	if qoi == 0 {
		qoi = 20
	}
	ca := uint16(0xFFFF)
	if c.cfg.AppParams.SizeCA == 1 {
		ca = 0xFF
	}
	return c.SendASDU(iec104.ASDU{
		TypeID: iec104.C_IC_NA_1, COT: iec104.COTActivation, CA: ca,
		Objects: []iec104.InfoObject{{IOA: 0, Qualifier: qoi}},
	}, false, true)
}

func (c *Client) CounterInterrogation(ca uint16, qcc uint8) error {
	if qcc == 0 {
		qcc = 5
	}
	return c.SendASDU(iec104.ASDU{
		TypeID: iec104.C_CI_NA_1, COT: iec104.COTActivation, CA: ca,
		Objects: []iec104.InfoObject{{IOA: 0, Qualifier: qcc}},
	}, true, false)
}

func (c *Client) ReadPoint(ca uint16, ioa uint32) error {
	return c.SendASDU(iec104.ASDU{
		TypeID: iec104.C_RD_NA_1, COT: iec104.COTRequest, CA: ca,
		Objects: []iec104.InfoObject{{IOA: ioa}},
	}, true, false)
}

func (c *Client) ClockSync(ca uint16) error {
	now := time.Now()
	return c.SendASDU(iec104.ASDU{
		TypeID: iec104.C_CS_NA_1, COT: iec104.COTActivation, CA: ca,
		Objects: []iec104.InfoObject{{IOA: 0, HasTime: true, TimeMs: now.UnixMilli(), TimeText: now.Format("2006-01-02 15:04:05.000")}},
	}, true, false)
}

func (c *Client) TestCommand(ca uint16, tsc uint16) error {
	if tsc == 0 {
		tsc = 0x55AA
	}
	return c.SendASDU(iec104.ASDU{
		TypeID: iec104.C_TS_NA_1, COT: iec104.COTActivation, CA: ca,
		Objects: []iec104.InfoObject{{IOA: 0, UintVal: uint32(tsc)}},
	}, true, false)
}

func (c *Client) DelayAcquisition(ca uint16, delayMs uint16) error {
	return c.SendASDU(iec104.ASDU{
		TypeID: iec104.C_CD_NA_1, COT: iec104.COTActivation, CA: ca,
		Objects: []iec104.InfoObject{{IOA: 0, ElapsedMs: delayMs}},
	}, true, false)
}

func (c *Client) ResetProcess(ca uint16, qrp uint8) error {
	if qrp == 0 {
		qrp = 1
	}
	return c.SendASDU(iec104.ASDU{
		TypeID: iec104.C_RP_NA_1, COT: iec104.COTActivation, CA: ca,
		Objects: []iec104.InfoObject{{IOA: 0, Qualifier: qrp}},
	}, true, false)
}

func (c *Client) SendControl(ca uint16, typeID uint8, obj iec104.InfoObject, deact bool) error {
	cot := uint8(iec104.COTActivation)
	if deact {
		cot = iec104.COTDeactivation
	}
	return c.SendASDU(iec104.ASDU{
		TypeID: typeID, COT: cot, CA: ca,
		Objects: []iec104.InfoObject{obj},
	}, true, false)
}

func (c *Client) SendRawHex(hexStr string) error {
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(hexStr), " ", ""), "0x", "")
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return fmt.Errorf(core.Tr("HEX 解析失败: %w", "Failed to parse HEX: %w"), err)
	}
	return c.writeRaw(raw)
}

func (c *Client) ListFiles(ca uint16) ([]iec104.FileEntry, error) {
	ch := make(chan []iec104.FileEntry, 1)
	c.mu.Lock()
	c.files = nil
	c.fileDirCh = ch
	c.mu.Unlock()
	if err := c.SendASDU(iec104.ASDU{
		TypeID: iec104.F_SC_NA_1, COT: iec104.COTFileTransfer, CA: ca,
		Objects: []iec104.InfoObject{{IOA: 0, NOF: 0, NOS: 0, Qualifier: iec104.SCQDefault}},
	}, true, false); err != nil {
		c.mu.Lock()
		c.fileDirCh = nil
		c.mu.Unlock()
		return nil, err
	}
	select {
	case list := <-ch:
		return list, nil
	case <-time.After(3 * time.Second):
		c.mu.Lock()
		out := append([]iec104.FileEntry(nil), c.files...)
		c.fileDirCh = nil
		c.mu.Unlock()
		return out, nil
	}
}

func (c *Client) DownloadFile(ca uint16, nof uint16) ([]byte, error) {
	st := &fileDLState{active: true, nof: nof, done: make(chan error, 1)}
	c.mu.Lock()
	c.dlState = st
	c.mu.Unlock()
	if err := c.SendASDU(iec104.ASDU{
		TypeID: iec104.F_SC_NA_1, COT: iec104.COTFileTransfer, CA: ca,
		Objects: []iec104.InfoObject{{IOA: 0, NOF: nof, NOS: 0, Qualifier: iec104.SCQRequestFile}},
	}, true, false); err != nil {
		c.mu.Lock()
		c.dlState = nil
		c.mu.Unlock()
		return nil, err
	}
	select {
	case err := <-st.done:
		c.mu.Lock()
		data := append([]byte(nil), st.data...)
		c.dlState = nil
		c.mu.Unlock()
		return data, err
	case <-time.After(5 * time.Second):
		c.mu.Lock()
		c.dlState = nil
		c.mu.Unlock()
		return nil, errors.New(core.Tr("文件下载超时", "File download timed out"))
	}
}

func (c *Client) DeleteFile(ca uint16, nof uint16) error {
	return c.SendASDU(iec104.ASDU{
		TypeID: iec104.F_SC_NA_1, COT: iec104.COTFileTransfer, CA: ca,
		Objects: []iec104.InfoObject{{IOA: 0, NOF: nof, NOS: 0, Qualifier: iec104.SCQDeleteFile}},
	}, true, false)
}

func (c *Client) SetPolls(tasks []PollTask) {
	c.mu.Lock()
	out := make([]PollTask, len(tasks))
	for i, t := range tasks {
		if t.ID == "" {
			t.ID = fmt.Sprintf("p-%d", i+1)
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 2000
		}
		out[i] = t
	}
	c.polls = out
	c.mu.Unlock()
	c.emitPolls()
}

func (c *Client) stepPolls(now time.Time) {
	c.mu.Lock()
	var due []int
	for i := range c.polls {
		if c.polls[i].Enabled && now.Sub(c.polls[i].lastRun) >= time.Duration(c.polls[i].IntervalMs)*time.Millisecond {
			c.polls[i].lastRun = now
			due = append(due, i)
		}
	}
	c.mu.Unlock()
	if len(due) == 0 {
		return
	}
	for _, idx := range due {
		c.mu.RLock()
		if idx >= len(c.polls) {
			c.mu.RUnlock()
			continue
		}
		t := c.polls[idx]
		c.mu.RUnlock()
		t0 := time.Now()
		var err error
		switch t.Kind {
		case "ci":
			err = c.CounterInterrogation(t.CA, 5)
		case "read":
			err = c.ReadPoint(t.CA, t.IOA)
		case "clock":
			err = c.ClockSync(t.CA)
		case "test104":
			err = c.TestCommand(t.CA, 0x55AA)
		case "class1":
			err = c.PollClass1()
		case "class2":
			err = c.PollClass2()
		default:
			err = c.GeneralInterrogation(t.CA, t.QOI)
		}
		lat := time.Since(t0).Milliseconds()
		c.mu.Lock()
		if idx < len(c.polls) {
			c.polls[idx].UpdatedAt = time.Now().Format("15:04:05")
			c.polls[idx].LatencyMs = lat
			if err != nil {
				c.polls[idx].LastError = err.Error()
				c.polls[idx].ErrCount++
			} else {
				c.polls[idx].LastError = ""
				c.polls[idx].LastValue = core.Tr("已下发", "Sent")
				c.polls[idx].OkCount++
			}
		}
		c.mu.Unlock()
		c.emitPolls()
	}
}

func (c *Client) handleASDU(raw []byte) {
	c.mu.RLock()
	ap := c.cfg.AppParams
	c.mu.RUnlock()
	a, err := iec104.DecodeASDU(raw, ap)
	if err != nil {
		return
	}
	now := time.Now().Format("15:04:05")
	switch a.TypeID {
	case iec104.M_EI_NA_1:
		var coi uint8
		if len(a.Objects) > 0 {
			coi = a.Objects[0].Qualifier
		}
		c.addEvent(fmt.Sprintf(core.Tr("%s 初始化结束 (CA=%d, COI=%d)", "%s End of initialization (CA=%d, COI=%d)"), now, a.CA, coi))
	case iec104.F_DR_TA_1:
		if len(a.Objects) > 0 {
			o := a.Objects[0]
			c.mu.Lock()
			if o.NOF > 0 {
				c.files = append(c.files, iec104.FileEntry{
					NOF: o.NOF, FileName: fmt.Sprintf("NOF_%d", o.NOF), Size: o.FileLen, ModifiedAt: o.TimeText,
				})
			}
			if (o.Qualifier&iec104.SOFFA) != 0 && c.fileDirCh != nil {
				ch := c.fileDirCh
				c.fileDirCh = nil
				list := append([]iec104.FileEntry(nil), c.files...)
				c.mu.Unlock()
				select {
				case ch <- list:
				default:
				}
				return
			}
			c.mu.Unlock()
		}
	case iec104.F_FR_NA_1:
		if len(a.Objects) > 0 && a.Negative {
			c.finishDL(fmt.Errorf(core.Tr("文件 NOF=%d 不可用", "File NOF=%d unavailable"), a.Objects[0].NOF))
		}
	case iec104.F_SG_NA_1:
		if len(a.Objects) > 0 {
			c.mu.Lock()
			if c.dlState != nil && c.dlState.active && c.dlState.nof == a.Objects[0].NOF {
				c.dlState.data = append(c.dlState.data, a.Objects[0].SegData...)
			}
			c.mu.Unlock()
		}
	case iec104.F_LS_NA_1:
		if len(a.Objects) > 0 && (a.Objects[0].Qualifier == iec104.LSQFileWithoutDeact || a.Objects[0].Qualifier == iec104.LSQFileWithDeact) {
			c.finishDL(nil)
		}
	case iec104.C_SC_NA_1, iec104.C_DC_NA_1, iec104.C_RC_NA_1,
		iec104.C_SE_NA_1, iec104.C_SE_NB_1, iec104.C_SE_NC_1, iec104.C_BO_NA_1,
		iec104.C_IC_NA_1, iec104.C_CI_NA_1, iec104.C_CS_NA_1, iec104.C_TS_NA_1, iec104.C_CD_NA_1, iec104.C_RP_NA_1:
		neg := ""
		if a.Negative {
			neg = core.Tr(" [否定]", " [NEG]")
		}
		c.addEvent(fmt.Sprintf("%s %s%s CA=%d COT=%s", now, a.TypeName, neg, a.CA, a.COTName))
	default:
		c.mu.Lock()
		for _, o := range a.Objects {
			k := fmt.Sprintf("%d:%d", a.CA, o.IOA)
			c.points[k] = PointRecord{
				Key: k, CA: a.CA, IOA: o.IOA, TypeID: a.TypeID, TypeName: a.TypeName,
				Value: briefObjectVal(a.TypeID, o), Quality: o.Quality, TimeText: o.TimeText,
				COT: a.COT, UpdatedAt: now,
			}
		}
		c.mu.Unlock()
		if a.COT == iec104.COTSpontaneous {
			c.addEvent(fmt.Sprintf(core.Tr("%s 突发上报 %s CA=%d (%d项)", "%s Spontaneous %s CA=%d (%d items)"), now, a.TypeName, a.CA, len(a.Objects)))
		}
	}
	c.emitData(false)
}

func (c *Client) finishDL(err error) {
	c.mu.Lock()
	st := c.dlState
	c.mu.Unlock()
	if st != nil {
		select {
		case st.done <- err:
		default:
		}
	}
}

func (c *Client) addEvent(msg string) {
	c.totalEvents.Add(1)
	c.mu.Lock()
	c.events = append([]string{msg}, c.events...)
	if len(c.events) > 200 {
		c.events = c.events[:200]
	}
	c.mu.Unlock()
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	pts := make([]PointRecord, 0, len(c.points))
	for _, p := range c.points {
		pts = append(pts, p)
	}
	sort.Slice(pts, func(i, j int) bool {
		if pts[i].CA != pts[j].CA {
			return pts[i].CA < pts[j].CA
		}
		return pts[i].IOA < pts[j].IOA
	})
	evs := append([]string(nil), c.events...)
	files := append([]iec104.FileEntry(nil), c.files...)
	polls := append([]PollTask(nil), c.polls...)
	st := map[string]any{
		"state":       c.linkState,
		"connected":   c.running,
		"linkReady":   c.linkReady,
		"portName":    c.cfg.PortName,
		"acdPending":  c.acdPending,
		"lastError":   c.lastError,
		"totalTx":     c.totalTx.Load(),
		"totalRx":     c.totalRx.Load(),
		"totalErr":    c.totalErr.Load(),
		"totalEvents": c.totalEvents.Load(),
	}
	cfg := c.cfg
	c.mu.RUnlock()
	return map[string]any{
		"config": cfg,
		"status": st,
		"points": pts,
		"events": evs,
		"files":  files,
		"polls":  polls,
	}
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.mu.RLock()
		st := map[string]any{
			"state":       c.linkState,
			"connected":   c.running,
			"linkReady":   c.linkReady,
			"portName":    c.cfg.PortName,
			"acdPending":  c.acdPending,
			"lastError":   c.lastError,
			"totalTx":     c.totalTx.Load(),
			"totalRx":     c.totalRx.Load(),
			"totalErr":    c.totalErr.Load(),
			"totalEvents": c.totalEvents.Load(),
		}
		c.mu.RUnlock()
		c.host.Emit("iec101:client_status", st)
	}
}

func (c *Client) emitData(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-c.lastEmitAt.Load() < 200 {
		return
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("iec101:client_data", c.SnapshotMap())
}

func (c *Client) emitPolls() {
	if c.host == nil {
		return
	}
	c.mu.RLock()
	out := append([]PollTask(nil), c.polls...)
	c.mu.RUnlock()
	c.host.Emit("iec101:polls", out)
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      c.cfg.PortName,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}
