package osdp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// PollTask defines a periodic OSDP command polled by the CP client.
type PollTask struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	Kind          string `json:"kind"` // "poll" | "lstat" | "istat" | "ostat" | "rstat" | "id" | "cap"
	IntervalMs    int    `json:"intervalMs"`
	LastValue     string `json:"lastValue"`
	LastError     string `json:"lastError"`
	UpdatedAt     string `json:"updatedAt"`
	OkCount       uint64 `json:"okCount"`
	ErrCount      uint64 `json:"errCount"`
	LastLatencyMs int64  `json:"lastLatencyMs"`
	lastRun       time.Time
}

type pendingReply struct {
	done chan Packet
}

// Client implements a pure-serial SIA OSDP v2.2 Control Panel (CP / ACU).
type Client struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu            sync.RWMutex
	cfg           ClientConfig
	running       bool
	port          io.ReadWriteCloser
	stopCh        chan struct{}
	wg            sync.WaitGroup
	writeMu       sync.Mutex
	txMu          sync.Mutex
	inFlightMu    sync.Mutex
	pending       *pendingReply
	seq           uint8 // 0 on first/reset, then 1..3
	sc            SecureChannel
	state         string // "stopped" | "connected" | "error"
	lastError     string
	lastPDID      *PDIDConfig
	lastPDCAP     []PDCapEntry
	events        []ClientEvent
	polls         []PollTask
	lastEmitAt    atomic.Int64
	totalTx       atomic.Uint64
	totalRx       atomic.Uint64
	totalErr      atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		openStream: core.OpenSerial,
		cfg:        DefaultClientConfig(),
		state:      "stopped",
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
		return errors.New(core.Tr("OSDP CP 客户端已在运行", "OSDP CP client is already running"))
	}
	openFn := c.openStream
	c.mu.Unlock()

	p, err := openFn(cfg.SerialConfig)
	if err != nil {
		c.mu.Lock()
		c.state = "error"
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", err.Error(), true)
		c.emitStatus()
		return err
	}

	c.mu.Lock()
	c.cfg = cfg
	c.port = p
	c.running = true
	c.state = "connected"
	c.lastError = ""
	c.seq = 0
	c.sc.ResetSession()
	clear(c.sc.SCBK[:])
	if cfg.SCBKHex != "" {
		if k, kerr := ParseKey16Hex(cfg.SCBKHex); kerr == nil {
			c.sc.SCBK = k
		}
	}
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.wg.Add(2)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("OSDP CP 串口已打开: %s (%s, 目标 PD=%d)", "OSDP CP serial opened: %s (%s, target PD=%d)"),
		cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.PDAddress), false)
	c.emitStatus()

	go c.readLoop(p, stopCh)
	go c.pollLoop(stopCh)

	if cfg.AutoSC {
		go func() {
			if err := c.EstablishSC(cfg.UseSCBKD, cfg.SCBKHex); err != nil {
				c.logSys("ERROR", core.Tr("自动建立安全信道失败: ", "Auto Secure Channel failed: ")+err.Error(), true)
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
	c.state = "stopped"
	stopCh := c.stopCh
	p := c.port
	c.port = nil
	c.sc.ResetSession()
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
	c.logSys("STOP", core.Tr("OSDP CP 客户端已停止", "OSDP CP client stopped"), false)
	c.emitStatus()
	return nil
}

func (c *Client) readLoop(p io.ReadWriteCloser, stopCh <-chan struct{}) {
	defer c.wg.Done()
	sr := core.NewSerialFrameReader(p)
	defer sr.Close()

	for {
		raw, err := sr.ReadFrame(stopCh, 0, ExtractFrame)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		if len(raw) == 0 {
			continue
		}
		c.handleIncoming(raw)
	}
}

func (c *Client) handleIncoming(raw []byte) {
	c.totalRx.Add(1)
	c.mu.RLock()
	redact := c.cfg.RedactCardData
	c.mu.RUnlock()

	pkt, err := DecodePacket(raw)
	if err != nil {
		c.totalErr.Add(1)
		desc := DescribePacketFields(raw, nil, false, redact)
		c.logFrame(core.DirRX, desc)
		return
	}
	if !pkt.IsReply {
		return
	}

	c.mu.Lock()
	scActive := c.sc.Active
	scDecrypted := false
	plainPayload := pkt.Payload
	if scActive && pkt.HasSCB && pkt.SCBType >= SCS15 && pkt.SCBType <= SCS18 {
		pt, uerr := c.sc.UnwrapPacket(pkt)
		if uerr != nil {
			c.totalErr.Add(1)
			c.sc.ResetSession()
			c.mu.Unlock()
			desc := DescribePacketFields(raw, nil, false, redact)
			desc.IsError = true
			desc.Summary = core.Tr("[SC 验签/解密失败] ", "[SC Auth/Decrypt Failed] ") + desc.Summary
			c.logFrame(core.DirRX, desc)
			c.recordEvent("SC", desc.Summary, uerr.Error())
			c.emitData(true)
			return
		}
		plainPayload = pt
		scDecrypted = true
		pkt.Payload = pt
	}
	c.mu.Unlock()

	desc := DescribePacketFields(raw, plainPayload, scDecrypted, redact)
	c.logFrame(core.DirRX, desc)
	c.processReplyEvent(pkt, desc)

	c.inFlightMu.Lock()
	pr := c.pending
	c.pending = nil
	c.inFlightMu.Unlock()
	if pr != nil {
		select {
		case pr.done <- pkt:
		default:
		}
	}
}

func (c *Client) processReplyEvent(p Packet, desc DescribeResult) {
	switch p.MsgID {
	case ReplyPDID:
		if id, err := DecodePDIDPayload(p.Payload); err == nil {
			c.mu.Lock()
			cp := id
			c.lastPDID = &cp
			c.mu.Unlock()
			c.recordEvent("PDID", desc.Summary, fmt.Sprintf("OUI=0x%06X Model=%d Ver=%d SN=0x%08X", id.VendorCode, id.Model, id.Version, id.SerialNumber))
		}
	case ReplyPDCAP:
		if caps, err := DecodePDCAPPayload(p.Payload); err == nil {
			c.mu.Lock()
			c.lastPDCAP = caps
			c.mu.Unlock()
			c.recordEvent("PDCAP", desc.Summary, fmt.Sprintf("%d capabilities", len(caps)))
		}
	case ReplyRAW:
		c.recordEvent("RAW", desc.Summary, "")
	case ReplyFMT:
		c.recordEvent("FMT", desc.Summary, "")
	case ReplyKEYPAD:
		c.recordEvent("KEYPAD", desc.Summary, "")
	case ReplyLSTATR, ReplyISTATR, ReplyOSTATR, ReplyRSTATR:
		c.recordEvent(ReplyName(p.MsgID), desc.Summary, core.FormatHexBytes(p.Payload))
	case ReplyCOM:
		if len(p.Payload) == 5 {
			newAddr := p.Payload[0]
			newBaud := binary.LittleEndian.Uint32(p.Payload[1:5])
			c.mu.Lock()
			c.cfg.PDAddress = newAddr
			c.mu.Unlock()
			c.recordEvent("COM", desc.Summary, fmt.Sprintf("addr=%d baud=%d", newAddr, newBaud))
		}
	case ReplyNAK:
		if len(p.Payload) >= 1 {
			c.recordEvent("NAK", NAKReason(p.Payload[0]), desc.Summary)
		}
	case ReplyBUSY:
		c.recordEvent("BUSY", core.Tr("PD 设备忙 (SQN=0)", "PD busy (SQN=0)"), "")
	}
	c.emitData(false)
}

func (c *Client) pollLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	tk := time.NewTicker(100 * time.Millisecond)
	defer tk.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-tk.C:
			c.mu.RLock()
			if !c.running {
				c.mu.RUnlock()
				return
			}
			if c.sc.Step > 0 && !c.sc.Active {
				c.mu.RUnlock()
				continue
			}
			var due []int
			for i := range c.polls {
				if !c.polls[i].Enabled {
					continue
				}
				iv := c.polls[i].IntervalMs
				if iv < 200 {
					iv = 200
				}
				if c.polls[i].lastRun.IsZero() || now.Sub(c.polls[i].lastRun) >= time.Duration(iv)*time.Millisecond {
					due = append(due, i)
				}
			}
			c.mu.RUnlock()

			changed := false
			for _, idx := range due {
				c.mu.Lock()
				if idx >= len(c.polls) || !c.polls[idx].Enabled {
					c.mu.Unlock()
					continue
				}
				task := c.polls[idx]
				c.polls[idx].lastRun = now
				c.mu.Unlock()

				t0 := time.Now()
				var err error
				var val string
				switch task.Kind {
				case "lstat":
					val, err = c.runPollSummary(CmdLSTAT, nil, false)
				case "istat":
					val, err = c.runPollSummary(CmdISTAT, nil, false)
				case "ostat":
					val, err = c.runPollSummary(CmdOSTAT, nil, false)
				case "rstat":
					val, err = c.runPollSummary(CmdRSTAT, nil, false)
				case "id":
					val, err = c.runPollSummary(CmdID, []byte{0x00}, false)
				case "cap":
					val, err = c.runPollSummary(CmdCAP, []byte{0x00}, false)
				default:
					val, err = c.runPollSummary(CmdPoll, nil, false)
				}
				lat := time.Since(t0).Milliseconds()
				c.mu.Lock()
				if idx < len(c.polls) && c.polls[idx].ID == task.ID {
					c.polls[idx].UpdatedAt = time.Now().Format("15:04:05")
					c.polls[idx].LastLatencyMs = lat
					if err != nil {
						c.polls[idx].ErrCount++
						c.polls[idx].LastError = err.Error()
					} else {
						c.polls[idx].OkCount++
						c.polls[idx].LastValue = val
						c.polls[idx].LastError = ""
					}
					changed = true
				}
				c.mu.Unlock()
			}
			if changed {
				c.emitPolls()
			}
		}
	}
}

func (c *Client) runPollSummary(cmdID byte, data []byte, broadcast bool) (string, error) {
	rep, err := c.transact(cmdID, data, broadcast, 0, nil, false)
	if err != nil {
		return "", err
	}
	if rep.MsgID == ReplyNAK && len(rep.Payload) >= 1 {
		return "", errors.New(NAKReason(rep.Payload[0]))
	}
	return fmt.Sprintf("%s (%dB)", ReplyName(rep.MsgID), len(rep.Payload)), nil
}

func (c *Client) nextSeqLocked() byte {
	// Per OSDP v2.2: first message after open/reset uses SQN=0, then cycles 1..3.
	if c.seq == 0 {
		c.seq = 1
		return 0
	}
	cur := c.seq
	c.seq++
	if c.seq > 3 {
		c.seq = 1
	}
	return cur
}

func (c *Client) transact(cmdID byte, data []byte, broadcast bool, scbType byte, scbData []byte, plainOnly bool) (Packet, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()

	c.mu.Lock()
	if !c.running || c.port == nil {
		c.mu.Unlock()
		return Packet{}, errors.New(core.Tr("OSDP CP 客户端未连接", "OSDP CP client is not connected"))
	}
	cfg := c.cfg
	addr := cfg.PDAddress
	if broadcast {
		addr = AddrBroadcast
	}
	sqn := c.nextSeqLocked()
	var wire []byte
	var err error
	encryptedLog := false
	if scbType != 0 || plainOnly || !c.sc.Active || broadcast {
		wire, err = EncodePacket(cfg.IncludeMarkByte, false, addr, sqn, cfg.UseCRC, scbType, scbData, cmdID, data)
	} else {
		wire, err = c.sc.WrapPacket(cfg.IncludeMarkByte, false, addr, sqn, cfg.UseCRC, cmdID, data)
		encryptedLog = true
	}
	p := c.port
	stopCh := c.stopCh
	c.mu.Unlock()
	if err != nil {
		return Packet{}, err
	}

	pr := &pendingReply{done: make(chan Packet, 1)}
	c.inFlightMu.Lock()
	c.pending = pr
	c.inFlightMu.Unlock()
	defer func() {
		c.inFlightMu.Lock()
		if c.pending == pr {
			c.pending = nil
		}
		c.inFlightMu.Unlock()
	}()

	c.writeMu.Lock()
	_, err = p.Write(wire)
	c.writeMu.Unlock()
	if err != nil {
		c.totalErr.Add(1)
		return Packet{}, err
	}
	c.totalTx.Add(1)
	desc := DescribePacketFields(wire, data, encryptedLog, cfg.RedactCardData)
	c.logFrame(core.DirTX, desc)

	to := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if to < 100*time.Millisecond {
		to = 1000 * time.Millisecond
	}
	timer := time.NewTimer(to)
	defer timer.Stop()
	select {
	case rep, ok := <-pr.done:
		if !ok {
			return Packet{}, errors.New(core.Tr("已停止", "Stopped"))
		}
		return rep, nil
	case <-stopCh:
		return Packet{}, errors.New(core.Tr("已停止", "Stopped"))
	case <-timer.C:
		c.totalErr.Add(1)
		return Packet{}, fmt.Errorf(core.Tr("等待 %s 应答超时", "Timed out waiting for reply to %s"), CmdName(cmdID))
	}
}

// --- High-level CP commands ---

func (c *Client) EstablishSC(useSCBKD bool, scbkHex string) error {
	var scbk [16]byte
	if !useSCBKD {
		if scbkHex == "" {
			c.mu.RLock()
			scbkHex = c.cfg.SCBKHex
			c.mu.RUnlock()
		}
		k, err := ParseKey16Hex(scbkHex)
		if err != nil {
			return err
		}
		if !IsUsableSCBK(k) {
			return errors.New(core.Tr("自定义 SCBK 不能为全 0 或默认 SCBK-D", "Custom SCBK cannot be all-zero or SCBK-D"))
		}
		scbk = k
	}

	c.mu.Lock()
	rndA := c.sc.CPBeginCHLNG(useSCBKD, scbk, nil)
	c.cfg.UseSCBKD = useSCBKD
	if !useSCBKD {
		c.cfg.SCBKHex = FormatKey16Hex(scbk)
	}
	c.mu.Unlock()

	keyFlag := byte(1)
	if useSCBKD {
		keyFlag = 0
	}
	// Step 1: CHLNG (SCS_11)
	rep1, err := c.transact(CmdCHLNG, rndA, false, SCS11, []byte{keyFlag}, true)
	if err != nil {
		return err
	}
	if rep1.MsgID == ReplyNAK && len(rep1.Payload) >= 1 {
		c.mu.Lock()
		c.sc.ResetSession()
		c.mu.Unlock()
		return fmt.Errorf("CHLNG rejected: %s", NAKReason(rep1.Payload[0]))
	}
	if rep1.MsgID != ReplyCCRYPT {
		return fmt.Errorf("expected CCRYPT (0x76), got %s (0x%02X)", ReplyName(rep1.MsgID), rep1.MsgID)
	}

	// Step 2: verify CCRYPT & compute SCRYPT
	c.mu.Lock()
	scrypt, err := c.sc.CPHandleCCRYPT(rep1.Payload)
	c.mu.Unlock()
	if err != nil {
		return err
	}

	// Step 3: SCRYPT (SCS_13)
	rep2, err := c.transact(CmdSCRYPT, scrypt, false, SCS13, []byte{keyFlag}, true)
	if err != nil {
		return err
	}
	if rep2.MsgID == ReplyNAK && len(rep2.Payload) >= 1 {
		c.mu.Lock()
		c.sc.ResetSession()
		c.mu.Unlock()
		return fmt.Errorf("SCRYPT rejected: %s", NAKReason(rep2.Payload[0]))
	}
	if rep2.MsgID != ReplyRMAC_I {
		return fmt.Errorf("expected RMAC_I (0x78), got %s (0x%02X)", ReplyName(rep2.MsgID), rep2.MsgID)
	}

	// Step 4: verify RMAC_I & activate SC
	c.mu.Lock()
	err = c.sc.CPHandleRMACI(rep2.Payload)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	modeStr := core.Tr("SCBK 自定义密钥", "custom SCBK")
	if useSCBKD {
		modeStr = "SCBK-D"
	}
	msg := fmt.Sprintf(core.Tr("安全信道已建立 (%s)", "Secure Channel established (%s)"), modeStr)
	c.logSys("SC_ACTIVE", msg, false)
	c.recordEvent("SC", msg, "")
	c.emitStatus()
	c.emitData(true)
	return nil
}

func (c *Client) ResetSC() {
	c.mu.Lock()
	c.sc.ResetSession()
	c.seq = 0
	c.mu.Unlock()
	c.logSys("SC_RESET", core.Tr("CP 安全信道已复位", "CP Secure Channel reset"), false)
	c.emitStatus()
}

func (c *Client) SendCommand(cmdID byte, data []byte, broadcast bool) (Packet, error) {
	rep, err := c.transact(cmdID, data, broadcast, 0, nil, false)
	if err != nil {
		return rep, err
	}
	if rep.MsgID == ReplyNAK && len(rep.Payload) >= 1 {
		return rep, fmt.Errorf("NAK %s", NAKReason(rep.Payload[0]))
	}
	return rep, nil
}

func (c *Client) SendKeyset(newKeyHex string) error {
	c.mu.RLock()
	active := c.sc.Active
	c.mu.RUnlock()
	if !active {
		return errors.New(core.Tr("KEYSET 必须在安全信道激活后发送", "KEYSET requires an active Secure Channel"))
	}
	k, err := ParseKey16Hex(newKeyHex)
	if err != nil {
		return err
	}
	if !IsUsableSCBK(k) {
		return errors.New(core.Tr("新 SCBK 不能为全 0 或 SCBK-D", "New SCBK cannot be all-zero or SCBK-D"))
	}
	payload := make([]byte, 18)
	payload[0] = 0x01 // SCBK
	payload[1] = 16
	copy(payload[2:], k[:])
	rep, err := c.transact(CmdKEYSET, payload, false, 0, nil, false)
	if err != nil {
		return err
	}
	if rep.MsgID == ReplyNAK && len(rep.Payload) >= 1 {
		return fmt.Errorf("KEYSET rejected: %s", NAKReason(rep.Payload[0]))
	}
	c.mu.Lock()
	c.sc.SCBK = k
	c.cfg.SCBKHex = FormatKey16Hex(k)
	c.cfg.UseSCBKD = false
	c.mu.Unlock()
	c.logSys("KEYSET", core.Tr("KEYSET 已确认，CP 已保存新 SCBK（密钥已脱敏）", "KEYSET acknowledged; CP stored new SCBK (key redacted)"), false)
	c.recordEvent("SC", core.Tr("KEYSET 成功更新 SCBK", "KEYSET updated SCBK"), "")
	c.emitData(true)
	return nil
}

func (c *Client) SendRawHex(hexStr string) error {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("原始帧 HEX 不能为空", "Raw frame HEX cannot be empty"))
	}
	c.mu.RLock()
	p := c.port
	running := c.running
	redact := c.cfg.RedactCardData
	c.mu.RUnlock()
	if !running || p == nil {
		return errors.New(core.Tr("OSDP CP 客户端未连接", "OSDP CP client is not connected"))
	}
	c.writeMu.Lock()
	_, err = p.Write(raw)
	c.writeMu.Unlock()
	if err != nil {
		return err
	}
	c.totalTx.Add(1)
	desc := DescribePacketFields(raw, nil, false, redact)
	c.logFrame(core.DirTX, desc)
	return nil
}

func (c *Client) SetPolls(tasks []PollTask) {
	c.mu.Lock()
	out := make([]PollTask, len(tasks))
	for i, t := range tasks {
		if t.ID == "" {
			t.ID = fmt.Sprintf("p-%d", i+1)
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 1000
		}
		out[i] = t
	}
	c.polls = out
	c.mu.Unlock()
	c.emitPolls()
}

func (c *Client) ClearEvents() {
	c.mu.Lock()
	c.events = nil
	c.mu.Unlock()
	c.emitData(true)
}

func (c *Client) recordEvent(kind, summary, detail string) {
	ev := ClientEvent{
		Time:    time.Now().Format("15:04:05.000"),
		Kind:    kind,
		Summary: summary,
		Detail:  detail,
	}
	c.mu.Lock()
	c.events = append([]ClientEvent{ev}, c.events...)
	if len(c.events) > 200 {
		c.events = c.events[:200]
	}
	c.mu.Unlock()
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	var pdid *PDIDConfig
	if c.lastPDID != nil {
		cp := *c.lastPDID
		pdid = &cp
	}
	caps := append([]PDCapEntry(nil), c.lastPDCAP...)
	evs := append([]ClientEvent(nil), c.events...)
	polls := append([]PollTask(nil), c.polls...)
	st := map[string]any{
		"state":       c.state,
		"connected":   c.running,
		"portName":    c.cfg.PortName,
		"pdAddress":   c.cfg.PDAddress,
		"scActive":    c.sc.Active,
		"scUseScbkd":  c.sc.UseSCBKD,
		"lastError":   c.lastError,
		"totalTx":     c.totalTx.Load(),
		"totalRx":     c.totalRx.Load(),
		"totalErr":    c.totalErr.Load(),
	}
	c.mu.RUnlock()
	return map[string]any{
		"config": cfg,
		"status": st,
		"pdid":   pdid,
		"pdcap":  caps,
		"events": evs,
		"polls":  polls,
	}
}

func (c *Client) emitStatus() {
	if c.host == nil {
		return
	}
	s := c.SnapshotMap()
	c.host.Emit("osdp:client_status", s["status"])
}

func (c *Client) emitData(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-c.lastEmitAt.Load() < 120 {
		return
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("osdp:client_data", c.SnapshotMap())
}

func (c *Client) emitPolls() {
	if c.host == nil {
		return
	}
	c.mu.RLock()
	polls := append([]PollTask(nil), c.polls...)
	c.mu.RUnlock()
	c.host.Emit("osdp:polls", polls)
}

func (c *Client) logFrame(dir core.Direction, d DescribeResult) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      c.cfg.PortName,
		FC:        d.FC,
		Summary:   d.Summary,
		RawHex:    d.RawHex,
		Fields:    d.Fields,
		IsError:   d.IsError,
	})
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		Peer:      c.cfg.PortName,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}
