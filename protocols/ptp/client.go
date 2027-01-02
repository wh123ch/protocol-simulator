package ptp

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const maxMeasurementHistory = 100

type syncKey struct {
	source string
	seqID  uint16
}

type syncSample struct {
	t1         Timestamp
	t2         Timestamp
	corrSync   int64
	corrFup    int64
	seqID      uint16
	masterID   string
	twoStep    bool
	domain     uint8
	receivedAt time.Time
}

type pendingDelayReq struct {
	t3     Timestamp
	respCh chan delayRespEvent
}

type delayRespEvent struct {
	msg Message
	rx  Timestamp
}

type pendingPdelayReq struct {
	t1       Timestamp
	t2       Timestamp
	t3       Timestamp
	t4       Timestamp
	corrResp int64
	corrFup  int64
	twoStep  bool
	gotResp  bool
	gotFup   bool
	doneCh   chan struct{}
}

type masterEntry struct {
	ds  BMCADataset
	rec MasterRecord
}

type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	eventConn   *net.UDPConn
	generalConn *net.UDPConn
	stopCh      chan struct{}
	wg          sync.WaitGroup

	pollStopCh  chan struct{}
	pollWg      sync.WaitGroup
	pollRunning bool

	pendingSync   map[syncKey]syncSample
	pendingFup    map[syncKey]Message
	lastSync      *syncSample
	pendingDelay  map[uint16]*pendingDelayReq
	pendingPdelay map[uint16]*pendingPdelayReq
	pendingPdfup  map[uint16]Message
	lastLinkDelay int64
	hasLinkDelay  bool
	masters       map[string]*masterEntry

	latest    *MeasurementRecord
	history   []MeasurementRecord
	lastError string

	nextSeq        atomic.Uint32
	measSeq        atomic.Uint64
	totalTx        atomic.Uint64
	totalRx        atomic.Uint64
	totalErr       atomic.Uint64
	domainMismatch atomic.Uint64
	rxLogSeq       atomic.Uint64
	txLogSeq       atomic.Uint64
	lastEmitAt     atomic.Int64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:          host,
		cfg:           DefaultClientConfig(),
		pendingSync:   make(map[syncKey]syncSample),
		pendingFup:    make(map[syncKey]Message),
		pendingDelay:  make(map[uint16]*pendingDelayReq),
		pendingPdelay: make(map[uint16]*pendingPdelayReq),
		pendingPdfup:  make(map[uint16]Message),
		masters:       make(map[string]*masterEntry),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) myPortIdentity(cfg ClientConfig) PortIdentity {
	cid, err := ParseClockIdentity(cfg.ClockIdentity)
	if err != nil {
		cid, _ = ParseClockIdentity(DefaultClientClockID)
	}
	return PortIdentity{ClockID: cid, PortNumber: cfg.PortNumber}
}

func (c *Client) clientNow(offsetNs int64) time.Time {
	return time.Now().UTC().Add(time.Duration(offsetNs))
}

func bindAdjacentUDPPair(localHost string) (evConn, genConn *net.UDPConn, err error) {
	ip := net.ParseIP(strings.TrimSpace(localHost))
	if ip == nil {
		ip = net.IPv4(127, 0, 0, 1)
	}
	for i := 0; i < 64; i++ {
		c1, e1 := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: 0})
		if e1 != nil {
			return nil, nil, e1
		}
		p1 := c1.LocalAddr().(*net.UDPAddr).Port
		if p1 >= 65535 {
			_ = c1.Close()
			continue
		}
		c2, e2 := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: p1 + 1})
		if e2 != nil {
			_ = c1.Close()
			continue
		}
		return c1, c2, nil
	}
	return nil, nil, errors.New(core.Tr("无法分配相邻空闲 UDP Event/General 端口对", "Failed to allocate adjacent free UDP Event/General port pair"))
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("PTP 客户端已在运行", "PTP client is already running"))
	}
	c.mu.Unlock()

	var (
		evConn, genConn *net.UDPConn
		err             error
	)

	if cfg.MulticastEnabled {
		var ifi *net.Interface
		if cfg.MulticastInterface != "" {
			ifi, err = net.InterfaceByName(cfg.MulticastInterface)
			if err != nil {
				return fmt.Errorf(core.Tr("未找到组播网卡 %s: %w", "Multicast interface %s not found: %w"), cfg.MulticastInterface, err)
			}
		}
		mcEv, rerr := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.MulticastAddr, strconv.Itoa(cfg.EventPort)))
		if rerr != nil {
			return rerr
		}
		mcGen, rerr := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.MulticastAddr, strconv.Itoa(cfg.GeneralPort)))
		if rerr != nil {
			return rerr
		}
		evConn, err = net.ListenMulticastUDP("udp4", ifi, mcEv)
		if err != nil {
			msg := fmt.Sprintf(core.Tr("加入 PTP 组播 %s 失败: %v（回环请关闭 multicastEnabled）",
				"Failed to join PTP multicast %s: %v (disable multicastEnabled for loopback)"), mcEv.String(), err)
			c.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
		genConn, err = net.ListenMulticastUDP("udp4", ifi, mcGen)
		if err != nil {
			_ = evConn.Close()
			msg := fmt.Sprintf(core.Tr("加入 PTP 组播 %s 失败: %v", "Failed to join PTP multicast %s: %v"), mcGen.String(), err)
			c.logSys("ERROR", msg, true)
			return errors.New(msg)
		}
	} else if cfg.LocalEventPort > 0 {
		evLocal, rerr := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.LocalHost, strconv.Itoa(cfg.LocalEventPort)))
		if rerr != nil {
			return rerr
		}
		genLocal, rerr := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.LocalHost, strconv.Itoa(cfg.LocalGeneralPort)))
		if rerr != nil {
			return rerr
		}
		evConn, err = net.ListenUDP("udp4", evLocal)
		if err != nil {
			c.logSys("ERROR", fmt.Sprintf(core.Tr("PTP 客户端绑定本地 Event 端口失败: %v", "PTP client failed to bind local Event port: %v"), err), true)
			return err
		}
		genConn, err = net.ListenUDP("udp4", genLocal)
		if err != nil {
			_ = evConn.Close()
			c.logSys("ERROR", fmt.Sprintf(core.Tr("PTP 客户端绑定本地 General 端口失败: %v", "PTP client failed to bind local General port: %v"), err), true)
			return err
		}
	} else {
		evConn, genConn, err = bindAdjacentUDPPair(cfg.LocalHost)
		if err != nil {
			c.logSys("ERROR", err.Error(), true)
			return err
		}
	}

	c.mu.Lock()
	c.cfg = cfg
	c.eventConn = evConn
	c.generalConn = genConn
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.running = true
	c.lastError = ""
	c.pendingSync = make(map[syncKey]syncSample)
	c.pendingFup = make(map[syncKey]Message)
	c.pendingDelay = make(map[uint16]*pendingDelayReq)
	c.pendingPdelay = make(map[uint16]*pendingPdelayReq)
	c.pendingPdfup = make(map[uint16]Message)
	c.lastSync = nil
	c.hasLinkDelay = false
	c.lastLinkDelay = 0
	c.wg.Add(2)
	c.mu.Unlock()

	go c.readLoop(evConn, stopCh)
	go c.readLoop(genConn, stopCh)

	c.logSys("CONNECT", fmt.Sprintf(core.Tr(
		"PTP 从钟就绪: 目标 udp://%s:%d/%d, 本地=%s/%d (dom=%d, mode=%s, mcast=%v, 软件时间戳)",
		"PTP slave ready: target udp://%s:%d/%d, local=%s/%d (dom=%d, mode=%s, mcast=%v, software timestamps)",
	), cfg.Host, cfg.EventPort, cfg.GeneralPort, evConn.LocalAddr().String(), genConn.LocalAddr().(*net.UDPAddr).Port, cfg.DomainNumber, strings.ToUpper(cfg.DelayMode), cfg.MulticastEnabled), false)

	if cfg.PollEnabled {
		c.startPoll(cfg.PollIntervalMs)
	}
	c.emitStatus(true)
	return nil
}

func (c *Client) Stop() error {
	c.stopPoll()

	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	evConn := c.eventConn
	genConn := c.generalConn
	c.eventConn = nil
	c.generalConn = nil
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if evConn != nil {
		_ = evConn.Close()
	}
	if genConn != nil {
		_ = genConn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("PTP 客户端已停止", "PTP client stopped"), false)
	c.emitStatus(true)
	return nil
}

func (c *Client) SetPoll(enabled bool, intervalMs int) {
	if intervalMs < 200 {
		intervalMs = 200
	} else if intervalMs > 60000 {
		intervalMs = 60000
	}
	c.mu.Lock()
	c.cfg.PollEnabled = enabled
	c.cfg.PollIntervalMs = intervalMs
	running := c.running
	c.mu.Unlock()

	c.stopPoll()
	if enabled && running {
		c.startPoll(intervalMs)
	}
	c.emitStatus(true)
}

func (c *Client) SetMode(delayMode string, domain *uint8) {
	c.mu.Lock()
	if strings.EqualFold(strings.TrimSpace(delayMode), DelayModeP2P) {
		c.cfg.DelayMode = DelayModeP2P
	} else {
		c.cfg.DelayMode = DelayModeE2E
	}
	if domain != nil {
		c.cfg.DomainNumber = *domain
	}
	c.mu.Unlock()
	c.emitStatus(true)
}

func (c *Client) startPoll(intervalMs int) {
	c.mu.Lock()
	if !c.running || c.pollRunning {
		c.mu.Unlock()
		return
	}
	ch := make(chan struct{})
	c.pollStopCh = ch
	c.pollRunning = true
	c.pollWg.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.pollWg.Done()
		for {
			timer := time.NewTimer(time.Duration(intervalMs) * time.Millisecond)
			select {
			case <-ch:
				timer.Stop()
				return
			case <-timer.C:
			}
			_, _ = c.MeasureOnce()
		}
	}()
}

func (c *Client) stopPoll() {
	c.mu.Lock()
	if !c.pollRunning {
		c.mu.Unlock()
		return
	}
	ch := c.pollStopCh
	c.pollStopCh = nil
	c.pollRunning = false
	c.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	c.pollWg.Wait()
}

func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.history = nil
	c.latest = nil
	c.mu.Unlock()
	c.emitStatus(true)
}

func (c *Client) ClearMasters() {
	c.mu.Lock()
	c.masters = make(map[string]*masterEntry)
	c.mu.Unlock()
	c.emitStatus(true)
}

func (c *Client) readLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		cfg := c.GetConfig()
		rxTS := TimeToTimestamp(c.clientNow(cfg.TimeOffsetNs))
		raw := append([]byte(nil), buf[:n]...)
		c.rxLog(raddr.String(), raw, cfg.LogEveryN)

		msg, derr := Decode(raw)
		if derr != nil {
			c.totalErr.Add(1)
			c.setLastErr(derr.Error())
			c.emitStatus(false)
			continue
		}
		if msg.Header.DomainNumber != cfg.DomainNumber {
			c.domainMismatch.Add(1)
			continue
		}
		c.handleMessage(msg, rxTS, raddr.String(), cfg)
	}
}

func (c *Client) handleMessage(msg Message, rxTS Timestamp, peer string, cfg ClientConfig) {
	myID := c.myPortIdentity(cfg)
	switch msg.Header.MessageType {
	case MsgAnnounce:
		c.recordAnnounce(msg, myID, peer)
	case MsgSync:
		src := msg.Header.SourcePortIdentity.String()
		twoStep := (msg.Header.Flags & FlagTwoStep) != 0
		if !twoStep {
			sample := syncSample{
				t1:         msg.Timestamp,
				t2:         rxTS,
				corrSync:   msg.Header.CorrectionField,
				seqID:      msg.Header.SequenceID,
				masterID:   src,
				twoStep:    false,
				domain:     msg.Header.DomainNumber,
				receivedAt: time.Now(),
			}
			c.mu.Lock()
			c.lastSync = &sample
			c.mu.Unlock()
		} else {
			key := syncKey{source: src, seqID: msg.Header.SequenceID}
			c.mu.Lock()
			if fup, ok := c.pendingFup[key]; ok {
				delete(c.pendingFup, key)
				sample := syncSample{
					t1:         fup.Timestamp,
					t2:         rxTS,
					corrSync:   msg.Header.CorrectionField,
					corrFup:    fup.Header.CorrectionField,
					seqID:      msg.Header.SequenceID,
					masterID:   src,
					twoStep:    true,
					domain:     msg.Header.DomainNumber,
					receivedAt: time.Now(),
				}
				c.lastSync = &sample
			} else {
				if len(c.pendingSync) > 32 {
					clear(c.pendingSync)
				}
				c.pendingSync[key] = syncSample{
					t2:         rxTS,
					corrSync:   msg.Header.CorrectionField,
					seqID:      msg.Header.SequenceID,
					masterID:   src,
					twoStep:    true,
					domain:     msg.Header.DomainNumber,
					receivedAt: time.Now(),
				}
			}
			c.mu.Unlock()
		}
	case MsgFollowUp:
		src := msg.Header.SourcePortIdentity.String()
		key := syncKey{source: src, seqID: msg.Header.SequenceID}
		c.mu.Lock()
		if syn, ok := c.pendingSync[key]; ok {
			delete(c.pendingSync, key)
			syn.t1 = msg.Timestamp
			syn.corrFup = msg.Header.CorrectionField
			c.lastSync = &syn
		} else {
			if len(c.pendingFup) > 32 {
				clear(c.pendingFup)
			}
			c.pendingFup[key] = msg
		}
		c.mu.Unlock()
	case MsgDelayResp:
		if msg.RequestingPortID != myID {
			return
		}
		c.mu.Lock()
		pend, ok := c.pendingDelay[msg.Header.SequenceID]
		if ok {
			delete(c.pendingDelay, msg.Header.SequenceID)
		}
		c.mu.Unlock()
		if ok {
			select {
			case pend.respCh <- delayRespEvent{msg: msg, rx: rxTS}:
			default:
			}
		}
	case MsgPdelayResp:
		if msg.RequestingPortID != myID {
			return
		}
		twoStep := (msg.Header.Flags & FlagTwoStep) != 0
		var notify chan struct{}
		c.mu.Lock()
		pend, ok := c.pendingPdelay[msg.Header.SequenceID]
		if ok {
			pend.t2 = msg.Timestamp
			pend.t4 = rxTS
			pend.corrResp = msg.Header.CorrectionField
			pend.twoStep = twoStep
			pend.gotResp = true
			if !twoStep {
				pend.t3 = msg.Timestamp // 1-step carries (t3-t2) in correctionField
				pend.gotFup = true
				delete(c.pendingPdelay, msg.Header.SequenceID)
				notify = pend.doneCh
			} else if fup, hasFup := c.pendingPdfup[msg.Header.SequenceID]; hasFup {
				delete(c.pendingPdfup, msg.Header.SequenceID)
				pend.t3 = fup.Timestamp
				pend.corrFup = fup.Header.CorrectionField
				pend.gotFup = true
				delete(c.pendingPdelay, msg.Header.SequenceID)
				notify = pend.doneCh
			}
		}
		c.mu.Unlock()
		if notify != nil {
			close(notify)
		}
	case MsgPdelayRespFollowUp:
		if msg.RequestingPortID != myID {
			return
		}
		var notify chan struct{}
		c.mu.Lock()
		pend, ok := c.pendingPdelay[msg.Header.SequenceID]
		if ok && pend.gotResp {
			pend.t3 = msg.Timestamp
			pend.corrFup = msg.Header.CorrectionField
			pend.gotFup = true
			delete(c.pendingPdelay, msg.Header.SequenceID)
			notify = pend.doneCh
		} else if ok {
			c.pendingPdfup[msg.Header.SequenceID] = msg
		}
		c.mu.Unlock()
		if notify != nil {
			close(notify)
		}
	}
	c.emitStatus(false)
}

func (c *Client) recordAnnounce(msg Message, receiver PortIdentity, peer string) {
	key := msg.Header.SourcePortIdentity.String()
	ds := DatasetFromAnnounce(msg, receiver)
	nowStr := time.Now().Format("15:04:05.000")
	c.mu.Lock()
	entry, ok := c.masters[key]
	if !ok {
		entry = &masterEntry{}
		c.masters[key] = entry
	}
	entry.ds = ds
	entry.rec = MasterRecord{
		SourcePortID:            key,
		ClockIdentity:           msg.Header.SourcePortIdentity.ClockID.String(),
		PortNumber:              msg.Header.SourcePortIdentity.PortNumber,
		GMIdentity:              msg.GMIdentity.String(),
		GMPriority1:             msg.GMPriority1,
		ClockClass:              msg.GMClockQuality.ClockClass,
		ClockAccuracy:           msg.GMClockQuality.ClockAccuracy,
		ClockAccuracyLabel:      ClockAccuracyName(msg.GMClockQuality.ClockAccuracy),
		OffsetScaledLogVariance: msg.GMClockQuality.OffsetScaledLogVariance,
		GMPriority2:             msg.GMPriority2,
		StepsRemoved:            msg.StepsRemoved,
		TimeSource:              msg.TimeSource,
		TimeSourceLabel:         TimeSourceName(msg.TimeSource),
		UtcOffset:               msg.CurrentUtcOffset,
		TwoStep:                 (msg.Header.Flags & FlagTwoStep) != 0,
		DomainNumber:            msg.Header.DomainNumber,
		Peer:                    peer,
		LastSeen:                nowStr,
		AnnounceCount:           entry.rec.AnnounceCount + 1,
	}
	c.recomputeBMCALocked()
	c.mu.Unlock()
}

func (c *Client) recomputeBMCALocked() {
	if len(c.masters) == 0 {
		return
	}
	var bestKey string
	var bestReason string
	for k, e := range c.masters {
		e.rec.IsBest = false
		e.rec.BestReason = ""
		if bestKey == "" {
			bestKey = k
			bestReason = "only"
			continue
		}
		cmp, reason := CompareBMCA(e.ds, c.masters[bestKey].ds)
		if cmp > 0 {
			bestKey = k
			bestReason = reason
		} else if bestReason == "only" {
			bestReason = reason
		}
	}
	if best, ok := c.masters[bestKey]; ok {
		best.rec.IsBest = true
		best.rec.BestReason = BMCAReasonLabel(bestReason)
	}
}

func (c *Client) MeasureOnce() (MeasurementRecord, error) {
	cfg := c.GetConfig()
	if cfg.DelayMode == DelayModeP2P {
		return c.SendPdelayReq()
	}
	return c.SendDelayReq()
}

// SendDelayReq sends an E2E Delay_Req and waits for Delay_Resp to compute offsetFromMaster & meanPathDelay.
func (c *Client) SendDelayReq() (MeasurementRecord, error) {
	cfg := c.GetConfig()
	c.mu.RLock()
	running := c.running
	evConn := c.eventConn
	stopCh := c.stopCh
	c.mu.RUnlock()
	if !running || evConn == nil {
		return MeasurementRecord{}, errors.New(core.Tr("PTP 客户端未启动", "PTP client is not started"))
	}

	targetHost := cfg.Host
	if cfg.MulticastEnabled {
		targetHost = cfg.MulticastAddr
	}
	dst, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(targetHost, strconv.Itoa(cfg.EventPort)))
	if err != nil {
		return MeasurementRecord{}, err
	}

	seqID := uint16(c.nextSeq.Add(1))
	t3TS := TimeToTimestamp(c.clientNow(cfg.TimeOffsetNs))
	flags := uint16(0)
	if !cfg.MulticastEnabled {
		flags |= FlagUnicast
	}
	req := Message{
		Header: Header{
			MessageType:        MsgDelayReq,
			MinorVersionPTP:    cfg.MinorVersionPTP,
			VersionPTP:         MajorVersionPTP2,
			DomainNumber:       cfg.DomainNumber,
			Flags:              flags,
			SourcePortIdentity: c.myPortIdentity(cfg),
			SequenceID:         seqID,
			ControlField:       ControlDelayReq,
			LogMessageInterval: defaultLogUnknown,
		},
		Timestamp: t3TS,
	}
	raw, err := req.Encode()
	if err != nil {
		return MeasurementRecord{}, err
	}

	pend := &pendingDelayReq{t3: t3TS, respCh: make(chan delayRespEvent, 1)}
	c.mu.Lock()
	c.pendingDelay[seqID] = pend
	c.mu.Unlock()

	cleanup := func() {
		c.mu.Lock()
		delete(c.pendingDelay, seqID)
		c.mu.Unlock()
	}

	if err := c.tx(evConn, dst, raw, cfg.LogEveryN); err != nil {
		cleanup()
		return MeasurementRecord{}, err
	}

	rec := MeasurementRecord{
		ID:           fmt.Sprintf("ptp-%d", c.measSeq.Add(1)),
		Time:         time.Now().Format("15:04:05.000"),
		Mode:         DelayModeE2E,
		SeqID:        seqID,
		DomainNumber: cfg.DomainNumber,
		T3:           FormatTimestamp(t3TS),
		T3Raw:        FormatTimestampCompact(t3TS),
	}

	timer := time.NewTimer(time.Duration(cfg.TimeoutMs) * time.Millisecond)
	defer timer.Stop()

	select {
	case <-stopCh:
		cleanup()
		return rec, errors.New(core.Tr("客户端已停止", "Client stopped"))
	case <-timer.C:
		cleanup()
		c.totalErr.Add(1)
		rec.Error = core.Tr("等待 Delay_Resp 超时", "Timed out waiting for Delay_Resp")
		c.setLastErr(rec.Error)
		c.record(rec)
		c.emitStatus(true)
		return rec, errors.New(rec.Error)
	case ev := <-pend.respCh:
		t4TS := ev.msg.Timestamp
		rec.T4 = FormatTimestamp(t4TS)
		rec.T4Raw = FormatTimestampCompact(t4TS)
		rec.MasterID = ev.msg.Header.SourcePortIdentity.String()
		rec.CorrectionNs = CorrScaledToNs(ev.msg.Header.CorrectionField)
		enc, _ := ev.msg.Encode()
		if len(enc) > 128 {
			enc = enc[:128]
		}
		rec.RawHex = strings.ToUpper(hex.EncodeToString(enc))

		c.mu.RLock()
		var syn *syncSample
		if c.lastSync != nil {
			cp := *c.lastSync
			syn = &cp
		}
		c.mu.RUnlock()

		if syn != nil {
			rec.HasSync = true
			rec.SyncSeqID = syn.seqID
			rec.TwoStep = syn.twoStep
			rec.T1 = FormatTimestamp(syn.t1)
			rec.T1Raw = FormatTimestampCompact(syn.t1)
			rec.T2 = FormatTimestamp(syn.t2)
			rec.T2Raw = FormatTimestampCompact(syn.t2)
			rec.CorrectionNs = CorrScaledToNs(syn.corrSync + syn.corrFup + ev.msg.Header.CorrectionField)
			offNs, delNs := CalcE2EOffsetDelay(syn.t1, syn.t2, t3TS, t4TS, syn.corrSync, syn.corrFup, ev.msg.Header.CorrectionField)
			rec.OffsetNs = offNs
			rec.MeanPathDelayNs = delNs
			rec.OffsetMs = float64(offNs) / 1e6
			rec.MeanPathDelayMs = float64(delNs) / 1e6
			rec.Valid = true
			c.setLastErr("")
		} else {
			rec.Valid = true
			rec.Warning = core.Tr("已收到 Delay_Resp (t3/t4)，等待主钟 Sync/Follow_Up (t1/t2) 后计算完整偏差", "Delay_Resp (t3/t4) received; awaiting Sync/Follow_Up (t1/t2) to compute full offset")
		}
		c.record(rec)
		c.emitStatus(true)
		return rec, nil
	}
}

// SendPdelayReq sends a P2P Pdelay_Req and waits for Pdelay_Resp (plus Pdelay_Resp_Follow_Up when 2-step).
func (c *Client) SendPdelayReq() (MeasurementRecord, error) {
	cfg := c.GetConfig()
	c.mu.RLock()
	running := c.running
	evConn := c.eventConn
	stopCh := c.stopCh
	c.mu.RUnlock()
	if !running || evConn == nil {
		return MeasurementRecord{}, errors.New(core.Tr("PTP 客户端未启动", "PTP client is not started"))
	}

	targetHost := cfg.Host
	if cfg.MulticastEnabled {
		targetHost = cfg.PdelayMulticastAddr
	}
	dst, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(targetHost, strconv.Itoa(cfg.EventPort)))
	if err != nil {
		return MeasurementRecord{}, err
	}

	seqID := uint16(c.nextSeq.Add(1))
	t1TS := TimeToTimestamp(c.clientNow(cfg.TimeOffsetNs))
	flags := uint16(0)
	if !cfg.MulticastEnabled {
		flags |= FlagUnicast
	}
	req := Message{
		Header: Header{
			MessageType:        MsgPdelayReq,
			MinorVersionPTP:    cfg.MinorVersionPTP,
			VersionPTP:         MajorVersionPTP2,
			DomainNumber:       cfg.DomainNumber,
			Flags:              flags,
			SourcePortIdentity: c.myPortIdentity(cfg),
			SequenceID:         seqID,
			ControlField:       ControlOther,
			LogMessageInterval: defaultLogUnknown,
		},
		Timestamp: t1TS,
	}
	raw, err := req.Encode()
	if err != nil {
		return MeasurementRecord{}, err
	}

	pend := &pendingPdelayReq{t1: t1TS, doneCh: make(chan struct{})}
	c.mu.Lock()
	c.pendingPdelay[seqID] = pend
	c.mu.Unlock()

	cleanup := func() {
		c.mu.Lock()
		delete(c.pendingPdelay, seqID)
		delete(c.pendingPdfup, seqID)
		c.mu.Unlock()
	}

	if err := c.tx(evConn, dst, raw, cfg.LogEveryN); err != nil {
		cleanup()
		return MeasurementRecord{}, err
	}

	rec := MeasurementRecord{
		ID:           fmt.Sprintf("ptp-%d", c.measSeq.Add(1)),
		Time:         time.Now().Format("15:04:05.000"),
		Mode:         DelayModeP2P,
		SeqID:        seqID,
		DomainNumber: cfg.DomainNumber,
		T1:           FormatTimestamp(t1TS),
		T1Raw:        FormatTimestampCompact(t1TS),
	}

	timer := time.NewTimer(time.Duration(cfg.TimeoutMs) * time.Millisecond)
	defer timer.Stop()

	select {
	case <-stopCh:
		cleanup()
		return rec, errors.New(core.Tr("客户端已停止", "Client stopped"))
	case <-timer.C:
		cleanup()
		c.totalErr.Add(1)
		rec.Error = core.Tr("等待 Pdelay_Resp / Follow_Up 超时", "Timed out waiting for Pdelay_Resp / Follow_Up")
		c.setLastErr(rec.Error)
		c.record(rec)
		c.emitStatus(true)
		return rec, errors.New(rec.Error)
	case <-pend.doneCh:
		c.mu.RLock()
		t1, t2, t3, t4 := pend.t1, pend.t2, pend.t3, pend.t4
		corrR, corrF := pend.corrResp, pend.corrFup
		twoStep := pend.twoStep
		var syn *syncSample
		if c.lastSync != nil {
			cp := *c.lastSync
			syn = &cp
		}
		c.mu.RUnlock()

		linkDelayNs := CalcP2PLinkDelay(t1, t2, t3, t4, corrR, corrF)
		c.mu.Lock()
		c.lastLinkDelay = linkDelayNs
		c.hasLinkDelay = true
		c.mu.Unlock()

		rec.TwoStep = twoStep
		rec.T2 = FormatTimestamp(t2)
		rec.T2Raw = FormatTimestampCompact(t2)
		rec.T3 = FormatTimestamp(t3)
		rec.T3Raw = FormatTimestampCompact(t3)
		rec.T4 = FormatTimestamp(t4)
		rec.T4Raw = FormatTimestampCompact(t4)
		rec.MeanPathDelayNs = linkDelayNs
		rec.MeanPathDelayMs = float64(linkDelayNs) / 1e6
		rec.CorrectionNs = CorrScaledToNs(corrR + corrF)
		rec.Valid = true

		if syn != nil {
			rec.HasSync = true
			rec.SyncSeqID = syn.seqID
			rec.MasterID = syn.masterID
			offNs := CalcP2POffset(syn.t1, syn.t2, syn.corrSync, syn.corrFup, linkDelayNs)
			rec.OffsetNs = offNs
			rec.OffsetMs = float64(offNs) / 1e6
			rec.CorrectionNs = CorrScaledToNs(corrR + corrF + syn.corrSync + syn.corrFup)
		} else {
			rec.Warning = core.Tr("已测得 P2P 链路平均延时 (meanLinkDelay)，等待主钟 Sync/Follow_Up 计算主从偏差", "Measured P2P meanLinkDelay; awaiting Sync/Follow_Up to compute offset")
		}
		c.setLastErr("")
		c.record(rec)
		c.emitStatus(true)
		return rec, nil
	}
}

// SendRawHex sends an arbitrary raw HEX PTP frame over Event (319) or General (320) socket.
func (c *Client) SendRawHex(hexStr, portKind string) error {
	cfg := c.GetConfig()
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New(core.Tr("原始 HEX 不能为空", "Raw HEX cannot be empty"))
	}
	useEvent := true
	switch strings.ToLower(strings.TrimSpace(portKind)) {
	case "general":
		useEvent = false
	case "event":
		useEvent = true
	default:
		useEvent = IsEventMessage(raw[0] & 0x0F)
	}

	c.mu.RLock()
	conn := c.generalConn
	port := cfg.GeneralPort
	if useEvent {
		conn = c.eventConn
		port = cfg.EventPort
	}
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("PTP 客户端未启动", "PTP client is not started"))
	}

	targetHost := cfg.Host
	if cfg.MulticastEnabled {
		if len(raw) > 0 && ((raw[0]&0x0F) == MsgPdelayReq || (raw[0]&0x0F) == MsgPdelayResp || (raw[0]&0x0F) == MsgPdelayRespFollowUp) {
			targetHost = cfg.PdelayMulticastAddr
		} else {
			targetHost = cfg.MulticastAddr
		}
	}
	dst, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(targetHost, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	if err := c.tx(conn, dst, raw, 1); err != nil {
		return err
	}
	c.emitStatus(true)
	return nil
}

func (c *Client) tx(conn *net.UDPConn, dst *net.UDPAddr, raw []byte, everyN int) error {
	if _, err := conn.WriteToUDP(raw, dst); err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	sum, fc, fields, isErr := DescribePacket(raw)
	seq := c.txLogSeq.Add(1)
	if c.host != nil && (isErr || everyN <= 1 || seq == 1 || seq%uint64(everyN) == 0) {
		hexLimit := raw
		if len(hexLimit) > 128 {
			hexLimit = raw[:128]
		}
		c.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      dst.String(),
			FC:        fc,
			Summary:   sum,
			RawHex:    strings.ToUpper(hex.EncodeToString(hexLimit)),
			Fields:    fields,
			IsError:   isErr,
		})
	}
	return nil
}

func (c *Client) rxLog(peer string, raw []byte, everyN int) {
	c.totalRx.Add(1)
	sum, fc, fields, isErr := DescribePacket(raw)
	if isErr {
		c.totalErr.Add(1)
	}
	seq := c.rxLogSeq.Add(1)
	if c.host != nil && (isErr || everyN <= 1 || seq == 1 || seq%uint64(everyN) == 0) {
		hexLimit := raw
		if len(hexLimit) > 128 {
			hexLimit = raw[:128]
		}
		c.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      peer,
			FC:        fc,
			Summary:   sum,
			RawHex:    strings.ToUpper(hex.EncodeToString(hexLimit)),
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (c *Client) setLastErr(msg string) {
	c.mu.Lock()
	c.lastError = msg
	c.mu.Unlock()
}

func (c *Client) record(rec MeasurementRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := rec
	c.latest = &cp
	c.history = append([]MeasurementRecord{cp}, c.history...)
	if len(c.history) > maxMeasurementHistory {
		c.history = c.history[:maxMeasurementHistory]
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	pollRunning := c.pollRunning
	localPorts := ""
	if c.eventConn != nil && c.generalConn != nil {
		localPorts = fmt.Sprintf("%d/%d", c.eventConn.LocalAddr().(*net.UDPAddr).Port, c.generalConn.LocalAddr().(*net.UDPAddr).Port)
	}
	var latest *MeasurementRecord
	if c.latest != nil {
		cp := *c.latest
		latest = &cp
	}
	hist := append([]MeasurementRecord(nil), c.history...)
	masters := make([]MasterRecord, 0, len(c.masters))
	var bestMaster *MasterRecord
	for _, e := range c.masters {
		cp := e.rec
		masters = append(masters, cp)
		if cp.IsBest {
			b := cp
			bestMaster = &b
		}
	}
	lastErr := c.lastError
	hasLink := c.hasLinkDelay
	linkDelay := c.lastLinkDelay
	c.mu.RUnlock()

	sort.Slice(masters, func(i, j int) bool {
		if masters[i].IsBest != masters[j].IsBest {
			return masters[i].IsBest
		}
		return masters[i].SourcePortID < masters[j].SourcePortID
	})
	if hist == nil {
		hist = []MeasurementRecord{}
	}
	state := "stopped"
	if running {
		state = "ready"
	}
	return map[string]any{
		"running":    running,
		"config":     cfg,
		"latest":     latest,
		"history":    hist,
		"masters":    masters,
		"bestMaster": bestMaster,
		"status": map[string]any{
			"state":          state,
			"localPorts":     localPorts,
			"pollRunning":    pollRunning,
			"lastError":      lastErr,
			"hasLinkDelay":   hasLink,
			"linkDelayNs":    linkDelay,
			"totalTx":        c.totalTx.Load(),
			"totalRx":        c.totalRx.Load(),
			"totalErr":       c.totalErr.Load(),
			"domainMismatch": c.domainMismatch.Load(),
			"timestampMode":  "software",
		},
	}
}

func (c *Client) emitStatus(force bool) {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-c.lastEmitAt.Load() < 80 {
		return
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("ptp:client", c.SnapshotMap())
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      "ptp-client",
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}
