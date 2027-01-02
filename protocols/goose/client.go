package goose

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// GOOSE Subscriber alert badge identifiers.
const (
	AlertStNumGap           = "STNUM_GAP"
	AlertSqNumGap           = "SQNUM_GAP"
	AlertOutOfOrder         = "OUT_OF_ORDER"
	AlertTTLExpired         = "TTL_EXPIRED"
	AlertConfRevMismatch    = "CONFREV_MISMATCH"
	AlertSimulation         = "SIMULATION"
	AlertNdsCom             = "NDS_COM"
	AlertEntryCountMismatch = "ENTRY_COUNT_MISMATCH"
)

// SubscribedCBView is a JSON-safe live snapshot of a subscribed GOOSE Control Block.
type SubscribedCBView struct {
	Key                  string      `json:"key"`
	GocbRef              string      `json:"gocbRef"`
	DatSet               string      `json:"datSet"`
	GoID                 string      `json:"goID"`
	AppID                uint16      `json:"appId"`
	AppIDHex             string      `json:"appIdHex"`
	DstMAC               string      `json:"dstMac"`
	SrcMAC               string      `json:"srcMac"`
	HasVLAN              bool        `json:"hasVlan"`
	VLANPrio             uint8       `json:"vlanPrio"`
	VLANID               uint16      `json:"vlanId"`
	StNum                uint32      `json:"stNum"`
	SqNum                uint32      `json:"sqNum"`
	PrevStNum            uint32      `json:"prevStNum"`
	PrevSqNum            uint32      `json:"prevSqNum"`
	ConfRev              uint32      `json:"confRev"`
	TimeAllowedToLive    uint32      `json:"timeAllowedToLive"`
	Simulation           bool        `json:"simulation"`
	NdsCom               bool        `json:"ndsCom"`
	NumDatSetEntries     uint32      `json:"numDatSetEntries"`
	Entries              []DataValue `json:"entries"`
	EventTime            string      `json:"eventTime"`
	TimeQualityHex       string      `json:"timeQualityHex"`
	LastSeen             string      `json:"lastSeen"`
	LastSeenMs           int64       `json:"lastSeenMs"`
	InvalidityMs         int64       `json:"invalidityMs"`
	Expired              bool        `json:"expired"`
	RxCount              uint64      `json:"rxCount"`
	StChangeCount        uint64      `json:"stChangeCount"`
	GapCount             uint64      `json:"gapCount"`
	OutOfOrderCount      uint64      `json:"outOfOrderCount"`
	TTLExpireCount       uint64      `json:"ttlExpireCount"`
	ConfRevMismatchCount uint64      `json:"confRevMismatchCount"`
	SimulationCount      uint64      `json:"simulationCount"`
	NdsComCount          uint64      `json:"ndsComCount"`
	Alerts               []string    `json:"alerts"`
	LastAlertDetail      string      `json:"lastAlertDetail"`
}

// EntryHistoryItem tracks dataset value changes and alert events over time.
type EntryHistoryItem struct {
	Time     string   `json:"time"`
	GocbRef  string   `json:"gocbRef"`
	AppIDHex string   `json:"appIdHex"`
	StNum    uint32   `json:"stNum"`
	SqNum    uint32   `json:"sqNum"`
	Reason   string   `json:"reason"` // FIRST | STATE_CHANGE | ALERT
	Values   []string `json:"values"`
	Alerts   []string `json:"alerts"`
}

// ClientStatus reports subscriber runtime state.
type ClientStatus struct {
	State         string `json:"state"`
	Transport     string `json:"transport"`
	ListenAddr    string `json:"listenAddr"`
	CBCount       int    `json:"cbCount"`
	RxFrames      uint64 `json:"rxFrames"`
	Malformed     uint64 `json:"malformed"`
	FilteredOut   uint64 `json:"filteredOut"`
	SelfEchoDrop  uint64 `json:"selfEchoDrop"`
	TotalAlerts   uint64 `json:"totalAlerts"`
	LastError     string `json:"lastError"`
}

// Client implements an IEC 61850-8-1 GOOSE Subscriber.
type Client struct {
	host   core.Host
	openL2 func(adapter string) (core.L2Handle, error) // injectable for mock-handle tests

	mu         sync.RWMutex
	cfg        ClientConfig
	running    bool
	l2         core.L2Handle
	localMAC   [6]byte
	hasLocal   bool
	udpConn    *net.UDPConn
	listenAddr string
	state      string
	lastError  string
	stopCh     chan struct{}
	cbs        map[string]*SubscribedCBView
	cbOrder    []string
	history    []EntryHistoryItem
	wg         sync.WaitGroup

	rxFrames     atomic.Uint64
	malformed    atomic.Uint64
	filteredOut  atomic.Uint64
	selfEchoDrop atomic.Uint64
	totalAlerts  atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host: host,
		openL2: func(adapter string) (core.L2Handle, error) {
			return core.OpenL2(adapter, 1600, true, 50, BPFFilterGOOSE)
		},
		cfg:   DefaultClientConfig(),
		state: core.ConnStateStopped,
		cbs:   make(map[string]*SubscribedCBView),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) UpdateFilters(cfg ClientConfig) {
	cfg.normalize()
	c.mu.Lock()
	c.cfg.FilterAppID = cfg.FilterAppID
	c.cfg.FilterGocbRef = cfg.FilterGocbRef
	c.cfg.FilterDstMAC = cfg.FilterDstMAC
	c.cfg.ExpectedConfRev = cfg.ExpectedConfRev
	c.cfg.AlertSimulation = cfg.AlertSimulation
	c.cfg.IgnoreSelfEcho = cfg.IgnoreSelfEcho
	c.cfg.MaxHistory = cfg.MaxHistory
	c.mu.Unlock()
}

func (c *Client) ClearData() {
	c.rxFrames.Store(0)
	c.malformed.Store(0)
	c.filteredOut.Store(0)
	c.selfEchoDrop.Store(0)
	c.totalAlerts.Store(0)
	c.mu.Lock()
	c.cbs = make(map[string]*SubscribedCBView)
	c.cbOrder = nil
	c.history = nil
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	st := ClientStatus{
		State:        c.state,
		Transport:    c.cfg.Transport,
		ListenAddr:   c.listenAddr,
		CBCount:      len(c.cbs),
		RxFrames:     c.rxFrames.Load(),
		Malformed:    c.malformed.Load(),
		FilteredOut:  c.filteredOut.Load(),
		SelfEchoDrop: c.selfEchoDrop.Load(),
		TotalAlerts:  c.totalAlerts.Load(),
		LastError:    c.lastError,
	}
	c.mu.RUnlock()
	return st
}

func (c *Client) ListCBs() []SubscribedCBView {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]SubscribedCBView, 0, len(c.cbOrder))
	for _, k := range c.cbOrder {
		v := c.cbs[k]
		if v == nil {
			continue
		}
		cp := *v
		cp.Entries = cloneDataSlice(v.Entries)
		cp.Alerts = append([]string(nil), v.Alerts...)
		out = append(out, cp)
	}
	return out
}

func (c *Client) ListHistory() []EntryHistoryItem {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]EntryHistoryItem, len(c.history))
	for i, h := range c.history {
		cp := h
		cp.Values = append([]string(nil), h.Values...)
		cp.Alerts = append([]string(nil), h.Alerts...)
		out[i] = cp
	}
	return out
}

func (c *Client) SnapshotMap() map[string]any {
	return map[string]any{
		"config":  c.GetConfig(),
		"status":  c.Status(),
		"cbs":     c.ListCBs(),
		"history": c.ListHistory(),
	}
}

func (c *Client) emitSnapshot() {
	c.host.Emit("goose:client_status", c.Status())
	c.host.Emit("goose:client_cbs", c.ListCBs())
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("GOOSE 订阅端已在运行", "GOOSE subscriber is already running"))
	}
	c.cfg = cfg
	c.mu.Unlock()

	var lh core.L2Handle
	var uc *net.UDPConn
	var listenAddr string
	var localMAC [6]byte
	var hasLocal bool

	if m, merr := core.ParseMAC(cfg.L2MAC); merr == nil {
		localMAC = m
		hasLocal = true
	}

	if cfg.Transport == TransportL2 {
		c.mu.RLock()
		openFn := c.openL2
		c.mu.RUnlock()
		h, err := openFn(cfg.L2Adapter)
		if err != nil {
			c.mu.Lock()
			c.state = core.ConnStateDisconnected
			c.lastError = err.Error()
			c.mu.Unlock()
			c.host.Log(core.FrameLog{
				Direction: core.DirSYS, FC: "ERROR",
				Summary: fmt.Sprintf(core.Tr("打开 GOOSE L2 (0x88B8) 失败: %v", "Failed to open GOOSE L2 (0x88B8): %v"), err),
				IsError: true,
			})
			c.emitSnapshot()
			return err
		}
		lh = h
		listenAddr = fmt.Sprintf("l2://%s (0x88B8)", cfg.L2Adapter)
	} else {
		addrStr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		ua, err := net.ResolveUDPAddr("udp4", addrStr)
		if err != nil {
			c.mu.Lock()
			c.state = core.ConnStateDisconnected
			c.lastError = err.Error()
			c.mu.Unlock()
			return err
		}
		conn, err := net.ListenUDP("udp4", ua)
		if err != nil {
			c.mu.Lock()
			c.state = core.ConnStateDisconnected
			c.lastError = err.Error()
			c.mu.Unlock()
			c.host.Log(core.FrameLog{
				Direction: core.DirSYS, Peer: addrStr, FC: "ERROR",
				Summary: fmt.Sprintf(core.Tr("监听 GOOSE UDP 回环仿真 %s 失败: %v", "Failed to listen GOOSE UDP-sim %s: %v"), addrStr, err),
				IsError: true,
			})
			c.emitSnapshot()
			return err
		}
		uc = conn
		listenAddr = fmt.Sprintf("udp-sim://%s", conn.LocalAddr().String())
	}

	stopCh := make(chan struct{})
	c.mu.Lock()
	c.l2 = lh
	c.localMAC = localMAC
	c.hasLocal = hasLocal
	c.udpConn = uc
	c.listenAddr = listenAddr
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.running = true
	c.wg.Add(2) // readLoop + ttlLoop
	c.mu.Unlock()

	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      listenAddr,
		FC:        "CONNECT",
		Summary:   fmt.Sprintf(core.Tr("GOOSE 订阅端已启动 (%s)", "GOOSE subscriber started (%s)"), listenAddr),
	})
	c.emitSnapshot()

	if lh != nil {
		go c.readLoopL2(lh, stopCh)
	} else {
		go c.readLoopUDP(uc, stopCh)
	}
	go c.ttlLoop(stopCh)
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
	lh := c.l2
	uc := c.udpConn
	c.l2 = nil
	c.udpConn = nil
	c.state = core.ConnStateStopped
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if lh != nil {
		_ = lh.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	c.wg.Wait()
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "STOP",
		Summary:   core.Tr("GOOSE 订阅端已停止", "GOOSE subscriber stopped"),
	})
	c.emitSnapshot()
	return nil
}

func (c *Client) readLoopL2(lh core.L2Handle, stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		raw, err := lh.ReadPacket()
		if err != nil {
			return
		}
		if len(raw) == 0 {
			continue
		}
		c.handleFrame(raw, "")
	}
}

func (c *Client) readLoopUDP(uc *net.UDPConn, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remote, err := uc.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		if n == 0 {
			continue
		}
		cp := make([]byte, n)
		copy(cp, buf[:n])
		peer := ""
		if remote != nil {
			peer = remote.String()
		}
		c.handleFrame(cp, peer)
	}
}

func (c *Client) handleFrame(raw []byte, udpPeer string) {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	localMAC := c.localMAC
	hasLocal := c.hasLocal
	c.mu.RUnlock()
	if !running {
		return
	}

	// Self-echo suppression check before full decode (only when IgnoreSelfEcho & localMAC configured).
	if cfg.IgnoreSelfEcho && hasLocal && len(raw) >= 12 {
		var src [6]byte
		copy(src[:], raw[6:12])
		if src == localMAC {
			c.selfEchoDrop.Add(1)
			return
		}
	}

	df, err := DecodeGOOSEEthFrame(raw)
	peer := udpPeer
	if df.SrcMAC != "" {
		peer = df.SrcMAC
	}
	if err != nil {
		// Ignore unrelated Ethernet traffic on promiscuous L2 unless EtherType matches GOOSE or raw is corrupt GOOSE.
		if df.EtherType != 0 && df.EtherType != EtherTypeGOOSE {
			return
		}
		c.malformed.Add(1)
		c.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      peer,
			FC:        "BAD",
			Summary:   fmt.Sprintf(core.Tr("GOOSE 帧解析失败: %v", "GOOSE frame decode failed: %v"), err),
			RawHex:    formatLogHex(raw),
			Fields:    DescribeGOOSEFrameFields(raw),
			IsError:   true,
		})
		c.host.Emit("goose:client_status", c.Status())
		return
	}

	// Apply subscriber filters.
	if !c.matchesFilters(cfg, df) {
		c.filteredOut.Add(1)
		return
	}

	c.rxFrames.Add(1)
	now := time.Now()
	nowMs := now.UnixMilli()
	nowStr := now.Format("15:04:05.000")
	key := fmt.Sprintf("%s#%04X", df.PDU.GocbRef, df.Header.APPID)

	var alerts []string
	var reason string
	var alertDetails []string

	c.mu.Lock()
	cb, exists := c.cbs[key]
	if !exists {
		cb = &SubscribedCBView{
			Key:      key,
			GocbRef:  df.PDU.GocbRef,
			AppID:    df.Header.APPID,
			AppIDHex: formatAppIDHex(df.Header.APPID),
		}
		c.cbs[key] = cb
		c.cbOrder = append(c.cbOrder, key)
		reason = "FIRST"
		if cfg.ExpectedConfRev > 0 && df.PDU.ConfRev != cfg.ExpectedConfRev {
			alerts = append(alerts, AlertConfRevMismatch)
			cb.ConfRevMismatchCount++
			alertDetails = append(alertDetails, fmt.Sprintf(core.Tr("confRev=%d 期望=%d", "confRev=%d expected=%d"), df.PDU.ConfRev, cfg.ExpectedConfRev))
		}
	} else {
		cb.PrevStNum = cb.StNum
		cb.PrevSqNum = cb.SqNum

		// Check confRev against expected & previously learned value.
		if (cfg.ExpectedConfRev > 0 && df.PDU.ConfRev != cfg.ExpectedConfRev) || (cb.ConfRev != df.PDU.ConfRev) {
			alerts = append(alerts, AlertConfRevMismatch)
			cb.ConfRevMismatchCount++
			alertDetails = append(alertDetails, fmt.Sprintf(core.Tr("confRev 变更/不匹配: %d -> %d", "confRev changed/mismatch: %d -> %d"), cb.ConfRev, df.PDU.ConfRev))
		}

		// Sequence state machine (stNum / sqNum).
		if df.PDU.StNum == cb.StNum {
			if df.PDU.SqNum == nextSeqNum(cb.SqNum) {
				// Normal heartbeat / retransmission.
			} else if isStNumAfter(df.PDU.SqNum, cb.SqNum) {
				alerts = append(alerts, AlertSqNumGap)
				cb.GapCount++
				alertDetails = append(alertDetails, fmt.Sprintf(core.Tr("sqNum 跳号: %d -> %d", "sqNum gap: %d -> %d"), cb.SqNum, df.PDU.SqNum))
			} else {
				alerts = append(alerts, AlertOutOfOrder)
				cb.OutOfOrderCount++
				alertDetails = append(alertDetails, fmt.Sprintf(core.Tr("sqNum 乱序/重复: %d -> %d", "sqNum out-of-order/dup: %d -> %d"), cb.SqNum, df.PDU.SqNum))
			}
		} else if isStNumAfter(df.PDU.StNum, cb.StNum) {
			cb.StChangeCount++
			reason = "STATE_CHANGE"
			if df.PDU.StNum != nextSeqNum(cb.StNum) {
				alerts = append(alerts, AlertStNumGap)
				cb.GapCount++
				alertDetails = append(alertDetails, fmt.Sprintf(core.Tr("stNum 跳号: %d -> %d", "stNum gap: %d -> %d"), cb.StNum, df.PDU.StNum))
			}
			if df.PDU.SqNum != 0 {
				alerts = append(alerts, AlertSqNumGap)
				cb.GapCount++
				alertDetails = append(alertDetails, fmt.Sprintf(core.Tr("变位首帧 sqNum=%d (期望 0)", "State-change sqNum=%d (expected 0)"), df.PDU.SqNum))
			}
		} else {
			alerts = append(alerts, AlertOutOfOrder)
			cb.OutOfOrderCount++
			alertDetails = append(alertDetails, fmt.Sprintf(core.Tr("stNum 回退/乱序: %d -> %d", "stNum rollback/OOO: %d -> %d"), cb.StNum, df.PDU.StNum))
		}
	}

	if df.PDU.Simulation && cfg.AlertSimulation {
		alerts = append(alerts, AlertSimulation)
		cb.SimulationCount++
		alertDetails = append(alertDetails, core.Tr("simulation=true", "simulation=true"))
	}
	if df.PDU.NdsCom {
		alerts = append(alerts, AlertNdsCom)
		cb.NdsComCount++
		alertDetails = append(alertDetails, core.Tr("ndsCom=true", "ndsCom=true"))
	}
	if int(df.PDU.NumDatSetEntries) != len(df.PDU.AllData) {
		alerts = append(alerts, AlertEntryCountMismatch)
		alertDetails = append(alertDetails, fmt.Sprintf(core.Tr("条目数声明=%d 实际=%d", "numDatSetEntries=%d actual=%d"), df.PDU.NumDatSetEntries, len(df.PDU.AllData)))
	}

	cb.DatSet = df.PDU.DatSet
	cb.GoID = df.PDU.GoID
	cb.DstMAC = df.DstMAC
	cb.SrcMAC = df.SrcMAC
	cb.HasVLAN = df.HasVLAN
	cb.VLANPrio = df.VLANPrio
	cb.VLANID = df.VLANID
	cb.StNum = df.PDU.StNum
	cb.SqNum = df.PDU.SqNum
	cb.ConfRev = df.PDU.ConfRev
	cb.TimeAllowedToLive = df.PDU.TimeAllowedToLive
	cb.Simulation = df.PDU.Simulation
	cb.NdsCom = df.PDU.NdsCom
	cb.NumDatSetEntries = df.PDU.NumDatSetEntries
	cb.Entries = cloneDataSlice(df.PDU.AllData)
	cb.EventTime = formatUTCTimeISO(df.PDU.TimestampMs)
	cb.TimeQualityHex = fmt.Sprintf("0x%02X", df.PDU.TimeQuality)
	cb.LastSeen = nowStr
	cb.LastSeenMs = nowMs
	cb.InvalidityMs = nowMs + int64(df.PDU.TimeAllowedToLive)
	cb.Expired = false
	cb.RxCount++
	cb.Alerts = alerts
	cb.LastAlertDetail = strings.Join(alertDetails, "; ")

	if len(alerts) > 0 {
		c.totalAlerts.Add(uint64(len(alerts)))
		if reason == "" {
			reason = "ALERT"
		}
	}

	if reason != "" {
		vals := make([]string, len(df.PDU.AllData))
		for i, dv := range df.PDU.AllData {
			vals[i] = dv.Display()
		}
		item := EntryHistoryItem{
			Time:     nowStr,
			GocbRef:  df.PDU.GocbRef,
			AppIDHex: formatAppIDHex(df.Header.APPID),
			StNum:    df.PDU.StNum,
			SqNum:    df.PDU.SqNum,
			Reason:   reason,
			Values:   vals,
			Alerts:   append([]string(nil), alerts...),
		}
		c.history = append([]EntryHistoryItem{item}, c.history...)
		if len(c.history) > cfg.MaxHistory {
			c.history = c.history[:cfg.MaxHistory]
		}
	}
	c.mu.Unlock()

	fc := "GOOSE"
	if reason == "STATE_CHANGE" {
		fc = "CHANGE"
	}
	summary := fmt.Sprintf(
		"%s st=%d sq=%d TAL=%dms %s",
		formatAppIDHex(df.Header.APPID), df.PDU.StNum, df.PDU.SqNum, df.PDU.TimeAllowedToLive, df.PDU.GocbRef,
	)
	if len(alerts) > 0 {
		summary += " [" + strings.Join(alerts, ",") + "]"
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    formatLogHex(raw),
		Fields:    DescribeGOOSEFrameFields(raw),
		IsError:   len(alerts) > 0,
	})
	if len(alerts) > 0 {
		c.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      peer,
			FC:        "ALERT",
			Summary:   fmt.Sprintf(core.Tr("GOOSE 告警 (%s): %s", "GOOSE alert (%s): %s"), df.PDU.GocbRef, strings.Join(alertDetails, "; ")),
			IsError:   true,
		})
	}
	c.emitSnapshot()
	if reason != "" {
		c.host.Emit("goose:client_history", c.ListHistory())
	}
}

func (c *Client) matchesFilters(cfg ClientConfig, df DecodedFrame) bool {
	if cfg.FilterAppID != "" {
		if want, ok, err := parseAppID(cfg.FilterAppID); err == nil && ok && df.Header.APPID != want {
			return false
		}
	}
	if cfg.FilterGocbRef != "" {
		if !strings.Contains(strings.ToLower(df.PDU.GocbRef), strings.ToLower(cfg.FilterGocbRef)) {
			return false
		}
	}
	if cfg.FilterDstMAC != "" {
		if wantMAC, err := core.ParseMAC(cfg.FilterDstMAC); err == nil {
			if !strings.EqualFold(df.DstMAC, core.FormatMAC(wantMAC)) {
				return false
			}
		}
	}
	return true
}

func (c *Client) ttlLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			nowMs := now.UnixMilli()
			var expiredMsgs []string
			c.mu.Lock()
			for _, k := range c.cbOrder {
				cb := c.cbs[k]
				if cb == nil || cb.Expired || cb.InvalidityMs <= 0 {
					continue
				}
				if nowMs > cb.InvalidityMs {
					cb.Expired = true
					cb.TTLExpireCount++
					if !containsStr(cb.Alerts, AlertTTLExpired) {
						cb.Alerts = append(cb.Alerts, AlertTTLExpired)
					}
					msg := fmt.Sprintf(
						core.Tr("控制块 %s (%s) TTL 超时 (TAL=%dms)", "Control block %s (%s) TTL expired (TAL=%dms)"),
						cb.GocbRef, cb.AppIDHex, cb.TimeAllowedToLive,
					)
					cb.LastAlertDetail = msg
					c.totalAlerts.Add(1)
					expiredMsgs = append(expiredMsgs, msg)
				}
			}
			c.mu.Unlock()
			if len(expiredMsgs) > 0 {
				for _, m := range expiredMsgs {
					c.host.Log(core.FrameLog{
						Direction: core.DirSYS,
						FC:        AlertTTLExpired,
						Summary:   m,
						IsError:   true,
					})
				}
				c.emitSnapshot()
			}
		}
	}
}

func containsStr(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}
