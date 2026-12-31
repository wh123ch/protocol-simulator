package iccp

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/protocols/mms"
)

const maxClientRing = 200

type pendingICCP struct {
	raw []byte
	tlv mms.TLV
	err error
}

// ClientStatus exposes live ICCP association, bootstrap, and counter info.
type ClientStatus struct {
	State             string `json:"state"` // "stopped" | "connected" | "reconnecting" | "disconnected"
	Connected         bool   `json:"connected"`
	RemoteAddr        string `json:"remoteAddr"`
	LocalAddr         string `json:"localAddr,omitempty"`
	TLSActive         bool   `json:"tlsActive"`
	TPDUSize          int    `json:"tpduSize"`
	MaxPDUSize        int    `json:"maxPduSize"`
	PeerVersion       string `json:"peerVersion,omitempty"`
	PeerFeatures      string `json:"peerFeatures,omitempty"`
	BilateralTableID  string `json:"bilateralTableId,omitempty"`
	LastError         string `json:"lastError,omitempty"`
	TotalSent         uint64 `json:"totalSent"`
	TotalOK           uint64 `json:"totalOk"`
	TotalErr          uint64 `json:"totalErr"`
	Reports           uint64 `json:"reports"`
	Events            uint64 `json:"events"`
	InfoMessagesCount uint64 `json:"infoMessagesCount"`
}

// ReportRecord holds a received Block 2 InformationReport.
type ReportRecord struct {
	ID      uint64             `json:"id"`
	Time    string             `json:"time"`
	Target  string             `json:"target"`
	Results []mms.AccessResult `json:"results"`
	RawHex  string             `json:"rawHex"`
}

// EventRecord holds a received Block 5 EventNotification.
type EventRecord struct {
	ID    uint64               `json:"id"`
	Time  string               `json:"time"`
	Event EventNotificationMsg `json:"event"`
}

// PollTask defines a periodic Block 1 Read polling task.
type PollTask struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Enabled       bool    `json:"enabled"`
	IsListName    bool    `json:"isListName"`
	Scope         string  `json:"scope"` // "domain" | "vmd"
	DomainID      string  `json:"domainId"`
	ItemID        string  `json:"itemId"`
	IntervalMs    int     `json:"intervalMs"`
	OkCount       uint64  `json:"okCount"`
	ErrCount      uint64  `json:"errCount"`
	LastLatencyMs float64 `json:"lastLatencyMs"`
	LastValue     string  `json:"lastValue"`
	LastError     string  `json:"lastError"`
	LastAt        string  `json:"lastAt"`
}

// SubscribedDSTS remembers active Block 2 subscriptions so they can be restored on reconnect.
type SubscribedDSTS struct {
	Domain string              `json:"domain"`
	TSName string              `json:"tsName"`
	Params DSTransferSetParams `json:"params"`
}

// Client implements an IEC 60870-6 (ICCP / TASE.2) client with TLS/mTLS, auto-reconnect,
// asynchronous InformationReport & EventNotification receiving, bootstrap, and polling.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	connState   string
	remoteAddr  string
	localAddr   string
	tlsActive   bool
	lastErr     string
	tpduSize    int
	maxPDUSize  int
	acseCtxID   uint8
	mmsCtxID    uint8
	peerVer     string
	peerFeat    string
	bltID       string
	writeMu     sync.Mutex
	stopCh      chan struct{}
	reconnectCh chan bool

	pendMu  sync.Mutex
	nextInv uint32
	pending map[uint32]chan pendingICCP

	dataMu     sync.Mutex
	nextRptID  uint64
	reports    []ReportRecord
	nextEvtID  uint64
	events     []EventRecord
	nextIMID   uint64
	imMessages []InfoMessageRecord
	subs       map[string]SubscribedDSTS

	pollMu       sync.Mutex
	polls        []PollTask
	pollInFlight map[string]bool

	totalSent atomic.Uint64
	totalOK   atomic.Uint64
	totalErr  atomic.Uint64
	totalRpt  atomic.Uint64
	totalEvt  atomic.Uint64
	totalIM   atomic.Uint64
	wg        sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:         host,
		cfg:          DefaultClientConfig(),
		connState:    StateStopped,
		tpduSize:     mms.DefaultTPDUSize,
		acseCtxID:    1,
		mmsCtxID:     3,
		pending:      make(map[uint32]chan pendingICCP),
		subs:         make(map[string]SubscribedDSTS),
		pollInFlight: make(map[string]bool),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:             c.connState,
		Connected:         c.conn != nil && c.connState == StateConnected,
		RemoteAddr:        c.remoteAddr,
		LocalAddr:         c.localAddr,
		TLSActive:         c.tlsActive,
		TPDUSize:          c.tpduSize,
		MaxPDUSize:        c.maxPDUSize,
		PeerVersion:       c.peerVer,
		PeerFeatures:      c.peerFeat,
		BilateralTableID:  c.bltID,
		LastError:         c.lastErr,
		TotalSent:         c.totalSent.Load(),
		TotalOK:           c.totalOK.Load(),
		TotalErr:          c.totalErr.Load(),
		Reports:           c.totalRpt.Load(),
		Events:            c.totalEvt.Load(),
		InfoMessagesCount: c.totalIM.Load(),
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.dataMu.Lock()
	rpts := append([]ReportRecord(nil), c.reports...)
	evts := append([]EventRecord(nil), c.events...)
	ims := append([]InfoMessageRecord(nil), c.imMessages...)
	subs := make([]SubscribedDSTS, 0, len(c.subs))
	for _, s := range c.subs {
		subs = append(subs, s)
	}
	c.dataMu.Unlock()
	return map[string]any{
		"config":        c.GetConfig(),
		"status":        c.Status(),
		"reports":       rpts,
		"events":        evts,
		"infoMessages":  ims,
		"polls":         c.ListPolls(),
		"subscriptions": subs,
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("ICCP 客户端已在运行", "ICCP client is already running"))
	}
	c.cfg = cfg
	c.remoteAddr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	c.stopCh = make(chan struct{})
	c.reconnectCh = make(chan bool, 1)
	stopCh := c.stopCh
	rch := c.reconnectCh
	c.mu.Unlock()

	conn, tlsOn, tpdu, maxPDU, err := c.dialAndAssociate(cfg)
	if err != nil {
		c.mu.Lock()
		c.lastErr = err.Error()
		c.connState = StateDisconnected
		c.mu.Unlock()
		c.logSys("ERROR", core.Tr("连接 ICCP 服务端失败: ", "Failed to connect to ICCP server: ")+err.Error(), true)
		c.emitSnapshot()
		return err
	}

	c.mu.Lock()
	c.running = true
	c.conn = conn
	c.tlsActive = tlsOn
	c.localAddr = conn.LocalAddr().String()
	c.tpduSize = tpdu
	c.maxPDUSize = maxPDU
	c.connState = StateConnected
	c.lastErr = ""
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已建立 ICCP 关联: %s (TLS=%v, TPDU=%d, MaxPDU=%d)", "Established ICCP association: %s (TLS=%v, TPDU=%d, MaxPDU=%d)"), c.remoteAddr, tlsOn, tpdu, maxPDU), false)
	c.emitSnapshot()

	c.wg.Add(2)
	go c.connManagerLoop(conn, stopCh, rch)
	go c.pollLoop(stopCh)

	if cfg.AutoBootstrap {
		go c.bootstrapAndResubscribe(false)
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
	stopCh := c.stopCh
	conn := c.conn
	c.conn = nil
	c.connState = StateStopped
	c.localAddr = ""
	tpdu := c.tpduSize
	acseCtx := c.acseCtxID
	mmsCtx := c.mmsCtxID
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		c.writeMu.Lock()
		_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		if frames, err := mms.EncodeCOTPDataFrames(mms.EncodeSessionDT(mms.EncodePresData(mmsCtx, mms.EncodeConcludeRequest())), tpdu); err == nil {
			for _, f := range frames {
				_, _ = conn.Write(f)
			}
		}
		if frames, err := mms.EncodeCOTPDataFrames(mms.EncodeSessionSimple(mms.SPDUFinish, mms.EncodePresData(acseCtx, mms.EncodeRLRQ())), tpdu); err == nil {
			for _, f := range frames {
				_, _ = conn.Write(f)
			}
		}
		c.writeMu.Unlock()
		_ = conn.Close()
	}
	c.failAllPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	c.wg.Wait()
	c.logSys("STOP", core.Tr("ICCP 客户端已停止", "ICCP client stopped"), false)
	c.emitSnapshot()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	conn := c.conn
	c.connState = StateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	select {
	case rch <- true:
	default:
	}
	c.emitSnapshot()
	return nil
}

func (c *Client) dialAndAssociate(cfg ClientConfig) (net.Conn, bool, int, int, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	dialer := net.Dialer{Timeout: timeout, KeepAlive: time.Duration(cfg.KeepAliveSec) * time.Second}

	var conn net.Conn
	var err error
	tlsOn := false
	if cfg.TLSMode != TLSModeOff {
		tcfg, terr := buildClientTLSConfig(cfg)
		if terr != nil {
			return nil, false, 0, 0, terr
		}
		conn, err = tls.DialWithDialer(&dialer, "tcp", addr, tcfg)
		tlsOn = true
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return nil, false, 0, 0, fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}
	cleanup := func(e error) (net.Conn, bool, int, int, error) {
		_ = conn.Close()
		return nil, false, 0, 0, e
	}

	osi := cfg.toOSIParams()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 1. COTP CR -> CC
	crFrame, err := mms.EncodeCOTPConnect(mms.COTPCodeCR, 0, 1, osi.TPDUSize, osi.CallingTSAP, osi.CalledTSAP)
	if err != nil {
		return cleanup(err)
	}
	if _, err := conn.Write(crFrame); err != nil {
		return cleanup(fmt.Errorf(core.Tr("发送 COTP CR 失败: %w", "Failed to send COTP CR: %w"), err))
	}
	crPkt, _ := ParseCOTPExt(crFrame[4:])
	crSum, crFields := DescribeCOTPExt(crFrame, crPkt)
	c.logFrame(core.DirTX, addr, "CR", nil, crSum, crFrame, crFields, false)

	cotpCCBytes, rawCC, err := mms.ReadTPKT(conn)
	if err != nil {
		return cleanup(fmt.Errorf(core.Tr("接收 COTP CC 失败: %w", "Failed to receive COTP CC: %w"), err))
	}
	ccPkt, err := ParseCOTPExt(cotpCCBytes)
	if err != nil || ccPkt.Code != mms.COTPCodeCC {
		return cleanup(fmt.Errorf(core.Tr("COTP CC 校验失败: %v", "COTP CC validation failed: %v"), err))
	}
	ccSum, ccFields := DescribeCOTPExt(rawCC, ccPkt)
	c.logFrame(core.DirRX, addr, "CC", nil, ccSum, rawCC, ccFields, false)
	negTPDU := ccPkt.TPDUSize
	if negTPDU < mms.MinTPDUSize {
		negTPDU = mms.DefaultTPDUSize
	}

	// 2. Session CN + Pres CP + ACSE AARQ (with direct-reference OID) + MMS Initiate-Request
	initReq := mms.EncodeInitiatePDU(false, mms.DefaultInitiateParams(cfg.MaxPDUSize))
	aarq := EncodeAARQExt(osi, 3, initReq)
	cp := mms.EncodePresCP(osi.CallingPSEL, osi.CalledPSEL, 1, 3, aarq)
	cn := mms.EncodeSessionCN(osi.CallingSSEL, osi.CalledSSEL, cp)
	frames, err := mms.EncodeCOTPDataFrames(cn, negTPDU)
	if err != nil {
		return cleanup(err)
	}
	for _, f := range frames {
		if _, err := conn.Write(f); err != nil {
			return cleanup(fmt.Errorf(core.Tr("发送 AARQ/Initiate 失败: %w", "Failed to send AARQ/Initiate: %w"), err))
		}
	}
	aarqParsed, _ := ParseACSEExt(aarq)
	c.logICCP(core.DirTX, addr, initReq, RedactAARQPasswordBytes(aarq), "TPKT+COTP+Sess(CN)+Pres(CP)+ACSE(AARQ)+MMS", &aarqParsed)

	var reasm []byte
	for {
		cBytes, _, err := mms.ReadTPKT(conn)
		if err != nil {
			return cleanup(fmt.Errorf(core.Tr("接收 AARE/Initiate 失败: %w", "Failed to receive AARE/Initiate: %w"), err))
		}
		p, err := ParseCOTPExt(cBytes)
		if err != nil || p.Code != mms.COTPCodeDT {
			return cleanup(fmt.Errorf(core.Tr("等待 AARE 收到异常 COTP 帧: %v", "Unexpected COTP frame waiting for AARE: %v"), err))
		}
		reasm = append(reasm, p.Payload...)
		if p.EOT {
			break
		}
	}
	spdu, err := ParseSessionExt(reasm)
	if err != nil || spdu.Code != mms.SPDUAccept {
		return cleanup(fmt.Errorf(core.Tr("Session AC 校验失败: %v", "Session AC validation failed: %v"), err))
	}
	presInfo, presOK, presRes, err := ParsePresConnectExt(spdu.UserData)
	if err != nil || !presOK {
		return cleanup(fmt.Errorf(core.Tr("Presentation CPA 失败 (res=%d): %v", "Presentation CPA failed (res=%d): %v"), presRes, err))
	}
	acse, err := ParseACSEExt(presInfo.UserData)
	if err != nil || acse.Tag != mms.ACSEAARE {
		return cleanup(fmt.Errorf(core.Tr("ACSE AARE 解析失败: %v", "ACSE AARE decode failed: %v"), err))
	}
	if acse.Result != 0 {
		c.logICCP(core.DirRX, addr, acse.MMSUserData, presInfo.UserData, "TPKT+COTP+Sess(AC)+Pres(CPA)+ACSE(AARE-REJECT)+MMS", &acse)
		return cleanup(fmt.Errorf(core.Tr("服务端拒绝 ICCP 关联 (ACSE result=%d，请检查 AP-Title/BLT/密码)", "Server rejected ICCP association (ACSE result=%d; check AP-Title/BLT/password)"), acse.Result))
	}
	c.logICCP(core.DirRX, addr, acse.MMSUserData, presInfo.UserData, "TPKT+COTP+Sess(AC)+Pres(CPA)+ACSE(AARE)+MMS", &acse)

	negMaxPDU := cfg.MaxPDUSize
	if tlv, _, err := mms.DecodeTLV(acse.MMSUserData); err == nil && tlv.Match(mms.ClassContext, mms.PDUInitiateResponse) {
		p, _ := mms.ParseInitiatePDU(tlv)
		if p.LocalDetail > 0 {
			negMaxPDU = int(p.LocalDetail)
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, tlsOn, negTPDU, negMaxPDU, nil
}

func (c *Client) connManagerLoop(initial net.Conn, stopCh <-chan struct{}, rch <-chan bool) {
	defer c.wg.Done()
	conn := initial
	for {
		c.readLoop(conn, stopCh)
		_ = conn.Close()
		c.failAllPending(errors.New(core.Tr("ICCP 连接已断开", "ICCP connection closed")))

		select {
		case <-stopCh:
			return
		default:
		}

		c.mu.Lock()
		c.conn = nil
		c.localAddr = ""
		cfg := c.cfg
		if c.lastErr == "" {
			c.lastErr = core.Tr("服务端关闭关联", "Server closed association")
		}
		if cfg.AutoReconnect {
			c.connState = StateReconnecting
		} else {
			c.connState = StateDisconnected
		}
		c.mu.Unlock()
		c.emitSnapshot()
		c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("ICCP 关联已断开: %s", "ICCP association closed: %s"), c.remoteAddr), true)
		if !cfg.AutoReconnect {
			return
		}

		for {
			t := time.NewTimer(time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond)
			select {
			case <-stopCh:
				t.Stop()
				return
			case <-rch:
				t.Stop()
			case <-t.C:
			}
			next, tlsOn, tpdu, maxPDU, err := c.dialAndAssociate(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastErr = err.Error()
				c.mu.Unlock()
				c.emitSnapshot()
				c.logSys("ERROR", core.Tr("ICCP 重连失败: ", "ICCP reconnect failed: ")+err.Error(), true)
				continue
			}
			conn = next
			c.mu.Lock()
			c.conn = conn
			c.tlsActive = tlsOn
			c.localAddr = conn.LocalAddr().String()
			c.tpduSize = tpdu
			c.maxPDUSize = maxPDU
			c.connState = StateConnected
			c.lastErr = ""
			c.mu.Unlock()
			c.emitSnapshot()
			c.logSys("RECONNECT", core.Tr("ICCP 重新关联成功", "ICCP re-associated successfully"), false)
			if cfg.AutoBootstrap {
				go c.bootstrapAndResubscribe(cfg.AutoResubscribe)
			}
			break
		}
	}
}

func (c *Client) readLoop(conn net.Conn, stopCh <-chan struct{}) {
	var reasm []byte
	for {
		cBytes, _, err := mms.ReadTPKT(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				c.mu.Lock()
				c.lastErr = err.Error()
				c.mu.Unlock()
			}
			return
		}
		pkt, err := ParseCOTPExt(cBytes)
		if err != nil || pkt.Code == mms.COTPCodeDR || pkt.Code == COTPCodeER {
			return
		}
		if pkt.Code != mms.COTPCodeDT {
			continue
		}
		reasm = append(reasm, pkt.Payload...)
		if !pkt.EOT {
			continue
		}
		spduBytes := reasm
		reasm = nil
		spdu, err := ParseSessionExt(spduBytes)
		if err != nil || spdu.Code == mms.SPDUFinish || spdu.Code == mms.SPDUAbort || spdu.Code == mms.SPDUDisconnect || spdu.Code == SPDURefuse {
			return
		}
		if spdu.Code != mms.SPDUData {
			continue
		}
		_, mmsPDU, err := mms.ParsePresData(spdu.UserData)
		if err != nil {
			continue
		}
		c.handleIncomingMMS(mmsPDU)
	}
}

func (c *Client) handleIncomingMMS(mmsPDU []byte) {
	c.logICCP(core.DirRX, c.remoteAddr, mmsPDU, mmsPDU, "TPKT+COTP+Sess(DT)+Pres+MMS", nil)
	tlv, _, err := mms.DecodeTLV(mmsPDU)
	if err != nil {
		return
	}

	if tlv.Number == mms.PDUUnconfirmed {
		sub, serr := mms.DecodeAllTLVs(tlv.Value)
		if serr == nil && len(sub) > 0 && sub[0].Match(mms.ClassContext, UnconfEventNotification) {
			if ev, derr := DecodeEventNotification(tlv); derr == nil {
				c.dataMu.Lock()
				c.nextEvtID++
				c.events = append(c.events, EventRecord{
					ID:    c.nextEvtID,
					Time:  time.Now().Format("15:04:05.000"),
					Event: ev,
				})
				if len(c.events) > maxClientRing {
					c.events = c.events[len(c.events)-maxClientRing:]
				}
				c.dataMu.Unlock()
				c.totalEvt.Add(1)
				c.emitSnapshot()
			}
			return
		}

		if ir, derr := mms.DecodeInformationReport(tlv); derr == nil {
			// Check Block 4 Information Message pair [Info_Mess_Header, Info_Buff_XX]
			if !ir.Spec.IsListName && len(ir.Spec.Variables) >= 2 && ir.Spec.Variables[0].ItemID == VarInfoMessHeader && len(ir.Results) >= 2 {
				cfg := c.GetConfig()
				hdrDV := ir.Results[0].Value
				bufDV := ir.Results[1].Value
				if hdrDV != nil && bufDV != nil {
					if hdr, herr := DecodeInfoMessHeaderDV(*hdrDV); herr == nil {
						capBytes, ok := ParseInfoBuffCapacity(ir.Spec.Variables[1].ItemID)
						raw, _ := mms.ParseHexString(bufDV.StrVal)
						valid := ok && len(raw) == capBytes && hdr.MsgSize >= 0 && int(hdr.MsgSize) <= capBytes
						rec := InfoMessageRecord{
							Direction:  "in",
							Domain:     ir.Spec.Variables[0].DomainID,
							Header:     hdr,
							BufferName: ir.Spec.Variables[1].ItemID,
							Capacity:   capBytes,
							Valid:      valid,
						}
						if cfg.ShowIMPayloadInLog {
							rec.PayloadHex = TruncStr(bufDV.StrVal, 256)
							trim := raw
							if hdr.MsgSize >= 0 && int(hdr.MsgSize) <= len(raw) {
								trim = raw[:hdr.MsgSize]
							}
							rec.PayloadText = TruncStr(string(trim), 256)
						} else {
							rec.PayloadText = fmt.Sprintf("<redacted %d bytes>", hdr.MsgSize)
						}
						c.dataMu.Lock()
						c.nextIMID++
						rec.ID = c.nextIMID
						rec.Time = time.Now().Format("15:04:05.000")
						c.imMessages = append(c.imMessages, rec)
						if len(c.imMessages) > maxClientRing {
							c.imMessages = c.imMessages[len(c.imMessages)-maxClientRing:]
						}
						c.dataMu.Unlock()
						c.totalIM.Add(1)
						c.emitSnapshot()
						return
					}
				}
			}

			target := ir.Spec.ListName.String()
			if !ir.Spec.IsListName && len(ir.Spec.Variables) > 0 {
				target = ir.Spec.Variables[0].String()
			}
			c.dataMu.Lock()
			c.nextRptID++
			c.reports = append(c.reports, ReportRecord{
				ID:      c.nextRptID,
				Time:    time.Now().Format("15:04:05.000"),
				Target:  target,
				Results: ir.Results,
				RawHex:  mms.FormatHex(mmsPDU),
			})
			if len(c.reports) > maxClientRing {
				c.reports = c.reports[len(c.reports)-maxClientRing:]
			}
			c.dataMu.Unlock()
			c.totalRpt.Add(1)
			c.emitSnapshot()
		}
		return
	}

	var invID uint32
	switch tlv.Number {
	case mms.PDUConfirmedResponse:
		if dec, err := mms.DecodeConfirmedPDU(tlv); err == nil {
			invID = dec.InvokeID
		} else {
			return
		}
	case mms.PDUConfirmedError:
		if de, err := DecodeConfirmedErrorExt(tlv); err == nil {
			invID = de.InvokeID
		} else {
			return
		}
	default:
		return
	}

	c.pendMu.Lock()
	ch, ok := c.pending[invID]
	if ok {
		delete(c.pending, invID)
	}
	c.pendMu.Unlock()
	if ok {
		ch <- pendingICCP{raw: mmsPDU, tlv: tlv}
	}
}

func (c *Client) sendConfirmed(pduBuilder func(invokeID uint32) ([]byte, error)) (pendingICCP, float64, error) {
	c.mu.RLock()
	conn := c.conn
	tpdu := c.tpduSize
	ctxID := c.mmsCtxID
	timeout := time.Duration(c.cfg.ResponseTimeoutMs) * time.Millisecond
	stopCh := c.stopCh
	c.mu.RUnlock()
	if conn == nil {
		return pendingICCP{}, 0, errors.New(core.Tr("ICCP 尚未关联", "ICCP is not associated"))
	}

	ch := make(chan pendingICCP, 1)
	c.pendMu.Lock()
	c.nextInv++
	if c.nextInv == 0 {
		c.nextInv = 1
	}
	invID := c.nextInv
	c.pending[invID] = ch
	c.pendMu.Unlock()

	pdu, err := pduBuilder(invID)
	if err != nil {
		c.pendMu.Lock()
		delete(c.pending, invID)
		c.pendMu.Unlock()
		return pendingICCP{}, 0, err
	}
	frames, err := mms.EncodeCOTPDataFrames(mms.EncodeSessionDT(mms.EncodePresData(ctxID, pdu)), tpdu)
	if err != nil {
		c.pendMu.Lock()
		delete(c.pending, invID)
		c.pendMu.Unlock()
		return pendingICCP{}, 0, err
	}
	t0 := time.Now()
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	for _, f := range frames {
		_, err = conn.Write(f)
		if err != nil {
			break
		}
	}
	c.writeMu.Unlock()
	if err != nil {
		c.pendMu.Lock()
		delete(c.pending, invID)
		c.pendMu.Unlock()
		c.totalErr.Add(1)
		return pendingICCP{}, 0, err
	}
	c.totalSent.Add(1)
	c.logICCP(core.DirTX, c.remoteAddr, pdu, pdu, "TPKT+COTP+Sess(DT)+Pres+MMS", nil)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rep := <-ch:
		lat := float64(time.Since(t0).Microseconds()) / 1000.0
		if rep.err != nil {
			c.totalErr.Add(1)
			return rep, lat, rep.err
		}
		if rep.tlv.Match(mms.ClassContext, mms.PDUConfirmedError) {
			de, _ := DecodeConfirmedErrorExt(rep.tlv)
			c.totalErr.Add(1)
			return rep, lat, fmt.Errorf("MMS Error [%s] code=%d %s", ErrorClassNameExt(de.ErrClass), de.ErrCode, de.Desc)
		}
		c.totalOK.Add(1)
		c.emitSnapshot()
		return rep, lat, nil
	case <-timer.C:
		c.pendMu.Lock()
		delete(c.pending, invID)
		c.pendMu.Unlock()
		c.totalErr.Add(1)
		return pendingICCP{}, 0, fmt.Errorf(core.Tr("ICCP 请求超时 (invokeID=%d)", "ICCP request timed out (invokeID=%d)"), invID)
	case <-stopCh:
		c.pendMu.Lock()
		delete(c.pending, invID)
		c.pendMu.Unlock()
		return pendingICCP{}, 0, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

func (c *Client) sendUnconfirmed(pdu []byte) error {
	c.mu.RLock()
	conn := c.conn
	tpdu := c.tpduSize
	ctxID := c.mmsCtxID
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("ICCP 尚未关联", "ICCP is not associated"))
	}
	frames, err := mms.EncodeCOTPDataFrames(mms.EncodeSessionDT(mms.EncodePresData(ctxID, pdu)), tpdu)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	for _, f := range frames {
		if _, err := conn.Write(f); err != nil {
			c.writeMu.Unlock()
			return err
		}
	}
	c.writeMu.Unlock()
	c.totalSent.Add(1)
	c.logICCP(core.DirTX, c.remoteAddr, pdu, pdu, "TPKT+COTP+Sess(DT)+Pres+MMS(IM)", nil)
	return nil
}

// --- ICCP Bootstrap & Auto-Resubscribe ---

func (c *Client) bootstrapAndResubscribe(resub bool) {
	cfg := c.GetConfig()
	verName := VarTASE2Version
	if cfg.CompatLegacyVersionVar {
		verName = VarLegacyTASE2Version
	}
	var peerVer, peerFeat, bltID string
	if res, err := c.Read(mms.VariableAccessSpec{Variables: []mms.ObjectName{
		{Scope: "vmd", ItemID: verName},
		{Scope: "vmd", ItemID: VarSupportedFeatures},
	}}); err == nil {
		if arr, ok := res["results"].([]mms.AccessResult); ok {
			if len(arr) > 0 && arr[0].OK && arr[0].Value != nil {
				if maj, min, e := DecodeTASE2VersionDV(*arr[0].Value); e == nil {
					peerVer = fmt.Sprintf("%d.%d", maj, min)
				}
			}
			if len(arr) > 1 && arr[1].OK && arr[1].Value != nil {
				if _, lbl, e := DecodeSupportedFeatures(*arr[1].Value); e == nil {
					peerFeat = lbl
				}
			}
		}
	}
	if doms, _, _, err := c.GetNameList(mms.ObjClassDomain, "vmd", "", ""); err == nil && len(doms) > 0 {
		if res, err := c.Read(mms.VariableAccessSpec{Variables: []mms.ObjectName{
			{Scope: "domain", DomainID: doms[0], ItemID: VarBilateralTableID},
		}}); err == nil {
			if arr, ok := res["results"].([]mms.AccessResult); ok && len(arr) > 0 && arr[0].OK && arr[0].Value != nil {
				bltID = arr[0].Value.StrVal
			}
		}
	}
	c.mu.Lock()
	c.peerVer = peerVer
	c.peerFeat = peerFeat
	c.bltID = bltID
	c.mu.Unlock()
	c.emitSnapshot()

	if resub {
		c.dataMu.Lock()
		saved := make([]SubscribedDSTS, 0, len(c.subs))
		for _, s := range c.subs {
			saved = append(saved, s)
		}
		c.dataMu.Unlock()
		for _, s := range saved {
			_, _ = c.StartDSTransferSet(s.Domain, s.TSName, s.Params)
		}
	}
}

// --- Block 1 Services ---

func (c *Client) Identify() (map[string]any, error) {
	rep, lat, err := c.sendConfirmed(func(id uint32) ([]byte, error) {
		return mms.EncodeIdentifyReq(id), nil
	})
	if err != nil {
		return nil, err
	}
	dec, err := mms.DecodeConfirmedPDU(rep.tlv)
	if err != nil {
		return nil, err
	}
	sub, _ := mms.DecodeAllTLVs(dec.ServiceTLV.Value)
	info := IdentifyInfo{}
	for _, f := range sub {
		switch f.Number {
		case 0:
			info.VendorName = string(f.Value)
		case 1:
			info.ModelName = string(f.Value)
		case 2:
			info.Revision = string(f.Value)
		}
	}
	return map[string]any{"identify": info, "latencyMs": lat}, nil
}

func (c *Client) GetNameList(objClass int64, scope, domainID, continueAfter string) ([]string, bool, float64, error) {
	rep, lat, err := c.sendConfirmed(func(id uint32) ([]byte, error) {
		if scope == "aa" {
			return EncodeGetNameListReqAA(id, objClass, continueAfter), nil
		}
		dom := domainID
		if scope == "vmd" {
			dom = ""
		}
		return mms.EncodeGetNameListReq(id, objClass, dom, continueAfter), nil
	})
	if err != nil {
		return nil, false, lat, err
	}
	dec, err := mms.DecodeConfirmedPDU(rep.tlv)
	if err != nil {
		return nil, false, lat, err
	}
	sub, _ := mms.DecodeAllTLVs(dec.ServiceTLV.Value)
	var names []string
	more := false
	for _, f := range sub {
		if f.Match(mms.ClassContext, 0) {
			ids, _ := mms.DecodeAllTLVs(f.Value)
			for _, idTLV := range ids {
				names = append(names, string(idTLV.Value))
			}
		} else if f.Match(mms.ClassContext, 1) {
			more = mms.DecodeBool(f.Value)
		}
	}
	return names, more, lat, nil
}

func (c *Client) BrowseModel() (map[string]any, error) {
	fetchAll := func(cls int64, scope, dom string) []string {
		var all []string
		ca := ""
		for i := 0; i < 20; i++ {
			page, more, _, err := c.GetNameList(cls, scope, dom, ca)
			if err != nil || len(page) == 0 {
				break
			}
			all = append(all, page...)
			if !more {
				break
			}
			ca = page[len(page)-1]
		}
		return all
	}
	domains := fetchAll(mms.ObjClassDomain, "vmd", "")
	vmdVars := fetchAll(mms.ObjClassNamedVariable, "vmd", "")
	aaVars := fetchAll(mms.ObjClassNamedVariable, "aa", "")
	domVars := make(map[string][]string, len(domains))
	domDS := make(map[string][]string, len(domains))
	for _, d := range domains {
		domVars[d] = fetchAll(mms.ObjClassNamedVariable, "domain", d)
		domDS[d] = fetchAll(mms.ObjClassNamedVariableList, "domain", d)
	}
	return map[string]any{
		"domains": domains,
		"vmdVars": vmdVars,
		"aaVars":  aaVars,
		"domVars": domVars,
		"domDS":   domDS,
	}, nil
}

func (c *Client) Read(spec mms.VariableAccessSpec) (map[string]any, error) {
	rep, lat, err := c.sendConfirmed(func(id uint32) ([]byte, error) {
		return mms.EncodeReadReq(id, false, spec), nil
	})
	if err != nil {
		return nil, err
	}
	dec, err := mms.DecodeConfirmedPDU(rep.tlv)
	if err != nil {
		return nil, err
	}
	sub, _ := mms.DecodeAllTLVs(dec.ServiceTLV.Value)
	var results []mms.AccessResult
	for _, f := range sub {
		if f.Match(mms.ClassContext, 1) {
			results, err = mms.DecodeAccessResults(f.Value)
			if err != nil {
				return nil, err
			}
		}
	}
	return map[string]any{"results": results, "latencyMs": lat, "rspHex": mms.FormatHex(rep.raw)}, nil
}

func (c *Client) Write(spec mms.VariableAccessSpec, values []mms.DataValue) (map[string]any, error) {
	rep, lat, err := c.sendConfirmed(func(id uint32) ([]byte, error) {
		return mms.EncodeWriteReq(id, spec, values)
	})
	if err != nil {
		return nil, err
	}
	dec, err := mms.DecodeConfirmedPDU(rep.tlv)
	if err != nil {
		return nil, err
	}
	sub, _ := mms.DecodeAllTLVs(dec.ServiceTLV.Value)
	results := make([]mms.WriteResult, 0, len(sub))
	for _, f := range sub {
		if f.Match(mms.ClassContext, 1) {
			results = append(results, mms.WriteResult{OK: true})
		} else if f.Match(mms.ClassContext, 0) {
			code := mms.DecodeInt(f.Value)
			results = append(results, mms.WriteResult{OK: false, ErrorCode: code, ErrorName: mms.DataAccessErrorName(code)})
		}
	}
	return map[string]any{"results": results, "latencyMs": lat, "rspHex": mms.FormatHex(rep.raw)}, nil
}

func (c *Client) GetVarAttrs(on mms.ObjectName) (map[string]any, error) {
	rep, lat, err := c.sendConfirmed(func(id uint32) ([]byte, error) {
		return mms.EncodeGetVarAccessAttrsReq(id, on), nil
	})
	if err != nil {
		return nil, err
	}
	dec, err := mms.DecodeConfirmedPDU(rep.tlv)
	if err != nil {
		return nil, err
	}
	sub, _ := mms.DecodeAllTLVs(dec.ServiceTLV.Value)
	var deletable bool
	var typeSpec string
	var rawTypeHex string
	for _, f := range sub {
		if f.Match(mms.ClassContext, 0) {
			deletable = mms.DecodeBool(f.Value)
		} else if f.Match(mms.ClassContext, 2) {
			if inner, _, err := mms.DecodeTLV(f.Value); err == nil {
				typeSpec = SummarizeTypeSpecTLV(inner)
				rawTypeHex = mms.FormatHex(inner.Raw)
			}
		}
	}
	return map[string]any{"deletable": deletable, "typeSpec": typeSpec, "typeSpecHex": rawTypeHex, "latencyMs": lat}, nil
}

func (c *Client) DefineDataSet(listName mms.ObjectName, members []mms.ObjectName) (map[string]any, error) {
	rep, lat, err := c.sendConfirmed(func(id uint32) ([]byte, error) {
		return mms.EncodeDefineNamedVarListReq(id, listName, members), nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "latencyMs": lat, "rspHex": mms.FormatHex(rep.raw)}, nil
}

func (c *Client) GetDataSetAttrs(listName mms.ObjectName) (map[string]any, error) {
	rep, lat, err := c.sendConfirmed(func(id uint32) ([]byte, error) {
		return mms.EncodeGetNamedVarListAttrsReq(id, listName), nil
	})
	if err != nil {
		return nil, err
	}
	dec, err := mms.DecodeConfirmedPDU(rep.tlv)
	if err != nil {
		return nil, err
	}
	sub, _ := mms.DecodeAllTLVs(dec.ServiceTLV.Value)
	var deletable bool
	var members []mms.ObjectName
	for _, f := range sub {
		if f.Match(mms.ClassContext, 0) {
			deletable = mms.DecodeBool(f.Value)
		} else if f.Match(mms.ClassContext, 1) {
			items, _ := mms.DecodeAllTLVs(f.Value)
			for _, it := range items {
				cf, _ := mms.DecodeAllTLVs(it.Value)
				if len(cf) > 0 && cf[0].Match(mms.ClassContext, 0) {
					if onTLV, _, e := mms.DecodeTLV(cf[0].Value); e == nil {
						if on, oe := mms.DecodeObjectName(onTLV); oe == nil {
							members = append(members, on)
						}
					}
				}
			}
		}
	}
	return map[string]any{"deletable": deletable, "members": members, "latencyMs": lat}, nil
}

func (c *Client) DeleteDataSet(listName mms.ObjectName) (map[string]any, error) {
	rep, lat, err := c.sendConfirmed(func(id uint32) ([]byte, error) {
		return mms.EncodeDeleteNamedVarListReq(id, []mms.ObjectName{listName}), nil
	})
	if err != nil {
		return nil, err
	}
	dec, err := mms.DecodeConfirmedPDU(rep.tlv)
	if err != nil {
		return nil, err
	}
	sub, _ := mms.DecodeAllTLVs(dec.ServiceTLV.Value)
	var matched, deleted uint64
	for _, f := range sub {
		if f.Match(mms.ClassContext, 0) {
			matched = mms.DecodeUint(f.Value)
		} else if f.Match(mms.ClassContext, 1) {
			deleted = mms.DecodeUint(f.Value)
		}
	}
	return map[string]any{"matched": matched, "deleted": deleted, "latencyMs": lat}, nil
}

// --- Block 2 DSTS Services ---

func (c *Client) AllocDSTransferSet(domain string) (mms.ObjectName, error) {
	res, err := c.Read(mms.VariableAccessSpec{
		Variables: []mms.ObjectName{{Scope: "domain", DomainID: domain, ItemID: VarNextDSTransferSet}},
	})
	if err != nil {
		return mms.ObjectName{}, err
	}
	arr, _ := res["results"].([]mms.AccessResult)
	if len(arr) == 0 || !arr[0].OK || arr[0].Value == nil {
		return mms.ObjectName{}, errors.New(core.Tr("无法分配 DSTransferSet", "Failed to allocate DSTransferSet"))
	}
	on, _, err := DecodeTASE2ObjectName(*arr[0].Value, c.GetConfig().CompatTwoFieldDataSetName)
	return on, err
}

func (c *Client) StartDSTransferSet(domain, tsName string, params DSTransferSetParams) (map[string]any, error) {
	params.Status = true
	dv := EncodeDSTransferSetDV(params, c.GetConfig().CompatTwoFieldDataSetName)
	res, err := c.Write(mms.VariableAccessSpec{
		Variables: []mms.ObjectName{{Scope: "domain", DomainID: domain, ItemID: tsName}},
	}, []mms.DataValue{dv})
	if err != nil {
		return nil, err
	}
	if wrs, ok := res["results"].([]mms.WriteResult); ok && len(wrs) > 0 && wrs[0].OK {
		c.dataMu.Lock()
		c.subs[domain+"/"+tsName] = SubscribedDSTS{Domain: domain, TSName: tsName, Params: params}
		c.dataMu.Unlock()
		c.emitSnapshot()
	}
	return res, nil
}

func (c *Client) StopDSTransferSet(domain, tsName string, params DSTransferSetParams) (map[string]any, error) {
	params.Status = false
	dv := EncodeDSTransferSetDV(params, c.GetConfig().CompatTwoFieldDataSetName)
	res, err := c.Write(mms.VariableAccessSpec{
		Variables: []mms.ObjectName{{Scope: "domain", DomainID: domain, ItemID: tsName}},
	}, []mms.DataValue{dv})
	if err != nil {
		return nil, err
	}
	c.dataMu.Lock()
	delete(c.subs, domain+"/"+tsName)
	c.dataMu.Unlock()
	c.emitSnapshot()
	return res, nil
}

// --- Block 4 Information Message Services ---

func (c *Client) SetIMTransferSet(enabled bool) (map[string]any, error) {
	return c.Write(mms.VariableAccessSpec{
		Variables: []mms.ObjectName{{Scope: "aa", ItemID: VarIMTransferSet}},
	}, []mms.DataValue{{Type: "boolean", BoolVal: enabled}})
}

func (c *Client) SendInfoMessage(domain string, infoRef, localRef, msgID int32, capacity int, text string) error {
	if capacity <= 0 {
		capacity = 64
	}
	if capacity > 4096 {
		capacity = 4096
	}
	payload := []byte(text)
	if len(payload) > capacity {
		return fmt.Errorf(core.Tr("消息长度 %d 超出缓冲区容量 %d", "Message length %d exceeds buffer capacity %d"), len(payload), capacity)
	}
	padded := make([]byte, capacity)
	copy(padded, payload)
	hdr := InfoMessHeader{InfoRef: infoRef, LocalRef: localRef, MsgID: msgID, MsgSize: int32(len(payload))}
	bufName := fmt.Sprintf("Info_Buff_%d", capacity)
	scope := "domain"
	if domain == "" {
		scope = "vmd"
	}
	spec := mms.VariableAccessSpec{
		Variables: []mms.ObjectName{
			{Scope: scope, DomainID: domain, ItemID: VarInfoMessHeader},
			{Scope: scope, DomainID: domain, ItemID: bufName},
		},
	}
	hdrDV := EncodeInfoMessHeaderDV(hdr)
	bufDV := mms.DataValue{Type: "octet-string", StrVal: mms.FormatHex(padded)}
	pdu, err := mms.EncodeUnconfirmedInfoReport(mms.EncodeVarAccessSpec(spec), []mms.AccessResult{
		{OK: true, Value: &hdrDV},
		{OK: true, Value: &bufDV},
	})
	if err != nil {
		return err
	}
	if err := c.sendUnconfirmed(pdu); err != nil {
		return err
	}
	cfg := c.GetConfig()
	rec := InfoMessageRecord{
		Direction:  "out",
		Domain:     domain,
		Header:     hdr,
		BufferName: bufName,
		Capacity:   capacity,
		Valid:      true,
	}
	if cfg.ShowIMPayloadInLog {
		rec.PayloadText = TruncStr(text, 256)
		rec.PayloadHex = TruncStr(mms.FormatHex(padded), 256)
	} else {
		rec.PayloadText = fmt.Sprintf("<redacted %d bytes>", len(payload))
	}
	c.dataMu.Lock()
	c.nextIMID++
	rec.ID = c.nextIMID
	rec.Time = time.Now().Format("15:04:05.000")
	c.imMessages = append(c.imMessages, rec)
	if len(c.imMessages) > maxClientRing {
		c.imMessages = c.imMessages[len(c.imMessages)-maxClientRing:]
	}
	c.dataMu.Unlock()
	c.totalIM.Add(1)
	c.emitSnapshot()
	return nil
}

// --- Block 5 Device Control Services ---

func (c *Client) SelectSBO(domain, devName string) (map[string]any, error) {
	scope := "domain"
	if domain == "" {
		scope = "vmd"
	}
	return c.Read(mms.VariableAccessSpec{
		Variables: []mms.ObjectName{{Scope: scope, DomainID: domain, ItemID: devName + "_SBO"}},
	})
}

func (c *Client) OperateDevice(domain, devName string, dv mms.DataValue) (map[string]any, error) {
	scope := "domain"
	if domain == "" {
		scope = "vmd"
	}
	return c.Write(mms.VariableAccessSpec{
		Variables: []mms.ObjectName{{Scope: scope, DomainID: domain, ItemID: devName}},
	}, []mms.DataValue{dv})
}

func (c *Client) GetTag(domain, devName string) (map[string]any, error) {
	scope := "domain"
	if domain == "" {
		scope = "vmd"
	}
	res, err := c.Read(mms.VariableAccessSpec{
		Variables: []mms.ObjectName{{Scope: scope, DomainID: domain, ItemID: devName + "_TAG"}},
	})
	if err != nil {
		return nil, err
	}
	if arr, ok := res["results"].([]mms.AccessResult); ok && len(arr) > 0 && arr[0].OK && arr[0].Value != nil {
		if ts, e := DecodeTagValueDV(*arr[0].Value); e == nil {
			res["tag"] = ts
		}
	}
	return res, nil
}

func (c *Client) SetTag(domain, devName string, tag TagState) (map[string]any, error) {
	dv, err := EncodeTagValueDV(tag)
	if err != nil {
		return nil, err
	}
	scope := "domain"
	if domain == "" {
		scope = "vmd"
	}
	return c.Write(mms.VariableAccessSpec{
		Variables: []mms.ObjectName{{Scope: scope, DomainID: domain, ItemID: devName + "_TAG"}},
	}, []mms.DataValue{dv})
}

// --- Polling ---

func (c *Client) ListPolls() []PollTask {
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	return out
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	c.pollMu.Lock()
	prev := make(map[string]PollTask, len(c.polls))
	for _, t := range c.polls {
		prev[t.ID] = t
	}
	next := make([]PollTask, 0, len(tasks))
	for i, t := range tasks {
		if t.ID == "" {
			t.ID = fmt.Sprintf("iccp-poll-%d-%d", time.Now().UnixNano(), i)
		}
		if t.Scope == "" {
			if t.DomainID != "" {
				t.Scope = "domain"
			} else {
				t.Scope = "vmd"
			}
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 1000
		}
		if old, ok := prev[t.ID]; ok {
			t.OkCount = old.OkCount
			t.ErrCount = old.ErrCount
			t.LastLatencyMs = old.LastLatencyMs
			t.LastValue = old.LastValue
			t.LastError = old.LastError
			t.LastAt = old.LastAt
		}
		next = append(next, t)
	}
	c.polls = next
	out := append([]PollTask(nil), c.polls...)
	c.pollMu.Unlock()
	c.emitSnapshot()
	return out
}

func (c *Client) pollLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			connected := c.conn != nil && c.connState == StateConnected
			c.mu.RUnlock()
			if !connected {
				continue
			}
			c.pollMu.Lock()
			tasks := append([]PollTask(nil), c.polls...)
			c.pollMu.Unlock()
			for _, tk := range tasks {
				if !tk.Enabled || tk.ItemID == "" {
					continue
				}
				iv := time.Duration(tk.IntervalMs) * time.Millisecond
				if prev, ok := lastRun[tk.ID]; ok && now.Sub(prev) < iv {
					continue
				}
				c.pollMu.Lock()
				if c.pollInFlight[tk.ID] {
					c.pollMu.Unlock()
					continue
				}
				c.pollInFlight[tk.ID] = true
				c.pollMu.Unlock()
				lastRun[tk.ID] = now

				go func(task PollTask) {
					defer func() {
						c.pollMu.Lock()
						delete(c.pollInFlight, task.ID)
						c.pollMu.Unlock()
					}()
					on := mms.ObjectName{Scope: task.Scope, DomainID: task.DomainID, ItemID: task.ItemID}
					spec := mms.VariableAccessSpec{Variables: []mms.ObjectName{on}}
					if task.IsListName {
						spec = mms.VariableAccessSpec{IsListName: true, ListName: on}
					}
					res, err := c.Read(spec)
					at := time.Now().Format("15:04:05")
					c.pollMu.Lock()
					for i := range c.polls {
						if c.polls[i].ID != task.ID {
							continue
						}
						c.polls[i].LastAt = at
						if err != nil {
							c.polls[i].ErrCount++
							c.polls[i].LastError = err.Error()
						} else {
							c.polls[i].OkCount++
							c.polls[i].LastError = ""
							if lat, ok := res["latencyMs"].(float64); ok {
								c.polls[i].LastLatencyMs = lat
							}
							if arr, ok := res["results"].([]mms.AccessResult); ok {
								parts := make([]string, len(arr))
								for j, r := range arr {
									if r.OK && r.Value != nil {
										parts[j] = TruncStr(mms.FormatDataValue(*r.Value), 96)
									} else {
										parts[j] = "ERR:" + r.ErrorName
									}
								}
								c.polls[i].LastValue = strings.Join(parts, " | ")
							}
						}
						break
					}
					c.pollMu.Unlock()
					c.emitSnapshot()
				}(tk)
			}
		}
	}
}

func (c *Client) ClearReports() {
	c.dataMu.Lock()
	c.reports = nil
	c.events = nil
	c.imMessages = nil
	c.dataMu.Unlock()
	c.emitSnapshot()
}

func (c *Client) ClearStats() {
	c.totalSent.Store(0)
	c.totalOK.Store(0)
	c.totalErr.Store(0)
	c.totalRpt.Store(0)
	c.totalEvt.Store(0)
	c.totalIM.Store(0)
	c.emitSnapshot()
}

func (c *Client) failAllPending(err error) {
	c.pendMu.Lock()
	for id, ch := range c.pending {
		delete(c.pending, id)
		ch <- pendingICCP{err: err}
	}
	c.pendMu.Unlock()
}

func (c *Client) emitSnapshot() {
	if c.host == nil {
		return
	}
	c.host.Emit("iccp:client", c.SnapshotMap())
}

func (c *Client) logICCP(dir core.Direction, peer string, mmsPDU, rawForHex []byte, layerNote string, acseOpt *ACSEExt) {
	if c.host == nil {
		return
	}
	cfg := c.GetConfig()
	sum, invID, fc, fields, isErr := DescribeICCP(mmsPDU, layerNote, acseOpt, cfg.ShowIMPayloadInLog, cfg.compat())
	var tx *uint16
	if invID != nil {
		v := uint16(*invID)
		tx = &v
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		TxID:      tx,
		FC:        fc,
		Summary:   sum,
		RawHex:    mms.FormatHex(rawForHex),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer, fc string, txID *uint16, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		TxID:      txID,
		FC:        fc,
		Summary:   summary,
		RawHex:    mms.FormatHex(raw),
		Fields:    fields,
		IsError:   isErr,
	})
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
