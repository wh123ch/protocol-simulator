package ykc

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type chargerState struct {
	Status        uint8
	Voltage       float64
	Current       float64
	SOC           uint8
	Energy        float64
	ActiveTradeNo string
	SyncedTime    string
}

type Client struct {
	host core.Host

	mu            sync.RWMutex
	cfg           ClientConfig
	running       bool
	conn          net.Conn
	peer          string
	state         string
	lastError     string
	stopCh        chan struct{}
	reconnectCh   chan bool
	writeMu       sync.Mutex
	pendingMu     sync.Mutex
	pending       map[uint16]chan Frame
	seq           atomic.Uint32
	wg            sync.WaitGroup
	charger       chargerState
	history       []HistoryEntry
	autoHBSec     int
	autoRTSec     int
	autoReportGen atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:    host,
		cfg:     DefaultClientConfig(),
		state:   core.ConnStateStopped,
		pending: make(map[uint16]chan Frame),
		charger: chargerState{
			Status:        2, // 空闲
			Voltage:       400.5,
			Current:       0,
			SOC:           78,
			Energy:        18.4321,
			ActiveTradeNo: "20261223000100010000000000000001",
		},
	}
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
		"state":         c.state,
		"lastError":     c.lastError,
		"connected":     c.conn != nil,
		"peer":          c.peer,
		"gunStatus":     c.charger.Status,
		"gunStatusText": gunStatusName(c.charger.Status),
		"activeTradeNo": c.charger.ActiveTradeNo,
		"syncedTime":    c.charger.SyncedTime,
		"autoHBSec":     c.autoHBSec,
		"autoRTSec":     c.autoRTSec,
	}
}

func (c *Client) History() []HistoryEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]HistoryEntry, len(c.history))
	copy(out, c.history)
	return out
}

func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.history = nil
	c.mu.Unlock()
	c.emitStatus()
}

func (c *Client) recordHistory(op, summary, reqHex, rspHex string, isErr bool) {
	c.mu.Lock()
	c.history = append(c.history, HistoryEntry{
		Time: time.Now().Format("15:04:05.000"), Op: op, Summary: summary,
		ReqHex: reqHex, RspHex: rspHex, IsError: isErr,
	})
	if len(c.history) > 60 {
		c.history = c.history[len(c.history)-60:]
	}
	c.mu.Unlock()
	c.emitStatus()
}

func (c *Client) SetChargerState(status uint8, voltage, current float64, soc uint8, energy float64) {
	c.mu.Lock()
	c.charger.Status = status
	c.charger.Voltage = voltage
	c.charger.Current = current
	c.charger.SOC = soc
	c.charger.Energy = energy
	c.mu.Unlock()
	c.emitStatus()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New("云快充客户端已在运行")
	}
	c.cfg = cfg
	c.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
	if err != nil {
		c.setState(core.ConnStateDisconnected, err.Error())
		c.logSys("ERROR", fmt.Sprintf("连接 %s 失败: %v", addr, err), true)
		return err
	}
	peer := conn.RemoteAddr().String()
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.conn = conn
	c.peer = peer
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.emitStatus()
	c.logSys("CONNECT", "已连接到云快充平台 "+peer, false)
	return nil
}

func (c *Client) Stop() error {
	c.autoReportGen.Add(1)
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	conn := c.conn
	c.conn = nil
	stopCh := c.stopCh
	c.autoHBSec = 0
	c.autoRTSec = 0
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.failAllPending(errors.New("客户端已停止"))
	c.wg.Wait()
	c.emitStatus()
	c.logSys("STOP", "云快充客户端已断开并停止", false)
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	running := c.running
	rch := c.reconnectCh
	conn := c.conn
	c.mu.RUnlock()
	if !running {
		return errors.New("客户端未启动")
	}
	if conn != nil {
		_ = conn.Close()
	}
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) SetAutoReport(hbSec, rtSec int) {
	if hbSec < 0 {
		hbSec = 0
	} else if hbSec > 3600 {
		hbSec = 3600
	}
	if rtSec < 0 {
		rtSec = 0
	} else if rtSec > 3600 {
		rtSec = 3600
	}
	gen := c.autoReportGen.Add(1)
	c.mu.Lock()
	c.autoHBSec = hbSec
	c.autoRTSec = rtSec
	stopCh := c.stopCh
	running := c.running
	c.mu.Unlock()
	c.emitStatus()
	if !running || stopCh == nil || (hbSec == 0 && rtSec == 0) {
		return
	}
	if hbSec > 0 {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			t := time.NewTicker(time.Duration(hbSec) * time.Second)
			defer t.Stop()
			for {
				select {
				case <-stopCh:
					return
				case <-t.C:
					if c.autoReportGen.Load() != gen {
						return
					}
					cfg := c.GetConfig()
					pile := core.EncodeBCDDigits(cfg.PileNo, 7, false)
					_, _ = c.Send(TypeHeartbeatReq, append(pile, uint8ToBCD(cfg.GunNo), 0x00))
				}
			}
		}()
	}
	if rtSec > 0 {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			t := time.NewTicker(time.Duration(rtSec) * time.Second)
			defer t.Stop()
			for {
				select {
				case <-stopCh:
					return
				case <-t.C:
					if c.autoReportGen.Load() != gen {
						return
					}
					_, _ = c.SendOneWay(TypeRealtimeData, c.buildCurrentRealtimeBody())
				}
			}
		}()
	}
}

func (c *Client) buildCurrentRealtimeBody() []byte {
	c.mu.RLock()
	cfg := c.cfg
	cs := c.charger
	c.mu.RUnlock()
	plugged := byte(1)
	if cs.Status == 0 || cs.Status == 2 {
		plugged = 0
	}
	return BuildRealtimeBody(cs.ActiveTradeNo, cfg.PileNo, cfg.GunNo, cs.Status, 0x00, plugged,
		cs.Voltage, cs.Current, 32, nil, cs.SOC, 36, 15, 25, cs.Energy, cs.Energy, cs.Energy*1.2, 0)
}

func (c *Client) writeRaw(raw []byte) (string, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return peer, errors.New("连接未建立或已断开")
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		c.markDisconnected(conn, err)
		return peer, err
	}
	return peer, nil
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		raw, err := ReadFrame(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if len(raw) > 0 {
				sum, fields, _ := DescribeFrame(raw)
				c.logFrame(core.FrameLog{
					Direction: core.DirRX, Peer: peer, FC: "ERR",
					Summary: "接收异常帧: " + sum, RawHex: core.FormatHexBytes(raw),
					Fields: fields, IsError: true,
				})
			}
			c.markDisconnected(conn, err)
			return
		}
		rf, derr := DecodeFrame(raw)
		if derr != nil {
			rsum, rfields, _ := DescribeFrame(raw)
			c.logFrame(core.FrameLog{
				Direction: core.DirRX, Peer: peer, FC: "ERR",
				Summary: rsum, RawHex: core.FormatHexBytes(raw),
				Fields: rfields, IsError: true,
			})
			c.failPendingOrLog(rf, raw, derr)
			continue
		}

		// Check if this is an unsolicited platform-to-pile downlink command.
		if rf.Type == TypeReadRealtime || rf.Type == TypeStartCmd || rf.Type == TypeStopCmd || rf.Type == TypeTimeSyncCmd {
			c.handleDownlink(rf, raw, peer)
			continue
		}

		c.pendingMu.Lock()
		ch, ok := c.pending[rf.Seq]
		if !ok {
			// Fallback to any single pending waiter so seq-mismatch replies surface cleanly as errors.
			if len(c.pending) == 1 {
				for k, v := range c.pending {
					delete(c.pending, k)
					ch = v
					ok = true
					break
				}
			}
		} else {
			delete(c.pending, rf.Seq)
		}
		c.pendingMu.Unlock()

		if ok {
			select {
			case ch <- rf:
			default:
			}
		} else {
			rsum, rfields, rerr := DescribeFrame(raw)
			c.logFrame(core.FrameLog{
				Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", rf.Type),
				Summary: "未匹配应答: " + rsum, RawHex: core.FormatHexBytes(raw),
				Fields: rfields, IsError: rerr || rf.Type%2 != 0,
			})
		}
	}
}

func (c *Client) failPendingOrLog(_ Frame, _ []byte, derr error) {
	c.pendingMu.Lock()
	var target chan Frame
	var key uint16
	if len(c.pending) == 1 {
		for k, v := range c.pending {
			key, target = k, v
			break
		}
		delete(c.pending, key)
	}
	c.pendingMu.Unlock()
	if target != nil {
		close(target)
	}
	_ = derr
}

func (c *Client) handleDownlink(rf Frame, raw []byte, peer string) {
	rsum, rfields, rerr := DescribeFrame(raw)
	c.logFrame(core.FrameLog{
		Direction: core.DirRX, Peer: peer, FC: fmt.Sprintf("0x%02X", rf.Type),
		Summary: rsum, RawHex: core.FormatHexBytes(raw),
		Fields: rfields, IsError: rerr,
	})
	cfg := c.GetConfig()
	if !cfg.AutoReplyDownlink {
		return
	}

	var replyType byte
	var replyBody []byte
	switch rf.Type {
	case TypeReadRealtime:
		if len(rf.Body) < 8 {
			return
		}
		replyType = TypeRealtimeData
		replyBody = c.buildCurrentRealtimeBody()

	case TypeStartCmd:
		if len(rf.Body) < 44 {
			return
		}
		tradeNo := core.DecodeBCDDigits(rf.Body[0:16], false)
		reqPile := core.DecodeBCDDigits(rf.Body[16:23], false)
		gunNo := bcdToUint8(rf.Body[23])
		result, reason := byte(0x01), byte(0x00)
		c.mu.Lock()
		if reqPile != cfg.PileNo {
			result, reason = 0x00, 0x01 // 设备编号不匹配
		} else if c.charger.Status == 3 {
			result, reason = 0x00, 0x02 // 枪已在充电
		} else if c.charger.Status == 1 {
			result, reason = 0x00, 0x03 // 设备故障
		} else {
			c.charger.Status = 3
			c.charger.ActiveTradeNo = tradeNo
			if c.charger.Current <= 0 {
				c.charger.Current = 60.0
			}
		}
		c.mu.Unlock()
		replyType = TypeStartReply
		replyBody = BuildStartReplyBody(tradeNo, cfg.PileNo, gunNo, result, reason)

	case TypeStopCmd:
		if len(rf.Body) < 8 {
			return
		}
		reqPile := core.DecodeBCDDigits(rf.Body[0:7], false)
		gunNo := bcdToUint8(rf.Body[7])
		result, reason := byte(0x01), byte(0x00)
		c.mu.Lock()
		if reqPile != cfg.PileNo {
			result, reason = 0x00, 0x01 // 设备编号不匹配
		} else if c.charger.Status != 3 {
			result, reason = 0x00, 0x02 // 枪未处于充电状态
		} else {
			c.charger.Status = 2
			c.charger.Current = 0
		}
		c.mu.Unlock()
		replyType = TypeStopReply
		replyBody = BuildStopReplyBody(cfg.PileNo, gunNo, result, reason)

	case TypeTimeSyncCmd:
		if len(rf.Body) < 14 {
			return
		}
		ts := DecodeCP56Time2aDetail(rf.Body[7:14])
		c.mu.Lock()
		c.charger.SyncedTime = ts
		c.mu.Unlock()
		replyType = TypeTimeSyncAck
		replyBody = append([]byte(nil), rf.Body[0:14]...)
	default:
		return
	}

	tx, err := EncodeFrameChecked(rf.Seq, replyType, replyBody)
	if err != nil {
		return
	}
	txPeer, werr := c.writeRaw(tx)
	if werr != nil {
		return
	}
	tsum, tfields, terr := DescribeFrame(tx)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX, Peer: txPeer, FC: fmt.Sprintf("0x%02X", replyType),
		Summary: tsum + " (自动应答下行)", RawHex: core.FormatHexBytes(tx),
		Fields: tfields, IsError: terr,
	})
	c.recordHistory(fmt.Sprintf("下行 0x%02X", rf.Type), tsum, core.FormatHexBytes(raw), core.FormatHexBytes(tx), false)
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	peer := c.peer
	c.conn = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.failAllPending(err)
	c.emitStatus()
	c.logSys("DISCONNECT", fmt.Sprintf("与平台 %s 连接已断开: %v", peer, err), true)
	if autoRec {
		select {
		case rch <- false:
		default:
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
			connected := c.conn != nil
			cfg := c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !(manual && first) {
				t := time.NewTimer(time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond)
				select {
				case <-stopCh:
					t.Stop()
					return
				case manual = <-rch:
					t.Stop()
				case <-t.C:
				}
			}
			first = false

			c.mu.RLock()
			running = c.running
			connected = c.conn != nil
			cfg = c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !cfg.AutoReconnect && !manual {
				c.setState(core.ConnStateDisconnected, c.lastError)
				break
			}
			manual = false

			addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.TimeoutMs)*time.Millisecond)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if cfg.AutoReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.emitStatus()
				c.logSys("ERROR", "自动重连失败: "+err.Error(), true)
				if !cfg.AutoReconnect {
					break
				}
				continue
			}

			peer := conn.RemoteAddr().String()
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = conn.Close()
				return
			}
			c.conn = conn
			c.peer = peer
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, peer, stopCh)
			c.mu.Unlock()
			c.emitStatus()
			c.logSys("RECONNECT", "已自动重连到平台 "+peer, false)
			break
		}
	}
}

func (c *Client) failAllPending(err error) {
	c.pendingMu.Lock()
	for seq, ch := range c.pending {
		delete(c.pending, seq)
		close(ch)
	}
	c.pendingMu.Unlock()
	_ = err
}

func (c *Client) Send(frameType byte, body []byte) (map[string]any, error) {
	c.mu.RLock()
	conn := c.conn
	cfg := c.cfg
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New("请先连接平台")
	}
	seq := uint16(c.seq.Add(1))
	tx, err := EncodeFrameChecked(seq, frameType, body)
	if err != nil {
		return nil, err
	}
	waitCh := make(chan Frame, 1)
	c.pendingMu.Lock()
	c.pending[seq] = waitCh
	c.pendingMu.Unlock()
	defer func() {
		c.pendingMu.Lock()
		if c.pending[seq] == waitCh {
			delete(c.pending, seq)
		}
		c.pendingMu.Unlock()
	}()

	txPeer, werr := c.writeRaw(tx)
	if werr != nil {
		return nil, werr
	}
	tsum, tfields, tisErr := DescribeFrame(tx)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX, Peer: txPeer, FC: fmt.Sprintf("0x%02X", frameType),
		Summary: tsum, RawHex: core.FormatHexBytes(tx), Fields: tfields, IsError: tisErr,
	})

	t := time.NewTimer(time.Duration(cfg.TimeoutMs) * time.Millisecond)
	defer t.Stop()
	select {
	case rf, ok := <-waitCh:
		if !ok {
			return nil, errors.New("等待应答时连接断开或收到校验失败帧")
		}
		rsum, rfields, rerr := DescribeFrame(rf.Raw)
		rfc := fmt.Sprintf("0x%02X", rf.Type)
		var respErr error
		switch {
		case rf.Seq != seq:
			respErr = fmt.Errorf("应答序列号不匹配: 收到=%d 期望=%d", rf.Seq, seq)
		case rf.Type%2 != 0:
			respErr = fmt.Errorf("方向错误: 收到奇数帧类型 0x%02X", rf.Type)
		default:
			if msg := ResultError(rf); msg != "" {
				respErr = errors.New(msg)
			}
		}
		c.logFrame(core.FrameLog{
			Direction: core.DirRX, Peer: peer, FC: rfc,
			Summary: rsum, RawHex: core.FormatHexBytes(rf.Raw),
			Fields: rfields, IsError: rerr || respErr != nil,
		})
		c.recordHistory(fmt.Sprintf("0x%02X", frameType), rsum, core.FormatHexBytes(tx), core.FormatHexBytes(rf.Raw), rerr || respErr != nil)
		return map[string]any{
			"reqHex": core.FormatHexBytes(tx), "rspHex": core.FormatHexBytes(rf.Raw),
			"summary": rsum, "type": rfc,
		}, respErr
	case <-t.C:
		err := fmt.Errorf("等待应答超时 (%dms)", cfg.TimeoutMs)
		c.recordHistory(fmt.Sprintf("0x%02X", frameType), err.Error(), core.FormatHexBytes(tx), "", true)
		return nil, err
	}
}

func (c *Client) SendOneWay(frameType byte, body []byte) (map[string]any, error) {
	tx, err := EncodeFrameChecked(uint16(c.seq.Add(1)), frameType, body)
	if err != nil {
		return nil, err
	}
	txPeer, werr := c.writeRaw(tx)
	if werr != nil {
		return nil, werr
	}
	tsum, tfields, tisErr := DescribeFrame(tx)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX, Peer: txPeer, FC: fmt.Sprintf("0x%02X", frameType),
		Summary: tsum + " (单向上送，无需应答)", RawHex: core.FormatHexBytes(tx),
		Fields: tfields, IsError: tisErr,
	})
	c.recordHistory(fmt.Sprintf("0x%02X", frameType), tsum+" (单向上送)", core.FormatHexBytes(tx), "", tisErr)
	return map[string]any{
		"reqHex":        core.FormatHexBytes(tx),
		"rspHex":        "",
		"summary":       tsum + " (已单向上送，无需平台应答)",
		"sent":          true,
		"noAckExpected": true,
	}, nil
}

func (c *Client) SendRawHex(hexStr string) (map[string]any, error) {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("Hex 格式错误: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("原始报文不能为空")
	}
	peer, werr := c.writeRaw(raw)
	if werr != nil {
		return nil, werr
	}
	sum, fields, isErr := DescribeFrame(raw)
	fc := "RAW"
	if len(raw) >= 6 && raw[0] == 0x68 {
		fc = fmt.Sprintf("0x%02X", raw[5])
	}
	c.logFrame(core.FrameLog{
		Direction: core.DirTX, Peer: peer, FC: fc,
		Summary: "原始发送: " + sum, RawHex: core.FormatHexBytes(raw),
		Fields: fields, IsError: isErr,
	})
	c.recordHistory("RAW", sum, core.FormatHexBytes(raw), "", isErr)
	return map[string]any{"reqHex": core.FormatHexBytes(raw), "rspHex": "", "summary": sum, "sent": true}, nil
}

func (c *Client) setState(state, lastErr string) {
	c.mu.Lock()
	c.state = state
	c.lastError = lastErr
	c.mu.Unlock()
	c.emitStatus()
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("ykc:client_status", map[string]any{
			"status":  c.Status(),
			"history": c.History(),
		})
	}
}

func (c *Client) logFrame(l core.FrameLog) {
	if c.host != nil {
		c.host.Log(l)
	}
}

func (c *Client) logSys(fc, msg string, isErr bool) {
	c.logFrame(core.FrameLog{
		Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS,
		FC: fc, Summary: msg, IsError: isErr,
	})
}
