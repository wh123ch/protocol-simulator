package bfd

import (
	"encoding/hex"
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

const maxEchoHistory = 50

// Client implements an active BFD UDP peer (Peer A) with full RFC 5880 §6.8.6 FSM,
// Poll/Final dynamic timer changes, Echo probe (UDP 3785), and raw HEX sending.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        *net.UDPConn
	peerAddr    string
	sess        *Session
	stopCh      chan struct{}
	wakeCh      chan struct{}
	wg          sync.WaitGroup
	lastError   string
	echoHistory []EchoResult
	rxLogSeq    uint64
	txLogSeq    uint64

	totalTx    atomic.Uint64
	totalRx    atomic.Uint64
	totalErr   atomic.Uint64
	echoSeq    atomic.Uint32
	lastEmitAt atomic.Int64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:   host,
		cfg:    DefaultClientConfig(),
		wakeCh: make(chan struct{}, 1),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) wake() {
	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	if err := cfg.authConfig().validate(); err != nil {
		return err
	}
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("BFD 客户端已在运行", "BFD client is already running"))
	}
	c.mu.Unlock()

	srvAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		c.setLastError(err.Error())
		return err
	}
	conn, err := net.DialUDP("udp", nil, srvAddr)
	if err != nil {
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 BFD 服务端 %s 失败: %v", "Failed to dial BFD server %s: %v"), srvAddr.String(), err), true)
		c.setLastError(err.Error())
		return err
	}

	sess := newSession(fmt.Sprintf("%#x", cfg.MyDiscriminator), srvAddr.String(), sessionParams{
		LocalDiscr:          cfg.MyDiscriminator,
		RemoteDiscr:         cfg.YourDiscriminator,
		DetectMult:          cfg.DetectMult,
		DesiredMinTxUs:      cfg.DesiredMinTxUs,
		RequiredMinRxUs:     cfg.RequiredMinRxUs,
		RequiredMinEchoRxUs: cfg.RequiredMinEchoRxUs,
		ControlPlaneIndep:   cfg.ControlPlaneIndep,
		DemandMode:          cfg.DemandMode,
		Passive:             false, // Active role (RFC 5881 §3)
		JitterEnabled:       cfg.JitterEnabled,
		Auth:                cfg.authConfig(),
	})

	now := time.Now()
	initPkt := sess.buildPacket(false)
	initRaw, eErr := initPkt.Encode()
	if eErr != nil {
		_ = conn.Close()
		c.setLastError(eErr.Error())
		return eErr
	}
	sess.TxCount++
	sess.LastTxAt = now
	sess.scheduleNextTx(now)

	c.mu.Lock()
	c.cfg = cfg
	c.conn = conn
	c.peerAddr = srvAddr.String()
	c.sess = sess
	c.running = true
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.rxLogSeq = 0
	c.txLogSeq = 0
	stopCh := c.stopCh
	c.wg.Add(2)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("BFD 客户端启动: peer=udp://%s local=%s mode=%s MyDiscr=%#x YourDiscr=%#x Mult=%d TX=%dus RX=%dus", "BFD client started: peer=udp://%s local=%s mode=%s MyDiscr=%#x YourDiscr=%#x Mult=%d TX=%dus RX=%dus"),
		srvAddr.String(), conn.LocalAddr().String(), cfg.SessionMode, cfg.MyDiscriminator, cfg.YourDiscriminator, cfg.DetectMult, cfg.DesiredMinTxUs, cfg.RequiredMinRxUs), false)

	// Send initial Down packet immediately to kick off 3-way handshake.
	c.writeControlRaw(conn, srvAddr.String(), initRaw, initPkt, true, false)

	go c.readLoop(conn, srvAddr.String(), stopCh)
	go c.timerLoop(conn, srvAddr.String(), stopCh)
	c.emitStatus(true)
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
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("BFD 客户端已停止", "BFD client stopped"), false)
	c.emitStatus(true)
	return nil
}

func (c *Client) readLoop(conn *net.UDPConn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		now := time.Now()
		raw := append([]byte(nil), buf[:n]...)
		c.totalRx.Add(1)

		pkt, decErr := DecodeControlPacket(raw)
		if decErr != nil {
			c.totalErr.Add(1)
			c.setLastError(decErr.Error())
			c.logControlFrame(core.DirRX, peer, raw, true, true)
			c.emitStatus(false)
			continue
		}

		var (
			logRx       bool
			txRaw       []byte
			txPkt       ControlPacket
			txStateChg  bool
			sysEvents   []sysLogEntry
			discarded   bool
			stateChgNow bool
			pollDone    bool
		)

		c.mu.Lock()
		sess := c.sess
		cfg := c.cfg
		if sess == nil {
			c.mu.Unlock()
			continue
		}
		// Demux check: if YourDiscr is nonzero, it must match our LocalDiscr (RFC 5880 §6.3).
		if pkt.YourDiscr != 0 && pkt.YourDiscr != sess.LocalDiscr {
			sess.DropCount++
			c.totalErr.Add(1)
			discarded = true
			msg := fmt.Sprintf(core.Tr("Your Discriminator 不匹配: 收到 %#x，期望 %#x", "Your Discriminator mismatch: got %#x, expected %#x"), pkt.YourDiscr, sess.LocalDiscr)
			c.lastError = msg
			sysEvents = append(sysEvents, sysLogEntry{fc: "DISCARD", summary: msg, isErr: true})
			logRx = true
		} else {
			out := sess.applyControlPacket(pkt, len(raw), now)
			if !out.Accepted {
				c.totalErr.Add(1)
				discarded = true
				c.lastError = out.DiscardReason
				logRx = true
				sysEvents = append(sysEvents, sysLogEntry{
					fc:      "DISCARD",
					summary: fmt.Sprintf(core.Tr("丢弃 BFD 响应: %s", "Discarded BFD packet: %s"), out.DiscardReason),
					isErr:   true,
				})
			} else {
				logRx = shouldLogControl(pkt, pkt.Diag != DiagNone, out.StateChanged, cfg.LogEveryN, &c.rxLogSeq)
				stateChgNow = out.StateChanged
				pollDone = out.PollCompleted
				if out.StateChanged {
					c.lastError = ""
					if out.ToState == StateDown && sess.LocalDiag != DiagNone {
						c.lastError = DiagName(sess.LocalDiag)
					}
					sysEvents = append(sysEvents, sysLogEntry{
						fc:      "STATE",
						summary: fmt.Sprintf(core.Tr("会话状态迁移: %s -> %s (Diag=%s)", "Session state: %s -> %s (Diag=%s)"), StateShort(out.FromState), StateShort(out.ToState), DiagShort(sess.LocalDiag)),
						isErr:   out.ToState == StateDown && sess.LocalDiag != DiagNone,
					})
				}
				if out.PollCompleted {
					sysEvents = append(sysEvents, sysLogEntry{
						fc:      "FINAL",
						summary: fmt.Sprintf(core.Tr("收到 Final，参数生效: TX=%dus RX=%dus Mult=%d", "Received Final, params active: TX=%dus RX=%dus Mult=%d"), sess.ActiveTxUs, sess.ActiveRxUs, sess.DetectMult),
					})
				}
				if out.NeedFinal || out.NeedImmediate {
					txPkt = sess.buildPacket(out.NeedFinal)
					txStateChg = out.StateChanged
					if r, eErr := txPkt.Encode(); eErr == nil {
						txRaw = r
						sess.TxCount++
						sess.LastTxAt = now
						sess.scheduleNextTx(now)
					}
				}
			}
		}
		c.mu.Unlock()

		if logRx {
			c.logControlFrame(core.DirRX, peer, raw, true, discarded)
		}
		for _, ev := range sysEvents {
			c.logSys(ev.fc, ev.summary, ev.isErr)
		}
		if len(txRaw) > 0 {
			c.writeControlRaw(conn, peer, txRaw, txPkt, txStateChg, false)
		}
		c.wake()
		c.emitStatus(stateChgNow || pollDone || discarded)
	}
}

func (c *Client) timerLoop(conn *net.UDPConn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-c.wakeCh:
		case <-ticker.C:
		}

		now := time.Now()
		var (
			txRaw      []byte
			txPkt      ControlPacket
			stateChg   bool
			sysFC      string
			sysSummary string
			sysErr     bool
		)

		c.mu.Lock()
		sess := c.sess
		if sess != nil {
			timedOut, recovered := sess.checkExpiry(now)
			if timedOut {
				c.lastError = DiagName(DiagControlDetectionExpired)
				sysFC = "DETECT_TIMEOUT"
				sysSummary = core.Tr("控制检测定时器超时 -> Down (Diag=1)", "Control Detection Time Expired -> Down (Diag=1)")
				sysErr = true
				stateChg = true
				txPkt = sess.buildPacket(false)
				if r, err := txPkt.Encode(); err == nil {
					txRaw = r
					sess.TxCount++
					sess.LastTxAt = now
					sess.scheduleNextTx(now)
				}
			} else if recovered {
				sysFC = "FLAP"
				sysSummary = core.Tr("链路抖动模拟结束，恢复握手", "Link flap ended, resuming handshake")
				stateChg = true
				txPkt = sess.buildPacket(false)
				if r, err := txPkt.Encode(); err == nil {
					txRaw = r
					sess.TxCount++
					sess.LastTxAt = now
					sess.scheduleNextTx(now)
				}
			} else if sess.shouldSendPeriodic() && (sess.NextTxAt.IsZero() || !now.Before(sess.NextTxAt)) {
				txPkt = sess.buildPacket(false)
				if r, err := txPkt.Encode(); err == nil {
					txRaw = r
					sess.TxCount++
					sess.LastTxAt = now
					sess.scheduleNextTx(now)
				}
			}
		}
		c.mu.Unlock()

		if sysFC != "" {
			c.logSys(sysFC, sysSummary, sysErr)
		}
		if len(txRaw) > 0 {
			c.writeControlRaw(conn, peer, txRaw, txPkt, stateChg, false)
			c.emitStatus(stateChg)
		}
	}
}

func (c *Client) SetAdminDown(down bool, diag uint8) error {
	c.mu.Lock()
	if !c.running || c.sess == nil || c.conn == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("BFD 客户端未运行", "BFD client is not running"))
	}
	c.sess.setAdminDown(down, diag)
	pkt := c.sess.buildPacket(false)
	raw, err := pkt.Encode()
	now := time.Now()
	if err == nil {
		c.sess.TxCount++
		c.sess.LastTxAt = now
		c.sess.scheduleNextTx(now)
	}
	conn, peer := c.conn, c.peerAddr
	c.mu.Unlock()

	c.logSys("ADMIN_DOWN", fmt.Sprintf(core.Tr("设置 AdminDown=%v (Diag=%d)", "Set AdminDown=%v (Diag=%d)"), down, diag), false)
	if err == nil {
		c.writeControlRaw(conn, peer, raw, pkt, true, false)
	}
	c.wake()
	c.emitStatus(true)
	return nil
}

func (c *Client) ResetSession() error {
	c.mu.Lock()
	if !c.running || c.sess == nil || c.conn == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("BFD 客户端未运行", "BFD client is not running"))
	}
	c.sess.resetSession()
	pkt := c.sess.buildPacket(false)
	raw, err := pkt.Encode()
	now := time.Now()
	if err == nil {
		c.sess.TxCount++
		c.sess.LastTxAt = now
		c.sess.scheduleNextTx(now)
	}
	conn, peer := c.conn, c.peerAddr
	c.lastError = ""
	c.mu.Unlock()

	c.logSys("RESET", core.Tr("手动重置 BFD 会话 -> Down", "Manually reset BFD session -> Down"), false)
	if err == nil {
		c.writeControlRaw(conn, peer, raw, pkt, true, false)
	}
	c.wake()
	c.emitStatus(true)
	return nil
}

func (c *Client) SimulateFlap(durationMs int) error {
	if durationMs <= 0 {
		durationMs = 1500
	}
	c.mu.Lock()
	if !c.running || c.sess == nil || c.conn == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("BFD 客户端未运行", "BFD client is not running"))
	}
	now := time.Now()
	c.sess.startFlap(time.Duration(durationMs)*time.Millisecond, now)
	pkt := c.sess.buildPacket(false)
	raw, err := pkt.Encode()
	if err == nil {
		c.sess.TxCount++
		c.sess.LastTxAt = now
		c.sess.scheduleNextTx(now)
	}
	conn, peer := c.conn, c.peerAddr
	c.mu.Unlock()

	c.logSys("FLAP", fmt.Sprintf(core.Tr("模拟链路抖动 Down (%dms)", "Simulating link flap Down (%dms)"), durationMs), true)
	if err == nil {
		c.writeControlRaw(conn, peer, raw, pkt, true, false)
	}
	c.wake()
	c.emitStatus(true)
	return nil
}

func (c *Client) PollChange(u PollUpdate) error {
	c.mu.Lock()
	if !c.running || c.sess == nil || c.conn == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("BFD 客户端未运行", "BFD client is not running"))
	}
	now := time.Now()
	c.sess.startPoll(u.DesiredMinTxUs, u.RequiredMinRxUs, u.DetectMult, now)
	c.cfg.DesiredMinTxUs = c.sess.DesiredMinTxUs
	c.cfg.RequiredMinRxUs = c.sess.RequiredMinRxUs
	c.cfg.DetectMult = c.sess.DetectMult
	pkt := c.sess.buildPacket(false)
	raw, err := pkt.Encode()
	if err == nil {
		c.sess.TxCount++
		c.sess.LastTxAt = now
		c.sess.scheduleNextTx(now)
	}
	conn, peer := c.conn, c.peerAddr
	tx, rx, mult := c.sess.DesiredMinTxUs, c.sess.RequiredMinRxUs, c.sess.DetectMult
	c.mu.Unlock()

	c.logSys("POLL", fmt.Sprintf(core.Tr("发起 Poll 参数协商 (P=1): TX=%dus RX=%dus Mult=%d", "Sent Poll renegotiation (P=1): TX=%dus RX=%dus Mult=%d"), tx, rx, mult), false)
	if err == nil {
		c.writeControlRaw(conn, peer, raw, pkt, false, false)
	}
	c.wake()
	c.emitStatus(true)
	return nil
}

func (c *Client) SetDemand(enabled bool) error {
	c.mu.Lock()
	if !c.running || c.sess == nil || c.conn == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("BFD 客户端未运行", "BFD client is not running"))
	}
	c.sess.DemandMode = enabled
	c.cfg.DemandMode = enabled
	now := time.Now()
	// Per RFC 5880 §6.6, changing Demand bit while Up initiates a Poll sequence.
	if c.sess.State == StateUp && c.sess.RemoteState == StateUp {
		c.sess.PollActive = true
		c.sess.PollStartedAt = now
		c.sess.PollCount++
	}
	c.sess.recalcTimers()
	pkt := c.sess.buildPacket(false)
	raw, err := pkt.Encode()
	if err == nil {
		c.sess.TxCount++
		c.sess.LastTxAt = now
		c.sess.scheduleNextTx(now)
	}
	conn, peer := c.conn, c.peerAddr
	c.mu.Unlock()

	c.logSys("DEMAND", fmt.Sprintf(core.Tr("按需模式 Demand=%v", "Demand mode=%v"), enabled), false)
	if err == nil {
		c.writeControlRaw(conn, peer, raw, pkt, false, false)
	}
	c.wake()
	c.emitStatus(true)
	return nil
}

// EchoTest probes the server's UDP Echo port (default 3785) per RFC 5880 §5 / §6.8.9 / RFC 5881 §4.
func (c *Client) EchoTest(echoPort int) (EchoResult, error) {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	var state uint8
	var discr uint32
	var remoteEchoUs uint32
	if c.sess != nil {
		state = c.sess.State
		discr = c.sess.LocalDiscr
		remoteEchoUs = c.sess.RemoteMinEchoRxUs
	}
	c.mu.RUnlock()

	if !running {
		return EchoResult{}, errors.New(core.Tr("BFD 客户端未运行", "BFD client is not running"))
	}
	if cfg.SessionMode == SessionModeMultiHop {
		return EchoResult{}, errors.New(core.Tr("多跳模式禁止 Echo 功能（RFC 5883 §3）", "Echo function is prohibited in multi-hop mode (RFC 5883 §3)"))
	}
	if state != StateUp {
		return EchoResult{}, fmt.Errorf(core.Tr("会话尚未处于 Up 状态（当前 %s），按 RFC 5880 §6.8.9 禁止发送 Echo", "Session is not Up (current: %s); RFC 5880 §6.8.9 forbids Echo"), StateShort(state))
	}
	if remoteEchoUs == 0 {
		return EchoResult{}, errors.New(core.Tr("对端宣告 Required Min Echo RX Interval = 0（不支持 Echo 回环）", "Remote advertised Required Min Echo RX Interval = 0 (Echo unsupported)"))
	}

	port := echoPort
	if port <= 0 || port > 65535 {
		port = cfg.EchoPort
	}
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(port)))
	if err != nil {
		return EchoResult{}, err
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return EchoResult{}, err
	}
	defer conn.Close()

	seq := c.echoSeq.Add(1)
	sentAt := time.Now()
	payload := EncodeEchoPacket(EchoPacket{Discr: discr, Seq: seq, SentNano: sentAt.UnixNano()})
	res := EchoResult{
		Time:       sentAt.Format("15:04:05.000"),
		Peer:       addr.String(),
		Seq:        seq,
		PayloadLen: len(payload),
	}

	if _, err := conn.Write(payload); err != nil {
		c.totalErr.Add(1)
		res.Error = err.Error()
		c.recordEcho(res)
		return res, err
	}
	c.totalTx.Add(1)
	c.logEchoFrame(core.DirTX, addr.String(), payload)

	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	rttMs := float64(time.Since(sentAt).Microseconds()) / 1000.0
	res.RTTMs = rttMs
	if err != nil {
		c.totalErr.Add(1)
		res.Error = core.Tr("Echo 等待响应超时: ", "Echo reply timed out: ") + err.Error()
		c.recordEcho(res)
		c.emitStatus(true)
		return res, err
	}

	rx := append([]byte(nil), buf[:n]...)
	c.totalRx.Add(1)
	c.logEchoFrame(core.DirRX, addr.String(), rx)
	if ep, ok := DecodeEchoPacket(rx); ok && ep.Discr == discr && ep.Seq == seq {
		res.Valid = true
		res.PayloadLen = len(rx)
	} else {
		res.Valid = false
		res.PayloadLen = len(rx)
		res.Error = core.Tr("Echo 回环载荷校验不匹配", "Echo loopback payload mismatch")
		c.totalErr.Add(1)
	}
	c.recordEcho(res)
	c.logSys("ECHO", fmt.Sprintf(core.Tr("Echo 探测 #%d -> %s valid=%v RTT=%.3fms", "Echo probe #%d -> %s valid=%v RTT=%.3fms"), seq, addr.String(), res.Valid, rttMs), !res.Valid)
	c.emitStatus(true)
	return res, nil
}

func (c *Client) SendRawHex(hexStr string) error {
	c.mu.RLock()
	running := c.running
	conn := c.conn
	peer := c.peerAddr
	c.mu.RUnlock()
	if !running || conn == nil {
		return errors.New(core.Tr("BFD 客户端未运行", "BFD client is not running"))
	}
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(hexStr), " ", ""), "0x", "")
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return err
	}
	if _, err := conn.Write(raw); err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	c.logControlFrame(core.DirTX, peer, raw, true, false)
	c.emitStatus(true)
	return nil
}

func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.echoHistory = nil
	if c.sess != nil {
		c.sess.Timeline = nil
	}
	c.mu.Unlock()
	c.emitStatus(true)
}

func (c *Client) recordEcho(r EchoResult) {
	c.mu.Lock()
	c.echoHistory = append([]EchoResult{r}, c.echoHistory...)
	if len(c.echoHistory) > maxEchoHistory {
		c.echoHistory = c.echoHistory[:maxEchoHistory]
	}
	c.mu.Unlock()
}

func (c *Client) writeControlRaw(conn *net.UDPConn, peer string, raw []byte, pkt ControlPacket, stateChanged, forceErr bool) {
	if _, err := conn.Write(raw); err != nil {
		c.totalErr.Add(1)
		c.setLastError(err.Error())
		return
	}
	c.totalTx.Add(1)
	c.mu.Lock()
	doLog := shouldLogControl(pkt, forceErr || pkt.Diag != DiagNone, stateChanged, c.cfg.LogEveryN, &c.txLogSeq)
	c.mu.Unlock()
	if doLog {
		c.logControlFrame(core.DirTX, peer, raw, true, forceErr)
	}
}

func (c *Client) logControlFrame(dir core.Direction, peer string, raw []byte, forceLog, forceErr bool) {
	if !forceLog || c.host == nil {
		return
	}
	sum, fc, fields, isErr := DescribeControlPacket(raw)
	if forceErr {
		isErr = true
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    SafeRawHex(raw, false),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logEchoFrame(dir core.Direction, peer string, raw []byte) {
	if c.host == nil {
		return
	}
	sum, fc, fields, isErr := DescribeEchoPacket(raw)
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    SafeRawHex(raw, true),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      "bfd-client",
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) setLastError(msg string) {
	c.mu.Lock()
	c.lastError = msg
	c.mu.Unlock()
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	lastErr := c.lastError
	var sessView *SessionView
	var lastRawHex string
	if c.sess != nil {
		v := c.sess.view()
		sessView = &v
		if raw, err := c.sess.buildPacket(false).Encode(); err == nil {
			lastRawHex = SafeRawHex(raw, false)
		}
	}
	echos := append([]EchoResult(nil), c.echoHistory...)
	c.mu.RUnlock()
	if echos == nil {
		echos = []EchoResult{}
	}
	stateStr := "stopped"
	if running {
		if sessView != nil {
			stateStr = strings.ToLower(sessView.StateName)
		} else {
			stateStr = "down"
		}
	}
	return map[string]any{
		"running":     running,
		"config":      cfg,
		"session":     sessView,
		"echoHistory": echos,
		"lastRawHex":  lastRawHex,
		"status": map[string]any{
			"state":     stateStr,
			"lastError": lastErr,
			"totalTx":   c.totalTx.Load(),
			"totalRx":   c.totalRx.Load(),
			"totalErr":  c.totalErr.Load(),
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
	c.host.Emit("bfd:client", c.SnapshotMap())
}
