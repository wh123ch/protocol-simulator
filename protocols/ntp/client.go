package ntp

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

const maxQueryHistory = 100

type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	activeConn  *net.UDPConn
	pollStopCh  chan struct{}
	pollWg      sync.WaitGroup
	pollRunning bool
	pollBackoff int
	latest      *QueryRecord
	history     []QueryRecord
	lastError   string

	totalTx    atomic.Uint64
	totalRx    atomic.Uint64
	totalErr   atomic.Uint64
	nextSeq    atomic.Uint64
	lastEmitAt atomic.Int64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host: host,
		cfg:  DefaultClientConfig(),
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
		return errors.New(core.Tr("NTP 客户端已在运行", "NTP client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.lastError = ""
	c.pollBackoff = cfg.PollIntervalMs
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("NTP 客户端就绪，目标 udp://%s:%d (VN=%d, Mode=%s, timeout=%dms)", "NTP client ready, target udp://%s:%d (VN=%d, Mode=%s, timeout=%dms)"),
		cfg.Host, cfg.Port, cfg.Version, ModeShortName(cfg.Mode), cfg.TimeoutMs), false)

	if cfg.PollEnabled {
		c.startPollLockedCheck(cfg.PollIntervalMs)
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
	ac := c.activeConn
	c.activeConn = nil
	c.mu.Unlock()

	if ac != nil {
		_ = ac.Close()
	}
	c.logSys("STOP", core.Tr("NTP 客户端已停止", "NTP client stopped"), false)
	c.emitStatus(true)
	return nil
}

func (c *Client) SetPoll(enabled bool, intervalMs int) {
	if intervalMs < 200 {
		intervalMs = 200
	} else if intervalMs > 3600000 {
		intervalMs = 3600000
	}
	c.mu.Lock()
	c.cfg.PollEnabled = enabled
	c.cfg.PollIntervalMs = intervalMs
	c.pollBackoff = intervalMs
	running := c.running
	c.mu.Unlock()

	c.stopPoll()
	if enabled && running {
		c.startPollLockedCheck(intervalMs)
	}
	c.emitStatus(true)
}

func (c *Client) startPollLockedCheck(intervalMs int) {
	c.mu.Lock()
	if !c.running || c.pollRunning {
		c.mu.Unlock()
		return
	}
	ch := make(chan struct{})
	c.pollStopCh = ch
	c.pollRunning = true
	c.pollBackoff = intervalMs
	c.pollWg.Add(1)
	c.mu.Unlock()

	c.logSys("INFO", fmt.Sprintf(core.Tr("启动 NTP 周期查询: 间隔=%dms（公网服务端建议 >=15000ms，RFC 4330 §10）", "Started NTP periodic polling: interval=%dms (public servers recommend >=15000ms, RFC 4330 §10)"), intervalMs), false)
	go c.pollLoop(ch)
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

func (c *Client) pollLoop(stopCh <-chan struct{}) {
	defer c.pollWg.Done()
	for {
		c.mu.RLock()
		waitMs := c.pollBackoff
		if waitMs < 200 {
			waitMs = c.cfg.PollIntervalMs
		}
		c.mu.RUnlock()

		timer := time.NewTimer(time.Duration(waitMs) * time.Millisecond)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}

		rec, _ := c.Query(nil)
		if rec.KoDCode == "DENY" || rec.KoDCode == "RSTR" {
			c.logSys("ERROR", fmt.Sprintf(core.Tr("收到 KoD %s (%s)，按 RFC 5905 §7.4 自动停止周期查询", "Received KoD %s (%s), stopping periodic poll per RFC 5905 §7.4"), rec.KoDCode, rec.KoDMeaning), true)
			c.mu.Lock()
			c.cfg.PollEnabled = false
			c.pollRunning = false
			c.pollStopCh = nil
			c.mu.Unlock()
			c.emitStatus(true)
			return
		}
		if rec.KoDCode == "RATE" {
			c.mu.Lock()
			next := c.pollBackoff * 2
			if next < 400 {
				next = 400
			}
			if next > 60000 {
				next = 60000
			}
			c.pollBackoff = next
			c.mu.Unlock()
			c.logSys("INFO", fmt.Sprintf(core.Tr("收到 KoD RATE，按 RFC 5905 §7.4 退避轮询间隔至 %dms", "Received KoD RATE, backing off poll interval to %dms per RFC 5905 §7.4"), next), true)
		}
	}
}

func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.history = nil
	c.latest = nil
	c.mu.Unlock()
	c.emitStatus(true)
}

func (c *Client) Query(override *QueryParams) (QueryRecord, error) {
	cfg := c.GetConfig()
	if !c.isRunning() {
		return QueryRecord{}, errors.New(core.Tr("NTP 客户端未启动", "NTP client is not started"))
	}
	vn := cfg.Version
	mode := cfg.Mode
	if override != nil {
		if override.Version >= 1 && override.Version <= 4 {
			vn = override.Version
		}
		if override.Mode == ModeClient || override.Mode == ModeSymmetricActive {
			mode = override.Mode
		}
	}

	srvAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		c.setLastErr(err.Error())
		return QueryRecord{}, err
	}
	conn, err := net.DialUDP("udp", nil, srvAddr)
	if err != nil {
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 NTP 服务端 %s 失败: %v", "Failed to connect to NTP server %s: %v"), srvAddr.String(), err), true)
		c.setLastErr(err.Error())
		return QueryRecord{}, err
	}
	c.setActiveConn(conn)
	defer func() {
		c.clearActiveConn(conn)
		_ = conn.Close()
	}()

	t1 := time.Now().UTC()
	t1NTP := TimeToNTP(t1)
	req := Packet{
		Leap:       LINoWarning,
		Version:    vn,
		Mode:       mode,
		Poll:       cfg.Poll,
		TransmitTS: t1NTP,
	}
	rawReq, err := req.Encode()
	if err != nil {
		return QueryRecord{}, err
	}

	rec := QueryRecord{
		ID:          fmt.Sprintf("ntp-%d", c.nextSeq.Add(1)),
		Time:        time.Now().Format("15:04:05.000"),
		Peer:        srvAddr.String(),
		RequestMode: mode,
		Version:     vn,
		T1:          FormatNTPTime(t1NTP),
		T1Hex:       FormatNTPTimeHex(t1NTP),
		OriginValid: true,
	}

	if err := c.tx(conn, srvAddr.String(), rawReq); err != nil {
		rec.Error = err.Error()
		c.record(rec)
		c.setLastErr(err.Error())
		return rec, err
	}

	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	t4 := time.Now().UTC()
	t4NTP := TimeToNTP(t4)
	rec.T4 = FormatNTPTime(t4NTP)
	rec.T4Hex = FormatNTPTimeHex(t4NTP)

	if err != nil {
		c.totalErr.Add(1)
		rec.Error = core.Tr("等待 NTP 响应超时/失败: ", "Timed out / failed waiting for NTP reply: ") + err.Error()
		c.record(rec)
		c.setLastErr(rec.Error)
		c.emitStatus(true)
		return rec, err
	}

	rawResp := append([]byte(nil), buf[:n]...)
	c.rxLog(srvAddr.String(), rawResp)
	hexLimit := rawResp
	if len(hexLimit) > 128 {
		hexLimit = rawResp[:128]
	}
	rec.RawHex = strings.ToUpper(hex.EncodeToString(hexLimit))

	resp, derr := DecodePacket(rawResp)
	if derr != nil {
		c.totalErr.Add(1)
		rec.Error = derr.Error()
		c.record(rec)
		c.setLastErr(rec.Error)
		c.emitStatus(true)
		return rec, derr
	}

	refID := DecodeRefID(resp.Stratum, resp.RefID)
	rec.Version = resp.Version
	rec.Mode = resp.Mode
	rec.ModeLabel = ModeName(resp.Mode)
	rec.Stratum = resp.Stratum
	rec.LeapIndicator = resp.Leap
	rec.Poll = resp.Poll
	rec.Precision = resp.Precision
	rec.RefID = refID
	rec.RootDelayMs = ShortSignedToMs(resp.RootDelay)
	rec.RootDispersionMs = ShortUnsignedToMs(resp.RootDispersion)
	rec.T2 = FormatNTPTime(resp.ReceiveTS)
	rec.T2Hex = FormatNTPTimeHex(resp.ReceiveTS)
	rec.T3 = FormatNTPTime(resp.TransmitTS)
	rec.T3Hex = FormatNTPTimeHex(resp.TransmitTS)
	rec.ExtCount = len(resp.Extensions)

	var warnings []string

	// Anti-spoof / replay check (RFC 4330 §5 / RFC 5905 §8): reply OriginTS must match request TransmitTS (T1).
	if resp.OriginTS != t1NTP {
		rec.OriginValid = false
		warnings = append(warnings, fmt.Sprintf(core.Tr("Origin 时间戳 (T1) 不匹配: 发出=%s 收到=%s（疑似伪造/串包）", "Origin Timestamp (T1) mismatch: sent=%s got=%s (possible spoof or stray packet)"),
			FormatNTPTimeHex(t1NTP), FormatNTPTimeHex(resp.OriginTS)))
	}

	// Stratum 0 => Kiss-o'-Death (RFC 5905 §7.4). T2/T3 are undefined and MUST NOT be used.
	if resp.Stratum == StratumKoD {
		rec.KoDCode = refID
		rec.KoDMeaning = KoDMeaning(refID)
		rec.RefIDLabel = fmt.Sprintf("%s (KoD: %s)", refID, rec.KoDMeaning)
		warnings = append(warnings, fmt.Sprintf(core.Tr("收到 KoD %s: %s（T2/T3 无效，不计算偏移/时延）", "Received KoD %s: %s (T2/T3 invalid, offset/delay skipped)"), refID, rec.KoDMeaning))
		rec.Warning = strings.Join(warnings, core.Tr("；", "; "))
		rec.Valid = false
		c.setLastErr(rec.Warning)
		c.record(rec)
		c.emitStatus(true)
		return rec, nil
	}

	if resp.Stratum == StratumPrimary {
		rec.RefIDLabel = fmt.Sprintf("%s (%s)", refID, RefClockMeaning(refID))
	} else {
		rec.RefIDLabel = refID
	}

	// Mode check
	if mode == ModeClient && resp.Mode != ModeServer {
		warnings = append(warnings, fmt.Sprintf(core.Tr("响应 Mode 异常: 期望 4 (Server)，收到 %d (%s)", "Unexpected reply Mode: expected 4 (Server), got %d (%s)"), resp.Mode, ModeShortName(resp.Mode)))
	} else if mode == ModeSymmetricActive && resp.Mode != ModeSymmetricPassive && resp.Mode != ModeSymmetricActive {
		warnings = append(warnings, fmt.Sprintf(core.Tr("响应 Mode 异常: 对称模式期望 1/2，收到 %d (%s)", "Unexpected reply Mode: symmetric mode expected 1/2, got %d (%s)"), resp.Mode, ModeShortName(resp.Mode)))
	}

	if resp.TransmitTS == 0 {
		warnings = append(warnings, core.Tr("响应 Transmit Timestamp (T3) 为 0", "Reply Transmit Timestamp (T3) is 0"))
	}

	if !rec.OriginValid && cfg.StrictOriginCheck {
		rec.Warning = strings.Join(warnings, core.Tr("；", "; "))
		rec.Error = rec.Warning
		rec.Valid = false
		c.setLastErr(rec.Error)
		c.record(rec)
		c.emitStatus(true)
		return rec, errors.New(rec.Warning)
	}

	if resp.TransmitTS != 0 && resp.ReceiveTS != 0 {
		off, del := CalculateOffsetDelay(t1NTP, resp.ReceiveTS, resp.TransmitTS, t4NTP)
		rec.OffsetMs = off
		rec.DelayMs = del
	}

	if len(warnings) > 0 {
		rec.Warning = strings.Join(warnings, core.Tr("；", "; "))
		rec.Valid = false
		c.setLastErr(rec.Warning)
	} else {
		rec.Valid = true
		c.setLastErr("")
	}
	c.record(rec)
	c.emitStatus(true)
	return rec, nil
}

func (c *Client) SendRawHex(hexStr string) error {
	cfg := c.GetConfig()
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(hexStr), " ", ""), "0x", "")
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return err
	}
	srvAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, srvAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := c.tx(conn, srvAddr.String(), raw); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutMs) * time.Millisecond))
	buf := make([]byte, 4096)
	if n, rerr := conn.Read(buf); rerr == nil {
		c.rxLog(srvAddr.String(), append([]byte(nil), buf[:n]...))
	}
	c.emitStatus(true)
	return nil
}

func (c *Client) tx(conn *net.UDPConn, peer string, raw []byte) error {
	if _, err := conn.Write(raw); err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	sum, fc, fields, isErr := DescribeNTPPacket(raw)
	if c.host != nil {
		hexLimit := raw
		if len(hexLimit) > 128 {
			hexLimit = raw[:128]
		}
		c.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      peer,
			FC:        fc,
			Summary:   sum,
			RawHex:    strings.ToUpper(hex.EncodeToString(hexLimit)),
			Fields:    fields,
			IsError:   isErr,
		})
	}
	return nil
}

func (c *Client) rxLog(peer string, raw []byte) {
	c.totalRx.Add(1)
	sum, fc, fields, isErr := DescribeNTPPacket(raw)
	if isErr {
		c.totalErr.Add(1)
	}
	if c.host != nil {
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

func (c *Client) isRunning() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.running
}

func (c *Client) setActiveConn(conn *net.UDPConn) {
	c.mu.Lock()
	c.activeConn = conn
	c.mu.Unlock()
}

func (c *Client) clearActiveConn(conn *net.UDPConn) {
	c.mu.Lock()
	if c.activeConn == conn {
		c.activeConn = nil
	}
	c.mu.Unlock()
}

func (c *Client) setLastErr(msg string) {
	c.mu.Lock()
	c.lastError = msg
	c.mu.Unlock()
}

func (c *Client) record(rec QueryRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := rec
	c.latest = &cp
	c.history = append([]QueryRecord{cp}, c.history...)
	if len(c.history) > maxQueryHistory {
		c.history = c.history[:maxQueryHistory]
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	pollRunning := c.pollRunning
	pollBackoff := c.pollBackoff
	var latest *QueryRecord
	if c.latest != nil {
		cp := *c.latest
		latest = &cp
	}
	hist := append([]QueryRecord(nil), c.history...)
	lastErr := c.lastError
	c.mu.RUnlock()
	if hist == nil {
		hist = []QueryRecord{}
	}
	state := "stopped"
	if running {
		state = "ready"
	}
	return map[string]any{
		"running": running,
		"config":  cfg,
		"latest":  latest,
		"history": hist,
		"status": map[string]any{
			"state":       state,
			"pollRunning": pollRunning,
			"pollBackoff": pollBackoff,
			"lastError":   lastErr,
			"totalTx":     c.totalTx.Load(),
			"totalRx":     c.totalRx.Load(),
			"totalErr":    c.totalErr.Load(),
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
	c.host.Emit("ntp:client", c.SnapshotMap())
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      "ntp-client",
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}
