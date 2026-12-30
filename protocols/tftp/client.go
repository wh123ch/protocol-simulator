package tftp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type Client struct {
	host core.Host

	mu           sync.RWMutex
	cfg          ClientConfig
	running      bool
	activeConn   *net.UDPConn
	transfers    []TransferRecord
	lastError    string
	totalTx      atomic.Uint64
	totalRx      atomic.Uint64
	totalErr     atomic.Uint64
	lastEmitAt   atomic.Int64
	nextTransSeq atomic.Uint64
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
		return errors.New(core.Tr("TFTP 客户端已在运行", "TFTP client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.lastError = ""
	c.mu.Unlock()
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("TFTP 客户端就绪，目标 udp://%s:%d (mode=%s, options=%v, blksize=%d, win=%d)", "TFTP client ready, target udp://%s:%d (mode=%s, options=%v, blksize=%d, win=%d)"),
		cfg.Host, cfg.Port, cfg.Mode, cfg.UseOptions, cfg.BlkSize, cfg.WindowSize), false)
	c.emitStatus()
	return nil
}

func (c *Client) Stop() error {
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
	c.logSys("STOP", core.Tr("TFTP 客户端已停止", "TFTP client stopped"), false)
	c.emitStatus()
	return nil
}

func (c *Client) Cancel() {
	c.mu.Lock()
	ac := c.activeConn
	c.activeConn = nil
	c.mu.Unlock()
	if ac != nil {
		_ = ac.Close()
	}
}

func (c *Client) buildOptions(cfg ClientConfig, isWRQ bool, size int64) ([]Option, map[string]bool) {
	if !cfg.UseOptions {
		return nil, nil
	}
	var opts []Option
	reqSet := make(map[string]bool)
	if cfg.BlkSize != DefaultBlkSize {
		opts = append(opts, Option{Key: "blksize", Value: strconv.Itoa(cfg.BlkSize)})
		reqSet["blksize"] = true
	}
	if cfg.TimeoutSec > 0 {
		opts = append(opts, Option{Key: "timeout", Value: strconv.Itoa(cfg.TimeoutSec)})
		reqSet["timeout"] = true
	}
	if cfg.SendTSize {
		val := "0"
		if isWRQ {
			val = strconv.FormatInt(size, 10)
		}
		opts = append(opts, Option{Key: "tsize", Value: val})
		reqSet["tsize"] = true
	}
	if cfg.WindowSize > 1 {
		opts = append(opts, Option{Key: "windowsize", Value: strconv.Itoa(cfg.WindowSize)})
		reqSet["windowsize"] = true
	}
	return opts, reqSet
}

func (c *Client) parseOACK(opts []Option, reqSet map[string]bool, cfg ClientConfig) (blk, win, timeoutSec int, tsize int64, err error) {
	blk, win, timeoutSec = DefaultBlkSize, 1, cfg.TimeoutSec
	seen := make(map[string]bool)
	for _, o := range opts {
		if !reqSet[o.Key] || seen[o.Key] {
			return 0, 0, 0, 0, fmt.Errorf(core.Tr("OACK 含未请求或重复选项 %q", "OACK contains unrequested or duplicate option %q"), o.Key)
		}
		seen[o.Key] = true
		switch o.Key {
		case "blksize":
			v, perr := ParseOptionUint(o.Value, MinBlkSize, int64(cfg.BlkSize))
			if perr != nil {
				return 0, 0, 0, 0, fmt.Errorf(core.Tr("OACK blksize 无效: %w", "Invalid OACK blksize: %w"), perr)
			}
			blk = int(v)
		case "timeout":
			v, perr := ParseOptionUint(o.Value, MinTimeoutSec, MaxTimeoutSec)
			if perr != nil || int(v) != cfg.TimeoutSec {
				return 0, 0, 0, 0, fmt.Errorf(core.Tr("OACK timeout 与请求不符: %q", "OACK timeout does not match request: %q"), o.Value)
			}
			timeoutSec = int(v)
		case "tsize":
			v, perr := ParseOptionUint(o.Value, 0, 1<<62)
			if perr != nil {
				return 0, 0, 0, 0, fmt.Errorf(core.Tr("OACK tsize 无效: %w", "Invalid OACK tsize: %w"), perr)
			}
			tsize = v
		case "windowsize":
			v, perr := ParseOptionUint(o.Value, MinWindowSize, int64(cfg.WindowSize))
			if perr != nil {
				return 0, 0, 0, 0, fmt.Errorf(core.Tr("OACK windowsize 无效: %w", "Invalid OACK windowsize: %w"), perr)
			}
			win = int(v)
		}
	}
	return blk, win, timeoutSec, tsize, nil
}

func (c *Client) GetFile(remoteName, mode string, dstPath string) ([]byte, TransferRecord, error) {
	cfg := c.GetConfig()
	if !c.isRunning() {
		return nil, TransferRecord{}, errors.New(core.Tr("TFTP 客户端未启动", "TFTP client is not started"))
	}
	if mode == "" {
		mode = cfg.Mode
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	data, tr, err := c.doGet(cfg, remoteName, mode, cfg.UseOptions)
	if err != nil && cfg.UseOptions && cfg.FallbackNoOption && (strings.Contains(err.Error(), "选项") || strings.Contains(strings.ToLower(err.Error()), "option")) {
		c.logSys("INFO", core.Tr("服务端拒绝选项扩展，自动回退 RFC 1350 标准 RRQ", "Server rejected option extension, falling back to standard RFC 1350 RRQ"), false)
		data, tr, err = c.doGet(cfg, remoteName, mode, false)
	}
	if err == nil && dstPath != "" {
		if merr := os.MkdirAll(filepath.Dir(dstPath), 0o755); merr != nil {
			return data, tr, merr
		}
		if werr := os.WriteFile(dstPath, data, 0o644); werr != nil {
			return data, tr, werr
		}
	}
	return data, tr, err
}

func (c *Client) doGet(cfg ClientConfig, remoteName, mode string, useOpts bool) ([]byte, TransferRecord, error) {
	srvAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return nil, TransferRecord{}, err
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, TransferRecord{}, err
	}
	c.setActiveConn(conn)
	defer func() {
		c.clearActiveConn(conn)
		_ = conn.Close()
	}()

	subCfg := cfg
	subCfg.UseOptions = useOpts
	opts, reqSet := c.buildOptions(subCfg, false, 0)
	rrq, err := EncodeRequest(OpRRQ, remoteName, mode, opts)
	if err != nil {
		return nil, TransferRecord{}, err
	}
	tr := TransferRecord{
		ID: fmt.Sprintf("cli-%d", c.nextTransSeq.Add(1)), Direction: "RRQ (下载)",
		Peer: srvAddr.String(), Filename: remoteName, Mode: mode,
		BlkSize: DefaultBlkSize, WindowSize: 1, TimeoutSec: cfg.TimeoutSec,
		Status: "进行中", UpdatedAt: time.Now().Format("15:04:05"),
	}
	defer func() {
		tr.UpdatedAt = time.Now().Format("15:04:05")
		c.recordTransfer(tr)
		c.emitStatus()
	}()

	var peerTID *net.UDPAddr
	blkSize, winSize, timeoutSec := DefaultBlkSize, 1, cfg.TimeoutSec
	timeout := time.Duration(timeoutSec) * time.Second
	if timeout < 150*time.Millisecond {
		timeout = 150 * time.Millisecond
	}
	buf := make([]byte, 65535)
	var rawBuf bytes.Buffer
	var asciiDec NetASCIIDecoder
	expectBlock := uint16(1)
	inWin := 0
	retries := 0
	handshakeDone := false

	// Send initial RRQ
	if err := c.tx(conn, srvAddr, rrq); err != nil {
		tr.Status, tr.Error = "失败", err.Error()
		return nil, tr, err
	}

	for {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, src, rerr := conn.ReadFromUDP(buf)
		if rerr != nil {
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				retries++
				if retries >= cfg.MaxRetries {
					err = errors.New(core.Tr("TFTP 下载超时", "TFTP download timed out"))
					tr.Status, tr.Error = "失败", err.Error()
					c.setLastErr(err.Error())
					return nil, tr, err
				}
				if !handshakeDone {
					_ = c.tx(conn, srvAddr, rrq)
				} else {
					_ = c.tx(conn, peerTID, EncodeACK(expectBlock-1))
				}
				continue
			}
			tr.Status, tr.Error = "失败", rerr.Error()
			return nil, tr, rerr
		}
		if peerTID != nil && !sameUDPAddr(src, peerTID) {
			c.txErr(conn, src, ErrUnknownTID, core.Tr("未知传输 ID", "Unknown transfer ID"))
			continue
		}
		raw := append([]byte(nil), buf[:n]...)
		c.rxLog(src.String(), raw)
		pkt, perr := DecodePacket(raw)
		if perr != nil {
			continue
		}
		if pkt.Opcode == OpERROR {
			err = fmt.Errorf("TFTP %s: %s", ErrorCodeText(pkt.ErrCode), pkt.ErrMsg)
			tr.Status, tr.Error = "失败", err.Error()
			c.setLastErr(err.Error())
			return nil, tr, err
		}
		if !handshakeDone {
			if pkt.Opcode == OpOACK {
				blk, win, tsec, ts, oerr := c.parseOACK(pkt.Options, reqSet, subCfg)
				if oerr != nil {
					c.txErr(conn, src, ErrOptionNegFailed, oerr.Error())
					tr.Status, tr.Error = "失败", oerr.Error()
					return nil, tr, oerr
				}
				peerTID = src
				blkSize, winSize, timeoutSec = blk, win, tsec
				timeout = time.Duration(timeoutSec) * time.Second
				tr.BlkSize, tr.WindowSize, tr.TimeoutSec, tr.TotalSize = blkSize, winSize, timeoutSec, ts
				handshakeDone = true
				retries = 0
				_ = c.tx(conn, peerTID, EncodeACK(0))
				continue
			}
			if pkt.Opcode == OpDATA && pkt.Block == 1 {
				peerTID = src
				handshakeDone = true
			} else {
				continue
			}
		}
		if pkt.Opcode != OpDATA {
			continue
		}
		retries = 0
		if pkt.Block == expectBlock {
			if mode == ModeNetASCII {
				asciiDec.Write(pkt.Data)
			} else {
				rawBuf.Write(pkt.Data)
			}
			tr.Bytes += int64(len(pkt.Data))
			expectBlock++
			inWin++
			if len(pkt.Data) < blkSize {
				_ = c.tx(conn, peerTID, EncodeACK(pkt.Block))
				break
			}
			if inWin >= winSize {
				_ = c.tx(conn, peerTID, EncodeACK(pkt.Block))
				inWin = 0
			}
		} else if winSize > 1 || pkt.Block == expectBlock-1 {
			_ = c.tx(conn, peerTID, EncodeACK(expectBlock-1))
			inWin = 0
		}
	}
	var out []byte
	if mode == ModeNetASCII {
		out = asciiDec.Bytes()
	} else {
		out = rawBuf.Bytes()
	}
	tr.Status = "完成"
	c.setLastErr("")
	return out, tr, nil
}

func (c *Client) PutFile(localPath, remoteName, mode string, dataOverride []byte) (TransferRecord, error) {
	cfg := c.GetConfig()
	if !c.isRunning() {
		return TransferRecord{}, errors.New(core.Tr("TFTP 客户端未启动", "TFTP client is not started"))
	}
	if mode == "" {
		mode = cfg.Mode
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	var raw []byte
	var err error
	if dataOverride != nil {
		raw = dataOverride
	} else {
		raw, err = os.ReadFile(localPath)
		if err != nil {
			return TransferRecord{}, err
		}
		if remoteName == "" {
			remoteName = filepath.Base(localPath)
		}
	}
	if mode == ModeNetASCII {
		raw = EncodeNetASCII(raw)
	}
	tr, err := c.doPut(cfg, remoteName, mode, raw, cfg.UseOptions)
	if err != nil && cfg.UseOptions && cfg.FallbackNoOption && (strings.Contains(err.Error(), "选项") || strings.Contains(strings.ToLower(err.Error()), "option")) {
		c.logSys("INFO", core.Tr("服务端拒绝选项扩展，自动回退 RFC 1350 标准 WRQ", "Server rejected option extension, falling back to standard RFC 1350 WRQ"), false)
		tr, err = c.doPut(cfg, remoteName, mode, raw, false)
	}
	return tr, err
}

func (c *Client) doPut(cfg ClientConfig, remoteName, mode string, data []byte, useOpts bool) (TransferRecord, error) {
	srvAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return TransferRecord{}, err
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return TransferRecord{}, err
	}
	c.setActiveConn(conn)
	defer func() {
		c.clearActiveConn(conn)
		_ = conn.Close()
	}()

	subCfg := cfg
	subCfg.UseOptions = useOpts
	opts, reqSet := c.buildOptions(subCfg, true, int64(len(data)))
	wrq, err := EncodeRequest(OpWRQ, remoteName, mode, opts)
	if err != nil {
		return TransferRecord{}, err
	}
	tr := TransferRecord{
		ID: fmt.Sprintf("cli-%d", c.nextTransSeq.Add(1)), Direction: "WRQ (上传)",
		Peer: srvAddr.String(), Filename: remoteName, Mode: mode,
		BlkSize: DefaultBlkSize, WindowSize: 1, TimeoutSec: cfg.TimeoutSec,
		TotalSize: int64(len(data)), Status: "进行中", UpdatedAt: time.Now().Format("15:04:05"),
	}
	defer func() {
		tr.UpdatedAt = time.Now().Format("15:04:05")
		c.recordTransfer(tr)
		c.emitStatus()
	}()

	blkSize, winSize, timeoutSec := DefaultBlkSize, 1, cfg.TimeoutSec
	timeout := time.Duration(timeoutSec) * time.Second
	if timeout < 150*time.Millisecond {
		timeout = 150 * time.Millisecond
	}
	buf := make([]byte, 65535)
	var peerTID *net.UDPAddr

	// Wait for OACK or ACK 0
	for try := 0; try < cfg.MaxRetries; try++ {
		if err := c.tx(conn, srvAddr, wrq); err != nil {
			tr.Status, tr.Error = "失败", err.Error()
			return tr, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, src, rerr := conn.ReadFromUDP(buf)
		if rerr != nil {
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				continue
			}
			tr.Status, tr.Error = "失败", rerr.Error()
			return tr, rerr
		}
		raw := append([]byte(nil), buf[:n]...)
		c.rxLog(src.String(), raw)
		pkt, perr := DecodePacket(raw)
		if perr != nil {
			continue
		}
		if pkt.Opcode == OpERROR {
			err = fmt.Errorf("TFTP %s: %s", ErrorCodeText(pkt.ErrCode), pkt.ErrMsg)
			tr.Status, tr.Error = "失败", err.Error()
			c.setLastErr(err.Error())
			return tr, err
		}
		if pkt.Opcode == OpOACK {
			blk, win, tsec, _, oerr := c.parseOACK(pkt.Options, reqSet, subCfg)
			if oerr != nil {
				c.txErr(conn, src, ErrOptionNegFailed, oerr.Error())
				tr.Status, tr.Error = "失败", oerr.Error()
				return tr, oerr
			}
			peerTID = src
			blkSize, winSize, timeoutSec = blk, win, tsec
			timeout = time.Duration(timeoutSec) * time.Second
			tr.BlkSize, tr.WindowSize, tr.TimeoutSec = blkSize, winSize, timeoutSec
			break
		}
		if pkt.Opcode == OpACK && pkt.Block == 0 {
			peerTID = src
			break
		}
	}
	if peerTID == nil {
		err = errors.New(core.Tr("等待 WRQ 确认 (ACK 0 / OACK) 超时", "Timed out waiting for WRQ acknowledgment (ACK 0 / OACK)"))
		tr.Status, tr.Error = "失败", err.Error()
		c.setLastErr(err.Error())
		return tr, err
	}

	blocks := splitBlocks(data, blkSize)
	baseIdx := 0
	retries := 0
	for baseIdx < len(blocks) {
		endIdx := baseIdx + winSize
		if endIdx > len(blocks) {
			endIdx = len(blocks)
		}
		for i := baseIdx; i < endIdx; i++ {
			pkt := EncodeDATA(uint16(i+1), blocks[i])
			if err := c.tx(conn, peerTID, pkt); err != nil {
				tr.Status, tr.Error = "失败", err.Error()
				return tr, err
			}
			if winSize > 1 && i+1 < endIdx {
				time.Sleep(50 * time.Microsecond)
			}
		}
		wantAckIdx := endIdx - 1
		deadline := time.Now().Add(timeout)
		advanced := false
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(deadline)
			n, src, rerr := conn.ReadFromUDP(buf)
			if rerr != nil {
				if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
					break
				}
				tr.Status, tr.Error = "失败", rerr.Error()
				return tr, rerr
			}
			if !sameUDPAddr(src, peerTID) {
				c.txErr(conn, src, ErrUnknownTID, core.Tr("未知传输 ID", "Unknown transfer ID"))
				continue
			}
			raw := append([]byte(nil), buf[:n]...)
			c.rxLog(src.String(), raw)
			pkt, perr := DecodePacket(raw)
			if perr != nil {
				continue
			}
			if pkt.Opcode == OpERROR {
				err = fmt.Errorf("TFTP %s: %s", ErrorCodeText(pkt.ErrCode), pkt.ErrMsg)
				tr.Status, tr.Error = "失败", err.Error()
				c.setLastErr(err.Error())
				return tr, err
			}
			if pkt.Opcode != OpACK {
				continue
			}
			// RFC 1123 SAS prevention
			if baseIdx > 0 && pkt.Block == uint16(baseIdx) {
				if winSize == 1 {
					continue
				}
				break
			}
			if idx, ok := matchBlockInRange(pkt.Block, baseIdx, wantAckIdx); ok {
				baseIdx = idx + 1
				tr.Bytes = countBytes(blocks, baseIdx)
				retries = 0
				advanced = true
				break
			}
		}
		if !advanced {
			retries++
			if retries >= cfg.MaxRetries {
				err = errors.New(core.Tr("TFTP 上传重传次数超限", "TFTP upload exceeded max retries"))
				tr.Status, tr.Error = "失败", err.Error()
				c.setLastErr(err.Error())
				return tr, err
			}
		}
	}
	tr.Bytes = int64(len(data))
	tr.Status = "完成"
	c.setLastErr("")
	return tr, nil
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
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := c.tx(conn, srvAddr, raw); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutSec) * time.Second))
	buf := make([]byte, 65535)
	if n, src, rerr := conn.ReadFromUDP(buf); rerr == nil {
		c.rxLog(src.String(), append([]byte(nil), buf[:n]...))
	}
	return nil
}

func (c *Client) tx(conn *net.UDPConn, raddr *net.UDPAddr, raw []byte) error {
	_, err := conn.WriteToUDP(raw, raddr)
	if err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	sum, fc, fields, isErr := DescribeTFTPPacket(raw)
	if c.host != nil {
		hexLimit := raw
		if len(hexLimit) > 128 {
			hexLimit = raw[:128]
		}
		c.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      raddr.String(),
			FC:        fc,
			Summary:   sum,
			RawHex:    strings.ToUpper(hex.EncodeToString(hexLimit)),
			Fields:    fields,
			IsError:   isErr,
		})
	}
	return nil
}

func (c *Client) txErr(conn *net.UDPConn, raddr *net.UDPAddr, code uint16, msg string) {
	_ = c.tx(conn, raddr, EncodeERROR(code, msg))
}

func (c *Client) rxLog(peer string, raw []byte) {
	c.totalRx.Add(1)
	sum, fc, fields, isErr := DescribeTFTPPacket(raw)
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

func (c *Client) recordTransfer(tr TransferRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.transfers {
		if c.transfers[i].ID == tr.ID {
			c.transfers[i] = tr
			return
		}
	}
	c.transfers = append([]TransferRecord{tr}, c.transfers...)
	if len(c.transfers) > 100 {
		c.transfers = c.transfers[:100]
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	trs := append([]TransferRecord(nil), c.transfers...)
	lastErr := c.lastError
	c.mu.RUnlock()
	if trs == nil {
		trs = []TransferRecord{}
	}
	return map[string]any{
		"running":   running,
		"config":    cfg,
		"transfers": trs,
		"status": map[string]any{
			"state":     condState(running),
			"lastError": lastErr,
			"totalTx":   c.totalTx.Load(),
			"totalRx":   c.totalRx.Load(),
			"totalErr":  c.totalErr.Load(),
		},
	}
}

func condState(running bool) string {
	if running {
		return "ready"
	}
	return "stopped"
}

func (c *Client) emitStatus() {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if now-c.lastEmitAt.Load() < 50 {
		return
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("tftp:client", c.SnapshotMap())
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: "tftp-client", FC: fc, Summary: summary, IsError: isErr})
}
