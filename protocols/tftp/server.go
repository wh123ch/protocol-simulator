package tftp

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type Server struct {
	host core.Host
	gov  *core.ServerGov

	mu          sync.RWMutex
	cfg         ServerConfig
	running     bool
	conn        *net.UDPConn
	activeConns map[*net.UDPConn]struct{}
	transfers   []TransferRecord
	stopCh      chan struct{}
	wg          sync.WaitGroup
	nextTIDSeq  atomic.Uint64
	lastEmitAt  atomic.Int64

	rrqCnt   atomic.Uint64
	wrqCnt   atomic.Uint64
	errPkt   atomic.Uint64
	badPkt   atomic.Uint64
	strayTID atomic.Uint64
}

func NewServer(host core.Host) *Server {
	cfg := DefaultServerConfig()
	return &Server{
		host:        host,
		gov:         core.NewServerGov(cfg.Governance),
		cfg:         cfg,
		activeConns: make(map[*net.UDPConn]struct{}),
	}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Governance = s.gov.GetConfig()
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.gov.SetConfig(cfg.Governance)
	s.mu.Lock()
	if s.running {
		cfg.Host = s.cfg.Host
		cfg.Port = s.cfg.Port
	}
	s.cfg = cfg
	s.mu.Unlock()
	if cfg.RootDir != "" {
		_ = os.MkdirAll(cfg.RootDir, 0o755)
	}
	s.emitData(true)
}

func (s *Server) ApplyGovernance(g core.GovernanceConfig) {
	n := core.NormalizeGovernanceConfig(g)
	s.gov.SetConfig(n)
	s.mu.Lock()
	s.cfg.Governance = n
	s.mu.Unlock()
	s.emitData(true)
}

func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.conn != nil {
		return "udp://" + s.conn.LocalAddr().String()
	}
	return fmt.Sprintf("udp://%s:%d", s.cfg.Host, s.cfg.Port)
}

func (s *Server) EnsureDemoFiles(dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) > 0 {
		return
	}
	_ = os.WriteFile(filepath.Join(dir, "README.txt"),
		[]byte("ProtoSim TFTP Server (RFC 1350 / 2347 / 2348 / 2349 / 7440)\nDefault port: UDP 69\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "sample_netascii.txt"),
		[]byte("Line 1: Hello TFTP\nLine 2: netascii mode test\nLine 3: end\n"), 0o644)
	buf := make([]byte, 1024) // Exact 2x 512B multiple to verify RFC 1350 0-byte final block
	for i := range buf {
		buf[i] = byte(i & 0xFF)
	}
	_ = os.WriteFile(filepath.Join(dir, "sample_1k.bin"), buf, 0o644)
}

func (s *Server) ListFiles() ([]FileEntry, error) {
	root := s.GetConfig().RootDir
	if strings.TrimSpace(root) == "" {
		return []FileEntry{}, nil
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	var out []FileEntry
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		out = append(out, FileEntry{
			Name:       filepath.ToSlash(rel),
			Size:       info.Size(),
			ModifiedAt: info.ModTime().Format("2006-01-02 15:04:05"),
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Server) DeleteFile(name string) error {
	full, err := safeJoin(s.GetConfig().RootDir, name)
	if err != nil {
		return err
	}
	return os.Remove(full)
}

func (s *Server) ImportFile(localPath string) (FileEntry, error) {
	root := s.GetConfig().RootDir
	if strings.TrimSpace(root) == "" {
		return FileEntry{}, errors.New(core.Tr("未配置 TFTP 根目录", "TFTP root directory is not configured"))
	}
	data, err := os.ReadFile(localPath)
	if err != nil {
		return FileEntry{}, err
	}
	base := filepath.Base(localPath)
	dst, err := safeJoin(root, base)
	if err != nil {
		return FileEntry{}, err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return FileEntry{}, err
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return FileEntry{}, err
	}
	return FileEntry{Name: base, Size: int64(len(data)), ModifiedAt: time.Now().Format("2006-01-02 15:04:05")}, nil
}

func safeJoin(root, reqName string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", errors.New(core.Tr("未配置 TFTP 根目录", "TFTP root directory is not configured"))
	}
	if strings.ContainsRune(reqName, 0) || strings.TrimSpace(reqName) == "" {
		return "", errors.New(core.Tr("非法文件名", "Invalid filename"))
	}
	norm := strings.ReplaceAll(strings.TrimSpace(reqName), "\\", "/")
	if strings.HasPrefix(norm, "/") || (len(norm) >= 2 && norm[1] == ':') {
		return "", errors.New(core.Tr("禁止绝对路径或盘符", "Absolute paths and drive letters are forbidden"))
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", errors.New(core.Tr("禁止路径穿越 (..)", "Path traversal (..) is forbidden"))
		}
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	absTarget, err := filepath.Abs(filepath.Join(absRoot, filepath.FromSlash(norm)))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return "", errors.New(core.Tr("路径超出 TFTP 根目录", "Path escapes TFTP root directory"))
	}
	return absTarget, nil
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("TFTP 服务端已在运行", "TFTP server is already running"))
	}
	s.mu.Unlock()

	if cfg.RootDir != "" {
		s.EnsureDemoFiles(cfg.RootDir)
	}
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		s.logSys("ERROR", fmt.Sprintf(core.Tr("TFTP UDP 监听 %s 失败: %v", "TFTP UDP listen on %s failed: %v"), addr.String(), err), true)
		return err
	}

	s.mu.Lock()
	s.cfg = cfg
	s.gov.SetConfig(cfg.Governance)
	s.conn = conn
	s.running = true
	s.stopCh = make(chan struct{})
	stopCh := s.stopCh
	s.gov.MarkStarted()
	s.wg.Add(1)
	s.mu.Unlock()

	s.logSys("START", fmt.Sprintf(core.Tr("TFTP 服务启动: udp://%s (根目录=%s, 选项扩展=%v, 最大块=%d, 最大窗口=%d)", "TFTP server started: udp://%s (root=%s, options=%v, maxBlk=%d, maxWin=%d)"),
		conn.LocalAddr().String(), cfg.RootDir, cfg.AllowOptions, cfg.MaxBlkSize, cfg.MaxWindowSize), false)
	go s.serveLoop(conn, stopCh)
	s.emitData(true)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	stopCh := s.stopCh
	mainConn := s.conn
	s.conn = nil
	extras := make([]*net.UDPConn, 0, len(s.activeConns))
	for c := range s.activeConns {
		extras = append(extras, c)
	}
	s.activeConns = make(map[*net.UDPConn]struct{})
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if mainConn != nil {
		_ = mainConn.Close()
	}
	for _, c := range extras {
		_ = c.Close()
	}
	s.wg.Wait()
	s.gov.MarkStopped()
	s.logSys("STOP", core.Tr("TFTP 服务已停止", "TFTP server stopped"), false)
	s.emitData(true)
	return nil
}

func (s *Server) ResetStats() {
	s.gov.ResetStats()
	s.rrqCnt.Store(0)
	s.wrqCnt.Store(0)
	s.errPkt.Store(0)
	s.badPkt.Store(0)
	s.strayTID.Store(0)
	s.emitData(true)
}

func (s *Server) serveLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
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
		raw := append([]byte(nil), buf[:n]...)
		peer := raddr.String()
		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)
		s.logFrame(core.DirRX, peer, raw)

		p, derr := DecodePacket(raw)
		if derr != nil {
			s.gov.IncError()
			s.badPkt.Add(1)
			s.sendErrOnConn(conn, raddr, ErrIllegalOperation, derr.Error())
			continue
		}
		if p.Opcode != OpRRQ && p.Opcode != OpWRQ {
			s.gov.IncError()
			s.sendErrOnConn(conn, raddr, ErrIllegalOperation, core.Tr("初始端口仅接受 RRQ/WRQ", "Initial port only accepts RRQ/WRQ"))
			continue
		}
		opName := "RRQ"
		if p.Opcode == OpWRQ {
			opName = "WRQ"
		}
		cfg := s.GetConfig()
		if s.gov.IsOpDisabled(opName) {
			s.gov.IncDropped()
			s.sendErrOnConn(conn, raddr, ErrAccessViolation, fmt.Sprintf(core.Tr("命令 %s 已被禁用", "Command %s is disabled"), opName))
			continue
		}
		if d := s.gov.ResponseDelay(); d > 0 {
			time.Sleep(d)
		}
		if fo, hit := s.gov.MatchFault(opName, p.Filename); hit {
			switch fo.Action {
			case core.FaultDrop:
				s.gov.IncDropped()
				continue
			case core.FaultDelay:
				time.Sleep(fo.Delay)
			case core.FaultErrorCode:
				code := uint16(ErrAccessViolation)
				if v, perr := strconv.ParseUint(fo.ErrorCode, 10, 16); perr == nil {
					code = uint16(v)
				}
				s.sendErrOnConn(conn, raddr, code, core.Tr("故障注入错误: ", "Fault injection error: ")+ErrorCodeText(code))
				continue
			case core.FaultCorruptChecksum, core.FaultTruncate:
				bad := core.ApplyFrameFault(fo.Action, raw)
				_, _ = conn.WriteToUDP(bad, raddr)
				s.gov.IncTx(len(bad))
				s.logFrame(core.DirTX, peer, bad)
				continue
			}
		}

		// Spawn transfer handler on its own ephemeral TID UDP socket (RFC 1350 §4).
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			return
		}
		tidConn, terr := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if terr != nil {
			s.mu.Unlock()
			s.sendErrOnConn(conn, raddr, ErrNotDefined, core.Tr("分配临时 TID 端口失败: ", "Failed to allocate ephemeral TID port: ")+terr.Error())
			continue
		}
		s.activeConns[tidConn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		if p.Opcode == OpRRQ {
			s.rrqCnt.Add(1)
			go s.handleRRQ(tidConn, raddr, p, cfg, stopCh)
		} else {
			s.wrqCnt.Add(1)
			go s.handleWRQ(tidConn, raddr, p, cfg, stopCh)
		}
	}
}

func (s *Server) closeTIDConn(c *net.UDPConn) {
	s.mu.Lock()
	delete(s.activeConns, c)
	s.mu.Unlock()
	_ = c.Close()
}

type negotiated struct {
	blkSize    int
	timeoutSec int
	winSize    int
	tsize      int64
	hasTSize   bool
	oackOpts   []Option
}

func negotiateOptions(reqOpts []Option, mode string, isWRQ bool, fileSize int64, cfg ServerConfig) (negotiated, uint16, string) {
	n := negotiated{
		blkSize:    DefaultBlkSize,
		timeoutSec: cfg.DefaultTimeoutS,
		winSize:    1,
	}
	if !cfg.AllowOptions || len(reqOpts) == 0 {
		return n, 0, ""
	}
	seen := make(map[string]bool)
	for _, o := range reqOpts {
		if seen[o.Key] {
			return n, ErrOptionNegFailed, fmt.Sprintf(core.Tr("重复选项 %q", "Duplicate option %q"), o.Key)
		}
		seen[o.Key] = true
		switch o.Key {
		case "blksize":
			v, err := ParseOptionUint(o.Value, MinBlkSize, MaxBlkSize)
			if err != nil {
				return n, ErrOptionNegFailed, core.Tr("blksize 非法: ", "Invalid blksize: ") + err.Error()
			}
			chosen := int(v)
			if chosen > cfg.MaxBlkSize {
				chosen = cfg.MaxBlkSize
			}
			n.blkSize = chosen
			n.oackOpts = append(n.oackOpts, Option{Key: "blksize", Value: strconv.Itoa(chosen)})
		case "timeout":
			v, err := ParseOptionUint(o.Value, MinTimeoutSec, MaxTimeoutSec)
			if err != nil {
				return n, ErrOptionNegFailed, core.Tr("timeout 非法: ", "Invalid timeout: ") + err.Error()
			}
			// RFC 2349: accepted timeout must match client's exact requested value
			n.timeoutSec = int(v)
			n.oackOpts = append(n.oackOpts, Option{Key: "timeout", Value: strconv.Itoa(n.timeoutSec)})
		case "tsize":
			v, err := ParseOptionUint(o.Value, 0, 1<<62)
			if err != nil {
				return n, ErrOptionNegFailed, core.Tr("tsize 非法: ", "Invalid tsize: ") + err.Error()
			}
			if isWRQ {
				if v > cfg.MaxFileSizeBytes {
					return n, ErrDiskFull, fmt.Sprintf(core.Tr("文件大小 %dB 超出服务器上限 %dB", "File size %dB exceeds server limit %dB"), v, cfg.MaxFileSizeBytes)
				}
				n.tsize = v
				n.hasTSize = true
				n.oackOpts = append(n.oackOpts, Option{Key: "tsize", Value: strconv.FormatInt(v, 10)})
			} else {
				n.tsize = fileSize
				n.hasTSize = true
				n.oackOpts = append(n.oackOpts, Option{Key: "tsize", Value: strconv.FormatInt(fileSize, 10)})
			}
		case "windowsize":
			v, err := ParseOptionUint(o.Value, MinWindowSize, MaxWindowSize)
			if err != nil {
				return n, ErrOptionNegFailed, core.Tr("windowsize 非法: ", "Invalid windowsize: ") + err.Error()
			}
			chosen := int(v)
			if chosen > cfg.MaxWindowSize {
				chosen = cfg.MaxWindowSize
			}
			n.winSize = chosen
			n.oackOpts = append(n.oackOpts, Option{Key: "windowsize", Value: strconv.Itoa(chosen)})
		default:
			// RFC 2347: silently ignore unsupported options
		}
	}
	_ = mode
	return n, 0, ""
}

func (s *Server) handleRRQ(conn *net.UDPConn, raddr *net.UDPAddr, req Packet, cfg ServerConfig, stopCh <-chan struct{}) {
	defer s.wg.Done()
	defer s.closeTIDConn(conn)

	id := fmt.Sprintf("tx-%d", s.nextTIDSeq.Add(1))
	peer := raddr.String()
	tr := TransferRecord{
		ID: id, Direction: "RRQ (下载)", Peer: peer, Filename: req.Filename, Mode: req.Mode,
		BlkSize: DefaultBlkSize, WindowSize: 1, TimeoutSec: cfg.DefaultTimeoutS,
		Status: "进行中", UpdatedAt: time.Now().Format("15:04:05"),
	}
	defer func() {
		tr.UpdatedAt = time.Now().Format("15:04:05")
		s.recordTransfer(tr)
		s.emitData(true)
	}()

	if req.Mode == ModeMail {
		tr.Status, tr.Error = "失败", core.Tr("mail 模式已废弃", "mail mode is deprecated")
		s.sendErrOnConn(conn, raddr, ErrIllegalOperation, core.Tr("RFC 1350: mail 模式已废弃", "RFC 1350: mail mode is deprecated"))
		return
	}
	if req.Mode != ModeOctet && req.Mode != ModeNetASCII {
		tr.Status, tr.Error = "失败", core.Tr("不支持的传输模式", "Unsupported transfer mode")
		s.sendErrOnConn(conn, raddr, ErrIllegalOperation, core.Tr("仅支持 octet 与 netascii 模式", "Only octet and netascii modes are supported"))
		return
	}
	full, err := safeJoin(cfg.RootDir, req.Filename)
	if err != nil {
		tr.Status, tr.Error = "失败", err.Error()
		s.sendErrOnConn(conn, raddr, ErrAccessViolation, err.Error())
		return
	}
	data, err := os.ReadFile(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			tr.Status, tr.Error = "失败", core.Tr("文件不存在", "File not found")
			s.sendErrOnConn(conn, raddr, ErrFileNotFound, core.Tr("文件不存在: ", "File not found: ")+req.Filename)
		} else {
			tr.Status, tr.Error = "失败", err.Error()
			s.sendErrOnConn(conn, raddr, ErrAccessViolation, err.Error())
		}
		return
	}
	if req.Mode == ModeNetASCII {
		data = EncodeNetASCII(data)
	}
	neg, errCode, errMsg := negotiateOptions(req.Options, req.Mode, false, int64(len(data)), cfg)
	if errCode != 0 {
		tr.Status, tr.Error = "失败", errMsg
		s.sendErrOnConn(conn, raddr, errCode, errMsg)
		return
	}
	tr.BlkSize, tr.WindowSize, tr.TimeoutSec, tr.TotalSize = neg.blkSize, neg.winSize, neg.timeoutSec, int64(len(data))
	s.recordTransfer(tr)
	s.logSys("CONNECT", fmt.Sprintf(core.Tr("TFTP 下载会话建立: %s file=%s mode=%s blk=%d win=%d timeout=%ds", "TFTP download session started: %s file=%s mode=%s blk=%d win=%d timeout=%ds"), peer, req.Filename, req.Mode, neg.blkSize, neg.winSize, neg.timeoutSec), false)
	defer s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TFTP 下载会话结束: %s file=%s (%s)", "TFTP download session ended: %s file=%s (%s)"), peer, req.Filename, tr.Status), tr.Status == "失败")

	timeout := time.Duration(neg.timeoutSec) * time.Second
	if timeout < 150*time.Millisecond {
		timeout = 150 * time.Millisecond
	}
	buf := make([]byte, 65535)

	// RFC 2347: if OACK sent, wait for ACK 0 before transmitting DATA 1.
	if len(neg.oackOpts) > 0 {
		oack := EncodeOACK(neg.oackOpts)
		acked := false
		for try := 0; try < cfg.MaxRetries; try++ {
			if err := s.txPacket(conn, raddr, oack); err != nil {
				tr.Status, tr.Error = "失败", err.Error()
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(timeout))
			for {
				n, src, rerr := conn.ReadFromUDP(buf)
				if rerr != nil {
					if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
						break
					}
					select {
					case <-stopCh:
						tr.Status, tr.Error = "失败", core.Tr("服务停止", "Server stopped")
						return
					default:
						tr.Status, tr.Error = "失败", rerr.Error()
						return
					}
				}
				if !sameUDPAddr(src, raddr) {
					s.strayTID.Add(1)
					s.sendErrOnConn(conn, src, ErrUnknownTID, core.Tr("未知传输 ID", "Unknown transfer ID"))
					continue
				}
				raw := append([]byte(nil), buf[:n]...)
				s.gov.IncRx(len(raw))
				s.gov.TouchPeer(peer, len(raw), 0, false)
				s.logFrame(core.DirRX, peer, raw)
				pkt, perr := DecodePacket(raw)
				if perr != nil {
					continue
				}
				if pkt.Opcode == OpERROR {
					tr.Status, tr.Error = "失败", fmt.Sprintf("%s: %s", ErrorCodeText(pkt.ErrCode), pkt.ErrMsg)
					return
				}
				if pkt.Opcode == OpACK && pkt.Block == 0 {
					acked = true
					break
				}
			}
			if acked {
				break
			}
		}
		if !acked {
			tr.Status, tr.Error = "失败", core.Tr("等待 OACK 确认 (ACK 0) 超时", "Timed out waiting for OACK acknowledgment (ACK 0)")
			return
		}
	}

	blocks := splitBlocks(data, neg.blkSize)
	baseIdx := 0
	retries := 0
	for baseIdx < len(blocks) {
		endIdx := baseIdx + neg.winSize
		if endIdx > len(blocks) {
			endIdx = len(blocks)
		}
		// Send window [baseIdx .. endIdx-1]
		for i := baseIdx; i < endIdx; i++ {
			blkNo := uint16(i + 1)
			pkt := EncodeDATA(blkNo, blocks[i])
			if err := s.txPacket(conn, raddr, pkt); err != nil {
				tr.Status, tr.Error = "失败", err.Error()
				return
			}
			if neg.winSize > 1 && i+1 < endIdx {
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
				select {
				case <-stopCh:
					tr.Status, tr.Error = "失败", core.Tr("服务停止", "Server stopped")
					return
				default:
					tr.Status, tr.Error = "失败", rerr.Error()
					return
				}
			}
			if !sameUDPAddr(src, raddr) {
				s.strayTID.Add(1)
				s.sendErrOnConn(conn, src, ErrUnknownTID, core.Tr("未知传输 ID", "Unknown transfer ID"))
				continue
			}
			raw := append([]byte(nil), buf[:n]...)
			s.gov.IncRx(len(raw))
			s.gov.TouchPeer(peer, len(raw), 0, false)
			s.logFrame(core.DirRX, peer, raw)
			pkt, perr := DecodePacket(raw)
			if perr != nil {
				continue
			}
			if pkt.Opcode == OpERROR {
				tr.Status, tr.Error = "失败", fmt.Sprintf("%s: %s", ErrorCodeText(pkt.ErrCode), pkt.ErrMsg)
				return
			}
			if pkt.Opcode != OpACK {
				continue
			}
			// RFC 1123 SAS prevention: ignore duplicate ACK for previous block when windowsize == 1!
			if baseIdx > 0 && pkt.Block == uint16(baseIdx) {
				if neg.winSize == 1 {
					continue
				}
				// RFC 7440: receiver signals lost packet at baseIdx -> retransmit immediately (bounded by MaxRetries)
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
				tr.Status, tr.Error = "失败", core.Tr("重传次数超限", "Max retries exceeded")
				return
			}
		}
	}
	tr.Bytes = int64(len(data))
	tr.Status = "完成"
}

func (s *Server) handleWRQ(conn *net.UDPConn, raddr *net.UDPAddr, req Packet, cfg ServerConfig, stopCh <-chan struct{}) {
	defer s.wg.Done()
	defer s.closeTIDConn(conn)

	id := fmt.Sprintf("tx-%d", s.nextTIDSeq.Add(1))
	peer := raddr.String()
	tr := TransferRecord{
		ID: id, Direction: "WRQ (上传)", Peer: peer, Filename: req.Filename, Mode: req.Mode,
		BlkSize: DefaultBlkSize, WindowSize: 1, TimeoutSec: cfg.DefaultTimeoutS,
		Status: "进行中", UpdatedAt: time.Now().Format("15:04:05"),
	}
	defer func() {
		tr.UpdatedAt = time.Now().Format("15:04:05")
		s.recordTransfer(tr)
		s.emitData(true)
	}()

	if !cfg.AllowWrite {
		tr.Status, tr.Error = "失败", core.Tr("服务端禁止写入", "Server write disabled")
		s.sendErrOnConn(conn, raddr, ErrAccessViolation, core.Tr("服务端未开启写入权限", "Write access is disabled on server"))
		return
	}
	if req.Mode == ModeMail {
		tr.Status, tr.Error = "失败", core.Tr("mail 模式已废弃", "mail mode is deprecated")
		s.sendErrOnConn(conn, raddr, ErrIllegalOperation, core.Tr("RFC 1350: mail 模式已废弃", "RFC 1350: mail mode is deprecated"))
		return
	}
	if req.Mode != ModeOctet && req.Mode != ModeNetASCII {
		tr.Status, tr.Error = "失败", core.Tr("不支持的传输模式", "Unsupported transfer mode")
		s.sendErrOnConn(conn, raddr, ErrIllegalOperation, core.Tr("仅支持 octet 与 netascii 模式", "Only octet and netascii modes are supported"))
		return
	}
	full, err := safeJoin(cfg.RootDir, req.Filename)
	if err != nil {
		tr.Status, tr.Error = "失败", err.Error()
		s.sendErrOnConn(conn, raddr, ErrAccessViolation, err.Error())
		return
	}
	if !cfg.AllowOverwrite {
		if _, stErr := os.Stat(full); stErr == nil {
			tr.Status, tr.Error = "失败", core.Tr("文件已存在", "File already exists")
			s.sendErrOnConn(conn, raddr, ErrFileExists, core.Tr("文件已存在且禁止覆盖", "File already exists and overwrite is disabled"))
			return
		}
	}
	neg, errCode, errMsg := negotiateOptions(req.Options, req.Mode, true, 0, cfg)
	if errCode != 0 {
		tr.Status, tr.Error = "失败", errMsg
		s.sendErrOnConn(conn, raddr, errCode, errMsg)
		return
	}
	tr.BlkSize, tr.WindowSize, tr.TimeoutSec, tr.TotalSize = neg.blkSize, neg.winSize, neg.timeoutSec, neg.tsize
	s.recordTransfer(tr)
	s.logSys("CONNECT", fmt.Sprintf(core.Tr("TFTP 上传会话建立: %s file=%s mode=%s blk=%d win=%d timeout=%ds", "TFTP upload session started: %s file=%s mode=%s blk=%d win=%d timeout=%ds"), peer, req.Filename, req.Mode, neg.blkSize, neg.winSize, neg.timeoutSec), false)
	defer s.logSys("DISCONNECT", fmt.Sprintf(core.Tr("TFTP 上传会话结束: %s file=%s (%s)", "TFTP upload session ended: %s file=%s (%s)"), peer, req.Filename, tr.Status), tr.Status == "失败")

	var firstAck []byte
	if len(neg.oackOpts) > 0 {
		firstAck = EncodeOACK(neg.oackOpts)
	} else {
		firstAck = EncodeACK(0)
	}
	if err := s.txPacket(conn, raddr, firstAck); err != nil {
		tr.Status, tr.Error = "失败", err.Error()
		return
	}

	timeout := time.Duration(neg.timeoutSec) * time.Second
	if timeout < 150*time.Millisecond {
		timeout = 150 * time.Millisecond
	}
	buf := make([]byte, 65535)
	var rawBuf bytes.Buffer
	var asciiDec NetASCIIDecoder
	expectBlock := uint16(1)
	inWin := 0
	retries := 0
	done := false

	for !done {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, src, rerr := conn.ReadFromUDP(buf)
		if rerr != nil {
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				retries++
				if retries >= cfg.MaxRetries {
					tr.Status, tr.Error = "失败", core.Tr("接收 DATA 超时", "Timed out waiting for DATA")
					return
				}
				if expectBlock == 1 {
					_ = s.txPacket(conn, raddr, firstAck)
				} else {
					_ = s.txPacket(conn, raddr, EncodeACK(expectBlock-1))
				}
				continue
			}
			select {
			case <-stopCh:
				tr.Status, tr.Error = "失败", core.Tr("服务停止", "Server stopped")
				return
			default:
				tr.Status, tr.Error = "失败", rerr.Error()
				return
			}
		}
		if !sameUDPAddr(src, raddr) {
			s.strayTID.Add(1)
			s.sendErrOnConn(conn, src, ErrUnknownTID, core.Tr("未知传输 ID", "Unknown transfer ID"))
			continue
		}
		raw := append([]byte(nil), buf[:n]...)
		s.gov.IncRx(len(raw))
		s.gov.TouchPeer(peer, len(raw), 0, false)
		s.logFrame(core.DirRX, peer, raw)
		pkt, perr := DecodePacket(raw)
		if perr != nil {
			continue
		}
		if pkt.Opcode == OpERROR {
			tr.Status, tr.Error = "失败", fmt.Sprintf("%s: %s", ErrorCodeText(pkt.ErrCode), pkt.ErrMsg)
			return
		}
		if pkt.Opcode != OpDATA {
			continue
		}
		retries = 0
		if pkt.Block == expectBlock {
			if tr.Bytes+int64(len(pkt.Data)) > cfg.MaxFileSizeBytes {
				tr.Status, tr.Error = "失败", core.Tr("超过文件大小上限", "File size limit exceeded")
				s.sendErrOnConn(conn, raddr, ErrDiskFull, core.Tr("超出服务器最大文件大小限制", "Exceeds server maximum file size limit"))
				return
			}
			if req.Mode == ModeNetASCII {
				asciiDec.Write(pkt.Data)
			} else {
				rawBuf.Write(pkt.Data)
			}
			tr.Bytes += int64(len(pkt.Data))
			expectBlock++
			inWin++
			if len(pkt.Data) < neg.blkSize {
				// Persist before sending final ACK so write errors can still return ERROR 3
				// and clients never observe a committed ACK before the file exists on disk.
				var outData []byte
				if req.Mode == ModeNetASCII {
					outData = asciiDec.Bytes()
				} else {
					outData = rawBuf.Bytes()
				}
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					tr.Status, tr.Error = "失败", err.Error()
					s.sendErrOnConn(conn, raddr, ErrDiskFull, err.Error())
					return
				}
				if err := os.WriteFile(full, outData, 0o644); err != nil {
					tr.Status, tr.Error = "失败", err.Error()
					s.sendErrOnConn(conn, raddr, ErrDiskFull, err.Error())
					return
				}
				_ = s.txPacket(conn, raddr, EncodeACK(pkt.Block))
				done = true
			} else if inWin >= neg.winSize {
				_ = s.txPacket(conn, raddr, EncodeACK(pkt.Block))
				inWin = 0
			}
		} else if neg.winSize > 1 || pkt.Block == expectBlock-1 {
			_ = s.txPacket(conn, raddr, EncodeACK(expectBlock-1))
			inWin = 0
		}
	}

	tr.Status = "完成"
}

func (s *Server) txPacket(conn *net.UDPConn, raddr *net.UDPAddr, raw []byte) error {
	_, err := conn.WriteToUDP(raw, raddr)
	if err != nil {
		s.gov.IncError()
		return err
	}
	s.gov.IncTx(len(raw))
	s.gov.TouchPeer(raddr.String(), 0, len(raw), false)
	s.logFrame(core.DirTX, raddr.String(), raw)
	return nil
}

func (s *Server) sendErrOnConn(conn *net.UDPConn, raddr *net.UDPAddr, code uint16, msg string) {
	raw := EncodeERROR(code, msg)
	s.errPkt.Add(1)
	_, _ = conn.WriteToUDP(raw, raddr)
	s.gov.IncTx(len(raw))
	s.gov.TouchPeer(raddr.String(), 0, len(raw), true)
	s.logFrame(core.DirTX, raddr.String(), raw)
}

func (s *Server) logFrame(dir core.Direction, peer string, raw []byte) {
	sum, fc, fields, isErr := DescribeTFTPPacket(raw)
	s.gov.SetLastSummary(sum)
	if s.host == nil {
		return
	}
	hexLimit := raw
	if len(hexLimit) > 128 {
		hexLimit = raw[:128]
	}
	s.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(fmt.Sprintf("%x", hexLimit)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (s *Server) logSys(fc, summary string, isErr bool) {
	if s.host == nil {
		return
	}
	s.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: s.ListenAddr(), FC: fc, Summary: summary, IsError: isErr})
}

func (s *Server) recordTransfer(tr TransferRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.transfers {
		if s.transfers[i].ID == tr.ID {
			s.transfers[i] = tr
			return
		}
	}
	s.transfers = append([]TransferRecord{tr}, s.transfers...)
	if len(s.transfers) > 100 {
		s.transfers = s.transfers[:100]
	}
}

func (s *Server) SnapshotMap() map[string]any {
	st, conns := s.gov.Snapshot(true)
	files, _ := s.ListFiles()
	if files == nil {
		files = []FileEntry{}
	}
	s.mu.RLock()
	trs := append([]TransferRecord(nil), s.transfers...)
	s.mu.RUnlock()
	if trs == nil {
		trs = []TransferRecord{}
	}
	return map[string]any{
		"running":    s.IsRunning(),
		"listenAddr": s.ListenAddr(),
		"config":     s.GetConfig(),
		"files":      files,
		"transfers":  trs,
		"conns":      conns,
		"stats": map[string]any{
			"startedAt":     st.StartedAt,
			"uptimeSec":     st.UptimeSec,
			"totalRx":       st.TotalRx,
			"totalTx":       st.TotalTx,
			"rxBytes":       st.RxBytes,
			"txBytes":       st.TxBytes,
			"totalErrors":   st.TotalErrors,
			"droppedFrames": st.DroppedFrames,
			"faultHits":     st.FaultHits,
			"lastSummary":   st.LastSummary,
			"rrqCount":      s.rrqCnt.Load(),
			"wrqCount":      s.wrqCnt.Load(),
			"errorPackets":  s.errPkt.Load(),
			"badPackets":    s.badPkt.Load(),
			"strayTidCount": s.strayTID.Load(),
		},
	}
}

func (s *Server) emitData(force bool) {
	if s.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if !force && now-s.lastEmitAt.Load() < 200 {
		return
	}
	s.lastEmitAt.Store(now)
	s.host.Emit("tftp:data", s.SnapshotMap())
}

func sameUDPAddr(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Port == b.Port && a.IP.Equal(b.IP)
}

func splitBlocks(data []byte, blkSize int) [][]byte {
	var blocks [][]byte
	for off := 0; off < len(data); off += blkSize {
		end := off + blkSize
		if end > len(data) {
			end = len(data)
		}
		blocks = append(blocks, data[off:end])
	}
	// RFC 1350 §6 / RFC 2348: exact multiple (including 0-byte file) needs trailing 0-byte DATA block!
	if len(data)%blkSize == 0 {
		blocks = append(blocks, []byte{})
	}
	return blocks
}

func matchBlockInRange(ack uint16, lo, hi int) (int, bool) {
	for idx := hi; idx >= lo; idx-- {
		if uint16(idx+1) == ack {
			return idx, true
		}
	}
	return 0, false
}

func countBytes(blocks [][]byte, upto int) int64 {
	var total int64
	for i := 0; i < upto && i < len(blocks); i++ {
		total += int64(len(blocks[i]))
	}
	return total
}
