package nfs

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

type rpcPending struct {
	prog uint32
	vers uint32
	proc uint32
	ch   chan rpcReplyEvent
}

type rpcReplyEvent struct {
	reply RPCReply
	err   error
}

type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	udpConn     *net.UDPConn
	remoteAddr  string
	localAddr   string
	state       string
	lastError   string
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup

	writeMu   sync.Mutex
	udpIOMu   sync.Mutex
	pendingMu sync.Mutex
	pending   map[uint32]rpcPending
	xidSeq    atomic.Uint32

	// Cached NFSv3 / Mount v3 session state for UI
	sessMu        sync.RWMutex
	mounted       bool
	rootFhHex     string
	exports       []string
	currentDirFh  string
	currentDir    string
	entries       []DirEntryItem
	fsStat        *FSStatInfo
	fsInfo        *FSInfoData
	pathConf      *PathConfData
	lastRead      *ReadResult
	portmapDump   []PortmapEntry
	lastRttMs     int64

	totalTx  atomic.Uint64
	totalRx  atomic.Uint64
	totalErr atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		cfg:        DefaultClientConfig(),
		state:      core.ConnStateStopped,
		pending:    make(map[uint32]rpcPending),
		exports:    []string{},
		entries:    []DirEntryItem{},
		currentDir: "/",
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.cfg
	cp.GIDs = append([]uint32(nil), c.cfg.GIDs...)
	return cp
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond

	if cfg.Transport == "udp" {
		raddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			c.setState(core.ConnStateDisconnected, err.Error())
			c.logSys("ERROR", fmt.Sprintf(core.Tr("解析 UDP 地址 %s 失败: %v", "Failed to resolve UDP address %s: %v"), addr, err), true)
			return err
		}
		uc, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			c.setState(core.ConnStateDisconnected, err.Error())
			c.logSys("ERROR", fmt.Sprintf(core.Tr("创建 UDP 会话 %s 失败: %v", "Failed to create UDP session %s: %v"), addr, err), true)
			return err
		}
		c.mu.Lock()
		c.udpConn = uc
		c.remoteAddr = uc.RemoteAddr().String()
		c.localAddr = uc.LocalAddr().String()
		c.running = true
		c.state = core.ConnStateConnected
		c.lastError = ""
		c.stopCh = make(chan struct{})
		c.mu.Unlock()
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("NFSv3 UDP 客户端就绪: %s", "NFSv3 UDP client ready: %s"), c.remoteAddr), false)
		c.emit()
		return nil
	}

	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		c.setState(core.ConnStateDisconnected, err.Error())
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 NFSv3 TCP 服务端 %s 失败: %v", "Failed to connect to NFSv3 TCP server %s: %v"), addr, err), true)
		c.emit()
		return err
	}
	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	remote := conn.RemoteAddr().String()
	local := conn.LocalAddr().String()

	c.mu.Lock()
	c.conn = conn
	c.remoteAddr = remote
	c.localAddr = local
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, remote, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 NFSv3 TCP 服务端: %s", "Connected to NFSv3 TCP server: %s"), remote), false)
	c.emit()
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
	uc := c.udpConn
	c.conn = nil
	c.udpConn = nil
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	c.failAllPending(errors.New(core.Tr("客户端已停止", "client stopped")))
	c.wg.Wait()

	c.sessMu.Lock()
	c.mounted = false
	c.sessMu.Unlock()

	c.logSys("STOP", core.Tr("NFSv3 客户端已停止", "NFSv3 client stopped"), false)
	c.emit()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "client is not started"))
	}
	if c.cfg.Transport == "udp" {
		c.mu.Unlock()
		return errors.New(core.Tr("UDP 模式无需重连", "reconnect not needed in UDP mode"))
	}
	conn := c.conn
	c.conn = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
		c.failAllPending(errors.New(core.Tr("正在手动重连", "manual reconnect in progress")))
	}
	c.emit()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) setState(state, lastErr string) {
	c.mu.Lock()
	c.state = state
	c.lastError = lastErr
	c.mu.Unlock()
}

func (c *Client) failAllPending(err error) {
	c.pendingMu.Lock()
	old := c.pending
	c.pending = make(map[uint32]rpcPending)
	c.pendingMu.Unlock()
	for _, p := range old {
		select {
		case p.ch <- rpcReplyEvent{err: err}:
		default:
		}
	}
}

func (c *Client) readLoop(conn net.Conn, remote string, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		payload, rawFramed, err := ReadRecord(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		xid, mtype, perr := PeekMsgType(payload)
		if perr != nil || mtype != MsgReply {
			c.totalRx.Add(1)
			c.logFrame(core.DirRX, remote, rawFramed, true, 0, 0, 0)
			continue
		}
		c.pendingMu.Lock()
		p, ok := c.pending[xid]
		if ok {
			delete(c.pending, xid)
		}
		c.pendingMu.Unlock()

		c.totalRx.Add(1)
		if ok {
			c.logFrame(core.DirRX, remote, rawFramed, true, p.prog, p.vers, p.proc)
		} else {
			c.logFrame(core.DirRX, remote, rawFramed, true, 0, 0, 0)
		}
		rep, derr := DecodeReply(payload)
		if ok {
			p.ch <- rpcReplyEvent{reply: rep, err: derr}
		}
	}
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	remote := c.remoteAddr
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

	msg := fmt.Sprintf(core.Tr("NFSv3 TCP 连接已断开: %s (%v)", "NFSv3 TCP connection closed: %s (%v)"), remote, err)
	if autoRec {
		msg += core.Tr("，准备自动重连", ", scheduling auto-reconnect")
	}
	c.logSys("DISCONNECT", msg, true)
	c.emit()
	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) reconnectLoop(stopCh chan struct{}, rch chan bool) {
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
			autoRec := c.cfg.AutoReconnect
			interval := time.Duration(core.NormalizeReconnectIntervalMs(c.cfg.ReconnectIntervalMs)) * time.Millisecond
			addr := net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
			timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
			c.mu.RUnlock()

			if !running || connected {
				break
			}
			if !(manual && first) {
				t := time.NewTimer(interval)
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
			autoRec = c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec && !manual {
				c.setState(core.ConnStateDisconnected, c.lastError)
				c.emit()
				break
			}
			manual = false

			conn, err := net.DialTimeout("tcp", addr, timeout)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if autoRec {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("ERROR", fmt.Sprintf(core.Tr("NFSv3 自动重连 %s 失败: %v", "NFSv3 auto-reconnect to %s failed: %v"), addr, err), true)
				c.emit()
				if !autoRec {
					break
				}
				continue
			}

			remote := conn.RemoteAddr().String()
			local := conn.LocalAddr().String()
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = conn.Close()
				return
			}
			c.conn = conn
			c.remoteAddr = remote
			c.localAddr = local
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, remote, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已重新连接 NFSv3 TCP 服务端: %s", "Reconnected to NFSv3 TCP server: %s"), remote), false)
			c.emit()
			break
		}
	}
}

func (c *Client) makeCred(proc uint32) OpaqueAuth {
	cfg := c.GetConfig()
	if proc == 0 || cfg.AuthFlavor == "none" {
		return OpaqueAuth{Flavor: AuthNone}
	}
	return OpaqueAuth{
		Flavor: AuthSys,
		Body: EncodeAuthSys(AuthSysParms{
			Stamp:       uint32(time.Now().Unix() & 0xFFFFFFFF),
			MachineName: cfg.MachineName,
			UID:         cfg.UID,
			GID:         cfg.GID,
			GIDs:        cfg.GIDs,
		}),
	}
}

func (c *Client) callRPC(prog, vers, proc uint32, args []byte) (RPCReply, error) {
	c.mu.RLock()
	running := c.running
	isUDP := c.cfg.Transport == "udp"
	conn := c.conn
	uc := c.udpConn
	remote := c.remoteAddr
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	c.mu.RUnlock()

	if !running {
		return RPCReply{}, errors.New(core.Tr("NFS 客户端尚未启动", "NFS client is not started"))
	}

	xid := c.xidSeq.Add(1)
	cred := c.makeCred(proc)
	msg := EncodeCall(xid, prog, vers, proc, cred, OpaqueAuth{Flavor: AuthNone}, args)
	start := time.Now()

	if isUDP {
		if uc == nil {
			return RPCReply{}, errors.New(core.Tr("UDP 连接未就绪", "UDP connection is not ready"))
		}
		c.udpIOMu.Lock()
		defer c.udpIOMu.Unlock()

		_ = uc.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := uc.Write(msg); err != nil {
			c.totalErr.Add(1)
			return RPCReply{}, err
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, remote, msg, false, 0, 0, 0)

		deadline := time.Now().Add(timeout)
		buf := make([]byte, 65535)
		for {
			_ = uc.SetReadDeadline(deadline)
			n, err := uc.Read(buf)
			if err != nil {
				c.totalErr.Add(1)
				return RPCReply{}, fmt.Errorf(core.Tr("UDP 等待应答失败/超时: %w", "UDP reply failed/timed out: %w"), err)
			}
			raw := append([]byte(nil), buf[:n]...)
			rxid, mtype, perr := PeekMsgType(raw)
			c.totalRx.Add(1)
			if perr == nil && mtype == MsgReply && rxid == xid {
				c.logFrame(core.DirRX, remote, raw, false, prog, vers, proc)
				rep, derr := DecodeReply(raw)
				if derr != nil {
					c.totalErr.Add(1)
					return RPCReply{}, derr
				}
				c.sessMu.Lock()
				c.lastRttMs = time.Since(start).Milliseconds()
				c.sessMu.Unlock()
				return checkReplyStatus(rep)
			}
			c.logFrame(core.DirRX, remote, raw, false, 0, 0, 0)
		}
	}

	if conn == nil {
		return RPCReply{}, errors.New(core.Tr("TCP 连接未建立或已断开", "TCP connection not established or closed"))
	}
	ch := make(chan rpcReplyEvent, 1)
	c.pendingMu.Lock()
	c.pending[xid] = rpcPending{prog: prog, vers: vers, proc: proc, ch: ch}
	c.pendingMu.Unlock()

	framed := FrameRecord(msg)
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(framed)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if err != nil {
		c.pendingMu.Lock()
		delete(c.pending, xid)
		c.pendingMu.Unlock()
		c.totalErr.Add(1)
		c.markDisconnected(conn, err)
		return RPCReply{}, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, remote, framed, true, 0, 0, 0)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ev := <-ch:
		if ev.err != nil {
			c.totalErr.Add(1)
			return RPCReply{}, ev.err
		}
		c.sessMu.Lock()
		c.lastRttMs = time.Since(start).Milliseconds()
		c.sessMu.Unlock()
		return checkReplyStatus(ev.reply)
	case <-timer.C:
		c.pendingMu.Lock()
		delete(c.pending, xid)
		c.pendingMu.Unlock()
		c.totalErr.Add(1)
		return RPCReply{}, fmt.Errorf(core.Tr("RPC %s.%s 等待应答超时 (%s)", "RPC %s.%s timed out waiting for reply (%s)"), ProgramName(prog), ProcName(prog, proc), timeout)
	case <-stopCh:
		c.pendingMu.Lock()
		delete(c.pending, xid)
		c.pendingMu.Unlock()
		return RPCReply{}, errors.New(core.Tr("客户端已停止", "client stopped"))
	}
}

func checkReplyStatus(rep RPCReply) (RPCReply, error) {
	if rep.ReplyStat == ReplyDenied {
		if rep.RejectStat == RejectRPCMismatch {
			return rep, fmt.Errorf(core.Tr("RPC 被拒绝: %s (支持版本 %d..%d)", "RPC denied: %s (supported versions %d..%d)"), RejectStatText(rep.RejectStat), rep.Low, rep.High)
		}
		return rep, fmt.Errorf(core.Tr("RPC 被拒绝: %s / %s", "RPC denied: %s / %s"), RejectStatText(rep.RejectStat), AuthStatText(rep.AuthStat))
	}
	if rep.AcceptStat != AcceptSuccess {
		if rep.AcceptStat == AcceptProgMismatch {
			return rep, fmt.Errorf(core.Tr("RPC 执行失败: %s (支持版本 %d..%d)", "RPC failed: %s (supported versions %d..%d)"), AcceptStatText(rep.AcceptStat), rep.Low, rep.High)
		}
		return rep, fmt.Errorf(core.Tr("RPC 执行失败: %s", "RPC failed: %s"), AcceptStatText(rep.AcceptStat))
	}
	return rep, nil
}

func parseFH(fhHex string) ([]byte, error) {
	clean := strings.TrimSpace(fhHex)
	clean = strings.ReplaceAll(clean, " ", "")
	if clean == "" {
		return nil, errors.New(core.Tr("文件句柄为空，请先挂载导出目录", "file handle is empty; mount an export first"))
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf(core.Tr("非法文件句柄 HEX: %w", "invalid file handle HEX: %w"), err)
	}
	return b, nil
}

func (c *Client) NullPing(which string) error {
	var prog, vers uint32
	switch strings.ToLower(strings.TrimSpace(which)) {
	case "mount":
		prog, vers = ProgMount, VersMount3
	case "portmap", "pmap":
		prog, vers = ProgPortmap, VersPortmapV2
	default:
		prog, vers = ProgNFS, VersNFS3
	}
	_, err := c.callRPC(prog, vers, 0, nil)
	c.emit()
	return err
}

func (c *Client) PortmapGetPort(prog, vers, prot uint32) (uint32, error) {
	e := NewXDREncoder()
	e.WriteUint32(prog)
	e.WriteUint32(vers)
	e.WriteUint32(prot)
	e.WriteUint32(0)
	rep, err := c.callRPC(ProgPortmap, VersPortmapV2, PmapProcGetPort, e.Bytes())
	if err != nil {
		return 0, err
	}
	d := NewXDRDecoder(rep.Results)
	port, err := d.ReadUint32()
	c.emit()
	return port, err
}

func (c *Client) PortmapDump() ([]PortmapEntry, error) {
	rep, err := c.callRPC(ProgPortmap, VersPortmapV2, PmapProcDump, nil)
	if err != nil {
		return nil, err
	}
	d := NewXDRDecoder(rep.Results)
	var out []PortmapEntry
	for {
		more, err := d.ReadBool()
		if err != nil {
			return nil, err
		}
		if !more {
			break
		}
		prog, e1 := d.ReadUint32()
		vers, e2 := d.ReadUint32()
		prot, e3 := d.ReadUint32()
		port, e4 := d.ReadUint32()
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
			return nil, errors.New(core.Tr("PORTMAP DUMP 解码截断", "PORTMAP DUMP decode truncated"))
		}
		pn := fmt.Sprintf("%d", prot)
		if prot == IPProtoTCP {
			pn = "TCP"
		} else if prot == IPProtoUDP {
			pn = "UDP"
		}
		out = append(out, PortmapEntry{
			Prog:     prog,
			ProgName: ProgramName(prog),
			Vers:     vers,
			Prot:     prot,
			ProtName: pn,
			Port:     port,
		})
	}
	c.sessMu.Lock()
	c.portmapDump = out
	c.sessMu.Unlock()
	c.emit()
	return out, nil
}

func (c *Client) ExportList() ([]string, error) {
	rep, err := c.callRPC(ProgMount, VersMount3, MountProcExport, nil)
	if err != nil {
		return nil, err
	}
	d := NewXDRDecoder(rep.Results)
	var out []string
	for {
		more, err := d.ReadBool()
		if err != nil {
			return nil, err
		}
		if !more {
			break
		}
		dir, err := d.ReadString(MntPathLen)
		if err != nil {
			return nil, err
		}
		// Skip groupnode linked list
		for {
			gmore, gerr := d.ReadBool()
			if gerr != nil {
				return nil, gerr
			}
			if !gmore {
				break
			}
			if _, gerr = d.ReadString(MntNameLen); gerr != nil {
				return nil, gerr
			}
		}
		out = append(out, dir)
	}
	c.sessMu.Lock()
	c.exports = out
	c.sessMu.Unlock()
	c.emit()
	return out, nil
}

func (c *Client) MountExport(exportPath string) (string, []uint32, error) {
	_, _ = c.ExportList()
	if strings.TrimSpace(exportPath) == "" {
		exportPath = c.GetConfig().ExportPath
	}
	e := NewXDREncoder()
	e.WriteString(exportPath)
	rep, err := c.callRPC(ProgMount, VersMount3, MountProcMnt, e.Bytes())
	if err != nil {
		return "", nil, err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return "", nil, err
	}
	if st != Mnt3OK {
		c.totalErr.Add(1)
		return "", nil, errors.New(MountStatText(st))
	}
	fh, err := d.ReadOpaque(FHSize3)
	if err != nil {
		return "", nil, err
	}
	nf, err := d.ReadUint32()
	if err != nil {
		return "", nil, err
	}
	flavors := make([]uint32, 0, nf)
	for i := uint32(0); i < nf; i++ {
		fl, ferr := d.ReadUint32()
		if ferr != nil {
			return "", nil, ferr
		}
		flavors = append(flavors, fl)
	}
	hx := fhToHex(fh)
	c.sessMu.Lock()
	c.mounted = true
	c.rootFhHex = hx
	c.currentDirFh = hx
	c.currentDir = "/"
	c.cfg.ExportPath = exportPath
	c.sessMu.Unlock()
	c.emit()
	return hx, flavors, nil
}

func (c *Client) UmountExport(exportPath string) error {
	if strings.TrimSpace(exportPath) == "" {
		exportPath = c.GetConfig().ExportPath
	}
	e := NewXDREncoder()
	e.WriteString(exportPath)
	_, err := c.callRPC(ProgMount, VersMount3, MountProcUmnt, e.Bytes())
	if err != nil {
		return err
	}
	c.sessMu.Lock()
	c.mounted = false
	c.rootFhHex = ""
	c.currentDirFh = ""
	c.currentDir = "/"
	c.entries = []DirEntryItem{}
	c.sessMu.Unlock()
	c.emit()
	return nil
}

func (c *Client) MountDump() ([]MountRecord, error) {
	rep, err := c.callRPC(ProgMount, VersMount3, MountProcDump, nil)
	if err != nil {
		return nil, err
	}
	d := NewXDRDecoder(rep.Results)
	var out []MountRecord
	for {
		more, err := d.ReadBool()
		if err != nil {
			return nil, err
		}
		if !more {
			break
		}
		h, e1 := d.ReadString(MntNameLen)
		p, e2 := d.ReadString(MntPathLen)
		if e1 != nil || e2 != nil {
			return nil, errors.New(core.Tr("MOUNT DUMP 解码截断", "MOUNT DUMP decode truncated"))
		}
		out = append(out, MountRecord{Hostname: h, DirPath: p})
	}
	return out, nil
}

func (c *Client) defaultDirFH(fhHex string) (string, error) {
	if strings.TrimSpace(fhHex) != "" {
		return fhHex, nil
	}
	c.sessMu.RLock()
	defer c.sessMu.RUnlock()
	if c.currentDirFh != "" {
		return c.currentDirFh, nil
	}
	if c.rootFhHex != "" {
		return c.rootFhHex, nil
	}
	return "", errors.New(core.Tr("尚未挂载，请先执行 MNT 挂载", "not mounted; run MNT first"))
}

func (c *Client) Lookup(dirFhHex, name string) (string, *FAttrInfo, error) {
	dh, err := c.defaultDirFH(dirFhHex)
	if err != nil {
		return "", nil, err
	}
	dirFH, err := parseFH(dh)
	if err != nil {
		return "", nil, err
	}
	e := NewXDREncoder()
	writeDirOpArgs3(e, dirFH, name)
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcLookup, e.Bytes())
	if err != nil {
		return "", nil, err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return "", nil, err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return "", nil, errors.New(NFSStatText(st))
	}
	fh, err := d.ReadOpaque(NFS3FHSize)
	if err != nil {
		return "", nil, err
	}
	oa, err := readPostOpAttr(d)
	if err != nil {
		return "", nil, err
	}
	var info *FAttrInfo
	if oa != nil {
		v := oa.toInfo()
		info = &v
	}
	return fhToHex(fh), info, nil
}

func (c *Client) resolvePath(relPath string) (string, *FAttrInfo, error) {
	c.sessMu.RLock()
	cur := c.rootFhHex
	c.sessMu.RUnlock()
	if cur == "" {
		return "", nil, errors.New(core.Tr("尚未挂载，请先执行 MNT 挂载", "not mounted; run MNT first"))
	}
	norm := normalizeRelPath(relPath)
	if norm == "" {
		a, err := c.GetAttr(cur)
		return cur, a, err
	}
	var lastAttr *FAttrInfo
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" {
			continue
		}
		var err error
		cur, lastAttr, err = c.Lookup(cur, seg)
		if err != nil {
			return "", nil, err
		}
	}
	return cur, lastAttr, nil
}

func (c *Client) GetAttr(fhHex string) (*FAttrInfo, error) {
	dh, err := c.defaultDirFH(fhHex)
	if err != nil {
		return nil, err
	}
	fh, err := parseFH(dh)
	if err != nil {
		return nil, err
	}
	e := NewXDREncoder()
	e.WriteOpaque(fh)
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcGetAttr, e.Bytes())
	if err != nil {
		return nil, err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return nil, err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return nil, errors.New(NFSStatText(st))
	}
	a, err := readFAttr3(d)
	if err != nil {
		return nil, err
	}
	info := a.toInfo()
	return &info, nil
}

func (c *Client) SetAttr(fhHex string, setSize bool, size uint64, setMode bool, mode uint32, guardCheck bool, guardSec, guardNSec uint32) error {
	fh, err := parseFH(fhHex)
	if err != nil {
		return err
	}
	e := NewXDREncoder()
	e.WriteOpaque(fh)
	writeSAttr3(e, sattr3{
		SetMode: setMode,
		Mode:    mode,
		SetSize: setSize,
		Size:    size,
	})
	e.WriteBool(guardCheck)
	if guardCheck {
		writeNFSTime(e, nfstime3{Seconds: guardSec, NSeconds: guardNSec})
	}
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcSetAttr, e.Bytes())
	if err != nil {
		return err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return errors.New(NFSStatText(st))
	}
	return nil
}

func (c *Client) Access(fhHex string, mask uint32) (uint32, error) {
	dh, err := c.defaultDirFH(fhHex)
	if err != nil {
		return 0, err
	}
	fh, err := parseFH(dh)
	if err != nil {
		return 0, err
	}
	e := NewXDREncoder()
	e.WriteOpaque(fh)
	e.WriteUint32(mask)
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcAccess, e.Bytes())
	if err != nil {
		return 0, err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return 0, err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return 0, errors.New(NFSStatText(st))
	}
	if _, err := readPostOpAttr(d); err != nil {
		return 0, err
	}
	return d.ReadUint32()
}

func (c *Client) ReadDir(dirFhHex string) ([]DirEntryItem, error) {
	return c.readDirImpl(dirFhHex, false, "")
}

func (c *Client) ReadDirPlus(dirFhHex, dirLabel string) ([]DirEntryItem, error) {
	return c.readDirImpl(dirFhHex, true, dirLabel)
}

func (c *Client) readDirImpl(dirFhHex string, plus bool, dirLabel string) ([]DirEntryItem, error) {
	dh, err := c.defaultDirFH(dirFhHex)
	if err != nil {
		return nil, err
	}
	dirFH, err := parseFH(dh)
	if err != nil {
		return nil, err
	}
	var out []DirEntryItem
	cookie := uint64(0)
	var cv [NFS3CookieVerfSize]byte
	for page := 0; page < 20; page++ {
		e := NewXDREncoder()
		e.WriteOpaque(dirFH)
		e.WriteUint64(cookie)
		e.WriteFixedOpaque(cv[:])
		if plus {
			e.WriteUint32(4096)
			e.WriteUint32(32768)
		} else {
			e.WriteUint32(8192)
		}
		proc := NFS3ProcReadDir
		if plus {
			proc = NFS3ProcReadDirPlus
		}
		rep, err := c.callRPC(ProgNFS, VersNFS3, proc, e.Bytes())
		if err != nil {
			return nil, err
		}
		d := NewXDRDecoder(rep.Results)
		st, err := d.ReadUint32()
		if err != nil {
			return nil, err
		}
		if st != NFS3OK {
			c.totalErr.Add(1)
			return nil, errors.New(NFSStatText(st))
		}
		if _, err = readPostOpAttr(d); err != nil {
			return nil, err
		}
		cvb, err := d.ReadFixedOpaque(NFS3CookieVerfSize)
		if err != nil {
			return nil, err
		}
		copy(cv[:], cvb)
		for {
			more, err := d.ReadBool()
			if err != nil {
				return nil, err
			}
			if !more {
				break
			}
			fid, e1 := d.ReadUint64()
			name, e2 := d.ReadString(MntNameLen * 4)
			ck, e3 := d.ReadUint64()
			if e1 != nil || e2 != nil || e3 != nil {
				return nil, errors.New(core.Tr("READDIR 响应截断", "READDIR response truncated"))
			}
			item := DirEntryItem{FileID: fid, Name: name, Cookie: ck}
			if plus {
				oa, aerr := readPostOpAttr(d)
				if aerr != nil {
					return nil, aerr
				}
				fh, ferr := readPostOpFH3(d)
				if ferr != nil {
					return nil, ferr
				}
				if oa != nil {
					info := oa.toInfo()
					item.HasAttr = true
					item.Attr = &info
				}
				if len(fh) > 0 {
					item.FHandleHex = fhToHex(fh)
				}
			}
			out = append(out, item)
			cookie = ck
		}
		eof, err := d.ReadBool()
		if err != nil {
			return nil, err
		}
		if eof {
			break
		}
	}
	c.sessMu.Lock()
	c.entries = out
	c.currentDirFh = dh
	if dirLabel != "" {
		c.currentDir = dirLabel
	}
	c.sessMu.Unlock()
	c.emit()
	return out, nil
}

func (c *Client) ReadFile(fhHex, relPath string, offset uint64, count uint32) (*ReadResult, error) {
	if count == 0 {
		count = 65536
	}
	if strings.TrimSpace(fhHex) == "" && strings.TrimSpace(relPath) != "" {
		var err error
		fhHex, _, err = c.resolvePath(relPath)
		if err != nil {
			return nil, err
		}
	}
	fh, err := parseFH(fhHex)
	if err != nil {
		return nil, err
	}
	e := NewXDREncoder()
	e.WriteOpaque(fh)
	e.WriteUint64(offset)
	e.WriteUint32(count)
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcRead, e.Bytes())
	if err != nil {
		return nil, err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return nil, err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return nil, errors.New(NFSStatText(st))
	}
	if _, err = readPostOpAttr(d); err != nil {
		return nil, err
	}
	cnt, err := d.ReadUint32()
	if err != nil {
		return nil, err
	}
	eof, err := d.ReadBool()
	if err != nil {
		return nil, err
	}
	data, err := d.ReadOpaque(xdrMaxOpaque)
	if err != nil {
		return nil, err
	}
	res := &ReadResult{
		Path:    relPath,
		FHHex:   fhToHex(fh),
		Offset:  offset,
		Count:   cnt,
		EOF:     eof,
		Text:    string(data),
		DataHex: strings.ToUpper(hex.EncodeToString(data)),
	}
	c.sessMu.Lock()
	c.lastRead = res
	c.sessMu.Unlock()
	c.emit()
	return res, nil
}

func (c *Client) WriteFile(fhHex, relPath string, offset uint64, data []byte, stable uint32, doCommit bool) (uint32, uint32, string, error) {
	if strings.TrimSpace(fhHex) == "" && strings.TrimSpace(relPath) != "" {
		var err error
		fhHex, _, err = c.resolvePath(relPath)
		if err != nil {
			return 0, 0, "", err
		}
	}
	fh, err := parseFH(fhHex)
	if err != nil {
		return 0, 0, "", err
	}
	e := NewXDREncoder()
	e.WriteOpaque(fh)
	e.WriteUint64(offset)
	e.WriteUint32(uint32(len(data)))
	e.WriteUint32(stable)
	e.WriteOpaque(data)
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcWrite, e.Bytes())
	if err != nil {
		return 0, 0, "", err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return 0, 0, "", err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return 0, 0, "", errors.New(NFSStatText(st))
	}
	if err = skipWCCData(d); err != nil {
		return 0, 0, "", err
	}
	written, err := d.ReadUint32()
	if err != nil {
		return 0, 0, "", err
	}
	committed, err := d.ReadUint32()
	if err != nil {
		return 0, 0, "", err
	}
	verf, err := d.ReadFixedOpaque(NFS3WriteVerfSize)
	if err != nil {
		return 0, 0, "", err
	}
	if doCommit {
		cv, cerr := c.Commit(fhToHex(fh), offset, written)
		if cerr != nil {
			return written, committed, fhToHex(verf), cerr
		}
		return written, FileSyncHow, cv, nil
	}
	c.emit()
	return written, committed, fhToHex(verf), nil
}

func (c *Client) Commit(fhHex string, offset uint64, count uint32) (string, error) {
	fh, err := parseFH(fhHex)
	if err != nil {
		return "", err
	}
	e := NewXDREncoder()
	e.WriteOpaque(fh)
	e.WriteUint64(offset)
	e.WriteUint32(count)
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcCommit, e.Bytes())
	if err != nil {
		return "", err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return "", err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return "", errors.New(NFSStatText(st))
	}
	if err = skipWCCData(d); err != nil {
		return "", err
	}
	verf, err := d.ReadFixedOpaque(NFS3WriteVerfSize)
	if err != nil {
		return "", err
	}
	return fhToHex(verf), nil
}

func (c *Client) CreateFile(dirFhHex, name string, mode uint32, verf [NFS3CreateVerfSize]byte) (string, error) {
	dh, err := c.defaultDirFH(dirFhHex)
	if err != nil {
		return "", err
	}
	dirFH, err := parseFH(dh)
	if err != nil {
		return "", err
	}
	e := NewXDREncoder()
	writeDirOpArgs3(e, dirFH, name)
	e.WriteUint32(mode)
	if mode == CreateExclusive {
		e.WriteFixedOpaque(verf[:])
	} else {
		writeSAttr3(e, sattr3{SetMode: true, Mode: 0o644})
	}
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcCreate, e.Bytes())
	if err != nil {
		return "", err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return "", err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return "", errors.New(NFSStatText(st))
	}
	fh, err := readPostOpFH3(d)
	if err != nil {
		return "", err
	}
	return fhToHex(fh), nil
}

func (c *Client) Mkdir(dirFhHex, name string) (string, error) {
	dh, err := c.defaultDirFH(dirFhHex)
	if err != nil {
		return "", err
	}
	dirFH, err := parseFH(dh)
	if err != nil {
		return "", err
	}
	e := NewXDREncoder()
	writeDirOpArgs3(e, dirFH, name)
	writeSAttr3(e, sattr3{SetMode: true, Mode: 0o755})
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcMkdir, e.Bytes())
	if err != nil {
		return "", err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return "", err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return "", errors.New(NFSStatText(st))
	}
	fh, err := readPostOpFH3(d)
	if err != nil {
		return "", err
	}
	return fhToHex(fh), nil
}

func (c *Client) removeOrRmdir(dirFhHex, name string, isDir bool) error {
	dh, err := c.defaultDirFH(dirFhHex)
	if err != nil {
		return err
	}
	dirFH, err := parseFH(dh)
	if err != nil {
		return err
	}
	e := NewXDREncoder()
	writeDirOpArgs3(e, dirFH, name)
	proc := NFS3ProcRemove
	if isDir {
		proc = NFS3ProcRmdir
	}
	rep, err := c.callRPC(ProgNFS, VersNFS3, proc, e.Bytes())
	if err != nil {
		return err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return errors.New(NFSStatText(st))
	}
	return nil
}

func (c *Client) Remove(dirFhHex, name string) error { return c.removeOrRmdir(dirFhHex, name, false) }
func (c *Client) Rmdir(dirFhHex, name string) error  { return c.removeOrRmdir(dirFhHex, name, true) }

func (c *Client) Rename(fromDirFhHex, fromName, toDirFhHex, toName string) error {
	fdh, err := c.defaultDirFH(fromDirFhHex)
	if err != nil {
		return err
	}
	tdh := toDirFhHex
	if strings.TrimSpace(tdh) == "" {
		tdh = fdh
	}
	fromFH, err := parseFH(fdh)
	if err != nil {
		return err
	}
	toFH, err := parseFH(tdh)
	if err != nil {
		return err
	}
	e := NewXDREncoder()
	writeDirOpArgs3(e, fromFH, fromName)
	writeDirOpArgs3(e, toFH, toName)
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcRename, e.Bytes())
	if err != nil {
		return err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return errors.New(NFSStatText(st))
	}
	return nil
}

func (c *Client) FSStat(fhHex string) (*FSStatInfo, error) {
	dh, err := c.defaultDirFH(fhHex)
	if err != nil {
		return nil, err
	}
	fh, err := parseFH(dh)
	if err != nil {
		return nil, err
	}
	e := NewXDREncoder()
	e.WriteOpaque(fh)
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcFSStat, e.Bytes())
	if err != nil {
		return nil, err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return nil, err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return nil, errors.New(NFSStatText(st))
	}
	if _, err = readPostOpAttr(d); err != nil {
		return nil, err
	}
	tb, e1 := d.ReadUint64()
	fb, e2 := d.ReadUint64()
	ab, e3 := d.ReadUint64()
	tf, e4 := d.ReadUint64()
	ff, e5 := d.ReadUint64()
	af, e6 := d.ReadUint64()
	inv, e7 := d.ReadUint32()
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil || e7 != nil {
		return nil, errors.New(core.Tr("FSSTAT 响应截断", "FSSTAT response truncated"))
	}
	info := &FSStatInfo{TBytes: tb, FBytes: fb, ABytes: ab, TFiles: tf, FFiles: ff, AFiles: af, InvarSec: inv}
	c.sessMu.Lock()
	c.fsStat = info
	c.sessMu.Unlock()
	c.emit()
	return info, nil
}

func (c *Client) FSInfo(fhHex string) (*FSInfoData, error) {
	dh, err := c.defaultDirFH(fhHex)
	if err != nil {
		return nil, err
	}
	fh, err := parseFH(dh)
	if err != nil {
		return nil, err
	}
	e := NewXDREncoder()
	e.WriteOpaque(fh)
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcFSInfo, e.Bytes())
	if err != nil {
		return nil, err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return nil, err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return nil, errors.New(NFSStatText(st))
	}
	if _, err = readPostOpAttr(d); err != nil {
		return nil, err
	}
	rtm, e1 := d.ReadUint32()
	rtp, e2 := d.ReadUint32()
	rtmu, e3 := d.ReadUint32()
	wtm, e4 := d.ReadUint32()
	wtp, e5 := d.ReadUint32()
	wtmu, e6 := d.ReadUint32()
	dtp, e7 := d.ReadUint32()
	mfs, e8 := d.ReadUint64()
	_, e9 := readNFSTime(d)
	props, e10 := d.ReadUint32()
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil || e7 != nil || e8 != nil || e9 != nil || e10 != nil {
		return nil, errors.New(core.Tr("FSINFO 响应截断", "FSINFO response truncated"))
	}
	info := &FSInfoData{
		RTMax: rtm, RTPref: rtp, RTMult: rtmu,
		WTMax: wtm, WTPred: wtp, WTMult: wtmu,
		DTPref: dtp, MaxFileSize: mfs, Properties: props,
	}
	c.sessMu.Lock()
	c.fsInfo = info
	c.sessMu.Unlock()
	c.emit()
	return info, nil
}

func (c *Client) PathConf(fhHex string) (*PathConfData, error) {
	dh, err := c.defaultDirFH(fhHex)
	if err != nil {
		return nil, err
	}
	fh, err := parseFH(dh)
	if err != nil {
		return nil, err
	}
	e := NewXDREncoder()
	e.WriteOpaque(fh)
	rep, err := c.callRPC(ProgNFS, VersNFS3, NFS3ProcPathConf, e.Bytes())
	if err != nil {
		return nil, err
	}
	d := NewXDRDecoder(rep.Results)
	st, err := d.ReadUint32()
	if err != nil {
		return nil, err
	}
	if st != NFS3OK {
		c.totalErr.Add(1)
		return nil, errors.New(NFSStatText(st))
	}
	if _, err = readPostOpAttr(d); err != nil {
		return nil, err
	}
	lm, e1 := d.ReadUint32()
	nm, e2 := d.ReadUint32()
	nt, e3 := d.ReadBool()
	cr, e4 := d.ReadBool()
	ci, e5 := d.ReadBool()
	cp, e6 := d.ReadBool()
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil {
		return nil, errors.New(core.Tr("PATHCONF 响应截断", "PATHCONF response truncated"))
	}
	info := &PathConfData{LinkMax: lm, NameMax: nm, NoTrunc: nt, ChownRestricted: cr, CaseInsensitive: ci, CasePreserving: cp}
	c.sessMu.Lock()
	c.pathConf = info
	c.sessMu.Unlock()
	c.emit()
	return info, nil
}

func (c *Client) SendRawHex(hexStr string) error {
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == ':' || r == '-' {
			return -1
		}
		return r
	}, hexStr)
	if clean == "" {
		return errors.New(core.Tr("HEX 内容为空", "HEX content is empty"))
	}
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return fmt.Errorf(core.Tr("HEX 格式错误: %w", "invalid HEX format: %w"), err)
	}
	c.mu.RLock()
	isTCP := c.cfg.Transport != "udp"
	conn := c.conn
	uc := c.udpConn
	remote := c.remoteAddr
	c.mu.RUnlock()

	if isTCP {
		if conn == nil {
			return errors.New(core.Tr("TCP 连接未建立", "TCP connection not established"))
		}
		c.writeMu.Lock()
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, err = conn.Write(raw)
		_ = conn.SetWriteDeadline(time.Time{})
		c.writeMu.Unlock()
		if err != nil {
			c.totalErr.Add(1)
			return err
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, remote, raw, true, 0, 0, 0)
		return nil
	}
	if uc == nil {
		return errors.New(core.Tr("UDP 会话未建立", "UDP session not established"))
	}
	_, err = uc.Write(raw)
	if err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, remote, raw, false, 0, 0, 0)
	return nil
}

func (c *Client) logFrame(dir core.Direction, peer string, raw []byte, isTCP bool, prog, vers, proc uint32) {
	if c.host == nil {
		return
	}
	var sum, fc string
	var fields []core.FieldDetail
	var isErr bool
	if prog != 0 {
		sum, fc, fields, isErr = DescribeRPCReply(raw, isTCP, prog, vers, proc)
	} else {
		sum, fc, fields, isErr = DescribeRPCPacket(raw, isTCP)
	}
	lim := raw
	if len(lim) > 128 {
		lim = raw[:128]
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(fmt.Sprintf("%x", lim)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.mu.RLock()
	peer := c.remoteAddr
	c.mu.RUnlock()
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	state := c.state
	lastErr := c.lastError
	connected := c.conn != nil || c.udpConn != nil
	remote := c.remoteAddr
	local := c.localAddr
	c.mu.RUnlock()

	c.sessMu.RLock()
	mounted := c.mounted
	rtt := c.lastRttMs
	c.sessMu.RUnlock()

	return map[string]any{
		"state":      state,
		"lastError":  lastErr,
		"connected":  connected,
		"mounted":    mounted,
		"remoteAddr": remote,
		"localAddr":  local,
		"totalTx":    c.totalTx.Load(),
		"totalRx":    c.totalRx.Load(),
		"totalErr":   c.totalErr.Load(),
		"lastRttMs":  rtt,
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.sessMu.RLock()
	exports := append([]string(nil), c.exports...)
	entries := append([]DirEntryItem(nil), c.entries...)
	pmap := append([]PortmapEntry(nil), c.portmapDump...)
	rootFH := c.rootFhHex
	curFH := c.currentDirFh
	curDir := c.currentDir
	mounted := c.mounted
	fsStat := c.fsStat
	fsInfo := c.fsInfo
	pathConf := c.pathConf
	lastRead := c.lastRead
	c.sessMu.RUnlock()

	return map[string]any{
		"config":       c.GetConfig(),
		"status":       c.Status(),
		"mounted":      mounted,
		"rootFhHex":    rootFH,
		"exports":      exports,
		"currentDirFh": curFH,
		"currentDir":   curDir,
		"entries":      entries,
		"fsStat":       fsStat,
		"fsInfo":       fsInfo,
		"pathConf":     pathConf,
		"lastRead":     lastRead,
		"portmapDump":  pmap,
	}
}

func (c *Client) emit() {
	if c.host == nil {
		return
	}
	c.host.Emit("nfs:client", c.SnapshotMap())
}
