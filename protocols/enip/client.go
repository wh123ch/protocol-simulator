package enip

import (
	"bytes"
	"encoding/binary"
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

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	IOPort              int    `json:"ioPort"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		IOPort:              DefaultIOPort,
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.IOPort <= 0 || c.IOPort > 65535 {
		c.IOPort = DefaultIOPort
	}
	if c.ConnectTimeoutMs <= 0 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs <= 0 {
		c.RequestTimeoutMs = 5000
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 3000
	}
}

type ClientStatus struct {
	State      string `json:"state"`
	RemoteAddr string `json:"remoteAddr"`
	SessionHex string `json:"sessionHex"`
	ConnIDHex  string `json:"connIdHex"`
	LastError  string `json:"lastError"`
	Requests   uint64 `json:"requests"`
	Errors     uint64 `json:"errors"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	TagName    string `json:"tagName"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type Client struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ClientConfig
	running   bool
	conn      net.Conn
	state     string
	remote    string
	session   uint32
	connID    uint32
	lastError string

	writeMu sync.Mutex
	pendMu  sync.Mutex
	pending map[[8]byte]chan EncapPacket
	nextCtx atomic.Uint64
	nextSeq atomic.Uint32

	pollsMu sync.RWMutex
	polls   []PollTask

	stopCh      chan struct{}
	reconnectCh chan struct{}
	wg          sync.WaitGroup

	ioMu      sync.Mutex
	ioRunning bool
	ioStopCh  chan struct{}
	ioConn    *net.UDPConn
	ioStatus  IOStatus
	ioSeq     atomic.Uint32
	ioWG      sync.WaitGroup

	requests atomic.Uint64
	errCount atomic.Uint64
}

// IOStatus tracks live UDP 2222 Class 1 Implicit I/O cyclic exchange.
type IOStatus struct {
	Running   bool   `json:"running"`
	Target    string `json:"target"`
	RPIMs     int    `json:"rpiMs"`
	TxCount   uint64 `json:"txCount"`
	RxCount   uint64 `json:"rxCount"`
	LastOTHex string `json:"lastOtHex"`
	LastTOHex string `json:"lastToHex"`
	LastError string `json:"lastError"`
	UpdatedAt string `json:"updatedAt"`
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped", pending: make(map[[8]byte]chan EncapPacket)}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ch := ""
	if c.connID != 0 {
		ch = fmt.Sprintf("0x%08X", c.connID)
	}
	sh := ""
	if c.session != 0 {
		sh = fmt.Sprintf("0x%08X", c.session)
	}
	return ClientStatus{
		State:      c.state,
		RemoteAddr: c.remote,
		SessionHex: sh,
		ConnIDHex:  ch,
		LastError:  c.lastError,
		Requests:   c.requests.Load(),
		Errors:     c.errCount.Load(),
	}
}

func (c *Client) emitStatus() { c.host.Emit("enip:client_status", c.Status()) }

func (c *Client) ListPolls() []PollTask {
	c.pollsMu.RLock()
	defer c.pollsMu.RUnlock()
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	return out
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	cleaned := make([]PollTask, 0, len(tasks))
	for i, t := range tasks {
		if strings.TrimSpace(t.TagName) == "" {
			continue
		}
		if t.ID == "" {
			t.ID = fmt.Sprintf("ep-%d", i+1)
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 1000
		}
		cleaned = append(cleaned, t)
	}
	c.pollsMu.Lock()
	c.polls = cleaned
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("ENIP 客户端已在运行中", "ENIP client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.state = "reconnecting"
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.reconnectCh = make(chan struct{}, 1)
	c.mu.Unlock()

	if err := c.dialAndRegister(); err != nil {
		c.mu.Lock()
		c.running = false
		c.state = "stopped"
		c.lastError = err.Error()
		close(c.stopCh)
		c.mu.Unlock()
		c.emitStatus()
		return err
	}
	c.wg.Add(2)
	go c.connManagerLoop()
	go c.pollLoop()
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	close(c.stopCh)
	conn := c.conn
	sess := c.session
	c.conn = nil
	c.session = 0
	c.connID = 0
	c.state = "stopped"
	c.mu.Unlock()

	if conn != nil {
		var ctx [8]byte
		_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = conn.Write(BuildEncap(CmdUnRegisterSession, sess, 0, ctx, nil))
		_ = conn.Close()
	}
	c.failPending()
	c.wg.Wait()
	c.StopIO()
	c.emitStatus()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("EtherNet/IP 客户端已断开", "EtherNet/IP client disconnected")})
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	running := c.running
	ch := c.reconnectCh
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.state = "reconnecting"
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.failPending()
	select {
	case ch <- struct{}{}:
	default:
	}
	c.emitStatus()
	return nil
}

func (c *Client) failPending() {
	c.pendMu.Lock()
	defer c.pendMu.Unlock()
	for k, ch := range c.pending {
		close(ch)
		delete(c.pending, k)
	}
}

func (c *Client) dialAndRegister() error {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		return fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}
	regData := make([]byte, 4)
	binary.LittleEndian.PutUint16(regData[0:2], 1)
	var ctx [8]byte
	binary.LittleEndian.PutUint64(ctx[:], c.nextCtx.Add(1))
	_ = conn.SetDeadline(time.Now().Add(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond))
	wire := BuildEncap(CmdRegisterSession, 0, 0, ctx, regData)
	if _, err := conn.Write(wire); err != nil {
		_ = conn.Close()
		return err
	}
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: addr, FC: "RegisterSession", Summary: core.Tr("请求注册 ENIP 会话", "Requesting ENIP session registration"), RawHex: FormatHex(wire), Fields: DescribeEncapFields(wire)})
	resp, err := ReadEncap(conn)
	if err != nil {
		_ = conn.Close()
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	if resp.Status != EncapOK || resp.Session == 0 {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("RegisterSession 被拒绝: status=0x%04X", "RegisterSession rejected: status=0x%04X"), resp.Status)
	}
	c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: addr, FC: "RegisterSession", Summary: fmt.Sprintf(core.Tr("会话已建立 0x%08X", "Session established 0x%08X"), resp.Session), RawHex: FormatHex(resp.Raw), Fields: DescribeEncapFields(resp.Raw)})

	c.mu.Lock()
	c.conn = conn
	c.remote = addr
	c.session = resp.Session
	c.connID = 0
	c.state = "connected"
	c.lastError = ""
	c.mu.Unlock()
	c.emitStatus()

	c.wg.Add(1)
	go c.readLoop(conn, addr)
	return nil
}

func (c *Client) readLoop(conn net.Conn, peer string) {
	defer c.wg.Done()
	var discErr error
	for {
		pkt, err := ReadEncap(conn)
		if err != nil {
			discErr = err
			break
		}
		c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: CmdName(pkt.Command), Summary: fmt.Sprintf("%s status=0x%04X len=%d", CmdName(pkt.Command), pkt.Status, len(pkt.Data)), RawHex: FormatHex(pkt.Raw), Fields: DescribeEncapFields(pkt.Raw), IsError: pkt.Status != EncapOK})
		c.pendMu.Lock()
		ch := c.pending[pkt.Context]
		delete(c.pending, pkt.Context)
		c.pendMu.Unlock()
		if ch != nil {
			ch <- pkt
			close(ch)
		}
	}
	_ = conn.Close()
	c.failPending()
	c.mu.Lock()
	if c.conn != conn {
		c.mu.Unlock()
		return
	}
	c.conn = nil
	running := c.running
	autoRec := c.cfg.AutoReconnect
	if running {
		msg := fmt.Sprintf(core.Tr("与 ENIP 服务端 %s 的连接已断开", "Disconnected from ENIP server %s"), peer)
		if discErr != nil {
			msg = fmt.Sprintf(core.Tr("与 ENIP 服务端 %s 的连接已断开: %v", "Disconnected from ENIP server %s: %v"), peer, discErr)
		}
		c.lastError = msg
		if autoRec {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "DISC", Summary: msg, IsError: true})
	}
	ch := c.reconnectCh
	c.mu.Unlock()
	c.emitStatus()
	if running && autoRec {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (c *Client) connManagerLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.stopCh:
			return
		case <-c.reconnectCh:
		}
		for {
			c.mu.RLock()
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			c.mu.RUnlock()
			t := time.NewTimer(interval)
			select {
			case <-c.stopCh:
				t.Stop()
				return
			case <-t.C:
			}
			c.mu.RLock()
			running, connected, autoRec := c.running, c.conn != nil, c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec {
				c.mu.Lock()
				c.state = "disconnected"
				c.mu.Unlock()
				c.emitStatus()
				break
			}
			if err := c.dialAndRegister(); err != nil {
				c.mu.Lock()
				c.state = "reconnecting"
				c.lastError = err.Error()
				c.mu.Unlock()
				c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "RECONN", Summary: fmt.Sprintf(core.Tr("ENIP 重连失败: %v", "ENIP reconnect failed: %v"), err), IsError: true})
				c.emitStatus()
				continue
			}
			c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "RECONN", Summary: core.Tr("ENIP 重新连接成功", "ENIP reconnected successfully")})
			break
		}
	}
}

func (c *Client) sendCmd(cmd uint16, data []byte, summary string) (EncapPacket, error) {
	c.mu.RLock()
	conn, sess := c.conn, c.session
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return EncapPacket{}, errors.New(core.Tr("未连接至 ENIP 服务端", "Not connected to ENIP server"))
	}
	var ctx [8]byte
	binary.LittleEndian.PutUint64(ctx[:], c.nextCtx.Add(1))
	ch := make(chan EncapPacket, 1)
	c.pendMu.Lock()
	c.pending[ctx] = ch
	c.pendMu.Unlock()

	wire := BuildEncap(cmd, sess, 0, ctx, data)
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(wire)
	c.writeMu.Unlock()
	if err != nil {
		c.pendMu.Lock()
		delete(c.pending, ctx)
		c.pendMu.Unlock()
		return EncapPacket{}, err
	}
	c.requests.Add(1)
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: conn.RemoteAddr().String(), FC: CmdName(cmd), Summary: summary, RawHex: FormatHex(wire), Fields: DescribeEncapFields(wire)})
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp, ok := <-ch:
		if !ok {
			return EncapPacket{}, errors.New(core.Tr("连接已断开", "Connection closed"))
		}
		if resp.Status != EncapOK {
			c.errCount.Add(1)
			return resp, fmt.Errorf(core.Tr("ENIP 错误: status=0x%04X", "ENIP error: status=0x%04X"), resp.Status)
		}
		return resp, nil
	case <-timer.C:
		c.pendMu.Lock()
		delete(c.pending, ctx)
		c.pendMu.Unlock()
		c.errCount.Add(1)
		return EncapPacket{}, errors.New(core.Tr("ENIP 请求超时", "ENIP request timed out"))
	}
}

func (c *Client) sendCIP(cipReq []byte, summary string) (byte, byte, []byte, error) {
	c.mu.RLock()
	connID := c.connID
	c.mu.RUnlock()
	var resp EncapPacket
	var err error
	if connID != 0 {
		resp, err = c.sendCmd(CmdSendUnitData, EncodeSendUnitData(connID, uint16(c.nextSeq.Add(1)), cipReq), summary)
	} else {
		resp, err = c.sendCmd(CmdSendRRData, EncodeSendRRData(0, cipReq), summary)
	}
	if err != nil {
		return 0, 0, nil, err
	}
	items, err := DecodeCPF(resp.Data[6:])
	if err != nil || len(items) < 2 {
		return 0, 0, nil, errors.New(core.Tr("应答 CPF 格式异常", "Invalid response CPF format"))
	}
	raw := items[1].Data
	if connID != 0 && len(raw) >= 2 {
		raw = raw[2:]
	}
	return ParseCIPReply(raw)
}

func (c *Client) ListIdentity() (map[string]any, error) {
	resp, err := c.sendCmd(CmdListIdentity, nil, core.Tr("ListIdentity 发现", "ListIdentity discovery"))
	if err != nil {
		return nil, err
	}
	items, err := DecodeCPF(resp.Data)
	if err != nil || len(items) == 0 || len(items[0].Data) < 34 {
		return map[string]any{"rawHex": FormatHex(resp.Data)}, nil
	}
	d := items[0].Data
	nlen := int(d[32])
	pname := ""
	if 33+nlen <= len(d) {
		pname = string(d[33 : 33+nlen])
	}
	return map[string]any{
		"vendorId":     binary.LittleEndian.Uint16(d[18:20]),
		"deviceType":   binary.LittleEndian.Uint16(d[20:22]),
		"productCode":  binary.LittleEndian.Uint16(d[22:24]),
		"revision":     fmt.Sprintf("%d.%d", d[24], d[25]),
		"serialNumber": fmt.Sprintf("0x%08X", binary.LittleEndian.Uint32(d[28:32])),
		"productName":  pname,
	}, nil
}

func (c *Client) ListServices() (map[string]any, error) {
	resp, err := c.sendCmd(CmdListServices, nil, core.Tr("ListServices 查询", "ListServices query"))
	if err != nil {
		return nil, err
	}
	items, _ := DecodeCPF(resp.Data)
	if len(items) > 0 && len(items[0].Data) >= 20 {
		return map[string]any{
			"version": binary.LittleEndian.Uint16(items[0].Data[0:2]),
			"flags":   fmt.Sprintf("0x%04X", binary.LittleEndian.Uint16(items[0].Data[2:4])),
			"name":    strings.TrimRight(string(items[0].Data[4:]), "\x00"),
		}, nil
	}
	return map[string]any{"rawHex": FormatHex(resp.Data)}, nil
}

func (c *Client) GetIdentityAll() (map[string]any, error) {
	path := EncodeLogicalPath(ClassIdentity, 1, 0, false)
	req := append([]byte{SvcGetAttrAll, byte(len(path) / 2)}, path...)
	_, st, data, err := c.sendCIP(req, "CIP Get_Attributes_All (Identity)")
	if err != nil {
		return nil, err
	}
	if st != CIPOK || len(data) < 15 {
		return nil, fmt.Errorf(core.Tr("CIP 错误: %s", "CIP error: %s"), CIPStatusName(st))
	}
	return map[string]any{
		"vendorId":     binary.LittleEndian.Uint16(data[0:2]),
		"deviceType":   binary.LittleEndian.Uint16(data[2:4]),
		"productCode":  binary.LittleEndian.Uint16(data[4:6]),
		"revision":     fmt.Sprintf("%d.%d", data[6], data[7]),
		"serialNumber": fmt.Sprintf("0x%08X", binary.LittleEndian.Uint32(data[10:14])),
		"productName":  string(data[15 : 15+int(data[14])]),
	}, nil
}

func (c *Client) ReadTag(name string) (map[string]any, error) {
	path := EncodeSymbolicPath(name)
	req := append([]byte{SvcReadTag, byte(len(path) / 2)}, path...)
	req = append(req, 0x01, 0x00) // elements=1
	_, st, data, err := c.sendCIP(req, fmt.Sprintf("Read_Tag %s", name))
	if err != nil {
		return nil, err
	}
	if st != CIPOK || len(data) < 2 {
		return nil, fmt.Errorf(core.Tr("读取 Tag %s 失败: %s", "Failed to read tag %s: %s"), name, CIPStatusName(st))
	}
	code := binary.LittleEndian.Uint16(data[0:2])
	return map[string]any{
		"name":     name,
		"dataType": CIPTypeName(code),
		"value":    DecodeCIPValue(code, data[2:]),
		"status":   CIPStatusName(st),
	}, nil
}

func (c *Client) WriteTag(name, dataType, valStr string) (map[string]any, error) {
	valBytes, code, err := EncodeCIPValue(dataType, valStr)
	if err != nil {
		return nil, err
	}
	path := EncodeSymbolicPath(name)
	req := make([]byte, 0, 2+len(path)+4+len(valBytes))
	req = append(req, SvcWriteTag, byte(len(path)/2))
	req = append(req, path...)
	req = append(req, byte(code), byte(code>>8), 0x01, 0x00)
	req = append(req, valBytes...)
	_, st, _, err := c.sendCIP(req, fmt.Sprintf("Write_Tag %s = %s", name, valStr))
	if err != nil {
		return nil, err
	}
	if st != CIPOK {
		return nil, fmt.Errorf(core.Tr("写入 Tag %s 失败: %s", "Failed to write tag %s: %s"), name, CIPStatusName(st))
	}
	return map[string]any{"ok": true, "status": CIPStatusName(st)}, nil
}

func (c *Client) ForwardOpen() (map[string]any, error) {
	path := EncodeLogicalPath(ClassConnMgr, 1, 0, false)
	req := append([]byte{SvcForwardOpen, byte(len(path) / 2)}, path...)
	req = append(req, make([]byte, 36)...)
	_, st, data, err := c.sendCIP(req, "CIP Forward_Open")
	if err != nil {
		return nil, err
	}
	if st != CIPOK || len(data) < 8 {
		return nil, fmt.Errorf(core.Tr("Forward_Open 失败: %s", "Forward_Open failed: %s"), CIPStatusName(st))
	}
	otID := binary.LittleEndian.Uint32(data[0:4])
	c.mu.Lock()
	c.connID = otID
	c.mu.Unlock()
	c.emitStatus()
	return map[string]any{"otConnId": fmt.Sprintf("0x%08X", otID), "toConnId": fmt.Sprintf("0x%08X", binary.LittleEndian.Uint32(data[4:8]))}, nil
}

func (c *Client) ForwardClose() (map[string]any, error) {
	path := EncodeLogicalPath(ClassConnMgr, 1, 0, false)
	req := append([]byte{SvcForwardClose, byte(len(path) / 2)}, path...)
	_, st, _, err := c.sendCIP(req, "CIP Forward_Close")
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.connID = 0
	c.mu.Unlock()
	c.emitStatus()
	return map[string]any{"ok": st == CIPOK, "status": CIPStatusName(st)}, nil
}

func (c *Client) GetIOStatus() IOStatus {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	return c.ioStatus
}

// parseHexBytes accepts space/colon/dash separated hex strings.
func parseHexBytes(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", ":", "", "-", "", "\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, nil
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("十六进制长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}

// UDPDiscover sends an ENIP ListIdentity/ListServices/ListInterfaces packet over UDP (unicast or broadcast 255.255.255.255).
func (c *Client) UDPDiscover(cmdName, targetHost string, port, timeoutMs int) ([]map[string]any, error) {
	var cmd uint16
	switch strings.ToLower(strings.TrimSpace(cmdName)) {
	case "list_services", "services", "0x0004":
		cmd = CmdListServices
	case "list_interfaces", "interfaces", "0x0064":
		cmd = CmdListInterfaces
	default:
		cmd = CmdListIdentity
	}
	if strings.TrimSpace(targetHost) == "" {
		targetHost = "255.255.255.255"
	}
	if port <= 0 || port > 65535 {
		port = DefaultPort
	}
	if timeoutMs < 200 {
		timeoutMs = 1200
	}
	raddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(targetHost, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	var ctx [8]byte
	binary.LittleEndian.PutUint64(ctx[:], c.nextCtx.Add(1))
	wire := BuildEncap(cmd, 0, EncapOK, ctx, nil)
	if _, err := conn.WriteToUDP(wire, raddr); err != nil {
		return nil, err
	}
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "udp:" + raddr.String(), FC: CmdName(cmd), Summary: fmt.Sprintf(core.Tr("UDP 发现 %s -> %s", "UDP discovery %s -> %s"), CmdName(cmd), raddr.String()), RawHex: FormatHex(wire), Fields: DescribeEncapFields(wire)})

	deadline := time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)
	buf := make([]byte, 4096)
	results := []map[string]any{}
	seen := make(map[string]bool)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		pkt, perr := ReadEncap(bytes.NewReader(buf[:n]))
		if perr != nil {
			continue
		}
		key := peer.String() + "|" + CmdName(pkt.Command)
		if seen[key] {
			continue
		}
		seen[key] = true
		c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: "udp:" + peer.String(), FC: CmdName(pkt.Command), Summary: fmt.Sprintf(core.Tr("UDP %s 发现应答 (%d B)", "UDP %s discovery reply (%d B)"), CmdName(pkt.Command), n), RawHex: FormatHex(buf[:n]), Fields: DescribeEncapFields(buf[:n])})
		entry := map[string]any{"peer": peer.String(), "command": CmdName(pkt.Command)}
		items, _ := DecodeCPF(pkt.Data)
		switch pkt.Command {
		case CmdListIdentity:
			if len(items) > 0 && len(items[0].Data) >= 34 {
				d := items[0].Data
				nl := int(d[32])
				name := ""
				state := byte(0)
				if 33+nl <= len(d) {
					name = string(d[33 : 33+nl])
				}
				if 33+nl < len(d) {
					state = d[33+nl]
				}
				entry["vendorId"] = binary.LittleEndian.Uint16(d[18:20])
				entry["deviceType"] = binary.LittleEndian.Uint16(d[20:22])
				entry["productCode"] = binary.LittleEndian.Uint16(d[22:24])
				entry["revision"] = fmt.Sprintf("%d.%d", d[24], d[25])
				entry["serialNumber"] = fmt.Sprintf("0x%08X", binary.LittleEndian.Uint32(d[28:32]))
				entry["productName"] = name
				entry["state"] = fmt.Sprintf("0x%02X", state)
			} else {
				entry["rawHex"] = FormatHex(pkt.Data)
			}
		case CmdListServices:
			if len(items) > 0 && len(items[0].Data) >= 20 {
				entry["version"] = binary.LittleEndian.Uint16(items[0].Data[0:2])
				entry["flags"] = fmt.Sprintf("0x%04X", binary.LittleEndian.Uint16(items[0].Data[2:4]))
				entry["serviceName"] = strings.TrimRight(string(items[0].Data[4:]), "\x00")
			} else {
				entry["rawHex"] = FormatHex(pkt.Data)
			}
		default:
			entry["rawHex"] = FormatHex(pkt.Data)
		}
		results = append(results, entry)
	}
	return results, nil
}

// IOExchange sends a single UDP 2222 Class 1 Implicit I/O frame (CPF 0x8002 + 0x00B1) and waits for T->O reply.
func (c *Client) IOExchange(targetHost string, ioPort int, otHex string, timeoutMs int) (map[string]any, error) {
	c.mu.RLock()
	cfg := c.cfg
	connID := c.connID
	c.mu.RUnlock()
	if strings.TrimSpace(targetHost) == "" {
		targetHost = cfg.Host
	}
	if ioPort <= 0 || ioPort > 65535 {
		ioPort = cfg.IOPort
	}
	if ioPort <= 0 {
		ioPort = DefaultIOPort
	}
	if connID == 0 {
		connID = 0x10000001
	}
	if timeoutMs <= 0 {
		timeoutMs = 1500
	}
	otBytes, err := parseHexBytes(otHex)
	if err != nil {
		return nil, err
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(targetHost, strconv.Itoa(ioPort)))
	if err != nil {
		return nil, err
	}
	uc, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = uc.Close() }()
	toBytes, seq, err := c.sendAndRecvIOFrame(uc, connID, otBytes, time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	toHex := FormatHex(toBytes)
	c.ioMu.Lock()
	c.ioStatus.Target = raddr.String()
	c.ioStatus.TxCount++
	c.ioStatus.RxCount++
	c.ioStatus.LastOTHex = FormatHex(otBytes)
	c.ioStatus.LastTOHex = toHex
	c.ioStatus.LastError = ""
	c.ioStatus.UpdatedAt = time.Now().Format("15:04:05.000")
	st := c.ioStatus
	c.ioMu.Unlock()
	c.host.Emit("enip:io_status", st)
	return map[string]any{"target": raddr.String(), "connId": fmt.Sprintf("0x%08X", connID), "seq": seq, "otHex": FormatHex(otBytes), "toHex": toHex}, nil
}

func (c *Client) sendAndRecvIOFrame(uc *net.UDPConn, connID uint32, otBytes []byte, timeout time.Duration) ([]byte, uint32, error) {
	seq := c.ioSeq.Add(1)
	seqAddr := make([]byte, 8)
	binary.LittleEndian.PutUint32(seqAddr[0:4], connID)
	binary.LittleEndian.PutUint32(seqAddr[4:8], seq)
	data := make([]byte, 2+len(otBytes))
	binary.LittleEndian.PutUint16(data[0:2], uint16(seq))
	copy(data[2:], otBytes)
	frame := EncodeCPF([]CPFItem{
		{TypeID: CPFSeqAddress, Data: seqAddr},
		{TypeID: CPFConnData, Data: data},
	})
	_ = uc.SetDeadline(time.Now().Add(timeout))
	if _, err := uc.Write(frame); err != nil {
		return nil, seq, err
	}
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: "udp:" + uc.RemoteAddr().String(), FC: "IO-UDP", Summary: fmt.Sprintf("Class1 O->T conn=0x%08X seq=%d (%d B)", connID, seq, len(otBytes)), RawHex: FormatHex(frame), Fields: DescribeIOUDPFields(frame, connID, "O->T")})
	buf := make([]byte, 2048)
	n, err := uc.Read(buf)
	if err != nil {
		return nil, seq, err
	}
	items, err := DecodeCPF(buf[:n])
	if err != nil || len(items) < 2 || items[1].TypeID != CPFConnData {
		return nil, seq, errors.New(core.Tr("Class1 T->O 响应格式非法", "Invalid Class1 T->O response format"))
	}
	toBytes := items[1].Data
	if len(toBytes) >= 2 {
		toBytes = toBytes[2:]
	}
	c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: "udp:" + uc.RemoteAddr().String(), FC: "IO-UDP", Summary: fmt.Sprintf("Class1 T->O conn=0x%08X (%d B)", connID, len(toBytes)), RawHex: FormatHex(buf[:n]), Fields: DescribeIOUDPFields(buf[:n], connID, "T->O")})
	return toBytes, seq, nil
}

// StartIO starts cyclic UDP 2222 Class 1 Implicit I/O at the given RPI interval (ms).
func (c *Client) StartIO(targetHost string, ioPort, rpiMs int, otHex string) (IOStatus, error) {
	c.StopIO()
	c.mu.RLock()
	cfg := c.cfg
	connID := c.connID
	c.mu.RUnlock()
	if strings.TrimSpace(targetHost) == "" {
		targetHost = cfg.Host
	}
	if ioPort <= 0 || ioPort > 65535 {
		ioPort = cfg.IOPort
	}
	if ioPort <= 0 {
		ioPort = DefaultIOPort
	}
	if rpiMs < 50 {
		rpiMs = 200
	}
	if connID == 0 {
		connID = 0x10000001
	}
	otBytes, err := parseHexBytes(otHex)
	if err != nil {
		return IOStatus{}, err
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(targetHost, strconv.Itoa(ioPort)))
	if err != nil {
		return IOStatus{}, err
	}
	uc, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return IOStatus{}, err
	}
	stopCh := make(chan struct{})
	c.ioMu.Lock()
	c.ioRunning = true
	c.ioStopCh = stopCh
	c.ioConn = uc
	c.ioStatus = IOStatus{Running: true, Target: raddr.String(), RPIMs: rpiMs, LastOTHex: FormatHex(otBytes)}
	st := c.ioStatus
	c.ioMu.Unlock()
	c.host.Emit("enip:io_status", st)

	c.ioWG.Add(1)
	go func() {
		defer c.ioWG.Done()
		tk := time.NewTicker(time.Duration(rpiMs) * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-tk.C:
				toBytes, _, err := c.sendAndRecvIOFrame(uc, connID, otBytes, time.Duration(rpiMs*2+500)*time.Millisecond)
				c.ioMu.Lock()
				c.ioStatus.TxCount++
				c.ioStatus.UpdatedAt = now.Format("15:04:05.000")
				if err != nil {
					c.ioStatus.LastError = err.Error()
				} else {
					c.ioStatus.RxCount++
					c.ioStatus.LastTOHex = FormatHex(toBytes)
					c.ioStatus.LastError = ""
				}
				cur := c.ioStatus
				c.ioMu.Unlock()
				c.host.Emit("enip:io_status", cur)
			}
		}
	}()
	return st, nil
}

// StopIO stops cyclic UDP 2222 Class 1 Implicit I/O.
func (c *Client) StopIO() IOStatus {
	c.ioMu.Lock()
	if !c.ioRunning {
		st := c.ioStatus
		c.ioMu.Unlock()
		return st
	}
	c.ioRunning = false
	close(c.ioStopCh)
	uc := c.ioConn
	c.ioConn = nil
	c.ioStatus.Running = false
	st := c.ioStatus
	c.ioMu.Unlock()
	if uc != nil {
		_ = uc.Close()
	}
	c.ioWG.Wait()
	c.host.Emit("enip:io_status", st)
	return st
}

func (c *Client) pollLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-c.stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			connected := c.conn != nil
			c.mu.RUnlock()
			if !connected {
				continue
			}
			c.pollsMu.RLock()
			snap := make([]PollTask, len(c.polls))
			copy(snap, c.polls)
			c.pollsMu.RUnlock()
			changed := false
			for idx, task := range snap {
				if !task.Enabled {
					continue
				}
				if last, ok := lastRun[task.ID]; ok && now.Sub(last) < time.Duration(task.IntervalMs)*time.Millisecond {
					continue
				}
				lastRun[task.ID] = now
				res, err := c.ReadTag(task.TagName)
				c.pollsMu.Lock()
				if idx < len(c.polls) && c.polls[idx].ID == task.ID {
					c.polls[idx].UpdatedAt = now.Format("15:04:05.000")
					if err != nil {
						c.polls[idx].LastError = err.Error()
						c.polls[idx].LastValue = ""
					} else {
						c.polls[idx].LastError = ""
						c.polls[idx].LastValue = fmt.Sprintf("%v (%v)", res["value"], res["dataType"])
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("enip:polls", c.ListPolls())
			}
		}
	}
}
