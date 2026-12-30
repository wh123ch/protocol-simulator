package dhcp

import (
	"crypto/rand"
	"encoding/binary"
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

type ClientConfig struct {
	Host               string `json:"host"`
	Port               int    `json:"port"`       // Server port (default 67)
	Transport          string `json:"transport"`  // Always "udp" per RFC 2131 §4.1
	ClientPort         int    `json:"clientPort"` // Standard 68 (bootpc) per RFC 2131 §4.1
	EnableL2           bool   `json:"enableL2"`   // Use Npcap L2 so srcIP=0.0.0.0 and srcMAC=chaddr per RFC 2131 §4.1
	L2Adapter          string `json:"l2Adapter"`
	L2MAC              string `json:"l2Mac"`
	AutoRenew          bool   `json:"autoRenew"`
	AutoAcquireOnStart bool   `json:"autoAcquireOnStart"`
	BroadcastFlag      bool   `json:"broadcastFlag"` // flags bit 15 (0x8000) requests broadcast OFFER/ACK
	DefaultMacPrefix   string `json:"defaultMacPrefix"`
	DefaultHostPrefix  string `json:"defaultHostPrefix"`
	DefaultVendorClass string `json:"defaultVendorClass"`
	DefaultCount       int    `json:"defaultCount"`
	StaggerMs          int    `json:"staggerMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:               "255.255.255.255",
		Port:               DefaultPort,
		Transport:          "udp",
		ClientPort:         DefaultClientPort,
		AutoRenew:          true,
		AutoAcquireOnStart: false,
		BroadcastFlag:      false,
		DefaultMacPrefix:   "02:00:5E:10:00",
		DefaultHostPrefix:  "dhcp-cli-",
		DefaultVendorClass: "ProtoSim-DHCPv4",
		DefaultCount:       5,
		StaggerMs:          30,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "255.255.255.255"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "udp"
	if c.ClientPort < 0 || c.ClientPort > 65535 {
		c.ClientPort = DefaultClientPort
	}
	if strings.TrimSpace(c.DefaultMacPrefix) == "" {
		c.DefaultMacPrefix = "02:00:5E:10:00"
	}
	if strings.TrimSpace(c.DefaultHostPrefix) == "" {
		c.DefaultHostPrefix = "dhcp-cli-"
	}
	if c.DefaultCount <= 0 {
		c.DefaultCount = 5
	} else if c.DefaultCount > 200 {
		c.DefaultCount = 200
	}
	if c.StaggerMs < 0 {
		c.StaggerMs = 0
	} else if c.StaggerMs > 5000 {
		c.StaggerMs = 5000
	}
}

// VirtualClient models one simulated DHCPv4 client sharing the UDP socket.
type VirtualClient struct {
	ID           string `json:"id"`
	MAC          string `json:"mac"`
	ClientID     string `json:"clientId"`
	Hostname     string `json:"hostname"`
	VendorClass  string `json:"vendorClass"`
	Broadcast    bool   `json:"broadcast"`
	RequestedIP  string `json:"requestedIp"`
	State        string `json:"state"` // INIT | SELECTING | REQUESTING | BOUND | RENEWING | REBINDING | RELEASED | DECLINED | NAK | ERROR
	XID          string `json:"xid"`
	AssignedIP   string `json:"assignedIp"`
	SubnetMask   string `json:"subnetMask"`
	Gateway      string `json:"gateway"`
	DNS          string `json:"dns"`
	DomainName   string `json:"domainName"`
	ServerID     string `json:"serverId"`
	LeaseSec     uint32 `json:"leaseSec"`
	T1Sec        uint32 `json:"t1Sec"`
	T2Sec        uint32 `json:"t2Sec"`
	RemainingSec int64  `json:"remainingSec"`
	LastError    string `json:"lastError"`
	UpdatedAt    string `json:"updatedAt"`

	xidVal       uint32
	hw           net.HardwareAddr
	serverMAC    [6]byte
	hasServerMAC bool
	informing    bool
	boundAt      time.Time
	expiresAt    time.Time
	t1At         time.Time
	t2At         time.Time
}

type Client struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ClientConfig
	running   bool
	conn      *net.UDPConn
	l2        core.L2Handle
	remote    *net.UDPAddr
	stopCh    chan struct{}
	wg        sync.WaitGroup
	clients   map[string]*VirtualClient // id -> vc
	byXID     map[uint32]string         // xid -> id
	seq       atomic.Uint64
	lastError string

	totalTx  atomic.Uint64
	totalRx  atomic.Uint64
	totalErr atomic.Uint64
	sendHook func(dst *net.UDPAddr, raw []byte) error
}

func NewClient(host core.Host) *Client {
	c := &Client{
		host:    host,
		cfg:     DefaultClientConfig(),
		clients: make(map[string]*VirtualClient),
		byXID:   make(map[uint32]string),
	}
	// Pre-populate 3 virtual clients so users can click "批量获取" immediately.
	_, _ = c.AddClients(3, "02:00:5E:10:00", "dhcp-cli-", "ProtoSim-DHCPv4", false, "")
	return c
}

func (c *Client) AddClients(count int, macPrefix, hostPrefix, vendorClass string, broadcast bool, requestedIP string) ([]VirtualClient, error) {
	if count <= 0 {
		count = 1
	}
	if count > 200 {
		count = 200
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.clients)+count > 500 {
		return nil, errors.New(core.Tr("虚拟 DHCP 客户端总数上限为 500", "Maximum virtual DHCP client count is 500"))
	}
	var added []VirtualClient
	for i := 0; i < count; i++ {
		n := int(c.seq.Add(1))
		hw, err := makeMAC(macPrefix, n)
		if err != nil {
			return nil, err
		}
		id := fmt.Sprintf("c-%03d", n)
		vc := &VirtualClient{
			ID:          id,
			MAC:         strings.ToUpper(hw.String()),
			Hostname:    fmt.Sprintf("%s%d", hostPrefix, n),
			VendorClass: vendorClass,
			Broadcast:   broadcast,
			RequestedIP: requestedIP,
			State:       "INIT",
			UpdatedAt:   time.Now().Format("15:04:05"),
			hw:          hw,
		}
		c.clients[id] = vc
		added = append(added, *vc)
	}
	c.emitSnapshotAsync()
	return added, nil
}

func (c *Client) RemoveClient(id string) {
	c.mu.Lock()
	if vc, ok := c.clients[id]; ok {
		delete(c.byXID, vc.xidVal)
		delete(c.clients, id)
	}
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) ClearClients() {
	c.mu.Lock()
	c.clients = make(map[string]*VirtualClient)
	c.byXID = make(map[uint32]string)
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("DHCP 客户端已在运行", "DHCP client is already running"))
	}
	c.cfg = cfg
	c.lastError = ""
	remote, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		c.mu.Unlock()
		return err
	}
	c.conn = nil
	c.l2 = nil
	c.remote = remote
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh

	if cfg.EnableL2 {
		if strings.TrimSpace(cfg.L2Adapter) == "" {
			err := errors.New(core.Tr("已勾选 Npcap 二层发包，但未选择出口网卡；请选择网卡或取消勾选以使用 UDP 回退", "Npcap L2 injection is enabled but no adapter is selected; select an adapter or disable it to fall back to UDP"))
			c.lastError = err.Error()
			c.mu.Unlock()
			c.logSys("ERROR", err.Error(), true)
			return err
		}
		bpf := fmt.Sprintf("udp and (port %d or port %d)", cfg.Port, cfg.ClientPort)
		lh, lerr := core.OpenL2(cfg.L2Adapter, 1600, true, 50, bpf)
		if lerr != nil {
			c.lastError = lerr.Error()
			c.mu.Unlock()
			c.logSys("ERROR", fmt.Sprintf(core.Tr("打开 Npcap L2 网卡 %s 失败: %v（如需纯 UDP 回退请取消勾选「Npcap 二层发包」）", "Failed to open Npcap L2 adapter %s: %v (uncheck \"Npcap L2 Injection\" to fall back to UDP)"), cfg.L2Adapter, lerr), true)
			return lerr
		}
		c.l2 = lh
		c.running = true
		c.wg.Add(2)
		c.mu.Unlock()

		c.logSys("CONNECT", fmt.Sprintf(core.Tr("DHCP 多客户端引擎启动 [Npcap L2 模式] (adapter=%s, 首次报文严格 srcIP=0.0.0.0:%d srcMAC=chaddr → 255.255.255.255:%d)", "DHCP multi-client engine started [Npcap L2 mode] (adapter=%s, initial frame srcIP=0.0.0.0:%d srcMAC=chaddr → 255.255.255.255:%d)"), cfg.L2Adapter, cfg.ClientPort, cfg.Port), false)
		go c.readLoopL2(lh, cfg.ClientPort, stopCh)
		go c.renewLoop(stopCh)
		if cfg.AutoAcquireOnStart {
			go c.AcquireAll()
		}
		c.emitSnapshot()
		return nil
	}

	localAddr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf(":%d", cfg.ClientPort))
	if err != nil {
		c.mu.Unlock()
		return err
	}
	conn, err := net.ListenUDP("udp4", localAddr)
	if err != nil {
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("绑定客户端 UDP 端口 %d 失败: %v（RFC 2131 标准端口为 68，若被占用或无权限请检查环境）", "Failed to bind client UDP port %d: %v (RFC 2131 standard port is 68; check port conflicts or privileges)"), cfg.ClientPort, err), true)
		return err
	}
	if berr := enableBroadcast(conn); berr != nil {
		_ = conn.Close()
		c.lastError = berr.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("启用客户端 UDP SO_BROADCAST 失败: %v", "Failed to enable client UDP SO_BROADCAST: %v"), berr), true)
		return berr
	}
	c.conn = conn
	c.running = true
	c.wg.Add(2)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("DHCP 多客户端引擎启动 [UDP 模式] (local=%s, broadcast=255.255.255.255:%d；提示：用户态 UDP 无法将源 IP 置 0.0.0.0 或自定义源 MAC，请开启 Npcap L2 模式)", "DHCP multi-client engine started [UDP mode] (local=%s, broadcast=255.255.255.255:%d; hint: user-space UDP cannot set srcIP=0.0.0.0 or custom srcMAC; enable Npcap L2 mode)"), conn.LocalAddr().String(), cfg.Port), false)
	go c.readLoop(conn, stopCh)
	go c.renewLoop(stopCh)

	if cfg.AutoAcquireOnStart {
		go c.AcquireAll()
	}
	c.emitSnapshot()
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
	l2 := c.l2
	c.conn = nil
	c.l2 = nil
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if l2 != nil {
		_ = l2.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("DHCP 多客户端引擎已停止", "DHCP multi-client engine stopped"), false)
	c.emitSnapshot()
	return nil
}

func nextXID() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint32(b[:])
	if v == 0 {
		v = 1
	}
	return v
}

func (c *Client) assignXIDLocked(vc *VirtualClient) uint32 {
	if vc.xidVal != 0 {
		delete(c.byXID, vc.xidVal)
	}
	xid := nextXID()
	for _, exists := c.byXID[xid]; exists; _, exists = c.byXID[xid] {
		xid = nextXID()
	}
	vc.xidVal = xid
	vc.XID = fmt.Sprintf("0x%08X", xid)
	c.byXID[xid] = vc.ID
	return xid
}

func (c *Client) attachCommonOpts(p *Packet, vc *VirtualClient) {
	if vc.Hostname != "" {
		p.AddOption(OptHostName, []byte(vc.Hostname))
	}
	if vc.VendorClass != "" {
		p.AddOption(OptVendorClassID, []byte(vc.VendorClass))
	}
	if vc.ClientID != "" {
		// RFC 2132 §9.14: type 1 is a 6-byte hardware Ethernet MAC; type 0 is an opaque non-hardware identifier.
		if hw, err := net.ParseMAC(strings.TrimSpace(vc.ClientID)); err == nil && len(hw) == 6 {
			p.AddOption(OptClientID, append([]byte{HTypeEthernet}, hw...))
		} else {
			p.AddOption(OptClientID, append([]byte{0x00}, []byte(vc.ClientID)...))
		}
	}
	p.AddOption(OptParamRequestList, []byte{OptSubnetMask, OptRouter, OptDNS, OptDomainName, OptBroadcastAddr, OptNTPServers, OptRenewalTimeT1, OptRebindingTimeT2})
	p.AddU16(OptMaxMsgSize, 1500)
}

// clientDestAddr computes the destination UDP address strictly per RFC 2131 §3.1, §4.1, §4.4 and Table 4.
func clientDestAddr(msgType byte, state string, serverID net.IP, fallbackHost string, port int) *net.UDPAddr {
	if port <= 0 || port > 65535 {
		port = DefaultPort
	}
	switch msgType {
	case MsgDiscover, MsgDecline, MsgInform:
		return &net.UDPAddr{IP: net.IPv4bcast, Port: port}
	case MsgRequest:
		if state == "RENEWING" {
			// RFC 2131 §4.1: unicast requests MUST go to Option 54 Server Identifier.
			if srv := serverID.To4(); srv != nil && !isZeroIP(srv) {
				return &net.UDPAddr{IP: srv, Port: port}
			}
			if fb := net.ParseIP(strings.TrimSpace(fallbackHost)).To4(); fb != nil && !isZeroIP(fb) {
				return &net.UDPAddr{IP: fb, Port: port}
			}
		}
		// SELECTING, INIT-REBOOT, and REBINDING MUST broadcast to 255.255.255.255:<port>.
		return &net.UDPAddr{IP: net.IPv4bcast, Port: port}
	case MsgRelease:
		// RFC 2131 §4.1 & §4.4.6: unicast DHCPRELEASE to Option 54 Server Identifier.
		if srv := serverID.To4(); srv != nil && !isZeroIP(srv) {
			return &net.UDPAddr{IP: srv, Port: port}
		}
		if fb := net.ParseIP(strings.TrimSpace(fallbackHost)).To4(); fb != nil && !isZeroIP(fb) {
			return &net.UDPAddr{IP: fb, Port: port}
		}
		return &net.UDPAddr{IP: net.IPv4bcast, Port: port}
	default:
		return &net.UDPAddr{IP: net.IPv4bcast, Port: port}
	}
}

func (c *Client) Acquire(id string) error {
	c.mu.Lock()
	vc, ok := c.clients[id]
	if !ok {
		c.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到客户端 %s", "client not found: %s"), id)
	}
	if c.conn == nil && c.l2 == nil && c.sendHook == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("DHCP 客户端引擎未启动", "DHCP client engine is not started"))
	}
	xid := c.assignXIDLocked(vc)
	flags := uint16(0)
	if vc.Broadcast || c.cfg.BroadcastFlag {
		flags = FlagBroadcast
	}
	pkt := &Packet{Op: OpBootRequest, XID: xid, Flags: flags}
	pkt.SetMAC(vc.hw)
	pkt.AddOption(OptMsgType, []byte{MsgDiscover})
	if reqIP := net.ParseIP(strings.TrimSpace(vc.RequestedIP)).To4(); reqIP != nil {
		pkt.AddIP(OptRequestedIP, reqIP)
	}
	c.attachCommonOpts(pkt, vc)
	vc.State = "SELECTING"
	vc.informing = false
	vc.LastError = ""
	vc.UpdatedAt = time.Now().Format("15:04:05")
	dst := clientDestAddr(MsgDiscover, "SELECTING", nil, c.cfg.Host, c.cfg.Port)
	meta := l2TxMeta{srcMAC: hwTo6(vc.hw), dstMAC: core.BroadcastMAC, srcIP: net.IPv4zero}
	c.mu.Unlock()

	err := c.sendPacketMeta(dst, pkt, meta, "DISCOVER", fmt.Sprintf("[%s] DISCOVER XID=0x%08X MAC=%s", vc.ID, xid, vc.MAC))
	c.emitSnapshot()
	return err
}

func (c *Client) AcquireAll() int {
	c.mu.RLock()
	ids := make([]string, 0, len(c.clients))
	for id := range c.clients {
		ids = append(ids, id)
	}
	stagger := time.Duration(c.cfg.StaggerMs) * time.Millisecond
	c.mu.RUnlock()
	sort.Strings(ids)
	sent := 0
	for i, id := range ids {
		if err := c.Acquire(id); err == nil {
			sent++
		}
		if stagger > 0 && i < len(ids)-1 {
			time.Sleep(stagger)
		}
	}
	return sent
}

func (c *Client) Renew(id string, rebind bool) error {
	c.mu.Lock()
	vc, ok := c.clients[id]
	if !ok {
		c.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到客户端 %s", "client not found: %s"), id)
	}
	if vc.AssignedIP == "" {
		c.mu.Unlock()
		return errors.New(core.Tr("该客户端尚未获取 IP 地址", "This client has not acquired an IP address yet"))
	}
	xid := c.assignXIDLocked(vc)
	flags := uint16(0)
	state := "RENEWING"
	if rebind {
		flags = FlagBroadcast
		state = "REBINDING"
	}
	// RFC 2131 Table 4: RENEWING/REBINDING MUST set ciaddr, MUST NOT set serverId or requestedIP.
	pkt := &Packet{Op: OpBootRequest, XID: xid, Flags: flags, CIAddr: net.ParseIP(vc.AssignedIP).To4()}
	pkt.SetMAC(vc.hw)
	pkt.AddOption(OptMsgType, []byte{MsgRequest})
	c.attachCommonOpts(pkt, vc)
	vc.State = state
	vc.informing = false
	vc.LastError = ""
	vc.UpdatedAt = time.Now().Format("15:04:05")
	dst := clientDestAddr(MsgRequest, state, net.ParseIP(vc.ServerID).To4(), c.cfg.Host, c.cfg.Port)
	dstMAC := core.BroadcastMAC
	if !rebind && vc.hasServerMAC {
		dstMAC = vc.serverMAC
	}
	meta := l2TxMeta{srcMAC: hwTo6(vc.hw), dstMAC: dstMAC, srcIP: net.ParseIP(vc.AssignedIP).To4()}
	c.mu.Unlock()
	err := c.sendPacketMeta(dst, pkt, meta, "REQUEST", fmt.Sprintf("[%s] %s %s", vc.ID, state, vc.AssignedIP))
	c.emitSnapshot()
	return err
}

func (c *Client) RenewAll() int {
	c.mu.RLock()
	var ids []string
	for id, vc := range c.clients {
		if vc.AssignedIP != "" && (vc.State == "BOUND" || vc.State == "RENEWING" || vc.State == "REBINDING") {
			ids = append(ids, id)
		}
	}
	c.mu.RUnlock()
	sort.Strings(ids)
	cnt := 0
	for _, id := range ids {
		if c.Renew(id, false) == nil {
			cnt++
		}
	}
	return cnt
}

func (c *Client) InitReboot(id, ipStr string) error {
	c.mu.Lock()
	vc, ok := c.clients[id]
	if !ok {
		c.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到客户端 %s", "client not found: %s"), id)
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		ip = net.ParseIP(vc.AssignedIP).To4()
	}
	if ip == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("请指定要验证的 IP 地址", "Please specify an IP address to verify"))
	}
	xid := c.assignXIDLocked(vc)
	// RFC 2131 Table 4: INIT-REBOOT MUST set requestedIP, MUST NOT set serverId, ciaddr=0.
	pkt := &Packet{Op: OpBootRequest, XID: xid, Flags: FlagBroadcast}
	pkt.SetMAC(vc.hw)
	pkt.AddOption(OptMsgType, []byte{MsgRequest})
	pkt.AddIP(OptRequestedIP, ip)
	c.attachCommonOpts(pkt, vc)
	vc.State = "REQUESTING"
	vc.informing = false
	vc.UpdatedAt = time.Now().Format("15:04:05")
	dst := clientDestAddr(MsgRequest, "INIT-REBOOT", nil, c.cfg.Host, c.cfg.Port)
	meta := l2TxMeta{srcMAC: hwTo6(vc.hw), dstMAC: core.BroadcastMAC, srcIP: net.IPv4zero}
	c.mu.Unlock()
	err := c.sendPacketMeta(dst, pkt, meta, "REQUEST", fmt.Sprintf(core.Tr("[%s] INIT-REBOOT 请求 %s", "[%s] INIT-REBOOT requesting %s"), vc.ID, ip.String()))
	c.emitSnapshot()
	return err
}

func (c *Client) Release(id string) error {
	c.mu.Lock()
	vc, ok := c.clients[id]
	if !ok {
		c.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到客户端 %s", "client not found: %s"), id)
	}
	if vc.AssignedIP == "" {
		c.mu.Unlock()
		return errors.New(core.Tr("该客户端无活动租约", "This client has no active lease"))
	}
	ip := vc.AssignedIP
	xid := c.assignXIDLocked(vc)
	pkt := &Packet{Op: OpBootRequest, XID: xid, CIAddr: net.ParseIP(ip).To4()}
	pkt.SetMAC(vc.hw)
	pkt.AddOption(OptMsgType, []byte{MsgRelease})
	var srvIP net.IP
	if srv := net.ParseIP(vc.ServerID).To4(); srv != nil {
		pkt.AddIP(OptServerID, srv)
		srvIP = srv
	}
	vc.State = "RELEASED"
	vc.informing = false
	vc.AssignedIP = ""
	vc.RemainingSec = 0
	vc.expiresAt = time.Time{}
	vc.UpdatedAt = time.Now().Format("15:04:05")
	dst := clientDestAddr(MsgRelease, "RELEASED", srvIP, c.cfg.Host, c.cfg.Port)
	dstMAC := core.BroadcastMAC
	if vc.hasServerMAC {
		dstMAC = vc.serverMAC
	}
	meta := l2TxMeta{srcMAC: hwTo6(vc.hw), dstMAC: dstMAC, srcIP: net.ParseIP(ip).To4()}
	c.mu.Unlock()
	c.logSys("RELEASE", fmt.Sprintf(core.Tr("[%s] 已释放租约 %s", "[%s] Released lease %s"), vc.ID, ip), false)
	err := c.sendPacketMeta(dst, pkt, meta, "RELEASE", fmt.Sprintf("[%s] RELEASE %s", vc.ID, ip))
	c.emitSnapshot()
	return err
}

func (c *Client) ReleaseAll() int {
	c.mu.RLock()
	var ids []string
	for id, vc := range c.clients {
		if vc.AssignedIP != "" {
			ids = append(ids, id)
		}
	}
	c.mu.RUnlock()
	sort.Strings(ids)
	cnt := 0
	for _, id := range ids {
		if c.Release(id) == nil {
			cnt++
		}
	}
	return cnt
}

func (c *Client) Decline(id, reason string) error {
	c.mu.Lock()
	vc, ok := c.clients[id]
	if !ok {
		c.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到客户端 %s", "client not found: %s"), id)
	}
	ip := vc.AssignedIP
	if ip == "" {
		c.mu.Unlock()
		return errors.New(core.Tr("该客户端无 IP 可拒绝", "This client has no IP to decline"))
	}
	xid := c.assignXIDLocked(vc)
	pkt := &Packet{Op: OpBootRequest, XID: xid}
	pkt.SetMAC(vc.hw)
	pkt.AddOption(OptMsgType, []byte{MsgDecline})
	pkt.AddIP(OptRequestedIP, net.ParseIP(ip).To4())
	if srv := net.ParseIP(vc.ServerID).To4(); srv != nil {
		pkt.AddIP(OptServerID, srv)
	}
	if reason == "" {
		reason = "IP conflict detected (simulated)"
	}
	pkt.AddOption(OptMessage, []byte(reason))
	vc.State = "DECLINED"
	vc.informing = false
	vc.AssignedIP = ""
	vc.RemainingSec = 0
	vc.LastError = reason
	vc.UpdatedAt = time.Now().Format("15:04:05")
	dst := clientDestAddr(MsgDecline, "DECLINED", nil, c.cfg.Host, c.cfg.Port)
	meta := l2TxMeta{srcMAC: hwTo6(vc.hw), dstMAC: core.BroadcastMAC, srcIP: net.IPv4zero}
	c.mu.Unlock()
	err := c.sendPacketMeta(dst, pkt, meta, "DECLINE", fmt.Sprintf("[%s] DECLINE %s (%s)", vc.ID, ip, reason))
	c.emitSnapshot()
	return err
}

func (c *Client) Inform(id string) error {
	c.mu.Lock()
	vc, ok := c.clients[id]
	if !ok {
		c.mu.Unlock()
		return fmt.Errorf(core.Tr("未找到客户端 %s", "client not found: %s"), id)
	}
	ci := net.ParseIP(vc.AssignedIP).To4()
	if ci == nil {
		ci = net.ParseIP(strings.TrimSpace(vc.RequestedIP)).To4()
	}
	if ci == nil || isZeroIP(ci) {
		c.mu.Unlock()
		return errors.New(core.Tr("RFC 2131 §4.4.3 要求 DHCPINFORM 携带非零 ciaddr：请先获取 IP 或在 RequestedIP 中填写本地 IP", "RFC 2131 §4.4.3 requires non-zero ciaddr for DHCPINFORM: acquire an IP first or fill RequestedIP"))
	}
	xid := c.assignXIDLocked(vc)
	pkt := &Packet{Op: OpBootRequest, XID: xid, CIAddr: ci}
	pkt.SetMAC(vc.hw)
	pkt.AddOption(OptMsgType, []byte{MsgInform})
	c.attachCommonOpts(pkt, vc)
	vc.informing = true
	vc.UpdatedAt = time.Now().Format("15:04:05")
	dst := clientDestAddr(MsgInform, vc.State, nil, c.cfg.Host, c.cfg.Port)
	meta := l2TxMeta{srcMAC: hwTo6(vc.hw), dstMAC: core.BroadcastMAC, srcIP: ci}
	c.mu.Unlock()
	return c.sendPacketMeta(dst, pkt, meta, "INFORM", fmt.Sprintf("[%s] INFORM ciaddr=%s", vc.ID, ci.String()))
}

func (c *Client) SendRawHex(hexStr string) error {
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(hexStr), " ", ""), "\n", "")
	clean = strings.TrimPrefix(strings.TrimPrefix(clean, "0x"), "0X")
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return fmt.Errorf(core.Tr("十六进制解析失败: %w", "Failed to parse hex: %w"), err)
	}
	c.mu.RLock()
	hook := c.sendHook
	conn := c.conn
	l2 := c.l2
	remote := c.remote
	clientPort := c.cfg.ClientPort
	c.mu.RUnlock()
	if (conn == nil && l2 == nil && hook == nil) || remote == nil {
		return errors.New(core.Tr("DHCP 客户端引擎未启动", "DHCP client engine is not started"))
	}
	if hook != nil {
		if err := hook(remote, raw); err != nil {
			return err
		}
	} else if l2 != nil {
		var srcMAC [6]byte
		srcIP := net.IPv4zero.To4()
		if pkt, derr := Decode(raw); derr == nil {
			srcMAC = hwTo6(pkt.MAC())
			if !isZeroIP(pkt.CIAddr) {
				srcIP = pkt.CIAddr.To4()
			}
		}
		dstIP := remote.IP.To4()
		if dstIP == nil {
			dstIP = net.IPv4bcast.To4()
		}
		ethFrame, err := core.BuildEthIPv4UDPFrame(core.BroadcastMAC, srcMAC, srcIP, dstIP, uint16(clientPort), uint16(remote.Port), raw)
		if err != nil {
			return err
		}
		if err := l2.SendPacket(ethFrame); err != nil {
			return err
		}
		c.totalTx.Add(1)
		extra := []core.FieldDetail{
			{Name: "Ethernet L2", Raw: fmt.Sprintf("%s → %s", core.FormatMAC(srcMAC), core.FormatMAC(core.BroadcastMAC)), Value: "EtherType=0x0800 (Npcap L2)"},
			{Name: "IPv4 L3", Raw: fmt.Sprintf("%s → %s", srcIP, dstIP), Value: "Proto=17 (UDP)"},
			{Name: "UDP L4", Raw: fmt.Sprintf("%d → %d", clientPort, remote.Port), Value: fmt.Sprintf("%d B", len(raw))},
		}
		fields := append(extra, DescribeDHCPFields(raw)...)
		peerLabel := fmt.Sprintf("%s:%d (src=%s:%d)", dstIP, remote.Port, srcIP, clientPort)
		c.logFrameFields(core.DirTX, peerLabel, "RAW", fmt.Sprintf(core.Tr("自定义 DHCP 帧 (%d B)", "Custom DHCP frame (%d B)"), len(raw)), raw, fields, false)
		return nil
	} else {
		if _, err := conn.WriteToUDP(raw, remote); err != nil {
			return err
		}
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, remote.String(), "RAW", fmt.Sprintf(core.Tr("自定义 DHCP 帧 (%d B)", "Custom DHCP frame (%d B)"), len(raw)), raw, false)
	return nil
}

func (c *Client) readLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			continue
		}
		raw := append([]byte(nil), buf[:n]...)
		c.handleReply(raw, raddr)
	}
}

func (c *Client) handleReply(raw []byte, raddr *net.UDPAddr) {
	peer := ""
	if raddr != nil {
		peer = raddr.String()
	}
	pkt, err := Decode(raw)
	if err != nil {
		c.totalErr.Add(1)
		c.logFrame(core.DirRX, peer, "BAD", err.Error(), raw, true)
		return
	}
	c.totalRx.Add(1)
	mt := pkt.GetMsgType()
	c.logFrame(core.DirRX, peer, MsgTypeShort(mt), fmt.Sprintf("%s XID=0x%08X YIAddr=%s", MsgTypeShort(mt), pkt.XID, pkt.YIAddr.String()), raw, mt == MsgNak)
	c.processReplyLocked(pkt, mt)
}

func (c *Client) processReplyLocked(pkt *Packet, mt byte) {
	c.mu.Lock()
	id, ok := c.byXID[pkt.XID]
	if !ok {
		c.mu.Unlock()
		return
	}
	vc, ok := c.clients[id]
	if !ok {
		c.mu.Unlock()
		return
	}
	var nextReq *Packet
	var nextDst *net.UDPAddr
	var nextMeta l2TxMeta
	var logEvFC, logEvMsg string
	var logEvErr bool
	vcID := vc.ID

	switch mt {
	case MsgOffer:
		if vc.State == "SELECTING" {
			srvID := pkt.GetIP(OptServerID)
			vc.ServerID = ipStrSafe(srvID)
			vc.State = "REQUESTING"
			vc.UpdatedAt = time.Now().Format("15:04:05")
			// Build RFC 2131 SELECTING DHCPREQUEST (MUST broadcast with srcIP=0.0.0.0 so unchosen servers withdraw offers).
			flags := uint16(0)
			if vc.Broadcast || c.cfg.BroadcastFlag {
				flags = FlagBroadcast
			}
			nextReq = &Packet{Op: OpBootRequest, XID: pkt.XID, Flags: flags}
			nextReq.SetMAC(vc.hw)
			nextReq.AddOption(OptMsgType, []byte{MsgRequest})
			nextReq.AddIP(OptRequestedIP, pkt.YIAddr)
			if srvID != nil {
				nextReq.AddIP(OptServerID, srvID)
			}
			c.attachCommonOpts(nextReq, vc)
			nextDst = clientDestAddr(MsgRequest, "SELECTING", srvID, c.cfg.Host, c.cfg.Port)
			nextMeta = l2TxMeta{srcMAC: hwTo6(vc.hw), dstMAC: core.BroadcastMAC, srcIP: net.IPv4zero}
		}

	case MsgAck:
		// RFC 2131 §4.4.1: in SELECTING (or INIT/RELEASED/DECLINED/NAK), silently discard DHCPACK.
		// Allow yiaddr==0.0.0.0 ACK when awaiting DHCPINFORM response or refreshing parameters in BOUND.
		inInform := vc.informing && isZeroIP(pkt.YIAddr)
		inLeaseWait := vc.State == "REQUESTING" || vc.State == "RENEWING" || vc.State == "REBINDING"
		if !inLeaseWait && !inInform {
			c.mu.Unlock()
			return
		}
		now := time.Now()
		vc.informing = false
		if inLeaseWait && !isZeroIP(pkt.YIAddr) {
			vc.AssignedIP = pkt.YIAddr.String()
			vc.State = "BOUND"
		}
		if mask := pkt.GetIP(OptSubnetMask); mask != nil {
			vc.SubnetMask = mask.String()
		}
		if gws := pkt.GetIPs(OptRouter); len(gws) > 0 {
			vc.Gateway = formatIPList(gws)
		}
		if dns := pkt.GetIPs(OptDNS); len(dns) > 0 {
			vc.DNS = formatIPList(dns)
		}
		if dn := pkt.GetString(OptDomainName); dn != "" {
			vc.DomainName = dn
		}
		if srv := pkt.GetIP(OptServerID); srv != nil {
			vc.ServerID = srv.String()
		}
		if lease, ok := pkt.GetU32(OptLeaseTime); ok && inLeaseWait {
			vc.LeaseSec = lease
			t1, ok1 := pkt.GetU32(OptRenewalTimeT1)
			if !ok1 || t1 == 0 {
				t1 = lease / 2
			}
			t2, ok2 := pkt.GetU32(OptRebindingTimeT2)
			if !ok2 || t2 == 0 {
				t2 = (lease * 7) / 8
			}
			vc.T1Sec, vc.T2Sec = t1, t2
			vc.boundAt = now
			vc.expiresAt = now.Add(time.Duration(lease) * time.Second)
			vc.t1At = now.Add(time.Duration(t1) * time.Second)
			vc.t2At = now.Add(time.Duration(t2) * time.Second)
			vc.RemainingSec = int64(lease)
		}
		vc.LastError = ""
		vc.UpdatedAt = now.Format("15:04:05")
		logEvFC = "BOUND"
		if inInform {
			logEvMsg = fmt.Sprintf(core.Tr("[%s] INFORM 应答成功: 掩码=%s 网关=%s DNS=%s", "[%s] INFORM reply OK: mask=%s gw=%s DNS=%s"), vcID, vc.SubnetMask, vc.Gateway, vc.DNS)
		} else {
			logEvMsg = fmt.Sprintf(core.Tr("[%s] 获取/更新成功: IP=%s 掩码=%s 网关=%s 租期=%ds", "[%s] Lease acquired/renewed: IP=%s mask=%s gw=%s lease=%ds"), vcID, vc.AssignedIP, vc.SubnetMask, vc.Gateway, vc.LeaseSec)
		}

	case MsgNak:
		// RFC 2131 Figure 5: DHCPNAK is only valid in REQUESTING, RENEWING, or REBINDING.
		if vc.State != "REQUESTING" && vc.State != "RENEWING" && vc.State != "REBINDING" {
			c.mu.Unlock()
			return
		}
		reason := pkt.GetString(OptMessage)
		if reason == "" {
			reason = core.Tr("服务器返回 DHCPNAK", "Server returned DHCPNAK")
		}
		vc.State = "NAK"
		vc.informing = false
		vc.AssignedIP = ""
		vc.RemainingSec = 0
		vc.expiresAt = time.Time{}
		vc.LastError = reason
		vc.UpdatedAt = time.Now().Format("15:04:05")
		logEvFC = "NAK"
		logEvMsg = fmt.Sprintf(core.Tr("[%s] 收到 DHCPNAK: %s", "[%s] Received DHCPNAK: %s"), vcID, reason)
		logEvErr = true
	}
	c.mu.Unlock()

	if logEvMsg != "" {
		c.logSys(logEvFC, logEvMsg, logEvErr)
	}
	if nextReq != nil {
		_ = c.sendPacketMeta(nextDst, nextReq, nextMeta, "REQUEST", fmt.Sprintf("[%s] REQUEST (SELECTING) %s", vcID, pkt.YIAddr.String()))
	}
	c.emitSnapshot()
}

func (c *Client) renewLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	tk := time.NewTicker(1 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-tk.C:
			c.mu.RLock()
			auto := c.cfg.AutoRenew
			now := time.Now()
			var toRenew []string
			var toRebind []string
			if auto {
				for id, vc := range c.clients {
					if vc.State == "BOUND" && !vc.t1At.IsZero() && now.After(vc.t1At) {
						toRenew = append(toRenew, id)
					} else if vc.State == "RENEWING" && !vc.t2At.IsZero() && now.After(vc.t2At) {
						toRebind = append(toRebind, id)
					}
				}
			}
			c.mu.RUnlock()
			for _, id := range toRenew {
				_ = c.Renew(id, false)
			}
			for _, id := range toRebind {
				_ = c.Renew(id, true)
			}
		}
	}
}

type l2TxMeta struct {
	srcMAC [6]byte
	dstMAC [6]byte
	srcIP  net.IP
}

func hwTo6(hw net.HardwareAddr) [6]byte {
	var out [6]byte
	copy(out[:], hw)
	return out
}

func parseIPv4UDPDHCP(raw []byte, wantDstPort int) (eth core.EthFrame, srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte, ok bool) {
	ef, err := core.DecodeEthFrame(raw)
	if err != nil || ef.EtherType != core.EtherTypeIPv4 || len(ef.Payload) < 28 {
		return ef, nil, nil, 0, 0, nil, false
	}
	ip := ef.Payload
	if ip[0]>>4 != 4 || ip[9] != 17 {
		return ef, nil, nil, 0, 0, nil, false
	}
	ihl := int(ip[0]&0x0F) * 4
	if ihl < 20 || len(ip) < ihl+8 {
		return ef, nil, nil, 0, 0, nil, false
	}
	srcIP = net.IPv4(ip[12], ip[13], ip[14], ip[15]).To4()
	dstIP = net.IPv4(ip[16], ip[17], ip[18], ip[19]).To4()
	udp := ip[ihl:]
	srcPort = binary.BigEndian.Uint16(udp[0:2])
	dstPort = binary.BigEndian.Uint16(udp[2:4])
	udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
	if dstPort != uint16(wantDstPort) || udpLen < 8 || len(udp) < udpLen {
		return ef, nil, nil, 0, 0, nil, false
	}
	return ef, srcIP, dstIP, srcPort, dstPort, udp[8:udpLen], true
}

func (c *Client) readLoopL2(lh core.L2Handle, clientPort int, stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		raw, err := lh.ReadPacket()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		if len(raw) == 0 {
			continue
		}
		ef, srcIP, dstIP, srcPort, dstPort, dhcpRaw, ok := parseIPv4UDPDHCP(raw, clientPort)
		if !ok || len(dhcpRaw) < MinPacketLen || dhcpRaw[0] != OpBootReply {
			continue
		}
		// Ignore unrelated unicast DHCP replies addressed to other hosts on the LAN,
		// while still logging broadcast replies or unicasts targeting any virtual client MAC / active XID.
		pkt, derr := Decode(dhcpRaw)
		relevant := ef.Dst == core.BroadcastMAC
		if !relevant {
			c.mu.Lock()
			if derr == nil {
				if id, exists := c.byXID[pkt.XID]; exists {
					relevant = true
					if vc, vOk := c.clients[id]; vOk {
						vc.serverMAC = ef.Src
						vc.hasServerMAC = true
					}
				}
			}
			if !relevant {
				for _, vc := range c.clients {
					if hwTo6(vc.hw) == ef.Dst {
						relevant = true
						break
					}
				}
			}
			c.mu.Unlock()
		} else if derr == nil {
			c.mu.Lock()
			if id, exists := c.byXID[pkt.XID]; exists {
				if vc, vOk := c.clients[id]; vOk {
					vc.serverMAC = ef.Src
					vc.hasServerMAC = true
				}
			}
			c.mu.Unlock()
		}
		if !relevant {
			continue
		}
		extra := []core.FieldDetail{
			{Name: "Ethernet L2", Raw: fmt.Sprintf("%s → %s", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst)), Value: "EtherType=0x0800"},
			{Name: "IPv4 L3", Raw: fmt.Sprintf("%s → %s", srcIP, dstIP), Value: "Proto=17 (UDP)"},
			{Name: "UDP L4", Raw: fmt.Sprintf("%d → %d", srcPort, dstPort), Value: fmt.Sprintf("%d B", len(dhcpRaw))},
		}
		c.handleReplyWithExtra(dhcpRaw, &net.UDPAddr{IP: srcIP, Port: int(srcPort)}, extra)
	}
}

func (c *Client) handleReplyWithExtra(raw []byte, raddr *net.UDPAddr, extra []core.FieldDetail) {
	peer := ""
	if raddr != nil {
		peer = raddr.String()
	}
	pkt, err := Decode(raw)
	if err != nil {
		c.totalErr.Add(1)
		c.logFrame(core.DirRX, peer, "BAD", err.Error(), raw, true)
		return
	}
	c.totalRx.Add(1)
	mt := pkt.GetMsgType()
	fields := append(extra, DescribeDHCPFields(raw)...)
	c.logFrameFields(core.DirRX, peer, MsgTypeShort(mt), fmt.Sprintf("%s XID=0x%08X YIAddr=%s", MsgTypeShort(mt), pkt.XID, pkt.YIAddr.String()), raw, fields, mt == MsgNak)
	c.processReplyLocked(pkt, mt)
}

func (c *Client) sendPacket(dst *net.UDPAddr, pkt *Packet, fc, summary string) error {
	return c.sendPacketMeta(dst, pkt, l2TxMeta{srcMAC: hwTo6(pkt.MAC()), dstMAC: core.BroadcastMAC, srcIP: net.IPv4zero}, fc, summary)
}

func (c *Client) sendPacketMeta(dst *net.UDPAddr, pkt *Packet, meta l2TxMeta, fc, summary string) error {
	c.mu.RLock()
	hook := c.sendHook
	conn := c.conn
	l2 := c.l2
	clientPort := c.cfg.ClientPort
	c.mu.RUnlock()
	if (conn == nil && l2 == nil && hook == nil) || dst == nil {
		return errors.New(core.Tr("DHCP 客户端引擎未启动", "DHCP client engine is not started"))
	}
	raw := pkt.Encode()
	if hook != nil {
		if err := hook(dst, raw); err != nil {
			c.totalErr.Add(1)
			return err
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, dst.String(), fc, summary, raw, false)
		return nil
	}
	if l2 != nil {
		srcIP := meta.srcIP.To4()
		if srcIP == nil {
			srcIP = net.IPv4zero.To4()
		}
		dstIP := dst.IP.To4()
		if dstIP == nil {
			dstIP = net.IPv4bcast.To4()
		}
		ethFrame, err := core.BuildEthIPv4UDPFrame(meta.dstMAC, meta.srcMAC, srcIP, dstIP, uint16(clientPort), uint16(dst.Port), raw)
		if err != nil {
			c.totalErr.Add(1)
			return err
		}
		if err := l2.SendPacket(ethFrame); err != nil {
			c.totalErr.Add(1)
			return err
		}
		c.totalTx.Add(1)
		extra := []core.FieldDetail{
			{Name: "Ethernet L2", Raw: fmt.Sprintf("%s → %s", core.FormatMAC(meta.srcMAC), core.FormatMAC(meta.dstMAC)), Value: "EtherType=0x0800 (Npcap L2)"},
			{Name: "IPv4 L3", Raw: fmt.Sprintf("%s → %s", srcIP, dstIP), Value: "Proto=17 (UDP)"},
			{Name: "UDP L4", Raw: fmt.Sprintf("%d → %d", clientPort, dst.Port), Value: fmt.Sprintf("%d B", len(raw))},
		}
		fields := append(extra, DescribeDHCPFields(raw)...)
		peerLabel := fmt.Sprintf("%s:%d (src=%s:%d)", dstIP, dst.Port, srcIP, clientPort)
		c.logFrameFields(core.DirTX, peerLabel, fc, summary, raw, fields, false)
		return nil
	}
	if _, err := conn.WriteToUDP(raw, dst); err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, dst.String(), fc, summary, raw, false)
	return nil
}

func (c *Client) logFrameFields(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) SnapshotMap() map[string]any {
	now := time.Now()
	c.mu.RLock()
	list := make([]VirtualClient, 0, len(c.clients))
	var bound, busy, failed, released int
	for _, vc := range c.clients {
		cp := *vc
		if !cp.expiresAt.IsZero() {
			rem := int64(cp.expiresAt.Sub(now).Seconds())
			if rem < 0 {
				rem = 0
			}
			cp.RemainingSec = rem
		}
		switch cp.State {
		case "BOUND":
			bound++
		case "SELECTING", "REQUESTING", "RENEWING", "REBINDING":
			busy++
		case "NAK", "ERROR", "DECLINED":
			failed++
		case "RELEASED":
			released++
		}
		list = append(list, cp)
	}
	cfg := c.cfg
	running := c.running
	lastErr := c.lastError
	c.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return map[string]any{
		"running": running,
		"config":  cfg,
		"clients": list,
		"status": map[string]any{
			"state":     condStr(running, "active", "stopped"),
			"lastError": lastErr,
			"totalTx":   c.totalTx.Load(),
			"totalRx":   c.totalRx.Load(),
			"totalErr":  c.totalErr.Load(),
			"total":     len(list),
			"bound":     bound,
			"busy":      busy,
			"failed":    failed,
			"released":  released,
		},
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("dhcp:client", c.SnapshotMap())
	}
}

func (c *Client) emitSnapshotAsync() {
	go c.emitSnapshot()
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: fmt.Sprintf("%s:%d", c.cfg.Host, c.cfg.Port), FC: fc, Summary: summary, IsError: isErr})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields:    DescribeDHCPFields(raw),
		IsError:   isErr,
	})
}

func ipStrSafe(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}
