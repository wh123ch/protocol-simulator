package ipsec

import (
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

type tunnelRuntime struct {
	mu      sync.Mutex
	profile TunnelProfile
	sa      *ikeSA
	uconn   *net.UDPConn
	tconn   net.Conn
	peer    *net.UDPAddr
	stopCh  chan struct{}
	active  bool
	dpdSeq  uint32
	lastErr string
}

type Client struct {
	host core.Host
	sadb *SADB

	mu       sync.RWMutex
	cfg      ClientConfig
	running  bool
	tunnels  map[string]*tunnelRuntime
	stopCh   chan struct{}
	wg       sync.WaitGroup
	totalTx  atomic.Uint64
	totalRx  atomic.Uint64
	totalErr atomic.Uint64
	lastErr  string
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:    host,
		sadb:    NewSADB(),
		cfg:     DefaultClientConfig(),
		tunnels: make(map[string]*tunnelRuntime),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := c.cfg
	out.Profiles = append([]TunnelProfile(nil), c.cfg.Profiles...)
	return out
}

func (c *Client) SaveProfiles(profiles []TunnelProfile) {
	for i := range profiles {
		profiles[i].Normalize(fmt.Sprintf("tun-%d", i+1))
	}
	c.mu.Lock()
	c.cfg.Profiles = profiles
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("IPsec 客户端已在运行", "IPsec client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.lastErr = ""
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("IPsec 多隧道客户端已启动（配置 %d 条）", "IPsec multi-tunnel client started (%d profile(s))"), len(cfg.Profiles)), false)
	for _, p := range cfg.Profiles {
		if p.Enabled && p.AutoStart {
			if err := c.ConnectTunnel(p.ID); err != nil {
				c.lastErr = err.Error()
			}
		}
	}
	// If single-profile audit/start didn't set AutoStart, start the first enabled tunnel.
	startedAny := false
	c.mu.RLock()
	startedAny = len(c.tunnels) > 0
	c.mu.RUnlock()
	if !startedAny {
		for _, p := range cfg.Profiles {
			if p.Enabled {
				if err := c.ConnectTunnel(p.ID); err != nil {
					c.lastErr = err.Error()
					c.logSys("ERROR", fmt.Sprintf(core.Tr("隧道 %s 启动失败: %v", "Tunnel %s failed to start: %v"), p.Name, err), true)
					_ = c.Stop()
					return err
				}
				break
			}
		}
	}
	_ = stopCh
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
	trs := make([]*tunnelRuntime, 0, len(c.tunnels))
	for _, tr := range c.tunnels {
		trs = append(trs, tr)
	}
	c.tunnels = make(map[string]*tunnelRuntime)
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	for _, tr := range trs {
		c.stopRuntime(tr, true)
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("IPsec 多隧道客户端已停止", "IPsec multi-tunnel client stopped"), false)
	c.emitSnapshot()
	return nil
}

func (c *Client) findProfile(id string) (TunnelProfile, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, p := range c.cfg.Profiles {
		if p.ID == id {
			return p, true
		}
	}
	return TunnelProfile{}, false
}

func (c *Client) ConnectTunnel(profileID string) error {
	prof, ok := c.findProfile(profileID)
	if !ok {
		return fmt.Errorf(core.Tr("未找到隧道配置 %q", "Tunnel profile %q not found"), profileID)
	}
	prof.Normalize(profileID)
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("IPsec 客户端引擎未启动", "IPsec client engine is not started"))
	}
	if old, ex := c.tunnels[prof.ID]; ex {
		delete(c.tunnels, prof.ID)
		c.mu.Unlock()
		c.stopRuntime(old, false)
	} else {
		c.mu.Unlock()
	}

	tr := &tunnelRuntime{profile: prof, stopCh: make(chan struct{}), active: true}
	if err := c.dialAndStart(tr); err != nil {
		tr.lastErr = err.Error()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("[%s] 建立传输失败: %v", "[%s] failed to establish transport: %v"), prof.Name, err), true)
		return err
	}
	c.mu.Lock()
	c.tunnels[prof.ID] = tr
	c.mu.Unlock()

	if prof.IKEVersion == "ikev1" {
		if err := c.startV1MainMode(tr); err != nil {
			tr.lastErr = err.Error()
			return err
		}
	} else {
		if err := c.startV2Init(tr, nil, nil); err != nil {
			tr.lastErr = err.Error()
			return err
		}
	}
	c.emitSnapshot()
	return nil
}

func (c *Client) DisconnectTunnel(profileID string) error {
	c.mu.Lock()
	tr, ok := c.tunnels[profileID]
	if ok {
		delete(c.tunnels, profileID)
	}
	c.mu.Unlock()
	if !ok {
		return nil
	}
	c.stopRuntime(tr, true)
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("[%s] 隧道已手动断开", "[%s] tunnel manually disconnected"), tr.profile.Name), false)
	c.emitSnapshot()
	return nil
}

func (c *Client) ReconnectTunnel(profileID string) error {
	if profileID == "" {
		c.mu.RLock()
		if len(c.cfg.Profiles) > 0 {
			profileID = c.cfg.Profiles[0].ID
		}
		c.mu.RUnlock()
	}
	return c.ConnectTunnel(profileID)
}

func (c *Client) stopRuntime(tr *tunnelRuntime, sendDelete bool) {
	tr.mu.Lock()
	if !tr.active {
		tr.mu.Unlock()
		return
	}
	tr.active = false
	sa := tr.sa
	sc := tr.stopCh
	uc := tr.uconn
	tc := tr.tconn
	tr.uconn = nil
	tr.tconn = nil
	tr.mu.Unlock()

	if sendDelete && sa != nil && sa.state == "ESTABLISHED" {
		_ = c.sendDeleteLocked(tr, sa)
	}
	if sc != nil {
		close(sc)
	}
	if uc != nil {
		_ = uc.Close()
	}
	if tc != nil {
		_ = tc.Close()
	}
}

func (c *Client) dialAndStart(tr *tunnelRuntime) error {
	p := tr.profile
	host := strings.TrimSpace(p.RemoteHost)
	if host == "" {
		host = "127.0.0.1"
	}
	port := p.RemotePort
	if p.Transport == "tcp" {
		if port <= 0 {
			port = DefaultTCPPort
		}
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			return err
		}
		// RFC 9329 §4: originator sends 6B "IKETCP" immediately upon connect.
		if err := WriteTCPMagic(conn); err != nil {
			_ = conn.Close()
			return err
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, addr, "IKETCP", core.Tr(`发送 RFC 9329 流前缀 "IKETCP"`, `Send RFC 9329 stream prefix "IKETCP"`), []byte(TCPMagicText), false)
		tr.mu.Lock()
		tr.tconn = conn
		tr.peer = &net.UDPAddr{IP: net.ParseIP(host), Port: port}
		if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			tr.peer = &net.UDPAddr{IP: ta.IP, Port: ta.Port}
		}
		tr.mu.Unlock()
		c.wg.Add(1)
		go c.readTCP(tr, conn, tr.stopCh)
		return nil
	}

	if port <= 0 {
		port = DefaultIKEPort
	}
	if p.ForceEncap && p.NATTPort > 0 {
		port = p.NATTPort
	}
	raddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return err
	}
	tr.mu.Lock()
	tr.uconn = conn
	tr.peer = raddr
	tr.mu.Unlock()
	c.wg.Add(1)
	go c.readUDP(tr, conn, tr.stopCh)
	return nil
}

func (c *Client) sendIKE(tr *tunnelRuntime, ike []byte, fc, summary string) error {
	tr.mu.Lock()
	tc := tr.tconn
	uc := tr.uconn
	peer := tr.peer
	useMarker := tr.sa != nil && tr.sa.using4500
	tr.mu.Unlock()
	if tc != nil {
		frame, err := EncodeTCPFrame(KindIKE, ike)
		if err != nil {
			c.totalErr.Add(1)
			return err
		}
		if _, err := tc.Write(frame); err != nil {
			c.totalErr.Add(1)
			return err
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, tc.RemoteAddr().String(), fc, summary, frame, false)
		return nil
	}
	if uc == nil || peer == nil {
		return errors.New(core.Tr("传输未连接", "Transport not connected"))
	}
	wire := ike
	if useMarker {
		wire = WrapNonESPMarker(ike)
	}
	if _, err := uc.WriteToUDP(wire, peer); err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer.String(), fc, summary, wire, false)
	return nil
}

func (c *Client) sendV2Fragments(tr *tunnelRuntime, sa *ikeSA, unenc []V2Payload, inner []V2Payload, h V2Header, fc, summary string) error {
	encKey, intKey := sa.myV2SK()
	maxFrag := 0
	if sa.fragSupported && tr.tconn == nil {
		maxFrag = sa.profile.FragSize
	}
	msgs, err := SealV2MaybeFragmented(h, unenc, inner, sa.encr, encKey, sa.integ, intKey, maxFrag > 0, maxFrag)
	if err != nil {
		c.totalErr.Add(1)
		return err
	}
	for i, m := range msgs {
		lbl := summary
		if len(msgs) > 1 {
			lbl = fmt.Sprintf("%s [Frag %d/%d]", summary, i+1, len(msgs))
		}
		if err := c.sendIKE(tr, m, fc, lbl); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) readUDP(tr *tunnelRuntime, conn *net.UDPConn, stopCh <-chan struct{}) {
	defer c.wg.Done()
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
		if tr.sa != nil && tr.sa.using4500 {
			kind, body := Demux4500(raw)
			if kind == KindKeepalive {
				continue
			}
			if kind == KindESP {
				c.handleESP(tr, body, raddr.String())
				continue
			}
			if kind == KindIKE {
				c.handleIKE(tr, body, raw, raddr.String())
				continue
			}
		}
		c.handleIKE(tr, raw, raw, raddr.String())
	}
}

func (c *Client) readTCP(tr *tunnelRuntime, conn net.Conn, stopCh <-chan struct{}) {
	defer c.wg.Done()
	peer := conn.RemoteAddr().String()
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		kind, payload, rawFrame, err := ReadTCPFrame(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("[%s] TCP 连接已断开: %v", "[%s] TCP connection disconnected: %v"), tr.profile.Name, err), true)
			if tr.sa != nil {
				tr.sa.state = "DISCONNECTED"
				tr.sa.lastError = err.Error()
			}
			c.emitSnapshot()
			if tr.profile.AutoReconnect && c.running {
				go c.reconnectLoop(tr.profile.ID, tr.profile.ReconnectMs)
			}
			return
		}
		switch kind {
		case KindEmpty, KindKeepalive:
			c.logFrame(core.DirRX, peer, "KEEPALIVE", core.Tr("RFC 9329 空帧/保活", "RFC 9329 empty frame/keepalive"), rawFrame, false)
		case KindESP:
			c.handleESP(tr, payload, peer)
		case KindIKE:
			c.handleIKE(tr, payload, rawFrame, peer)
		}
	}
}

func (c *Client) reconnectLoop(profileID string, intervalMs int) {
	if intervalMs < 500 {
		intervalMs = 3000
	}
	for {
		time.Sleep(time.Duration(intervalMs) * time.Millisecond)
		c.mu.RLock()
		stillRunning := c.running
		c.mu.RUnlock()
		if !stillRunning {
			return
		}
		c.logSys("RECONNECT", fmt.Sprintf(core.Tr("正在重连 IPsec 隧道 %s ...", "Reconnecting IPsec tunnel %s ..."), profileID), false)
		if err := c.ConnectTunnel(profileID); err == nil {
			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("IPsec 隧道 %s 重新连接成功", "IPsec tunnel %s reconnected successfully"), profileID), false)
			return
		}
	}
}

func (c *Client) handleESP(tr *tunnelRuntime, esp []byte, peer string) {
	if len(esp) < 8 || tr.sa == nil {
		return
	}
	spi := binary.BigEndian.Uint32(esp[0:4])
	seqLow := binary.BigEndian.Uint32(esp[4:8])
	c.totalRx.Add(1)
	c.logFrame(core.DirRX, peer, "ESP", fmt.Sprintf("ESP SPI=0x%08X Seq=%d (%dB)", spi, seqLow, len(esp)), esp, false)
	child, ok := tr.sa.children[spi]
	if !ok {
		return
	}
	fullSeq, ok := child.InReplay.Check(seqLow)
	if !ok {
		child.ReplayDrops++
		return
	}
	if _, _, _, err := DecapsulateESP(esp, fullSeq, child.ESN, child.Encr, child.EncKeyIn, child.Integ, child.IntKeyIn); err != nil {
		c.totalErr.Add(1)
		return
	}
	child.InReplay.Commit(fullSeq)
	child.RxPackets++
	child.RxBytes += uint64(len(esp))
	c.emitSnapshot()
}

func (c *Client) handleIKE(tr *tunnelRuntime, ike []byte, rawLog []byte, peer string) {
	c.totalRx.Add(1)
	if len(ike) < HeaderLen {
		c.totalErr.Add(1)
		c.logFrame(core.DirRX, peer, "BAD", core.Tr("IKE 报文不足 28B", "IKE packet shorter than 28B"), rawLog, true)
		return
	}
	ver := ike[17] >> 4
	if ver == 2 {
		h, err := DecodeV2Header(ike)
		if err != nil {
			c.totalErr.Add(1)
			c.logFrame(core.DirRX, peer, "BAD", err.Error(), rawLog, true)
			return
		}
		fc := V2ExchangeName(h.ExchType)
		c.logFrame(core.DirRX, peer, fc, fmt.Sprintf("%s MID=%d (%dB)", fc, h.MsgID, len(ike)), rawLog, false)
		c.dispatchV2(tr, ike, h)
		return
	}
	if ver == 1 {
		h, err := DecodeV1Header(ike)
		if err != nil {
			c.totalErr.Add(1)
			c.logFrame(core.DirRX, peer, "BAD", err.Error(), rawLog, true)
			return
		}
		fc := V1ExchangeName(h.ExchType)
		c.logFrame(core.DirRX, peer, fc, fmt.Sprintf("%s MID=0x%08X (%dB)", fc, h.MsgID, len(ike)), rawLog, false)
		c.dispatchV1(tr, ike, h)
	}
}

// --- IKEv2 Initiator ---

func (c *Client) startV2Init(tr *tunnelRuntime, cookie []byte, ps []byte) error {
	p := tr.profile
	keSpec, ok := LookupKEByName(p.KEGroups[0])
	if !ok {
		return fmt.Errorf(core.Tr("不支持的 KE 组: %s", "Unsupported KE group: %s"), p.KEGroups[0])
	}
	keInit, err := NewKEInitiator(keSpec.ID)
	if err != nil {
		return err
	}
	spii := AllocIKESPI()
	if tr.sa != nil && tr.sa.spii != ([8]byte{}) && (len(cookie) > 0 || len(ps) > 0) {
		spii = tr.sa.spii
	}
	ni := RandBytes(32)
	if tr.sa != nil && len(tr.sa.ni) > 0 && (len(cookie) > 0 || len(ps) > 0) {
		ni = tr.sa.ni
	}
	sa := newIKESA(fmt.Sprintf("v2-%s", p.ID), p, true, p.Transport, tr.peer.IP, tr.peer.Port)
	sa.spii = spii
	sa.keInit = keInit
	sa.keSpec = keSpec
	sa.ni = ni
	sa.nextMsgID = 1
	sa.tcpConn = tr.tconn
	sa.localIP = localIPForConn(tr.uconn, tr.tconn)
	sa.localPort = localPortForConn(tr.uconn, tr.tconn)

	var payloads []V2Payload
	if len(cookie) > 0 {
		payloads = append(payloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NCookie, Data: cookie})})
	}
	if len(ps) > 0 {
		payloads = append(payloads, V2Payload{Type: V2PayloadPS, Data: ps})
	}
	props := buildV2IKEProposals(p, nil)
	payloads = append(payloads,
		V2Payload{Type: V2PayloadSA, Data: EncodeV2SA(props)},
		V2Payload{Type: V2PayloadKE, Data: EncodeV2KE(keSpec.ID, keInit.PublicData())},
		V2Payload{Type: V2PayloadNonce, Data: ni},
		V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NNATDetectionSourceIP, Data: ComputeV2NATD(spii, [8]byte{}, sa.localIP, sa.localPort)})},
		V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NNATDetectionDestinationIP, Data: ComputeV2NATD(spii, [8]byte{}, tr.peer.IP, tr.peer.Port)})},
	)
	if p.EnableFrag {
		payloads = append(payloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NIKEv2FragmentationSupported})})
	}
	if p.AddKE1 != "" {
		payloads = append(payloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NIntermediateExchSupported})})
	}
	if p.EnablePPK {
		payloads = append(payloads, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NUsePPK})})
	}
	raw := EncodeV2Message(V2Header{SPIi: spii, ExchType: V2ExchIKESAInit, Flags: V2FlagInitiator, MsgID: 0}, payloads)
	sa.realMsg1 = raw
	tr.mu.Lock()
	tr.sa = sa
	tr.mu.Unlock()
	return c.sendIKE(tr, raw, "IKE_SA_INIT", fmt.Sprintf("[%s] IKE_SA_INIT (KE=%s)", p.Name, keSpec.Name))
}

func (c *Client) dispatchV2(tr *tunnelRuntime, raw []byte, h V2Header) {
	sa := tr.sa
	if sa == nil {
		return
	}
	switch h.ExchType {
	case V2ExchIKESAInit:
		c.handleV2InitResp(tr, sa, raw, h)
	case V2ExchIntermediate:
		c.handleV2IntermResp(tr, sa, raw, h)
	case V2ExchIKEAuth:
		c.handleV2AuthResp(tr, sa, raw, h)
	case V2ExchCreateChildSA:
		c.handleV2CreateChildResp(tr, sa, raw, h)
	case V2ExchInformational:
		c.handleV2InfoResp(tr, sa, raw, h)
	}
}

func (c *Client) openOrReassembleV2(sa *ikeSA, raw []byte, h V2Header) (inner []V2Payload, ready bool, err error) {
	encKey, intKey := sa.peerV2SK()
	firstNP, plain, _, isFrag, fNum, fTotal, oerr := OpenV2Encrypted(raw, sa.encr, encKey, sa.integ, intKey)
	if oerr != nil {
		return nil, false, oerr
	}
	if !isFrag {
		ps, perr := DecodeV2Payloads(firstNP, plain)
		return ps, true, perr
	}
	sa.mu.Lock()
	defer sa.mu.Unlock()
	fb, ok := sa.frags[h.MsgID]
	if !ok || fTotal > fb.total {
		fb = &fragBuffer{total: fTotal, received: make(map[uint16][]byte)}
		sa.frags[h.MsgID] = fb
	}
	if _, dup := fb.received[fNum]; dup {
		return nil, false, nil
	}
	fb.received[fNum] = plain
	if fNum == 1 {
		fb.firstNP = firstNP
	}
	if uint16(len(fb.received)) < fb.total {
		return nil, false, nil
	}
	var full []byte
	for i := uint16(1); i <= fb.total; i++ {
		full = append(full, fb.received[i]...)
	}
	first := fb.firstNP
	delete(sa.frags, h.MsgID)
	ps, perr := DecodeV2Payloads(first, full)
	return ps, true, perr
}

func (c *Client) handleV2InitResp(tr *tunnelRuntime, sa *ikeSA, raw []byte, h V2Header) {
	msg, err := DecodeV2Message(raw)
	if err != nil {
		return
	}
	// Check COOKIE / PUZZLE / INVALID_KE_PAYLOAD / fatal errors.
	var cookie, puzzleData []byte
	for _, np := range msg.FindAll(V2PayloadNotify) {
		n, nerr := DecodeV2Notify(np.Data)
		if nerr != nil {
			continue
		}
		switch n.Type {
		case NCookie:
			cookie = n.Data
		case NPuzzle:
			puzzleData = n.Data
		case NInvalidKEPayload:
			if len(n.Data) == 2 {
				want := binary.BigEndian.Uint16(n.Data)
				if ks, ok := LookupKEByID(want); ok {
					tr.profile.KEGroups = append([]string{ks.Name}, tr.profile.KEGroups...)
					_ = c.startV2Init(tr, cookie, nil)
					return
				}
			}
		case NNoProposalChosen, NAuthenticationFailed, NInvalidSyntax:
			sa.state = "ERROR"
			sa.lastError = NotifyName(n.Type, false)
			c.logSys("ERROR", fmt.Sprintf(core.Tr("[%s] IKE_SA_INIT 失败: %s", "[%s] IKE_SA_INIT failed: %s"), sa.profile.Name, sa.lastError), true)
			c.emitSnapshot()
			return
		}
	}
	if len(cookie) > 0 {
		var ps []byte
		if len(puzzleData) >= 3 {
			prfID := binary.BigEndian.Uint16(puzzleData[0:2])
			zbc := int(puzzleData[2])
			if pspec, ok := LookupPRFByID(prfID); ok {
				if solved, serr := SolvePuzzle(pspec, cookie, zbc); serr == nil {
					ps = solved
					c.logSys("PUZZLE", fmt.Sprintf(core.Tr("[%s] 已求解 RFC 8019 Puzzle (PRF=%s, ZBC=%d)", "[%s] Solved RFC 8019 puzzle (PRF=%s, ZBC=%d)"), sa.profile.Name, pspec.Name, zbc), false)
				}
			}
		}
		_ = c.startV2Init(tr, cookie, ps)
		return
	}

	saP, okSA := msg.Find(V2PayloadSA)
	keP, okKE := msg.Find(V2PayloadKE)
	nrP, okNr := msg.Find(V2PayloadNonce)
	if !okSA || !okKE || !okNr {
		sa.state = "ERROR"
		sa.lastError = core.Tr("IKE_SA_INIT 响应缺少 SA/KE/Nr", "IKE_SA_INIT response missing SA/KE/Nr")
		return
	}
	props, err := DecodeV2SA(saP.Data)
	if err != nil || len(props) == 0 {
		return
	}
	chosen, err := selectV2IKEProposal(props, sa.profile, nil)
	if err != nil {
		sa.state = "ERROR"
		sa.lastError = err.Error()
		return
	}
	_, keResp, err := DecodeV2KE(keP.Data)
	if err != nil {
		return
	}
	gir, err := sa.keInit.ComputeShared(keResp)
	if err != nil {
		sa.state = "ERROR"
		sa.lastError = err.Error()
		return
	}
	keys, err := DeriveIKEv2Keys(chosen.PRF, chosen.Encr, chosen.Integ, sa.ni, nrP.Data, gir, sa.spii, h.SPIr)
	if err != nil {
		return
	}
	sa.spir = h.SPIr
	sa.encr, sa.prf, sa.integ, sa.keSpec, sa.addKE1 = chosen.Encr, chosen.PRF, chosen.Integ, chosen.KE, chosen.AddKE1
	sa.nr = append([]byte(nil), nrP.Data...)
	sa.keysV2 = keys
	sa.realMsg2 = append([]byte(nil), raw...)

	var peerInterm bool
	for _, np := range msg.FindAll(V2PayloadNotify) {
		if n, nerr := DecodeV2Notify(np.Data); nerr == nil {
			switch n.Type {
			case NIKEv2FragmentationSupported:
				sa.fragSupported = sa.profile.EnableFrag
			case NIntermediateExchSupported:
				peerInterm = true
			case NUsePPK:
				sa.usePPKPeer = true
			case NNATDetectionSourceIP:
				if !ctEqual(n.Data, ComputeV2NATD(sa.spii, sa.spir, tr.peer.IP, tr.peer.Port)) {
					sa.natThere = true
					sa.natDetected = true
				}
			case NNATDetectionDestinationIP:
				if !ctEqual(n.Data, ComputeV2NATD(sa.spii, sa.spir, sa.localIP, sa.localPort)) {
					sa.natHere = true
					sa.natDetected = true
				}
			}
		}
	}
	// RFC 7296 §2.23: switch to UDP 4500 on NAT detection.
	if sa.natDetected && tr.tconn == nil && tr.profile.NATTPort > 0 && !sa.using4500 {
		sa.using4500 = true
		tr.peer = &net.UDPAddr{IP: tr.peer.IP, Port: tr.profile.NATTPort}
		sa.peerPort = tr.profile.NATTPort
	}

	// RFC 9242 / 9370 IKE_INTERMEDIATE if ADDKE1 negotiated.
	if chosen.AddKE1.ID != 0 && peerInterm {
		_ = c.sendV2Intermediate(tr, sa)
		return
	}
	_ = c.sendV2Auth(tr, sa)
}

func (c *Client) sendV2Intermediate(tr *tunnelRuntime, sa *ikeSA) error {
	addKE, err := NewKEInitiator(sa.addKE1.ID)
	if err != nil {
		return err
	}
	sa.addKE1Init = addKE
	mid := sa.nextMsgID
	sa.nextMsgID++
	inner := []V2Payload{{Type: V2PayloadKE, Data: EncodeV2KE(sa.addKE1.ID, addKE.PublicData())}}
	firstI, bodyI := EncodeV2Payloads(inner)
	hdrI := EncodeV2Header(V2Header{SPIi: sa.spii, SPIr: sa.spir, NextPayload: firstI, MjVer: 2, ExchType: V2ExchIntermediate, Flags: V2FlagInitiator, MsgID: mid, Length: uint32(HeaderLen + len(bodyI))})
	sa.intAuthI, _ = UpdateIntAuth(sa.prf, sa.keysV2.SKpi, sa.intAuthI, append(hdrI, bodyI...))
	return c.sendV2Fragments(tr, sa, nil, inner, V2Header{SPIi: sa.spii, SPIr: sa.spir, ExchType: V2ExchIntermediate, Flags: V2FlagInitiator, MsgID: mid}, "IKE_INTERMEDIATE", fmt.Sprintf("[%s] ADDKE1=%s", sa.profile.Name, sa.addKE1.Name))
}

func (c *Client) handleV2IntermResp(tr *tunnelRuntime, sa *ikeSA, raw []byte, h V2Header) {
	inner, ready, err := c.openOrReassembleV2(sa, raw, h)
	if err != nil || !ready {
		return
	}
	var keP *V2Payload
	for i := range inner {
		if inner[i].Type == V2PayloadKE {
			keP = &inner[i]
			break
		}
	}
	if keP == nil || sa.addKE1Init == nil {
		return
	}
	_, ct, err := DecodeV2KE(keP.Data)
	if err != nil {
		return
	}
	skN, err := sa.addKE1Init.ComputeShared(ct)
	if err != nil {
		return
	}
	firstR, bodyR := EncodeV2Payloads(inner)
	hdrR := EncodeV2Header(V2Header{SPIi: sa.spii, SPIr: sa.spir, NextPayload: firstR, MjVer: 2, ExchType: V2ExchIntermediate, Flags: V2FlagResponse, MsgID: h.MsgID, Length: uint32(HeaderLen + len(bodyR))})
	sa.intAuthR, _ = UpdateIntAuth(sa.prf, sa.keysV2.SKpr, sa.intAuthR, append(hdrR, bodyR...))
	newKeys, err := AdvanceIKEv2IntermediateKeys(sa.prf, sa.encr, sa.integ, sa.keysV2.SKd, skN, sa.ni, sa.nr, sa.spii, sa.spir)
	if err != nil {
		return
	}
	sa.keysV2 = newKeys
	sa.addKE1Shared = skN
	_ = c.sendV2Auth(tr, sa)
}

func (c *Client) sendV2Auth(tr *tunnelRuntime, sa *ikeSA) error {
	p := sa.profile
	mid := sa.nextMsgID
	sa.nextMsgID++
	idi := ParseV2IDString(p.LocalID)
	sa.pendingV2IDi = idi

	var intAuth []byte
	if len(sa.intAuthI) > 0 || len(sa.intAuthR) > 0 {
		var mb [4]byte
		binary.BigEndian.PutUint32(mb[:], mid)
		intAuth = append(append(append([]byte(nil), sa.intAuthI...), sa.intAuthR...), mb[:]...)
	}

	// RFC 8784 PPK: if peer echoed USE_PPK and we have PPK configured, send PPK_IDENTITY + optional NO_PPK_AUTH.
	usePPK := sa.usePPKPeer && p.EnablePPK && p.PPK != ""
	authKeys := *sa.keysV2
	var noPPKAuth []byte
	if usePPK {
		noPPKAuth, _ = ComputeV2AuthPSK(sa.prf, []byte(p.PSK), sa.realMsg1, sa.nr, sa.keysV2.SKpi, idi.Body(), intAuth)
		_ = ApplyPPK(sa.prf, &authKeys, []byte(p.PPK))
	}
	authData, err := ComputeV2AuthPSK(sa.prf, []byte(p.PSK), sa.realMsg1, sa.nr, authKeys.SKpi, idi.Body(), intAuth)
	if err != nil {
		return err
	}
	inSPI := c.sadb.AllocSPI()
	cProps := buildV2ChildProposals(p, inSPI, 0)
	tsi := []V2TrafficSelector{ParseCIDRToV2TS(p.LocalTS)}
	tsr := []V2TrafficSelector{ParseCIDRToV2TS(p.RemoteTS)}
	sa.pendingChild[mid] = &ikeV2PendingChild{inSPI: inSPI, mode: p.Mode, ni: sa.ni, tsi: tsi, tsr: tsr}

	inner := []V2Payload{
		{Type: V2PayloadIDi, Data: EncodeV2ID(idi)},
		{Type: V2PayloadAUTH, Data: EncodeV2Auth(AuthPSK, authData)},
	}
	if p.RemoteID != "" {
		inner = append(inner, V2Payload{Type: V2PayloadIDr, Data: EncodeV2ID(ParseV2IDString(p.RemoteID))})
	}
	if p.Mode == "transport" {
		inner = append(inner, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NUseTransportMode})})
	}
	if p.EnableMobike {
		inner = append(inner, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NMOBIKESupported})})
	}
	if usePPK {
		// RFC 8784 / strongSwan compat: PPK_ID_FIXED (2)
		ppkBlob := append([]byte{PPKIDFixed}, []byte(p.PPKID)...)
		inner = append(inner, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NPPKIdentity, Data: ppkBlob})})
		if !p.PPKRequired && len(noPPKAuth) > 0 {
			inner = append(inner, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NNoPPKAuth, Data: noPPKAuth})})
		}
	}
	inner = append(inner,
		V2Payload{Type: V2PayloadSA, Data: EncodeV2SA(cProps)},
		V2Payload{Type: V2PayloadTSi, Data: EncodeV2TS(tsi)},
		V2Payload{Type: V2PayloadTSr, Data: EncodeV2TS(tsr)},
	)
	sa.state = "AUTHING"
	// Note: RFC 8784 initiator applies PPK to sa.keysV2 AFTER receiving responder's empty PPK_IDENTITY.
	return c.sendV2Fragments(tr, sa, nil, inner, V2Header{SPIi: sa.spii, SPIr: sa.spir, ExchType: V2ExchIKEAuth, Flags: V2FlagInitiator, MsgID: mid}, "IKE_AUTH", fmt.Sprintf("[%s] IKE_AUTH (PSK/PPK=%v)", p.Name, usePPK))
}

func (c *Client) handleV2AuthResp(tr *tunnelRuntime, sa *ikeSA, raw []byte, h V2Header) {
	inner, ready, err := c.openOrReassembleV2(sa, raw, h)
	if err != nil {
		sa.state = "ERROR"
		sa.lastError = err.Error()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("[%s] IKE_AUTH 解密失败: %v", "[%s] IKE_AUTH decryption failed: %v"), sa.profile.Name, err), true)
		c.emitSnapshot()
		return
	}
	if !ready {
		return
	}
	var idrP, authP, saP, tsiP, tsrP *V2Payload
	var peerPPKAccepted, peerMobike, useTransport bool
	for i := range inner {
		p := &inner[i]
		switch p.Type {
		case V2PayloadIDr:
			idrP = p
		case V2PayloadAUTH:
			authP = p
		case V2PayloadSA:
			saP = p
		case V2PayloadTSi:
			tsiP = p
		case V2PayloadTSr:
			tsrP = p
		case V2PayloadNotify:
			if n, nerr := DecodeV2Notify(p.Data); nerr == nil {
				switch n.Type {
				case NAuthenticationFailed, NNoProposalChosen, NTSUnacceptable:
					sa.state = "ERROR"
					sa.lastError = NotifyName(n.Type, false)
					c.logSys("ERROR", fmt.Sprintf(core.Tr("[%s] IKE_AUTH 失败: %s", "[%s] IKE_AUTH failed: %s"), sa.profile.Name, sa.lastError), true)
					c.emitSnapshot()
					return
				case NPPKIdentity:
					peerPPKAccepted = true
				case NMOBIKESupported:
					peerMobike = true
				case NUseTransportMode:
					useTransport = true
				}
			}
		}
	}
	if idrP == nil || authP == nil {
		return
	}
	idr, err := DecodeV2ID(idrP.Data)
	if err != nil {
		return
	}
	authObj, err := DecodeV2Auth(authP.Data)
	if err != nil {
		return
	}
	if peerPPKAccepted && sa.profile.PPK != "" {
		if err := ApplyPPK(sa.prf, sa.keysV2, []byte(sa.profile.PPK)); err == nil {
			sa.ppkActive = true
		}
	}
	var intAuth []byte
	if len(sa.intAuthI) > 0 || len(sa.intAuthR) > 0 {
		var mb [4]byte
		binary.BigEndian.PutUint32(mb[:], h.MsgID)
		intAuth = append(append(append([]byte(nil), sa.intAuthI...), sa.intAuthR...), mb[:]...)
	}
	wantR, err := ComputeV2AuthPSK(sa.prf, []byte(sa.profile.PSK), sa.realMsg2, sa.ni, sa.keysV2.SKpr, idr.Body(), intAuth)
	if err != nil || !ctEqual(wantR, authObj.Data) {
		sa.state = "ERROR"
		sa.lastError = core.Tr("响应方 AUTH 验证失败", "Responder AUTH verification failed")
		c.logSys("ERROR", fmt.Sprintf(core.Tr("[%s] 响应方 AUTH 验签失败", "[%s] Responder AUTH verification failed"), sa.profile.Name), true)
		c.emitSnapshot()
		return
	}
	sa.mobikeSupp = peerMobike
	if pc, ok := sa.pendingChild[h.MsgID]; ok && saP != nil {
		delete(sa.pendingChild, h.MsgID)
		props, perr := DecodeV2SA(saP.Data)
		if perr == nil && len(props) > 0 {
			chosenC, cerr := selectV2ChildProposal(props, sa.profile, pc.inSPI, false)
			if cerr == nil {
				var outSPI uint32
				if len(props[0].SPI) == 4 {
					outSPI = binary.BigEndian.Uint32(props[0].SPI)
				}
				encI, intI, encR, intR, kerr := DeriveV2ChildKeys(sa.prf, sa.keysV2.SKd, nil, sa.ni, sa.nr, nil, chosenC.Encr, chosenC.Integ)
				if kerr == nil {
					mode := "tunnel"
					if useTransport {
						mode = "transport"
					}
					tsi, tsr := pc.tsi, pc.tsr
					if tsiP != nil {
						if d, e := DecodeV2TS(tsiP.Data); e == nil {
							tsi = d
						}
					}
					if tsrP != nil {
						if d, e := DecodeV2TS(tsrP.Data); e == nil {
							tsr = d
						}
					}
					now := time.Now()
					sa.children[pc.inSPI] = &ChildSA{
						ID: fmt.Sprintf("ch-%08X", pc.inSPI), ProfileID: sa.profile.ID, Proto: ProtoESP, Mode: mode,
						InSPI: pc.inSPI, OutSPI: outSPI, Encr: chosenC.Encr, Integ: chosenC.Integ, ESN: chosenC.ESN,
						LocalTS: tsi, RemoteTS: tsr, EncKeyIn: encR, IntKeyIn: intR, EncKeyOut: encI, IntKeyOut: intI,
						InReplay: NewReplayWindow(chosenC.ESN, 64), CreatedAt: now, ExpiresAt: now.Add(time.Duration(sa.profile.ChildLifetimeS) * time.Second),
					}
				}
			}
		}
	}
	now := time.Now()
	sa.state = "ESTABLISHED"
	sa.establishedAt = now
	sa.expiresAt = now.Add(time.Duration(sa.ikeLifetimeS) * time.Second)
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("[%s] IKEv2 SA 建立成功 (IDr=%s, %s, Child=%d, PPK=%v, MOBIKE=%v)", "[%s] IKEv2 SA established (IDr=%s, %s, Child=%d, PPK=%v, MOBIKE=%v)"), sa.profile.Name, FormatV2ID(idr), sa.encr.Name, len(sa.children), sa.ppkActive, sa.mobikeSupp), false)
	c.emitSnapshot()
}

func (c *Client) RekeyIKE(profileID string) error {
	c.mu.RLock()
	tr := c.tunnels[profileID]
	c.mu.RUnlock()
	if tr == nil || tr.sa == nil || tr.sa.ikeVersion != "ikev2" || tr.sa.state != "ESTABLISHED" {
		return errors.New(core.Tr("仅已建立的 IKEv2 隧道支持 IKE SA Rekey", "IKE SA Rekey is only supported on established IKEv2 tunnels"))
	}
	sa := tr.sa
	ke, err := NewKEInitiator(sa.keSpec.ID)
	if err != nil {
		return err
	}
	newSPIi := AllocIKESPI()
	ni := RandBytes(32)
	mid := sa.nextMsgID
	sa.nextMsgID++
	sa.pendingChild[mid] = &ikeV2PendingChild{isRekeyIKE: true, ni: ni, ke: ke, newSPIi: newSPIi}
	props := buildV2IKEProposals(sa.profile, newSPIi[:])
	inner := []V2Payload{
		{Type: V2PayloadSA, Data: EncodeV2SA(props)},
		{Type: V2PayloadNonce, Data: ni},
		{Type: V2PayloadKE, Data: EncodeV2KE(sa.keSpec.ID, ke.PublicData())},
	}
	return c.sendV2Fragments(tr, sa, nil, inner, V2Header{SPIi: sa.spii, SPIr: sa.spir, ExchType: V2ExchCreateChildSA, Flags: sa.v2HeaderFlags(false), MsgID: mid}, "CREATE_CHILD_SA", fmt.Sprintf(core.Tr("[%s] 发起 IKE SA Rekey", "[%s] initiating IKE SA Rekey"), sa.profile.Name))
}

func (c *Client) RekeyChild(profileID string) error {
	c.mu.RLock()
	tr := c.tunnels[profileID]
	c.mu.RUnlock()
	if tr == nil || tr.sa == nil || tr.sa.state != "ESTABLISHED" {
		return errors.New(core.Tr("隧道未建立", "Tunnel is not established"))
	}
	if tr.sa.ikeVersion == "ikev1" {
		return c.startV1QuickMode(tr)
	}
	sa := tr.sa
	var pfsGroup uint16
	var pfsKE *KESession
	if sa.profile.PFSGroup != "" {
		if ks, ok := LookupKEByName(sa.profile.PFSGroup); ok {
			pfsGroup = ks.ID
			pfsKE, _ = NewKEInitiator(ks.ID)
		}
	}
	inSPI := c.sadb.AllocSPI()
	ni := RandBytes(32)
	mid := sa.nextMsgID
	sa.nextMsgID++
	tsi := []V2TrafficSelector{ParseCIDRToV2TS(sa.profile.LocalTS)}
	tsr := []V2TrafficSelector{ParseCIDRToV2TS(sa.profile.RemoteTS)}
	sa.pendingChild[mid] = &ikeV2PendingChild{inSPI: inSPI, mode: sa.profile.Mode, ni: ni, ke: pfsKE, tsi: tsi, tsr: tsr}
	inner := []V2Payload{
		{Type: V2PayloadSA, Data: EncodeV2SA(buildV2ChildProposals(sa.profile, inSPI, pfsGroup))},
		{Type: V2PayloadNonce, Data: ni},
	}
	if pfsKE != nil {
		inner = append(inner, V2Payload{Type: V2PayloadKE, Data: EncodeV2KE(pfsGroup, pfsKE.PublicData())})
	}
	if sa.profile.Mode == "transport" {
		inner = append(inner, V2Payload{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NUseTransportMode})})
	}
	inner = append(inner,
		V2Payload{Type: V2PayloadTSi, Data: EncodeV2TS(tsi)},
		V2Payload{Type: V2PayloadTSr, Data: EncodeV2TS(tsr)},
	)
	return c.sendV2Fragments(tr, sa, nil, inner, V2Header{SPIi: sa.spii, SPIr: sa.spir, ExchType: V2ExchCreateChildSA, Flags: sa.v2HeaderFlags(false), MsgID: mid}, "CREATE_CHILD_SA", fmt.Sprintf(core.Tr("[%s] 发起 Child SA Rekey", "[%s] initiating Child SA Rekey"), sa.profile.Name))
}

func (c *Client) handleV2CreateChildResp(tr *tunnelRuntime, sa *ikeSA, raw []byte, h V2Header) {
	inner, ready, err := c.openOrReassembleV2(sa, raw, h)
	if err != nil || !ready {
		return
	}
	pc, ok := sa.pendingChild[h.MsgID]
	if !ok {
		return
	}
	delete(sa.pendingChild, h.MsgID)
	var saP, nrP, keP *V2Payload
	for i := range inner {
		switch inner[i].Type {
		case V2PayloadSA:
			saP = &inner[i]
		case V2PayloadNonce:
			nrP = &inner[i]
		case V2PayloadKE:
			keP = &inner[i]
		}
	}
	if saP == nil || nrP == nil {
		return
	}
	props, err := DecodeV2SA(saP.Data)
	if err != nil || len(props) == 0 {
		return
	}
	if pc.isRekeyIKE {
		var newSPIr [8]byte
		copy(newSPIr[:], props[0].SPI)
		chosen, err := selectV2IKEProposal(props, sa.profile, newSPIr[:])
		if err != nil || keP == nil {
			return
		}
		_, keResp, _ := DecodeV2KE(keP.Data)
		gir, err := pc.ke.ComputeShared(keResp)
		if err != nil {
			return
		}
		newKeys, err := RekeyIKEv2Keys(sa.prf, chosen.PRF, chosen.Encr, chosen.Integ, sa.keysV2.SKd, gir, pc.ni, nrP.Data, pc.newSPIi, newSPIr, sa.profile.StrongSwanRekey)
		if err != nil {
			return
		}
		sa.spii, sa.spir = pc.newSPIi, newSPIr
		sa.keysV2 = newKeys
		sa.encr, sa.prf, sa.integ, sa.keSpec = chosen.Encr, chosen.PRF, chosen.Integ, chosen.KE
		sa.nextMsgID = 1
		sa.origInitiator = true
		sa.expiresAt = time.Now().Add(time.Duration(sa.ikeLifetimeS) * time.Second)
		c.logSys("REKEY", fmt.Sprintf(core.Tr("[%s] IKE SA Rekey 完成 -> SPIi=%X", "[%s] IKE SA Rekey complete -> SPIi=%X"), sa.profile.Name, newSPIr[:4]), false)
		c.emitSnapshot()
		return
	}
	chosenC, err := selectV2ChildProposal(props, sa.profile, pc.inSPI, keP != nil)
	if err != nil {
		return
	}
	var outSPI uint32
	if len(props[0].SPI) == 4 {
		outSPI = binary.BigEndian.Uint32(props[0].SPI)
	}
	var girPFS []byte
	if keP != nil && pc.ke != nil {
		_, kd, _ := DecodeV2KE(keP.Data)
		girPFS, _ = pc.ke.ComputeShared(kd)
	}
	encI, intI, encR, intR, err := DeriveV2ChildKeys(sa.prf, sa.keysV2.SKd, girPFS, pc.ni, nrP.Data, nil, chosenC.Encr, chosenC.Integ)
	if err != nil {
		return
	}
	now := time.Now()
	sa.children[pc.inSPI] = &ChildSA{
		ID: fmt.Sprintf("ch-%08X", pc.inSPI), ProfileID: sa.profile.ID, Proto: ProtoESP, Mode: pc.mode,
		InSPI: pc.inSPI, OutSPI: outSPI, Encr: chosenC.Encr, Integ: chosenC.Integ, ESN: chosenC.ESN,
		LocalTS: pc.tsi, RemoteTS: pc.tsr, EncKeyIn: encR, IntKeyIn: intR, EncKeyOut: encI, IntKeyOut: intI,
		InReplay: NewReplayWindow(chosenC.ESN, 64), CreatedAt: now, ExpiresAt: now.Add(time.Duration(sa.profile.ChildLifetimeS) * time.Second),
	}
	c.logSys("REKEY", fmt.Sprintf(core.Tr("[%s] Child SA Rekey 完成 SPI=0x%08X", "[%s] Child SA Rekey complete SPI=0x%08X"), sa.profile.Name, pc.inSPI), false)
	c.emitSnapshot()
}

func (c *Client) SendDPD(profileID string) error {
	c.mu.RLock()
	tr := c.tunnels[profileID]
	c.mu.RUnlock()
	if tr == nil || tr.sa == nil || tr.sa.state != "ESTABLISHED" {
		return errors.New(core.Tr("隧道未建立", "Tunnel is not established"))
	}
	sa := tr.sa
	if sa.ikeVersion == "ikev1" {
		tr.dpdSeq++
		var sb [4]byte
		binary.BigEndian.PutUint32(sb[:], tr.dpdSeq)
		spi := append(append([]byte(nil), sa.spii[:]...), sa.spir[:]...)
		nP := V1Payload{Type: V1PayloadN, Data: EncodeV1Notify(V1Notify{DOI: V1DOIIPsec, ProtoID: ProtoIKE, Type: V1NRUThere, SPI: spi, Data: sb[:]})}
		_, nb := EncodeV1Payloads([]V1Payload{nP})
		mid := binary.BigEndian.Uint32(RandBytes(4))
		if mid == 0 {
			mid = 1
		}
		h1, _ := ComputeV1QMHash1(sa.prf, sa.keysV1.SKEYIDa, mid, nb)
		iv := DeriveV1Phase2IV(sa.prf, sa.p1LastBlock, mid, sa.encr.BlockSize)
		wire, _, err := SealV1Encrypted(V1Header{CKYI: sa.spii, CKYR: sa.spir, ExchType: V1ExchInformational, MsgID: mid},
			[]V1Payload{{Type: V1PayloadHASH, Data: h1}, nP}, sa.encr, sa.keysV1.Ka, iv)
		if err != nil {
			return err
		}
		return c.sendIKE(tr, wire, "Informational", fmt.Sprintf("[%s] DPD R-U-THERE seq=%d", sa.profile.Name, tr.dpdSeq))
	}
	mid := sa.nextMsgID
	sa.nextMsgID++
	sa.dpdPendingMID = mid
	sa.dpdSentAt = time.Now()
	return c.sendV2Fragments(tr, sa, nil, nil, V2Header{SPIi: sa.spii, SPIr: sa.spir, ExchType: V2ExchInformational, Flags: sa.v2HeaderFlags(false), MsgID: mid}, "INFORMATIONAL", fmt.Sprintf(core.Tr("[%s] DPD 活性探测", "[%s] DPD liveness probe"), sa.profile.Name))
}

func (c *Client) TriggerMobike(profileID string) error {
	c.mu.RLock()
	tr := c.tunnels[profileID]
	c.mu.RUnlock()
	if tr == nil || tr.sa == nil || tr.sa.ikeVersion != "ikev2" || !tr.sa.mobikeSupp {
		return errors.New(core.Tr("仅已协商 MOBIKE 的 IKEv2 隧道支持地址切换", "Address update is only supported on IKEv2 tunnels with MOBIKE negotiated"))
	}
	sa := tr.sa
	mid := sa.nextMsgID
	sa.nextMsgID++
	c2 := RandBytes(16)
	sa.cookie2Sent = c2
	inner := []V2Payload{
		{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NUpdateSAAddresses})},
		{Type: V2PayloadNotify, Data: EncodeV2Notify(V2Notify{Type: NCookie2, Data: c2})},
	}
	return c.sendV2Fragments(tr, sa, nil, inner, V2Header{SPIi: sa.spii, SPIr: sa.spir, ExchType: V2ExchInformational, Flags: sa.v2HeaderFlags(false), MsgID: mid}, "INFORMATIONAL", fmt.Sprintf("[%s] MOBIKE UPDATE_SA_ADDRESSES", sa.profile.Name))
}

func (c *Client) handleV2InfoResp(tr *tunnelRuntime, sa *ikeSA, raw []byte, h V2Header) {
	inner, ready, err := c.openOrReassembleV2(sa, raw, h)
	if err != nil || !ready {
		return
	}
	sa.lastActivity = time.Now()
	for _, p := range inner {
		if p.Type == V2PayloadNotify {
			if n, nerr := DecodeV2Notify(p.Data); nerr == nil && n.Type == NCookie2 && len(sa.cookie2Sent) > 0 {
				if !ctEqual(n.Data, sa.cookie2Sent) {
					c.logSys("ERROR", fmt.Sprintf(core.Tr("[%s] MOBIKE COOKIE2 不匹配!", "[%s] MOBIKE COOKIE2 mismatch!"), sa.profile.Name), true)
				} else {
					c.logSys("MOBIKE", fmt.Sprintf(core.Tr("[%s] MOBIKE COOKIE2 校验通过", "[%s] MOBIKE COOKIE2 verified"), sa.profile.Name), false)
				}
				sa.cookie2Sent = nil
			}
		}
	}
}

func (c *Client) sendDeleteLocked(tr *tunnelRuntime, sa *ikeSA) error {
	if sa.ikeVersion == "ikev2" && sa.keysV2 != nil {
		mid := sa.nextMsgID
		sa.nextMsgID++
		inner := []V2Payload{{Type: V2PayloadDelete, Data: EncodeV2Delete(V2Delete{ProtoID: ProtoIKE})}}
		return c.sendV2Fragments(tr, sa, nil, inner, V2Header{SPIi: sa.spii, SPIr: sa.spir, ExchType: V2ExchInformational, Flags: sa.v2HeaderFlags(false), MsgID: mid}, "INFORMATIONAL", fmt.Sprintf("[%s] DELETE IKE SA", sa.profile.Name))
	}
	if sa.ikeVersion == "ikev1" && sa.keysV1 != nil && len(sa.p1LastBlock) > 0 {
		spi := append(append([]byte(nil), sa.spii[:]...), sa.spir[:]...)
		dP := V1Payload{Type: V1PayloadD, Data: EncodeV1Delete(V1Delete{DOI: V1DOIIPsec, ProtoID: ProtoIKE, SPIs: [][]byte{spi}})}
		_, db := EncodeV1Payloads([]V1Payload{dP})
		mid := binary.BigEndian.Uint32(RandBytes(4))
		if mid == 0 {
			mid = 1
		}
		h1, _ := ComputeV1QMHash1(sa.prf, sa.keysV1.SKEYIDa, mid, db)
		iv := DeriveV1Phase2IV(sa.prf, sa.p1LastBlock, mid, sa.encr.BlockSize)
		wire, _, err := SealV1Encrypted(V1Header{CKYI: sa.spii, CKYR: sa.spir, ExchType: V1ExchInformational, MsgID: mid},
			[]V1Payload{{Type: V1PayloadHASH, Data: h1}, dP}, sa.encr, sa.keysV1.Ka, iv)
		if err != nil {
			return err
		}
		return c.sendIKE(tr, wire, "Informational", fmt.Sprintf("[%s] DELETE IKEv1 SA", sa.profile.Name))
	}
	return nil
}

// --- IKEv1 Initiator (Main Mode + Quick Mode) ---

func (c *Client) startV1MainMode(tr *tunnelRuntime) error {
	p := tr.profile
	ckyi := AllocIKESPI()
	sa := newIKESA(fmt.Sprintf("v1-%s", p.ID), p, true, p.Transport, tr.peer.IP, tr.peer.Port)
	sa.spii = ckyi
	sa.tcpConn = tr.tconn
	sa.localIP = localIPForConn(tr.uconn, tr.tconn)
	sa.localPort = localPortForConn(tr.uconn, tr.tconn)
	saObj := buildV1P1SA(p)
	saBody := EncodeV1SA(saObj)
	sa.saiBody = saBody
	ps := []V1Payload{
		{Type: V1PayloadSA, Data: saBody},
		{Type: V1PayloadVID, Data: VIDRFC3947},
		{Type: V1PayloadVID, Data: VIDDPD},
	}
	raw := EncodeV1Message(V1Header{CKYI: ckyi, ExchType: V1ExchIdentityProt}, ps)
	tr.mu.Lock()
	tr.sa = sa
	tr.mu.Unlock()
	return c.sendIKE(tr, raw, "MainMode", fmt.Sprintf("[%s] MM Msg1 SA+VID", p.Name))
}

func (c *Client) dispatchV1(tr *tunnelRuntime, raw []byte, h V1Header) {
	sa := tr.sa
	if sa == nil {
		return
	}
	switch h.ExchType {
	case V1ExchIdentityProt:
		c.handleV1MMResp(tr, sa, raw, h)
	case V1ExchQuickMode:
		c.handleV1QMResp(tr, sa, raw, h)
	case V1ExchInformational:
		c.handleV1InfoResp(tr, sa, raw, h)
	}
}

func (c *Client) handleV1MMResp(tr *tunnelRuntime, sa *ikeSA, raw []byte, h V1Header) {
	if h.Flags&V1FlagEncryption == 0 && sa.keysV1 == nil && len(sa.gxi) == 0 {
		// Msg 2: SA [, VID...]
		msg, err := DecodeV1Message(raw)
		if err != nil {
			return
		}
		saP, ok := msg.Find(V1PayloadSA)
		if !ok {
			return
		}
		saObj, err := DecodeV1SA(saP.Data)
		if err != nil {
			return
		}
		chosen, err := selectV1P1SA(saObj, sa.profile)
		if err != nil {
			sa.state = "ERROR"
			sa.lastError = err.Error()
			return
		}
		for _, vp := range msg.FindAll(V1PayloadVID) {
			if hex.EncodeToString(vp.Data) == hex.EncodeToString(VIDDPD) {
				sa.dpdSupported = true
			}
		}
		sa.spir = h.CKYR
		sa.encr, sa.prf, sa.p1Group, sa.ikeLifetimeS = chosen.Encr, chosen.PRF, chosen.Group, int(chosen.Life)
		sa.keSpec, _ = LookupKEByID(chosen.Group)
		ke, err := NewKEInitiator(chosen.Group)
		if err != nil {
			return
		}
		sa.keInit = ke
		sa.gxi = ke.PublicData()
		sa.ni = RandBytes(24)
		ps := []V1Payload{
			{Type: V1PayloadKE, Data: sa.gxi},
			{Type: V1PayloadNonce, Data: sa.ni},
			// RFC 3947 §3.2 order: dst first, src second.
			{Type: V1PayloadNATD, Data: ComputeV1NATD(sa.prf, sa.spii, sa.spir, tr.peer.IP, tr.peer.Port)},
			{Type: V1PayloadNATD, Data: ComputeV1NATD(sa.prf, sa.spii, sa.spir, sa.localIP, sa.localPort)},
		}
		msg3 := EncodeV1Message(V1Header{CKYI: sa.spii, CKYR: sa.spir, ExchType: V1ExchIdentityProt}, ps)
		_ = c.sendIKE(tr, msg3, "MainMode", fmt.Sprintf("[%s] MM Msg3 KE+Ni+NAT-D", sa.profile.Name))
		return
	}

	if h.Flags&V1FlagEncryption == 0 && sa.keysV1 == nil {
		// Msg 4: KE, Nr [, NAT-D...]
		msg, err := DecodeV1Message(raw)
		if err != nil {
			return
		}
		keP, okKE := msg.Find(V1PayloadKE)
		nrP, okNr := msg.Find(V1PayloadNonce)
		if !okKE || !okNr {
			return
		}
		gxy, err := sa.keInit.ComputeShared(keP.Data)
		if err != nil {
			return
		}
		keys, err := DeriveV1PSKKeys(sa.prf, sa.encr, []byte(sa.profile.PSK), sa.ni, nrP.Data, gxy, sa.gxi, keP.Data, sa.spii, sa.spir)
		if err != nil {
			return
		}
		sa.gxr, sa.gxy, sa.nr, sa.keysV1 = keP.Data, gxy, nrP.Data, keys
		sa.p1IV = append([]byte(nil), keys.InitIV...)
		natDs := msg.FindAll(V1PayloadNATD)
		if len(natDs) >= 2 {
			wantMe := ComputeV1NATD(sa.prf, sa.spii, sa.spir, sa.localIP, sa.localPort)
			wantPeer := ComputeV1NATD(sa.prf, sa.spii, sa.spir, tr.peer.IP, tr.peer.Port)
			if !ctEqual(natDs[0].Data, wantMe) || !ctEqual(natDs[1].Data, wantPeer) {
				sa.natDetected = true
			}
		}
		if sa.natDetected && tr.tconn == nil && tr.profile.NATTPort > 0 && !sa.using4500 {
			sa.using4500 = true
			tr.peer = &net.UDPAddr{IP: tr.peer.IP, Port: tr.profile.NATTPort}
			sa.peerPort = tr.profile.NATTPort
		}
		idi := V1ID{Type: IDFQDN, Data: []byte(sa.profile.LocalID)}
		if ip := net.ParseIP(sa.profile.LocalID); ip != nil {
			idi = ParseCIDRToV1ID(sa.profile.LocalID, 0, 0)
		} else if strings.Contains(sa.profile.LocalID, "@") {
			idi.Type = IDRFC822Addr
		}
		idiiBody := idi.Body()
		hashI, err := ComputeV1HashI(sa.prf, sa.keysV1.SKEYID, sa.gxi, sa.gxr, sa.spii, sa.spir, sa.saiBody, idiiBody)
		if err != nil {
			return
		}
		wire5, nextIV, err := SealV1Encrypted(
			V1Header{CKYI: sa.spii, CKYR: sa.spir, ExchType: V1ExchIdentityProt},
			[]V1Payload{{Type: V1PayloadID, Data: idiiBody}, {Type: V1PayloadHASH, Data: hashI}},
			sa.encr, sa.keysV1.Ka, sa.p1IV,
		)
		if err != nil {
			return
		}
		sa.p1IV = nextIV
		_ = c.sendIKE(tr, wire5, "MainMode", fmt.Sprintf("[%s] MM Msg5 IDii+HASH_I", sa.profile.Name))
		return
	}

	// Msg 6 (encrypted): IDir, HASH_R
	msg, lastBlock, err := OpenV1Encrypted(raw, sa.encr, sa.keysV1.Ka, sa.p1IV)
	if err != nil {
		sa.state = "ERROR"
		sa.lastError = err.Error()
		return
	}
	idP, okID := msg.Find(V1PayloadID)
	hP, okH := msg.Find(V1PayloadHASH)
	if !okID || !okH {
		return
	}
	wantR, err := ComputeV1HashR(sa.prf, sa.keysV1.SKEYID, sa.gxi, sa.gxr, sa.spii, sa.spir, sa.saiBody, idP.Data)
	if err != nil || !ctEqual(wantR, hP.Data) {
		sa.state = "ERROR"
		sa.lastError = core.Tr("IKEv1 HASH_R 验证失败", "IKEv1 HASH_R verification failed")
		c.emitSnapshot()
		return
	}
	sa.p1IV = lastBlock
	sa.p1LastBlock = lastBlock
	sa.state = "ESTABLISHED"
	sa.establishedAt = time.Now()
	sa.expiresAt = sa.establishedAt.Add(time.Duration(sa.ikeLifetimeS) * time.Second)
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("[%s] IKEv1 Main Mode 完成 (%s/%s)", "[%s] IKEv1 Main Mode complete (%s/%s)"), sa.profile.Name, sa.encr.Name, sa.prf.Name), false)
	// Proceed immediately to Quick Mode!
	_ = c.startV1QuickMode(tr)
}

func (c *Client) startV1QuickMode(tr *tunnelRuntime) error {
	sa := tr.sa
	if sa == nil || sa.keysV1 == nil || len(sa.p1LastBlock) == 0 {
		return errors.New(core.Tr("IKEv1 Phase 1 未建立", "IKEv1 Phase 1 is not established"))
	}
	mid := binary.BigEndian.Uint32(RandBytes(4))
	if mid == 0 {
		mid = 1
	}
	inSPI := c.sadb.AllocSPI()
	var pfsGroup uint16
	var pfsKE *KESession
	if sa.profile.PFSGroup != "" {
		if ks, ok := LookupKEByName(sa.profile.PFSGroup); ok && !ks.IsKEM {
			pfsGroup = ks.ID
			pfsKE, _ = NewKEInitiator(ks.ID)
		}
	}
	ni := RandBytes(24)
	saObj := buildV1P2SA(sa.profile, inSPI, sa.using4500, pfsGroup)
	after := []V1Payload{
		{Type: V1PayloadSA, Data: EncodeV1SA(saObj)},
		{Type: V1PayloadNonce, Data: ni},
	}
	if pfsKE != nil {
		after = append(after, V1Payload{Type: V1PayloadKE, Data: pfsKE.PublicData()})
	}
	idci := ParseCIDRToV1ID(sa.profile.LocalTS, 0, 0)
	idcr := ParseCIDRToV1ID(sa.profile.RemoteTS, 0, 0)
	after = append(after,
		V1Payload{Type: V1PayloadID, Data: idci.Body()},
		V1Payload{Type: V1PayloadID, Data: idcr.Body()},
	)
	if sa.profile.Mode == "transport" && sa.using4500 {
		after = append(after,
			V1Payload{Type: V1PayloadNATOA, Data: EncodeV1NATOA(sa.localIP)},
			V1Payload{Type: V1PayloadNATOA, Data: EncodeV1NATOA(tr.peer.IP)},
		)
	}
	_, afterBytes := EncodeV1Payloads(after)
	h1, err := ComputeV1QMHash1(sa.prf, sa.keysV1.SKEYIDa, mid, afterBytes)
	if err != nil {
		return err
	}
	ps := append([]V1Payload{{Type: V1PayloadHASH, Data: h1}}, after...)
	iv := DeriveV1Phase2IV(sa.prf, sa.p1LastBlock, mid, sa.encr.BlockSize)
	wire, nextIV, err := SealV1Encrypted(V1Header{CKYI: sa.spii, CKYR: sa.spir, ExchType: V1ExchQuickMode, MsgID: mid}, ps, sa.encr, sa.keysV1.Ka, iv)
	if err != nil {
		return err
	}
	sa.qms[mid] = &ikeV1QMState{mid: mid, iv: nextIV, ni: ni, inSPI: inSPI, ke: pfsKE, idci: idci, idcr: idcr}
	return c.sendIKE(tr, wire, "QuickMode", fmt.Sprintf("[%s] QM Msg1 (mode=%s, SPI=0x%08X)", sa.profile.Name, sa.profile.Mode, inSPI))
}

func (c *Client) handleV1QMResp(tr *tunnelRuntime, sa *ikeSA, raw []byte, h V1Header) {
	qm, ok := sa.qms[h.MsgID]
	if !ok {
		return
	}
	msg, nextIV, err := OpenV1Encrypted(raw, sa.encr, sa.keysV1.Ka, qm.iv)
	if err != nil || len(msg.Payloads) < 3 || msg.Payloads[0].Type != V1PayloadHASH {
		return
	}
	after, err := RawAfterFirstPayload(msg.Header.NextPayload, msg.Payloads)
	if err != nil {
		return
	}
	wantH2, err := ComputeV1QMHash2(sa.prf, sa.keysV1.SKEYIDa, h.MsgID, qm.ni, after)
	if err != nil || !ctEqual(wantH2, msg.Payloads[0].Data) {
		c.logSys("ERROR", fmt.Sprintf(core.Tr("[%s] IKEv1 QM Msg2 HASH(2) 校验失败", "[%s] IKEv1 QM Msg2 HASH(2) verification failed"), sa.profile.Name), true)
		return
	}
	saP, okSA := msg.Find(V1PayloadSA)
	nrP, okNr := msg.Find(V1PayloadNonce)
	if !okSA || !okNr {
		return
	}
	saObj, err := DecodeV1SA(saP.Data)
	if err != nil {
		return
	}
	chosen, err := selectV1P2SA(saObj, sa.profile, qm.inSPI)
	if err != nil {
		return
	}
	var outSPI uint32
	if len(saObj.Proposals[0].SPI) == 4 {
		outSPI = binary.BigEndian.Uint32(saObj.Proposals[0].SPI)
	}
	var gqm []byte
	if keP, okKE := msg.Find(V1PayloadKE); okKE && qm.ke != nil {
		gqm, err = qm.ke.ComputeShared(keP.Data)
		if err != nil {
			return
		}
	}
	h3, err := ComputeV1QMHash3(sa.prf, sa.keysV1.SKEYIDa, h.MsgID, qm.ni, nrP.Data)
	if err != nil {
		return
	}
	wire3, _, err := SealV1Encrypted(
		V1Header{CKYI: sa.spii, CKYR: sa.spir, ExchType: V1ExchQuickMode, MsgID: h.MsgID},
		[]V1Payload{{Type: V1PayloadHASH, Data: h3}}, sa.encr, sa.keysV1.Ka, nextIV,
	)
	if err != nil {
		return
	}
	_ = c.sendIKE(tr, wire3, "QuickMode", fmt.Sprintf("[%s] QM Msg3 HASH(3)", sa.profile.Name))

	// Client outbound = peer inSPI (outSPI); Client inbound = our inSPI (qm.inSPI).
	encOut, intOut, err := DeriveV1QuickKeymat(sa.prf, sa.keysV1.SKEYIDd, gqm, ProtoESP, outSPI, qm.ni, nrP.Data, chosen.Encr, chosen.Integ)
	if err != nil {
		return
	}
	encIn, intIn, err := DeriveV1QuickKeymat(sa.prf, sa.keysV1.SKEYIDd, gqm, ProtoESP, qm.inSPI, qm.ni, nrP.Data, chosen.Encr, chosen.Integ)
	if err != nil {
		return
	}
	now := time.Now()
	sa.children[qm.inSPI] = &ChildSA{
		ID: fmt.Sprintf("ch-%08X", qm.inSPI), ProfileID: sa.profile.ID, Proto: ProtoESP, Mode: chosen.Mode,
		InSPI: qm.inSPI, OutSPI: outSPI, Encr: chosen.Encr, Integ: chosen.Integ, ESN: false,
		LocalTS: []V2TrafficSelector{V1IDToV2TS(qm.idci)}, RemoteTS: []V2TrafficSelector{V1IDToV2TS(qm.idcr)},
		EncKeyIn: encIn, IntKeyIn: intIn, EncKeyOut: encOut, IntKeyOut: intOut,
		InReplay: NewReplayWindow(false, 64), CreatedAt: now, ExpiresAt: now.Add(time.Duration(chosen.Life) * time.Second),
	}
	delete(sa.qms, h.MsgID)
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("[%s] IKEv1 Quick Mode 完成 SPI=0x%08X (%s/%s)", "[%s] IKEv1 Quick Mode complete SPI=0x%08X (%s/%s)"), sa.profile.Name, qm.inSPI, chosen.Mode, chosen.Encr.Name), false)
	c.emitSnapshot()
}

func (c *Client) handleV1InfoResp(tr *tunnelRuntime, sa *ikeSA, raw []byte, h V1Header) {
	if sa.keysV1 == nil || len(sa.p1LastBlock) == 0 || h.Flags&V1FlagEncryption == 0 {
		return
	}
	iv := DeriveV1Phase2IV(sa.prf, sa.p1LastBlock, h.MsgID, sa.encr.BlockSize)
	msg, _, err := OpenV1Encrypted(raw, sa.encr, sa.keysV1.Ka, iv)
	if err != nil {
		return
	}
	for _, p := range msg.Payloads {
		if p.Type == V1PayloadN {
			if n, nerr := DecodeV1Notify(p.Data); nerr == nil && n.Type == V1NRUThereAck {
				c.logSys("DPD", fmt.Sprintf(core.Tr("[%s] 收到 IKEv1 DPD R-U-THERE-ACK", "[%s] Received IKEv1 DPD R-U-THERE-ACK"), sa.profile.Name), false)
			}
		}
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	var sas []IKESAView
	for _, tr := range c.tunnels {
		if tr.sa != nil {
			sas = append(sas, tr.sa.viewLocked())
		}
	}
	lastErr := c.lastErr
	c.mu.RUnlock()
	sort.Slice(sas, func(i, j int) bool { return sas[i].ProfileID < sas[j].ProfileID })
	return map[string]any{
		"running": running,
		"config":  cfg,
		"sas":     sas,
		"status": map[string]any{
			"state":     condStr(running, "connected", "stopped"),
			"lastError": lastErr,
			"totalTx":   c.totalTx.Load(),
			"totalRx":   c.totalRx.Load(),
			"totalErr":  c.totalErr.Load(),
		},
		"algorithms": map[string]any{
			"encr":  AllEncrNames(),
			"prf":   AllPRFNames(),
			"integ": AllIntegNames(),
			"ke":    AllKENames(),
		},
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("ipsec:client", c.SnapshotMap())
	}
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: "ipsec-client", FC: fc, Summary: summary, IsError: isErr})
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
		Fields:    DescribeIPsecFields(raw),
		IsError:   isErr,
	})
}
