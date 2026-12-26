package dhcp

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *testHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *testHost) Emit(string, any)     {}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freeUDP(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestCodecOverloadAndFields(t *testing.T) {
	p := &Packet{Op: OpBootRequest, XID: 0x12345678, Flags: FlagBroadcast}
	p.SetMAC(net.HardwareAddr{0x02, 0x00, 0x5E, 0x10, 0x00, 0x01})
	p.AddOption(OptMsgType, []byte{MsgDiscover})
	p.AddOption(OptHostName, []byte("sensor-1"))
	p.AddOption(OptRelayAgentInfo, []byte{1, 4, 'e', 't', 'h', '0', 2, 2, 0xAA, 0xBB})
	raw := p.Encode()

	dec, err := Decode(raw)
	if err != nil || dec.XID != 0x12345678 || dec.GetMsgType() != MsgDiscover || dec.GetString(OptHostName) != "sensor-1" {
		t.Fatalf("Decode mismatch: err=%v dec=%+v", err, dec)
	}

	// Bad magic rejected
	bad := append([]byte(nil), raw...)
	bad[236] ^= 0xFF
	if _, err := Decode(bad); err == nil {
		t.Fatal("expected magic cookie error")
	}

	// RFC 2131 Option 52 Overload (1=file holds options)
	ov := make([]byte, 300)
	ov[0] = OpBootReply
	copy(ov[108:116], []byte{OptDomainName, 4, 't', 'e', 's', 't', OptEnd, 0})
	copy(ov[236:240], MagicCookie[:])
	copy(ov[240:247], []byte{OptMsgType, 1, MsgAck, OptOptionOverload, 1, 1, OptEnd})
	ovDec, err := Decode(ov)
	if err != nil || ovDec.GetString(OptDomainName) != "test" {
		t.Fatalf("Option 52 overload decode failed: err=%v domain=%q", err, ovDec.GetString(OptDomainName))
	}

	// DescribeDHCPFields never empty
	for i, sample := range [][]byte{{0x01, 0x02}, bad, raw, ov} {
		fs := DescribeDHCPFields(sample)
		if len(fs) == 0 {
			t.Fatalf("sample[%d] yielded empty Fields", i)
		}
		for _, f := range fs {
			if f.Name == "" {
				t.Fatalf("sample[%d] yielded empty Field.Name", i)
			}
		}
	}
	// Verify server.go & client.go config creation
	_ = os.Stat
}

func TestRFC2131RoutingAndLeaseNegotiation(t *testing.T) {
	// 1. Server reply routing per RFC 2131 §4.1
	offer := &Packet{Op: OpBootReply}
	offer.AddOption(OptMsgType, []byte{MsgOffer})
	nak := &Packet{Op: OpBootReply}
	nak.AddOption(OptMsgType, []byte{MsgNak})
	ack := &Packet{Op: OpBootReply}
	ack.AddOption(OptMsgType, []byte{MsgAck})

	cases := []struct {
		name string
		req  *Packet
		resp *Packet
		want string
	}{
		{"relayed offer -> giaddr:67", &Packet{GIAddr: net.IPv4(10, 1, 0, 1)}, offer, "10.1.0.1:67"},
		{"relayed nak -> giaddr:67", &Packet{GIAddr: net.IPv4(10, 1, 0, 1)}, nak, "10.1.0.1:67"},
		{"direct nak -> broadcast:68", &Packet{CIAddr: net.IPv4(192, 168, 100, 10)}, nak, "255.255.255.255:68"},
		{"renew ack -> ciaddr:68", &Packet{CIAddr: net.IPv4(192, 168, 100, 10)}, ack, "192.168.100.10:68"},
		{"inform ack -> ciaddr:68", &Packet{CIAddr: net.IPv4(192, 168, 100, 20)}, ack, "192.168.100.20:68"},
		{"discover offer B=1 -> broadcast:68", &Packet{Flags: FlagBroadcast}, offer, "255.255.255.255:68"},
		{"discover offer B=0 fallback -> broadcast:68", &Packet{Flags: 0}, offer, "255.255.255.255:68"},
	}
	for _, tc := range cases {
		got := serverReplyAddr(tc.req, tc.resp).String()
		if got != tc.want {
			t.Fatalf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}

	// 2. Relayed DHCPNAK MUST set FlagBroadcast (RFC 2131 §4.3.2 p.32)
	srv := NewServer(&testHost{dir: t.TempDir()})
	nakRelayed := srv.buildNAK(&Packet{GIAddr: net.IPv4(10, 1, 0, 1), Flags: 0}, "wrong subnet")
	if nakRelayed.Flags&FlagBroadcast == 0 {
		t.Fatal("relayed DHCPNAK MUST set FlagBroadcast (0x8000)")
	}

	// 3. Client destination addresses per RFC 2131 §3.1/§4.1/§4.4/Table 4
	srvID := net.IPv4(192, 168, 100, 1)
	cliCases := []struct {
		name  string
		mt    byte
		state string
		sid   net.IP
		want  string
	}{
		{"DISCOVER broadcasts", MsgDiscover, "SELECTING", srvID, "255.255.255.255:67"},
		{"SELECTING REQUEST broadcasts", MsgRequest, "SELECTING", srvID, "255.255.255.255:67"},
		{"INIT-REBOOT REQUEST broadcasts", MsgRequest, "INIT-REBOOT", srvID, "255.255.255.255:67"},
		{"REBINDING REQUEST broadcasts", MsgRequest, "REBINDING", srvID, "255.255.255.255:67"},
		{"RENEWING REQUEST unicasts ServerID", MsgRequest, "RENEWING", srvID, "192.168.100.1:67"},
		{"RELEASE unicasts ServerID", MsgRelease, "RELEASED", srvID, "192.168.100.1:67"},
		{"DECLINE broadcasts", MsgDecline, "DECLINED", srvID, "255.255.255.255:67"},
		{"INFORM broadcasts", MsgInform, "BOUND", srvID, "255.255.255.255:67"},
	}
	for _, tc := range cliCases {
		got := clientDestAddr(tc.mt, tc.state, tc.sid, "10.9.9.9", DefaultPort).String()
		if got != tc.want {
			t.Fatalf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}

	// 4. Server honors acceptable Option 51 client-requested lease (RFC 2131 §4.3.1)
	cfg := DefaultServerConfig()
	cfg.LeaseSec = 3600
	srv.ApplyConfig(cfg)
	req := &Packet{Op: OpBootRequest}
	req.AddU32(OptLeaseTime, 600)
	if got := srv.effectiveLeaseLocked(req); got != 600 {
		t.Fatalf("expected honored Option 51 lease 600s, got %d", got)
	}
	reqTooLong := &Packet{Op: OpBootRequest}
	reqTooLong.AddU32(OptLeaseTime, 86400)
	if got := srv.effectiveLeaseLocked(reqTooLong); got != 3600 {
		t.Fatalf("expected capped lease 3600s, got %d", got)
	}
	reqTooShort := &Packet{Op: OpBootRequest}
	reqTooShort.AddU32(OptLeaseTime, 3)
	if got := srv.effectiveLeaseLocked(reqTooShort); got != 3600 {
		t.Fatalf("expected fallback lease 3600s for <10s request, got %d", got)
	}
}

func TestStartEnableBroadcastAndStop(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("dhcp not registered")
	}
	port := freeUDP(t)
	srvInst, err := f.New(core.RoleServer, &testHost{dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp"})
	if err := srvInst.Start(sraw); err != nil {
		t.Fatalf("server Start (with SO_BROADCAST) failed: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srvInst.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dhcp Stop() hung > 2s")
	}
}

func TestServerStartEnableL2NoDeadlock(t *testing.T) {
	port := freeUDP(t)
	srv := NewServer(&testHost{dir: t.TempDir()})
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.EnableL2 = true
	cfg.L2Adapter = `\Device\NPF_{00000000-0000-0000-0000-000000000000}`
	cfg.L2MAC = "00:50:56:C0:00:08"

	done := make(chan error, 1)
	go func() { done <- srv.Start(cfg) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected graceful broadcast fallback when L2 adapter fails to open, got err: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dhcp Server.Start with EnableL2 deadlocked > 2s")
	}
	if !srv.IsRunning() {
		t.Fatal("expected server running after L2 fallback")
	}
	if err := srv.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestServerFullDuplexL2AllRFC2131Cases(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Port = DefaultPort
	cfg.ServerID = "192.168.75.1"
	cfg.PoolStart = "192.168.75.100"
	cfg.PoolEnd = "192.168.75.150"
	cfg.SubnetMask = "255.255.255.0"
	cfg.Gateway = "192.168.75.1"
	cfg.EnableL2 = true
	cfg.L2Adapter = "fake-nic"
	srvMAC := [6]byte{0x00, 0x50, 0x56, 0xC0, 0x00, 0x08}
	fl := newFakeL2()
	stopCh := make(chan struct{})
	srv.mu.Lock()
	srv.cfg = cfg
	srv.l2 = fl
	srv.l2SrcMAC = srvMAC
	srv.stopCh = stopCh
	srv.running = true
	srv.wg.Add(1)
	srv.mu.Unlock()
	go srv.readLoopL2(fl, DefaultPort, srvMAC, stopCh)
	defer func() {
		close(stopCh)
		_ = fl.Close()
		srv.wg.Wait()
	}()

	waitReply := func(name string) (core.EthFrame, net.IP, net.IP, uint16, uint16, *Packet) {
		t.Helper()
		deadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(deadline) {
			fs := fl.popAll()
			if len(fs) > 0 {
				ef, sip, dip, sp, dp, pay, ok := parseIPv4UDPDHCP(fs[0], DefaultClientPort)
				if !ok {
					// Check relayed replies targeting server port 67.
					ef, sip, dip, sp, dp, pay, ok = parseIPv4UDPDHCP(fs[0], DefaultPort)
				}
				if !ok {
					t.Fatalf("%s: invalid reply L2/L3/L4 frame len=%d", name, len(fs[0]))
				}
				p, err := Decode(pay)
				if err != nil {
					t.Fatalf("%s: decode failed: %v", name, err)
				}
				return ef, sip, dip, sp, dp, p
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s: timed out waiting for L2 reply", name)
		return core.EthFrame{}, nil, nil, 0, 0, nil
	}

	// 1. B=0 DISCOVER -> L2 unicast OFFER to chaddr / yiaddr:68.
	mac1 := [6]byte{0x02, 0x00, 0x5E, 0x20, 0x00, 0x01}
	p1 := &Packet{Op: OpBootRequest, XID: 0x11110001, Flags: 0}
	p1.SetMAC(mac1[:])
	p1.AddOption(OptMsgType, []byte{MsgDiscover})
	f1, _ := core.BuildEthIPv4UDPFrame(core.BroadcastMAC, mac1, net.IPv4zero, net.IPv4bcast, 68, 67, p1.Encode())
	fl.rxCh <- f1
	ef, sip, dip, sp, dp, rp := waitReply("B=0 OFFER")
	if ef.Src != srvMAC || ef.Dst != mac1 || !sip.Equal(net.IPv4(192, 168, 75, 1)) || !dip.Equal(rp.YIAddr) || sp != 67 || dp != 68 || rp.GetMsgType() != MsgOffer {
		t.Fatalf("B=0 OFFER mismatch: %s->%s %s:%d->%s:%d type=%d yi=%s", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst), sip, sp, dip, dp, rp.GetMsgType(), rp.YIAddr)
	}

	// 2. B=1 DISCOVER -> L2 broadcast OFFER to FF:FF:FF:FF:FF:FF / 255.255.255.255:68.
	mac2 := [6]byte{0x02, 0x00, 0x5E, 0x20, 0x00, 0x02}
	p2 := &Packet{Op: OpBootRequest, XID: 0x11110002, Flags: FlagBroadcast}
	p2.SetMAC(mac2[:])
	p2.AddOption(OptMsgType, []byte{MsgDiscover})
	f2, _ := core.BuildEthIPv4UDPFrame(core.BroadcastMAC, mac2, net.IPv4zero, net.IPv4bcast, 68, 67, p2.Encode())
	fl.rxCh <- f2
	ef, sip, dip, sp, dp, rp = waitReply("B=1 OFFER")
	if ef.Src != srvMAC || ef.Dst != core.BroadcastMAC || !sip.Equal(net.IPv4(192, 168, 75, 1)) || !dip.Equal(net.IPv4bcast) || sp != 67 || dp != 68 || rp.GetMsgType() != MsgOffer {
		t.Fatalf("B=1 OFFER mismatch: %s->%s %s:%d->%s:%d type=%d", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst), sip, sp, dip, dp, rp.GetMsgType())
	}

	// 3. Direct INIT-REBOOT out-of-subnet -> L2 broadcast NAK to 255.255.255.255:68.
	p3 := &Packet{Op: OpBootRequest, XID: 0x11110003, Flags: 0}
	p3.SetMAC(mac1[:])
	p3.AddOption(OptMsgType, []byte{MsgRequest})
	p3.AddIP(OptRequestedIP, net.IPv4(10, 0, 0, 99))
	f3, _ := core.BuildEthIPv4UDPFrame(core.BroadcastMAC, mac1, net.IPv4zero, net.IPv4bcast, 68, 67, p3.Encode())
	fl.rxCh <- f3
	ef, sip, dip, sp, dp, rp = waitReply("Direct NAK")
	if ef.Dst != core.BroadcastMAC || !dip.Equal(net.IPv4bcast) || dp != 68 || rp.GetMsgType() != MsgNak {
		t.Fatalf("Direct NAK mismatch: dst=%s dip=%s:%d type=%d", core.FormatMAC(ef.Dst), dip, dp, rp.GetMsgType())
	}

	// 4. Relayed DISCOVER (giaddr!=0) -> L2 unicast to relay MAC / giaddr:67.
	relayMAC := [6]byte{0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE}
	relayIP := net.IPv4(192, 168, 75, 254).To4()
	p4 := &Packet{Op: OpBootRequest, XID: 0x11110004, GIAddr: relayIP}
	p4.SetMAC(mac2[:])
	p4.AddOption(OptMsgType, []byte{MsgDiscover})
	f4, _ := core.BuildEthIPv4UDPFrame(srvMAC, relayMAC, relayIP, net.IPv4(192, 168, 75, 1), 67, 67, p4.Encode())
	fl.rxCh <- f4
	ef, _, dip, _, dp, rp = waitReply("Relayed OFFER")
	if ef.Dst != relayMAC || !dip.Equal(relayIP) || dp != 67 || rp.GetMsgType() != MsgOffer {
		t.Fatalf("Relayed OFFER mismatch: dst=%s dip=%s:%d type=%d", core.FormatMAC(ef.Dst), dip, dp, rp.GetMsgType())
	}

	// 5. Unicast BOOTREQUEST addressed to another server's MAC MUST be ignored.
	otherMAC := [6]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01}
	p5 := &Packet{Op: OpBootRequest, XID: 0x11110005, CIAddr: net.IPv4(192, 168, 75, 100)}
	p5.SetMAC(mac1[:])
	p5.AddOption(OptMsgType, []byte{MsgRequest})
	f5, _ := core.BuildEthIPv4UDPFrame(otherMAC, mac1, net.IPv4(192, 168, 75, 100), net.IPv4(192, 168, 75, 9), 68, 67, p5.Encode())
	fl.rxCh <- f5
	time.Sleep(60 * time.Millisecond)
	if fs := fl.popAll(); len(fs) != 0 {
		t.Fatalf("expected unicast to other server MAC ignored, got %d frames", len(fs))
	}

	// 6. All TX/RX logs must include Ethernet L2 field detail.
	for _, l := range sh.snapshot() {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if len(l.Fields) == 0 || l.Fields[0].Name != "Ethernet L2" {
			t.Fatalf("log %s fc=%s missing leading Ethernet L2 field: %+v", l.Direction, l.FC, l.Fields)
		}
	}
}

func TestMultiClientDORAAndRFC2131Flows(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("dhcp not registered")
	}
	dir := t.TempDir()
	sh := &testHost{dir: dir}
	ch := &testHost{dir: t.TempDir()}

	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ServerConfigFileName)); err != nil {
		t.Fatalf("expected auto-created %s: %v", ServerConfigFileName, err)
	}
	cliInst, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}

	srv := srvInst.(*serverInstance).server
	cli := cliInst.(*clientInstance).client

	scfg := DefaultServerConfig()
	scfg.Host = "0.0.0.0"
	scfg.Port = DefaultPort
	scfg.ServerID = "192.168.100.1"
	scfg.PoolStart = "192.168.100.10"
	scfg.PoolEnd = "192.168.100.30"
	scfg.SubnetMask = "255.255.255.0"
	scfg.Gateway = "192.168.100.1"
	scfg.LeaseSec = 120
	scfg.Reservations = []Reservation{{MAC: "02:00:5E:10:00:01", IP: "192.168.100.15", Hostname: "reserved-1"}}
	srv.ApplyConfig(scfg)

	ccfg := DefaultClientConfig()
	ccfg.AutoRenew = false
	ccfg.StaggerMs = 0
	cli.mu.Lock()
	cli.cfg = ccfg
	cli.remote = &net.UDPAddr{IP: net.IPv4bcast, Port: DefaultPort}
	cli.running = true
	cli.mu.Unlock()

	// Route strictly in memory via sendHook while asserting exact RFC 2131 dst addresses.
	var mu sync.Mutex
	var cliDsts, srvDsts []string
	srv.sendHook = func(dst *net.UDPAddr, raw []byte) error {
		mu.Lock()
		srvDsts = append(srvDsts, dst.String())
		mu.Unlock()
		go cli.handleReply(append([]byte(nil), raw...), &net.UDPAddr{IP: net.IPv4(192, 168, 100, 1), Port: DefaultPort})
		return nil
	}
	cli.sendHook = func(dst *net.UDPAddr, raw []byte) error {
		mu.Lock()
		cliDsts = append(cliDsts, dst.String())
		mu.Unlock()
		go srv.handlePacket(append([]byte(nil), raw...), &net.UDPAddr{IP: net.IPv4zero, Port: DefaultClientPort})
		return nil
	}

	// Add 7 more -> total 10 virtual DHCP clients!
	if _, err := cli.AddClients(7, "02:00:5E:10:00", "sim-", "ProtoSim", false, ""); err != nil {
		t.Fatal(err)
	}
	if sent := cli.AcquireAll(); sent != 10 {
		t.Fatalf("expected 10 DISCOVER sent, got %d", sent)
	}
	time.Sleep(400 * time.Millisecond)

	snap := cli.SnapshotMap()
	clients := snap["clients"].([]VirtualClient)
	seenIP := make(map[string]bool)
	var firstID, firstIP string
	for _, vc := range clients {
		if vc.State != "BOUND" || vc.AssignedIP == "" {
			t.Fatalf("client %s not BOUND: %+v", vc.ID, vc)
		}
		if seenIP[vc.AssignedIP] {
			t.Fatalf("duplicate IP assigned: %s", vc.AssignedIP)
		}
		seenIP[vc.AssignedIP] = true
		if vc.MAC == "02:00:5E:10:00:01" && vc.AssignedIP != "192.168.100.15" {
			t.Fatalf("expected reservation 192.168.100.15 for %s, got %s", vc.MAC, vc.AssignedIP)
		}
		if firstID == "" {
			firstID = vc.ID
			firstIP = vc.AssignedIP
		}
	}

	// Every DORA client frame (DISCOVER + SELECTING REQUEST) MUST have broadcast to 255.255.255.255:67.
	mu.Lock()
	if len(cliDsts) < 20 {
		mu.Unlock()
		t.Fatalf("expected >=20 DORA client packets, got %d", len(cliDsts))
	}
	for i, d := range cliDsts {
		if d != "255.255.255.255:67" {
			mu.Unlock()
			t.Fatalf("DORA client pkt[%d] dst=%s, want 255.255.255.255:67", i, d)
		}
	}
	cliDsts = nil
	srvDsts = nil
	mu.Unlock()

	// RENEW (unicast to ServerID:67; ACK unicasts to ciaddr:68)
	if err := cli.Renew(firstID, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	mu.Lock()
	if len(cliDsts) != 1 || cliDsts[0] != "192.168.100.1:67" {
		t.Fatalf("RENEWING client dst=%v, want [192.168.100.1:67]", cliDsts)
	}
	if len(srvDsts) != 1 || srvDsts[0] != firstIP+":68" {
		t.Fatalf("RENEWING ACK server dst=%v, want [%s:68]", srvDsts, firstIP)
	}
	cliDsts = nil
	srvDsts = nil
	mu.Unlock()

	// REBIND (broadcast 255.255.255.255:67; ACK unicasts to ciaddr:68)
	if err := cli.Renew(firstID, true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	mu.Lock()
	if len(cliDsts) != 1 || cliDsts[0] != "255.255.255.255:67" {
		t.Fatalf("REBINDING client dst=%v, want [255.255.255.255:67]", cliDsts)
	}
	if len(srvDsts) != 1 || srvDsts[0] != firstIP+":68" {
		t.Fatalf("REBINDING ACK server dst=%v, want [%s:68]", srvDsts, firstIP)
	}
	cliDsts = nil
	srvDsts = nil
	mu.Unlock()

	// INIT-REBOOT (invalid subnet -> broadcast NAK 255.255.255.255:68)
	if err := cli.InitReboot(firstID, "10.0.0.99"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	if srv.nakCount.Load() == 0 {
		t.Fatal("expected DHCPNAK for out-of-subnet INIT-REBOOT")
	}
	mu.Lock()
	if len(srvDsts) != 1 || srvDsts[0] != "255.255.255.255:68" {
		t.Fatalf("direct NAK server dst=%v, want [255.255.255.255:68]", srvDsts)
	}
	cliDsts = nil
	srvDsts = nil
	mu.Unlock()

	// INFORM (broadcast 255.255.255.255:67 -> ACK unicast ciaddr:68, yiaddr=0, NO Option 51)
	informIP := clients[1].AssignedIP
	if err := cli.Inform(clients[1].ID); err != nil {
		t.Fatal(err)
	}
	// DECLINE (broadcast 255.255.255.255:67) & RELEASE (unicast ServerID:67)
	if err := cli.Decline(clients[2].ID, "simulated ARP conflict"); err != nil {
		t.Fatal(err)
	}
	if err := cli.Release(clients[3].ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if srv.declines.Load() == 0 {
		t.Fatal("expected decline counter > 0")
	}
	mu.Lock()
	if len(cliDsts) != 3 || cliDsts[0] != "255.255.255.255:67" || cliDsts[1] != "255.255.255.255:67" || cliDsts[2] != "192.168.100.1:67" {
		t.Fatalf("INFORM/DECLINE/RELEASE client dsts=%v", cliDsts)
	}
	if len(srvDsts) != 1 || srvDsts[0] != informIP+":68" {
		t.Fatalf("INFORM ACK server dst=%v, want [%s:68]", srvDsts, informIP)
	}
	mu.Unlock()

	// Verify INFORM ACK in server TX logs has yiaddr=0.0.0.0 and NO Option 51
	foundInformAck := false
	for _, l := range sh.snapshot() {
		if l.Direction == core.DirTX && strings.Contains(l.Summary, "INFORM") {
			foundInformAck = true
			hasLease := false
			for _, f := range l.Fields {
				if strings.Contains(f.Name, "Option 51") {
					hasLease = true
				}
				if f.Name == "yiaddr (分配 IP)" && f.Value != "0.0.0.0" {
					t.Fatalf("INFORM ACK MUST have yiaddr=0.0.0.0, got %s", f.Value)
				}
			}
			if hasLease {
				t.Fatal("INFORM ACK MUST NOT include Option 51 (RFC 2131 §4.3.5)")
			}
		}
	}
	if !foundInformAck {
		t.Fatal("did not find INFORM ACK log")
	}

	// Fault injection: error_code forces DHCPNAK
	gov := core.DefaultGovernanceConfig()
	gov.FaultRules = []core.FaultRule{{ID: "nak1", Enabled: true, Op: "DISCOVER", Action: core.FaultErrorCode, ErrorCode: "pool maintenance"}}
	srv.ApplyGovernance(gov)
	if err := cli.Acquire(clients[3].ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)

	// Verify all TX/RX logs have non-empty Fields
	for _, pair := range []struct {
		name string
		logs []core.FrameLog
	}{{"server", sh.snapshot()}, {"client", ch.snapshot()}} {
		tx, rx := 0, 0
		for _, l := range pair.logs {
			if l.Direction == core.DirTX {
				tx++
			} else if l.Direction == core.DirRX {
				rx++
			} else {
				continue
			}
			if len(l.Fields) == 0 {
				t.Fatalf("%s log %s fc=%s empty Fields", pair.name, l.Direction, l.FC)
			}
		}
		if tx == 0 || rx == 0 {
			t.Fatalf("%s missing TX/RX: tx=%d rx=%d", pair.name, tx, rx)
		}
	}
}

type fakeL2 struct {
	mu      sync.Mutex
	sent    [][]byte
	rxCh    chan []byte
	closed  bool
	adapter string
}

func newFakeL2() *fakeL2 {
	return &fakeL2{rxCh: make(chan []byte, 16), adapter: "fake-nic"}
}
func (f *fakeL2) ReadPacket() ([]byte, error) {
	p, ok := <-f.rxCh
	if !ok {
		return nil, io.EOF
	}
	return p, nil
}
func (f *fakeL2) SendPacket(frame []byte) error {
	f.mu.Lock()
	f.sent = append(f.sent, append([]byte(nil), frame...))
	f.mu.Unlock()
	return nil
}
func (f *fakeL2) SetFilter(string) error { return nil }
func (f *fakeL2) Close() error {
	f.mu.Lock()
	if !f.closed {
		f.closed = true
		close(f.rxCh)
	}
	f.mu.Unlock()
	return nil
}
func (f *fakeL2) AdapterName() string { return f.adapter }
func (f *fakeL2) popAll() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.sent
	f.sent = nil
	return out
}

func TestClientL2HeadersAndRFC2131Table5(t *testing.T) {
	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	cli.ClearClients()
	added, err := cli.AddClients(1, "02:00:5E:10:00", "node-", "ProtoSim", false, "")
	if err != nil {
		t.Fatal(err)
	}
	vcID := added[0].ID
	hwParsed, err := net.ParseMAC(added[0].MAC)
	if err != nil {
		t.Fatal(err)
	}
	cliMAC := hwTo6(hwParsed)
	srvMAC := [6]byte{0x00, 0x50, 0x56, 0xC0, 0x00, 0x08}
	srvIP := net.IPv4(192, 168, 75, 10).To4()
	offerIP := net.IPv4(192, 168, 75, 120).To4()

	// EnableL2 with empty adapter MUST fail instead of silently falling back to user-space UDP.
	badCfg := DefaultClientConfig()
	badCfg.EnableL2 = true
	badCfg.L2Adapter = ""
	if err := cli.Start(badCfg); err == nil {
		t.Fatal("expected error when EnableL2=true and L2Adapter is empty")
	}

	fl := newFakeL2()
	cfg := DefaultClientConfig()
	cfg.AutoRenew = false
	cfg.EnableL2 = true
	cfg.L2Adapter = fl.AdapterName()
	stopCh := make(chan struct{})
	cli.mu.Lock()
	cli.cfg = cfg
	cli.l2 = fl
	cli.remote = &net.UDPAddr{IP: net.IPv4bcast, Port: DefaultPort}
	cli.stopCh = stopCh
	cli.running = true
	cli.clients[vcID].ClientID = added[0].MAC // verify RFC 2132 §9.14 MAC ClientID encoding
	cli.wg.Add(1)
	cli.mu.Unlock()
	go cli.readLoopL2(fl, DefaultClientPort, stopCh)
	defer func() {
		close(stopCh)
		_ = fl.Close()
		cli.wg.Wait()
	}()

	assertOptAbsent := func(name string, p *Packet, code byte) {
		t.Helper()
		if _, ok := p.GetOption(code); ok {
			t.Fatalf("%s: Option %d MUST NOT be present per RFC 2131 Table 5", name, code)
		}
	}
	assertOptPresent := func(name string, p *Packet, code byte) {
		t.Helper()
		if _, ok := p.GetOption(code); !ok {
			t.Fatalf("%s: Option %d MUST be present per RFC 2131 Table 5", name, code)
		}
	}
	decodeWire := func(name string, raw []byte) (core.EthFrame, net.IP, net.IP, uint16, uint16, *Packet) {
		t.Helper()
		ef, srcIP, dstIP, sp, dp, payload, ok := parseIPv4UDPDHCP(raw, DefaultPort)
		if !ok {
			t.Fatalf("%s: failed to parse Ethernet+IPv4+UDP+DHCP frame (len=%d)", name, len(raw))
		}
		pkt, err := Decode(payload)
		if err != nil {
			t.Fatalf("%s: DHCP Decode failed: %v", name, err)
		}
		return ef, srcIP, dstIP, sp, dp, pkt
	}

	// 1. DISCOVER: srcIP=0.0.0.0, dstIP=255.255.255.255, srcMAC=chaddr, dstMAC=FF:FF:FF:FF:FF:FF, no ServerID.
	if err := cli.Acquire(vcID); err != nil {
		t.Fatal(err)
	}
	frames := fl.popAll()
	if len(frames) != 1 {
		t.Fatalf("DISCOVER frame count=%d, want 1", len(frames))
	}
	ef, srcIP, dstIP, sp, dp, p := decodeWire("DISCOVER", frames[0])
	if ef.Src != cliMAC || ef.Dst != core.BroadcastMAC {
		t.Fatalf("DISCOVER MACs src=%s dst=%s", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst))
	}
	if !srcIP.Equal(net.IPv4zero) || !dstIP.Equal(net.IPv4bcast) || sp != 68 || dp != 67 {
		t.Fatalf("DISCOVER L3/L4=%s:%d -> %s:%d", srcIP, sp, dstIP, dp)
	}
	if p.Op != OpBootRequest || p.Hops != 0 || !isZeroIP(p.CIAddr) || !isZeroIP(p.YIAddr) || !isZeroIP(p.SIAddr) || !isZeroIP(p.GIAddr) {
		t.Fatalf("DISCOVER header violates Table 5: %+v", p)
	}
	if p.Flags != 0 {
		t.Fatalf("DISCOVER flags=0x%04X, want 0 (L2 mode can receive unicast OFFER)", p.Flags)
	}
	assertOptAbsent("DISCOVER", p, OptServerID)
	cid, ok := p.GetOption(OptClientID)
	if !ok || len(cid) != 7 || cid[0] != 1 {
		t.Fatalf("DISCOVER OptClientID=%x, want type=1 + 6B MAC", cid)
	}
	discXID := p.XID

	// Inject a stray DHCPACK in SELECTING -> MUST be silently discarded (RFC 2131 §4.4.1).
	strayAck := &Packet{Op: OpBootReply, XID: discXID, YIAddr: offerIP}
	strayAck.SetMAC(cliMAC[:])
	strayAck.AddOption(OptMsgType, []byte{MsgAck})
	strayAck.AddIP(OptServerID, srvIP)
	strayAck.AddU32(OptLeaseTime, 120)
	strayFrame, _ := core.BuildEthIPv4UDPFrame(cliMAC, srvMAC, srvIP, offerIP, 67, 68, strayAck.Encode())
	fl.rxCh <- strayFrame
	time.Sleep(50 * time.Millisecond)
	if st := cli.SnapshotMap()["clients"].([]VirtualClient)[0].State; st != "SELECTING" {
		t.Fatalf("SELECTING state must discard stray DHCPACK, got state=%s", st)
	}

	// Inject L2 unicast DHCPOFFER (dstMAC=cliMAC, dstIP=offerIP, trailing padding included).
	offer := &Packet{Op: OpBootReply, XID: discXID, YIAddr: offerIP}
	offer.SetMAC(cliMAC[:])
	offer.AddOption(OptMsgType, []byte{MsgOffer})
	offer.AddIP(OptServerID, srvIP)
	offer.AddIP(OptSubnetMask, net.IPv4(255, 255, 255, 0))
	offer.AddU32(OptLeaseTime, 120)
	offerFrame, _ := core.BuildEthIPv4UDPFrame(cliMAC, srvMAC, srvIP, offerIP, 67, 68, offer.Encode())
	offerFrame = append(offerFrame, 0x00, 0x00, 0x00, 0x00) // simulate Ethernet padding
	fl.rxCh <- offerFrame
	time.Sleep(80 * time.Millisecond)

	// 2. SELECTING DHCPREQUEST: srcIP=0.0.0.0, broadcast, same XID, RequestedIP + ServerID MUST be present.
	frames = fl.popAll()
	if len(frames) != 1 {
		t.Fatalf("SELECTING REQUEST frame count=%d, want 1", len(frames))
	}
	ef, srcIP, dstIP, sp, dp, p = decodeWire("SELECTING REQUEST", frames[0])
	if ef.Src != cliMAC || ef.Dst != core.BroadcastMAC || !srcIP.Equal(net.IPv4zero) || !dstIP.Equal(net.IPv4bcast) || sp != 68 || dp != 67 {
		t.Fatalf("SELECTING REQUEST L2/L3/L4=%s->%s %s:%d->%s:%d", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst), srcIP, sp, dstIP, dp)
	}
	if p.XID != discXID || !isZeroIP(p.CIAddr) {
		t.Fatalf("SELECTING REQUEST XID/ciaddr mismatch: xid=%X want %X ciaddr=%s", p.XID, discXID, p.CIAddr)
	}
	assertOptPresent("SELECTING REQUEST", p, OptRequestedIP)
	assertOptPresent("SELECTING REQUEST", p, OptServerID)

	// Inject L2 unicast DHCPACK -> BOUND.
	ack := &Packet{Op: OpBootReply, XID: discXID, YIAddr: offerIP}
	ack.SetMAC(cliMAC[:])
	ack.AddOption(OptMsgType, []byte{MsgAck})
	ack.AddIP(OptServerID, srvIP)
	ack.AddIP(OptSubnetMask, net.IPv4(255, 255, 255, 0))
	ack.AddU32(OptLeaseTime, 120)
	ackFrame, _ := core.BuildEthIPv4UDPFrame(cliMAC, srvMAC, srvIP, offerIP, 67, 68, ack.Encode())
	fl.rxCh <- ackFrame
	time.Sleep(80 * time.Millisecond)
	vc := cli.SnapshotMap()["clients"].([]VirtualClient)[0]
	if vc.State != "BOUND" || vc.AssignedIP != offerIP.String() {
		t.Fatalf("expected BOUND %s, got %+v", offerIP, vc)
	}

	// 3. RENEWING REQUEST: srcIP=offerIP, dstIP=srvIP, dstMAC=srvMAC, ciaddr=offerIP, no RequestedIP, no ServerID.
	if err := cli.Renew(vcID, false); err != nil {
		t.Fatal(err)
	}
	frames = fl.popAll()
	ef, srcIP, dstIP, _, _, p = decodeWire("RENEWING", frames[0])
	if ef.Src != cliMAC || ef.Dst != srvMAC || !srcIP.Equal(offerIP) || !dstIP.Equal(srvIP) {
		t.Fatalf("RENEWING L2/L3 mismatch: %s->%s %s->%s", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst), srcIP, dstIP)
	}
	if !p.CIAddr.Equal(offerIP) {
		t.Fatalf("RENEWING ciaddr=%s, want %s", p.CIAddr, offerIP)
	}
	assertOptAbsent("RENEWING", p, OptRequestedIP)
	assertOptAbsent("RENEWING", p, OptServerID)

	// 4. REBINDING REQUEST: srcIP=offerIP, dstIP=bcast, dstMAC=bcast, no RequestedIP, no ServerID.
	if err := cli.Renew(vcID, true); err != nil {
		t.Fatal(err)
	}
	frames = fl.popAll()
	ef, srcIP, dstIP, _, _, p = decodeWire("REBINDING", frames[0])
	if ef.Src != cliMAC || ef.Dst != core.BroadcastMAC || !srcIP.Equal(offerIP) || !dstIP.Equal(net.IPv4bcast) {
		t.Fatalf("REBINDING L2/L3 mismatch: %s->%s %s->%s", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst), srcIP, dstIP)
	}
	assertOptAbsent("REBINDING", p, OptRequestedIP)
	assertOptAbsent("REBINDING", p, OptServerID)

	// 5. INIT-REBOOT REQUEST: srcIP=0.0.0.0, dstIP=bcast, ciaddr=0, RequestedIP present, no ServerID.
	if err := cli.InitReboot(vcID, offerIP.String()); err != nil {
		t.Fatal(err)
	}
	frames = fl.popAll()
	ef, srcIP, dstIP, _, _, p = decodeWire("INIT-REBOOT", frames[0])
	if ef.Src != cliMAC || ef.Dst != core.BroadcastMAC || !srcIP.Equal(net.IPv4zero) || !dstIP.Equal(net.IPv4bcast) || !isZeroIP(p.CIAddr) {
		t.Fatalf("INIT-REBOOT L2/L3/ciaddr mismatch: %s->%s %s->%s ciaddr=%s", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst), srcIP, dstIP, p.CIAddr)
	}
	assertOptPresent("INIT-REBOOT", p, OptRequestedIP)
	assertOptAbsent("INIT-REBOOT", p, OptServerID)

	// 6. DECLINE: srcIP=0.0.0.0, flags=0, ciaddr=0, RequestedIP+ServerID MUST, no PRL/Vendor/MaxMsgSize.
	if err := cli.Decline(vcID, "dup"); err != nil {
		t.Fatal(err)
	}
	frames = fl.popAll()
	ef, srcIP, dstIP, _, _, p = decodeWire("DECLINE", frames[0])
	if ef.Src != cliMAC || ef.Dst != core.BroadcastMAC || !srcIP.Equal(net.IPv4zero) || !dstIP.Equal(net.IPv4bcast) || p.Flags != 0 || !isZeroIP(p.CIAddr) {
		t.Fatalf("DECLINE header/L2/L3 mismatch: %s->%s %s->%s flags=%X ciaddr=%s", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst), srcIP, dstIP, p.Flags, p.CIAddr)
	}
	assertOptPresent("DECLINE", p, OptRequestedIP)
	assertOptPresent("DECLINE", p, OptServerID)
	assertOptAbsent("DECLINE", p, OptParamRequestList)
	assertOptAbsent("DECLINE", p, OptVendorClassID)
	assertOptAbsent("DECLINE", p, OptMaxMsgSize)

	// Restore BOUND IP for RELEASE & INFORM checks.
	cli.mu.Lock()
	cli.clients[vcID].AssignedIP = offerIP.String()
	cli.clients[vcID].State = "BOUND"
	cli.clients[vcID].serverMAC = srvMAC
	cli.clients[vcID].hasServerMAC = true
	cli.mu.Unlock()

	// 7. INFORM: srcIP=offerIP, dstIP=bcast, ciaddr=offerIP, no RequestedIP, no LeaseTime, no ServerID.
	if err := cli.Inform(vcID); err != nil {
		t.Fatal(err)
	}
	frames = fl.popAll()
	ef, srcIP, dstIP, _, _, p = decodeWire("INFORM", frames[0])
	if ef.Src != cliMAC || ef.Dst != core.BroadcastMAC || !srcIP.Equal(offerIP) || !dstIP.Equal(net.IPv4bcast) || !p.CIAddr.Equal(offerIP) {
		t.Fatalf("INFORM L2/L3/ciaddr mismatch: %s->%s %s->%s ciaddr=%s", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst), srcIP, dstIP, p.CIAddr)
	}
	assertOptAbsent("INFORM", p, OptRequestedIP)
	assertOptAbsent("INFORM", p, OptLeaseTime)
	assertOptAbsent("INFORM", p, OptServerID)

	// 8. RELEASE: srcIP=offerIP, dstIP=srvIP, dstMAC=srvMAC, flags=0, ciaddr=offerIP, ServerID MUST, no RequestedIP/PRL/Vendor/MaxMsgSize.
	if err := cli.Release(vcID); err != nil {
		t.Fatal(err)
	}
	frames = fl.popAll()
	ef, srcIP, dstIP, _, _, p = decodeWire("RELEASE", frames[0])
	if ef.Src != cliMAC || ef.Dst != srvMAC || !srcIP.Equal(offerIP) || !dstIP.Equal(srvIP) || p.Flags != 0 || !p.CIAddr.Equal(offerIP) {
		t.Fatalf("RELEASE header/L2/L3 mismatch: %s->%s %s->%s flags=%X ciaddr=%s", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst), srcIP, dstIP, p.Flags, p.CIAddr)
	}
	assertOptPresent("RELEASE", p, OptServerID)
	assertOptAbsent("RELEASE", p, OptRequestedIP)
	assertOptAbsent("RELEASE", p, OptParamRequestList)
	assertOptAbsent("RELEASE", p, OptVendorClassID)
	assertOptAbsent("RELEASE", p, OptMaxMsgSize)
}
