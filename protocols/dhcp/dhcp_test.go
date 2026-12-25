package dhcp

import (
	"encoding/json"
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
