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
}

func TestMultiClientDORAAndRFC2131Flows(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("dhcp not registered")
	}
	dir := t.TempDir()
	port := freeUDP(t)
	sh := &testHost{dir: dir}
	ch := &testHost{dir: t.TempDir()}

	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ServerConfigFileName)); err != nil {
		t.Fatalf("expected auto-created %s: %v", ServerConfigFileName, err)
	}
	scfg := map[string]any{
		"host": "127.0.0.1", "port": port, "transport": "udp",
		"serverId": "192.168.100.1", "poolStart": "192.168.100.10", "poolEnd": "192.168.100.30",
		"subnetMask": "255.255.255.0", "gateway": "192.168.100.1", "leaseSec": 120,
		"reservations": []map[string]any{{"mac": "02:00:5E:10:00:01", "ip": "192.168.100.15", "hostname": "reserved-1"}},
	}
	sraw, _ := json.Marshal(scfg)
	if err := srvInst.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvInst.Stop() }()

	cliInst, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}
	craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp", "clientPort": 0, "autoRenew": false, "staggerMs": 10})
	if err := cliInst.Start(craw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliInst.Stop() }()

	srv := srvInst.(*serverInstance).server
	cli := cliInst.(*clientInstance).client

	// Add 7 more -> total 10 virtual DHCP clients!
	if _, err := cli.AddClients(7, "02:00:5E:10:00", "sim-", "ProtoSim", false, ""); err != nil {
		t.Fatal(err)
	}
	if sent := cli.AcquireAll(); sent != 10 {
		t.Fatalf("expected 10 DISCOVER sent, got %d", sent)
	}
	time.Sleep(500 * time.Millisecond)

	snap := cli.SnapshotMap()
	clients := snap["clients"].([]VirtualClient)
	seenIP := make(map[string]bool)
	var firstID string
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
		}
	}

	// RENEW & REBIND & INIT-REBOOT (valid + invalid subnet NAK)
	if err := cli.Renew(firstID, false); err != nil {
		t.Fatal(err)
	}
	if err := cli.InitReboot(firstID, "10.0.0.99"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if srv.nakCount.Load() == 0 {
		t.Fatal("expected DHCPNAK for out-of-subnet INIT-REBOOT")
	}

	// INFORM must return ACK with yiaddr=0 and NO Option 51
	if err := cli.Inform(clients[1].ID); err != nil {
		t.Fatal(err)
	}
	// DECLINE marks IP unavailable, RELEASE frees IP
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

	// Stop() completes < 2s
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
	_ = cliInst.Stop()
}
