package netflow

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type captureHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *captureHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *captureHost) Emit(string, any)     {}
func (h *captureHost) NotifyStopped(string) {}
func (h *captureHost) ConfigDir() string    { return h.dir }
func (h *captureHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	var count int
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		count++
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
			continue
		}
		for j, f := range l.Fields {
			if strings.TrimSpace(f.Name) == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if count == 0 {
		t.Errorf("%s produced 0 TX/RX logs", label)
	}
}

func waitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func TestNetFlow9CodecTemplateOptionsDataAndMissing(t *testing.T) {
	req := NF9SendRequest{
		SourceID:        42,
		TemplateID:      256,
		IncludeTemplate: true,
		IncludeData:     true,
		IncludeOptions:  true,
		Flows: []FlowSpec{
			{
				SrcIP:     "10.1.2.3",
				DstIP:     "10.4.5.6",
				SrcPort:   12345,
				DstPort:   443,
				Protocol:  6,
				TCPFlags:  0x18,
				Direction: 0,
				InputIf:   1,
				OutputIf:  2,
				Bytes:     65536,
				Packets:   50,
				SrcVLAN:   100,
				DstVLAN:   200,
			},
		},
	}
	raw := BuildNetFlow9Packet(42, 7, 12345, 1700000000, req, 10, 25)
	env, err := DecodeNetFlow9(raw, "127.0.0.1:9999", nil)
	if err != nil {
		t.Fatalf("decode nf9: %v", err)
	}
	if env.Version != 9 || env.DomainID != 42 || env.SeqNum != 7 {
		t.Fatalf("unexpected header: %+v", env)
	}
	if len(env.Templates) != 2 {
		t.Fatalf("expected 2 templates (data + options), got %d", len(env.Templates))
	}
	if len(env.Flows) != 1 || env.Flows[0].SrcIP != "10.1.2.3" || env.Flows[0].DstPort != 443 || env.Flows[0].Bytes != 65536 {
		t.Fatalf("unexpected decoded flow: %+v", env.Flows)
	}
	if env.Flows[0].ProtocolName != "TCP" || env.Flows[0].Direction != "ingress" || env.Flows[0].SrcVLAN != 100 {
		t.Fatalf("unexpected flow attributes: %+v", env.Flows[0])
	}
	if len(env.Options) != 1 {
		t.Fatalf("expected 1 options record, got %d", len(env.Options))
	}

	// Data-only without template must produce a missing-template alert.
	dataOnly := BuildNetFlow9Packet(42, 8, 12500, 1700000001, NF9SendRequest{
		SourceID:        42,
		TemplateID:      399,
		IncludeTemplate: false,
		IncludeData:     true,
		Flows:           req.Flows,
	}, 11, 26)
	env2, err := DecodeNetFlow9(dataOnly, "127.0.0.1:9999", nil)
	if err != nil {
		t.Fatalf("decode data-only nf9: %v", err)
	}
	if len(env2.MissingTmpls) != 1 || env2.MissingTmpls[0].TemplateID != 399 {
		t.Fatalf("expected missing template 399 alert, got %+v", env2.MissingTmpls)
	}

	// IPv6 template round-trip.
	v6 := BuildNetFlow9Packet(9, 1, 2000, 1700000002, NF9SendRequest{
		TemplateID:      260,
		IncludeTemplate: true,
		IncludeData:     true,
		IPv6:            true,
		Flows: []FlowSpec{{
			SrcIP: "2001:db8::1", DstIP: "2001:db8::2", SrcPort: 5000, DstPort: 53, Protocol: 17, Bytes: 1200, Packets: 4, IPv6: true,
		}},
	}, 1, 1)
	env6, err := DecodeNetFlow9(v6, "127.0.0.1:9999", nil)
	if err != nil || len(env6.Flows) != 1 || env6.Flows[0].SrcIP != "2001:db8::1" || env6.Flows[0].DstIP != "2001:db8::2" {
		t.Fatalf("ipv6 round-trip failed: err=%v flows=%+v", err, env6.Flows)
	}
}

func TestIPFIXCodecEnterpriseVarLenOptionsAndWithdrawal(t *testing.T) {
	longApp := strings.Repeat("x", 260) // triggers 0xFF + 2B varlen encoding (>254B)
	req := IPFIXSendRequest{
		ObsDomainID:     77,
		TemplateID:      258,
		IncludeTemplate: true,
		IncludeData:     true,
		IncludeOptions:  true,
		EnterpriseIE:    true,
		EnterprisePEN:   DemoEnterprisePEN,
		Flows: []FlowSpec{{
			SrcIP:        "192.0.2.5",
			DstIP:        "198.51.100.8",
			SrcPort:      40000,
			DstPort:      8443,
			Protocol:     6,
			TCPFlags:     0x12,
			Direction:    1,
			Bytes:        99999,
			Packets:      80,
			AppName:      longApp,
			AppLatencyMs: 37,
		}},
	}
	raw, dataRecs := BuildIPFIXMessage(77, 100, 1700000100, req, 50)
	if dataRecs != 2 { // 1 flow + 1 options record
		t.Fatalf("expected 2 data records, got %d", dataRecs)
	}
	env, err := DecodeIPFIX(raw, "127.0.0.1:4739", nil)
	if err != nil {
		t.Fatalf("decode ipfix: %v", err)
	}
	if env.Version != 10 || env.DomainID != 77 || env.SeqNum != 100 || env.DataRecordCount != 2 {
		t.Fatalf("unexpected ipfix header: %+v", env)
	}
	if len(env.Flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(env.Flows))
	}
	f := env.Flows[0]
	if !f.Enterprise || f.AppName != longApp || f.AppLatencyMs != 37 || f.Direction != "egress" {
		t.Fatalf("unexpected enterprise flow decode: ent=%v appLen=%d lat=%d dir=%s", f.Enterprise, len(f.AppName), f.AppLatencyMs, f.Direction)
	}
	// Verify Enterprise bit is set in wire bytes.
	if len(env.Templates) != 2 || !env.Templates[0].Fields[len(env.Templates[0].Fields)-1].Enterprise {
		t.Fatalf("expected enterprise flag in decoded template: %+v", env.Templates)
	}
	if env.Templates[0].Fields[len(env.Templates[0].Fields)-1].EnterpriseNumber != DemoEnterprisePEN {
		t.Fatalf("unexpected PEN: %+v", env.Templates[0].Fields)
	}
	if len(env.Options) != 1 {
		t.Fatalf("expected 1 options record, got %d", len(env.Options))
	}

	// Single withdrawal & All-templates withdrawal.
	w1 := BuildIPFIXTemplateWithdrawal(77, 102, 1700000101, 258, false)
	ew1, err := DecodeIPFIX(w1, "127.0.0.1:4739", nil)
	if err != nil || len(ew1.WithdrawnIDs) != 1 || ew1.WithdrawnIDs[0] != 258 {
		t.Fatalf("single withdrawal decode failed: err=%v env=%+v", err, ew1)
	}
	wAll := BuildIPFIXTemplateWithdrawal(77, 102, 1700000102, 0, true)
	ewAll, err := DecodeIPFIX(wAll, "127.0.0.1:4739", nil)
	if err != nil || !ewAll.WithdrawAll {
		t.Fatalf("all-template withdrawal decode failed: err=%v env=%+v", err, ewAll)
	}
}

type byteByByteReader struct {
	data []byte
	pos  int
}

func (r *byteByByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, bytes.ErrTooLarge
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

func TestIPFIXTCPFramingCoalescingAndFragmentation(t *testing.T) {
	m1, _ := BuildIPFIXMessage(1, 0, 1700000001, IPFIXSendRequest{TemplateID: 256, IncludeTemplate: true, IncludeData: true, Flows: []FlowSpec{defaultSampleFlow(false, false)}}, 0)
	m2, _ := BuildIPFIXMessage(1, 1, 1700000002, IPFIXSendRequest{TemplateID: 256, IncludeData: true, EnterpriseIE: true, IncludeTemplate: true, Flows: []FlowSpec{defaultSampleFlow(false, true)}}, 1)
	stream := append(append([]byte(nil), m1...), m2...)

	// 1. Coalesced stream.
	rCoalesced := bytes.NewReader(stream)
	got1, err := ReadIPFIXStreamFrame(rCoalesced)
	if err != nil || !bytes.Equal(got1, m1) {
		t.Fatalf("coalesced frame 1 mismatch: err=%v len=%d/%d", err, len(got1), len(m1))
	}
	got2, err := ReadIPFIXStreamFrame(rCoalesced)
	if err != nil || !bytes.Equal(got2, m2) {
		t.Fatalf("coalesced frame 2 mismatch: err=%v len=%d/%d", err, len(got2), len(m2))
	}

	// 2. Byte-by-byte fragmentation.
	rFrag := &byteByByteReader{data: stream}
	fg1, err := ReadIPFIXStreamFrame(rFrag)
	if err != nil || !bytes.Equal(fg1, m1) {
		t.Fatalf("frag frame 1 mismatch: err=%v len=%d/%d", err, len(fg1), len(m1))
	}
	fg2, err := ReadIPFIXStreamFrame(rFrag)
	if err != nil || !bytes.Equal(fg2, m2) {
		t.Fatalf("frag frame 2 mismatch: err=%v len=%d/%d", err, len(fg2), len(m2))
	}
}

func TestSFlow5XDRFlowAndCounterCodec(t *testing.T) {
	for _, expanded := range []bool{false, true} {
		req := SFlowSendRequest{
			AgentAddr:      "10.20.30.40",
			SubAgentID:     3,
			SourceID:       10,
			Expanded:       expanded,
			IncludeFlow:    true,
			IncludeCounter: true,
			IncludeProc:    true,
			SamplingRate:   512,
			SrcMAC:         "02:11:22:33:44:55",
			DstMAC:         "02:aa:bb:cc:dd:ee",
			VLAN:           123,
			SrcIP:          "192.0.2.100",
			DstIP:          "198.51.100.200",
			Protocol:       6,
			SrcPort:        50100,
			DstPort:        443,
			TCPFlags:       0x18,
			FrameLength:    1514,
			InputIf:        5,
			OutputIf:       8,
			IfIndex:        10,
			IfSpeedMbps:    10000,
			InOctets:       123456789012,
			OutOctets:      987654321098,
			InUcastPkts:    42000,
			OutUcastPkts:   31000,
			InErrors:       3,
			OutErrors:      1,
		}
		raw := BuildSFlow5Datagram(15, 7, 4, 98765, req)
		env, err := DecodeSFlow5(raw, "127.0.0.1:6343")
		if err != nil {
			t.Fatalf("expanded=%v decode sflow5: %v", expanded, err)
		}
		if env.Version != 5 || env.AgentAddr != "10.20.30.40" || env.DomainID != 3 || env.SeqNum != 15 {
			t.Fatalf("expanded=%v unexpected header: %+v", expanded, env)
		}
		if len(env.Flows) != 1 || len(env.Counters) != 1 {
			t.Fatalf("expanded=%v expected 1 flow + 1 counter, got %d/%d", expanded, len(env.Flows), len(env.Counters))
		}
		fr := env.Flows[0]
		if fr.SrcIP != "192.0.2.100" || fr.DstIP != "198.51.100.200" || fr.SrcPort != 50100 || fr.DstPort != 443 || fr.SrcVLAN != 123 || fr.SamplingRate != 512 {
			t.Fatalf("expanded=%v unexpected flow: %+v", expanded, fr)
		}
		if !strings.Contains(fr.TCPFlagsStr, "PSH") || !strings.Contains(fr.TCPFlagsStr, "ACK") {
			t.Fatalf("expected PSH|ACK flags, got %q", fr.TCPFlagsStr)
		}
		ctr := env.Counters[0]
		if ctr.IfIndex != 10 || ctr.IfSpeed != 10_000_000_000 || ctr.InOctets != 123456789012 || ctr.OutOctets != 987654321098 || !ctr.HasProcessor || ctr.CPU5sPct != 23.5 {
			t.Fatalf("expanded=%v unexpected counter: %+v", expanded, ctr)
		}
	}
}

func TestE2EAllThreeFormatsTemplateIsolationAlertsAndFields(t *testing.T) {
	nf9Port := freeUDPPort(t)
	ipfixUDPPort := freeUDPPort(t)
	ipfixTCPPort := freeTCPPort(t)
	sflowPort := freeUDPPort(t)

	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := ServerConfig{
		Host:               "127.0.0.1",
		Format:             FormatAll,
		Transport:          TransportBoth,
		NetFlow9Port:       nf9Port,
		IPFIXPort:          ipfixUDPPort,
		IPFIXTCPEnabled:    true,
		IPFIXTCPPort:       ipfixTCPPort,
		SFlowPort:          sflowPort,
		TemplateTimeoutSec: 600,
		RingBufferSize:     200,
		Governance:         core.DefaultGovernanceConfig(),
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("start collector: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	// 1. NetFlow v9 Exporter: Template+Data (dom=1), Data-only using cached template (dom=1),
	//    different domain dom=2 reusing template ID 256 with IPv6 (no collision!), missing template 399, seq gap!
	chNF9 := &captureHost{dir: t.TempDir()}
	cNF9 := NewClient(chNF9)
	if err := cNF9.Start(ClientConfig{Host: "127.0.0.1", Format: FormatNetFlow9, Transport: TransportUDP, Port: nf9Port, SourceID: 1}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cNF9.Stop() }()
	_, err := cNF9.SendNetFlow9(NF9SendRequest{SourceID: 1, TemplateID: 256, IncludeTemplate: true, IncludeData: true, Flows: []FlowSpec{{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1000, DstPort: 80, Protocol: 6, Bytes: 2048, Packets: 10}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = cNF9.SendNetFlow9(NF9SendRequest{SourceID: 1, TemplateID: 256, IncludeTemplate: false, IncludeData: true, Flows: []FlowSpec{{SrcIP: "10.0.0.3", DstIP: "10.0.0.4", SrcPort: 2000, DstPort: 443, Protocol: 6, Bytes: 4096, Packets: 20}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = cNF9.SendNetFlow9(NF9SendRequest{SourceID: 2, TemplateID: 256, IncludeTemplate: true, IncludeData: true, IPv6: true, Flows: []FlowSpec{{SrcIP: "2001:db8::a", DstIP: "2001:db8::b", SrcPort: 3000, DstPort: 53, Protocol: 17, Bytes: 512, Packets: 2, IPv6: true}}})
	if err != nil {
		t.Fatal(err)
	}
	// Missing template 399 + seq jump +5.
	_, err = cNF9.SendNetFlow9(NF9SendRequest{SourceID: 1, TemplateID: 399, IncludeTemplate: false, IncludeData: true, SeqJump: 5})
	if err != nil {
		t.Fatal(err)
	}

	// 2. IPFIX Exporter over UDP (Enterprise IE + template-only does NOT bump seq + withdrawal).
	chIPFIX := &captureHost{dir: t.TempDir()}
	cIPFIX := NewClient(chIPFIX)
	if err := cIPFIX.Start(ClientConfig{Host: "127.0.0.1", Format: FormatIPFIX, Transport: TransportUDP, Port: ipfixUDPPort, ObsDomainID: 10}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cIPFIX.Stop() }()
	// Template only (DataRecordCount=0, seq=0).
	if _, err := cIPFIX.SendIPFIX(IPFIXSendRequest{ObsDomainID: 10, TemplateID: 258, IncludeTemplate: true, EnterpriseIE: true}); err != nil {
		t.Fatal(err)
	}
	// Data only (seq=0 still! MUST NOT trigger false seq gap!).
	if _, err := cIPFIX.SendIPFIX(IPFIXSendRequest{ObsDomainID: 10, TemplateID: 258, IncludeData: true, EnterpriseIE: true, Flows: []FlowSpec{{SrcIP: "172.16.0.1", DstIP: "172.16.0.2", SrcPort: 1111, DstPort: 8080, Protocol: 6, Bytes: 9000, Packets: 9, AppName: "billing", AppLatencyMs: 22}}}); err != nil {
		t.Fatal(err)
	}
	// Withdraw template 258 then send data-only -> must trigger missing template!
	if _, err := cIPFIX.SendIPFIX(IPFIXSendRequest{ObsDomainID: 10, TemplateID: 258, WithdrawOnly: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := cIPFIX.SendIPFIX(IPFIXSendRequest{ObsDomainID: 10, TemplateID: 258, IncludeData: true, EnterpriseIE: true}); err != nil {
		t.Fatal(err)
	}

	// 3. sFlow v5 Exporter (Flow + Counter + seq jump).
	chSF := &captureHost{dir: t.TempDir()}
	cSF := NewClient(chSF)
	if err := cSF.Start(ClientConfig{Host: "127.0.0.1", Format: FormatSFlow5, Transport: TransportUDP, Port: sflowPort, AgentAddr: "10.9.9.1"}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cSF.Stop() }()
	if _, err := cSF.SendPreset("sflow_combined"); err != nil {
		t.Fatal(err)
	}
	if _, err := cSF.SendPreset("sflow_seq_gap"); err != nil {
		t.Fatal(err)
	}

	waitFor(t, 2*time.Second, "collector processes all 3 formats", func() bool {
		snap := srv.SnapshotMap()
		st := snap["stats"].(map[string]any)
		return st["nf9Packets"].(uint64) == 4 &&
			st["ipfixPackets"].(uint64) == 4 &&
			st["sflowPackets"].(uint64) == 2
	})

	snap := srv.SnapshotMap()
	flows := snap["flows"].([]FlowRecord)
	// Expected: NF9(3 decoded) + IPFIX(1 decoded before withdraw) + sFlow(2) = 6 flows.
	if len(flows) != 6 {
		t.Fatalf("expected 6 decoded flows, got %d: %+v", len(flows), flows)
	}
	ctrs := snap["counters"].([]InterfaceCounter)
	if len(ctrs) != 1 || ctrs[0].InOctets != 10240000 || !ctrs[0].HasProcessor {
		t.Fatalf("unexpected counters: %+v", ctrs)
	}
	miss := snap["missingTemplates"].([]MissingTemplateAlert)
	if len(miss) != 2 {
		t.Fatalf("expected 2 missing-template alerts (NF9#399 + withdrawn IPFIX#258), got %d: %+v", len(miss), miss)
	}
	seqAlerts := snap["seqAlerts"].([]SeqAlert)
	if len(seqAlerts) != 2 { // NF9 seq gap + sFlow seq gap; IPFIX template-only had NO false gap!
		t.Fatalf("expected exactly 2 seq gaps (NF9 + sFlow, NO false IPFIX gap), got %d: %+v", len(seqAlerts), seqAlerts)
	}
	talkers := snap["topTalkers"].([]TopTalker)
	if len(talkers) == 0 || talkers[0].Bytes < 9000 {
		t.Fatalf("unexpected topTalkers: %+v", talkers)
	}

	// Verify TX/RX Fields audit on server and all 3 clients.
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "nf9-client", chNF9.snapshot())
	assertAllTXRXHaveFields(t, "ipfix-client", chIPFIX.snapshot())
	assertAllTXRXHaveFields(t, "sflow-client", chSF.snapshot())
}

func TestIPFIXTCPStopPromptlyReconnectAndFaultInjection(t *testing.T) {
	tcpPort := freeTCPPort(t)
	sh1 := &captureHost{dir: t.TempDir()}
	srv1 := NewServer(sh1)
	scfg := ServerConfig{
		Host:               "127.0.0.1",
		Format:             FormatIPFIX,
		Transport:          TransportTCP,
		IPFIXTCPPort:       tcpPort,
		TemplateTimeoutSec: 600,
		Governance:         core.DefaultGovernanceConfig(),
	}
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := ClientConfig{
		Host:                "127.0.0.1",
		Format:              FormatIPFIX,
		Transport:           TransportTCP,
		Port:                tcpPort,
		ObsDomainID:         5,
		AutoReconnect:       true,
		ReconnectIntervalMs: 500,
	}
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	if _, err := cli.SendIPFIX(IPFIXSendRequest{ObsDomainID: 5, TemplateID: 256, IncludeTemplate: true, IncludeData: true}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "TCP flow decoded", func() bool {
		return len(srv1.SnapshotMap()["flows"].([]FlowRecord)) == 1
	})

	// Stop server while TCP client is connected and idle -> MUST return < 2s.
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1.Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srv1.Stop() hung > 2s with open IPFIX TCP client")
	}

	// Client must detect idle disconnect promptly.
	waitFor(t, 2*time.Second, "client SYS DISCONNECT", func() bool {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(l.FC, "DISC") {
				return true
			}
		}
		return false
	})

	// Restart server with fault injection rules (drop, corrupt_checksum, truncate).
	sh2 := &captureHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "r-drop", Enabled: true, Op: "ipfix", Action: core.FaultDrop, Remaining: 1},
		{ID: "r-corrupt", Enabled: true, Op: "ipfix", Action: core.FaultCorruptChecksum, Remaining: 1},
		{ID: "r-trunc", Enabled: true, Op: "ipfix", Action: core.FaultTruncate, Remaining: 1},
	}
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	waitFor(t, 4*time.Second, "client auto-reconnect", func() bool {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(l.FC, "RECONN") {
				return true
			}
		}
		return false
	})

	// Send 3 packets triggering drop, corrupt, truncate.
	for i := 0; i < 3; i++ {
		if _, err := cli.SendIPFIX(IPFIXSendRequest{ObsDomainID: 5, TemplateID: 256, IncludeTemplate: true, IncludeData: true}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	waitFor(t, 2*time.Second, "3 fault hits", func() bool {
		st := srv2.SnapshotMap()["stats"].(map[string]any)
		return st["faultHits"].(uint64) == 3 && st["faultDropped"].(uint64) == 1 && st["malformed"].(uint64) == 3
	})
	assertAllTXRXHaveFields(t, "srv2-faults", sh2.snapshot())
}

func TestConfigPersistenceAndBilingual(t *testing.T) {
	dir := t.TempDir()
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("netflow factory not registered")
	}
	if info := f.Info(); info.ID != "netflow" || info.DefaultPort != 2055 {
		t.Fatalf("unexpected Info(): %+v", info)
	}
	sh := &captureHost{dir: dir}
	inst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := inst.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Ensure JSON marshaling succeeds and contains no raw byte slice corruption.
	jb, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	if !strings.Contains(string(jb), "netflow-server.json") {
		t.Fatalf("expected configPath in snapshot: %s", string(jb))
	}

	// Bilingual switch check.
	orig := core.GetLanguage()
	defer core.SetLanguage(orig)

	core.SetLanguage(core.LangEnUS)
	_, derrEn := DecodeNetFlow9([]byte{0, 1}, "127.0.0.1:1", nil)
	if derrEn == nil || !strings.Contains(derrEn.Error(), "too short") {
		t.Fatalf("expected English error, got: %v", derrEn)
	}
	core.SetLanguage(core.LangZhCN)
	_, derrZh := DecodeNetFlow9([]byte{0, 1}, "127.0.0.1:1", nil)
	if derrZh == nil || !strings.Contains(derrZh.Error(), "过短") {
		t.Fatalf("expected Chinese error, got: %v", derrZh)
	}

	// Check malformed raw packet logging has non-empty Fields.
	bad := make([]byte, 12)
	binary.BigEndian.PutUint16(bad[0:2], 99)
	sum, fc, fields, isErr := DescribeEnvelopeFields(bad, nil, FormatIPFIX, fmt.Errorf("bad version"))
	if !isErr || len(fields) == 0 || fc == "" || sum == "" {
		t.Fatalf("malformed describe invalid: sum=%q fc=%q fields=%d isErr=%v", sum, fc, len(fields), isErr)
	}
	_ = hex.EncodeToString(bad)
}
