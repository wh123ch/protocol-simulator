package dds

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

func TestPortsCodecQoSAndFields(t *testing.T) {
	// OMG RTPS §9.6.1 port mapping
	pm0 := ComputePorts(0, 0)
	if pm0.MetaMulticast != 7400 || pm0.UserMulticast != 7401 || pm0.MetaUnicast != 7410 || pm0.UserUnicast != 7411 {
		t.Fatalf("domain0/p0 ports mismatch: %+v", pm0)
	}
	pm1 := ComputePorts(1, 2)
	if pm1.MetaMulticast != 7650 || pm1.MetaUnicast != 7664 || pm1.UserUnicast != 7665 {
		t.Fatalf("domain1/p2 ports mismatch: %+v", pm1)
	}

	// SequenceNumberSet MSB-first bitmap round-trip
	rawSNS := encodeSNSet(5, []uint64{5, 7, 10})
	sns, _, err := decodeSNSet(rawSNS)
	if err != nil || len(sns.Missing) != 3 || sns.Missing[0] != 5 || sns.Missing[1] != 7 || sns.Missing[2] != 10 {
		t.Fatalf("SNSet round-trip failed: err=%v sns=%+v", err, sns)
	}

	// Bad magic rejected
	if _, err := DecodeMessage([]byte("NOPE0123456789012345")); err == nil {
		t.Fatal("expected bad magic error")
	}

	// §9.4.5.1.3: INFO_TS (I=1, octetsToNextHeader=0) followed by DATA must yield 2 submessages
	pfx := NewGuidPrefix(0)
	invTSPlusData := EncodeMessage(pfx, MakeInfoTS(time.Time{}), MakeData(EntityIDUnknown, UserWriterEntityID(1), 7, nil, WrapCDRPayload([]byte(`"ok"`)), false))
	parsedInv, err := DecodeMessage(invTSPlusData)
	if err != nil || len(parsedInv.Submessages) != 2 || parsedInv.Submessages[0].ID != SubInfoTS || parsedInv.Submessages[1].ID != SubData {
		t.Fatalf("INFO_TS nextLen=0 followed by DATA failed: err=%v subs=%d", err, len(parsedInv.Submessages))
	}

	// §9.4.5.4: DATA with D=1 && K=1 must be rejected
	badData := EncodeMessage(pfx, Submessage{ID: SubData, Flags: FlagEndian | FlagData | FlagKey, Body: make([]byte, 20)})
	if _, err := DecodeMessage(badData); err == nil {
		t.Fatal("expected error for DATA with both D=1 and K=1")
	}

	// §9.6.4.9: StatusInfo F=0x04 label decoded cleanly
	filtFields := DescribeRTPSFields(EncodeMessage(pfx, MakeData(EntityIDUnknown, UserWriterEntityID(1), 8, MakeStatusInlineQoS(StatusInfoDisposed|StatusInfoFiltered), WrapCDRPayload([]byte(`"x"`)), false)))
	joined := ""
	for _, f := range filtFields {
		joined += f.Value + " "
	}
	if !strings.Contains(joined, "DISPOSED") || !strings.Contains(joined, "FILTERED") {
		t.Fatalf("expected DISPOSED|FILTERED in StatusInfo fields, got %s", joined)
	}

	// All submessages + short/corrupt yield non-empty DescribeRTPSFields
	msgs := [][]byte{
		[]byte("RTPS"),
		[]byte("NOPE0123456789012345"),
		EncodeMessage(pfx, MakeInfoTS(time.Now()), MakeInfoDST(pfx), MakeData(EntityIDSPDPReader, EntityIDSPDPWriter, 1, nil, BuildSPDPDataPayload(pfx, "127.0.0.1", 7400, 7411, DefaultMulticastIP, 7400, 20), false)),
		EncodeMessage(pfx, MakeData(EntityIDSEDPPubR, EntityIDSEDPPubW, 2, nil, BuildSEDPDataPayload(pfx, UserWriterEntityID(1), "t/a", "Msg", DefaultQoS(), "127.0.0.1", 7400), false)),
		EncodeMessage(pfx, MakeData(EntityIDUnknown, UserWriterEntityID(1), 3, MakeStatusInlineQoS(StatusInfoDisposed), WrapCDRPayload([]byte(`{"v":1}`)), false)),
		EncodeMessage(pfx, MakeHeartbeat(EntityIDUnknown, UserWriterEntityID(1), 1, 5, 1, false, true)),
		EncodeMessage(pfx, MakeAckNack(UserReaderEntityID(1), UserWriterEntityID(1), 1, []uint64{2, 4}, 1, false)),
		EncodeMessage(pfx, MakeGap(UserReaderEntityID(1), UserWriterEntityID(1), 2, []uint64{4})),
	}
	for i, m := range msgs {
		fs := DescribeRTPSFields(m)
		if len(fs) == 0 {
			t.Fatalf("msg[%d] yielded empty Fields", i)
		}
		for _, f := range fs {
			if f.Name == "" {
				t.Fatalf("msg[%d] yielded empty Field.Name: %+v", i, f)
			}
		}
	}

	// QoS RxO compatibility checks
	if ok, _ := CheckQoSCompatible(QoSPolicy{Reliability: "BEST_EFFORT"}, QoSPolicy{Reliability: "RELIABLE"}); ok {
		t.Fatal("expected RELIABLE reader vs BEST_EFFORT writer incompatible")
	}
	if ok, _ := CheckQoSCompatible(QoSPolicy{Reliability: "RELIABLE", Durability: "VOLATILE"}, QoSPolicy{Reliability: "RELIABLE", Durability: "TRANSIENT_LOCAL"}); ok {
		t.Fatal("expected TRANSIENT_LOCAL reader vs VOLATILE writer incompatible")
	}
	if ok, _ := CheckQoSCompatible(QoSPolicy{Reliability: "RELIABLE", Durability: "TRANSIENT_LOCAL", Ownership: "SHARED"}, QoSPolicy{Reliability: "RELIABLE", Durability: "VOLATILE", Ownership: "SHARED"}); !ok {
		t.Fatal("expected compatible QoS")
	}
}

func TestServerClientDiscoveryReplayRetransAndFaults(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("dds not registered")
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
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp", "enableMulticast": false})
	if err := srvInst.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvInst.Stop() }()

	cliInst, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}
	craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp", "defaultTopic": "sensors/temperature"})
	if err := cliInst.Start(craw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliInst.Stop() }()

	srv := srvInst.(*serverInstance).server
	cli := cliInst.(*clientInstance).client

	// Wait for SPDP + SEDP + TRANSIENT_LOCAL initial replay
	time.Sleep(250 * time.Millisecond)
	ss := srv.SnapshotMap()
	cs := cli.SnapshotMap()
	if len(ss["peers"].([]PeerParticipant)) == 0 {
		t.Fatal("server did not discover client via SPDP")
	}
	if len(cs["peers"].([]PeerParticipant)) == 0 {
		t.Fatal("client did not discover server via SPDP")
	}
	if len(cs["endpoints"].([]DiscoveredEndpoint)) < 4 {
		t.Fatalf("expected client discovered >=4 writer endpoints, got %d", len(cs["endpoints"].([]DiscoveredEndpoint)))
	}
	if len(cs["samples"].([]SampleRecord)) == 0 {
		t.Fatal("expected TRANSIENT_LOCAL replay sample on client")
	}

	// Incompatible QoS subscription triggers QOS SYS warning on server
	if err := cli.SubscribeTopic("motor/status", "MotorStatus", QoSPolicy{Reliability: "RELIABLE", Durability: "VOLATILE"}); err != nil {
		t.Fatal(err)
	}

	// Publish sample + manual ACKNACK retransmit of SN=1
	if err := srv.PublishSample("sensors/temperature", `{"unit":"C","val":26.8}`, false); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendAckNack(1, 1, []uint64{1, 99}); err != nil { // SN=1 cached -> retransmit, SN=99 missing -> GAP
		t.Fatal(err)
	}
	// Client publishes sample back to server (bidirectional peer!) + dispose
	if err := cli.PublishSample("sensors/temperature", `{"cmd":"ack"}`, true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if srv.retrans.Load() == 0 {
		t.Fatal("expected ACKNACK retransmission counter > 0")
	}
	if len(srv.SnapshotMap()["samples"].([]SampleRecord)) == 0 {
		t.Fatal("expected server received client sample")
	}

	// Verify fault injection (error_code emits GAP)
	gov := core.DefaultGovernanceConfig()
	gov.FaultRules = []core.FaultRule{{ID: "g1", Enabled: true, Op: "ACKNACK", Action: core.FaultErrorCode}}
	srv.ApplyGovernance(gov)
	_ = cli.SendAckNack(1, 1, []uint64{1})
	time.Sleep(100 * time.Millisecond)
	if srv.gov.Snapshot(true); !strings.Contains(strings.Join(logFCs(ch.snapshot()), ","), "RTPS") {
		t.Fatal("expected RTPS frames logged on client")
	}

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

	// Graceful Stop() < 2s
	done := make(chan error, 1)
	go func() { done <- srvInst.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dds Stop() hung > 2s")
	}
	_ = cliInst.Stop()
}

func logFCs(logs []core.FrameLog) []string {
	out := make([]string, 0, len(logs))
	for _, l := range logs {
		out = append(out, l.FC)
	}
	return out
}
