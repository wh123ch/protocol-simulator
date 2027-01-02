package vda5050

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type memHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *memHost) Emit(string, any)     {}
func (h *memHost) NotifyStopped(string) {}
func (h *memHost) ConfigDir() string    { return h.dir }
func (h *memHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *memHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	tx, rx := 0, 0
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if l.Direction == core.DirTX {
			tx++
		} else {
			rx++
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s fc=%q field[%d] has empty Name", label, i, l.Direction, l.FC, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestTopicParserAndSchemas(t *testing.T) {
	ti, err := ParseTopic("uagv/v2/ProtoSim/AGV-001/order")
	if err != nil {
		t.Fatalf("ParseTopic valid failed: %v", err)
	}
	if ti.InterfaceName != "uagv" || ti.MajorVersion != "v2" || ti.Manufacturer != "ProtoSim" || ti.SerialNumber != "AGV-001" || ti.Subtopic != "order" {
		t.Fatalf("unexpected TopicInfo: %+v", ti)
	}
	for _, bad := range []string{
		"uagv/v2/ProtoSim/AGV-001",
		"uagv/2/ProtoSim/AGV-001/order",
		"uagv/v2/Proto+Sim/AGV-001/order",
		"uagv/v2/ProtoSim/AGV-001/unknown",
		"$SYS/v2/a/b/state",
	} {
		if _, err := ParseTopic(bad); err == nil {
			t.Errorf("expected error for invalid topic %q", bad)
		}
	}

	h := Header{HeaderID: 1, Timestamp: FormatTimestamp(time.Now()), Version: "2.1.0", Manufacturer: "ProtoSim", SerialNumber: "AGV-001"}
	if err := ValidateConnection(ConnectionMsg{Header: h, ConnectionState: ConnOnline}); err != nil {
		t.Errorf("ValidateConnection ONLINE failed: %v", err)
	}
	if err := ValidateConnection(ConnectionMsg{Header: h, ConnectionState: ConnBroken}); err != nil {
		t.Errorf("ValidateConnection CONNECTIONBROKEN failed: %v", err)
	}
	if err := ValidateConnection(ConnectionMsg{Header: h, ConnectionState: "DISCONNECTED"}); err == nil {
		t.Errorf("expected error for non-enum DISCONNECTED")
	}

	spd := 1.5
	goodOrder := OrderMsg{
		Header: h, OrderID: "O1", OrderUpdateID: 0,
		Nodes: []Node{
			{NodeID: "N0", SequenceID: 0, Released: true, NodePosition: &NodePosition{X: 0, Y: 0, MapID: "m1"}, Actions: []Action{}},
			{NodeID: "N1", SequenceID: 2, Released: true, NodePosition: &NodePosition{X: 2, Y: 0, MapID: "m1"}, Actions: []Action{{ActionID: "a1", ActionType: "pick", BlockingType: BlockSoft}}},
			{NodeID: "N2", SequenceID: 4, Released: false, NodePosition: &NodePosition{X: 4, Y: 0, MapID: "m1"}, Actions: []Action{}},
		},
		Edges: []Edge{
			{EdgeID: "E0", SequenceID: 1, Released: true, StartNodeID: "N0", EndNodeID: "N1", MaxSpeed: &spd, Actions: []Action{}},
			{EdgeID: "E1", SequenceID: 3, Released: false, StartNodeID: "N1", EndNodeID: "N2", Actions: []Action{}},
		},
	}
	if err := ValidateOrder(goodOrder); err != nil {
		t.Errorf("ValidateOrder valid failed: %v", err)
	}
	// Released node after horizon must fail.
	badOrder := goodOrder
	badOrder.Nodes = append([]Node(nil), goodOrder.Nodes...)
	badOrder.Nodes[1].Released = false
	badOrder.Nodes[2].Released = true
	if err := ValidateOrder(badOrder); err == nil {
		t.Errorf("expected error for released node after horizon")
	}

	if err := ValidateInstantActions(InstantActionsMsg{Header: h, Actions: []Action{{ActionID: "ia1", ActionType: "startPause", BlockingType: BlockNone}}}); err != nil {
		t.Errorf("ValidateInstantActions failed: %v", err)
	}
	if err := ValidateState(StateMsg{
		Header: h, OrderID: "O1", OperatingMode: ModeAutomatic,
		NodeStates: []NodeState{}, EdgeStates: []EdgeState{}, ActionStates: []ActionState{}, Errors: []ErrorObj{},
		BatteryState: BatteryState{BatteryCharge: 80, Charging: false}, SafetyState: SafetyState{EStop: EStopNone},
	}); err != nil {
		t.Errorf("ValidateState failed: %v", err)
	}
	if err := ValidateVisualization(VisualizationMsg{Header: h, AGVPosition: &AGVPosition{X: 1, Y: 2, MapID: "m1", PositionInitialized: true}}); err != nil {
		t.Errorf("ValidateVisualization failed: %v", err)
	}
	cli := NewClient(nil)
	fs := cli.buildFactsheet(DefaultClientConfig())
	if err := ValidateFactsheet(fs); err != nil {
		t.Errorf("ValidateFactsheet failed: %v", err)
	}
}

type oneByteReader struct{ r io.Reader }

func (o oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

func TestMQTTFramingCoalescingAndFragmentation(t *testing.T) {
	p1 := EncodePublish("uagv/v2/M/S/state", bytes.Repeat([]byte("A"), 300), 1, false, false, 42)
	p2 := []byte{pktPINGREQ, 0x00}
	p3 := EncodeSuback(7, []byte{0x00, 0x01})
	combined := append(append(append([]byte(nil), p1...), p2...), p3...)

	// Read coalesced stream byte-by-byte.
	r := oneByteReader{bytes.NewReader(combined)}
	hdr, body, _, err := ReadPacket(r, maxMQTTPacketBytes)
	if err != nil {
		t.Fatalf("read p1 failed: %v", err)
	}
	topic, payload, qos, _, _, pid, err := DecodePublish(hdr, body)
	if err != nil || topic != "uagv/v2/M/S/state" || qos != 1 || pid == nil || *pid != 42 || len(payload) != 300 {
		t.Fatalf("unexpected p1: topic=%s qos=%d pid=%v len=%d err=%v", topic, qos, pid, len(payload), err)
	}
	hdr, _, _, err = ReadPacket(r, maxMQTTPacketBytes)
	if err != nil || hdr != pktPINGREQ {
		t.Fatalf("unexpected p2: hdr=0x%02X err=%v", hdr, err)
	}
	hdr, body, _, err = ReadPacket(r, maxMQTTPacketBytes)
	if err != nil || hdr != pktSUBACK || len(body) != 4 {
		t.Fatalf("unexpected p3: hdr=0x%02X len=%d err=%v", hdr, len(body), err)
	}
}

func TestE2EOrderDrivingInstantActionsAndLWT(t *testing.T) {
	port := freePort(t)
	sh := &memHost{dir: t.TempDir()}
	ch := &memHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.MaxSpeed = 6.0
	ccfg.StateIntervalMs = 200
	ccfg.VisIntervalMs = 200
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client start: %v", err)
	}

	// Wait for ONLINE + factsheet + state.
	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	waitFor("AGV ONLINE + factsheet", func() bool {
		snap := srv.SnapshotMap()
		agvs := snap["agvs"].([]FleetAGVView)
		return len(agvs) == 1 && agvs[0].ConnectionState == ConnOnline && agvs[0].Factsheet != nil && agvs[0].State != nil
	})

	// Send order: N0(0,0) -> N1(2,0,pick) -> N2(2,1,drop)
	spd := 6.0
	_, err := srv.SendOrder(SendOrderReq{
		Manufacturer: "ProtoSim", SerialNumber: "AGV-001", OrderID: "ORD-E2E", OrderUpdateID: 0,
		Nodes: []Node{
			{NodeID: "N0", SequenceID: 0, Released: true, NodePosition: &NodePosition{X: 0, Y: 0, MapID: DefaultMapID}, Actions: []Action{}},
			{NodeID: "N1", SequenceID: 2, Released: true, NodePosition: &NodePosition{X: 2, Y: 0, MapID: DefaultMapID}, Actions: []Action{{ActionID: "a-pick", ActionType: "pick", BlockingType: BlockSoft}}},
			{NodeID: "N2", SequenceID: 4, Released: true, NodePosition: &NodePosition{X: 2, Y: 1, MapID: DefaultMapID}, Actions: []Action{{ActionID: "a-drop", ActionType: "drop", BlockingType: BlockSoft}}},
		},
		Edges: []Edge{
			{EdgeID: "E0", SequenceID: 1, Released: true, StartNodeID: "N0", EndNodeID: "N1", MaxSpeed: &spd, Actions: []Action{}},
			{EdgeID: "E1", SequenceID: 3, Released: true, StartNodeID: "N1", EndNodeID: "N2", MaxSpeed: &spd, Actions: []Action{}},
		},
	})
	if err != nil {
		t.Fatalf("SendOrder failed: %v", err)
	}

	waitFor("AGV finishes ORD-E2E at N2", func() bool {
		snap := srv.SnapshotMap()
		agvs := snap["agvs"].([]FleetAGVView)
		st := agvs[0].State
		return st != nil && st.OrderID == "ORD-E2E" && st.LastNodeID == "N2" && len(st.NodeStates) == 0 && !st.Driving
	})

	// Test startPause / stopPause / factsheetRequest / initPosition / cancelOrder.
	for _, ia := range []SendInstantActionReq{
		{Manufacturer: "ProtoSim", SerialNumber: "AGV-001", ActionID: "ia-pause", ActionType: "startPause"},
		{Manufacturer: "ProtoSim", SerialNumber: "AGV-001", ActionID: "ia-resume", ActionType: "stopPause"},
		{Manufacturer: "ProtoSim", SerialNumber: "AGV-001", ActionID: "ia-fs", ActionType: "factsheetRequest"},
		{Manufacturer: "ProtoSim", SerialNumber: "AGV-001", ActionID: "ia-init", ActionType: "initPosition", ActionParameters: []ActionParameter{{Key: "x", Value: 5.0}, {Key: "y", Value: 6.0}, {Key: "theta", Value: 0.5}, {Key: "mapId", Value: "m2"}, {Key: "lastNodeId", Value: "INIT"}}},
	} {
		if _, err := srv.SendInstantAction(ia); err != nil {
			t.Fatalf("SendInstantAction %s failed: %v", ia.ActionType, err)
		}
		if ia.ActionType == "startPause" {
			waitFor("paused=true", func() bool {
				agvs := srv.SnapshotMap()["agvs"].([]FleetAGVView)
				return agvs[0].State != nil && agvs[0].State.Paused
			})
		}
		if ia.ActionType == "stopPause" {
			waitFor("paused=false", func() bool {
				agvs := srv.SnapshotMap()["agvs"].([]FleetAGVView)
				return agvs[0].State != nil && !agvs[0].State.Paused
			})
		}
	}
	waitFor("initPosition applied", func() bool {
		agvs := srv.SnapshotMap()["agvs"].([]FleetAGVView)
		st := agvs[0].State
		return st != nil && st.AGVPosition != nil && st.AGVPosition.X == 5.0 && st.LastNodeID == "INIT"
	})

	// Test cancelOrder on an active long order.
	_, err = srv.SendOrder(SendOrderReq{
		Manufacturer: "ProtoSim", SerialNumber: "AGV-001", OrderID: "ORD-CANCEL", OrderUpdateID: 0,
		Nodes: []Node{
			{NodeID: "C0", SequenceID: 0, Released: true, NodePosition: &NodePosition{X: 5, Y: 6, MapID: "m2"}, Actions: []Action{}},
			{NodeID: "C1", SequenceID: 2, Released: true, NodePosition: &NodePosition{X: 50, Y: 6, MapID: "m2"}, Actions: []Action{}},
		},
		Edges: []Edge{
			{EdgeID: "EC0", SequenceID: 1, Released: true, StartNodeID: "C0", EndNodeID: "C1", Actions: []Action{}},
		},
	})
	if err != nil {
		t.Fatalf("SendOrder cancel test: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := srv.SendInstantAction(SendInstantActionReq{Manufacturer: "ProtoSim", SerialNumber: "AGV-001", ActionID: "ia-cancel", ActionType: "cancelOrder"}); err != nil {
		t.Fatalf("cancelOrder failed: %v", err)
	}
	waitFor("ORD-CANCEL cleared", func() bool {
		agvs := srv.SnapshotMap()["agvs"].([]FleetAGVView)
		st := agvs[0].State
		return st != nil && st.OrderID == "ORD-CANCEL" && len(st.NodeStates) == 0 && !st.Driving
	})

	// Simulate unexpected TCP drop (NO OFFLINE / NO DISCONNECT) -> Broker LWT CONNECTIONBROKEN fires!
	if err := cli.SimulateUnexpectedDrop(); err != nil {
		t.Fatalf("SimulateUnexpectedDrop: %v", err)
	}
	waitFor("LWT CONNECTIONBROKEN fired on broker", func() bool {
		snap := srv.SnapshotMap()
		st := snap["stats"].(map[string]any)
		return st["lwtFired"].(uint64) >= 1
	})

	// Clean stop client (note: Stop must complete quickly even during reconnect).
	_ = cli.Stop()

	assertAllTXRXFields(t, "vda5050-server", sh.snapshot())
	assertAllTXRXFields(t, "vda5050-client", ch.snapshot())
}

func TestPasswordRedaction(t *testing.T) {
	secret := "SuperSecretAgvPass!"
	secretHex := strings.ToUpper(hex.EncodeToString([]byte(secret)))
	port := freePort(t)
	sh := &memHost{dir: t.TempDir()}
	ch := &memHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.AllowAnonymous = false
	scfg.Users = []UserAccount{{Username: "agv_user", Password: secret, Role: "agv"}}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Username = "agv_user"
	ccfg.Password = secret
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("authenticated connect failed: %v", err)
	}
	_ = cli.Stop()

	for _, logs := range [][]core.FrameLog{sh.snapshot(), ch.snapshot()} {
		for _, l := range logs {
			if strings.Contains(l.Summary, secret) || strings.Contains(strings.ToUpper(l.RawHex), secretHex) {
				t.Fatalf("password leaked in log: fc=%s summary=%s rawHex=%s", l.FC, l.Summary, l.RawHex)
			}
			for _, f := range l.Fields {
				if strings.Contains(f.Value, secret) || strings.Contains(f.Raw, secret) {
					t.Fatalf("password leaked in field %s: %+v", f.Name, f)
				}
			}
		}
	}
}

func TestFaultInjectionMalformedAndDropAndStopPrompt(t *testing.T) {
	port := freePort(t)
	sh := &memHost{dir: t.TempDir()}
	ch := &memHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "f-drop", Enabled: true, Op: "order", Action: core.FaultDrop, Remaining: 1},
		{ID: "f-badjson", Enabled: true, Op: "order", Action: core.FaultErrorCode, ErrorCode: "malformed_json", Remaining: 1},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.StateIntervalMs = 200
	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	req := SendOrderReq{
		Manufacturer: "ProtoSim", SerialNumber: "AGV-001", OrderID: "ORD-F", OrderUpdateID: 0,
		Nodes: []Node{{NodeID: "N0", SequenceID: 0, Released: true, Actions: []Action{}}},
		Edges: []Edge{},
	}
	// First hits drop.
	if _, err := srv.SendOrder(req); err != nil {
		t.Fatalf("drop send_order err: %v", err)
	}
	// Second hits malformed JSON -> client reports validationError.
	if _, err := srv.SendOrder(req); err != nil {
		t.Fatalf("badjson send_order err: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	gotValidationErr := false
	for time.Now().Before(deadline) {
		snap := cli.SnapshotMap()
		vs := snap["vehicleState"].(StateMsg)
		for _, e := range vs.Errors {
			if e.ErrorType == "validationError" {
				gotValidationErr = true
			}
		}
		if gotValidationErr {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !gotValidationErr {
		t.Errorf("expected AGV to report validationError on injected malformed JSON")
	}

	// Stop server promptly (< 2s) while client stays connected!
	done := make(chan error, 1)
	go func() { done <- srv.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv.Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("srv.Stop hung > 2s with connected client")
	}

	// Idle disconnect detection.
	deadline = time.Now().Add(2500 * time.Millisecond)
	discOK := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				discOK = true
			}
		}
		if discOK {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !discOK {
		t.Errorf("client did not detect idle disconnect")
	}
	_ = cli.Stop()
}

func TestIdleDisconnectAndAutoReconnect(t *testing.T) {
	port := freePort(t)
	srvDir := t.TempDir()
	sh1 := &memHost{dir: srvDir}
	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ch := &memHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	ccfg.StateIntervalMs = 5000 // keep client idle!
	ccfg.VisIntervalMs = 0
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	time.Sleep(150 * time.Millisecond)
	if err := srv1.Stop(); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2500 * time.Millisecond)
	foundDisc := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				foundDisc = true
			}
		}
		if foundDisc {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !foundDisc {
		t.Fatalf("expected DISCONNECT SYS log while idle")
	}

	sh2 := &memHost{dir: srvDir}
	srv2 := NewServer(sh2)
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(5 * time.Second)
	foundReconn := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
				foundReconn = true
			}
		}
		if foundReconn {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !foundReconn {
		t.Fatalf("expected RECONNECT success SYS log after server restart")
	}
	// Verify JSON-safe snapshots (no raw []byte leakage).
	if b, err := json.Marshal(srv2.SnapshotMap()); err != nil {
		t.Fatalf("server snapshot json marshal failed: %v", err)
	} else if len(b) == 0 {
		t.Fatal("empty server snapshot")
	}
	if b, err := json.Marshal(cli.SnapshotMap()); err != nil {
		t.Fatalf("client snapshot json marshal failed: %v", err)
	} else if len(b) == 0 {
		t.Fatal("empty client snapshot")
	}

	// Verify factory Info() & ConfigProvider.
	f := &factory{}
	info := f.Info()
	if info.ID != "vda5050" || info.DefaultPort != 1883 || !info.Available {
		t.Fatalf("unexpected Info: %+v", info)
	}
	if fn := f.DefaultConfigFileName(core.RoleServer); fn != "vda5050-server.json" {
		t.Fatalf("unexpected config filename: %s", fn)
	}
	if _, err := f.DefaultConfigJSON(core.RoleServer); err != nil {
		t.Fatalf("DefaultConfigJSON failed: %v", err)
	}
	_ = fmt.Sprintf("ok")
}
