package someip

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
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

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func mustStopWithin(t *testing.T, label string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s Stop() error: %v", label, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s Stop() HUNG (>2s)", label)
	}
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog) (int, int) {
	t.Helper()
	tx, rx := 0, 0
	for i, l := range logs {
		if l.Direction == core.DirTX {
			tx++
		} else if l.Direction == core.DirRX {
			rx++
		} else {
			continue
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	return tx, rx
}

func TestHeaderSDTPCodecAndFields(t *testing.T) {
	// 16B header + payload round-trip
	req := Message{
		Header: Header{
			ServiceID:        0x1234,
			MethodID:         0x0001,
			ClientID:         0x0042,
			SessionID:        0x0007,
			ProtocolVersion:  SOMEIPProtoVer,
			InterfaceVersion: 1,
			MessageType:      MsgTypeRequest,
			ReturnCode:       RetOK,
		},
		Payload: EncodeFloat32BE(88.5),
	}
	raw := EncodeMessage(req)
	if len(raw) != 20 {
		t.Fatalf("expected 20B frame, got %d", len(raw))
	}
	if gotLen := binary.BigEndian.Uint32(raw[4:8]); gotLen != 12 {
		t.Fatalf("expected Length=12 (8+4), got %d", gotLen)
	}
	dec, err := DecodeMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Header.ServiceID != 0x1234 || dec.Header.MethodID != 0x0001 || dec.Header.ClientID != 0x0042 || dec.Header.SessionID != 7 {
		t.Fatalf("header mismatch: %+v", dec.Header)
	}
	if v, ok := DecodeFloat32BE(dec.Payload); !ok || v != 88.5 {
		t.Fatalf("payload mismatch: %v %v", v, ok)
	}

	// TP header encode/decode (offset must be multiple of 16)
	tpFrame := EncodeMessage(Message{
		Header: Header{
			ServiceID:        0x1234,
			MethodID:         0x0001,
			ClientID:         0x0001,
			SessionID:        0x0009,
			ProtocolVersion:  SOMEIPProtoVer,
			InterfaceVersion: 1,
			MessageType:      MsgTypeRequest | MsgTypeTPMask,
			ReturnCode:       RetOK,
		},
		TP:      &TPHeader{Offset: 160, MoreSegments: true},
		Payload: []byte("0123456789ABCDEF"),
	})
	tpDec, err := DecodeMessage(tpFrame)
	if err != nil {
		t.Fatal(err)
	}
	if tpDec.TP == nil || tpDec.TP.Offset != 160 || !tpDec.TP.MoreSegments || string(tpDec.Payload) != "0123456789ABCDEF" {
		t.Fatalf("TP round-trip mismatch: %+v payload=%q", tpDec.TP, tpDec.Payload)
	}

	// ReturnCode coverage 0x00..0x0A
	for rc := byte(0x00); rc <= 0x0A; rc++ {
		if ReturnCodeName(rc) == "" || !strings.Contains(ReturnCodeDesc(rc), "E_") {
			t.Fatalf("missing ReturnCode label for 0x%02X", rc)
		}
	}

	// SD entries + IPv4/IPv6/Config/LoadBalancing options round-trip
	sd := SDMessage{
		Flags: SDFlagReboot | SDFlagUnicast,
		Entries: []SDEntry{
			{Type: SDEntryFindService, ServiceID: 0xFFFF, InstanceID: 0xFFFF, MajorVersion: 0xFF, TTL: 3, MinorVersion: 0xFFFFFFFF},
			{Type: SDEntryOfferService, IndexFirstOpt: 0, NumFirstOpt: 2, ServiceID: 0x1234, InstanceID: 0x0001, MajorVersion: 1, TTL: 10, MinorVersion: 2},
			{Type: SDEntryOfferService, ServiceID: 0x2000, InstanceID: 0x0001, MajorVersion: 1, TTL: 0, MinorVersion: 0}, // StopOffer
			{Type: SDEntrySubscribeEventgroup, IndexFirstOpt: 0, NumFirstOpt: 1, ServiceID: 0x1234, InstanceID: 0x0001, MajorVersion: 1, TTL: 15, InitialDataReq: true, Counter: 3, EventgroupID: 0x0001},
			{Type: SDEntrySubscribeAck, ServiceID: 0x1234, InstanceID: 0x0001, MajorVersion: 1, TTL: 15, Counter: 3, EventgroupID: 0x0001},
			{Type: SDEntrySubscribeAck, ServiceID: 0x1234, InstanceID: 0x0001, MajorVersion: 1, TTL: 0, Counter: 4, EventgroupID: 0x0001}, // NACK
		},
		Options: []SDOption{
			NewIPv4EndpointOption("192.168.1.10", L4ProtoTCP, 30490),
			NewIPv6EndpointOption("fe80::1", L4ProtoUDP, 30491),
			NewLoadBalancingOption(10, 50),
			NewConfigOption("ecu=adas", "ver=1"),
			{Type: 0x0F, RawHex: "DEADBEEF"},
		},
	}
	sdRaw, err := EncodeSDMessage(1, sd)
	if err != nil {
		t.Fatal(err)
	}
	sdMsg, err := DecodeMessage(sdRaw)
	if err != nil {
		t.Fatal(err)
	}
	sdDec, err := DecodeSDMessage(sdMsg)
	if err != nil {
		t.Fatal(err)
	}
	if sdDec.Flags != sd.Flags || len(sdDec.Entries) != 6 || len(sdDec.Options) != 5 {
		t.Fatalf("SD round-trip count mismatch: flags=0x%02X entries=%d opts=%d", sdDec.Flags, len(sdDec.Entries), len(sdDec.Options))
	}
	if sdDec.Options[0].IP != "192.168.1.10" || sdDec.Options[0].L4Proto != L4ProtoTCP || sdDec.Options[0].Port != 30490 {
		t.Fatalf("IPv4 opt mismatch: %+v", sdDec.Options[0])
	}
	if sdDec.Options[1].IP != "fe80::1" || sdDec.Options[1].L4Proto != L4ProtoUDP || sdDec.Options[1].Port != 30491 {
		t.Fatalf("IPv6 opt mismatch: %+v", sdDec.Options[1])
	}
	if sdDec.Options[2].Priority != 10 || sdDec.Options[2].Weight != 50 {
		t.Fatalf("LB opt mismatch: %+v", sdDec.Options[2])
	}
	if len(sdDec.Options[3].Config) != 2 || sdDec.Options[3].Config[0] != "ecu=adas" {
		t.Fatalf("Config opt mismatch: %+v", sdDec.Options[3])
	}
	if !sdDec.Entries[3].InitialDataReq || sdDec.Entries[3].Counter != 3 || sdDec.Entries[3].EventgroupID != 0x0001 {
		t.Fatalf("Eventgroup entry mismatch: %+v", sdDec.Entries[3])
	}

	// Reject malformed Length < 8 and Length > cap
	badLen := make([]byte, 16)
	binary.BigEndian.PutUint32(badLen[4:8], 4)
	if _, err := DecodeMessage(badLen); err == nil {
		t.Fatal("expected error for Length < 8")
	}
	hugeLen := make([]byte, 16)
	binary.BigEndian.PutUint32(hugeLen[4:8], MaxLengthField+100)
	if _, err := DecodeMessage(hugeLen); err == nil {
		t.Fatal("expected error for Length > MaxLengthField")
	}

	// DescribeSOMEIPFields covers every edge case
	samples := [][]byte{
		{},
		{0x12, 0x34, 0x00},
		badLen,
		raw,
		tpFrame,
		sdRaw,
		EncodeMessage(Message{Header: Header{ServiceID: 0x1234, MethodID: 0x8001, SessionID: 1, InterfaceVersion: 1, MessageType: MsgTypeNotification, ReturnCode: RetOK}, Payload: EncodeSpeedEvent(72.5, 2500, 2, 5)}),
		EncodeMessage(Message{Header: Header{ServiceID: 0x9999, MethodID: 0x0001, SessionID: 2, InterfaceVersion: 1, MessageType: MsgTypeError, ReturnCode: RetUnknownService}}),
	}
	for i, s := range samples {
		fs := DescribeSOMEIPFields(s)
		if len(fs) == 0 {
			t.Fatalf("sample[%d] yielded empty Fields", i)
		}
		for j, f := range fs {
			if f.Name == "" {
				t.Fatalf("sample[%d] field[%d] empty Name", i, j)
			}
		}
	}
}

func TestTCPCoalescingAndByteByByteFragmentation(t *testing.T) {
	frames := [][]byte{
		EncodeMessage(Message{Header: Header{ServiceID: 0x1234, MethodID: 0x0001, ClientID: 1, SessionID: 1, InterfaceVersion: 1, MessageType: MsgTypeRequest}}),
		EncodeMessage(Message{Header: Header{ServiceID: 0x1234, MethodID: 0x0002, ClientID: 1, SessionID: 2, InterfaceVersion: 1, MessageType: MsgTypeRequest}, Payload: []byte{2}}),
		EncodeMessage(Message{Header: Header{ServiceID: 0x2000, MethodID: 0x8001, ClientID: 0, SessionID: 3, InterfaceVersion: 1, MessageType: MsgTypeNotification}, Payload: EncodeTempEvent(23.1, 22.0, true)}),
	}

	// 1. Coalescing: all 3 concatenated in one buffer
	var combined bytes.Buffer
	for _, f := range frames {
		combined.Write(f)
	}
	for i, want := range frames {
		msg, raw, err := ReadTCPMessage(&combined, MaxLengthField)
		if err != nil {
			t.Fatalf("coalesced[%d] error: %v", i, err)
		}
		if !bytes.Equal(raw, want) || msg.Header.SessionID != uint16(i+1) {
			t.Fatalf("coalesced[%d] mismatch: sess=%d len=%d", i, msg.Header.SessionID, len(raw))
		}
	}

	// 2. Byte-by-byte fragmentation over io.Pipe
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		for _, f := range frames {
			for i := range f {
				_, _ = pw.Write(f[i : i+1])
			}
		}
	}()
	for i, want := range frames {
		msg, raw, err := ReadTCPMessage(pr, MaxLengthField)
		if err != nil {
			t.Fatalf("fragmented[%d] error: %v", i, err)
		}
		if !bytes.Equal(raw, want) || msg.Header.SessionID != uint16(i+1) {
			t.Fatalf("fragmented[%d] mismatch", i)
		}
	}

	// 3. Reject invalid Length < 8 on stream
	bad := make([]byte, 16)
	binary.BigEndian.PutUint32(bad[4:8], 7)
	if _, _, err := ReadTCPMessage(bytes.NewReader(bad), MaxLengthField); err == nil {
		t.Fatal("expected ReadTCPMessage error for Length=7")
	}

	// 4. SplitDatagramMessages for concatenated UDP datagram
	parts, err := SplitDatagramMessages(append(append([]byte(nil), frames[0]...), frames[1]...))
	if err != nil || len(parts) != 2 {
		t.Fatalf("SplitDatagramMessages failed: err=%v len=%d", err, len(parts))
	}
}

func runE2EForTransport(t *testing.T, transport string) {
	t.Helper()
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("someip not registered")
	}
	var port int
	if transport == "udp" {
		port = freeUDPPort(t)
	} else {
		port = freeTCPPort(t)
	}
	sdPort := freeUDPPort(t)
	srvDir := t.TempDir()
	sh := &testHost{dir: srvDir}
	ch := &testHost{dir: t.TempDir()}

	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(srvDir, ServerConfigFileName)); err != nil {
		t.Fatalf("expected auto-created %s: %v", ServerConfigFileName, err)
	}
	sraw, _ := json.Marshal(map[string]any{
		"host":            "127.0.0.1",
		"port":            port,
		"transport":       transport,
		"sdEnabled":       true,
		"sdPort":          sdPort,
		"offerIntervalMs": 0,
		"eventIntervalMs": 300,
	})
	if err := srvInst.Start(sraw); err != nil {
		t.Fatalf("srv start (%s): %v", transport, err)
	}
	defer mustStopWithin(t, "someip-srv-"+transport, srvInst.Stop)

	cliInst, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}
	craw, _ := json.Marshal(map[string]any{
		"host":      "127.0.0.1",
		"port":      port,
		"transport": transport,
		"sdEnabled": true,
		"sdPort":    sdPort,
		"clientId":  0x0011,
	})
	if err := cliInst.Start(craw); err != nil {
		t.Fatalf("cli start (%s): %v", transport, err)
	}
	defer func() { _ = cliInst.Stop() }()

	srv := srvInst.(*serverInstance).server
	cli := cliInst.(*clientInstance).client

	// 1. SD FindService -> OfferService
	if err := cli.FindService(SDAnyServiceID, SDAnyInstanceID, SDAnyMajorVer, SDAnyMinorVer); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := cli.SnapshotMap()
		if len(snap["offers"].([]DiscoveredOffer)) >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	offers := cli.SnapshotMap()["offers"].([]DiscoveredOffer)
	if len(offers) < 2 {
		t.Fatalf("%s: expected >=2 OfferService entries, got %d", transport, len(offers))
	}

	// 2. RPC REQUEST/RESPONSE: GetSpeed, SetDriveMode, SetTargetTemp
	res, err := cli.SendRequest(0x1234, 0x0001, 1, MsgTypeRequest, nil)
	if err != nil || res.IsError || res.ReturnCode != RetOK {
		t.Fatalf("%s GetSpeed failed: err=%v res=%+v", transport, err, res)
	}
	b, _ := hex.DecodeString(res.PayloadHex)
	if spd, ok := DecodeFloat32BE(b); !ok || spd <= 0 {
		t.Fatalf("%s unexpected speed: %v %v", transport, spd, ok)
	}

	res, err = cli.SendRequest(0x1234, 0x0002, 1, MsgTypeRequest, []byte{2})
	if err != nil || res.IsError || res.PayloadHex != "02" {
		t.Fatalf("%s SetDriveMode failed: err=%v res=%+v", transport, err, res)
	}
	if srv.ServiceState().DriveMode != 2 {
		t.Fatalf("%s server DriveMode not updated", transport)
	}

	res, err = cli.SendRequest(0x2000, 0x0002, 1, MsgTypeRequest, EncodeFloat32BE(19.5))
	if err != nil || res.IsError {
		t.Fatalf("%s SetTargetTemp failed: err=%v res=%+v", transport, err, res)
	}

	// 3. Fire & Forget REQUEST_NO_RETURN: ResetTrip
	res, err = cli.SendRequest(0x1234, 0x0003, 1, MsgTypeRequestNoReturn, nil)
	if err != nil || !res.NoResponse {
		t.Fatalf("%s ResetTrip failed: err=%v res=%+v", transport, err, res)
	}
	time.Sleep(80 * time.Millisecond)
	if srv.ServiceState().TripResetCount != 1 {
		t.Fatalf("%s expected TripResetCount=1, got %d", transport, srv.ServiceState().TripResetCount)
	}

	// 4. ERROR responses: unknown service, unknown method, wrong interface ver, malformed, wrong msg type
	errCases := []struct {
		svc, meth uint16
		ver, mt   byte
		payload   []byte
		wantRC    byte
	}{
		{0x9999, 0x0001, 1, MsgTypeRequest, nil, RetUnknownService},
		{0x1234, 0x0099, 1, MsgTypeRequest, nil, RetUnknownMethod},
		{0x1234, 0x0001, 9, MsgTypeRequest, nil, RetWrongInterfaceVersion},
		{0x1234, 0x0002, 1, MsgTypeRequest, []byte{9}, RetMalformedMessage},
		{0x1234, 0x0003, 1, MsgTypeRequest, nil, RetWrongMessageType},
	}
	for _, ec := range errCases {
		r, err := cli.SendRequest(ec.svc, ec.meth, ec.ver, ec.mt, ec.payload)
		if err != nil {
			t.Fatalf("%s error-case svc=0x%04X meth=0x%04X err=%v", transport, ec.svc, ec.meth, err)
		}
		if !r.IsError || r.ReturnCode != ec.wantRC {
			t.Fatalf("%s expected RC=0x%02X, got %+v", transport, ec.wantRC, r)
		}
	}

	// 5. SubscribeEventgroup -> Ack -> manual + periodic NOTIFICATION push -> StopSubscribe
	useTCP := transport == "tcp"
	if err := cli.SubscribeEventgroup(0x1234, 0x0001, 0x0001, 1, 10, useTCP); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	acked := false
	for time.Now().Before(deadline) {
		for _, sub := range cli.SnapshotMap()["subscriptions"].([]ClientSubscription) {
			if sub.ServiceID == 0x1234 && sub.Status == "acked" {
				acked = true
			}
		}
		if acked {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !acked {
		t.Fatalf("%s: subscription was not ACKed", transport)
	}

	// Manual push
	if sent, err := srv.PushEvent(0x1234, 0x0001, 0x8001, EncodeSpeedEvent(101.5, 3100, 2, 6)); err != nil || sent == 0 {
		t.Fatalf("%s manual PushEvent failed: sent=%d err=%v", transport, sent, err)
	}
	// Wait for manual + at least 1 periodic notification
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(cli.SnapshotMap()["notifications"].([]NotificationRecord)) >= 2 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	notifs := cli.SnapshotMap()["notifications"].([]NotificationRecord)
	if len(notifs) < 2 {
		t.Fatalf("%s expected >=2 notifications, got %d", transport, len(notifs))
	}

	// StopSubscribe
	if err := cli.SubscribeEventgroup(0x1234, 0x0001, 0x0001, 1, 0, useTCP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	if len(srv.ListSubscriptions()) != 0 {
		t.Fatalf("%s expected 0 active server subs after StopSubscribe, got %d", transport, len(srv.ListSubscriptions()))
	}

	// 6. Verify all JSON snapshots contain no raw []byte surprises (marshal round-trip clean)
	if _, err := json.Marshal(srv.SnapshotMap()); err != nil {
		t.Fatalf("srv snapshot marshal failed: %v", err)
	}
	if _, err := json.Marshal(cli.SnapshotMap()); err != nil {
		t.Fatalf("cli snapshot marshal failed: %v", err)
	}

	// 7. Fields audit on BOTH server and client TX/RX logs
	stx, srx := assertAllTXRXFields(t, "someip-srv-"+transport, sh.snapshot())
	ctx, crx := assertAllTXRXFields(t, "someip-cli-"+transport, ch.snapshot())
	if stx == 0 || srx == 0 || ctx == 0 || crx == 0 {
		t.Fatalf("%s missing TX/RX logs: srv(%d/%d) cli(%d/%d)", transport, stx, srx, ctx, crx)
	}
}

func TestE2EUDP(t *testing.T) {
	runE2EForTransport(t, "udp")
}

func TestE2ETCP(t *testing.T) {
	runE2EForTransport(t, "tcp")
}

func TestFaultInjectionAndDisabledOps(t *testing.T) {
	port := freeTCPPort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = "tcp"
	cfg.SDEnabled = false
	cfg.OfferIntervalMs = 0
	cfg.EventIntervalMs = 0
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "someip-fault-srv", srv.Stop)

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = "tcp"
	ccfg.SDEnabled = false
	ccfg.RequestTimeoutMs = 400
	ccfg.AutoReconnect = false
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// 1. Fault error_code => returns E_NOT_READY (0x04)
	gov := core.DefaultGovernanceConfig()
	gov.FaultRules = []core.FaultRule{{
		ID: "f-err", Enabled: true, Op: "REQUEST", Target: "1234:0001",
		Action: core.FaultErrorCode, ErrorCode: "0x04", Remaining: 1,
	}}
	srv.ApplyGovernance(gov)
	res, err := cli.SendRequest(0x1234, 0x0001, 1, MsgTypeRequest, nil)
	if err != nil || !res.IsError || res.ReturnCode != RetNotReady {
		t.Fatalf("expected E_NOT_READY fault, got err=%v res=%+v", err, res)
	}
	// Remaining decremented to 0 -> next call succeeds normally
	res, err = cli.SendRequest(0x1234, 0x0001, 1, MsgTypeRequest, nil)
	if err != nil || res.IsError {
		t.Fatalf("expected recovery after fault exhausted, got err=%v res=%+v", err, res)
	}

	// 2. Fault drop => client times out
	gov.FaultRules = []core.FaultRule{{
		ID: "f-drop", Enabled: true, Op: "REQUEST", Action: core.FaultDrop,
	}}
	srv.ApplyGovernance(gov)
	if _, err := cli.SendRequest(0x1234, 0x0001, 1, MsgTypeRequest, nil); err == nil {
		t.Fatal("expected timeout on dropped REQUEST")
	}

	// 3. Fault corrupt_checksum => flips ProtoVer (byte 12)
	gov.FaultRules = []core.FaultRule{{
		ID: "f-corrupt", Enabled: true, Op: "REQUEST", Action: core.FaultCorruptChecksum,
	}}
	srv.ApplyGovernance(gov)
	if _, err := cli.SendRequest(0x1234, 0x0001, 1, MsgTypeRequest, nil); err != nil {
		t.Fatalf("expected corrupted response frame received, got err=%v", err)
	}
	foundCorrupt := false
	for _, l := range ch.snapshot() {
		if l.Direction == core.DirRX && len(l.RawHex) >= 26 && l.RawHex[24:26] == "FE" { // 0x01 ^ 0xFF = 0xFE
			foundCorrupt = true
			break
		}
	}
	if !foundCorrupt {
		t.Fatal("expected ProtoVer byte flipped to 0xFE in client RX log")
	}

	// 4. Disabled op
	gov.FaultRules = nil
	gov.DisabledOps = []string{"REQUEST"}
	srv.ApplyGovernance(gov)
	if _, err := cli.SendRequest(0x1234, 0x0001, 1, MsgTypeRequest, nil); err == nil {
		t.Fatal("expected timeout when REQUEST is disabled")
	}
	if _, stats := srv.gov.Snapshot(false); stats != nil {
		_ = stats
	}
	st, _ := srv.gov.Snapshot(false)
	if st.DroppedFrames < 2 {
		t.Fatalf("expected droppedFrames >= 2, got %d", st.DroppedFrames)
	}
}

func TestTCPIdleDisconnectAndAutoReconnect(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("someip not registered")
	}
	port := freeTCPPort(t)
	srvDir := t.TempDir()
	sh1 := &testHost{dir: srvDir}
	srv1, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "sdEnabled": false})
	if err := srv1.Start(sraw); err != nil {
		t.Fatal(err)
	}

	ch := &testHost{dir: t.TempDir()}
	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}
	craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "sdEnabled": false, "autoReconnect": true, "reconnectIntervalMs": 500})
	if err := cli.Start(craw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// Stop server while client is completely idle
	mustStopWithin(t, "srv1", srv1.Stop)

	deadline := time.Now().Add(2 * time.Second)
	discSeen := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				discSeen = true
				break
			}
		}
		if discSeen {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !discSeen {
		t.Fatal("client did NOT detect idle TCP disconnect within 2s")
	}

	// Restart server on the same port and expect auto-reconnect
	sh2 := &testHost{dir: srvDir}
	srv2, err := f.New(core.RoleServer, sh2)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv2", srv2.Stop)

	deadline = time.Now().Add(3 * time.Second)
	reconnSeen := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
				reconnSeen = true
				break
			}
		}
		if reconnSeen {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !reconnSeen {
		t.Fatal("client did NOT auto-reconnect within 3s")
	}

	// Bilingual spot check (restore zh-CN!)
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(core.LangZhCN)
	if !strings.Contains(ReturnCodeDesc(RetUnknownService), "Unknown Service") {
		t.Fatalf("expected English ReturnCodeDesc, got %q", ReturnCodeDesc(RetUnknownService))
	}
}
