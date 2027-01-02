package goose

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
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

func (*testHost) Emit(string, any)     {}
func (h *testHost) Log(l core.FrameLog) { h.mu.Lock(); h.logs = append(h.logs, l); h.mu.Unlock() }
func (*testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string  { return h.dir }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.FrameLog(nil), h.logs...)
}

type mockL2Pipe struct {
	mu      sync.Mutex
	adapter string
	rxCh    chan []byte
	closed  bool
	onSend  func([]byte)
	sent    [][]byte
	bpf     string
}

func newMockL2Pipe(adapter string) *mockL2Pipe {
	return &mockL2Pipe{adapter: adapter, rxCh: make(chan []byte, 128)}
}

func (m *mockL2Pipe) ReadPacket() ([]byte, error) {
	p, ok := <-m.rxCh
	if !ok {
		return nil, io.EOF
	}
	return p, nil
}

func (m *mockL2Pipe) SendPacket(frame []byte) error {
	cp := append([]byte(nil), frame...)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return io.EOF
	}
	m.sent = append(m.sent, cp)
	fn := m.onSend
	m.mu.Unlock()
	if fn != nil {
		fn(cp)
	}
	return nil
}

func (m *mockL2Pipe) SetFilter(bpf string) error {
	m.mu.Lock()
	m.bpf = bpf
	m.mu.Unlock()
	return nil
}

func (m *mockL2Pipe) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.rxCh)
	}
	m.mu.Unlock()
	return nil
}

func (m *mockL2Pipe) AdapterName() string { return m.adapter }

func (m *mockL2Pipe) inject(frame []byte) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	ch := m.rxCh
	m.mu.Unlock()
	select {
	case ch <- append([]byte(nil), frame...):
	default:
	}
}

func (m *mockL2Pipe) getSent() [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([][]byte, len(m.sent))
	copy(out, m.sent)
	return out
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog, wantTX, wantRX bool) {
	t.Helper()
	var tx, rx int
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
			t.Errorf("%s log[%d] %s fc=%q has EMPTY Fields (rawHex=%q)", label, i, l.Direction, l.FC, l.RawHex)
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if wantTX && tx == 0 {
		t.Errorf("%s expected TX > 0, got 0", label)
	}
	if wantRX && rx == 0 {
		t.Errorf("%s expected RX > 0, got 0", label)
	}
}

func assertNoByteSlices(t *testing.T, typ reflect.Type, path string, seen map[reflect.Type]bool) {
	t.Helper()
	switch typ.Kind() {
	case reflect.Ptr, reflect.Array:
		assertNoByteSlices(t, typ.Elem(), path, seen)
	case reflect.Slice:
		if typ.Elem().Kind() == reflect.Uint8 {
			t.Errorf("JSON-exposed raw []byte/[]uint8 found at %s", path)
			return
		}
		assertNoByteSlices(t, typ.Elem(), path+"[]", seen)
	case reflect.Struct:
		if seen[typ] {
			return
		}
		seen[typ] = true
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			tag := f.Tag.Get("json")
			if tag == "-" || f.PkgPath != "" {
				continue
			}
			assertNoByteSlices(t, f.Type, path+"."+f.Name, seen)
		}
	}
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

func TestASN1BERAllDataTypesAndVLANPadding(t *testing.T) {
	orig := GOOSEPDU{
		GocbRef:           "IED1_LD0/LLN0$GO$gocbAll",
		TimeAllowedToLive: 2000,
		DatSet:            "IED1_LD0/LLN0$dsAll",
		GoID:              "GO_ALL_TYPES",
		TimestampMs:       1735689600123, // 2025-01-01T00:00:00.123Z
		TimeQuality:       0x0A,
		StNum:             0x80000001, // MSB set: tests leading 0x00 BER guard byte
		SqNum:             0x000000FF,
		Simulation:        true,
		ConfRev:           3,
		NdsCom:            true,
		NumDatSetEntries:  12,
		AllData: []DataValue{
			{Type: TypeBoolean, Value: "true"},
			{Type: TypeBitString, Value: "10"},            // 2-bit Dbpos (padding=6)
			{Type: TypeBitString, Value: "0010100110101"}, // 13-bit Quality (padding=3)
			{Type: TypeInt, Value: "-12345"},
			{Type: TypeUint, Value: "4294967295"}, // high bit set
			{Type: TypeFloat, Value: "220.5"},
			{Type: TypeFloat64, Value: "63508.123456789"},
			{Type: TypeOctetString, Value: "01 02 FE FF"},
			{Type: TypeVisibleString, Value: "Bay-110kV"},
			{Type: TypeMMSString, Value: "断路器合闸"},
			{Type: TypeBinaryTime, Value: "01 02 03 04 05 06"},
			{Type: TypeUTCTime, Value: "2025-01-01T00:00:00.500Z", Quality: "0x0C"},
		},
	}
	orig.AllData = append(orig.AllData,
		DataValue{Type: TypeStruct, Children: []DataValue{
			{Type: TypeBoolean, Value: "false"},
			{Type: TypeInt, Value: "-7"},
		}},
		DataValue{Type: TypeArray, Children: []DataValue{
			{Type: TypeUint, Value: "1"},
			{Type: TypeUint, Value: "200"},
		}},
	)
	orig.NumDatSetEntries = uint32(len(orig.AllData))

	pduBytes, err := EncodeGOOSEPDU(orig)
	if err != nil {
		t.Fatalf("EncodeGOOSEPDU failed: %v", err)
	}
	if pduBytes[0] != TagGOOSEPDU {
		t.Fatalf("expected outer tag 0x61, got 0x%02X", pduBytes[0])
	}
	// Verify unsigned BER guard byte is present for StNum=0x80000001
	decPDU, err := DecodeGOOSEPDU(pduBytes)
	if err != nil {
		t.Fatalf("DecodeGOOSEPDU failed: %v", err)
	}
	if decPDU.GocbRef != orig.GocbRef || decPDU.TimeAllowedToLive != 2000 ||
		decPDU.StNum != 0x80000001 || decPDU.SqNum != 0xFF ||
		!decPDU.Simulation || !decPDU.NdsCom || decPDU.ConfRev != 3 ||
		decPDU.TimeQuality != 0x0A || len(decPDU.AllData) != len(orig.AllData) {
		t.Fatalf("decoded PDU mismatch: %+v", decPDU)
	}
	// Timestamp fraction precision within ±1 ms
	if diff := int64(decPDU.TimestampMs) - int64(orig.TimestampMs); diff < -1 || diff > 1 {
		t.Fatalf("timestamp drift too large: got %d want %d", decPDU.TimestampMs, orig.TimestampMs)
	}
	if decPDU.AllData[0].Value != "true" ||
		decPDU.AllData[1].Value != "10" ||
		decPDU.AllData[2].Value != "0010100110101" ||
		decPDU.AllData[3].Value != "-12345" ||
		decPDU.AllData[4].Value != "4294967295" ||
		decPDU.AllData[7].Value != "01 02 FE FF" ||
		decPDU.AllData[8].Value != "Bay-110kV" ||
		decPDU.AllData[9].Value != "断路器合闸" ||
		decPDU.AllData[10].Value != "01 02 03 04 05 06" ||
		decPDU.AllData[11].Quality != "0x0C" ||
		decPDU.AllData[12].Type != TypeStruct || len(decPDU.AllData[12].Children) != 2 ||
		decPDU.AllData[13].Type != TypeArray || decPDU.AllData[13].Children[1].Value != "200" {
		t.Fatalf("decoded allData mismatch: %+v", decPDU.AllData)
	}
	f32, _ := json.Marshal(decPDU.AllData[5].Value)
	if !strings.Contains(string(f32), "220.5") {
		t.Fatalf("float32 mismatch: %s", f32)
	}
	var gotF64 float64
	_ = json.Unmarshal([]byte(decPDU.AllData[6].Value), &gotF64)
	if math.Abs(gotF64-63508.123456789) > 1e-6 {
		t.Fatalf("float64 mismatch: %v", decPDU.AllData[6].Value)
	}

	// 802.1Q VLAN encode/decode (PCP=4, VID=100) + verify bit masking fix vs libiec61850 bug
	dst := [6]byte{0x01, 0x0C, 0xCD, 0x01, 0x00, 0x05}
	src := [6]byte{0x02, 0x61, 0x85, 0xAA, 0xBB, 0xCC}
	if !IsValidGOOSEMulticastMAC(dst) {
		t.Fatal("expected valid IEC 61850 multicast MAC")
	}
	vlanFrame := EncodeGOOSEEthFrame(dst, src, true, 4, 100, GOOSEHeader{APPID: 0x000A}, pduBytes)
	df, err := DecodeGOOSEEthFrame(vlanFrame)
	if err != nil {
		t.Fatalf("DecodeGOOSEEthFrame VLAN failed: %v", err)
	}
	if !df.HasVLAN || df.VLANPrio != 4 || df.VLANID != 100 || df.Header.APPID != 0x000A {
		t.Fatalf("VLAN metadata mismatch: %+v", df)
	}

	// Non-VLAN frame with trailing Ethernet/switch padding bytes tests stripping via GOOSE Length.
	tinyPDU, err := EncodeGOOSEPDU(GOOSEPDU{
		GocbRef: "a/b", TimeAllowedToLive: 500, DatSet: "d", GoID: "g",
		StNum: 1, SqNum: 0, ConfRev: 1, AllData: []DataValue{{Type: TypeBoolean, Value: "true"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tinyFrame := EncodeGOOSEEthFrame(dst, src, false, 0, 0, GOOSEHeader{APPID: 1}, tinyPDU)
	tinyFrame = append(tinyFrame, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	tinyDec, err := DecodeGOOSEEthFrame(tinyFrame)
	if err != nil {
		t.Fatalf("DecodeGOOSEEthFrame padded failed: %v", err)
	}
	if tinyDec.PaddingStripped != 6 || tinyDec.HasVLAN || tinyDec.PDU.GocbRef != "a/b" {
		t.Fatalf("expected 6B trailing padding stripped, got %+v", tinyDec)
	}

	// Malformed frames & non-empty DescribeGOOSEFrameFields coverage
	badLen := append([]byte(nil), vlanFrame...)
	binary.BigEndian.PutUint16(badLen[20:22], 4) // Length < 8
	badTag := append([]byte(nil), tinyPDU...)
	badTag[0] = 0x99
	badTagFrame := EncodeGOOSEEthFrame(dst, src, false, 0, 0, GOOSEHeader{APPID: 1}, badTag)
	nonGoose := core.EncodeEthFrame(dst, src, 0x0800, []byte{0x45, 0x00})
	samples := [][]byte{
		{0x01, 0x02},
		nonGoose,
		vlanFrame[:22], // truncated GOOSE header
		badLen,
		badTagFrame,
		vlanFrame,
		tinyFrame,
	}
	for i, s := range samples {
		fs := DescribeGOOSEFrameFields(s)
		if len(fs) == 0 {
			t.Fatalf("sample[%d] returned empty Fields", i)
		}
		for _, f := range fs {
			if f.Name == "" {
				t.Fatalf("sample[%d] returned empty Field.Name", i)
			}
		}
	}
	if _, err := DecodeGOOSEEthFrame(badLen); err == nil {
		t.Fatal("expected error for GOOSE Length < 8")
	}
	if _, err := DecodeGOOSEEthFrame(badTagFrame); err == nil {
		t.Fatal("expected error for wrong PDU tag")
	}
}

func TestExponentialRetransmissionAndMockL2E2E(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	pubPipe := newMockL2Pipe("mock-pub")
	subPipe := newMockL2Pipe("mock-sub")
	pubPipe.onSend = func(frame []byte) { subPipe.inject(frame) }

	srv := NewServer(sh)
	srv.openL2 = func(adapter string) (core.L2Handle, error) { return pubPipe, nil }
	cli := NewClient(ch)
	cli.openL2 = func(adapter string) (core.L2Handle, error) { return subPipe, nil }

	scfg := DefaultServerConfig()
	scfg.Transport = TransportL2
	scfg.L2Adapter = "mock-pub"
	scfg.L2MAC = "02:61:85:00:00:11"
	scfg.ControlBlocks = []ControlBlockConfig{{
		ID: "cb1", Enabled: true, Name: "Trip CB",
		GocbRef: "IED1/LLN0$GO$trip", DatSet: "IED1/LLN0$dsTrip", GoID: "TRIP1",
		AppID: 0x0001, DstMAC: "01:0C:CD:01:00:01",
		UseVLAN: true, VLANPrio: 4, VLANID: 10, ConfRev: 1,
		MinTimeMs: 15, MaxTimeMs: 120,
		Entries: []DataValue{
			{Name: "PTRC1.Tr.general", Type: TypeBoolean, Value: "false"},
			{Name: "XCBR1.Pos.stVal", Type: TypeBitString, Value: "10"},
		},
	}}

	ccfg := DefaultClientConfig()
	ccfg.Transport = TransportL2
	ccfg.L2Adapter = "mock-sub"
	ccfg.L2MAC = "02:61:85:00:00:99"
	ccfg.IgnoreSelfEcho = true
	ccfg.AlertSimulation = true

	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(scfg); err != nil {
		_ = cli.Stop()
		t.Fatal(err)
	}

	// Wait for initial burst + exponential doubling up to T0
	time.Sleep(240 * time.Millisecond)

	// Trigger breaker trip -> stNum++ (2), sqNum=0, immediate burst!
	if _, err := srv.TripCB("cb1", 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(220 * time.Millisecond)

	// Test self-echo suppression by injecting a frame whose SrcMAC == cli.L2MAC
	selfFrame := EncodeGOOSEEthFrame(
		[6]byte{0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01},
		[6]byte{0x02, 0x61, 0x85, 0x00, 0x00, 0x99},
		false, 0, 0, GOOSEHeader{APPID: 1},
		func() []byte {
			b, _ := EncodeGOOSEPDU(GOOSEPDU{
				GocbRef: "IED1/LLN0$GO$self", TimeAllowedToLive: 1000, DatSet: "d", GoID: "s",
				StNum: 1, SqNum: 0, ConfRev: 1, AllData: []DataValue{{Type: TypeBoolean, Value: "true"}},
			})
			return b
		}(),
	)
	subPipe.inject(selfFrame)
	time.Sleep(40 * time.Millisecond)

	stopSrvStart := time.Now()
	if err := srv.Stop(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(stopSrvStart); elapsed > 2*time.Second {
		t.Fatalf("Server Stop() too slow: %v", elapsed)
	}
	stopCliStart := time.Now()
	if err := cli.Stop(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(stopCliStart); elapsed > 2*time.Second {
		t.Fatalf("Client Stop() too slow: %v", elapsed)
	}

	// Verify exponential backoff sequence from raw sent frames!
	sent := pubPipe.getSent()
	if len(sent) < 6 {
		t.Fatalf("expected >=6 published frames, got %d", len(sent))
	}
	var st1TALs []uint32
	var foundSt2Sq0 bool
	for _, raw := range sent {
		df, err := DecodeGOOSEEthFrame(raw)
		if err != nil {
			t.Fatalf("sent frame decode failed: %v", err)
		}
		if df.PDU.StNum == 1 {
			st1TALs = append(st1TALs, df.PDU.TimeAllowedToLive)
		}
		if df.PDU.StNum == 2 && df.PDU.SqNum == 0 {
			foundSt2Sq0 = true
			if df.PDU.AllData[0].Value != "true" || df.PDU.AllData[1].Value != "01" {
				t.Fatalf("trip burst values unexpected: %+v", df.PDU.AllData)
			}
		}
	}
	// First burst: 15*2=30 -> 30*2=60 -> 60*2=120 -> 120*2=240 (T0 cap)
	if len(st1TALs) < 4 || st1TALs[0] != 30 || st1TALs[1] != 60 || st1TALs[2] != 120 || st1TALs[3] != 240 {
		t.Fatalf("unexpected exponential TAL sequence for T1=15 T0=120: %v", st1TALs)
	}
	if !foundSt2Sq0 {
		t.Fatal("missing stNum=2 sqNum=0 burst frame after TripCB")
	}

	// Verify subscriber state, self-echo drop, and history
	st := cli.Status()
	if st.SelfEchoDrop != 1 {
		t.Fatalf("expected selfEchoDrop=1, got %d", st.SelfEchoDrop)
	}
	cbs := cli.ListCBs()
	if len(cbs) != 1 || cbs[0].StNum != 2 || cbs[0].StChangeCount != 1 {
		t.Fatalf("unexpected subscribed CB state: %+v", cbs)
	}
	if len(cli.ListHistory()) < 2 {
		t.Fatalf("expected >=2 history entries (FIRST + STATE_CHANGE), got %d", len(cli.ListHistory()))
	}
	assertAllTXRXHaveFields(t, "goose/server-l2", sh.snapshot(), true, false)
	assertAllTXRXHaveFields(t, "goose/client-l2", ch.snapshot(), false, true)
}

func TestUDPSimE2EAndFaultInjection(t *testing.T) {
	port := freeUDPPort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	cli := NewClient(ch)

	ccfg := DefaultClientConfig()
	ccfg.Transport = TransportUDPSim
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.FilterAppID = "0x0001"
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	scfg := DefaultServerConfig()
	scfg.Transport = TransportUDPSim
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.ControlBlocks = scfg.ControlBlocks[:1]
	scfg.ControlBlocks[0].MinTimeMs = 20
	scfg.ControlBlocks[0].MaxTimeMs = 80
	// Inject a simulation=true fault on 1 frame + corrupt length on 1 frame + drop 1 frame
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "f-sim", Enabled: true, Op: "HEARTBEAT", Action: core.FaultErrorCode, ErrorCode: FaultCodeSimulation, Remaining: 1},
		{ID: "f-drop", Enabled: true, Op: "HEARTBEAT", Action: core.FaultDrop, Remaining: 1},
		{ID: "f-badlen", Enabled: true, Op: "HEARTBEAT", Action: core.FaultCorruptChecksum, Remaining: 1},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	time.Sleep(350 * time.Millisecond)

	st := cli.Status()
	if st.RxFrames == 0 {
		t.Fatal("expected UDP-sim subscriber to receive GOOSE frames")
	}
	if st.Malformed == 0 {
		t.Fatalf("expected malformed > 0 from FaultCorruptChecksum, got %+v", st)
	}
	cbs := cli.ListCBs()
	if len(cbs) != 1 || cbs[0].SimulationCount == 0 {
		t.Fatalf("expected SIMULATION alert on subscriber, got %+v", cbs)
	}
	if gst, _ := srv.gov.Snapshot(true); gst.DroppedFrames == 0 || gst.FaultHits < 3 {
		t.Fatalf("expected server fault hits >=3 and dropped>=1, got %+v", gst)
	}
	assertAllTXRXHaveFields(t, "goose/server-udp", sh.snapshot(), true, false)
	assertAllTXRXHaveFields(t, "goose/client-udp", ch.snapshot(), false, true)
}

func TestSubscriberAlertsAndTTLExpiry(t *testing.T) {
	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	pipe := newMockL2Pipe("alert-nic")
	cli.openL2 = func(adapter string) (core.L2Handle, error) { return pipe, nil }
	ccfg := DefaultClientConfig()
	ccfg.Transport = TransportL2
	ccfg.L2Adapter = "alert-nic"
	ccfg.ExpectedConfRev = 1
	ccfg.AlertSimulation = true
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	send := func(st, sq, confRev, tal, numEntries uint32, sim, ndsCom bool) {
		p := GOOSEPDU{
			GocbRef: "IED/LLN0$GO$g1", TimeAllowedToLive: tal, DatSet: "IED/LLN0$ds1", GoID: "g1",
			TimestampMs: uint64(time.Now().UnixMilli()), TimeQuality: 0x0A,
			StNum: st, SqNum: sq, Simulation: sim, ConfRev: confRev, NdsCom: ndsCom,
			NumDatSetEntries: numEntries,
			AllData:          []DataValue{{Type: TypeBoolean, Value: "false"}},
		}
		pb, err := EncodeGOOSEPDU(p)
		if err != nil {
			t.Fatal(err)
		}
		pipe.inject(EncodeGOOSEEthFrame(
			[6]byte{0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01},
			[6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
			false, 0, 0, GOOSEHeader{APPID: 0x0001}, pb,
		))
		time.Sleep(25 * time.Millisecond)
	}

	send(1, 0, 1, 500, 1, false, false) // normal FIRST
	send(1, 3, 1, 500, 1, false, false) // SQNUM_GAP
	send(1, 2, 1, 500, 1, false, false) // OUT_OF_ORDER
	send(5, 1, 2, 500, 3, true, true)   // STNUM_GAP + SQNUM_GAP(sq!=0) + CONFREV_MISMATCH + SIMULATION + NDS_COM + ENTRY_COUNT_MISMATCH
	send(5, 2, 2, 80, 1, false, false)  // short TAL=80ms -> wait for TTL_EXPIRED
	time.Sleep(180 * time.Millisecond)

	cbs := cli.ListCBs()
	if len(cbs) != 1 {
		t.Fatalf("expected 1 CB, got %d", len(cbs))
	}
	cb := cbs[0]
	if cb.GapCount < 3 || cb.OutOfOrderCount < 1 || cb.ConfRevMismatchCount < 1 ||
		cb.SimulationCount < 1 || cb.NdsComCount < 1 || cb.TTLExpireCount < 1 || !cb.Expired {
		t.Fatalf("missing expected alert counters: %+v", cb)
	}
	if !containsStr(cb.Alerts, AlertTTLExpired) {
		t.Fatalf("expected TTL_EXPIRED alert badge, got %v", cb.Alerts)
	}
}

func TestConfigPersistenceNoByteSlicesAndBilingual(t *testing.T) {
	// Zero raw []byte in JSON view/config structs
	assertNoByteSlices(t, reflect.TypeOf(ServerConfig{}), "ServerConfig", map[reflect.Type]bool{})
	assertNoByteSlices(t, reflect.TypeOf(ClientConfig{}), "ClientConfig", map[reflect.Type]bool{})
	assertNoByteSlices(t, reflect.TypeOf(PublisherCBView{}), "PublisherCBView", map[reflect.Type]bool{})
	assertNoByteSlices(t, reflect.TypeOf(SubscribedCBView{}), "SubscribedCBView", map[reflect.Type]bool{})
	assertNoByteSlices(t, reflect.TypeOf(EntryHistoryItem{}), "EntryHistoryItem", map[reflect.Type]bool{})
	assertNoByteSlices(t, reflect.TypeOf(ClientStatus{}), "ClientStatus", map[reflect.Type]bool{})
	assertNoByteSlices(t, reflect.TypeOf(DecodedFrame{}), "DecodedFrame", map[reflect.Type]bool{})

	// ConfigProvider auto-creates goose-server.json
	dir := t.TempDir()
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("goose factory not registered")
	}
	cp, ok := f.(core.ConfigProvider)
	if !ok {
		t.Fatal("goose factory must implement core.ConfigProvider")
	}
	if cp.DefaultConfigFileName(core.RoleServer) != ServerConfigFileName {
		t.Fatalf("unexpected config filename: %s", cp.DefaultConfigFileName(core.RoleServer))
	}
	sh := &testHost{dir: dir}
	inst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ServerConfigFileName)); err != nil {
		t.Fatalf("expected %s auto-created: %v", ServerConfigFileName, err)
	}
	if _, err := inst.Invoke("get_snapshot", nil); err != nil {
		t.Fatal(err)
	}

	// Bilingual check
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(core.LangZhCN)
	pb, _ := EncodeGOOSEPDU(GOOSEPDU{
		GocbRef: "IED/LLN0$GO$g1", TimeAllowedToLive: 1000, DatSet: "ds", GoID: "g1",
		StNum: 1, SqNum: 0, ConfRev: 1, AllData: []DataValue{{Type: TypeBoolean, Value: "true"}},
	})
	raw := EncodeGOOSEEthFrame([6]byte{0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01}, [6]byte{0x02, 0, 0, 0, 0, 1}, true, 4, 1, GOOSEHeader{APPID: 1}, pb)
	fields := DescribeGOOSEFrameFields(raw)
	if len(fields) == 0 || fields[0].Name != "Dst MAC" {
		t.Fatalf("expected English field name 'Dst MAC', got %+v", fields)
	}
}
