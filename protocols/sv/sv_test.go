package sv

import (
	"encoding/json"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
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

type mockL2Bus struct {
	mu      sync.Mutex
	handles []*mockL2Handle
}

func (b *mockL2Bus) open(adapter string) (core.L2Handle, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	h := &mockL2Handle{
		bus:     b,
		adapter: adapter,
		rx:      make(chan []byte, 256),
		done:    make(chan struct{}),
	}
	b.handles = append(b.handles, h)
	return h, nil
}

func (b *mockL2Bus) broadcast(sender *mockL2Handle, frame []byte) {
	b.mu.Lock()
	targets := make([]*mockL2Handle, len(b.handles))
	copy(targets, b.handles)
	b.mu.Unlock()
	for _, h := range targets {
		// Deliver to all handles (including echo check via caller if desired, or simulate wire).
		if h == sender {
			continue
		}
		cp := append([]byte(nil), frame...)
		select {
		case h.rx <- cp:
		default:
		}
	}
}

type mockL2Handle struct {
	bus     *mockL2Bus
	adapter string
	rx      chan []byte
	done    chan struct{}
	once    sync.Once
}

func (h *mockL2Handle) AdapterName() string   { return h.adapter }
func (h *mockL2Handle) SetFilter(string) error { return nil }
func (h *mockL2Handle) SendPacket(frame []byte) error {
	select {
	case <-h.done:
		return io.EOF
	default:
		h.bus.broadcast(h, frame)
		return nil
	}
}
func (h *mockL2Handle) ReadPacket() ([]byte, error) {
	select {
	case <-h.done:
		return nil, io.EOF
	case pkt := <-h.rx:
		return pkt, nil
	case <-time.After(25 * time.Millisecond):
		return nil, nil
	}
}
func (h *mockL2Handle) Close() error {
	h.once.Do(func() { close(h.done) })
	return nil
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) {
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields (rawHex=%q)", label, i, l.Direction, l.FC, l.Summary, l.RawHex)
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name (%+v)", label, i, l.Direction, j, f)
			}
		}
	}
	if tx == 0 && rx == 0 {
		t.Errorf("%s emitted 0 TX/RX logs", label)
	}
	t.Logf("%s fields audit OK: TX=%d RX=%d", label, tx, rx)
}

func TestCodecSavPduNoASDU1And8VLANAndPadding(t *testing.T) {
	wf := DefaultWaveformConfig()
	now := time.Date(2026, 3, 15, 10, 20, 30, 500000000, time.UTC)

	for _, noASDU := range []int{1, 8} {
		asdus := make([]ASDU, noASDU)
		for i := 0; i < noASDU; i++ {
			chs := ComputePhsMeas1Sample(wf, 50, 80, uint16(i), QualValidityGood|QualTest)
			asdus[i] = ASDU{
				SvID:        "MU01_SV01",
				HasDatSet:   true,
				DatSet:      "MU01_LD0/LLN0$PhsMeas1",
				SmpCnt:      uint16(100 + i),
				ConfRev:     7,
				HasRefrTm:   true,
				RefrTm:      now,
				RefrTmTQ:    0x0A,
				HasSmpSynch: true,
				SmpSynch:    SmpSynchGlobal,
				HasSmpRate:  true,
				SmpRate:     80,
				SeqData:     EncodePhsMeas1(chs),
				HasSmpMod:   true,
				SmpMod:      SmpModPerNormalPeriod,
				HasGmidData: true,
				GmidData:    [8]byte{0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55},
			}
		}
		sav := SavPdu{
			NoASDU:      uint16(noASDU),
			HasSecurity: true,
			SecurityRaw: []byte{0xDE, 0xAD, 0xBE, 0xEF},
			ASDUs:       asdus,
		}
		eth, pdu, err := EncodeEthSVFrame(DefaultDstMAC, DefaultSrcMAC, true, DefaultVLANPrio, 12, 0x4005, Reserve1SimulatedBit, 0, sav)
		if err != nil {
			t.Fatalf("noASDU=%d encode failed: %v", noASDU, err)
		}
		// Append artificial trailing Ethernet padding bytes to verify strict Length stripping.
		padded := append(append([]byte(nil), eth...), 0x00, 0x00, 0x00, 0x00, 0xAA, 0xBB)

		dec, err := DecodeEthSVFrame(padded)
		if err != nil {
			t.Fatalf("noASDU=%d decode failed: %v", noASDU, err)
		}
		if !dec.Eth.HasVLAN || dec.Eth.VLANPrio != 4 || dec.Eth.VLANID != 12 || dec.Eth.EtherType != 0x88BA {
			t.Fatalf("VLAN mismatch: %+v", dec.Eth)
		}
		if dec.Frame.APPID != 0x4005 || !dec.Frame.Simulated() || int(dec.Frame.Length) != len(pdu) || len(dec.Frame.RawPDU) != len(pdu) {
			t.Fatalf("SV header / padding strip mismatch: appId=0x%X len=%d want=%d raw=%d", dec.Frame.APPID, dec.Frame.Length, len(pdu), len(dec.Frame.RawPDU))
		}
		if int(dec.Frame.SavPdu.NoASDU) != noASDU || len(dec.Frame.SavPdu.ASDUs) != noASDU {
			t.Fatalf("noASDU mismatch: got %d / %d", dec.Frame.SavPdu.NoASDU, len(dec.Frame.SavPdu.ASDUs))
		}
		if !dec.Frame.SavPdu.HasSecurity || len(dec.Frame.SavPdu.SecurityRaw) != 4 {
			t.Fatalf("security optional field lost")
		}
		a0 := dec.Frame.SavPdu.ASDUs[0]
		if a0.SvID != "MU01_SV01" || a0.DatSet != "MU01_LD0/LLN0$PhsMeas1" || a0.SmpCnt != 100 || a0.ConfRev != 7 || a0.SmpSynch != SmpSynchGlobal || a0.SmpRate != 80 || a0.SmpMod != 0 {
			t.Fatalf("ASDU[0] field mismatch: %+v", a0)
		}
		if math.Abs(a0.RefrTm.Sub(now).Seconds()) > 0.001 || a0.RefrTmTQ != 0x0A {
			t.Fatalf("RefrTm mismatch: got %v tq=0x%X", a0.RefrTm, a0.RefrTmTQ)
		}
		chs, err := DecodePhsMeas1(a0.SeqData)
		if err != nil || chs[0].Quality != QualTest {
			t.Fatalf("PhsMeas1 decode mismatch: err=%v q=0x%X", err, chs[0].Quality)
		}
		fields := DescribeSVFrameFields(padded, true)
		if len(fields) == 0 {
			t.Fatalf("noASDU=%d DescribeSVFrameFields returned empty", noASDU)
		}
	}

	// Non-VLAN frame also decodes cleanly.
	ethNoVLAN, _, err := EncodeEthSVFrame(DefaultDstMAC, DefaultSrcMAC, false, 0, 0, 0x4000, 0, 0, SavPdu{
		NoASDU: 1,
		ASDUs:  []ASDU{{SvID: "PLAIN", SmpCnt: 0, ConfRev: 1, HasSmpSynch: true, SmpSynch: 2, SeqData: make([]byte, PhsMeas1Size)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	decNoVLAN, err := DecodeEthSVFrame(ethNoVLAN)
	if err != nil || decNoVLAN.Eth.HasVLAN || decNoVLAN.Frame.Simulated() {
		t.Fatalf("non-VLAN decode mismatch: err=%v vlan=%v", err, decNoVLAN.Eth.HasVLAN)
	}
}

func TestPhsMeas1ScaleAndWaveformRMS(t *testing.T) {
	// 1 mA/LSB for current, 10 mV/LSB for voltage.
	if r := EngToRaw(0, 12.345); r != 12345 {
		t.Fatalf("expected 12345 mA, got %d", r)
	}
	if v := RawToEng(0, -12345); math.Abs(v-(-12.345)) > 1e-6 {
		t.Fatalf("expected -12.345 A, got %f", v)
	}
	if r := EngToRaw(4, 100.25); r != 10025 {
		t.Fatalf("expected 10025 (x10mV), got %d", r)
	}
	if v := RawToEng(4, 10025); math.Abs(v-100.25) > 1e-6 {
		t.Fatalf("expected 100.25 V, got %f", v)
	}
	// Verify full-cycle RMS & phase estimation.
	wf := DefaultWaveformConfig()
	est := newRMSEstimator(80)
	var last [ChannelCount]ChannelSample
	for sc := uint16(0); sc < 80; sc++ {
		last = ComputePhsMeas1Sample(wf, 50, 80, sc, 0)
		est.push(sc, last)
	}
	ms := est.metrics(last)
	if math.Abs(ms[0].RMS-100.0) > 0.05 || math.Abs(ms[4].RMS-57.735) > 0.05 {
		t.Fatalf("RMS mismatch: Ia=%.3f Va=%.3f", ms[0].RMS, ms[4].RMS)
	}
	if math.Abs(ms[0].PhaseDeg-0.0) > 0.2 || math.Abs(ms[1].PhaseDeg-(-120.0)) > 0.2 || math.Abs(ms[2].PhaseDeg-120.0) > 0.2 {
		t.Fatalf("3-phase angle mismatch: Ia=%.2f Ib=%.2f Ic=%.2f", ms[0].PhaseDeg, ms[1].PhaseDeg, ms[2].PhaseDeg)
	}
}

func TestSVMockL2E2EAndFieldsAudit(t *testing.T) {
	bus := &mockL2Bus{}
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	srv.openL2 = bus.open
	cli := NewClient(ch)
	cli.openL2 = bus.open

	cc := DefaultClientConfig()
	cc.Transport = TransportL2
	cc.L2Adapter = "mock0"
	cc.L2MAC = "02:61:85:00:00:99"
	cc.FilterAPPID = 0x4000
	cc.LogSampleEveryN = 1
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}

	sc := DefaultServerConfig()
	sc.Transport = TransportL2
	sc.L2Adapter = "mock0"
	sc.L2MAC = core.FormatMAC(DefaultSrcMAC)
	sc.FrameRateHz = 200
	sc.LogSampleEveryN = 1
	sc.UseVLAN = true
	sc.VLANPrio = 4
	sc.VLANID = 1
	if err := srv.Start(sc); err != nil {
		_ = cli.Stop()
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cli.StateView().Stats.RxFrames >= 10 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := cli.StateView().Stats.RxFrames; got < 10 {
		_ = srv.Stop()
		_ = cli.Stop()
		t.Fatalf("expected >=10 L2 SV frames, got %d", got)
	}

	// Verify graceful Stop() < 2s.
	for name, fn := range map[string]func() error{"server": srv.Stop, "client": cli.Stop} {
		done := make(chan error, 1)
		go func() { done <- fn() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s Stop error: %v", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s Stop() hung > 2s", name)
		}
	}

	assertAllTXRXHaveFields(t, "sv/l2/server", sh.snapshot())
	assertAllTXRXHaveFields(t, "sv/l2/client", ch.snapshot())
}

func TestSVUDPSimE2EAndConfigPersistence(t *testing.T) {
	cfgDir := t.TempDir()
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("sv protocol factory not registered")
	}
	info := f.Info()
	if info.ID != "sv" || info.Name != "SV (IEC 61850)" || info.DefaultPort != 0 {
		t.Fatalf("unexpected Info(): %+v", info)
	}
	sh := &testHost{dir: cfgDir}
	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected %s to be auto-created: %v", cfgPath, err)
	}

	sc := DefaultServerConfig()
	sc.Transport = TransportUDPSim
	sc.Host = "127.0.0.1"
	sc.UDPPort = 0
	sc.FrameRateHz = 100
	sc.NoASDU = 8
	sc.LogSampleEveryN = 1
	scRaw, _ := json.Marshal(sc)
	if err := srvInst.Start(scRaw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvInst.Stop() }()

	snapAny, err := srvInst.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	la := snapAny.(map[string]any)["listenAddr"].(string)
	// udp-sim://127.0.0.1:<port> (APPID=0x4000)
	hp := strings.Split(strings.TrimPrefix(la, "udp-sim://"), " ")[0]
	h, ps, _ := net.SplitHostPort(hp)
	port, _ := strconv.Atoi(ps)

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Transport = TransportUDPSim
	cc.Host = h
	cc.UDPPort = port
	cc.LogSampleEveryN = 1
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cli.StateView().Stats.RxASDUs >= 16 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	st := cli.StateView().Stats
	if st.RxASDUs < 16 || st.SmpCntGaps != 0 || st.DecodeErrors != 0 {
		t.Fatalf("unexpected udp-sim stats: %+v", st)
	}

	_ = cli.Stop()
	_ = srvInst.Stop()
	assertAllTXRXHaveFields(t, "sv/udp-sim/server", sh.snapshot())
	assertAllTXRXHaveFields(t, "sv/udp-sim/client", ch.snapshot())
}

func TestSVAnomalyDetectionAndFaultInjection(t *testing.T) {
	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Transport = TransportL2
	cc.FilterAPPID = 0x4000
	cc.ExpectedConfRev = 1
	cc.LogSampleEveryN = 1
	// Initialize state directly to exercise handleSVPDU deterministically without opening real Npcap.
	cli.cfg = cc
	cli.lockedConf = 1
	cli.hasConf = true
	cli.est = newRMSEstimator(80)

	makeFrame := func(smpCnt uint16, confRev uint32, synch uint8, q uint32, res1 uint16) []byte {
		chs := ComputePhsMeas1Sample(DefaultWaveformConfig(), 50, 80, smpCnt, q)
		pdu, err := EncodeSVPDU(0x4000, res1, 0, SavPdu{
			NoASDU: 1,
			ASDUs: []ASDU{{
				SvID: "TEST", SmpCnt: smpCnt, ConfRev: confRev,
				HasSmpSynch: true, SmpSynch: synch, SeqData: EncodePhsMeas1(chs),
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return pdu
	}

	// Normal baseline 10 -> 11
	cli.handleSVPDU("peer", makeFrame(10, 1, 2, 0, 0), false, makeFrame(10, 1, 2, 0, 0))
	cli.handleSVPDU("peer", makeFrame(11, 1, 2, 0, 0), false, makeFrame(11, 1, 2, 0, 0))
	// Duplicate 11
	cli.handleSVPDU("peer", makeFrame(11, 1, 2, 0, 0), false, makeFrame(11, 1, 2, 0, 0))
	// Gap 11 -> 15 (missing 3: 12, 13, 14)
	cli.handleSVPDU("peer", makeFrame(15, 1, 2, 0, 0), false, makeFrame(15, 1, 2, 0, 0))
	// Out-of-order 15 -> 13
	cli.handleSVPDU("peer", makeFrame(13, 1, 2, 0, 0), false, makeFrame(13, 1, 2, 0, 0))
	// confRev mismatch (2 != 1), smpSynch loss (0), Quality Invalid+Test+Derived, Simulated bit
	cli.handleSVPDU("peer", makeFrame(16, 2, 0, QualValidityInvalid|QualTest|QualDerived, Reserve1SimulatedBit), false, makeFrame(16, 2, 0, QualValidityInvalid|QualTest|QualDerived, Reserve1SimulatedBit))

	st := cli.StateView().Stats
	if st.SmpCntDuplicates != 1 || st.SmpCntGaps != 1 || st.SmpCntMissing != 3 || st.SmpCntOutOfOrder != 1 {
		t.Fatalf("smpCnt anomaly counts mismatch: %+v", st)
	}
	if st.ConfRevMismatch != 1 || st.SmpSynchLoss != 1 || st.QualityAbnormal != 1 || st.SimulatedFrames != 1 {
		t.Fatalf("metadata anomaly counts mismatch: %+v", st)
	}

	// Verify ServerGov fault injection: drop, corrupt, truncate, smpCntJump, forceSmpSynch0.
	bus := &mockL2Bus{}
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	srv.openL2 = bus.open
	sc := DefaultServerConfig()
	sc.Transport = TransportL2
	sc.L2Adapter = "mock0"
	sc.LogSampleEveryN = 1
	sc.ForceSmpSynch0 = true
	sc.Quality = QualityConfig{Validity: "questionable", Test: true, Derived: true}
	sc.Governance.FaultRules = []core.FaultRule{
		{ID: "r-drop", Enabled: true, Op: "SV_PUBLISH", Action: core.FaultDrop, Remaining: 1},
		{ID: "r-corrupt", Enabled: true, Op: "SV_PUBLISH", Action: core.FaultCorruptChecksum, Remaining: 1},
		{ID: "r-trunc", Enabled: true, Op: "SV_PUBLISH", Action: core.FaultTruncate, Remaining: 1},
	}
	cHandle, _ := bus.open("sub0")
	defer func() { _ = cHandle.Close() }()

	srv.cfg = sc
	srv.gov.SetConfig(sc.Governance)
	srv.running = true
	srv.l2, _ = bus.open("pub0")
	defer func() { _ = srv.l2.Close() }()

	stopCh := make(chan struct{})
	srv.InjectSmpCntJump(5)
	srv.publishOneFrame(stopCh) // hits r-drop (no packet sent, smpCnt jumped to 5->6)
	srv.publishOneFrame(stopCh) // hits r-corrupt (bad BER tag 0x9F)
	srv.publishOneFrame(stopCh) // hits r-trunc (truncated frame)
	srv.publishOneFrame(stopCh) // clean frame with smpSynch=0 & Quality questionable|test|derived

	var pkts [][]byte
	for i := 0; i < 3; i++ {
		pkt, err := cHandle.ReadPacket()
		if err != nil || len(pkt) == 0 {
			t.Fatalf("expected packet %d, got len=%d err=%v", i, len(pkt), err)
		}
		pkts = append(pkts, pkt)
	}
	if _, err := DecodeEthSVFrame(pkts[0]); err == nil {
		t.Fatal("expected corrupt frame decode failure")
	}
	if _, err := DecodeEthSVFrame(pkts[1]); err == nil {
		t.Fatal("expected truncated frame decode failure")
	}
	good, err := DecodeEthSVFrame(pkts[2])
	if err != nil {
		t.Fatalf("expected valid 4th frame, got %v", err)
	}
	if good.Frame.SavPdu.ASDUs[0].SmpCnt != 8 || good.Frame.SavPdu.ASDUs[0].SmpSynch != 0 {
		t.Fatalf("expected jumped smpCnt=8 & smpSynch=0, got %+v", good.Frame.SavPdu.ASDUs[0])
	}
	chs, _ := DecodePhsMeas1(good.Frame.SavPdu.ASDUs[0].SeqData)
	wantQ := QualValidityQuestionable | QualTest | QualDerived
	if chs[0].Quality != wantQ {
		t.Fatalf("expected quality 0x%X, got 0x%X", wantQ, chs[0].Quality)
	}
	if gst, _ := srv.gov.Snapshot(false); gst.DroppedFrames != 1 || gst.FaultHits != 3 {
		t.Fatalf("unexpected gov stats: %+v", gst)
	}
}
