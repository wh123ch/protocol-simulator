package dnp3

import (
	"bytes"
	"encoding/json"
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
	mu     sync.Mutex
	logs   []core.FrameLog
	cfgDir string
}

func (h *testHost) Emit(event string, payload any) {}
func (h *testHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}
func (h *testHost) NotifyStopped(reason string) {}
func (h *testHost) ConfigDir() string           { return h.cfgDir }

func (h *testHost) hasText(substr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, l := range h.logs {
		if strings.Contains(l.Summary, substr) {
			return true
		}
	}
	return false
}

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	port, _ := strconv.Atoi(p)
	return port
}

func TestDNP3CRC16AndFraming(t *testing.T) {
	// Standard IEEE 1815 / CRC-16/DNP check value for ASCII "123456789" is 0xEA82.
	if got := CalcCRC16([]byte("123456789")); got != 0xEA82 {
		t.Fatalf("CalcCRC16(123456789) = 0x%04X, want 0xEA82", got)
	}

	// Transport segmentation + multi-block link frame round-trip (>500 bytes APDU).
	apdu := make([]byte, 560)
	for i := range apdu {
		apdu[i] = byte((i*13 + 7) & 0xFF)
	}
	segs, nextSeq := SegmentTransport(apdu, 62)
	if len(segs) != 3 || nextSeq != 1 { // 249 + 249 + 62, seq 62 -> 63 -> 0 -> 1
		t.Fatalf("unexpected segmentation: count=%d nextSeq=%d", len(segs), nextSeq)
	}
	var asm TransportAssembler
	var reasm []byte
	for i, seg := range segs {
		raw, err := EncodeLinkFrame(LinkFrame{Dir: true, PRM: true, FC: LinkPriUnconfirmedData, Dst: 10, Src: 1, Data: seg})
		if err != nil {
			t.Fatal(err)
		}
		f, _, err := ReadLinkFrame(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("ReadLinkFrame seg %d failed: %v", i, err)
		}
		if f.Dst != 10 || f.Src != 1 || f.FC != LinkPriUnconfirmedData {
			t.Fatalf("header mismatch: %+v", f)
		}
		out, done, err := asm.Push(f.Data)
		if err != nil {
			t.Fatalf("assembler seg %d failed: %v", i, err)
		}
		if i < len(segs)-1 && done {
			t.Fatalf("assembler finished prematurely at seg %d", i)
		}
		if done {
			reasm = out
		}
	}
	if !bytes.Equal(reasm, apdu) {
		t.Fatalf("reassembled APDU mismatch: len=%d want=%d", len(reasm), len(apdu))
	}

	// Corrupted CRC must be rejected.
	raw, _ := EncodeLinkFrame(LinkFrame{Dir: true, PRM: true, FC: LinkPriResetStates, Dst: 10, Src: 1})
	raw[len(raw)-1] ^= 0xFF
	if _, _, err := ReadLinkFrame(bytes.NewReader(raw)); err == nil {
		t.Fatal("expected CRC corruption error")
	}

	// Out-of-sequence transport chunk must be rejected.
	var asm2 TransportAssembler
	_, _, _ = asm2.Push(segs[0])
	if _, _, err := asm2.Push(segs[2]); err == nil {
		t.Fatal("expected sequence mismatch error")
	}
}

func TestDNP3ConfigAutoGenerateAndReload(t *testing.T) {
	dir := t.TempDir()
	host := &testHost{cfgDir: dir}
	f := &factory{}
	inst, err := f.New(core.RoleServer, host)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected auto-generated %s: %v", cfgPath, err)
	}
	snap, err := inst.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(snap); err != nil {
		t.Fatalf("snapshot JSON marshal failed: %v", err)
	}

	// Explicit empty points array must NOT revert to defaults.
	altPath := filepath.Join(dir, "empty_pts.json")
	fc := DefaultServerFileConfig()
	fc.Server.LocalAddr = 99
	fc.Points = []PointDef{}
	if err := saveServerFileConfig(altPath, fc); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadServerFileConfig(altPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.LocalAddr != 99 || len(loaded.Points) != 0 {
		t.Fatalf("loaded empty points mismatch: addr=%d pts=%d", loaded.Server.LocalAddr, len(loaded.Points))
	}
}

func TestDNP3ServerClientEndToEnd(t *testing.T) {
	store := NewPointStore()
	srvHost := &testHost{}
	srv := NewServer(srvHost, store)
	port := pickFreePort(t)
	sCfg := DefaultServerConfig()
	sCfg.Host = "127.0.0.1"
	sCfg.Port = port
	sCfg.LocalAddr = 10
	sCfg.SBOTimeoutMs = 2000
	if err := srv.Start(sCfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cliHost := &testHost{}
	cli := NewClient(cliHost)
	cCfg := DefaultClientConfig()
	cCfg.Host = "127.0.0.1"
	cCfg.Port = port
	cCfg.LocalAddr = 1
	cCfg.RemoteAddr = 10
	cCfg.AutoIntegrityOnConn = false
	cCfg.AutoClearRestart = false
	cCfg.AutoTimeSync = false
	if err := cli.Start(cCfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// 1. Link Reset & Link Status.
	lr, err := cli.LinkReset()
	if err != nil || lr["fc"] != LinkSecACK {
		t.Fatalf("LinkReset failed: %v err=%v", lr, err)
	}
	ls, err := cli.LinkStatus()
	if err != nil || ls["fc"] != LinkSecLinkStatus {
		t.Fatalf("LinkStatus failed: %v err=%v", ls, err)
	}

	// 2. Integrity Poll (Class 1/2/3/0) preserves per-point variations including float32 AI[2]=220.4.
	ir, err := cli.ReadIntegrity()
	if err != nil {
		t.Fatalf("ReadIntegrity failed: %v", err)
	}
	objs := ir["objects"].([]DecodedObject)
	if len(objs) < 15 {
		t.Fatalf("expected >=15 objects in integrity scan, got %d", len(objs))
	}
	var gotAI2, gotAO1 bool
	for _, o := range objs {
		if o.Kind == "ai" && o.Index == 2 && math.Abs(o.FloatVal-220.4) < 0.01 {
			gotAI2 = true
		}
		if o.Kind == "ao" && o.Index == 1 && math.Abs(o.FloatVal-220.0) < 0.01 {
			gotAO1 = true
		}
	}
	if !gotAI2 || !gotAO1 {
		t.Fatalf("per-point float32 variations not preserved: gotAI2=%v gotAO1=%v", gotAI2, gotAO1)
	}

	// 3. Packed G1V1 & G3V1 reads.
	if r, err := cli.ReadGroup(1, 1, QualAllObjects, 0, 0); err != nil || len(r["objects"].([]DecodedObject)) != 4 {
		t.Fatalf("G1V1 packed read failed: %v err=%v", r, err)
	}
	if r, err := cli.ReadGroup(3, 1, QualAllObjects, 0, 0); err != nil || len(r["objects"].([]DecodedObject)) != 2 {
		t.Fatalf("G3V1 packed read failed: %v err=%v", r, err)
	}

	// 4. Write IIN G80V1 (clear DEVICE_RESTART) & Write Time G50V1 (clear NEED_TIME).
	if r, err := cli.ClearRestart(); err != nil || (r["iin1"].(byte)&IIN1DeviceRestart) != 0 {
		t.Fatalf("ClearRestart failed: %v err=%v", r, err)
	}
	if r, err := cli.WriteTime(time.Now().UnixMilli()); err != nil || (r["iin1"].(byte)&IIN1NeedTime) != 0 {
		t.Fatalf("WriteTime failed: %v err=%v", r, err)
	}

	// 5. CROB SBO + OPERATE without SELECT (NO_SELECT) + AO Direct Operate.
	if r, err := cli.OperateCROB(FCOPERATE, 0, CROB{Code: CROBOpLatchOn, Count: 1}); err != nil {
		t.Fatal(err)
	} else {
		txt := r["objects"].([]DecodedObject)[0].ValueText
		if !strings.Contains(txt, "NO_SELECT") {
			t.Fatalf("expected NO_SELECT without prior SELECT, got %q", txt)
		}
	}
	if _, err := cli.SelectAndOperateCROB(0, CROB{Code: CROBOpLatchOn, Count: 1}); err != nil {
		t.Fatalf("SelectAndOperateCROB failed: %v", err)
	}
	if bo, ok := store.Get("bo", 0); !ok || !bo.BoolVal {
		t.Fatalf("expected BO[0] latched ON, got %+v", bo)
	}
	if _, err := cli.OperateAO(FCDIRECTOPERATE, 1, 3, 0, 235.5); err != nil {
		t.Fatalf("OperateAO float32 failed: %v", err)
	}
	if ao, ok := store.Get("ao", 1); !ok || math.Abs(ao.FloatVal-235.5) > 0.01 {
		t.Fatalf("expected AO[1]=235.5, got %+v", ao)
	}

	// 6. Freeze & Clear counters (G20 -> G21) + Delay Measure + Cold Restart.
	if _, err := cli.Freeze(20, true); err != nil {
		t.Fatalf("FreezeAndClear failed: %v", err)
	}
	if c0, _ := store.Get("counter", 0); c0.FrozenUint != 123456 || c0.UintVal != 0 {
		t.Fatalf("expected frozen=123456 cleared=0, got %+v", c0)
	}
	if r, err := cli.DelayMeasure(); err != nil || len(r["objects"].([]DecodedObject)) != 1 {
		t.Fatalf("DelayMeasure failed: %v err=%v", r, err)
	}
	if r, err := cli.Restart(true); err != nil || (r["iin1"].(byte)&IIN1DeviceRestart) == 0 {
		t.Fatalf("ColdRestart should set DEVICE_RESTART, got %v err=%v", r, err)
	}

	// 7. Enable Unsolicited (FC=20), inject BI change event -> client receives FC=130 & auto-confirms FC=0.
	if _, err := cli.SetUnsolicited(true, true, true, true); err != nil {
		t.Fatalf("EnableUnsolicited failed: %v", err)
	}
	store.ClearEvents()
	p0, _ := store.Get("bi", 0)
	p0.BoolVal = !p0.BoolVal
	store.Upsert(p0, true)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c1, c2, c3, _ := store.EventCounts()
		if cli.Status().TotalUnsol > 0 && c1 == 0 && c2 == 0 && c3 == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("unsolicited response not received/confirmed in time: status=%+v", cli.Status())
}

func TestDNP3PollingAndDisconnectReconnect(t *testing.T) {
	if !DefaultClientConfig().AutoReconnect {
		t.Fatal("expected DefaultClientConfig().AutoReconnect == true")
	}
	store := NewPointStore()
	port := pickFreePort(t)
	sCfg := DefaultServerConfig()
	sCfg.Host = "127.0.0.1"
	sCfg.Port = port
	srv := NewServer(&testHost{}, store)
	if err := srv.Start(sCfg); err != nil {
		t.Fatal(err)
	}

	cliHost := &testHost{}
	cli := NewClient(cliHost)
	cCfg := DefaultClientConfig()
	cCfg.Host = "127.0.0.1"
	cCfg.Port = port
	cCfg.AutoIntegrityOnConn = false
	cCfg.ReconnectIntervalMs = 500
	if err := cli.Start(cCfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	cli.SetPolls([]PollTask{
		{ID: "p1", Name: "integrity", Enabled: true, Action: "integrity", IntervalMs: 250},
		{ID: "p2", Name: "delay", Enabled: true, Action: "delay", IntervalMs: 250},
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		polls := cli.ListPolls()
		if len(polls) == 2 && polls[0].OkCount > 0 && polls[1].OkCount > 0 {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	for _, p := range cli.ListPolls() {
		if p.OkCount == 0 || p.LastValue == "" {
			t.Fatalf("poll task %s failed: %+v", p.ID, p)
		}
	}

	// Stop server -> verify disconnect + retry failure logs + non-empty lastError.
	_ = srv.Stop()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().State == "reconnecting" && cliHost.hasText("DNP3 重连失败") && cliHost.hasText("连接已断开") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st := cli.Status(); st.State != "reconnecting" || st.LastError == "" || !cliHost.hasText("DNP3 重连失败") {
		t.Fatalf("expected reconnecting with retry log, got %+v", st)
	}

	// Restart server -> verify auto-reconnect succeeds.
	srv2 := NewServer(&testHost{}, store)
	if err := srv2.Start(sCfg); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().State == "connected" && cliHost.hasText("重新连接成功") {
			return
		}
		time.Sleep(60 * time.Millisecond)
	}
	t.Fatalf("expected auto-reconnect to connected, got %+v", cli.Status())
}
