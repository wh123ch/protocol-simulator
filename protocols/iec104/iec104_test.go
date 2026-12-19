package iec104

import (
	"bytes"
	"encoding/json"
	"math"
	"net"
	"os"
	"path/filepath"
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

func TestAPCIAndSeqMath(t *testing.T) {
	// Exact standard U-frame bytes verified against lib60870.
	if got := FormatHex(EncodeUFrame(UStartDTAct)); got != "68 04 07 00 00 00" {
		t.Fatalf("unexpected STARTDT act: %s", got)
	}
	if got := FormatHex(EncodeUFrame(UStartDTCon)); got != "68 04 0B 00 00 00" {
		t.Fatalf("unexpected STARTDT con: %s", got)
	}
	if got := FormatHex(EncodeUFrame(UTestFRAct)); got != "68 04 43 00 00 00" {
		t.Fatalf("unexpected TESTFR act: %s", got)
	}
	if got := FormatHex(EncodeUFrame(UTestFRCon)); got != "68 04 83 00 00 00" {
		t.Fatalf("unexpected TESTFR con: %s", got)
	}

	// Sequence wraparound at 32767 -> 0.
	if SeqNext(32767) != 0 {
		t.Fatalf("expected wrap to 0")
	}
	if !SeqAckValid(32765, 2, 32767) || !SeqAckValid(32765, 2, 1) || SeqAckValid(32765, 2, 5) {
		t.Fatalf("SeqAckValid wraparound check failed")
	}

	// I/S frame encode + ReadAPDU stream resync past junk bytes.
	fI, err := EncodeIFrame(32767, 128, []byte{0x64, 0x01, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x14})
	if err != nil {
		t.Fatal(err)
	}
	fS := EncodeSFrame(300)
	stream := append([]byte{0xAA, 0xBB}, append(fI, fS...)...)
	r := bytes.NewReader(stream)
	a1, err := ReadAPDU(r)
	if err != nil || a1.Format != FrameI || a1.SendNo != 32767 || a1.RecvNo != 128 {
		t.Fatalf("ReadAPDU I failed: %+v err=%v", a1, err)
	}
	a2, err := ReadAPDU(r)
	if err != nil || a2.Format != FrameS || a2.RecvNo != 300 {
		t.Fatalf("ReadAPDU S failed: %+v err=%v", a2, err)
	}
}

func TestASDUAndCP56Time2a(t *testing.T) {
	ts := time.Date(2026, 12, 20, 1, 23, 45, 678_000_000, time.Local)
	cp := EncodeCP56Time2a(ts)
	gotTS, inv, _ := DecodeCP56Time2a(cp[:])
	if inv || gotTS.UnixMilli() != ts.UnixMilli() {
		t.Fatalf("CP56Time2a mismatch: got=%v want=%v inv=%v", gotTS, ts, inv)
	}

	p := DefaultAppParams()
	raw, err := EncodeASDU(ASDU{
		TypeID:     M_ME_TF_1,
		IsSequence: true,
		COT:        COTSpontaneous,
		OA:         5,
		CA:         2,
		Objects: []InfoObject{
			{IOA: 16385, FloatVal: 12.5, Quality: QualNT, TimeMs: ts.UnixMilli()},
			{IOA: 16386, FloatVal: -3.25, Quality: 0, TimeMs: ts.UnixMilli()},
		},
	}, p)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeASDU(raw, p)
	if err != nil {
		t.Fatal(err)
	}
	if dec.TypeID != M_ME_TF_1 || !dec.IsSequence || dec.OA != 5 || dec.CA != 2 || len(dec.Objects) != 2 {
		t.Fatalf("unexpected decoded ASDU: %+v", dec)
	}
	if dec.Objects[1].IOA != 16386 || math.Abs(float64(dec.Objects[1].FloatVal-(-3.25))) > 0.001 {
		t.Fatalf("unexpected second object: %+v", dec.Objects[1])
	}
}

func TestEndToEndIEC104ServerClient(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	store := NewPointStore()
	srv := NewServer(&testHost{}, store)
	sCfg := DefaultServerConfig()
	sCfg.Host = "127.0.0.1"
	sCfg.Port = port
	sCfg.K = 6
	sCfg.W = 2 // force frequent S-frames
	sCfg.T2 = 1
	sCfg.SendInitEnd = true
	if err := srv.Start(sCfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(&testHost{})
	cCfg := DefaultClientConfig()
	cCfg.Host = "127.0.0.1"
	cCfg.Port = port
	cCfg.K = 6
	cCfg.W = 2
	cCfg.T2 = 1
	cCfg.AutoStartDT = true
	cCfg.AutoReconnect = false
	if err := cli.Start(cCfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Wait for STARTDT con + M_EI_NA_1.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().DataActive {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !cli.Status().DataActive {
		t.Fatalf("expected STARTDT active")
	}

	// General Interrogation (C_IC_NA_1).
	if _, err := cli.GeneralInterrogation(1, 20); err != nil {
		t.Fatalf("GI failed: %v", err)
	}
	// Counter Interrogation (C_CI_NA_1).
	if _, err := cli.CounterInterrogation(1, 5); err != nil {
		t.Fatalf("CI failed: %v", err)
	}
	// Clock Sync (C_CS_NA_1).
	if _, err := cli.ClockSync(1, time.Now().UnixMilli()); err != nil {
		t.Fatalf("ClockSync failed: %v", err)
	}
	// Read point (C_RD_NA_1) + Unknown CA/IOA negative tests.
	if _, err := cli.ReadPoint(1, 16385); err != nil {
		t.Fatalf("ReadPoint failed: %v", err)
	}
	if _, err := cli.ReadPoint(99, 1); err != nil {
		t.Fatalf("ReadPoint unknown CA send failed: %v", err)
	}
	if _, err := cli.ReadPoint(1, 99999); err != nil {
		t.Fatalf("ReadPoint unknown IOA send failed: %v", err)
	}

	// SBO Single Command (Select then Execute) on IOA=1.
	if _, err := cli.SendSingleCommand(1, 1, false, true, 0); err != nil {
		t.Fatalf("SingleCommand Select failed: %v", err)
	}
	if _, err := cli.SendSingleCommand(1, 1, false, false, 0); err != nil {
		t.Fatalf("SingleCommand Execute failed: %v", err)
	}
	// Double Command on IOA=101 (set DPI=1).
	if _, err := cli.SendDoubleCommand(1, 101, 1, false, 0); err != nil {
		t.Fatalf("DoubleCommand failed: %v", err)
	}
	// Short-float Setpoint on IOA=16386.
	if _, err := cli.SendSetpoint(1, 16386, C_SE_NC_1, 222.5, 0, false, 0); err != nil {
		t.Fatalf("Setpoint failed: %v", err)
	}
	// TESTFR heartbeat.
	if err := cli.TestFR(); err != nil {
		t.Fatalf("TestFR failed: %v", err)
	}

	time.Sleep(400 * time.Millisecond)

	// Verify server applied control commands.
	if p, ok := store.Get(1, 1); !ok || p.BoolVal {
		t.Fatalf("expected IOA=1 to become false after C_SC_NA_1, got %+v", p)
	}
	if p, ok := store.Get(1, 101); !ok || p.DPI != 1 {
		t.Fatalf("expected IOA=101 DPI=1 after C_DC_NA_1, got %+v", p)
	}
	if p, ok := store.Get(1, 16386); !ok || math.Abs(float64(p.FloatVal-222.5)) > 0.01 {
		t.Fatalf("expected IOA=16386 floatVal=222.5 after C_SE_NC_1, got %+v", p)
	}

	// Verify client populated all 13 demo points from GI + CI.
	pts := cli.ListPoints()
	if len(pts) < 13 {
		t.Fatalf("expected >=13 points from GI+CI, got %d", len(pts))
	}

	// Verify negative COT=46 and COT=47 events received.
	has46, has47, hasInit := false, false, false
	for _, ev := range cli.ListEvents() {
		if ev.COT == COTUnknownCA && ev.Negative {
			has46 = true
		}
		if ev.COT == COTUnknownIOA && ev.Negative {
			has47 = true
		}
		if ev.TypeID == M_EI_NA_1 && ev.COT == COTInitialized {
			hasInit = true
		}
	}
	if !hasInit || !has46 || !has47 {
		t.Fatalf("missing expected events: init=%v cot46=%v cot47=%v", hasInit, has46, has47)
	}

	// Manual spontaneous push.
	sent, err := srv.PushPointSpontaneous(1, 16387, true)
	if err != nil || sent != 1 {
		t.Fatalf("PushPointSpontaneous failed: sent=%d err=%v", sent, err)
	}
	time.Sleep(150 * time.Millisecond)

	// STOPDT.
	if err := cli.StopDT(); err != nil {
		t.Fatalf("StopDT failed: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if cli.Status().DataActive {
		t.Fatalf("expected DataActive=false after STOPDT")
	}
}

func TestIEC104ConfigFileAutoGenerateAndReload(t *testing.T) {
	dir := t.TempDir()
	host := &testHost{cfgDir: dir}
	f := &factory{}

	inst1, err := f.New(core.RoleServer, host)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected %s to be generated: %v", cfgPath, err)
	}
	if _, err := inst1.Invoke("update_config", json.RawMessage(`{"host":"127.0.0.1","port":12404,"commonAddress":7,"k":10,"w":6}`)); err != nil {
		t.Fatalf("update_config failed: %v", err)
	}

	inst2, err := f.New(core.RoleServer, host)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := inst2.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(snap)
	var got struct {
		Config ServerConfig `json:"config"`
		Points []PointEntry `json:"points"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Config.Port != 12404 || got.Config.CommonAddress != 7 || got.Config.K != 10 || got.Config.W != 6 {
		t.Fatalf("unexpected reloaded IEC 104 config: %+v", got.Config)
	}
	if len(got.Points) != 22 {
		t.Fatalf("expected 22 IEC 104 demo points reloaded, got %d", len(got.Points))
	}
	seen := make(map[uint8]bool)
	for _, pt := range got.Points {
		if pt.DefaultTypeID > 0 {
			seen[pt.DefaultTypeID] = true
		}
	}
	for _, want := range []uint8{1, 3, 5, 7, 9, 11, 13, 15, 20, 21, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40} {
		if !seen[want] {
			t.Fatalf("default demo points missing IEC 104 permitted TypeID T%d", want)
		}
	}
	for _, forbidden := range []uint8{2, 4, 6, 8, 10, 12, 14, 16, 17, 18, 19} {
		if seen[forbidden] {
			t.Fatalf("default demo points must not contain forbidden CP24Time2a TypeID T%d", forbidden)
		}
	}
}

func TestIEC104FileTransferEndToEnd(t *testing.T) {
	srvDir := t.TempDir()
	cliDir := t.TempDir()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	store := NewPointStore()
	srv := NewServer(&testHost{cfgDir: srvDir}, store)
	sCfg := DefaultServerConfig()
	sCfg.Host = "127.0.0.1"
	sCfg.Port = port
	sCfg.K = 8
	sCfg.W = 4
	sCfg.FileStoreDir = filepath.Join(srvDir, "iec104-files")
	sCfg.AllowFileWrite = true
	if err := srv.Start(sCfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	if err := srv.FileStore().EnsureDemoFiles(); err != nil {
		t.Fatal(err)
	}
	// Seed a multi-segment binary file (~5 KB -> >20 F_SG_NA_1 segments, crosses k=8 window multiple times!).
	dlPayload := make([]byte, 5123)
	for i := range dlPayload {
		dlPayload[i] = byte((i*37 + 11) & 0xFF)
	}
	if err := srv.FileStore().SaveBytes(10, "wave5k.bin", dlPayload); err != nil {
		t.Fatal(err)
	}
	if err := srv.FileStore().SaveBytes(11, "empty.txt", nil); err != nil {
		t.Fatal(err)
	}

	cli := NewClient(&testHost{})
	cCfg := DefaultClientConfig()
	cCfg.Host = "127.0.0.1"
	cCfg.Port = port
	cCfg.K = 8
	cCfg.W = 4
	cCfg.AutoStartDT = true
	cCfg.AutoReconnect = false
	if err := cli.Start(cCfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !cli.Status().DataActive {
		time.Sleep(15 * time.Millisecond)
	}
	if !cli.Status().DataActive {
		t.Fatalf("expected STARTDT active")
	}

	// 1. Directory query (F_SC_NA_1 COT=5 -> F_DR_TA_1 with LFD).
	files, err := cli.BrowseFiles(1)
	if err != nil || len(files) != 5 {
		t.Fatalf("expected 5 files in directory, got %+v err=%v", files, err)
	}

	// 2. Multi-segment download (NOF=10, 5123 bytes).
	dlOut := filepath.Join(cliDir, "dl_wave.bin")
	res, err := cli.DownloadFile(1, 10, dlOut)
	if err != nil {
		t.Fatalf("DownloadFile failed: %v", err)
	}
	gotDL, err := os.ReadFile(dlOut)
	if err != nil || !bytes.Equal(gotDL, dlPayload) {
		t.Fatalf("downloaded bytes mismatch (len=%d vs %d, err=%v)", len(gotDL), len(dlPayload), err)
	}
	if res["segments"].(int) < 20 {
		t.Fatalf("expected >=20 segments, got %+v", res)
	}

	// 3. 0-byte download (NOF=11).
	emptyOut := filepath.Join(cliDir, "empty.txt")
	if _, err := cli.DownloadFile(1, 11, emptyOut); err != nil {
		t.Fatalf("empty DownloadFile failed: %v", err)
	}
	if b, err := os.ReadFile(emptyOut); err != nil || len(b) != 0 {
		t.Fatalf("expected 0 bytes, got len=%d err=%v", len(b), err)
	}

	// 4. Multi-segment upload (NOF=200, 4800 bytes).
	ulPayload := make([]byte, 4800)
	for i := range ulPayload {
		ulPayload[i] = byte((i*17 + 3) & 0xFF)
	}
	ulSrc := filepath.Join(cliDir, "upload.bin")
	if err := os.WriteFile(ulSrc, ulPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.UploadFile(1, 200, ulSrc); err != nil {
		t.Fatalf("UploadFile failed: %v", err)
	}
	srvData, _, err := srv.FileStore().ReadBytes(200)
	if err != nil || !bytes.Equal(srvData, ulPayload) {
		t.Fatalf("uploaded bytes mismatch (len=%d vs %d, err=%v)", len(srvData), len(ulPayload), err)
	}

	// 5. Delete file + missing error.
	if _, err := cli.DeleteFile(1, 200); err != nil {
		t.Fatalf("DeleteFile failed: %v", err)
	}
	if _, err := cli.DeleteFile(1, 200); err == nil {
		t.Fatalf("expected deleting missing NOF=200 to fail")
	}

	// 6. Read-only mode blocks upload and delete.
	ro := srv.GetConfig()
	ro.AllowFileWrite = false
	srv.ApplyConfig(ro)
	if _, err := cli.UploadFile(1, 201, ulSrc); err == nil {
		t.Fatalf("expected upload rejected when allowFileWrite=false")
	}
	if _, err := cli.DeleteFile(1, 1); err == nil {
		t.Fatalf("expected delete rejected when allowFileWrite=false")
	}
}

func TestExtendedIEC104TypeIDsRoundTrip(t *testing.T) {
	p := DefaultAppParams()
	ts := time.Date(2026, 12, 20, 1, 45, 30, 500_000_000, time.Local)
	cases := []struct {
		tid uint8
		obj InfoObject
	}{
		{M_SP_TA_1, InfoObject{IOA: 1, BoolVal: true, Quality: QualNT, TimeMs: ts.UnixMilli()}},
		{M_DP_TA_1, InfoObject{IOA: 2, DPI: 2, Quality: QualBL, TimeMs: ts.UnixMilli()}},
		{M_ST_TA_1, InfoObject{IOA: 3, StepVal: -5, BoolVal: true, Quality: QualOV, TimeMs: ts.UnixMilli()}},
		{M_ST_TB_1, InfoObject{IOA: 4, StepVal: 12, Quality: 0, TimeMs: ts.UnixMilli()}},
		{M_BO_TA_1, InfoObject{IOA: 5, UintVal: 0xDEADBEEF, Quality: QualSB, TimeMs: ts.UnixMilli()}},
		{M_BO_TB_1, InfoObject{IOA: 6, UintVal: 0x12345678, Quality: 0, TimeMs: ts.UnixMilli()}},
		{M_ME_TA_1, InfoObject{IOA: 7, FloatVal: 0.5, Quality: 0, TimeMs: ts.UnixMilli()}},
		{M_ME_TB_1, InfoObject{IOA: 8, IntVal: -123, Quality: 0, TimeMs: ts.UnixMilli()}},
		{M_ME_TC_1, InfoObject{IOA: 9, FloatVal: 22.75, Quality: QualOV, TimeMs: ts.UnixMilli()}},
		{M_IT_TA_1, InfoObject{IOA: 10, IntVal: 98765, Qualifier: 0x01, TimeMs: ts.UnixMilli()}},
		{M_EP_TA_1, InfoObject{IOA: 11, Qualifier: 0x02, ElapsedMs: 320, TimeMs: ts.UnixMilli()}},
		{M_EP_TB_1, InfoObject{IOA: 12, Qualifier: 0x07, Quality: QualNT, ElapsedMs: 120, TimeMs: ts.UnixMilli()}},
		{M_EP_TC_1, InfoObject{IOA: 25, Qualifier: 0x03, Quality: QualSB, ElapsedMs: 85, TimeMs: ts.UnixMilli()}},
		{M_EP_TD_1, InfoObject{IOA: 13, Qualifier: 0x01, ElapsedMs: 55, TimeMs: ts.UnixMilli()}},
		{M_EP_TE_1, InfoObject{IOA: 14, Qualifier: 0x05, Quality: 0, ElapsedMs: 77, TimeMs: ts.UnixMilli()}},
		{M_EP_TF_1, InfoObject{IOA: 15, Qualifier: 0x03, Quality: QualIV, ElapsedMs: 99, TimeMs: ts.UnixMilli()}},
		{M_PS_NA_1, InfoObject{IOA: 16, UintVal: 0x00AA, CDn: 0x0055, Quality: QualSB}},
		{C_BO_NA_1, InfoObject{IOA: 17, UintVal: 0xCAFEBABE}},
		{C_BO_TA_1, InfoObject{IOA: 18, UintVal: 0x01020304, TimeMs: ts.UnixMilli()}},
		{C_RC_TA_1, InfoObject{IOA: 19, DPI: 2, SelectExec: true, TimeMs: ts.UnixMilli()}},
		{C_SE_TA_1, InfoObject{IOA: 20, FloatVal: 0.25, SelectExec: true, TimeMs: ts.UnixMilli()}},
		{C_SE_TB_1, InfoObject{IOA: 21, IntVal: 42, TimeMs: ts.UnixMilli()}},
		{C_CD_NA_1, InfoObject{IOA: 0, ElapsedMs: 456}},
		{P_ME_NA_1, InfoObject{IOA: 22, FloatVal: 0.75, Qualifier: 0x81}},
		{P_ME_NB_1, InfoObject{IOA: 23, IntVal: 300, Qualifier: 0xC2}},
		{P_ME_NC_1, InfoObject{IOA: 24, FloatVal: 1.5, Qualifier: 0x83}},
		{P_AC_NA_1, InfoObject{IOA: 0, Qualifier: 3}},
		{F_SC_NB_1, InfoObject{IOA: 0, NOF: 9, TimeMs: ts.UnixMilli(), StopTimeMs: ts.Add(time.Hour).UnixMilli()}},
	}
	for _, tc := range cases {
		raw, err := EncodeASDU(ASDU{TypeID: tc.tid, COT: COTSpontaneous, CA: 1, Objects: []InfoObject{tc.obj}}, p)
		if err != nil {
			t.Fatalf("EncodeASDU(T%d) failed: %v", tc.tid, err)
		}
		dec, err := DecodeASDU(raw, p)
		if err != nil {
			t.Fatalf("DecodeASDU(T%d) failed: %v", tc.tid, err)
		}
		if dec.TypeID != tc.tid || len(dec.Objects) != 1 || dec.Objects[0].IOA != tc.obj.IOA {
			t.Fatalf("DecodeASDU(T%d) mismatch: %+v", tc.tid, dec)
		}
		if (tc.tid == P_ME_NA_1 || tc.tid == P_ME_NB_1 || tc.tid == P_ME_NC_1) && dec.Objects[0].Qualifier != tc.obj.Qualifier {
			t.Fatalf("QPM POP/LPC bits lost on T%d: got=0x%02X want=0x%02X", tc.tid, dec.Objects[0].Qualifier, tc.obj.Qualifier)
		}
	}
}

func TestIEC104SpecComplianceEndToEnd(t *testing.T) {
	srvDir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	store := NewPointStore()
	srv := NewServer(&testHost{cfgDir: srvDir}, store)
	sCfg := DefaultServerConfig()
	sCfg.Host = "127.0.0.1"
	sCfg.Port = port
	sCfg.K = 12
	sCfg.W = 4
	sCfg.FileStoreDir = filepath.Join(srvDir, "iec104-files")
	if err := srv.Start(sCfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	if err := srv.FileStore().EnsureDemoFiles(); err != nil {
		t.Fatal(err)
	}

	// 1. STOPPED state must reject I-frames per IEC 60870-5-104 5.1.
	rawConn, err := net.DialTimeout("tcp", srv.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	giRaw, _ := EncodeASDU(ASDU{TypeID: C_IC_NA_1, COT: COTActivation, CA: 1, Objects: []InfoObject{{IOA: 0, Qualifier: 20}}}, DefaultAppParams())
	badFrame, _ := EncodeIFrame(0, 0, giRaw)
	_, _ = rawConn.Write(badFrame)
	_ = rawConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	buf := make([]byte, 64)
	if _, rerr := rawConn.Read(buf); rerr == nil {
		_ = rawConn.Close()
		t.Fatalf("expected server to close STOPPED connection on unexpected I-frame")
	}
	_ = rawConn.Close()

	// 2. Full active master compliance checks.
	cli := NewClient(&testHost{})
	cCfg := DefaultClientConfig()
	cCfg.Host = "127.0.0.1"
	cCfg.Port = port
	cCfg.AutoStartDT = true
	cCfg.AutoReconnect = false
	if err := cli.Start(cCfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !cli.Status().DataActive {
		time.Sleep(15 * time.Millisecond)
	}
	if !cli.Status().DataActive {
		t.Fatalf("expected STARTDT active")
	}

	// C_RC_NA_1 / C_RC_TA_1 on step point IOA=201 (3 -> 4 -> 5) and invalid RCS=0.
	if _, err := cli.SendRegulatingStepCommand(1, 201, 2, false, 0, false); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SendRegulatingStepCommand(1, 201, 2, false, 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SendRegulatingStepCommand(1, 201, 0, false, 0, false); err != nil {
		t.Fatal(err)
	}
	// C_BO_NA_1 / C_BO_TA_1 on bitstring IOA=301.
	if _, err := cli.SendBitstringCommand(1, 301, 0x11223344, true); err != nil {
		t.Fatal(err)
	}
	// Invalid COT=3 on C_IC_NA_1 -> COT=45; IOA!=0 on C_IC_NA_1 -> COT=47; Broadcast CA on C_RD_NA_1 -> COT=46.
	if _, err := cli.sendASDU(ASDU{TypeID: C_IC_NA_1, COT: COTSpontaneous, CA: 1, Objects: []InfoObject{{IOA: 0, Qualifier: 20}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.sendASDU(ASDU{TypeID: C_IC_NA_1, COT: COTActivation, CA: 1, Objects: []InfoObject{{IOA: 9, Qualifier: 20}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.ReadPoint(0xFFFF, 1); err != nil {
		t.Fatal(err)
	}
	// SBO Select + DEACT (COT=8 -> COT=9), then Select C_SC + mismatched Execute C_DC -> neg COT=7.
	if _, err := cli.SendSingleCommandEx(1, 1, false, true, 0, false); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SendDeactivateCommand(1, 1, C_SC_NA_1, false, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SendSingleCommandEx(1, 1, false, true, 0, false); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SendDoubleCommandEx(1, 1, 2, false, 0, false); err != nil {
		t.Fatal(err)
	}
	// P_ME_NC_1 (POP=1 -> staged inactive) + P_AC_NA_1 (QPA=3 -> active).
	if _, err := cli.SendParameter(1, 16386, P_ME_NC_1, 1.25, 0, 0xC1); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.ActivateParameter(1, 16386, 3, false); err != nil {
		t.Fatal(err)
	}
	// Strict IEC 104 GI must return ONLY non-time-tagged types (T1,3,5,7,9,11,13,20,21), never T30..T36 or CP24.
	if _, err := cli.GeneralInterrogation(1, 20); err != nil {
		t.Fatal(err)
	}
	// C_RD_NA_1 on counter (IOA=25601) must be rejected (M_IT_* does not allow COT=5).
	if _, err := cli.ReadPoint(1, 25601); err != nil {
		t.Fatal(err)
	}
	// C_SC_NA_1 on float point (IOA=16386) must be rejected (type mismatch -> neg COT=7).
	if _, err := cli.SendSingleCommandEx(1, 16386, true, false, 0, false); err != nil {
		t.Fatal(err)
	}
	// C_BO_NA_1 with COT=8 (DEACT) must be rejected with COT=45.
	if _, err := cli.SendDeactivateCommand(1, 301, C_BO_NA_1, false, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	// T104 and T106 must be rejected with COT=44 in strict IEC 104 mode.
	if _, err := cli.TestCommand(1, 0x55AA); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SendDelayAcquisition(1, 250); err != nil {
		t.Fatal(err)
	}
	// C_TS_TA_1 (T107) must succeed in strict IEC 104 mode.
	if _, err := cli.TestCommandWithTime(1, 0xABCD, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	// Valid C_SC_NA_1 on IOA=1 must produce remote-command return info with COT=11.
	if _, err := cli.SendSingleCommandEx(1, 1, false, false, 0, false); err != nil {
		t.Fatal(err)
	}
	// QueryLog F_SC_NB_1 (NOF=1 exists, NOF=999 missing).
	if _, err := cli.QueryLog(1, 1, time.Now().Add(-time.Hour).UnixMilli(), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.QueryLog(1, 999, time.Now().Add(-time.Hour).UnixMilli(), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	// PushCustomASDU for M_EP_TD_1 (38) works; CP24 M_SP_TA_1 (2) rejected in strict mode.
	if _, err := srv.PushCustomASDU(1, M_SP_TA_1, COTSpontaneous, InfoObject{IOA: 1, BoolVal: true, HasTime: true}); err == nil {
		t.Fatalf("expected PushCustomASDU to reject CP24 T2 when allowIec101Legacy=false")
	}
	if sent, err := srv.PushCustomASDU(1, M_EP_TD_1, COTSpontaneous, InfoObject{IOA: 501, Qualifier: 2, ElapsedMs: 44, HasTime: true}); err != nil || sent != 1 {
		t.Fatalf("PushCustomASDU failed: sent=%d err=%v", sent, err)
	}

	time.Sleep(500 * time.Millisecond)

	// Confirm GI populated only non-time-tagged types (T1,3,5,7,9,11,13,20,21).
	for _, pt := range cli.ListPoints() {
		if pt.COT == COTInterrogated {
			if pt.TypeID >= 30 && pt.TypeID <= 36 {
				t.Fatalf("GI COT=20 must not emit time-tagged TypeID T%d (IOA=%d)", pt.TypeID, pt.IOA)
			}
			if pt.TypeID == 2 || pt.TypeID == 4 || pt.TypeID == 6 || pt.TypeID == 8 || pt.TypeID == 10 || pt.TypeID == 12 || pt.TypeID == 14 {
				t.Fatalf("GI COT=20 must not emit CP24 TypeID T%d (IOA=%d)", pt.TypeID, pt.IOA)
			}
		}
	}

	// Enable IEC 101 legacy compatibility and verify C_CD_NA_1 now gets positive COT=7.
	legCfg := srv.GetConfig()
	legCfg.AllowIEC101Legacy = true
	srv.ApplyConfig(legCfg)
	if _, err := cli.SendDelayAcquisition(1, 333); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	if p, ok := store.Get(1, 201); !ok || p.StepVal != 5 {
		t.Fatalf("expected IOA=201 stepVal=5 after two C_RC higher cmds, got %+v", p)
	}
	if p, ok := store.Get(1, 301); !ok || p.UintVal != 0x11223344 {
		t.Fatalf("expected IOA=301 uintVal=0x11223344 after C_BO_TA_1, got %+v", p)
	}
	params := srv.ListParams()
	if len(params) != 1 || !params[0].Active || params[0].QPA != 3 {
		t.Fatalf("expected 1 activated parameter, got %+v", params)
	}

	var has44, has45, has46, has47, hasDeact, hasCOT11, hasCDPos, hasLogReady, hasLogMiss, hasEP bool
	for _, ev := range cli.ListEvents() {
		if ev.COT == COTUnknownTypeID && ev.Negative && (ev.TypeID == C_TS_NA_1 || ev.TypeID == C_CD_NA_1) {
			has44 = true
		}
		if ev.COT == COTUnknownCOT && ev.Negative {
			has45 = true
		}
		if ev.COT == COTUnknownCA && ev.Negative {
			has46 = true
		}
		if ev.COT == COTUnknownIOA && ev.Negative {
			has47 = true
		}
		if ev.COT == COTDeactCon && !ev.Negative {
			hasDeact = true
		}
		if ev.COT == COTReturnRemote && ev.IOA == 1 {
			hasCOT11 = true
		}
		if ev.TypeID == C_CD_NA_1 && ev.COT == COTActivationCon && !ev.Negative {
			hasCDPos = true
		}
		if ev.TypeID == F_FR_NA_1 && ev.Detail != "" {
			if ev.COT == COTFileTransfer {
				if bytes.Contains([]byte(ev.Detail), []byte("NOF=1 ")) && bytes.Contains([]byte(ev.Detail), []byte("FRQ=0x00")) {
					hasLogReady = true
				}
				if bytes.Contains([]byte(ev.Detail), []byte("NOF=999 ")) && bytes.Contains([]byte(ev.Detail), []byte("FRQ=0x80")) {
					hasLogMiss = true
				}
			}
		}
		if ev.TypeID == M_EP_TD_1 {
			hasEP = true
		}
	}
	if !has44 || !has45 || !has46 || !has47 || !hasDeact || !hasCOT11 || !hasCDPos || !hasLogReady || !hasLogMiss || !hasEP {
		t.Fatalf("missing compliance events: cot44=%v cot45=%v cot46=%v cot47=%v deact=%v cot11=%v cdPos=%v logReady=%v logMiss=%v ep=%v",
			has44, has45, has46, has47, hasDeact, hasCOT11, hasCDPos, hasLogReady, hasLogMiss, hasEP)
	}
}

func TestIEC104DisconnectAndReconnectFailureLog(t *testing.T) {
	srvDir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	store := NewPointStore()
	srv := NewServer(&testHost{cfgDir: srvDir}, store)
	sCfg := DefaultServerConfig()
	sCfg.Host = "127.0.0.1"
	sCfg.Port = port
	if err := srv.Start(sCfg); err != nil {
		t.Fatal(err)
	}

	cliHost := &testHost{}
	cli := NewClient(cliHost)
	cCfg := DefaultClientConfig()
	cCfg.Host = "127.0.0.1"
	cCfg.Port = port
	cCfg.AutoReconnect = true
	cCfg.ReconnectIntervalMs = 200
	if err := cli.Start(cCfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	if err := srv.Stop(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	hasDisc, hasRetryFail := false, false
	for time.Now().Before(deadline) {
		cliHost.mu.Lock()
		for _, l := range cliHost.logs {
			if bytes.Contains([]byte(l.Summary), []byte("IEC 104 连接已断开")) {
				hasDisc = true
			}
			if bytes.Contains([]byte(l.Summary), []byte("IEC 104 重连失败")) {
				hasRetryFail = true
			}
		}
		cliHost.mu.Unlock()
		if hasDisc && hasRetryFail && cli.Status().State == "reconnecting" && cli.Status().LastError != "" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("expected IEC104 disconnect+retry logs and lastError, state=%s lastErr=%q disc=%v retry=%v",
		cli.Status().State, cli.Status().LastError, hasDisc, hasRetryFail)
}
