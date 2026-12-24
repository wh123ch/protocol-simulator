package qgdw273

import (
	"bytes"
	"encoding/json"
	"fmt"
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

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestCodecLengthAddrTimeAndFields(t *testing.T) {
	// 13-bit LE length > 255 bytes (e.g., 600B ASDU -> apduLen=604 = 0x025C)
	bigASDU := make([]byte, 600)
	bigASDU[0], bigASDU[1], bigASDU[2] = TypASDU10, 0x81, COTGenRead
	raw, err := EncodeIFrame(1234, 5678, bigASDU)
	if err != nil {
		t.Fatal(err)
	}
	if raw[0] != 0x68 || raw[1] != 0x5C || raw[2] != 0x02 {
		t.Fatalf("unexpected 13-bit LE length header: %02X %02X %02X", raw[0], raw[1], raw[2])
	}
	apdu, err := DecodeAPDU(raw)
	if err != nil || apdu.Kind != FrameI || apdu.NS != 1234 || apdu.NR != 5678 || len(apdu.ASDU) != 600 {
		t.Fatalf("DecodeAPDU failed: err=%v apdu=%+v", err, apdu)
	}

	// Reject reserved high-5-bit non-zero
	bad := append([]byte(nil), raw...)
	bad[2] |= 0x80
	if _, err := ReadAPDU(bytes.NewReader(bad)); err == nil {
		t.Fatal("expected error for reserved high-5-bit non-zero")
	}
	// Reject wrong start byte
	if _, err := ReadAPDU(bytes.NewReader([]byte{0x69, 0x04, 0x00, 0x07, 0, 0, 0})); err == nil {
		t.Fatal("expected error for wrong start byte")
	}
	// Reject oversized ASDU (>2041)
	if _, err := EncodeIFrame(0, 0, make([]byte, MaxASDULen+1)); err == nil {
		t.Fatal("expected error for oversized ASDU")
	}

	// Table A.3 / A.26 ASDUAddr encoding: low=[settingGroup(5)|cpu(3)], high=devAddr
	lo, hi := (ASDUAddr{DevAddr: 1, CPUNo: 0, SettingGroup: 0}).Encode()
	if lo != 0x00 || hi != 0x01 {
		t.Fatalf("expected 00 01, got %02X %02X", lo, hi)
	}
	a := DecodeASDUAddr((5<<3)|3, 0xFE)
	if a.DevAddr != 0xFE || a.CPUNo != 3 || a.SettingGroup != 5 {
		t.Fatalf("unexpected decoded addr: %+v", a)
	}
	// Table A.17 broadcast time sync
	tsFrame := BuildASDU6(time.Date(2026, 4, 16, 14, 30, 25, 123000000, time.Local))
	if tsFrame[3] != 0x00 || tsFrame[4] != 0xFF {
		t.Fatalf("expected broadcast addr 00 FF, got %02X %02X", tsFrame[3], tsFrame[4])
	}

	// Table A.18 CP56Time2a round trip (incl. 1999 & 2026)
	for _, want := range []time.Time{
		time.Date(2026, 4, 19, 8, 15, 42, 500000000, time.Local), // Sunday = 7
		time.Date(1999, 12, 31, 23, 59, 59, 0, time.Local),
	} {
		enc := EncodeCP56Time2a(want)
		got, inv, _ := DecodeCP56Time2a(enc[:])
		if inv || !got.Equal(want) {
			t.Fatalf("CP56 mismatch: want=%v got=%v inv=%v", want, got, inv)
		}
	}

	// Wildcard Table A.49
	if !matchWildcard("*.xml", "setting_backup.xml") || !matchWildcard("line_param.???", "line_param.csv") || matchWildcard("*.dat", "setting_backup.xml") {
		t.Fatal("wildcard matching failed")
	}

	// DescribeAPDUFields never empty for short/corrupt/U/S/I frames
	sampleASDUs := [][]byte{
		BuildASDU1(ASDUAddr{DevAddr: 1}, COTSpontaneous, 178, 3, 2, time.Now(), time.Now(), 0),
		BuildASDU2(ASDUAddr{DevAddr: 1}, COTSpontaneous, 178, 104, 2, 32, 101, time.Now(), time.Now(), 0),
		BuildASDU4(ASDUAddr{DevAddr: 1}, COTSpontaneous, 178, 1, 12.64, 32, 101, time.Now(), 0),
		BuildASDU6(time.Now()),
		BuildASDU7(1, 1),
		BuildASDU8(1, 1),
		BuildNoDataASDU10(ASDUAddr{DevAddr: 1}, 1, 13, 0, KODAttr),
		BuildASDU11(ASDUAddr{DevAddr: 1}, 1, 12, 1, []GenericItem{encodeEntryDescItem(12, GenericEntryModel{Entry: 1, Name: "Ia"})}),
		BuildASDU12(DisturbanceReport{DevAddr: 1, FUN: 178, INF: 104, FPT: 0x89, JPT: 0x81, SCL: 12.64, RecloseDPI: 2, RecloseTimeMs: 620, FaultTime: time.Now(), WaveFileName: "20260416143025123", BayName: "大乙一线", RecvTime: time.Now()}, COTSpontaneous),
		BuildASDU13(COTFileData, 0, 1, "20260416143025123", 0, 0),
		BuildASDU14Frames(0, 1, []byte("hello"), 0)[0],
		BuildASDU15(COTFileList, 0, 1, time.Time{}, time.Time{}),
		BuildASDU16Frames(0, 1, time.Time{}, time.Time{}, []DistFileEntry{{FileName: "f1", FaultTime: time.Now(), FileSize: 123}})[0],
		BuildASDU17(ASDUAddr{DevAddr: 1}, COTHistory, 0, 0xFF, time.Time{}, time.Time{}),
		BuildASDU18Frames(ASDUAddr{DevAddr: 1}, 0, time.Time{}, time.Time{}, defaultHistoryRecords())[0],
		BuildASDU21(ASDUAddr{DevAddr: 1}, COTGenRead, INFReadGroupDirs, 1, 0, 0, 0),
		BuildASDU42Frames(ASDUAddr{DevAddr: 1}, []DPIItem{{FUN: 178, INF: 1, DPI: 2}}, 1)[0],
		BuildASDU101(COTFileList, 1, time.Time{}, time.Time{}, "*"),
		BuildASDU102Frames(1, time.Time{}, time.Time{}, []GenFileEntry{{FileName: "a.txt", ModTime: time.Now(), FileSize: 5}})[0],
		BuildASDU103(COTFileData, 1, "a.txt", 0),
		BuildASDU104Frames(1, []byte("world"), 0)[0],
		BuildASDU105([]string{"fault_report_01.txt"}, time.Now()),
	}
	frames := append([][]byte{{0x68}, {0x68, 0x04, 0x00, 0x07}, EncodeUFrame(UStartDTAct), EncodeSFrame(12)}, sampleASDUs...)
	for i, fr := range frames {
		data := fr
		if i >= 4 {
			var e error
			data, e = EncodeIFrame(uint16(i), 0, fr)
			if e != nil {
				t.Fatalf("encode sample[%d]: %v", i, e)
			}
		}
		fs := DescribeAPDUFields(data)
		if len(fs) == 0 {
			t.Fatalf("sample[%d] produced empty Fields", i)
		}
		for _, f := range fs {
			if f.Name == "" {
				t.Fatalf("sample[%d] produced empty Field.Name: %+v", i, f)
			}
		}
	}
	// Verify ASDU16 uses 0x10 (NOT PDF Table A.43 typo 0x11)
	if BuildASDU16Frames(0, 1, time.Time{}, time.Time{}, nil)[0][0] != 0x10 {
		t.Fatal("ASDU16 TYP must be 0x10")
	}
}

func TestServerClientE2EAndSpecRules(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("qgdw273 not registered")
	}
	dir := t.TempDir()
	port := freePort(t)
	sh := &testHost{dir: dir}
	ch := &testHost{dir: t.TempDir()}

	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	// Verify default config file auto-generated in host.ConfigDir()
	cfgFile := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgFile); err != nil {
		t.Fatalf("expected default config file %s: %v", cfgFile, err)
	}

	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "allowRemoteWrite": true})
	if err := srvInst.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvInst.Stop() }()

	cliInst, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}
	craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "autoStartDt": true, "autoReconnect": true, "reconnectIntervalMs": 500})
	if err := cliInst.Start(craw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliInst.Stop() }()

	cli := cliInst.(*clientInstance).client
	srv := srvInst.(*serverInstance).server

	// 1. TESTFR + TimeSync
	if err := cli.TestFR(); err != nil {
		t.Fatalf("TestFR: %v", err)
	}
	if err := cli.TimeSync(time.Now()); err != nil {
		t.Fatalf("TimeSync: %v", err)
	}

	// 2. GI for substation (dev=0) and device 1 (dev=1)
	if err := cli.GeneralInterrogation(0, 1); err != nil {
		t.Fatalf("GI dev=0: %v", err)
	}
	if err := cli.GeneralInterrogation(1, 2); err != nil {
		t.Fatalf("GI dev=1: %v", err)
	}
	if len(cli.SnapshotMap()["points"].([]ClientPoint)) < 6 {
		t.Fatalf("expected >=6 DPI points after GI, got %d", len(cli.SnapshotMap()["points"].([]ClientPoint)))
	}

	// 3. Generic reads: F0 group titles, F1 KOD=0x01/0x67/0xA8, F3 ASDU11, F4 single entry
	if err := cli.ReadGeneric(0, INFReadGroupDirs, 0, 0, 0); err != nil {
		t.Fatalf("read sub groups: %v", err)
	}
	if len(cli.SnapshotMap()["groups"].([]ClientGroupTitle)) != 9 {
		t.Fatalf("expected 9 substation groups, got %d", len(cli.SnapshotMap()["groups"].([]ClientGroupTitle)))
	}
	if err := cli.ReadGeneric(1, INFReadGroupAll, 11, 0, KODDBActual); err != nil {
		t.Fatalf("read settings KOD=0xA8: %v", err)
	}
	if err := cli.ReadGeneric(1, INFReadEntryDir, 12, 1, KODAll); err != nil {
		t.Fatalf("read ASDU11 dir: %v", err)
	}
	// A.7.16: soft strap group (13) KOD=0x67 MUST return COT=43 no-data
	if err := cli.ReadGeneric(1, INFReadGroupAll, 13, 0, KODAttr); err != nil {
		t.Fatalf("read soft-strap attr: %v", err)
	}
	rows := cli.SnapshotMap()["genericRows"].([]ClientGenericRow)
	if len(rows) == 0 || !strings.Contains(rows[0].Value, "无所请求的数据") {
		t.Fatalf("expected Table A.4 no-data reply for soft-strap KOD=0x67, got %+v", rows)
	}

	// 4. Two-step setting write (F9->COT=44, FA->COT=40)
	cot, err := cli.WriteSetting(1, 11, 1, "float", 6.78, 0, "", true)
	if err != nil || cot != COTGenWriteCmd {
		t.Fatalf("WriteSetting two-step failed: cot=%d err=%v", cot, err)
	}
	// Verify write persisted in server model
	cfg := srv.GetConfig()
	if got := cfg.Devices[0].Groups[1].Items[0].FloatVal; got < 6.77 || got > 6.79 {
		t.Fatalf("expected setting updated to 6.78, got %.3f", got)
	}
	// Disable remote write -> negative confirm COT=41
	cfg.AllowRemoteWrite = false
	srv.ApplyConfig(cfg)
	if cot, err := cli.WriteSetting(1, 11, 1, "float", 9.99, 0, "", true); err == nil || cot != COTGenWriteNeg {
		t.Fatalf("expected COT=41 when allowRemoteWrite=false, got cot=%d err=%v", cot, err)
	}

	// 5. Disturbance file list + download + resume (StartPos=10)
	if err := cli.ListDistFiles(INFDistLocal, time.Time{}, time.Time{}); err != nil {
		t.Fatalf("ListDistFiles: %v", err)
	}
	df := cli.SnapshotMap()["distFiles"].([]ClientFileRow)
	if len(df) != 1 || df[0].FileName != "20260416143025123" {
		t.Fatalf("unexpected distFiles: %+v", df)
	}
	outDir := t.TempDir()
	if err := cli.DownloadDistFile(INFDistLocal, "20260416143025123", 0, 0, outDir); err != nil {
		t.Fatalf("DownloadDistFile: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "20260416143025123.cfg")); err != nil {
		t.Fatalf("expected saved COMTRADE .cfg: %v", err)
	}
	if err := cli.DownloadDistFile(INFDistLocal, "20260416143025123", 10, 0, ""); err != nil {
		t.Fatalf("DownloadDistFile resume: %v", err)
	}
	if cli.lastDownload == nil || cli.lastDownload.StartPos != 10 {
		t.Fatalf("expected resume StartPos=10, got %+v", cli.lastDownload)
	}

	// 6. General file list wildcard + download + path traversal guard
	if err := cli.ListGenFiles("*.xml", time.Time{}, time.Time{}); err != nil {
		t.Fatalf("ListGenFiles: %v", err)
	}
	gf := cli.SnapshotMap()["genFiles"].([]ClientFileRow)
	if len(gf) != 1 || gf[0].FileName != "setting_backup.xml" {
		t.Fatalf("unexpected genFiles: %+v", gf)
	}
	if err := cli.DownloadGenFile("setting_backup.xml", 0, outDir); err != nil {
		t.Fatalf("DownloadGenFile: %v", err)
	}
	if _, err := loadGenBundle(srv.FilesDir(), "../secret.txt"); err == nil {
		t.Fatal("expected path traversal rejection")
	}

	// 7. Fault history query (filter faultType=1)
	if err := cli.QueryHistory(1, 0, 1, time.Time{}, time.Time{}); err != nil {
		t.Fatalf("QueryHistory: %v", err)
	}
	hr := cli.SnapshotMap()["history"].([]ClientHistoryRow)
	if len(hr) != 1 || hr[0].FaultType != 1 || !strings.Contains(hr[0].FaultQties, "12.64") {
		t.Fatalf("unexpected history: %+v", hr)
	}

	// 8. Manual spontaneous events + maintenance COT=0x07
	for _, kind := range []string{"config_change", "asdu1", "asdu2", "asdu4", "asdu10_fault", "asdu12", "asdu105"} {
		if err := srv.PushEvent(kind, json.RawMessage(`{"devAddr":1}`)); err != nil {
			t.Fatalf("PushEvent %s: %v", kind, err)
		}
	}
	cfg.Devices[0].RunStatus = 3 // 检修
	srv.ApplyConfig(cfg)
	if srv.spontCOT(1) != COTTestMode {
		t.Fatalf("expected COT=0x07 in maintenance mode")
	}

	// 9. Fault injection (error_code) + disabledOp
	gov := core.DefaultGovernanceConfig()
	gov.FaultRules = []core.FaultRule{{ID: "err1", Enabled: true, Op: "ASDU7", Action: core.FaultErrorCode, ErrorCode: "0x29"}}
	srv.ApplyGovernance(gov)
	if err := cli.GeneralInterrogation(1, 9); err == nil || !strings.Contains(err.Error(), "41") {
		t.Fatalf("expected immediate COT=41 rejection from fault rule, got err=%v", err)
	}
	gov.FaultRules = nil
	gov.DisabledOps = []string{"ASDU15"}
	srv.ApplyGovernance(gov)
	if err := cli.ListDistFiles(INFDistLocal, time.Time{}, time.Time{}); err == nil || !strings.Contains(err.Error(), "43") {
		t.Fatalf("expected immediate COT=43 rejection for disabled ASDU15, got err=%v", err)
	}

	// 10. Direction violation rejected cleanly
	badASDU := BuildASDU1(ASDUAddr{DevAddr: 1}, COTSpontaneous, 178, 3, 2, time.Now(), time.Now(), 0)
	if err := cli.sendIFrame(badASDU); err != nil {
		t.Fatalf("send bad direction: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	// 11. Verify TX/RX logs all have non-empty Fields
	for _, pair := range []struct {
		label string
		logs  []core.FrameLog
	}{{"server", sh.snapshot()}, {"client", ch.snapshot()}} {
		var tx, rx int
		for _, l := range pair.logs {
			if l.Direction == core.DirTX {
				tx++
			} else if l.Direction == core.DirRX {
				rx++
			} else {
				continue
			}
			if len(l.Fields) == 0 {
				t.Fatalf("%s log %s fc=%s has empty Fields", pair.label, l.Direction, l.FC)
			}
		}
		if tx == 0 || rx == 0 {
			t.Fatalf("%s missing TX/RX: tx=%d rx=%d", pair.label, tx, rx)
		}
	}

	// 12. Graceful Stop() while client connected finishes < 2s
	done := make(chan error, 1)
	go func() { done <- srvInst.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv Stop: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srv Stop hung >2s")
	}
	if err := cliInst.Stop(); err != nil {
		t.Fatalf("cli Stop: %v", err)
	}
	fmt.Println("QGDW273 E2E OK")
}
