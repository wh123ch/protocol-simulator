package crimsonv3

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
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
	events []string
	dir    string
}

func (h *testHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *testHost) Emit(ev string, _ any) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := make([]core.FrameLog, len(h.logs))
	copy(cp, h.logs)
	return cp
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

func mustStopWithin(t *testing.T, label string, stopFn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- stopFn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s Stop() error: %v", label, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s Stop() hung (>2s)", label)
	}
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog, requireBoth bool) {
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if requireBoth && (tx == 0 || rx == 0) {
		t.Fatalf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func hasSysFC(logs []core.FrameLog, want string) bool {
	want = strings.ToUpper(want)
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), want) {
			return true
		}
	}
	return false
}

func hasSysDisconnect(logs []core.FrameLog) bool {
	for _, l := range logs {
		if l.Direction != core.DirSYS {
			continue
		}
		if strings.Contains(strings.ToUpper(l.FC), "DISC") || strings.Contains(l.Summary, "断开") {
			return true
		}
	}
	return false
}

func hasSysReconnectOK(logs []core.FrameLog) bool {
	for _, l := range logs {
		if l.Direction != core.DirSYS {
			continue
		}
		if (strings.Contains(strings.ToUpper(l.FC), "RECONN") || strings.Contains(l.Summary, "重连") || strings.Contains(l.Summary, "重新连接")) && !l.IsError {
			return true
		}
	}
	return false
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// TestNSEExactBytes verifies byte-for-byte parity with cr3-fingerprint.nse:29,48
// and README.md:26-27.
func TestNSEExactBytes(t *testing.T) {
	// Literal bytes from cr3-fingerprint.nse:29 and :48
	wantMfrProbe := mustHex(t, "00 04 01 2B 1B 00")
	wantModelProbe := mustHex(t, "00 04 01 2A 1A 00")

	gotMfrProbe := ManufacturerProbeBytes()
	if !bytes.Equal(gotMfrProbe, wantMfrProbe) {
		t.Fatalf("manufacturer probe mismatch: got %X want %X", gotMfrProbe, wantMfrProbe)
	}
	gotModelProbe := ModelProbeBytes()
	if !bytes.Equal(gotModelProbe, wantModelProbe) {
		t.Fatalf("model probe mismatch: got %X want %X", gotModelProbe, wantModelProbe)
	}

	// Verify EncodeProbe returns identical literal bytes and rejects unknown kinds
	encMfr, err := EncodeProbe(ProbeKindManufacturer)
	if err != nil || !bytes.Equal(encMfr, wantMfrProbe) {
		t.Fatalf("EncodeProbe(manufacturer): %X, %v", encMfr, err)
	}
	encModel, err := EncodeProbe(ProbeKindModel)
	if err != nil || !bytes.Equal(encModel, wantModelProbe) {
		t.Fatalf("EncodeProbe(model): %X, %v", encModel, err)
	}
	if _, err := EncodeProbe("download_project"); err == nil {
		t.Fatal("expected EncodeProbe to reject undocumented command")
	}

	// Mutating returned slice must not corrupt package literals
	gotMfrProbe[3] = 0xFF
	if !bytes.Equal(ManufacturerProbeBytes(), wantMfrProbe) {
		t.Fatal("ManufacturerProbeBytes returned shared mutable slice")
	}

	// Exact encoded default responses matching README.md:26-27
	wantMfrResp := mustHex(t, "00 16 01 2B 1B 00 52 65 64 20 4C 69 6F 6E 20 43 6F 6E 74 72 6F 6C 73 00")
	wantModelResp := mustHex(t, "00 0B 01 2A 1A 00 47 33 31 30 43 32 00")

	mfrResp, err := EncodeFingerprintResponse(wantMfrProbe[2:], "Red Lion Controls", DefaultMaxFrameBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mfrResp, wantMfrResp) {
		t.Fatalf("mfr response mismatch:\n got: %X\nwant: %X", mfrResp, wantMfrResp)
	}
	// Verify Lua string.sub(resp, 7, -2) == Go resp[6 : len(resp)-1]
	if got := string(mfrResp[6 : len(mfrResp)-1]); got != "Red Lion Controls" {
		t.Fatalf("mfr slice mismatch: %q", got)
	}
	if mfrResp[len(mfrResp)-1] != 0x00 {
		t.Fatalf("expected trailing NUL byte, got 0x%02X", mfrResp[len(mfrResp)-1])
	}
	if int(binary.BigEndian.Uint16(mfrResp[0:2])) != len(mfrResp)-2 {
		t.Fatalf("mfr BE length mismatch")
	}

	modelResp, err := EncodeFingerprintResponse(wantModelProbe[2:], "G310C2", DefaultMaxFrameBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(modelResp, wantModelResp) {
		t.Fatalf("model response mismatch:\n got: %X\nwant: %X", modelResp, wantModelResp)
	}
	if got := string(modelResp[6 : len(modelResp)-1]); got != "G310C2" {
		t.Fatalf("model slice mismatch: %q", got)
	}

	// Client decoder must accept ANY 6-byte header per cr3-fingerprint.nse string.sub(resp, 7, -2)
	nonEchoResp := mustHex(t, "00 0B 99 88 77 66 47 33 31 30 43 32 00")
	rf := DecodeProbeResponse(nonEchoResp, ProbeKindModel)
	if !rf.IsValidResponse || rf.Value != "G310C2" || rf.Kind != ProbeKindModel {
		t.Fatalf("non-echo header response decode failed: %+v", rf)
	}

	// Invalid / too-short responses
	shortResp := mustHex(t, "00 04 01 2A 1A 00")
	if DecodeProbeResponse(shortResp, ProbeKindModel).IsValidResponse {
		t.Fatal("6-byte response without trailing NUL must be invalid")
	}
	noNullResp := mustHex(t, "00 0B 01 2A 1A 00 47 33 31 30 43 32 41")
	if DecodeProbeResponse(noNullResp, ProbeKindModel).IsValidResponse {
		t.Fatal("response without trailing 0x00 must be invalid")
	}
	// Embedded NUL stripped cleanly
	nulValResp, err := EncodeFingerprintResponse(wantModelProbe[2:], "G310\x00C2", DefaultMaxFrameBytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(nulValResp[6 : len(nulValResp)-1]); got != "G310C2" {
		t.Fatalf("embedded NUL was not stripped: %q", got)
	}
}

func TestFactoryMetadataAndConfigPersistence(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("protocol %q not registered", ProtocolID)
	}
	info := f.Info()
	if info.ID != "crimson-v3" || info.Name != "Crimson V3" || info.Version != "Crimson V3 Info Sub-Set (TCP 789)" || info.DefaultPort != 789 {
		t.Fatalf("unexpected Info: %+v", info)
	}
	cp, ok := f.(core.ConfigProvider)
	if !ok {
		t.Fatal("factory does not implement core.ConfigProvider")
	}
	if got := cp.DefaultConfigFileName(core.RoleServer); got != "crimson-v3-server.json" {
		t.Fatalf("unexpected config filename: %q", got)
	}

	dir := t.TempDir()
	sh := &testHost{dir: dir}
	srv, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected auto-created config file %s: %v", cfgPath, err)
	}

	// Update identity live & persist
	params, _ := json.Marshal(map[string]any{"manufacturer": "Red Lion Test", "model": "CR3000-10"})
	if _, err := srv.Invoke("update_identity", params); err != nil {
		t.Fatal(err)
	}
	var saved ServerConfig
	if err := core.ReadJSONFile(cfgPath, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Manufacturer != "Red Lion Test" || saved.Model != "CR3000-10" {
		t.Fatalf("persisted identity mismatch: %+v", saved)
	}

	// Reset config restores defaults
	if _, err := srv.Invoke("reset_config_path", nil); err != nil {
		t.Fatal(err)
	}
	if err := core.ReadJSONFile(cfgPath, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Manufacturer != DefaultManufacturer || saved.Model != DefaultModel {
		t.Fatalf("reset config mismatch: %+v", saved)
	}
}

// TestNSEShortConnectionWorkflow replicates cr3-fingerprint.nse verbatim via raw TCP
// (byte-by-byte fragmentation included) and verifies server responses.
func TestNSEShortConnectionWorkflow(t *testing.T) {
	port := freeTCPPort(t)
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv-nse", srv.Stop)

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	// Connection 1: Manufacturer probe sent byte-by-byte
	c1, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	mfrProbe := mustHex(t, "00 04 01 2B 1B 00")
	for _, b := range mfrProbe {
		if _, err := c1.Write([]byte{b}); err != nil {
			_ = c1.Close()
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	r1, err := ReadFrame(c1, DefaultMaxFrameBytes)
	_ = c1.Close()
	if err != nil {
		t.Fatalf("read mfr reply: %v", err)
	}
	if got := string(r1[6 : len(r1)-1]); got != "Red Lion Controls" || r1[len(r1)-1] != 0x00 {
		t.Fatalf("unexpected mfr reply: %X (%q)", r1, got)
	}

	// Connection 2: Model probe
	c2, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Write(mustHex(t, "00 04 01 2A 1A 00")); err != nil {
		_ = c2.Close()
		t.Fatal(err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	r2, err := ReadFrame(c2, DefaultMaxFrameBytes)
	_ = c2.Close()
	if err != nil {
		t.Fatalf("read model reply: %v", err)
	}
	if got := string(r2[6 : len(r2)-1]); got != "G310C2" || r2[len(r2)-1] != 0x00 {
		t.Fatalf("unexpected model reply: %X (%q)", r2, got)
	}

	// Connection 3: Coalesced dual probes + unknown command (must NOT fabricate reply)
	c3, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	var burst []byte
	burst = append(burst, mustHex(t, "00 04 01 2B 1B 00")...)
	burst = append(burst, mustHex(t, "00 04 01 2A 1A 00")...)
	burst = append(burst, mustHex(t, "00 04 01 99 89 00")...) // undocumented command
	if _, err := c3.Write(burst); err != nil {
		t.Fatal(err)
	}
	_ = c3.SetReadDeadline(time.Now().Add(time.Second))
	br1, err := ReadFrame(c3, DefaultMaxFrameBytes)
	if err != nil || string(br1[6:len(br1)-1]) != "Red Lion Controls" {
		t.Fatalf("coalesced reply 1 failed: %X err=%v", br1, err)
	}
	br2, err := ReadFrame(c3, DefaultMaxFrameBytes)
	if err != nil || string(br2[6:len(br2)-1]) != "G310C2" {
		t.Fatalf("coalesced reply 2 failed: %X err=%v", br2, err)
	}
	// Unknown command must receive NO fabricated response
	_ = c3.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	tmp := make([]byte, 64)
	n, rerr := c3.Read(tmp)
	if n > 0 {
		t.Fatalf("server fabricated response %X for undocumented command!", tmp[:n])
	}
	if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected read timeout (silent ignore) on unknown cmd, got n=%d err=%v", n, rerr)
	}

	time.Sleep(50 * time.Millisecond)
	logs := sh.snapshot()
	if !hasSysFC(logs, "UNSUPPORTED") {
		t.Fatalf("expected SYS UNSUPPORTED log for unknown command, got %+v", logs)
	}
	assertAllTXRXFields(t, "server-nse", logs, true)
}

func TestClientPersistentAndShortConnProbes(t *testing.T) {
	port := freeTCPPort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv-cli", srv.Stop)

	cliInst := &clientInstance{client: NewClient(ch)}
	craw, _ := json.Marshal(map[string]any{
		"host":                "127.0.0.1",
		"port":                port,
		"transport":           "tcp",
		"autoReconnect":       true,
		"reconnectIntervalMs": 500,
	})
	if err := cliInst.Start(craw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliInst.Stop() }()

	// Persistent one-click probe
	rawAny, err := cliInst.Invoke("probe_fingerprint", json.RawMessage(`{"shortConn":false}`))
	if err != nil {
		t.Fatalf("probe_fingerprint persistent: %v", err)
	}
	snap := rawAny.(map[string]any)
	res := snap["result"].(*FingerprintResult)
	if res.Manufacturer != "Red Lion Controls" || res.Model != "G310C2" || res.Mode != "persistent" {
		t.Fatalf("unexpected persistent fingerprint result: %+v", res)
	}

	// Live identity edit reflected immediately
	srv.ApplyIdentity("Red Lion Labs", "DA30D")
	rawAny2, err := cliInst.Invoke("probe_fingerprint", json.RawMessage(`{"shortConn":true}`))
	if err != nil {
		t.Fatalf("probe_fingerprint shortConn: %v", err)
	}
	res2 := rawAny2.(map[string]any)["result"].(*FingerprintResult)
	if res2.Manufacturer != "Red Lion Labs" || res2.Model != "DA30D" || res2.Mode != "nse_short" {
		t.Fatalf("unexpected shortConn fingerprint result: %+v", res2)
	}

	// Raw hex probe
	rawAny3, err := cliInst.Invoke("send_raw_hex", json.RawMessage(`{"hex":"00 04 01 2A 1A 00","shortConn":false}`))
	if err != nil {
		t.Fatalf("send_raw_hex: %v", err)
	}
	rec3 := rawAny3.(map[string]any)["result"].(*ProbeRecord)
	if !rec3.OK || rec3.Value != "DA30D" {
		t.Fatalf("unexpected raw hex result: %+v", rec3)
	}

	// Verify snapshot marshals cleanly with no raw []byte fields
	jsonBytes, err := json.Marshal(cliInst.client.SnapshotMap())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(jsonBytes), `"raw":`) {
		t.Fatalf("snapshot should not expose raw byte slices: %s", string(jsonBytes))
	}

	// Verify language switch emits English fields cleanly
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(core.LangZhCN)
	if _, err := cliInst.Invoke("probe_model", json.RawMessage(`{"shortConn":false}`)); err != nil {
		t.Fatal(err)
	}
	core.SetLanguage(core.LangZhCN)

	time.Sleep(50 * time.Millisecond)
	assertAllTXRXFields(t, "server", sh.snapshot(), true)
	assertAllTXRXFields(t, "client", ch.snapshot(), true)
}

func TestGovernanceFaultInjectionAndStopPromptly(t *testing.T) {
	port := freeTCPPort(t)
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Governance.MaxConnections = 1
	cfg.Governance.FaultRules = []core.FaultRule{
		{ID: "r-drop", Enabled: true, Op: OpManufacturer, Action: core.FaultDrop, ProbPct: 100, Remaining: 1},
		{ID: "r-skip-chk", Enabled: true, Op: OpManufacturer, Action: core.FaultCorruptChecksum, ProbPct: 100, Remaining: 1},
		{ID: "r-trunc", Enabled: true, Op: OpModel, Action: core.FaultTruncate, ProbPct: 100, Remaining: 1},
		{ID: "r-disc", Enabled: true, Op: OpManufacturer, Action: core.FaultDisconnect, ProbPct: 100, Remaining: 1},
		{ID: "r-delay", Enabled: true, Op: OpModel, Action: core.FaultDelay, DelayMs: 120, ProbPct: 100, Remaining: 1},
	}
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	c1, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}

	// Second connection must be rejected by MaxConnections=1
	time.Sleep(60 * time.Millisecond)
	cExtra, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		_ = cExtra.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 8)
		_, rerr := cExtra.Read(buf)
		_ = cExtra.Close()
		if !errors.Is(rerr, io.EOF) {
			t.Logf("second conn read returned %v (expected EOF on reject)", rerr)
		}
	}

	// 1. r-drop on MFR
	_, _ = c1.Write(ManufacturerProbeBytes())
	_ = c1.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, err := c1.Read(make([]byte, 32)); n > 0 || err == nil {
		t.Fatalf("expected drop on MFR, got n=%d err=%v", n, err)
	}

	// 2. r-skip-chk on MFR must NOT fabricate corrupted checksum, returns valid reply
	_, _ = c1.Write(ManufacturerProbeBytes())
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	validMfr, err := ReadFrame(c1, DefaultMaxFrameBytes)
	if err != nil || string(validMfr[6:len(validMfr)-1]) != DefaultManufacturer {
		t.Fatalf("expected unmodified reply when corrupt_checksum skipped, got %X err=%v", validMfr, err)
	}

	// 3. r-trunc on MODEL sends partial bytes and closes connection
	_, _ = c1.Write(ModelProbeBytes())
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	truncData, err := io.ReadAll(c1)
	_ = c1.Close()
	if err != nil || len(truncData) == 0 || len(truncData) >= 13 {
		t.Fatalf("expected truncated model reply (1..12 B), got %d B err=%v", len(truncData), err)
	}
	time.Sleep(50 * time.Millisecond)

	// 4. r-disc on MFR closes connection immediately
	c2, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	_, _ = c2.Write(ManufacturerProbeBytes())
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	discData, rerr := io.ReadAll(c2)
	_ = c2.Close()
	if len(discData) != 0 || rerr != nil {
		t.Fatalf("expected disconnect (0 B EOF), got %d B err=%v", len(discData), rerr)
	}
	time.Sleep(50 * time.Millisecond)

	// 5. r-delay on MODEL delays >= 100ms then succeeds
	c3, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer c3.Close()
	t0 := time.Now()
	_, _ = c3.Write(ModelProbeBytes())
	_ = c3.SetReadDeadline(time.Now().Add(time.Second))
	delayedResp, err := ReadFrame(c3, DefaultMaxFrameBytes)
	elapsed := time.Since(t0)
	if err != nil || string(delayedResp[6:len(delayedResp)-1]) != DefaultModel {
		t.Fatalf("delayed reply failed: %X err=%v", delayedResp, err)
	}
	if elapsed < 90*time.Millisecond {
		t.Fatalf("expected >=120ms delay, got %s", elapsed)
	}

	// Leave c3 open and verify Stop() completes promptly (<2s) with full lifecycle SYS logs
	mustStopWithin(t, "srv-gov", srv.Stop)
	time.Sleep(40 * time.Millisecond)
	logs := sh.snapshot()
	for _, fc := range []string{"START", "CONNECT", "DISCONNECT", "STOP", "REJECT", "FAULT"} {
		if !hasSysFC(logs, fc) {
			t.Errorf("server missing SYS %s log", fc)
		}
	}
	assertAllTXRXFields(t, "server-gov", logs, true)
}

func TestClientIdleDisconnectAndAutoReconnect(t *testing.T) {
	port := freeTCPPort(t)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	srv1 := NewServer(&testHost{dir: t.TempDir()})
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// Sit completely idle while server stops
	time.Sleep(120 * time.Millisecond)
	mustStopWithin(t, "srv1", srv1.Stop)

	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSysDisconnect(ch.snapshot()) {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSysDisconnect(ch.snapshot()) {
		t.Fatalf("client did NOT detect idle disconnect; logs=%+v", ch.snapshot())
	}

	// Restart server and verify automatic reconnect
	srv2 := NewServer(&testHost{dir: t.TempDir()})
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv2", srv2.Stop)

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hasSysReconnectOK(ch.snapshot()) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !hasSysReconnectOK(ch.snapshot()) {
		t.Fatalf("client did NOT auto-reconnect; logs=%+v", ch.snapshot())
	}
	st := cli.SnapshotMap()["status"].(ClientStatus)
	if !st.Connected || st.ReconnectCount == 0 {
		t.Fatalf("expected connected & reconnectCount>0, got %+v", st)
	}
	if _, err := cli.ProbeManufacturer(nil); err != nil {
		t.Fatalf("probe after reconnect failed: %v", err)
	}
}
