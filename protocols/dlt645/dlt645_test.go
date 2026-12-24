package dlt645

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type pe struct {
	r io.ReadCloser
	w io.WriteCloser
}

func (p *pe) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pe) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pe) Close() error                { _ = p.r.Close(); return p.w.Close() }

type ch struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *ch) Log(l core.FrameLog)  { h.mu.Lock(); h.logs = append(h.logs, l); h.mu.Unlock() }
func (h *ch) Emit(string, any)     {}
func (h *ch) NotifyStopped(string) {}
func (h *ch) ConfigDir() string    { return h.dir }
func (h *ch) snap() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func assertAllTXRXFields(t *testing.T, name string, logs []core.FrameLog) {
	t.Helper()
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q missing Fields: %+v", name, i, l.Direction, l.FC, l)
		}
		for _, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] has empty field Name", name, i)
			}
		}
	}
}

func TestDLT645VirtualSerialE2E(t *testing.T) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	srvEnd, cliEnd := &pe{r1, w2}, &pe{r2, w1}
	sh, clh := &ch{}, &ch{}
	srv := NewServer(sh)
	srv.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	cli := NewClient(clh)
	cli.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }
	sc, cc := DefaultServerConfig(), DefaultClientConfig()
	sc.PortName, cc.PortName = "VCOM1", "VCOM2"
	cc.TimeoutMs = 250
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(cc); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}

	// Double-start guard
	if err := srv.Start(sc); err == nil {
		t.Fatal("expected server double-start error")
	}
	if err := cli.Start(cc); err == nil {
		t.Fatal("expected client double-start error")
	}

	// Valid read
	res, err := cli.Exchange("000000000001", CtrlReadData, core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), true)
	if err != nil {
		t.Fatalf("read energy failed: %v", err)
	}
	if res["value"] != "00012345" || res["isException"] != false {
		t.Fatalf("unexpected read response: %+v", res)
	}

	// Reduced/suffix wildcard read replies with real meter addr
	wres, err := cli.Exchange("AAAAAAAAAA01", CtrlReadData, core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), true)
	if err != nil {
		t.Fatalf("suffix wildcard read failed: %v", err)
	}
	if wres["addr"] != "000000000001" || wres["value"] != "00012345" {
		t.Fatalf("unexpected wildcard read result: %+v", wres)
	}

	// Read addr via AA..AA
	ares, err := cli.Exchange("AAAAAAAAAAAA", CtrlReadAddr, nil, true)
	if err != nil || ares["value"] != "000000000001" {
		t.Fatalf("read addr failed: %+v err=%v", ares, err)
	}

	// Exception 0xD1 on unknown DI
	eres, err := cli.Exchange("000000000001", CtrlReadData, core.ReverseBytesCopy([]byte{0xFF, 0xEE, 0xDD, 0xCC}), true)
	if err != nil {
		t.Fatalf("unknown DI should return exception frame, got err=%v", err)
	}
	if eres["isException"] != true || eres["errCode"] != "0x02" {
		t.Fatalf("expected D1 ERR=0x02, got %+v", eres)
	}

	// 0x14 Write Data: too short (no pwd/op) -> D4 ERR=0x04
	ws, err := cli.Exchange("000000000001", CtrlWriteData, core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), true)
	if err != nil || ws["isException"] != true || ws["errCode"] != "0x04" {
		t.Fatalf("expected D4 ERR=0x04 for short payload, got %+v err=%v", ws, err)
	}
	// 0x14 Write Data: valid length (4B DI + 4B pwd + 4B op + 4B value)
	validWrite := append(core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), make([]byte, 8)...)
	validWrite = append(validWrite, core.EncodeBCDDigits("00054321", 4, true)...)
	wok, err := cli.Exchange("000000000001", CtrlWriteData, validWrite, true)
	if err != nil || wok["isException"] != false || wok["ctrl"] != "0x94" {
		t.Fatalf("expected 0x94 write ok, got %+v err=%v", wok, err)
	}

	// Address mismatch must be silently dropped (no reply)
	time.Sleep(30 * time.Millisecond)
	txBefore := srv.Stats()["totalTx"].(uint64)
	if _, err := cli.Exchange("000000000099", CtrlReadData, core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), true); err == nil {
		t.Fatal("expected timeout on mismatched addr")
	}
	// Broadcast 0x08 & 0x16 -> never reply; Broadcast 0x11 -> ignored (no reply)
	if _, err := cli.Exchange("999999999999", CtrlBroadcastTime, core.ReverseBytesCopy(core.TimeToBCD6(time.Now())), false); err != nil {
		t.Fatalf("broadcast 0x08 failed: %v", err)
	}
	if _, err := cli.Exchange("999999999999", CtrlFreeze, []byte{0x99, 0x99, 0x99, 0x99}, false); err != nil {
		t.Fatalf("broadcast 0x16 failed: %v", err)
	}
	if _, err := cli.Exchange("999999999999", CtrlReadData, core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), true); err == nil {
		t.Fatal("expected broadcast 0x11 silently ignored")
	}
	if _, err := cli.Exchange("AAAAAAAAAAAA", CtrlWriteData, validWrite, true); err == nil {
		t.Fatal("expected wildcard 0x14 silently ignored")
	}
	// 0x15 Write Addr with invalid AA..AA/99..99 -> ignored (no reply)
	if _, err := cli.Exchange("AAAAAAAAAAAA", CtrlWriteAddr, core.EncodeBCDDigits("AAAAAAAAAAAA", 6, true), true); err == nil {
		t.Fatal("expected invalid new addr AA..AA ignored")
	}
	if _, err := cli.Exchange("AAAAAAAAAAAA", CtrlWriteAddr, core.EncodeBCDDigits("999999999999", 6, true), true); err == nil {
		t.Fatal("expected invalid new addr 99..99 ignored")
	}
	if txAfter := srv.Stats()["totalTx"].(uint64); txAfter != txBefore {
		t.Fatalf("expected zero replies for mismatch/broadcast/invalid 0x15 frames: before=%d after=%d", txBefore, txAfter)
	}

	// Bad CS frame -> server logs CSERR with non-empty Fields and does not reply
	badCS := EncodeFrame("000000000001", CtrlReadData, core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), true)
	badCS[len(badCS)-2] ^= 0xFF
	if _, err := cliEnd.Write(badCS); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	sawCS := false
	for _, l := range sh.snap() {
		if l.FC == "CSERR" {
			sawCS = true
		}
	}
	if !sawCS {
		t.Fatal("expected server to log FC=CSERR on bad checksum")
	}

	// Stop() within 2s
	t0 := time.Now()
	_ = cli.Stop()
	_ = srv.Stop()
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("Stop() took too long: %v", d)
	}

	assertAllTXRXFields(t, "server", sh.snap())
	assertAllTXRXFields(t, "client", clh.snap())
}

func TestDLT645ExtractResyncShortAndConfigDir(t *testing.T) {
	// Spurious 0x68 before a real frame must resync instead of stalling.
	good := EncodeFrame("000000000001", CtrlReadAddr, nil, false)
	noisy := append([]byte{0x11, 0x68, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x99}, good...)
	var got []byte
	for len(noisy) > 0 {
		fr, drop := ExtractFrame(noisy)
		if drop == 0 {
			t.Fatal("ExtractFrame stalled on noisy 0x68 input")
		}
		noisy = noisy[drop:]
		if len(fr) > 0 {
			got = fr
			break
		}
	}
	if !bytes.Equal(got, good) {
		t.Fatalf("resync extracted % X, want % X", got, good)
	}

	// Short frame description & FC classification
	shortRaw := []byte{0xFE, 0xFE, 0x68, 0x01, 0x02}
	if fc := DecodeErrFC(shortRaw); fc != "SHORT" {
		t.Fatalf("expected SHORT, got %s", fc)
	}
	_, fields, isErr := DescribeFrame(shortRaw)
	if !isErr || len(fields) == 0 {
		t.Fatalf("expected error + non-empty fields on short frame")
	}

	// ConfigDir persistence & password masking in DescribeFrame
	dir := t.TempDir()
	f := &factory{}
	inst, err := f.New(core.RoleServer, &ch{dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ServerConfigFileName)); err != nil {
		t.Fatalf("expected default config file: %v", err)
	}
	si := inst.(*serverInstance)
	if _, err := si.Invoke("update_config", json.RawMessage(`{"meterAddr":"000000000088"}`)); err != nil {
		t.Fatal(err)
	}
	inst2, err := f.New(core.RoleServer, &ch{dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if inst2.(*serverInstance).server.GetConfig().MeterAddr != "000000000088" {
		t.Fatalf("expected meterAddr persisted across reload")
	}
	// Verify password masking in DescribeFrame for 0x14
	wData := append(core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), []byte{0x04, 0x12, 0x34, 0x56, 0x00, 0x00, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44}...)
	wFrame := EncodeFrame("000000000001", CtrlWriteData, wData, true)
	_, wf, _ := DescribeFrame(wFrame)
	foundMask := false
	for _, fd := range wf {
		if strings.Contains(fd.Name, "密码") && strings.Contains(fd.Raw, "**") && strings.Contains(fd.Value, "脱敏") {
			foundMask = true
		}
	}
	if !foundMask {
		t.Fatalf("expected password field masked in DescribeFrame: %+v", wf)
	}
}

type spyPE struct {
	pe
	mu     sync.Mutex
	writes [][]byte
}

func (s *spyPE) Write(b []byte) (int, error) {
	cp := append([]byte(nil), b...)
	s.mu.Lock()
	s.writes = append(s.writes, cp)
	s.mu.Unlock()
	return s.pe.Write(b)
}

func (s *spyPE) lastWrite() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.writes) == 0 {
		return nil
	}
	return s.writes[len(s.writes)-1]
}

func (s *spyPE) writeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.writes)
}

func TestDLT645GovernanceAndSim(t *testing.T) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	srvEnd := &spyPE{pe: pe{r1, w2}}
	cliEnd := &pe{r2, w1}

	dir := t.TempDir()
	sh, clh := &ch{dir: dir}, &ch{}
	f := &factory{}
	inst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	si := inst.(*serverInstance)
	srv := si.server
	srv.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	cli := NewClient(clh)
	cli.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }

	sc, cc := DefaultServerConfig(), DefaultClientConfig()
	sc.PortName, cc.PortName = "VCOM1", "VCOM2"
	cc.TimeoutMs = 200
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(cc); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer func() {
		_ = cli.Stop()
		_ = srv.Stop()
	}()

	// 1. Verify serial counters: broadcast, addrMismatch, csErr, droppedFrames, totalErrors.
	if _, err := cli.Exchange("999999999999", CtrlBroadcastTime, core.ReverseBytesCopy(core.TimeToBCD6(time.Now())), false); err != nil {
		t.Fatalf("broadcast 0x08 failed: %v", err)
	}
	if _, err := cli.Exchange("999999999999", CtrlFreeze, []byte{0x99, 0x99, 0x99, 0x99}, false); err != nil {
		t.Fatalf("broadcast 0x16 failed: %v", err)
	}
	if _, err := cli.Exchange("000000000099", CtrlReadData, core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), true); err == nil {
		t.Fatal("expected timeout on mismatched addr")
	}
	badCS := EncodeFrame("000000000001", CtrlReadData, core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), true)
	badCS[len(badCS)-2] ^= 0xFF
	if _, err := cliEnd.Write(badCS); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)

	snapAny, err := si.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatalf("get_snapshot failed: %v", err)
	}
	snap := snapAny.(map[string]any)
	if la, _ := snap["listenAddr"].(string); !strings.Contains(la, "VCOM1") {
		t.Fatalf("expected listenAddr containing VCOM1, got %q", la)
	}
	st := snap["stats"].(map[string]any)
	if st["broadcastCount"].(uint64) != 2 {
		t.Fatalf("expected broadcastCount=2, got %v", st["broadcastCount"])
	}
	if st["addrMismatchCount"].(uint64) != 1 {
		t.Fatalf("expected addrMismatchCount=1, got %v", st["addrMismatchCount"])
	}
	if st["csErrCount"].(uint64) != 1 {
		t.Fatalf("expected csErrCount=1, got %v", st["csErrCount"])
	}
	if st["droppedFrames"].(uint64) < 3 {
		t.Fatalf("expected droppedFrames>=3, got %v", st["droppedFrames"])
	}
	if st["totalErrors"].(uint64) < 1 {
		t.Fatalf("expected totalErrors>=1, got %v", st["totalErrors"])
	}

	// 2. reset_stats zeroes aggregate and serial counters while keeping points count.
	resetAny, err := si.Invoke("reset_stats", nil)
	if err != nil {
		t.Fatalf("reset_stats failed: %v", err)
	}
	rst := resetAny.(map[string]any)["stats"].(map[string]any)
	for _, k := range []string{"totalRx", "totalTx", "rxBytes", "txBytes", "totalErrors", "droppedFrames", "faultHits", "broadcastCount", "addrMismatchCount", "csErrCount"} {
		if rst[k].(uint64) != 0 {
			t.Fatalf("expected %s=0 after reset_stats, got %v", k, rst[k])
		}
	}
	if rst["points"].(int) == 0 {
		t.Fatalf("expected points preserved after reset_stats")
	}

	// 3. disabledOps blocks 0x13 and increments droppedFrames.
	govDisabled := core.DefaultGovernanceConfig()
	govDisabled.DisabledOps = []string{"0x13"}
	govRaw, _ := json.Marshal(govDisabled)
	if _, err := si.Invoke("save_governance", govRaw); err != nil {
		t.Fatalf("save_governance disabledOps failed: %v", err)
	}
	if _, err := cli.Exchange("AAAAAAAAAAAA", CtrlReadAddr, nil, true); err == nil {
		t.Fatal("expected disabled 0x13 to drop silently")
	}
	if st := srv.Stats(); st["droppedFrames"].(uint64) != 1 {
		t.Fatalf("expected droppedFrames=1 after disabled 0x13, got %v", st["droppedFrames"])
	}

	// 4. Fault rules: error_code (remaining=1 -> 0xD1 ERR=0x04 then auto-disabled), drop, corrupt_checksum, truncate, delay.
	govFaults := core.DefaultGovernanceConfig()
	govFaults.FaultRules = []core.FaultRule{
		{ID: "err-1", Enabled: true, Op: "0x11", Target: "00010000", Action: core.FaultErrorCode, ErrorCode: "0x04", Remaining: 1},
		{ID: "drop-1", Enabled: true, Op: "0x11", Target: "00020000", Action: core.FaultDrop, Remaining: 1},
		{ID: "cs-1", Enabled: true, Op: "0x11", Target: "02010100", Action: core.FaultCorruptChecksum, Remaining: 1},
		{ID: "trunc-1", Enabled: true, Op: "0x11", Target: "02020100", Action: core.FaultTruncate, Remaining: 1},
		{ID: "delay-1", Enabled: true, Op: "0x11", Target: "02030000", Action: core.FaultDelay, DelayMs: 80, Remaining: 1},
	}
	govRaw, _ = json.Marshal(govFaults)
	if _, err := si.Invoke("save_governance", govRaw); err != nil {
		t.Fatalf("save_governance faults failed: %v", err)
	}

	// Verify persistence on disk.
	var reloaded ServerConfig
	if err := core.ReadJSONFile(filepath.Join(dir, ServerConfigFileName), &reloaded); err != nil {
		t.Fatalf("reload config after save_governance failed: %v", err)
	}
	if len(reloaded.Governance.FaultRules) != 5 {
		t.Fatalf("expected 5 fault rules persisted, got %d", len(reloaded.Governance.FaultRules))
	}

	// 4a. error_code 0x04 -> 0xD1 ERR=0x04 with remaining=1, then succeeds normally.
	eres, err := cli.Exchange("000000000001", CtrlReadData, core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), true)
	if err != nil {
		t.Fatalf("error_code fault failed: %v", err)
	}
	if eres["isException"] != true || eres["ctrl"] != "0xD1" || eres["errCode"] != "0x04" {
		t.Fatalf("expected 0xD1 ERR=0x04, got %+v", eres)
	}
	if srv.Stats()["faultHits"].(uint64) != 1 || srv.Stats()["totalErrors"].(uint64) != 1 {
		t.Fatalf("expected faultHits=1 and totalErrors=1, got %+v", srv.Stats())
	}
	okRes, err := cli.Exchange("000000000001", CtrlReadData, core.ReverseBytesCopy([]byte{0x00, 0x01, 0x00, 0x00}), true)
	if err != nil || okRes["isException"] != false || okRes["value"] != "00012345" {
		t.Fatalf("expected second read after remaining=1 to succeed, got %+v err=%v", okRes, err)
	}

	// 4b. drop rule.
	dropBefore := srv.Stats()["droppedFrames"].(uint64)
	if _, err := cli.Exchange("000000000001", CtrlReadData, core.ReverseBytesCopy([]byte{0x00, 0x02, 0x00, 0x00}), true); err == nil {
		t.Fatal("expected drop rule timeout")
	}
	if srv.Stats()["droppedFrames"].(uint64) != dropBefore+1 {
		t.Fatalf("expected droppedFrames incremented on drop rule, got %v want %v", srv.Stats()["droppedFrames"], dropBefore+1)
	}

	// 4c. corrupt_checksum rule (CS byte before 0x16 XOR'd).
	csRes, csErr := cli.Exchange("000000000001", CtrlReadData, core.ReverseBytesCopy([]byte{0x02, 0x01, 0x01, 0x00}), true)
	if csErr == nil || !strings.Contains(csErr.Error(), "CS 校验失败") {
		t.Fatalf("expected CS error on corrupt_checksum rule, got res=%+v err=%v", csRes, csErr)
	}
	csRsp := srvEnd.lastWrite()
	if len(csRsp) < 12 || csRsp[len(csRsp)-1] != 0x16 {
		t.Fatalf("expected framed response ending in 0x16, got % X", csRsp)
	}
	if _, derr := DecodeFrame(csRsp); derr == nil || DecodeErrFC(csRsp) != "CSERR" {
		t.Fatalf("expected CSERR on corrupted checksum response, err=%v fc=%s", derr, DecodeErrFC(csRsp))
	}

	// 4d. truncate rule.
	fullLen := len(EncodeFrame("000000000001", 0x91, make([]byte, 7), true)) // 4B DI + 3B A-phase current
	writesBefore := srvEnd.writeCount()
	if _, err := cli.Exchange("000000000001", CtrlReadData, core.ReverseBytesCopy([]byte{0x02, 0x02, 0x01, 0x00}), true); err == nil {
		t.Fatal("expected timeout on truncated response")
	}
	if srvEnd.writeCount() != writesBefore+1 {
		t.Fatalf("expected server to write 1 truncated frame, got writeCount %d -> %d", writesBefore, srvEnd.writeCount())
	}
	truncRsp := srvEnd.lastWrite()
	if len(truncRsp) == 0 || len(truncRsp) >= fullLen {
		t.Fatalf("expected truncated response (< %d bytes), got %d bytes: % X", fullLen, len(truncRsp), truncRsp)
	}

	// 4e. delay rule.
	t0 := time.Now()
	if dres, derr := cli.Exchange("000000000001", CtrlReadData, core.ReverseBytesCopy([]byte{0x02, 0x03, 0x00, 0x00}), true); derr != nil || dres["isException"] != false {
		t.Fatalf("delay rule read failed: %+v err=%v", dres, derr)
	}
	if elapsed := time.Since(t0); elapsed < 65*time.Millisecond {
		t.Fatalf("expected delay rule to pause >=65ms, elapsed=%v", elapsed)
	}
	if fh := srv.Stats()["faultHits"].(uint64); fh != 5 {
		t.Fatalf("expected faultHits=5, got %v", fh)
	}

	// 5. Auto-simulation updates DI 00000000 as zero-padded BCD and live 0x11 reflects it.
	govSim := core.DefaultGovernanceConfig()
	govSim.SimRules = []core.SimRule{
		{ID: "sim-energy", Enabled: true, Target: "00000000", Mode: "ramp", Min: 500, Max: 600, Step: 25, IntervalMs: 200},
	}
	govRaw, _ = json.Marshal(govSim)
	if _, err := si.Invoke("save_governance", govRaw); err != nil {
		t.Fatalf("save_governance sim failed: %v", err)
	}
	deadline := time.Now().Add(1 * time.Second)
	simUpdated := ""
	for time.Now().Before(deadline) {
		for _, pt := range srv.GetConfig().Points {
			if pt.DI == "00000000" && pt.Value != "00012345" {
				simUpdated = pt.Value
				break
			}
		}
		if simUpdated != "" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if simUpdated == "" || len(simUpdated) != 8 {
		t.Fatalf("expected DI 00000000 updated to 8-digit BCD by simLoop, got %q", simUpdated)
	}
	sres, err := cli.Exchange("000000000001", CtrlReadData, core.ReverseBytesCopy([]byte{0x00, 0x00, 0x00, 0x00}), true)
	if err != nil || sres["value"] != simUpdated {
		t.Fatalf("expected live 0x11 read %q, got %+v err=%v", simUpdated, sres, err)
	}
}
