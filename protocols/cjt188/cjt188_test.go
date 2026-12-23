package cjt188

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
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

func TestCJT188VirtualSerialE2E(t *testing.T) {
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

	// Double-start guards
	if err := srv.Start(sc); err == nil {
		t.Fatal("expected server double-start error")
	}
	if err := cli.Start(cc); err == nil {
		t.Fatal("expected client double-start error")
	}

	// ReadData 90 1F + verify YYYYMMDDhhmmss timestamp bytes
	res, err := cli.Exchange(0x10, "00000000000001", CtrlReadData, []byte{0x90, 0x1F, 0x01})
	if err != nil {
		t.Fatalf("read flow failed: %v", err)
	}
	if res["value"] != "00012345" || res["isException"] != false {
		t.Fatalf("unexpected read flow: %+v", res)
	}
	rspRaw, _ := core.ParseHexString(res["rspHex"].(string))
	rf, derr := DecodeFrame(rspRaw)
	if derr != nil || len(rf.Data) < 22 {
		t.Fatalf("unexpected 901F payload len=%d err=%v", len(rf.Data), derr)
	}
	timeBCD := core.DecodeBCDDigits(rf.Data[13:20], false)
	if timeBCD[:2] != "20" || len(timeBCD) != 14 {
		t.Fatalf("expected YYYYMMDDhhmmss BCD BE time, got %q", timeBCD)
	}

	// ReadAddr 81 0A via wildcard
	ares, err := cli.Exchange(0xAA, "AAAAAAAAAAAAAA", CtrlReadAddr, []byte{0x81, 0x0A, 0x02})
	if err != nil || ares["value"] != "00000000000001" {
		t.Fatalf("read addr failed: %+v err=%v", ares, err)
	}
	arspRaw, _ := core.ParseHexString(ares["rspHex"].(string))
	arf, _ := DecodeFrame(arspRaw)
	if arf.Data[0] != 0x81 || arf.Data[1] != 0x0A {
		t.Fatalf("expected ReadAddr DI 81 0A, got % X", arf.Data[:2])
	}

	// Valve close A0 17 0x99
	vres, err := cli.Exchange(0x10, "00000000000001", CtrlWriteData, []byte{0xA0, 0x17, 0x03, 0x99})
	if err != nil || vres["isException"] != false {
		t.Fatalf("valve close failed: %+v err=%v", vres, err)
	}
	if srv.GetConfig().ValveOpen {
		t.Fatalf("expected valve closed after write")
	}

	// Invalid valve byte -> abnormal 0xC4 with ST(2B)
	badV, err := cli.Exchange(0x10, "00000000000001", CtrlWriteData, []byte{0xA0, 0x17, 0x04, 0x77})
	if err != nil || badV["isException"] != true || badV["ctrl"] != "0xC4" {
		t.Fatalf("expected 0xC4 exception on invalid valve byte, got %+v err=%v", badV, err)
	}

	// WriteOffset A0 16
	ores, err := cli.Exchange(0x10, "00000000000001", CtrlWriteOffset, append([]byte{0xA0, 0x16, 0x05}, core.EncodeBCDDigits("00054321", 4, true)...))
	if err != nil || ores["isException"] != false || srv.GetConfig().FlowValue != "00054321" {
		t.Fatalf("write offset failed: %+v err=%v flow=%s", ores, err, srv.GetConfig().FlowValue)
	}

	// WriteAddr A0 18 rejecting AA..AA
	badWA, err := cli.Exchange(0xAA, "AAAAAAAAAAAAAA", CtrlWriteAddr, append([]byte{0xA0, 0x18, 0x06}, core.EncodeBCDDigits("AAAAAAAAAAAAAA", 7, true)...))
	if err != nil || badWA["isException"] != true || badWA["ctrl"] != "0xD5" {
		t.Fatalf("expected 0xD5 rejecting AA..AA new addr, got %+v err=%v", badWA, err)
	}

	// Address mismatch, MeterType mismatch, and wildcard on ReadData/WriteData/WriteOffset -> silently ignored
	time.Sleep(30 * time.Millisecond)
	txBefore := srv.Stats()["totalTx"].(uint64)
	if _, err := cli.Exchange(0x10, "00000000000099", CtrlReadData, []byte{0x90, 0x1F, 0x07}); err == nil {
		t.Fatal("expected addr mismatch ignored")
	}
	if _, err := cli.Exchange(0x30, "00000000000001", CtrlReadData, []byte{0x90, 0x1F, 0x08}); err == nil {
		t.Fatal("expected meter type mismatch ignored")
	}
	if _, err := cli.Exchange(0xAA, "AAAAAAAAAAAAAA", CtrlReadData, []byte{0x90, 0x1F, 0x09}); err == nil {
		t.Fatal("expected wildcard ReadData ignored")
	}
	if _, err := cli.Exchange(0xAA, "AAAAAAAAAAAAAA", CtrlWriteData, []byte{0xA0, 0x17, 0x0A, 0x55}); err == nil {
		t.Fatal("expected wildcard WriteData ignored")
	}
	if _, err := cli.Exchange(0xAA, "AAAAAAAAAAAAAA", CtrlWriteOffset, append([]byte{0xA0, 0x16, 0x0B}, make([]byte, 4)...)); err == nil {
		t.Fatal("expected wildcard WriteOffset ignored")
	}
	if txAfter := srv.Stats()["totalTx"].(uint64); txAfter != txBefore {
		t.Fatalf("expected zero replies for mismatch/forbidden wildcard: before=%d after=%d", txBefore, txAfter)
	}

	// Bad CS frame -> server logs CSERR
	badCS := EncodeFrame(0x10, "00000000000001", CtrlReadData, []byte{0x90, 0x1F, 0x0C}, true)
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
		t.Fatal("expected server CSERR log")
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

func TestCJT188HelpersAndConfigDir(t *testing.T) {
	// Spurious 0x68 with huge L must resync
	good := EncodeFrame(0x10, "00000000000001", CtrlReadAddr, []byte{0x81, 0x0A, 0x01}, false)
	noisy := append([]byte{0x68, 0x10, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xFE, 0, 0, 0}, good...)
	var got []byte
	for len(noisy) > 0 {
		fr, drop := ExtractFrame(noisy)
		if drop == 0 {
			t.Fatal("ExtractFrame stalled")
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

	// Short frame & new meter types
	if fc := DecodeErrFC([]byte{0xFE, 0x68, 0x10}); fc != "SHORT" {
		t.Fatalf("expected SHORT, got %s", fc)
	}
	if MeterTypeName(0x12) == "" || MeterTypeName(0x13) == "" || MeterTypeName(0x21) == "" {
		t.Fatal("missing meter type names for 0x12/0x13/0x21")
	}

	// ConfigDir persistence
	dir := t.TempDir()
	f := &factory{}
	inst, err := f.New(core.RoleServer, &ch{dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ServerConfigFileName)); err != nil {
		t.Fatalf("expected default config file: %v", err)
	}
	if _, err := inst.(*serverInstance).Invoke("update_config", json.RawMessage(`{"meterType":18,"flowValue":"00099999"}`)); err != nil {
		t.Fatal(err)
	}
	inst2, err := f.New(core.RoleServer, &ch{dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	cfg2 := inst2.(*serverInstance).server.GetConfig()
	if cfg2.MeterType != 0x12 || cfg2.FlowValue != "00099999" {
		t.Fatalf("expected persisted config, got %+v", cfg2)
	}
}
