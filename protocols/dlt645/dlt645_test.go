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
