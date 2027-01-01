package dlt698

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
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

func TestDLT698VirtualSerialE2E(t *testing.T) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	srvEnd, cliEnd := &pe{r1, w2}, &pe{r2, w1}
	sh, clh := &ch{}, &ch{}
	srv := NewServer(sh)
	srv.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	cli := NewClient(clh)
	cli.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }
	sc, cc := DefaultServerConfig(), DefaultClientConfig()
	sc.Mode, sc.PortName = "serial", "VCOM1"
	cc.Mode, cc.PortName = "serial", "VCOM2"
	cc.TimeoutMs = 300
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(cc); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}

	// Double-start guards & empty APDU rejection
	if err := srv.Start(sc); err == nil {
		t.Fatal("expected server double-start error")
	}
	if err := cli.Start(cc); err == nil {
		t.Fatal("expected client double-start error")
	}
	if _, err := cli.SendAPDU(nil); err == nil {
		t.Fatal("expected error for empty APDU")
	}

	// LINK / CONNECT / RELEASE / GET / SET / ACTION via clientInstance
	ci := &clientInstance{client: cli}
	if lres, err := ci.Invoke("link_heartbeat", nil); err != nil || lres.(map[string]any)["isException"] != false {
		t.Fatalf("LINK failed: %+v err=%v", lres, err)
	}
	if cres, err := ci.Invoke("connect", nil); err != nil || cres.(map[string]any)["isException"] != false {
		t.Fatalf("CONNECT failed: %+v err=%v", cres, err)
	}
	if gres, err := cli.SendAPDU([]byte{TagGetReq, 0x01, 0x03, 0x00, 0x10, 0x02, 0x00, 0x00}); err != nil || gres["value"] != uint32(123456) {
		t.Fatalf("serial GET 00100200 failed: %+v err=%v", gres, err)
	}
	if vres, err := cli.SendAPDU([]byte{TagGetReq, 0x01, 0x04, 0x20, 0x00, 0x02, 0x00, 0x00}); err != nil || vres["value"] != uint16(2205) {
		t.Fatalf("serial GET 20000200 (long-unsigned) failed: %+v err=%v", vres, err)
	}
	if ires, err := cli.SendAPDU([]byte{TagGetReq, 0x01, 0x05, 0x20, 0x01, 0x02, 0x00, 0x00}); err != nil || ires["value"] != int32(1520) {
		t.Fatalf("serial GET 20010200 (double-long) failed: %+v err=%v", ires, err)
	}
	if _, err := ci.Invoke("get_oad", json.RawMessage(`{"oad":"40000200"}`)); err != nil {
		t.Fatalf("GET 40000200 datetime failed: %v", err)
	}
	if ares, err := ci.Invoke("get_oad", json.RawMessage(`{"oad":"40010200"}`)); err != nil || ares.(map[string]any)["value"] != "000000000001" {
		t.Fatalf("GET 40010200 comm addr failed: %+v err=%v", ares, err)
	}

	// SET valid & SET undefined -> DAR=0x04 echoing requested OAD
	if sres, err := ci.Invoke("set_oad", json.RawMessage(`{"oad":"00100200","value":654321}`)); err != nil || sres.(map[string]any)["isException"] != false {
		t.Fatalf("SET 00100200 failed: %+v err=%v", sres, err)
	}
	badSet, err := ci.Invoke("set_oad", json.RawMessage(`{"oad":"99990200","value":1}`))
	if err != nil || badSet.(map[string]any)["isException"] != true || badSet.(map[string]any)["darCode"] != "0x04" {
		t.Fatalf("expected SET DAR=0x04, got %+v err=%v", badSet, err)
	}
	// ACTION valid (40000100) & unknown -> DAR=0x04
	if actOK, err := ci.Invoke("action_omd", json.RawMessage(`{"omd":"40000100"}`)); err != nil || actOK.(map[string]any)["isException"] != false {
		t.Fatalf("ACTION 40000100 failed: %+v err=%v", actOK, err)
	}
	actBad, err := ci.Invoke("action_omd", json.RawMessage(`{"omd":"DEAD0100"}`))
	if err != nil || actBad.(map[string]any)["isException"] != true || actBad.(map[string]any)["darCode"] != "0x04" {
		t.Fatalf("expected ACTION DAR=0x04, got %+v err=%v", actBad, err)
	}
	if rres, err := ci.Invoke("release", nil); err != nil || rres.(map[string]any)["isException"] != false {
		t.Fatalf("RELEASE failed: %+v err=%v", rres, err)
	}

	// SA mismatch silently dropped
	time.Sleep(30 * time.Millisecond)
	txBefore := srv.Stats()["totalTx"].(uint64)
	badSA := EncodeFrame(0x43, "000000000099", 0x01, []byte{TagGetReq, 0x01, 0x09, 0x00, 0x10, 0x02, 0x00, 0x00})
	if _, err := cliEnd.Write(badSA); err != nil {
		t.Fatal(err)
	}
	// Bad HCS/FCS dropped & logged with HCSERR/FCSERR
	badFCS := EncodeFrame(0x43, "000000000001", 0x01, []byte{TagGetReq, 0x01, 0x0A, 0x00, 0x10, 0x02, 0x00, 0x00})
	badFCS[len(badFCS)-2] ^= 0xFF
	if _, err := cliEnd.Write(badFCS); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if txAfter := srv.Stats()["totalTx"].(uint64); txAfter != txBefore {
		t.Fatalf("expected SA mismatch & bad FCS ignored silently: before=%d after=%d", txBefore, txAfter)
	}
	sawFCS := false
	for _, l := range sh.snap() {
		if l.FC == "FCSERR" {
			sawFCS = true
		}
	}
	if !sawFCS {
		t.Fatal("expected server to log FC=FCSERR")
	}

	// Stop() within 2s and idempotent
	t0 := time.Now()
	_ = cli.Stop()
	_ = cli.Stop()
	_ = srv.Stop()
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("Stop() took too long: %v", d)
	}

	assertAllTXRXFields(t, "server", sh.snap())
	assertAllTXRXFields(t, "client", clh.snap())
}

func TestDLT698TCPAndFramingEdgeCases(t *testing.T) {
	// EncodeFrameChecked rejects L > 4096
	if _, err := EncodeFrameChecked(0x43, "000000000001", 0x01, make([]byte, 4100)); err == nil {
		t.Fatal("expected oversize EncodeFrameChecked error")
	}
	// ReadFrameTCP resyncs past spurious 0x68 and validates tail 0x16
	good := EncodeFrame(0x43, "000000000001", 0x01, []byte{TagReleaseReq, 0x01, 0x00})
	noisy := append([]byte{0xAA, 0x68, 0x02, 0x00, 0x01, 0x02}, good...)
	got, err := ReadFrameTCP(bytes.NewReader(noisy))
	if err != nil || !bytes.Equal(got, good) {
		t.Fatalf("ReadFrameTCP resync failed: got=% X err=%v", got, err)
	}
	// Bad HCS classification
	badHCS := append([]byte(nil), good...)
	badHCS[12] ^= 0xFF
	if fc := DecodeErrFC(badHCS); fc != "HCSERR" {
		t.Fatalf("expected HCSERR, got %s", fc)
	}
	if fc := DecodeErrFC([]byte{0x68, 0x01}); fc != "SHORT" {
		t.Fatalf("expected SHORT, got %s", fc)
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
	if _, err := inst.(*serverInstance).Invoke("update_config", json.RawMessage(`{"sa":"000000000077"}`)); err != nil {
		t.Fatal(err)
	}
	inst2, err := f.New(core.RoleServer, &ch{dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if inst2.(*serverInstance).server.GetConfig().SA != "000000000077" {
		t.Fatalf("expected SA persisted across reload")
	}

	// TCP E2E on ephemeral port
	sh, clh := &ch{}, &ch{}
	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.Mode, sc.Host, sc.Port = "tcp", "127.0.0.1", 0
	// Use explicit net.Listen port 0 via manual helper? Server.normalize resets port<=0 to 6980, so pick an ephemeral port!
	ln, err := newEphemeralPort()
	if err != nil {
		t.Fatal(err)
	}
	sc.Port = ln
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	cli := NewClient(clh)
	cc := DefaultClientConfig()
	cc.Mode, cc.Host, cc.Port, cc.TimeoutMs = "tcp", "127.0.0.1", sc.Port, 500
	if err := cli.Start(cc); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	res, err := cli.SendAPDU([]byte{TagGetReq, 0x01, 0x01, 0x00, 0x10, 0x02, 0x00, 0x00})
	if err != nil || res["value"] != uint32(123456) {
		_ = cli.Stop()
		_ = srv.Stop()
		t.Fatalf("TCP GET failed: %+v err=%v", res, err)
	}
	t0 := time.Now()
	_ = srv.Stop()
	_ = cli.Stop()
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("TCP Stop() took too long: %v", d)
	}
	assertAllTXRXFields(t, "tcp-server", sh.snap())
	assertAllTXRXFields(t, "tcp-client", clh.snap())
}

func TestDLT698ReadFrameTCPCoalescingAndFragmentation(t *testing.T) {
	f1 := EncodeFrame(0x43, "000000000001", 0x01, []byte{TagReleaseReq, 0x01, 0x00})
	f2 := EncodeFrame(0x43, "000000000001", 0x01, []byte{TagGetReq, 0x01, 0x11, 0x00, 0x10, 0x02, 0x00, 0x00})
	f3 := EncodeFrame(0x43, "000000000001", 0x01, []byte{TagGetReq, 0x01, 0x12, 0x20, 0x00, 0x02, 0x00, 0x00})

	// 1. Coalesced frames mixed with leading noise, invalid-header 0x68, and wrong-tail 0x68 (L=10, saLen=1, tail=0x99).
	badHeader := []byte{0xAA, 0x68, 0x02, 0x00, 0x01, 0x02}
	badTail := []byte{0x55, 0x68, 0x0A, 0x00, 0x43, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x99}
	var stream []byte
	stream = append(stream, badHeader...)
	stream = append(stream, f1...)
	stream = append(stream, f2...)
	stream = append(stream, badTail...)
	stream = append(stream, f3...)

	r := bytes.NewReader(stream)
	for idx, want := range [][]byte{f1, f2, f3} {
		got, err := ReadFrameTCP(r)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("coalesced frame[%d]: got=% X want=% X err=%v", idx, got, want, err)
		}
	}
	if got, err := ReadFrameTCP(r); err != io.EOF {
		t.Fatalf("expected EOF after 3 coalesced frames, got=% X err=%v", got, err)
	}

	// 2. Fragmented byte-by-byte write followed by back-to-back coalesced write over net.Pipe().
	c1, c2 := net.Pipe()
	defer c1.Close()
	go func() {
		defer c2.Close()
		for i := range f1 {
			if _, err := c2.Write(f1[i : i+1]); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
		coalesced := append(append([]byte(nil), f2...), f3...)
		_, _ = c2.Write(coalesced)
	}()
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	for idx, want := range [][]byte{f1, f2, f3} {
		got, err := ReadFrameTCP(c1)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("pipe frame[%d]: got=% X want=% X err=%v", idx, got, want, err)
		}
	}
	if _, err := ReadFrameTCP(c1); err != io.EOF {
		t.Fatalf("expected EOF on closed pipe, got %v", err)
	}

	// 3. End-to-end TCP server must reply to BOTH requests sent coalesced in a single Write.
	port, err := newEphemeralPort()
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(&ch{})
	sc := DefaultServerConfig()
	sc.Mode, sc.Host, sc.Port = "tcp", "127.0.0.1", port
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	both := append(append([]byte(nil), f2...), f3...)
	if _, err := conn.Write(both); err != nil {
		t.Fatal(err)
	}
	wantPIIDs := []byte{0x11, 0x12}
	for i, wantPIID := range wantPIIDs {
		respRaw, err := ReadFrameTCP(conn)
		if err != nil {
			t.Fatalf("coalesced TCP resp[%d] read failed: %v", i, err)
		}
		resp, err := DecodeFrame(respRaw)
		if err != nil {
			t.Fatalf("coalesced TCP resp[%d] decode failed: %v", i, err)
		}
		if len(resp.APDU) < 3 || resp.APDU[0] != TagGetResp || resp.APDU[2] != wantPIID {
			t.Fatalf("coalesced TCP resp[%d] mismatch: apdu=% X want PIID=0x%02X", i, resp.APDU, wantPIID)
		}
	}
}
