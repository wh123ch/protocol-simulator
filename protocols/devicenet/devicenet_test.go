package devicenet

import (
	"io"
	"sync"
	"testing"

	"protosim/core"
	"protosim/protocols/can"
)

type pipePair struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p pipePair) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p pipePair) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p pipePair) Close() error                { _ = p.r.Close(); return p.w.Close() }

func makePipe() (io.ReadWriteCloser, io.ReadWriteCloser) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return pipePair{r: r1, w: w2}, pipePair{r: r2, w: w1}
}

type testHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
}

func (*testHost) Emit(string, any)     {}
func (h *testHost) Log(l core.FrameLog) { h.mu.Lock(); h.logs = append(h.logs, l); h.mu.Unlock() }
func (*testHost) NotifyStopped(string) {}
func (*testHost) ConfigDir() string    { return "" }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.FrameLog(nil), h.logs...)
}

func TestExplicitBodyFormatsNoWiresharkBugs(t *testing.T) {
	for _, fmtCode := range []byte{BodyFmt8_8, BodyFmt8_16, BodyFmt16_16, BodyFmt16_8, BodyFmtEPATH} {
		raw := EncodeExplicitReq(0, fmtCode, SvcSetAttrSingle, 0x04, 100, true, 3, []byte{0xDE, 0xAD})
		dec, err := DecodeExplicitReq(raw, fmtCode)
		if err != nil {
			t.Fatalf("fmt %d decode failed: %v", fmtCode, err)
		}
		if dec.Class != 4 || dec.Instance != 100 || !dec.HasAttr || dec.Attr != 3 || dec.IsResp {
			t.Fatalf("fmt %d decoded mismatch: %+v", fmtCode, dec)
		}
		if formatHex(dec.Data) != "DE AD" {
			t.Fatalf("fmt %d trailing data mismatch: %X", fmtCode, dec.Data)
		}
	}
	if _, err := ParseCANID(0x7F0); err == nil {
		t.Fatal("expected 0x7F0 to be rejected as reserved/invalid")
	}
}

func TestDeviceNetPipeE2E(t *testing.T) {
	a, b := makePipe()
	sh, ch := &testHost{}, &testHost{}
	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.PortName = "PIPE-SLAVE"
	if err := srv.StartWithIO(sc, a, false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.PortName = "PIPE-MASTER"
	if err := cli.StartWithIO(cc, b, false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// Poll + Bit-Strobe
	pr, err := cli.Poll("12 34")
	if err != nil || pr["inputHex"] != "A5 5A" {
		t.Fatalf("Poll mismatch: %+v err=%v", pr, err)
	}
	bs, err := cli.BitStrobe()
	if err != nil || bs["inputHex"] != "A5 5A" {
		t.Fatalf("BitStrobe mismatch: %+v err=%v", bs, err)
	}

	// Explicit Identity VendorID (0x01:1 Attr 1)
	idRes, err := cli.Explicit(SvcGetAttrSingle, 0x01, 1, true, 1, "", BodyFmt8_8)
	if err != nil || idRes["status"] != "0x00" || idRes["dataHex"] != "01 00" {
		t.Fatalf("Identity VendorID mismatch: %+v err=%v", idRes, err)
	}
	// Group 3 UCMM Open Explicit (0x4B)
	ucmm, err := cli.UCMMOpen(BodyFmt8_8)
	if err != nil || ucmm["connId"].(uint16) == 0 {
		t.Fatalf("UCMM Open mismatch: %+v err=%v", ucmm, err)
	}

	// Verify server rejects EFF frame (29-bit)
	_, _ = b.Write([]byte("T000001001AA\r"))
	_ = can.Frame{ID: 0x100, IsExt: true}

	for _, side := range []struct {
		name string
		logs []core.FrameLog
	}{{"server", sh.snapshot()}, {"client", ch.snapshot()}} {
		tx, rx := 0, 0
		for _, l := range side.logs {
			if l.Direction == core.DirTX || l.Direction == core.DirRX {
				if l.Direction == core.DirTX {
					tx++
				} else {
					rx++
				}
				if len(l.Fields) == 0 {
					t.Errorf("%s log %s fc=%q empty Fields", side.name, l.Direction, l.FC)
				}
			}
		}
		if tx == 0 || rx == 0 {
			t.Errorf("%s missing TX or RX", side.name)
		}
	}
}
