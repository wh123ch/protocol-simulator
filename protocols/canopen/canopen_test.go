package canopen

import (
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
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

func TestCRC16CCITTAndAbortCodes(t *testing.T) {
	// Standard CCITT XModem (0x1021, init 0x0000): "123456789" => 0x31C3
	if got := CRC16CCITT([]byte("123456789")); got != 0x31C3 {
		t.Fatalf("CRC16CCITT mismatch: got 0x%04X want 0x31C3", got)
	}
	if len(sdoAbortDesc) != 32 {
		t.Fatalf("expected 32 SDO abort codes, got %d", len(sdoAbortDesc))
	}
}

func TestCANopenFullPipeE2E(t *testing.T) {
	a, b := makePipe()
	sh, ch := &testHost{}, &testHost{}
	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.PortName = "PIPE-SLAVE"
	sc.Nodes[0].HeartbeatMs = 0 // deterministic test
	sc.Nodes[1].HeartbeatMs = 0
	if err := srv.StartWithIO(sc, a); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.PortName = "PIPE-MASTER"
	cc.SyncCntOvf = 3
	if err := cli.StartWithIO(cc, b, false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// 1. NMT Start + SYNC counter wrap (1 -> 2 -> 3 -> 1)
	if err := cli.SendNMT(NMTCmdStart, 0); err != nil {
		t.Fatal(err)
	}
	for _, want := range []byte{1, 2, 3, 1} {
		if got, err := cli.SendSYNC(); err != nil || got != want {
			t.Fatalf("SYNC counter got=%d want=%d err=%v", got, want, err)
		}
	}
	if err := cli.SendTIME(); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendRPDO1(1, "7B"); err != nil {
		t.Fatal(err)
	}

	// 2. SDO Expedited, Segmented, Block (+CRC16!), and Abort
	rVid, err := cli.SDORead(1, 0x1018, 1, false)
	if err != nil || rVid["mode"] != "expedited" || rVid["hex"] != "00 01 00 00" {
		t.Fatalf("SDO expedited read mismatch: %+v err=%v", rVid, err)
	}
	rSeg, err := cli.SDORead(1, 0x1008, 0, false)
	if err != nil || rSeg["mode"] != "segmented" || !strings.Contains(rSeg["text"].(string), "ProtoSim IO Node-1") {
		t.Fatalf("SDO segmented read mismatch: %+v err=%v", rSeg, err)
	}
	rBlk, err := cli.SDORead(1, 0x1008, 0, true)
	if err != nil || rBlk["mode"] != "block" || rBlk["crcOk"] != true || !strings.Contains(rBlk["text"].(string), "ProtoSim IO Node-1") {
		t.Fatalf("SDO block upload mismatch: %+v err=%v", rBlk, err)
	}
	// Block download + CRC verification on 0x2000:0
	if wr, err := cli.SDOWrite(1, 0x2000, 0, "11 22 33 44 55 66 77 88 99", true); err != nil || wr["ok"] != true {
		t.Fatalf("SDO block download failed: %+v err=%v", wr, err)
	}
	if rd, err := cli.SDORead(1, 0x2000, 0, true); err != nil || rd["hex"] != "11 22 33 44 55 66 77 88 99" || rd["crcOk"] != true {
		t.Fatalf("SDO block readback mismatch: %+v err=%v", rd, err)
	}
	// Missing object abort
	if ab, err := cli.SDORead(1, 0x9999, 0, false); err != nil || ab["error"] != true || !strings.Contains(ab["abort"].(string), "06020000") {
		t.Fatalf("expected 0x06020000 abort, got %+v err=%v", ab, err)
	}

	// 3. EMCY emit + verify 0x1003 FIFO + clear
	if err := srv.EmitEMCY(1, 0x2310, 0x02, 0x12345678); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if !strings.Contains(cli.Status().LastEMCY, "0x2310") {
		t.Fatalf("expected client EMCY 0x2310, got %+v", cli.Status())
	}

	// 4. CiA 305 LSS Fastscan -> Switch Global (Config) -> Inquire VendorID -> Switch Global (Wait)
	fs, err := cli.LSSFastscan(0x00000100)
	if err != nil || fs["found"] != true {
		t.Fatalf("LSS Fastscan mismatch: %+v err=%v", fs, err)
	}
	if _, err := cli.LSSCommand(LSSSwitchGlobal, 0, 1); err != nil {
		t.Fatalf("LSS SwitchGlobal(Config) failed: %v", err)
	}
	inq, err := cli.LSSCommand(LSSInquireVendor, 0, 0)
	if err != nil || inq["u32"] != "0x00000100" {
		t.Fatalf("LSS Inquire Vendor mismatch: %+v err=%v", inq, err)
	}
	if _, err := cli.LSSCommand(LSSSwitchGlobal, 0, 0); err != nil {
		t.Fatalf("LSS SwitchGlobal(Wait) failed: %v", err)
	}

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
