package profibus

import (
	"io"
	"strings"
	"sync"
	"testing"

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

func TestFDLCodecsAndGSD(t *testing.T) {
	// SD3 (8B fixed)
	sd3, err := EncodeFDL(FDLFrame{SD: SD3, DA: 3, SA: 2, FC: FCReq | FCSRDhi, DU: []byte{1, 2, 3, 4, 5, 6, 7, 8}})
	if err != nil || len(sd3) != 14 {
		t.Fatalf("SD3 encode mismatch: len=%d err=%v", len(sd3), err)
	}
	f, n, need, err := ExtractFDLFrame(sd3)
	if err != nil || need || n != 14 || len(f.DU) != 8 {
		t.Fatalf("SD3 extract mismatch: n=%d need=%v err=%v", n, need, err)
	}
	// SD4 token
	sd4, _ := EncodeFDL(FDLFrame{SD: SD4, DA: 5, SA: 2})
	if len(sd4) != 3 || sd4[0] != 0xDC {
		t.Fatalf("SD4 mismatch: %X", sd4)
	}
	// Chk_Cfg compact + special
	inB, outB, err := CalcChkCfgSizes([]byte{0x31, 0x40, 0x03, 0x80, 0x01})
	if err != nil || inB != 6 || outB != 4 {
		t.Fatalf("CalcChkCfgSizes mismatch: in=%d out=%d err=%v", inB, outB, err)
	}
	// GSD parser
	gsd := `#Profibus_DP
Vendor_Name = "ProtoSim"
Model_Name = "PS-IO8"
Ident_Number = 0x0515
Max_Input_Len = 32
DPV1_Slave = 1
Module = "2B InOut" 0x31
EndModule`
	sum := ParseGSD(gsd)
	if sum.VendorName != "ProtoSim" || !sum.DPV1Slave || len(sum.Modules) != 1 || sum.Modules[0].CfgHex != "31" {
		t.Fatalf("ParseGSD mismatch: %+v", sum)
	}
}

func TestProfibusDPV0PipeE2E(t *testing.T) {
	a, b := makePipe()
	sh, ch := &testHost{}, &testHost{}
	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.PortName = "PIPE-SLAVE"
	if err := srv.StartWithIO(sc, a); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.PortName = "PIPE-MASTER"
	if err := cli.StartWithIO(cc, b); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// Full DPM1 bring-up: FDL_Stat -> Slave_Diag -> Set_Prm -> Chk_Cfg -> Slave_Diag Ready
	res, err := cli.BringUp()
	if err != nil {
		t.Fatalf("BringUp failed: %v", err)
	}
	if res["dpmState"] != StateDX {
		t.Fatalf("expected DPM state DX, got %+v", res)
	}
	// Data_Exchange
	dx, err := cli.DataExchange("AA BB")
	if err != nil || dx["inputHex"] != "12 34" || dx["diagReq"] == true {
		t.Fatalf("DataExchange mismatch: %+v err=%v", dx, err)
	}
	// Trigger Ext_Diag on slave -> next Data_Exchange must return FC_DH (diagReq=true)
	srv.SetDiagFlag("ext", true)
	dx2, err := cli.DataExchange("CC DD")
	if err != nil || dx2["diagReq"] != true {
		t.Fatalf("expected diagReq=true on FC_DH, got %+v err=%v", dx2, err)
	}
	// Broadcast Global_Control Freeze
	if err := cli.GlobalControl(GCFreeze, 0x00); err != nil {
		t.Fatalf("GlobalControl failed: %v", err)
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
		if tx == 0 || rx == 0 || !strings.Contains(side.name, "er") && tx < 3 {
			t.Logf("%s TX=%d RX=%d", side.name, tx, rx)
		}
		if tx == 0 || rx == 0 {
			t.Errorf("%s missing TX or RX", side.name)
		}
	}
}
