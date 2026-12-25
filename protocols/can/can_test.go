package can

import (
	"io"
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

func makePipeEnd() (io.ReadWriteCloser, io.ReadWriteCloser) {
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

func TestSLCANCodecAndFDLength(t *testing.T) {
	cases := []struct {
		frame Frame
		want  string
	}{
		{Frame{ID: 0x456, Data: []byte{0x11, 0x22, 0x33}}, "t4563112233\r"},
		{Frame{ID: 0x12ABCDEF, IsExt: true, Data: []byte{0xAA, 0x55}}, "T12ABCDEF2AA55\r"},
		{Frame{ID: 0x123, IsRTR: true, DLC: 4}, "r1234\r"},
		{Frame{ID: 0x12345678, IsExt: true, IsRTR: true, DLC: 0}, "R123456780\r"},
		{Frame{IsErr: true, ErrStr: "bcO"}, "e3bcO\r"},
		{Frame{IsErr: true, State: 'b', RxCnt: 256, TxCnt: 256}, "sb256256\r"},
	}
	for _, tc := range cases {
		enc, err := EncodeSLCAN(tc.frame)
		if err != nil {
			t.Fatalf("encode %+v: %v", tc.frame, err)
		}
		if enc != tc.want {
			t.Fatalf("encode mismatch: got %q want %q", enc, tc.want)
		}
		dec, isCtrl, _, err := DecodeSLCAN(enc)
		if err != nil || isCtrl {
			t.Fatalf("decode %q failed: isCtrl=%v err=%v", enc, isCtrl, err)
		}
		if dec.ID != tc.frame.ID || dec.IsExt != tc.frame.IsExt || dec.IsRTR != tc.frame.IsRTR || dec.State != tc.frame.State || dec.ErrStr != tc.frame.ErrStr {
			t.Fatalf("decoded mismatch: got=%+v want=%+v", dec, tc.frame)
		}
	}
	if DLC2Len(9) != 12 || DLC2Len(15) != 64 || Len2DLC(49) != 15 {
		t.Fatal("CAN FD dlc2len/len2dlc table mismatch")
	}
}

func TestCANServerClientPipeE2E(t *testing.T) {
	a, b := makePipeEnd()
	sh, ch := &testHost{}, &testHost{}
	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.PortName = "PIPE-SRV"
	if err := srv.StartWithIO(sc, a); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.PortName = "PIPE-CLI"
	if err := cli.StartWithIO(cc, b, true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// Trigger default RTR auto-reply rule on 0x123
	if _, err := cli.SendFrame(Frame{ID: 0x123, IsRTR: true, DLC: 4}); err != nil {
		t.Fatal(err)
	}
	// Trigger default data auto-reply rule 0x7DF -> 0x7E8
	if _, err := cli.SendFrame(Frame{ID: 0x7DF, Data: []byte{0x02, 0x01, 0x0C}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	if cli.Status().RxFrames < 2 {
		t.Fatalf("expected >=2 RX frames on client, got %+v", cli.Status())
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
					t.Errorf("%s log %s fc=%q has empty Fields", side.name, l.Direction, l.FC)
				}
			}
		}
		if tx == 0 || rx == 0 {
			t.Errorf("%s expected TX>0 and RX>0, got TX=%d RX=%d", side.name, tx, rx)
		}
	}
}
