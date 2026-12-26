package iec101

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
	"protosim/protocols/iec104"
)

type captureHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *captureHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *captureHost) Emit(string, any)     {}
func (h *captureHost) NotifyStopped(string) {}
func (h *captureHost) ConfigDir() string    { return h.dir }
func (h *captureHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

type pipeEnd struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeEnd) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeEnd) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeEnd) Close() error {
	_ = p.r.Close()
	_ = p.w.Close()
	return nil
}

func newSerialPipePair() (io.ReadWriteCloser, io.ReadWriteCloser) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &pipeEnd{r: r1, w: w2}, &pipeEnd{r: r2, w: w1}
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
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
			t.Fatalf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Fatalf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected both TX and RX, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestFT12CodecAndStreamParser(t *testing.T) {
	// Single-char ACK
	ack := EncodeSingleCharACK()
	f, err := DecodeFT12Frame(ack, 1)
	if err != nil || f.Kind != FT12KindSingleChar || f.FC != FCACK {
		t.Fatalf("single char ACK decode failed: %+v err=%v", f, err)
	}

	// Fixed frame across addrLen 0, 1, 2
	for _, addrLen := range []int{0, 1, 2} {
		addr := uint16(0)
		if addrLen == 1 {
			addr = 0x12
		} else if addrLen == 2 {
			addr = 0x1234
		}
		ctrl := MakeCtrlPrimary(addrLen == 0, true, true, FCRequestClass1)
		raw, err := EncodeFixedFrame(ctrl, addr, addrLen)
		if err != nil {
			t.Fatalf("EncodeFixedFrame(len=%d): %v", addrLen, err)
		}
		dec, err := DecodeFT12Frame(raw, addrLen)
		if err != nil || dec.Kind != FT12KindFixed || dec.LinkAddr != addr || dec.FC != FCRequestClass1 || !dec.FCBOrACD || !dec.FCVOrDFC {
			t.Fatalf("DecodeFT12Frame fixed(len=%d) failed: %+v err=%v", addrLen, dec, err)
		}
		// Corrupt checksum
		bad := append([]byte(nil), raw...)
		bad[len(bad)-2] ^= 0x55
		if _, err := DecodeFT12Frame(bad, addrLen); err == nil {
			t.Fatalf("expected checksum error for addrLen=%d", addrLen)
		}
	}

	// Variable frame + noise resync + partial chunks
	ap := iec104.AppParams{SizeCOT: 1, SizeCA: 1, SizeIOA: 2}
	asdu, err := iec104.EncodeASDU(iec104.ASDU{
		TypeID: iec104.C_IC_NA_1, COT: iec104.COTActivation, CA: 5,
		Objects: []iec104.InfoObject{{IOA: 0, Qualifier: 20}},
	}, ap)
	if err != nil {
		t.Fatal(err)
	}
	vraw, err := EncodeVarFrame(MakeCtrlPrimary(false, true, true, FCUserDataConfirmed), 7, 1, asdu)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewFT12StreamParser(1)
	stream := append([]byte{0xAA, 0xBB}, vraw...)
	stream = append(stream, 0xE5)
	frames1, bads1 := parser.Feed(stream[:6])
	frames2, bads2 := parser.Feed(stream[6:])
	frames := append(frames1, frames2...)
	bads := append(bads1, bads2...)
	if len(bads) == 0 || len(frames) != 2 {
		t.Fatalf("stream resync failed: frames=%d bads=%d", len(frames), len(bads))
	}
	if !bytes.Equal(frames[0].ASDU, asdu) || frames[1].Kind != FT12KindSingleChar {
		t.Fatalf("stream payload mismatch: %+v %+v", frames[0], frames[1])
	}

	// Ensure DescribeFT12Frame never returns empty Fields on invalid/short bytes
	for _, sample := range [][]byte{{}, {0xE5}, {0x99, 0x88}, vraw[:3], vraw} {
		_, _, fields, _ := DescribeFT12Frame(sample, 1, ap)
		if len(fields) == 0 {
			t.Fatalf("DescribeFT12Frame(%x) returned empty fields", sample)
		}
	}
}

func TestIEC101UnbalancedE2E(t *testing.T) {
	srvEnd, cliEnd := newSerialPipePair()
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh, iec104.NewPointStore())
	cli := NewClient(ch)
	srv.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	cli.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }

	ap := iec104.AppParams{SizeCOT: 1, SizeCA: 1, SizeIOA: 2, OA: 0}
	scfg := DefaultServerConfig()
	scfg.PortName = "MOCK_SRV"
	scfg.LinkMode = LinkModeUnbalanced
	scfg.LinkAddrLen = 2
	scfg.LinkAddr = 0x0102
	scfg.CommonAddress = 1
	scfg.AppParams = ap
	scfg.UseCP24Time = true
	scfg.UseTimeTagOnGI = false
	scfg.FileDir = t.TempDir()
	_ = srv.FileStore().SetRootDir(scfg.FileDir)
	_ = srv.FileStore().SaveBytes(10, "test101.txt", []byte("Hello IEC 60870-5-101 Serial FT1.2 File Transfer!"))

	ccfg := DefaultClientConfig()
	ccfg.PortName = "MOCK_CLI"
	ccfg.LinkMode = LinkModeUnbalanced
	ccfg.LinkAddrLen = 2
	ccfg.LinkAddr = 0x0102
	ccfg.CommonAddress = 1
	ccfg.AppParams = ap
	ccfg.AutoInitLink = true
	ccfg.PollIntervalMs = 0

	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer func() {
		_ = cli.Stop()
		_ = srv.Stop()
	}()

	// Wait for auto link init (FC=9 -> FC=11 -> FC=0 -> E5)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := cli.SnapshotMap()["status"].(map[string]any); st["linkReady"].(bool) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !cli.SnapshotMap()["status"].(map[string]any)["linkReady"].(bool) {
		t.Fatal("client failed to complete unbalanced FT1.2 link init")
	}

	// Drain M_EI_NA_1 via Class 1
	if err := cli.PollClass1(); err != nil {
		t.Fatalf("PollClass1: %v", err)
	}

	// GI (auto-drains Class 1 via ACD=1!)
	if err := cli.GeneralInterrogation(1, 20); err != nil {
		t.Fatalf("GI: %v", err)
	}
	// Counter Interrogation
	if err := cli.CounterInterrogation(1, 5); err != nil {
		t.Fatalf("CI: %v", err)
	}
	// Read single point
	if err := cli.ReadPoint(1, 1); err != nil {
		t.Fatalf("ReadPoint: %v", err)
	}
	// Clock sync
	if err := cli.ClockSync(1); err != nil {
		t.Fatalf("ClockSync: %v", err)
	}
	// IEC 101 Test command (104) & Delay Acquisition (106)
	if err := cli.TestCommand(1, 0xA55A); err != nil {
		t.Fatalf("TestCommand(104): %v", err)
	}
	if err := cli.DelayAcquisition(1, 123); err != nil {
		t.Fatalf("DelayAcquisition(106): %v", err)
	}
	// SBO Select + Execute on IOA=1 (Single command)
	if err := cli.SendControl(1, iec104.C_SC_NA_1, iec104.InfoObject{IOA: 1, BoolVal: false, SelectExec: true}, false); err != nil {
		t.Fatalf("SBO Select: %v", err)
	}
	if err := cli.SendControl(1, iec104.C_SC_NA_1, iec104.InfoObject{IOA: 1, BoolVal: false, SelectExec: false}, false); err != nil {
		t.Fatalf("SBO Exec: %v", err)
	}
	if pt, ok := srv.PointStore().Get(1, 1); !ok || pt.BoolVal {
		t.Fatalf("expected IOA=1 updated to false, got ok=%v val=%v", ok, pt.BoolVal)
	}
	// Verify CP24Time2a (_TA_1) was emitted on spontaneous update
	foundCP24 := false
	for _, l := range ch.snapshot() {
		if l.Direction == core.DirRX && l.FC == "T2" {
			foundCP24 = true
			break
		}
	}
	if !foundCP24 {
		t.Fatal("expected CP24Time2a M_SP_TA_1 (T2) spontaneous frame when UseCP24Time=true")
	}

	// Broadcast FC=4 (no reply)
	bcastBefore := srv.broadcastCnt.Load()
	if err := cli.BroadcastGeneralInterrogation(20); err != nil {
		t.Fatalf("BroadcastGI: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	if srv.broadcastCnt.Load() <= bcastBefore {
		t.Fatal("server did not receive broadcast FC=4 frame")
	}

	// File transfer directory + download
	files, err := cli.ListFiles(1)
	if err != nil || len(files) == 0 {
		t.Fatalf("ListFiles failed: err=%v files=%+v", err, files)
	}
	dl, err := cli.DownloadFile(1, 10)
	if err != nil || string(dl) != "Hello IEC 60870-5-101 Serial FT1.2 File Transfer!" {
		t.Fatalf("DownloadFile mismatch: err=%v got=%q", err, string(dl))
	}

	assertAllTXRXFields(t, "unbalanced/server", sh.snapshot())
	assertAllTXRXFields(t, "unbalanced/client", ch.snapshot())

	// Prompt stop check
	done := make(chan struct{})
	go func() {
		_ = cli.Stop()
		_ = srv.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop() hung (>2s)")
	}
}

func TestIEC101BalancedZeroAddrAndSpontaneousPush(t *testing.T) {
	srvEnd, cliEnd := newSerialPipePair()
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh, iec104.NewPointStore())
	cli := NewClient(ch)
	srv.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	cli.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }

	scfg := DefaultServerConfig()
	scfg.PortName = "BAL_SRV"
	scfg.LinkMode = LinkModeBalanced
	scfg.LinkAddrLen = 0 // Permitted ONLY in balanced mode!
	scfg.UseSingleCharAck = false
	scfg.SendInitEnd = true

	ccfg := DefaultClientConfig()
	ccfg.PortName = "BAL_CLI"
	ccfg.LinkMode = LinkModeBalanced
	ccfg.LinkAddrLen = 0
	ccfg.UseSingleCharAck = false
	ccfg.AutoInitLink = true
	ccfg.PollIntervalMs = 0

	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer func() {
		_ = cli.Stop()
		_ = srv.Stop()
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := cli.SnapshotMap()["status"].(map[string]any); st["linkReady"].(bool) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !cli.SnapshotMap()["status"].(map[string]any)["linkReady"].(bool) {
		t.Fatal("balanced client failed link init")
	}

	if err := cli.TestLink(); err != nil {
		t.Fatalf("balanced FC=2 TestLink: %v", err)
	}

	// Server pushes spontaneous FC=3 WITHOUT any master polling!
	if !srv.PushSpontaneous(1, 16385) {
		t.Fatal("PushSpontaneous failed")
	}
	deadline = time.Now().Add(2 * time.Second)
	found := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirRX && strings.Contains(l.Summary, "16385") {
				found = true
				break
			}
		}
		if found {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !found {
		t.Fatal("balanced client did not receive proactive server FC=3 spontaneous push")
	}

	// Verify balanced DIR bits: client TX PRM=1 has DIR=1, server TX PRM=1 has DIR=0
	for _, l := range ch.snapshot() {
		if l.Direction == core.DirTX && l.FC == "FC2" && !strings.Contains(l.Fields[1].Value, "DIR=1") {
			t.Fatalf("balanced client TX expected DIR=1, got %+v", l.Fields[1])
		}
	}
	for _, l := range sh.snapshot() {
		if l.Direction == core.DirTX && l.FC == "T36" && !strings.Contains(l.Fields[3].Value, "DIR=0") {
			t.Fatalf("balanced server TX expected DIR=0, got %+v", l.Fields[3])
		}
	}

	assertAllTXRXFields(t, "balanced/server", sh.snapshot())
	assertAllTXRXFields(t, "balanced/client", ch.snapshot())
}

func TestIEC101ClientBgPollDoesNotBlockCommandsAndIgnoresEcho(t *testing.T) {
	srvEnd, cliEnd := newSerialPipePair()
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh, iec104.NewPointStore())
	cli := NewClient(ch)
	srv.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	cli.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }

	scfg := DefaultServerConfig()
	scfg.PortName = "POLL_SRV"
	ccfg := DefaultClientConfig()
	ccfg.PortName = "POLL_CLI"
	ccfg.PollIntervalMs = 100
	ccfg.AutoInitLink = true

	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer func() {
		_ = cli.Stop()
		_ = srv.Stop()
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := cli.SnapshotMap()["status"].(map[string]any); st["linkReady"].(bool) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !cli.SnapshotMap()["status"].(map[string]any)["linkReady"].(bool) {
		t.Fatal("client failed link init")
	}

	// Inject a foreign/echoed PRM=1 FC=11 FCB=1 frame directly into handleFrame -> must NOT set acdPending!
	echoRaw, err := EncodeFixedFrame(MakeCtrlPrimary(false, true, true, FCRequestClass2), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	echoFrame, err := DecodeFT12Frame(echoRaw, 1)
	if err != nil {
		t.Fatal(err)
	}
	cli.mu.Lock()
	cli.acdPending = false
	cli.mu.Unlock()
	cli.handleFrame(echoFrame)
	cli.mu.RLock()
	polluted := cli.acdPending
	cli.mu.RUnlock()
	if polluted {
		t.Fatal("echoed PRM=1 frame must not pollute acdPending")
	}

	// Rapidly fire user commands while aggressive background Class 2 polling is active -> zero "上一条链路事务尚未完成" errors!
	for i := 0; i < 10; i++ {
		if err := cli.GeneralInterrogation(1, 20); err != nil {
			t.Fatalf("GI #%d collided with background poll: %v", i, err)
		}
		if err := cli.ReadPoint(1, 1); err != nil {
			t.Fatalf("ReadPoint #%d collided with background poll: %v", i, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
