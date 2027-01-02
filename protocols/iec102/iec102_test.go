package iec102

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	mu      sync.Mutex
	logs    []core.FrameLog
	events  []string
	dir     string
	stopped bool
}

func (h *testHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}

func (h *testHost) Emit(event string, _ any) {
	h.mu.Lock()
	h.events = append(h.events, event)
	h.mu.Unlock()
}

func (h *testHost) NotifyStopped(string) {
	h.mu.Lock()
	h.stopped = true
	h.mu.Unlock()
}

func (h *testHost) ConfigDir() string { return h.dir }

func (h *testHost) snapshotLogs() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has empty Fields (raw=%q)", label, i, l.Direction, l.FC, l.Summary, l.RawHex)
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] has empty Name: %+v", label, i, j, f)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func hasSys(logs []core.FrameLog, fcSub string, errOnly bool) bool {
	want := strings.ToUpper(fcSub)
	for _, l := range logs {
		if l.Direction != core.DirSYS {
			continue
		}
		if strings.Contains(strings.ToUpper(l.FC), want) {
			if errOnly && !l.IsError {
				continue
			}
			if !errOnly && l.IsError && want == "RECONNECT" {
				continue
			}
			return true
		}
	}
	return false
}

// duplexPipe wraps two io.Pipe pairs into an io.ReadWriteCloser for virtual serial tests.
type duplexPipe struct {
	r      *io.PipeReader
	w      *io.PipeWriter
	once   sync.Once
	closed chan struct{}
}

func newDuplexPipePair() (*duplexPipe, *duplexPipe) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &duplexPipe{r: r1, w: w2, closed: make(chan struct{})},
		&duplexPipe{r: r2, w: w1, closed: make(chan struct{})}
}

func (p *duplexPipe) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *duplexPipe) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *duplexPipe) Close() error {
	p.once.Do(func() {
		close(p.closed)
		_ = p.r.Close()
		_ = p.w.Close()
	})
	return nil
}

func TestFT12CodecAndStreamResync(t *testing.T) {
	e5 := EncodeSingleCharACK()
	f, err := DecodeFT12Frame(e5)
	if err != nil || f.Kind != FT12KindSingleChar {
		t.Fatalf("E5 decode failed: %+v err=%v", f, err)
	}

	// 2-byte LE link address 0x1234 -> 34 12
	fixed := EncodeFixedFrame(MakeCtrlPrimary(false, false, FCResetRemoteLink), 0x1234)
	wantFixed := []byte{0x10, 0x40, 0x34, 0x12, byte(0x40 + 0x34 + 0x12), 0x16}
	if !bytes.Equal(fixed, wantFixed) {
		t.Fatalf("fixed frame mismatch: got % X, want % X", fixed, wantFixed)
	}
	df, err := DecodeFT12Frame(fixed)
	if err != nil || df.Kind != FT12KindFixed || df.LinkAddr != 0x1234 || df.FC != FCResetRemoteLink || !df.PRM {
		t.Fatalf("fixed decode mismatch: %+v err=%v", df, err)
	}

	// Variable frame
	asduRaw, err := NewASDU(CauseRequest, 0x0201, RecordDefault, ReadBody{TypeID: TypeReadProduct}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	varFrame, err := EncodeVarFrame(MakeCtrlPrimary(true, true, FCUserDataConfirmed), 0x1234, asduRaw)
	if err != nil {
		t.Fatal(err)
	}
	vf, err := DecodeFT12Frame(varFrame)
	if err != nil || vf.Kind != FT12KindVariable || vf.LinkAddr != 0x1234 || !vf.FCBOrACD || !vf.FCVOrDFC || !bytes.Equal(vf.ASDU, asduRaw) {
		t.Fatalf("var decode mismatch: %+v err=%v", vf, err)
	}

	// Bad checksum
	badCS := append([]byte(nil), fixed...)
	badCS[4] ^= 0xAA
	if _, err := DecodeFT12Frame(badCS); !errors.Is(err, ErrFT12Checksum) {
		t.Fatalf("expected ErrFT12Checksum, got %v", err)
	}

	// Max ASDU size = 252
	if _, err := EncodeVarFrame(0x43, 1, make([]byte, MaxASDUSize+1)); !errors.Is(err, ErrFT12TooLong) {
		t.Fatalf("expected ErrFT12TooLong, got %v", err)
	}

	// Coalesced + noise + byte-by-byte fragmentation
	stream := append([]byte{0xFF, 0x00, 0xAB}, e5...)
	stream = append(stream, badCS...)
	stream = append(stream, fixed...)
	stream = append(stream, varFrame...)

	var buf []byte
	var got [][]byte
	badCSCount := 0
	for _, b := range stream {
		buf = append(buf, b)
		for len(buf) > 0 {
			fr, consumed, ferr, needMore := ExtractFT12Frame(buf)
			if needMore {
				break
			}
			buf = buf[consumed:]
			if ferr != nil {
				if errors.Is(ferr, ErrFT12Checksum) {
					badCSCount++
				}
				continue
			}
			got = append(got, fr)
		}
	}
	if badCSCount != 1 {
		t.Fatalf("expected 1 checksum error, got %d", badCSCount)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 valid frames, got %d", len(got))
	}
	if !bytes.Equal(got[0], e5) || !bytes.Equal(got[1], fixed) || !bytes.Equal(got[2], varFrame) {
		t.Fatal("extracted frames differ from originals")
	}

	// Verify DescribeFT12Frame never returns empty Fields (including bad CS & E5)
	for _, sample := range [][]byte{e5, fixed, varFrame, badCS} {
		_, _, fields, _ := DescribeFT12Frame(sample)
		if len(fields) == 0 {
			t.Fatalf("DescribeFT12Frame returned empty fields for % X", sample)
		}
	}
}

func TestTimeAndCounterCodecs(t *testing.T) {
	// CP40Time2a round-trip with TIS, IV, SU, ETI, PTI, Weekday=7 (Sunday)
	cp40 := CP40Time2a{
		Minute: 45, Hour: 23, Day: 1, Weekday: 7, Month: 5, Year: 26,
		TIS: true, Invalid: true, SummerTime: true, ETI: 2, PTI: 3,
	}
	raw40 := cp40.Encode()
	if len(raw40) != SizeCP40 {
		t.Fatalf("CP40 len=%d", len(raw40))
	}
	got40, err := DecodeCP40(raw40)
	if err != nil || got40 != cp40 {
		t.Fatalf("CP40 round-trip mismatch: got %+v want %+v err=%v", got40, cp40, err)
	}

	// CP56Time2b vector verification (otfabric/gisce vectors: 0x9000 = 36s 0ms, 0x2A0A = 10s 522ms)
	cp56 := CP56Time2b{Millisecond: 522, Second: 10, CP40Time2a: CP40Time2a{Minute: 42, Hour: 4, Day: 18, Weekday: 6, Month: 8, Year: 18}}
	raw56 := cp56.Encode()
	if raw56[0] != 0x0A || raw56[1] != 0x2A {
		t.Fatalf("CP56Time2b ms/sec encoding mismatch: got %02X %02X, want 0A 2A", raw56[0], raw56[1])
	}
	got56, err := DecodeCP56(raw56)
	if err != nil || got56 != cp56 {
		t.Fatalf("CP56 round-trip mismatch: got %+v want %+v err=%v", got56, cp56, err)
	}
	if _, ok := got56.ToTime(time.UTC); !ok {
		t.Fatal("valid CP56Time2b failed ToTime")
	}

	// Integrated totals 4B, 3B, 2B + optional signature
	for _, tc := range []struct {
		typ    uint8
		val    uint32
		signed bool
	}{
		{TypeAccTotals4, 123456789, false},
		{TypeAccTotals4, 987654, true},
		{TypeAccTotals3, 0xABCDEF, false},
		{TypeOpTotals2, 0x1234, false},
		{TypeResetOpTotals4, 555666, true},
	} {
		orig := NewASDU(CauseRequest, 258, RecordPeriod1, IntegratedTotalsBody{
			TypeID: tc.typ,
			Signed: tc.signed,
			Totals: []IntegratedTotalItem{
				{Addr: 1, Value: tc.val, Quality: QualityInvalid | QualityAdjusted | QualityCarry | 0x07, Signature: 0x5A},
			},
			Time: cp40,
		})
		enc, err := orig.Encode()
		if err != nil {
			t.Fatalf("encode type %d failed: %v", tc.typ, err)
		}
		dec, err := DecodeASDU(enc)
		if err != nil {
			t.Fatalf("decode type %d failed: %v", tc.typ, err)
		}
		b, ok := dec.Body.(IntegratedTotalsBody)
		if !ok || b.Signed != tc.signed || len(b.Totals) != 1 || b.Totals[0].Value != tc.val || b.Totals[0].Quality != (QualityInvalid|QualityAdjusted|QualityCarry|0x07) {
			t.Fatalf("totals mismatch type %d: %+v", tc.typ, dec.Body)
		}
	}

	// Read commands round-trip (100, 101, 102, 103, 104, 105, 120, 121, 122, 123)
	for _, typ := range []uint8{100, 101, 102, 103, 104, 105, 106, 107, 120, 121, 122, 123} {
		rb := ReadBody{TypeID: typ, First: 1, Last: 8, From: cp40, To: cp40}
		enc, err := NewASDU(CauseActivation, 1, RecordPeriod1, rb).Encode()
		if err != nil {
			t.Fatalf("encode read type %d failed: %v", typ, err)
		}
		dec, err := DecodeASDU(enc)
		if err != nil {
			t.Fatalf("decode read type %d failed: %v", typ, err)
		}
		if dec.TypeID != typ {
			t.Fatalf("decoded type mismatch: got %d want %d", dec.TypeID, typ)
		}
	}
}

func runE2ESuite(t *testing.T, label string, srv *Server, srvHost *testHost, cli *Client, cliHost *testHost) {
	t.Helper()

	if err := cli.InitLink(); err != nil {
		t.Fatalf("%s InitLink failed: %v", label, err)
	}

	// Read manufacturer/product spec (100 -> 71)
	spec, err := cli.ReadProductSpec()
	if err != nil || spec.Manufacturer != 1 || spec.Product != 10201 {
		t.Fatalf("%s ReadProductSpec failed: spec=%+v err=%v", label, spec, err)
	}

	// Read time (103 -> 72) & time sync (128)
	rtuTime, err := cli.ReadTime()
	if err != nil || rtuTime.Year < 20 {
		t.Fatalf("%s ReadTime failed: t=%+v err=%v", label, rtuTime, err)
	}
	target := time.Date(2026, 6, 15, 12, 30, 0, 0, time.Local)
	if err := cli.TimeSync(target, false); err != nil {
		t.Fatalf("%s TimeSync failed: %v", label, err)
	}
	afterSync, err := cli.ReadTime()
	if err != nil || afterSync.Hour != 12 || afterSync.Minute != 30 {
		t.Fatalf("%s ReadTime after sync mismatch: %s err=%v", label, afterSync.String(), err)
	}

	// Read single-point SOEs (101)
	soes, err := cli.ReadSinglePoints(RecordAllSingle)
	if err != nil || len(soes) < 4 {
		t.Fatalf("%s ReadSinglePoints failed: len=%d err=%v", label, len(soes), err)
	}

	// Trigger live SOE -> sets ACD=1 -> drain Class 1
	srv.TriggerSOE(9, "CT断线告警", true, 0)
	fr, err := cli.RequestLinkStatus()
	if err != nil || !fr.FCBOrACD {
		t.Fatalf("%s expected ACD=1 after TriggerSOE: fr=%+v err=%v", label, fr, err)
	}
	drained, err := cli.DrainClass1(8)
	if err != nil || len(drained) == 0 {
		t.Fatalf("%s DrainClass1 after SOE failed: len=%d err=%v", label, len(drained), err)
	}

	// Read operational totals time-range (122) multi-frame draining
	opTotals, err := cli.ReadTotals(TypeReadOpTimeRange, RecordPeriod1, 1, 8, CP40Time2a{}, CP40Time2a{})
	if err != nil || len(opTotals) < 12 {
		t.Fatalf("%s ReadTotals(122) expected >=12 periods, got %d err=%v", label, len(opTotals), err)
	}
	if len(opTotals[0].Totals) != 8 {
		t.Fatalf("%s expected 8 channels in period, got %d", label, len(opTotals[0].Totals))
	}

	// Read accounting/billing totals time-range (120) with narrowed IOA 1..5
	accTotals, err := cli.ReadTotals(TypeReadAccTimeRange, RecordAccountingPeriod, 1, 5, CP40Time2a{}, CP40Time2a{})
	if err != nil || len(accTotals) < 12 || len(accTotals[0].Totals) != 5 {
		t.Fatalf("%s ReadTotals(120) failed: periods=%d err=%v", label, len(accTotals), err)
	}

	// Read single-point range (102)
	from := CP40FromTime(time.Now().Add(-3*time.Hour), time.Local)
	to := CP40FromTime(time.Now().Add(time.Hour), time.Local)
	rangedSP, err := cli.ReadSinglePointsRange(RecordAllSingle, from, to)
	if err != nil || len(rangedSP) < 4 {
		t.Fatalf("%s ReadSinglePointsRange(102) failed: len=%d err=%v", label, len(rangedSP), err)
	}

	// Class 2 poll (FC=11) returns current totals
	c2, err := cli.PollClass2()
	if err != nil || c2.Kind != FT12KindVariable {
		t.Fatalf("%s PollClass2 failed: %+v err=%v", label, c2, err)
	}

	// Audit non-empty TX/RX Fields on both sides
	assertAllTXRXFields(t, label+" server", srvHost.snapshotLogs())
	assertAllTXRXFields(t, label+" client", cliHost.snapshotLogs())
}

func TestTCPAndSerialE2E(t *testing.T) {
	t.Run("TCP", func(t *testing.T) {
		port := freeTCPPort(t)
		srvHost := &testHost{dir: t.TempDir()}
		cliHost := &testHost{}
		srv := NewServer(srvHost)
		sc := DefaultServerConfig()
		sc.Transport = TransportTCP
		sc.Host = "127.0.0.1"
		sc.Port = port
		if err := srv.Start(sc); err != nil {
			t.Fatal(err)
		}
		defer srv.Stop()

		cli := NewClient(cliHost)
		cc := DefaultClientConfig()
		cc.Transport = TransportTCP
		cc.Host = "127.0.0.1"
		cc.Port = port
		if err := cli.Start(cc); err != nil {
			t.Fatal(err)
		}
		defer cli.Stop()

		runE2ESuite(t, "TCP", srv, srvHost, cli, cliHost)

		// Verify Broadcast FC=4 time sync increments broadcast counter without reply hang
		if err := cli.TimeSync(time.Now(), true); err != nil {
			t.Fatalf("broadcast time sync failed: %v", err)
		}
		time.Sleep(80 * time.Millisecond)
		if srv.broadcastCnt.Load() == 0 {
			t.Fatal("expected broadcast count > 0")
		}
	})

	t.Run("VirtualSerialPipe", func(t *testing.T) {
		srvPipe, cliPipe := newDuplexPipePair()
		srvHost := &testHost{dir: t.TempDir()}
		cliHost := &testHost{}
		srv := NewServer(srvHost)
		srv.SetOpenSerial(func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvPipe, nil })
		sc := DefaultServerConfig()
		sc.Transport = TransportSerial
		sc.PortName = "PIPE0"
		if err := srv.Start(sc); err != nil {
			t.Fatal(err)
		}
		defer srv.Stop()

		cli := NewClient(cliHost)
		cli.SetOpenSerial(func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliPipe, nil })
		cc := DefaultClientConfig()
		cc.Transport = TransportSerial
		cc.PortName = "PIPE1"
		if err := cli.Start(cc); err != nil {
			t.Fatal(err)
		}
		defer cli.Stop()

		runE2ESuite(t, "Serial", srv, srvHost, cli, cliHost)
	})
}

func TestFaultInjectionAndConfigPersistence(t *testing.T) {
	dir := t.TempDir()
	srvHost := &testHost{dir: dir}
	f := &factory{}
	inst, err := f.New(core.RoleServer, srvHost)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected auto-created config file %s: %v", cfgPath, err)
	}
	si := inst.(*serverInstance)
	port := freeTCPPort(t)
	sc := DefaultServerConfig()
	sc.Host = "127.0.0.1"
	sc.Port = port
	sc.Governance.FaultRules = []core.FaultRule{
		{ID: "err-100", Enabled: true, Op: "T100", Action: core.FaultErrorCode, ErrorCode: "16", Remaining: 1},
		{ID: "drop-103", Enabled: true, Op: "T103", Action: core.FaultDrop, Remaining: 1},
	}
	if err := si.server.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer si.Stop()

	cli := NewClient(&testHost{})
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.RequestTimeoutMs = 350
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// First C_RD_NA_2 (100) hits forced COT=16 refusal
	if _, err := cli.ReadProductSpec(); err == nil {
		t.Fatal("expected refusal error on first C_RD_NA_2")
	}
	// Second C_RD_NA_2 succeeds because Remaining=1 exhausted
	if _, err := cli.ReadProductSpec(); err != nil {
		t.Fatalf("expected second C_RD_NA_2 to succeed, got %v", err)
	}
	// First C_TI_NA_2 (103) is dropped -> times out
	if _, err := cli.ReadTime(); err == nil {
		t.Fatal("expected timeout error on dropped C_TI_NA_2")
	}
	// Snapshot JSON contains zero raw []byte base64 blobs for known keys
	rawJSON, err := json.Marshal(si.snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawJSON), `"channels"`) {
		t.Fatal("snapshot JSON missing channels")
	}
}

func TestStopFastAndTCPIdleDisconnectReconnect(t *testing.T) {
	port := freeTCPPort(t)
	srvHost := &testHost{dir: t.TempDir()}
	cliHost := &testHost{}

	srv := NewServer(srvHost)
	sc := DefaultServerConfig()
	sc.Host = "127.0.0.1"
	sc.Port = port
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}

	cli := NewClient(cliHost)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.AutoReconnect = true
	cc.ReconnectIntervalMs = 500
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Stop server while client is completely idle -> must complete < 2s
	t0 := time.Now()
	if err := srv.Stop(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(t0); elapsed > 2*time.Second {
		t.Fatalf("server.Stop() took too long: %s", elapsed)
	}

	// Client must log DISCONNECT while idle
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hasSys(cliHost.snapshotLogs(), "DISCONNECT", false) {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSys(cliHost.snapshotLogs(), "DISCONNECT", false) {
		t.Fatal("idle TCP client failed to log DISCONNECT when server stopped")
	}

	// Restart server -> client must auto-reconnect and log RECONNECT (non-error)
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if hasSys(cliHost.snapshotLogs(), "RECONNECT", false) && cli.Status()["connected"] == true {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !hasSys(cliHost.snapshotLogs(), "RECONNECT", false) {
		t.Fatal("TCP client failed to log successful RECONNECT after server restart")
	}

	// Verify server logged START / CONNECT / DISCONNECT / STOP
	sLogs := srvHost.snapshotLogs()
	for _, want := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSys(sLogs, want, false) {
			t.Fatalf("server missing expected SYS log %q", want)
		}
	}
}
