package mbus

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields (raw=%q)", label, i, l.Direction, l.FC, l.Summary, l.RawHex)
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

func TestFT12CodecAndStreamResync(t *testing.T) {
	ack := EncodeACK()
	fAck, err := DecodeFrame(ack)
	if err != nil || fAck.Kind != FrameACK {
		t.Fatalf("ACK decode failed: %+v err=%v", fAck, err)
	}

	short := EncodeShortFrame(CtrlSNDNKE, 1)
	if !bytes.Equal(short, []byte{0x10, 0x40, 0x01, 0x41, 0x16}) {
		t.Fatalf("unexpected SND_NKE bytes: % X", short)
	}
	fShort, err := DecodeFrame(short)
	if err != nil || fShort.Kind != FrameShort || fShort.Control != CtrlSNDNKE || fShort.Address != 1 {
		t.Fatalf("short decode failed: %+v err=%v", fShort, err)
	}

	ctrl := EncodeControlFrame(MakePrimaryCtrl(CtrlSNDUD, false, true), 1, CIBaud9600)
	fCtrl, err := DecodeFrame(ctrl)
	if err != nil || fCtrl.Kind != FrameControl || fCtrl.CI != CIBaud9600 {
		t.Fatalf("control decode failed: %+v err=%v", fCtrl, err)
	}

	long, err := EncodeLongFrame(MakePrimaryCtrl(CtrlSNDUD, true, true), AddrSecondary, CISelectSlave, []byte{0x78, 0x56, 0x34, 0x12, 0x2D, 0x2C, 0x02, 0x04})
	if err != nil {
		t.Fatal(err)
	}
	fLong, err := DecodeFrame(long)
	if err != nil || fLong.Kind != FrameLong || fLong.CI != CISelectSlave || len(fLong.Data) != 8 {
		t.Fatalf("long decode failed: %+v err=%v", fLong, err)
	}

	badCS := append([]byte(nil), short...)
	badCS[3] ^= 0xFF
	if _, err := DecodeFrame(badCS); !errors.Is(err, ErrFrameChecksum) {
		t.Fatalf("expected ErrFrameChecksum, got %v", err)
	}

	// Coalesced + garbage noise + bad CS + fragmented (1 byte at a time)
	stream := append([]byte{0xAA, 0x00, 0x11}, ack...)
	stream = append(stream, badCS...)
	stream = append(stream, short...)
	stream = append(stream, 0xDE)
	stream = append(stream, ctrl...)
	stream = append(stream, long...)

	var buf []byte
	var frames [][]byte
	var badCSCount int
	for _, b := range stream {
		buf = append(buf, b)
		for len(buf) > 0 {
			raw, consumed, ferr, needMore := ExtractFrame(buf)
			if needMore {
				break
			}
			buf = buf[consumed:]
			if ferr != nil {
				if errors.Is(ferr, ErrFrameChecksum) {
					badCSCount++
				}
				continue
			}
			frames = append(frames, raw)
		}
	}
	if badCSCount != 1 {
		t.Fatalf("expected 1 bad checksum frame, got %d", badCSCount)
	}
	if len(frames) != 4 {
		t.Fatalf("expected 4 valid frames without dropping trailing ones, got %d", len(frames))
	}
	if !bytes.Equal(frames[0], ack) || !bytes.Equal(frames[1], short) || !bytes.Equal(frames[2], ctrl) || !bytes.Equal(frames[3], long) {
		t.Fatal("extracted frames content mismatch")
	}

	// Verify DescribeFrame returns non-empty Fields on every frame type including errors and collision
	for _, raw := range [][]byte{ack, short, ctrl, long, badCS, SimulatedCollisionBytes, {0xFF}} {
		sum, fc, fields, _ := DescribeFrame(raw)
		if sum == "" || fc == "" || len(fields) == 0 {
			t.Fatalf("DescribeFrame empty for % X: sum=%q fc=%q fields=%v", raw, sum, fc, fields)
		}
	}
}

func TestManufacturerBCDAndDIFVIFCodec(t *testing.T) {
	// Manufacturer 3-letter compressed encoding (KAM = 0x2C2D -> wire LE 2D 2C)
	for _, code := range []string{"KAM", "SEN", "ABB", "LUG", "ELS", "HYD", "AAA", "ZZZ"} {
		b, err := EncodeManufacturer(code)
		if err != nil {
			t.Fatalf("EncodeManufacturer(%s): %v", code, err)
		}
		got := DecodeManufacturer(b[0], b[1])
		if got != code {
			t.Fatalf("manufacturer round-trip: want %s got %s (bytes %02X %02X)", code, got, b[0], b[1])
		}
	}
	kam, _ := EncodeManufacturer("KAM")
	if kam != [2]byte{0x2D, 0x2C} {
		t.Fatalf("unexpected KAM bytes: % X", kam)
	}

	// Positive and negative BCD round-trip
	for _, v := range []int64{0, 12345678, -4321, 99} {
		enc, err := EncodeBCDInt(v, 4)
		if err != nil {
			t.Fatal(err)
		}
		if got := DecodeBCDInt(enc); got != v {
			t.Fatalf("BCD round-trip failed: want %d got %d (% X)", v, got, enc)
		}
	}

	// Secondary address mask with F wildcards
	idb, err := BuildSecondaryBytes("12345678", "KAM", 0x02, MediumHeatOutlet)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := ParseSecondaryMask("123456782D2C0204")
	if err != nil || !MatchesSecondaryMask(idb, exact[:]) {
		t.Fatalf("exact secondary mask failed: %v", err)
	}
	wild, err := ParseSecondaryMask("1234FFFF2D2CFFFF")
	if err != nil || !MatchesSecondaryMask(idb, wild[:]) {
		t.Fatal("wildcard secondary mask should match")
	}
	nonMatch, _ := ParseSecondaryMask("8765FFFF2D2CFFFF")
	if MatchesSecondaryMask(idb, nonMatch[:]) {
		t.Fatal("non-matching secondary mask should not match")
	}

	// Build & decode full variable response with Heat Meter default records
	now := time.Date(2026, 6, 15, 14, 30, 0, 0, time.UTC)
	heat := DefaultMeters()[0]
	raw, err := BuildVariableResponse(heat, false, false, now)
	if err != nil {
		t.Fatal(err)
	}
	fr, err := DecodeFrame(raw)
	if err != nil || fr.CI != CIRespVariable {
		t.Fatalf("DecodeFrame failed: %+v err=%v", fr, err)
	}
	hdr, err := DecodeVariableHeader(fr.Data)
	if err != nil || hdr.IDString() != "12345678" || hdr.ManufacturerCode() != "KAM" || hdr.Medium != MediumHeatOutlet {
		t.Fatalf("unexpected header: %+v err=%v", hdr, err)
	}
	recs, more, err := DecodeDataRecords(fr.Data[VarHeaderLen:])
	if err != nil || more || len(recs) != len(heat.Records) {
		t.Fatalf("unexpected records: len=%d want=%d more=%v err=%v", len(recs), len(heat.Records), more, err)
	}
	if recs[0].Unit != "Wh" || math.Abs(recs[0].NumericVal-12345000) > 1e-3 {
		t.Fatalf("energy mismatch: %+v", recs[0])
	}
	if recs[1].Unit != "m³" || math.Abs(recs[1].NumericVal-256.432) > 1e-3 {
		t.Fatalf("volume mismatch: %+v", recs[1])
	}
	if recs[4].Unit != "°C" || math.Abs(recs[4].NumericVal-68.5) > 1e-3 {
		t.Fatalf("flow temp mismatch: %+v", recs[4])
	}
	if recs[7].DataType != "datetime(CP32)" || recs[7].Value != "2026-06-15 14:30:00" {
		t.Fatalf("CP32 datetime mismatch: %+v", recs[7])
	}

	// Extended VIF (0xFB MWh, 0xFD voltage) + DIFE storage/tariff + LVAR ASCII + idle filler 0x2F
	extPayload := []byte{
		DIFIdleFiller,
		0x82, 0x11, 0xFB, 0x01, 0x05, 0x00, // storage=2 (bit6=0, dife=1 -> 1<<1=2), tariff=1, int16=5, VIF=FB 01 -> 5 MWh
		0x02, 0xFD, 0x48, 0xE6, 0x00, // int16=230, VIF=FD 48 -> 230 * 10^-1 = 23.0 V
		0x0D, 0x7C, 0x02, 'H', 'P', 0x03, 'C', 'B', 'A', // custom VIF "PH", ASCII "ABC"
	}
	extRecs, _, err := DecodeDataRecords(extPayload)
	if err != nil || len(extRecs) != 3 {
		t.Fatalf("ext decode failed: len=%d err=%v", len(extRecs), err)
	}
	if extRecs[0].Storage != 2 || extRecs[0].Tariff != 1 || extRecs[0].Unit != "MWh" || extRecs[0].Value != "5" {
		t.Fatalf("ext rec[0] mismatch: %+v", extRecs[0])
	}
	if extRecs[1].Unit != "V" || extRecs[1].Value != "23.0" {
		t.Fatalf("ext rec[1] mismatch: %+v", extRecs[1])
	}
	if extRecs[2].Quantity != "PH" || extRecs[2].Value != "ABC" {
		t.Fatalf("ext rec[2] mismatch: %+v", extRecs[2])
	}

	// Fixed 16-byte response (CI=0x73) description check
	fixedData := []byte{0x78, 0x56, 0x34, 0x12, 0x0A, 0x00, 0xE9, 0x7E, 0x01, 0x00, 0x00, 0x00, 0x35, 0x01, 0x00, 0x00}
	fixedFrame, _ := EncodeLongFrame(CtrlRSPUD, 1, CIRespFixed, fixedData)
	sum, _, flds, isErr := DescribeFrame(fixedFrame)
	if isErr || !strings.Contains(sum, "12345678") || len(flds) < 8 {
		t.Fatalf("fixed frame describe mismatch: sum=%q isErr=%v fields=%d", sum, isErr, len(flds))
	}
}

func TestEndToEndTCPPrimarySecondaryAndConfig(t *testing.T) {
	port := freeTCPPort(t)
	srvDir := t.TempDir()
	sh := &testHost{dir: srvDir}
	ch := &testHost{dir: t.TempDir()}

	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("mbus plugin not registered")
	}
	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(srvDir, ServerConfigFileName)); err != nil {
		t.Fatalf("default config file %s not created: %v", ServerConfigFileName, err)
	}

	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = TransportTCP
	sraw, _ := json.Marshal(scfg)
	if err := srvInst.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvInst.Stop() }()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = TransportTCP
	ccfg.RequestTimeoutMs = 1000
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// Primary SND_NKE + REQ_UD2 on heat meter (1) and water meter (2)
	if err := cli.SndNKE(1); err != nil {
		t.Fatalf("SND_NKE 1 failed: %v", err)
	}
	m1, err := cli.ReqUD2(1)
	if err != nil || m1.ID != "12345678" || m1.Manufacturer != "KAM" || len(m1.Records) != 8 {
		t.Fatalf("REQ_UD2 1 mismatch: %+v err=%v", m1, err)
	}
	m2, err := cli.ReqUD2(2)
	if err != nil || m2.ID != "87654321" || m2.Manufacturer != "SEN" || len(m2.Records) != 5 {
		t.Fatalf("REQ_UD2 2 mismatch: %+v err=%v", m2, err)
	}
	if m2.Records[1].Value != "0.68" {
		t.Fatalf("water flow real32 mismatch: got %q", m2.Records[1].Value)
	}

	// REQ_UD1 alarm status
	if st, err := cli.ReqUD1(1); err != nil || st != 0 {
		t.Fatalf("REQ_UD1 1 mismatch: st=%d err=%v", st, err)
	}

	// Secondary selection with wildcard 'F' (matches water meter uniquely)
	res, err := cli.SelectSecondary("8765FFFFFFFFFFFF")
	if err != nil || res != "single" {
		t.Fatalf("SelectSecondary unique failed: res=%q err=%v", res, err)
	}
	mSel, err := cli.ReqUD2(AddrSecondary)
	if err != nil || mSel.ID != "87654321" {
		t.Fatalf("REQ_UD2 via A=253 failed: %+v err=%v", mSel, err)
	}

	// Secondary wildcard matching BOTH meters -> collision!
	resColl, errColl := cli.SelectSecondary("FFFFFFFFFFFFFFFF")
	if !errors.Is(errColl, ErrCollision) || resColl != "collision" {
		t.Fatalf("expected ErrCollision on all-wildcard mask, got res=%q err=%v", resColl, errColl)
	}

	// Primary address scan
	found, err := cli.ScanPrimary(1, 3)
	if err != nil || len(found) != 2 {
		t.Fatalf("ScanPrimary [1..3] expected 2 meters, got %d err=%v", len(found), err)
	}

	// Change primary address 2 -> 5 and back 5 -> 2
	if err := cli.SetPrimaryAddress(2, 5); err != nil {
		t.Fatalf("SetPrimaryAddress 2->5 failed: %v", err)
	}
	m5, err := cli.ReqUD2(5)
	if err != nil || m5.ID != "87654321" {
		t.Fatalf("REQ_UD2 new addr 5 failed: %+v err=%v", m5, err)
	}
	if err := cli.SetPrimaryAddress(5, 2); err != nil {
		t.Fatalf("SetPrimaryAddress 5->2 failed: %v", err)
	}

	// Application reset
	if err := cli.AppReset(1, 0x00); err != nil {
		t.Fatalf("AppReset 1 failed: %v", err)
	}

	// FCB duplicate retry test directly on server
	srv := srvInst.(*serverInstance).server
	dupReq, _ := DecodeFrame(EncodeShortFrame(MakePrimaryCtrl(0x4B, true, true), 1))
	r1 := srv.handleMasterFrame(dupReq)
	r2 := srv.handleMasterFrame(dupReq)
	if !bytes.Equal(r1, r2) {
		t.Fatalf("FCB duplicate retry must resend identical frame without incrementing AccessNo")
	}

	// JSON snapshot serialization check (zero raw []byte issues)
	snap, _ := srvInst.Invoke("get_snapshot", nil)
	if b, err := json.Marshal(snap); err != nil || len(b) == 0 {
		t.Fatalf("server snapshot JSON failed: %v", err)
	}
	if b, err := json.Marshal(cli.SnapshotMap()); err != nil || len(b) == 0 {
		t.Fatalf("client snapshot JSON failed: %v", err)
	}

	assertAllTXRXFields(t, "mbus-tcp-server", sh.snapshotLogs())
	assertAllTXRXFields(t, "mbus-tcp-client", ch.snapshotLogs())
}

type pipeConn struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeConn) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeConn) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeConn) Close() error                { _ = p.r.Close(); return p.w.Close() }

func TestVirtualSerialPipeE2E(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srvPort := &pipeConn{r: c2sR, w: s2cW}
	cliPort := &pipeConn{r: s2cR, w: c2sW}

	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	srv.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvPort, nil }
	scfg := DefaultServerConfig()
	scfg.Transport = TransportSerial
	scfg.PortName = "COM_VIRTUAL"
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	cli.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliPort, nil }
	ccfg := DefaultClientConfig()
	ccfg.Transport = TransportSerial
	ccfg.PortName = "COM_VIRTUAL"
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	if err := cli.SndNKE(1); err != nil {
		t.Fatalf("serial SND_NKE failed: %v", err)
	}
	ms, err := cli.ReqUD2(1)
	if err != nil || ms.ID != "12345678" {
		t.Fatalf("serial REQ_UD2 failed: %+v err=%v", ms, err)
	}
	if res, err := cli.SelectSecondary("1234FFFF2D2C0204"); err != nil || res != "single" {
		t.Fatalf("serial SelectSecondary failed: res=%q err=%v", res, err)
	}
	if ms2, err := cli.ReqUD2(AddrSecondary); err != nil || ms2.Manufacturer != "KAM" {
		t.Fatalf("serial secondary REQ_UD2 failed: %+v err=%v", ms2, err)
	}
	// Serial mode must reject TCP reconnect cleanly
	if err := cli.Reconnect(); err == nil {
		t.Fatal("expected Reconnect() error in serial mode")
	}

	assertAllTXRXFields(t, "mbus-serial-server", sh.snapshotLogs())
	assertAllTXRXFields(t, "mbus-serial-client", ch.snapshotLogs())
}

func TestFaultInjectionPromptStopAndReconnect(t *testing.T) {
	port := freeTCPPort(t)
	sh1 := &testHost{dir: t.TempDir()}
	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = TransportTCP
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "f-drop", Enabled: true, Op: "REQ_UD1", Action: core.FaultDrop, Remaining: 1},
		{ID: "f-err", Enabled: true, Op: "REQ_UD1", Action: core.FaultErrorCode, ErrorCode: "0x08", Remaining: 1},
		{ID: "f-cs", Enabled: true, Op: "REQ_UD2", Action: core.FaultCorruptChecksum, Remaining: 1},
	}
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = TransportTCP
	ccfg.RequestTimeoutMs = 300
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// Fault 1: drop REQ_UD1 once
	if _, err := cli.ReqUD1(1); !errors.Is(err, ErrNoResponse) {
		t.Fatalf("expected ErrNoResponse from drop fault, got %v", err)
	}
	// Fault 2: return CI=0x70 error_code 0x08 (Application busy)
	if _, err := cli.ReqUD1(1); err == nil || !strings.Contains(err.Error(), "0x08") {
		t.Fatalf("expected CI=0x70 0x08 error, got %v", err)
	}
	// Fault 3: corrupt checksum on REQ_UD2 once
	if _, err := cli.ReqUD2(1); !errors.Is(err, ErrFrameChecksum) {
		t.Fatalf("expected ErrFrameChecksum from corrupt fault, got %v", err)
	}
	// Next REQ_UD2 succeeds after one-shot rules are consumed
	if _, err := cli.ReqUD2(1); err != nil {
		t.Fatalf("expected clean REQ_UD2 after fault rules expired, got %v", err)
	}

	// Prompt Stop() < 2s while client TCP socket is still connected
	stopDone := make(chan error, 1)
	go func() { stopDone <- srv1.Stop() }()
	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("srv1.Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srv1.Stop hung > 2s")
	}
	time.Sleep(50 * time.Millisecond)

	slogs := sh1.snapshotLogs()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSys(slogs, kind, false) {
			t.Errorf("server missing SYS %s log", kind)
		}
	}

	// Client detects idle disconnect automatically
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hasSys(ch.snapshotLogs(), "DISCONNECT", true) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !hasSys(ch.snapshotLogs(), "DISCONNECT", true) {
		t.Fatalf("client did not emit DISCONNECT log; logs=%+v", ch.snapshotLogs())
	}

	// Restart server on same port and verify automatic RECONNECT
	sh2 := &testHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	scfg.Governance.FaultRules = nil
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if hasSys(ch.snapshotLogs(), "RECONNECT", false) {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !hasSys(ch.snapshotLogs(), "RECONNECT", false) {
		t.Fatalf("client did not emit RECONNECT success log; logs=%+v", ch.snapshotLogs())
	}

	assertAllTXRXFields(t, "mbus-fault-server", slogs)
	assertAllTXRXFields(t, "mbus-fault-client", ch.snapshotLogs())
}

func TestBilingualLabels(t *testing.T) {
	orig := core.GetLanguage()
	defer core.SetLanguage(orig)

	frame := EncodeShortFrame(CtrlSNDNKE, 1)

	core.SetLanguage(core.LangZhCN)
	zhSum, _, zhFields, _ := DescribeFrame(frame)
	zhMed := MediumName(MediumHeatOutlet)

	core.SetLanguage(core.LangEnUS)
	enSum, _, enFields, _ := DescribeFrame(frame)
	enMed := MediumName(MediumHeatOutlet)

	if zhMed == enMed || len(zhFields) == 0 || len(enFields) == 0 {
		t.Fatalf("expected distinct bilingual output: zh=%q/%q en=%q/%q", zhSum, zhMed, enSum, enMed)
	}
	if !strings.Contains(zhMed, "热量表") || !strings.Contains(enMed, "Heat") {
		t.Fatalf("unexpected medium labels: zh=%q en=%q", zhMed, enMed)
	}
	if zhFields[1].Value == enFields[1].Value {
		t.Fatalf("expected localized C-field description: zh=%q en=%q", zhFields[1].Value, enFields[1].Value)
	}
}
