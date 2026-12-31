package iec103

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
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

func TestFT12CodecAndStreamExtraction(t *testing.T) {
	// Single-char 0xE5
	e5 := EncodeSingleCharACK()
	f, err := DecodeFT12Frame(e5)
	if err != nil || f.Kind != FT12KindSingleChar {
		t.Fatalf("E5 decode failed: f=%+v err=%v", f, err)
	}

	// Fixed frame
	fixed := EncodeFixedFrame(MakeCtrlPrimary(false, false, FCResetRemoteLink), 1)
	if !bytes.Equal(fixed, []byte{0x10, 0x40, 0x01, 0x41, 0x16}) {
		t.Fatalf("unexpected fixed frame: % X", fixed)
	}
	df, err := DecodeFT12Frame(fixed)
	if err != nil || df.Kind != FT12KindFixed || df.FC != FCResetRemoteLink || !df.PRM || df.LinkAddr != 1 {
		t.Fatalf("fixed decode mismatch: %+v err=%v", df, err)
	}

	// Variable frame
	asduRaw, err := NewASDU(CauseGI, 1, FunGlobal, InfGIEnd, GIInitBody{SCN: 7}).Encode(time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	varFrame, err := EncodeVarFrame(MakeCtrlPrimary(true, true, FCUserDataConfirmed), 1, asduRaw)
	if err != nil {
		t.Fatal(err)
	}
	vf, err := DecodeFT12Frame(varFrame)
	if err != nil || vf.Kind != FT12KindVariable || !vf.FCBOrACD || !vf.FCVOrDFC || !bytes.Equal(vf.ASDU, asduRaw) {
		t.Fatalf("variable decode mismatch: %+v err=%v", vf, err)
	}

	// Checksum error detection
	badCS := append([]byte(nil), fixed...)
	badCS[3] ^= 0xFF
	if _, err := DecodeFT12Frame(badCS); !errors.Is(err, ErrFT12Checksum) {
		t.Fatalf("expected ErrFT12Checksum, got %v", err)
	}

	// Sticky + noise + split stream extraction
	stream := append([]byte{0xAA, 0x55}, e5...)
	stream = append(stream, badCS...)
	stream = append(stream, fixed...)
	stream = append(stream, varFrame...)

	// Split test: feed 1 byte at a time
	var buf []byte
	var gotFrames [][]byte
	var gotBadCS int
	for _, b := range stream {
		buf = append(buf, b)
		for len(buf) > 0 {
			raw, consumed, ferr, needMore := ExtractFT12Frame(buf)
			if needMore {
				break
			}
			buf = buf[consumed:]
			if ferr != nil {
				if errors.Is(ferr, ErrFT12Checksum) {
					gotBadCS++
				}
				continue
			}
			gotFrames = append(gotFrames, raw)
		}
	}
	if gotBadCS != 1 {
		t.Fatalf("expected 1 bad CS error, got %d", gotBadCS)
	}
	if len(gotFrames) != 3 {
		t.Fatalf("expected 3 valid frames (E5, fixed, var), got %d", len(gotFrames))
	}
	if !bytes.Equal(gotFrames[0], e5) || !bytes.Equal(gotFrames[1], fixed) || !bytes.Equal(gotFrames[2], varFrame) {
		t.Fatal("extracted frames mismatch")
	}
}

func TestElementsTimeAndMEA(t *testing.T) {
	// MEA 13-bit signed + OV + ER
	cases := []struct {
		raw int16
		ov  bool
		er  bool
	}{
		{0, false, false},
		{3413, false, false},
		{4095, true, false},
		{-4096, true, false},
		{-1234, false, false},
		{0, false, true},
	}
	for _, tc := range cases {
		m := MEA{Raw: tc.raw, Overflow: tc.ov, Error: tc.er}
		got := MEADecodeWord(m.Word())
		if got != m {
			t.Fatalf("MEA round-trip failed: want %+v, got %+v", m, got)
		}
	}
	if !MEAFromFloat(math.NaN()).Error {
		t.Fatal("NaN MEA must set Error flag")
	}
	if !MEAFromFloat(1.5).Overflow {
		t.Fatal("overflow MEA must set Overflow flag")
	}

	// CP32Time2a RES1 bit must be written as 0 and ignored on decode
	tref := time.Date(2026, 5, 14, 15, 22, 33, 456*1e6, time.UTC)
	b32 := AppendCP32Time(nil, Timestamp{Time: tref, SummerTime: true}, time.UTC)
	if b32[2]&0x40 != 0 {
		t.Fatalf("RES1 bit must be 0 in CP32Time2a, got 0x%02X", b32[2])
	}
	b32[2] |= 0x40 // simulate legacy peer setting RES1
	p32, err := ParseCP32Time(b32, time.UTC)
	if err != nil || p32.Invalid || !p32.SummerTime || p32.Time.Hour() != 15 || p32.Time.Minute() != 22 || p32.Time.Second() != 33 {
		t.Fatalf("CP32 parse failed: %+v err=%v", p32, err)
	}

	// CP56Time2a
	b56 := AppendCP56Time(nil, Timestamp{Time: tref}, time.UTC)
	p56, err := ParseCP56Time(b56, time.UTC)
	if err != nil || p56.Invalid || p56.Time.Year() != 2026 || p56.Time.Month() != 5 || p56.Time.Day() != 14 {
		t.Fatalf("CP56 parse failed: %+v err=%v", p56, err)
	}
}

func TestAllASDUsRoundTrip(t *testing.T) {
	ts := Timestamp{Time: time.Date(2026, 12, 1, 8, 15, 30, 250*1e6, time.UTC)}
	all := []*ASDU{
		NewASDU(CauseSpontaneous, 1, FunDistance, InfAutoRecloser, TimeTaggedBody{DPI: DPIOn, Time: ts, SIN: 3}),
		NewASDU(CauseSpontaneous, 1, FunDistance, InfGeneralTrip, RelTimeTaggedBody{DPI: DPIOn, RET: 42, FAN: 7, Time: ts, SIN: 0}),
		NewASDU(CauseCyclic, 1, FunDistance, InfMeasurandsIVPQ, MeasurandsBody{Set2: false, Values: []MEA{MEAFromFloat(0.5), MEAFromFloat(-0.25), MEAFromFloat(0.1), MEAFromFloat(0.8)}}),
		NewASDU(CauseSpontaneous, 1, FunDistance, InfFaultLocation, RelTimeMeasurandBody{SCL: 12.75, RET: 33, FAN: 7, Time: ts}),
		NewASDU(CauseResetCU, 1, FunDistance, InfResetCU, NewIdentificationBody(COLWithGeneric, "PROTOSIM", [4]byte{'V', '1', '0', '3'})),
		NewASDU(CauseTimeSync, 1, FunGlobal, InfTimeSync, TimeSyncBody{Time: ts}),
		NewASDU(CauseGI, 1, FunGlobal, InfGIEnd, GIInitBody{SCN: 5}),
		NewASDU(CauseGITermination, 1, FunGlobal, InfGIEnd, GITerminationBody{SCN: 5}),
		NewASDU(CauseCyclic, 1, FunDistance, InfMeasurandsIVPQf, MeasurandsBody{Set2: true, Values: []MEA{MEAFromFloat(0.1), MEAFromFloat(0.2), MEAFromFloat(0.3), MEAFromFloat(0.4), MEAFromFloat(0.5), MEAFromFloat(0.6), MEAFromFloat(0.7), MEAFromFloat(0.8), MEAFromFloat(0.83)}}),
		NewASDU(CauseGenericReadValid, 1, FunGeneric, InfReadEntry, GenericDataBody{RII: 9, NGD: Counted{Count: true}, Sets: []GenericDataSet{{GIN: GIN{Group: 1, Entry: 1}, KOD: KODActualValue, Value: GenericFloat32(12.5)}}}),
		NewASDU(CauseGenericReadValid, 1, FunGeneric, InfReadDirectory, GenericIdentBody{RII: 9, GIN: GIN{Group: 1, Entry: 1}, Elements: []GenericDescElem{{KOD: KODDescription, Value: GenericASCII("Z1")}}}),
		NewASDU(CauseCommandAck, 1, FunDistance, InfAutoRecloser, GeneralCommandBody{DCO: DPIOff, RII: 4}),
		NewASDU(CauseGenericReadValid, 1, FunGeneric, InfReadGroup, GenericCommandBody{RII: 2, Items: []GenericItem{{GIN: GIN{Group: 1, Entry: 0}, KOD: KODActualValue}}}),
		NewASDU(CauseDisturbanceData, 1, FunDistance, 0, DisturbanceListBody{Faults: []RecordedFault{{FAN: 1, SOF: SOFTrip, Time: ts}}}),
		NewASDU(CauseDisturbanceData, 1, FunDistance, 0, DisturbanceOrderBody{Ack: false, TOO: TOOSelectFault, TOV: 1, FAN: 1, ACC: 0}),
		NewASDU(CauseDisturbanceData, 1, FunDistance, 0, DisturbanceOrderBody{Ack: true, TOO: TOODataOK, TOV: 1, FAN: 1, ACC: 0}),
		NewASDU(CauseDisturbanceData, 1, FunDistance, 0, DisturbanceReadyBody{TOV: 1, FAN: 1, NOF: 1, NOC: 4, NOE: 50, INT: 1000, Time: ts}),
		NewASDU(CauseDisturbanceData, 1, FunDistance, 0, ChannelReadyBody{TOV: 1, FAN: 1, ACC: 1, RPV: 1200, RSV: 5, RFA: 1}),
		NewASDU(CauseDisturbanceData, 1, FunDistance, 0, TagsReadyBody{FAN: 1}),
		NewASDU(CauseDisturbanceData, 1, FunDistance, 0, TagsBody{FAN: 1, TAP: 10, Tags: []DistTag{{FUN: FunDistance, INF: InfGeneralStart, DPI: DPIOn}}}),
		NewASDU(CauseDisturbanceData, 1, FunDistance, 0, DisturbanceValuesBody{TOV: 1, FAN: 1, ACC: 1, NFE: 0, Values: []int16{0, 1000, -1000, 32767}}),
		NewASDU(CauseDisturbanceData, 1, FunDistance, 0, EndOfTransmissionBody{TOO: TOOEndData, TOV: 1, FAN: 1, ACC: 0}),
		{TypeID: 205, VSQ: 0x81, COT: 64, CA: 1, FUN: 128, INF: 1, Body: RawBody{Data: []byte{0xDE, 0xAD, 0xBE, 0xEF}}},
	}

	for _, a := range all {
		raw, err := a.Encode(time.UTC)
		if err != nil {
			t.Fatalf("encode ASDU %d failed: %v", a.TypeID, err)
		}
		dec, err := DecodeASDU(raw, time.UTC)
		if err != nil {
			t.Fatalf("decode ASDU %d failed: %v", a.TypeID, err)
		}
		raw2, err := dec.Encode(time.UTC)
		if err != nil {
			t.Fatalf("re-encode ASDU %d failed: %v", a.TypeID, err)
		}
		if !bytes.Equal(raw, raw2) {
			t.Fatalf("ASDU %d round-trip bytes mismatch:\n  got:  % X\n  want: % X", a.TypeID, raw2, raw)
		}
		fr, err := EncodeVarFrame(MakeCtrlSecondary(false, false, FCRespUserData), 1, raw)
		if err != nil {
			t.Fatal(err)
		}
		sum, fc, fields, _ := DescribeFT12Frame(fr)
		if sum == "" || fc == "" || len(fields) == 0 {
			t.Fatalf("DescribeFT12Frame empty for ASDU %d", a.TypeID)
		}
	}

	// Legacy VSQ=0x01 acceptance for single-object ASDU
	rawLegacy := []byte{TypeGIInit, 0x01, CauseGI, 1, FunGlobal, InfGIEnd, 9}
	if dec, err := DecodeASDU(rawLegacy, time.UTC); err != nil || dec.Body.(GIInitBody).SCN != 9 {
		t.Fatalf("expected legacy VSQ=0x01 accepted, got %+v err=%v", dec, err)
	}
}

func TestEndToEndTCPFullWorkflowAndFields(t *testing.T) {
	port := freeTCPPort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = TransportTCP
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("server start failed: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = TransportTCP
	ccfg.RequestTimeoutMs = 1500
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client start failed: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// 1. Link Init -> ASDU 5 identification
	if err := cli.InitLink(); err != nil {
		t.Fatalf("InitLink failed: %v", err)
	}
	snap := cli.SnapshotMap()
	ident, ok := snap["identification"].(map[string]any)
	if !ok || ident["vendor"] != "PROTOSIM" || ident["col"] != uint8(COLWithGeneric) {
		t.Fatalf("unexpected ASDU 5 ident: %+v", ident)
	}

	// 2. Reset FCB (FC=7)
	if err := cli.ResetFCB(); err != nil {
		t.Fatalf("ResetFCB failed: %v", err)
	}
	_, _ = cli.DrainClass1(4)

	// 3. FCB duplicate retry test via raw frame on server directly
	testFrame := EncodeFixedFrame(MakeCtrlPrimary(true, true, FCRequestClass2), 1)
	r1 := srv.handlePrimaryFrame(mustDecode(t, testFrame), false, nil)
	r2 := srv.handlePrimaryFrame(mustDecode(t, testFrame), false, nil)
	if !bytes.Equal(r1, r2) {
		t.Fatalf("FCB duplicate retry must return cached response:\n  r1=% X\n  r2=% X", r1, r2)
	}

	// 4. Time sync (addressed + broadcast)
	if err := cli.ClockSync(false); err != nil {
		t.Fatalf("ClockSync addressed failed: %v", err)
	}
	if err := cli.ClockSync(true); err != nil {
		t.Fatalf("ClockSync broadcast failed: %v", err)
	}

	// 5. General Interrogation (ASDU 7 -> ASDU 1/2 -> ASDU 8 -> ASDU 23)
	n, err := cli.GeneralInterrogation(1)
	if err != nil || n < 5 {
		t.Fatalf("GI failed: n=%d err=%v", n, err)
	}

	// 6. Class 2 Measurands (ASDU 3 and ASDU 9)
	if _, err := cli.PollClass2(); err != nil {
		t.Fatalf("PollClass2 #1 failed: %v", err)
	}
	if _, err := cli.PollClass2(); err != nil {
		t.Fatalf("PollClass2 #2 failed: %v", err)
	}
	snap = cli.SnapshotMap()
	meas := snap["measurands"].([]ClientMeasRecord)
	if len(meas) < 9 {
		t.Fatalf("expected ASDU 3+9 measurands, got %d", len(meas))
	}

	// 7. General Command (ASDU 20 valid + invalid)
	if _, err := cli.GeneralCommand(FunDistance, InfAutoRecloser, DPIOff); err != nil {
		t.Fatalf("GeneralCommand valid failed: %v", err)
	}
	if _, err := cli.GeneralCommand(FunDistance, InfAutoRecloser, 3); err == nil {
		t.Fatal("expected invalid DCO=3 rejected")
	}

	// 8. Generic services (headings 240, group 241, directory 243/ASDU 11, entry 244, write 250/249, read-only reject)
	for _, inf := range []uint8{InfReadHeadings, InfReadGroup, InfReadDirectory, InfReadEntry, InfGenericGI} {
		cnt, err := cli.GenericRead(inf, 1, 1, KODActualValue)
		if err != nil || cnt == 0 {
			t.Fatalf("GenericRead INF=%d failed: cnt=%d err=%v", inf, cnt, err)
		}
	}
	if _, err := cli.GenericWrite(InfWriteExecute, 1, 1, "float32", "18.25", false); err != nil {
		t.Fatalf("GenericWrite execute failed: %v", err)
	}
	if _, err := cli.GenericWrite(InfWriteConfirm, 1, 3, "uint16", "950", true); err != nil {
		t.Fatalf("GenericWrite confirm failed: %v", err)
	}
	if _, err := cli.GenericWrite(InfWriteExecute, 2, 1, "ascii", "HACKED", false); err == nil {
		t.Fatal("expected read-only generic entry write rejected")
	}

	// 9. Manual protection trip SOE -> ACD=1 -> DrainClass1
	srv.TriggerEvent(FunDistance, InfGeneralTrip, DPIOn, 45, 1, true)
	stFr, err := cli.RequestLinkStatus()
	if err != nil || !stFr.FCBOrACD {
		t.Fatalf("expected ACD=1 after spontaneous trip SOE, got %+v err=%v", stFr, err)
	}
	drained, err := cli.DrainClass1(4)
	if err != nil || drained < 1 {
		t.Fatalf("expected drained >=1 after SOE, got %d err=%v", drained, err)
	}

	// 10. Disturbance list (ASDU 23) + full oscillography download (ASDU 24..31)
	dlist, err := cli.FetchDisturbanceList()
	if err != nil || len(dlist) != 1 || dlist[0].FAN != 1 {
		t.Fatalf("FetchDisturbanceList failed: %+v err=%v", dlist, err)
	}
	dl, err := cli.DownloadDisturbance(FunDistance, 1)
	if err != nil || !dl.OK {
		t.Fatalf("DownloadDisturbance failed: ok=%v err=%v", dl.OK, err)
	}
	want := DefaultDisturbances()[0]
	if len(dl.Channels) != len(want.Channels) || len(dl.Tags) != len(want.Tags) {
		t.Fatalf("disturbance shape mismatch: got %d ch / %d tags, want %d ch / %d tags", len(dl.Channels), len(dl.Tags), len(want.Channels), len(want.Tags))
	}
	for i := range want.Channels {
		if len(dl.Channels[i].Values) != len(want.Channels[i].Values) {
			t.Fatalf("channel %d sample count mismatch", i)
		}
		for j := range want.Channels[i].Values {
			if dl.Channels[i].Values[j] != want.Channels[i].Values[j] {
				t.Fatalf("channel %d sample %d mismatch: got %d want %d", i, j, dl.Channels[i].Values[j], want.Channels[i].Values[j])
			}
		}
	}

	// 11. Fields & JSON serialization checks (ensure no []byte anywhere)
	snapJSON, err := json.Marshal(cli.SnapshotMap())
	if err != nil {
		t.Fatal(err)
	}
	srvJSON, err := json.Marshal(srv.SnapshotMap())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapJSON) == 0 || len(srvJSON) == 0 {
		t.Fatal("empty snapshot JSON")
	}
	assertAllTXRXFields(t, "iec103-server", sh.snapshotLogs())
	assertAllTXRXFields(t, "iec103-client", ch.snapshotLogs())
}

func mustDecode(t *testing.T, raw []byte) FT12Frame {
	t.Helper()
	f, err := DecodeFT12Frame(raw)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

type pipeConn struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeConn) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeConn) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeConn) Close() error                { _ = p.r.Close(); return p.w.Close() }

func TestSerialModeOverMockPipe(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srvPort := &pipeConn{r: c2sR, w: s2cW}
	cliPort := &pipeConn{r: s2cR, w: c2sW}

	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	srv.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvPort, nil }
	scfg := DefaultServerConfig()
	scfg.Transport = TransportSerial
	scfg.PortName = "COM_TEST"
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	cli.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliPort, nil }
	ccfg := DefaultClientConfig()
	ccfg.Transport = TransportSerial
	ccfg.PortName = "COM_TEST"
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	if err := cli.InitLink(); err != nil {
		t.Fatalf("serial InitLink failed: %v", err)
	}
	if _, err := cli.GeneralInterrogation(2); err != nil {
		t.Fatalf("serial GI failed: %v", err)
	}
	assertAllTXRXFields(t, "iec103-serial-server", sh.snapshotLogs())
	assertAllTXRXFields(t, "iec103-serial-client", ch.snapshotLogs())
}

func TestFaultInjectionAndPromptStopAndReconnect(t *testing.T) {
	port := freeTCPPort(t)
	sh1 := &testHost{dir: t.TempDir()}
	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = TransportTCP
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "f-drop", Enabled: true, Op: "FC9", Action: core.FaultDrop, Remaining: 1},
		{ID: "f-cs", Enabled: true, Op: "FC11", Action: core.FaultCorruptChecksum, Remaining: 1},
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

	// Fault 1: FC=9 dropped once
	if _, err := cli.RequestLinkStatus(); err == nil {
		t.Fatal("expected FC=9 dropped by fault rule")
	}
	// Fault 2: next FC=9 succeeds
	if _, err := cli.RequestLinkStatus(); err != nil {
		t.Fatalf("expected second FC=9 OK, got %v", err)
	}
	// Fault 3: FC=11 checksum corrupted once -> client times out after discarding bad CS frame
	if _, err := cli.PollClass2(); err == nil {
		t.Fatal("expected corrupted FC=11 to fail")
	}

	// Stop server promptly (<2s) while client TCP connection is open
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

	// Client must detect idle disconnect automatically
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

	// Restart server on same port and verify automatic reconnect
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
}

func TestBilingualLabels(t *testing.T) {
	orig := core.GetLanguage()
	defer core.SetLanguage(orig)

	fixed := EncodeFixedFrame(MakeCtrlPrimary(false, false, FCResetRemoteLink), 1)

	core.SetLanguage(core.LangZhCN)
	zhSum, _, zhFields, _ := DescribeFT12Frame(fixed)
	zhType := TypeName(TypeTimeTagged)

	core.SetLanguage(core.LangEnUS)
	enSum, _, enFields, _ := DescribeFT12Frame(fixed)
	enType := TypeName(TypeTimeTagged)

	if zhSum == enSum || zhType == enType || len(zhFields) == 0 || len(enFields) == 0 {
		t.Fatalf("expected distinct bilingual output: zh=%q/%q en=%q/%q", zhSum, zhType, enSum, enType)
	}
	if !strings.Contains(enSum, "Reset CU") || !strings.Contains(enType, "Time-tagged") {
		t.Fatalf("unexpected English text: %q / %q", enSum, enType)
	}
	if !strings.Contains(fmt.Sprintf("%s", zhSum), "复位") {
		t.Fatalf("unexpected Chinese text: %q", zhSum)
	}
}
