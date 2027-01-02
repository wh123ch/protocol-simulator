package dali2

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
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

// pipePair creates a bidirectional virtual serial stream for testing without COM ports.
type pipeEnd struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeEnd) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeEnd) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeEnd) Close() error {
	_ = p.r.Close()
	return p.w.Close()
}

func newVirtualSerialPair() (a, b io.ReadWriteCloser) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &pipeEnd{r: r1, w: w2}, &pipeEnd{r: r2, w: w1}
}

func TestFrameCodecs16And24And8Bit(t *testing.T) {
	// 16-bit DAPC short 3 -> 200
	f16, err := EncodeDAPC("short", 3, 200)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f16.Data, []byte{0x06, 0xC8}) {
		t.Fatalf("unexpected DAPC bytes: % X", f16.Data)
	}
	d16 := DecodeGear16(f16.Data[0], f16.Data[1])
	if !d16.IsDAPC || d16.AddrKind != GearAddrShort || d16.AddrValue != 3 || d16.DataByte != 200 {
		t.Fatalf("unexpected DAPC decode: %+v", d16)
	}

	// 16-bit group command GOTO_SCENE(2) on group 5
	fg, err := EncodeGearCmd("group", 5, CmdGoToSceneBase+2)
	if err != nil {
		t.Fatal(err)
	}
	dg := DecodeGear16(fg.Data[0], fg.Data[1])
	if dg.AddrKind != GearAddrGroup || dg.AddrValue != 5 || dg.OpName != "GOTO_SCENE(2)" || dg.SendTwice {
		t.Fatalf("unexpected group cmd decode: %+v", dg)
	}

	// 16-bit broadcast RESET (sendTwice=true)
	fr, err := EncodeGearCmd("broadcast", 0, CmdReset)
	if err != nil {
		t.Fatal(err)
	}
	dr := DecodeGear16(fr.Data[0], fr.Data[1])
	if dr.AddrKind != GearAddrBroadcast || !dr.SendTwice || dr.FC != "RESET" {
		t.Fatalf("unexpected broadcast reset decode: %+v", dr)
	}

	// Special commands: INITIALISE / COMPARE / DTR0 / SEARCHADDRH
	fsp := EncodeSpecialCmd(SpecialInitialise, 0xFF)
	dsp := DecodeGear16(fsp.Data[0], fsp.Data[1])
	if !dsp.IsSpecial || !dsp.SendTwice || dsp.FC != "INITIALISE" {
		t.Fatalf("unexpected special decode: %+v", dsp)
	}
	fcm := EncodeSpecialCmd(SpecialCompare, 0x00)
	dcm := DecodeGear16(fcm.Data[0], fcm.Data[1])
	if !dcm.IsSpecial || !dcm.IsQuery || dcm.FC != "COMPARE" {
		t.Fatalf("unexpected compare decode: %+v", dcm)
	}

	// 24-bit Part 103 command: device short 0, instance 0xFE, QueryDeviceStatus (0x30)
	f24, err := EncodeDeviceCmd("short", 0, DevInstDevice, DevCmdQueryDeviceStatus)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f24.Data, []byte{0x01, 0xFE, 0x30}) {
		t.Fatalf("unexpected 24-bit bytes: % X", f24.Data)
	}
	d24 := DecodeDevice24(f24.Data[0], f24.Data[1], f24.Data[2])
	if !d24.IsCommand || !d24.IsQuery || d24.AddrValue != 0 || d24.FC != "P103_Q_STATUS" {
		t.Fatalf("unexpected 24-bit decode: %+v", d24)
	}

	// 8-bit backward / silence / collision TCP round-trip
	for _, frCase := range []Frame{NewSilenceFrame(), NewBackwardFrame(0xA5), NewCollisionFrame(), f16, f24} {
		raw, err := EncodeTCPFrame(frCase)
		if err != nil {
			t.Fatalf("encode tcp %+v: %v", frCase, err)
		}
		got, err := DecodeTCPFrame(raw)
		if err != nil {
			t.Fatalf("decode tcp % X: %v", raw, err)
		}
		if got.Bits != frCase.Bits || !bytes.Equal(got.Data, frCase.Data) {
			t.Fatalf("roundtrip mismatch: want %+v got %+v", frCase, got)
		}
		fields := DescribeFrameFields(got, CmdQueryStatus, nil)
		if len(fields) == 0 {
			t.Fatalf("empty fields for %+v", got)
		}
	}

	// Serial ASCII HEX line round-trip
	for _, frCase := range []Frame{NewSilenceFrame(), NewBackwardFrame(0xFF), NewCollisionFrame(), f16, f24} {
		line, err := EncodeSerialLine(frCase)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeSerialLine(string(line))
		if err != nil {
			t.Fatalf("serial decode %q: %v", string(line), err)
		}
		if got.Bits != frCase.Bits || !bytes.Equal(got.Data, frCase.Data) {
			t.Fatalf("serial mismatch: want %+v got %+v", frCase, got)
		}
	}
}

func TestTCPStreamCoalescingFragmentationAndNoiseResync(t *testing.T) {
	f1, _ := EncodeTCPFrame(NewForward16Frame(0xFE, 0x05))
	f2, _ := EncodeTCPFrame(NewForward24Frame(0x01, 0xFE, 0x30))
	f3, _ := EncodeTCPFrame(NewBackwardFrame(0xFF))
	f4, _ := EncodeTCPFrame(NewSilenceFrame())
	bad := append([]byte(nil), f1...)
	bad[len(bad)-1] ^= 0xFF // corrupt XOR

	// Prepend noise including false sync byte 0xAA followed by invalid bits 0x77.
	var stream []byte
	stream = append(stream, 0x11, 0x22, 0xAA, 0x77)
	stream = append(stream, f1...)
	stream = append(stream, bad...)
	stream = append(stream, f2...)
	stream = append(stream, 0x55)
	stream = append(stream, f3...)
	stream = append(stream, f4...)

	// Feed 1 byte at a time (worst-case fragmentation + coalescing).
	var buf []byte
	var got [][]byte
	var badCnt int
	for _, b := range stream {
		buf = append(buf, b)
		for len(buf) > 0 {
			raw, consumed, ferr, needMore := ExtractTCPFrame(buf)
			if needMore {
				break
			}
			buf = buf[consumed:]
			if len(raw) == 0 {
				continue
			}
			if ferr != nil {
				if errors.Is(ferr, ErrChecksum) {
					badCnt++
				}
				continue
			}
			got = append(got, raw)
		}
	}
	if badCnt != 1 {
		t.Fatalf("expected 1 checksum error, got %d", badCnt)
	}
	if len(got) != 4 {
		t.Fatalf("expected 4 valid frames, got %d", len(got))
	}
	if !bytes.Equal(got[0], f1) || !bytes.Equal(got[1], f2) || !bytes.Equal(got[2], f3) || !bytes.Equal(got[3], f4) {
		t.Fatal("extracted TCP frames mismatch")
	}
}

func TestServerSendTwiceRuleStrictAndLenient(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = freeTCPPort(t)
	scfg.StrictSendTwice = true
	scfg.SendTwiceWindowMs = 100
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = scfg.Port
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Pre-load DTR0 = 150, then send SET_MAX_LEVEL ONCE -> must NOT take effect.
	single := false
	if err := cli.SendGearCommand("short", 0, CmdSetMaxLevel, true, 150, &single); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	r, _, err := cli.QueryGear("short", 0, CmdQueryMaxLevel)
	if err != nil {
		t.Fatal(err)
	}
	if r.Data[0] != 254 {
		t.Fatalf("expected maxLevel unchanged at 254 after single frame, got %d", r.Data[0])
	}

	// Send SET_MAX_LEVEL once, wait > 120ms (outside 100ms window), send again -> still ignored.
	fSet, _ := EncodeGearCmd("short", 0, CmdSetMaxLevel)
	_ = cli.SendFrame(fSet, false)
	time.Sleep(130 * time.Millisecond)
	_ = cli.SendFrame(fSet, false)
	time.Sleep(30 * time.Millisecond)
	r, _, _ = cli.QueryGear("short", 0, CmdQueryMaxLevel)
	if r.Data[0] != 254 {
		t.Fatalf("expected maxLevel unchanged after expired send-twice window, got %d", r.Data[0])
	}

	// Send SET_MAX_LEVEL twice within 100ms -> MUST take effect!
	twice := true
	if err := cli.SendGearCommand("short", 0, CmdSetMaxLevel, false, 0, &twice); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	r, _, err = cli.QueryGear("short", 0, CmdQueryMaxLevel)
	if err != nil {
		t.Fatal(err)
	}
	if r.Data[0] != 150 {
		t.Fatalf("expected maxLevel updated to 150 after send-twice, got %d", r.Data[0])
	}
}

func TestE2ETCPGroupsScenesQueriesPart103AndCommissioning(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = freeTCPPort(t)
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = scfg.Port
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// 1. DAPC short 0 -> 123
	if err := cli.DirectArc("short", 0, 123); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	resp, _, err := cli.QueryGear("short", 0, CmdQueryActualLevel)
	if err != nil || len(resp.Data) != 1 || resp.Data[0] != 123 {
		t.Fatalf("expected level 123, got %+v err=%v", resp, err)
	}

	// 2. Group 0 (lum-0 & lum-1) -> DAPC 88
	if err := cli.DirectArc("group", 0, 88); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	r0, _, _ := cli.QueryGear("short", 0, CmdQueryActualLevel)
	r1, _, _ := cli.QueryGear("short", 1, CmdQueryActualLevel)
	if r0.Data[0] != 88 || r1.Data[0] != 88 {
		t.Fatalf("group 0 DAPC failed: r0=%v r1=%v", r0.Data, r1.Data)
	}

	// 3. Broadcast OFF -> lum-0..3 all 0
	if err := cli.SendGearCommand("broadcast", 0, CmdOff, false, 0, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	r2, _, _ := cli.QueryGear("short", 2, CmdQueryActualLevel)
	if r2.Data[0] != 0 {
		t.Fatalf("broadcast OFF failed: lum-2=%d", r2.Data[0])
	}

	// 4. Scene 1 on lum-2 (seeded to 80)
	if err := cli.SendGearCommand("short", 2, CmdGoToSceneBase+1, false, 0, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	r2, _, _ = cli.QueryGear("short", 2, CmdQueryActualLevel)
	if r2.Data[0] != 80 {
		t.Fatalf("scene 1 failed: lum-2=%d", r2.Data[0])
	}

	// 5. Query groups 0..7 on lum-3 (groups {1,2} -> mask 0x06)
	rg, _, err := cli.QueryGear("short", 3, CmdQueryGroups0To7)
	if err != nil || rg.Data[0] != 0x06 {
		t.Fatalf("expected groups mask 0x06, got %+v err=%v", rg, err)
	}

	// 6. Query missing address 30 -> silence (NO)
	rn, desc, err := cli.QueryGear("short", 30, CmdQueryControlGearPresent)
	if err != nil || !rn.IsSilence() {
		t.Fatalf("expected silence for addr 30, got %+v (%s) err=%v", rn, desc, err)
	}

	// 7. Broadcast QueryControlGearPresent -> collision (multi-YES)
	rc, _, err := cli.QueryGear("broadcast", 0, CmdQueryControlGearPresent)
	if err != nil || !rc.IsCollision() {
		t.Fatalf("expected multi-YES collision on broadcast present query, got %+v err=%v", rc, err)
	}

	// 8. Part 103 24-bit device query: NumberOfInstances (2)
	r24, _, err := cli.SendDevice24("short", 0, DevInstDevice, DevCmdQueryNumberOfInstances, true, nil)
	if err != nil || len(r24.Data) != 1 || r24.Data[0] != 2 {
		t.Fatalf("expected Part 103 instances=2, got %+v err=%v", r24, err)
	}

	// 9. Commissioning 24-bit binary search across all 4 luminaires -> reassign to 10..13
	comm, err := cli.Commission(false, true, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(comm) != 4 {
		t.Fatalf("expected 4 commissioned luminaires, got %d (%+v)", len(comm), comm)
	}
	for i, c := range comm {
		if c.NewShortAddr != 10+i {
			t.Fatalf("unexpected assigned addr[%d]: %+v", i, c)
		}
	}
	// Verify short addr 10 responds to presence query.
	rp, _, err := cli.QueryGear("short", 10, CmdQueryControlGearPresent)
	if err != nil || rp.IsSilence() || rp.Data[0] != DALIYes {
		t.Fatalf("expected newly commissioned short addr 10 present, got %+v err=%v", rp, err)
	}

	// Verify TX/RX Fields audit on both sides.
	assertAllTXRXFields(t, "dali2-tcp-server", sh.snapshotLogs())
	assertAllTXRXFields(t, "dali2-tcp-client", ch.snapshotLogs())
}

func TestVirtualSerialE2E(t *testing.T) {
	srvEnd, cliEnd := newVirtualSerialPair()
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	srv.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	scfg := DefaultServerConfig()
	scfg.Transport = TransportSerial
	scfg.PortName = "VIRTUAL0"
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	cli.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }
	ccfg := DefaultClientConfig()
	ccfg.Transport = TransportSerial
	ccfg.PortName = "VIRTUAL0"
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	if err := cli.DirectArc("short", 1, 177); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	r, _, err := cli.QueryGear("short", 1, CmdQueryActualLevel)
	if err != nil || len(r.Data) != 1 || r.Data[0] != 177 {
		t.Fatalf("serial query expected 177, got %+v err=%v", r, err)
	}
	rNo, _, err := cli.QueryGear("short", 20, CmdQueryControlGearPresent)
	if err != nil || !rNo.IsSilence() {
		t.Fatalf("serial missing addr expected silence, got %+v err=%v", rNo, err)
	}

	assertAllTXRXFields(t, "dali2-serial-server", sh.snapshotLogs())
	assertAllTXRXFields(t, "dali2-serial-client", ch.snapshotLogs())
}

func TestFaultInjectionAndPromptStopAndReconnect(t *testing.T) {
	port := freeTCPPort(t)
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "err-1", Enabled: true, Op: "QUERY_ACTUAL", Target: "0", Action: core.FaultErrorCode, ErrorCode: "0xEE", Remaining: 1},
		{ID: "corrupt-1", Enabled: true, Op: "QUERY_MAX", Target: "0", Action: core.FaultCorruptChecksum, Remaining: 1},
		{ID: "drop-1", Enabled: true, Op: "QUERY_MIN", Target: "0", Action: core.FaultDrop, Remaining: 1},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.RequestTimeoutMs = 250
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	// Fault 1: error_code 0xEE
	re, _, err := cli.QueryGear("short", 0, CmdQueryActualLevel)
	if err != nil || len(re.Data) != 1 || re.Data[0] != 0xEE {
		t.Fatalf("expected injected 0xEE, got %+v err=%v", re, err)
	}
	// Fault 2: corrupt_checksum -> ErrChecksum
	if _, _, err := cli.QueryGear("short", 0, CmdQueryMaxLevel); !errors.Is(err, ErrChecksum) {
		t.Fatalf("expected ErrChecksum on corrupt fault, got %v", err)
	}
	// Fault 3: drop -> timeout
	if _, _, err := cli.QueryGear("short", 0, CmdQueryMinLevel); err == nil {
		t.Fatal("expected timeout on dropped query")
	}

	// Stop server while client is idle -> must stop < 2s AND client must detect DISCONNECT.
	done := make(chan error, 1)
	go func() { done <- srv.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server Stop() hung (>2s)")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hasSys(ch.snapshotLogs(), "DISCONNECT", true) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !hasSys(ch.snapshotLogs(), "DISCONNECT", true) {
		t.Fatal("client did not emit DISCONNECT SYS log when idle server stopped")
	}

	// Restart server -> client auto-reconnects.
	sh2 := &testHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	scfg2 := DefaultServerConfig()
	scfg2.Host = "127.0.0.1"
	scfg2.Port = port
	if err := srv2.Start(scfg2); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hasSys(ch.snapshotLogs(), "RECONNECT", false) {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSys(ch.snapshotLogs(), "RECONNECT", false) {
		t.Fatal("client did not auto-reconnect after server restart")
	}

	// Confirm plugin registration & config persistence.
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("dali2 plugin not registered")
	}
	rawJSON, err := json.Marshal(f.Info())
	if err != nil || !strings.Contains(string(rawJSON), `"dali2"`) {
		t.Fatalf("unexpected plugin info: %s err=%v", string(rawJSON), err)
	}
}
