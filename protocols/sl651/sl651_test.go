package sl651

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *testHost) Log(l core.FrameLog)    { h.mu.Lock(); h.logs = append(h.logs, l); h.mu.Unlock() }
func (h *testHost) Emit(string, any)       {}
func (h *testHost) NotifyStopped(string)   {}
func (h *testHost) ConfigDir() string      { return h.dir }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.FrameLog(nil), h.logs...)
}

func assertTXRXFieldsAndRedacted(t *testing.T, label string, logs []core.FrameLog, secretHex string) {
	t.Helper()
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s empty Fields", label, i, l.Direction)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] empty Name", label, i, j)
			}
			if secretHex != "" && strings.Contains(strings.ToUpper(strings.ReplaceAll(f.Value, " ", "")), secretHex) {
				t.Errorf("%s log[%d] field[%d] leaked password in Value: %q", label, i, j, f.Value)
			}
			if secretHex != "" && strings.Contains(strings.ToUpper(strings.ReplaceAll(f.Raw, " ", "")), secretHex) {
				t.Errorf("%s log[%d] field[%d] leaked password in Raw: %q", label, i, j, f.Raw)
			}
		}
		if secretHex != "" && strings.Contains(strings.ToUpper(strings.ReplaceAll(l.RawHex, " ", "")), secretHex) {
			t.Errorf("%s log[%d] leaked password in RawHex: %q", label, i, l.RawHex)
		}
	}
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

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestSL651CodecVectorsAndRedaction(t *testing.T) {
	// Official heartbeat vector with CRC16-Modbus BE = 6B CA
	raw, err := core.ParseHexString("7E 7E 01 00 12 34 56 78 12 34 2F 00 08 02 00 03 59 10 11 15 51 11 03 6B CA")
	if err != nil {
		t.Fatal(err)
	}
	f, err := DecodeFrame(raw)
	if err != nil {
		t.Fatalf("official heartbeat vector failed: %v", err)
	}
	if !f.CRCValid || f.FC != FCHeartbeat || f.Center != 1 || f.Station != "0012345678" || f.Password != 0x1234 {
		t.Fatalf("unexpected vector frame: %+v", f)
	}
	red := redactRawHex(raw)
	if strings.Contains(strings.ReplaceAll(red, " ", ""), "1234") {
		// Note: station also contains 12 34! Check specifically bytes 8..9 are "** **".
		parts := strings.Split(red, " ")
		if parts[8] != "**" || parts[9] != "**" {
			t.Fatalf("password bytes not redacted: %s", red)
		}
	}

	// ETB frame decode
	etb := EncodeFrameEx(1, "0012345678", 0xABCD, FCTimed, false, CtrlSTX, CtrlETB, []byte{0, 1, 20, 1, 1, 0, 0, 0})
	fe, err := DecodeFrame(etb)
	if err != nil || fe.EndCtrl != CtrlETB {
		t.Fatalf("ETB frame decode failed: err=%v frame=%+v", err, fe)
	}

	// Bad CRC
	badCRC := append([]byte(nil), raw...)
	badCRC[len(badCRC)-1] ^= 0xFF
	if _, err := DecodeFrame(badCRC); err == nil {
		t.Fatal("expected CRC error")
	}

	// Length mismatch
	badLen := append([]byte(nil), raw...)
	badLen[12] = 0x09
	if _, err := DecodeFrame(badLen); err == nil {
		t.Fatal("expected length mismatch error")
	}

	// Negative value encoding per SL 651-2014 §6.6.3.3 a)
	negElem := encodeSL651Element(0x39, -12.345, 4, 3)
	if negElem[0] != 0x39 || negElem[1] != 0x2B || negElem[2] != 0xFF {
		t.Fatalf("unexpected negative waterLevel element: %X", negElem)
	}
	got, ok := decodeSL651BCD(negElem[2:], 3)
	if !ok || got != -12.345 {
		t.Fatalf("negative decode got (%v,%v) want (-12.345,true)", got, ok)
	}

	// Noise resync in ReadFrameTCP
	stream := append([]byte{0x00, 0x7E, 0x01, 0xAA}, raw...)
	read, err := ReadFrameTCP(bytes.NewReader(stream))
	if err != nil || !bytes.Equal(read, raw) {
		t.Fatalf("ReadFrameTCP resync failed: err=%v got=%X", err, read)
	}
}

func TestSL651FilteringDirectionAndE2E(t *testing.T) {
	// Use distinct password 0xCAFE so substring check cannot collide with station digits.
	const pwd uint16 = 0xCAFE
	sh, ch := &testHost{dir: t.TempDir()}, &testHost{}
	fac, _ := core.Lookup(ProtocolID)
	si, err := fac.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	srv := si.(*serverInstance).server
	port := freeTCPPort(t)
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.Transport, sc.Password, sc.WaterLevel = "127.0.0.1", port, "tcp", pwd, -2.345
	rawSC, _ := json.Marshal(sc)
	if err := si.Start(rawSC); err != nil {
		t.Fatal(err)
	}

	// Mismatch center / station / password -> ignored (nil reply)
	if rsp := srv.handleRaw(EncodeFrame(2, sc.Station, pwd, FCHeartbeat, false, []byte{0, 1, 20, 1, 1, 0, 0, 0}), "p"); rsp != nil {
		t.Fatal("center mismatch must not reply")
	}
	if rsp := srv.handleRaw(EncodeFrame(1, "0099999999", pwd, FCHeartbeat, false, []byte{0, 1, 20, 1, 1, 0, 0, 0}), "p"); rsp != nil {
		t.Fatal("station mismatch must not reply")
	}
	if rsp := srv.handleRaw(EncodeFrame(1, sc.Station, 0xBEEF, FCHeartbeat, false, []byte{0, 1, 20, 1, 1, 0, 0, 0}), "p"); rsp != nil {
		t.Fatal("password mismatch must not reply")
	}

	// TCP E2E + FC=0x37 direction (true -> false) + F1F1/F0F0 + negative waterLevel
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host, cc.Port, cc.Transport, cc.Password = "127.0.0.1", port, "tcp", pwd
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(cc); err == nil {
		t.Fatal("expected double-start error")
	}
	res, err := cli.SendFC(FCReadRT)
	if err != nil {
		t.Fatalf("TCP FC=0x37 failed: %v", err)
	}
	if !strings.Contains(res["summary"].(string), "上行") {
		t.Fatalf("FC=0x37 reply should be uplink (Downlink=false), got %s", res["summary"])
	}
	if _, err := cli.SendFC(FCHeartbeat); err != nil {
		t.Fatalf("TCP FC=0x2F failed: %v", err)
	}
	if _, err := cli.SendFC(FCTimed); err != nil {
		t.Fatalf("TCP FC=0x32 failed: %v", err)
	}
	if strings.Contains(strings.ToUpper(res["reqHex"].(string)), "CA FE") || strings.Contains(strings.ToUpper(res["rspHex"].(string)), "CA FE") {
		t.Fatal("password leaked in SendFC return map")
	}

	// Stop server <= 2s while client open
	done := make(chan error, 1)
	go func() { done <- si.Stop() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("TCP server Stop hung > 2s")
	}
	_ = cli.Stop()

	// UDP E2E
	udpPort := freeUDPPort(t)
	sc.Transport, sc.Port = "udp", udpPort
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	cc.Transport, cc.Port = "udp", udpPort
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SendFC(FCReadRT); err != nil {
		t.Fatalf("UDP FC=0x37 failed: %v", err)
	}
	_ = cli.Stop()
	_ = srv.Stop()

	assertTXRXFieldsAndRedacted(t, "server", sh.snapshot(), "CAFE")
	assertTXRXFieldsAndRedacted(t, "client", ch.snapshot(), "CAFE")
}

type eventTestHost struct {
	testHost
	events []string
}

func (h *eventTestHost) Emit(ev string, _ any) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func (h *eventTestHost) eventCount(name string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, e := range h.events {
		if e == name {
			n++
		}
	}
	return n
}

func waitForCondition(t *testing.T, timeout time.Duration, fn func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for: %s", msg)
}

func sendRawTCPFrame(t *testing.T, conn net.Conn, tx []byte, timeout time.Duration) ([]byte, error) {
	t.Helper()
	if _, err := conn.Write(tx); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	return ReadFrameTCP(conn)
}

func TestSL651GovernanceAccessStatsAndDisconnect(t *testing.T) {
	const pwd uint16 = 0xCAFE
	sh := &eventTestHost{testHost: testHost{dir: t.TempDir()}}
	fac, _ := core.Lookup(ProtocolID)
	si, err := fac.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	srv := si.(*serverInstance).server
	port := freeTCPPort(t)
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.Transport, sc.Password = "127.0.0.1", port, "tcp", pwd
	sc.Governance.MaxConnections = 1
	sc.Governance.IPWhitelistEnabled = true
	sc.Governance.IPWhitelist = []string{"192.0.2.1"} // blocks 127.0.0.1

	rawSC, _ := json.Marshal(sc)
	if err := si.Start(rawSC); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = si.Stop() }()

	// 1) IP whitelist reject increments rejectedConns & logs SYS REJECT
	targetAddr := srv.ln.Addr().String()
	cBlocked, err := net.DialTimeout("tcp", targetAddr, time.Second)
	if err == nil {
		_ = cBlocked.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		var b [1]byte
		_, _ = cBlocked.Read(b[:])
		_ = cBlocked.Close()
	}
	waitForCondition(t, time.Second, func() bool {
		return srv.Stats()["rejectedConns"].(uint64) == 1
	}, "IP whitelist reject counter")

	// Allow 127.0.0.1 via save_governance (persisted to JSON)
	gov := sc.Governance
	gov.IPWhitelist = []string{"127.0.0.1"}
	gov.MaxConnections = 1
	rawGov, _ := json.Marshal(gov)
	snapAny, err := si.Invoke("save_governance", rawGov)
	if err != nil {
		t.Fatalf("save_governance failed: %v", err)
	}
	snap := snapAny.(map[string]any)
	if snap["listenAddr"].(string) == "" || snap["configPath"].(string) == "" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	var diskCfg ServerConfig
	if err := core.ReadJSONFile(snap["configPath"].(string), &diskCfg); err != nil {
		t.Fatalf("failed reading persisted config: %v", err)
	}
	if !diskCfg.Governance.IPWhitelistEnabled || len(diskCfg.Governance.IPWhitelist) != 1 || diskCfg.Governance.IPWhitelist[0] != "127.0.0.1" {
		t.Fatalf("governance not persisted: %+v", diskCfg.Governance)
	}

	// 2) maxConnections = 1 accepts first conn, rejects second
	c1, err := net.DialTimeout("tcp", targetAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	waitForCondition(t, time.Second, func() bool {
		return srv.Stats()["activeConns"].(int) == 1
	}, "first TCP conn registered")

	c2, err := net.DialTimeout("tcp", targetAddr, time.Second)
	if err == nil {
		_ = c2.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		var b [1]byte
		_, _ = c2.Read(b[:])
		_ = c2.Close()
	}
	waitForCondition(t, time.Second, func() bool {
		return srv.Stats()["rejectedConns"].(uint64) == 2
	}, "maxConnections reject counter")

	// Send valid frame on c1 -> identity becomes 站号=<station>
	hb := EncodeFrame(1, sc.Station, pwd, FCHeartbeat, false, []byte{0, 1, 20, 1, 1, 0, 0, 0})
	if _, err := sendRawTCPFrame(t, c1, hb, time.Second); err != nil {
		t.Fatalf("c1 heartbeat failed: %v", err)
	}
	// Send bad CRC + mismatch frames to increment crcErrors & addrMismatch
	badCRC := append([]byte(nil), hb...)
	badCRC[len(badCRC)-1] ^= 0xFF
	_, _ = c1.Write(badCRC)
	badAddr := EncodeFrame(2, sc.Station, pwd, FCHeartbeat, false, []byte{0, 2, 20, 1, 1, 0, 0, 0})
	_, _ = c1.Write(badAddr)
	waitForCondition(t, time.Second, func() bool {
		st := srv.Stats()
		return st["crcErrors"].(uint64) == 1 && st["addrMismatch"].(uint64) == 1 && st["droppedFrames"].(uint64) == 1
	}, "crcErrors and addrMismatch counters")

	_, conns := srv.statsAndConns()
	if len(conns) != 1 || conns[0].Identity != "站号="+sc.Station {
		t.Fatalf("expected tracked conn with station identity, got %+v", conns)
	}

	// 3) disconnect_conn missing returns error; existing closes c1
	if _, err := si.Invoke("disconnect_conn", json.RawMessage(`{"id":"missing-conn"}`)); err == nil {
		t.Fatal("expected error for missing disconnect_conn id")
	}
	if _, err := si.Invoke("disconnect_conn", json.RawMessage(`{"id":"`+conns[0].ID+`"}`)); err != nil {
		t.Fatalf("disconnect_conn failed: %v", err)
	}
	waitForCondition(t, time.Second, func() bool {
		return srv.Stats()["activeConns"].(int) == 0
	}, "disconnected conn removed")

	// 4) reset_stats zeroes counters including addrMismatch & crcErrors
	resetAny, err := si.Invoke("reset_stats", nil)
	if err != nil {
		t.Fatalf("reset_stats failed: %v", err)
	}
	rst := resetAny.(map[string]any)["stats"].(map[string]any)
	for _, k := range []string{"totalRx", "totalTx", "totalErrors", "droppedFrames", "rejectedConns", "faultHits", "addrMismatch", "crcErrors"} {
		if rst[k].(uint64) != 0 {
			t.Fatalf("expected %s == 0 after reset_stats, got %v", k, rst[k])
		}
	}

	// Check SYS REJECT log present and no password leak
	foundReject := false
	for _, l := range sh.snapshot() {
		if l.Direction == core.DirSYS && l.FC == "REJECT" && l.IsError {
			foundReject = true
			break
		}
	}
	if !foundReject {
		t.Fatal("expected SYS REJECT error log")
	}
	assertTXRXFieldsAndRedacted(t, "gov-tcp", sh.snapshot(), "CAFE")
}

func TestSL651FaultInjectionDisabledOpsAndRedaction(t *testing.T) {
	const pwd uint16 = 0xCAFE
	sh := &eventTestHost{testHost: testHost{dir: t.TempDir()}}
	srv := NewServer(sh)
	port := freeTCPPort(t)
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.Transport, sc.Password = "127.0.0.1", port, "tcp", pwd
	sc.Governance.DisabledOps = []string{"0x30"}
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	// Harden check: 9-byte truncated frame must redact password high byte (index 8)
	short9 := []byte{0x7E, 0x7E, 0x01, 0x00, 0x12, 0x34, 0x56, 0x78, 0xCA}
	if red := redactRawHex(short9); strings.Contains(red, "CA") {
		t.Fatalf("byte 8 leaked in 9-byte redactRawHex: %s", red)
	}

	targetAddr := srv.ln.Addr().String()
	dial := func() net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", targetAddr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	mkFrame := func(fc byte, downlink bool) []byte {
		return EncodeFrame(1, sc.Station, pwd, fc, downlink, []byte{0, 1, 20, 1, 1, 0, 0, 0})
	}
	setFault := func(rule core.FaultRule) {
		g := srv.gov.GetConfig()
		g.FaultRules = []core.FaultRule{rule}
		srv.gov.SetConfig(g)
	}

	// 1) disabledOps drops 0x30
	c := dial()
	defer c.Close()
	if _, err := sendRawTCPFrame(t, c, mkFrame(FCTest, false), 250*time.Millisecond); err == nil {
		t.Fatal("disabled op 0x30 must not reply")
	}
	if srv.Stats()["droppedFrames"].(uint64) != 1 {
		t.Fatalf("expected droppedFrames=1 after disabledOp, got %v", srv.Stats()["droppedFrames"])
	}

	// 2) drop with remaining=1 -> first drops, second succeeds
	setFault(core.FaultRule{ID: "r-drop", Enabled: true, Op: "0x2F", Target: sc.Station, Action: core.FaultDrop, Remaining: 1})
	if _, err := sendRawTCPFrame(t, c, mkFrame(FCHeartbeat, false), 250*time.Millisecond); err == nil {
		t.Fatal("drop fault should suppress first reply")
	}
	if rsp, err := sendRawTCPFrame(t, c, mkFrame(FCHeartbeat, false), time.Second); err != nil {
		t.Fatalf("second frame after remaining=1 drop should succeed: %v", err)
	} else if _, derr := DecodeFrame(rsp); derr != nil {
		t.Fatalf("second frame invalid: %v", derr)
	}
	if srv.GetConfig().Governance.FaultRules[0].Enabled {
		t.Fatal("expected remaining=1 rule to auto-disable")
	}

	// 3) corrupt_checksum flips last 2 CRC bytes
	setFault(core.FaultRule{ID: "r-crc", Enabled: true, Op: "0x2F", Target: "*", Action: core.FaultCorruptChecksum})
	rspCRC, err := sendRawTCPFrame(t, c, mkFrame(FCHeartbeat, false), time.Second)
	if err != nil {
		t.Fatalf("corrupt_checksum read failed: %v", err)
	}
	if f, derr := DecodeFrame(rspCRC); derr == nil || f.CRCValid {
		t.Fatalf("expected invalid CRC frame, got err=%v frame=%+v", derr, f)
	}

	// 4) truncate sends half-length raw frame
	setFault(core.FaultRule{ID: "r-trunc", Enabled: true, Op: "0x2F", Target: "*", Action: core.FaultTruncate})
	if _, err := c.Write(mkFrame(FCHeartbeat, false)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 128)
	n, err := c.Read(buf)
	if err != nil || n != 12 {
		t.Fatalf("expected 12-byte truncated heartbeat reply (25/2), got n=%d err=%v", n, err)
	}
	// Reset connection because stream has partial frame framing
	_ = c.Close()

	// 5) error_code: EOT (0x04), ESC (0x1B), NAK (0x15)
	c2 := dial()
	defer c2.Close()
	for _, tc := range []struct {
		code      string
		wantCtrl  byte
		wantExtra byte
		hasExtra  bool
	}{
		{"0x04", CtrlEOT, 0, false},
		{"0x1B", CtrlESC, 0, false},
		{"0x15", CtrlEOT, 0x15, true},
	} {
		setFault(core.FaultRule{ID: "r-err", Enabled: true, Op: "0x37", Target: "*", Action: core.FaultErrorCode, ErrorCode: tc.code})
		rsp, err := sendRawTCPFrame(t, c2, mkFrame(FCReadRT, true), time.Second)
		if err != nil {
			t.Fatalf("error_code %s failed: %v", tc.code, err)
		}
		f, derr := DecodeFrame(rsp)
		if derr != nil {
			t.Fatalf("error_code %s decode failed: %v", tc.code, derr)
		}
		if f.EndCtrl != tc.wantCtrl {
			t.Fatalf("error_code %s endCtrl=0x%02X want 0x%02X", tc.code, f.EndCtrl, tc.wantCtrl)
		}
		if tc.hasExtra && (len(f.Body) != 9 || f.Body[8] != tc.wantExtra) {
			t.Fatalf("error_code %s body=%X want extra 0x%02X", tc.code, f.Body, tc.wantExtra)
		}
	}

	// 5b) delay fault adds delay and still returns valid frame
	setFault(core.FaultRule{ID: "r-delay", Enabled: true, Op: "0x2F", Target: "*", Action: core.FaultDelay, DelayMs: 80})
	t0 := time.Now()
	if rsp, err := sendRawTCPFrame(t, c2, mkFrame(FCHeartbeat, false), time.Second); err != nil {
		t.Fatalf("delay fault failed: %v", err)
	} else if _, derr := DecodeFrame(rsp); derr != nil {
		t.Fatalf("delay fault response invalid: %v", derr)
	}
	if elapsed := time.Since(t0); elapsed < 60*time.Millisecond {
		t.Fatalf("expected delay fault >=60ms, got %v", elapsed)
	}

	// 6) disconnect closes TCP connection without reply
	setFault(core.FaultRule{ID: "r-disc", Enabled: true, Op: "0x2F", Target: "*", Action: core.FaultDisconnect})
	if _, err := c2.Write(mkFrame(FCHeartbeat, false)); err != nil {
		t.Fatal(err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if n, err := c2.Read(one[:]); n != 0 || err == nil {
		t.Fatalf("expected connection closed on disconnect fault, got n=%d err=%v", n, err)
	}

	assertTXRXFieldsAndRedacted(t, "fault-tcp", sh.snapshot(), "CAFE")
}

func TestSL651UDPPeerTrackingAndAutoSim(t *testing.T) {
	const pwd uint16 = 0xCAFE
	sh := &eventTestHost{testHost: testHost{dir: t.TempDir()}}
	srv := NewServer(sh)
	port := freeUDPPort(t)
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.Transport, sc.Password, sc.WaterLevel = "127.0.0.1", port, "udp", pwd, 5.0
	sc.Governance.SimRules = []core.SimRule{
		{ID: "sim-wl", Enabled: true, Target: "waterLevel", Mode: "toggle", Min: 10.0, Max: 20.0, Step: 1, IntervalMs: 200},
	}
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	// Wait for auto-simulation to move waterLevel to 20.0 (toggle from 5.0 < 15.0)
	waitForCondition(t, 2*time.Second, func() bool {
		return srv.GetConfig().WaterLevel == 20.0
	}, "auto-sim waterLevel update to 20.0")

	if sh.eventCount("sl651:data") == 0 {
		t.Fatal("expected sl651:data event from simLoop")
	}

	// Send UDP FC=0x37 query and verify peer tracking + simulated telemetry
	uc, err := net.Dial("udp", srv.pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	req := EncodeFrame(1, sc.Station, pwd, FCReadRT, true, []byte{0, 1, 20, 1, 1, 0, 0, 0})
	if _, err := uc.Write(req); err != nil {
		t.Fatal(err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4096)
	n, err := uc.Read(buf)
	if err != nil {
		t.Fatalf("UDP read failed: %v", err)
	}
	rsp := buf[:n]
	f, err := DecodeFrame(rsp)
	if err != nil || f.FC != FCReadRT || f.Downlink {
		t.Fatalf("unexpected UDP FC=0x37 reply: err=%v frame=%+v", err, f)
	}
	// Check peer tracked with station identity and rx/tx counts
	_, peers := srv.statsAndConns()
	if len(peers) != 1 || peers[0].Identity != "站号="+sc.Station || peers[0].RxFrames != 1 || peers[0].TxFrames != 1 {
		t.Fatalf("unexpected UDP peer tracking: %+v", peers)
	}

	// Verify simulated waterLevel (10.0 or 20.0) encoded in response description
	sum, fields, isErr := DescribeFrame(rsp)
	if isErr {
		t.Fatalf("unexpected error in simulated FC=0x37 reply: %s", sum)
	}
	foundWL := false
	for _, fd := range fields {
		if strings.Contains(fd.Name, "0x39") && (strings.Contains(fd.Value, "10.000") || strings.Contains(fd.Value, "20.000")) {
			foundWL = true
			break
		}
	}
	if !foundWL {
		t.Fatalf("expected simulated waterLevel (10.000 or 20.000) in fields: %+v", fields)
	}

	assertTXRXFieldsAndRedacted(t, "udp-sim", sh.snapshot(), "CAFE")
}
