package pcworx

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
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

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func mustStopWithin(t *testing.T, label string, stopFn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- stopFn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s Stop() error: %v", label, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s Stop() exceeded 2s timeout!", label)
	}
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	tx, rx := 0, 0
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
			t.Fatalf("%s log[%d] %s fc=%q has EMPTY Fields (rawHex=%q)", label, i, l.Direction, l.FC, l.RawHex)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Fatalf("%s log[%d] %s fc=%q field[%d] has empty Name", label, i, l.Direction, l.FC, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func hasSysFC(logs []core.FrameLog, substr string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), substr) {
			return true
		}
	}
	return false
}

func hasSysOKReconnect(logs []core.FrameLog) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
			return true
		}
	}
	return false
}

// TestNSEExactBytes verifies byte-for-byte parity with Digital Bond Redpoint pcworx-info.nse.
func TestNSEExactBytes(t *testing.T) {
	// Line 74: bin.pack("H","0101001a0000000078800003000c494245544830314e305f4d00")
	wantInit1, err := hex.DecodeString("0101001a0000000078800003000c494245544830314e305f4d00")
	if err != nil {
		t.Fatal(err)
	}
	gotInit1 := EncodeInit1()
	if !bytes.Equal(gotInit1, wantInit1) {
		t.Fatalf("Init1 mismatch:\ngot:  %X\nwant: %X", gotInit1, wantInit1)
	}
	if len(gotInit1) != 26 || int(binary.BigEndian.Uint16(gotInit1[2:4])) != 26 {
		t.Fatalf("Init1 length field mismatch: len=%d field=%d", len(gotInit1), binary.BigEndian.Uint16(gotInit1[2:4]))
	}
	if name := ParseInit1ClientName(gotInit1); name != "IBETH01N0_M" {
		t.Fatalf("Init1 client name mismatch: got %q, want %q", name, "IBETH01N0_M")
	}

	// Line 97: bin.unpack("C", response, 18) -> 0-indexed offset 17
	const testSID byte = 0x2A
	init1Resp := EncodeInit1Response(0, testSID)
	if init1Resp[0] != 0x81 {
		t.Fatalf("Init1Resp marker mismatch: 0x%02X", init1Resp[0])
	}
	if len(init1Resp) < 18 || init1Resp[17] != testSID {
		t.Fatalf("Init1Resp sid offset 17 (Lua 18) mismatch: len=%d raw=%X", len(init1Resp), init1Resp)
	}
	sid, err := ParseInit1ResponseSID(init1Resp)
	if err != nil || sid != testSID {
		t.Fatalf("ParseInit1ResponseSID got (0x%02X, %v), want 0x%02X", sid, err, testSID)
	}

	// Line 98: bin.pack("HCH","0105001600010000788000", sid, "00000006000402950000")
	wantInit2, err := hex.DecodeString("01050016000100007880002a00000006000402950000")
	if err != nil {
		t.Fatal(err)
	}
	gotInit2 := EncodeInit2(testSID)
	if !bytes.Equal(gotInit2, wantInit2) {
		t.Fatalf("Init2 mismatch:\ngot:  %X\nwant: %X", gotInit2, wantInit2)
	}
	if len(gotInit2) != 22 || int(binary.BigEndian.Uint16(gotInit2[2:4])) != 22 {
		t.Fatalf("Init2 length field mismatch: len=%d field=%d", len(gotInit2), binary.BigEndian.Uint16(gotInit2[2:4]))
	}

	// Line 106: bin.pack("HCH","0106000e00020000000000", sid, "0400")
	wantInfoReq, err := hex.DecodeString("0106000e000200000000002a0400")
	if err != nil {
		t.Fatal(err)
	}
	gotInfoReq := EncodeInfoRequest(testSID)
	if !bytes.Equal(gotInfoReq, wantInfoReq) {
		t.Fatalf("InfoRequest mismatch:\ngot:  %X\nwant: %X", gotInfoReq, wantInfoReq)
	}
	if len(gotInfoReq) != 14 || int(binary.BigEndian.Uint16(gotInfoReq[2:4])) != 14 {
		t.Fatalf("InfoRequest length field mismatch: len=%d field=%d", len(gotInfoReq), binary.BigEndian.Uint16(gotInfoReq[2:4]))
	}

	// Lines 111-121: response[0]==0x81, NUL-terminated strings at Lua 31/67/80/92/153 (0-indexed 30/66/79/91/152)
	wantIdent := DefaultPLCIdentity()
	infoResp := EncodeInfoResponse(2, testSID, wantIdent)
	if infoResp[0] != 0x81 {
		t.Fatalf("InfoResp[0] = 0x%02X, want 0x81", infoResp[0])
	}
	if int(binary.BigEndian.Uint16(infoResp[2:4])) != len(infoResp) {
		t.Fatalf("InfoResp length header %d != len %d", binary.BigEndian.Uint16(infoResp[2:4]), len(infoResp))
	}
	if got := readCString(infoResp, 30); got != "ILC 330 ETH" {
		t.Fatalf("offset 30 (Lua 31) PLC Type = %q", got)
	}
	if got := readCString(infoResp, 66); got != "3.95T" {
		t.Fatalf("offset 66 (Lua 67) Firmware Version = %q", got)
	}
	if got := readCString(infoResp, 79); got != "Mar  2 2012" {
		t.Fatalf("offset 79 (Lua 80) Firmware Date = %q", got)
	}
	if infoResp[90] != 0x00 {
		t.Fatalf("Firmware Date NUL terminator missing at offset 90")
	}
	if got := readCString(infoResp, 91); got != "09:39:02" {
		t.Fatalf("offset 91 (Lua 92) Firmware Time = %q", got)
	}
	if got := readCString(infoResp, 152); got != "2737193" {
		t.Fatalf("offset 152 (Lua 153) Model Number = %q", got)
	}
	parsed, err := ParseInfoResponse(infoResp)
	if err != nil {
		t.Fatalf("ParseInfoResponse error: %v", err)
	}
	if parsed != wantIdent {
		t.Fatalf("parsed identity mismatch: got %+v, want %+v", parsed, wantIdent)
	}

	// Long ModelNumber auto-expands total length and updates [2..3].
	longIdent := wantIdent
	longIdent.ModelNumber = strings.Repeat("9", 60)
	longResp := EncodeInfoResponse(2, testSID, longIdent)
	if int(binary.BigEndian.Uint16(longResp[2:4])) != len(longResp) {
		t.Fatalf("long InfoResp length mismatch: hdr=%d actual=%d", binary.BigEndian.Uint16(longResp[2:4]), len(longResp))
	}
	longParsed, err := ParseInfoResponse(longResp)
	if err != nil || longParsed.ModelNumber != longIdent.ModelNumber {
		t.Fatalf("long ModelNumber roundtrip failed: (%+v, %v)", longParsed, err)
	}
}

// TestRawNSEClientInterop drives the server with raw pcworx-info.nse frames byte-for-byte.
func TestRawNSEClientInterop(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { mustStopWithin(t, "raw-nse-srv", srv.Stop) }()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	rawInit1, _ := hex.DecodeString("0101001a0000000078800003000c494245544830314e305f4d00")
	if _, err := conn.Write(rawInit1); err != nil {
		t.Fatal(err)
	}
	resp1, err := ReadFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	sid := resp1[17]
	if sid == 0 {
		t.Fatalf("expected non-zero sid at offset 17, got 0 (resp=%X)", resp1)
	}

	rawInit2, _ := hex.DecodeString(fmt.Sprintf("0105001600010000788000%02x00000006000402950000", sid))
	if _, err := conn.Write(rawInit2); err != nil {
		t.Fatal(err)
	}
	resp2, err := ReadFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	if resp2[0] != 0x81 || resp2[1] != 0x05 {
		t.Fatalf("unexpected Init2Resp: %X", resp2)
	}

	rawInfo, _ := hex.DecodeString(fmt.Sprintf("0106000e00020000000000%02x0400", sid))
	if _, err := conn.Write(rawInfo); err != nil {
		t.Fatal(err)
	}
	resp3, err := ReadFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	if resp3[0] != 0x81 {
		t.Fatalf("expected 0x81 response marker, got 0x%02X", resp3[0])
	}
	if readCString(resp3, 30) != "ILC 330 ETH" ||
		readCString(resp3, 66) != "3.95T" ||
		readCString(resp3, 79) != "Mar  2 2012" ||
		readCString(resp3, 91) != "09:39:02" ||
		readCString(resp3, 152) != "2737193" {
		t.Fatalf("InfoResponse fields mismatch: %X", resp3)
	}

	// Send an undocumented proprietary sub-command (0x77): server must NOT fabricate a reply.
	unknown := []byte{0x01, 0x77, 0x00, 0x06, 0x00, 0x03}
	if _, err := conn.Write(unknown); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	buf := make([]byte, 32)
	if n, rerr := conn.Read(buf); n > 0 {
		t.Fatalf("expected no fabricated reply for unknown sub-cmd 0x77, got %d bytes: %X", n, buf[:n])
	} else if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected read timeout (no reply), got %v", rerr)
	}

	time.Sleep(50 * time.Millisecond)
	snap := srv.SnapshotMap()
	st := snap["stats"].(ServerStats)
	if st.UnknownCmdCount != 1 {
		t.Fatalf("expected UnknownCmdCount=1, got %d", st.UnknownCmdCount)
	}
}

// TestPluginLifecycleIdentityFaultsReconnectAndFields exercises full plugin integration.
func TestPluginLifecycleIdentityFaultsReconnectAndFields(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("protocol %q not registered", ProtocolID)
	}
	info := f.Info()
	if info.Name != "PCWorx" || info.DefaultPort != 1962 || info.Version != ProtocolVer {
		t.Fatalf("unexpected Info(): %+v", info)
	}

	port := freeTCPPort(t)
	srvDir := t.TempDir()
	sh1 := &captureHost{dir: srvDir}
	ch := &captureHost{dir: t.TempDir()}

	srv1, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	// Verify pcworx-server.json auto-created.
	cfgFile := filepath.Join(srvDir, ServerConfigFileName)
	if _, err := os.Stat(cfgFile); err != nil {
		t.Fatalf("expected %s to be auto-created: %v", cfgFile, err)
	}

	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	if err := srv1.Start(sraw); err != nil {
		t.Fatal(err)
	}

	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	craw, _ := json.Marshal(map[string]any{
		"host":                "127.0.0.1",
		"port":                port,
		"transport":           "tcp",
		"autoReconnect":       true,
		"reconnectIntervalMs": 500,
		"queryOnConnect":      true,
	})
	if err := cli.Start(craw); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}

	// Verify live identity edit propagates to client handshake_and_query.
	customID, _ := json.Marshal(PLCIdentity{
		PLCType:         "AXC F 2152",
		ModelNumber:     "2404267",
		FirmwareVersion: "2023.0 LTS",
		FirmwareDate:    "Jan 15 2023",
		FirmwareTime:    "14:22:05",
	})
	if _, err := srv1.Invoke("update_identity", customID); err != nil {
		t.Fatal(err)
	}
	hsRaw, err := cli.Invoke("handshake_and_query", nil)
	if err != nil {
		t.Fatalf("handshake_and_query error: %v", err)
	}
	hsMap := hsRaw.(map[string]any)
	hsRes := hsMap["result"].(*HandshakeResult)
	if hsRes.Identity.PLCType != "AXC F 2152" || hsRes.Identity.ModelNumber != "2404267" {
		t.Fatalf("updated identity mismatch: %+v", hsRes.Identity)
	}

	// Verify raw HEX probe using exact verified Init1 frame.
	probeParams, _ := json.Marshal(map[string]any{"hex": VerifiedInit1Hex, "expectResponse": true})
	probeAny, err := cli.Invoke("send_raw_probe", probeParams)
	if err != nil {
		t.Fatalf("send_raw_probe error: %v", err)
	}
	probe := probeAny.(map[string]any)["probeResult"].(*ProbeResult)
	if probe.RxLength < 18 || len(probe.Fields) == 0 {
		t.Fatalf("unexpected probe result: %+v", probe)
	}

	// Stop server while client is connected and idle -> <2s Stop(), client detects DISCONNECT.
	time.Sleep(100 * time.Millisecond)
	mustStopWithin(t, "pcworx-srv1", srv1.Stop)

	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSysFC(ch.snapshot(), "DISC") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSysFC(ch.snapshot(), "DISC") {
		t.Fatalf("client did not detect idle disconnect; logs=%+v", ch.snapshot())
	}

	// Restart server on same port -> client auto-reconnects and completes handshake.
	sh2 := &captureHost{dir: srvDir}
	srv2, err := f.New(core.RoleServer, sh2)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(sraw); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hasSysOKReconnect(ch.snapshot()) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !hasSysOKReconnect(ch.snapshot()) {
		t.Fatalf("client did not auto-reconnect; logs=%+v", ch.snapshot())
	}

	// Verify fault injection: drop and delay on INFO_REQ.
	dropGov, _ := json.Marshal(core.GovernanceConfig{
		MaxConnections: 16,
		FaultRules: []core.FaultRule{
			{ID: "r-drop", Enabled: true, Op: "INFO_REQ", Action: core.FaultDrop, Remaining: 1},
		},
	})
	if _, err := srv2.Invoke("save_governance", dropGov); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Invoke("query_info", nil); err == nil {
		t.Fatal("expected query_info to time out under drop fault rule")
	}

	// Wait for reconnect after timeout-induced disconnect before stopping cleanly.
	time.Sleep(600 * time.Millisecond)
	_ = cli.Stop()
	mustStopWithin(t, "pcworx-srv2", srv2.Stop)

	// Lifecycle SYS checks on srv1.
	s1Logs := sh1.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysFC(s1Logs, kind) {
			t.Errorf("srv1 missing SYS %s log", kind)
		}
	}
	cLogs := ch.snapshot()
	for _, kind := range []string{"CONNECT", "DISCONNECT", "RECONNECT", "STOP"} {
		if !hasSysFC(cLogs, kind) {
			t.Errorf("client missing SYS %s log", kind)
		}
	}
	assertAllTXRXHaveFields(t, "pcworx/srv1", s1Logs)
	assertAllTXRXHaveFields(t, "pcworx/srv2", sh2.snapshot())
	assertAllTXRXHaveFields(t, "pcworx/client", cLogs)
}
