package jtt808

import (
	"encoding/binary"
	"encoding/json"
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
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *testHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *testHost) Emit(string, any)     {}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freePort(t *testing.T) int {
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
	cnt := 0
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		cnt++
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%s empty Fields (raw=%s)", label, i, l.Direction, l.FC, l.RawHex)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] empty Name", label, i, j)
			}
		}
	}
	if cnt == 0 {
		t.Errorf("%s expected TX/RX logs, got 0", label)
	}
}

func TestRegisterOffsetsAndSubPkgAndLimits(t *testing.T) {
	b13 := BuildRegisterBody(11, 100, "PROSM", "MODEL-13", "T000001", 1, "京A12345")
	if len(b13) <= 37 || string(b13[37:]) != "京A12345" {
		t.Fatalf("2013 plate offset != 37: len=%d got=%q", len(b13), string(b13[37:]))
	}
	r13, err := ParseRegisterBody(b13, false)
	if err != nil || r13.Plate != "京A12345" || r13.Model != "MODEL-13" {
		t.Fatalf("ParseRegisterBody 2013 failed: %+v err=%v", r13, err)
	}

	b19 := BuildRegisterBodyForVersion(11, 100, "PROSM2019", "MODEL-19", "TERM-2019", 2, "沪B67890", true)
	if len(b19) <= 76 || string(b19[76:]) != "沪B67890" {
		t.Fatalf("2019 plate offset != 76: len=%d got=%q", len(b19), string(b19[76:]))
	}
	r19, err := ParseRegisterBody(b19, true)
	if err != nil || r19.Plate != "沪B67890" || r19.Manufacturer != "PROSM2019" {
		t.Fatalf("ParseRegisterBody 2019 failed: %+v err=%v", r19, err)
	}

	if _, err := EncodeFrameChecked(MsgLocationReport, "013800138000", 1, make([]byte, MaxBodyLen+1), false); err == nil {
		t.Fatal("expected error for body > 1023B")
	}

	// Subpackage header decode
	hdr := make([]byte, 12+4+2)
	binary.BigEndian.PutUint16(hdr[0:2], MsgLocationReport)
	binary.BigEndian.PutUint16(hdr[2:4], 0x2000|2) // subpkg + bodyLen=2
	copy(hdr[4:10], core.EncodeBCDDigits("013800138000", 6, false))
	binary.BigEndian.PutUint16(hdr[10:12], 7)
	binary.BigEndian.PutUint16(hdr[12:14], 3) // total 3
	binary.BigEndian.PutUint16(hdr[14:16], 2) // seq 2
	hdr[16], hdr[17] = 0xAA, 0xBB
	raw := append([]byte{FrameFlag}, Escape(append(hdr, core.XOR8(hdr)))...)
	raw = append(raw, FrameFlag)
	f, err := DecodeFrame(raw)
	if err != nil {
		t.Fatalf("subpkg decode error: %v", err)
	}
	if !f.IsSubPkg || f.PkgTotal != 3 || f.PkgSeq != 2 {
		t.Fatalf("unexpected subpkg fields: %+v", f)
	}

	// Body len mismatch (trailing byte)
	badLenHdr := append([]byte(nil), hdr...)
	badLenHdr = append(badLenHdr, 0xCC)
	badLenRaw := append([]byte{FrameFlag}, Escape(append(badLenHdr, core.XOR8(badLenHdr)))...)
	badLenRaw = append(badLenRaw, FrameFlag)
	if _, err := DecodeFrame(badLenRaw); err == nil {
		t.Fatal("expected length mismatch error for trailing byte")
	}

	// Bad escape
	if _, err := Unescape([]byte{0x7D, 0x05}); err == nil {
		t.Fatal("expected bad escape error")
	}
	// Bad BCC & DescribeFrame >= 15B
	good := EncodeFrame(MsgTermHeartbeat, "013800138000", 1, nil, false)
	badBCC := append([]byte(nil), good...)
	badBCC[len(badBCC)-2] ^= 0xFF
	if _, err := DecodeFrame(badBCC); err == nil {
		t.Fatal("expected BCC error")
	}
	_, fields, isErr := DescribeFrame(badBCC)
	if !isErr || len(fields) == 0 {
		t.Fatalf("expected error fields for bad BCC: isErr=%v fields=%+v", isErr, fields)
	}
	badLong := make([]byte, 20)
	for i := range badLong {
		badLong[i] = 0x11
	}
	_, fields, isErr = DescribeFrame(badLong)
	if !isErr || len(fields) == 0 || fields[0].Name != "原始帧" {
		t.Fatalf("expected raw error fields for bad >=15B frame: isErr=%v fields=%+v", isErr, fields)
	}
}

func TestE2E2013And2019AuthAndDirectionality(t *testing.T) {
	for _, is2019 := range []bool{false, true} {
		label := "2013"
		if is2019 {
			label = "2019"
		}
		t.Run(label, func(t *testing.T) {
			port := freePort(t)
			srvDir := t.TempDir()
			sh := &testHost{dir: srvDir}
			ch := &testHost{dir: t.TempDir()}

			f, ok := core.Lookup(ProtocolID)
			if !ok {
				t.Fatal("jtt808 not registered")
			}
			srvInst, err := f.New(core.RoleServer, sh)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(srvDir, ServerConfigFileName)); err != nil {
				t.Fatalf("expected default config file in ConfigDir(): %v", err)
			}
			sraw, _ := json.Marshal(ServerConfig{Host: "127.0.0.1", Port: port, AuthTokenPrefix: "TOK-"})
			if err := srvInst.Start(sraw); err != nil {
				t.Fatal(err)
			}
			defer srvInst.Stop()

			cliInst, err := f.New(core.RoleClient, ch)
			if err != nil {
				t.Fatal(err)
			}
			// Reconnect before start must fail with error
			if _, err := cliInst.Invoke("reconnect", nil); err == nil {
				t.Fatal("expected reconnect error before start")
			}
			craw, _ := json.Marshal(ClientConfig{Host: "127.0.0.1", Port: port, Phone: "013800138000", Is2019: is2019, Plate: "京A12345", AutoReconnect: false, TimeoutMs: 2000})
			if err := cliInst.Start(craw); err != nil {
				t.Fatal(err)
			}
			// Double start guard
			if err := cliInst.Start(craw); err == nil {
				t.Fatal("expected double-start error")
			}
			defer cliInst.Stop()

			// Auth without register should fail
			if _, err := cliInst.Invoke("auth", nil); err == nil {
				t.Fatal("expected error calling auth before register")
			}
			// Unauthed 0x0200 rejected with 0x01
			locParams, _ := json.Marshal(map[string]any{"lat": -33.8688, "lon": -151.2093, "alt": 42, "speed": 55.5, "direction": 180})
			if _, err := cliInst.Invoke("report_location", locParams); err == nil || !strings.Contains(err.Error(), "0x01") {
				t.Fatalf("expected unauthed 0x0200 rejected with 0x01, got: %v", err)
			}
			// Unauthed 0x0002 rejected with 0x01
			if _, err := cliInst.Invoke("heartbeat", nil); err == nil || !strings.Contains(err.Error(), "0x01") {
				t.Fatalf("expected unauthed 0x0002 rejected with 0x01, got: %v", err)
			}
			// Platform MsgID rejected with 0x03
			platFrame := EncodeFrame(MsgSetParams, "013800138000", 1, []byte{0x00}, is2019)
			rawP, _ := json.Marshal(map[string]any{"hex": core.FormatHexBytes(platFrame)})
			if _, err := cliInst.Invoke("send_raw", rawP); err == nil || !strings.Contains(err.Error(), "0x03") {
				t.Fatalf("expected platform MsgID rejected with 0x03, got: %v", err)
			}

			// Register via send_raw should update authToken and NOT log "RAW"
			regBody := BuildRegisterBodyForVersion(11, 100, "PROSM", "SIM-808", "T000001", 1, "京A12345", is2019)
			regRaw := EncodeFrame(MsgTermRegister, "013800138000", 2, regBody, is2019)
			rawRegP, _ := json.Marshal(map[string]any{"hex": core.FormatHexBytes(regRaw)})
			res, err := cliInst.Invoke("send_raw", rawRegP)
			if err != nil {
				t.Fatalf("send_raw register failed: %v", err)
			}
			rm := res.(map[string]any)
			wantTok := "TOK-013800138000"
			if is2019 {
				wantTok = "TOK-00000000013800138000" // 10B BCD = 20 digits
			}
			if rm["msgId"] != "0x8100" || rm["authToken"] != wantTok {
				t.Fatalf("unexpected send_raw register result: %+v (want tok=%s)", rm, wantTok)
			}

			// Invalid auth token rejected
			ci := cliInst.(*clientInstance)
			var badAuth []byte
			if is2019 {
				badAuth = append([]byte{3}, []byte("BAD")...)
				badAuth = append(badAuth, make([]byte, 35)...)
			} else {
				badAuth = []byte("BAD")
			}
			if _, err := ci.client.Send(MsgTermAuth, badAuth); err == nil || !strings.Contains(err.Error(), "0x01") {
				t.Fatalf("expected invalid auth rejected with 0x01, got: %v", err)
			}

			// Valid auth succeeds
			if _, err := cliInst.Invoke("auth", nil); err != nil {
				t.Fatalf("valid auth failed: %v", err)
			}
			// Short 0x0200 (<28B) rejected with 0x02
			if _, err := ci.client.Send(MsgLocationReport, make([]byte, 20)); err == nil || !strings.Contains(err.Error(), "0x02") {
				t.Fatalf("expected short 0x0200 rejected with 0x02, got: %v", err)
			}
			// Negative lat/lon 0x0200 succeeds
			if _, err := cliInst.Invoke("report_location", locParams); err != nil {
				t.Fatalf("location report failed: %v", err)
			}
			si := srvInst.(*serverInstance)
			terms := si.server.ListTerminals()
			if len(terms) != 1 || terms[0].Plate != "京A12345" || terms[0].Alt != 42 || terms[0].Lat >= -33.8 || terms[0].Lon >= -151.2 {
				t.Fatalf("unexpected terminal record: %+v", terms)
			}
			// Heartbeat succeeds
			if _, err := cliInst.Invoke("heartbeat", nil); err != nil {
				t.Fatalf("heartbeat failed: %v", err)
			}
			// Unregister clears token on both server and client
			if _, err := cliInst.Invoke("unregister", nil); err != nil {
				t.Fatalf("unregister failed: %v", err)
			}
			if tok, _ := ci.client.Status()["authToken"].(string); tok != "" {
				t.Fatalf("expected client authToken cleared after 0x0003, got %q", tok)
			}
			if terms := si.server.ListTerminals(); terms[0].AuthToken != "" || terms[0].Authed {
				t.Fatalf("expected server token cleared after 0x0003: %+v", terms[0])
			}

			// Stop within 2s while client still connected
			done := make(chan error, 1)
			go func() { done <- srvInst.Stop() }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Stop hung >2s")
			}
			_ = cliInst.Stop()

			assertAllTXRXFields(t, "server/"+label, sh.snapshot())
			assertAllTXRXFields(t, "client/"+label, ch.snapshot())
			for _, l := range ch.snapshot() {
				if l.FC == "RAW" {
					t.Errorf("unexpected RAW FC in client log: %+v", l)
				}
			}
		})
	}

	// Nil host safety check
	f, _ := core.Lookup(ProtocolID)
	s, err := f.New(core.RoleServer, nil)
	if err != nil || s == nil {
		t.Fatalf("New(server, nil) failed: %v", err)
	}
	c, err := f.New(core.RoleClient, nil)
	if err != nil || c == nil {
		t.Fatalf("New(client, nil) failed: %v", err)
	}
}
