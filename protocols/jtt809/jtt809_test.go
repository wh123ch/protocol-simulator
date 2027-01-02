package jtt809

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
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

func mustStopWithin(t *testing.T, label string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s Stop() error: %v", label, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s Stop() hung > 2s", label)
	}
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

func hasSys(logs []core.FrameLog, kind string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), kind) {
			return true
		}
	}
	return false
}

func TestCRC16CCITTAndEscape(t *testing.T) {
	if got := CRC16CCITT([]byte("123456789")); got != 0x29B1 {
		t.Fatalf("CRC16CCITT(123456789) = 0x%04X, want 0x29B1", got)
	}

	orig := []byte{0x01, 0x5A, 0x5B, 0x5D, 0x5E, 0xFF, 0x5A, 0x01}
	esc := Escape(orig)
	want := []byte{0x01, 0x5A, 0x02, 0x5A, 0x01, 0x5E, 0x01, 0x5E, 0x02, 0xFF, 0x5A, 0x02, 0x01}
	if !bytes.Equal(esc, want) {
		t.Fatalf("Escape mismatch:\n got=%X\nwant=%X", esc, want)
	}
	unesc, cnt, err := Unescape(esc)
	if err != nil {
		t.Fatalf("Unescape error: %v", err)
	}
	if cnt != 5 || !bytes.Equal(unesc, orig) {
		t.Fatalf("Unescape mismatch: cnt=%d got=%X want=%X", cnt, unesc, orig)
	}
	if _, _, err := Unescape([]byte{0x5A}); err == nil {
		t.Fatal("expected error for incomplete 0x5A escape")
	}
	if _, _, err := Unescape([]byte{0x5A, 0x99}); err == nil {
		t.Fatal("expected error for invalid 0x5A 0x99 escape")
	}
	if _, _, err := Unescape([]byte{0x5E}); err == nil {
		t.Fatal("expected error for incomplete 0x5E escape")
	}
	if _, _, err := Unescape([]byte{0x5E, 0x03}); err == nil {
		t.Fatal("expected error for invalid 0x5E 0x03 escape")
	}
}

func TestEncryptDecryptLCGAndZeroGuards(t *testing.T) {
	opts := EncryptOptions{M1: DefaultEncryptM1, IA1: DefaultEncryptIA1, IC1: DefaultEncryptIC1}
	plain := []byte("JT/T 809 SECRET PAYLOAD 0x5A 0x5B 0x5D 0x5E \x00\xFF")
	enc := CryptBody(plain, opts, 123456)
	if bytes.Equal(enc, plain) {
		t.Fatal("expected ciphertext to differ from plaintext")
	}
	dec := CryptBody(enc, opts, 123456)
	if !bytes.Equal(dec, plain) {
		t.Fatalf("decrypt mismatch: got=%X want=%X", dec, plain)
	}

	// Zero key and zero M1 must be safely clamped to 1 (no divide-by-zero panic).
	zOpts := EncryptOptions{M1: 0, IA1: 12345, IC1: 67890}
	zEnc := CryptBody(plain, zOpts, 0)
	zDec := CryptBody(zEnc, zOpts, 0)
	if !bytes.Equal(zDec, plain) {
		t.Fatal("zero-key/zero-M1 round-trip failed")
	}
}

func TestStreamDecoderCoalescingFragmentationNoise(t *testing.T) {
	opts := EncryptOptions{M1: DefaultEncryptM1, IA1: DefaultEncryptIA1, IC1: DefaultEncryptIC1}
	f1 := EncodeFrame(MsgUpLinkTestReq, 1, 1001, false, 0, opts, false, nil)
	// Payload intentionally contains 0x5A/0x5B/0x5D/0x5E to exercise escaping inside framing.
	f2 := EncodeFrame(MsgUpPlatformMsg, 2, 1001, false, 0, opts, false,
		BuildPlatformEnvelope(SubDownPlatformInfoReq, BuildPlatformInfoReq(1, "OP5A5B5D5E", 7, "A[B]Z^")))
	f3 := EncodeFrame(MsgUpConnectReq, 3, 1001, true, 99999, opts, false,
		BuildUpConnectReq(10001, "PW5A5B5D", 1001, "127.0.0.1", 8091, false))

	var stream []byte
	stream = append(stream, 0xFF, 0x00, 0x5D, 0x5B, 0x01, 0x02) // noise + unclosed frame
	stream = append(stream, f1...)
	stream = append(stream, 0x5B, 0x5D, 0x99) // empty frame + noise
	stream = append(stream, f2...)
	stream = append(stream, f3...)
	stream = append(stream, 0xAA, 0xBB) // trailing noise

	// Feed byte-by-byte to simulate worst-case TCP fragmentation.
	var dec StreamDecoder
	var got [][]byte
	for _, b := range stream {
		got = append(got, dec.Feed([]byte{b})...)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 frames, got %d", len(got))
	}
	for idx, want := range [][]byte{f1, f2, f3} {
		if !bytes.Equal(got[idx], want) {
			t.Fatalf("frame[%d] mismatch:\n got=%X\nwant=%X", idx, got[idx], want)
		}
		df, err := DecodeFrame(got[idx], opts, false)
		if err != nil {
			t.Fatalf("frame[%d] DecodeFrame error: %v", idx, err)
		}
		if df.MsgSN != uint32(idx+1) {
			t.Fatalf("frame[%d] MsgSN=%d want=%d", idx, df.MsgSN, idx+1)
		}
	}
}

func TestGBKPlateAnd2011And2019Codecs(t *testing.T) {
	for _, plate := range []string{"京A12345", "粤B88888", "沪C0001警", "TEST123"} {
		b := EncodeFixedString(plate, 21)
		got := DecodeFixedString(b)
		if got != plate {
			t.Fatalf("plate round-trip %q -> %q", plate, got)
		}
	}
	// Verify exact GBK bytes for "京" (0xBE 0xA9).
	jb := EncodeFixedString("京A12345", 21)
	if jb[0] != 0xBE || jb[1] != 0xA9 {
		t.Fatalf("expected GBK bytes BE A9 for 京, got %02X %02X", jb[0], jb[1])
	}

	opts := EncryptOptions{M1: DefaultEncryptM1, IA1: DefaultEncryptIA1, IC1: DefaultEncryptIC1}
	now := time.Date(2026, 5, 1, 12, 30, 45, 0, time.Local)
	for _, is2019 := range []bool{false, true} {
		reg := RegisterSub{PlatformID: "PLAT001", ProducerID: "PROD001", Model: "M-809", IMEI: "123456789012345", TerminalID: "TERM001", SIM: "013800138000"}
		rb := BuildRegisterSub(reg, is2019)
		r2, err := ParseRegisterSub(rb, is2019)
		if err != nil || r2.TerminalID != "TERM001" || r2.PlatformID != "PLAT001" {
			t.Fatalf("is2019=%v register round-trip failed: %+v err=%v", is2019, r2, err)
		}

		loc := LocationData{Lon: 116.407412, Lat: 39.904215, Speed1: 68, Speed2: 66, Mileage: 12345, Direction: 180, Altitude: 55, State: 3, Alarm: 1}
		lb := BuildLocationSub(loc, now, is2019)
		l2, err := ParseLocationSub(lb, is2019)
		if err != nil || l2.Speed1 != 68 || l2.Direction != 180 || l2.Altitude != 55 {
			t.Fatalf("is2019=%v location round-trip failed: %+v err=%v", is2019, l2, err)
		}
		if l2.Lon < 116.407 || l2.Lon > 116.408 || l2.Lat < 39.904 || l2.Lat > 39.905 {
			t.Fatalf("is2019=%v lon/lat mismatch: lon=%f lat=%f", is2019, l2.Lon, l2.Lat)
		}

		wire := EncodeFrame(MsgUpExgMsg, 10, 20240001, true, 777777, opts, is2019,
			BuildExgEnvelope("京A12345", 0x02, SubUpExgRealLocation, lb, is2019))
		sum, fields, _, isErr := DescribeFrame(wire, opts, is2019)
		if isErr || len(fields) == 0 || !strings.Contains(sum, "0x1200") {
			t.Fatalf("is2019=%v DescribeFrame failed: sum=%s err=%v fields=%d", is2019, sum, isErr, len(fields))
		}
	}
}

func TestPasswordRedactionPlainAndEncrypted(t *testing.T) {
	opts := EncryptOptions{M1: DefaultEncryptM1, IA1: DefaultEncryptIA1, IC1: DefaultEncryptIC1}
	secret := "S3cr3tPW"
	secretHex := core.FormatHexBytes([]byte(secret))

	for _, enc := range []bool{false, true} {
		raw := EncodeFrame(MsgUpConnectReq, 1, 20240001, enc, 555666, opts, false,
			BuildUpConnectReq(10001, secret, 20240001, "127.0.0.1", 8091, false))
		sum, fields, redHex, isErr := DescribeFrame(raw, opts, false)
		if isErr {
			t.Fatalf("enc=%v unexpected error: %s", enc, sum)
		}
		if strings.Contains(redHex, secretHex) || strings.Contains(sum, secret) {
			t.Fatalf("enc=%v password leaked in hex/summary! hex=%s sum=%s", enc, redHex, sum)
		}
		if !strings.Contains(redHex, "**") {
			t.Fatalf("enc=%v expected masked ** bytes in redacted hex: %s", enc, redHex)
		}
		for _, f := range fields {
			if strings.Contains(f.Value, secret) || strings.Contains(f.Raw, secretHex) {
				t.Fatalf("enc=%v password leaked in field %+v", enc, f)
			}
		}
	}

	// Bad CRC must still yield non-empty Fields and isErr=true.
	good := EncodeFrame(MsgUpLinkTestReq, 5, 20240001, false, 0, opts, false, nil)
	bad := append([]byte(nil), good...)
	bad[len(bad)-2] ^= 0xFF
	_, fields, _, isErr := DescribeFrame(bad, opts, false)
	if !isErr || len(fields) == 0 {
		t.Fatalf("expected error + non-empty fields for bad CRC: isErr=%v fields=%d", isErr, len(fields))
	}
}

func TestTCPE2EFullWorkflowPlainAndEncrypted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enc     bool
		version string
	}{
		{"plain-2011", false, Version2011},
		{"enc-2011", true, Version2011},
		{"enc-2019", true, Version2019},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := freePort(t)
			srvDir := t.TempDir()
			sh := &testHost{dir: srvDir}
			ch := &testHost{dir: t.TempDir()}

			f, ok := core.Lookup(ProtocolID)
			if !ok {
				t.Fatal("jtt809 factory not registered")
			}
			srv, err := f.New(core.RoleServer, sh)
			if err != nil {
				t.Fatal(err)
			}
			// Config file must be created in ConfigDir.
			if _, err := os.Stat(filepath.Join(srvDir, ServerConfigFileName)); err != nil {
				t.Fatalf("default config not created: %v", err)
			}

			scfg := DefaultServerConfig()
			scfg.Host = "127.0.0.1"
			scfg.Port = port
			scfg.Version = tc.version
			scfg.EncryptEnabled = tc.enc
			scfg.Password = "AbCd1234"
			sraw, _ := json.Marshal(scfg)
			if err := srv.Start(sraw); err != nil {
				t.Fatal(err)
			}
			defer mustStopWithin(t, "server-"+tc.name, srv.Stop)

			cli, err := f.New(core.RoleClient, ch)
			if err != nil {
				t.Fatal(err)
			}
			ccfg := DefaultClientConfig()
			ccfg.Host = "127.0.0.1"
			ccfg.Port = port
			ccfg.Version = tc.version
			ccfg.EncryptEnabled = tc.enc
			ccfg.Password = "AbCd1234"
			ccfg.AutoReconnect = false
			craw, _ := json.Marshal(ccfg)
			if err := cli.Start(craw); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cli.Stop() }()

			// 1. Wrong password -> 0x04 rejection (verify error code & redaction).
			badCli := NewClient(&testHost{})
			badCfg := ccfg
			badCfg.Password = "WrongPW!"
			if err := badCli.Start(badCfg); err != nil {
				t.Fatal(err)
			}
			if _, err := badCli.Login(); err == nil || !strings.Contains(err.Error(), "0x04") {
				_ = badCli.Stop()
				t.Fatalf("expected 0x04 password reject, got %v", err)
			}
			_ = badCli.Stop()

			// 2. Valid login.
			res, err := cli.Invoke("login", nil)
			if err != nil {
				t.Fatalf("login failed: %v", err)
			}
			if rm, ok := res.(map[string]any); !ok || rm["verifyCode"].(uint32) == 0 {
				t.Fatalf("unexpected login response: %+v", res)
			}

			// 3. Link test.
			if _, err := cli.Invoke("linktest", nil); err != nil {
				t.Fatalf("linktest failed: %v", err)
			}

			// 4. Vehicle register + real location + history location + startup/stop ack.
			_, err = cli.Invoke("register_vehicle", json.RawMessage(`{"plate":"京A12345","color":2,"platformId":"P1","producerId":"M1","model":"T809","imei":"123456789012345","terminalId":"DEV01","sim":"13800138000"}`))
			if err != nil {
				t.Fatalf("register_vehicle: %v", err)
			}
			_, err = cli.Invoke("report_location", json.RawMessage(`{"plate":"京A12345","color":2,"lon":116.4074,"lat":39.9042,"speed1":55,"speed2":54,"mileage":1024,"direction":90,"altitude":45}`))
			if err != nil {
				t.Fatalf("report_location: %v", err)
			}
			_, err = cli.Invoke("report_history", json.RawMessage(`{"plate":"京A12345","color":2,"lon":116.40,"lat":39.90,"speed1":50,"count":2}`))
			if err != nil {
				t.Fatalf("report_history: %v", err)
			}
			_, err = cli.Invoke("exg_ack", json.RawMessage(`{"plate":"京A12345","color":2,"startup":true}`))
			if err != nil {
				t.Fatalf("exg_ack: %v", err)
			}

			// 5. Warning report (0x1402).
			_, err = cli.Invoke("report_warn", json.RawMessage(`{"plate":"京A12345","color":2,"warnSrc":1,"warnType":1,"infoId":99,"content":"Overspeed"}`))
			if err != nil {
				t.Fatalf("report_warn: %v", err)
			}

			// 6. Server-initiated PostQuery (0x9301) -> Client inbox -> Client PostQueryAck (0x1301).
			if _, err := srv.Invoke("send_post_query", json.RawMessage(`{"objectType":1,"objectId":"10001","answerTime":60,"infoId":777,"content":"Are you on duty?"}`)); err != nil {
				t.Fatalf("send_post_query: %v", err)
			}
			time.Sleep(120 * time.Millisecond)
			csnap, _ := cli.Invoke("get_snapshot", nil)
			inbox := csnap.(map[string]any)["inbox"].([]DownlinkInboxItem)
			if len(inbox) == 0 || inbox[0].SubType != "0x9301" || inbox[0].InfoID != 777 {
				t.Fatalf("client inbox missing 0x9301: %+v", inbox)
			}
			if _, err := cli.Invoke("reply_post_query", json.RawMessage(`{"objectType":1,"objectId":"10001","infoId":777,"responder":"Duty","tel":"13800000000","content":"On duty"}`)); err != nil {
				t.Fatalf("reply_post_query: %v", err)
			}

			// 7. Server-initiated WarnUrge (0x9401) -> Client ack (0x1401) & WarnTips (0x9402).
			if _, err := srv.Invoke("send_warn_urge", json.RawMessage(`{"plate":"京A12345","color":2,"warnSrc":3,"warnType":1,"supervisionId":888,"level":0,"supervisor":"Admin","tel":"123456"}`)); err != nil {
				t.Fatalf("send_warn_urge: %v", err)
			}
			if _, err := srv.Invoke("send_warn_tips", json.RawMessage(`{"plate":"京A12345","color":2,"warnSrc":3,"warnType":1,"content":"Slow down"}`)); err != nil {
				t.Fatalf("send_warn_tips: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
			if _, err := cli.Invoke("reply_warn_urge", json.RawMessage(`{"plate":"京A12345","color":2,"supervisionId":888,"result":1}`)); err != nil {
				t.Fatalf("reply_warn_urge: %v", err)
			}

			// 8. Logout (0x1003 / 0x1004).
			if _, err := cli.Invoke("logout", nil); err != nil {
				t.Fatalf("logout: %v", err)
			}
			time.Sleep(80 * time.Millisecond)

			ssnap, _ := srv.Invoke("get_snapshot", nil)
			sm := ssnap.(map[string]any)
			vehicles := sm["vehicles"].([]VehicleRecord)
			locs := sm["locations"].([]LocationRecord)
			warns := sm["warnings"].([]WarningRecord)
			if len(vehicles) != 1 || !vehicles[0].Registered || vehicles[0].Plate != "京A12345" {
				t.Fatalf("unexpected vehicles: %+v", vehicles)
			}
			if len(locs) != 3 {
				t.Fatalf("expected 3 location records (1 real + 2 history), got %d", len(locs))
			}
			if len(warns) != 1 {
				t.Fatalf("expected 1 warning record, got %d", len(warns))
			}

			// Audit logs: non-empty Fields on every TX/RX + password redacted.
			slogs := sh.snapshot()
			clogs := ch.snapshot()
			assertAllTXRXFields(t, "server-"+tc.name, slogs)
			assertAllTXRXFields(t, "client-"+tc.name, clogs)
			pwHex := core.FormatHexBytes([]byte("AbCd1234"))
			for _, l := range append(slogs, clogs...) {
				if strings.Contains(l.RawHex, pwHex) || strings.Contains(l.Summary, "AbCd1234") {
					t.Fatalf("password leaked in log: %+v", l)
				}
			}
			if !hasSys(slogs, "START") || !hasSys(slogs, "CONNECT") {
				t.Fatalf("server missing START/CONNECT SYS logs")
			}
		})
	}
}

func TestFaultInjectionAndSubLinkAndStop(t *testing.T) {
	port := freePort(t)
	subPort := freePort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.EnableSubLink = true
	cfg.AutoDownConnect = true
	cfg.Governance.FaultRules = []core.FaultRule{
		{ID: "f-err", Enabled: true, Op: "0x1001", Action: core.FaultErrorCode, ErrorCode: "0x05", Remaining: 1},
	}
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.EnableSubLink = true
	ccfg.DownLinkIP = "127.0.0.1"
	ccfg.DownLinkPort = subPort
	ccfg.AutoReconnect = false
	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}

	// First login hits fault rule -> 0x05 error.
	if _, err := cli.Login(); err == nil || !strings.Contains(err.Error(), "0x05") {
		_ = cli.Stop()
		_ = srv.Stop()
		t.Fatalf("expected fault 0x05, got %v", err)
	}
	// Second login succeeds (remaining=1 exhausted) and triggers sublink DOWN_CONNECT_REQ/RSP.
	if _, err := cli.Login(); err != nil {
		_ = cli.Stop()
		_ = srv.Stop()
		t.Fatalf("second login failed: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	// Corrupt checksum rule on 0x1005.
	g := srv.GetConfig().Governance
	g.FaultRules = []core.FaultRule{{ID: "f-crc", Enabled: true, Op: "0x1005", Action: core.FaultCorruptChecksum, Remaining: 1}}
	srv.ApplyGovernance(g)
	if _, err := cli.LinkTest(); err == nil {
		_ = cli.Stop()
		_ = srv.Stop()
		t.Fatal("expected timeout/failure when server corrupts CRC on 0x1005")
	}

	// Stop server while client connection is still open -> must finish < 2s.
	mustStopWithin(t, "server-with-open-client", srv.Stop)
	_ = cli.Stop()
}

func TestIdleDisconnectAndAutoReconnect(t *testing.T) {
	port := freePort(t)
	srvDir := t.TempDir()
	sh1 := &testHost{dir: srvDir}
	ch := &testHost{dir: t.TempDir()}

	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// Completely idle: stop srv1 and expect DISCONNECT SYS log.
	time.Sleep(100 * time.Millisecond)
	mustStopWithin(t, "srv1", srv1.Stop)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hasSys(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSys(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did not detect idle disconnect: %+v", ch.snapshot())
	}

	// Restart srv2 on same port and expect RECONNECT SYS log.
	srv2 := NewServer(&testHost{dir: srvDir})
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv2", srv2.Stop)
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if hasSys(ch.snapshot(), "RECONNECT") {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !hasSys(ch.snapshot(), "RECONNECT") {
		t.Fatalf("client did not auto-reconnect: %+v", ch.snapshot())
	}
}

func TestBilingualAndNoRawByteSlicesInViews(t *testing.T) {
	defer core.SetLanguage(core.LangZhCN)
	opts := EncryptOptions{M1: DefaultEncryptM1, IA1: DefaultEncryptIA1, IC1: DefaultEncryptIC1}
	frame := EncodeFrame(MsgUpLinkTestReq, 1, 1001, false, 0, opts, false, nil)
	core.SetLanguage(core.LangEnUS)
	sumEn, fieldsEn, _, _ := DescribeFrame(frame, opts, false)
	if !strings.Contains(sumEn, "Keepalive") || len(fieldsEn) == 0 || fieldsEn[0].Name != "Begin Flag" {
		t.Fatalf("expected English output, got sum=%q field0=%+v", sumEn, fieldsEn[0])
	}
	core.SetLanguage(core.LangZhCN)
	sumZh, fieldsZh, _, _ := DescribeFrame(frame, opts, false)
	if !strings.Contains(sumZh, "心跳") || fieldsZh[0].Name != "头标识" {
		t.Fatalf("expected Chinese output, got sum=%q field0=%+v", sumZh, fieldsZh[0])
	}

	for _, v := range []any{VehicleRecord{}, LocationRecord{}, WarningRecord{}, DownlinkRecord{}, DownlinkInboxItem{}, ServerConfig{}, ClientConfig{}} {
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			ft := rt.Field(i).Type
			if ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Uint8 {
				t.Errorf("%s.%s exposes raw []byte slice in JSON struct", rt.Name(), rt.Field(i).Name)
			}
		}
	}
}
