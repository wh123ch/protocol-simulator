package diameter

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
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

func (h *testHost) Emit(string, any)     {}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }
func (h *testHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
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

func assertNoRawByteSlice(t *testing.T, path string, v any) {
	t.Helper()
	if v == nil {
		return
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Interface:
		if rv.IsNil() {
			return
		}
		assertNoRawByteSlice(t, path, rv.Elem().Interface())
	case reflect.Slice:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			t.Fatalf("found raw []byte at JSON snapshot path %s", path)
		}
		for i := 0; i < rv.Len(); i++ {
			assertNoRawByteSlice(t, path+"[]", rv.Index(i).Interface())
		}
	case reflect.Map:
		for _, k := range rv.MapKeys() {
			assertNoRawByteSlice(t, path+"."+k.String(), rv.MapIndex(k).Interface())
		}
	case reflect.Struct:
		rt := rv.Type()
		for i := 0; i < rv.NumField(); i++ {
			if rt.Field(i).PkgPath != "" {
				continue
			}
			assertNoRawByteSlice(t, path+"."+rt.Field(i).Name, rv.Field(i).Interface())
		}
	}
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
			t.Fatalf("%s log[%d] %s fc=%s has EMPTY Fields", label, i, l.Direction, l.FC)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Fatalf("%s log[%d] %s fc=%s field[%d] has empty Name", label, i, l.Direction, l.FC, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestHeaderAndAVPCodecs(t *testing.T) {
	// Test 4-byte padding for payload lengths 1, 2, 3, 4, 5.
	for _, s := range []string{"a", "ab", "abc", "abcd", "abcde"} {
		a := NewStringAVP(AVPUserName, true, s)
		enc, err := a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if len(enc)%4 != 0 {
			t.Fatalf("payload %q encoded length %d not 4-byte aligned", s, len(enc))
		}
		declLen := int(getUint24BE(enc[5:8]))
		if declLen != 8+len(s) {
			t.Fatalf("payload %q AVP Length=%d, want %d (must exclude padding)", s, declLen, 8+len(s))
		}
		dec, err := DecodeAVPs(enc)
		if err != nil || len(dec) != 1 || string(dec[0].Data) != s {
			t.Fatalf("decode payload %q failed: %v dec=%+v", s, err, dec)
		}
	}

	// Vendor-specific AVP (V=1 -> 12B header).
	vendorAVP := NewAVP(999, AVPFlagMandatory|AVPFlagVendor, 10415, []byte("xyz"))
	venc, err := vendorAVP.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(venc) != 16 { // 12B hdr + 3B data + 1B pad
		t.Fatalf("vendor AVP encoded len=%d, want 16", len(venc))
	}
	if getUint24BE(venc[5:8]) != 15 {
		t.Fatalf("vendor AVP Length=%d, want 15", getUint24BE(venc[5:8]))
	}
	vdec, err := DecodeAVPs(venc)
	if err != nil || len(vdec) != 1 || vdec[0].VendorID != 10415 || string(vdec[0].Data) != "xyz" {
		t.Fatalf("vendor decode failed: %v %+v", err, vdec)
	}

	// Grouped AVP + Address (IPv4/IPv6) + Time.
	ip4, err := NewAddressAVP(AVPHostIPAddress, true, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	ip6, err := NewAddressAVP(AVPHostIPAddress, true, "2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := NewGroupedAVP(AVPSubscriptionId, true,
		NewUint32AVP(AVPSubscriptionIdType, true, SubTypeE164),
		NewStringAVP(AVPSubscriptionIdData, true, "13800138001"),
	)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	msg := Message{
		Header: Header{
			Version:       ProtocolVersion,
			Flags:         FlagRequest | FlagProxiable,
			CommandCode:   CmdCCR,
			ApplicationID: AppIDCreditControl,
			HopByHopID:    0x11223344,
			EndToEndID:    0x55667788,
		},
		AVPs: []AVP{ip4, ip6, sub, NewTimeAVP(AVPEventTimestamp, true, now)},
	}
	wire, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(wire)%4 != 0 || getUint24BE(wire[1:4]) != uint32(len(wire)) {
		t.Fatalf("message length mismatch: wire=%d hdr=%d", len(wire), getUint24BE(wire[1:4]))
	}
	got, err := DecodeMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got.Header.CommandCode != CmdCCR || got.Header.ApplicationID != AppIDCreditControl ||
		got.Header.HopByHopID != 0x11223344 || got.Header.EndToEndID != 0x55667788 {
		t.Fatalf("header mismatch: %+v", got.Header)
	}
	if st, sd, ok := got.GetSubscriptionID(); !ok || st != SubTypeE164 || sd != "13800138001" {
		t.Fatalf("subscription decode mismatch: ok=%v type=%d data=%q", ok, st, sd)
	}
	if addr, err := DecodeAddress(got.AVPs[0].Data); err != nil || addr != "192.0.2.10" {
		t.Fatalf("IPv4 decode failed: %q %v", addr, err)
	}
	if addr, err := DecodeAddress(got.AVPs[1].Data); err != nil || addr != "2001:db8::1" {
		t.Fatalf("IPv6 decode failed: %q %v", addr, err)
	}
}

func TestTCPCoalescingAndByteByByteFragmentation(t *testing.T) {
	m1 := Message{
		Header: Header{Version: 1, Flags: FlagRequest, CommandCode: CmdDWR, ApplicationID: 0, HopByHopID: 1, EndToEndID: 10},
		AVPs:   []AVP{NewStringAVP(AVPOriginHost, true, "a.example.com"), NewStringAVP(AVPOriginRealm, true, "example.com")},
	}
	m2 := Message{
		Header: Header{Version: 1, Flags: FlagRequest, CommandCode: CmdDWR, ApplicationID: 0, HopByHopID: 2, EndToEndID: 20},
		AVPs:   []AVP{NewStringAVP(AVPOriginHost, true, "b.example.com"), NewStringAVP(AVPOriginRealm, true, "example.com")},
	}
	w1, _ := m1.Encode()
	w2, _ := m2.Encode()
	combined := append(append([]byte(nil), w1...), w2...)

	// 1. Coalesced stream.
	r := bytes.NewReader(combined)
	g1, raw1, err := ReadMessage(r, DefaultMaxMsgLen)
	if err != nil || g1.Header.HopByHopID != 1 || len(raw1) != len(w1) {
		t.Fatalf("coalesced frame 1 failed: %v %+v", err, g1.Header)
	}
	g2, raw2, err := ReadMessage(r, DefaultMaxMsgLen)
	if err != nil || g2.Header.HopByHopID != 2 || len(raw2) != len(w2) {
		t.Fatalf("coalesced frame 2 failed: %v %+v", err, g2.Header)
	}

	// 2. Byte-by-byte fragmented pipe.
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		for _, b := range combined {
			_, _ = pw.Write([]byte{b})
		}
	}()
	f1, _, err := ReadMessage(pr, DefaultMaxMsgLen)
	if err != nil || f1.Header.HopByHopID != 1 {
		t.Fatalf("fragmented frame 1 failed: %v %+v", err, f1.Header)
	}
	f2, _, err := ReadMessage(pr, DefaultMaxMsgLen)
	if err != nil || f2.Header.HopByHopID != 2 {
		t.Fatalf("fragmented frame 2 failed: %v %+v", err, f2.Header)
	}

	// 3. Invalid version & invalid length rejections.
	badVer := append([]byte(nil), w1...)
	badVer[0] = 2
	if _, _, err := ReadMessage(bytes.NewReader(badVer), DefaultMaxMsgLen); err == nil {
		t.Fatal("expected error for Version=2")
	}
	badLen := append([]byte(nil), w1...)
	putUint24BE(badLen[1:4], 12)
	if _, _, err := ReadMessage(bytes.NewReader(badLen), DefaultMaxMsgLen); err == nil {
		t.Fatal("expected error for MessageLength=12 (<20)")
	}
	unaligned := append([]byte(nil), w1...)
	putUint24BE(unaligned[1:4], 22)
	if _, _, err := ReadMessage(bytes.NewReader(unaligned), DefaultMaxMsgLen); err == nil {
		t.Fatal("expected error for unaligned MessageLength=22")
	}
	oversized := append([]byte(nil), w1...)
	putUint24BE(oversized[1:4], 4096)
	if _, _, err := ReadMessage(bytes.NewReader(oversized), 2048); err == nil {
		t.Fatal("expected error for oversized MessageLength")
	}
}

func TestUserPasswordRedactionIncludingGrouped(t *testing.T) {
	secret := "SuperSecretPass99"
	nested, err := NewGroupedAVP(AVPFailedAVP, true, NewAVP(AVPUserPassword, AVPFlagMandatory, 0, []byte(secret)))
	if err != nil {
		t.Fatal(err)
	}
	msg := Message{
		Header: Header{Version: 1, Flags: FlagRequest, CommandCode: CmdAAR, ApplicationID: AppIDNASREQ, HopByHopID: 7, EndToEndID: 9},
		AVPs: []AVP{
			NewStringAVP(AVPUserName, true, "alice"),
			NewAVP(AVPUserPassword, AVPFlagMandatory, 0, []byte(secret)),
			nested,
		},
	}
	raw, _ := msg.Encode()
	_, _, rhex, fields, _ := DescribeMessage(msg, raw)
	secretHex := strings.ToUpper(hex.EncodeToString([]byte(secret)))
	compactHex := strings.ReplaceAll(rhex, " ", "")
	if strings.Contains(compactHex, secretHex) {
		t.Fatalf("RawHex leaked User-Password bytes! %s", rhex)
	}
	for _, f := range fields {
		if strings.Contains(f.Value, secret) || strings.Contains(f.Raw, secret) {
			t.Fatalf("Field %s leaked password: %+v", f.Name, f)
		}
	}
	views := BuildAVPViews(msg.AVPs)
	if !views[1].Redacted || strings.Contains(views[1].Value, secret) || strings.Contains(views[2].Children[0].Value, secret) {
		t.Fatalf("AVPView failed redaction: %+v", views)
	}
}

func TestE2EDiameterFullFlowsAndRedaction(t *testing.T) {
	port := freePort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	// Set small quota for bob so we can verify CREDIT_LIMIT_REACHED (4012).
	for i := range scfg.Users {
		if scfg.Users[i].Username == "bob" {
			scfg.Users[i].InitialQuotaBytes = 1000
			scfg.Users[i].GrantChunkBytes = 600
			scfg.Users[i].InitialQuotaSec = 0
			scfg.Users[i].GrantChunkSec = 0
		}
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoCER = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	if st := cli.Status(); st.PeerState != "OPEN" || st.PeerOriginHost != "ocs.example.com" {
		t.Fatalf("expected OPEN peer after AutoCER, got %+v", st)
	}

	// Client-initiated DWR/DWA.
	dwa, err := cli.SendDWR()
	if err != nil || dwa.ResultCode != ResultSuccess {
		t.Fatalf("DWR/DWA failed: %v %+v", err, dwa)
	}

	// Server-initiated DWR -> Client auto DWA.
	if err := srv.SendServerDWR(""); err != nil {
		t.Fatalf("server SendServerDWR failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	// AAR valid alice/alice123.
	aaa, err := cli.SendAAR("alice", "alice123", "nas01.example.com;1;100", nil)
	if err != nil || aaa.ResultCode != ResultSuccess {
		t.Fatalf("AAR valid failed: %v %+v", err, aaa)
	}

	// AAR invalid password -> 4001.
	aaaBad, err := cli.SendAAR("alice", "wrongpw!", "nas01.example.com;1;101", nil)
	if err != nil || aaaBad.ResultCode != ResultAuthenticationRejected {
		t.Fatalf("AAR invalid password expected 4001, got err=%v rc=%d", err, aaaBad.ResultCode)
	}

	// AAR unknown user -> 5030.
	aaaUnk, err := cli.SendAAR("ghost", "pw", "nas01.example.com;1;102", nil)
	if err != nil || aaaUnk.ResultCode != ResultUserUnknown {
		t.Fatalf("AAR unknown user expected 5030, got err=%v rc=%d", err, aaaUnk.ResultCode)
	}

	// Verify password redaction across BOTH server and client logs.
	for _, entry := range append(sh.snapshot(), ch.snapshot()...) {
		if strings.Contains(entry.RawHex, strings.ToUpper(hex.EncodeToString([]byte("alice123")))) ||
			strings.Contains(strings.ReplaceAll(entry.RawHex, " ", ""), strings.ToUpper(hex.EncodeToString([]byte("alice123")))) {
			t.Fatalf("log RawHex leaked alice123: %+v", entry)
		}
		if strings.Contains(entry.Summary, "alice123") || strings.Contains(entry.Summary, "wrongpw!") {
			t.Fatalf("log Summary leaked password: %+v", entry)
		}
		for _, f := range entry.Fields {
			if strings.Contains(f.Value, "alice123") || strings.Contains(f.Value, "wrongpw!") {
				t.Fatalf("log Field leaked password: %+v", f)
			}
		}
	}

	// STR active session -> 2001, second STR -> 5002.
	sta1, err := cli.SendSTR("nas01.example.com;1;100", "alice", TermLogout)
	if err != nil || sta1.ResultCode != ResultSuccess {
		t.Fatalf("STR active expected 2001, got err=%v rc=%d", err, sta1.ResultCode)
	}
	sta2, err := cli.SendSTR("nas01.example.com;1;100", "alice", TermLogout)
	if err != nil || sta2.ResultCode != ResultUnknownSessionId {
		t.Fatalf("STR repeated expected 5002, got err=%v rc=%d", err, sta2.ResultCode)
	}

	// CCR INITIAL / UPDATE / Exhaustion (4012) / TERMINATION for bob (1000B quota, 600B chunk).
	ccSess := "nas01.example.com;2;200"
	ccaInit, err := cli.SendCCR(CCReqInitial, 0, ccSess, "bob", "13800138002", "data.gprs@example.com", 500, 0, 0, 0, 0, nil)
	if err != nil || ccaInit.ResultCode != ResultSuccess {
		t.Fatalf("CCR INITIAL failed: %v %+v", err, ccaInit)
	}
	ccaUpd, err := cli.SendCCR(CCReqUpdate, 1, ccSess, "bob", "13800138002", "data.gprs@example.com", 500, 0, 1000, 0, 0, nil)
	if err != nil || ccaUpd.ResultCode != ResultCreditLimitReached {
		t.Fatalf("CCR UPDATE after exhausting 1000B expected 4012, got err=%v rc=%d", err, ccaUpd.ResultCode)
	}
	ccaTerm, err := cli.SendCCR(CCReqTermination, 2, ccSess, "bob", "13800138002", "data.gprs@example.com", 0, 0, 0, 0, TermLogout, nil)
	if err != nil || ccaTerm.ResultCode != ResultSuccess {
		t.Fatalf("CCR TERMINATION failed: %v %+v", err, ccaTerm)
	}

	// Server-initiated ASR on active auth session.
	if _, err := cli.SendAAR("alice", "alice123", "nas01.example.com;3;300", nil); err != nil {
		t.Fatal(err)
	}
	if err := srv.SendASR("nas01.example.com;3;300"); err != nil {
		t.Fatalf("SendASR failed: %v", err)
	}
	time.Sleep(60 * time.Millisecond)

	// Unknown command code -> 3001 with E=1.
	unk, err := cli.SendCustom(99999, AppIDCommon, false, []AVPInput{
		{Code: AVPOriginHost, Mandatory: true, DataType: "utf8", Value: "nas01.example.com"},
		{Code: AVPOriginRealm, Mandatory: true, DataType: "utf8", Value: "example.com"},
	})
	if err != nil || unk.ResultCode != ResultCommandUnsupported || !unk.ErrorFlag {
		t.Fatalf("unknown cmd expected 3001 with E=1, got err=%v %+v", err, unk)
	}

	// Ensure zero raw []byte in server & client JSON snapshots.
	assertNoRawByteSlice(t, "server", srv.SnapshotMap())
	assertNoRawByteSlice(t, "client", cli.SnapshotMap())

	// DPR / DPA graceful disconnect.
	dpa, err := cli.SendDPR(DisconnectRebooting)
	if err != nil || dpa.ResultCode != ResultSuccess {
		t.Fatalf("DPR/DPA failed: %v %+v", err, dpa)
	}

	// TX/RX Fields audit.
	assertAllTXRXFields(t, "server", sh.snapshot())
	assertAllTXRXFields(t, "client", ch.snapshot())
}

func TestFaultInjectionAndDisabledCommand(t *testing.T) {
	port := freePort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Governance.DisabledOps = []string{"275"} // disable STR
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "err-3004", Enabled: true, Op: "CCR", Target: "alice", Action: core.FaultErrorCode, ErrorCode: "3004", Remaining: 1},
		{ID: "drop-dwr", Enabled: true, Op: "DWR", Target: "", Action: core.FaultDrop, Remaining: 1},
		{ID: "corrupt-dwr", Enabled: true, Op: "DWR", Target: "", Action: core.FaultCorruptChecksum, Remaining: 1},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.RequestTimeoutMs = 500
	ccfg.AutoReconnect = false
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// Disabled STR -> 3001 E=1.
	sta, err := cli.SendSTR("nas01.example.com;1;9", "alice", TermLogout)
	if err != nil || sta.ResultCode != ResultCommandUnsupported || !sta.ErrorFlag {
		t.Fatalf("disabled STR expected 3001 E=1, got err=%v %+v", err, sta)
	}

	// Fault error_code 3004 -> E=1.
	cca, err := cli.SendCCR(CCReqInitial, 0, "s1", "alice", "", "", 100, 0, 0, 0, 0, nil)
	if err != nil || cca.ResultCode != ResultTooBusy || !cca.ErrorFlag {
		t.Fatalf("fault error_code expected 3004 E=1, got err=%v %+v", err, cca)
	}

	// Fault drop on DWR -> timeout.
	if _, err := cli.SendDWR(); err == nil {
		t.Fatal("expected timeout on dropped DWR")
	}

	// Fault corrupt Version on DWR -> client readLoop flags frame error and disconnects.
	_, _ = cli.SendDWR()
	time.Sleep(100 * time.Millisecond)
	if cli.Status().Connected {
		t.Fatal("expected client disconnect after corrupted Version=2 frame")
	}

	// Verify truncate, delay, and disconnect faults + IP whitelist rejection.
	srv.ApplyGovernance(core.GovernanceConfig{
		MaxConnections:     16,
		IPWhitelistEnabled: false,
		FaultRules: []core.FaultRule{
			{ID: "delay-dwr", Enabled: true, Op: "DWR", Action: core.FaultDelay, DelayMs: 80, Remaining: 1},
			{ID: "trunc-dwr", Enabled: true, Op: "DWR", Action: core.FaultTruncate, Remaining: 1},
			{ID: "disc-dwr", Enabled: true, Op: "DWR", Action: core.FaultDisconnect, Remaining: 1},
		},
	})
	if err := cli.Reconnect(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	t0 := time.Now()
	if dwa, err := cli.SendDWR(); err != nil || dwa.ResultCode != ResultSuccess || time.Since(t0) < 70*time.Millisecond {
		t.Fatalf("delay fault failed: err=%v dwa=%+v elapsed=%v", err, dwa, time.Since(t0))
	}
	// Truncate fault -> server sends half frame, client times out waiting for remaining bytes.
	if _, err := cli.SendDWR(); err == nil {
		t.Fatal("expected timeout error after truncated frame")
	}
	var sawTruncFault bool
	for _, l := range sh.snapshot() {
		if l.Direction == core.DirSYS && l.FC == "FAULT" && strings.Contains(l.Summary, "trunc-dwr") {
			sawTruncFault = true
			break
		}
	}
	if !sawTruncFault {
		t.Fatal("expected server SYS FAULT log for trunc-dwr")
	}
	if err := cli.Reconnect(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	// Disconnect fault -> connection closed immediately.
	_, _ = cli.SendDWR()
	time.Sleep(100 * time.Millisecond)
	if cli.Status().Connected {
		t.Fatal("expected client disconnect after FaultDisconnect rule")
	}

	// IP whitelist rejection.
	srv.ApplyGovernance(core.GovernanceConfig{
		MaxConnections:     16,
		IPWhitelistEnabled: true,
		IPWhitelist:        []string{"10.255.255.1"},
	})
	cli2 := NewClient(&testHost{dir: t.TempDir()})
	ccfg2 := ccfg
	if err := cli2.Start(ccfg2); err == nil {
		_ = cli2.Stop()
		t.Fatal("expected IP whitelist rejection")
	}
}

func TestServerStopPromptlyIdleDisconnectAndReconnect(t *testing.T) {
	port := freePort(t)
	srvDir := t.TempDir()
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("diameter plugin not registered")
	}
	sh1 := &testHost{dir: srvDir}
	srv1, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	if err := srv1.Start(sraw); err != nil {
		t.Fatal(err)
	}
	// Verify diameter-server.json created automatically.
	if _, err := os.Stat(filepath.Join(srvDir, ServerConfigFileName)); err != nil {
		t.Fatalf("expected default config file: %v", err)
	}

	ch := &testHost{dir: t.TempDir()}
	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "autoReconnect": true, "reconnectIntervalMs": 500})
	if err := cli.Start(craw); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	time.Sleep(100 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server Stop() hung (>2s) with open client")
	}

	// Verify server lifecycle logs.
	var gotStart, gotConn, gotDisc, gotStop bool
	for _, l := range sh1.snapshot() {
		if l.Direction != core.DirSYS {
			continue
		}
		switch l.FC {
		case "START":
			gotStart = true
		case "CONNECT":
			gotConn = true
		case "DISCONNECT":
			gotDisc = true
		case "STOP":
			gotStop = true
		}
	}
	if !gotStart || !gotConn || !gotDisc || !gotStop {
		t.Fatalf("missing server SYS logs: start=%v conn=%v disc=%v stop=%v", gotStart, gotConn, gotDisc, gotStop)
	}

	// Wait for idle disconnect detection on client.
	deadline := time.Now().Add(2 * time.Second)
	var clientDisc bool
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && l.FC == "DISCONNECT" {
				clientDisc = true
			}
		}
		if clientDisc {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !clientDisc {
		t.Fatal("client did not detect idle server disconnect")
	}

	// Restart server on same port and verify auto-reconnect.
	sh2 := &testHost{dir: srvDir}
	srv2, err := f.New(core.RoleServer, sh2)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(5 * time.Second)
	var clientReconn bool
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && l.FC == "RECONNECT" && !l.IsError {
				clientReconn = true
			}
		}
		if clientReconn {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !clientReconn {
		t.Fatal("client did not auto-reconnect after server restart")
	}
}
