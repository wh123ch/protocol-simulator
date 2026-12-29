package radius

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
	"strconv"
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

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	clean := strings.Join(strings.Fields(s), "")
	b, err := hex.DecodeString(clean)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func assertAllTXRXFieldsAndMasked(t *testing.T, label string, logs []core.FrameLog, secrets []string) {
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
			t.Fatalf("%s log[%d] %s fc=%q has EMPTY Fields", label, i, l.Direction, l.FC)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Fatalf("%s log[%d] %s field[%d] empty Name", label, i, l.Direction, j)
			}
			for _, sec := range secrets {
				if sec != "" && (strings.Contains(f.Value, sec) || strings.Contains(f.Raw, sec)) {
					t.Fatalf("%s log[%d] %s field %s leaked secret %q", label, i, l.Direction, f.Name, sec)
				}
			}
		}
		for _, sec := range secrets {
			if sec != "" && strings.Contains(l.Summary, sec) {
				t.Fatalf("%s log[%d] %s summary leaked secret %q", label, i, l.Direction, sec)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestRFC2865VectorsAndCodec(t *testing.T) {
	// RFC 2865 §7.1 PAP vector (secret="xyzzy5461", user="nemo", pass="arctangent")
	papReqRaw := mustHex(t, `
		01 00 00 38 0f 40 3f 94 73 97 80 57 bd 83 d5 cb
		98 f4 22 7a 01 06 6e 65 6d 6f 02 12 0d be 70 8d
		93 d4 13 ce 31 96 e4 3f 78 2a 0a ee 04 06 c0 a8
		01 10 05 06 00 00 00 03`)
	papReq, err := DecodePacket(papReqRaw)
	if err != nil {
		t.Fatalf("RFC 2865 §7.1 decode failed: %v", err)
	}
	cipher, _ := papReq.GetAttr(AttrUserPassword)
	plain, err := DecryptUserPassword(cipher, "xyzzy5461", papReq.Authenticator)
	if err != nil || plain != "arctangent" {
		t.Fatalf("RFC 2865 §7.1 PAP decrypt mismatch: got %q err=%v", plain, err)
	}

	papAccRaw := mustHex(t, `
		02 00 00 26 86 fe 22 0e 76 24 ba 2a 10 05 f6 bf
		9b 55 e0 b2 06 06 00 00 00 01 0f 06 00 00 00 00
		0e 06 c0 a8 01 03`)
	papAcc, err := DecodePacket(papAccRaw)
	if err != nil || !VerifyResponseAuth(papAcc, papReq.Authenticator, "xyzzy5461") {
		t.Fatalf("RFC 2865 §7.1 Response Authenticator verify failed: err=%v", err)
	}

	// RFC 2865 §7.2 CHAP vector (secret="xyzzy5461", user="flopsy", chapID=22)
	chapReqRaw := mustHex(t, `
		01 01 00 47 2a ee 86 f0 8d 0d 55 96 9c a5 97 8e
		0d 33 67 a2 01 08 66 6c 6f 70 73 79 03 13 16 e9
		75 57 c3 16 18 58 95 f2 93 ff 63 44 07 72 75 04
		06 c0 a8 01 10 05 06 00 00 00 14 06 06 00 00 00
		02 07 06 00 00 00 01`)
	chapReq, err := DecodePacket(chapReqRaw)
	if err != nil {
		t.Fatalf("RFC 2865 §7.2 decode failed: %v", err)
	}
	chapAccRaw := mustHex(t, `
		02 01 00 38 15 ef bc 7d ab 26 cf a3 dc 34 d9 c0
		3c 86 01 a4 06 06 00 00 00 02 07 06 00 00 00 01
		08 06 ff ff ff fe 0a 06 00 00 00 02 0d 06 00 00
		00 01 0c 06 00 00 05 dc`)
	chapAcc, err := DecodePacket(chapAccRaw)
	if err != nil || !VerifyResponseAuth(chapAcc, chapReq.Authenticator, "xyzzy5461") {
		t.Fatalf("RFC 2865 §7.2 Response Authenticator verify failed: err=%v", err)
	}

	// Trailing padding bytes past Length MUST be ignored (RFC 2865 §3)
	padded := append(append([]byte(nil), papAccRaw...), 0xDE, 0xAD, 0xBE, 0xEF)
	if _, err := DecodePacket(padded); err != nil {
		t.Fatalf("expected trailing padding to be ignored: %v", err)
	}

	// Multi-block >16B PAP password roundtrip (32B, 45B, 128B) + invalid lengths
	ra, _ := RandomAuthenticator()
	for _, pw := range []string{"a", strings.Repeat("X", 16), strings.Repeat("Y", 33), strings.Repeat("Z", 128)} {
		enc, err := EncryptUserPassword(pw, "s3cr3t!", ra)
		if err != nil {
			t.Fatalf("encrypt len=%d failed: %v", len(pw), err)
		}
		if len(enc)%16 != 0 || len(enc) < 16 {
			t.Fatalf("encrypted length invalid: %d", len(enc))
		}
		dec, err := DecryptUserPassword(enc, "s3cr3t!", ra)
		if err != nil || dec != pw {
			t.Fatalf("decrypt len=%d mismatch: got %q err=%v", len(pw), dec, err)
		}
	}
	for _, badLen := range []int{0, 15, 17, 144} {
		if _, err := DecryptUserPassword(make([]byte, badLen), "s3cr3t!", ra); err == nil {
			t.Fatalf("expected error for invalid User-Password len=%d", badLen)
		}
	}

	// VSA (Attr 26) multi-sub-TLV encode/decode
	vsaBytes, err := EncodeVSA(65000, []VSAAttr{
		{Type: 1, Value: []byte("role=admin")},
		{Type: 2, Value: []byte{0x01, 0x02, 0x03}},
	})
	if err != nil {
		t.Fatal(err)
	}
	vid, subs, rawTail, err := DecodeVSA(vsaBytes)
	if err != nil || vid != 65000 || len(subs) != 2 || len(rawTail) != 0 || string(subs[0].Value) != "role=admin" {
		t.Fatalf("VSA decode failed: vid=%d subs=%+v raw=%x err=%v", vid, subs, rawTail, err)
	}

	// CoA-Request Message-Authenticator (RFC 5176 §3.4: 16B zero Auth during HMAC!)
	coa := Packet{Code: CodeCoARequest, Identifier: 9}
	coa.AddText(AttrUserName, "alice")
	coa.AddText(AttrAcctSessionID, "sess-1")
	wire, err := FinalizeRequestPacket(&coa, "testing123", true)
	if err != nil {
		t.Fatal(err)
	}
	present, valid, err := VerifyMessageAuthenticator(wire, [16]byte{}, "testing123")
	if err != nil || !present || !valid {
		t.Fatalf("CoA Message-Authenticator verify failed: present=%v valid=%v err=%v", present, valid, err)
	}
	decodedCoA, _ := DecodePacket(wire)
	if !VerifyAccountingRequestAuth(decodedCoA, "testing123") {
		t.Fatal("CoA Request Authenticator verify failed")
	}

	// Tampering Message-Authenticator must fail verification
	tampered := append([]byte(nil), wire...)
	tampered[len(tampered)-1] ^= 0x01
	_, valid, _ = VerifyMessageAuthenticator(tampered, [16]byte{}, "testing123")
	if valid {
		t.Fatal("expected tampered Message-Authenticator to fail")
	}

	// DescribeRADIUSPacket must NEVER return empty Fields and MUST redact Attr 2 in RawHex & Fields
	redacted := RedactPacketForHex(papReqRaw)
	if bytes.Equal(redacted[28:44], papReqRaw[28:44]) {
		t.Fatal("expected RedactPacketForHex to zero User-Password bytes")
	}
	sum, _, papFields, _ := DescribeRADIUSPacket(papReqRaw, "AUTH")
	if strings.Contains(sum, "arctangent") || strings.Contains(sum, "xyzzy5461") {
		t.Fatalf("DescribeRADIUSPacket summary leaked secret/password: %q", sum)
	}
	for _, f := range papFields {
		if f.Name == "Attr.User-Password (2)" && !strings.Contains(f.Value, "***") {
			t.Fatalf("expected masked User-Password field, got %+v", f)
		}
	}
	for _, sample := range [][]byte{
		{}, {0x01}, {0x01, 0x02, 0x00, 0x20}, {0xFF, 0x01, 0x00, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		papReqRaw, papAccRaw, chapReqRaw, wire,
	} {
		_, _, fields, _ := DescribeRADIUSPacket(sample, "TEST")
		if len(fields) == 0 {
			t.Fatalf("DescribeRADIUSPacket(%x) returned empty Fields", sample)
		}
		for _, f := range fields {
			if f.Name == "" {
				t.Fatalf("DescribeRADIUSPacket(%x) returned field with empty Name", sample)
			}
		}
	}
}

func TestRADIUSE2EAuthAcctCoADisconnectAndSecurity(t *testing.T) {
	authPort := freeUDPPort(t)
	acctPort := freeUDPPort(t)
	coaPort := freeUDPPort(t)

	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = authPort
	scfg.AcctPort = acctPort
	scfg.CoAPort = coaPort
	scfg.SendMessageAuth = true
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() {
		done := make(chan struct{})
		go func() { _ = srv.Stop(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("RADIUS server Stop() hung")
		}
	}()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = authPort
	ccfg.AcctPort = acctPort
	ccfg.CoAPort = coaPort
	ccfg.Secret = "testing123"
	ccfg.TimeoutSec = 1
	ccfg.MaxRetries = 0
	ccfg.SendMessageAuth = true
	ccfg.VerifyResponseAuth = true
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}

	// 1. PAP Accept (alice) + Message-Authenticator verified
	res, err := cli.AuthPAP(PAPAuthRequest{Username: "alice", Password: "alicepass"})
	if err != nil || res.ResponseCode != CodeAccessAccept || !res.AuthOK || res.MsgAuthOK != "OK" {
		t.Fatalf("PAP alice failed: res=%+v err=%v", res, err)
	}
	if !strings.Contains(res.AttrsSummary, "10.10.0.10") || !strings.Contains(res.AttrsSummary, "staff-acl") {
		t.Fatalf("expected Framed-IP and Filter-Id in Accept, got %q", res.AttrsSummary)
	}

	// 2. PAP multi-block >16B password (bob) + VSA Attr 26
	res, err = cli.AuthPAP(PAPAuthRequest{Username: "bob", Password: "bob-long-password-over-16-bytes!"})
	if err != nil || res.ResponseCode != CodeAccessAccept || !strings.Contains(res.AttrsSummary, "Vendor-ID=65000") {
		t.Fatalf("PAP bob >16B + VSA failed: res=%+v err=%v", res, err)
	}

	// 3. PAP Reject
	res, err = cli.AuthPAP(PAPAuthRequest{Username: "alice", Password: "wrongpassword"})
	if err != nil || res.ResponseCode != CodeAccessReject {
		t.Fatalf("expected PAP reject, got res=%+v err=%v", res, err)
	}

	// 4. CHAP Accept (implicit ReqAuth challenge + explicit Attr 60 challenge) + Reject
	res, err = cli.AuthCHAP(CHAPAuthRequest{Username: "alice", Password: "alicepass", CHAPID: 7})
	if err != nil || res.ResponseCode != CodeAccessAccept || res.MsgAuthOK != "OK" {
		t.Fatalf("CHAP implicit failed: res=%+v err=%v", res, err)
	}
	res, err = cli.AuthCHAP(CHAPAuthRequest{Username: "alice", Password: "alicepass", CHAPID: 9, ChallengeHex: "0102030405060708090A"})
	if err != nil || res.ResponseCode != CodeAccessAccept {
		t.Fatalf("CHAP explicit challenge failed: res=%+v err=%v", res, err)
	}
	res, err = cli.AuthCHAP(CHAPAuthRequest{Username: "alice", Password: "bad", CHAPID: 10})
	if err != nil || res.ResponseCode != CodeAccessReject {
		t.Fatalf("expected CHAP reject, got res=%+v err=%v", res, err)
	}

	// 5. Access-Challenge two-step OTP flow (otpuser)
	chRes, err := cli.AuthPAP(PAPAuthRequest{Username: "otpuser", Password: "otp123"})
	if err != nil || chRes.ResponseCode != CodeAccessChallenge || chRes.StateHex == "" {
		t.Fatalf("expected Access-Challenge with State, got res=%+v err=%v", chRes, err)
	}
	otpRes, err := cli.AuthPAP(PAPAuthRequest{Username: "otpuser", Password: "654321", StateHex: chRes.StateHex})
	if err != nil || otpRes.ResponseCode != CodeAccessAccept {
		t.Fatalf("expected OTP follow-up Accept, got res=%+v err=%v", otpRes, err)
	}

	// 6. Accounting Start -> Interim-Update -> Stop
	acRes, err := cli.SendAcct(AcctRequest{
		Username: "alice", SessionID: "sid-1001", StatusType: AcctStatusStart, FramedIP: "10.10.0.10",
	})
	if err != nil || acRes.ResponseCode != CodeAccountingResponse || !acRes.AuthOK {
		t.Fatalf("Acct Start failed: res=%+v err=%v", acRes, err)
	}

	// 7. CoA-Request updates active session filterId & sessionTimeout
	coaRes, err := cli.SendDynamicAuth(DynamicAuthRequest{
		IsDisconnect: false, Username: "alice", SessionID: "sid-1001", FilterID: "vip-acl", SessionTimeout: 7200,
	})
	if err != nil || coaRes.ResponseCode != CodeCoAACK || coaRes.MsgAuthOK != "OK" {
		t.Fatalf("CoA failed: res=%+v err=%v", coaRes, err)
	}
	snap := srv.SnapshotMap()
	accts := snap["acctRecords"].([]AcctRecord)
	if len(accts) != 1 || accts[0].FilterID != "vip-acl" || accts[0].SessionTimeout != 7200 || !accts[0].Active {
		t.Fatalf("CoA did not update acct session: %+v", accts)
	}

	// 8. Disconnect-Request terminates active session; duplicate Disconnect returns NAK 503
	dmRes, err := cli.SendDynamicAuth(DynamicAuthRequest{IsDisconnect: true, SessionID: "sid-1001"})
	if err != nil || dmRes.ResponseCode != CodeDisconnectACK {
		t.Fatalf("Disconnect failed: res=%+v err=%v", dmRes, err)
	}
	dmRes2, err := cli.SendDynamicAuth(DynamicAuthRequest{IsDisconnect: true, SessionID: "sid-1001"})
	if err != nil || dmRes2.ResponseCode != CodeDisconnectNAK || !strings.Contains(dmRes2.Error, "503") {
		t.Fatalf("expected Disconnect-NAK 503, got res=%+v err=%v", dmRes2, err)
	}

	// 9. Accounting Stop record
	acStop, err := cli.SendAcct(AcctRequest{
		Username: "alice", SessionID: "sid-1001", StatusType: AcctStatusStop,
		InputOctets: 12345, OutputOctets: 67890, SessionTime: 120, TerminateCause: AcctTermUserRequest,
	})
	if err != nil || acStop.ResponseCode != CodeAccountingResponse {
		t.Fatalf("Acct Stop failed: res=%+v err=%v", acStop, err)
	}

	// 10. Tampered Message-Authenticator + malformed short packet -> silently discarded (no reply)
	rawConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	srvAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:"+strconv.Itoa(authPort))
	ra, _ := RandomAuthenticator()
	badPkt := Packet{Code: CodeAccessRequest, Identifier: 250, Authenticator: ra}
	badPkt.AddText(AttrUserName, "alice")
	encPW, _ := EncryptUserPassword("alicepass", "testing123", ra)
	badPkt.AddAttr(AttrUserPassword, encPW)
	wire, _ := FinalizeRequestPacket(&badPkt, "testing123", true)
	wire[len(wire)-1] ^= 0xFF // corrupt Message-Authenticator HMAC-MD5
	_, _ = rawConn.WriteToUDP(wire, srvAddr)
	_, _ = rawConn.WriteToUDP([]byte{0x01, 0x02, 0x03}, srvAddr) // short malformed packet
	_ = rawConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 1024)
	if n, _, rerr := rawConn.ReadFromUDP(buf); rerr == nil {
		t.Fatalf("expected silent discard for tampered MsgAuth/short pkt, got %dB", n)
	}

	_ = cli.Stop()

	// Check logs: non-empty Fields + secret/password redaction
	sensitive := []string{"testing123", "alicepass", "bob-long-password-over-16-bytes!", "otp123", "654321"}
	assertAllTXRXFieldsAndMasked(t, "radius/server", sh.snapshot(), sensitive)
	assertAllTXRXFieldsAndMasked(t, "radius/client", ch.snapshot(), sensitive)
}

func TestPluginPortOverrideSkipsExtraPorts(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("radius plugin not registered")
	}
	port := freeUDPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	inst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp"})
	if err := inst.Start(raw); err != nil {
		t.Fatalf("Start with random port only failed: %v", err)
	}
	snapAny, err := inst.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	snap := snapAny.(map[string]any)
	cfg := snap["config"].(ServerConfig)
	if cfg.AcctPort != 0 || cfg.CoAPort != 0 {
		t.Fatalf("expected acctPort=0 and coaPort=0 when only port overridden, got acct=%d coa=%d", cfg.AcctPort, cfg.CoAPort)
	}
	done := make(chan struct{})
	go func() { _ = inst.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("plugin Stop() hung")
	}
}
