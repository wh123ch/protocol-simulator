package bfd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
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

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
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
		t.Fatalf("%s Stop() HUNG (>2s)", label)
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
			t.Fatalf("%s log[%d] %s fc=%q has EMPTY Fields", label, i, l.Direction, l.FC)
		}
		for j, f := range l.Fields {
			if strings.TrimSpace(f.Name) == "" {
				t.Fatalf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestControlPacketEncodeDecodeAndAuthRedaction(t *testing.T) {
	// 1. Standard 24-byte control packet round-trip.
	pkt := ControlPacket{
		Version:             Version1,
		Diag:                DiagControlDetectionExpired,
		State:               StateUp,
		Poll:                true,
		ControlPlaneIndep:   true,
		DetectMult:          5,
		MyDiscr:             0x11223344,
		YourDiscr:           0x55667788,
		DesiredMinTxUs:      50_000,
		RequiredMinRxUs:     100_000,
		RequiredMinEchoRxUs: 250_000,
	}
	raw, err := pkt.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != HeaderSize || raw[3] != HeaderSize {
		t.Fatalf("expected 24B control packet, got len=%d Length=%d", len(raw), raw[3])
	}
	if raw[0] != ((1 << 5) | 1) {
		t.Fatalf("unexpected byte0: 0x%02X", raw[0])
	}
	if raw[1] != ((StateUp << 6) | FlagP | FlagC) {
		t.Fatalf("unexpected byte1: 0x%02X", raw[1])
	}
	dec, err := DecodeControlPacket(raw)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Version != 1 || dec.Diag != 1 || dec.State != StateUp || !dec.Poll || dec.Final || !dec.ControlPlaneIndep ||
		dec.AuthPresent || dec.Demand || dec.Multipoint || dec.DetectMult != 5 || dec.MyDiscr != 0x11223344 ||
		dec.YourDiscr != 0x55667788 || dec.DesiredMinTxUs != 50_000 || dec.RequiredMinRxUs != 100_000 ||
		dec.RequiredMinEchoRxUs != 250_000 {
		t.Fatalf("decoded mismatch: %+v", dec)
	}
	if code, msg := ValidateControlPacket(dec, len(raw)); code != "" {
		t.Fatalf("unexpected validation failure: %s (%s)", code, msg)
	}

	// 2. Simple Password auth (Type 1) encode/decode + strict redaction check.
	secret := "S3cr3tBFD!"
	authPkt := ControlPacket{
		Version:         Version1,
		State:           StateDown,
		DetectMult:      3,
		MyDiscr:         0xAABBCCDD,
		DesiredMinTxUs:  1_000_000,
		RequiredMinRxUs: 1_000_000,
		Auth: &AuthSection{
			Type:     AuthSimplePassword,
			KeyID:    7,
			Password: secret,
		},
	}
	authRaw, err := authPkt.Encode()
	if err != nil {
		t.Fatal(err)
	}
	wantLen := HeaderSize + 3 + len(secret)
	if len(authRaw) != wantLen || authRaw[3] != uint8(wantLen) || (authRaw[1]&FlagA) == 0 {
		t.Fatalf("unexpected auth packet len=%d Length=%d byte1=0x%02X", len(authRaw), authRaw[3], authRaw[1])
	}
	decAuth, err := DecodeControlPacket(authRaw)
	if err != nil {
		t.Fatal(err)
	}
	if !decAuth.AuthPresent || decAuth.Auth == nil || decAuth.Auth.Type != AuthSimplePassword || decAuth.Auth.KeyID != 7 || decAuth.Auth.Password != secret {
		t.Fatalf("auth decode mismatch: %+v", decAuth.Auth)
	}
	safeHex := SafeRawHex(authRaw, false)
	secretHex := strings.ToUpper(hex.EncodeToString([]byte(secret)))
	if strings.Contains(safeHex, secret) || strings.Contains(strings.ToUpper(safeHex), secretHex) {
		t.Fatalf("SafeRawHex leaked Simple Password: %s", safeHex)
	}
	if !strings.Contains(safeHex, "**") {
		t.Fatalf("expected ** redaction markers in SafeRawHex: %s", safeHex)
	}
	sum, _, fields, _ := DescribeControlPacket(authRaw)
	if strings.Contains(sum, secret) || strings.Contains(strings.ToUpper(sum), secretHex) {
		t.Fatalf("summary leaked password: %s", sum)
	}
	for _, f := range fields {
		if strings.Contains(f.Raw, secret) || strings.Contains(f.Value, secret) ||
			strings.Contains(strings.ToUpper(f.Raw), secretHex) || strings.Contains(strings.ToUpper(f.Value), secretHex) {
			t.Fatalf("field %s leaked password: %+v", f.Name, f)
		}
	}

	// 3. Keyed MD5 / SHA1 codec + redaction check.
	md5Digest := bytes.Repeat([]byte{0xAB}, 16)
	md5Raw, err := (ControlPacket{
		Version: Version1, State: StateUp, DetectMult: 3, MyDiscr: 1, YourDiscr: 2,
		DesiredMinTxUs: 100000, RequiredMinRxUs: 100000,
		Auth: &AuthSection{Type: AuthKeyedMD5, KeyID: 2, Sequence: 42, Digest: md5Digest},
	}).Encode()
	if err != nil || len(md5Raw) != 48 {
		t.Fatalf("MD5 encode failed: len=%d err=%v", len(md5Raw), err)
	}
	if strings.Contains(SafeRawHex(md5Raw, false), strings.Repeat("AB", 16)) {
		t.Fatal("SafeRawHex leaked MD5 digest")
	}
	sha1Digest := bytes.Repeat([]byte{0xCD}, 20)
	sha1Raw, err := (ControlPacket{
		Version: Version1, State: StateUp, DetectMult: 3, MyDiscr: 1, YourDiscr: 2,
		DesiredMinTxUs: 100000, RequiredMinRxUs: 100000,
		Auth: &AuthSection{Type: AuthKeyedSHA1, KeyID: 3, Sequence: 99, Digest: sha1Digest},
	}).Encode()
	if err != nil || len(sha1Raw) != 52 {
		t.Fatalf("SHA1 encode failed: len=%d err=%v", len(sha1Raw), err)
	}
	if strings.Contains(SafeRawHex(sha1Raw, false), strings.Repeat("CD", 20)) {
		t.Fatal("SafeRawHex leaked SHA1 digest")
	}

	// 4. Short/invalid packets must always produce non-empty Fields with isErr=true.
	badVers := append([]byte(nil), raw...)
	badVers[0] = (2 << 5) | 0
	badLen := append([]byte(nil), raw...)
	badLen[3] = 20
	bothPF := append([]byte(nil), raw...)
	bothPF[1] |= FlagP | FlagF
	for _, sample := range [][]byte{{}, {0x20}, {0x20, 0x40}, raw[:12], badVers, badLen, bothPF} {
		_, _, flds, isErr := DescribeControlPacket(sample)
		if !isErr || len(flds) == 0 {
			t.Fatalf("sample len=%d expected isErr=true & non-empty Fields, got isErr=%v len=%d", len(sample), isErr, len(flds))
		}
	}
	// JSON view structs must not contain any []byte / secret password fields.
	b, _ := json.Marshal(SessionView{AuthType: AuthSimplePassword, AuthKeyID: 7})
	if strings.Contains(string(b), "password") || strings.Contains(string(b), "Password") {
		t.Fatalf("SessionView JSON unexpectedly exposes password field: %s", b)
	}
}

func TestBFD3WayHandshakePollFinalMultiSessionEchoAndStop(t *testing.T) {
	ctrlPort := freeUDPPort(t)
	echoPort := freeUDPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch1 := &captureHost{dir: t.TempDir()}
	ch2 := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = ctrlPort
	scfg.EchoEnabled = true
	scfg.EchoPort = echoPort
	scfg.DesiredMinTxUs = 50_000
	scfg.RequiredMinRxUs = 50_000
	scfg.RequiredMinEchoRxUs = 100_000
	scfg.DetectMult = 3
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "bfd/server", srv.Stop)

	cli1 := NewClient(ch1)
	ccfg1 := DefaultClientConfig()
	ccfg1.Host = "127.0.0.1"
	ccfg1.Port = ctrlPort
	ccfg1.EchoPort = echoPort
	ccfg1.MyDiscriminator = 0x20000011
	ccfg1.DesiredMinTxUs = 50_000
	ccfg1.RequiredMinRxUs = 50_000
	ccfg1.DetectMult = 3
	if err := cli1.Start(ccfg1); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "bfd/client1", cli1.Stop)

	// 1. Verify full Down -> Init -> Up 3-way handshake on BOTH sides.
	waitUntil(t, 1500*time.Millisecond, "client1 & server Up", func() bool {
		cs := cli1.SnapshotMap()["session"].(*SessionView)
		ss := srv.SnapshotMap()["sessions"].([]SessionView)
		return cs.State == StateUp && len(ss) == 1 && ss[0].State == StateUp
	})

	// 2. Verify concurrent second client session demultiplexed by discriminator.
	cli2 := NewClient(ch2)
	ccfg2 := ccfg1
	ccfg2.MyDiscriminator = 0x20000022
	if err := cli2.Start(ccfg2); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "bfd/client2", cli2.Stop)

	waitUntil(t, 1500*time.Millisecond, "2 concurrent server sessions Up", func() bool {
		ss := srv.SnapshotMap()["sessions"].([]SessionView)
		if len(ss) != 2 {
			return false
		}
		return ss[0].State == StateUp && ss[1].State == StateUp && ss[0].LocalDiscr != ss[1].LocalDiscr
	})

	// 3. Poll/Final dynamic interval renegotiation from client1.
	if err := cli1.PollChange(PollUpdate{
		DesiredMinTxUs:  120_000,
		RequiredMinRxUs: 80_000,
		DetectMult:      4,
	}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 1500*time.Millisecond, "Poll/Final renegotiation complete", func() bool {
		cs := cli1.SnapshotMap()["session"].(*SessionView)
		return !cs.PollActive && cs.ActiveTxUs == 120_000 && cs.ActiveRxUs == 80_000 && cs.DetectMult == 4
	})

	// Verify server observed new TX/RX/Mult and sent Final reply.
	waitUntil(t, 1000*time.Millisecond, "server updated peer params & sent Final", func() bool {
		ss := srv.SnapshotMap()["sessions"].([]SessionView)
		for _, s := range ss {
			if s.RemoteDiscr == 0x20000011 && s.RemoteMinTxUs == 120_000 && s.RemoteMinRxUs == 80_000 && s.RemoteDetectMult == 4 {
				return srv.pollReplyCnt.Load() >= 1
			}
		}
		return false
	})

	// 4. Echo UDP loopback test (RFC 5881 §4).
	echoRes, err := cli1.EchoTest(echoPort)
	if err != nil {
		t.Fatalf("EchoTest failed: %v", err)
	}
	if !echoRes.Valid || echoRes.PayloadLen != EchoPayloadSize {
		t.Fatalf("unexpected EchoResult: %+v", echoRes)
	}

	// 5. AdminDown transition propagates Down (Diag=3) to peer, then recovery re-establishes Up.
	if err := cli1.SetAdminDown(true, DiagAdminDown); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 1500*time.Millisecond, "server sees client1 AdminDown -> Down(Diag=3)", func() bool {
		ss := srv.SnapshotMap()["sessions"].([]SessionView)
		for _, s := range ss {
			if s.RemoteDiscr == 0x20000011 {
				return s.State == StateDown && s.Diag == DiagNeighborSignaledDown
			}
		}
		return false
	})
	if err := cli1.SetAdminDown(false, 0); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 1500*time.Millisecond, "client1 recovers back to Up", func() bool {
		cs := cli1.SnapshotMap()["session"].(*SessionView)
		return cs.State == StateUp
	})

	// 6. Stop cleanly < 2s and audit every TX/RX FrameLog Fields.
	mustStopWithin(t, "bfd/client1", cli1.Stop)
	mustStopWithin(t, "bfd/client2", cli2.Stop)
	mustStopWithin(t, "bfd/server", srv.Stop)
	assertAllTXRXFields(t, "bfd/server", sh.snapshot())
	assertAllTXRXFields(t, "bfd/client1", ch1.snapshot())
	assertAllTXRXFields(t, "bfd/client2", ch2.snapshot())
}

func TestBFDDetectionTimeoutFaultInjectionAuthAndBilingual(t *testing.T) {
	// 1. Detection Timeout (Diag=1) via ServerGov drop rule.
	port := freeUDPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.EchoEnabled = false
	scfg.DesiredMinTxUs = 40_000
	scfg.RequiredMinRxUs = 40_000
	scfg.DetectMult = 3 // ~120ms detection time
	scfg.JitterEnabled = false
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "bfd/timeout-server", srv.Stop)

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.DesiredMinTxUs = 40_000
	ccfg.RequiredMinRxUs = 40_000
	ccfg.DetectMult = 3
	ccfg.JitterEnabled = false
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "bfd/timeout-client", cli.Stop)

	waitUntil(t, 1000*time.Millisecond, "initial Up before drop fault", func() bool {
		return cli.SnapshotMap()["session"].(*SessionView).State == StateUp
	})

	// Fault injection: drop all packets -> both sides must expire to Down with Diag=1.
	gov := srv.GetConfig().Governance
	gov.FaultRules = []core.FaultRule{
		{ID: "drop-all", Enabled: true, Op: "*", Action: core.FaultDrop},
	}
	srv.ApplyGovernance(gov)

	waitUntil(t, 1000*time.Millisecond, "client & server detection timeout Diag=1", func() bool {
		cs := cli.SnapshotMap()["session"].(*SessionView)
		ss := srv.SnapshotMap()["sessions"].([]SessionView)
		return cs.State == StateDown && cs.Diag == DiagControlDetectionExpired &&
			len(ss) == 1 && ss[0].State == StateDown && ss[0].Diag == DiagControlDetectionExpired
	})

	// Clear drop and verify corrupt_checksum (Vers=6), truncate, and error_code (Diag=5).
	baseHits := srv.SnapshotMap()["stats"].(map[string]any)["faultHits"].(uint64)
	gov.FaultRules = []core.FaultRule{
		{ID: "corrupt-vers", Enabled: true, Op: "*", Action: core.FaultCorruptChecksum, Remaining: 1},
	}
	srv.ApplyGovernance(gov)
	waitUntil(t, 1000*time.Millisecond, "corrupt_checksum fault hit", func() bool {
		return srv.SnapshotMap()["stats"].(map[string]any)["faultHits"].(uint64) >= baseHits+1
	})

	baseHits = srv.SnapshotMap()["stats"].(map[string]any)["faultHits"].(uint64)
	gov.FaultRules = []core.FaultRule{
		{ID: "trunc-pkt", Enabled: true, Op: "*", Action: core.FaultTruncate, Remaining: 1},
	}
	srv.ApplyGovernance(gov)
	waitUntil(t, 1000*time.Millisecond, "truncate fault hit", func() bool {
		return srv.SnapshotMap()["stats"].(map[string]any)["faultHits"].(uint64) >= baseHits+1
	})

	baseHits = srv.SnapshotMap()["stats"].(map[string]any)["faultHits"].(uint64)
	gov.FaultRules = []core.FaultRule{
		{ID: "err-diag", Enabled: true, Op: "*", Action: core.FaultErrorCode, ErrorCode: "5", Remaining: 1},
	}
	srv.ApplyGovernance(gov)
	waitUntil(t, 1000*time.Millisecond, "error_code Diag=5 fault hit", func() bool {
		return srv.SnapshotMap()["stats"].(map[string]any)["faultHits"].(uint64) >= baseHits+1
	})

	// 2. Simple Password auth E2E + log redaction verification.
	mustStopWithin(t, "bfd/timeout-client", cli.Stop)
	mustStopWithin(t, "bfd/timeout-server", srv.Stop)

	authPort := freeUDPPort(t)
	ash := &captureHost{dir: t.TempDir()}
	ach := &captureHost{dir: t.TempDir()}
	pw := "TopSecret99"

	asrv := NewServer(ash)
	asc := DefaultServerConfig()
	asc.Host = "127.0.0.1"
	asc.Port = authPort
	asc.EchoEnabled = false
	asc.AuthType = AuthSimplePassword
	asc.AuthKeyID = 9
	asc.AuthPassword = pw
	asc.DesiredMinTxUs = 50_000
	asc.RequiredMinRxUs = 50_000
	if err := asrv.Start(asc); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "bfd/auth-server", asrv.Stop)

	// Wrong password client must be rejected (no session created, authFail incremented).
	badCli := NewClient(&captureHost{dir: t.TempDir()})
	bc := DefaultClientConfig()
	bc.Host = "127.0.0.1"
	bc.Port = authPort
	bc.AuthType = AuthSimplePassword
	bc.AuthKeyID = 9
	bc.AuthPassword = "WrongPassword"
	bc.DesiredMinTxUs = 50_000
	bc.RequiredMinRxUs = 50_000
	if err := badCli.Start(bc); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 800*time.Millisecond, "server auth failure recorded", func() bool {
		return asrv.authFailCnt.Load() >= 1
	})
	_ = badCli.Stop()
	if len(asrv.SnapshotMap()["sessions"].([]SessionView)) != 0 {
		t.Fatal("unauthenticated session must not be retained on server")
	}

	// Correct password client reaches Up and NEVER leaks pw into logs.
	acli := NewClient(ach)
	ac := DefaultClientConfig()
	ac.Host = "127.0.0.1"
	ac.Port = authPort
	ac.AuthType = AuthSimplePassword
	ac.AuthKeyID = 9
	ac.AuthPassword = pw
	ac.DesiredMinTxUs = 50_000
	ac.RequiredMinRxUs = 50_000
	if err := acli.Start(ac); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 1500*time.Millisecond, "authenticated session Up", func() bool {
		return acli.SnapshotMap()["session"].(*SessionView).State == StateUp
	})
	_ = acli.Stop()
	_ = asrv.Stop()

	pwHex := strings.ToUpper(hex.EncodeToString([]byte(pw)))
	for _, logSet := range [][]core.FrameLog{ash.snapshot(), ach.snapshot()} {
		for _, l := range logSet {
			if strings.Contains(l.RawHex, pw) || strings.Contains(strings.ToUpper(l.RawHex), pwHex) ||
				strings.Contains(l.Summary, pw) {
				t.Fatalf("password leaked in FrameLog: %+v", l)
			}
			for _, f := range l.Fields {
				if strings.Contains(f.Raw, pw) || strings.Contains(f.Value, pw) ||
					strings.Contains(strings.ToUpper(f.Raw), pwHex) {
					t.Fatalf("password leaked in FieldDetail: %+v", f)
				}
			}
		}
	}

	// 3. Bilingual check (zh-CN default vs en-US).
	prev := core.GetLanguage()
	defer core.SetLanguage(prev)
	core.SetLanguage(core.LangZhCN)
	zhDiag := DiagName(DiagControlDetectionExpired)
	core.SetLanguage(core.LangEnUS)
	enDiag := DiagName(DiagControlDetectionExpired)
	if zhDiag == enDiag || !strings.Contains(zhDiag, "超时") || !strings.Contains(enDiag, "Expired") {
		t.Fatalf("bilingual DiagName mismatch: zh=%q en=%q", zhDiag, enDiag)
	}

	// 4. ConfigProvider persistence check.
	f := &factory{}
	if f.Info().ID != "bfd" || f.Info().DefaultPort != 3784 {
		t.Fatalf("unexpected Info(): %+v", f.Info())
	}
	if f.DefaultConfigFileName(core.RoleServer) != ServerConfigFileName {
		t.Fatalf("unexpected config filename: %q", f.DefaultConfigFileName(core.RoleServer))
	}
	inst, err := f.New(core.RoleServer, &captureHost{dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := inst.Invoke("get_snapshot", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.(map[string]any)["configPath"]; !ok {
		t.Fatal("missing configPath in server snapshot")
	}

	// 5. Multi-hop forbids Echo (RFC 5883 §3).
	mhCli := NewClient(&captureHost{dir: t.TempDir()})
	mhc := DefaultClientConfig()
	mhc.SessionMode = SessionModeMultiHop
	mhc.Port = freeUDPPort(t)
	if err := mhCli.Start(mhc); err != nil {
		t.Fatal(err)
	}
	if _, err := mhCli.EchoTest(DefaultEchoPort); err == nil {
		t.Fatal("expected EchoTest error in multi-hop mode")
	}
	_ = mhCli.Stop()
}
