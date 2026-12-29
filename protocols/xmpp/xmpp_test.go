package xmpp

import (
	"bufio"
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

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) {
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields (rawHex=%q)", label, i, l.Direction, l.FC, l.Summary, l.RawHex)
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s fc=%q field[%d] has EMPTY Name (%+v)", label, i, l.Direction, l.FC, j, f)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func hasSysLog(logs []core.FrameLog, fcMatch string) bool {
	for _, l := range logs {
		if l.Direction != core.DirSYS {
			continue
		}
		if strings.Contains(strings.ToUpper(l.FC), strings.ToUpper(fcMatch)) {
			return true
		}
	}
	return false
}

func hasSysLogNoErr(logs []core.FrameLog, fcMatch string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && !l.IsError && strings.Contains(strings.ToUpper(l.FC), strings.ToUpper(fcMatch)) {
			return true
		}
	}
	return false
}

func startTestServer(t *testing.T, dir string, port int, override func(*ServerConfig)) (*Server, *captureHost) {
	t.Helper()
	sh := &captureHost{dir: dir}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.CertsDir = filepath.Join(dir, DefaultCertsDirName)
	if override != nil {
		override(&cfg)
	}
	if err := srv.Start(cfg); err != nil {
		t.Fatalf("start server: %v", err)
	}
	return srv, sh
}

func TestStartTLSAndScramSHA1AndResourceBind(t *testing.T) {
	dir := t.TempDir()
	port := freeTCPPort(t)
	srv, sh := startTestServer(t, dir, port, func(c *ServerConfig) {
		c.TLSPolicy = TLSPolicyRequired
	})
	defer func() { _ = srv.Stop() }()

	// Certs auto-generated on disk.
	if _, err := os.Stat(filepath.Join(dir, DefaultCertsDirName, certFileName)); err != nil {
		t.Fatalf("expected auto-generated cert: %v", err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Port = port
	ccfg.TLSMode = ClientTLSStartTLS
	ccfg.SASLMechanism = SASLScramSHA1
	ccfg.Resource = "laptop"
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client start failed: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	st := cli.Status()
	if !st.Connected || !st.TLSActive || st.SASLMechanism != SASLScramSHA1 {
		t.Fatalf("unexpected client status: %+v", st)
	}
	if st.JID != "alice@example.com/laptop" {
		t.Fatalf("expected full JID alice@example.com/laptop, got %q", st.JID)
	}

	// Ping & disco#info.
	rtt, err := cli.Ping("")
	if err != nil || rtt < 0 {
		t.Fatalf("ping failed: rtt=%v err=%v", rtt, err)
	}
	info, err := cli.DiscoInfo("")
	if err != nil {
		t.Fatalf("disco#info failed: %v", err)
	}
	feats, _ := info["features"].([]string)
	foundPing := false
	for _, f := range feats {
		if f == NSPing {
			foundPing = true
		}
	}
	if !foundPing {
		t.Fatalf("disco#info missing %s: %+v", NSPing, info)
	}

	_ = cli.Stop()
	_ = srv.Stop()

	assertAllTXRXHaveFields(t, "scram-tls/server", sh.snapshot())
	assertAllTXRXHaveFields(t, "scram-tls/client", ch.snapshot())
}

func TestPlainAuthAndPasswordRedaction(t *testing.T) {
	dir := t.TempDir()
	port := freeTCPPort(t)
	srv, sh := startTestServer(t, dir, port, func(c *ServerConfig) {
		c.TLSPolicy = TLSPolicyOptional
		c.AllowPlainWithoutTLS = true
	})
	defer func() { _ = srv.Stop() }()

	secret := "alice123"
	secretB64 := encodeSASLPlain("", "alice", secret)

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Port = port
	ccfg.TLSMode = ClientTLSDisabled
	ccfg.SASLMechanism = SASLPlain
	ccfg.Password = secret
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("PLAIN client start failed: %v", err)
	}
	_ = cli.Stop()
	_ = srv.Stop()

	// Ensure neither base64 secret nor raw password leaks anywhere in TX/RX logs.
	checkRedacted := func(label string, logs []core.FrameLog) {
		sawAuth := false
		for _, l := range logs {
			if l.FC == "SASL_AUTH" {
				sawAuth = true
			}
			if strings.Contains(l.Summary, secretB64) || strings.Contains(l.Summary, secret) {
				t.Errorf("%s summary leaked secret: %q", label, l.Summary)
			}
			for _, f := range l.Fields {
				if strings.Contains(f.Raw, secretB64) || strings.Contains(f.Raw, secret) ||
					strings.Contains(f.Value, secretB64) || strings.Contains(f.Value, secret) {
					t.Errorf("%s field %+v leaked secret!", label, f)
				}
			}
			if strings.Contains(strings.ToUpper(l.RawHex), strings.ToUpper(fmt.Sprintf("%x", secretB64))) {
				t.Errorf("%s RawHex leaked base64 secret!", label)
			}
		}
		if !sawAuth {
			t.Errorf("%s did not record SASL_AUTH log", label)
		}
		assertAllTXRXHaveFields(t, label, logs)
	}
	checkRedacted("plain/server", sh.snapshot())
	checkRedacted("plain/client", ch.snapshot())
}

func TestWrongPasswordNotAuthorized(t *testing.T) {
	dir := t.TempDir()
	port := freeTCPPort(t)
	srv, sh := startTestServer(t, dir, port, nil)
	defer func() { _ = srv.Stop() }()

	// Test both PLAIN and SCRAM-SHA-1 wrong password.
	for _, mech := range []string{SASLPlain, SASLScramSHA1} {
		ch := &captureHost{dir: t.TempDir()}
		cli := NewClient(ch)
		ccfg := DefaultClientConfig()
		ccfg.Port = port
		ccfg.TLSMode = ClientTLSDisabled
		ccfg.SASLMechanism = mech
		ccfg.Password = "wrong-pw"
		err := cli.Start(ccfg)
		if err == nil || !strings.Contains(err.Error(), "not-authorized") {
			t.Fatalf("mech=%s expected not-authorized error, got: %v", mech, err)
		}
		assertAllTXRXHaveFields(t, "wrongpw-"+mech+"/client", ch.snapshot())
	}
	_ = srv.Stop()
	assertAllTXRXHaveFields(t, "wrongpw/server", sh.snapshot())
}

func TestTwoClientRoutingPresenceAndRoster(t *testing.T) {
	dir := t.TempDir()
	port := freeTCPPort(t)
	srv, sh := startTestServer(t, dir, port, nil)
	defer func() { _ = srv.Stop() }()

	ah := &captureHost{dir: t.TempDir()}
	alice := NewClient(ah)
	acfg := DefaultClientConfig()
	acfg.Port = port
	acfg.Username = "alice"
	acfg.Password = "alice123"
	acfg.Resource = "pc"
	if err := alice.Start(acfg); err != nil {
		t.Fatalf("alice start: %v", err)
	}
	defer func() { _ = alice.Stop() }()

	// Fetch roster so alice becomes interested resource.
	items, err := alice.GetRoster()
	if err != nil || len(items) == 0 {
		t.Fatalf("alice get roster failed: items=%+v err=%v", items, err)
	}

	// Add and remove roster contact; verify push updates client roster.
	if err := alice.SetRosterItem("carol@example.com", "Carol", "Work", false); err != nil {
		t.Fatalf("alice roster add: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	snapA := alice.SnapshotMap()
	rList, _ := snapA["roster"].([]RosterItem)
	foundCarol := false
	for _, it := range rList {
		if it.JID == "carol@example.com" && it.Name == "Carol" {
			foundCarol = true
		}
	}
	if !foundCarol {
		t.Fatalf("roster push did not deliver carol@example.com to alice: %+v", rList)
	}
	if err := alice.SetRosterItem("carol@example.com", "", "", true); err != nil {
		t.Fatalf("alice roster remove: %v", err)
	}

	// Start Bob; Alice should receive Bob's initial presence!
	bh := &captureHost{dir: t.TempDir()}
	bob := NewClient(bh)
	bcfg := DefaultClientConfig()
	bcfg.Port = port
	bcfg.Username = "bob"
	bcfg.Password = "bob123"
	bcfg.Resource = "phone"
	if err := bob.Start(bcfg); err != nil {
		t.Fatalf("bob start: %v", err)
	}
	defer func() { _ = bob.Stop() }()

	deadline := time.Now().Add(2 * time.Second)
	sawBobOnline := false
	for time.Now().Before(deadline) {
		pres, _ := alice.SnapshotMap()["presences"].([]PresenceRecord)
		for _, p := range pres {
			if strings.HasPrefix(p.JID, "bob@example.com") && p.Type == "available" {
				sawBobOnline = true
				break
			}
		}
		if sawBobOnline {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !sawBobOnline {
		t.Fatalf("alice did not receive bob's online presence: %+v", alice.SnapshotMap()["presences"])
	}

	// Alice sends chat message to Bob -> Bob receives it.
	if _, err := alice.SendMessage("bob@example.com", "chat", "", "你好 Bob!", "t1"); err != nil {
		t.Fatalf("alice send msg: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	gotMsg := false
	for time.Now().Before(deadline) {
		msgs, _ := bob.SnapshotMap()["messages"].([]ChatMessageRecord)
		for _, m := range msgs {
			if m.Body == "你好 Bob!" && strings.HasPrefix(m.From, "alice@example.com") {
				gotMsg = true
				break
			}
		}
		if gotMsg {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !gotMsg {
		t.Fatalf("bob did not receive alice's message: %+v", bob.SnapshotMap()["messages"])
	}

	_ = bob.Stop()
	_ = alice.Stop()
	_ = srv.Stop()

	assertAllTXRXHaveFields(t, "im/server", sh.snapshot())
	assertAllTXRXHaveFields(t, "im/alice", ah.snapshot())
	assertAllTXRXHaveFields(t, "im/bob", bh.snapshot())
}

func TestMalformedXMLFieldsAndStreamError(t *testing.T) {
	// Pure unit check on DescribeXMPPFrame edge cases.
	samples := [][]byte{
		[]byte("<?xml version='1.0'?>"),
		[]byte("<stream:stream to='example.com' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>"),
		[]byte("</stream:stream>"),
		[]byte("<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>"),
		[]byte("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"),
		[]byte("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"),
		[]byte("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><not-authorized/></failure>"),
		[]byte("<broken><unclosed"),
		[]byte("<<<NOT_XML>>>"),
		[]byte("   "),
		[]byte("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>AGFsaWNlAGFsaWNlMTIz</auth>"),
	}
	for i, s := range samples {
		sum, _, fields, _ := DescribeXMPPFrame(s)
		if len(fields) == 0 {
			t.Errorf("sample[%d] %q returned empty Fields", i, string(s))
		}
		for _, f := range fields {
			if f.Name == "" {
				t.Errorf("sample[%d] has empty field Name: %+v", i, f)
			}
		}
		if sum == "" {
			t.Errorf("sample[%d] returned empty summary", i)
		}
	}

	// Live malformed XML against server -> expects <not-well-formed/> and non-empty Fields.
	dir := t.TempDir()
	port := freeTCPPort(t)
	srv, sh := startTestServer(t, dir, port, nil)
	defer func() { _ = srv.Stop() }()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte(buildStreamOpen("", DefaultDomain, "", DefaultLang)))
	_, _ = conn.Write([]byte("<message><body>unclosed</message>"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	rd := bufio.NewReader(conn)
	var all strings.Builder
	buf := make([]byte, 1024)
	for {
		n, rerr := rd.Read(buf)
		if n > 0 {
			all.Write(buf[:n])
		}
		if strings.Contains(all.String(), "not-well-formed") || rerr != nil {
			break
		}
	}
	if !strings.Contains(all.String(), "not-well-formed") {
		t.Fatalf("expected <not-well-formed/> stream error, got: %q", all.String())
	}
	_ = srv.Stop()
	assertAllTXRXHaveFields(t, "malformed/server", sh.snapshot())
}

func TestIdleServerStopDisconnectReconnectAndPromptStop(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("xmpp not registered")
	}
	dir := t.TempDir()
	port := freeTCPPort(t)
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "autoReconnect": true, "reconnectIntervalMs": 500})

	sh1 := &captureHost{dir: dir}
	srv1, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv1.Start(sraw); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	if err := cli.Start(craw); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	time.Sleep(120 * time.Millisecond)

	// Verify Stop() returns promptly (<2s, expected <100ms) while client is connected.
	stopStart := time.Now()
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1.Stop() error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("srv1.Stop() HUNG >2s while client remained connected!")
	}
	if d := time.Since(stopStart); d > time.Second {
		t.Logf("warning: srv1.Stop() took %s", d)
	}

	// Verify server SYS lifecycle logs.
	s1logs := sh1.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysLog(s1logs, kind) {
			t.Errorf("srv1 missing SYS %s log: %+v", kind, s1logs)
		}
	}

	// Verify idle client emits DISCONNECT promptly.
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSysLog(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSysLog(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("idle XMPP client did NOT emit DISCONNECT SYS log! logs=%+v", ch.snapshot())
	}

	// Restart server on same port and verify automatic RECONNECT success.
	sh2 := &captureHost{dir: dir}
	srv2, err := f.New(core.RoleServer, sh2)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hasSysLogNoErr(ch.snapshot(), "RECONNECT") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !hasSysLogNoErr(ch.snapshot(), "RECONNECT") {
		t.Fatalf("idle XMPP client did NOT emit RECONNECT success log! logs=%+v", ch.snapshot())
	}

	_ = cli.Stop()
	_ = srv2.Stop()

	assertAllTXRXHaveFields(t, "reconnect/srv1", s1logs)
	assertAllTXRXHaveFields(t, "reconnect/srv2", sh2.snapshot())
	assertAllTXRXHaveFields(t, "reconnect/cli", ch.snapshot())
}
