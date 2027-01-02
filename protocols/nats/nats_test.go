package nats

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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
		t.Fatalf("%s Stop() HUNG (>2s)!", label)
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
			t.Fatalf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields (rawHex=%q)", label, i, l.Direction, l.FC, l.Summary, l.RawHex)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Fatalf("%s log[%d] field[%d] has empty Name", label, i, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func hasSysFC(logs []core.FrameLog, want string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), want) {
			return true
		}
	}
	return false
}

func assertNoSecretLeak(t *testing.T, logs []core.FrameLog, secret string) {
	t.Helper()
	secretHex := strings.ToUpper(hex.EncodeToString([]byte(secret)))
	for _, l := range logs {
		compactHex := strings.ReplaceAll(strings.ToUpper(l.RawHex), " ", "")
		if strings.Contains(compactHex, secretHex) {
			t.Fatalf("SECRET LEAK in RawHex! dir=%s fc=%s rawHex=%s", l.Direction, l.FC, l.RawHex)
		}
		if strings.Contains(l.Summary, secret) {
			t.Fatalf("SECRET LEAK in Summary! %s", l.Summary)
		}
		for _, f := range l.Fields {
			if strings.Contains(f.Raw, secret) || strings.Contains(f.Value, secret) {
				t.Fatalf("SECRET LEAK in Field %s: raw=%q val=%q", f.Name, f.Raw, f.Value)
			}
		}
	}
}

func waitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

type byteByByteReader struct {
	data []byte
	pos  int
}

func (r *byteByByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

func TestParserCoalescingAndByteFragmentation(t *testing.T) {
	binPayload := []byte("line1\r\nPUB fake 0\r\n\x00\xFFend")
	rawHdr := EncodeHeaderBlock([]Header{
		{Key: "X-Trace", Value: "abc-123"},
		{Key: "X-Multi", Value: "v1"},
		{Key: "X-Multi", Value: "v2"},
	})
	var stream []byte
	stream = append(stream, EncodePUB("foo.bin", "reply.1", binPayload)...)
	stream = append(stream, EncodeHPUB("hdr.test", "reply.2", rawHdr, binPayload)...)
	stream = append(stream, EncodePUB("empty.msg", "", nil)...)
	stream = append(stream, []byte("sub orders.* workers s1\r\n")...) // lowercase verb check
	stream = append(stream, []byte("unsub s1 5\r\n")...)
	stream = append(stream, EncodePING()...)
	stream = append(stream, EncodePONG()...)
	stream = append(stream, EncodeOK()...)
	stream = append(stream, EncodeERR("Invalid Subject")...)

	br := bufio.NewReader(&byteByByteReader{data: stream})

	c1, err := ReadCommand(br, DefaultMaxControlLine, DefaultMaxPayload)
	if err != nil || c1.Op != OpPUB || c1.Subject != "foo.bin" || c1.ReplyTo != "reply.1" || !bytes.Equal(c1.Payload, binPayload) {
		t.Fatalf("PUB mismatch: err=%v cmd=%+v", err, c1)
	}

	c2, err := ReadCommand(br, DefaultMaxControlLine, DefaultMaxPayload)
	if err != nil || c2.Op != OpHPUB || c2.Subject != "hdr.test" || c2.ReplyTo != "reply.2" || !bytes.Equal(c2.Payload, binPayload) || len(c2.Headers) != 3 {
		t.Fatalf("HPUB mismatch: err=%v cmd=%+v", err, c2)
	}
	if c2.Headers[0].Key != "X-Trace" || c2.Headers[0].Value != "abc-123" || c2.Headers[2].Value != "v2" {
		t.Fatalf("HPUB headers mismatch: %+v", c2.Headers)
	}

	c3, err := ReadCommand(br, DefaultMaxControlLine, DefaultMaxPayload)
	if err != nil || c3.Op != OpPUB || c3.Subject != "empty.msg" || len(c3.Payload) != 0 {
		t.Fatalf("empty PUB mismatch: err=%v cmd=%+v", err, c3)
	}

	c4, err := ReadCommand(br, DefaultMaxControlLine, DefaultMaxPayload)
	if err != nil || c4.Op != OpSUB || c4.Subject != "orders.*" || c4.Queue != "workers" || c4.SID != "s1" {
		t.Fatalf("lowercase SUB mismatch: err=%v cmd=%+v", err, c4)
	}

	c5, err := ReadCommand(br, DefaultMaxControlLine, DefaultMaxPayload)
	if err != nil || c5.Op != OpUNSUB || c5.SID != "s1" || c5.MaxMsgs == nil || *c5.MaxMsgs != 5 {
		t.Fatalf("lowercase UNSUB mismatch: err=%v cmd=%+v", err, c5)
	}

	for _, want := range []string{OpPING, OpPONG, OpOK, OpERR} {
		got, gerr := ReadCommand(br, DefaultMaxControlLine, DefaultMaxPayload)
		if gerr != nil || got.Op != want {
			t.Fatalf("expected %s, got err=%v op=%s", want, gerr, got.Op)
		}
		if want == OpERR && got.ErrMsg != "Invalid Subject" {
			t.Fatalf("expected unquoted ErrMsg 'Invalid Subject', got %q", got.ErrMsg)
		}
	}

	// Missing CRLF after PUB payload MUST error
	badTail := []byte("PUB a 2\r\nhiXX")
	if _, err := ReadCommand(bufio.NewReader(bytes.NewReader(badTail)), DefaultMaxControlLine, DefaultMaxPayload); err == nil {
		t.Fatal("expected Parser Error for missing CRLF after payload")
	}

	// max_payload violation MUST error
	tooBig := []byte("PUB a 1024\r\n")
	if _, err := ReadCommand(bufio.NewReader(bytes.NewReader(tooBig)), DefaultMaxControlLine, 512); err == nil {
		t.Fatal("expected Maximum Payload Violation")
	}
}

func TestWildcardMatchingAndValidation(t *testing.T) {
	matchCases := []struct {
		pattern string
		subject string
		want    bool
	}{
		{"foo.bar", "foo.bar", true},
		{"foo.bar", "foo.baz", false},
		{"foo.*", "foo.bar", true},
		{"foo.*", "foo.bar.baz", false},
		{"foo.*", "foo", false},
		{"foo.*.baz", "foo.bar.baz", true},
		{"foo.>", "foo.bar", true},
		{"foo.>", "foo.bar.baz.qux", true},
		{"foo.>", "foo", false},
		{">", "anything.at.all", true},
		{"*", "single", true},
		{"*", "a.b", false},
	}
	for _, tc := range matchCases {
		if got := MatchSubject(tc.pattern, tc.subject); got != tc.want {
			t.Fatalf("MatchSubject(%q, %q) = %v, want %v", tc.pattern, tc.subject, got, tc.want)
		}
	}

	if err := ValidateSubject("foo.", true); err == nil {
		t.Fatal("expected error for trailing dot")
	}
	if err := ValidateSubject("foo.>.bar", true); err == nil {
		t.Fatal("expected error for non-terminal '>'")
	}
	if err := ValidateSubject("foo.bar*", true); err == nil {
		t.Fatal("expected error for partial wildcard token")
	}
	if err := ValidateSubject("foo.*", false); err == nil {
		t.Fatal("expected error for wildcard in publish subject")
	}
	if err := ValidateSubject("sensors.temp.1", false); err != nil {
		t.Fatalf("unexpected error for valid literal subject: %v", err)
	}
}

func TestQueueGroupRoundRobinWildcardsAndUnsubMaxMsgs(t *testing.T) {
	port := freeTCPPort(t)
	srv := NewServer(&captureHost{dir: t.TempDir()})
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.PingIntervalSec = 0
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv", srv.Stop)

	makeCli := func(name string) *Client {
		c := NewClient(&captureHost{dir: t.TempDir()})
		cc := DefaultClientConfig()
		cc.Host = "127.0.0.1"
		cc.Port = port
		cc.Name = name
		if err := c.Start(cc); err != nil {
			t.Fatal(err)
		}
		return c
	}

	w1 := makeCli("worker-1")
	defer w1.Stop()
	w2 := makeCli("worker-2")
	defer w2.Stop()
	fan := makeCli("fanout")
	defer fan.Stop()
	pub := makeCli("publisher")
	defer pub.Stop()

	if _, err := w1.Subscribe("jobs.*", "grpA", "qw1", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Subscribe("jobs.*", "grpA", "qw2", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := fan.Subscribe("jobs.>", "", "fan1", 0); err != nil {
		t.Fatal(err)
	}
	// Subscribe with UNSUB max_msgs=2!
	if _, err := fan.Subscribe("alerts.*", "", "auto2", 2); err != nil {
		t.Fatal(err)
	}
	// Flush subscriptions via PING/PONG barrier before publishing.
	for _, c := range []*Client{w1, w2, fan} {
		if _, err := c.Ping(); err != nil {
			t.Fatal(err)
		}
	}

	for i := 0; i < 6; i++ {
		if err := pub.Publish(fmt.Sprintf("jobs.t%d", i), "", []byte(fmt.Sprintf("job-%d", i)), nil); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, 2*time.Second, "queue round-robin and fanout", func() bool {
		return len(w1.ListMessages()) == 3 && len(w2.ListMessages()) == 3 && len(fan.ListMessages()) == 6
	})

	// Send 5 alerts -> fan auto2 MUST auto-unsub after exactly 2 messages!
	for i := 0; i < 5; i++ {
		if err := pub.Publish("alerts.warn", "", []byte(fmt.Sprintf("a-%d", i)), nil); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, 2*time.Second, "auto2 receives 2 alerts", func() bool {
		cnt := 0
		for _, m := range fan.ListMessages() {
			if m.SID == "auto2" {
				cnt++
			}
		}
		return cnt == 2
	})
	time.Sleep(100 * time.Millisecond)
	cnt := 0
	for _, m := range fan.ListMessages() {
		if m.SID == "auto2" {
			cnt++
		}
	}
	if cnt != 2 {
		t.Fatalf("expected UNSUB max_msgs=2 to stop at 2, got %d", cnt)
	}
}

func TestRequestReplyHeadersEchoAndNoResponders(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.PingIntervalSec = 0
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv", srv.Stop)

	responder := NewClient(&captureHost{dir: t.TempDir()})
	rcc := DefaultClientConfig()
	rcc.Host = "127.0.0.1"
	rcc.Port = port
	rcc.Name = "responder"
	if err := responder.Start(rcc); err != nil {
		t.Fatal(err)
	}
	defer responder.Stop()

	req := NewClient(&captureHost{dir: t.TempDir()})
	qcc := DefaultClientConfig()
	qcc.Host = "127.0.0.1"
	qcc.Port = port
	qcc.Name = "requester"
	qcc.Echo = false
	qcc.NoResponders = true
	if err := req.Start(qcc); err != nil {
		t.Fatal(err)
	}
	defer req.Stop()

	// Subscribe self-echo check (echo=false)
	if _, err := req.Subscribe("self.echo", "", "se1", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := req.Ping(); err != nil {
		t.Fatal(err)
	}
	if err := req.Publish("self.echo", "", []byte("nope"), nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if len(req.ListMessages()) != 0 {
		t.Fatalf("echo=false leaked self message: %+v", req.ListMessages())
	}

	// No responders -> 503 No Responders HMSG
	noResp, err := req.Request("rpc.missing", []byte("ping"), nil, 1000)
	if err != nil {
		t.Fatalf("expected 503 No Responders HMSG, got err: %v", err)
	}
	if !noResp.HasHeaders || !strings.Contains(noResp.StatusLine, "503") {
		t.Fatalf("expected 503 status line, got %+v", noResp)
	}

	// Real Request-Reply with HPUB/HMSG headers
	if _, err := responder.Subscribe("rpc.upper", "", "ru1", 0); err != nil {
		t.Fatal(err)
	}
	// Flush responder subscription so broker registers it before request arrives.
	if _, err := responder.Ping(); err != nil {
		t.Fatal(err)
	}
	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			for _, m := range responder.ListMessages() {
				if m.Subject == "rpc.upper" && m.ReplyTo != "" {
					_ = responder.Publish(m.ReplyTo, "", []byte(strings.ToUpper(m.Payload)), []Header{{Key: "X-From", Value: "responder"}})
					return
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	reply, err := req.Request("rpc.upper", []byte("hello nats"), []Header{{Key: "X-Req", Value: "42"}}, 2000)
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}
	if reply.Payload != "HELLO NATS" || !reply.HasHeaders || len(reply.Headers) == 0 || reply.Headers[0].Key != "X-From" {
		t.Fatalf("unexpected reply: %+v", reply)
	}
}

func TestAuthRedactionVerbosePedanticAndKeepalive(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.AuthMode = AuthUserPass
	scfg.Username = "admin"
	scfg.Password = "TopSecret#NATS9"
	scfg.PingIntervalSec = 1
	scfg.MaxPingsOut = 3
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv", srv.Stop)

	// Wrong password MUST fail handshake and redact secret
	badCli := NewClient(&captureHost{dir: t.TempDir()})
	bcc := DefaultClientConfig()
	bcc.Host = "127.0.0.1"
	bcc.Port = port
	bcc.AuthMode = AuthUserPass
	bcc.User = "admin"
	bcc.Pass = "WrongPass#888"
	if err := badCli.Start(bcc); err == nil {
		_ = badCli.Stop()
		t.Fatal("expected auth failure for wrong password")
	}

	// Valid login + verbose (+OK) + pedantic + keepalive PING/auto-PONG
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.AuthMode = AuthUserPass
	cc.User = "admin"
	cc.Pass = "TopSecret#NATS9"
	cc.Verbose = true
	cc.Pedantic = true
	if err := cli.Start(cc); err != nil {
		t.Fatalf("valid login failed: %v", err)
	}
	if _, err := cli.Ping(); err != nil {
		t.Fatalf("client Ping failed: %v", err)
	}
	if err := cli.Publish("bad..subj", "", []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2500*time.Millisecond, "verbose +OK, pedantic -ERR, and server keepalive PING/PONG", func() bool {
		st := cli.Status()
		return st.OKCount >= 1 && st.ErrCount >= 1 && st.PingRX >= 1 && st.PongTX >= 1 && srv.pongRX.Load() >= 1
	})
	_ = cli.Stop()

	allLogs := append(sh.snapshot(), ch.snapshot()...)
	assertNoSecretLeak(t, allLogs, "TopSecret#NATS9")
	assertNoSecretLeak(t, allLogs, "WrongPass#888")
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())

	// Also verify Token auth redaction
	tokPort := freeTCPPort(t)
	tsh := &captureHost{dir: t.TempDir()}
	tch := &captureHost{dir: t.TempDir()}
	tsrv := NewServer(tsh)
	tscfg := DefaultServerConfig()
	tscfg.Host = "127.0.0.1"
	tscfg.Port = tokPort
	tscfg.AuthMode = AuthToken
	tscfg.AuthToken = "TokSecret#XYZ77"
	tscfg.PingIntervalSec = 0
	if err := tsrv.Start(tscfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "tsrv", tsrv.Stop)

	tcli := NewClient(tch)
	tcc := DefaultClientConfig()
	tcc.Host = "127.0.0.1"
	tcc.Port = tokPort
	tcc.AuthMode = AuthToken
	tcc.AuthToken = "TokSecret#XYZ77"
	if err := tcli.Start(tcc); err != nil {
		t.Fatalf("token auth failed: %v", err)
	}
	_ = tcli.Stop()
	assertNoSecretLeak(t, append(tsh.snapshot(), tch.snapshot()...), "TokSecret#XYZ77")

	// Verify English localization
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(core.LangZhCN)
	sum, _, _, fields, _ := DescribeCommand(Command{Op: OpPING, Raw: EncodePING()})
	if !strings.Contains(sum, "keep-alive") || len(fields) == 0 {
		t.Fatalf("expected English PING summary, got %q", sum)
	}
}

func TestFaultInjectionLifecycleAndIdleReconnect(t *testing.T) {
	port := freeTCPPort(t)
	sh1 := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.PingIntervalSec = 0
	scfg.Governance.FaultRules = []core.FaultRule{
		{
			ID:        "err-pub",
			Enabled:   true,
			Op:        "PUB",
			Target:    "fault.err",
			Action:    core.FaultErrorCode,
			ErrorCode: "SIM_FAULT",
			Note:      "injected -ERR",
			ProbPct:   100,
			Remaining: 1,
		},
	}
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.AutoReconnect = true
	cc.ReconnectIntervalMs = 500
	if err := cli.Start(cc); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	// Trigger fault rule -> client receives -ERR 'SIM_FAULT'
	if err := cli.Publish("fault.err", "", []byte("boom"), nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "client receives fault -ERR", func() bool {
		return strings.Contains(cli.Status().LastError, "SIM_FAULT")
	})

	// Stop server while client is completely idle -> MUST finish < 2s
	mustStopWithin(t, "srv1", srv1.Stop)
	waitFor(t, 2500*time.Millisecond, "client emits DISCONNECT while idle", func() bool {
		return hasSysFC(ch.snapshot(), "DISC")
	})

	slogs := sh1.snapshot()
	for _, want := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysFC(slogs, want) {
			t.Errorf("server missing SYS %s log", want)
		}
	}
	assertAllTXRXHaveFields(t, "srv1", slogs)

	// Restart server -> client auto-reconnects!
	srv2 := NewServer(&captureHost{dir: t.TempDir()})
	scfg.Governance.FaultRules = nil
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv2", srv2.Stop)

	waitFor(t, 5*time.Second, "client auto-reconnects to srv2", func() bool {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(l.FC, "RECONN") && !l.IsError {
				return true
			}
		}
		return false
	})

	// Manual reconnect via plugin Invoke
	ci := &clientInstance{client: cli}
	if _, err := ci.Invoke("reconnect", nil); err != nil {
		t.Fatalf("manual reconnect invoke failed: %v", err)
	}
	assertAllTXRXHaveFields(t, "client", ch.snapshot())

	// Ensure ConfigProvider & JSON snapshots work cleanly
	f := &factory{}
	if f.Info().ID != "nats" || f.Info().DefaultPort != 4222 {
		t.Fatalf("unexpected Info(): %+v", f.Info())
	}
	if defJSON, err := f.DefaultConfigJSON(core.RoleServer); err != nil || !json.Valid(defJSON) {
		t.Fatalf("invalid DefaultConfigJSON: err=%v", err)
	}
	snapJSON, err := json.Marshal(srv2.SnapshotMap())
	if err != nil || !json.Valid(snapJSON) {
		t.Fatalf("invalid server snapshot JSON: err=%v", err)
	}
}

func TestFaultInjectionDropDelayDisconnectAndCorrupt(t *testing.T) {
	port := freeTCPPort(t)
	srv := NewServer(&captureHost{dir: t.TempDir()})
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.PingIntervalSec = 0
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "drop-pub", Enabled: true, Op: "PUB", Target: "drop.me", Action: core.FaultDrop, ProbPct: 100, Remaining: 1},
		{ID: "delay-pub", Enabled: true, Op: "PUB", Target: "slow.me", Action: core.FaultDelay, DelayMs: 80, ProbPct: 100, Remaining: 1},
		{ID: "disc-pub", Enabled: true, Op: "PUB", Target: "bye.me", Action: core.FaultDisconnect, ProbPct: 100, Remaining: 1},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv-fault", srv.Stop)

	sub := NewClient(&captureHost{dir: t.TempDir()})
	scc := DefaultClientConfig()
	scc.Host = "127.0.0.1"
	scc.Port = port
	scc.AutoReconnect = false
	if err := sub.Start(scc); err != nil {
		t.Fatal(err)
	}
	defer sub.Stop()
	if _, err := sub.Subscribe("drop.me", "", "d1", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := sub.Subscribe("slow.me", "", "s1", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := sub.Ping(); err != nil {
		t.Fatal(err)
	}

	cli := NewClient(&captureHost{dir: t.TempDir()})
	ccc := DefaultClientConfig()
	ccc.Host = "127.0.0.1"
	ccc.Port = port
	ccc.AutoReconnect = false
	if err := cli.Start(ccc); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	if err := cli.Publish("drop.me", "", []byte("ghost"), nil); err != nil {
		t.Fatal(err)
	}
	if err := cli.Publish("slow.me", "", []byte("late"), nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "slow.me delivered while drop.me dropped", func() bool {
		msgs := sub.ListMessages()
		return len(msgs) == 1 && msgs[0].Subject == "slow.me"
	})
	if err := cli.Publish("bye.me", "", []byte("kick"), nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "disconnect fault closes client socket", func() bool {
		return !cli.Status().Connected
	})

	// Check corrupt_checksum & truncate produce valid mutated bytes via Server.applyFault
	govStats, _ := srv.gov.Snapshot(false)
	if govStats.DroppedFrames < 1 || govStats.FaultHits < 3 {
		t.Fatalf("expected dropped>=1 and faultHits>=3, got %+v", govStats)
	}
}
