package stomp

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

func TestHeaderEscapingAndRepeatedHeaders(t *testing.T) {
	// STOMP 1.2 escaping on SEND/MESSAGE headers
	orig := Frame{
		Command: CmdSEND,
		Headers: []Header{
			{Key: "destination", Value: "/queue/esc"},
			{Key: "x:key\\1", Value: "line1\r\nline2:val\\end"},
			{Key: "x-dup", Value: "first"},
			{Key: "x-dup", Value: "second"},
			{Key: "x-space", Value: "  keep spaces  "},
		},
		Body: []byte("ok"),
	}
	wire, err := orig.Encode(Version12, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(wire, []byte(`x\ckey\\1:line1\r\nline2\cval\\end`)) {
		t.Fatalf("expected escaped header on wire, got:\n%q", string(wire))
	}
	decoded, _, err := ReadFrame(bufio.NewReader(bytes.NewReader(wire)), Version12, ReadLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if got := decoded.GetOrEmpty("x:key\\1"); got != "line1\r\nline2:val\\end" {
		t.Fatalf("unescaped value mismatch: %q", got)
	}
	if got := decoded.GetOrEmpty("x-dup"); got != "first" {
		t.Fatalf("expected first repeated header value 'first', got %q", got)
	}
	if got := decoded.GetOrEmpty("x-space"); got != "  keep spaces  " {
		t.Fatalf("STOMP 1.2 must not trim spaces, got %q", got)
	}

	// Undefined escape sequence (\t) MUST fail in 1.1/1.2
	bad := "SEND\ndestination:/queue/a\nx-bad:foo\\tbar\n\n\x00"
	if _, _, err := ReadFrame(bufio.NewReader(strings.NewReader(bad)), Version12, ReadLimits{}); err == nil {
		t.Fatal("expected fatal error on undefined \\t escape sequence in STOMP 1.2")
	}

	// CONNECT / CONNECTED and STOMP 1.0 MUST NOT escape headers
	connFrame := Frame{
		Command: CmdCONNECT,
		Headers: []Header{
			{Key: "accept-version", Value: "1.2"},
			{Key: "host", Value: "a:b\\c"},
		},
	}
	cwire, err := connFrame.Encode(Version12, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(cwire, []byte("host:a:b\\c\n")) {
		t.Fatalf("CONNECT MUST NOT escape headers, got %q", string(cwire))
	}
	if ShouldEscapeHeaders(CmdSEND, Version10) {
		t.Fatal("STOMP 1.0 MUST NOT escape headers")
	}
}

func TestFramingEmbeddedNULCoalescingFragmentationAndCRLF(t *testing.T) {
	payloadWithNUL := []byte{'A', 0x00, 'B', 0x00, 0xFF, 'Z'}
	f1 := Frame{
		Command: CmdSEND,
		Headers: []Header{
			{Key: "destination", Value: "/queue/bin"},
			{Key: "content-type", Value: "application/octet-stream"},
		},
		Body: payloadWithNUL,
	}
	b1, err := f1.Encode(Version12, true)
	if err != nil {
		t.Fatal(err)
	}
	// CRLF frame + bare LF heartbeat + trailing CRLF
	f2 := []byte("SEND\r\ndestination:/queue/crlf\r\n\r\nhello crlf\x00\n")
	f3 := Frame{Command: CmdDISCONNECT, Headers: []Header{{Key: "receipt", Value: "r-end"}}}
	b3, _ := f3.Encode(Version12, false)

	// Coalesce all frames and feed 1 byte at a time!
	var stream []byte
	stream = append(stream, b1...)
	stream = append(stream, f2...)
	stream = append(stream, b3...)

	br := bufio.NewReader(&byteByByteReader{data: stream})

	got1, _, err := ReadFrame(br, Version12, ReadLimits{})
	if err != nil {
		t.Fatalf("read f1: %v", err)
	}
	if !bytes.Equal(got1.Body, payloadWithNUL) {
		t.Fatalf("embedded NUL body mismatch: got %x want %x", got1.Body, payloadWithNUL)
	}

	got2, _, err := ReadFrame(br, Version12, ReadLimits{})
	if err != nil {
		t.Fatalf("read f2: %v", err)
	}
	if got2.Command != CmdSEND || string(got2.Body) != "hello crlf" || got2.GetOrEmpty("destination") != "/queue/crlf" {
		t.Fatalf("CRLF frame mismatch: %+v", got2)
	}

	hb, _, err := ReadFrame(br, Version12, ReadLimits{})
	if err != nil || !hb.IsHeartbeat {
		t.Fatalf("expected bare LF heartbeat, got err=%v frame=%+v", err, hb)
	}

	got3, _, err := ReadFrame(br, Version12, ReadLimits{})
	if err != nil || got3.Command != CmdDISCONNECT || got3.GetOrEmpty("receipt") != "r-end" {
		t.Fatalf("read f3 mismatch: err=%v frame=%+v", err, got3)
	}
}

func TestQueueRoundRobinTopicFanoutAndBinaryDelivery(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv", srv.Stop)

	makeCli := func() *Client {
		ch := &captureHost{dir: t.TempDir()}
		c := NewClient(ch)
		cc := DefaultClientConfig()
		cc.Host = "127.0.0.1"
		cc.Port = port
		if err := c.Start(cc); err != nil {
			t.Fatal(err)
		}
		return c
	}

	c1 := makeCli()
	defer c1.Stop()
	c2 := makeCli()
	defer c2.Stop()

	// Both subscribe to /queue/rr and /topic/fan
	if _, err := c1.Subscribe("q1", "/queue/rr", AckAuto, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Subscribe("q2", "/queue/rr", AckAuto, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c1.Subscribe("t1", "/topic/fan", AckAuto, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Subscribe("t2", "/topic/fan", AckAuto, true); err != nil {
		t.Fatal(err)
	}

	// Send 4 messages to /queue/rr -> expect 2 each (round-robin)
	for i := 0; i < 4; i++ {
		if err := c1.Send("/queue/rr", []byte(fmt.Sprintf("job-%d", i)), "text/plain", "", "", []Header{{Key: "x-seq", Value: fmt.Sprintf("%d", i)}}, true, true); err != nil {
			t.Fatal(err)
		}
	}
	// Send 1 binary message with embedded NUL to /topic/fan -> expect BOTH receive it
	binBody := []byte{'X', 0x00, 'Y', 0x00, 'Z'}
	if err := c1.Send("/topic/fan", binBody, "application/octet-stream", "", "", nil, true, true); err != nil {
		t.Fatal(err)
	}

	waitFor(t, 2*time.Second, "c1 and c2 receive queue+topic msgs", func() bool {
		return len(c1.ListMessages()) == 3 && len(c2.ListMessages()) == 3
	})

	// Verify user header passthrough and binary NUL body flag
	var c1Topic, c2Topic *ReceivedMessage
	for _, m := range c1.ListMessages() {
		if m.Destination == "/topic/fan" {
			cp := m
			c1Topic = &cp
		}
	}
	for _, m := range c2.ListMessages() {
		if m.Destination == "/topic/fan" {
			cp := m
			c2Topic = &cp
		}
	}
	if c1Topic == nil || c2Topic == nil || !c1Topic.IsBinary || c1Topic.ContentLength != len(binBody) {
		t.Fatalf("topic binary fanout failed: c1=%+v c2=%+v", c1Topic, c2Topic)
	}

	// Queue buffer before subscriber connects
	if err := c1.Send("/queue/buffered", []byte("waiting"), "text/plain", "", "", nil, true, true); err != nil {
		t.Fatal(err)
	}
	c3 := makeCli()
	defer c3.Stop()
	if _, err := c3.Subscribe("b1", "/queue/buffered", AckAuto, true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "c3 drains buffered queue msg", func() bool {
		msgs := c3.ListMessages()
		return len(msgs) == 1 && msgs[0].Body == "waiting"
	})
}

func TestAckModesAndNackRequeueDLQ(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.NackPolicy = "requeue"
	scfg.MaxRedeliveries = 1
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv", srv.Stop)

	c1 := NewClient(&captureHost{dir: t.TempDir()})
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	if err := c1.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer c1.Stop()

	// Cumulative client ACK: send 2 msgs, ACK only the 2nd -> both acked
	if _, err := c1.Subscribe("sub-cum", "/queue/cum", AckClient, true); err != nil {
		t.Fatal(err)
	}
	_ = c1.Send("/queue/cum", []byte("m1"), "text/plain", "", "", nil, true, true)
	_ = c1.Send("/queue/cum", []byte("m2"), "text/plain", "", "", nil, true, true)
	waitFor(t, 2*time.Second, "2 cum messages", func() bool { return len(c1.ListMessages()) == 2 })

	// ListMessages is newest-first so [0] is m2
	m2 := c1.ListMessages()[0]
	if err := c1.Ack(m2.AckID, "", true); err != nil {
		t.Fatalf("cumulative ACK failed: %v", err)
	}
	if got := srv.ackedCount.Load(); got != 2 {
		t.Fatalf("expected cumulative ACK to ack 2 messages, got %d", got)
	}

	// Individual ACK/NACK with requeue -> DLQ after MaxRedeliveries=1
	if _, err := c1.Subscribe("sub-ind", "/queue/ind", AckClientIndividual, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c1.Subscribe("sub-dlq", "/queue/dlq", AckAuto, true); err != nil {
		t.Fatal(err)
	}
	_ = c1.Send("/queue/ind", []byte("poison"), "text/plain", "", "", nil, true, true)
	waitFor(t, 2*time.Second, "1st delivery of poison", func() bool {
		cnt := 0
		for _, m := range c1.ListMessages() {
			if m.Destination == "/queue/ind" {
				cnt++
			}
		}
		return cnt == 1
	})
	firstPoison := c1.ListMessages()[0]
	if err := c1.Nack(firstPoison.AckID, "", true); err != nil {
		t.Fatalf("first NACK failed: %v", err)
	}
	// Should requeue once (redeliveries=1 <= MaxRedeliveries=1)
	waitFor(t, 2*time.Second, "requeued poison delivery", func() bool {
		cnt := 0
		for _, m := range c1.ListMessages() {
			if m.Destination == "/queue/ind" {
				cnt++
			}
		}
		return cnt == 2
	})
	secondPoison := c1.ListMessages()[0]
	if err := c1.Nack(secondPoison.AckID, "", true); err != nil {
		t.Fatalf("second NACK failed: %v", err)
	}
	// Now redeliveries=2 > MaxRedeliveries=1 -> routed to /queue/dlq!
	waitFor(t, 2*time.Second, "DLQ message arrived", func() bool {
		for _, m := range c1.ListMessages() {
			if m.Destination == "/queue/dlq" && m.Body == "poison" {
				return true
			}
		}
		return false
	})
	if srv.dlqCount.Load() != 1 {
		t.Fatalf("expected dlqCount=1, got %d", srv.dlqCount.Load())
	}
}

func TestTransactionsCommitAndAbort(t *testing.T) {
	port := freeTCPPort(t)
	srv := NewServer(&captureHost{dir: t.TempDir()})
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv", srv.Stop)

	cli := NewClient(&captureHost{dir: t.TempDir()})
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	if _, err := cli.Subscribe("s1", "/queue/tx", AckAuto, true); err != nil {
		t.Fatal(err)
	}

	// Aborted transaction MUST NOT deliver
	if _, err := cli.Begin("tx-abort", true); err != nil {
		t.Fatal(err)
	}
	if err := cli.Send("/queue/tx", []byte("ghost"), "text/plain", "tx-abort", "", nil, true, true); err != nil {
		t.Fatal(err)
	}
	if err := cli.Abort("tx-abort", true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if len(cli.ListMessages()) != 0 {
		t.Fatalf("aborted transaction leaked message: %+v", cli.ListMessages())
	}

	// Committed transaction delivers atomically
	if _, err := cli.Begin("tx-ok", true); err != nil {
		t.Fatal(err)
	}
	_ = cli.Send("/queue/tx", []byte("real-1"), "text/plain", "tx-ok", "", nil, true, true)
	_ = cli.Send("/queue/tx", []byte("real-2"), "text/plain", "tx-ok", "", nil, true, true)
	time.Sleep(80 * time.Millisecond)
	if len(cli.ListMessages()) != 0 {
		t.Fatalf("uncommitted transaction delivered early: %+v", cli.ListMessages())
	}
	if err := cli.Commit("tx-ok", true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "committed messages delivered", func() bool {
		return len(cli.ListMessages()) == 2
	})
}

func TestVersionNegotiationAuthPasscodeRedactionAndHeartbeats(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.AllowAnonymous = false
	scfg.Users = []UserConfig{{Login: "alice", Passcode: "SuperSecret#99", Role: "admin"}}
	scfg.HeartbeatSendMs = 120
	scfg.HeartbeatRecvMs = 120
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "srv", srv.Stop)

	// Unsupported version -> ERROR frame + close
	rawConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawConn.Write([]byte("CONNECT\naccept-version:9.9\nhost:localhost\n\n\x00"))
	ef, _, err := ReadFrame(bufio.NewReader(rawConn), Version12, ReadLimits{})
	_ = rawConn.Close()
	if err != nil || ef.Command != CmdERROR {
		t.Fatalf("expected ERROR for unsupported version, got err=%v frame=%+v", err, ef)
	}

	// Wrong passcode -> ERROR frame (and redacted in logs)
	badConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = badConn.Write([]byte("STOMP\naccept-version:1.1,1.2\nhost:localhost\nlogin:alice\npasscode:WrongPass#123\n\n\x00"))
	ef2, _, err := ReadFrame(bufio.NewReader(badConn), Version12, ReadLimits{})
	_ = badConn.Close()
	if err != nil || ef2.Command != CmdERROR {
		t.Fatalf("expected ERROR for wrong passcode, got err=%v frame=%+v", err, ef2)
	}

	// Valid STOMP frame login + rapid heartbeat EOL pings
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.UseStompCmd = true
	cc.Login = "alice"
	cc.Passcode = "SuperSecret#99"
	cc.HeartbeatSendMs = 100
	cc.HeartbeatRecvMs = 100
	if err := cli.Start(cc); err != nil {
		t.Fatalf("client STOMP connect failed: %v", err)
	}
	if cli.Status().NegotiatedVersion != Version12 {
		t.Fatalf("expected negotiated version 1.2, got %s", cli.Status().NegotiatedVersion)
	}

	waitFor(t, 2*time.Second, "bidirectional EOL heartbeats exchanged", func() bool {
		st := cli.Status()
		return st.HeartbeatsTX >= 1 && st.HeartbeatsRX >= 1 && srv.heartbeatsTX.Load() >= 1 && srv.heartbeatsRX.Load() >= 1
	})
	_ = cli.Disconnect(true)
	_ = cli.Stop()

	allLogs := append(sh.snapshot(), ch.snapshot()...)
	assertNoSecretLeak(t, allLogs, "SuperSecret#99")
	assertNoSecretLeak(t, allLogs, "WrongPass#123")
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())

	// Also verify English localization renders cleanly
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(core.LangZhCN)
	sum, _, _, fields, _ := DescribeFrame(Frame{IsHeartbeat: true, EOL: "\n"}, []byte("\n"), Version12)
	if !strings.Contains(sum, "keep-alive") || len(fields) == 0 {
		t.Fatalf("expected English heartbeat summary, got %q", sum)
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
	scfg.HeartbeatSendMs = 0
	scfg.HeartbeatRecvMs = 0
	scfg.Governance.FaultRules = []core.FaultRule{
		{
			ID:        "err-send",
			Enabled:   true,
			Op:        "SEND",
			Target:    "/queue/fault",
			Action:    core.FaultErrorCode,
			ErrorCode: "SIM_ERR",
			Note:      "injected error",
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
	cc.HeartbeatSendMs = 0
	cc.HeartbeatRecvMs = 0
	cc.AutoReconnect = true
	cc.ReconnectIntervalMs = 500
	if err := cli.Start(cc); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	// Trigger fault injection rule on SEND /queue/fault -> ERROR frame returned
	if err := cli.Send("/queue/fault", []byte("boom"), "text/plain", "", "", nil, true, true); err == nil {
		t.Fatal("expected ERROR from fault injection rule")
	}

	// Wait for reconnect after ERROR closed socket, then test idle Stop() detection!
	waitFor(t, 4*time.Second, "client reconnects after fault ERROR", func() bool {
		return cli.Status().State == core.ConnStateConnected
	})
	time.Sleep(100 * time.Millisecond)

	// Stop server while client is completely idle -> MUST finish < 2s
	mustStopWithin(t, "srv1", srv1.Stop)
	waitFor(t, 2500*time.Millisecond, "client emits DISCONNECT while idle", func() bool {
		return hasSysFC(ch.snapshot(), "DISC")
	})

	// Server logs must include START, CONNECT, DISCONNECT, STOP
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

	// Ensure ConfigProvider and JSON marshaling expose zero raw []byte
	f := &factory{}
	if f.Info().ID != "stomp" || f.Info().DefaultPort != 61613 {
		t.Fatalf("unexpected Info(): %+v", f.Info())
	}
	if defJSON, err := f.DefaultConfigJSON(core.RoleServer); err != nil || !json.Valid(defJSON) {
		t.Fatalf("invalid DefaultConfigJSON: err=%v", err)
	}
	if err := srv2.Stop(); err != nil {
		t.Fatal(err)
	}
}
