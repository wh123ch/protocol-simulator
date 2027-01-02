package zeromq

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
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

func (h *captureHost) Emit(string, any)     {}
func (h *captureHost) NotifyStopped(string) {}
func (h *captureHost) ConfigDir() string    { return h.dir }
func (h *captureHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}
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

func waitFor(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s fc=%q field[%d] has empty Name", label, i, l.Direction, l.FC, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestGreetingAndValidation(t *testing.T) {
	g := NewGreeting(MechNull, true) // asServer MUST stay 0 for NULL per RFC 23
	if g.AsServer != 0 {
		t.Fatalf("expected as-server=0 for NULL, got %d", g.AsServer)
	}
	if g.Raw[0] != 0xFF || g.Raw[9] != 0x7F || g.Raw[10] != 3 || g.Raw[11] != 0 {
		t.Fatalf("unexpected greeting header: % X", g.Raw[:12])
	}
	if string(g.Raw[12:17]) != "NULL\x00" {
		t.Fatalf("unexpected mechanism bytes: % X", g.Raw[12:20])
	}
	decoded, err := DecodeGreeting(g.Raw[:])
	if err != nil {
		t.Fatalf("DecodeGreeting: %v", err)
	}
	if err := ValidateGreeting(decoded); err != nil {
		t.Fatalf("ValidateGreeting(NULL 3.0): %v", err)
	}

	// ZMTP 3.1 peer MUST be accepted per RFC 23.
	g31 := g.Raw
	g31[11] = 1
	d31, _ := DecodeGreeting(g31[:])
	if err := ValidateGreeting(d31); err != nil {
		t.Fatalf("ZMTP 3.1 should be accepted: %v", err)
	}

	// ZMTP 2.0 peer MUST be rejected.
	g20 := g.Raw
	g20[10] = 2
	d20, _ := DecodeGreeting(g20[:])
	var perr *ProtocolError
	if err := ValidateGreeting(d20); !errors.As(err, &perr) || perr.Code != "UNSUPPORTED_VERSION" {
		t.Fatalf("expected UNSUPPORTED_VERSION for 2.0, got %v", err)
	}

	// PLAIN and CURVE rejected cleanly.
	for _, tc := range []struct {
		mech string
		code string
	}{
		{MechPlain, "UNSUPPORTED_MECH_PLAIN"},
		{MechCurve, "UNSUPPORTED_MECH_CURVE"},
		{"GSSAPI", "UNSUPPORTED_MECH"},
	} {
		gp := NewGreeting(tc.mech, true)
		dp, _ := DecodeGreeting(gp.Raw[:])
		err := ValidateGreeting(dp)
		if !errors.As(err, &perr) || perr.Code != tc.code {
			t.Fatalf("mech=%s want code=%s got %v", tc.mech, tc.code, err)
		}
	}

	// Corrupted signature rejected.
	badSig := g.Raw
	badSig[9] = 0x7E
	db, _ := DecodeGreeting(badSig[:])
	if err := ValidateGreeting(db); !errors.As(err, &perr) || perr.Code != "BAD_SIGNATURE" {
		t.Fatalf("expected BAD_SIGNATURE, got %v", err)
	}
}

func TestFramesMultipartReadyAndPingCodec(t *testing.T) {
	// Short frame + LONG frame (>255B)
	short := EncodeFrame(0x00, []byte("hello"), false)
	if short[0] != 0x00 || short[1] != 5 {
		t.Fatalf("bad short frame hdr: % X", short[:2])
	}
	bigPayload := bytes.Repeat([]byte("Z"), 1024)
	longRaw := EncodeFrame(0x00, bigPayload, false)
	if longRaw[0] != FlagLong {
		t.Fatalf("expected LONG flag 0x02, got 0x%02X", longRaw[0])
	}
	if got := binary.BigEndian.Uint64(longRaw[1:9]); got != 1024 {
		t.Fatalf("expected BE length 1024, got %d", got)
	}

	// Multipart MORE + empty delimiter
	mp := EncodeMessage([][]byte{{}, []byte("part-1"), bigPayload})
	// Coalesced stream containing 2 messages + READY + PING
	readyRaw, err := EncodeReady(SockDEALER, "cli-42", Property{Key: "X-Role", Value: "test"})
	if err != nil {
		t.Fatal(err)
	}
	pingRaw, err := EncodePing(25, []byte("ctx-1234"))
	if err != nil {
		t.Fatal(err)
	}
	stream := bytes.Join([][]byte{mp, short, readyRaw, pingRaw}, nil)

	// Read byte-by-byte to prove fragmentation immunity AND coalescing handling.
	r := &byteByByteReader{data: stream}
	m1, err := ReadMessage(r, DefaultMaxFrameBytes, 10)
	if err != nil {
		t.Fatalf("read m1: %v", err)
	}
	if m1.IsCommand || len(m1.Parts) != 3 || len(m1.Parts[0].Body) != 0 || string(m1.Parts[1].Body) != "part-1" || !bytes.Equal(m1.Parts[2].Body, bigPayload) {
		t.Fatalf("unexpected m1 parts: %d", len(m1.Parts))
	}
	m2, err := ReadMessage(r, DefaultMaxFrameBytes, 10)
	if err != nil || string(m2.Parts[0].Body) != "hello" {
		t.Fatalf("unexpected m2: %v", err)
	}
	m3, err := ReadMessage(r, DefaultMaxFrameBytes, 10)
	if err != nil || !m3.IsCommand {
		t.Fatalf("unexpected m3: %v", err)
	}
	cmd, err := DecodeCommand(m3.Parts[0].Body)
	if err != nil || cmd.Name != CmdReady {
		t.Fatalf("unexpected cmd: %+v %v", cmd, err)
	}
	props, err := DecodeMetadata(cmd.Data)
	if err != nil {
		t.Fatalf("DecodeMetadata: %v", err)
	}
	if st, _ := LookupMeta(props, "socket-type"); st != SockDEALER {
		t.Fatalf("expected case-insensitive Socket-Type=DEALER, got %q", st)
	}
	if id, _ := LookupMeta(props, "Identity"); id != "cli-42" {
		t.Fatalf("expected Identity=cli-42, got %q", id)
	}
	if xr, _ := LookupMeta(props, "X-Role"); xr != "test" {
		t.Fatalf("expected X-Role=test, got %q", xr)
	}

	m4, err := ReadMessage(r, DefaultMaxFrameBytes, 10)
	if err != nil || !m4.IsCommand {
		t.Fatalf("unexpected m4: %v", err)
	}
	pcmd, err := DecodeCommand(m4.Parts[0].Body)
	if err != nil || pcmd.Name != CmdPing {
		t.Fatalf("unexpected pcmd: %+v %v", pcmd, err)
	}
	ttl, ctx, err := DecodePing(pcmd.Data)
	if err != nil || ttl != 25 || string(ctx) != "ctx-1234" {
		t.Fatalf("unexpected ping: ttl=%d ctx=%q err=%v", ttl, string(ctx), err)
	}

	// Reject reserved flags and COMMAND+MORE.
	if _, err := ReadFrame(bytes.NewReader([]byte{0x80, 0x00}), 64); err == nil {
		t.Fatal("expected error for reserved flag bits")
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{FlagCommand | FlagMore, 0x01, 'X'}), 64); err == nil {
		t.Fatal("expected error for COMMAND+MORE")
	}

	// Truncated metadata returns error.
	if _, err := DecodeMetadata([]byte{0x04, 'T', 'E', 'S', 'T', 0x00, 0x00}); err == nil {
		t.Fatal("expected error for truncated metadata")
	}
}

func TestE2EReqRepAndPingPong(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.SocketType = SockREP
	scfg.ReplyMode = "echo"
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.SocketType = SockREQ
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Single + multipart echo (including >255B LONG frame)
	big := bytes.Repeat([]byte("A"), 400)
	reply, err := cli.SendMultipart([][]byte{[]byte("hello-zmq"), big}, true)
	if err != nil {
		t.Fatalf("SendMultipart REQ/REP: %v", err)
	}
	if len(reply) != 2 || reply[0].Text != "hello-zmq" || len(reply[1].Text) != 400 {
		t.Fatalf("unexpected reply: %+v", reply)
	}

	// Template reply mode
	scfg.ReplyMode = "template"
	scfg.ReplyTemplate = "ACK[{{payload}}]"
	srv.ApplyConfig(scfg)
	reply2, err := cli.SendMultipart([][]byte{[]byte("ping-msg")}, true)
	if err != nil || len(reply2) != 1 || reply2[0].Text != "ACK[ping-msg]" {
		t.Fatalf("template reply failed: %+v err=%v", reply2, err)
	}

	// JSON reply mode
	scfg.ReplyMode = "json"
	srv.ApplyConfig(scfg)
	reply3, err := cli.SendMultipart([][]byte{[]byte("json-check")}, true)
	if err != nil || len(reply3) != 1 || !strings.Contains(reply3[0].Text, `"ok":true`) {
		t.Fatalf("json reply failed: %+v err=%v", reply3, err)
	}

	// ZMTP 3.1 PING/PONG context echo
	echo, err := cli.Ping(30, []byte("hb-ctx-99"))
	if err != nil {
		t.Fatalf("PING failed: %v", err)
	}
	if string(echo) != "hb-ctx-99" {
		t.Fatalf("expected PONG echo 'hb-ctx-99', got %q", string(echo))
	}

	// Verify TX/RX Fields audit on both sides.
	assertAllTXRXHaveFields(t, "REQ/REP server", sh.snapshot())
	assertAllTXRXHaveFields(t, "REQ/REP client", ch.snapshot())
}

func TestE2EPubSubPrefixAndRefcount(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.SocketType = SockPUB
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.SocketType = SockSUB
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Subscribe twice to "sensor." (RFC 23 additive refcount).
	if err := cli.Subscribe("sensor."); err != nil {
		t.Fatal(err)
	}
	if err := cli.Subscribe("sensor."); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Second, "refcount=2 on server", func() bool {
		snap := srv.SnapshotMap()
		subs, _ := snap["subs"].([]SubEntryView)
		return len(subs) == 1 && subs[0].Prefix == "sensor." && subs[0].Count == 2
	})

	// Non-matching topic MUST be filtered out.
	delivered, err := srv.Publish("alarm.fire", "hot", nil, false)
	if err != nil || delivered != 0 {
		t.Fatalf("expected 0 delivered for alarm.fire, got %d err=%v", delivered, err)
	}
	// Matching topic delivered.
	delivered, err = srv.Publish("sensor.temp", "23.5", nil, false)
	if err != nil || delivered != 1 {
		t.Fatalf("expected 1 delivered for sensor.temp, got %d err=%v", delivered, err)
	}
	waitFor(t, time.Second, "client receives sensor.temp", func() bool {
		msgs := cli.ListMessages()
		return len(msgs) == 1 && msgs[0].Topic == "sensor.temp" && len(msgs[0].Parts) == 2 && msgs[0].Parts[1].Text == "23.5"
	})

	// One unsubscribe leaves refcount=1 -> still subscribed!
	if err := cli.Unsubscribe("sensor."); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Second, "refcount=1 on server", func() bool {
		snap := srv.SnapshotMap()
		subs, _ := snap["subs"].([]SubEntryView)
		return len(subs) == 1 && subs[0].Count == 1
	})
	delivered, _ = srv.Publish("sensor.hum", "48%", nil, false)
	if delivered != 1 {
		t.Fatalf("expected still delivered after 1 of 2 unsubscribes, got %d", delivered)
	}

	// Second unsubscribe removes subscription completely -> filtered!
	if err := cli.Unsubscribe("sensor."); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Second, "sub removed on server", func() bool {
		snap := srv.SnapshotMap()
		subs, _ := snap["subs"].([]SubEntryView)
		return len(subs) == 0
	})
	delivered, _ = srv.Publish("sensor.hum", "50%", nil, false)
	if delivered != 0 {
		t.Fatalf("expected 0 delivered after 2nd unsubscribe, got %d", delivered)
	}

	assertAllTXRXHaveFields(t, "PUB/SUB server", sh.snapshot())
	assertAllTXRXHaveFields(t, "PUB/SUB client", ch.snapshot())
}

func TestE2EPushPullAndPair(t *testing.T) {
	// PUSH/PULL
	pullPort := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	pullSrv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = pullPort
	scfg.SocketType = SockPULL
	if err := pullSrv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer pullSrv.Stop()

	pushCli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = pullPort
	ccfg.SocketType = SockPUSH
	if err := pushCli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer pushCli.Stop()

	if _, err := pushCli.SendMultipart([][]byte{[]byte("job-1"), []byte("payload-1")}, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Second, "PULL server collects pushed multipart message", func() bool {
		snap := pullSrv.SnapshotMap()
		msgs, _ := snap["messages"].([]MessageView)
		return len(msgs) == 1 && len(msgs[0].Parts) == 2 && msgs[0].Parts[0].Text == "job-1" && msgs[0].Parts[1].Text == "payload-1"
	})

	// PAIR (bidirectional + exclusive second peer rejected)
	pairPort := freeTCPPort(t)
	psh := &captureHost{dir: t.TempDir()}
	pch := &captureHost{dir: t.TempDir()}
	pairSrv := NewServer(psh)
	pcfg := DefaultServerConfig()
	pcfg.Host = "127.0.0.1"
	pcfg.Port = pairPort
	pcfg.SocketType = SockPAIR
	if err := pairSrv.Start(pcfg); err != nil {
		t.Fatal(err)
	}
	defer pairSrv.Stop()

	pairCli := NewClient(pch)
	pccfg := DefaultClientConfig()
	pccfg.Host = "127.0.0.1"
	pccfg.Port = pairPort
	pccfg.SocketType = SockPAIR
	if err := pairCli.Start(pccfg); err != nil {
		t.Fatal(err)
	}
	defer pairCli.Stop()

	if _, err := pairCli.SendMultipart([][]byte{[]byte("c->s")}, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Second, "PAIR server receives c->s", func() bool {
		snap := pairSrv.SnapshotMap()
		msgs, _ := snap["messages"].([]MessageView)
		return len(msgs) == 1 && msgs[0].Parts[0].Text == "c->s"
	})

	if sent, err := pairSrv.SendPair("", [][]byte{[]byte("s->c")}); err != nil || sent != 1 {
		t.Fatalf("PAIR SendPair failed: sent=%d err=%v", sent, err)
	}
	waitFor(t, time.Second, "PAIR client receives s->c", func() bool {
		msgs := pairCli.ListMessages()
		for _, m := range msgs {
			if m.Direction == "IN" && len(m.Parts) > 0 && m.Parts[0].Text == "s->c" {
				return true
			}
		}
		return false
	})

	// Second PAIR client MUST be rejected.
	pairCli2 := NewClient(&captureHost{dir: t.TempDir()})
	if err := pairCli2.Start(pccfg); err == nil {
		pairCli2.Stop()
		t.Fatal("expected 2nd PAIR peer to be rejected")
	}

	assertAllTXRXHaveFields(t, "PAIR server", psh.snapshot())
	assertAllTXRXHaveFields(t, "PAIR client", pch.snapshot())
}

func TestRejectIncompatibleSocketAndNonNullMechanisms(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.SocketType = SockREP
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// Incompatible Socket-Type: SUB connecting to REP.
	cli := NewClient(&captureHost{dir: t.TempDir()})
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.SocketType = SockSUB
	if err := cli.Start(ccfg); err == nil {
		cli.Stop()
		t.Fatal("expected incompatible Socket-Type SUB->REP to fail")
	}

	// Raw TCP peers presenting PLAIN and CURVE greetings MUST be rejected with ERROR command.
	for _, mech := range []string{MechPlain, MechCurve} {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		// Drain server greeting
		if _, _, err := ReadGreeting(conn); err != nil {
			conn.Close()
			t.Fatalf("read server greeting: %v", err)
		}
		g := NewGreeting(mech, false)
		if _, err := conn.Write(g.Raw[:]); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		fr, err := ReadFrame(conn, 512)
		conn.Close()
		if err != nil {
			t.Fatalf("expected ERROR command for %s, got err=%v", mech, err)
		}
		if !fr.IsCommand() {
			t.Fatalf("expected command frame for %s rejection", mech)
		}
		cmd, _ := DecodeCommand(fr.Body)
		if cmd.Name != CmdError || !strings.Contains(DecodeErrorReason(cmd.Data), mech) {
			t.Fatalf("expected ERROR mentioning %s, got cmd=%s reason=%q", mech, cmd.Name, DecodeErrorReason(cmd.Data))
		}
	}
	assertAllTXRXHaveFields(t, "rejection audit server", sh.snapshot())
}

func TestFaultInjectionAndStopPromptly(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.SocketType = SockREP
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "f-drop", Enabled: true, Op: "MESSAGE", Target: "dropme", Action: core.FaultDrop, Remaining: 1},
		{ID: "f-err", Enabled: true, Op: "MESSAGE", Target: "errme", Action: core.FaultErrorCode, ErrorCode: "E_FAULT", Remaining: 1},
		{ID: "f-corrupt", Enabled: true, Op: "MESSAGE", Target: "badflag", Action: core.FaultCorruptChecksum, Remaining: 1},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.SocketType = SockREQ
	ccfg.RequestTimeoutMs = 500
	ccfg.AutoReconnect = false
	if err := cli.Start(ccfg); err != nil {
		srv.Stop()
		t.Fatal(err)
	}

	// 1. drop -> timeout
	if _, err := cli.SendMultipart([][]byte{[]byte("dropme")}, true); err == nil {
		t.Fatal("expected timeout on dropped reply")
	}

	// 2. corrupt_checksum (reserved flag bit) -> client detects bad flags & disconnects
	if _, err := cli.SendMultipart([][]byte{[]byte("badflag")}, true); err == nil {
		t.Fatal("expected error on corrupted flags reply")
	}
	cli.Stop()

	// 3. Reconnect & trigger error_code -> receives ZMTP ERROR
	if err := cli.Start(ccfg); err != nil {
		srv.Stop()
		t.Fatal(err)
	}
	if _, err := cli.SendMultipart([][]byte{[]byte("errme")}, true); err == nil || !strings.Contains(err.Error(), "E_FAULT") {
		t.Fatalf("expected E_FAULT error, got %v", err)
	}
	cli.Stop()

	// 4. Stop() < 2s while client stays connected.
	cli2 := NewClient(&captureHost{dir: t.TempDir()})
	if err := cli2.Start(ccfg); err != nil {
		srv.Stop()
		t.Fatal(err)
	}
	defer cli2.Stop()

	done := make(chan error, 1)
	go func() { done <- srv.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Stop() error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Stop() hung (>2s) while client stayed connected!")
	}
}

func TestIdleDisconnectAndAutoReconnect(t *testing.T) {
	port := freeTCPPort(t)
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("zeromq plugin not registered")
	}
	srvDir := t.TempDir()
	sh1 := &captureHost{dir: srvDir}
	srv1, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	if err := srv1.Start(sraw); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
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
	defer cli.Stop()

	// Stay completely idle and stop server -> instant DISCONNECT log.
	time.Sleep(100 * time.Millisecond)
	if err := srv1.Stop(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "idle client DISCONNECT SYS log", func() bool {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				return true
			}
		}
		return false
	})

	// Restart server on same port -> auto RECONNECT SYS log.
	sh2 := &captureHost{dir: srvDir}
	srv2, err := f.New(core.RoleServer, sh2)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	waitFor(t, 3*time.Second, "client auto RECONNECT SYS log", func() bool {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
				return true
			}
		}
		return false
	})

	// Manual reconnect invoke command works.
	if _, err := cli.Invoke("reconnect", nil); err != nil {
		t.Fatalf("manual reconnect invoke failed: %v", err)
	}
	waitFor(t, 2*time.Second, "client connected after manual reconnect", func() bool {
		snap, err := cli.Invoke("get_snapshot", nil)
		if err != nil {
			return false
		}
		st := snap.(map[string]any)["status"].(ClientStatus)
		return st.Connected
	})
}
