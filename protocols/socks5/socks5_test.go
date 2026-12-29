package socks5

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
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
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func assertNoSecretLeak(t *testing.T, label string, logs []core.FrameLog, secret string) {
	t.Helper()
	secretHex := strings.ToUpper(hex.EncodeToString([]byte(secret)))
	for i, l := range logs {
		if strings.Contains(l.Summary, secret) {
			t.Errorf("%s log[%d] Summary leaked plaintext password!", label, i)
		}
		if strings.Contains(strings.ToUpper(l.RawHex), secretHex) {
			t.Errorf("%s log[%d] RawHex leaked password hex (%s)!", label, i, l.RawHex)
		}
		for _, f := range l.Fields {
			if strings.Contains(f.Raw, secret) || strings.Contains(f.Value, secret) {
				t.Errorf("%s log[%d] field %q leaked plaintext password!", label, i, f.Name)
			}
		}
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

func hasReconnectOK(logs []core.FrameLog) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONNECT") && !l.IsError {
			return true
		}
	}
	return false
}

func startTCPEcho(t *testing.T, network string) (string, func()) {
	t.Helper()
	addr := "127.0.0.1:0"
	if network == "tcp6" {
		addr = "[::1]:0"
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("%s unavailable: %v", network, err)
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startUDPEcho(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, r, rerr := pc.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], r)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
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

func TestCodecAndDescribeFields(t *testing.T) {
	// Greeting roundtrip
	gRaw, err := EncodeGreeting([]byte{MethodNoAuth, MethodGSSAPI, MethodUserPass})
	if err != nil {
		t.Fatal(err)
	}
	g, _, err := ReadGreeting(bytes.NewReader(gRaw))
	if err != nil || len(g.Methods) != 3 {
		t.Fatalf("greeting decode failed: %+v err=%v", g, err)
	}

	// RFC 1929 Auth redaction
	secret := "SuperSecret#99"
	aRaw, err := EncodeAuthRequest("alice", secret)
	if err != nil {
		t.Fatal(err)
	}
	sum, fc, fields, isErr := DescribeSOCKS5Packet(aRaw, "auth_req")
	if isErr || fc != "AUTH_REQ" || len(fields) < 5 {
		t.Fatalf("bad auth_req describe: sum=%q fc=%q fields=%+v err=%v", sum, fc, fields, isErr)
	}
	redHex := RedactPacketHex(aRaw, "auth_req")
	if strings.Contains(sum, secret) || strings.Contains(redHex, strings.ToUpper(hex.EncodeToString([]byte(secret)))) {
		t.Fatalf("password leaked in summary=%q or hex=%q", sum, redHex)
	}

	// IPv4 / DOMAINNAME / IPv6 request & reply roundtrips
	addrs := []Address{
		{ATYP: ATYPIPv4, IP: net.ParseIP("127.0.0.1").To4()},
		{ATYP: ATYPDomain, Domain: "example.com"},
		{ATYP: ATYPIPv6, IP: net.ParseIP("::1").To16()},
	}
	for _, a := range addrs {
		reqRaw, err := EncodeRequest(CmdConnect, a, 443)
		if err != nil {
			t.Fatalf("encode req %v: %v", a, err)
		}
		req, _, err := ReadRequest(bytes.NewReader(reqRaw))
		if err != nil || req.Port != 443 || req.Addr.String() != a.String() {
			t.Fatalf("decode req mismatch: got=%+v want=%+v err=%v", req, a, err)
		}
		_, _, rf, rErr := DescribeSOCKS5Packet(reqRaw, "request")
		if rErr || len(rf) == 0 {
			t.Fatalf("describe req failed: %+v", rf)
		}
		udpRaw, err := EncodeUDPDatagram(0x00, a, 5353, []byte("ping"))
		if err != nil {
			t.Fatal(err)
		}
		d, err := DecodeUDPDatagram(udpRaw)
		if err != nil || d.Port != 5353 || string(d.Data) != "ping" {
			t.Fatalf("decode udp failed: %+v err=%v", d, err)
		}
		_, _, uf, uErr := DescribeSOCKS5Packet(udpRaw, "udp")
		if uErr || len(uf) == 0 {
			t.Fatalf("describe udp failed: %+v", uf)
		}
	}

	// Short / malformed frames MUST always return non-empty Fields with non-empty Name
	badCases := []struct {
		raw   []byte
		stage string
	}{
		{nil, "greeting"},
		{[]byte{0x04, 0x01, 0x00}, "greeting"},
		{[]byte{0x05}, "greeting"},
		{[]byte{0x05, 0x00}, "greeting"},
		{[]byte{0x05, 0x02, 0x00}, "greeting"},
		{[]byte{0x05}, "method"},
		{[]byte{0x05, 0xFF}, "method"},
		{[]byte{0x01}, "auth_req"},
		{[]byte{0x01, 0x05, 'a'}, "auth_req"},
		{[]byte{0x02, 0x00}, "auth_rep"},
		{[]byte{0x05, 0x01, 0x00, 0x09}, "request"},
		{[]byte{0x05, 0x01, 0x01, 0x01, 127, 0, 0, 1, 0, 80}, "request"},
		{[]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0}, "reply"},
		{[]byte{0x00}, "udp"},
		{[]byte{0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0, 53, 'x'}, "udp"},
	}
	for i, tc := range badCases {
		_, _, f, isErr := DescribeSOCKS5Packet(tc.raw, tc.stage)
		if !isErr {
			t.Errorf("badCase[%d] (%s) expected isErr=true", i, tc.stage)
		}
		if len(f) == 0 {
			t.Errorf("badCase[%d] (%s) returned empty Fields", i, tc.stage)
		}
		for _, item := range f {
			if item.Name == "" {
				t.Errorf("badCase[%d] (%s) has empty field Name", i, tc.stage)
			}
		}
	}
	// Arbitrary raw hex must still return non-empty Fields.
	if _, _, f, _ := DescribeSOCKS5Packet([]byte{0xDE, 0xAD}, "raw"); len(f) == 0 || f[0].Name == "" {
		t.Errorf("raw fallback returned empty Fields: %+v", f)
	}
}

func TestNoAuthConnectDomainIPv6AndBuiltinEcho(t *testing.T) {
	echo4, stop4 := startTCPEcho(t, "tcp4")
	defer stop4()
	_, p4Str, _ := net.SplitHostPort(echo4)
	var p4 int
	_ = json.Unmarshal([]byte(p4Str), &p4)

	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cli := NewClient(ch)

	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.EnableEchoTarget = true
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// IPv4 CONNECT
	rec, err := cli.ConnectAndSend(ConnectAndSendParams{
		TargetHost: "127.0.0.1", TargetPort: p4, ATYP: "ipv4",
		Payload: "hello-v4", PayloadFormat: "text", ReadReply: true, TimeoutMs: 3000,
	})
	if err != nil || rec.Response != "hello-v4" {
		t.Fatalf("IPv4 CONNECT failed: rec=%+v err=%v", rec, err)
	}

	// DOMAINNAME CONNECT ("localhost")
	recDom, err := cli.ConnectAndSend(ConnectAndSendParams{
		TargetHost: "localhost", TargetPort: p4, ATYP: "domain",
		Payload: "hello-dom", PayloadFormat: "text", ReadReply: true, TimeoutMs: 3000,
	})
	if err != nil || recDom.Response != "hello-dom" {
		t.Fatalf("DOMAINNAME CONNECT failed: rec=%+v err=%v", recDom, err)
	}

	// Built-in Echo target TCP
	snap := srv.SnapshotMap()
	echoTCP, _ := snap["echoTcpAddr"].(string)
	if echoTCP == "" {
		t.Fatal("expected built-in echoTcpAddr")
	}
	eh, epStr, _ := net.SplitHostPort(echoTCP)
	var ep int
	_ = json.Unmarshal([]byte(epStr), &ep)
	recEcho, err := cli.ConnectAndSend(ConnectAndSendParams{
		TargetHost: eh, TargetPort: ep, ATYP: "ipv4",
		Payload: "builtin-echo", PayloadFormat: "text", ReadReply: true, TimeoutMs: 3000,
	})
	if err != nil || recEcho.Response != "builtin-echo" {
		t.Fatalf("builtin TCP echo CONNECT failed: rec=%+v err=%v", recEcho, err)
	}

	// IPv6 CONNECT (if IPv6 loopback is available)
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		go func() {
			for {
				c, aerr := ln6.Accept()
				if aerr != nil {
					return
				}
				go func(cc net.Conn) { defer cc.Close(); _, _ = io.Copy(cc, cc) }(c)
			}
		}()
		defer ln6.Close()
		p6 := ln6.Addr().(*net.TCPAddr).Port
		rec6, err := cli.ConnectAndSend(ConnectAndSendParams{
			TargetHost: "::1", TargetPort: p6, ATYP: "ipv6",
			Payload: "hello-v6", PayloadFormat: "text", ReadReply: true, TimeoutMs: 3000,
		})
		if err != nil || rec6.Response != "hello-v6" {
			t.Fatalf("IPv6 CONNECT failed: rec=%+v err=%v", rec6, err)
		}
	}

	_ = cli.Stop()
	_ = srv.Stop()
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
}

func TestUserPassAuthAndRedaction(t *testing.T) {
	echo4, stop4 := startTCPEcho(t, "tcp4")
	defer stop4()
	_, p4Str, _ := net.SplitHostPort(echo4)
	var p4 int
	_ = json.Unmarshal([]byte(p4Str), &p4)

	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.RequireAuth = true
	scfg.AllowNoAuth = false
	secret := "MyTopSecret!2026"
	scfg.Users = []UserEntry{{Username: "tester", Password: secret, Enabled: true}}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// 1. Client offering only NO AUTH must be rejected with 0xFF
	chNo := &captureHost{dir: t.TempDir()}
	cliNo := NewClient(chNo)
	cNo := DefaultClientConfig()
	cNo.Host, cNo.Port, cNo.AuthMethod = "127.0.0.1", port, "none"
	if err := cliNo.Start(cNo); err == nil {
		_ = cliNo.Stop()
		t.Fatal("expected NO AUTH rejection (0xFF)")
	}
	assertAllTXRXHaveFields(t, "client-noauth", chNo.snapshot())

	// 2. Wrong password must fail with 0x01 and server closes
	wrongSecret := "WrongPwd!123"
	chBad := &captureHost{dir: t.TempDir()}
	cliBad := NewClient(chBad)
	cBad := DefaultClientConfig()
	cBad.Host, cBad.Port, cBad.AuthMethod, cBad.Username, cBad.Password = "127.0.0.1", port, "userpass", "tester", wrongSecret
	if err := cliBad.Start(cBad); err == nil {
		_ = cliBad.Stop()
		t.Fatal("expected RFC 1929 failure with wrong password")
	}
	assertNoSecretLeak(t, "client-bad", chBad.snapshot(), wrongSecret)
	assertNoSecretLeak(t, "server-bad", sh.snapshot(), wrongSecret)

	// 3. Valid credentials succeed & relay
	chOK := &captureHost{dir: t.TempDir()}
	cliOK := NewClient(chOK)
	cOK := DefaultClientConfig()
	cOK.Host, cOK.Port, cOK.AuthMethod, cOK.Username, cOK.Password = "127.0.0.1", port, "userpass", "tester", secret
	if err := cliOK.Start(cOK); err != nil {
		t.Fatalf("expected RFC 1929 auth success: %v", err)
	}
	rec, err := cliOK.ConnectAndSend(ConnectAndSendParams{
		TargetHost: "127.0.0.1", TargetPort: p4, ATYP: "ipv4",
		Payload: "auth-ok", PayloadFormat: "text", ReadReply: true, TimeoutMs: 3000,
	})
	if err != nil || rec.Response != "auth-ok" {
		t.Fatalf("auth CONNECT failed: rec=%+v err=%v", rec, err)
	}
	_ = cliOK.Stop()
	_ = srv.Stop()

	assertNoSecretLeak(t, "server", sh.snapshot(), secret)
	assertNoSecretLeak(t, "client-ok", chOK.snapshot(), secret)
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client-ok", chOK.snapshot())
}

func TestBindTwoReplyAndUDPAssociate(t *testing.T) {
	udpEcho, stopUDP := startUDPEcho(t)
	defer stopUDP()
	uh, upStr, _ := net.SplitHostPort(udpEcho)
	var up int
	_ = json.Unmarshal([]byte(upStr), &up)

	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cli := NewClient(ch)

	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// BIND two-reply flow
	bRec, err := cli.BindRequest(BindRequestParams{
		ExpectedHost: "0.0.0.0", ExpectedPort: 0, ATYP: "ipv4",
		TimeoutMs: 4000, SendPayload: "bind-hello", TriggerTest: true,
	})
	if err != nil || !bRec.Success || bRec.BindAddr == "" || bRec.BindAddr2 == "" || bRec.Response != "bind-hello" {
		t.Fatalf("BIND two-reply failed: rec=%+v err=%v", bRec, err)
	}

	// UDP ASSOCIATE round-trip
	uRec, err := cli.UDPAssociateSend(UDPAssociateSendParams{
		TargetHost: uh, TargetPort: up, ATYP: "ipv4",
		Payload: "udp-hello", PayloadFormat: "text", ExpectReply: true, TimeoutMs: 3000,
	})
	if err != nil || !uRec.Success || uRec.Response != "udp-hello" {
		t.Fatalf("UDP ASSOCIATE failed: rec=%+v err=%v", uRec, err)
	}

	// Raw fragmented UDP packet (FRAG != 0x00) must be dropped silently per RFC 1928 §7
	ctrl, err := cli.dialAndHandshake(ccfg, false)
	if err != nil {
		t.Fatal(err)
	}
	reqRaw, _ := EncodeRequest(CmdUDPAssociate, zeroAddr(), 0)
	_, _ = ctrl.Write(reqRaw)
	rep, _, err := ReadReply(ctrl)
	if err != nil || rep.Rep != RepSucceeded {
		_ = ctrl.Close()
		t.Fatalf("udp assoc ctrl failed: %+v err=%v", rep, err)
	}
	usock, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(rep.Port)})
	if err != nil {
		_ = ctrl.Close()
		t.Fatal(err)
	}
	fragPkt, _ := EncodeUDPDatagram(0x01, Address{ATYP: ATYPIPv4, IP: net.ParseIP("127.0.0.1").To4()}, uint16(up), []byte("frag"))
	_, _ = usock.Write(fragPkt)
	_ = usock.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var buf [64]byte
	if n, rerr := usock.Read(buf[:]); rerr == nil && n > 0 {
		_ = usock.Close()
		_ = ctrl.Close()
		t.Fatalf("expected fragmented UDP packet to be dropped, got %dB", n)
	}
	_ = usock.Close()
	_ = ctrl.Close()

	_ = cli.Stop()
	_ = srv.Stop()
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
}

func TestRulesetBlockDisabledAndFaultInjection(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cli := NewClient(ch)

	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.BlockedHosts = []string{"blocked.local"}
	scfg.EnableBind = false
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Blocked host -> 0x02
	rec, err := cli.ConnectAndSend(ConnectAndSendParams{
		TargetHost: "blocked.local", TargetPort: 80, ATYP: "domain", TimeoutMs: 2000,
	})
	if err == nil || !strings.Contains(rec.RepCode, "0x02") {
		t.Fatalf("expected REP 0x02, got rec=%+v err=%v", rec, err)
	}

	// Disabled BIND -> 0x07
	bRec, err := cli.BindRequest(BindRequestParams{ExpectedHost: "0.0.0.0", TimeoutMs: 2000})
	if err == nil || !strings.Contains(bRec.RepCode, "0x07") {
		t.Fatalf("expected REP 0x07, got rec=%+v err=%v", bRec, err)
	}

	// Invalid ATYP via send_raw
	_, _ = cli.SendRawHex("05 01 00", true, 1000)

	_ = cli.Stop()
	_ = srv.Stop()
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
}

func TestIdleDisconnectReconnectAndPromptStop(t *testing.T) {
	port := freeTCPPort(t)
	srvDir := t.TempDir()
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("socks5 not registered")
	}

	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "autoReconnect": true, "reconnectIntervalMs": 500})

	sh1 := &captureHost{dir: srvDir}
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
	defer cli.Stop()

	time.Sleep(120 * time.Millisecond)

	// Verify Stop() completes well within 500ms (target <100ms) with idle client connected.
	stopStart := time.Now()
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1 Stop error: %v", err)
		}
		if d := time.Since(stopStart); d > 500*time.Millisecond {
			t.Errorf("srv1 Stop took %s (expected <500ms)", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srv1 Stop HUNG with idle client connected!")
	}

	// Verify server lifecycle SYS logs.
	slogs := sh1.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSys(slogs, kind) {
			t.Errorf("srv1 missing SYS %s log", kind)
		}
	}

	// Verify idle client emits DISCONNECT promptly.
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSys(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSys(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("idle client did NOT emit DISCONNECT SYS log! logs=%+v", ch.snapshot())
	}

	// Restart server on same port and verify automatic RECONNECT.
	sh2 := &captureHost{dir: srvDir}
	srv2, err := f.New(core.RoleServer, sh2)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hasReconnectOK(ch.snapshot()) {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !hasReconnectOK(ch.snapshot()) {
		t.Fatalf("idle client did NOT emit RECONNECT success log! logs=%+v", ch.snapshot())
	}

	_ = cli.Stop()
	_ = srv2.Stop()
	assertAllTXRXHaveFields(t, "srv1", sh1.snapshot())
	assertAllTXRXHaveFields(t, "srv2", sh2.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
}
