package telnet

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	mu     sync.Mutex
	logs   []core.FrameLog
	cfgDir string
}

func (h *testHost) Emit(event string, payload any) {}
func (h *testHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}
func (h *testHost) NotifyStopped(reason string) {}
func (h *testHost) ConfigDir() string           { return h.cfgDir }

func (h *testHost) hasText(substr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, l := range h.logs {
		if strings.Contains(l.Summary, substr) || strings.Contains(l.RawHex, substr) {
			return true
		}
	}
	return false
}

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	port, _ := strconv.Atoi(p)
	return port
}

func TestTelnetParserAndEncoders(t *testing.T) {
	// NAWS with width=255 must double 0xFF inside subnegotiation per RFC 1073 §2.
	naws := EncodeNAWS(255, 42)
	wantNAWS := []byte{CmdIAC, CmdSB, OptNAWS, 0x00, 0xFF, 0xFF, 0x00, 42, CmdIAC, CmdSE}
	if !bytes.Equal(naws, wantNAWS) {
		t.Fatalf("EncodeNAWS(255,42) = %X, want %X", naws, wantNAWS)
	}

	// Build a combined stream with CR NUL, IAC IAC, NEG, NAWS, TTYPE, AYT, and stray SE.
	var stream []byte
	stream = append(stream, []byte("A\r\x00B\r\n")...)
	stream = append(stream, CmdIAC, CmdIAC)
	stream = append(stream, EncodeNeg(CmdWILL, OptEcho)...)
	stream = append(stream, naws...)
	stream = append(stream, EncodeTTYPEIs("VT100")...)
	stream = append(stream, EncodeCmd(CmdAYT)...)
	stream = append(stream, CmdIAC, CmdSE)

	// Feed 1 byte at a time to test fragmented TCP boundary handling.
	var p Parser
	var events []StreamEvent
	for i := range stream {
		events = append(events, p.Feed(stream[i:i+1])...)
	}

	var text bytes.Buffer
	var gotNeg, gotNAWS, gotTTYPE, gotAYT bool
	for _, ev := range events {
		switch ev.Type {
		case EventData:
			text.Write(ev.Data)
		case EventNeg:
			if ev.Cmd == CmdWILL && ev.Option == OptEcho {
				gotNeg = true
			}
		case EventSubneg:
			if ev.Option == OptNAWS {
				cols, rows, err := DecodeNAWS(ev.Data)
				if err == nil && cols == 255 && rows == 42 {
					gotNAWS = true
				}
			} else if ev.Option == OptTTYPE {
				q, name, err := DecodeTTYPE(ev.Data)
				if err == nil && q == TTYPEIs && name == "VT100" {
					gotTTYPE = true
				}
			}
		case EventCmd:
			if ev.Cmd == CmdAYT {
				gotAYT = true
			}
		}
	}
	wantText := []byte{'A', '\r', 'B', '\r', '\n', CmdIAC}
	if !bytes.Equal(text.Bytes(), wantText) {
		t.Fatalf("parsed text = %X, want %X", text.Bytes(), wantText)
	}
	if !gotNeg || !gotNAWS || !gotTTYPE || !gotAYT {
		t.Fatalf("missing events: neg=%v naws=%v ttype=%v ayt=%v", gotNeg, gotNAWS, gotTTYPE, gotAYT)
	}

	// ToNVTBytes converts bare LF->CRLF, bare CR->CR NUL, IAC->IAC IAC.
	got := ToNVTBytes("x\ny\rz")
	want := []byte{'x', '\r', '\n', 'y', '\r', 0x00, 'z'}
	if !bytes.Equal(got, want) {
		t.Fatalf("ToNVTBytes = %X, want %X", got, want)
	}
}

func TestTelnetConfigAutoGenerateAndReload(t *testing.T) {
	dir := t.TempDir()
	host := &testHost{cfgDir: dir}
	f := &factory{}
	inst, err := f.New(core.RoleServer, host)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected auto-generated %s: %v", cfgPath, err)
	}
	snap, err := inst.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(snap); err != nil {
		t.Fatalf("snapshot marshal failed: %v", err)
	}

	// Explicit empty slices must survive reload.
	altPath := filepath.Join(dir, "empty.json")
	fc := DefaultServerFileConfig()
	fc.Server.Port = 2323
	fc.Server.Users = []UserAccount{}
	fc.Server.Commands = []CommandRule{}
	fc.Server.IPWhitelist = []string{}
	if err := saveServerFileConfig(altPath, fc); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadServerFileConfig(altPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Port != 2323 || len(loaded.Server.Users) != 0 || len(loaded.Server.Commands) != 0 || len(loaded.Server.IPWhitelist) != 0 {
		t.Fatalf("explicit empty slices not preserved: %+v", loaded.Server)
	}
}

func TestTelnetServerClientEndToEnd(t *testing.T) {
	port := pickFreePort(t)
	srvHost := &testHost{}
	srv := NewServer(srvHost)
	sc := DefaultServerConfig()
	sc.Host = "127.0.0.1"
	sc.Port = port
	sc.MaxConnections = 2
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cliHost := &testHost{}
	cli := NewClient(cliHost)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.Username = "admin"
	cc.Password = "admin123"
	cc.TermType = "xterm-256color"
	cc.Cols = 80
	cc.Rows = 24
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Wait for auto-login & NAWS/TTYPE negotiation.
	waitFor(t, 3*time.Second, func() bool {
		conns := srv.ListConns()
		return len(conns) == 1 && conns[0].LoggedIn && conns[0].TermType == "xterm-256color" && conns[0].Cols == 80 && conns[0].Rows == 24
	}, "auto-login and NAWS/TTYPE negotiation")

	// Password must NEVER appear in either server or client logs.
	if srvHost.hasText("admin123") || cliHost.hasText("admin123") {
		t.Fatal("plaintext password leaked in logs")
	}
	if !srvHost.hasText("******") || !cliHost.hasText("******") {
		t.Fatal("expected masked password log entries")
	}

	// Send built-in & custom commands.
	if err := cli.SendLine("show alarms"); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendLine("echo HELLO_TELNET_OK"); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendLine("whoami"); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendCommand(CmdAYT); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		out := cli.TerminalOutput()
		return strings.Contains(out, "Bay-1 Overcurrent Pickup") &&
			strings.Contains(out, "HELLO_TELNET_OK") &&
			strings.Contains(out, "admin (admin)") &&
			strings.Contains(out, "is alive")
	}, "simulated CLI responses and AYT reply")

	// Test NAWS 255x64 escaping over live TCP.
	if err := cli.SendNAWS(255, 64); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		conns := srv.ListConns()
		return len(conns) == 1 && conns[0].Cols == 255 && conns[0].Rows == 64
	}, "NAWS 255x64 update")

	// Broadcast reaches active client.
	if n := srv.Broadcast("BROADCAST_MARKER_42"); n != 1 {
		t.Fatalf("expected broadcast sent=1, got %d", n)
	}
	waitFor(t, 2*time.Second, func() bool {
		return strings.Contains(cli.TerminalOutput(), "BROADCAST_MARKER_42")
	}, "broadcast delivery")

	// Wrong password rejected cleanly.
	badCli := NewClient(&testHost{})
	badCfg := cc
	badCfg.Password = "wrongpass"
	if err := badCli.Start(badCfg); err != nil {
		t.Fatal(err)
	}
	defer badCli.Stop()
	waitFor(t, 3*time.Second, func() bool {
		return strings.Contains(badCli.TerminalOutput(), "Login incorrect.")
	}, "wrong password rejection")

	// MaxConnections = 2 rejects third connection.
	raw, err := net.DialTimeout("tcp", srv.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 128)
	n, _ := raw.Read(buf)
	if !strings.Contains(string(buf[:n]), "Too many connections") {
		t.Fatalf("expected maxConnections rejection, got %q", string(buf[:n]))
	}
}

func TestTelnetPollingAndDisconnectReconnect(t *testing.T) {
	if !DefaultClientConfig().AutoReconnect {
		t.Fatal("expected DefaultClientConfig().AutoReconnect == true")
	}
	port := pickFreePort(t)
	sc := DefaultServerConfig()
	sc.Host = "127.0.0.1"
	sc.Port = port
	sc.RequireAuth = false
	srv := NewServer(&testHost{})
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}

	cliHost := &testHost{}
	cli := NewClient(cliHost)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.AutoLogin = false
	cc.ReconnectIntervalMs = 500
	if err := cli.Start(cc); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	cli.SetPolls([]PollTask{
		{ID: "p1", Name: "ayt", Enabled: true, Action: "ayt", IntervalMs: 200},
		{ID: "p2", Name: "cmd", Enabled: true, Action: "command", Command: "hostname", IntervalMs: 200},
	})
	waitFor(t, 3*time.Second, func() bool {
		polls := cli.ListPolls()
		return len(polls) == 2 && polls[0].OkCount > 0 && polls[1].OkCount > 0
	}, "periodic polling tasks")

	// Stop server -> disconnect + retry failure log + non-empty lastError.
	_ = srv.Stop()
	waitFor(t, 3*time.Second, func() bool {
		return cli.Status().State == "reconnecting" && cli.Status().LastError != "" &&
			cliHost.hasText("连接已断开") && cliHost.hasText("Telnet 重连失败")
	}, "disconnect and reconnect failure log")

	// Restart server -> automatic reconnect succeeds.
	srv2 := NewServer(&testHost{})
	if err := srv2.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	waitFor(t, 4*time.Second, func() bool {
		return cli.Status().State == "connected" && cliHost.hasText("重新连接成功")
	}, "auto-reconnect recovery")
}

func waitFor(t *testing.T, timeout time.Duration, fn func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}
