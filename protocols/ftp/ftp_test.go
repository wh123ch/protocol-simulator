package ftp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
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
		for _, f := range l.Fields {
			if strings.Contains(f.Value, substr) || strings.Contains(f.Raw, substr) {
				return true
			}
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

func TestFTPProtoHelpers(t *testing.T) {
	// RFC 2640 §3.1 single-<SP> keeps leading spaces in pathnames intact, restores <CR><NUL>.
	cmd, arg := ParseCommand("retr  leading space.txt\r\n")
	if cmd != "RETR" || arg != " leading space.txt" {
		t.Fatalf("ParseCommand leading space mismatch: cmd=%q arg=%q", cmd, arg)
	}
	cmd, arg = ParseCommand("stor a\r\x00b.txt\r\n")
	if cmd != "STOR" || arg != "a\rb.txt" {
		t.Fatalf("ParseCommand CR+NUL mismatch: cmd=%q arg=%q", cmd, arg)
	}
	cmd, arg = ParseCommand("noop\r\n")
	if cmd != "NOOP" || arg != "" {
		t.Fatalf("ParseCommand no-arg mismatch: cmd=%q arg=%q", cmd, arg)
	}

	// PORT / PASV round-trip.
	pstr, err := FormatPORT(net.ParseIP("127.0.0.1"), 50025) // 195*256 + 105
	if err != nil || pstr != "127,0,0,1,195,105" {
		t.Fatalf("FormatPORT = %q, err=%v", pstr, err)
	}
	h, port, err := ParsePASVReply("227 Entering Passive Mode (127,0,0,1,195,105).")
	if err != nil || h != "127.0.0.1" || port != 50025 {
		t.Fatalf("ParsePASVReply = (%q,%d), err=%v", h, port, err)
	}
	if _, _, err := ParsePORT("1,2,3,4,999,1"); err == nil {
		t.Fatal("expected ParsePORT out-of-range error")
	}

	// EPRT / EPSV round-trip (IPv4 + IPv6).
	e4, err := FormatEPRT(net.ParseIP("127.0.0.1"), 21210)
	if err != nil || e4 != "|1|127.0.0.1|21210|" {
		t.Fatalf("FormatEPRT IPv4 = %q, err=%v", e4, err)
	}
	proto, host, eport, err := ParseEPRT(e4)
	if err != nil || proto != 1 || host != "127.0.0.1" || eport != 21210 {
		t.Fatalf("ParseEPRT IPv4 = (%d,%q,%d), err=%v", proto, host, eport, err)
	}
	e6, err := FormatEPRT(net.ParseIP("::1"), 21211)
	if err != nil || e6 != "|2|::1|21211|" {
		t.Fatalf("FormatEPRT IPv6 = %q, err=%v", e6, err)
	}
	proto, host, eport, err = ParseEPRT(e6)
	if err != nil || proto != 2 || host != "::1" || eport != 21211 {
		t.Fatalf("ParseEPRT IPv6 = (%d,%q,%d), err=%v", proto, host, eport, err)
	}
	epPort, err := ParseEPSVReply("229 Entering Extended Passive Mode (|||50123|)")
	if err != nil || epPort != 50123 {
		t.Fatalf("ParseEPSVReply = %d, err=%v", epPort, err)
	}
	if _, _, _, err := ParseEPRT("|1|127.0.0.1|21"); err == nil {
		t.Fatal("expected ParseEPRT missing closing delimiter error")
	}

	// Multi-line reply parsing.
	br := bufio.NewReader(strings.NewReader("211-Extensions supported:\r\n UTF8\r\n SIZE\r\n211 End\r\n"))
	code, lines, _, err := ReadReply(br)
	if err != nil || code != 211 || len(lines) != 4 {
		t.Fatalf("ReadReply multiline = (%d,%v), err=%v", code, lines, err)
	}

	// PASS masking.
	if m := MaskCommandArg("PASS", "superSecret!"); m != "******" {
		t.Fatalf("MaskCommandArg(PASS) = %q", m)
	}
	if m := MaskCommandArg("USER", "admin"); m != "admin" {
		t.Fatalf("MaskCommandArg(USER) = %q", m)
	}

	// NVT-ASCII LF <-> CRLF.
	src := []byte("line1\nline2\r\nline3\n")
	nvt := ToNVTASCII(src)
	if !bytes.Equal(nvt, []byte("line1\r\nline2\r\nline3\r\n")) {
		t.Fatalf("ToNVTASCII = %q", nvt)
	}
	if !bytes.Equal(FromNVTASCII(nvt), []byte("line1\nline2\nline3\n")) {
		t.Fatalf("FromNVTASCII = %q", FromNVTASCII(nvt))
	}
}

func TestFTPConfigAutoGenerateAndReload(t *testing.T) {
	dir := t.TempDir()
	host := &testHost{cfgDir: dir}
	f := &factory{}
	inst, err := f.New(core.RoleServer, host)
	if err != nil {
		t.Fatalf("factory.New server failed: %v", err)
	}
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected auto-generated %s: %v", cfgPath, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ftp-files", "readme.txt")); err != nil {
		t.Fatalf("expected demo readme.txt: %v", err)
	}

	// Snapshot must serialize cleanly.
	snap, err := inst.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatalf("get_snapshot failed: %v", err)
	}
	if _, err := json.Marshal(snap); err != nil {
		t.Fatalf("marshal snapshot failed: %v", err)
	}

	// Empty users array in JSON must NOT fall back to default users.
	customPath := filepath.Join(dir, "custom.json")
	fc := DefaultServerFileConfig()
	fc.Server.Port = 2121
	fc.Server.Users = []UserAccount{}
	if err := saveServerFileConfig(customPath, fc); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadServerFileConfig(customPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Port != 2121 || len(loaded.Server.Users) != 0 {
		t.Fatalf("loaded custom config mismatch: port=%d users=%d", loaded.Server.Port, len(loaded.Server.Users))
	}
}

func TestFTPVFSPathTraversalBlocked(t *testing.T) {
	root := t.TempDir()
	v := NewVFS(root)
	cases := []string{
		"../secret.txt",
		"../../etc/passwd",
		`..\Windows\System32\cmd.exe`,
		`C:\Windows\win.ini`,
	}
	for _, p := range cases {
		virt, resolved, err := v.Resolve("/", "/", p)
		if err == nil {
			rel, rerr := filepath.Rel(v.RootDir(), resolved)
			if rerr != nil || strings.HasPrefix(rel, "..") {
				t.Fatalf("path traversal escaped root: input=%q virt=%q resolved=%q", p, virt, resolved)
			}
		}
	}
	virt, okPath, err := v.Resolve("/sub", "/sub", "hello.txt")
	if err != nil || virt != "/sub/hello.txt" || !strings.HasPrefix(okPath, v.RootDir()) {
		t.Fatalf("valid Resolve failed: virt=%q path=%q err=%v", virt, okPath, err)
	}
	if _, _, err := v.Resolve("/sub", "/sub", "../other.txt"); err == nil {
		t.Fatal("expected userHome escape to be rejected")
	}
	if _, _, err := v.Resolve("/", "/sub", "hello.txt"); err == nil {
		t.Fatal("expected path outside userHome to be rejected")
	}
}

func TestFTPServerClientEndToEnd(t *testing.T) {
	root := t.TempDir()
	vfs := NewVFS(root)
	if err := vfs.EnsureDemoFiles(); err != nil {
		t.Fatal(err)
	}
	lfContent := []byte("alpha\nbeta\ngamma\n")
	if err := os.WriteFile(filepath.Join(root, "ascii_test.txt"), lfContent, 0o644); err != nil {
		t.Fatal(err)
	}

	port := pickFreePort(t)
	srvHost := &testHost{}
	srv := NewServer(srvHost, vfs)
	srvCfg := DefaultServerConfig()
	srvCfg.Host = "127.0.0.1"
	srvCfg.Port = port
	srvCfg.PassiveHost = "127.0.0.1"
	srvCfg.PassivePortMin = 0
	srvCfg.PassivePortMax = 0
	srvCfg.RootDir = root
	srvCfg.AllowAnonymous = true
	srvCfg.AnonymousWrite = false
	srvCfg.MaxConnections = 4
	if err := srv.Start(srvCfg); err != nil {
		t.Fatalf("srv.Start failed: %v", err)
	}
	defer srv.Stop()

	// 1) Test all 4 data modes (epsv, pasv, eprt, port) for MLSD/LIST and download.
	localDir := t.TempDir()
	for _, mode := range []string{"epsv", "pasv", "eprt", "port"} {
		cliHost := &testHost{}
		cli := NewClient(cliHost)
		cfg := DefaultClientConfig()
		cfg.Host = "127.0.0.1"
		cfg.Port = port
		cfg.Username = "admin"
		cfg.Password = "admin123"
		cfg.DataMode = mode
		cfg.TransferType = "I"
		if err := cli.Start(cfg); err != nil {
			t.Fatalf("client Start (%s) failed: %v", mode, err)
		}
		entries, used, err := cli.List("/", true)
		if err != nil || used != "MLSD" || len(entries) < 2 {
			_ = cli.Stop()
			t.Fatalf("List MLSD (%s) failed: used=%s len=%d err=%v", mode, used, len(entries), err)
		}
		// Verify classic LIST parser path too.
		listEntries, usedList, err := cli.List("/", false)
		if err != nil || usedList != "LIST" || len(listEntries) < 2 {
			_ = cli.Stop()
			t.Fatalf("List LIST (%s) failed: used=%s len=%d err=%v", mode, usedList, len(listEntries), err)
		}
		dlPath := filepath.Join(localDir, "dl_"+mode+".bin")
		res, err := cli.Download("/data/sample.bin", dlPath, 0)
		if err != nil {
			_ = cli.Stop()
			t.Fatalf("Download (%s) failed: %v", mode, err)
		}
		got, _ := os.ReadFile(dlPath)
		want, _ := os.ReadFile(filepath.Join(root, "data", "sample.bin"))
		if !bytes.Equal(got, want) || res["bytes"] != len(want) {
			_ = cli.Stop()
			t.Fatalf("Download (%s) content mismatch: got=%d want=%d", mode, len(got), len(want))
		}
		if cliHost.hasText("admin123") {
			_ = cli.Stop()
			t.Fatalf("client log leaked password for mode %s", mode)
		}
		_ = cli.Stop()
	}

	if srvHost.hasText("admin123") {
		t.Fatal("server log leaked password admin123")
	}
	if !srvHost.hasText("******") {
		t.Fatal("expected masked PASS ****** in server logs")
	}

	// 2) Full RFC 959/2389/2428/3659 feature checks with admin client.
	cliHost := &testHost{}
	cli := NewClient(cliHost)
	cfg := DefaultClientConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Username = "admin"
	cfg.Password = "admin123"
	cfg.DataMode = "epsv"
	cfg.TransferType = "I"
	if err := cli.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// FEAT must NOT list FEAT itself and every feature line starts with a single space.
	rawFeat, err := cli.SendRaw("FEAT")
	if err != nil || rawFeat["code"] != 211 {
		t.Fatalf("FEAT failed: %v err=%v", rawFeat, err)
	}
	featLines := rawFeat["lines"].([]string)
	for _, ln := range featLines[1 : len(featLines)-1] {
		if !strings.HasPrefix(ln, " ") || strings.HasPrefix(ln, "  ") {
			t.Fatalf("FEAT line missing single leading space: %q", ln)
		}
		if strings.TrimSpace(ln) == "FEAT" {
			t.Fatal("FEAT must not list itself per RFC 2389")
		}
	}

	// OPTS UTF8 ON -> 200.
	rawOpts, err := cli.SendRaw("OPTS UTF8 ON")
	if err != nil || rawOpts["code"] != 200 {
		t.Fatalf("OPTS UTF8 ON failed: %v err=%v", rawOpts, err)
	}

	// EPRT unsupported AF -> 522.
	rawBadEprt, err := cli.SendRaw("EPRT |3|1.2.3.4|21|")
	if err != nil || rawBadEprt["code"] != 522 {
		t.Fatalf("expected 522 for unsupported EPRT proto, got %v err=%v", rawBadEprt, err)
	}

	// RNTO without RNFR -> 503.
	rawBadRnto, err := cli.SendRaw("RNTO orphan.txt")
	if err != nil || rawBadRnto["code"] != 503 {
		t.Fatalf("expected 503 for RNTO without RNFR, got %v err=%v", rawBadRnto, err)
	}

	// TYPE A ASCII SIZE exact CRLF byte check + MDTM + MLST.
	if err := cli.SetTransferType("A"); err != nil {
		t.Fatal(err)
	}
	st, err := cli.StatFile("/ascii_test.txt")
	if err != nil {
		t.Fatal(err)
	}
	wantASCIISize := int64(len(ToNVTASCII(lfContent)))
	if st["size"] != wantASCIISize {
		t.Fatalf("TYPE A SIZE = %v, want %d", st["size"], wantASCIISize)
	}
	if mdtm, _ := st["mdtm"].(string); len(mdtm) != 14 {
		t.Fatalf("expected 14-digit UTC MDTM, got %q", mdtm)
	}
	if mlst, _ := st["mlst"].(string); !strings.Contains(mlst, "type=file") {
		t.Fatalf("unexpected MLST line: %q", mlst)
	}
	asciiDL := filepath.Join(localDir, "ascii_dl.txt")
	if _, err := cli.Download("/ascii_test.txt", asciiDL, 0); err != nil {
		t.Fatal(err)
	}
	asciiGot, _ := os.ReadFile(asciiDL)
	if !bytes.Equal(asciiGot, ToNVTASCII(lfContent)) {
		t.Fatalf("TYPE A download mismatch: %q", asciiGot)
	}

	// Back to binary for STOR / APPE / STOU / REST / MKD / CWD / CDUP / RNFR / RNTO / DELE / RMD.
	if err := cli.SetTransferType("I"); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.MakeDir("/testdir"); err != nil {
		t.Fatalf("MKD failed: %v", err)
	}
	cwd, err := cli.ChangeDir("/testdir")
	if err != nil || cwd != "/testdir" {
		t.Fatalf("CWD failed: cwd=%q err=%v", cwd, err)
	}
	upSrc := filepath.Join(localDir, "upload.bin")
	orig := []byte("0123456789ABCDEF")
	if err := os.WriteFile(upSrc, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Upload(upSrc, "u.bin", "STOR", 0); err != nil {
		t.Fatalf("STOR failed: %v", err)
	}
	// REST upload overwrite tail without truncating head.
	patchSrc := filepath.Join(localDir, "patch.bin")
	patch := []byte("0123456789xyz!!!")
	if err := os.WriteFile(patchSrc, patch, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Upload(patchSrc, "u.bin", "STOR", 10); err != nil {
		t.Fatalf("REST+STOR failed: %v", err)
	}
	checkFull := filepath.Join(localDir, "u_full.bin")
	if _, err := cli.Download("u.bin", checkFull, 0); err != nil {
		t.Fatal(err)
	}
	gotFull, _ := os.ReadFile(checkFull)
	if !bytes.Equal(gotFull, patch) {
		t.Fatalf("REST+STOR result = %q, want %q", gotFull, patch)
	}

	// REST download resume.
	partDL := filepath.Join(localDir, "u_part.bin")
	if err := os.WriteFile(partDL, patch[:6], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Download("u.bin", partDL, 6); err != nil {
		t.Fatalf("REST+RETR failed: %v", err)
	}
	gotPart, _ := os.ReadFile(partDL)
	if !bytes.Equal(gotPart, patch) {
		t.Fatalf("REST+RETR result = %q, want %q", gotPart, patch)
	}

	// APPE append.
	appSrc := filepath.Join(localDir, "app.bin")
	_ = os.WriteFile(appSrc, []byte("+END"), 0o644)
	if _, err := cli.Upload(appSrc, "u.bin", "APPE", 0); err != nil {
		t.Fatalf("APPE failed: %v", err)
	}
	checkApp, _ := os.ReadFile(filepath.Join(root, "testdir", "u.bin"))
	if !bytes.Equal(checkApp, append(append([]byte{}, patch...), []byte("+END")...)) {
		t.Fatalf("APPE result mismatch: %q", checkApp)
	}

	// STOU unique store.
	stouRes, err := cli.Upload(appSrc, "", "STOU", 0)
	if err != nil {
		t.Fatalf("STOU failed: %v", err)
	}
	stouName, _ := stouRes["remotePath"].(string)
	if stouName == "" {
		t.Fatalf("STOU returned empty remotePath: %v", stouRes)
	}

	// RNFR/RNTO & DELE & CDUP & RMD.
	if err := cli.Rename("u.bin", "u2.bin"); err != nil {
		t.Fatalf("RNFR/RNTO failed: %v", err)
	}
	if err := cli.DeleteFile("u2.bin"); err != nil {
		t.Fatalf("DELE u2.bin failed: %v", err)
	}
	if err := cli.DeleteFile(stouName); err != nil {
		t.Fatalf("DELE %s failed: %v", stouName, err)
	}
	cwd, err = cli.ChangeDir("..")
	if err != nil || cwd != "/" {
		t.Fatalf("CDUP/CWD .. failed: cwd=%q err=%v", cwd, err)
	}
	if err := cli.RemoveDir("/testdir"); err != nil {
		t.Fatalf("RMD failed: %v", err)
	}

	// EPSV ALL must reject PORT, EPRT, and PASV with 503.
	if r, err := cli.SendRaw("EPSV ALL"); err != nil || r["code"] != 200 {
		t.Fatalf("EPSV ALL failed: %v err=%v", r, err)
	}
	for _, blocked := range []string{"PASV", "PORT 127,0,0,1,195,105", "EPRT |1|127.0.0.1|50025|"} {
		if r, err := cli.SendRaw(blocked); err != nil || r["code"] != 503 {
			t.Fatalf("expected 503 after EPSV ALL for %q, got %v err=%v", blocked, r, err)
		}
	}
	_ = cli.Stop()

	// 3) Read-only accounts (guest & anonymous) must be denied write/delete/mkdir with 550.
	for _, cred := range []struct{ user, pass string }{
		{"guest", "guest"},
		{"anonymous", "test@example.com"},
	} {
		ro := NewClient(&testHost{})
		rcfg := DefaultClientConfig()
		rcfg.Host = "127.0.0.1"
		rcfg.Port = port
		rcfg.Username = cred.user
		rcfg.Password = cred.pass
		if err := ro.Start(rcfg); err != nil {
			t.Fatalf("%s login failed: %v", cred.user, err)
		}
		if _, err := ro.MakeDir("/forbidden"); err == nil || !strings.Contains(err.Error(), "550") {
			_ = ro.Stop()
			t.Fatalf("%s expected 550 on MKD, got %v", cred.user, err)
		}
		if _, err := ro.Upload(appSrc, "nope.bin", "STOR", 0); err == nil || !strings.Contains(err.Error(), "550") {
			_ = ro.Stop()
			t.Fatalf("%s expected 550 on STOR, got %v", cred.user, err)
		}
		if err := ro.DeleteFile("/readme.txt"); err == nil || !strings.Contains(err.Error(), "550") {
			_ = ro.Stop()
			t.Fatalf("%s expected 550 on DELE, got %v", cred.user, err)
		}
		_ = ro.Stop()
	}

	// 4) MaxConnections = 1 rejection (421) + IP whitelist rejection.
	limitSrv := NewServer(&testHost{}, vfs)
	limitCfg := DefaultServerConfig()
	limitCfg.Host = "127.0.0.1"
	limitCfg.Port = pickFreePort(t)
	limitCfg.RootDir = root
	limitCfg.MaxConnections = 1
	if err := limitSrv.Start(limitCfg); err != nil {
		t.Fatal(err)
	}
	defer limitSrv.Stop()

	c1 := NewClient(&testHost{})
	c1cfg := DefaultClientConfig()
	c1cfg.Host = "127.0.0.1"
	c1cfg.Port = limitCfg.Port
	if err := c1.Start(c1cfg); err != nil {
		t.Fatal(err)
	}
	defer c1.Stop()

	rawConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", limitCfg.Port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _, rerr := ReadReply(bufio.NewReader(rawConn))
	_ = rawConn.Close()
	if rerr != nil || code != 421 {
		t.Fatalf("expected 421 over maxConnections, got code=%d err=%v", code, rerr)
	}

	wlCfg := limitCfg
	wlCfg.IPWhitelistEnabled = true
	wlCfg.IPWhitelist = []string{"192.0.2.1"}
	limitSrv.ApplyConfig(wlCfg)
	_ = c1.Stop()
	time.Sleep(50 * time.Millisecond)

	rawConn2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", limitCfg.Port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	code2, _, _, rerr2 := ReadReply(bufio.NewReader(rawConn2))
	_ = rawConn2.Close()
	if rerr2 != nil || code2 != 421 {
		t.Fatalf("expected 421 for blocked IP, got code=%d err=%v", code2, rerr2)
	}
}

func TestFTPClientPolling(t *testing.T) {
	root := t.TempDir()
	vfs := NewVFS(root)
	if err := vfs.EnsureDemoFiles(); err != nil {
		t.Fatal(err)
	}
	port := pickFreePort(t)
	srv := NewServer(&testHost{}, vfs)
	sc := DefaultServerConfig()
	sc.Host = "127.0.0.1"
	sc.Port = port
	sc.PassiveHost = "127.0.0.1"
	sc.PassivePortMin = 0
	sc.PassivePortMax = 0
	sc.RootDir = root
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(&testHost{})
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	cli.SetPolls([]PollTask{
		{ID: "t1", Name: "noop", Enabled: true, Action: "noop", IntervalMs: 200},
		{ID: "t2", Name: "size", Enabled: true, Action: "size", Path: "/readme.txt", IntervalMs: 200},
		{ID: "t3", Name: "list", Enabled: true, Action: "list", Path: "/", IntervalMs: 200},
	})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		polls := cli.ListPolls()
		allOK := len(polls) == 3
		for _, p := range polls {
			if p.OkCount == 0 || p.LastValue == "" {
				allOK = false
			}
		}
		if allOK {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("polling tasks did not complete in time: %+v", cli.ListPolls())
}

func TestFTPServerStopDisconnectDetection(t *testing.T) {
	root := t.TempDir()
	vfs := NewVFS(root)
	if err := vfs.EnsureDemoFiles(); err != nil {
		t.Fatal(err)
	}
	port := pickFreePort(t)
	sc := DefaultServerConfig()
	sc.Host = "127.0.0.1"
	sc.Port = port
	sc.PassiveHost = "127.0.0.1"
	sc.PassivePortMin = 0
	sc.PassivePortMax = 0
	sc.RootDir = root

	srv := NewServer(&testHost{}, vfs)
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}

	cliHost := &testHost{}
	cli := NewClient(cliHost)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.AutoReconnect = false
	if err := cli.Start(cc); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	if cli.Status().State != "connected" {
		_ = cli.Stop()
		_ = srv.Stop()
		t.Fatalf("expected connected, got %s", cli.Status().State)
	}

	// Stop server while client is idle; connMonitorLoop must detect EOF promptly.
	if err := srv.Stop(); err != nil {
		_ = cli.Stop()
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().State == "disconnected" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := cli.Status().State; got != "disconnected" {
		_ = cli.Stop()
		t.Fatalf("expected client state disconnected after server stop, got %q", got)
	}
	if !cliHost.hasText("连接已断开") {
		_ = cli.Stop()
		t.Fatal("expected disconnect log entry in client logs")
	}
	_ = cli.Stop()

	// Verify DefaultClientConfig enables AutoReconnect by default (consistent with other protocols).
	if !DefaultClientConfig().AutoReconnect {
		t.Fatal("expected DefaultClientConfig().AutoReconnect to be true")
	}

	// Verify AutoReconnect retries while server is down, logs retry failure, then reconnects and lists directory once server restarts.
	srv2 := NewServer(&testHost{}, vfs)
	if err := srv2.Start(sc); err != nil {
		t.Fatal(err)
	}
	cliHost2 := &testHost{}
	cli2 := NewClient(cliHost2)
	cc2 := DefaultClientConfig()
	cc2.Host = "127.0.0.1"
	cc2.Port = port
	cc2.ReconnectIntervalMs = 500
	if err := cli2.Start(cc2); err != nil {
		_ = srv2.Stop()
		t.Fatal(err)
	}
	defer cli2.Stop()

	_ = srv2.Stop()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli2.Status().State == "reconnecting" && cliHost2.hasText("重连失败") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := cli2.Status().State; got != "reconnecting" || !cliHost2.hasText("重连失败") {
		t.Fatalf("expected reconnecting with retry failure log while server is down, got state=%q retryLog=%v", got, cliHost2.hasText("重连失败"))
	}

	srv3 := NewServer(&testHost{}, vfs)
	if err := srv3.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer srv3.Stop()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cli2.Status().State == "connected" {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if got := cli2.Status().State; got != "connected" {
		t.Fatalf("expected client state connected after server restart, got %q", got)
	}
	if !cliHost2.hasText("重新连接成功") {
		t.Fatal("expected reconnect success log entry")
	}
	if entries, _, err := cli2.List("/", true); err != nil || len(entries) < 2 {
		t.Fatalf("expected List after auto-reconnect to succeed, len=%d err=%v", len(entries), err)
	}

	// Verify manual Reconnect() works even when AutoReconnect is disabled.
	cliHost3 := &testHost{}
	cli3 := NewClient(cliHost3)
	cc3 := cc
	cc3.AutoReconnect = false
	if err := cli3.Start(cc3); err != nil {
		t.Fatal(err)
	}
	defer cli3.Stop()
	if err := cli3.Reconnect(); err != nil {
		t.Fatalf("manual Reconnect failed: %v", err)
	}
	if cli3.Status().State != "connected" {
		t.Fatalf("expected connected after manual Reconnect, got %s", cli3.Status().State)
	}
}
