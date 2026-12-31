package pop3

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
	"protosim/core/mail"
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
			t.Fatalf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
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

func TestNoSTLSAdvertisedAndRejected(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AuthMethod = "manual"
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer cli.Stop()

	caps, cr, err := cli.Capa()
	if err != nil || !cr.OK {
		t.Fatalf("CAPA failed: err=%v reply=%+v", err, cr)
	}
	for _, capLine := range caps {
		if strings.Contains(strings.ToUpper(capLine), "STLS") {
			t.Fatalf("CAPA MUST NOT advertise STLS, got %q", capLine)
		}
	}

	// STLS rejected in AUTHORIZATION state
	r1, err := cli.SendRaw("STLS")
	if err != nil || r1.OK || !strings.Contains(r1.FirstLine, "-ERR") {
		t.Fatalf("expected -ERR for STLS in AUTHORIZATION, got err=%v r=%+v", err, r1)
	}

	// Authenticate and verify STLS also rejected in TRANSACTION state
	if r, err := cli.User("alice@example.com"); err != nil || !r.OK {
		t.Fatalf("USER failed: %v %+v", err, r)
	}
	if r, err := cli.Pass("alice123"); err != nil || !r.OK {
		t.Fatalf("PASS failed: %v %+v", err, r)
	}
	r2, err := cli.SendRaw("STLS")
	if err != nil || r2.OK || !strings.Contains(r2.FirstLine, "-ERR") {
		t.Fatalf("expected -ERR for STLS in TRANSACTION, got err=%v r=%+v", err, r2)
	}

	assertNoSecretLeak(t, append(sh.snapshot(), ch.snapshot()...), "alice123")
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
}

func TestUserPassRetrySpacesAndPasswordRedaction(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	if err := st.UpsertAccount("space@example.com", "my secret pass", "Space User", true, 0); err != nil {
		t.Fatal(err)
	}

	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AuthMethod = "manual"
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Failed USER must keep session alive for retry
	if r, err := cli.User("ghost@example.com"); err != nil || r.OK {
		t.Fatalf("expected -ERR for unknown user, got err=%v r=%+v", err, r)
	}
	// Wrong PASS must keep session alive for retry
	if r, err := cli.User("space@example.com"); err != nil || !r.OK {
		t.Fatalf("USER space failed: %v %+v", err, r)
	}
	if r, err := cli.Pass("wrongpass"); err != nil || r.OK {
		t.Fatalf("expected -ERR for wrong pass, got err=%v r=%+v", err, r)
	}
	// Retry USER + PASS with spaces inside password
	if r, err := cli.User("space@example.com"); err != nil || !r.OK {
		t.Fatalf("USER retry failed: %v %+v", err, r)
	}
	if r, err := cli.Pass("my secret pass"); err != nil || !r.OK {
		t.Fatalf("PASS with spaces failed: %v %+v", err, r)
	}

	assertNoSecretLeak(t, append(sh.snapshot(), ch.snapshot()...), "wrongpass")
	assertNoSecretLeak(t, append(sh.snapshot(), ch.snapshot()...), "my secret pass")
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
}

func TestAPOPAndDisabledAPOP(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	srv := NewServer(&captureHost{dir: t.TempDir()}, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.EnableAPOP = true
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(&captureHost{dir: t.TempDir()})
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AuthMethod = "apop"
	ccfg.Username = "bob@example.com"
	ccfg.Password = "bob123"
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("APOP login failed: %v", err)
	}
	if cli.Status().AuthMethod != "APOP" || cli.Status().APOPTimestamp == "" {
		t.Fatalf("expected APOP status and timestamp, got %+v", cli.Status())
	}
	_ = cli.Stop()

	// Disable APOP and verify greeting omits <timestamp> and APOP is rejected
	scfg2 := scfg
	scfg2.EnableAPOP = false
	srv.ApplyConfig(scfg2)

	cli2 := NewClient(&captureHost{dir: t.TempDir()})
	ccfg2 := DefaultClientConfig()
	ccfg2.Host = "127.0.0.1"
	ccfg2.Port = port
	ccfg2.AuthMethod = "manual"
	if err := cli2.Start(ccfg2); err != nil {
		t.Fatal(err)
	}
	defer cli2.Stop()
	if cli2.Status().APOPTimestamp != "" {
		t.Fatalf("expected empty APOPTimestamp when disabled, got %q", cli2.Status().APOPTimestamp)
	}
	r, err := cli2.SendRaw("APOP bob 0123456789abcdef0123456789abcdef")
	if err != nil || r.OK {
		t.Fatalf("expected -ERR when APOP disabled, got err=%v r=%+v", err, r)
	}
}

func TestMaildropExclusiveLock(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	srv := NewServer(&captureHost{dir: t.TempDir()}, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	c1 := NewClient(&captureHost{dir: t.TempDir()})
	cfg1 := DefaultClientConfig()
	cfg1.Host = "127.0.0.1"
	cfg1.Port = port
	cfg1.Username = "alice@example.com"
	cfg1.Password = "alice123"
	if err := c1.Start(cfg1); err != nil {
		t.Fatalf("c1 start: %v", err)
	}

	// Second login for same mailbox MUST fail with [IN-USE]
	c2 := NewClient(&captureHost{dir: t.TempDir()})
	cfg2 := DefaultClientConfig()
	cfg2.Host = "127.0.0.1"
	cfg2.Port = port
	cfg2.AuthMethod = "manual"
	if err := c2.Start(cfg2); err != nil {
		_ = c1.Stop()
		t.Fatal(err)
	}
	defer c2.Stop()
	if r, err := c2.User("alice"); err != nil || !r.OK {
		_ = c1.Stop()
		t.Fatalf("c2 USER alice: %v %+v", err, r)
	}
	rLock, err := c2.Pass("alice123")
	if err != nil || rLock.OK || rLock.RespCode != "IN-USE" {
		_ = c1.Stop()
		t.Fatalf("expected -ERR [IN-USE], got err=%v r=%+v", err, rLock)
	}

	// Stop c1 (releases lock) and verify c2 can now lock alice
	_ = c1.Stop()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if len(srv.LockedMaildrops()) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if r, err := c2.User("alice@example.com"); err != nil || !r.OK {
		t.Fatalf("c2 USER retry: %v %+v", err, r)
	}
	if r, err := c2.Pass("alice123"); err != nil || !r.OK {
		t.Fatalf("c2 PASS after lock release failed: %v %+v", err, r)
	}
}

func TestSharedStoreInteropDotStuffTopAndAttachments(t *testing.T) {
	// Also sanity-check default store is accessible & seeded.
	if !mail.DefaultStore().HasAccount("alice@example.com") {
		t.Fatalf("expected DefaultStore to contain seeded alice account")
	}

	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	// Simulate an SMTP delivery into Bob's INBOX with leading dot, UTF-8 Subject, HTML, and CSV attachment.
	attBytes := []byte("k,v\nalpha,42\n")
	rawMsg, err := mail.BuildMessage(mail.MessageInput{
		From:     "Alice Chen <alice@example.com>",
		To:       []string{"bob@example.com"},
		Subject:  "SMTP→POP3 互通与点转义验证",
		TextBody: "Line 1\n.leading dot preserved\n..double dot preserved\nEnd",
		HTMLBody: "<p>Hello <b>Bob</b></p>",
		Attachments: []mail.AttachmentInput{
			{
				Filename:      "interop.csv",
				ContentType:   "text/csv",
				ContentBase64: base64.StdEncoding.EncodeToString(attBytes),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DeliverOne("bob@example.com", "alice@example.com", rawMsg, false); err != nil {
		t.Fatal(err)
	}

	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Username = "bob@example.com"
	ccfg.Password = "bob123"
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	msgs := cli.ListMessages()
	if len(msgs) < 2 {
		t.Fatalf("expected >=2 messages in Bob's INBOX, got %d", len(msgs))
	}
	lastSeq := msgs[len(msgs)-1].Seq

	// Single-argument LIST & UIDL
	li, lr, err := cli.List(lastSeq)
	if err != nil || !lr.OK || len(li) != 1 {
		t.Fatalf("LIST %d failed: %v %+v %+v", lastSeq, err, lr, li)
	}
	ui, ur, err := cli.UIDL(lastSeq)
	if err != nil || !ur.OK || len(ui) != 1 || ui[0].UIDL == "" {
		t.Fatalf("UIDL %d failed: %v %+v %+v", lastSeq, err, ur, ui)
	}

	// RETR verifies dot-unstuffing, UTF-8 Subject, and attachment metadata
	item, rr, err := cli.Retr(lastSeq)
	if err != nil || !rr.OK {
		t.Fatalf("RETR %d failed: %v %+v", lastSeq, err, rr)
	}
	if item.Subject != "SMTP→POP3 互通与点转义验证" {
		t.Fatalf("subject mismatch: %q", item.Subject)
	}
	if !strings.Contains(item.TextBody, ".leading dot preserved") || !strings.Contains(item.TextBody, "..double dot preserved") {
		t.Fatalf("dot-unstuff mismatch: %q", item.TextBody)
	}
	if len(item.Attachments) != 1 || item.Attachments[0].Filename != "interop.csv" {
		t.Fatalf("attachment mismatch: %+v", item.Attachments)
	}

	// TOP msg 0 and TOP msg 2
	top0, tr0, err := cli.Top(1, 0)
	if err != nil || !tr0.OK || !strings.Contains(top0, "Subject:") {
		t.Fatalf("TOP 1 0 failed: %v %+v %q", err, tr0, top0)
	}
	top2, tr2, err := cli.Top(lastSeq, 2)
	if err != nil || !tr2.OK || !strings.Contains(top2, "Subject:") {
		t.Fatalf("TOP %d 2 failed: %v %+v", lastSeq, err, tr2)
	}
	if _, trBad, err := cli.Top(999, 1); err != nil || trBad.OK {
		t.Fatalf("expected -ERR for TOP 999 1, got err=%v r=%+v", err, trBad)
	}

	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
}

func TestDeleRsetAbortDoesNotDeleteAndQuitCommits(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	initMsgs, _ := st.List("alice@example.com", mail.FolderINBOX)
	initCount := len(initMsgs)
	if initCount < 2 {
		t.Fatalf("expected >=2 seeded messages for alice, got %d", initCount)
	}

	srv := NewServer(&captureHost{dir: t.TempDir()}, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// Session 1: DELE 1 -> STAT hides it -> RSET restores it -> DELE 1 -> raw TCP disconnect (NO QUIT!)
	c1 := NewClient(&captureHost{dir: t.TempDir()})
	cfg := DefaultClientConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Username = "alice@example.com"
	cfg.Password = "alice123"
	if err := c1.Start(cfg); err != nil {
		t.Fatal(err)
	}
	uidlsBefore, _, _ := c1.UIDL(0)
	if r, err := c1.Dele(1); err != nil || !r.OK {
		t.Fatalf("DELE 1: %v %+v", err, r)
	}
	if stAfterDele, _, _ := c1.Stat(); stAfterDele.Count != initCount-1 {
		t.Fatalf("STAT after DELE expected %d, got %d", initCount-1, stAfterDele.Count)
	}
	if r, err := c1.Rset(); err != nil || !r.OK {
		t.Fatalf("RSET: %v %+v", err, r)
	}
	if stAfterRset, _, _ := c1.Stat(); stAfterRset.Count != initCount {
		t.Fatalf("STAT after RSET expected %d, got %d", initCount, stAfterRset.Count)
	}
	// Mark DELE 1 and abnormally abort TCP without QUIT
	if r, err := c1.Dele(1); err != nil || !r.OK {
		t.Fatalf("DELE 1 again: %v %+v", err, r)
	}
	c1.mu.Lock()
	rawConn := c1.conn
	c1.conn = nil
	c1.suppressReconnect = true
	c1.mu.Unlock()
	_ = rawConn.Close()
	_ = c1.Stop()

	time.Sleep(100 * time.Millisecond)
	afterAbort, _ := st.List("alice@example.com", mail.FolderINBOX)
	if len(afterAbort) != initCount {
		t.Fatalf("RFC 1939 §6 VIOLATION: abnormal disconnect committed DELE! got %d want %d", len(afterAbort), initCount)
	}

	// Session 2: Verify UIDLs persisted across aborted session, then DELE 1 + QUIT commits deletion
	c2 := NewClient(&captureHost{dir: t.TempDir()})
	if err := c2.Start(cfg); err != nil {
		t.Fatal(err)
	}
	uidlsAfter, _, _ := c2.UIDL(0)
	if len(uidlsAfter) != len(uidlsBefore) || uidlsAfter[0].UIDL != uidlsBefore[0].UIDL {
		t.Fatalf("UIDL did not persist across sessions: before=%+v after=%+v", uidlsBefore, uidlsAfter)
	}
	if r, err := c2.Dele(1); err != nil || !r.OK {
		t.Fatalf("c2 DELE 1: %v %+v", err, r)
	}
	// Duplicate DELE 1 must fail
	if r, err := c2.Dele(1); err != nil || r.OK {
		t.Fatalf("expected -ERR on duplicate DELE 1, got err=%v r=%+v", err, r)
	}
	if r, err := c2.Quit(); err != nil || !r.OK {
		t.Fatalf("c2 QUIT: %v %+v", err, r)
	}
	_ = c2.Stop()

	afterQuit, _ := st.List("alice@example.com", mail.FolderINBOX)
	if len(afterQuit) != initCount-1 {
		t.Fatalf("expected QUIT to commit DELE (count=%d), got %d", initCount-1, len(afterQuit))
	}
}

func TestFaultInjectionErr(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	srv := NewServer(&captureHost{dir: t.TempDir()}, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "f1", Enabled: true, Op: "RETR", Action: core.FaultErrorCode, ErrorCode: "-ERR [SYS/TEMP]", Note: "Simulated storage outage"},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(&captureHost{dir: t.TempDir()})
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	_, r, err := cli.Retr(1)
	if err != nil || r.OK || r.RespCode != "SYS/TEMP" {
		t.Fatalf("expected injected -ERR [SYS/TEMP], got err=%v r=%+v", err, r)
	}
}

func TestServerStopPromptlyAndClientIdleDisconnectReconnect(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500

	sh1 := &captureHost{dir: t.TempDir()}
	srv1 := NewServer(sh1, st)
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	time.Sleep(100 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1 Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("srv1 Stop HUNG (>2s) with open idle client!")
	}

	slogs := sh1.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysFC(slogs, kind) {
			t.Fatalf("server missing SYS %s log", kind)
		}
	}

	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSysFC(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSysFC(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did NOT detect idle disconnect!")
	}

	srv2 := NewServer(&captureHost{dir: t.TempDir()}, st)
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().State == core.ConnStateConnected {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if cli.Status().State != core.ConnStateConnected {
		t.Fatalf("client did NOT auto-reconnect, state=%s lastErr=%s", cli.Status().State, cli.Status().LastError)
	}
	if !hasSysFC(ch.snapshot(), "RECONNECT") {
		t.Fatalf("client missing SYS RECONNECT log")
	}
}
