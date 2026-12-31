package smtp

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

func TestNoSTARTTLSAdvertisedAnd502Rejected(t *testing.T) {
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
	ccfg.AuthMethod = "plain"
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer cli.Stop()

	for _, capLine := range cli.Status().Capabilities {
		if strings.Contains(strings.ToUpper(capLine), "STARTTLS") {
			t.Fatalf("EHLO MUST NOT advertise STARTTLS, got %q", capLine)
		}
	}

	reply, err := cli.SendRaw("STARTTLS")
	if err != nil {
		t.Fatalf("SendRaw STARTTLS error: %v", err)
	}
	if reply.Code != 502 {
		t.Fatalf("expected 502 for STARTTLS, got %d (%s)", reply.Code, reply.Message)
	}
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
}

func TestEndToEndAuthPlainLoginDotStuffAndDelivery(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.RequireAuth = true
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer srv.Stop()

	// Verify unauthenticated MAIL FROM returns 530 when RequireAuth=true
	anon := NewClient(&captureHost{dir: t.TempDir()})
	acfg := DefaultClientConfig()
	acfg.Host = "127.0.0.1"
	acfg.Port = port
	acfg.AuthMethod = "none"
	if err := anon.Start(acfg); err != nil {
		t.Fatalf("start anon: %v", err)
	}
	r530, err := anon.SendRaw("MAIL FROM:<alice@example.com>")
	if err != nil || r530.Code != 530 {
		t.Fatalf("expected 530 when RequireAuth=true, got code=%d err=%v", r530.Code, err)
	}
	_ = anon.Stop()

	// Authenticate with AUTH LOGIN and send message with leading dot & attachment
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AuthMethod = "login"
	ccfg.Username = "alice@example.com"
	ccfg.Password = "alice123"
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("start auth login client: %v", err)
	}
	defer cli.Stop()

	attBytes := []byte("hello,attachment\n1,2\n")
	res, err := cli.SendMail(SendMailRequest{
		From:     "alice@example.com",
		To:       []string{"bob@example.com"},
		Cc:       []string{"admin@example.com"},
		Subject:  "SMTP 全链路测试：点转义与附件",
		TextBody: "第一行\n.leading dot line\n..double dot\n末行",
		HTMLBody: "<p>HTML <b>正文</b></p>",
		Attachments: []mail.AttachmentInput{
			{
				Filename:      "test.csv",
				ContentType:   "text/csv",
				ContentBase64: base64.StdEncoding.EncodeToString(attBytes),
			},
		},
	})
	if err != nil {
		t.Fatalf("SendMail: %v", err)
	}
	if res.Code != 250 || len(res.Accepted) != 2 {
		t.Fatalf("unexpected SendMail result: %+v", res)
	}

	// Verify Bob received the email with dot-unstuffed body & attachment
	bobMsgs, err := st.List("bob@example.com", mail.FolderINBOX)
	if err != nil || len(bobMsgs) == 0 {
		t.Fatalf("bob inbox empty: %v", err)
	}
	mv, err := st.GetByUID("bob@example.com", mail.FolderINBOX, bobMsgs[len(bobMsgs)-1].UID)
	if err != nil {
		t.Fatalf("GetByUID: %v", err)
	}
	if mv.Subject != "SMTP 全链路测试：点转义与附件" {
		t.Fatalf("subject mismatch: %q", mv.Subject)
	}
	if !strings.Contains(mv.TextBody, ".leading dot line") || !strings.Contains(mv.TextBody, "..double dot") {
		t.Fatalf("dot-unstuff mismatch in TextBody: %q", mv.TextBody)
	}
	if len(mv.Attachments) != 1 || mv.Attachments[0].Filename != "test.csv" {
		t.Fatalf("attachment mismatch: %+v", mv.Attachments)
	}
	if !strings.Contains(mv.Raw, "with ESMTPA") {
		t.Fatalf("expected Received header to record ESMTPA for authenticated session")
	}

	// Verify VRFY, EXPN, HELP, NOOP, RSET
	for _, fn := range []struct {
		name string
		run  func() (ReplyResult, error)
		want int
	}{
		{"VRFY", func() (ReplyResult, error) { return cli.Verify("bob@example.com") }, 250},
		{"EXPN", func() (ReplyResult, error) { return cli.Expand("all") }, 250},
		{"HELP", func() (ReplyResult, error) { return cli.Help("") }, 214},
		{"NOOP", cli.Noop, 250},
		{"RSET", cli.Reset, 250},
	} {
		r, err := fn.run()
		if err != nil || r.Code != fn.want {
			t.Fatalf("%s expected %d, got %d err=%v", fn.name, fn.want, r.Code, err)
		}
	}

	// Verify secret password is NOT present in any log summary, fields, or RawHex!
	secretPassB64Hex := strings.ToUpper(hex.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte("alice123")))))
	for _, l := range append(sh.snapshot(), ch.snapshot()...) {
		compactHex := strings.ReplaceAll(strings.ToUpper(l.RawHex), " ", "")
		if strings.Contains(compactHex, secretPassB64Hex) {
			t.Fatalf("CREDENTIAL LEAK in RawHex! dir=%s fc=%s rawHex=%s", l.Direction, l.FC, l.RawHex)
		}
		if strings.Contains(l.Summary, "alice123") {
			t.Fatalf("CREDENTIAL LEAK in Summary! %s", l.Summary)
		}
		for _, f := range l.Fields {
			if strings.Contains(f.Raw, base64.StdEncoding.EncodeToString([]byte("alice123"))) || strings.Contains(f.Value, "alice123") {
				t.Fatalf("CREDENTIAL LEAK in Field %s: raw=%q val=%q", f.Name, f.Raw, f.Value)
			}
		}
	}

	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
}

func TestAuthPlainCredentialRedaction(t *testing.T) {
	b64 := EncodeAuthPlain("", "alice@example.com", "alice123")
	sum, _, rhex, fields, _ := DescribeCommand("AUTH PLAIN "+b64, AuthStageNone)
	if strings.Contains(sum, b64) {
		t.Fatalf("AUTH PLAIN secret leaked in summary: %s", sum)
	}
	compactHex := strings.ReplaceAll(strings.ToUpper(rhex), " ", "")
	b64Hex := strings.ToUpper(hex.EncodeToString([]byte(b64)))
	if strings.Contains(compactHex, b64Hex) {
		t.Fatalf("AUTH PLAIN secret leaked in RawHex: %s", rhex)
	}
	foundRedacted := false
	for _, f := range fields {
		if f.Raw == RedactedPlaceholder {
			foundRedacted = true
		}
		if strings.Contains(f.Raw, b64) || strings.Contains(f.Value, "alice123") {
			t.Fatalf("AUTH PLAIN secret leaked in field %+v", f)
		}
	}
	if !foundRedacted {
		t.Fatalf("expected redacted field placeholder in %+v", fields)
	}
}

func TestFaultInjectionErrorCode(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	srv := NewServer(&captureHost{dir: t.TempDir()}, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "f1", Enabled: true, Op: "RCPT", Action: core.FaultErrorCode, ErrorCode: "450", Note: "Simulated mailbox busy"},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(&captureHost{dir: t.TempDir()})
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AuthMethod = "none"
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	_, _ = cli.SendRaw("MAIL FROM:<alice@example.com>")
	r, err := cli.SendRaw("RCPT TO:<bob@example.com>")
	if err != nil || r.Code != 450 {
		t.Fatalf("expected injected 450, got code=%d err=%v", r.Code, err)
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
	ccfg.AuthMethod = "plain"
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

	// Verify server emitted all 4 lifecycle SYS events
	slogs := sh1.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysFC(slogs, kind) {
			t.Fatalf("server missing SYS %s log", kind)
		}
	}

	// Client must detect disconnect while idle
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

	// Restart server and verify auto-reconnect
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
}
