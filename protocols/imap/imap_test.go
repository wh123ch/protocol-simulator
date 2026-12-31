package imap

import (
	"bufio"
	"encoding/hex"
	"fmt"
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

func startRawSession(t *testing.T, port int) (net.Conn, *bufio.Reader, func(string) (ServerResponse, []ServerResponse)) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReaderSize(conn, 16384)
	greet, err := ReadServerResponse(br, MaxLiteralBytesDefault)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if greet.Status != "OK" {
		_ = conn.Close()
		t.Fatalf("expected * OK greeting, got %s", greet.RawLine)
	}
	if strings.Contains(strings.ToUpper(greet.Code), "STARTTLS") || strings.Contains(strings.ToUpper(greet.Code), "LOGINDISABLED") {
		_ = conn.Close()
		t.Fatalf("greeting must NOT advertise STARTTLS or LOGINDISABLED: %s", greet.RawLine)
	}
	send := func(line string) (ServerResponse, []ServerResponse) {
		t.Helper()
		tag := strings.Fields(line)[0]
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte(line + "\r\n")); err != nil {
			t.Fatalf("write %q: %v", line, err)
		}
		var untagged []ServerResponse
		for {
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			r, err := ReadServerResponse(br, MaxLiteralBytesDefault)
			if err != nil {
				t.Fatalf("read after %q: %v", line, err)
			}
			if r.Tag == tag {
				return r, untagged
			}
			untagged = append(untagged, r)
		}
	}
	return conn, br, send
}

func TestCapabilityNoSTARTTLSAndStateMachine(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, _, send := startRawSession(t, port)
	defer conn.Close()

	// CAPABILITY must include IMAP4rev1, IDLE, LITERAL- and MUST NOT include STARTTLS or LOGINDISABLED
	r, untagged := send("T1 CAPABILITY")
	if r.Status != "OK" {
		t.Fatalf("CAPABILITY failed: %s", r.RawLine)
	}
	capLine := ""
	for _, u := range untagged {
		if u.Status == "CAPABILITY" {
			capLine = strings.ToUpper(u.Text)
		}
	}
	for _, want := range []string{"IMAP4REV1", "IDLE", "LITERAL-"} {
		if !strings.Contains(capLine, want) {
			t.Fatalf("missing capability %s in %q", want, capLine)
		}
	}
	for _, forbid := range []string{"STARTTLS", "LOGINDISABLED"} {
		if strings.Contains(capLine, forbid) {
			t.Fatalf("forbidden capability %s advertised in %q", forbid, capLine)
		}
	}

	// STARTTLS must be rejected with NO
	r, _ = send("T2 STARTTLS")
	if r.Status != "NO" || !strings.Contains(r.Text, "TLS disabled") {
		t.Fatalf("expected NO TLS disabled for STARTTLS, got %s", r.RawLine)
	}

	// Not Authenticated rejects SELECT and FETCH with NO
	if r, _ = send("T3 SELECT INBOX"); r.Status != "NO" {
		t.Fatalf("expected NO for SELECT before login, got %s", r.RawLine)
	}
	if r, _ = send("T4 FETCH 1 ALL"); r.Status != "NO" {
		t.Fatalf("expected NO for FETCH before login, got %s", r.RawLine)
	}

	// LOGIN succeeds and redacts password in server logs
	if r, _ = send(`T5 LOGIN "alice@example.com" "alice123"`); r.Status != "OK" {
		t.Fatalf("LOGIN failed: %s", r.RawLine)
	}

	// Authenticated rejects FETCH before SELECT
	if r, _ = send("T6 FETCH 1 ALL"); r.Status != "NO" {
		t.Fatalf("expected NO for FETCH before SELECT, got %s", r.RawLine)
	}

	// EXAMINE enters read-only Selected state and rejects STORE / EXPUNGE
	r, untagged = send("T7 EXAMINE INBOX")
	if r.Status != "OK" || !strings.EqualFold(r.Code, "READ-ONLY") {
		t.Fatalf("expected OK [READ-ONLY] for EXAMINE, got %s", r.RawLine)
	}
	var gotFlags, gotExists, gotRecent, gotUV, gotUN, gotPF bool
	for _, u := range untagged {
		switch u.Status {
		case "FLAGS":
			gotFlags = true
		case "EXISTS":
			gotExists = true
		case "RECENT":
			gotRecent = true
		case "OK":
			cu := strings.ToUpper(u.Code)
			if strings.HasPrefix(cu, "UIDVALIDITY ") {
				gotUV = true
			}
			if strings.HasPrefix(cu, "UIDNEXT ") {
				gotUN = true
			}
			if strings.HasPrefix(cu, "PERMANENTFLAGS ") {
				gotPF = true
			}
		}
	}
	if !gotFlags || !gotExists || !gotRecent || !gotUV || !gotUN || !gotPF {
		t.Fatalf("EXAMINE missing required responses: flags=%v exists=%v recent=%v uv=%v un=%v pf=%v", gotFlags, gotExists, gotRecent, gotUV, gotUN, gotPF)
	}
	if r, _ = send(`T8 STORE 1 +FLAGS (\Seen)`); r.Status != "NO" {
		t.Fatalf("expected NO for STORE in EXAMINE, got %s", r.RawLine)
	}
	if r, _ = send("T9 EXPUNGE"); r.Status != "NO" {
		t.Fatalf("expected NO for EXPUNGE in EXAMINE, got %s", r.RawLine)
	}

	// CLOSE returns to Authenticated state without expunging
	if r, _ = send("T10 CLOSE"); r.Status != "OK" {
		t.Fatalf("CLOSE failed: %s", r.RawLine)
	}
	if r, _ = send("T11 FETCH 1 FLAGS"); r.Status != "NO" {
		t.Fatalf("expected NO for FETCH after CLOSE, got %s", r.RawLine)
	}

	// LOGOUT emits * BYE + tagged OK
	r, untagged = send("T12 LOGOUT")
	if r.Status != "OK" {
		t.Fatalf("LOGOUT failed: %s", r.RawLine)
	}
	sawBye := false
	for _, u := range untagged {
		if u.Status == "BYE" {
			sawBye = true
		}
	}
	if !sawBye {
		t.Fatalf("LOGOUT missing untagged * BYE")
	}

	assertNoSecretLeak(t, sh.snapshot(), "alice123")
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
}

func TestLoginLiteralAndAuthPlainRedaction(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, br, _ := startRawSession(t, port)
	defer conn.Close()

	// Synchronizing literal password on LOGIN
	_, _ = conn.Write([]byte("L1 LOGIN alice@example.com {8}\r\n"))
	cont, err := ReadServerResponse(br, MaxLiteralBytesDefault)
	if err != nil || cont.Tag != "+" {
		t.Fatalf("expected continuation +, got %+v err=%v", cont, err)
	}
	_, _ = conn.Write([]byte("alice123\r\n"))
	res, err := ReadServerResponse(br, MaxLiteralBytesDefault)
	if err != nil || res.Status != "OK" {
		t.Fatalf("literal LOGIN failed: %+v err=%v", res, err)
	}
	assertNoSecretLeak(t, sh.snapshot(), "alice123")

	// Also verify AUTHENTICATE PLAIN cancel (*) -> BAD
	conn2, br2, _ := startRawSession(t, port)
	defer conn2.Close()
	_, _ = conn2.Write([]byte("A1 AUTHENTICATE PLAIN\r\n"))
	cont2, err := ReadServerResponse(br2, MaxLiteralBytesDefault)
	if err != nil || cont2.Tag != "+" {
		t.Fatalf("expected + for AUTHENTICATE PLAIN, got %+v err=%v", cont2, err)
	}
	_, _ = conn2.Write([]byte("*\r\n"))
	res2, err := ReadServerResponse(br2, MaxLiteralBytesDefault)
	if err != nil || res2.Status != "BAD" {
		t.Fatalf("expected BAD when canceling AUTHENTICATE PLAIN, got %+v err=%v", res2, err)
	}

	// Verify DescribeCommand redaction helper directly
	b64 := EncodeAuthPlain("", "alice@example.com", "supersecret99")
	_, _, rhex, fields, _ := DescribeCommand("A9", "LOGIN", "A9 LOGIN alice@example.com supersecret99", []Token{{Kind: TokenAtom, Str: "alice@example.com supersecret99"}})
	if strings.Contains(strings.ReplaceAll(strings.ToUpper(rhex), " ", ""), strings.ToUpper(hex.EncodeToString([]byte("supersecret99")))) {
		t.Fatalf("rawHex leaked password in DescribeCommand")
	}
	found := false
	for _, f := range fields {
		if f.Raw == RedactedPlaceholder {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected redacted field in %+v", fields)
	}
	_, _, ahex, _, _ := DescribeAuthContinuation(false)
	if strings.Contains(strings.ReplaceAll(strings.ToUpper(ahex), " ", ""), strings.ToUpper(hex.EncodeToString([]byte(b64)))) {
		t.Fatalf("DescribeAuthContinuation leaked base64 secret")
	}
}

func TestFoldersListWildcardsUTF7StatusAndAppendLiteral(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh, st)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, br, send := startRawSession(t, port)
	defer conn.Close()
	send("A1 LOGIN alice alice123")

	// LIST "" "" returns delimiter "/"
	r, u := send(`A2 LIST "" ""`)
	if r.Status != "OK" || len(u) != 1 || !strings.Contains(u[0].RawLine, `"/"`) {
		t.Fatalf("LIST \"\" \"\" unexpected: %+v %+v", r, u)
	}

	// Hierarchical folder + modified UTF-7 folder
	if r, _ = send("A3 CREATE Work/2026"); r.Status != "OK" {
		t.Fatalf("CREATE Work/2026 failed: %s", r.RawLine)
	}
	zhEncoded := EncodeModifiedUTF7("归档")
	if r, _ = send("A4 CREATE " + zhEncoded); r.Status != "OK" {
		t.Fatalf("CREATE UTF7 folder failed: %s", r.RawLine)
	}
	decoded, err := DecodeModifiedUTF7(zhEncoded)
	if err != nil || decoded != "归档" {
		t.Fatalf("UTF-7 roundtrip failed: %q -> %q (%v)", zhEncoded, decoded, err)
	}

	// LIST "" "%" must return Work as \Noselect parent and NOT Work/2026
	r, u = send(`A5 LIST "" "%"`)
	sawWorkNoselect := false
	sawWorkChild := false
	for _, item := range u {
		if strings.Contains(item.RawLine, "Work/2026") {
			sawWorkChild = true
		}
		if strings.Contains(item.RawLine, "Work") && strings.Contains(item.RawLine, `\Noselect`) {
			sawWorkNoselect = true
		}
	}
	if !sawWorkNoselect || sawWorkChild {
		t.Fatalf("LIST %% mismatch: noselect=%v child=%v lines=%+v", sawWorkNoselect, sawWorkChild, u)
	}

	// SUBSCRIBE / LSUB
	if r, _ = send("A6 SUBSCRIBE Work/2026"); r.Status != "OK" {
		t.Fatalf("SUBSCRIBE failed: %s", r.RawLine)
	}
	r, u = send(`A7 LSUB "" "Work/*"`)
	if r.Status != "OK" || len(u) != 1 || !strings.Contains(u[0].RawLine, "Work/2026") {
		t.Fatalf("LSUB unexpected: %+v %+v", r, u)
	}

	// STATUS
	r, u = send("A8 STATUS INBOX (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN)")
	if r.Status != "OK" || len(u) != 1 || !strings.Contains(u[0].RawLine, "MESSAGES 2") {
		t.Fatalf("STATUS unexpected: %+v %+v", r, u)
	}

	// APPEND to non-existent folder returns NO [TRYCREATE]
	msg := "From: bob@example.com\r\nTo: alice@example.com\r\nSubject: Append Test\r\n\r\nHello literal!\r\n"
	_, _ = conn.Write([]byte(fmt.Sprintf("A9 APPEND NoSuch {%d}\r\n", len(msg))))
	res9, err := ReadServerResponse(br, MaxLiteralBytesDefault)
	if err != nil {
		t.Fatal(err)
	}
	// Server returns + before checking mailbox or NO [TRYCREATE]
	if res9.Tag == "+" {
		_, _ = conn.Write([]byte(msg + "\r\n"))
		res9, err = ReadServerResponse(br, MaxLiteralBytesDefault)
		if err != nil {
			t.Fatal(err)
		}
	}
	if res9.Status != "NO" || !strings.Contains(strings.ToUpper(res9.Code), "TRYCREATE") {
		t.Fatalf("expected NO [TRYCREATE] on missing APPEND folder, got %s", res9.RawLine)
	}

	// Valid synchronizing APPEND with flags
	_, _ = conn.Write([]byte(fmt.Sprintf(`A10 APPEND Work/2026 (\Seen \Flagged) "01-Jan-2026 10:00:00 +0800" {%d}`+"\r\n", len(msg))))
	cont, err := ReadServerResponse(br, MaxLiteralBytesDefault)
	if err != nil || cont.Tag != "+" {
		t.Fatalf("expected + Ready for literal data, got %+v err=%v", cont, err)
	}
	_, _ = conn.Write([]byte(msg + "\r\n"))
	res10, err := ReadServerResponse(br, MaxLiteralBytesDefault)
	if err != nil || res10.Status != "OK" || !strings.Contains(res10.Code, "APPENDUID") {
		t.Fatalf("APPEND failed: %+v err=%v", res10, err)
	}

	// RENAME & DELETE
	if r, _ = send("A11 RENAME Work/2026 Work/Archive"); r.Status != "OK" {
		t.Fatalf("RENAME failed: %s", r.RawLine)
	}
	if r, _ = send("A12 DELETE Work/Archive"); r.Status != "OK" {
		t.Fatalf("DELETE failed: %s", r.RawLine)
	}
	if r, _ = send("A13 DELETE INBOX"); r.Status != "NO" {
		t.Fatalf("DELETE INBOX must fail with NO, got %s", r.RawLine)
	}
}

func TestFetchMacrosBodyStructureSectionsPartialSearchStoreCopyExpungeClose(t *testing.T) {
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

	conn, _, send := startRawSession(t, port)
	defer conn.Close()
	send("A1 LOGIN alice@example.com alice123")
	send("A2 SELECT INBOX")

	// Seeded Alice INBOX has msg 1 (multipart/alternative text+html) and msg 2 (multipart/mixed text+csv attachment).
	for _, macro := range []string{"ALL", "FAST", "FULL"} {
		r, u := send("FM_" + macro + " FETCH 1 " + macro)
		if r.Status != "OK" || len(u) != 1 {
			t.Fatalf("FETCH %s failed: %+v %+v", macro, r, u)
		}
	}

	// BODYSTRUCTURE & BODY.PEEK[HEADER.FIELDS (From Subject)] (must NOT set \Seen!)
	r, u := send("F1 FETCH 2 (BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (From Subject)] BODY.PEEK[TEXT])")
	if r.Status != "OK" || len(u) != 1 {
		t.Fatalf("FETCH BODYSTRUCTURE failed: %+v %+v", r, u)
	}
	if !strings.Contains(u[0].RawLine, "MIXED") || !strings.Contains(u[0].RawText, "Subject:") {
		t.Fatalf("expected MIXED BODYSTRUCTURE and Subject header, got %s", u[0].RawText)
	}
	// Verify \Seen NOT set by BODY.PEEK
	mv2, _ := st.Get("alice@example.com", mail.FolderINBOX, 2)
	if hasFlagIn(mv2.Flags, mail.FlagSeen) {
		t.Fatalf("BODY.PEEK must NOT set \\Seen flag")
	}

	// BODY[1], BODY[1.1], BODY[2] (CSV attachment) + partial <0.25>
	r, u = send("F2 FETCH 1 BODY.PEEK[1]")
	if r.Status != "OK" || len(u) != 1 || len(u[0].Literals) == 0 {
		t.Fatalf("FETCH BODY[1] failed: %+v %+v", r, u)
	}
	r, u = send("F3 FETCH 2 BODY.PEEK[2]<0.20>")
	if r.Status != "OK" || len(u) != 1 || !strings.Contains(u[0].RawLine, "BODY[2]<0>") || len(u[0].Literals[0]) != 20 {
		t.Fatalf("partial FETCH BODY[2]<0.20> unexpected: %+v litLen=%d", u[0].RawLine, len(u[0].Literals[0]))
	}
	// Non-PEEK BODY[1] sets \Seen
	r, u = send("F4 FETCH 1 BODY[1]")
	if r.Status != "OK" {
		t.Fatalf("FETCH BODY[1] failed: %s", r.RawLine)
	}
	mv1, _ := st.Get("alice@example.com", mail.FolderINBOX, 1)
	if !hasFlagIn(mv1.Flags, mail.FlagSeen) {
		t.Fatalf("non-PEEK BODY[1] must set \\Seen flag")
	}

	// RFC822, RFC822.HEADER, RFC822.TEXT
	for _, item := range []string{"RFC822", "RFC822.HEADER", "RFC822.TEXT"} {
		r, u = send("FR_" + item + " FETCH 2 " + item)
		if r.Status != "OK" || len(u) != 1 || len(u[0].Literals) == 0 {
			t.Fatalf("FETCH %s failed: %+v %+v", item, r, u)
		}
	}

	// SEARCH & UID SEARCH boolean combinations
	send(`S0 STORE 2 +FLAGS (\Flagged)`)
	r, u = send(`S1 SEARCH OR (FROM "Bob" FLAGGED) (SEEN LARGER 100)`)
	if r.Status != "OK" || len(u) != 1 || !strings.Contains(u[0].Text, "1") || !strings.Contains(u[0].Text, "2") {
		t.Fatalf("SEARCH OR failed: %+v %+v", r, u)
	}
	r, u = send(`S2 UID SEARCH NOT SUBJECT "metrics.csv" UID 1:*`)
	if r.Status != "OK" || len(u) != 1 || strings.TrimSpace(u[0].Text) != "1" {
		t.Fatalf("UID SEARCH NOT failed: %+v %+v", r, u)
	}
	r, _ = send(`S3 SEARCH CHARSET ISO-2022-JP ALL`)
	if r.Status != "NO" || !strings.Contains(r.Code, "BADCHARSET") {
		t.Fatalf("expected NO [BADCHARSET], got %s", r.RawLine)
	}

	// STORE .SILENT suppresses untagged FETCH
	r, u = send(`ST1 STORE 1 +FLAGS.SILENT (\Answered)`)
	if r.Status != "OK" || len(u) != 0 {
		t.Fatalf("STORE +FLAGS.SILENT must emit no untagged FETCH, got %+v %+v", r, u)
	}
	// UID STORE includes UID implicitly per RFC 3501 §6.4.8
	r, u = send(`ST2 UID STORE 2 -FLAGS (\Flagged)`)
	if r.Status != "OK" || len(u) != 1 || !strings.Contains(u[0].RawLine, "UID 2") {
		t.Fatalf("UID STORE must include UID, got %+v %+v", r, u)
	}

	// COPY & [TRYCREATE]
	r, _ = send("C1 COPY 1 MissingFolder")
	if r.Status != "NO" || !strings.Contains(r.Code, "TRYCREATE") {
		t.Fatalf("expected NO [TRYCREATE] for COPY, got %s", r.RawLine)
	}
	r, _ = send("C2 COPY 1 Drafts")
	if r.Status != "OK" {
		t.Fatalf("COPY to Drafts failed: %s", r.RawLine)
	}

	// EXPUNGE sends * N EXPUNGE
	send(`E1 STORE 1 +FLAGS (\Deleted)`)
	r, u = send("E2 EXPUNGE")
	if r.Status != "OK" || len(u) != 1 || u[0].Status != "EXPUNGE" || u[0].Num != 1 {
		t.Fatalf("EXPUNGE unexpected: %+v %+v", r, u)
	}

	// CLOSE silently expunges \Deleted in SELECT (no * EXPUNGE)
	send(`E3 STORE 1 +FLAGS (\Deleted)`)
	r, u = send("E4 CLOSE")
	if r.Status != "OK" || len(u) != 0 {
		t.Fatalf("CLOSE must silently expunge without untagged responses, got %+v %+v", r, u)
	}
	inboxLeft, _ := st.List("alice@example.com", mail.FolderINBOX)
	if len(inboxLeft) != 0 {
		t.Fatalf("expected 0 messages left in INBOX after CLOSE expunge, got %d", len(inboxLeft))
	}
}

func TestIdleRealtimePushAndClientReconnectAndStopPromptly(t *testing.T) {
	port := freeTCPPort(t)
	st := mail.NewSeededStore()
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	srv := NewServer(sh, st)
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 400
	cli := NewClient(ch)
	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	// List, Select, Fetch, Search, Store, Append, Copy, Move via Client
	folders, err := cli.ListFolders("", "*")
	if err != nil || len(folders) < 4 {
		t.Fatalf("ListFolders failed: %v %+v", err, folders)
	}
	sel, err := cli.SelectFolder("INBOX", false)
	if err != nil || sel.Exists != 2 {
		t.Fatalf("SelectFolder failed: %v %+v", err, sel)
	}
	msgs, err := cli.FetchList("1:*", false)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("FetchList failed: %v %+v", err, msgs)
	}
	det, err := cli.FetchMessage(msgs[1].UID, true, true)
	if err != nil || det.Raw == "" || !strings.Contains(det.BodyStructure, "MIXED") {
		t.Fatalf("FetchMessage failed: %v %+v", err, det)
	}
	sec, err := cli.FetchSection(msgs[1].UID, "2", "0.15", true, true)
	if err != nil || len(sec) != 15 {
		t.Fatalf("FetchSection failed: %v len=%d", err, len(sec))
	}

	// Start RFC 2177 IDLE and trigger real-time DeliverOne push
	if err := cli.StartIdle(); err != nil {
		t.Fatalf("StartIdle failed: %v", err)
	}
	if !cli.Status().Idling {
		t.Fatalf("expected Idling=true")
	}

	newMail, _ := mail.BuildMessage(mail.MessageInput{
		From:     "admin@example.com",
		To:       []string{"alice@example.com"},
		Subject:  "IDLE Push Verification",
		TextBody: "Real-time EXISTS notification",
	})
	if _, err := st.DeliverOne("alice@example.com", "admin@example.com", newMail, false); err != nil {
		t.Fatalf("DeliverOne failed: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	gotExists := false
	for time.Now().Before(deadline) {
		if cli.Status().Selected != nil && cli.Status().Selected.Exists == 3 {
			gotExists = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !gotExists {
		t.Fatalf("client did NOT receive real-time * 3 EXISTS during IDLE, selected=%+v", cli.Status().Selected)
	}

	// Stop IDLE with DONE
	if err := cli.StopIdle(); err != nil {
		t.Fatalf("StopIdle failed: %v", err)
	}
	if cli.Status().Idling {
		t.Fatalf("expected Idling=false after DONE")
	}

	// Verify active IDLE stops cleanly <2s when server Stop() is called!
	if err := cli.StartIdle(); err != nil {
		t.Fatalf("second StartIdle failed: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv.Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("srv.Stop HUNG (>2s) with active IDLE client!")
	}

	// Server lifecycle SYS logs
	slogs := sh.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysFC(slogs, kind) {
			t.Fatalf("server missing SYS %s log", kind)
		}
	}

	// Client idle disconnect detection
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hasSysFC(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !hasSysFC(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did NOT detect idle disconnect")
	}

	// Restart server & verify auto-reconnect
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

	assertNoSecretLeak(t, ch.snapshot(), "alice123")
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
}

func TestFaultInjectionAndBilingualToggle(t *testing.T) {
	defer core.SetLanguage(core.LangZhCN)

	core.SetLanguage(core.LangEnUS)
	sumEn, _, _, _, _ := DescribeCommand("A1", "STARTTLS", "A1 STARTTLS", nil)
	if !strings.Contains(sumEn, "rejected in plain-TCP mode") {
		t.Fatalf("expected English summary, got %q", sumEn)
	}

	core.SetLanguage(core.LangZhCN)
	sumZh, _, _, _, _ := DescribeCommand("A1", "STARTTLS", "A1 STARTTLS", nil)
	if !strings.Contains(sumZh, "明文模式将拒绝") {
		t.Fatalf("expected Chinese summary, got %q", sumZh)
	}

	port := freeTCPPort(t)
	srv := NewServer(&captureHost{dir: t.TempDir()}, mail.NewSeededStore())
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "f-no", Enabled: true, Op: "NOOP", Action: core.FaultErrorCode, ErrorCode: "NO", Note: "Simulated NO"},
		{ID: "f-bad", Enabled: true, Op: "CHECK", Action: core.FaultErrorCode, ErrorCode: "BAD", Note: "Simulated BAD"},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, _, send := startRawSession(t, port)
	defer conn.Close()
	send("A1 LOGIN alice alice123")
	send("A2 SELECT INBOX")

	r, _ := send("A3 NOOP")
	if r.Status != "NO" {
		t.Fatalf("expected injected NO on NOOP, got %s", r.RawLine)
	}
	r, _ = send("A4 CHECK")
	if r.Status != "BAD" {
		t.Fatalf("expected injected BAD on CHECK, got %s", r.RawLine)
	}
}
