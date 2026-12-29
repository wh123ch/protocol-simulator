package ldap_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
	"protosim/protocols/ldap"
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

func hasSys(logs []core.FrameLog, fc string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), strings.ToUpper(fc)) {
			return true
		}
	}
	return false
}

func hasReconnectOK(logs []core.FrameLog) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.EqualFold(l.FC, "RECONNECT") && !l.IsError {
			return true
		}
	}
	return false
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	tx, rx := 0, 0
	for i, l := range logs {
		if l.Direction == core.DirTX {
			tx++
		} else if l.Direction == core.DirRX {
			rx++
		} else {
			continue
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
			continue
		}
		for j, f := range l.Fields {
			if strings.TrimSpace(f.Name) == "" {
				t.Errorf("%s log[%d] field[%d] has empty Name: %+v", label, i, j, f)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestBERCodecAndStreaming(t *testing.T) {
	// Long definite length (> 127B and > 65535B)
	bigVal := strings.Repeat("A", 70000)
	msg := &ldap.LDAPMessage{
		MessageID: 42,
		OpTag:     ldap.OpAddRequest,
		AddReq: &ldap.AddRequest{
			Entry: "cn=big,dc=example,dc=com",
			Attributes: []ldap.PartialAttribute{
				{Type: "objectClass", Values: []string{"top", "person"}},
				{Type: "description", Values: []string{bigVal}},
			},
		},
	}
	encoded, err := ldap.EncodeMessage(msg)
	if err != nil {
		t.Fatalf("EncodeMessage big: %v", err)
	}
	// Stream two coalesced messages split across arbitrary chunks
	msg2 := &ldap.LDAPMessage{MessageID: 43, OpTag: ldap.OpUnbindRequest}
	enc2, _ := ldap.EncodeMessage(msg2)
	stream := append(append([]byte(nil), encoded...), enc2...)

	reader := bytes.NewReader(stream)
	got1, err := ldap.ReadLDAPMessage(reader)
	if err != nil {
		t.Fatalf("ReadLDAPMessage 1: %v", err)
	}
	dec1, err := ldap.DecodeMessage(got1)
	if err != nil {
		t.Fatalf("DecodeMessage 1: %v", err)
	}
	if dec1.MessageID != 42 || dec1.AddReq.Attributes[1].Values[0] != bigVal {
		t.Fatalf("big message mismatch")
	}

	got2, err := ldap.ReadLDAPMessage(reader)
	if err != nil {
		t.Fatalf("ReadLDAPMessage 2: %v", err)
	}
	dec2, err := ldap.DecodeMessage(got2)
	if err != nil || dec2.OpTag != ldap.OpUnbindRequest || dec2.MessageID != 43 {
		t.Fatalf("unbind decode mismatch: %v %+v", err, dec2)
	}

	// Indefinite length (0x80) MUST be rejected per RFC 4511 §5.1
	if _, _, err := ldap.DecodeBER([]byte{0x30, 0x80, 0x00, 0x00}); err == nil {
		t.Fatal("expected error for BER indefinite length")
	}

	// Malformed & short packets MUST still produce non-empty Fields
	for _, raw := range [][]byte{{}, {0x30}, {0x30, 0x05, 0x02}, {0xFF, 0x80, 0x00, 0x00}} {
		_, _, fields, isErr := ldap.DescribeLDAPMessage(raw)
		if !isErr || len(fields) == 0 {
			t.Fatalf("expected error + non-empty fields for %x, got isErr=%v fields=%v", raw, isErr, fields)
		}
		for _, f := range fields {
			if f.Name == "" {
				t.Fatalf("empty field name for malformed %x", raw)
			}
		}
	}
}

func TestRFC4515FilterParserAndRoundTrip(t *testing.T) {
	cases := []string{
		"(objectClass=*)",
		"(uid=alice)",
		"(&(objectClass=inetOrgPerson)(|(uid=alice)(uid=bob))(!(title=Intern)))",
		"(cn=Alice*)",
		"(mail=*@example.com)",
		"(o=univ*of*mich*)",
		"(employeeNumber>=1001)",
		"(employeeNumber<=1002)",
		"(cn~=alicezhang)",
		`(o=Parens R Us \28for all\29)`,
		`(cn=*\2a*)`,
		`(filename=C:\5cMyFile)`,
		`(bin=\00\00\00\04)`,
		`(cn:dn:caseExactMatch:=Alice Zhang)`,
	}
	for _, fc := range cases {
		f, err := ldap.ParseFilter(fc)
		if err != nil {
			t.Fatalf("ParseFilter(%q) failed: %v", fc, err)
		}
		m := &ldap.LDAPMessage{
			MessageID: 1,
			OpTag:     ldap.OpSearchRequest,
			SearchReq: &ldap.SearchRequest{
				BaseObject: "dc=example,dc=com",
				Scope:      ldap.ScopeWholeSubtree,
				Filter:     f,
			},
		}
		raw, err := ldap.EncodeMessage(m)
		if err != nil {
			t.Fatalf("EncodeMessage(%q) failed: %v", fc, err)
		}
		dec, err := ldap.DecodeMessage(raw)
		if err != nil {
			t.Fatalf("DecodeMessage(%q) failed: %v", fc, err)
		}
		if dec.SearchReq.Filter.Kind != f.Kind {
			t.Fatalf("filter kind mismatch for %q", fc)
		}
	}

	// Verify invalid filters are rejected
	for _, bad := range []string{"", "uid=alice", "(uid=alice", "(&(uid=alice)", `(\ZZ)`, "()"} {
		if _, err := ldap.ParseFilter(bad); err == nil {
			t.Errorf("expected error for invalid filter %q", bad)
		}
	}
}

func TestPasswordRedactionInLogs(t *testing.T) {
	secret := "SuperSecretPass!99"
	raw, err := ldap.EncodeMessage(&ldap.LDAPMessage{
		MessageID: 7,
		OpTag:     ldap.OpBindRequest,
		BindReq: &ldap.BindRequest{
			Version:        ldap.LDAPVersion3,
			Name:           "cn=admin,dc=example,dc=com",
			AuthKind:       ldap.AuthSimple,
			SimplePassword: secret,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	summary, fc, fields, isErr := ldap.DescribeLDAPMessage(raw)
	if isErr || fc != "BIND" || len(fields) == 0 {
		t.Fatalf("unexpected DescribeLDAPMessage: fc=%s isErr=%v fields=%v", fc, isErr, fields)
	}
	if strings.Contains(summary, secret) {
		t.Fatalf("plaintext password leaked in summary: %s", summary)
	}
	for _, f := range fields {
		if strings.Contains(f.Raw, secret) || strings.Contains(f.Value, secret) {
			t.Fatalf("plaintext password leaked in field: %+v", f)
		}
	}
	redHex := ldap.RedactLDAPMessageHex(raw)
	secretHex := strings.ToUpper(hex.EncodeToString([]byte(secret)))
	if strings.Contains(redHex, secretHex) {
		t.Fatalf("plaintext password hex leaked in RedactLDAPMessageHex")
	}
}

func TestEndToEndAllOpsAndFieldsAudit(t *testing.T) {
	f, ok := core.Lookup(ldap.ProtocolID)
	if !ok {
		t.Fatal("ldap plugin not registered")
	}
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}

	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	if err := srv.Start(sraw); err != nil {
		t.Fatalf("start srv: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "autoReconnect": true, "reconnectIntervalMs": 500})
	if err := cli.Start(craw); err != nil {
		t.Fatalf("start cli: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// 1. RootDSE
	r, err := cli.Invoke("root_dse", nil)
	if err != nil {
		t.Fatalf("root_dse: %v", err)
	}
	rdse := r.(ldap.SearchResultPayload)
	if rdse.ResultCode != ldap.ResultSuccess || len(rdse.Entries) != 1 {
		t.Fatalf("unexpected RootDSE: %+v", rdse)
	}

	// 2. WhoAmI anonymous
	w, err := cli.Invoke("whoami", nil)
	if err != nil {
		t.Fatalf("whoami anon: %v", err)
	}
	if w.(ldap.OpResultPayload).ResponseText != "" {
		t.Fatalf("expected empty authzId for anonymous, got %q", w.(ldap.OpResultPayload).ResponseText)
	}

	// 3. Unauthenticated Bind rejected (RFC 4513 §5.1.2)
	bParams, _ := json.Marshal(map[string]any{"dn": "cn=admin,dc=example,dc=com", "password": ""})
	b, _ := cli.Invoke("bind", bParams)
	if b.(ldap.OpResultPayload).ResultCode != ldap.ResultUnwillingToPerform {
		t.Fatalf("expected 53 unwillingToPerform for unauthenticated bind, got %+v", b)
	}

	// 4. Invalid password -> 49
	bParams, _ = json.Marshal(map[string]any{"dn": "cn=admin,dc=example,dc=com", "password": "wrong"})
	b, _ = cli.Invoke("bind", bParams)
	if b.(ldap.OpResultPayload).ResultCode != ldap.ResultInvalidCredentials {
		t.Fatalf("expected 49 invalidCredentials, got %+v", b)
	}

	// 5. Valid Simple Bind + WhoAmI
	bParams, _ = json.Marshal(map[string]any{"dn": "cn=admin,dc=example,dc=com", "password": "admin123"})
	b, err = cli.Invoke("bind", bParams)
	if err != nil || b.(ldap.OpResultPayload).ResultCode != ldap.ResultSuccess {
		t.Fatalf("admin bind failed: %v %+v", err, b)
	}
	w, _ = cli.Invoke("whoami", nil)
	if w.(ldap.OpResultPayload).ResponseText != "dn:cn=admin,dc=example,dc=com" {
		t.Fatalf("unexpected whoami after bind: %+v", w)
	}

	// 6. Search scopes + complex RFC 4515 filter + sizeLimit
	searchReq, _ := json.Marshal(map[string]any{
		"baseDN": "dc=example,dc=com",
		"scope":  ldap.ScopeWholeSubtree,
		"filter": "(&(|(uid=alice)(uid=bob))(!(title=Intern)))",
		"attrs":  []string{"cn", "mail", "title"},
	})
	sr, err := cli.Invoke("search", searchReq)
	if err != nil {
		t.Fatal(err)
	}
	sp := sr.(ldap.SearchResultPayload)
	if sp.ResultCode != ldap.ResultSuccess || len(sp.Entries) != 2 {
		t.Fatalf("expected 2 entries (alice+bob), got %+v", sp)
	}

	// sizeLimit=1 -> resultCode 4
	slReq, _ := json.Marshal(map[string]any{
		"baseDN":    "ou=people,dc=example,dc=com",
		"scope":     ldap.ScopeSingleLevel,
		"filter":    "(objectClass=person)",
		"sizeLimit": 1,
	})
	slr, _ := cli.Invoke("search", slReq)
	if slr.(ldap.SearchResultPayload).ResultCode != ldap.ResultSizeLimitExceeded || len(slr.(ldap.SearchResultPayload).Entries) != 1 {
		t.Fatalf("expected sizeLimitExceeded(4) with 1 entry, got %+v", slr)
	}

	// 7. Add -> Compare (true/false & userPassword) -> Modify (+ notAllowedOnRDN) -> ModifyDN -> Delete (+ notAllowedOnNonLeaf)
	addReq, _ := json.Marshal(map[string]any{
		"dn": "uid=charlie,ou=people,dc=example,dc=com",
		"attrs": []map[string]any{
			{"type": "objectClass", "values": []string{"top", "person", "inetOrgPerson"}},
			{"type": "cn", "values": []string{"Charlie Wang"}},
			{"type": "sn", "values": []string{"Wang"}},
			{"type": "mail", "values": []string{"charlie@example.com"}},
			{"type": "userPassword", "values": []string{"charlieSecret"}},
		},
	})
	ar, err := cli.Invoke("add", addReq)
	if err != nil || ar.(ldap.OpResultPayload).ResultCode != ldap.ResultSuccess {
		t.Fatalf("add failed: %v %+v", err, ar)
	}

	cmpT, _ := json.Marshal(map[string]any{"dn": "uid=charlie,ou=people,dc=example,dc=com", "attr": "userPassword", "value": "charlieSecret"})
	cr, _ := cli.Invoke("compare", cmpT)
	if cr.(ldap.OpResultPayload).ResultCode != ldap.ResultCompareTrue {
		t.Fatalf("expected compareTrue(6), got %+v", cr)
	}
	cmpF, _ := json.Marshal(map[string]any{"dn": "uid=charlie,ou=people,dc=example,dc=com", "attr": "sn", "value": "Other"})
	cr, _ = cli.Invoke("compare", cmpF)
	if cr.(ldap.OpResultPayload).ResultCode != ldap.ResultCompareFalse {
		t.Fatalf("expected compareFalse(5), got %+v", cr)
	}

	modReq, _ := json.Marshal(map[string]any{
		"dn": "uid=charlie,ou=people,dc=example,dc=com",
		"changes": []map[string]any{
			{"operation": ldap.ModifyReplace, "type": "title", "values": []string{"Architect"}},
			{"operation": ldap.ModifyAdd, "type": "description", "values": []string{"note1"}},
		},
	})
	mr, _ := cli.Invoke("modify", modReq)
	if mr.(ldap.OpResultPayload).ResultCode != ldap.ResultSuccess {
		t.Fatalf("modify failed: %+v", mr)
	}

	// Deleting RDN value must fail with 67
	badMod, _ := json.Marshal(map[string]any{
		"dn": "uid=charlie,ou=people,dc=example,dc=com",
		"changes": []map[string]any{
			{"operation": ldap.ModifyDelete, "type": "uid", "values": []string{"charlie"}},
		},
	})
	mr, _ = cli.Invoke("modify", badMod)
	if mr.(ldap.OpResultPayload).ResultCode != ldap.ResultNotAllowedOnRDN {
		t.Fatalf("expected 67 notAllowedOnRDN, got %+v", mr)
	}

	// ModifyDN rename
	mdnReq, _ := json.Marshal(map[string]any{
		"dn":           "uid=charlie,ou=people,dc=example,dc=com",
		"newRDN":       "uid=charlie2",
		"deleteOldRDN": true,
	})
	mdr, _ := cli.Invoke("modify_dn", mdnReq)
	if mdr.(ldap.OpResultPayload).ResultCode != ldap.ResultSuccess {
		t.Fatalf("modify_dn failed: %+v", mdr)
	}

	// Delete non-leaf must fail with 66
	delParent, _ := json.Marshal(map[string]any{"dn": "ou=people,dc=example,dc=com"})
	dr, _ := cli.Invoke("delete", delParent)
	if dr.(ldap.OpResultPayload).ResultCode != ldap.ResultNotAllowedOnNonLeaf {
		t.Fatalf("expected 66 notAllowedOnNonLeaf, got %+v", dr)
	}

	// Delete renamed leaf
	delLeaf, _ := json.Marshal(map[string]any{"dn": "uid=charlie2,ou=people,dc=example,dc=com"})
	dr, _ = cli.Invoke("delete", delLeaf)
	if dr.(ldap.OpResultPayload).ResultCode != ldap.ResultSuccess {
		t.Fatalf("delete leaf failed: %+v", dr)
	}

	// 8. StartTLS upgrade on live plain TCP session + duplicate rejected (1)
	stls, err := cli.Invoke("start_tls", nil)
	if err != nil || stls.(ldap.OpResultPayload).ResultCode != ldap.ResultSuccess {
		t.Fatalf("start_tls failed: %v %+v", err, stls)
	}
	// Re-bind over TLS + WhoAmI
	bParams, _ = json.Marshal(map[string]any{"dn": "cn=admin,dc=example,dc=com", "password": "admin123"})
	b, _ = cli.Invoke("bind", bParams)
	if b.(ldap.OpResultPayload).ResultCode != ldap.ResultSuccess {
		t.Fatalf("bind over TLS failed: %+v", b)
	}
	w, _ = cli.Invoke("whoami", nil)
	if w.(ldap.OpResultPayload).ResponseText != "dn:cn=admin,dc=example,dc=com" {
		t.Fatalf("whoami over TLS failed: %+v", w)
	}
	// Duplicate StartTLS via raw extended op must return operationsError(1)
	dupReq, _ := json.Marshal(map[string]any{"oid": ldap.OIDStartTLS})
	dupRes, _ := cli.Invoke("extended", dupReq)
	if dupRes.(ldap.OpResultPayload).ResultCode != ldap.ResultOperationsError {
		t.Fatalf("expected 1 operationsError on duplicate StartTLS, got %+v", dupRes)
	}

	_ = cli.Stop()
	_ = srv.Stop()

	// Verify NO plaintext secret appears in server or client logs
	for _, side := range []struct {
		name string
		logs []core.FrameLog
	}{{"server", sh.snapshot()}, {"client", ch.snapshot()}} {
		assertAllTXRXHaveFields(t, side.name, side.logs)
		for _, l := range side.logs {
			if strings.Contains(l.Summary, "admin123") || strings.Contains(l.Summary, "charlieSecret") {
				t.Errorf("%s log leaked plaintext password in summary: %s", side.name, l.Summary)
			}
			for _, fld := range l.Fields {
				if strings.Contains(fld.Raw, "admin123") || strings.Contains(fld.Value, "admin123") ||
					strings.Contains(fld.Raw, "charlieSecret") || strings.Contains(fld.Value, "charlieSecret") {
					t.Errorf("%s log leaked plaintext password in field: %+v", side.name, fld)
				}
			}
		}
	}
}

func TestLDAPSListener(t *testing.T) {
	f, _ := core.Lookup(ldap.ProtocolID)
	port := freeTCPPort(t)
	ldapsPort := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv, _ := f.New(core.RoleServer, sh)
	cli, _ := f.New(core.RoleClient, ch)

	sraw, _ := json.Marshal(map[string]any{
		"host":        "127.0.0.1",
		"port":        port,
		"transport":   "tcp",
		"enableLdaps": true,
		"ldapsPort":   ldapsPort,
	})
	if err := srv.Start(sraw); err != nil {
		t.Fatalf("start ldaps srv: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	craw, _ := json.Marshal(map[string]any{
		"host":               "127.0.0.1",
		"port":               ldapsPort,
		"transport":          "tcp",
		"useTls":             true,
		"insecureSkipVerify": true,
	})
	if err := cli.Start(craw); err != nil {
		t.Fatalf("start ldaps cli: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	r, err := cli.Invoke("whoami", nil)
	if err != nil || r.(ldap.OpResultPayload).ResultCode != ldap.ResultSuccess {
		t.Fatalf("whoami over LDAPS failed: %v %+v", err, r)
	}
}

func TestLifecyclePromptStopAndIdleReconnect(t *testing.T) {
	f, _ := core.Lookup(ldap.ProtocolID)
	port := freeTCPPort(t)
	srvDir := t.TempDir()
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	craw, _ := json.Marshal(map[string]any{
		"host":                "127.0.0.1",
		"port":                port,
		"transport":           "tcp",
		"autoReconnect":       true,
		"reconnectIntervalMs": 500,
	})

	sh1 := &captureHost{dir: srvDir}
	srv1, _ := f.New(core.RoleServer, sh1)
	if err := srv1.Start(sraw); err != nil {
		t.Fatalf("start srv1: %v", err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli, _ := f.New(core.RoleClient, ch)
	if err := cli.Start(craw); err != nil {
		_ = srv1.Stop()
		t.Fatalf("start cli: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// Stop server promptly while client is idle and connected.
	time.Sleep(120 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1 Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srv1 Stop() hung (>2s) with connected idle client")
	}

	time.Sleep(50 * time.Millisecond)
	slogs := sh1.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSys(slogs, kind) {
			t.Errorf("server missing SYS %s log", kind)
		}
	}

	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSys(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSys(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did NOT emit SYS DISCONNECT on idle server shutdown; logs=%+v", ch.snapshot())
	}

	// Restart server on same port and verify automatic RECONNECT.
	sh2 := &captureHost{dir: srvDir}
	srv2, _ := f.New(core.RoleServer, sh2)
	if err := srv2.Start(sraw); err != nil {
		t.Fatalf("start srv2: %v", err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hasReconnectOK(ch.snapshot()) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !hasReconnectOK(ch.snapshot()) {
		t.Fatalf("client did NOT emit RECONNECT success log; logs=%+v", ch.snapshot())
	}

	// Sanity check raw socket stop on a fresh listener.
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err == nil {
		defer c.Close()
	}
	time.Sleep(80 * time.Millisecond)
	done2 := make(chan error, 1)
	go func() { done2 <- srv2.Stop() }()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("srv2 Stop() hung (>2s)")
	}
}
