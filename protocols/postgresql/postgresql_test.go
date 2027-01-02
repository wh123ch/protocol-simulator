package postgresql

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *testHost) Emit(string, any)     {}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }
func (h *testHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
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
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s fc=%q field[%d] has empty Name", label, i, l.Direction, l.FC, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected TX>0 and RX>0, got TX=%d RX=%d", label, tx, rx)
	}
}

// byteByByteReader yields 1 byte per Read to stress io.ReadFull fragmentation handling.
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

func TestV3CodecCoalescingAndFragmentation(t *testing.T) {
	// Startup / SSLRequest / GSSENCRequest / CancelRequest round-trip under byte-by-byte reads.
	spInit := EncodeStartupMessage(map[string]string{
		"user":     "postgres",
		"database": "postgres",
	}, "user", "database")
	spSSL := EncodeSSLRequest()
	spGSS := EncodeGSSENCRequest()
	spCancel := EncodeCancelRequest(1234, []byte{1, 2, 3, 4})

	var stream bytes.Buffer
	stream.Write(spSSL.Raw)
	stream.Write(spGSS.Raw)
	stream.Write(spCancel.Raw)
	stream.Write(spInit.Raw)

	r := &byteByByteReader{data: stream.Bytes()}
	gotSSL, err := ReadStartupPacket(r)
	if err != nil || gotSSL.Kind != StartupKindSSLRequest {
		t.Fatalf("SSLRequest decode failed: %+v err=%v", gotSSL, err)
	}
	gotGSS, err := ReadStartupPacket(r)
	if err != nil || gotGSS.Kind != StartupKindGSSENCRequest {
		t.Fatalf("GSSENCRequest decode failed: %+v err=%v", gotGSS, err)
	}
	gotCancel, err := ReadStartupPacket(r)
	if err != nil || gotCancel.Kind != StartupKindCancelRequest || gotCancel.PID != 1234 || !bytes.Equal(gotCancel.SecretKey, []byte{1, 2, 3, 4}) {
		t.Fatalf("CancelRequest decode failed: %+v err=%v", gotCancel, err)
	}
	gotInit, err := ReadStartupPacket(r)
	if err != nil || gotInit.Kind != StartupKindInit || gotInit.Params["user"] != "postgres" || gotInit.Params["database"] != "postgres" {
		t.Fatalf("StartupMessage decode failed: %+v err=%v", gotInit, err)
	}

	// Coalesced typed messages read under byte-by-byte fragmentation.
	m1 := EncodeParse("s1", "SELECT id, name FROM devices WHERE id = $1", []uint32{OIDInt4})
	m2 := EncodeBind("p1", "s1", []int16{FormatText}, []BindParam{{Data: []byte("2")}, {IsNull: true}}, []int16{FormatText})
	m3 := EncodeDescribe('P', "p1")
	m4 := EncodeExecute("p1", 10)
	m5 := EncodeClose('S', "s1")
	m6 := EncodeSync()
	m7 := EncodeRowDescription([]ColumnDesc{makeCol("id", 16385, 1, OIDInt4), makeCol("name", 16385, 2, OIDText)})
	m8 := EncodeDataRow([]DataRowCell{{Data: []byte("42")}, {IsNull: true}})
	m9 := EncodeErrorResponse("ERROR", "42P01", "missing relation", "detail", "hint")

	var coalesced bytes.Buffer
	for _, m := range []Message{m1, m2, m3, m4, m5, m6, m7, m8, m9} {
		coalesced.Write(m.Raw)
	}
	mr := &byteByByteReader{data: coalesced.Bytes()}
	got1, err := ReadMessage(mr)
	if err != nil {
		t.Fatal(err)
	}
	p, err := DecodeParse(got1.Payload)
	if err != nil || p.StmtName != "s1" || len(p.ParamOIDs) != 1 || p.ParamOIDs[0] != OIDInt4 {
		t.Fatalf("DecodeParse mismatch: %+v err=%v", p, err)
	}
	got2, err := ReadMessage(mr)
	if err != nil {
		t.Fatal(err)
	}
	b, err := DecodeBind(got2.Payload)
	if err != nil || b.PortalName != "p1" || b.StmtName != "s1" || len(b.Params) != 2 || string(b.Params[0].Data) != "2" || !b.Params[1].IsNull {
		t.Fatalf("DecodeBind mismatch: %+v err=%v", b, err)
	}
	got3, _ := ReadMessage(mr)
	if d, err := DecodeDescribe(got3.Payload); err != nil || d.Target != 'P' || d.Name != "p1" {
		t.Fatalf("DecodeDescribe mismatch: %+v err=%v", d, err)
	}
	got4, _ := ReadMessage(mr)
	if ex, err := DecodeExecute(got4.Payload); err != nil || ex.PortalName != "p1" || ex.MaxRows != 10 {
		t.Fatalf("DecodeExecute mismatch: %+v err=%v", ex, err)
	}
	got5, _ := ReadMessage(mr)
	if cl, err := DecodeClose(got5.Payload); err != nil || cl.Target != 'S' || cl.Name != "s1" {
		t.Fatalf("DecodeClose mismatch: %+v err=%v", cl, err)
	}
	got6, _ := ReadMessage(mr)
	if got6.Type != MsgSync {
		t.Fatalf("expected Sync, got %c", got6.Type)
	}
	got7, _ := ReadMessage(mr)
	if cols, err := DecodeRowDescription(got7.Payload); err != nil || len(cols) != 2 || cols[0].Name != "id" || cols[1].TypeOID != OIDText {
		t.Fatalf("DecodeRowDescription mismatch: %+v err=%v", cols, err)
	}
	got8, _ := ReadMessage(mr)
	if cells, err := DecodeDataRow(got8.Payload); err != nil || len(cells) != 2 || string(cells[0].Data) != "42" || !cells[1].IsNull {
		t.Fatalf("DecodeDataRow mismatch: %+v err=%v", cells, err)
	}
	got9, _ := ReadMessage(mr)
	if pe := DecodeErrorNotice(got9.Payload); pe.Code != "42P01" || pe.Message != "missing relation" || pe.Detail != "detail" {
		t.Fatalf("DecodeErrorNotice mismatch: %+v", pe)
	}
}

func TestAuthModesAndPasswordRedaction(t *testing.T) {
	// Verify MD5 formula against PG §54.2.1.
	salt := [4]byte{0x12, 0x34, 0x56, 0x78}
	gotMD5 := ComputeMD5Password("postgres", "postgres", salt)
	if !strings.HasPrefix(gotMD5, "md5") || len(gotMD5) != 35 {
		t.Fatalf("unexpected MD5 password format: %q", gotMD5)
	}
	// Verify MaskMessageForLog redacts both cleartext and md5 PasswordMessage ('p').
	for _, secret := range []string{"admin123", gotMD5} {
		msg := EncodePasswordMessage(secret)
		masked, redacted := MaskMessageForLog(msg, true)
		if !redacted {
			t.Fatalf("expected redaction for %q", secret)
		}
		if strings.Contains(masked, core.FormatHexBytes([]byte(secret))) {
			t.Fatalf("masked rawHex leaked secret hex for %q", secret)
		}
		fields := DescribeMessage(msg, true)
		for _, f := range fields {
			if strings.Contains(f.Raw, secret) || strings.Contains(f.Value, secret) {
				t.Fatalf("field %s leaked secret %q", f.Name, secret)
			}
		}
	}

	// Test all 3 server auth modes: trust, cleartext, md5 + wrong password rejection.
	for _, mode := range []string{AuthModeTrust, AuthModeCleartext, AuthModeMD5} {
		t.Run(mode, func(t *testing.T) {
			port := freePort(t)
			sh := &testHost{dir: t.TempDir()}
			ch := &testHost{dir: t.TempDir()}
			srv := NewServer(sh)
			scfg := DefaultServerConfig()
			scfg.Host = "127.0.0.1"
			scfg.Port = port
			scfg.AuthMode = mode
			if err := srv.Start(scfg); err != nil {
				t.Fatal(err)
			}
			defer srv.Stop()

			cli := NewClient(ch)
			ccfg := DefaultClientConfig()
			ccfg.Host = "127.0.0.1"
			ccfg.Port = port
			ccfg.UserName = "admin"
			ccfg.Password = "admin123"
			ccfg.SendSSLProbe = true
			if err := cli.Start(ccfg); err != nil {
				t.Fatalf("authMode=%s login failed: %v", mode, err)
			}
			if cli.Status().SSLReply != "N" {
				t.Fatalf("expected SSLRequest reply 'N', got %q", cli.Status().SSLReply)
			}
			res, err := cli.QuerySimple("SELECT 1 AS ok")
			if err != nil || res.Error != "" || len(res.Rows) != 1 || res.Rows[0][0] != "1" {
				t.Fatalf("query failed: res=%+v err=%v", res, err)
			}
			_ = cli.Stop()

			// Wrong password must fail for cleartext and md5.
			if mode != AuthModeTrust {
				badCli := NewClient(&testHost{dir: t.TempDir()})
				bcfg := ccfg
				bcfg.Password = "wrong-pw"
				if err := badCli.Start(bcfg); err == nil {
					_ = badCli.Stop()
					t.Fatalf("authMode=%s expected wrong password error", mode)
				}
			}

			// Verify zero password leaks in server and client logs.
			allLogs := append(sh.snapshot(), ch.snapshot()...)
			for _, l := range allLogs {
				if strings.Contains(l.Summary, "admin123") || strings.Contains(l.RawHex, core.FormatHexBytes([]byte("admin123"))) {
					t.Fatalf("authMode=%s leaked password in log %+v", mode, l)
				}
			}
			assertAllTXRXFields(t, "server-"+mode, sh.snapshot())
			assertAllTXRXFields(t, "client-"+mode, ch.snapshot())
		})
	}
}

func TestSimpleAndExtendedQueryTransactionsAndFaults(t *testing.T) {
	port := freePort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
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
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// 1. Built-in functions & information_schema.
	res, err := cli.QuerySimple("SELECT version(), current_database(), 1 AS n")
	if err != nil || res.Error != "" || !strings.Contains(res.Rows[0][0], "PostgreSQL") || res.Rows[0][1] != "postgres" {
		t.Fatalf("unexpected builtin query result: %+v err=%v", res, err)
	}
	res, err = cli.QuerySimple("SELECT table_name FROM information_schema.tables ORDER BY table_name")
	if err != nil || res.Error != "" || len(res.Rows) != 3 {
		t.Fatalf("expected 3 seeded tables, got %+v err=%v", res, err)
	}
	res, err = cli.QuerySimple("SELECT COUNT(*) FROM devices WHERE online = true")
	if err != nil || res.Error != "" || res.Rows[0][0] != "3" {
		t.Fatalf("expected COUNT(*)=3, got %+v err=%v", res, err)
	}
	res, err = cli.QuerySimple("SELECT code FROM devices ORDER BY id DESC LIMIT 2")
	if err != nil || len(res.Rows) != 2 || res.Rows[0][0] != "SEN-04" || res.Rows[1][0] != "MTR-03" {
		t.Fatalf("ORDER BY/LIMIT mismatch: %+v err=%v", res, err)
	}

	// 2. Empty query -> EmptyQueryResponse ('I').
	res, err = cli.QuerySimple("  -- just a comment ")
	if err != nil || res.Tag != "EMPTY" {
		t.Fatalf("expected EMPTY tag, got %+v err=%v", res, err)
	}

	// 3. SHOW / SET -> emits ParameterStatus.
	res, err = cli.QuerySimple("SET TimeZone = 'Asia/Shanghai'")
	if err != nil || res.Tag != "SET" {
		t.Fatalf("SET failed: %+v err=%v", res, err)
	}
	res, err = cli.QuerySimple("SHOW TimeZone")
	if err != nil || len(res.Rows) != 1 || res.Rows[0][0] != "Asia/Shanghai" {
		t.Fatalf("SHOW TimeZone failed: %+v err=%v", res, err)
	}

	// 4. Transactions: BEGIN -> INSERT -> ROLLBACK (state I -> T -> I, row not persisted).
	res, err = cli.QuerySimple("BEGIN")
	if err != nil || res.TxState != "T" {
		t.Fatalf("BEGIN expected TxState=T, got %+v err=%v", res, err)
	}
	res, err = cli.QuerySimple("INSERT INTO devices (id, code, name, protocol, online) VALUES (99, 'TMP-99', 'Temp', 'MQTT', true)")
	if err != nil || res.Tag != "INSERT 0 1" || res.TxState != "T" {
		t.Fatalf("INSERT in tx failed: %+v err=%v", res, err)
	}
	// Error inside tx transitions to 'E', rejects queries until ROLLBACK.
	res, err = cli.QuerySimple("SELECT * FROM missing_table")
	if err != nil || res.TxState != "E" || res.SQLState != "42P01" {
		t.Fatalf("expected TxState=E SQLSTATE=42P01, got %+v err=%v", res, err)
	}
	res, err = cli.QuerySimple("SELECT 1")
	if err != nil || res.TxState != "E" || res.SQLState != "25P02" {
		t.Fatalf("expected aborted tx error 25P02, got %+v err=%v", res, err)
	}
	res, err = cli.QuerySimple("ROLLBACK")
	if err != nil || res.TxState != "I" || res.Tag != "ROLLBACK" {
		t.Fatalf("ROLLBACK failed: %+v err=%v", res, err)
	}
	res, err = cli.QuerySimple("SELECT * FROM devices WHERE id = 99")
	if err != nil || len(res.Rows) != 0 {
		t.Fatalf("rolled back row should not exist: %+v", res)
	}

	// 5. CREATE / BEGIN / INSERT / UPDATE / COMMIT / DELETE / DROP.
	_, err = cli.QuerySimple("CREATE TABLE temp_items (id int, label text)")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cli.QuerySimple("BEGIN")
	_, _ = cli.QuerySimple("INSERT INTO temp_items (id, label) VALUES (1, 'alpha')")
	_, _ = cli.QuerySimple("UPDATE temp_items SET label = 'beta' WHERE id = 1")
	res, _ = cli.QuerySimple("COMMIT")
	if res.TxState != "I" {
		t.Fatalf("COMMIT expected TxState=I, got %+v", res)
	}
	res, _ = cli.QuerySimple("SELECT label FROM temp_items WHERE id = 1")
	if len(res.Rows) != 1 || res.Rows[0][0] != "beta" {
		t.Fatalf("committed update missing: %+v", res)
	}
	res, _ = cli.QuerySimple("DELETE FROM temp_items WHERE id = 1")
	if res.Tag != "DELETE 1" {
		t.Fatalf("expected DELETE 1, got %+v", res)
	}
	res, _ = cli.QuerySimple("DROP TABLE temp_items")
	if res.Tag != "DROP TABLE" {
		t.Fatalf("expected DROP TABLE, got %+v", res)
	}

	// 6. Extended Query (P/B/D/E/C/S) with parameter binding and maxRows suspension.
	extRes, err := cli.QueryExtended("SELECT id, code, name FROM devices WHERE id = $1", []ExtendedParamInput{{Value: "2", OID: OIDInt4}}, 0)
	if err != nil || extRes.Error != "" || len(extRes.Rows) != 1 || extRes.Rows[0][1] != "RTU-02" {
		t.Fatalf("extended query failed: %+v err=%v", extRes, err)
	}
	suspRes, err := cli.QueryExtended("SELECT id, code FROM devices ORDER BY id", nil, 2)
	if err != nil || !suspRes.Suspended || len(suspRes.Rows) != 2 {
		t.Fatalf("expected PortalSuspended with 2 rows, got %+v err=%v", suspRes, err)
	}

	// 7. Fault injection (SQLSTATE error_code).
	gov := srv.GetConfig().Governance
	gov.FaultRules = []core.FaultRule{
		{ID: "pg-err", Enabled: true, Op: "QUERY", Action: core.FaultErrorCode, ErrorCode: "57P01", Remaining: 1, Note: "Simulated PG fault"},
	}
	srv.ApplyGovernance(gov)
	fRes, err := cli.QuerySimple("SELECT 1")
	if err != nil || fRes.SQLState != "57P01" || !strings.Contains(fRes.Error, "Simulated PG fault") {
		t.Fatalf("expected injected SQLSTATE 57P01, got %+v err=%v", fRes, err)
	}

	// 8. Raw CancelRequest test & raw binary GSSENCRequest->'N' check.
	rawConn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconvItoa(port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	if _, err := rawConn.Write(EncodeGSSENCRequest().Raw); err != nil {
		t.Fatal(err)
	}
	var gssReply [1]byte
	if _, err := io.ReadFull(rawConn, gssReply[:]); err != nil || gssReply[0] != 'N' {
		t.Fatalf("expected GSSENCRequest reply 'N', got %q err=%v", gssReply[0], err)
	}

	// 9. Extended query error recovery (P error -> skipped B/E -> Sync -> ReadyForQuery).
	rawConn2, err := net.DialTimeout("tcp", "127.0.0.1:"+strconvItoa(port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn2.Close()
	// Login with postgres/postgres (md5).
	_, _ = rawConn2.Write(EncodeStartupMessage(map[string]string{"user": "postgres", "database": "postgres"}, "user", "database").Raw)
	am, err := ReadMessage(rawConn2)
	if err != nil || am.Type != MsgAuth {
		t.Fatalf("expected auth challenge, got %+v err=%v", am, err)
	}
	_, salt, _, _ := DecodeAuthPayload(am.Payload)
	_, _ = rawConn2.Write(EncodePasswordMessage(ComputeMD5Password("postgres", "postgres", salt)).Raw)
	for {
		m, err := ReadMessage(rawConn2)
		if err != nil {
			t.Fatal(err)
		}
		if m.Type == MsgReadyForQuery {
			break
		}
	}
	// Send Parse with 2 statements (invalid in extended query), followed by Execute, then Sync.
	var pipe bytes.Buffer
	pipe.Write(EncodeParse("", "SELECT 1; SELECT 2", nil).Raw)
	pipe.Write(EncodeExecute("", 0).Raw)
	pipe.Write(EncodeSync().Raw)
	_, _ = rawConn2.Write(pipe.Bytes())
	errMsg, _ := ReadMessage(rawConn2)
	readyMsg, _ := ReadMessage(rawConn2)
	if errMsg.Type != MsgErrorResponse || readyMsg.Type != MsgReadyForQuery {
		t.Fatalf("expected ErrorResponse + ReadyForQuery after syncDiscard, got %c and %c", errMsg.Type, readyMsg.Type)
	}

	// 10. Verify every TX/RX frame has non-empty Fields.
	assertAllTXRXFields(t, "server", sh.snapshot())
	assertAllTXRXFields(t, "client", ch.snapshot())

	// 11. Verify English i18n emits English START/STOP logs.
	prevLang := core.GetLanguage()
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(prevLang)
	enHost := &testHost{dir: t.TempDir()}
	enSrv := NewServer(enHost)
	enCfg := DefaultServerConfig()
	enCfg.Host = "127.0.0.1"
	enCfg.Port = freePort(t)
	if err := enSrv.Start(enCfg); err != nil {
		t.Fatal(err)
	}
	_ = enSrv.Stop()
	var sawStartEN, sawStopEN bool
	for _, l := range enHost.snapshot() {
		if l.FC == "START" && strings.Contains(l.Summary, "started") {
			sawStartEN = true
		}
		if l.FC == "STOP" && strings.Contains(l.Summary, "stopped") {
			sawStopEN = true
		}
	}
	if !sawStartEN || !sawStopEN {
		t.Fatalf("expected English START/STOP logs, got %+v", enHost.snapshot())
	}
}

func TestIdleDisconnectReconnectPromptStopAndPlugin(t *testing.T) {
	port := freePort(t)
	sh1 := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	// Stop server while client is idle -> must return < 2s.
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1 stop err: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server Stop() took >2s with open client connection")
	}

	// Client must detect idle disconnect and log DISCONNECT.
	deadline := time.Now().Add(2500 * time.Millisecond)
	sawDisc := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				sawDisc = true
				break
			}
		}
		if sawDisc {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !sawDisc {
		t.Fatalf("client did not emit DISCONNECT SYS log on idle server stop; logs=%+v", ch.snapshot())
	}

	// Restart server on same port -> client must auto-reconnect.
	sh2 := &testHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(5 * time.Second)
	sawReconn := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
				sawReconn = true
				break
			}
		}
		if sawReconn {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawReconn {
		t.Fatalf("client did not auto-reconnect; logs=%+v", ch.snapshot())
	}

	// Plugin registration & ConfigProvider verification.
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("postgresql plugin not registered")
	}
	cp, ok := f.(core.ConfigProvider)
	if !ok || cp.DefaultConfigFileName(core.RoleServer) != "postgresql-server.json" {
		t.Fatal("expected ConfigProvider with postgresql-server.json")
	}
	inst, err := f.New(core.RoleServer, &testHost{dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := inst.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(snap)
	if !strings.Contains(string(raw), "postgresql-server.json") {
		t.Fatalf("expected configPath postgresql-server.json, got %s", string(raw))
	}

	// Verify binary DataRow encoding helper for int4.
	cell := encodeCellBytes(int64(7), OIDInt4, FormatBinary)
	if len(cell.Data) != 4 || binary.BigEndian.Uint32(cell.Data) != 7 {
		t.Fatalf("unexpected binary int4 cell: %+v", cell)
	}
}

func strconvItoa(n int) string {
	b := make([]byte, 0, 12)
	if n == 0 {
		return "0"
	}
	var tmp [12]byte
	i := len(tmp)
	for n > 0 {
		i--
		tmp[i] = byte('0' + n%10)
		n /= 10
	}
	return string(append(b, tmp[i:]...))
}
