package mysql

import (
	"bytes"
	"crypto/sha1"
	"encoding/json"
	"io"
	"net"
	"reflect"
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

func assertNoByteSliceInJSONValue(t *testing.T, label string, v any) {
	t.Helper()
	var walk func(path string, val reflect.Value)
	walk = func(path string, val reflect.Value) {
		if !val.IsValid() {
			return
		}
		switch val.Kind() {
		case reflect.Interface, reflect.Ptr:
			if !val.IsNil() {
				walk(path, val.Elem())
			}
		case reflect.Slice:
			if val.Type().Elem().Kind() == reflect.Uint8 {
				t.Errorf("%s contains raw []byte at %s", label, path)
				return
			}
			for i := 0; i < val.Len(); i++ {
				walk(path+"[]", val.Index(i))
			}
		case reflect.Array:
			if val.Type().Elem().Kind() == reflect.Uint8 {
				t.Errorf("%s contains raw [N]byte at %s", label, path)
				return
			}
		case reflect.Struct:
			typ := val.Type()
			for i := 0; i < val.NumField(); i++ {
				sf := typ.Field(i)
				if !sf.IsExported() {
					continue
				}
				tag := sf.Tag.Get("json")
				if tag == "-" {
					continue
				}
				walk(path+"."+sf.Name, val.Field(i))
			}
		case reflect.Map:
			iter := val.MapRange()
			for iter.Next() {
				walk(path+"["+iter.Key().String()+"]", iter.Value())
			}
		}
	}
	walk(label, reflect.ValueOf(v))
}

func TestLenEncIntAndStringCodec(t *testing.T) {
	cases := []struct {
		val     uint64
		wantLen int
	}{
		{0, 1},
		{250, 1},
		{251, 3},
		{0xFFFF, 3},
		{0x10000, 4},
		{0xFFFFFF, 4},
		{0x1000000, 9},
		{0x123456789ABCDEF0, 9},
	}
	for _, tc := range cases {
		enc := AppendLenEncInt(nil, tc.val)
		if len(enc) != tc.wantLen {
			t.Fatalf("val=%d len=%d want=%d", tc.val, len(enc), tc.wantLen)
		}
		got, isNull, n, err := ReadLenEncInt(enc)
		if err != nil || isNull || n != tc.wantLen || got != tc.val {
			t.Fatalf("roundtrip val=%d got=(%d, null=%v, n=%d, err=%v)", tc.val, got, isNull, n, err)
		}
	}

	// 0xFB NULL
	_, isNull, n, err := ReadLenEncInt([]byte{0xFB})
	if err != nil || !isNull || n != 1 {
		t.Fatalf("0xFB NULL decode mismatch: isNull=%v n=%d err=%v", isNull, n, err)
	}

	// Truncated prefixes
	for _, bad := range [][]byte{{0xFC, 0x01}, {0xFD, 0x01, 0x02}, {0xFE, 0x01, 0x02, 0x03}} {
		if _, _, _, err := ReadLenEncInt(bad); err == nil {
			t.Fatalf("expected error on truncated %X", bad)
		}
	}

	// Strings including multibyte UTF-8 and >250 bytes
	for _, s := range []string{"", "hello", "中文测试", strings.Repeat("A", 300)} {
		enc := AppendLenEncString(nil, s)
		got, isNull, n, err := ReadLenEncString(enc)
		if err != nil || isNull || n != len(enc) || got != s {
			t.Fatalf("string roundtrip len=%d failed: gotLen=%d null=%v err=%v", len(s), len(got), isNull, err)
		}
	}
	// NULL string
	if _, isNull, _, err := ReadLenEncString([]byte{0xFB}); err != nil || !isNull {
		t.Fatalf("expected NULL string, got isNull=%v err=%v", isNull, err)
	}
}

func TestNativePasswordScrambleVectorAndRedaction(t *testing.T) {
	salt := [20]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
	password := "root123"

	// Independent reference vector: SHA1(pw) XOR SHA1(salt + SHA1(SHA1(pw)))
	s1 := sha1.Sum([]byte(password))
	s2 := sha1.Sum(s1[:])
	h := sha1.New()
	h.Write(salt[:])
	h.Write(s2[:])
	sc := h.Sum(nil)
	var want [20]byte
	for i := 0; i < 20; i++ {
		want[i] = s1[i] ^ sc[i]
	}

	got := ScrambleNativePassword(salt[:], password)
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("scramble mismatch:\ngot:  %X\nwant: %X", got, want)
	}
	if !VerifyNativePassword(salt[:], password, got) {
		t.Fatal("VerifyNativePassword rejected valid scramble")
	}
	if VerifyNativePassword(salt[:], "wrongpw", got) {
		t.Fatal("VerifyNativePassword accepted wrong password")
	}
	if empty := ScrambleNativePassword(salt[:], ""); len(empty) != 0 {
		t.Fatalf("expected empty scramble for empty password, got %X", empty)
	}

	// Verify HandshakeResponse41 redaction
	respPayload := EncodeHandshakeResponse41(HandshakeResponse41{
		CapabilityFlags: DefaultServerCapabilities(false),
		MaxPacketSize:   MaxPacketPayload,
		CharacterSet:    DefaultCharsetID,
		User:            "root",
		AuthResponse:    got,
		Database:        "demo",
		AuthPluginName:  DefaultAuthPlugin,
	})
	respPkt, _ := MakePacket(1, respPayload)
	maskedHex, redacted := MaskPacketForLog(respPkt, KindHandshakeResponse41)
	if !redacted {
		t.Fatal("expected HandshakeResponse41 to be redacted")
	}
	wantHex := core.FormatHexBytes(got)
	if strings.Contains(maskedHex, wantHex) {
		t.Fatalf("HandshakeResponse41 RawHex leaked scramble bytes: %s", wantHex)
	}
	fields := DescribePacket(respPkt, KindHandshakeResponse41, DescribeOptions{})
	sawAuth := false
	for _, f := range fields {
		if f.Name == "AuthResponse" {
			sawAuth = true
			if f.Raw != RedactedPlaceholder {
				t.Fatalf("AuthResponse field must be %q, got %q", RedactedPlaceholder, f.Raw)
			}
		}
		if strings.Contains(f.Raw, wantHex) || strings.Contains(f.Value, password) {
			t.Fatalf("field %s leaked secret", f.Name)
		}
	}
	if !sawAuth {
		t.Fatal("missing AuthResponse field in HandshakeResponse41")
	}

	// Verify AuthSwitchResponse redaction
	swPkt, _ := MakePacket(3, got)
	swHex, swRedacted := MaskPacketForLog(swPkt, KindAuthSwitchResponse)
	if !swRedacted || strings.Contains(swHex, wantHex) {
		t.Fatalf("AuthSwitchResponse RawHex failed redaction: redacted=%v hex=%s", swRedacted, swHex)
	}
	swFields := DescribePacket(swPkt, KindAuthSwitchResponse, DescribeOptions{})
	if len(swFields) == 0 || swFields[len(swFields)-1].Raw != RedactedPlaceholder {
		t.Fatalf("AuthSwitchResponse fields missing redaction: %+v", swFields)
	}
}

func TestFramingCoalescingFragmentationAnd16MiBSplit(t *testing.T) {
	p1, s1 := EncodePacket(0, []byte{ComQuery, 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1'})
	p2, s2 := EncodePacket(s1, []byte{ComPing})
	p3, _ := EncodePacket(s2, []byte{ComQuit})
	coalesced := append(append([]byte(nil), p1...), p2...)
	coalesced = append(coalesced, p3...)

	// 1. Coalesced stream
	r := bytes.NewReader(coalesced)
	for i, want := range [][]byte{
		[]byte("SELECT 1"),
		nil,
		nil,
	} {
		pkt, err := ReadPacket(r)
		if err != nil {
			t.Fatalf("coalesced[%d] ReadPacket error: %v", i, err)
		}
		if pkt.SeqID != byte(i) {
			t.Fatalf("coalesced[%d] seq=%d want=%d", i, pkt.SeqID, i)
		}
		if want != nil && !bytes.Equal(pkt.Payload[1:], want) {
			t.Fatalf("coalesced[%d] payload mismatch: %q", i, pkt.Payload)
		}
	}

	// 2. Byte-by-byte fragmentation
	br := &byteByByteReader{data: coalesced}
	for i := 0; i < 3; i++ {
		pkt, err := ReadPacket(br)
		if err != nil {
			t.Fatalf("fragmented[%d] ReadPacket error: %v", i, err)
		}
		if pkt.SeqID != byte(i) {
			t.Fatalf("fragmented[%d] seq=%d want=%d", i, pkt.SeqID, i)
		}
	}

	// 3. Multi-chunk split including exact-multiple zero-length terminator (note: simulates 0xFFFFFF rule cleanly)
	const synthMax = 64
	exact := bytes.Repeat([]byte{0xAB}, synthMax*2)
	rawExact, nextSeq := EncodePacketFrames(5, exact, synthMax)
	if nextSeq != 8 { // 5 (64B), 6 (64B), 7 (0B terminator)
		t.Fatalf("expected 3 frames ending at nextSeq=8, got %d", nextSeq)
	}
	gotExact, err := readPacketWithLimit(&byteByByteReader{data: rawExact}, synthMax)
	if err != nil {
		t.Fatalf("readPacketWithLimit exact failed: %v", err)
	}
	if gotExact.Chunks != 3 || gotExact.SeqID != 5 || !bytes.Equal(gotExact.Payload, exact) {
		t.Fatalf("exact split mismatch: chunks=%d seq=%d len=%d", gotExact.Chunks, gotExact.SeqID, len(gotExact.Payload))
	}

	// Verify real 0xFFFFFF header split math without huge test slowdown
	if MaxPacketPayload != 0xFFFFFF {
		t.Fatalf("MaxPacketPayload must be 0xFFFFFF, got 0x%X", MaxPacketPayload)
	}
}

func TestEndToEndProtocolFlowAndTransactions(t *testing.T) {
	port := freePort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	// Verify HandshakeV10 never advertises CLIENT_SSL
	rawConn, err := net.DialTimeout("tcp", srv.ListenAddr(), time.Second)
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	hsPkt, err := ReadPacket(rawConn)
	_ = rawConn.Close()
	if err != nil {
		t.Fatalf("raw read hs: %v", err)
	}
	hs, err := DecodeHandshakeV10(hsPkt.Payload)
	if err != nil {
		t.Fatalf("decode hs: %v", err)
	}
	if hs.ProtocolVersion != 0x0A || hs.AuthPluginName != DefaultAuthPlugin {
		t.Fatalf("unexpected HandshakeV10: %+v", hs)
	}
	if hs.CapabilityFlags&CapSSL != 0 {
		t.Fatal("HandshakeV10 must NOT advertise CLIENT_SSL in plaintext mode")
	}

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client start: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// COM_PING
	if r, err := cli.Ping(); err != nil || r.Error != "" {
		t.Fatalf("COM_PING failed: r=%+v err=%v", r, err)
	}

	// COM_INIT_DB
	if r, err := cli.InitDB("demo"); err != nil || r.Error != "" {
		t.Fatalf("COM_INIT_DB failed: r=%+v err=%v", r, err)
	}
	if r, err := cli.InitDB("no_such_db"); err != nil || r.ErrCode != ErrBadDB {
		t.Fatalf("expected ERR 1049 on unknown DB, got r=%+v err=%v", r, err)
	}

	// Built-in SELECT / SHOW
	for _, tc := range []struct {
		sql  string
		want string
	}{
		{"SELECT 1", "1"},
		{"SELECT @@version", "8.0.36-ProtoSim"},
		{"SELECT DATABASE()", "demo"},
		{"SHOW DATABASES", "demo"},
		{"SHOW TABLES", "devices"},
	} {
		r, err := cli.Query(tc.sql)
		if err != nil || r.Error != "" || len(r.Rows) == 0 {
			t.Fatalf("query %q failed: r=%+v err=%v", tc.sql, r, err)
		}
		found := false
		for _, row := range r.Rows {
			for _, cell := range row {
				if cell == tc.want {
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("query %q expected %q in rows %+v", tc.sql, tc.want, r.Rows)
		}
	}

	// WHERE / ORDER BY / LIMIT / COUNT(*)
	r, err := cli.Query("SELECT id, code FROM devices WHERE status = 'ONLINE' ORDER BY id DESC LIMIT 1")
	if err != nil || r.Error != "" || len(r.Rows) != 1 || r.Rows[0][1] != "RTU-02" {
		t.Fatalf("filtered query failed: r=%+v err=%v", r, err)
	}
	r, err = cli.Query("SELECT COUNT(*) FROM devices")
	if err != nil || r.Error != "" || r.Rows[0][0] != "4" {
		t.Fatalf("COUNT(*) failed: r=%+v err=%v", r, err)
	}

	// CREATE / INSERT / UPDATE / DELETE / DROP
	for _, q := range []string{
		"CREATE TABLE temp_items (id INT PRIMARY KEY AUTO_INCREMENT, tag VARCHAR(64), val DOUBLE)",
		"INSERT INTO temp_items (tag, val) VALUES ('A1', 12.5)",
		"UPDATE temp_items SET val = 99.25 WHERE tag = 'A1'",
		"SET autocommit = 1",
	} {
		if qr, qerr := cli.Query(q); qerr != nil || qr.Error != "" {
			t.Fatalf("query %q failed: qr=%+v err=%v", q, qr, qerr)
		}
	}
	r, err = cli.Query("SELECT tag, val FROM temp_items WHERE id = 1")
	if err != nil || r.Error != "" || len(r.Rows) != 1 || r.Rows[0][1] != "99.25" {
		t.Fatalf("SELECT temp_items failed: r=%+v err=%v", r, err)
	}
	if dr, derr := cli.Query("DELETE FROM temp_items WHERE id = 1"); derr != nil || dr.AffectedRows != 1 {
		t.Fatalf("DELETE failed: dr=%+v err=%v", dr, derr)
	}
	if dr, derr := cli.Query("DROP TABLE temp_items"); derr != nil || dr.Error != "" {
		t.Fatalf("DROP failed: dr=%+v err=%v", dr, derr)
	}

	// BEGIN / INSERT / ROLLBACK (verifies STATUS_IN_TRANS and rollback!)
	br, err := cli.Query("BEGIN")
	if err != nil || br.Error != "" || br.StatusFlags&StatusInTrans == 0 || !br.InTrans {
		t.Fatalf("BEGIN did not set STATUS_IN_TRANS: br=%+v err=%v", br, err)
	}
	if ir, ierr := cli.Query("INSERT INTO devices (code, name, location, status) VALUES ('TMP-99', 'Temp', 'Lab', 'ONLINE')"); ierr != nil || ir.AffectedRows != 1 {
		t.Fatalf("INSERT in tx failed: ir=%+v err=%v", ir, ierr)
	}
	rb, err := cli.Query("ROLLBACK")
	if err != nil || rb.Error != "" || rb.StatusFlags&StatusInTrans != 0 || rb.InTrans {
		t.Fatalf("ROLLBACK did not clear STATUS_IN_TRANS: rb=%+v err=%v", rb, err)
	}
	cntAfterRB, err := cli.Query("SELECT COUNT(*) FROM devices")
	if err != nil || cntAfterRB.Rows[0][0] != "4" {
		t.Fatalf("ROLLBACK failed to revert row count to 4: %+v err=%v", cntAfterRB, err)
	}

	// START TRANSACTION / INSERT / COMMIT
	st, err := cli.Query("START TRANSACTION")
	if err != nil || st.StatusFlags&StatusInTrans == 0 {
		t.Fatalf("START TRANSACTION missing STATUS_IN_TRANS: %+v err=%v", st, err)
	}
	if ir, ierr := cli.Query("INSERT INTO devices (code, name, location, status) VALUES ('PERM-5', 'Perm', 'Hall', 'ONLINE')"); ierr != nil || ir.AffectedRows != 1 {
		t.Fatalf("INSERT in commit tx failed: ir=%+v err=%v", ir, ierr)
	}
	cm, err := cli.Query("COMMIT")
	if err != nil || cm.StatusFlags&StatusInTrans != 0 {
		t.Fatalf("COMMIT did not clear STATUS_IN_TRANS: %+v err=%v", cm, err)
	}
	cntAfterCM, err := cli.Query("SELECT COUNT(*) FROM devices")
	if err != nil || cntAfterCM.Rows[0][0] != "5" {
		t.Fatalf("COMMIT failed to persist row count 5: %+v err=%v", cntAfterCM, err)
	}

	// COM_STMT_PREPARE / COM_STMT_EXECUTE (Binary Resultset) / COM_STMT_CLOSE
	prep, err := cli.Prepare("SELECT id, code, status FROM devices WHERE id = ?")
	if err != nil || prep.Error != "" || prep.NumParams != 1 || prep.NumColumns != 3 {
		t.Fatalf("COM_STMT_PREPARE SELECT failed: prep=%+v err=%v", prep, err)
	}
	ex, err := cli.ExecuteStmt(prep.StmtID, []StmtParamInput{{Type: "int", Value: "2"}})
	if err != nil || ex.Error != "" || len(ex.Rows) != 1 || ex.Rows[0][1] != "RTU-02" {
		t.Fatalf("COM_STMT_EXECUTE SELECT failed: ex=%+v err=%v", ex, err)
	}
	if err := cli.CloseStmt(prep.StmtID); err != nil {
		t.Fatalf("COM_STMT_CLOSE failed: %v", err)
	}

	// Prepared INSERT
	prepIns, err := cli.Prepare("INSERT INTO measurements (device_id, metric, val, unit) VALUES (?, ?, ?, ?)")
	if err != nil || prepIns.Error != "" || prepIns.NumParams != 4 {
		t.Fatalf("COM_STMT_PREPARE INSERT failed: %+v err=%v", prepIns, err)
	}
	exIns, err := cli.ExecuteStmt(prepIns.StmtID, []StmtParamInput{
		{Type: "int", Value: "2"},
		{Type: "string", Value: "current"},
		{Type: "float", Value: "12.75"},
		{Type: "string", Value: "A"},
	})
	if err != nil || exIns.Error != "" || exIns.AffectedRows != 1 {
		t.Fatalf("COM_STMT_EXECUTE INSERT failed: %+v err=%v", exIns, err)
	}
	_ = cli.CloseStmt(prepIns.StmtID)

	// COM_QUIT sent by cli.Stop()
	if err := cli.Stop(); err != nil {
		t.Fatalf("cli.Stop: %v", err)
	}
	time.Sleep(80 * time.Millisecond)

	// Full TX/RX Fields audit & redaction audit
	assertAllTXRXFields(t, "server", sh.snapshot())
	assertAllTXRXFields(t, "client", ch.snapshot())
	for _, l := range append(sh.snapshot(), ch.snapshot()...) {
		if strings.Contains(l.Summary, "root123") {
			t.Fatalf("log summary leaked plaintext password: %s", l.Summary)
		}
	}
}

func TestAuthSwitchAndDeprecateEOFMode(t *testing.T) {
	port := freePort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.ForceAuthSwitch = true
	scfg.DeprecateEOF = true
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("srv start: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.User = "admin"
	ccfg.Password = "admin123"
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("cli start with AuthSwitch+DeprecateEOF: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	if !cli.Status().DeprecateEOF {
		t.Fatal("expected negotiated DeprecateEOF=true")
	}
	r, err := cli.Query("SELECT id, username FROM users LIMIT 2")
	if err != nil || r.Error != "" || len(r.Rows) != 2 {
		t.Fatalf("SELECT under DeprecateEOF failed: r=%+v err=%v", r, err)
	}

	assertAllTXRXFields(t, "authswitch-server", sh.snapshot())
	assertAllTXRXFields(t, "authswitch-client", ch.snapshot())
	var sawSwitch, sawOKEOF bool
	for _, l := range sh.snapshot() {
		if l.FC == "AuthSwitchReq" {
			sawSwitch = true
		}
		if l.FC == "OK_EOF" {
			sawOKEOF = true
		}
	}
	if !sawSwitch || !sawOKEOF {
		t.Fatalf("expected AuthSwitchReq=%v and OK_EOF=%v", sawSwitch, sawOKEOF)
	}
}

func TestFaultInjectionAndEmptyPassword(t *testing.T) {
	port := freePort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.AllowEmptyPassword = true
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("srv start: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.User = "root"
	ccfg.Password = ""
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("empty password login should succeed when AllowEmptyPassword=true: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	gov := srv.GetConfig().Governance
	gov.FaultRules = []core.FaultRule{
		{ID: "err-1", Enabled: true, Op: "COM_QUERY", Action: core.FaultErrorCode, ErrorCode: "1205", Remaining: 1, Note: "Simulated lock timeout"},
	}
	srv.ApplyGovernance(gov)

	res, err := cli.Query("SELECT 1")
	if err != nil {
		t.Fatalf("fault query transport error: %v", err)
	}
	if res.ErrCode != 1205 || !strings.Contains(res.Error, "Simulated lock timeout") {
		t.Fatalf("expected injected ERR #1205, got %+v", res)
	}

	// Next query succeeds once remaining reached 0
	okRes, err := cli.Query("SELECT 1")
	if err != nil || okRes.Error != "" || len(okRes.Rows) != 1 {
		t.Fatalf("expected query after single-shot fault to succeed: %+v err=%v", okRes, err)
	}
}

func TestIdleDisconnectReconnectPromptStopAndConfig(t *testing.T) {
	port := freePort(t)
	sh1 := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv1.Start(scfg); err != nil {
		t.Fatalf("srv1 start: %v", err)
	}

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatalf("cli start: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// Verify Stop() returns well within 2s while client stays open and idle
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1 stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server Stop() hung >2s with open client connection")
	}

	// Idle disconnect detection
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

	// Restart server & verify auto-reconnect
	sh2 := &testHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	if err := srv2.Start(scfg); err != nil {
		t.Fatalf("srv2 start: %v", err)
	}
	defer func() { _ = srv2.Stop() }()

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

	// ConfigProvider & zero []byte in JSON view structs
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("mysql plugin not registered")
	}
	cp, ok := f.(core.ConfigProvider)
	if !ok || cp.DefaultConfigFileName(core.RoleServer) != "mysql-server.json" {
		t.Fatal("expected ConfigProvider with mysql-server.json")
	}
	inst, err := f.New(core.RoleServer, &testHost{dir: t.TempDir()})
	if err != nil {
		t.Fatalf("plugin New server: %v", err)
	}
	snap, err := inst.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatalf("get_snapshot: %v", err)
	}
	assertNoByteSliceInJSONValue(t, "server.snapshot", snap)
	raw, _ := json.Marshal(snap)
	if !strings.Contains(string(raw), "mysql-server.json") {
		t.Fatalf("expected configPath with mysql-server.json in snapshot: %s", string(raw))
	}
	assertNoByteSliceInJSONValue(t, "client.Status", cli.Status())

	// English i18n check
	prevLang := core.GetLanguage()
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(prevLang)
	enHost := &testHost{dir: t.TempDir()}
	enSrv := NewServer(enHost)
	enCfg := DefaultServerConfig()
	enCfg.Host = "127.0.0.1"
	enCfg.Port = freePort(t)
	if err := enSrv.Start(enCfg); err != nil {
		t.Fatalf("en server start: %v", err)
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
