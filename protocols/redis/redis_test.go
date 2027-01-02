package redis

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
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

func assertAllLogsHaveFields(t *testing.T, label string, logs []core.FrameLog) {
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
			if strings.TrimSpace(f.Name) == "" {
				t.Errorf("%s log[%d] field[%d] has empty Name: %+v", label, i, j, f)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func hasSys(logs []core.FrameLog, fc string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.EqualFold(l.FC, fc) {
			return true
		}
	}
	return false
}

func containsSecretInLogs(logs []core.FrameLog, secret string) (bool, string) {
	secretHex := strings.ToUpper(hex.EncodeToString([]byte(secret)))
	secretSpacedHex := core.FormatHexBytes([]byte(secret))
	for _, l := range logs {
		if strings.Contains(l.Summary, secret) || strings.Contains(l.RawHex, secretHex) || strings.Contains(l.RawHex, secretSpacedHex) {
			return true, fmt.Sprintf("summary=%q rawHex=%q", l.Summary, l.RawHex)
		}
		for _, f := range l.Fields {
			if strings.Contains(f.Raw, secret) || strings.Contains(f.Value, secret) {
				return true, fmt.Sprintf("field=%s raw=%q val=%q", f.Name, f.Raw, f.Value)
			}
		}
	}
	return false, ""
}

func TestRESP2AndRESP3CodecRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		val  Value
	}{
		{"simple_str", SimpleStr("OK")},
		{"simple_err", ErrVal("ERR bad command")},
		{"int_pos", IntVal(123456789)},
		{"int_neg", IntVal(-42)},
		{"bulk_str", BulkStr("hello\r\nworld\x00!")},
		{"bulk_empty", BulkStr("")},
		{"bulk_null", Value{Kind: KindBulkString, Null: true}},
		{"array_null", Value{Kind: KindArray, Null: true}},
		{"array_nested", ArrayVal(SimpleStr("a"), IntVal(2), ArrayVal(BulkStr("x"), NullVal()))},
		{"null_resp3", NullVal()},
		{"bool_true", BoolVal(true)},
		{"bool_false", BoolVal(false)},
		{"double_num", DoubleVal(3.14159)},
		{"double_inf", DoubleVal(math.Inf(1))},
		{"double_ninf", DoubleVal(math.Inf(-1))},
		{"double_nan", DoubleVal(math.NaN())},
		{"bignum", BigNumVal("3492890328409238509324850943850943825024385")},
		{"bignum_neg", BigNumVal("-999999999999999999999999999999")},
		{"blob_err", BlobErr("SYNTAX invalid\nsyntax")},
		{"verbatim_txt", VerbatimStr("txt", "Some\nverbatim\ttext")},
		{"verbatim_bin", VerbatimStr("bin", "abc\x00def")},
		{"map", MapVal(Pair{Key: BulkStr("k1"), Val: IntVal(1)}, Pair{Key: SimpleStr("k2"), Val: BoolVal(true)})},
		{"set", SetVal(SimpleStr("alpha"), SimpleStr("beta"))},
		{"push", PushVal(BulkStr("message"), BulkStr("ch1"), BulkStr("hi"))},
		{"with_attrs", Value{
			Kind:  KindArray,
			Array: []Value{IntVal(1), IntVal(2)},
			Attrs: []Pair{{Key: SimpleStr("ttl"), Val: IntVal(60)}},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := Encode(tc.val)
			if err != nil {
				t.Fatalf("Encode error: %v", err)
			}
			// Decode from 1-byte-at-a-time fragmented reader!
			br := bufio.NewReader(&byteByByteReader{data: wire})
			got, raw, err := ReadValue(br, DefaultMaxBulkLen)
			if err != nil {
				t.Fatalf("ReadValue (byte-by-byte) error: %v (wire=%q)", err, string(wire))
			}
			if len(raw) == 0 {
				t.Fatalf("expected captured raw wire bytes")
			}
			if got.Kind != tc.val.Kind || got.Null != tc.val.Null {
				t.Fatalf("kind/null mismatch: got (%c,%v) want (%c,%v)", got.Kind, got.Null, tc.val.Kind, tc.val.Null)
			}
			if len(got.Attrs) != len(tc.val.Attrs) {
				t.Fatalf("attrs len mismatch: got %d want %d", len(got.Attrs), len(tc.val.Attrs))
			}
			if tc.val.Kind == KindDouble && math.IsNaN(tc.val.Float) {
				if !math.IsNaN(got.Float) {
					t.Fatalf("expected NaN, got %v", got.Float)
				}
			} else if got.Str != tc.val.Str || got.Int != tc.val.Int || got.Bool != tc.val.Bool || got.Big != tc.val.Big || got.VerbFormat != tc.val.VerbFormat {
				t.Fatalf("value mismatch: got %+v want %+v", got, tc.val)
			}
			// Ensure DescribeValue always populates non-empty Fields.
			_, _, _, fields, _ := DescribeValue(got, raw, "")
			if len(fields) == 0 || fields[0].Name == "" {
				t.Fatalf("DescribeValue returned empty fields for %s", tc.name)
			}
		})
	}
}

func TestReadValueBulkCap(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("$2048\r\n" + strings.Repeat("a", 2048) + "\r\n"))
	_, _, err := ReadValue(br, 1024)
	if err == nil {
		t.Fatal("expected bulk length cap error")
	}
}

func TestPipeliningInlineAndFragmentation(t *testing.T) {
	// Coalesced pipeline: inline PING + RESP SET + inline ECHO + RESP GET.
	var buf bytes.Buffer
	buf.WriteString("PING\r\n")
	buf.Write(EncodeCommand("SET", "pipe:key", "val-123"))
	buf.WriteString("ECHO \"hello world\"\r\n")
	buf.Write(EncodeCommand("GET", "pipe:key"))
	buf.WriteString("\r\n") // blank inline ignored

	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = freePort(t)
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Send entire pipeline in a single write.
	if _, err := conn.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(conn)
	r1, _, err := ReadValue(br, DefaultMaxBulkLen)
	if err != nil || r1.Str != "PONG" {
		t.Fatalf("r1: %+v err=%v", r1, err)
	}
	r2, _, err := ReadValue(br, DefaultMaxBulkLen)
	if err != nil || r2.Str != "OK" {
		t.Fatalf("r2: %+v err=%v", r2, err)
	}
	r3, _, err := ReadValue(br, DefaultMaxBulkLen)
	if err != nil || r3.Str != "hello world" {
		t.Fatalf("r3: %+v err=%v", r3, err)
	}
	r4, _, err := ReadValue(br, DefaultMaxBulkLen)
	if err != nil || r4.Str != "val-123" {
		t.Fatalf("r4: %+v err=%v", r4, err)
	}

	// Send a byte-by-byte fragmented RESP command.
	fragCmd := EncodeCommand("ECHO", "frag-ok")
	for _, b := range fragCmd {
		if _, err := conn.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	r5, _, err := ReadValue(br, DefaultMaxBulkLen)
	if err != nil || r5.Str != "frag-ok" {
		t.Fatalf("r5: %+v err=%v", r5, err)
	}

	// Malformed inline quotes and malformed RESP frame should return -ERR and log Fields.
	_, _ = conn.Write([]byte("ECHO \"unterminated\r\n"))
	r6, _, err := ReadValue(br, DefaultMaxBulkLen)
	if err != nil || !r6.IsErrorValue() {
		t.Fatalf("expected error on unbalanced quotes, got %+v err=%v", r6, err)
	}
	_ = conn.Close()
	time.Sleep(50 * time.Millisecond)
	assertAllLogsHaveFields(t, "pipeline/server", sh.snapshot())
}

func TestAuthAndHelloRedaction(t *testing.T) {
	secret := "S3cr3tP@ssw0rd!"
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = freePort(t)
	scfg.RequirePass = secret
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = scfg.Port
	ccfg.RespVersion = 3
	ccfg.Password = secret
	ccfg.ClientName = "auth-tester"
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client start with HELLO AUTH failed: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	if _, err := cli.Exec([]string{"PING"}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Exec([]string{"AUTH", secret}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Exec([]string{"AUTH", "default", secret}); err != nil {
		t.Fatal(err)
	}
	if v, err := cli.Exec([]string{"CONFIG", "GET", "requirepass"}); err != nil {
		t.Fatal(err)
	} else if len(v.KV) != 1 || v.KV[0].Val.Str != RedactedPlaceholder {
		t.Fatalf("expected redacted requirepass in CONFIG GET, got %+v", v)
	}
	_ = cli.Stop()
	time.Sleep(50 * time.Millisecond)

	if leaked, where := containsSecretInLogs(sh.snapshot(), secret); leaked {
		t.Fatalf("server logs leaked secret: %s", where)
	}
	if leaked, where := containsSecretInLogs(ch.snapshot(), secret); leaked {
		t.Fatalf("client logs leaked secret: %s", where)
	}
	assertAllLogsHaveFields(t, "auth/server", sh.snapshot())
	assertAllLogsHaveFields(t, "auth/client", ch.snapshot())
}

func TestAllDataTypesTTLPersistenceAndDBs(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = freePort(t)
	scfg.ActiveExpireIntervalMs = 60
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = scfg.Port
	ccfg.RespVersion = 3
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// Seeded demo keys exist in DB 0.
	if v, err := cli.Exec([]string{"GET", "app:name"}); err != nil || v.Str != "ProtoSim" {
		t.Fatalf("seeded GET failed: %+v err=%v", v, err)
	}

	// String commands + SET NX/XX/EX/PX/GET.
	if v, _ := cli.Exec([]string{"SET", "k1", "v1", "NX"}); v.Str != "OK" {
		t.Fatalf("SET NX: %+v", v)
	}
	if v, _ := cli.Exec([]string{"SET", "k1", "v2", "NX"}); !v.IsNull() {
		t.Fatalf("SET NX existing should be null: %+v", v)
	}
	if v, _ := cli.Exec([]string{"SET", "k1", "v2", "XX", "GET"}); v.Str != "v1" {
		t.Fatalf("SET XX GET: %+v", v)
	}
	if v, _ := cli.Exec([]string{"MSET", "m1", "a", "m2", "b"}); v.Str != "OK" {
		t.Fatalf("MSET: %+v", v)
	}
	if v, _ := cli.Exec([]string{"MGET", "m1", "missing", "m2"}); len(v.Array) != 3 || !v.Array[1].IsNull() {
		t.Fatalf("MGET: %+v", v)
	}
	if v, _ := cli.Exec([]string{"INCR", "cnt"}); v.Int != 1 {
		t.Fatalf("INCR: %+v", v)
	}
	if v, _ := cli.Exec([]string{"INCRBY", "cnt", "9"}); v.Int != 10 {
		t.Fatalf("INCRBY: %+v", v)
	}
	if v, _ := cli.Exec([]string{"DECR", "cnt"}); v.Int != 9 {
		t.Fatalf("DECR: %+v", v)
	}
	if v, _ := cli.Exec([]string{"APPEND", "m1", "bc"}); v.Int != 3 {
		t.Fatalf("APPEND: %+v", v)
	}
	if v, _ := cli.Exec([]string{"STRLEN", "m1"}); v.Int != 3 {
		t.Fatalf("STRLEN: %+v", v)
	}

	// TTL + active expiry!
	if _, err := cli.Exec([]string{"SET", "ephemeral", "temp", "PX", "120"}); err != nil {
		t.Fatal(err)
	}
	if v, _ := cli.Exec([]string{"PTTL", "ephemeral"}); v.Int <= 0 {
		t.Fatalf("expected positive PTTL, got %+v", v)
	}
	time.Sleep(260 * time.Millisecond)
	if v, _ := cli.Exec([]string{"EXISTS", "ephemeral"}); v.Int != 0 {
		t.Fatalf("expected ephemeral key expired, got %+v", v)
	}
	if srv.Store().ExpiredTotal() == 0 {
		t.Fatalf("expected ExpiredTotal > 0")
	}

	// EXPIRE + PERSIST + RENAME + TYPE + KEYS + SCAN.
	_, _ = cli.Exec([]string{"SET", "rk", "hello"})
	if v, _ := cli.Exec([]string{"EXPIRE", "rk", "100"}); v.Int != 1 {
		t.Fatalf("EXPIRE: %+v", v)
	}
	if v, _ := cli.Exec([]string{"TTL", "rk"}); v.Int <= 0 {
		t.Fatalf("TTL: %+v", v)
	}
	if v, _ := cli.Exec([]string{"PERSIST", "rk"}); v.Int != 1 {
		t.Fatalf("PERSIST: %+v", v)
	}
	if v, _ := cli.Exec([]string{"RENAME", "rk", "rk2"}); v.Str != "OK" {
		t.Fatalf("RENAME: %+v", v)
	}
	if v, _ := cli.Exec([]string{"TYPE", "rk2"}); v.Str != "string" {
		t.Fatalf("TYPE: %+v", v)
	}
	if v, _ := cli.Exec([]string{"KEYS", "rk*"}); len(v.Array) != 1 || v.Array[0].Str != "rk2" {
		t.Fatalf("KEYS: %+v", v)
	}
	if v, _ := cli.Exec([]string{"SCAN", "0", "MATCH", "m*", "COUNT", "10"}); len(v.Array) != 2 || len(v.Array[1].Array) != 2 {
		t.Fatalf("SCAN: %+v", v)
	}

	// Hash (RESP3 Map!).
	if v, _ := cli.Exec([]string{"HSET", "h1", "f1", "v1", "f2", "v2"}); v.Int != 2 {
		t.Fatalf("HSET: %+v", v)
	}
	if v, _ := cli.Exec([]string{"HGETALL", "h1"}); v.Kind != KindMap || len(v.KV) != 2 {
		t.Fatalf("HGETALL RESP3 expected Map(2), got %+v", v)
	}
	if v, _ := cli.Exec([]string{"HMGET", "h1", "f1", "missing"}); len(v.Array) != 2 || !v.Array[1].IsNull() {
		t.Fatalf("HMGET: %+v", v)
	}
	if v, _ := cli.Exec([]string{"HEXISTS", "h1", "f1"}); v.Int != 1 {
		t.Fatalf("HEXISTS: %+v", v)
	}
	if v, _ := cli.Exec([]string{"HLEN", "h1"}); v.Int != 2 {
		t.Fatalf("HLEN: %+v", v)
	}
	if v, _ := cli.Exec([]string{"HKEYS", "h1"}); len(v.Array) != 2 {
		t.Fatalf("HKEYS: %+v", v)
	}
	if v, _ := cli.Exec([]string{"HVALS", "h1"}); len(v.Array) != 2 {
		t.Fatalf("HVALS: %+v", v)
	}
	if v, _ := cli.Exec([]string{"HDEL", "h1", "f1"}); v.Int != 1 {
		t.Fatalf("HDEL: %+v", v)
	}

	// List.
	if v, _ := cli.Exec([]string{"RPUSH", "l1", "a", "b"}); v.Int != 2 {
		t.Fatalf("RPUSH: %+v", v)
	}
	if v, _ := cli.Exec([]string{"LPUSH", "l1", "z"}); v.Int != 3 {
		t.Fatalf("LPUSH: %+v", v)
	}
	if v, _ := cli.Exec([]string{"LRANGE", "l1", "0", "-1"}); len(v.Array) != 3 || v.Array[0].Str != "z" {
		t.Fatalf("LRANGE: %+v", v)
	}
	if v, _ := cli.Exec([]string{"LLEN", "l1"}); v.Int != 3 {
		t.Fatalf("LLEN: %+v", v)
	}
	if v, _ := cli.Exec([]string{"LPOP", "l1"}); v.Str != "z" {
		t.Fatalf("LPOP: %+v", v)
	}
	if v, _ := cli.Exec([]string{"RPOP", "l1"}); v.Str != "b" {
		t.Fatalf("RPOP: %+v", v)
	}

	// Set (RESP3 Set!).
	if v, _ := cli.Exec([]string{"SADD", "s1", "x", "y", "x"}); v.Int != 2 {
		t.Fatalf("SADD: %+v", v)
	}
	if v, _ := cli.Exec([]string{"SMEMBERS", "s1"}); v.Kind != KindSet || len(v.Array) != 2 {
		t.Fatalf("SMEMBERS RESP3 expected Set(2), got %+v", v)
	}
	if v, _ := cli.Exec([]string{"SISMEMBER", "s1", "x"}); v.Int != 1 {
		t.Fatalf("SISMEMBER: %+v", v)
	}
	if v, _ := cli.Exec([]string{"SCARD", "s1"}); v.Int != 2 {
		t.Fatalf("SCARD: %+v", v)
	}
	if v, _ := cli.Exec([]string{"SREM", "s1", "x"}); v.Int != 1 {
		t.Fatalf("SREM: %+v", v)
	}

	// ZSet (RESP3 Double for ZSCORE!).
	if v, _ := cli.Exec([]string{"ZADD", "z1", "10.5", "a", "20", "b", "5", "c"}); v.Int != 3 {
		t.Fatalf("ZADD: %+v", v)
	}
	if v, _ := cli.Exec([]string{"ZSCORE", "z1", "a"}); v.Kind != KindDouble || v.Float != 10.5 {
		t.Fatalf("ZSCORE RESP3 expected Double(10.5), got %+v", v)
	}
	if v, _ := cli.Exec([]string{"ZRANGE", "z1", "0", "-1", "REV", "WITHSCORES"}); len(v.Array) != 3 || v.Array[0].Array[0].Str != "b" {
		t.Fatalf("ZRANGE REV WITHSCORES: %+v", v)
	}
	if v, _ := cli.Exec([]string{"ZCARD", "z1"}); v.Int != 3 {
		t.Fatalf("ZCARD: %+v", v)
	}
	if v, _ := cli.Exec([]string{"ZREM", "z1", "c"}); v.Int != 1 {
		t.Fatalf("ZREM: %+v", v)
	}

	// WRONGTYPE check.
	if v, _ := cli.Exec([]string{"GET", "h1"}); !v.IsErrorValue() || !strings.HasPrefix(v.Str, "WRONGTYPE") {
		t.Fatalf("expected WRONGTYPE, got %+v", v)
	}

	// SELECT DB isolation + FLUSHDB / FLUSHALL / INFO / CLIENT / COMMAND.
	if v, _ := cli.Exec([]string{"SELECT", "2"}); v.Str != "OK" {
		t.Fatalf("SELECT: %+v", v)
	}
	if v, _ := cli.Exec([]string{"DBSIZE"}); v.Int != 0 {
		t.Fatalf("expected DB 2 empty, got %+v", v)
	}
	_, _ = cli.Exec([]string{"SET", "db2key", "ok"})
	if v, _ := cli.Exec([]string{"DBSIZE"}); v.Int != 1 {
		t.Fatalf("expected DB 2 size 1, got %+v", v)
	}
	_, _ = cli.Exec([]string{"FLUSHDB"})
	if v, _ := cli.Exec([]string{"DBSIZE"}); v.Int != 0 {
		t.Fatalf("FLUSHDB failed: %+v", v)
	}
	if v, _ := cli.Exec([]string{"INFO", "server"}); !strings.Contains(v.Str, "redis_version:") {
		t.Fatalf("INFO failed: %+v", v)
	}
	if v, _ := cli.Exec([]string{"CLIENT", "GETNAME"}); v.Str != "protosim-client" {
		t.Fatalf("CLIENT GETNAME: %+v", v)
	}
	if v, _ := cli.Exec([]string{"COMMAND", "COUNT"}); v.Int < 40 {
		t.Fatalf("COMMAND COUNT: %+v", v)
	}
	_, _ = cli.Exec([]string{"FLUSHALL"})
	_, _ = cli.Exec([]string{"SELECT", "0"})
	if v, _ := cli.Exec([]string{"DBSIZE"}); v.Int != 0 {
		t.Fatalf("FLUSHALL failed: %+v", v)
	}

	assertAllLogsHaveFields(t, "datatypes/server", sh.snapshot())
	assertAllLogsHaveFields(t, "datatypes/client", ch.snapshot())
}

func TestPubSubRESP2AndRESP3(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = freePort(t)
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	// RESP3 subscriber: receives '>' push AND stays unlocked for GET/SET!
	sub3Host := &testHost{dir: t.TempDir()}
	sub3 := NewClient(sub3Host)
	c3 := DefaultClientConfig()
	c3.Host = "127.0.0.1"
	c3.Port = scfg.Port
	c3.RespVersion = 3
	if err := sub3.Start(c3); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub3.Stop() }()

	if _, err := sub3.Exec([]string{"SUBSCRIBE", "alerts"}); err != nil {
		t.Fatal(err)
	}
	if _, err := sub3.Exec([]string{"PSUBSCRIBE", "sensor.*"}); err != nil {
		t.Fatal(err)
	}
	// RESP3 stays unlocked while subscribed!
	if v, err := sub3.Exec([]string{"SET", "unlocked", "yes"}); err != nil || v.Str != "OK" {
		t.Fatalf("RESP3 should allow SET while subscribed, got %+v err=%v", v, err)
	}

	// RESP2 subscriber: locked mode disallows GET, accepts PING returning array.
	sub2Host := &testHost{dir: t.TempDir()}
	sub2 := NewClient(sub2Host)
	c2 := DefaultClientConfig()
	c2.Host = "127.0.0.1"
	c2.Port = scfg.Port
	c2.RespVersion = 2
	if err := sub2.Start(c2); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub2.Stop() }()

	if _, err := sub2.Exec([]string{"SUBSCRIBE", "alerts"}); err != nil {
		t.Fatal(err)
	}
	if v, err := sub2.Exec([]string{"GET", "unlocked"}); err != nil || !v.IsErrorValue() {
		t.Fatalf("RESP2 subscribed mode must reject GET, got %+v err=%v", v, err)
	}

	// Publisher sends to both exact channel and pattern.
	pubHost := &testHost{dir: t.TempDir()}
	pub := NewClient(pubHost)
	cp := DefaultClientConfig()
	cp.Host = "127.0.0.1"
	cp.Port = scfg.Port
	cp.RespVersion = 3
	if err := pub.Start(cp); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pub.Stop() }()

	if v, err := pub.Exec([]string{"PUBLISH", "alerts", "high-temp"}); err != nil || v.Int != 2 {
		t.Fatalf("expected 2 recipients on alerts, got %+v err=%v", v, err)
	}
	if v, err := pub.Exec([]string{"PUBLISH", "sensor.temp", "42.5"}); err != nil || v.Int != 1 {
		t.Fatalf("expected 1 pattern recipient on sensor.temp, got %+v err=%v", v, err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var gotMsg, gotPMsg bool
	for time.Now().Before(deadline) {
		snap := sub3.SnapshotMap()
		evs := snap["pubsubEvents"].([]PubSubEvent)
		gotMsg, gotPMsg = false, false
		for _, e := range evs {
			if e.Kind == "message" && e.Channel == "alerts" && e.Payload == "high-temp" {
				gotMsg = true
			}
			if e.Kind == "pmessage" && e.Pattern == "sensor.*" && e.Channel == "sensor.temp" && e.Payload == "42.5" {
				gotPMsg = true
			}
		}
		if gotMsg && gotPMsg {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !gotMsg || !gotPMsg {
		t.Fatalf("RESP3 subscriber missed push events: gotMsg=%v gotPMsg=%v", gotMsg, gotPMsg)
	}
	deadline2 := time.Now().Add(2 * time.Second)
	var gotSub2 bool
	for time.Now().Before(deadline2) {
		evs := sub2.SnapshotMap()["pubsubEvents"].([]PubSubEvent)
		for _, e := range evs {
			if e.Kind == "message" && e.Channel == "alerts" && e.Payload == "high-temp" {
				gotSub2 = true
				break
			}
		}
		if gotSub2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !gotSub2 {
		t.Fatalf("RESP2 subscriber missed alerts message")
	}
	if _, err := sub3.Exec([]string{"UNSUBSCRIBE", "alerts"}); err != nil {
		t.Fatal(err)
	}
	assertAllLogsHaveFields(t, "pubsub/sub3", sub3Host.snapshot())
	assertAllLogsHaveFields(t, "pubsub/sub2", sub2Host.snapshot())
	assertAllLogsHaveFields(t, "pubsub/pub", pubHost.snapshot())
	assertAllLogsHaveFields(t, "pubsub/server", sh.snapshot())
}

func TestFaultInjectionAndDisabledOps(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = freePort(t)
	scfg.Governance.DisabledOps = []string{"FLUSHALL"}
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "err-rule", Enabled: true, Op: "GET", Target: "badkey", Action: core.FaultErrorCode, ErrorCode: "-ERR simulated failure", Remaining: 1},
		{ID: "drop-rule", Enabled: true, Op: "ECHO", Target: "dropme", Action: core.FaultDrop, Remaining: 1},
		{ID: "disc-rule", Enabled: true, Op: "ECHO", Target: "killme", Action: core.FaultDisconnect, Remaining: 1},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", scfg.Port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	// Disabled op.
	_, _ = conn.Write(EncodeCommand("FLUSHALL"))
	v, _, err := ReadValue(br, DefaultMaxBulkLen)
	if err != nil || !v.IsErrorValue() || !strings.Contains(v.Str, "disabled") {
		t.Fatalf("expected disabled error, got %+v err=%v", v, err)
	}

	// error_code fault.
	_, _ = conn.Write(EncodeCommand("GET", "badkey"))
	v, _, err = ReadValue(br, DefaultMaxBulkLen)
	if err != nil || !v.IsErrorValue() || !strings.Contains(v.Str, "simulated failure") {
		t.Fatalf("expected injected error, got %+v err=%v", v, err)
	}

	// drop fault -> short read timeout.
	_, _ = conn.Write(EncodeCommand("ECHO", "dropme"))
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	_, _, err = ReadValue(br, DefaultMaxBulkLen)
	if err == nil {
		t.Fatal("expected timeout on drop fault")
	}
	_ = conn.SetReadDeadline(time.Time{})

	// disconnect fault -> EOF.
	_, _ = conn.Write(EncodeCommand("ECHO", "killme"))
	_, _, err = ReadValue(br, DefaultMaxBulkLen)
	if err == nil {
		t.Fatal("expected EOF on disconnect fault")
	}
	assertAllLogsHaveFields(t, "fault/server", sh.snapshot())
}

func TestStopPromptlyIdleDisconnectAndReconnect(t *testing.T) {
	port := freePort(t)
	srvDir := t.TempDir()
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("redis plugin not registered")
	}
	sh1 := &testHost{dir: srvDir}
	srv1, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	if err := srv1.Start(sraw); err != nil {
		t.Fatal(err)
	}

	ch := &testHost{dir: t.TempDir()}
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
	defer func() { _ = cli.Stop() }()

	time.Sleep(120 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1 Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srv1 Stop() HUNG (>2s) with idle client connected!")
	}

	// Verify server lifecycle SYS logs.
	slogs := sh1.snapshot()
	for _, ev := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSys(slogs, ev) {
			t.Errorf("server missing SYS %s log", ev)
		}
	}

	// Client must detect idle disconnect immediately.
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSys(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !hasSys(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did not emit DISCONNECT while idle: %+v", ch.snapshot())
	}

	// Restart server -> client auto-reconnects.
	sh2 := &testHost{dir: srvDir}
	srv2, _ := f.New(core.RoleServer, sh2)
	if err := srv2.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(4 * time.Second)
	reconnected := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && l.FC == "RECONNECT" && !l.IsError {
				reconnected = true
				break
			}
		}
		if reconnected {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !reconnected {
		t.Fatalf("client did not auto-reconnect: %+v", ch.snapshot())
	}

	// Manual reconnect invoke check.
	if _, err := cli.Invoke("reconnect", nil); err != nil {
		t.Fatalf("manual reconnect failed: %v", err)
	}
	assertAllLogsHaveFields(t, "lifecycle/server", sh1.snapshot())
	assertAllLogsHaveFields(t, "lifecycle/client", ch.snapshot())
}

func TestBilingualMessages(t *testing.T) {
	orig := core.GetLanguage()
	defer core.SetLanguage(orig)

	core.SetLanguage(core.LangZhCN)
	sumZh, _, _, fieldsZh, _ := DescribeCommand([]string{"AUTH", "mysecret"}, false, nil)
	if !strings.Contains(fieldsZh[len(fieldsZh)-1].Value, "脱敏") || strings.Contains(sumZh, "mysecret") {
		t.Fatalf("zh-CN auth description mismatch: sum=%q fields=%+v", sumZh, fieldsZh)
	}

	core.SetLanguage(core.LangEnUS)
	sumEn, _, _, fieldsEn, _ := DescribeCommand([]string{"AUTH", "mysecret"}, false, nil)
	if !strings.Contains(strings.ToLower(fieldsEn[len(fieldsEn)-1].Value), "redacted") || strings.Contains(sumEn, "mysecret") {
		t.Fatalf("en-US auth description mismatch: sum=%q fields=%+v", sumEn, fieldsEn)
	}
}
