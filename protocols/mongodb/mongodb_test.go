package mongodb

import (
	"bytes"
	"encoding/json"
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

func (h *testHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *testHost) Emit(string, any)     {}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := make([]core.FrameLog, len(h.logs))
	copy(cp, h.logs)
	return cp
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
				t.Errorf("%s log[%d] field[%d] has empty Name", label, i, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func startPair(t *testing.T, port int, srvCfgMod func(*ServerConfig), cliCfgMod func(*ClientConfig)) (*Server, *Client, *testHost, *testHost) {
	t.Helper()
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.Host = "127.0.0.1"
	sc.Port = port
	if srvCfgMod != nil {
		srvCfgMod(&sc)
	}
	if err := srv.Start(sc); err != nil {
		t.Fatalf("server Start: %v", err)
	}
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.ReconnectIntervalMs = 500
	if cliCfgMod != nil {
		cliCfgMod(&cc)
	}
	if err := cli.Start(cc); err != nil {
		_ = srv.Stop()
		t.Fatalf("client Start: %v", err)
	}
	return srv, cli, sh, ch
}

func TestBSONRoundTripAndValidation(t *testing.T) {
	oid := mustOID("670102030405060708090a0b")
	dec, _ := ParseDecimal128Hex("0102030405060708090a0b0c0d0e0f10")
	doc := Doc{
		{Key: "dbl", Value: float64(3.1415926535)},
		{Key: "str", Value: "hello 世界"},
		{Key: "doc", Value: Doc{{Key: "nested", Value: int32(42)}}},
		{Key: "arr", Value: []any{"a", int32(1), true}},
		{Key: "bin", Value: Binary{Subtype: BinarySubtypeUUID, Data: []byte{1, 2, 3, 4}}},
		{Key: "oid", Value: oid},
		{Key: "boolT", Value: true},
		{Key: "boolF", Value: false},
		{Key: "dt", Value: DateTime(1735689600123)},
		{Key: "nil", Value: nil},
		{Key: "re", Value: Regex{Pattern: "^dev-", Options: "im"}},
		{Key: "i32", Value: int32(-123456)},
		{Key: "ts", Value: Timestamp{T: 1700000000, I: 7}},
		{Key: "i64", Value: int64(9876543210123)},
		{Key: "dec", Value: dec},
		{Key: "min", Value: MinKey{}},
		{Key: "max", Value: MaxKey{}},
	}

	raw, err := EncodeDoc(doc)
	if err != nil {
		t.Fatalf("EncodeDoc: %v", err)
	}
	got, err := DecodeDoc(raw)
	if err != nil {
		t.Fatalf("DecodeDoc: %v", err)
	}
	if len(got) != len(doc) {
		t.Fatalf("elem count mismatch: got %d want %d", len(got), len(doc))
	}
	if d, _ := got.Get("dbl"); math.Abs(d.(float64)-3.1415926535) > 1e-12 {
		t.Fatalf("double mismatch: %v", d)
	}
	if s, _ := got.GetString("str"); s != "hello 世界" {
		t.Fatalf("string mismatch: %q", s)
	}
	if sub, _ := got.GetDoc("doc"); sub == nil || sub[0].Value != int32(42) {
		t.Fatalf("nested doc mismatch: %+v", sub)
	}
	if arr, _ := got.GetArray("arr"); len(arr) != 3 || arr[0] != "a" || arr[1] != int32(1) || arr[2] != true {
		t.Fatalf("array mismatch: %+v", arr)
	}
	if b, _ := got.Get("bin"); b.(Binary).Subtype != BinarySubtypeUUID || !bytes.Equal(b.(Binary).Data, []byte{1, 2, 3, 4}) {
		t.Fatalf("binary mismatch: %+v", b)
	}
	if o, _ := got.Get("oid"); o.(ObjectID) != oid {
		t.Fatalf("oid mismatch: %v", o)
	}
	if bt, _ := got.GetBool("boolT"); !bt {
		t.Fatalf("boolT mismatch")
	}
	if bf, _ := got.GetBool("boolF"); bf {
		t.Fatalf("boolF mismatch")
	}
	if dt, _ := got.Get("dt"); dt.(DateTime) != DateTime(1735689600123) {
		t.Fatalf("datetime mismatch: %v", dt)
	}
	if nv, ok := got.Get("nil"); !ok || nv != nil {
		t.Fatalf("null mismatch: %v %v", nv, ok)
	}
	if re, _ := got.Get("re"); re.(Regex) != (Regex{Pattern: "^dev-", Options: "im"}) {
		t.Fatalf("regex mismatch: %+v", re)
	}
	if i32, _ := got.Get("i32"); i32.(int32) != int32(-123456) {
		t.Fatalf("int32 mismatch: %v", i32)
	}
	if ts, _ := got.Get("ts"); ts.(Timestamp) != (Timestamp{T: 1700000000, I: 7}) {
		t.Fatalf("timestamp mismatch: %+v", ts)
	}
	if i64, _ := got.Get("i64"); i64.(int64) != int64(9876543210123) {
		t.Fatalf("int64 mismatch: %v", i64)
	}
	if dc, _ := got.Get("dec"); dc.(Decimal128) != dec {
		t.Fatalf("decimal128 mismatch: %v", dc)
	}
	if _, ok := got.Get("min"); !ok {
		t.Fatalf("minKey missing")
	}
	if _, ok := got.Get("max"); !ok {
		t.Fatalf("maxKey missing")
	}

	// Ensure JSON view map contains ZERO raw []byte values.
	jm := DocToJSONMap(got, true)
	jb, err := json.Marshal(jm)
	if err != nil {
		t.Fatalf("json marshal failed: %v", err)
	}
	if !strings.Contains(string(jb), `"$oid":"670102030405060708090a0b"`) {
		t.Fatalf("expected extended $oid in JSON: %s", string(jb))
	}

	// Ordered JSON parsing preserves command key ordering.
	parsed, err := ParseOrderedJSONDoc(`{"find":"devices","filter":{"_id":{"$oid":"670000000000000000000001"}},"limit":2}`)
	if err != nil {
		t.Fatalf("ParseOrderedJSONDoc: %v", err)
	}
	if parsed[0].Key != "find" || parsed[1].Key != "filter" || parsed[2].Key != "limit" {
		t.Fatalf("key order lost: %+v", parsed)
	}
	flt, _ := parsed.GetDoc("filter")
	if idv, _ := flt.Get("_id"); idv.(ObjectID).Hex() != "670000000000000000000001" {
		t.Fatalf("$oid coercion failed: %T %+v", idv, idv)
	}

	// Invalid BSON guards
	invalidCases := [][]byte{
		{},
		{4, 0, 0, 0},
		{4, 0, 0, 0, 0},                         // docLen < 5
		{10, 0, 0, 0, 0},                        // docLen > len
		{5, 0, 0, 0, 1},                         // missing NUL
		{8, 0, 0, 0, 0x02, 'a', 'b', 0},         // missing cstring NUL
		{10, 0, 0, 0, 0x99, 'a', 0, 0, 0, 0},    // unknown type
		{12, 0, 0, 0, 0x08, 'b', 0, 2, 0, 0, 0, 0}, // invalid bool byte
	}
	for i, bad := range invalidCases {
		if _, err := DecodeDoc(bad); err == nil {
			t.Errorf("invalidCases[%d] expected error for %x", i, bad)
		}
	}

	// Nesting depth guard > 100
	deep := Doc{{Key: "leaf", Value: int32(1)}}
	for i := 0; i < MaxBSONNesting+2; i++ {
		deep = Doc{{Key: "n", Value: deep}}
	}
	if _, err := EncodeDoc(deep); err == nil {
		t.Fatalf("expected nesting depth error on encode")
	}
}

func TestOpMsgKind0Kind1AndCRC32C(t *testing.T) {
	sections := []OpMsgSection{
		{
			Kind: SectionKindBody,
			Body: Doc{{Key: "insert", Value: "devices"}, {Key: "$db", Value: "demo"}},
		},
		{
			Kind:  SectionKindDocSeq,
			SeqID: "documents",
			Docs: []Doc{
				{{Key: "code", Value: "X-1"}, {Key: "val", Value: int32(1)}},
				{{Key: "code", Value: "X-2"}, {Key: "val", Value: int32(2)}},
			},
		},
	}
	msg, err := EncodeOpMsg(7, 0, 0, sections, true)
	if err != nil {
		t.Fatalf("EncodeOpMsg: %v", err)
	}
	dec, err := DecodeOpMsg(msg)
	if err != nil {
		t.Fatalf("DecodeOpMsg: %v", err)
	}
	if !dec.HasChecksum || !dec.ChecksumValid {
		t.Fatalf("expected valid CRC-32C checksum: has=%v valid=%v", dec.HasChecksum, dec.ChecksumValid)
	}
	if dec.CommandName() != "insert" {
		t.Fatalf("cmd mismatch: %q", dec.CommandName())
	}
	eff := dec.EffectiveCommandDoc()
	arr, ok := eff.GetArray("documents")
	if !ok || len(arr) != 2 {
		t.Fatalf("expected 2 merged documents, got %+v", arr)
	}

	// Corrupt last byte (checksum) -> ChecksumValid must be false
	corruptRaw := append([]byte(nil), msg.Raw...)
	corruptRaw[len(corruptRaw)-1] ^= 0xFF
	corruptMsg := &WireMessage{Header: msg.Header, Body: corruptRaw[MsgHeaderLen:], Raw: corruptRaw}
	decBad, err := DecodeOpMsg(corruptMsg)
	if err != nil {
		t.Fatalf("DecodeOpMsg corrupt should report flag not panic: %v", err)
	}
	if decBad.ChecksumValid {
		t.Fatalf("expected ChecksumValid=false for corrupted CRC-32C")
	}

	// Verify exact hex preset used by MongodbClient.vue decodes cleanly to ping
	presetHex := "33 00 00 00 01 00 00 00 00 00 00 00 DD 07 00 00 00 00 00 00 00 1E 00 00 00 10 70 69 6E 67 00 01 00 00 00 02 24 64 62 00 06 00 00 00 61 64 6D 69 6E 00 00"
	pb, err := core.ParseHexString(presetHex)
	if err != nil {
		t.Fatalf("parse preset hex: %v", err)
	}
	pm, err := ReadMessage(bytes.NewReader(pb))
	if err != nil {
		t.Fatalf("ReadMessage preset: %v", err)
	}
	po, err := DecodeOpMsg(pm)
	if err != nil || po.CommandName() != "ping" {
		t.Fatalf("preset OP_MSG ping failed: %v %q", err, po.CommandName())
	}
}

func TestOpQueryOpReplyRoundTrip(t *testing.T) {
	qMsg, err := EncodeOpQuery(11, QueryFlagSlaveOk, "admin.$cmd", 0, -1, Doc{{Key: "isMaster", Value: int32(1)}, {Key: "helloOk", Value: true}}, nil)
	if err != nil {
		t.Fatalf("EncodeOpQuery: %v", err)
	}
	q, err := DecodeOpQuery(qMsg)
	if err != nil {
		t.Fatalf("DecodeOpQuery: %v", err)
	}
	if q.FullCollectionName != "admin.$cmd" || q.NumberToReturn != -1 {
		t.Fatalf("unexpected query: %+v", q)
	}
	rMsg, err := EncodeOpReply(12, 11, ReplyFlagAwaitCapable, 0, 0, []Doc{{{Key: "ismaster", Value: true}, {Key: "ok", Value: float64(1)}}})
	if err != nil {
		t.Fatalf("EncodeOpReply: %v", err)
	}
	r, err := DecodeOpReply(rMsg)
	if err != nil {
		t.Fatalf("DecodeOpReply: %v", err)
	}
	if r.Header.ResponseTo != 11 || r.NumberReturned != 1 {
		t.Fatalf("unexpected reply: %+v", r)
	}
}

func TestTCPCoalescingAndByteFragmentation(t *testing.T) {
	m1, err := EncodeOpMsg(1, 0, 0, []OpMsgSection{{Kind: SectionKindBody, Body: Doc{{Key: "ping", Value: int32(1)}, {Key: "$db", Value: "admin"}}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := EncodeOpMsg(2, 0, 0, []OpMsgSection{{Kind: SectionKindBody, Body: Doc{{Key: "buildInfo", Value: int32(1)}, {Key: "$db", Value: "admin"}}}}, true)
	if err != nil {
		t.Fatal(err)
	}
	combined := append(append([]byte(nil), m1.Raw...), m2.Raw...)

	// 1. Coalescing: single buffer containing 2 back-to-back messages
	rd := bytes.NewReader(combined)
	g1, err := ReadMessage(rd)
	if err != nil || g1.Header.RequestID != 1 {
		t.Fatalf("coalesced msg1 failed: %v %+v", err, g1)
	}
	g2, err := ReadMessage(rd)
	if err != nil || g2.Header.RequestID != 2 {
		t.Fatalf("coalesced msg2 failed: %v %+v", err, g2)
	}

	// 2. Byte-by-byte fragmentation over net.Pipe
	pr, pw := io.Pipe()
	go func() {
		for _, b := range combined {
			_, _ = pw.Write([]byte{b})
		}
		_ = pw.Close()
	}()
	f1, err := ReadMessage(pr)
	if err != nil || f1.Header.RequestID != 1 || !bytes.Equal(f1.Raw, m1.Raw) {
		t.Fatalf("fragmented msg1 failed: %v", err)
	}
	f2, err := ReadMessage(pr)
	if err != nil || f2.Header.RequestID != 2 || !bytes.Equal(f2.Raw, m2.Raw) {
		t.Fatalf("fragmented msg2 failed: %v", err)
	}
	_ = pr.Close()
}

func TestEndToEndCRUDCursorAndLegacyIsMaster(t *testing.T) {
	port := freePort(t)
	srv, cli, sh, ch := startPair(t, port, nil, func(cc *ClientConfig) {
		cc.UseLegacyIsMaster = true // exercise OP_QUERY isMaster -> OP_REPLY on handshake too
		cc.UseChecksum = true
	})
	defer func() {
		_ = cli.Stop()
		_ = srv.Stop()
	}()

	// Legacy OP_QUERY isMaster explicitly
	im, err := cli.RunLegacyIsMaster()
	if err != nil || !im.OK || im.OpCode != "OP_REPLY" {
		t.Fatalf("legacy isMaster failed: %v %+v", err, im)
	}

	// hello / ping / buildInfo / listDatabases / listCollections
	for _, tc := range []struct{ db, cmd string }{
		{"admin", `{"hello":1}`},
		{"admin", `{"ping":1}`},
		{"admin", `{"buildInfo":1}`},
		{"admin", `{"listDatabases":1}`},
		{"demo", `{"listCollections":1}`},
	} {
		res, rerr := cli.RunCommandJSON(tc.db, tc.cmd, false, true)
		if rerr != nil || !res.OK || !res.ChecksumValid {
			t.Fatalf("cmd %s failed: err=%v ok=%v crc=%v msg=%s", tc.cmd, rerr, res.OK, res.ChecksumValid, res.Error)
		}
	}

	// create collection
	res, err := cli.RunCommandJSON("demo", `{"create":"sensors"}`, false, true)
	if err != nil || !res.OK {
		t.Fatalf("create failed: %v %s", err, res.Error)
	}

	// insert using OP_MSG Kind 1 Document Sequence!
	res, err = cli.RunCommandJSON("demo", `{
		"insert":"sensors",
		"documents":[
			{"_id":"S1","name":"Sensor 1","temp":20,"group":"A"},
			{"_id":"S2","name":"Sensor 2","temp":30,"group":"A"},
			{"_id":"S3","name":"Sensor 3","temp":40,"group":"B"},
			{"_id":"S4","name":"Sensor 4","temp":50,"group":"B"}
		]
	}`, true, true)
	if err != nil || !res.OK || res.Result["n"] != int32(4) {
		t.Fatalf("insert docSeq failed: err=%v ok=%v res=%+v", err, res.OK, res.Result)
	}

	// duplicate _id returns writeErrors with code 11000
	dupRes, err := cli.RunCommandJSON("demo", `{"insert":"sensors","documents":[{"_id":"S1","name":"Dup"}]}`, false, true)
	if err != nil || !strings.Contains(dupRes.ResultJSON, "11000") {
		t.Fatalf("expected 11000 duplicate key error: err=%v json=%s", err, dupRes.ResultJSON)
	}

	// moreToCome fire-and-forget insert
	if err := cli.SendMoreToCome("demo", Doc{
		{Key: "insert", Value: "sensors"},
		{Key: "documents", Value: []any{Doc{{Key: "_id", Value: "S5"}, {Key: "name", Value: "Sensor 5"}, {Key: "temp", Value: int32(60)}, {Key: "group", Value: "B"}}}},
	}, true); err != nil {
		t.Fatalf("moreToCome failed: %v", err)
	}
	time.Sleep(80 * time.Millisecond)

	// count
	cntRes, err := cli.RunCommandJSON("demo", `{"count":"sensors"}`, false, true)
	if err != nil || !cntRes.OK || cntRes.Result["n"] != int32(5) {
		t.Fatalf("count mismatch: err=%v res=%+v", err, cntRes.Result)
	}

	// find with $gt/$lte/$in/$ne + sort + batchSize=2 + cursor getMore
	findRes, err := cli.RunCommandJSON("demo", `{
		"find":"sensors",
		"filter":{"temp":{"$gte":20,"$lte":60},"group":{"$in":["A","B"]},"name":{"$ne":"none"}},
		"sort":{"temp":-1},
		"projection":{"name":1,"temp":1,"_id":1},
		"batchSize":2
	}`, false, true)
	if err != nil || !findRes.OK || findRes.CursorID <= 0 {
		t.Fatalf("find with cursor failed: err=%v ok=%v cid=%d json=%s", err, findRes.OK, findRes.CursorID, findRes.ResultJSON)
	}
	cur := findRes.Result["cursor"].(map[string]any)
	fb := cur["firstBatch"].([]any)
	if len(fb) != 2 || fb[0].(map[string]any)["temp"] != int32(60) {
		t.Fatalf("unexpected firstBatch: %+v", fb)
	}

	gm1, err := cli.RunCommandJSON("demo", `{"getMore":`+jsonInt64(findRes.CursorID)+`,"collection":"sensors","batchSize":2}`, false, true)
	if err != nil || !gm1.OK || gm1.CursorID <= 0 {
		t.Fatalf("getMore 1 failed: err=%v cid=%d json=%s", err, gm1.CursorID, gm1.ResultJSON)
	}
	gm2, err := cli.RunCommandJSON("demo", `{"getMore":`+jsonInt64(findRes.CursorID)+`,"collection":"sensors","batchSize":2}`, false, true)
	if err != nil || !gm2.OK || gm2.CursorID != 0 {
		t.Fatalf("getMore 2 should exhaust cursor: err=%v cid=%d json=%s", err, gm2.CursorID, gm2.ResultJSON)
	}

	// killCursors test on a fresh cursor
	f2, _ := cli.RunCommandJSON("demo", `{"find":"sensors","batchSize":1}`, false, true)
	if f2.CursorID <= 0 {
		t.Fatalf("expected live cursor for killCursors")
	}
	kc, err := cli.RunCommandJSON("demo", `{"killCursors":"sensors","cursors":[`+jsonInt64(f2.CursorID)+`]}`, false, true)
	if err != nil || !kc.OK || !strings.Contains(kc.ResultJSON, jsonInt64(f2.CursorID)) {
		t.Fatalf("killCursors failed: err=%v json=%s", err, kc.ResultJSON)
	}

	// update with $set, $inc, $unset, multi:true using docSeq
	upd, err := cli.RunCommandJSON("demo", `{
		"update":"sensors",
		"updates":[
			{"q":{"group":"A"},"u":{"$set":{"status":"active"},"$inc":{"temp":5},"$unset":{"name":""}},"multi":true}
		]
	}`, true, true)
	if err != nil || !upd.OK || upd.Result["nModified"] != int32(2) {
		t.Fatalf("update failed: err=%v res=%+v", err, upd.Result)
	}
	chk, _ := cli.RunCommandJSON("demo", `{"find":"sensors","filter":{"_id":"S1"}}`, false, true)
	if !strings.Contains(chk.ResultJSON, `"temp": 25`) || !strings.Contains(chk.ResultJSON, `"active"`) {
		t.Fatalf("update effect missing: %s", chk.ResultJSON)
	}

	// delete limit:1 then limit:0
	d1, err := cli.RunCommandJSON("demo", `{"delete":"sensors","deletes":[{"q":{"group":"B"},"limit":1}]}`, true, true)
	if err != nil || !d1.OK || d1.Result["n"] != int32(1) {
		t.Fatalf("delete limit=1 failed: err=%v res=%+v", err, d1.Result)
	}
	d2, err := cli.RunCommandJSON("demo", `{"delete":"sensors","deletes":[{"q":{},"limit":0}]}`, false, true)
	if err != nil || !d2.OK || d2.Result["n"] != int32(4) {
		t.Fatalf("delete all failed: err=%v res=%+v", err, d2.Result)
	}

	// drop collection
	dr, err := cli.RunCommandJSON("demo", `{"drop":"sensors"}`, false, true)
	if err != nil || !dr.OK {
		t.Fatalf("drop failed: %v %s", err, dr.Error)
	}

	// Audit ALL TX/RX logs have non-empty Fields
	assertAllTXRXFields(t, "mongodb-server", sh.snapshot())
	assertAllTXRXFields(t, "mongodb-client", ch.snapshot())
}

func jsonInt64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestFaultInjectionAndDisabledOps(t *testing.T) {
	port := freePort(t)
	srv, cli, _, _ := startPair(t, port, func(sc *ServerConfig) {
		sc.Governance.DisabledOps = []string{"dropDatabase"}
		sc.Governance.FaultRules = []core.FaultRule{
			{ID: "err-rule", Enabled: true, Op: "ping", Target: "", Action: core.FaultErrorCode, ErrorCode: "13", Remaining: 1},
			{ID: "crc-rule", Enabled: true, Op: "buildInfo", Target: "", Action: core.FaultCorruptChecksum, Remaining: 1},
			{ID: "delay-rule", Enabled: true, Op: "whatsmyuri", Target: "", Action: core.FaultDelay, DelayMs: 120, Remaining: 1},
		}
	}, func(cc *ClientConfig) {
		cc.UseChecksum = true
		cc.RequestTimeoutMs = 1500
	})
	defer func() {
		_ = cli.Stop()
		_ = srv.Stop()
	}()

	// disabled op
	dis, err := cli.RunCommandJSON("demo", `{"dropDatabase":1}`, false, true)
	if err != nil || dis.OK || !strings.Contains(dis.Error, "20") {
		t.Fatalf("expected disabled op error 20: err=%v ok=%v msg=%s", err, dis.OK, dis.Error)
	}

	// error_code fault
	er, err := cli.RunCommandJSON("admin", `{"ping":1}`, false, true)
	if err != nil || er.OK || !strings.Contains(er.Error, "13") {
		t.Fatalf("expected injected error 13: err=%v ok=%v msg=%s", err, er.OK, er.Error)
	}

	// corrupt_checksum fault
	cr, err := cli.RunCommandJSON("admin", `{"buildInfo":1}`, false, true)
	if err != nil || cr.ChecksumValid {
		t.Fatalf("expected invalid CRC-32C after corrupt_checksum fault: err=%v valid=%v", err, cr.ChecksumValid)
	}

	// delay fault
	dl, err := cli.RunCommandJSON("admin", `{"whatsmyuri":1}`, false, true)
	if err != nil || !dl.OK || dl.DurationMs < 90 {
		t.Fatalf("expected delayed success >=90ms: err=%v ok=%v dur=%dms", err, dl.OK, dl.DurationMs)
	}

	// drop fault -> client timeout
	srv.ApplyGovernance(core.GovernanceConfig{
		FaultRules: []core.FaultRule{
			{ID: "drop-rule", Enabled: true, Op: "ping", Action: core.FaultDrop, Remaining: 1},
		},
	})
	cfg := cli.GetConfig()
	cfg.RequestTimeoutMs = 500
	cli.mu.Lock()
	cli.cfg = cfg
	cli.mu.Unlock()
	if _, err := cli.RunCommandJSON("admin", `{"ping":1}`, false, true); err == nil {
		t.Fatalf("expected timeout on drop fault")
	}
}

func TestStopPromptlyAndIdleDisconnectReconnect(t *testing.T) {
	port := freePort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.Host = "127.0.0.1"
	sc.Port = port
	if err := srv.Start(sc); err != nil {
		t.Fatalf("srv1 Start: %v", err)
	}

	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.AutoReconnect = true
	cc.ReconnectIntervalMs = 500
	if err := cli.Start(cc); err != nil {
		_ = srv.Stop()
		t.Fatalf("cli Start: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// Client stays completely idle; stop server and verify Stop() completes < 2s.
	done := make(chan error, 1)
	go func() { done <- srv.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1 Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("srv1 Stop() HUNG (>2s) while client connected!")
	}

	// Verify idle DISCONNECT SYS log appears promptly.
	waitCond(t, 2*time.Second, "client DISCONNECT log", func() bool {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				return true
			}
		}
		return false
	})

	// Restart server on same port and verify automatic RECONNECT SYS log appears.
	srv2 := NewServer(&testHost{dir: t.TempDir()})
	if err := srv2.Start(sc); err != nil {
		t.Fatalf("srv2 Start: %v", err)
	}
	defer func() { _ = srv2.Stop() }()

	waitCond(t, 4*time.Second, "client RECONNECT OK log", func() bool {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
				return true
			}
		}
		return false
	})
}

func waitCond(t *testing.T, timeout time.Duration, label string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", label)
}
