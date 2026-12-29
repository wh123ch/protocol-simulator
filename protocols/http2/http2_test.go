package http2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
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
func (h *testHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *testHost) snapshot() []core.FrameLog {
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

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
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
			if f.Name == "" {
				t.Errorf("%s log[%d] %s fc=%q field[%d] has empty Name", label, i, l.Direction, l.FC, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected TX>0 and RX>0, got TX=%d RX=%d", label, tx, rx)
	}
	t.Logf("%s fields audit OK: TX=%d RX=%d", label, tx, rx)
}

func hasSys(logs []core.FrameLog, fc string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.EqualFold(l.FC, fc) {
			return true
		}
	}
	return false
}

// --- 1. HPACK unit tests (RFC 7541 Appendix A, B, C) ---

func TestHPACKHuffmanKraftAndVectors(t *testing.T) {
	// Verify Kraft sum == 1.0 exactly (mathematically confirms zero bit-length typos in all 257 codes).
	sum := 0.0
	for i := 0; i <= 256; i++ {
		sum += math.Pow(2, -float64(huffmanCodeLen[i]))
	}
	if math.Abs(sum-1.0) > 1e-12 {
		t.Fatalf("Huffman Kraft sum mismatch: got %.15f, want 1.0", sum)
	}

	// Verify roundtrip across all 256 byte values.
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	enc := HuffmanEncode(all)
	dec, err := HuffmanDecode(enc)
	if err != nil {
		t.Fatalf("HuffmanDecode(all bytes) failed: %v", err)
	}
	if !bytes.Equal(dec, all) {
		t.Fatalf("Huffman roundtrip mismatch")
	}

	// Strict padding error checks (RFC 7541 §5.2).
	if _, err := HuffmanDecode([]byte{0x00}); err == nil { // '0'(5) + '000'(3) -> bad non-1 padding
		t.Fatalf("expected non-EOS padding error")
	}
	if _, err := HuffmanDecode([]byte{0xFF, 0xFF, 0xFF, 0xFC}); err == nil { // contains EOS (30 ones)
		t.Fatalf("expected EOS symbol error")
	}
}

func TestHPACKRFC7541AppendixC(t *testing.T) {
	// C.1 Integer examples.
	if b := EncodeHPACKInt(nil, 0x00, 5, 10); !bytes.Equal(b, []byte{0x0A}) {
		t.Fatalf("C.1.1 got %x", b)
	}
	if b := EncodeHPACKInt(nil, 0x00, 5, 1337); !bytes.Equal(b, []byte{0x1F, 0x9A, 0x0A}) {
		t.Fatalf("C.1.2 got %x", b)
	}
	if b := EncodeHPACKInt(nil, 0x00, 8, 42); !bytes.Equal(b, []byte{0x2A}) {
		t.Fatalf("C.1.3 got %x", b)
	}
	v, used, err := DecodeHPACKInt([]byte{0x1F, 0x9A, 0x0A}, 5)
	if err != nil || v != 1337 || used != 3 {
		t.Fatalf("DecodeHPACKInt(1337) got v=%d used=%d err=%v", v, used, err)
	}

	// C.3 Requests without Huffman (dynamic table progression).
	dec := NewHPACKDecoder(4096, 65536)
	r1 := mustHex(t, "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d")
	h1, err := dec.Decode(r1)
	if err != nil || len(h1) != 4 || h1[3].Name != ":authority" || h1[3].Value != "www.example.com" || dec.DynamicTableSize() != 57 {
		t.Fatalf("C.3.1 failed: h=%+v size=%d err=%v", h1, dec.DynamicTableSize(), err)
	}
	r2 := mustHex(t, "8286 84be 5808 6e6f 2d63 6163 6865")
	h2, err := dec.Decode(r2)
	if err != nil || len(h2) != 5 || h2[4].Value != "no-cache" || dec.DynamicTableSize() != 110 {
		t.Fatalf("C.3.2 failed: h=%+v size=%d err=%v", h2, dec.DynamicTableSize(), err)
	}
	r3 := mustHex(t, "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65")
	h3, err := dec.Decode(r3)
	if err != nil || len(h3) != 5 || h3[4].Name != "custom-key" || h3[4].Value != "custom-value" || dec.DynamicTableSize() != 164 {
		t.Fatalf("C.3.3 failed: h=%+v size=%d err=%v", h3, dec.DynamicTableSize(), err)
	}

	// C.4 Requests with Huffman.
	decH := NewHPACKDecoder(4096, 65536)
	rh1 := mustHex(t, "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff")
	hh1, err := decH.Decode(rh1)
	if err != nil || hh1[3].Value != "www.example.com" {
		t.Fatalf("C.4.1 failed: h=%+v err=%v", hh1, err)
	}
	rh2 := mustHex(t, "8286 84be 5886 a8eb 1064 9cbf")
	hh2, err := decH.Decode(rh2)
	if err != nil || hh2[4].Value != "no-cache" {
		t.Fatalf("C.4.2 failed: h=%+v err=%v", hh2, err)
	}
	rh3 := mustHex(t, "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf")
	hh3, err := decH.Decode(rh3)
	if err != nil || hh3[4].Name != "custom-key" || hh3[4].Value != "custom-value" {
		t.Fatalf("C.4.3 failed: h=%+v err=%v", hh3, err)
	}

	// C.6 Response eviction with Huffman & maxTableSize=256.
	decR := NewHPACKDecoder(256, 65536)
	resp1 := mustHex(t, "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3")
	rs1, err := decR.Decode(resp1)
	if err != nil || rs1[0].Value != "302" || decR.DynamicTableSize() != 222 {
		t.Fatalf("C.6.1 failed: rs=%+v size=%d err=%v", rs1, decR.DynamicTableSize(), err)
	}
	resp2 := mustHex(t, "4883 640e ffc1 c0bf")
	rs2, err := decR.Decode(resp2)
	if err != nil || rs2[0].Value != "307" || decR.DynamicTableSize() != 222 {
		t.Fatalf("C.6.2 failed: rs=%+v size=%d err=%v", rs2, decR.DynamicTableSize(), err)
	}
	resp3 := mustHex(t, "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07")
	rs3, err := decR.Decode(resp3)
	if err != nil || rs3[0].Value != "200" || rs3[5].Name != "set-cookie" || decR.DynamicTableSize() != 215 {
		t.Fatalf("C.6.3 failed: rs=%+v size=%d err=%v", rs3, decR.DynamicTableSize(), err)
	}

	// Encoder/Decoder roundtrip with sensitive never-indexed header & size update.
	enc2 := NewHPACKEncoder(4096, true)
	dec2 := NewHPACKDecoder(4096, 65536)
	hdrs := []HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":path", Value: "/api/echo"},
		{Name: "authorization", Value: "Bearer secret-token-123"},
		{Name: "x-custom", Value: "value-one"},
	}
	blk := enc2.Encode(hdrs)
	got, err := dec2.Decode(blk)
	if err != nil || len(got) != len(hdrs) || !got[2].Sensitive {
		t.Fatalf("encoder/decoder sensitive roundtrip failed: got=%+v err=%v", got, err)
	}
	enc2.SetMaxDynamicTableSize(0)
	dec2.SetMaxDynamicTableSize(0)
	blk2 := enc2.Encode(hdrs)
	if _, err := dec2.Decode(blk2); err != nil {
		t.Fatalf("size update 0 failed: %v", err)
	}
	if dec2.DynamicTableSize() != 0 {
		t.Fatalf("expected empty dynamic table, got %d", dec2.DynamicTableSize())
	}
}

// --- 2. Frame codec & Fields audit tests ---

func TestDescribeHTTP2FrameAllTypesAndMalformed(t *testing.T) {
	frames := [][]byte{
		[]byte(ClientPreface),
		[]byte("PRI * HTTP"),
		[]byte{0x00, 0x01, 0x02}, // short frame
		EncodeFrame(FrameData, FlagEndStream, 1, []byte("hello")),
		EncodeFrame(FrameHeaders, FlagEndHeaders|FlagPriority, 1, append(EncodePriorityPayload(PriorityParam{Exclusive: true, StreamDep: 0, Weight: 15}), 0x82)),
		EncodeFrame(FramePriority, 0, 1, EncodePriorityPayload(PriorityParam{Exclusive: false, StreamDep: 0, Weight: 32})),
		EncodeFrame(FrameRSTStream, 0, 1, EncodeRSTStreamPayload(ErrCodeCancel)),
		EncodeFrame(FrameSettings, 0, 0, EncodeSettingsPayload([]Setting{{ID: SettingMaxConcurrentStreams, Value: 100}})),
		EncodeFrame(FrameSettings, FlagAck, 0, nil),
		EncodeFrame(FramePushPromise, FlagEndHeaders, 1, []byte{0x00, 0x00, 0x00, 0x02, 0x82}),
		EncodeFrame(FramePing, 0, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8}),
		EncodeFrame(FrameGoAway, 0, 0, EncodeGoAwayPayload(3, ErrCodeNoError, []byte("bye"))),
		EncodeFrame(FrameWindowUpdate, 0, 0, EncodeWindowUpdatePayload(65535)),
		EncodeFrame(FrameWindowUpdate, 0, 1, EncodeWindowUpdatePayload(0)), // illegal 0
		EncodeFrame(FrameContinuation, FlagEndHeaders, 1, []byte{0x86}),
		EncodeFrame(0xFE, 0, 0, []byte{0xAA, 0xBB}), // unknown extension frame
	}
	for i, raw := range frames {
		_, fc, fields, _ := DescribeHTTP2Frame(raw)
		if fc == "" || len(fields) == 0 {
			t.Fatalf("frame[%d] produced empty fc=%q or empty fields", i, fc)
		}
		for j, f := range fields {
			if f.Name == "" {
				t.Fatalf("frame[%d] field[%d] has empty Name", i, j)
			}
		}
	}
}

// --- 3. Full E2E h2c: preface, SETTINGS, PING, GET/POST, multiplex, >16KB & >65KB flow control, CONTINUATION, RST_STREAM, GOAWAY ---

func TestHTTP2E2EH2CFullFeatures(t *testing.T) {
	port := freeTCPPort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cli := NewClient(ch)

	scfg := DefaultServerConfig()
	scfg.Host, scfg.Port, scfg.UseTLS = "127.0.0.1", port, false
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	ccfg := DefaultClientConfig()
	ccfg.Host, ccfg.Port, ccfg.UseTLS, ccfg.ReconnectIntervalMs = "127.0.0.1", port, false, 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// PING
	if _, _, err := cli.SendPing("0102030405060708"); err != nil {
		t.Fatalf("SendPing failed: %v", err)
	}

	// GET /api/hello
	res, err := cli.DoRequest(RequestSpec{Method: "GET", Path: "/api/hello"})
	if err != nil || res.Status != "200" || !strings.Contains(res.Body, "ProtoSim HTTP/2") {
		t.Fatalf("GET /api/hello unexpected: res=%+v err=%v", res, err)
	}

	// Large POST >70KB to verify BOTH >16KB DATA fragmentation AND >65535B WINDOW_UPDATE flow control!
	bigBody := strings.Repeat("A", 72*1024)
	bigRes, err := cli.DoRequest(RequestSpec{
		Method: "POST",
		Path:   "/api/echo",
		Body:   bigBody,
	})
	if err != nil || bigRes.Status != "200" || bigRes.DataFrames < 5 {
		t.Fatalf("large POST failed: status=%s dataFrames=%d err=%v", bigRes.Status, bigRes.DataFrames, err)
	}
	var echoObj struct {
		BodyLen int `json:"bodyLen"`
	}
	if err := json.Unmarshal([]byte(bigRes.Body), &echoObj); err != nil || echoObj.BodyLen != len(bigBody) {
		t.Fatalf("echo bodyLen mismatch: got=%d want=%d err=%v", echoObj.BodyLen, len(bigBody), err)
	}

	// Forced CONTINUATION header splitting
	contRes, err := cli.DoRequest(RequestSpec{
		Method:        "GET",
		Path:          "/api/status",
		ForceHdrSplit: 8,
		Headers: []HeaderKV{
			{Key: "x-long-header-1", Value: strings.Repeat("x", 40)},
			{Key: "x-long-header-2", Value: strings.Repeat("y", 40)},
		},
	})
	if err != nil || contRes.Status != "200" {
		t.Fatalf("CONTINUATION request failed: res=%+v err=%v", contRes, err)
	}

	// Multiplexed concurrent batch
	batch, err := cli.BatchRequests([]RequestSpec{
		{Method: "GET", Path: "/"},
		{Method: "GET", Path: "/api/status"},
		{Method: "GET", Path: "/api/items"},
		{Method: "GET", Path: "/api/hello"},
	})
	if err != nil || len(batch) != 4 {
		t.Fatalf("batch failed: len=%d err=%v", len(batch), err)
	}
	sids := map[uint32]bool{}
	for _, r := range batch {
		if r.Status != "200" || r.StreamID%2 != 1 || sids[r.StreamID] {
			t.Fatalf("bad multiplexed response: %+v", r)
		}
		sids[r.StreamID] = true
	}

	// Fault injection -> RST_STREAM error_code
	gov := core.DefaultGovernanceConfig()
	gov.FaultRules = []core.FaultRule{
		{ID: "f-rst", Enabled: true, Op: "GET", Target: "/api/hello", Action: core.FaultErrorCode, ErrorCode: "0x07", Remaining: 1},
	}
	srv.ApplyGovernance(gov)
	if _, err := cli.DoRequest(RequestSpec{Method: "GET", Path: "/api/hello"}); err == nil || !strings.Contains(err.Error(), "REFUSED_STREAM") {
		t.Fatalf("expected REFUSED_STREAM RST_STREAM fault, got: %v", err)
	}

	// Verify server snapshot counters
	snap := srv.SnapshotMap()
	stats := snap["stats"].(map[string]any)
	if stats["contCount"].(uint64) == 0 || stats["winUpdateCnt"].(uint64) == 0 || stats["rstCount"].(uint64) == 0 || stats["pingCount"].(uint64) == 0 {
		t.Fatalf("expected non-zero protocol counters, got stats=%+v", stats)
	}

	assertAllTXRXFields(t, "http2-server", sh.snapshot())
	assertAllTXRXFields(t, "http2-client", ch.snapshot())
}

// --- 4. TLS h2 ALPN E2E test ---

func TestHTTP2E2ETLSALPN(t *testing.T) {
	port := freeTCPPort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cli := NewClient(ch)

	scfg := DefaultServerConfig()
	scfg.Host, scfg.Port, scfg.UseTLS = "127.0.0.1", port, true
	scfg.CertDir = sh.dir + "/http2-certs"
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	ccfg := DefaultClientConfig()
	ccfg.Host, ccfg.Port, ccfg.UseTLS, ccfg.InsecureSkipVerify = "127.0.0.1", port, true, true
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	if alpn := cli.Status()["alpn"]; alpn != "h2" {
		t.Fatalf("expected ALPN=h2, got %v", alpn)
	}
	res, err := cli.DoRequest(RequestSpec{Method: "GET", Path: "/api/status"})
	if err != nil || res.Status != "200" {
		t.Fatalf("TLS h2 GET /api/status failed: res=%+v err=%v", res, err)
	}
	assertAllTXRXFields(t, "http2-tls-server", sh.snapshot())
	assertAllTXRXFields(t, "http2-tls-client", ch.snapshot())
}

// --- 5. Idle shutdown DISCONNECT + auto-RECONNECT + prompt Stop() ---

func TestHTTP2IdleDisconnectReconnectAndPromptStop(t *testing.T) {
	port := freeTCPPort(t)
	sh1 := &testHost{dir: t.TempDir()}
	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host, scfg.Port = "127.0.0.1", port
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host, ccfg.Port, ccfg.AutoReconnect, ccfg.ReconnectIntervalMs = "127.0.0.1", port, true, 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	time.Sleep(120 * time.Millisecond)

	// Stop() must return promptly (<500ms) while client sits connected & idle.
	stopStart := time.Now()
	if err := srv1.Stop(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(stopStart); elapsed > 500*time.Millisecond {
		t.Fatalf("srv1.Stop() too slow: %s", elapsed)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !hasSys(ch.snapshot(), "DISCONNECT") {
		time.Sleep(25 * time.Millisecond)
	}
	if !hasSys(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did not emit DISCONNECT on idle server stop; logs=%+v", ch.snapshot())
	}

	// Verify server SYS lifecycle logs.
	slogs := sh1.snapshot()
	for _, k := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSys(slogs, k) {
			t.Fatalf("server missing SYS %s log", k)
		}
	}

	// Restart server on same port and verify client auto-reconnects.
	sh2 := &testHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	if err := srv2.Start(scfg); err != nil {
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
		t.Fatalf("client did not emit RECONNECT success log; logs=%+v", ch.snapshot())
	}
}
