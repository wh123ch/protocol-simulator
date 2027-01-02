package kafka

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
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

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog, requireBoth bool) {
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
			if f.Name == "" {
				t.Errorf("%s log[%d] %s fc=%q field[%d] has empty Name", label, i, l.Direction, l.FC, j)
			}
		}
	}
	if requireBoth && (tx == 0 || rx == 0) {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
	t.Logf("%s fields audit OK: TX=%d RX=%d", label, tx, rx)
}

func hasSys(logs []core.FrameLog, fc string, errOnly *bool) bool {
	for _, l := range logs {
		if l.Direction != core.DirSYS {
			continue
		}
		if !strings.Contains(strings.ToUpper(l.FC), strings.ToUpper(fc)) {
			continue
		}
		if errOnly != nil && l.IsError != *errOnly {
			continue
		}
		return true
	}
	return false
}

func mustStopWithin(t *testing.T, label string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s Stop() failed: %v", label, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s Stop() exceeded 2s!", label)
	}
}

func TestRecordBatchV2CRC32CAndVarints(t *testing.T) {
	baseTS := int64(1735689600000)
	in := RecordBatch{
		BaseOffset:           42,
		PartitionLeaderEpoch: 3,
		Magic:                RecordBatchMagicV2,
		Attributes:           0,
		BaseTimestamp:        baseTS,
		Records: []Record{
			{
				OffsetDelta:    0,
				TimestampDelta: 0,
				Key:            []byte("sensor-1"),
				HasKey:         true,
				Value:          []byte(`{"temp":23.4}`),
				HasValue:       true,
				Headers: []RecordHeader{
					{Key: "trace-id", Value: []byte("abc123")},
					{Key: "empty-val", Value: nil},
				},
			},
			{
				OffsetDelta:    1,
				TimestampDelta: 1500, // exercises multi-byte zigzag varint
				Key:            nil,
				HasKey:         false, // null key -> -1 varint
				Value:          []byte("second-record-with-longer-payload-" + strings.Repeat("x", 160)),
				HasValue:       true,
			},
			{
				OffsetDelta:    2,
				TimestampDelta: 3000,
				Key:            []byte("tombstone"),
				HasKey:         true,
				Value:          nil,
				HasValue:       false, // null value -> -1 varint
			},
		},
	}

	raw, crc, err := EncodeRecordBatchV2(in)
	if err != nil {
		t.Fatalf("encode batch: %v", err)
	}
	if int(raw[16]) != 2 {
		t.Fatalf("expected magic=2, got %d", raw[16])
	}
	batchLen := int32(binary.BigEndian.Uint32(raw[8:12]))
	if int(batchLen)+12 != len(raw) {
		t.Fatalf("batchLength mismatch: header=%d total=%d", batchLen, len(raw))
	}
	wantCRC := ComputeCRC32C(raw[21:])
	gotCRC := binary.BigEndian.Uint32(raw[17:21])
	if gotCRC != crc || gotCRC != wantCRC {
		t.Fatalf("CRC-32C mismatch: got=0x%08X ret=0x%08X want=0x%08X", gotCRC, crc, wantCRC)
	}

	decoded, err := DecodeRecordBatches(raw, true)
	if err != nil {
		t.Fatalf("decode batch: %v", err)
	}
	if len(decoded) != 1 || len(decoded[0].Records) != 3 {
		t.Fatalf("unexpected decoded shape: %+v", decoded)
	}
	b := decoded[0]
	if b.BaseOffset != 42 || b.LastOffsetDelta != 2 || b.MaxTimestamp != baseTS+3000 {
		t.Fatalf("batch metadata mismatch: %+v", b)
	}
	if string(b.Records[0].Key) != "sensor-1" || len(b.Records[0].Headers) != 2 || b.Records[0].Headers[1].Value != nil {
		t.Fatalf("record[0] mismatch: %+v", b.Records[0])
	}
	if b.Records[1].HasKey || b.Records[1].TimestampDelta != 1500 || !strings.HasPrefix(string(b.Records[1].Value), "second-record") {
		t.Fatalf("record[1] mismatch: %+v", b.Records[1])
	}
	if !b.Records[2].HasKey || b.Records[2].HasValue {
		t.Fatalf("record[2] tombstone mismatch: %+v", b.Records[2])
	}

	// Corrupt a payload byte -> must fail CRC-32C with ErrCorruptMessage (2).
	bad := append([]byte(nil), raw...)
	bad[len(bad)-1] ^= 0x01
	_, err = DecodeRecordBatches(bad, true)
	if err == nil {
		t.Fatal("expected CRC-32C error on tampered batch")
	}
	ke, ok := err.(*KafkaError)
	if !ok || ke.Code != ErrCorruptMessage {
		t.Fatalf("expected ErrCorruptMessage(2), got %v", err)
	}

	// Unsupported magic -> ErrUnsupportedMsgFormat (43).
	badMagic := append([]byte(nil), raw...)
	badMagic[16] = 1
	if _, err := DecodeRecordBatches(badMagic, false); err == nil || err.(*KafkaError).Code != ErrUnsupportedMsgFormat {
		t.Fatalf("expected ErrUnsupportedMsgFormat(43), got %v", err)
	}

	// Unsupported compression codec -> ErrUnsupportedCompression (76).
	badCodec := in
	badCodec.Attributes = 1 // gzip
	if _, _, err := EncodeRecordBatchV2(badCodec); err == nil || err.(*KafkaError).Code != ErrUnsupportedCompression {
		t.Fatalf("expected ErrUnsupportedCompression(76), got %v", err)
	}
}

func TestHeadersAndApiVersionsV3FlexibleHeaderV0(t *testing.T) {
	// Per apache/kafka RequestHeader.json, ClientId is legacy 2B NULLABLE_STRING even in v2.
	cid := "test-client"
	var w Writer
	EncodeRequestHeader(&w, RequestHeader{
		APIKey:        APIApiVersions,
		APIVersion:    3,
		CorrelationID: 77,
		ClientID:      &cid,
		Flexible:      true,
	})
	EncodeApiVersionsRequest(&w, ApiVersionsRequest{
		ClientSoftwareName:    "protosim",
		ClientSoftwareVersion: "1.0.0",
	}, 3)
	payload := w.Bytes()
	// Check exact ClientId encoding offset 8..10 = length 11 (0x000B), followed by "test-client", followed by 0x00 header tag count.
	if binary.BigEndian.Uint16(payload[8:10]) != uint16(len(cid)) {
		t.Fatalf("RequestHeader v2 ClientId must use 2B NULLABLE_STRING, got %X", payload[8:10])
	}
	if payload[10+len(cid)] != 0x00 {
		t.Fatalf("expected empty header TAG_BUFFER byte 0x00, got 0x%02X", payload[10+len(cid)])
	}

	hdr, br, err := DecodeRequestHeader(payload)
	if err != nil {
		t.Fatalf("decode req hdr v2: %v", err)
	}
	if !hdr.Flexible || hdr.CorrelationID != 77 || derefStr(hdr.ClientID) != cid {
		t.Fatalf("decoded header mismatch: %+v", hdr)
	}
	req, err := DecodeApiVersionsRequest(br, 3)
	if err != nil || req.ClientSoftwareName != "protosim" || req.ClientSoftwareVersion != "1.0.0" {
		t.Fatalf("decoded ApiVersionsRequest v3 mismatch: %+v err=%v", req, err)
	}

	// Response for ApiVersions v3 MUST use Response Header v0 (no header TAG_BUFFER byte!).
	var rw Writer
	EncodeResponseHeader(&rw, 77, false)
	EncodeApiVersionsResponse(&rw, ApiVersionsResponse{
		ErrorCode:      ErrNone,
		ApiKeys:        []ApiVersionEntry{{APIKey: APIApiVersions, MinVersion: 0, MaxVersion: 3}},
		ThrottleTimeMs: 0,
	}, 3)
	rb := rw.Bytes()
	if binary.BigEndian.Uint32(rb[0:4]) != 77 {
		t.Fatal("corrID mismatch")
	}
	// Immediately after 4-byte corrID is int16 ErrorCode (0x00, 0x00), then compact array len 2 (0x02).
	if rb[4] != 0x00 || rb[5] != 0x00 || rb[6] != 0x02 {
		t.Fatalf("ApiVersionsResponse v3 header must be v0 immediately followed by ErrorCode + CompactArrayLen, got %X", rb[:8])
	}
}

func TestTCPCoalescingAndByteByByteFragmentation(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	port := freePort(t)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "framing-srv", srv.Stop)

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	cid := "pipeline-cli"
	buildReq := func(corr int32, apiKey, ver int16, bodyFn func(*Writer)) []byte {
		w := NewWriter(64)
		EncodeRequestHeader(w, RequestHeader{APIKey: apiKey, APIVersion: ver, CorrelationID: corr, ClientID: &cid, Flexible: IsRequestFlexible(apiKey, ver)})
		if bodyFn != nil {
			bodyFn(w)
		}
		return WrapFrame(w.Bytes())
	}

	// 1. Coalescing/pipelining: send ApiVersions v0 + Metadata v4 + ApiVersions v99 (unsupported) in ONE TCP Write.
	f1 := buildReq(101, APIApiVersions, 0, nil)
	f2 := buildReq(102, APIMetadata, 4, func(w *Writer) {
		EncodeMetadataRequest(w, MetadataRequest{AllTopics: true, AllowAutoTopicCreation: false}, 4)
	})
	f3 := buildReq(103, APIApiVersions, 99, nil)
	combined := bytes.Join([][]byte{f1, f2, f3}, nil)
	if _, err := conn.Write(combined); err != nil {
		t.Fatal(err)
	}

	for _, wantCorr := range []int32{101, 102, 103} {
		rf, err := ReadFrame(conn, DefaultMaxFrameBytes)
		if err != nil {
			t.Fatalf("read coalesced resp %d: %v", wantCorr, err)
		}
		corr, r, err := DecodeResponseHeader(rf[4:], false)
		if err != nil || corr != wantCorr {
			t.Fatalf("expected corr=%d, got=%d err=%v", wantCorr, corr, err)
		}
		if wantCorr == 103 {
			// Per KIP-511, unsupported ApiVersions version replies with v0 body & ErrorCode=35.
			av, err := DecodeApiVersionsResponse(r, 0)
			if err != nil || av.ErrorCode != ErrUnsupportedVersion || len(av.ApiKeys) == 0 {
				t.Fatalf("expected UNSUPPORTED_VERSION(35) v0 fallback, got %+v err=%v", av, err)
			}
		}
	}

	// 2. Byte-by-byte fragmentation: write a single ApiVersions v3 frame 1 byte at a time.
	frag := buildReq(201, APIApiVersions, 3, func(w *Writer) {
		EncodeApiVersionsRequest(w, ApiVersionsRequest{ClientSoftwareName: "frag-test", ClientSoftwareVersion: "0.1"}, 3)
	})
	for i := range frag {
		if _, err := conn.Write(frag[i : i+1]); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1 * time.Millisecond)
	}
	rf, err := ReadFrame(conn, DefaultMaxFrameBytes)
	if err != nil {
		t.Fatalf("read fragmented resp: %v", err)
	}
	corr, r, err := DecodeResponseHeader(rf[4:], false)
	if err != nil || corr != 201 {
		t.Fatalf("frag corr mismatch: got=%d err=%v", corr, err)
	}
	av, err := DecodeApiVersionsResponse(r, 3)
	if err != nil || av.ErrorCode != ErrNone || len(av.ApiKeys) != len(SupportedAPIs()) {
		t.Fatalf("frag ApiVersions v3 mismatch: %+v err=%v", av, err)
	}
}

func TestFullE2EAndConfigAndFieldsAudit(t *testing.T) {
	srvDir := t.TempDir()
	sh := &testHost{dir: srvDir}
	ch := &testHost{dir: t.TempDir()}

	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("kafka factory not registered")
	}
	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	// Verify default kafka-server.json created automatically.
	cfgPath := filepath.Join(srvDir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected default %s: %v", cfgPath, err)
	}

	port := freePort(t)
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	if err := srvInst.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "e2e-srv", srvInst.Stop)

	cliInst, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}
	craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "clientId": "e2e-client"})
	if err := cliInst.Start(craw); err != nil {
		t.Fatal(err)
	}
	defer cliInst.Stop()

	invoke := func(inst core.Instance, method string, args any) map[string]any {
		t.Helper()
		var raw json.RawMessage
		if args != nil {
			b, _ := json.Marshal(args)
			raw = b
		}
		res, err := inst.Invoke(method, raw)
		if err != nil {
			t.Fatalf("%s failed: %v", method, err)
		}
		b, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("%s JSON marshal failed: %v", method, err)
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return m
	}

	// Verify server snapshot is JSON-safe (no raw []byte base64 blobs) & seeded.
	ssnap := invoke(srvInst, "get_snapshot", nil)
	topics := ssnap["topics"].([]any)
	if len(topics) < 2 {
		t.Fatalf("expected seeded topics demo-events & telemetry, got %d", len(topics))
	}

	// 1. ApiVersions v0..v3
	for _, v := range []int{0, 1, 2, 3} {
		r := invoke(cliInst, "api_versions", map[string]any{"version": v})
		resp := r["response"].(map[string]any)
		if int(resp["errorCode"].(float64)) != 0 || len(resp["apiKeys"].([]any)) != 12 {
			t.Fatalf("ApiVersions v%d unexpected: %+v", v, resp)
		}
	}

	// 2. Metadata v1 & v4 (all + unknown topic -> error code 3)
	for _, v := range []int{1, 4} {
		r := invoke(cliInst, "metadata", map[string]any{"version": v, "allTopics": true})
		resp := r["response"].(map[string]any)
		if len(resp["topics"].([]any)) < 2 {
			t.Fatalf("Metadata v%d missing seeded topics: %+v", v, resp)
		}
	}
	missMeta := invoke(cliInst, "metadata", map[string]any{"version": 4, "allTopics": false, "topics": []string{"no-such-topic"}})
	mt := missMeta["response"].(map[string]any)["topics"].([]any)[0].(map[string]any)
	if int(mt["errorCode"].(float64)) != int(ErrUnknownTopicOrPartition) {
		t.Fatalf("expected UNKNOWN_TOPIC_OR_PARTITION(3), got %v", mt["errorCode"])
	}

	// 3. CreateTopic v1 & v2
	cr := invoke(cliInst, "create_topic", map[string]any{"version": 2, "name": "orders", "partitions": 2})
	ct := cr["response"].(map[string]any)["topics"].([]any)[0].(map[string]any)
	if int(ct["errorCode"].(float64)) != 0 {
		t.Fatalf("CreateTopics failed: %+v", ct)
	}
	// Duplicate topic -> ErrTopicAlreadyExists (36)
	dup := invoke(cliInst, "create_topic", map[string]any{"version": 1, "name": "orders", "partitions": 2})
	if int(dup["response"].(map[string]any)["topics"].([]any)[0].(map[string]any)["errorCode"].(float64)) != int(ErrTopicAlreadyExists) {
		t.Fatalf("expected TOPIC_ALREADY_EXISTS(36), got %+v", dup)
	}

	// 4. Produce v3..v5 + headers + acks=0
	for i, v := range []int{3, 4, 5} {
		pr := invoke(cliInst, "produce", map[string]any{
			"version":   v,
			"topic":     "orders",
			"partition": 0,
			"key":       "k-" + itoa(i),
			"value":     "val-" + itoa(i),
			"acks":      1,
			"headers":   []map[string]string{{"key": "env", "value": "sim"}},
		})
		pp := pr["response"].(map[string]any)["responses"].([]any)[0].(map[string]any)["partitions"].([]any)[0].(map[string]any)
		if int(pp["errorCode"].(float64)) != 0 || int64(pp["baseOffset"].(float64)) != int64(i) {
			t.Fatalf("Produce v%d mismatch: %+v", v, pp)
		}
	}
	// Unknown topic Produce -> ErrUnknownTopicOrPartition (3)
	badProd := invoke(cliInst, "produce", map[string]any{"version": 5, "topic": "missing-t", "partition": 0, "value": "x", "acks": 1})
	if int(badProd["response"].(map[string]any)["responses"].([]any)[0].(map[string]any)["partitions"].([]any)[0].(map[string]any)["errorCode"].(float64)) != int(ErrUnknownTopicOrPartition) {
		t.Fatalf("expected error code 3 on unknown topic produce: %+v", badProd)
	}
	// Bad CRC-32C RecordBatch rejected with ErrCorruptMessage (2)
	cli := cliInst.(*clientInstance).client
	batch, _, _ := BuildSingleRecordBatch([]byte("bad"), []byte("payload"), true, nil, time.Now().UnixMilli())
	batch[len(batch)-1] ^= 0xFF
	badCRCResp, err := cli.ProduceRawBatch(5, "orders", 0, batch, 0xDEADBEEF, 1)
	if err != nil {
		t.Fatalf("ProduceRawBatch err: %v", err)
	}
	if badCRCResp.Responses[0].Partitions[0].ErrorCode != ErrCorruptMessage {
		t.Fatalf("expected CORRUPT_MESSAGE(2) for bad CRC-32C, got %+v", badCRCResp)
	}

	// 5. ListOffsets v1 & v2 (earliest -2 / latest -1)
	for _, v := range []int{1, 2} {
		loE := invoke(cliInst, "list_offsets", map[string]any{"version": v, "topic": "orders", "partition": 0, "timestamp": -2})
		loL := invoke(cliInst, "list_offsets", map[string]any{"version": v, "topic": "orders", "partition": 0, "timestamp": -1})
		eo := int64(loE["response"].(map[string]any)["topics"].([]any)[0].(map[string]any)["partitions"].([]any)[0].(map[string]any)["offset"].(float64))
		lo := int64(loL["response"].(map[string]any)["topics"].([]any)[0].(map[string]any)["partitions"].([]any)[0].(map[string]any)["offset"].(float64))
		if eo != 0 || lo != 3 {
			t.Fatalf("ListOffsets v%d expected earliest=0 latest=3, got %d/%d", v, eo, lo)
		}
	}

	// 6. Fetch v4..v7
	for _, v := range []int{4, 5, 6, 7} {
		fr := invoke(cliInst, "fetch", map[string]any{"version": v, "topic": "orders", "partition": 0, "offset": 0, "maxBytes": 65536})
		part := fr["response"].(map[string]any)["responses"].([]any)[0].(map[string]any)["partitions"].([]any)[0].(map[string]any)
		recs := part["records"].([]any)
		if int(part["errorCode"].(float64)) != 0 || len(recs) != 3 {
			t.Fatalf("Fetch v%d expected 3 records, got %+v", v, part)
		}
	}

	// 7. FindCoordinator, OffsetCommit, OffsetFetch v1..v3, Heartbeat, LeaveGroup
	fc := invoke(cliInst, "find_coordinator", map[string]any{"key": "grp-1", "keyType": 0})
	if int(fc["response"].(map[string]any)["errorCode"].(float64)) != 0 {
		t.Fatalf("FindCoordinator failed: %+v", fc)
	}
	oc := invoke(cliInst, "offset_commit", map[string]any{"groupId": "grp-1", "topic": "orders", "partition": 0, "offset": 2, "metadata": "ok"})
	if int(oc["response"].(map[string]any)["topics"].([]any)[0].(map[string]any)["partitions"].([]any)[0].(map[string]any)["errorCode"].(float64)) != 0 {
		t.Fatalf("OffsetCommit failed: %+v", oc)
	}
	for _, v := range []int{1, 2, 3} {
		of := invoke(cliInst, "offset_fetch", map[string]any{"version": v, "groupId": "grp-1", "topic": "orders", "partitions": []int{0}})
		off := int64(of["response"].(map[string]any)["topics"].([]any)[0].(map[string]any)["partitions"].([]any)[0].(map[string]any)["committedOffset"].(float64))
		if off != 2 {
			t.Fatalf("OffsetFetch v%d expected 2, got %d", v, off)
		}
	}
	hb := invoke(cliInst, "heartbeat", map[string]any{"groupId": "grp-1", "generationId": 1, "memberId": "m-1"})
	if int(hb["response"].(map[string]any)["errorCode"].(float64)) != 0 {
		t.Fatalf("Heartbeat failed: %+v", hb)
	}
	lg := invoke(cliInst, "leave_group", map[string]any{"groupId": "grp-1", "memberId": "m-1"})
	if int(lg["response"].(map[string]any)["errorCode"].(float64)) != 0 {
		t.Fatalf("LeaveGroup failed: %+v", lg)
	}

	// 8. DeleteTopic v1 + verify unknown topic on subsequent fetch
	dt := invoke(cliInst, "delete_topic", map[string]any{"name": "orders"})
	if int(dt["response"].(map[string]any)["responses"].([]any)[0].(map[string]any)["errorCode"].(float64)) != 0 {
		t.Fatalf("DeleteTopic failed: %+v", dt)
	}
	fmiss := invoke(cliInst, "fetch", map[string]any{"version": 7, "topic": "orders", "partition": 0, "offset": 0, "maxBytes": 4096})
	if int(fmiss["response"].(map[string]any)["responses"].([]any)[0].(map[string]any)["partitions"].([]any)[0].(map[string]any)["errorCode"].(float64)) != int(ErrUnknownTopicOrPartition) {
		t.Fatalf("expected UNKNOWN_TOPIC_OR_PARTITION(3) after delete, got %+v", fmiss)
	}

	// 9. Raw HEX probe (ApiVersions v0 with null client_id: 0012 0000 00000063 FFFF)
	rawRes := invoke(cliInst, "send_raw_hex", map[string]any{"hex": "00 12 00 00 00 00 00 63 FF FF", "addSizePrefix": true, "waitReply": true})
	if rawRes["responseHex"].(string) == "" {
		t.Fatal("expected non-empty raw hex response")
	}

	// 10. Produce acks=0 (fire-and-forget; no response expected)
	_, err = cliInst.Invoke("produce", json.RawMessage(`{"version":5,"topic":"telemetry","partition":0,"key":"ff","value":"noack","acks":0}`))
	if err != nil {
		t.Fatalf("acks=0 produce failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	// Audit ALL TX/RX logs for non-empty Fields.
	assertAllTXRXHaveFields(t, "kafka-server", sh.snapshot(), true)
	assertAllTXRXHaveFields(t, "kafka-client", ch.snapshot(), true)
}

func TestFaultInjectionAndIdleDisconnectReconnect(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cli := NewClient(ch)

	port := freePort(t)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "err-meta", Enabled: true, Op: "Metadata", Action: core.FaultErrorCode, ErrorCode: "3", Remaining: 1},
		{ID: "drop-hb", Enabled: true, Op: "Heartbeat", Action: core.FaultDrop, Remaining: 1},
		{ID: "corrupt-fetch", Enabled: true, Op: "Fetch", Action: core.FaultCorruptChecksum, Remaining: 1},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	ccfg.RequestTimeoutMs = 600
	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}

	// Fault 1: Metadata error_code injection (3 = UNKNOWN_TOPIC_OR_PARTITION)
	if _, err := cli.Metadata(4, nil, true, false); err != nil {
		t.Fatalf("metadata fault roundtrip err: %v", err)
	}
	// Fault 2: Fetch corrupt_checksum -> raw RecordBatch fails CRC-32C check
	fr, err := cli.Fetch(7, "demo-events", 0, 0, 65536)
	if err != nil {
		t.Fatalf("fetch corrupt fault err: %v", err)
	}
	if len(fr.Responses) > 0 && len(fr.Responses[0].Partitions) > 0 && len(fr.Responses[0].Partitions[0].RecordsRaw) > 0 {
		if _, berr := DecodeRecordBatches(fr.Responses[0].Partitions[0].RecordsRaw, true); berr == nil {
			t.Fatal("expected CRC-32C failure after corrupt_checksum fault injection")
		}
	}
	// Fault 3: Heartbeat drop -> client times out
	if _, err := cli.Heartbeat("g", 1, "m"); err == nil {
		t.Fatal("expected timeout on dropped Heartbeat")
	}

	// Wait for reconnect after timeout disconnect, then verify IDLE disconnect & auto-reconnect.
	time.Sleep(800 * time.Millisecond)
	mustStopWithin(t, "fault-srv1", srv.Stop)

	time.Sleep(300 * time.Millisecond)
	errTrue := true
	errFalse := false
	if !hasSys(ch.snapshot(), "DISCONNECT", &errTrue) {
		t.Fatalf("client missing SYS DISCONNECT on idle server stop; logs=%+v", ch.snapshot())
	}

	// Restart broker on the same port -> client must auto-reconnect.
	srv2 := NewServer(&testHost{dir: t.TempDir()})
	scfg2 := DefaultServerConfig()
	scfg2.Host = "127.0.0.1"
	scfg2.Port = port
	if err := srv2.Start(scfg2); err != nil {
		_ = cli.Stop()
		t.Fatal(err)
	}
	defer mustStopWithin(t, "fault-srv2", srv2.Stop)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().Connected && hasSys(ch.snapshot(), "RECONNECT", &errFalse) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !cli.Status().Connected || !hasSys(ch.snapshot(), "RECONNECT", &errFalse) {
		t.Fatalf("client did not auto-reconnect; status=%+v logs=%+v", cli.Status(), ch.snapshot())
	}
	_ = cli.Stop()
	if !hasSys(ch.snapshot(), "STOP", nil) {
		t.Fatal("client missing SYS STOP log")
	}
}

func TestServerStopUnder2sWithIdleClient(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	port := freePort(t)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), time.Second)
	if err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(80 * time.Millisecond)
	mustStopWithin(t, "idle-srv", srv.Stop)
	time.Sleep(40 * time.Millisecond)
	logs := sh.snapshot()
	for _, ev := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSys(logs, ev, nil) {
			t.Errorf("server missing SYS %s log", ev)
		}
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
