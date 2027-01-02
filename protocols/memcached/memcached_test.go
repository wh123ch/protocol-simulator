package memcached

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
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

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog, requireBoth bool) {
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
			t.Fatalf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields (rawHex=%q)", label, i, l.Direction, l.FC, l.Summary, l.RawHex)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Fatalf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 && rx == 0 {
		t.Fatalf("%s emitted zero TX/RX logs", label)
	}
	if requireBoth && (tx == 0 || rx == 0) {
		t.Fatalf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func hasSysEvent(logs []core.FrameLog, kind string) bool {
	for _, l := range logs {
		if l.Direction != core.DirSYS {
			continue
		}
		if strings.Contains(strings.ToUpper(l.FC), kind) {
			return true
		}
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
			t.Fatalf("%s Stop() error: %v", label, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s Stop() hung (>2s)!", label)
	}
}

func TestBinaryCodecAndStatusCodes(t *testing.T) {
	ext := make([]byte, 8)
	binary.BigEndian.PutUint32(ext[0:4], 0x1234)
	binary.BigEndian.PutUint32(ext[4:8], 60)
	req := BinPacket{
		Magic:    MagicReq,
		Opcode:   OpSet,
		DataType: DataTypeRawBytes,
		Opaque:   0xAABBCCDD,
		CAS:      99,
		Extras:   ext,
		Key:      []byte("k1"),
		Value:    []byte("val\r\nwith\x00bin"),
	}
	wire := req.Encode()
	got, err := DecodeBinPacket(wire)
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if got.Magic != MagicReq || got.Opcode != OpSet || got.Opaque != 0xAABBCCDD || got.CAS != 99 {
		t.Fatalf("header mismatch: %+v", got)
	}
	if !bytes.Equal(got.Extras, ext) || string(got.Key) != "k1" || !bytes.Equal(got.Value, req.Value) {
		t.Fatalf("body mismatch: ext=%x key=%q val=%x", got.Extras, got.Key, got.Value)
	}

	// Short packet & invalid magic must error and still describe non-empty fields.
	if _, err := DecodeBinPacket(wire[:10]); err == nil {
		t.Fatal("expected error on short binary packet")
	}
	_, _, _, flds, isErr := DescribeBinPacket(nil, wire[:10], nil, "short")
	if !isErr || len(flds) == 0 {
		t.Fatalf("expected error fields for short binary packet, got len=%d isErr=%v", len(flds), isErr)
	}
	bad := append([]byte(nil), wire...)
	bad[0] = 0x77
	if _, err := DecodeBinPacket(bad); err == nil {
		t.Fatal("expected error on invalid magic")
	}

	// All status codes 0x0000..0x0086 present.
	codes := []uint16{
		StatusSuccess, StatusKeyEnoent, StatusKeyEexists, StatusE2Big, StatusEinval,
		StatusNotStored, StatusDeltaBadVal, StatusNotMyVBucket, StatusAuthError,
		StatusAuthContinue, StatusUnknownCommand, StatusEnomem, StatusNotSupported,
		StatusInternalError, StatusBusy, StatusTemporaryFailure,
	}
	for _, c := range codes {
		if StatusName(c) == "" {
			t.Fatalf("empty status name for 0x%04X", c)
		}
	}
}

func TestUDPHeaderAndSplitting(t *testing.T) {
	payload := bytes.Repeat([]byte("A"), 3000)
	dgrams := SplitUDPDatagrams(0x1234, payload, 1400)
	if len(dgrams) != 3 {
		t.Fatalf("expected 3 datagrams, got %d", len(dgrams))
	}
	var rebuilt bytes.Buffer
	for i, dg := range dgrams {
		h, body, err := DecodeUDPHeader(dg)
		if err != nil {
			t.Fatalf("decode header[%d]: %v", i, err)
		}
		if h.ReqID != 0x1234 || h.Seq != uint16(i) || h.Total != 3 || h.Reserved != 0 {
			t.Fatalf("bad header[%d]: %+v", i, h)
		}
		rebuilt.Write(body)
	}
	if !bytes.Equal(rebuilt.Bytes(), payload) {
		t.Fatal("reassembled UDP payload mismatch")
	}
	if _, _, err := DecodeUDPHeader([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error on <8B UDP header")
	}
}

func TestTTLExpirationRules(t *testing.T) {
	now := time.Unix(1700000000, 0)
	if exp, immed := ComputeExpiry(0, now); exp != 0 || immed {
		t.Fatalf("0 should never expire, got %d %v", exp, immed)
	}
	if _, immed := ComputeExpiry(-5, now); !immed {
		t.Fatal("negative exptime must expire immediately")
	}
	expRel, immed := ComputeExpiry(300, now)
	if immed || expRel != now.Add(300*time.Second).UnixNano() {
		t.Fatalf("relative TTL mismatch: %d %v", expRel, immed)
	}
	absPast := now.Unix() - 10
	if absPast <= MaxRelativeTTLSec {
		t.Fatal("test sanity failed")
	}
	if _, immed := ComputeExpiry(absPast, now); !immed {
		t.Fatal("past unix timestamp must expire immediately")
	}
	absFuture := now.Unix() + 3600
	expAbs, immed := ComputeExpiry(absFuture, now)
	if immed || expAbs != time.Unix(absFuture, 0).UnixNano() {
		t.Fatalf("future unix timestamp mismatch: %d %v", expAbs, immed)
	}

	// Store behavior for TTL & flush_all delay.
	st := NewStore(1024, 100)
	st.Set("short", []byte("v1"), 0, -1, 0)
	if _, ok := st.Get("short"); ok {
		t.Fatal("negative exptime item should not be retrievable")
	}
	st.Set("future_ts", []byte("ok"), 0, time.Now().Add(10*time.Minute).Unix(), 0)
	if _, ok := st.Get("future_ts"); !ok {
		t.Fatal("future unix ts item should be retrievable")
	}
	st.Set("past_ts", []byte("no"), 0, time.Now().Add(-10*time.Second).Unix(), 0)
	if _, ok := st.Get("past_ts"); ok {
		t.Fatal("past unix ts item should be expired")
	}
	st.Set("alive", []byte("yes"), 0, 1, 0)
	time.Sleep(1150 * time.Millisecond)
	if _, ok := st.Get("alive"); ok {
		t.Fatal("1s TTL item should have expired")
	}
}

func TestASCIIE2EAllCommands(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = TransportTCP
	cfg.SeedDemo = false
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "ascii-srv", srv.Stop)

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = TransportTCP
	ccfg.Protocol = ProtoASCII
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// set + get (including binary \r\n payload!)
	r, err := cli.StoreOp("set", "k1", "line1\r\nline2", 7, 0, 0, false)
	if err != nil || !r.OK || r.Status != "STORED" {
		t.Fatalf("set failed: r=%+v err=%v", r, err)
	}
	g, err := cli.Get([]string{"k1", "missing"}, true, false)
	if err != nil || len(g.Items) != 1 || g.Items[0].Value != "line1\r\nline2" || g.Items[0].Flags != 7 || g.Items[0].CAS == 0 {
		t.Fatalf("gets mismatch: %+v err=%v", g, err)
	}
	casTok := g.Items[0].CAS

	// add exists -> NOT_STORED; replace missing -> NOT_STORED
	if r, _ := cli.StoreOp("add", "k1", "x", 0, 0, 0, false); r.Status != "NOT_STORED" {
		t.Fatalf("expected NOT_STORED on add existing, got %+v", r)
	}
	if r, _ := cli.StoreOp("replace", "missing", "x", 0, 0, 0, false); r.Status != "NOT_STORED" {
		t.Fatalf("expected NOT_STORED on replace missing, got %+v", r)
	}

	// append / prepend preserve flags
	if r, _ := cli.StoreOp("set", "ap", "MID", 42, 0, 0, false); r.Status != "STORED" {
		t.Fatalf("set ap failed: %+v", r)
	}
	if r, _ := cli.StoreOp("append", "ap", "_END", 99, 0, 0, false); r.Status != "STORED" {
		t.Fatalf("append failed: %+v", r)
	}
	if r, _ := cli.StoreOp("prepend", "ap", "START_", 99, 0, 0, false); r.Status != "STORED" {
		t.Fatalf("prepend failed: %+v", r)
	}
	if ga, _ := cli.Get([]string{"ap"}, false, false); len(ga.Items) != 1 || ga.Items[0].Value != "START_MID_END" || ga.Items[0].Flags != 42 {
		t.Fatalf("append/prepend result wrong: %+v", ga)
	}

	// cas mismatch -> EXISTS; cas match -> STORED; cas missing -> NOT_FOUND
	if r, _ := cli.StoreOp("cas", "k1", "bad", 0, 0, casTok+999, false); r.Status != "EXISTS" {
		t.Fatalf("expected EXISTS, got %+v", r)
	}
	if r, _ := cli.StoreOp("cas", "k1", "updated", 3, 0, casTok, false); r.Status != "STORED" {
		t.Fatalf("expected STORED on valid CAS, got %+v", r)
	}
	if r, _ := cli.StoreOp("cas", "nope", "x", 0, 0, 1, false); r.Status != "NOT_FOUND" {
		t.Fatalf("expected NOT_FOUND on cas missing, got %+v", r)
	}

	// incr/decr: valid, underflow floor 0, overflow wrap, non-numeric error
	_, _ = cli.StoreOp("set", "cnt", "10", 0, 0, 0, false)
	if r, _ := cli.IncrDecr(true, "cnt", 5, 0, BinIncrNoCreateExp, false); r.NumValue == nil || *r.NumValue != 15 {
		t.Fatalf("incr expected 15, got %+v", r)
	}
	if r, _ := cli.IncrDecr(false, "cnt", 100, 0, BinIncrNoCreateExp, false); r.NumValue == nil || *r.NumValue != 0 {
		t.Fatalf("decr underflow expected 0, got %+v", r)
	}
	_, _ = cli.StoreOp("set", "wrap", strconv.FormatUint(^uint64(0), 10), 0, 0, 0, false)
	if r, _ := cli.IncrDecr(true, "wrap", 2, 0, BinIncrNoCreateExp, false); r.NumValue == nil || *r.NumValue != 1 {
		t.Fatalf("incr overflow wrap expected 1, got %+v", r)
	}
	if r, _ := cli.IncrDecr(true, "k1", 1, 0, BinIncrNoCreateExp, false); !strings.HasPrefix(r.Status, "CLIENT_ERROR") {
		t.Fatalf("expected CLIENT_ERROR on non-numeric incr, got %+v", r)
	}

	// touch, gat, gats
	if r, _ := cli.Touch("k1", 120, false); r.Status != "TOUCHED" {
		t.Fatalf("touch failed: %+v", r)
	}
	if r, _ := cli.GAT([]string{"k1"}, 300, true, false); len(r.Items) != 1 || r.Items[0].CAS == 0 {
		t.Fatalf("gats failed: %+v", r)
	}

	// stats, version, delete, flush_all
	if r, _ := cli.Stats(""); len(r.Stats) < 10 {
		t.Fatalf("stats too short: %+v", r)
	}
	if r, _ := cli.Stats("settings"); len(r.Stats) == 0 {
		t.Fatalf("stats settings empty")
	}
	if r, _ := cli.Version(); !r.OK || r.Value != cfg.VersionString {
		t.Fatalf("version mismatch: %+v", r)
	}
	if r, _ := cli.Delete("k1", 0, false); r.Status != "DELETED" {
		t.Fatalf("delete failed: %+v", r)
	}
	if r, _ := cli.Delete("k1", 0, false); r.Status != "NOT_FOUND" {
		t.Fatalf("delete missing failed: %+v", r)
	}
	// noreply + follow-up verify
	if r, _ := cli.StoreOp("set", "nr", "ok", 0, 0, 0, true); !r.OK {
		t.Fatalf("noreply set failed: %+v", r)
	}
	time.Sleep(40 * time.Millisecond)
	if r, _ := cli.Get([]string{"nr"}, false, false); len(r.Items) != 1 || r.Items[0].Value != "ok" {
		t.Fatalf("noreply set didn't persist: %+v", r)
	}
	// unknown cmd
	if r, _ := cli.SendRawASCII("boguscmd foo", "", true); !strings.HasPrefix(r.Status, "ERROR") {
		t.Fatalf("expected ERROR for unknown cmd, got %+v", r)
	}
	// flush_all
	if r, _ := cli.FlushAll(0, false); r.Status != "OK" {
		t.Fatalf("flush_all failed: %+v", r)
	}
	if r, _ := cli.Get([]string{"nr"}, false, false); len(r.Items) != 0 {
		t.Fatalf("expected empty after flush_all, got %+v", r)
	}

	assertAllTXRXHaveFields(t, "ascii/server", sh.snapshot(), true)
	assertAllTXRXHaveFields(t, "ascii/client", ch.snapshot(), true)
}

func TestBinaryE2EAndQuietOps(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = TransportTCP
	cfg.SeedDemo = false
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "bin-srv", srv.Stop)

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = TransportTCP
	ccfg.Protocol = ProtoBinary
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Set, Get, GetK, Replace, Add, Append, Prepend, Touch, GAT, Incr/Decr, Stat, Version, Noop, Delete, Flush
	sr, err := cli.StoreOp("set", "bk1", "hello", 5, 0, 0, false)
	if err != nil || !sr.OK || sr.CAS == 0 {
		t.Fatalf("bin set failed: %+v err=%v", sr, err)
	}
	gk, err := cli.Get([]string{"bk1"}, false, true)
	if err != nil || !gk.OK || len(gk.Items) != 1 || gk.Items[0].Key != "bk1" || gk.Items[0].Value != "hello" || gk.Items[0].Flags != 5 {
		t.Fatalf("bin getk failed: %+v err=%v", gk, err)
	}
	if r, _ := cli.StoreOp("add", "bk1", "dup", 0, 0, 0, false); r.StatusCode != StatusKeyEexists {
		t.Fatalf("bin add existing expected KEY_EEXISTS, got %+v", r)
	}
	if r, _ := cli.StoreOp("replace", "bk1", "world", 9, 0, sr.CAS+123, false); r.StatusCode != StatusKeyEexists {
		t.Fatalf("bin replace bad CAS expected KEY_EEXISTS, got %+v", r)
	}
	if r, _ := cli.StoreOp("append", "bk1", "!", 0, 0, 0, false); !r.OK {
		t.Fatalf("bin append failed: %+v", r)
	}
	if r, _ := cli.StoreOp("prepend", "bk1", ">>", 0, 0, 0, false); !r.OK {
		t.Fatalf("bin prepend failed: %+v", r)
	}
	if r, _ := cli.Get([]string{"bk1"}, false, false); r.Value != ">>hello!" {
		t.Fatalf("bin get expected >>hello!, got %+v", r)
	}
	// Incr create with initial vs 0xFFFFFFFF miss
	if r, _ := cli.IncrDecr(true, "bcnt", 5, 100, BinIncrNoCreateExp, false); r.StatusCode != StatusKeyEnoent {
		t.Fatalf("bin incr 0xFFFFFFFF missing expected KEY_ENOENT, got %+v", r)
	}
	if r, _ := cli.IncrDecr(true, "bcnt", 5, 100, 60, false); !r.OK || r.NumValue == nil || *r.NumValue != 100 {
		t.Fatalf("bin incr initial expected 100, got %+v", r)
	}
	if r, _ := cli.IncrDecr(true, "bcnt", 7, 0, 60, false); !r.OK || *r.NumValue != 107 {
		t.Fatalf("bin incr +7 expected 107, got %+v", r)
	}
	if r, _ := cli.IncrDecr(false, "bcnt", 200, 0, 60, false); !r.OK || *r.NumValue != 0 {
		t.Fatalf("bin decr underflow expected 0, got %+v", r)
	}
	if r, _ := cli.IncrDecr(true, "bk1", 1, 0, 60, false); r.StatusCode != StatusDeltaBadVal {
		t.Fatalf("bin incr non-numeric expected DELTA_BADVAL, got %+v", r)
	}
	if r, _ := cli.Touch("bk1", 120, false); !r.OK {
		t.Fatalf("bin touch failed: %+v", r)
	}
	if r, _ := cli.GAT([]string{"bk1"}, 200, false, true); !r.OK || len(r.Items) != 1 || r.Items[0].Key != "bk1" {
		t.Fatalf("bin gatk failed: %+v", r)
	}
	if r, _ := cli.Stats(""); !r.OK || len(r.Stats) < 10 {
		t.Fatalf("bin stat failed: %+v", r)
	}
	if r, _ := cli.Version(); !r.OK || r.Value != cfg.VersionString {
		t.Fatalf("bin version failed: %+v", r)
	}
	if r, _ := cli.Noop(); !r.OK {
		t.Fatalf("bin noop failed: %+v", r)
	}

	// Quiet pipelining test over raw TCP: SetQ + GetQ(hit) + GetQ(miss) + GetKQ(hit) + DeleteQ + Noop sentinel
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	ext := make([]byte, 8)
	binary.BigEndian.PutUint32(ext[0:4], 11)
	var pipe bytes.Buffer
	pipe.Write((BinPacket{Magic: MagicReq, Opcode: OpSetQ, Extras: ext, Key: []byte("qk"), Value: []byte("qv"), Opaque: 1}).Encode())
	pipe.Write((BinPacket{Magic: MagicReq, Opcode: OpGetQ, Key: []byte("qk"), Opaque: 2}).Encode())
	pipe.Write((BinPacket{Magic: MagicReq, Opcode: OpGetQ, Key: []byte("qmiss"), Opaque: 3}).Encode())
	pipe.Write((BinPacket{Magic: MagicReq, Opcode: OpGetKQ, Key: []byte("qk"), Opaque: 4}).Encode())
	pipe.Write((BinPacket{Magic: MagicReq, Opcode: OpDeleteQ, Key: []byte("qk"), Opaque: 5}).Encode())
	pipe.Write((BinPacket{Magic: MagicReq, Opcode: OpNoop, Opaque: 6}).Encode())
	if _, err := conn.Write(pipe.Bytes()); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	p1, _, err := ReadBinPacket(br, 4096)
	if err != nil || p1.Opaque != 2 || string(p1.Value) != "qv" || len(p1.Key) != 0 {
		t.Fatalf("expected GetQ hit opaque=2, got p=%+v err=%v", p1, err)
	}
	p2, _, err := ReadBinPacket(br, 4096)
	if err != nil || p2.Opaque != 4 || string(p2.Key) != "qk" || string(p2.Value) != "qv" {
		t.Fatalf("expected GetKQ hit opaque=4, got p=%+v err=%v", p2, err)
	}
	p3, _, err := ReadBinPacket(br, 4096)
	if err != nil || p3.Opaque != 6 || p3.Opcode != OpNoop {
		t.Fatalf("expected Noop sentinel opaque=6, got p=%+v err=%v", p3, err)
	}

	assertAllTXRXHaveFields(t, "bin/server", sh.snapshot(), true)
	assertAllTXRXHaveFields(t, "bin/client", ch.snapshot(), true)
}

func TestTCPPipeliningFragmentationAndMixedProtocols(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = TransportTCP
	cfg.SeedDemo = false
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "frag-srv", srv.Stop)

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	// Coalesced ASCII + Binary in a single write!
	var mixed bytes.Buffer
	mixed.WriteString("set pipe1 1 0 5\r\nhello\r\nget pipe1\r\n")
	mixed.Write((BinPacket{Magic: MagicReq, Opcode: OpGetK, Key: []byte("pipe1"), Opaque: 77}).Encode())
	mixed.WriteString("version\r\n")

	// Send byte-by-byte to stress fragmentation handling!
	raw := mixed.Bytes()
	for i := 0; i < len(raw); i++ {
		if _, err := conn.Write(raw[i : i+1]); err != nil {
			t.Fatal(err)
		}
		if i%7 == 0 {
			time.Sleep(time.Millisecond)
		}
	}

	br := bufio.NewReader(conn)
	r1, _, _, _, err := ReadASCIIResponse(br)
	if err != nil || string(r1) != "STORED\r\n" {
		t.Fatalf("r1 expected STORED, got %q err=%v", string(r1), err)
	}
	_, _, items, _, err := ReadASCIIResponse(br)
	if err != nil || len(items) != 1 || items[0].Value != "hello" {
		t.Fatalf("r2 expected hello, got items=%+v err=%v", items, err)
	}
	_, pkts, err := ReadBinaryResponse(br, 4096)
	if err != nil || len(pkts) != 1 || pkts[0].Opaque != 77 || string(pkts[0].Key) != "pipe1" || string(pkts[0].Value) != "hello" {
		t.Fatalf("r3 binary expected pipe1=hello opaque=77, got %+v err=%v", pkts, err)
	}
	r4, _, _, _, err := ReadASCIIResponse(br)
	if err != nil || !strings.HasPrefix(string(r4), "VERSION ") {
		t.Fatalf("r4 expected VERSION, got %q err=%v", string(r4), err)
	}

	// Malformed short binary packet + bad ASCII chunk must still produce Fields!
	badConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer badConn.Close()
	_ = badConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = badConn.Write([]byte("set bad 0 0 3\r\nabcXX"))
	bbr := bufio.NewReader(badConn)
	badResp, _, _, _, _ := ReadASCIIResponse(bbr)
	if !strings.HasPrefix(string(badResp), "CLIENT_ERROR") {
		t.Fatalf("expected CLIENT_ERROR for bad chunk terminator, got %q", string(badResp))
	}
	// Short binary header followed by EOF.
	_, _ = badConn.Write([]byte{MagicReq, OpGet, 0x00, 0x05})
	_ = badConn.Close()
	time.Sleep(100 * time.Millisecond)

	assertAllTXRXHaveFields(t, "frag/server", sh.snapshot(), true)
}

func TestUDPE2EASCIIAndBinaryAndReassembly(t *testing.T) {
	port := freeUDPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = TransportUDP
	cfg.UDPMaxDatagramBytes = 200 // force multi-datagram fragmentation on responses!
	cfg.SeedDemo = false
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "udp-srv", srv.Stop)

	// ASCII UDP client
	chA := &captureHost{dir: t.TempDir()}
	cliA := NewClient(chA)
	ccfgA := DefaultClientConfig()
	ccfgA.Host = "127.0.0.1"
	ccfgA.Port = port
	ccfgA.Transport = TransportUDP
	ccfgA.Protocol = ProtoASCII
	if err := cliA.Start(ccfgA); err != nil {
		t.Fatal(err)
	}
	defer cliA.Stop()

	bigVal := strings.Repeat("Z", 600)
	if r, err := cliA.StoreOp("set", "ubig", bigVal, 2, 0, 0, false); err != nil || r.Status != "STORED" {
		t.Fatalf("udp ascii set failed: %+v err=%v", r, err)
	}
	if r, err := cliA.Get([]string{"ubig"}, false, false); err != nil || len(r.Items) != 1 || r.Items[0].Value != bigVal {
		t.Fatalf("udp ascii reassembled get mismatch: err=%v len=%d", err, len(r.Items))
	}

	// Binary UDP client against same server!
	chB := &captureHost{dir: t.TempDir()}
	cliB := NewClient(chB)
	ccfgB := DefaultClientConfig()
	ccfgB.Host = "127.0.0.1"
	ccfgB.Port = port
	ccfgB.Transport = TransportUDP
	ccfgB.Protocol = ProtoBinary
	if err := cliB.Start(ccfgB); err != nil {
		t.Fatal(err)
	}
	defer cliB.Stop()

	if r, err := cliB.Get([]string{"ubig"}, false, true); err != nil || !r.OK || r.Value != bigVal {
		t.Fatalf("udp binary reassembled getk mismatch: err=%v ok=%v len=%d", err, r.OK, len(r.Value))
	}

	// Send malformed short UDP datagram directly.
	rawPC, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawPC.Write([]byte{0x01, 0x02, 0x03})
	_ = rawPC.Close()
	time.Sleep(100 * time.Millisecond)

	assertAllTXRXHaveFields(t, "udp/server", sh.snapshot(), true)
	assertAllTXRXHaveFields(t, "udp/ascii-client", chA.snapshot(), true)
	assertAllTXRXHaveFields(t, "udp/bin-client", chB.snapshot(), true)
}

func TestFaultInjectionGovernanceAndDisabledOps(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = TransportTCP
	cfg.Governance.DisabledOps = []string{"flush_all"}
	cfg.Governance.FaultRules = []core.FaultRule{
		{ID: "f-err-ascii", Enabled: true, Op: "get", Target: "errkey", Action: core.FaultErrorCode, ErrorCode: "SERVER_ERROR boom", Remaining: 1},
		{ID: "f-drop", Enabled: true, Op: "version", Target: "", Action: core.FaultDrop, Remaining: 1},
	}
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "fault-srv", srv.Stop)

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = TransportTCP
	ccfg.Protocol = ProtoASCII
	ccfg.RequestTimeoutMs = 500
	ccfg.AutoReconnect = false
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Disabled op
	if r, _ := cli.FlushAll(0, false); !strings.HasPrefix(r.Status, "SERVER_ERROR") {
		t.Fatalf("expected disabled flush_all error, got %+v", r)
	}
	// Fault error_code (1-shot)
	if r, _ := cli.Get([]string{"errkey"}, false, false); r.Status != "SERVER_ERROR boom" {
		t.Fatalf("expected injected SERVER_ERROR boom, got %+v", r)
	}
	// Second get misses cleanly
	if r, _ := cli.Get([]string{"errkey"}, false, false); r.Status != "END" {
		t.Fatalf("expected END after 1-shot fault consumed, got %+v", r)
	}
	assertAllTXRXHaveFields(t, "fault/server", sh.snapshot(), true)
	assertAllTXRXHaveFields(t, "fault/client", ch.snapshot(), true)
}

func TestIdleDisconnectReconnectAndStopUnder2s(t *testing.T) {
	port := freeTCPPort(t)
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "protocol": "ascii", "autoReconnect": true, "reconnectIntervalMs": 500})

	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("memcached not registered")
	}
	sh1 := &captureHost{dir: t.TempDir()}
	srv1, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv1.Start(sraw); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	if err := cli.Start(craw); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	time.Sleep(120 * time.Millisecond)
	// Stop server while client is completely idle and connected.
	mustStopWithin(t, "memcached-srv1", srv1.Stop)

	slogs := sh1.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysEvent(slogs, kind) {
			t.Fatalf("server missing SYS %s log", kind)
		}
	}

	// Client must detect idle disconnect promptly.
	deadline := time.Now().Add(2500 * time.Millisecond)
	discSeen := false
	for time.Now().Before(deadline) {
		if hasSysEvent(ch.snapshot(), "DISCONNECT") {
			discSeen = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !discSeen {
		t.Fatalf("client did not detect idle disconnect: %+v", ch.snapshot())
	}

	// Restart server on same port and verify auto-reconnect.
	sh2 := &captureHost{dir: t.TempDir()}
	srv2, err := f.New(core.RoleServer, sh2)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "memcached-srv2", srv2.Stop)

	deadline = time.Now().Add(5 * time.Second)
	reconnSeen := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && l.FC == "RECONNECT" && !l.IsError {
				reconnSeen = true
				break
			}
		}
		if reconnSeen {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !reconnSeen {
		t.Fatalf("client did not auto-reconnect: %+v", ch.snapshot())
	}

	// Manual reconnect invoke command works.
	if _, err := cli.Invoke("reconnect", nil); err != nil {
		t.Fatalf("manual reconnect invoke failed: %v", err)
	}
}

func TestConfigPersistenceAndBilingual(t *testing.T) {
	dir := t.TempDir()
	f, _ := core.Lookup(ProtocolID)
	cp, ok := f.(core.ConfigProvider)
	if !ok {
		t.Fatal("factory does not implement core.ConfigProvider")
	}
	if cp.DefaultConfigFileName(core.RoleServer) != ServerConfigFileName {
		t.Fatalf("unexpected config filename: %s", cp.DefaultConfigFileName(core.RoleServer))
	}
	defJSON, err := cp.DefaultConfigJSON(core.RoleServer)
	if err != nil || len(defJSON) == 0 {
		t.Fatalf("DefaultConfigJSON failed: %v", err)
	}
	sh := &captureHost{dir: dir}
	inst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected auto-created config file at %s: %v", cfgPath, err)
	}
	if _, err := inst.Invoke("set_entry", json.RawMessage(`{"key":"ui:k","value":"ui:v","flags":3,"exptime":0}`)); err != nil {
		t.Fatalf("set_entry failed: %v", err)
	}

	// Verify bilingual fields switching.
	prevLang := core.GetLanguage()
	defer core.SetLanguage(prevLang)
	core.SetLanguage(core.LangZhCN)
	_, _, _, zhFields, _ := DescribeASCIIRequest("set k 0 0 1", []byte("a"), nil, []byte("set k 0 0 1\r\na\r\n"))
	core.SetLanguage(core.LangEnUS)
	_, _, _, enFields, _ := DescribeASCIIRequest("set k 0 0 1", []byte("a"), nil, []byte("set k 0 0 1\r\na\r\n"))
	if zhFields[0].Value == enFields[0].Value {
		t.Fatalf("expected bilingual field descriptions to differ: zh=%q en=%q", zhFields[0].Value, enFields[0].Value)
	}
	// Ensure IOEOF unused import check stays clean.
	_ = io.EOF
}
