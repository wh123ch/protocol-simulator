package quic

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net"
	"strconv"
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

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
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

func TestVarIntCodecRFC9000A1(t *testing.T) {
	cases := []struct {
		hex string
		val uint64
	}{
		{"c2197c5eff14e88c", 151288809941952652},
		{"9d7f3e7d", 494878333},
		{"7bbd", 15293},
		{"25", 37},
		{"4025", 37}, // valid non-minimal 2-byte encoding
	}
	for _, tc := range cases {
		raw := mustHex(t, tc.hex)
		v, n, err := ReadVarInt(raw)
		if err != nil || n != len(raw) || v != tc.val {
			t.Fatalf("ReadVarInt(%s) = (%d, %d, %v), want (%d, %d, nil)", tc.hex, v, n, err, tc.val, len(raw))
		}
	}
	for _, v := range []uint64{0, 37, 63, 64, 15293, 16383, 16384, 494878333, 1073741823, 1073741824, 151288809941952652, MaxVarInt} {
		enc := AppendVarInt(nil, v)
		got, n, err := ReadVarInt(enc)
		if err != nil || n != len(enc) || got != v {
			t.Fatalf("roundtrip %d failed: got=(%d,%d,%v)", v, got, n, err)
		}
	}
	if _, _, err := ReadVarInt([]byte{0x40}); err == nil {
		t.Fatal("expected truncated varint error")
	}
}

func TestPacketNumberDecodeRFC9000A3(t *testing.T) {
	// RFC 9000 Appendix A.3 example: largest_pn=0xa82f30ea, truncated=0x9b32 (16b) -> 0xa82f9b32
	got := DecodePacketNumber(0xa82f30ea, 0x9b32, 16)
	if got != 0xa82f9b32 {
		t.Fatalf("DecodePacketNumber = 0x%x, want 0xa82f9b32", got)
	}
	enc, n := EncodePacketNumber(0xac5c02, 0xabe8b3)
	if n != 2 || enc[0] != 0x5c || enc[1] != 0x02 {
		t.Fatalf("EncodePacketNumber(0xac5c02, 0xabe8b3) = (%x, %d), want (5c02, 2)", enc, n)
	}
}

func TestInitialSecretsAndVectorsRFC9001A1A2A3(t *testing.T) {
	cid := mustHex(t, "8394c8f03e515708")
	cliSec, srvSec := DeriveInitialSecrets(cid)

	wantCliSec := "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
	wantSrvSec := "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
	if hex.EncodeToString(cliSec) != wantCliSec {
		t.Fatalf("client_initial_secret = %x, want %s", cliSec, wantCliSec)
	}
	if hex.EncodeToString(srvSec) != wantSrvSec {
		t.Fatalf("server_initial_secret = %x, want %s", srvSec, wantSrvSec)
	}

	cp, err := NewPacketProtector(tls.TLS_AES_128_GCM_SHA256, cliSec)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(cp.Key) != "1f369613dd76d5467730efcbe3b1a22d" ||
		hex.EncodeToString(cp.IV) != "fa044b2f42a3fd3b46fb255c" ||
		hex.EncodeToString(cp.HPKey) != "9f50449e04a0e810283a1e9933adedd2" {
		t.Fatalf("client A.1 keys mismatch: key=%x iv=%x hp=%x", cp.Key, cp.IV, cp.HPKey)
	}

	sp, err := NewPacketProtector(tls.TLS_AES_128_GCM_SHA256, srvSec)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sp.Key) != "cf3a5331653c364c88f0f379b6067e37" ||
		hex.EncodeToString(sp.IV) != "0ac1493ca1905853b0bba03e" ||
		hex.EncodeToString(sp.HPKey) != "c206b8d9b9f0f37644430b490eeaa314" {
		t.Fatalf("server A.1 keys mismatch: key=%x iv=%x hp=%x", sp.Key, sp.IV, sp.HPKey)
	}

	// RFC 9001 Appendix A.2 Client Initial
	cliPayload := make([]byte, 1162)
	cryptoFrame := mustHex(t,
		"060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868"+
			"04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578"+
			"616d706c652e636f6dff01000100000a00080006001d00170018001000070005"+
			"04616c706e000500050100000000003300260024001d00209370b2c9caa47fba"+
			"baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400"+
			"0d0010000e0403050306030203080408050806002d00020101001c0002400100"+
			"3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000"+
			"75300901100f088394c8f03e51570806048000ffff")
	copy(cliPayload, cryptoFrame)
	cliHdr := mustHex(t, "c300000001088394c8f03e5157080000449e00000002")
	cliPkt, err := cp.ProtectPacket(cliHdr, 18, 4, cliPayload, 2)
	if err != nil {
		t.Fatalf("ProtectPacket A.2: %v", err)
	}
	wantCliHdr := mustHex(t, "c000000001088394c8f03e5157080000449e7b9aec34")
	if !bytes.Equal(cliPkt[:len(wantCliHdr)], wantCliHdr) {
		t.Fatalf("A.2 protected header = %x, want %x", cliPkt[:len(wantCliHdr)], wantCliHdr)
	}
	if len(cliPkt) != 1200 {
		t.Fatalf("A.2 packet len = %d, want 1200", len(cliPkt))
	}
	wantSample := mustHex(t, "d1b1c98dd7689fb8ec11d242b123dc9b")
	if !bytes.Equal(cliPkt[22:38], wantSample) {
		t.Fatalf("A.2 sample = %x, want %x", cliPkt[22:38], wantSample)
	}
	// Verify UnprotectPacket round-trips A.2 cleanly.
	unp, err := cp.UnprotectPacket(cliPkt, 18, -1)
	if err != nil || unp.FullPN != 2 || !bytes.Equal(unp.Plaintext, cliPayload) {
		t.Fatalf("UnprotectPacket A.2 failed: pn=%d err=%v", unp.FullPN, err)
	}

	// RFC 9001 Appendix A.3 Server Initial
	srvPayload := mustHex(t,
		"02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"+
			"88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"+
			"0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00"+
			"020304")
	srvHdr := mustHex(t, "c1000000010008f067a5502a4262b50040750001")
	srvPkt, err := sp.ProtectPacket(srvHdr, 18, 2, srvPayload, 1)
	if err != nil {
		t.Fatalf("ProtectPacket A.3: %v", err)
	}
	wantSrvHdr := mustHex(t, "cf000000010008f067a5502a4262b5004075c0d9")
	if !bytes.Equal(srvPkt[:len(wantSrvHdr)], wantSrvHdr) {
		t.Fatalf("A.3 protected header = %x, want %x", srvPkt[:len(wantSrvHdr)], wantSrvHdr)
	}
	wantSrvEnd := mustHex(t, "2158407dd074ee")
	if !bytes.Equal(srvPkt[len(srvPkt)-len(wantSrvEnd):], wantSrvEnd) {
		t.Fatalf("A.3 packet tail = %x, want %x", srvPkt[len(srvPkt)-len(wantSrvEnd):], wantSrvEnd)
	}
	unpSrv, err := sp.UnprotectPacket(srvPkt, 18, -1)
	if err != nil || unpSrv.FullPN != 1 || !bytes.Equal(unpSrv.Plaintext, srvPayload) {
		t.Fatalf("UnprotectPacket A.3 failed: pn=%d err=%v", unpSrv.FullPN, err)
	}
}

func TestChaCha20VectorRFC9001A5AndAES256RoundTrip(t *testing.T) {
	sec := mustHex(t, "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
	p, err := NewPacketProtector(tls.TLS_CHACHA20_POLY1305_SHA256, sec)
	if err != nil {
		t.Fatal(err)
	}
	ku, err := DeriveNextTrafficSecret(tls.TLS_CHACHA20_POLY1305_SHA256, sec)
	if err != nil || hex.EncodeToString(ku) != "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9" {
		t.Fatalf("A.5 quic ku mismatch: %x err=%v", ku, err)
	}
	hdr := mustHex(t, "4200bff4")
	pkt, err := p.ProtectPacket(hdr, 1, 3, []byte{0x01}, 654360564)
	if err != nil {
		t.Fatal(err)
	}
	wantPkt := mustHex(t, "4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
	if !bytes.Equal(pkt, wantPkt) {
		t.Fatalf("A.5 packet = %x, want %x", pkt, wantPkt)
	}
	unp, err := p.UnprotectPacket(pkt, 1, 654360560)
	if err != nil || unp.FullPN != 654360564 || !bytes.Equal(unp.Plaintext, []byte{0x01}) {
		t.Fatalf("A.5 unprotect failed: pn=%d pt=%x err=%v", unp.FullPN, unp.Plaintext, err)
	}

	// Verify AES-256-GCM round-trip as well.
	p256, err := NewPacketProtector(tls.TLS_AES_256_GCM_SHA384, sec)
	if err != nil {
		t.Fatal(err)
	}
	pt := []byte("AES-256-GCM QUIC v1 payload test")
	h256 := []byte{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 0x05}
	ct, err := p256.ProtectPacket(h256, 9, 1, pt, 5)
	if err != nil {
		t.Fatal(err)
	}
	u256, err := p256.UnprotectPacket(ct, 9, 4)
	if err != nil || u256.FullPN != 5 || !bytes.Equal(u256.Plaintext, pt) {
		t.Fatalf("AES-256-GCM roundtrip failed: pn=%d err=%v", u256.FullPN, err)
	}
}

func TestTransportParamsCodec(t *testing.T) {
	in := TransportParams{
		OriginalDestConnID:          []byte{1, 2, 3, 4},
		HasOriginalDestConnID:       true,
		MaxIdleTimeoutMs:            30000,
		MaxUDPPayloadSize:           1452,
		HasMaxUDPPayloadSize:        true,
		InitialMaxData:              16 * 1024 * 1024,
		InitialMaxStreamDataBidiLoc: 4 * 1024 * 1024,
		InitialMaxStreamDataBidiRem: 4 * 1024 * 1024,
		InitialMaxStreamDataUni:     1024 * 1024,
		InitialMaxStreamsBidi:       100,
		InitialMaxStreamsUni:        16,
		AckDelayExponent:            3,
		HasAckDelayExponent:         true,
		MaxAckDelayMs:               25,
		HasMaxAckDelay:              true,
		DisableActiveMigration:      true,
		ActiveConnIDLimit:           4,
		HasActiveConnIDLimit:        true,
		InitialSourceConnID:         []byte{9, 8, 7, 6},
		HasInitialSourceConnID:      true,
	}
	raw := EncodeTransportParams(in, true)
	out, err := DecodeTransportParams(raw, true)
	if err != nil {
		t.Fatalf("DecodeTransportParams failed: %v", err)
	}
	if !bytes.Equal(out.OriginalDestConnID, in.OriginalDestConnID) ||
		!bytes.Equal(out.InitialSourceConnID, in.InitialSourceConnID) ||
		out.MaxIdleTimeoutMs != 30000 ||
		out.InitialMaxData != in.InitialMaxData ||
		out.InitialMaxStreamsBidi != 100 ||
		!out.DisableActiveMigration ||
		out.ActiveConnIDLimit != 4 {
		t.Fatalf("transport params mismatch: %+v", out)
	}
	// Client must not send server-only params.
	if _, err := DecodeTransportParams(raw, false); err == nil {
		t.Fatal("expected error when client sends server-only transport parameter")
	}
}

func TestDescribeMalformedPacketsNonEmptyFields(t *testing.T) {
	samples := [][]byte{
		{},
		{0xc0},
		{0xc0, 0x00, 0x00},
		{0x40, 0x01, 0x02},
		{0xff, 0x00, 0x00, 0x00, 0x01, 0x19, 0x00}, // CID > 20
	}
	for i, s := range samples {
		sum, fc, fields, isErr := DescribeQUICPacket(s, "", nil)
		if !isErr || fc == "" || sum == "" || len(fields) == 0 {
			t.Fatalf("sample[%d] unexpected result: sum=%q fc=%q fields=%d isErr=%v", i, sum, fc, len(fields), isErr)
		}
		for _, f := range fields {
			if f.Name == "" {
				t.Fatalf("sample[%d] empty field Name in %+v", i, f)
			}
		}
	}
}

func assertAllLogsHaveFields(t *testing.T, label string, logs []core.FrameLog) {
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
			t.Errorf("%s log[%d] %s fc=%q sum=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] has empty Name", label, i, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestEndToEndQUICHandshakeStreamsPingPathProbeAndStop(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("quic plugin not registered")
	}
	port := freeUDPPort(t)
	srvDir := t.TempDir()
	sh := &captureHost{dir: srvDir}
	ch := &captureHost{dir: t.TempDir()}

	srv, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}

	sraw, _ := json.Marshal(map[string]any{
		"host":      "127.0.0.1",
		"port":      port,
		"transport": "udp",
		"alpn":      "protosim-quic",
		"echoMode":  "echo",
	})
	if err := srv.Start(sraw); err != nil {
		t.Fatalf("server start: %v", err)
	}
	craw, _ := json.Marshal(map[string]any{
		"host":               "127.0.0.1",
		"port":               port,
		"transport":          "udp",
		"alpn":               "protosim-quic",
		"insecureSkipVerify": true,
	})
	if err := cli.Start(craw); err != nil {
		_ = srv.Stop()
		t.Fatalf("client start (TLS 1.3 handshake): %v", err)
	}

	// 1. PING
	if _, err := cli.Invoke("ping", nil); err != nil {
		t.Fatalf("ping failed: %v", err)
	}

	// 2. PATH_CHALLENGE / PATH_RESPONSE
	if res, err := cli.Invoke("path_challenge", json.RawMessage(`{"data":"0102030405060708"}`)); err != nil {
		t.Fatalf("path_challenge failed: %v", err)
	} else {
		m := res.(map[string]any)
		if m["token"] != "0102030405060708" {
			t.Fatalf("path_challenge token mismatch: %v", m["token"])
		}
	}

	// 3. Multiple bidirectional streams incl. >4KB multi-packet payload
	smallMsg := "Hello QUIC v1 over TLS 1.3!"
	r1, err := cli.Invoke("send_stream", json.RawMessage(`{"data":"`+smallMsg+`"}`))
	if err != nil {
		t.Fatalf("send_stream small: %v", err)
	}
	if r1.(map[string]any)["responseText"] != smallMsg {
		t.Fatalf("small echo mismatch: %q", r1.(map[string]any)["responseText"])
	}

	bigBuf := make([]byte, 5200)
	for i := range bigBuf {
		bigBuf[i] = byte('A' + (i % 26))
	}
	bigParams, _ := json.Marshal(map[string]any{"data": string(bigBuf)})
	r2, err := cli.Invoke("send_stream", bigParams)
	if err != nil {
		t.Fatalf("send_stream >4KB: %v", err)
	}
	if r2.(map[string]any)["responseText"] != string(bigBuf) {
		t.Fatalf("big echo mismatch: got len=%d want=%d", len(r2.(map[string]any)["responseText"].(string)), len(bigBuf))
	}

	// Verify graceful Stop() returns promptly (<2s)
	_ = cli.Stop()
	done := make(chan error, 1)
	go func() { done <- srv.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server Stop hung (>2s)")
	}

	assertAllLogsHaveFields(t, "quic/server", sh.snapshot())
	assertAllLogsHaveFields(t, "quic/client", ch.snapshot())

	// Verify client Initial datagrams were >= 1200 bytes (RFC 9000 §14.1)
	sawInitial := false
	for _, l := range ch.snapshot() {
		if l.Direction == core.DirTX && l.FC == "INITIAL" {
			sawInitial = true
			for _, f := range l.Fields {
				if f.Name == "QUIC.DatagramSize" {
					sz, err := strconv.Atoi(f.Raw)
					if err != nil || sz < MinInitialDatagramSize {
						t.Fatalf("client Initial datagram size too small: %s (%v)", f.Value, err)
					}
				}
			}
		}
	}
	if !sawInitial {
		t.Fatal("expected at least one TX INITIAL packet log from client")
	}
}

func TestRTTAndAckRangeRecoveryRFC9002(t *testing.T) {
	rtt := newRTTEstimator()
	if rtt.smoothedRTT != kInitialRTT {
		t.Fatalf("initial smoothedRTT = %v, want %v", rtt.smoothedRTT, kInitialRTT)
	}
	now := time.Now()
	rtt.update(20*time.Millisecond, 0, false)
	if rtt.smoothedRTT != 20*time.Millisecond || rtt.rttVar != 10*time.Millisecond {
		t.Fatalf("first RTT sample wrong: srtt=%v rttvar=%v", rtt.smoothedRTT, rtt.rttVar)
	}
	sp := newPNSpace(EncApplication)
	sp.acks.record(0, true, now)
	sp.acks.record(1, true, now)
	sp.acks.record(4, true, now)
	af, ok := sp.acks.buildAckFrame(now, 3, true)
	if !ok || af.LargestAck != 4 || af.FirstRange != 0 || len(af.AckRanges) != 1 || af.AckRanges[0].Gap != 1 || af.AckRanges[0].Length != 1 {
		t.Fatalf("unexpected ACK frame: %+v (ok=%v)", af, ok)
	}
	encoded := EncodeFrame(nil, af)
	decoded, err := DecodeFrames(encoded)
	if err != nil || len(decoded) != 1 || decoded[0].LargestAck != 4 || len(decoded[0].AckRanges) != 1 {
		t.Fatalf("ACK frame roundtrip failed: %+v err=%v", decoded, err)
	}
}
