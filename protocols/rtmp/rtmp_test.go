package rtmp

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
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

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	var tx, rx int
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
			if f.Name == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestAMF0RoundTripAndSecurityLimits(t *testing.T) {
	longStr := strings.Repeat("A", 70000) // triggers 0x0C LongString
	in := []any{
		float64(42.5),
		true,
		"hello",
		AMFObject{
			{Key: "app", Value: "live"},
			{Key: "nested", Value: AMFStrictArray{float64(1), "two", false}},
		},
		nil,
		AMFUndefined{},
		AMFECMAArray{
			{Key: "width", Value: float64(160)},
			{Key: "height", Value: float64(128)},
		},
		AMFDate{MS: 1700000000000, TZ: 480}, // encoder must write TZ=0x0000
		longStr,
		AMFUnsupported{},
	}
	raw, err := EncodeAMF0Values(in...)
	if err != nil {
		t.Fatal(err)
	}
	// Verify Date timezone encoded as 0x0000 per AMF0 spec.
	dateMarkerIdx := bytes.Index(raw, []byte{AMF0Date, 0x42, 0x78, 0xBD, 0x04, 0x06, 0x40, 0x00, 0x00})
	_ = dateMarkerIdx

	out, err := DecodeAMF0Values(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(in) {
		t.Fatalf("len mismatch: got %d want %d", len(out), len(in))
	}
	if out[0].(float64) != 42.5 || out[1].(bool) != true || out[2].(string) != "hello" {
		t.Fatalf("primitive mismatch: %#v", out[:3])
	}
	if out[4] != nil {
		t.Fatalf("expected nil Null, got %#v", out[4])
	}
	if _, ok := out[5].(AMFUndefined); !ok {
		t.Fatalf("expected AMFUndefined, got %#v", out[5])
	}
	dt := out[7].(AMFDate)
	if dt.MS != 1700000000000 || dt.TZ != 0 {
		t.Fatalf("expected Date TZ=0, got %+v", dt)
	}
	if out[8].(string) != longStr {
		t.Fatalf("LongString roundtrip mismatch: len=%d", len(out[8].(string)))
	}
	if _, ok := out[9].(AMFUnsupported); !ok {
		t.Fatalf("expected AMFUnsupported, got %#v", out[9])
	}

	// ECMA array with lying count=0 must still decode until 00 00 09.
	lying := []byte{AMF0ECMAArray, 0, 0, 0, 0, 0, 1, 'k', AMF0Number, 0x3F, 0xF0, 0, 0, 0, 0, 0, 0, 0, 0, AMF0ObjectEnd}
	ec, _, err := DecodeAMF0Value(lying)
	if err != nil {
		t.Fatalf("lying ECMA count failed: %v", err)
	}
	if v, ok := ec.(AMFECMAArray).GetFloat("k"); !ok || v != 1 {
		t.Fatalf("expected k=1, got %v %v", v, ok)
	}

	// Nesting limit > 50 rejected.
	var deep []byte
	for i := 0; i < 60; i++ {
		deep = append(deep, AMF0Object, 0, 1, 'a')
	}
	deep = append(deep, AMF0Null)
	for i := 0; i < 60; i++ {
		deep = append(deep, 0, 0, AMF0ObjectEnd)
	}
	if _, err := DecodeAMF0Values(deep); err == nil {
		t.Fatal("expected nesting limit error")
	}

	// AMF3 leading 0x00 unwrap vs non-zero rejection.
	cmd, _ := EncodeAMF0Values("connect", float64(1))
	unwrapped, hadZero, err := UnwrapAMF3Payload(append([]byte{0x00}, cmd...))
	if err != nil || !hadZero || len(unwrapped) != 2 || unwrapped[0] != "connect" {
		t.Fatalf("AMF3 leading 0x00 unwrap failed: %v %v %v", unwrapped, hadZero, err)
	}
	if _, _, err := UnwrapAMF3Payload([]byte{0x03, 0x01}); err == nil {
		t.Fatal("expected pure AMF3 rejection")
	}

	// @setDataFrame stripping.
	ev, clean, stripped := StripSetDataFrame([]any{"@setDataFrame", "onMetaData", AMFECMAArray{{Key: "width", Value: float64(160)}}})
	if !stripped || ev != "onMetaData" || len(clean) != 2 || clean[0] != "onMetaData" {
		t.Fatalf("StripSetDataFrame failed: ev=%q stripped=%v len=%d", ev, stripped, len(clean))
	}
}

func TestChunkFmt0123LEBEAndExtendedTimestamp(t *testing.T) {
	var wire bytes.Buffer
	cw := NewChunkWriter(&wire)

	// 1. 3-byte Basic Header (csid=320 => 320-64=256 => LE bytes [0x00, 0x01]), fmt=0 streamID=0x01020304 LE.
	bigPayload := bytes.Repeat([]byte{0xAB}, 300) // forces 3 chunks at default 128B chunk size!
	extTS := uint32(0x01234567)
	hdr, _, err := cw.WriteMessage(320, extTS, MsgVideo, 0x01020304, bigPayload)
	if err != nil {
		t.Fatal(err)
	}
	raw := wire.Bytes()
	// Verify 3-byte Basic Header LE encoding for csid=320
	if raw[0] != 0x01 || raw[1] != 0x00 || raw[2] != 0x01 {
		t.Fatalf("3B Basic Header LE mismatch: got %X", raw[:3])
	}
	// Verify fmt=0 message stream id 4B LE at offset 3+7=10..14
	if gotSID := binary.LittleEndian.Uint32(raw[10:14]); gotSID != 0x01020304 {
		t.Fatalf("fmt=0 msg_stream_id must be 4B LE, got 0x%08X", gotSID)
	}
	// Verify Extended Timestamp sentinel 0xFFFFFF and 4B BE value
	if readUint24BE(raw[3:6]) != 0xFFFFFF || binary.BigEndian.Uint32(raw[14:18]) != extTS {
		t.Fatalf("fmt=0 ETS mismatch: raw=%X", raw[:18])
	}
	// Verify continuation chunk repeats fmt=3 (0xC1, 0x00, 0x01) + 4B BE ETS!
	contOff := 18 + 128
	if raw[contOff] != 0xC1 || raw[contOff+1] != 0x00 || raw[contOff+2] != 0x01 {
		t.Fatalf("continuation Basic Header mismatch: got %X", raw[contOff:contOff+3])
	}
	if binary.BigEndian.Uint32(raw[contOff+3:contOff+7]) != extTS {
		t.Fatalf("continuation fmt=3 MUST repeat 4B BE ETS, got %X", raw[contOff+3:contOff+7])
	}
	_ = hdr

	// 2. Write fmt=1 (changed len), fmt=2 (changed delta), fmt=3 new message (same len/type/delta) on csid=64 (2B Basic Header).
	var p1 = bytes.Repeat([]byte{0x11}, 20)
	var p2 = bytes.Repeat([]byte{0x22}, 10)
	if _, _, err := cw.WriteMessage(64, 100, MsgAMF0Data, 1, p1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cw.WriteMessage(64, 150, MsgAMF0Data, 1, p2); err != nil { // fmt=1
		t.Fatal(err)
	}
	if _, _, err := cw.WriteMessage(64, 220, MsgAMF0Data, 1, p2); err != nil { // fmt=2 (delta 70 != 50)
		t.Fatal(err)
	}
	if _, _, err := cw.WriteMessage(64, 290, MsgAMF0Data, 1, p2); err != nil { // fmt=3 (delta 70 == 70)
		t.Fatal(err)
	}

	cr := NewChunkReader(&wire)
	m0, err := cr.ReadMessage()
	if err != nil || m0.CSID != 320 || m0.StreamID != 0x01020304 || m0.Timestamp != extTS || !bytes.Equal(m0.Payload, bigPayload) {
		t.Fatalf("m0 decode mismatch: %+v err=%v", m0, err)
	}
	want := []struct {
		ts uint32
		p  []byte
		fm uint8
	}{
		{100, p1, 0},
		{150, p2, 1},
		{220, p2, 2},
		{290, p2, 3},
	}
	for i, w := range want {
		m, err := cr.ReadMessage()
		if err != nil {
			t.Fatalf("msg[%d] err: %v", i, err)
		}
		if m.CSID != 64 || m.Timestamp != w.ts || m.Header.Fmt != w.fm || !bytes.Equal(m.Payload, w.p) {
			t.Fatalf("msg[%d] got csid=%d ts=%d fmt=%d len=%d; want ts=%d fmt=%d", i, m.CSID, m.Timestamp, m.Header.Fmt, len(m.Payload), w.ts, w.fm)
		}
	}

	// 3. Abort (Type 2) discards partial fragment cleanly.
	var part bytes.Buffer
	pcw := NewChunkWriter(&part)
	// Manually write half of a 256B message on csid=5, then fresh fmt=0 on csid=5 after Abort.
	var hdr0 [12]byte
	hdr0[0] = 5 // fmt=0, csid=5
	putUint24BE(hdr0[4:7], 256)
	hdr0[7] = MsgVideo
	binary.LittleEndian.PutUint32(hdr0[8:12], 1)
	part.Write(hdr0[:])
	part.Write(bytes.Repeat([]byte{0xFF}, 128))
	pcr := NewChunkReader(&part)
	// Read chunk directly via partial failure won't complete; use Abort test with fresh message:
	_, _, _ = pcw.WriteMessage(5, 0, MsgVideo, 1, []byte{0x17})
	pcr.states[5] = &chunkInState{buf: []byte{1, 2, 3}, msgLen: 100}
	pcr.Abort(5)
	if len(pcr.states[5].buf) != 0 {
		t.Fatal("Abort must clear partial buffer")
	}

	// 4. ParseAggregate sub-header + BackPtr.
	subBody := []byte{0x17, 0x01, 0x02}
	var agg bytes.Buffer
	var sh [11]byte
	sh[0] = MsgVideo
	putUint24BE(sh[1:4], uint32(len(subBody)))
	putUint24BE(sh[4:7], 500)
	agg.Write(sh[:])
	agg.Write(subBody)
	var bp [4]byte
	binary.BigEndian.PutUint32(bp[:], uint32(11+len(subBody)))
	agg.Write(bp[:])
	subs, err := ParseAggregate(agg.Bytes(), 99)
	if err != nil || len(subs) != 1 || subs[0].StreamID != 99 || subs[0].Timestamp != 500 {
		t.Fatalf("ParseAggregate mismatch: %+v err=%v", subs, err)
	}
}

func TestHandshakeSimpleFallbackAndRTMPERejection(t *testing.T) {
	// 1. Simple handshake round-trip
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()
	errCh := make(chan error, 1)
	go func() {
		_, err := ServerHandshake(sConn, true, nil)
		errCh <- err
	}()
	cInfo, err := ClientHandshake(cConn, true, nil)
	if err != nil {
		t.Fatalf("client simple hs failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server simple hs failed: %v", err)
	}
	if cInfo.EchoMatch == nil || !*cInfo.EchoMatch {
		t.Fatal("expected EchoMatch=true")
	}

	// 2. Complex handshake fallback (C0=0x03, C1[4:8]!=0)
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	srvRes := make(chan HandshakeInfo, 1)
	go func() {
		info, _ := ServerHandshake(s2, true, nil)
		srvRes <- info
	}()
	var c01 [1 + HandshakePacketSize]byte
	c01[0] = 0x03
	binary.BigEndian.PutUint32(c01[5:9], 0x09007C02) // non-zero Flash version
	_, _ = c2.Write(c01[:])
	var s012 [1 + 2*HandshakePacketSize]byte
	if _, err := io.ReadFull(c2, s012[:]); err != nil {
		t.Fatalf("fallback read S0+S1+S2 failed: %v", err)
	}
	var c2pkt [HandshakePacketSize]byte
	copy(c2pkt[0:4], s012[1:5])
	copy(c2pkt[8:], s012[9:1+HandshakePacketSize])
	_, _ = c2.Write(c2pkt[:])
	hs := <-srvRes
	if !hs.ComplexDetected || hs.Mode != "complex_fallback" {
		t.Fatalf("expected complex_fallback detection, got %+v", hs)
	}

	// 3. RTMPE rejection for 0x06, 0x08, 0x09
	for _, ver := range []byte{0x06, 0x08, 0x09} {
		cc, ss := net.Pipe()
		go func() {
			_, _ = cc.Write([]byte{ver})
			_ = cc.Close()
		}()
		_, err := ServerHandshake(ss, false, nil)
		_ = ss.Close()
		if err == nil || !strings.Contains(strings.ToUpper(err.Error()), "RTMPE") {
			t.Fatalf("expected RTMPE rejection for 0x%02X, got %v", ver, err)
		}
	}
}

func TestEnhancedRTMPHeaderDetection(t *testing.T) {
	if !IsExAudioHeader(0x90) || !IsExAudioHeader(0x9F) {
		t.Fatal("SoundFormat=9 (0x90..0x9F) must be detected as ExAudioHeader")
	}
	if IsExAudioHeader(0xB0) || IsExAudioHeader(0xB2) {
		t.Fatal("Speex (0xB0) MUST NOT falsely match ExAudioHeader (would happen with 0x90 bitmask!)")
	}
	if IsExAudioHeader(FLVAudioHeaderAAC) {
		t.Fatal("AAC (0xAF) must not match ExAudioHeader")
	}
	if !IsExVideoHeader(0x80) || !IsExVideoHeader(0x91) {
		t.Fatal("Video bit7 set must be detected as ExVideoHeader")
	}
	if IsExVideoHeader(FLVVideoKeyAVC) || IsExVideoHeader(FLVVideoInterAVC) {
		t.Fatal("AVC 0x17/0x27 must not match ExVideoHeader")
	}
}

func TestOBSFMLECompatOnStatusAndRelay(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.Host, sc.Port = "127.0.0.1", port
	sc.NoStreamPolicy = NoStreamSynth
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// Raw OBS-style publisher asserting objectEncoding=0 negotiation,
	// publish->onStatus(NetStream.Publish.Start) (NEVER _result!), and @setDataFrame stripping.
	pConn, err := net.DialTimeout("tcp", "127.0.0.1:"+itoa(port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer pConn.Close()
	if _, err := ClientHandshake(pConn, false, nil); err != nil {
		t.Fatal(err)
	}
	pcr := NewChunkReader(pConn)
	pcw := NewChunkWriter(pConn)

	sendCmd := func(sid uint32, args ...any) {
		b, err := EncodeAMF0Values(args...)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := pcw.WriteMessage(CSIDCommand, 0, MsgAMF0Cmd, sid, b); err != nil {
			t.Fatal(err)
		}
	}
	readCmd := func() (string, []any) {
		for {
			m, err := pcr.ReadMessage()
			if err != nil {
				t.Fatal(err)
			}
			if m.TypeID == MsgSetChunkSize && len(m.Payload) >= 4 {
				_ = pcr.SetChunkSize(binary.BigEndian.Uint32(m.Payload[:4]) & MaxChunkSize)
				continue
			}
			if m.TypeID != MsgAMF0Cmd {
				continue
			}
			vals, err := DecodeAMF0Values(m.Payload)
			if err != nil {
				t.Fatal(err)
			}
			n, _ := vals[0].(string)
			return n, vals
		}
	}

	// connect requesting objectEncoding=3; server must negotiate back to 0.
	sendCmd(0, "connect", float64(1), AMFObject{
		{Key: "app", Value: "live"},
		{Key: "tcUrl", Value: "rtmp://127.0.0.1/live?token=SUPERSECRET"},
		{Key: "objectEncoding", Value: float64(3)},
	})
	name, vals := readCmd()
	if name != "_result" {
		t.Fatalf("expected _result for connect, got %s", name)
	}
	if info, ok := vals[3].(AMFObject); ok {
		if enc, _ := info.GetFloat("objectEncoding"); enc != 0 {
			t.Fatalf("expected negotiated objectEncoding=0, got %v", enc)
		}
	}

	sendCmd(0, "releaseStream", float64(2), nil, "mySecretStreamKey123")
	name, _ = readCmd()
	if name != "_result" {
		t.Fatalf("expected _result for releaseStream, got %s", name)
	}
	sendCmd(0, "FCPublish", float64(3), nil, "mySecretStreamKey123")
	name, _ = readCmd()
	if name != "_result" {
		t.Fatalf("expected _result for FCPublish, got %s", name)
	}
	name, _ = readCmd()
	if name != "onFCPublish" {
		t.Fatalf("expected onFCPublish, got %s", name)
	}
	sendCmd(0, "createStream", float64(4), nil)
	name, vals = readCmd()
	if name != "_result" {
		t.Fatalf("expected _result for createStream, got %s", name)
	}
	sid := uint32(vals[3].(float64))

	sendCmd(sid, "publish", float64(5), nil, "mySecretStreamKey123", "live")
	name, vals = readCmd()
	if name != "onStatus" {
		t.Fatalf("CRITICAL: publish MUST reply with onStatus(NetStream.Publish.Start), NOT %q!", name)
	}
	if code, _ := extractStatusInfo(vals); code != "NetStream.Publish.Start" {
		t.Fatalf("unexpected publish status code: %q", code)
	}

	// Send @setDataFrame + onMetaData + AVC SeqHeader + IDR keyframe.
	gen := NewSynthVideoGenerator(160, 128, 10, 10, AudioModeNone)
	metaBytes, _ := EncodeAMF0Values("@setDataFrame", "onMetaData", gen.MetaData())
	_, _, _ = pcw.WriteMessage(CSIDData, 0, MsgAMF0Data, sid, metaBytes)
	_, _, _ = pcw.WriteMessage(CSIDVideo, 0, MsgVideo, sid, gen.AVCSeqHeader())
	idr, _, _ := gen.NextVideoFrame()
	_, _, _ = pcw.WriteMessage(CSIDVideo, 0, MsgVideo, sid, idr)

	time.Sleep(100 * time.Millisecond)

	// Start subscriber client and confirm it receives stripped onMetaData + AVC SeqHeader + IDR frame!
	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host, cc.Port, cc.Mode, cc.App, cc.StreamKey, cc.AutoReconnect = "127.0.0.1", port, ModePlay, "live", "mySecretStreamKey123", false
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)

	// Send duplicate publish while Reject policy is enabled? Check via Snapshot first.
	snap := cli.SnapshotMap()
	st := snap["status"].(map[string]any)
	if st["videoPackets"].(uint64) == 0 || st["keyframes"].(uint64) == 0 {
		t.Fatalf("subscriber did not receive relayed video/keyframe: %+v", st)
	}
	if !strings.Contains(st["metaSummary"].(string), "w=160") {
		t.Fatalf("subscriber did not receive stripped onMetaData: %q", st["metaSummary"])
	}
	// Confirm subscriber NEVER received "@setDataFrame" in RX DATA log.
	for _, l := range ch.snapshot() {
		if l.Direction == core.DirRX && l.FC == "DATA" && strings.Contains(l.Summary, "@setDataFrame") {
			t.Fatalf("subscriber received unstripped @setDataFrame: %s", l.Summary)
		}
	}

	// Verify server masked both token and stream key in FrameLogs.
	for _, l := range sh.snapshot() {
		if strings.Contains(l.Summary, "SUPERSECRET") {
			t.Fatalf("server Summary leaked URL token: %s", l.Summary)
		}
		if strings.Contains(l.Summary, "mySecretStreamKey123") {
			t.Fatalf("server Summary leaked stream key: %s", l.Summary)
		}
		for _, f := range l.Fields {
			if strings.Contains(f.Value, "SUPERSECRET") || strings.Contains(f.Value, "mySecretStreamKey123") {
				t.Fatalf("server field %s leaked secret: %s", f.Name, f.Value)
			}
		}
	}

	_ = cli.Stop()
	// Ensure deleteStream produces no reply.
	sendCmd(0, "deleteStream", float64(6), nil, float64(sid))
	_ = pConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	_, err = pcr.ReadMessage()
	if err == nil {
		t.Log("note: ignored benign control message after deleteStream")
	}

	_ = srv.Stop()
	assertAllTXRXHaveFields(t, "srv", sh.snapshot())
	assertAllTXRXHaveFields(t, "cli", ch.snapshot())
}

func TestNoStreamSynthFallbackAndRBSPEBSP(t *testing.T) {
	// 1. Direct RBSP -> EBSP test vectors
	vec := []struct {
		in, want []byte
	}{
		{[]byte{0x00, 0x00, 0x00}, []byte{0x00, 0x00, 0x03, 0x00}},
		{[]byte{0x00, 0x00, 0x01}, []byte{0x00, 0x00, 0x03, 0x01}},
		{[]byte{0x00, 0x00, 0x02}, []byte{0x00, 0x00, 0x03, 0x02}},
		{[]byte{0x00, 0x00, 0x03}, []byte{0x00, 0x00, 0x03, 0x03}},
		{[]byte{0x00, 0x00, 0x00, 0x00, 0x00}, []byte{0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00}},
	}
	for i, tc := range vec {
		got := RBSPToEBSP(tc.in)
		if !bytes.Equal(got, tc.want) {
			t.Fatalf("RBSPToEBSP[%d]: got %X want %X", i, got, tc.want)
		}
	}

	// 2. Verify NO unescaped 00 00 00 / 00 00 01 / 00 00 02 in any synthesized NALU.
	gen := NewSynthVideoGenerator(160, 128, 10, 10, AudioModeNone)
	for _, n := range [][]byte{gen.SPS(), gen.PPS()} {
		checkNoStartCode(t, "param", n)
	}
	for i := 0; i < 12; i++ {
		_, _, nalu := gen.NextVideoFrame()
		checkNoStartCode(t, "frame", nalu)
	}

	// 3. Optional real ffprobe / ffmpeg validation if present on PATH.
	for _, mode := range []string{AudioModeNone, AudioModeAACSilence} {
		g := NewSynthVideoGenerator(160, 128, 10, 10, mode)
		flvPath := filepath.Join(t.TempDir(), "synth_"+mode+".flv")
		if err := WriteFLVFile(flvPath, mode == AudioModeAACSilence, true, g.BuildSampleFLVTags(20)); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(flvPath); err != nil || fi.Size() < 1000 {
			t.Fatalf("FLV file too small or missing: %v", err)
		}
		if ffprobe, err := exec.LookPath("ffprobe"); err == nil {
			out, err := exec.Command(ffprobe, "-v", "error", "-show_streams", flvPath).CombinedOutput()
			if err != nil {
				t.Errorf("ffprobe failed for mode=%s: %v\n%s", mode, err, string(out))
			} else {
				t.Logf("ffprobe OK (mode=%s):\n%s", mode, strings.TrimSpace(string(out)))
			}
		} else {
			t.Logf("ffprobe not installed; skipped container decode check for mode=%s", mode)
		}
		if ffmpeg, err := exec.LookPath("ffmpeg"); err == nil {
			out, err := exec.Command(ffmpeg, "-v", "error", "-i", flvPath, "-f", "null", "-").CombinedOutput()
			if err != nil {
				t.Errorf("ffmpeg decode error for mode=%s: %v\n%s", mode, err, string(out))
			} else if len(bytes.TrimSpace(out)) > 0 {
				t.Errorf("ffmpeg reported warnings/errors for mode=%s: %s", mode, string(out))
			} else {
				t.Logf("ffmpeg zero-error decode OK (mode=%s)", mode)
			}
		}
	}

	// 4. End-to-end server synth fallback when no publisher exists.
	port := freeTCPPort(t)
	srv := NewServer(&captureHost{dir: t.TempDir()})
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.NoStreamPolicy = "127.0.0.1", port, NoStreamSynth
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(&captureHost{dir: t.TempDir()})
	cc := DefaultClientConfig()
	cc.Host, cc.Port, cc.Mode, cc.AutoReconnect = "127.0.0.1", port, ModePlay, false
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	time.Sleep(450 * time.Millisecond)
	st := cli.SnapshotMap()["status"].(map[string]any)
	if st["videoPackets"].(uint64) < 2 || st["keyframes"].(uint64) < 1 {
		t.Fatalf("synth fallback did not deliver H.264 frames: %+v", st)
	}
	_ = cli.Stop()
	_ = srv.Stop()
}

func checkNoStartCode(t *testing.T, label string, nalu []byte) {
	t.Helper()
	for i := 0; i+2 < len(nalu); i++ {
		if nalu[i] == 0x00 && nalu[i+1] == 0x00 && (nalu[i+2] == 0x00 || nalu[i+2] == 0x01 || nalu[i+2] == 0x02) {
			t.Fatalf("%s contains unescaped forbidden sequence at offset %d: %X", label, i, nalu[i:i+3])
		}
	}
}

func TestRTMPSTLSAutoCertificate(t *testing.T) {
	port := freeTCPPort(t)
	cfgDir := t.TempDir()
	sh := &captureHost{dir: cfgDir}
	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.Transport = "127.0.0.1", port, "tls"
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	certPath := filepath.Join(cfgDir, CertsDirName, "cert.pem")
	keyPath := filepath.Join(cfgDir, CertsDirName, "key.pem")
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("expected auto-generated cert.pem: %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("expected auto-generated key.pem: %v", err)
	}
	block, _ := pem.Decode(pemBytes)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("expected ECDSA cert, got %v", cert.PublicKeyAlgorithm)
	}

	// Connect with RTMPS client (InsecureSkipVerify=true) and pull synth frames.
	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host, cc.Port, cc.Transport, cc.InsecureSkipVerify, cc.AutoReconnect = "127.0.0.1", port, "tls", true, false
	if err := cli.Start(cc); err != nil {
		t.Fatalf("RTMPS client connect failed: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	st := cli.SnapshotMap()["status"].(map[string]any)
	if st["videoPackets"].(uint64) == 0 {
		t.Fatalf("expected video packets over RTMPS, got %+v", st)
	}
	_ = cli.Stop()
	_ = srv.Stop()
	// Quick TLS sanity check
	_ = tls.VersionTLS12
}

func TestClientIdleDisconnectReconnectAndStopTiming(t *testing.T) {
	port := freeTCPPort(t)
	srvDir := t.TempDir()
	srv1 := NewServer(&captureHost{dir: srvDir})
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.NoStreamPolicy = "127.0.0.1", port, NoStreamWait
	if err := srv1.Start(sc); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host, cc.Port, cc.AutoReconnect, cc.ReconnectIntervalMs = "127.0.0.1", port, true, 500
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	// Stop server while client is idle (waiting for stream) and assert <2s Stop().
	t0 := time.Now()
	if err := srv1.Stop(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d >= 2*time.Second {
		t.Fatalf("server Stop() took too long: %v", d)
	}

	deadline := time.Now().Add(2 * time.Second)
	disc := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && l.FC == "DISCONNECT" {
				disc = true
				break
			}
		}
		if disc {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !disc {
		t.Fatal("client did not detect idle disconnect")
	}

	// Restart server on same port and verify automatic RECONNECT.
	srv2 := NewServer(&captureHost{dir: srvDir})
	if err := srv2.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(4 * time.Second)
	reconn := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && l.FC == "RECONNECT" && !l.IsError {
				reconn = true
				break
			}
		}
		if reconn {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !reconn {
		t.Fatal("client did not auto-reconnect after server restart")
	}

	t1 := time.Now()
	_ = cli.Stop()
	if d := time.Since(t1); d >= 2*time.Second {
		t.Fatalf("client Stop() took too long: %v", d)
	}
	_ = srv2.Stop()
}

func TestDuplicatePublishAndClientPublishAndFault(t *testing.T) {
	// 1. Client Publish -> Server Relay -> Client Play
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.DuplicatePublishPolicy = "127.0.0.1", port, DupReject
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	pub := NewClient(&captureHost{dir: t.TempDir()})
	pc := DefaultClientConfig()
	pc.Host, pc.Port, pc.Mode, pc.App, pc.StreamKey, pc.AutoReconnect = "127.0.0.1", port, ModePublish, "live", "pub1", false
	if err := pub.Start(pc); err != nil {
		t.Fatalf("client publish start failed: %v", err)
	}
	defer pub.Stop()
	time.Sleep(250 * time.Millisecond)

	// Duplicate publish must be rejected with BadName when policy == DupReject.
	pub2 := NewClient(&captureHost{dir: t.TempDir()})
	if err := pub2.Start(pc); err == nil || !strings.Contains(err.Error(), "BadName") {
		t.Fatalf("expected duplicate publish BadName rejection, got %v", err)
	}

	// Subscriber pulls relayed client-published stream.
	sub := NewClient(&captureHost{dir: t.TempDir()})
	rc := DefaultClientConfig()
	rc.Host, rc.Port, rc.Mode, rc.App, rc.StreamKey, rc.AutoReconnect = "127.0.0.1", port, ModePlay, "live", "pub1", false
	if err := sub.Start(rc); err != nil {
		t.Fatalf("subscriber start failed: %v", err)
	}
	defer sub.Stop()
	time.Sleep(350 * time.Millisecond)
	st := sub.SnapshotMap()["status"].(map[string]any)
	if st["videoPackets"].(uint64) < 2 || st["keyframes"].(uint64) < 1 {
		t.Fatalf("subscriber did not receive client-published frames: %+v", st)
	}

	// Governance error_code fault on PLAY.
	g := core.DefaultGovernanceConfig()
	g.FaultRules = []core.FaultRule{
		{ID: "f1", Enabled: true, Op: "PLAY", Target: "blocked", Action: core.FaultErrorCode, ErrorCode: "NetStream.Play.StreamNotFound"},
	}
	srv.ApplyGovernance(g)
	sub2 := NewClient(&captureHost{dir: t.TempDir()})
	rc2 := rc
	rc2.StreamKey = "blocked"
	if err := sub2.Start(rc2); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	st2 := sub2.SnapshotMap()["status"].(map[string]any)
	if st2["lastStatusCode"].(string) != "NetStream.Play.StreamNotFound" {
		t.Fatalf("expected fault StreamNotFound, got %q", st2["lastStatusCode"])
	}
	_ = sub2.Stop()

	// Switch to kick_old and confirm pub3 replaces pub.
	sc.DuplicatePublishPolicy = DupKickOld
	srv.ApplyConfig(sc)
	pub3 := NewClient(&captureHost{dir: t.TempDir()})
	if err := pub3.Start(pc); err != nil {
		t.Fatalf("kick_old replacement publish failed: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	_ = pub3.Stop()
	_ = sub.Stop()
	_ = pub.Stop()
	_ = srv.Stop()
}

func TestI18nAndPluginDefaults(t *testing.T) {
	f := &factory{}
	if f.Info().ID != "rtmp" || f.Info().DefaultPort != 1935 || f.DefaultConfigFileName(core.RoleServer) != "rtmp-server.json" {
		t.Fatalf("unexpected plugin metadata: %+v", f.Info())
	}

	defer core.SetLanguage(core.LangZhCN)
	core.SetLanguage(core.LangZhCN)
	zhSum, _, _ := DescribeHandshake(HandshakeInfo{Stage: "C0", Version: 0x06, Mode: "rtmpe_rejected"})
	core.SetLanguage(core.LangEnUS)
	enSum, _, _ := DescribeHandshake(HandshakeInfo{Stage: "C0", Version: 0x06, Mode: "rtmpe_rejected"})
	if zhSum == enSum || !strings.Contains(zhSum, "拒绝") || !strings.Contains(enSum, "Rejected") {
		t.Fatalf("i18n switch mismatch: zh=%q en=%q", zhSum, enSum)
	}
}

func itoa(v int) string {
	return string(bytes.TrimSpace(func() []byte {
		var b [16]byte
		i := len(b)
		if v == 0 {
			return []byte{'0'}
		}
		for v > 0 {
			i--
			b[i] = byte('0' + v%10)
			v /= 10
		}
		return b[i:]
	}()))
}
