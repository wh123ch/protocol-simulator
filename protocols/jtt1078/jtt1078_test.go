package jtt1078

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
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

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog, requireTX, requireRX bool) {
	t.Helper()
	var txN, rxN int
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if l.Direction == core.DirTX {
			txN++
		} else {
			rxN++
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] empty Name", label, i, j)
			}
		}
	}
	if requireTX && txN == 0 {
		t.Errorf("%s expected TX logs, got 0", label)
	}
	if requireRX && rxN == 0 {
		t.Errorf("%s expected RX logs, got 0", label)
	}
}

func hasSysFC(logs []core.FrameLog, want string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), strings.ToUpper(want)) {
			return true
		}
	}
	return false
}

func TestHeaderLengthsAndWireFormat(t *testing.T) {
	cases := []struct {
		name      string
		dt        uint8
		pt        uint8
		ts        uint64
		lastI     uint16
		lastF     uint16
		wantHdr   int
		body      []byte
		wantMByte byte
	}{
		{"VideoI", DataTypeVideoI, PTH264, 0x0102030405060708, 1000, 40, 30, []byte{0x00, 0x00, 0x00, 0x01, 0x65}, 0x80 | PTH264},
		{"VideoP", DataTypeVideoP, PTH265, 123456, 400, 40, 30, []byte{0x01, 0x02}, 0x80 | PTH265},
		{"VideoB", DataTypeVideoB, PTH264, 123496, 440, 40, 30, []byte{0xAA}, 0x80 | PTH264},
		{"AudioPCMA", DataTypeAudio, PTG711A, 987654321, 999, 888, 26, []byte{0xD5, 0xD5, 0xD5}, 0x80 | PTG711A},
		{"Transparent", DataTypeTransparent, 0, 55555, 111, 222, 18, []byte("HELLO"), 0x80},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HeaderLen(tc.dt); got != tc.wantHdr {
				t.Fatalf("HeaderLen(%d)=%d want %d", tc.dt, got, tc.wantHdr)
			}
			p := Packet{
				V: 2, P: 0, X: 0, CC: 1, M: 1, PT: tc.pt,
				Seq: 0x1234, SIM: "013912345678", Channel: 2,
				DataType: tc.dt, SubpkgFlag: SubpkgAtomic,
				Timestamp: tc.ts, LastIFrameInterval: tc.lastI, LastFrameInterval: tc.lastF,
				Body: tc.body,
			}
			raw, err := p.Encode()
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if len(raw) != tc.wantHdr+len(tc.body) {
				t.Fatalf("len(raw)=%d want %d", len(raw), tc.wantHdr+len(tc.body))
			}
			if string(raw[0:4]) != "01cd" {
				t.Fatalf("magic=%x want 01cd", raw[0:4])
			}
			if raw[4] != 0x81 {
				t.Fatalf("byte4=%02X want 81", raw[4])
			}
			if raw[5] != tc.wantMByte {
				t.Fatalf("byte5=%02X want %02X", raw[5], tc.wantMByte)
			}
			if binary.BigEndian.Uint16(raw[6:8]) != 0x1234 {
				t.Fatalf("seq mismatch")
			}
			wantBCD := []byte{0x01, 0x39, 0x12, 0x34, 0x56, 0x78}
			if !bytes.Equal(raw[8:14], wantBCD) {
				t.Fatalf("SIM BCD=%x want %x", raw[8:14], wantBCD)
			}
			if raw[14] != 2 || raw[15] != (tc.dt<<4) {
				t.Fatalf("ch/type bytes mismatch: %02X %02X", raw[14], raw[15])
			}
			if tc.dt == DataTypeTransparent {
				if binary.BigEndian.Uint16(raw[16:18]) != uint16(len(tc.body)) {
					t.Fatalf("transparent body len mismatch")
				}
			} else {
				if binary.BigEndian.Uint64(raw[16:24]) != tc.ts {
					t.Fatalf("timestamp mismatch")
				}
				if IsVideoDataType(tc.dt) {
					if binary.BigEndian.Uint16(raw[24:26]) != tc.lastI || binary.BigEndian.Uint16(raw[26:28]) != tc.lastF {
						t.Fatalf("video intervals mismatch")
					}
					if binary.BigEndian.Uint16(raw[28:30]) != uint16(len(tc.body)) {
						t.Fatalf("video body len mismatch")
					}
				} else {
					if binary.BigEndian.Uint16(raw[24:26]) != uint16(len(tc.body)) {
						t.Fatalf("audio body len mismatch")
					}
				}
			}

			dec, rem, err := Decode(raw, MaxBodyLen)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if len(rem) != 0 {
				t.Fatalf("unexpected remain=%d", len(rem))
			}
			if dec.SIM != "013912345678" || dec.Channel != 2 || dec.Seq != 0x1234 || !bytes.Equal(dec.Body, tc.body) {
				t.Fatalf("decoded mismatch: %+v", dec)
			}
			if tc.dt == DataTypeTransparent && dec.Timestamp != 0 {
				t.Fatalf("transparent should have zero timestamp")
			}
			if !IsVideoDataType(tc.dt) && (dec.LastIFrameInterval != 0 || dec.LastFrameInterval != 0) {
				t.Fatalf("non-video should have zero intervals")
			}
			if flds := DescribePacketFields(dec, raw); len(flds) < 8 {
				t.Fatalf("expected rich DescribePacketFields, got %d", len(flds))
			}
		})
	}

	// Reject > 950B body on Encode.
	_, err := (Packet{DataType: DataTypeVideoI, SIM: "1", Channel: 1, Body: make([]byte, MaxBodyLen+1)}).Encode()
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge, got %v", err)
	}
}

func TestSubpackageSplitAndReassembly(t *testing.T) {
	// Exact 950B -> Atomic (1 packet, M=1)
	b950 := bytes.Repeat([]byte{0x5A}, 950)
	pkts, nextSeq, err := SplitSubpackages("13900000001", 1, PTH264, DataTypeVideoI, 100, 100, 40, b950, 10, 950)
	if err != nil || len(pkts) != 1 || nextSeq != 11 {
		t.Fatalf("950B split failed: n=%d next=%d err=%v", len(pkts), nextSeq, err)
	}
	if pkts[0].SubpkgFlag != SubpkgAtomic || pkts[0].M != 1 {
		t.Fatalf("950B should be Atomic M=1, got flag=%d M=%d", pkts[0].SubpkgFlag, pkts[0].M)
	}

	// 2500B -> 3 packets: First(950, M=0), Middle(950, M=0), Last(600, M=1)
	big := make([]byte, 2500)
	for i := range big {
		big[i] = byte(i * 37)
	}
	pkts, nextSeq, err = SplitSubpackages("13900000001", 1, PTH264, DataTypeVideoI, 200, 200, 40, big, 65535, 950)
	if err != nil || len(pkts) != 3 || nextSeq != 2 {
		t.Fatalf("2500B split failed: n=%d next=%d err=%v", len(pkts), nextSeq, err)
	}
	wantFlags := []uint8{SubpkgFirst, SubpkgMiddle, SubpkgLast}
	wantM := []uint8{0, 0, 1}
	wantLens := []int{950, 950, 600}
	wantSeqs := []uint16{65535, 0, 1}
	for i, p := range pkts {
		if p.SubpkgFlag != wantFlags[i] || p.M != wantM[i] || len(p.Body) != wantLens[i] || p.Seq != wantSeqs[i] {
			t.Fatalf("pkt[%d] mismatch: flag=%d M=%d len=%d seq=%d", i, p.SubpkgFlag, p.M, len(p.Body), p.Seq)
		}
	}

	// Interleave an audio packet between video fragments to prove key isolation by (SIM, Channel, DataType).
	aud, _, _ := SplitSubpackages("13900000001", 1, PTG711A, DataTypeAudio, 210, 0, 0, []byte{1, 2, 3, 4}, 500, 950)
	ra := NewReassembler()
	if r := ra.Push(pkts[0]); r.Complete {
		t.Fatalf("first fragment must not complete")
	}
	if r := ra.Push(aud[0]); !r.Complete || !bytes.Equal(r.Frame, []byte{1, 2, 3, 4}) {
		t.Fatalf("interleaved audio failed: %+v", r)
	}
	if r := ra.Push(pkts[1]); r.Complete {
		t.Fatalf("middle fragment must not complete")
	}
	res := ra.Push(pkts[2])
	if !res.Complete || res.FragmentCount != 3 || !bytes.Equal(res.Frame, big) {
		t.Fatalf("reassembly mismatch: complete=%v frags=%d len=%d", res.Complete, res.FragmentCount, len(res.Frame))
	}

	// Seq gap inside fragments must drop incomplete frame.
	ra.Push(pkts[0])
	badLast := pkts[2]
	badLast.Seq = 99
	gapRes := ra.Push(badLast)
	if !gapRes.SeqGap || !gapRes.DroppedIncomplete || gapRes.Complete {
		t.Fatalf("expected seq gap drop, got %+v", gapRes)
	}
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

func TestTCPCoalescingFragmentationAndNoiseResync(t *testing.T) {
	p1, _, _ := SplitSubpackages("013900000001", 1, PTH264, DataTypeVideoI, 1000, 1000, 40, []byte("FRAME1"), 1, 950)
	p2, _, _ := SplitSubpackages("013900000001", 1, PTG711U, DataTypeAudio, 1020, 0, 0, []byte("AUD"), 2, 950)
	p3, _, _ := SplitSubpackages("013900000001", 2, 0, DataTypeTransparent, 0, 0, 0, []byte("TRANSP"), 3, 950)

	// Include false partial prefix 0x30 0x30 0x31 0x63 0x64 before real packet!
	var stream bytes.Buffer
	stream.Write([]byte{0xFF, 0xAA, 0x30}) // noise before p1
	stream.Write(p1[0].Raw)
	stream.Write(p2[0].Raw) // coalesced immediately with p1
	stream.Write([]byte{0x30, 0x31, 0x00, 0xDE, 0xAD})
	stream.Write(p3[0].Raw)

	r := &byteByByteReader{data: stream.Bytes()}
	got1, n1, err := ReadPacket(r, MaxBodyLen)
	if err != nil || !bytes.Equal(n1, []byte{0xFF, 0xAA, 0x30}) || !bytes.Equal(got1.Body, []byte("FRAME1")) {
		t.Fatalf("pkt1 failed: err=%v noise=%x body=%q", err, n1, got1.Body)
	}
	got2, n2, err := ReadPacket(r, MaxBodyLen)
	if err != nil || len(n2) != 0 || !bytes.Equal(got2.Body, []byte("AUD")) {
		t.Fatalf("pkt2 failed: err=%v noise=%x body=%q", err, n2, got2.Body)
	}
	got3, n3, err := ReadPacket(r, MaxBodyLen)
	if err != nil || !bytes.Equal(n3, []byte{0x30, 0x31, 0x00, 0xDE, 0xAD}) || !bytes.Equal(got3.Body, []byte("TRANSP")) {
		t.Fatalf("pkt3 failed: err=%v noise=%x body=%q", err, n3, got3.Body)
	}
}

func TestE2ETCPAndUDPPushExportRelayAndFields(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("jtt1078 not registered")
	}

	// Test optional test video file if present; otherwise verify clean fallback.
	optVideo := filepath.Join("..", "..", "..", "test-videos", "ffmpeg-testsrc.h264")
	if _, err := os.Stat(optVideo); err != nil {
		optVideo = ""
	}
	fallbackSrc := NewAnnexBFrameSource("nonexistent-path-1078.h264", 128, 96, 10, 10)
	if fallbackSrc.Source() != "synth" {
		t.Fatalf("missing file must fall back to synth, got %q", fallbackSrc.Source())
	}

	port := freeTCPPort(t)
	srvDir := t.TempDir()
	sh := &captureHost{dir: srvDir}
	srv, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = TransportBoth
	scfg.RelayEcho = true
	sraw, _ := json.Marshal(scfg)
	if err := srv.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// TCP Client pushing synthetic/file H.264 + G.711 + Transparent.
	chTCP := &captureHost{dir: t.TempDir()}
	cliTCP, err := f.New(core.RoleClient, chTCP)
	if err != nil {
		t.Fatal(err)
	}
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = TransportTCP
	ccfg.SIM = "013911112222"
	ccfg.Channel = 1
	ccfg.H264FilePath = optVideo
	craw, _ := json.Marshal(ccfg)
	if err := cliTCP.Start(craw); err != nil {
		t.Fatal(err)
	}
	defer cliTCP.Stop()

	if _, err := cliTCP.Invoke("push_video", nil); err != nil {
		t.Fatalf("tcp push_video: %v", err)
	}
	if _, err := cliTCP.Invoke("push_video", nil); err != nil {
		t.Fatalf("tcp push_video #2: %v", err)
	}
	if _, err := cliTCP.Invoke("push_audio", nil); err != nil {
		t.Fatalf("tcp push_audio: %v", err)
	}
	if _, err := cliTCP.Invoke("push_transparent", json.RawMessage(`{"data":"AA BB CC DD"}`)); err != nil {
		t.Fatalf("tcp push_transparent: %v", err)
	}
	// Send raw noise + malformed frame to test resync & error Fields coverage.
	if _, err := cliTCP.Invoke("send_raw_hex", json.RawMessage(`{"hex":"DE AD BE EF"}`)); err != nil {
		t.Fatalf("tcp send_raw_hex noise: %v", err)
	}
	// Server-initiated synthetic push back to TCP client.
	if _, err := srv.Invoke("push_synth", json.RawMessage(`{"kind":"video","sim":"013911112222","channel":1}`)); err != nil {
		t.Fatalf("srv push_synth: %v", err)
	}

	// UDP Client on the same port (transport=both).
	chUDP := &captureHost{dir: t.TempDir()}
	cliUDP, err := f.New(core.RoleClient, chUDP)
	if err != nil {
		t.Fatal(err)
	}
	ucfg := DefaultClientConfig()
	ucfg.Host = "127.0.0.1"
	ucfg.Port = port
	ucfg.Transport = TransportUDP
	ucfg.SIM = "013933334444"
	ucfg.Channel = 3
	ucfg.AudioPT = PTG711U
	uraw, _ := json.Marshal(ucfg)
	if err := cliUDP.Start(uraw); err != nil {
		t.Fatal(err)
	}
	defer cliUDP.Stop()
	if _, err := cliUDP.Invoke("push_video", nil); err != nil {
		t.Fatalf("udp push_video: %v", err)
	}
	if _, err := cliUDP.Invoke("push_audio", nil); err != nil {
		t.Fatalf("udp push_audio: %v", err)
	}
	if _, err := cliUDP.Invoke("push_transparent", json.RawMessage(`{"data":"11 22 33"}`)); err != nil {
		t.Fatalf("udp push_transparent: %v", err)
	}

	time.Sleep(200 * time.Millisecond)

	// Export H.264 and WAV from server.
	h264Out := filepath.Join(t.TempDir(), "out.h264")
	wavOut := filepath.Join(t.TempDir(), "out.wav")
	if _, err := srv.Invoke("export_h264", json.RawMessage(`{"path":"`+filepath.ToSlash(h264Out)+`"}`)); err != nil {
		t.Fatalf("export_h264: %v", err)
	}
	if _, err := srv.Invoke("export_wav", json.RawMessage(`{"path":"`+filepath.ToSlash(wavOut)+`"}`)); err != nil {
		t.Fatalf("export_wav: %v", err)
	}
	if fi, err := os.Stat(h264Out); err != nil || fi.Size() < 100 {
		t.Fatalf("exported h264 invalid: err=%v fi=%v", err, fi)
	}
	if fi, err := os.Stat(wavOut); err != nil || fi.Size() <= 44 {
		t.Fatalf("exported wav invalid: err=%v fi=%v", err, fi)
	}

	// Verify server snapshot has both streams and non-zero reassembly & stats.
	snapAny, _ := srv.Invoke("get_snapshot", nil)
	snap := snapAny.(map[string]any)
	streams := snap["streams"].([]StreamView)
	if len(streams) < 2 {
		t.Fatalf("expected >= 2 streams (TCP + UDP), got %d", len(streams))
	}
	stats := snap["stats"].(map[string]any)
	if stats["subpkgReassembled"].(uint64) == 0 {
		t.Fatalf("expected subpkgReassembled > 0, got %+v", stats)
	}
	if stats["transparentFrames"].(uint64) < 2 {
		t.Fatalf("expected >= 2 transparent frames, got %+v", stats)
	}

	// Verify TX/RX Fields audit on server & both clients.
	assertAllTXRXHaveFields(t, "server", sh.snapshot(), true, true)
	assertAllTXRXHaveFields(t, "tcp-client", chTCP.snapshot(), true, true)
	assertAllTXRXHaveFields(t, "udp-client", chUDP.snapshot(), true, true)

	// Verify config file persisted cleanly in ConfigDir.
	cfgPath := filepath.Join(srvDir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected persisted config file %s: %v", cfgPath, err)
	}

	// Stop promptness check (< 2s) with active TCP client connected.
	done := make(chan error, 1)
	go func() { done <- srv.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server Stop() hung (>2s) with active TCP client!")
	}
	slogs := sh.snapshot()
	for _, want := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysFC(slogs, want) {
			t.Errorf("server missing SYS %s log", want)
		}
	}
}

func TestFaultInjectionAndSeqGap(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = TransportTCP
	cfg.RelayEcho = true
	cfg.Governance.FaultRules = []core.FaultRule{
		{ID: "drop-tr", Enabled: true, Op: "TRANSPARENT", Action: core.FaultDrop, Remaining: 1},
		{ID: "err-aud", Enabled: true, Op: "AUDIO", Action: core.FaultErrorCode, ErrorCode: "E_TEST", Remaining: 1},
		{ID: "disc-p", Enabled: true, Op: "VIDEO_P", Action: core.FaultDisconnect, Remaining: 1},
	}
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Send Seq 9 (allowed video I -> establishes baseline seq),
	// Seq 10 (transparent -> drop), Seq 12 (audio -> error_code),
	// Seq 13 (video I -> OK, detects seq gap 10..12 => +3), Seq 14 (video P -> disconnect)
	vi0, _, _ := SplitSubpackages("013900009999", 1, PTH264, DataTypeVideoI, 80, 80, 40, []byte{0, 0, 1, 0x65}, 9, 950)
	tr, _, _ := SplitSubpackages("013900009999", 1, 0, DataTypeTransparent, 0, 0, 0, []byte("DROP"), 10, 950)
	aud, _, _ := SplitSubpackages("013900009999", 1, PTG711A, DataTypeAudio, 100, 0, 0, []byte{1, 2}, 12, 950)
	vi, _, _ := SplitSubpackages("013900009999", 1, PTH264, DataTypeVideoI, 120, 120, 40, []byte{0, 0, 1, 0x65}, 13, 950)
	vp, _, _ := SplitSubpackages("013900009999", 1, PTH264, DataTypeVideoP, 160, 40, 40, []byte{0, 0, 1, 0x41}, 14, 950)
	_, _ = conn.Write(vi0[0].Raw)
	_, _ = conn.Write(tr[0].Raw)
	_, _ = conn.Write(aud[0].Raw)
	_, _ = conn.Write(vi[0].Raw)
	time.Sleep(100 * time.Millisecond)
	_, _ = conn.Write(vp[0].Raw)
	time.Sleep(150 * time.Millisecond)

	snap := srv.SnapshotMap()
	stats := snap["stats"].(map[string]any)
	if stats["faultHits"].(uint64) < 3 {
		t.Fatalf("expected >= 3 fault hits, got %+v", stats)
	}
	if stats["droppedFrames"].(uint64) < 1 {
		t.Fatalf("expected droppedFrames >= 1, got %+v", stats)
	}
	if stats["seqGaps"].(uint64) < 3 {
		t.Fatalf("expected seqGaps >= 3, got %+v", stats)
	}
	assertAllTXRXHaveFields(t, "fault-srv", sh.snapshot(), true, true)
}

func TestUDPOnlyMode(t *testing.T) {
	port := freeUDPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = TransportUDP
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = TransportUDP
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	if _, err := cli.PushTransparent("CA FE BA BE"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	snap := srv.SnapshotMap()
	if snap["stats"].(map[string]any)["transparentFrames"].(uint64) != 1 {
		t.Fatalf("expected 1 transparent frame over UDP, got %+v", snap["stats"])
	}
	assertAllTXRXHaveFields(t, "udp-only-srv", sh.snapshot(), false, true)
	assertAllTXRXHaveFields(t, "udp-only-cli", ch.snapshot(), true, false)
}

func TestIdleTCPDisconnectAndAutoReconnect(t *testing.T) {
	port := freeTCPPort(t)
	sh1 := &captureHost{dir: t.TempDir()}
	srv1 := NewServer(sh1)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = TransportTCP
	if err := srv1.Start(cfg); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = TransportTCP
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	ccfg.AutoPush = false
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	// Client stays completely idle; stop server.
	time.Sleep(120 * time.Millisecond)
	if err := srv1.Stop(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSysFC(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSysFC(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("idle client did NOT emit DISCONNECT SYS log! logs=%+v", ch.snapshot())
	}

	// Restart server on the same port and verify automatic reconnect.
	sh2 := &captureHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	if err := srv2.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(3000 * time.Millisecond)
	for time.Now().Before(deadline) {
		if cli.Status().Connected && cli.Status().ReconnectCount >= 1 && hasSysFC(ch.snapshot(), "RECONNECT") {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !cli.Status().Connected || cli.Status().ReconnectCount < 1 {
		t.Fatalf("client failed to auto-reconnect: %+v", cli.Status())
	}

	// Test manual Reconnect() command.
	if err := cli.Reconnect(); err != nil {
		t.Fatalf("manual Reconnect: %v", err)
	}
	deadline = time.Now().Add(2000 * time.Millisecond)
	for time.Now().Before(deadline) {
		if cli.Status().Connected && cli.Status().ReconnectCount >= 2 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if cli.Status().ReconnectCount < 2 {
		t.Fatalf("manual reconnect did not increment reconnectCount: %+v", cli.Status())
	}

	// Bilingual smoke test.
	t.Cleanup(func() { core.SetLanguage(core.LangZhCN) })
	core.SetLanguage(core.LangEnUS)
	if got := DataTypeName(DataTypeVideoI); got != "Video I-Frame" {
		t.Fatalf("expected English label, got %q", got)
	}
}

func itoa(n int) string {
	return string(bytes.TrimSpace([]byte(jsonNumber(n))))
}

func jsonNumber(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
