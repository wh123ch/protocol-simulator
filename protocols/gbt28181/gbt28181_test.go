package gbt28181

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
	"protosim/core/rtp"
)

type testHost struct {
	mu   sync.Mutex
	dir  string
	logs []core.FrameLog
}

func (h *testHost) Emit(event string, payload any) {}
func (h *testHost) NotifyStopped(reason string)    {}
func (h *testHost) ConfigDir() string              { return h.dir }
func (h *testHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.FrameLog(nil), h.logs...)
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

func assertTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has empty Fields", label, i, l.Direction, l.FC, l.Summary)
		}
		for j, f := range l.Fields {
			if strings.TrimSpace(f.Name) == "" {
				t.Errorf("%s log[%d] field[%d] has empty Name", label, i, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected TX>0 and RX>0, got TX=%d RX=%d", label, tx, rx)
	}
}

func assertNoSecretLeak(t *testing.T, label string, logs []core.FrameLog, secretHash string) {
	t.Helper()
	if secretHash == "" {
		return
	}
	lowerSecret := strings.ToLower(secretHash)
	for i, l := range logs {
		if rawBytes, err := core.ParseHexString(l.RawHex); err == nil {
			if strings.Contains(strings.ToLower(string(rawBytes)), lowerSecret) {
				t.Errorf("%s log[%d] RawHex leaked digest response hash!", label, i)
			}
		}
		for _, f := range l.Fields {
			if strings.Contains(strings.ToLower(f.Value), lowerSecret) {
				t.Errorf("%s log[%d] field %q leaked digest response hash!", label, i, f.Name)
			}
		}
	}
}

func TestPTZCodecAndChecksum(t *testing.T) {
	up := BuildPTZAction("up", 0x40, 0x30, 0, 0)
	if len(up.Hex) != 16 || !strings.HasPrefix(up.Hex, "A50F0108") {
		t.Fatalf("unexpected PTZ hex: %s", up.Hex)
	}
	parsed, err := ParsePTZCmd(up.Hex)
	if err != nil {
		t.Fatalf("ParsePTZCmd failed: %v", err)
	}
	if parsed.CmdCode != 0x08 || parsed.Param2 != 0x30 {
		t.Fatalf("unexpected parsed PTZ: %+v", parsed)
	}

	// Corrupt last byte (checksum).
	b, _ := hex.DecodeString(up.Hex)
	b[7] ^= 0xFF
	if _, err := ParsePTZCmd(hex.EncodeToString(b)); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
	// Wrong header.
	if _, err := ParsePTZCmd("A40F0100000000B4"); err == nil {
		t.Fatal("expected invalid header error")
	}
	// Preset command.
	preset := BuildPTZAction("preset_call", 0, 0, 0, 3)
	if p2, err := ParsePTZCmd(preset.Hex); err != nil || p2.CmdCode != 0x82 || p2.Param2 != 3 {
		t.Fatalf("preset roundtrip failed: %+v %v", p2, err)
	}
}

func TestGBSDPRoundTrip(t *testing.T) {
	offer := &GBSDP{
		OriginUser:  DefaultServerID,
		SessionName: "Playback",
		URI:         DefaultChannel1ID + ":0",
		IP:          "127.0.0.1",
		Port:        30000,
		Proto:       "TCP/RTP/AVP",
		Direction:   "recvonly",
		Setup:       "passive",
		Connection:  "new",
		StartTime:   "1700000000",
		EndTime:     "1700003600",
		SSRC:        FormatGBSSRC(DefaultRealm, 7, false),
		MediaSpec:   FormatMediaSpec(2, 6, 25, 1, 4000),
	}
	wire := offer.Marshal()
	parsed, err := ParseGBSDP(wire)
	if err != nil {
		t.Fatalf("ParseGBSDP failed: %v", err)
	}
	if parsed.SessionName != "Playback" || !parsed.IsTCP() || parsed.Setup != "passive" || parsed.Port != 30000 {
		t.Fatalf("unexpected parsed SDP: %+v", parsed)
	}
	if parsed.SSRC != offer.SSRC || !strings.HasPrefix(parsed.SSRC, "1") || parsed.SSRCNumber() == 0 {
		t.Fatalf("unexpected SSRC: %s (%d)", parsed.SSRC, parsed.SSRCNumber())
	}
	if parsed.MediaSpec != "v/2/6/25/1/4000a///" || parsed.URI != offer.URI {
		t.Fatalf("unexpected f=/u=: f=%q u=%q", parsed.MediaSpec, parsed.URI)
	}
	fields, err := DescribeGBSDP(wire)
	if err != nil || len(fields) < 5 {
		t.Fatalf("DescribeGBSDP failed: len=%d err=%v", len(fields), err)
	}
}

func TestMANSCDPXMLCodecs(t *testing.T) {
	ka := MarshalKeepalive(10, DefaultDeviceID, "OK")
	if ct, dev, _ := PeekMANSCDP(ka); ct != "Keepalive" || dev != DefaultDeviceID {
		t.Fatalf("Keepalive peek mismatch: %q %q", ct, dev)
	}
	chs := DefaultChannels(DefaultRealm)
	cat := MarshalCatalogResponse(11, DefaultDeviceID, 2, chs)
	var cr CatalogResponse
	if err := unmarshalXML([]byte(cat), &cr); err != nil || cr.SumNum != 2 || cr.DeviceList.Num != 2 || len(cr.DeviceList.Items) != 2 {
		t.Fatalf("Catalog roundtrip failed: err=%v cr=%+v", err, cr)
	}
	di := MarshalDeviceInfoResponse(DeviceInfoResponse{SN: 12, DeviceID: DefaultDeviceID, DeviceName: "Cam", Manufacturer: "PS", Model: "M1", Firmware: "1.0", Channel: 2})
	if ct, _, _ := PeekMANSCDP(di); ct != "DeviceInfo" {
		t.Fatalf("DeviceInfo peek failed: %q", ct)
	}
	ds := MarshalDeviceStatusResponse(DeviceStatusResponse{SN: 13, DeviceID: DefaultDeviceID, DeviceTime: "2027-01-01T00:00:00"})
	if ct, _, _ := PeekMANSCDP(ds); ct != "DeviceStatus" {
		t.Fatalf("DeviceStatus peek failed: %q", ct)
	}
	ptz := BuildPTZAction("right", 0x20, 0, 0, 0)
	dc := MarshalDeviceControlPTZ(14, DefaultChannel1ID, ptz.Hex, 5)
	if ct, dev, phex := PeekMANSCDP(dc); ct != "DeviceControl" || dev != DefaultChannel1ID || phex != ptz.Hex {
		t.Fatalf("DeviceControl peek failed: %q %q %q", ct, dev, phex)
	}
	al := MarshalAlarm(AlarmNotify{SN: 15, DeviceID: DefaultChannel1ID, AlarmDescription: "Motion"})
	if ct, _, _ := PeekMANSCDP(al); ct != "Alarm" {
		t.Fatalf("Alarm peek failed: %q", ct)
	}
}

func TestMPEGPSMuxDemuxAndRFC4571(t *testing.T) {
	synth := newSynthH264Source(128, 96, 10, 10)
	keyAnnexB, isKey := synth.NextFrame()
	if !isKey || len(keyAnnexB) == 0 {
		t.Fatal("expected initial synthetic IDR frame")
	}
	ps := MuxPSFrame(keyAnnexB, 9000, true, 1)
	if len(ps) < 60 || string(ps[:4]) != "\x00\x00\x01\xba" {
		t.Fatalf("missing 0x000001BA pack header: %x", ps[:minInt(len(ps), 8)])
	}
	if !bytes.Contains(ps, []byte{0x00, 0x00, 0x01, 0xBB}) {
		t.Fatal("missing 0x000001BB system header")
	}
	if !bytes.Contains(ps, []byte{0x00, 0x00, 0x01, 0xBC}) {
		t.Fatal("missing 0x000001BC PSM")
	}
	if !bytes.Contains(ps, []byte{0x00, 0x00, 0x01, 0xE0}) {
		t.Fatal("missing 0x000001E0 PES video")
	}
	res := DemuxPS(ps)
	if res.PackHeaders != 1 || res.SystemHeaders != 1 || res.PSMs != 1 || res.PESPackets < 1 {
		t.Fatalf("unexpected PS counts: %+v", res)
	}
	if !res.HasPTS || res.PTS != 9000 {
		t.Fatalf("PTS mismatch: has=%v pts=%d", res.HasPTS, res.PTS)
	}
	if res.SPSCount < 1 || res.PPSCount < 1 || res.IDRCount < 1 {
		t.Fatalf("expected SPS/PPS/IDR from demuxed PS, got SPS=%d PPS=%d IDR=%d", res.SPSCount, res.PPSCount, res.IDRCount)
	}
	if len(res.StreamTypes) == 0 || res.StreamTypes[0] != StreamTypeAVC {
		t.Fatalf("expected H.264 stream_type 0x1B, got %x", res.StreamTypes)
	}

	// Verify RFC 4571 null-packet skip + framing.
	var buf bytes.Buffer
	_, _ = buf.Write([]byte{0x00, 0x00}) // null packet
	rtpPkt := &rtp.Packet{Version: 2, PayloadType: PTPS, SequenceNumber: 1, Timestamp: 9000, SSRC: 100000001, Marker: true, Payload: ps[:minInt(len(ps), 200)]}
	encoded, err := rtpPkt.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteRFC4571(&buf, encoded); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRFC4571(&buf)
	if err != nil || !bytes.Equal(got, encoded) {
		t.Fatalf("RFC 4571 roundtrip failed: err=%v len=%d", err, len(got))
	}

	// Verify optional real H.264 file loads cleanly if present on disk.
	samplePath := `d:\work\协议模拟器\test-videos\ffmpeg-testsrc.h264`
	if _, err := os.Stat(samplePath); err == nil {
		fs, ferr := loadH264FileSource(samplePath)
		if ferr != nil {
			t.Fatalf("loadH264FileSource failed on %s: %v", samplePath, ferr)
		}
		f0, k0 := fs.NextFrame()
		if len(f0) == 0 || !k0 {
			t.Fatalf("expected valid keyframe from %s", samplePath)
		}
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

func TestTCPFramingCoalescingAndByteByByte(t *testing.T) {
	m1 := Message{Method: "MESSAGE", URI: "sip:" + DefaultServerID + "@" + DefaultRealm, Body: MarshalKeepalive(1, DefaultDeviceID, "OK")}
	m1.Add("Content-Type", "Application/MANSCDP+xml")
	m2 := Message{Method: "MESSAGE", URI: "sip:" + DefaultServerID + "@" + DefaultRealm, Body: MarshalAlarm(AlarmNotify{SN: 2, DeviceID: DefaultChannel1ID, AlarmDescription: "Test"})}
	m2.Add("c", "Application/MANSCDP+xml") // compact header test
	m2.Add("i", "call-id-2")

	// Prepend RFC 5626 CRLF keepalive ping + two coalesced messages.
	var stream bytes.Buffer
	stream.WriteString("\r\n\r\n")
	stream.Write(m1.Encode())
	stream.Write(m2.Encode())

	// Read byte-by-byte to stress fragmentation.
	br := bufio.NewReader(&byteByByteReader{data: stream.Bytes()})
	got1, _, err := ReadTCPMessage(br)
	if err != nil || !strings.Contains(got1.Body, "Keepalive") {
		t.Fatalf("msg1 failed: err=%v body=%q", err, got1.Body)
	}
	got2, _, err := ReadTCPMessage(br)
	if err != nil || !strings.Contains(got2.Body, "Alarm") || got2.Get("Call-ID") != "call-id-2" || got2.Get("Content-Type") != "Application/MANSCDP+xml" {
		t.Fatalf("msg2 compact/coalesced failed: err=%v headers=%+v body=%q", err, got2.Headers, got2.Body)
	}
}

func runFullE2E(t *testing.T, transport, mediaMode string) {
	t.Helper()
	var port int
	if transport == "udp" {
		port = freeUDPPort(t)
	} else {
		port = freeTCPPort(t)
	}
	srvDir := t.TempDir()
	sh := &testHost{dir: srvDir}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = transport
	scfg.RequireAuth = true
	scfg.AuthPassword = DefaultPassword
	scfg.MediaMode = mediaMode
	scfg.LogMediaEveryN = 1
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("srv.Start(%s): %v", transport, err)
	}
	defer func() {
		done := make(chan error, 1)
		go func() { done <- srv.Stop() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("srv.Stop err: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("srv.Stop exceeded 2s deadline!")
		}
	}()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = transport
	ccfg.AutoRegister = true
	ccfg.KeepaliveIntervalSec = 0
	ccfg.CatalogPartSize = 1 // force multi-part Catalog response (2 parts!)
	ccfg.SynthFPS = 20
	ccfg.LogMediaEveryN = 1
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("cli.Start(%s): %v", transport, err)
	}
	defer func() { _ = cli.Stop() }()

	st := cli.Status()
	if !st.Registered {
		t.Fatalf("expected device registered via 401 Digest, got %+v", st)
	}

	// Capture digest hash from server nonce so we verify redaction.
	var leakedCandidate string
	for _, l := range sh.snapshot() {
		if l.FC == "REGISTER" {
			// Ensure RawHex itself already has response="***"
			if rb, err := core.ParseHexString(l.RawHex); err == nil && strings.Contains(string(rb), "Authorization:") {
				if !strings.Contains(string(rb), `response="***"`) {
					t.Errorf("server REGISTER log did not redact Authorization response: %s", string(rb))
				}
			}
		}
	}
	_ = leakedCandidate

	// Keepalive
	if code, err := cli.SendKeepalive(); err != nil || code != 200 {
		t.Fatalf("Keepalive failed: code=%d err=%v", code, err)
	}
	// Alarm
	if code, err := cli.SendAlarm(DefaultChannel1ID, "1", "5", "Intrusion test"); err != nil || code != 200 {
		t.Fatalf("Alarm failed: code=%d err=%v", code, err)
	}
	// Multi-part Catalog query
	if _, err := srv.QueryCatalog(DefaultDeviceID); err != nil {
		t.Fatalf("QueryCatalog failed: %v", err)
	}
	// Wait for both parts to merge
	deadline := time.Now().Add(2 * time.Second)
	var chCount int
	for time.Now().Before(deadline) {
		snap := srv.SnapshotMap()
		devs := snap["devices"].([]DeviceRecord)
		if len(devs) > 0 && devs[0].ChannelCount == 2 {
			chCount = devs[0].ChannelCount
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if chCount != 2 {
		t.Fatalf("expected 2 merged Catalog channels, got %d", chCount)
	}
	// DeviceInfo & DeviceStatus
	if _, err := srv.QueryDeviceInfo(DefaultDeviceID); err != nil {
		t.Fatalf("QueryDeviceInfo failed: %v", err)
	}
	if _, err := srv.QueryDeviceStatus(DefaultDeviceID); err != nil {
		t.Fatalf("QueryDeviceStatus failed: %v", err)
	}
	// PTZ DeviceControl
	cmd, err := srv.PTZControl(DefaultDeviceID, DefaultChannel1ID, "up", 0x30, 0x20, 0, 0, "")
	if err != nil {
		t.Fatalf("PTZControl failed: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().PTZReceived > 0 && strings.Contains(cli.Status().LastPTZ, cmd.Hex) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if cli.Status().PTZReceived == 0 {
		t.Fatal("device did not receive PTZ command")
	}

	// INVITE -> ACK -> MPEG-PS/RTP -> BYE
	sess, err := srv.InvitePlay(DefaultDeviceID, DefaultChannel1ID, mediaMode)
	if err != nil {
		t.Fatalf("InvitePlay(%s) failed: %v", mediaMode, err)
	}
	deadline = time.Now().Add(3 * time.Second)
	var stats ServerStats
	for time.Now().Before(deadline) {
		stats = srv.SnapshotMap()["stats"].(ServerStats)
		if stats.RTPPackets > 0 && stats.PSPacks > 0 && stats.H264Frames > 0 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if stats.RTPPackets == 0 || stats.PSPacks == 0 || stats.PESPackets == 0 || stats.H264Frames == 0 {
		t.Fatalf("expected PS/PES/H264 media stats > 0 (%s/%s), got %+v", transport, mediaMode, stats)
	}

	// Test .ps & .h264 export
	psOut := filepath.Join(srvDir, "cap.ps")
	hOut := filepath.Join(srvDir, "cap.h264")
	if n, err := srv.ExportPS(psOut); err != nil || n == 0 {
		t.Fatalf("ExportPS failed: n=%d err=%v", n, err)
	}
	if n, err := srv.ExportH264(hOut); err != nil || n == 0 {
		t.Fatalf("ExportH264 failed: n=%d err=%v", n, err)
	}

	// BYE
	if err := srv.ByeStream(sess.CallID); err != nil {
		t.Fatalf("ByeStream failed: %v", err)
	}

	// Audit JSON snapshot safety (no []byte fields)
	if b, err := json.Marshal(srv.SnapshotMap()); err != nil || len(b) == 0 {
		t.Fatalf("server snapshot JSON marshal failed: %v", err)
	}
	if b, err := json.Marshal(cli.SnapshotMap()); err != nil || len(b) == 0 {
		t.Fatalf("client snapshot JSON marshal failed: %v", err)
	}

	// Audit Fields & auth redaction
	assertTXRXFields(t, "srv-"+transport, sh.snapshot())
	assertTXRXFields(t, "cli-"+transport, ch.snapshot())
	assertNoSecretLeak(t, "srv-"+transport, sh.snapshot(), DefaultPassword)
	assertNoSecretLeak(t, "cli-"+transport, ch.snapshot(), DefaultPassword)
}

func TestE2E_UDP(t *testing.T) {
	runFullE2E(t, "udp", "udp")
}

func TestE2E_TCP_RFC4571(t *testing.T) {
	runFullE2E(t, "tcp", "tcp-passive")
}

func TestFaultInjectionAndConfigPersistence(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("protocol %q not registered", ProtocolID)
	}
	if _, ok := f.(core.ConfigProvider); !ok {
		t.Fatal("factory must implement core.ConfigProvider")
	}
	dir := t.TempDir()
	sh := &testHost{dir: dir}
	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ServerConfigFileName)); err != nil {
		t.Fatalf("expected default config created at %s: %v", ServerConfigFileName, err)
	}

	port := freeTCPPort(t)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = "tcp"
	cfg.RequireAuth = false
	cfg.Governance.FaultRules = []core.FaultRule{
		{ID: "deny-ka", Enabled: true, Op: "Keepalive", Action: core.FaultErrorCode, ErrorCode: "486", Remaining: 1},
	}
	sraw, _ := json.Marshal(cfg)
	if err := srvInst.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvInst.Stop() }()

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = "tcp"
	ccfg.AutoRegister = false
	ccfg.KeepaliveIntervalSec = 0
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	code1, err := cli.SendKeepalive()
	if err != nil || code1 != 486 {
		t.Fatalf("expected fault-injected 486, got code=%d err=%v", code1, err)
	}
	// Remaining=1 auto-disabled rule; second Keepalive succeeds with 200.
	code2, err := cli.SendKeepalive()
	if err != nil || code2 != 200 {
		t.Fatalf("expected 200 after remaining=1 consumed, got code=%d err=%v", code2, err)
	}
}

func TestTCPIdleDisconnectAndAutoReconnect(t *testing.T) {
	port := freeTCPPort(t)
	sh1 := &testHost{dir: t.TempDir()}
	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = "tcp"
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = "tcp"
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	ccfg.KeepaliveIntervalSec = 0
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	time.Sleep(120 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("srv1.Stop exceeded 2s")
	}

	hasDisc := false
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				hasDisc = true
				break
			}
		}
		if hasDisc {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasDisc {
		t.Fatalf("expected idle TCP DISCONNECT SYS log, logs=%+v", ch.snapshot())
	}

	sh2 := &testHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	hasRec := false
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
				hasRec = true
				break
			}
		}
		if hasRec {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !hasRec {
		t.Fatalf("expected auto RECONNECT SYS log, logs=%+v", ch.snapshot())
	}
}
