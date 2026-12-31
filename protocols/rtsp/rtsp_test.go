package rtsp

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
	"protosim/core/rtp"
)

type testHost struct {
	dir  string
	mu   sync.Mutex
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
func (h *testHost) Logs() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.FrameLog(nil), h.logs...)
}

func assertValidTXRXLogs(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	var txrx int
	for i, l := range logs {
		if l.Direction == core.DirTX || l.Direction == core.DirRX {
			txrx++
			if len(l.Fields) == 0 {
				t.Fatalf("%s log[%d] (%s %s) has empty Fields: %s", label, i, l.Direction, l.FC, l.Summary)
			}
			for j, f := range l.Fields {
				if strings.TrimSpace(f.Name) == "" {
					t.Fatalf("%s log[%d] field[%d] has empty Name", label, i, j)
				}
				if strings.Contains(strings.ToLower(f.Name), "authorization") && !strings.Contains(f.Value, "***") {
					t.Fatalf("%s log[%d] leaked unredacted Authorization value: %s", label, i, f.Value)
				}
			}
			if strings.Contains(strings.ToLower(l.Summary), "rtsp123") {
				t.Fatalf("%s log[%d] leaked password in summary: %s", label, i, l.Summary)
			}
		}
	}
	if txrx == 0 {
		t.Fatalf("%s expected at least one TX/RX log entry", label)
	}
}

func getFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate port: %v", err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func waitFor(t *testing.T, timeout time.Duration, fn func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for: %s", desc)
}

func TestRTSPInterleavedMagicAndHeaders(t *testing.T) {
	if InterleavedMagic != 0x24 {
		t.Fatalf("InterleavedMagic must be 0x24 ('$'), got 0x%02X", InterleavedMagic)
	}
	frame, err := EncodeInterleaved(2, []byte{0x80, 0x60, 0x00, 0x01})
	if err != nil {
		t.Fatalf("EncodeInterleaved failed: %v", err)
	}
	item, err := ReadStreamItem(bufio.NewReader(bytes.NewReader(frame)))
	if err != nil || !item.IsInterleaved || item.Channel != 2 || len(item.Data) != 4 {
		t.Fatalf("ReadStreamItem interleaved mismatch: %+v err=%v", item, err)
	}

	// Transport roundtrip with multiple candidates
	hdr := `RTP/AVP/TCP;unicast;interleaved=0-1, RTP/AVP;unicast;client_port=5004-5005;mode="RECORD";ssrc=1A2B3C4D`
	specs := ParseTransport(hdr)
	if len(specs) != 2 || !specs[0].IsTCP() || specs[0].InterleavedRTP != 0 || specs[0].InterleavedRTCP != 1 {
		t.Fatalf("ParseTransport[0] mismatch: %+v", specs)
	}
	if !specs[1].IsUDP() || specs[1].ClientRTP != 5004 || specs[1].Mode != "RECORD" || specs[1].SSRC != 0x1A2B3C4D {
		t.Fatalf("ParseTransport[1] mismatch: %+v", specs[1])
	}

	// Digest RFC 2069 (no qop) & RFC 2617 (qop=auth)
	d2069 := ComputeDigestResponse("admin", "ProtoSim-RTSP", "rtsp123", "DESCRIBE", "rtsp://127.0.0.1:8554/live", "abc123", "", "", "")
	d2617 := ComputeDigestResponse("admin", "ProtoSim-RTSP", "rtsp123", "DESCRIBE", "rtsp://127.0.0.1:8554/live", "abc123", "00000001", "deadbeef", "auth")
	if d2069 == d2617 || len(d2069) != 32 || len(d2617) != 32 {
		t.Fatalf("Digest calculation invalid: 2069=%s 2617=%s", d2069, d2617)
	}
	// Redaction check
	authRaw := `Digest username="admin", realm="ProtoSim-RTSP", nonce="0123456789abcdef", uri="rtsp://127.0.0.1/live", response="` + d2617 + `", qop=auth, nc=00000001, cnonce="deadbeef"`
	red := RedactAuthHeader("Authorization", authRaw)
	if strings.Contains(red, d2617) || !strings.Contains(red, `response="***"`) {
		t.Fatalf("Digest redaction failed: %s", red)
	}
	if RedactAuthHeader("Authorization", BuildBasicHeader("admin", "secretpass")) != "Basic ***" {
		t.Fatalf("Basic redaction failed")
	}

	// Range negative NPT rejected
	if ValidateRange("npt=-10") || !ValidateRange("npt=0-") || !ValidateRange("npt=now-") {
		t.Fatalf("ValidateRange logic wrong")
	}
}

func TestRTSPMethodsVersion505DigestAndSessionRules(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	port := getFreeTCPPort(t)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.AuthMode = AuthDigest
	cfg.Users = []AuthUser{{UserName: "admin", Password: "rtsp123"}}
	if err := srv.Start(cfg); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() {
		t0 := time.Now()
		if err := srv.Stop(); err != nil {
			t.Fatalf("Stop failed: %v", err)
		}
		if time.Since(t0) > 2*time.Second {
			t.Fatalf("Stop took too long: %v", time.Since(t0))
		}
	}()

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	sendRecv := func(m Message) Message {
		t.Helper()
		_, err := conn.Write(m.Encode())
		if err != nil {
			t.Fatalf("write failed: %v", err)
		}
		it, err := ReadStreamItem(br)
		if err != nil {
			t.Fatalf("read failed: %v", err)
		}
		return it.Msg
	}

	// 1. RTSP/2.0 -> 505 RTSP Version Not Supported
	v2 := sendRecv(Message{Method: "OPTIONS", URI: "*", Version: "RTSP/2.0", Headers: []Header{{Name: "CSeq", Value: "1"}}})
	if v2.StatusCode != 505 {
		t.Fatalf("expected 505 for RTSP/2.0, got %d %s", v2.StatusCode, v2.Reason)
	}

	// 2. OPTIONS -> 200 with Public listing
	opt := sendRecv(Message{Method: "OPTIONS", URI: "*", Version: Version10, Headers: []Header{{Name: "CSeq", Value: "2"}}})
	if opt.StatusCode != 200 || !strings.Contains(opt.Get("Public"), "RECORD") {
		t.Fatalf("unexpected OPTIONS response: %+v", opt)
	}

	// 3. Unknown method -> 501
	unk := sendRecv(Message{Method: "FOOBAR", URI: "*", Version: Version10, Headers: []Header{{Name: "CSeq", Value: "3"}}})
	if unk.StatusCode != 501 {
		t.Fatalf("expected 501 for unknown method, got %d", unk.StatusCode)
	}

	// 4. DESCRIBE without auth -> 401 Digest challenge
	uri := fmt.Sprintf("rtsp://127.0.0.1:%d/live", port)
	unauth := sendRecv(Message{Method: "DESCRIBE", URI: uri, Version: Version10, Headers: []Header{{Name: "CSeq", Value: "4"}}})
	if unauth.StatusCode != 401 {
		t.Fatalf("expected 401, got %d", unauth.StatusCode)
	}
	_, chal := ParseAuthParams(unauth.Get("WWW-Authenticate"))

	// 5. Authenticate using legacy RFC 2069 (NO qop!)
	resp2069 := ComputeDigestResponse("admin", chal["realm"], "rtsp123", "DESCRIBE", uri, chal["nonce"], "", "", "")
	auth2069 := fmt.Sprintf(`Digest username="admin", realm="%s", nonce="%s", uri="%s", response="%s"`, chal["realm"], chal["nonce"], uri, resp2069)
	okDesc := sendRecv(Message{Method: "DESCRIBE", URI: uri, Version: Version10, Headers: []Header{
		{Name: "CSeq", Value: "5"}, {Name: "Authorization", Value: auth2069},
	}})
	if okDesc.StatusCode != 200 || !strings.HasSuffix(okDesc.Get("Content-Base"), "/") {
		t.Fatalf("expected 200 with trailing-slash Content-Base on RFC 2069 Digest, got %d base=%q", okDesc.StatusCode, okDesc.Get("Content-Base"))
	}

	// 6. Authenticate using RFC 2617 (qop=auth) with nc=00000001
	auth2617 := BuildAuthHeaderNC("admin", "rtsp123", unauth.Get("WWW-Authenticate"), "SETUP", uri+"/trackID=1", "00000001")
	setup := sendRecv(Message{Method: "SETUP", URI: uri + "/trackID=1", Version: Version10, Headers: []Header{
		{Name: "CSeq", Value: "6"}, {Name: "Authorization", Value: auth2617},
		{Name: "Transport", Value: "RTP/AVP/TCP;unicast;interleaved=0-1"},
	}})
	if setup.StatusCode != 200 {
		t.Fatalf("SETUP with qop=auth failed: %d %s", setup.StatusCode, setup.Reason)
	}
	sid, to, hasTO := ParseSessionHeader(setup.Get("Session"))
	if len(sid) < 8 || !hasTO || to <= 0 {
		t.Fatalf("invalid server Session response header: %q", setup.Get("Session"))
	}

	// 6b. Replaying the same nc=00000001 on the same nonce MUST be rejected with 401.
	replay := sendRecv(Message{Method: "GET_PARAMETER", URI: uri, Version: Version10, Headers: []Header{
		{Name: "CSeq", Value: "60"},
		{Name: "Authorization", Value: BuildAuthHeaderNC("admin", "rtsp123", unauth.Get("WWW-Authenticate"), "GET_PARAMETER", uri, "00000001")},
	}})
	if replay.StatusCode != 401 {
		t.Fatalf("expected 401 on replayed Digest nc=00000001, got %d", replay.StatusCode)
	}

	// 7. Request carrying timeout= inside Session header -> 400 Bad Request
	badTO := sendRecv(Message{Method: "GET_PARAMETER", URI: uri, Version: Version10, Headers: []Header{
		{Name: "CSeq", Value: "7"}, {Name: "Session", Value: sid + ";timeout=30"},
	}})
	if badTO.StatusCode != 400 {
		t.Fatalf("expected 400 when client sends Session;timeout=, got %d", badTO.StatusCode)
	}

	// 8. SETUP on aggregate URL with multi-track presentation -> 459
	aggAuth := BuildAuthHeaderNC("admin", "rtsp123", unauth.Get("WWW-Authenticate"), "SETUP", uri, "00000002")
	agg := sendRecv(Message{Method: "SETUP", URI: uri, Version: Version10, Headers: []Header{
		{Name: "CSeq", Value: "8"}, {Name: "Authorization", Value: aggAuth},
		{Name: "Transport", Value: "RTP/AVP/TCP;unicast;interleaved=2-3"},
	}})
	if agg.StatusCode != 459 {
		t.Fatalf("expected 459 on aggregate SETUP, got %d", agg.StatusCode)
	}

	// 9. SET_PARAMETER readonly -> 458
	spAuth := BuildAuthHeaderNC("admin", "rtsp123", unauth.Get("WWW-Authenticate"), "SET_PARAMETER", uri, "00000003")
	ro := sendRecv(Message{Method: "SET_PARAMETER", URI: uri, Version: Version10, Headers: []Header{
		{Name: "CSeq", Value: "9"}, {Name: "Authorization", Value: spAuth},
		{Name: "Session", Value: sid}, {Name: "Content-Type", Value: "text/parameters"},
	}, Body: "server_version: 9.9\r\n"})
	if ro.StatusCode != 458 {
		t.Fatalf("expected 458 on readonly SET_PARAMETER, got %d", ro.StatusCode)
	}

	// 10. TEARDOWN
	tdAuth := BuildAuthHeaderNC("admin", "rtsp123", unauth.Get("WWW-Authenticate"), "TEARDOWN", uri, "00000004")
	td := sendRecv(Message{Method: "TEARDOWN", URI: uri, Version: Version10, Headers: []Header{
		{Name: "CSeq", Value: "10"}, {Name: "Authorization", Value: tdAuth}, {Name: "Session", Value: sid},
	}})
	if td.StatusCode != 200 {
		t.Fatalf("TEARDOWN failed: %d", td.StatusCode)
	}

	assertValidTXRXLogs(t, "server", sh.Logs())
}

func TestRTSPPlayTCPAndUDPSynthAndExport(t *testing.T) {
	for _, mediaTr := range []string{"tcp", "udp"} {
		t.Run("media="+mediaTr, func(t *testing.T) {
			sh := &testHost{dir: t.TempDir()}
			ch := &testHost{dir: t.TempDir()}
			srv := NewServer(sh)
			port := getFreeTCPPort(t)
			scfg := DefaultServerConfig()
			scfg.Host = "127.0.0.1"
			scfg.Port = port
			scfg.SynthFPS = 15
			scfg.SynthGOP = 5
			scfg.RTCPIntervalMs = 300
			scfg.UDPPortStart = 18000
			scfg.UDPPortEnd = 18100
			if mediaTr == "udp" {
				scfg.UDPPortStart = 18200
				scfg.UDPPortEnd = 18300
			}
			if err := srv.Start(scfg); err != nil {
				t.Fatalf("server start failed: %v", err)
			}
			defer srv.Stop()

			cli := NewClient(ch)
			ccfg := DefaultClientConfig()
			ccfg.Host = "127.0.0.1"
			ccfg.Port = port
			ccfg.Path = "/live"
			ccfg.Mode = ModePlay
			ccfg.MediaTransport = mediaTr
			ccfg.RTCPIntervalMs = 300
			ccfg.AutoReconnect = false
			if err := cli.Start(ccfg); err != nil {
				t.Fatalf("client start failed: %v", err)
			}
			defer cli.Stop()

			waitFor(t, 4*time.Second, func() bool {
				snap := cli.SnapshotMap()
				st := snap["status"].(map[string]any)
				return st["idrFrames"].(uint64) >= 1 &&
					st["fuasCompleted"].(uint64) >= 1 &&
					st["audioRxPkts"].(uint64) >= 3 &&
					st["lastRtcp"].(string) != ""
			}, "receive SPS/PPS, FU-A IDR, G.711 audio, and RTCP SR")

			// Test PAUSE / GET_PARAMETER / PLAY resume
			if res, err := cli.Pause(); err != nil || res["statusCode"].(int) != 200 {
				t.Fatalf("PAUSE failed: %+v err=%v", res, err)
			}
			if res, err := cli.GetParameter("packets_received\r\nfps\r\n"); err != nil || res["statusCode"].(int) != 200 {
				t.Fatalf("GET_PARAMETER failed: %+v err=%v", res, err)
			}
			if res, err := cli.Play("npt=0-"); err != nil || res["statusCode"].(int) != 200 {
				t.Fatalf("PLAY resume failed: %+v err=%v", res, err)
			}

			// Export .h264 and .wav
			tmp := t.TempDir()
			h264Path := filepath.Join(tmp, "out.h264")
			wavPath := filepath.Join(tmp, "out.wav")
			hn, err := cli.ExportH264(h264Path)
			if err != nil || hn < 1000 {
				t.Fatalf("ExportH264 failed: bytes=%d err=%v", hn, err)
			}
			wn, err := cli.ExportWAV(wavPath)
			if err != nil || wn < 100 {
				t.Fatalf("ExportWAV failed: bytes=%d err=%v", wn, err)
			}
			// Verify exported Annex-B H.264 structure & EBSP compliance (no accidental 00 00 00/01/02 inside NALUs).
			h264Data, err := os.ReadFile(h264Path)
			if err != nil {
				t.Fatalf("read h264 failed: %v", err)
			}
			nalus := rtp.SplitAnnexB(h264Data)
			var sawSPS, sawPPS, sawIDR, sawP bool
			for _, u := range nalus {
				switch u[0] & 0x1F {
				case rtp.NALSPS:
					sawSPS = true
				case rtp.NALPPS:
					sawPPS = true
				case rtp.NALIDR:
					sawIDR = true
				case rtp.NALNonIDR:
					sawP = true
				}
				if bytes.Contains(u, []byte{0x00, 0x00, 0x01}) || bytes.Contains(u, []byte{0x00, 0x00, 0x00}) {
					t.Fatalf("exported NALU type=%d contains unescaped start code", u[0]&0x1F)
				}
			}
			if !sawSPS || !sawPPS || !sawIDR || !sawP {
				t.Fatalf("exported H.264 missing NALUs: sps=%v pps=%v idr=%v p=%v", sawSPS, sawPPS, sawIDR, sawP)
			}

			// If ffprobe is available, verify real zero-error decode!
			if ffprobe, ferr := exec.LookPath("ffprobe"); ferr == nil {
				out, err := exec.Command(ffprobe, "-v", "error", "-show_streams", h264Path).CombinedOutput()
				if err != nil {
					t.Fatalf("ffprobe h264 failed: %v\n%s", err, string(out))
				}
				outW, err := exec.Command(ffprobe, "-v", "error", "-show_streams", wavPath).CombinedOutput()
				if err != nil {
					t.Fatalf("ffprobe wav failed: %v\n%s", err, string(outW))
				}
			}

			_ = cli.Stop()
			assertValidTXRXLogs(t, "server-"+mediaTr, sh.Logs())
			assertValidTXRXLogs(t, "client-"+mediaTr, ch.Logs())
		})
	}
}

func TestRTSPPublishRelayToSubscriber(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	port := getFreeTCPPort(t)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.AllowRecord = true
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("server start failed: %v", err)
	}
	defer srv.Stop()

	pub := NewClient(&testHost{dir: t.TempDir()})
	pcfg := DefaultClientConfig()
	pcfg.Host = "127.0.0.1"
	pcfg.Port = port
	pcfg.Path = "/push/cam1"
	pcfg.Mode = ModePublish
	pcfg.MediaTransport = "tcp"
	pcfg.SynthFPS = 15
	pcfg.SynthGOP = 5
	pcfg.RTCPIntervalMs = 300
	pcfg.AutoReconnect = false
	if err := pub.Start(pcfg); err != nil {
		t.Fatalf("publisher start failed: %v", err)
	}
	defer pub.Stop()

	waitFor(t, 2*time.Second, func() bool {
		return srv.streamHasPublisher("/push/cam1")
	}, "publisher registered on /push/cam1")

	sub := NewClient(&testHost{dir: t.TempDir()})
	subCfg := DefaultClientConfig()
	subCfg.Host = "127.0.0.1"
	subCfg.Port = port
	subCfg.Path = "/push/cam1"
	subCfg.Mode = ModePlay
	subCfg.MediaTransport = "tcp"
	subCfg.RTCPIntervalMs = 300
	subCfg.AutoReconnect = false
	if err := sub.Start(subCfg); err != nil {
		t.Fatalf("subscriber start failed: %v", err)
	}
	defer sub.Stop()

	waitFor(t, 4*time.Second, func() bool {
		st := sub.SnapshotMap()["status"].(map[string]any)
		srvStats := srv.SnapshotMap()["stats"].(map[string]any)
		return st["videoRxPkts"].(uint64) >= 5 && srvStats["relayedRtp"].(uint64) >= 5
	}, "relayed RTP received by subscriber")
}

func TestRTSPSAutoCertAndReconnect(t *testing.T) {
	dir := t.TempDir()
	sh := &testHost{dir: dir}
	srv := NewServer(sh)
	tlsPort := getFreeTCPPort(t)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = tlsPort
	scfg.Transport = "tls"
	scfg.RTCPIntervalMs = 500
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("RTSPS server start failed: %v", err)
	}
	// Verify auto-generated ECDSA cert persisted in ConfigDir/rtsp-certs/
	certPath := filepath.Join(dir, CertsDirName, "cert.pem")
	if _, err := os.Stat(certPath); err != nil {
		t.Fatalf("expected auto-generated cert at %s: %v", certPath, err)
	}

	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = tlsPort
	ccfg.Transport = "tls"
	ccfg.InsecureSkipVerify = true
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	ccfg.RTCPIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("RTSPS client start failed: %v", err)
	}
	defer cli.Stop()

	waitFor(t, 3*time.Second, func() bool {
		st := cli.SnapshotMap()["status"].(map[string]any)
		return st["connected"].(bool) && st["videoRxPkts"].(uint64) >= 1
	}, "initial RTSPS connection")

	// Quick raw TLS check
	tc, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", tlsPort), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("raw TLS dial failed: %v", err)
	}
	_ = tc.Close()

	// Stop server to trigger idle disconnect detection & auto-reconnect loop!
	_ = srv.Stop()
	waitFor(t, 2*time.Second, func() bool {
		st := cli.SnapshotMap()["status"].(map[string]any)
		return st["state"].(string) == core.ConnStateReconnecting
	}, "client enters reconnecting state on server stop")

	// Restart server on same port -> client must reconnect automatically!
	srv2 := NewServer(sh)
	if err := srv2.Start(scfg); err != nil {
		t.Fatalf("RTSPS server restart failed: %v", err)
	}
	defer srv2.Stop()
	waitFor(t, 4*time.Second, func() bool {
		st := cli.SnapshotMap()["status"].(map[string]any)
		return st["connected"].(bool) && st["reconnectCount"].(uint64) >= 1
	}, "client automatically reconnected")

	// Manual reconnect invoke check
	ci := &clientInstance{client: cli}
	if _, err := ci.Invoke("reconnect", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("manual reconnect invoke failed: %v", err)
	}
}

func TestRTSPBilingualStrings(t *testing.T) {
	orig := core.GetLanguage()
	defer core.SetLanguage(orig)

	core.SetLanguage(core.LangZhCN)
	_, errZh := (&serverInstance{server: NewServer(&testHost{dir: t.TempDir()})}).Invoke("unknown_cmd", nil)
	core.SetLanguage(core.LangEnUS)
	_, errEn := (&serverInstance{server: NewServer(&testHost{dir: t.TempDir()})}).Invoke("unknown_cmd", nil)
	if errZh == nil || errEn == nil || errZh.Error() == errEn.Error() {
		t.Fatalf("expected distinct zh/en errors: zh=%v en=%v", errZh, errEn)
	}

	// Verify plugin metadata & port defaults
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("rtsp plugin not registered")
	}
	info := f.Info()
	if info.DefaultPort != 8554 {
		t.Fatalf("expected DefaultPort=8554, got %d", info.DefaultPort)
	}
	if !strings.Contains(strconv.Itoa(DefaultTLSPort), "8322") {
		t.Fatalf("expected DefaultTLSPort=8322, got %d", DefaultTLSPort)
	}
}
