package onvif

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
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
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func assertLogsValidAndRedacted(t *testing.T, label string, logs []core.FrameLog, secret string) {
	t.Helper()
	var tx, rx int
	for i, l := range logs {
		if secret != "" && (strings.Contains(l.Summary, secret) || strings.Contains(l.RawHex, strings.ToUpper(fmt.Sprintf("%x", secret)))) {
			t.Fatalf("%s log[%d] leaked secret in summary/rawHex", label, i)
		}
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if l.Direction == core.DirTX {
			tx++
		} else {
			rx++
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q has empty Fields", label, i, l.Direction, l.FC)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] has empty Name", label, i, j)
			}
			if secret != "" && strings.Contains(f.Value, secret) {
				t.Errorf("%s log[%d] field %s leaked secret", label, i, f.Name)
			}
			if f.Name == "WSSE.Password" && f.Value != "***REDACTED***" {
				t.Errorf("%s log[%d] WSSE.Password not redacted: %q", label, i, f.Value)
			}
			if f.Name == "WSSE.Nonce" && f.Value != "***REDACTED***" {
				t.Errorf("%s log[%d] WSSE.Nonce not redacted: %q", label, i, f.Value)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestWSSEPasswordDigestReplayAndRedaction(t *testing.T) {
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	created := "2026-12-31T13:00:00Z"
	password := "SuperSecretPass!"
	now, _ := time.Parse(time.RFC3339, created)

	digest := ComputePasswordDigest(nonce, created, password)
	tok := &WSSEToken{
		Username:     "admin",
		Password:     digest,
		PasswordType: wssePasswordDigestType,
		NonceB64:     base64.StdEncoding.EncodeToString(nonce),
		Created:      created,
	}
	users := []AuthUser{{UserName: "admin", Password: password}}
	cache := map[string]time.Time{}

	if ok, reason := VerifyUsernameToken(tok, users, 5*time.Minute, true, cache, now); !ok {
		t.Fatalf("expected valid digest, got error: %s", reason)
	}
	// Replay must be rejected.
	if ok, _ := VerifyUsernameToken(tok, users, 5*time.Minute, true, cache, now); ok {
		t.Fatalf("expected nonce replay rejection")
	}
	// Clock skew exceeded must be rejected.
	if ok, _ := VerifyUsernameToken(tok, users, 30*time.Second, false, nil, now.Add(2*time.Minute)); ok {
		t.Fatalf("expected clock skew rejection")
	}
	// Wrong password must be rejected.
	bad := *tok
	bad.Password = ComputePasswordDigest(nonce, created, "wrong")
	if ok, _ := VerifyUsernameToken(&bad, users, 5*time.Minute, false, nil, now); ok {
		t.Fatalf("expected bad password rejection")
	}

	hdr, err := BuildUsernameTokenHeader("admin", password, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	redacted := RedactSOAPXML([]byte(hdr))
	if strings.Contains(redacted, password) || !strings.Contains(redacted, "***REDACTED***") {
		t.Fatalf("RedactSOAPXML failed: %s", redacted)
	}
}

func TestWSDiscoveryLoopbackAndAllProfileSTActions(t *testing.T) {
	httpPort := freeTCPPort(t)
	udpPort := freeUDPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = httpPort
	scfg.EnableDiscovery = true
	scfg.DiscoveryPort = udpPort
	scfg.DiscoveryMulticast = false
	scfg.AuthEnabled = true
	scfg.AllowUnauthDateTime = true
	scfg.NonceReplayCheck = true
	scfg.EventIntervalMs = 0
	scfg.Users = []AuthUser{{UserName: "admin", Password: "SecretOnvifPassword99"}}
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = httpPort
	ccfg.UseWSSE = true
	ccfg.UserName = "admin"
	ccfg.Password = "SecretOnvifPassword99"
	ccfg.DiscoveryHost = "127.0.0.1"
	ccfg.DiscoveryPort = udpPort
	ccfg.DiscoveryTimeoutMs = 400
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("cli.Start: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// 1. WS-Discovery Probe / ProbeMatches over loopback UDP.
	devs, err := cli.ProbeDiscovery("127.0.0.1", udpPort, 500, "dn:NetworkVideoTransmitter")
	if err != nil {
		t.Fatalf("ProbeDiscovery: %v", err)
	}
	if len(devs) != 1 || devs[0].Port != httpPort {
		t.Fatalf("unexpected discovery results: %+v", devs)
	}

	// 2. One-click DiscoverConnect chain.
	snap, err := cli.DiscoverConnect()
	if err != nil {
		t.Fatalf("DiscoverConnect: %v", err)
	}
	if streamURI, _ := snap["lastStreamUri"].(string); !strings.Contains(streamURI, ":8554/live") {
		t.Fatalf("expected RTSP 8554 linkage URI, got %q", streamURI)
	}

	// 3. Remaining DeviceMgmt & Media actions.
	if _, err := cli.GetServices(); err != nil {
		t.Fatalf("GetServices: %v", err)
	}
	if _, err := cli.GetNetworkInterfaces(); err != nil {
		t.Fatalf("GetNetworkInterfaces: %v", err)
	}
	if _, err := cli.GetVideoSources(); err != nil {
		t.Fatalf("GetVideoSources: %v", err)
	}
	if _, err := cli.GetVideoEncoderConfigurations(); err != nil {
		t.Fatalf("GetVideoEncoderConfigurations: %v", err)
	}
	// Verify official media.wsdl L3000 typo action string is accepted.
	if _, err := cli.SendRawSOAP(MediaServicePath, ActionGetVideoSourcesWSDLTypo, `<trt:GetVideoSources/>`, true); err != nil {
		t.Fatalf("media.wsdl typo soapAction failed: %v", err)
	}

	// 4. Snapshot PNG fetch & magic verification.
	pic, err := cli.FetchSnapshot("Profile_1")
	if err != nil {
		t.Fatalf("FetchSnapshot: %v", err)
	}
	dataURL, _ := pic["dataUrl"].(string)
	if !strings.HasPrefix(dataURL, "data:image/png;base64,") {
		t.Fatalf("expected PNG dataUrl, got prefix=%q", dataURL[:minInt(32, len(dataURL))])
	}
	rawPNG, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(dataURL, "data:image/png;base64,"))
	if err != nil || !bytes.HasPrefix(rawPNG, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		t.Fatalf("invalid PNG bytes returned")
	}

	// 5. PTZ actions (Relative, Continuous, Stop, Presets, GotoPreset).
	if err := cli.PTZRelativeMove("Profile_1", 0.25, -0.15, 0.30); err != nil {
		t.Fatalf("PTZRelativeMove: %v", err)
	}
	st, err := cli.PTZGetStatus("Profile_1")
	if err != nil || st.Pan < 0.20 || st.Zoom < 0.25 {
		t.Fatalf("unexpected PTZ status after RelativeMove: %+v err=%v", st, err)
	}
	tok, err := cli.PTZSetPreset("Profile_1", "Corner", "")
	if err != nil || tok == "" {
		t.Fatalf("PTZSetPreset: tok=%q err=%v", tok, err)
	}
	if err := cli.PTZContinuousMove("Profile_1", 0.5, 0.0, 0.0, "PT1S"); err != nil {
		t.Fatalf("PTZContinuousMove: %v", err)
	}
	time.Sleep(180 * time.Millisecond)
	if err := cli.PTZStop("Profile_1"); err != nil {
		t.Fatalf("PTZStop: %v", err)
	}
	if err := cli.PTZGotoPreset("Profile_1", tok); err != nil {
		t.Fatalf("PTZGotoPreset: %v", err)
	}

	// 6. Events & PullPoint subscription.
	if _, err := cli.GetEventProperties(); err != nil {
		t.Fatalf("GetEventProperties: %v", err)
	}
	subRef, err := cli.CreatePullPointSubscription()
	if err != nil || !strings.Contains(subRef, "/onvif/events/pullpoint/") {
		t.Fatalf("CreatePullPointSubscription: ref=%q err=%v", subRef, err)
	}
	srv.EnqueueEvent("tns1:RuleEngine/CellMotionDetector/Motion", "VideoSource_1", true, "Test motion")
	evs, err := cli.PullMessages("PT1S", 10)
	if err != nil || len(evs) == 0 {
		t.Fatalf("PullMessages expected events, got %+v err=%v", evs, err)
	}

	// 7. SystemReboot (simulated, listener stays alive).
	if msg, err := cli.SystemReboot(); err != nil || !strings.Contains(msg, "Reboot") {
		t.Fatalf("SystemReboot: msg=%q err=%v", msg, err)
	}

	// 8. Unauthorized call without WSSE must return SOAP Fault (GetSystemDateAndTime stays allowed).
	if _, err := cli.SendRawSOAP(DeviceServicePath, ActionGetDeviceInformation, `<tds:GetDeviceInformation/>`, false); err == nil {
		t.Fatalf("expected NotAuthorized fault without WSSE header")
	}

	// 9. Verify all TX/RX logs have non-empty Fields and zero leaked passwords.
	assertLogsValidAndRedacted(t, "server", sh.snapshot(), "SecretOnvifPassword99")
	assertLogsValidAndRedacted(t, "client", ch.snapshot(), "SecretOnvifPassword99")
}

func TestHTTPSAndFaultInjectionAndIdleReconnect(t *testing.T) {
	// Test HTTPS with auto-generated ECDSA P-256 cert.
	httpsPort := freeTCPPort(t)
	certDir := t.TempDir()
	shTLS := &captureHost{dir: certDir}
	chTLS := &captureHost{dir: t.TempDir()}

	srvTLS := NewServer(shTLS)
	scfgTLS := DefaultServerConfig()
	scfgTLS.Host = "127.0.0.1"
	scfgTLS.Port = httpsPort
	scfgTLS.Transport = TransportHTTPS
	if err := srvTLS.Start(scfgTLS); err != nil {
		t.Fatalf("HTTPS srv.Start: %v", err)
	}
	cliTLS := NewClient(chTLS)
	ccfgTLS := DefaultClientConfig()
	ccfgTLS.Host = "127.0.0.1"
	ccfgTLS.Port = httpsPort
	ccfgTLS.Transport = TransportHTTPS
	ccfgTLS.InsecureSkipVerify = true
	if err := cliTLS.Start(ccfgTLS); err != nil {
		_ = srvTLS.Stop()
		t.Fatalf("HTTPS cli.Start: %v", err)
	}
	if _, err := cliTLS.GetDeviceInformation(); err != nil {
		_ = cliTLS.Stop()
		_ = srvTLS.Stop()
		t.Fatalf("HTTPS GetDeviceInformation: %v", err)
	}
	// Inject SOAP fault rule and verify.
	g := core.DefaultGovernanceConfig()
	g.FaultRules = []core.FaultRule{{
		ID:        "f1",
		Enabled:   true,
		Op:        "GetProfiles",
		Action:    core.FaultErrorCode,
		ErrorCode: "ter:OperationProhibited",
	}}
	srvTLS.ApplyGovernance(g)
	if _, err := cliTLS.GetProfiles(); err == nil || !strings.Contains(err.Error(), "OperationProhibited") {
		_ = cliTLS.Stop()
		_ = srvTLS.Stop()
		t.Fatalf("expected injected SOAP Fault OperationProhibited, got: %v", err)
	}
	_ = cliTLS.Stop()
	_ = srvTLS.Stop()

	// Test idle disconnect & auto-reconnect + <2s server Stop().
	port := freeTCPPort(t)
	sh1 := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = "tcp" // verify normalization "tcp" -> "http"
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = "tcp"
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	time.Sleep(100 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1.Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("srv1.Stop hung >2s")
	}

	deadline := time.Now().Add(2500 * time.Millisecond)
	gotDisc := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				gotDisc = true
				break
			}
		}
		if gotDisc {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !gotDisc {
		t.Fatalf("client did not emit SYS DISC on idle server stop; logs=%+v", ch.snapshot())
	}

	// Restart server and confirm auto-reconnect.
	sh2 := &captureHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(4 * time.Second)
	gotReconn := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
				gotReconn = true
				break
			}
		}
		if gotReconn {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !gotReconn {
		t.Fatalf("client did not emit SYS RECONN after server restart; logs=%+v", ch.snapshot())
	}

	// Check server lifecycle SYS events (START, CONNECT, DISCONNECT, STOP).
	slogs := sh1.snapshot()
	for _, want := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		found := false
		for _, l := range slogs {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("srv1 missing SYS %s log", want)
		}
	}

	// Verify factory registration & ConfigProvider.
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("onvif factory not registered")
	}
	cp, ok := f.(core.ConfigProvider)
	if !ok || cp.DefaultConfigFileName(core.RoleServer) != ServerConfigFileName {
		t.Fatalf("expected ConfigProvider returning %s", ServerConfigFileName)
	}
	rawJSON, err := cp.DefaultConfigJSON(core.RoleServer)
	if err != nil || !json.Valid(rawJSON) {
		t.Fatalf("invalid default config JSON")
	}
	_ = http.StatusOK
}
