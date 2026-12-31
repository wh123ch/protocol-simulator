package rdp

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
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

func hasSysFC(logs []core.FrameLog, fcSub string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), strings.ToUpper(fcSub)) {
			return true
		}
	}
	return false
}

func TestX224CorrelationInfoSkip36Bytes(t *testing.T) {
	var cid [16]byte
	for i := range cid {
		cid[i] = byte(i + 1)
	}
	frame := BuildX224CR("tester", NegReqCorrelationPresent, ProtocolSSL|ProtocolHybrid, &cid)
	cr, err := ParseX224CR(frame)
	if err != nil {
		t.Fatalf("ParseX224CR failed: %v", err)
	}
	if !cr.HasNegReq || !cr.HasCorrelationInfo || cr.CorrelationLen != 36 {
		t.Fatalf("expected HasCorrelationInfo=true len=36, got %+v", cr)
	}
	if cr.CorrelationID != cid {
		t.Fatalf("correlationId mismatch: got %x want %x", cr.CorrelationID, cid)
	}
	if cr.RequestedProtocols != (ProtocolSSL | ProtocolHybrid) {
		t.Fatalf("unexpected requestedProtocols: 0x%X", cr.RequestedProtocols)
	}
	if cr.Cookie != "Cookie: mstshash=tester" {
		t.Fatalf("unexpected cookie: %q", cr.Cookie)
	}
}

func TestCSCoreOffset212AndSCNetOddPadding(t *testing.T) {
	cs := EncodeCSCore(GCCClientData{
		DesktopWidth:           800,
		DesktopHeight:          600,
		ServerSelectedProtocol: ProtocolSSL,
	})
	if len(cs) != 234 {
		t.Fatalf("expected 234B CS_CORE, got %d", len(cs))
	}
	if got := binary.LittleEndian.Uint32(cs[212:216]); got != ProtocolSSL {
		t.Fatalf("CS_CORE offset 212 = 0x%X, want ProtocolSSL (0x%X)", got, ProtocolSSL)
	}

	// Odd channel count (3) MUST include 2B trailing 0x0000
	odd := EncodeSCNet(MCSGlobalChannelID, []uint16{1004, 1005, 1006}, false)
	if len(odd) != 8+3*2+2 {
		t.Fatalf("odd SC_NET len=%d, want %d", len(odd), 8+3*2+2)
	}
	if odd[len(odd)-2] != 0 || odd[len(odd)-1] != 0 {
		t.Fatalf("odd SC_NET trailing pad bytes not zero: %x %x", odd[len(odd)-2], odd[len(odd)-1])
	}
	// Fault toggle omits padding
	oddNoPad := EncodeSCNet(MCSGlobalChannelID, []uint16{1004, 1005, 1006}, true)
	if len(oddNoPad) != 8+3*2 {
		t.Fatalf("odd SC_NET no-pad len=%d, want %d", len(oddNoPad), 8+3*2)
	}
	// Even channel count (2) has NO trailing padding
	even := EncodeSCNet(MCSGlobalChannelID, []uint16{1004, 1005}, false)
	if len(even) != 8+2*2 {
		t.Fatalf("even SC_NET len=%d, want %d", len(even), 8+2*2)
	}

	// Verify SC_SECURITY in TLS mode is strictly 12B
	gccRsp := EncodeGCCConferenceCreateResponse(GCCServerData{
		Version:                  RDPVersion5Plus,
		ClientRequestedProtocols: ProtocolSSL,
		MCSChannelID:             MCSGlobalChannelID,
		ChannelIDs:               []uint16{1004, 1005, 1006},
	}, false)
	parsed, err := ParseGCCConferenceCreateResponse(gccRsp)
	if err != nil {
		t.Fatalf("ParseGCCConferenceCreateResponse failed: %v", err)
	}
	if parsed.ServerRandomLen != 0 || parsed.ServerCertLen != 0 || parsed.EncryptionMethod != 0 || parsed.EncryptionLevel != 0 {
		t.Fatalf("TLS SC_SECURITY must be 12B zeroed: %+v", parsed)
	}
	if len(parsed.ChannelIDs) != 3 {
		t.Fatalf("expected 3 channels, got %v", parsed.ChannelIDs)
	}
}

func TestLicenseStatusValidClientExact20Bytes(t *testing.T) {
	want := []byte{
		0x80, 0x00, 0x00, 0x00,
		0xFF, 0x03, 0x10, 0x00,
		0x07, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x00, 0x00,
		0x04, 0x00, 0x00, 0x00,
	}
	got := BuildLicenseErrorPDU(LicenseErrValidClient, LicenseStateNoTransition, true)
	if !bytes.Equal(got, want) {
		t.Fatalf("STATUS_VALID_CLIENT mismatch:\n got: %x\nwant: %x", got, want)
	}
	if !bytes.Equal(got, ValidClientLicenseBytes[:]) {
		t.Fatalf("ValidClientLicenseBytes constant mismatch")
	}

	// Also verify Stage 5 TS_SECURITY_HEADER boundary vs Stage 6 absence
	info := BuildClientInfoPDU(ClientInfo{UserName: "alice", Password: "secret"})
	if binary.LittleEndian.Uint16(info[0:2]) != SecInfoPkt {
		t.Fatalf("Client Info must start with SEC_INFO_PKT (0x0040), got 0x%04X", binary.LittleEndian.Uint16(info[0:2]))
	}
	da := EncodeDemandActivePDU(0x103EE, 1006, "RDP", BuildServerCapabilities(CapsConfig{Width: 640, Height: 360, BPP: 32, FastPathOutput: true, FastPathInput: true}))
	sc, err := ParseShareControl(da)
	if err != nil || sc.PDUType != PDUTypeDemandActive {
		t.Fatalf("Demand Active must start directly with TS_SHARECONTROLHEADER (no SEC header): err=%v sc=%+v", err, sc)
	}
}

func TestServerCapabilitiesDirectionalityAndOrderZeros(t *testing.T) {
	caps := BuildServerCapabilities(CapsConfig{Width: 640, Height: 360, BPP: 32, FastPathOutput: true, FastPathInput: true})
	forbidden := map[uint16]bool{
		CapsTypeSound:           true,
		CapsTypeControl:         true,
		CapsTypeActivation:      true,
		CapsTypeBitmapCache:     true,
		CapsTypeBitmapCacheRev2: true,
		CapsTypeBrush:           true,
		CapsTypeGlyphCache:      true,
		CapsTypeOffscreenCache:  true,
	}
	foundOrder := false
	for _, c := range caps {
		if forbidden[c.Type] {
			t.Fatalf("server Demand Active MUST NOT contain C->S capability 0x%04X (%s)", c.Type, capTypeName(c.Type))
		}
		if c.Type == CapsTypeOrder {
			foundOrder = true
			for i, b := range c.Raw[32:64] {
				if b != 0 {
					t.Fatalf("CAPSTYPE_ORDER orderSupport[%d] = 0x%02X, want 0x00", i, b)
				}
			}
		}
	}
	if !foundOrder {
		t.Fatal("missing CAPSTYPE_ORDER in server capabilities")
	}
}

func TestBitmapFastPathBottomUpRoundTrip(t *testing.T) {
	w, h := 64, 32
	src := make([]byte, w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := (y*w + x) * 4
			src[i] = byte(x * 4)       // R
			src[i+1] = byte(y * 8)     // G
			src[i+2] = byte((x + y)*2) // B
			src[i+3] = 0xFF
		}
	}
	rect := EncodeRGBA32ToTileBGRX(src, w, h, 0, 0, w, h)
	if len(rect.Data) != 8192 {
		t.Fatalf("64x32@32bpp tile size = %d, want 8192", len(rect.Data))
	}
	// Verify bottom-up layout: first pixel in wire buffer = top-down (0, h-1) in BGRX
	wantTopLeftOfBottom := (h-1)*w*4
	if rect.Data[0] != src[wantTopLeftOfBottom+2] || rect.Data[1] != src[wantTopLeftOfBottom+1] || rect.Data[2] != src[wantTopLeftOfBottom] {
		t.Fatalf("wire pixel[0] not bottom-up BGRX")
	}

	fpFrame := BuildFastPathBitmapPDU(rect)
	if len(fpFrame) > MaxFastPathLength {
		t.Fatalf("Fast-Path tile exceeds 16383B: %d", len(fpFrame))
	}
	upd, err := ParseFastPathOutputPDU(fpFrame)
	if err != nil {
		t.Fatalf("ParseFastPathOutputPDU: %v", err)
	}
	rects, err := ParseBitmapUpdateData(upd.Data)
	if err != nil || len(rects) != 1 {
		t.Fatalf("ParseBitmapUpdateData: err=%v len=%d", err, len(rects))
	}
	dst := make([]byte, w*h*4)
	if err := DecodeBitmapRectToRGBA(rects[0], dst, w, h); err != nil {
		t.Fatalf("DecodeBitmapRectToRGBA: %v", err)
	}
	if !bytes.Equal(src, dst) {
		t.Fatalf("round-trip RGBA pixel mismatch")
	}
}

func TestE2EHandshakeInputAuthReconnectAndRedaction(t *testing.T) {
	port := freeTCPPort(t)
	srvDir := t.TempDir()
	secretPwd := "S3cr3t!RDP#99"

	sh := &testHost{dir: srvDir}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Width = 320
	scfg.Height = 200
	scfg.TargetFPS = 4
	scfg.Scenario = "colorbar"
	scfg.StaticChannels = []string{"cliprdr", "rdpdr", "rdpsnd"} // odd count tests SC_NET 2B pad!
	scfg.RequireAuth = true
	scfg.Username = "demo"
	scfg.Password = secretPwd

	if err := srv.Start(scfg); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}

	// 1. Test NLA-only rejection (PROTOCOL_HYBRID without PROTOCOL_SSL)
	rawConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	_, _ = rawConn.Write(BuildX224CR("nla", 0, ProtocolHybrid, nil))
	kind, resp, err := ReadFrame(rawConn)
	_ = rawConn.Close()
	if err != nil || kind != FrameTPKT {
		_ = srv.Stop()
		t.Fatalf("expected TPKT failure response for NLA-only client, err=%v", err)
	}
	cc, err := ParseX224CC(resp)
	if err != nil || cc.NegType != NegTypeFailure || cc.FailureCode != NegFailSSLWithUserAuthReq {
		_ = srv.Stop()
		t.Fatalf("expected SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER (6), got %+v err=%v", cc, err)
	}

	// 2. Test wrong password pauses auto-reconnect
	chBad := &testHost{dir: t.TempDir()}
	cliBad := NewClient(chBad)
	badCfg := DefaultClientConfig()
	badCfg.Host = "127.0.0.1"
	badCfg.Port = port
	badCfg.Username = "demo"
	badCfg.Password = "wrong-pass"
	badCfg.AutoReconnect = true
	badCfg.ReconnectIntervalMs = 500
	if err := cliBad.Start(badCfg); err == nil {
		_ = cliBad.Stop()
		_ = srv.Stop()
		t.Fatal("expected auth failure for wrong password")
	}
	if paused, _ := cliBad.SnapshotMap()["status"].(map[string]any)["authPaused"].(bool); !paused {
		t.Fatalf("expected authPaused=true after auth denial")
	}
	_ = cliBad.Stop()

	// 3. Test valid full TLS Stage 1-8 E2E session
	ch := &testHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Username = "demo"
	ccfg.Password = secretPwd
	ccfg.Width = 320
	ccfg.Height = 200
	ccfg.RequestedChannels = []string{"cliprdr", "rdpdr", "rdpsnd"}
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500

	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatalf("cli.Start failed: %v", err)
	}

	// Wait for initial Fast-Path Bitmap frame to arrive and decode into client framebuffer
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli.framesRx.Load() > 0 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if cli.framesRx.Load() == 0 {
		_ = cli.Stop()
		_ = srv.Stop()
		t.Fatal("client received 0 bitmap frames")
	}
	snap := cli.GetFrameSnapshot(0)
	if !snap.Changed || !strings.HasPrefix(snap.Data, "data:image/png;base64,") {
		t.Fatalf("expected valid PNG data URL snapshot, got changed=%v len=%d", snap.Changed, len(snap.Data))
	}

	// Send both Fast-Path & Slow-Path keyboard and mouse events
	if err := cli.SendKeyScancode(0x1E, KbdFlagDown, true); err != nil {
		t.Fatalf("FP scancode down: %v", err)
	}
	if err := cli.SendKeyScancode(0x1E, KbdFlagRelease, false); err != nil {
		t.Fatalf("SP scancode up: %v", err)
	}
	if err := cli.SendMouse(120, 80, PtrFlagDown|PtrFlagButton1, true); err != nil {
		t.Fatalf("FP mouse down: %v", err)
	}
	if err := cli.SendMouse(120, 80, PtrFlagButton1, false); err != nil {
		t.Fatalf("SP mouse up: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if srv.keyEvents.Load() < 2 || srv.mouseEvents.Load() < 2 {
		t.Fatalf("server expected >=2 key and >=2 mouse events, got key=%d mouse=%d", srv.keyEvents.Load(), srv.mouseEvents.Load())
	}

	// 4. Test idle disconnect detection + Stop() <2s + auto-reconnect
	stopDone := make(chan error, 1)
	go func() { stopDone <- srv.Stop() }()
	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("srv.Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srv.Stop hung (>2s) with open TLS session")
	}

	deadline = time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSysFC(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSysFC(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did not detect idle disconnect")
	}

	// Restart server and verify reconnect
	sh2 := &testHost{dir: srvDir}
	srv2 := NewServer(sh2)
	if err := srv2.Start(scfg); err != nil {
		_ = cli.Stop()
		t.Fatalf("srv2.Start: %v", err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cli.reconnectCount.Load() > 0 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if cli.reconnectCount.Load() == 0 {
		t.Fatalf("client did not auto-reconnect after server restart")
	}
	_ = cli.Stop()

	// 5. Audit all TX/RX logs for non-empty Fields AND zero plaintext password leakage!
	for _, pair := range []struct {
		label string
		logs  []core.FrameLog
	}{
		{"server1", sh.snapshot()},
		{"server2", sh2.snapshot()},
		{"client", ch.snapshot()},
		{"clientBad", chBad.snapshot()},
	} {
		for i, l := range pair.logs {
			blob := l.Summary + " " + l.RawHex
			for _, fld := range l.Fields {
				blob += " " + fld.Name + " " + fld.Raw + " " + fld.Value
			}
			if strings.Contains(blob, secretPwd) || strings.Contains(blob, "wrong-pass") {
				t.Fatalf("%s log[%d] leaked plaintext password!", pair.label, i)
			}
			if l.Direction == core.DirTX || l.Direction == core.DirRX {
				if len(l.Fields) == 0 {
					t.Fatalf("%s log[%d] %s fc=%q has EMPTY Fields", pair.label, i, l.Direction, l.FC)
				}
				for j, fld := range l.Fields {
					if fld.Name == "" {
						t.Fatalf("%s log[%d] field[%d] has empty Name", pair.label, i, j)
					}
				}
			}
		}
	}

	// Verify SYS lifecycle logs
	for _, fc := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysFC(sh.snapshot(), fc) {
			t.Errorf("server missing SYS %s", fc)
		}
	}
	for _, fc := range []string{"CONNECT", "DISCONNECT", "RECONNECT", "STOP"} {
		if !hasSysFC(ch.snapshot(), fc) {
			t.Errorf("client missing SYS %s", fc)
		}
	}
}

func TestBilingualCoreTrSwitch(t *testing.T) {
	orig := core.GetLanguage()
	defer core.SetLanguage(orig)

	core.SetLanguage(core.LangZhCN)
	zh := ErrInfoString(ErrInfoServerDeniedConnection)
	zhNeg := NegFailureCodeString(NegFailSSLWithUserAuthReq)

	core.SetLanguage(core.LangEnUS)
	en := ErrInfoString(ErrInfoServerDeniedConnection)
	enNeg := NegFailureCodeString(NegFailSSLWithUserAuthReq)

	if zh == en || zhNeg == enNeg {
		t.Fatalf("expected distinct zh/en strings: err=%q/%q neg=%q/%q", zh, en, zhNeg, enNeg)
	}
	if !strings.Contains(zh, "认证") || !strings.Contains(en, "auth") {
		t.Fatalf("unexpected localization: zh=%q en=%q", zh, en)
	}

	// Verify registration metadata
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("protocol %q not registered", ProtocolID)
	}
	info := f.Info()
	if info.DefaultPort != 3389 || info.Name != "RDP" || !info.SupportsRole(core.RoleServer) || !info.SupportsRole(core.RoleClient) {
		t.Fatalf("unexpected plugin Info: %+v", info)
	}
	// Verify JSON invoke snapshot contains zero raw byte slices (valid JSON object)
	si, _ := f.New(core.RoleServer, &testHost{dir: t.TempDir()})
	res, err := si.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(res); err != nil {
		t.Fatal(err)
	}
}
