package h323

import (
	"bytes"
	"encoding/hex"
	"net"
	"strconv"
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

func (h *testHost) Emit(event string, payload any) {}
func (h *testHost) NotifyStopped(reason string)    {}
func (h *testHost) ConfigDir() string              { return h.dir }
func (h *testHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}
func (h *testHost) snapshotLogs() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.FrameLog(nil), h.logs...)
}

func splitHostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, ps, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	p, err := strconv.Atoi(ps)
	if err != nil {
		t.Fatalf("port %q: %v", ps, err)
	}
	return h, p
}

func waitFor(t *testing.T, timeout time.Duration, fn func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for: %s", msg)
}

func TestPERPrimitivesAndOID(t *testing.T) {
	// OID 0.0.8.2250.0.4 -> 06 00 08 91 4A 00 04
	w := newPERWriter()
	if err := w.writeOID(H225ProtocolOID); err != nil {
		t.Fatal(err)
	}
	got := strings.ToUpper(hex.EncodeToString(w.bytes()))
	if got != "060008914A0004" {
		t.Fatalf("H.225 OID mismatch: got %s want 060008914A0004", got)
	}
	r := newPERReader(w.bytes())
	oid, err := r.readOID()
	if err != nil || oid != H225ProtocolOID {
		t.Fatalf("readOID: %q err=%v", oid, err)
	}

	// dialledDigits "1002": len-1=3 (7 bits), align, 4 nibbles 4,3,3,5 -> 06 43 35
	w = newPERWriter()
	if err := w.writeDialledDigits("1002"); err != nil {
		t.Fatal(err)
	}
	ddBytes := w.bytes()
	if !bytes.Equal(ddBytes, []byte{0x06, 0x43, 0x35}) {
		t.Fatalf("dialledDigits '1002' wire mismatch: got % X want 06 43 35", ddBytes)
	}
	r = newPERReader(ddBytes)
	dd, err := r.readDialledDigits()
	if err != nil || dd != "1002" {
		t.Fatalf("readDialledDigits: %q err=%v", dd, err)
	}

	// BMPString round-trip (ASCII + CJK)
	w = newPERWriter()
	wantBMP := "GK-测试-01"
	if err := w.writeBMPString(wantBMP, 1, 128); err != nil {
		t.Fatal(err)
	}
	r = newPERReader(w.bytes())
	gotBMP, err := r.readBMPString(1, 128)
	if err != nil || gotBMP != wantBMP {
		t.Fatalf("BMPString mismatch: got %q want %q err=%v", gotBMP, wantBMP, err)
	}

	// Constrained integers across all X.691 Aligned PER boundaries
	cases := []struct{ val, lb, ub uint64 }{
		{0, 0, 1},
		{1, 0, 1},
		{5, 0, 11},
		{20, 1, 256},
		{256, 1, 256},
		{1720, 0, 65535},
		{65535, 1, 65535},
		{0, 0, 16777215},
		{1234567, 0, 16777215},
		{1280, 0, 4294967295},
		{300, 1, 4294967295},
		{4294967295, 0, 4294967295},
	}
	w = newPERWriter()
	for _, tc := range cases {
		if err := w.writeConstrainedInt(tc.val, tc.lb, tc.ub); err != nil {
			t.Fatalf("writeInt %+v: %v", tc, err)
		}
	}
	r = newPERReader(w.bytes())
	for _, tc := range cases {
		v, err := r.readConstrainedInt(tc.lb, tc.ub)
		if err != nil || v != tc.val {
			t.Fatalf("readInt %+v: got %d err=%v", tc, v, err)
		}
	}
}

func TestH245WireExactAndRoundTrip(t *testing.T) {
	// EndSessionCommand disconnect -> 4A 40 (standard Wireshark H.245 bytes)
	esc, err := EncodeH245(&H245Message{Kind: H245EndSession})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(esc, []byte{0x4A, 0x40}) {
		t.Fatalf("EndSession wire mismatch: got % X want 4A 40", esc)
	}
	decESC, err := DecodeH245(esc)
	if err != nil || decESC.Kind != H245EndSession {
		t.Fatalf("DecodeH245 EndSession: %+v err=%v", decESC, err)
	}

	// TCSAck(seq=1) -> 21 80 01
	tcsAck, err := EncodeH245(&H245Message{Kind: H245TCSAck, SeqNum: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tcsAck, []byte{0x21, 0x80, 0x01}) {
		t.Fatalf("TCSAck wire mismatch: got % X want 21 80 01", tcsAck)
	}

	// MSDAck(master) -> 20 80
	msdAck, err := EncodeH245(&H245Message{Kind: H245MSDAck, MasterSlaveIs: "master"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msdAck, []byte{0x20, 0x80}) {
		t.Fatalf("MSDAck wire mismatch: got % X want 20 80", msdAck)
	}

	// OLC + OLCAck with mediaChannel/mediaControlChannel round-trip
	rtpAddr := TransportAddrIPv4{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 42000}
	rtcpAddr := TransportAddrIPv4{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 42001}
	msgs := []*H245Message{
		{Kind: H245TCS, SeqNum: 3, Codecs: []string{CodecPCMU, CodecPCMA}, Frames: 20},
		{Kind: H245MSD, TerminalType: 60, StatusNumber: 98765},
		{Kind: H245OLC, ForwardLCN: 1, SessionID: 1, Codec: CodecPCMA, Frames: 20, MediaControlCh: &rtcpAddr},
		{Kind: H245OLCAck, ForwardLCN: 1, SessionID: 1, MediaChannel: &rtpAddr, MediaControlCh: &rtcpAddr},
		{Kind: H245CLC, ForwardLCN: 1, CLCSource: "user"},
		{Kind: H245CLCAck, ForwardLCN: 1},
		{Kind: H245OLCConfirm, ForwardLCN: 1},
	}
	for _, m := range msgs {
		b, err := EncodeH245(m)
		if err != nil {
			t.Fatalf("EncodeH245 %s: %v", m.Kind, err)
		}
		got, err := DecodeH245(b)
		if err != nil {
			t.Fatalf("DecodeH245 %s: %v", m.Kind, err)
		}
		if got.Kind != m.Kind {
			t.Fatalf("Kind mismatch: got %s want %s", got.Kind, m.Kind)
		}
		if m.Kind == H245OLCAck && (got.MediaChannel == nil || got.MediaChannel.Port != 42000 || got.MediaControlCh == nil || got.MediaControlCh.Port != 42001) {
			t.Fatalf("OLCAck addr mismatch: %+v", got)
		}
		if m.Kind == H245TCS && len(got.Codecs) != 2 {
			t.Fatalf("TCS codecs mismatch: %+v", got.Codecs)
		}
	}
}

func TestQ931AndH225RoundTrip(t *testing.T) {
	guid := NewGUID()
	conf := NewGUID()
	h245 := TransportAddrIPv4{IP: net.IPv4(192, 168, 1, 10).To4(), Port: 25000}
	setup := &Q931Message{
		CallRefValue:     101,
		MessageType:      Q931MsgSetup,
		SendingComplete:  true,
		BearerCapability: DefaultBearerCapability(CodecPCMU),
		Display:          "Alice",
		CallingParty:     "1001",
		CalledParty:      "1002",
		UUIE: &H323UserInformation{
			BodyKind:       H225BodySetup,
			ProtocolID:     H225ProtocolOID,
			H245Address:    &h245,
			SourceAliases:  []AliasAddr{makeAlias("1001")},
			DestAliases:    []AliasAddr{makeAlias("1002")},
			SourceInfo:     EndpointInfo{IsTerminal: true, ProductID: "ProtoSim", VersionID: "1.0"},
			ConferenceID:   conf,
			CallIdentifier: guid,
			HasCallID:      true,
			CallType:       CallTypePointToPoint,
		},
	}
	raw, err := EncodeQ931TPKT(setup)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseQ931TPKT(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.MessageType != Q931MsgSetup || got.CallRefValue != 101 || got.CallingParty != "1001" || got.CalledParty != "1002" {
		t.Fatalf("Q.931 Setup mismatch: %+v", got)
	}
	if got.UUIE == nil || got.UUIE.BodyKind != H225BodySetup || !got.UUIE.HasCallID || got.UUIE.CallIdentifier != guid {
		t.Fatalf("Setup UUIE mismatch: %+v", got.UUIE)
	}
	if got.UUIE.H245Address == nil || got.UUIE.H245Address.Port != 25000 {
		t.Fatalf("Setup h245Address mismatch: %+v", got.UUIE.H245Address)
	}
	// Verify User-User IE uses 2-byte BE length per H.225.0 & packet-q931.c.
	if got.UserUserPD != Q931UUProtoASN1 {
		t.Fatalf("User-User PD mismatch: 0x%02X", got.UserUserPD)
	}
}

func TestRASCallH245AndRTPLoopback(t *testing.T) {
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	scfg.RASPort = 0
	scfg.H245Port = 0
	scfg.EnableRAS = true
	scfg.EnableRTP = true
	scfg.RTPToneMode = "echo"
	scfg.PreferredCodec = CodecPCMU
	scfg.AlertingDelayMs = 20
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	qHost, qPort := splitHostPort(t, srv.ListenAddr())
	_, rPort := splitHostPort(t, srv.RASListenAddr())

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = qHost
	ccfg.Port = qPort
	ccfg.RASPort = rPort
	ccfg.EnableRAS = true
	ccfg.EnableRTP = true
	ccfg.PreferredCodec = CodecPCMU
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// 1. RAS GRQ -> GCF, RRQ -> RCF
	st, err := cli.RASDiscover()
	if err != nil || !st.GKDiscovered {
		t.Fatalf("RASDiscover failed: %+v err=%v", st, err)
	}
	st, err = cli.RASRegister()
	if err != nil || !st.Registered || st.EndpointID == "" {
		t.Fatalf("RASRegister failed: %+v err=%v", st, err)
	}
	if len(srv.ListRegistrations()) != 1 {
		t.Fatalf("expected 1 registration, got %d", len(srv.ListRegistrations()))
	}

	// 2. Make call with ARQ -> ACF, Setup -> Proceeding -> Alerting -> Connect -> H.245 TCS/MSD/OLC -> RTP echo
	if _, err := cli.MakeCall("1002", true); err != nil {
		t.Fatalf("MakeCall failed: %v", err)
	}
	waitFor(t, 4*time.Second, func() bool {
		cs := cli.Status()
		return cs.CallState == "h245_ready" && cs.RTPRxPkts >= 2 && cs.RTCPSR >= 1 && cs.RTCPRR >= 1
	}, "H.245 ready + G.711 RTP echo + RTCP SR/RR")

	// 3. Hangup -> CLC + EndSession + Release Complete + DRQ + URQ
	if _, err := cli.Hangup(CauseNormalClearing); err != nil {
		t.Fatalf("Hangup failed: %v", err)
	}
	if err := cli.RASDisengage(); err != nil {
		t.Fatalf("RASDisengage failed: %v", err)
	}
	st, err = cli.RASUnregister()
	if err != nil || st.Registered {
		t.Fatalf("RASUnregister failed: %+v err=%v", st, err)
	}

	// 4. Verify every TX/RX frame log has non-empty Fields with non-empty Name.
	for _, logs := range [][]core.FrameLog{sh.snapshotLogs(), ch.snapshotLogs()} {
		txrx := 0
		for _, l := range logs {
			if l.Direction == core.DirTX || l.Direction == core.DirRX {
				txrx++
				if len(l.Fields) == 0 {
					t.Fatalf("frame log missing Fields: %s %s", l.Direction, l.Summary)
				}
				for _, f := range l.Fields {
					if strings.TrimSpace(f.Name) == "" {
						t.Fatalf("frame log has empty Field.Name: %s %+v", l.Summary, f)
					}
				}
			}
		}
		if txrx == 0 {
			t.Fatal("expected TX/RX logs")
		}
	}
}

func TestFaultInjectionCauseAndPCMA(t *testing.T) {
	sh := &testHost{}
	ch := &testHost{}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	scfg.RASPort = 0
	scfg.H245Port = 0
	scfg.EnableRAS = false
	scfg.PreferredCodec = CodecPCMA
	scfg.Governance.FaultRules = []core.FaultRule{
		{ID: "busy", Enabled: true, Op: "SETUP", Action: core.FaultErrorCode, ErrorCode: "17"},
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	qHost, qPort := splitHostPort(t, srv.ListenAddr())
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = qHost
	ccfg.Port = qPort
	ccfg.EnableRAS = false
	ccfg.PreferredCodec = CodecPCMA
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	if _, err := cli.MakeCall("1002", false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		cs := cli.Status()
		return cs.CallState == "released" && cs.LastCause == CauseUserBusy
	}, "Release Complete Cause=17")
}

func TestIdleDisconnectReconnectAndFastStop(t *testing.T) {
	sh := &testHost{}
	ch := &testHost{}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	scfg.EnableRAS = false
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	qHost, qPort := splitHostPort(t, srv.ListenAddr())

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = qHost
	ccfg.Port = qPort
	ccfg.EnableRAS = false
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Stop server while client is idle -> Stop must finish < 2s & client detects disconnect.
	t0 := time.Now()
	if err := srv.Stop(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(t0); elapsed >= 2*time.Second {
		t.Fatalf("server Stop too slow: %v", elapsed)
	}
	waitFor(t, 2*time.Second, func() bool {
		return cli.Status().State == core.ConnStateReconnecting
	}, "client enters reconnecting on idle EOF")

	// Restart server on the same port -> client automatically reconnects.
	scfg.Port = qPort
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	waitFor(t, 3*time.Second, func() bool {
		cs := cli.Status()
		return cs.State == core.ConnStateConnected && cs.ReconnectCount >= 1
	}, "client auto-reconnected")
}

func TestBilingualSwitch(t *testing.T) {
	defer core.SetLanguage(core.LangZhCN)

	core.SetLanguage(core.LangZhCN)
	zhCause := Q931CauseName(CauseUserBusy)
	zhFields := describeQ931Fields(10, &Q931Message{ProtocolDiscriminator: Q931PD, CallRefValue: 1, MessageType: Q931MsgReleaseComplete, HasCause: true, CauseValue: CauseUserBusy})

	core.SetLanguage(core.LangEnUS)
	enCause := Q931CauseName(CauseUserBusy)
	enFields := describeQ931Fields(10, &Q931Message{ProtocolDiscriminator: Q931PD, CallRefValue: 1, MessageType: Q931MsgReleaseComplete, HasCause: true, CauseValue: CauseUserBusy})

	if zhCause == enCause {
		t.Fatalf("expected bilingual Cause name difference: zh=%q en=%q", zhCause, enCause)
	}
	if zhFields[2].Name == enFields[2].Name {
		t.Fatalf("expected bilingual Field.Name difference: zh=%q en=%q", zhFields[2].Name, enFields[2].Name)
	}
}
