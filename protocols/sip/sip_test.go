package sip

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct{}

func (testHost) Emit(string, any)     {}
func (testHost) Log(core.FrameLog)    {}
func (testHost) NotifyStopped(string) {}
func (testHost) ConfigDir() string    { return "" }

func TestSIPConfigAndCompactHeaders(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ServerConfigFileName)
	cfg := DefaultServerConfig()
	cfg.Users = []SIPUser{}
	if err := saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: cfg}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadServerFileConfig(p)
	if err != nil || len(loaded.Server.Users) != 0 {
		t.Fatalf("empty users not preserved: %+v err=%v", loaded.Server.Users, err)
	}
	raw := []byte("OPTIONS sip:x SIP/2.0\r\nv: SIP/2.0/UDP 1.2.3.4:5060\r\nf: <sip:a@b>;tag=1\r\nt: <sip:c@d>\r\ni: cid1\r\nl: 0\r\n\r\n")
	m, err := parseMessage(raw)
	if err != nil || m.Get("Via") == "" || m.Get("Call-ID") != "cid1" {
		t.Fatalf("compact headers failed: %+v err=%v", m, err)
	}
}

func TestSIPFullExtensionsTLSRTPAndProxyAuth(t *testing.T) {
	srv := NewServer(testHost{})
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.TLSPort, sc.SDPAudioPort = "127.0.0.1", 0, 0, 0
	sc.EnableTLS = true
	sc.EnableRTP = true
	sc.ProxyAuth = true
	sc.RingingDelayMs = 40
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	h, ps, _ := net.SplitHostPort(srv.ListenAddr())
	port, _ := strconv.Atoi(ps)
	_, ts, _ := net.SplitHostPort(srv.TLSListenAddr())
	tlsPort, _ := strconv.Atoi(ts)
	_, rps, _ := net.SplitHostPort(srv.RTPListenAddr())
	rtpPort, _ := strconv.Atoi(rps)

	// Test RTP PCMU echo
	rc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(h), Port: rtpPort})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	rtpPkt := encodeRTP(1, 160, 0x12345678, 0, make([]byte, 160))
	_, _ = rc.Write(rtpPkt)
	buf := make([]byte, 512)
	_ = rc.SetReadDeadline(time.Now().Add(time.Second))
	rn, err := rc.Read(buf)
	if err != nil || rn != len(rtpPkt) {
		t.Fatalf("RTP echo failed: n=%d err=%v", rn, err)
	}

	for _, tc := range []struct {
		tr   string
		port int
	}{{"udp", port}, {"tcp", port}, {"tls", tlsPort}} {
		t.Run(tc.tr, func(t *testing.T) {
			cli := NewClient(testHost{})
			if err := cli.Start(ClientConfig{Host: h, Port: tc.port, Transport: tc.tr, Domain: "protosim.local", UserName: "1001", Password: "sip1001", RequestTimeoutMs: 3000}); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cli.Stop() }()

			if reg, err := cli.Register(3600); err != nil || reg["statusCode"] != 200 {
				t.Fatalf("REGISTER failed: %+v err=%v", reg, err)
			}
			// 407 Proxy Auth -> PRACK -> 200 SDP -> ACK -> re-INVITE hold -> INFO -> REFER -> BYE
			inv, err := cli.Invite("")
			if err != nil || inv["statusCode"] != 200 {
				t.Fatalf("INVITE (407+100rel) failed: %+v err=%v", inv, err)
			}
			hold, err := cli.HoldOrResume(true)
			if err != nil || !strings.Contains(hold["sdp"].(string), "a=recvonly") {
				t.Fatalf("re-INVITE hold failed: %+v err=%v", hold, err)
			}
			if inf, err := cli.SendInfo("Signal=1\r\nDuration=100"); err != nil || inf["statusCode"] != 200 {
				t.Fatalf("INFO failed: %+v err=%v", inf, err)
			}
			if rf, err := cli.Refer("sip:1003@protosim.local"); err != nil || rf["statusCode"] != 202 {
				t.Fatalf("REFER failed: %+v err=%v", rf, err)
			}
			if sub, err := cli.Subscribe("presence", 60); err != nil || sub["statusCode"] != 200 {
				t.Fatalf("SUBSCRIBE failed: %+v err=%v", sub, err)
			}
			if bye, err := cli.Bye(); err != nil || bye["statusCode"] != 200 {
				t.Fatalf("BYE failed: %+v err=%v", bye, err)
			}
		})
	}
}
