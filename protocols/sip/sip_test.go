package sip

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"protosim/core"
)

type testHost struct{}

func (testHost) Emit(string, any)     {}
func (testHost) Log(core.FrameLog)    {}
func (testHost) NotifyStopped(string) {}
func (testHost) ConfigDir() string    { return "" }

func TestSIPConfigPersistence(t *testing.T) {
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
}

func TestSIPUDPAndTCPFlows(t *testing.T) {
	srv := NewServer(testHost{})
	sc := DefaultServerConfig()
	sc.Host, sc.Port = "127.0.0.1", 0
	sc.RingingDelayMs = 40
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	h, ps, _ := net.SplitHostPort(srv.ListenAddr())
	port, _ := strconv.Atoi(ps)

	for _, tr := range []string{"udp", "tcp"} {
		t.Run(tr, func(t *testing.T) {
			cli := NewClient(testHost{})
			if err := cli.Start(ClientConfig{
				Host: h, Port: port, Transport: tr, Domain: "protosim.local",
				UserName: "1001", Password: "sip1001", RequestTimeoutMs: 3000,
			}); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cli.Stop() }()

			// Digest MD5 401 -> 200 REGISTER
			reg, err := cli.Register(3600)
			if err != nil || reg["statusCode"] != 200 || reg["registered"] != true {
				t.Fatalf("REGISTER failed: %+v err=%v", reg, err)
			}
			// OPTIONS
			opt, err := cli.Options("")
			if err != nil || opt["statusCode"] != 200 || !strings.Contains(opt["allow"].(string), "INVITE") {
				t.Fatalf("OPTIONS failed: %+v err=%v", opt, err)
			}
			// MESSAGE
			msg, err := cli.SendMessage("", "Hello SIP "+tr)
			if err != nil || msg["statusCode"] != 200 {
				t.Fatalf("MESSAGE failed: %+v err=%v", msg, err)
			}
			// INVITE -> 100/180/200 + SDP -> ACK -> BYE -> 200
			inv, err := cli.Invite("")
			if err != nil || inv["statusCode"] != 200 || !strings.Contains(inv["sdp"].(string), "m=audio") {
				t.Fatalf("INVITE failed: %+v err=%v", inv, err)
			}
			bye, err := cli.Bye()
			if err != nil || bye["statusCode"] != 200 {
				t.Fatalf("BYE failed: %+v err=%v", bye, err)
			}
			// Unregister Expires=0
			unreg, err := cli.Register(0)
			if err != nil || unreg["statusCode"] != 200 || unreg["registered"] != false {
				t.Fatalf("UNREGISTER failed: %+v err=%v", unreg, err)
			}
		})
	}
}
