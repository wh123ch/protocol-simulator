package secsgem

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestSECSGEMServerClientE2E(t *testing.T) {
	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Host, cfg.Port = "127.0.0.1", freePort(t)
	if err := srv.Start(cfg); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer srv.Stop()
	idx := strings.LastIndex(srv.ListenAddr(), ":")
	port, _ := strconv.Atoi(srv.ListenAddr()[idx+1:])

	cli := NewClient(nil)
	ccfg := DefaultClientConfig()
	ccfg.Host, ccfg.Port = "127.0.0.1", port
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer cli.Stop()

	if err := cli.Linktest(); err != nil {
		t.Fatalf("Linktest: %v", err)
	}
	r, err := cli.SendSF(1, 13, &Item{Type: "L"})
	if err != nil || !strings.Contains(r["sml"].(string), "PROTOSIM-EQP") {
		t.Fatalf("S1F13 failed: %+v err=%v", r, err)
	}
	q := L(U4(1002), U4(1005))
	r, err = cli.SendSF(1, 3, &q)
	if err != nil || !strings.Contains(r["sml"].(string), "350.5") || !strings.Contains(r["sml"].(string), "ETCH_V3") {
		t.Fatalf("S1F3 failed: %+v err=%v", r, err)
	}
	hc := L(A("START"), L())
	if _, err := cli.SendSF(2, 41, &hc); err != nil {
		t.Fatalf("S2F41: %v", err)
	}
	if srv.Stats().LastHostCmd != "START" {
		t.Fatalf("expected START host cmd, got %q", srv.Stats().LastHostCmd)
	}
	if err := srv.SendEvent(100); err != nil {
		t.Fatalf("SendEvent: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if len(cli.ListInbox()) == 0 || cli.ListInbox()[0].SF != "S6F11" {
		t.Fatalf("expected S6F11 in inbox, got %+v", cli.ListInbox())
	}
	// DescribeFields & Deselect/Reject check
	if fds := DescribeFields(HSMSMessage{SessionID: 1, HeaderByte2: 0x81, HeaderByte3: 13, SType: STypeData, SystemBytes: 9, Body: EncodeItem(L(A("TEST")))}); len(fds) < 8 {
		t.Fatalf("expected rich DescribeFields, got %+v", fds)
	}
	if _, err := cli.sendControl(STypeDeselectReq, 1); err != nil {
		t.Fatalf("Deselect failed: %v", err)
	}
}
