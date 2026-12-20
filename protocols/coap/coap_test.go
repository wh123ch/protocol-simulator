package coap

import (
	"fmt"
	"net"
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

func TestCoAPE2EObserveAndBlockWise(t *testing.T) {
	srv := NewServer(testHost{})
	sc := DefaultServerConfig()
	sc.Host, sc.Port = "127.0.0.1", 0
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	h, ps, _ := net.SplitHostPort(srv.ListenAddr())
	port, _ := strconv.Atoi(ps)

	cli := NewClient(testHost{})
	if err := cli.Start(ClientConfig{Host: h, Port: port, RequestTimeoutMs: 3000}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// .well-known/core discovery
	wk, err := cli.Request("GET", "/.well-known/core", "", false, 0)
	if err != nil || !strings.Contains(fmt.Sprint(wk["payload"]), "/sensors/temp") {
		t.Fatalf(".well-known/core failed: %+v err=%v", wk, err)
	}

	// Block2 large download
	lg, err := cli.Request("GET", "/large", "", false, 64)
	if err != nil || lg["blocks"].(int) < 4 || !strings.Contains(fmt.Sprint(lg["payload"]), "BlockWise") {
		t.Fatalf("Block2 failed: %+v err=%v", lg, err)
	}

	// Block1 chunked PUT upload
	big := strings.Repeat("ABCDEFGH01234567", 12)
	if _, err := cli.Request("PUT", "/bigupload", big, false, 64); err != nil {
		t.Fatalf("Block1 PUT failed: %v", err)
	}
	got, err := cli.Request("GET", "/bigupload", "", false, 64)
	if err != nil || fmt.Sprint(got["payload"]) != big {
		t.Fatalf("Block1 GET mismatch: %+v err=%v", got, err)
	}

	// Observe registration + server push notification
	if _, err := cli.Request("GET", "/sensors/temp", "", true, 0); err != nil {
		t.Fatalf("Observe GET failed: %v", err)
	}
	srv.UpdateResourceAndNotify("/sensors/temp", `{"temp":29.9}`)
	time.Sleep(100 * time.Millisecond)
	if n := cli.ListNotifs(); len(n) == 0 || !strings.Contains(fmt.Sprint(n[0]["payload"]), "29.9") {
		t.Fatalf("expected Observe notification, got %+v", n)
	}

	// DELETE
	if res, err := cli.Request("DELETE", "/bigupload", "", false, 0); err != nil || res["code"] != "2.02" {
		t.Fatalf("DELETE failed: %+v err=%v", res, err)
	}

	// RFC 7252 §4.2 CoAP Ping (CON 0.00 -> RST 0.00)
	if ping, err := cli.Request("PING", "", "", false, 0); err != nil || ping["type"] != "RST" || ping["code"] != "0.00 Empty" {
		t.Fatalf("CoAP PING failed: %+v err=%v", ping, err)
	}
}
