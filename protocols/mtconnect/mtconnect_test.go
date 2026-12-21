package mtconnect

import (
	"net"
	"strconv"
	"strings"
	"testing"
)

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestMTConnectServerClientE2E(t *testing.T) {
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
	if err := cli.Start(ClientConfig{Host: "127.0.0.1", Port: port}); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer cli.Stop()

	if xml, err := cli.Fetch("/probe"); err != nil || !strings.Contains(xml, "MTConnectDevices") {
		t.Fatalf("/probe failed: %v %s", err, xml)
	}
	if err := srv.UpdateItem("xpos", "155.800"); err != nil {
		t.Fatalf("UpdateItem: %v", err)
	}
	if xml, err := cli.Fetch("/current"); err != nil || !strings.Contains(xml, "155.800") {
		t.Fatalf("/current failed: %v %s", err, xml)
	}
	if xml, err := cli.Fetch("/sample?from=1&count=20"); err != nil || !strings.Contains(xml, "155.800") {
		t.Fatalf("/sample failed: %v %s", err, xml)
	}
	if xml, err := cli.Fetch("/assets"); err != nil || !strings.Contains(xml, "CuttingTool") {
		t.Fatalf("/assets failed: %v %s", err, xml)
	}
	if fds := DescribeHTTPFields("CURRENT", "/current", "text/xml", "100"); len(fds) != 4 {
		t.Fatalf("expected 4 DescribeHTTPFields, got %+v", fds)
	}
}
