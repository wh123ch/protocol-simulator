package dlmscosem

import "testing"

func TestDLMSServerClientE2E(t *testing.T) {
	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = 0
	cfg.Password = "secret123"
	if err := srv.Start(cfg); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer srv.Stop()

	var host string
	var port int
	host, port = parseHostPort(srv.ListenAddr())

	// Bad password must fail AARQ
	bad := NewClient(nil)
	bcfg := DefaultClientConfig()
	bcfg.Host, bcfg.Port, bcfg.Password = host, port, "wrong"
	if err := bad.Start(bcfg); err == nil {
		bad.Stop()
		t.Fatal("expected bad password rejected")
	}

	cli := NewClient(nil)
	ccfg := DefaultClientConfig()
	ccfg.Host, ccfg.Port, ccfg.Password = host, port, "secret123"
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer cli.Stop()

	v, err := cli.Get(3, "1.0.1.8.0.255", 2)
	if err != nil || v.Val != "123456" {
		t.Fatalf("GET energy failed: %+v err=%v", v, err)
	}
	v, err = cli.Get(3, "1.0.32.7.0.255", 2)
	if err != nil || v.Val != "220.500" {
		t.Fatalf("GET voltage failed: %+v err=%v", v, err)
	}
	if err := cli.Set(1, "0.0.94.91.10.255", 2, COSEMValue{Type: "uint32", Val: "8000"}); err != nil {
		t.Fatalf("SET threshold: %v", err)
	}
	v, _ = cli.Get(1, "0.0.94.91.10.255", 2)
	if v.Val != "8000" {
		t.Fatalf("expected 8000, got %+v", v)
	}
	if err := cli.Action(70, "0.0.96.3.10.255", 1); err != nil {
		t.Fatalf("ACTION disconnect: %v", err)
	}
	v, _ = cli.Get(70, "0.0.96.3.10.255", 2)
	if v.Val != "false" {
		t.Fatalf("expected relay false, got %+v", v)
	}
	// Negative: unknown OBIS & DescribeFields
	if _, err := cli.Get(3, "1.0.99.99.99.255", 2); err == nil {
		t.Fatal("expected unknown OBIS error")
	}
	if _, err := ParseOBIS("1.2.3"); err == nil {
		t.Fatal("expected invalid OBIS error")
	}
	if fds := DescribeFields([]byte{TagGetRequest, 0x01, 0x01, 0x00, 0x03, 1, 0, 1, 8, 0, 255, 2, 0}); len(fds) < 6 {
		t.Fatalf("expected rich DescribeFields, got %+v", fds)
	}
}

func parseHostPort(addr string) (string, int) {
	var p int
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			for _, ch := range addr[i+1:] {
				p = p*10 + int(ch-'0')
			}
			return addr[:i], p
		}
	}
	return addr, 0
}
