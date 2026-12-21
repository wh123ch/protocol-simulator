package knxnetip

import (
	"net"
	"testing"
)

func TestKNXCodecAndDPT(t *testing.T) {
	ga, err := ParseGroupAddr("1/2/3")
	if err != nil || FormatGroupAddr(ga) != "1/2/3" {
		t.Fatalf("GA round-trip failed: %v %s", err, FormatGroupAddr(ga))
	}
	ia, err := ParseIndividualAddr("1.1.240")
	if err != nil || FormatIndividualAddr(ia) != "1.1.240" {
		t.Fatalf("IA round-trip failed: %v %s", err, FormatIndividualAddr(ia))
	}
	c, d, err := EncodeDPT("9.001", "22.5")
	if err != nil || DecodeDPT("9.001", c, d) != "22.50" {
		t.Fatalf("DPT9 failed: %v %s", err, DecodeDPT("9.001", c, d))
	}
	c2, d2, err := EncodeDPT("5.001", "50")
	if err != nil || DecodeDPT("5.001", c2, d2) != "50.2" {
		t.Fatalf("DPT5.001 got %s err=%v", DecodeDPT("5.001", c2, d2), err)
	}
}

func TestKNXnetIPServerClientE2E(t *testing.T) {
	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = 0
	if err := srv.Start(cfg); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer srv.Stop()
	ua, _ := net.ResolveUDPAddr("udp", srv.ListenAddr())

	cli := NewClient(nil)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = ua.Port
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer cli.Stop()

	if msg, err := cli.Search(); err != nil || msg == "" {
		t.Fatalf("Search failed: %s err=%v", msg, err)
	}
	// Read DPT 9.001 room temp
	r, err := cli.GroupRead("2/1/1", "9.001")
	if err != nil || r["value"] != "22.50" {
		t.Fatalf("GroupRead 2/1/1 failed: %+v err=%v", r, err)
	}
	// Write & read back DPT 9.001 setpoint
	if err := cli.GroupWrite("2/1/2", "9.001", "24.5"); err != nil {
		t.Fatalf("GroupWrite 2/1/2: %v", err)
	}
	r, err = cli.GroupRead("2/1/2", "9.001")
	if err != nil || r["value"] != "24.50" {
		t.Fatalf("Expected 24.50, got %+v err=%v", r, err)
	}
	// Write & read back DPT 1.001 switch
	if err := cli.GroupWrite("1/1/1", "1.001", "0"); err != nil {
		t.Fatalf("GroupWrite 1/1/1: %v", err)
	}
	r, err = cli.GroupRead("1/1/1", "1.001")
	if err != nil || r["value"] != "0" {
		t.Fatalf("Expected 0, got %+v err=%v", r, err)
	}
	// DescribeFields & negative checks
	reqPkt := EncodeFrame(SvcSearchReq, EncodeHPAI(HPAI{Proto: 1, Port: 3671}))
	if fds := DescribeFields(reqPkt); len(fds) < 4 {
		t.Fatalf("Expected DescribeFields rows, got %+v", fds)
	}
	if _, _, err := DecodeFrame([]byte{0x06, 0x99, 0x02, 0x01, 0x00, 0x06}); err == nil {
		t.Fatal("Expected invalid KNX version error")
	}
	if _, err := ParseGroupAddr("99/9/9"); err == nil {
		t.Fatal("Expected invalid GA error")
	}
}
