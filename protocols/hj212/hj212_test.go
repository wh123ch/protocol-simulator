package hj212

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHJ212CRCAndE2E(t *testing.T) {
	// Verify round-trip encoding & CRC validation
	raw := EncodePacket(Packet{QN: "20261221210000000", ST: "31", CN: "2011", PW: "123456", MN: "88888880000001", Flag: "5", CP: "DataTime=20261221210000;a21026-Rtd=12.5,a21026-Flag=N"})
	p, err := DecodePacket(raw)
	if err != nil || p.CN != "2011" || !strings.Contains(p.CP, "a21026-Rtd=12.5") {
		t.Fatalf("DecodePacket failed: %+v err=%v", p, err)
	}
	bad := strings.Replace(raw, "\r\n", "", 1)
	bad = bad[:len(bad)-1] + "0\r\n"
	if _, err := DecodePacket(bad); err == nil {
		t.Fatal("expected CRC failure")
	}

	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Host, cfg.Port = "127.0.0.1", 0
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

	if err := cli.Send("2011", "DataTime=20261221210000;a34013-Rtd=25.4,a34013-Flag=N", true); err != nil {
		t.Fatalf("Send 2011: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	if len(srv.ListRecords()) != 1 || srv.ListRecords()[0].CN != "2011" {
		t.Fatalf("expected 1 server record, got %+v", srv.ListRecords())
	}
	if len(cli.ListAcks()) != 1 || cli.ListAcks()[0].CN != "9014" {
		t.Fatalf("expected 9014 ack, got %+v", cli.ListAcks())
	}
	if fds := DescribeFields(raw); len(fds) < 8 {
		t.Fatalf("expected rich DescribeFields, got %+v", fds)
	}
	// Verify CN=1011 triggers CN=9011 ack with QnRtn=1
	if err := cli.Send("1011", "", true); err != nil {
		t.Fatalf("Send 1011: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	if cli.ListAcks()[0].CN != "9011" {
		t.Fatalf("expected 9011 ack, got %+v", cli.ListAcks()[0])
	}
}
