package mc

import (
	"net"
	"strings"
	"testing"
)

func TestMCExtensions(t *testing.T) {
	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Host, cfg.Port = "127.0.0.1", freePort(t)
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// 1. Binary Random Write (1402) + Random Read (0403)
	cli := NewClient(nil)
	if err := cli.Start(ClientConfig{Host: "127.0.0.1", Port: cfg.Port, FrameType: "3E"}); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	err := cli.WriteRandom(
		[]RandomDevice{{Device: "D", Addr: 10, Value: 0x1122}, {Device: "W", Addr: 2, Value: 0x3344}},
		[]RandomDevice{{Device: "D", Addr: 20, Value: 0x55667788}},
	)
	if err != nil {
		t.Fatalf("WriteRandom: %v", err)
	}
	ws, dws, err := cli.ReadRandom(
		[]RandomDevice{{Device: "D", Addr: 10}, {Device: "W", Addr: 2}},
		[]RandomDevice{{Device: "D", Addr: 20}},
	)
	if err != nil || ws[0] != 0x1122 || ws[1] != 0x3344 || dws[0] != 0x55667788 {
		t.Fatalf("ReadRandom mismatch: ws=%x dws=%x err=%v", ws, dws, err)
	}

	// 2. TCP ASCII 3E & 4E round-trip
	c, err := net.Dial("tcp", srv.ListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	wReq := EncodeASCIIRequest(false, 0, 0x1401, 0x0000, DevD, 30, 2, []uint16{0xABCD, 0x1234})
	if _, err := c.Write([]byte(wReq)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "D000") || !strings.HasSuffix(string(buf[:n]), "0000") {
		t.Fatalf("ASCII 3E write failed: %q err=%v", string(buf[:n]), err)
	}
	rReq := EncodeASCIIRequest(false, 0, 0x0401, 0x0000, DevD, 30, 2, nil)
	if _, err := c.Write([]byte(rReq)); err != nil {
		t.Fatal(err)
	}
	n, err = c.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "ABCD1234") {
		t.Fatalf("ASCII 3E read failed: %q err=%v", string(buf[:n]), err)
	}
	_ = c.Close()

	// 3. UDP ASCII 4E round-trip
	uc, err := srv.ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ExchangeASCIIUDP(uc.LocalAddr().String(), true, 0x0401, 0x0000, DevD, 30, 2, nil)
	if err != nil || !strings.HasPrefix(resp, "D4000001") || !strings.Contains(resp, "ABCD1234") {
		t.Fatalf("UDP ASCII 4E read failed: %q err=%v", resp, err)
	}
}
