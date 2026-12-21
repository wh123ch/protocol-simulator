package fins

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestFINSExtensions(t *testing.T) {
	srv := NewServer(nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	cfg := DefaultServerConfig()
	cfg.Host, cfg.Port = "127.0.0.1", port
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(nil)
	if err := cli.Start(ClientConfig{Host: "127.0.0.1", Port: port, Transport: "tcp"}); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// 1. Bit-level Write & Read (DM, CIO, WR, HR)
	for _, area := range []string{"DM", "CIO", "WR", "HR"} {
		if err := cli.WriteBits(area, 10, 2, []bool{true, false, true, true}); err != nil {
			t.Fatalf("WriteBits %s: %v", area, err)
		}
		got, err := cli.ReadBits(area, 10, 2, 4)
		if err != nil || len(got) != 4 || !got[0] || got[1] || !got[2] || !got[3] {
			t.Fatalf("ReadBits %s mismatch: %+v err=%v", area, got, err)
		}
	}

	// 2. Forced Set / Reset (2301) & Cancel (2302)
	if err := cli.ForceBit("DM", 20, 5, true); err != nil {
		t.Fatalf("ForceBit set: %v", err)
	}
	if bits, err := cli.ReadBits("DM", 20, 5, 1); err != nil || !bits[0] {
		t.Fatalf("expected forced bit true: %+v err=%v", bits, err)
	}
	if err := cli.ForceBit("DM", 20, 5, false); err != nil {
		t.Fatalf("ForceBit reset: %v", err)
	}
	if bits, err := cli.ReadBits("DM", 20, 5, 1); err != nil || bits[0] {
		t.Fatalf("expected forced bit false: %+v err=%v", bits, err)
	}
	if err := cli.ForceCancel(); err != nil {
		t.Fatalf("ForceCancel: %v", err)
	}

	// 3. Clock Write (0702) & Clock Read (0701)
	target := time.Date(2030, 6, 15, 14, 25, 30, 0, time.Local)
	if err := cli.WriteClock(target); err != nil {
		t.Fatalf("WriteClock: %v", err)
	}
	gotClk, err := cli.ReadClock()
	if err != nil {
		t.Fatalf("ReadClock: %v", err)
	}
	diff := gotClk.Sub(target)
	if diff < -2*time.Second || diff > 2*time.Second {
		t.Fatalf("clock mismatch: got=%v want=%v", gotClk, target)
	}

	// 4. Relay / Routing Table check + GCT decrement
	reqNoRoute := []byte{0x80, 0x00, 0x02, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x05, 0x01}
	resp := srv.handleFINS("test", reqNoRoute)
	if ec := binary.BigEndian.Uint16(resp[12:14]); ec != 0x0201 {
		t.Fatalf("expected 0x0201 no-route error, got 0x%04X", ec)
	}
	reqNoGCT := []byte{0x80, 0x00, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x05, 0x01}
	resp = srv.handleFINS("test", reqNoGCT)
	if ec := binary.BigEndian.Uint16(resp[12:14]); ec != 0x0205 {
		t.Fatalf("expected 0x0205 GCT exhausted, got 0x%04X", ec)
	}
	srv.SetRoute(0x05, 0x0A)
	reqOK := []byte{0x80, 0x00, 0x03, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x05, 0x01}
	resp = srv.handleFINS("test", reqOK)
	if ec := binary.BigEndian.Uint16(resp[12:14]); ec != 0 || resp[2] != 0x02 {
		t.Fatalf("expected routed OK with GCT=2, got gct=%d ec=0x%04X", resp[2], ec)
	}
}
