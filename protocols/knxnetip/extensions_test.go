package knxnetip

import (
	"bytes"
	"net"
	"testing"
)

func TestKNXAdvancedFeatures(t *testing.T) {
	// 1. KNX IP Secure AES-128-CTR + CBC-MAC wrap/unwrap
	key := []byte("0123456789ABCDEF")
	plain := EncodeFrame(SvcSearchReq, EncodeHPAI(HPAI{Proto: 1, Port: 3671}))
	wrapped, err := SealSecureFrame(key, 42, []byte{0, 0, 0, 0, 0, 1}, []byte{1, 2, 3, 4, 5, 6}, plain)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	sid, opened, err := OpenSecureFrame(key, wrapped)
	if err != nil || sid != 42 || !bytes.Equal(opened, plain) {
		t.Fatalf("open failed: sid=%d err=%v", sid, err)
	}
	// Tampered frame must fail MAC
	wrapped[len(wrapped)-1] ^= 0xFF
	if _, _, err := OpenSecureFrame(key, wrapped); err == nil {
		t.Fatal("expected MAC error on tampered frame")
	}

	// 2. TCP Tunneling + Extended Search (0x020B/0x020C) + Device Mgmt M_PropRead
	srv := NewServer(nil)
	ln, err := StartTCPTunnelServer(srv, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start tcp tunnel: %v", err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, _ = conn.Write(EncodeFrame(SvcSearchReqExt, EncodeHPAI(HPAI{Proto: 2, Port: 3671})))
	resp, err := ReadTCPFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	if svc, _, _ := DecodeFrame(resp); svc != SvcSearchResExt {
		t.Fatalf("expected 0x020C, got 0x%04X", svc)
	}
	// Device mgmt M_PropRead.req -> ACK + M_PropRead.con
	cfgReq := EncodeFrame(0x0310, []byte{0x04, 1, 0, 0, 0xFC, 0x00, 0x00, 0x01, 0x0B, 0x10, 0x01})
	_, _ = conn.Write(cfgReq)
	ack, err := ReadTCPFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	if svc, _, _ := DecodeFrame(ack); svc != 0x0311 {
		t.Fatalf("expected 0x0311 ACK, got 0x%04X", svc)
	}
	con, err := ReadTCPFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	if _, body, _ := DecodeFrame(con); len(body) < 5 || body[4] != 0xFB {
		t.Fatalf("expected M_PropRead.con 0xFB, got % X", body)
	}
}
