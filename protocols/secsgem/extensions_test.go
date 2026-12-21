package secsgem

import (
	"net"
	"testing"
)

func TestSECSGEMExtensions(t *testing.T) {
	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = freePort(t)
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, err := net.Dial("tcp", srv.ListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Select
	if _, err := conn.Write(EncodeHSMS(HSMSMessage{SessionID: cfg.SessionID, SType: STypeSelectReq, SystemBytes: 1})); err != nil {
		t.Fatal(err)
	}
	if m, err := ReadHSMS(conn); err != nil || m.SType != STypeSelectRsp || m.HeaderByte3 != 0 {
		t.Fatalf("select failed: %+v err=%v", m, err)
	}

	sendSF := func(sys uint32, stream, fn byte, body []byte) Item {
		msg := HSMSMessage{SessionID: cfg.SessionID, HeaderByte2: 0x80 | stream, HeaderByte3: fn, SystemBytes: sys, Body: body}
		if _, err := conn.Write(EncodeHSMS(msg)); err != nil {
			t.Fatal(err)
		}
		resp, err := ReadHSMS(conn)
		if err != nil {
			t.Fatalf("S%dF%d read: %v", stream, fn, err)
		}
		if resp.Stream() != stream || resp.Function() != fn+1 {
			t.Fatalf("expected S%dF%d, got S%dF%d", stream, fn+1, resp.Stream(), resp.Function())
		}
		it, _, err := DecodeItem(resp.Body)
		if err != nil {
			t.Fatalf("S%dF%d decode: %v", stream, fn+1, err)
		}
		return it
	}

	// S2F33 Define Report
	if it := sendSF(2, 2, 33, EncodeItem(L(U4(1), L(L(U4(100), L(U4(1), U4(2))))))); it.Type != "B" || it.Value != "0" && it.Value != "00" {
		t.Fatalf("S2F33 unexpected ack: %+v", it)
	}
	// S2F35 Link Event Report
	if it := sendSF(3, 2, 35, EncodeItem(L(U4(2), L(L(U4(1001), L(U4(100))))))); it.Type != "B" {
		t.Fatalf("S2F35 unexpected ack: %+v", it)
	}
	// S2F37 Enable Event Report
	if it := sendSF(4, 2, 37, EncodeItem(L(Item{Type: "BOOL", Value: "true"}, L(U4(1001))))); it.Type != "B" {
		t.Fatalf("S2F37 unexpected ack: %+v", it)
	}

	// S7F19 list default recipe
	list1 := sendSF(5, 7, 19, nil)
	if list1.Type != "L" || len(list1.Items) != 1 || list1.Items[0].Value != "ETCH_V3" {
		t.Fatalf("S7F19 default unexpected: %+v", list1)
	}
	// S7F1 inquire, S7F3 upload, S7F5 download, S7F17 delete
	if it := sendSF(6, 7, 1, EncodeItem(L(A("CLEAN_V1"), U4(12)))); it.Type != "B" {
		t.Fatalf("S7F1 unexpected: %+v", it)
	}
	if it := sendSF(7, 7, 3, EncodeItem(L(A("CLEAN_V1"), A("RINSE=120s;")))); it.Type != "B" {
		t.Fatalf("S7F3 unexpected: %+v", it)
	}
	rec := sendSF(8, 7, 5, EncodeItem(A("CLEAN_V1")))
	if rec.Type != "L" || len(rec.Items) != 2 || rec.Items[1].Value != "RINSE=120s;" {
		t.Fatalf("S7F5 unexpected: %+v", rec)
	}
	if it := sendSF(9, 7, 17, EncodeItem(L(A("CLEAN_V1")))); it.Type != "B" {
		t.Fatalf("S7F17 unexpected: %+v", it)
	}
	missing := sendSF(10, 7, 5, EncodeItem(A("CLEAN_V1")))
	if missing.Type != "L" || len(missing.Items) != 0 {
		t.Fatalf("S7F5 after delete expected empty list, got %+v", missing)
	}
}
