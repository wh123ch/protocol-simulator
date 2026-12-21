package hj212

import (
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSM4StandardVectorAndCBC(t *testing.T) {
	// GB/T 32907-2016 Appendix A.1 official test vector
	key, _ := hex.DecodeString("0123456789abcdeffedcba9876543210")
	pt, _ := hex.DecodeString("0123456789abcdeffedcba9876543210")
	ct, err := SM4EncryptBlock(key, pt)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(ct); got != "681edf34d206965e86b3e94f536e4246" {
		t.Fatalf("SM4 vector mismatch: got=%s want=681edf34d206965e86b3e94f536e4246", got)
	}
	dec, err := SM4DecryptBlock(key, ct)
	if err != nil || hex.EncodeToString(dec) != hex.EncodeToString(pt) {
		t.Fatalf("SM4 decrypt mismatch: got=%x err=%v", dec, err)
	}

	iv, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	cp := "DataTime=20261221213000;a21026-Rtd=12.5,a21026-Flag=N;a34013-Rtd=25.4"
	encHex, err := EncryptCPSM4(key, iv, cp)
	if err != nil {
		t.Fatal(err)
	}
	gotCP, err := DecryptCPSM4(key, iv, encHex)
	if err != nil || gotCP != cp {
		t.Fatalf("SM4-CBC CP roundtrip failed: got=%q err=%v", gotCP, err)
	}
}

func TestHJ212MultiPacketAndExeRtn(t *testing.T) {
	orig := Packet{
		QN: "20261221213000001", ST: "31", CN: "2011", PW: "123456", MN: "88888880000001", Flag: "5",
		CP: "DataTime=20261221213000;a21026-Rtd=12.5,a21026-Flag=N;a21002-Rtd=8.3,a21002-Flag=N;a34013-Rtd=25.4,a34013-Flag=N",
	}
	frags := SplitPackets(orig, 45)
	if len(frags) < 2 {
		t.Fatalf("expected >=2 fragments, got %d", len(frags))
	}
	for i, f := range frags {
		if f.PNUM != len(frags) || f.PNO != i+1 || f.Flag != "7" {
			t.Fatalf("bad fragment header %d: %+v", i, f)
		}
		raw := EncodePacket(f)
		dec, err := DecodePacket(raw)
		if err != nil || dec.PNUM != f.PNUM || dec.PNO != f.PNO {
			t.Fatalf("fragment %d codec failed: dec=%+v err=%v", i, dec, err)
		}
	}

	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Host, cfg.Port = "127.0.0.1", 0
	cfg.AutoExeRtn = true
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	idx := strings.LastIndex(srv.ListenAddr(), ":")
	port, _ := strconv.Atoi(srv.ListenAddr()[idx+1:])

	cli := NewClient(nil)
	ccfg := DefaultClientConfig()
	ccfg.Host, ccfg.Port = "127.0.0.1", port
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Send fragments out of order — server assembler must merge cleanly
	for i := len(frags) - 1; i >= 0; i-- {
		cli.mu.RLock()
		conn := cli.conn
		cli.mu.RUnlock()
		if _, err := conn.Write([]byte(EncodePacket(frags[i]))); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(150 * time.Millisecond)
	recs := srv.ListRecords()
	if len(recs) != 1 || recs[0].CP != orig.CP {
		t.Fatalf("expected 1 reassembled record %q, got %+v", orig.CP, recs)
	}

	// Send CN=1011 with AutoExeRtn=true -> expect both CN=9011 and CN=9012 (ExeRtn=1)
	if err := cli.Send("1011", "", true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	has9011, has9012 := false, false
	for _, a := range cli.ListAcks() {
		if a.CN == "9011" {
			has9011 = true
		}
		if a.CN == "9012" && strings.Contains(a.CP, "ExeRtn=1") {
			has9012 = true
		}
	}
	if !has9011 || !has9012 {
		t.Fatalf("expected 9011 & 9012 acks, got %+v", cli.ListAcks())
	}
}
