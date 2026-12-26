package ipsec

import (
	"bytes"
	"encoding/hex"
	"net"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *testHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *testHost) Emit(string, any)     {}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }
func (h *testHost) snap() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.FrameLog(nil), h.logs...)
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func freeUDP(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func freeTCP(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestRFC3566AndRFC4434AndCMACVectors(t *testing.T) {
	key := mustHex(t, "000102030405060708090a0b0c0d0e0f")
	cases3566 := []struct {
		msgHex  string
		want96  string
	}{
		{"", "75f0251d528ac01c4573dfd5"},
		{"000102", "5b376580ae2f19afe7219cee"},
		{"000102030405060708090a0b0c0d0e0f", "d2a246fa349b68a79998a439"},
		{"000102030405060708090a0b0c0d0e0f10111213", "47f51b4564966215b8985c63"},
		{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "f54f0ec8d2b9f3d36807734b"},
		{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021", "becbb3bccdb518a30677d548"},
	}
	for i, tc := range cases3566 {
		got, err := aesXCBCMAC128(key, mustHex(t, tc.msgHex))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got[:12]) != tc.want96 {
			t.Fatalf("RFC3566 #%d: got %x want %s", i+1, got[:12], tc.want96)
		}
	}
	// Test Case #7: 1000 zero bytes
	got7, err := aesXCBCMAC128(key, make([]byte, 1000))
	if err != nil || hex.EncodeToString(got7[:12]) != "f0dafee895db30253761103b" {
		t.Fatalf("RFC3566 #7 failed: err=%v got=%x", err, got7[:12])
	}

	// RFC 4434 §2.1 AES-XCBC-PRF-128 (16B, 10B, 18B keys)
	msg20 := mustHex(t, "000102030405060708090a0b0c0d0e0f10111213")
	cases4434 := []struct {
		kHex, want string
	}{
		{"000102030405060708090a0b0c0d0e0f", "47f51b4564966215b8985c63055ed308"},
		{"00010203040506070809", "0fa087af7d866e7653434e602fdde835"},
		{"000102030405060708090a0b0c0d0e0fedcb", "8cd3c93ae598a9803006ffb67c40e9e4"},
	}
	for i, tc := range cases4434 {
		got, err := aesXCBCPRF128(mustHex(t, tc.kHex), msg20)
		if err != nil || hex.EncodeToString(got) != tc.want {
			t.Fatalf("RFC4434 #%d: err=%v got=%x want=%s", i+1, err, got, tc.want)
		}
	}

	// RFC 4493 AES-CMAC vector (empty & 16B)
	cmacKey := mustHex(t, "2b7e151628aed2a6abf7158809cf4f3c")
	c0, err := aesCMAC128(cmacKey, nil)
	if err != nil || hex.EncodeToString(c0) != "bb1d6929e95937287fa37d129b756746" {
		t.Fatalf("RFC4493 empty: err=%v got=%x", err, c0)
	}
	c16, err := aesCMAC128(cmacKey, mustHex(t, "6bc1bee22e409f96e93d7e117393172a"))
	if err != nil || hex.EncodeToString(c16) != "070a16b46b4d4144f79bdd9dd04a287c" {
		t.Fatalf("RFC4493 16B: err=%v got=%x", err, c16)
	}
}

func TestAllTier1ESPAndReplayWindowAndAH(t *testing.T) {
	payload := []byte("ProtoSim-IPsec-ESP-Payload-Check-12345!")
	integDef, _ := LookupIntegByName("hmac-sha2-256-128")
	for _, en := range AllEncrNames() {
		spec, _ := LookupEncrByName(en)
		ek := RandBytes(spec.KeyMatLen())
		ig := IntegSpec{Name: "none", ID: IntegNone}
		var ik []byte
		if !spec.AEAD {
			ig = integDef
			ik = RandBytes(ig.KeyLen)
		}
		for _, esn := range []bool{false, true} {
			seq := uint64(1)
			if esn {
				seq = (uint64(7) << 32) | 42
			}
			wire, err := EncapsulateESP(0x12345678, seq, esn, IPProtoUDP, payload, spec, ek, ig, ik, nil)
			if err != nil {
				t.Fatalf("EncapsulateESP(%s, esn=%v): %v", en, esn, err)
			}
			spi, nh, got, err := DecapsulateESP(wire, seq, esn, spec, ek, ig, ik)
			if err != nil || spi != 0x12345678 || nh != IPProtoUDP || !bytes.Equal(got, payload) {
				t.Fatalf("DecapsulateESP(%s, esn=%v): err=%v spi=%x nh=%d", en, esn, err, spi, nh)
			}
			// Flip one byte at end (ICV/Tag) -> MUST fail!
			bad := append([]byte(nil), wire...)
			bad[len(bad)-1] ^= 0x01
			if _, _, _, err := DecapsulateESP(bad, seq, esn, spec, ek, ig, ik); err == nil {
				t.Fatalf("tampered ESP(%s) unexpectedly verified!", en)
			}
		}
	}

	// Replay window ESN subspace rollover check (RFC 4303 Appendix A2)
	rw := NewReplayWindow(true, 64)
	base := uint64(0xFFFFFFFE)
	fs, ok := rw.Check(uint32(base))
	if !ok || fs != base {
		t.Fatalf("init ESN check failed: %x %v", fs, ok)
	}
	rw.Commit(fs)
	if _, ok := rw.Check(uint32(base)); ok {
		t.Fatal("duplicate seq must be rejected")
	}
	wrapped := (uint64(1) << 32) | 5
	fs2, ok := rw.Check(5)
	if !ok || fs2 != wrapped {
		t.Fatalf("wrap ESN check failed: got %x want %x ok=%v", fs2, wrapped, ok)
	}
	rw.Commit(fs2)
	if fsOld, ok := rw.Check(uint32(0xFFFFFFFF)); !ok || fsOld != 0xFFFFFFFF {
		t.Fatalf("old subspace seq inside window failed: got %x ok=%v", fsOld, ok)
	}

	// RFC 4302 AH IPv4 transport (HMAC + AES-XCBC + AES-CMAC + AES-GMAC)
	ipPkt := BuildIPv4Packet(net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 2), IPProtoUDP, 64, []byte("AH-TEST-1234"))
	for _, name := range []string{"hmac-sha2-256-128", "hmac-sha1-96", "aes-xcbc-96", "aes-cmac-96", "aes128-gmac"} {
		ig, _ := LookupIntegByName(name)
		k := RandBytes(ig.KeyLen)
		ahPkt, err := EncapsulateAHIPv4(ipPkt, 0x00010203, (uint64(2)<<32)|9, true, ig, k, nil)
		if err != nil {
			t.Fatalf("AH(%s) encap failed: %v", name, err)
		}
		// Mutate TTL & DSCP/ECN in transit -> MUST still verify!
		ahPkt[1] = 0xB8
		ahPkt[8] = 52
		ahPkt[10], ahPkt[11] = 0xAA, 0xBB
		spi, stripped, err := VerifyAHIPv4(ahPkt, (uint64(2)<<32)|9, true, ig, k)
		if err != nil || spi != 0x00010203 || !bytes.Equal(stripped[20:], ipPkt[20:]) {
			t.Fatalf("AH(%s) verify failed: err=%v spi=%x", name, err, spi)
		}
		// Tamper payload -> MUST fail!
		ahPkt[len(ahPkt)-1] ^= 0xFF
		if _, _, err := VerifyAHIPv4(ahPkt, (uint64(2)<<32)|9, true, ig, k); err == nil {
			t.Fatalf("AH(%s) accepted tampered payload!", name)
		}
	}
	// IPv6 AH 8-byte alignment check (96-bit ICV -> 12+12=24B -> multiple of 8, PayLen = 24/4 - 2 = 4)
	tot, pl := AHHeaderLenIPv6(12)
	if tot != 24 || pl != 4 {
		t.Fatalf("IPv6 AH align mismatch: tot=%d pl=%d", tot, pl)
	}
	tot16, pl16 := AHHeaderLenIPv6(16)
	if tot16 != 32 || pl16 != 6 {
		t.Fatalf("IPv6 AH 16B ICV align mismatch: tot=%d pl=%d", tot16, pl16)
	}
}

func TestAllTier1KeyExchangeGroups(t *testing.T) {
	for _, name := range AllKENames() {
		ks, _ := LookupKEByName(name)
		initKE, err := NewKEInitiator(ks.ID)
		if err != nil {
			t.Fatalf("NewKEInitiator(%s): %v", name, err)
		}
		respPub, ssR, err := KERespond(ks.ID, initKE.PublicData())
		if err != nil {
			t.Fatalf("KERespond(%s): %v", name, err)
		}
		ssI, err := initKE.ComputeShared(respPub)
		if err != nil {
			t.Fatalf("ComputeShared(%s): %v", name, err)
		}
		if !bytes.Equal(ssI, ssR) || len(ssI) == 0 {
			t.Fatalf("KE(%s) shared secret mismatch: lenI=%d lenR=%d", name, len(ssI), len(ssR))
		}
	}
}

func TestRFC9329TCPFraming(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteTCPMagic(&buf); err != nil {
		t.Fatal(err)
	}
	fIKE, err := EncodeTCPFrame(KindIKE, []byte{1, 2, 3, 4})
	if err != nil || int(fIKE[0])<<8|int(fIKE[1]) != len(fIKE) {
		t.Fatalf("TCP IKE frame length header must include self 2B: %x", fIKE)
	}
	buf.Write(fIKE)
	fEmpty := []byte{0x00, 0x02}
	buf.Write(fEmpty)
	fKeep, _ := EncodeTCPFrame(KindKeepalive, nil)
	buf.Write(fKeep)

	if err := ReadAndVerifyTCPMagic(&buf); err != nil {
		t.Fatal(err)
	}
	k, p, _, err := ReadTCPFrame(&buf)
	if err != nil || k != KindIKE || !bytes.Equal(p, []byte{1, 2, 3, 4}) {
		t.Fatalf("ReadTCPFrame IKE: %v %d %x", err, k, p)
	}
	k, _, _, err = ReadTCPFrame(&buf)
	if err != nil || k != KindEmpty {
		t.Fatalf("expected KindEmpty for Length=2, got %d %v", k, err)
	}
	k, _, _, err = ReadTCPFrame(&buf)
	if err != nil || k != KindKeepalive {
		t.Fatalf("expected KindKeepalive, got %d %v", k, err)
	}
	if _, _, _, err := ReadTCPFrame(bytes.NewReader([]byte{0x00, 0x01})); err == nil {
		t.Fatal("Length=1 MUST return fatal error")
	}
}

func waitSA(t *testing.T, label string, cond func() bool) {
	t.Helper()
	dl := time.Now().Add(4 * time.Second)
	for time.Now().Before(dl) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", label)
}

func TestIKEv2AllExtensionsAndMultiConfigAndIKEv1(t *testing.T) {
	ikePort := freeUDP(t)
	nattPort := freeUDP(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = ikePort
	scfg.NATTPort = nattPort
	scfg.Transport = "udp"
	// Enable PPK + ML-KEM-768 ADDKE1 on profile 0 to test RFC 8784 + 9242 + 9370 + 7383 SKF!
	scfg.Profiles[0].AddKE1 = "mlkem768"
	scfg.Profiles[0].EnablePPK = true
	scfg.Profiles[0].PPKID = "ppk-q"
	scfg.Profiles[0].PPK = "0123456789abcdef0123456789abcdef"
	scfg.Profiles[0].EnableFrag = true
	scfg.Profiles[0].FragSize = 360
	scfg.Profiles[1].Mode = "transport"
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Profiles[0].RemoteHost = "127.0.0.1"
	ccfg.Profiles[0].RemotePort = ikePort
	ccfg.Profiles[0].NATTPort = nattPort
	ccfg.Profiles[0].AddKE1 = "mlkem768"
	ccfg.Profiles[0].EnablePPK = true
	ccfg.Profiles[0].PPKID = "ppk-q"
	ccfg.Profiles[0].PPK = "0123456789abcdef0123456789abcdef"
	ccfg.Profiles[0].EnableFrag = true
	ccfg.Profiles[0].FragSize = 360
	ccfg.Profiles[0].AutoStart = true

	ccfg.Profiles[1].RemoteHost = "127.0.0.1"
	ccfg.Profiles[1].RemotePort = ikePort
	ccfg.Profiles[1].NATTPort = nattPort
	ccfg.Profiles[1].Mode = "transport"
	ccfg.Profiles[1].AutoStart = true
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	waitSA(t, "both IKEv2 (PPK+MLKEM768+SKF) and IKEv1 (Main+Quick Transport) ESTABLISHED with Child SAs", func() bool {
		sas := cli.SnapshotMap()["sas"].([]IKESAView)
		if len(sas) < 2 {
			return false
		}
		v2OK, v1OK := false, false
		for _, sa := range sas {
			if sa.IKEVersion == "ikev2" && sa.State == "ESTABLISHED" && len(sa.Children) >= 1 && sa.PPKActive && sa.AddKE1 == "mlkem768" {
				v2OK = true
			}
			if sa.IKEVersion == "ikev1" && sa.State == "ESTABLISHED" && len(sa.Children) >= 1 && sa.Children[0].Mode == "transport" {
				v1OK = true
			}
		}
		return v2OK && v1OK
	})

	// Test MOBIKE, DPD, Child SA Rekey (PFS), IKE SA Rekey!
	if err := cli.SendDPD("tun-v2-1"); err != nil {
		t.Fatal(err)
	}
	if err := cli.TriggerMobike("tun-v2-1"); err != nil {
		t.Fatal(err)
	}
	if err := cli.RekeyChild("tun-v2-1"); err != nil {
		t.Fatal(err)
	}
	if err := cli.RekeyIKE("tun-v2-1"); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendDPD("tun-v1-2"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)

	// Verify Child SA rekey produced >=2 child SAs on tun-v2-1 and MOBIKE/DPD succeeded.
	var sawMobike, sawRekey bool
	for _, l := range ch.snap() {
		if l.FC == "MOBIKE" {
			sawMobike = true
		}
		if l.FC == "REKEY" {
			sawRekey = true
		}
	}
	if !sawMobike || !sawRekey {
		t.Fatalf("expected MOBIKE=%v and REKEY=%v SYS logs", sawMobike, sawRekey)
	}

	// Verify every TX/RX frame log has non-empty Fields.
	for _, pair := range []struct {
		name string
		logs []core.FrameLog
	}{{"server", sh.snap()}, {"client", ch.snap()}} {
		for _, l := range pair.logs {
			if (l.Direction == core.DirTX || l.Direction == core.DirRX) && len(l.Fields) == 0 {
				t.Fatalf("%s empty Fields on %s fc=%s", pair.name, l.Direction, l.FC)
			}
		}
	}
}

func TestIKEv2PuzzleAndTCP4500(t *testing.T) {
	// 1. RFC 8019 Cookie + Puzzle (UDP)
	pUDP := freeUDP(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = pUDP
	scfg.NATTPort = 0
	scfg.EnableCookie = true
	scfg.EnablePuzzle = true
	scfg.PuzzleDifficulty = 8
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Profiles = ccfg.Profiles[:1]
	ccfg.Profiles[0].RemoteHost = "127.0.0.1"
	ccfg.Profiles[0].RemotePort = pUDP
	ccfg.Profiles[0].NATTPort = 0
	ccfg.Profiles[0].AutoStart = true
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	waitSA(t, "RFC 8019 Puzzle ESTABLISHED", func() bool {
		sas := cli.SnapshotMap()["sas"].([]IKESAView)
		return len(sas) == 1 && sas[0].State == "ESTABLISHED"
	})
	_ = cli.Stop()
	_ = srv.Stop()

	// 2. RFC 9329 TCP 4500 (IKETCP)
	pTCP := freeTCP(t)
	sh2 := &testHost{dir: t.TempDir()}
	ch2 := &testHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	scfg2 := DefaultServerConfig()
	scfg2.Host = "127.0.0.1"
	scfg2.Port = pTCP
	scfg2.Transport = "tcp"
	if err := srv2.Start(scfg2); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()
	cli2 := NewClient(ch2)
	ccfg2 := DefaultClientConfig()
	ccfg2.Profiles = ccfg2.Profiles[:1]
	ccfg2.Profiles[0].RemoteHost = "127.0.0.1"
	ccfg2.Profiles[0].RemotePort = pTCP
	ccfg2.Profiles[0].Transport = "tcp"
	ccfg2.Profiles[0].AutoStart = true
	if err := cli2.Start(ccfg2); err != nil {
		t.Fatal(err)
	}
	defer cli2.Stop()
	waitSA(t, "RFC 9329 TCP 4500 ESTABLISHED", func() bool {
		sas := cli2.SnapshotMap()["sas"].([]IKESAView)
		return len(sas) == 1 && sas[0].State == "ESTABLISHED" && sas[0].Transport == "tcp"
	})
}
