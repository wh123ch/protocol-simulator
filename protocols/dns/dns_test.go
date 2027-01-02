package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type captureHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *captureHost) Emit(string, any)     {}
func (h *captureHost) NotifyStopped(string) {}
func (h *captureHost) ConfigDir() string    { return h.dir }
func (h *captureHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *captureHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	tx, rx := 0, 0
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if l.Direction == core.DirTX {
			tx++
		} else {
			rx++
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestCodecRoundTripAllRecordTypesAndCompression(t *testing.T) {
	longTXT := strings.Repeat("A", 300)
	msg := &Message{
		Header: Header{
			ID:     0x1234,
			QR:     true,
			Opcode: OpcodeQuery,
			AA:     true,
			RD:     true,
			RA:     false,
			RCode:  RCodeNoError,
		},
		Questions: []Question{
			{Name: "www.example.local.", Type: TypeANY, Class: ClassIN},
		},
		Answers: []ResourceRecord{
			{Name: "www.example.local.", Type: TypeCNAME, Class: ClassIN, TTL: 300, Target: "example.local."},
			{Name: "example.local.", Type: TypeA, Class: ClassIN, TTL: 300, IP: "192.168.1.100"},
			{Name: "example.local.", Type: TypeAAAA, Class: ClassIN, TTL: 300, IP: "2001:db8::100"},
			{Name: "example.local.", Type: TypeNS, Class: ClassIN, TTL: 3600, Target: "ns1.example.local."},
			{Name: "example.local.", Type: TypeMX, Class: ClassIN, TTL: 600, Priority: 10, Target: "mail.example.local."},
			{Name: "example.local.", Type: TypeTXT, Class: ClassIN, TTL: 300, TXT: []string{"v=spf1 mx ~all", longTXT}},
			{Name: "_sip._tcp.example.local.", Type: TypeSRV, Class: ClassIN, TTL: 300, Priority: 10, Weight: 60, Port: 5060, Target: "sip.example.local."},
			{Name: "100.1.168.192.in-addr.arpa.", Type: TypePTR, Class: ClassIN, TTL: 300, Target: "example.local."},
		},
		Authority: []ResourceRecord{
			{
				Name: "example.local.", Type: TypeSOA, Class: ClassIN, TTL: 300,
				SOA: &SOAData{MName: "ns1.example.local.", RName: "admin.example.local.", Serial: 2027010101, Refresh: 3600, Retry: 600, Expire: 604800, Minimum: 300},
			},
		},
		Additional: []ResourceRecord{
			{
				Name:    ".",
				Type:    TypeOPT,
				Class:   1232,
				EDNSVer: 0,
				DO:      true,
				Options: []EDNSOption{{Code: 10, Data: []byte{1, 2, 3, 4}}},
			},
		},
	}

	uncomp, err := EncodeMessage(msg, false)
	if err != nil {
		t.Fatalf("EncodeMessage uncompressed: %v", err)
	}
	comp, err := EncodeMessage(msg, true)
	if err != nil {
		t.Fatalf("EncodeMessage compressed: %v", err)
	}
	if len(comp) >= len(uncomp) {
		t.Fatalf("expected compressed (%d) < uncompressed (%d)", len(comp), len(uncomp))
	}

	got, err := DecodeMessage(comp)
	if err != nil {
		t.Fatalf("DecodeMessage compressed: %v", err)
	}
	if got.Header.ID != 0x1234 || !got.Header.QR || !got.Header.AA || !got.Header.RD {
		t.Fatalf("unexpected header: %+v", got.Header)
	}
	if len(got.Answers) != 8 || len(got.Authority) != 1 || len(got.Additional) != 1 {
		t.Fatalf("unexpected counts: AN=%d NS=%d AR=%d", len(got.Answers), len(got.Authority), len(got.Additional))
	}
	if got.Answers[1].IP != "192.168.1.100" || got.Answers[2].IP != "2001:db8::100" {
		t.Fatalf("IP mismatch: %s / %s", got.Answers[1].IP, got.Answers[2].IP)
	}
	if strings.Join(got.Answers[5].TXT, "") != "v=spf1 mx ~all"+longTXT {
		t.Fatalf("TXT long chunk mismatch")
	}
	if got.Answers[6].Port != 5060 || got.Answers[6].Weight != 60 || got.Answers[6].Target != "sip.example.local." {
		t.Fatalf("SRV mismatch: %+v", got.Answers[6])
	}
	if got.Authority[0].SOA == nil || got.Authority[0].SOA.Serial != 2027010101 {
		t.Fatalf("SOA mismatch: %+v", got.Authority[0].SOA)
	}
	opt, idx := got.FindOPT()
	if idx < 0 || opt.Class != 1232 || !opt.DO || len(opt.Options) != 1 || opt.Options[0].Code != 10 {
		t.Fatalf("OPT mismatch: %+v", opt)
	}

	// Verify SRV target is NOT compressed per RFC 2782 (ends with 0x00 root byte, not 0xC0 ptr).
	if bytes.Contains(comp, []byte{0x03, 's', 'i', 'p', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x05, 'l', 'o', 'c', 'a', 'l', 0x00}) == false {
		t.Fatalf("expected uncompressed SRV target domain per RFC 2782")
	}

	// Verify DescribeMessageFields covers every RR.
	_, _, fields, isErr := DescribeMessageFields(comp)
	if isErr || len(fields) < 10 {
		t.Fatalf("unexpected DescribeMessageFields: isErr=%v len=%d", isErr, len(fields))
	}
}

func TestCompressionLoopAndMalformedGuards(t *testing.T) {
	// Self-referential pointer at offset 12 -> 0xC0 0x0C.
	loopMsg := make([]byte, 18)
	binary.BigEndian.PutUint16(loopMsg[0:2], 0xABCD)
	binary.BigEndian.PutUint16(loopMsg[4:6], 1)
	loopMsg[12] = 0xC0
	loopMsg[13] = 0x0C
	binary.BigEndian.PutUint16(loopMsg[14:16], TypeA)
	binary.BigEndian.PutUint16(loopMsg[16:18], ClassIN)

	if _, err := DecodeMessage(loopMsg); !errors.Is(err, ErrCompressionLoop) {
		t.Fatalf("expected ErrCompressionLoop, got %v", err)
	}
	_, _, fields, isErr := DescribeMessageFields(loopMsg)
	if !isErr || len(fields) == 0 {
		t.Fatalf("expected error + non-empty fields for loop msg")
	}

	// Mutual loop 12 -> 14 -> 12.
	mutual := make([]byte, 20)
	binary.BigEndian.PutUint16(mutual[4:6], 1)
	mutual[12], mutual[13] = 0xC0, 0x0E
	mutual[14], mutual[15] = 0xC0, 0x0C
	if _, err := DecodeMessage(mutual); !errors.Is(err, ErrCompressionLoop) {
		t.Fatalf("expected ErrCompressionLoop for mutual loop, got %v", err)
	}

	// Out-of-bounds pointer.
	oob := make([]byte, 18)
	binary.BigEndian.PutUint16(oob[4:6], 1)
	oob[12], oob[13] = 0xC0, 0xFF
	if _, err := DecodeMessage(oob); err == nil {
		t.Fatalf("expected error for OOB pointer")
	}

	// Reserved label type 01xxxxxx.
	resLbl := make([]byte, 18)
	binary.BigEndian.PutUint16(resLbl[4:6], 1)
	resLbl[12] = 0x41
	if _, err := DecodeMessage(resLbl); err == nil {
		t.Fatalf("expected error for reserved label type")
	}

	// Short frame fields check.
	_, _, sf, isErr := DescribeMessageFields([]byte{0x01, 0x02})
	if !isErr || len(sf) == 0 || sf[0].Name == "" {
		t.Fatalf("expected error + non-empty fields for short frame")
	}

	// Multiple OPT records -> ErrMultipleOPT.
	multiOPT := &Message{
		Header:     Header{ID: 1, QDCount: 1},
		Questions:  []Question{{Name: "example.local.", Type: TypeA, Class: ClassIN}},
		Additional: []ResourceRecord{MakeOPT(1232, false), MakeOPT(1232, false)},
	}
	rawMulti, err := EncodeMessage(multiOPT, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeMessage(rawMulti); !errors.Is(err, ErrMultipleOPT) {
		t.Fatalf("expected ErrMultipleOPT, got %v", err)
	}
}

func TestReverseIPHelpers(t *testing.T) {
	v4, err := FormatReverseIPv4("192.168.1.100")
	if err != nil || v4 != "100.1.168.192.in-addr.arpa." {
		t.Fatalf("FormatReverseIPv4 got=%q err=%v", v4, err)
	}
	if _, err := FormatReverseIPv4("2001:db8::1"); err == nil {
		t.Fatalf("expected error passing IPv6 to FormatReverseIPv4")
	}
	v6, err := FormatReverseIPv6("2001:db8::100")
	wantV6 := "0.0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
	if err != nil || v6 != wantV6 {
		t.Fatalf("FormatReverseIPv6 got=%q want=%q err=%v", v6, wantV6, err)
	}
	if _, err := FormatReverseIPv6("not-an-ip"); err == nil {
		t.Fatalf("expected error for invalid IPv6")
	}
}

func TestTCPStickyPacketsAndFragmentation(t *testing.T) {
	m1, _ := EncodeMessage(&Message{
		Header:    Header{ID: 0x0001, RD: true},
		Questions: []Question{{Name: "a.example.local.", Type: TypeA, Class: ClassIN}},
	}, false)
	m2, _ := EncodeMessage(&Message{
		Header:    Header{ID: 0x0002, RD: true},
		Questions: []Question{{Name: "b.example.local.", Type: TypeAAAA, Class: ClassIN}},
	}, false)

	// Coalesced (sticky) write: both frames concatenated in one buffer.
	var sticky bytes.Buffer
	if err := WriteTCPMessage(&sticky, m1); err != nil {
		t.Fatal(err)
	}
	if err := WriteTCPMessage(&sticky, m2); err != nil {
		t.Fatal(err)
	}
	got1, err := ReadTCPMessage(&sticky)
	if err != nil || !bytes.Equal(got1, m1) {
		t.Fatalf("sticky frame 1 mismatch: err=%v", err)
	}
	got2, err := ReadTCPMessage(&sticky)
	if err != nil || !bytes.Equal(got2, m2) {
		t.Fatalf("sticky frame 2 mismatch: err=%v", err)
	}

	// Fragmented write: 1 byte at a time over io.Pipe.
	pr, pw := io.Pipe()
	var buf bytes.Buffer
	_ = WriteTCPMessage(&buf, m1)
	_ = WriteTCPMessage(&buf, m2)
	full := buf.Bytes()
	go func() {
		defer pw.Close()
		for _, b := range full {
			_, _ = pw.Write([]byte{b})
			time.Sleep(time.Millisecond)
		}
	}()
	f1, err := ReadTCPMessage(pr)
	if err != nil || !bytes.Equal(f1, m1) {
		t.Fatalf("frag frame 1 mismatch: err=%v", err)
	}
	f2, err := ReadTCPMessage(pr)
	if err != nil || !bytes.Equal(f2, m2) {
		t.Fatalf("frag frame 2 mismatch: err=%v", err)
	}
}

func TestUDPAndTCPE2EAllFeaturesAndFaults(t *testing.T) {
	udpPort := freeUDPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = udpPort
	scfg.Transport = "udp"
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = udpPort
	ccfg.Transport = "udp"
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Forward A, AAAA, CNAME chain, MX+glue, TXT, SRV+glue, wildcard, PTR v4/v6, SOA, NODATA, NXDOMAIN, REFUSED.
	checks := []struct {
		name      string
		qtype     string
		wantRCode uint8
		minAns    int
		minAdd    int
	}{
		{"example.local", "A", RCodeNoError, 1, 0},
		{"example.local", "AAAA", RCodeNoError, 1, 0},
		{"www.example.local", "A", RCodeNoError, 2, 0}, // CNAME + A
		{"example.local", "MX", RCodeNoError, 1, 1},    // MX + glue
		{"example.local", "TXT", RCodeNoError, 1, 0},
		{"_sip._tcp.example.local", "SRV", RCodeNoError, 1, 1}, // SRV + glue
		{"foo.app.example.local", "A", RCodeNoError, 1, 0},     // wildcard
		{"100.1.168.192.in-addr.arpa", "PTR", RCodeNoError, 1, 0},
		{"example.local", "SOA", RCodeNoError, 1, 0},
		{"example.local", "PTR", RCodeNoError, 0, 0},     // NODATA
		{"missing.example.local", "A", RCodeNXDomain, 0, 0},
		{"other.invalid", "A", RCodeRefused, 0, 0},
	}
	for _, ck := range checks {
		res, err := cli.Query(QueryParams{Name: ck.name, Type: ck.qtype})
		if err != nil {
			t.Fatalf("UDP query %s %s error: %v", ck.name, ck.qtype, err)
		}
		if res.RCode != ck.wantRCode {
			t.Errorf("UDP %s %s RCode=%d want=%d", ck.name, ck.qtype, res.RCode, ck.wantRCode)
		}
		if len(res.Answers) < ck.minAns {
			t.Errorf("UDP %s %s answers=%d want>=%d (%+v)", ck.name, ck.qtype, len(res.Answers), ck.minAns, res.Answers)
		}
		if len(res.Additional) < ck.minAdd {
			t.Errorf("UDP %s %s additional=%d want>=%d", ck.name, ck.qtype, len(res.Additional), ck.minAdd)
		}
		if !res.EDNS {
			t.Errorf("UDP %s %s expected EDNS OPT echoed", ck.name, ck.qtype)
		}
	}

	// Send malformed raw packet & multiple OPT -> FORMERR.
	_ = cli.SendRawHex("01 02")
	multiOPT, _ := EncodeMessage(&Message{
		Header:     Header{ID: 99, RD: true},
		Questions:  []Question{{Name: "example.local.", Type: TypeA, Class: ClassIN}},
		Additional: []ResourceRecord{MakeOPT(1232, false), MakeOPT(1232, false)},
	}, false)
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpPort})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(multiOPT)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 512)
	if n, rerr := conn.Read(buf); rerr == nil {
		dm, _ := DecodeMessage(buf[:n])
		if dm == nil || dm.Header.RCode != RCodeFormErr {
			t.Errorf("expected FORMERR for multiple OPT, got %+v", dm)
		}
	} else {
		t.Errorf("no FORMERR response for multiple OPT: %v", rerr)
	}
	_ = conn.Close()

	// Fault injection: truncate, error_code, corrupt_checksum, drop, disabled QTYPE.
	gov := core.DefaultGovernanceConfig()
	gov.DisabledOps = []string{"NS"}
	gov.FaultRules = []core.FaultRule{
		{ID: "f1", Enabled: true, Op: "A", Target: "trunc.example.local", Action: core.FaultTruncate},
		{ID: "f2", Enabled: true, Op: "A", Target: "sf.example.local", Action: core.FaultErrorCode, ErrorCode: "SERVFAIL"},
		{ID: "f3", Enabled: true, Op: "A", Target: "badid.example.local", Action: core.FaultCorruptChecksum},
		{ID: "f4", Enabled: true, Op: "A", Target: "drop.example.local", Action: core.FaultDrop},
	}
	srv.ApplyGovernance(gov)

	if r, _ := cli.Query(QueryParams{Name: "example.local", Type: "NS"}); r.RCode != RCodeRefused {
		t.Errorf("disabled NS expected REFUSED, got %d", r.RCode)
	}
	if r, _ := cli.Query(QueryParams{Name: "trunc.example.local", Type: "A"}); !r.TC {
		t.Errorf("truncate fault expected TC=true")
	}
	if r, _ := cli.Query(QueryParams{Name: "sf.example.local", Type: "A"}); r.RCode != RCodeServFail {
		t.Errorf("error_code fault expected SERVFAIL, got %d", r.RCode)
	}
	if r, _ := cli.Query(QueryParams{Name: "badid.example.local", Type: "A"}); r.Error == "" {
		t.Errorf("corrupt_checksum fault expected TXID mismatch error")
	}
	shortCliCfg := ccfg
	shortCliCfg.TimeoutMs = 250
	_ = cli.Stop()
	_ = cli.Start(shortCliCfg)
	if _, err := cli.Query(QueryParams{Name: "drop.example.local", Type: "A"}); err == nil {
		t.Errorf("drop fault expected timeout error")
	}

	assertAllTXRXFields(t, "udp/server", sh.snapshot())
	assertAllTXRXFields(t, "udp/client", ch.snapshot())

	// English language smoke check.
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(core.LangZhCN)
	if got := RCodeText(RCodeNXDomain); !strings.Contains(got, "Non-existent") {
		t.Errorf("expected English RCodeText, got %q", got)
	}
	_, _, ef, _ := DescribeMessageFields([]byte{0x01})
	if len(ef) == 0 || !strings.Contains(ef[0].Value, "shorter") {
		t.Errorf("expected English field description, got %+v", ef)
	}
}

func TestTCPDoTLifecycleIdleDisconnectAndReconnect(t *testing.T) {
	tcpPort := freeTCPPort(t)
	dotPort := freeTCPPort(t)
	srvDir := t.TempDir()

	sh1 := &captureHost{dir: srvDir}
	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = tcpPort
	scfg.Transport = "tcp"
	scfg.EnableDoT = true
	scfg.DoTPort = dotPort
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	// Verify auto-generated self-signed cert persisted under dns-certs/.
	certFile := filepath.Join(srvDir, CertsDirName, "cert.pem")
	keyFile := filepath.Join(srvDir, CertsDirName, "key.pem")
	if _, err := os.Stat(certFile); err != nil {
		t.Fatalf("expected persisted cert at %s: %v", certFile, err)
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatalf("expected persisted key at %s: %v", keyFile, err)
	}

	// DoT E2E query.
	dotHost := &captureHost{dir: t.TempDir()}
	dotCli := NewClient(dotHost)
	dcfg := DefaultClientConfig()
	dcfg.Host = "127.0.0.1"
	dcfg.Port = dotPort
	dcfg.Transport = "dot"
	dcfg.InsecureSkipVerify = true
	dcfg.AutoReconnect = true
	dcfg.ReconnectIntervalMs = 500
	if err := dotCli.Start(dcfg); err != nil {
		_ = srv1.Stop()
		t.Fatalf("DoT client start: %v", err)
	}
	res, err := dotCli.Query(QueryParams{Name: "web.example.local", Type: "AAAA"})
	if err != nil || res.RCode != RCodeNoError || len(res.Answers) != 1 || res.Answers[0].Value != "2001:db8::101" {
		_ = dotCli.Stop()
		_ = srv1.Stop()
		t.Fatalf("DoT query failed: res=%+v err=%v", res, err)
	}

	// TCP client stays idle -> server Stop() must return <2s and client must detect disconnect & reconnect.
	tcpHost := &captureHost{dir: t.TempDir()}
	tcpCli := NewClient(tcpHost)
	tcfg := DefaultClientConfig()
	tcfg.Host = "127.0.0.1"
	tcfg.Port = tcpPort
	tcfg.Transport = "tcp"
	tcfg.AutoReconnect = true
	tcfg.ReconnectIntervalMs = 500
	if err := tcpCli.Start(tcfg); err != nil {
		_ = dotCli.Stop()
		_ = srv1.Stop()
		t.Fatalf("TCP client start: %v", err)
	}
	if r, err := tcpCli.Query(QueryParams{Name: "example.local", Type: "A"}); err != nil || len(r.Answers) != 1 {
		t.Fatalf("TCP query failed: %+v err=%v", r, err)
	}

	// Stop srv1 while both TCP & DoT clients remain open and idle.
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1 Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("srv1 Stop hung >2s with active TCP & DoT clients")
	}

	waitForSys := func(h *captureHost, fc string, timeout time.Duration) bool {
		dl := time.Now().Add(timeout)
		for time.Now().Before(dl) {
			for _, l := range h.snapshot() {
				if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), fc) {
					return true
				}
			}
			time.Sleep(30 * time.Millisecond)
		}
		return false
	}

	if !waitForSys(tcpHost, "DISCONNECT", 2500*time.Millisecond) {
		t.Fatalf("TCP client did not emit DISCONNECT SYS log while idle")
	}
	if !waitForSys(dotHost, "DISCONNECT", 2500*time.Millisecond) {
		t.Fatalf("DoT client did not emit DISCONNECT SYS log while idle")
	}

	// Restart server reusing persisted cert and verify auto-reconnect.
	sh2 := &captureHost{dir: srvDir}
	srv2 := NewServer(sh2)
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	if !waitForSys(tcpHost, "RECONNECT", 5*time.Second) {
		t.Fatalf("TCP client did not auto-reconnect after server restart")
	}
	if !waitForSys(dotHost, "RECONNECT", 5*time.Second) {
		t.Fatalf("DoT client did not auto-reconnect after server restart")
	}

	_ = tcpCli.Stop()
	_ = dotCli.Stop()
	assertAllTXRXFields(t, "tcp/server", sh1.snapshot())
	assertAllTXRXFields(t, "tcp/client", tcpHost.snapshot())
	assertAllTXRXFields(t, "dot/client", dotHost.snapshot())
}
