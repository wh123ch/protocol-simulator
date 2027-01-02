package rdns

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
	"protosim/protocols/dns"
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

func assertAllTXRXFieldsAndParsedIP(t *testing.T, label string, logs []core.FrameLog, requireParsedIP bool) {
	t.Helper()
	tx, rx := 0, 0
	sawParsedIP := false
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
			if strings.HasPrefix(f.Name, "rDNS.") && strings.HasSuffix(f.Name, ".IP") && f.Value != "" {
				sawParsedIP = true
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
	if requireParsedIP && !sawParsedIP {
		t.Errorf("%s expected at least one rDNS.*.IP parsed field in TX/RX logs", label)
	}
}

func TestReverseFormatParseAndIPRange(t *testing.T) {
	rev4, fam4, err := FormatReverseIP("192.168.1.10")
	if err != nil || fam4 != "IPv4" || rev4 != "10.1.168.192.in-addr.arpa." {
		t.Fatalf("FormatReverseIP v4 got=%q fam=%q err=%v", rev4, fam4, err)
	}
	ip4, pfam4, cls4, ok := ParseReverseIP(rev4)
	if !ok || cls4 || pfam4 != "IPv4" || ip4 != "192.168.1.10" {
		t.Fatalf("ParseReverseIP v4 got=%q fam=%q cls=%v ok=%v", ip4, pfam4, cls4, ok)
	}

	rev6, fam6, err := FormatReverseIP("2001:db8::10")
	wantRev6 := "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
	if err != nil || fam6 != "IPv6" || rev6 != wantRev6 {
		t.Fatalf("FormatReverseIP v6 got=%q want=%q fam=%q err=%v", rev6, wantRev6, fam6, err)
	}
	ip6, pfam6, cls6, ok := ParseReverseIP(rev6)
	if !ok || cls6 || pfam6 != "IPv6" || ip6 != "2001:db8::10" {
		t.Fatalf("ParseReverseIP v6 got=%q fam=%q cls=%v ok=%v", ip6, pfam6, cls6, ok)
	}

	// IPv4-mapped IPv6 keeps ip6.arpa. semantics.
	mappedRev, mappedFam, err := FormatReverseIP("::ffff:192.0.2.1")
	if err != nil || mappedFam != "IPv6" || !strings.HasSuffix(mappedRev, ".ip6.arpa.") {
		t.Fatalf("mapped IPv6 got=%q fam=%q err=%v", mappedRev, mappedFam, err)
	}

	// RFC 2317 classless child entry (both "/" and "-" separators) and child zone origin.
	for _, name := range []string{"129.128/26.2.0.192.in-addr.arpa.", "129.128-26.2.0.192.in-addr.arpa."} {
		gotIP, gotFam, isCls, good := ParseReverseIP(name)
		if !good || !isCls || gotFam != "IPv4" || gotIP != "192.0.2.129" {
			t.Fatalf("ParseReverseIP RFC2317 %q got=%q fam=%q cls=%v ok=%v", name, gotIP, gotFam, isCls, good)
		}
	}
	znet, zfam, zcls, zok := ParseReverseName("128/26.2.0.192.in-addr.arpa.")
	if !zok || !zcls || zfam != "IPv4-net" || znet != "192.0.2.128/26" {
		t.Fatalf("ParseReverseName child zone got=%q fam=%q cls=%v ok=%v", znet, zfam, zcls, zok)
	}
	pnet, pfam, pcls, pok := ParseReverseName("8.b.d.0.1.0.0.2.ip6.arpa.")
	if !pok || pcls || pfam != "IPv6-net" || pnet != "2001:db8::/32" {
		t.Fatalf("ParseReverseName v6 zone got=%q fam=%q cls=%v ok=%v", pnet, pfam, pcls, pok)
	}

	// Invalid cases.
	for _, bad := range []string{"999.1.168.192.in-addr.arpa.", "01.1.168.192.in-addr.arpa.", "example.com.", "g.0.0.0.ip6.arpa."} {
		if _, _, _, ok := ParseReverseIP(bad); ok {
			t.Errorf("expected ParseReverseIP(%q) to fail", bad)
		}
	}

	// ExpandIPRange tests.
	cidrList, err := ExpandIPRange("192.0.2.128/30", 16)
	if err != nil || len(cidrList) != 4 || cidrList[0] != "192.0.2.128" || cidrList[3] != "192.0.2.131" {
		t.Fatalf("ExpandIPRange CIDR got=%v err=%v", cidrList, err)
	}
	dashList, err := ExpandIPRange("192.168.1.10-12", 16)
	if err != nil || len(dashList) != 3 || dashList[2] != "192.168.1.12" {
		t.Fatalf("ExpandIPRange short dash got=%v err=%v", dashList, err)
	}
	capped, err := ExpandIPRange("10.0.0.0/24", 10)
	if err != nil || len(capped) != 10 {
		t.Fatalf("ExpandIPRange cap got=%d err=%v", len(capped), err)
	}
	if !IPsEqual("2001:0db8::0010", "2001:db8::10") || IPsEqual("192.168.1.10", "::ffff:192.168.1.10") {
		t.Fatalf("IPsEqual semantics mismatch")
	}
}

func TestRFC2317DelegationModesAndDashSeparator(t *testing.T) {
	zones, ptrs, dels, fwds := DefaultSeedData()
	store := NewReverseStore(zones, ptrs, dels, fwds)

	// 1. FollowCNAME=true: returns CNAME + PTR for 192.0.2.129.
	rc, aa, ans, auth, _, meta := store.Resolve(dns.Question{Name: "129.2.0.192.in-addr.arpa.", Type: dns.TypePTR, Class: dns.ClassIN}, true, 300, dns.RCodeRefused, true)
	if rc != dns.RCodeNoError || !aa || !meta.Delegated || !meta.PTRHit {
		t.Fatalf("RFC2317 follow failed: rc=%d aa=%v meta=%+v", rc, aa, meta)
	}
	if len(ans) != 2 || ans[0].Type != dns.TypeCNAME || ans[0].Target != "129.128/26.2.0.192.in-addr.arpa." || ans[1].Type != dns.TypePTR || ans[1].Target != "host1.sub.example.local." {
		t.Fatalf("unexpected RFC2317 follow answers: %+v auth=%+v", ans, auth)
	}

	// 2. Direct QTYPE=CNAME returns only CNAME.
	rc, _, ans, _, _, _ = store.Resolve(dns.Question{Name: "129.2.0.192.in-addr.arpa.", Type: dns.TypeCNAME, Class: dns.ClassIN}, true, 300, dns.RCodeRefused, true)
	if rc != dns.RCodeNoError || len(ans) != 1 || ans[0].Type != dns.TypeCNAME {
		t.Fatalf("expected single CNAME answer, got rc=%d ans=%+v", rc, ans)
	}

	// 3. Direct child zone PTR query.
	rc, _, ans, _, _, meta = store.Resolve(dns.Question{Name: "129.128/26.2.0.192.in-addr.arpa.", Type: dns.TypePTR, Class: dns.ClassIN}, true, 300, dns.RCodeRefused, true)
	if rc != dns.RCodeNoError || !meta.Delegated || len(ans) != 1 || ans[0].Target != "host1.sub.example.local." {
		t.Fatalf("direct child PTR failed: rc=%d ans=%+v", rc, ans)
	}

	// 4. Missing PTR inside delegated subnet -> CNAME + NXDOMAIN + child SOA.
	rc, _, ans, auth, _, _ = store.Resolve(dns.Question{Name: "130.2.0.192.in-addr.arpa.", Type: dns.TypePTR, Class: dns.ClassIN}, true, 300, dns.RCodeRefused, true)
	if rc != dns.RCodeNXDomain || len(ans) != 1 || ans[0].Type != dns.TypeCNAME || len(auth) != 1 || auth[0].Type != dns.TypeSOA {
		t.Fatalf("expected CNAME+NXDOMAIN+SOA for missing child PTR, got rc=%d ans=%+v auth=%+v", rc, ans, auth)
	}

	// 5. FollowCNAME=false referral mode with conservative "-" separator.
	if _, err := store.UpsertDelegation(DelegationEntry{
		ID:          "del-dash",
		CIDR:        "192.0.2.192/26",
		Separator:   "-",
		TargetNS:    []string{"ns1.dash.example.local."},
		TTL:         300,
		FollowCNAME: false,
		Enabled:     true,
	}, 300); err != nil {
		t.Fatal(err)
	}
	rc, _, ans, auth, _, meta = store.Resolve(dns.Question{Name: "193.2.0.192.in-addr.arpa.", Type: dns.TypePTR, Class: dns.ClassIN}, true, 300, dns.RCodeRefused, true)
	if rc != dns.RCodeNoError || !meta.Delegated || len(ans) != 1 || ans[0].Target != "193.192-26.2.0.192.in-addr.arpa." || len(auth) != 1 || auth[0].Type != dns.TypeNS {
		t.Fatalf("referral mode failed: rc=%d ans=%+v auth=%+v", rc, ans, auth)
	}
}

func TestTCPCoalescingAndFragmentationViaDNSCodec(t *testing.T) {
	m1, _ := dns.EncodeMessage(&dns.Message{
		Header:    dns.Header{ID: 0x0011, RD: true},
		Questions: []dns.Question{{Name: "10.1.168.192.in-addr.arpa.", Type: dns.TypePTR, Class: dns.ClassIN}},
	}, false)
	m2, _ := dns.EncodeMessage(&dns.Message{
		Header:    dns.Header{ID: 0x0022, RD: true},
		Questions: []dns.Question{{Name: "129.128/26.2.0.192.in-addr.arpa.", Type: dns.TypePTR, Class: dns.ClassIN}},
	}, false)

	// Coalesced sticky buffer.
	var sticky bytes.Buffer
	if err := dns.WriteTCPMessage(&sticky, m1); err != nil {
		t.Fatal(err)
	}
	if err := dns.WriteTCPMessage(&sticky, m2); err != nil {
		t.Fatal(err)
	}
	g1, err := dns.ReadTCPMessage(&sticky)
	if err != nil || !bytes.Equal(g1, m1) {
		t.Fatalf("sticky 1 mismatch: %v", err)
	}
	g2, err := dns.ReadTCPMessage(&sticky)
	if err != nil || !bytes.Equal(g2, m2) {
		t.Fatalf("sticky 2 mismatch: %v", err)
	}

	// 1-byte fragmentation over io.Pipe.
	pr, pw := io.Pipe()
	var buf bytes.Buffer
	_ = dns.WriteTCPMessage(&buf, m1)
	_ = dns.WriteTCPMessage(&buf, m2)
	allBytes := buf.Bytes()
	go func() {
		defer pw.Close()
		for _, b := range allBytes {
			_, _ = pw.Write([]byte{b})
			time.Sleep(time.Millisecond)
		}
	}()
	f1, err := dns.ReadTCPMessage(pr)
	if err != nil || !bytes.Equal(f1, m1) {
		t.Fatalf("frag 1 mismatch: %v", err)
	}
	f2, err := dns.ReadTCPMessage(pr)
	if err != nil || !bytes.Equal(f2, m2) {
		t.Fatalf("frag 2 mismatch: %v", err)
	}
}

func TestUDPE2EFCrDNSBatchScanAndFaults(t *testing.T) {
	port := freeUDPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Transport = "udp"
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = "udp"
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Seeded PTR lookups (IPv4, IPv6, RFC 2317).
	ptrChecks := []struct {
		input      string
		wantTarget string
		wantDel    bool
	}{
		{"192.168.1.10", "web.example.local.", false},
		{"192.168.1.20", "mail.example.local.", false},
		{"10.0.0.1", "gw.corp.local.", false},
		{"2001:db8::10", "app6.example.local.", false},
		{"192.0.2.129", "host1.sub.example.local.", true},
	}
	for _, ck := range ptrChecks {
		res, err := cli.LookupPTR(ck.input, "PTR")
		if err != nil {
			t.Fatalf("LookupPTR(%s) err: %v", ck.input, err)
		}
		if res.RCode != dns.RCodeNoError || len(res.PTRTargets) == 0 || res.PTRTargets[0] != ck.wantTarget {
			t.Errorf("LookupPTR(%s) got targets=%v rcode=%s want=%s", ck.input, res.PTRTargets, res.RCodeName, ck.wantTarget)
		}
		if res.Delegated != ck.wantDel {
			t.Errorf("LookupPTR(%s) delegated=%v want=%v", ck.input, res.Delegated, ck.wantDel)
		}
	}

	// SOA & NS on reverse zone, NODATA, NXDOMAIN, outside REFUSED.
	if r, _ := cli.LookupPTR("1.168.192.in-addr.arpa.", "SOA"); r.RCode != dns.RCodeNoError || len(r.Answers) != 1 || r.Answers[0].Type != "SOA" {
		t.Errorf("SOA reverse zone failed: %+v", r)
	}
	if r, _ := cli.LookupPTR("1.168.192.in-addr.arpa.", "NS"); r.RCode != dns.RCodeNoError || len(r.Answers) != 1 || r.Answers[0].Type != "NS" {
		t.Errorf("NS reverse zone failed: %+v", r)
	}
	if r, _ := cli.LookupPTR("192.168.1.10", "A"); r.RCode != dns.RCodeNoError || len(r.Answers) != 0 {
		t.Errorf("expected NODATA for A query on reverse name, got %+v", r)
	}
	if r, _ := cli.LookupPTR("192.168.1.222", "PTR"); r.RCode != dns.RCodeNXDomain {
		t.Errorf("expected NXDOMAIN, got %s", r.RCodeName)
	}
	if r, _ := cli.LookupPTR("8.8.8.8", "PTR"); r.RCode != dns.RCodeRefused {
		t.Errorf("expected REFUSED outside zone, got %s", r.RCodeName)
	}

	// FCrDNS checks: PASS (IPv4, IPv6, RFC 2317), MISMATCH, NO_PTR, NO_FORWARD.
	for _, ip := range []string{"192.168.1.10", "2001:db8::10", "192.0.2.129"} {
		fc, err := cli.VerifyFCrDNS(ip)
		if err != nil || fc.Status != FCrDNSPass {
			t.Errorf("FCrDNS(%s) expected PASS, got %+v err=%v", ip, fc, err)
		}
	}
	if fc, err := cli.VerifyFCrDNS("192.168.1.99"); err != nil || fc.Status != FCrDNSMismatch {
		t.Errorf("FCrDNS(192.168.1.99) expected MISMATCH, got %+v err=%v", fc, err)
	}
	if fc, err := cli.VerifyFCrDNS("192.168.1.222"); err != nil || fc.Status != FCrDNSNoPTR {
		t.Errorf("FCrDNS(192.168.1.222) expected NO_PTR, got %+v err=%v", fc, err)
	}
	// Add PTR with no forward record -> NO_FORWARD.
	if _, err := srv.store.UpsertPTR(PTREntry{IP: "192.168.1.77", Target: "nofwd.example.local.", Enabled: true}, 300); err != nil {
		t.Fatal(err)
	}
	if fc, err := cli.VerifyFCrDNS("192.168.1.77"); err != nil || fc.Status != FCrDNSNoForward {
		t.Errorf("FCrDNS(192.168.1.77) expected NO_FORWARD, got %+v err=%v", fc, err)
	}

	// Separate external forward DNS server test.
	fwdPort := freeUDPPort(t)
	fwdSrv := NewServer(&captureHost{dir: t.TempDir()})
	fcfg := DefaultServerConfig()
	fcfg.Host = "127.0.0.1"
	fcfg.Port = fwdPort
	fcfg.Transport = "udp"
	fcfg.ForwardRecords = []ForwardEntry{{ID: "ext-1", Hostname: "nofwd.example.local.", Type: "A", IP: "192.168.1.77", TTL: 300, Enabled: true}}
	if err := fwdSrv.Start(fcfg); err != nil {
		t.Fatal(err)
	}
	defer fwdSrv.Stop()

	_ = cli.Stop()
	ccfg.ForwardHost = "127.0.0.1"
	ccfg.ForwardPort = fwdPort
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	if fc, err := cli.VerifyFCrDNS("192.168.1.77"); err != nil || fc.Status != FCrDNSPass {
		t.Errorf("FCrDNS with separate forward server expected PASS, got %+v err=%v", fc, err)
	}
	// Reset forward host back to self.
	_ = cli.Stop()
	ccfg.ForwardHost = ""
	ccfg.ForwardPort = 0
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}

	// Batch scan test.
	batch, err := cli.BatchScan("192.168.1.10, 192.168.1.20, 192.168.1.222, 192.0.2.129", 16)
	if err != nil {
		t.Fatalf("BatchScan failed: %v", err)
	}
	if batch.Total != 4 || batch.Found != 3 || batch.NXDomain != 1 || batch.Delegated != 1 {
		t.Fatalf("unexpected BatchScan summary: %+v", batch)
	}

	// Fault injection + malformed raw hex.
	_ = cli.SendRawHex("01 02")
	gov := core.DefaultGovernanceConfig()
	gov.DisabledOps = []string{"SOA"}
	gov.FaultRules = []core.FaultRule{
		{ID: "f1", Enabled: true, Op: "PTR", Target: "192.168.1.10", Action: core.FaultTruncate},
		{ID: "f2", Enabled: true, Op: "PTR", Target: "192.168.1.20", Action: core.FaultErrorCode, ErrorCode: "SERVFAIL"},
		{ID: "f3", Enabled: true, Op: "PTR", Target: "10.0.0.1", Action: core.FaultCorruptChecksum},
		{ID: "f4", Enabled: true, Op: "PTR", Target: "192.168.1.99", Action: core.FaultDrop},
	}
	srv.ApplyGovernance(gov)

	if r, _ := cli.LookupPTR("1.168.192.in-addr.arpa.", "SOA"); r.RCode != dns.RCodeRefused {
		t.Errorf("disabled SOA expected REFUSED, got %s", r.RCodeName)
	}
	if r, _ := cli.LookupPTR("192.168.1.10", "PTR"); !r.TC {
		t.Errorf("truncate fault expected TC=true")
	}
	if r, _ := cli.LookupPTR("192.168.1.20", "PTR"); r.RCode != dns.RCodeServFail {
		t.Errorf("error_code fault expected SERVFAIL, got %s", r.RCodeName)
	}
	if r, _ := cli.LookupPTR("10.0.0.1", "PTR"); r.Error == "" {
		t.Errorf("corrupt_checksum expected TXID mismatch error")
	}
	shortCfg := ccfg
	shortCfg.TimeoutMs = 250
	_ = cli.Stop()
	_ = cli.Start(shortCfg)
	if _, err := cli.LookupPTR("192.168.1.99", "PTR"); err == nil {
		t.Errorf("drop fault expected timeout error")
	}

	assertAllTXRXFieldsAndParsedIP(t, "udp/server", sh.snapshot(), true)
	assertAllTXRXFieldsAndParsedIP(t, "udp/client", ch.snapshot(), true)

	// Bilingual smoke test.
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(core.LangZhCN)
	if got := FCrDNSStatusText(FCrDNSPass); !strings.Contains(got, "Forward-confirmed") {
		t.Errorf("expected English FCrDNSStatusText, got %q", got)
	}
}

func TestTCPLifecycleConfigPersistIdleDisconnectAndReconnect(t *testing.T) {
	port := freeTCPPort(t)
	srvDir := t.TempDir()

	// Verify factory.New creates rdns-server.json cleanly.
	f := &factory{}
	sh1 := &captureHost{dir: srvDir}
	srvInst, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(srvDir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected persisted config at %s: %v", cfgPath, err)
	}

	rawStart, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"})
	if err := srvInst.Start(rawStart); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Transport = "tcp"
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srvInst.Stop()
		t.Fatal(err)
	}

	// Verify TCP PTR + FCrDNS work over persistent TCP.
	if res, err := cli.LookupPTR("192.0.2.129", "PTR"); err != nil || len(res.PTRTargets) != 1 || res.PTRTargets[0] != "host1.sub.example.local." {
		_ = cli.Stop()
		_ = srvInst.Stop()
		t.Fatalf("TCP RFC2317 PTR failed: %+v err=%v", res, err)
	}
	if fc, err := cli.VerifyFCrDNS("2001:db8::10"); err != nil || fc.Status != FCrDNSPass {
		_ = cli.Stop()
		_ = srvInst.Stop()
		t.Fatalf("TCP IPv6 FCrDNS failed: %+v err=%v", fc, err)
	}

	// Stop server while TCP client stays open and idle (< 2s).
	done := make(chan error, 1)
	go func() { done <- srvInst.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("srv Stop hung >2s with active TCP client")
	}

	waitSys := func(h *captureHost, fc string, timeout time.Duration) bool {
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

	if !waitSys(ch, "DISCONNECT", 2500*time.Millisecond) {
		t.Fatalf("TCP client did not detect idle disconnect")
	}
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !waitSys(sh1, kind, 200*time.Millisecond) {
			t.Errorf("TCP server missing SYS %s log", kind)
		}
	}

	// Restart server on same port and verify auto-reconnect.
	sh2 := &captureHost{dir: srvDir}
	srv2, err := f.New(core.RoleServer, sh2)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(rawStart); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	if !waitSys(ch, "RECONNECT", 5*time.Second) {
		t.Fatalf("TCP client did not auto-reconnect after server restart")
	}
	// Manual reconnect invocation test.
	if err := cli.Reconnect(); err != nil {
		t.Fatalf("manual Reconnect failed: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	_ = cli.Stop()

	assertAllTXRXFieldsAndParsedIP(t, "tcp/server", sh1.snapshot(), true)
	assertAllTXRXFieldsAndParsedIP(t, "tcp/client", ch.snapshot(), true)
}
