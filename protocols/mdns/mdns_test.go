package mdns

import (
	"encoding/json"
	"net"
	"reflect"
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

func (h *captureHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *captureHost) Emit(string, any)     {}
func (h *captureHost) NotifyStopped(string) {}
func (h *captureHost) ConfigDir() string    { return h.dir }
func (h *captureHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	var tx, rx int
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
			if strings.TrimSpace(f.Name) == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func assertNoByteSlices(t *testing.T, name string, v any) {
	t.Helper()
	var walk func(path string, rv reflect.Value)
	walk = func(path string, rv reflect.Value) {
		if !rv.IsValid() {
			return
		}
		switch rv.Kind() {
		case reflect.Interface, reflect.Ptr:
			if !rv.IsNil() {
				walk(path, rv.Elem())
			}
		case reflect.Slice:
			if rv.Type().Elem().Kind() == reflect.Uint8 {
				t.Errorf("%s exposes raw []byte at %s", name, path)
				return
			}
			for i := 0; i < rv.Len(); i++ {
				walk(path+"[]", rv.Index(i))
			}
		case reflect.Struct:
			rt := rv.Type()
			for i := 0; i < rv.NumField(); i++ {
				if rt.Field(i).IsExported() {
					walk(path+"."+rt.Field(i).Name, rv.Field(i))
				}
			}
		case reflect.Map:
			iter := rv.MapRange()
			for iter.Next() {
				walk(path+"["+iter.Key().String()+"]", iter.Value())
			}
		}
	}
	walk(name, reflect.ValueOf(v))
}

func startPair(t *testing.T, cfgMod func(*ServerConfig)) (*Server, *Client, *captureHost, *captureHost, int) {
	t.Helper()
	port := freeUDPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cli := NewClient(ch)

	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.MulticastEnabled = false
	scfg.AnnounceOnStart = false
	scfg.GoodbyeOnStop = true
	if cfgMod != nil {
		cfgMod(&scfg)
	}
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("start server: %v", err)
	}
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.MulticastEnabled = false
	ccfg.TimeoutMs = 800
	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatalf("start client: %v", err)
	}
	return srv, cli, sh, ch, port
}

func TestQUAndCacheFlushEncodingViaDNSCodec(t *testing.T) {
	orig := &dns.Message{
		Header: dns.Header{ID: 0, QR: false, AA: false},
		Questions: []dns.Question{
			{Name: "_http._tcp.local.", Type: dns.TypePTR, Class: WithTopBit(dns.ClassIN, true)},
			{Name: "protosim.local.", Type: dns.TypeA, Class: WithTopBit(dns.ClassIN, false)},
		},
	}
	rawQ, err := dns.EncodeMessage(orig, true)
	if err != nil {
		t.Fatalf("encode query: %v", err)
	}
	decQ, err := dns.DecodeMessage(rawQ)
	if err != nil {
		t.Fatalf("decode query: %v", err)
	}
	if decQ.Header.ID != 0 {
		t.Fatalf("expected ID=0, got %d", decQ.Header.ID)
	}
	if !HasTopBit(decQ.Questions[0].Class) || BaseClass(decQ.Questions[0].Class) != dns.ClassIN {
		t.Fatalf("QU bit not preserved: got 0x%04X", decQ.Questions[0].Class)
	}
	if HasTopBit(decQ.Questions[1].Class) {
		t.Fatalf("QM question unexpectedly has QU bit: 0x%04X", decQ.Questions[1].Class)
	}
	sumQ, fcQ, fieldsQ, isErrQ := DescribeMessageFieldsWithMode(rawQ, "QU")
	if isErrQ || len(fieldsQ) < 4 || !strings.Contains(sumQ, "QU") {
		t.Fatalf("unexpected query fields: sum=%q fc=%q err=%v n=%d", sumQ, fcQ, isErrQ, len(fieldsQ))
	}
	foundQU := false
	for _, f := range fieldsQ {
		if strings.Contains(f.Raw, "QU(0x8000)") {
			foundQU = true
		}
	}
	if !foundQU {
		t.Fatalf("DescribeMessageFields missing QU(0x8000) annotation: %+v", fieldsQ)
	}

	// Response with shared PTR (CF=0) and unique A/SRV/TXT (CF=1).
	resp := &dns.Message{
		Header: dns.Header{ID: 0, QR: true, AA: true},
		Answers: []dns.ResourceRecord{
			{Name: "_http._tcp.local.", Type: dns.TypePTR, Class: WithTopBit(dns.ClassIN, false), TTL: DefaultSharedTTL, Target: "protosim._http._tcp.local."},
			{Name: "protosim.local.", Type: dns.TypeA, Class: WithTopBit(dns.ClassIN, true), TTL: DefaultHostTTL, IP: "192.168.1.100"},
			{Name: "protosim.local.", Type: dns.TypeAAAA, Class: WithTopBit(dns.ClassIN, true), TTL: 0, IP: "fe80::100"},
		},
	}
	rawR, err := dns.EncodeMessage(resp, true)
	if err != nil {
		t.Fatalf("encode response: %v", err)
	}
	decR, err := dns.DecodeMessage(rawR)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !decR.Header.AA || !decR.Header.QR || decR.Header.ID != 0 {
		t.Fatalf("unexpected response header: %+v", decR.Header)
	}
	if HasTopBit(decR.Answers[0].Class) {
		t.Fatalf("shared PTR must NOT have Cache-Flush bit: 0x%04X", decR.Answers[0].Class)
	}
	if !HasTopBit(decR.Answers[1].Class) || BaseClass(decR.Answers[1].Class) != dns.ClassIN {
		t.Fatalf("unique A record missing Cache-Flush bit: 0x%04X", decR.Answers[1].Class)
	}
	sumR, _, fieldsR, isErrR := DescribeMessageFields(rawR)
	if isErrR || !strings.Contains(sumR, "[CF]") || !strings.Contains(sumR, "TTL=0") {
		t.Fatalf("unexpected response summary: %q err=%v", sumR, isErrR)
	}
	foundCF, foundGB := false, false
	for _, f := range fieldsR {
		if strings.Contains(f.Raw, "CF") {
			foundCF = true
		}
		if strings.Contains(f.Value, "GOODBYE") {
			foundGB = true
		}
	}
	if !foundCF || !foundGB {
		t.Fatalf("missing CF (%v) or GOODBYE (%v) field detail: %+v", foundCF, foundGB, fieldsR)
	}
}

func TestDNSSDBrowseAndServiceResolution(t *testing.T) {
	srv, cli, sh, ch, _ := startPair(t, nil)
	defer srv.Stop()
	defer cli.Stop()

	qu := true
	enumRes, err := cli.BrowseTypes(&qu)
	if err != nil {
		t.Fatalf("browse types: %v", err)
	}
	if enumRes.TimedOut || len(enumRes.Answers) != 3 {
		t.Fatalf("expected 3 seeded service types, got %d (timedOut=%v): %+v", len(enumRes.Answers), enumRes.TimedOut, enumRes.Answers)
	}
	gotTypes := map[string]bool{}
	for _, rr := range enumRes.Answers {
		gotTypes[rr.Value] = true
		if rr.CacheFlush {
			t.Errorf("meta-query PTR %s must NOT set Cache-Flush bit", rr.Value)
		}
	}
	for _, want := range []string{"_http._tcp.local.", "_ipp._tcp.local.", "_modbus._tcp.local."} {
		if !gotTypes[want] {
			t.Errorf("missing seeded service type %s (got %v)", want, gotTypes)
		}
	}

	// Browse _http._tcp.local. -> instance PTR + Additional SRV/TXT/A/AAAA.
	qm := false
	httpRes, err := cli.BrowseService("_http._tcp.local.", &qm)
	if err != nil {
		t.Fatalf("browse _http._tcp.local.: %v", err)
	}
	if len(httpRes.Answers) != 1 || httpRes.Answers[0].Value != "protosim._http._tcp.local." {
		t.Fatalf("unexpected PTR answers: %+v", httpRes.Answers)
	}
	if httpRes.Answers[0].CacheFlush {
		t.Errorf("instance PTR must NOT set Cache-Flush bit")
	}
	if len(httpRes.Additional) < 4 {
		t.Fatalf("expected SRV+TXT+A+AAAA in Additional (RFC 6763 §12.1), got %+v", httpRes.Additional)
	}
	for _, ar := range httpRes.Additional {
		if !ar.CacheFlush {
			t.Errorf("unique Additional RR %s %s expected Cache-Flush=true", ar.Name, ar.Type)
		}
	}

	// Resolve printer._ipp._tcp.local. (SRV + TXT + A/AAAA)
	resolved, err := cli.ResolveService("printer._ipp._tcp.local.", &qu)
	if err != nil {
		t.Fatalf("resolve printer: %v", err)
	}
	if resolved["targetHost"] != "printer.local." {
		t.Fatalf("expected targetHost printer.local., got %v", resolved["targetHost"])
	}

	// Verify A and AAAA direct queries for sensor.local.
	aRes, err := cli.Query("sensor.local.", "A", &qu)
	if err != nil || len(aRes.Answers) != 1 || aRes.Answers[0].Value != "192.168.1.102" {
		t.Fatalf("unexpected sensor A result: %+v err=%v", aRes, err)
	}
	aaaaRes, err := cli.Query("sensor.local.", "AAAA", &qu)
	if err != nil || len(aaaaRes.Answers) != 1 || aaaaRes.Answers[0].Value != "fe80::102" {
		t.Fatalf("unexpected sensor AAAA result: %+v err=%v", aaaaRes, err)
	}

	// Check JSON snapshots contain zero raw []byte fields.
	assertNoByteSlices(t, "serverSnapshot", srv.SnapshotMap())
	assertNoByteSlices(t, "clientSnapshot", cli.SnapshotMap())

	// Check both QU and QM counters incremented on server.
	stats := srv.SnapshotMap()["stats"].(map[string]any)
	if stats["quReqs"].(uint64) == 0 || stats["qmReqs"].(uint64) == 0 {
		t.Fatalf("expected both QU and QM requests logged, got %+v", stats)
	}

	// Verify TX/RX Fields on both sides.
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
}

func TestAnnounceAndGoodbyeCacheRemoval(t *testing.T) {
	srv, cli, sh, ch, _ := startPair(t, nil)
	defer cli.Stop()

	// Prime peer registration in loopback mode via one query.
	qu := true
	if _, err := cli.Query("protosim.local.", "A", &qu); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	cli.ClearCache()

	// Manual unsolicited Announce should populate all 3 seeded services in client cache.
	sent, err := srv.SendAnnounce("")
	if err != nil || sent == 0 {
		_ = srv.Stop()
		t.Fatalf("SendAnnounce failed: sent=%d err=%v", sent, err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		snap := cli.SnapshotMap()
		svcs := snap["services"].([]DiscoveredService)
		if len(svcs) >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	snap := cli.SnapshotMap()
	svcs := snap["services"].([]DiscoveredService)
	if len(svcs) != 3 {
		_ = srv.Stop()
		t.Fatalf("expected 3 services after Announce, got %d: %+v", len(svcs), svcs)
	}

	// Manual single-service Goodbye (TTL=0) should remove sensor._modbus._tcp.local.
	if _, err := srv.SendGoodbye("svc-modbus"); err != nil {
		_ = srv.Stop()
		t.Fatalf("SendGoodbye single: %v", err)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		snap = cli.SnapshotMap()
		svcs = snap["services"].([]DiscoveredService)
		if len(svcs) == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(svcs) != 2 {
		_ = srv.Stop()
		t.Fatalf("expected 2 services after single Goodbye, got %d: %+v", len(svcs), svcs)
	}

	// Stop() should emit Goodbye (TTL=0) for remaining services and finish well under 2s.
	stopStart := time.Now()
	if err := srv.Stop(); err != nil {
		t.Fatalf("Stop error: %v", err)
	}
	if elapsed := time.Since(stopStart); elapsed >= 2*time.Second {
		t.Fatalf("Stop() took too long: %v", elapsed)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		snap = cli.SnapshotMap()
		svcs = snap["services"].([]DiscoveredService)
		recs := snap["records"].([]RRView)
		if len(svcs) == 0 && len(recs) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(svcs) != 0 || len(cli.SnapshotMap()["records"].([]RRView)) != 0 {
		t.Fatalf("expected cache completely cleared after Stop() Goodbye, got svcs=%+v", svcs)
	}

	assertAllTXRXHaveFields(t, "server-announce", sh.snapshot())
	assertAllTXRXHaveFields(t, "client-announce", ch.snapshot())
}

func TestFaultInjectionAndDisabledQTYPE(t *testing.T) {
	srv, cli, _, _, _ := startPair(t, func(c *ServerConfig) {
		c.Governance.DisabledOps = []string{"TXT"}
		c.Governance.FaultRules = []core.FaultRule{
			// Note: core.ServerGov.MatchFault uses substring matching on Op, so place "AAAA" before "A".
			{ID: "f-err", Enabled: true, Op: "AAAA", Target: "protosim.local.", Action: core.FaultErrorCode, ErrorCode: "SERVFAIL", ProbPct: 100},
			{ID: "f-drop", Enabled: true, Op: "A", Target: "protosim.local.", Action: core.FaultDrop, ProbPct: 100},
			{ID: "f-trunc", Enabled: true, Op: "A", Target: "printer.local.", Action: core.FaultTruncate, ProbPct: 100},
			{ID: "f-corrupt", Enabled: true, Op: "A", Target: "sensor.local.", Action: core.FaultCorruptChecksum, ProbPct: 100},
			{ID: "f-delay", Enabled: true, Op: "SRV", Target: "protosim._http._tcp.local.", Action: core.FaultDelay, DelayMs: 120, ProbPct: 100},
		}
	})
	defer srv.Stop()
	defer cli.Stop()

	qu := true
	// Disabled TXT -> silent timeout.
	cli.mu.Lock()
	cli.cfg.TimeoutMs = 250
	cli.mu.Unlock()
	if r, err := cli.Query("protosim._http._tcp.local.", "TXT", &qu); err != nil || !r.TimedOut {
		t.Fatalf("expected disabled TXT to time out, got %+v err=%v", r, err)
	}
	// Fault drop -> silent timeout.
	if r, err := cli.Query("protosim.local.", "A", &qu); err != nil || !r.TimedOut {
		t.Fatalf("expected drop fault to time out, got %+v err=%v", r, err)
	}
	// Fault error_code SERVFAIL -> reply packet received with RCode=SERVFAIL (logged in RX!).
	cli.mu.Lock()
	cli.cfg.TimeoutMs = 600
	cli.mu.Unlock()
	rErr, err := cli.Query("protosim.local.", "AAAA", &qu)
	if err != nil || rErr.Packets == 0 || rErr.RCodeName != "SERVFAIL" {
		t.Fatalf("expected SERVFAIL fault reply packet, got %+v err=%v", rErr, err)
	}
	// Fault delay -> succeeds with latency >= 100ms.
	rDelay, err := cli.Query("protosim._http._tcp.local.", "SRV", &qu)
	if err != nil || rDelay.TimedOut || rDelay.LatencyMs < 100 {
		t.Fatalf("expected delayed SRV >=100ms, got %+v err=%v", rDelay, err)
	}
	// Fault truncate & corrupt -> trigger RX error counter on client or raw error frame.
	cli.mu.Lock()
	cli.cfg.TimeoutMs = 250
	cli.mu.Unlock()
	_, _ = cli.Query("printer.local.", "A", &qu)
	_, _ = cli.Query("sensor.local.", "A", &qu)

	stats := srv.SnapshotMap()["stats"].(map[string]any)
	if stats["faultHits"].(uint64) < 5 {
		t.Fatalf("expected at least 5 fault hits, got %v", stats["faultHits"])
	}
}

func TestBilingualMessagesAndShortFrames(t *testing.T) {
	defer core.SetLanguage(core.LangZhCN)

	core.SetLanguage(core.LangZhCN)
	sumZh, fcZh, fieldsZh, isErrZh := DescribeMessageFields([]byte{0x00, 0x01})
	if !isErrZh || fcZh != "ERR" || len(fieldsZh) == 0 || !strings.Contains(sumZh, "异常短帧") {
		t.Fatalf("unexpected zh short frame: %q %q %v", sumZh, fcZh, fieldsZh)
	}
	_, errZh := NewClient(nil).Query("test.local.", "A", nil)
	if errZh == nil || !strings.Contains(errZh.Error(), "未启动") {
		t.Fatalf("expected zh error, got %v", errZh)
	}

	core.SetLanguage(core.LangEnUS)
	sumEn, fcEn, fieldsEn, isErrEn := DescribeMessageFields([]byte{0x00, 0x01})
	if !isErrEn || fcEn != "ERR" || len(fieldsEn) == 0 || !strings.Contains(sumEn, "short frame") {
		t.Fatalf("unexpected en short frame: %q %q %v", sumEn, fcEn, fieldsEn)
	}
	_, errEn := NewClient(nil).Query("test.local.", "A", nil)
	if errEn == nil || !strings.Contains(errEn.Error(), "not started") {
		t.Fatalf("expected en error, got %v", errEn)
	}

	// Verify plugin registration & config persistence.
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("mdns plugin not registered")
	}
	info := f.Info()
	if info.ID != "mdns" || info.Name != "mDNS" || info.DefaultPort != 5353 {
		t.Fatalf("unexpected Info(): %+v", info)
	}
	dir := t.TempDir()
	h := &captureHost{dir: dir}
	inst, err := f.New(core.RoleServer, h)
	if err != nil {
		t.Fatalf("new server instance: %v", err)
	}
	raw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": freeUDPPort(t), "multicastEnabled": false, "announceOnStart": false})
	if err := inst.Start(raw); err != nil {
		t.Fatalf("start via plugin: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- inst.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("plugin stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("plugin Stop() hung >2s")
	}
}
