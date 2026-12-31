package syslog

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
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

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog, requireTX, requireRX bool) {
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields (rawHex=%q)", label, i, l.Direction, l.FC, l.Summary, l.RawHex)
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s fc=%q field[%d] has EMPTY Name (%+v)", label, i, l.Direction, l.FC, j, f)
			}
		}
	}
	if requireTX && tx == 0 {
		t.Errorf("%s expected TX logs, got 0", label)
	}
	if requireRX && rx == 0 {
		t.Errorf("%s expected RX logs, got 0", label)
	}
}

func hasSysLog(logs []core.FrameLog, fcMatch string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), strings.ToUpper(fcMatch)) {
			return true
		}
	}
	return false
}

func hasSysLogNoErr(logs []core.FrameLog, fcMatch string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && !l.IsError && strings.Contains(strings.ToUpper(l.FC), strings.ToUpper(fcMatch)) {
			return true
		}
	}
	return false
}

func waitForLogs(t *testing.T, srv *Server, want int) []LogRecord {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := srv.SnapshotMap()
		if list, ok := snap["logs"].([]LogRecord); ok && len(list) >= want {
			return list
		}
		time.Sleep(20 * time.Millisecond)
	}
	snap := srv.SnapshotMap()
	list, _ := snap["logs"].([]LogRecord)
	t.Fatalf("timed out waiting for %d server logs, got %d", want, len(list))
	return nil
}

func TestRFC5424And3164CodecAndValidation(t *testing.T) {
	// 1. Valid RFC 5424 with multiple SDs, escaping, and UTF-8 BOM
	now := time.Date(2026, 4, 7, 9, 5, 1, 3_000_000, time.UTC) // .003000Z preserves leading zeros
	msg := SyslogMessage{
		Format:    FormatRFC5424,
		Facility:  4,
		Severity:  2, // PRI 34
		Timestamp: FormatRFC3339Timestamp(now),
		Hostname:  "router.example.com",
		AppName:   "sshd",
		ProcID:    "1234",
		MsgID:     "ID47",
		SDElements: []SDElement{
			{ID: "timeQuality", Params: []SDParam{{Name: "tzKnown", Value: "1"}, {Name: "isSynced", Value: "1"}, {Name: "syncAccuracy", Value: "50"}}},
			{ID: "origin", Params: []SDParam{{Name: "ip", Value: "192.0.2.1"}, {Name: "ip", Value: "192.0.2.2"}}},
			{ID: "meta", Params: []SDParam{{Name: "sequenceId", Value: "42"}, {Name: "sysUpTime", Value: "999"}}},
			{ID: "custom@32473", Params: []SDParam{{Name: "note", Value: `a"b\c]d`}}},
		},
		IncludeUTF8BOM: true,
		Msg:            "你好，Syslog!",
	}
	raw, err := EncodeMessage(msg, now)
	if err != nil {
		t.Fatalf("encode 5424: %v", err)
	}
	if !strings.HasPrefix(string(raw), "<34>1 2026-04-07T09:05:01.003000Z router.example.com sshd 1234 ID47 ") {
		t.Fatalf("unexpected header: %s", string(raw))
	}
	if strings.Contains(string(raw), "] [") {
		t.Fatalf("must not contain space between SD elements: %s", string(raw))
	}
	sum, fc, fields, info, isErr := DescribeSyslogFrame(raw, FrameMeta{Transport: TransportUDP, Framing: FramingUDP})
	if isErr || fc != "5424" || info.Malformed {
		t.Fatalf("unexpected parse err: isErr=%v fc=%s errors=%v sdWarnings=%v sum=%s", isErr, fc, info.Errors, info.SDWarnings, sum)
	}
	if len(fields) == 0 || info.PRI != 34 || info.Facility != 4 || info.Severity != 2 {
		t.Fatalf("bad PRI/fields: %+v", info)
	}
	if !info.HasUTF8BOM || info.MsgEncoding != "utf8-bom" || info.Msg != "你好，Syslog!" {
		t.Fatalf("BOM decode mismatch: has=%v enc=%s msg=%q", info.HasUTF8BOM, info.MsgEncoding, info.Msg)
	}
	if len(info.SDElements) != 4 || len(info.SDElements[1].Params) != 2 {
		t.Fatalf("expected 4 SD elements and duplicate param on origin: %+v", info.SDElements)
	}
	if got := info.SDElements[3].Params[0].UnescapedValue; got != `a"b\c]d` {
		t.Fatalf("SD unescape mismatch: got %q", got)
	}

	// 2. Illegal SD escape preserved verbatim, illegal "] [" space, duplicate SD-ID, timeQuality rule
	badSD := []byte(`<165>1 2026-04-07T09:05:01Z h a - - [dup@32473 x="ok\q\z"][dup@32473 y="1"][timeQuality isSynced="0" syncAccuracy="10"] [extra@32473 k="v"]`)
	_, _, _, badInfo, badErr := DescribeSyslogFrame(badSD, FrameMeta{Transport: TransportTCP, Framing: FramingOctetCount})
	if !badErr || !badInfo.Malformed {
		t.Fatalf("expected malformed for bad SD: %+v", badInfo)
	}
	if len(badInfo.SDElements) < 1 || badInfo.SDElements[0].Params[0].UnescapedValue != `ok\q\z` {
		t.Fatalf("invalid escape must be preserved verbatim, got %+v", badInfo.SDElements)
	}
	if len(badInfo.SDElements[0].Params[0].InvalidEscapes) != 2 {
		t.Fatalf("expected 2 invalid escapes recorded, got %+v", badInfo.SDElements[0].Params[0].InvalidEscapes)
	}
	warnJoined := strings.Join(badInfo.SDWarnings, " | ")
	for _, want := range []string{"dup@32473", "syncAccuracy", "] ["} {
		if !strings.Contains(warnJoined, want) {
			t.Errorf("expected SD warning mentioning %q, got %q", want, warnJoined)
		}
	}

	// 3. Timestamp strict checks
	for _, tc := range []struct {
		ts   string
		want bool
	}{
		{"-", true},
		{"2003-10-11T22:14:15.003Z", true},
		{"2003-10-11T22:14:15.123456+08:00", true},
		{"2003-10-11t22:14:15Z", false},         // lowercase t
		{"2003-10-11T22:14:15z", false},         // lowercase z
		{"2003-10-11T22:14:60Z", false},         // leap second
		{"2003-10-11T22:14:15.123456789Z", false}, // 9-digit nanoseconds
	} {
		ok, _ := ValidateRFC3339Timestamp(tc.ts)
		if ok != tc.want {
			t.Errorf("ValidateRFC3339Timestamp(%q) = %v, want %v", tc.ts, ok, tc.want)
		}
	}

	// 4. PRI checks (<0> valid, <00> invalid, <192> invalid)
	if _, _, ok, _ := parsePRI([]byte("<0>1 - - - - - -")); !ok {
		t.Errorf("<0> should be valid")
	}
	if _, _, ok, _ := parsePRI([]byte("<00>1 - - - - - -")); ok {
		t.Errorf("<00> must be rejected")
	}
	if _, _, ok, _ := parsePRI([]byte("<192>1 - - - - - -")); ok {
		t.Errorf("<192> must be rejected")
	}

	// 5. UTF-8 invalid after BOM and no-BOM Chinese and control chars
	invBOM := append([]byte(`<14>1 - - - - - - `), 0xEF, 0xBB, 0xBF, 0xFF, 0xFE, 0x00)
	_, _, _, invInfo, invErr := DescribeSyslogFrame(invBOM, FrameMeta{})
	if !invErr || invInfo.MsgEncoding != "utf8-bom-invalid" || !invInfo.HasNUL {
		t.Fatalf("expected utf8-bom-invalid + HasNUL, got enc=%s hasNul=%v err=%v", invInfo.MsgEncoding, invInfo.HasNUL, invErr)
	}
	noBOM := []byte(`<14>1 - - - - - - 中文无BOM`)
	_, _, _, nbInfo, _ := DescribeSyslogFrame(noBOM, FrameMeta{})
	if nbInfo.HasUTF8BOM || nbInfo.MsgEncoding != "unspecified-no-bom" {
		t.Fatalf("expected unspecified-no-bom, got has=%v enc=%s", nbInfo.HasUTF8BOM, nbInfo.MsgEncoding)
	}

	// 6. RFC 3164 roundtrip (single-digit day space padding + TAG[pid]:)
	ts3164 := FormatRFC3164Timestamp(time.Date(2026, 8, 7, 9, 5, 1, 0, time.Local))
	if ts3164 != "Aug  7 09:05:01" {
		t.Fatalf("unexpected BSD timestamp: %q", ts3164)
	}
	b3164, err := EncodeMessage(SyslogMessage{
		Format:   FormatRFC3164,
		Facility: 4,
		Severity: 2,
		Hostname: "mymachine",
		Tag:      "su",
		PID3164:  "555",
		Msg:      "'su root' failed",
	}, time.Date(2026, 8, 7, 9, 5, 1, 0, time.Local))
	if err != nil {
		t.Fatal(err)
	}
	_, fc3, _, info3, err3 := DescribeSyslogFrame(b3164, FrameMeta{Transport: TransportUDP})
	if err3 || fc3 != "3164" || info3.Tag != "su" || info3.PID3164 != "555" || info3.Content != "'su root' failed" {
		t.Fatalf("RFC 3164 parse mismatch: fc=%s err=%v info=%+v", fc3, err3, info3)
	}

	// 7. RFC 5424 without MSG (valid)
	noMsg := []byte(`<165>1 2003-10-11T22:14:15.003Z host app - ID47 [exampleSDID@32473 iut="3"]`)
	_, fcNoMsg, _, infoNoMsg, errNoMsg := DescribeSyslogFrame(noMsg, FrameMeta{})
	if errNoMsg || fcNoMsg != "5424" || infoNoMsg.MsgEncoding != "absent" {
		t.Fatalf("RFC 5424 without MSG should be valid: err=%v fc=%s enc=%s", errNoMsg, fcNoMsg, infoNoMsg.MsgEncoding)
	}
}

func TestTCPFramingCoalescingSplittingAndMethodChange(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = TransportTCP
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Coalesced stream mixing Octet-Counting, LF, NUL, CRLF (RFC 6587 §3.4.3 Method Change)!
	m1 := "<134>1 2026-04-07T09:05:01Z h1 a1 - M1 - octet-one"
	m2 := "<134>1 2026-04-07T09:05:02Z h1 a1 - M2 - nontrans-lf"
	m3 := "<134>1 2026-04-07T09:05:03Z h1 a1 - M3 - nontrans-nul"
	m4 := "<134>1 2026-04-07T09:05:04Z h1 a1 - M4 - nontrans-crlf"
	m5 := "<134>1 2026-04-07T09:05:05Z h1 a1 - M5 - octet-after-change"

	stream := fmt.Sprintf("%d %s%s\n%s\x00%s\r\n", len(m1), m1, m2, m3, m4)
	if _, err := conn.Write([]byte(stream)); err != nil {
		t.Fatal(err)
	}

	// Send m5 split across two TCP writes (half-packet segmentation).
	f5 := fmt.Sprintf("%d %s", len(m5), m5)
	if _, err := conn.Write([]byte(f5[:12])); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	if _, err := conn.Write([]byte(f5[12:])); err != nil {
		t.Fatal(err)
	}

	logs := waitForLogs(t, srv, 5)
	if len(logs) != 5 {
		t.Fatalf("expected 5 frames, got %d", len(logs))
	}
	gotFraming := map[string]int{}
	for _, l := range logs {
		gotFraming[l.Framing]++
	}
	if gotFraming[FramingOctetCount] != 2 || gotFraming[FramingNonTransLF] != 1 || gotFraming[FramingNonTransNUL] != 1 || gotFraming[FramingNonTransCRLF] != 1 {
		t.Fatalf("unexpected framing breakdown: %+v", gotFraming)
	}

	// Strictly verify NO application-layer ACK bytes are sent back by collector!
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	buf := make([]byte, 16)
	n, rerr := conn.Read(buf)
	if n > 0 {
		t.Fatalf("VIOLATION: server sent %d unexpected ACK bytes: %q", n, string(buf[:n]))
	}
	if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected read timeout (no server reply), got n=%d err=%v", n, rerr)
	}

	assertAllTXRXHaveFields(t, "tcp-method-change", sh.snapshot(), false, true)
}

func TestTLSAutoCertFingerprintsAndMandatoryOctetCounting(t *testing.T) {
	dir := t.TempDir()
	tlsPort := freeTCPPort(t)
	sh := &captureHost{dir: dir}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.TLSPort = tlsPort
	cfg.Transport = TransportTLS
	cfg.CertsDir = filepath.Join(dir, DefaultCertsDirName)
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// Verify auto-generated cert persisted in syslog-certs/ and fingerprints exposed.
	crtPath := filepath.Join(cfg.CertsDir, certFileName)
	if _, err := os.Stat(crtPath); err != nil {
		t.Fatalf("expected auto-generated cert at %s: %v", crtPath, err)
	}
	snap := srv.SnapshotMap()
	ci := snap["cert"].(CertInfo)
	if !strings.HasPrefix(ci.SHA256Fingerprint, "sha-256:") || !strings.HasPrefix(ci.SHA1Fingerprint, "sha-1:") {
		t.Fatalf("missing RFC 5425 fingerprints: %+v", ci)
	}

	// Connect client over TLS with skipTlsVerify=true.
	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = tlsPort
	cc.Transport = TransportTLS
	cc.Framing = FramingNonTransLF // must be silently forced to Octet-Counting per RFC 5425 §4.3
	cc.SkipTLSVerify = true
	if err := cli.Start(cc); err != nil {
		t.Fatalf("TLS client start: %v", err)
	}
	defer cli.Stop()

	res, err := cli.SendMessage(SyslogMessage{Format: FormatRFC5424, Facility: 16, Severity: 5, Msg: "tls-secure-msg", IncludeUTF8BOM: true})
	if err != nil {
		t.Fatalf("TLS send: %v", err)
	}
	if res.Framing != FramingTLSOctet {
		t.Fatalf("expected mandatory tls-octet-counting, got %s", res.Framing)
	}
	logs := waitForLogs(t, srv, 1)
	if logs[0].Transport != TransportTLS || logs[0].Framing != FramingTLSOctet || !logs[0].HasUTF8BOM {
		t.Fatalf("unexpected TLS server log: %+v", logs[0])
	}

	// Verify server rejects Non-Transparent framing over TLS as framing violation.
	rawTLS, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", tlsPort), &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawTLS.Write([]byte("<134>1 2026-04-07T09:05:01Z h a - - - illegal-nontrans\n"))
	time.Sleep(150 * time.Millisecond)
	_ = rawTLS.Close()

	st := srv.SnapshotMap()["stats"].(map[string]any)
	if st["framingViolations"].(uint64) < 1 {
		t.Fatalf("expected framingViolation >= 1 for non-octet-counting over TLS, got %v", st["framingViolations"])
	}

	assertAllTXRXHaveFields(t, "tls/server", sh.snapshot(), false, true)
	assertAllTXRXHaveFields(t, "tls/client", ch.snapshot(), true, false)

	// Re-load cert from same directory and verify persistence/reuse.
	_, ci2, err := loadOrGenerateServerTLSConfig(cfg.CertsDir, ClientAuthNone, nil, false)
	if err != nil || ci2.SHA256Fingerprint != ci.SHA256Fingerprint {
		t.Fatalf("expected reused certificate fingerprint %s, got %s (err=%v)", ci.SHA256Fingerprint, ci2.SHA256Fingerprint, err)
	}
}

func TestUDPNoAckAndOversizePolicies(t *testing.T) {
	udpPort := freeUDPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = udpPort
	cfg.Transport = TransportUDP
	cfg.MaxFrameBytes = 480
	cfg.OversizePolicy = OversizeTruncate
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ch := &captureHost{dir: t.TempDir()}
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = udpPort
	cc.Transport = TransportUDP
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	if _, err := cli.SendMessage(SyslogMessage{Format: FormatRFC5424, Facility: 1, Severity: 5, Msg: strings.Repeat("X", 600)}); err != nil {
		t.Fatal(err)
	}
	logs := waitForLogs(t, srv, 1)
	if !logs[0].Truncated {
		t.Fatalf("expected oversize UDP message to be truncated")
	}

	// Switch policy to drop and verify dropped frame counter increments and ring buffer does not grow.
	cfg.OversizePolicy = OversizeDrop
	srv.ApplyConfig(cfg)
	if _, err := cli.SendMessage(SyslogMessage{Format: FormatRFC5424, Facility: 1, Severity: 5, Msg: strings.Repeat("Y", 600)}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	snap := srv.SnapshotMap()
	st := snap["stats"].(map[string]any)
	if st["oversizeDropped"].(uint64) != 1 {
		t.Fatalf("expected oversizeDropped=1, got %v", st["oversizeDropped"])
	}
	if got := len(snap["logs"].([]LogRecord)); got != 1 {
		t.Fatalf("dropped oversize frame must not enter ring buffer, got %d logs", got)
	}

	// Verify raw UDP socket gets zero reply bytes.
	pc, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", udpPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_, _ = pc.Write([]byte("<13>Apr  7 09:05:01 h tag: no-reply-check"))
	_ = pc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	buf := make([]byte, 16)
	if n, rerr := pc.Read(buf); n > 0 || (rerr != nil && !rerr.(net.Error).Timeout() && !isConnResetErr(rerr)) {
		t.Fatalf("unexpected UDP reply: n=%d err=%v", n, rerr)
	}

	assertAllTXRXHaveFields(t, "udp/server", sh.snapshot(), false, true)
	assertAllTXRXHaveFields(t, "udp/client", ch.snapshot(), true, false)
}

func TestIdleStopPromptnessReconnectAndPriorityQueue(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("syslog not registered")
	}
	dir := t.TempDir()
	port := freeTCPPort(t)
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": TransportTCP})
	craw, _ := json.Marshal(map[string]any{
		"host":                "127.0.0.1",
		"port":                port,
		"transport":           TransportTCP,
		"autoReconnect":       true,
		"reconnectIntervalMs": 500,
		"queueMaxSize":        16,
	})

	sh1 := &captureHost{dir: dir}
	srv1, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv1.Start(sraw); err != nil {
		t.Fatal(err)
	}
	// Verify syslog-server.json created automatically.
	if _, err := os.Stat(filepath.Join(dir, ServerConfigFileName)); err != nil {
		t.Fatalf("expected %s to be auto-created: %v", ServerConfigFileName, err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	if err := cli.Start(craw); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	time.Sleep(120 * time.Millisecond)

	// Verify Stop() returns promptly (<2s) while client stays connected.
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1.Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("srv1.Stop hung >2s with active client!")
	}

	s1logs := sh1.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysLog(s1logs, kind) {
			t.Errorf("srv1 missing SYS %s log", kind)
		}
	}

	// Verify idle client detects disconnect promptly.
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSysLog(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSysLog(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("idle client did not emit DISCONNECT SYS log")
	}

	// Test RFC 5424 §8.6 priority eviction on offline queue (max 16):
	// enqueue 16 Debug (7), then 1 Emergency (0) -> Debug evicted, Emergency kept!
	for i := 0; i < 16; i++ {
		params, _ := json.Marshal(SyslogMessage{Format: FormatRFC5424, Facility: 16, Severity: 7, Msg: fmt.Sprintf("dbg-%d", i)})
		if _, err := cli.Invoke("send_message", params); err != nil {
			t.Fatal(err)
		}
	}
	critParams, _ := json.Marshal(SyslogMessage{Format: FormatRFC5424, Facility: 0, Severity: 0, Msg: "EMERGENCY-MUST-SURVIVE"})
	if _, err := cli.Invoke("send_message", critParams); err != nil {
		t.Fatal(err)
	}

	// Restart server on same port and verify automatic RECONNECT + queue flush!
	sh2 := &captureHost{dir: dir}
	srv2, err := f.New(core.RoleServer, sh2)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv2.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hasSysLogNoErr(ch.snapshot(), "RECONNECT") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !hasSysLogNoErr(ch.snapshot(), "RECONNECT") {
		t.Fatalf("client did not emit RECONNECT success log")
	}

	time.Sleep(300 * time.Millisecond)
	srv2Snap, _ := srv2.Invoke("get_snapshot", nil)
	srv2Logs := srv2Snap.(map[string]any)["logs"].([]LogRecord)
	foundEmerg := false
	for _, r := range srv2Logs {
		if strings.Contains(r.Msg, "EMERGENCY-MUST-SURVIVE") {
			foundEmerg = true
		}
	}
	if !foundEmerg {
		t.Fatalf("expected EMERGENCY message to survive priority queue eviction and flush on reconnect")
	}

	_ = cli.Stop()
	_ = srv2.Stop()
	assertAllTXRXHaveFields(t, "reconnect/cli", ch.snapshot(), true, false)
	assertAllTXRXHaveFields(t, "reconnect/srv2", sh2.snapshot(), false, true)
}

func TestFaultInjectionAndBilingualOutput(t *testing.T) {
	// Bilingual check
	origLang := core.GetLanguage()
	defer core.SetLanguage(origLang)

	sample := []byte(`<34>1 2026-04-07T09:05:01Z h app 10 M1 - hello`)
	core.SetLanguage(core.LangZhCN)
	zhSum, _, zhFields, _, _ := DescribeSyslogFrame(sample, FrameMeta{Transport: TransportTCP, Framing: FramingOctetCount})
	_, _, _, _, zhErr := DescribeSyslogFrame([]byte(`<00>bad`), FrameMeta{})
	core.SetLanguage(core.LangEnUS)
	enSum, _, enFields, _, _ := DescribeSyslogFrame(sample, FrameMeta{Transport: TransportTCP, Framing: FramingOctetCount})
	_, _, _, _, enErr := DescribeSyslogFrame([]byte(`<00>bad`), FrameMeta{})
	if !zhErr || !enErr || zhSum == "" || enSum == "" {
		t.Fatalf("expected valid bilingual summaries and errors")
	}
	var zhHasCN, enNoCN bool
	for _, f := range zhFields {
		if strings.Contains(f.Value, "传输层") || strings.Contains(f.Value, "标准格式") {
			zhHasCN = true
		}
	}
	enNoCN = true
	for _, f := range enFields {
		if strings.Contains(f.Value, "传输层") || strings.Contains(f.Value, "标准格式") {
			enNoCN = false
		}
	}
	if !zhHasCN || !enNoCN {
		t.Fatalf("bilingual field check failed: zhHasCN=%v enNoCN=%v", zhHasCN, enNoCN)
	}

	// Fault injection: drop + truncate + disconnect on TCP server
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = TransportTCP
	cfg.Governance.FaultRules = []core.FaultRule{
		{ID: "f-drop", Enabled: true, Op: "sev7", Action: core.FaultDrop, Remaining: 0},
		{ID: "f-trunc", Enabled: true, Op: "sev6", Action: core.FaultTruncate, Remaining: 1},
		{ID: "f-disc", Enabled: true, Op: "sev3", Action: core.FaultDisconnect, Remaining: 1},
	}
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	sendOC := func(s string) {
		_, _ = fmt.Fprintf(conn, "%d %s", len(s), s)
	}
	sendOC(`<135>1 2026-04-07T09:05:01Z h a - - - debug-should-drop`) // sev 7 -> drop
	sendOC(`<134>1 2026-04-07T09:05:02Z h a - - - info-should-truncate-payload-0123456789`) // sev 6 -> truncate
	time.Sleep(100 * time.Millisecond)
	sendOC(`<131>1 2026-04-07T09:05:03Z h a - - - err-triggers-disconnect`) // sev 3 -> disconnect

	// Connection should be closed by fault disconnect rule.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, rerr := bufio.NewReader(conn).ReadByte()
	if rerr == nil || (rerr != io.EOF && !isConnResetErr(rerr)) {
		t.Fatalf("expected server disconnect fault to close socket, got %v", rerr)
	}

	st := srv.SnapshotMap()["stats"].(map[string]any)
	if st["faultDropped"].(uint64) != 1 || st["faultTruncated"].(uint64) != 1 || st["faultDisconnected"].(uint64) != 1 {
		t.Fatalf("unexpected fault counters: drop=%v trunc=%v disc=%v", st["faultDropped"], st["faultTruncated"], st["faultDisconnected"])
	}
	assertAllTXRXHaveFields(t, "fault/server", sh.snapshot(), false, true)

	// Quick ReadStreamFrame sanity check with trailing EOF half-frame
	br := bufio.NewReader(bytes.NewBufferString("<134>1 2026-04-07T09:05:01Z h a - - - no-lf-eof"))
	p, meta, err := ReadStreamFrame(br, false, 8192, TrailerAuto, false)
	if err != io.EOF || !meta.Truncated || !strings.Contains(string(p), "no-lf-eof") {
		t.Fatalf("expected EOF truncated frame, got p=%q meta=%+v err=%v", string(p), meta, err)
	}
}
