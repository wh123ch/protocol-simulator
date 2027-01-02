package nmea

import (
	"encoding/json"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type memHost struct {
	mu      sync.Mutex
	dir     string
	logs    []core.FrameLog
	stopped []string
}

func (h *memHost) Emit(event string, payload any) {}
func (h *memHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}
func (h *memHost) NotifyStopped(reason string) {
	h.mu.Lock()
	h.stopped = append(h.stopped, reason)
	h.mu.Unlock()
}
func (h *memHost) ConfigDir() string { return h.dir }

func (h *memHost) snapshotLogs() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func (h *memHost) countSys(fc string) int {
	n := 0
	for _, l := range h.snapshotLogs() {
		if l.Direction == core.DirSYS && l.FC == fc {
			n++
		}
	}
	return n
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) int {
	t.Helper()
	count := 0
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		count++
		if len(l.Fields) == 0 {
			t.Fatalf("%s log[%d] %s/%s missing Fields (summary=%q)", label, i, l.Direction, l.FC, l.Summary)
		}
		for j, f := range l.Fields {
			if strings.TrimSpace(f.Name) == "" {
				t.Fatalf("%s log[%d] %s/%s field[%d] has empty Name", label, i, l.Direction, l.FC, j)
			}
		}
	}
	return count
}

func TestXORChecksumAndFraming(t *testing.T) {
	raw := "!AIVDM,1,1,,B,177KQJ5000G?tO`K>RA1wUbN0TKH,0*5C\r\n"
	s, err := ParseSentence([]byte(raw))
	if err != nil {
		t.Fatalf("expected valid Type 1 sentence, got err=%v", err)
	}
	if !s.ChecksumOK || s.CalcChecksum != "5C" || s.GotChecksum != "5C" {
		t.Fatalf("unexpected checksum state: %+v", s)
	}
	if s.Prefix != '!' || s.Header != "AIVDM" || s.Talker != "AI" || s.Type != "VDM" {
		t.Fatalf("unexpected header parse: %+v", s)
	}
	if s.LenExceeded {
		t.Fatalf("49B sentence should not exceed 82B limit")
	}

	// Lowercase hex checksum accepted
	lower := strings.Replace(raw, "*5C", "*5c", 1)
	if s2, err := ParseSentence([]byte(lower)); err != nil || !s2.ChecksumOK {
		t.Fatalf("lowercase checksum should succeed: err=%v ok=%v", err, s2.ChecksumOK)
	}

	// Bad checksum
	bad := strings.Replace(raw, "*5C", "*5D", 1)
	sBad, err := ParseSentence([]byte(bad))
	if err == nil || sBad == nil || sBad.ChecksumOK {
		t.Fatalf("bad checksum must return error with parsed sentence")
	}
	if _, _, fields, isErr := DescribeSentenceFields([]byte(bad), sBad, nil, "", err); !isErr || len(fields) == 0 {
		t.Fatalf("bad checksum description must flag error and include non-empty fields")
	}

	// Missing checksum
	noCS := "$GPGGA,123519,4807.038,N,01131.324,E,1,08,0.9,545.4,M,46.9,M,,\r\n"
	if sMiss, err := ParseSentence([]byte(noCS)); err == nil || sMiss.HasChecksum {
		t.Fatalf("missing checksum must fail validation")
	}

	// EnsureChecksum helper
	wrapped := EnsureChecksum("GPGGA,123519,4807.038,N,01131.324,E,1,08,0.9,545.4,M,46.9,M,,", true)
	if _, err := ParseSentence([]byte(wrapped)); err != nil {
		t.Fatalf("EnsureChecksum produced invalid sentence %q: %v", wrapped, err)
	}
}

func TestReferenceAIVDMType1AndType5(t *testing.T) {
	// Official gpsd AIVDM.adoc Type 1 reference vector
	t1Raw := "!AIVDM,1,1,,B,177KQJ5000G?tO`K>RA1wUbN0TKH,0*5C\r\n"
	s1, err := ParseSentence([]byte(t1Raw))
	if err != nil {
		t.Fatalf("parse Type 1: %v", err)
	}
	reasm := NewAISReassembler()
	m1, complete, _, err := reasm.Push(s1)
	if err != nil || !complete || m1 == nil {
		t.Fatalf("decode Type 1 failed: complete=%v err=%v", complete, err)
	}
	if m1.Type != 1 || m1.MMSI != 477553000 {
		t.Fatalf("Type 1 mismatch: type=%d mmsi=%d", m1.Type, m1.MMSI)
	}
	if math.Abs(m1.Lon-(-122.3458333)) > 0.001 || math.Abs(m1.Lat-47.5828333) > 0.001 {
		t.Fatalf("Type 1 pos mismatch: lat=%.6f lon=%.6f", m1.Lat, m1.Lon)
	}
	if m1.Heading != 181 || math.Abs(m1.COG-51.0) > 0.05 || m1.SOG != 0.0 {
		t.Fatalf("Type 1 kinematics mismatch: hdg=%d cog=%.1f sog=%.1f", m1.Heading, m1.COG, m1.SOG)
	}

	// Official gpsd AIVDM.adoc 2-part Type 5 reference vector
	t5p1 := "!AIVDM,2,1,3,B,55P5TL01VIaAL@7WKO@mBplU@<PDhh000000001S;AJ::4A80?4i@E53,0*3E\r\n"
	t5p2 := "!AIVDM,2,2,3,B,1@0000000000000,2*55\r\n"
	sp1, err := ParseSentence([]byte(t5p1))
	if err != nil {
		t.Fatalf("parse Type 5 part 1: %v", err)
	}
	sp2, err := ParseSentence([]byte(t5p2))
	if err != nil {
		t.Fatalf("parse Type 5 part 2: %v", err)
	}
	msg, done, note, err := reasm.Push(sp1)
	if err != nil || done || msg != nil {
		t.Fatalf("part 1 must buffer: done=%v err=%v note=%s", done, err, note)
	}
	if reasm.PendingCount() != 1 {
		t.Fatalf("expected 1 pending multi-part bucket, got %d", reasm.PendingCount())
	}
	m5, done, _, err := reasm.Push(sp2)
	if err != nil || !done || m5 == nil {
		t.Fatalf("part 2 must complete reassembly: done=%v err=%v", done, err)
	}
	if m5.Type != 5 || m5.MMSI != 369190000 || m5.IMO != 6710932 || m5.Callsign != "WDA9674" || m5.VesselName != "MT.MITCHELL" || m5.Destination != "SEATTLE" {
		t.Fatalf("Type 5 mismatch: %+v", m5)
	}
	if m5.ShipType != 99 || m5.ToBow != 90 || m5.ToStern != 90 || m5.ToPort != 10 || m5.ToStarboard != 10 || math.Abs(m5.Draught-6.0) > 0.01 {
		t.Fatalf("Type 5 dimensions/draught/type mismatch: %+v", m5)
	}
	if m5.ETAMonth != 1 || m5.ETADay != 2 || m5.ETAHour != 8 || m5.ETAMinute != 0 || m5.EPFD != 1 {
		t.Fatalf("Type 5 ETA/EPFD mismatch: %+v", m5)
	}
	if reasm.PendingCount() != 0 {
		t.Fatalf("expected 0 pending buckets after completion")
	}

	// Out-of-order reassembly test
	_, done, _, err = reasm.Push(sp2)
	if err != nil || done {
		t.Fatalf("out-of-order part 2 should wait: done=%v err=%v", done, err)
	}
	m5b, done, _, err := reasm.Push(sp1)
	if err != nil || !done || m5b == nil || m5b.MMSI != 369190000 || m5b.VesselName != "MT.MITCHELL" {
		t.Fatalf("out-of-order reassembly failed: %+v err=%v", m5b, err)
	}
}

func TestAISArmorAndTypes18And24(t *testing.T) {
	// Type 18 round-trip
	in18 := AISMessage{
		Type: 18, MMSI: 338087471, SOG: 8.7, HasSOG: true, Accuracy: true,
		Lon: -122.4194, HasLon: true, Lat: 37.7749, HasLat: true,
		COG: 215.4, HasCOG: true, Heading: 216, HasHeading: true,
		Second: 42, CSUnit: true, Display: true, DSC: true,
	}
	b18, bl18 := EncodeAISPosB(in18)
	sents18 := BuildAISSentences("AI", "VDM", "A", 1, b18, bl18)
	if len(sents18) != 1 || len(sents18[0]) > MaxSentenceLen {
		t.Fatalf("Type 18 sentence invalid: %q (%dB)", sents18, len(sents18[0]))
	}
	s18, err := ParseSentence([]byte(sents18[0]))
	if err != nil {
		t.Fatalf("parse Type 18: %v", err)
	}
	m18, done, _, err := NewAISReassembler().Push(s18)
	if err != nil || !done || m18.Type != 18 || m18.MMSI != 338087471 {
		t.Fatalf("decode Type 18 failed: %+v err=%v", m18, err)
	}
	if math.Abs(m18.Lat-37.7749) > 0.0005 || math.Abs(m18.Lon-(-122.4194)) > 0.0005 || math.Abs(m18.SOG-8.7) > 0.01 {
		t.Fatalf("Type 18 field mismatch: %+v", m18)
	}
	if !m18.CSUnit || !m18.Display || !m18.DSC {
		t.Fatalf("Type 18 flags mismatch: %+v", m18)
	}

	// Type 24 Part A (160-bit) + Part B (normal vessel)
	b24a, bl24a := EncodeAISStatic24A(AISMessage{Type: 24, MMSI: 412555123, VesselName: "HARBOR PILOT"})
	s24a := BuildAISSentences("AI", "VDM", "A", 2, b24a, bl24a)
	ps24a, err := ParseSentence([]byte(s24a[0]))
	if err != nil {
		t.Fatalf("parse Type 24A: %v", err)
	}
	m24a, done, _, err := NewAISReassembler().Push(ps24a)
	if err != nil || !done || m24a.Type != 24 || m24a.PartNo != 0 || m24a.VesselName != "HARBOR PILOT" {
		t.Fatalf("Type 24A mismatch: %+v err=%v", m24a, err)
	}

	b24b, bl24b := EncodeAISStatic24B(AISMessage{
		Type: 24, MMSI: 412555123, ShipType: 50, VendorID: "PSI", Model: 3, Serial: 54321,
		Callsign: "BHP003", ToBow: 12, ToStern: 6, ToPort: 3, ToStarboard: 3,
	})
	s24b := BuildAISSentences("AI", "VDM", "A", 2, b24b, bl24b)
	ps24b, err := ParseSentence([]byte(s24b[0]))
	if err != nil {
		t.Fatalf("parse Type 24B: %v", err)
	}
	m24b, done, _, err := NewAISReassembler().Push(ps24b)
	if err != nil || !done || m24b.Type != 24 || m24b.PartNo != 1 || m24b.Callsign != "BHP003" || m24b.ShipType != 50 || m24b.VendorID != "PSI" || m24b.ToBow != 12 {
		t.Fatalf("Type 24B mismatch: %+v err=%v", m24b, err)
	}

	// Type 24 Part B auxiliary craft (MMSI 98xxxxxxx -> mothership MMSI)
	b24aux, bl24aux := EncodeAISStatic24B(AISMessage{
		Type: 24, MMSI: 984120001, ShipType: 37, VendorID: "AUX", Callsign: "AUX1", MothershipMMSI: 412345678,
	})
	m24aux, err := DecodeAISPayload(b24aux, bl24aux)
	if err != nil || m24aux.MothershipMMSI != 412345678 {
		t.Fatalf("Type 24B aux mothership mismatch: %+v err=%v", m24aux, err)
	}

	// Invalid armor character must error
	if _, _, err := Unarmor6Bit("177_QJ5", 0); err == nil {
		t.Fatalf("expected invalid armor character '_' to error")
	}

	// Generated Type 5 must strictly stay <= 82 bytes per sentence
	b5, bl5 := EncodeAISStatic5(AISMessage{
		Type: 5, MMSI: 412345678, IMO: 9876543, Callsign: "BPS001", VesselName: "PROTOSIM STAR",
		ShipType: 70, ToBow: 140, ToStern: 40, ToPort: 14, ToStarboard: 14, Draught: 9.5, Destination: "SHANGHAI PORT",
	})
	sents5 := BuildAISSentences("AI", "VDM", "A", 4, b5, bl5)
	if len(sents5) != 2 {
		t.Fatalf("expected Type 5 to split into 2 sentences, got %d", len(sents5))
	}
	for i, s := range sents5 {
		if len(s) > MaxSentenceLen {
			t.Fatalf("Type 5 part %d exceeds 82B: %dB (%q)", i+1, len(s), s)
		}
	}
}

func TestNMEA0183SentenceCodecs(t *testing.T) {
	now := time.Date(2026, 5, 14, 12, 35, 19, 500000000, time.UTC)
	gps := DefaultGPSState()
	sats := DefaultSatellites()
	burst := BuildGPSBurst(gps, sats, now)
	if len(burst) < 9 { // GGA, RMC, GSA, 2*GSV, VTG, GLL, ZDA, HDT
		t.Fatalf("expected >=9 sentences in full GPS burst, got %d", len(burst))
	}

	seen := map[string]bool{}
	for _, line := range burst {
		if len(line) > MaxSentenceLen {
			t.Fatalf("sentence exceeds 82B: %dB %q", len(line), line)
		}
		s, err := ParseSentence([]byte(line))
		if err != nil {
			t.Fatalf("invalid generated sentence %q: %v", line, err)
		}
		seen[s.Type] = true
		switch s.Type {
		case "GGA":
			g, err := DecodeGGA(s)
			if err != nil || math.Abs(g.Lat-gps.Lat) > 0.0002 || math.Abs(g.Lon-gps.Lon) > 0.0002 || g.SatsUsed != gps.SatsUsed {
				t.Fatalf("GGA mismatch: %+v err=%v", g, err)
			}
		case "RMC":
			r, err := DecodeRMC(s)
			if err != nil || r.Status != "A" || math.Abs(r.SOG-gps.SOG) > 0.05 || r.UTCDate != "140526" {
				t.Fatalf("RMC mismatch: %+v err=%v", r, err)
			}
		case "GSA":
			g, err := DecodeGSA(s)
			if err != nil || g.FixType != 3 || len(g.PRNs) != 8 {
				t.Fatalf("GSA mismatch: %+v err=%v", g, err)
			}
		case "GSV":
			g, err := DecodeGSV(s)
			if err != nil || g.TotalSentences != 2 || g.SatsInView != 8 || len(g.Sats) != 4 {
				t.Fatalf("GSV mismatch: %+v err=%v", g, err)
			}
		case "VTG":
			v, err := DecodeVTG(s)
			if err != nil || math.Abs(v.SpeedKnots-gps.SOG) > 0.05 {
				t.Fatalf("VTG mismatch: %+v err=%v", v, err)
			}
		case "GLL":
			g, err := DecodeGLL(s)
			if err != nil || g.Status != "A" || math.Abs(g.Lat-gps.Lat) > 0.0002 {
				t.Fatalf("GLL mismatch: %+v err=%v", g, err)
			}
		case "ZDA":
			z, err := DecodeZDA(s)
			if err != nil || z.Year != 2026 || z.Month != 5 || z.Day != 14 {
				t.Fatalf("ZDA mismatch: %+v err=%v", z, err)
			}
		case "HDT":
			h, err := DecodeHDT(s)
			if err != nil || !h.Valid || math.Abs(h.Heading-gps.HDT) > 0.05 {
				t.Fatalf("HDT mismatch: %+v err=%v", h, err)
			}
		}
		if _, _, fields, isErr := DescribeSentenceFields([]byte(line), s, nil, "", nil); isErr || len(fields) == 0 {
			t.Fatalf("DescribeSentenceFields failed on %q", line)
		}
	}
	for _, want := range []string{"GGA", "RMC", "GSA", "GSV", "VTG", "GLL", "ZDA", "HDT"} {
		if !seen[want] {
			t.Fatalf("missing sentence type %s in burst", want)
		}
	}
}

func TestExtractSentenceCoalescingFragmentationNoise(t *testing.T) {
	s1 := WrapSentence('$', "HEHDT,123.4,T")
	s2 := WrapSentence('$', "GPZDA,120000.00,14,05,2026,00,00")
	stream := append([]byte("\x00\xFFnoise!bad"), []byte(s1+s2)...)

	var acc []byte
	var got []string
	// Feed strictly byte-by-byte
	for _, b := range stream {
		acc = append(acc, b)
		for len(acc) > 0 {
			sent, drop := ExtractSentence(acc)
			if drop > 0 {
				if drop >= len(acc) {
					acc = nil
				} else {
					acc = append([]byte(nil), acc[drop:]...)
				}
			}
			if len(sent) > 0 {
				got = append(got, string(sent))
				continue
			}
			if drop == 0 {
				break
			}
		}
	}
	if len(got) < 3 {
		t.Fatalf("expected truncated '!bad' + 2 valid sentences, got %q", got)
	}
	if got[len(got)-2] != s1 || got[len(got)-1] != s2 {
		t.Fatalf("coalesced/fragmented extraction mismatch: got %q", got)
	}
}

type pipeConn struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeConn) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeConn) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeConn) Close() error {
	_ = p.r.Close()
	return p.w.Close()
}

func newPipePair() (io.ReadWriteCloser, io.ReadWriteCloser) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &pipeConn{r: r1, w: w2}, &pipeConn{r: r2, w: w1}
}

func TestVirtualSerialPipeE2E(t *testing.T) {
	srvSide, cliSide := newPipePair()
	sHost := &memHost{}
	cHost := &memHost{}
	srv := NewServer(sHost)
	cli := NewClient(cHost)
	srv.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvSide, nil }
	cli.openSerial = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliSide, nil }

	scfg := DefaultServerConfig()
	scfg.Transport = TransportSerial
	scfg.PortName = "VCOM1"
	scfg.BaudRate = 38400
	scfg.AutoBroadcast = false
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("srv start serial: %v", err)
	}
	ccfg := DefaultClientConfig()
	ccfg.Transport = TransportSerial
	ccfg.PortName = "VCOM2"
	ccfg.BaudRate = 38400
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("cli start serial: %v", err)
	}

	if err := srv.SendGPSBurst(); err != nil {
		t.Fatalf("SendGPSBurst: %v", err)
	}
	if err := srv.SendAISVessel(0, "both"); err != nil {
		t.Fatalf("SendAISVessel: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := cli.SnapshotMap()
		fix := snap["fix"].(GPSFixView)
		vessels := snap["vessels"].([]AISVesselView)
		if fix.HasFix && len(vessels) == 3 && vessels[0].Name != "" && vessels[1].Name != "" && vessels[1].Callsign != "" && vessels[2].Name != "" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	snap := cli.SnapshotMap()
	fix := snap["fix"].(GPSFixView)
	vessels := snap["vessels"].([]AISVesselView)
	if !fix.HasFix || !fix.Valid || len(fix.Satellites) != 8 {
		t.Fatalf("serial GPS fix incomplete: %+v", fix)
	}
	if len(vessels) != 3 {
		t.Fatalf("expected 3 AIS vessels, got %d", len(vessels))
	}
	if vessels[0].Name != "PROTOSIM STAR" || vessels[0].Dest != "CNSHA" {
		t.Fatalf("Class A vessel Type 5 merge failed: %+v", vessels[0])
	}
	if vessels[1].Name != "HARBOR PILOT" || vessels[1].Callsign != "BHP003" {
		t.Fatalf("Class B vessel Type 24 merge failed: %+v", vessels[1])
	}

	// Client sends raw sentence back to server
	if err := cli.SendRawSentence("$HEHDT,275.3,T", true, ""); err != nil {
		t.Fatalf("client send raw: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	startStop := time.Now()
	_ = cli.Stop()
	_ = srv.Stop()
	if time.Since(startStop) > 2*time.Second {
		t.Fatalf("serial Stop took too long: %s", time.Since(startStop))
	}
	if assertAllTXRXHaveFields(t, "serial-srv", sHost.snapshotLogs()) == 0 {
		t.Fatalf("expected server TX/RX logs")
	}
	if assertAllTXRXHaveFields(t, "serial-cli", cHost.snapshotLogs()) == 0 {
		t.Fatalf("expected client TX/RX logs")
	}
}

func TestTCPAndUDPE2EAndFaultInjectionAndLifecycle(t *testing.T) {
	// --- TCP E2E + Stop() < 2s + Fault Injection + Fields Audit ---
	sHost := &memHost{dir: t.TempDir()}
	cHost := &memHost{}
	srv := NewServer(sHost)
	scfg := DefaultServerConfig()
	scfg.Transport = TransportTCP
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	scfg.AutoBroadcast = false
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("tcp server start: %v", err)
	}
	port := srv.ln.Addr().(*net.TCPAddr).Port

	cli := NewClient(cHost)
	ccfg := DefaultClientConfig()
	ccfg.Transport = TransportTCP
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("tcp client start: %v", err)
	}
	time.Sleep(80 * time.Millisecond)

	// Send valid GPS + AIS
	_ = srv.SendGPSBurst()
	_ = srv.SendAISVessel(0, "both")

	// Fault injection: corrupt checksum on HDT, drop GLL
	gov := core.DefaultGovernanceConfig()
	gov.DisabledOps = []string{"GLL"}
	gov.FaultRules = []core.FaultRule{
		{ID: "bad-hdt", Enabled: true, Op: "HDT", Action: core.FaultCorruptChecksum},
	}
	srv.ApplyGovernance(gov)
	_ = srv.SendSingleSentence("GLL")
	_ = srv.SendSingleSentence("HDT")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status()["badChecksum"].(uint64) >= 1 && cli.Status()["vesselCount"].(int) == 3 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if cli.Status()["badChecksum"].(uint64) < 1 {
		t.Fatalf("expected fault-injected bad checksum on HDT, status=%v", cli.Status())
	}
	if srv.SnapshotMap()["stats"].(map[string]any)["droppedFrames"].(uint64) < 1 {
		t.Fatalf("expected disabled GLL to increment droppedFrames")
	}

	// Stop server while client is IDLE -> verify Stop() < 2s and client detects DISCONNECT
	t0 := time.Now()
	if err := srv.Stop(); err != nil {
		t.Fatalf("srv stop: %v", err)
	}
	if elapsed := time.Since(t0); elapsed > 2*time.Second {
		t.Fatalf("server Stop took %s (>2s)", elapsed)
	}

	// Wait for client idle disconnect detection
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cHost.countSys("DISCONNECT") >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if cHost.countSys("DISCONNECT") == 0 {
		t.Fatalf("expected idle TCP client DISCONNECT log after server stop")
	}

	// Restart server on SAME port -> verify auto reconnect!
	scfg.Port = port
	scfg.Governance = core.DefaultGovernanceConfig()
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("tcp server restart on port %d: %v", port, err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status()["state"].(string) == core.ConnStateConnected && cHost.countSys("RECONNECT") >= 1 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if cli.Status()["state"].(string) != core.ConnStateConnected {
		t.Fatalf("expected client auto-reconnect to succeed, status=%v", cli.Status())
	}

	// Manual reconnect via Invoke("reconnect")
	ci := &clientInstance{client: cli}
	if _, err := ci.Invoke("reconnect", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("manual reconnect invoke failed: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status()["state"].(string) == core.ConnStateConnected {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if cli.Status()["state"].(string) != core.ConnStateConnected {
		t.Fatalf("manual reconnect did not reach connected state")
	}

	_ = cli.Stop()
	_ = srv.Stop()
	assertAllTXRXHaveFields(t, "tcp-srv", sHost.snapshotLogs())
	assertAllTXRXHaveFields(t, "tcp-cli", cHost.snapshotLogs())

	// --- UDP E2E ---
	uSrvHost := &memHost{}
	uCliHost := &memHost{}
	uCli := NewClient(uCliHost)
	uCliCfg := DefaultClientConfig()
	uCliCfg.Transport = TransportUDP
	uCliCfg.Host = "127.0.0.1"
	// Pick ephemeral UDP port
	tmpU, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("alloc udp port: %v", err)
	}
	uPort := tmpU.LocalAddr().(*net.UDPAddr).Port
	_ = tmpU.Close()
	uCliCfg.Port = uPort
	if err := uCli.Start(uCliCfg); err != nil {
		t.Fatalf("udp client start: %v", err)
	}

	uSrv := NewServer(uSrvHost)
	uSrvCfg := DefaultServerConfig()
	uSrvCfg.Transport = TransportUDP
	uSrvCfg.Host = "127.0.0.1"
	uSrvCfg.Port = 0
	uSrvCfg.AutoBroadcast = false
	uSrvCfg.UDPTargetAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(uPort))
	if err := uSrv.Start(uSrvCfg); err != nil {
		t.Fatalf("udp server start: %v", err)
	}
	_ = uSrv.SendGPSBurst()
	_ = uSrv.SendAISVessel(412345678, "both")

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := uCli.SnapshotMap()
		if snap["fix"].(GPSFixView).HasFix && len(snap["vessels"].([]AISVesselView)) == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	uSnap := uCli.SnapshotMap()
	if !uSnap["fix"].(GPSFixView).HasFix || len(uSnap["vessels"].([]AISVesselView)) != 1 {
		t.Fatalf("UDP E2E failed: fix=%+v vessels=%v", uSnap["fix"], uSnap["vessels"])
	}
	_ = uCli.Stop()
	_ = uSrv.Stop()
	assertAllTXRXHaveFields(t, "udp-srv", uSrvHost.snapshotLogs())
	assertAllTXRXHaveFields(t, "udp-cli", uCliHost.snapshotLogs())
}

func TestDriverNMEA0183RealSamples(t *testing.T) {
	samples := []string{
		"$GPGSA,A,3,,,,,,16,18,,22,24,,,3.6,2.1,2.2*3C\r\n",
		"$GNGSA,A,3,13,12,22,19,08,21,,,,,,,1.05,0.64,0.83,4*0B\r\n",
		"$GPGSV,2,1,08,01,40,083,46,02,17,308,41,12,07,344,39,14,22,228,45*75\r\n",
		"$GPGLL,4916.45,N,12311.12,W,225444,A,A*5C\r\n",
		"$GPZDA,160012.71,11,03,2004,-1,00*7D\r\n",
		"$HEHDT,341.8,T*21\r\n",
	}
	for _, raw := range samples {
		s, err := ParseSentence([]byte(raw))
		if err != nil {
			t.Fatalf("real gpsd sample failed %q: %v", raw, err)
		}
		if _, _, fields, isErr := DescribeSentenceFields([]byte(raw), s, nil, "", nil); isErr || len(fields) == 0 {
			t.Fatalf("DescribeSentenceFields failed on real gpsd sample %q", raw)
		}
	}
}
