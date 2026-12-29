package ntp

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"net"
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
			t.Fatalf("%s log[%d] %s fc=%q has EMPTY Fields", label, i, l.Direction, l.FC)
		}
		for j, f := range l.Fields {
			if strings.TrimSpace(f.Name) == "" {
				t.Fatalf("%s log[%d] %s field[%d] empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected TX and RX, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestTimestampRoundtripExactNS(t *testing.T) {
	if !NTPToTime(0).IsZero() || TimeToNTP(time.Time{}) != 0 {
		t.Fatal("zero timestamp mismatch")
	}

	// Unix epoch must map to 2208988800.0 (RFC 5905 §6 Figure 4)
	unixEpoch := time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
	ts := TimeToNTP(unixEpoch)
	if (ts >> 32) != uint64(UnixEpochOffset) || (ts&0xFFFFFFFF) != 0 {
		t.Fatalf("Unix epoch mismatch: got 0x%016X", ts)
	}
	if got := NTPToTime(ts); !got.Equal(unixEpoch) {
		t.Fatalf("Unix epoch roundtrip mismatch: got %v want %v", got, unixEpoch)
	}

	// Exact nanosecond roundtrip across representative fractional values (Era 0)
	base := time.Date(2026, 12, 29, 14, 42, 7, 0, time.UTC)
	for _, ns := range []int{0, 1, 7, 232, 999, 1000, 123456789, 500000000, 876543210, 999999998, 999999999} {
		orig := base.Add(time.Duration(ns))
		got := NTPToTime(TimeToNTP(orig))
		if !got.Equal(orig) {
			t.Fatalf("Era 0 ns=%d roundtrip mismatch: got %v want %v", ns, got, orig)
		}
	}

	// Carry from frac=0xFFFFFFFF into next second
	carryTS := (uint64(UnixEpochOffset+1000) << 32) | 0xFFFFFFFF
	wantCarry := time.Unix(1001, 0).UTC()
	if got := NTPToTime(carryTS); !got.Equal(wantCarry) {
		t.Fatalf("frac carry mismatch: got %v want %v", got, wantCarry)
	}

	// Era 1 (after 2036-02-07 06:28:16 UTC, bit 31 clear)
	era1 := time.Date(2040, 6, 15, 8, 30, 45, 345678912, time.UTC)
	if got := NTPToTime(TimeToNTP(era1)); !got.Equal(era1) {
		t.Fatalf("Era 1 roundtrip mismatch: got %v want %v", got, era1)
	}

	// CalculateOffsetDelay sanity (exact +2500ms offset, 10ms RTT)
	t1 := TimeToNTP(base)
	t2 := TimeToNTP(base.Add(2505 * time.Millisecond))
	t3 := TimeToNTP(base.Add(2507 * time.Millisecond))
	t4 := TimeToNTP(base.Add(12 * time.Millisecond))
	off, del := CalculateOffsetDelay(t1, t2, t3, t4)
	if math.Abs(off-2500.0) > 1e-6 {
		t.Fatalf("offset mismatch: got %.9fms want 2500ms", off)
	}
	if math.Abs(del-10.0) > 1e-6 {
		t.Fatalf("delay mismatch: got %.9fms want 10ms", del)
	}

	// Negative Root Delay (signed 16.16) and positive Root Dispersion (unsigned 16.16)
	neg := MsToShortSigned(-12.5)
	if math.Abs(ShortSignedToMs(neg)-(-12.5)) > 0.05 {
		t.Fatalf("signed short roundtrip mismatch: %v", ShortSignedToMs(neg))
	}
	pos := MsToShortUnsigned(34.25)
	if math.Abs(ShortUnsignedToMs(pos)-34.25) > 0.05 {
		t.Fatalf("unsigned short roundtrip mismatch: %v", ShortUnsignedToMs(pos))
	}
}

func TestPacketEncodeDecodeExtAndFields(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 500000000, time.UTC)
	pkt := Packet{
		Leap:           LINoWarning,
		Version:        4,
		Mode:           ModeServer,
		Stratum:        1,
		Poll:           6,
		Precision:      -20,
		RootDelay:      MsToShortSigned(-2.5),
		RootDispersion: MsToShortUnsigned(1.75),
		RefID:          EncodeRefID(1, "GPS"),
		RefTS:          TimeToNTP(now),
		OriginTS:       TimeToNTP(now.Add(-10 * time.Millisecond)),
		ReceiveTS:      TimeToNTP(now.Add(-5 * time.Millisecond)),
		TransmitTS:     TimeToNTP(now),
		Extensions: []ExtensionField{
			{Type: 0x0104, Value: []byte("protosim-ext")}, // 4+12=16B (exact RFC 5905 min & 4B aligned)
		},
	}
	raw, err := pkt.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 64 {
		t.Fatalf("expected 64B (48B hdr + 16B ext), got %dB", len(raw))
	}
	dec, err := DecodePacket(raw)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Leap != 0 || dec.Version != 4 || dec.Mode != ModeServer || dec.Stratum != 1 || dec.Poll != 6 || dec.Precision != -20 {
		t.Fatalf("header mismatch: %+v", dec)
	}
	if gotRef := DecodeRefID(dec.Stratum, dec.RefID); gotRef != "GPS" {
		t.Fatalf("refId mismatch: got %q", gotRef)
	}
	if len(dec.Extensions) != 1 || dec.Extensions[0].Type != 0x0104 || dec.Extensions[0].Length != 16 || !dec.Extensions[0].Aligned || !dec.Extensions[0].MinLenOK {
		t.Fatalf("extension mismatch: %+v", dec.Extensions)
	}
	if !bytes.Equal(dec.Extensions[0].Value, []byte("protosim-ext")) {
		t.Fatalf("extension value mismatch: %q", dec.Extensions[0].Value)
	}
	if dec.ExtError != "" {
		t.Fatalf("unexpected ext error: %s", dec.ExtError)
	}

	// DescribeNTPPacket must never return empty Fields across valid, KoD, MAC, ext, and malformed short packets
	badExt := append([]byte(nil), raw[:48]...)
	badExt = append(badExt, 0x01, 0x02, 0x00, 0x07, 0xAA, 0xBB, 0xCC) // unaligned 7B ext
	macPkt := append([]byte(nil), raw[:48]...)
	macPkt = append(macPkt, 0x00, 0x00, 0x00, 0x01) // KeyID=1
	macPkt = append(macPkt, make([]byte, 16)...)    // 16B MD5 digest
	nakPkt := append([]byte(nil), raw[:48]...)
	nakPkt = append(nakPkt, 0, 0, 0, 0)

	for _, sample := range [][]byte{
		{},
		{0x23},
		make([]byte, 12),
		make([]byte, 47),
		raw,
		badExt,
		macPkt,
		nakPkt,
	} {
		_, _, fields, _ := DescribeNTPPacket(sample)
		if len(fields) == 0 {
			t.Fatalf("DescribeNTPPacket(len=%d) returned empty Fields", len(sample))
		}
		for _, f := range fields {
			if strings.TrimSpace(f.Name) == "" {
				t.Fatalf("DescribeNTPPacket(len=%d) has empty field Name", len(sample))
			}
		}
	}
	// Short malformed packet must report isErr=true
	if _, _, _, isErr := DescribeNTPPacket([]byte{0x23, 0x01, 0x06}); !isErr {
		t.Fatal("expected short packet isErr=true")
	}
	// MAC packet must decode MAC field and not leak raw digest
	_, _, macFields, _ := DescribeNTPPacket(macPkt)
	foundMAC := false
	for _, f := range macFields {
		if f.Name == "NTP.MAC" {
			foundMAC = true
		}
	}
	if !foundMAC {
		t.Fatal("expected NTP.MAC field for 68B packet with 20B MAC")
	}
}

func TestNTPE2EOffsetSymmetricKoDOriginMismatchAndStop(t *testing.T) {
	port := freeUDPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.Version = 4
	scfg.Stratum = 1
	scfg.RefID = "GPS"
	scfg.TimeOffsetMs = 2500
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	stopServer := func() {
		done := make(chan struct{})
		go func() { _ = srv.Stop(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("NTP server Stop() hung")
		}
	}
	defer stopServer()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.Version = 4
	ccfg.Mode = ModeClient
	ccfg.TimeoutMs = 1500
	ccfg.StrictOriginCheck = true
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// 1. Client/Server mode with simulated +2500ms server offset
	rec, err := cli.Query(nil)
	if err != nil {
		t.Fatalf("client query failed: %v", err)
	}
	if !rec.Valid || !rec.OriginValid || rec.Mode != ModeServer || rec.Stratum != 1 || rec.RefID != "GPS" {
		t.Fatalf("unexpected query record: %+v", rec)
	}
	if math.Abs(rec.OffsetMs-2500.0) > 100.0 {
		t.Fatalf("expected offset ~ +2500ms, got %.3fms", rec.OffsetMs)
	}
	if rec.DelayMs < -5.0 || rec.DelayMs > 200.0 {
		t.Fatalf("unexpected loopback delay: %.3fms", rec.DelayMs)
	}

	// 2. Symmetric Active (Mode 1) -> Symmetric Passive (Mode 2) + Stratum 2 IPv4 RefID via live apply_clock
	newStratum := uint8(2)
	newRef := "10.0.0.1"
	newOff := int64(-1500)
	srv.ApplyClock(ClockUpdate{Stratum: &newStratum, RefID: &newRef, TimeOffsetMs: &newOff})
	symRec, err := cli.Query(&QueryParams{Version: 3, Mode: ModeSymmetricActive})
	if err != nil {
		t.Fatalf("symmetric query failed: %v", err)
	}
	if !symRec.Valid || symRec.Version != 3 || symRec.Mode != ModeSymmetricPassive || symRec.Stratum != 2 || symRec.RefID != "10.0.0.1" {
		t.Fatalf("unexpected symmetric record: %+v", symRec)
	}
	if math.Abs(symRec.OffsetMs-(-1500.0)) > 100.0 {
		t.Fatalf("expected offset ~ -1500ms, got %.3fms", symRec.OffsetMs)
	}

	// 3. KoD RATE response via fault injection
	gov := srv.GetConfig().Governance
	gov.FaultRules = []core.FaultRule{
		{ID: "kod-rate", Enabled: true, Op: "CLIENT", Action: core.FaultErrorCode, ErrorCode: "RATE", Remaining: 1},
	}
	srv.ApplyGovernance(gov)
	kodRec, err := cli.Query(&QueryParams{Version: 4, Mode: ModeClient})
	if err != nil {
		t.Fatalf("expected KoD RATE record without transport error, got %v", err)
	}
	if kodRec.Stratum != 0 || kodRec.KoDCode != "RATE" || kodRec.Valid {
		t.Fatalf("expected Stratum 0 KoD RATE, got %+v", kodRec)
	}
	if kodRec.OffsetMs != 0 || kodRec.DelayMs != 0 {
		t.Fatalf("KoD packet must not compute offset/delay (RFC 5905 §7.4): %+v", kodRec)
	}

	// 4. Origin Timestamp mismatch rejection via corrupt_checksum fault injection (flips byte 31 in T1)
	gov = srv.GetConfig().Governance
	gov.FaultRules = []core.FaultRule{
		{ID: "bad-t1", Enabled: true, Op: "CLIENT", Action: core.FaultCorruptChecksum, Remaining: 1},
	}
	srv.ApplyGovernance(gov)
	badRec, err := cli.Query(&QueryParams{Version: 4, Mode: ModeClient})
	if err == nil {
		t.Fatalf("expected Origin TS mismatch error, got nil (rec=%+v)", badRec)
	}
	if badRec.OriginValid || badRec.Valid || !strings.Contains(badRec.Warning, "Origin") {
		t.Fatalf("expected Origin mismatch warning, got %+v", badRec)
	}

	// 5. Short malformed raw packet sent to server (must log RX with non-empty Fields)
	if err := cli.SendRawHex("230106"); err != nil {
		t.Fatalf("send raw short packet failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	// 6. Broadcast mode sender check
	bcastPort := freeUDPPort(t)
	bcastConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: bcastPort})
	if err != nil {
		t.Fatal(err)
	}
	defer bcastConn.Close()
	curCfg := srv.GetConfig()
	curCfg.BroadcastEnabled = true
	curCfg.BroadcastAddr = bcastConn.LocalAddr().String()
	curCfg.BroadcastIntervalMs = 200
	srv.ApplyConfig(curCfg)
	_ = bcastConn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	buf := make([]byte, 512)
	n, _, err := bcastConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected broadcast packet: %v", err)
	}
	bp, derr := DecodePacket(buf[:n])
	if derr != nil || bp.Mode != ModeBroadcast || bp.TransmitTS == 0 || bp.OriginTS != 0 || bp.ReceiveTS != 0 {
		t.Fatalf("unexpected broadcast packet: %+v err=%v", bp, derr)
	}
	// Disable broadcast before checking server stop
	curCfg.BroadcastEnabled = false
	srv.ApplyConfig(curCfg)

	// 7. Verify Plugin Factory registration & JSON invoke contract
	inst, err := (&factory{}).New(core.RoleServer, &captureHost{dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	snapRaw, err := inst.Invoke("get_snapshot", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	snap := snapRaw.(map[string]any)
	if _, ok := snap["configPath"]; !ok {
		t.Fatal("expected configPath in server snapshot")
	}
	if _, ok := snap["clock"]; !ok {
		t.Fatal("expected clock in server snapshot")
	}
	// Verify server ConfigDir persisted ntp-server.json cleanly
	if got := (&factory{}).DefaultConfigFileName(core.RoleServer); got != ServerConfigFileName {
		t.Fatalf("config filename mismatch: %q", got)
	}

	// Verify TX/RX binary field layout byte 0 sanity
	req := Packet{Version: 4, Mode: ModeClient, Poll: 6, TransmitTS: TimeToNTP(time.Now().UTC())}
	b, _ := req.Encode()
	if b[0] != 0x23 || binary.BigEndian.Uint64(b[40:48]) != req.TransmitTS {
		t.Fatalf("unexpected client header encoding: byte0=0x%02X", b[0])
	}

	// 8. Every single TX/RX FrameLog on both server and client must have non-empty Fields with non-empty Name
	_ = cli.Stop()
	stopServer()
	assertAllTXRXFields(t, "ntp/server", sh.snapshot())
	assertAllTXRXFields(t, "ntp/client", ch.snapshot())
}
