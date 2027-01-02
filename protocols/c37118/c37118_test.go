package c37118

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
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

func mustStopWithin(t *testing.T, label string, stopFn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- stopFn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s Stop() error: %v", label, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s Stop() HUNG (>2s)!", label)
	}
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields (rawHex=%q)", label, i, l.Direction, l.FC, l.Summary, l.RawHex)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] has empty Name", label, i, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestCRC16CCITTVector(t *testing.T) {
	got := CRC16CCITT([]byte("123456789"))
	if got != 0x29B1 {
		t.Fatalf("CRC16CCITT(\"123456789\") = 0x%04X, want 0x29B1", got)
	}
}

func TestConfigAndDataRoundTripAllFormats(t *testing.T) {
	now := time.Unix(1700000000, 123456000).UTC()
	soc, frac := TimeToSOCFrac(now, DefaultTimeBase)
	rt := SOCFracToTime(soc, frac, DefaultTimeBase)
	if rt.Unix() != 1700000000 || rt.Nanosecond() != 123456000 {
		t.Fatalf("SOC/FRACSEC mismatch: got %v", rt)
	}

	// Test 24-bit FRACSEC preservation (> 2^23, catching pypmu's 23-bit bug).
	rawHdr, err := EncodeHeaderFrame(1, soc, 0x00, 0x00A1B2C3, "HELLO PMU")
	if err != nil {
		t.Fatal(err)
	}
	h, txt, err := DecodeHeaderFrame(rawHdr)
	if err != nil {
		t.Fatal(err)
	}
	if h.FracSec != 0x00A1B2C3 || txt != "HELLO PMU" {
		t.Fatalf("HDR mismatch: frac=0x%06X txt=%q", h.FracSec, txt)
	}

	// Command round-trip incl. extended data.
	rawCmd, err := EncodeCommandFrame(7, soc, 0x01, frac, CmdExtended, []byte{0xDE, 0xAD, 0xBE, 0xEF})
	if err != nil {
		t.Fatal(err)
	}
	ch, cmd, ext, err := DecodeCommandFrame(rawCmd)
	if err != nil {
		t.Fatal(err)
	}
	if ch.IDCode != 7 || cmd != CmdExtended || !bytes.Equal(ext, []byte{0xDE, 0xAD, 0xBE, 0xEF}) {
		t.Fatalf("CMD mismatch: %+v cmd=%d ext=%X", ch, cmd, ext)
	}

	formats := []string{DataFmtFloatPolar, DataFmtFloatRect, DataFmtIntPolar, DataFmtIntRect}
	for _, fm := range formats {
		t.Run(fm, func(t *testing.T) {
			sc := DefaultServerConfig()
			sc.DataFormat = fm
			sc.PMUs = append(sc.PMUs, DefaultSecondPMU())

			// CFG-1
			cfg1Bytes, err := EncodeConfig12(FrameTypeCFG1, 1, soc, 0x00, frac, sc.BuildConfigFrame(FrameTypeCFG1))
			if err != nil {
				t.Fatal(err)
			}
			cfg1, err := DecodeConfig12(cfg1Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg1.PMUs) != 2 || cfg1.DataRate != 10 {
				t.Fatalf("CFG-1 mismatch: %+v", cfg1)
			}

			// CFG-2
			cfg2Bytes, err := EncodeConfig12(FrameTypeCFG2, 1, soc, 0x00, frac, sc.BuildConfigFrame(FrameTypeCFG2))
			if err != nil {
				t.Fatal(err)
			}
			cfg2, err := DecodeConfig12(cfg2Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg2.PMUs) != 2 || cfg2.PMUs[0].StationName != "PMU_SUB1" || cfg2.PMUs[1].StationName != "PMU_SUB2" {
				t.Fatalf("CFG-2 mismatch: %+v", cfg2.PMUs)
			}

			// Data blocks for 2 PMUs
			blocks := []PMUDataBlock{
				{
					Stat: 0x0000,
					Phasors: []PhasorSample{
						{Mag: 220.5, AngleRad: 0.25},
						{Mag: 219.8, AngleRad: -2.09},
						{Mag: 221.1, AngleRad: 2.10},
						{Mag: 5.12, AngleRad: -0.35},
					},
					FreqHz:   50.012,
					DFreqHzS: -0.05,
					Analogs:  []float64{3180, 852},
					Digitals: []uint16{0xA55A},
				},
				{
					Stat: 0x0000,
					Phasors: []PhasorSample{
						{Mag: 110.2, AngleRad: -0.1},
						{Mag: 109.9, AngleRad: -2.2},
						{Mag: 110.4, AngleRad: 2.0},
						{Mag: 3.45, AngleRad: -0.4},
					},
					FreqHz:   49.988,
					DFreqHzS: 0.03,
					Analogs:  []float64{1085, 394},
					Digitals: []uint16{0x0003},
				},
			}

			rawData, err := EncodeDataFrame(1, soc, 0x00, frac, cfg2, blocks)
			if err != nil {
				t.Fatal(err)
			}
			df, err := DecodeDataFrame(rawData, cfg2)
			if err != nil {
				t.Fatal(err)
			}
			if len(df.Blocks) != 2 {
				t.Fatalf("expected 2 PMU blocks, got %d", len(df.Blocks))
			}

			tolMag := 0.02
			if fm == DataFmtFloatPolar || fm == DataFmtFloatRect {
				tolMag = 0.001
			}
			if math.Abs(df.Blocks[0].Phasors[0].Mag-220.5) > tolMag {
				t.Fatalf("Va mag mismatch: got %f want 220.5", df.Blocks[0].Phasors[0].Mag)
			}
			if math.Abs(df.Blocks[0].Phasors[3].Mag-5.12) > tolMag {
				t.Fatalf("Ia mag mismatch: got %f want 5.12", df.Blocks[0].Phasors[3].Mag)
			}
			if math.Abs(df.Blocks[0].FreqHz-50.012) > 0.002 {
				t.Fatalf("Freq mismatch: got %f want 50.012", df.Blocks[0].FreqHz)
			}
			if math.Abs(df.Blocks[0].DFreqHzS-(-0.05)) > 0.011 {
				t.Fatalf("DFreq mismatch: got %f want -0.05", df.Blocks[0].DFreqHzS)
			}
			if df.Blocks[0].Digitals[0] != 0xA55A {
				t.Fatalf("Digital mismatch: 0x%04X", df.Blocks[0].Digitals[0])
			}

			// Verify DescribeFrame always produces non-empty Fields.
			_, _, fields, isErr := DescribeFrame(rawData, cfg2)
			if isErr || len(fields) < 10 {
				t.Fatalf("DescribeFrame data unexpected: isErr=%v fields=%d", isErr, len(fields))
			}
		})
	}

	// CFG-3 round-trip.
	sc := DefaultServerConfig()
	rawCfg3, err := EncodeConfig3(1, soc, 0x00, frac, sc.BuildConfigFrame(FrameTypeCFG3))
	if err != nil {
		t.Fatal(err)
	}
	cfg3, err := DecodeConfig3(rawCfg3)
	if err != nil {
		t.Fatal(err)
	}
	if cfg3.PMUs[0].StationName != "PMU_SUB1" || len(cfg3.PMUs[0].Phasors) != 4 {
		t.Fatalf("CFG-3 mismatch: %+v", cfg3.PMUs[0])
	}
}

type byteByByteReader struct {
	data []byte
	pos  int
}

func (b *byteByByteReader) Read(p []byte) (int, error) {
	if b.pos >= len(b.data) {
		return 0, io.EOF
	}
	p[0] = b.data[b.pos]
	b.pos++
	return 1, nil
}

func TestTCPCoalescingFragmentationNoiseAndBadCRC(t *testing.T) {
	soc, frac := TimeToSOCFrac(time.Now().UTC(), DefaultTimeBase)
	f1, _ := EncodeCommandFrame(1, soc, 0, frac, CmdSendCFG2, nil)
	f2, _ := EncodeHeaderFrame(1, soc, 0, frac, "HDR TEST")
	bad := append([]byte(nil), f1...)
	bad[len(bad)-1] ^= 0xFF

	// Noise prefix + coalesced f1 + f2 + bad CRC frame read byte-by-byte.
	var stream bytes.Buffer
	stream.Write([]byte{0x13, 0x37, 0x00, 0xFE})
	stream.Write(f1)
	stream.Write(f2)
	stream.Write(bad)

	r := &byteByByteReader{data: stream.Bytes()}

	got1, skipped1, err := ReadTCPFrame(r)
	if err != nil {
		t.Fatalf("frame1 err: %v", err)
	}
	if !bytes.Equal(skipped1, []byte{0x13, 0x37, 0x00, 0xFE}) {
		t.Fatalf("unexpected skipped bytes: %X", skipped1)
	}
	if !bytes.Equal(got1, f1) {
		t.Fatalf("frame1 mismatch")
	}
	// Describe noise bytes & ensure Fields non-empty.
	_, fcN, fieldsN, isErrN := DescribeFrame(skipped1, nil)
	if !isErrN || len(fieldsN) == 0 || fcN != "NOISE" {
		t.Fatalf("noise DescribeFrame unexpected: fc=%s err=%v fields=%d", fcN, isErrN, len(fieldsN))
	}

	got2, _, err := ReadTCPFrame(r)
	if err != nil || !bytes.Equal(got2, f2) {
		t.Fatalf("frame2 mismatch err=%v", err)
	}

	got3, _, err := ReadTCPFrame(r)
	if err == nil || !strings.Contains(err.Error(), "CRC") {
		t.Fatalf("expected CRC error on frame3, got %v", err)
	}
	_, fcB, fieldsB, isErrB := DescribeFrame(got3, nil)
	if !isErrB || len(fieldsB) == 0 || fcB != "BADCRC" {
		t.Fatalf("bad CRC DescribeFrame unexpected: fc=%s err=%v fields=%d", fcB, isErrB, len(fieldsB))
	}

	// Short frame Fields check.
	_, _, fieldsS, isErrS := DescribeFrame([]byte{0xAA, 0x01, 0x00}, nil)
	if !isErrS || len(fieldsS) == 0 {
		t.Fatalf("short frame should have error + non-empty fields")
	}
}

func TestE2ETCPAndUDPAndBoth(t *testing.T) {
	t.Run("tcp_float32_polar", func(t *testing.T) {
		runE2E(t, TransportTCP, DataFmtFloatPolar)
	})
	t.Run("tcp_int16_rect", func(t *testing.T) {
		runE2E(t, TransportTCP, DataFmtIntRect)
	})
	t.Run("udp_float32_polar", func(t *testing.T) {
		runE2E(t, TransportUDP, DataFmtFloatPolar)
	})
	t.Run("both_dual_transport", func(t *testing.T) {
		tcpPort := freeTCPPort(t)
		udpPort := freeUDPPort(t)
		sh := &captureHost{dir: t.TempDir()}
		srv := NewServer(sh)
		sc := DefaultServerConfig()
		sc.Transport = TransportBoth
		sc.Host = "127.0.0.1"
		sc.Port = tcpPort
		sc.UDPPort = udpPort
		sc.DataRate = 20
		if err := srv.Start(sc); err != nil {
			t.Fatal(err)
		}
		defer mustStopWithin(t, "both-srv", srv.Stop)

		// TCP client
		chTCP := &captureHost{dir: t.TempDir()}
		cliTCP := NewClient(chTCP)
		ccTCP := DefaultClientConfig()
		ccTCP.Transport = TransportTCP
		ccTCP.Host = "127.0.0.1"
		ccTCP.Port = tcpPort
		if err := cliTCP.Start(ccTCP); err != nil {
			t.Fatal(err)
		}
		defer cliTCP.Stop()
		if _, err := cliTCP.RequestCFG2(); err != nil {
			t.Fatalf("TCP CFG2 failed: %v", err)
		}

		// UDP client
		chUDP := &captureHost{dir: t.TempDir()}
		cliUDP := NewClient(chUDP)
		ccUDP := DefaultClientConfig()
		ccUDP.Transport = TransportUDP
		ccUDP.Host = "127.0.0.1"
		ccUDP.Port = udpPort
		if err := cliUDP.Start(ccUDP); err != nil {
			t.Fatal(err)
		}
		defer cliUDP.Stop()
		if _, err := cliUDP.RequestCFG2(); err != nil {
			t.Fatalf("UDP CFG2 failed: %v", err)
		}
		if err := cliUDP.StartData(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(180 * time.Millisecond)
		if cliUDP.Status()["dataFrames"].(uint64) == 0 {
			t.Fatalf("expected UDP dataFrames > 0")
		}
		_ = cliUDP.StopData()
	})
}

func runE2E(t *testing.T, transport, dataFmt string) {
	t.Helper()
	var port int
	if transport == TransportUDP {
		port = freeUDPPort(t)
	} else {
		port = freeTCPPort(t)
	}
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.Transport = transport
	sc.Host = "127.0.0.1"
	sc.Port = port
	sc.DataRate = 20
	sc.DataFormat = dataFmt
	sc.LogDataEveryN = 1
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}

	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Transport = transport
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.LogDataEveryN = 1
	if err := cli.Start(cc); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}

	if _, err := cli.RequestHDR(); err != nil {
		t.Fatalf("RequestHDR: %v", err)
	}
	if _, err := cli.RequestCFG1(); err != nil {
		t.Fatalf("RequestCFG1: %v", err)
	}
	cfg2, err := cli.RequestCFG2()
	if err != nil {
		t.Fatalf("RequestCFG2: %v", err)
	}
	if cfg2.PMUs[0].StationName != "PMU_SUB1" {
		t.Fatalf("unexpected STN: %q", cfg2.PMUs[0].StationName)
	}
	if _, err := cli.RequestCFG3(); err != nil {
		t.Fatalf("RequestCFG3: %v", err)
	}
	if err := cli.StartData(); err != nil {
		t.Fatalf("StartData: %v", err)
	}

	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if cli.Status()["dataFrames"].(uint64) >= 2 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	snap := cli.SnapshotMap()
	live, _ := snap["liveData"].([]LivePMUView)
	if len(live) == 0 {
		t.Fatalf("expected live scaled PMU data")
	}
	if math.Abs(live[0].Phasors[0].Mag-220.0) > 5.0 {
		t.Fatalf("scaled Va out of expected range: %+v", live[0].Phasors[0])
	}
	if math.Abs(live[0].FreqHz-50.0) > 1.0 {
		t.Fatalf("scaled FreqHz out of expected range: %f", live[0].FreqHz)
	}

	if err := cli.StopData(); err != nil {
		t.Fatalf("StopData: %v", err)
	}

	// Verify server Stop() completes well under 2s while client stays connected.
	mustStopWithin(t, transport+"-srv", srv.Stop)
	_ = cli.Stop()

	assertAllTXRXHaveFields(t, transport+"/server", sh.snapshot())
	assertAllTXRXHaveFields(t, transport+"/client", ch.snapshot())
}

func TestFaultInjectionAndDisabledCmds(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.Host = "127.0.0.1"
	sc.Port = port
	sc.DataRate = 25
	sc.Governance.DisabledOps = []string{"CMD-CFG1"}
	sc.Governance.FaultRules = []core.FaultRule{
		{ID: "f-crc", Enabled: true, Op: "CMD-HDR", Action: core.FaultCorruptChecksum, Remaining: 1},
		{ID: "f-drop", Enabled: true, Op: "CMD-CFG3", Action: core.FaultDrop, Remaining: 1},
		{ID: "f-stat", Enabled: true, Op: "DATA", Action: core.FaultErrorCode, ErrorCode: "0xC000"},
	}
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "fault-srv", srv.Stop)

	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.TimeoutMs = 400
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Disabled CMD-CFG1 -> timeout
	if _, err := cli.RequestCFG1(); err == nil {
		t.Fatalf("expected timeout for disabled CMD-CFG1")
	}
	// Corrupted CRC on first CMD-HDR -> timeout & crcErrors incremented
	if _, err := cli.RequestHDR(); err == nil {
		t.Fatalf("expected timeout for bad-CRC HDR")
	}
	if cli.Status()["crcErrors"].(uint64) == 0 {
		t.Fatalf("expected crcErrors > 0")
	}
	// Second CMD-HDR succeeds (Remaining=1 consumed)
	if _, err := cli.RequestHDR(); err != nil {
		t.Fatalf("expected second HDR to succeed, got %v", err)
	}
	// Dropped CMD-CFG3 -> timeout
	if _, err := cli.RequestCFG3(); err == nil {
		t.Fatalf("expected timeout for dropped CMD-CFG3")
	}
	// STAT fault injection on DATA frames
	if _, err := cli.RequestCFG2(); err != nil {
		t.Fatal(err)
	}
	if err := cli.StartData(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(180 * time.Millisecond)
	live, _ := cli.SnapshotMap()["liveData"].([]LivePMUView)
	if len(live) == 0 || live[0].Stat&StatErrInvalid != StatErrInvalid || !live[0].IsError {
		t.Fatalf("expected injected STAT 0xC000, got %+v", live)
	}
	assertAllTXRXHaveFields(t, "fault/server", sh.snapshot())
	assertAllTXRXHaveFields(t, "fault/client", ch.snapshot())

	// Disconnect fault rule test.
	srv.ApplyGovernance(core.GovernanceConfig{
		FaultRules: []core.FaultRule{
			{ID: "f-disc", Enabled: true, Op: "CMD-HDR", Action: core.FaultDisconnect},
		},
	})
	cc2 := cc
	cc2.AutoReconnect = false
	cli2 := NewClient(&captureHost{dir: t.TempDir()})
	if err := cli2.Start(cc2); err != nil {
		t.Fatal(err)
	}
	defer cli2.Stop()
	_, _ = cli2.RequestHDR()
	time.Sleep(120 * time.Millisecond)
	if cli2.Status()["state"] != core.ConnStateDisconnected {
		t.Fatalf("expected disconnected after FaultDisconnect, got %v", cli2.Status()["state"])
	}
}

func TestTCPIdleDisconnectAndReconnect(t *testing.T) {
	port := freeTCPPort(t)
	sh1 := &captureHost{dir: t.TempDir()}
	srv1 := NewServer(sh1)
	sc := DefaultServerConfig()
	sc.Host = "127.0.0.1"
	sc.Port = port
	if err := srv1.Start(sc); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("protocol %q not registered", ProtocolID)
	}
	cliInst, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}
	craw, _ := json.Marshal(map[string]any{
		"host":                "127.0.0.1",
		"port":                port,
		"transport":           "tcp",
		"autoReconnect":       true,
		"reconnectIntervalMs": 500,
	})
	if err := cliInst.Start(craw); err != nil {
		t.Fatal(err)
	}
	defer cliInst.Stop()

	time.Sleep(120 * time.Millisecond)
	mustStopWithin(t, "reconnect-srv1", srv1.Stop)

	deadline := time.Now().Add(2 * time.Second)
	sawDisc := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.ToUpper(l.FC) == "DISCONNECT" {
				sawDisc = true
			}
		}
		if sawDisc {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !sawDisc {
		t.Fatalf("idle client failed to detect server disconnect promptly")
	}

	srv2 := NewServer(&captureHost{dir: t.TempDir()})
	if err := srv2.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer mustStopWithin(t, "reconnect-srv2", srv2.Stop)

	deadline = time.Now().Add(3 * time.Second)
	sawRec := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.ToUpper(l.FC) == "RECONNECT" && !l.IsError {
				sawRec = true
			}
		}
		if sawRec {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawRec {
		t.Fatalf("client failed to auto-reconnect after server restart")
	}

	// Verify manual "reconnect" invoke works.
	if _, err := cliInst.Invoke("reconnect", nil); err != nil {
		t.Fatalf("manual reconnect invoke error: %v", err)
	}
}

func TestConfigPersistenceAndBilingual(t *testing.T) {
	dir := t.TempDir()
	f, _ := core.Lookup(ProtocolID)
	sh := &captureHost{dir: dir}
	si, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected auto-created %s: %v", cfgPath, err)
	}

	// Add second PMU and verify persisted JSON has zero raw base64 blobs / loads cleanly.
	if _, err := si.Invoke("add_second_pmu", nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var fc ServerFileConfig
	if err := json.Unmarshal(raw, &fc); err != nil {
		t.Fatal(err)
	}
	if len(fc.Server.PMUs) != 2 {
		t.Fatalf("expected 2 PMUs persisted, got %d", len(fc.Server.PMUs))
	}

	// Verify bilingual toggle.
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(core.LangZhCN)
	if got := CmdName(CmdSendCFG2); !strings.Contains(got, "CFG-2") {
		t.Fatalf("en-US CmdName unexpected: %q", got)
	}
	if got := StatErrorDesc(StatErrInvalid); !strings.Contains(got, "PMU error") {
		t.Fatalf("en-US StatErrorDesc unexpected: %q", got)
	}
	_ = binary.BigEndian
	_ = fmt.Sprintf
}
