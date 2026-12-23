package qgdw1376

import (
	"bytes"
	"encoding/json"
	"io"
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

func (h *testHost) Log(l core.FrameLog)    { h.mu.Lock(); h.logs = append(h.logs, l); h.mu.Unlock() }
func (h *testHost) Emit(string, any)       {}
func (h *testHost) NotifyStopped(string)   {}
func (h *testHost) ConfigDir() string      { return h.dir }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.FrameLog(nil), h.logs...)
}

func assertTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q summary=%q has empty Fields", label, i, l.Direction, l.FC, l.Summary)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] has empty Name", label, i, j)
			}
		}
	}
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

func TestQGDW1376CodecAndValidation(t *testing.T) {
	// Valid roundtrip
	tx := EncodeFrame(0x4A, "1101", 1, 0x02, AFNClass1, 0x71, []byte{0x01, 0x00, 0x01, 0x03})
	f, err := DecodeFrame(tx)
	if err != nil {
		t.Fatalf("DecodeFrame valid: %v", err)
	}
	if f.Region != "1101" || f.TermID != 1 || f.MSA != 1 || f.GroupFlag || f.AFN != AFNClass1 || f.SEQNum != 1 {
		t.Fatalf("unexpected decoded frame: %+v", f)
	}

	// Short frame (<16B)
	if _, err := DecodeFrame(tx[:10]); err == nil {
		t.Fatal("expected error for <16B frame")
	}
	_, fields, isErr := DescribeFrame(tx[:10])
	if !isErr || len(fields) == 0 || fields[0].Name == "" {
		t.Fatalf("bad DescribeFrame for short frame: isErr=%v fields=%+v", isErr, fields)
	}

	// Bad double-L mismatch
	badL := append([]byte(nil), tx...)
	badL[3] ^= 0x04
	if _, err := DecodeFrame(badL); err == nil {
		t.Fatal("expected error for double-L mismatch")
	}
	if fr, _ := ExtractFrame(badL); fr != nil {
		t.Fatal("ExtractFrame should reject mismatched double-L")
	}

	// Bad protocol flag bits (0b01 instead of 0b10)
	badFlag := append([]byte(nil), tx...)
	badFlag[1] = (badFlag[1] & 0xFC) | 0x01
	badFlag[3] = badFlag[1]
	if _, err := DecodeFrame(badFlag); err == nil {
		t.Fatal("expected error for wrong protocol flag bits")
	}
	if fr, _ := ExtractFrame(badFlag); fr != nil {
		t.Fatal("ExtractFrame should reject wrong flag bits")
	}

	// Bad CS
	badCS := append([]byte(nil), tx...)
	badCS[len(badCS)-2] ^= 0xFF
	if _, err := DecodeFrame(badCS); err == nil {
		t.Fatal("expected error for bad CS")
	}

	// Noise resync + ReadFrameTCP 1-byte sliding (fake 0x68 right before real frame)
	stream := append([]byte{0x00, 0x68, 0xAA, 0xBB, 0x68, 0x11}, tx...)
	got, err := ReadFrameTCP(bytes.NewReader(stream))
	if err != nil {
		t.Fatalf("ReadFrameTCP resync failed: %v", err)
	}
	if !bytes.Equal(got, tx) {
		t.Fatalf("ReadFrameTCP mismatch: got %X want %X", got, tx)
	}
	ext, drop := ExtractFrame(stream)
	if !bytes.Equal(ext, tx) || drop != len(stream) {
		t.Fatalf("ExtractFrame resync mismatch: drop=%d len=%d", drop, len(stream))
	}

	// Negative power / current Appendix A encodings
	if v := decodeA9(encodeA9(-3.35)); v != -3.35 {
		t.Fatalf("A.9 negative roundtrip got %v want -3.35", v)
	}
	if v := decodeA25(encodeA25(-15.2)); v != -15.2 {
		t.Fatalf("A.25 negative roundtrip got %v want -15.2", v)
	}
	if v := decodeA5(encodeA5(-98.5)); v != -98.5 {
		t.Fatalf("A.5 negative roundtrip got %v want -98.5", v)
	}
	if v := decodeA7(encodeA7(220.5)); v != 220.5 {
		t.Fatalf("A.7 roundtrip got %v want 220.5", v)
	}
}

func TestQGDW1376ServerRulesAndTCPE2E(t *testing.T) {
	port := freeTCPPort(t)
	sh, ch := &testHost{dir: t.TempDir()}, &testHost{}
	fac, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("qgdw1376 not registered")
	}
	si, err := fac.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	srv := si.(*serverInstance).server
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.Region, sc.TermID = "127.0.0.1", port, "1101", 7
	sc.ActivePwr, sc.CurrentA, sc.VoltageA = -4.25, -12.345, 221.3
	rawSC, _ := json.Marshal(sc)
	if err := si.Start(rawSC); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = si.Stop() }()

	// TermID=0 must be rejected
	badSrv := NewServer(&testHost{})
	badCfg := DefaultServerConfig()
	badCfg.Port = freeTCPPort(t)
	badCfg.TermID = 0
	if err := badSrv.Start(badCfg); err == nil {
		_ = badSrv.Stop()
		t.Fatal("expected error for TermID=0")
	}

	// ConfigDir created default json
	snap, err := si.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.(map[string]any)["configPath"] == "" {
		t.Fatal("expected non-empty configPath")
	}

	// Direct processRaw tests: address mismatch silently dropped, broadcast 0xFFFF updates without reply
	var replied bool
	writeStub := func([]byte) (int, error) { replied = true; return 0, nil }
	mismatch := EncodeFrame(0x4A, "1101", 99, 0x02, AFNClass1, 0x71, []byte{0x01, 0x00, 0x01, 0x03})
	srv.processRaw(mismatch, "test", writeStub)
	if replied {
		t.Fatal("address mismatch must NOT reply")
	}

	// Broadcast 0xFFFF with group flag A3=0x03 sets F1 heartbeat to 9 min without replying
	bcast := EncodeFrame(0x4A, "1101", 0xFFFF, 0x03, AFNSetParam, 0x72, []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x05, 0x0A, 0x20, 0x00, 0x09})
	srv.processRaw(bcast, "test", writeStub)
	if replied {
		t.Fatal("broadcast 0xFFFF must NOT reply")
	}
	if hb := srv.Stats()["heartbeatMin"].(byte); hb != 9 {
		t.Fatalf("broadcast AFN=0x04 did not persist heartbeat: got %d want 9", hb)
	}

	// Client TCP E2E + double start guard + Stop <= 2s
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host, cc.Port, cc.Region, cc.TermID = "127.0.0.1", port, "1101", 7
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(cc); err == nil {
		t.Fatal("expected double-start error")
	}

	// AFN=0x04 -> AFN=0x0A roundtrip
	if _, err := cli.SendAFN(AFNSetParam, []byte{0x00, 0x00, 0x01, 0x00, 0x02, 0x06, 0x0F, 0x30, 0x01, 0x0C}); err != nil {
		t.Fatalf("AFN=0x04 failed: %v", err)
	}
	res0A, err := cli.SendAFN(AFNGetParam, []byte{0x00, 0x00, 0x01, 0x00})
	if err != nil {
		t.Fatalf("AFN=0x0A failed: %v", err)
	}
	if res0A["rspHex"] == "" {
		t.Fatal("empty AFN=0x0A rspHex")
	}
	if hb := srv.Stats()["heartbeatMin"].(byte); hb != 0x0C {
		t.Fatalf("AFN=0x04->0x0A heartbeat mismatch: got %d want 12", hb)
	}

	// AFN=0x0C F25 full payload length (4 + 67 = 71 bytes) + negative values preserved
	res0C, err := cli.SendAFN(AFNClass1, []byte{0x01, 0x00, 0x01, 0x03})
	if err != nil {
		t.Fatalf("AFN=0x0C F25 failed: %v", err)
	}
	rxBytes, err := core.ParseHexString(res0C["rspHex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	rf, err := DecodeFrame(rxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(rf.Payload) != 4+f25DataLen {
		t.Fatalf("F25 payload len=%d want %d", len(rf.Payload), 4+f25DataLen)
	}
	if gotP := decodeA9(rf.Payload[4+5 : 4+8]); gotP != -4.25 {
		t.Fatalf("F25 active power got %v want -4.25", gotP)
	}
	if gotI := decodeA25(rf.Payload[4+43 : 4+46]); gotI != -12.345 {
		t.Fatalf("F25 currentA got %v want -12.345", gotI)
	}

	// Also test AFN=0x02, 0x01, 0x0D, 0x0E, 0x10 and invalid payloadHex in Invoke
	for _, afn := range []byte{AFNReset, AFNLinkTest, AFNClass2, AFNClass3, AFNTransFwd} {
		if _, err := cli.SendAFN(afn, defaultPayloadForAFN(afn)); err != nil {
			t.Fatalf("AFN=0x%02X failed: %v", afn, err)
		}
	}
	ci := &clientInstance{client: cli}
	if _, err := ci.Invoke("send_afn", json.RawMessage(`{"afn":12,"payloadHex":"ZZZ"}`)); err == nil {
		t.Fatal("expected error for invalid payloadHex")
	}

	// Server Stop while client still connected must finish <= 2s
	done := make(chan error, 1)
	go func() { done <- si.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server Stop hung > 2s")
	}
	_ = cli.Stop()

	assertTXRXFields(t, "server", sh.snapshot())
	assertTXRXFields(t, "client", ch.snapshot())
}

func TestQGDW1376SerialPipeClose(t *testing.T) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	srvEnd, cliEnd := &pe{r1, w2}, &pe{r2, w1}
	sh, clh := &ch{}, &ch{}
	srv := NewServer(sh)
	srv.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	cli := NewClient(clh)
	cli.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }
	sc, cc := DefaultServerConfig(), DefaultClientConfig()
	sc.Mode, sc.PortName = "serial", "VCOM1"
	cc.Mode, cc.PortName = "serial", "VCOM2"
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SendAFN(AFNClass1, []byte{0x01, 0x00, 0x01, 0x03}); err != nil {
		t.Fatalf("serial AFN=0x0C failed: %v", err)
	}
	_ = cli.Stop()
	done := make(chan error, 1)
	go func() { done <- srv.Stop() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serial server Stop hung > 2s")
	}
	assertTXRXFields(t, "serial-srv", sh.logs)
	assertTXRXFields(t, "serial-cli", clh.logs)
}
