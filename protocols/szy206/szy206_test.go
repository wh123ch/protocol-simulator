package szy206

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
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
			t.Errorf("%s log[%d] %s empty Fields", label, i, l.Direction)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] empty Name", label, i, j)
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

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestSZY206CodecDIVAndBCD(t *testing.T) {
	// Body > 255 bytes must return error instead of silent truncation
	if _, err := EncodeFrameChecked(0x32, "110100", 1, AFNReadRT, make([]byte, 250)); err == nil {
		t.Fatal("expected error when body > 255 bytes")
	}
	if b := EncodeFrame(0x32, "110100", 1, AFNReadRT, make([]byte, 250)); b != nil {
		t.Fatal("EncodeFrame must return nil on overflow")
	}

	// DIV=1 multi-frame header
	divFrame, err := EncodeFrameCheckedEx(0x72, 2, "110100", 1, AFNReadRT, []byte{0x01, 0x02})
	if err != nil {
		t.Fatal(err)
	}
	f, err := DecodeFrame(divFrame)
	if err != nil {
		t.Fatalf("DIV=1 decode failed: %v", err)
	}
	if !f.HasDIV || f.DIVS != 2 || f.Station != 1 || f.AFN != AFNReadRT {
		t.Fatalf("unexpected DIV=1 frame: %+v", f)
	}

	// CRC8(0xE5) check
	badCRC := append([]byte(nil), divFrame...)
	badCRC[len(badCRC)-2] ^= 0x55
	if _, err := DecodeFrame(badCRC); err == nil {
		t.Fatal("expected CRC8(0xE5) error")
	}

	// Negative flow & level BCD roundtrip
	fl, unit := decodeFlowBCD(encodeFlowBCD(-12.345))
	if fl != -12.345 || unit != "m³/h" {
		t.Fatalf("negative flow got (%v,%s)", fl, unit)
	}
	if lv := decodeLevelBCD(encodeLevelBCD(-3.45)); lv != -3.45 {
		t.Fatalf("negative level got %v want -3.45", lv)
	}

	// Noise resync + 1-byte slide (0x68 0x68 L 0x68)
	valid := EncodeFrame(0x32, "110100", 1, AFNReadRT, []byte{0x00})
	stream := append([]byte{0xAA, 0x68}, valid...)
	got, err := ReadFrameTCP(bytes.NewReader(stream))
	if err != nil || !bytes.Equal(got, valid) {
		t.Fatalf("ReadFrameTCP slide resync failed: err=%v got=%X", err, got)
	}

	// PW redaction on AFN=0x12 setting frame
	setRaw := EncodeFrame(0x32, "110100", 1, AFNSetMode, append([]byte{0x02, 0xCA, 0xFE}, encodeTp7(time.Now(), 0)...))
	red := redactRawHex(setRaw)
	if strings.Contains(strings.ToUpper(strings.ReplaceAll(red, " ", "")), "CAFE") {
		t.Fatalf("PW leaked in redacted hex: %s", red)
	}
}

func TestSZY206FilteringDirectionAndE2E(t *testing.T) {
	sh, ch := &testHost{dir: t.TempDir()}, &testHost{}
	fac, _ := core.Lookup(ProtocolID)
	si, err := fac.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	srv := si.(*serverInstance).server
	port := freeTCPPort(t)
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.Transport, sc.Station, sc.WorkMode = "127.0.0.1", port, "tcp", 5, 1
	sc.FlowRate, sc.WaterLevel = -8.75, -1.25
	rawSC, _ := json.Marshal(sc)
	if err := si.Start(rawSC); err != nil {
		t.Fatal(err)
	}

	// Station 0 rejected
	badSrv := NewServer(&testHost{})
	badCfg := DefaultServerConfig()
	badCfg.Port, badCfg.Station = freeTCPPort(t), 0
	if err := badSrv.Start(badCfg); err == nil {
		_ = badSrv.Stop()
		t.Fatal("expected error for Station=0")
	}

	// Mismatch dropped, broadcast 0xFFFF updates mode without reply
	if rsp := srv.handleRaw(EncodeFrame(0x32, "110100", 99, AFNReadRT, []byte{0}), "p"); rsp != nil {
		t.Fatal("address mismatch must not reply")
	}
	bcastData := append([]byte{0x02, 0x12, 0x34}, encodeTp7(time.Now(), 0)...)
	if rsp := srv.handleRaw(EncodeFrame(0x32, "110100", 0xFFFF, AFNSetMode, bcastData), "p"); rsp != nil {
		t.Fatal("broadcast 0xFFFF must not reply")
	}
	if wm := srv.GetConfig().WorkMode; wm != 2 {
		t.Fatalf("broadcast AFN=0x12 did not update workMode: got %d want 2", wm)
	}

	// TCP E2E
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host, cc.Port, cc.Transport, cc.Station = "127.0.0.1", port, "tcp", 5
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(cc); err == nil {
		t.Fatal("expected double-start error")
	}

	// AFN=0xB0 BCD telemetry + negative flow/level
	resB0, err := cli.SendAFN(AFNReadRT, nil)
	if err != nil {
		t.Fatalf("AFN=0xB0 failed: %v", err)
	}
	rxB0, _ := core.ParseHexString(resB0["rspHex"].(string))
	rfB0, err := DecodeFrame(rxB0)
	if err != nil || !rfB0.Dir || len(rfB0.Data) < 20 {
		t.Fatalf("AFN=0xB0 invalid response: err=%v frame=%+v", err, rfB0)
	}
	if fl, _ := decodeFlowBCD(rfB0.Data[0:5]); fl != -8.75 {
		t.Fatalf("AFN=0xB0 flow got %v want -8.75", fl)
	}
	if lv := decodeLevelBCD(rfB0.Data[10:14]); lv != -1.25 {
		t.Fatalf("AFN=0xB0 level got %v want -1.25", lv)
	}

	// AFN=0xC0 self-report direction (DIR=1 -> DIR=0) & 1B work mode confirm + 7B Tp
	resC0, err := cli.SendAFN(AFNAutoRep, nil)
	if err != nil {
		t.Fatalf("AFN=0xC0 failed: %v", err)
	}
	rxC0, _ := core.ParseHexString(resC0["rspHex"].(string))
	rfC0, err := DecodeFrame(rxC0)
	if err != nil || rfC0.Dir || rfC0.Ctrl != 0x32 || len(rfC0.Data) != 8 || rfC0.Data[0] != 2 {
		t.Fatalf("AFN=0xC0 unexpected confirm: err=%v ctrl=0x%02X dir=%v data=%X", err, rfC0.Ctrl, rfC0.Dir, rfC0.Data)
	}

	// Other AFNs
	for _, afn := range []byte{AFNLinkTest, AFNReadHist, AFNSetClock} {
		if _, err := cli.SendAFN(afn, nil); err != nil {
			t.Fatalf("AFN=0x%02X failed: %v", afn, err)
		}
	}

	// Stop <= 2s while client connected
	done := make(chan error, 1)
	go func() { done <- si.Stop() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("server Stop hung > 2s")
	}
	_ = cli.Stop()

	// UDP E2E
	udpPort := freeUDPPort(t)
	sc.Transport, sc.Port = "udp", udpPort
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	cc.Transport, cc.Port = "udp", udpPort
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SendAFN(AFNReadRT, nil); err != nil {
		t.Fatalf("UDP AFN=0xB0 failed: %v", err)
	}
	_ = cli.Stop()
	_ = srv.Stop()

	assertTXRXFields(t, "server", sh.snapshot())
	assertTXRXFields(t, "client", ch.snapshot())
}
