package sl651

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

func assertTXRXFieldsAndRedacted(t *testing.T, label string, logs []core.FrameLog, secretHex string) {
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
			if secretHex != "" && strings.Contains(strings.ToUpper(strings.ReplaceAll(f.Value, " ", "")), secretHex) {
				t.Errorf("%s log[%d] field[%d] leaked password in Value: %q", label, i, j, f.Value)
			}
			if secretHex != "" && strings.Contains(strings.ToUpper(strings.ReplaceAll(f.Raw, " ", "")), secretHex) {
				t.Errorf("%s log[%d] field[%d] leaked password in Raw: %q", label, i, j, f.Raw)
			}
		}
		if secretHex != "" && strings.Contains(strings.ToUpper(strings.ReplaceAll(l.RawHex, " ", "")), secretHex) {
			t.Errorf("%s log[%d] leaked password in RawHex: %q", label, i, l.RawHex)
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

func TestSL651CodecVectorsAndRedaction(t *testing.T) {
	// Official heartbeat vector with CRC16-Modbus BE = 6B CA
	raw, err := core.ParseHexString("7E 7E 01 00 12 34 56 78 12 34 2F 00 08 02 00 03 59 10 11 15 51 11 03 6B CA")
	if err != nil {
		t.Fatal(err)
	}
	f, err := DecodeFrame(raw)
	if err != nil {
		t.Fatalf("official heartbeat vector failed: %v", err)
	}
	if !f.CRCValid || f.FC != FCHeartbeat || f.Center != 1 || f.Station != "0012345678" || f.Password != 0x1234 {
		t.Fatalf("unexpected vector frame: %+v", f)
	}
	red := redactRawHex(raw)
	if strings.Contains(strings.ReplaceAll(red, " ", ""), "1234") {
		// Note: station also contains 12 34! Check specifically bytes 8..9 are "** **".
		parts := strings.Split(red, " ")
		if parts[8] != "**" || parts[9] != "**" {
			t.Fatalf("password bytes not redacted: %s", red)
		}
	}

	// ETB frame decode
	etb := EncodeFrameEx(1, "0012345678", 0xABCD, FCTimed, false, CtrlSTX, CtrlETB, []byte{0, 1, 20, 1, 1, 0, 0, 0})
	fe, err := DecodeFrame(etb)
	if err != nil || fe.EndCtrl != CtrlETB {
		t.Fatalf("ETB frame decode failed: err=%v frame=%+v", err, fe)
	}

	// Bad CRC
	badCRC := append([]byte(nil), raw...)
	badCRC[len(badCRC)-1] ^= 0xFF
	if _, err := DecodeFrame(badCRC); err == nil {
		t.Fatal("expected CRC error")
	}

	// Length mismatch
	badLen := append([]byte(nil), raw...)
	badLen[12] = 0x09
	if _, err := DecodeFrame(badLen); err == nil {
		t.Fatal("expected length mismatch error")
	}

	// Negative value encoding per SL 651-2014 §6.6.3.3 a)
	negElem := encodeSL651Element(0x39, -12.345, 4, 3)
	if negElem[0] != 0x39 || negElem[1] != 0x2B || negElem[2] != 0xFF {
		t.Fatalf("unexpected negative waterLevel element: %X", negElem)
	}
	got, ok := decodeSL651BCD(negElem[2:], 3)
	if !ok || got != -12.345 {
		t.Fatalf("negative decode got (%v,%v) want (-12.345,true)", got, ok)
	}

	// Noise resync in ReadFrameTCP
	stream := append([]byte{0x00, 0x7E, 0x01, 0xAA}, raw...)
	read, err := ReadFrameTCP(bytes.NewReader(stream))
	if err != nil || !bytes.Equal(read, raw) {
		t.Fatalf("ReadFrameTCP resync failed: err=%v got=%X", err, read)
	}
}

func TestSL651FilteringDirectionAndE2E(t *testing.T) {
	// Use distinct password 0xCAFE so substring check cannot collide with station digits.
	const pwd uint16 = 0xCAFE
	sh, ch := &testHost{dir: t.TempDir()}, &testHost{}
	fac, _ := core.Lookup(ProtocolID)
	si, err := fac.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	srv := si.(*serverInstance).server
	port := freeTCPPort(t)
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.Transport, sc.Password, sc.WaterLevel = "127.0.0.1", port, "tcp", pwd, -2.345
	rawSC, _ := json.Marshal(sc)
	if err := si.Start(rawSC); err != nil {
		t.Fatal(err)
	}

	// Mismatch center / station / password -> ignored (nil reply)
	if rsp := srv.handleRaw(EncodeFrame(2, sc.Station, pwd, FCHeartbeat, false, []byte{0, 1, 20, 1, 1, 0, 0, 0}), "p"); rsp != nil {
		t.Fatal("center mismatch must not reply")
	}
	if rsp := srv.handleRaw(EncodeFrame(1, "0099999999", pwd, FCHeartbeat, false, []byte{0, 1, 20, 1, 1, 0, 0, 0}), "p"); rsp != nil {
		t.Fatal("station mismatch must not reply")
	}
	if rsp := srv.handleRaw(EncodeFrame(1, sc.Station, 0xBEEF, FCHeartbeat, false, []byte{0, 1, 20, 1, 1, 0, 0, 0}), "p"); rsp != nil {
		t.Fatal("password mismatch must not reply")
	}

	// TCP E2E + FC=0x37 direction (true -> false) + F1F1/F0F0 + negative waterLevel
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host, cc.Port, cc.Transport, cc.Password = "127.0.0.1", port, "tcp", pwd
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(cc); err == nil {
		t.Fatal("expected double-start error")
	}
	res, err := cli.SendFC(FCReadRT)
	if err != nil {
		t.Fatalf("TCP FC=0x37 failed: %v", err)
	}
	if !strings.Contains(res["summary"].(string), "上行") {
		t.Fatalf("FC=0x37 reply should be uplink (Downlink=false), got %s", res["summary"])
	}
	if _, err := cli.SendFC(FCHeartbeat); err != nil {
		t.Fatalf("TCP FC=0x2F failed: %v", err)
	}
	if _, err := cli.SendFC(FCTimed); err != nil {
		t.Fatalf("TCP FC=0x32 failed: %v", err)
	}
	if strings.Contains(strings.ToUpper(res["reqHex"].(string)), "CA FE") || strings.Contains(strings.ToUpper(res["rspHex"].(string)), "CA FE") {
		t.Fatal("password leaked in SendFC return map")
	}

	// Stop server <= 2s while client open
	done := make(chan error, 1)
	go func() { done <- si.Stop() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("TCP server Stop hung > 2s")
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
	if _, err := cli.SendFC(FCReadRT); err != nil {
		t.Fatalf("UDP FC=0x37 failed: %v", err)
	}
	_ = cli.Stop()
	_ = srv.Stop()

	assertTXRXFieldsAndRedacted(t, "server", sh.snapshot(), "CAFE")
	assertTXRXFieldsAndRedacted(t, "client", ch.snapshot(), "CAFE")
}
