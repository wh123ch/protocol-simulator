package gbt26875

import (
	"bytes"
	"encoding/json"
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

func TestGBT26875CodecLimitsAndResync(t *testing.T) {
	src := [6]byte{0x01, 0, 0, 0, 0, 0}
	dst := [6]byte{0x02, 0, 0, 0, 0, 0}

	// appLen > 1024 rejected in EncodeFrameChecked, EncodeFrame, DecodeFrame, ReadFrameTCP
	if _, err := EncodeFrameChecked(1, src, dst, CmdSendData, make([]byte, MaxAppLen+1)); err == nil {
		t.Fatal("expected error for appLen > 1024")
	}
	if b := EncodeFrame(1, src, dst, CmdSendData, make([]byte, MaxAppLen+1)); b != nil {
		t.Fatal("EncodeFrame must return nil when appLen > 1024")
	}
	fakeHdr := make([]byte, 30)
	fakeHdr[0], fakeHdr[1] = 0x40, 0x40
	fakeHdr[4], fakeHdr[5] = 1, 1
	fakeHdr[24], fakeHdr[25] = 0x01, 0x04 // 1025 LE
	fakeHdr[28], fakeHdr[29] = 0x23, 0x23
	if _, err := DecodeFrame(fakeHdr); err == nil {
		t.Fatal("DecodeFrame must reject appLen > 1024")
	}
	if _, err := ReadFrameTCP(bytes.NewReader(fakeHdr)); err == nil {
		t.Fatal("ReadFrameTCP must reject appLen > 1024")
	}

	// Bad CS
	valid := EncodeFrame(1, src, dst, CmdSendData, buildType21StatusPayload())
	badCS := append([]byte(nil), valid...)
	badCS[len(badCS)-3] ^= 0xFF
	if _, err := DecodeFrame(badCS); err == nil {
		t.Fatal("expected bad CS error")
	}

	// Bad @@ / ##
	badDelim := append([]byte(nil), valid...)
	badDelim[0] = 0x41
	if _, err := DecodeFrame(badDelim); err == nil {
		t.Fatal("expected delimiter error")
	}
	_, fields, isErr := DescribeFrame(badDelim[:10])
	if !isErr || len(fields) == 0 || fields[0].Name == "" {
		t.Fatalf("bad DescribeFrame for short frame: %+v", fields)
	}

	// Noise resync including stray 0x40 before 0x40 0x40
	stream := append([]byte{0x00, 0x40, 0xAA}, valid...)
	got, err := ReadFrameTCP(bytes.NewReader(stream))
	if err != nil || !bytes.Equal(got, valid) {
		t.Fatalf("ReadFrameTCP resync failed: err=%v got=%X", err, got)
	}
}

func TestGBT26875CommandsFilteringAndE2E(t *testing.T) {
	sh, ch := &testHost{dir: t.TempDir()}, &testHost{}
	fac, _ := core.Lookup(ProtocolID)
	si, err := fac.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	srv := si.(*serverInstance).server
	port := freeTCPPort(t)
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.Transport, sc.LocalAddr = "127.0.0.1", port, "tcp", "020000000000"
	rawSC, _ := json.Marshal(sc)
	if err := si.Start(rawSC); err != nil {
		t.Fatal(err)
	}

	src := [6]byte{0x01, 0, 0, 0, 0, 0}
	wrongDst := [6]byte{0x09, 0, 0, 0, 0, 0}
	rightDst := [6]byte{0x02, 0, 0, 0, 0, 0}

	// dst mismatch silently dropped
	if rsp := srv.handleRaw(EncodeFrame(1, src, wrongDst, CmdRequest, []byte{81, 1, 0}), "p"); rsp != nil {
		t.Fatal("dst mismatch must not reply")
	}

	// Invalid cmd -> CmdDeny (0x06)
	rspDeny := srv.handleRaw(EncodeFrame(2, src, rightDst, 0x09, nil), "p")
	fd, err := DecodeFrame(rspDeny)
	if err != nil || fd.Cmd != CmdDeny {
		t.Fatalf("expected CmdDeny(0x06), got err=%v cmd=0x%02X", err, fd.Cmd)
	}

	// Malformed Type 2 length -> CmdDeny (0x06)
	rspBadLen := srv.handleRaw(EncodeFrame(3, src, rightDst, CmdSendData, []byte{2, 1, 0x01}), "p")
	fbl, err := DecodeFrame(rspBadLen)
	if err != nil || fbl.Cmd != CmdDeny {
		t.Fatalf("expected CmdDeny(0x06) for bad Type 2 len, got err=%v cmd=0x%02X", err, fbl.Cmd)
	}

	// TCP E2E
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host, cc.Port, cc.Transport = "127.0.0.1", port, "tcp"
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(cc); err == nil {
		t.Fatal("expected double-start error")
	}

	ci := &clientInstance{client: cli}
	for _, method := range []string{"send_time_sync", "send_alarm", "send_status", "send_operation", "send_analog", "send_config", "send_request"} {
		res, err := ci.Invoke(method, nil)
		if err != nil {
			t.Fatalf("%s failed: %v", method, err)
		}
		if method == "send_request" {
			rxB, _ := core.ParseHexString(res.(map[string]any)["rspHex"].(string))
			rf, err := DecodeFrame(rxB)
			if err != nil || rf.Cmd != CmdResponse || len(rf.AppData) < 9 {
				t.Fatalf("CmdRequest must return CmdResponse(0x05) with payload, got err=%v cmd=0x%02X appLen=%d", err, rf.Cmd, len(rf.AppData))
			}
		}
	}

	// Verify server TX logs do NOT hardcode 0x03 for CmdResponse (0x05) or CmdDeny (0x06)!
	saw05 := false
	for _, l := range sh.snapshot() {
		if l.Direction == core.DirTX && l.FC == "0x05" {
			saw05 = true
		}
	}
	if !saw05 {
		t.Fatal("server TX log must record FC=0x05 for CmdResponse")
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
	if _, err := ci.Invoke("send_request", nil); err != nil {
		t.Fatalf("UDP send_request failed: %v", err)
	}
	_ = cli.Stop()
	_ = srv.Stop()

	assertTXRXFields(t, "server", sh.snapshot())
	assertTXRXFields(t, "client", ch.snapshot())
}
