package doip

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type memHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *memHost) Emit(string, any)     {}
func (h *memHost) NotifyStopped(string) {}
func (h *memHost) ConfigDir() string    { return h.dir }
func (h *memHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *memHost) snapshot() []core.FrameLog {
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

func assertTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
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
			t.Errorf("%s log[%d] %s fc=%q has EMPTY Fields (rawHex=%q)", label, i, l.Direction, l.FC, l.RawHex)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestDoIPHeaderAndNACKCodec(t *testing.T) {
	// Valid frame encode/decode
	f := BuildRoutingActReq(ProtoVer2012, 0x0E80, RoutingActDefault)
	dec, err := ReadDoIPFrame(bytes.NewReader(f), MaxDoIPPayloadLen, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dec.ProtoVer != 0x02 || dec.InvVer != 0xFD || dec.PayloadType != PayloadRoutingActReq || dec.PayloadLen != 7 {
		t.Fatalf("unexpected header: %+v", dec)
	}

	// Bad inverse version -> HeaderNACKIncorrectPattern (0x00)
	badInv := append([]byte(nil), f...)
	badInv[1] = 0x00
	_, err = ReadDoIPFrame(bytes.NewReader(badInv), MaxDoIPPayloadLen, false)
	var he *HeaderErr
	if !errors.As(err, &he) || he.Code != HeaderNACKIncorrectPattern {
		t.Fatalf("expected HeaderNACKIncorrectPattern, got %v", err)
	}

	// Too large payload -> HeaderNACKMsgTooLarge (0x02)
	big := EncodeDoIPFrame(ProtoVer2012, PayloadDiagMsg, make([]byte, 128))
	_, err = ReadDoIPFrame(bytes.NewReader(big), 64, false)
	if !errors.As(err, &he) || he.Code != HeaderNACKMsgTooLarge {
		t.Fatalf("expected HeaderNACKMsgTooLarge, got %v", err)
	}

	// UDP default version 0xFF valid only for 0x0001..0x0003
	vidReq := BuildVehicleIDReq(ProtoVerDefault)
	if _, err := DecodeDoIPDatagram(vidReq, MaxDoIPPayloadLen); err != nil {
		t.Fatalf("expected 0xFF valid for UDP VID_REQ: %v", err)
	}
	if _, err := ReadDoIPFrame(bytes.NewReader(vidReq), MaxDoIPPayloadLen, false); err == nil {
		t.Fatal("expected 0xFF rejected on TCP")
	}

	// Short datagram -> HeaderNACKInvalidLength (0x04)
	_, err = DecodeDoIPDatagram([]byte{0x02, 0xFD, 0x00}, MaxDoIPPayloadLen)
	if !errors.As(err, &he) || he.Code != HeaderNACKInvalidLength {
		t.Fatalf("expected HeaderNACKInvalidLength, got %v", err)
	}

	// Fields parser never empty even for truncated frame
	for _, sample := range [][]byte{{}, {0x02, 0xFD}, f, BuildGenericNACK(0x02, 0x01)} {
		if len(DescribeDoIPFields(sample)) == 0 {
			t.Fatalf("DescribeDoIPFields returned empty for %x", sample)
		}
	}
}

type byteByByteReader struct {
	data []byte
	pos  int
}

func (r *byteByByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

func TestTCPCoalescingAndFragmentation(t *testing.T) {
	f1 := BuildDiagMsg(ProtoVer2012, 0x0E80, 0x0E01, []byte{0x22, 0xF1, 0x90})
	f2 := BuildDiagMsg(ProtoVer2012, 0x0E80, 0x0E01, []byte{0x3E, 0x00})
	combined := append(append([]byte(nil), f1...), f2...)

	// Byte-by-byte fragmented read of 2 coalesced frames
	r := &byteByByteReader{data: combined}
	d1, err := ReadDoIPFrame(r, MaxDoIPPayloadLen, false)
	if err != nil || d1.PayloadType != PayloadDiagMsg || len(d1.Payload) != 7 {
		t.Fatalf("frame 1 failed: %+v err=%v", d1, err)
	}
	d2, err := ReadDoIPFrame(r, MaxDoIPPayloadLen, false)
	if err != nil || d2.PayloadType != PayloadDiagMsg || len(d2.Payload) != 6 {
		t.Fatalf("frame 2 failed: %+v err=%v", d2, err)
	}

	// Real TCP server coalesced write test
	port := freeTCPPort(t)
	sh := &memHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = "tcp"
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, err := net.DialTimeout("tcp", srv.ListenAddr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Send Routing Activation + 0x3E TesterPresent coalesced in ONE write
	ra := BuildRoutingActReq(ProtoVer2012, 0x0E80, RoutingActDefault)
	tp := BuildDiagMsg(ProtoVer2012, 0x0E80, 0x0E01, []byte{0x3E, 0x00})
	burst := append(append([]byte(nil), ra...), tp...)
	if _, err := conn.Write(burst); err != nil {
		t.Fatal(err)
	}

	r1, err := ReadDoIPFrame(conn, MaxDoIPPayloadLen, false)
	if err != nil || r1.PayloadType != PayloadRoutingActRes || r1.Payload[4] != RoutingResActivated {
		t.Fatalf("expected RA_RES 0x10, got %+v err=%v", r1, err)
	}
	r2, err := ReadDoIPFrame(conn, MaxDoIPPayloadLen, false)
	if err != nil || r2.PayloadType != PayloadDiagMsgPosACK {
		t.Fatalf("expected DIAG_ACK, got %+v err=%v", r2, err)
	}
	r3, err := ReadDoIPFrame(conn, MaxDoIPPayloadLen, false)
	if err != nil || r3.PayloadType != PayloadDiagMsg || r3.Payload[4] != 0x7E {
		t.Fatalf("expected 0x7E TesterPresent(+), got %+v err=%v", r3, err)
	}

	// Send a malformed header (bad invVer) -> expect Generic NACK 0x00
	if _, err := conn.Write([]byte{0x02, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00}); err != nil {
		t.Fatal(err)
	}
	rn, err := ReadDoIPFrame(conn, MaxDoIPPayloadLen, false)
	if err != nil || rn.PayloadType != PayloadGenericNACK || rn.Payload[0] != HeaderNACKIncorrectPattern {
		t.Fatalf("expected Generic NACK 0x00, got %+v err=%v", rn, err)
	}
}

func TestUDPDiscoveryEntityStatusAndPowerMode(t *testing.T) {
	port := freeUDPPort(t)
	sh := &memHost{dir: t.TempDir()}
	ch := &memHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = "udp"
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	items, err := cli.UDPDiscoverWithFilter("all", "", "127.0.0.1", port, 400)
	if err != nil || len(items) != 1 || items[0].VIN != cfg.VIN || items[0].LogicalAddr != "0E00" {
		t.Fatalf("VID_REQ all failed: items=%+v err=%v", items, err)
	}
	// EID match & mismatch
	items, err = cli.UDPDiscoverWithFilter("eid", cfg.EID, "127.0.0.1", port, 300)
	if err != nil || len(items) != 1 {
		t.Fatalf("VID_EID match failed: items=%+v err=%v", items, err)
	}
	items, err = cli.UDPDiscoverWithFilter("eid", "FFFFFFFFFFFF", "127.0.0.1", port, 200)
	if err != nil || len(items) != 0 {
		t.Fatalf("VID_EID mismatch expected 0 items, got %+v err=%v", items, err)
	}
	// VIN match & mismatch
	items, err = cli.UDPDiscoverWithFilter("vin", cfg.VIN, "127.0.0.1", port, 300)
	if err != nil || len(items) != 1 {
		t.Fatalf("VID_VIN match failed: items=%+v err=%v", items, err)
	}
	items, err = cli.UDPDiscoverWithFilter("vin", "BAD00000000000000", "127.0.0.1", port, 200)
	if err != nil || len(items) != 0 {
		t.Fatalf("VID_VIN mismatch expected 0 items, got %+v err=%v", items, err)
	}

	st, err := cli.UDPEntityStatus("127.0.0.1", port, 400)
	if err != nil || st["maxSockets"].(uint8) != cfg.MaxSockets {
		t.Fatalf("entity status failed: %+v err=%v", st, err)
	}
	pm, err := cli.UDPPowerMode("127.0.0.1", port, 400)
	if err != nil || pm["powerMode"].(uint8) != cfg.PowerMode {
		t.Fatalf("power mode failed: %+v err=%v", pm, err)
	}

	assertTXRXFields(t, "udp-server", sh.snapshot())
	assertTXRXFields(t, "udp-client", ch.snapshot())
}

func TestFullUDSFlowAliveCheckAndRedaction(t *testing.T) {
	port := freeTCPPort(t)
	sh := &memHost{dir: t.TempDir()}
	ch := &memHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = "both"
	cfg.S3TimeoutMs = 600 // short S3 for fallback test
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.TargetAddr = "0E01"
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Alive Check: second client tries same SA=0E80 while first is alive -> denied 0x03
	ch2 := &memHost{dir: t.TempDir()}
	cli2 := NewClient(ch2)
	ccfg2 := DefaultClientConfig()
	ccfg2.Host = "127.0.0.1"
	ccfg2.Port = port
	ccfg2.TesterAddr = "0E80"
	if err := cli2.Start(ccfg2); err == nil || !strings.Contains(err.Error(), "0x03") {
		_ = cli2.Stop()
		t.Fatalf("expected duplicate SA denied 0x03 after Alive Check, got %v", err)
	}

	// Unsupported routing activation type -> 0x06
	if err := cli.RoutingActivation(0x05); err == nil || !strings.Contains(err.Error(), "0x06") {
		t.Fatalf("expected unsupported activation type 0x06, got %v", err)
	}

	// Unknown TA -> 0x8003 Diag NACK 0x03
	if _, err := cli.SendUDS("0E99", []byte{0x3E, 0x00}, false); err == nil || !strings.Contains(err.Error(), "0x03") {
		t.Fatalf("expected unknown TA NACK 0x03, got %v", err)
	}

	// 0x22 Read DID (0xF190 VIN)
	res, err := cli.SendUDS("0E01", []byte{0x22, 0xF1, 0x90}, false)
	if err != nil || !res.Positive || !strings.Contains(res.Decoded, cfg.VIN) {
		t.Fatalf("read VIN failed: %+v err=%v", res, err)
	}

	// 0x2E Write DID 0x0200 in Default session -> NRC 0x7F
	res, err = cli.SendUDS("0E01", []byte{0x2E, 0x02, 0x00, 'X'}, false)
	if err != nil || res.NRCHex != "0x7F" {
		t.Fatalf("expected NRC 0x7F in default session, got %+v err=%v", res, err)
	}

	// 0x10 0x03 Extended Session
	res, err = cli.SendUDS("0E01", []byte{0x10, 0x03}, false)
	if err != nil || !res.Positive || res.SIDHex != "0x50" {
		t.Fatalf("enter extended session failed: %+v err=%v", res, err)
	}

	// 0x2E Write DID 0x0200 while locked -> NRC 0x33
	res, err = cli.SendUDS("0E01", []byte{0x2E, 0x02, 0x00, 'X'}, false)
	if err != nil || res.NRCHex != "0x33" {
		t.Fatalf("expected NRC 0x33 locked, got %+v err=%v", res, err)
	}

	// 0x27 invalid key -> NRC 0x35
	res, err = cli.SendUDS("0E01", []byte{0x27, 0x01}, false)
	if err != nil || !res.Positive {
		t.Fatalf("request seed failed: %+v err=%v", res, err)
	}
	res, err = cli.SendUDS("0E01", []byte{0x27, 0x02, 0xDE, 0xAD, 0xBE, 0xEF}, false)
	if err != nil || res.NRCHex != "0x35" {
		t.Fatalf("expected NRC 0x35 invalid key, got %+v err=%v", res, err)
	}

	// 0x27 valid auto unlock
	res, err = cli.SecurityAccessUnlock("0E01", 1)
	if err != nil || !res.Positive {
		t.Fatalf("security unlock failed: %+v err=%v", res, err)
	}

	// Verify seed/key redacted in BOTH server & client logs!
	for _, logs := range [][]core.FrameLog{sh.snapshot(), ch.snapshot()} {
		for _, l := range logs {
			if strings.Contains(l.RawHex, "DE AD BE EF") {
				t.Fatalf("SecurityAccess key NOT redacted in RawHex: %s", l.RawHex)
			}
			for _, f := range l.Fields {
				if f.Name == core.Tr("种子/密钥", "Seed / Key") && f.Raw != "***" {
					t.Fatalf("SecurityAccess field NOT redacted: %+v", f)
				}
			}
		}
	}

	// 0x2E Write DID 0x0200 now succeeds!
	res, err = cli.SendUDS("0E01", []byte{0x2E, 0x02, 0x00, 'C', 'A', 'L', '9'}, false)
	if err != nil || !res.Positive || res.SIDHex != "0x6E" {
		t.Fatalf("write DID failed: %+v err=%v", res, err)
	}
	res, err = cli.SendUDS("0E01", []byte{0x22, 0x02, 0x00}, false)
	if err != nil || !res.Positive || !strings.Contains(res.Decoded, "CAL9") {
		t.Fatalf("read back DID failed: %+v err=%v", res, err)
	}

	// 0x3E TesterPresent with suppressPosRsp (0x80)
	res, err = cli.SendUDS("0E01", []byte{0x3E, 0x80}, true)
	if err != nil || !res.Positive || !res.Suppressed {
		t.Fatalf("TesterPresent suppressPosRsp failed: %+v err=%v", res, err)
	}

	// 0x85 ControlDTCSetting OFF/ON
	res, err = cli.SendUDS("0E01", []byte{0x85, 0x02}, false)
	if err != nil || !res.Positive {
		t.Fatalf("ControlDTCSetting OFF failed: %+v err=%v", res, err)
	}

	// 0x19 ReadDTCInfo: 0x01 count, 0x02 list, 0x04 snapshot, 0x0A supported
	for _, cmd := range [][]byte{{0x19, 0x01, 0xFF}, {0x19, 0x02, 0xFF}, {0x19, 0x04, 0x01, 0x01, 0x00, 0x01}, {0x19, 0x0A}} {
		res, err = cli.SendUDS("0E01", cmd, false)
		if err != nil || !res.Positive {
			t.Fatalf("ReadDTC %x failed: %+v err=%v", cmd, res, err)
		}
	}

	// 0x14 ClearDTC -> count becomes 0
	res, err = cli.SendUDS("0E01", []byte{0x14, 0xFF, 0xFF, 0xFF}, false)
	if err != nil || !res.Positive {
		t.Fatalf("ClearDTC failed: %+v err=%v", res, err)
	}
	res, err = cli.SendUDS("0E01", []byte{0x19, 0x01, 0xFF}, false)
	if err != nil || !strings.Contains(res.Decoded, "Count = 0") {
		t.Fatalf("expected Count = 0 after clear, got %+v err=%v", res, err)
	}

	// 0x31 RoutineControl
	res, err = cli.SendUDS("0E01", []byte{0x31, 0x01, 0x02, 0x01}, false)
	if err != nil || !res.Positive {
		t.Fatalf("RoutineControl start failed: %+v err=%v", res, err)
	}

	// 0x10 0x02 Programming + 0x27 unlock + 0x34/0x36(wrong BSC 0x73)/0x36(ok)/0x37
	res, err = cli.SendUDS("0E01", []byte{0x10, 0x02}, false)
	if err != nil || !res.Positive {
		t.Fatalf("enter programming session failed: %+v err=%v", res, err)
	}
	res, err = cli.SecurityAccessUnlock("0E01", 1)
	if err != nil || !res.Positive {
		t.Fatalf("unlock in prog session failed: %+v err=%v", res, err)
	}
	res, err = cli.SendUDS("0E01", []byte{0x34, 0x00, 0x44, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04}, false)
	if err != nil || !res.Positive {
		t.Fatalf("RequestDownload failed: %+v err=%v", res, err)
	}
	res, err = cli.SendUDS("0E01", []byte{0x36, 0x02, 1, 2, 3, 4}, false)
	if err != nil || res.NRCHex != "0x73" {
		t.Fatalf("expected wrong BSC NRC 0x73, got %+v err=%v", res, err)
	}
	res, err = cli.SendUDS("0E01", []byte{0x36, 0x01, 1, 2, 3, 4}, false)
	if err != nil || !res.Positive {
		t.Fatalf("TransferData failed: %+v err=%v", res, err)
	}
	res, err = cli.SendUDS("0E01", []byte{0x37}, false)
	if err != nil || !res.Positive {
		t.Fatalf("TransferExit failed: %+v err=%v", res, err)
	}

	// NRCs: 0x11 SNS, 0x12 SFNS, 0x13 IMLOIF, 0x31 ROOR, 0x7E SFNSIAS
	res, err = cli.SendUDS("0E01", []byte{0x99}, false)
	if err != nil || res.NRCHex != "0x11" {
		t.Fatalf("expected NRC 0x11, got %+v err=%v", res, err)
	}
	res, err = cli.SendUDS("0E01", []byte{0x10, 0x09}, false)
	if err != nil || res.NRCHex != "0x12" {
		t.Fatalf("expected NRC 0x12, got %+v err=%v", res, err)
	}
	res, err = cli.SendUDS("0E01", []byte{0x22, 0xF1}, false)
	if err != nil || res.NRCHex != "0x13" {
		t.Fatalf("expected NRC 0x13, got %+v err=%v", res, err)
	}
	res, err = cli.SendUDS("0E01", []byte{0x22, 0xDE, 0xAD}, false)
	if err != nil || res.NRCHex != "0x31" {
		t.Fatalf("expected NRC 0x31, got %+v err=%v", res, err)
	}

	// 0x11 ECUReset returns to Default session
	res, err = cli.SendUDS("0E01", []byte{0x11, 0x01}, false)
	if err != nil || !res.Positive {
		t.Fatalf("ECUReset failed: %+v err=%v", res, err)
	}

	// S3 timeout fallback check
	_, _ = cli.SendUDS("0E01", []byte{0x10, 0x03}, false)
	time.Sleep(900 * time.Millisecond)
	res, err = cli.SendUDS("0E01", []byte{0x85, 0x02}, false)
	if err != nil || res.NRCHex != "0x7F" {
		t.Fatalf("expected S3 fallback to default session (0x85 -> NRC 0x7F), got %+v err=%v", res, err)
	}

	assertTXRXFields(t, "uds-server", sh.snapshot())
	assertTXRXFields(t, "uds-client", ch.snapshot())
}

func TestTLSAndFaultInjection0x78AndLifecycleReconnect(t *testing.T) {
	// 1. Fault injection: 0x78 ResponsePending followed by positive response + 0x22 error_code 0x22
	port := freeTCPPort(t)
	srvDir := t.TempDir()
	sh := &memHost{dir: srvDir}
	ch := &memHost{dir: t.TempDir()}
	srv := NewServer(sh)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.Transport = "tcp"
	cfg.UseTLS = true
	cfg.CertDir = srvDir
	cfg.Governance.FaultRules = []core.FaultRule{
		{ID: "pend", Enabled: true, Op: "0x22", Action: core.FaultErrorCode, ErrorCode: "0x78", Remaining: 1},
		{ID: "cnc", Enabled: true, Op: "0x22", Action: core.FaultErrorCode, ErrorCode: "0x22", Remaining: 1},
	}
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.UseTLS = true
	ccfg.InsecureSkipVerify = true
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	// First 0x22 hits NRC 0x78 ResponsePending, then returns positive VIN!
	res, err := cli.SendUDS("0E01", []byte{0x22, 0xF1, 0x90}, false)
	if err != nil || !res.Positive || res.PendingCnt != 1 {
		t.Fatalf("expected 0x78 pending then positive, got %+v err=%v", res, err)
	}
	// Second 0x22 hits NRC 0x22 ConditionsNotCorrect
	res, err = cli.SendUDS("0E01", []byte{0x22, 0xF1, 0x90}, false)
	if err != nil || res.NRCHex != "0x22" {
		t.Fatalf("expected fault NRC 0x22, got %+v err=%v", res, err)
	}

	// Idle disconnect + Stop() < 2s + auto-reconnect
	time.Sleep(100 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- srv.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Stop() hung > 2s")
	}

	// Wait for client DISC SYS log while idle
	deadline := time.Now().Add(2500 * time.Millisecond)
	gotDisc := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				gotDisc = true
			}
		}
		if gotDisc {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !gotDisc {
		t.Fatalf("client did not emit SYS DISC when server stopped while idle")
	}

	// Restart server on same port and verify auto-reconnect
	cfg.Governance.FaultRules = nil
	srv2 := NewServer(&memHost{dir: srvDir})
	if err := srv2.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(5 * time.Second)
	gotReconn := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
				gotReconn = true
			}
		}
		if gotReconn {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !gotReconn {
		t.Fatalf("client did not auto-reconnect after server restart")
	}

	// Verify server SYS lifecycle logs
	slogs := sh.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		found := false
		for _, l := range slogs {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), kind) {
				found = true
			}
		}
		if !found {
			t.Errorf("server missing SYS %s log", kind)
		}
	}

	// Verify plugin registration & Info()
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("doip factory not registered")
	}
	info := f.Info()
	if info.ID != "doip" || info.Name != "DoIP / UDS" || info.DefaultPort != 13400 {
		t.Fatalf("unexpected Info(): %+v", info)
	}
	// Verify DefaultConfigJSON & zero raw []byte in ECUSnapshot JSON
	j, err := f.(core.ConfigProvider).DefaultConfigJSON(core.RoleServer)
	if err != nil || !json.Valid(j) {
		t.Fatalf("DefaultConfigJSON failed: err=%v", err)
	}
	assertTXRXFields(t, "tls-server", slogs)
	assertTXRXFields(t, "tls-client", ch.snapshot())

	// Ensure Info payload uses binary BE sanity for DID uint16
	if b := encodeDIDBytes(DIDConfig{Encoding: "uint16", Value: "2100"}); binary.BigEndian.Uint16(b) != 2100 {
		t.Fatalf("uint16 DID encoding mismatch: %x", b)
	}
}
