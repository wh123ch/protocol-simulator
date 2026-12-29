package ykc

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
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

func (h *testHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *testHost) Emit(string, any)     {}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	cnt := 0
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		cnt++
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%s empty Fields", label, i, l.Direction, l.FC)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] empty Name", label, i, j)
			}
		}
	}
	if cnt == 0 {
		t.Errorf("%s expected TX/RX logs, got 0", label)
	}
}

func TestPDFSampleVectorsAndCodecGuards(t *testing.T) {
	vec02, _ := core.ParseHexString("68 0C 00 00 00 02 55 03 14 12 78 23 05 00 DA 4C")
	f02, err := DecodeFrame(vec02)
	if err != nil {
		t.Fatalf("0x02 sample decode failed: %v", err)
	}
	if f02.Type != TypeLoginAck || len(f02.Body) != 8 || f02.Body[7] != 0x00 {
		t.Fatalf("unexpected 0x02 frame: %+v", f02)
	}

	vec06, _ := core.ParseHexString("68 0E CE 04 00 06 55 03 14 12 78 23 05 00 00 00 8E 2F")
	f06, err := DecodeFrame(vec06)
	if err != nil {
		t.Fatalf("0x06 sample decode failed: %v", err)
	}
	if f06.Seq != 0x04CE || f06.Type != TypeBillingChkAck || f06.Body[9] != 0x00 {
		t.Fatalf("unexpected 0x06 frame: %+v", f06)
	}
	if msg := ResultError(f06); msg != "" {
		t.Fatalf("0x06 result 0x00 should be OK, got %q", msg)
	}
	f06Mismatch := f06
	f06Mismatch.Body = append([]byte(nil), f06.Body...)
	f06Mismatch.Body[9] = 0x01
	if msg := ResultError(f06Mismatch); msg == "" || !strings.Contains(msg, "0x01") {
		t.Fatalf("expected mismatch error for 0x06 result 0x01, got %q", msg)
	}

	// Verify 0x34 (44B), 0x33 (26B), 0x36 (8B), 0x35 (10B), 0x12 (8B), 0x56/0x55 (14B) per-field expansion
	startCmd := EncodeFrame(44, TypeStartCmd, BuildStartCmdBody("32010200000001012026122923000001", "32010200000001", 1, "1000000000000001", "00000000D14B0A54", 1000.00))
	if _, fields, isErr := DescribeFrame(startCmd); isErr || len(fields) < 10 {
		t.Fatalf("expected per-field expansion for 0x34, isErr=%v fields=%d", isErr, len(fields))
	}
	stopCmd := EncodeFrame(45, TypeStopCmd, BuildStopCmdBody("32010200000001", 1))
	if _, fields, isErr := DescribeFrame(stopCmd); isErr || len(fields) < 8 {
		t.Fatalf("expected per-field expansion for 0x36, isErr=%v fields=%d", isErr, len(fields))
	}
	if _, err := DecodeFrame(EncodeFrame(46, TypeStartReply, BuildStartReplyBody("20261223000100010000000000000001", "32010200000001", 1, 1, 0))); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeFrame(EncodeFrame(47, TypeStopReply, BuildStopReplyBody("32010200000001", 1, 1, 0))); err != nil {
		t.Fatal(err)
	}

	// Short frame 68 00 returns partial bytes + error without panic
	shortFrame := []byte{0x68, 0x00, 0xAA, 0x55}
	raw, err := ReadFrame(bytes.NewReader(shortFrame))
	if err == nil || len(raw) != 2 {
		t.Fatalf("expected ReadFrame reject Len=0 returning 2B header, got len=%d err=%v", len(raw), err)
	}
	_, sfields, sisErr := DescribeFrame(raw)
	if !sisErr || len(sfields) == 0 {
		t.Fatalf("expected error fields for short frame")
	}

	badCRC := append([]byte(nil), vec02...)
	badCRC[len(badCRC)-1] ^= 0xFF
	if _, err := DecodeFrame(badCRC); err == nil {
		t.Fatal("expected bad CRC error")
	}
	_, bfields, bisErr := DescribeFrame(badCRC)
	if !bisErr || len(bfields) == 0 {
		t.Fatalf("expected error fields for bad CRC frame")
	}
	if _, err := EncodeFrameChecked(1, TypeLoginReq, make([]byte, MaxBodyLen+1)); err == nil {
		t.Fatal("expected error for body > 251B")
	}

	login := BuildLoginBody("32010200000001", 0, 2, ProtoVerV16, "V1.6.000", 0, "01234567890123456789", 4)
	if len(login) != 30 || login[9] != ProtoVerV16 {
		t.Fatalf("login len=%d protoVer=0x%02X, want 30/0x10", len(login), login[9])
	}
	if len(BuildBillingModelAck("32010200000001")) != 90 {
		t.Fatal("billing model len != 90")
	}
	rt := BuildRealtimeBody("20261223000100010000000000000001", "32010200000001", 12, 3, 0, 1, 400.5, 62.5, 32, nil, 78, 36, 15, 25, 18.4321, 18.4321, 22.1185, 0)
	if len(rt) != 60 || rt[23] != 0x12 {
		t.Fatalf("realtime len=%d gunBCD=0x%02X, want 60/0x12", len(rt), rt[23])
	}
	tr := BuildTradeRecordBody("20261223000100010000000000000001", "32010200000001", 1, time.Now().Add(-time.Minute), time.Now(), 10.5, 12.6, "LNBSCU3H9JU000001", 0x01, 0x00, "00000000D14B0A54")
	if len(tr) != 158 {
		t.Fatalf("trade record len=%d, want 158", len(tr))
	}
	_, trFields, trErr := DescribeFrame(EncodeFrame(99, TypeTradeRecord, tr))
	if trErr || len(trFields) < 20 {
		t.Fatalf("expected >=20 per-field rows for 0x3B trade record, got %d err=%v", len(trFields), trErr)
	}
}

func TestE2EDownlinkGovernanceOfflineAndBadLenLog(t *testing.T) {
	port := freePort(t)
	srvDir := t.TempDir()
	sh := &testHost{dir: srvDir}
	ch := &testHost{dir: t.TempDir()}

	f, _ := core.Lookup(ProtocolID)
	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(srvDir, ServerConfigFileName)); err != nil {
		t.Fatalf("expected config file in ConfigDir(): %v", err)
	}
	sraw, _ := json.Marshal(ServerConfig{Host: "127.0.0.1", Port: port, BillingMatch: true})
	if err := srvInst.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer srvInst.Stop()

	cliInst, _ := f.New(core.RoleClient, ch)
	if _, err := cliInst.Invoke("reconnect", nil); err == nil {
		t.Fatal("expected reconnect error before start")
	}
	craw, _ := json.Marshal(ClientConfig{
		Host: "127.0.0.1", Port: port, PileNo: "32010200000001", GunNo: 12,
		ProtoVer: "V1.6", AutoReplyDownlink: true, AutoReconnect: false, TimeoutMs: 2000,
	})
	if err := cliInst.Start(craw); err != nil {
		t.Fatal(err)
	}
	if err := cliInst.Start(craw); err == nil {
		t.Fatal("expected double-start error")
	}

	// 1. Uplink basics
	if _, err := cliInst.Invoke("login", nil); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if _, err := cliInst.Invoke("heartbeat", nil); err != nil {
		t.Fatalf("heartbeat failed: %v", err)
	}
	if _, err := cliInst.Invoke("billing_check", nil); err != nil {
		t.Fatalf("billing_check failed: %v", err)
	}
	// Toggle billingMatch=false -> 0x06 returns 0x01 mismatch
	si := srvInst.(*serverInstance)
	sc := si.server.GetConfig()
	sc.BillingMatch = false
	si.server.ApplyConfig(sc)
	if _, err := cliInst.Invoke("billing_check", nil); err == nil || !strings.Contains(err.Error(), "0x01") {
		t.Fatalf("expected 0x01 mismatch error when billingMatch=false, got: %v", err)
	}
	sc.BillingMatch = true
	si.server.ApplyConfig(sc)

	bRes, err := cliInst.Invoke("billing_req", nil)
	if err != nil {
		t.Fatalf("billing_req failed: %v", err)
	}
	rspBytes, _ := core.ParseHexString(bRes.(map[string]any)["rspHex"].(string))
	bf, _ := DecodeFrame(rspBytes)
	if bf.Type != TypeBillingAck || len(bf.Body) != 90 {
		t.Fatalf("expected 90B 0x0A billing ack, got type=0x%02X len=%d", bf.Type, len(bf.Body))
	}

	// 2. 0x13 one-way (no fake 0x12 reply)
	rtParams, _ := json.Marshal(map[string]any{"status": 2, "voltage": 420.5, "current": 0, "soc": 81, "energy": 12.3456})
	rtRes, err := cliInst.Invoke("report_realtime", rtParams)
	if err != nil || rtRes.(map[string]any)["noAckExpected"] != true {
		t.Fatalf("report_realtime failed: %+v err=%v", rtRes, err)
	}
	// 3. Server-initiated downlink commands: 0x12 -> 0x13, 0x34 -> 0x33, 0x36 -> 0x35, 0x56 -> 0x55
	if _, err := srvInst.Invoke("read_realtime", json.RawMessage(`{"pileNo":"32010200000001","gunNo":12}`)); err != nil {
		t.Fatalf("downlink 0x12 failed: %v", err)
	}
	if _, err := srvInst.Invoke("remote_start", json.RawMessage(`{"pileNo":"32010200000001","gunNo":12,"balanceYuan":88.5}`)); err != nil {
		t.Fatalf("downlink 0x34 failed: %v", err)
	}
	// Duplicate remote_start while charging should return failure reason 0x02
	if _, err := srvInst.Invoke("remote_start", json.RawMessage(`{"pileNo":"32010200000001","gunNo":12}`)); err == nil || !strings.Contains(err.Error(), "0x02") {
		t.Fatalf("expected 0x33 fail reason 0x02 while charging, got: %v", err)
	}
	if _, err := srvInst.Invoke("remote_stop", json.RawMessage(`{"pileNo":"32010200000001","gunNo":12}`)); err != nil {
		t.Fatalf("downlink 0x36 failed: %v", err)
	}
	if _, err := srvInst.Invoke("time_sync", json.RawMessage(`{"pileNo":"32010200000001"}`)); err != nil {
		t.Fatalf("downlink 0x56 failed: %v", err)
	}

	// 4. 0x3B trade record -> 0x40
	if _, err := cliInst.Invoke("report_trade", nil); err != nil {
		t.Fatalf("report_trade failed: %v", err)
	}
	if piles := si.server.ListPiles(); len(piles) != 1 || piles[0].Trades != 1 || !piles[0].Online {
		t.Fatalf("unexpected pile state: %+v", piles)
	}

	// 5. ServerGov fault injection: error_code 0x01 on 0x05 + corrupt_checksum on 0x03
	gov := core.DefaultGovernanceConfig()
	gov.FaultRules = []core.FaultRule{
		{ID: "err05", Enabled: true, Op: "0x05", Action: core.FaultErrorCode, ErrorCode: "0x01", Remaining: 1},
		{ID: "badcrc03", Enabled: true, Op: "0x03", Action: core.FaultCorruptChecksum, Remaining: 1},
	}
	si.server.ApplyGovernance(gov)
	if _, err := cliInst.Invoke("billing_check", nil); err == nil || !strings.Contains(err.Error(), "0x01") {
		t.Fatalf("expected injected error_code 0x01 on 0x05, got: %v", err)
	}
	if _, err := cliInst.Invoke("heartbeat", nil); err == nil {
		t.Fatal("expected error on corrupt CRC heartbeat reply")
	}

	// 6. Client disconnect MUST flip PileRecord.Online -> false!
	_ = cliInst.Stop()
	time.Sleep(150 * time.Millisecond)
	if piles := si.server.ListPiles(); len(piles) != 1 || piles[0].Online {
		t.Fatalf("expected pile Online=false after disconnect, got: %+v", piles)
	}

	// 7. Raw socket: malformed Len=0 MUST log RX error frame with Fields and bump totalErrors
	rawConn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	beforeErr := si.server.SnapshotMap()["stats"].(map[string]any)["totalErrors"].(uint64)
	_, _ = rawConn.Write([]byte{0x68, 0x00, 0xAA, 0x55})
	_ = rawConn.Close()
	time.Sleep(120 * time.Millisecond)
	afterErr := si.server.SnapshotMap()["stats"].(map[string]any)["totalErrors"].(uint64)
	if afterErr <= beforeErr {
		t.Fatalf("expected totalErrors to increase on malformed Len=0 frame (%d -> %d)", beforeErr, afterErr)
	}

	// Raw socket: even frame / encrypted frame rejected
	rawConn2, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawConn2.Write(EncodeFrame(10, TypeLoginAck, make([]byte, 8)))
	encFrame := make([]byte, 4+30)
	binary.LittleEndian.PutUint16(encFrame[0:2], 11)
	encFrame[2] = 0x01
	encFrame[3] = TypeLoginReq
	crc := core.CRC16Modbus(encFrame)
	encRaw := append([]byte{0x68, byte(len(encFrame))}, encFrame...)
	encRaw = append(encRaw, byte(crc&0xFF), byte(crc>>8))
	_, _ = rawConn2.Write(encRaw)
	_ = rawConn2.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if buf := make([]byte, 1); func() int { n, _ := rawConn2.Read(buf); return n }() > 0 {
		t.Fatal("expected server to reject even/encrypted frames without replying")
	}
	_ = rawConn2.Close()

	// 8. Stop within 2s & full TX/RX Fields audit
	done := make(chan error, 1)
	go func() { done <- srvInst.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Stop hung >2s")
	}
	assertAllTXRXFields(t, "server", sh.snapshot())
	assertAllTXRXFields(t, "client", ch.snapshot())
}

func TestIdleDisconnectAndAutoReconnect(t *testing.T) {
	port := freePort(t)
	sh1 := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}
	srv1 := NewServer(sh1)
	if err := srv1.Start(ServerConfig{Host: "127.0.0.1", Port: port}); err != nil {
		t.Fatal(err)
	}
	cli := NewClient(ch)
	if err := cli.Start(ClientConfig{Host: "127.0.0.1", Port: port, AutoReconnect: true, ReconnectIntervalMs: 500, TimeoutMs: 1000}); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	time.Sleep(100 * time.Millisecond)
	_ = srv1.Stop()

	deadline := time.Now().Add(2 * time.Second)
	gotDisc := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && l.FC == "DISCONNECT" {
				gotDisc = true
			}
		}
		if gotDisc {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !gotDisc {
		t.Fatal("expected DISCONNECT log when server stopped while idle")
	}

	srv2 := NewServer(&testHost{dir: t.TempDir()})
	if err := srv2.Start(ServerConfig{Host: "127.0.0.1", Port: port}); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(4 * time.Second)
	gotRec := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && l.FC == "RECONNECT" && !l.IsError {
				gotRec = true
			}
		}
		if gotRec {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !gotRec {
		t.Fatal("expected RECONNECT log after server restarted")
	}
}
