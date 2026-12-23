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
	// Verified directly against 云快充平台协议V1.6.pdf Appendix 13.2 ModbusCRC & samples 0x02 / 0x06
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
	// Verify 0x01 mismatch reports error
	f06Mismatch := f06
	f06Mismatch.Body = append([]byte(nil), f06.Body...)
	f06Mismatch.Body[9] = 0x01
	if msg := ResultError(f06Mismatch); msg == "" || !strings.Contains(msg, "0x01") {
		t.Fatalf("expected mismatch error for 0x06 result 0x01, got %q", msg)
	}

	// Short frame 68 00 CRCL CRCH must NOT panic
	shortFrame := []byte{0x68, 0x00, 0xAA, 0x55}
	if _, err := ReadFrame(bytes.NewReader(shortFrame)); err == nil {
		t.Fatal("expected ReadFrame reject Len=0")
	}
	if _, err := DecodeFrame(shortFrame); err == nil {
		t.Fatal("expected DecodeFrame reject Len=0")
	}
	_, sfields, sisErr := DescribeFrame(shortFrame)
	if !sisErr || len(sfields) == 0 {
		t.Fatalf("expected error fields for short frame")
	}

	// Bad CRC >= 8B frame
	badCRC := append([]byte(nil), vec02...)
	badCRC[len(badCRC)-1] ^= 0xFF
	if _, err := DecodeFrame(badCRC); err == nil {
		t.Fatal("expected bad CRC error")
	}
	_, bfields, bisErr := DescribeFrame(badCRC)
	if !bisErr || len(bfields) == 0 {
		t.Fatalf("expected error fields for bad CRC >= 8B frame")
	}

	// Body > 251B rejected
	if _, err := EncodeFrameChecked(1, TypeLoginReq, make([]byte, MaxBodyLen+1)); err == nil {
		t.Fatal("expected error for body > 251B")
	}

	// Body sizes verified against V1.6 PDF
	login := BuildLoginBody("32010200000001", 0, 2, ProtoVerV16, "V1.6.000", 0, "01234567890123456789", 4)
	if len(login) != 30 || login[9] != ProtoVerV16 {
		t.Fatalf("login len=%d protoVer=0x%02X, want 30/0x10", len(login), login[9])
	}
	bill := BuildBillingModelAck("32010200000001")
	if len(bill) != 90 {
		t.Fatalf("billing model len=%d, want 90", len(bill))
	}
	rt := BuildRealtimeBody("20261223000100010000000000000001", "32010200000001", 12, 3, 0, 1, 400.5, 62.5, 32, nil, 78, 36, 15, 25, 18.4321, 18.4321, 22.1185, 0)
	if len(rt) != 60 || rt[23] != 0x12 {
		t.Fatalf("realtime len=%d gunBCD=0x%02X, want 60/0x12", len(rt), rt[23])
	}
	tr := BuildTradeRecordBody("20261223000100010000000000000001", "32010200000001", 1, time.Now().Add(-time.Minute), time.Now(), 10.5, 12.6, "LNBSCU3H9JU000001", 0x01, 0x00, "00000000D14B0A54")
	if len(tr) != 158 {
		t.Fatalf("trade record len=%d, want 158", len(tr))
	}
}

func TestE2EAndNoFake12AndDirectionality(t *testing.T) {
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
	sraw, _ := json.Marshal(ServerConfig{Host: "127.0.0.1", Port: port})
	if err := srvInst.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer srvInst.Stop()

	cliInst, _ := f.New(core.RoleClient, ch)
	if _, err := cliInst.Invoke("reconnect", nil); err == nil {
		t.Fatal("expected reconnect error before start")
	}
	craw, _ := json.Marshal(ClientConfig{Host: "127.0.0.1", Port: port, PileNo: "32010200000001", GunNo: 12, AutoReconnect: false, TimeoutMs: 2000})
	if err := cliInst.Start(craw); err != nil {
		t.Fatal(err)
	}
	if err := cliInst.Start(craw); err == nil {
		t.Fatal("expected double-start error")
	}
	defer cliInst.Stop()

	// 0x01 login
	if _, err := cliInst.Invoke("login", nil); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	// 0x03 heartbeat (gunNo 12 encoded as BCD 0x12)
	if _, err := cliInst.Invoke("heartbeat", nil); err != nil {
		t.Fatalf("heartbeat failed: %v", err)
	}
	// 0x05 billing_check (0x00 = ok)
	if _, err := cliInst.Invoke("billing_check", nil); err != nil {
		t.Fatalf("billing_check failed: %v", err)
	}
	// 0x09 billing_req -> 90B 0x0A
	bRes, err := cliInst.Invoke("billing_req", nil)
	if err != nil {
		t.Fatalf("billing_req failed: %v", err)
	}
	rspBytes, _ := core.ParseHexString(bRes.(map[string]any)["rspHex"].(string))
	bf, _ := DecodeFrame(rspBytes)
	if bf.Type != TypeBillingAck || len(bf.Body) != 90 {
		t.Fatalf("expected 90B 0x0A billing ack, got type=0x%02X len=%d", bf.Type, len(bf.Body))
	}
	// 0x13 realtime: one-way, NO fake 0x12 reply!
	rtParams, _ := json.Marshal(map[string]any{"status": 3, "voltage": 420.5, "current": 55.2, "soc": 81, "energy": 12.3456})
	rtRes, err := cliInst.Invoke("report_realtime", rtParams)
	if err != nil {
		t.Fatalf("report_realtime failed: %v", err)
	}
	rtMap := rtRes.(map[string]any)
	if rtMap["noAckExpected"] != true || rtMap["rspHex"] != "" {
		t.Fatalf("expected one-way noAckExpected for 0x13, got: %+v", rtMap)
	}
	time.Sleep(100 * time.Millisecond)
	si := srvInst.(*serverInstance)
	piles := si.server.ListPiles()
	if len(piles) != 1 || piles[0].GunNo != 12 || piles[0].Voltage != 420.5 || piles[0].SOC != 81 || piles[0].Energy != 12.3456 {
		t.Fatalf("unexpected pile state after 0x13: %+v", piles)
	}
	// Ensure server NEVER emitted fake 0x12
	for _, l := range sh.snapshot() {
		if l.Direction == core.DirTX && l.FC == "0x12" {
			t.Fatalf("server fabricated forbidden 0x12 reply to 0x13!")
		}
	}
	// 0x3B trade record (158B) -> 0x40 ack
	if _, err := cliInst.Invoke("report_trade", nil); err != nil {
		t.Fatalf("report_trade failed: %v", err)
	}
	if piles := si.server.ListPiles(); piles[0].Trades != 1 {
		t.Fatalf("expected Trades=1, got %+v", piles[0])
	}

	// Raw socket tests: even frame rejected & Encrypt!=0 rejected & short 0x01 rejected
	rawConn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_, _ = rawConn.Write(EncodeFrame(10, TypeLoginAck, make([]byte, 8))) // even type
	encFrame := make([]byte, 4+30)
	binary.LittleEndian.PutUint16(encFrame[0:2], 11)
	encFrame[2] = 0x01 // 3DES
	encFrame[3] = TypeLoginReq
	crc := core.CRC16Modbus(encFrame)
	encRaw := append([]byte{0x68, byte(len(encFrame))}, encFrame...)
	encRaw = append(encRaw, byte(crc&0xFF), byte(crc>>8))
	_, _ = rawConn.Write(encRaw)
	_, _ = rawConn.Write(EncodeFrame(12, TypeLoginReq, make([]byte, 5))) // short 0x01
	_ = rawConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if buf := make([]byte, 1); func() int { n, _ := rawConn.Read(buf); return n }() > 0 {
		t.Fatal("expected server to reject even/encrypted/short frames without replying")
	}

	// Stop within 2s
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
	_ = cliInst.Stop()

	assertAllTXRXFields(t, "server", sh.snapshot())
	assertAllTXRXFields(t, "client", ch.snapshot())

	// Nil host check
	if _, err := f.New(core.RoleServer, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.New(core.RoleClient, nil); err != nil {
		t.Fatal(err)
	}
}

func TestClientRejectsSeqMismatchAndOddReplyAndShortRX(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	mode := make(chan string, 3)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		for m := range mode {
			rx, err := ReadFrame(conn)
			if err != nil {
				return
			}
			f, _ := DecodeFrame(rx)
			switch m {
			case "seq":
				_, _ = conn.Write(EncodeFrame(f.Seq+5, TypeLoginAck, append(core.EncodeBCDDigits("32010200000001", 7, false), 0x00)))
			case "odd":
				_, _ = conn.Write(EncodeFrame(f.Seq, TypeLoginReq, make([]byte, 30)))
			case "short":
				_, _ = conn.Write([]byte{0x68, 0x00, 0x00, 0x00})
				return
			}
		}
	}()
	host := &testHost{dir: t.TempDir()}
	cli := NewClient(host)
	addr := ln.Addr().(*net.TCPAddr)
	if err := cli.Start(ClientConfig{Host: "127.0.0.1", Port: addr.Port, PileNo: "32010200000001", GunNo: 1, AutoReconnect: false, TimeoutMs: 1000}); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	mode <- "seq"
	if _, err := cli.Send(TypeLoginReq, BuildLoginBody("32010200000001", 0, 1, ProtoVerV16, "V1.6", 0, "", 4)); err == nil || !strings.Contains(err.Error(), "序列号") {
		t.Fatalf("expected seq mismatch error, got: %v", err)
	}
	mode <- "odd"
	if _, err := cli.Send(TypeLoginReq, BuildLoginBody("32010200000001", 0, 1, ProtoVerV16, "V1.6", 0, "", 4)); err == nil || !strings.Contains(err.Error(), "奇数") {
		t.Fatalf("expected odd type direction error, got: %v", err)
	}
	mode <- "short"
	if _, err := cli.Send(TypeLoginReq, BuildLoginBody("32010200000001", 0, 1, ProtoVerV16, "V1.6", 0, "", 4)); err == nil {
		t.Fatalf("expected error on short RX frame without panic")
	}
	close(mode)
}
