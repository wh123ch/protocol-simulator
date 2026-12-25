package profinetio

import (
	"encoding/binary"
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
}

func (*testHost) Emit(string, any)     {}
func (h *testHost) Log(l core.FrameLog) { h.mu.Lock(); h.logs = append(h.logs, l); h.mu.Unlock() }
func (*testHost) NotifyStopped(string) {}
func (*testHost) ConfigDir() string    { return "" }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.FrameLog(nil), h.logs...)
}

func TestProfinetConfigPersistenceAndEmpty(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ServerConfigFileName)
	cfg := DefaultServerConfig()
	cfg.Slots = []SlotConfig{}
	if err := saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: cfg}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadServerFileConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Server.Slots) != 0 {
		t.Fatalf("expected explicit empty slots preserved, got %d", len(loaded.Server.Slots))
	}
}

func TestProfinetIOE2E(t *testing.T) {
	sh := &testHost{}
	ch := &testHost{}
	srv := NewServer(sh)
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.RTPort = "127.0.0.1", 0, 0
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	h, ps, _ := net.SplitHostPort(srv.ListenAddr())
	port, _ := strconv.Atoi(ps)
	_, rps, _ := net.SplitHostPort(srv.RTListenAddr())
	rtPort, _ := strconv.Atoi(rps)

	cli := NewClient(ch)
	if err := cli.Start(ClientConfig{Host: h, Port: port, RTPort: rtPort, StationName: "test-ioc", RequestTimeoutMs: 3000}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// ReadImplicit I&M0 without AR
	im0Res, err := cli.ReadRecord(0, 0, 1, IdxIM0, true)
	if err != nil || im0Res["im0"] == nil {
		t.Fatalf("ReadImplicit I&M0 failed: %+v err=%v", im0Res, err)
	}
	if im0Map := im0Res["im0"].(map[string]any); im0Map["orderId"] != sc.OrderID {
		t.Fatalf("I&M0 orderId mismatch: %+v", im0Map)
	}

	// Explicit Read without AR must return CMRPC AR UUID unknown (0xDE814005).
	blk := encodeRWHeader(BlkIODReadReqHeader, rwHeader{Slot: 0, Subslot: 1, Index: IdxIM0, DataLen: 256})
	st, _, err := cli.callRPC(OpRead, blk)
	if err != nil || st != StatusInvalidARUUID {
		t.Fatalf("expected 0xDE814005 without AR, got st=0x%08X err=%v", st, err)
	}

	// Connect (full AR+IOCR+AlarmCR+ExpectedSubmodule) -> Control PrmEnd -> Write I&M1 (raw & wrapped) -> Read I&M1
	if _, err := cli.ConnectAR(); err != nil {
		t.Fatalf("ConnectAR failed: %v", err)
	}
	if _, err := cli.ControlPrmEnd(); err != nil {
		t.Fatalf("ControlPrmEnd failed: %v", err)
	}
	if wr, err := cli.WriteRecord(0, 0, 1, IdxIM1, "MY-TAG-FUNCTION", ""); err != nil || wr["error"] == true {
		t.Fatalf("WriteRecord I&M1 failed: %+v err=%v", wr, err)
	}
	rd, err := cli.ReadRecord(0, 0, 1, IdxIM1, false)
	if err != nil || !strings.Contains(rd["text"].(string), "MY-TAG-FUNCTION") {
		t.Fatalf("ReadRecord I&M1 mismatch: %+v err=%v", rd, err)
	}
	// Wrapped I&M1 block write (6B header + 54B body)
	wrappedIM1 := encodeIM1("WRAPPED-TAG-FN", "+LOC-99")
	if wr, err := cli.WriteRecord(0, 0, 1, IdxIM1, "", formatHex(wrappedIM1)); err != nil || wr["error"] == true {
		t.Fatalf("wrapped WriteRecord I&M1 failed: %+v err=%v", wr, err)
	}
	rd2, err := cli.ReadRecord(0, 0, 1, IdxIM1, false)
	if err != nil || !strings.Contains(rd2["text"].(string), "WRAPPED-TAG-FN") || !strings.Contains(rd2["text"].(string), "+LOC-99") {
		t.Fatalf("wrapped ReadRecord I&M1 mismatch: %+v err=%v", rd2, err)
	}

	// Per-operation ErrorCode checks (0xDF write, 0xDE read).
	ro, err := cli.WriteRecord(0, 0, 1, 0x8000, "", "11 22")
	if err != nil || !strings.Contains(ro["status"].(string), "0xDF80B600") {
		t.Fatalf("expected Write Access Denied 0xDF80B600, got %+v err=%v", ro, err)
	}
	invSlot, err := cli.ReadRecord(0, 99, 1, IdxIM0, true)
	if err != nil || !strings.Contains(invSlot["status"].(string), "0xDE80B200") {
		t.Fatalf("expected Invalid Slot 0xDE80B200, got %+v err=%v", invSlot, err)
	}
	invIdx, err := cli.ReadRecord(0, 0, 1, 0x1234, true)
	if err != nil || !strings.Contains(invIdx["status"].(string), "0xDE80B000") {
		t.Fatalf("expected Invalid Index 0xDE80B000, got %+v err=%v", invIdx, err)
	}

	// Standard RT_CLASS_UDP cyclic exchange (FrameID 0xC000 -> 0xC001, C_SDU contains Slot1 A5 + IOPS 80)
	rtRes, err := cli.RTExchange(0, 2, 1, "AA")
	if err != nil {
		t.Fatalf("RTExchange failed: %v", err)
	}
	if rtRes["frameId"] != "0xC001" || !strings.Contains(rtRes["csduHex"].(string), "A5 80") {
		t.Fatalf("RT_CLASS_UDP response unexpected: %+v", rtRes)
	}

	// Server raises RTA-PDU Alarm -> client receives -> client acks -> server marks acked
	al := srv.RaiseAlarm(1, 1, AlarmTypeDiagnosis, "Sensor short")
	time.Sleep(80 * time.Millisecond)
	if len(cli.ListAlarms()) == 0 {
		t.Fatalf("client did not receive pushed RTA-PDU alarm")
	}
	if err := cli.AckAlarm(al.Seq, al.Slot, al.Subslot, al.AlarmType); err != nil {
		t.Fatalf("client AckAlarm failed: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	if !srv.ListAlarms()[0].Acked {
		t.Fatalf("server alarm was not marked acked after client RTA-ACK")
	}

	if _, err := cli.ReleaseAR(); err != nil {
		t.Fatalf("ReleaseAR failed: %v", err)
	}

	// Verify EVERY TX/RX frame on both server and client has non-empty Fields.
	for name, logs := range map[string][]core.FrameLog{"server": sh.snapshot(), "client": ch.snapshot()} {
		var tx, rx int
		for i, l := range logs {
			if l.Direction == core.DirTX {
				tx++
			} else if l.Direction == core.DirRX {
				rx++
			} else {
				continue
			}
			if len(l.Fields) == 0 {
				t.Errorf("%s log[%d] %s fc=%q has empty Fields", name, i, l.Direction, l.FC)
			}
		}
		if tx == 0 || rx == 0 {
			t.Errorf("%s expected TX & RX logs, got tx=%d rx=%d", name, tx, rx)
		}
	}
}

func TestProfinetSpecHeaderLayouts(t *testing.T) {
	// Verify IODWriteResHeader (0x8008) places PNIOStatus at body offset 38..42 (BE).
	hdr := encodeRWHeader(BlkIODWriteResHeader, rwHeader{
		SeqNum:  7,
		API:     0,
		Slot:    1,
		Subslot: 1,
		Index:   0x0001,
		DataLen: 4,
		AddVal1: 0x0011,
		AddVal2: 0x0022,
		Status:  0xDF80B600,
	})
	bt, body, _, err := parseBlock(hdr)
	if err != nil || bt != BlkIODWriteResHeader || len(body) != 58 {
		t.Fatalf("bad IODWriteResHeader: bt=0x%04X len=%d err=%v", bt, len(body), err)
	}
	if binary.BigEndian.Uint16(body[34:36]) != 0x0011 || binary.BigEndian.Uint16(body[36:38]) != 0x0022 || binary.BigEndian.Uint32(body[38:42]) != 0xDF80B600 {
		t.Fatalf("unexpected WriteRes tail fields: add1=0x%04X add2=0x%04X st=0x%08X",
			binary.BigEndian.Uint16(body[34:36]),
			binary.BigEndian.Uint16(body[36:38]),
			binary.BigEndian.Uint32(body[38:42]))
	}
	// Verify AlarmType constants match Wireshark pn_io_alarm_type[].
	if AlarmTypeDiagnosis != 0x0001 || AlarmTypeProcess != 0x0002 || AlarmTypePull != 0x0003 || AlarmTypePlug != 0x0004 {
		t.Fatalf("AlarmType constants mismatch spec")
	}
	// Verify DefaultRTPort is 34962 (0x8892).
	if DefaultRTPort != 34962 {
		t.Fatalf("expected DefaultRTPort=34962, got %d", DefaultRTPort)
	}
}
