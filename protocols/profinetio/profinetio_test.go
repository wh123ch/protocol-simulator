package profinetio

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"protosim/core"
)

type testHost struct{}

func (testHost) Emit(string, any)     {}
func (testHost) Log(core.FrameLog)    {}
func (testHost) NotifyStopped(string) {}
func (testHost) ConfigDir() string    { return "" }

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
	srv := NewServer(testHost{})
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

	cli := NewClient(testHost{})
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

	// Explicit Read without AR must return Invalid ARUUID
	// Bypass client guard directly via callRPC
	blk := encodeRWHeader(BlkIODReadReqHeader, rwHeader{Slot: 0, Subslot: 1, Index: IdxIM0, DataLen: 256})
	st, _, err := cli.callRPC(OpRead, blk)
	if err != nil || st != StatusInvalidARUUID {
		t.Fatalf("expected StatusInvalidARUUID without AR, got st=0x%08X err=%v", st, err)
	}

	// Connect -> Control PrmEnd -> Write I&M1 -> Read I&M1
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

	// Read-only record & invalid slot/index status codes
	ro, err := cli.WriteRecord(0, 0, 1, 0x8000, "", "11 22")
	if err != nil || !strings.Contains(ro["status"].(string), "0xDE80B600") {
		t.Fatalf("expected Access Denied 0xDE80B600, got %+v err=%v", ro, err)
	}
	invSlot, err := cli.ReadRecord(0, 99, 1, IdxIM0, true)
	if err != nil || !strings.Contains(invSlot["status"].(string), "0xDE80B200") {
		t.Fatalf("expected Invalid Slot 0xDE80B200, got %+v err=%v", invSlot, err)
	}
	invIdx, err := cli.ReadRecord(0, 0, 1, 0x1234, true)
	if err != nil || !strings.Contains(invIdx["status"].(string), "0xDE80B000") {
		t.Fatalf("expected Invalid Index 0xDE80B000, got %+v err=%v", invIdx, err)
	}

	// UDP RT cyclic I/O simulation (write Slot 2 DQ, read Slot 1 DI)
	if _, err := cli.RTExchange(0, 2, 1, "AA 55"); err != nil {
		t.Fatalf("RTExchange DQ failed: %v", err)
	}
	rtDI, err := cli.RTExchange(0, 1, 1, "")
	if err != nil || rtDI["inputHex"] != "A5" || rtDI["iops"] != "0x80" {
		t.Fatalf("RTExchange DI failed: %+v err=%v", rtDI, err)
	}
	if _, err := cli.ReleaseAR(); err != nil {
		t.Fatalf("ReleaseAR failed: %v", err)
	}
}
