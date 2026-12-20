package s7

import (
	"fmt"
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
	mu     sync.Mutex
	logs   []core.FrameLog
	events []string
	cfgDir string
}

func (h *testHost) Emit(event string, _ any) {
	h.mu.Lock()
	h.events = append(h.events, event)
	h.mu.Unlock()
}

func (h *testHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}

func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.cfgDir }

func splitHostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, ps, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	p, err := strconv.Atoi(ps)
	if err != nil {
		t.Fatalf("port %q: %v", ps, err)
	}
	return h, p
}

func TestS7CodecAndAddresses(t *testing.T) {
	// Verify TPKT + COTP CR roundtrip.
	cr := EncodeCOTPCR(0x0000, 0x0012, MakeTSAP(0x01, 0, 0), MakeTSAP(0x01, 0, 2), 0x0A)
	parsed, err := ParseCOTP(cr)
	if err != nil {
		t.Fatalf("ParseCOTP CR: %v", err)
	}
	if parsed.Type != COTPCR || parsed.SrcRef != 0x0012 || parsed.TPDUSize != 0x0A {
		t.Fatalf("unexpected COTP CR: %+v", parsed)
	}

	// Verify address parser covers DB, I, Q, M, C, T.
	cases := []struct {
		addr string
		area byte
		db   uint16
		byte int
		bit  int
		ts   byte
	}{
		{"DB1.DBX0.3", AreaDB, 1, 0, 3, TSizeBit},
		{"DB1.DBW2", AreaDB, 1, 2, 0, TSizeWord},
		{"DB1.REAL4", AreaDB, 1, 4, 0, TSizeReal},
		{"I0.2", AreaI, 0, 0, 2, TSizeBit},
		{"QW4", AreaQ, 0, 4, 0, TSizeWord},
		{"M1.7", AreaM, 0, 1, 7, TSizeBit},
		{"C3", AreaC, 0, 3, 0, TSizeCounter},
		{"T5", AreaT, 0, 5, 0, TSizeTimer},
	}
	for _, tc := range cases {
		it, _, err := ParseAddress(tc.addr, 1)
		if err != nil {
			t.Fatalf("ParseAddress(%q): %v", tc.addr, err)
		}
		if it.Area != tc.area || it.DBNumber != tc.db || it.ByteAddr != tc.byte || it.BitAddr != tc.bit || it.TSize != tc.ts {
			t.Fatalf("ParseAddress(%q) = %+v, want %+v", tc.addr, it, tc)
		}
	}

	// Verify odd-length data item padding + bit/byte length rules.
	d := EncodeDataItemsWithPadding([]DataItem{
		{RetCode: RetOK, TSize: DataTSizeByte, Data: []byte{0xAB}},
		{RetCode: RetOK, TSize: DataTSizeReal, Data: []byte{0x41, 0xC8, 0x00, 0x00}},
	}, []bool{false, false})
	dec, err := ParseDataItems(d, 2)
	if err != nil {
		t.Fatalf("ParseDataItems: %v", err)
	}
	if len(dec) != 2 || len(dec[0].Data) != 1 || dec[0].Data[0] != 0xAB || len(dec[1].Data) != 4 {
		t.Fatalf("unexpected decoded data items: %+v", dec)
	}

	// Verify 10-byte BCD clock roundtrip.
	now := time.Date(2026, 12, 20, 13, 45, 59, 230*1e6, time.Local)
	bcd := EncodeBCDTime10(now)
	got, err := DecodeBCDTime10(bcd)
	if err != nil {
		t.Fatalf("DecodeBCDTime10: %v", err)
	}
	if got.Year() != 2026 || got.Month() != 12 || got.Day() != 20 || got.Hour() != 13 || got.Minute() != 45 || got.Second() != 59 {
		t.Fatalf("BCD time mismatch: %v vs %v", got, now)
	}
}

func TestS7ConfigAutoGenerateAndEmptySlice(t *testing.T) {
	dir := t.TempDir()
	h := &testHost{cfgDir: dir}
	f := &factory{}
	inst, err := f.New(core.RoleServer, h)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	defer func() { _ = inst.Stop() }()
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected auto-generated %s: %v", cfgPath, err)
	}
	// Save explicit empty dataBlocks list and reload.
	emptyJSON := `{"version":1,"server":{"host":"127.0.0.1","port":102,"dataBlocks":[]}}`
	if err := os.WriteFile(cfgPath, []byte(emptyJSON), 0o644); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	fc, err := loadServerFileConfig(cfgPath)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(fc.Server.DataBlocks) != 0 {
		t.Fatalf("expected empty dataBlocks preserved, got %d", len(fc.Server.DataBlocks))
	}
}

func TestS7ServerClientEndToEnd(t *testing.T) {
	srvHost := &testHost{}
	cliHost := &testHost{}
	srv := NewServer(srvHost)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	host, port := splitHostPort(t, srv.ListenAddr())
	cli := NewClient(cliHost)
	ccfg := DefaultClientConfig()
	ccfg.Host = host
	ccfg.Port = port
	ccfg.PDULength = 240
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client start: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	if cli.Status().PDULength != 240 {
		t.Fatalf("expected negotiated PDU 240, got %d", cli.Status().PDULength)
	}

	// Read initialized DB1 values.
	res, err := cli.ReadVar("DB1.DBW2", 1, "WORD")
	if err != nil || !strings.Contains(fmt.Sprint(res["value"]), "4660") {
		t.Fatalf("ReadVar DB1.DBW2 = %v, err=%v", res, err)
	}
	resReal, err := cli.ReadVar("DB1.REAL4", 1, "REAL")
	if err != nil || !strings.HasPrefix(fmt.Sprint(resReal["value"]), "25.0") {
		t.Fatalf("ReadVar DB1.REAL4 = %v, err=%v", resReal, err)
	}

	// Write single bit without corrupting neighbors in DB1.DBB0 (0xA5).
	if _, err := cli.WriteVar("DB1.DBX0.1", "BOOL", "1"); err != nil {
		t.Fatalf("WriteVar bit: %v", err)
	}
	bRes, err := cli.ReadVar("DB1.DBB0", 1, "BYTE")
	if err != nil || !strings.Contains(fmt.Sprint(bRes["value"]), "0xA7") {
		t.Fatalf("expected DB1.DBB0=0xA7 after setting bit 1, got %v err=%v", bRes, err)
	}

	// Write REAL & read back.
	if _, err := cli.WriteVar("DB1.REAL4", "REAL", "37.5"); err != nil {
		t.Fatalf("WriteVar REAL: %v", err)
	}
	resReal, err = cli.ReadVar("DB1.REAL4", 1, "REAL")
	if err != nil || !strings.HasPrefix(fmt.Sprint(resReal["value"]), "37.5") {
		t.Fatalf("expected REAL=37.5, got %v err=%v", resReal, err)
	}

	// Read/write counter and timer.
	if _, err := cli.WriteVar("C0", "WORD", "99"); err != nil {
		t.Fatalf("WriteVar C0: %v", err)
	}
	cRes, err := cli.ReadVar("C0", 1, "WORD")
	if err != nil || !strings.Contains(fmt.Sprint(cRes["value"]), "99") {
		t.Fatalf("ReadVar C0 = %v err=%v", cRes, err)
	}

	// Non-existent DB returns proper error.
	if _, err := cli.ReadVar("DB99.DBW0", 1, "WORD"); err == nil {
		t.Fatalf("expected error reading DB99")
	}

	// SZL 0x0011, 0x001C, 0x0424 & unknown SZL 0x9999.
	if _, err := cli.ReadSZL(SZLModuleID, 0x0001); err != nil {
		t.Fatalf("ReadSZL 0x0011: %v", err)
	}
	if _, err := cli.ReadSZL(SZLComponentID, 0x0000); err != nil {
		t.Fatalf("ReadSZL 0x001C: %v", err)
	}
	if _, err := cli.ReadSZL(SZLCPUStatus, 0x0000); err != nil {
		t.Fatalf("ReadSZL 0x0424: %v", err)
	}
	if _, err := cli.ReadSZL(0x9999, 0x0000); err == nil {
		t.Fatalf("expected error for unknown SZL ID")
	}

	// Clock read/set.
	if _, err := cli.ReadClock(); err != nil {
		t.Fatalf("ReadClock: %v", err)
	}
	if _, err := cli.SetClock("2026-06-15 10:20:30"); err != nil {
		t.Fatalf("SetClock: %v", err)
	}

	// PLC Stop -> SZL 0x0424 shows STOP -> PI Start -> RUN.
	if _, err := cli.PLCStop(); err != nil {
		t.Fatalf("PLCStop: %v", err)
	}
	if srv.CPUState() != "STOP" {
		t.Fatalf("expected server CPU=STOP, got %s", srv.CPUState())
	}
	if _, err := cli.PLCStart(); err != nil {
		t.Fatalf("PLCStart: %v", err)
	}
	if srv.CPUState() != "RUN" {
		t.Fatalf("expected server CPU=RUN, got %s", srv.CPUState())
	}
}

func TestS7ProtocolHandshakeEnforcementAndReconnect(t *testing.T) {
	srv := NewServer(&testHost{})
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("start: %v", err)
	}
	addr := srv.ListenAddr()

	// Verify sending ReadVar before Setup Communication is rejected with 0x8404!
	rawConn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial raw: %v", err)
	}
	_, _ = rawConn.Write(BuildTPKT(EncodeCOTPCR(0, 1, MakeTSAP(1, 0, 0), MakeTSAP(1, 0, 2), 0x0A)))
	_, _, err = ReadTPKT(rawConn)
	if err != nil {
		t.Fatalf("read CC: %v", err)
	}
	it, _, _ := ParseAddress("DB1.DBW0", 1)
	badParams := append([]byte{FuncReadVar, 0x01}, EncodeS7AnyItem(it)...)
	_, _ = rawConn.Write(BuildTPKT(EncodeCOTPDT(EncodeS7PDU(ROSCTRJob, 1, 0, 0, badParams, nil), true)))
	_, cotpRaw, err := ReadTPKT(rawConn)
	if err != nil {
		t.Fatalf("read err ack: %v", err)
	}
	dt, _ := ParseCOTP(cotpRaw)
	epdu, err := ParseS7PDU(dt.Data)
	if err != nil {
		t.Fatalf("parse err ack: %v", err)
	}
	if uint16(epdu.Header.ErrClass)<<8|uint16(epdu.Header.ErrCode) != ErrCodeInvalidState {
		t.Fatalf("expected 0x8404 before SetupComm, got class=0x%02X code=0x%02X", epdu.Header.ErrClass, epdu.Header.ErrCode)
	}
	_ = rawConn.Close()

	// Verify client disconnect & auto-reconnect when server restarts.
	host, port := splitHostPort(t, addr)
	cli := NewClient(&testHost{})
	ccfg := DefaultClientConfig()
	ccfg.Host = host
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("cli start: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	_ = srv.Stop()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().State != "connected" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cli.Status().State == "connected" {
		t.Fatalf("expected disconnected/reconnecting after server stop")
	}

	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("restart server: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().State == "connected" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("expected client auto-reconnect, got state=%s err=%s", cli.Status().State, cli.Status().LastError)
}
