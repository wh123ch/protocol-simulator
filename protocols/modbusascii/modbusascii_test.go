package modbusascii

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
	"protosim/protocols/modbustcp"
)

type pipeEnd struct {
	r io.ReadCloser
	w io.WriteCloser
}

func (p *pipeEnd) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeEnd) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeEnd) Close() error {
	e1 := p.r.Close()
	e2 := p.w.Close()
	if e1 != nil {
		return e1
	}
	return e2
}

func newVirtualSerialPair() (io.ReadWriteCloser, io.ReadWriteCloser) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &pipeEnd{r: r1, w: w2}, &pipeEnd{r: r2, w: w1}
}

type capHost struct {
	mu     sync.Mutex
	logs   []core.FrameLog
	events []string
}

func (h *capHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *capHost) Emit(name string, _ any) {
	h.mu.Lock()
	h.events = append(h.events, name)
	h.mu.Unlock()
}
func (h *capHost) eventCount(name string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, ev := range h.events {
		if ev == name {
			n++
		}
	}
	return n
}
func (h *capHost) NotifyStopped(string) {}
func (h *capHost) ConfigDir() string    { return "" }
func (h *capHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

type dirCapHost struct {
	capHost
	dir string
}

func (h *dirCapHost) ConfigDir() string { return h.dir }

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	tx, rx := 0, 0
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", label, i, l.Direction, l.FC, l.Summary)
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

func TestLRCAndSpecVectorsAndMaxFrame(t *testing.T) {
	// Default serial format must be 9600 7E1 per V1.02 §2.5.2.
	scfg := DefaultServerConfig()
	if scfg.BaudRate != 9600 || scfg.DataBits != 7 || scfg.Parity != "E" || scfg.StopBits != "1" {
		t.Fatalf("unexpected default server serial config: %+v", scfg.SerialConfig)
	}
	if scfg.InterCharTimeoutMs != 1000 {
		t.Fatalf("unexpected default inter-char timeout: %d", scfg.InterCharTimeoutMs)
	}

	// Spec example: 01 03 00 00 00 02 -> sum=0x06, LRC=0xFA -> ":010300000002FA\r\n"
	raw, err := EncodeASCIIFrame(1, []byte{0x03, 0x00, 0x00, 0x00, 0x02})
	if err != nil {
		t.Fatal(err)
	}
	want := ":010300000002FA\r\n"
	if string(raw) != want {
		t.Fatalf("got %q, want %q", string(raw), want)
	}
	f, err := DecodeASCIIFrame(raw, true)
	if err != nil {
		t.Fatalf("DecodeASCIIFrame valid frame failed: %v", err)
	}
	if f.SlaveAddr != 1 || f.LRC != 0xFA || !f.LRCValid || f.HasLowercase {
		t.Fatalf("unexpected decoded frame: %+v", f)
	}

	// Appendix B Figure 29 example LRC=0x61 -> "61"
	vec2 := []byte{0x01, 0x03, 0x04, 0x00, 0x00, 0x00, 0x97}
	if got := LRC(vec2); got != 0x61 {
		t.Fatalf("LRC(vec2) = 0x%02X, want 0x61", got)
	}
	enc2, err := EncodeASCIIFrame(0x01, vec2[1:])
	if err != nil {
		t.Fatal(err)
	}
	if string(enc2) != ":0103040000009761\r\n" {
		t.Fatalf("got %q, want :0103040000009761\\r\\n", string(enc2))
	}

	// Lowercase RX: accepted when strictUppercase=false (with warning), rejected when true.
	lower := []byte(":010300000002fa\r\n")
	fl, err := DecodeASCIIFrame(lower, false)
	if err != nil || !fl.HasLowercase {
		t.Fatalf("lenient lowercase failed: f=%+v err=%v", fl, err)
	}
	if sum, fields, _ := DescribeASCIIFrame(lower, true); !strings.Contains(sum, "小写") || len(fields) == 0 {
		t.Fatalf("expected lowercase warning in DescribeASCIIFrame, got %q", sum)
	}
	if _, err := DecodeASCIIFrame(lower, true); err == nil {
		t.Fatal("expected strictUppercase=true to reject lowercase hex")
	}
	if got := DecodeErrFC(lower, true); got != "LOWERCASE" {
		t.Fatalf("got %s, want LOWERCASE", got)
	}

	// Exact 513-char max ADU frame: 1B slave + 253B PDU + 1B LRC = 255B -> 1 + 510 + 2 = 513 chars.
	maxPDU := make([]byte, modbustcp.MaxPDUSize)
	maxPDU[0] = 0x03
	maxFrame, err := EncodeASCIIFrame(1, maxPDU)
	if err != nil {
		t.Fatalf("EncodeASCIIFrame 253B PDU failed: %v", err)
	}
	if len(maxFrame) != MaxASCIIFrameLen {
		t.Fatalf("maxFrame len = %d, want %d", len(maxFrame), MaxASCIIFrameLen)
	}
	df, err := DecodeASCIIFrame(maxFrame, true)
	if err != nil || len(df.PDU) != modbustcp.MaxPDUSize {
		t.Fatalf("DecodeASCIIFrame 513-char max frame failed: len=%d err=%v", len(df.PDU), err)
	}

	// 254B PDU must be rejected (> 513 chars).
	if _, err := EncodeASCIIFrame(1, make([]byte, modbustcp.MaxPDUSize+1)); err == nil {
		t.Fatal("expected 254B PDU to exceed 513-char limit")
	}

	// CorruptASCIILRC must preserve ':' and CRLF and cause LRC failure.
	bad := CorruptASCIILRC(raw)
	if bad[0] != ':' || bad[len(bad)-2] != '\r' || bad[len(bad)-1] != '\n' {
		t.Fatalf("CorruptASCIILRC broke frame delimiters: %q", string(bad))
	}
	if bytes.Equal(bad, raw) {
		t.Fatalf("CorruptASCIILRC did not mutate frame")
	}
	if _, err := DecodeASCIIFrame(bad, false); err == nil {
		t.Fatal("expected corrupted LRC to fail decode")
	}
}

func TestStreamSplitChunksMidFrameColonResetAndMaxFrame(t *testing.T) {
	srvEnd, cliEnd := newVirtualSerialPair()
	defer func() { _ = srvEnd.Close(); _ = cliEnd.Close() }()

	sr := newASCIIStreamReader(srvEnd, 500*time.Millisecond)
	defer sr.close()

	stopCh := make(chan struct{})

	// 1. Mid-frame ':' reset + split chunks + back-to-back coalesced second frame
	maxPDU := make([]byte, modbustcp.MaxPDUSize)
	maxPDU[0] = 0x10
	maxFrame, err := EncodeASCIIFrame(2, maxPDU)
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		// Incomplete frame followed by ':' reset in split chunks
		_, _ = cliEnd.Write([]byte(":010300"))
		time.Sleep(15 * time.Millisecond)
		_, _ = cliEnd.Write([]byte(":01030000"))
		time.Sleep(15 * time.Millisecond)
		_, _ = cliEnd.Write([]byte("0002FA\r"))
		time.Sleep(15 * time.Millisecond)
		// Deliver final '\n' coalesced with the entire 513-char frame and a third frame
		var batch []byte
		batch = append(batch, '\n')
		batch = append(batch, maxFrame...)
		batch = append(batch, []byte(":0107F8\r\n")...)
		_, _ = cliEnd.Write(batch)
	}()

	f1, err := sr.readFrame(stopCh, 2*time.Second)
	if err != nil || string(f1) != ":010300000002FA\r\n" {
		t.Fatalf("frame1 got %q err=%v", string(f1), err)
	}
	f2, err := sr.readFrame(stopCh, 2*time.Second)
	if err != nil || !bytes.Equal(f2, maxFrame) || len(f2) != 513 {
		t.Fatalf("frame2 len=%d want=513 err=%v", len(f2), err)
	}
	f3, err := sr.readFrame(stopCh, 2*time.Second)
	if err != nil || string(f3) != ":0107F8\r\n" {
		t.Fatalf("frame3 got %q err=%v", string(f3), err)
	}

	// 2. Inter-character timeout on truncated frame
	sr.setInterCharTimeout(80 * time.Millisecond)
	go func() {
		_, _ = cliEnd.Write([]byte(":010300"))
	}()
	partial, err := sr.readFrame(stopCh, 500*time.Millisecond)
	if err != errInterCharTimeout || string(partial) != ":010300" {
		t.Fatalf("expected inter-char timeout with partial=:010300, got %q err=%v", string(partial), err)
	}
}

func TestDescribeASCIIFrameMalformedCases(t *testing.T) {
	cases := []struct {
		name   string
		raw    []byte
		wantFC string
	}{
		{"empty", nil, "SHORT"},
		{"bad_start", []byte("010300000002FA\r\n"), "BADSTART"},
		{"bad_end", []byte(":010300000002FA"), "BADEND"},
		{"odd_len", []byte(":01030\r\n"), "ODDLEN"},
		{"bad_hex", []byte(":0103ZZFA\r\n"), "BADHEX"},
		{"short", []byte(":0103\r\n"), "SHORT"},
		{"bad_lrc", []byte(":010300000002FF\r\n"), "LRCERR"},
		{"overlen", append(append([]byte{':'}, bytes.Repeat([]byte("A"), 512)...), []byte("\r\n")...), "OVERLEN"},
	}
	for _, tc := range cases {
		if gotFC := DecodeErrFC(tc.raw, false); gotFC != tc.wantFC {
			t.Errorf("%s: DecodeErrFC = %s, want %s", tc.name, gotFC, tc.wantFC)
		}
		sum, fields, isErr := DescribeASCIIFrame(tc.raw, true)
		if !isErr || sum == "" || len(fields) == 0 {
			t.Errorf("%s: expected error summary and non-empty fields, got sum=%q fields=%d isErr=%v", tc.name, sum, len(fields), isErr)
		}
		for i, f := range fields {
			if f.Name == "" {
				t.Errorf("%s: field[%d] has empty Name", tc.name, i)
			}
		}
	}
}

func TestModbusASCIIAllFCsBroadcastFaultsAndFields(t *testing.T) {
	srvEnd, cliEnd := newVirtualSerialPair()
	sh, ch := &capHost{}, &capHost{}

	store := modbustcp.NewDataStore()
	s1 := store.GetOrCreate(1)
	s1.SetCellDirect(modbustcp.TableHoldingRegs, 0, 1234)
	s1.SetCellDirect(modbustcp.TableHoldingRegs, 1, 5678)
	s1.SetCellDirect(modbustcp.TableHoldingRegs, 10, 2)
	s1.SetCellDirect(modbustcp.TableHoldingRegs, 11, 111)
	s1.SetCellDirect(modbustcp.TableHoldingRegs, 12, 222)
	s1.SetCellDirect(modbustcp.TableInputRegs, 0, 42)
	s1.SetCellDirect(modbustcp.TableDiscreteInputs, 0, 1)
	s1.SetCellDirect(modbustcp.TableCoils, 0, 1)
	s2 := store.Add(2)
	s2.SetCellDirect(modbustcp.TableHoldingRegs, 0, 99)

	srv := NewServer(sh, store)
	srv.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	cli := NewClient(ch)
	cli.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }

	scfg := DefaultServerConfig()
	scfg.PortName = "VCOM1"
	scfg.ExceptionStatus = 0x5A
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	ccfg := DefaultClientConfig()
	ccfg.PortName = "VCOM2"
	ccfg.TimeoutMs = 500
	ccfg.Retries = 0
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// All 12 common public FCs
	fcTests := []struct {
		name string
		req  RequestParams
	}{
		{"FC01_ReadCoils", RequestParams{SlaveAddr: 1, FC: 0x01, Address: 0, Quantity: 2}},
		{"FC02_ReadDI", RequestParams{SlaveAddr: 1, FC: 0x02, Address: 0, Quantity: 2}},
		{"FC03_ReadHR", RequestParams{SlaveAddr: 1, FC: 0x03, Address: 0, Quantity: 2}},
		{"FC04_ReadIR", RequestParams{SlaveAddr: 1, FC: 0x04, Address: 0, Quantity: 1}},
		{"FC05_WriteSingleCoil", RequestParams{SlaveAddr: 1, FC: 0x05, Address: 3, BoolValues: []bool{true}}},
		{"FC06_WriteSingleReg", RequestParams{SlaveAddr: 1, FC: 0x06, Address: 5, RegValues: []uint16{8888}}},
		{"FC0F_WriteMultiCoils", RequestParams{SlaveAddr: 1, FC: 0x0F, Address: 4, BoolValues: []bool{true, false, true}}},
		{"FC10_WriteMultiRegs", RequestParams{SlaveAddr: 1, FC: 0x10, Address: 6, RegValues: []uint16{10, 20}}},
		{"FC16_MaskWrite", RequestParams{SlaveAddr: 1, FC: 0x16, Address: 5, AndMask: 0x00FF, OrMask: 0x1200}},
		{"FC17_RWMultiRegs", RequestParams{SlaveAddr: 1, FC: 0x17, Address: 6, Quantity: 2, WriteAddress: 8, RegValues: []uint16{77, 88}}},
		{"FC18_ReadFIFO", RequestParams{SlaveAddr: 1, FC: 0x18, Address: 10}},
		{"FC2B_ReadDevID", RequestParams{SlaveAddr: 1, FC: 0x2B, ReadDevID: 1, ObjectID: 0}},
	}
	for _, tc := range fcTests {
		res, err := cli.SendRequest(tc.req)
		if err != nil {
			t.Fatalf("%s failed: %v", tc.name, err)
		}
		if rsp, _ := res["response"].(map[string]any); rsp["isException"] == true {
			t.Fatalf("%s unexpectedly returned exception: %+v", tc.name, rsp)
		}
		if tc.req.FC == 0x03 {
			regs := res["registers"].([]uint16)
			if len(regs) != 2 || regs[0] != 1234 || regs[1] != 5678 {
				t.Fatalf("FC03 unexpected regs: %v", regs)
			}
		}
		if tc.req.FC == 0x18 {
			regs := res["registers"].([]uint16)
			if len(regs) != 2 || regs[0] != 111 || regs[1] != 222 {
				t.Fatalf("FC18 unexpected FIFO regs: %v", regs)
			}
		}
	}

	// Verify server emits modbus-ascii:data on client writes
	beforeData := sh.eventCount("modbus-ascii:data")
	if _, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: 0x06, Address: 2, RegValues: []uint16{4321}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) && sh.eventCount("modbus-ascii:data") <= beforeData {
		time.Sleep(20 * time.Millisecond)
	}
	if sh.eventCount("modbus-ascii:data") <= beforeData {
		t.Fatal("expected modbus-ascii:data event after client write")
	}

	// Serial diagnostic FCs: 0x07, 0x08, 0x0B, 0x11
	excSt, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: FCReadExceptionStatus})
	if err != nil || excSt["exceptionStatus"] != uint8(0x5A) {
		t.Fatalf("FC07 failed: %+v err=%v", excSt, err)
	}
	diag, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: FCDiagnostics, SubFunc: DiagReturnQueryData, DiagData: 0xABCD})
	if err != nil || diag["data"] != uint16(0xABCD) {
		t.Fatalf("FC08 loopback failed: %+v err=%v", diag, err)
	}
	if _, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: FCGetCommEventCounter}); err != nil {
		t.Fatalf("FC0B failed: %v", err)
	}
	rep, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: FCReportServerID})
	if err != nil || !strings.Contains(rep["info"].(string), "Modbus-ASCII") {
		t.Fatalf("FC11 failed: %+v err=%v", rep, err)
	}

	// Broadcast 0: write updates ALL slaves silently (no reply); read is rejected on client.
	if _, err := cli.SendRequest(RequestParams{SlaveAddr: 0, FC: 0x03, Address: 0, Quantity: 1}); err == nil {
		t.Fatal("expected broadcast FC03 to be rejected")
	}
	if _, err := cli.SendRequest(RequestParams{SlaveAddr: 0, FC: 0x06, Address: 15, SingleReg: 5555}); err != nil {
		t.Fatalf("broadcast FC06 failed: %v", err)
	}
	time.Sleep(60 * time.Millisecond)
	if s1.GetCellDirect(modbustcp.TableHoldingRegs, 15) != 5555 || s2.GetCellDirect(modbustcp.TableHoldingRegs, 15) != 5555 {
		t.Fatalf("broadcast FC06 did not update both slaves")
	}
	if srv.Stats().BroadcastCount < 1 || srv.Stats().SlaveNoResponse < 1 {
		t.Fatalf("expected broadcast stats incremented, got %+v", srv.Stats())
	}

	// Malformed frames sent via ascii_text must be logged by server with non-empty Fields
	for _, bad := range []string{"010300000002FA\r\n", ":01030\r\n", ":0103ZZFA\r\n", ":010300000002FF\r\n"} {
		if _, err := cli.SendRaw(1, bad, false, "ascii_text"); err != nil {
			t.Fatalf("SendRaw(%q) failed: %v", bad, err)
		}
	}
	time.Sleep(60 * time.Millisecond)
	var sawBadStart, sawOdd, sawBadHex, sawLrc bool
	for _, l := range sh.snapshot() {
		switch l.FC {
		case "BADSTART":
			sawBadStart = true
		case "ODDLEN":
			sawOdd = true
		case "BADHEX":
			sawBadHex = true
		case "LRCERR":
			sawLrc = true
		}
	}
	if !sawBadStart || !sawOdd || !sawBadHex || !sawLrc {
		t.Fatalf("missing malformed server logs: badStart=%v odd=%v badHex=%v lrc=%v", sawBadStart, sawOdd, sawBadHex, sawLrc)
	}
	if srv.Stats().LRCErrCount < 1 {
		t.Fatalf("expected LRCErrCount >= 1, got %+v", srv.Stats())
	}

	// Fault injection: error_code, corrupt_checksum (LRC), drop, truncate, delay
	// 1) error_code
	gov := srv.GetConfig().Governance
	gov.FaultRules = []core.FaultRule{
		{ID: "e1", Enabled: true, Op: "0x03", Target: "1", Action: core.FaultErrorCode, ErrorCode: "0x06"},
	}
	srv.ApplyGovernance(gov)
	fres, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: 0x03, Address: 0, Quantity: 1})
	if err != nil {
		t.Fatalf("fault error_code failed: %v", err)
	}
	if frsp, _ := fres["response"].(map[string]any); frsp["isException"] != true || frsp["exceptionCode"] != byte(0x06) {
		t.Fatalf("expected exception 0x06, got %+v", frsp)
	}

	// 2) corrupt_checksum (LRC)
	gov.FaultRules = []core.FaultRule{
		{ID: "c1", Enabled: true, Op: "0x03", Target: "1", Action: core.FaultCorruptChecksum},
	}
	srv.ApplyGovernance(gov)
	if _, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: 0x03, Address: 0, Quantity: 1}); err == nil || !strings.Contains(err.Error(), "LRC") {
		t.Fatalf("expected LRC error from corrupt_checksum fault, got %v", err)
	}

	// 3) drop
	gov.FaultRules = []core.FaultRule{
		{ID: "d1", Enabled: true, Op: "0x03", Target: "1", Action: core.FaultDrop},
	}
	srv.ApplyGovernance(gov)
	nrBefore := srv.Stats().SlaveNoResponse
	if _, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: 0x03, Address: 0, Quantity: 1}); err == nil {
		t.Fatal("expected timeout under drop fault")
	}
	if srv.Stats().SlaveNoResponse <= nrBefore {
		t.Fatal("expected SlaveNoResponse incremented on drop fault")
	}

	// 4) truncate
	gov.FaultRules = []core.FaultRule{
		{ID: "t1", Enabled: true, Op: "0x03", Target: "1", Action: core.FaultTruncate},
	}
	srv.ApplyGovernance(gov)
	if _, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: 0x03, Address: 0, Quantity: 1}); err == nil {
		t.Fatal("expected error under truncate fault")
	}

	// Clear faults and verify waveform SimRule updates data store and emits modbus-ascii:data
	gov.FaultRules = nil
	gov.SimRules = []core.SimRule{
		{ID: "sim1", Enabled: true, Target: "1:input_registers:20", Mode: "ramp", Min: 10, Max: 20, Step: 2, IntervalMs: 200},
	}
	srv.ApplyGovernance(gov)
	simBefore := sh.eventCount("modbus-ascii:data")
	simDeadline := time.Now().Add(1200 * time.Millisecond)
	for time.Now().Before(simDeadline) && (s1.GetCellDirect(modbustcp.TableInputRegs, 20) == 0 || sh.eventCount("modbus-ascii:data") <= simBefore) {
		time.Sleep(25 * time.Millisecond)
	}
	if s1.GetCellDirect(modbustcp.TableInputRegs, 20) == 0 {
		t.Fatal("expected SimRule to update slave 1 input_registers:20")
	}

	// Verify FC08 BusMessageCount > 0
	cntRes, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: FCDiagnostics, SubFunc: DiagBusMessageCount})
	if err != nil || cntRes["data"].(uint16) == 0 {
		t.Fatalf("FC08 BusMessageCount failed: %+v err=%v", cntRes, err)
	}

	// Audit EVERY TX/RX frame on BOTH server and client has non-empty Fields with non-empty Name.
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())

	// Prompt Stop() check (< 2s)
	t0 := time.Now()
	_ = cli.Stop()
	_ = srv.Stop()
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("Stop() took too long: %v", d)
	}
}

func TestConfigPersistenceAndValidation(t *testing.T) {
	dir := t.TempDir()
	f := &factory{}
	inst, err := f.New(core.RoleServer, &dirCapHost{dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	si := inst.(*serverInstance)
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected %s created automatically: %v", cfgPath, err)
	}
	if _, err := si.Invoke("add_slave", json.RawMessage(`{"unitId":0}`)); err == nil {
		t.Fatal("expected add_slave(0) rejected")
	}
	if _, err := si.Invoke("add_slave", json.RawMessage(`{"unitId":248}`)); err == nil {
		t.Fatal("expected add_slave(248) rejected")
	}
	if _, err := si.Invoke("add_slave", json.RawMessage(`{"unitId":7}`)); err != nil {
		t.Fatalf("add_slave(7) failed: %v", err)
	}
	inst2, err := f.New(core.RoleServer, &dirCapHost{dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	si2 := inst2.(*serverInstance)
	if _, ok := si2.store.Get(7); !ok {
		t.Fatal("expected slave 7 restored from modbus-ascii-server.json")
	}
	if info := f.Info(); info.ID != "modbus-ascii" || info.DefaultPort != 0 {
		t.Fatalf("unexpected factory info: %+v", info)
	}
}
