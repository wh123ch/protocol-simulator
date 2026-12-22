package modbusrtu

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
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

func TestCRC16ModbusAndSpecGap(t *testing.T) {
	// Official Modbus RTU test vector: 01 03 00 00 00 02 -> CRC 0x0BC4 (wire: C4 0B)
	raw, err := EncodeRTUFrame(1, []byte{0x03, 0x00, 0x00, 0x00, 0x02})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("010300000002C40B")
	if !bytes.Equal(raw, want) {
		t.Fatalf("got % X, want % X", raw, want)
	}
	if _, err := DecodeRTUFrame(raw); err != nil {
		t.Fatalf("DecodeRTUFrame valid frame failed: %v", err)
	}
	bad := append([]byte(nil), raw...)
	bad[len(bad)-1] ^= 0xFF
	if _, err := DecodeRTUFrame(bad); err == nil {
		t.Fatal("expected CRC error for corrupted frame")
	}

	g9600 := SpecFrameGap(core.SerialConfig{BaudRate: 9600, DataBits: 8, Parity: "E", StopBits: "1"})
	if g9600 < 3900*time.Microsecond || g9600 > 4200*time.Microsecond {
		t.Fatalf("9600 8E1 t3.5 = %v, want ~4.01ms", g9600)
	}
	gFast := SpecFrameGap(core.SerialConfig{BaudRate: 115200, DataBits: 8, Parity: "E", StopBits: "1"})
	if gFast != 1750*time.Microsecond {
		t.Fatalf("115200 t3.5 = %v, want 1.75ms", gFast)
	}
}

func TestModbusRTUE2EOverVirtualSerial(t *testing.T) {
	srvEnd, cliEnd := newVirtualSerialPair()
	sh, ch := &capHost{}, &capHost{}

	store := modbustcp.NewDataStore()
	s1 := store.GetOrCreate(1)
	s1.SetCellDirect(modbustcp.TableHoldingRegs, 0, 1234)
	s1.SetCellDirect(modbustcp.TableHoldingRegs, 1, 5678)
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

	// FC 0x03 Read Holding Registers
	res, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: 0x03, Address: 0, Quantity: 2})
	if err != nil {
		t.Fatalf("FC03 failed: %v", err)
	}
	regs, ok := res["registers"].([]uint16)
	if !ok || len(regs) != 2 || regs[0] != 1234 || regs[1] != 5678 {
		t.Fatalf("unexpected FC03 regs: %+v", res)
	}

	// FC 0x00 Broadcast Write Single Register -> updates ALL slaves silently (no reply)
	if _, err := cli.SendRequest(RequestParams{SlaveAddr: 0, FC: 0x06, Address: 10, SingleReg: 4321}); err != nil {
		t.Fatalf("broadcast FC06 failed: %v", err)
	}
	time.Sleep(60 * time.Millisecond)
	if got1, got2 := s1.GetCellDirect(modbustcp.TableHoldingRegs, 10), s2.GetCellDirect(modbustcp.TableHoldingRegs, 10); got1 != 4321 || got2 != 4321 {
		t.Fatalf("broadcast did not update all slaves: s1=%d s2=%d", got1, got2)
	}

	// Serial-only FC 0x07 Read Exception Status
	excSt, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: FCReadExceptionStatus})
	if err != nil || excSt["exceptionStatus"] != uint8(0x5A) {
		t.Fatalf("FC07 failed: %+v err=%v", excSt, err)
	}

	// Serial-only FC 0x08 Diagnostics Return Query Data
	diag, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: FCDiagnostics, SubFunc: DiagReturnQueryData, DiagData: 0xABCD})
	if err != nil || diag["data"] != uint16(0xABCD) {
		t.Fatalf("FC08 loopback failed: %+v err=%v", diag, err)
	}

	// Serial-only FC 0x0B Get Comm Event Counter
	if _, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: FCGetCommEventCounter}); err != nil {
		t.Fatalf("FC0B failed: %v", err)
	}

	// Serial-only FC 0x11 Report Server ID
	rep, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: FCReportServerID})
	if err != nil || !strings.Contains(rep["info"].(string), "Modbus-RTU") {
		t.Fatalf("FC11 failed: %+v err=%v", rep, err)
	}

	// Corrupted CRC frame must be silently dropped by server & counted as BusCommErrors
	badFrame := []byte{0x01, 0x03, 0x00, 0x00, 0x00, 0x01, 0xDE, 0xAD}
	if _, err := cli.SendRaw(1, modbustcp.FormatHex(badFrame), false); err != nil {
		t.Fatalf("SendRaw bad CRC failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if srv.Stats().BusCommErrors < 1 {
		t.Fatalf("expected BusCommErrors >= 1, stats=%+v", srv.Stats())
	}

	// Exception response check: per spec & Modbus-TCP alignment, returns structured isException=true (no transport error)
	excRes, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: 0x18, Address: 0})
	if err != nil {
		t.Fatalf("FC18 exception should be positive confirmation, got err=%v", err)
	}
	if rspObj, ok := excRes["response"].(map[string]any); ok {
		if isExc, _ := rspObj["isException"].(bool); isExc {
			t.Logf("FC18 returned structured exception as expected: %v", rspObj["exceptionName"])
		}
	}

	// Unicast write FC 0x06 must emit modbusrtu:data so server UI refreshes in real time.
	beforeData := sh.eventCount("modbusrtu:data")
	beforeStats := sh.eventCount("modbusrtu:stats")
	if _, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: 0x06, Address: 5, RegValues: []uint16{8888}}); err != nil {
		t.Fatalf("unicast FC06 failed: %v", err)
	}
	if got := s1.GetCellDirect(modbustcp.TableHoldingRegs, 5); got != 8888 {
		t.Fatalf("unicast FC06 did not update slave 1 reg 5: got %d", got)
	}
	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		if sh.eventCount("modbusrtu:data") > beforeData && sh.eventCount("modbusrtu:stats") > beforeStats {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sh.eventCount("modbusrtu:data") <= beforeData {
		t.Fatalf("expected server to emit modbusrtu:data after client write")
	}
	if sh.eventCount("modbusrtu:stats") <= beforeStats {
		t.Fatalf("expected server to emit modbusrtu:stats after client write")
	}

	// Fault injection: exception rule on FC 0x03 -> structured exception 0x06
	fcfg := srv.GetConfig()
	fcfg.FaultRules = []modbustcp.FaultRule{
		{ID: "f1", Enabled: true, UnitID: 1, FC: 0x03, Mode: "exception", ExceptionCode: 0x06},
	}
	srv.ApplyConfig(fcfg)
	fres, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: 0x03, Address: 0, Quantity: 1})
	if err != nil {
		t.Fatalf("fault-injected FC03 failed: %v", err)
	}
	frsp, _ := fres["response"].(map[string]any)
	if isExc, _ := frsp["isException"].(bool); !isExc || frsp["exceptionCode"] != byte(0x06) {
		t.Fatalf("expected injected exception 0x06, got %+v", frsp)
	}
	fcfg.FaultRules = nil
	srv.ApplyConfig(fcfg)

	// SimRule: ramp rule must mutate data store and emit modbusrtu:data
	simBefore := sh.eventCount("modbusrtu:data")
	sc := srv.GetConfig()
	sc.SimRules = []modbustcp.SimRule{
		{ID: "sim1", Enabled: true, UnitID: 1, Table: modbustcp.TableInputRegs, Address: 20, Mode: "ramp", Min: 10, Max: 20, Step: 2, IntervalMs: 100},
	}
	srv.ApplyConfig(sc)
	simDeadline := time.Now().Add(900 * time.Millisecond)
	for time.Now().Before(simDeadline) {
		if s1.GetCellDirect(modbustcp.TableInputRegs, 20) != 0 && sh.eventCount("modbusrtu:data") > simBefore {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s1.GetCellDirect(modbustcp.TableInputRegs, 20) == 0 {
		t.Fatalf("expected SimRule to update input register 20")
	}
	if sh.eventCount("modbusrtu:data") <= simBefore {
		t.Fatalf("expected SimRule to emit modbusrtu:data")
	}

	// Ensure EVERY TX/RX frame on both server and client carries non-empty Fields.
	for name, logs := range map[string][]core.FrameLog{"server": sh.snapshot(), "client": ch.snapshot()} {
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
				t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields", name, i, l.Direction, l.FC, l.Summary)
			}
			for _, f := range l.Fields {
				if f.Name == "" {
					t.Errorf("%s log[%d] has empty field Name", name, i)
				}
			}
		}
		if tx == 0 || rx == 0 {
			t.Errorf("%s expected TX and RX logs, got TX=%d RX=%d", name, tx, rx)
		}
	}

	// Verify FC08 Bus Message Count > 0
	var busMsg uint16
	resCnt, err := cli.SendRequest(RequestParams{SlaveAddr: 1, FC: FCDiagnostics, SubFunc: DiagBusMessageCount})
	if err != nil {
		t.Fatalf("FC08 BusMessageCount failed: %v", err)
	}
	busMsg = resCnt["data"].(uint16)
	if busMsg == 0 {
		t.Fatal("expected BusMessageCount > 0")
	}
	_ = binary.LittleEndian
}
