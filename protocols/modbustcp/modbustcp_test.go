package modbustcp

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	cfgDir string
}

func (h *testHost) Emit(event string, payload any) {}
func (h *testHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}
func (h *testHost) NotifyStopped(reason string) {}
func (h *testHost) ConfigDir() string           { return h.cfgDir }

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := ParseHexString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func assertBytesEqual(t *testing.T, name string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Fatalf("%s mismatch:\n got: %s\nwant: %s", name, FormatHex(got), FormatHex(want))
	}
}

func TestOfficialSpecExamples(t *testing.T) {
	s := NewSlaveData(1)

	// AP §6.1: Read Coils 20-38 (PDU addr 0x0013, qty 0x0013) -> CD 6B 05
	// 27..20 = 0xCD (1100 1101), 35..28 = 0x6B (0110 1011), 38..36 = 0x05 (0000 0101)
	coils := UnpackBits([]byte{0xCD, 0x6B, 0x05}, 19)
	if !s.WriteMultiCoils(0x0013, coils) {
		t.Fatal("WriteMultiCoils failed")
	}
	rsp, mbErr := HandlePDU(mustHex(t, "01 00 13 00 13"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC01 unexpected error: %v", mbErr)
	}
	assertBytesEqual(t, "FC01", rsp, mustHex(t, "01 03 CD 6B 05"))

	// AP §6.2: Read Discrete Inputs 197-218 (PDU addr 0x00C4, qty 0x0016) -> AC DB 35
	dis := UnpackBits([]byte{0xAC, 0xDB, 0x35}, 22)
	for i, b := range dis {
		var v uint16
		if b {
			v = 1
		}
		s.SetCellDirect(TableDiscreteInputs, uint16(0x00C4+i), v)
	}
	rsp, mbErr = HandlePDU(mustHex(t, "02 00 C4 00 16"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC02 unexpected error: %v", mbErr)
	}
	assertBytesEqual(t, "FC02", rsp, mustHex(t, "02 03 AC DB 35"))

	// AP §6.3: Read Holding Registers 108-110 (PDU addr 0x006B, qty 3) -> 02 2B 00 00 00 64
	s.WriteMultiRegs(0x006B, []uint16{0x022B, 0x0000, 0x0064})
	rsp, mbErr = HandlePDU(mustHex(t, "03 00 6B 00 03"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC03 unexpected error: %v", mbErr)
	}
	assertBytesEqual(t, "FC03", rsp, mustHex(t, "03 06 02 2B 00 00 00 64"))

	// AP §6.4: Read Input Register 9 (PDU addr 0x0008, qty 1) -> 00 0A
	s.SetCellDirect(TableInputRegs, 0x0008, 0x000A)
	rsp, mbErr = HandlePDU(mustHex(t, "04 00 08 00 01"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC04 unexpected error: %v", mbErr)
	}
	assertBytesEqual(t, "FC04", rsp, mustHex(t, "04 02 00 0A"))

	// AP §6.5: Write Single Coil 173 ON (addr 0x00AC, value 0xFF00)
	rsp, mbErr = HandlePDU(mustHex(t, "05 00 AC FF 00"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC05 unexpected error: %v", mbErr)
	}
	assertBytesEqual(t, "FC05", rsp, mustHex(t, "05 00 AC FF 00"))
	// Illegal value must return Exc 03.
	_, mbErr = HandlePDU(mustHex(t, "05 00 AC 00 01"), s, nil)
	if mbErr == nil || mbErr.Code != ExcIllegalDataValue {
		t.Fatalf("FC05 illegal value expected 03, got %v", mbErr)
	}

	// AP §6.6: Write Single Register 2 = 0x0003 (addr 0x0001)
	rsp, mbErr = HandlePDU(mustHex(t, "06 00 01 00 03"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC06 unexpected error: %v", mbErr)
	}
	assertBytesEqual(t, "FC06", rsp, mustHex(t, "06 00 01 00 03"))

	// AP §6.11: Write Multiple Coils addr 0x0013 qty 10 bytes CD 01
	rsp, mbErr = HandlePDU(mustHex(t, "0F 00 13 00 0A 02 CD 01"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC0F unexpected error: %v", mbErr)
	}
	assertBytesEqual(t, "FC0F", rsp, mustHex(t, "0F 00 13 00 0A"))

	// AP §6.12: Write Multiple Registers addr 0x0001 qty 2 vals 000A 0102
	rsp, mbErr = HandlePDU(mustHex(t, "10 00 01 00 02 04 00 0A 01 02"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC10 unexpected error: %v", mbErr)
	}
	assertBytesEqual(t, "FC10", rsp, mustHex(t, "10 00 01 00 02"))

	// AP §6.16: Mask Write Register addr 4: cur=0x0012, AND=0x00F2, OR=0x0025 -> 0x0017
	s.WriteSingleReg(4, 0x0012)
	rsp, mbErr = HandlePDU(mustHex(t, "16 00 04 00 F2 00 25"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC16 unexpected error: %v", mbErr)
	}
	assertBytesEqual(t, "FC16", rsp, mustHex(t, "16 00 04 00 F2 00 25"))
	if got := s.GetCellDirect(TableHoldingRegs, 4); got != 0x0017 {
		t.Fatalf("FC16 result expected 0x0017, got 0x%04X", got)
	}

	// AP §6.17: Read/Write Multiple Registers (write BEFORE read!)
	s.WriteMultiRegs(0x0020, []uint16{1, 2, 3})
	rsp, mbErr = HandlePDU(mustHex(t, "17 00 20 00 03 00 21 00 02 04 00 AA 00 BB"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC17 unexpected error: %v", mbErr)
	}
	assertBytesEqual(t, "FC17", rsp, mustHex(t, "17 06 00 01 00 AA 00 BB"))

	// AP §6.18: Read FIFO Queue ptr=0x04DE, count=2, vals=0x01B8, 0x1284
	s.WriteMultiRegs(0x04DE, []uint16{2, 0x01B8, 0x1284})
	rsp, mbErr = HandlePDU(mustHex(t, "18 04 DE"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC18 unexpected error: %v", mbErr)
	}
	assertBytesEqual(t, "FC18", rsp, mustHex(t, "18 00 06 00 02 01 B8 12 84"))
	// FIFO count > 31 must return Exc 03.
	s.WriteSingleReg(0x0500, 32)
	_, mbErr = HandlePDU(mustHex(t, "18 05 00"), s, nil)
	if mbErr == nil || mbErr.Code != ExcIllegalDataValue {
		t.Fatalf("FC18 count>31 expected 03, got %v", mbErr)
	}
}

func TestReadDeviceIDAndSegmentation(t *testing.T) {
	s := NewSlaveData(1)
	// Basic stream access
	rsp, mbErr := HandlePDU(mustHex(t, "2B 0E 01 00"), s, nil)
	if mbErr != nil {
		t.Fatalf("FC2B basic failed: %v", mbErr)
	}
	parsed, err := ParseResponse(mustHex(t, "2B 0E 01 00"), rsp)
	if err != nil {
		t.Fatalf("ParseResponse FC2B failed: %v", err)
	}
	if len(parsed.DeviceObjects) != 3 || parsed.MoreFollows {
		t.Fatalf("unexpected basic dev ID response: %+v", parsed)
	}
	// Ensure moreFollows/nextObjectId/conformityLevel are always present in JSON even when zero/false.
	devJSON, _ := json.Marshal(parsed)
	var devFields map[string]json.RawMessage
	if err := json.Unmarshal(devJSON, &devFields); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"conformityLevel", "moreFollows", "nextObjectId"} {
		if _, ok := devFields[k]; !ok {
			t.Fatalf("expected JSON field %q to always be present in %s", k, string(devJSON))
		}
	}

	// Individual access missing object -> Exc 02
	_, mbErr = HandlePDU(mustHex(t, "2B 0E 04 77"), s, nil)
	if mbErr == nil || mbErr.Code != ExcIllegalDataAddress {
		t.Fatalf("expected Exc 02 for missing individual object, got %v", mbErr)
	}

	// Stream access missing object -> restart at object 0
	rsp, mbErr = HandlePDU(mustHex(t, "2B 0E 01 77"), s, nil)
	if mbErr != nil {
		t.Fatalf("stream restart failed: %v", mbErr)
	}
	parsed, _ = ParseResponse(mustHex(t, "2B 0E 01 77"), rsp)
	if len(parsed.DeviceObjects) == 0 || parsed.DeviceObjects[0].ID != 0x00 {
		t.Fatalf("expected stream restart at object 0, got %+v", parsed.DeviceObjects)
	}

	// Segmentation when total objects exceed 253 bytes:
	// header (7) + obj0 (2+125) = 134 <= 253; adding obj1 (2+125) would be 261 > 253.
	s.SetDeviceID(DeviceIDConfig{
		Objects: []DeviceObject{
			{ID: 0x00, Value: strings.Repeat("A", 125)},
			{ID: 0x01, Value: strings.Repeat("B", 125)},
			{ID: 0x02, Value: "V1.0"},
		},
	})
	rsp1, mbErr := HandlePDU(mustHex(t, "2B 0E 01 00"), s, nil)
	if mbErr != nil {
		t.Fatalf("seg1 failed: %v", mbErr)
	}
	p1, err := ParseResponse(mustHex(t, "2B 0E 01 00"), rsp1)
	if err != nil || !p1.MoreFollows || p1.NextObjectID != 0x01 {
		t.Fatalf("expected MoreFollows=true NextObjectID=1, got %+v err=%v", p1, err)
	}
	rsp2, mbErr := HandlePDU([]byte{0x2B, 0x0E, 0x01, p1.NextObjectID}, s, nil)
	if mbErr != nil {
		t.Fatalf("seg2 failed: %v", mbErr)
	}
	p2, err := ParseResponse([]byte{0x2B, 0x0E, 0x01, p1.NextObjectID}, rsp2)
	if err != nil || p2.MoreFollows || len(p2.DeviceObjects) != 2 {
		t.Fatalf("expected final segment with 2 objects, got %+v err=%v", p2, err)
	}
}

func TestValidationOrderAndOverflow(t *testing.T) {
	s := NewSlaveData(1)
	if err := s.SetRange(TableHoldingRegs, 10, 19); err != nil {
		t.Fatal(err)
	}

	// Serial-only FC 0x07 -> Exc 01
	_, mbErr := HandlePDU([]byte{0x07}, s, nil)
	if mbErr == nil || mbErr.Code != ExcIllegalFunction {
		t.Fatalf("FC07 expected 01, got %v", mbErr)
	}

	// Disabled FC 0x03 -> Exc 01
	_, mbErr = HandlePDU(mustHex(t, "03 00 0A 00 01"), s, map[byte]bool{FCReadHoldingRegisters: true})
	if mbErr == nil || mbErr.Code != ExcIllegalFunction {
		t.Fatalf("disabled FC03 expected 01, got %v", mbErr)
	}

	// Invalid quantity (126) AND invalid address (0) -> Exc 03 MUST come before Exc 02 (AP §4.5)!
	_, mbErr = HandlePDU(mustHex(t, "03 00 00 00 7E"), s, nil)
	if mbErr == nil || mbErr.Code != ExcIllegalDataValue {
		t.Fatalf("invalid qty+addr expected Exc 03, got %v", mbErr)
	}

	// Valid quantity but out of configured range -> Exc 02
	_, mbErr = HandlePDU(mustHex(t, "03 00 12 00 03"), s, nil) // 18, 19, 20 -> 20 outside [10..19]
	if mbErr == nil || mbErr.Code != ExcIllegalDataAddress {
		t.Fatalf("out of range expected Exc 02, got %v", mbErr)
	}

	// uint16 overflow check: start=65535, qty=2 -> Exc 02
	s.SetRange(TableHoldingRegs, 0, 65535)
	_, mbErr = HandlePDU(mustHex(t, "03 FF FF 00 02"), s, nil)
	if mbErr == nil || mbErr.Code != ExcIllegalDataAddress {
		t.Fatalf("uint16 wraparound expected Exc 02, got %v", mbErr)
	}
}

func TestMBAPFragmentationAndCoalescing(t *testing.T) {
	// Official TCP Guide §4.4.1.2 example
	raw1, err := EncodeADU(0x1501, 0xFF, mustHex(t, "03 00 04 00 01"))
	if err != nil {
		t.Fatal(err)
	}
	assertBytesEqual(t, "TCP Guide §4.4.1.2", raw1, mustHex(t, "15 01 00 00 00 06 FF 03 00 04 00 01"))

	raw2, _ := EncodeADU(0x0002, 0x01, mustHex(t, "06 00 01 12 34"))
	// Feed both concatenated through a 1-byte-at-a-time reader.
	stream := append(append([]byte(nil), raw1...), raw2...)
	r := &oneByteReader{data: stream}

	a1, got1, err := ReadADU(r)
	if err != nil || a1.TransactionID != 0x1501 || a1.UnitID != 0xFF {
		t.Fatalf("ReadADU 1 failed: %+v err=%v", a1, err)
	}
	assertBytesEqual(t, "raw1", got1, raw1)

	a2, got2, err := ReadADU(r)
	if err != nil || a2.TransactionID != 0x0002 || a2.UnitID != 0x01 {
		t.Fatalf("ReadADU 2 failed: %+v err=%v", a2, err)
	}
	assertBytesEqual(t, "raw2", got2, raw2)

	// Invalid MBAP length returns ErrInvalidMBAPLength.
	_, _, err = ReadADU(bytes.NewReader(mustHex(t, "00 01 00 00 00 01 01")))
	if !errors.Is(err, ErrInvalidMBAPLength) {
		t.Fatalf("expected ErrInvalidMBAPLength, got %v", err)
	}

	// Non-zero ProtocolID drains body and returns ErrUnexpectedProtocolID.
	badProto := mustHex(t, "00 09 00 07 00 06 01 03 00 00 00 01")
	adu, _, err := ReadADU(bytes.NewReader(append(badProto, raw1...)))
	if !errors.Is(err, ErrUnexpectedProtocolID) || adu.TransactionID != 9 {
		t.Fatalf("expected ErrUnexpectedProtocolID tid=9, got %v adu=%+v", err, adu)
	}
}

type oneByteReader struct {
	data []byte
	pos  int
}

func (o *oneByteReader) Read(p []byte) (int, error) {
	if o.pos >= len(o.data) {
		return 0, errors.New("eof")
	}
	p[0] = o.data[o.pos]
	o.pos++
	return 1, nil
}

func startTestServer(t *testing.T, cfg ServerConfig) (*Server, *DataStore, int) {
	t.Helper()
	cfg.Host = "127.0.0.1"
	cfg.Port = 0
	// Wait: ServerConfig.normalize() sets Port=502 if Port<=0, so pick an ephemeral port explicitly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	port, _ := strconv.Atoi(portStr)
	cfg.Port = port

	store := NewDataStore()
	srv := NewServer(&testHost{}, store)
	if err := srv.Start(cfg); err != nil {
		t.Fatalf("server start failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Stop() })
	return srv, store, port
}

func TestEndToEndServerClient(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.AnyUnitID = true
	srv, store, port := startTestServer(t, cfg)

	cCfg := DefaultClientConfig()
	cCfg.Host = "127.0.0.1"
	cCfg.Port = port
	cCfg.DefaultUnitID = 0xFF
	cCfg.ResponseTimeoutMs = 1000
	cCfg.Retries = 1
	cCfg.MaxInFlight = 8

	cli := NewClient(&testHost{})
	if err := cli.Start(cCfg); err != nil {
		t.Fatalf("client start failed: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// FC03 read demo seeded holding registers (Unit 0xFF falls back to slave 1).
	res, err := cli.SendRequest(RequestParams{FC: FCReadHoldingRegisters, Address: 0, Quantity: 3})
	if err != nil {
		t.Fatalf("FC03 failed: %v", err)
	}
	if res.Response.IsException || len(res.Response.Registers) != 3 || res.Response.Registers[0] != 250 {
		t.Fatalf("unexpected FC03 result: %+v", res.Response)
	}

	// FC06 write + FC03 read back.
	_, err = cli.SendRequest(RequestParams{FC: FCWriteSingleRegister, Address: 100, RegValues: []uint16{0x4567}})
	if err != nil {
		t.Fatalf("FC06 failed: %v", err)
	}
	res, err = cli.SendRequest(RequestParams{FC: FCReadHoldingRegisters, Address: 100, Quantity: 1})
	if err != nil || res.Response.Registers[0] != 0x4567 {
		t.Fatalf("readback mismatch: %+v err=%v", res, err)
	}

	// FC10 write multiple registers + FC17 read/write.
	_, err = cli.SendRequest(RequestParams{FC: FCWriteMultipleRegisters, Address: 50, RegValues: []uint16{11, 22, 33}})
	if err != nil {
		t.Fatalf("FC10 failed: %v", err)
	}
	res, err = cli.SendRequest(RequestParams{FC: FCReadWriteMultipleRegisters, Address: 50, Quantity: 3, WriteAddress: 51, RegValues: []uint16{99}})
	if err != nil || res.Response.Registers[1] != 99 || res.Response.Registers[0] != 11 {
		t.Fatalf("FC17 mismatch: %+v err=%v", res, err)
	}

	// FC05 & FC0F & FC01
	_, err = cli.SendRequest(RequestParams{FC: FCWriteSingleCoil, Address: 30, BoolValues: []bool{true}})
	if err != nil {
		t.Fatalf("FC05 failed: %v", err)
	}
	_, err = cli.SendRequest(RequestParams{FC: FCWriteMultipleCoils, Address: 31, BoolValues: []bool{false, true, true}})
	if err != nil {
		t.Fatalf("FC0F failed: %v", err)
	}
	res, err = cli.SendRequest(RequestParams{FC: FCReadCoils, Address: 30, Quantity: 4})
	if err != nil || !res.Response.Bits[0] || res.Response.Bits[1] || !res.Response.Bits[2] || !res.Response.Bits[3] {
		t.Fatalf("FC01 mismatch: %+v err=%v", res, err)
	}

	// FC18 Read FIFO Queue (seeded at address 10: count=3, vals=100,200,300)
	res, err = cli.SendRequest(RequestParams{FC: FCReadFIFOQueue, Address: 10})
	if err != nil || len(res.Response.Registers) != 3 || res.Response.Registers[2] != 300 {
		t.Fatalf("FC18 mismatch: %+v err=%v", res, err)
	}

	// FC2B/0E Device Identification
	res, err = cli.SendRequest(RequestParams{FC: FCEncapsulatedInterface, ReadDevID: 1, ObjectID: 0})
	if err != nil || len(res.Response.DeviceObjects) != 3 {
		t.Fatalf("FC2B mismatch: %+v err=%v", res, err)
	}

	// Raw PDU sending serial-only FC07 -> positive confirmation with Exception 01!
	res, err = cli.SendRawPDU(1, "07")
	if err != nil {
		t.Fatalf("raw FC07 should succeed with exception confirmation, got error: %v", err)
	}
	if !res.Response.IsException || res.Response.ExceptionCode != ExcIllegalFunction {
		t.Fatalf("expected Exc 01, got %+v", res.Response)
	}

	// Concurrent pipelined requests matched by Transaction ID.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, e := cli.SendRequest(RequestParams{FC: FCReadInputRegisters, Address: uint16(idx % 4), Quantity: 1})
			if e != nil || r.Response.IsException {
				t.Errorf("pipeline %d failed: %v %+v", idx, e, r)
			}
		}(i)
	}
	wg.Wait()

	// Fault injection: exception & no_response (timeout + retry).
	sCfg := srv.GetConfig()
	sCfg.FaultRules = []FaultRule{
		{ID: "f1", Enabled: true, UnitID: -1, FC: FCReadInputRegisters, Mode: "exception", ExceptionCode: ExcServerDeviceBusy},
	}
	srv.ApplyConfig(sCfg)
	res, err = cli.SendRequest(RequestParams{FC: FCReadInputRegisters, Address: 0, Quantity: 1})
	if err != nil || !res.Response.IsException || res.Response.ExceptionCode != ExcServerDeviceBusy {
		t.Fatalf("expected injected Exc 06, got %+v err=%v", res, err)
	}

	// Non-zero ProtocolID over live TCP must NOT get a response or drop connection.
	rawConn, err := net.DialTimeout("tcp", srv.ListenAddr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_, _ = rawConn.Write(mustHex(t, "00 01 00 09 00 06 01 03 00 00 00 01"))
	_ = rawConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var tmp [32]byte
	if n, err := rawConn.Read(tmp[:]); n > 0 || err == nil {
		t.Fatalf("expected no reply for ProtocolID!=0, got %d bytes err=%v", n, err)
	}
	// Connection must still be alive for a valid request right after!
	validReq, _ := EncodeADU(0x0042, 1, mustHex(t, "03 00 00 00 01"))
	_, _ = rawConn.Write(validReq)
	_ = rawConn.SetReadDeadline(time.Now().Add(time.Second))
	rspADU, _, err := ReadADU(rawConn)
	if err != nil || rspADU.TransactionID != 0x0042 || binary.BigEndian.Uint16(rspADU.PDU[2:4]) != 250 {
		t.Fatalf("connection failed after bad ProtocolID: %+v err=%v", rspADU, err)
	}

	// Verify poll task executes cleanly.
	if err := cli.SetPollTasks([]PollTask{
		{ID: "t1", Name: "test", Enabled: true, UnitID: 1, FC: FCReadHoldingRegisters, Address: 0, Quantity: 2, IntervalMs: 120},
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	polls := cli.ListPollTasks()
	if len(polls) != 1 || polls[0].OKCount == 0 {
		t.Fatalf("expected poll task to record OK responses, got %+v", polls)
	}

	// Verify UnknownUnitPolicy when AnyUnitID=false.
	sCfg = srv.GetConfig()
	sCfg.AnyUnitID = false
	sCfg.UnknownUnitPolicy = "exception_0b"
	sCfg.FaultRules = nil
	srv.ApplyConfig(sCfg)
	uid := uint8(99)
	res, err = cli.SendRequest(RequestParams{UnitID: &uid, FC: FCReadHoldingRegisters, Address: 0, Quantity: 1})
	if err != nil || !res.Response.IsException || res.Response.ExceptionCode != ExcGatewayTargetNoResponse {
		t.Fatalf("expected Exc 0B for unknown UnitID, got %+v err=%v", res, err)
	}

	// Ensure multi-slave isolation works.
	store.Add(2).SetCellDirect(TableHoldingRegs, 0, 777)
	uid2 := uint8(2)
	res, err = cli.SendRequest(RequestParams{UnitID: &uid2, FC: FCReadHoldingRegisters, Address: 0, Quantity: 1})
	if err != nil || res.Response.Registers[0] != 777 {
		t.Fatalf("expected slave 2 val 777, got %+v err=%v", res, err)
	}
}

func TestIPWhitelistAndMaxConnections(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.IPWhitelistEnabled = true
	cfg.IPWhitelist = []string{"192.0.2.1"} // disallow 127.0.0.1
	srv, _, port := startTestServer(t, cfg)

	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err == nil {
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		req, _ := EncodeADU(1, 1, mustHex(t, "03 00 00 00 01"))
		_, _ = c.Write(req)
		_, _, rerr := ReadADU(c)
		_ = c.Close()
		if rerr == nil {
			t.Fatal("expected whitelisted server to close connection from 127.0.0.1")
		}
	}
	time.Sleep(100 * time.Millisecond)
	if srv.Stats().RejectedConns == 0 {
		t.Fatal("expected RejectedConns > 0")
	}

	// Now test MaxConnections=1 eviction.
	cfg2 := DefaultServerConfig()
	cfg2.MaxConnections = 1
	_, _, port2 := startTestServer(t, cfg2)
	addr2 := "127.0.0.1:" + strconv.Itoa(port2)

	c1, err := net.DialTimeout("tcp", addr2, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	time.Sleep(50 * time.Millisecond)

	c2, err := net.DialTimeout("tcp", addr2, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	// c1 should be evicted and closed.
	_ = c1.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var buf [8]byte
	if _, rerr := c1.Read(buf[:]); rerr == nil {
		t.Fatal("expected c1 to be closed due to MaxConnections=1")
	}
	// c2 must still work.
	req, _ := EncodeADU(7, 1, mustHex(t, "03 00 00 00 01"))
	_, _ = c2.Write(req)
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	rsp, _, err := ReadADU(c2)
	if err != nil || rsp.TransactionID != 7 {
		t.Fatalf("expected c2 to remain functional, got %+v err=%v", rsp, err)
	}
}

func TestServerPluginJSONArraysNotBase64(t *testing.T) {
	f := &factory{}
	inst, err := f.New(core.RoleServer, &testHost{})
	if err != nil {
		t.Fatal(err)
	}

	// Update config with disabledFcs and ensure JSON serializes it as number array, not base64 string.
	cfgJSON := `{"host":"127.0.0.1","port":1502,"disabledFcs":[3,6]}`
	if _, err := inst.Invoke("update_config", json.RawMessage(cfgJSON)); err != nil {
		t.Fatalf("update_config failed: %v", err)
	}

	// Add slave 2 and inspect get_snapshot JSON representation.
	addRes, err := inst.Invoke("add_slave", json.RawMessage(`{"unitId":2}`))
	if err != nil {
		t.Fatalf("add_slave failed: %v", err)
	}
	addBytes, err := json.Marshal(addRes)
	if err != nil {
		t.Fatal(err)
	}
	if string(addBytes) != "[1,2]" {
		t.Fatalf("expected add_slave JSON [1,2], got %s", string(addBytes))
	}

	snapRes, err := inst.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatalf("get_snapshot failed: %v", err)
	}
	snapBytes, err := json.Marshal(snapRes)
	if err != nil {
		t.Fatal(err)
	}
	// Check raw JSON types explicitly via json.RawMessage so Go doesn't silently decode base64 back into []uint8!
	var raw struct {
		Slaves json.RawMessage `json:"slaves"`
		Config struct {
			DisabledFCs json.RawMessage `json:"disabledFcs"`
		} `json:"config"`
	}
	if err := json.Unmarshal(snapBytes, &raw); err != nil {
		t.Fatal(err)
	}
	if string(raw.Slaves) != "[1,2]" {
		t.Fatalf("expected raw slaves JSON [1,2], got %s", string(raw.Slaves))
	}
	if string(raw.Config.DisabledFCs) != "[3,6]" {
		t.Fatalf("expected raw disabledFcs JSON [3,6], got %s", string(raw.Config.DisabledFCs))
	}
	// Verify read_table accepts the numeric unitId from slaves[0].
	var ids []uint8
	if err := json.Unmarshal(raw.Slaves, &ids); err != nil {
		t.Fatal(err)
	}
	readParams, _ := json.Marshal(map[string]any{"unitId": ids[0], "table": "holding_registers", "start": 0, "count": 5})
	if _, err := inst.Invoke("read_table", readParams); err != nil {
		t.Fatalf("read_table with unitId=%d failed: %v", ids[0], err)
	}
}

func TestServerConfigFileAutoGenerateAndPersist(t *testing.T) {
	dir := t.TempDir()
	host := &testHost{cfgDir: dir}
	f := &factory{}

	// 1. First startup auto-generates modbus-tcp-server.json.
	inst1, err := f.New(core.RoleServer, host)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected default config file %s to be generated: %v", cfgPath, err)
	}

	// 2. Update config and row count (valid & invalid bounds).
	if _, err := inst1.Invoke("set_default_row_count", json.RawMessage(`{"rowCount":0}`)); err == nil {
		t.Fatal("expected rowCount=0 to be rejected")
	}
	if _, err := inst1.Invoke("set_default_row_count", json.RawMessage(`{"rowCount":501}`)); err == nil {
		t.Fatal("expected rowCount=501 to be rejected")
	}
	if _, err := inst1.Invoke("set_default_row_count", json.RawMessage(`{"rowCount":35}`)); err != nil {
		t.Fatalf("expected rowCount=35 to succeed: %v", err)
	}
	if _, err := inst1.Invoke("update_config", json.RawMessage(`{"host":"127.0.0.1","port":1502,"responseDelayMs":25,"disabledFcs":[4]}`)); err != nil {
		t.Fatalf("update_config failed: %v", err)
	}

	// 3. Fresh instance reloads persisted config automatically.
	inst2, err := f.New(core.RoleServer, host)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := inst2.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(snap)
	var got struct {
		ConfigPath      string `json:"configPath"`
		DefaultRowCount int    `json:"defaultRowCount"`
		Config          struct {
			Host            string `json:"host"`
			Port            int    `json:"port"`
			ResponseDelayMs int    `json:"responseDelayMs"`
			DisabledFCs     []int  `json:"disabledFcs"`
		} `json:"config"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.ConfigPath != cfgPath {
		t.Fatalf("expected configPath %s, got %s", cfgPath, got.ConfigPath)
	}
	if got.DefaultRowCount != 35 {
		t.Fatalf("expected persisted defaultRowCount=35, got %d", got.DefaultRowCount)
	}
	if got.Config.Port != 1502 || got.Config.ResponseDelayMs != 25 || len(got.Config.DisabledFCs) != 1 || got.Config.DisabledFCs[0] != 4 {
		t.Fatalf("unexpected reloaded config: %+v", got.Config)
	}

	// 4. Custom path save & load works.
	altPath := filepath.Join(dir, "custom", "alt.json")
	saveParams, _ := json.Marshal(map[string]any{"path": altPath, "config": map[string]any{"host": "0.0.0.0", "port": 2502}})
	if _, err := inst2.Invoke("save_config_file", saveParams); err != nil {
		t.Fatalf("save_config_file alt failed: %v", err)
	}
	if _, err := os.Stat(altPath); err != nil {
		t.Fatalf("expected alt config file to exist: %v", err)
	}
	loadParams, _ := json.Marshal(map[string]any{"path": cfgPath})
	if _, err := inst2.Invoke("load_config_file", loadParams); err != nil {
		t.Fatalf("load_config_file default failed: %v", err)
	}
}

func TestModbusDisconnectSetsLastErrorAndLogs(t *testing.T) {
	cfg := DefaultServerConfig()
	srv, _, port := startTestServer(t, cfg)
	cliHost := &testHost{}
	cli := NewClient(cliHost)
	cCfg := DefaultClientConfig()
	cCfg.Host = "127.0.0.1"
	cCfg.Port = port
	cCfg.AutoReconnect = false
	if err := cli.Start(cCfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	if err := srv.Stop(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().State == "disconnected" {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	st := cli.Status()
	if st.State != "disconnected" || st.LastError == "" {
		t.Fatalf("expected disconnected with lastError, got %+v", st)
	}
	cliHost.mu.Lock()
	found := false
	for _, l := range cliHost.logs {
		if strings.Contains(l.Summary, "连接已断开") {
			found = true
			break
		}
	}
	cliHost.mu.Unlock()
	if !found {
		t.Fatal("expected disconnect log entry in Modbus client logs")
	}
}
