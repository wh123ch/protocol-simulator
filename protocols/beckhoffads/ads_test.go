package beckhoffads

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type captureHost struct {
	mu     sync.Mutex
	logs   []core.FrameLog
	events []string
	dir    string
}

func (h *captureHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}

func (h *captureHost) Emit(event string, _ any) {
	h.mu.Lock()
	h.events = append(h.events, event)
	h.mu.Unlock()
}

func (h *captureHost) NotifyStopped(string) {}
func (h *captureHost) ConfigDir() string    { return h.dir }

func (h *captureHost) snapshot() []core.FrameLog {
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
				t.Errorf("%s log[%d] %s field[%d] has empty Name: %+v", label, i, l.Direction, j, f)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func hasSysFC(logs []core.FrameLog, want string) bool {
	want = strings.ToUpper(want)
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), want) {
			return true
		}
	}
	return false
}

func TestFrameEncodeDecodeAndFields(t *testing.T) {
	tgt, err := ParseNetID("192.168.1.10.1.1")
	if err != nil {
		t.Fatal(err)
	}
	src, err := ParseNetID("127.0.0.1.1.2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseNetID("1.2.3.4"); err == nil {
		t.Fatal("expected error for short NetId")
	}

	// Verify Cmd 8 DeviceNotification wire format matches Beckhoff NotificationDispatcher.cpp:
	// leading Length field excludes its own 4 bytes.
	ft := FileTimeNow()
	notifPayload := EncodeDeviceNotification([]NotificationStamp{{
		Timestamp: ft,
		Samples: []NotificationSample{
			{Handle: 7, Data: []byte{0x01, 0x02, 0x03, 0x04}},
		},
	}})
	declaredLen := binary.LittleEndian.Uint32(notifPayload[0:4])
	if int(declaredLen) != len(notifPayload)-4 {
		t.Fatalf("notification length mismatch: declared=%d want=%d", declaredLen, len(notifPayload)-4)
	}
	stamps, err := DecodeDeviceNotification(notifPayload)
	if err != nil || len(stamps) != 1 || len(stamps[0].Samples) != 1 || stamps[0].Samples[0].Handle != 7 {
		t.Fatalf("DecodeDeviceNotification failed: err=%v stamps=%+v", err, stamps)
	}

	cases := []struct {
		name    string
		hdr     AMSHeader
		payload []byte
	}{
		{"InfoReq", AMSHeader{tgt, 851, src, 32905, CmdReadDeviceInfo, StateFlagsRequest, 0, 0, 1}, nil},
		{"InfoResp", AMSHeader{src, 32905, tgt, 851, CmdReadDeviceInfo, StateFlagsResponse, 0, 0, 1}, EncodeReadDeviceInfoResp(DeviceInfo{0, 3, 1, 4024, "Plc30"})},
		{"ReadReq", AMSHeader{tgt, 851, src, 32905, CmdRead, StateFlagsRequest, 0, 0, 2}, EncodeReadReq(GrpMBytes, 8, 4)},
		{"ReadResp", AMSHeader{src, 32905, tgt, 851, CmdRead, StateFlagsResponse, 0, 0, 2}, EncodeReadResp(0, []byte{1, 2, 3, 4})},
		{"WriteReq", AMSHeader{tgt, 851, src, 32905, CmdWrite, StateFlagsRequest, 0, 0, 3}, EncodeWriteReq(GrpIOImageRWOB, 0, []byte{0xAA})},
		{"WriteResp", AMSHeader{src, 32905, tgt, 851, CmdWrite, StateFlagsResponse, 0, 0, 3}, EncodeResultResp(0)},
		{"ReadStateReq", AMSHeader{tgt, 851, src, 32905, CmdReadState, StateFlagsRequest, 0, 0, 4}, nil},
		{"ReadStateResp", AMSHeader{src, 32905, tgt, 851, CmdReadState, StateFlagsResponse, 0, 0, 4}, EncodeReadStateResp(0, ADSStateRun, 0)},
		{"WriteCtrlReq", AMSHeader{tgt, 851, src, 32905, CmdWriteControl, StateFlagsRequest, 0, 0, 5}, EncodeWriteControlReq(ADSStateStop, 0, nil)},
		{"AddNoteReq", AMSHeader{tgt, 851, src, 32905, CmdAddDeviceNotification, StateFlagsRequest, 0, 0, 6}, EncodeAddNotificationReq(GrpMBytes, 8, 4, TransServerCycle, 0, 1000000)},
		{"AddNoteResp", AMSHeader{src, 32905, tgt, 851, CmdAddDeviceNotification, StateFlagsResponse, 0, 0, 6}, EncodeAddNotificationResp(0, 42)},
		{"DelNoteReq", AMSHeader{tgt, 851, src, 32905, CmdDelDeviceNotification, StateFlagsRequest, 0, 0, 7}, EncodeDelNotificationReq(42)},
		{"DevNote", AMSHeader{src, 32905, tgt, 851, CmdDeviceNotification, StateFlagsRequest, 0, 0, 0}, notifPayload},
		{"RWReq", AMSHeader{tgt, 851, src, 32905, CmdReadWrite, StateFlagsRequest, 0, 0, 9}, EncodeReadWriteReq(GrpSymHndByName, 0, 4, []byte("MAIN.fTemp"))},
		{"RWResp", AMSHeader{src, 32905, tgt, 851, CmdReadWrite, StateFlagsResponse, 0, 0, 9}, EncodeReadResp(0, []byte{1, 0, 0, 0})},
	}
	for _, tc := range cases {
		frame := EncodeAMSTCPFrame(tc.hdr, tc.payload)
		parsed, p, err := ParseAMSTCPFrame(frame)
		if err != nil {
			t.Fatalf("%s ParseAMSTCPFrame error: %v", tc.name, err)
		}
		if parsed.CommandID != tc.hdr.CommandID || parsed.InvokeID != tc.hdr.InvokeID || len(p) != len(tc.payload) {
			t.Fatalf("%s roundtrip mismatch: got=%+v", tc.name, parsed)
		}
		fields := DescribeFrameFields(frame)
		if len(fields) == 0 {
			t.Fatalf("%s DescribeFrameFields empty", tc.name)
		}
		for _, f := range fields {
			if f.Name == "" {
				t.Fatalf("%s empty field name: %+v", tc.name, f)
			}
		}
	}
	if fields := DescribeFrameFields([]byte{0x00, 0x01}); len(fields) == 0 || fields[0].Name == "" {
		t.Fatalf("short frame fields invalid: %+v", fields)
	}
}

func TestFullEndToEndAndNotificationsAndSumUp(t *testing.T) {
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}

	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("protocol %q not registered", ProtocolID)
	}
	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	cliInst, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}

	scfg, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "localNetId": "127.0.0.1.1.1", "localPort": 851})
	ccfg, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "targetNetId": "127.0.0.1.1.1", "targetPort": 851, "sourceNetId": "127.0.0.1.1.2", "sourcePort": 32905, "autoReconnect": true, "reconnectIntervalMs": 500})
	if err := srvInst.Start(scfg); err != nil {
		t.Fatal(err)
	}
	if err := cliInst.Start(ccfg); err != nil {
		_ = srvInst.Stop()
		t.Fatal(err)
	}
	defer func() {
		_ = cliInst.Stop()
		_ = srvInst.Stop()
	}()

	cli := cliInst.(*clientInstance).client
	srv := srvInst.(*serverInstance).server

	// 1. ReadDeviceInfo
	info, err := cli.ReadDeviceInfo()
	if err != nil || info.DeviceName != "Plc30 App" || info.MajorVersion != 3 {
		t.Fatalf("ReadDeviceInfo failed: err=%v info=%+v", err, info)
	}

	// 2. ReadState / WriteControl (RUN -> STOP -> CONFIG -> RUN)
	st, err := cli.ReadState()
	if err != nil || st["stateName"] != "RUN" {
		t.Fatalf("ReadState failed: err=%v st=%+v", err, st)
	}
	for _, target := range []string{"STOP", "CONFIG", "RUN"} {
		if _, err := cli.WriteControl(target, 0); err != nil {
			t.Fatalf("WriteControl(%s) failed: %v", target, err)
		}
		got, err := cli.ReadState()
		if err != nil || got["stateName"] != target {
			t.Fatalf("expected state %s, got=%+v err=%v", target, got, err)
		}
	}

	// 3. Direct area R/W: %I (0xF020), %Q (0xF030), %M (0x4020), %MX (0x4040 & 0x4021)
	if _, err := cli.WriteAddress(GrpIOImageRWIB, 1, "BYTE", "77", 1); err != nil {
		t.Fatal(err)
	}
	ri, err := cli.ReadAddress(GrpIOImageRWIB, 1, 1, "BYTE")
	if err != nil || ri["value"] != "77" {
		t.Fatalf("%%I read mismatch: err=%v ri=%+v", err, ri)
	}
	if _, err := cli.WriteAddress(GrpIOImageRWOB, 2, "UINT", "1234", 2); err != nil {
		t.Fatal(err)
	}
	rq, err := cli.ReadAddress(GrpIOImageRWOB, 2, 2, "UINT")
	if err != nil || rq["value"] != "1234" {
		t.Fatalf("%%Q read mismatch: err=%v rq=%+v", err, rq)
	}
	if _, err := cli.WriteAddress(GrpMXCompat, 0, "BOOL", "false", 1); err != nil {
		t.Fatal(err)
	}
	rmx, err := cli.ReadAddress(GrpMBits, 0, 1, "BOOL")
	if err != nil || rmx["value"] != "false" {
		t.Fatalf("%%MX alias mismatch: err=%v rmx=%+v", err, rmx)
	}
	if _, err := cli.WriteAddress(GrpMXCompat, 0, "BOOL", "true", 1); err != nil {
		t.Fatal(err)
	}
	rm0, err := cli.ReadAddress(GrpMBytes, 0, 1, "BYTE")
	if err != nil || rm0["value"] != "1" {
		t.Fatalf("%%M0 should reflect %%MX0.0=true: err=%v rm0=%+v", err, rm0)
	}

	// 4. Symbol table browse, handle cache, read/write, release
	syms, err := cli.ListSymbols()
	if err != nil || len(syms) < 5 {
		t.Fatalf("ListSymbols failed: err=%v len=%d", err, len(syms))
	}
	rs, err := cli.ReadSymbol("MAIN.fTemp", "REAL", 4)
	if err != nil || rs["value"] != "25.5" {
		t.Fatalf("ReadSymbol MAIN.fTemp failed: err=%v rs=%+v", err, rs)
	}
	if _, err := cli.WriteSymbol("MAIN.fTemp", "REAL", "36.25", 4); err != nil {
		t.Fatal(err)
	}
	rs2, err := cli.ReadSymbol("MAIN.fTemp", "REAL", 4)
	if err != nil || rs2["value"] != "36.25" {
		t.Fatalf("ReadSymbol after write failed: err=%v rs2=%+v", err, rs2)
	}

	// 5. SumUp Read (0xF080), SumUp Write (0xF081), SumUp ReadWrite (0xF082)
	sumRes, err := cli.SumUpRead([]SumUpReadItem{
		{IndexGroup: GrpMBytes, IndexOffset: 8, Length: 4, DataType: "REAL"},
		{IndexGroup: GrpMBytes, IndexOffset: 4, Length: 4, DataType: "DINT"},
	})
	if err != nil || len(sumRes) != 2 || sumRes[0]["value"] != "36.25" || sumRes[1]["value"] != "100" {
		t.Fatalf("SumUpRead failed: err=%v res=%+v", err, sumRes)
	}
	var swBuf []byte
	var hdr12 [12]byte
	binary.LittleEndian.PutUint32(hdr12[0:4], GrpMBytes)
	binary.LittleEndian.PutUint32(hdr12[4:8], 4)
	binary.LittleEndian.PutUint32(hdr12[8:12], 4)
	swBuf = append(swBuf, hdr12[:]...)
	var val4 [4]byte
	binary.LittleEndian.PutUint32(val4[:], 555)
	swBuf = append(swBuf, val4[:]...)
	_, rwPayload, err := cli.roundTrip(CmdReadWrite, EncodeReadWriteReq(GrpSumUpWrite, 1, 4, swBuf), "SumUpWrite test")
	if err != nil {
		t.Fatal(err)
	}
	rc, rdata, err := DecodeDataResp(rwPayload)
	if err != nil || rc != 0 || len(rdata) != 4 || binary.LittleEndian.Uint32(rdata) != 0 {
		t.Fatalf("SumUpWrite failed: err=%v rc=%d data=%x", err, rc, rdata)
	}
	rc2, err := cli.ReadAddress(GrpMBytes, 4, 4, "DINT")
	if err != nil || rc2["value"] != "555" {
		t.Fatalf("expected 555 after SumUpWrite, got=%+v err=%v", rc2, err)
	}
	// SumUp ReadWrite (0xF082)
	var srwBuf []byte
	var hdr16 [16]byte
	binary.LittleEndian.PutUint32(hdr16[0:4], GrpMBytes)
	binary.LittleEndian.PutUint32(hdr16[4:8], 4)
	binary.LittleEndian.PutUint32(hdr16[8:12], 4)
	binary.LittleEndian.PutUint32(hdr16[12:16], 4)
	srwBuf = append(srwBuf, hdr16[:]...)
	binary.LittleEndian.PutUint32(val4[:], 888)
	srwBuf = append(srwBuf, val4[:]...)
	_, srwPayload, err := cli.roundTrip(CmdReadWrite, EncodeReadWriteReq(GrpSumUpReadWrite, 1, 12, srwBuf), "SumUpRW test")
	if err != nil {
		t.Fatal(err)
	}
	rc, rdata, err = DecodeDataResp(srwPayload)
	if err != nil || rc != 0 || len(rdata) != 12 || binary.LittleEndian.Uint32(rdata[8:12]) != 888 {
		t.Fatalf("SumUpReadWrite failed: err=%v rc=%d data=%x", err, rc, rdata)
	}

	// 6. AddDeviceNotification (OnChange + Cycle), verify async Cmd 8 pushes
	sub, err := cli.AddNotification(AddNotificationParams{
		Mode:      "symbol",
		Symbol:    "MAIN.nCounter",
		DataType:  "DINT",
		Length:    4,
		TransMode: TransServerOnCha,
		CycleMs:   100,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Write a new value to trigger on-change notification.
	if err := srv.SetSymbolValue("MAIN.nCounter", "999"); err != nil {
		t.Fatal(err)
	}
	// Concurrent ReadState must still match its own InvokeId while Cmd 8 arrives.
	if _, err := cli.ReadState(); err != nil {
		t.Fatalf("concurrent ReadState failed: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := cli.SnapshotMap()
		events := snap["notificationEvents"].([]NotificationEvent)
		found999 := false
		for _, ev := range events {
			if ev.Handle == sub.Handle && ev.Value == "999" {
				found999 = true
				break
			}
		}
		if found999 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	events := cli.SnapshotMap()["notificationEvents"].([]NotificationEvent)
	found999 := false
	for _, ev := range events {
		if ev.Handle == sub.Handle && ev.Value == "999" {
			found999 = true
		}
	}
	if !found999 {
		t.Fatalf("did not receive DeviceNotification value=999; events=%+v", events)
	}
	// Verify simRule updates MAIN.nCounter and pushes automatically.
	gov := srv.gov.GetConfig()
	gov.SimRules = []core.SimRule{{ID: "sim1", Enabled: true, Target: "MAIN.nCounter", Mode: "ramp", Min: 1000, Max: 1010, Step: 2, IntervalMs: 200, AutoPush: true}}
	srv.ApplyGovernance(gov)
	time.Sleep(350 * time.Millisecond)
	afterSim, err := cli.ReadSymbol("MAIN.nCounter", "DINT", 4)
	if err != nil || afterSim["value"] == "999" {
		t.Fatalf("expected simRule to update MAIN.nCounter, got=%+v err=%v", afterSim, err)
	}
	if err := cli.DeleteNotification(sub.Handle); err != nil {
		t.Fatal(err)
	}
	if err := cli.ReleaseSymbolHandle("MAIN.fTemp", 0); err != nil {
		t.Fatal(err)
	}

	// 7. Fault injection error_code rule
	gov.FaultRules = []core.FaultRule{{ID: "f1", Enabled: true, Op: "READ", Action: core.FaultErrorCode, ErrorCode: "0x0708", Remaining: 1}}
	srv.ApplyGovernance(gov)
	if _, err := cli.ReadAddress(GrpMBytes, 0, 1, "BYTE"); err == nil || !strings.Contains(err.Error(), "0x0708") {
		t.Fatalf("expected injected 0x0708 error, got=%v", err)
	}

	// 8. Check TX/RX Fields audit and SYS lifecycle logs
	assertAllTXRXHaveFields(t, "server", sh.snapshot())
	assertAllTXRXHaveFields(t, "client", ch.snapshot())
	if !hasSysFC(sh.snapshot(), "START") || !hasSysFC(sh.snapshot(), "CONNECT") {
		t.Fatalf("server missing START/CONNECT SYS logs")
	}
	if !hasSysFC(ch.snapshot(), "CONNECT") {
		t.Fatalf("client missing CONNECT SYS log")
	}
}

func TestIdleDisconnectReconnectAndPromptStop(t *testing.T) {
	port := freeTCPPort(t)
	f, _ := core.Lookup(ProtocolID)

	sh1 := &captureHost{dir: t.TempDir()}
	srv1, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	scfg, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port})
	if err := srv1.Start(scfg); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	ccfg, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "autoReconnect": true, "reconnectIntervalMs": 500})
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	time.Sleep(100 * time.Millisecond)

	// Server Stop must finish well under 2s while client socket is open.
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1.Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srv1.Stop HUNG (>2s) with active client connection")
	}

	// Client must detect idle disconnect promptly.
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hasSysFC(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSysFC(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did not emit DISCONNECT SYS log on idle server stop; logs=%+v", ch.snapshot())
	}

	// Restart server on same port and confirm auto-reconnect.
	sh2 := &captureHost{dir: t.TempDir()}
	srv2, _ := f.New(core.RoleServer, sh2)
	if err := srv2.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hasSysFC(ch.snapshot(), "RECONNECT") {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !hasSysFC(ch.snapshot(), "RECONNECT") {
		t.Fatalf("client did not emit RECONNECT SYS log after server restart; logs=%+v", ch.snapshot())
	}

	// Verify server STOP & DISCONNECT logs.
	if !hasSysFC(sh1.snapshot(), "STOP") || !hasSysFC(sh1.snapshot(), "DISCONNECT") {
		t.Fatalf("srv1 missing STOP/DISCONNECT SYS logs: %+v", sh1.snapshot())
	}
	// Verify manual reconnect command succeeds.
	if _, err := cli.Invoke("reconnect", nil); err != nil {
		t.Fatalf("manual reconnect failed: %v", err)
	}
	// Verify English i18n error text switch.
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(core.LangZhCN)
	if _, err := ParseNetID("bad"); err == nil || !strings.Contains(err.Error(), "Invalid AMS NetId") {
		t.Fatalf("expected English error message, got %v", err)
	}
}
