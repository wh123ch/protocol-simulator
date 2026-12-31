package moxanport

import (
	"bytes"
	"encoding/json"
	"net"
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
	dir    string
}

func (h *testHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *testHost) Emit(ev string, _ any) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := make([]core.FrameLog, len(h.logs))
	copy(cp, h.logs)
	return cp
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

func freePortPair(t *testing.T) (int, int) {
	t.Helper()
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	return ln1.Addr().(*net.TCPAddr).Port, ln2.Addr().(*net.TCPAddr).Port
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
			t.Errorf("%s log[%d] %s fc=%q summary=%q has empty Fields", label, i, l.Direction, l.FC, l.Summary)
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s field[%d] has empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected both TX and RX logs, got TX=%d RX=%d", label, tx, rx)
	}
}

func hasSysFC(logs []core.FrameLog, want string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), want) {
			return true
		}
	}
	return false
}

func mustStopWithin(t *testing.T, label string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s Stop() failed: %v", label, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s Stop() hung >2s", label)
	}
}

func TestASPPConstantsAndCodec(t *testing.T) {
	// Cross-checked verbatim against npreal2-kernel_5.x.x/npreal2d.h & npreal2.c
	if CmdIOCTL != 0x10 || CmdFlowCtrl != 0x11 || CmdLineCtrl != 0x12 || CmdLStatus != 0x13 {
		t.Fatalf("basic ASPP cmd constants mismatch")
	}
	if CmdFlush != 0x14 || CmdIQueue != 0x15 || CmdOQueue != 0x16 || CmdSetBaud != 0x17 || CmdXonXoff != 0x18 {
		t.Fatalf("queue/baud ASPP cmd constants mismatch")
	}
	if CmdStartBreak != 0x21 || CmdStopBreak != 0x22 || CmdStartNotify != 0x24 || CmdStopNotify != 0x25 {
		t.Fatalf("break/notify ASPP cmd constants mismatch")
	}
	if CmdNotify != 0x26 || CmdPolling != 0x27 || CmdAlive != 0x28 {
		t.Fatalf("notify/polling/alive mismatch: got 0x%02X/0x%02X/0x%02X", CmdNotify, CmdPolling, CmdAlive)
	}
	if CmdHost != 0x2B || CmdPortInit != 0x2C || CmdWaitOQueue != 0x2F || CmdTxFIFO != 0x30 || CmdSetXon != 0x33 || CmdSetXoff != 0x34 {
		t.Fatalf("init/fifo/xonxoff ASPP cmd constants mismatch")
	}

	if BaudRateToIndex(9600) != 6 || BaudRateToIndex(115200) != 10 || BaudRateToIndex(921600) != 13 || BaudRateToIndex(50) != 18 || BaudRateToIndex(1800) != 0xFF {
		t.Fatalf("baud index table mismatch")
	}

	mode := EncodeMode(7, "E", "2")
	if mode != (Bits7 | Stop2 | ParityEven) {
		t.Fatalf("expected 7E2 mode=0x0E, got 0x%02X", mode)
	}
	db, par, sb := DecodeMode(mode)
	if db != 7 || par != "E" || sb != "2" {
		t.Fatalf("DecodeMode got %d%s%s", db, par, sb)
	}

	// Verify concatenated session-recovery stream decoding (PORT_INIT + SETBAUD + XONXOFF + TX_FIFO + LINECTRL)
	var stream []byte
	stream = append(stream, EncodePortInitReq(LineParams{BaudRate: 1800, DataBits: 8, Parity: "N", StopBits: "1", DTR: true, RTS: false, IXON: true})...)
	stream = append(stream, EncodeSetBaudReq(1800)...)
	stream = append(stream, EncodeXonXoffReq(0x11, 0x13)...)
	stream = append(stream, EncodeTxFIFOReq(16)...)
	stream = append(stream, EncodeLineCtrlReq(true, true)...)

	var cmds []byte
	for {
		f, n := ExtractRequestFrame(stream)
		if n == 0 {
			break
		}
		cmds = append(cmds, f.Cmd)
		stream = stream[n:]
	}
	want := []byte{CmdPortInit, CmdSetBaud, CmdXonXoff, CmdTxFIFO, CmdLineCtrl}
	if !bytes.Equal(cmds, want) {
		t.Fatalf("concatenated commands got % X, want % X", cmds, want)
	}
	if len(stream) != 0 {
		t.Fatalf("expected empty remainder, got %d bytes", len(stream))
	}

	// Verify MSR encode/decode round-trip (CTS=0x10, DSR=0x20, RI=0x40, DCD=0x80)
	msr := EncodeMSR(true, false, true, true)
	if msr != (MSRDSR | MSRDCD | MSRRI) {
		t.Fatalf("unexpected MSR byte: 0x%02X", msr)
	}
	dsr, cts, dcd, ri := DecodeMSR(msr)
	if !dsr || cts || !dcd || !ri {
		t.Fatalf("DecodeMSR mismatch: %v %v %v %v", dsr, cts, dcd, ri)
	}
}

func TestServerClientFullWorkflowAndFields(t *testing.T) {
	dataPort, cmdPort := freePortPair(t)
	srvHost := &testHost{dir: t.TempDir()}
	cliHost := &testHost{dir: t.TempDir()}

	f := &factory{}
	srvInst, err := f.New(core.RoleServer, srvHost)
	if err != nil {
		t.Fatal(err)
	}
	cliInst, err := f.New(core.RoleClient, cliHost)
	if err != nil {
		t.Fatal(err)
	}

	scfg, _ := json.Marshal(map[string]any{
		"host":              "127.0.0.1",
		"port":              dataPort,
		"cmdPort":           cmdPort,
		"dataMode":          "echo",
		"pollingIntervalMs": 0,
		"notifyEnabled":     true,
	})
	ccfg, _ := json.Marshal(map[string]any{
		"host":            "127.0.0.1",
		"port":            dataPort,
		"cmdPort":         cmdPort,
		"aliveIntervalMs": 0,
		"initOnConnect":   true,
	})

	if err := srvInst.Start(scfg); err != nil {
		t.Fatalf("server start: %v", err)
	}
	if err := cliInst.Start(ccfg); err != nil {
		_ = srvInst.Stop()
		t.Fatalf("client start: %v", err)
	}

	// Custom baud via PORT_INIT (0xFF) + SETBAUD
	if _, err := cliInst.Invoke("port_init", json.RawMessage(`{"baudRate":1800,"dataBits":7,"parity":"E","stopBits":"2","dtr":true,"rts":false,"hwCts":true,"hwDsr":true,"ixon":true,"ixoff":false}`)); err != nil {
		t.Fatalf("port_init: %v", err)
	}
	snap, _ := srvInst.Invoke("get_snapshot", nil)
	sLine := snap.(map[string]any)["line"].(LineParams)
	if sLine.BaudRate != 1800 || sLine.DataBits != 7 || sLine.Parity != "E" || sLine.StopBits != "2" || !sLine.DTR || sLine.RTS || !sLine.HWCTS || !sLine.IXON {
		t.Fatalf("server line state mismatch: %+v", sLine)
	}

	// LINECTRL
	if _, err := cliInst.Invoke("set_linectrl", json.RawMessage(`{"dtr":false,"rts":true}`)); err != nil {
		t.Fatalf("set_linectrl: %v", err)
	}
	// FLOWCTRL
	if _, err := cliInst.Invoke("set_flowctrl", json.RawMessage(`{"hwCts":false,"hwDsr":false,"ixon":false,"ixoff":true}`)); err != nil {
		t.Fatalf("set_flowctrl: %v", err)
	}
	// LSTATUS
	if _, err := cliInst.Invoke("query_lstatus", nil); err != nil {
		t.Fatalf("query_lstatus: %v", err)
	}
	// BREAK
	if _, err := cliInst.Invoke("send_break", json.RawMessage(`{"durationMs":50}`)); err != nil {
		t.Fatalf("send_break: %v", err)
	}
	// FLUSH, OQUEUE, IQUEUE, WAIT_OQUEUE, XON/XOFF, NOTIFY toggles
	if _, err := cliInst.Invoke("flush", json.RawMessage(`{"mode":2}`)); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if _, err := cliInst.Invoke("query_oqueue", nil); err != nil {
		t.Fatalf("query_oqueue: %v", err)
	}
	if _, err := cliInst.Invoke("query_iqueue", nil); err != nil {
		t.Fatalf("query_iqueue: %v", err)
	}
	if _, err := cliInst.Invoke("wait_oqueue", json.RawMessage(`{"timeoutMs":200}`)); err != nil {
		t.Fatalf("wait_oqueue: %v", err)
	}
	if _, err := cliInst.Invoke("set_xon_xoff", json.RawMessage(`{"xon":false}`)); err != nil {
		t.Fatalf("set_xon_xoff: %v", err)
	}
	if _, err := cliInst.Invoke("set_notify", json.RawMessage(`{"enabled":true}`)); err != nil {
		t.Fatalf("set_notify: %v", err)
	}

	// Client-initiated POLLING -> server ALIVE
	if res, err := cliInst.Invoke("send_polling", nil); err != nil {
		t.Fatalf("send_polling: %v", err)
	} else if !strings.HasPrefix(res.(map[string]any)["replyHex"].(string), "28 01") {
		t.Fatalf("unexpected polling reply: %v", res)
	}

	// Server-initiated POLLING -> client auto ALIVE
	if _, err := srvInst.Invoke("send_polling", nil); err != nil {
		t.Fatalf("server send_polling: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		ss, _ := srvInst.Invoke("get_snapshot", nil)
		if ss.(map[string]any)["stats"].(ServerStats).AliveRx > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	ss, _ := srvInst.Invoke("get_snapshot", nil)
	if ss.(map[string]any)["stats"].(ServerStats).AliveRx == 0 {
		t.Fatalf("expected server to receive auto ALIVE from client")
	}

	// Manual server MSR toggle -> pushes ASPP_CMD_NOTIFY -> updates client modem status
	if _, err := srvInst.Invoke("set_line_status", json.RawMessage(`{"dsr":false,"cts":true,"dcd":false,"ri":true}`)); err != nil {
		t.Fatalf("set_line_status: %v", err)
	}
	deadline = time.Now().Add(time.Second)
	var cm ModemLines
	for time.Now().Before(deadline) {
		cs, _ := cliInst.Invoke("get_snapshot", nil)
		cm = cs.(map[string]any)["modem"].(ModemLines)
		if !cm.DSR && cm.CTS && !cm.DCD && cm.RI {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if cm.DSR || !cm.CTS || cm.DCD || !cm.RI {
		t.Fatalf("client modem status did not update via NOTIFY: %+v", cm)
	}

	// Transparent Data echo
	if _, err := cliInst.Invoke("send_data", json.RawMessage(`{"data":"01 03 00 00 00 02 C4 0B","format":"hex"}`)); err != nil {
		t.Fatalf("send_data: %v", err)
	}
	deadline = time.Now().Add(time.Second)
	gotEcho := false
	for time.Now().Before(deadline) {
		cs, _ := cliInst.Invoke("get_snapshot", nil)
		recs := cs.(map[string]any)["recentData"].([]DataMessageRecord)
		for _, r := range recs {
			if r.Dir == "RX" && r.RawHex == "01 03 00 00 00 02 C4 0B" {
				gotEcho = true
				break
			}
		}
		if gotEcho {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !gotEcho {
		t.Fatalf("did not receive echoed Modbus bytes on Data channel")
	}

	// Sink mode updates IQUEUE and FLUSH resets it
	sCfg := srvInst.(*serverInstance).server.GetConfig()
	sCfg.DataMode = "sink"
	srvInst.(*serverInstance).server.ApplyConfig(sCfg)
	if _, err := cliInst.Invoke("send_data", json.RawMessage(`{"data":"ABCD","format":"text","appendCRLF":false}`)); err != nil {
		t.Fatalf("send_data sink: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	iqRes, err := cliInst.Invoke("query_iqueue", nil)
	if err != nil || iqRes.(map[string]any)["result"].(uint16) != 4 {
		t.Fatalf("expected iqueue=4 in sink mode, got %v (err=%v)", iqRes, err)
	}
	if _, err := cliInst.Invoke("flush", json.RawMessage(`{"mode":0}`)); err != nil {
		t.Fatalf("flush rx: %v", err)
	}
	iqRes2, err := cliInst.Invoke("query_iqueue", nil)
	if err != nil || iqRes2.(map[string]any)["result"].(uint16) != 0 {
		t.Fatalf("expected iqueue=0 after flush RX, got %v (err=%v)", iqRes2, err)
	}

	// Stop promptly while connected
	mustStopWithin(t, "moxa-client", cliInst.Stop)
	mustStopWithin(t, "moxa-server", srvInst.Stop)

	srvLogs := srvHost.snapshot()
	cliLogs := cliHost.snapshot()
	assertTXRXFields(t, "server", srvLogs)
	assertTXRXFields(t, "client", cliLogs)
	for _, ev := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysFC(srvLogs, ev) {
			t.Errorf("server missing SYS %s log", ev)
		}
	}
	for _, ev := range []string{"CONNECT", "STOP"} {
		if !hasSysFC(cliLogs, ev) {
			t.Errorf("client missing SYS %s log", ev)
		}
	}
}

func freeAutoCmdPort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 40; i++ {
		p := freeTCPPort(t)
		if p > 65500 {
			continue
		}
		ln1, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p))
		if err != nil {
			continue
		}
		ln2, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p+16))
		_ = ln1.Close()
		if err != nil {
			continue
		}
		_ = ln2.Close()
		return p
	}
	t.Fatal("could not find free (port, port+16) pair")
	return 0
}

func TestIdleDisconnectAutoReconnectAndAutoCmdPort(t *testing.T) {
	// Deliberately omit cmdPort so both sides auto-derive port+16.
	dataPort := freeAutoCmdPort(t)

	f := &factory{}
	sh1 := &testHost{dir: t.TempDir()}
	srv1, err := f.New(core.RoleServer, sh1)
	if err != nil {
		t.Fatal(err)
	}
	scfg, _ := json.Marshal(map[string]any{
		"host":              "127.0.0.1",
		"port":              dataPort,
		"pollingIntervalMs": 0,
	})
	if err := srv1.Start(scfg); err != nil {
		t.Fatalf("srv1 start failed (dataPort=%d): %v", dataPort, err)
	}

	ch := &testHost{dir: t.TempDir()}
	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	ccfg, _ := json.Marshal(map[string]any{
		"host":                "127.0.0.1",
		"port":                dataPort,
		"autoReconnect":       true,
		"reconnectIntervalMs": 500,
		"aliveIntervalMs":     0,
	})
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatalf("cli start failed: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	time.Sleep(100 * time.Millisecond)
	mustStopWithin(t, "srv1", srv1.Stop)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hasSysFC(ch.snapshot(), "DISCONNECT") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !hasSysFC(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did not detect idle disconnect")
	}

	sh2 := &testHost{dir: t.TempDir()}
	srv2, _ := f.New(core.RoleServer, sh2)
	if err := srv2.Start(scfg); err != nil {
		t.Fatalf("srv2 restart failed: %v", err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(3 * time.Second)
	reconnected := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONNECT") && !l.IsError {
				reconnected = true
				break
			}
		}
		if reconnected {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !reconnected {
		t.Fatalf("client did not auto-reconnect after server restart")
	}
}

func TestFaultInjectionDropAndConfigPersistence(t *testing.T) {
	dataPort, cmdPort := freePortPair(t)
	dir := t.TempDir()
	srvHost := &testHost{dir: dir}
	cliHost := &testHost{dir: t.TempDir()}

	f := &factory{}
	srvInst, err := f.New(core.RoleServer, srvHost)
	if err != nil {
		t.Fatal(err)
	}
	// Inject drop on FLUSH
	scfg, _ := json.Marshal(map[string]any{
		"host":              "127.0.0.1",
		"port":              dataPort,
		"cmdPort":           cmdPort,
		"pollingIntervalMs": 0,
		"governance": map[string]any{
			"faultRules": []map[string]any{
				{"id": "drop-flush", "enabled": true, "op": "FLUSH", "action": "drop", "probPct": 100},
			},
		},
	})
	if err := srvInst.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvInst.Stop() }()

	cliInst, _ := f.New(core.RoleClient, cliHost)
	ccfg, _ := json.Marshal(map[string]any{
		"host":             "127.0.0.1",
		"port":             dataPort,
		"cmdPort":          cmdPort,
		"requestTimeoutMs": 300,
		"aliveIntervalMs":  0,
	})
	if err := cliInst.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliInst.Stop() }()

	if _, err := cliInst.Invoke("flush", json.RawMessage(`{"mode":2}`)); err == nil {
		t.Fatalf("expected timeout error when FLUSH reply is dropped by fault rule")
	}
	snap, _ := srvInst.Invoke("get_snapshot", nil)
	st := snap.(map[string]any)["stats"].(ServerStats)
	if st.DroppedFrames == 0 || st.FaultHits == 0 {
		t.Fatalf("expected fault hit and dropped frame > 0, got %+v", st)
	}

	// Verify config file persistence
	if _, err := srvInst.Invoke("save_config_file", json.RawMessage(`{"config":{"host":"127.0.0.1","port":950,"cmdPort":966,"deviceName":"Test-NPort","dataMode":"template","templateFormat":"text","templatePayload":"ACK"}}`)); err != nil {
		t.Fatalf("save_config_file: %v", err)
	}
	reloaded, err := srvInst.Invoke("load_config_file", nil)
	if err != nil {
		t.Fatalf("load_config_file: %v", err)
	}
	rcfg := reloaded.(map[string]any)["config"].(ServerConfig)
	if rcfg.DeviceName != "Test-NPort" || rcfg.DataMode != "template" || rcfg.TemplatePayload != "ACK" {
		t.Fatalf("config reload mismatch: %+v", rcfg)
	}
}
