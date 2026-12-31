package sqlserver

import (
	"bytes"
	"encoding/json"
	"net"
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

func (h *testHost) Emit(string, any)     {}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }
func (h *testHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}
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
	tx, rx := 0, 0
	for i, l := range logs {
		if l.Direction == core.DirTX {
			tx++
		} else if l.Direction == core.DirRX {
			rx++
		} else {
			continue
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q has EMPTY Fields", label, i, l.Direction, l.FC)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s fc=%q field[%d] has empty Name", label, i, l.Direction, l.FC, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected TX>0 and RX>0, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestPasswordMangleRoundTripAndRedaction(t *testing.T) {
	secret := "ProtoSim123!中文"
	chgSecret := "NewSecret#456"
	mangled := manglePassword(secret)
	if len(mangled) == 0 {
		t.Fatal("mangled password empty")
	}
	if got := unmanglePassword(mangled); got != secret {
		t.Fatalf("password round-trip mismatch: got %q want %q", got, secret)
	}
	// Verify involution on raw bytes directly (nibble-swap + XOR 0xA5).
	raw := encodeUTF16LE("A") // 0x41, 0x00
	enc := manglePassword("A")
	want0 := byte((((0x41 << 4) & 0xFF) | (0x41 >> 4)) ^ 0xA5)
	want1 := byte((((0x00 << 4) & 0xFF) | (0x00 >> 4)) ^ 0xA5)
	if enc[0] != want0 || enc[1] != want1 {
		t.Fatalf("unexpected mangled bytes for 'A': got %X want [%02X %02X] (plain=%X)", enc, want0, want1, raw)
	}

	// Build a LOGIN7 packet split across small packets to test multi-packet redaction too.
	l7Payload := encodeLogin7(Login7{
		TDSVersion:     TDSVer74,
		PacketSize:     512,
		UserName:       "sa",
		Password:       secret,
		ChangePassword: chgSecret,
		Database:       "demo",
		HostName:       "host-a",
		AppName:        strings.Repeat("App", 180), // forces multi-packet split at PacketSize=512
	})
	msg := makeTDSMessage(TypeLogin7, 0, 512, l7Payload)
	if msg.PacketCount < 2 {
		t.Fatalf("expected multi-packet LOGIN7, got %d packets", msg.PacketCount)
	}
	rawHex, redacted := MaskTDSMessageForLog(msg)
	if !redacted {
		t.Fatal("expected LOGIN7 rawHex to be marked redacted")
	}
	mangledHex := core.FormatHexBytes(mangled)
	chgMangledHex := core.FormatHexBytes(manglePassword(chgSecret))
	if strings.Contains(rawHex, mangledHex) {
		t.Fatalf("LOGIN7 rawHex leaked mangled password bytes: %s", mangledHex)
	}
	if strings.Contains(rawHex, chgMangledHex) {
		t.Fatalf("LOGIN7 rawHex leaked mangled ChangePassword bytes: %s", chgMangledHex)
	}
	if strings.Contains(rawHex, secret) {
		t.Fatal("LOGIN7 rawHex leaked plaintext password")
	}

	fields := DescribeTDSMessage(msg, false)
	foundPass := false
	foundChg := false
	for _, f := range fields {
		if strings.Contains(f.Value, secret) || strings.Contains(f.Raw, secret) {
			t.Fatalf("field %s leaked password", f.Name)
		}
		if strings.Contains(f.Value, chgSecret) || strings.Contains(f.Raw, chgSecret) {
			t.Fatalf("field %s leaked ChangePassword", f.Name)
		}
		if f.Name == "LOGIN7.Password" {
			foundPass = true
			if f.Raw != RedactedPlaceholder {
				t.Fatalf("LOGIN7.Password raw must be %q, got %q", RedactedPlaceholder, f.Raw)
			}
		}
		if f.Name == "LOGIN7.ChangePassword" {
			foundChg = true
			if f.Raw != RedactedPlaceholder {
				t.Fatalf("LOGIN7.ChangePassword raw must be %q, got %q", RedactedPlaceholder, f.Raw)
			}
		}
	}
	if !foundPass || !foundChg {
		t.Fatalf("expected Password and ChangePassword fields, got pass=%v chg=%v", foundPass, foundChg)
	}
}

func TestMultiPacketReassembly(t *testing.T) {
	sqlText := "SELECT N'" + strings.Repeat("TDS-PACKET-SPLIT-", 80) + "' AS big_text"
	payload := encodeSQLBatch(sqlText, 0x1234)
	wire := encodeTDSMessage(TypeSQLBatch, 55, 512, payload)
	if len(wire) <= 512 {
		t.Fatalf("expected multi-packet wire > 512 bytes, got %d", len(wire))
	}
	// Verify first packet has ResetConnection? No, normal (0x00), final has EOM (0x01).
	if wire[1]&StatusEOM != 0 {
		t.Fatal("first packet must not have EOM bit set")
	}
	// Set ResetConnection bit (0x08) on first packet WITHOUT EOM to prove EOM uses bitmask, not != 0.
	wire[1] |= StatusResetConn

	msg, err := readTDSMessage(bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("readTDSMessage failed: %v", err)
	}
	if msg.PacketCount < 2 {
		t.Fatalf("expected >=2 packets, got %d", msg.PacketCount)
	}
	gotSQL, hdr, err := decodeSQLBatch(msg.Payload)
	if err != nil {
		t.Fatalf("decodeSQLBatch failed: %v", err)
	}
	if !hdr.Present || hdr.TransDescr != 0x1234 {
		t.Fatalf("ALL_HEADERS mismatch: %+v", hdr)
	}
	if gotSQL != sqlText {
		t.Fatalf("reassembled SQL mismatch: got len %d want len %d", len(gotSQL), len(sqlText))
	}
}

func TestSQLEngineCRUDAndTypes(t *testing.T) {
	eng := newSQLEngine("TestSQL 2022")

	// Built-in system functions
	r := eng.Execute("demo", 77, "SELECT @@VERSION, @@SPID, DB_NAME(), 1 AS one")
	if r.ErrorMsg != "" || len(r.Rows) != 1 || r.Rows[0][1] != "77" || r.Rows[0][2] != "demo" || r.Rows[0][3] != "1" {
		t.Fatalf("unexpected system func result: %+v", r)
	}

	// sys.tables
	r = eng.Execute("demo", 77, "SELECT * FROM sys.tables")
	if r.ErrorMsg != "" || len(r.Rows) < 2 {
		t.Fatalf("expected employees and sensors in demo, got %+v", r)
	}

	// USE master
	r = eng.Execute("demo", 77, "USE master")
	if r.ErrorMsg != "" || r.DBChanged != "master" {
		t.Fatalf("USE master failed: %+v", r)
	}

	// CREATE / INSERT / SELECT / UPDATE / DELETE / DROP
	r = eng.Execute("demo", 77, "CREATE TABLE devices (id INT, name NVARCHAR(50), val FLOAT, active BIT, price DECIMAL(10,2), uid UNIQUEIDENTIFIER, ts DATETIME)")
	if r.ErrorMsg != "" {
		t.Fatalf("CREATE failed: %+v", r)
	}
	r = eng.Execute("demo", 77, "INSERT INTO devices (id, name, val, active, price, uid, ts) VALUES (1, N'PLC-1', 36.5, 1, 99.95, NEWID(), GETDATE())")
	if r.ErrorMsg != "" || r.RowsAffected != 1 {
		t.Fatalf("INSERT failed: %+v", r)
	}
	r = eng.Execute("demo", 77, "SELECT * FROM devices WHERE id = 1")
	if r.ErrorMsg != "" || len(r.Rows) != 1 || r.Rows[0][1] != "PLC-1" {
		t.Fatalf("SELECT failed: %+v", r)
	}
	r = eng.Execute("demo", 77, "UPDATE devices SET name = N'PLC-2' WHERE id = 1")
	if r.ErrorMsg != "" || r.RowsAffected != 1 {
		t.Fatalf("UPDATE failed: %+v", r)
	}
	r = eng.Execute("demo", 77, "SELECT name FROM devices WHERE id = 1")
	if r.Rows[0][0] != "PLC-2" {
		t.Fatalf("expected updated name PLC-2, got %+v", r.Rows)
	}
	r = eng.Execute("demo", 77, "DELETE FROM devices WHERE id = 1")
	if r.ErrorMsg != "" || r.RowsAffected != 1 {
		t.Fatalf("DELETE failed: %+v", r)
	}
	r = eng.Execute("demo", 77, "DROP TABLE devices")
	if r.ErrorMsg != "" {
		t.Fatalf("DROP failed: %+v", r)
	}
}

func TestEndToEndFlowFaultInjectionAndFields(t *testing.T) {
	port := freePort(t)
	sh := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	// Verify standalone plugin config file path via factory.
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatal("sqlserver plugin not registered")
	}
	cp, ok := f.(core.ConfigProvider)
	if !ok || cp.DefaultConfigFileName(core.RoleServer) != "sqlserver-server.json" {
		t.Fatal("expected ConfigProvider with sqlserver-server.json")
	}

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client start: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// 1. SQL_BATCH SELECT employees (tests INTN, NVARCHAR, BIGVARCHR, DECIMALN, BITN, GUID, DATETIMEN)
	res, err := cli.Query("SELECT * FROM employees")
	if err != nil {
		t.Fatalf("Query employees failed: %v", err)
	}
	if res.Error != "" || len(res.Columns) != 7 || len(res.Rows) != 4 {
		t.Fatalf("unexpected employees result: %+v", res)
	}
	if res.Rows[3][1] != "张伟" {
		t.Fatalf("expected UTF-16LE NVARCHAR 张伟, got %q", res.Rows[3][1])
	}

	// 2. RPC sp_executesql (by ProcID=10)
	rpcRes, err := cli.ExecRPC("sp_executesql", "SELECT id, tag, temp FROM sensors WHERE id = @id", []RPCParamInput{
		{Name: "@id", Type: "int", Value: "2"},
	}, true)
	if err != nil {
		t.Fatalf("RPC sp_executesql failed: %v", err)
	}
	if rpcRes.Error != "" || len(rpcRes.Rows) != 1 || rpcRes.Rows[0][1] != "Chiller-T2" {
		t.Fatalf("unexpected RPC result: %+v", rpcRes)
	}
	if rpcRes.ReturnStatus == nil || *rpcRes.ReturnStatus != 0 {
		t.Fatalf("expected RETURNSTATUS 0, got %v", rpcRes.ReturnStatus)
	}

	// 3. RPC sp_reset_connection
	resetRes, err := cli.ExecRPC("sp_reset_connection", "", nil, false)
	if err != nil || resetRes.Error != "" {
		t.Fatalf("sp_reset_connection failed: res=%+v err=%v", resetRes, err)
	}

	// 4. ATTENTION cancel (idle)
	attnRes, err := cli.SendAttention()
	if err != nil || !strings.Contains(attnRes.DoneStatus, "ATTN") {
		t.Fatalf("expected DONE_ATTN, got res=%+v err=%v", attnRes, err)
	}

	// 5. ERROR Token fault injection
	gov := srv.GetConfig().Governance
	gov.FaultRules = []core.FaultRule{
		{ID: "err-1", Enabled: true, Op: "SQL_BATCH", Action: core.FaultErrorCode, ErrorCode: "54321", Remaining: 1, Note: "Simulated TDS fault"},
	}
	srv.ApplyGovernance(gov)
	fRes, err := cli.Query("SELECT 1")
	if err != nil {
		t.Fatalf("fault-injected Query transport error: %v", err)
	}
	if fRes.ErrorNum != 54321 || !strings.Contains(fRes.Error, "Simulated TDS fault") {
		t.Fatalf("expected injected ERROR #54321, got %+v", fRes)
	}

	// 6. Verify all server and client TX/RX logs have non-empty Fields and redacted passwords.
	assertAllTXRXFields(t, "server", sh.snapshot())
	assertAllTXRXFields(t, "client", ch.snapshot())
	for _, l := range append(sh.snapshot(), ch.snapshot()...) {
		if strings.Contains(l.RawHex, core.FormatHexBytes(manglePassword(DefaultClientConfig().Password))) {
			t.Fatal("wire log leaked mangled LOGIN7 password")
		}
		if strings.Contains(l.Summary, DefaultClientConfig().Password) {
			t.Fatal("log summary leaked plaintext password")
		}
	}

	// 7. Verify English i18n mode emits English logs/errors cleanly.
	prevLang := core.GetLanguage()
	core.SetLanguage(core.LangEnUS)
	defer core.SetLanguage(prevLang)
	enHost := &testHost{dir: t.TempDir()}
	enSrv := NewServer(enHost)
	enCfg := DefaultServerConfig()
	enCfg.Host = "127.0.0.1"
	enCfg.Port = freePort(t)
	if err := enSrv.Start(enCfg); err != nil {
		t.Fatalf("en server start: %v", err)
	}
	_ = enSrv.Stop()
	var sawStartEN, sawStopEN bool
	for _, l := range enHost.snapshot() {
		if l.FC == "START" && strings.Contains(l.Summary, "started") {
			sawStartEN = true
		}
		if l.FC == "STOP" && strings.Contains(l.Summary, "stopped") {
			sawStopEN = true
		}
	}
	if !sawStartEN || !sawStopEN {
		t.Fatalf("expected English START/STOP logs, got %+v", enHost.snapshot())
	}
}

func TestIdleDisconnectReconnectAndPromptStop(t *testing.T) {
	port := freePort(t)
	sh1 := &testHost{dir: t.TempDir()}
	ch := &testHost{dir: t.TempDir()}

	srv1 := NewServer(sh1)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	if err := srv1.Start(scfg); err != nil {
		t.Fatalf("srv1 start: %v", err)
	}

	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		_ = srv1.Stop()
		t.Fatalf("cli start: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// Verify Stop() finishes well under 2s while client is open and idle.
	done := make(chan error, 1)
	go func() { done <- srv1.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv1 stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server Stop() took >2s with open client connection")
	}

	// Verify idle disconnect detected & DISCONNECT SYS logged.
	deadline := time.Now().Add(2500 * time.Millisecond)
	sawDisc := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "DISC") {
				sawDisc = true
				break
			}
		}
		if sawDisc {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !sawDisc {
		t.Fatalf("client did not emit DISCONNECT SYS log on idle server stop; logs=%+v", ch.snapshot())
	}

	// Restart server on same port and verify auto-reconnect succeeds.
	sh2 := &testHost{dir: t.TempDir()}
	srv2 := NewServer(sh2)
	if err := srv2.Start(scfg); err != nil {
		t.Fatalf("srv2 start: %v", err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(5 * time.Second)
	sawReconn := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), "RECONN") && !l.IsError {
				sawReconn = true
				break
			}
		}
		if sawReconn {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawReconn {
		t.Fatalf("client did not auto-reconnect; logs=%+v", ch.snapshot())
	}

	// Also verify plugin JSON interface for config persistence.
	f, _ := core.Lookup(ProtocolID)
	inst, err := f.New(core.RoleServer, &testHost{dir: t.TempDir()})
	if err != nil {
		t.Fatalf("plugin New server: %v", err)
	}
	snap, err := inst.Invoke("get_snapshot", nil)
	if err != nil {
		t.Fatalf("get_snapshot: %v", err)
	}
	raw, _ := json.Marshal(snap)
	if !strings.Contains(string(raw), "sqlserver-server.json") {
		t.Fatalf("expected configPath with sqlserver-server.json in snapshot: %s", string(raw))
	}
}
