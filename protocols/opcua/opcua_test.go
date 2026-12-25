package opcua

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
	cfgDir string
}

func (h *testHost) Emit(string, any) {}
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
		t.Fatalf("split: %v", err)
	}
	p, _ := strconv.Atoi(ps)
	return h, p
}

func TestOpcuaCodecAndCrypto(t *testing.T) {
	// NodeId roundtrip.
	nids := []NodeID{
		NumericNodeID(0, 85),
		NumericNodeID(0, 2258),
		NumericNodeID(2, 70001),
		StringNodeID(2, "Simulation/Temperature"),
	}
	for _, want := range nids {
		e := NewEncoder()
		e.NodeID(want)
		d := NewDecoder(e.Bytes())
		got := d.NodeID()
		if d.Err() != nil || got.String() != want.String() {
			t.Fatalf("NodeId roundtrip mismatch: got=%s want=%s err=%v", got, want, d.Err())
		}
	}

	// DateTime FILETIME roundtrip.
	now := time.Date(2026, 12, 20, 15, 50, 0, 123400, time.UTC)
	e := NewEncoder()
	e.DateTime(now)
	dtGot := NewDecoder(e.Bytes()).DateTime()
	if dtGot.Unix() != now.Unix() {
		t.Fatalf("DateTime mismatch: got=%v want=%v", dtGot, now)
	}

	// Basic256Sha256 certs, OPN seal/unseal, P_SHA256 keys, MSG Sign & SignAndEncrypt, password RSA-OAEP.
	srvCert, err := GenerateSelfSignedCert("Srv", "urn:srv")
	if err != nil {
		t.Fatalf("srvCert: %v", err)
	}
	cliCert, err := GenerateSelfSignedCert("Cli", "urn:cli")
	if err != nil {
		t.Fatalf("cliCert: %v", err)
	}
	payload := []byte("OPC UA Binary Basic256Sha256 Test Payload 1234567890!")
	opnWire, err := BuildOPNChunk(0, 1, 42, SecurityPolicyBasic256Sha256, cliCert, &srvCert.PrivateKey.PublicKey, srvCert.Thumbprint, payload)
	if err != nil {
		t.Fatalf("BuildOPNChunk: %v", err)
	}
	po, err := ParseOPNChunk(opnWire, srvCert)
	if err != nil || string(po.Body) != string(payload) || po.ReqID != 42 {
		t.Fatalf("ParseOPNChunk mismatch: %+v err=%v", po, err)
	}

	cn := RandomNonce(32)
	sn := RandomNonce(32)
	ck, sk := DeriveChannelKeys(cn, sn)
	if len(ck.SigningKey) != 32 || len(ck.EncryptingKey) != 32 || len(ck.IV) != 16 || string(ck.SigningKey) == string(sk.SigningKey) {
		t.Fatalf("invalid derived keys")
	}

	for _, mode := range []uint32{SecurityModeSign, SecurityModeSignAndEncrypt} {
		symWire, err := BuildSymChunk("MSG", 'F', 7, 9, 3, 11, mode, &ck, payload)
		if err != nil {
			t.Fatalf("BuildSymChunk(mode=%d): %v", mode, err)
		}
		ps, err := ParseSymChunk(symWire, mode, &ck)
		if err != nil || string(ps.Body) != string(payload) || ps.ChannelID != 7 || ps.TokenID != 9 || ps.ReqID != 11 {
			t.Fatalf("ParseSymChunk(mode=%d): %+v err=%v", mode, ps, err)
		}
	}

	encPW, err := EncryptUserPassword(&srvCert.PrivateKey.PublicKey, "admin123", sn)
	if err != nil {
		t.Fatalf("EncryptUserPassword: %v", err)
	}
	pw, err := DecryptUserPassword(srvCert.PrivateKey, encPW, sn)
	if err != nil || pw != "admin123" {
		t.Fatalf("DecryptUserPassword: got=%q err=%v", pw, err)
	}
}

func TestOpcuaConfigAutoGenerateAndEmptySlices(t *testing.T) {
	dir := t.TempDir()
	h := &testHost{cfgDir: dir}
	f := &factory{}
	inst, err := f.New(core.RoleServer, h)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = inst.Stop() }()
	p := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("expected %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(`{"version":1,"server":{"host":"127.0.0.1","port":4840,"users":[],"nodes":[]}}`), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	fc, err := loadServerFileConfig(p)
	if err != nil || len(fc.Server.Users) != 0 || len(fc.Server.Nodes) != 0 {
		t.Fatalf("expected empty slices preserved, got users=%d nodes=%d err=%v", len(fc.Server.Users), len(fc.Server.Nodes), err)
	}
}

func TestOpcuaNoneAndBasic256Sha256EndToEnd(t *testing.T) {
	srv := NewServer(&testHost{})
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	scfg.SimIntervalMs = 200
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer func() { _ = srv.Stop() }()
	host, port := splitHostPort(t, srv.ListenAddr())

	// 1. SecurityPolicy#None + Anonymous full service exercise.
	cli := NewClient(&testHost{})
	ccfg := DefaultClientConfig()
	ccfg.Host = host
	ccfg.Port = port
	ccfg.SecurityPolicy = "None"
	ccfg.SecurityMode = "None"
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client start None: %v", err)
	}

	eps, err := cli.GetEndpoints()
	if err != nil || len(eps) < 3 {
		t.Fatalf("expected >=3 endpoints, got %+v err=%v", eps, err)
	}

	br, err := cli.Browse("ns=2;s=Simulation", 50)
	if err != nil {
		t.Fatalf("Browse Simulation: %v", err)
	}
	refs, _ := br["refs"].([]map[string]any)
	if len(refs) < 5 {
		t.Fatalf("expected >=5 refs under Simulation, got %+v", refs)
	}

	// Read / Write / TypeMismatch / ReadOnly.
	if _, err := cli.Write("ns=2;s=Simulation/Setpoint", "Double", "42.5"); err != nil {
		t.Fatalf("Write Setpoint: %v", err)
	}
	rd, err := cli.Read("ns=2;s=Simulation/Setpoint", AttrValue)
	if err != nil || fmt.Sprint(rd["value"]) != "42.5" {
		t.Fatalf("Read Setpoint = %+v err=%v", rd, err)
	}
	if _, err := cli.Write("ns=2;s=Simulation/Setpoint", "Int32", "10"); err == nil {
		t.Fatalf("expected BadTypeMismatch writing Int32 into Double")
	}
	if _, err := cli.Write("ns=2;s=Simulation/CycleId", "UInt32", "99"); err == nil {
		t.Fatalf("expected BadNotWritable on CycleId")
	}

	// Method Call: Add(12.5, 7.5) -> 20.
	callRes, err := cli.CallMethod("ns=2;s=Simulation", "ns=2;s=Simulation/Add", []struct {
		DataType string `json:"dataType"`
		Value    string `json:"value"`
	}{
		{DataType: "Double", Value: "12.5"},
		{DataType: "Double", Value: "7.5"},
	})
	if err != nil || !strings.Contains(fmt.Sprint(callRes["outputs"]), "20") {
		t.Fatalf("Call Add failed: %+v err=%v", callRes, err)
	}

	// HistoryRead.
	hRes, err := cli.HistoryRead("ns=2;s=Simulation/Setpoint", 10)
	if err != nil || hRes["count"].(int) < 2 {
		t.Fatalf("HistoryRead failed: %+v err=%v", hRes, err)
	}

	// Subscription + MonitoredItem + async Publish DataChangeNotification.
	subID, err := cli.CreateSubscription(200)
	if err != nil {
		t.Fatalf("CreateSubscription: %v", err)
	}
	if _, err := cli.AddMonitoredItem(subID, "ns=2;s=Simulation/Temperature", 0); err != nil {
		t.Fatalf("AddMonitoredItem: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(cli.ListChanges()) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(cli.ListChanges()) == 0 {
		t.Fatalf("expected at least one DataChangeNotification")
	}
	_ = cli.Stop()

	// 2. Basic256Sha256 SignAndEncrypt + UserNameIdentityToken (RSA-OAEP encrypted password).
	secCli := NewClient(&testHost{})
	sc := DefaultClientConfig()
	sc.Host = host
	sc.Port = port
	sc.SecurityPolicy = "Basic256Sha256"
	sc.SecurityMode = "SignAndEncrypt"
	sc.AuthMode = "username"
	sc.Username = "admin"
	sc.Password = "admin123"
	if err := secCli.Start(sc); err != nil {
		t.Fatalf("secure client SignAndEncrypt start: %v", err)
	}
	srd, err := secCli.Read("ns=2;s=Simulation/DeviceMode", AttrValue)
	if err != nil || fmt.Sprint(srd["value"]) != "AUTO" {
		t.Fatalf("secure Read DeviceMode = %+v err=%v", srd, err)
	}
	_ = secCli.Stop()

	// 3. Basic256Sha256 Sign + wrong password rejected!
	badCli := NewClient(&testHost{})
	bc := DefaultClientConfig()
	bc.Host = host
	bc.Port = port
	bc.SecurityPolicy = "Basic256Sha256"
	bc.SecurityMode = "Sign"
	bc.AuthMode = "username"
	bc.Username = "admin"
	bc.Password = "wrong"
	if err := badCli.Start(bc); err == nil {
		_ = badCli.Stop()
		t.Fatalf("expected BadUserAccessDenied on wrong password")
	}
}

func TestOpcuaSessionFaultAndReconnect(t *testing.T) {
	srv := NewServer(&testHost{})
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("start: %v", err)
	}
	addr := srv.ListenAddr()

	// Raw test: ReadRequest without Session MUST return ServiceFault (397) BadSessionIdInvalid.
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_, _ = raw.Write(BuildHEL(HelloMessage{ReceiveBufferSize: 65536, SendBufferSize: 65536, EndpointURL: "opc.tcp://" + addr}))
	_, _ = ReadUACPFrame(raw, 16*1024*1024)
	opn := NewEncoder()
	opn.NodeID(NumericNodeID(0, IDOpenSecureChannelReq))
	opn.RequestHeader(NumericNodeID(0, 0), 1, 5000)
	opn.Uint32(0)
	opn.Uint32(TokenReqIssue)
	opn.Uint32(SecurityModeNone)
	opn.ByteString(nil)
	opn.Uint32(60000)
	opnWire, _ := BuildOPNChunk(0, 1, 1, SecurityPolicyNone, nil, nil, nil, opn.Bytes())
	_, _ = raw.Write(opnWire)
	rf, _ := ReadUACPFrame(raw, 16*1024*1024)
	po, _ := ParseOPNChunk(rf.Raw, nil)
	d := NewDecoder(po.Body)
	_ = d.NodeID()
	_, _ = d.ResponseHeader()
	_ = d.Uint32()
	chID := d.Uint32()
	tokID := d.Uint32()

	rd := NewEncoder()
	rd.NodeID(NumericNodeID(0, IDReadReq))
	rd.RequestHeader(NumericNodeID(0, 0), 2, 5000)
	rd.Float64(0)
	rd.Uint32(2)
	rd.Int32(1)
	rd.NodeID(NumericNodeID(0, NodeServerStatusState))
	rd.Uint32(AttrValue)
	rd.String("")
	rd.QualifiedName(QualifiedName{})
	sym, _ := BuildSymChunk("MSG", 'F', chID, tokID, 2, 2, SecurityModeNone, nil, rd.Bytes())
	_, _ = raw.Write(sym)
	mf, err := ReadUACPFrame(raw, 16*1024*1024)
	if err != nil {
		t.Fatalf("read fault: %v", err)
	}
	ps, _ := ParseSymChunk(mf.Raw, SecurityModeNone, nil)
	fd := NewDecoder(ps.Body)
	ftid := fd.NodeID()
	_, fst := fd.ResponseHeader()
	_ = raw.Close()
	if ftid.Num != IDServiceFault || fst != StatusBadSessionIdInvalid {
		t.Fatalf("expected ServiceFault BadSessionIdInvalid, got tid=%d status=0x%08X", ftid.Num, fst)
	}

	// Disconnect detection & auto-reconnect.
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
		t.Fatalf("restart: %v", err)
	}
	defer func() { _ = srv.Stop() }()
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().State == "connected" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("expected OPC UA auto-reconnect, got state=%s err=%s", cli.Status().State, cli.Status().LastError)
}

func TestOpcuaPollToggleAndDelete(t *testing.T) {
	cli := NewClient(&testHost{})
	tasks := cli.SetPolls([]PollTask{
		{ID: "p1", Enabled: true, NodeID: "ns=2;s=Simulation/Temperature", IntervalMs: 500},
		{ID: "p2", Enabled: true, NodeID: "ns=2;s=Simulation/Setpoint", IntervalMs: 500},
	})
	if len(tasks) != 2 {
		t.Fatalf("expected 2 polls, got %d", len(tasks))
	}
	if !cli.TogglePoll("p1", false) {
		t.Fatal("expected TogglePoll p1 to match")
	}
	if cli.TogglePoll("missing", false) {
		t.Fatal("expected TogglePoll missing to return false")
	}
	for _, tk := range cli.ListPolls() {
		if tk.ID == "p1" && tk.Enabled {
			t.Fatal("expected p1 disabled")
		}
		if tk.ID == "p2" && !tk.Enabled {
			t.Fatal("expected p2 still enabled")
		}
	}
	if !cli.DeletePoll("p1") {
		t.Fatal("expected DeletePoll p1 to match")
	}
	if cli.DeletePoll("p1") {
		t.Fatal("expected second DeletePoll p1 to return false")
	}
	got := cli.ListPolls()
	if len(got) != 1 || got[0].ID != "p2" {
		t.Fatalf("expected only p2 remaining, got %+v", got)
	}
}

func TestOpcuaDefaultCertsAndDiscoveryOnlyWhenNoneDisabled(t *testing.T) {
	dir := t.TempDir()
	sh := &testHost{cfgDir: dir}
	ch := &testHost{cfgDir: dir}

	// 1. Default server/client certs are persisted and reused across restarts.
	srv1 := NewServer(sh)
	cli1 := NewClient(ch)
	srv2 := NewServer(sh)
	cli2 := NewClient(ch)
	if string(srv1.cert.Thumbprint) != string(srv2.cert.Thumbprint) {
		t.Fatal("expected persisted default server cert reused across restarts")
	}
	if string(cli1.cert.Thumbprint) != string(cli2.cert.Thumbprint) {
		t.Fatal("expected persisted default client cert reused across restarts")
	}
	for _, rel := range []string{
		filepath.Join("opcua-certs", "server-cert.pem"),
		filepath.Join("opcua-certs", "server-key.pem"),
		filepath.Join("opcua-certs", "client-cert.pem"),
		filepath.Join("opcua-certs", "client-key.pem"),
	} {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			t.Fatalf("expected default cert file %s: %v", rel, err)
		}
	}

	// 2. When AllowNone=false and AllowBasic256Sha256=true:
	//    - Basic256Sha256 + Sign + username/password connects cleanly
	//    - CreateSession over None is rejected with BadSecurityPolicyRejected
	//    - Server logs ACK TX frames with non-empty Fields
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	scfg.AllowNone = false
	scfg.AllowBasic256Sha256 = true
	if err := srv1.Start(scfg); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = srv1.Stop() }()
	host, port := splitHostPort(t, srv1.ListenAddr())

	ccfg := DefaultClientConfig()
	ccfg.Host = host
	ccfg.Port = port
	ccfg.SecurityPolicy = "Basic256Sha256"
	ccfg.SecurityMode = "Sign"
	ccfg.AuthMode = "username"
	ccfg.Username = "admin"
	ccfg.Password = "admin123"
	if err := cli1.Start(ccfg); err != nil {
		t.Fatalf("Basic256Sha256 Sign connect failed with AllowNone=false: %v", err)
	}
	_ = cli1.Stop()

	noneCli := NewClient(&testHost{})
	nc := DefaultClientConfig()
	nc.Host = host
	nc.Port = port
	nc.SecurityPolicy = "None"
	nc.SecurityMode = "None"
	if err := noneCli.Start(nc); err == nil || !strings.Contains(err.Error(), "BadSecurityPolicyRejected") {
		_ = noneCli.Stop()
		t.Fatalf("expected None CreateSession rejected with BadSecurityPolicyRejected, got %v", err)
	}

	// Verify server logged TX ACK with non-empty Fields.
	sh.mu.Lock()
	foundAck := false
	for _, l := range sh.logs {
		if l.Direction == core.DirTX && l.FC == "ACK" {
			foundAck = true
			if len(l.Fields) == 0 {
				sh.mu.Unlock()
				t.Fatal("server TX ACK had empty Fields")
			}
		}
	}
	sh.mu.Unlock()
	if !foundAck {
		t.Fatal("expected server TX ACK log")
	}

	// 3. discoverServerCert surfaces real UACP ERR code & reason (never "<nil>").
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = ReadUACPFrame(conn, 16*1024*1024) // HEL
		_, _ = conn.Write(BuildACK(AckMessage{ReceiveBufferSize: 65536, SendBufferSize: 65536, MaxMessageSize: 16 * 1024 * 1024}))
		_, _ = ReadUACPFrame(conn, 16*1024*1024) // OPN
		_, _ = conn.Write(BuildERR(StatusBadSecurityPolicyRej, "SecurityPolicy#None disabled"))
	}()
	eh, ep := splitHostPort(t, ln.Addr().String())
	ecfg := DefaultClientConfig()
	ecfg.Host = eh
	ecfg.Port = ep
	_, _, derr := NewClient(&testHost{}).discoverServerCert(ecfg)
	if derr == nil || strings.Contains(derr.Error(), "<nil>") || !strings.Contains(derr.Error(), "BadSecurityPolicyRejected") || !strings.Contains(derr.Error(), "SecurityPolicy#None disabled") {
		t.Fatalf("expected detailed UACP ERR message, got %v", derr)
	}
}
