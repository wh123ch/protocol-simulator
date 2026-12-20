package snmp

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct{}

func (testHost) Emit(string, any)     {}
func (testHost) Log(core.FrameLog)    {}
func (testHost) NotifyStopped(string) {}
func (testHost) ConfigDir() string    { return "" }

func TestSNMPConfigAndBER(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ServerConfigFileName)
	cfg := DefaultServerConfig()
	cfg.OIDs = []MIBObject{}
	if err := saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: cfg}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadServerFileConfig(p)
	if err != nil || len(loaded.Server.OIDs) != 0 {
		t.Fatalf("empty OIDs not preserved: %+v err=%v", loaded.Server.OIDs, err)
	}

	b, err := encodeOID("1.3.6.1.4.1.99999.2.0")
	if err != nil {
		t.Fatal(err)
	}
	tlv, _, err := decodeTLV(b, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeOID(tlv.Value)
	if err != nil || got != "1.3.6.1.4.1.99999.2.0" {
		t.Fatalf("OID roundtrip mismatch: %s err=%v", got, err)
	}
}

func TestSNMPv1v2cv3AndTrapInform(t *testing.T) {
	srv := NewServer(testHost{})
	sc := DefaultServerConfig()
	sc.Host, sc.Port = "127.0.0.1", 0
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	h, ps, _ := net.SplitHostPort(srv.ListenAddr())
	port, _ := strconv.Atoi(ps)

	// v2c read-only Get + Bulk + Walk + Set denied
	cli := NewClient(testHost{})
	if err := cli.Start(ClientConfig{Host: h, Port: port, TrapPort: 0, Version: "v2c", Community: "public", RequestTimeoutMs: 3000}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	res, err := cli.DoOp("get", "1.3.6.1.2.1.1.1.0", "", "", 0)
	if err != nil || !strings.Contains(res["varBinds"].([]map[string]any)[0]["value"].(string), "ProtoSim") {
		t.Fatalf("v2c Get failed: %+v err=%v", res, err)
	}
	bulk, err := cli.DoOp("getbulk", "1.3.6.1.2.1.1", "", "", 4)
	if err != nil || len(bulk["varBinds"].([]map[string]any)) != 4 {
		t.Fatalf("v2c GetBulk failed: %+v err=%v", bulk, err)
	}
	walk, err := cli.DoOp("walk", "1.3.6.1.2.1.1", "", "", 0)
	if err != nil || len(walk["varBinds"].([]map[string]any)) < 5 {
		t.Fatalf("v2c Walk failed: %+v err=%v", walk, err)
	}
	roSet, err := cli.DoOp("set", "1.3.6.1.2.1.1.5.0", "STRING", "denied", 0)
	if err != nil || roSet["errorStatus"] != "authorizationError" {
		t.Fatalf("expected authorizationError for public Set, got %+v err=%v", roSet, err)
	}

	// TrapV2 & InformRequest ACK
	_, thp, _ := net.SplitHostPort(cli.TrapListenAddr())
	trapTarget := net.JoinHostPort("127.0.0.1", thp)
	acked, err := srv.SendTrapOrInform(trapTarget, "1.3.6.1.4.1.99999.0.99", "1.3.6.1.4.1.99999.3.0", "ALARM", true)
	if err != nil || !acked {
		t.Fatalf("Inform failed: acked=%v err=%v", acked, err)
	}
	time.Sleep(50 * time.Millisecond)
	if tr := cli.ListTraps(); len(tr) == 0 || !strings.Contains(tr[0].VarBinds, "ALARM") {
		t.Fatalf("expected received Inform, got %+v", tr)
	}

	// v3 USM Engine Discovery + SHA256 + AES-128-CFB Get/Set
	cli3 := NewClient(testHost{})
	if err := cli3.Start(ClientConfig{
		Host: h, Port: port, TrapPort: -1, Version: "v3",
		UserName: "simuser", AuthProto: "SHA256", AuthPass: "AuthPass1234",
		PrivProto: "AES128", PrivPass: "PrivPass1234", RequestTimeoutMs: 3000,
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli3.Stop() }()
	set3, err := cli3.DoOp("set", "1.3.6.1.2.1.1.5.0", "STRING", "AgentV3", 0)
	if err != nil || set3["errorStatus"] != "noError" {
		t.Fatalf("v3 authPriv Set failed: %+v err=%v", set3, err)
	}
	get3, err := cli3.DoOp("get", "1.3.6.1.2.1.1.5.0", "", "", 0)
	if err != nil || get3["varBinds"].([]map[string]any)[0]["value"].(string) != "AgentV3" {
		t.Fatalf("v3 authPriv Get mismatch: %+v err=%v", get3, err)
	}

	// Wrong password must fail with usmStatsWrongDigests Report
	cliBad := NewClient(testHost{})
	if err := cliBad.Start(ClientConfig{
		Host: h, Port: port, TrapPort: -1, Version: "v3",
		UserName: "simuser", AuthProto: "SHA256", AuthPass: "WrongPass!",
		PrivProto: "AES128", PrivPass: "PrivPass1234", RequestTimeoutMs: 2000,
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliBad.Stop() }()
	if _, err := cliBad.DoOp("get", "1.3.6.1.2.1.1.1.0", "", "", 0); err == nil {
		t.Fatalf("expected v3 wrong password failure")
	}
}
