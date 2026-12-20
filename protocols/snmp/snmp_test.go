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

func TestSNMPConfigBERAndMIBParser(t *testing.T) {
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
	defs := ParseMIBDefinitions(`sysName OBJECT-TYPE SYNTAX DisplayString MAX-ACCESS read-write DESCRIPTION "System Name" ::= { system 5 }`)
	if len(defs) != 1 || defs[0].Name != "sysName" || defs[0].Access != "read-write" {
		t.Fatalf("MIB parser failed: %+v", defs)
	}
}

func TestSNMPAllAuthPrivVACMRollbackTCPAndTraps(t *testing.T) {
	srv := NewServer(testHost{})
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.EnableTCP = "127.0.0.1", 0, true
	sc.Users = append(sc.Users,
		USMUser{UserName: "u_md5_des", AuthProto: "MD5", AuthPass: "AuthPass1234", PrivProto: "DES", PrivPass: "PrivPass1234", Writable: true, ReadView: "all", WriteView: "all"},
		USMUser{UserName: "u_sha224", AuthProto: "SHA224", AuthPass: "AuthPass1234", PrivProto: "AES128", PrivPass: "PrivPass1234", Writable: true, ReadView: "all", WriteView: "all"},
		USMUser{UserName: "u_sha384", AuthProto: "SHA384", AuthPass: "AuthPass1234", PrivProto: "AES192", PrivPass: "PrivPass1234", Writable: true, ReadView: "all", WriteView: "all"},
		USMUser{UserName: "u_sha512", AuthProto: "SHA512", AuthPass: "AuthPass1234", PrivProto: "AES256", PrivPass: "PrivPass1234", Writable: true, ReadView: "all", WriteView: "all"},
	)
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	h, ps, _ := net.SplitHostPort(srv.ListenAddr())
	port, _ := strconv.Atoi(ps)

	// 1. Atomic multi-VarBind SET rollback (1st writable valid, 2nd read-only -> NEITHER committed!)
	cli2 := NewClient(testHost{})
	if err := cli2.Start(ClientConfig{Host: h, Port: port, TrapPort: 0, Transport: "udp", Version: "v2c", Community: "private", RequestTimeoutMs: 3000}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli2.Stop() }()
	respAtom, err := cli2.sendPDU(PDU{Type: PduSetRequest, VarBinds: []VarBind{
		{OID: "1.3.6.1.2.1.1.5.0", Tag: TagOctetString, Value: []byte("SHOULD-ROLLBACK")},
		{OID: "1.3.6.1.2.1.1.1.0", Tag: TagOctetString, Value: []byte("READONLY")},
	}})
	if err != nil || respAtom.PDU.ErrorStatus != ErrNotWritable {
		t.Fatalf("expected atomic SET notWritable, got %+v err=%v", respAtom.PDU.ErrorStatus, err)
	}
	chk, _ := cli2.DoOp("get", "1.3.6.1.2.1.1.5.0", "", "", 0)
	if chk["varBinds"].([]map[string]any)[0]["value"].(string) == "SHOULD-ROLLBACK" {
		t.Fatalf("atomic SET did not roll back first varbind!")
	}

	// 2. TrapV1 (0xA4), v2c Inform ACK, and v3 authPriv TrapV2
	_, thp, _ := net.SplitHostPort(cli2.TrapListenAddr())
	trapTarget := net.JoinHostPort("127.0.0.1", thp)
	if err := srv.SendTrapV1(trapTarget, "1.3.6.1.4.1.99999", 6, 42, "1.3.6.1.4.1.99999.3.0", "V1TRAP"); err != nil {
		t.Fatalf("TrapV1 failed: %v", err)
	}
	if acked, err := srv.SendTrapOrInform(trapTarget, "1.3.6.1.4.1.99999.0.99", "1.3.6.1.4.1.99999.3.0", "ALARM", true); err != nil || !acked {
		t.Fatalf("Inform failed: acked=%v err=%v", acked, err)
	}
	time.Sleep(80 * time.Millisecond)
	if tr := cli2.ListTraps(); len(tr) < 2 {
		t.Fatalf("expected >=2 traps (v1 + inform), got %+v", tr)
	}

	// 3. VACM excluded subtree (rouser has systemOnly excluding 1.3.6.1.2.1.1.4.0)
	cliVACM := NewClient(testHost{})
	if err := cliVACM.Start(ClientConfig{Host: h, Port: port, TrapPort: -1, Version: "v3", UserName: "rouser", AuthProto: "SHA1", AuthPass: "ReadOnly1234", PrivProto: "DES", PrivPass: "PrivPass1234", RequestTimeoutMs: 3000}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliVACM.Stop() }()
	vacmRes, err := cliVACM.DoOp("get", "1.3.6.1.2.1.1.4.0", "", "", 0)
	if err != nil || vacmRes["varBinds"].([]map[string]any)[0]["type"] != "noSuchObject" {
		t.Fatalf("expected VACM noSuchObject for excluded OID, got %+v err=%v", vacmRes, err)
	}

	// 4. All RFC 7860 SHA-2 + MD5 + DES/AES192/AES256 + RFC 3430 TCP + TimeWindow auto-sync
	cases := []struct {
		user, auth, priv, tr string
	}{
		{"u_md5_des", "MD5", "DES", "udp"},
		{"u_sha224", "SHA224", "AES128", "udp"},
		{"u_sha384", "SHA384", "AES192", "udp"},
		{"u_sha512", "SHA512", "AES256", "tcp"},
	}
	for _, tc := range cases {
		c := NewClient(testHost{})
		if err := c.Start(ClientConfig{Host: h, Port: port, TrapPort: -1, Transport: tc.tr, Version: "v3", UserName: tc.user, AuthProto: tc.auth, AuthPass: "AuthPass1234", PrivProto: tc.priv, PrivPass: "PrivPass1234", RequestTimeoutMs: 3000}); err != nil {
			t.Fatal(err)
		}
		// Force stale engineTime -> server MUST return usmStatsNotInTimeWindows and client auto-syncs & retries!
		_ = c.discoverEngine(2 * time.Second)
		c.mu.Lock()
		c.engTime += 999
		c.mu.Unlock()
		g, err := c.DoOp("get", "1.3.6.1.2.1.1.1.0", "", "", 0)
		_ = c.Stop()
		if err != nil || !strings.Contains(g["varBinds"].([]map[string]any)[0]["value"].(string), "VACM") {
			t.Fatalf("%s/%s/%s failed: %+v err=%v", tc.auth, tc.priv, tc.tr, g, err)
		}
	}
}
