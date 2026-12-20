package oracle

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"protosim/core"
)

type testHost struct{}

func (testHost) Emit(string, any)     {}
func (testHost) Log(core.FrameLog)    {}
func (testHost) NotifyStopped(string) {}
func (testHost) ConfigDir() string    { return "" }

func TestOracleConfigPersistence(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ServerConfigFileName)
	cfg := DefaultServerConfig()
	cfg.Rows = []SimRow{}
	if err := saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: cfg}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadServerFileConfig(p)
	if err != nil || len(loaded.Server.Rows) != 0 {
		t.Fatalf("empty rows not preserved: %+v err=%v", loaded.Server.Rows, err)
	}
}

func TestOracleTNSAndSimSQL(t *testing.T) {
	srv := NewServer(testHost{})
	sc := DefaultServerConfig()
	sc.Host, sc.Port = "127.0.0.1", 0
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	h, ps, _ := net.SplitHostPort(srv.ListenAddr())
	port, _ := strconv.Atoi(ps)

	// Unknown SERVICE_NAME -> Refuse ORA-12514
	cliBadSvc := NewClient(testHost{})
	if err := cliBadSvc.Start(ClientConfig{Host: h, Port: port, ServiceName: "NOPE", UserName: "SYSTEM", Password: "oracle", RequestTimeoutMs: 2000}); err == nil || !strings.Contains(err.Error(), "12514") {
		t.Fatalf("expected ORA-12514 refuse, got %v", err)
	}

	// Wrong password -> ORA-01017
	cliBadPwd := NewClient(testHost{})
	if err := cliBadPwd.Start(ClientConfig{Host: h, Port: port, ServiceName: "ORCL", UserName: "SYSTEM", Password: "wrong", RequestTimeoutMs: 2000}); err == nil || !strings.Contains(err.Error(), "01017") {
		t.Fatalf("expected ORA-01017 error, got %v", err)
	}

	// Valid session -> SQL CRUD + Marker
	cli := NewClient(testHost{})
	if err := cli.Start(ClientConfig{Host: h, Port: port, ServiceName: "ORCL", UserName: "SYSTEM", Password: "oracle", RequestTimeoutMs: 3000}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	if r, err := cli.Query("SELECT SYSDATE FROM DUAL"); err != nil || len(r.Rows) != 1 {
		t.Fatalf("DUAL failed: %+v err=%v", r, err)
	}
	if r, err := cli.Query("SELECT * FROM V$VERSION"); err != nil || !strings.Contains(r.Rows[0][0], "ProtoSim") {
		t.Fatalf("V$VERSION failed: %+v err=%v", r, err)
	}
	if r, err := cli.Query("INSERT INTO SIM_TABLE (ID, NAME, VAL) VALUES (99, 'Sensor-Z', 'OK')"); err != nil || r.RowsAffected != 1 {
		t.Fatalf("INSERT failed: %+v err=%v", r, err)
	}
	if r, err := cli.Query("UPDATE SIM_TABLE SET VAL='WARN' WHERE ID=99"); err != nil || r.RowsAffected != 1 {
		t.Fatalf("UPDATE failed: %+v err=%v", r, err)
	}
	if r, err := cli.Query("SELECT * FROM SIM_TABLE WHERE ID=99"); err != nil || len(r.Rows) != 1 || r.Rows[0][2] != "WARN" {
		t.Fatalf("SELECT WHERE failed: %+v err=%v", r, err)
	}
	if r, err := cli.Query("DELETE FROM SIM_TABLE WHERE ID=99"); err != nil || r.RowsAffected != 1 {
		t.Fatalf("DELETE failed: %+v err=%v", r, err)
	}
	if r, err := cli.Query("SELECT * FROM NO_SUCH_TABLE"); err != nil || !strings.Contains(r.Error, "ORA-00942") {
		t.Fatalf("expected ORA-00942, got %+v err=%v", r, err)
	}
	if mk, err := cli.SendMarker(); err != nil || mk["type"] != "Marker" {
		t.Fatalf("Marker failed: %+v err=%v", mk, err)
	}
}
