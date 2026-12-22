package oracle

import (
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

type testHost struct{}

func (testHost) Emit(string, any)     {}
func (testHost) Log(core.FrameLog)    {}
func (testHost) NotifyStopped(string) {}
func (testHost) ConfigDir() string    { return "" }

type captureLogHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
}

func (h *captureLogHost) Emit(string, any)     {}
func (h *captureLogHost) NotifyStopped(string) {}
func (h *captureLogHost) ConfigDir() string    { return "" }
func (h *captureLogHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *captureLogHost) hasSys(fc, substr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, l := range h.logs {
		if l.Direction == core.DirSYS && l.FC == fc && (substr == "" || strings.Contains(l.Summary, substr)) {
			return true
		}
	}
	return false
}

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

func TestOracleBinaryTTCTxnsMultiTableAndTLS(t *testing.T) {
	srv := NewServer(testHost{})
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.TLSPort, sc.EnableTLS = "127.0.0.1", 0, 0, true
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	h, ps, _ := net.SplitHostPort(srv.ListenAddr())
	port, _ := strconv.Atoi(ps)
	_, ts, _ := net.SplitHostPort(srv.TLSListenAddr())
	tlsPort, _ := strconv.Atoi(ts)

	// Unknown SERVICE_NAME -> Refuse ORA-12514
	badSvc := NewClient(testHost{})
	if err := badSvc.Start(ClientConfig{Host: h, Port: port, ServiceName: "NOPE", UserName: "SYSTEM", Password: "oracle", RequestTimeoutMs: 2000}); err == nil || !strings.Contains(err.Error(), "12514") {
		t.Fatalf("expected ORA-12514 refuse, got %v", err)
	}
	// Wrong password -> binary TTC HMAC-SHA256 challenge fails w/ ORA-01017
	badPwd := NewClient(testHost{})
	if err := badPwd.Start(ClientConfig{Host: h, Port: port, ServiceName: "ORCL", UserName: "SYSTEM", Password: "wrong", RequestTimeoutMs: 2000}); err == nil || !strings.Contains(err.Error(), "01017") {
		t.Fatalf("expected ORA-01017, got %v", err)
	}

	// Test both plain TCP and TCPS (TLS)
	for _, tc := range []struct {
		name string
		tls  bool
		port int
	}{{"tcp", false, port}, {"tcps", true, tlsPort}} {
		t.Run(tc.name, func(t *testing.T) {
			cli := NewClient(testHost{})
			if err := cli.Start(ClientConfig{Host: h, Port: tc.port, UseTLS: tc.tls, ServiceName: "ORCL", UserName: "SYSTEM", Password: "oracle", RequestTimeoutMs: 3000}); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cli.Stop() }()

			if r, err := cli.Query("SELECT SYSDATE FROM DUAL"); err != nil || len(r.Rows) != 1 {
				t.Fatalf("DUAL failed: %+v err=%v", r, err)
			}
			if r, err := cli.Query("SELECT * FROM V$VERSION"); err != nil || !strings.Contains(r.Rows[0][0], "ProtoSim") {
				t.Fatalf("V$VERSION failed: %+v err=%v", r, err)
			}
			// Transaction ROLLBACK test
			if _, err := cli.Query("INSERT INTO SIM_TABLE VALUES (777, 'Tmp', 'X')"); err != nil {
				t.Fatal(err)
			}
			if _, err := cli.Query("ROLLBACK"); err != nil {
				t.Fatal(err)
			}
			chk, err := cli.Query("SELECT * FROM SIM_TABLE WHERE ID=777")
			if err != nil || len(chk.Rows) != 0 {
				t.Fatalf("ROLLBACK did not revert insert: %+v err=%v", chk, err)
			}
			// Transaction COMMIT test
			if _, err := cli.Query("INSERT INTO SIM_TABLE VALUES (888, 'Perm', 'OK')"); err != nil {
				t.Fatal(err)
			}
			if _, err := cli.Query("COMMIT"); err != nil {
				t.Fatal(err)
			}
			chk2, err := cli.Query("SELECT COUNT(*) FROM SIM_TABLE WHERE ID=888")
			if err != nil || len(chk2.Rows) != 1 || chk2.Rows[0][0] != "1" {
				t.Fatalf("COMMIT/COUNT failed: %+v err=%v", chk2, err)
			}
			_, _ = cli.Query("DELETE FROM SIM_TABLE WHERE ID=888")
			_, _ = cli.Query("COMMIT")
			// Multi-table DDL + USER_TABLES
			if !tc.tls {
				if r, err := cli.Query("CREATE TABLE SENSORS (ID INT, TAG VARCHAR2)"); err != nil || r.Error != "" {
					t.Fatalf("CREATE TABLE failed: %+v err=%v", r, err)
				}
				if _, err := cli.Query("INSERT INTO SENSORS VALUES (1, 'T1')"); err != nil {
					t.Fatal(err)
				}
				if _, err := cli.Query("COMMIT"); err != nil {
					t.Fatal(err)
				}
				ut, err := cli.Query("SELECT * FROM USER_TABLES")
				if err != nil || len(ut.Rows) < 2 {
					t.Fatalf("USER_TABLES failed: %+v err=%v", ut, err)
				}
				if r, err := cli.Query("DROP TABLE SENSORS"); err != nil || r.Error != "" {
					t.Fatalf("DROP TABLE failed: %+v err=%v", r, err)
				}
			}
			if mk, err := cli.SendMarker(); err != nil || mk["type"] != "Marker" {
				t.Fatalf("Marker failed: %+v err=%v", mk, err)
			}
		})
	}
}

func TestOracleIdleDisconnectAndAutoReconnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	srv := NewServer(testHost{})
	sc := DefaultServerConfig()
	sc.Host, sc.Port, sc.EnableTLS, sc.TLSPort = "127.0.0.1", port, false, 0
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}

	ch := &captureLogHost{}
	cli := NewClient(ch)
	cc := DefaultClientConfig()
	cc.Host = "127.0.0.1"
	cc.Port = port
	cc.AutoReconnect = true
	cc.ReconnectIntervalMs = 500
	cc.RequestTimeoutMs = 2000
	if err := cli.Start(cc); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	// Stop server while client is completely idle (no Query/Marker sent).
	if err := srv.Stop(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := cli.Status()
		if ch.hasSys("DISCONNECT", "断开") && st.State == "reconnecting" && st.LastError != "" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !ch.hasSys("DISCONNECT", "断开") || cli.Status().State != "reconnecting" {
		t.Fatalf("expected idle DISCONNECT log and reconnecting state, status=%+v logs=%+v", cli.Status(), ch.logs)
	}

	// Restart server on the same port; client must reconnect automatically and serve SQL.
	srv2 := NewServer(testHost{})
	if err := srv2.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv2.Stop() }()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if ch.hasSys("RECONNECT", "成功") && cli.Status().State == "connected" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ch.hasSys("RECONNECT", "成功") || cli.Status().State != "connected" {
		t.Fatalf("expected automatic RECONNECT to connected state, status=%+v logs=%+v", cli.Status(), ch.logs)
	}
	res, err := cli.Query("SELECT SYSDATE FROM DUAL")
	if err != nil || len(res.Rows) != 1 {
		t.Fatalf("query after reconnect failed: %+v err=%v", res, err)
	}
}
