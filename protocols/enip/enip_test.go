package enip

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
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

func (h *testHost) Emit(string, any)          {}
func (h *testHost) Log(e core.FrameLog)       { h.mu.Lock(); h.logs = append(h.logs, e); h.mu.Unlock() }
func (h *testHost) NotifyStopped(string)      {}
func (h *testHost) ConfigDir() string         { return h.cfgDir }

func splitHP(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, ps, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(ps)
	return h, p
}

func TestENIPConfigAndE2E(t *testing.T) {
	dir := t.TempDir()
	f := &factory{}
	inst, err := f.New(core.RoleServer, &testHost{cfgDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	_ = inst.Stop()
	p := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("missing %s", p)
	}
	_ = os.WriteFile(p, []byte(`{"version":1,"server":{"host":"127.0.0.1","port":44818,"tags":[]}}`), 0o644)
	if fc, err := loadServerFileConfig(p); err != nil || len(fc.Server.Tags) != 0 {
		t.Fatalf("empty tags not preserved: %v %+v", err, fc.Server.Tags)
	}

	srv := NewServer(&testHost{})
	sc := DefaultServerConfig()
	sc.Host = "127.0.0.1"
	sc.Port = 0
	sc.IOPort = 0
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	h, port := splitHP(t, srv.ListenAddr())

	cli := NewClient(&testHost{})
	cc := DefaultClientConfig()
	cc.Host, cc.Port, cc.AutoReconnect, cc.ReconnectIntervalMs = h, port, true, 500
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	if id, err := cli.ListIdentity(); err != nil || id["productName"] != sc.ProductName {
		t.Fatalf("ListIdentity: %+v err=%v", id, err)
	}
	if _, err := cli.ListServices(); err != nil {
		t.Fatalf("ListServices: %v", err)
	}
	if _, err := cli.GetIdentityAll(); err != nil {
		t.Fatalf("GetIdentityAll: %v", err)
	}
	if err := func() error { _, e := cli.WriteTag("Temperature", "REAL", "31.25"); return e }(); err != nil {
		t.Fatal(err)
	}
	res, err := cli.ReadTag("Temperature")
	if err != nil || fmt.Sprint(res["value"]) != "31.2500" {
		t.Fatalf("ReadTag Temperature: %+v err=%v", res, err)
	}
	if _, err := cli.WriteTag("ReadOnlyID", "DINT", "1"); err == nil {
		t.Fatalf("expected ReadOnlyID rejected")
	}
	if _, err := cli.ForwardOpen(); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.ReadTag("StatusText"); err != nil {
		t.Fatalf("connected ReadTag: %v", err)
	}
	if _, err := cli.ForwardClose(); err != nil {
		t.Fatal(err)
	}

	_ = srv.Stop()
	time.Sleep(150 * time.Millisecond)
	if cli.Status().State == "connected" {
		t.Fatalf("expected disconnect")
	}
	sc.Port = port
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && cli.Status().State != "connected" {
		time.Sleep(100 * time.Millisecond)
	}
	if cli.Status().State != "connected" {
		t.Fatalf("expected auto-reconnect, got %s", cli.Status().State)
	}
}
