package core_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"protosim/core"
	_ "protosim/protocols/all"
)

type stubInstance struct {
	running bool
}

func (s *stubInstance) Start(cfg json.RawMessage) error {
	s.running = true
	return nil
}
func (s *stubInstance) Stop() error {
	s.running = false
	return nil
}
func (s *stubInstance) Invoke(method string, params json.RawMessage) (any, error) {
	return map[string]any{"method": method, "running": s.running}, nil
}

type stubFactory struct {
	id    string
	avail bool
}

func (f *stubFactory) Info() core.Info {
	return core.Info{
		ID:        f.id,
		Name:      f.id,
		Roles:     []core.Role{core.RoleServer, core.RoleClient},
		Available: f.avail,
	}
}
func (f *stubFactory) New(role core.Role, host core.Host) (core.Instance, error) {
	return &stubInstance{}, nil
}

func TestEngineSwitchLockAndRegistry(t *testing.T) {
	core.Register(&stubFactory{id: "stub-b", avail: true})
	core.Register(&stubFactory{id: "stub-unavail", avail: false})

	var mu sync.Mutex
	var events []string
	eng := core.NewEngine(core.RoleServer, func(event string, payload any) {
		mu.Lock()
		events = append(events, event)
		mu.Unlock()
	})
	defer eng.Close()

	st := eng.GetState()
	if st.Selected != "modbus-tcp" {
		t.Fatalf("expected default selected modbus-tcp, got %q", st.Selected)
	}

	// Unavailable placeholder protocol must be rejected.
	if err := eng.Select("stub-unavail"); err == nil {
		t.Fatalf("expected selecting unavailable stub-unavail to fail")
	}
	// Newly implemented IEC 104 must be selectable while idle.
	if err := eng.Select("iec104"); err != nil {
		t.Fatalf("expected selecting iec104 to succeed: %v", err)
	}

	// Switching works while idle.
	if err := eng.Select("stub-b"); err != nil {
		t.Fatalf("expected switch to stub-b while idle to succeed: %v", err)
	}

	// Start simulation and verify switch lock.
	if err := eng.Start(nil); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	if err := eng.Select("modbus-tcp"); err == nil {
		t.Fatalf("expected switch while running to be rejected")
	}

	// Stop simulation and verify switch succeeds again.
	if err := eng.Stop(); err != nil {
		t.Fatalf("stop failed: %v", err)
	}
	if err := eng.Select("modbus-tcp"); err != nil {
		t.Fatalf("expected switch after stop to succeed: %v", err)
	}
}

func TestLogBusRetentionAndFlush(t *testing.T) {
	var mu sync.Mutex
	total := 0
	bus := core.NewLogBus(func(batch []core.FrameLog) {
		mu.Lock()
		total += len(batch)
		mu.Unlock()
	})
	for i := 0; i < 10; i++ {
		bus.Push(core.FrameLog{Direction: core.DirTX, Summary: "msg"})
	}
	time.Sleep(150 * time.Millisecond)
	bus.Close()

	mu.Lock()
	got := total
	mu.Unlock()
	if got != 10 {
		t.Fatalf("expected 10 flushed logs, got %d", got)
	}
	recent := bus.Recent(5)
	if len(recent) != 5 || recent[4].ID != 10 {
		t.Fatalf("unexpected recent logs: %+v", recent)
	}
	bus.Clear()
	if len(bus.Recent(0)) != 0 {
		t.Fatalf("expected empty logs after Clear")
	}
}

func TestServerEngineCreatesDefaultConfigFiles(t *testing.T) {
	dir := t.TempDir()
	eng := core.NewEngineWithConfigDir(core.RoleServer, dir, nil)
	defer eng.Close()

	for _, name := range []string{"modbus-tcp-server.json", "mms-server.json", "iec104-server.json"} {
		cfgPath := filepath.Join(dir, name)
		if _, err := os.Stat(cfgPath); err != nil {
			t.Fatalf("expected %s to be generated on server startup: %v", cfgPath, err)
		}
	}
	logs := eng.GetLogs(20)
	if len(logs) == 0 {
		t.Fatalf("expected startup config log to be preserved")
	}
}
