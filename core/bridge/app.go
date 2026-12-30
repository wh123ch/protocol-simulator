package bridge

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"protosim/core"
)

// App is the shared Wails backend object bound into both server and client executables.
type App struct {
	ctx    context.Context
	engine *core.Engine
}

// NewApp creates a Wails App bound to the given role.
// For server executables, default per-protocol config files and file-transfer roots live under <exeDir>/protocolSim.
func NewApp(role core.Role) *App {
	cfgDir := ""
	if role == core.RoleServer {
		if exePath, err := os.Executable(); err == nil {
			cfgDir = filepath.Join(filepath.Dir(exePath), "protocolSim")
		} else {
			cfgDir = filepath.Join(".", "protocolSim")
		}
		_ = os.MkdirAll(cfgDir, 0o755)
	}
	return &App{
		engine: core.NewEngineWithConfigDir(role, cfgDir, nil),
	}
}

// Startup saves the Wails runtime context and connects event emission.
func (a *App) Startup(ctx context.Context) {
	a.ctx = ctx
	a.engine.SetEmitter(func(event string, payload any) {
		runtime.EventsEmit(ctx, event, payload)
	})
}

// Shutdown stops any running simulation cleanly when the window closes.
func (a *App) Shutdown(ctx context.Context) {
	a.engine.Close()
}

// ListProtocols returns available and placeholder protocols for this executable's role.
func (a *App) ListProtocols() []core.Info {
	return a.engine.ListProtocols()
}

// ListSerialPorts enumerates serial ports currently exposed by the operating system.
func (a *App) ListSerialPorts() ([]core.SerialPortInfo, error) {
	return core.ListSerialPorts()
}

// GetNpcapInfo probes Npcap driver availability and version (pure Go wpcap.dll binding).
func (a *App) GetNpcapInfo() core.NpcapInfo {
	return core.GetNpcapInfo()
}

// ListNetworkAdapters enumerates Npcap-accessible L2 network adapters enriched with MAC and friendly name.
func (a *App) ListNetworkAdapters() ([]core.NetworkAdapter, error) {
	return core.ListNetworkAdapters()
}

// GetState returns the engine state snapshot.
func (a *App) GetState() core.State {
	return a.engine.GetState()
}

// SelectProtocol switches protocol when idle.
func (a *App) SelectProtocol(id string) error {
	return a.engine.Select(id)
}

// Start starts simulation with a JSON configuration string.
func (a *App) Start(cfgJSON string) error {
	var raw json.RawMessage
	if cfgJSON != "" {
		raw = json.RawMessage(cfgJSON)
	}
	return a.engine.Start(raw)
}

// Stop stops simulation.
func (a *App) Stop() error {
	return a.engine.Stop()
}

// Invoke calls a protocol-specific method with JSON parameters.
func (a *App) Invoke(method string, paramsJSON string) (any, error) {
	var raw json.RawMessage
	if paramsJSON != "" {
		raw = json.RawMessage(paramsJSON)
	}
	return a.engine.Invoke(method, raw)
}

// GetLogs returns recent frame logs.
func (a *App) GetLogs(limit int) []core.FrameLog {
	return a.engine.GetLogs(limit)
}

// ClearLogs clears retained logs.
func (a *App) ClearLogs() {
	a.engine.ClearLogs()
}

// SetWindowTitle updates the native desktop window title dynamically (e.g. on UI language switch).
func (a *App) SetWindowTitle(title string) {
	if a.ctx == nil || title == "" {
		return
	}
	runtime.WindowSetTitle(a.ctx, title)
}

// SetLanguage updates the active backend language for newly emitted logs, field parsers, and errors.
func (a *App) SetLanguage(lang string) {
	core.SetLanguage(lang)
}

// GetLanguage returns the active backend language tag.
func (a *App) GetLanguage() string {
	return core.GetLanguage()
}

// SaveTextFile opens a native Save dialog and writes content to the selected path.
func (a *App) SaveTextFile(defaultName string, content string) (string, error) {
	if a.ctx == nil {
		return "", nil
	}
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		DefaultFilename: defaultName,
		Filters: []runtime.FileFilter{
			{DisplayName: "JSON / CSV / Text", Pattern: "*.json;*.csv;*.txt;*.log"},
			{DisplayName: "All Files", Pattern: "*.*"},
		},
	})
	if err != nil || path == "" {
		return "", err
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// OpenTextFile opens a native Open dialog and returns the selected file content.
func (a *App) OpenTextFile(title string, pattern string) (string, error) {
	if a.ctx == nil {
		return "", nil
	}
	if pattern == "" {
		pattern = "*.json;*.csv;*.txt"
	}
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: title,
		Filters: []runtime.FileFilter{
			{DisplayName: "Supported Files", Pattern: pattern},
			{DisplayName: "All Files", Pattern: "*.*"},
		},
	})
	if err != nil || path == "" {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// PickOpenFile opens a native Open dialog and returns the chosen path.
func (a *App) PickOpenFile(title string, pattern string) (string, error) {
	if a.ctx == nil {
		return "", nil
	}
	if pattern == "" {
		pattern = "*.json"
	}
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: title,
		Filters: []runtime.FileFilter{
			{DisplayName: "Config Files", Pattern: pattern},
			{DisplayName: "All Files", Pattern: "*.*"},
		},
	})
}

// PickSaveFile opens a native Save dialog and returns the chosen path.
func (a *App) PickSaveFile(defaultName string, pattern string) (string, error) {
	if a.ctx == nil {
		return "", nil
	}
	if pattern == "" {
		pattern = "*.json"
	}
	return runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		DefaultFilename: defaultName,
		Filters: []runtime.FileFilter{
			{DisplayName: "Config Files", Pattern: pattern},
			{DisplayName: "All Files", Pattern: "*.*"},
		},
	})
}
