package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// State is the engine snapshot sent to the frontend.
type State struct {
	Role      Role   `json:"role"`
	Selected  string `json:"selected"`
	Running   bool   `json:"running"`
	StartedAt string `json:"startedAt,omitempty"`
	LastError string `json:"lastError,omitempty"`
	Protocols []Info `json:"protocols"`
}

// Emitter delivers named events to the UI layer.
type Emitter func(event string, payload any)

// Engine owns the selected protocol instance and enforces the running-state switch lock.
type Engine struct {
	role      Role
	configDir string
	opMu      sync.Mutex // serializes Select / Start / Stop

	mu        sync.RWMutex
	emit      Emitter
	selected  string
	running   bool
	gen       uint64
	instGen   uint64
	startedAt string
	lastError string
	instance  Instance
	logs      *LogBus
}

// NewEngine creates an Engine for role without automatic config file persistence.
func NewEngine(role Role, emit Emitter) *Engine {
	return NewEngineWithConfigDir(role, "", emit)
}

// NewEngineWithConfigDir creates an Engine for role. For RoleServer with a non-empty configDir,
// it ensures every available protocol has a default config file in configDir on startup.
func NewEngineWithConfigDir(role Role, configDir string, emit Emitter) *Engine {
	e := &Engine{
		role:      role,
		configDir: configDir,
		emit:      emit,
	}
	e.logs = NewLogBus(func(batch []FrameLog) {
		e.doEmit("log", batch)
	})
	if role == RoleServer && configDir != "" {
		e.ensureProtocolConfigs()
	}
	for _, info := range List(role) {
		if info.Available {
			_ = e.Select(info.ID)
			break
		}
	}
	return e
}

func (e *Engine) ensureProtocolConfigs() {
	if err := os.MkdirAll(e.configDir, 0o755); err != nil {
		e.logs.Push(FrameLog{
			Direction: DirSYS,
			Summary:   fmt.Sprintf(Tr("创建配置目录失败 (%s): %v", "Failed to create config directory (%s): %v"), e.configDir, err),
			IsError:   true,
		})
		return
	}
	for _, info := range List(e.role) {
		if !info.Available {
			continue
		}
		f, ok := Lookup(info.ID)
		if !ok {
			continue
		}
		cp, ok := f.(ConfigProvider)
		if !ok {
			continue
		}
		fileName := cp.DefaultConfigFileName(e.role)
		if fileName == "" {
			continue
		}
		fullPath := filepath.Join(e.configDir, fileName)
		if _, err := os.Stat(fullPath); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			e.logs.Push(FrameLog{
				Direction: DirSYS,
				Summary:   fmt.Sprintf(Tr("检查配置文件失败 (%s): %v", "Failed to check config file (%s): %v"), fullPath, err),
				IsError:   true,
			})
			continue
		}
		data, err := cp.DefaultConfigJSON(e.role)
		if err != nil {
			e.logs.Push(FrameLog{
				Direction: DirSYS,
				Summary:   fmt.Sprintf(Tr("生成协议 %s 默认配置失败: %v", "Failed to generate default config for protocol %s: %v"), info.Name, err),
				IsError:   true,
			})
			continue
		}
		if err := os.WriteFile(fullPath, data, 0o644); err != nil {
			e.logs.Push(FrameLog{
				Direction: DirSYS,
				Summary:   fmt.Sprintf(Tr("写入默认配置文件失败 (%s): %v", "Failed to write default config file (%s): %v"), fullPath, err),
				IsError:   true,
			})
			continue
		}
		e.logs.Push(FrameLog{
			Direction: DirSYS,
			Summary:   fmt.Sprintf(Tr("已生成默认配置文件: %s", "Generated default config file: %s"), fullPath),
		})
	}
}

// SetEmitter updates the UI event emitter (called once Wails context is ready).
func (e *Engine) SetEmitter(emit Emitter) {
	e.mu.Lock()
	e.emit = emit
	e.mu.Unlock()
}

func (e *Engine) doEmit(event string, payload any) {
	e.mu.RLock()
	fn := e.emit
	e.mu.RUnlock()
	if fn != nil {
		fn(event, payload)
	}
}

func (e *Engine) emitState() {
	e.doEmit("state", e.GetState())
}

// ListProtocols returns all protocols registered for this engine's role.
func (e *Engine) ListProtocols() []Info {
	return List(e.role)
}

// GetState returns the current engine state snapshot.
func (e *Engine) GetState() State {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return State{
		Role:      e.role,
		Selected:  e.selected,
		Running:   e.running,
		StartedAt: e.startedAt,
		LastError: e.lastError,
		Protocols: List(e.role),
	}
}

// Select switches the active protocol. Rejected while running.
func (e *Engine) Select(id string) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.RLock()
	running := e.running
	current := e.selected
	hasInst := e.instance != nil
	e.mu.RUnlock()

	if running {
		return errors.New(Tr("模拟正在运行，请先停止后再切换协议", "Simulation is running; stop it before switching protocols"))
	}

	factory, ok := Lookup(id)
	if !ok {
		return fmt.Errorf(Tr("未注册的协议: %s", "Unregistered protocol: %s"), id)
	}
	info := factory.Info()
	if !info.SupportsRole(e.role) {
		return fmt.Errorf(Tr("协议 %s 不支持当前模式 (%s)", "Protocol %s does not support current mode (%s)"), info.Name, e.role)
	}
	if !info.Available {
		return fmt.Errorf(Tr("协议 %s 尚未实现", "Protocol %s is not implemented yet"), info.Name)
	}
	if current == id && hasInst {
		return nil
	}

	e.mu.Lock()
	e.instGen++
	instGen := e.instGen
	e.gen++
	e.mu.Unlock()

	host := &engineHost{engine: e, instGen: instGen}
	inst, err := factory.New(e.role, host)
	if err != nil {
		return err
	}

	e.mu.Lock()
	e.selected = id
	e.instance = inst
	e.lastError = ""
	e.mu.Unlock()

	if current != "" {
		e.logs.Clear()
	}
	e.emitState()
	return nil
}

// Start launches simulation on the selected protocol.
func (e *Engine) Start(cfg json.RawMessage) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return errors.New(Tr("模拟已在运行", "Simulation is already running"))
	}
	inst := e.instance
	if inst == nil {
		e.mu.Unlock()
		return errors.New(Tr("尚未选择协议", "No protocol selected"))
	}
	e.gen++
	runGen := e.gen
	e.mu.Unlock()

	// Bind the instance's host callback generation to this run.
	if err := inst.Start(cfg); err != nil {
		e.mu.Lock()
		e.lastError = err.Error()
		e.mu.Unlock()
		e.emitState()
		return err
	}

	e.mu.Lock()
	// Check whether NotifyStopped already fired during Start.
	if e.gen == runGen {
		e.running = true
		e.startedAt = time.Now().Format("2006-01-02 15:04:05")
		e.lastError = ""
	}
	e.mu.Unlock()

	e.emitState()
	return nil
}

// Stop halts the running simulation.
func (e *Engine) Stop() error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	inst := e.instance
	wasRunning := e.running
	e.gen++
	e.running = false
	e.startedAt = ""
	e.mu.Unlock()

	var err error
	if inst != nil && wasRunning {
		err = inst.Stop()
	}
	e.emitState()
	return err
}

// Invoke forwards a protocol-specific action to the active instance.
func (e *Engine) Invoke(method string, params json.RawMessage) (any, error) {
	e.mu.RLock()
	inst := e.instance
	e.mu.RUnlock()
	if inst == nil {
		return nil, errors.New(Tr("尚未选择协议", "No protocol selected"))
	}
	return inst.Invoke(method, params)
}

// GetLogs returns recent frame log entries.
func (e *Engine) GetLogs(limit int) []FrameLog {
	return e.logs.Recent(limit)
}

// ClearLogs removes all buffered frame logs.
func (e *Engine) ClearLogs() {
	e.logs.Clear()
}

// Close stops simulation and flushes logs.
func (e *Engine) Close() {
	_ = e.Stop()
	e.logs.Close()
}

type engineHost struct {
	engine  *Engine
	instGen uint64
}

func (h *engineHost) ConfigDir() string {
	return h.engine.configDir
}

func (h *engineHost) Emit(event string, payload any) {
	h.engine.mu.RLock()
	active := h.engine.instGen == h.instGen
	h.engine.mu.RUnlock()
	if !active {
		return
	}
	h.engine.doEmit(event, payload)
}

func (h *engineHost) Log(entry FrameLog) {
	h.engine.mu.RLock()
	active := h.engine.instGen == h.instGen
	h.engine.mu.RUnlock()
	if !active {
		return
	}
	h.engine.logs.Push(entry)
}

func (h *engineHost) NotifyStopped(reason string) {
	h.engine.mu.Lock()
	if h.engine.instGen != h.instGen || !h.engine.running {
		h.engine.mu.Unlock()
		return
	}
	h.engine.running = false
	h.engine.startedAt = ""
	if reason != "" {
		h.engine.lastError = reason
	}
	h.engine.mu.Unlock()

	if reason != "" {
		h.engine.logs.Push(FrameLog{
			Direction: DirSYS,
			Summary:   Tr("模拟已停止: ", "Simulation stopped: ") + reason,
			IsError:   true,
		})
	}
	h.engine.emitState()
}
