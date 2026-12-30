package s7

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

const ProtocolID = "s7"

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "S7",
		Description: "西门子 S7comm 工业控制协议 (TPKT/COTP、SetupComm、Read/Write Var、SZL、PLC 控制)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 1006 / ISO 8073 / S7comm",
		DefaultPort: DefaultPort,
	}
}

func (f *factory) DefaultConfigFileName(role core.Role) string {
	if role == core.RoleServer {
		return ServerConfigFileName
	}
	return ""
}

func (f *factory) DefaultConfigJSON(role core.Role) ([]byte, error) {
	if role != core.RoleServer {
		return nil, fmt.Errorf(core.Tr("不支持的角色: %s", "Unsupported role: %s"), role)
	}
	return marshalServerFileConfig(DefaultServerFileConfig())
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		si := &serverInstance{
			host:   host,
			server: NewServer(host),
		}
		if cfgDir := host.ConfigDir(); cfgDir != "" {
			defPath := filepath.Join(cfgDir, ServerConfigFileName)
			si.defaultConfigPath = defPath
			si.configPath = defPath
			if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
				if werr := si.persistConfig(); werr != nil {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("写入默认 S7 配置文件失败 (%s): %v", "Failed to write default S7 config file (%s): %v"), defPath, werr),
						IsError:   true,
					})
				} else {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath),
					})
				}
			} else if err == nil {
				fc, lerr := loadServerFileConfig(defPath)
				if lerr != nil {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("加载 S7 配置文件失败，已保留默认配置 (%s): %v", "Failed to load S7 config file; keeping defaults (%s): %v"), defPath, lerr),
						IsError:   true,
					})
				} else {
					si.applyFileConfig(fc)
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), defPath),
					})
				}
			}
		}
		return si, nil
	case core.RoleClient:
		return &clientInstance{client: NewClient(host)}, nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的角色: %s", "Unsupported role: %s"), role)
	}
}

// --- Server Plugin Adapter ---

type serverInstance struct {
	host              core.Host
	server            *Server
	cfgMu             sync.RWMutex
	defaultConfigPath string
	configPath        string
}

func (si *serverInstance) applyFileConfig(fc ServerFileConfig) {
	fc.normalize()
	si.server.ApplyConfig(fc.Server)
}

func (si *serverInstance) buildFileConfig() ServerFileConfig {
	fc := ServerFileConfig{
		Version: 1,
		Server:  si.server.GetConfig(),
	}
	fc.normalize()
	return fc
}

func (si *serverInstance) persistConfig() error {
	si.cfgMu.RLock()
	path := si.configPath
	si.cfgMu.RUnlock()
	if path == "" {
		return nil
	}
	return saveServerFileConfig(path, si.buildFileConfig())
}

func (si *serverInstance) Start(cfgRaw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(cfgRaw) > 0 {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 S7 服务端配置失败: %w", "Failed to parse S7 server config: %w"), err)
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	_ = si.persistConfig()
	return nil
}

func (si *serverInstance) Stop() error {
	return si.server.Stop()
}

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		si.cfgMu.RLock()
		cfgPath := si.configPath
		defPath := si.defaultConfigPath
		si.cfgMu.RUnlock()
		return map[string]any{
			"config":            si.server.GetConfig(),
			"configPath":        cfgPath,
			"defaultConfigPath": defPath,
			"listenAddr":        si.server.ListenAddr(),
			"cpuState":          si.server.CPUState(),
			"conns":             si.server.ListConns(),
			"dbs":               si.server.ListDBSummaries(),
			"stats":             si.server.Stats(),
		}, nil

	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return si.server.GetConfig(), nil

	case "save_config_file":
		var p struct {
			Path   string        `json:"path"`
			Config *ServerConfig `json:"config,omitempty"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if p.Config != nil {
			si.server.ApplyConfig(*p.Config)
		}
		si.cfgMu.RLock()
		target := p.Path
		if target == "" {
			target = si.configPath
		}
		si.cfgMu.RUnlock()
		if err := saveServerFileConfig(target, si.buildFileConfig()); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.configPath = target
		si.cfgMu.Unlock()
		return map[string]any{"configPath": target, "config": si.server.GetConfig()}, nil

	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		fc, err := loadServerFileConfig(p.Path)
		if err != nil {
			return nil, err
		}
		si.applyFileConfig(fc)
		si.cfgMu.Lock()
		si.configPath = p.Path
		si.cfgMu.Unlock()
		return map[string]any{"configPath": p.Path, "config": si.server.GetConfig()}, nil

	case "reset_config":
		si.applyFileConfig(DefaultServerFileConfig())
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return si.server.GetConfig(), nil

	case "set_cpu_state":
		var p struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		st, err := si.server.SetCPUState(p.State)
		if err != nil {
			return nil, err
		}
		return map[string]any{"cpuState": st}, nil

	case "read_memory":
		var p struct {
			Area   string `json:"area"`
			DB     int    `json:"db"`
			Offset int    `json:"offset"`
			Length int    `json:"length"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return si.server.ReadMemoryView(p.Area, p.DB, p.Offset, p.Length)

	case "write_memory":
		var p struct {
			Address  string `json:"address"`
			DataType string `json:"dataType"`
			Value    string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.WriteMemoryByAddress(p.Address, p.DataType, p.Value); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil

	case "disconnect_conn":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.DisconnectConn(p.ID)
		return map[string]any{"ok": true}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 S7 服务端指令: %s", "Unknown S7 server command: %s"), method)
	}
}

// --- Client Plugin Adapter ---

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(cfgRaw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(cfgRaw) > 0 {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 S7 客户端配置失败: %w", "Failed to parse S7 client config: %w"), err)
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error {
	return ci.client.Stop()
}

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{
			"config": ci.client.GetConfig(),
			"status": ci.client.Status(),
			"polls":  ci.client.ListPolls(),
		}, nil

	case "reconnect":
		return map[string]any{"ok": ci.client.Reconnect() == nil}, nil

	case "read_var":
		var p struct {
			Address  string `json:"address"`
			Count    uint16 `json:"count"`
			DataType string `json:"dataType"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.ReadVar(p.Address, p.Count, p.DataType)

	case "write_var":
		var p struct {
			Address  string `json:"address"`
			DataType string `json:"dataType"`
			Value    string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.WriteVar(p.Address, p.DataType, p.Value)

	case "read_szl":
		var p struct {
			ID    uint16 `json:"id"`
			Index uint16 `json:"index"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.ReadSZL(p.ID, p.Index)

	case "read_clock":
		return ci.client.ReadClock()

	case "set_clock":
		var p struct {
			TimeISO string `json:"timeIso"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		return ci.client.SetClock(p.TimeISO)

	case "plc_stop":
		return ci.client.PLCStop()

	case "plc_start":
		return ci.client.PLCStart()

	case "send_raw_hex":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRawTPKT(p.Hex)

	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 S7 客户端指令: %s", "Unknown S7 client command: %s"), method)
	}
}
