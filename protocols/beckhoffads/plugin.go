package beckhoffads

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "Beckhoff ADS",
		Description: "倍福 TwinCAT AMS/ADS 协议（TCP 48898，Cmd 1..9、%I/%Q/%M/%MX 映像、符号句柄与符号表、SumUp 批量读写、DeviceNotification 实时推送）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "AMS/ADS TCP (TwinCAT)",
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
	if role == core.RoleServer {
		return json.MarshalIndent(DefaultServerConfig(), "", "  ")
	}
	return json.MarshalIndent(DefaultClientConfig(), "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		s := NewServer(host)
		si := &serverInstance{host: host, server: s}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					cfg := s.GetConfig()
					if werr := core.WriteJSONFileAtomic(p, cfg); werr != nil {
						s.logSys("ERROR", "", fmt.Sprintf(core.Tr("创建默认配置文件失败 (%s): %v", "Failed to create default config file (%s): %v"), p, werr), true)
					} else {
						s.logSys("CONFIG", "", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), p), false)
					}
				} else if err == nil {
					var loaded ServerConfig
					if rerr := core.ReadJSONFile(p, &loaded); rerr != nil {
						s.logSys("ERROR", "", fmt.Sprintf(core.Tr("加载配置文件失败，已保留默认值 (%s): %v", "Failed to load config file; keeping defaults (%s): %v"), p, rerr), true)
					} else {
						s.ApplyConfig(loaded)
						s.logSys("CONFIG", "", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), p), false)
					}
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

type serverInstance struct {
	host    core.Host
	server  *Server
	cfgMu   sync.RWMutex
	cfgPath string
	defPath string
}

func (si *serverInstance) Start(raw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 Beckhoff ADS 服务端配置失败: %w", "Failed to parse Beckhoff ADS server config: %w"), err)
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	si.persistCurrent()
	return nil
}

func (si *serverInstance) Stop() error {
	return si.server.Stop()
}

func (si *serverInstance) persistCurrent() {
	si.cfgMu.RLock()
	target := si.cfgPath
	si.cfgMu.RUnlock()
	if target != "" {
		_ = core.WriteJSONFileAtomic(target, si.server.GetConfig())
	}
}

func (si *serverInstance) snapshot() map[string]any {
	m := si.server.SnapshotMap()
	si.cfgMu.RLock()
	m["configPath"] = si.cfgPath
	m["defaultConfigPath"] = si.defPath
	si.cfgMu.RUnlock()
	return m
}

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return si.snapshot(), nil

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
			p.Config.normalize()
			si.server.ApplyConfig(*p.Config)
		}
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		if target != "" {
			if err := core.WriteJSONFileAtomic(target, si.server.GetConfig()); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = target
			si.cfgMu.Unlock()
		}
		return si.snapshot(), nil

	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		var cfg ServerConfig
		if err := core.ReadJSONFile(target, &cfg); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		si.server.ApplyConfig(cfg)
		return si.snapshot(), nil

	case "reset_config_path":
		def := DefaultServerConfig()
		def.normalize()
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		if defPath != "" {
			if err := core.WriteJSONFileAtomic(defPath, def); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.ApplyConfig(def)
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		si.persistCurrent()
		return si.snapshot(), nil

	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil

	case "disconnect_conn":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.DisconnectConn(p.ID); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "set_state":
		var p struct {
			State       string `json:"state"`
			DeviceState uint16 `json:"deviceState"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.SetADSState(p.State, p.DeviceState); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "set_symbol_value":
		var p struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.SetSymbolValue(p.Name, p.Value); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "add_symbol":
		var sym SymbolConfig
		if err := json.Unmarshal(params, &sym); err != nil {
			return nil, err
		}
		if err := si.server.AddOrUpdateSymbol(sym); err != nil {
			return nil, err
		}
		si.persistCurrent()
		return si.snapshot(), nil

	case "delete_symbol":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.DeleteSymbol(p.Name); err != nil {
			return nil, err
		}
		si.persistCurrent()
		return si.snapshot(), nil

	case "read_memory":
		var p struct {
			IndexGroup  uint32 `json:"indexGroup"`
			IndexOffset uint32 `json:"indexOffset"`
			Length      uint32 `json:"length"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return si.server.ReadMemory(p.IndexGroup, p.IndexOffset, p.Length)

	case "write_memory":
		var p struct {
			IndexGroup  uint32 `json:"indexGroup"`
			IndexOffset uint32 `json:"indexOffset"`
			Hex         string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.WriteMemory(p.IndexGroup, p.IndexOffset, p.Hex); err != nil {
			return nil, err
		}
		return si.server.ReadMemory(p.IndexGroup, p.IndexOffset, 64)

	default:
		return nil, fmt.Errorf(core.Tr("未知的服务端方法: %s", "Unknown server method: %s"), method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 Beckhoff ADS 客户端配置失败: %w", "Failed to parse Beckhoff ADS client config: %w"), err)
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
		return ci.client.SnapshotMap(), nil

	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return nil, err
		}
		return ci.client.Status(), nil

	case "read_device_info":
		return ci.client.ReadDeviceInfo()

	case "read_state":
		return ci.client.ReadState()

	case "write_control":
		var p struct {
			State       string `json:"state"`
			DeviceState uint16 `json:"deviceState"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.WriteControl(p.State, p.DeviceState)

	case "read_address":
		var p struct {
			IndexGroup  uint32 `json:"indexGroup"`
			IndexOffset uint32 `json:"indexOffset"`
			Length      uint32 `json:"length"`
			DataType    string `json:"dataType"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.ReadAddress(p.IndexGroup, p.IndexOffset, p.Length, p.DataType)

	case "write_address":
		var p struct {
			IndexGroup  uint32 `json:"indexGroup"`
			IndexOffset uint32 `json:"indexOffset"`
			DataType    string `json:"dataType"`
			Value       string `json:"value"`
			Size        uint32 `json:"size"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.WriteAddress(p.IndexGroup, p.IndexOffset, p.DataType, p.Value, p.Size)

	case "get_symbol_handle":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		h, err := ci.client.GetSymbolHandle(p.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"symbol": p.Name, "handle": h, "handleHex": fmt.Sprintf("0x%08X", h)}, nil

	case "release_symbol_handle":
		var p struct {
			Name   string `json:"name"`
			Handle uint32 `json:"handle"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.ReleaseSymbolHandle(p.Name, p.Handle); err != nil {
			return nil, err
		}
		return map[string]any{"released": true}, nil

	case "read_symbol":
		var p struct {
			Name     string `json:"name"`
			DataType string `json:"dataType"`
			Size     uint32 `json:"size"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.ReadSymbol(p.Name, p.DataType, p.Size)

	case "write_symbol":
		var p struct {
			Name     string `json:"name"`
			DataType string `json:"dataType"`
			Value    string `json:"value"`
			Size     uint32 `json:"size"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.WriteSymbol(p.Name, p.DataType, p.Value, p.Size)

	case "list_symbols":
		return ci.client.ListSymbols()

	case "sumup_read":
		var p struct {
			Items []SumUpReadItem `json:"items"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SumUpRead(p.Items)

	case "add_notification":
		var p AddNotificationParams
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.AddNotification(p)

	case "delete_notification":
		var p struct {
			Handle uint32 `json:"handle"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.DeleteNotification(p.Handle); err != nil {
			return nil, err
		}
		return map[string]any{"deleted": p.Handle}, nil

	case "clear_notifications":
		ci.client.ClearNotifications()
		return map[string]any{"cleared": true}, nil

	case "set_polls":
		var list []PollTask
		if err := json.Unmarshal(params, &list); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(list), nil

	case "send_raw_hex":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SendRawHex(p.Hex); err != nil {
			return nil, err
		}
		return map[string]any{"sent": true}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的客户端方法: %s", "Unknown client method: %s"), method)
	}
}
