package modbustcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

const ProtocolNameID = "modbus-tcp"

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolNameID,
		Name:        "Modbus-TCP",
		Description: "符合 Modbus AP V1.1b3 与 TCP/IP 实现指南 V1.0b 的完整服务端/客户端模拟",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "V1.1b3 / V1.0b",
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
		store := NewDataStore()
		si := &serverInstance{
			host:            host,
			store:           store,
			server:          NewServer(host, store),
			defaultRowCount: DefaultRowCount,
		}
		if cfgDir := host.ConfigDir(); cfgDir != "" {
			defaultPath := filepath.Join(cfgDir, ServerConfigFileName)
			si.defaultConfigPath = defaultPath
			si.configPath = defaultPath
			if _, err := os.Stat(defaultPath); errors.Is(err, os.ErrNotExist) {
				if werr := si.persistConfig(); werr != nil {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("写入默认配置文件失败 (%s): %v", "Failed to write default config file (%s): %v"), defaultPath, werr),
						IsError:   true,
					})
				} else {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defaultPath),
					})
				}
			} else if err == nil {
				fc, lerr := loadServerFileConfig(defaultPath)
				if lerr != nil {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("加载配置文件失败，已保留默认配置 (%s): %v", "Failed to load config file; keeping defaults (%s): %v"), defaultPath, lerr),
						IsError:   true,
					})
				} else {
					si.applyFileConfig(fc)
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), defaultPath),
					})
				}
			}
		}
		return si, nil
	case core.RoleClient:
		return &clientInstance{
			client: NewClient(host),
		}, nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的角色: %s", "Unsupported role: %s"), role)
	}
}

// --- Server Plugin Adapter ---

type serverInstance struct {
	host              core.Host
	store             *DataStore
	server            *Server
	cfgMu             sync.RWMutex
	defaultConfigPath string
	configPath        string
	defaultRowCount   int
}

func (si *serverInstance) Start(cfgRaw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(cfgRaw) > 0 {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析服务端配置失败: %w", "Failed to parse server config: %w"), err)
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	if err := si.persistConfig(); err != nil {
		si.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Summary:   fmt.Sprintf(core.Tr("保存配置文件失败: %v", "Failed to save config file: %v"), err),
			IsError:   true,
		})
	}
	return nil
}

func (si *serverInstance) Stop() error {
	return si.server.Stop()
}

// uint8sToInts prevents encoding/json from serializing []uint8 ([]byte) as a base64 string.
func uint8sToInts(src []uint8) []int {
	out := make([]int, len(src))
	for i, v := range src {
		out[i] = int(v)
	}
	return out
}

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		slaves := si.store.ListIDs()
		ranges := make(map[uint8]map[TableType]AddressRange, len(slaves))
		for _, id := range slaves {
			if s, ok := si.store.Get(id); ok {
				ranges[id] = s.GetRanges()
			}
		}
		si.cfgMu.RLock()
		cfgPath := si.configPath
		defPath := si.defaultConfigPath
		rowCount := si.defaultRowCount
		si.cfgMu.RUnlock()
		return map[string]any{
			"config":            si.server.GetConfig(),
			"configPath":        cfgPath,
			"defaultConfigPath": defPath,
			"defaultRowCount":   rowCount,
			"minRowCount":       MinRowCount,
			"maxRowCount":       MaxRowCount,
			"listenAddr":        si.server.ListenAddr(),
			"conns":             si.server.ListConns(),
			"stats":             si.server.Stats(),
			"slaves":            uint8sToInts(slaves),
			"ranges":            ranges,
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

	case "set_default_row_count":
		var p struct {
			RowCount int `json:"rowCount"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.RowCount < MinRowCount || p.RowCount > MaxRowCount {
			return nil, fmt.Errorf(core.Tr("行数超出允许范围 (%d..%d): %d", "Row count out of allowed range (%d..%d): %d"), MinRowCount, MaxRowCount, p.RowCount)
		}
		si.cfgMu.Lock()
		si.defaultRowCount = p.RowCount
		si.cfgMu.Unlock()
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return map[string]any{"rowCount": p.RowCount}, nil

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
		target := si.configPath
		si.cfgMu.RUnlock()
		if p.Path != "" {
			target = p.Path
		}
		if err := saveServerFileConfig(target, si.buildFileConfig()); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.configPath = target
		si.cfgMu.Unlock()
		si.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Summary:   fmt.Sprintf(core.Tr("已保存配置文件: %s", "Saved config file: %s"), target),
		})
		return map[string]any{"configPath": target}, nil

	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		si.cfgMu.RLock()
		target := si.configPath
		si.cfgMu.RUnlock()
		if p.Path != "" {
			target = p.Path
		}
		fc, err := loadServerFileConfig(target)
		if err != nil {
			return nil, err
		}
		si.applyFileConfig(fc)
		si.cfgMu.Lock()
		si.configPath = target
		si.cfgMu.Unlock()
		si.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Summary:   fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), target),
		})
		return si.Invoke("get_snapshot", nil)

	case "reset_config_path":
		si.cfgMu.RLock()
		defPath := si.defaultConfigPath
		si.cfgMu.RUnlock()
		if defPath == "" {
			return nil, errors.New(core.Tr("当前环境未设置默认配置文件路径", "Default config file path is not set in current environment"))
		}
		if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
			if err := saveServerFileConfig(defPath, DefaultServerFileConfig()); err != nil {
				return nil, err
			}
		}
		fc, err := loadServerFileConfig(defPath)
		if err != nil {
			return nil, err
		}
		si.applyFileConfig(fc)
		si.cfgMu.Lock()
		si.configPath = defPath
		si.cfgMu.Unlock()
		si.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Summary:   fmt.Sprintf(core.Tr("已恢复默认配置文件: %s", "Restored default config file: %s"), defPath),
		})
		return si.Invoke("get_snapshot", nil)

	case "list_slaves":
		return uint8sToInts(si.store.ListIDs()), nil

	case "add_slave":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.store.Add(p.UnitID)
		_ = si.persistConfig()
		return uint8sToInts(si.store.ListIDs()), nil

	case "remove_slave":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.store.Remove(p.UnitID); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return uint8sToInts(si.store.ListIDs()), nil

	case "set_range":
		var p struct {
			UnitID uint8     `json:"unitId"`
			Table  TableType `json:"table"`
			Start  uint16    `json:"start"`
			End    uint16    `json:"end"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		s := si.store.GetOrCreate(p.UnitID)
		if err := s.SetRange(p.Table, p.Start, p.End); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return s.GetRanges(), nil

	case "get_ranges":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		s := si.store.GetOrCreate(p.UnitID)
		return s.GetRanges(), nil

	case "read_table":
		var p struct {
			UnitID uint8     `json:"unitId"`
			Table  TableType `json:"table"`
			Start  uint16    `json:"start"`
			Count  int       `json:"count"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Count <= 0 {
			si.cfgMu.RLock()
			p.Count = si.defaultRowCount
			si.cfgMu.RUnlock()
			if p.Count <= 0 {
				p.Count = DefaultRowCount
			}
		}
		if p.Count > MaxRowCount {
			p.Count = MaxRowCount
		}
		s := si.store.GetOrCreate(p.UnitID)
		return map[string]any{
			"rows":  s.ReadRowsDirect(p.Table, p.Start, p.Count),
			"range": s.GetRanges()[p.Table],
		}, nil

	case "write_cells":
		var p struct {
			UnitID uint8     `json:"unitId"`
			Table  TableType `json:"table"`
			Cells  []struct {
				Address uint16  `json:"address"`
				Value   *uint16 `json:"value,omitempty"`
				Label   *string `json:"label,omitempty"`
			} `json:"cells"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		s := si.store.GetOrCreate(p.UnitID)
		for _, c := range p.Cells {
			if c.Value != nil {
				s.SetCellDirect(p.Table, c.Address, *c.Value)
			}
			if c.Label != nil {
				s.SetLabel(p.Table, c.Address, *c.Label)
			}
		}
		return map[string]any{"ok": true}, nil

	case "get_device_id":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return si.store.GetOrCreate(p.UnitID).GetDeviceID(), nil

	case "set_device_id":
		var p struct {
			UnitID   uint8          `json:"unitId"`
			DeviceID DeviceIDConfig `json:"deviceId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.store.GetOrCreate(p.UnitID).SetDeviceID(p.DeviceID)
		_ = si.persistConfig()
		return si.store.GetOrCreate(p.UnitID).GetDeviceID(), nil

	case "load_demo":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		seedDemoSlave(si.store.GetOrCreate(p.UnitID))
		return map[string]any{"ok": true}, nil

	case "clear_slave":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		s := si.store.GetOrCreate(p.UnitID)
		s.ImportSnapshot(SlaveSnapshot{UnitID: p.UnitID, Ranges: s.GetRanges(), DeviceID: s.GetDeviceID()})
		return map[string]any{"ok": true}, nil

	case "export_data":
		return si.store.ExportAll(), nil

	case "import_data":
		var snaps []SlaveSnapshot
		if err := json.Unmarshal(params, &snaps); err != nil {
			return nil, err
		}
		if err := si.store.ImportAll(snaps); err != nil {
			return nil, err
		}
		return uint8sToInts(si.store.ListIDs()), nil

	case "disconnect_conn":
		var p struct {
			ID uint64 `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"closed": si.server.DisconnectConn(p.ID)}, nil

	case "set_fault_rules":
		var rules []FaultRule
		if err := json.Unmarshal(params, &rules); err != nil {
			return nil, err
		}
		cfg := si.server.GetConfig()
		cfg.FaultRules = rules
		si.server.ApplyConfig(cfg)
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return cfg.FaultRules, nil

	case "set_sim_rules":
		var rules []SimRule
		if err := json.Unmarshal(params, &rules); err != nil {
			return nil, err
		}
		cfg := si.server.GetConfig()
		cfg.SimRules = rules
		si.server.ApplyConfig(cfg)
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return cfg.SimRules, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的服务端指令: %s", "Unknown server command: %s"), method)
	}
}

// --- Client Plugin Adapter ---

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(cfgRaw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(cfgRaw) > 0 {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析客户端配置失败: %w", "Failed to parse client config: %w"), err)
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
			"polls":  ci.client.ListPollTasks(),
		}, nil

	case "send_request":
		var p RequestParams
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRequest(p)

	case "send_raw":
		var p struct {
			UnitID uint8  `json:"unitId"`
			PDUHex string `json:"pduHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRawPDU(p.UnitID, p.PDUHex)

	case "set_poll_tasks":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		if err := ci.client.SetPollTasks(tasks); err != nil {
			return nil, err
		}
		return ci.client.ListPollTasks(), nil

	case "toggle_poll_task":
		var p struct {
			ID      string `json:"id"`
			Enabled bool   `json:"enabled"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": ci.client.TogglePollTask(p.ID, p.Enabled)}, nil

	case "clear_stats":
		ci.client.ClearStats()
		return map[string]any{"ok": true}, nil

	case "reconnect":
		return map[string]any{"ok": ci.client.Reconnect() == nil}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的客户端指令: %s", "Unknown client command: %s"), method)
	}
}
