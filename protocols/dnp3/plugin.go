package dnp3

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

const ProtocolID = "dnp3"

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "DNP3",
		Description: "IEEE 1815-2012 电力 SCADA 规约 (FT3 CRC-16、Class 0-3、SBO/CROB、AO、冻结、主动上报、对时)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEEE 1815-2012",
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
		store := NewPointStore()
		si := &serverInstance{
			host:   host,
			store:  store,
			server: NewServer(host, store),
		}
		if cfgDir := host.ConfigDir(); cfgDir != "" {
			defPath := filepath.Join(cfgDir, ServerConfigFileName)
			si.defaultConfigPath = defPath
			si.configPath = defPath
			if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
				if werr := si.persistConfig(); werr != nil {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("写入默认 DNP3 配置文件失败 (%s): %v", "Failed to write default DNP3 config file (%s): %v"), defPath, werr),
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
						Summary:   fmt.Sprintf(core.Tr("加载 DNP3 配置文件失败，已保留默认配置 (%s): %v", "Failed to load DNP3 config file, keeping defaults (%s): %v"), defPath, lerr),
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
	store             *PointStore
	server            *Server
	cfgMu             sync.RWMutex
	defaultConfigPath string
	configPath        string
}

func (si *serverInstance) applyFileConfig(fc ServerFileConfig) {
	fc.normalize()
	si.server.ApplyConfig(fc.Server)
	si.store.LoadPoints(fc.Points)
}

func (si *serverInstance) buildFileConfig() ServerFileConfig {
	fc := ServerFileConfig{
		Version: 1,
		Server:  si.server.GetConfig(),
		Points:  si.store.ListPoints(),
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
			return fmt.Errorf(core.Tr("解析 DNP3 服务端配置失败: %w", "Failed to parse DNP3 server config: %w"), err)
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
			"points":            si.store.ListPoints(),
			"conns":             si.server.ListConns(),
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
		si.host.Log(core.FrameLog{Direction: core.DirSYS, Summary: fmt.Sprintf(core.Tr("已保存配置文件: %s", "Saved config file: %s"), target)})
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
		si.host.Log(core.FrameLog{Direction: core.DirSYS, Summary: fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), target)})
		return si.Invoke("get_snapshot", nil)

	case "reset_config_path":
		si.cfgMu.RLock()
		defPath := si.defaultConfigPath
		si.cfgMu.RUnlock()
		if defPath == "" {
			return nil, errors.New(core.Tr("未设置默认配置文件路径", "Default config file path is not set"))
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
		si.host.Log(core.FrameLog{Direction: core.DirSYS, Summary: fmt.Sprintf(core.Tr("已恢复默认配置文件: %s", "Restored default config file: %s"), defPath)})
		return si.Invoke("get_snapshot", nil)

	case "list_points":
		return si.store.ListPoints(), nil

	case "upsert_point":
		var p struct {
			Point     PointDef `json:"point"`
			EmitEvent bool     `json:"emitEvent"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.store.Upsert(p.Point, p.EmitEvent)
		_ = si.persistConfig()
		list := si.store.ListPoints()
		si.host.Emit("dnp3:points", list)
		si.server.emitConns()
		return list, nil

	case "delete_point":
		var p struct {
			Kind  string `json:"kind"`
			Index uint16 `json:"index"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.store.Delete(p.Kind, p.Index)
		_ = si.persistConfig()
		list := si.store.ListPoints()
		si.host.Emit("dnp3:points", list)
		return list, nil

	case "load_demo_points":
		si.store.LoadPoints(DefaultDemoPoints())
		_ = si.persistConfig()
		list := si.store.ListPoints()
		si.host.Emit("dnp3:points", list)
		return list, nil

	case "clear_events":
		si.store.ClearEvents()
		si.server.emitConns()
		return map[string]any{"ok": true}, nil

	case "set_sim_rules":
		var rules []SimRule
		if err := json.Unmarshal(params, &rules); err != nil {
			return nil, err
		}
		cfg := si.server.GetConfig()
		cfg.SimRules = rules
		si.server.ApplyConfig(cfg)
		_ = si.persistConfig()
		return cfg.SimRules, nil

	case "disconnect_conn":
		var p struct {
			ID uint64 `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"closed": si.server.DisconnectConn(p.ID)}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 DNP3 服务端指令: %s", "Unknown DNP3 server command: %s"), method)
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
			return fmt.Errorf(core.Tr("解析 DNP3 客户端配置失败: %w", "Failed to parse DNP3 client config: %w"), err)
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
			"points": ci.client.ListPoints(),
			"events": ci.client.ListEvents(),
			"polls":  ci.client.ListPolls(),
		}, nil

	case "reconnect":
		return map[string]any{"ok": ci.client.Reconnect() == nil}, nil

	case "clear_points":
		ci.client.ClearPoints()
		return map[string]any{"ok": true}, nil

	case "clear_events":
		ci.client.ClearEvents()
		return map[string]any{"ok": true}, nil

	case "clear_stats":
		ci.client.ClearStats()
		return map[string]any{"ok": true}, nil

	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil

	case "link_reset":
		return ci.client.LinkReset()

	case "link_status":
		return ci.client.LinkStatus()

	case "read_integrity":
		return ci.client.ReadIntegrity()

	case "read_class":
		var p struct {
			Class int `json:"class"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.ReadClass(p.Class)

	case "read_group":
		var p struct {
			Group     byte   `json:"group"`
			Variation byte   `json:"variation"`
			Qualifier byte   `json:"qualifier"`
			Start     uint16 `json:"start"`
			Stop      uint16 `json:"stop"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.ReadGroup(p.Group, p.Variation, p.Qualifier, p.Start, p.Stop)

	case "crob":
		var p struct {
			Index   uint16 `json:"index"`
			Mode    string `json:"mode"` // "sbo" | "direct" | "direct_nr"
			Code    byte   `json:"code"`
			Count   byte   `json:"count"`
			OnTime  uint32 `json:"onTime"`
			OffTime uint32 `json:"offTime"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Count == 0 {
			p.Count = 1
		}
		crob := CROB{Code: p.Code, Count: p.Count, OnTime: p.OnTime, OffTime: p.OffTime}
		switch p.Mode {
		case "sbo":
			return ci.client.SelectAndOperateCROB(p.Index, crob)
		case "direct_nr":
			return ci.client.OperateCROB(FCDIRECTOPERATENR, p.Index, crob)
		default:
			return ci.client.OperateCROB(FCDIRECTOPERATE, p.Index, crob)
		}

	case "analog_output":
		var p struct {
			Index     uint16  `json:"index"`
			Mode      string  `json:"mode"` // "sbo" | "direct" | "direct_nr"
			Variation byte    `json:"variation"`
			IntVal    int32   `json:"intVal"`
			FloatVal  float64 `json:"floatVal"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Mode == "sbo" {
			sel, err := ci.client.OperateAO(FCSELECT, p.Index, p.Variation, p.IntVal, p.FloatVal)
			if err != nil {
				return nil, fmt.Errorf(core.Tr("SELECT 失败: %w", "SELECT failed: %w"), err)
			}
			op, err := ci.client.OperateAO(FCOPERATE, p.Index, p.Variation, p.IntVal, p.FloatVal)
			if err != nil {
				return nil, fmt.Errorf(core.Tr("OPERATE 失败: %w", "OPERATE failed: %w"), err)
			}
			return map[string]any{"select": sel, "operate": op}, nil
		}
		fc := FCDIRECTOPERATE
		if p.Mode == "direct_nr" {
			fc = FCDIRECTOPERATENR
		}
		return ci.client.OperateAO(fc, p.Index, p.Variation, p.IntVal, p.FloatVal)

	case "write_time":
		var p struct {
			TimeMs int64 `json:"timeMs"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.WriteTime(p.TimeMs)

	case "clear_restart":
		return ci.client.ClearRestart()

	case "set_unsolicited":
		var p struct {
			Enable bool `json:"enable"`
			Class1 bool `json:"class1"`
			Class2 bool `json:"class2"`
			Class3 bool `json:"class3"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SetUnsolicited(p.Enable, p.Class1, p.Class2, p.Class3)

	case "assign_class":
		var p struct {
			Group byte `json:"group"`
			Class int  `json:"class"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.AssignClass(p.Group, p.Class)

	case "freeze":
		var p struct {
			Group      byte `json:"group"`
			ClearAfter bool `json:"clearAfter"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Freeze(p.Group, p.ClearAfter)

	case "delay_measure":
		return ci.client.DelayMeasure()

	case "restart":
		var p struct {
			Cold bool `json:"cold"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.Restart(p.Cold)

	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRawAPDU(p.Hex)

	default:
		return nil, fmt.Errorf(core.Tr("未知的 DNP3 客户端指令: %s", "Unknown DNP3 client command: %s"), method)
	}
}
