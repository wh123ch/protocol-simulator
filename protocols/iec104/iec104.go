package iec104

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

const ProtocolID = "iec104"

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "IEC104",
		Description: "完整 APCI (I/S/U, t0/t1/t2/t3, k/w) 与全系列常用 ASDU 及文件传输",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEC 60870-5-104",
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
						Summary:   fmt.Sprintf(core.Tr("写入默认 IEC 104 配置文件失败 (%s): %v", "Failed to write default IEC 104 config file (%s): %v"), defPath, werr),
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
						Summary:   fmt.Sprintf(core.Tr("加载 IEC 104 配置文件失败，已保留默认配置 (%s): %v", "Failed to load IEC 104 config file; keeping defaults (%s): %v"), defPath, lerr),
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
			if si.server.FileStore().RootDir() == "" {
				defFilesDir := filepath.Join(cfgDir, "iec104-files")
				if err := si.server.FileStore().SetRootDir(defFilesDir); err == nil {
					_ = si.server.FileStore().EnsureDemoFiles()
					cfg := si.server.GetConfig()
					cfg.FileStoreDir = si.server.FileStore().RootDir()
					si.server.ApplyConfig(cfg)
				}
			} else {
				_ = si.server.FileStore().EnsureDemoFiles()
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
	if len(fc.Points) > 0 {
		si.store.ApplySnapshot(fc.Points)
	}
}

func (si *serverInstance) buildFileConfig() ServerFileConfig {
	fc := ServerFileConfig{
		Version: 1,
		Server:  si.server.GetConfig(),
		Points:  si.store.Snapshot(),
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
			return fmt.Errorf(core.Tr("解析 IEC 104 服务端配置失败: %w", "Failed to parse IEC 104 server config: %w"), err)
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
		files, _ := si.server.FileStore().List()
		if files == nil {
			files = []FileEntry{}
		}
		return map[string]any{
			"config":            si.server.GetConfig(),
			"configPath":        cfgPath,
			"defaultConfigPath": defPath,
			"listenAddr":        si.server.ListenAddr(),
			"conns":             si.server.ListConns(),
			"stats":             si.server.Stats(),
			"points":            si.store.Snapshot(),
			"params":            si.server.ListParams(),
			"fileStoreDir":      si.server.FileStore().RootDir(),
			"files":             files,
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
			return nil, errors.New(core.Tr("未设置默认配置文件路径", "Default config file path not set"))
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

	case "get_points":
		return si.store.Snapshot(), nil

	case "upsert_point":
		var p PointEntry
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.store.Upsert(p); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.store.Snapshot(), nil

	case "delete_point":
		var p struct {
			CA  uint16 `json:"ca"`
			IOA uint32 `json:"ioa"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.store.Delete(p.CA, p.IOA)
		_ = si.persistConfig()
		return si.store.Snapshot(), nil

	case "push_point":
		var p struct {
			CA       uint16 `json:"ca"`
			IOA      uint32 `json:"ioa"`
			WithTime bool   `json:"withTime"`
			TimeMode string `json:"timeMode"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		mode := p.TimeMode
		if mode == "" {
			if p.WithTime {
				mode = "cp56"
			} else {
				mode = "none"
			}
		}
		cnt, err := si.server.PushPointWithMode(p.CA, p.IOA, mode)
		if err != nil {
			return nil, err
		}
		return map[string]any{"sent": cnt}, nil

	case "push_custom_asdu":
		var p struct {
			CA     uint16     `json:"ca"`
			TypeID uint8      `json:"typeId"`
			COT    uint8      `json:"cot"`
			Object InfoObject `json:"object"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		cnt, err := si.server.PushCustomASDU(p.CA, p.TypeID, p.COT, p.Object)
		if err != nil {
			return nil, err
		}
		return map[string]any{"sent": cnt}, nil

	case "get_params":
		return si.server.ListParams(), nil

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

	case "load_demo":
		si.store.LoadDemo()
		_ = si.persistConfig()
		return si.store.Snapshot(), nil

	case "disconnect_conn":
		var p struct {
			ID uint64 `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"closed": si.server.DisconnectConn(p.ID)}, nil

	case "reset_stats":
		si.server.ResetStats()
		return si.Invoke("get_snapshot", nil)

	case "save_governance":
		var gov core.GovernanceConfig
		if len(params) > 0 {
			if err := json.Unmarshal(params, &gov); err != nil {
				return nil, err
			}
		}
		gov = core.NormalizeGovernanceConfig(gov)
		cfg := si.server.GetConfig()
		cfg.Governance = gov
		cfg.MaxConnections = gov.MaxConnections
		cfg.IPWhitelistEnabled = gov.IPWhitelistEnabled
		cfg.IPWhitelist = append([]string(nil), gov.IPWhitelist...)
		cfg.ResponseDelayMs = gov.ResponseDelayMs
		si.server.ApplyConfig(cfg)
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return si.Invoke("get_snapshot", nil)

	case "list_files":
		files, err := si.server.FileStore().List()
		if err != nil {
			return nil, err
		}
		if files == nil {
			files = []FileEntry{}
		}
		return map[string]any{"dir": si.server.FileStore().RootDir(), "files": files}, nil

	case "set_file_store_dir":
		var p struct {
			Dir string `json:"dir"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.FileStore().SetRootDir(p.Dir); err != nil {
			return nil, err
		}
		cfg := si.server.GetConfig()
		cfg.FileStoreDir = si.server.FileStore().RootDir()
		si.server.ApplyConfig(cfg)
		_ = si.persistConfig()
		return si.Invoke("list_files", nil)

	case "import_file":
		var p struct {
			LocalPath string `json:"localPath"`
			NOF       uint16 `json:"nof"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if _, err := si.server.FileStore().ImportLocalFile(p.LocalPath, p.NOF); err != nil {
			return nil, err
		}
		return si.Invoke("list_files", nil)

	case "export_file":
		var p struct {
			NOF       uint16 `json:"nof"`
			LocalPath string `json:"localPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.FileStore().ExportToLocalFile(p.NOF, p.LocalPath); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil

	case "delete_file":
		var p struct {
			NOF uint16 `json:"nof"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.FileStore().Delete(p.NOF); err != nil {
			return nil, err
		}
		return si.Invoke("list_files", nil)

	case "init_demo_files":
		if err := si.server.FileStore().ForceSeedDemoFiles(); err != nil {
			return nil, err
		}
		return si.Invoke("list_files", nil)

	default:
		return nil, fmt.Errorf(core.Tr("未知的 IEC 104 服务端指令: %s", "Unknown IEC 104 server command: %s"), method)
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
			return fmt.Errorf(core.Tr("解析 IEC 104 客户端配置失败: %w", "Failed to parse IEC 104 client config: %w"), err)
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

	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil

	case "start_dt":
		return map[string]any{"ok": true}, ci.client.StartDT()

	case "stop_dt":
		return map[string]any{"ok": true}, ci.client.StopDT()

	case "test_fr":
		return map[string]any{"ok": true}, ci.client.TestFR()

	case "general_interrogation":
		var p struct {
			CA  uint16 `json:"ca"`
			QOI uint8  `json:"qoi"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return ci.client.GeneralInterrogation(p.CA, p.QOI)

	case "counter_interrogation":
		var p struct {
			CA  uint16 `json:"ca"`
			QCC uint8  `json:"qcc"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return ci.client.CounterInterrogation(p.CA, p.QCC)

	case "clock_sync":
		var p struct {
			CA     uint16 `json:"ca"`
			TimeMs int64  `json:"timeMs"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return ci.client.ClockSync(p.CA, p.TimeMs)

	case "read_point":
		var p struct {
			CA  uint16 `json:"ca"`
			IOA uint32 `json:"ioa"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.ReadPoint(p.CA, p.IOA)

	case "test_command":
		var p struct {
			CA  uint16 `json:"ca"`
			TSC uint16 `json:"tsc"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return ci.client.TestCommand(p.CA, p.TSC)

	case "reset_process":
		var p struct {
			CA  uint16 `json:"ca"`
			QRP uint8  `json:"qrp"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return ci.client.ResetProcess(p.CA, p.QRP)

	case "single_command":
		var p struct {
			CA         uint16 `json:"ca"`
			IOA        uint32 `json:"ioa"`
			On         bool   `json:"on"`
			SelectExec bool   `json:"selectExec"`
			QU         uint8  `json:"qu"`
			WithTime   bool   `json:"withTime"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendSingleCommandEx(p.CA, p.IOA, p.On, p.SelectExec, p.QU, p.WithTime)

	case "double_command":
		var p struct {
			CA         uint16 `json:"ca"`
			IOA        uint32 `json:"ioa"`
			DPI        uint8  `json:"dpi"`
			SelectExec bool   `json:"selectExec"`
			QU         uint8  `json:"qu"`
			WithTime   bool   `json:"withTime"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendDoubleCommandEx(p.CA, p.IOA, p.DPI, p.SelectExec, p.QU, p.WithTime)

	case "regulating_command":
		var p struct {
			CA         uint16 `json:"ca"`
			IOA        uint32 `json:"ioa"`
			DPI        uint8  `json:"dpi"`
			SelectExec bool   `json:"selectExec"`
			QU         uint8  `json:"qu"`
			WithTime   bool   `json:"withTime"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRegulatingStepCommand(p.CA, p.IOA, p.DPI, p.SelectExec, p.QU, p.WithTime)

	case "bitstring_command":
		var p struct {
			CA       uint16 `json:"ca"`
			IOA      uint32 `json:"ioa"`
			UintVal  uint32 `json:"uintVal"`
			WithTime bool   `json:"withTime"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendBitstringCommand(p.CA, p.IOA, p.UintVal, p.WithTime)

	case "setpoint":
		var p struct {
			CA         uint16  `json:"ca"`
			IOA        uint32  `json:"ioa"`
			TypeID     uint8   `json:"typeId"`
			FloatVal   float32 `json:"floatVal"`
			IntVal     int32   `json:"intVal"`
			SelectExec bool    `json:"selectExec"`
			QL         uint8   `json:"ql"`
			WithTime   bool    `json:"withTime"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendSetpointEx(p.CA, p.IOA, p.TypeID, p.FloatVal, p.IntVal, p.SelectExec, p.QL, p.WithTime)

	case "deactivate_command":
		var p struct {
			CA       uint16  `json:"ca"`
			IOA      uint32  `json:"ioa"`
			TypeID   uint8   `json:"typeId"`
			On       bool    `json:"on"`
			DPI      uint8   `json:"dpi"`
			FloatVal float32 `json:"floatVal"`
			IntVal   int32   `json:"intVal"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendDeactivateCommand(p.CA, p.IOA, p.TypeID, p.On, p.DPI, p.FloatVal, p.IntVal)

	case "test_command_time":
		var p struct {
			CA     uint16 `json:"ca"`
			TSC    uint16 `json:"tsc"`
			TimeMs int64  `json:"timeMs"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return ci.client.TestCommandWithTime(p.CA, p.TSC, p.TimeMs)

	case "delay_acquisition":
		var p struct {
			CA        uint16 `json:"ca"`
			ElapsedMs uint16 `json:"elapsedMs"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendDelayAcquisition(p.CA, p.ElapsedMs)

	case "send_parameter":
		var p struct {
			CA       uint16  `json:"ca"`
			IOA      uint32  `json:"ioa"`
			TypeID   uint8   `json:"typeId"`
			FloatVal float32 `json:"floatVal"`
			IntVal   int32   `json:"intVal"`
			QPM      uint8   `json:"qpm"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendParameter(p.CA, p.IOA, p.TypeID, p.FloatVal, p.IntVal, p.QPM)

	case "activate_parameter":
		var p struct {
			CA    uint16 `json:"ca"`
			IOA   uint32 `json:"ioa"`
			QPA   uint8  `json:"qpa"`
			Deact bool   `json:"deact"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.ActivateParameter(p.CA, p.IOA, p.QPA, p.Deact)

	case "query_log":
		var p struct {
			CA      uint16 `json:"ca"`
			NOF     uint16 `json:"nof"`
			StartMs int64  `json:"startMs"`
			StopMs  int64  `json:"stopMs"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.QueryLog(p.CA, p.NOF, p.StartMs, p.StopMs)

	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRawAPDU(p.Hex)

	case "clear_points":
		ci.client.ClearPoints()
		return map[string]any{"ok": true}, nil

	case "clear_events":
		ci.client.ClearEvents()
		return map[string]any{"ok": true}, nil

	case "clear_stats":
		ci.client.ClearStats()
		return map[string]any{"ok": true}, nil

	case "reconnect":
		return map[string]any{"ok": ci.client.Reconnect() == nil}, nil

	case "browse_files":
		var p struct {
			CA uint16 `json:"ca"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		list, err := ci.client.BrowseFiles(p.CA)
		if err != nil {
			return nil, err
		}
		return map[string]any{"files": list}, nil

	case "download_file":
		var p struct {
			CA        uint16 `json:"ca"`
			NOF       uint16 `json:"nof"`
			LocalPath string `json:"localPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.DownloadFile(p.CA, p.NOF, p.LocalPath)

	case "upload_file":
		var p struct {
			CA        uint16 `json:"ca"`
			NOF       uint16 `json:"nof"`
			LocalPath string `json:"localPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.UploadFile(p.CA, p.NOF, p.LocalPath)

	case "delete_file":
		var p struct {
			CA  uint16 `json:"ca"`
			NOF uint16 `json:"nof"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.DeleteFile(p.CA, p.NOF)

	default:
		return nil, fmt.Errorf(core.Tr("未知的 IEC 104 客户端指令: %s", "Unknown IEC 104 client command: %s"), method)
	}
}
