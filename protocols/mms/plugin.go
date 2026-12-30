package mms

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

const ProtocolID = "mms"

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "MMS",
		Description: "完整 OSI 栈 (TPKT/COTP/Session/Presentation/ACSE/MMS)，兼容 ISO 9506-2 与 IEC 61850-8-1",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEC 61850-8-1 / ISO 9506",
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
		store := NewVMDStore()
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
						Summary:   fmt.Sprintf(core.Tr("写入默认 MMS 配置文件失败 (%s): %v", "Failed to write default MMS config file (%s): %v"), defPath, werr),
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
						Summary:   fmt.Sprintf(core.Tr("加载 MMS 配置文件失败，已保留默认配置 (%s): %v", "Failed to load MMS config file; keeping defaults (%s): %v"), defPath, lerr),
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
			// Ensure default file store directory is initialized beside the executable if unset.
			if si.server.FileStore().RootDir() == "" {
				defFilesDir := filepath.Join(cfgDir, "mms-files")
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
	store             *VMDStore
	server            *Server
	cfgMu             sync.RWMutex
	defaultConfigPath string
	configPath        string
}

func (si *serverInstance) applyFileConfig(fc ServerFileConfig) {
	fc.normalize()
	si.server.ApplyConfig(fc.Server)
	if len(fc.Model.Domains) > 0 || len(fc.Model.Variables) > 0 || len(fc.Model.DataSets) > 0 {
		si.store.ApplySnapshot(fc.Model)
	} else if fc.Model.Identify.VendorName != "" || fc.Model.Identify.ModelName != "" {
		si.store.SetIdentify(fc.Model.Identify)
	}
}

func (si *serverInstance) buildFileConfig() ServerFileConfig {
	fc := ServerFileConfig{
		Version: 1,
		Server:  si.server.GetConfig(),
		Model:   si.store.Snapshot(),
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
			return fmt.Errorf(core.Tr("解析 MMS 服务端配置失败: %w", "Failed to parse MMS server config: %w"), err)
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
		files, _, _ := si.server.FileStore().List("", "", 500)
		if files == nil {
			files = []FileDirectoryEntry{}
		}
		return map[string]any{
			"config":            si.server.GetConfig(),
			"configPath":        cfgPath,
			"defaultConfigPath": defPath,
			"listenAddr":        si.server.ListenAddr(),
			"conns":             si.server.ListConns(),
			"stats":             si.server.Stats(),
			"model":             si.store.Snapshot(),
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

	case "get_model":
		return si.store.Snapshot(), nil

	case "set_identify":
		var info IdentifyInfo
		if err := json.Unmarshal(params, &info); err != nil {
			return nil, err
		}
		si.store.SetIdentify(info)
		_ = si.persistConfig()
		return si.store.Identify(), nil

	case "add_domain":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.store.AddDomain(p.Name); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.store.Snapshot(), nil

	case "delete_domain":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.store.DeleteDomain(p.Name); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.store.Snapshot(), nil

	case "upsert_variable":
		var entry VariableEntry
		if err := json.Unmarshal(params, &entry); err != nil {
			return nil, err
		}
		if err := si.store.UpsertVariable(entry); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.store.Snapshot(), nil

	case "delete_variable":
		var p struct {
			Domain string `json:"domain"`
			Name   string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.store.DeleteVariable(p.Domain, p.Name)
		_ = si.persistConfig()
		return si.store.Snapshot(), nil

	case "save_dataset":
		var entry DataSetEntry
		if err := json.Unmarshal(params, &entry); err != nil {
			return nil, err
		}
		if err := si.store.SaveDataSetDirect(entry); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.store.Snapshot(), nil

	case "delete_dataset":
		var p struct {
			Domain string `json:"domain"`
			Name   string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.store.DeleteDataSetDirect(p.Domain, p.Name)
		_ = si.persistConfig()
		return si.store.Snapshot(), nil

	case "push_report":
		var p struct {
			Domain  string `json:"domain"`
			DataSet string `json:"dataset"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		cnt, err := si.server.PushDataSetReport(p.Domain, p.DataSet)
		if err != nil {
			return nil, err
		}
		return map[string]any{"sent": cnt}, nil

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

	case "set_report_rules":
		var rules []ReportRule
		if err := json.Unmarshal(params, &rules); err != nil {
			return nil, err
		}
		cfg := si.server.GetConfig()
		cfg.ReportRules = rules
		si.server.ApplyConfig(cfg)
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return cfg.ReportRules, nil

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

	case "list_files":
		files, _, err := si.server.FileStore().List("", "", 500)
		if err != nil {
			return nil, err
		}
		if files == nil {
			files = []FileDirectoryEntry{}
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
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return si.Invoke("list_files", nil)

	case "import_file":
		var p struct {
			LocalPath  string `json:"localPath"`
			RemoteName string `json:"remoteName"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		entry, err := si.server.FileStore().ImportLocalFile(p.LocalPath, p.RemoteName)
		if err != nil {
			return nil, err
		}
		si.host.Log(core.FrameLog{Direction: core.DirSYS, Summary: fmt.Sprintf(core.Tr("已导入文件到服务端存储: %s (%d B)", "Imported file into server store: %s (%d B)"), entry.FileName, entry.SizeOfFile)})
		return si.Invoke("list_files", nil)

	case "export_file":
		var p struct {
			RemoteName string `json:"remoteName"`
			LocalPath  string `json:"localPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.FileStore().ExportToLocalFile(p.RemoteName, p.LocalPath); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "localPath": p.LocalPath}, nil

	case "rename_file":
		var p struct {
			OldName string `json:"oldName"`
			NewName string `json:"newName"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		code, _, msg := si.server.FileStore().Rename(p.OldName, p.NewName)
		if code >= 0 {
			return nil, fmt.Errorf("%s (%s)", msg, FileErrorName(code))
		}
		return si.Invoke("list_files", nil)

	case "delete_file":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		code, msg := si.server.FileStore().Delete(p.Name)
		if code >= 0 {
			return nil, fmt.Errorf("%s (%s)", msg, FileErrorName(code))
		}
		return si.Invoke("list_files", nil)

	case "init_demo_files":
		if err := si.server.FileStore().ForceSeedDemoFiles(); err != nil {
			return nil, err
		}
		return si.Invoke("list_files", nil)

	default:
		return nil, fmt.Errorf(core.Tr("未知的 MMS 服务端指令: %s", "Unknown MMS server command: %s"), method)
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
			return fmt.Errorf(core.Tr("解析 MMS 客户端配置失败: %w", "Failed to parse MMS client config: %w"), err)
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
			"config":  ci.client.GetConfig(),
			"status":  ci.client.Status(),
			"reports": ci.client.ListReports(),
			"polls":   ci.client.ListPolls(),
		}, nil

	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil

	case "status":
		return ci.client.StatusService()

	case "identify":
		return ci.client.Identify()

	case "get_name_list":
		var p struct {
			ObjectClass   int64  `json:"objectClass"`
			DomainID      string `json:"domainId"`
			ContinueAfter string `json:"continueAfter"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		names, more, lat, err := ci.client.GetNameList(p.ObjectClass, p.DomainID, p.ContinueAfter)
		if err != nil {
			return nil, err
		}
		return map[string]any{"names": names, "moreFollows": more, "latencyMs": lat}, nil

	case "browse_model":
		return ci.client.BrowseModel()

	case "read":
		var spec VariableAccessSpec
		if err := json.Unmarshal(params, &spec); err != nil {
			return nil, err
		}
		return ci.client.Read(spec)

	case "write":
		var p struct {
			Spec   VariableAccessSpec `json:"spec"`
			Values []DataValue        `json:"values"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Write(p.Spec, p.Values)

	case "get_var_attrs":
		var on ObjectName
		if err := json.Unmarshal(params, &on); err != nil {
			return nil, err
		}
		return ci.client.GetVarAttrs(on)

	case "define_dataset":
		var p struct {
			ListName ObjectName   `json:"listName"`
			Members  []ObjectName `json:"members"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.DefineDataSet(p.ListName, p.Members)

	case "get_dataset_attrs":
		var on ObjectName
		if err := json.Unmarshal(params, &on); err != nil {
			return nil, err
		}
		return ci.client.GetDataSetAttrs(on)

	case "delete_dataset":
		var on ObjectName
		if err := json.Unmarshal(params, &on); err != nil {
			return nil, err
		}
		return ci.client.DeleteDataSet(on)

	case "send_raw_mms":
		var p struct {
			PDUHex string `json:"pduHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRawMMS(p.PDUHex)

	case "clear_reports":
		ci.client.ClearReports()
		return map[string]any{"ok": true}, nil

	case "clear_stats":
		ci.client.ClearStats()
		return map[string]any{"ok": true}, nil

	case "reconnect":
		return map[string]any{"ok": ci.client.Reconnect() == nil}, nil

	case "file_directory":
		var p struct {
			FileSpec      string `json:"fileSpec"`
			ContinueAfter string `json:"continueAfter"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		entries, more, lat, err := ci.client.FileDirectory(p.FileSpec, p.ContinueAfter)
		if err != nil {
			return nil, err
		}
		return map[string]any{"files": entries, "moreFollows": more, "latencyMs": lat}, nil

	case "browse_files":
		var p struct {
			FileSpec string `json:"fileSpec"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		entries, err := ci.client.BrowseFiles(p.FileSpec)
		if err != nil {
			return nil, err
		}
		return map[string]any{"files": entries}, nil

	case "download_file":
		var p struct {
			RemoteName string `json:"remoteName"`
			LocalPath  string `json:"localPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.DownloadFile(p.RemoteName, p.LocalPath)

	case "upload_file":
		var p struct {
			LocalPath  string `json:"localPath"`
			RemoteName string `json:"remoteName"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.UploadFile(p.LocalPath, p.RemoteName)

	case "rename_file":
		var p struct {
			OldName string `json:"oldName"`
			NewName string `json:"newName"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.RenameFile(p.OldName, p.NewName)

	case "delete_file":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.DeleteFile(p.Name)

	default:
		return nil, fmt.Errorf(core.Tr("未知的 MMS 客户端指令: %s", "Unknown MMS client command: %s"), method)
	}
}
