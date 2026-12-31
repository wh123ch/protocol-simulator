package iccp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
	"protosim/protocols/mms"
)

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        DisplayName,
		Description: "电力调度中心互联协议 (IEC 60870-6 / TASE.2 / ICCP)，基于完整 OSI/MMS 栈，支持 Blocks 1/2/4/5、双边表访问控制及可选 TLS (3782)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     ProtocolVersion,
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
		return marshalServerFileConfig(DefaultServerFileConfig())
	}
	return json.MarshalIndent(DefaultClientConfig(), "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		store := NewICCPStore()
		srv := NewServer(host, store)
		si := &serverInstance{host: host, store: store, server: srv}
		if host != nil {
			if cfgDir := host.ConfigDir(); cfgDir != "" {
				cdir := filepath.Join(cfgDir, DefaultCertsDirName)
				defPath := filepath.Join(cfgDir, ServerConfigFileName)
				si.defaultConfigPath = defPath
				si.configPath = defPath
				cfg := srv.GetConfig()
				cfg.CertsDir = cdir
				srv.ApplyConfig(cfg)
				if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
					if werr := si.persistConfig(); werr != nil {
						srv.logSys("ERROR", core.Tr("写入默认 ICCP 配置文件失败: ", "Failed to write default ICCP config: ")+werr.Error(), true)
					} else {
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), false)
					}
				} else if err == nil {
					if fc, lerr := loadServerFileConfig(defPath); lerr != nil {
						srv.logSys("ERROR", core.Tr("加载 ICCP 配置文件失败，使用默认配置: ", "Failed to load ICCP config; using defaults: ")+lerr.Error(), true)
					} else {
						if fc.Server.CertsDir == "" {
							fc.Server.CertsDir = cdir
						}
						si.applyFileConfig(fc)
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), defPath), false)
					}
				}
			}
		}
		return si, nil

	case core.RoleClient:
		cli := NewClient(host)
		if host != nil {
			if cfgDir := host.ConfigDir(); cfgDir != "" {
				cfg := cli.GetConfig()
				cfg.CertsDir = filepath.Join(cfgDir, DefaultCertsDirName)
				cli.mu.Lock()
				cli.cfg = cfg
				cli.mu.Unlock()
			}
		}
		return &clientInstance{client: cli}, nil

	default:
		return nil, fmt.Errorf(core.Tr("不支持的角色: %s", "Unsupported role: %s"), role)
	}
}

// --- Server Instance ---

type serverInstance struct {
	host              core.Host
	store             *ICCPStore
	server            *Server
	cfgMu             sync.RWMutex
	defaultConfigPath string
	configPath        string
}

func (si *serverInstance) applyFileConfig(fc ServerFileConfig) {
	fc.normalize()
	si.server.ApplyConfig(fc.Server)
	si.store.ApplySnapshot(fc.Model)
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

func (si *serverInstance) snapshot() map[string]any {
	m := si.server.SnapshotMap()
	si.cfgMu.RLock()
	m["configPath"] = si.configPath
	m["defaultConfigPath"] = si.defaultConfigPath
	si.cfgMu.RUnlock()
	return m
}

func (si *serverInstance) Start(cfgRaw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(cfgRaw) > 0 && string(cfgRaw) != "{}" {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 ICCP 服务端配置失败: %w", "Failed to parse ICCP server config: %w"), err)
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
		return si.snapshot(), nil

	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		_ = si.persistConfig()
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
		return si.snapshot(), nil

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
		return si.snapshot(), nil

	case "reset_config_path":
		si.cfgMu.RLock()
		defPath := si.defaultConfigPath
		si.cfgMu.RUnlock()
		if defPath == "" {
			return nil, errors.New(core.Tr("未设置默认配置文件路径", "Default config file path not set"))
		}
		fc := DefaultServerFileConfig()
		fc.Server.CertsDir = filepath.Join(filepath.Dir(defPath), DefaultCertsDirName)
		if err := saveServerFileConfig(defPath, fc); err != nil {
			return nil, err
		}
		si.applyFileConfig(fc)
		si.cfgMu.Lock()
		si.configPath = defPath
		si.cfgMu.Unlock()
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
		err := si.server.DisconnectConn(p.ID)
		return si.snapshot(), err

	case "set_identify":
		var info IdentifyInfo
		if err := json.Unmarshal(params, &info); err != nil {
			return nil, err
		}
		si.store.SetIdentify(info)
		_ = si.persistConfig()
		return si.snapshot(), nil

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
		return si.snapshot(), nil

	case "upsert_point":
		var pt PointEntry
		if err := json.Unmarshal(params, &pt); err != nil {
			return nil, err
		}
		if err := si.store.UpsertPoint(pt); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "delete_point":
		var p struct {
			Domain string `json:"domain"`
			Name   string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.store.DeletePoint(p.Domain, p.Name)
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "save_dataset":
		var ds DataSetEntry
		if err := json.Unmarshal(params, &ds); err != nil {
			return nil, err
		}
		if err := si.store.SaveDataSetDirect(ds); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.snapshot(), nil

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
		return si.snapshot(), nil

	case "upsert_blt":
		var b BilateralTable
		if err := json.Unmarshal(params, &b); err != nil {
			return nil, err
		}
		if err := si.store.UpsertBLT(b); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "delete_blt":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.store.DeleteBLT(p.ID)
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "set_device_tag":
		var p struct {
			Domain string   `json:"domain"`
			Name   string   `json:"name"`
			Tag    TagState `json:"tag"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.store.SetDeviceTagDirect(p.Domain, p.Name, p.Tag); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "push_report":
		var p struct {
			Domain  string `json:"domain"`
			DataSet string `json:"dataset"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		sent, err := si.server.PushDataSetReport(p.Domain, p.DataSet)
		if err != nil {
			return nil, err
		}
		m := si.snapshot()
		m["sent"] = sent
		return m, nil

	case "trigger_operator_request":
		var p struct {
			Domain string `json:"domain"`
			TSName string `json:"tsName"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		sent := si.server.TriggerOperatorRequest(p.Domain, p.TSName)
		m := si.snapshot()
		m["sent"] = sent
		return m, nil

	case "send_im":
		var p struct {
			Domain   string `json:"domain"`
			InfoRef  int32  `json:"infoRef"`
			LocalRef int32  `json:"localRef"`
			MsgID    int32  `json:"msgId"`
			Capacity int    `json:"capacity"`
			Text     string `json:"text"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		sent, err := si.server.SendInfoMessage(p.Domain, p.InfoRef, p.LocalRef, p.MsgID, p.Capacity, p.Text)
		if err != nil {
			return nil, err
		}
		m := si.snapshot()
		m["sent"] = sent
		return m, nil

	case "clear_ims":
		si.store.ClearIMs()
		return si.snapshot(), nil

	case "send_event_notification":
		var p struct {
			Domain string `json:"domain"`
			Device string `json:"device"`
			Suffix string `json:"suffix"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Suffix == "" {
			p.Suffix = "_success"
		}
		sent, err := si.server.SendEventNotification(p.Domain, p.Device, p.Suffix)
		if err != nil {
			return nil, err
		}
		return map[string]any{"sent": sent}, nil

	case "load_demo":
		si.store.LoadDemo()
		_ = si.persistConfig()
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 ICCP 服务端指令: %s", "Unknown ICCP server command: %s"), method)
	}
}

// --- Client Instance ---

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(cfgRaw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(cfgRaw) > 0 && string(cfgRaw) != "{}" {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 ICCP 客户端配置失败: %w", "Failed to parse ICCP client config: %w"), err)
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
		err := ci.client.Reconnect()
		return ci.client.SnapshotMap(), err

	case "identify":
		return ci.client.Identify()

	case "browse_model":
		return ci.client.BrowseModel()

	case "get_name_list":
		var p struct {
			ObjectClass   int64  `json:"objectClass"`
			Scope         string `json:"scope"`
			DomainID      string `json:"domainId"`
			ContinueAfter string `json:"continueAfter"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		names, more, lat, err := ci.client.GetNameList(p.ObjectClass, p.Scope, p.DomainID, p.ContinueAfter)
		if err != nil {
			return nil, err
		}
		return map[string]any{"names": names, "moreFollows": more, "latencyMs": lat}, nil

	case "read":
		var spec mms.VariableAccessSpec
		if err := json.Unmarshal(params, &spec); err != nil {
			return nil, err
		}
		return ci.client.Read(spec)

	case "write":
		var p struct {
			Spec   mms.VariableAccessSpec `json:"spec"`
			Values []mms.DataValue        `json:"values"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Write(p.Spec, p.Values)

	case "get_var_attrs":
		var on mms.ObjectName
		if err := json.Unmarshal(params, &on); err != nil {
			return nil, err
		}
		return ci.client.GetVarAttrs(on)

	case "define_dataset":
		var p struct {
			ListName mms.ObjectName   `json:"listName"`
			Members  []mms.ObjectName `json:"members"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.DefineDataSet(p.ListName, p.Members)

	case "get_dataset_attrs":
		var on mms.ObjectName
		if err := json.Unmarshal(params, &on); err != nil {
			return nil, err
		}
		return ci.client.GetDataSetAttrs(on)

	case "delete_dataset":
		var on mms.ObjectName
		if err := json.Unmarshal(params, &on); err != nil {
			return nil, err
		}
		return ci.client.DeleteDataSet(on)

	case "alloc_dsts":
		var p struct {
			Domain string `json:"domain"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		on, err := ci.client.AllocDSTransferSet(p.Domain)
		if err != nil {
			return nil, err
		}
		return map[string]any{"transferSet": on}, nil

	case "start_dsts":
		var p struct {
			Domain string              `json:"domain"`
			TSName string              `json:"tsName"`
			Params DSTransferSetParams `json:"params"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.StartDSTransferSet(p.Domain, p.TSName, p.Params)

	case "stop_dsts":
		var p struct {
			Domain string              `json:"domain"`
			TSName string              `json:"tsName"`
			Params DSTransferSetParams `json:"params"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.StopDSTransferSet(p.Domain, p.TSName, p.Params)

	case "set_im_transfer":
		var p struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SetIMTransferSet(p.Enabled)

	case "send_im":
		var p struct {
			Domain   string `json:"domain"`
			InfoRef  int32  `json:"infoRef"`
			LocalRef int32  `json:"localRef"`
			MsgID    int32  `json:"msgId"`
			Capacity int    `json:"capacity"`
			Text     string `json:"text"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SendInfoMessage(p.Domain, p.InfoRef, p.LocalRef, p.MsgID, p.Capacity, p.Text); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "select_sbo":
		var p struct {
			Domain string `json:"domain"`
			Device string `json:"device"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SelectSBO(p.Domain, p.Device)

	case "operate":
		var p struct {
			Domain string        `json:"domain"`
			Device string        `json:"device"`
			Value  mms.DataValue `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.OperateDevice(p.Domain, p.Device, p.Value)

	case "get_tag":
		var p struct {
			Domain string `json:"domain"`
			Device string `json:"device"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.GetTag(p.Domain, p.Device)

	case "set_tag":
		var p struct {
			Domain string   `json:"domain"`
			Device string   `json:"device"`
			Tag    TagState `json:"tag"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SetTag(p.Domain, p.Device, p.Tag)

	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil

	case "clear_reports":
		ci.client.ClearReports()
		return ci.client.SnapshotMap(), nil

	case "clear_stats":
		ci.client.ClearStats()
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 ICCP 客户端指令: %s", "Unknown ICCP client command: %s"), method)
	}
}
