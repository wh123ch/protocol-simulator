package s7plus

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"protosim/core"
)

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "S7-PLUS (S7commPlus)",
		Description: "西门子 S7-1200/1500 新一代符号化通信协议（TCP 102，0x72 帧、V1/V2 明文 OMS+、VLQ、Explore、Get/SetMultiVariables、Notification；V3 仅识别帧头并显式拒绝）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "S7commPlus V1/V2 (0x72)",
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
	fc := DefaultServerFileConfig()
	fc.normalize()
	return json.MarshalIndent(fc, "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		s := NewServer(host)
		si := &serverInstance{host: host, server: s}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				defPath := filepath.Join(dir, ServerConfigFileName)
				si.defPath = defPath
				si.cfgPath = defPath
				if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
					if werr := si.persistConfig(); werr != nil {
						s.logSys("ERROR", "", fmt.Sprintf(core.Tr("写入默认 S7-PLUS 配置文件失败 (%s): %v", "Failed to write default S7-PLUS config file (%s): %v"), defPath, werr), true)
					} else {
						s.logSys("CONFIG", "", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), false)
					}
				} else if err == nil {
					fc, lerr := loadServerFile(defPath)
					if lerr != nil {
						s.logSys("ERROR", "", fmt.Sprintf(core.Tr("加载 S7-PLUS 配置文件失败，已保留默认值 (%s): %v", "Failed to load S7-PLUS config file; keeping defaults (%s): %v"), defPath, lerr), true)
					} else {
						s.ApplyConfig(fc.Server)
						s.logSys("CONFIG", "", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), defPath), false)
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

func loadServerFile(path string) (ServerFileConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	var fc ServerFileConfig
	if err := json.Unmarshal(raw, &fc); err == nil && fc.Version > 0 && fc.Server.Host != "" {
		fc.normalize()
		return fc, nil
	}
	// Accept flat ServerConfig JSON as fallback.
	var flat ServerConfig
	if err := json.Unmarshal(raw, &flat); err != nil {
		return ServerFileConfig{}, err
	}
	fc = ServerFileConfig{Version: 1, Server: flat}
	fc.normalize()
	return fc, nil
}

// --- Server Plugin Instance ---

type serverInstance struct {
	host    core.Host
	server  *Server
	cfgMu   sync.RWMutex
	cfgPath string
	defPath string
}

func (si *serverInstance) persistConfig() error {
	si.cfgMu.RLock()
	p := si.cfgPath
	si.cfgMu.RUnlock()
	if p == "" {
		return nil
	}
	fc := ServerFileConfig{Version: 1, Server: si.server.GetConfig()}
	fc.normalize()
	return core.WriteJSONFileAtomic(p, fc)
}

func (si *serverInstance) snapshot() map[string]any {
	m := si.server.SnapshotMap()
	si.cfgMu.RLock()
	m["configPath"] = si.cfgPath
	m["defaultConfigPath"] = si.defPath
	si.cfgMu.RUnlock()
	return m
}

func (si *serverInstance) Start(raw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 S7-PLUS 服务端配置失败: %w", "Failed to parse S7-PLUS server config: %w"), err)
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
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.SetGovernance(g)
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "reset_stats":
		si.server.ResetStats()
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
		target := p.Path
		if target == "" {
			target = si.cfgPath
		}
		si.cfgMu.RUnlock()
		fc := ServerFileConfig{Version: 1, Server: si.server.GetConfig()}
		fc.normalize()
		if err := core.WriteJSONFileAtomic(target, fc); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		return si.snapshot(), nil

	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		fc, err := loadServerFile(p.Path)
		if err != nil {
			return nil, err
		}
		si.server.ApplyConfig(fc.Server)
		si.cfgMu.Lock()
		si.cfgPath = p.Path
		si.cfgMu.Unlock()
		return si.snapshot(), nil

	case "reset_config_path", "reset_config":
		si.server.ApplyConfig(DefaultServerConfig())
		si.cfgMu.Lock()
		if si.defPath != "" {
			si.cfgPath = si.defPath
		}
		si.cfgMu.Unlock()
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "set_cpu_state":
		var p struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if _, err := si.server.SetCPUState(p.State); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "set_tag_value":
		var p struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.SetTagValue(p.Name, p.Value); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "upsert_tag":
		var tc TagConfig
		if err := json.Unmarshal(params, &tc); err != nil {
			return nil, err
		}
		if err := si.server.UpsertTag(tc); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "delete_tag":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.DeleteTag(p.Name); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "push_notification":
		var p struct {
			SubID uint32 `json:"subId"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		sent, err := si.server.PushNotification(p.SubID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"sent": sent, "snapshot": si.snapshot()}, nil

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

	default:
		return nil, fmt.Errorf(core.Tr("未知的 S7-PLUS 服务端指令: %s", "Unknown S7-PLUS server command: %s"), method)
	}
}

// --- Client Plugin Instance ---

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 S7-PLUS 客户端配置失败: %w", "Failed to parse S7-PLUS client config: %w"), err)
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error {
	return ci.client.Stop()
}

func parseUint32Flexible(v string, fallback uint32) uint32 {
	t := strings.TrimSpace(v)
	if t == "" {
		return fallback
	}
	if u, err := strconv.ParseUint(t, 0, 32); err == nil {
		return uint32(u)
	}
	return fallback
}

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{
			"config":        ci.client.GetConfig(),
			"status":        ci.client.Status(),
			"exploredTags":  ci.client.ListExplored(),
			"subscriptions": ci.client.ListSubs(),
			"notifications": ci.client.ListNotifs(),
			"polls":         ci.client.ListPolls(),
		}, nil

	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil

	case "explore":
		var p struct {
			Area string `json:"area"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return ci.client.Explore(p.Area)

	case "get_multi_variables":
		var p struct {
			Items []VarRequest `json:"items"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.GetMultiVariables(p.Items)

	case "set_multi_variables":
		var p struct {
			Items []VarRequest `json:"items"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SetMultiVariables(p.Items)

	case "set_variable":
		var p struct {
			ObjID    string `json:"objId"`
			AID      uint32 `json:"aid"`
			DataType string `json:"dataType"`
			Value    string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SetVariable(parseUint32Flexible(p.ObjID, 0), p.AID, p.DataType, p.Value)

	case "get_link":
		var p struct {
			RID string `json:"rid"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return ci.client.GetLink(parseUint32Flexible(p.RID, 0x00000031))

	case "begin_sequence":
		return ci.client.BeginSequence()

	case "end_sequence":
		return ci.client.EndSequence()

	case "subscribe":
		var p struct {
			Name   string       `json:"name"`
			RateMs uint32       `json:"rateMs"`
			Items  []VarRequest `json:"items"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Subscribe(p.Name, p.RateMs, p.Items)

	case "unsubscribe":
		var p struct {
			SubID uint32 `json:"subId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.Unsubscribe(p.SubID); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil

	case "clear_notifications":
		ci.client.ClearNotifs()
		return map[string]any{"ok": true}, nil

	case "keep_alive":
		if err := ci.client.SendKeepAlive(); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil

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
		return map[string]any{"ok": true}, nil

	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 S7-PLUS 客户端指令: %s", "Unknown S7-PLUS client command: %s"), method)
	}
}
