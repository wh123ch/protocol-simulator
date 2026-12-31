package crimsonv3

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
		Name:        ProtocolName,
		Description: "Red Lion Crimson V3 公开指纹探测子集（TCP 789，严格按 cr3-fingerprint.nse 实现厂商与型号查询；不含未公开工程同步与标签读写命令）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     ProtocolVer,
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
		if host != nil && host.ConfigDir() != "" {
			p := filepath.Join(host.ConfigDir(), ServerConfigFileName)
			si.defPath = p
			si.cfgPath = p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				if werr := core.WriteJSONFileAtomic(p, s.GetConfig()); werr != nil {
					s.logSys("ERROR", p, core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
				}
			} else if err == nil {
				var loaded ServerConfig
				if rerr := core.ReadJSONFile(p, &loaded); rerr != nil {
					s.logSys("ERROR", p, core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
				} else {
					s.ApplyConfig(loaded)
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
			return fmt.Errorf(core.Tr("解析服务端配置失败: %w", "Failed to parse server config: %w"), err)
		}
	}
	return si.server.Start(cfg)
}

func (si *serverInstance) Stop() error { return si.server.Stop() }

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

	case "update_identity":
		var p struct {
			Manufacturer string `json:"manufacturer"`
			Model        string `json:"model"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.ApplyIdentity(p.Manufacturer, p.Model)
		si.cfgMu.RLock()
		target := si.cfgPath
		si.cfgMu.RUnlock()
		if target != "" {
			_ = core.WriteJSONFileAtomic(target, si.server.GetConfig())
		}
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		si.cfgMu.RLock()
		target := si.cfgPath
		si.cfgMu.RUnlock()
		if target != "" {
			_ = core.WriteJSONFileAtomic(target, si.server.GetConfig())
		}
		return si.snapshot(), nil

	case "save_config_file":
		var p struct {
			Path   string       `json:"path"`
			Config ServerConfig `json:"config"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(p.Config)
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
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		var loaded ServerConfig
		if err := core.ReadJSONFile(target, &loaded); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(loaded)
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		return si.snapshot(), nil

	case "reset_config_path":
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		defCfg := DefaultServerConfig()
		if defPath != "" {
			if err := core.WriteJSONFileAtomic(defPath, defCfg); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.ApplyConfig(defCfg)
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

	case "disconnect_all":
		si.server.DisconnectAll()
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Crimson V3 服务端指令: %s", "Unknown Crimson V3 server command: %s"), method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析客户端配置失败: %w", "Failed to parse client config: %w"), err)
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error { return ci.client.Stop() }

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return ci.client.SnapshotMap(), nil

	case "reconnect":
		err := ci.client.Reconnect()
		return ci.client.SnapshotMap(), err

	case "probe_fingerprint":
		var p struct {
			ShortConn *bool `json:"shortConn"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		res, err := ci.client.ProbeFingerprint(p.ShortConn)
		snap := ci.client.SnapshotMap()
		snap["result"] = res
		return snap, err

	case "probe_manufacturer":
		var p struct {
			ShortConn *bool `json:"shortConn"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		rec, err := ci.client.ProbeManufacturer(p.ShortConn)
		snap := ci.client.SnapshotMap()
		snap["result"] = rec
		return snap, err

	case "probe_model":
		var p struct {
			ShortConn *bool `json:"shortConn"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		rec, err := ci.client.ProbeModel(p.ShortConn)
		snap := ci.client.SnapshotMap()
		snap["result"] = rec
		return snap, err

	case "send_raw_hex":
		var p struct {
			Hex       string `json:"hex"`
			ShortConn *bool  `json:"shortConn"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rec, err := ci.client.SendRawHex(p.Hex, p.ShortConn)
		snap := ci.client.SnapshotMap()
		snap["result"] = rec
		return snap, err

	case "clear_history":
		ci.client.ClearHistory()
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Crimson V3 客户端指令: %s", "Unknown Crimson V3 client command: %s"), method)
	}
}
