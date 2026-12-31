package pcworx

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
		Description: "Phoenix Contact PCWorx 协议（TCP 1962，严格限于 pcworx-info.nse 已公开核实的 Init1/Init2 握手与设备识别信息查询子集；不包含未公开的工程下载/在线调试命令）",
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

	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.cfgMu.RLock()
		target := si.cfgPath
		si.cfgMu.RUnlock()
		if target != "" {
			if err := core.WriteJSONFileAtomic(target, si.server.GetConfig()); err != nil {
				return nil, err
			}
		}
		return si.snapshot(), nil

	case "update_identity":
		var id PLCIdentity
		if err := json.Unmarshal(params, &id); err != nil {
			return nil, err
		}
		si.server.UpdateIdentity(id)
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
		if defPath == "" {
			return nil, errors.New(core.Tr("未设置默认配置文件路径", "Default config file path is not set"))
		}
		defCfg := DefaultServerConfig()
		if err := core.WriteJSONFileAtomic(defPath, defCfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(defCfg)
		si.cfgMu.Lock()
		si.cfgPath = defPath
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
		if err := si.server.DisconnectConn(p.ID); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 PCWorx 服务端指令: %s", "Unknown PCWorx server command: %s"), method)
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
		if err := ci.client.Reconnect(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "handshake_and_query":
		res, err := ci.client.HandshakeAndQuery()
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = res
		return snap, nil

	case "query_info":
		ident, err := ci.client.QueryInfo()
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = ident
		return snap, nil

	case "send_raw_probe":
		var p struct {
			Hex            string `json:"hex"`
			ExpectResponse *bool  `json:"expectResponse"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		expect := true
		if p.ExpectResponse != nil {
			expect = *p.ExpectResponse
		}
		res, err := ci.client.SendRawProbe(p.Hex, expect)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["probeResult"] = res
		return snap, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 PCWorx 客户端指令: %s", "Unknown PCWorx client command: %s"), method)
	}
}
