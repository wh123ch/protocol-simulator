package ipsec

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
		Name:        "IPsec",
		Description: "IPsec 协议栈（IKEv2/IKEv1 主模式+快速模式、PSK/PPK、隧道/传输模式、UDP 500/4500 & RFC 9329 TCP 4500、RFC 7383 分片、MOBIKE、Cookie/Puzzle、多 KE/ML-KEM、完整 ESP/AH 编解码，双端支持多条配置）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 7296/2409/4303/9329",
		DefaultPort: DefaultIKEPort,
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
	if role == core.RoleServer {
		s := NewServer(host)
		si := &serverInstance{host: host, server: s}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					if werr := core.WriteJSONFileAtomic(p, s.GetConfig()); werr != nil {
						s.logSys("ERROR", core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
					}
				} else if err == nil {
					var cfg ServerConfig
					if rerr := core.ReadJSONFile(p, &cfg); rerr != nil {
						s.logSys("ERROR", core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
					} else {
						s.ApplyConfig(cfg)
					}
				}
			}
		}
		return si, nil
	}
	return &clientInstance{client: NewClient(host)}, nil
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
			return err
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
	case "save_config_file":
		var p struct {
			Path   string       `json:"path"`
			Config ServerConfig `json:"config"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		p.Config.normalize()
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		if target != "" {
			if err := core.WriteJSONFileAtomic(target, p.Config); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = target
			si.cfgMu.Unlock()
		}
		si.server.ApplyConfig(p.Config)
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
		si.cfgMu.RLock()
		target := si.cfgPath
		si.cfgMu.RUnlock()
		if target != "" {
			_ = core.WriteJSONFileAtomic(target, si.server.GetConfig())
		}
		return si.snapshot(), nil
	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil
	case "disconnect_conn":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		if err := si.server.gov.DisconnectConn(p.ID); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	case "delete_sa":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		si.server.DeleteSA(p.ID)
		return si.snapshot(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 IPsec 服务端指令: %s", "Unknown IPsec server command: %s"), method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		// Support both multi-profile ClientConfig AND flat audit config {host, port, transport, autoReconnect, reconnectIntervalMs}.
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
		var flat struct {
			Host                string `json:"host"`
			Port                int    `json:"port"`
			Transport           string `json:"transport"`
			AutoReconnect       *bool  `json:"autoReconnect"`
			ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
			IKEVersion          string `json:"ikeVersion"`
			Mode                string `json:"mode"`
		}
		_ = json.Unmarshal(raw, &flat)
		if flat.Host != "" && len(cfg.Profiles) > 0 {
			cfg.Profiles[0].RemoteHost = flat.Host
			if flat.Port > 0 {
				cfg.Profiles[0].RemotePort = flat.Port
				cfg.Profiles[0].NATTPort = 0
			}
			if flat.Transport != "" {
				cfg.Profiles[0].Transport = flat.Transport
			}
			if flat.AutoReconnect != nil {
				cfg.Profiles[0].AutoReconnect = *flat.AutoReconnect
			}
			if flat.ReconnectIntervalMs > 0 {
				cfg.Profiles[0].ReconnectMs = flat.ReconnectIntervalMs
			}
			if flat.IKEVersion != "" {
				cfg.Profiles[0].IKEVersion = flat.IKEVersion
			}
			if flat.Mode != "" {
				cfg.Profiles[0].Mode = flat.Mode
			}
			cfg.Profiles[0].AutoStart = true
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error { return ci.client.Stop() }

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return ci.client.SnapshotMap(), nil
	case "save_profiles":
		var p struct {
			Profiles []TunnelProfile `json:"profiles"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ci.client.SaveProfiles(p.Profiles)
		return ci.client.SnapshotMap(), nil
	case "connect_tunnel":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.ConnectTunnel(p.ID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "disconnect_tunnel":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		_ = ci.client.DisconnectTunnel(p.ID)
		return ci.client.SnapshotMap(), nil
	case "reconnect":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.ReconnectTunnel(p.ID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "rekey_ike":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.RekeyIKE(p.ID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "rekey_child":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.RekeyChild(p.ID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "send_dpd":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.SendDPD(p.ID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "trigger_mobike":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.TriggerMobike(p.ID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 IPsec 客户端指令: %s", "Unknown IPsec client command: %s"), method)
	}
}
