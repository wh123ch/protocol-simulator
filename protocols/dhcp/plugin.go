package dhcp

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
		Name:        "DHCP",
		Description: "动态主机配置协议（UDP 67/68、完整 DORA/续租/重绑/释放/冲突/INFORM、地址池与静态保留、支持批量多 DHCP-Client 并发获取地址）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 2131 / 2132",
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
	case "release_lease":
		var p struct{ IP string `json:"ip"` }
		_ = json.Unmarshal(params, &p)
		si.server.ReleaseLease(p.IP)
		return si.snapshot(), nil
	case "mark_declined":
		var p struct{ IP string `json:"ip"` }
		_ = json.Unmarshal(params, &p)
		si.server.MarkDeclined(p.IP)
		return si.snapshot(), nil
	case "clear_leases":
		si.server.ClearLeases()
		return si.snapshot(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 DHCP 服务端指令: %s", "unknown DHCP server command: %s"), method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error { return ci.client.Stop() }

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return ci.client.SnapshotMap(), nil
	case "add_clients":
		var p struct {
			Count       int    `json:"count"`
			MacPrefix   string `json:"macPrefix"`
			HostPrefix  string `json:"hostPrefix"`
			VendorClass string `json:"vendorClass"`
			Broadcast   bool   `json:"broadcast"`
			RequestedIP string `json:"requestedIp"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if _, err := ci.client.AddClients(p.Count, p.MacPrefix, p.HostPrefix, p.VendorClass, p.Broadcast, p.RequestedIP); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "remove_client":
		var p struct{ ID string `json:"id"` }
		_ = json.Unmarshal(params, &p)
		ci.client.RemoveClient(p.ID)
		return ci.client.SnapshotMap(), nil
	case "clear_clients":
		ci.client.ClearClients()
		return ci.client.SnapshotMap(), nil
	case "acquire":
		var p struct{ ID string `json:"id"` }
		_ = json.Unmarshal(params, &p)
		if err := ci.client.Acquire(p.ID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "acquire_all":
		sent := ci.client.AcquireAll()
		m := ci.client.SnapshotMap()
		m["sent"] = sent
		return m, nil
	case "renew":
		var p struct {
			ID     string `json:"id"`
			Rebind bool   `json:"rebind"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.Renew(p.ID, p.Rebind); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "renew_all":
		cnt := ci.client.RenewAll()
		m := ci.client.SnapshotMap()
		m["sent"] = cnt
		return m, nil
	case "init_reboot":
		var p struct {
			ID string `json:"id"`
			IP string `json:"ip"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.InitReboot(p.ID, p.IP); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "release":
		var p struct{ ID string `json:"id"` }
		_ = json.Unmarshal(params, &p)
		if err := ci.client.Release(p.ID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "release_all":
		cnt := ci.client.ReleaseAll()
		m := ci.client.SnapshotMap()
		m["sent"] = cnt
		return m, nil
	case "decline":
		var p struct {
			ID     string `json:"id"`
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.Decline(p.ID, p.Reason); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "inform":
		var p struct{ ID string `json:"id"` }
		_ = json.Unmarshal(params, &p)
		if err := ci.client.Inform(p.ID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "send_raw":
		var p struct{ Hex string `json:"hex"` }
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SendRawHex(p.Hex); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 DHCP 客户端指令: %s", "unknown DHCP client command: %s"), method)
	}
}
