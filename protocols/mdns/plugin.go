package mdns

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
		Name:        "mDNS",
		Description: "多播域名解析（UDP 5353，224.0.0.251，RFC 6762 / DNS-SD RFC 6763：.local. 域、QU/Cache-Flush 位、ID=0/AA=1、主动通告与 TTL=0 Goodbye、_services._dns-sd._udp.local. 服务发现、PTR/SRV/TXT/A/AAAA 与可选回环单播模式）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 6762/6763",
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
				cfg := s.GetConfig()
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					if werr := core.WriteJSONFileAtomic(p, cfg); werr != nil {
						s.logSys("ERROR", core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
					}
					s.ApplyConfig(cfg)
				} else if err == nil {
					var loaded ServerConfig
					if rerr := core.ReadJSONFile(p, &loaded); rerr != nil {
						s.logSys("ERROR", core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
					} else {
						s.ApplyConfig(loaded)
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

func (si *serverInstance) persistCurrent() {
	si.cfgMu.RLock()
	target := si.cfgPath
	si.cfgMu.RUnlock()
	if target != "" {
		_ = core.WriteJSONFileAtomic(target, si.server.GetConfig())
	}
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
		if p.Config.Services == nil {
			p.Config.Services, _ = si.server.store.Export()
		}
		if p.Config.CustomRecords == nil {
			_, p.Config.CustomRecords = si.server.store.Export()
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
		si.persistCurrent()
		return si.snapshot(), nil

	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil

	case "clear_queries":
		si.server.ClearQueries()
		return si.snapshot(), nil

	case "announce":
		var p struct {
			ServiceID string `json:"serviceId"`
		}
		if len(params) > 0 && string(params) != "{}" {
			_ = json.Unmarshal(params, &p)
		}
		sent, err := si.server.SendAnnounce(p.ServiceID)
		m := si.snapshot()
		m["sent"] = sent
		return m, err

	case "goodbye":
		var p struct {
			ServiceID string `json:"serviceId"`
		}
		if len(params) > 0 && string(params) != "{}" {
			_ = json.Unmarshal(params, &p)
		}
		sent, err := si.server.SendGoodbye(p.ServiceID)
		m := si.snapshot()
		m["sent"] = sent
		return m, err

	case "upsert_service":
		var svc ServiceRecord
		if err := json.Unmarshal(params, &svc); err != nil {
			return nil, err
		}
		cfg := si.server.GetConfig()
		if _, err := si.server.store.UpsertService(svc, cfg.DefaultHostTTL, cfg.DefaultSharedTTL); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "delete_service":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if removed, ok := si.server.store.DeleteService(p.ID); ok {
			if si.server.IsRunning() {
				_, _ = si.server.SendGoodbyeForService(removed)
			}
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "upsert_custom":
		var rec CustomRecord
		if err := json.Unmarshal(params, &rec); err != nil {
			return nil, err
		}
		cfg := si.server.GetConfig()
		if _, err := si.server.store.UpsertCustom(rec, cfg.DefaultHostTTL); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "delete_custom":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.store.DeleteCustom(p.ID)
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "reset_seed":
		si.server.store.Load(DefaultSeedServices(), []CustomRecord{})
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 mDNS 服务端指令: %s", "Unknown mDNS server command: %s"), method)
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

	case "browse_types":
		var p struct {
			QU *bool `json:"qu"`
		}
		if len(params) > 0 && string(params) != "{}" {
			_ = json.Unmarshal(params, &p)
		}
		res, err := ci.client.BrowseTypes(p.QU)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err

	case "browse_service":
		var p struct {
			ServiceType string `json:"serviceType"`
			QU          *bool  `json:"qu"`
		}
		if len(params) > 0 && string(params) != "{}" {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		res, err := ci.client.BrowseService(p.ServiceType, p.QU)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err

	case "resolve_service":
		var p struct {
			Instance string `json:"instance"`
			QU       *bool  `json:"qu"`
		}
		if len(params) > 0 && string(params) != "{}" {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		detail, err := ci.client.ResolveService(p.Instance, p.QU)
		m := ci.client.SnapshotMap()
		m["resolved"] = detail
		return m, err

	case "query":
		var p struct {
			Name string `json:"name"`
			Type string `json:"type"`
			QU   *bool  `json:"qu"`
		}
		if len(params) > 0 && string(params) != "{}" {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		res, err := ci.client.Query(p.Name, p.Type, p.QU)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err

	case "clear_cache":
		ci.client.ClearCache()
		return ci.client.SnapshotMap(), nil

	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendRawHex(p.Hex)
		return ci.client.SnapshotMap(), err

	default:
		return nil, fmt.Errorf(core.Tr("未知 mDNS 客户端指令: %s", "Unknown mDNS client command: %s"), method)
	}
}
