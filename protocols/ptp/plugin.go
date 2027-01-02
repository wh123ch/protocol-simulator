package ptp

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
		Name:        "PTP (IEEE 1588v2)",
		Description: "精确时间协议（UDP 319 Event / 320 General，IEEE 1588-2008/2019 PTPv2：34B 通用头、10B 48 位时间戳、1-step/2-step Sync+Follow_Up、E2E Delay_Req/Resp、P2P Pdelay、Announce 与 BMCA 最优主时钟选主、可选 IPv4 组播 224.0.1.129；仅软件时间戳）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEEE 1588v2",
		DefaultPort: DefaultEventPort,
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

// applyPortAlias allows callers passing generic JSON {"port": X} to map cleanly to EventPort (and GeneralPort = X+1).
func applyPortAlias(raw json.RawMessage, eventPort, generalPort *int) {
	var alias struct {
		Port        *int `json:"port"`
		EventPort   *int `json:"eventPort"`
		GeneralPort *int `json:"generalPort"`
	}
	if err := json.Unmarshal(raw, &alias); err != nil {
		return
	}
	if alias.EventPort == nil && alias.Port != nil && *alias.Port > 0 {
		*eventPort = *alias.Port
		if alias.GeneralPort == nil || *alias.GeneralPort <= 0 {
			if *eventPort < 65535 {
				*generalPort = *eventPort + 1
			}
		}
	} else if alias.EventPort != nil && (alias.GeneralPort == nil || *alias.GeneralPort <= 0) {
		if *eventPort > 0 && *eventPort < 65535 {
			*generalPort = *eventPort + 1
		}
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
			return err
		}
		applyPortAlias(raw, &cfg.EventPort, &cfg.GeneralPort)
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
	case "apply_dataset":
		var u DatasetUpdate
		if err := json.Unmarshal(params, &u); err != nil {
			return nil, err
		}
		si.server.ApplyDataset(u)
		si.persistCurrent()
		return si.snapshot(), nil
	case "trigger_announce":
		sent, err := si.server.TriggerAnnounce()
		m := si.snapshot()
		m["sent"] = sent
		return m, err
	case "trigger_sync":
		sent, err := si.server.TriggerSync()
		m := si.snapshot()
		m["sent"] = sent
		return m, err
	default:
		return nil, fmt.Errorf(core.Tr("未知 PTP 服务端指令: %s", "unknown PTP server command: %s"), method)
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
		applyPortAlias(raw, &cfg.EventPort, &cfg.GeneralPort)
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error { return ci.client.Stop() }

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return ci.client.SnapshotMap(), nil
	case "send_delay_req":
		rec, err := ci.client.SendDelayReq()
		m := ci.client.SnapshotMap()
		m["result"] = rec
		return m, err
	case "send_pdelay_req":
		rec, err := ci.client.SendPdelayReq()
		m := ci.client.SnapshotMap()
		m["result"] = rec
		return m, err
	case "measure_once":
		rec, err := ci.client.MeasureOnce()
		m := ci.client.SnapshotMap()
		m["result"] = rec
		return m, err
	case "set_poll":
		var p struct {
			Enabled    bool `json:"enabled"`
			IntervalMs int  `json:"intervalMs"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ci.client.SetPoll(p.Enabled, p.IntervalMs)
		return ci.client.SnapshotMap(), nil
	case "set_mode":
		var p struct {
			DelayMode    string `json:"delayMode"`
			DomainNumber *uint8 `json:"domainNumber"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ci.client.SetMode(p.DelayMode, p.DomainNumber)
		return ci.client.SnapshotMap(), nil
	case "clear_history":
		ci.client.ClearHistory()
		return ci.client.SnapshotMap(), nil
	case "clear_masters":
		ci.client.ClearMasters()
		return ci.client.SnapshotMap(), nil
	case "send_raw":
		var p struct {
			Hex  string `json:"hex"`
			Port string `json:"port"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), ci.client.SendRawHex(p.Hex, p.Port)
	default:
		return nil, fmt.Errorf(core.Tr("未知 PTP 客户端指令: %s", "unknown PTP client command: %s"), method)
	}
}
