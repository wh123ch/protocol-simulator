package bfd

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
		Name:        "BFD",
		Description: "双向转发检测（UDP 3784/3785/4784，RFC 5880/5881/5883：24B 控制报文、4 态 FSM 三次握手、Poll/Final 参数协商、检测超时 Diag、多会话鉴别符解复用、Echo 回环与 Simple Password 脱敏）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 5880/5881/5883",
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
		p.Config.normalize()
		if err := p.Config.authConfig().validate(); err != nil {
			return nil, err
		}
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
	case "set_admin_down":
		var p struct {
			LocalDiscr uint32 `json:"localDiscr"`
			Down       bool   `json:"down"`
			Diag       uint8  `json:"diag"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return si.snapshot(), si.server.SetAdminDown(p.LocalDiscr, p.Down, p.Diag)
	case "reset_session":
		var p struct {
			LocalDiscr uint32 `json:"localDiscr"`
		}
		if len(params) > 0 && string(params) != "{}" {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		return si.snapshot(), si.server.ResetSession(p.LocalDiscr)
	case "simulate_flap":
		var p struct {
			LocalDiscr uint32 `json:"localDiscr"`
			DurationMs int    `json:"durationMs"`
		}
		if len(params) > 0 && string(params) != "{}" {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		return si.snapshot(), si.server.SimulateFlap(p.LocalDiscr, p.DurationMs)
	case "poll_change":
		var u PollUpdate
		if err := json.Unmarshal(params, &u); err != nil {
			return nil, err
		}
		return si.snapshot(), si.server.PollChange(u)
	case "delete_session":
		var p struct {
			LocalDiscr uint32 `json:"localDiscr"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return si.snapshot(), si.server.DeleteSession(p.LocalDiscr)
	default:
		return nil, fmt.Errorf(core.Tr("未知 BFD 服务端指令: %s", "unknown BFD server command: %s"), method)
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
	case "set_admin_down":
		var p struct {
			Down bool  `json:"down"`
			Diag uint8 `json:"diag"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), ci.client.SetAdminDown(p.Down, p.Diag)
	case "reset_session":
		return ci.client.SnapshotMap(), ci.client.ResetSession()
	case "simulate_flap":
		var p struct {
			DurationMs int `json:"durationMs"`
		}
		if len(params) > 0 && string(params) != "{}" {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		return ci.client.SnapshotMap(), ci.client.SimulateFlap(p.DurationMs)
	case "poll_change":
		var u PollUpdate
		if err := json.Unmarshal(params, &u); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), ci.client.PollChange(u)
	case "set_demand":
		var p struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), ci.client.SetDemand(p.Enabled)
	case "echo_test":
		var p struct {
			EchoPort int `json:"echoPort"`
		}
		if len(params) > 0 && string(params) != "{}" {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		res, err := ci.client.EchoTest(p.EchoPort)
		m := ci.client.SnapshotMap()
		m["echoResult"] = res
		return m, err
	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), ci.client.SendRawHex(p.Hex)
	case "clear_history":
		ci.client.ClearHistory()
		return ci.client.SnapshotMap(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 BFD 客户端指令: %s", "unknown BFD client command: %s"), method)
	}
}
