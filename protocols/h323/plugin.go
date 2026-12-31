package h323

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
		Name:        "H.323",
		Description: "ITU-T H.323 多媒体呼叫信令 (H.225.0 RAS UDP 1719 + Q.931 TCP 1720 + H.245 TCP 媒体控制 + Aligned PER + 可选 G.711 RTP/RTCP)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "H.225/Q.931/H.245 (RAS)",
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
		si := &serverInst{host: host, srv: s}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				p := filepath.Join(dir, ServerConfigFileName)
				si.cfgPath, si.defPath = p, p
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					if werr := saveServerConfig(p, s.GetConfig()); werr != nil {
						s.logSys("ERROR", "", core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
					}
				} else if err == nil {
					if loaded, lerr := loadServerConfig(p); lerr != nil {
						s.logSys("ERROR", "", core.Tr("读取配置文件失败: ", "Failed to read config file: ")+lerr.Error(), true)
					} else {
						s.ApplyConfig(loaded)
					}
				}
			}
		}
		return si, nil
	}
	return &clientInst{cli: NewClient(host)}, nil
}

type serverInst struct {
	host    core.Host
	srv     *Server
	cfgMu   sync.RWMutex
	cfgPath string
	defPath string
}

func (si *serverInst) Start(raw json.RawMessage) error {
	cfg := si.srv.GetConfig()
	if err := cloneRawConfig(raw, &cfg); err != nil {
		return err
	}
	if err := si.srv.Start(cfg); err != nil {
		return err
	}
	si.cfgMu.RLock()
	p := si.cfgPath
	si.cfgMu.RUnlock()
	if p != "" {
		_ = saveServerConfig(p, si.srv.GetConfig())
	}
	return nil
}

func (si *serverInst) Stop() error { return si.srv.Stop() }

func (si *serverInst) snapshot() map[string]any {
	m := si.srv.SnapshotMap()
	si.cfgMu.RLock()
	m["configPath"] = si.cfgPath
	m["defaultConfigPath"] = si.defPath
	si.cfgMu.RUnlock()
	return m
}

func (si *serverInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return si.snapshot(), nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.srv.ApplyConfig(cfg)
		si.cfgMu.RLock()
		p := si.cfgPath
		si.cfgMu.RUnlock()
		if p != "" {
			if err := saveServerConfig(p, si.srv.GetConfig()); err != nil {
				return nil, err
			}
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
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		if target != "" {
			if err := saveServerConfig(target, p.Config); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = target
			si.cfgMu.Unlock()
		}
		si.srv.ApplyConfig(p.Config)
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
		cfg, err := loadServerConfig(target)
		if err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		si.srv.ApplyConfig(cfg)
		return si.snapshot(), nil
	case "reset_config_path":
		def := DefaultServerConfig()
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		if defPath != "" {
			if err := saveServerConfig(defPath, def); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.srv.ApplyConfig(def)
		return si.snapshot(), nil
	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.srv.ApplyGovernance(g)
		si.cfgMu.RLock()
		target := si.cfgPath
		si.cfgMu.RUnlock()
		if target != "" {
			_ = saveServerConfig(target, si.srv.GetConfig())
		}
		return si.snapshot(), nil
	case "reset_stats":
		si.srv.ResetStats()
		return si.snapshot(), nil
	case "disconnect_conn":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return si.snapshot(), si.srv.DisconnectConn(p.ID)
	case "answer_call":
		var p struct {
			CRV uint16 `json:"crv"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := si.srv.AnswerCall(p.CRV)
		return si.snapshot(), err
	case "release_call":
		var p struct {
			CRV   uint16 `json:"crv"`
			Cause uint8  `json:"cause"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := si.srv.ReleaseCall(p.CRV, p.Cause)
		return si.snapshot(), err
	default:
		return nil, fmt.Errorf(core.Tr("未知 H.323 服务端指令: %s", "Unknown H.323 server command: %s"), method)
	}
}

type clientInst struct{ cli *Client }

func (ci *clientInst) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if err := cloneRawConfig(raw, &cfg); err != nil {
		return err
	}
	return ci.cli.Start(cfg)
}

func (ci *clientInst) Stop() error { return ci.cli.Stop() }

func (ci *clientInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return ci.cli.SnapshotMap(), nil
	case "reconnect":
		err := ci.cli.Reconnect()
		return ci.cli.SnapshotMap(), err
	case "reset_stats":
		ci.cli.ResetStats()
		return ci.cli.SnapshotMap(), nil
	case "ras_discover":
		st, err := ci.cli.RASDiscover()
		return map[string]any{"status": st, "config": ci.cli.GetConfig()}, err
	case "ras_register":
		st, err := ci.cli.RASRegister()
		return map[string]any{"status": st, "config": ci.cli.GetConfig()}, err
	case "ras_unregister":
		st, err := ci.cli.RASUnregister()
		return map[string]any{"status": st, "config": ci.cli.GetConfig()}, err
	case "ras_admission":
		var p struct {
			Target string `json:"target"`
		}
		_ = json.Unmarshal(params, &p)
		addr, err := ci.cli.RASAdmission(p.Target)
		return map[string]any{"destAddr": addr, "status": ci.cli.Status()}, err
	case "ras_disengage":
		err := ci.cli.RASDisengage()
		return ci.cli.SnapshotMap(), err
	case "make_call":
		var p struct {
			Target  string `json:"target"`
			WithARQ bool   `json:"withArq"`
		}
		_ = json.Unmarshal(params, &p)
		st, err := ci.cli.MakeCall(p.Target, p.WithARQ)
		return map[string]any{"status": st, "config": ci.cli.GetConfig()}, err
	case "hangup":
		var p struct {
			Cause uint8 `json:"cause"`
		}
		_ = json.Unmarshal(params, &p)
		st, err := ci.cli.Hangup(p.Cause)
		return map[string]any{"status": st, "config": ci.cli.GetConfig()}, err
	case "send_raw_hex":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.cli.SendRawHex(p.Hex)
		return ci.cli.SnapshotMap(), err
	default:
		return nil, fmt.Errorf(core.Tr("未知 H.323 客户端指令: %s", "Unknown H.323 client command: %s"), method)
	}
}
