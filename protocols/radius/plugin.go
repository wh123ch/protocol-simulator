package radius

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
		Name:        "RADIUS",
		Description: "远程认证拨号用户服务（UDP 1812/1813/3799，RFC 2865/2866/2869/5176 PAP/CHAP/Access-Challenge/Accounting/VSA/Message-Authenticator/CoA & Disconnect）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 2865/2866/2869/5176",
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
						s.logSys("ERROR", core.Tr("创建默认 RADIUS 配置失败: ", "Failed to create default RADIUS config: ")+werr.Error(), true)
					}
				} else if err == nil {
					loaded := DefaultServerConfig()
					if rerr := core.ReadJSONFile(p, &loaded); rerr != nil {
						s.logSys("ERROR", core.Tr("读取 RADIUS 配置文件失败: ", "Failed to read RADIUS config file: ")+rerr.Error(), true)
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
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(raw, &keys); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
		// When automated tests or callers override only "port" (e.g. random loopback port)
		// without specifying acctPort/coaPort, disable extra fixed listeners to avoid conflicts.
		_, hasPort := keys["port"]
		_, hasAcct := keys["acctPort"]
		_, hasCoA := keys["coaPort"]
		if hasPort && cfg.Port != DefaultPort {
			if !hasAcct {
				cfg.AcctPort = 0
			}
			if !hasCoA {
				cfg.CoAPort = 0
			}
		}
	}
	return si.server.Start(cfg)
}

func (si *serverInstance) Stop() error { return si.server.Stop() }

func (si *serverInstance) persistCurrent() {
	si.cfgMu.RLock()
	target := si.cfgPath
	si.cfgMu.RUnlock()
	if target != "" {
		_ = core.WriteJSONFileAtomic(target, si.server.GetConfig())
	}
}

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
		cfg := DefaultServerConfig()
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
	case "upsert_user":
		var u UserEntry
		if err := json.Unmarshal(params, &u); err != nil {
			return nil, err
		}
		if err := si.server.UpsertUser(u); err != nil {
			return nil, err
		}
		si.persistCurrent()
		return si.snapshot(), nil
	case "delete_user":
		var p struct {
			Username string `json:"username"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.DeleteUser(p.Username)
		si.persistCurrent()
		return si.snapshot(), nil
	case "upsert_client":
		var cl NASClient
		if err := json.Unmarshal(params, &cl); err != nil {
			return nil, err
		}
		if err := si.server.UpsertClient(cl); err != nil {
			return nil, err
		}
		si.persistCurrent()
		return si.snapshot(), nil
	case "delete_client":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.DeleteClient(p.ID)
		si.persistCurrent()
		return si.snapshot(), nil
	case "clear_acct":
		si.server.ClearAcct()
		return si.snapshot(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 RADIUS 服务端指令: %s", "unknown RADIUS server command: %s"), method)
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
	case "auth_pap":
		var req PAPAuthRequest
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		res, err := ci.client.AuthPAP(req)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err
	case "auth_chap":
		var req CHAPAuthRequest
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		res, err := ci.client.AuthCHAP(req)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err
	case "send_acct":
		var req AcctRequest
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		res, err := ci.client.SendAcct(req)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err
	case "send_coa":
		var req DynamicAuthRequest
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		req.IsDisconnect = false
		res, err := ci.client.SendDynamicAuth(req)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err
	case "send_disconnect":
		var req DynamicAuthRequest
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		req.IsDisconnect = true
		res, err := ci.client.SendDynamicAuth(req)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err
	case "send_raw":
		var p struct {
			Target string `json:"target"`
			Hex    string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendRawHex(p.Target, p.Hex)
		return ci.client.SnapshotMap(), err
	case "clear_history":
		ci.client.ClearHistory()
		return ci.client.SnapshotMap(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 RADIUS 客户端指令: %s", "unknown RADIUS client command: %s"), method)
	}
}
