package xmpp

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
		Name:        "XMPP",
		Description: "可扩展消息与存在协议（TCP 5222，RFC 6120/6121/7590 XML 流、STARTTLS、SASL PLAIN/SCRAM-SHA-1、资源绑定、名册/在线状态/IM 路由、XEP-0199 Ping、disco#info）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 6120/6121/7590",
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
				cdir := filepath.Join(dir, DefaultCertsDirName)
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				cfg := s.GetConfig()
				cfg.CertsDir = cdir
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
						if loaded.CertsDir == "" {
							loaded.CertsDir = cdir
						}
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
			def.CertsDir = filepath.Join(filepath.Dir(defPath), DefaultCertsDirName)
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

	case "disconnect_conn":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := si.server.DisconnectConn(p.ID)
		return si.snapshot(), err

	case "upsert_user":
		var u UserAccount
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
		if err := si.server.DeleteUser(p.Username); err != nil {
			return nil, err
		}
		si.persistCurrent()
		return si.snapshot(), nil

	case "send_message":
		var p struct {
			To      string `json:"to"`
			Type    string `json:"type"`
			Subject string `json:"subject"`
			Body    string `json:"body"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		sent, err := si.server.SendServerMessage(p.To, p.Type, p.Subject, p.Body)
		m := si.snapshot()
		m["sentCount"] = sent
		return m, err

	case "clear_messages":
		si.server.ClearMessages()
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 XMPP 服务端指令: %s", "Unknown XMPP server command: %s"), method)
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

	case "reconnect":
		err := ci.client.Reconnect()
		m := ci.client.SnapshotMap()
		m["ok"] = err == nil
		return m, err

	case "send_message":
		var p struct {
			To      string `json:"to"`
			Type    string `json:"type"`
			Subject string `json:"subject"`
			Body    string `json:"body"`
			Thread  string `json:"thread"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rec, err := ci.client.SendMessage(p.To, p.Type, p.Subject, p.Body, p.Thread)
		m := ci.client.SnapshotMap()
		m["message"] = rec
		return m, err

	case "send_presence":
		var p struct {
			Show     string `json:"show"`
			Status   string `json:"status"`
			Priority int    `json:"priority"`
			Type     string `json:"type"`
			To       string `json:"to"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendPresence(p.Show, p.Status, p.Priority, p.Type, p.To)
		return ci.client.SnapshotMap(), err

	case "get_roster":
		items, err := ci.client.GetRoster()
		m := ci.client.SnapshotMap()
		m["roster"] = items
		return m, err

	case "set_roster_item":
		var p struct {
			JID    string `json:"jid"`
			Name   string `json:"name"`
			Group  string `json:"group"`
			Remove bool   `json:"remove"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SetRosterItem(p.JID, p.Name, p.Group, p.Remove)
		return ci.client.SnapshotMap(), err

	case "ping":
		var p struct {
			To string `json:"to"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		ms, err := ci.client.Ping(p.To)
		m := ci.client.SnapshotMap()
		m["latencyMs"] = ms
		return m, err

	case "disco_info":
		var p struct {
			To string `json:"to"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		info, err := ci.client.DiscoInfo(p.To)
		m := ci.client.SnapshotMap()
		m["discoInfo"] = info
		return m, err

	case "send_raw_xml":
		var p struct {
			XML string `json:"xml"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendRawXML(p.XML)
		return ci.client.SnapshotMap(), err

	case "clear_messages":
		ci.client.ClearMessages()
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 XMPP 客户端指令: %s", "Unknown XMPP client command: %s"), method)
	}
}
