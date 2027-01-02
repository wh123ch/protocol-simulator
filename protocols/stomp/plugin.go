package stomp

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
		Name:        "STOMP",
		Description: "简单文本面向消息协议（TCP 61613，1.0/1.1/1.2，头部转义、content-length 含 NUL 安全、心跳 EOL、队列/主题、ACK/NACK、事务、RECEIPT、passcode 脱敏）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "1.0 / 1.1 / 1.2",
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
	if role != core.RoleServer {
		return nil, fmt.Errorf(core.Tr("不支持的角色: %s", "Unsupported role: %s"), role)
	}
	return marshalServerFileConfig(defaultServerFileConfig())
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		srv := NewServer(host)
		si := &serverInstance{
			host:   host,
			server: srv,
		}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				defPath := filepath.Join(dir, ServerConfigFileName)
				si.defPath = defPath
				si.cfgPath = defPath
				if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
					if werr := si.persistConfig(); werr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("写入默认 STOMP 配置失败 (%s): %v", "Failed to write default STOMP config (%s): %v"), defPath, werr), "", true)
					} else {
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), "", false)
					}
				} else if err == nil {
					fc, lerr := loadServerFileConfig(defPath)
					if lerr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("加载 STOMP 配置失败，使用默认配置 (%s): %v", "Failed to load STOMP config, keeping defaults (%s): %v"), defPath, lerr), "", true)
					} else {
						srv.ApplyConfig(fc.Server)
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), defPath), "", false)
					}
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

// --- Server Plugin Adapter ---

type serverInstance struct {
	host    core.Host
	server  *Server
	cfgMu   sync.RWMutex
	cfgPath string
	defPath string
}

func (si *serverInstance) persistConfig() error {
	si.cfgMu.RLock()
	path := si.cfgPath
	si.cfgMu.RUnlock()
	if path == "" {
		return nil
	}
	return saveServerFileConfig(path, ServerFileConfig{
		Version: 1,
		Server:  si.server.GetConfig(),
	})
}

func (si *serverInstance) snapshot() map[string]any {
	m := si.server.SnapshotMap()
	si.cfgMu.RLock()
	m["configPath"] = si.cfgPath
	m["defaultConfigPath"] = si.defPath
	si.cfgMu.RUnlock()
	return m
}

func (si *serverInstance) Start(cfgRaw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(cfgRaw) > 0 && string(cfgRaw) != "{}" {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 STOMP 服务端配置失败: %w", "Failed to parse STOMP server config: %w"), err)
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	_ = si.persistConfig()
	return nil
}

func (si *serverInstance) Stop() error {
	return si.server.Stop()
}

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return si.snapshot(), nil

	case "save_config_file":
		var p struct {
			Path   string        `json:"path"`
			Config *ServerConfig `json:"config,omitempty"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if p.Config != nil {
			si.server.ApplyConfig(*p.Config)
		}
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		if target != "" {
			if err := saveServerFileConfig(target, ServerFileConfig{Version: 1, Server: si.server.GetConfig()}); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = target
			si.cfgMu.Unlock()
			si.server.logSys("CONFIG", fmt.Sprintf(core.Tr("已保存配置文件: %s", "Saved config file: %s"), target), "", false)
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
		fc, err := loadServerFileConfig(target)
		if err != nil {
			return nil, err
		}
		si.server.ApplyConfig(fc.Server)
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		si.server.logSys("CONFIG", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), target), "", false)
		return si.snapshot(), nil

	case "reset_config_path":
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		si.server.ApplyConfig(DefaultServerConfig())
		if defPath != "" {
			if err := saveServerFileConfig(defPath, ServerFileConfig{Version: 1, Server: si.server.GetConfig()}); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.logSys("CONFIG", core.Tr("已恢复默认 STOMP 配置", "Restored default STOMP config"), "", false)
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		_ = si.persistConfig()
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

	case "broker_publish":
		var p struct {
			Destination string   `json:"destination"`
			Body        string   `json:"body"`
			ContentType string   `json:"contentType"`
			Headers     []Header `json:"headers"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		mv, err := si.server.BrokerPublish(p.Destination, p.Body, p.ContentType, p.Headers)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["published"] = mv
		return snap, nil

	case "add_destination":
		var p struct {
			Name string `json:"name"`
			Note string `json:"note"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.AddDestination(p.Name, p.Note); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "delete_destination":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.DeleteDestination(p.Name)
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "purge_destination":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.PurgeDestination(p.Name)
		return si.snapshot(), nil

	case "clear_messages":
		si.server.ClearRecentMessages()
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 STOMP 服务端指令: %s", "Unknown STOMP server command: %s"), method)
	}
}

// --- Client Plugin Adapter ---

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(cfgRaw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(cfgRaw) > 0 && string(cfgRaw) != "{}" {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 STOMP 客户端配置失败: %w", "Failed to parse STOMP client config: %w"), err)
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error {
	return ci.client.Stop()
}

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return ci.client.SnapshotMap(), nil

	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "subscribe":
		var p struct {
			ID          string `json:"id"`
			Destination string `json:"destination"`
			AckMode     string `json:"ackMode"`
			WaitReceipt bool   `json:"waitReceipt"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		sub, err := ci.client.Subscribe(p.ID, p.Destination, p.AckMode, p.WaitReceipt)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["sub"] = sub
		return snap, nil

	case "unsubscribe":
		var p struct {
			ID          string `json:"id"`
			WaitReceipt bool   `json:"waitReceipt"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.Unsubscribe(p.ID, p.WaitReceipt); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "send":
		var p struct {
			Destination          string   `json:"destination"`
			Body                 string   `json:"body"`
			ContentType          string   `json:"contentType"`
			Transaction          string   `json:"transaction"`
			Receipt              string   `json:"receipt"`
			Headers              []Header `json:"headers"`
			IncludeContentLength *bool    `json:"includeContentLength,omitempty"`
			WaitReceipt          bool     `json:"waitReceipt"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		incCL := true
		if p.IncludeContentLength != nil {
			incCL = *p.IncludeContentLength
		}
		if err := ci.client.Send(p.Destination, []byte(p.Body), p.ContentType, p.Transaction, p.Receipt, p.Headers, incCL, p.WaitReceipt); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "ack":
		var p struct {
			ID          string `json:"id"`
			Transaction string `json:"transaction"`
			WaitReceipt bool   `json:"waitReceipt"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.Ack(p.ID, p.Transaction, p.WaitReceipt); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "nack":
		var p struct {
			ID          string `json:"id"`
			Transaction string `json:"transaction"`
			WaitReceipt bool   `json:"waitReceipt"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.Nack(p.ID, p.Transaction, p.WaitReceipt); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "begin":
		var p struct {
			Transaction string `json:"transaction"`
			WaitReceipt bool   `json:"waitReceipt"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		txID, err := ci.client.Begin(p.Transaction, p.WaitReceipt)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["transaction"] = txID
		return snap, nil

	case "commit":
		var p struct {
			Transaction string `json:"transaction"`
			WaitReceipt bool   `json:"waitReceipt"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.Commit(p.Transaction, p.WaitReceipt); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "abort":
		var p struct {
			Transaction string `json:"transaction"`
			WaitReceipt bool   `json:"waitReceipt"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.Abort(p.Transaction, p.WaitReceipt); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "disconnect":
		var p struct {
			WaitReceipt *bool `json:"waitReceipt,omitempty"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		wait := true
		if p.WaitReceipt != nil {
			wait = *p.WaitReceipt
		}
		if err := ci.client.Disconnect(wait); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "send_heartbeat":
		if err := ci.client.SendHeartbeat(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "send_raw":
		var p struct {
			Raw        string `json:"raw"`
			AppendNull *bool  `json:"appendNull,omitempty"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		appNull := true
		if p.AppendNull != nil {
			appNull = *p.AppendNull
		}
		if err := ci.client.SendRaw(p.Raw, appNull); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "clear_messages":
		ci.client.ClearMessages()
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 STOMP 客户端指令: %s", "Unknown STOMP client command: %s"), method)
	}
}
