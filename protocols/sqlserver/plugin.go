package sqlserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

const ProtocolID = "sqlserver"

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "SQL Server (TDS)",
		Description: "Microsoft SQL Server TDS 协议（TCP 1433，纯明文 ENCRYPT_NOT_SUP，PRELOGIN/LOGIN7 密码脱敏、SQL_BATCH、RPC sp_executesql、ATTENTION、内存 SQL 引擎）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "MS-TDS 7.4 (TCP 1433)",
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
	fc := ServerFileConfig{Version: 1, Server: DefaultServerConfig()}
	return json.MarshalIndent(fc, "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		srv := NewServer(host)
		si := &serverInstance{host: host, server: srv}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				defPath := filepath.Join(dir, ServerConfigFileName)
				si.defPath = defPath
				si.cfgPath = defPath
				if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
					if werr := si.persistConfig(); werr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("写入默认 SQL Server 配置失败 (%s): %v", "Failed to write default SQL Server config (%s): %v"), defPath, werr), "", true)
					} else {
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), "", false)
					}
				} else if err == nil {
					fc, lerr := loadServerFileConfig(defPath)
					if lerr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("加载 SQL Server 配置失败，使用默认配置 (%s): %v", "Failed to load SQL Server config, keeping defaults (%s): %v"), defPath, lerr), "", true)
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

func (si *serverInstance) Start(raw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 SQL Server 服务端配置失败: %w", "Failed to parse SQL Server server config: %w"), err)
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

	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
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
		def := DefaultServerConfig()
		si.server.ApplyConfig(def)
		si.cfgMu.Lock()
		si.cfgPath = si.defPath
		si.cfgMu.Unlock()
		_ = si.persistConfig()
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
		if err := si.server.DisconnectConn(p.ID); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "list_tables":
		return map[string]any{"tables": si.server.ListTables()}, nil

	case "query_table":
		var p struct {
			Database string `json:"database"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		td, ok := si.server.QueryTable(p.Database, p.Name)
		if !ok {
			return nil, fmt.Errorf(core.Tr("未找到表 %s.%s", "Table %s.%s not found"), p.Database, p.Name)
		}
		return td, nil

	case "reset_databases":
		si.server.ResetDatabases()
		return si.snapshot(), nil

	case "upsert_user":
		var u SQLUser
		if err := json.Unmarshal(params, &u); err != nil {
			return nil, err
		}
		if err := si.server.UpsertUser(u); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "delete_user":
		var p struct {
			UserName string `json:"userName"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.DeleteUser(p.UserName)
		_ = si.persistConfig()
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 SQL Server 服务端指令: %s", "Unknown SQL Server server command: %s"), method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 SQL Server 客户端配置失败: %w", "Failed to parse SQL Server client config: %w"), err)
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
		return map[string]any{
			"config": ci.client.GetConfig(),
			"status": ci.client.Status(),
		}, nil

	case "query":
		var p struct {
			SQL string `json:"sql"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Query(p.SQL)

	case "rpc":
		var p struct {
			ProcName  string          `json:"procName"`
			SQL       string          `json:"sql"`
			Params    []RPCParamInput `json:"params"`
			UseProcID bool            `json:"useProcId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.ExecRPC(p.ProcName, p.SQL, p.Params, p.UseProcID)

	case "attention":
		return ci.client.SendAttention()

	case "send_raw":
		var p struct {
			Hex        string `json:"hex"`
			PacketType uint8  `json:"packetType"`
			WrapHeader bool   `json:"wrapHeader"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRawHex(p.Hex, p.PacketType, p.WrapHeader)

	case "reconnect":
		if err := ci.client.ReconnectNow(); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "status": ci.client.Status()}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 SQL Server 客户端指令: %s", "Unknown SQL Server client command: %s"), method)
	}
}
