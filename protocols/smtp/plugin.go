package smtp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
	"protosim/core/mail"
)

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "SMTP",
		Description: "简单邮件传输协议（TCP 25，纯明文无 TLS，RFC 5321/5322/4954/4616，HELO/EHLO、AUTH PLAIN/LOGIN、MAIL/RCPT/DATA 点转义、共享邮箱投递）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 5321/5322/4954 (No TLS)",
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
		srv := NewServer(host, mail.DefaultStore())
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
					srv.SyncUsersFromStore()
					if werr := si.persistConfig(); werr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("写入默认 SMTP 配置失败 (%s): %v", "Failed to write default SMTP config (%s): %v"), defPath, werr), "", true)
					} else {
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), "", false)
					}
				} else if err == nil {
					fc, lerr := loadServerFileConfig(defPath)
					if lerr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("加载 SMTP 配置失败，使用默认配置 (%s): %v", "Failed to load SMTP config, keeping defaults (%s): %v"), defPath, lerr), "", true)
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
			return fmt.Errorf(core.Tr("解析 SMTP 服务端配置失败: %w", "Failed to parse SMTP server config: %w"), err)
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
	store := si.server.Store()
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
			// Preserve persisted users unless caller explicitly passed them.
			if len(p.Config.Users) == 0 {
				p.Config.Users = si.server.GetConfig().Users
			}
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
		def := DefaultServerConfig()
		si.server.ApplyConfig(def)
		si.server.SyncUsersFromStore()
		if defPath != "" {
			if err := saveServerFileConfig(defPath, ServerFileConfig{Version: 1, Server: si.server.GetConfig()}); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.logSys("CONFIG", core.Tr("已恢复默认 SMTP 配置", "Restored default SMTP config"), "", false)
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

	case "clear_deliveries":
		si.server.ClearDeliveries()
		return si.snapshot(), nil

	case "upsert_account":
		var p struct {
			Email       string `json:"email"`
			Password    string `json:"password"`
			DisplayName string `json:"displayName"`
			Enabled     *bool  `json:"enabled,omitempty"`
			QuotaBytes  int64  `json:"quotaBytes,omitempty"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		enabled := true
		if p.Enabled != nil {
			enabled = *p.Enabled
		}
		if err := store.UpsertAccount(p.Email, p.Password, p.DisplayName, enabled, p.QuotaBytes); err != nil {
			return nil, err
		}
		si.server.SyncUsersFromStore()
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "delete_account":
		var p struct {
			Email string `json:"email"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := store.DeleteAccount(p.Email); err != nil {
			return nil, err
		}
		si.server.SyncUsersFromStore()
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "list_accounts":
		return map[string]any{"accounts": store.ListAccounts(), "storeStats": store.Stats()}, nil

	case "list_folders":
		var p struct {
			User string `json:"user"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		folders, err := store.ListFolders(p.User)
		if err != nil {
			return nil, err
		}
		return map[string]any{"folders": folders}, nil

	case "create_folder":
		var p struct {
			User string `json:"user"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		fi, err := store.CreateFolder(p.User, p.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"folder": fi}, nil

	case "delete_folder":
		var p struct {
			User string `json:"user"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := store.DeleteFolder(p.User, p.Name); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "list_messages":
		var p struct {
			User   string `json:"user"`
			Folder string `json:"folder"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Folder == "" {
			p.Folder = mail.FolderINBOX
		}
		msgs, err := store.List(p.User, p.Folder)
		if err != nil {
			return nil, err
		}
		return map[string]any{"messages": msgs}, nil

	case "get_message":
		var p struct {
			User   string `json:"user"`
			Folder string `json:"folder"`
			UID    uint32 `json:"uid"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Folder == "" {
			p.Folder = mail.FolderINBOX
		}
		mv, err := store.GetByUID(p.User, p.Folder, p.UID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"message": mv}, nil

	case "delete_message":
		var p struct {
			User   string `json:"user"`
			Folder string `json:"folder"`
			UID    uint32 `json:"uid"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Folder == "" {
			p.Folder = mail.FolderINBOX
		}
		if err := store.DeleteByUID(p.User, p.Folder, p.UID); err != nil {
			return nil, err
		}
		msgs, _ := store.List(p.User, p.Folder)
		return map[string]any{"messages": msgs, "accounts": store.ListAccounts(), "storeStats": store.Stats()}, nil

	case "clear_folder":
		var p struct {
			User   string `json:"user"`
			Folder string `json:"folder"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Folder == "" {
			p.Folder = mail.FolderINBOX
		}
		if err := store.ClearFolder(p.User, p.Folder); err != nil {
			return nil, err
		}
		return map[string]any{"messages": []mail.MessageSummary{}, "accounts": store.ListAccounts(), "storeStats": store.Stats()}, nil

	case "set_message_flags":
		var p struct {
			User   string   `json:"user"`
			Folder string   `json:"folder"`
			UID    uint32   `json:"uid"`
			Mode   string   `json:"mode"`
			Flags  []string `json:"flags"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Folder == "" {
			p.Folder = mail.FolderINBOX
		}
		flags, err := store.SetFlags(p.User, p.Folder, p.UID, p.Mode, p.Flags)
		if err != nil {
			return nil, err
		}
		return map[string]any{"flags": flags}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 SMTP 服务端指令: %s", "Unknown SMTP server command: %s"), method)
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
			return fmt.Errorf(core.Tr("解析 SMTP 客户端配置失败: %w", "Failed to parse SMTP client config: %w"), err)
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

	case "send_mail":
		var req SendMailRequest
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		res, err := ci.client.SendMail(req)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"result": res,
			"status": ci.client.Status(),
			"sent":   ci.client.ListSent(),
		}, nil

	case "noop":
		r, err := ci.client.Noop()
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": r, "status": ci.client.Status()}, nil

	case "rset":
		r, err := ci.client.Reset()
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": r, "status": ci.client.Status()}, nil

	case "vrfy":
		var p struct {
			User string `json:"user"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		r, err := ci.client.Verify(p.User)
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": r, "status": ci.client.Status()}, nil

	case "expn":
		var p struct {
			List string `json:"list"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		r, err := ci.client.Expand(p.List)
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": r, "status": ci.client.Status()}, nil

	case "help":
		var p struct {
			Topic string `json:"topic"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		r, err := ci.client.Help(p.Topic)
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": r, "status": ci.client.Status()}, nil

	case "send_raw":
		var p struct {
			Cmd string `json:"cmd"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		r, err := ci.client.SendRaw(p.Cmd)
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": r, "status": ci.client.Status()}, nil

	case "clear_sent":
		ci.client.ClearSent()
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 SMTP 客户端指令: %s", "Unknown SMTP client command: %s"), method)
	}
}
