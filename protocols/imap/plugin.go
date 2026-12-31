package imap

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
		Name:        "IMAP",
		Description: "互联网邮件访问协议（TCP 143，纯明文无 TLS，RFC 3501/2177 IDLE，支持邮箱树、FETCH/BODYSTRUCTURE、SEARCH、STORE、APPEND、COPY/MOVE/EXPUNGE、实时推送与共享邮箱）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 3501/2177 (No TLS)",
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
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("写入默认 IMAP 配置失败 (%s): %v", "Failed to write default IMAP config (%s): %v"), defPath, werr), "", true)
					} else {
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), "", false)
					}
				} else if err == nil {
					fc, lerr := loadServerFileConfig(defPath)
					if lerr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("加载 IMAP 配置失败，使用默认配置 (%s): %v", "Failed to load IMAP config, keeping defaults (%s): %v"), defPath, lerr), "", true)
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
			return fmt.Errorf(core.Tr("解析 IMAP 服务端配置失败: %w", "Failed to parse IMAP server config: %w"), err)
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
		si.server.ApplyConfig(DefaultServerConfig())
		si.server.SyncUsersFromStore()
		if defPath != "" {
			if err := saveServerFileConfig(defPath, ServerFileConfig{Version: 1, Server: si.server.GetConfig()}); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.logSys("CONFIG", core.Tr("已恢复默认 IMAP 配置", "Restored default IMAP config"), "", false)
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
		return map[string]any{"folder": fi, "accounts": store.ListAccounts(), "storeStats": store.Stats()}, nil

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

	case "rename_folder":
		var p struct {
			User    string `json:"user"`
			OldName string `json:"oldName"`
			NewName string `json:"newName"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := store.RenameFolder(p.User, p.OldName, p.NewName); err != nil {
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
		return nil, fmt.Errorf(core.Tr("未知的 IMAP 服务端指令: %s", "Unknown IMAP server command: %s"), method)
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
			return fmt.Errorf(core.Tr("解析 IMAP 客户端配置失败: %w", "Failed to parse IMAP client config: %w"), err)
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

	case "capability":
		caps, err := ci.client.Capability()
		if err != nil {
			return nil, err
		}
		return map[string]any{"capabilities": caps, "status": ci.client.Status()}, nil

	case "noop":
		res, err := ci.client.Noop()
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": res, "status": ci.client.Status()}, nil

	case "list_folders":
		var p struct {
			Ref     string `json:"ref"`
			Pattern string `json:"pattern"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		folders, err := ci.client.ListFolders(p.Ref, p.Pattern)
		if err != nil {
			return nil, err
		}
		return map[string]any{"folders": folders, "status": ci.client.Status()}, nil

	case "create_folder":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.CreateFolder(p.Name); err != nil {
			return nil, err
		}
		folders, _ := ci.client.ListFolders("", "*")
		return map[string]any{"folders": folders, "status": ci.client.Status()}, nil

	case "delete_folder":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.DeleteFolder(p.Name); err != nil {
			return nil, err
		}
		folders, _ := ci.client.ListFolders("", "*")
		return map[string]any{"folders": folders, "status": ci.client.Status()}, nil

	case "rename_folder":
		var p struct {
			OldName string `json:"oldName"`
			NewName string `json:"newName"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.RenameFolder(p.OldName, p.NewName); err != nil {
			return nil, err
		}
		folders, _ := ci.client.ListFolders("", "*")
		return map[string]any{"folders": folders, "status": ci.client.Status()}, nil

	case "select_folder":
		var p struct {
			Name     string `json:"name"`
			ReadOnly bool   `json:"readOnly"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		sel, err := ci.client.SelectFolder(p.Name, p.ReadOnly)
		if err != nil {
			return nil, err
		}
		return map[string]any{"selected": sel, "status": ci.client.Status()}, nil

	case "status_folder":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		fe, err := ci.client.StatusFolder(p.Name)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["folderStatus"] = fe
		return snap, nil

	case "close_folder":
		if err := ci.client.CloseFolder(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "expunge":
		seqs, err := ci.client.Expunge()
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["expunged"] = seqs
		return snap, nil

	case "search":
		var p struct {
			Criteria string `json:"criteria"`
			UseUID   bool   `json:"useUid"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ids, err := ci.client.Search(p.Criteria, p.UseUID)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["searchHits"] = ids
		return snap, nil

	case "fetch_list":
		var p struct {
			SeqSet string `json:"seqSet"`
			UseUID bool   `json:"useUid"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		msgs, err := ci.client.FetchList(p.SeqSet, p.UseUID)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["messages"] = msgs
		return snap, nil

	case "fetch_message":
		var p struct {
			ID     uint32 `json:"id"`
			UseUID bool   `json:"useUid"`
			Peek   bool   `json:"peek"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		det, err := ci.client.FetchMessage(p.ID, p.UseUID, p.Peek)
		if err != nil {
			return nil, err
		}
		return map[string]any{"detail": det, "status": ci.client.Status()}, nil

	case "fetch_section":
		var p struct {
			ID      uint32 `json:"id"`
			Section string `json:"section"`
			Partial string `json:"partial"`
			UseUID  bool   `json:"useUid"`
			Peek    bool   `json:"peek"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		content, err := ci.client.FetchSection(p.ID, p.Section, p.Partial, p.UseUID, p.Peek)
		if err != nil {
			return nil, err
		}
		return map[string]any{"content": content, "status": ci.client.Status()}, nil

	case "store_flags":
		var p struct {
			SeqSet string   `json:"seqSet"`
			Mode   string   `json:"mode"`
			Flags  []string `json:"flags"`
			Silent bool     `json:"silent"`
			UseUID bool     `json:"useUid"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.StoreFlags(p.SeqSet, p.Mode, p.Flags, p.Silent, p.UseUID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "copy_messages":
		var p struct {
			SeqSet    string `json:"seqSet"`
			DstFolder string `json:"dstFolder"`
			UseUID    bool   `json:"useUid"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.CopyMessages(p.SeqSet, p.DstFolder, p.UseUID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "move_messages":
		var p struct {
			SeqSet    string `json:"seqSet"`
			DstFolder string `json:"dstFolder"`
			UseUID    bool   `json:"useUid"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.MoveMessages(p.SeqSet, p.DstFolder, p.UseUID); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "append_message":
		var p struct {
			Folder   string   `json:"folder"`
			Raw      string   `json:"raw"`
			From     string   `json:"from"`
			To       string   `json:"to"`
			Subject  string   `json:"subject"`
			TextBody string   `json:"textBody"`
			Flags    []string `json:"flags"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		raw := p.Raw
		if raw == "" {
			if p.From == "" {
				p.From = "alice@example.com"
			}
			if p.To == "" {
				p.To = "alice@example.com"
			}
			built, berr := mail.BuildMessage(mail.MessageInput{
				From:     p.From,
				To:       []string{p.To},
				Subject:  p.Subject,
				TextBody: p.TextBody,
			})
			if berr != nil {
				return nil, berr
			}
			raw = built
		}
		res, err := ci.client.AppendMessage(p.Folder, raw, p.Flags)
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": res, "status": ci.client.Status()}, nil

	case "idle_start":
		if err := ci.client.StartIdle(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "idle_stop":
		if err := ci.client.StopIdle(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "clear_idle_events":
		ci.client.ClearIdleEvents()
		return ci.client.SnapshotMap(), nil

	case "send_raw":
		var p struct {
			Cmd string `json:"cmd"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		res, err := ci.client.SendRaw(p.Cmd)
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": res, "status": ci.client.Status()}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 IMAP 客户端指令: %s", "Unknown IMAP client command: %s"), method)
	}
}
