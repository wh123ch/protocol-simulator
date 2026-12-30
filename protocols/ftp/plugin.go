package ftp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

const ProtocolID = "ftp"

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "FTP",
		Description: "双通道文件传输协议 (主动/被动 PORT/EPRT/PASV/EPSV、UTF-8、MLSD/MLST、SIZE/MDTM/REST)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 959 / 2428 / 3659",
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
	return marshalServerFileConfig(DefaultServerFileConfig())
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		vfs := NewVFS("")
		si := &serverInstance{
			host:   host,
			vfs:    vfs,
			server: NewServer(host, vfs),
		}
		if cfgDir := host.ConfigDir(); cfgDir != "" {
			defPath := filepath.Join(cfgDir, ServerConfigFileName)
			si.defaultConfigPath = defPath
			si.configPath = defPath
			if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
				if werr := si.persistConfig(); werr != nil {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("写入默认 FTP 配置文件失败 (%s): %v", "Failed to write default FTP config file (%s): %v"), defPath, werr),
						IsError:   true,
					})
				} else {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath),
					})
				}
			} else if err == nil {
				fc, lerr := loadServerFileConfig(defPath)
				if lerr != nil {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("加载 FTP 配置文件失败，已保留默认配置 (%s): %v", "Failed to load FTP config file, keeping defaults (%s): %v"), defPath, lerr),
						IsError:   true,
					})
				} else {
					si.applyFileConfig(fc)
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), defPath),
					})
				}
			}
			if si.server.VFS().RootDir() == "" {
				defFilesDir := filepath.Join(cfgDir, "ftp-files")
				if err := si.server.VFS().SetRootDir(defFilesDir); err == nil {
					_ = si.server.VFS().EnsureDemoFiles()
					cfg := si.server.GetConfig()
					cfg.RootDir = si.server.VFS().RootDir()
					si.server.ApplyConfig(cfg)
				}
			} else {
				_ = si.server.VFS().EnsureDemoFiles()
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
	host              core.Host
	vfs               *VFS
	server            *Server
	cfgMu             sync.RWMutex
	defaultConfigPath string
	configPath        string
}

func (si *serverInstance) applyFileConfig(fc ServerFileConfig) {
	fc.normalize()
	si.server.ApplyConfig(fc.Server)
}

func (si *serverInstance) buildFileConfig() ServerFileConfig {
	fc := ServerFileConfig{
		Version: 1,
		Server:  si.server.GetConfig(),
	}
	fc.normalize()
	return fc
}

func (si *serverInstance) persistConfig() error {
	si.cfgMu.RLock()
	path := si.configPath
	si.cfgMu.RUnlock()
	if path == "" {
		return nil
	}
	return saveServerFileConfig(path, si.buildFileConfig())
}

func (si *serverInstance) Start(cfgRaw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(cfgRaw) > 0 {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 FTP 服务端配置失败: %w", "Failed to parse FTP server config: %w"), err)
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

func (si *serverInstance) listDirPayload(virtDir string) (map[string]any, error) {
	virt, osPath, err := si.vfs.Resolve("/", "/", virtDir)
	if err != nil {
		return nil, err
	}
	list, err := si.vfs.ListVirtual(virt, osPath, true, true, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"dir":     si.vfs.RootDir(),
		"virtDir": virt,
		"files":   list,
	}, nil
}

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		si.cfgMu.RLock()
		cfgPath := si.configPath
		defPath := si.defaultConfigPath
		si.cfgMu.RUnlock()
		filesPayload, _ := si.listDirPayload("/")
		files := []FileEntry{}
		if filesPayload != nil {
			if fl, ok := filesPayload["files"].([]FileEntry); ok {
				files = fl
			}
		}
		return map[string]any{
			"config":            si.server.GetConfig(),
			"configPath":        cfgPath,
			"defaultConfigPath": defPath,
			"listenAddr":        si.server.ListenAddr(),
			"conns":             si.server.ListConns(),
			"stats":             si.server.Stats(),
			"rootDir":           si.vfs.RootDir(),
			"files":             files,
		}, nil

	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return si.server.GetConfig(), nil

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
		si.cfgMu.RLock()
		target := si.configPath
		si.cfgMu.RUnlock()
		if p.Path != "" {
			target = p.Path
		}
		if err := saveServerFileConfig(target, si.buildFileConfig()); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.configPath = target
		si.cfgMu.Unlock()
		si.host.Log(core.FrameLog{Direction: core.DirSYS, Summary: fmt.Sprintf(core.Tr("已保存配置文件: %s", "Saved config file: %s"), target)})
		return map[string]any{"configPath": target}, nil

	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		si.cfgMu.RLock()
		target := si.configPath
		si.cfgMu.RUnlock()
		if p.Path != "" {
			target = p.Path
		}
		fc, err := loadServerFileConfig(target)
		if err != nil {
			return nil, err
		}
		si.applyFileConfig(fc)
		si.cfgMu.Lock()
		si.configPath = target
		si.cfgMu.Unlock()
		si.host.Log(core.FrameLog{Direction: core.DirSYS, Summary: fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), target)})
		return si.Invoke("get_snapshot", nil)

	case "reset_config_path":
		si.cfgMu.RLock()
		defPath := si.defaultConfigPath
		si.cfgMu.RUnlock()
		if defPath == "" {
			return nil, errors.New(core.Tr("未设置默认配置文件路径", "Default config file path is not set"))
		}
		if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
			if err := saveServerFileConfig(defPath, DefaultServerFileConfig()); err != nil {
				return nil, err
			}
		}
		fc, err := loadServerFileConfig(defPath)
		if err != nil {
			return nil, err
		}
		si.applyFileConfig(fc)
		si.cfgMu.Lock()
		si.configPath = defPath
		si.cfgMu.Unlock()
		si.host.Log(core.FrameLog{Direction: core.DirSYS, Summary: fmt.Sprintf(core.Tr("已恢复默认配置文件: %s", "Restored default config file: %s"), defPath)})
		return si.Invoke("get_snapshot", nil)

	case "disconnect_conn":
		var p struct {
			ID uint64 `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"closed": si.server.DisconnectConn(p.ID)}, nil

	case "list_files":
		var p struct {
			VirtDir string `json:"virtDir"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		if p.VirtDir == "" {
			p.VirtDir = "/"
		}
		return si.listDirPayload(p.VirtDir)

	case "set_root_dir":
		var p struct {
			Dir string `json:"dir"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.vfs.SetRootDir(p.Dir); err != nil {
			return nil, err
		}
		cfg := si.server.GetConfig()
		cfg.RootDir = si.vfs.RootDir()
		si.server.ApplyConfig(cfg)
		_ = si.persistConfig()
		return si.listDirPayload("/")

	case "import_file":
		var p struct {
			LocalPath string `json:"localPath"`
			VirtDir   string `json:"virtDir"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.VirtDir == "" {
			p.VirtDir = "/"
		}
		_, dstOS, err := si.vfs.Resolve(p.VirtDir, "/", filepath.Base(p.LocalPath))
		if err != nil {
			return nil, err
		}
		src, err := os.Open(p.LocalPath)
		if err != nil {
			return nil, err
		}
		defer src.Close()
		if err := os.MkdirAll(filepath.Dir(dstOS), 0o755); err != nil {
			return nil, err
		}
		dst, err := os.Create(dstOS)
		if err != nil {
			return nil, err
		}
		if _, err := io.Copy(dst, src); err != nil {
			_ = dst.Close()
			return nil, err
		}
		_ = dst.Close()
		return si.listDirPayload(p.VirtDir)

	case "export_file":
		var p struct {
			VirtPath  string `json:"virtPath"`
			LocalPath string `json:"localPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		_, srcOS, err := si.vfs.Resolve("/", "/", p.VirtPath)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(srcOS)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(p.LocalPath), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p.LocalPath, data, 0o644); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil

	case "mkdir":
		var p struct {
			VirtDir string `json:"virtDir"`
			Name    string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		_, targetOS, err := si.vfs.Resolve(p.VirtDir, "/", p.Name)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(targetOS, 0o755); err != nil {
			return nil, err
		}
		return si.listDirPayload(p.VirtDir)

	case "delete_entry":
		var p struct {
			VirtPath string `json:"virtPath"`
			VirtDir  string `json:"virtDir"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		virt, targetOS, err := si.vfs.Resolve("/", "/", p.VirtPath)
		if err != nil || virt == "/" {
			return nil, errors.New(core.Tr("禁止删除根目录", "Deleting root directory is forbidden"))
		}
		if err := os.RemoveAll(targetOS); err != nil {
			return nil, err
		}
		if p.VirtDir == "" {
			p.VirtDir = "/"
		}
		return si.listDirPayload(p.VirtDir)

	case "init_demo_files":
		if err := si.vfs.ForceSeedDemoFiles(); err != nil {
			return nil, err
		}
		return si.listDirPayload("/")

	default:
		return nil, fmt.Errorf(core.Tr("未知的 FTP 服务端指令: %s", "Unknown FTP server command: %s"), method)
	}
}

// --- Client Plugin Adapter ---

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(cfgRaw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(cfgRaw) > 0 {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 FTP 客户端配置失败: %w", "Failed to parse FTP client config: %w"), err)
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
			"polls":  ci.client.ListPolls(),
		}, nil

	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil

	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil

	case "list":
		var p struct {
			Dir        string `json:"dir"`
			PreferMLSD bool   `json:"preferMlsd"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		entries, modeUsed, err := ci.client.List(p.Dir, p.PreferMLSD)
		if err != nil {
			return nil, err
		}
		return map[string]any{"entries": entries, "mode": modeUsed, "cwd": ci.client.Status().CWD}, nil

	case "cd":
		var p struct {
			Dir string `json:"dir"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		cwd, err := ci.client.ChangeDir(p.Dir)
		if err != nil {
			return nil, err
		}
		return map[string]any{"cwd": cwd}, nil

	case "mkdir":
		var p struct {
			Dir string `json:"dir"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		msg, err := ci.client.MakeDir(p.Dir)
		if err != nil {
			return nil, err
		}
		return map[string]any{"message": msg}, nil

	case "rmdir":
		var p struct {
			Dir string `json:"dir"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.client.RemoveDir(p.Dir)

	case "delete":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.client.DeleteFile(p.Path)

	case "rename":
		var p struct {
			From string `json:"from"`
			To   string `json:"to"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.client.Rename(p.From, p.To)

	case "set_type":
		var p struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.client.SetTransferType(p.Type)

	case "stat_file":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.StatFile(p.Path)

	case "download":
		var p struct {
			RemotePath string `json:"remotePath"`
			LocalPath  string `json:"localPath"`
			RestOffset int64  `json:"restOffset"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Download(p.RemotePath, p.LocalPath, p.RestOffset)

	case "upload":
		var p struct {
			LocalPath  string `json:"localPath"`
			RemotePath string `json:"remotePath"`
			Mode       string `json:"mode"`
			RestOffset int64  `json:"restOffset"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Upload(p.LocalPath, p.RemotePath, p.Mode, p.RestOffset)

	case "send_raw":
		var p struct {
			Cmd string `json:"cmd"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRaw(p.Cmd)

	default:
		return nil, fmt.Errorf(core.Tr("未知的 FTP 客户端指令: %s", "Unknown FTP client command: %s"), method)
	}
}
