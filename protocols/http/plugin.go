package http

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

const ProtocolID = "http"

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "HTTP",
		Description: "超文本传输协议 (HTTP/1.1 原始报文引擎、Keep-Alive、Chunked、ETag/304、100-continue、REST 模拟)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 9110 / 9112 (HTTP/1.1)",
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
		si := &serverInstance{
			host:   host,
			server: NewServer(host),
		}
		if cfgDir := host.ConfigDir(); cfgDir != "" {
			defPath := filepath.Join(cfgDir, ServerConfigFileName)
			si.defaultConfigPath = defPath
			si.configPath = defPath
			defCfg := si.server.GetConfig()
			defCfg.FileStoreDir = filepath.Join(cfgDir, "http-files")
			si.server.ApplyConfig(defCfg)
			if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
				if werr := si.persistConfig(); werr != nil {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("写入默认 HTTP 配置文件失败 (%s): %v", "Failed to write default HTTP config file (%s): %v"), defPath, werr),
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
						Summary:   fmt.Sprintf(core.Tr("加载 HTTP 配置文件失败，已保留默认配置 (%s): %v", "Failed to load HTTP config file, keeping defaults (%s): %v"), defPath, lerr),
						IsError:   true,
					})
				} else {
					if !filepath.IsAbs(fc.Server.FileStoreDir) {
						fc.Server.FileStoreDir = filepath.Join(cfgDir, fc.Server.FileStoreDir)
					}
					si.applyFileConfig(fc)
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), defPath),
					})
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
	host              core.Host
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
	fc := ServerFileConfig{Version: 1, Server: si.server.GetConfig()}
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
			return fmt.Errorf(core.Tr("解析 HTTP 服务端配置失败: %w", "Failed to parse HTTP server config: %w"), err)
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
		si.cfgMu.RLock()
		cfgPath := si.configPath
		defPath := si.defaultConfigPath
		si.cfgMu.RUnlock()
		files, _ := si.server.ListFiles()
		return map[string]any{
			"config":            si.server.GetConfig(),
			"configPath":        cfgPath,
			"defaultConfigPath": defPath,
			"listenAddr":        si.server.ListenAddr(),
			"conns":             si.server.ListConns(),
			"items":             si.server.ListItems(),
			"files":             files,
			"stats":             si.server.Stats(),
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
		target := p.Path
		if target == "" {
			target = si.configPath
		}
		si.cfgMu.RUnlock()
		if err := saveServerFileConfig(target, si.buildFileConfig()); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.configPath = target
		si.cfgMu.Unlock()
		return map[string]any{"configPath": target, "config": si.server.GetConfig()}, nil

	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		fc, err := loadServerFileConfig(p.Path)
		if err != nil {
			return nil, err
		}
		si.applyFileConfig(fc)
		si.cfgMu.Lock()
		si.configPath = p.Path
		si.cfgMu.Unlock()
		return map[string]any{"configPath": p.Path, "config": si.server.GetConfig()}, nil

	case "reset_config":
		si.applyFileConfig(DefaultServerFileConfig())
		if err := si.persistConfig(); err != nil {
			return nil, err
		}
		return si.server.GetConfig(), nil

	case "disconnect_conn":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.DisconnectConn(p.ID)
		return map[string]any{"ok": true}, nil

	case "list_files":
		return si.server.ListFiles()

	case "delete_file":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.DeleteLocalFile(p.Name); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil

	case "import_local_file":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return si.server.ImportLocalFile(p.Path)

	case "export_local_file":
		var p struct {
			Name     string `json:"name"`
			SavePath string `json:"savePath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		n, err := si.server.ExportLocalFile(p.Name, p.SavePath)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "bytes": n, "savePath": p.SavePath}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 HTTP 服务端指令: %s", "Unknown HTTP server command: %s"), method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(cfgRaw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(cfgRaw) > 0 {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 HTTP 客户端配置失败: %w", "Failed to parse HTTP client config: %w"), err)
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
		return map[string]any{"ok": ci.client.Reconnect() == nil}, nil

	case "send_request":
		var req RequestInput
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		return ci.client.SendRequest(req)

	case "send_raw":
		var p struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRawText(p.Text)

	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil

	case "list_remote_files":
		return ci.client.ListRemoteFiles()

	case "download_file":
		var p DownloadFileInput
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.DownloadFile(p)

	case "upload_file":
		var p UploadFileInput
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.UploadFile(p)

	case "delete_remote_file":
		var p struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.DeleteRemoteFile(p.Name)

	default:
		return nil, fmt.Errorf(core.Tr("未知的 HTTP 客户端指令: %s", "Unknown HTTP client command: %s"), method)
	}
}
