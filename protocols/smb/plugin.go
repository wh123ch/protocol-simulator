package smb

import (
	"encoding/hex"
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
		Name:        "SMB2/3",
		Description: "Windows/通用局域网文件共享协议（MS-SMB2: 2.0.2–3.1.1 纯明文核心子集，默认 TCP 445，含 4B NetBIOS 帧头、64B SMB2 协议头、NextCommand 复合链、Guest 与纯 Go NTLMv2 认证脱敏、目录/文件读写与路径穿越防护；不含 Kerberos 或 AES-CCM/GCM 加密）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "SMB 2.0.2–3.1.1 (MS-SMB2)",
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
				fdir := filepath.Join(dir, DefaultFilesDirName)
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				cfg := s.GetConfig()
				cfg.RootDir = fdir
				if len(cfg.Shares) > 0 {
					cfg.Shares[0].Path = fdir
				}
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
						if loaded.RootDir == "" {
							loaded.RootDir = fdir
						}
						s.ApplyConfig(loaded)
					}
				}
				for _, sh := range s.GetConfig().Shares {
					if sh.Path != "" {
						_ = EnsureDemoFiles(sh.Path)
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
			fdir := filepath.Join(filepath.Dir(defPath), DefaultFilesDirName)
			def.RootDir = fdir
			if len(def.Shares) > 0 {
				def.Shares[0].Path = fdir
			}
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
		si.cfgMu.RLock()
		target := si.cfgPath
		si.cfgMu.RUnlock()
		if target != "" {
			_ = core.WriteJSONFileAtomic(target, si.server.GetConfig())
		}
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
	case "import_file":
		var p struct {
			Share  string `json:"share"`
			Path   string `json:"path"`
			Subdir string `json:"subdir"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.ImportFile(p.Share, p.Path, p.Subdir); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	case "create_dir":
		var p struct {
			Share string `json:"share"`
			Path  string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.CreateDir(p.Share, p.Path); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	case "delete_file":
		var p struct {
			Share string `json:"share"`
			Path  string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.DeleteFile(p.Share, p.Path); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 SMB2/3 服务端指令: %s", "unknown SMB2/3 server command: %s"), method)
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
		return ci.client.SnapshotMap(), err
	case "echo":
		err := ci.client.Echo()
		return ci.client.SnapshotMap(), err
	case "tree_connect":
		var p struct {
			Share string `json:"share"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.TreeConnect(p.Share)
		return ci.client.SnapshotMap(), err
	case "list_dir":
		var p struct {
			Path      string `json:"path"`
			Pattern   string `json:"pattern"`
			InfoClass uint8  `json:"infoClass"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		entries, err := ci.client.ListDir(p.Path, p.Pattern, p.InfoClass)
		m := ci.client.SnapshotMap()
		m["entries"] = entries
		return m, err
	case "read_file":
		var p struct {
			Path   string `json:"path"`
			Offset uint64 `json:"offset"`
			Length uint32 `json:"length"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		res, err := ci.client.ReadFile(p.Path, p.Offset, p.Length)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err
	case "write_file":
		var p struct {
			Path      string `json:"path"`
			Offset    uint64 `json:"offset"`
			Text      string `json:"text"`
			Hex       string `json:"hex"`
			Overwrite bool   `json:"overwrite"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		var data []byte
		if p.Hex != "" {
			b, herr := hex.DecodeString(p.Hex)
			if herr != nil {
				return nil, herr
			}
			data = b
		} else {
			data = []byte(p.Text)
		}
		written, err := ci.client.WriteFile(p.Path, p.Offset, data, p.Overwrite)
		m := ci.client.SnapshotMap()
		m["written"] = written
		return m, err
	case "mkdir":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.Mkdir(p.Path)
		return ci.client.SnapshotMap(), err
	case "rename":
		var p struct {
			OldPath string `json:"oldPath"`
			NewPath string `json:"newPath"`
			Replace bool   `json:"replace"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.Rename(p.OldPath, p.NewPath, p.Replace)
		return ci.client.SnapshotMap(), err
	case "delete":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.Delete(p.Path)
		return ci.client.SnapshotMap(), err
	case "query_info":
		var p struct {
			Path string `json:"path"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		fv, fs, err := ci.client.QueryInfo(p.Path)
		m := ci.client.SnapshotMap()
		m["lastInfo"] = fv
		m["fsInfo"] = fs
		return m, err
	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rxHex, err := ci.client.SendRawHex(p.Hex)
		m := ci.client.SnapshotMap()
		m["rxHex"] = rxHex
		return m, err
	default:
		return nil, fmt.Errorf(core.Tr("未知 SMB2/3 客户端指令: %s", "unknown SMB2/3 client command: %s"), method)
	}
}
