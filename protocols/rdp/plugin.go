package rdp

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
		Name:        "RDP",
		Description: "RDP 远程桌面协议（TCP 3389，MS-RDPBCGR，TLS PROTOCOL_SSL、MCS/GCC、STATUS_VALID_CLIENT 免授权放行、Uncompressed 32bpp Bitmap Fast-Path 与键鼠输入）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "MS-RDPBCGR (TLS / Bitmap)",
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
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					cfg := s.GetConfig()
					if werr := core.WriteJSONFileAtomic(p, cfg); werr != nil {
						s.logSys("ERROR", core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
					}
				} else if err == nil {
					var loaded ServerConfig
					if rerr := core.ReadJSONFile(p, &loaded); rerr != nil {
						s.logSys("ERROR", core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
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
	case "get_frame_snapshot":
		var p struct {
			LastSeq uint64 `json:"lastSeq"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return si.server.GetFrameSnapshot(p.LastSeq), nil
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
	case "disconnect_all":
		si.server.DisconnectAll()
		return si.snapshot(), nil
	case "set_scene":
		var p struct {
			Scene string `json:"scene"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.SetScene(p.Scene)
		return si.snapshot(), nil
	case "set_resolution":
		var p struct {
			Width  int `json:"width"`
			Height int `json:"height"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.SetResolution(p.Width, p.Height)
		return si.snapshot(), nil
	case "force_full_update":
		si.server.ForceFullUpdate()
		return si.snapshot(), nil
	case "regen_cert":
		if _, err := si.server.RegenerateCert(); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	case "import_cert":
		var p struct {
			CertPEM string `json:"certPem"`
			KeyPEM  string `json:"keyPem"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if _, err := si.server.ImportCert(p.CertPEM, p.KeyPEM); err != nil {
			return nil, err
		}
		return si.snapshot(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 RDP 服务端指令: %s", "Unknown RDP server command: %s"), method)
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
	case "get_frame_snapshot":
		var p struct {
			LastSeq uint64 `json:"lastSeq"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return ci.client.GetFrameSnapshot(p.LastSeq), nil
	case "reconnect":
		err := ci.client.Reconnect()
		return ci.client.SnapshotMap(), err
	case "send_key_scancode":
		var p struct {
			KeyCode     uint16 `json:"keyCode"`
			Flags       uint16 `json:"flags"`
			UseFastPath bool   `json:"useFastPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendKeyScancode(p.KeyCode, p.Flags, p.UseFastPath)
		return ci.client.SnapshotMap(), err
	case "send_key_tap":
		var p struct {
			KeyCode     uint16 `json:"keyCode"`
			Extended    bool   `json:"extended"`
			UseFastPath bool   `json:"useFastPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		dn := KbdFlagDown
		up := KbdFlagRelease
		if p.Extended {
			dn |= KbdFlagExtended
			up |= KbdFlagExtended
		}
		if err := ci.client.SendKeyScancode(p.KeyCode, dn, p.UseFastPath); err != nil {
			return ci.client.SnapshotMap(), err
		}
		err := ci.client.SendKeyScancode(p.KeyCode, up, p.UseFastPath)
		return ci.client.SnapshotMap(), err
	case "send_key_unicode":
		var p struct {
			Code        uint16 `json:"code"`
			Release     bool   `json:"release"`
			UseFastPath bool   `json:"useFastPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendKeyUnicode(rune(p.Code), p.Release, p.UseFastPath)
		return ci.client.SnapshotMap(), err
	case "send_text":
		var p struct {
			Text        string `json:"text"`
			UseFastPath bool   `json:"useFastPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		for _, r := range p.Text {
			if err := ci.client.SendKeyUnicode(r, false, p.UseFastPath); err != nil {
				return ci.client.SnapshotMap(), err
			}
			if err := ci.client.SendKeyUnicode(r, true, p.UseFastPath); err != nil {
				return ci.client.SnapshotMap(), err
			}
		}
		return ci.client.SnapshotMap(), nil
	case "send_mouse":
		var p struct {
			X           uint16 `json:"x"`
			Y           uint16 `json:"y"`
			Flags       uint16 `json:"flags"`
			UseFastPath bool   `json:"useFastPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendMouse(p.X, p.Y, p.Flags, p.UseFastPath)
		return ci.client.SnapshotMap(), err
	case "send_sync":
		var p struct {
			ToggleFlags uint32 `json:"toggleFlags"`
			UseFastPath bool   `json:"useFastPath"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendKeyboardSync(p.ToggleFlags, p.UseFastPath)
		return ci.client.SnapshotMap(), err
	case "send_refresh_rect":
		err := ci.client.SendRefreshRect()
		return ci.client.SnapshotMap(), err
	case "send_shutdown":
		err := ci.client.SendShutdownRequest()
		return ci.client.SnapshotMap(), err
	case "clear_history":
		ci.client.ClearHistory()
		return ci.client.SnapshotMap(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 RDP 客户端指令: %s", "Unknown RDP client command: %s"), method)
	}
}
