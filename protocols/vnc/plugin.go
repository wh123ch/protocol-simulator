package vnc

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
		Name:        "VNC (RFB)",
		Description: "VNC 远程帧缓冲协议（TCP 5900，RFC 6143 RFB 3.3/3.7/3.8、None/VNC Auth DES 位反转认证、Raw/CopyRect/RRE/Hextile/ZRLE、DesktopSize 与实时画布交互）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 6143 (RFB 3.3/3.7/3.8)",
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
	case "send_bell":
		n := si.server.SendBellAll()
		m := si.snapshot()
		m["sent"] = n
		return m, nil
	case "send_cut_text":
		var p struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		n := si.server.SendCutTextAll(p.Text)
		m := si.snapshot()
		m["sent"] = n
		return m, nil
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
	default:
		return nil, fmt.Errorf(core.Tr("未知 VNC 服务端指令: %s", "Unknown VNC server command: %s"), method)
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
		return ci.client.SnapshotMap(), ci.client.Reconnect()
	case "request_update":
		var p struct {
			Incremental bool   `json:"incremental"`
			X           uint16 `json:"x"`
			Y           uint16 `json:"y"`
			W           uint16 `json:"w"`
			H           uint16 `json:"h"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		err := ci.client.RequestUpdate(p.Incremental, p.X, p.Y, p.W, p.H)
		return ci.client.SnapshotMap(), err
	case "send_key":
		var p struct {
			Down   bool   `json:"down"`
			Keysym uint32 `json:"keysym"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendKey(p.Down, p.Keysym)
		return ci.client.SnapshotMap(), err
	case "send_key_tap":
		var p struct {
			Keysym uint32 `json:"keysym"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SendKey(true, p.Keysym); err != nil {
			return ci.client.SnapshotMap(), err
		}
		err := ci.client.SendKey(false, p.Keysym)
		return ci.client.SnapshotMap(), err
	case "send_pointer":
		var p struct {
			Mask uint8  `json:"mask"`
			X    uint16 `json:"x"`
			Y    uint16 `json:"y"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendPointer(p.Mask, p.X, p.Y)
		return ci.client.SnapshotMap(), err
	case "send_cut_text":
		var p struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendCutText(p.Text)
		return ci.client.SnapshotMap(), err
	case "set_pixel_format":
		var p struct {
			Preset string `json:"preset"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SetPixelFormat(p.Preset)
		return ci.client.SnapshotMap(), err
	case "set_encodings":
		var p struct {
			Encodings []int32 `json:"encodings"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SetEncodings(p.Encodings)
		return ci.client.SnapshotMap(), err
	case "set_auto_request":
		var p struct {
			Enabled bool `json:"enabled"`
			FPS     int  `json:"fps"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ci.client.SetAutoRequest(p.Enabled, p.FPS)
		return ci.client.SnapshotMap(), nil
	case "clear_history":
		ci.client.ClearHistory()
		return ci.client.SnapshotMap(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 VNC 客户端指令: %s", "Unknown VNC client command: %s"), method)
	}
}
