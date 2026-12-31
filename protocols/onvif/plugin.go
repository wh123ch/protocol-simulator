package onvif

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
		Name:        "ONVIF",
		Description: "ONVIF Profile S/T 核心：SOAP 1.2 over HTTP/HTTPS（8080/8443）、WS-Security UsernameToken PasswordDigest、WS-Discovery UDP 3702、Device/Media/PTZ/Events（默认联动 RTSP 8554）与 PNG 抓拍快照",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "Profile S/T (SOAP/WS-Discovery)",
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
		if host != nil && host.ConfigDir() != "" {
			p := filepath.Join(host.ConfigDir(), ServerConfigFileName)
			si.defPath, si.cfgPath = p, p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				if werr := core.WriteJSONFileAtomic(p, s.GetConfig()); werr != nil {
					s.logSys("ERROR", "", core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
				}
			} else if err == nil {
				var loaded ServerConfig
				if rerr := core.ReadJSONFile(p, &loaded); rerr != nil {
					s.logSys("ERROR", "", core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
				} else {
					s.ApplyConfig(loaded)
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
	case "get_snapshot_preview":
		var p struct {
			Profile string `json:"profile"`
		}
		_ = json.Unmarshal(params, &p)
		return map[string]any{"dataUrl": si.server.SnapshotPreviewDataURL(p.Profile)}, nil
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
	case "trigger_event":
		var p struct {
			Topic  string `json:"topic"`
			Source string `json:"source"`
			State  bool   `json:"state"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Topic == "" {
			p.Topic = "tns1:RuleEngine/CellMotionDetector/Motion"
		}
		if p.Source == "" {
			p.Source = "VideoSource_1"
		}
		if p.Detail == "" {
			p.Detail = "Manual motion alarm"
		}
		si.server.EnqueueEvent(p.Topic, p.Source, p.State, p.Detail)
		return si.snapshot(), nil
	case "set_ptz":
		var p struct {
			Pan  float64 `json:"pan"`
			Tilt float64 `json:"tilt"`
			Zoom float64 `json:"zoom"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.SetPTZDirect(p.Pan, p.Tilt, p.Zoom)
		return si.snapshot(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 ONVIF 服务端指令: %s", "Unknown ONVIF server command: %s"), method)
	}
}

type clientInstance struct{ client *Client }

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
	case "probe_discovery":
		var p struct {
			Host      string `json:"host"`
			Port      int    `json:"port"`
			TimeoutMs int    `json:"timeoutMs"`
			Types     string `json:"types"`
		}
		_ = json.Unmarshal(params, &p)
		devs, err := ci.client.ProbeDiscovery(p.Host, p.Port, p.TimeoutMs, p.Types)
		if err != nil {
			return nil, err
		}
		return map[string]any{"devices": devs}, nil
	case "discover_connect":
		return ci.client.DiscoverConnect()
	case "get_system_date_time":
		ts, err := ci.client.GetSystemDateAndTime()
		return map[string]any{"utcTime": ts}, err
	case "get_device_info":
		return ci.client.GetDeviceInformation()
	case "get_capabilities":
		return ci.client.GetCapabilities()
	case "get_services":
		raw, err := ci.client.GetServices()
		return map[string]any{"raw": raw}, err
	case "get_network_interfaces":
		raw, err := ci.client.GetNetworkInterfaces()
		return map[string]any{"raw": raw}, err
	case "system_reboot":
		msg, err := ci.client.SystemReboot()
		return map[string]any{"message": msg}, err
	case "get_profiles":
		return ci.client.GetProfiles()
	case "get_video_sources":
		raw, err := ci.client.GetVideoSources()
		return map[string]any{"raw": raw}, err
	case "get_video_encoder_configs":
		raw, err := ci.client.GetVideoEncoderConfigurations()
		return map[string]any{"raw": raw}, err
	case "get_stream_uri":
		var p struct {
			ProfileToken string `json:"profileToken"`
		}
		_ = json.Unmarshal(params, &p)
		uri, err := ci.client.GetStreamUri(p.ProfileToken)
		return map[string]any{"uri": uri}, err
	case "get_snapshot_uri":
		var p struct {
			ProfileToken string `json:"profileToken"`
		}
		_ = json.Unmarshal(params, &p)
		uri, err := ci.client.GetSnapshotUri(p.ProfileToken)
		return map[string]any{"uri": uri}, err
	case "fetch_snapshot":
		var p struct {
			ProfileToken string `json:"profileToken"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.FetchSnapshot(p.ProfileToken)
	case "ptz_get_status":
		var p struct {
			ProfileToken string `json:"profileToken"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.PTZGetStatus(p.ProfileToken)
	case "ptz_continuous_move":
		var p struct {
			ProfileToken string  `json:"profileToken"`
			PanVel       float64 `json:"panVel"`
			TiltVel      float64 `json:"tiltVel"`
			ZoomVel      float64 `json:"zoomVel"`
			Timeout      string  `json:"timeout"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.SnapshotMap(), ci.client.PTZContinuousMove(p.ProfileToken, p.PanVel, p.TiltVel, p.ZoomVel, p.Timeout)
	case "ptz_relative_move":
		var p struct {
			ProfileToken string  `json:"profileToken"`
			DX           float64 `json:"dx"`
			DY           float64 `json:"dy"`
			DZ           float64 `json:"dz"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.SnapshotMap(), ci.client.PTZRelativeMove(p.ProfileToken, p.DX, p.DY, p.DZ)
	case "ptz_stop":
		var p struct {
			ProfileToken string `json:"profileToken"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.SnapshotMap(), ci.client.PTZStop(p.ProfileToken)
	case "ptz_get_presets":
		var p struct {
			ProfileToken string `json:"profileToken"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.PTZGetPresets(p.ProfileToken)
	case "ptz_set_preset":
		var p struct {
			ProfileToken string `json:"profileToken"`
			PresetName   string `json:"presetName"`
			PresetToken  string `json:"presetToken"`
		}
		_ = json.Unmarshal(params, &p)
		tok, err := ci.client.PTZSetPreset(p.ProfileToken, p.PresetName, p.PresetToken)
		return map[string]any{"presetToken": tok}, err
	case "ptz_goto_preset":
		var p struct {
			ProfileToken string `json:"profileToken"`
			PresetToken  string `json:"presetToken"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.SnapshotMap(), ci.client.PTZGotoPreset(p.ProfileToken, p.PresetToken)
	case "get_event_properties":
		raw, err := ci.client.GetEventProperties()
		return map[string]any{"raw": raw}, err
	case "create_pull_point":
		ref, err := ci.client.CreatePullPointSubscription()
		return map[string]any{"subscriptionRef": ref}, err
	case "pull_messages":
		var p struct {
			Timeout string `json:"timeout"`
			Limit   int    `json:"limit"`
		}
		_ = json.Unmarshal(params, &p)
		evs, err := ci.client.PullMessages(p.Timeout, p.Limit)
		return map[string]any{"events": evs}, err
	case "raw_soap":
		var p struct {
			ServicePath string `json:"servicePath"`
			Action      string `json:"action"`
			BodyXML     string `json:"bodyXml"`
			UseWSSE     bool   `json:"useWsse"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRawSOAP(p.ServicePath, p.Action, p.BodyXML, p.UseWSSE)
	default:
		return nil, fmt.Errorf(core.Tr("未知 ONVIF 客户端指令: %s", "Unknown ONVIF client command: %s"), method)
	}
}
