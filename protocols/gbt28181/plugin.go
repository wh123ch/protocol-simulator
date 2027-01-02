package gbt28181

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
		Name:        "GB/T 28181",
		Description: "国家标准公共安全视频监控联网系统信息传输、交换、控制技术要求 GB/T 28181-2016/2022（SIP 5060、401 MD5 Digest、MANSCDP XML、PTZ 8B 校验、MPEG-PS/RTP PT=96、RFC 4571 TCP）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "2016 / 2022",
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
	case "query_catalog":
		var p struct {
			DeviceID string `json:"deviceId"`
		}
		_ = json.Unmarshal(params, &p)
		resp, err := si.server.QueryCatalog(p.DeviceID)
		m := si.snapshot()
		if err == nil {
			m["statusCode"] = resp.StatusCode
		}
		return m, err
	case "query_device_info":
		var p struct {
			DeviceID string `json:"deviceId"`
		}
		_ = json.Unmarshal(params, &p)
		resp, err := si.server.QueryDeviceInfo(p.DeviceID)
		m := si.snapshot()
		if err == nil {
			m["statusCode"] = resp.StatusCode
		}
		return m, err
	case "query_device_status":
		var p struct {
			DeviceID string `json:"deviceId"`
		}
		_ = json.Unmarshal(params, &p)
		resp, err := si.server.QueryDeviceStatus(p.DeviceID)
		m := si.snapshot()
		if err == nil {
			m["statusCode"] = resp.StatusCode
		}
		return m, err
	case "ptz_control":
		var p struct {
			DeviceID  string `json:"deviceId"`
			ChannelID string `json:"channelId"`
			Action    string `json:"action"`
			HSpeed    byte   `json:"hSpeed"`
			VSpeed    byte   `json:"vSpeed"`
			ZoomSpeed byte   `json:"zoomSpeed"`
			PresetID  byte   `json:"presetId"`
			CustomHex string `json:"customHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		cmd, err := si.server.PTZControl(p.DeviceID, p.ChannelID, p.Action, p.HSpeed, p.VSpeed, p.ZoomSpeed, p.PresetID, p.CustomHex)
		m := si.snapshot()
		if err == nil {
			m["ptzHex"] = cmd.Hex
			m["ptzAction"] = cmd.Action
		}
		return m, err
	case "invite_play":
		var p struct {
			DeviceID  string `json:"deviceId"`
			ChannelID string `json:"channelId"`
			MediaMode string `json:"mediaMode"`
		}
		_ = json.Unmarshal(params, &p)
		sess, err := si.server.InvitePlay(p.DeviceID, p.ChannelID, p.MediaMode)
		m := si.snapshot()
		m["session"] = sess
		return m, err
	case "bye_stream":
		var p struct {
			CallID string `json:"callId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := si.server.ByeStream(p.CallID)
		return si.snapshot(), err
	case "clear_alarms":
		si.server.ClearAlarms()
		return si.snapshot(), nil
	case "export_ps":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		n, err := si.server.ExportPS(p.Path)
		return map[string]any{"bytes": n, "path": p.Path}, err
	case "export_h264":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		n, err := si.server.ExportH264(p.Path)
		return map[string]any{"bytes": n, "path": p.Path}, err
	default:
		return nil, fmt.Errorf(core.Tr("未知 GB/T 28181 服务端指令: %s", "Unknown GB/T 28181 server command: %s"), method)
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
	case "register":
		var p struct {
			Expires *int `json:"expires"`
		}
		_ = json.Unmarshal(params, &p)
		exp := -1
		if p.Expires != nil {
			exp = *p.Expires
		}
		res, err := ci.client.Register(exp)
		m := ci.client.SnapshotMap()
		if err == nil {
			m["result"] = res
		}
		return m, err
	case "send_keepalive":
		code, err := ci.client.SendKeepalive()
		m := ci.client.SnapshotMap()
		m["statusCode"] = code
		return m, err
	case "send_alarm":
		var p struct {
			ChannelID   string `json:"channelId"`
			Priority    string `json:"priority"`
			Method      string `json:"method"`
			Description string `json:"description"`
		}
		_ = json.Unmarshal(params, &p)
		code, err := ci.client.SendAlarm(p.ChannelID, p.Priority, p.Method, p.Description)
		m := ci.client.SnapshotMap()
		m["statusCode"] = code
		return m, err
	case "send_raw_sip":
		var p struct {
			Raw string `json:"raw"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendRawSIP(p.Raw)
		return ci.client.SnapshotMap(), err
	case "stop_stream":
		var p struct {
			CallID string `json:"callId"`
		}
		_ = json.Unmarshal(params, &p)
		err := ci.client.StopStream(p.CallID)
		return ci.client.SnapshotMap(), err
	case "update_channels":
		var p struct {
			Channels []ChannelInfo `json:"channels"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ci.client.UpdateChannels(p.Channels)
		return ci.client.SnapshotMap(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 GB/T 28181 客户端指令: %s", "Unknown GB/T 28181 client command: %s"), method)
	}
}
