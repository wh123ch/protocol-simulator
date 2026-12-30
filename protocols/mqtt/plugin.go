package mqtt

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

const ProtocolID = "mqtt"

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "MQTT",
		Description: "物联网消息队列遥测传输协议 (v3.1.1 / v5.0、QoS 0/1/2、保留/遗嘱、通配符/共享订阅)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "MQTT v3.1.1 / v5.0 (OASIS)",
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
			if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
				if werr := si.persistConfig(); werr != nil {
					host.Log(core.FrameLog{
						Direction: core.DirSYS,
						Summary:   fmt.Sprintf(core.Tr("写入默认 MQTT 配置文件失败 (%s): %v", "Failed to write default MQTT config file (%s): %v"), defPath, werr),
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
						Summary:   fmt.Sprintf(core.Tr("加载 MQTT 配置文件失败，已保留默认配置 (%s): %v", "Failed to load MQTT config file, keeping defaults (%s): %v"), defPath, lerr),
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
			return fmt.Errorf(core.Tr("解析 MQTT 服务端配置失败: %w", "Failed to parse MQTT server config: %w"), err)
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
		return map[string]any{
			"config":            si.server.GetConfig(),
			"configPath":        cfgPath,
			"defaultConfigPath": defPath,
			"listenAddr":        si.server.ListenAddr(),
			"clients":           si.server.ListClients(),
			"subs":              si.server.ListSubscriptions(),
			"retained":          si.server.ListRetained(),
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

	case "broker_publish":
		var p struct {
			Topic   string `json:"topic"`
			Payload string `json:"payload"`
			QoS     int    `json:"qos"`
			Retain  bool   `json:"retain"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, si.server.BrokerPublish(p.Topic, []byte(p.Payload), byte(p.QoS), p.Retain)

	case "clear_retained":
		var p struct {
			Topic string `json:"topic"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.ClearRetained(p.Topic)
		return map[string]any{"ok": true}, nil

	case "kick_client":
		var p struct {
			ClientID string `json:"clientId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.KickClient(p.ClientID)
		return map[string]any{"ok": true}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 MQTT 服务端指令: %s", "Unknown MQTT server command: %s"), method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(cfgRaw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(cfgRaw) > 0 {
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 MQTT 客户端配置失败: %w", "Failed to parse MQTT client config: %w"), err)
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
			"config":   ci.client.GetConfig(),
			"status":   ci.client.Status(),
			"subs":     ci.client.ListSubs(),
			"messages": ci.client.ListMessages(),
			"polls":    ci.client.ListPolls(),
		}, nil

	case "reconnect":
		return map[string]any{"ok": ci.client.Reconnect() == nil}, nil

	case "publish":
		var p struct {
			Topic         string `json:"topic"`
			Payload       string `json:"payload"`
			QoS           int    `json:"qos"`
			Retain        bool   `json:"retain"`
			ContentType   string `json:"contentType"`
			ResponseTopic string `json:"responseTopic"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Publish(p.Topic, []byte(p.Payload), byte(p.QoS), p.Retain, p.ContentType, p.ResponseTopic)

	case "subscribe":
		var p struct {
			Filter            string `json:"filter"`
			QoS               int    `json:"qos"`
			NoLocal           bool   `json:"noLocal"`
			RetainAsPublished bool   `json:"retainAsPublished"`
			RetainHandling    int    `json:"retainHandling"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Subscribe(p.Filter, byte(p.QoS), p.NoLocal, p.RetainAsPublished, byte(p.RetainHandling))

	case "unsubscribe":
		var p struct {
			Filter string `json:"filter"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Unsubscribe(p.Filter)

	case "ping":
		return map[string]any{"ok": true}, ci.client.SendPing()

	case "disconnect_with_will":
		return map[string]any{"ok": true}, ci.client.DisconnectWithWill()

	case "clear_messages":
		ci.client.ClearMessages()
		return map[string]any{"ok": true}, nil

	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 MQTT 客户端指令: %s", "Unknown MQTT client command: %s"), method)
	}
}
