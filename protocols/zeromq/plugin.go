package zeromq

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"protosim/core"
)

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "ZeroMQ (ZMTP 3.0)",
		Description: "ZeroMQ 消息传输协议（TCP 5555，ZMTP 3.0 / NULL 明文，64B Greeting、READY 元数据校验、短/长帧与 MORE 多帧、REQ/REP、PUB/SUB 前缀过滤、PUSH/PULL、PAIR、可选 PING/PONG）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "ZMTP 3.0",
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
		srv := NewServer(host)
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
					if werr := si.persistConfig(); werr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("写入默认 ZeroMQ 配置失败 (%s): %v", "Failed to write default ZeroMQ config (%s): %v"), defPath, werr), "", true)
					} else {
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), "", false)
					}
				} else if err == nil {
					fc, lerr := loadServerFileConfig(defPath)
					if lerr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("加载 ZeroMQ 配置失败，使用默认配置 (%s): %v", "Failed to load ZeroMQ config, keeping defaults (%s): %v"), defPath, lerr), "", true)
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
			return fmt.Errorf(core.Tr("解析 ZeroMQ 服务端配置失败: %w", "Failed to parse ZeroMQ server config: %w"), err)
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
		if defPath != "" {
			if err := saveServerFileConfig(defPath, ServerFileConfig{Version: 1, Server: si.server.GetConfig()}); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.logSys("CONFIG", core.Tr("已恢复默认 ZeroMQ 配置", "Restored default ZeroMQ config"), "", false)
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

	case "publish":
		var p struct {
			Topic       string   `json:"topic"`
			Payload     string   `json:"payload"`
			ExtraFrames []string `json:"extraFrames"`
			IsHex       bool     `json:"isHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		delivered, err := si.server.Publish(p.Topic, p.Payload, p.ExtraFrames, p.IsHex)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["delivered"] = delivered
		return snap, nil

	case "send_pair":
		var p struct {
			ConnID string   `json:"connId"`
			Frames []string `json:"frames"`
			IsHex  bool     `json:"isHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rawFrames := make([][]byte, 0, len(p.Frames))
		for _, f := range p.Frames {
			b, err := ParseHexOrText(f, p.IsHex)
			if err != nil {
				return nil, err
			}
			rawFrames = append(rawFrames, b)
		}
		sent, err := si.server.SendPair(p.ConnID, rawFrames)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["sent"] = sent
		return snap, nil

	case "send_ping":
		var p struct {
			ConnID  string `json:"connId"`
			TTL     uint16 `json:"ttl"`
			Context string `json:"context"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		sent, err := si.server.SendPing(p.ConnID, p.TTL, []byte(p.Context))
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["sent"] = sent
		return snap, nil

	case "clear_messages":
		si.server.ClearMessages()
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 ZeroMQ 服务端指令: %s", "Unknown ZeroMQ server command: %s"), method)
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
			return fmt.Errorf(core.Tr("解析 ZeroMQ 客户端配置失败: %w", "Failed to parse ZeroMQ client config: %w"), err)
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

	case "send":
		var p struct {
			Payload   string `json:"payload"`
			IsHex     bool   `json:"isHex"`
			WaitReply *bool  `json:"waitReply,omitempty"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		b, err := ParseHexOrText(p.Payload, p.IsHex)
		if err != nil {
			return nil, err
		}
		wait := true
		if p.WaitReply != nil {
			wait = *p.WaitReply
		}
		reply, err := ci.client.SendMultipart([][]byte{b}, wait)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["reply"] = reply
		return snap, nil

	case "send_multipart":
		var p struct {
			Parts []struct {
				Data  string `json:"data"`
				IsHex bool   `json:"isHex"`
			} `json:"parts"`
			Frames    []string `json:"frames,omitempty"`
			WaitReply *bool    `json:"waitReply,omitempty"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		var rawFrames [][]byte
		if len(p.Parts) > 0 {
			rawFrames = make([][]byte, 0, len(p.Parts))
			for _, pt := range p.Parts {
				b, err := ParseHexOrText(pt.Data, pt.IsHex)
				if err != nil {
					return nil, err
				}
				rawFrames = append(rawFrames, b)
			}
		} else {
			for _, s := range p.Frames {
				rawFrames = append(rawFrames, []byte(s))
			}
		}
		wait := true
		if p.WaitReply != nil {
			wait = *p.WaitReply
		}
		reply, err := ci.client.SendMultipart(rawFrames, wait)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["reply"] = reply
		return snap, nil

	case "subscribe":
		var p struct {
			Prefix string `json:"prefix"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if err := ci.client.Subscribe(p.Prefix); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "unsubscribe":
		var p struct {
			Prefix string `json:"prefix"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if err := ci.client.Unsubscribe(p.Prefix); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "ping":
		var p struct {
			TTL     uint16 `json:"ttl"`
			Context string `json:"context"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		echo, err := ci.client.Ping(p.TTL, []byte(p.Context))
		if err != nil {
			return nil, err
		}
		text, isBin, hx := FormatPayloadForUI(echo)
		snap := ci.client.SnapshotMap()
		snap["pong"] = map[string]any{"text": text, "isBinary": isBin, "hex": hx}
		return snap, nil

	case "send_hex":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SendRawHex(p.Hex); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "clear_messages":
		ci.client.ClearMessages()
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 ZeroMQ 客户端指令: %s", "Unknown ZeroMQ client command: %s"), method)
	}
}
