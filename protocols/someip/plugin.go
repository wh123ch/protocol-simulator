package someip

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
		Name:        ProtocolName,
		Description: "AUTOSAR 车载以太网面向服务通信协议 / SOME/IP-SD 服务发现（TCP/UDP 30490、16B 大端报头、Find/Offer/Subscribe/Notification、RPC 与返回码）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     ProtocolVersionStr,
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
	return marshalServerFileConfig(ServerFileConfig{Version: 1, Server: DefaultServerConfig()})
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		srv := NewServer(host)
		si := &serverInstance{host: host, server: srv}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				defPath := filepath.Join(dir, ServerConfigFileName)
				si.defPath = defPath
				si.cfgPath = defPath
				if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
					if werr := si.persistConfig(); werr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("创建默认 SOME/IP 配置失败 (%s): %v", "Failed to create default SOME/IP config (%s): %v"), defPath, werr), true)
					} else {
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), false)
					}
				} else if err == nil {
					fc, lerr := loadServerFileConfig(defPath)
					if lerr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("读取 SOME/IP 配置失败，保留默认配置 (%s): %v", "Failed to read SOME/IP config, keeping defaults (%s): %v"), defPath, lerr), true)
					} else {
						srv.ApplyConfig(fc.Server)
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), defPath), false)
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

type serverInstance struct {
	host    core.Host
	server  *Server
	cfgMu   sync.RWMutex
	cfgPath string
	defPath string
}

func (si *serverInstance) persistConfig() error {
	si.cfgMu.RLock()
	p := si.cfgPath
	si.cfgMu.RUnlock()
	if p == "" {
		return nil
	}
	return saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: si.server.GetConfig()})
}

func (si *serverInstance) snapshot() map[string]any {
	m := si.server.SnapshotMap()
	si.cfgMu.RLock()
	m["configPath"] = si.cfgPath
	m["defaultConfigPath"] = si.defPath
	si.cfgMu.RUnlock()
	return m
}

func (si *serverInstance) Start(raw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 SOME/IP 服务端配置失败: %w", "Failed to parse SOME/IP server config: %w"), err)
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	_ = si.persistConfig()
	return nil
}

func (si *serverInstance) Stop() error { return si.server.Stop() }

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
			si.server.logSys("CONFIG", fmt.Sprintf(core.Tr("已保存配置文件: %s", "Saved config file: %s"), target), false)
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
		si.server.logSys("CONFIG", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), target), false)
		return si.snapshot(), nil

	case "reset_config_path":
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		def := DefaultServerConfig()
		si.server.ApplyConfig(def)
		if defPath != "" {
			if err := saveServerFileConfig(defPath, ServerFileConfig{Version: 1, Server: si.server.GetConfig()}); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.logSys("CONFIG", core.Tr("已恢复默认 SOME/IP 配置", "Restored default SOME/IP config"), false)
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

	case "update_state":
		var p struct {
			Speed      float32 `json:"speed"`
			RPM        uint16  `json:"rpm"`
			DriveMode  byte    `json:"driveMode"`
			Gear       byte    `json:"gear"`
			CabinTemp  float32 `json:"cabinTemp"`
			TargetTemp float32 `json:"targetTemp"`
			ACOn       bool    `json:"acOn"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.UpdateState(p.Speed, p.RPM, p.DriveMode, p.Gear, p.CabinTemp, p.TargetTemp, p.ACOn)
		return si.snapshot(), nil

	case "send_offer":
		var p struct {
			ServiceID any  `json:"serviceId"`
			Stop      bool `json:"stop"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		svcID := parseFlexibleUint16(p.ServiceID, 0)
		if err := si.server.SendOffer(svcID, p.Stop); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "push_event":
		var p struct {
			ServiceID    any    `json:"serviceId"`
			EventgroupID any    `json:"eventgroupId"`
			EventID      any    `json:"eventId"`
			PayloadHex   string `json:"payloadHex"`
			PayloadText  string `json:"payloadText"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		var payload []byte
		if strings.TrimSpace(p.PayloadHex) != "" {
			b, err := core.ParseHexString(p.PayloadHex)
			if err != nil {
				return nil, err
			}
			payload = b
		} else if p.PayloadText != "" {
			payload = []byte(p.PayloadText)
		}
		svcID := parseFlexibleUint16(p.ServiceID, 0x1234)
		egID := parseFlexibleUint16(p.EventgroupID, 0x0001)
		evID := parseFlexibleUint16(p.EventID, 0)
		sent, err := si.server.PushEvent(svcID, egID, evID, payload)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["pushedCount"] = sent
		return snap, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 SOME/IP 服务端指令: %s", "Unknown SOME/IP server command: %s"), method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 SOME/IP 客户端配置失败: %w", "Failed to parse SOME/IP client config: %w"), err)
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
		if err := ci.client.Reconnect(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "find_service":
		var p struct {
			ServiceID    any `json:"serviceId"`
			InstanceID   any `json:"instanceId"`
			MajorVersion any `json:"majorVersion"`
			MinorVersion any `json:"minorVersion"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		svcID := parseFlexibleUint16(p.ServiceID, SDAnyServiceID)
		instID := parseFlexibleUint16(p.InstanceID, SDAnyInstanceID)
		maj := byte(parseFlexibleUint16(p.MajorVersion, uint16(SDAnyMajorVer)))
		min := parseFlexibleUint32(p.MinorVersion, SDAnyMinorVer)
		if err := ci.client.FindService(svcID, instID, maj, min); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "subscribe_eventgroup":
		var p struct {
			ServiceID    any    `json:"serviceId"`
			InstanceID   any    `json:"instanceId"`
			EventgroupID any    `json:"eventgroupId"`
			MajorVersion any    `json:"majorVersion"`
			TTL          uint32 `json:"ttl"`
			UseTCP       *bool  `json:"useTcp"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ttl := p.TTL
		if ttl == 0 {
			ttl = 10
		}
		useTCP := ci.client.GetConfig().Transport == "tcp"
		if p.UseTCP != nil {
			useTCP = *p.UseTCP
		}
		err := ci.client.SubscribeEventgroup(
			parseFlexibleUint16(p.ServiceID, 0x1234),
			parseFlexibleUint16(p.InstanceID, 0x0001),
			parseFlexibleUint16(p.EventgroupID, 0x0001),
			byte(parseFlexibleUint16(p.MajorVersion, 1)),
			ttl,
			useTCP,
		)
		if err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "stop_subscribe":
		var p struct {
			ServiceID    any `json:"serviceId"`
			InstanceID   any `json:"instanceId"`
			EventgroupID any `json:"eventgroupId"`
			MajorVersion any `json:"majorVersion"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		useTCP := ci.client.GetConfig().Transport == "tcp"
		err := ci.client.SubscribeEventgroup(
			parseFlexibleUint16(p.ServiceID, 0x1234),
			parseFlexibleUint16(p.InstanceID, 0x0001),
			parseFlexibleUint16(p.EventgroupID, 0x0001),
			byte(parseFlexibleUint16(p.MajorVersion, 1)),
			0,
			useTCP,
		)
		if err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "send_request":
		var p struct {
			ServiceID        any     `json:"serviceId"`
			MethodID         any     `json:"methodId"`
			InterfaceVersion any     `json:"interfaceVersion"`
			MessageType      any     `json:"messageType"`
			PayloadFormat    string  `json:"payloadFormat"` // "hex" | "text" | "float32_be" | "uint8"
			PayloadHex       string  `json:"payloadHex"`
			PayloadText      string  `json:"payloadText"`
			PayloadFloat     float32 `json:"payloadFloat"`
			PayloadByte      byte    `json:"payloadByte"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		var payload []byte
		switch strings.ToLower(strings.TrimSpace(p.PayloadFormat)) {
		case "text":
			payload = []byte(p.PayloadText)
		case "float32_be":
			payload = EncodeFloat32BE(p.PayloadFloat)
		case "uint8":
			payload = []byte{p.PayloadByte}
		default:
			if strings.TrimSpace(p.PayloadHex) != "" {
				b, err := core.ParseHexString(p.PayloadHex)
				if err != nil {
					return nil, err
				}
				payload = b
			}
		}
		svcID := parseFlexibleUint16(p.ServiceID, 0x1234)
		methID := parseFlexibleUint16(p.MethodID, 0x0001)
		ifVer := byte(parseFlexibleUint16(p.InterfaceVersion, 1))
		msgType := byte(parseFlexibleUint16(p.MessageType, uint16(MsgTypeRequest)))
		res, err := ci.client.SendRequest(svcID, methID, ifVer, msgType, payload)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = res
		return snap, nil

	case "send_raw_hex":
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

	case "clear_notifications":
		ci.client.ClearNotifications()
		return ci.client.SnapshotMap(), nil

	case "clear_offers":
		ci.client.ClearOffers()
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 SOME/IP 客户端指令: %s", "Unknown SOME/IP client command: %s"), method)
	}
}

func parseFlexibleUint16(v any, fallback uint16) uint16 {
	if v == nil {
		return fallback
	}
	switch x := v.(type) {
	case float64:
		return uint16(x)
	case int:
		return uint16(x)
	case string:
		s := strings.TrimSpace(strings.ToLower(x))
		if s == "" {
			return fallback
		}
		if s == "any" || s == "*" {
			return 0xFFFF
		}
		if strings.HasPrefix(s, "0x") {
			if n, err := strconv.ParseUint(s[2:], 16, 16); err == nil {
				return uint16(n)
			}
			return fallback
		}
		if n, err := strconv.ParseUint(s, 10, 16); err == nil {
			return uint16(n)
		}
		if n, err := strconv.ParseUint(s, 16, 16); err == nil {
			return uint16(n)
		}
	}
	return fallback
}

func parseFlexibleUint32(v any, fallback uint32) uint32 {
	if v == nil {
		return fallback
	}
	switch x := v.(type) {
	case float64:
		return uint32(x)
	case int:
		return uint32(x)
	case string:
		s := strings.TrimSpace(strings.ToLower(x))
		if s == "" {
			return fallback
		}
		if s == "any" || s == "*" {
			return 0xFFFFFFFF
		}
		if strings.HasPrefix(s, "0x") {
			if n, err := strconv.ParseUint(s[2:], 16, 32); err == nil {
				return uint32(n)
			}
			return fallback
		}
		if n, err := strconv.ParseUint(s, 10, 32); err == nil {
			return uint32(n)
		}
	}
	return fallback
}
