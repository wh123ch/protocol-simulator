package vda5050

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
		Name:        "VDA 5050",
		Description: "AGV/AMR 车队调度管理协议 (v2.0.0/v2.1.0, JSON over MQTT 3.1.1, TCP 1883, LWT 遗嘱 CONNECTIONBROKEN、order/instantActions/state/visualization/factsheet/connection)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "2.0.0 / 2.1.0",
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
		si := &serverInstance{host: host, server: srv}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				defPath := filepath.Join(dir, ServerConfigFileName)
				si.defPath = defPath
				si.cfgPath = defPath
				if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
					if werr := si.persistConfig(); werr != nil {
						srv.logSys("ERROR", "", fmt.Sprintf(core.Tr("写入默认 VDA 5050 配置失败 (%s): %v", "Failed to write default VDA 5050 config (%s): %v"), defPath, werr), true)
					} else {
						srv.logSys("CONFIG", "", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), false)
					}
				} else if err == nil {
					if fc, lerr := loadServerFileConfig(defPath); lerr != nil {
						srv.logSys("ERROR", "", fmt.Sprintf(core.Tr("加载 VDA 5050 配置失败，使用默认配置 (%s): %v", "Failed to load VDA 5050 config, keeping defaults (%s): %v"), defPath, lerr), true)
					} else {
						srv.ApplyConfig(fc.Server)
						srv.logSys("CONFIG", "", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), defPath), false)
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
			return fmt.Errorf(core.Tr("解析 VDA 5050 服务端配置失败: %w", "Failed to parse VDA 5050 server config: %w"), err)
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
			si.server.logSys("CONFIG", "", fmt.Sprintf(core.Tr("已保存配置文件: %s", "Saved config file: %s"), target), false)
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
		si.server.logSys("CONFIG", "", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), target), false)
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
		si.server.logSys("CONFIG", "", core.Tr("已恢复默认 VDA 5050 配置", "Restored default VDA 5050 config"), false)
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

	case "send_order":
		var req SendOrderReq
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		order, err := si.server.SendOrder(req)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["order"] = order
		return snap, nil

	case "send_instant_action":
		var req SendInstantActionReq
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		act, err := si.server.SendInstantAction(req)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["instantAction"] = act
		return snap, nil

	case "send_raw_publish":
		var p struct {
			Topic   string `json:"topic"`
			Payload string `json:"payload"`
			QoS     byte   `json:"qos"`
			Retain  bool   `json:"retain"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.SendRawPublish(p.Topic, p.Payload, p.QoS, p.Retain); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "remove_agv":
		var p struct {
			Key string `json:"key"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.RemoveAGV(p.Key)
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 VDA 5050 服务端指令: %s", "Unknown VDA 5050 server command: %s"), method)
	}
}

type clientInstance struct{ client *Client }

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 VDA 5050 客户端配置失败: %w", "Failed to parse VDA 5050 client config: %w"), err)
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
	case "publish_state":
		if err := ci.client.PublishStateNow(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "publish_factsheet":
		if err := ci.client.PublishFactsheetNow(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "publish_vis":
		if err := ci.client.PublishVisNow(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "trigger_error":
		var p struct {
			ErrorType        string `json:"errorType"`
			ErrorLevel       string `json:"errorLevel"`
			ErrorDescription string `json:"errorDescription"`
			ErrorHint        string `json:"errorHint"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if err := ci.client.TriggerError(p.ErrorType, p.ErrorLevel, p.ErrorDescription, p.ErrorHint); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "clear_errors":
		if err := ci.client.ClearErrors(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "set_vehicle_state":
		var p struct {
			BatteryCharge  *float64 `json:"batteryCharge"`
			Charging       *bool    `json:"charging"`
			OperatingMode  string   `json:"operatingMode"`
			EStop          string   `json:"eStop"`
			FieldViolation *bool    `json:"fieldViolation"`
			X              *float64 `json:"x"`
			Y              *float64 `json:"y"`
			Theta          *float64 `json:"theta"`
			MapID          string   `json:"mapId"`
			Paused         *bool    `json:"paused"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if err := ci.client.UpdateVehicleState(p.BatteryCharge, p.Charging, p.OperatingMode, p.EStop, p.FieldViolation, p.X, p.Y, p.Theta, p.MapID, p.Paused); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil
	case "simulate_unexpected_drop":
		err := ci.client.SimulateUnexpectedDrop()
		return ci.client.SnapshotMap(), err
	default:
		return nil, fmt.Errorf(core.Tr("未知 VDA 5050 客户端指令: %s", "Unknown VDA 5050 client command: %s"), method)
	}
}
