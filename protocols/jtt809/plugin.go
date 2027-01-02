package jtt809

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"protosim/core"
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        ProtocolName,
		Description: "道路运输车辆卫星定位系统平台数据交换协议 JT/T 809-2011/2019（0x5B..0x5D 转义/CRC-16-CCITT、LCG 流加密、上下级链路、动态位置/报警/查岗）",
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
	return marshalServerFileConfig(DefaultServerConfig())
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		s := NewServer(host)
		si := &serverInstance{host: host, server: s}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					if err := saveServerConfigFile(p, s.GetConfig()); err != nil {
						s.logSys("ERROR", core.Tr("写入默认配置失败: ", "Failed to write default config: ")+err.Error(), true)
					} else {
						s.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), p), false)
					}
				} else if err == nil {
					if cfg, err := loadServerConfigFile(p); err != nil {
						s.logSys("ERROR", core.Tr("读取配置文件失败: ", "Failed to load config file: ")+err.Error(), true)
					} else {
						s.ApplyConfig(cfg)
						s.logSys("CONFIG", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), p), false)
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
	mu      sync.Mutex
	host    core.Host
	server  *Server
	cfgPath string
	defPath string
}

func (si *serverInstance) snapshot() map[string]any {
	m := si.server.SnapshotMap()
	si.mu.Lock()
	m["configPath"] = si.cfgPath
	m["defaultConfigPath"] = si.defPath
	si.mu.Unlock()
	return m
}

func (si *serverInstance) persist() error {
	si.mu.Lock()
	cp := si.cfgPath
	si.mu.Unlock()
	if cp == "" {
		return nil
	}
	return saveServerConfigFile(cp, si.server.GetConfig())
}

func (si *serverInstance) Start(raw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 JT/T 809 服务端配置失败: %w", "Failed to parse JT/T 809 server config: %w"), err)
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	_ = si.persist()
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
		si.mu.Lock()
		target := si.cfgPath
		si.mu.Unlock()
		if strings.TrimSpace(p.Path) != "" {
			target = strings.TrimSpace(p.Path)
		}
		if target != "" {
			if err := saveServerConfigFile(target, si.server.GetConfig()); err != nil {
				return nil, err
			}
			si.mu.Lock()
			si.cfgPath = target
			si.mu.Unlock()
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
		si.mu.Lock()
		target := si.cfgPath
		si.mu.Unlock()
		if strings.TrimSpace(p.Path) != "" {
			target = strings.TrimSpace(p.Path)
		}
		cfg, err := loadServerConfigFile(target)
		if err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.mu.Lock()
		si.cfgPath = target
		si.mu.Unlock()
		return si.snapshot(), nil

	case "reset_config_path":
		si.mu.Lock()
		dp := si.defPath
		si.mu.Unlock()
		def := DefaultServerConfig()
		si.server.ApplyConfig(def)
		if dp != "" {
			if err := saveServerConfigFile(dp, def); err != nil {
				return nil, err
			}
			si.mu.Lock()
			si.cfgPath = dp
			si.mu.Unlock()
		}
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		_ = si.persist()
		return si.snapshot(), nil

	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil

	case "clear_records":
		si.server.ClearRecords()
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

	case "send_down_linktest":
		var p struct {
			ConnID string `json:"connId"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		if err := si.server.SendDownLinkTest(p.ConnID); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "send_post_query":
		var p struct {
			ConnID     string `json:"connId"`
			ObjectType byte   `json:"objectType"`
			ObjectID   string `json:"objectId"`
			AnswerTime byte   `json:"answerTime"`
			InfoID     uint32 `json:"infoId"`
			Content    string `json:"content"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rec, err := si.server.SendPostQuery(p.ConnID, p.ObjectType, p.ObjectID, p.AnswerTime, p.InfoID, p.Content)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["sent"] = rec
		return snap, nil

	case "send_platform_info":
		var p struct {
			ConnID     string `json:"connId"`
			ObjectType byte   `json:"objectType"`
			ObjectID   string `json:"objectId"`
			InfoID     uint32 `json:"infoId"`
			Content    string `json:"content"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rec, err := si.server.SendPlatformInfo(p.ConnID, p.ObjectType, p.ObjectID, p.InfoID, p.Content)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["sent"] = rec
		return snap, nil

	case "send_warn_urge":
		var p struct {
			ConnID        string `json:"connId"`
			Plate         string `json:"plate"`
			Color         byte   `json:"color"`
			WarnSrc       byte   `json:"warnSrc"`
			WarnType      uint16 `json:"warnType"`
			SupervisionID uint32 `json:"supervisionId"`
			Level         byte   `json:"level"`
			Supervisor    string `json:"supervisor"`
			Tel           string `json:"tel"`
			Email         string `json:"email"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rec, err := si.server.SendWarnUrge(p.ConnID, p.Plate, p.Color, p.WarnSrc, p.WarnType, p.SupervisionID, p.Level, p.Supervisor, p.Tel, p.Email)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["sent"] = rec
		return snap, nil

	case "send_warn_tips":
		var p struct {
			ConnID   string `json:"connId"`
			Plate    string `json:"plate"`
			Color    byte   `json:"color"`
			WarnSrc  byte   `json:"warnSrc"`
			WarnType uint16 `json:"warnType"`
			Content  string `json:"content"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rec, err := si.server.SendWarnTips(p.ConnID, p.Plate, p.Color, p.WarnSrc, p.WarnType, p.Content)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["sent"] = rec
		return snap, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 JT/T 809 服务端指令: %s", "Unknown JT/T 809 server command: %s"), method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 JT/T 809 客户端配置失败: %w", "Failed to parse JT/T 809 client config: %w"), err)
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
			return map[string]any{"ok": false, "error": err.Error()}, err
		}
		return map[string]any{"ok": true, "status": ci.client.Status()}, nil

	case "login":
		return ci.client.Login()

	case "logout":
		return ci.client.Logout()

	case "linktest":
		return ci.client.LinkTest()

	case "clear_inbox":
		ci.client.ClearInbox()
		return ci.client.SnapshotMap(), nil

	case "register_vehicle":
		var p struct {
			Plate      string `json:"plate"`
			Color      byte   `json:"color"`
			PlatformID string `json:"platformId"`
			ProducerID string `json:"producerId"`
			Model      string `json:"model"`
			IMEI       string `json:"imei"`
			TerminalID string `json:"terminalId"`
			SIM        string `json:"sim"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendVehicleRegister(p.Plate, p.Color, RegisterSub{
			PlatformID: p.PlatformID, ProducerID: p.ProducerID, Model: p.Model,
			IMEI: p.IMEI, TerminalID: p.TerminalID, SIM: p.SIM,
		})

	case "report_location":
		var p struct {
			Plate     string  `json:"plate"`
			Color     byte    `json:"color"`
			Lon       float64 `json:"lon"`
			Lat       float64 `json:"lat"`
			Speed1    uint16  `json:"speed1"`
			Speed2    uint16  `json:"speed2"`
			Mileage   uint32  `json:"mileage"`
			Direction uint16  `json:"direction"`
			Altitude  uint16  `json:"altitude"`
			State     uint32  `json:"state"`
			Alarm     uint32  `json:"alarm"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRealLocation(p.Plate, p.Color, LocationData{
			Lon: p.Lon, Lat: p.Lat, Speed1: p.Speed1, Speed2: p.Speed2,
			Mileage: p.Mileage, Direction: p.Direction, Altitude: p.Altitude,
			State: p.State, Alarm: p.Alarm,
		})

	case "report_history":
		var p struct {
			Plate     string  `json:"plate"`
			Color     byte    `json:"color"`
			Lon       float64 `json:"lon"`
			Lat       float64 `json:"lat"`
			Speed1    uint16  `json:"speed1"`
			Speed2    uint16  `json:"speed2"`
			Mileage   uint32  `json:"mileage"`
			Direction uint16  `json:"direction"`
			Altitude  uint16  `json:"altitude"`
			State     uint32  `json:"state"`
			Alarm     uint32  `json:"alarm"`
			Count     int     `json:"count"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendHistoryLocation(p.Plate, p.Color, LocationData{
			Lon: p.Lon, Lat: p.Lat, Speed1: p.Speed1, Speed2: p.Speed2,
			Mileage: p.Mileage, Direction: p.Direction, Altitude: p.Altitude,
			State: p.State, Alarm: p.Alarm,
		}, p.Count)

	case "exg_ack":
		var p struct {
			Plate   string `json:"plate"`
			Color   byte   `json:"color"`
			Startup bool   `json:"startup"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendExgControlAck(p.Plate, p.Color, p.Startup)

	case "report_warn":
		var p struct {
			Plate    string `json:"plate"`
			Color    byte   `json:"color"`
			WarnSrc  byte   `json:"warnSrc"`
			WarnType uint16 `json:"warnType"`
			InfoID   uint32 `json:"infoId"`
			Content  string `json:"content"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendWarnReport(p.Plate, p.Color, p.WarnSrc, p.WarnType, p.InfoID, p.Content)

	case "reply_post_query":
		var p struct {
			ObjectType byte   `json:"objectType"`
			ObjectID   string `json:"objectId"`
			InfoID     uint32 `json:"infoId"`
			Responder  string `json:"responder"`
			Tel        string `json:"tel"`
			Content    string `json:"content"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendPostQueryAck(p.ObjectType, p.ObjectID, p.InfoID, p.Responder, p.Tel, p.Content)

	case "reply_warn_urge":
		var p struct {
			Plate         string `json:"plate"`
			Color         byte   `json:"color"`
			SupervisionID uint32 `json:"supervisionId"`
			Result        byte   `json:"result"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendWarnUrgeAck(p.Plate, p.Color, p.SupervisionID, p.Result)

	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRawHex(p.Hex)

	default:
		return nil, fmt.Errorf(core.Tr("未知 JT/T 809 客户端指令: %s", "Unknown JT/T 809 client command: %s"), method)
	}
}
