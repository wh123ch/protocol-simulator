package diameter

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
		Name:        "Diameter",
		Description: "Diameter 认证授权计费协议（明文 TCP 3868，RFC 6733 / RFC 8506，CER/CEA、DWR/DWA、DPR/DPA、AAR/AAA、CCR/CCA 配额计费、STR/STA、ASR/ASA、密码脱敏）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 6733 / 8506",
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
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("写入默认 Diameter 配置失败 (%s): %v", "Failed to write default Diameter config (%s): %v"), defPath, werr), "", true)
					} else {
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), "", false)
					}
				} else if err == nil {
					fc, lerr := loadServerFileConfig(defPath)
					if lerr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("加载 Diameter 配置失败，使用默认配置 (%s): %v", "Failed to load Diameter config, keeping defaults (%s): %v"), defPath, lerr), "", true)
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
			return fmt.Errorf(core.Tr("解析 Diameter 服务端配置失败: %w", "Failed to parse Diameter server config: %w"), err)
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
		si.server.logSys("CONFIG", core.Tr("已恢复默认 Diameter 配置", "Restored default Diameter config"), "", false)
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

	case "upsert_user":
		var u UserConfig
		if err := json.Unmarshal(params, &u); err != nil {
			return nil, err
		}
		if err := si.server.UpsertUser(u); err != nil {
			return nil, err
		}
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "delete_user":
		var p struct {
			Username string `json:"username"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.DeleteUser(p.Username)
		_ = si.persistConfig()
		return si.snapshot(), nil

	case "topup_quota":
		var p struct {
			Username string `json:"username"`
			AddBytes uint64 `json:"addBytes"`
			AddSec   uint32 `json:"addSec"`
			Reset    bool   `json:"reset"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.TopUpQuota(p.Username, p.AddBytes, p.AddSec, p.Reset); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "send_dwr":
		var p struct {
			ConnID string `json:"connId"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		if err := si.server.SendServerDWR(p.ConnID); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "send_asr":
		var p struct {
			SessionID string `json:"sessionId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.SendASR(p.SessionID); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "clear_sessions":
		si.server.ClearSessions()
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Diameter 服务端指令: %s", "Unknown Diameter server command: %s"), method)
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
			return fmt.Errorf(core.Tr("解析 Diameter 客户端配置失败: %w", "Failed to parse Diameter client config: %w"), err)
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

	case "send_cer":
		rec, err := ci.client.SendCER()
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = rec
		return snap, nil

	case "send_dwr":
		rec, err := ci.client.SendDWR()
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = rec
		return snap, nil

	case "send_aar":
		var p struct {
			Username  string     `json:"username"`
			Password  string     `json:"password"`
			SessionID string     `json:"sessionId"`
			ExtraAVPs []AVPInput `json:"extraAvps"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rec, err := ci.client.SendAAR(p.Username, p.Password, p.SessionID, p.ExtraAVPs)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = rec
		return snap, nil

	case "send_ccr":
		var p struct {
			ReqType    uint32     `json:"reqType"`
			ReqNum     uint32     `json:"reqNum"`
			SessionID  string     `json:"sessionId"`
			Username   string     `json:"username"`
			SubID      string     `json:"subId"`
			ServiceCtx string     `json:"serviceCtx"`
			ReqOctets  uint64     `json:"reqOctets"`
			ReqSec     uint32     `json:"reqSec"`
			UsedOctets uint64     `json:"usedOctets"`
			UsedSec    uint32     `json:"usedSec"`
			TermCause  uint32     `json:"termCause"`
			ExtraAVPs  []AVPInput `json:"extraAvps"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rec, err := ci.client.SendCCR(p.ReqType, p.ReqNum, p.SessionID, p.Username, p.SubID, p.ServiceCtx, p.ReqOctets, p.ReqSec, p.UsedOctets, p.UsedSec, p.TermCause, p.ExtraAVPs)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = rec
		return snap, nil

	case "send_str":
		var p struct {
			SessionID string `json:"sessionId"`
			Username  string `json:"username"`
			TermCause uint32 `json:"termCause"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rec, err := ci.client.SendSTR(p.SessionID, p.Username, p.TermCause)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = rec
		return snap, nil

	case "send_dpr":
		var p struct {
			Cause uint32 `json:"cause"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		rec, err := ci.client.SendDPR(p.Cause)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = rec
		return snap, nil

	case "send_custom":
		var p struct {
			CommandCode uint32     `json:"commandCode"`
			AppID       uint32     `json:"appId"`
			Proxiable   bool       `json:"proxiable"`
			AVPs        []AVPInput `json:"avps"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rec, err := ci.client.SendCustom(p.CommandCode, p.AppID, p.Proxiable, p.AVPs)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = rec
		return snap, nil

	case "send_raw":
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

	case "clear_history":
		ci.client.ClearHistory()
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Diameter 客户端指令: %s", "Unknown Diameter client command: %s"), method)
	}
}
