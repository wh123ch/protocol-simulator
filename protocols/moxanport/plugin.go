package moxanport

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
		Name:        ProtocolName,
		Description: "Moxa NPort RealCOM 双通道协议（Data TCP 950 / ASPP Cmd TCP 966、虚拟串口回环或真实串口桥接、DTR/RTS 与 MSR NOTIFY、ALIVE 心跳）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     ProtocolVer,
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
	switch role {
	case core.RoleServer:
		s := NewServer(host)
		si := &serverInstance{host: host, server: s}
		if host != nil && host.ConfigDir() != "" {
			p := filepath.Join(host.ConfigDir(), ServerConfigFileName)
			si.defPath = p
			si.cfgPath = p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				if werr := core.WriteJSONFileAtomic(p, s.GetConfig()); werr != nil {
					s.logSys("ERROR", p, core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
				}
			} else if err == nil {
				var loaded ServerConfig
				if rerr := core.ReadJSONFile(p, &loaded); rerr != nil {
					s.logSys("ERROR", p, core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
				} else {
					s.ApplyConfig(loaded)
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

func hasJSONKey(raw json.RawMessage, key string) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return false
	}
	_, ok := m[key]
	return ok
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
			return fmt.Errorf(core.Tr("解析服务端配置失败: %w", "Failed to parse server config: %w"), err)
		}
		// When callers (e.g., generic port-override tests) specify a non-default data port
		// without specifying cmdPort, auto-derive cmdPort as port+16 instead of sticking to 966.
		if !hasJSONKey(raw, "cmdPort") && hasJSONKey(raw, "port") && cfg.Port != DefaultPort {
			cfg.CmdPort = 0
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

	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.cfgMu.RLock()
		target := si.cfgPath
		si.cfgMu.RUnlock()
		if target != "" {
			if err := core.WriteJSONFileAtomic(target, si.server.GetConfig()); err != nil {
				return nil, err
			}
		}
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

	case "save_config_file":
		var p struct {
			Path   string       `json:"path"`
			Config ServerConfig `json:"config"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(p.Config)
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		if target != "" {
			if err := core.WriteJSONFileAtomic(target, si.server.GetConfig()); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = target
			si.cfgMu.Unlock()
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
		var loaded ServerConfig
		if err := core.ReadJSONFile(target, &loaded); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(loaded)
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		return si.snapshot(), nil

	case "reset_config_path":
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		if defPath == "" {
			return nil, errors.New(core.Tr("未设置默认配置文件路径", "Default config file path is not set"))
		}
		defCfg := DefaultServerConfig()
		if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
			if err := core.WriteJSONFileAtomic(defPath, defCfg); err != nil {
				return nil, err
			}
		}
		var loaded ServerConfig
		if err := core.ReadJSONFile(defPath, &loaded); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(loaded)
		si.cfgMu.Lock()
		si.cfgPath = defPath
		si.cfgMu.Unlock()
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

	case "set_line_status":
		var m ModemLines
		if err := json.Unmarshal(params, &m); err != nil {
			return nil, err
		}
		sent := si.server.SetLineStatus(m)
		snap := si.snapshot()
		snap["notified"] = sent
		return snap, nil

	case "push_notify":
		var p struct {
			EventMask byte `json:"eventMask"`
			LSR       byte `json:"lsr"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		sent := si.server.PushNotify(p.EventMask, p.LSR)
		snap := si.snapshot()
		snap["notified"] = sent
		return snap, nil

	case "send_polling":
		sent := si.server.SendPolling()
		snap := si.snapshot()
		snap["sent"] = sent
		return snap, nil

	case "send_data":
		var p struct {
			Data       string `json:"data"`
			Format     string `json:"format"`
			AppendCRLF bool   `json:"appendCRLF"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		var raw []byte
		if p.Format == "hex" {
			b, err := core.ParseHexString(p.Data)
			if err != nil {
				return nil, err
			}
			raw = b
		} else {
			s := p.Data
			if p.AppendCRLF {
				s += "\r\n"
			}
			raw = []byte(s)
		}
		sent, err := si.server.SendData(raw)
		if err != nil {
			return nil, err
		}
		snap := si.snapshot()
		snap["sent"] = sent
		return snap, nil

	case "list_serial_ports":
		ports, err := core.ListSerialPorts()
		if err != nil {
			return nil, err
		}
		return map[string]any{"ports": ports}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Moxa NPort 服务端指令: %s", "Unknown Moxa NPort server command: %s"), method)
	}
}

type clientInstance struct {
	client *Client
}

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析客户端配置失败: %w", "Failed to parse client config: %w"), err)
		}
		if !hasJSONKey(raw, "cmdPort") && hasJSONKey(raw, "port") && cfg.Port != DefaultPort {
			cfg.CmdPort = 0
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

	case "port_init":
		var line LineParams
		if err := json.Unmarshal(params, &line); err != nil {
			return nil, err
		}
		if err := ci.client.PortInit(line); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "set_baud":
		var p struct {
			BaudRate uint32 `json:"baudRate"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SetBaud(p.BaudRate); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "set_linectrl":
		var p struct {
			DTR bool `json:"dtr"`
			RTS bool `json:"rts"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SetLineCtrl(p.DTR, p.RTS); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "set_flowctrl":
		var p struct {
			HWCTS bool `json:"hwCts"`
			HWDSR bool `json:"hwDsr"`
			IXON  bool `json:"ixon"`
			IXOFF bool `json:"ixoff"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SetFlowCtrl(p.HWCTS, p.HWDSR, p.IXON, p.IXOFF); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "send_break":
		var p struct {
			DurationMs int `json:"durationMs"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if err := ci.client.SendBreak(p.DurationMs); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "flush":
		var p struct {
			Mode byte `json:"mode"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if err := ci.client.Flush(p.Mode); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "query_lstatus":
		m, err := ci.client.QueryLStatus()
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = m
		return snap, nil

	case "query_oqueue":
		v, err := ci.client.QueryOQueue()
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = v
		return snap, nil

	case "query_iqueue":
		v, err := ci.client.QueryIQueue()
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = v
		return snap, nil

	case "wait_oqueue":
		var p struct {
			TimeoutMs uint32 `json:"timeoutMs"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		v, err := ci.client.WaitOQueue(p.TimeoutMs)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["result"] = v
		return snap, nil

	case "set_notify":
		var p struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SetNotify(p.Enabled); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "set_xon_xoff":
		var p struct {
			Xon bool `json:"xon"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.client.SetXonXoff(p.Xon); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "send_polling":
		resp, err := ci.client.SendPolling()
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["replyHex"] = core.FormatHexBytes(resp.Raw)
		return snap, nil

	case "send_alive":
		if err := ci.client.SendAlive(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "send_data":
		var p struct {
			Data       string `json:"data"`
			Format     string `json:"format"`
			AppendCRLF bool   `json:"appendCRLF"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		sent, err := ci.client.SendData(p.Data, p.Format, p.AppendCRLF)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["sent"] = sent
		return snap, nil

	case "send_raw_cmd":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		resp, err := ci.client.SendRawCmd(p.Hex)
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["replyHex"] = core.FormatHexBytes(resp.Raw)
		return snap, nil

	case "clear_data_log":
		ci.client.ClearDataLog()
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Moxa NPort 客户端指令: %s", "Unknown Moxa NPort client command: %s"), method)
	}
}
