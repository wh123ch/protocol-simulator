package c37118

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
		Name:        "IEEE C37.118",
		Description: "IEEE C37.118.2-2011 同步相量协议 (PMU/PDC)：TCP 4712 / UDP 4713 双模、CRC-16-CCITT、CFG-1/CFG-2/CFG-3/HDR/CMD、实时正弦相量推流与故障注入",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEEE C37.118.2-2011",
		DefaultPort: DefaultTCPPort,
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
		return json.MarshalIndent(DefaultServerFileConfig(), "", "  ")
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
					fc := DefaultServerFileConfig()
					if werr := core.WriteJSONFileAtomic(p, fc); werr != nil {
						s.logSys("ERROR", core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
					}
					s.ApplyConfig(fc.Server)
				} else if err == nil {
					var fc ServerFileConfig
					if rerr := core.ReadJSONFile(p, &fc); rerr != nil {
						s.logSys("ERROR", core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
					} else {
						s.ApplyConfig(fc.Server)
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

func (si *serverInstance) persistCurrent() {
	si.cfgMu.RLock()
	target := si.cfgPath
	si.cfgMu.RUnlock()
	if target != "" {
		_ = core.WriteJSONFileAtomic(target, ServerFileConfig{
			Version: 1,
			Server:  si.server.GetConfig(),
		})
	}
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
		fc := ServerFileConfig{Version: 1, Server: p.Config}
		target := p.Path
		if target == "" {
			si.cfgMu.RLock()
			target = si.cfgPath
			si.cfgMu.RUnlock()
		}
		if target != "" {
			if err := core.WriteJSONFileAtomic(target, fc); err != nil {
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
		var fc ServerFileConfig
		if err := core.ReadJSONFile(target, &fc); err != nil {
			return nil, err
		}
		fc.Server.normalize()
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		si.server.ApplyConfig(fc.Server)
		return si.snapshot(), nil

	case "reset_config_path":
		fc := DefaultServerFileConfig()
		si.cfgMu.RLock()
		defPath := si.defPath
		si.cfgMu.RUnlock()
		if defPath != "" {
			if err := core.WriteJSONFileAtomic(defPath, fc); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.ApplyConfig(fc.Server)
		return si.snapshot(), nil

	case "add_second_pmu":
		cfg := si.server.GetConfig()
		if len(cfg.PMUs) < 2 {
			cfg.PMUs = append(cfg.PMUs, DefaultSecondPMU())
			si.server.ApplyConfig(cfg)
			si.persistCurrent()
		}
		return si.snapshot(), nil

	case "remove_second_pmu":
		cfg := si.server.GetConfig()
		if len(cfg.PMUs) > 1 {
			cfg.PMUs = cfg.PMUs[:1]
			si.server.ApplyConfig(cfg)
			si.persistCurrent()
		}
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		si.persistCurrent()
		return si.snapshot(), nil

	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil

	case "disconnect_conn":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		_ = si.server.DisconnectConn(p.ID)
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 IEEE C37.118 服务端指令: %s", "Unknown IEEE C37.118 server command: %s"), method)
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

	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, err
		}
		return map[string]any{"ok": true}, nil

	case "start_data":
		err := ci.client.StartData()
		return ci.client.SnapshotMap(), err

	case "stop_data":
		err := ci.client.StopData()
		return ci.client.SnapshotMap(), err

	case "get_hdr":
		_, err := ci.client.RequestHDR()
		return ci.client.SnapshotMap(), err

	case "get_cfg1":
		_, err := ci.client.RequestCFG1()
		return ci.client.SnapshotMap(), err

	case "get_cfg2":
		_, err := ci.client.RequestCFG2()
		return ci.client.SnapshotMap(), err

	case "get_cfg3":
		_, err := ci.client.RequestCFG3()
		return ci.client.SnapshotMap(), err

	case "send_cmd":
		var p struct {
			Cmd    uint16 `json:"cmd"`
			ExtHex string `json:"extHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		var ext []byte
		if p.ExtHex != "" {
			b, err := core.ParseHexString(p.ExtHex)
			if err != nil {
				return nil, err
			}
			ext = b
		}
		err := ci.client.SendCommand(p.Cmd, ext)
		return ci.client.SnapshotMap(), err

	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendRawHex(p.Hex)
		return ci.client.SnapshotMap(), err

	case "clear_data":
		ci.client.ClearData()
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 IEEE C37.118 客户端指令: %s", "Unknown IEEE C37.118 client command: %s"), method)
	}
}
