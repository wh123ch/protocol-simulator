package syslog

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
		Name:        "Syslog",
		Description: "系统日志协议（RFC 5424/3164/6587/5425，单向无 ACK，支持 UDP/TCP 1514 与 TLS 6514、Octet-Counting / Non-Transparent 逐帧切换、STRUCTURED-DATA 转义、UTF-8 BOM、异常注入）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 5424/3164/6587/5425",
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
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				cdir := filepath.Join(dir, DefaultCertsDirName)
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				cfg := s.GetConfig()
				cfg.CertsDir = cdir
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					if werr := core.WriteJSONFileAtomic(p, cfg); werr != nil {
						s.logSys("ERROR", core.Tr("创建默认配置失败: ", "Failed to create default config: ")+werr.Error(), true)
					}
					s.ApplyConfig(cfg)
				} else if err == nil {
					var loaded ServerConfig
					if rerr := core.ReadJSONFile(p, &loaded); rerr != nil {
						s.logSys("ERROR", core.Tr("读取配置文件失败: ", "Failed to read config file: ")+rerr.Error(), true)
					} else {
						if loaded.CertsDir == "" {
							loaded.CertsDir = cdir
						}
						s.ApplyConfig(loaded)
					}
				}
				s.EnsureCertInfo()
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
		_ = core.WriteJSONFileAtomic(target, si.server.GetConfig())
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
			def.CertsDir = filepath.Join(filepath.Dir(defPath), DefaultCertsDirName)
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
		si.persistCurrent()
		return si.snapshot(), nil

	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil

	case "clear_logs":
		si.server.ClearLogs()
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

	case "regenerate_cert":
		_, err := si.server.RegenerateCert()
		return si.snapshot(), err

	default:
		return nil, fmt.Errorf(core.Tr("未知 Syslog 服务端指令: %s", "Unknown Syslog server command: %s"), method)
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
		err := ci.client.Reconnect()
		m := ci.client.SnapshotMap()
		m["ok"] = err == nil
		return m, err

	case "send_message":
		var msg SyslogMessage
		if err := json.Unmarshal(params, &msg); err != nil {
			return nil, err
		}
		res, err := ci.client.SendMessage(msg)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err

	case "send_batch":
		var p struct {
			Messages    []SyslogMessage `json:"messages"`
			RepeatCount int             `json:"repeatCount"`
			IntervalMs  int             `json:"intervalMs"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		res, err := ci.client.SendBatch(p.Messages, p.RepeatCount, p.IntervalMs)
		m := ci.client.SnapshotMap()
		m["results"] = res
		return m, err

	case "send_raw":
		var p struct {
			RawText      string `json:"rawText"`
			UseFraming   bool   `json:"useFraming"`
			Framing      string `json:"framing"`
			SplitBytes   int    `json:"splitBytes"`
			SplitDelayMs int    `json:"splitDelayMs"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		res, err := ci.client.SendRaw(p.RawText, p.UseFraming, p.Framing, p.SplitBytes, p.SplitDelayMs)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err

	case "send_preset":
		var p struct {
			Preset string `json:"preset"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		res, err := ci.client.SendPreset(p.Preset)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err

	case "start_periodic":
		var pcfg PeriodicConfig
		if err := json.Unmarshal(params, &pcfg); err != nil {
			return nil, err
		}
		err := ci.client.StartPeriodic(pcfg)
		return ci.client.SnapshotMap(), err

	case "stop_periodic":
		err := ci.client.StopPeriodic()
		return ci.client.SnapshotMap(), err

	case "clear_queue":
		ci.client.ClearQueue()
		return ci.client.SnapshotMap(), nil

	case "reset_stats":
		ci.client.ResetStats()
		return ci.client.SnapshotMap(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 Syslog 客户端指令: %s", "Unknown Syslog client command: %s"), method)
	}
}
