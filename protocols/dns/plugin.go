package dns

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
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
		Name:        "DNS",
		Description: "域名系统（UDP/TCP 53 + 可选 DoT TLS 853，RFC 1035/3596/6891/7858：权威区域管理、A/AAAA/CNAME/NS/SOA/PTR/MX/TXT/SRV、通配符、压缩指针与环路防护、EDNS0 OPT、TC 截断与 TCP 回退）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 1035/3596/6891/7858",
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
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath, si.cfgPath = p, p
				cfg := s.GetConfig()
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
						s.ApplyConfig(loaded)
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
		if len(p.Config.Zones) == 0 && len(p.Config.Records) == 0 {
			p.Config.Zones, p.Config.Records = si.server.store.Export()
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
		si.persistCurrent()
		return si.snapshot(), nil

	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil

	case "clear_queries":
		si.server.ClearQueries()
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

	case "upsert_zone":
		var z ZoneConfig
		if err := json.Unmarshal(params, &z); err != nil {
			return nil, err
		}
		if err := si.server.store.UpsertZone(z); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "delete_zone":
		var p struct {
			Origin string `json:"origin"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.store.DeleteZone(p.Origin); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "upsert_record":
		var rec DNSRecord
		if err := json.Unmarshal(params, &rec); err != nil {
			return nil, err
		}
		if _, err := si.server.store.UpsertRecord(rec); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "delete_record":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.store.DeleteRecord(p.ID); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "reset_zones":
		zones, recs := DefaultSeedZones()
		si.server.store.Load(zones, recs)
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 DNS 服务端指令: %s", "Unknown DNS server command: %s"), method)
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
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "query":
		var p QueryParams
		if len(params) > 0 && string(params) != "{}" {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		res, err := ci.client.Query(p)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err

	case "set_poll":
		var p struct {
			Enabled    bool `json:"enabled"`
			IntervalMs int  `json:"intervalMs"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		ci.client.SetPoll(p.Enabled, p.IntervalMs)
		return ci.client.SnapshotMap(), nil

	case "clear_history":
		ci.client.ClearHistory()
		return ci.client.SnapshotMap(), nil

	case "reverse_name":
		var p struct {
			IP string `json:"ip"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rawIP := strings.TrimSpace(p.IP)
		ip := net.ParseIP(rawIP)
		if ip == nil {
			return nil, fmt.Errorf(core.Tr("无效的 IP 地址: %s", "Invalid IP address: %s"), rawIP)
		}
		var rev string
		var err error
		if ip.To4() != nil && !strings.Contains(rawIP, ":") {
			rev, err = FormatReverseIPv4(rawIP)
		} else {
			rev, err = FormatReverseIPv6(rawIP)
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{"name": rev}, nil

	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), ci.client.SendRawHex(p.Hex)

	default:
		return nil, fmt.Errorf(core.Tr("未知 DNS 客户端指令: %s", "Unknown DNS client command: %s"), method)
	}
}
