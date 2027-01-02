package rdns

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
		Name:        "rDNS",
		Description: "反向域名解析（UDP/TCP 53，RFC 1035 §3.5 / 2317 / 3596：IPv4 in-addr.arpa 与 IPv6 ip6.arpa 半字节反转、无类 CIDR CNAME 委派、PTR/SOA/NS 反向区域、嵌入式正向表与 FCrDNS 一致性校验、批量 IP 段反查）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 1035/2317/3596",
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
		if len(p.Config.Zones) == 0 && len(p.Config.PTRRecords) == 0 && len(p.Config.Delegations) == 0 && len(p.Config.ForwardRecords) == 0 {
			p.Config.Zones, p.Config.PTRRecords, p.Config.Delegations, p.Config.ForwardRecords = si.server.store.Export()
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
		var z ReverseZone
		if err := json.Unmarshal(params, &z); err != nil {
			return nil, err
		}
		if _, err := si.server.store.UpsertZone(z, si.server.GetConfig().DefaultTTL); err != nil {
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

	case "upsert_ptr":
		var rec PTREntry
		if err := json.Unmarshal(params, &rec); err != nil {
			return nil, err
		}
		if _, err := si.server.store.UpsertPTR(rec, si.server.GetConfig().DefaultTTL); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "delete_ptr":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.store.DeletePTR(p.ID); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "upsert_delegation":
		var d DelegationEntry
		if err := json.Unmarshal(params, &d); err != nil {
			return nil, err
		}
		if _, err := si.server.store.UpsertDelegation(d, si.server.GetConfig().DefaultTTL); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "delete_delegation":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.store.DeleteDelegation(p.ID); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "upsert_forward":
		var f ForwardEntry
		if err := json.Unmarshal(params, &f); err != nil {
			return nil, err
		}
		if _, err := si.server.store.UpsertForward(f, si.server.GetConfig().DefaultTTL); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "delete_forward":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.store.DeleteForward(p.ID); err != nil {
			return nil, err
		}
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "reset_seed":
		zones, ptrs, dels, fwds := DefaultSeedData()
		si.server.store.Load(zones, ptrs, dels, fwds)
		si.persistCurrent()
		si.server.emitData(true)
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 rDNS 服务端指令: %s", "Unknown rDNS server command: %s"), method)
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

	case "lookup_ptr":
		var p struct {
			Input string `json:"input"`
			Type  string `json:"type"`
		}
		if len(params) > 0 && string(params) != "{}" {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		res, err := ci.client.LookupPTR(p.Input, p.Type)
		m := ci.client.SnapshotMap()
		m["result"] = res
		return m, err

	case "batch_scan":
		var p struct {
			Spec     string `json:"spec"`
			MaxCount int    `json:"maxCount"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		res, err := ci.client.BatchScan(p.Spec, p.MaxCount)
		m := ci.client.SnapshotMap()
		m["batch"] = res
		return m, err

	case "verify_fcrdns":
		var p struct {
			IP string `json:"ip"`
		}
		if len(params) > 0 && string(params) != "{}" {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		res, err := ci.client.VerifyFCrDNS(p.IP)
		m := ci.client.SnapshotMap()
		m["fcrdns"] = res
		return m, err

	case "convert_ip":
		var p struct {
			Value string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		raw := strings.TrimSpace(p.Value)
		if ip := net.ParseIP(raw); ip != nil {
			rev, fam, err := FormatReverseIP(raw)
			if err != nil {
				return nil, err
			}
			return map[string]any{"ip": raw, "reverseName": rev, "family": fam, "classless": false}, nil
		}
		parsed, fam, cls, ok := ParseReverseName(raw)
		if !ok {
			return nil, fmt.Errorf(core.Tr("无法识别 IP 或反向域名: %s", "Unrecognized IP or reverse domain: %s"), raw)
		}
		return map[string]any{"ip": parsed, "reverseName": raw, "family": fam, "classless": cls}, nil

	case "clear_history":
		ci.client.ClearHistory()
		return ci.client.SnapshotMap(), nil

	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), ci.client.SendRawHex(p.Hex)

	default:
		return nil, fmt.Errorf(core.Tr("未知 rDNS 客户端指令: %s", "Unknown rDNS client command: %s"), method)
	}
}
