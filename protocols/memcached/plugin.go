package memcached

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
		Name:        "Memcached",
		Description: "分布式内存键值缓存协议（TCP/UDP 11211，自动识别 ASCII 文本与 Binary 24B 二进制协议，含 8B UDP 头、CAS、TTL、Incr/Decr、Quiet 静默操作与 Stats）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "ASCII / Binary / UDP",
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
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("写入默认 Memcached 配置失败 (%s): %v", "Failed to write default Memcached config (%s): %v"), defPath, werr), "", true)
					} else {
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), "", false)
					}
				} else if err == nil {
					fc, lerr := loadServerFileConfig(defPath)
					if lerr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("加载 Memcached 配置失败，使用默认配置 (%s): %v", "Failed to load Memcached config, keeping defaults (%s): %v"), defPath, lerr), "", true)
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
			return fmt.Errorf(core.Tr("解析 Memcached 服务端配置失败: %w", "Failed to parse Memcached server config: %w"), err)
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
	store := si.server.Store()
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
		si.server.logSys("CONFIG", core.Tr("已恢复默认 Memcached 配置", "Restored default Memcached config"), "", false)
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

	case "list_entries":
		var p struct {
			Filter string `json:"filter"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return map[string]any{"entries": store.ListEntries(p.Filter), "stats": store.Stats()}, nil

	case "set_entry":
		var p struct {
			Key     string `json:"key"`
			Value   string `json:"value"`
			Flags   uint32 `json:"flags"`
			Exptime int64  `json:"exptime"`
			IsHex   bool   `json:"isHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ValidateASCIIKey(p.Key); err != nil {
			return nil, err
		}
		var val []byte
		if p.IsHex {
			b, err := core.ParseHexString(p.Value)
			if err != nil {
				return nil, err
			}
			val = b
		} else {
			val = []byte(p.Value)
		}
		_, st := store.Set(p.Key, val, p.Flags, p.Exptime, 0)
		if st != StatusSuccess {
			return nil, errors.New(StatusName(st))
		}
		return si.snapshot(), nil

	case "delete_entry":
		var p struct {
			Key string `json:"key"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		store.Delete(p.Key, 0)
		return si.snapshot(), nil

	case "flush_all":
		var p struct {
			Delay int64 `json:"delay"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		store.FlushAll(p.Delay)
		si.server.logSys("FLUSH", core.Tr("服务端控制台执行 flush_all", "Server UI executed flush_all"), "", false)
		return si.snapshot(), nil

	case "seed_demo":
		store.SeedDemo()
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Memcached 服务端指令: %s", "Unknown Memcached server command: %s"), method)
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
			return fmt.Errorf(core.Tr("解析 Memcached 客户端配置失败: %w", "Failed to parse Memcached client config: %w"), err)
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error {
	return ci.client.Stop()
}

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	wrap := func(res OpResult, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		return map[string]any{"result": res, "status": ci.client.Status()}, nil
	}

	switch method {
	case "get_snapshot":
		return ci.client.SnapshotMap(), nil

	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), nil

	case "get", "gets":
		var p struct {
			Key     string   `json:"key"`
			Keys    []string `json:"keys"`
			WithCAS bool     `json:"withCas"`
			UseGetK bool     `json:"useGetK"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		keys := p.Keys
		if len(keys) == 0 && p.Key != "" {
			keys = []string{p.Key}
		}
		return wrap(ci.client.Get(keys, method == "gets" || p.WithCAS, p.UseGetK))

	case "getk":
		var p struct {
			Key string `json:"key"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return wrap(ci.client.Get([]string{p.Key}, false, true))

	case "set", "add", "replace", "append", "prepend", "cas":
		var p struct {
			Key     string `json:"key"`
			Value   string `json:"value"`
			Flags   uint32 `json:"flags"`
			Exptime int64  `json:"exptime"`
			CAS     uint64 `json:"cas"`
			NoReply bool   `json:"noreply"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return wrap(ci.client.StoreOp(method, p.Key, p.Value, p.Flags, p.Exptime, p.CAS, p.NoReply))

	case "delete":
		var p struct {
			Key     string `json:"key"`
			CAS     uint64 `json:"cas"`
			NoReply bool   `json:"noreply"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return wrap(ci.client.Delete(p.Key, p.CAS, p.NoReply))

	case "incr", "decr":
		var p struct {
			Key     string  `json:"key"`
			Delta   *uint64 `json:"delta"`
			Initial uint64  `json:"initial"`
			Exptime *uint32 `json:"exptime"`
			NoReply bool    `json:"noreply"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		delta := uint64(1)
		if p.Delta != nil {
			delta = *p.Delta
		}
		exp := BinIncrNoCreateExp
		if p.Exptime != nil {
			exp = *p.Exptime
		}
		return wrap(ci.client.IncrDecr(method == "incr", p.Key, delta, p.Initial, exp, p.NoReply))

	case "touch":
		var p struct {
			Key     string `json:"key"`
			Exptime int64  `json:"exptime"`
			NoReply bool   `json:"noreply"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return wrap(ci.client.Touch(p.Key, p.Exptime, p.NoReply))

	case "gat", "gats":
		var p struct {
			Key     string   `json:"key"`
			Keys    []string `json:"keys"`
			Exptime int64    `json:"exptime"`
			WithCAS bool     `json:"withCas"`
			UseGetK bool     `json:"useGetK"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		keys := p.Keys
		if len(keys) == 0 && p.Key != "" {
			keys = []string{p.Key}
		}
		return wrap(ci.client.GAT(keys, p.Exptime, method == "gats" || p.WithCAS, p.UseGetK))

	case "stats":
		var p struct {
			Section string `json:"section"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return wrap(ci.client.Stats(p.Section))

	case "flush_all":
		var p struct {
			Delay   int64 `json:"delay"`
			NoReply bool  `json:"noreply"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return wrap(ci.client.FlushAll(p.Delay, p.NoReply))

	case "version":
		return wrap(ci.client.Version())

	case "noop":
		return wrap(ci.client.Noop())

	case "quit":
		return wrap(ci.client.Quit())

	case "send_raw_ascii":
		var p struct {
			Cmd         string `json:"cmd"`
			Payload     string `json:"payload"`
			ExpectReply *bool  `json:"expectReply"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		expect := true
		if p.ExpectReply != nil {
			expect = *p.ExpectReply
		}
		return wrap(ci.client.SendRawASCII(p.Cmd, p.Payload, expect))

	case "send_raw_hex":
		var p struct {
			Hex         string `json:"hex"`
			ExpectReply *bool  `json:"expectReply"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		expect := true
		if p.ExpectReply != nil {
			expect = *p.ExpectReply
		}
		return wrap(ci.client.SendRawHex(p.Hex, expect))

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Memcached 客户端指令: %s", "Unknown Memcached client command: %s"), method)
	}
}
