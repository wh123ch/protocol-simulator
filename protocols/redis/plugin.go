package redis

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"protosim/core"
)

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "Redis",
		Description: "Redis 内存键值数据库协议（TCP 6379，RESP2/RESP3 全类型编解码、内联命令、HELLO 2/3、AUTH 脱敏、管道化、DB 0..15 与 TTL、String/Hash/List/Set/ZSet、Pub/Sub 实时推送）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RESP2 / RESP3",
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
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("写入默认 Redis 配置失败 (%s): %v", "Failed to write default Redis config (%s): %v"), defPath, werr), "", true)
					} else {
						srv.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defPath), "", false)
					}
				} else if err == nil {
					fc, lerr := loadServerFileConfig(defPath)
					if lerr != nil {
						srv.logSys("ERROR", fmt.Sprintf(core.Tr("加载 Redis 配置失败，使用默认配置 (%s): %v", "Failed to load Redis config, keeping defaults (%s): %v"), defPath, lerr), "", true)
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
			return fmt.Errorf(core.Tr("解析 Redis 服务端配置失败: %w", "Failed to parse Redis server config: %w"), err)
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
		si.server.ApplyConfig(DefaultServerConfig())
		if defPath != "" {
			if err := saveServerFileConfig(defPath, ServerFileConfig{Version: 1, Server: si.server.GetConfig()}); err != nil {
				return nil, err
			}
			si.cfgMu.Lock()
			si.cfgPath = defPath
			si.cfgMu.Unlock()
		}
		si.server.logSys("CONFIG", core.Tr("已恢复默认 Redis 配置", "Restored default Redis config"), "", false)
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

	case "list_keys":
		var p struct {
			DB      int    `json:"db"`
			Pattern string `json:"pattern"`
			Limit   int    `json:"limit"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		return map[string]any{
			"keys":     store.ListKeySummaries(p.DB, p.Pattern, p.Limit),
			"dbCounts": store.DBCounts(),
		}, nil

	case "get_key":
		var p struct {
			DB  int    `json:"db"`
			Key string `json:"key"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		det, ok := store.GetKeyDetail(p.DB, p.Key)
		if !ok {
			return map[string]any{"found": false}, nil
		}
		return map[string]any{"found": true, "detail": det}, nil

	case "set_key":
		var det KeyDetail
		if err := json.Unmarshal(params, &det); err != nil {
			return nil, err
		}
		if err := store.UpsertKey(det); err != nil {
			return nil, err
		}
		return map[string]any{
			"keys":     store.ListKeySummaries(det.DB, "*", 200),
			"dbCounts": store.DBCounts(),
		}, nil

	case "delete_key":
		var p struct {
			DB  int    `json:"db"`
			Key string `json:"key"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		n := store.Del(p.DB, []string{p.Key})
		return map[string]any{
			"deleted":  n,
			"keys":     store.ListKeySummaries(p.DB, "*", 200),
			"dbCounts": store.DBCounts(),
		}, nil

	case "set_ttl":
		var p struct {
			DB     int    `json:"db"`
			Key    string `json:"key"`
			TTLSec int64  `json:"ttlSec"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.TTLSec < 0 {
			store.Persist(p.DB, p.Key)
		} else {
			store.SetExpireDuration(p.DB, p.Key, time.Duration(p.TTLSec)*time.Second)
		}
		det, ok := store.GetKeyDetail(p.DB, p.Key)
		return map[string]any{"found": ok, "detail": det}, nil

	case "flush_db":
		var p struct {
			DB  int  `json:"db"`
			All bool `json:"all"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		if p.All {
			store.FlushAll()
		} else {
			store.FlushDB(p.DB)
		}
		return map[string]any{
			"keys":     store.ListKeySummaries(p.DB, "*", 200),
			"dbCounts": store.DBCounts(),
		}, nil

	case "seed_demo":
		store.SeedDemo()
		return map[string]any{
			"keys":     store.ListKeySummaries(0, "*", 200),
			"dbCounts": store.DBCounts(),
		}, nil

	case "publish":
		var p struct {
			Channel string `json:"channel"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Channel == "" {
			return nil, errors.New(core.Tr("频道名不能为空", "Channel cannot be empty"))
		}
		cnt := si.server.PublishFromServer(p.Channel, p.Message)
		snap := si.snapshot()
		snap["recipients"] = cnt
		return snap, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Redis 服务端指令: %s", "Unknown Redis server command: %s"), method)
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
			return fmt.Errorf(core.Tr("解析 Redis 客户端配置失败: %w", "Failed to parse Redis client config: %w"), err)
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

	case "exec_command":
		var p struct {
			Args []string `json:"args"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		val, err := ci.client.Exec(p.Args)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"reply":  val.ToView(),
			"rawHex": mustEncodeHex(val),
			"status": ci.client.Status(),
		}, nil

	case "exec_raw":
		var p struct {
			Line string `json:"line"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		val, err := ci.client.ExecInline(p.Line)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"reply":  val.ToView(),
			"rawHex": mustEncodeHex(val),
			"status": ci.client.Status(),
		}, nil

	case "ping":
		var p struct {
			Message string `json:"message"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		args := []string{"PING"}
		if p.Message != "" {
			args = append(args, p.Message)
		}
		val, err := ci.client.Exec(args)
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": val.ToView(), "rawHex": mustEncodeHex(val), "status": ci.client.Status()}, nil

	case "select_db":
		var p struct {
			DB int `json:"db"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		val, err := ci.client.Exec([]string{"SELECT", strconv.Itoa(p.DB)})
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": val.ToView(), "status": ci.client.Status()}, nil

	case "hello":
		var p struct {
			Proto    int    `json:"proto"`
			Username string `json:"username"`
			Password string `json:"password"`
			SetName  string `json:"setName"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		args := []string{"HELLO"}
		if p.Proto == 2 || p.Proto == 3 {
			args = append(args, strconv.Itoa(p.Proto))
		}
		if p.Password != "" {
			u := p.Username
			if u == "" {
				u = "default"
			}
			args = append(args, "AUTH", u, p.Password)
		}
		if p.SetName != "" {
			args = append(args, "SETNAME", p.SetName)
		}
		val, err := ci.client.Exec(args)
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": val.ToView(), "rawHex": mustEncodeHex(val), "status": ci.client.Status()}, nil

	case "auth":
		var p struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		args := []string{"AUTH", p.Password}
		if p.Username != "" && p.Username != "default" {
			args = []string{"AUTH", p.Username, p.Password}
		}
		val, err := ci.client.Exec(args)
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": val.ToView(), "status": ci.client.Status()}, nil

	case "subscribe":
		var p struct {
			Channels []string `json:"channels"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		val, err := ci.client.Exec(append([]string{"SUBSCRIBE"}, p.Channels...))
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["reply"] = val.ToView()
		return snap, nil

	case "unsubscribe":
		var p struct {
			Channels []string `json:"channels"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		val, err := ci.client.Exec(append([]string{"UNSUBSCRIBE"}, p.Channels...))
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["reply"] = val.ToView()
		return snap, nil

	case "psubscribe":
		var p struct {
			Patterns []string `json:"patterns"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		val, err := ci.client.Exec(append([]string{"PSUBSCRIBE"}, p.Patterns...))
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["reply"] = val.ToView()
		return snap, nil

	case "punsubscribe":
		var p struct {
			Patterns []string `json:"patterns"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		val, err := ci.client.Exec(append([]string{"PUNSUBSCRIBE"}, p.Patterns...))
		if err != nil {
			return nil, err
		}
		snap := ci.client.SnapshotMap()
		snap["reply"] = val.ToView()
		return snap, nil

	case "publish":
		var p struct {
			Channel string `json:"channel"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		val, err := ci.client.Exec([]string{"PUBLISH", p.Channel, p.Message})
		if err != nil {
			return nil, err
		}
		return map[string]any{"reply": val.ToView(), "status": ci.client.Status()}, nil

	case "clear_pubsub":
		ci.client.ClearPubSubEvents()
		return ci.client.SnapshotMap(), nil

	case "scan_keys":
		var p struct {
			Pattern string `json:"pattern"`
			Count   int    `json:"count"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		if p.Pattern == "" {
			p.Pattern = "*"
		}
		if p.Count <= 0 {
			p.Count = 100
		}
		val, err := ci.client.Exec([]string{"SCAN", "0", "MATCH", p.Pattern, "COUNT", strconv.Itoa(p.Count)})
		if err != nil {
			return nil, err
		}
		keys := []string{}
		if val.Kind == KindArray && len(val.Array) == 2 && val.Array[1].Kind == KindArray {
			for _, el := range val.Array[1].Array {
				keys = append(keys, el.Str)
			}
		}
		rows := make([]KeySummary, 0, len(keys))
		for _, k := range keys {
			tv, _ := ci.client.Exec([]string{"TYPE", k})
			ttlv, _ := ci.client.Exec([]string{"TTL", k})
			rows = append(rows, KeySummary{
				DB:     ci.client.Status().DB,
				Key:    k,
				Type:   tv.Str,
				TTLSec: ttlv.Int,
			})
		}
		return map[string]any{"keys": rows, "status": ci.client.Status()}, nil

	case "get_key":
		var p struct {
			Key string `json:"key"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		tv, err := ci.client.Exec([]string{"TYPE", p.Key})
		if err != nil {
			return nil, err
		}
		ttlv, _ := ci.client.Exec([]string{"TTL", p.Key})
		var val Value
		switch tv.Str {
		case TypeString:
			val, err = ci.client.Exec([]string{"GET", p.Key})
		case TypeHash:
			val, err = ci.client.Exec([]string{"HGETALL", p.Key})
		case TypeList:
			val, err = ci.client.Exec([]string{"LRANGE", p.Key, "0", "-1"})
		case TypeSet:
			val, err = ci.client.Exec([]string{"SMEMBERS", p.Key})
		case TypeZSet:
			val, err = ci.client.Exec([]string{"ZRANGE", p.Key, "0", "-1", "WITHSCORES"})
		default:
			val = NullVal()
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"key":    p.Key,
			"type":   tv.Str,
			"ttlSec": ttlv.Int,
			"reply":  val.ToView(),
			"rawHex": mustEncodeHex(val),
			"status": ci.client.Status(),
		}, nil

	default:
		return nil, fmt.Errorf(core.Tr("未知的 Redis 客户端指令: %s", "Unknown Redis client command: %s"), method)
	}
}

func mustEncodeHex(v Value) string {
	b, err := Encode(v)
	if err != nil {
		return ""
	}
	return BytesToHex(b)
}
