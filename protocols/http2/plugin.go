package http2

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
		Name:        "HTTP/2",
		Description: "超文本传输协议 v2（TCP 8080，纯 Go 二进制帧与 RFC 7541 HPACK 引擎，支持 h2c 先验知识 / h2 TLS ALPN、多路复用、流量控制、CONTINUATION 与全帧逐字段解析）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 9113 / 7541",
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
				cfg.CertDir = cdir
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
						if loaded.CertDir == "" {
							loaded.CertDir = cdir
						}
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

func (si *serverInstance) persist() {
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
			def.CertDir = filepath.Join(filepath.Dir(defPath), DefaultCertsDirName)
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
		si.persist()
		return si.snapshot(), nil

	case "reset_stats":
		si.server.ResetStats()
		return si.snapshot(), nil

	case "upsert_route":
		var r RouteRule
		if err := json.Unmarshal(params, &r); err != nil {
			return nil, err
		}
		si.server.UpsertRoute(r)
		si.persist()
		return si.snapshot(), nil

	case "delete_route":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.server.DeleteRoute(p.ID)
		si.persist()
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

	default:
		return nil, fmt.Errorf(core.Tr("未知 HTTP/2 服务端指令: %s", "unknown HTTP/2 server command: %s"), method)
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

	case "request":
		var req RequestSpec
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		res, err := ci.client.DoRequest(req)
		m := ci.client.SnapshotMap()
		m["response"] = res
		return m, err

	case "batch_requests":
		var p struct {
			Requests []RequestSpec `json:"requests"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		res, err := ci.client.BatchRequests(p.Requests)
		m := ci.client.SnapshotMap()
		m["responses"] = res
		return m, err

	case "ping":
		var p struct {
			OpaqueHex string `json:"opaqueHex"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		rtt, op, err := ci.client.SendPing(p.OpaqueHex)
		m := ci.client.SnapshotMap()
		m["rttMs"] = rtt
		m["opaqueHex"] = op
		return m, err

	case "send_settings":
		var p struct {
			Settings []Setting `json:"settings"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendSettings(p.Settings)
		return ci.client.SnapshotMap(), err

	case "window_update":
		var p struct {
			StreamID  uint32 `json:"streamId"`
			Increment uint32 `json:"increment"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendWindowUpdate(p.StreamID, p.Increment)
		return ci.client.SnapshotMap(), err

	case "rst_stream":
		var p struct {
			StreamID  uint32 `json:"streamId"`
			ErrorCode uint32 `json:"errorCode"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendRSTStream(p.StreamID, p.ErrorCode)
		return ci.client.SnapshotMap(), err

	case "goaway":
		var p struct {
			LastStreamID uint32 `json:"lastStreamId"`
			ErrorCode    uint32 `json:"errorCode"`
			Debug        string `json:"debug"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		err := ci.client.SendGoAway(p.LastStreamID, p.ErrorCode, p.Debug)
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

	case "reconnect":
		return ci.client.SnapshotMap(), ci.client.Reconnect()

	default:
		return nil, fmt.Errorf(core.Tr("未知 HTTP/2 客户端指令: %s", "unknown HTTP/2 client command: %s"), method)
	}
}
