package ldap

import (
	"encoding/hex"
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
		Name:        "LDAP",
		Description: "轻量级目录访问协议（LDAPv3，TCP 389 / 可选 LDAPS 636 & StartTLS，BER 编解码、DIT 目录树、Simple Bind、RFC 4515 搜索过滤、Add/Modify/Delete/ModifyDN/Compare/WhoAmI）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RFC 4511/4512/4513/4515",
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
		if len(p.Config.Entries) == 0 {
			p.Config.Entries = si.server.dit.Export()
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
		si.persist()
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

	case "upsert_entry":
		var data DITEntryData
		if err := json.Unmarshal(params, &data); err != nil {
			return nil, err
		}
		if err := si.server.dit.UpsertFromUI(data, si.server.GetConfig().AdminDN); err != nil {
			return nil, err
		}
		si.persist()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "delete_entry":
		var p struct {
			DN string `json:"dn"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		res := si.server.dit.Delete(p.DN)
		if res.ResultCode != ResultSuccess {
			return nil, fmt.Errorf("%s: %s", ResultCodeText(res.ResultCode), res.DiagnosticMessage)
		}
		si.persist()
		si.server.emitData(true)
		return si.snapshot(), nil

	case "reset_dit":
		cfg := si.server.GetConfig()
		cfg.Entries = DefaultSeedEntries(cfg.BaseDN, cfg.AdminDN, cfg.AdminPassword)
		si.server.dit.Load(cfg.BaseDN, cfg.Entries)
		si.persist()
		si.server.emitData(true)
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 LDAP 服务端指令: %s", "Unknown LDAP server command: %s"), method)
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

	case "bind":
		var p struct {
			DN        string `json:"dn"`
			Password  string `json:"password"`
			Anonymous bool   `json:"anonymous"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		res, err := ci.client.Bind(p.DN, p.Password, p.Anonymous)
		return res, err

	case "root_dse":
		attrs := []string{
			"namingContexts", "supportedLDAPVersion", "supportedExtension",
			"supportedSASLMechanisms", "subschemaSubentry", "vendorName", "vendorVersion",
		}
		return ci.client.Search("", ScopeBaseObject, "(objectClass=*)", attrs, 1, 5, false)

	case "search":
		var p struct {
			BaseDN    string   `json:"baseDN"`
			Scope     int      `json:"scope"`
			Filter    string   `json:"filter"`
			Attrs     []string `json:"attrs"`
			SizeLimit int      `json:"sizeLimit"`
			TimeLimit int      `json:"timeLimit"`
			TypesOnly bool     `json:"typesOnly"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		return ci.client.Search(p.BaseDN, p.Scope, p.Filter, p.Attrs, p.SizeLimit, p.TimeLimit, p.TypesOnly)

	case "add":
		var p struct {
			DN    string              `json:"dn"`
			Attrs []PartialAttribute  `json:"attrs"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Add(p.DN, p.Attrs)

	case "modify":
		var p struct {
			DN      string         `json:"dn"`
			Changes []ModifyChange `json:"changes"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Modify(p.DN, p.Changes)

	case "delete":
		var p struct {
			DN string `json:"dn"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Delete(p.DN)

	case "modify_dn":
		var p struct {
			DN           string `json:"dn"`
			NewRDN       string `json:"newRDN"`
			DeleteOldRDN bool   `json:"deleteOldRDN"`
			NewSuperior  string `json:"newSuperior"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.ModifyDN(p.DN, p.NewRDN, p.DeleteOldRDN, p.NewSuperior)

	case "compare":
		var p struct {
			DN    string `json:"dn"`
			Attr  string `json:"attr"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.Compare(p.DN, p.Attr, p.Value)

	case "whoami":
		return ci.client.WhoAmI()

	case "start_tls":
		return ci.client.StartTLS()

	case "extended":
		var p struct {
			OID      string `json:"oid"`
			ValueHex string `json:"valueHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		var val []byte
		hasVal := false
		clean := strings.ReplaceAll(strings.TrimSpace(p.ValueHex), " ", "")
		if clean != "" {
			b, err := hex.DecodeString(clean)
			if err != nil {
				return nil, fmt.Errorf(core.Tr("valueHex 格式非法: %w", "Invalid valueHex format: %w"), err)
			}
			val, hasVal = b, true
		}
		return ci.client.Extended(p.OID, val, hasVal)

	case "send_raw":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SnapshotMap(), ci.client.SendRawHex(p.Hex)

	default:
		return nil, fmt.Errorf(core.Tr("未知 LDAP 客户端指令: %s", "Unknown LDAP client command: %s"), method)
	}
}
