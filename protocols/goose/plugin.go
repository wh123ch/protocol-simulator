package goose

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"protosim/core"
)

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "GOOSE (IEC 61850)",
		Description: "IEC 61850-8-1 GOOSE 发布/订阅 (Npcap L2 0x88B8、802.1Q VLAN、ASN.1 BER goosePdu、T1→T0 指数重发、stNum/sqNum/TTL 监测、可选 UDP 回环仿真)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEC 61850-8-1 / 0x88B8",
		DefaultPort: 0,
	}
}

func (f *factory) DefaultConfigFileName(role core.Role) string {
	if role == core.RoleServer {
		return ServerConfigFileName
	}
	return ""
}

func (f *factory) DefaultConfigJSON(role core.Role) ([]byte, error) {
	return json.MarshalIndent(DefaultServerConfig(), "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		s := NewServer(host)
		si := &serverInst{host: host, srv: s}
		if host != nil && host.ConfigDir() != "" {
			p := filepath.Join(host.ConfigDir(), ServerConfigFileName)
			si.cfgPath = p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				_ = core.WriteJSONFileAtomic(p, s.GetConfig())
			} else if err == nil {
				var cfg ServerConfig
				if lerr := core.ReadJSONFile(p, &cfg); lerr == nil {
					s.ApplyConfig(cfg)
				}
			}
		}
		return si, nil
	}
	return &clientInst{cli: NewClient(host)}, nil
}

type serverInst struct {
	host    core.Host
	srv     *Server
	cfgPath string
}

func (si *serverInst) Start(raw json.RawMessage) error {
	cfg := si.srv.GetConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	if err := si.srv.Start(cfg); err != nil {
		return err
	}
	if si.cfgPath != "" {
		_ = core.WriteJSONFileAtomic(si.cfgPath, si.srv.GetConfig())
	}
	return nil
}

func (si *serverInst) Stop() error { return si.srv.Stop() }

func (si *serverInst) snapshot() map[string]any {
	m := si.srv.SnapshotMap()
	m["configPath"] = si.cfgPath
	return m
}

func (si *serverInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return si.snapshot(), nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.srv.ApplyConfig(cfg)
		if si.cfgPath != "" {
			if err := core.WriteJSONFileAtomic(si.cfgPath, si.srv.GetConfig()); err != nil {
				return nil, err
			}
		}
		return si.snapshot(), nil
	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.srv.ApplyGovernance(g)
		if si.cfgPath != "" {
			_ = core.WriteJSONFileAtomic(si.cfgPath, si.srv.GetConfig())
		}
		return si.snapshot(), nil
	case "reset_stats":
		si.srv.ResetStats()
		return si.snapshot(), nil
	case "reset_config":
		def := DefaultServerConfig()
		si.srv.ApplyConfig(def)
		if si.cfgPath != "" {
			_ = core.WriteJSONFileAtomic(si.cfgPath, si.srv.GetConfig())
		}
		return si.srv.GetConfig(), nil
	case "trip_cb":
		var p struct {
			ID         string `json:"id"`
			EntryIndex int    `json:"entryIndex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return si.srv.TripCB(p.ID, p.EntryIndex)
	case "update_cb_entries":
		var p struct {
			ID           string      `json:"id"`
			Entries      []DataValue `json:"entries"`
			TriggerBurst bool        `json:"triggerBurst"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.srv.UpdateCBEntries(p.ID, p.Entries, p.TriggerBurst); err != nil {
			return nil, err
		}
		if si.cfgPath != "" {
			_ = core.WriteJSONFileAtomic(si.cfgPath, si.srv.GetConfig())
		}
		return si.srv.ListCBs(), nil
	case "publish_now":
		var p struct {
			ID        string `json:"id"`
			BumpStNum bool   `json:"bumpStNum"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.srv.PublishNow(p.ID, p.BumpStNum); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	case "set_cb_enabled":
		var p struct {
			ID      string `json:"id"`
			Enabled bool   `json:"enabled"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.srv.SetCBEnabled(p.ID, p.Enabled); err != nil {
			return nil, err
		}
		if si.cfgPath != "" {
			_ = core.WriteJSONFileAtomic(si.cfgPath, si.srv.GetConfig())
		}
		return si.srv.ListCBs(), nil
	case "bump_conf_rev":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		rev, err := si.srv.BumpConfRev(p.ID)
		if err != nil {
			return nil, err
		}
		if si.cfgPath != "" {
			_ = core.WriteJSONFileAtomic(si.cfgPath, si.srv.GetConfig())
		}
		return map[string]any{"confRev": rev}, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 GOOSE 发布端指令: %s", "Unknown GOOSE publisher command: %s"), method)
	}
}

type clientInst struct{ cli *Client }

func (ci *clientInst) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	return ci.cli.Start(cfg)
}

func (ci *clientInst) Stop() error { return ci.cli.Stop() }

func (ci *clientInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return ci.cli.SnapshotMap(), nil
	case "update_filters":
		var cfg ClientConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		ci.cli.UpdateFilters(cfg)
		return ci.cli.GetConfig(), nil
	case "clear_data":
		ci.cli.ClearData()
		return ci.cli.SnapshotMap(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 GOOSE 订阅端指令: %s", "Unknown GOOSE subscriber command: %s"), method)
	}
}
