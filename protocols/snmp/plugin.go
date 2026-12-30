package snmp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"protosim/core"
)

const ProtocolID = "snmp"

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "SNMP",
		Description: "简单网络管理协议 (UDP 161/162、v1/v2c/v3 USM SHA1/SHA256+AES128、Get/Next/Bulk/Walk/Set/Trap/Inform)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "v1 / v2c / v3 (RFC 3414/3416)",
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
	return json.MarshalIndent(ServerFileConfig{Version: 1, Server: DefaultServerConfig()}, "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		si := &serverInst{host: host, srv: NewServer(host)}
		if dir := host.ConfigDir(); dir != "" {
			p := filepath.Join(dir, ServerConfigFileName)
			si.cfgPath = p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				_ = saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
			} else if err == nil {
				if fc, lerr := loadServerFileConfig(p); lerr == nil {
					si.srv.ApplyConfig(fc.Server)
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
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	if err := si.srv.Start(cfg); err != nil {
		return err
	}
	if si.cfgPath != "" {
		_ = saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
	}
	return nil
}

func (si *serverInst) Stop() error { return si.srv.Stop() }

func (si *serverInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{
			"config":     si.srv.GetConfig(),
			"configPath": si.cfgPath,
			"listenAddr": si.srv.ListenAddr(),
			"oids":       si.srv.ListOIDs(),
			"stats":      si.srv.Stats(),
		}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.srv.ApplyConfig(cfg)
		if si.cfgPath != "" {
			if err := saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()}); err != nil {
				return nil, err
			}
		}
		return si.srv.GetConfig(), nil
	case "update_oid":
		var p struct {
			OID   string `json:"oid"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.srv.UpdateOID(p.OID, p.Value); err != nil {
			return nil, err
		}
		return si.srv.ListOIDs(), nil
	case "send_trap":
		var p struct {
			Target  string `json:"target"`
			TrapOID string `json:"trapOid"`
			OID     string `json:"oid"`
			Value   string `json:"value"`
			Inform  bool   `json:"inform"`
			V3User  string `json:"v3User"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		acked, err := si.srv.SendTrapOrInformV3(p.Target, p.TrapOID, p.OID, p.Value, p.Inform, p.V3User)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "acked": acked}, nil
	case "send_trap_v1":
		var p struct {
			Target       string `json:"target"`
			Enterprise   string `json:"enterprise"`
			GenericTrap  int64  `json:"genericTrap"`
			SpecificTrap int64  `json:"specificTrap"`
			OID          string `json:"oid"`
			Value        string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.srv.SendTrapV1(p.Target, p.Enterprise, p.GenericTrap, p.SpecificTrap, p.OID, p.Value); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	case "parse_mib":
		var p struct {
			Content string `json:"content"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ParseMIBDefinitions(p.Content), nil
	case "reset_config":
		si.srv.ApplyConfig(DefaultServerConfig())
		if si.cfgPath != "" {
			_ = saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.srv.GetConfig(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 SNMP 服务端指令: %s", "Unknown SNMP server command: %s"), method)
	}
}

type clientInst struct{ cli *Client }

func (ci *clientInst) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 {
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
		return map[string]any{
			"config": ci.cli.GetConfig(),
			"status": ci.cli.Status(),
			"traps":  ci.cli.ListTraps(),
			"polls":  ci.cli.ListPolls(),
		}, nil
	case "op":
		var p struct {
			Op     string `json:"op"`
			OID    string `json:"oid"`
			Type   string `json:"type"`
			Value  string `json:"value"`
			MaxRep int    `json:"maxRep"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.DoOp(p.Op, p.OID, p.Type, p.Value, p.MaxRep)
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	case "reconnect":
		return map[string]any{"ok": ci.cli.Reconnect() == nil}, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 SNMP 客户端指令: %s", "Unknown SNMP client command: %s"), method)
	}
}
