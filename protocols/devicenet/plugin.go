package devicenet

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
		Name:        "DeviceNet",
		Description: "DeviceNet ODVA CIP Vol.3 (复用 SLCAN 串口：Group 1~4、Explicit 8/8~16/16/EPATH、UCMM 0x4B/4C、Identity/MR 及标注边界的 0x03/0x04)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "CIP Vol.3 / SLCAN",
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
		si := &serverInst{srv: s}
		if host != nil && host.ConfigDir() != "" {
			p := filepath.Join(host.ConfigDir(), ServerConfigFileName)
			si.cfgPath = p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				_ = saveConfigFile(p, s.GetConfig())
			} else if err == nil {
				if cfg, lerr := loadConfigFile(p); lerr == nil {
					s.ApplyConfig(cfg)
				}
			}
		}
		return si, nil
	}
	return &clientInst{cli: NewClient(host)}, nil
}

type serverInst struct {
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
		_ = saveConfigFile(si.cfgPath, si.srv.GetConfig())
	}
	return nil
}

func (si *serverInst) Stop() error { return si.srv.Stop() }

func (si *serverInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		m := si.srv.SnapshotMap()
		m["configPath"] = si.cfgPath
		return m, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.srv.ApplyConfig(cfg)
		if si.cfgPath != "" {
			if err := saveConfigFile(si.cfgPath, si.srv.GetConfig()); err != nil {
				return nil, err
			}
		}
		return si.srv.SnapshotMap(), nil
	case "update_input":
		var p struct {
			InputHex string `json:"inputHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return si.srv.SnapshotMap(), si.srv.UpdateInput(p.InputHex)
	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.srv.ApplyGovernance(g)
		if si.cfgPath != "" {
			_ = saveConfigFile(si.cfgPath, si.srv.GetConfig())
		}
		return si.srv.SnapshotMap(), nil
	case "reset_stats":
		si.srv.ResetStats()
		return si.srv.SnapshotMap(), nil
	case "reset_config":
		def := DefaultServerConfig()
		si.srv.ApplyConfig(def)
		if si.cfgPath != "" {
			_ = saveConfigFile(si.cfgPath, si.srv.GetConfig())
		}
		return si.srv.GetConfig(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 DeviceNet 服务端指令: %s", "Unknown DeviceNet server command: %s"), method)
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
		return map[string]any{"config": ci.cli.GetConfig(), "status": ci.cli.Status(), "polls": ci.cli.ListPolls()}, nil
	case "poll":
		var p struct {
			OutputHex string `json:"outputHex"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.Poll(p.OutputHex)
	case "bit_strobe":
		return ci.cli.BitStrobe()
	case "explicit":
		var p struct {
			Service    byte   `json:"service"`
			Class      uint16 `json:"class"`
			Instance   uint16 `json:"instance"`
			HasAttr    bool   `json:"hasAttr"`
			Attr       uint16 `json:"attr"`
			DataHex    string `json:"dataHex"`
			BodyFormat byte   `json:"bodyFormat"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.Explicit(p.Service, p.Class, p.Instance, p.HasAttr, p.Attr, p.DataHex, p.BodyFormat)
	case "ucmm_open":
		var p struct {
			BodyFormat byte `json:"bodyFormat"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.UCMMOpen(p.BodyFormat)
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 DeviceNet 客户端指令: %s", "Unknown DeviceNet client command: %s"), method)
	}
}
