package profibus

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
		Name:        "PROFIBUS-DP",
		Description: "PROFIBUS FDL/DP-V0 纯串口协议 (RS-485 8E1、SD1~SD4/SC、SAP、DPM1 状态机、GSD 导入)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "DP-V0 / FDL",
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
		m := si.srv.SnapshotMap()
		m["configPath"] = si.cfgPath
		return m, nil
	case "update_input":
		var p struct {
			InputHex string `json:"inputHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.srv.UpdateInput(p.InputHex); err != nil {
			return nil, err
		}
		return si.srv.SnapshotMap(), nil
	case "set_diag_flag":
		var p struct {
			Flag string `json:"flag"`
			On   bool   `json:"on"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.srv.SetDiagFlag(p.Flag, p.On)
		return si.srv.SnapshotMap(), nil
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
		return nil, fmt.Errorf(core.Tr("未知 PROFIBUS 服务端指令: %s", "Unknown PROFIBUS server command: %s"), method)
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
	case "bring_up":
		return ci.cli.BringUp()
	case "fdl_stat":
		return ci.cli.FDLStat()
	case "slave_diag":
		return ci.cli.SlaveDiag()
	case "set_prm":
		return ci.cli.SetPrm()
	case "chk_cfg":
		var p struct {
			CfgHex string `json:"cfgHex"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.ChkCfg(p.CfgHex)
	case "data_exchange":
		var p struct {
			OutputHex string `json:"outputHex"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.DataExchange(p.OutputHex)
	case "global_control":
		var p struct {
			Cmd byte `json:"cmd"`
			Grp byte `json:"grp"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.GlobalControl(p.Cmd, p.Grp)
	case "parse_gsd":
		var p struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ParseGSD(p.Text), nil
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 PROFIBUS 客户端指令: %s", "Unknown PROFIBUS client command: %s"), method)
	}
}
