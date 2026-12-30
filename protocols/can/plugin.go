package can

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
		Name:        "CAN (SLCAN)",
		Description: "Classic CAN 2.0A/B 与 Lawicel SLCAN ASCII 串口适配器协议 (t/T/r/R/e/s/S0..S8/O/L/C/F，含 FD dlc2len 辅助)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "ISO 11898 / SLCAN",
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
	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.srv.ApplyGovernance(g)
		if si.cfgPath != "" {
			_ = saveConfigFile(si.cfgPath, si.srv.GetConfig())
		}
		m := si.srv.SnapshotMap()
		m["configPath"] = si.cfgPath
		return m, nil
	case "reset_stats":
		si.srv.ResetStats()
		m := si.srv.SnapshotMap()
		m["configPath"] = si.cfgPath
		return m, nil
	case "inject_frame":
		var p struct {
			ID      uint32 `json:"id"`
			IsExt   bool   `json:"isExt"`
			IsRTR   bool   `json:"isRtr"`
			IsErr   bool   `json:"isErr"`
			ErrStr  string `json:"errStr"`
			State   string `json:"state"`
			RxCnt   int    `json:"rxCnt"`
			TxCnt   int    `json:"txCnt"`
			DLC     byte   `json:"dlc"`
			DataHex string `json:"dataHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		data, err := ParseHexBytes(p.DataHex)
		if err != nil {
			return nil, err
		}
		var st byte
		if len(p.State) > 0 {
			st = p.State[0]
		}
		return map[string]any{"ok": true}, si.srv.InjectFrame(Frame{
			ID: p.ID, IsExt: p.IsExt, IsRTR: p.IsRTR, IsErr: p.IsErr, ErrStr: p.ErrStr, State: st, RxCnt: p.RxCnt, TxCnt: p.TxCnt, DLC: p.DLC, Data: data,
		})
	case "reset_config":
		def := DefaultServerConfig()
		si.srv.ApplyConfig(def)
		if si.cfgPath != "" {
			_ = saveConfigFile(si.cfgPath, si.srv.GetConfig())
		}
		return si.srv.GetConfig(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 CAN 服务端指令: %s", "Unknown CAN server command: %s"), method)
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
		return map[string]any{
			"config": ci.cli.GetConfig(),
			"status": ci.cli.Status(),
			"polls":  ci.cli.ListPolls(),
		}, nil
	case "send_frame":
		var p struct {
			ID      uint32 `json:"id"`
			IsExt   bool   `json:"isExt"`
			IsRTR   bool   `json:"isRtr"`
			DLC     byte   `json:"dlc"`
			DataHex string `json:"dataHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		data, err := ParseHexBytes(p.DataHex)
		if err != nil {
			return nil, err
		}
		dlc := p.DLC
		if !p.IsRTR {
			dlc = byte(len(data))
		}
		line, err := ci.cli.SendFrame(Frame{ID: p.ID, IsExt: p.IsExt, IsRTR: p.IsRTR, DLC: dlc, Data: data})
		if err != nil {
			return nil, err
		}
		return map[string]any{"slcan": line}, nil
	case "send_ctrl":
		var p struct {
			Cmd string `json:"cmd"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.SendRawSLCAN(p.Cmd)
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 CAN 客户端指令: %s", "Unknown CAN client command: %s"), method)
	}
}
