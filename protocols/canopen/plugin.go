package canopen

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
		Name:        "CANopen",
		Description: "CANopen CiA 301/305 协议 (复用 SLCAN 串口：NMT/HB/NG、SYNC/TIME/EMCY、TPDO/RPDO、SDO 加速/分段/块+CRC16、LSS/Fastscan)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "CiA 301 / 305",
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
	case "emit_emcy":
		var p struct {
			NodeID   byte   `json:"nodeId"`
			ErrCode  uint16 `json:"errCode"`
			ErrReg   byte   `json:"errReg"`
			InfoCode uint32 `json:"infoCode"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, si.srv.EmitEMCY(p.NodeID, p.ErrCode, p.ErrReg, p.InfoCode)
	case "update_input":
		var p struct {
			NodeID byte   `json:"nodeId"`
			Value  uint16 `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return si.srv.ListNodes(), si.srv.UpdateNodeInput(p.NodeID, p.Value)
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
		return nil, fmt.Errorf(core.Tr("未知 CANopen 服务端指令: %s", "Unknown CANopen server command: %s"), method)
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
	case "nmt":
		var p struct {
			Cmd    byte `json:"cmd"`
			NodeID byte `json:"nodeId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.SendNMT(p.Cmd, p.NodeID)
	case "sync":
		cnt, err := ci.cli.SendSYNC()
		return map[string]any{"counter": cnt}, err
	case "time":
		return map[string]any{"ok": true}, ci.cli.SendTIME()
	case "rpdo1":
		var p struct {
			NodeID  byte   `json:"nodeId"`
			DataHex string `json:"dataHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.SendRPDO1(p.NodeID, p.DataHex)
	case "sdo_read":
		var p struct {
			NodeID   byte   `json:"nodeId"`
			Index    uint16 `json:"index"`
			SubIndex uint8  `json:"subIndex"`
			UseBlock bool   `json:"useBlock"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.SDORead(p.NodeID, p.Index, p.SubIndex, p.UseBlock)
	case "sdo_write":
		var p struct {
			NodeID   byte   `json:"nodeId"`
			Index    uint16 `json:"index"`
			SubIndex uint8  `json:"subIndex"`
			DataHex  string `json:"dataHex"`
			UseBlock bool   `json:"useBlock"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.SDOWrite(p.NodeID, p.Index, p.SubIndex, p.DataHex, p.UseBlock)
	case "lss_cmd":
		var p struct {
			CS     byte   `json:"cs"`
			ArgU32 uint32 `json:"argU32"`
			B1     byte   `json:"b1"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.LSSCommand(p.CS, p.ArgU32, p.B1)
	case "lss_fastscan":
		var p struct {
			VendorID uint32 `json:"vendorId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.LSSFastscan(p.VendorID)
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 CANopen 客户端指令: %s", "Unknown CANopen client command: %s"), method)
	}
}
