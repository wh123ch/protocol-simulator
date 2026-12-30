package ethercat

import (
	"encoding/binary"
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
		Name:        "EtherCAT",
		Description: "EtherCAT 主/从协议 (标准 UDP/TCP 34980/0x88A4、多从站级联 ESC、15 条命令、ESM 状态机、CoE/SDO/FoE/SoE/EoE/DC)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "ETG.1000 / 0x88A4",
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
	case "disconnect_conn":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": si.srv.DisconnectConn(p.ID) == nil}, nil
	case "update_slave_input":
		var p struct {
			Position int    `json:"position"`
			InputHex string `json:"inputHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.srv.UpdateSlaveInput(p.Position, p.InputHex); err != nil {
			return nil, err
		}
		return si.srv.ListSlaves(), nil
	case "reset_config":
		def := DefaultServerConfig()
		si.srv.ApplyConfig(def)
		if si.cfgPath != "" {
			_ = saveConfigFile(si.cfgPath, si.srv.GetConfig())
		}
		return si.srv.GetConfig(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 EtherCAT 服务端指令: %s", "Unknown EtherCAT server command: %s"), method)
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
	case "reconnect":
		if err := ci.cli.Reconnect(); err != nil {
			return nil, err
		}
		return ci.cli.Status(), nil
	case "config_init":
		var p struct {
			TargetState uint8 `json:"targetState"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.ConfigInit(p.TargetState)
	case "set_state":
		var p struct {
			SlaveIdx int   `json:"slaveIdx"`
			State    uint8 `json:"state"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		stAddr := ECATNodeOffset + uint16(p.SlaveIdx) + 1
		if err := ci.cli.setState(stAddr, p.State); err != nil {
			return nil, err
		}
		sr, err := ci.cli.Exchange(Datagram{Cmd: CmdFPRD, ADP: stAddr, ADO: RegALStat, Data: make([]byte, 6)})
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"state":        stateName(sr.Datagrams[0].Data[0]),
			"alStatusCode": alStatusCodeText(binary.LittleEndian.Uint16(sr.Datagrams[0].Data[4:6])),
		}, nil
	case "raw_cmd":
		var p struct {
			Cmd     byte   `json:"cmd"`
			ADP     uint16 `json:"adp"`
			ADO     uint16 `json:"ado"`
			DataHex string `json:"dataHex"`
			ReadLen int    `json:"readLen"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		b, err := parseHexBytes(p.DataHex)
		if err != nil {
			return nil, err
		}
		if len(b) == 0 && p.ReadLen > 0 {
			b = make([]byte, p.ReadLen)
		}
		resp, err := ci.cli.Exchange(Datagram{Cmd: p.Cmd, ADP: p.ADP, ADO: p.ADO, Data: b})
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"cmd":     cmdName(resp.Datagrams[0].Cmd),
			"adp":     fmt.Sprintf("0x%04X", resp.Datagrams[0].ADP),
			"ado":     fmt.Sprintf("0x%04X", resp.Datagrams[0].ADO),
			"wkc":     resp.Datagrams[0].WKC,
			"dataHex": formatHex(resp.Datagrams[0].Data),
		}, nil
	case "sdo_read":
		var p struct {
			SlaveIdx int    `json:"slaveIdx"`
			Index    uint16 `json:"index"`
			SubIndex uint8  `json:"subIndex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.SDORead(p.SlaveIdx, p.Index, p.SubIndex)
	case "sdo_write":
		var p struct {
			SlaveIdx int    `json:"slaveIdx"`
			Index    uint16 `json:"index"`
			SubIndex uint8  `json:"subIndex"`
			DataHex  string `json:"dataHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.SDOWrite(p.SlaveIdx, p.Index, p.SubIndex, p.DataHex)
	case "sdo_info_list":
		var p struct {
			SlaveIdx int `json:"slaveIdx"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.SDOInfoList(p.SlaveIdx)
	case "foe_read":
		var p struct {
			SlaveIdx int    `json:"slaveIdx"`
			Filename string `json:"filename"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.FoERead(p.SlaveIdx, p.Filename)
	case "soe_read":
		var p struct {
			SlaveIdx int    `json:"slaveIdx"`
			IDN      uint16 `json:"idn"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.SoERead(p.SlaveIdx, p.IDN)
	case "eoe_get_ip":
		var p struct {
			SlaveIdx int `json:"slaveIdx"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.EoEGetIP(p.SlaveIdx)
	case "lrw":
		var p struct {
			LAD     uint32 `json:"lad"`
			DataHex string `json:"dataHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.LRWExchange(p.LAD, p.DataHex)
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 EtherCAT 客户端指令: %s", "Unknown EtherCAT client command: %s"), method)
	}
}
