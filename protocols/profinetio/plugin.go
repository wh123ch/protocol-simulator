package profinetio

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"protosim/core"
)

const ProtocolID = "profinet-io"

func init() { core.Register(&factory{}) }

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "PROFINET-IO",
		Description: "PROFINET IO 协议 (DCE/RPC UDP 34964、标准 RT_CLASS_UDP 34962、RTA-PDU 报警、I&M0~I&M4 读写、AR Connect/Control/Release)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEC 61158 / 61784",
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

func (si *serverInst) snapshot() map[string]any {
	return map[string]any{
		"config":     si.srv.GetConfig(),
		"configPath": si.cfgPath,
		"listenAddr": si.srv.ListenAddr(),
		"rtAddr":     si.srv.RTListenAddr(),
		"ars":        si.srv.ListARs(),
		"slots":      si.srv.ListSlots(),
		"records":    si.srv.ListRecords(),
		"alarms":     si.srv.ListAlarms(),
		"stats":      si.srv.Stats(),
		"conns":      si.srv.Conns(),
	}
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
			if err := saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()}); err != nil {
				return nil, err
			}
		}
		return si.srv.GetConfig(), nil
	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.srv.ApplyGovernance(g)
		if si.cfgPath != "" {
			_ = saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.snapshot(), nil
	case "reset_stats":
		si.srv.ResetStats()
		return si.snapshot(), nil
	case "update_slot":
		var p struct {
			API      uint32 `json:"api"`
			Slot     uint16 `json:"slot"`
			Subslot  uint16 `json:"subslot"`
			InputHex string `json:"inputHex"`
			IOPS     uint8  `json:"iops"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.srv.UpdateSlotInput(p.API, p.Slot, p.Subslot, p.InputHex, p.IOPS); err != nil {
			return nil, err
		}
		return si.srv.ListSlots(), nil
	case "raise_alarm":
		var p struct {
			Slot      uint16 `json:"slot"`
			Subslot   uint16 `json:"subslot"`
			AlarmType uint16 `json:"alarmType"`
			Message   string `json:"message"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.AlarmType == 0 {
			p.AlarmType = AlarmTypeDiagnosis
		}
		return si.srv.RaiseAlarm(p.Slot, p.Subslot, p.AlarmType, p.Message), nil
	case "ack_alarm":
		var p struct {
			Seq uint16 `json:"seq"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": si.srv.AckAlarm(p.Seq)}, nil
	case "parse_gsdml":
		var p struct {
			XML string `json:"xml"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ParseGSDML(p.XML)
	case "dcp_hello":
		return map[string]any{"ok": true}, si.srv.SendDCPHello()
	case "reset_config":
		def := DefaultServerConfig()
		si.srv.ApplyConfig(def)
		if si.cfgPath != "" {
			_ = saveServerFileConfig(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.srv.GetConfig(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 PROFINET-IO 服务端指令: %s", "Unknown PROFINET-IO server command: %s"), method)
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
			"polls":  ci.cli.ListPolls(),
			"alarms": ci.cli.ListAlarms(),
		}, nil
	case "connect_ar":
		return ci.cli.ConnectAR()
	case "control_prm_end":
		return ci.cli.ControlPrmEnd()
	case "release_ar":
		return ci.cli.ReleaseAR()
	case "ack_alarm":
		var p struct {
			Seq       uint16 `json:"seq"`
			Slot      uint16 `json:"slot"`
			Subslot   uint16 `json:"subslot"`
			AlarmType uint16 `json:"alarmType"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := ci.cli.AckAlarm(p.Seq, p.Slot, p.Subslot, p.AlarmType); err != nil {
			return nil, err
		}
		return ci.cli.ListAlarms(), nil
	case "read_record":
		var p struct {
			API      uint32 `json:"api"`
			Slot     uint16 `json:"slot"`
			Subslot  uint16 `json:"subslot"`
			Index    uint16 `json:"index"`
			Implicit bool   `json:"implicit"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.ReadRecord(p.API, p.Slot, p.Subslot, p.Index, p.Implicit)
	case "write_record":
		var p struct {
			API     uint32 `json:"api"`
			Slot    uint16 `json:"slot"`
			Subslot uint16 `json:"subslot"`
			Index   uint16 `json:"index"`
			Text    string `json:"text"`
			DataHex string `json:"dataHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.WriteRecord(p.API, p.Slot, p.Subslot, p.Index, p.Text, p.DataHex)
	case "rt_exchange":
		var p struct {
			API       uint32 `json:"api"`
			Slot      uint16 `json:"slot"`
			Subslot   uint16 `json:"subslot"`
			OutputHex string `json:"outputHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.RTExchange(p.API, p.Slot, p.Subslot, p.OutputHex)
	case "dcp_identify":
		var p struct {
			StationName string `json:"stationName"`
			TimeoutMs   int    `json:"timeoutMs"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.cli.DCPIdentify(p.StationName, p.TimeoutMs)
	case "dcp_set":
		var p struct {
			DstMAC      string `json:"dstMac"`
			StationName string `json:"stationName"`
			IP          string `json:"ip"`
			Mask        string `json:"mask"`
			GW          string `json:"gw"`
			SignalFlash bool   `json:"signalFlash"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.DCPSet(p.DstMAC, p.StationName, p.IP, p.Mask, p.GW, p.SignalFlash)
	case "l2_rt_exchange":
		var p struct {
			DstMAC    string `json:"dstMac"`
			FrameID   uint16 `json:"frameId"`
			OutputHex string `json:"outputHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.cli.L2RTExchange(p.DstMAC, p.FrameID, p.OutputHex)
	case "l2_ptcp_announce":
		return map[string]any{"ok": true}, ci.cli.L2PTCPAnnounce()
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.cli.SetPolls(tasks), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 PROFINET-IO 客户端指令: %s", "Unknown PROFINET-IO client command: %s"), method)
	}
}
