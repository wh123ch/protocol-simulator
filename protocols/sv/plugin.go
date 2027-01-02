package sv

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
		Name:        "SV (IEC 61850)",
		Description: "IEC 61850-9-2LE 采样值 (EtherType 0x88BA, 802.1Q VLAN, ASN.1 BER savPdu, 64B PhsMeas1, 50/60Hz 波形与质量位注入, Npcap L2 & 可选 UDP 回环仿真)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "IEC 61850-9-2LE / 0x88BA",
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
				_ = saveServerConfig(p, s.GetConfig())
			} else if err == nil {
				if cfg, lerr := loadServerConfig(p); lerr == nil {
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
		_ = saveServerConfig(si.cfgPath, si.srv.GetConfig())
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
			if err := saveServerConfig(si.cfgPath, si.srv.GetConfig()); err != nil {
				return nil, err
			}
		}
		m := si.srv.SnapshotMap()
		m["configPath"] = si.cfgPath
		return m, nil
	case "apply_live_params":
		var p struct {
			Quality        QualityConfig  `json:"quality"`
			Waveform       WaveformConfig `json:"waveform"`
			SmpSynch       int            `json:"smpSynch"`
			SimulatedBit   bool           `json:"simulatedBit"`
			ForceSmpSynch0 bool           `json:"forceSmpSynch0"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.srv.SetQualityAndWaveform(p.Quality, p.Waveform, p.SmpSynch, p.SimulatedBit, p.ForceSmpSynch0)
		if si.cfgPath != "" {
			_ = saveServerConfig(si.cfgPath, si.srv.GetConfig())
		}
		m := si.srv.SnapshotMap()
		m["configPath"] = si.cfgPath
		return m, nil
	case "inject_smpcnt_jump":
		var p struct {
			Delta int `json:"delta"`
		}
		_ = json.Unmarshal(params, &p)
		si.srv.InjectSmpCntJump(p.Delta)
		return si.srv.StateView(), nil
	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.srv.ApplyGovernance(g)
		if si.cfgPath != "" {
			_ = saveServerConfig(si.cfgPath, si.srv.GetConfig())
		}
		m := si.srv.SnapshotMap()
		m["configPath"] = si.cfgPath
		return m, nil
	case "reset_stats":
		si.srv.ResetStats()
		m := si.srv.SnapshotMap()
		m["configPath"] = si.cfgPath
		return m, nil
	case "reset_config":
		def := DefaultServerConfig()
		si.srv.ApplyConfig(def)
		if si.cfgPath != "" {
			_ = saveServerConfig(si.cfgPath, si.srv.GetConfig())
		}
		return si.srv.GetConfig(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 SV 服务端指令: %s", "Unknown SV server command: %s"), method)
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
			"view":   ci.cli.StateView(),
		}, nil
	case "reset_stats":
		ci.cli.ResetStats()
		return ci.cli.StateView(), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 SV 客户端指令: %s", "Unknown SV client command: %s"), method)
	}
}
