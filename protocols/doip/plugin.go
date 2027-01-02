package doip

import (
	"encoding/binary"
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
		Name:        "DoIP / UDS",
		Description: "车载以太网诊断协议（ISO 13400-2 DoIP + ISO 14229-1 UDS，TCP/UDP 13400 + 可选 TLS 0x03，车辆发现、路由激活、存活检查、多 ECU 会话/安全访问/DID/DTC/例程/刷写）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "ISO 13400-2 / 14229-1",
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
	if role != core.RoleServer {
		return nil, fmt.Errorf(core.Tr("不支持的角色: %s", "Unsupported role: %s"), role)
	}
	fc := DefaultServerFileConfig()
	fc.Server.normalize()
	return json.MarshalIndent(fc, "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	switch role {
	case core.RoleServer:
		s := NewServer(host)
		si := &serverInstance{host: host, server: s}
		if host != nil {
			if dir := host.ConfigDir(); dir != "" {
				cdir := filepath.Join(dir, DefaultCertsDirName)
				p := filepath.Join(dir, ServerConfigFileName)
				si.defPath = p
				si.cfgPath = p
				cfg := s.GetConfig()
				cfg.CertDir = cdir
				if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
					_ = saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: cfg})
					s.ApplyConfig(cfg)
				} else if err == nil {
					if fc, lerr := loadServerFileConfig(p); lerr == nil {
						if fc.Server.CertDir == "" {
							fc.Server.CertDir = cdir
						}
						s.ApplyConfig(fc.Server)
					} else {
						s.logSys("ERROR", core.Tr("读取 DoIP 配置失败: ", "Failed to read DoIP config: ")+lerr.Error(), true)
					}
				}
			}
		}
		return si, nil
	case core.RoleClient:
		return &clientInstance{client: NewClient(host)}, nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的角色: %s", "Unsupported role: %s"), role)
	}
}

type serverInstance struct {
	host    core.Host
	server  *Server
	cfgMu   sync.RWMutex
	cfgPath string
	defPath string
}

func (si *serverInstance) persist() error {
	si.cfgMu.RLock()
	p := si.cfgPath
	si.cfgMu.RUnlock()
	if p == "" {
		return nil
	}
	return saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: si.server.GetConfig()})
}

func (si *serverInstance) snapshot() map[string]any {
	m := si.server.SnapshotMap()
	si.cfgMu.RLock()
	m["configPath"] = si.cfgPath
	m["defaultConfigPath"] = si.defPath
	si.cfgMu.RUnlock()
	return m
}

func (si *serverInstance) Start(raw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(raw) > 0 && string(raw) != "{}" {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
	}
	if cfg.CertDir == "" && si.host != nil && si.host.ConfigDir() != "" {
		cfg.CertDir = filepath.Join(si.host.ConfigDir(), DefaultCertsDirName)
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	_ = si.persist()
	return nil
}

func (si *serverInstance) Stop() error { return si.server.Stop() }

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return si.snapshot(), nil

	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		if cfg.CertDir == "" && si.host != nil && si.host.ConfigDir() != "" {
			cfg.CertDir = filepath.Join(si.host.ConfigDir(), DefaultCertsDirName)
		}
		si.server.ApplyConfig(cfg)
		if err := si.persist(); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "save_config_file":
		var p struct {
			Path   string        `json:"path"`
			Config *ServerConfig `json:"config,omitempty"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Config != nil {
			si.server.ApplyConfig(*p.Config)
		}
		si.cfgMu.RLock()
		target := p.Path
		if target == "" {
			target = si.cfgPath
		}
		si.cfgMu.RUnlock()
		if err := saveServerFileConfig(target, ServerFileConfig{Version: 1, Server: si.server.GetConfig()}); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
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
		fc, err := loadServerFileConfig(target)
		if err != nil {
			return nil, err
		}
		si.server.ApplyConfig(fc.Server)
		si.cfgMu.Lock()
		si.cfgPath = target
		si.cfgMu.Unlock()
		return si.snapshot(), nil

	case "reset_config":
		def := DefaultServerConfig()
		if si.host != nil && si.host.ConfigDir() != "" {
			def.CertDir = filepath.Join(si.host.ConfigDir(), DefaultCertsDirName)
		}
		si.server.ApplyConfig(def)
		_ = si.persist()
		return si.snapshot(), nil

	case "save_governance":
		var g core.GovernanceConfig
		if err := json.Unmarshal(params, &g); err != nil {
			return nil, err
		}
		si.server.ApplyGovernance(g)
		_ = si.persist()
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

	case "alive_check_all":
		sent := si.server.SendAliveCheckAll()
		return map[string]any{"sent": sent}, nil

	case "set_did":
		var p struct {
			ECU   string `json:"ecu"`
			DID   string `json:"did"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.SetDID(p.ECU, p.DID, p.Value); err != nil {
			return nil, err
		}
		_ = si.persist()
		return si.snapshot(), nil

	case "upsert_ecu":
		var ec ECUConfig
		if err := json.Unmarshal(params, &ec); err != nil {
			return nil, err
		}
		if err := si.server.UpsertECU(ec); err != nil {
			return nil, err
		}
		_ = si.persist()
		return si.snapshot(), nil

	case "upsert_dtc":
		var p struct {
			ECU string    `json:"ecu"`
			DTC DTCConfig `json:"dtc"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.AddOrUpdateDTC(p.ECU, p.DTC); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	case "clear_dtc":
		var p struct {
			ECU string `json:"ecu"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.server.ClearECUDTCs(p.ECU); err != nil {
			return nil, err
		}
		return si.snapshot(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 DoIP 服务端指令: %s", "Unknown DoIP server command: %s"), method)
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
		return map[string]any{
			"config": ci.client.GetConfig(),
			"status": ci.client.Status(),
			"polls":  ci.client.ListPolls(),
		}, nil

	case "reconnect":
		if err := ci.client.Reconnect(); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil

	case "udp_discover":
		var p struct {
			Mode      string `json:"mode"`   // "all" | "eid" | "vin"
			Filter    string `json:"filter"` // EID hex or VIN
			Host      string `json:"host"`
			Port      int    `json:"port"`
			TimeoutMs int    `json:"timeoutMs"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.UDPDiscoverWithFilter(p.Mode, p.Filter, p.Host, p.Port, p.TimeoutMs)

	case "udp_entity_status":
		var p struct {
			Host      string `json:"host"`
			Port      int    `json:"port"`
			TimeoutMs int    `json:"timeoutMs"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.UDPEntityStatus(p.Host, p.Port, p.TimeoutMs)

	case "udp_power_mode":
		var p struct {
			Host      string `json:"host"`
			Port      int    `json:"port"`
			TimeoutMs int    `json:"timeoutMs"`
		}
		_ = json.Unmarshal(params, &p)
		return ci.client.UDPPowerMode(p.Host, p.Port, p.TimeoutMs)

	case "routing_activation":
		var p struct {
			ActivationType uint8 `json:"activationType"`
		}
		_ = json.Unmarshal(params, &p)
		if err := ci.client.RoutingActivation(p.ActivationType); err != nil {
			return nil, err
		}
		return ci.client.Status(), nil

	case "uds_session":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			Session    uint8  `json:"session"`
			Suppress   bool   `json:"suppress"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		sf := p.Session
		if p.Suppress {
			sf |= UDSSuppressPosRspMask
		}
		return ci.client.SendUDS(p.TargetAddr, []byte{SIDSessionControl, sf}, p.Suppress)

	case "uds_ecu_reset":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			ResetType  uint8  `json:"resetType"`
			Suppress   bool   `json:"suppress"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		sf := p.ResetType
		if p.Suppress {
			sf |= UDSSuppressPosRspMask
		}
		return ci.client.SendUDS(p.TargetAddr, []byte{SIDECUReset, sf}, p.Suppress)

	case "uds_clear_dtc":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			GroupHex   string `json:"groupHex"`
		}
		_ = json.Unmarshal(params, &p)
		if strings.TrimSpace(p.GroupHex) == "" {
			p.GroupHex = "FFFFFF"
		}
		g, err := ParseHexExact(p.GroupHex, 3)
		if err != nil {
			return nil, err
		}
		return ci.client.SendUDS(p.TargetAddr, append([]byte{SIDClearDTC}, g...), false)

	case "uds_read_dtc":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			SubFunc    uint8  `json:"subFunc"`
			StatusMask uint8  `json:"statusMask"`
			DTCHex     string `json:"dtcHex"`
			RecordNo   uint8  `json:"recordNo"`
		}
		_ = json.Unmarshal(params, &p)
		if p.SubFunc == 0 {
			p.SubFunc = DTCSubListByMask
		}
		if p.StatusMask == 0 {
			p.StatusMask = 0xFF
		}
		var uds []byte
		switch p.SubFunc {
		case DTCSubCountByMask, DTCSubListByMask:
			uds = []byte{SIDReadDTC, p.SubFunc, p.StatusMask}
		case DTCSubSnapshotByDTC:
			b, err := ParseHexExact(p.DTCHex, 3)
			if err != nil {
				return nil, err
			}
			rn := p.RecordNo
			if rn == 0 {
				rn = 1
			}
			uds = []byte{SIDReadDTC, p.SubFunc, b[0], b[1], b[2], rn}
		case DTCSubSupportedDTC:
			uds = []byte{SIDReadDTC, p.SubFunc}
		default:
			uds = []byte{SIDReadDTC, p.SubFunc, p.StatusMask}
		}
		return ci.client.SendUDS(p.TargetAddr, uds, false)

	case "uds_read_did":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			DID        string `json:"did"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		did := parseUint16Hex(p.DID, 0xF190)
		return ci.client.SendUDS(p.TargetAddr, []byte{SIDReadDID, byte(did >> 8), byte(did)}, false)

	case "uds_write_did":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			DID        string `json:"did"`
			Value      string `json:"value"`
			Encoding   string `json:"encoding"` // "ascii" | "hex" | "uint16"
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		did := parseUint16Hex(p.DID, 0)
		valBytes := encodeDIDBytes(DIDConfig{Encoding: p.Encoding, Value: p.Value})
		uds := append([]byte{SIDWriteDID, byte(did >> 8), byte(did)}, valBytes...)
		return ci.client.SendUDS(p.TargetAddr, uds, false)

	case "uds_security_unlock":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			Level      uint8  `json:"level"`
		}
		_ = json.Unmarshal(params, &p)
		if p.Level == 0 {
			p.Level = 1
		}
		return ci.client.SecurityAccessUnlock(p.TargetAddr, p.Level)

	case "uds_security_raw":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			SubFunc    uint8  `json:"subFunc"`
			DataHex    string `json:"dataHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		data, err := core.ParseHexString(p.DataHex)
		if err != nil {
			return nil, err
		}
		uds := append([]byte{SIDSecurityAccess, p.SubFunc}, data...)
		return ci.client.SendUDS(p.TargetAddr, uds, false)

	case "uds_routine":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			SubFunc    uint8  `json:"subFunc"`
			RID        string `json:"rid"`
			OptionHex  string `json:"optionHex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.SubFunc == 0 {
			p.SubFunc = RoutineStart
		}
		rid := parseUint16Hex(p.RID, 0x0201)
		opt, err := core.ParseHexString(p.OptionHex)
		if err != nil {
			return nil, err
		}
		uds := append([]byte{SIDRoutineControl, p.SubFunc, byte(rid >> 8), byte(rid)}, opt...)
		return ci.client.SendUDS(p.TargetAddr, uds, false)

	case "uds_download_demo":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			AddrHex    string `json:"addrHex"`
			DataHex    string `json:"dataHex"`
		}
		_ = json.Unmarshal(params, &p)
		if strings.TrimSpace(p.AddrHex) == "" {
			p.AddrHex = "00010000"
		}
		addrBytes, err := ParseHexExact(p.AddrHex, 4)
		if err != nil {
			return nil, err
		}
		dataBytes, err := core.ParseHexString(p.DataHex)
		if err != nil {
			return nil, err
		}
		if len(dataBytes) == 0 {
			dataBytes = []byte{0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE}
		}
		var sz [4]byte
		binary.BigEndian.PutUint32(sz[:], uint32(len(dataBytes)))
		rd := append([]byte{SIDRequestDownload, 0x00, 0x44}, addrBytes...)
		rd = append(rd, sz[:]...)
		r1, err := ci.client.SendUDS(p.TargetAddr, rd, false)
		if err != nil || !r1.Positive {
			return map[string]any{"step": "0x34", "requestDownload": r1}, err
		}
		td := append([]byte{SIDTransferData, 0x01}, dataBytes...)
		r2, err := ci.client.SendUDS(p.TargetAddr, td, false)
		if err != nil || !r2.Positive {
			return map[string]any{"step": "0x36", "requestDownload": r1, "transferData": r2}, err
		}
		r3, err := ci.client.SendUDS(p.TargetAddr, []byte{SIDTransferExit}, false)
		return map[string]any{"step": "done", "requestDownload": r1, "transferData": r2, "transferExit": r3, "bytesTransferred": len(dataBytes)}, err

	case "uds_tester_present":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			Suppress   bool   `json:"suppress"`
		}
		_ = json.Unmarshal(params, &p)
		sf := uint8(0x00)
		if p.Suppress {
			sf |= UDSSuppressPosRspMask
		}
		return ci.client.SendUDS(p.TargetAddr, []byte{SIDTesterPresent, sf}, p.Suppress)

	case "uds_dtc_setting":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			Enable     bool   `json:"enable"`
			Suppress   bool   `json:"suppress"`
		}
		_ = json.Unmarshal(params, &p)
		sf := uint8(DTCSettingOff)
		if p.Enable {
			sf = DTCSettingOn
		}
		if p.Suppress {
			sf |= UDSSuppressPosRspMask
		}
		return ci.client.SendUDS(p.TargetAddr, []byte{SIDControlDTC, sf}, p.Suppress)

	case "send_raw_uds":
		var p struct {
			TargetAddr string `json:"targetAddr"`
			Hex        string `json:"hex"`
			Suppress   bool   `json:"suppress"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		b, err := core.ParseHexString(p.Hex)
		if err != nil {
			return nil, err
		}
		return ci.client.SendUDS(p.TargetAddr, b, p.Suppress)

	case "send_raw_doip":
		var p struct {
			Hex string `json:"hex"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRawDoIP(p.Hex)

	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 DoIP 客户端指令: %s", "Unknown DoIP client command: %s"), method)
	}
}
