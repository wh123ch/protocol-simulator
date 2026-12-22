package modbusrtu

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"

	"protosim/core"
	"protosim/protocols/modbustcp"
)

func init() {
	core.Register(&factory{})
}

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "Modbus-RTU",
		Description: "Modbus Serial Line RTU 协议（真实串口 RS-232/RS-485、默认 9600 8E1、CRC16、t3.5 帧间隔、广播 0 及串口诊断功能码）",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "RTU / Serial Line V1.02",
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
	if role != core.RoleServer {
		return []byte("{}"), nil
	}
	fc := DefaultServerFileConfig()
	fc.normalize()
	return json.MarshalIndent(fc, "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		store := modbustcp.NewDataStore()
		srv := NewServer(host, store)
		si := &serverInstance{host: host, server: srv, store: store}
		if dir := host.ConfigDir(); dir != "" {
			p := dir + string(os.PathSeparator) + ServerConfigFileName
			si.cfgPath = p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				_ = saveServerFileConfig(p, si.buildFileConfig())
			} else if err == nil {
				if fc, lerr := loadServerFileConfig(p); lerr == nil {
					si.applyFileConfig(fc)
				}
			}
		}
		return si, nil
	}
	return &clientInstance{client: NewClient(host)}, nil
}

type serverInstance struct {
	host    core.Host
	server  *Server
	store   *modbustcp.DataStore
	cfgPath string
	rowCnt  int
}

func (si *serverInstance) buildFileConfig() ServerFileConfig {
	slaves := si.store.ListIDs()
	sInts := make([]int, 0, len(slaves))
	ranges := make(map[string]map[modbustcp.TableType]modbustcp.AddressRange, len(slaves))
	devIDs := make(map[string]modbustcp.DeviceIDConfig, len(slaves))
	for _, id := range slaves {
		sInts = append(sInts, int(id))
		key := strconv.Itoa(int(id))
		if sd, ok := si.store.Get(id); ok && sd != nil {
			ranges[key] = sd.GetRanges()
			devIDs[key] = sd.GetDeviceID()
		}
	}
	rc := si.rowCnt
	if rc <= 0 {
		rc = DefaultRowCount
	}
	return ServerFileConfig{
		Version:         1,
		Server:          si.server.GetConfig(),
		DefaultRowCount: rc,
		Slaves:          sInts,
		Ranges:          ranges,
		DeviceIDs:       devIDs,
	}
}

func (si *serverInstance) applyFileConfig(fc ServerFileConfig) {
	fc.normalize()
	si.server.ApplyConfig(fc.Server)
	si.rowCnt = fc.DefaultRowCount
	for _, id := range fc.Slaves {
		sd := si.store.GetOrCreate(uint8(id))
		key := strconv.Itoa(id)
		if rm, ok := fc.Ranges[key]; ok {
			for tb, ar := range rm {
				_ = sd.SetRange(tb, ar.Start, ar.End)
			}
		}
		if did, ok := fc.DeviceIDs[key]; ok {
			sd.SetDeviceID(did)
		}
	}
}

func (si *serverInstance) persist() {
	if si.cfgPath != "" {
		_ = saveServerFileConfig(si.cfgPath, si.buildFileConfig())
	}
}

func (si *serverInstance) Start(raw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("解析 Modbus-RTU 服务端配置失败: %w", err)
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	si.persist()
	return nil
}

func (si *serverInstance) Stop() error {
	return si.server.Stop()
}

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		slaves := si.store.ListIDs()
		sInts := make([]int, 0, len(slaves))
		for _, id := range slaves {
			sInts = append(sInts, int(id))
		}
		rc := si.rowCnt
		if rc <= 0 {
			rc = DefaultRowCount
		}
		return map[string]any{
			"config":          si.server.GetConfig(),
			"configPath":      si.cfgPath,
			"stats":           si.server.Stats(),
			"slaves":          sInts,
			"defaultRowCount": rc,
			"minRowCount":     MinRowCount,
			"maxRowCount":     MaxRowCount,
			"specFrameGapMs":  float64(SpecFrameGap(si.server.GetConfig().SerialConfig).Microseconds()) / 1000.0,
		}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		si.persist()
		return si.server.GetConfig(), nil
	case "save_config_file":
		si.persist()
		return map[string]any{"path": si.cfgPath}, nil
	case "reset_config":
		si.applyFileConfig(DefaultServerFileConfig())
		si.persist()
		return si.server.GetConfig(), nil
	case "set_default_row_count":
		var p struct {
			Count int `json:"count"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		si.rowCnt = clampRowCount(p.Count)
		si.persist()
		return map[string]any{"defaultRowCount": si.rowCnt}, nil
	case "add_slave":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.UnitID < 1 || p.UnitID > 247 {
			return nil, errors.New("Modbus-RTU 从站地址必须在 1–247 之间")
		}
		si.store.Add(p.UnitID)
		si.persist()
		return si.store.ListIDs(), nil
	case "remove_slave":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := si.store.Remove(p.UnitID); err != nil {
			return nil, err
		}
		si.persist()
		return si.store.ListIDs(), nil
	case "read_table":
		var p struct {
			UnitID uint8               `json:"unitId"`
			Table  modbustcp.TableType `json:"table"`
			Start  uint16              `json:"start"`
			Count  int                 `json:"count"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.Count <= 0 {
			p.Count = DefaultRowCount
		}
		p.Count = clampRowCount(p.Count)
		sd, ok := si.store.Get(p.UnitID)
		if !ok || sd == nil {
			return nil, fmt.Errorf("从站 %d 不存在", p.UnitID)
		}
		return sd.ReadRowsDirect(p.Table, p.Start, p.Count), nil
	case "write_cell":
		var p struct {
			UnitID uint8               `json:"unitId"`
			Table  modbustcp.TableType `json:"table"`
			Addr   uint16              `json:"addr"`
			Value  uint16              `json:"value"`
			Label  string              `json:"label"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		sd, ok := si.store.Get(p.UnitID)
		if !ok || sd == nil {
			return nil, fmt.Errorf("从站 %d 不存在", p.UnitID)
		}
		sd.SetCellDirect(p.Table, p.Addr, p.Value)
		if p.Label != "" {
			sd.SetLabel(p.Table, p.Addr, p.Label)
		}
		return map[string]any{"ok": true}, nil
	case "clear_stats":
		si.server.ClearCounters()
		return si.server.Stats(), nil
	default:
		return nil, fmt.Errorf("未知 Modbus-RTU 服务端指令: %s", method)
	}
}

type clientInstance struct{ client *Client }

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("解析 Modbus-RTU 客户端配置失败: %w", err)
		}
	}
	return ci.client.Start(cfg)
}

func (ci *clientInstance) Stop() error {
	return ci.client.Stop()
}

func (ci *clientInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{
			"config": ci.client.GetConfig(),
			"status": ci.client.Status(),
			"polls":  ci.client.ListPolls(),
		}, nil
	case "send_request":
		var p RequestParams
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRequest(p)
	case "send_raw":
		var p struct {
			SlaveAddr uint8  `json:"slaveAddr"`
			Hex       string `json:"hex"`
			AppendCRC bool   `json:"appendCrc"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return ci.client.SendRaw(p.SlaveAddr, p.Hex, p.AppendCRC)
	case "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil
	case "clear_stats":
		ci.client.ClearStats()
		return map[string]any{"ok": true}, nil
	default:
		return nil, fmt.Errorf("未知 Modbus-RTU 客户端指令: %s", method)
	}
}
