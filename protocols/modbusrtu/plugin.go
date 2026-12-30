package modbusrtu

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"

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
	return marshalServerFileConfig(DefaultServerFileConfig())
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		store := modbustcp.NewDataStore()
		srv := NewServer(host, store)
		si := &serverInstance{
			host:   host,
			server: srv,
			store:  store,
			rowCnt: DefaultRowCount,
		}
		if dir := host.ConfigDir(); dir != "" {
			defaultPath := filepath.Join(dir, ServerConfigFileName)
			si.defaultConfigPath = defaultPath
			si.configPath = defaultPath
			if _, err := os.Stat(defaultPath); errors.Is(err, os.ErrNotExist) {
				if werr := si.persist(); werr != nil {
					si.server.logSys("ERROR", fmt.Sprintf(core.Tr("写入默认配置文件失败 (%s): %v", "Failed to write default config file (%s): %v"), defaultPath, werr), true)
				} else {
					si.server.logSys("CONFIG", fmt.Sprintf(core.Tr("已生成默认配置文件: %s", "Generated default config file: %s"), defaultPath), false)
				}
			} else if err == nil {
				fc, lerr := loadServerFileConfig(defaultPath)
				if lerr != nil {
					si.server.logSys("ERROR", fmt.Sprintf(core.Tr("加载配置文件失败，已保留默认配置 (%s): %v", "Failed to load config file; keeping defaults (%s): %v"), defaultPath, lerr), true)
				} else {
					si.applyFileConfig(fc)
					si.server.logSys("CONFIG", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), defaultPath), false)
				}
			}
		}
		return si, nil
	}
	return &clientInstance{client: NewClient(host)}, nil
}

func uint8sToInts(src []uint8) []int {
	out := make([]int, len(src))
	for i, v := range src {
		out[i] = int(v)
	}
	return out
}

type serverInstance struct {
	host              core.Host
	server            *Server
	store             *modbustcp.DataStore
	cfgMu             sync.RWMutex
	defaultConfigPath string
	configPath        string
	rowCnt            int
}

func (si *serverInstance) buildFileConfig() ServerFileConfig {
	slaves := si.store.ListIDs()
	sInts := uint8sToInts(slaves)
	ranges := make(map[string]map[modbustcp.TableType]modbustcp.AddressRange, len(slaves))
	devIDs := make(map[string]modbustcp.DeviceIDConfig, len(slaves))
	for _, id := range slaves {
		key := strconv.Itoa(int(id))
		if sd, ok := si.store.Get(id); ok && sd != nil {
			ranges[key] = sd.GetRanges()
			devIDs[key] = sd.GetDeviceID()
		}
	}
	si.cfgMu.RLock()
	rc := si.rowCnt
	si.cfgMu.RUnlock()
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
	si.cfgMu.Lock()
	si.rowCnt = fc.DefaultRowCount
	si.cfgMu.Unlock()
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

func (si *serverInstance) persist() error {
	si.cfgMu.RLock()
	p := si.configPath
	si.cfgMu.RUnlock()
	if p == "" {
		return nil
	}
	return saveServerFileConfig(p, si.buildFileConfig())
}

func (si *serverInstance) Start(raw json.RawMessage) error {
	cfg := si.server.GetConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 Modbus-RTU 服务端配置失败: %w", "Failed to parse Modbus-RTU server config: %w"), err)
		}
	}
	if err := si.server.Start(cfg); err != nil {
		return err
	}
	if err := si.persist(); err != nil {
		si.server.logSys("ERROR", fmt.Sprintf(core.Tr("保存配置文件失败: %v", "Failed to save config file: %v"), err), true)
	}
	return nil
}

func (si *serverInstance) Stop() error {
	return si.server.Stop()
}

func validateUnitID(unitID uint8) error {
	if unitID < 1 || unitID > 247 {
		return errors.New(core.Tr("Modbus-RTU 从站地址必须在 1–247 之间", "Modbus-RTU slave address must be between 1 and 247"))
	}
	return nil
}

func (si *serverInstance) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		slaves := si.store.ListIDs()
		ranges := make(map[uint8]map[modbustcp.TableType]modbustcp.AddressRange, len(slaves))
		for _, id := range slaves {
			if sd, ok := si.store.Get(id); ok && sd != nil {
				ranges[id] = sd.GetRanges()
			}
		}
		si.cfgMu.RLock()
		cfgPath := si.configPath
		defPath := si.defaultConfigPath
		rc := si.rowCnt
		si.cfgMu.RUnlock()
		if rc <= 0 {
			rc = DefaultRowCount
		}
		cfg := si.server.GetConfig()
		return map[string]any{
			"config":            cfg,
			"configPath":        cfgPath,
			"defaultConfigPath": defPath,
			"defaultRowCount":   rc,
			"minRowCount":       MinRowCount,
			"maxRowCount":       MaxRowCount,
			"stats":             si.server.Stats(),
			"slaves":            uint8sToInts(slaves),
			"ranges":            ranges,
			"specFrameGapMs":    float64(SpecFrameGap(cfg.SerialConfig).Microseconds()) / 1000.0,
		}, nil

	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.server.ApplyConfig(cfg)
		if err := si.persist(); err != nil {
			return nil, err
		}
		return si.server.GetConfig(), nil

	case "set_default_row_count":
		var p struct {
			RowCount int `json:"rowCount"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if p.RowCount < MinRowCount || p.RowCount > MaxRowCount {
			return nil, fmt.Errorf(core.Tr("行数超出允许范围 (%d..%d): %d", "Row count out of allowed range (%d..%d): %d"), MinRowCount, MaxRowCount, p.RowCount)
		}
		si.cfgMu.Lock()
		si.rowCnt = p.RowCount
		si.cfgMu.Unlock()
		if err := si.persist(); err != nil {
			return nil, err
		}
		return map[string]any{"rowCount": p.RowCount}, nil

	case "save_config_file":
		var p struct {
			Path   string        `json:"path"`
			Config *ServerConfig `json:"config,omitempty"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		if p.Config != nil {
			si.server.ApplyConfig(*p.Config)
		}
		si.cfgMu.RLock()
		target := si.configPath
		si.cfgMu.RUnlock()
		if p.Path != "" {
			target = p.Path
		}
		if err := saveServerFileConfig(target, si.buildFileConfig()); err != nil {
			return nil, err
		}
		si.cfgMu.Lock()
		si.configPath = target
		si.cfgMu.Unlock()
		si.server.logSys("CONFIG", fmt.Sprintf(core.Tr("已保存配置文件: %s", "Saved config file: %s"), target), false)
		return map[string]any{"configPath": target}, nil

	case "load_config_file":
		var p struct {
			Path string `json:"path"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, err
			}
		}
		si.cfgMu.RLock()
		target := si.configPath
		si.cfgMu.RUnlock()
		if p.Path != "" {
			target = p.Path
		}
		fc, err := loadServerFileConfig(target)
		if err != nil {
			return nil, err
		}
		si.applyFileConfig(fc)
		si.cfgMu.Lock()
		si.configPath = target
		si.cfgMu.Unlock()
		si.server.logSys("CONFIG", fmt.Sprintf(core.Tr("已加载配置文件: %s", "Loaded config file: %s"), target), false)
		return si.Invoke("get_snapshot", nil)

	case "reset_config_path":
		si.cfgMu.RLock()
		defPath := si.defaultConfigPath
		si.cfgMu.RUnlock()
		if defPath == "" {
			return nil, errors.New(core.Tr("当前环境未设置默认配置文件路径", "Default config file path is not set in current environment"))
		}
		if _, err := os.Stat(defPath); errors.Is(err, os.ErrNotExist) {
			if err := saveServerFileConfig(defPath, DefaultServerFileConfig()); err != nil {
				return nil, err
			}
		}
		fc, err := loadServerFileConfig(defPath)
		if err != nil {
			return nil, err
		}
		si.applyFileConfig(fc)
		si.cfgMu.Lock()
		si.configPath = defPath
		si.cfgMu.Unlock()
		si.server.logSys("CONFIG", fmt.Sprintf(core.Tr("已恢复默认配置文件: %s", "Restored default config file: %s"), defPath), false)
		return si.Invoke("get_snapshot", nil)

	case "list_slaves":
		return uint8sToInts(si.store.ListIDs()), nil

	case "add_slave":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := validateUnitID(p.UnitID); err != nil {
			return nil, err
		}
		si.store.Add(p.UnitID)
		if err := si.persist(); err != nil {
			return nil, err
		}
		return uint8sToInts(si.store.ListIDs()), nil

	case "remove_slave":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := validateUnitID(p.UnitID); err != nil {
			return nil, err
		}
		if err := si.store.Remove(p.UnitID); err != nil {
			return nil, err
		}
		if err := si.persist(); err != nil {
			return nil, err
		}
		return uint8sToInts(si.store.ListIDs()), nil

	case "set_range":
		var p struct {
			UnitID uint8               `json:"unitId"`
			Table  modbustcp.TableType `json:"table"`
			Start  uint16              `json:"start"`
			End    uint16              `json:"end"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := validateUnitID(p.UnitID); err != nil {
			return nil, err
		}
		s := si.store.GetOrCreate(p.UnitID)
		if err := s.SetRange(p.Table, p.Start, p.End); err != nil {
			return nil, err
		}
		if err := si.persist(); err != nil {
			return nil, err
		}
		return s.GetRanges(), nil

	case "get_ranges":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := validateUnitID(p.UnitID); err != nil {
			return nil, err
		}
		return si.store.GetOrCreate(p.UnitID).GetRanges(), nil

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
		if err := validateUnitID(p.UnitID); err != nil {
			return nil, err
		}
		if p.Count <= 0 {
			si.cfgMu.RLock()
			p.Count = si.rowCnt
			si.cfgMu.RUnlock()
			if p.Count <= 0 {
				p.Count = DefaultRowCount
			}
		}
		p.Count = clampRowCount(p.Count)
		sd := si.store.GetOrCreate(p.UnitID)
		return map[string]any{
			"rows":  sd.ReadRowsDirect(p.Table, p.Start, p.Count),
			"range": sd.GetRanges()[p.Table],
		}, nil

	case "write_cells":
		var p struct {
			UnitID uint8               `json:"unitId"`
			Table  modbustcp.TableType `json:"table"`
			Cells  []struct {
				Address uint16  `json:"address"`
				Value   *uint16 `json:"value,omitempty"`
				Label   *string `json:"label,omitempty"`
			} `json:"cells"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := validateUnitID(p.UnitID); err != nil {
			return nil, err
		}
		sd := si.store.GetOrCreate(p.UnitID)
		for _, c := range p.Cells {
			if c.Value != nil {
				sd.SetCellDirect(p.Table, c.Address, *c.Value)
			}
			if c.Label != nil {
				sd.SetLabel(p.Table, c.Address, *c.Label)
			}
		}
		return map[string]any{"ok": true}, nil

	case "get_device_id":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := validateUnitID(p.UnitID); err != nil {
			return nil, err
		}
		return si.store.GetOrCreate(p.UnitID).GetDeviceID(), nil

	case "set_device_id":
		var p struct {
			UnitID   uint8                    `json:"unitId"`
			DeviceID modbustcp.DeviceIDConfig `json:"deviceId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := validateUnitID(p.UnitID); err != nil {
			return nil, err
		}
		si.store.GetOrCreate(p.UnitID).SetDeviceID(p.DeviceID)
		if err := si.persist(); err != nil {
			return nil, err
		}
		return si.store.GetOrCreate(p.UnitID).GetDeviceID(), nil

	case "load_demo":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := validateUnitID(p.UnitID); err != nil {
			return nil, err
		}
		modbustcp.SeedDemoSlave(si.store.GetOrCreate(p.UnitID))
		si.server.emitData()
		return map[string]any{"ok": true}, nil

	case "clear_slave":
		var p struct {
			UnitID uint8 `json:"unitId"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		if err := validateUnitID(p.UnitID); err != nil {
			return nil, err
		}
		sd := si.store.GetOrCreate(p.UnitID)
		sd.ImportSnapshot(modbustcp.SlaveSnapshot{UnitID: p.UnitID, Ranges: sd.GetRanges(), DeviceID: sd.GetDeviceID()})
		si.server.emitData()
		return map[string]any{"ok": true}, nil

	case "export_data":
		return si.store.ExportAll(), nil

	case "import_data":
		var snaps []modbustcp.SlaveSnapshot
		if err := json.Unmarshal(params, &snaps); err != nil {
			return nil, err
		}
		if err := si.store.ImportAll(snaps); err != nil {
			return nil, err
		}
		si.server.emitData()
		return uint8sToInts(si.store.ListIDs()), nil

	case "set_fault_rules":
		var rules []modbustcp.FaultRule
		if err := json.Unmarshal(params, &rules); err != nil {
			return nil, err
		}
		cfg := si.server.GetConfig()
		cfg.FaultRules = rules
		si.server.ApplyConfig(cfg)
		if err := si.persist(); err != nil {
			return nil, err
		}
		return cfg.FaultRules, nil

	case "set_sim_rules":
		var rules []modbustcp.SimRule
		if err := json.Unmarshal(params, &rules); err != nil {
			return nil, err
		}
		cfg := si.server.GetConfig()
		cfg.SimRules = rules
		si.server.ApplyConfig(cfg)
		if err := si.persist(); err != nil {
			return nil, err
		}
		return cfg.SimRules, nil

	case "clear_stats":
		si.server.ClearCounters()
		return si.server.Stats(), nil

	default:
		return nil, fmt.Errorf(core.Tr("未知 Modbus-RTU 服务端指令: %s", "Unknown Modbus-RTU server command: %s"), method)
	}
}

type clientInstance struct{ client *Client }

func (ci *clientInstance) Start(raw json.RawMessage) error {
	cfg := ci.client.GetConfig()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf(core.Tr("解析 Modbus-RTU 客户端配置失败: %w", "Failed to parse Modbus-RTU client config: %w"), err)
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
	case "set_poll_tasks", "set_polls":
		var tasks []PollTask
		if err := json.Unmarshal(params, &tasks); err != nil {
			return nil, err
		}
		return ci.client.SetPolls(tasks), nil
	case "toggle_poll_task":
		var p struct {
			ID      string `json:"id"`
			Enabled bool   `json:"enabled"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": ci.client.TogglePollTask(p.ID, p.Enabled)}, nil
	case "clear_stats":
		ci.client.ClearStats()
		return map[string]any{"ok": true}, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 Modbus-RTU 客户端指令: %s", "Unknown Modbus-RTU client command: %s"), method)
	}
}
