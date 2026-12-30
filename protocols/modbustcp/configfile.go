package modbustcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"

	"protosim/core"
)

const (
	ServerConfigFileName = "modbus-tcp-server.json"
	MinRowCount          = 1
	MaxRowCount          = 500
	DefaultRowCount      = 50
)

// ServerFileConfig is the on-disk JSON schema for Modbus-TCP server configuration.
type ServerFileConfig struct {
	Version         int                                  `json:"version"`
	Server          ServerConfig                         `json:"server"`
	DefaultRowCount int                                  `json:"defaultRowCount"`
	Slaves          []int                                `json:"slaves"`
	Ranges          map[string]map[TableType]AddressRange `json:"ranges"`
	DeviceIDs       map[string]DeviceIDConfig            `json:"deviceIds"`
}

// DefaultServerFileConfig returns the default configuration written on first server launch.
func DefaultServerFileConfig() ServerFileConfig {
	s := NewSlaveData(1)
	return ServerFileConfig{
		Version:         1,
		Server:          DefaultServerConfig(),
		DefaultRowCount: DefaultRowCount,
		Slaves:          []int{1},
		Ranges: map[string]map[TableType]AddressRange{
			"1": s.GetRanges(),
		},
		DeviceIDs: map[string]DeviceIDConfig{
			"1": s.GetDeviceID(),
		},
	}
}

func clampRowCount(n int) int {
	if n < MinRowCount {
		return MinRowCount
	}
	if n > MaxRowCount {
		return MaxRowCount
	}
	return n
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
	if fc.DefaultRowCount <= 0 {
		fc.DefaultRowCount = DefaultRowCount
	} else {
		fc.DefaultRowCount = clampRowCount(fc.DefaultRowCount)
	}

	seen := make(map[int]bool, len(fc.Slaves))
	slaves := make([]int, 0, len(fc.Slaves))
	for _, id := range fc.Slaves {
		if id < 0 || id > 255 || seen[id] {
			continue
		}
		seen[id] = true
		slaves = append(slaves, id)
	}
	if len(slaves) == 0 {
		slaves = []int{1}
	}
	sort.Ints(slaves)
	fc.Slaves = slaves

	if fc.Ranges == nil {
		fc.Ranges = make(map[string]map[TableType]AddressRange)
	}
	if fc.DeviceIDs == nil {
		fc.DeviceIDs = make(map[string]DeviceIDConfig)
	}
}

func marshalServerFileConfig(fc ServerFileConfig) ([]byte, error) {
	fc.normalize()
	data, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := DefaultServerFileConfig()
	// Reset collections that should reflect the file if provided.
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析配置文件失败: %w", "Failed to parse config file: %w"), err)
	}
	if _, ok := probe["slaves"]; ok {
		fc.Slaves = nil
	}
	if _, ok := probe["ranges"]; ok {
		fc.Ranges = make(map[string]map[TableType]AddressRange)
	}
	if _, ok := probe["deviceIds"]; ok {
		fc.DeviceIDs = make(map[string]DeviceIDConfig)
	}
	if err := json.Unmarshal(data, &fc); err != nil {
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析配置文件失败: %w", "Failed to parse config file: %w"), err)
	}
	fc.normalize()
	return fc, nil
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if path == "" {
		return errors.New(core.Tr("配置文件路径不能为空", "Config file path cannot be empty"))
	}
	data, err := marshalServerFileConfig(fc)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf(core.Tr("创建配置目录失败: %w", "Failed to create config directory: %w"), err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf(core.Tr("写入配置文件失败: %w", "Failed to write config file: %w"), err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		if werr := os.WriteFile(path, data, 0o644); werr != nil {
			return fmt.Errorf(core.Tr("保存配置文件失败: %w", "Failed to save config file: %w"), werr)
		}
	}
	return nil
}

func (si *serverInstance) buildFileConfig() ServerFileConfig {
	ids := si.store.ListIDs()
	ranges := make(map[string]map[TableType]AddressRange, len(ids))
	devIDs := make(map[string]DeviceIDConfig, len(ids))
	for _, id := range ids {
		key := strconv.Itoa(int(id))
		if s, ok := si.store.Get(id); ok {
			ranges[key] = s.GetRanges()
			devIDs[key] = s.GetDeviceID()
		}
	}
	si.cfgMu.RLock()
	rowCount := si.defaultRowCount
	si.cfgMu.RUnlock()

	fc := ServerFileConfig{
		Version:         1,
		Server:          si.server.GetConfig(),
		DefaultRowCount: rowCount,
		Slaves:          uint8sToInts(ids),
		Ranges:          ranges,
		DeviceIDs:       devIDs,
	}
	fc.normalize()
	return fc
}

func (si *serverInstance) applyFileConfig(fc ServerFileConfig) {
	fc.normalize()
	si.server.ApplyConfig(fc.Server)

	si.cfgMu.Lock()
	si.defaultRowCount = fc.DefaultRowCount
	si.cfgMu.Unlock()

	for _, id := range fc.Slaves {
		si.store.GetOrCreate(uint8(id))
	}
	for k, tblRanges := range fc.Ranges {
		id, err := strconv.Atoi(k)
		if err != nil || id < 0 || id > 255 {
			continue
		}
		s := si.store.GetOrCreate(uint8(id))
		for tbl, r := range tblRanges {
			if r.Start <= r.End {
				_ = s.SetRange(tbl, r.Start, r.End)
			}
		}
	}
	for k, dev := range fc.DeviceIDs {
		id, err := strconv.Atoi(k)
		if err != nil || id < 0 || id > 255 || len(dev.Objects) == 0 {
			continue
		}
		si.store.GetOrCreate(uint8(id)).SetDeviceID(dev)
	}
}

func (si *serverInstance) persistConfig() error {
	si.cfgMu.RLock()
	path := si.configPath
	si.cfgMu.RUnlock()
	if path == "" {
		return nil
	}
	return saveServerFileConfig(path, si.buildFileConfig())
}
