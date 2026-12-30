package modbusascii

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"protosim/core"
	"protosim/protocols/modbustcp"
)

const (
	ProtocolID              = "modbus-ascii"
	ServerConfigFileName    = "modbus-ascii-server.json"
	MinRowCount             = 1
	MaxRowCount             = 500
	DefaultRowCount         = 50
	DefaultBaudRate         = 9600
	DefaultDataBits         = 7
	DefaultParity           = "E"
	DefaultStopBits         = "1"
	DefaultInterCharTimeout = 1000 // Serial Line V1.02 §2.5.2.1: 1s max gap between chars
	MinInterCharTimeout     = 100
	MaxInterCharTimeout     = 10000
)

// ServerConfig holds Modbus-ASCII serial server configuration.
// Default line format per Modbus over Serial Line V1.02 §2.5.2 is 9600 7E1.
type ServerConfig struct {
	core.SerialConfig
	Transport          string                `json:"transport"` // always "serial"
	AnySlaveID         bool                  `json:"anySlaveId"`
	BroadcastEnabled   bool                  `json:"broadcastEnabled"`
	StrictUppercaseRx  bool                  `json:"strictUppercaseRx"`
	InterCharTimeoutMs int                   `json:"interCharTimeoutMs"`
	ExceptionStatus    uint8                 `json:"exceptionStatus"`
	Governance         core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	gov := core.DefaultGovernanceConfig()
	gov.MaxConnections = 1
	return ServerConfig{
		SerialConfig:       core.DefaultSerialConfig(DefaultBaudRate, DefaultDataBits, DefaultParity, DefaultStopBits, 1000),
		Transport:          "serial",
		AnySlaveID:         false,
		BroadcastEnabled:   true,
		StrictUppercaseRx:  false,
		InterCharTimeoutMs: DefaultInterCharTimeout,
		ExceptionStatus:    0x00,
		Governance:         gov,
	}
}

func clampInterCharTimeout(ms int) int {
	if ms <= 0 {
		return DefaultInterCharTimeout
	}
	if ms < MinInterCharTimeout {
		return MinInterCharTimeout
	}
	if ms > MaxInterCharTimeout {
		return MaxInterCharTimeout
	}
	return ms
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, DefaultBaudRate, DefaultDataBits, DefaultParity, DefaultStopBits, 1000)
	c.Transport = "serial"
	c.InterCharTimeoutMs = clampInterCharTimeout(c.InterCharTimeoutMs)
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ServerFileConfig is persisted as modbus-ascii-server.json inside ConfigDir().
type ServerFileConfig struct {
	Version         int                                                     `json:"version"`
	Server          ServerConfig                                            `json:"server"`
	DefaultRowCount int                                                     `json:"defaultRowCount"`
	Slaves          []int                                                   `json:"slaves"`
	Ranges          map[string]map[modbustcp.TableType]modbustcp.AddressRange `json:"ranges"`
	DeviceIDs       map[string]modbustcp.DeviceIDConfig                     `json:"deviceIds"`
}

func DefaultServerFileConfig() ServerFileConfig {
	s := modbustcp.NewSlaveData(1)
	return ServerFileConfig{
		Version:         1,
		Server:          DefaultServerConfig(),
		DefaultRowCount: DefaultRowCount,
		Slaves:          []int{1},
		Ranges:          map[string]map[modbustcp.TableType]modbustcp.AddressRange{"1": s.GetRanges()},
		DeviceIDs:       map[string]modbustcp.DeviceIDConfig{"1": s.GetDeviceID()},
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
	seen := make(map[int]bool)
	var list []int
	for _, id := range fc.Slaves {
		if id >= 1 && id <= 247 && !seen[id] {
			seen[id] = true
			list = append(list, id)
		}
	}
	if len(list) == 0 {
		list = []int{1}
	}
	sort.Ints(list)
	fc.Slaves = list
	if fc.Ranges == nil {
		fc.Ranges = make(map[string]map[modbustcp.TableType]modbustcp.AddressRange)
	}
	if fc.DeviceIDs == nil {
		fc.DeviceIDs = make(map[string]modbustcp.DeviceIDConfig)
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
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析配置文件失败: %w", "Failed to parse config file: %w"), err)
	}
	if _, ok := probe["slaves"]; ok {
		fc.Slaves = nil
	}
	if _, ok := probe["ranges"]; ok {
		fc.Ranges = make(map[string]map[modbustcp.TableType]modbustcp.AddressRange)
	}
	if _, ok := probe["deviceIds"]; ok {
		fc.DeviceIDs = make(map[string]modbustcp.DeviceIDConfig)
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
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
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

// ClientConfig holds Modbus-ASCII master serial line settings.
type ClientConfig struct {
	core.SerialConfig
	Transport          string `json:"transport"` // always "serial"
	DefaultSlaveAddr   uint8  `json:"defaultSlaveAddr"`
	Retries            int    `json:"retries"`
	InterCharTimeoutMs int    `json:"interCharTimeoutMs"`
	StrictUppercaseRx  bool   `json:"strictUppercaseRx"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig:       core.DefaultSerialConfig(DefaultBaudRate, DefaultDataBits, DefaultParity, DefaultStopBits, 1000),
		Transport:          "serial",
		DefaultSlaveAddr:   1,
		Retries:            1,
		InterCharTimeoutMs: DefaultInterCharTimeout,
		StrictUppercaseRx:  false,
	}
}

func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, DefaultBaudRate, DefaultDataBits, DefaultParity, DefaultStopBits, 1000)
	c.Transport = "serial"
	if c.DefaultSlaveAddr > 247 {
		c.DefaultSlaveAddr = 1
	}
	if c.Retries < 0 {
		c.Retries = 0
	} else if c.Retries > 10 {
		c.Retries = 10
	}
	c.InterCharTimeoutMs = clampInterCharTimeout(c.InterCharTimeoutMs)
}
