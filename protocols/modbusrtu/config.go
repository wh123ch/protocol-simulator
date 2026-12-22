package modbusrtu

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"

	"protosim/core"
	"protosim/protocols/modbustcp"
)

const (
	ProtocolID           = "modbus-rtu"
	ServerConfigFileName = "modbus-rtu-server.json"
	MinRowCount          = 1
	MaxRowCount          = 500
	DefaultRowCount      = 50
)

// ServerConfig holds Modbus-RTU serial server configuration.
// Default line format per Modbus over Serial Line V1.02 §2.5.1 is 9600 8E1.
type ServerConfig struct {
	core.SerialConfig
	Transport        string `json:"transport"` // always "serial"
	AnySlaveID       bool   `json:"anySlaveId"`
	BroadcastEnabled bool   `json:"broadcastEnabled"`
	ResponseDelayMs  int    `json:"responseDelayMs"`
	ExceptionStatus  uint8  `json:"exceptionStatus"`
	DisabledFCs      []int  `json:"disabledFcs"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig:     core.DefaultSerialConfig(9600, 8, "E", "1", 1000),
		Transport:        "serial",
		AnySlaveID:       false,
		BroadcastEnabled: true,
		ResponseDelayMs:  0,
		ExceptionStatus:  0x00,
		DisabledFCs:      []int{},
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "E", "1", 1000)
	c.Transport = "serial"
	if c.ResponseDelayMs < 0 {
		c.ResponseDelayMs = 0
	} else if c.ResponseDelayMs > 5000 {
		c.ResponseDelayMs = 5000
	}
	if c.DisabledFCs == nil {
		c.DisabledFCs = []int{}
	}
}

// ServerFileConfig is persisted as modbus-rtu-server.json alongside the server exe.
type ServerFileConfig struct {
	Version         int                                              `json:"version"`
	Server          ServerConfig                                     `json:"server"`
	DefaultRowCount int                                              `json:"defaultRowCount"`
	Slaves          []int                                            `json:"slaves"`
	Ranges          map[string]map[modbustcp.TableType]modbustcp.AddressRange `json:"ranges"`
	DeviceIDs       map[string]modbustcp.DeviceIDConfig              `json:"deviceIds"`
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

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	var fc ServerFileConfig
	if err := json.Unmarshal(data, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	fc.normalize()
	return fc, nil
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	fc.normalize()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// ClientConfig holds Modbus-RTU master serial line settings.
type ClientConfig struct {
	core.SerialConfig
	Transport        string `json:"transport"` // always "serial"
	DefaultSlaveAddr uint8  `json:"defaultSlaveAddr"`
	Retries          int    `json:"retries"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig:     core.DefaultSerialConfig(9600, 8, "E", "1", 1000),
		Transport:        "serial",
		DefaultSlaveAddr: 1,
		Retries:          1,
	}
}

func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "E", "1", 1000)
	c.Transport = "serial"
	if c.DefaultSlaveAddr > 247 {
		c.DefaultSlaveAddr = 1
	}
	if c.Retries < 0 {
		c.Retries = 0
	} else if c.Retries > 5 {
		c.Retries = 5
	}
}
