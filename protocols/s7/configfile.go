package s7

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPort          = 102
	ServerConfigFileName = "s7-server.json"
)

// DBBlockConfig defines a simulated S7 Data Block.
type DBBlockConfig struct {
	Number    int    `json:"number"`
	Name      string `json:"name"`
	Size      int    `json:"size"`
	InitHex   string `json:"initHex,omitempty"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
	Comment   string `json:"comment,omitempty"`
}

// ServerConfig holds persisted and runtime configuration for the S7 server simulator.
type ServerConfig struct {
	Host            string          `json:"host"`
	Port            int             `json:"port"`
	Rack            int             `json:"rack"`
	Slot            int             `json:"slot"`
	StrictTSAP      bool            `json:"strictTsap"`
	PDULength       int             `json:"pduLength"`
	MaxAmQCaller    int             `json:"maxAmqCaller"`
	MaxAmQCallee    int             `json:"maxAmqCallee"`
	MaxConnections  int             `json:"maxConnections"`
	IdleTimeoutSec  int             `json:"idleTimeoutSec"`
	CpuState        string          `json:"cpuState"` // "RUN" or "STOP"
	ModuleName      string          `json:"moduleName"`
	CpuName         string          `json:"cpuName"`
	OrderCode       string          `json:"orderCode"`
	SerialNumber    string          `json:"serialNumber"`
	PlantID         string          `json:"plantId"`
	Copyright       string          `json:"copyright"`
	InputsSize      int             `json:"inputsSize"`
	OutputsSize     int             `json:"outputsSize"`
	MerkersSize     int             `json:"merkersSize"`
	CountersCount   int             `json:"countersCount"`
	TimersCount     int             `json:"timersCount"`
	AllowWrite      bool            `json:"allowWrite"`
	AllowPLCControl bool            `json:"allowPlcControl"`
	AllowClockSet   bool            `json:"allowClockSet"`
	DataBlocks      []DBBlockConfig `json:"dataBlocks"`
}

// ServerFileConfig wraps ServerConfig with a schema version.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

// DefaultServerConfig returns realistic defaults matching an S7-300 CPU.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Rack:            0,
		Slot:            2,
		StrictTSAP:      false,
		PDULength:       480,
		MaxAmQCaller:    8,
		MaxAmQCallee:    8,
		MaxConnections:  16,
		IdleTimeoutSec:  120,
		CpuState:        "RUN",
		ModuleName:      "CPU 315-2 PN/DP",
		CpuName:         "ProtoSim S7 PLC",
		OrderCode:       "6ES7 315-2EH14-0AB0",
		SerialNumber:    "S C-PS2026122001",
		PlantID:         "PLANT-DEMO-01",
		Copyright:       "Original Siemens Equipment",
		InputsSize:      64,
		OutputsSize:     64,
		MerkersSize:     128,
		CountersCount:   32,
		TimersCount:     32,
		AllowWrite:      true,
		AllowPLCControl: true,
		AllowClockSet:   true,
		DataBlocks: []DBBlockConfig{
			{
				Number:  1,
				Name:    "DB1_ProcessData",
				Size:    256,
				InitHex: "A5 01 12 34 41 C8 00 00 00 00 00 64",
				Comment: "过程遥测与设定值 (DBX0.0 状态, DBW2 计数, DBD4 温度REAL=25.0, DBD8 压力DINT=100)",
			},
			{
				Number:  2,
				Name:    "DB2_Config",
				Size:    128,
				InitHex: "00 01 00 64 42 48 00 00",
				Comment: "运行参数块 (DBW0 模式, DBW2 周期ms, DBD4 目标值REAL=50.0)",
			},
		},
	}
}

func DefaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{
		Version: 1,
		Server:  DefaultServerConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.Rack < 0 || c.Rack > 7 {
		c.Rack = 0
	}
	if c.Slot < 0 || c.Slot > 31 {
		c.Slot = 2
	}
	if c.PDULength < 240 {
		c.PDULength = 240
	} else if c.PDULength > 960 {
		c.PDULength = 960
	}
	if c.MaxAmQCaller <= 0 || c.MaxAmQCaller > 64 {
		c.MaxAmQCaller = 8
	}
	if c.MaxAmQCallee <= 0 || c.MaxAmQCallee > 64 {
		c.MaxAmQCallee = 8
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 16
	}
	if c.IdleTimeoutSec < 0 {
		c.IdleTimeoutSec = 120
	}
	c.CpuState = strings.ToUpper(strings.TrimSpace(c.CpuState))
	if c.CpuState != "RUN" && c.CpuState != "STOP" {
		c.CpuState = "RUN"
	}
	if c.ModuleName == "" {
		c.ModuleName = "CPU 315-2 PN/DP"
	}
	if c.CpuName == "" {
		c.CpuName = "ProtoSim S7 PLC"
	}
	if c.OrderCode == "" {
		c.OrderCode = "6ES7 315-2EH14-0AB0"
	}
	if c.InputsSize < 1 {
		c.InputsSize = 64
	} else if c.InputsSize > 65535 {
		c.InputsSize = 65535
	}
	if c.OutputsSize < 1 {
		c.OutputsSize = 64
	} else if c.OutputsSize > 65535 {
		c.OutputsSize = 65535
	}
	if c.MerkersSize < 1 {
		c.MerkersSize = 128
	} else if c.MerkersSize > 65535 {
		c.MerkersSize = 65535
	}
	if c.CountersCount < 0 {
		c.CountersCount = 0
	} else if c.CountersCount > 2048 {
		c.CountersCount = 2048
	}
	if c.TimersCount < 0 {
		c.TimersCount = 0
	} else if c.TimersCount > 2048 {
		c.TimersCount = 2048
	}
	if c.DataBlocks == nil {
		c.DataBlocks = []DBBlockConfig{}
	}
	seen := make(map[int]bool, len(c.DataBlocks))
	cleaned := make([]DBBlockConfig, 0, len(c.DataBlocks))
	for _, db := range c.DataBlocks {
		if db.Number <= 0 || db.Number > 65535 || seen[db.Number] {
			continue
		}
		seen[db.Number] = true
		if db.Size < 1 {
			db.Size = 64
		} else if db.Size > 65536 {
			db.Size = 65536
		}
		if db.Name == "" {
			db.Name = fmt.Sprintf("DB%d", db.Number)
		}
		cleaned = append(cleaned, db)
	}
	c.DataBlocks = cleaned
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
}

func marshalServerFileConfig(fc ServerFileConfig) ([]byte, error) {
	fc.normalize()
	return json.MarshalIndent(fc, "", "  ")
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	data, err := marshalServerFileConfig(fc)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := DefaultServerFileConfig()
	// Preserve explicit empty slices when present in JSON.
	var probe struct {
		Server struct {
			DataBlocks json.RawMessage `json:"dataBlocks"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if len(probe.Server.DataBlocks) > 0 && string(probe.Server.DataBlocks) == "[]" {
		fc.Server.DataBlocks = []DBBlockConfig{}
	}
	fc.normalize()
	return fc, nil
}
