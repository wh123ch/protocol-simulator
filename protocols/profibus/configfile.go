package profibus

import (
	"encoding/json"
	"os"
	"path/filepath"

	"protosim/core"
)

const (
	ProtocolID           = "profibus-dp"
	ServerConfigFileName = "profibus-dp-server.json"
)

// ServerConfig persists PROFIBUS DP-V0 Slave simulator configuration (pure serial 8E1).
type ServerConfig struct {
	core.SerialConfig
	SlaveAddr   byte                  `json:"slaveAddr"`   // 1..125
	IdentNumber uint16                `json:"identNumber"` // e.g. 0x0515
	CfgHex      string                `json:"cfgHex"`      // expected Chk_Cfg bytes (default: 0x31 = 2B InOut)
	InputHex    string                `json:"inputHex"`    // Slave -> Master
	OutputHex   string                `json:"outputHex"`   // Master -> Slave
	ExtDiagHex  string                `json:"extDiagHex"`
	GroupIdent  byte                  `json:"groupIdent"`
	Governance  core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		// PROFIBUS RS-485 physical standard requires 8E1 (phy_serial.py:72-80).
		SerialConfig: core.DefaultSerialConfig(9600, 8, "E", "1", 1000),
		SlaveAddr:    3,
		IdentNumber:  0x0515,
		CfgHex:       "31", // Compact InOut 2 bytes
		InputHex:     "12 34",
		OutputHex:    "00 00",
		Governance:   core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "E", "1", 1000)
	if c.SlaveAddr > 126 {
		c.SlaveAddr = 3
	}
	if c.CfgHex == "" {
		c.CfgHex = "31"
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func loadConfigFile(path string) (ServerConfig, error) {
	cfg := DefaultServerConfig()
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, err
	}
	cfg.normalize()
	return cfg, nil
}

func saveConfigFile(path string, cfg ServerConfig) error {
	cfg.normalize()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
