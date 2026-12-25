package devicenet

import (
	"encoding/json"
	"os"
	"path/filepath"

	"protosim/core"
)

const (
	ProtocolID           = "devicenet"
	ServerConfigFileName = "devicenet-server.json"
)

type ServerConfig struct {
	core.SerialConfig
	CanBitrate    int                   `json:"canBitrate"` // 125000 / 250000 / 500000
	MACID         byte                  `json:"macId"`      // 0..63
	VendorID      uint16                `json:"vendorId"`
	DeviceType    uint16                `json:"deviceType"`
	ProductCode   uint16                `json:"productCode"`
	ProductName   string                `json:"productName"`
	SerialNumber  uint32                `json:"serialNumber"`
	BodyFormat    byte                  `json:"bodyFormat"`    // 0=8/8, 1=8/16, 2=16/16, 3=16/8, 4=EPATH
	DupCheckDelay int                   `json:"dupCheckDelay"` // ms, default 1000
	InputHex      string                `json:"inputHex"`      // Assembly 101 Input
	OutputHex     string                `json:"outputHex"`     // Assembly 100 Output
	Governance    core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig:  core.DefaultSerialConfig(115200, 8, "N", "1", 1000),
		CanBitrate:    500000,
		MACID:         10,
		VendorID:      0x0001,
		DeviceType:    0x0007, // General Purpose Discrete I/O
		ProductCode:   0x0100,
		ProductName:   "ProtoSim-DN10",
		SerialNumber:  0x20260010,
		BodyFormat:    BodyFmt8_8,
		DupCheckDelay: 1000,
		InputHex:      "A5 5A",
		OutputHex:     "00 00",
		Governance:    core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 115200, 8, "N", "1", 1000)
	if c.CanBitrate != 125000 && c.CanBitrate != 250000 && c.CanBitrate != 500000 {
		c.CanBitrate = 500000
	}
	if c.MACID > 63 {
		c.MACID = 10
	}
	if c.BodyFormat > BodyFmtEPATH {
		c.BodyFormat = BodyFmt8_8
	}
	if c.DupCheckDelay < 0 {
		c.DupCheckDelay = 1000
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
