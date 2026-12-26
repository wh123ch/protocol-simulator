package ethercat

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "ethercat"
	ServerConfigFileName = "ethercat-server.json"
	DefaultFilesDirName  = "ethercat-files"
)

// SlaveConfig defines a virtual EtherCAT ESC slave station in the simulated daisy chain.
type SlaveConfig struct {
	Position    int    `json:"position"` // 0-based position in chain
	Alias       uint16 `json:"alias"`
	Name        string `json:"name"`
	VendorID    uint32 `json:"vendorId"`
	ProductCode uint32 `json:"productCode"`
	RevisionNo  uint32 `json:"revisionNo"`
	SerialNo    uint32 `json:"serialNo"`
	HasDC       bool   `json:"hasDC"`
	InputHex    string `json:"inputHex"`  // TxPDO (Slave -> Master, SM3)
	OutputHex   string `json:"outputHex"` // RxPDO (Master -> Slave, SM2)
}

// ServerConfig persists EtherCAT simulator server configuration.
type ServerConfig struct {
	Host       string                `json:"host"`
	Transport  string                `json:"transport"` // "udp" (default, 0x88A4=34980) | "tcp" | "both" | "l2"
	Port       int                   `json:"port"`
	L2Adapter  string                `json:"l2Adapter"`
	L2MAC      string                `json:"l2Mac"`
	FileDir    string                `json:"fileDir"`
	Slaves     []SlaveConfig         `json:"slaves"`
	Governance core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:      "0.0.0.0",
		Transport: "udp",
		Port:      DefaultPort,
		Slaves: []SlaveConfig{
			{
				Position:    0,
				Alias:       0x0000,
				Name:        "EK1100 EtherCAT Coupler",
				VendorID:    0x00000002,
				ProductCode: 0x044C2C52,
				RevisionNo:  0x00120000,
				SerialNo:    0x20260001,
				HasDC:       true,
				InputHex:    "01 00",
				OutputHex:   "00 00",
			},
			{
				Position:    1,
				Alias:       0x0001,
				Name:        "EL2008/EL3004 IO Terminal",
				VendorID:    0x00000002,
				ProductCode: 0x0BC03052,
				RevisionNo:  0x00110000,
				SerialNo:    0x20260002,
				HasDC:       true,
				InputHex:    "A5 00 F4 01",
				OutputHex:   "0F 00",
			},
		},
		Governance: core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "tcp", "both", "l2":
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = "udp"
	}
	if c.Port < 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.Slaves == nil || len(c.Slaves) == 0 {
		c.Slaves = DefaultServerConfig().Slaves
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
