package canopen

import (
	"encoding/json"
	"os"
	"path/filepath"

	"protosim/core"
	"protosim/protocols/can"
)

const (
	ProtocolID           = "canopen"
	ServerConfigFileName = "canopen-server.json"
)

type NodeConfig struct {
	NodeID      byte   `json:"nodeId"` // 1..127 (or 0xFF unassigned for LSS)
	Name        string `json:"name"`
	VendorID    uint32 `json:"vendorId"`
	ProductCode uint32 `json:"productCode"`
	RevisionNo  uint32 `json:"revisionNo"`
	SerialNo    uint32 `json:"serialNo"`
	HeartbeatMs uint16 `json:"heartbeatMs"`
	SyncCntOvf  byte   `json:"syncCntOvf"` // 0 or 2..240
}

type ServerConfig struct {
	core.SerialConfig
	CanBitrate int                   `json:"canBitrate"`
	Nodes      []NodeConfig          `json:"nodes"`
	Governance core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig: core.DefaultSerialConfig(115200, 8, "N", "1", 1000),
		CanBitrate:   500000,
		Nodes: []NodeConfig{
			{NodeID: 1, Name: "ProtoSim IO Node-1", VendorID: 0x00000100, ProductCode: 0x00000401, RevisionNo: 0x00010000, SerialNo: 0x20260001, HeartbeatMs: 1000, SyncCntOvf: 0},
			{NodeID: 2, Name: "ProtoSim Drive Node-2", VendorID: 0x00000100, ProductCode: 0x00000402, RevisionNo: 0x00010000, SerialNo: 0x20260002, HeartbeatMs: 1000, SyncCntOvf: 0},
		},
		Governance: core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 115200, 8, "N", "1", 1000)
	if _, ok := can.SLCANBitrateTable[c.CanBitrate]; !ok {
		c.CanBitrate = 500000
	}
	if len(c.Nodes) == 0 {
		c.Nodes = DefaultServerConfig().Nodes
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
