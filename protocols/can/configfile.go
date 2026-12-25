package can

import (
	"encoding/json"
	"os"
	"path/filepath"

	"protosim/core"
)

const (
	ProtocolID           = "can"
	ServerConfigFileName = "can-server.json"
)

// ReplyRule configures an auto-reply rule for the virtual CAN ECU responder.
type ReplyRule struct {
	ID       string `json:"id"`
	Enabled  bool   `json:"enabled"`
	MatchID  uint32 `json:"matchId"`  // CAN ID to match
	IsExt    bool   `json:"isExt"`
	MatchRTR bool   `json:"matchRtr"` // true matches RTR frames
	ReplyID  uint32 `json:"replyId"`
	ReplyExt bool   `json:"replyExt"`
	DataHex  string `json:"dataHex"`
}

// CyclicFrame configures periodic frame transmission by the simulated ECU.
type CyclicFrame struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	CanID      uint32 `json:"canId"`
	IsExt      bool   `json:"isExt"`
	DataHex    string `json:"dataHex"`
	IntervalMs int    `json:"intervalMs"`
}

// ServerConfig persists CAN SLCAN server/ECU simulator configuration.
type ServerConfig struct {
	core.SerialConfig
	CanBitrate   int                   `json:"canBitrate"`   // 10k..1000k (S0..S8)
	ListenOnly   bool                  `json:"listenOnly"`   // L vs O
	Rules        []ReplyRule           `json:"rules"`
	CyclicFrames []CyclicFrame         `json:"cyclicFrames"`
	Governance   core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig: core.DefaultSerialConfig(115200, 8, "N", "1", 1000),
		CanBitrate:   500000,
		Rules: []ReplyRule{
			{ID: "ecu-rtr-1", Enabled: true, MatchID: 0x123, MatchRTR: true, ReplyID: 0x123, DataHex: "11 22 33 44"},
			{ID: "ecu-req-1", Enabled: true, MatchID: 0x7DF, ReplyID: 0x7E8, DataHex: "04 41 0C 1A F8 00 00 00"},
		},
		CyclicFrames: []CyclicFrame{
			{ID: "cyc-1", Enabled: false, CanID: 0x200, DataHex: "01 02 03 04 00 00 00 00", IntervalMs: 1000},
		},
		Governance: core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 115200, 8, "N", "1", 1000)
	if _, ok := SLCANBitrateTable[c.CanBitrate]; !ok {
		c.CanBitrate = 500000
	}
	if c.Rules == nil {
		c.Rules = []ReplyRule{}
	}
	if c.CyclicFrames == nil {
		c.CyclicFrames = []CyclicFrame{}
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
