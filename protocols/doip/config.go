package doip

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

// DIDConfig defines an editable UDS Data Identifier entry (no raw []byte in JSON).
type DIDConfig struct {
	DID      string `json:"did"`      // e.g. "F190"
	Name     string `json:"name"`     // human name
	Value    string `json:"value"`    // ASCII text or HEX string
	Encoding string `json:"encoding"` // "ascii" | "hex" | "uint16"
	Writable bool   `json:"writable"`
	MinSess  uint8  `json:"minSess"`  // 1=Default, 2=Programming, 3=Extended
	SecLevel uint8  `json:"secLevel"` // 0=none, 1=level1, 2=level2
}

// DTCConfig defines a Diagnostic Trouble Code record (no raw []byte in JSON).
type DTCConfig struct {
	Code        string `json:"code"`        // 3-byte hex e.g. "010100" (P0101)
	Label       string `json:"label"`       // e.g. "P0101"
	Description string `json:"description"`
	Status      uint8  `json:"status"`      // ISO 14229 DTC status byte (e.g. 0x2F)
	SnapshotDID string `json:"snapshotDid"` // e.g. "0100"
	SnapshotVal string `json:"snapshotVal"` // hex bytes for snapshot
}

// ECUConfig configures one virtual ECU behind the DoIP Gateway.
type ECUConfig struct {
	LogicalAddr string      `json:"logicalAddr"` // hex uint16 e.g. "0E01"
	Name        string      `json:"name"`
	DIDs        []DIDConfig `json:"dids"`
	DTCs        []DTCConfig `json:"dtcs"`
}

// ServerConfig configures the DoIP Gateway & Virtual ECUs server.
type ServerConfig struct {
	Host             string                `json:"host"`
	Port             int                   `json:"port"`
	Transport        string                `json:"transport"` // "both" | "tcp" | "udp"
	UseTLS           bool                  `json:"useTls"`
	CertDir          string                `json:"certDir"`
	ProtoVer         uint8                 `json:"protoVer"`         // 0x02 or 0x03
	VIN              string                `json:"vin"`              // 17 ASCII chars
	GatewayAddr      string                `json:"gatewayAddr"`      // hex uint16 e.g. "0E00"
	EID              string                `json:"eid"`              // 6-byte hex e.g. "001122334455"
	GID              string                `json:"gid"`              // 6-byte hex e.g. "AABBCCDDEEFF"
	NodeType         uint8                 `json:"nodeType"`         // 0=Gateway, 1=Node
	PowerMode        uint8                 `json:"powerMode"`        // 0=not ready, 1=ready, 2=not supported
	FurtherAction    uint8                 `json:"furtherAction"`    // 0x00 or 0x10
	SyncStatus       uint8                 `json:"syncStatus"`       // 0x00 or 0x10
	MaxSockets       uint8                 `json:"maxSockets"`       // MCTS
	MaxDataSize      uint32                `json:"maxDataSize"`      // MDS
	S3TimeoutMs      int                   `json:"s3TimeoutMs"`      // Session timeout fallback
	P2ServerMs       uint16                `json:"p2ServerMs"`       // Default P2
	P2StarServerMs   uint16                `json:"p2StarServerMs"`   // Enhanced P2*
	AllowWWHOBD      bool                  `json:"allowWwhObd"`      // Allow activation type 0x01
	RequireKnownSA   bool                  `json:"requireKnownSa"`   // Optional SA allowlist check
	AllowedSAs       string                `json:"allowedSas"`       // comma-sep hex SAs if requireKnownSa
	ECUs             []ECUConfig           `json:"ecus"`
	Governance       core.GovernanceConfig `json:"governance"`
}

// ServerFileConfig wraps persisted server JSON.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

// ClientConfig configures the DoIP / UDS Diagnostic Tester client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "tcp" | "udp" | "both"
	UseTLS              bool   `json:"useTls"`
	InsecureSkipVerify  bool   `json:"insecureSkipVerify"`
	ProtoVer            uint8  `json:"protoVer"` // 0x02 or 0x03
	TesterAddr          string `json:"testerAddr"`
	TargetAddr          string `json:"targetAddr"`
	ActivationType      uint8  `json:"activationType"`
	AutoActivate        bool   `json:"autoActivate"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:           "0.0.0.0",
		Port:           DefaultPort,
		Transport:      "both",
		UseTLS:         false,
		ProtoVer:       ProtoVer2012,
		VIN:            "LSVPROTO000000001",
		GatewayAddr:    "0E00",
		EID:            "001122334455",
		GID:            "AABBCCDDEEFF",
		NodeType:       0x00,
		PowerMode:      0x01,
		FurtherAction:  0x00,
		SyncStatus:     0x00,
		MaxSockets:     16,
		MaxDataSize:    4096,
		S3TimeoutMs:    5000,
		P2ServerMs:     50,
		P2StarServerMs: 5000,
		AllowWWHOBD:    true,
		ECUs: []ECUConfig{
			{
				LogicalAddr: "0E00",
				Name:        "GW (Central Gateway)",
				DIDs: []DIDConfig{
					{DID: "F190", Name: "VIN", Value: "LSVPROTO000000001", Encoding: "ascii", Writable: true, MinSess: 3, SecLevel: 1},
					{DID: "F187", Name: "Part Number", Value: "PS-GW-13400", Encoding: "ascii", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "F189", Name: "Software Version", Value: "V2.1.0", Encoding: "ascii", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "F195", Name: "ECU Name", Value: "ProtoSim-GW", Encoding: "ascii", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "F198", Name: "Tester Serial", Value: "TESTER0001", Encoding: "ascii", Writable: true, MinSess: 3, SecLevel: 0},
				},
				DTCs: []DTCConfig{
					{Code: "C00730", Label: "U0073", Description: "Control Module Communication Bus A Off", Status: 0x2F, SnapshotDID: "F189", SnapshotVal: "56 32 2E 31"},
				},
			},
			{
				LogicalAddr: "0E01",
				Name:        "ECM (Engine Control Module)",
				DIDs: []DIDConfig{
					{DID: "F190", Name: "VIN", Value: "LSVPROTO000000001", Encoding: "ascii", Writable: true, MinSess: 3, SecLevel: 1},
					{DID: "F187", Name: "Part Number", Value: "PS-ECM-2026", Encoding: "ascii", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "F189", Name: "Software Version", Value: "V3.4.2", Encoding: "ascii", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "F195", Name: "ECU Name", Value: "ProtoSim-ECM", Encoding: "ascii", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "0100", Name: "VehicleSpeed", Value: "60", Encoding: "uint16", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "0101", Name: "EngineRPM", Value: "2100", Encoding: "uint16", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "0200", Name: "CalibrationTag", Value: "CAL-01", Encoding: "ascii", Writable: true, MinSess: 3, SecLevel: 1},
				},
				DTCs: []DTCConfig{
					{Code: "010100", Label: "P0101", Description: "Mass or Volume Air Flow Circuit Range", Status: 0x2F, SnapshotDID: "0101", SnapshotVal: "08 34"},
					{Code: "030000", Label: "P0300", Description: "Random/Multiple Cylinder Misfire", Status: 0x09, SnapshotDID: "0100", SnapshotVal: "00 3C"},
				},
			},
			{
				LogicalAddr: "0E02",
				Name:        "BCM (Body Control Module)",
				DIDs: []DIDConfig{
					{DID: "F190", Name: "VIN", Value: "LSVPROTO000000001", Encoding: "ascii", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "F187", Name: "Part Number", Value: "PS-BCM-1008", Encoding: "ascii", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "F189", Name: "Software Version", Value: "V1.8.0", Encoding: "ascii", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "F195", Name: "ECU Name", Value: "ProtoSim-BCM", Encoding: "ascii", Writable: false, MinSess: 1, SecLevel: 0},
					{DID: "0100", Name: "VehicleSpeed", Value: "60", Encoding: "uint16", Writable: false, MinSess: 1, SecLevel: 0},
				},
				DTCs: []DTCConfig{
					{Code: "900100", Label: "B1001", Description: "Option Configuration Error", Status: 0x28, SnapshotDID: "0100", SnapshotVal: "00 00"},
				},
			},
		},
		Governance: core.DefaultGovernanceConfig(),
	}
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "both",
		UseTLS:              false,
		InsecureSkipVerify:  true,
		ProtoVer:            ProtoVer2012,
		TesterAddr:          "0E80",
		TargetAddr:          "0E01",
		ActivationType:      RoutingActDefault,
		AutoActivate:        true,
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func DefaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{Version: 1, Server: DefaultServerConfig()}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port < 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "tcp", "udp", "both":
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = "both"
	}
	if c.UseTLS && c.ProtoVer < ProtoVer2019 {
		c.ProtoVer = ProtoVer2019
	} else if c.ProtoVer == 0 || c.ProtoVer == ProtoVerDefault {
		c.ProtoVer = ProtoVer2012
	}
	c.VIN = strings.ToUpper(strings.TrimSpace(c.VIN))
	if len(c.VIN) == 0 {
		c.VIN = "LSVPROTO000000001"
	}
	if len(c.VIN) > 17 {
		c.VIN = c.VIN[:17]
	} else if len(c.VIN) < 17 {
		c.VIN = c.VIN + strings.Repeat("0", 17-len(c.VIN))
	}
	if strings.TrimSpace(c.GatewayAddr) == "" {
		c.GatewayAddr = "0E00"
	}
	if _, err := ParseHexExact(c.EID, 6); err != nil {
		c.EID = "001122334455"
	}
	if _, err := ParseHexExact(c.GID, 6); err != nil {
		c.GID = "AABBCCDDEEFF"
	}
	if c.MaxSockets == 0 {
		c.MaxSockets = 16
	}
	if c.MaxDataSize < 64 {
		c.MaxDataSize = 4096
	}
	if c.S3TimeoutMs < 500 {
		c.S3TimeoutMs = 5000
	}
	if c.P2ServerMs == 0 {
		c.P2ServerMs = 50
	}
	if c.P2StarServerMs == 0 {
		c.P2StarServerMs = 5000
	}
	if c.ECUs == nil {
		c.ECUs = DefaultServerConfig().ECUs
	}
	for i := range c.ECUs {
		c.ECUs[i].LogicalAddr = strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(c.ECUs[i].LogicalAddr), "0x"))
		if c.ECUs[i].DIDs == nil {
			c.ECUs[i].DIDs = []DIDConfig{}
		}
		if c.ECUs[i].DTCs == nil {
			c.ECUs[i].DTCs = []DTCConfig{}
		}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "tcp", "udp", "both":
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = "both"
	}
	if c.UseTLS && c.ProtoVer < ProtoVer2019 {
		c.ProtoVer = ProtoVer2019
	} else if c.ProtoVer == 0 || c.ProtoVer == ProtoVerDefault {
		c.ProtoVer = ProtoVer2012
	}
	if strings.TrimSpace(c.TesterAddr) == "" {
		c.TesterAddr = "0E80"
	}
	if strings.TrimSpace(c.TargetAddr) == "" {
		c.TargetAddr = "0E01"
	}
	if c.ConnectTimeoutMs <= 0 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs <= 0 {
		c.RequestTimeoutMs = 5000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

func parseUint16Hex(s string, fallback uint16) uint16 {
	cleaned := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	if cleaned == "" {
		return fallback
	}
	var v uint16
	for _, ch := range cleaned {
		v <<= 4
		switch {
		case ch >= '0' && ch <= '9':
			v |= uint16(ch - '0')
		case ch >= 'a' && ch <= 'f':
			v |= uint16(ch - 'a' + 10)
		case ch >= 'A' && ch <= 'F':
			v |= uint16(ch - 'A' + 10)
		default:
			return fallback
		}
	}
	return v
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
	data, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return os.WriteFile(path, data, 0o644)
	}
	return nil
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := DefaultServerFileConfig()
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	fc.Server.normalize()
	return fc, nil
}
