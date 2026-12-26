package profinetio

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

const (
	DefaultPort          = 34964 // DCE/RPC PNIO CM (IANA profinet-cm)
	DefaultRTPort        = 34962 // RT_CLASS_UDP & RTA_CLASS_UDP (0x8892, packet-pn-rt.c:33)
	ServerConfigFileName = "profinet-io-server.json"
)

// SlotConfig defines a PROFINET IO slot/subslot process image and metadata.
type SlotConfig struct {
	API       uint32 `json:"api"`
	Slot      uint16 `json:"slot"`
	Subslot   uint16 `json:"subslot"`
	Name      string `json:"name"`
	InputHex  string `json:"inputHex"`
	OutputHex string `json:"outputHex"`
	IOPS      uint8  `json:"iops"`
	IOCS      uint8  `json:"iocs"`
}

// RecordConfig defines a custom acyclic record indexed by (slot, subslot, index).
type RecordConfig struct {
	API      uint32 `json:"api"`
	Slot     uint16 `json:"slot"`
	Subslot  uint16 `json:"subslot"`
	Index    uint16 `json:"index"`
	Name     string `json:"name"`
	DataHex  string `json:"dataHex"`
	Writable bool   `json:"writable"`
}

// ServerConfig holds PROFINET IO Device simulator settings persisted in profinet-io-server.json.
type ServerConfig struct {
	Host             string                `json:"host"`
	Transport        string                `json:"transport"` // Always "udp" (DCE/RPC 34964 + RT_CLASS_UDP 34962)
	Port             int                   `json:"port"`
	RTPort           int                   `json:"rtPort"`
	StationName      string                `json:"stationName"`
	VendorID         uint16                `json:"vendorId"`
	DeviceID         uint16                `json:"deviceId"`
	OrderID          string                `json:"orderId"`
	SerialNumber     string                `json:"serialNumber"`
	HWRevision       uint16                `json:"hwRevision"`
	SWRevisionPrefix string                `json:"swRevisionPrefix"`
	SWRevision       string                `json:"swRevision"`
	TagFunction      string                `json:"tagFunction"`
	TagLocation      string                `json:"tagLocation"`
	IMDate           string                `json:"imDate"`
	IMDescriptor     string                `json:"imDescriptor"`
	IMSignature      string                `json:"imSignature"`
	EnableL2         bool                  `json:"enableL2"`
	L2Adapter        string                `json:"l2Adapter"`
	L2MAC            string                `json:"l2Mac"`
	L2IP             string                `json:"l2Ip"`
	L2Mask           string                `json:"l2Mask"`
	L2GW             string                `json:"l2Gw"`
	Slots            []SlotConfig          `json:"slots"`
	Records          []RecordConfig        `json:"records"`
	Governance       core.GovernanceConfig `json:"governance"`
}

// ServerFileConfig wraps ServerConfig on disk.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

// DefaultServerConfig returns a realistic PROFINET IO Device default configuration.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:             "0.0.0.0",
		Transport:        "udp",
		Port:             DefaultPort,
		RTPort:           DefaultRTPort,
		StationName:      "protosim-pnio-dev1",
		VendorID:         0x002A,
		DeviceID:         0x0301,
		OrderID:          "6ES7-155-6AU01-0BN0",
		SerialNumber:     "PS-PNIO-20260001",
		HWRevision:       2,
		SWRevisionPrefix: "V",
		SWRevision:       "4.2.1",
		TagFunction:      "LINE1-IO-STATION",
		TagLocation:      "+CAB01-A01",
		IMDate:           "2026-12-20 12:00",
		IMDescriptor:     "ProtoSim PROFINET-IO Device Simulator",
		IMSignature:      "PROFINET-IM4-SIG-0001",
		Slots: []SlotConfig{
			{API: 0, Slot: 0, Subslot: 1, Name: "DAP Head", InputHex: "", OutputHex: "", IOPS: 0x80, IOCS: 0x80},
			{API: 0, Slot: 1, Subslot: 1, Name: "DI 8x24VDC", InputHex: "A5", OutputHex: "", IOPS: 0x80, IOCS: 0x80},
			{API: 0, Slot: 2, Subslot: 1, Name: "DQ 8x24VDC", InputHex: "", OutputHex: "0F", IOPS: 0x80, IOCS: 0x80},
			{API: 0, Slot: 3, Subslot: 1, Name: "AI 4xU/I (4x16bit)", InputHex: "01 F4 03 E8 05 DC 07 D0", OutputHex: "", IOPS: 0x80, IOCS: 0x80},
		},
		Records: []RecordConfig{
			{API: 0, Slot: 1, Subslot: 1, Index: 0x0001, Name: "DI Filter Param", DataHex: "00 04 01 00", Writable: true},
			{API: 0, Slot: 0, Subslot: 1, Index: 0x8000, Name: "Device Diag Ext", DataHex: "DE AD BE EF 00 01", Writable: false},
		},
		Governance: core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	c.Transport = "udp"
	if c.Port < 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.RTPort < 0 || c.RTPort > 65535 {
		c.RTPort = DefaultRTPort
	}
	if strings.TrimSpace(c.StationName) == "" {
		c.StationName = "protosim-pnio-dev1"
	}
	if c.SWRevisionPrefix == "" {
		c.SWRevisionPrefix = "V"
	}
	if strings.TrimSpace(c.L2IP) == "" {
		c.L2IP = "192.168.0.10"
	}
	if strings.TrimSpace(c.L2Mask) == "" {
		c.L2Mask = "255.255.255.0"
	}
	if strings.TrimSpace(c.L2GW) == "" {
		c.L2GW = "192.168.0.1"
	}
	if c.Slots == nil {
		c.Slots = []SlotConfig{}
	}
	if c.Records == nil {
		c.Records = []RecordConfig{}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	fc.Server.normalize()
	if fc.Version <= 0 {
		fc.Version = 1
	}
	b, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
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

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := ServerFileConfig{Version: 1, Server: DefaultServerConfig()}
	var probe struct {
		Server struct {
			Slots   json.RawMessage `json:"slots"`
			Records json.RawMessage `json:"records"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if strings.TrimSpace(string(probe.Server.Slots)) == "[]" {
		fc.Server.Slots = []SlotConfig{}
	}
	if strings.TrimSpace(string(probe.Server.Records)) == "[]" {
		fc.Server.Records = []RecordConfig{}
	}
	fc.Server.normalize()
	return fc, nil
}
