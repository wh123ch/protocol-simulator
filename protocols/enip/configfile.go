package enip

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPort          = 44818
	DefaultIOPort        = 2222
	ServerConfigFileName = "enip-server.json"
)

type TagConfig struct {
	Name     string `json:"name"`
	DataType string `json:"dataType"` // BOOL, SINT, INT, DINT, REAL, STRING
	Value    string `json:"value"`
	Writable bool   `json:"writable"`
}

type ServerConfig struct {
	Host            string      `json:"host"`
	Port            int         `json:"port"`
	Transport       string      `json:"transport"` // "both" | "tcp" | "udp"
	IOPort          int         `json:"ioPort"`
	VendorID        uint16      `json:"vendorId"`
	DeviceType      uint16      `json:"deviceType"`
	ProductCode     uint16      `json:"productCode"`
	MajorRev        byte        `json:"majorRev"`
	MinorRev        byte        `json:"minorRev"`
	SerialNumber    uint32      `json:"serialNumber"`
	ProductName     string      `json:"productName"`
	MaxSessions     int         `json:"maxSessions"`
	AssemblyInSize  int         `json:"assemblyInSize"`
	AssemblyOutSize int         `json:"assemblyOutSize"`
	Tags            []TagConfig `json:"tags"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Transport:       "both",
		IOPort:          DefaultIOPort,
		VendorID:        1,
		DeviceType:      12, // Communications Adapter
		ProductCode:     100,
		MajorRev:        1,
		MinorRev:        2,
		SerialNumber:    0x20261220,
		ProductName:     "ProtoSim-ENIP-Adapter",
		MaxSessions:     32,
		AssemblyInSize:  32,
		AssemblyOutSize: 32,
		Tags: []TagConfig{
			{Name: "Temperature", DataType: "REAL", Value: "26.5", Writable: true},
			{Name: "Pressure", DataType: "REAL", Value: "101.2", Writable: true},
			{Name: "MotorRun", DataType: "BOOL", Value: "true", Writable: true},
			{Name: "Counter", DataType: "DINT", Value: "100", Writable: true},
			{Name: "Speed", DataType: "INT", Value: "1500", Writable: true},
			{Name: "StatusText", DataType: "STRING", Value: "READY", Writable: true},
			{Name: "ReadOnlyID", DataType: "DINT", Value: "9001", Writable: false},
		},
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
	if c.IOPort < 0 || c.IOPort > 65535 {
		c.IOPort = DefaultIOPort
	}
	if c.ProductName == "" {
		c.ProductName = "ProtoSim-ENIP-Adapter"
	}
	if c.MaxSessions <= 0 {
		c.MaxSessions = 32
	}
	if c.AssemblyInSize < 4 {
		c.AssemblyInSize = 32
	}
	if c.AssemblyOutSize < 4 {
		c.AssemblyOutSize = 32
	}
	if c.Tags == nil {
		c.Tags = []TagConfig{}
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	fc.normalize()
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
	var probe struct {
		Server struct {
			Tags json.RawMessage `json:"tags"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if len(probe.Server.Tags) > 0 && string(probe.Server.Tags) == "[]" {
		fc.Server.Tags = []TagConfig{}
	}
	fc.normalize()
	return fc, nil
}

func marshalServerFileConfig(fc ServerFileConfig) ([]byte, error) {
	fc.normalize()
	return json.MarshalIndent(fc, "", "  ")
}
