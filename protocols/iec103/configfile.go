package iec103

import (
	"strings"

	"protosim/core"
)

// ServerConfig configures the IEC 60870-5-103 protection relay (secondary station).
// Original IEC 60870-5-103:1997 / DL/T 667-1999 defines serial FT 1.2 only;
// Transport="tcp" provides the common engineering extension "FT 1.2 over TCP" (default port 2404).
type ServerConfig struct {
	core.SerialConfig
	Transport        string                `json:"transport"`        // "tcp" (default) | "serial"
	Host             string                `json:"host"`             // TCP bind address
	Port             int                   `json:"port"`             // TCP port (default 2404)
	LinkAddr         uint8                 `json:"linkAddr"`         // 1-byte link address (0..254)
	CommonAddress    uint8                 `json:"commonAddress"`    // ASDU CA (normally == LinkAddr)
	MainFun          uint8                 `json:"mainFun"`          // Primary function type (default 128)
	Vendor           string                `json:"vendor"`           // 8-byte ASCII vendor name in ASDU 5
	Software         string                `json:"software"`         // 4-byte software ID in ASDU 5
	COL              uint8                 `json:"col"`              // 2 or 3 (3 = generic services supported)
	UseSingleCharAck bool                  `json:"useSingleCharAck"` // allow 0xE5 when ACD=0
	SendDistListOnGI bool                  `json:"sendDistListOnGi"` // enqueue ASDU 23 after GI termination
	Governance       core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig:     core.DefaultSerialConfig(9600, 8, "E", "1", 1000),
		Transport:        TransportTCP,
		Host:             "0.0.0.0",
		Port:             DefaultPort,
		LinkAddr:         1,
		CommonAddress:    1,
		MainFun:          FunDistance,
		Vendor:           "PROTOSIM",
		Software:         "V103",
		COL:              COLWithGeneric,
		UseSingleCharAck: true,
		SendDistListOnGI: true,
		Governance:       core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "E", "1", 1000)
	c.Transport = normalizeTransport(c.Transport)
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.LinkAddr == BroadcastLinkAddr {
		c.LinkAddr = 1
	}
	if c.CommonAddress == 0 {
		c.CommonAddress = c.LinkAddr
	}
	if c.MainFun == 0 {
		c.MainFun = FunDistance
	}
	if strings.TrimSpace(c.Vendor) == "" {
		c.Vendor = "PROTOSIM"
	}
	if strings.TrimSpace(c.Software) == "" {
		c.Software = "V103"
	}
	if c.COL != COLWithoutGeneric && c.COL != COLWithGeneric {
		c.COL = COLWithGeneric
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func normalizeTransport(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case TransportSerial:
		return TransportSerial
	default:
		return TransportTCP
	}
}

// ServerFileConfig is persisted as protocolSim/iec103-server.json.
type ServerFileConfig struct {
	Version      int                 `json:"version"`
	Server       ServerConfig        `json:"server"`
	Signals      []SignalEntry       `json:"signals"`
	MeasGroups   []MeasGroupEntry    `json:"measGroups"`
	Generics     []GenericEntry      `json:"generics"`
	Disturbances []DisturbanceRecord `json:"disturbances"`
}

func DefaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{
		Version:      1,
		Server:       DefaultServerConfig(),
		Signals:      DefaultSignals(),
		MeasGroups:   DefaultMeasGroups(),
		Generics:     DefaultGenericEntries(),
		Disturbances: DefaultDisturbances(),
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
	if fc.Signals == nil {
		fc.Signals = DefaultSignals()
	}
	if fc.MeasGroups == nil {
		fc.MeasGroups = DefaultMeasGroups()
	}
	if fc.Generics == nil {
		fc.Generics = DefaultGenericEntries()
	}
	if fc.Disturbances == nil {
		fc.Disturbances = DefaultDisturbances()
	}
}

// ClientConfig configures the IEC 60870-5-103 control system (primary station).
type ClientConfig struct {
	core.SerialConfig
	Transport           string `json:"transport"`           // "tcp" (default) | "serial"
	Host                string `json:"host"`                // TCP target host
	Port                int    `json:"port"`                // TCP port (default 2404)
	LinkAddr            uint8  `json:"linkAddr"`            // target relay link address (0..254)
	CommonAddress       uint8  `json:"commonAddress"`       // target ASDU CA
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`    // per-frame response timeout
	AutoReconnect       bool   `json:"autoReconnect"`       // TCP auto-reconnect (default true)
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"` // TCP reconnect interval (default 3000ms)
	AutoPoll            bool   `json:"autoPoll"`            // optional background Class 1/2 polling (default false)
	PollIntervalMs      int    `json:"pollIntervalMs"`      // background poll interval when AutoPoll=true
	AutoReadClass1OnACD bool   `json:"autoReadClass1OnAcd"` // drain Class 1 when an active transaction reports ACD=1
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig:        core.DefaultSerialConfig(9600, 8, "E", "1", 1000),
		Transport:           TransportTCP,
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		LinkAddr:            1,
		CommonAddress:       1,
		RequestTimeoutMs:    2000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		AutoPoll:            false,
		PollIntervalMs:      1000,
		AutoReadClass1OnACD: true,
	}
}

func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "E", "1", 1000)
	c.Transport = normalizeTransport(c.Transport)
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.LinkAddr == BroadcastLinkAddr {
		c.LinkAddr = 1
	}
	if c.CommonAddress == 0 {
		c.CommonAddress = c.LinkAddr
	}
	if c.RequestTimeoutMs < 150 {
		c.RequestTimeoutMs = 2000
	} else if c.RequestTimeoutMs > 30000 {
		c.RequestTimeoutMs = 30000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.PollIntervalMs < 200 {
		c.PollIntervalMs = 1000
	} else if c.PollIntervalMs > 60000 {
		c.PollIntervalMs = 60000
	}
}
