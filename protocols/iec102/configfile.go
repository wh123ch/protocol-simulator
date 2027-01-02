package iec102

import (
	"strings"

	"protosim/core"
)

// ServerConfig configures the IEC 60870-5-102 Substation Energy RTU (secondary station).
// Original IEC 60870-5-102:1996 / DL/T 719-2000 defines serial FT 1.2 (9600 8E1);
// Transport="tcp" provides the common engineering extension "FT 1.2 over TCP" (default port 2404),
// NOT IEC 60870-5-104 APCI.
type ServerConfig struct {
	core.SerialConfig
	Transport        string                `json:"transport"`        // "tcp" (default) | "serial"
	Host             string                `json:"host"`             // TCP bind address
	Port             int                   `json:"port"`             // TCP port (default 2404)
	LinkAddr         uint16                `json:"linkAddr"`         // 2-byte LE link address (0..65534)
	CommonAddress    uint16                `json:"commonAddress"`    // 2-byte LE ASDU address
	StdYear          uint8                 `json:"stdYear"`          // Standard edition year offset (since 2000, 0..15)
	StdMonth         uint8                 `json:"stdMonth"`         // Standard edition month (1..12)
	Manufacturer     uint8                 `json:"manufacturer"`     // Manufacturer code (P_MP_NA_2)
	ProductID        uint32                `json:"productId"`        // 4-byte product code (P_MP_NA_2)
	CounterWidth     int                   `json:"counterWidth"`     // 4 (default), 3, or 2 bytes per counter
	UseSingleCharAck bool                  `json:"useSingleCharAck"` // allow 0xE5 when ACD=0
	SendEndOfInit    bool                  `json:"sendEndOfInit"`    // enqueue M_EI_NA_2 (70) on FC=0 reset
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
		StdYear:          0, // 2000 (DL/T 719-2000)
		StdMonth:         10,
		Manufacturer:     1,
		ProductID:        10201,
		CounterWidth:     4,
		UseSingleCharAck: true,
		SendEndOfInit:    true,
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
	if c.StdYear > 15 {
		c.StdYear = 15
	}
	if c.StdMonth == 0 || c.StdMonth > 12 {
		c.StdMonth = 10
	}
	if c.CounterWidth != 2 && c.CounterWidth != 3 && c.CounterWidth != 4 {
		c.CounterWidth = 4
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

// ServerFileConfig is persisted as protocolSim/iec102-server.json.
type ServerFileConfig struct {
	Version  int              `json:"version"`
	Server   ServerConfig     `json:"server"`
	Channels []CounterChannel `json:"channels"`
	History  []HistoryRecord  `json:"history"`
	SOEs     []SOERecord      `json:"soes"`
}

func DefaultServerFileConfig() ServerFileConfig {
	chs := DefaultChannels()
	return ServerFileConfig{
		Version:  1,
		Server:   DefaultServerConfig(),
		Channels: chs,
		History:  DefaultHistory(chs),
		SOEs:     DefaultSOEs(),
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
	if fc.Channels == nil {
		fc.Channels = DefaultChannels()
	}
	if fc.History == nil {
		fc.History = DefaultHistory(fc.Channels)
	}
	if fc.SOEs == nil {
		fc.SOEs = DefaultSOEs()
	}
}

// ClientConfig configures the IEC 60870-5-102 Master Station (primary station).
type ClientConfig struct {
	core.SerialConfig
	Transport           string `json:"transport"`           // "tcp" (default) | "serial"
	Host                string `json:"host"`                // TCP target host
	Port                int    `json:"port"`                // TCP port (default 2404)
	LinkAddr            uint16 `json:"linkAddr"`            // 2-byte LE target link address
	CommonAddress       uint16 `json:"commonAddress"`       // 2-byte LE target ASDU address
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`    // per-frame response timeout
	AutoReconnect       bool   `json:"autoReconnect"`       // TCP auto-reconnect (default true)
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"` // TCP reconnect interval (default 3000ms)
	AutoDrainClass1     bool   `json:"autoDrainClass1"`     // drain Class 1 automatically while ACD=1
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
		AutoDrainClass1:     true,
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
}
