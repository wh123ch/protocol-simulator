package dali2

import (
	"strings"

	"protosim/core"
)

// ServerConfig configures the DALI-2 virtual bus & luminaire simulator.
type ServerConfig struct {
	core.SerialConfig
	Transport         string                `json:"transport"`         // "tcp" (default) | "serial"
	Host              string                `json:"host"`              // TCP bind address
	Port              int                   `json:"port"`              // TCP port (default 50200)
	StrictSendTwice   bool                  `json:"strictSendTwice"`   // require identical frame twice within window
	SendTwiceWindowMs int                   `json:"sendTwiceWindowMs"` // default 100ms per IEC 62386-101/102
	Governance        core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig:      core.DefaultSerialConfig(9600, 8, "N", "1", 1000),
		Transport:         TransportTCP,
		Host:              "0.0.0.0",
		Port:              DefaultPort,
		StrictSendTwice:   true,
		SendTwiceWindowMs: DefaultSendTwiceWindowMs,
		Governance:        core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "N", "1", 1000)
	c.Transport = normalizeTransport(c.Transport)
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.SendTwiceWindowMs < 50 {
		c.SendTwiceWindowMs = DefaultSendTwiceWindowMs
	} else if c.SendTwiceWindowMs > 5000 {
		c.SendTwiceWindowMs = 5000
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

// ServerFileConfig is persisted in host.ConfigDir()/dali2-server.json.
type ServerFileConfig struct {
	Version    int                `json:"version"`
	Server     ServerConfig       `json:"server"`
	Luminaires []LuminaireState   `json:"luminaires"`
	Device     ControlDeviceState `json:"device"`
}

func DefaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{
		Version:    1,
		Server:     DefaultServerConfig(),
		Luminaires: DefaultLuminaires(),
		Device:     DefaultControlDevice(),
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
	if fc.Luminaires == nil {
		fc.Luminaires = DefaultLuminaires()
	} else {
		for i := range fc.Luminaires {
			fc.Luminaires[i].normalize()
		}
	}
	if fc.Device.Name == "" {
		fc.Device = DefaultControlDevice()
	}
}

// ClientConfig configures the DALI-2 master/controller client.
type ClientConfig struct {
	core.SerialConfig
	Transport           string `json:"transport"`           // "tcp" (default) | "serial"
	Host                string `json:"host"`                // TCP target host
	Port                int    `json:"port"`                // TCP port (default 50200)
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`    // per-query response timeout
	AutoReconnect       bool   `json:"autoReconnect"`       // TCP auto-reconnect (default true)
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"` // TCP reconnect interval (default 3000ms)
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig:        core.DefaultSerialConfig(9600, 8, "N", "1", 1000),
		Transport:           TransportTCP,
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		RequestTimeoutMs:    2000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "N", "1", 1000)
	c.Transport = normalizeTransport(c.Transport)
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.RequestTimeoutMs < 150 {
		c.RequestTimeoutMs = 2000
	} else if c.RequestTimeoutMs > 30000 {
		c.RequestTimeoutMs = 30000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}
