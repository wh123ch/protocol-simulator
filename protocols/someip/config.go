package someip

import (
	"encoding/json"
	"strings"

	"protosim/core"
)

// ServerConfig holds persisted server listener, SD, demo service, and governance settings.
type ServerConfig struct {
	Host               string                `json:"host"`
	Port               int                   `json:"port"`
	Transport          string                `json:"transport"` // "both" | "udp" | "tcp"
	SDEnabled          bool                  `json:"sdEnabled"`
	SDPort             int                   `json:"sdPort"` // 0 => follows Port
	SDMulticastEnabled bool                  `json:"sdMulticastEnabled"`
	SDMulticastGroup   string                `json:"sdMulticastGroup"`
	OfferIntervalMs    int                   `json:"offerIntervalMs"` // 0 disables periodic offers
	OfferTTL           uint32                `json:"offerTtl"`
	EventIntervalMs    int                   `json:"eventIntervalMs"` // 0 disables periodic notifications
	MaxPayloadBytes    int                   `json:"maxPayloadBytes"`
	Services           []ServiceDef          `json:"services"`
	Governance         core.GovernanceConfig `json:"governance"`
}

// ServerFileConfig wraps ServerConfig for JSON persistence.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		Transport:          "both",
		SDEnabled:          true,
		SDPort:             0,
		SDMulticastEnabled: false,
		SDMulticastGroup:   DefaultSDMulticast,
		OfferIntervalMs:    3000,
		OfferTTL:           10,
		EventIntervalMs:    2000,
		MaxPayloadBytes:    MaxMessagePayload,
		Services:           DefaultDemoServices(),
		Governance:         core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "tcp":
		c.Transport = "tcp"
	case "udp":
		c.Transport = "udp"
	default:
		c.Transport = "both"
	}
	if c.SDPort < 0 || c.SDPort > 65535 {
		c.SDPort = 0
	}
	if strings.TrimSpace(c.SDMulticastGroup) == "" {
		c.SDMulticastGroup = DefaultSDMulticast
	}
	if c.OfferIntervalMs < 0 {
		c.OfferIntervalMs = 0
	} else if c.OfferIntervalMs > 0 && c.OfferIntervalMs < 200 {
		c.OfferIntervalMs = 200
	}
	if c.OfferTTL == 0 {
		c.OfferTTL = 10
	} else if c.OfferTTL > 0xFFFFFF {
		c.OfferTTL = 0xFFFFFF
	}
	if c.EventIntervalMs < 0 {
		c.EventIntervalMs = 0
	} else if c.EventIntervalMs > 0 && c.EventIntervalMs < 200 {
		c.EventIntervalMs = 200
	}
	if c.MaxPayloadBytes <= 0 || c.MaxPayloadBytes > MaxMessagePayload {
		c.MaxPayloadBytes = MaxMessagePayload
	}
	if len(c.Services) == 0 {
		c.Services = DefaultDemoServices()
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) effectiveSDPort() int {
	if c.SDPort > 0 {
		return c.SDPort
	}
	return c.Port
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	fc.Version = 1
	fc.Server.normalize()
	return core.WriteJSONFileAtomic(path, fc)
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	var fc ServerFileConfig
	if err := core.ReadJSONFile(path, &fc); err != nil {
		return fc, err
	}
	fc.Server.normalize()
	return fc, nil
}

func marshalServerFileConfig(fc ServerFileConfig) ([]byte, error) {
	fc.Version = 1
	fc.Server.normalize()
	return json.MarshalIndent(fc, "", "  ")
}

// ClientConfig configures the SOME/IP Service Consumer client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "tcp" | "udp"
	SDEnabled           bool   `json:"sdEnabled"`
	SDPort              int    `json:"sdPort"` // 0 => follows Port
	SDMulticastEnabled  bool   `json:"sdMulticastEnabled"`
	SDMulticastGroup    string `json:"sdMulticastGroup"`
	ClientID            uint16 `json:"clientId"`
	LocalPort           int    `json:"localPort"` // UDP local port (0 = ephemeral)
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		SDEnabled:           true,
		SDPort:              0,
		SDMulticastEnabled:  false,
		SDMulticastGroup:    DefaultSDMulticast,
		ClientID:            0x0001,
		LocalPort:           0,
		RequestTimeoutMs:    3000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "udp":
		c.Transport = "udp"
	default:
		c.Transport = "tcp"
	}
	if c.SDPort < 0 || c.SDPort > 65535 {
		c.SDPort = 0
	}
	if strings.TrimSpace(c.SDMulticastGroup) == "" {
		c.SDMulticastGroup = DefaultSDMulticast
	}
	if c.LocalPort < 0 || c.LocalPort > 65535 {
		c.LocalPort = 0
	}
	if c.RequestTimeoutMs <= 0 {
		c.RequestTimeoutMs = 3000
	} else if c.RequestTimeoutMs > 60000 {
		c.RequestTimeoutMs = 60000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

func (c ClientConfig) effectiveSDPort() int {
	if c.SDPort > 0 {
		return c.SDPort
	}
	return c.Port
}
