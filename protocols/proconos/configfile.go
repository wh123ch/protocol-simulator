package proconos

import (
	"strings"

	"protosim/core"
)

// ServerConfigFileName is the default JSON file stored alongside the simulator binary/config dir.
const ServerConfigFileName = "proconos-server.json"

// ServerConfig defines persistent settings for the ProConOS info-query server simulator.
type ServerConfig struct {
	Host       string                `json:"host"`
	Port       int                   `json:"port"`
	Transport  string                `json:"transport"` // "tcp" only
	HeaderHex  string                `json:"headerHex"` // optional 11 bytes [1..11]; semantics unspecified by NSE
	DeviceInfo DeviceInfo            `json:"deviceInfo"`
	Governance core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns safe defaults aligned with proconos-info.nse.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:       "0.0.0.0",
		Port:       DefaultPort,
		Transport:  "tcp",
		HeaderHex:  DefaultHeaderHex,
		DeviceInfo: DefaultDeviceInfo(),
		Governance: core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if hdr, err := ParseHeaderHex(c.HeaderHex); err != nil {
		c.HeaderHex = DefaultHeaderHex
	} else {
		c.HeaderHex = core.FormatHexBytes(hdr[:])
	}
	c.DeviceInfo = NormalizeDeviceInfo(c.DeviceInfo)
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c *ServerConfig) validate() error {
	if _, err := ParseHeaderHex(c.HeaderHex); err != nil {
		return err
	}
	return nil
}

// ClientConfig defines settings for the ProConOS info-query client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "tcp" only
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	QueryOnConnect      bool   `json:"queryOnConnect"`
}

// DefaultClientConfig returns client defaults aligned with ServerConfig.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    3000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		QueryOnConnect:      true,
	}
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if c.ConnectTimeoutMs < 200 || c.ConnectTimeoutMs > 60000 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 200 || c.RequestTimeoutMs > 30000 {
		c.RequestTimeoutMs = 3000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

// ProbeRecord records a single query or raw-HEX probe exchange (no raw []byte).
type ProbeRecord struct {
	Time    string `json:"time"`
	Dir     string `json:"dir"`
	Peer    string `json:"peer"`
	Op      string `json:"op"`
	RawHex  string `json:"rawHex"`
	Summary string `json:"summary"`
	IsError bool   `json:"isError"`
}
