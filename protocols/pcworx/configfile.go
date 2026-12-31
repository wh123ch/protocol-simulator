package pcworx

import (
	"strings"

	"protosim/core"
)

const ServerConfigFileName = "pcworx-server.json"

// ServerConfig defines persistent configuration for the PCWorx TCP 1962 server simulator.
type ServerConfig struct {
	Host       string                `json:"host"`
	Port       int                   `json:"port"`
	Transport  string                `json:"transport"` // "tcp" only
	Identity   PLCIdentity           `json:"identity"`
	Governance core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns default server settings pre-populated with pcworx-info.nse sample identity.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:       "0.0.0.0",
		Port:       DefaultPort,
		Transport:  "tcp",
		Identity:   DefaultPLCIdentity(),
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
	c.Identity.normalize()
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig defines connection settings for the PCWorx TCP 1962 client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "tcp" only
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	QueryOnConnect      bool   `json:"queryOnConnect"`
	KeepaliveIntervalMs int    `json:"keepaliveIntervalMs"` // 0 = disabled; reuses verified InfoRequest
}

// DefaultClientConfig returns safe client defaults aligned with ServerConfig.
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
		KeepaliveIntervalMs: 0,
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
	if c.KeepaliveIntervalMs < 0 {
		c.KeepaliveIntervalMs = 0
	} else if c.KeepaliveIntervalMs > 60000 {
		c.KeepaliveIntervalMs = 60000
	}
}
