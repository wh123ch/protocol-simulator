package mongodb

import (
	"encoding/json"
	"os"
	"strings"

	"protosim/core"
)

// ServerConfigFileName is the standalone JSON config filename persisted under host.ConfigDir().
const ServerConfigFileName = "mongodb-server.json"

// ServerConfig configures the plaintext TCP MongoDB Wire Protocol simulator.
type ServerConfig struct {
	Host             string                `json:"host"`
	Port             int                   `json:"port"`
	Transport        string                `json:"transport"`
	DefaultDatabase  string                `json:"defaultDatabase"`
	ServerVersion    string                `json:"serverVersion"`
	MaxWireVersion   int                   `json:"maxWireVersion"`
	DefaultBatchSize int                   `json:"defaultBatchSize"`
	RequireChecksum  bool                  `json:"requireChecksum"`
	Governance       core.GovernanceConfig `json:"governance"`
}

// ClientConfig configures the plaintext TCP MongoDB client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	Database            string `json:"database"`
	AppName             string `json:"appName"`
	UseChecksum         bool   `json:"useChecksum"`
	UseLegacyIsMaster   bool   `json:"useLegacyIsMaster"`
	UseDocSequence      bool   `json:"useDocSequence"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

// ServerFileConfig wraps ServerConfig with a schema version for mongodb-server.json.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

// DefaultServerConfig returns plaintext TCP 27017 defaults.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:             "0.0.0.0",
		Port:             DefaultPort,
		Transport:        "tcp",
		DefaultDatabase:  "demo",
		ServerVersion:    "7.0.14 (ProtoSim MongoDB)",
		MaxWireVersion:   MaxWireVersion,
		DefaultBatchSize: 101,
		RequireChecksum:  false,
		Governance:       core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns client defaults matching DefaultServerConfig.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		Database:            "demo",
		AppName:             "ProtoSim-MongoDB-Client",
		UseChecksum:         false,
		UseLegacyIsMaster:   false,
		UseDocSequence:      false,
		RequestTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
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
	c.DefaultDatabase = strings.TrimSpace(c.DefaultDatabase)
	if c.DefaultDatabase == "" {
		c.DefaultDatabase = "demo"
	}
	c.ServerVersion = strings.TrimSpace(c.ServerVersion)
	if c.ServerVersion == "" {
		c.ServerVersion = "7.0.14 (ProtoSim MongoDB)"
	}
	if c.MaxWireVersion <= 0 {
		c.MaxWireVersion = MaxWireVersion
	}
	if c.DefaultBatchSize <= 0 {
		c.DefaultBatchSize = 101
	} else if c.DefaultBatchSize > 10000 {
		c.DefaultBatchSize = 10000
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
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
	c.Database = strings.TrimSpace(c.Database)
	if c.Database == "" {
		c.Database = "demo"
	}
	c.AppName = strings.TrimSpace(c.AppName)
	if c.AppName == "" {
		c.AppName = "ProtoSim-MongoDB-Client"
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
	return core.WriteJSONFileAtomic(path, fc)
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := ServerFileConfig{Version: 1, Server: DefaultServerConfig()}
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	fc.Server.normalize()
	return fc, nil
}
