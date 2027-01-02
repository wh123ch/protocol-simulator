package mysql

import (
	"encoding/json"
	"os"
	"strings"

	"protosim/core"
)

// ServerConfigFileName is the standalone JSON configuration filename for the MySQL simulator.
const ServerConfigFileName = "mysql-server.json"

// MySQLUser defines a simulated MySQL user account.
// Password is never emitted in logs; UI table displays [REDACTED].
type MySQLUser struct {
	UserName string `json:"userName"`
	Password string `json:"password"`
	Host     string `json:"host"`
	Role     string `json:"role"`
	Enabled  bool   `json:"enabled"`
}

// ServerConfig configures the plain-TCP MySQL Wire Protocol v10 server simulator.
type ServerConfig struct {
	Host               string                `json:"host"`
	Port               int                   `json:"port"`
	Transport          string                `json:"transport"`
	ServerVersion      string                `json:"serverVersion"`
	DefaultDatabase    string                `json:"defaultDatabase"`
	CharsetID          int                   `json:"charsetId"`
	AllowEmptyPassword bool                  `json:"allowEmptyPassword"`
	TrustAuth          bool                  `json:"trustAuth"`
	DeprecateEOF       bool                  `json:"deprecateEOF"`
	ForceAuthSwitch    bool                  `json:"forceAuthSwitch"`
	Users              []MySQLUser           `json:"users"`
	Governance         core.GovernanceConfig `json:"governance"`
}

// ClientConfig configures the plain-TCP MySQL Wire Protocol v10 client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	User                string `json:"user"`
	Password            string `json:"password"`
	Database            string `json:"database"`
	CharsetID           int    `json:"charsetId"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

// ServerFileConfig wraps ServerConfig with a schema version for mysql-server.json.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

// DefaultServerConfig returns recommended defaults (root/root123, admin/admin123, TCP 3306 plaintext).
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		Transport:          "tcp",
		ServerVersion:      "8.0.36-ProtoSim",
		DefaultDatabase:    "demo",
		CharsetID:          DefaultCharsetID,
		AllowEmptyPassword: false,
		TrustAuth:          false,
		DeprecateEOF:       false,
		ForceAuthSwitch:    false,
		Users: []MySQLUser{
			{UserName: "root", Password: "root123", Host: "%", Role: "ALL PRIVILEGES", Enabled: true},
			{UserName: "admin", Password: "admin123", Host: "%", Role: "ADMIN", Enabled: true},
		},
		Governance: core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns recommended defaults matching DefaultServerConfig.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		User:                "root",
		Password:            "root123",
		Database:            "demo",
		CharsetID:           DefaultCharsetID,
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
	if strings.TrimSpace(c.ServerVersion) == "" {
		c.ServerVersion = "8.0.36-ProtoSim"
	}
	if strings.TrimSpace(c.DefaultDatabase) == "" {
		c.DefaultDatabase = "demo"
	}
	if c.CharsetID <= 0 || c.CharsetID > 255 {
		c.CharsetID = DefaultCharsetID
	}
	if c.Users == nil {
		c.Users = []MySQLUser{}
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
	if c.CharsetID <= 0 || c.CharsetID > 255 {
		c.CharsetID = DefaultCharsetID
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
	var probe struct {
		Server struct {
			Users json.RawMessage `json:"users"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if strings.TrimSpace(string(probe.Server.Users)) == "[]" {
		fc.Server.Users = []MySQLUser{}
	}
	fc.Server.normalize()
	return fc, nil
}
