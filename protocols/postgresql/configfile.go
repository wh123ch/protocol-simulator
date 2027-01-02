package postgresql

import (
	"encoding/json"
	"os"
	"strings"

	"protosim/core"
)

// ServerConfigFileName is the standalone JSON configuration filename for the PostgreSQL simulator.
const ServerConfigFileName = "postgresql-server.json"

// Auth mode values.
const (
	AuthModeTrust     = "trust"
	AuthModeCleartext = "cleartext"
	AuthModeMD5       = "md5"
)

// PGUser defines a simulated PostgreSQL role/login account.
type PGUser struct {
	UserName string `json:"userName"`
	Password string `json:"password"`
	Role     string `json:"role"`
	Enabled  bool   `json:"enabled"`
}

// ServerConfig configures the plain-TCP PostgreSQL v3 server simulator.
type ServerConfig struct {
	Host            string                `json:"host"`
	Port            int                   `json:"port"`
	Transport       string                `json:"transport"`
	AuthMode        string                `json:"authMode"` // trust | cleartext | md5
	DefaultDatabase string                `json:"defaultDatabase"`
	ServerVersion   string                `json:"serverVersion"`
	TimeZone        string                `json:"timeZone"`
	Users           []PGUser              `json:"users"`
	Governance      core.GovernanceConfig `json:"governance"`
}

// ClientConfig configures the plain-TCP PostgreSQL v3 client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	Database            string `json:"database"`
	UserName            string `json:"userName"`
	Password            string `json:"password"`
	AppName             string `json:"appName"`
	AuthMode            string `json:"authMode"` // hint for UI display (auto follows server challenge)
	SendSSLProbe        bool   `json:"sendSslProbe"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

// ServerFileConfig wraps ServerConfig with a schema version for postgresql-server.json.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

// DefaultServerConfig returns defaults: plain TCP 5432, md5 auth, postgres/postgres & admin/admin123.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Transport:       "tcp",
		AuthMode:        AuthModeMD5,
		DefaultDatabase: "postgres",
		ServerVersion:   "16.4 (ProtoSim PostgreSQL v3)",
		TimeZone:        "UTC",
		Users: []PGUser{
			{UserName: "postgres", Password: "postgres", Role: "superuser", Enabled: true},
			{UserName: "admin", Password: "admin123", Role: "rds_superuser", Enabled: true},
		},
		Governance: core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns defaults matching DefaultServerConfig.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		Database:            "postgres",
		UserName:            "postgres",
		Password:            "postgres",
		AppName:             "ProtoSim-PG-Client",
		AuthMode:            AuthModeMD5,
		SendSSLProbe:        false,
		RequestTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func normalizeAuthMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case AuthModeTrust:
		return AuthModeTrust
	case AuthModeCleartext, "password":
		return AuthModeCleartext
	default:
		return AuthModeMD5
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
	c.AuthMode = normalizeAuthMode(c.AuthMode)
	if strings.TrimSpace(c.DefaultDatabase) == "" {
		c.DefaultDatabase = "postgres"
	}
	if strings.TrimSpace(c.ServerVersion) == "" {
		c.ServerVersion = "16.4 (ProtoSim PostgreSQL v3)"
	}
	if strings.TrimSpace(c.TimeZone) == "" {
		c.TimeZone = "UTC"
	}
	if c.Users == nil {
		c.Users = []PGUser{}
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
	c.AuthMode = normalizeAuthMode(c.AuthMode)
	if strings.TrimSpace(c.Database) == "" {
		c.Database = "postgres"
	}
	if strings.TrimSpace(c.AppName) == "" {
		c.AppName = "ProtoSim-PG-Client"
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
		fc.Server.Users = []PGUser{}
	}
	fc.Server.normalize()
	return fc, nil
}
