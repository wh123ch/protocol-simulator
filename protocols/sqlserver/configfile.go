package sqlserver

import (
	"encoding/json"
	"os"
	"strings"

	"protosim/core"
)

// ServerConfigFileName is the standalone JSON configuration filename for the SQL Server simulator.
const ServerConfigFileName = "sqlserver-server.json"

// SQLUser defines a simulated SQL Server authentication login.
type SQLUser struct {
	UserName string `json:"userName"`
	Password string `json:"password"`
	Role     string `json:"role"`
	Enabled  bool   `json:"enabled"`
}

// ServerConfig configures the plain-TCP MS-TDS 7.4 server simulator.
type ServerConfig struct {
	Host            string                `json:"host"`
	Port            int                   `json:"port"`
	Transport       string                `json:"transport"`
	ServerName      string                `json:"serverName"`
	InstanceName    string                `json:"instanceName"`
	DefaultDatabase string                `json:"defaultDatabase"`
	AllowAnonymous  bool                  `json:"allowAnonymous"`
	PacketSize      int                   `json:"packetSize"`
	VersionMajor    int                   `json:"versionMajor"`
	VersionMinor    int                   `json:"versionMinor"`
	VersionBuild    int                   `json:"versionBuild"`
	Users           []SQLUser             `json:"users"`
	Governance      core.GovernanceConfig `json:"governance"`
}

// ClientConfig configures the plain-TCP MS-TDS 7.4 client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	Database            string `json:"database"`
	UserName            string `json:"userName"`
	Password            string `json:"password"`
	AppName             string `json:"appName"`
	PacketSize          int    `json:"packetSize"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

// ServerFileConfig wraps ServerConfig with a schema version for sqlserver-server.json.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

// DefaultServerConfig returns recommended defaults (sa / ProtoSim123!, plain TCP 1433, ENCRYPT_NOT_SUP).
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Transport:       "tcp",
		ServerName:      "PROTOSIM-MSSQL",
		InstanceName:    "MSSQLSERVER",
		DefaultDatabase: "demo",
		AllowAnonymous:  false,
		PacketSize:      DefaultPacketSize,
		VersionMajor:    15,
		VersionMinor:    0,
		VersionBuild:    4000,
		Users: []SQLUser{
			{UserName: "sa", Password: "ProtoSim123!", Role: "sysadmin", Enabled: true},
			{UserName: "reader", Password: "Reader123!", Role: "db_datareader", Enabled: true},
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
		Database:            "demo",
		UserName:            "sa",
		Password:            "ProtoSim123!",
		AppName:             "ProtoSim-TDS-Client",
		PacketSize:          DefaultPacketSize,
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
	if strings.TrimSpace(c.ServerName) == "" {
		c.ServerName = "PROTOSIM-MSSQL"
	}
	if strings.TrimSpace(c.InstanceName) == "" {
		c.InstanceName = "MSSQLSERVER"
	}
	if strings.TrimSpace(c.DefaultDatabase) == "" {
		c.DefaultDatabase = "demo"
	}
	c.PacketSize = clampPacketSize(c.PacketSize)
	if c.VersionMajor <= 0 {
		c.VersionMajor = 15
	}
	if c.VersionMinor < 0 {
		c.VersionMinor = 0
	}
	if c.VersionBuild < 0 {
		c.VersionBuild = 4000
	}
	if c.Users == nil {
		c.Users = []SQLUser{}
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
	if strings.TrimSpace(c.Database) == "" {
		c.Database = "demo"
	}
	if strings.TrimSpace(c.AppName) == "" {
		c.AppName = "ProtoSim-TDS-Client"
	}
	c.PacketSize = clampPacketSize(c.PacketSize)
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
		fc.Server.Users = []SQLUser{}
	}
	fc.Server.normalize()
	return fc, nil
}
