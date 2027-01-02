package nats

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

// ServerConfigFileName is the standalone JSON config filename for the NATS broker.
const ServerConfigFileName = "nats-server.json"

// Auth mode constants shared by server and client.
const (
	AuthNone     = "none"
	AuthUserPass = "userpass"
	AuthToken    = "token"
)

// SeededSubject defines a pre-registered demo subject shown in the server monitor UI.
type SeededSubject struct {
	Subject string `json:"subject"`
	Note    string `json:"note"`
}

// ServerConfig defines NATS broker settings persisted in nats-server.json.
type ServerConfig struct {
	Host            string                `json:"host"`
	Port            int                   `json:"port"`
	Transport       string                `json:"transport"`
	ServerName      string                `json:"serverName"`
	MaxPayload      int                   `json:"maxPayload"`
	MaxControlLine  int                   `json:"maxControlLine"`
	AuthMode        string                `json:"authMode"` // "none" | "userpass" | "token"
	Username        string                `json:"username"`
	Password        string                `json:"password"`
	AuthToken       string                `json:"authToken"`
	AllowNoConnect  bool                  `json:"allowNoConnect"`
	DefaultVerbose  bool                  `json:"defaultVerbose"`
	PingIntervalSec int                   `json:"pingIntervalSec"`
	MaxPingsOut     int                   `json:"maxPingsOut"`
	IdleTimeoutSec  int                   `json:"idleTimeoutSec"`
	SeededSubjects  []SeededSubject       `json:"seededSubjects"`
	Governance      core.GovernanceConfig `json:"governance"`
}

// ClientConfig defines NATS client settings.
type ClientConfig struct {
	Host                   string `json:"host"`
	Port                   int    `json:"port"`
	Transport              string `json:"transport"`
	Name                   string `json:"name"`
	AuthMode               string `json:"authMode"` // "none" | "userpass" | "token"
	User                   string `json:"user"`
	Pass                   string `json:"pass"`
	AuthToken              string `json:"authToken"`
	Verbose                bool   `json:"verbose"`
	Pedantic               bool   `json:"pedantic"`
	Echo                   bool   `json:"echo"`
	Headers                bool   `json:"headers"`
	NoResponders           bool   `json:"noResponders"`
	AutoReconnect          bool   `json:"autoReconnect"`
	ReconnectIntervalMs    int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs       int    `json:"connectTimeoutMs"`
	RequestTimeoutMs       int    `json:"requestTimeoutMs"`
	ResubscribeOnReconnect bool   `json:"resubscribeOnReconnect"`
}

// DefaultSeededSubjects returns pre-seeded demo subjects for the broker UI.
func DefaultSeededSubjects() []SeededSubject {
	return []SeededSubject{
		{Subject: "sensors.temperature", Note: "Demo telemetry subject"},
		{Subject: "orders.created", Note: "Demo order event subject"},
		{Subject: "jobs.worker", Note: "Demo queue-group worker subject"},
		{Subject: "alerts.>", Note: "Demo wildcard alert hierarchy"},
		{Subject: "rpc.echo", Note: "Demo request-reply subject"},
	}
}

// DefaultServerConfig returns recommended defaults for the NATS broker simulator.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Transport:       "tcp",
		ServerName:      "ProtoSim-NATS",
		MaxPayload:      DefaultMaxPayload,
		MaxControlLine:  DefaultMaxControlLine,
		AuthMode:        AuthNone,
		Username:        "nats",
		Password:        "nats",
		AuthToken:       "",
		AllowNoConnect:  true,
		DefaultVerbose:  false,
		PingIntervalSec: 120,
		MaxPingsOut:     2,
		IdleTimeoutSec:  0,
		SeededSubjects:  DefaultSeededSubjects(),
		Governance:      core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns recommended defaults for the NATS client simulator.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                   "127.0.0.1",
		Port:                   DefaultPort,
		Transport:              "tcp",
		Name:                   "ProtoSim-NATS-Client",
		AuthMode:               AuthNone,
		User:                   "nats",
		Pass:                   "nats",
		AuthToken:              "",
		Verbose:                false,
		Pedantic:               false,
		Echo:                   true,
		Headers:                true,
		NoResponders:           true,
		AutoReconnect:          true,
		ReconnectIntervalMs:    core.DefaultReconnectIntervalMs,
		ConnectTimeoutMs:       5000,
		RequestTimeoutMs:       5000,
		ResubscribeOnReconnect: true,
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
	c.ServerName = strings.TrimSpace(c.ServerName)
	if c.ServerName == "" {
		c.ServerName = "ProtoSim-NATS"
	}
	if c.MaxPayload < 64 {
		c.MaxPayload = DefaultMaxPayload
	} else if c.MaxPayload > 64*1024*1024 {
		c.MaxPayload = 64 * 1024 * 1024
	}
	if c.MaxControlLine < 128 {
		c.MaxControlLine = DefaultMaxControlLine
	} else if c.MaxControlLine > 65536 {
		c.MaxControlLine = 65536
	}
	c.AuthMode = strings.ToLower(strings.TrimSpace(c.AuthMode))
	switch c.AuthMode {
	case AuthUserPass, AuthToken:
	default:
		c.AuthMode = AuthNone
	}
	if c.PingIntervalSec < 0 {
		c.PingIntervalSec = 0
	}
	if c.MaxPingsOut <= 0 {
		c.MaxPingsOut = 2
	}
	if c.IdleTimeoutSec < 0 {
		c.IdleTimeoutSec = 0
	}
	if c.SeededSubjects == nil {
		c.SeededSubjects = DefaultSeededSubjects()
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
	c.Name = strings.TrimSpace(c.Name)
	c.AuthMode = strings.ToLower(strings.TrimSpace(c.AuthMode))
	switch c.AuthMode {
	case AuthUserPass, AuthToken:
	default:
		c.AuthMode = AuthNone
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
}

// ServerFileConfig wraps ServerConfig with a schema version for nats-server.json.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func defaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{
		Version: 1,
		Server:  DefaultServerConfig(),
	}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
}

func marshalServerFileConfig(fc ServerFileConfig) ([]byte, error) {
	fc.normalize()
	data, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := defaultServerFileConfig()
	if err := json.Unmarshal(data, &fc); err != nil {
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 NATS 配置文件失败: %w", "Failed to parse NATS config file: %w"), err)
	}
	fc.normalize()
	return fc, nil
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if strings.TrimSpace(path) == "" {
		return errors.New(core.Tr("配置文件路径不能为空", "Config file path cannot be empty"))
	}
	fc.normalize()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf(core.Tr("创建配置目录失败: %w", "Failed to create config directory: %w"), err)
	}
	return core.WriteJSONFileAtomic(path, fc)
}
