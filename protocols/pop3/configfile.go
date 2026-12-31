package pop3

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
	"protosim/core/mail"
)

// ServerConfigFileName is the standalone JSON config filename for the POP3 server.
const ServerConfigFileName = "pop3-server.json"

// UserConfig mirrors an account entry persisted inside pop3-server.json.
type UserConfig struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	DisplayName string `json:"displayName"`
	Enabled     bool   `json:"enabled"`
	QuotaBytes  int64  `json:"quotaBytes"`
}

// ServerConfig defines plain-TCP POP3 server settings (no TLS / STLS / POP3S).
type ServerConfig struct {
	Host           string                `json:"host"`
	Port           int                   `json:"port"`
	Transport      string                `json:"transport"`
	Domain         string                `json:"domain"`
	Greeting       string                `json:"greeting"`
	EnableAPOP     bool                  `json:"enableAPOP"`
	AllowUserPass  bool                  `json:"allowUserPass"`
	EnableTop      bool                  `json:"enableTop"`
	IdleTimeoutSec int                   `json:"idleTimeoutSec"`
	Users          []UserConfig          `json:"users,omitempty"`
	Governance     core.GovernanceConfig `json:"governance"`
}

// ClientConfig defines plain-TCP POP3 client settings (no TLS / STLS / POP3S).
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	AuthMethod          string `json:"authMethod"` // "user_pass" | "apop" | "manual"
	Username            string `json:"username"`
	Password            string `json:"password"`
	AutoCapa            bool   `json:"autoCapa"`
	AutoRefresh         bool   `json:"autoRefresh"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
}

// DefaultServerConfig returns recommended defaults for plain-TCP POP3 simulation.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:           "0.0.0.0",
		Port:           DefaultPort,
		Transport:      "tcp",
		Domain:         mail.DefaultDemoDomain,
		Greeting:       "ProtocolSim POP3 Server (RFC 1939/2449, No TLS) ready",
		EnableAPOP:     true,
		AllowUserPass:  true,
		EnableTop:      true,
		IdleTimeoutSec: 600, // RFC 1939 §3 autologout timer >= 10 minutes
		Users:          []UserConfig{},
		Governance:     core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns recommended defaults for plain-TCP POP3 client.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		AuthMethod:          "user_pass",
		Username:            "alice@example.com",
		Password:            "alice123",
		AutoCapa:            true,
		AutoRefresh:         true,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    5000,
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
	c.Domain = strings.ToLower(strings.TrimSpace(c.Domain))
	if c.Domain == "" {
		c.Domain = mail.DefaultDemoDomain
	}
	c.Greeting = strings.TrimSpace(c.Greeting)
	if c.Greeting == "" {
		c.Greeting = "ProtocolSim POP3 Server (No TLS) ready"
	}
	if !c.EnableAPOP && !c.AllowUserPass {
		c.AllowUserPass = true
	}
	if c.IdleTimeoutSec < 10 {
		c.IdleTimeoutSec = 600
	}
	if c.Users == nil {
		c.Users = []UserConfig{}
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
	c.AuthMethod = strings.ToLower(strings.TrimSpace(c.AuthMethod))
	switch c.AuthMethod {
	case "user_pass", "apop", "manual":
	case "auto":
		c.AuthMethod = "user_pass"
	default:
		c.AuthMethod = "user_pass"
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
}

// ServerFileConfig wraps ServerConfig with a schema version for pop3-server.json.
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
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 POP3 配置文件失败: %w", "Failed to parse POP3 config file: %w"), err)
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
