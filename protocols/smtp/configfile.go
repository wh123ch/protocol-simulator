package smtp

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

// ServerConfigFileName is the standalone JSON config filename for the SMTP server.
const ServerConfigFileName = "smtp-server.json"

// UserConfig mirrors an account entry persisted inside smtp-server.json.
type UserConfig struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	DisplayName string `json:"displayName"`
	Enabled     bool   `json:"enabled"`
	QuotaBytes  int64  `json:"quotaBytes"`
}

// ServerConfig defines plain-TCP SMTP server settings (no TLS / STARTTLS).
type ServerConfig struct {
	Host              string                `json:"host"`
	Port              int                   `json:"port"`
	Transport         string                `json:"transport"`
	Domain            string                `json:"domain"`
	RelayDomains      []string              `json:"relayDomains"`
	Greeting          string                `json:"greeting"`
	MaxMessageSize    int                   `json:"maxMessageSize"`
	MaxRecipients     int                   `json:"maxRecipients"`
	RequireAuth       bool                  `json:"requireAuth"`
	AllowRelay        bool                  `json:"allowRelay"`
	AutoCreateMailbox bool                  `json:"autoCreateMailbox"`
	SaveToSent        bool                  `json:"saveToSent"`
	IdleTimeoutSec    int                   `json:"idleTimeoutSec"`
	Users             []UserConfig          `json:"users,omitempty"`
	Governance        core.GovernanceConfig `json:"governance"`
}

// ClientConfig defines plain-TCP SMTP client settings (no TLS / STARTTLS).
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	HeloDomain          string `json:"heloDomain"`
	AuthMethod          string `json:"authMethod"` // "none" | "auto" | "plain" | "login"
	Username            string `json:"username"`
	Password            string `json:"password"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
}

// DefaultServerConfig returns recommended defaults for plain-TCP SMTP simulation.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:              "0.0.0.0",
		Port:              DefaultPort,
		Transport:         "tcp",
		Domain:            mail.DefaultDemoDomain,
		RelayDomains:      []string{mail.DefaultDemoDomain, "local.test"},
		Greeting:          "ProtocolSim SMTP Server (RFC 5321/5322/4954, No TLS) ready",
		MaxMessageSize:    10 * 1024 * 1024,
		MaxRecipients:     100,
		RequireAuth:       false,
		AllowRelay:        false,
		AutoCreateMailbox: false,
		SaveToSent:        true,
		IdleTimeoutSec:    300,
		Users:             []UserConfig{},
		Governance:        core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns recommended defaults for plain-TCP SMTP client.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		HeloDomain:          "client.example.com",
		AuthMethod:          "auto",
		Username:            "alice@example.com",
		Password:            "alice123",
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
	if c.RelayDomains == nil {
		c.RelayDomains = []string{c.Domain}
	} else {
		cleaned := make([]string, 0, len(c.RelayDomains))
		seen := make(map[string]bool)
		for _, d := range c.RelayDomains {
			low := strings.ToLower(strings.TrimSpace(d))
			if low != "" && !seen[low] {
				seen[low] = true
				cleaned = append(cleaned, low)
			}
		}
		if len(cleaned) == 0 {
			cleaned = []string{c.Domain}
		}
		c.RelayDomains = cleaned
	}
	c.Greeting = strings.TrimSpace(c.Greeting)
	if c.Greeting == "" {
		c.Greeting = "ProtocolSim SMTP Server (No TLS) ready"
	}
	if c.MaxMessageSize < 64*1024 {
		c.MaxMessageSize = 10 * 1024 * 1024
	}
	if c.MaxRecipients < 100 {
		c.MaxRecipients = 100
	}
	if c.IdleTimeoutSec < 10 {
		c.IdleTimeoutSec = 300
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
	c.HeloDomain = strings.TrimSpace(c.HeloDomain)
	if c.HeloDomain == "" {
		c.HeloDomain = "client.example.com"
	}
	c.AuthMethod = strings.ToLower(strings.TrimSpace(c.AuthMethod))
	switch c.AuthMethod {
	case "none", "auto", "plain", "login":
	default:
		c.AuthMethod = "auto"
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
}

// ServerFileConfig wraps ServerConfig with a schema version for smtp-server.json.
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
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 SMTP 配置文件失败: %w", "Failed to parse SMTP config file: %w"), err)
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
