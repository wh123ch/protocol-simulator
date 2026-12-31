package imap

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

// ServerConfigFileName is the standalone JSON config filename for the IMAP server.
const ServerConfigFileName = "imap-server.json"

// UserConfig mirrors an account entry persisted inside imap-server.json.
type UserConfig struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	DisplayName string `json:"displayName"`
	Enabled     bool   `json:"enabled"`
	QuotaBytes  int64  `json:"quotaBytes"`
}

// ServerConfig defines plain-TCP IMAP4rev1 server settings (no TLS / STARTTLS / 993).
type ServerConfig struct {
	Host            string                `json:"host"`
	Port            int                   `json:"port"`
	Transport       string                `json:"transport"`
	Greeting        string                `json:"greeting"`
	MaxLiteralBytes int                   `json:"maxLiteralBytes"`
	IdleTimeoutSec  int                   `json:"idleTimeoutSec"`
	MaxIdleWaitSec  int                   `json:"maxIdleWaitSec"`
	AllowPlainLogin bool                  `json:"allowPlainLogin"`
	Users           []UserConfig          `json:"users,omitempty"`
	Governance      core.GovernanceConfig `json:"governance"`
}

// ClientConfig defines plain-TCP IMAP4rev1 client settings (no TLS / STARTTLS / 993).
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	Username            string `json:"username"`
	Password            string `json:"password"`
	AuthMethod          string `json:"authMethod"` // "login" | "plain" | "none"
	AutoLogin           bool   `json:"autoLogin"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
}

// DefaultServerConfig returns recommended defaults for plain-TCP IMAP simulation.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Transport:       "tcp",
		Greeting:        "ProtocolSim IMAP4rev1 Server (RFC 3501/2177, No TLS) ready",
		MaxLiteralBytes: MaxLiteralBytesDefault,
		IdleTimeoutSec:  1800,
		MaxIdleWaitSec:  1740,
		AllowPlainLogin: true, // LOGINDISABLED=false so plain-TCP LOGIN testing works
		Users:           []UserConfig{},
		Governance:      core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns recommended defaults for plain-TCP IMAP client.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		Username:            "alice@example.com",
		Password:            "alice123",
		AuthMethod:          "login",
		AutoLogin:           true,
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
	c.Greeting = strings.TrimSpace(c.Greeting)
	if c.Greeting == "" {
		c.Greeting = "ProtocolSim IMAP4rev1 Server (No TLS) ready"
	}
	if c.MaxLiteralBytes < 64*1024 {
		c.MaxLiteralBytes = MaxLiteralBytesDefault
	}
	if c.IdleTimeoutSec < 10 {
		c.IdleTimeoutSec = 1800
	}
	if c.MaxIdleWaitSec < 10 {
		c.MaxIdleWaitSec = 1740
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
	case "login", "plain", "none":
	default:
		c.AuthMethod = "login"
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
}

// ServerFileConfig wraps ServerConfig with a schema version for imap-server.json.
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
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 IMAP 配置文件失败: %w", "Failed to parse IMAP config file: %w"), err)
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
