package redis

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

// ServerConfigFileName is the standalone JSON config filename for the Redis server.
const ServerConfigFileName = "redis-server.json"

// ServerConfig defines plain-TCP RESP2/RESP3 Redis server settings.
type ServerConfig struct {
	Host                   string                `json:"host"`
	Port                   int                   `json:"port"`
	Transport              string                `json:"transport"`
	Username               string                `json:"username"`
	RequirePass            string                `json:"requirePass"`
	Databases              int                   `json:"databases"`
	MaxBulkLen             int                   `json:"maxBulkLen"`
	IdleTimeoutSec         int                   `json:"idleTimeoutSec"`
	ActiveExpireIntervalMs int                   `json:"activeExpireIntervalMs"`
	ServerVersion          string                `json:"serverVersion"`
	SeedDemoData           bool                  `json:"seedDemoData"`
	Governance             core.GovernanceConfig `json:"governance"`
}

// ClientConfig defines plain-TCP RESP2/RESP3 Redis client settings.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	RespVersion         int    `json:"respVersion"` // 2 | 3
	Username            string `json:"username"`
	Password            string `json:"password"`
	ClientName          string `json:"clientName"`
	AutoHello           bool   `json:"autoHello"`
	DB                  int    `json:"db"`
	MaxBulkLen          int    `json:"maxBulkLen"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
}

// DefaultServerConfig returns recommended defaults for the Redis simulator server.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                   "0.0.0.0",
		Port:                   DefaultPort,
		Transport:              "tcp",
		Username:               "default",
		RequirePass:            "",
		Databases:              16,
		MaxBulkLen:             DefaultMaxBulkLen,
		IdleTimeoutSec:         600,
		ActiveExpireIntervalMs: 500,
		ServerVersion:          "7.2.5",
		SeedDemoData:           true,
		Governance:             core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns recommended defaults for the Redis simulator client.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		RespVersion:         3,
		Username:            "default",
		Password:            "",
		ClientName:          "protosim-client",
		AutoHello:           true,
		DB:                  0,
		MaxBulkLen:          DefaultMaxBulkLen,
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
	c.Username = strings.TrimSpace(c.Username)
	if c.Username == "" {
		c.Username = "default"
	}
	if c.Databases < 1 {
		c.Databases = 16
	} else if c.Databases > 16 {
		c.Databases = 16
	}
	if c.MaxBulkLen < 1024 {
		c.MaxBulkLen = DefaultMaxBulkLen
	} else if c.MaxBulkLen > 64*1024*1024 {
		c.MaxBulkLen = 64 * 1024 * 1024
	}
	if c.IdleTimeoutSec < 10 {
		c.IdleTimeoutSec = 600
	}
	if c.ActiveExpireIntervalMs < 50 {
		c.ActiveExpireIntervalMs = 500
	} else if c.ActiveExpireIntervalMs > 60000 {
		c.ActiveExpireIntervalMs = 60000
	}
	c.ServerVersion = strings.TrimSpace(c.ServerVersion)
	if c.ServerVersion == "" {
		c.ServerVersion = "7.2.5"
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
	if c.RespVersion != 2 && c.RespVersion != 3 {
		c.RespVersion = 3
	}
	c.Username = strings.TrimSpace(c.Username)
	if c.Username == "" {
		c.Username = "default"
	}
	if c.DB < 0 || c.DB > 15 {
		c.DB = 0
	}
	if c.MaxBulkLen < 1024 {
		c.MaxBulkLen = DefaultMaxBulkLen
	} else if c.MaxBulkLen > 64*1024*1024 {
		c.MaxBulkLen = 64 * 1024 * 1024
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
}

// ServerFileConfig wraps ServerConfig with a schema version for redis-server.json.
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
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 Redis 配置文件失败: %w", "Failed to parse Redis config file: %w"), err)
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
