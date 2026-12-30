package ftp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

const (
	DefaultPort          = 21
	ServerConfigFileName = "ftp-server.json"
)

// UserAccount defines an FTP account and its virtual-root permissions.
type UserAccount struct {
	Username  string `json:"username"`
	Password  string `json:"password"`
	HomeDir   string `json:"homeDir"` // Virtual path relative to rootDir, e.g. "/"
	CanRead   bool   `json:"canRead"`
	CanWrite  bool   `json:"canWrite"`
	CanDelete bool   `json:"canDelete"`
	Enabled   bool   `json:"enabled"`
}

// ServerConfig configures the FTP server simulator.
type ServerConfig struct {
	Host               string        `json:"host"`
	Port               int           `json:"port"`
	PassiveHost        string        `json:"passiveHost"` // Optional advertised IPv4 for PASV replies
	PassivePortMin     int           `json:"passivePortMin"`
	PassivePortMax     int           `json:"passivePortMax"`
	RootDir            string        `json:"rootDir"`
	WelcomeMessage     string        `json:"welcomeMessage"`
	AllowAnonymous     bool          `json:"allowAnonymous"`
	AnonymousWrite     bool          `json:"anonymousWrite"`
	MaxConnections     int           `json:"maxConnections"`
	IdleTimeoutSec     int           `json:"idleTimeoutSec"`
	DataTimeoutSec     int           `json:"dataTimeoutSec"`
	IPWhitelistEnabled bool          `json:"ipWhitelistEnabled"`
	IPWhitelist        []string      `json:"ipWhitelist"`
	Users              []UserAccount `json:"users"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		PassiveHost:        "",
		PassivePortMin:     50000,
		PassivePortMax:     50100,
		RootDir:            "",
		WelcomeMessage:     "ProtocolSim FTP Server (RFC 959/2389/2428/2640/3659) ready.",
		AllowAnonymous:     true,
		AnonymousWrite:     false,
		MaxConnections:     32,
		IdleTimeoutSec:     300,
		DataTimeoutSec:     15,
		IPWhitelistEnabled: false,
		IPWhitelist:        []string{"127.0.0.1", "::1"},
		Users: []UserAccount{
			{Username: "admin", Password: "admin123", HomeDir: "/", CanRead: true, CanWrite: true, CanDelete: true, Enabled: true},
			{Username: "guest", Password: "guest", HomeDir: "/", CanRead: true, CanWrite: false, CanDelete: false, Enabled: true},
		},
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
	c.PassiveHost = strings.TrimSpace(c.PassiveHost)
	if c.PassivePortMin < 0 || c.PassivePortMin > 65535 {
		c.PassivePortMin = 50000
	}
	if c.PassivePortMax < 0 || c.PassivePortMax > 65535 {
		c.PassivePortMax = 50100
	}
	if c.PassivePortMin > 0 && c.PassivePortMax < c.PassivePortMin {
		c.PassivePortMax = c.PassivePortMin
	}
	if strings.TrimSpace(c.WelcomeMessage) == "" {
		c.WelcomeMessage = "ProtocolSim FTP Server ready."
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 32
	}
	if c.IdleTimeoutSec < 10 {
		c.IdleTimeoutSec = 300
	}
	if c.DataTimeoutSec < 2 {
		c.DataTimeoutSec = 15
	}
	if c.IPWhitelist == nil {
		c.IPWhitelist = []string{}
	}
	if c.Users == nil {
		c.Users = []UserAccount{}
	}
	for i := range c.Users {
		c.Users[i].Username = strings.TrimSpace(c.Users[i].Username)
		if c.Users[i].HomeDir == "" || !strings.HasPrefix(c.Users[i].HomeDir, "/") {
			c.Users[i].HomeDir = "/"
		}
	}
}

// ServerFileConfig is the on-disk JSON configuration for the FTP server.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerFileConfig() ServerFileConfig {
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
	fc := DefaultServerFileConfig()
	var probe struct {
		Server map[string]json.RawMessage `json:"server"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 FTP 配置文件失败: %w", "Failed to parse FTP config file: %w"), err)
	}
	if _, ok := probe.Server["users"]; ok {
		fc.Server.Users = []UserAccount{}
	}
	if err := json.Unmarshal(data, &fc); err != nil {
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 FTP 配置文件失败: %w", "Failed to parse FTP config file: %w"), err)
	}
	fc.normalize()
	return fc, nil
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if path == "" {
		return errors.New(core.Tr("配置文件路径不能为空", "Config file path cannot be empty"))
	}
	data, err := marshalServerFileConfig(fc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf(core.Tr("创建配置目录失败: %w", "Failed to create config directory: %w"), err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf(core.Tr("写入配置文件失败: %w", "Failed to write config file: %w"), err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		if werr := os.WriteFile(path, data, 0o644); werr != nil {
			return fmt.Errorf(core.Tr("保存配置文件失败: %w", "Failed to save config file: %w"), werr)
		}
	}
	return nil
}
