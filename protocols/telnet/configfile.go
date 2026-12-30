package telnet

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
	DefaultPort          = 23
	ServerConfigFileName = "telnet-server.json"
)

// UserAccount defines a simulated Telnet CLI login account.
type UserAccount struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"` // "admin" | "operator" | "viewer"
	Enabled  bool   `json:"enabled"`
}

// CommandRule maps a simulated CLI command to a canned multi-line response.
type CommandRule struct {
	Command   string `json:"command"`   // e.g. "show alarm"
	MatchMode string `json:"matchMode"` // "exact" | "prefix"
	Response  string `json:"response"`
	Enabled   bool   `json:"enabled"`
}

// ServerConfig configures the simulated Telnet device server.
type ServerConfig struct {
	Host               string        `json:"host"`
	Port               int           `json:"port"`
	Hostname           string        `json:"hostname"`
	Banner             string        `json:"banner"`
	Prompt             string        `json:"prompt"`
	RequireAuth        bool          `json:"requireAuth"`
	EchoEnabled        bool          `json:"echoEnabled"`
	SGAEnabled         bool          `json:"sgaEnabled"`
	RequestNAWS        bool          `json:"requestNaws"`
	RequestTTYPE       bool          `json:"requestTtype"`
	MaxConnections     int           `json:"maxConnections"`
	IdleTimeoutSec     int           `json:"idleTimeoutSec"`
	IPWhitelistEnabled bool          `json:"ipWhitelistEnabled"`
	IPWhitelist        []string      `json:"ipWhitelist"`
	Users              []UserAccount `json:"users"`
	Commands           []CommandRule `json:"commands"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		Hostname:           "ProtoSim-RTU",
		Banner:             "ProtocolSim Telnet CLI Simulator (RFC 854/855/857/858/1073/1091)\r\nType 'help' for available commands.",
		Prompt:             ">",
		RequireAuth:        true,
		EchoEnabled:        true,
		SGAEnabled:         true,
		RequestNAWS:        true,
		RequestTTYPE:       true,
		MaxConnections:     16,
		IdleTimeoutSec:     300,
		IPWhitelistEnabled: false,
		IPWhitelist:        []string{"127.0.0.1", "::1"},
		Users: []UserAccount{
			{Username: "admin", Password: "admin123", Role: "admin", Enabled: true},
			{Username: "operator", Password: "op123", Role: "operator", Enabled: true},
		},
		Commands: []CommandRule{
			{
				Command:   "show alarms",
				MatchMode: "exact",
				Response:  "Active Alarms (2):\n  [WARN] Bay-1 Overcurrent Pickup  2026-12-20 08:12:03\n  [INFO] Time Sync Source: NTP-1",
				Enabled:   true,
			},
			{
				Command:   "show temp",
				MatchMode: "exact",
				Response:  "CPU Temp: 42.5 C | Cabinet Temp: 28.1 C | Humidity: 46%",
				Enabled:   true,
			},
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
	c.Hostname = strings.TrimSpace(c.Hostname)
	if c.Hostname == "" {
		c.Hostname = "ProtoSim-RTU"
	}
	if c.Prompt == "" {
		c.Prompt = ">"
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 16
	}
	if c.IdleTimeoutSec < 10 {
		c.IdleTimeoutSec = 300
	}
	if c.IPWhitelist == nil {
		c.IPWhitelist = []string{}
	}
	if c.Users == nil {
		c.Users = []UserAccount{}
	}
	if c.Commands == nil {
		c.Commands = []CommandRule{}
	}
	for i := range c.Users {
		c.Users[i].Username = strings.TrimSpace(c.Users[i].Username)
		if c.Users[i].Role == "" {
			c.Users[i].Role = "operator"
		}
	}
	for i := range c.Commands {
		c.Commands[i].Command = strings.TrimSpace(c.Commands[i].Command)
		if c.Commands[i].MatchMode != "prefix" {
			c.Commands[i].MatchMode = "exact"
		}
	}
}

// ServerFileConfig is the on-disk JSON configuration for the Telnet server.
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
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 Telnet 配置文件失败: %w", "Failed to parse Telnet config file: %w"), err)
	}
	// Preserve explicit empty slices instead of falling back to defaults.
	if _, ok := probe.Server["users"]; ok {
		fc.Server.Users = []UserAccount{}
	}
	if _, ok := probe.Server["commands"]; ok {
		fc.Server.Commands = []CommandRule{}
	}
	if _, ok := probe.Server["ipWhitelist"]; ok {
		fc.Server.IPWhitelist = []string{}
	}
	if err := json.Unmarshal(data, &fc); err != nil {
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 Telnet 配置文件失败: %w", "Failed to parse Telnet config file: %w"), err)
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
