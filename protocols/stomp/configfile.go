package stomp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

// ServerConfigFileName is the standalone JSON config filename for the STOMP broker.
const ServerConfigFileName = "stomp-server.json"

// UserConfig defines a broker authentication account.
type UserConfig struct {
	Login    string `json:"login"`
	Passcode string `json:"passcode"`
	Role     string `json:"role"`
}

// DestinationConfig defines a pre-registered queue or topic destination.
type DestinationConfig struct {
	Name string `json:"name"`
	Note string `json:"note"`
}

// ServerConfig defines STOMP broker settings persisted in stomp-server.json.
type ServerConfig struct {
	Host             string                `json:"host"`
	Port             int                   `json:"port"`
	Transport        string                `json:"transport"`
	AllowedVersions  []string              `json:"allowedVersions"`
	VirtualHost      string                `json:"virtualHost"`
	AllowAnonymous   bool                  `json:"allowAnonymous"`
	Users            []UserConfig          `json:"users"`
	HeartbeatSendMs  int                   `json:"heartbeatSendMs"`
	HeartbeatRecvMs  int                   `json:"heartbeatRecvMs"`
	NackPolicy       string                `json:"nackPolicy"` // "requeue" | "dlq"
	MaxRedeliveries  int                   `json:"maxRedeliveries"`
	DLQDestination   string                `json:"dlqDestination"`
	MaxHeaders       int                   `json:"maxHeaders"`
	MaxHeaderLineLen int                   `json:"maxHeaderLineLen"`
	MaxBodyBytes     int                   `json:"maxBodyBytes"`
	IdleTimeoutSec   int                   `json:"idleTimeoutSec"`
	Destinations     []DestinationConfig   `json:"destinations"`
	Governance       core.GovernanceConfig `json:"governance"`
}

// ClientConfig defines STOMP client settings.
type ClientConfig struct {
	Host                   string `json:"host"`
	Port                   int    `json:"port"`
	Transport              string `json:"transport"`
	AcceptVersion          string `json:"acceptVersion"`
	VirtualHost            string `json:"virtualHost"`
	UseStompCmd            bool   `json:"useStompCmd"`
	Login                  string `json:"login"`
	Passcode               string `json:"passcode"`
	HeartbeatSendMs        int    `json:"heartbeatSendMs"`
	HeartbeatRecvMs        int    `json:"heartbeatRecvMs"`
	AutoReconnect          bool   `json:"autoReconnect"`
	ReconnectIntervalMs    int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs       int    `json:"connectTimeoutMs"`
	RequestTimeoutMs       int    `json:"requestTimeoutMs"`
	ResubscribeOnReconnect bool   `json:"resubscribeOnReconnect"`
}

// DefaultDestinations returns pre-registered demo queues and topics.
func DefaultDestinations() []DestinationConfig {
	return []DestinationConfig{
		{Name: "/queue/orders", Note: "Demo order processing queue (point-to-point)"},
		{Name: "/queue/tasks", Note: "Demo worker task queue (round-robin)"},
		{Name: "/queue/dlq", Note: "Dead letter queue for rejected messages"},
		{Name: "/topic/alerts", Note: "Demo alert broadcast topic (fanout)"},
		{Name: "/topic/telemetry", Note: "Demo telemetry stream topic (fanout)"},
	}
}

// DefaultServerConfig returns recommended defaults for the STOMP broker simulator.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Transport:       "tcp",
		AllowedVersions: []string{Version10, Version11, Version12},
		VirtualHost:     "localhost",
		AllowAnonymous:  true,
		Users: []UserConfig{
			{Login: "guest", Passcode: "guest", Role: "demo"},
		},
		HeartbeatSendMs:  10000,
		HeartbeatRecvMs:  10000,
		NackPolicy:       "requeue",
		MaxRedeliveries:  3,
		DLQDestination:   "/queue/dlq",
		MaxHeaders:       DefaultMaxHeaders,
		MaxHeaderLineLen: DefaultMaxHeaderLineLen,
		MaxBodyBytes:     DefaultMaxBodyBytes,
		IdleTimeoutSec:   300,
		Destinations:     DefaultDestinations(),
		Governance:       core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns recommended defaults for the STOMP client simulator.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                   "127.0.0.1",
		Port:                   DefaultPort,
		Transport:              "tcp",
		AcceptVersion:          "1.0,1.1,1.2",
		VirtualHost:            "localhost",
		UseStompCmd:            false,
		Login:                  "guest",
		Passcode:               "guest",
		HeartbeatSendMs:        10000,
		HeartbeatRecvMs:        10000,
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
	if len(c.AllowedVersions) == 0 {
		c.AllowedVersions = []string{Version10, Version11, Version12}
	} else {
		clean := make([]string, 0, len(c.AllowedVersions))
		seen := make(map[string]bool)
		for _, v := range c.AllowedVersions {
			v = strings.TrimSpace(v)
			if (v == Version10 || v == Version11 || v == Version12) && !seen[v] {
				clean = append(clean, v)
				seen[v] = true
			}
		}
		if len(clean) == 0 {
			clean = []string{Version10, Version11, Version12}
		}
		c.AllowedVersions = clean
	}
	c.VirtualHost = strings.TrimSpace(c.VirtualHost)
	if c.VirtualHost == "" {
		c.VirtualHost = "localhost"
	}
	if c.Users == nil {
		c.Users = []UserConfig{}
	}
	if c.HeartbeatSendMs < 0 {
		c.HeartbeatSendMs = 0
	}
	if c.HeartbeatRecvMs < 0 {
		c.HeartbeatRecvMs = 0
	}
	c.NackPolicy = strings.ToLower(strings.TrimSpace(c.NackPolicy))
	if c.NackPolicy != "dlq" {
		c.NackPolicy = "requeue"
	}
	if c.MaxRedeliveries < 0 {
		c.MaxRedeliveries = 0
	} else if c.MaxRedeliveries > 100 {
		c.MaxRedeliveries = 100
	}
	c.DLQDestination = strings.TrimSpace(c.DLQDestination)
	if c.DLQDestination == "" {
		c.DLQDestination = "/queue/dlq"
	}
	if c.MaxHeaders <= 0 {
		c.MaxHeaders = DefaultMaxHeaders
	}
	if c.MaxHeaderLineLen <= 0 {
		c.MaxHeaderLineLen = DefaultMaxHeaderLineLen
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if c.IdleTimeoutSec < 0 {
		c.IdleTimeoutSec = 0
	}
	if c.Destinations == nil {
		c.Destinations = DefaultDestinations()
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c *ServerConfig) readLimits() ReadLimits {
	return ReadLimits{
		MaxHeaders:       c.MaxHeaders,
		MaxHeaderLineLen: c.MaxHeaderLineLen,
		MaxBodyBytes:     c.MaxBodyBytes,
	}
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
	c.AcceptVersion = strings.TrimSpace(c.AcceptVersion)
	if c.AcceptVersion == "" {
		c.AcceptVersion = "1.0,1.1,1.2"
	}
	c.VirtualHost = strings.TrimSpace(c.VirtualHost)
	if c.VirtualHost == "" {
		c.VirtualHost = c.Host
	}
	if c.HeartbeatSendMs < 0 {
		c.HeartbeatSendMs = 0
	}
	if c.HeartbeatRecvMs < 0 {
		c.HeartbeatRecvMs = 0
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
}

// ServerFileConfig wraps ServerConfig with a schema version for stomp-server.json.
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
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 STOMP 配置文件失败: %w", "Failed to parse STOMP config file: %w"), err)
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
