package memcached

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

// ServerConfigFileName is the standalone JSON config filename for the Memcached server.
const ServerConfigFileName = "memcached-server.json"

// ServerConfig configures the Memcached server simulator.
type ServerConfig struct {
	Host                string                `json:"host"`
	Port                int                   `json:"port"`
	Transport           string                `json:"transport"` // "tcp" | "udp" | "both"
	MaxValueBytes       int                   `json:"maxValueBytes"`
	MaxItems            int                   `json:"maxItems"`
	IdleTimeoutSec      int                   `json:"idleTimeoutSec"`
	UDPMaxDatagramBytes int                   `json:"udpMaxDatagramBytes"`
	VersionString       string                `json:"versionString"`
	AllowFlush          bool                  `json:"allowFlush"`
	SeedDemo            bool                  `json:"seedDemo"`
	Governance          core.GovernanceConfig `json:"governance"`
}

// ClientConfig configures the Memcached client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // "tcp" | "udp"
	Protocol            string `json:"protocol"`  // "ascii" | "binary"
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
}

// DefaultServerConfig returns recommended defaults for Memcached server.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                "0.0.0.0",
		Port:                DefaultPort,
		Transport:           TransportBoth,
		MaxValueBytes:       DefaultMaxValueBytes,
		MaxItems:            DefaultMaxItems,
		IdleTimeoutSec:      600,
		UDPMaxDatagramBytes: DefaultUDPDatagramSize,
		VersionString:       DefaultVersionString,
		AllowFlush:          true,
		SeedDemo:            true,
		Governance:          core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns recommended defaults for Memcached client.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           TransportTCP,
		Protocol:            ProtoASCII,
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
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case TransportTCP:
		c.Transport = TransportTCP
	case TransportUDP:
		c.Transport = TransportUDP
	case TransportBoth, "":
		c.Transport = TransportBoth
	default:
		c.Transport = TransportBoth
	}
	if c.MaxValueBytes < 64 {
		c.MaxValueBytes = DefaultMaxValueBytes
	}
	if c.MaxItems < 16 {
		c.MaxItems = DefaultMaxItems
	}
	if c.IdleTimeoutSec < 10 {
		c.IdleTimeoutSec = 600
	}
	if c.UDPMaxDatagramBytes < UDPHeaderSize+64 || c.UDPMaxDatagramBytes > 65000 {
		c.UDPMaxDatagramBytes = DefaultUDPDatagramSize
	}
	c.VersionString = strings.TrimSpace(c.VersionString)
	if c.VersionString == "" {
		c.VersionString = DefaultVersionString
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
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case TransportUDP:
		c.Transport = TransportUDP
	default:
		c.Transport = TransportTCP
	}
	switch strings.ToLower(strings.TrimSpace(c.Protocol)) {
	case ProtoBinary:
		c.Protocol = ProtoBinary
	default:
		c.Protocol = ProtoASCII
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
}

// ServerFileConfig wraps ServerConfig with a schema version for memcached-server.json.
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
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 Memcached 配置文件失败: %w", "Failed to parse Memcached config file: %w"), err)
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
