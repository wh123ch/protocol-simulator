package diameter

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

// UserConfig defines a demo AAA user / OCS subscriber persisted in diameter-server.json.
type UserConfig struct {
	Username          string `json:"username"`
	Password          string `json:"password"`
	Enabled           bool   `json:"enabled"`
	SubscriptionID    string `json:"subscriptionId"` // E.164 MSISDN (e.g. 13800138001)
	IMSI              string `json:"imsi"`
	InitialQuotaBytes uint64 `json:"initialQuotaBytes"`
	InitialQuotaSec   uint32 `json:"initialQuotaSec"`
	GrantChunkBytes   uint64 `json:"grantChunkBytes"`
	GrantChunkSec     uint32 `json:"grantChunkSec"`
	Note              string `json:"note"`
}

// ServerConfig defines Diameter Server / OCS / AAA settings persisted in diameter-server.json.
type ServerConfig struct {
	Host                string                `json:"host"`
	Port                int                   `json:"port"`
	Transport           string                `json:"transport"` // always "tcp"
	OriginHost          string                `json:"originHost"`
	OriginRealm         string                `json:"originRealm"`
	HostIP              string                `json:"hostIp"`
	VendorID            uint32                `json:"vendorId"`
	ProductName         string                `json:"productName"`
	FirmwareRevision    uint32                `json:"firmwareRevision"`
	AuthAppIDs          []uint32              `json:"authAppIds"`
	AcctAppIDs          []uint32              `json:"acctAppIds"`
	AllowUnknownPeers   bool                  `json:"allowUnknownPeers"`
	RequireCER          bool                  `json:"requireCer"`
	DefaultGrantBytes   uint64                `json:"defaultGrantBytes"`
	DefaultGrantSec     uint32                `json:"defaultGrantSec"`
	ValidityTimeSec     uint32                `json:"validityTimeSec"`
	MaxMessageBytes     int                   `json:"maxMessageBytes"`
	IdleTimeoutSec      int                   `json:"idleTimeoutSec"`
	Users               []UserConfig          `json:"users"`
	Governance          core.GovernanceConfig `json:"governance"`
}

// ClientConfig defines Diameter Client simulator settings.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // always "tcp"
	OriginHost          string `json:"originHost"`
	OriginRealm         string `json:"originRealm"`
	DestinationHost     string `json:"destinationHost"`
	DestinationRealm    string `json:"destinationRealm"`
	HostIP              string `json:"hostIp"`
	VendorID            uint32 `json:"vendorId"`
	ProductName         string `json:"productName"`
	AuthAppIDs          []uint32 `json:"authAppIds"`
	AutoCER             bool   `json:"autoCer"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	MaxMessageBytes     int    `json:"maxMessageBytes"`
}

// DefaultUsers returns built-in demo AAA / OCS subscriber accounts.
func DefaultUsers() []UserConfig {
	return []UserConfig{
		{
			Username:          "alice",
			Password:          "alice123",
			Enabled:           true,
			SubscriptionID:    "13800138001",
			IMSI:              "460001234567801",
			InitialQuotaBytes: 50 * 1024 * 1024, // 50 MB
			InitialQuotaSec:   3600,
			GrantChunkBytes:   10 * 1024 * 1024, // 10 MB
			GrantChunkSec:     600,
			Note:              "Demo VIP subscriber",
		},
		{
			Username:          "bob",
			Password:          "bob123",
			Enabled:           true,
			SubscriptionID:    "13800138002",
			IMSI:              "460001234567802",
			InitialQuotaBytes: 20 * 1024 * 1024, // 20 MB
			InitialQuotaSec:   1800,
			GrantChunkBytes:   5 * 1024 * 1024, // 5 MB
			GrantChunkSec:     300,
			Note:              "Demo standard subscriber",
		},
	}
}

// DefaultServerConfig returns recommended defaults for the Diameter server simulator.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:              "0.0.0.0",
		Port:              DefaultPort,
		Transport:         "tcp",
		OriginHost:        "ocs.example.com",
		OriginRealm:       "example.com",
		HostIP:            "127.0.0.1",
		VendorID:          10415, // 3GPP enterprise number
		ProductName:       "ProtoSim-Diameter-OCS",
		FirmwareRevision:  100,
		AuthAppIDs:        []uint32{AppIDNASREQ, AppIDCreditControl},
		AcctAppIDs:        []uint32{AppIDAccounting},
		AllowUnknownPeers: true,
		RequireCER:        false,
		DefaultGrantBytes: 10 * 1024 * 1024,
		DefaultGrantSec:   600,
		ValidityTimeSec:   300,
		MaxMessageBytes:   DefaultMaxMsgLen,
		IdleTimeoutSec:    300,
		Users:             DefaultUsers(),
		Governance:        core.DefaultGovernanceConfig(),
	}
}

// DefaultClientConfig returns recommended defaults for the Diameter client simulator.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		OriginHost:          "nas01.example.com",
		OriginRealm:         "example.com",
		DestinationHost:     "ocs.example.com",
		DestinationRealm:    "example.com",
		HostIP:              "127.0.0.1",
		VendorID:            10415,
		ProductName:         "ProtoSim-Diameter-Client",
		AuthAppIDs:          []uint32{AppIDNASREQ, AppIDCreditControl},
		AutoCER:             true,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    5000,
		MaxMessageBytes:     DefaultMaxMsgLen,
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
	if strings.TrimSpace(c.OriginHost) == "" {
		c.OriginHost = "ocs.example.com"
	}
	if strings.TrimSpace(c.OriginRealm) == "" {
		c.OriginRealm = "example.com"
	}
	if strings.TrimSpace(c.HostIP) == "" {
		c.HostIP = "127.0.0.1"
	}
	if c.VendorID == 0 {
		c.VendorID = 10415
	}
	if strings.TrimSpace(c.ProductName) == "" {
		c.ProductName = "ProtoSim-Diameter-OCS"
	}
	if len(c.AuthAppIDs) == 0 {
		c.AuthAppIDs = []uint32{AppIDNASREQ, AppIDCreditControl}
	}
	if c.AcctAppIDs == nil {
		c.AcctAppIDs = []uint32{AppIDAccounting}
	}
	if c.DefaultGrantBytes == 0 {
		c.DefaultGrantBytes = 10 * 1024 * 1024
	}
	if c.DefaultGrantSec == 0 {
		c.DefaultGrantSec = 600
	}
	if c.ValidityTimeSec == 0 {
		c.ValidityTimeSec = 300
	}
	if c.MaxMessageBytes < 1024 {
		c.MaxMessageBytes = DefaultMaxMsgLen
	}
	if c.IdleTimeoutSec < 0 {
		c.IdleTimeoutSec = 0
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
	if strings.TrimSpace(c.OriginHost) == "" {
		c.OriginHost = "nas01.example.com"
	}
	if strings.TrimSpace(c.OriginRealm) == "" {
		c.OriginRealm = "example.com"
	}
	if strings.TrimSpace(c.DestinationRealm) == "" {
		c.DestinationRealm = "example.com"
	}
	if strings.TrimSpace(c.HostIP) == "" {
		c.HostIP = "127.0.0.1"
	}
	if c.VendorID == 0 {
		c.VendorID = 10415
	}
	if strings.TrimSpace(c.ProductName) == "" {
		c.ProductName = "ProtoSim-Diameter-Client"
	}
	if len(c.AuthAppIDs) == 0 {
		c.AuthAppIDs = []uint32{AppIDNASREQ, AppIDCreditControl}
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
	if c.MaxMessageBytes < 1024 {
		c.MaxMessageBytes = DefaultMaxMsgLen
	}
}

// ServerFileConfig wraps ServerConfig with a schema version for diameter-server.json.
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
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 Diameter 配置文件失败: %w", "Failed to parse Diameter config file: %w"), err)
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
