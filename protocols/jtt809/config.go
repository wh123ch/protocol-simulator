package jtt809

import (
	"encoding/json"
	"strings"

	"protosim/core"
)

// ServerConfig configures the JT/T 809 superior platform (上级平台) TCP server.
type ServerConfig struct {
	Host               string                `json:"host"`
	Port               int                   `json:"port"`
	Transport          string                `json:"transport"` // always "tcp"
	Version            string                `json:"version"`   // "2011" | "2019"
	UserID             uint32                `json:"userId"`
	Password           string                `json:"password"`
	CenterID           uint32                `json:"centerId"`
	ValidateIP         bool                  `json:"validateIp"`
	AllowedLoginIP     string                `json:"allowedLoginIp"`
	EncryptEnabled     bool                  `json:"encryptEnabled"`
	EncryptM1          uint32                `json:"encryptM1"`
	EncryptIA1         uint32                `json:"encryptIa1"`
	EncryptIC1         uint32                `json:"encryptIc1"`
	EncryptKey         uint32                `json:"encryptKey"`
	EnableSubLink      bool                  `json:"enableSubLink"`
	AutoDownConnect    bool                  `json:"autoDownConnect"`
	DownLinkTimeoutMs  int                   `json:"downLinkTimeoutMs"`
	Governance         core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns safe defaults for the JT/T 809 superior platform server.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:              "0.0.0.0",
		Port:              DefaultPort,
		Transport:         "tcp",
		Version:           Version2011,
		UserID:            10001,
		Password:          "12345678",
		CenterID:          20240001,
		ValidateIP:        false,
		AllowedLoginIP:    "",
		EncryptEnabled:    false,
		EncryptM1:         DefaultEncryptM1,
		EncryptIA1:        DefaultEncryptIA1,
		EncryptIC1:        DefaultEncryptIC1,
		EncryptKey:        DefaultEncryptKey,
		EnableSubLink:     false,
		AutoDownConnect:   false,
		DownLinkTimeoutMs: 3000,
		Governance:        core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if strings.TrimSpace(c.Version) != Version2019 {
		c.Version = Version2011
	}
	if c.EncryptM1 == 0 {
		c.EncryptM1 = DefaultEncryptM1
	}
	if c.EncryptIA1 == 0 {
		c.EncryptIA1 = DefaultEncryptIA1
	}
	if c.EncryptIC1 == 0 {
		c.EncryptIC1 = DefaultEncryptIC1
	}
	if c.EncryptKey == 0 {
		c.EncryptKey = DefaultEncryptKey
	}
	if c.DownLinkTimeoutMs < 300 {
		c.DownLinkTimeoutMs = 3000
	} else if c.DownLinkTimeoutMs > 30000 {
		c.DownLinkTimeoutMs = 30000
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) encryptOptions() EncryptOptions {
	return EncryptOptions{
		M1:  c.EncryptM1,
		IA1: c.EncryptIA1,
		IC1: c.EncryptIC1,
	}
}

func (c ServerConfig) is2019() bool {
	return c.Version == Version2019
}

// ClientConfig configures the JT/T 809 subordinate platform (下级平台) TCP client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // always "tcp"
	Version             string `json:"version"`   // "2011" | "2019"
	UserID              uint32 `json:"userId"`
	Password            string `json:"password"`
	CenterID            uint32 `json:"centerId"`
	DownLinkIP          string `json:"downLinkIp"`
	DownLinkPort        int    `json:"downLinkPort"`
	EnableSubLink       bool   `json:"enableSubLink"`
	EncryptEnabled      bool   `json:"encryptEnabled"`
	EncryptM1           uint32 `json:"encryptM1"`
	EncryptIA1          uint32 `json:"encryptIa1"`
	EncryptIC1          uint32 `json:"encryptIc1"`
	EncryptKey          uint32 `json:"encryptKey"`
	AutoLogin           bool   `json:"autoLogin"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	TimeoutMs           int    `json:"timeoutMs"`
}

// DefaultClientConfig returns defaults for the JT/T 809 subordinate platform client.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		Version:             Version2011,
		UserID:              10001,
		Password:            "12345678",
		CenterID:            20240001,
		DownLinkIP:          "127.0.0.1",
		DownLinkPort:        0,
		EnableSubLink:       false,
		EncryptEnabled:      false,
		EncryptM1:           DefaultEncryptM1,
		EncryptIA1:          DefaultEncryptIA1,
		EncryptIC1:          DefaultEncryptIC1,
		EncryptKey:          DefaultEncryptKey,
		AutoLogin:           false,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		TimeoutMs:           3000,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if strings.TrimSpace(c.Version) != Version2019 {
		c.Version = Version2011
	}
	if strings.TrimSpace(c.DownLinkIP) == "" {
		c.DownLinkIP = "127.0.0.1"
	}
	if c.DownLinkPort < 0 || c.DownLinkPort > 65535 {
		c.DownLinkPort = 0
	}
	if c.EncryptM1 == 0 {
		c.EncryptM1 = DefaultEncryptM1
	}
	if c.EncryptIA1 == 0 {
		c.EncryptIA1 = DefaultEncryptIA1
	}
	if c.EncryptIC1 == 0 {
		c.EncryptIC1 = DefaultEncryptIC1
	}
	if c.EncryptKey == 0 {
		c.EncryptKey = DefaultEncryptKey
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 3000
	} else if c.TimeoutMs > 30000 {
		c.TimeoutMs = 30000
	}
}

func (c ClientConfig) encryptOptions() EncryptOptions {
	return EncryptOptions{
		M1:  c.EncryptM1,
		IA1: c.EncryptIA1,
		IC1: c.EncryptIC1,
	}
}

func (c ClientConfig) is2019() bool {
	return c.Version == Version2019
}

type serverFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func marshalServerFileConfig(cfg ServerConfig) ([]byte, error) {
	cfg.normalize()
	return json.MarshalIndent(serverFileConfig{Version: 1, Server: cfg}, "", "  ")
}

func saveServerConfigFile(path string, cfg ServerConfig) error {
	cfg.normalize()
	return core.WriteJSONFileAtomic(path, serverFileConfig{Version: 1, Server: cfg})
}

func loadServerConfigFile(path string) (ServerConfig, error) {
	var wrap serverFileConfig
	if err := core.ReadJSONFile(path, &wrap); err == nil && (wrap.Version > 0 || wrap.Server.Port > 0 || wrap.Server.Host != "") {
		wrap.Server.normalize()
		return wrap.Server, nil
	}
	var direct ServerConfig
	if err := core.ReadJSONFile(path, &direct); err != nil {
		return direct, err
	}
	direct.normalize()
	return direct, nil
}
