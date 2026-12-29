package socks5

import (
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "socks5"
	DefaultPort          = 1080
	ServerConfigFileName = "socks5-server.json"
)

// UserEntry defines an RFC 1929 Username/Password credential on the server.
type UserEntry struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Enabled  bool   `json:"enabled"`
	Note     string `json:"note"`
}

// ServerConfig configures the SOCKS5 proxy server (RFC 1928 / RFC 1929).
type ServerConfig struct {
	Host                string                `json:"host"`
	Port                int                   `json:"port"`
	Transport           string                `json:"transport"` // always "tcp"
	RequireAuth         bool                  `json:"requireAuth"`
	AllowNoAuth         bool                  `json:"allowNoAuth"`
	AllowUserPass       bool                  `json:"allowUserPass"`
	Users               []UserEntry           `json:"users"`
	EnableConnect       bool                  `json:"enableConnect"`
	EnableBind          bool                  `json:"enableBind"`
	EnableUDP           bool                  `json:"enableUdp"`
	AllowLoopback       bool                  `json:"allowLoopback"`
	BlockedHosts        []string              `json:"blockedHosts"`
	DialTimeoutMs       int                   `json:"dialTimeoutMs"`
	BindTimeoutSec      int                   `json:"bindTimeoutSec"`
	RelayIdleTimeoutSec int                   `json:"relayIdleTimeoutSec"`
	EnableEchoTarget    bool                  `json:"enableEchoTarget"`
	EchoPort            int                   `json:"echoPort"`
	Governance          core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns default SOCKS5 server settings allowing NO AUTH
// out of the box (compatible with idle reconnect audits) plus an example RFC 1929 user.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:          "0.0.0.0",
		Port:          DefaultPort,
		Transport:     "tcp",
		RequireAuth:   false,
		AllowNoAuth:   true,
		AllowUserPass: true,
		Users: []UserEntry{
			{Username: "admin", Password: "admin123", Enabled: true, Note: "示例 RFC 1929 账号"},
		},
		EnableConnect:       true,
		EnableBind:          true,
		EnableUDP:           true,
		AllowLoopback:       true,
		BlockedHosts:        []string{},
		DialTimeoutMs:       5000,
		BindTimeoutSec:      30,
		RelayIdleTimeoutSec: 120,
		EnableEchoTarget:    false,
		EchoPort:            0,
		Governance:          core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	c.Transport = "tcp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.Users == nil {
		c.Users = []UserEntry{}
	}
	if c.BlockedHosts == nil {
		c.BlockedHosts = []string{}
	} else {
		cleaned := make([]string, 0, len(c.BlockedHosts))
		for _, h := range c.BlockedHosts {
			if s := strings.TrimSpace(h); s != "" {
				cleaned = append(cleaned, s)
			}
		}
		c.BlockedHosts = cleaned
	}
	if c.DialTimeoutMs < 200 {
		c.DialTimeoutMs = 5000
	} else if c.DialTimeoutMs > 60000 {
		c.DialTimeoutMs = 60000
	}
	if c.BindTimeoutSec < 1 {
		c.BindTimeoutSec = 30
	} else if c.BindTimeoutSec > 600 {
		c.BindTimeoutSec = 600
	}
	if c.RelayIdleTimeoutSec < 5 {
		c.RelayIdleTimeoutSec = 120
	} else if c.RelayIdleTimeoutSec > 3600 {
		c.RelayIdleTimeoutSec = 3600
	}
	if c.EchoPort < 0 || c.EchoPort > 65535 {
		c.EchoPort = 0
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the SOCKS5 client simulator.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`  // always "tcp"
	AuthMethod          string `json:"authMethod"` // "auto" | "none" | "userpass"
	Username            string `json:"username"`
	Password            string `json:"password"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	TimeoutMs           int    `json:"timeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	DefaultTargetHost   string `json:"defaultTargetHost"`
	DefaultTargetPort   int    `json:"defaultTargetPort"`
	DefaultATYP         string `json:"defaultAtyp"` // "auto" | "ipv4" | "domain" | "ipv6"
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		AuthMethod:          "auto",
		Username:            "",
		Password:            "",
		ConnectTimeoutMs:    5000,
		TimeoutMs:           10000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		DefaultTargetHost:   "127.0.0.1",
		DefaultTargetPort:   8080,
		DefaultATYP:         "auto",
	}
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	c.Transport = "tcp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	switch strings.ToLower(strings.TrimSpace(c.AuthMethod)) {
	case "none", "userpass", "auto":
		c.AuthMethod = strings.ToLower(strings.TrimSpace(c.AuthMethod))
	default:
		c.AuthMethod = "auto"
	}
	if c.ConnectTimeoutMs < 200 {
		c.ConnectTimeoutMs = 5000
	} else if c.ConnectTimeoutMs > 60000 {
		c.ConnectTimeoutMs = 60000
	}
	if c.TimeoutMs < 200 {
		c.TimeoutMs = 10000
	} else if c.TimeoutMs > 120000 {
		c.TimeoutMs = 120000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if strings.TrimSpace(c.DefaultTargetHost) == "" {
		c.DefaultTargetHost = "127.0.0.1"
	}
	if c.DefaultTargetPort <= 0 || c.DefaultTargetPort > 65535 {
		c.DefaultTargetPort = 8080
	}
	switch strings.ToLower(strings.TrimSpace(c.DefaultATYP)) {
	case "ipv4", "domain", "ipv6", "auto":
		c.DefaultATYP = strings.ToLower(strings.TrimSpace(c.DefaultATYP))
	default:
		c.DefaultATYP = "auto"
	}
}

// SessionRecord summarizes an active or recent SOCKS5 proxy session on the server.
type SessionRecord struct {
	ID         string `json:"id"`
	ClientAddr string `json:"clientAddr"`
	AuthMethod string `json:"authMethod"`
	Username   string `json:"username"`
	Cmd        string `json:"cmd"`
	Target     string `json:"target"`
	BindAddr   string `json:"bindAddr"`
	RxBytes    uint64 `json:"rxBytes"`
	TxBytes    uint64 `json:"txBytes"`
	Status     string `json:"status"` // "协商中" | "已认证" | "等待入站" | "中继中" | "完成" | "拒绝" | "失败"
	Error      string `json:"error"`
	StartedAt  string `json:"startedAt"`
	UpdatedAt  string `json:"updatedAt"`
}

// ActionRecord summarizes a proxy command executed by the SOCKS5 client.
type ActionRecord struct {
	ID        string  `json:"id"`
	Cmd       string  `json:"cmd"`
	Target    string  `json:"target"`
	BindAddr  string  `json:"bindAddr"`
	BindAddr2 string  `json:"bindAddr2,omitempty"`
	RepCode   string  `json:"repCode"`
	Response  string  `json:"response"`
	LatencyMs float64 `json:"latencyMs"`
	Success   bool    `json:"success"`
	Error     string  `json:"error,omitempty"`
	Time      string  `json:"time"`
}
