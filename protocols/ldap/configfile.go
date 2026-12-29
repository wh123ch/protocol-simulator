package ldap

import "protosim/core"

// DITEntryData is the JSON-serializable representation of a directory entry.
type DITEntryData struct {
	DN    string              `json:"dn"`
	Attrs map[string][]string `json:"attrs"`
}

// ServerConfig configures the LDAPv3 TCP (and optional LDAPS) server.
type ServerConfig struct {
	Host                     string                `json:"host"`
	Port                     int                   `json:"port"`
	Transport                string                `json:"transport"` // always "tcp"
	EnableLDAPS              bool                  `json:"enableLdaps"`
	LDAPSPort                int                   `json:"ldapsPort"` // only bound when enableLdaps && ldapsPort > 0
	EnableStartTLS           bool                  `json:"enableStartTls"`
	RequireTLSForBind        bool                  `json:"requireTlsForBind"`
	AllowAnonymous           bool                  `json:"allowAnonymous"`
	AllowAnonWrite           bool                  `json:"allowAnonWrite"`
	AllowUnauthenticatedBind bool                  `json:"allowUnauthenticatedBind"`
	BaseDN                   string                `json:"baseDN"`
	AdminDN                  string                `json:"adminDN"`
	AdminPassword            string                `json:"adminPassword"`
	MaxSizeLimit             int                   `json:"maxSizeLimit"`
	CertFile                 string                `json:"certFile"`
	KeyFile                  string                `json:"keyFile"`
	Entries                  []DITEntryData        `json:"entries"`
	Governance               core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns safe RFC-compliant defaults.
// enableLdaps defaults to false so test harnesses passing {"port": <rand>} never collide on 636.
func DefaultServerConfig() ServerConfig {
	baseDN := "dc=example,dc=com"
	adminDN := "cn=admin,dc=example,dc=com"
	adminPwd := "admin123"
	return ServerConfig{
		Host:                     "0.0.0.0",
		Port:                     DefaultPort,
		Transport:                "tcp",
		EnableLDAPS:              false,
		LDAPSPort:                DefaultLDAPSPort,
		EnableStartTLS:           true,
		RequireTLSForBind:        false,
		AllowAnonymous:           true,
		AllowAnonWrite:           false,
		AllowUnauthenticatedBind: false,
		BaseDN:                   baseDN,
		AdminDN:                  adminDN,
		AdminPassword:            adminPwd,
		MaxSizeLimit:             500,
		Entries:                  DefaultSeedEntries(baseDN, adminDN, adminPwd),
		Governance:               core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	c.Transport = "tcp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.LDAPSPort < 0 || c.LDAPSPort > 65535 {
		c.LDAPSPort = DefaultLDAPSPort
	}
	if c.BaseDN == "" {
		c.BaseDN = "dc=example,dc=com"
	}
	if c.AdminDN == "" {
		c.AdminDN = "cn=admin," + c.BaseDN
	}
	if c.MaxSizeLimit <= 0 {
		c.MaxSizeLimit = 500
	} else if c.MaxSizeLimit > 10000 {
		c.MaxSizeLimit = 10000
	}
	if len(c.Entries) == 0 {
		pwd := c.AdminPassword
		if pwd == "" {
			pwd = "admin123"
		}
		c.Entries = DefaultSeedEntries(c.BaseDN, c.AdminDN, pwd)
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the LDAPv3 TCP/LDAPS/StartTLS client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // always "tcp"
	UseTLS              bool   `json:"useTls"`
	UseStartTLS         bool   `json:"useStartTls"`
	InsecureSkipVerify  bool   `json:"insecureSkipVerify"`
	BindDN              string `json:"bindDN"`
	BindPassword        string `json:"bindPassword"`
	TimeoutMs           int    `json:"timeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

// DefaultClientConfig returns defaults matching ProtoSim reconnect conventions.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		UseTLS:              false,
		UseStartTLS:         false,
		InsecureSkipVerify:  true,
		BindDN:              "",
		BindPassword:        "",
		TimeoutMs:           5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func (c *ClientConfig) normalize() {
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	c.Transport = "tcp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.TimeoutMs < 500 {
		c.TimeoutMs = 5000
	} else if c.TimeoutMs > 120000 {
		c.TimeoutMs = 120000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}
