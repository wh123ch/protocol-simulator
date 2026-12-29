package xmpp

import (
	"strings"

	"protosim/core"
)

// UserAccount stores a pre-seeded or operator-added XMPP account on the server.
type UserAccount struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	DisplayName string `json:"displayName"`
}

// RosterItem describes a contact entry in a user's RFC 6121 roster.
type RosterItem struct {
	JID          string   `json:"jid"`
	Name         string   `json:"name"`
	Subscription string   `json:"subscription"` // "none" | "to" | "from" | "both"
	Groups       []string `json:"groups"`
}

// ChatMessageRecord captures routed or offline messages for server/client inspection.
type ChatMessageRecord struct {
	ID        string `json:"id"`
	Time      string `json:"time"`
	Direction string `json:"direction"` // "in" | "out" | "route" | "server"
	Type      string `json:"type"`      // "chat" | "normal" | "headline" | "groupchat"
	From      string `json:"from"`
	To        string `json:"to"`
	Subject   string `json:"subject"`
	Body      string `json:"body"`
	Thread    string `json:"thread"`
	Status    string `json:"status"` // "已投递" | "离线缓存" | "已发送" | "已接收"
}

// PresenceRecord describes a contact's current availability state.
type PresenceRecord struct {
	JID       string `json:"jid"`
	Type      string `json:"type"` // "available" | "unavailable"
	Show      string `json:"show"` // "" | "chat" | "away" | "dnd" | "xa"
	Status    string `json:"status"`
	Priority  int    `json:"priority"`
	UpdatedAt string `json:"updatedAt"`
}

// SessionInfo exposes an active client session for the server UI.
type SessionInfo struct {
	ID            string `json:"id"`
	RemoteAddr    string `json:"remoteAddr"`
	JID           string `json:"jid"`
	BareJID       string `json:"bareJid"`
	Username      string `json:"username"`
	Resource      string `json:"resource"`
	Stage         string `json:"stage"` // "connected" | "authenticated" | "bound"
	TLSActive     bool   `json:"tlsActive"`
	SASLMechanism string `json:"saslMechanism"`
	Available     bool   `json:"available"`
	Show          string `json:"show"`
	StatusText    string `json:"statusText"`
	Priority      int    `json:"priority"`
	ConnectedAt   string `json:"connectedAt"`
	LastActive    string `json:"lastActive"`
}

// ServerConfig configures the XMPP C2S TCP server.
type ServerConfig struct {
	Host                 string                `json:"host"`
	Port                 int                   `json:"port"`
	Transport            string                `json:"transport"` // always "tcp"
	Domain               string                `json:"domain"`
	TLSPolicy            string                `json:"tlsPolicy"` // "optional" | "required" | "disabled"
	CertsDir             string                `json:"certsDir"`
	AllowPlainWithoutTLS bool                  `json:"allowPlainWithoutTLS"`
	Users                []UserAccount         `json:"users"`
	Governance           core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                 "0.0.0.0",
		Port:                 DefaultPort,
		Transport:            "tcp",
		Domain:               DefaultDomain,
		TLSPolicy:            TLSPolicyOptional,
		AllowPlainWithoutTLS: true,
		Users: []UserAccount{
			{Username: "alice", Password: "alice123", DisplayName: "Alice"},
			{Username: "bob", Password: "bob123", DisplayName: "Bob"},
		},
		Governance: core.DefaultGovernanceConfig(),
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
	c.Domain = strings.ToLower(strings.TrimSpace(c.Domain))
	if c.Domain == "" {
		c.Domain = DefaultDomain
	}
	switch strings.ToLower(strings.TrimSpace(c.TLSPolicy)) {
	case TLSPolicyRequired, TLSPolicyDisabled, TLSPolicyOptional:
		c.TLSPolicy = strings.ToLower(strings.TrimSpace(c.TLSPolicy))
	default:
		c.TLSPolicy = TLSPolicyOptional
	}
	if len(c.Users) == 0 {
		c.Users = []UserAccount{
			{Username: "alice", Password: "alice123", DisplayName: "Alice"},
			{Username: "bob", Password: "bob123", DisplayName: "Bob"},
		}
	} else {
		cleaned := make([]UserAccount, 0, len(c.Users))
		for _, u := range c.Users {
			name := strings.ToLower(strings.TrimSpace(u.Username))
			if name == "" {
				continue
			}
			dn := strings.TrimSpace(u.DisplayName)
			if dn == "" {
				dn = name
			}
			cleaned = append(cleaned, UserAccount{
				Username:    name,
				Password:    u.Password,
				DisplayName: dn,
			})
		}
		c.Users = cleaned
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the XMPP C2S TCP client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // always "tcp"
	Domain              string `json:"domain"`
	Username            string `json:"username"`
	Password            string `json:"password"`
	Resource            string `json:"resource"`
	TLSMode             string `json:"tlsMode"` // "auto" | "starttls" | "disabled"
	SkipTLSVerify       bool   `json:"skipTlsVerify"`
	SASLMechanism       string `json:"saslMechanism"` // "auto" | "SCRAM-SHA-1" | "PLAIN"
	SendInitialPresence bool   `json:"sendInitialPresence"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		Domain:              DefaultDomain,
		Username:            "alice",
		Password:            "alice123",
		Resource:            "protosim",
		TLSMode:             ClientTLSAuto,
		SkipTLSVerify:       true,
		SASLMechanism:       SASLAuto,
		SendInitialPresence: true,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    5000,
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
	c.Domain = strings.ToLower(strings.TrimSpace(c.Domain))
	if c.Domain == "" {
		c.Domain = DefaultDomain
	}
	c.Username = strings.ToLower(strings.TrimSpace(c.Username))
	c.Resource = strings.TrimSpace(c.Resource)
	if c.Resource == "" {
		c.Resource = "protosim"
	}
	switch strings.ToLower(strings.TrimSpace(c.TLSMode)) {
	case ClientTLSStartTLS, ClientTLSDisabled, ClientTLSAuto:
		c.TLSMode = strings.ToLower(strings.TrimSpace(c.TLSMode))
	default:
		c.TLSMode = ClientTLSAuto
	}
	switch strings.ToUpper(strings.TrimSpace(c.SASLMechanism)) {
	case SASLScramSHA1:
		c.SASLMechanism = SASLScramSHA1
	case SASLPlain:
		c.SASLMechanism = SASLPlain
	default:
		c.SASLMechanism = SASLAuto
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
}
