package radius

import (
	"net"
	"strings"

	"protosim/core"
)

// UserEntry configures one local RADIUS user account.
type UserEntry struct {
	Username       string `json:"username"`
	Password       string `json:"password"`
	Enabled        bool   `json:"enabled"`
	ChallengeMode  bool   `json:"challengeMode"` // Optional RFC 2865 §4.4 Access-Challenge flow
	ChallengeCode  string `json:"challengeCode"`
	FramedIP       string `json:"framedIp"`
	SessionTimeout uint32 `json:"sessionTimeout"`
	IdleTimeout    uint32 `json:"idleTimeout"`
	FilterID       string `json:"filterId"`
	ReplyMessage   string `json:"replyMessage"`
	VendorID       uint32 `json:"vendorId"`
	VendorType     uint8  `json:"vendorType"`
	VendorValue    string `json:"vendorValue"`
}

// NASClient maps a source IP or CIDR block to a shared secret.
type NASClient struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	IP      string `json:"ip"` // exact IP or CIDR (e.g. "127.0.0.1", "0.0.0.0/0", "::1")
	Secret  string `json:"secret"`
	Enabled bool   `json:"enabled"`
	Note    string `json:"note"`
}

// ServerConfig configures the UDP RADIUS server (Auth 1812, Acct 1813, CoA/DM 3799).
type ServerConfig struct {
	Host               string                `json:"host"`
	Port               int                   `json:"port"`     // Auth port (default 1812)
	AcctPort           int                   `json:"acctPort"` // Accounting port (default 1813; 0=disabled)
	CoAPort            int                   `json:"coaPort"`  // CoA/Disconnect port (default 3799; 0=disabled)
	Transport          string                `json:"transport"`
	SendMessageAuth    bool                  `json:"sendMessageAuth"`    // Include Attr 80 on replies
	RequireMessageAuth bool                  `json:"requireMessageAuth"` // Reject/drop requests lacking Attr 80
	Users              []UserEntry           `json:"users"`
	Clients            []NASClient           `json:"clients"`
	Governance         core.GovernanceConfig `json:"governance"`
}

func DefaultUsers() []UserEntry {
	return []UserEntry{
		{
			Username:       "alice",
			Password:       "alicepass",
			Enabled:        true,
			FramedIP:       "10.10.0.10",
			SessionTimeout: 3600,
			IdleTimeout:    600,
			FilterID:       "staff-acl",
			ReplyMessage:   "Welcome alice",
		},
		{
			Username:       "bob",
			Password:       "bob-long-password-over-16-bytes!",
			Enabled:        true,
			FramedIP:       "10.10.0.20",
			SessionTimeout: 1800,
			IdleTimeout:    300,
			FilterID:       "ops-acl",
			ReplyMessage:   "Welcome bob",
			VendorID:       65000,
			VendorType:     1,
			VendorValue:    "role=engineer",
		},
		{
			Username:       "otpuser",
			Password:       "otp123",
			Enabled:        true,
			ChallengeMode:  true,
			ChallengeCode:  "654321",
			FramedIP:       "10.10.0.30",
			SessionTimeout: 900,
			ReplyMessage:   "OTP verified",
		},
	}
}

func DefaultNASClients() []NASClient {
	return []NASClient{
		{ID: "nas-lo4", Name: "Loopback-IPv4", IP: "127.0.0.1", Secret: "testing123", Enabled: true, Note: "本地回环默认客户端"},
		{ID: "nas-lo6", Name: "Loopback-IPv6", IP: "::1", Secret: "testing123", Enabled: true, Note: "本地 IPv6 回环"},
		{ID: "nas-any", Name: "Lab-Fallback", IP: "0.0.0.0/0", Secret: "testing123", Enabled: true, Note: "实验环境默认回退规则"},
	}
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		AcctPort:           DefaultAcctPort,
		CoAPort:            DefaultCoAPort,
		Transport:          "udp",
		SendMessageAuth:    true,
		RequireMessageAuth: false,
		Users:              DefaultUsers(),
		Clients:            DefaultNASClients(),
		Governance:         core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	c.Transport = "udp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.AcctPort < 0 || c.AcctPort > 65535 {
		c.AcctPort = DefaultAcctPort
	}
	if c.CoAPort < 0 || c.CoAPort > 65535 {
		c.CoAPort = DefaultCoAPort
	}
	if c.Users == nil {
		c.Users = []UserEntry{}
	}
	if c.Clients == nil {
		c.Clients = []NASClient{}
	}
	for i := range c.Users {
		c.Users[i].Username = strings.TrimSpace(c.Users[i].Username)
		c.Users[i].FramedIP = strings.TrimSpace(c.Users[i].FramedIP)
		c.Users[i].FilterID = strings.TrimSpace(c.Users[i].FilterID)
		if c.Users[i].ChallengeMode && strings.TrimSpace(c.Users[i].ChallengeCode) == "" {
			c.Users[i].ChallengeCode = "654321"
		}
	}
	for i := range c.Clients {
		c.Clients[i].ID = strings.TrimSpace(c.Clients[i].ID)
		c.Clients[i].Name = strings.TrimSpace(c.Clients[i].Name)
		c.Clients[i].IP = strings.TrimSpace(c.Clients[i].IP)
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func matchClientSecret(clients []NASClient, srcIP net.IP) (NASClient, bool) {
	if srcIP == nil {
		return NASClient{}, false
	}
	var best NASClient
	bestBits := -1
	for _, cl := range clients {
		if !cl.Enabled || cl.Secret == "" || cl.IP == "" {
			continue
		}
		if strings.Contains(cl.IP, "/") {
			_, network, err := net.ParseCIDR(cl.IP)
			if err != nil {
				continue
			}
			if network.Contains(srcIP) {
				ones, _ := network.Mask.Size()
				if ones > bestBits {
					bestBits = ones
					best = cl
				}
			}
		} else {
			ip := net.ParseIP(cl.IP)
			if ip != nil && ip.Equal(srcIP) {
				// Exact host match beats any CIDR
				return cl, true
			}
		}
	}
	if bestBits >= 0 {
		return best, true
	}
	return NASClient{}, false
}

// AcctRecord stores an accounting session event and live state on the server.
type AcctRecord struct {
	ID             string `json:"id"`
	SessionID      string `json:"sessionId"`
	Username       string `json:"username"`
	StatusType     uint32 `json:"statusType"`
	StatusName     string `json:"statusName"`
	NasIP          string `json:"nasIp"`
	FramedIP       string `json:"framedIp"`
	CallingID      string `json:"callingId"`
	FilterID       string `json:"filterId"`
	SessionTimeout uint32 `json:"sessionTimeout"`
	InputOctets    uint32 `json:"inputOctets"`
	OutputOctets   uint32 `json:"outputOctets"`
	InputPackets   uint32 `json:"inputPackets"`
	OutputPackets  uint32 `json:"outputPackets"`
	SessionTime    uint32 `json:"sessionTime"`
	TerminateCause uint32 `json:"terminateCause"`
	TerminateText  string `json:"terminateText"`
	ClientPeer     string `json:"clientPeer"`
	Active         bool   `json:"active"`
	UpdatedAt      string `json:"updatedAt"`
}

// ClientConfig configures the UDP RADIUS client.
type ClientConfig struct {
	Host               string `json:"host"`
	Port               int    `json:"port"`     // Auth port (1812)
	AcctPort           int    `json:"acctPort"` // Acct port (1813)
	CoAPort            int    `json:"coaPort"`  // CoA/DM port (3799)
	Transport          string `json:"transport"`
	Secret             string `json:"secret"`
	NasIP              string `json:"nasIp"`
	NasIdentifier      string `json:"nasIdentifier"`
	NasPort            uint32 `json:"nasPort"`
	TimeoutSec         int    `json:"timeoutSec"`
	MaxRetries         int    `json:"maxRetries"`
	SendMessageAuth    bool   `json:"sendMessageAuth"`
	VerifyResponseAuth bool   `json:"verifyResponseAuth"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:               "127.0.0.1",
		Port:               DefaultPort,
		AcctPort:           DefaultAcctPort,
		CoAPort:            DefaultCoAPort,
		Transport:          "udp",
		Secret:             "testing123",
		NasIP:              "127.0.0.1",
		NasIdentifier:      "protosim-nas-01",
		NasPort:            1,
		TimeoutSec:         3,
		MaxRetries:         2,
		SendMessageAuth:    true,
		VerifyResponseAuth: true,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	c.Transport = "udp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.AcctPort < 0 || c.AcctPort > 65535 {
		c.AcctPort = DefaultAcctPort
	}
	if c.CoAPort < 0 || c.CoAPort > 65535 {
		c.CoAPort = DefaultCoAPort
	}
	if c.TimeoutSec < 1 {
		c.TimeoutSec = 3
	} else if c.TimeoutSec > 30 {
		c.TimeoutSec = 30
	}
	if c.MaxRetries < 0 {
		c.MaxRetries = 2
	} else if c.MaxRetries > 10 {
		c.MaxRetries = 10
	}
}

// ClientHistory records a single client transaction outcome.
type ClientHistory struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"` // PAP / CHAP / ACCT / CoA / DM / RAW
	Target       string `json:"target"`
	Username     string `json:"username"`
	SessionID    string `json:"sessionId"`
	Identifier   uint8  `json:"identifier"`
	ResponseCode uint8  `json:"responseCode"`
	ResponseName string `json:"responseName"`
	AuthOK       bool   `json:"authOk"`
	MsgAuthOK    string `json:"msgAuthOk"` // "OK" / "未携带" / "FAIL"
	ReplyMessage string `json:"replyMessage"`
	StateHex     string `json:"stateHex"`
	AttrsSummary string `json:"attrsSummary"`
	LatencyMs    int64  `json:"latencyMs"`
	Status       string `json:"status"` // "成功" / "拒绝" / "质询" / "失败"
	Error        string `json:"error"`
	UpdatedAt    string `json:"updatedAt"`
}
