package ipsec

import "protosim/core"

// ServerConfig configures the multi-peer IPsec responder (UDP 500/4500 or TCP 4500).
type ServerConfig struct {
	Host             string                `json:"host"`
	Port             int                   `json:"port"`     // UDP 500 (or TCP 4500 when transport=tcp)
	NATTPort         int                   `json:"nattPort"` // UDP 4500 (RFC 3948)
	Transport        string                `json:"transport"` // "udp" | "tcp"
	EnableCookie     bool                  `json:"enableCookie"`
	HalfOpenLimit    int                   `json:"halfOpenLimit"`    // RFC 8019 trigger for COOKIE
	EnablePuzzle     bool                  `json:"enablePuzzle"`     // RFC 8019 PUZZLE
	PuzzleDifficulty int                   `json:"puzzleDifficulty"` // ZBC bits (8..20, default 10)
	Profiles         []TunnelProfile       `json:"profiles"`         // Multi-IPsec peer/policy configs
	Governance       core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	p1 := DefaultTunnelProfile("peer-v2-default", "IKEv2 默认对端 (AES-GCM/X25519)")
	p1.LocalID = "server@protosim.local"
	p1.RemoteID = "client@protosim.local"
	p1.LocalTS = "10.10.2.0/24"
	p1.RemoteTS = "10.10.1.0/24"
	p1.RemoteHost = "" // accept any IP

	p2 := DefaultTunnelProfile("peer-v1-default", "IKEv1 主模式+快速模式对端 (AES-CBC/MODP2048)")
	p2.IKEVersion = "ikev1"
	p2.LocalID = "server-v1@protosim.local"
	p2.RemoteID = "client-v1@protosim.local"
	p2.LocalTS = "10.20.2.0/24"
	p2.RemoteTS = "10.20.1.0/24"
	p2.RemoteHost = ""
	p2.EncrAlgs = []string{"aes256-cbc", "aes128-cbc", "3des-cbc"}
	p2.PRFAlgs = []string{"prf-sha2-256", "prf-sha1"}
	p2.IntegAlgs = []string{"hmac-sha2-256-128", "hmac-sha1-96"}
	p2.KEGroups = []string{"modp2048", "modp1536", "modp1024"}
	p2.PFSGroup = "modp2048"
	p2.ESN = false

	return ServerConfig{
		Host:             "0.0.0.0",
		Port:             DefaultIKEPort,
		NATTPort:         DefaultNATT,
		Transport:        "udp",
		EnableCookie:     false,
		HalfOpenLimit:    16,
		EnablePuzzle:     false,
		PuzzleDifficulty: 10,
		Profiles:         []TunnelProfile{p1, p2},
		Governance:       core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Transport != "tcp" {
		c.Transport = "udp"
	}
	if c.Port <= 0 || c.Port > 65535 {
		if c.Transport == "tcp" {
			c.Port = DefaultTCPPort
		} else {
			c.Port = DefaultIKEPort
		}
	}
	if c.NATTPort < 0 || c.NATTPort > 65535 {
		c.NATTPort = DefaultNATT
	}
	if c.HalfOpenLimit <= 0 {
		c.HalfOpenLimit = 16
	}
	if c.PuzzleDifficulty < 8 {
		c.PuzzleDifficulty = 10
	} else if c.PuzzleDifficulty > 22 {
		c.PuzzleDifficulty = 22
	}
	for i := range c.Profiles {
		c.Profiles[i].Normalize(c.Profiles[i].ID)
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the multi-tunnel IPsec initiator.
type ClientConfig struct {
	Profiles []TunnelProfile `json:"profiles"`
}

func DefaultClientConfig() ClientConfig {
	p1 := DefaultTunnelProfile("tun-v2-1", "IKEv2 隧道 #1 (UDP 500/4500, AES-GCM)")
	p1.RemoteHost = "127.0.0.1"
	p1.RemotePort = DefaultIKEPort
	p1.NATTPort = DefaultNATT

	p2 := DefaultTunnelProfile("tun-v1-2", "IKEv1 主/快速模式隧道 #2 (AES-CBC/MODP2048)")
	p2.IKEVersion = "ikev1"
	p2.RemoteHost = "127.0.0.1"
	p2.RemotePort = DefaultIKEPort
	p2.NATTPort = DefaultNATT
	p2.LocalID = "client-v1@protosim.local"
	p2.RemoteID = "server-v1@protosim.local"
	p2.LocalTS = "10.20.1.0/24"
	p2.RemoteTS = "10.20.2.0/24"
	p2.EncrAlgs = []string{"aes256-cbc", "aes128-cbc", "3des-cbc"}
	p2.PRFAlgs = []string{"prf-sha2-256", "prf-sha1"}
	p2.IntegAlgs = []string{"hmac-sha2-256-128", "hmac-sha1-96"}
	p2.KEGroups = []string{"modp2048", "modp1536", "modp1024"}
	p2.PFSGroup = "modp2048"
	p2.ESN = false

	return ClientConfig{Profiles: []TunnelProfile{p1, p2}}
}

func (c *ClientConfig) normalize() {
	for i := range c.Profiles {
		c.Profiles[i].Normalize(c.Profiles[i].ID)
	}
}
