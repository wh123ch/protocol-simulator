package quic

import "protosim/core"

// ServerConfig configures the QUIC v1 UDP server.
type ServerConfig struct {
	Host           string                `json:"host"`
	Port           int                   `json:"port"`
	Transport      string                `json:"transport"` // always "udp"
	ALPN           string                `json:"alpn"`
	CertDir        string                `json:"certDir"`
	IdleTimeoutMs  int                   `json:"idleTimeoutMs"`
	MaxData        uint64                `json:"maxData"`
	MaxStreamData  uint64                `json:"maxStreamData"`
	MaxStreamsBidi uint64                `json:"maxStreamsBidi"`
	EchoMode       string                `json:"echoMode"` // "echo" | "json" | "custom"
	CustomReply    string                `json:"customReply"`
	Governance     core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:           "0.0.0.0",
		Port:           DefaultPort,
		Transport:      "udp",
		ALPN:           DefaultALPN,
		IdleTimeoutMs:  30000,
		MaxData:        16 * 1024 * 1024,
		MaxStreamData:  4 * 1024 * 1024,
		MaxStreamsBidi: 100,
		EchoMode:       "echo",
		CustomReply:    "OK from ProtoSim QUIC Server",
		Governance:     core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	c.Transport = "udp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.ALPN == "" {
		c.ALPN = DefaultALPN
	}
	if c.IdleTimeoutMs < 1000 {
		c.IdleTimeoutMs = 30000
	} else if c.IdleTimeoutMs > 600000 {
		c.IdleTimeoutMs = 600000
	}
	if c.MaxData < 64*1024 {
		c.MaxData = 16 * 1024 * 1024
	}
	if c.MaxStreamData < 16*1024 {
		c.MaxStreamData = 4 * 1024 * 1024
	}
	if c.MaxStreamsBidi < 1 {
		c.MaxStreamsBidi = 100
	}
	switch c.EchoMode {
	case "echo", "json", "custom":
	default:
		c.EchoMode = "echo"
	}
	if c.CustomReply == "" {
		c.CustomReply = "OK from ProtoSim QUIC Server"
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the QUIC v1 UDP client.
type ClientConfig struct {
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Transport          string `json:"transport"` // always "udp"
	ALPN               string `json:"alpn"`
	ServerName         string `json:"serverName"`
	InsecureSkipVerify bool   `json:"insecureSkipVerify"`
	IdleTimeoutMs      int    `json:"idleTimeoutMs"`
	HandshakeTimeoutMs int    `json:"handshakeTimeoutMs"`
	RequestTimeoutMs   int    `json:"requestTimeoutMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:               "127.0.0.1",
		Port:               DefaultPort,
		Transport:          "udp",
		ALPN:               DefaultALPN,
		ServerName:         "localhost",
		InsecureSkipVerify: true,
		IdleTimeoutMs:      30000,
		HandshakeTimeoutMs: 5000,
		RequestTimeoutMs:   5000,
	}
}

func (c *ClientConfig) normalize() {
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	c.Transport = "udp"
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.ALPN == "" {
		c.ALPN = DefaultALPN
	}
	if c.ServerName == "" {
		c.ServerName = "localhost"
	}
	if c.IdleTimeoutMs < 1000 {
		c.IdleTimeoutMs = 30000
	}
	if c.HandshakeTimeoutMs < 500 {
		c.HandshakeTimeoutMs = 5000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	}
}

// SessionRecord summarizes an active or recent QUIC session for the UI.
type SessionRecord struct {
	ID             string  `json:"id"`
	Peer           string  `json:"peer"`
	LocalCID       string  `json:"localCid"`
	PeerCID        string  `json:"peerCid"`
	ALPN           string  `json:"alpn"`
	CipherSuite    string  `json:"cipherSuite"`
	State          string  `json:"state"` // "握手中" | "已建立" | "已关闭"
	RTTMs          float64 `json:"rttMs"`
	RxBytes        uint64  `json:"rxBytes"`
	TxBytes        uint64  `json:"txBytes"`
	StreamCount    int     `json:"streamCount"`
	ConnectedAt    string  `json:"connectedAt"`
	LastActive     string  `json:"lastActive"`
	PeerMaxData    uint64  `json:"peerMaxData"`
	PeerMaxStreams uint64  `json:"peerMaxStreams"`
}

// StreamMessageRecord records a completed bidirectional stream message exchange.
type StreamMessageRecord struct {
	ID        string  `json:"id"`
	Peer      string  `json:"peer"`
	StreamID  uint64  `json:"streamId"`
	Direction string  `json:"direction"` // "IN" | "OUT" | "ECHO"
	Size      int     `json:"size"`
	Preview   string  `json:"preview"`
	RTTMs     float64 `json:"rttMs"`
	Time      string  `json:"time"`
}
