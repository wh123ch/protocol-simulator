package h323

import (
	"encoding/json"
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "h323"
	DefaultPort          = 1720
	DefaultRASPort       = 1719
	ServerConfigFileName = "h323-server.json"
)

// ServerConfig configures the H.323 Gatekeeper + Called Terminal server.
type ServerConfig struct {
	Host             string                `json:"host"`
	Port             int                   `json:"port"` // Q.931 Call Signaling TCP (default 1720)
	Transport        string                `json:"transport"`
	EnableRAS        bool                  `json:"enableRas"` // H.225.0 RAS UDP (default true)
	RASPort          int                   `json:"rasPort"`   // default 1719 (0 = auto ephemeral when EnableRAS=true)
	H245Port         int                   `json:"h245Port"`  // default 0 (auto ephemeral TCP port)
	GatekeeperID     string                `json:"gatekeeperId"`
	CalledAlias      string                `json:"calledAlias"`
	RegistrationTTL  uint32                `json:"registrationTtl"`
	RequireARQ       bool                  `json:"requireArq"`
	AnswerMode       string                `json:"answerMode"` // "auto" | "busy" | "reject" | "alerting"
	AlertingDelayMs  int                   `json:"alertingDelayMs"`
	PreferredCodec   string                `json:"preferredCodec"` // "PCMU" | "PCMA"
	EnableRTP        bool                  `json:"enableRtp"`      // optional core/rtp G.711 echo/tone
	RTPToneMode      string                `json:"rtpToneMode"`    // "echo" | "tone440"
	Governance       core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns default server settings.
func DefaultServerConfig() ServerConfig {
	gov := core.DefaultGovernanceConfig()
	gov.MaxConnections = 32
	return ServerConfig{
		Host:            "0.0.0.0",
		Port:            DefaultPort,
		Transport:       "tcp",
		EnableRAS:       true,
		RASPort:         DefaultRASPort,
		H245Port:        0,
		GatekeeperID:    "ProtoSim-GK",
		CalledAlias:     "1002",
		RegistrationTTL: 300,
		RequireARQ:      false,
		AnswerMode:      "auto",
		AlertingDelayMs: 60,
		PreferredCodec:  CodecPCMU,
		EnableRTP:       false,
		RTPToneMode:     "echo",
		Governance:      gov,
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port < 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if c.RASPort < 0 || c.RASPort > 65535 {
		c.RASPort = DefaultRASPort
	}
	if c.H245Port < 0 || c.H245Port > 65535 {
		c.H245Port = 0
	}
	if strings.TrimSpace(c.GatekeeperID) == "" {
		c.GatekeeperID = "ProtoSim-GK"
	}
	if strings.TrimSpace(c.CalledAlias) == "" {
		c.CalledAlias = "1002"
	}
	if c.RegistrationTTL == 0 {
		c.RegistrationTTL = 300
	}
	switch strings.ToLower(strings.TrimSpace(c.AnswerMode)) {
	case "auto", "busy", "reject", "alerting":
		c.AnswerMode = strings.ToLower(strings.TrimSpace(c.AnswerMode))
	default:
		c.AnswerMode = "auto"
	}
	if c.AlertingDelayMs < 0 {
		c.AlertingDelayMs = 0
	} else if c.AlertingDelayMs > 10000 {
		c.AlertingDelayMs = 10000
	}
	if strings.ToUpper(strings.TrimSpace(c.PreferredCodec)) == CodecPCMA {
		c.PreferredCodec = CodecPCMA
	} else {
		c.PreferredCodec = CodecPCMU
	}
	if strings.ToLower(strings.TrimSpace(c.RTPToneMode)) == "tone440" {
		c.RTPToneMode = "tone440"
	} else {
		c.RTPToneMode = "echo"
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the H.323 Calling Terminal client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"` // Q.931 TCP port (default 1720)
	Transport           string `json:"transport"`
	EnableRAS           bool   `json:"enableRas"`
	RASPort             int    `json:"rasPort"` // default 1719
	GatekeeperID        string `json:"gatekeeperId"`
	LocalAlias          string `json:"localAlias"`
	DisplayName         string `json:"displayName"`
	TargetAlias         string `json:"targetAlias"`
	PreferredCodec      string `json:"preferredCodec"` // "PCMU" | "PCMA"
	EnableRTP           bool   `json:"enableRtp"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

// DefaultClientConfig returns default client settings.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		EnableRAS:           true,
		RASPort:             DefaultRASPort,
		GatekeeperID:        "ProtoSim-GK",
		LocalAlias:          "1001",
		DisplayName:         "ProtoSim Caller",
		TargetAlias:         "1002",
		PreferredCodec:      CodecPCMU,
		EnableRTP:           false,
		RequestTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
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
	if c.RASPort < 0 || c.RASPort > 65535 {
		c.RASPort = DefaultRASPort
	}
	if strings.TrimSpace(c.LocalAlias) == "" {
		c.LocalAlias = "1001"
	}
	if strings.TrimSpace(c.TargetAlias) == "" {
		c.TargetAlias = "1002"
	}
	if strings.ToUpper(strings.TrimSpace(c.PreferredCodec)) == CodecPCMA {
		c.PreferredCodec = CodecPCMA
	} else {
		c.PreferredCodec = CodecPCMU
	}
	if c.RequestTimeoutMs <= 0 {
		c.RequestTimeoutMs = 5000
	} else if c.RequestTimeoutMs > 60000 {
		c.RequestTimeoutMs = 60000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

func saveServerConfig(path string, cfg ServerConfig) error {
	cfg.normalize()
	return core.WriteJSONFileAtomic(path, cfg)
}

func loadServerConfig(path string) (ServerConfig, error) {
	cfg := DefaultServerConfig()
	if err := core.ReadJSONFile(path, &cfg); err != nil {
		return ServerConfig{}, err
	}
	cfg.normalize()
	return cfg, nil
}

func cloneRawConfig(raw json.RawMessage, dst any) error {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "{}" {
		return nil
	}
	return json.Unmarshal(raw, dst)
}
