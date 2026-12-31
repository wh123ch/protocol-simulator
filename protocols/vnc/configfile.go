package vnc

import (
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "vnc"
	DefaultPort          = 5900
	ServerConfigFileName = "vnc-server.json"
)

// ServerConfig configures the RFB/VNC server simulator.
type ServerConfig struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport"` // always "tcp"

	MaxVersion                string `json:"maxVersion"` // "3.8" | "3.7" | "3.3"
	AllowNone                 bool   `json:"allowNone"`
	AllowVNCAuth              bool   `json:"allowVncAuth"`
	Password                  string `json:"password"`
	DesktopName               string `json:"desktopName"`
	ExclusiveDisconnectOthers bool   `json:"exclusiveDisconnectOthers"`
	IdleTimeoutSec            int    `json:"idleTimeoutSec"`

	Width            int    `json:"width"`
	Height           int    `json:"height"`
	Scenario         string `json:"scenario"` // "dashboard" | "colorbar" | "checker"
	TargetFPS        int    `json:"targetFps"`
	AllowZRLE        bool   `json:"allowZrle"`
	AllowHextile     bool   `json:"allowHextile"`
	AllowCopyRect    bool   `json:"allowCopyRect"`
	AllowRRE         bool   `json:"allowRre"`
	AllowRaw         bool   `json:"allowRaw"`
	AllowDesktopSize bool   `json:"allowDesktopSize"`
	AllowCursor      bool   `json:"allowCursor"`

	// VNC-specific fault injection toggles
	FaultEmptySecurity         bool   `json:"faultEmptySecurity"`
	FaultEmptySecReason        string `json:"faultEmptySecReason"`
	FaultForceAuthFail         bool   `json:"faultForceAuthFail"`
	FaultForceAuthFailNoReason bool   `json:"faultForceAuthFailNoReason"`
	FaultForceRawOnly          bool   `json:"faultForceRawOnly"`
	FaultCorruptZRLE           bool   `json:"faultCorruptZrle"`
	FaultOutOfBoundsRect       bool   `json:"faultOutOfBoundsRect"`

	Governance core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns safe defaults allowing None & VNC Auth on TCP 5900.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                      "0.0.0.0",
		Port:                      DefaultPort,
		Transport:                 "tcp",
		MaxVersion:                "3.8",
		AllowNone:                 true,
		AllowVNCAuth:              true,
		Password:                  "protosim",
		DesktopName:               "ProtoSim VNC Desktop",
		ExclusiveDisconnectOthers: true,
		IdleTimeoutSec:            0,
		Width:                     640,
		Height:                    360,
		Scenario:                  "dashboard",
		TargetFPS:                 4,
		AllowZRLE:                 true,
		AllowHextile:              true,
		AllowCopyRect:             true,
		AllowRRE:                  true,
		AllowRaw:                  true,
		AllowDesktopSize:          true,
		AllowCursor:               true,
		FaultEmptySecReason:       "No security types enabled",
		Governance:                core.DefaultGovernanceConfig(),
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
	switch strings.TrimSpace(c.MaxVersion) {
	case "3.3", "3.7", "3.8":
		c.MaxVersion = strings.TrimSpace(c.MaxVersion)
	default:
		c.MaxVersion = "3.8"
	}
	if !c.AllowNone && !c.AllowVNCAuth {
		c.AllowNone = true
	}
	c.DesktopName = strings.TrimSpace(c.DesktopName)
	if c.DesktopName == "" {
		c.DesktopName = "ProtoSim VNC Desktop"
	}
	if c.IdleTimeoutSec < 0 {
		c.IdleTimeoutSec = 0
	} else if c.IdleTimeoutSec > 3600 {
		c.IdleTimeoutSec = 3600
	}
	if c.Width < 64 || c.Width > MaxFBWidth {
		c.Width = 640
	}
	if c.Height < 64 || c.Height > MaxFBHeight {
		c.Height = 360
	}
	c.Scenario = normScenario(c.Scenario)
	if c.TargetFPS < 1 {
		c.TargetFPS = 4
	} else if c.TargetFPS > 15 {
		c.TargetFPS = 15
	}
	if !c.AllowZRLE && !c.AllowHextile && !c.AllowCopyRect && !c.AllowRRE && !c.AllowRaw {
		c.AllowRaw = true
	}
	if strings.TrimSpace(c.FaultEmptySecReason) == "" {
		c.FaultEmptySecReason = "No security types enabled"
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) maxMinor() int {
	switch c.MaxVersion {
	case "3.3":
		return 3
	case "3.7":
		return 7
	default:
		return 8
	}
}

// ClientConfig configures the RFB/VNC client simulator.
type ClientConfig struct {
	Host                string  `json:"host"`
	Port                int     `json:"port"`
	Transport           string  `json:"transport"`  // always "tcp"
	VersionMode         string  `json:"versionMode"` // "auto" | "3.8" | "3.7" | "3.3"
	AuthMode            string  `json:"authMode"`    // "auto" | "none" | "vnc"
	Password            string  `json:"password"`
	Shared              bool    `json:"shared"`
	PixelFormatPreset   string  `json:"pixelFormatPreset"` // "bgrx32_le" | "bgrx32_be" | "rgb565_le" | "rgb565_be" | "rgb332" | "colormap8"
	Encodings           []int32 `json:"encodings"`
	AutoRequest         bool    `json:"autoRequest"`
	RequestFPS          int     `json:"requestFps"`
	ConnectTimeoutMs    int     `json:"connectTimeoutMs"`
	AutoReconnect       bool    `json:"autoReconnect"`
	ReconnectIntervalMs int     `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		VersionMode:         "auto",
		AuthMode:            "auto",
		Password:            "",
		Shared:              true,
		PixelFormatPreset:   "bgrx32_le",
		Encodings:           []int32{EncZRLE, EncHextile, EncCopyRect, EncRRE, EncRaw, EncDesktopSize, EncCursor},
		AutoRequest:         true,
		RequestFPS:          4,
		ConnectTimeoutMs:    5000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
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
	switch strings.TrimSpace(c.VersionMode) {
	case "auto", "3.8", "3.7", "3.3":
		c.VersionMode = strings.TrimSpace(c.VersionMode)
	default:
		c.VersionMode = "auto"
	}
	switch strings.ToLower(strings.TrimSpace(c.AuthMode)) {
	case "auto", "none", "vnc":
		c.AuthMode = strings.ToLower(strings.TrimSpace(c.AuthMode))
	default:
		c.AuthMode = "auto"
	}
	if len(c.Encodings) == 0 {
		c.Encodings = []int32{EncZRLE, EncHextile, EncCopyRect, EncRRE, EncRaw, EncDesktopSize, EncCursor}
	}
	if c.RequestFPS < 1 {
		c.RequestFPS = 4
	} else if c.RequestFPS > 15 {
		c.RequestFPS = 15
	}
	if c.ConnectTimeoutMs < 200 {
		c.ConnectTimeoutMs = 5000
	} else if c.ConnectTimeoutMs > 60000 {
		c.ConnectTimeoutMs = 60000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

// EncodingStat tracks per-encoding rectangle count and wire bytes.
type EncodingStat struct {
	Name  string `json:"name"`
	Rects uint64 `json:"rects"`
	Bytes uint64 `json:"bytes"`
}

// ClientSessionView describes an active RFB client on the server.
type ClientSessionView struct {
	ID           string `json:"id"`
	RemoteAddr   string `json:"remoteAddr"`
	ProtoVersion string `json:"protoVersion"`
	SecurityType string `json:"securityType"`
	Shared       bool   `json:"shared"`
	PixelFormat  string `json:"pixelFormat"`
	PreferredEnc string `json:"preferredEnc"`
	FramesSent   uint64 `json:"framesSent"`
	RectsSent    uint64 `json:"rectsSent"`
	KeyEvents    uint64 `json:"keyEvents"`
	PtrEvents    uint64 `json:"ptrEvents"`
	ConnectedAt  string `json:"connectedAt"`
	DurationSec  int64  `json:"durationSec"`
}

// ActionRecord tracks recent client protocol operations.
type ActionRecord struct {
	ID      string `json:"id"`
	Time    string `json:"time"`
	Op      string `json:"op"`
	Detail  string `json:"detail"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}
