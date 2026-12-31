package rdp

import (
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "rdp"
	DefaultPort          = 3389
	ServerConfigFileName = "rdp-server.json"
)

// ServerConfig configures the MS-RDPBCGR server simulator (TLS / Uncompressed Bitmap).
type ServerConfig struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport"` // always "tcp" (upgrades to TLS PROTOCOL_SSL)

	RequireAuth    bool     `json:"requireAuth"`
	Username       string   `json:"username"`
	Password       string   `json:"password"`
	DesktopTitle   string   `json:"desktopTitle"`
	Width          int      `json:"width"`
	Height         int      `json:"height"`
	BPP            int      `json:"bpp"` // 32
	Scenario       string   `json:"scenario"` // "dashboard" | "colorbar" | "clock"
	TargetFPS      int      `json:"targetFps"`
	FastPathOutput bool     `json:"fastPathOutput"`
	StaticChannels []string `json:"staticChannels"`
	RequireNLA     bool     `json:"requireNla"`
	IdleTimeoutSec int      `json:"idleTimeoutSec"`

	// RDP-specific fault injection switches
	FaultNegFailureCode        uint32 `json:"faultNegFailureCode"`        // 0=off, 1..6=inject RDP_NEG_FAILURE
	FaultBadServerSelectedProto bool  `json:"faultBadServerSelectedProto"` // bypass/reject mismatch
	FaultOmitSCNetPadding      bool   `json:"faultOmitScNetPadding"`      // omit 2B pad on odd SC_NET channelCount
	FaultSkipSecHeader         bool   `json:"faultSkipSecHeader"`         // omit 4B TS_SECURITY_HEADER on License
	FaultBadLicenseCode        uint32 `json:"faultBadLicenseCode"`        // 0=normal STATUS_VALID_CLIENT
	FaultDisableFastPath       bool   `json:"faultDisableFastPath"`       // force Slow-Path bitmap output
	FaultDropTilePct           int    `json:"faultDropTilePct"`           // 0..100
	FaultCorruptTPKTLen        bool   `json:"faultCorruptTpktLen"`        // send malformed TPKT length on demand
	FaultIdleTimeoutDisconnect bool   `json:"faultIdleTimeoutDisconnect"` // send ERRINFO_IDLE_TIMEOUT right after active

	Governance core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns safe defaults for TLS RDP on TCP 3389.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:           "0.0.0.0",
		Port:           DefaultPort,
		Transport:      "tcp",
		RequireAuth:    false,
		Username:       "rdp",
		Password:       "protosim",
		DesktopTitle:   "ProtoSim RDP Desktop",
		Width:          640,
		Height:         360,
		BPP:            32,
		Scenario:       "dashboard",
		TargetFPS:      2,
		FastPathOutput: true,
		StaticChannels: []string{"cliprdr", "rdpdr"},
		RequireNLA:     false,
		IdleTimeoutSec: 0,
		Governance:     core.DefaultGovernanceConfig(),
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
	c.DesktopTitle = strings.TrimSpace(c.DesktopTitle)
	if c.DesktopTitle == "" {
		c.DesktopTitle = "ProtoSim RDP Desktop"
	}
	if c.Width < 200 || c.Width > MaxFBWidth {
		c.Width = 640
	}
	if c.Height < 200 || c.Height > MaxFBHeight {
		c.Height = 360
	}
	c.BPP = 32
	c.Scenario = normScenario(c.Scenario)
	if c.TargetFPS < 1 {
		c.TargetFPS = 1
	} else if c.TargetFPS > 10 {
		c.TargetFPS = 10
	}
	if c.FaultDropTilePct < 0 {
		c.FaultDropTilePct = 0
	} else if c.FaultDropTilePct > 100 {
		c.FaultDropTilePct = 100
	}
	if c.IdleTimeoutSec < 0 {
		c.IdleTimeoutSec = 0
	} else if c.IdleTimeoutSec > 3600 {
		c.IdleTimeoutSec = 3600
	}
	cleaned := make([]string, 0, len(c.StaticChannels))
	for _, ch := range c.StaticChannels {
		name := strings.TrimSpace(ch)
		if name == "" {
			continue
		}
		if len(name) > 7 {
			name = name[:7]
		}
		cleaned = append(cleaned, name)
	}
	c.StaticChannels = cleaned
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

// ClientConfig configures the MS-RDPBCGR client simulator.
type ClientConfig struct {
	Host                string   `json:"host"`
	Port                int      `json:"port"`
	Transport           string   `json:"transport"` // always "tcp"
	SkipTLSVerify       bool     `json:"skipTlsVerify"`
	Username            string   `json:"username"`
	Password            string   `json:"password"`
	Domain              string   `json:"domain"`
	ClientName          string   `json:"clientName"`
	Width               int      `json:"width"`
	Height              int      `json:"height"`
	BPP                 int      `json:"bpp"`
	RequestedChannels   []string `json:"requestedChannels"`
	FastPathInput       bool     `json:"fastPathInput"`
	RequestNLAOnly      bool     `json:"requestNlaOnly"` // test helper: request PROTOCOL_HYBRID without PROTOCOL_SSL
	ConnectTimeoutMs    int      `json:"connectTimeoutMs"`
	AutoReconnect       bool     `json:"autoReconnect"`
	ReconnectIntervalMs int      `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		SkipTLSVerify:       true,
		Username:            "rdp",
		Password:            "",
		Domain:              "",
		ClientName:          "PROTOSIM",
		Width:               640,
		Height:              360,
		BPP:                 32,
		RequestedChannels:   []string{"cliprdr", "rdpdr"},
		FastPathInput:       true,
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
	c.ClientName = strings.TrimSpace(c.ClientName)
	if c.ClientName == "" {
		c.ClientName = "PROTOSIM"
	}
	if len(c.ClientName) > 15 {
		c.ClientName = c.ClientName[:15]
	}
	if c.Width < 200 || c.Width > MaxFBWidth {
		c.Width = 640
	}
	if c.Height < 200 || c.Height > MaxFBHeight {
		c.Height = 360
	}
	c.BPP = 32
	if c.ConnectTimeoutMs < 200 {
		c.ConnectTimeoutMs = 5000
	} else if c.ConnectTimeoutMs > 60000 {
		c.ConnectTimeoutMs = 60000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	cleaned := make([]string, 0, len(c.RequestedChannels))
	for _, ch := range c.RequestedChannels {
		name := strings.TrimSpace(ch)
		if name == "" {
			continue
		}
		if len(name) > 7 {
			name = name[:7]
		}
		cleaned = append(cleaned, name)
	}
	c.RequestedChannels = cleaned
}

// SessionView summarizes an active RDP session on the server (no passwords, no raw []byte).
type SessionView struct {
	ID               string   `json:"id"`
	RemoteAddr       string   `json:"remoteAddr"`
	Stage            string   `json:"stage"`
	SecurityProtocol string   `json:"securityProtocol"`
	ClientName       string   `json:"clientName"`
	UserName         string   `json:"userName"`
	Resolution       string   `json:"resolution"`
	BPP              int      `json:"bpp"`
	FastPathOut      bool     `json:"fastPathOut"`
	JoinedChannels   []uint16 `json:"joinedChannels"`
	FramesSent       uint64   `json:"framesSent"`
	TilesSent        uint64   `json:"tilesSent"`
	KeyEvents        uint64   `json:"keyEvents"`
	MouseEvents      uint64   `json:"mouseEvents"`
	ConnectedAt      string   `json:"connectedAt"`
	DurationSec      int64    `json:"durationSec"`
}

// InputEventRecord records a summarized input event received by the server.
type InputEventRecord struct {
	Time   string `json:"time"`
	Peer   string `json:"peer"`
	Path   string `json:"path"` // "Fast-Path" | "Slow-Path"
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// ActionRecord records recent client operations.
type ActionRecord struct {
	ID      string `json:"id"`
	Time    string `json:"time"`
	Op      string `json:"op"`
	Detail  string `json:"detail"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}
