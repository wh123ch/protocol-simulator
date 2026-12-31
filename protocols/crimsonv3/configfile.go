package crimsonv3

import (
	"strings"

	"protosim/core"
)

// ServerConfig defines persistent settings saved in crimson-v3-server.json.
// Only publicly verified fingerprint fields (manufacturer & model) are exposed.
type ServerConfig struct {
	Host          string                `json:"host"`
	Port          int                   `json:"port"`
	Transport     string                `json:"transport"`
	Manufacturer  string                `json:"manufacturer"`
	Model         string                `json:"model"`
	MaxFrameBytes int                   `json:"maxFrameBytes"`
	Governance    core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns defaults matching README.md:26-27 and TCP 789.
func DefaultServerConfig() ServerConfig {
	gov := core.DefaultGovernanceConfig()
	gov.SimRules = []core.SimRule{}
	return ServerConfig{
		Host:          "0.0.0.0",
		Port:          DefaultPort,
		Transport:     "tcp",
		Manufacturer:  DefaultManufacturer,
		Model:         DefaultModel,
		MaxFrameBytes: DefaultMaxFrameBytes,
		Governance:    gov,
	}
}

func (c *ServerConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	c.Manufacturer = strings.ReplaceAll(strings.TrimSpace(c.Manufacturer), "\x00", "")
	if c.Manufacturer == "" {
		c.Manufacturer = DefaultManufacturer
	}
	c.Model = strings.ReplaceAll(strings.TrimSpace(c.Model), "\x00", "")
	if c.Model == "" {
		c.Model = DefaultModel
	}
	c.MaxFrameBytes = clampInt(c.MaxFrameBytes, 64, 65535, DefaultMaxFrameBytes)
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
	// No waveform simulation exists for this static fingerprint subset.
	c.Governance.SimRules = []core.SimRule{}
}

// ClientConfig defines runtime connection and probing settings for the client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	NSEShortConn        bool   `json:"nseShortConn"` // true = open/close one TCP conn per probe like cr3-fingerprint.nse
}

// DefaultClientConfig returns defaults aligned with ServerConfig and repo standards.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    3000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		NSEShortConn:        false,
	}
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	c.ConnectTimeoutMs = clampInt(c.ConnectTimeoutMs, 200, 60000, 5000)
	c.RequestTimeoutMs = clampInt(c.RequestTimeoutMs, 200, 30000, 3000)
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

// ServerStats combines common core.ServerGovStats with Crimson V3 counters.
type ServerStats struct {
	core.ServerGovStats
	MfrQueries     uint64 `json:"mfrQueries"`
	ModelQueries   uint64 `json:"modelQueries"`
	UnknownQueries uint64 `json:"unknownQueries"`
}

// ClientStatus summarizes client connection state and latest fingerprint values (no raw []byte).
type ClientStatus struct {
	State            string `json:"state"`
	Connected        bool   `json:"connected"`
	LastError        string `json:"lastError"`
	Peer             string `json:"peer"`
	LastManufacturer string `json:"lastManufacturer"`
	LastModel        string `json:"lastModel"`
	LastProbeAt      string `json:"lastProbeAt"`
	LastRawReplyHex  string `json:"lastRawReplyHex"`
	TotalTx          uint64 `json:"totalTx"`
	TotalRx          uint64 `json:"totalRx"`
	TotalErr         uint64 `json:"totalErr"`
	ReconnectCount   uint64 `json:"reconnectCount"`
	MfrOK            uint64 `json:"mfrOk"`
	ModelOK          uint64 `json:"modelOk"`
}

// ProbeRecord represents one recorded probe exchange exposed to the UI (no raw []byte).
type ProbeRecord struct {
	Time        string `json:"time"`
	Mode        string `json:"mode"`
	Kind        string `json:"kind"`
	Peer        string `json:"peer"`
	RequestHex  string `json:"requestHex"`
	ResponseHex string `json:"responseHex"`
	HeaderHex   string `json:"headerHex"`
	Value       string `json:"value"`
	OK          bool   `json:"ok"`
	Error       string `json:"error"`
	LatencyMs   int64  `json:"latencyMs"`
}

// FingerprintResult summarizes a one-click Manufacturer + Model fingerprint scan.
type FingerprintResult struct {
	Manufacturer    string   `json:"manufacturer"`
	Model           string   `json:"model"`
	ManufacturerHex string   `json:"manufacturerHex"`
	ModelHex        string   `json:"modelHex"`
	Mode            string   `json:"mode"`
	ProbedAt        string   `json:"probedAt"`
	Errors          []string `json:"errors"`
}
