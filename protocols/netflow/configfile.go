package netflow

import (
	"strings"

	"protosim/core"
)

// ServerConfig configures the unified NetFlow v9 / IPFIX / sFlow v5 Collector.
type ServerConfig struct {
	Host               string                `json:"host"`
	Port               int                   `json:"port"` // NetFlow v9 fallback / generic port
	Format             string                `json:"format"`
	Transport          string                `json:"transport"`          // "both" | "udp" | "tcp"
	NetFlow9Port       int                   `json:"netflow9Port"`       // default 2055
	IPFIXPort          int                   `json:"ipfixPort"`          // default 4739 (UDP)
	IPFIXTCPEnabled    bool                  `json:"ipfixTcpEnabled"`    // optional TCP collector for IPFIX
	IPFIXTCPPort       int                   `json:"ipfixTcpPort"`       // 0 = same as IPFIXPort (4739)
	SFlowPort          int                   `json:"sflowPort"`          // default 6343
	TemplateTimeoutSec int                   `json:"templateTimeoutSec"` // 0 = never expire
	RingBufferSize     int                   `json:"ringBufferSize"`     // default 500
	Governance         core.GovernanceConfig `json:"governance"`
}

// DefaultServerConfig returns multi-protocol collector defaults listening on 2055, 4739 (UDP+TCP), and 6343.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:               "0.0.0.0",
		Port:               DefaultPort,
		Format:             FormatAll,
		Transport:          TransportBoth,
		NetFlow9Port:       DefaultPort,
		IPFIXPort:          DefaultIPFIXPort,
		IPFIXTCPEnabled:    true,
		IPFIXTCPPort:       0,
		SFlowPort:          DefaultSFlowPort,
		TemplateTimeoutSec: 1800,
		RingBufferSize:     500,
		Governance:         core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	switch strings.ToLower(strings.TrimSpace(c.Format)) {
	case FormatNetFlow9, FormatIPFIX, FormatSFlow5, FormatAll:
		c.Format = strings.ToLower(strings.TrimSpace(c.Format))
	default:
		c.Format = FormatAll
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case TransportUDP, TransportTCP, TransportBoth:
		c.Transport = strings.ToLower(strings.TrimSpace(c.Transport))
	default:
		c.Transport = TransportBoth
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.NetFlow9Port <= 0 || c.NetFlow9Port > 65535 {
		c.NetFlow9Port = DefaultPort
	}
	if c.IPFIXPort <= 0 || c.IPFIXPort > 65535 {
		c.IPFIXPort = DefaultIPFIXPort
	}
	if c.IPFIXTCPPort < 0 || c.IPFIXTCPPort > 65535 {
		c.IPFIXTCPPort = 0
	}
	if c.SFlowPort <= 0 || c.SFlowPort > 65535 {
		c.SFlowPort = DefaultSFlowPort
	}
	if c.TemplateTimeoutSec < 0 {
		c.TemplateTimeoutSec = 0
	} else if c.TemplateTimeoutSec > 86400 {
		c.TemplateTimeoutSec = 86400
	}
	if c.RingBufferSize < 50 {
		c.RingBufferSize = 500
	} else if c.RingBufferSize > 5000 {
		c.RingBufferSize = 5000
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) wantNF9UDP() bool {
	if c.Transport == TransportTCP {
		return false
	}
	return c.Format == FormatAll || c.Format == FormatNetFlow9
}

func (c ServerConfig) wantIPFIXUDP() bool {
	if c.Transport == TransportTCP {
		return false
	}
	return c.Format == FormatAll || c.Format == FormatIPFIX
}

func (c ServerConfig) wantSFlowUDP() bool {
	if c.Transport == TransportTCP {
		return false
	}
	return c.Format == FormatAll || c.Format == FormatSFlow5
}

func (c ServerConfig) wantIPFIXTCP() bool {
	if c.Transport == TransportUDP {
		return false
	}
	if c.Transport == TransportTCP {
		return true
	}
	return c.IPFIXTCPEnabled && (c.Format == FormatAll || c.Format == FormatIPFIX)
}

func (c ServerConfig) effectiveNF9Port() int {
	// Honor generic Port override when caller only sets Port != default.
	if c.NetFlow9Port == DefaultPort && c.Port != DefaultPort && c.Port > 0 {
		return c.Port
	}
	return c.NetFlow9Port
}

func (c ServerConfig) effectiveIPFIXUDPPort() int {
	if c.Format == FormatIPFIX && c.IPFIXPort == DefaultIPFIXPort && c.Port != DefaultPort && c.Port > 0 {
		return c.Port
	}
	return c.IPFIXPort
}

func (c ServerConfig) effectiveIPFIXTCPPort() int {
	if c.IPFIXTCPPort > 0 {
		return c.IPFIXTCPPort
	}
	if c.Transport == TransportTCP && c.IPFIXPort == DefaultIPFIXPort && c.Port != DefaultPort && c.Port > 0 {
		return c.Port
	}
	return c.effectiveIPFIXUDPPort()
}

func (c ServerConfig) effectiveSFlowPort() int {
	if c.Format == FormatSFlow5 && c.SFlowPort == DefaultSFlowPort && c.Port != DefaultPort && c.Port > 0 {
		return c.Port
	}
	return c.SFlowPort
}

// ClientConfig configures the Exporter / Router Probe client.
type ClientConfig struct {
	Host                string `json:"host"`
	Format              string `json:"format"`    // "netflow9" | "ipfix" | "sflow5"
	Transport           string `json:"transport"` // "udp" | "tcp" (tcp only valid for ipfix)
	Port                int    `json:"port"`      // 0 = auto by format
	SourceID            uint32 `json:"sourceId"`
	ObsDomainID         uint32 `json:"obsDomainId"`
	AgentAddr           string `json:"agentAddr"`
	SubAgentID          uint32 `json:"subAgentId"`
	SourceIfIndex       uint32 `json:"sourceIfIndex"`
	SamplingRate        uint32 `json:"samplingRate"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	WriteTimeoutMs      int    `json:"writeTimeoutMs"`
}

// DefaultClientConfig returns NetFlow v9 UDP defaults targeting localhost:2055.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Format:              FormatNetFlow9,
		Transport:           TransportUDP,
		Port:                DefaultPort,
		SourceID:            1,
		ObsDomainID:         1,
		AgentAddr:           "10.0.0.1",
		SubAgentID:          0,
		SourceIfIndex:       1,
		SamplingRate:        100,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		ConnectTimeoutMs:    5000,
		WriteTimeoutMs:      5000,
	}
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	switch strings.ToLower(strings.TrimSpace(c.Format)) {
	case FormatNetFlow9, FormatIPFIX, FormatSFlow5:
		c.Format = strings.ToLower(strings.TrimSpace(c.Format))
	default:
		c.Format = FormatNetFlow9
	}
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case TransportTCP:
		c.Transport = TransportTCP
	default:
		c.Transport = TransportUDP
	}
	// Only IPFIX supports TCP in this plugin (RFC 7011 §10.4).
	if c.Format != FormatIPFIX && c.Transport == TransportTCP {
		c.Transport = TransportUDP
	}
	if c.Port <= 0 || c.Port > 65535 {
		switch c.Format {
		case FormatIPFIX:
			c.Port = DefaultIPFIXPort
		case FormatSFlow5:
			c.Port = DefaultSFlowPort
		default:
			c.Port = DefaultPort
		}
	}
	if c.AgentAddr = strings.TrimSpace(c.AgentAddr); c.AgentAddr == "" {
		c.AgentAddr = "10.0.0.1"
	}
	if c.SamplingRate == 0 {
		c.SamplingRate = 100
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	} else if c.ConnectTimeoutMs > 60000 {
		c.ConnectTimeoutMs = 60000
	}
	if c.WriteTimeoutMs < 500 {
		c.WriteTimeoutMs = 5000
	} else if c.WriteTimeoutMs > 60000 {
		c.WriteTimeoutMs = 60000
	}
}

// PeriodicConfig configures periodic telemetry export from the client.
type PeriodicConfig struct {
	Format              string `json:"format"`
	IntervalMs          int    `json:"intervalMs"`
	MaxCount            int    `json:"maxCount"` // 0 = continuous
	TemplateRefreshEvery int   `json:"templateRefreshEvery"`
	Randomize           bool   `json:"randomize"`
	EnterpriseIE        bool   `json:"enterpriseIe"`
	IncludeCounter      bool   `json:"includeCounter"`
}
